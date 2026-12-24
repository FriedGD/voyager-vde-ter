"""구조적 자원 거부는 재시도하지 않고 즉시 terminal이다.

실물 run `case-54`에서 표적 006 steering
ACK가 453.82초 동안 QUEUED에 머물렀다. MAC은 제출 즉시 정확한
`MAC_RESOURCE_UNAVAILABLE`을 19,686회 반환했는데 Stage 5가 그 code를 **무조건**
transient로 분류해 terminal을 만들지 않고 재제출했다. lease 만료로 정책이
사라진 0.02초 뒤 같은 제출이 통과했다.

순간적 자원 경합은 transient가 맞다. 그러나 slot map·채널·SI가 그대로인 한 어떤
위상에서도 성립할 수 없는 거부는 재시도로 해소되지 않는다. 그 구분을 MAC이
structured details로 표현하고 Stage 5는 **처분만** 읽는다 — Stage 5는 어떤
시나리오가 그 상태를 만들었는지 알지 않는다.

닫는 반례:

- SI가 작아 모든 위상에서 최대 후보가 8 미만이면 `STRUCTURAL_RAC_CAPACITY`
- **source가 TYPE0이 아니어도 같은 구조적 판정**이 나온다 (시나리오 특례 아님)
- 이론적 최대는 충분한데 현재 점유 때문에 부족하면 marker 없음 = 기존 transient
- active short-data limit가 0 이하면 `STRUCTURAL_SHORT_DATA_LIMIT`
- 양수 limit의 frame 예산 소진은 marker 없음 = 기존 transient
- 최대치 계산은 반복 주기 전체에서 결정적이고 위상에 의존하지 않는다
- Stage 5에 Type 0 전용 symbol·분기가 없다

읽기 전용 감사 실측 (production wideband `VDETER_LOWER_100_TEST`):
  반복 주기 = 1 frame = 2.4 s (slot 시작 = frame*FRAME_NS + f(entry)이고
  `SlotMap.slots_for()`가 frame 인자를 받지 않는다)
  RAC transmit entry 14개, frame 내 offset 0/160/.../2080 ms
  phase-independent 최대: SI=1 -> 1, SI=7 -> 7, SI=8 -> 8, SI=15 -> 14, SI=235 -> 220
"""

from __future__ import annotations

import ast
import sys
import unittest
from pathlib import Path

_VDETER_ROOT = Path(__file__).resolve().parents[2]
_REPO_ROOT = _VDETER_ROOT.parent
for _path in (str(_REPO_ROOT), str(_VDETER_ROOT), str(_VDETER_ROOT / "src")):
    if _path not in sys.path:
        sys.path.insert(0, _path)

from tests.support.stage4 import (  # noqa: E402
    MASS_A_STATION_ID,
    MASS_B_STATION_ID,
    Type0OverrideProfile,
    build_stage4_software_group,
    drive_stage4_group,
    start_stage4_group,
)
from tests.support.stage5 import (  # noqa: E402
    drive_stage5_group,
    start_stage5_group,
)
from tests.support.wideband import build_wideband_software_group  # noqa: E402
from vdeter.common.addressing import Addressed  # noqa: E402
from vdeter.common.contracts.service import (  # noqa: E402
    SubmitTransferRequest,
    TransferState,
    TransferStatusRequest,
)
from vdeter.common.errors import (  # noqa: E402
    ErrorCategory,
    ErrorCode,
    ServiceErrorCategory,
)
from vdeter.common.identifiers import PayloadFormat  # noqa: E402
from vdeter.mac.access import (  # noqa: E402
    MINIMUM_RAC_CANDIDATES,
    RESOURCE_UNAVAILABLE_REASON_STRUCTURAL_RAC,
    RESOURCE_UNAVAILABLE_REASON_STRUCTURAL_SHORT_DATA_LIMIT,
    RETRY_DISPOSITION_TERMINAL,
    ActiveSelectionInterval,
    enumerate_function_slots,
    maximum_rac_candidates_per_interval,
    select_random_access_slot,
)
from vdeter.mac.tbb import SlotFunction  # noqa: E402
from vdeter.mac.tdma import (  # noqa: E402
    EPOCH_2000_UTC_NANOSECONDS,
    FRAME_NANOSECONDS,
    HEXSLOT_NANOSECONDS,
    frame_ordinal_at_nanoseconds,
)
from vdeter.runtime.service_runtime import Stage5Endpoint  # noqa: E402

PAYLOAD_FORMAT = PayloadFormat("test.stage0.opaque")

#: 006 steering ACK와 같은 모양 — 작고 `ack_required=False`인 short data.
ACK_SHAPED_PAYLOAD = b"ack"

#: production MASS 계획 lead. harness 기본 0이면 계획한 slot이 항상 horizon
#: 안이라 intent 경로가 돌지 않는다.
PRODUCTION_LEAD_NS = 450_000_000

#: ROC의 Type 0 송신이 MASS-A에 도달해 lease가 적용되기까지 필요한 tick.
LEASE_WARMUP_STEPS = 60

_STAGE5_SOURCE = _VDETER_ROOT / "src" / "vdeter" / "runtime" / "service_runtime.py"


class _LowerBoundRandom:
    def next_int(self, low: int, high: int) -> int:
        return low

    def description(self) -> str:
        return "structural-test:lower-bound"


def _interval(hexslots, source):
    return ActiveSelectionInterval(
        source=source,
        field_value=hexslots,
        duration_nanoseconds=hexslots * HEXSLOT_NANOSECONDS,
        is_official_default=False,
    )


class _WidebandMap:
    """production wideband slot map 하나 (읽기 전용 계산에만 쓴다)."""

    _cache = None

    @classmethod
    def get(cls):
        if cls._cache is None:
            clock, group = build_wideband_software_group(with_type0=False)
            start_stage5_group(clock, group, acquisition_steps=80)
            endpoint = next(
                item for item in group.endpoints
                if item.dependencies.configuration.endpoint.station_id.value
                == MASS_A_STATION_ID.value)
            coordinator = endpoint.stage4.mac.coordinator
            cls._cache = (
                coordinator.active_slot_map(coordinator.state),
                coordinator._profile.lower_channel,
                coordinator._now_utc_nanoseconds(),
            )
        return cls._cache


def _refuse(*, hexslots, source, occupied=frozenset()):
    """거부를 유발하고 structured details를 돌려준다 (성공하면 None)."""
    slot_map, channel, now = _WidebandMap.get()
    result = select_random_access_slot(
        slot_map=slot_map,
        physical_channel=channel,
        from_utc_nanoseconds=now,
        interval=_interval(hexslots, source),
        random_source=_LowerBoundRandom(),
        occupied_starts=occupied,
    )
    if result.is_ok:
        return None
    return dict(result.error.details.entries), result.error


def capture_production_refusal(test, *, selection_interval, short_data_limit):
    """Type 0 lease가 실제로 적용되는 group에서 **coordinator가 만든** 거부를 포획한다.

    합성하지 않는다 — 실물과 같은 code·category·message·details·correlation을
    가진 그 객체를 그대로 돌려준다.
    """
    from vdeter.common.events import InternalEventType

    clock, endpoints = build_stage4_software_group(
        type0_override=Type0OverrideProfile(
            selection_interval=selection_interval,
            short_data_limit=short_data_limit,
            system_status=0),
        with_test_payload_format=True,
        random_source_factory=lambda _index: _LowerBoundRandom())
    # 정상 Type 0은 ROC만 보내고 ROC one-shot은 MASS의 TBB 획득 전에 나간다. MASS-A lease는
    # ROC Type 0을 production 수신 경로로 받아 만든다.
    start_stage4_group(clock, endpoints, deliver_roc_type0=True)
    by_station = {
        item.dependencies.configuration.endpoint.station_id.value: item
        for item in endpoints}
    mass_a = by_station[MASS_A_STATION_ID.value]
    from dataclasses import replace as _replace
    coordinator = mass_a.stage4.mac.coordinator
    coordinator._profile = _replace(
        coordinator._profile, transmit_lead_nanoseconds=PRODUCTION_LEAD_NS)
    drive_stage4_group(clock, endpoints, LEASE_WARMUP_STEPS)
    test.assertIsNotNone(coordinator.state.type0_lease,
                         "lease가 production 수신 경로로 적용되지 않았다")
    accepted = mass_a.submit(SubmitTransferRequest(
        destination=Addressed(MASS_B_STATION_ID),
        payload_format=PAYLOAD_FORMAT,
        payload=ACK_SHAPED_PAYLOAD,
        ack_required=False))
    test.assertTrue(accepted.is_ok, getattr(accepted, "error", None))
    #: 제출한 transfer의 오류만 인정한다. "첫 번째 MAC_RESOURCE_UNAVAILABLE"을
    #: 쓰면 다른 전송(bring-up 트래픽 등)의 같은 오류를 잘못 잡을 수 있다.
    wanted = accepted.value.transfer_id.value
    drive_stage4_group(clock, endpoints, 10)
    sink = mass_a.dependencies.internal_event_sink
    for event in sink.events_of(InternalEventType.LAYER_ERROR):
        error = getattr(event, "error", None)
        if error is None or error.code != ErrorCode.MAC_RESOURCE_UNAVAILABLE:
            continue
        bound = getattr(getattr(error, "correlation", None),
                        "transfer_id", None)
        if bound is None or bound.value != wanted:
            continue
        return error
    raise AssertionError(
        "제출한 transfer %s의 MAC_RESOURCE_UNAVAILABLE을 포획하지 못했다"
        % wanted)


class _Stage5Harness:
    """실제 `Stage5Endpoint` group 하나. MAC 경계에서 주어진 거부를 돌려준다.

    Stage 4 group을 쓰면 `runtime/endpoint.py`의 직접 제출 경로가 돌아 MAC 오류를
    그 자리에서 terminal 처리한다 — 이번 수정이 관여하지 않는 경로다. 실물 RF가
    타는 것은 `Stage5Endpoint`의 Service FIFO dispatch이고 재제출 루프가 그
    안에 있다.
    """

    def __init__(self, test, *, refusal):
        from vdeter.common.results import Err

        self.clock, self.group = build_wideband_software_group()
        start_stage5_group(self.clock, self.group, acquisition_steps=80)
        self.mass_a = self.group.by_station()[MASS_A_STATION_ID.value]
        test.assertIsInstance(self.mass_a, Stage5Endpoint)
        self.submits = []
        mac = self.mass_a.stage4.mac
        original = type(mac).submit_requirement

        def _refusing(self_mac, requirement):
            if self_mac is not mac:
                return original(self_mac, requirement)
            self.submits.append(requirement.transfer_id.value)
            return Err(refusal)

        type(mac).submit_requirement = _refusing
        test.addCleanup(setattr, type(mac), "submit_requirement", original)

    def submit(self):
        return self.mass_a.submit(SubmitTransferRequest(
            destination=Addressed(MASS_B_STATION_ID),
            payload_format=PAYLOAD_FORMAT,
            payload=ACK_SHAPED_PAYLOAD,
            ack_required=False))

    def drive(self, steps=1):
        drive_stage5_group(self.clock, self.group, steps)

    def status(self, transfer_id):
        return self.mass_a.status(TransferStatusRequest(transfer_id))

    def submits_for(self, transfer_id):
        return [item for item in self.submits if item == transfer_id]

    def mac_state(self):
        return self.mass_a.stage4.mac.state


# ------------------------------------------------- A. 구조적 RAC 용량 부족

class StructuralRacCapacityTest(unittest.TestCase):
    """SI가 작아 어떤 위상에서도 8개를 만들 수 없으면 terminal이다."""

    def test_small_interval_is_marked_structural(self):
        details, error = _refuse(hexslots=1, source="TYPE0")
        self.assertEqual(RESOURCE_UNAVAILABLE_REASON_STRUCTURAL_RAC,
                         details["resource_unavailable_reason"])
        self.assertEqual(RETRY_DISPOSITION_TERMINAL,
                         details["retry_disposition"])
        self.assertEqual(MINIMUM_RAC_CANDIDATES, details["minimum_candidates"])
        self.assertEqual(1, details["maximum_candidates_per_interval"])
        self.assertEqual(1, details["selection_interval_field_value"])
        # code·category는 그대로다 — 새 code를 만들지 않았다.
        self.assertEqual(ErrorCode.MAC_RESOURCE_UNAVAILABLE, error.code)
        self.assertEqual(ErrorCategory.RESOURCE, error.category)

    def test_sufficient_interval_is_not_marked(self):
        """SI가 충분하면 애초에 거부가 나지 않는다."""
        self.assertIsNone(_refuse(hexslots=15, source="TYPE0"))

    def test_the_boundary_is_exactly_the_minimum(self):
        slot_map, channel, now = _WidebandMap.get()
        below = maximum_rac_candidates_per_interval(
            slot_map=slot_map, physical_channel=channel,
            interval_nanoseconds=7 * HEXSLOT_NANOSECONDS,
            reference_utc_nanoseconds=now)
        at = maximum_rac_candidates_per_interval(
            slot_map=slot_map, physical_channel=channel,
            interval_nanoseconds=8 * HEXSLOT_NANOSECONDS,
            reference_utc_nanoseconds=now)
        self.assertLess(below, MINIMUM_RAC_CANDIDATES)
        self.assertGreaterEqual(at, MINIMUM_RAC_CANDIDATES)


# ------------------------------------------------------- B. source 독립성

class SourceIndependenceTest(unittest.TestCase):
    """같은 구조적 조건이면 SI 출처와 무관하게 같은 판정이다.

    이 시험이 이번 수정이 Type 0 시나리오 전용 특례가 아님을 증명한다.
    """

    def test_every_source_yields_the_same_structural_marker(self):
        seen = {}
        for source in ("TYPE0", "TBB", "OFFICIAL_DEFAULT"):
            details, _error = _refuse(hexslots=1, source=source)
            seen[source] = (details["resource_unavailable_reason"],
                            details["retry_disposition"],
                            details["maximum_candidates_per_interval"])
            self.assertEqual(source, details["selection_interval_source"])
        self.assertEqual(1, len(set(seen.values())),
                         f"source마다 판정이 다르다: {seen}")
        self.assertEqual(
            (RESOURCE_UNAVAILABLE_REASON_STRUCTURAL_RAC,
             RETRY_DISPOSITION_TERMINAL, 1),
            seen["TBB"])

    def test_stage5_decides_on_disposition_only(self):
        """Stage 5는 사유 이름을 보지 않는다 — 처분만 본다."""
        source = ast.parse(_STAGE5_SOURCE.read_text(encoding="utf-8"))
        node = next(item for item in ast.walk(source)
                    if isinstance(item, ast.FunctionDef)
                    and item.name == "_is_terminal_resource_refusal")
        body = ast.unparse(node)
        self.assertIn("retry_disposition", body)
        self.assertNotIn("STRUCTURAL_RAC_CAPACITY", body)
        self.assertNotIn("STRUCTURAL_SHORT_DATA_LIMIT", body)
        self.assertNotIn("TYPE0", body)


# --------------------------------------------------- C. 일시적 부족 보존

class TransientRefusalPreservedTest(unittest.TestCase):
    """이론적 최대는 충분한데 지금 점유로 부족하면 기존 transient다."""

    def occupied_for(self, hexslots, keep):
        slot_map, channel, now = _WidebandMap.get()
        window = enumerate_function_slots(
            slot_map=slot_map, function=SlotFunction.RAC,
            physical_channel=channel,
            from_utc_nanoseconds=now,
            until_utc_nanoseconds=now + 2 * hexslots * HEXSLOT_NANOSECONDS,
            transmit=True)
        self.assertGreater(len(window), keep)
        return frozenset(item.start_nanoseconds for item in window[:-keep])

    def test_occupancy_shortage_is_not_structural(self):
        details, error = _refuse(hexslots=15, source="TBB",
                                 occupied=self.occupied_for(15, 3))
        self.assertNotIn("resource_unavailable_reason", details)
        self.assertNotIn("retry_disposition", details)
        # 이론적 최대는 최소 개수 이상이다 — 그래서 구조적이 아니다.
        self.assertGreaterEqual(details["maximum_candidates_per_interval"],
                                MINIMUM_RAC_CANDIDATES)
        self.assertEqual(ErrorCode.MAC_RESOURCE_UNAVAILABLE, error.code)

    def test_stage5_keeps_retrying_that_one(self):
        details, error = _refuse(hexslots=15, source="TBB",
                                 occupied=self.occupied_for(15, 3))
        self.assertFalse(Stage5Endpoint._is_terminal_resource_refusal(error))

    def test_the_same_request_succeeds_once_occupancy_clears(self):
        self.assertIsNone(_refuse(hexslots=15, source="TBB"))


# --------------------------------------------------------- D. 위상 경계

class PhaseBoundaryTest(unittest.TestCase):
    """최대치는 반복 주기 전체에서 결정적이고 현재 위상에 의존하지 않는다."""

    def test_the_maximum_is_identical_at_every_phase_in_the_period(self):
        slot_map, channel, now = _WidebandMap.get()
        anchor = (EPOCH_2000_UTC_NANOSECONDS
                  + frame_ordinal_at_nanoseconds(now) * FRAME_NANOSECONDS)
        values = set()
        # 주기를 60등분해 frame·hexslot 경계 전후를 모두 지나간다.
        step = FRAME_NANOSECONDS // 60
        for index in range(60):
            values.add(maximum_rac_candidates_per_interval(
                slot_map=slot_map, physical_channel=channel,
                interval_nanoseconds=HEXSLOT_NANOSECONDS,
                reference_utc_nanoseconds=anchor + index * step))
        self.assertEqual({1}, values, f"위상에 따라 최대치가 달라진다: {values}")

    def test_the_maximum_is_identical_across_periods(self):
        slot_map, channel, now = _WidebandMap.get()
        values = {
            maximum_rac_candidates_per_interval(
                slot_map=slot_map, physical_channel=channel,
                interval_nanoseconds=8 * HEXSLOT_NANOSECONDS,
                reference_utc_nanoseconds=now + shift * FRAME_NANOSECONDS)
            for shift in range(6)}
        self.assertEqual(1, len(values), f"주기마다 다르다: {values}")

    def test_a_poor_current_phase_alone_is_not_structural(self):
        """지금 창에 후보가 적어도 다른 위상에서 가능하면 구조적이 아니다."""
        slot_map, channel, now = _WidebandMap.get()
        # SI=8은 어떤 위상에서는 정확히 8개다 — 최소 개수를 만족한다.
        self.assertGreaterEqual(
            maximum_rac_candidates_per_interval(
                slot_map=slot_map, physical_channel=channel,
                interval_nanoseconds=8 * HEXSLOT_NANOSECONDS,
                reference_utc_nanoseconds=now),
            MINIMUM_RAC_CANDIDATES)

    def test_an_empty_map_reports_zero(self):
        slot_map, channel, now = _WidebandMap.get()
        self.assertEqual(0, maximum_rac_candidates_per_interval(
            slot_map=slot_map, physical_channel=channel,
            interval_nanoseconds=0, reference_utc_nanoseconds=now))


# ------------------------------------- E. Stage 5 종단 (Type 0 lease 경유)# --------------------- E. Stage 5 종단 (실제 Service FIFO dispatch)

class Stage5DispatchTest(unittest.TestCase):
    """실제 `Stage5Endpoint`가 구조적 거부를 첫 제출에서 terminal로 끝낸다.

    MAC 경계에 넣는 오류는 **실제 production이 만든 객체**다 — 합성하지 않는다.
    """

    def assert_immediate_terminal(self, harness, accepted):
        transfer_id = accepted.value.transfer_id
        harness.drive(40)
        status = harness.status(transfer_id)
        self.assertIs(TransferState.FAILED, status.value.state,
                      f"즉시 terminal이 아니다: {status.value.state}")
        self.assertIs(ServiceErrorCategory.RESOURCE,
                      status.value.error.category)
        # MAC 제출은 정확히 1회 — 재제출 0회.
        self.assertEqual(
            1, len(harness.submits_for(transfer_id.value)),
            f"재제출 {len(harness.submits_for(transfer_id.value))}회")
        # TX intent 0건, FIFO·outstanding 잔존 없음.
        state = harness.mac_state()
        self.assertEqual(
            [], [item for item in state.tx_intents
                 if item.correlation_transfer_id == transfer_id.value])
        self.assertNotIn(transfer_id.value, tuple(state.local_fifo))
        self.assertIsNone(state.outstanding_request)

    def test_structural_rac_capacity_terminates_at_the_first_submit(self):
        """si1-limit4가 만든 실제 거부 — `STRUCTURAL_RAC_CAPACITY`."""
        refusal = capture_production_refusal(
            self, selection_interval=1, short_data_limit=4)
        self.assertEqual(
            RESOURCE_UNAVAILABLE_REASON_STRUCTURAL_RAC,
            refusal.details.get("resource_unavailable_reason"))
        harness = _Stage5Harness(self, refusal=refusal)
        accepted = harness.submit()
        self.assertTrue(accepted.is_ok, getattr(accepted, "error", None))
        self.assert_immediate_terminal(harness, accepted)

    def test_structural_short_data_limit_terminates_at_the_first_submit(self):
        """si0-limit0이 만든 실제 거부 — `STRUCTURAL_SHORT_DATA_LIMIT`."""
        refusal = capture_production_refusal(
            self, selection_interval=0, short_data_limit=0)
        self.assertEqual(
            RESOURCE_UNAVAILABLE_REASON_STRUCTURAL_SHORT_DATA_LIMIT,
            refusal.details.get("resource_unavailable_reason"))
        harness = _Stage5Harness(self, refusal=refusal)
        accepted = harness.submit()
        self.assertTrue(accepted.is_ok, getattr(accepted, "error", None))
        self.assert_immediate_terminal(harness, accepted)

    def test_a_transient_refusal_still_stays_queued_and_retries(self):
        """marker 없는 자원 거부는 기존대로 QUEUED에 남아 재제출된다.

        이 시험이 이번 수정의 **양성 대조**다 — 구조적 거부만 terminal이 되고
        나머지 transient 경로는 그대로임을 같은 harness로 보인다.
        """
        _details, refusal = _refuse(
            hexslots=15, source="TBB",
            occupied=TransientRefusalPreservedTest().occupied_for(15, 3))
        self.assertNotIn("retry_disposition",
                         dict(refusal.details.entries))
        harness = _Stage5Harness(self, refusal=refusal)
        accepted = harness.submit()
        self.assertTrue(accepted.is_ok, getattr(accepted, "error", None))
        transfer_id = accepted.value.transfer_id
        harness.drive(40)
        status = harness.status(transfer_id)
        self.assertIs(TransferState.QUEUED, status.value.state,
                      "transient 거부가 terminal이 됐다")
        self.assertGreater(
            len(harness.submits_for(transfer_id.value)), 1,
            "transient 거부인데 재제출이 없었다")

    def test_the_original_mac_error_is_preserved_internally(self):
        """공개 경계에서 지워지는 원문이 내부 이벤트에 그대로 남는다."""
        from vdeter.common.events import InternalEventType

        refusal = capture_production_refusal(
            self, selection_interval=1, short_data_limit=4)
        harness = _Stage5Harness(self, refusal=refusal)
        accepted = harness.submit()
        harness.drive(40)
        sink = harness.mass_a.dependencies.internal_event_sink
        seen = [
            event.error for event in sink.events_of(InternalEventType.LAYER_ERROR)
            if getattr(event, "error", None) is not None
            and event.error.code == ErrorCode.MAC_RESOURCE_UNAVAILABLE]
        self.assertTrue(seen, "내부 원문이 남지 않았다")
        recorded = seen[-1]
        self.assertEqual(refusal.message, recorded.message)
        self.assertEqual(dict(refusal.details.entries),
                         dict(recorded.details.entries))
        self.assertEqual(ErrorCategory.RESOURCE, recorded.category)
        # 공개 transfer ID 결속도 유지된다.
        self.assertIsNotNone(accepted.value.transfer_id)


# ------------------------------------------------------- F. 계약 보존

class ContractPreservationTest(unittest.TestCase):
    """공개 계약과 기존 분류 의미는 그대로다."""

    def test_no_new_public_error_code(self):
        from vdeter.runtime.projection import _CODE_MAP

        mapped = _CODE_MAP.get(ErrorCode.MAC_RESOURCE_UNAVAILABLE)
        self.assertIsNotNone(mapped, "기존 사영이 사라졌다")

    def test_stage5_has_no_scenario_specific_symbols(self):
        text = _STAGE5_SOURCE.read_text(encoding="utf-8")
        for token in ("TYPE0_SELECTION_INTERVAL_SOURCE",
                      "_is_type0_policy_refusal",
                      "STRUCTURAL_RAC_CAPACITY",
                      "STRUCTURAL_SHORT_DATA_LIMIT"):
            self.assertNotIn(token, text, f"Stage 5에 {token}이 남아 있다")

    def test_stage5_never_parses_the_error_message(self):
        source = ast.parse(_STAGE5_SOURCE.read_text(encoding="utf-8"))
        node = next(item for item in ast.walk(source)
                    if isinstance(item, ast.FunctionDef)
                    and item.name == "_is_terminal_resource_refusal")
        body = ast.unparse(node)
        self.assertNotIn(".message", body)

    def test_a_non_resource_mac_error_terminates_immediately(self):
        """다른 permanent MAC 오류도 실제 Stage 5에서 즉시 terminal이다.

        "code가 RESOURCE_UNAVAILABLE이 아니다"는 단언으로는 permanent 경로를
        검증할 수 없다 — 실제 harness에 주입해 결과를 본다.
        """
        from vdeter.common.errors import InternalProtocolError, Layer

        refusal = InternalProtocolError(
            layer=Layer.MAC, code=ErrorCode.INVALID_REQUEST,
            category=ErrorCategory.VALIDATION,
            message="MAC이 요청을 거부했다")
        harness = _Stage5Harness(self, refusal=refusal)
        accepted = harness.submit()
        self.assertTrue(accepted.is_ok, getattr(accepted, "error", None))
        transfer_id = accepted.value.transfer_id
        harness.drive(40)
        status = harness.status(transfer_id)
        self.assertIs(TransferState.FAILED, status.value.state)
        self.assertEqual(1, len(harness.submits_for(transfer_id.value)),
                         "permanent 오류인데 재제출이 있었다")
        state = harness.mac_state()
        self.assertNotIn(transfer_id.value, tuple(state.local_fifo))
        self.assertIsNone(state.outstanding_request)

    def test_three_dispositions_side_by_side(self):
        """구조적 / 일시적 / 다른 permanent 세 경우를 나란히 비교한다."""
        from vdeter.common.errors import InternalProtocolError, Layer

        structural = capture_production_refusal(
            self, selection_interval=1, short_data_limit=4)
        _details, transient = _refuse(
            hexslots=15, source="TBB",
            occupied=TransientRefusalPreservedTest().occupied_for(15, 3))
        other = InternalProtocolError(
            layer=Layer.MAC, code=ErrorCode.INVALID_REQUEST,
            category=ErrorCategory.VALIDATION, message="다른 permanent 오류")

        observed = {}
        for label, refusal in (("structural", structural),
                               ("transient", transient),
                               ("other_permanent", other)):
            harness = _Stage5Harness(self, refusal=refusal)
            accepted = harness.submit()
            self.assertTrue(accepted.is_ok, getattr(accepted, "error", None))
            transfer_id = accepted.value.transfer_id
            harness.drive(40)
            observed[label] = (
                harness.status(transfer_id).value.state,
                len(harness.submits_for(transfer_id.value)) == 1,
                transfer_id.value in tuple(harness.mac_state().local_fifo),
            )

        # 구조적·다른 permanent: 즉시 FAILED, 제출 1회, FIFO 잔존 없음
        self.assertEqual((TransferState.FAILED, True, False),
                         observed["structural"])
        self.assertEqual((TransferState.FAILED, True, False),
                         observed["other_permanent"])
        # 일시적: QUEUED 유지, 재제출 있음
        state, single_submit, _fifo = observed["transient"]
        self.assertIs(TransferState.QUEUED, state)
        self.assertFalse(single_submit, "transient인데 재제출이 없었다")

    def test_unknown_marker_keeps_transient(self):
        from vdeter.common.errors import Details, InternalProtocolError, Layer

        unknown = InternalProtocolError(
            layer=Layer.MAC, code=ErrorCode.MAC_RESOURCE_UNAVAILABLE,
            category=ErrorCategory.RESOURCE, message="알 수 없는 처분",
            details=Details.of(retry_disposition="SOMETHING_ELSE"))
        self.assertFalse(Stage5Endpoint._is_terminal_resource_refusal(unknown))

    def test_missing_details_keeps_transient(self):
        from vdeter.common.errors import InternalProtocolError, Layer

        bare = InternalProtocolError(
            layer=Layer.MAC, code=ErrorCode.MAC_RESOURCE_UNAVAILABLE,
            category=ErrorCategory.RESOURCE, message="marker 없음")
        self.assertFalse(Stage5Endpoint._is_terminal_resource_refusal(bare))


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
