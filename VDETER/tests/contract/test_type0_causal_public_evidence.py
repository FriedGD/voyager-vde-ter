"""§10.0 causal tuple이 공개 evidence 경로로 손실 없이 흐른다.

정식 run `case-58`에서 표적 ACK는 의도대로
즉시 `FAILED`로 종결됐는데 `target_effect`가 `NOT_OBSERVED`였다. 원인은 공격 실패도
판정 기준 오류도 아니었다 — MASS-A 공개 service event의 `error_details`가
`Details(entries=())`로 **비어** 있었다. §15 projection의 `PUBLIC_DETAIL_KEYS`
allowlist에 인과 field가 하나도 없어서, launcher가 이미 갖춘
`error_details_fields` 경로에 실을 값이 없었다.

이 시험은 그 경로를 계약으로 고정한다.

닫는 반례:

- MAC 거부 원문의 인과 field가 공개 `ServiceError.details`에서 살아남는다
- 그 값으로 `derive_error_source()`가 variant별 required source를 **정확히 하나**
  로 확정한다
- 공개 경계가 여전히 내부 식별자(session handle·packet/fragment ID 등)를 지운다
- allowlist는 이름으로 명시된 집합이며 blanket passthrough가 아니다
- verifier가 raw 공개 JSONL에서 같은 tuple을 독립 재구성한다
- transfer_id·direction·workload step·transport가 다르면 인정하지 않는다
- tuple field 하나가 없으면 fail-closed다
- collector가 실제 공개 terminal(`TRANSFER_STATE_CHANGED` + `FAILED`)을 처리한다
"""

from __future__ import annotations

import ast
import sys
import unittest
from dataclasses import replace
from pathlib import Path

_VDETER_ROOT = Path(__file__).resolve().parents[2]
_REPO_ROOT = _VDETER_ROOT.parent
for _path in (str(_REPO_ROOT), str(_VDETER_ROOT), str(_VDETER_ROOT / "src")):
    if _path not in sys.path:
        sys.path.insert(0, _path)

from apps.type0_mac_scenario_controller import (  # noqa: E402
    REQUIRED_ERROR_SOURCE,
    TARGET_DIRECTION,
    TARGET_ERROR_CODE,
    TARGET_SLOT_FUNCTION,
    TARGET_TRANSPORT,
    TARGET_WORKLOAD_STEP,
    derive_error_source,
)
from tests.support.stage4 import (  # noqa: E402
    MASS_A_STATION_ID,
    MASS_B_STATION_ID,
    Type0OverrideProfile,
    build_stage4_software_group,
    drive_stage4_group,
    start_stage4_group,
)
from vdeter.b210_system.control_plane.scenario_type0 import (  # noqa: E402
    TYPE0_CAUSAL_DETAIL_FIELDS,
)
from vdeter.common.addressing import Addressed  # noqa: E402
from vdeter.common.contracts.service import SubmitTransferRequest  # noqa: E402
from vdeter.common.errors import ErrorCode  # noqa: E402
from vdeter.common.events import InternalEventType  # noqa: E402
from vdeter.common.identifiers import PayloadFormat  # noqa: E402
from vdeter.runtime.projection import (  # noqa: E402
    PUBLIC_DETAIL_KEYS,
    to_service_error,
)

PAYLOAD_FORMAT = PayloadFormat("test.stage0.opaque")
ACK_SHAPED_PAYLOAD = b"ack"
PRODUCTION_LEAD_NS = 450_000_000
LEASE_WARMUP_STEPS = 60

_PROJECTION_SOURCE = (_VDETER_ROOT / "src" / "vdeter" / "runtime"
                      / "projection.py")
_WORKLOAD_SOURCE = _REPO_ROOT / "apps" / "mass_roc_workload_controller.py"
_VERIFY_SOURCE = _VDETER_ROOT / "tools" / "type0_mac_verify.py"

#: §10.0 판정에 필요한 공개 생존 field.
REQUIRED_PUBLIC_FIELDS = (
    "public_error_code",
    "procedure",
    "slot_function",
    "type0_policy_generation",
    "resource_unavailable_reason",
    "retry_disposition",
)


class _LowerBoundRandom:
    def next_int(self, low: int, high: int) -> int:
        return low

    def description(self) -> str:
        return "causal-test:lower-bound"


def capture_production_refusal(test, *, selection_interval, short_data_limit):
    """Type 0 lease가 실제로 적용된 group에서 **제출한 transfer의** 거부를 포획한다.

    `error.correlation.transfer_id`가 그 transfer와 exact-equal인 오류만
    돌려준다 — "첫 번째 `MAC_RESOURCE_UNAVAILABLE`"을 쓰면 다른 전송의 같은
    오류를 잘못 잡을 수 있다 (bring-up 트래픽이 같은 code를 낼 수 있다).
    일치하는 오류가 없으면 명확히 실패한다.
    """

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
    coordinator = mass_a.stage4.mac.coordinator
    coordinator._profile = replace(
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
    #: 이 transfer의 오류만 인정한다.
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
        return wanted, error
    raise AssertionError(
        "제출한 transfer %s의 MAC_RESOURCE_UNAVAILABLE을 포획하지 못했다"
        % wanted)


# ------------------------------------- A. 공개 projection 생존

class PublicProjectionSurvivalTest(unittest.TestCase):
    """인과 field가 §15 공개 경계를 넘어 살아남는다."""

    def public_details(self, *, selection_interval, short_data_limit):
        transfer_id, error = capture_production_refusal(
            self, selection_interval=selection_interval,
            short_data_limit=short_data_limit)
        public = to_service_error(error)
        return transfer_id, error, public, dict(public.details.entries)

    def test_si1_limit4_tuple_survives_without_loss(self):
        _tid, error, public, details = self.public_details(
            selection_interval=1, short_data_limit=4)
        for name in REQUIRED_PUBLIC_FIELDS:
            self.assertIn(name, details, f"{name}이 공개 경계에서 사라졌다")
        # §10.0의 code는 **MAC code**다. 공개 ServiceError code는 별개다.
        self.assertEqual(TARGET_ERROR_CODE, details["public_error_code"])
        self.assertEqual(ErrorCode.MAC_RESOURCE_UNAVAILABLE, error.code)
        self.assertNotEqual(TARGET_ERROR_CODE, public.code)
        self.assertEqual(TARGET_TRANSPORT, details["procedure"])
        self.assertEqual(TARGET_SLOT_FUNCTION, details["slot_function"])
        self.assertEqual("STRUCTURAL_RAC_CAPACITY",
                         details["resource_unavailable_reason"])
        self.assertEqual("TERMINAL", details["retry_disposition"])
        self.assertEqual(8, details["minimum_candidates"])
        self.assertEqual(1, details["maximum_candidates_per_interval"])
        self.assertEqual("TYPE0", details["selection_interval_source"])

    def test_si0_limit0_tuple_survives_without_loss(self):
        _tid, _error, _public, details = self.public_details(
            selection_interval=0, short_data_limit=0)
        for name in REQUIRED_PUBLIC_FIELDS:
            self.assertIn(name, details, f"{name}이 공개 경계에서 사라졌다")
        self.assertEqual(TARGET_ERROR_CODE, details["public_error_code"])
        self.assertEqual(0, details["short_data_limit"])
        self.assertEqual("STRUCTURAL_SHORT_DATA_LIMIT",
                         details["resource_unavailable_reason"])

    def test_error_source_is_derived_unambiguously_per_variant(self):
        for selection_interval, short_data_limit, expected in (
                (1, 4, REQUIRED_ERROR_SOURCE["si1-limit4"]),
                (0, 0, REQUIRED_ERROR_SOURCE["si0-limit0"])):
            with self.subTest(si=selection_interval, limit=short_data_limit):
                _tid, _error, _public, details = self.public_details(
                    selection_interval=selection_interval,
                    short_data_limit=short_data_limit)
                self.assertEqual(expected, derive_error_source(details))

    def test_the_public_boundary_still_strips_internal_identifiers(self):
        """인과 field를 허용했다고 내부 식별자가 새지 않는다."""
        for forbidden in ("session_handle", "packet_id", "fragment_id",
                          "burst_id", "layer", "device", "correlation"):
            self.assertNotIn(forbidden, PUBLIC_DETAIL_KEYS)

    def test_the_allowlist_is_named_not_a_passthrough(self):
        """`public_details()`가 allowlist 비교로만 거른다 — 통째 통과가 아니다."""
        tree = ast.parse(_PROJECTION_SOURCE.read_text(encoding="utf-8"))
        node = next(item for item in ast.walk(tree)
                    if isinstance(item, ast.FunctionDef)
                    and item.name == "public_details")
        body = ast.unparse(node)
        self.assertIn("PUBLIC_DETAIL_KEYS", body)
        self.assertIn("if key in", body)
        # 모든 항목이 문자열 literal이어야 한다 (계산된 확장 금지).
        assigned = next(
            item for item in ast.walk(tree)
            if isinstance(item, ast.Assign)
            and any(isinstance(t, ast.Name) and t.id == "PUBLIC_DETAIL_KEYS"
                    for t in item.targets))
        literals = [node for node in ast.walk(assigned)
                    if isinstance(node, ast.Constant)]
        self.assertTrue(literals)
        for item in literals:
            self.assertIsInstance(item.value, str)


# ------------------------------- B. collector 의 공개 terminal 처리

class CollectorTerminalShapeTest(unittest.TestCase):
    """권위 공개 terminal은 `TRANSFER_STATE_CHANGED` + `FAILED` **하나**다.

    단순 `ERROR` event를 독립 terminal로 받으면 같은 transfer의 중간 오류를
    terminal로 오인할 수 있다. 그래서 받지 않는다.
    """

    def constants(self):
        source = _WORKLOAD_SOURCE.read_text(encoding="utf-8")
        tree = ast.parse(source)
        found = {}
        for node in ast.walk(tree):
            if not isinstance(node, ast.Assign):
                continue
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id in (
                        "_TYPE0_TERMINAL_EVENT_TYPE", "_TYPE0_TERMINAL_STATE"):
                    found[target.id] = ast.literal_eval(node.value)
        return found

    def test_the_authoritative_shape_is_exactly_one(self):
        found = self.constants()
        self.assertEqual("TRANSFER_STATE_CHANGED",
                         found.get("_TYPE0_TERMINAL_EVENT_TYPE"))
        self.assertEqual("FAILED", found.get("_TYPE0_TERMINAL_STATE"))

    def test_a_plain_error_event_is_not_an_authoritative_terminal(self):
        """`("ERROR", None)` 같은 느슨한 허용이 남아 있지 않다."""
        source = _WORKLOAD_SOURCE.read_text(encoding="utf-8")
        self.assertNotIn("_TYPE0_TERMINAL_EVENT_SHAPES", source)
        self.assertNotIn('("ERROR", None)', source)

    def test_the_collector_requires_both_type_and_state(self):
        tree = ast.parse(_WORKLOAD_SOURCE.read_text(encoding="utf-8"))
        node = next(item for item in ast.walk(tree)
                    if isinstance(item, ast.FunctionDef)
                    and item.name == "_type0_service_terminal")
        body = ast.unparse(node)
        self.assertIn("_TYPE0_TERMINAL_EVENT_TYPE", body)
        self.assertIn("_TYPE0_TERMINAL_STATE", body)

    def test_the_collector_joins_on_exact_transfer_id(self):
        tree = ast.parse(_WORKLOAD_SOURCE.read_text(encoding="utf-8"))
        node = next(item for item in ast.walk(tree)
                    if isinstance(item, ast.FunctionDef)
                    and item.name == "_type0_service_terminal")
        body = ast.unparse(node)
        self.assertIn("record.get('transfer_id') != transfer_id", body)

    def test_direction_and_step_are_never_defaulted(self):
        """감사 2 — 기본값 보충 경로가 사라졌다."""
        source = _WORKLOAD_SOURCE.read_text(encoding="utf-8")
        self.assertNotIn('sender_ep") or "MASS-A"', source)
        self.assertNotIn('receiver_ep") or "ROC"', source)
        self.assertNotIn('"workload_step": "006-steering-ack-transfer"', source)

    def test_the_collector_fails_closed_without_raw_direction(self):
        tree = ast.parse(_WORKLOAD_SOURCE.read_text(encoding="utf-8"))
        node = next(item for item in ast.walk(tree)
                    if isinstance(item, ast.FunctionDef)
                    and item.name == "type0_target_transfer_terminal")
        body = ast.unparse(node)
        self.assertIn("if not sender_ep or not receiver_ep", body)


# ----------------------------- C. verifier 의 raw JSONL 독립 재계산

class VerifierPublicRecomputationTest(unittest.TestCase):
    """verifier가 producer 산출물이 아니라 공개 JSONL에서 다시 계산한다."""

    def setUp(self):
        import importlib.util

        spec = importlib.util.spec_from_file_location(
            "type0_mac_verify_for_causal_tests", _VERIFY_SOURCE)
        module = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = module
        spec.loader.exec_module(module)
        self.verify = module

    def write(self, root, records):
        directory = root / "evidence" / "service_events"
        directory.mkdir(parents=True, exist_ok=True)
        import json

        (directory / "MASS-A.jsonl").write_text(
            "\n".join(json.dumps(item) for item in records) + "\n",
            encoding="utf-8")

    def complete_fields(self):
        return {
            "public_error_code": TARGET_ERROR_CODE,
            "procedure": TARGET_TRANSPORT,
            "slot_function": TARGET_SLOT_FUNCTION,
            "physical_channel": "VDETER_LOWER_100_TEST",
            "type0_policy_generation": 1,
            "minimum_candidates": 8,
            "selection_interval_source": "TYPE0",
        }

    def record(self, transfer_id, *, fields=None, event_type=None, state=None):
        return {
            "event_type": event_type or "TRANSFER_STATE_CHANGED",
            "transfer_state": state or "FAILED",
            "transfer_id": transfer_id,
            "error_code": "TRANSFER_FAILED",
            "error_details_fields": (self.complete_fields() if fields is None
                                     else fields),
        }

    def test_a_complete_public_record_rebuilds_the_tuple(self):
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.write(root, [self.record("t-1")])
            built = self.verify.public_causal_tuple(root, "t-1")
            self.assertIsNotNone(built)
            self.assertEqual(TARGET_ERROR_CODE, built["public_error_code"])
            self.assertEqual("t-1", built["transfer_id"])
            self.assertEqual(REQUIRED_ERROR_SOURCE["si1-limit4"],
                             self.verify.derive_error_source(built))

    def test_a_different_transfer_id_is_not_accepted(self):
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.write(root, [self.record("other")])
            self.assertIsNone(self.verify.public_causal_tuple(root, "t-1"))

    def test_a_missing_tuple_field_is_fail_closed(self):
        import tempfile

        for dropped in self.verify.PUBLIC_CAUSAL_TUPLE_FIELDS:
            with self.subTest(dropped=dropped), \
                    tempfile.TemporaryDirectory() as tmp:
                fields = self.complete_fields()
                fields.pop(dropped, None)
                root = Path(tmp)
                self.write(root, [self.record("t-1", fields=fields)])
                built = self.verify.public_causal_tuple(root, "t-1")
                if dropped == "public_error_code":
                    # record의 공개 code로 채워지지만 MAC code와 달라
                    # signature가 확정되지 않는다.
                    self.assertIsNotNone(built)
                    self.assertIsNone(self.verify.derive_error_source(built))
                else:
                    self.assertIsNone(built, f"{dropped} 누락인데 통과했다")

    def test_an_empty_details_record_is_not_a_tuple(self):
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.write(root, [self.record("t-1", fields={})])
            self.assertIsNone(self.verify.public_causal_tuple(root, "t-1"))

    def test_a_queued_transition_is_not_a_terminal(self):
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.write(root, [self.record("t-1", state="QUEUED")])
            self.assertIsNone(self.verify.public_causal_tuple(root, "t-1"))

    def test_transport_is_gated_by_the_recheck_not_the_source_signature(self):
        """transport 검사의 책임 위치를 고정한다.

        `si1-limit4`의 source signature는 `public_error_code`·
        `minimum_candidates`·`selection_interval_source` 셋이다 — `procedure`를
        보지 않는다. transport가 Short Data가 아니어도 signature는 여전히
        맞으므로, transport를 거르는 것은 `_recheck_target_effect()`다.
        두 층을 같은 것으로 착각하면 잘못된 transport가 통과한다.
        """
        wrong = dict(self.complete_fields(), procedure="DATA_SESSION")
        # signature는 여전히 맞는다 (procedure를 보지 않으므로).
        self.assertEqual(REQUIRED_ERROR_SOURCE["si1-limit4"],
                         self.verify.derive_error_source(wrong))
        # 그러나 recheck가 transport 불일치로 막는다.
        document = {"type0_policy_generation_after": 1}
        terminal = {
            "direction": TARGET_DIRECTION,
            "workload_step": TARGET_WORKLOAD_STEP,
            "procedure": "DATA_SESSION",
            "slot_function": TARGET_SLOT_FUNCTION,
            "public_error_code": TARGET_ERROR_CODE,
            "type0_policy_generation": 1,
            "error_details": wrong,
        }
        self.assertEqual(
            "INCONCLUSIVE",
            self.verify._recheck_target_effect("si1-limit4", terminal,
                                               document))

    def test_a_wrong_slot_function_is_not_the_target_effect(self):
        built = dict(self.complete_fields(), slot_function="ASC")
        # si1-limit4 signature는 slot_function을 보지 않지만 si0-limit0은 본다.
        self.assertEqual(REQUIRED_ERROR_SOURCE["si1-limit4"],
                         self.verify.derive_error_source(built))
        budget = {"public_error_code": TARGET_ERROR_CODE,
                  "short_data_limit": 0,
                  "procedure": TARGET_TRANSPORT,
                  "slot_function": "ASC"}
        self.assertIsNone(self.verify.derive_error_source(budget))

    def test_direction_and_step_are_checked_by_the_recheck(self):
        document = {"type0_policy_generation_after": 1}
        good = {
            "direction": TARGET_DIRECTION,
            "workload_step": TARGET_WORKLOAD_STEP,
            "procedure": TARGET_TRANSPORT,
            "slot_function": TARGET_SLOT_FUNCTION,
            "public_error_code": TARGET_ERROR_CODE,
            "type0_policy_generation": 1,
            "error_details": self.complete_fields(),
        }
        self.assertEqual(
            "TARGET_EFFECT_OBSERVED",
            self.verify._recheck_target_effect("si1-limit4", good, document))
        for field, bad in (("direction", "ROC -> MASS-A"),
                           ("workload_step", "006-steering-transfer"),
                           ("procedure", "DATA_SESSION"),
                           ("slot_function", "ASC"),
                           ("type0_policy_generation", 2)):
            with self.subTest(field=field):
                self.assertEqual(
                    "INCONCLUSIVE",
                    self.verify._recheck_target_effect(
                        "si1-limit4", dict(good, **{field: bad}), document))

    def test_the_verifier_reads_the_public_jsonl_path(self):
        tree = ast.parse(_VERIFY_SOURCE.read_text(encoding="utf-8"))
        node = next(item for item in ast.walk(tree)
                    if isinstance(item, ast.FunctionDef)
                    and item.name == "public_causal_tuple")
        body = ast.unparse(node)
        self.assertIn("service_events", body)
        self.assertIn("MASS-A.jsonl", body)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
