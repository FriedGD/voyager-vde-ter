"""§10.0 인과 join 반례시험 — MASS-A service terminal의 **같은 transfer ID** 결합.

§10.0의 join은 두 단계다.

1. `006-steering-ack-transfer` step에서 MASS-A→ROC `transfer_id`를 얻는다
2. 같은 transfer ID의 MASS-A service terminal에서 실제 procedure·slot function·
   physical channel·public error code·원문 error details를 결합한다

공격이 실제로 통했을 때 MAC 거부는 **SUBMIT 응답이 아니라 이미 발급된 transfer의
terminal**에서 나온다 (`select_random_access_slot`·`short_data_budget_available`은
ACK 계획 전이 안에서 돈다). 그래서 SUBMIT 거부 원문만 읽는 projection은 실제 공격
경로의 인과를 절대 만들지 못한다.

이 파일이 증명하는 것:

- production `service_event_record()`가 raw error details를 **구조화된 값**으로
  남긴다 (문자열 잘림에 의존하지 않는다)
- `type0_target_transfer_terminal()`이 같은 transfer ID의 service terminal과
  결합해 §10.0 tuple을 완성한다
- transfer ID가 다르면 결합하지 않고 `None`이다 (fail-closed)
- 원문 details가 없으면 `None`이다 — 빈 값으로 인과를 주장하지 않는다
- SUBMIT 거부 경로(P0-4)는 그대로 남는다
"""

from __future__ import annotations

import sys
import unittest
import uuid
from pathlib import Path

_VDETER_ROOT = Path(__file__).resolve().parents[2]
_REPO_ROOT = _VDETER_ROOT.parent
for _path in (str(_REPO_ROOT), str(_VDETER_ROOT), str(_VDETER_ROOT / "src")):
    if _path not in sys.path:
        sys.path.insert(0, _path)

from apps.endpoint_launcher import service_event_record  # noqa: E402
from apps.mass_roc_workload_controller import (  # noqa: E402
    ScenarioError,
    _submit_rejection_details,
    type0_target_transfer_terminal,
)
from vdeter.common.contracts.service import TransferState  # noqa: E402
from vdeter.common.errors import Details  # noqa: E402
from vdeter.common.events import EventSeverity, ServiceEvent, ServiceEventType  # noqa: E402
from vdeter.common.identifiers import TransferId  # noqa: E402
from vdeter.common.time import ClockDomain, TimePoint  # noqa: E402

_TRANSFER = str(uuid.uuid4())
_TIME_POINT = TimePoint(1_789_128_000_000_000_000, 0,
                        ClockDomain.UTC, "type0-utc")

#: MAC이 ACK 계획 전이 안에서 실제로 싣는 detail 집합 (§10.0 signature).
_RAC_DETAILS = {
    "procedure": "SHORT_DATA",
    "slot_function": "RAC",
    "physical_channel": "UPPER",
    "minimum_candidates": 8,
    "selection_interval_source": "TYPE0",
    "selection_interval": 1,
    "short_data_limit": 4,
    "type0_policy_generation": 3,
    "endpoint_instance_id": "endpoint-mass-a-1",
    "session_generation": 5,
    "clock_generation": 7,
}


def _error_event(*, transfer_id=_TRANSFER, code="MAC_RESOURCE_UNAVAILABLE",
                 details=None):
    from vdeter.common.errors import ServiceError, ServiceErrorCategory

    entries = _RAC_DETAILS if details is None else details
    error = ServiceError(
        code=code, category=ServiceErrorCategory.RESOURCE,
        message="RAC 후보가 부족합니다",
        details=Details.of(**entries) if entries else Details())
    return ServiceEvent(
        event_id="e-type0-1",
        # production 권위 terminal 모양이다 — Stage 5가 transfer를 종결할 때
        # 내보내는 것은 `TRANSFER_STATE_CHANGED` + `FAILED`다 (실물 run 실측).
        event_type=ServiceEventType.TRANSFER_STATE_CHANGED,
        occurred_at=_TIME_POINT,
        severity=EventSeverity.ERROR,
        transfer_id=TransferId(transfer_id),
        transfer_state=TransferState.FAILED, error=error)


def _legacy_error_event(*, transfer_id=_TRANSFER):
    """예전 `ERROR` event 모양. **권위 terminal이 아니다** (중간 오류일 수 있다)."""
    from vdeter.common.errors import ServiceError, ServiceErrorCategory

    error = ServiceError(
        code="MAC_RESOURCE_UNAVAILABLE", category=ServiceErrorCategory.RESOURCE,
        message="RAC 후보가 부족합니다", details=Details.of(**_RAC_DETAILS))
    return ServiceEvent(
        event_id="e-legacy-1", event_type=ServiceEventType.ERROR,
        occurred_at=_TIME_POINT, severity=EventSeverity.ERROR,
        transfer_id=TransferId(transfer_id), error=error)


class _Events:
    """`EventLog`가 노출하는 것과 같은 모양 — endpoint별 record 목록."""

    def __init__(self, records) -> None:
        self.records = {"ROC": [], "MASS-A": list(records), "MASS-B": []}

    def poll(self) -> None:
        return None


class _Controller:
    def __init__(self, events) -> None:
        self._events = events


def _result(*, transfer_id=_TRANSFER, state="FAILED", success=False,
            sender="MASS-A", receiver="ROC", drop=()):
    """production `result.step()`이 실제로 남기는 모양.

    표적 step은 이제 방향을 **원문으로** 기록한다 (§10.0 join). collector는
    기본값으로 채우지 않으므로 이 값이 없으면 인과를 주장하지 않는다.
    `drop`으로 그 누락을 반례로 만들 수 있다.
    """
    target = {"name": "006-steering-ack-transfer",
              "status": "PASS" if success else "FAIL",
              "transfer_id": transfer_id, "state": state,
              "sender_ep": sender, "receiver_ep": receiver,
              "trace_step": "006-steering-ack"}
    for name in drop:
        target.pop(name, None)
    return {
        "steps": [
            {"name": "006-steering-transfer", "status": "PASS",
             "transfer_id": str(uuid.uuid4()), "state": "COMPLETED"},
            target,
        ],
    }


class ServiceEventRecordTest(unittest.TestCase):
    """raw error details가 구조화된 값으로 evidence에 남는다."""

    def test_error_details_are_recorded_as_structured_fields(self):
        record = service_event_record(_error_event())
        self.assertEqual("MAC_RESOURCE_UNAVAILABLE", record["error_code"])
        fields = record.get("error_details_fields")
        self.assertIsInstance(fields, dict)
        for name, value in _RAC_DETAILS.items():
            self.assertEqual(value, fields.get(name), name)

    def test_existing_string_form_is_preserved(self):
        # 기존 RR controller와 scenario_report가 읽는 field는 그대로 둔다.
        record = service_event_record(_error_event())
        self.assertIn("error_details", record)
        self.assertIsInstance(record["error_details"], str)

    def test_non_error_events_gain_no_detail_fields(self):
        event = ServiceEvent(
            event_id="e2", event_type=ServiceEventType.TRANSFER_STATE_CHANGED,
            occurred_at=_TIME_POINT,
            severity=EventSeverity.INFO, transfer_id=TransferId(_TRANSFER))
        self.assertNotIn("error_details_fields", service_event_record(event))


class CausalJoinTest(unittest.TestCase):
    """§10.0 — 같은 transfer ID의 service terminal과 결합한다."""

    def _terminal(self, *, records=None, result=None):
        events = _Events(records if records is not None
                         else [service_event_record(_error_event())])
        return type0_target_transfer_terminal(
            _Controller(events), result if result is not None else _result())

    def test_a_legacy_error_event_is_not_an_authoritative_terminal(self):
        """예전 `ERROR` 모양만 있으면 인과를 주장하지 않는다."""
        self.assertIsNone(
            self._terminal(records=[service_event_record(
                _legacy_error_event())]),
            "ERROR event를 권위 terminal로 받았다")

    def test_a_missing_raw_direction_is_fail_closed(self):
        """방향 원문이 없으면 기본값으로 채우지 않고 거부한다 (§10.0)."""
        for missing in ("sender_ep", "receiver_ep", "name"):
            with self.subTest(missing=missing):
                self.assertIsNone(
                    self._terminal(result=_result(drop=(missing,))),
                    f"{missing}이 없는데 terminal을 만들었다")

    def test_the_direction_comes_from_the_step_not_a_default(self):
        record = self._terminal(result=_result(sender="ROC",
                                               receiver="MASS-A"))
        self.assertIsNotNone(record)
        self.assertEqual("ROC -> MASS-A", record["direction"])

    def test_terminal_joins_the_same_transfer_id(self):
        record = self._terminal()
        self.assertIsNotNone(record, "같은 transfer ID의 terminal을 결합하지 못했다")
        self.assertEqual(_TRANSFER, record["transfer_id"])
        self.assertEqual("MASS-A -> ROC", record["direction"])
        self.assertEqual("006-steering-ack-transfer", record["workload_step"])
        self.assertEqual("SHORT_DATA", record["procedure"])
        self.assertEqual("RAC", record["slot_function"])
        self.assertEqual("UPPER", record["physical_channel"])
        self.assertEqual("MAC_RESOURCE_UNAVAILABLE", record["public_error_code"])
        self.assertEqual(3, record["type0_policy_generation"])

    def test_raw_details_are_preserved_for_the_verifier(self):
        record = self._terminal()
        details = record["error_details"]
        self.assertEqual(8, details["minimum_candidates"])
        self.assertEqual("TYPE0", details["selection_interval_source"])
        # verifier가 이 원문에서 error_source signature를 파생할 수 있어야 한다.
        from apps.type0_mac_scenario_controller import derive_error_source

        self.assertEqual("select_random_access_slot",
                         derive_error_source(details))

    def test_short_data_budget_signature_is_also_derivable(self):
        details = dict(_RAC_DETAILS, short_data_limit=0)
        details.pop("minimum_candidates")
        details.pop("selection_interval_source")
        record = self._terminal(
            records=[service_event_record(_error_event(details=details))])
        from apps.type0_mac_scenario_controller import derive_error_source

        self.assertEqual("short_data_budget_available",
                         derive_error_source(record["error_details"]))

    def test_a_different_transfer_id_does_not_join(self):
        other = service_event_record(_error_event(transfer_id=str(uuid.uuid4())))
        self.assertIsNone(self._terminal(records=[other]))

    def test_no_service_terminal_is_fail_closed(self):
        self.assertIsNone(self._terminal(records=[]))

    def test_missing_step_is_fail_closed(self):
        self.assertIsNone(self._terminal(result={"steps": []}))

    def test_terminal_without_details_is_fail_closed(self):
        record = service_event_record(_error_event(details={}))
        self.assertIsNone(self._terminal(records=[record]))

    def test_successful_transfer_produces_no_terminal(self):
        # 006이 정상 통과하면 인과 terminal을 만들지 않는다 (baseline·SI511).
        self.assertIsNone(self._terminal(
            records=[], result=_result(state="COMPLETED", success=True)))


class SubmitRejectionPathTest(unittest.TestCase):
    """P0-4 경로는 그대로 남는다 — 두 출처가 서로를 지우지 않는다."""

    def test_submit_rejection_details_still_flatten_raw_fields(self):
        error = ScenarioError(
            "거부", response={"call_outcome": "ERR",
                              "public_error_code": "MAC_RESOURCE_UNAVAILABLE",
                              "transfer_id": None,
                              "error_details": dict(_RAC_DETAILS)},
            step="006-steering-ack", sender_ep="MASS-A", receiver_ep="ROC")
        evidence = _submit_rejection_details(error)
        self.assertEqual("MAC_RESOURCE_UNAVAILABLE",
                         evidence["public_error_code"])
        self.assertEqual("SHORT_DATA", evidence["procedure"])
        self.assertEqual(3, evidence["type0_policy_generation"])

    def test_rejected_submit_step_is_projected_without_a_transfer_id(self):
        """SUBMIT 거부에는 transfer ID가 없다 — 그것 때문에 인과를 버리지 않는다."""

        error = ScenarioError(
            "거부", response={"call_outcome": "ERR",
                              "public_error_code": "MAC_RESOURCE_UNAVAILABLE",
                              "transfer_id": None,
                              "error_details": dict(_RAC_DETAILS)},
            step="006-steering-ack", sender_ep="MASS-A", receiver_ep="ROC")
        step = dict(_submit_rejection_details(error),
                    name="006-steering-ack-transfer", status="FAIL")
        record = type0_target_transfer_terminal(
            _Controller(_Events([])), {"steps": [step]})
        self.assertIsNotNone(record)
        self.assertIsNone(record["transfer_id"])
        self.assertEqual("SUBMIT_REJECTED", record["terminal_source"])
        self.assertEqual("SHORT_DATA", record["procedure"])


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
