"""`service_event_record()`의 `error_details_fields` 범용 경계 감사.

이 field는 Type 0 §10.0 인과 join 때문에 추가됐다. 그러나 이 함수는 **모든**
정상 시나리오의 evidence JSONL을 쓰므로, Type 0가 아닌 run에도 영향을 준다.
그래서 여기서 경계를 못 박는다.

- 기존 field와 그 값이 바뀌지 않는다 (event 종류별 형태 보존)
- §10.0 인과 tuple에 필요한 key만 싣는다 (allowlist)
- scalar와 scalar tuple만 싣는다 — 임의 객체 직렬화 없음
- 항목 수·문자열 길이 상한이 있다
- 민감 key(비밀·자격증명·payload·인증서)는 애초에 `Details`가 막고, 여기서도 새지 않는다
- 필수 원문이 없으면 field 자체를 만들지 않는다 (fail-closed)
"""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

_VDETER_ROOT = Path(__file__).resolve().parents[2]
_REPO_ROOT = _VDETER_ROOT.parent
for _path in (str(_REPO_ROOT), str(_VDETER_ROOT), str(_VDETER_ROOT / "src")):
    if _path not in sys.path:
        sys.path.insert(0, _path)

from apps.endpoint_launcher import service_event_record  # noqa: E402
from vdeter.b210_system.control_plane.scenario_type0 import (  # noqa: E402
    TYPE0_CAUSAL_DETAIL_FIELDS,
)
from vdeter.common.errors import (  # noqa: E402
    DETAILS_MAX_ENTRIES,
    Details,
    ServiceError,
    ServiceErrorCategory,
)
from vdeter.common.events import (  # noqa: E402
    EventSeverity,
    ServiceEvent,
    ServiceEventType,
)
from vdeter.common.identifiers import TransferId  # noqa: E402
from vdeter.common.time import ClockDomain, TimePoint  # noqa: E402

_TP = TimePoint(1_789_128_000_000_000_000, 0, ClockDomain.UTC, "type0-utc")
_TRANSFER = "9f0f5d2c-1e7a-4a1b-9a5e-2d0b7c9a3f11"


def _error_event(**entries):
    error = ServiceError(
        code="MAC_RESOURCE_UNAVAILABLE",
        category=ServiceErrorCategory.RESOURCE,
        message="RAC 후보가 부족합니다",
        details=Details.of(**entries) if entries else Details())
    return ServiceEvent(
        event_id="e-1", event_type=ServiceEventType.ERROR, occurred_at=_TP,
        severity=EventSeverity.ERROR, transfer_id=TransferId(_TRANSFER),
        error=error)


class ExistingShapeTest(unittest.TestCase):
    """기존 소비자가 읽는 field는 그대로다."""

    def test_error_record_keeps_its_existing_fields(self):
        record = service_event_record(_error_event(procedure="SHORT_DATA"),
                                      mono_clock=lambda: 3.5)
        self.assertEqual(3.5, record["t_mono"])
        self.assertEqual("ERROR", record["event_type"])
        self.assertEqual(_TRANSFER, record["transfer_id"])
        self.assertIsNone(record["transfer_state"])
        self.assertEqual("MAC_RESOURCE_UNAVAILABLE", record["error_code"])
        self.assertIsInstance(record["error_details"], str)
        self.assertIn("RAC", record["error_message"])

    def test_non_error_events_gain_nothing(self):
        event = ServiceEvent(
            event_id="e-2", event_type=ServiceEventType.TRANSFER_STATE_CHANGED,
            occurred_at=_TP, severity=EventSeverity.INFO,
            transfer_id=TransferId(_TRANSFER))
        record = service_event_record(event)
        self.assertNotIn("error_details_fields", record)
        self.assertNotIn("error_details", record)
        self.assertNotIn("error_message", record)

    def test_error_without_details_gains_no_field(self):
        record = service_event_record(_error_event())
        self.assertNotIn("error_details_fields", record)

    def test_record_is_json_serialisable_exactly_as_written(self):
        record = service_event_record(_error_event(procedure="SHORT_DATA"))
        self.assertEqual(record, json.loads(json.dumps(record)))


class AllowlistTest(unittest.TestCase):
    """§10.0 인과 tuple에 필요한 key만 싣는다."""

    def test_only_allowlisted_keys_survive(self):
        record = service_event_record(_error_event(
            procedure="SHORT_DATA", slot_function="RAC",
            minimum_candidates=8, selection_interval_source="TYPE0",
            # 인과 tuple과 무관한 진단 key — 옮기지 않는다.
            lock_wait_ns=1234, retry_index=2, queue_depth=7))
        fields = record["error_details_fields"]
        self.assertEqual({"procedure", "slot_function", "minimum_candidates",
                          "selection_interval_source"}, set(fields))
        for name in ("lock_wait_ns", "retry_index", "queue_depth"):
            self.assertNotIn(name, fields)

    def test_the_allowlist_covers_the_error_source_signature(self):
        # verifier가 `derive_error_source`로 쓰는 key가 모두 들어 있어야 한다.
        for name in ("public_error_code", "minimum_candidates",
                     "selection_interval_source", "short_data_limit",
                     "procedure", "slot_function"):
            self.assertIn(name, TYPE0_CAUSAL_DETAIL_FIELDS, name)

    def test_allowlist_is_bounded(self):
        self.assertLessEqual(len(TYPE0_CAUSAL_DETAIL_FIELDS),
                             DETAILS_MAX_ENTRIES)
        self.assertEqual(len(set(TYPE0_CAUSAL_DETAIL_FIELDS)),
                         len(TYPE0_CAUSAL_DETAIL_FIELDS))

    def test_no_allowlisted_key_is_sensitive(self):
        from vdeter.common.errors import (
            FORBIDDEN_DETAIL_KEYS,
            _FORBIDDEN_DETAIL_SUBSTRINGS,
        )

        for name in TYPE0_CAUSAL_DETAIL_FIELDS:
            self.assertNotIn(name, FORBIDDEN_DETAIL_KEYS, name)
            for token in _FORBIDDEN_DETAIL_SUBSTRINGS:
                self.assertNotIn(token, name, name)


class ValueShapeTest(unittest.TestCase):
    """scalar와 scalar tuple만 싣는다."""

    def test_scalars_are_kept_as_is(self):
        record = service_event_record(_error_event(
            procedure="SHORT_DATA", minimum_candidates=8,
            type0_policy_generation=3))
        fields = record["error_details_fields"]
        self.assertEqual("SHORT_DATA", fields["procedure"])
        self.assertEqual(8, fields["minimum_candidates"])
        self.assertEqual(3, fields["type0_policy_generation"])

    def test_tuple_values_become_lists_of_scalars(self):
        # `Details`는 scalar tuple을 허용한다. JSON으로 쓰려면 list여야 한다.
        record = service_event_record(_error_event(
            procedure="SHORT_DATA", slot_function=("RAC", "ASC")))
        self.assertEqual(["RAC", "ASC"],
                         record["error_details_fields"]["slot_function"])

    def test_long_strings_are_bounded(self):
        from vdeter.common.errors import DETAILS_MAX_STRING_BYTES

        record = service_event_record(_error_event(procedure="x" * 200))
        value = record["error_details_fields"]["procedure"]
        self.assertLessEqual(len(value.encode("utf-8")),
                             DETAILS_MAX_STRING_BYTES)

    def test_details_rejects_nested_objects_at_the_source(self):
        """임의 객체는 `Details`가 애초에 거부한다 — 여기서 직렬화하지 않는다."""

        from vdeter.common.exceptions import InvalidValueError

        with self.assertRaises(InvalidValueError):
            Details.of(procedure={"nested": 1})
        with self.assertRaises(InvalidValueError):
            Details.of(procedure=object())

    def test_sensitive_keys_cannot_reach_details_at_all(self):
        from vdeter.common.exceptions import InvalidValueError

        for name in ("private_key", "credential_token", "payload"):
            with self.assertRaises(InvalidValueError, msg=name):
                Details.of(**{name: "x"})


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
