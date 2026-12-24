"""§10.0 인과 귀속을 실제 경계 전 구간에서 한 번에 통과시킨다.

    production MAC 구조적 거부
    -> to_service_error 공개 projection
    -> 실제 ServiceEvent(TRANSFER_STATE_CHANGED, FAILED)
    -> service_event_record JSONL
    -> workload collector
    -> independent verifier raw 재계산

층별로 수동 객체를 만들어 통과시키면 층 사이의 공백이 보이지 않는다.
정식 run 2가 정확히 그 공백에서 실패했다 — MAC은 옳은 오류를 냈고 판정식도 옳았는데
공개 `Details`가 비어 있어 tuple이 판정부에 도달하지 못했다.

부정 대조 (전부 거부돼야 한다):

- 먼저 등장한 **다른 transfer**의 동일 오류
- 올바른 transfer ID지만 **다른 workload step**
- **sender/receiver가 다른** 방향
- 필수 causal field **하나 누락**
- transfer state가 **FAILED가 아님**
- policy generation이 **snapshot과 다름**
- 단순 `ERROR` event만 있고 FAILED terminal **없음**
- producer artifact만 올바르고 **raw JSONL이 틀림**
- raw JSONL은 올바르고 **producer artifact가 변조됨**
"""

from __future__ import annotations

import importlib.util
import json
import sys
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

_VDETER_ROOT = Path(__file__).resolve().parents[2]
_REPO_ROOT = _VDETER_ROOT.parent
for _path in (str(_REPO_ROOT), str(_VDETER_ROOT), str(_VDETER_ROOT / "src")):
    if _path not in sys.path:
        sys.path.insert(0, _path)

from apps.mass_roc_workload_controller import (  # noqa: E402
    type0_target_transfer_terminal,
)
from apps.type0_mac_scenario_controller import (  # noqa: E402
    REQUIRED_ERROR_SOURCE,
    TARGET_ERROR_CODE,
    TARGET_SLOT_FUNCTION,
    TARGET_TRANSPORT,
)
from tests.contract.test_type0_causal_public_evidence import (  # noqa: E402
    capture_production_refusal,
)
from vdeter.common.contracts.service import TransferState  # noqa: E402
from vdeter.common.events import (  # noqa: E402
    EventSeverity,
    ServiceEvent,
    ServiceEventType,
)
from vdeter.common.identifiers import TransferId  # noqa: E402
from vdeter.common.time import ClockDomain, TimePoint  # noqa: E402
from vdeter.runtime.projection import to_service_error  # noqa: E402

_LAUNCHER_PATH = _VDETER_ROOT / "apps" / "endpoint_launcher.py"
_VERIFY_PATH = _VDETER_ROOT / "tools" / "type0_mac_verify.py"

TARGET_STEP = "006-steering-ack-transfer"
TRACE_STEP = "006-steering-ack"


def _utc(nanoseconds):
    """공개 event의 UTC 시각 하나 (계약 그대로)."""
    return TimePoint(seconds=nanoseconds // 1_000_000_000,
                     nanoseconds=nanoseconds % 1_000_000_000,
                     clock_domain=ClockDomain.UTC,
                     clock_id="pipeline-test-utc")


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


class _EventLogDouble:
    """workload가 이미 쓰는 `EventLog`의 읽기 표면만 흉내낸다.

    새 recorder를 만들지 않는다 — collector가 읽는 두 속성(`poll()`·`records`)만
    갖고, 내용은 **production `service_event_record()`가 만든 JSONL 줄**이다.
    """

    def __init__(self, rows):
        self.records = {"MASS-A": list(rows)}

    def poll(self):
        return None


class _ControllerDouble:
    def __init__(self, rows):
        self._events = _EventLogDouble(rows)


class FullPipelineTest(unittest.TestCase):
    """한 시험에서 MAC 거부부터 verifier 재계산까지 끝까지 간다."""

    @classmethod
    def setUpClass(cls):
        cls.launcher = _load("endpoint_launcher_for_pipeline", _LAUNCHER_PATH)
        cls.verify = _load("type0_mac_verify_for_pipeline", _VERIFY_PATH)

    # --- 단계 1~4: production 거부 -> 공개 projection -> ServiceEvent -> JSONL

    def pipeline_rows(self, *, selection_interval=1, short_data_limit=4,
                      transfer_state=TransferState.FAILED):
        """production 오류 하나를 실제 공개 JSONL 줄로 만든다."""
        transfer_id, error = capture_production_refusal(
            self, selection_interval=selection_interval,
            short_data_limit=short_data_limit)
        public = to_service_error(error)
        event = ServiceEvent(
            event_id="pipeline-event-1",
            event_type=ServiceEventType.TRANSFER_STATE_CHANGED,
            occurred_at=_utc(1_700_000_000_000_000_000),
            severity=EventSeverity.ERROR,
            transfer_id=TransferId(transfer_id),
            transfer_state=transfer_state,
            error=public,
        )
        record = self.launcher.service_event_record(event)
        return transfer_id, error, public, record

    def step_record(self, transfer_id, *, name=TARGET_STEP,
                    sender="MASS-A", receiver="ROC", state="FAILED"):
        return {"name": name, "status": "FAIL", "state": state,
                "transfer_id": transfer_id, "sender_ep": sender,
                "receiver_ep": receiver, "trace_step": TRACE_STEP,
                "received_checks": None}

    def collect(self, transfer_id, rows, *, step=None):
        result = {"steps": [step or self.step_record(transfer_id)]}
        return type0_target_transfer_terminal(_ControllerDouble(rows), result)

    # --- 양성 대조 ---------------------------------------------------------

    def test_the_whole_pipeline_yields_target_effect_observed(self):
        transfer_id, _error, _public, record = self.pipeline_rows()
        # 1) 공개 JSONL 줄이 인과 field를 싣는다.
        fields = record.get("error_details_fields")
        self.assertIsInstance(fields, dict)
        self.assertEqual(TARGET_ERROR_CODE, fields.get("public_error_code"))
        self.assertEqual(TARGET_TRANSPORT, fields.get("procedure"))
        self.assertEqual(TARGET_SLOT_FUNCTION, fields.get("slot_function"))
        self.assertIsNotNone(fields.get("physical_channel"))
        self.assertEqual("TRANSFER_STATE_CHANGED", record.get("event_type"))
        self.assertEqual("FAILED", record.get("transfer_state"))

        # 2) collector가 그 줄로 terminal projection을 만든다.
        terminal = self.collect(transfer_id, [record])
        self.assertIsNotNone(terminal, "collector가 terminal을 만들지 못했다")
        self.assertEqual("MASS-A -> ROC", terminal["direction"])
        self.assertEqual(TARGET_STEP, terminal["workload_step"])
        self.assertEqual(transfer_id, terminal["transfer_id"])

        # 3) verifier가 공개 JSONL에서 같은 tuple을 독립 재구성한다.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            directory = root / "evidence" / "service_events"
            directory.mkdir(parents=True)
            (directory / "MASS-A.jsonl").write_text(
                json.dumps(record) + "\n", encoding="utf-8")
            rebuilt = self.verify.public_causal_tuple(root, transfer_id)
        self.assertIsNotNone(rebuilt, "verifier가 재구성하지 못했다")
        self.assertEqual(REQUIRED_ERROR_SOURCE["si1-limit4"],
                         self.verify.derive_error_source(rebuilt))

        # 4) recheck가 OBSERVED로 판정한다.
        document = {"type0_policy_generation_after":
                    terminal["type0_policy_generation"]}
        self.assertEqual(
            "TARGET_EFFECT_OBSERVED",
            self.verify._recheck_target_effect("si1-limit4", terminal,
                                               document))

    def test_the_short_data_limit_variant_also_completes(self):
        transfer_id, _error, _public, record = self.pipeline_rows(
            selection_interval=0, short_data_limit=0)
        terminal = self.collect(transfer_id, [record])
        self.assertIsNotNone(terminal)
        document = {"type0_policy_generation_after":
                    terminal["type0_policy_generation"]}
        self.assertEqual(
            "TARGET_EFFECT_OBSERVED",
            self.verify._recheck_target_effect("si0-limit0", terminal,
                                               document))

    # --- 부정 대조 ---------------------------------------------------------

    def test_an_earlier_error_on_a_different_transfer_is_ignored(self):
        transfer_id, _error, _public, record = self.pipeline_rows()
        decoy = dict(record, transfer_id="decoy-0000")
        # decoy가 **먼저** 등장한다.
        terminal = self.collect(transfer_id, [decoy, record])
        self.assertIsNotNone(terminal)
        self.assertEqual(transfer_id, terminal["transfer_id"])
        # decoy만 있으면 terminal을 만들지 못한다.
        self.assertIsNone(self.collect(transfer_id, [decoy]))

    def test_a_different_workload_step_is_refused(self):
        """다른 step은 **collector에서** 거부된다 (더 이른 fail-closed).

        collector는 `006-steering-ack-transfer` step만 찾는다. 다른 step이면
        terminal 자체를 만들지 않으므로 recheck 단계까지 가지 않는다.
        """
        transfer_id, _error, _public, record = self.pipeline_rows()
        step = self.step_record(transfer_id, name="006-steering-transfer")
        self.assertIsNone(self.collect(transfer_id, [record], step=step))
        # recheck 층에서도 같은 결론이 나온다 (두 층 모두 막는다).
        terminal = self.collect(transfer_id, [record])
        mislabeled = dict(terminal, workload_step="006-steering-transfer")
        document = {"type0_policy_generation_after":
                    terminal["type0_policy_generation"]}
        self.assertEqual(
            "INCONCLUSIVE",
            self.verify._recheck_target_effect("si1-limit4", mislabeled,
                                               document))

    def test_a_different_direction_is_refused(self):
        transfer_id, _error, _public, record = self.pipeline_rows()
        step = self.step_record(transfer_id, sender="ROC", receiver="MASS-A")
        terminal = self.collect(transfer_id, [record], step=step)
        self.assertIsNotNone(terminal)
        self.assertEqual("ROC -> MASS-A", terminal["direction"])
        document = {"type0_policy_generation_after":
                    terminal["type0_policy_generation"]}
        self.assertEqual(
            "INCONCLUSIVE",
            self.verify._recheck_target_effect("si1-limit4", terminal,
                                               document))

    def test_a_missing_direction_is_fail_closed_at_the_collector(self):
        transfer_id, _error, _public, record = self.pipeline_rows()
        for field in ("sender_ep", "receiver_ep", "name"):
            with self.subTest(field=field):
                step = self.step_record(transfer_id)
                step.pop(field)
                self.assertIsNone(self.collect(transfer_id, [record],
                                               step=step))

    def test_a_missing_causal_field_is_refused(self):
        transfer_id, _error, _public, record = self.pipeline_rows()
        for dropped in ("procedure", "slot_function",
                        "type0_policy_generation"):
            with self.subTest(dropped=dropped):
                fields = dict(record["error_details_fields"])
                fields.pop(dropped)
                broken = dict(record, error_details_fields=fields)
                terminal = self.collect(transfer_id, [broken])
                self.assertIsNotNone(terminal)
                document = {"type0_policy_generation_after": 1}
                self.assertIn(
                    self.verify._recheck_target_effect(
                        "si1-limit4", terminal, document),
                    ("INCONCLUSIVE", "NOT_OBSERVED"))

    def test_a_non_failed_transfer_state_is_not_a_terminal(self):
        transfer_id, _error, _public, record = self.pipeline_rows(
            transfer_state=TransferState.QUEUED)
        self.assertEqual("QUEUED", record.get("transfer_state"))
        self.assertIsNone(self.collect(transfer_id, [record]))

    def test_a_plain_error_event_without_failed_terminal_is_refused(self):
        transfer_id, _error, _public, record = self.pipeline_rows()
        loose = dict(record, event_type="ERROR", transfer_state=None)
        self.assertIsNone(self.collect(transfer_id, [loose]))

    def test_a_policy_generation_mismatch_is_refused(self):
        transfer_id, _error, _public, record = self.pipeline_rows()
        terminal = self.collect(transfer_id, [record])
        document = {"type0_policy_generation_after":
                    (terminal["type0_policy_generation"] or 0) + 1}
        self.assertEqual(
            "INCONCLUSIVE",
            self.verify._recheck_target_effect("si1-limit4", terminal,
                                               document))

    def test_a_correct_producer_artifact_with_wrong_raw_jsonl_is_refused(self):
        transfer_id, _error, _public, record = self.pipeline_rows()
        terminal = self.collect(transfer_id, [record])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            directory = root / "evidence" / "service_events"
            directory.mkdir(parents=True)
            broken = dict(record, error_details_fields={})
            (directory / "MASS-A.jsonl").write_text(
                json.dumps(broken) + "\n", encoding="utf-8")
            self.assertIsNone(
                self.verify.public_causal_tuple(root, transfer_id),
                "raw JSONL이 비었는데 producer artifact만으로 통과했다")
        self.assertIsNotNone(terminal)

    def test_a_tampered_producer_artifact_disagrees_with_raw_jsonl(self):
        transfer_id, _error, _public, record = self.pipeline_rows()
        terminal = self.collect(transfer_id, [record])
        tampered = dict(terminal, procedure="DATA_SESSION")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            directory = root / "evidence" / "service_events"
            directory.mkdir(parents=True)
            (directory / "MASS-A.jsonl").write_text(
                json.dumps(record) + "\n", encoding="utf-8")
            rebuilt = self.verify.public_causal_tuple(root, transfer_id)
        self.assertIsNotNone(rebuilt)
        disagreed = [name for name in self.verify.PUBLIC_CAUSAL_TUPLE_FIELDS
                     if tampered.get(name) != rebuilt.get(name)]
        self.assertIn("procedure", disagreed,
                      "변조된 producer artifact가 raw와 같다고 판정됐다")


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
