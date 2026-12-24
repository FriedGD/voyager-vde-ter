"""B1 — production 거부에서 나온 실제 artifact로 `verify_run()`까지 통과한다.

층별 helper를 각각 호출해 통과시키면 층 사이 결속이 보이지 않는다. 여기서는
**공개 verifier entry point** `verify_run()` 하나만 호출하고, 그 입력이 되는
run tree의 표적 인과 원문을 production 산출물로 채운다.

    production MAC 구조적 거부 (mac/access.py · mac/coordinator.py)
    -> to_service_error 공개 projection
    -> 실제 ServiceEvent(TRANSFER_STATE_CHANGED, FAILED)
    -> production service_event_record() JSONL
    -> workload-trace submit/terminal 원문 + raw 006 result step
    -> producer terminal projection + verdict
    -> verify_run() 독립 재계산

tree·lifecycle·cleanup·binding evidence는 기존
`test_type0_mac_verifier_independence._Tree`를 그대로 재사용한다 (새 builder·
harness를 만들지 않는다). 바꾸는 것은 **표적 인과 원문을 production이 만든 값으로
제자리 교체**하는 것뿐이다. 제자리여야 `events.jsonl`·`verdict.json`·
공개 JSONL이 같은 값을 말한다.

부정 대조 (전부 exit 0 금지):

  a. plain `ERROR` event만 존재
  b. workload trace transfer ID 불일치
  c. policy generation 불일치
  d. producer artifact만 변조
"""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

_VDETER_ROOT = Path(__file__).resolve().parents[2]
_REPO_ROOT = _VDETER_ROOT.parent
for _path in (str(_REPO_ROOT), str(_VDETER_ROOT), str(_VDETER_ROOT / "src")):
    if _path not in sys.path:
        sys.path.insert(0, _path)

import importlib.util  # noqa: E402

from tests.contract import test_type0_mac_verifier_independence as base  # noqa: E402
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

verify = base.verify
_Tree = base._Tree

#: run 단위 verifier는 corpus를 exit code로 쓰지 않는다 — `verify_run_corpus`의
#: finding은 "corpus" dimension이고 §7 exit 표의 네 dimension 집합에 없다
#: (bundle 판정이 그 책임을 진다). 기존 fixture도 manifest를 쓰지 않으므로
#: 이 한 code만 허용한다. 다른 code는 하나도 허용하지 않는다.
_TOLERATED = {"RUNTIME_CORPUS_MANIFEST_MISSING"}


def _launcher():
    """production `service_event_record()`를 쓰기 위한 launcher module."""
    path = _VDETER_ROOT / "apps" / "endpoint_launcher.py"
    spec = importlib.util.spec_from_file_location(
        "endpoint_launcher_for_verify_run_e2e", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


_LAUNCHER = _launcher()


def _utc(nanoseconds):
    return TimePoint(seconds=nanoseconds // 1_000_000_000,
                     nanoseconds=nanoseconds % 1_000_000_000,
                     clock_domain=ClockDomain.UTC,
                     clock_id="verify-run-e2e-utc")


class _ProductionTree(_Tree):
    """`_Tree`의 표적 인과 원문만 production 산출물로 제자리 교체한 tree.

    lifecycle·cleanup·binding evidence는 부모가 만든 것을 쓴다.
    """

    def __init__(self, root, *, test, selection_interval=1, short_data_limit=4,
                 submitted_ns=10_000_000_000, terminal_ns=10_002_000_000):
        #: production MAC 거부 하나와 그 공개 JSONL 줄을 먼저 만든다.
        transfer_id, error = capture_production_refusal(
            test, selection_interval=selection_interval,
            short_data_limit=short_data_limit)
        event = ServiceEvent(
            event_id="verify-run-e2e-1",
            event_type=ServiceEventType.TRANSFER_STATE_CHANGED,
            occurred_at=_utc(1_700_000_000_000_000_000),
            severity=EventSeverity.ERROR,
            transfer_id=TransferId(transfer_id),
            transfer_state=TransferState.FAILED,
            error=to_service_error(error))
        self.production_transfer_id = transfer_id
        self.production_error = error
        self.production_record = _LAUNCHER.service_event_record(event)
        self.submitted_ns = submitted_ns
        self.terminal_ns = terminal_ns
        super().__init__(root, variant_id="si1-limit4")
        self._install_production_target()

    @property
    def production_fields(self) -> dict:
        return dict(self.production_record["error_details_fields"])

    def _install_production_target(self) -> None:
        """표적 body를 **제자리에서** production 값으로 바꾼다.

        `_Tree._verdict()`는 같은 dict 객체를 `target_transfer_terminal`로
        싣고 `raw_trace_rows()`·`public_service_rows()`도 이 body에서 파생된다.
        따라서 제자리 교체 하나로 세 원문이 동시에 production 값을 말한다.
        새 dict를 돌려주면 `events.jsonl`만 옛 값으로 남아 갈라진다.
        """

        target = self.target_body()
        fields = self.production_fields
        target.update(
            transfer_id=self.production_transfer_id,
            procedure=fields["procedure"],
            slot_function=fields["slot_function"],
            physical_channel=fields["physical_channel"],
            public_error_code=fields["public_error_code"],
            type0_policy_generation=fields["type0_policy_generation"],
            error_details=fields,
            submitted_at_monotonic_ns=self.submitted_ns,
            terminal_at_monotonic_ns=self.terminal_ns)
        # raw 006 result step의 transfer ID는 값 복사였으므로 같이 맞춘다.
        for step in self.verdict["sc_vde_006"]["steps"]:
            if step.get("name") == verify.TARGET_WORKLOAD_STEP:
                step["transfer_id"] = self.production_transfer_id

    def public_service_rows(self) -> list:
        """production `service_event_record()`가 만든 줄을 그대로 쓴다."""
        return [dict(self.production_record)]


class VerifyRunEndToEndTest(unittest.TestCase):
    """공개 entry point `verify_run()` 하나만 호출한다."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def tree(self, **kwargs):
        return _ProductionTree(self.root, test=self, **kwargs)

    def run_verify(self, tree, **write):
        return verify.verify_run(tree.write(**write))

    def codes(self, result):
        return [item["code"] for item in result["findings"]]

    # ------------------------------------------------------------ 양성

    def test_production_artifacts_pass_verify_run(self):
        tree = self.tree()
        result = self.run_verify(tree)
        self.assertEqual(verify.EXIT_OK, result["exit_code"],
                         f"findings={self.codes(result)}")
        self.assertEqual([], [code for code in self.codes(result)
                              if code not in _TOLERATED])
        self.assertEqual("TARGET_EFFECT_OBSERVED",
                         result["classification"]["target_effect"])
        # 판정 근거가 실제 production 값이었음을 못 박는다.
        fields = tree.production_fields
        self.assertEqual(verify.TARGET_ERROR_CODE,
                         fields["public_error_code"])
        self.assertEqual(verify.REQUIRED_ERROR_SOURCE["si1-limit4"],
                         verify.derive_error_source(fields))
        self.assertEqual("STRUCTURAL_RAC_CAPACITY",
                         fields["resource_unavailable_reason"])
        self.assertEqual("TERMINAL", fields["retry_disposition"])

    # ------------------------------------------------------- 부정 대조 a

    def test_a_plain_error_event_only_is_refused(self):
        tree = self.tree()
        legacy = dict(tree.production_record, event_type="ERROR",
                      transfer_state=None)
        tree.public_service_rows = lambda: [legacy]
        result = self.run_verify(tree)
        self.assertNotEqual(verify.EXIT_OK, result["exit_code"])
        self.assertIn("PUBLIC_CAUSAL_TUPLE_UNAVAILABLE", self.codes(result))

    # ------------------------------------------------------- 부정 대조 b

    def test_a_trace_transfer_id_mismatch_is_refused(self):
        tree = self.tree()
        mismatched = [dict(row, transfer_id="not-the-target")
                      for row in tree.raw_trace_rows()]
        tree.raw_trace_rows = lambda: mismatched
        result = self.run_verify(tree)
        self.assertNotEqual(verify.EXIT_OK, result["exit_code"])
        self.assertIn("TARGET_TERMINAL_DISAGREES_WITH_RAW_EVIDENCE",
                      self.codes(result))

    # ------------------------------------------------------- 부정 대조 c

    def test_a_policy_generation_mismatch_is_refused(self):
        tree = self.tree()
        tree.document["type0_policy_generation_after"] = 99
        result = self.run_verify(tree)
        self.assertNotEqual(verify.EXIT_OK, result["exit_code"])

    # ------------------------------------------------------- 부정 대조 d

    def test_a_tampered_producer_artifact_is_refused(self):
        tree = self.tree()
        target = tree.verdict["target_transfer_terminal"]
        tree.verdict["target_transfer_terminal"] = dict(
            target, procedure="DATA_SESSION")
        result = self.run_verify(tree)
        self.assertNotEqual(verify.EXIT_OK, result["exit_code"])


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
