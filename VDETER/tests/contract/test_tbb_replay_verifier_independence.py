"""verifier 최소 독립 검증 — 정상 evidence 1건과 변조·누락 반례.

동결 명세 `three-scenario-rf-delivery-spec.md` `IMPLEMENTATION-FROZEN v1.1.3`
(SHA-256 `5d2784e435097c625be8fb802b42cce8ecac42df566804a5450776a3a9f8a1ce`) §9.

정상 fixture는 **실제 process 경계 gate가 만든 문서**다
(`VDETER/tests/vectors/tbb_replay/process-boundary-evidence.json`,
`test_tbb_replay_process_boundary.py`의 산출물). 손으로 만든 문서가 아니다.

불완전한 반례는 정상 문서의 복사본에서 필수 관찰 기록을 제거해 만든다.
실험 결과로 사용하지 않으며 원본의 성공 표시는 그대로 둔다.

verifier는 어느 경우에도 producer의 `end_to_end_pass`/`exit_code`를 판정 근거로 쓰지 않고
raw evidence에서 재계산한다.
"""

from __future__ import annotations

import copy
import importlib.util
import json
from contextlib import redirect_stdout
from io import StringIO
import sys
import tempfile
import unittest
from pathlib import Path

_VDETER_ROOT = Path(__file__).resolve().parents[2]
_VECTORS = _VDETER_ROOT / "tests" / "vectors" / "tbb_replay"
_GOOD = _VECTORS / "process-boundary-evidence.json"
_MANIFEST = (_VDETER_ROOT / "configs" / "b210_system" / "scenarios"
             / "tbb-replay-received-at" / "corpus" / "manifest.json")


def _load_verifier():
    """verifier를 경로로 불러온다 — `VDETER/tools`는 package가 아니다."""
    path = _VDETER_ROOT / "tools" / "tbb_replay_verify.py"
    spec = importlib.util.spec_from_file_location(
        "tbb_replay_verify_under_test", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


verifier = _load_verifier()


def _expected_corpus():
    manifest = json.loads(_MANIFEST.read_text(encoding="utf-8"))
    return {str(item["corpus_id"]): item["sequence_sha256"]
            for item in manifest["corpora"]}


def _good_document():
    return json.loads(_GOOD.read_text(encoding="utf-8"))


def _incomplete_document():
    """Keep the producer's success claim but omit required observations."""
    document = _good_document()
    for field in ("observation_windows", "active_stabilization", "recovery_safety"):
        del document["run"][field]
    del document["observations"]["rx_admission"][0]["observed_at_monotonic_ns"]
    return document


def _cli_report(*args):
    output = StringIO()
    with redirect_stdout(output):
        code = verifier.main([*args, "--json"])
    return code, json.loads(output.getvalue())


def _verify(document, *, expected_corpus=None):
    return verifier.verify_document(
        document,
        expected_corpus=(_expected_corpus() if expected_corpus is None
                         else expected_corpus))


def _codes(report):
    return ([item["code"] for item in report["invalid"]]
            + [item["code"] for item in report["missing"]])


class GoodEvidenceTest(unittest.TestCase):
    """실제 process 경계 gate가 만든 문서는 통과한다."""

    def test_the_real_process_boundary_evidence_passes(self):
        report = _verify(_good_document())
        self.assertEqual(report["verdict"], "PASS",
                         (report["invalid"], report["missing"]))
        self.assertEqual(report["exit_code"], verifier.EXIT_PASS)
        self.assertEqual(report["invalid"], [])
        self.assertEqual(report["missing"], [])
        self.assertTrue(report["end_to_end_pass"])
        self.assertTrue(report["threshold_entered"])

    def test_software_and_rf_gates_are_reported_separately(self):
        """§9 — RF-off에서 device timestamp 미관찰은 실패가 아니다."""
        report = _verify(_good_document())
        self.assertEqual(report["software_gate"], "PASS")
        self.assertEqual(report["rf_gate"], "DEVICE_TIMESTAMP_NOT_OBSERVED")

    def test_the_fixture_is_the_gate_output_not_a_hand_built_document(self):
        """fixture가 실제 산출물임을 문서 자체로 확인한다."""
        document = _good_document()
        run = document["run"]
        # 실제 실행만 남기는 값들 — 창 watermark, 안정화 기록, 미귀속 RF event.
        self.assertEqual([item["phase"] for item in run["observation_windows"]],
                         ["BASELINE_B", "REPLAY_A", "RECOVERY_B"])
        self.assertTrue(run["active_stabilization"])
        self.assertTrue(run["unattributed_rf_events"],
                        "실제 자동 broadcaster fragment 기록이 없다")


class IncompleteEvidenceTest(unittest.TestCase):
    """A success claim cannot replace missing observations."""

    def test_incomplete_document_is_rejected(self):
        report = _verify(_incomplete_document())
        self.assertEqual(report["verdict"], "EVIDENCE_INCOMPLETE")
        self.assertEqual(report["exit_code"], verifier.EXIT_EVIDENCE_INVALID)
        self.assertNotEqual(report["exit_code"], verifier.EXIT_PASS)

    def test_success_claim_does_not_override_missing_evidence(self):
        """producer의 주장을 신뢰하지 않는다 — 그 문서는 스스로 PASS라고 말한다."""
        document = _incomplete_document()
        self.assertTrue(document["run"]["end_to_end_pass"])
        self.assertEqual(document["run"]["exit_code"], 0)
        self.assertEqual(_verify(document)["verdict"], "EVIDENCE_INCOMPLETE")

    def test_the_missing_items_are_named(self):
        report = _verify(_incomplete_document())
        codes = {item["code"] for item in report["missing"]}
        self.assertIn("RUN_FIELD_ABSENT", codes)
        self.assertIn("ADMISSION_OBSERVED_AT_ABSENT", codes)
        absent = {item.get("field") for item in report["missing"]}
        self.assertIn("observation_windows", absent)
        self.assertIn("active_stabilization", absent)
        self.assertIn("recovery_safety", absent)

    def test_spec_metadata_is_not_a_verification_input(self):
        document = _good_document()
        baseline = _verify(copy.deepcopy(document))
        absent = copy.deepcopy(document)
        absent.pop("spec_sha256", None)
        forged = copy.deepcopy(document)
        forged["spec_sha256"] = "0" * 64
        self.assertEqual(baseline, _verify(absent))
        self.assertEqual(baseline, _verify(forged))


class TamperedEvidenceTest(unittest.TestCase):
    """변조·누락 반례. 하나라도 통과하면 verifier가 acceptance를 보증하지 못한다."""

    def _tampered(self, mutate):
        document = _good_document()
        mutate(document)
        return _verify(document)

    # --- 1. 관측기 선언 누락 -------------------------------------------------
    def test_a_missing_broadcaster_observer_declaration_is_rejected(self):
        def mutate(document):
            document["run"]["quiescence_observation"][
                "broadcaster_tx_observer_declared"] = False
        report = self._tampered(mutate)
        self.assertEqual(report["verdict"], "EVIDENCE_INVALID")
        self.assertIn("BROADCASTER_OBSERVER_NOT_DECLARED", _codes(report))

    def test_a_quiescence_violation_recorded_is_rejected(self):
        def mutate(document):
            document["run"]["quiescence_observation"][
                "violating_events_in_window"] = [
                    {"event": "SCENARIO_TBB_BROADCASTER_TX"}]
        report = self._tampered(mutate)
        self.assertEqual(report["verdict"], "EVIDENCE_INVALID")
        self.assertIn("QUIESCENCE_VIOLATION_RECORDED", _codes(report))

    # --- 2. admission watermark 이전 event -----------------------------------
    def test_an_admission_before_the_window_is_rejected(self):
        def mutate(document):
            entry = document["observations"]["rx_admission"][0]
            window = next(item for item in document["run"]["observation_windows"]
                          if item["phase"] == entry["phase"])
            entry["observed_at_monotonic_ns"] = (
                int(window["watermark_monotonic_ns"]) - 1)
        report = self._tampered(mutate)
        self.assertEqual(report["verdict"], "EVIDENCE_INVALID")
        self.assertIn("ADMISSION_BEFORE_WINDOW", _codes(report))

    def test_an_admission_without_a_window_is_rejected(self):
        def mutate(document):
            document["run"]["observation_windows"] = [
                item for item in document["run"]["observation_windows"]
                if item["phase"] != "RECOVERY_B"]
        report = self._tampered(mutate)
        self.assertEqual(report["verdict"], "EVIDENCE_INVALID")
        self.assertIn("ADMISSION_WITHOUT_WINDOW", _codes(report))

    # --- 2b. §6.5 received_at 엄격 증가 -------------------------------------
    def _set_received_at(self, document, label, value):
        entry = next(item for item in document["run"]["active_stabilization"]
                     if item["label"] == label)
        entry["received_at_utc_ns"] = value

    def _received_at(self, document, label):
        return next(item["received_at_utc_ns"]
                    for item in document["run"]["active_stabilization"]
                    if item["label"] == label)

    def test_the_real_evidence_is_strictly_increasing(self):
        document = _good_document()
        values = [self._received_at(document, label)
                  for label in verifier.RECEIVED_AT_ORDER]
        self.assertEqual(values, sorted(set(values)))
        self.assertNotIn("RECEIVED_AT_ORDER_INVALID", _codes(_verify(document)))

    def test_a_tied_received_at_is_rejected(self):
        def mutate(document):
            self._set_received_at(document, "AFTER_REPLAY",
                                  self._received_at(document, "BASELINE_B"))
        report = self._tampered(mutate)
        self.assertEqual(report["verdict"], "EVIDENCE_INVALID")
        self.assertEqual(report["exit_code"], verifier.EXIT_EVIDENCE_INVALID)
        self.assertIn("RECEIVED_AT_ORDER_INVALID", _codes(report))

    def test_a_reversed_received_at_is_rejected(self):
        def mutate(document):
            self._set_received_at(document, "AFTER_RECOVERY",
                                  self._received_at(document, "AFTER_REPLAY") - 1)
        report = self._tampered(mutate)
        self.assertEqual(report["verdict"], "EVIDENCE_INVALID")
        self.assertIn("RECEIVED_AT_ORDER_INVALID", _codes(report))

    def test_a_missing_received_at_on_a_stable_activation_is_rejected(self):
        def mutate(document):
            self._set_received_at(document, "BASELINE_B", None)
        report = self._tampered(mutate)
        self.assertEqual(report["verdict"], "EVIDENCE_INVALID")
        self.assertIn("RECEIVED_AT_ORDER_INVALID", _codes(report))

    def test_the_order_is_compared_across_a_missing_activation(self):
        """중간 label이 빠져도 남은 것끼리 비교한다 — A 뒤 recovery B가 A보다 이르면 거부."""
        def mutate(document):
            stabilization = document["run"]["active_stabilization"]
            auto_a = self._received_at(document, "AUTO_A")
            document["run"]["active_stabilization"] = [
                item for item in stabilization
                if item["label"] in ("AUTO_A", "AFTER_RECOVERY")]
            self._set_received_at(document, "AFTER_RECOVERY", auto_a)
        report = self._tampered(mutate)
        self.assertIn("RECEIVED_AT_ORDER_INVALID", _codes(report))

    # --- 3. sequence digest 불일치 ------------------------------------------
    def test_a_wire_digest_mismatch_is_rejected(self):
        def mutate(document):
            document["observations"]["wire_digest"][0]["sequence_sha256"] = (
                "de" * 32)
        report = self._tampered(mutate)
        self.assertEqual(report["verdict"], "EVIDENCE_INVALID")
        self.assertIn("WIRE_DIGEST_MISMATCH", _codes(report))

    def test_an_admission_digest_mismatch_is_rejected(self):
        def mutate(document):
            document["observations"]["rx_admission"][0]["sequence_sha256"] = (
                "ad" * 32)
        report = self._tampered(mutate)
        self.assertEqual(report["verdict"], "EVIDENCE_INVALID")
        self.assertIn("ADMISSION_DIGEST_MISMATCH", _codes(report))

    # --- 4. fragment 4개 미완 ------------------------------------------------
    def test_fewer_than_four_fragment_terminals_is_rejected(self):
        def mutate(document):
            entry = document["observations"]["phy_terminal"][0]
            entry["fragments"] = entry["fragments"][:3]
            entry["fragment_count"] = 3
        report = self._tampered(mutate)
        self.assertEqual(report["verdict"], "EVIDENCE_INVALID")
        self.assertTrue(_codes(report), "미완 fragment를 통과시켰다")

    # --- 5. active 전환 누락 -------------------------------------------------
    def test_a_missing_active_transition_state_is_not_a_pass(self):
        def mutate(document):
            document["run"]["states"] = [
                item for item in document["run"]["states"]
                if item != "A_ACTIVE_AFTER_REPLAY"]
        report = self._tampered(mutate)
        self.assertNotEqual(report["verdict"], "PASS")
        self.assertFalse(report["end_to_end_pass"])

    def test_an_active_transition_without_verified_reception_is_rejected(self):
        def mutate(document):
            document["run"]["states"] = [
                item for item in document["run"]["states"]
                if item != "REPLAY_A_VERIFIED_RECEIVED"]
        report = self._tampered(mutate)
        self.assertEqual(report["verdict"], "EVIDENCE_INVALID")
        self.assertIn("EFFECT_WITHOUT_VERIFIED_RECEPTION", _codes(report))

    # --- 6. recovery 누락 ----------------------------------------------------
    def test_a_missing_recovery_is_not_a_pass(self):
        def mutate(document):
            for state in ("RECOVERY_B_TX", "RECOVERY_B_VERIFIED_RECEIVED",
                          "B_ACTIVE_AFTER_RECOVERY"):
                document["run"]["states"].remove(state)
        report = self._tampered(mutate)
        self.assertNotEqual(report["verdict"], "PASS")
        self.assertFalse(report["end_to_end_pass"])

    # --- 7. cleanup 누락 -----------------------------------------------------
    def test_a_missing_cleanup_is_not_a_pass(self):
        def mutate(document):
            document["run"]["states"].remove("CLEANUP")
        report = self._tampered(mutate)
        self.assertNotEqual(report["verdict"], "PASS")
        self.assertFalse(report["end_to_end_pass"])

    def test_activity_after_cleanup_is_rejected(self):
        def mutate(document):
            states = document["run"]["states"]
            states.insert(states.index("CLEANUP") + 1, "RECOVERY_B_TX")
        report = self._tampered(mutate)
        self.assertEqual(report["verdict"], "EVIDENCE_INVALID")
        self.assertIn("ACTIVITY_AFTER_CLEANUP", _codes(report))

    # --- 8. corpus digest가 신뢰 기대값과 다름 ------------------------------
    def test_a_document_expected_digest_outside_the_trusted_set_is_rejected(self):
        """문서가 자기 기대값을 정하는 동어반복을 막는다."""
        document = _good_document()
        document["expected_digests"]["A"] = "ff" * 32
        for entry in document["observations"]["wire_digest"]:
            if entry["phase"] == "REPLAY_A":
                entry["sequence_sha256"] = "ff" * 32
        for entry in document["observations"]["rx_admission"]:
            if entry["phase"] == "REPLAY_A":
                entry["sequence_sha256"] = "ff" * 32
        report = _verify(document)
        self.assertEqual(report["verdict"], "EVIDENCE_INVALID")
        self.assertIn("EXPECTED_DIGEST_NOT_TRUSTED", _codes(report))

    def test_missing_expected_digests_is_incomplete(self):
        def mutate(document):
            document["expected_digests"] = {}
        report = self._tampered(mutate)
        self.assertEqual(report["verdict"], "EVIDENCE_INCOMPLETE")
        self.assertIn("EXPECTED_DIGESTS_MISSING", _codes(report))

    # --- 9. stale snapshot ---------------------------------------------------
    def test_a_stabilization_timeout_is_rejected(self):
        def mutate(document):
            document["run"]["active_stabilization"][0]["outcome"] = (
                "STABILIZATION_TIMEOUT")
        report = self._tampered(mutate)
        self.assertEqual(report["verdict"], "EVIDENCE_INVALID")
        self.assertIn("ACTIVE_STABILIZATION_NOT_STABLE", _codes(report))

    def test_an_active_state_without_stabilization_is_rejected(self):
        def mutate(document):
            document["run"]["active_stabilization"] = []
        report = self._tampered(mutate)
        self.assertEqual(report["verdict"], "EVIDENCE_INVALID")
        self.assertIn("ACTIVE_STATE_WITHOUT_STABILIZATION", _codes(report))

    # --- 10. producer 주장 불신 ---------------------------------------------
    def test_a_claimed_pass_with_a_reason_code_is_recomputed(self):
        def mutate(document):
            document["run"]["reason_code"] = "PARTIAL_TX_FAILED"
            document["run"]["end_to_end_pass"] = True
            document["run"]["exit_code"] = 0
        report = self._tampered(mutate)
        self.assertNotEqual(report["verdict"], "PASS")
        self.assertFalse(report["end_to_end_pass"])
        self.assertIn("END_TO_END_PASS_INCONSISTENT", _codes(report))

    def test_an_unsafe_recovery_transmission_is_rejected(self):
        def mutate(document):
            document["run"]["recovery_safety"] = {
                "safe": False, "reason_code": "REPLAY_PENDING_FRAGMENTS"}
        report = self._tampered(mutate)
        self.assertEqual(report["verdict"], "EVIDENCE_INVALID")
        self.assertIn("RECOVERY_TX_WHILE_UNSAFE", _codes(report))

    def test_an_unobserved_hardware_timestamp_stays_null(self):
        """관찰하지 못한 device timestamp를 값으로 채우면 거부한다."""
        def mutate(document):
            for entry in document["observations"]["phy_terminal"]:
                for fragment in entry["fragments"]:
                    fragment["timestamp_source"] = "NOT_OBSERVED"
                    fragment["device_hardware_tx_timestamp_ns"] = 1_234
        report = self._tampered(mutate)
        self.assertEqual(report["verdict"], "EVIDENCE_INVALID")
        self.assertTrue(_codes(report), "NOT_OBSERVED에 값을 실은 문서를 통과시켰다")


class VerifierCliTest(unittest.TestCase):
    """CLI가 같은 판정을 내고 exit code를 그대로 쓴다."""

    def test_the_good_fixture_passes_the_document_checks_with_the_trusted_manifest(self):
        with open(_MANIFEST, "r", encoding="utf-8") as handle:
            manifest = json.load(handle)
        expected = {item["corpus_id"]: item["sequence_sha256"] for item in manifest["corpora"]}
        report = verifier.verify_path(str(_GOOD), expected_corpus=expected)
        self.assertEqual(report["exit_code"], verifier.EXIT_PASS, report)

    def test_the_cli_requires_the_preserved_signer_certificate(self):
        """archive corpus에는 공개 signer certificate가 없다 — signer를 독립 검증할 수 없으면
        문서가 맞아도 통과시키지 않는다 (live root·고정 승인값으로 대신하지 않는다)."""
        code, report = _cli_report("--evidence", str(_GOOD),
                                   "--corpus-manifest", str(_MANIFEST))
        self.assertEqual(code, verifier.EXIT_EVIDENCE_INVALID)
        self.assertEqual(["RUNTIME_CORPUS_SIGNER_CERTIFICATE_MISSING"],
                         _codes(report))

    def test_the_cli_reports_incomplete_evidence(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "incomplete.json"
            path.write_text(json.dumps(_incomplete_document()), encoding="utf-8")
            code, report = _cli_report("--evidence", str(path))
        self.assertEqual(code, verifier.EXIT_EVIDENCE_INVALID)
        self.assertEqual(report["verdict"], "EVIDENCE_INCOMPLETE")
        self.assertIn("RUN_FIELD_ABSENT", _codes(report))
        self.assertIn("ADMISSION_OBSERVED_AT_ABSENT", _codes(report))

    def test_a_missing_evidence_file_is_invalid_not_a_pass(self):
        with tempfile.TemporaryDirectory() as root:
            code, report = _cli_report("--run-root", root)
        self.assertEqual(code, verifier.EXIT_EVIDENCE_INVALID)
        self.assertIn("EVIDENCE_FILE_MISSING", _codes(report))

    def test_the_cli_exit_codes_are_the_four_frozen_values(self):
        self.assertEqual(
            sorted({verifier.EXIT_PASS, verifier.EXIT_NON_PASS,
                    verifier.EXIT_EVIDENCE_INVALID,
                    verifier.EXIT_THRESHOLD_NOT_ENTERED}),
            [0, 1, 2, 3])


if __name__ == "__main__":
    unittest.main()
