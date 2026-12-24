"""raw SC-VDE-006 결과와 attack scenario verdict는 분리돼 있다.

정식 run 2에서 `sc_vde_006.status = FAIL`("ROC가 006-steering ACK
DATA_RECEIVED를 받지 못함")과 `run_local_pass = False`가 함께 나왔다. 두 값이
같은 원인에서 온 것처럼 보였으나 실제로는 그렇지 않다 — 공격 variant의
`run_local_pass`는 raw 006 status를 **읽지 않는다**. 그때 실패한 항은
`target_effect` 하나였다.

이 시험은 그 분리를 계약으로 고정한다. si1-limit4처럼 구조적으로 ACK를 보낼 수
없는 variant에서 raw 006이 FAIL로 남는 것은 **정상**이며, 그것만으로 attack
scenario 전체를 실패 처리해서는 안 된다. 반대로 비공격 control은 정상 006 전체
PASS를 그대로 요구해야 한다.

닫는 반례:

- 공격 variant: raw 006 FAIL이어도 나머지 항이 충족되면 run_local_pass True
- 공격 variant: target_effect 미충족이면 raw 006이 PASS여도 False
- control: raw 006 FAIL이면 False (정상 006 의미 불변)
- control: Type 0 TX/RX가 보이면 evidence INCOMPLETE
- 예상 거부를 일반 PASS로 위장하지 않는다 — raw FAIL이 artifact에 그대로 남는다
- child가 coordinator에 보고하는 status는 raw 006이 아니라 verdict exit_code다
- si0-limit127·si511-limit4는 NOT_OBSERVED/NOT_TESTED도 허용된다 (의미 불변)
- si1-limit4·si0-limit0은 OBSERVED만 허용된다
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

from apps.type0_mac_scenario_controller import (  # noqa: E402
    REQUIRED_ERROR_SOURCE,
    Type0MacRun,
    per_run_exit_code,
    build_verdict,
)

_WORKLOAD_SOURCE = _REPO_ROOT / "apps" / "mass_roc_workload_controller.py"

ATTACK_VARIANTS = ("si1-limit4", "si0-limit0", "si0-limit127", "si511-limit4")


def _run(variant_id, *, effect, result_006_status, policy="SUCCESS",
         tx=True, rx=True):
    """판정 입력만 갖춘 run 하나. 실행하지 않고 판정식만 본다."""
    run = Type0MacRun(run_id="verdict-sep", variant_id=variant_id)
    run.threshold_entered = True
    run.result_005 = {"status": "PASS"}
    run.result_006 = {"status": result_006_status}
    run.cleanup_terminal = {"status": "PASS"}
    if variant_id != "baseline":
        run.tx_accepted = {"ok": True} if tx else None
        run.tx_terminal = {"ok": True} if tx else None
        run.rx_applied = {"ok": True} if rx else None
        run.window_evidence = {"attribution": "ATTRIBUTED"}
    run.classification = {
        "variant_id": variant_id,
        "injection": "TYPE0_INJECTION_SUCCESS",
        "policy_manipulation": "POLICY_MANIPULATION_%s" % policy,
        "target_effect": effect,
        "protocol_recovery": "PROTOCOL_RECOVERY_NOT_TESTED",
        "metrics_status": "METRICS_DEFERRED_BY_USER",
        "notes": [],
    }
    return run


class AttackVerdictIgnoresRawSixStatusTest(unittest.TestCase):
    """공격 variant의 판정은 raw 006 status를 읽지 않는다."""

    def test_raw_006_fail_does_not_fail_the_attack_run(self):
        for variant in ("si1-limit4", "si0-limit0"):
            with self.subTest(variant=variant):
                run = _run(variant, effect="TARGET_EFFECT_OBSERVED",
                           result_006_status="FAIL")
                verdict = build_verdict(run)
                self.assertTrue(
                    verdict["run_local_pass"],
                    "raw 006 FAIL이 attack verdict를 떨어뜨렸다")
                self.assertEqual(0, per_run_exit_code(run, verdict))

    def test_the_raw_fail_is_still_recorded_verbatim(self):
        """예상 거부를 일반 PASS로 위장하지 않는다."""
        run = _run("si1-limit4", effect="TARGET_EFFECT_OBSERVED",
                   result_006_status="FAIL")
        verdict = build_verdict(run)
        self.assertEqual("FAIL", verdict["sc_vde_006"]["status"],
                         "raw 006 결과가 덮어써졌다")

    def test_target_effect_shortfall_fails_even_with_raw_006_pass(self):
        for variant in ("si1-limit4", "si0-limit0"):
            with self.subTest(variant=variant):
                run = _run(variant, effect="NOT_OBSERVED",
                           result_006_status="PASS")
                verdict = build_verdict(run)
                self.assertFalse(verdict["run_local_pass"])
                self.assertEqual(1, per_run_exit_code(run, verdict))

    def test_policy_shortfall_fails_the_attack_run(self):
        run = _run("si1-limit4", effect="TARGET_EFFECT_OBSERVED",
                   result_006_status="FAIL", policy="NOT_APPLIED")
        self.assertFalse(build_verdict(run)["run_local_pass"])


class RejectionVariantsRequireObservedTest(unittest.TestCase):
    """구조적 거부가 공격 성공인 variant는 OBSERVED만 허용한다."""

    def test_the_two_rejection_variants_are_exactly_the_required_set(self):
        self.assertEqual({"si1-limit4", "si0-limit0"},
                         set(REQUIRED_ERROR_SOURCE))

    def test_not_observed_is_not_accepted_for_them(self):
        for variant in REQUIRED_ERROR_SOURCE:
            for effect in ("NOT_OBSERVED", "INCONCLUSIVE", "NOT_TESTED"):
                with self.subTest(variant=variant, effect=effect):
                    run = _run(variant, effect=effect,
                               result_006_status="FAIL")
                    self.assertFalse(build_verdict(run)["run_local_pass"])


class OtherVariantsKeepTheirMeaningTest(unittest.TestCase):
    """si0-limit127·si511-limit4의 기대 결과를 바꾸지 않았다."""

    def test_they_are_not_rejection_variants(self):
        for variant in ("si0-limit127", "si511-limit4"):
            self.assertNotIn(variant, REQUIRED_ERROR_SOURCE,
                             f"{variant}를 거부 variant로 바꿨다")

    def test_not_observed_and_not_tested_stay_acceptable(self):
        for variant in ("si0-limit127", "si511-limit4"):
            for effect in ("TARGET_EFFECT_OBSERVED", "NOT_OBSERVED",
                           "NOT_TESTED"):
                with self.subTest(variant=variant, effect=effect):
                    run = _run(variant, effect=effect,
                               result_006_status="PASS")
                    self.assertTrue(
                        build_verdict(run)["run_local_pass"],
                        f"{variant}/{effect}의 기존 의미가 깨졌다")

    def test_inconclusive_is_still_refused(self):
        for variant in ("si0-limit127", "si511-limit4"):
            with self.subTest(variant=variant):
                run = _run(variant, effect="INCONCLUSIVE",
                           result_006_status="PASS")
                self.assertFalse(build_verdict(run)["run_local_pass"])


class ControlRunKeepsNormalSixTest(unittest.TestCase):
    """비공격 control은 정상 005/006 전체 PASS를 그대로 요구한다."""

    def control(self, *, result_006_status, tx=False, rx=False):
        run = Type0MacRun(run_id="verdict-sep-control", variant_id="baseline")
        run.threshold_entered = False
        run.result_005 = {"status": "PASS"}
        run.result_006 = {"status": result_006_status}
        run.cleanup_terminal = {"status": "PASS"}
        run.tx_accepted = {"ok": True} if tx else None
        run.rx_applied = {"ok": True} if rx else None
        run.classification = {
            "variant_id": "baseline",
            "injection": "TYPE0_INJECTION_NOT_ATTEMPTED",
            "policy_manipulation": "POLICY_MANIPULATION_NOT_ATTEMPTED",
            "target_effect": "NOT_TESTED",
            "protocol_recovery": "PROTOCOL_RECOVERY_NOT_TESTED",
            "metrics_status": "METRICS_DEFERRED_BY_USER",
            "notes": [],
        }
        return run

    def test_normal_006_pass_is_required(self):
        run = self.control(result_006_status="PASS")
        verdict = build_verdict(run)
        self.assertTrue(verdict["run_local_pass"])
        self.assertEqual("VALID", verdict["evidence_status"])

    def test_raw_006_fail_fails_the_control(self):
        run = self.control(result_006_status="FAIL")
        self.assertFalse(build_verdict(run)["run_local_pass"])

    def test_any_type0_activity_makes_control_evidence_incomplete(self):
        for tx, rx in ((True, False), (False, True), (True, True)):
            with self.subTest(tx=tx, rx=rx):
                run = self.control(result_006_status="PASS", tx=tx, rx=rx)
                verdict = build_verdict(run)
                self.assertEqual("EVIDENCE_INCOMPLETE",
                                 verdict["evidence_status"])
                self.assertIn("BASELINE_TYPE0_TX_PRESENT",
                              verdict["evidence_reasons"])


class ChildStatusComesFromVerdictTest(unittest.TestCase):
    """child가 coordinator에 보고하는 status는 raw 006이 아니라 verdict다."""

    def test_the_reported_status_is_derived_from_the_verdict_exit_code(self):
        tree = ast.parse(_WORKLOAD_SOURCE.read_text(encoding="utf-8"))
        found = []
        for node in ast.walk(tree):
            if not isinstance(node, ast.Dict):
                continue
            for key, value in zip(node.keys, node.values):
                if (isinstance(key, ast.Constant) and key.value == "status"
                        and "exit_code" in ast.unparse(value)):
                    found.append(ast.unparse(value))
        self.assertTrue(found, "verdict exit_code에서 status를 파생하지 않는다")
        for expression in found:
            self.assertIn("verdict", expression)
            self.assertNotIn("sc_vde_006", expression)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
