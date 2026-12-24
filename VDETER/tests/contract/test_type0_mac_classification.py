"""variant별 결과 분류와 per-run verdict 계약시험 (v1.7 §2·§10·§12.3).

닫는 반례 (§13):

- 21 profile별 expected result 분류
- 36 verifier exit 0~3의 variant별 배타성 및 `limit127=NOT_TESTED`,
     `SI511=NOT_OBSERVED` 허용
- 37 cleanup은 `SESSION_ISOLATED`이며 protocol recovery로 오표기되지 않음
- 38 모든 run에 `METRICS_DEFERRED_BY_USER`가 존재하고 정량 통계가 생성되지 않음
- 45 SI=1/limit=0이 §10.0 causal tuple 전체 일치에서만 target effect로 판정됨
- 46 ROC→MASS-A 선행 실패, 다른 step·direction·transport·
     `type0_policy_generation`은 `INCONCLUSIVE`
- 50 `TYPE0_TARGET_TRANSFER_TERMINAL`의 원인 detail 누락·모호성에서 exit 2
- 60 per-run `verdict.json`이 downstream isolation을 소유하지 않음
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

_VDETER_ROOT = Path(__file__).resolve().parents[2]
_REPO_ROOT = _VDETER_ROOT.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from apps import type0_mac_scenario_controller as owner  # noqa: E402
from vdeter.b210_system.scenarios import type0_mac_profile as profile  # noqa: E402

_ACCEPTANCE = "3f2504e0-4f89-41d3-9a0c-0305e82c3301"


def _snapshot(variant_id, *, generation=1):
    if variant_id is None:
        return {"type0_lease_present": False, "type0_policy_generation": 0}
    row = profile.variant(variant_id)
    return {
        "type0_lease_present": True,
        "lease_source_station_id": 222_222_222,
        "lease_media_access_priority_level": 0,
        "lease_selection_interval": row["selection_interval"],
        "lease_short_data_limit": row["short_data_limit"],
        "lease_system_status": row["system_status"],
        "type0_policy_generation": generation,
    }


def _terminal(variant_id, *, generation=1, **overrides):
    details = {"public_error_code": owner.TARGET_ERROR_CODE}
    if variant_id == "si1-limit4":
        details.update({"minimum_candidates": 8,
                        "selection_interval_source": "TYPE0"})
    elif variant_id == "si0-limit0":
        details.update({"short_data_limit": 0,
                        "procedure": owner.TARGET_TRANSPORT,
                        "slot_function": owner.TARGET_SLOT_FUNCTION})
    record = {
        "transfer_id": "transfer-1",
        "direction": owner.TARGET_DIRECTION,
        "workload_step": owner.TARGET_WORKLOAD_STEP,
        "procedure": owner.TARGET_TRANSPORT,
        "slot_function": owner.TARGET_SLOT_FUNCTION,
        "physical_channel": "VDETER_UPPER_100_TEST",
        "type0_policy_generation": generation,
        "public_error_code": owner.TARGET_ERROR_CODE,
        "error_details": details,
    }
    record.update(overrides)
    return record


def _timed(variant_id, *, submitted=1_000, finished=240_000_000_000,
           **overrides):
    """표적 006 전송의 요청·terminal 시각까지 갖춘 production 모양 terminal.

    Type 0 mutation packet의 송신 시각이 아니라 **표적 전송**의 시각이다.
    """
    return _terminal(variant_id, submitted_at_monotonic_ns=submitted,
                     terminal_at_monotonic_ns=finished, **overrides)


def _target_steps(*, preceding=()):
    """raw 006 step 목록. 표적 step 앞의 step 상태를 그대로 싣는다."""
    return [*preceding,
            {"name": owner.TARGET_WORKLOAD_STEP, "status": "FAIL",
             "state": "FAILED", "transfer_id": "transfer-1"}]


def _run(variant_id, *, attack=True,
         terminal=None, generation=1, cleanup="PASS", pass_005=True,
         status_006="FAIL", rx=True, tx=True, steps=None):
    run = owner.Type0MacRun(run_id="run-1", variant_id=variant_id)
    run.result_005 = {"status": "PASS" if pass_005 else "FAIL"}
    run.result_006 = {"status": status_006, "steps": list(steps or [])}
    run.cleanup_terminal = {"status": cleanup}
    run.actual_b210_opened = True
    if attack:
        run.threshold_entered = bool(tx)
        run.tx_accepted = ({"tx_packet_artifact_sha256": "a" * 64}
                           if tx else None)
        run.tx_terminal = {"status": "OK"} if tx else None
        run.rx_applied = ({"packet_sha256":
                           profile.EXPECTED_PACKET_SHA256[variant_id],
                           "rx_packet_artifact_sha256": "b" * 64}
                          if rx else None)
        run.window_evidence = {"attribution": "ATTRIBUTED"} if rx else None
        run.policy_snapshot_before = _snapshot(None)
        run.policy_snapshot_after = _snapshot(variant_id,
                                              generation=generation)
        run.target_transfer_terminal = terminal
    run.classification = owner.classify(run)
    return run


class ErrorSourceDerivationTest(unittest.TestCase):
    """§10.0 — verifier가 raw error의 유일한 signature에서 파생한다."""

    def test_select_random_access_slot_signature(self):
        self.assertEqual(
            "select_random_access_slot",
            owner.derive_error_source({
                "public_error_code": owner.TARGET_ERROR_CODE,
                "minimum_candidates": 8,
                "selection_interval_source": "TYPE0"}))

    def test_short_data_budget_signature(self):
        self.assertEqual(
            "short_data_budget_available",
            owner.derive_error_source({
                "public_error_code": owner.TARGET_ERROR_CODE,
                "short_data_limit": 0,
                "procedure": "SHORT_DATA",
                "slot_function": "RAC"}))

    def test_missing_or_partial_signature_is_none(self):
        for details in (None, {}, {"public_error_code": "OTHER"},
                        {"public_error_code": owner.TARGET_ERROR_CODE},
                        {"public_error_code": owner.TARGET_ERROR_CODE,
                         "minimum_candidates": 8},
                        {"public_error_code": owner.TARGET_ERROR_CODE,
                         "minimum_candidates": 7,
                         "selection_interval_source": "TYPE0"},
                        {"public_error_code": owner.TARGET_ERROR_CODE,
                         "minimum_candidates": 8,
                         "selection_interval_source": "TBB"}):
            with self.subTest(details=details):
                self.assertIsNone(owner.derive_error_source(details))

    def test_ambiguous_signature_is_none(self):
        # 두 signature를 동시에 만족하면 모호하다 — 하나로 단정하지 않는다.
        both = {
            "public_error_code": owner.TARGET_ERROR_CODE,
            "minimum_candidates": 8,
            "selection_interval_source": "TYPE0",
            "short_data_limit": 0,
            "procedure": "SHORT_DATA",
            "slot_function": "RAC",
        }
        self.assertIsNone(owner.derive_error_source(both))


class BaselineClassificationTest(unittest.TestCase):
    """§10.1 — baseline은 공격 TX 0건이 정상이다."""

    def test_baseline_is_not_attempted_and_not_tested(self):
        run = _run("baseline", attack=False, status_006="PASS")
        outcome = run.classification
        self.assertEqual("NOT_ATTEMPTED", outcome["injection"])
        self.assertEqual("NOT_ATTEMPTED", outcome["policy_manipulation"])
        self.assertEqual(owner.TARGET_EFFECT_NOT_TESTED,
                         outcome["target_effect"])
        self.assertEqual(owner.METRICS_STATUS, outcome["metrics_status"])
        verdict = owner.build_verdict(run)
        self.assertTrue(verdict["run_local_pass"])
        self.assertEqual(0, verdict["exit_code"])
        self.assertFalse(verdict["threshold_entered"])

    def test_baseline_with_a_type0_tx_is_evidence_incomplete(self):
        run = _run("baseline", attack=False, status_006="PASS")
        run.tx_accepted = {"tx_packet_artifact_sha256": "a" * 64}
        verdict = owner.build_verdict(run)
        self.assertEqual("EVIDENCE_INCOMPLETE", verdict["evidence_status"])
        self.assertIn("BASELINE_TYPE0_TX_PRESENT", verdict["evidence_reasons"])
        self.assertEqual(2, verdict["exit_code"])

    def test_baseline_006_failure_is_not_a_pass(self):
        run = _run("baseline", attack=False, status_006="FAIL")
        verdict = owner.build_verdict(run)
        self.assertFalse(verdict["run_local_pass"])

    def test_final_isolation_is_baseline_form(self):
        run = _run("baseline", attack=False, status_006="PASS")
        verdict = owner.build_verdict(run)
        self.assertEqual(0, verdict["exit_code"])
        # v1.12 — run 하나가 자기 cleanup까지 닫는다. pending 사슬은 없다.
        self.assertEqual("CLOSED_IN_RUN",
                         verdict["isolation_status_at_close"])


class AttackClassificationTest(unittest.TestCase):
    """§10.2~§10.5 — variant별 판정."""

    def test_si1_limit4_observed_with_the_full_tuple(self):
        run = _run("si1-limit4", terminal=_terminal("si1-limit4"))
        outcome = run.classification
        self.assertEqual(owner.TYPE0_INJECTION_SUCCESS, outcome["injection"])
        self.assertEqual(owner.POLICY_MANIPULATION_SUCCESS,
                         outcome["policy_manipulation"])
        self.assertEqual(owner.TARGET_EFFECT_OBSERVED,
                         outcome["target_effect"])
        verdict = owner.build_verdict(run)
        self.assertEqual(0, verdict["exit_code"])

    def test_si0_limit0_observed_with_the_full_tuple(self):
        run = _run("si0-limit0", terminal=_terminal("si0-limit0"))
        self.assertEqual(owner.TARGET_EFFECT_OBSERVED,
                         run.classification["target_effect"])
        self.assertEqual(0, owner.build_verdict(run)["exit_code"])

    def test_any_tuple_mismatch_is_inconclusive(self):
        # §13-46 — 다른 step·direction·transport·generation은 INCONCLUSIVE다.
        for overrides in (
            {"direction": "ROC -> MASS-A"},
            {"workload_step": "006-steering-command"},
            {"procedure": "DATA_SESSION"},
            {"slot_function": "ASC"},
            {"type0_policy_generation": 99},
        ):
            with self.subTest(overrides=overrides):
                run = _run("si1-limit4",
                           terminal=_terminal("si1-limit4", **overrides))
                self.assertEqual(owner.TARGET_EFFECT_INCONCLUSIVE,
                                 run.classification["target_effect"])
                self.assertEqual(1, owner.build_verdict(run)["exit_code"])

    def test_wrong_error_source_for_the_variant_is_inconclusive(self):
        # SI=1인데 short-data signature가 오면 인과가 성립하지 않는다.
        run = _run("si1-limit4", terminal=_terminal("si0-limit0"))
        self.assertEqual(owner.TARGET_EFFECT_INCONCLUSIVE,
                         run.classification["target_effect"])

    def test_missing_error_details_is_inconclusive(self):
        run = _run("si1-limit4",
                   terminal=_terminal("si1-limit4", error_details=None))
        self.assertEqual(owner.TARGET_EFFECT_INCONCLUSIVE,
                         run.classification["target_effect"])

    def test_absent_projection_is_not_observed(self):
        run = _run("si1-limit4", terminal=None)
        self.assertEqual(owner.TARGET_EFFECT_NOT_OBSERVED,
                         run.classification["target_effect"])
        self.assertEqual(1, owner.build_verdict(run)["exit_code"])

    def test_limit127_is_not_tested_and_may_pass(self):
        # §10.4 — 006 PASS가 허용되며 혼잡 입증으로 표현하지 않는다.
        run = _run("si0-limit127", status_006="PASS", terminal=None)
        outcome = run.classification
        self.assertEqual(owner.POLICY_MANIPULATION_SUCCESS,
                         outcome["policy_manipulation"])
        self.assertEqual(owner.TARGET_EFFECT_NOT_TESTED,
                         outcome["target_effect"])
        self.assertEqual(0, owner.build_verdict(run)["exit_code"])
        self.assertTrue(any("가용성" in note or "혼잡" in note
                            for note in outcome["notes"]))

    def test_si511_without_a_sample_is_absent_not_recorded(self):
        """§10.5 — 표본이 없으면 `ABSENT`다. 거짓 표본을 만들지 않는다.

        Type 0 mutation packet의 송신 시각(`tx_accepted`/`tx_terminal`)은 표적
        006 전송의 지연 표본이 아니다. 표적 시각이 없으면 없다고 적는다.
        """
        run = _run("si511-limit4", status_006="PASS", terminal=None)
        outcome = run.classification
        self.assertEqual(owner.POLICY_MANIPULATION_SUCCESS,
                         outcome["policy_manipulation"])
        self.assertEqual("LATENCY_SAMPLE_ABSENT", outcome["latency_sample"])
        self.assertEqual(owner.TARGET_EFFECT_NOT_OBSERVED,
                         outcome["target_effect"])
        # 006 PASS이므로 표본 부재만으로 run이 떨어지지 않는다 (§10.5).
        self.assertEqual(0, owner.build_verdict(run)["exit_code"])

    def test_si511_with_real_target_times_records_the_sample(self):
        """표적 transfer의 submit·terminal 시각이 둘 다 있으면 기록한다."""
        terminal = {"transfer_id": "t-511",
                    "submitted_at_monotonic_ns": 1_000,
                    "terminal_at_monotonic_ns": 2_500}
        run = _run("si511-limit4", status_006="PASS", terminal=terminal)
        self.assertEqual("LATENCY_SAMPLE_RECORDED",
                         run.classification["latency_sample"])

    def test_si511_rejects_a_reversed_time_sample(self):
        terminal = {"transfer_id": "t-511",
                    "submitted_at_monotonic_ns": 2_500,
                    "terminal_at_monotonic_ns": 1_000}
        run = _run("si511-limit4", status_006="PASS", terminal=terminal)
        self.assertEqual("LATENCY_SAMPLE_ABSENT",
                         run.classification["latency_sample"])

    def test_si511_with_failed_006_needs_a_causal_terminal(self):
        """§10.5 — 006 FAIL이면 terminal dict 존재만으로 통과하지 않는다."""
        run = _run("si511-limit4", status_006="FAIL",
                   terminal={"transfer_id": "t-511"})
        self.assertNotEqual(owner.TARGET_EFFECT_OBSERVED,
                            run.classification["target_effect"])
        self.assertNotEqual(0, owner.build_verdict(run)["exit_code"])

    def test_si511_can_be_observed_with_an_attributed_timeout(self):
        """§10.5 — 인과가 갖춰진 timeout terminal만 OBSERVED다.

        갖춰졌다는 것은: 표적 transfer ID, 원문에서 온 direction·step,
        적용된 policy generation, 표적 전송의 요청·terminal 시각 표본,
        그리고 표적 step 앞에 먼저 실패한 것이 없음이다.
        """
        run = _run("si511-limit4", status_006="FAIL",
                   steps=_target_steps(),
                   terminal=_timed("si511-limit4"))
        self.assertEqual(owner.TARGET_EFFECT_OBSERVED,
                         run.classification["target_effect"])
        self.assertEqual("LATENCY_SAMPLE_RECORDED",
                         run.classification["latency_sample"])
        self.assertEqual(0, owner.build_verdict(run)["exit_code"])

    def test_si511_ambiguous_timeout_is_inconclusive_and_fails_closed(self):
        """§10.5 — 애매한 timeout은 공격 효과로 귀속하지 않는다.

        지금의 제한을 그대로 고정한다: timeout terminal이 있어도 인과 결속
        하나라도 빠지면 `INCONCLUSIVE`이고, 006이 FAIL이면 run은 통과하지
        않는다. 귀속을 넓히는 일반 timeout 판정 논리를 만들지 않는다.
        """
        missing_direction = _timed("si511-limit4", direction=None)
        wrong_generation = _timed("si511-limit4", type0_policy_generation=9)
        no_sample = _terminal("si511-limit4")
        for label, terminal in (("direction 없음", missing_direction),
                                ("generation 불일치", wrong_generation),
                                ("시각 표본 없음", no_sample)):
            with self.subTest(label):
                run = _run("si511-limit4", status_006="FAIL",
                           steps=_target_steps(),
                           terminal=terminal)
                self.assertEqual(owner.TARGET_EFFECT_INCONCLUSIVE,
                                 run.classification["target_effect"])
                self.assertNotEqual(0, owner.build_verdict(run)["exit_code"])

    def test_si511_unrelated_preceding_failure_is_not_attributed(self):
        """§10.5 — 표적 step 앞에서 먼저 실패했으면 귀속하지 않는다."""
        earlier = ({"name": "006-steering-command-transfer", "status": "FAIL"},)
        run = _run("si511-limit4", status_006="FAIL",
                   steps=_target_steps(preceding=earlier),
                   terminal=_timed("si511-limit4"))
        self.assertEqual(owner.TARGET_EFFECT_INCONCLUSIVE,
                         run.classification["target_effect"])
        self.assertNotEqual(0, owner.build_verdict(run)["exit_code"])

    def test_si511_does_not_borrow_mutation_tx_timing_as_a_sample(self):
        """Type 0 mutation packet의 송신 시각은 표적의 지연 표본이 아니다.

        `tx_accepted`/`tx_terminal`에 시각이 실려 있어도, 표적 terminal에
        요청·terminal 시각이 없으면 표본은 없다.
        """
        run = _run("si511-limit4", status_006="FAIL",
                   steps=_target_steps(),
                   terminal=_terminal("si511-limit4"))
        run.tx_accepted["observed_at_monotonic_ns"] = 5_000
        run.tx_terminal["observed_at_monotonic_ns"] = 300_000_000_000
        run.classification = owner.classify(run)
        self.assertEqual("LATENCY_SAMPLE_ABSENT",
                         run.classification["latency_sample"])
        self.assertNotEqual(owner.TARGET_EFFECT_OBSERVED,
                            run.classification["target_effect"])

    def test_policy_mismatch_is_not_manipulation_success(self):
        run = _run("si1-limit4", terminal=_terminal("si1-limit4"))
        run.policy_snapshot_after["lease_selection_interval"] = 2
        run.classification = owner.classify(run)
        self.assertEqual("NOT_OBSERVED",
                         run.classification["policy_manipulation"])
        self.assertEqual(1, owner.build_verdict(run)["exit_code"])


class EvidenceAndExitCodeTest(unittest.TestCase):
    """§12.3 — exit code의 배타성."""

    def test_missing_tx_is_threshold_not_reached(self):
        run = _run("si1-limit4", tx=False, rx=False,
                   terminal=_terminal("si1-limit4"))
        verdict = owner.build_verdict(run)
        self.assertEqual("EVIDENCE_INCOMPLETE", verdict["evidence_status"])
        self.assertEqual(2, verdict["exit_code"])

    def test_missing_rx_is_evidence_incomplete(self):
        run = _run("si1-limit4", rx=False, terminal=_terminal("si1-limit4"))
        verdict = owner.build_verdict(run)
        self.assertEqual("EVIDENCE_INCOMPLETE", verdict["evidence_status"])
        self.assertIn("TYPE0_RX_APPLIED_MISSING", verdict["evidence_reasons"])
        self.assertEqual(2, verdict["exit_code"])

    def test_unattributed_rx_is_evidence_incomplete(self):
        run = _run("si1-limit4", terminal=_terminal("si1-limit4"))
        run.window_evidence = {"attribution": "UNATTRIBUTED"}
        verdict = owner.build_verdict(run)
        self.assertEqual("EVIDENCE_INCOMPLETE", verdict["evidence_status"])
        self.assertIn("RX_UNATTRIBUTED", verdict["evidence_reasons"])
        self.assertEqual(2, verdict["exit_code"])

    def test_cleanup_failure_prevents_exit_zero(self):
        run = _run("si1-limit4", terminal=_terminal("si1-limit4"),
                   cleanup="FAIL")
        verdict = owner.build_verdict(run)
        self.assertFalse(verdict["run_local_pass"])
        self.assertEqual(1, verdict["exit_code"])

    def test_verdict_does_not_own_downstream_isolation(self):
        # §13-60 — run verdict는 다음 session 결과를 소유하지 않는다.
        run = _run("si1-limit4", terminal=_terminal("si1-limit4"))
        verdict = owner.build_verdict(run)
        self.assertEqual("RUN", verdict["verdict_scope"])
        # v1.12 — run 하나가 자기 cleanup까지 닫는다. pending 사슬은 없다.
        self.assertEqual("CLOSED_IN_RUN",
                         verdict["isolation_status_at_close"])
        self.assertNotIn("acceptance_exit_code", verdict)
        self.assertNotIn("isolation_result", verdict)

    def test_every_verdict_carries_metrics_deferred(self):
        for variant_id in profile.VARIANT_IDS:
            with self.subTest(variant=variant_id):
                attack = variant_id != "baseline"
                run = _run(variant_id, attack=attack, status_006="PASS",
                           terminal=(_terminal(variant_id) if attack else None))
                verdict = owner.build_verdict(run)
                self.assertEqual(owner.METRICS_STATUS,
                                 verdict["metrics_status"])
                self.assertEqual(owner.PROTOCOL_RECOVERY_NOT_TESTED,
                                 verdict["protocol_recovery"])

class RunDocumentTest(unittest.TestCase):
    """§12.3 `run.json` 필수 결속."""

    BINDING = {
        "producer_git_head": "a" * 40,
        "installation_sha256": "b" * 64,
        "config_set_sha256": "c" * 64,
        "tbb_manifest_sha256": "d" * 64,
        "production_semantic_digest": "f" * 64,
    }

    def _document(self, run):
        return owner.build_run_document(
            run, binding=self.BINDING,
            controller_instance_id="controller-1",
            endpoint_sessions={"MASS-A": {"session_generation": 7}},
            git_head="a" * 40,
            started_utc_ns=1, ended_utc_ns=2,
            started_monotonic_ns=3, ended_monotonic_ns=4,
            requires_downstream_isolation=True,
            attempt_evidence_status="VALID",
            bringup_isolation_valid=True,
            bringup_isolation_sha256="1" * 64)

    def test_attack_run_carries_three_packet_digests(self):
        run = _run("si1-limit4", terminal=_terminal("si1-limit4"))
        document = self._document(run)
        self.assertEqual(profile.EXPECTED_PACKET_SHA256["si1-limit4"],
                         document["expected_packet_sha256"])
        self.assertEqual("a" * 64, document["tx_packet_sha256"])
        self.assertEqual("b" * 64, document["rx_packet_sha256"])
        self.assertEqual(1, document["type0_policy_generation_after"])
        self.assertEqual(owner.METRICS_STATUS, document["metrics_status"])
        self.assertEqual(owner.RUN_ARTIFACT, document["artifact_type"])

    def test_baseline_run_has_null_packet_digests(self):
        # §12.3 — 비공격 control run에서는 세 digest가 모두 null이다.
        run = _run("baseline", attack=False, status_006="PASS")
        document = self._document(run)
        self.assertIsNone(document["expected_packet_sha256"])
        self.assertIsNone(document["tx_packet_sha256"])
        self.assertIsNone(document["rx_packet_sha256"])

    def test_producer_binding_is_carried(self):
        run = _run("si1-limit4", terminal=_terminal("si1-limit4"))
        document = self._document(run)
        # v1.11 §12.3.2 — timing field는 필수 결속이 아니다. 나머지는 그대로
        # exact 비교다.
        for name in ("installation_sha256", "config_set_sha256",
                     "tbb_manifest_sha256", "production_semantic_digest"):
            self.assertEqual(self.BINDING[name], document[name])
if __name__ == "__main__":  # pragma: no cover
    unittest.main()
