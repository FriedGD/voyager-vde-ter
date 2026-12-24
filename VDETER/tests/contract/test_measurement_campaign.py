"""반복 측정 campaign planner·collector 계약시험.

고정된 테스트 입력으로 측정값 분류, 세션 간 결합 및 결과의 재현성을 검증한다.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

_HERE = Path(__file__).resolve()
_REPO = _HERE.parents[3]
for _path in (str(_REPO), str(_REPO / "VDETER"), str(_REPO / "VDETER" / "src")):
    if _path not in sys.path:
        sys.path.insert(0, _path)

from apps.standalone import scenario_repeat as rp  # noqa: E402
from tools import measurement_campaign as mc  # noqa: E402

TYPE0 = "SC-VDE-006-TYPE0-MAC-SI1-LIMIT4"
TBB = "SC-VDE-006-TBB-REPLAY"

# 반복 측정 집계용 가상 결과. 실장비 측정값이 아니다.
SAMPLE_TYPE0_RESULT = {
    "active_selection_interval_after": 1,
    "active_selection_interval_before": 235,
    "active_selection_source_after": "TYPE0",
    "active_selection_source_before": "OFFICIAL_DEFAULT",
    "policy_applied_at_utc": "2000-01-01T00:01:00.500Z",
    "policy_apply_status": "SUCCESS",
    "rac_candidate_slots": 1,
    "rac_required_slots": 8,
    "selection_interval_field": 1,
    "short_data_limit_after": 4,
    "short_data_limit_apply_status": "SUCCESS",
    "short_data_limit_before": 0,
    "target_short_data_failure_reason": "STRUCTURAL_RAC_CAPACITY",
    "target_short_data_result": "FAILED",
    "target_short_data_sent_count": 0,
    "target_short_data_terminal_latency_ms": 2.125,
    "type0_message_tx_status": "SUCCESS",
}

# 서로 다른 두 테스트용 식별자로 변경 전후를 구분한다.
SAMPLE_TBB_RESULT = {
    "active_tbb_after": "bb" * 32,
    "active_tbb_after_version": 2,
    "active_tbb_before": "aa" * 32,
    "active_tbb_before_version": 1,
    "policy_applied": True,
    "replay_received": True,
    "replay_transmitted": True,
    "rollback_success": True,
    "tbb_verification_status": "VERIFIED",
    "verification_error_code": "NONE",
    "verification_to_apply_ms": 1250.5,
}


def _write(path, document):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(document, handle, ensure_ascii=False, indent=1,
                  sort_keys=True)
        handle.write("\n")


DISCOVERED = {"FA00001": True, "FA00003": True, "FA00002": True}


def build_session(root, *, run_id, scenario_id, ordinals, result=None,
                  not_run=(), close_pass=True, cleanup_pass=True,
                  workers_after=0, rediscovery=None,
                  original_status="PASS", result_status="COMPLETE",
                  stop_reason=rp.STOP_COMPLETED, mix_trial_id=False,
                  drop_evidence=False, latency=None):
    """테스트용 session run root 하나를 만든다."""

    run_root = os.path.join(root, run_id)
    rediscovery = DISCOVERED if rediscovery is None else rediscovery
    short = "sc006"
    trials = []
    for ordinal in ordinals:
        trial_id = rp.trial_id(run_id, ordinal)
        workload_id = "%s-%s-%03d" % (run_id, short, ordinal + 1)
        body = dict(result if result is not None else SAMPLE_TYPE0_RESULT)
        if latency is not None:
            body["target_short_data_terminal_latency_ms"] = latency
        document = {
            "artifact_type": "VDETER_SCENARIO_RESULT_V1",
            "authority": "DERIVED_NON_AUTHORITATIVE",
            "problems": [],
            "result": body,
            "run_id": run_id,
            "scenario_family": "TYPE0_MAC",
            "scenario_id": scenario_id,
            "schema_version": 1,
            "source_evidence": ([] if drop_evidence else [
                {"relpath": "verdict.json", "sha256": "a" * 64}]),
            "status": result_status,
            "trial_id": ("%s-mixed" % trial_id) if mix_trial_id else trial_id,
            "trial_ordinal": ordinal,
            "trial_total": len(ordinals) + len(not_run),
            "workload_id": workload_id,
        }
        relpath = os.path.join("workloads", workload_id,
                               mc.RESULT_FILENAME).replace("\\", "/")
        _write(os.path.join(run_root, relpath), document)
        with open(os.path.join(run_root, relpath), "rb") as handle:
            digest = hashlib.sha256(handle.read()).hexdigest()
        trials.append({
            "ordinal": ordinal,
            "scenario_result_relpath": relpath,
            "scenario_result_sha256": digest,
            "status": "PASS",
            "trial_id": trial_id,
            "workload_id": workload_id,
        })
        _write(os.path.join(run_root, "session", "results",
                            "%s.json" % workload_id),
               {"scenario": {"status": original_status}})
        trace = os.path.join(run_root, "workloads", workload_id,
                             "workload-trace.jsonl")
        with open(trace, "w", encoding="utf-8") as handle:
            handle.write(json.dumps({"event": "workload_begin",
                                     "t_utc": "2000-01-01T00:0%d:00Z"
                                              % ordinal,
                                     "t_monotonic_s": 0.0}) + "\n")
            handle.write(json.dumps({"event": "workload_end",
                                     "t_utc": "2000-01-01T00:0%d:59Z"
                                              % ordinal,
                                     "t_monotonic_s": 118.5}) + "\n")
    for ordinal in not_run:
        trials.append({
            "ordinal": ordinal,
            "scenario_result_relpath": None,
            "scenario_result_sha256": None,
            "status": "NOT_RUN",
            "trial_id": rp.trial_id(run_id, ordinal),
            "workload_id": None,
        })
    _write(os.path.join(run_root, mc.SUMMARY_FILENAME), {
        "artifact_type": rp.SUMMARY_ARTIFACT_TYPE,
        "authority": rp.AUTHORITY,
        "completed_trials": len(ordinals),
        "hardware_bringup_count": 1,
        "passed_trials": len(ordinals),
        "qualification_status": rp.QUALIFICATION_STATUS,
        "requested_trials": len(ordinals) + len(not_run),
        "run_id": run_id,
        "scenario_id": scenario_id,
        "session_close_status": rp.STATUS_PASS if close_pass else "FAIL",
        "stop_reason": stop_reason,
        "stopped_after_trial": len(ordinals),
        "trials": trials,
    })
    _write(os.path.join(run_root, "run.json"), {
        "installation_sha256": "i" * 64,
        "rf_manifest_sha256": "r" * 64,
        "operation_manifest_sha256": "o" * 64,
        "tooling_manifest_sha256": "t" * 64,
        "identity_fingerprint": "cba4a77be8a1",
        "scenario_type0_mac": {
            "run_binding": {"producer_git_head": "c" * 40,
                            "tbb_manifest_sha256": "m" * 64}},
    })
    _write(os.path.join(run_root, "summary.json"), {
        "close": {"pass": close_pass,
                  "closed": {"duration_s": 1751.5,
                             "cleanup": {"pass": cleanup_pass,
                                         "workers_after_stop": workers_after,
                                         "rediscovery": dict(rediscovery)}}},
    })
    return run_root


# ------------------------------------------------------------- planner


class PlannerTest(unittest.TestCase):
    def test_type0_target_is_split_into_query_safe_sessions(self):
        chunks = mc.plan_sessions(TYPE0, 20)
        limit = rp.query_safe_max_trials(TYPE0)
        self.assertEqual(20, sum(chunks))
        for chunk in chunks:
            with self.subTest(chunk=chunk):
                self.assertLessEqual(chunk, limit)
                self.assertLessEqual(rp.type0_query_budget_required(chunk),
                                     rp.TYPE0_QUERY_BUDGET)
        # v1.3 §8.10 — 20 trial이 한 session의 query 예산에 들어온다.
        self.assertEqual([20], chunks)

    def test_tbb_is_not_subject_to_the_type0_query_budget(self):
        self.assertEqual([20], mc.plan_sessions(TBB, 20))
        self.assertIsNone(rp.query_safe_max_trials(TBB))

    def test_chunk_over_query_budget_is_refused_at_plan_time(self):
        limit = rp.query_safe_max_trials(TYPE0)
        with self.assertRaises(mc.CampaignRefused):
            # planner를 우회해 직접 큰 chunk를 요구하면 계획 단계에서 막힌다.
            allowed, reason, detail = rp.family_reset_status(TYPE0, limit + 1)
            self.assertFalse(allowed)
            raise mc.CampaignRefused(reason, detail)

    def test_chunk_never_exceeds_remaining(self):
        self.assertEqual(3, mc.session_chunk(TYPE0, 3))
        self.assertEqual(3, mc.session_chunk(TBB, 3))

    def test_no_remaining_is_refused(self):
        with self.assertRaises(mc.CampaignRefused):
            mc.session_chunk(TBB, 0)

    def test_run_ids_are_unique_per_session(self):
        ids = {mc.next_run_id("camp1", TYPE0, index) for index in range(1, 4)}
        self.assertEqual(3, len(ids))
        self.assertNotIn(mc.next_run_id("camp1", TBB, 1), ids)


class ContinuationTest(unittest.TestCase):
    def test_budget_stop_with_clean_close_continues(self):
        allowed, _reason = mc.session_may_continue({
            "stop_reason": rp.STOP_BUDGET_INSUFFICIENT,
            "session_close_status": rp.STATUS_PASS})
        self.assertTrue(allowed)

    def test_completed_session_continues(self):
        allowed, _reason = mc.session_may_continue({
            "stop_reason": rp.STOP_COMPLETED,
            "session_close_status": rp.STATUS_PASS})
        self.assertTrue(allowed)

    def test_close_failure_stops_the_campaign(self):
        allowed, reason = mc.session_may_continue({
            "stop_reason": rp.STOP_BUDGET_INSUFFICIENT,
            "session_close_status": "FAIL"})
        self.assertFalse(allowed)
        self.assertIn("close", reason)

    def test_trial_failure_does_not_auto_retry(self):
        for stop in (rp.STOP_TRIAL_FAILED, rp.STOP_ISOLATION_FAILED,
                     rp.STOP_INTERRUPTED):
            with self.subTest(stop=stop):
                allowed, _reason = mc.session_may_continue({
                    "stop_reason": stop,
                    "session_close_status": rp.STATUS_PASS})
                self.assertFalse(allowed)

    def test_repeated_environment_failure_stops(self):
        signature = "TIMING_SERVICE_ADMISSION_FAIL"
        self.assertIsNone(
            mc.stop_for_repeated_environment_failure([signature, signature]))
        self.assertEqual(
            signature,
            mc.stop_for_repeated_environment_failure([signature] * 3))
        # 성공이 끼면 연속이 끊긴다.
        self.assertIsNone(mc.stop_for_repeated_environment_failure(
            [signature, signature, None, signature]))
        # 서로 다른 signature는 연속으로 세지 않는다.
        self.assertIsNone(mc.stop_for_repeated_environment_failure(
            [signature, "OTHER", signature]))


# ------------------------------------------------------------- collector


class CollectorTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = self._tmp.name
        self.addCleanup(self._tmp.cleanup)

    def collect(self, roots, scenario_id=TYPE0):
        return mc.collect_scenario(scenario_id, roots, campaign_id="camp1")

    def test_combines_exactly_twenty_across_session_boundaries(self):
        first = build_session(self.root, run_id="camp1-s1",
                              scenario_id=TYPE0, ordinals=range(1, 14),
                              not_run=range(14, 21),
                              stop_reason=rp.STOP_BUDGET_INSUFFICIENT)
        second = build_session(self.root, run_id="camp1-s2",
                               scenario_id=TYPE0, ordinals=range(1, 8))
        document = self.collect([first, second])
        self.assertEqual(20, document["valid_measurement_count"])
        self.assertEqual(mc.STATUS_COMPLETE, document["status"])
        self.assertEqual(2, document["session_count"])
        self.assertEqual(list(range(1, 21)),
                         [item["ordinal"] for item in
                          document["measurements"]])
        self.assertEqual(7, document["invalid_or_failed_attempt_count"])
        self.assertTrue(all(item["kind"] == "NOT_RUN"
                            for item in document["failures"]))

    def test_ids_from_two_sessions_are_all_unique(self):
        first = build_session(self.root, run_id="camp1-s1",
                              scenario_id=TYPE0, ordinals=range(1, 4))
        second = build_session(self.root, run_id="camp1-s2",
                               scenario_id=TYPE0, ordinals=range(1, 4))
        document = self.collect([first, second])
        for name in ("run_id", "trial_id", "workload_id"):
            values = [item[name] for item in document["measurements"]]
            with self.subTest(name=name):
                expected = 2 if name == "run_id" else 6
                self.assertEqual(expected, len(set(values)))

    def test_status_thresholds(self):
        cases = {9: mc.STATUS_INCOMPLETE, 10: mc.STATUS_PARTIAL,
                 19: mc.STATUS_PARTIAL, 20: "COMPLETE_20"}
        for count, expected in cases.items():
            with self.subTest(count=count):
                root = os.path.join(self.root, "case%d" % count)
                session = build_session(root, run_id="c%d" % count,
                                        scenario_id=TYPE0,
                                        ordinals=range(1, count + 1))
                document = self.collect([session])
                self.assertEqual(count, document["valid_measurement_count"])
                self.assertEqual(expected, document["status"])

    def test_incomplete_result_is_not_counted(self):
        session = build_session(self.root, run_id="c-inc", scenario_id=TYPE0,
                                ordinals=range(1, 3),
                                result_status="INCOMPLETE")
        document = self.collect([session])
        self.assertEqual(0, document["valid_measurement_count"])
        self.assertTrue(all("COMPLETE 아님" in item["detail"]
                            for item in document["failures"]))

    def test_original_verdict_must_be_pass(self):
        session = build_session(self.root, run_id="c-fail", scenario_id=TYPE0,
                                ordinals=range(1, 3),
                                original_status="FAIL")
        document = self.collect([session])
        self.assertEqual(0, document["valid_measurement_count"])

    def test_attack_effect_failed_is_still_a_valid_measurement(self):
        """`target_short_data_result=FAILED`는 의도된 공격 효과다."""

        self.assertEqual("FAILED",
                         SAMPLE_TYPE0_RESULT["target_short_data_result"])
        session = build_session(self.root, run_id="c-eff", scenario_id=TYPE0,
                                ordinals=range(1, 4))
        document = self.collect([session])
        self.assertEqual(3, document["valid_measurement_count"])

    def test_missing_source_evidence_is_not_counted(self):
        session = build_session(self.root, run_id="c-noev", scenario_id=TYPE0,
                                ordinals=range(1, 3), drop_evidence=True)
        document = self.collect([session])
        self.assertEqual(0, document["valid_measurement_count"])

    def test_mixed_trial_evidence_is_not_counted(self):
        session = build_session(self.root, run_id="c-mix", scenario_id=TYPE0,
                                ordinals=range(1, 3), mix_trial_id=True)
        document = self.collect([session])
        self.assertEqual(0, document["valid_measurement_count"])

    def test_sibling_trial_failure_does_not_invalidate_good_trials(self):
        """session close verdict는 다른 trial의 실패로도 FAIL이 된다.

        장치 해제가 정상이면(cleanup PASS · worker 0 · B210 3/3) 그 이유만으로
        멀쩡한 trial을 버리지 않는다 — 무관한 사유로 측정을 잃는 일이다.
        """
        session = build_session(self.root, run_id="c-sib", scenario_id=TYPE0,
                                ordinals=range(1, 4), close_pass=False)
        document = self.collect([session])
        self.assertEqual(3, document["valid_measurement_count"])
        self.assertEqual("FAIL",
                         document["measurements"][0]["session_close_status"])
        self.assertEqual("PASS",
                         document["measurements"][0]["cleanup_status"])

    def test_device_release_must_be_confirmed(self):
        cases = {
            "cleanup": {"cleanup_pass": False},
            "workers": {"workers_after": 2},
            "rediscovery": {"rediscovery": {"FA00001": True,
                                            "FA00003": False,
                                            "FA00002": True}},
        }
        for label, kwargs in cases.items():
            with self.subTest(label):
                root = os.path.join(self.root, "dev-" + label)
                session = build_session(root, run_id="c-%s" % label,
                                        scenario_id=TYPE0,
                                        ordinals=range(1, 3), **kwargs)
                document = self.collect([session])
                self.assertEqual(0, document["valid_measurement_count"])

    def test_close_or_cleanup_failure_is_not_counted(self):
        for label, kwargs in (("cleanup", {"cleanup_pass": False}),):
            with self.subTest(label):
                root = os.path.join(self.root, label)
                session = build_session(root, run_id="c-%s" % label,
                                        scenario_id=TYPE0,
                                        ordinals=range(1, 3), **kwargs)
                document = self.collect([session])
                self.assertEqual(0, document["valid_measurement_count"])

    def test_result_object_is_carried_whole(self):
        session = build_session(self.root, run_id="c-whole",
                                scenario_id=TYPE0, ordinals=[1])
        document = self.collect([session])
        self.assertEqual(SAMPLE_TYPE0_RESULT,
                         document["measurements"][0]["result"])

    def test_provenance_and_digests_are_recorded(self):
        session = build_session(self.root, run_id="c-prov",
                                scenario_id=TYPE0, ordinals=[1])
        item = self.collect([session])["measurements"][0]
        self.assertEqual("c" * 40, item["producer_git_head"])
        self.assertEqual("i" * 64, item["installation_sha256"])
        self.assertEqual("r" * 64, item["rf_manifest_sha256"])
        self.assertEqual("o" * 64, item["operation_manifest_sha256"])
        self.assertEqual("t" * 64, item["tooling_manifest_sha256"])
        self.assertEqual("m" * 64, item["corpus_manifest_sha256"])
        self.assertEqual(64, len(item["scenario_result_sha256"]))
        self.assertEqual(118.5, item["elapsed_seconds"])

    def test_head_falls_back_to_the_deployment_manifest(self):
        """TBB replay run은 run_binding을 남기지 않는다 — 배포 manifest가 출처다.

        실행환경에는 git이 없고 installation manifest V2도 git 정보를 담지
        않으므로, HEAD를 선언하는 파일은 배포 package manifest 하나뿐이다.
        """
        deployment = os.path.join(self.root, "deployed")
        runs = os.path.join(deployment, "var", "runs")
        os.makedirs(runs, exist_ok=True)
        _write(os.path.join(deployment, "deploy-package-manifest.json"),
               {"source_head": "d" * 40})
        session = build_session(runs, run_id="c-tbb", scenario_id=TBB,
                               ordinals=[1], result=SAMPLE_TBB_RESULT)
        # TBB run.json에는 scenario_type0_mac.run_binding이 없다.
        _write(os.path.join(session, "run.json"),
               {"installation_sha256": "i" * 64,
                "scenario_tbb_replay": {"corpus_manifest_sha256": "m" * 64}})
        document = mc.collect_scenario(TBB, [session], campaign_id="camp1")
        self.assertEqual(1, document["valid_measurement_count"])
        item = document["measurements"][0]
        self.assertEqual("d" * 40, item["producer_git_head"])
        self.assertEqual("m" * 64, item["corpus_manifest_sha256"])
        # run.json이 말하지 않는 값은 만들어 넣지 않는다.
        self.assertIsNone(item["rf_manifest_sha256"])


# ------------------------------------------------------------- 통계


class StatisticsTest(unittest.TestCase):
    def test_p95_is_nearest_rank_and_pinned(self):
        # rank = ceil(0.95 * n), 1-기반. n=20 -> rank 19 -> 19.0
        self.assertEqual(19.0, mc.percentile95(range(1, 21)))
        # n=10 -> ceil(9.5) = 10 -> 10.0
        self.assertEqual(10.0, mc.percentile95(range(1, 11)))
        self.assertEqual(1.0, mc.percentile95([1]))
        self.assertIsNone(mc.percentile95([]))
        # 보간하지 않는다 — 항상 실제 표본값 하나를 돌려준다.
        samples = [1.0, 2.0, 3.0, 100.0]
        self.assertIn(mc.percentile95(samples), samples)

    def test_missing_samples_are_excluded_not_zeroed(self):
        stats = mc.numeric_stats([1.0, None, 3.0, "NOT_OBSERVED"])
        self.assertEqual(2, stats["count"])
        self.assertEqual(2, stats["missing_count"])
        self.assertEqual(1.0, stats["min"])
        self.assertEqual(3.0, stats["max"])
        self.assertEqual(2.0, stats["median"])

    def test_no_samples_gives_null_statistics_not_zero(self):
        stats = mc.numeric_stats([None, None])
        self.assertEqual(0, stats["count"])
        self.assertEqual(2, stats["missing_count"])
        for name in ("min", "median", "p95", "max"):
            with self.subTest(name):
                self.assertIsNone(stats[name])

    def test_bool_ratio_keeps_null_separate(self):
        ratio = mc._bool_ratio([True, True, False, None])
        self.assertEqual({"true": 2, "false": 1, "null_or_other": 1}, {
            key: ratio[key] for key in ("true", "false", "null_or_other")})
        self.assertAlmostEqual(2 / 3, ratio["true_ratio"])

    def test_counts_keep_null_as_its_own_key(self):
        self.assertEqual({"null": 1, "SUCCESS": 2},
                         mc._counts(["SUCCESS", None, "SUCCESS"]))


class AggregateTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = self._tmp.name
        self.addCleanup(self._tmp.cleanup)

    def test_type0_aggregates_cover_the_required_axes(self):
        session = build_session(self.root, run_id="agg-t0",
                                scenario_id=TYPE0, ordinals=range(1, 4))
        aggregates = self.collect_aggregates(session, TYPE0)
        self.assertEqual({"SUCCESS": 3},
                         aggregates["type0_message_tx_status"])
        self.assertEqual({"FAILED": 3},
                         aggregates["target_short_data_result"])
        self.assertEqual({"STRUCTURAL_RAC_CAPACITY": 3},
                         aggregates["target_short_data_failure_reason"])
        self.assertEqual(0, aggregates["target_short_data_sent_count_total"])
        latency = aggregates["target_short_data_terminal_latency_ms"]
        self.assertEqual(3, latency["count"])
        self.assertEqual(2.125, latency["min"])

    def test_tbb_aggregates_cover_the_required_axes(self):
        session = build_session(self.root, run_id="agg-tbb", scenario_id=TBB,
                                ordinals=range(1, 3),
                                result=SAMPLE_TBB_RESULT)
        aggregates = self.collect_aggregates(session, TBB)
        self.assertEqual(1.0, aggregates["replay_transmitted"]["true_ratio"])
        self.assertEqual(1.0, aggregates["rollback_success"]["true_ratio"])
        self.assertEqual(1.0, aggregates["policy_applied"]["true_ratio"])
        self.assertEqual({"VERIFIED": 2},
                         aggregates["tbb_verification_status"])
        self.assertEqual(2, aggregates["verification_to_apply_ms"]["count"])

    def collect_aggregates(self, run_root, scenario_id):
        document = mc.collect_scenario(scenario_id, [run_root],
                                       campaign_id="camp1")
        self.assertGreater(document["valid_measurement_count"], 0)
        return document["aggregates"]


# ------------------------------------------------------------- 결정성


class DeterminismTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = self._tmp.name
        self.addCleanup(self._tmp.cleanup)

    def test_same_input_renders_byte_identical(self):
        session = build_session(self.root, run_id="det", scenario_id=TYPE0,
                                ordinals=range(1, 4))
        first = mc.collect_scenario(TYPE0, [session], campaign_id="camp1")
        second = mc.collect_scenario(TYPE0, [session], campaign_id="camp1")
        self.assertEqual(mc.render(first), mc.render(second))

    def test_write_produces_the_five_expected_names(self):
        self.assertEqual(
            {"tbb-replay.json", "type0-baseline.json",
             "type0-si1-limit4.json", "type0-si0-limit0.json",
             "type0-si0-limit127.json", "type0-si511-limit4.json"},
            set(mc.SCENARIO_FILES.values()))
        self.assertEqual(6, len(mc.SCENARIO_FILES))
        # baseline은 접미사 없는 family ID다 — 공격 variant와 구분된다.
        self.assertEqual("type0-baseline.json",
                         mc.SCENARIO_FILES["SC-VDE-006-TYPE0-MAC"])

    def test_written_file_matches_render_and_is_stable(self):
        session = build_session(self.root, run_id="det2", scenario_id=TYPE0,
                                ordinals=[1])
        document = mc.collect_scenario(TYPE0, [session], campaign_id="camp1")
        out_dir = os.path.join(self.root, "out")
        path = mc.write_scenario_set(document, out_dir)
        first = Path(path).read_bytes()
        mc.write_scenario_set(document, out_dir)
        self.assertEqual(first, Path(path).read_bytes())
        self.assertEqual(mc.render(document), first)


if __name__ == "__main__":
    unittest.main()


class StatusLabelTest(unittest.TestCase):
    """status는 실제 target 수를 말한다 — 10 목표에 COMPLETE_20을 쓰지 않는다."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = self._tmp.name
        self.addCleanup(self._tmp.cleanup)

    def test_target_ten_reports_complete_ten(self):
        session = build_session(self.root, run_id="t10", scenario_id=TYPE0,
                                ordinals=range(1, 11))
        doc = mc.collect_scenario(TYPE0, [session], campaign_id="c",
                                  target=10, minimum=5)
        self.assertEqual(10, doc["valid_measurement_count"])
        self.assertEqual(10, doc["target_valid_measurements"])
        self.assertEqual("COMPLETE_10", doc["status"])

    def test_target_twenty_keeps_the_original_label(self):
        session = build_session(self.root, run_id="t20", scenario_id=TYPE0,
                                ordinals=range(1, 21))
        doc = mc.collect_scenario(TYPE0, [session], campaign_id="c")
        self.assertEqual("COMPLETE_20", doc["status"])
        self.assertEqual(mc.STATUS_COMPLETE, doc["status"])
