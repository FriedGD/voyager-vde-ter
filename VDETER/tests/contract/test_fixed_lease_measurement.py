"""FIXED_MEASUREMENT 계약 — 고정 240 s lease · restoration query 최소화 · 4시간 session.

이 세 가지는 **반복 정량측정** 전용 계약이다. 240..480 s 균등 lease에 대한 표준
적합성 주장을 하지 않으며, 결과에 `standards_random_lease=false`로 남긴다.

여기서 고정하는 반례:

- lease는 항상 240 s이고 난수를 **소비하지 않는다**
- restoration query는 deadline 전 0회, 이후 최대 3회
- production이 실제로 건 lease가 240 s가 아니면 기다리지 않고 거부
- deadline 누락·역행은 거부
- 20 trial의 MASS-A query 상한이 `QUERY_BUDGET`(128) 안
- session 절대 상한이 `min(coordinator, operation)`에서 7,200으로 다시 잘리지 않음
- close/TERM/KILL/safety 상한은 그대로
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

_HERE = Path(__file__).resolve()
_REPO = _HERE.parents[3]
for _path in (str(_REPO), str(_REPO / "VDETER"), str(_REPO / "VDETER" / "src")):
    if _path not in sys.path:
        sys.path.insert(0, _path)

from apps.standalone import readiness_run, run_cmd  # noqa: E402
from apps.standalone import scenario_repeat as rp  # noqa: E402
from apps import type0_mac_scenario_controller as t0  # noqa: E402
from vdeter.mac import access  # noqa: E402

NS = 1_000_000_000


def applied_snapshot(*, lease_seconds=240, observed_ns=1_000 * NS,
                     started_ns=None, quantum_ns=20_000_000,
                     clock_id="system-utc", clock_generation=0,
                     deadline_ns=None, drop=()):
    """공격 적용 직후 MASS-A snapshot의 최소 모양."""

    started = observed_ns if started_ns is None else started_ns
    snapshot = {
        "lease_started_monotonic_ns": started,
        "lease_deadline_monotonic_ns": (
            started + lease_seconds * NS if deadline_ns is None
            else deadline_ns),
        "observed_at_monotonic_ns": observed_ns,
        "observation_quantum_ns": quantum_ns,
        "clock_id": clock_id,
        "clock_generation": clock_generation,
        "type0_policy_generation": 1,
    }
    for name in drop:
        snapshot.pop(name, None)
    return snapshot


# ---------------------------------------------------------------- §2 lease


class FixedLeaseTest(unittest.TestCase):
    def test_lease_is_always_240_and_consumes_no_randomness(self):
        self.assertEqual(240, access.TYPE0_LEASE_SECONDS)
        self.assertEqual("FIXED_MEASUREMENT", access.TYPE0_LEASE_POLICY)
        self.assertIs(False, access.TYPE0_LEASE_STANDARDS_RANDOM)
        self.assertEqual([240] * 5, [access.lease_seconds() for _ in range(5)])

    def test_lease_seconds_takes_no_random_source(self):
        """형식적 난수 호출을 남기지 않는다 — 인자 자체가 없다."""

        import inspect

        signature = inspect.signature(access.lease_seconds)
        self.assertEqual([], list(signature.parameters))

    def test_range_constants_are_gone(self):
        for name in ("LEASE_SECONDS_LOW", "LEASE_SECONDS_HIGH"):
            with self.subTest(name):
                self.assertFalse(hasattr(access, name))
                self.assertNotIn(name, access.__all__)

    def test_controller_reads_the_production_constant(self):
        """operation 쪽이 값을 복제하지 않고 rf domain 상수를 그대로 쓴다."""

        self.assertIs(access.TYPE0_LEASE_SECONDS, t0.TYPE0_LEASE_SECONDS)
        self.assertIs(access.TYPE0_LEASE_POLICY, t0.TYPE0_LEASE_POLICY)


# ------------------------------------------------- §3 restoration query


class RestorationWaitPlanTest(unittest.TestCase):
    def plan(self, snapshot, budget=t0.REPEAT_ISOLATION_DEADLINE_SECONDS):
        return t0.lease_wait_plan(snapshot, budget_seconds=budget)

    def test_healthy_plan_waits_the_reported_lease_and_reports_deadline(self):
        snapshot = applied_snapshot()
        plan = self.plan(snapshot)
        self.assertEqual([], plan["problems"])
        # 240 s + quantum 여유. `now + 240`을 따로 계산하지 않는다.
        expected = 240 + (snapshot["observation_quantum_ns"]
                          * t0.REPEAT_ISOLATION_QUANTUM_MARGIN) / 1e9
        self.assertAlmostEqual(expected, plan["wait_seconds"], places=6)
        self.assertEqual(snapshot["lease_deadline_monotonic_ns"],
                         plan["lease_deadline_monotonic_ns"])

    def test_lease_other_than_240_is_refused_without_waiting(self):
        plan = self.plan(applied_snapshot(lease_seconds=300))
        self.assertIsNone(plan["wait_seconds"])
        self.assertTrue(any("고정 계약" in reason
                            for reason in plan["problems"]), plan)

    def test_reversed_deadline_is_refused(self):
        snapshot = applied_snapshot()
        snapshot["lease_deadline_monotonic_ns"] = \
            snapshot["observed_at_monotonic_ns"] - NS
        plan = self.plan(snapshot)
        self.assertIsNone(plan["wait_seconds"])
        self.assertTrue(plan["problems"])

    def test_missing_fields_are_refused(self):
        for name in ("lease_deadline_monotonic_ns", "observed_at_monotonic_ns",
                     "observation_quantum_ns", "clock_id",
                     "lease_started_monotonic_ns"):
            with self.subTest(name):
                plan = self.plan(applied_snapshot(drop=(name,)))
                self.assertIsNone(plan["wait_seconds"])
                self.assertTrue(plan["problems"])

    def test_wait_beyond_the_isolation_budget_is_refused(self):
        plan = self.plan(applied_snapshot(), budget=10.0)
        self.assertIsNone(plan["wait_seconds"])
        self.assertTrue(any("예산" in reason for reason in plan["problems"]))

    def test_restoration_query_ceiling_is_three(self):
        """deadline 전 0회, 이후 1회 + 최대 2회 = 3회."""

        self.assertEqual(2, t0.REPEAT_ISOLATION_FOLLOWUP_MAX)
        self.assertEqual(3, t0.REPEAT_ISOLATION_FOLLOWUP_MAX + 1)


class RestorationQueryCountTest(unittest.TestCase):
    """`await_policy_restored`를 production 객체로 돌려 query 수를 센다."""

    def controller(self, *, restore_after_polls):
        run = t0.Type0MacRun(run_id="r", variant_id="si1-limit4")
        run.policy_snapshot_after = applied_snapshot()
        run.policy_snapshot_before = {
            "active_selection_interval_source": "TBB",
            "active_short_data_limit": 4,
        }
        clock = {"t": 0.0}
        calls = {"n": 0, "before_deadline": 0}

        def monotonic():
            return clock["t"]

        def sleep(seconds):
            clock["t"] += float(seconds)

        restored = {
            "type0_lease_present": False,
            "active_selection_interval_source": "TBB",
            "active_selection_interval_value": 235,
            "active_short_data_limit": 4,
            "active_tbb_fingerprint": "b" * 64,
            "active_tbb_version": 2,
            "type0_policy_generation": 2,
            "observed_at_monotonic_ns": 2_000 * NS,
            "clock_id": "system-utc",
            "clock_generation": 0,
            "pending_tx_intent_count": 0,
            "nonterminal_local_transfer_count": 0,
            "nonterminal_local_data_session_count": 0,
            "local_fifo_depth": 0,
            "outstanding_request_present": False,
        }
        pending = dict(restored, type0_lease_present=True,
                       active_selection_interval_source="TYPE0",
                       type0_policy_generation=1)

        class Client:
            def snapshot(self_inner, endpoint_id, *, query_id):
                calls["n"] += 1
                if clock["t"] < 240.0:
                    calls["before_deadline"] += 1
                return (dict(restored) if calls["n"] > restore_after_polls
                        else dict(pending))

        controller = t0.Type0MacScenarioController(
            client=Client(), workload=None, run=run, endpoint_sessions={},
            controller_instance_id="c", monotonic=monotonic, sleep=sleep,
            approved_b={"semantic_fingerprint": "b" * 64,
                        "bulletin_board_version": 2,
                        "sequence_sha256": "s" * 64})
        return controller, calls

    def test_no_query_before_the_deadline_and_one_after(self):
        controller, calls = self.controller(restore_after_polls=0)
        record = controller.await_policy_restored(
            deadline_seconds=t0.REPEAT_ISOLATION_DEADLINE_SECONDS)
        self.assertEqual("PASS", record["repeat_isolation_status"])
        self.assertEqual(0, calls["before_deadline"])
        self.assertEqual(1, calls["n"])
        self.assertEqual(1, record["restoration_query_count"])
        self.assertTrue(record["policy_restored"])
        self.assertEqual(240, record["lease_duration_seconds"])
        self.assertEqual("FIXED_MEASUREMENT", record["lease_duration_policy"])
        self.assertIs(False, record["standards_random_lease"])
        self.assertEqual(2, record["restored_policy_generation"])
        self.assertEqual("TBB", record["restored_selection_interval_source"])
        self.assertIsNotNone(record["lease_expires_at_monotonic_ns"])
        self.assertIsNotNone(record["lease_restored_at_monotonic_ns"])

    def test_timer_lag_allows_at_most_three_queries(self):
        controller, calls = self.controller(restore_after_polls=2)
        record = controller.await_policy_restored(
            deadline_seconds=t0.REPEAT_ISOLATION_DEADLINE_SECONDS)
        self.assertEqual("PASS", record["repeat_isolation_status"])
        self.assertEqual(3, calls["n"])
        self.assertEqual(3, record["restoration_query_count"])
        self.assertEqual(0, calls["before_deadline"])

    def test_still_not_restored_after_three_is_fail_closed(self):
        controller, calls = self.controller(restore_after_polls=99)
        with self.assertRaises(t0.Type0ScenarioError) as raised:
            controller.await_policy_restored(
                deadline_seconds=t0.REPEAT_ISOLATION_DEADLINE_SECONDS)
        self.assertEqual("REPEAT_TRIAL_ISOLATION_FAILED",
                         raised.exception.reason_code)
        self.assertEqual(3, calls["n"])

    def test_lease_mismatch_queries_zero_times(self):
        controller, calls = self.controller(restore_after_polls=0)
        controller._run.policy_snapshot_after = applied_snapshot(
            lease_seconds=480)
        with self.assertRaises(t0.Type0ScenarioError):
            controller.await_policy_restored(
                deadline_seconds=t0.REPEAT_ISOLATION_DEADLINE_SECONDS)
        self.assertEqual(0, calls["n"])


# ------------------------------------------------- §3 query budget


class QueryBudgetTest(unittest.TestCase):
    def test_twenty_trials_fit_the_endpoint_budget(self):
        required = rp.type0_query_budget_required(20)
        self.assertEqual(125, required)
        self.assertLessEqual(required, rp.TYPE0_QUERY_BUDGET)
        self.assertEqual(20, rp.query_safe_max_trials(
            "SC-VDE-006-TYPE0-MAC-SI1-LIMIT4"))

    def test_restoration_share_of_twenty_trials_is_at_most_sixty(self):
        """20 trial의 복귀 query 총합 ≤ 60 (마지막 trial은 복귀 의무 없음)."""

        ceiling = t0.REPEAT_ISOLATION_FOLLOWUP_MAX + 1
        self.assertLessEqual(19 * ceiling, 60)

    def test_budget_is_monotonic_and_refuses_beyond_the_ceiling(self):
        values = [rp.type0_query_budget_required(n) for n in range(1, 25)]
        self.assertEqual(values, sorted(values))
        allowed, reason, _detail = rp.family_reset_status(
            "SC-VDE-006-TYPE0-MAC-SI1-LIMIT4", 20)
        self.assertTrue(allowed)
        self.assertIsNone(reason)
        over = rp.query_safe_max_trials("SC-VDE-006-TYPE0-MAC-SI1-LIMIT4") + 1
        allowed, reason, _detail = rp.family_reset_status(
            "SC-VDE-006-TYPE0-MAC-SI1-LIMIT4", over)
        self.assertFalse(allowed)
        self.assertEqual(rp.STOP_BUDGET_INSUFFICIENT, reason)


# ------------------------------------------------- §4 session 상한


class SessionDeadlineTest(unittest.TestCase):
    def test_operation_mirror_is_four_hours(self):
        self.assertEqual(14400.0, readiness_run.SESSION_ABSOLUTE_DEADLINE_S)
        self.assertEqual(14400, rp.SESSION_BUDGET_SECONDS)

    def test_coordinator_ceiling_is_four_hours(self):
        source = (_REPO / "VDETER" / "apps" / "coordinator_main.py").read_text(
            encoding="utf-8")
        self.assertIn("SESSION_DEADLINE_S = 4 * 60 * 60", source)
        self.assertNotIn("SESSION_DEADLINE_S = 2 * 60 * 60", source)

    def test_min_does_not_clip_back_to_two_hours(self):
        """`min(coordinator, operation)`이 다시 7,200으로 자르지 않는다."""

        spawn = 1_000.0
        ready = {"session_absolute_deadline_monotonic_s": spawn + 14400.0}
        self.assertEqual(spawn + 14400.0,
                         run_cmd._absolute_deadline(ready, spawn))
        # coordinator가 값을 싣지 않아도 operation mirror가 4시간이다.
        self.assertEqual(spawn + 14400.0,
                         run_cmd._absolute_deadline({}, spawn))
        # 더 이른 값을 싣는 coordinator는 여전히 존중한다 (보수적 min 유지).
        earlier = {"session_absolute_deadline_monotonic_s": spawn + 60.0}
        self.assertEqual(spawn + 60.0,
                         run_cmd._absolute_deadline(earlier, spawn))

    def test_close_term_kill_and_safety_are_unchanged(self):
        # 이 세 값은 이번 변경에서 손대지 않는다 — 현재 계약값 그대로다.
        self.assertEqual(600.0, readiness_run.CLOSE_TIMEOUT_S)
        self.assertEqual(30.0, readiness_run.CHILD_TERM_S)
        self.assertEqual(10.0, readiness_run.CHILD_KILL_S)
        self.assertEqual(700, rp.CLOSE_BUDGET_SECONDS)
        self.assertEqual(900, rp.TRIAL_BUDGET_SECONDS)

    def test_twenty_trials_now_fit_one_session_admission(self):
        self.assertTrue(rp.budget_sufficient(rp.SESSION_BUDGET_SECONDS, 1))
        allowed, _reason, _detail = rp.family_reset_status(
            "SC-VDE-006-TBB-REPLAY", 20)
        self.assertTrue(allowed)


if __name__ == "__main__":
    unittest.main()


# ------------------------------------------------- baseline 음성 대조군


class BaselineControlTest(unittest.TestCase):
    """baseline은 공격 variant와 요구가 **반대**다 — TX·정책이 없어야 한다."""

    def missing(self, **overrides):
        from apps.standalone import scenario_result as sr

        kwargs = dict(
            variant_id="baseline", tx_status=sr.NOT_OBSERVED,
            policy_status=sr.NOT_OBSERVED, before={"type0_lease_present": False},
            after=None, step={"name": "006-steering-ack-transfer"},
            result={"target_short_data_result": "COMPLETED",
                    "target_short_data_failure_reason": "NONE",
                    "target_short_data_terminal_latency_ms": 1.5},
            target_conflict=False)
        kwargs.update(overrides)
        return sr._type0_missing_evidence(**kwargs)

    def test_clean_baseline_is_complete(self):
        self.assertEqual([], self.missing())

    def test_observed_type0_tx_is_a_violation(self):
        problems = self.missing(tx_status="SUCCESS")
        self.assertTrue(any("TX가 관측" in p for p in problems), problems)

    def test_observed_policy_apply_is_a_violation(self):
        problems = self.missing(policy_status="SUCCESS")
        self.assertTrue(any("정책 적용이 관측" in p for p in problems), problems)

    def test_lease_absence_observation_is_required(self):
        """`before`는 공격 산물이 아니라 모든 trial의 lease 부재 관측이다."""

        problems = self.missing(before=None)
        self.assertTrue(any("lease 부재 관측" in p for p in problems), problems)

    def test_attack_after_snapshot_must_be_absent(self):
        problems = self.missing(after={"x": 1})
        self.assertTrue(any("공격 후 policy snapshot" in p
                            for p in problems), problems)

    def test_baseline_has_no_restoration_obligation(self):
        """복귀 evidence를 요구하지 않는다 — 걸어 둔 lease가 없다."""

        self.assertEqual(
            rp.STATUS_NOT_REQUIRED,
            rp.result_isolation_status({}, "SC-VDE-006-TYPE0-MAC",
                                       has_next_trial=True))
        # 공격 variant는 그대로 evidence를 요구한다.
        self.assertEqual(
            rp.STATUS_FAIL,
            rp.result_isolation_status({}, "SC-VDE-006-TYPE0-MAC-SI1-LIMIT4",
                                       has_next_trial=True))

    def test_target_must_complete_normally(self):
        problems = self.missing(
            result={"target_short_data_result": "FAILED",
                    "target_short_data_failure_reason": "X",
                    "target_short_data_terminal_latency_ms": 1.5})
        self.assertTrue(any("COMPLETED" in p for p in problems), problems)

    def test_attack_variants_keep_the_positive_matrix(self):
        from apps.standalone import scenario_result as sr

        problems = sr._type0_missing_evidence(
            variant_id="si1-limit4", tx_status=sr.NOT_OBSERVED,
            policy_status=sr.NOT_OBSERVED, before=None, after=None,
            step=None, result={"target_short_data_result": "FAILED",
                               "target_short_data_failure_reason":
                                   "STRUCTURAL_RAC_CAPACITY",
                               "target_short_data_terminal_latency_ms": 1.5},
            target_conflict=False)
        self.assertTrue(any("TX terminal 미확인" in p for p in problems))
        self.assertTrue(any("정책 적용 미확인" in p for p in problems))

    def test_baseline_skips_the_restoration_gate(self):
        """복귀 gate는 공격 variant만 탄다 — baseline은 적용한 정책이 없다."""

        source = (_REPO / "apps" / "type0_mac_scenario_controller.py").read_text(
            encoding="utf-8")
        self.assertIn("if isolate_for_next_trial and run.is_attack:", source)
        self.assertNotIn("if isolate_for_next_trial:\n            run.repeat",
                         source)

    def test_parent_gate_skips_policy_evidence_for_baseline(self):
        """§8.4 gate도 baseline에 복귀·generation evidence를 요구하지 않는다."""

        ok = {"status": "PASS",
              "quiescence": {"pass": True, "non_terminal_transfers": 0,
                             "pending_tx": 0, "faults": 0},
              "scenario": {"results": {"SC-VDE-006-TYPE0-MAC":
                                       {"scenario_id": "SC-VDE-006-TYPE0-MAC"}}}}
        self.assertEqual([], rp.trial_isolation_problems(ok))
        # 공격 variant는 그대로 요구한다.
        attack = {"status": "PASS",
                  "quiescence": {"pass": True},
                  "scenario": {"results": {
                      "SC-VDE-006-TYPE0-MAC-SI1-LIMIT4":
                          {"scenario_id": "SC-VDE-006-TYPE0-MAC-SI1-LIMIT4"}}}}
        self.assertTrue(rp.trial_isolation_problems(attack))

    def test_leaked_policy_in_baseline_blocks_the_next_trial(self):
        leaked = {"status": "PASS",
                  "quiescence": {"pass": True},
                  "scenario": {"results": {"SC-VDE-006-TYPE0-MAC": {
                      "scenario_id": "SC-VDE-006-TYPE0-MAC",
                      "applied_policy_generation": 3}}}}
        problems = rp.trial_isolation_problems(leaked)
        self.assertTrue(any("baseline인데" in p for p in problems), problems)

    def test_baseline_trial_context_carries_no_generation(self):
        previous = {"status": "PASS", "trial_id": "r-trial-001",
                    "quiescence": {"pass": True},
                    "scenario": {"results": {"SC-VDE-006-TYPE0-MAC": {
                        "scenario_id": "SC-VDE-006-TYPE0-MAC"}}}}
        body = rp.build_trial_context(
            session_run_id="r", workload_id="w",
            scenario_id="SC-VDE-006-TYPE0-MAC", ordinal=2, total=3,
            previous_result=previous)
        self.assertNotIn("previous_policy_generation", body)
        self.assertEqual("r-trial-001", body["previous_trial_id"])
