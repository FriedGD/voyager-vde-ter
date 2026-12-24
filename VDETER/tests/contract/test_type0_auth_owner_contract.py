"""Type 0 인증 owner·offline verifier·결과 요약 계약 — 예산 기준점, 잔류 명시성, 요약 집계.

외부 검토 P2~P4에 대응한다. 세 endpoint 기록 시각으로 10초·30초 예산을 판정하고, 잔류 count는
누락·None·bool을 0으로 읽지 않으며, 결과 요약은 endpoint별 중첩 잔류를 명시적으로 집계한다.
"""

from __future__ import annotations

import importlib.util
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

from apps import type0_auth_scenario_controller as owner
from apps.standalone import scenario_result

_VDETER_ROOT = Path(__file__).resolve().parents[2]


def _load_verifier():
    spec = importlib.util.spec_from_file_location(
        "type0_auth_verify_for_owner_tests", _VDETER_ROOT / "tools" / "type0_auth_verify.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


verifier = _load_verifier()

ACCEPTED_NS = 1_000_000_000
NS = 1_000_000_000


def _controller(run):
    return owner.Type0AuthScenarioController(
        client=None, event_port=None, run=run, vector=(235, 4, 0),
        monotonic=lambda: 0.0, sleep=lambda _seconds: None)


def _tx_terminal(last_terminal_ns):
    return {
        "tx_terminal": owner.TX_COMPLETED, "status": "OK", "legacy_type0_transmitted": False,
        "packet_count": 2, "base_frame": 10, "slot_map_digest": "d", "clock_id": "c",
        "clock_generation": 1, "signed_timestamp": 5, "certificate_fingerprint": "00" * 6,
        "canonical_type0_sha256": "0" * 64,
        "fragments": [
            {"fragment_index": "0", "frame_ordinal": 10, "terminal_status": "PHY_TX_COMPLETED",
             "state": "TERMINAL", "packet_length": 54, "packet_sha256": "a" * 64,
             "tx_packet_artifact_sha256": "a" * 64,
             "terminal_monotonic_ns": ACCEPTED_NS + 3 * NS},
            {"fragment_index": "1", "frame_ordinal": 11, "terminal_status": "PHY_TX_COMPLETED",
             "state": "TERMINAL", "packet_length": 54, "packet_sha256": "b" * 64,
             "tx_packet_artifact_sha256": "b" * 64,
             "terminal_monotonic_ns": last_terminal_ns},
        ],
    }


class BudgetReferenceTest(unittest.TestCase):
    """10초·30초 예산은 controller 발견 시각이 아니라 endpoint가 기록한 monotonic 시각으로 판정한다."""

    def _run(self):
        run = owner.Type0AuthRun(run_id="budget")
        run.trigger_accepted = {"flow_id": "f", "trigger_accepted_monotonic_ns": ACCEPTED_NS}
        return run

    def test_tx_terminal_after_ten_seconds_is_rejected_even_if_discovered(self):
        run = self._run()
        with self.assertRaises(owner.Type0AuthScenarioError) as caught:
            _controller(run)._check_tx_terminal(_tx_terminal(ACCEPTED_NS + 10 * NS + 1))
        self.assertEqual("AUTH_TX_BUDGET_EXCEEDED", caught.exception.reason_code)
        self.assertEqual(10 * NS + 1, run.wait_terminal["tx_elapsed_ns"])
        self.assertEqual(10 * NS, run.wait_terminal["tx_budget_ns"])

    def test_tx_terminal_at_budget_boundary_is_accepted(self):
        run = self._run()
        _controller(run)._check_tx_terminal(_tx_terminal(ACCEPTED_NS + 10 * NS))
        self.assertEqual(ACCEPTED_NS + 10 * NS, run.tx_last_terminal_monotonic_ns)
        self.assertEqual(10 * NS, run.wait_terminal["tx_elapsed_ns"])

    def test_tx_terminal_without_endpoint_time_is_rejected(self):
        run = self._run()
        terminal = _tx_terminal(ACCEPTED_NS + NS)
        terminal["fragments"][1]["terminal_monotonic_ns"] = None
        with self.assertRaises(owner.Type0AuthScenarioError) as caught:
            _controller(run)._check_tx_terminal(terminal)
        self.assertEqual("AUTH_TX_TERMINAL_TIME_MISSING", caught.exception.reason_code)
        run.trigger_accepted = {"flow_id": "f"}
        with self.assertRaises(owner.Type0AuthScenarioError) as caught:
            _controller(run)._check_tx_terminal(_tx_terminal(ACCEPTED_NS + NS))
        self.assertEqual("AUTH_TX_TERMINAL_TIME_MISSING", caught.exception.reason_code)

    def test_rx_applied_after_thirty_seconds_is_rejected(self):
        run = self._run()
        run.tx_last_terminal_monotonic_ns = ACCEPTED_NS + 5 * NS
        record = {"outcome": "APPLIED",
                  "observed_at_monotonic_ns": ACCEPTED_NS + 5 * NS + 30 * NS + 1,
                  "details": {}}
        with self.assertRaises(owner.Type0AuthScenarioError) as caught:
            _controller(run)._check_rx_applied(record)
        self.assertEqual("AUTH_RX_BUDGET_EXCEEDED", caught.exception.reason_code)
        self.assertEqual(30 * NS + 1, run.wait_terminal["rx_elapsed_ns"])

    def test_rx_applied_without_terminal_time_is_rejected(self):
        run = self._run()
        run.tx_last_terminal_monotonic_ns = ACCEPTED_NS
        with self.assertRaises(owner.Type0AuthScenarioError) as caught:
            _controller(run)._check_rx_applied({"outcome": "APPLIED", "details": {}})
        self.assertEqual("AUTH_RX_TERMINAL_TIME_MISSING", caught.exception.reason_code)
        run.tx_last_terminal_monotonic_ns = None
        with self.assertRaises(owner.Type0AuthScenarioError) as caught:
            _controller(run)._check_rx_applied(
                {"outcome": "APPLIED", "observed_at_monotonic_ns": ACCEPTED_NS, "details": {}})
        self.assertEqual("AUTH_RX_TERMINAL_TIME_MISSING", caught.exception.reason_code)

    def test_classify_budget_conditions_read_recorded_values(self):
        run = owner.Type0AuthRun(run_id="r")
        self.assertFalse(owner.classify(run)["conditions"]["tx_within_budget"])
        run.wait_terminal = {"tx_elapsed_ns": 10 * NS, "tx_budget_ns": 10 * NS,
                             "rx_elapsed_ns": 30 * NS + 1, "rx_budget_ns": 30 * NS}
        conditions = owner.classify(run)["conditions"]
        self.assertTrue(conditions["tx_within_budget"])
        self.assertFalse(conditions["rx_within_budget"])


class _Clock:
    """가상 monotonic 시계 — `sleep`이 시간을 전진시킨다."""

    def __init__(self, start_seconds: float) -> None:
        self.now = float(start_seconds)

    def monotonic(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.now += float(seconds)


class _SilentEvents:
    """terminal이 오지 않는 event port."""

    def tx_terminal(self, _endpoint_id, _flow_id):
        return None

    def new_rx_terminals(self, _endpoint_id):
        return []


class _AcceptingClient:
    def __init__(self, accepted_monotonic_ns: int) -> None:
        self.accepted_monotonic_ns = accepted_monotonic_ns

    def type0_auth_tx(self, *, step_id, expected_vector):
        return {"flow_id": step_id, "phase": "ENCODING", "status": "ACCEPTED",
                "trigger_accepted_monotonic_ns": self.accepted_monotonic_ns,
                "trigger_accepted_utc_ns": 0, "provisional_base_frame": 1}


class WaitDeadlineReferenceTest(unittest.TestCase):
    """결과가 오지 않을 때의 대기 마감도 endpoint가 기록한 시각에서 시작한다."""

    def test_tx_wait_ends_ten_seconds_after_endpoint_acceptance_not_rpc_response(self):
        # endpoint는 95 s에 수락했고 controller는 5 s 늦은 100 s에 응답을 받았다.
        clock = _Clock(100.0)
        run = owner.Type0AuthRun(run_id="wait")
        controller = owner.Type0AuthScenarioController(
            client=_AcceptingClient(95 * NS), event_port=_SilentEvents(), run=run,
            vector=(235, 4, 0), monotonic=clock.monotonic, sleep=clock.sleep)
        controller.trigger()
        with self.assertRaises(owner.Type0AuthScenarioError) as caught:
            controller.await_tx_terminal()
        self.assertEqual("AUTH_TX_TERMINAL_TIMEOUT", caught.exception.reason_code)
        # 수락 +10 s = 105 s에 끝난다 (응답 +10 s = 110 s가 아니다).
        self.assertLess(clock.now, 106.0)
        self.assertGreaterEqual(clock.now, 105.0)
        self.assertEqual(105 * NS, run.wait_terminal["tx_deadline_monotonic_ns"])
        self.assertEqual(5 * NS, run.wait_terminal["tx_response_skew_ns"])
        self.assertEqual("TIMEOUT", run.wait_terminal["tx"])

    def test_rx_wait_ends_thirty_seconds_after_last_tx_terminal_not_discovery(self):
        # ROC 마지막 terminal 200 s, controller는 204 s에 발견했다.
        clock = _Clock(204.0)
        run = owner.Type0AuthRun(run_id="wait")
        run.tx_terminal = {"tx_terminal": owner.TX_COMPLETED}
        run.tx_last_terminal_monotonic_ns = 200 * NS
        run.tx_terminal_observed_monotonic_ns = 204 * NS
        controller = owner.Type0AuthScenarioController(
            client=None, event_port=_SilentEvents(), run=run, vector=(235, 4, 0),
            monotonic=clock.monotonic, sleep=clock.sleep)
        with self.assertRaises(owner.Type0AuthScenarioError) as caught:
            controller.await_rx_applied()
        self.assertEqual("AUTH_RX_APPLY_TIMEOUT", caught.exception.reason_code)
        self.assertLess(clock.now, 231.0)
        self.assertGreaterEqual(clock.now, 230.0)
        self.assertEqual(230 * NS, run.wait_terminal["rx_deadline_monotonic_ns"])
        self.assertEqual(4 * NS, run.wait_terminal["rx_discovery_skew_ns"])

    def test_rx_wait_ends_on_an_expired_candidate_terminal(self):
        """Packet 1 미수신으로 MASS-A 후보가 frame N+1 수신 종결에서 정리되면 30초를 기다리지 않고
        그 terminal로 실패 종결한다 (예산 TIMEOUT이 아니라 AUTH_RX_EXPIRED)."""

        class _ExpiredEvents(_SilentEvents):
            def __init__(self):
                self.sent = False

            def new_rx_terminals(self, _endpoint_id):
                if self.sent:
                    return []
                self.sent = True
                return [{"outcome": "EXPIRED",
                         "reason_code": "TYPE0_AUTH_FRAGMENT1_NOT_RECEIVED",
                         "observed_at_monotonic_ns": 203 * NS,
                         "details": {"canonical_type0_sha256": "c" * 64,
                                     "settled_frame_ordinal": 2}}]

        clock = _Clock(204.0)
        run = owner.Type0AuthRun(run_id="wait")
        run.tx_terminal = {"tx_terminal": owner.TX_COMPLETED, "canonical_type0_sha256": "c" * 64}
        run.tx_last_terminal_monotonic_ns = 200 * NS
        run.tx_terminal_observed_monotonic_ns = 204 * NS
        controller = owner.Type0AuthScenarioController(
            client=None, event_port=_ExpiredEvents(), run=run, vector=(235, 4, 0),
            monotonic=clock.monotonic, sleep=clock.sleep)
        with self.assertRaises(owner.Type0AuthScenarioError) as caught:
            controller.await_rx_applied()
        self.assertEqual("AUTH_RX_EXPIRED", caught.exception.reason_code)
        self.assertEqual("EXPIRED", run.wait_terminal["rx"])
        self.assertEqual("TYPE0_AUTH_FRAGMENT1_NOT_RECEIVED", run.rx_terminal["reason_code"])
        self.assertLess(clock.now, 205.0)

    def test_rx_wait_without_tx_terminal_time_is_refused(self):
        run = owner.Type0AuthRun(run_id="wait")
        run.tx_terminal_observed_monotonic_ns = 0
        controller = owner.Type0AuthScenarioController(
            client=None, event_port=_SilentEvents(), run=run, vector=(235, 4, 0),
            monotonic=lambda: 0.0, sleep=lambda _s: None)
        with self.assertRaises(owner.Type0AuthScenarioError) as caught:
            controller.await_rx_applied()
        self.assertEqual("AUTH_RX_TERMINAL_TIME_MISSING", caught.exception.reason_code)


class _CleanedClient:
    def __init__(self, per_endpoint=None) -> None:
        self.per_endpoint = per_endpoint or {}

    def type0_auth_cleanup(self, endpoint_id, *, step_id):
        body = {name: 0 for name in owner.AUTH_RESIDUAL_COUNT_FIELDS}
        body.update({"status": "CLEANED", "tx_cancelled": False, "receiver_released": True,
                     "capability_cleared": True, "type0_auth_tx_flow_present": endpoint_id == "ROC",
                     "type0_auth_tx_flow_outcome": owner.TX_COMPLETED if endpoint_id == "ROC" else None,
                     "type0_lease_present": False, "lease_expiry_timer_count": 0,
                     "lease_timer_bound": None, "type0_policy_generation": 0})
        body.update(self.per_endpoint.get(endpoint_id, {}))
        return body


class CleanupJudgementTest(unittest.TestCase):
    def _controller(self, client, workload_cleanup=None):
        run = owner.Type0AuthRun(run_id="cleanup")
        return run, owner.Type0AuthScenarioController(
            client=client, event_port=_SilentEvents(), run=run, vector=(235, 4, 0),
            workload_cleanup=workload_cleanup, monotonic=lambda: 0.0, sleep=lambda _s: None)

    def test_measured_cleanup_passes_and_records_each_endpoint(self):
        run, controller = self._controller(_CleanedClient())
        terminal = controller.cleanup()
        self.assertEqual("PASS", terminal["status"])
        self.assertEqual(set(owner.ENDPOINTS), set(terminal["endpoints"]))
        self.assertEqual(set(owner.ENDPOINTS), set(run.residual_after_cleanup))
        self.assertTrue(terminal["submissions_stopped"])

    def test_optional_workload_cleanup_fail_marks_cleanup_fail(self):
        run, controller = self._controller(_CleanedClient(), workload_cleanup=lambda: {"status": "FAIL"})
        terminal = controller.cleanup()
        self.assertEqual("FAIL", terminal["status"])
        self.assertEqual({"status": "FAIL"}, terminal["workload"])

    def test_residual_or_pairing_or_flow_problems_fail_cleanup(self):
        cases = {
            "pending": {"MASS-A": {"type0_auth_pending_candidate_count": 1}},
            "timer_without_lease": {"MASS-B": {"lease_expiry_timer_count": 1}},
            "flow_not_terminal": {"ROC": {"type0_auth_tx_flow_outcome": None}},
        }
        for name, per_endpoint in cases.items():
            with self.subTest(name):
                _run, controller = self._controller(_CleanedClient(per_endpoint))
                terminal = controller.cleanup()
                self.assertEqual("FAIL", terminal["status"], terminal["problems"])
                self.assertTrue(terminal["problems"])


class VerifierCleanupChecksTest(unittest.TestCase):
    def _detail_root(self, roc_outcome, mass_a_timers):
        root = Path(tempfile.mkdtemp(prefix="type0-auth-cleanup-verify-"))
        self.addCleanup(lambda: shutil.rmtree(root, ignore_errors=True))
        zero = {name: 0 for name in verifier.RESIDUAL_COUNT_FIELDS}

        def entry(endpoint_id):
            body = dict(zero)
            body.update({"status": "CLEANED", "type0_lease_present": endpoint_id == "MASS-A",
                         "lease_expiry_timer_count": mass_a_timers if endpoint_id == "MASS-A" else 0,
                         "lease_timer_bound": (mass_a_timers == 1) if endpoint_id == "MASS-A" else None,
                         "type0_auth_tx_flow_present": endpoint_id == "ROC",
                         "type0_auth_tx_flow_outcome": roc_outcome if endpoint_id == "ROC" else None})
            return body

        detail = {
            "scenario_id": "SC-VDE-TYPE0-AUTH", "profile_id": "type0-auth", "trigger_count": 1,
            "residual": {name: dict(zero) for name in ("ROC", "MASS-A", "MASS-B")},
            "cleanup_terminal": {"status": "PASS",
                                 "endpoints": {name: entry(name) for name in ("ROC", "MASS-A", "MASS-B")}},
        }
        (root / verifier.RUN_DETAIL_NAME).write_text(json.dumps(detail), encoding="utf-8")
        (root / verifier.VERDICT_NAME).write_text(json.dumps({"exit_code": 1, "reason_code": "x"}),
                                                  encoding="utf-8")
        return root

    def _codes(self, root, dimension):
        result = verifier.verify_run(root)
        return {item["code"] for item in result["findings"] if item["dimension"] == dimension}

    def _with(self, root, **changes):
        path = root / verifier.RUN_DETAIL_NAME
        detail = json.loads(path.read_text(encoding="utf-8"))
        detail.update(changes)
        path.write_text(json.dumps(detail), encoding="utf-8")
        return root

    def test_missing_mass_b_post_snapshot_is_a_finding(self):
        explicit = {"type0_lease_present": True, "lease_expiry_timer_count": 1, "lease_timer_bound": True}
        cases = {
            "absent": ({}, "MASS_B_SNAPSHOT_MISSING"),
            "timer_count_missing": ({"peer_snapshots_after": {"MASS-B": {"type0_lease_present": False}}},
                                    "MASS_B_SNAPSHOT_NOT_EXPLICIT"),
            "lease_flag_missing": ({"peer_snapshots_after": {"MASS-B": {"lease_expiry_timer_count": 0}}},
                                   "MASS_B_SNAPSHOT_NOT_EXPLICIT"),
        }
        for name, (changes, code) in cases.items():
            with self.subTest(name):
                root = self._with(self._detail_root(verifier.TX_COMPLETED, 1), **changes)
                self.assertIn(code, self._codes(root, "cleanup"))
        root = self._with(self._detail_root(verifier.TX_COMPLETED, 1),
                          peer_snapshots_after={"MASS-B": explicit})
        codes = self._codes(root, "cleanup")
        self.assertFalse({"MASS_B_SNAPSHOT_MISSING", "MASS_B_SNAPSHOT_NOT_EXPLICIT",
                          "MASS_B_LEASE_TIMER_PAIR_INVALID", "MASS_B_TIMER_WITHOUT_LEASE"} & codes)

    def test_missing_generation_baseline_is_a_finding(self):
        before = {"type0_lease_present": False, "lease_expiry_timer_count": 0}
        root = self._with(self._detail_root(verifier.TX_COMPLETED, 1), policy_snapshot_before=before)
        self.assertIn("GENERATION_BASELINE_MISSING", self._codes(root, "policy"))
        root = self._with(self._detail_root(verifier.TX_COMPLETED, 1),
                          policy_snapshot_before=dict(before, type0_policy_generation=0))
        self.assertNotIn("GENERATION_BASELINE_MISSING", self._codes(root, "policy"))

    def test_cleanup_answers_are_rechecked_for_pairing_and_flow_terminal(self):
        good = verifier.verify_run(self._detail_root(verifier.TX_COMPLETED, 1))
        codes = {item["code"] for item in good["findings"] if item["dimension"] == "cleanup"}
        self.assertNotIn("CLEANUP_LEASE_TIMER_PAIR_INVALID", codes)
        self.assertNotIn("CLEANUP_TX_FLOW_NOT_TERMINAL", codes)
        bad = verifier.verify_run(self._detail_root(None, 0))
        codes = {item["code"] for item in bad["findings"] if item["dimension"] == "cleanup"}
        self.assertIn("CLEANUP_LEASE_TIMER_PAIR_INVALID", codes)
        self.assertIn("CLEANUP_TX_FLOW_NOT_TERMINAL", codes)


class ResidualExplicitnessTest(unittest.TestCase):
    def test_pending_problems_require_explicit_integer_zero(self):
        complete = {name: 0 for name in owner.AUTH_RESIDUAL_COUNT_FIELDS}
        self.assertEqual([], owner.pending_problems(complete, endpoint_id="X"))
        for name in owner.AUTH_RESIDUAL_COUNT_FIELDS:
            for bad in (None, True, False, 1, "0"):
                with self.subTest(field=name, value=bad):
                    snapshot = dict(complete)
                    snapshot[name] = bad
                    self.assertEqual(1, len(owner.pending_problems(snapshot, endpoint_id="X")))
            missing = {key: value for key, value in complete.items() if key != name}
            self.assertEqual(1, len(owner.pending_problems(missing, endpoint_id="X")))

    def test_classify_residual_requires_all_three_endpoints_explicit(self):
        run = owner.Type0AuthRun(run_id="r")
        zero = {name: 0 for name in owner.AUTH_RESIDUAL_COUNT_FIELDS}
        run.residual = {"ROC": dict(zero), "MASS-A": dict(zero), "MASS-B": dict(zero)}
        self.assertTrue(owner.classify(run)["conditions"]["residual_zero_all_endpoints"])
        run.residual["MASS-B"]["type0_auth_link_candidate_count"] = None
        self.assertFalse(owner.classify(run)["conditions"]["residual_zero_all_endpoints"])
        run.residual = {"ROC": dict(zero), "MASS-A": dict(zero)}
        self.assertFalse(owner.classify(run)["conditions"]["residual_zero_all_endpoints"])
        run.residual = {}
        self.assertFalse(owner.classify(run)["conditions"]["residual_zero_all_endpoints"])

    def test_verifier_rejects_missing_or_implicit_residual(self):
        root = Path(tempfile.mkdtemp(prefix="type0-auth-residual-"))
        self.addCleanup(lambda: shutil.rmtree(root, ignore_errors=True))
        zero = {name: 0 for name in verifier.RESIDUAL_COUNT_FIELDS}
        detail = {
            "scenario_id": "SC-VDE-TYPE0-AUTH", "profile_id": "type0-auth", "trigger_count": 1,
            "residual": {"ROC": {}, "MASS-A": {"type0_auth_pending_candidate_count": None},
                         "MASS-B": dict(zero)},
            "cleanup_terminal": {"status": "PASS", "endpoints": {}},
        }
        (root / verifier.RUN_DETAIL_NAME).write_text(json.dumps(detail), encoding="utf-8")
        (root / verifier.VERDICT_NAME).write_text(
            json.dumps({"exit_code": 1, "reason_code": "x"}), encoding="utf-8")
        result = verifier.verify_run(root)
        cleanup_codes = {(item["code"], item["detail"].get("endpoint_id"))
                         for item in result["findings"] if item["dimension"] == "cleanup"}
        self.assertIn(("RESIDUAL_KEY_MISSING", "ROC"), cleanup_codes)
        self.assertIn(("RESIDUAL_NOT_EXPLICIT", "MASS-A"), cleanup_codes)
        self.assertNotIn(("RESIDUAL_KEY_MISSING", "MASS-B"), cleanup_codes)
        self.assertNotIn(("RESIDUAL_NOT_EXPLICIT", "MASS-B"), cleanup_codes)
        codes = {item["code"] for item in result["findings"]}
        self.assertIn("CLEANUP_ENDPOINTS_INCOMPLETE", codes)
        self.assertIn("TX_TIMING_MISSING", codes)
        self.assertNotEqual(0, result["exit_code"])


class ResultSummaryResidualTest(unittest.TestCase):
    def _build(self, residual):
        root = Path(tempfile.mkdtemp(prefix="type0-auth-result-"))
        self.addCleanup(lambda: shutil.rmtree(root, ignore_errors=True))
        detail = {
            "trigger_count": 1, "legacy_type0_tx_count": 0,
            "tx_terminal": {"tx_terminal": owner.TX_COMPLETED,
                            "fragments": [{"frame_ordinal": 1}, {"frame_ordinal": 2}],
                            "legacy_type0_transmitted": False},
            "rx_terminal": {"outcome": "APPLIED", "details": {"freshness_delta_seconds": 1}},
            "policy_snapshot_before": {"type0_policy_generation": 0},
            "policy_snapshot_after": {"type0_policy_generation": 1, "lease_timer_bound": True},
            "residual": residual, "mass_b": {"outcome": "APPLIED"},
        }
        (root / owner.RUN_DETAIL_NAME).write_text(json.dumps(detail), encoding="utf-8")
        (root / owner.VERDICT_NAME).write_text(json.dumps({"policy_applied": True}),
                                               encoding="utf-8")
        return scenario_result.build_scenario_result(
            scenario_id="SC-VDE-TYPE0-AUTH", run_id="r", workload_id="w", run_root=str(root),
            result={"status": "PASS"})

    def test_nested_residual_is_aggregated_explicitly(self):
        zero = {"type0_auth_pending_candidate_count": 0}
        obj = self._build({"ROC": dict(zero), "MASS-A": dict(zero), "MASS-B": dict(zero)})
        self.assertEqual(0, obj["result"]["residual_pending_candidates"])
        self.assertNotIn("residual_pending_timers", obj["result"])
        one = dict(zero, type0_auth_pending_candidate_count=1)
        obj = self._build({"ROC": dict(zero), "MASS-A": one, "MASS-B": dict(zero)})
        self.assertEqual(1, obj["result"]["residual_pending_candidates"])

    def test_incomplete_residual_is_not_read_as_zero(self):
        zero = {"type0_auth_pending_candidate_count": 0}
        obj = self._build({"ROC": dict(zero), "MASS-A": dict(zero)})
        self.assertIsNone(obj["result"]["residual_pending_candidates"])
        obj = self._build({"ROC": dict(zero), "MASS-A": dict(zero),
                           "MASS-B": {"type0_auth_pending_candidate_count": None}})
        self.assertIsNone(obj["result"]["residual_pending_candidates"])


if __name__ == "__main__":
    unittest.main()
