"""동일 시나리오 repeat 계약시험 — `scenario_result_and_repeat_spec.md` v1.4 §8~§10.

닫는 반례:

- §10.1  `--repeat` 없는 기존 호출의 CLI·result·cleanup 불변
- §10.10 trial ID·artifact·namespace 고유성, overwrite 0
- §10.11 Type 0 lease 잔존·policy 미복귀에서 다음 trial 거부
- §10.12 TBB 초기 A·re-arm·issued namespace 미복구에서 다음 trial 거부
- §10.13 첫 FAIL·INCOMPLETE·reset 실패 뒤 남은 trial RF/workload 0
- §10.14 absolute deadline·admission 부족에서 새 trial 0, bounded final close
- §10.15 session당 bring-up 1회, close 1회, workload만 N회
- §10.16 repeat artifact로 formal acceptance/qualification PASS를 선언하지 않음
"""

from __future__ import annotations

import ast as _ast
import json
import sys
import tempfile
import unittest
from pathlib import Path

_VDETER_ROOT = Path(__file__).resolve().parents[2]
_REPO_ROOT = _VDETER_ROOT.parent
for _path in (str(_REPO_ROOT), str(_VDETER_ROOT), str(_VDETER_ROOT / "src")):
    if _path not in sys.path:
        sys.path.insert(0, _path)

from apps.standalone import run_cmd, scenario_repeat as rp  # noqa: E402

_RUN = "repeat-run-001"
TYPE0 = "SC-VDE-006-TYPE0-MAC-SI1-LIMIT4"
TBB = "SC-VDE-006-TBB-REPLAY"


# ------------------------------------------------------------ §8.1 표면


class SurfaceTest(unittest.TestCase):
    def test_parse_requires_positive_integer(self):
        self.assertIsNone(rp.parse_repeat(None))
        self.assertEqual(1, rp.parse_repeat(1))
        self.assertEqual(3, rp.parse_repeat("3"))
        for bad in ("0", "-1", "x", "1.5", ""):
            with self.subTest(bad):
                with self.assertRaises(rp.RepeatRefused):
                    rp.parse_repeat(bad)

    def test_requires_one_explicit_scenario(self):
        for scenario in (None, ""):
            with self.subTest(scenario):
                with self.assertRaises(rp.RepeatRefused) as ctx:
                    rp.validate_surface(repeat=2, scenario=scenario)
                self.assertEqual("REPEAT_REQUIRES_EXPLICIT_SCENARIO",
                                 ctx.exception.reason_code)

    def test_rejects_case_both(self):
        with self.assertRaises(rp.RepeatRefused) as ctx:
            rp.validate_surface(repeat=2, scenario="SC-VDE-001",
                                certificate_case="both")
        self.assertEqual("REPEAT_SINGLE_CASE_ONLY", ctx.exception.reason_code)

    def test_no_repeat_is_never_constrained(self):
        rp.validate_surface(repeat=None, scenario=None)
        rp.validate_surface(repeat=None, scenario="SC-VDE-001",
                            certificate_case="both")

    def test_trial_id_format(self):
        self.assertEqual("%s-trial-001" % _RUN, rp.trial_id(_RUN, 1))
        self.assertEqual("%s-trial-012" % _RUN, rp.trial_id(_RUN, 12))


# ----------------------------------------------- §8.5 §8.6 family reset


class FamilyResetTest(unittest.TestCase):
    def test_single_trial_is_allowed_for_both_families(self):
        for scenario in (TYPE0, TBB):
            with self.subTest(scenario):
                allowed, reason, _detail = rp.family_reset_status(scenario, 1)
                self.assertTrue(allowed)
                self.assertIsNone(reason)

    def test_type0_supports_repeat_above_one(self):
        """child가 판정 뒤 cleanup 전에 정책 복귀를 관측할 수 있다 (§8.5)."""
        for count in (2, 5):
            with self.subTest(count=count):
                allowed, reason, _detail = rp.family_reset_status(TYPE0, count)
                self.assertTrue(allowed)
                self.assertIsNone(reason)

    def test_tbb_repeat_reuses_recovery_b(self):
        """v1.1은 recovery B를 다음 trial baseline으로 재사용한다."""
        for count in (2, 5):
            with self.subTest(count=count):
                allowed, reason, _detail = rp.family_reset_status(TBB, count)
                self.assertTrue(allowed)
                self.assertIsNone(reason)

    def test_type0_query_budget_formula_is_bounded(self):
        # v1.3 §8.10 — restoration query 상한 3으로 20 trial이 들어온다.
        self.assertEqual(125, rp.type0_query_budget_required(20))
        self.assertLessEqual(rp.type0_query_budget_required(20), 128)
        self.assertGreater(rp.type0_query_budget_required(21), 128)

    def test_requested_n_need_not_fit_one_session_at_pre_open(self):
        """v1.2 §8.8 — pre-open은 요청 N 전체가 들어가는지 묻지 않는다.

        v1.1은 `N*900+700 > 7200`이면 장치를 열기 전에 거부했다. 실측 trial이
        100~140 s인 TBB replay의 N=20조차 시작하지 못하게 만든 규칙이라, v1.2는
        상한값을 그대로 둔 채 "전부 들어가야 한다"는 조건만 뗐다.
        """
        self.assertGreater(20 * rp.TRIAL_BUDGET_SECONDS
                           + rp.CLOSE_BUDGET_SECONDS,
                           rp.SESSION_BUDGET_SECONDS)
        allowed, reason, _detail = rp.family_reset_status(TBB, 20)
        self.assertTrue(allowed)
        self.assertIsNone(reason)
        # Type 0도 시간 때문에 막히지 않는다. 막는다면 query budget 쪽이다.
        for count in (8, 13):
            with self.subTest(count=count):
                allowed, _reason, _detail = rp.family_reset_status(
                    TYPE0, count)
                self.assertTrue(allowed)

    def test_pre_open_still_refuses_when_one_trial_and_close_do_not_fit(self):
        """세션이 trial 하나와 close도 못 담으면 장치를 열기 전에 거부한다."""

        original = rp.SESSION_BUDGET_SECONDS
        rp.SESSION_BUDGET_SECONDS = rp.TRIAL_BUDGET_SECONDS + \
            rp.CLOSE_BUDGET_SECONDS - 1
        try:
            refusals = {
                scenario: rp.family_reset_status(scenario, 2)
                for scenario in (TYPE0, TBB)
            }
        finally:
            rp.SESSION_BUDGET_SECONDS = original
        for scenario, (allowed, reason, detail) in refusals.items():
            with self.subTest(scenario=scenario):
                self.assertFalse(allowed)
                self.assertEqual(rp.STOP_BUDGET_INSUFFICIENT, reason)
                self.assertIn("required=%d"
                              % (rp.TRIAL_BUDGET_SECONDS
                                 + rp.CLOSE_BUDGET_SECONDS), detail)

    def test_query_safe_max_trials_is_type0_only(self):
        """query 상한은 Type 0만 갖는다 — TBB에는 적용하지 않는다."""

        limit = rp.query_safe_max_trials(TYPE0)
        self.assertEqual(20, limit)
        self.assertLessEqual(rp.type0_query_budget_required(limit),
                             rp.TYPE0_QUERY_BUDGET)
        self.assertGreater(rp.type0_query_budget_required(limit + 1),
                           rp.TYPE0_QUERY_BUDGET)
        self.assertIsNone(rp.query_safe_max_trials(TBB))

    def test_type0_query_budget_rejects_independently_of_time_budget(self):
        original = rp.SESSION_BUDGET_SECONDS
        rp.SESSION_BUDGET_SECONDS = 40_000
        try:
            allowed, reason, _detail = rp.family_reset_status(TYPE0, 20)
            self.assertTrue(allowed)
            allowed, reason, detail = rp.family_reset_status(TYPE0, 21)
        finally:
            rp.SESSION_BUDGET_SECONDS = original
        self.assertFalse(allowed)
        self.assertEqual(rp.STOP_BUDGET_INSUFFICIENT, reason)
        self.assertIn("required=", detail)

    def test_unknown_scenario_repeat_above_one_is_fail_closed(self):
        allowed, reason, _detail = rp.family_reset_status("SC-VDE-005", 2)
        self.assertFalse(allowed)
        self.assertEqual(rp.STOP_RESET_UNAVAILABLE, reason)


# ------------------------------------------------------- §3.3 시간 예산


class BudgetTest(unittest.TestCase):
    def test_formula_is_trials_times_900_plus_700(self):
        self.assertTrue(rp.budget_sufficient(4 * 900 + 700, 4))
        self.assertFalse(rp.budget_sufficient(4 * 900 + 699, 4))
        self.assertTrue(rp.budget_sufficient(1 * 900 + 700, 1))
        self.assertFalse(rp.budget_sufficient(0, 1))

    def test_unknown_remaining_is_not_sufficient(self):
        for value in (None, "", "x"):
            with self.subTest(value):
                self.assertFalse(rp.budget_sufficient(value, 1))


# ------------------------------------------------------- §8.4 전환 gate


class IsolationGateTest(unittest.TestCase):
    def test_clean_previous_trial_allows_the_next(self):
        result = {"status": "PASS",
                  "quiescence": {"pass": True, "non_terminal_transfers": 0,
                                 "pending_tx": 0, "faults": 0}}
        self.assertEqual([], rp.trial_isolation_problems(result))

    def test_each_unmet_condition_blocks(self):
        cases = {
            "status": {"status": "FAIL", "quiescence": {"pass": True}},
            "quiescence": {"status": "PASS", "quiescence": {"pass": False}},
            "non_terminal": {"status": "PASS",
                             "quiescence": {"pass": True,
                                            "non_terminal_transfers": 2}},
            "pending_tx": {"status": "PASS",
                           "quiescence": {"pass": True, "pending_tx": 1}},
            "faults": {"status": "PASS",
                       "quiescence": {"pass": True, "faults": 3}},
        }
        for label, result in cases.items():
            with self.subTest(label):
                self.assertTrue(rp.trial_isolation_problems(result), label)

    def test_missing_previous_result_blocks(self):
        self.assertTrue(rp.trial_isolation_problems(None))
        self.assertTrue(rp.trial_isolation_problems({}))

    def test_namespace_conflict(self):
        issued = {"run-trial-001", "run-trial-002"}
        self.assertTrue(rp.namespace_conflict(issued, "run-trial-001"))
        self.assertFalse(rp.namespace_conflict(issued, "run-trial-003"))


class RepeatGateTest(unittest.TestCase):
    """production `_repeat_gate`의 동적 동작."""

    def setUp(self):
        self.lines = []

    def gate(self, results, ordinal, count, remaining):
        return run_cmd._repeat_gate(
            results, ordinal, count, deadline=remaining,
            clock=lambda: 0.0, out=self.lines.append)

    def ok_result(self):
        return {"status": "PASS",
                "quiescence": {"pass": True, "non_terminal_transfers": 0,
                               "pending_tx": 0, "faults": 0}}

    def test_first_trial_passes_with_budget(self):
        self.assertIsNone(self.gate([], 1, 2, 2 * 900 + 700))

    def test_budget_shortfall_blocks_before_any_workload(self):
        # v1.2: 첫 trial도 "한 회분+close"가 기준이다. 2회분이 안 들어간다는
        # 이유로는 막지 않는다.
        self.assertIsNone(self.gate([], 1, 2, 2 * 900 + 699))
        stop = self.gate([], 1, 2, 900 + 699)
        self.assertEqual(rp.STOP_BUDGET_INSUFFICIENT, stop)

    def test_budget_gates_only_the_next_trial_and_close(self):
        """v1.2 §8.8 — 남은 전체가 아니라 **다음 trial 하나**와 close만 본다.

        trial 2/20이고 남은 시간이 1,600 s면 잔여 19회는 못 담지만 다음 한 회는
        담기므로 제출한다. 1,599 s면 제출 0이다.
        """
        self.assertIsNone(self.gate([self.ok_result()], 2, 20, 900 + 700))
        self.assertEqual(rp.STOP_BUDGET_INSUFFICIENT,
                         self.gate([self.ok_result()], 2, 20, 900 + 699))
        # 첫 trial도 같은 기준이다 — N이 커도 한 회분만 요구한다.
        self.assertIsNone(self.gate([], 1, 20, 900 + 700))
        self.assertEqual(rp.STOP_BUDGET_INSUFFICIENT,
                         self.gate([], 1, 20, 900 + 699))

    def test_dirty_previous_trial_blocks_the_next(self):
        dirty = {"status": "PASS", "quiescence": {"pass": True,
                                                  "non_terminal_transfers": 1}}
        stop = self.gate([dirty], 2, 2, 10_000)
        self.assertEqual(rp.STOP_ISOLATION_FAILED, stop)

    def test_failed_previous_trial_blocks_the_next(self):
        stop = self.gate([{"status": "FAIL"}], 2, 2, 10_000)
        self.assertEqual(rp.STOP_ISOLATION_FAILED, stop)


# ------------------------------------------------------------ §9 요약


class SummaryTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / _RUN
        self.root.mkdir(parents=True)

    def result_file(self, workload_id, payload=None):
        wdir = self.root / "workloads" / workload_id
        wdir.mkdir(parents=True, exist_ok=True)
        (wdir / "scenario-result.json").write_text(
            json.dumps(payload or {"artifact_type": "x"}, sort_keys=True),
            encoding="utf-8")

    def build(self, trials, stop_reason, close="PASS", requested=None):
        return rp.build_repeat_summary(
            scenario_id=TYPE0, run_id=_RUN,
            requested=requested if requested is not None else len(trials),
            trials=trials, stop_reason=stop_reason,
            hardware_bringup_count=1, session_close_status=close,
            run_root=self.root)

    def test_schema_and_counts(self):
        self.result_file("w1")
        summary = self.build(
            [{"ordinal": 1, "trial_id": rp.trial_id(_RUN, 1),
              "workload_id": "w1", "status": rp.STATUS_PASS},
             {"ordinal": 2, "trial_id": rp.trial_id(_RUN, 2),
              "workload_id": None, "status": rp.STATUS_NOT_RUN}],
            rp.STOP_BUDGET_INSUFFICIENT)
        self.assertEqual(rp.SUMMARY_ARTIFACT_TYPE, summary["artifact_type"])
        self.assertEqual("DERIVED_NON_AUTHORITATIVE", summary["authority"])
        self.assertEqual(2, summary["requested_trials"])
        self.assertEqual(1, summary["completed_trials"])
        self.assertEqual(1, summary["passed_trials"])
        self.assertEqual(1, summary["stopped_after_trial"])
        self.assertEqual(rp.STOP_BUDGET_INSUFFICIENT, summary["stop_reason"])
        self.assertEqual(1, summary["hardware_bringup_count"])
        self.assertEqual("PASS", summary["session_close_status"])
        self.assertEqual("NON_QUALIFYING_MEASUREMENT",
                         summary["qualification_status"])
        self.assertEqual("PASS", summary["trials"][0]["scenario_status"])
        self.assertEqual("PASS", summary["trials"][0]["isolation_status"])
        self.assertEqual("NOT_RUN", summary["trials"][1]["scenario_status"])
        self.assertEqual("NOT_REQUIRED",
                         summary["trials"][1]["isolation_status"])

    def test_status_axes_are_combined_without_hiding_isolation_failure(self):
        self.assertEqual(
            rp.STATUS_PASS,
            rp.trial_status(rp.STATUS_PASS, rp.STATUS_PASS))
        self.assertEqual(
            rp.STATUS_PASS,
            rp.trial_status(rp.STATUS_PASS, rp.STATUS_NOT_REQUIRED))
        self.assertEqual(
            rp.STATUS_FAIL,
            rp.trial_status(rp.STATUS_PASS, rp.STATUS_FAIL))
        self.assertEqual(
            rp.STATUS_INCOMPLETE,
            rp.trial_status(rp.STATUS_INCOMPLETE, rp.STATUS_NOT_REQUIRED))

    def test_final_trial_isolation_is_not_required(self):
        result = {"status": "PASS", "scenario": {"results": {TYPE0: {}}}}
        self.assertEqual(
            rp.STATUS_NOT_REQUIRED,
            rp.result_isolation_status(result, TYPE0, has_next_trial=False))
        self.assertEqual(
            rp.STATUS_FAIL,
            rp.result_isolation_status(result, TYPE0, has_next_trial=True))

    def test_trial_rows_carry_result_path_and_digest(self):
        self.result_file("w1")
        summary = self.build(
            [{"ordinal": 1, "trial_id": rp.trial_id(_RUN, 1),
              "workload_id": "w1", "status": rp.STATUS_PASS}],
            rp.STOP_COMPLETED)
        row = summary["trials"][0]
        self.assertEqual("workloads/w1/scenario-result.json",
                         row["scenario_result_relpath"])
        self.assertEqual(64, len(row["scenario_result_sha256"]))

    def test_missing_result_file_is_null_not_invented(self):
        summary = self.build(
            [{"ordinal": 1, "trial_id": rp.trial_id(_RUN, 1),
              "workload_id": "absent", "status": rp.STATUS_FAIL}],
            rp.STOP_TRIAL_FAILED)
        row = summary["trials"][0]
        self.assertIsNone(row["scenario_result_relpath"])
        self.assertIsNone(row["scenario_result_sha256"])

    def test_written_once_and_not_overwritten(self):
        summary = self.build(
            [{"ordinal": 1, "trial_id": rp.trial_id(_RUN, 1),
              "workload_id": "w1", "status": rp.STATUS_PASS}],
            rp.STOP_COMPLETED)
        path = rp.write_repeat_summary(self.root, summary)
        self.assertIsNotNone(path)
        first = path.read_bytes()
        again = rp.write_repeat_summary(
            self.root, dict(summary, passed_trials=99))
        self.assertIsNone(again)
        self.assertEqual(first, path.read_bytes())

    def test_render_matches_the_stored_object(self):
        self.result_file("w1")
        summary = self.build(
            [{"ordinal": 1, "trial_id": rp.trial_id(_RUN, 1),
              "workload_id": "w1", "status": rp.STATUS_PASS},
             {"ordinal": 2, "trial_id": rp.trial_id(_RUN, 2),
              "workload_id": None, "status": rp.STATUS_NOT_RUN}],
            rp.STOP_BUDGET_INSUFFICIENT)
        rp.write_repeat_summary(self.root, summary)
        stored = json.loads(rp.summary_path(self.root).read_text(
            encoding="utf-8"))
        text = "\n".join(rp.render_repeat_summary(stored))
        self.assertIn("requested=2", text)
        self.assertIn("completed=1", text)
        self.assertIn("passed=1", text)
        self.assertIn("not_run=1", text)
        self.assertIn(rp.STOP_BUDGET_INSUFFICIENT, text)
        self.assertIn("hardware_bringup_count=1", text)
        self.assertIn("NON_QUALIFYING_MEASUREMENT", text)
        for row in stored["trials"]:
            self.assertIn(str(row["status"]), text)

    def test_summary_declares_no_qualification(self):
        """§10.16 — repeat artifact가 acceptance/qualification PASS를 만들지 않는다."""
        summary = self.build(
            [{"ordinal": 1, "trial_id": rp.trial_id(_RUN, 1),
              "workload_id": "w1", "status": rp.STATUS_PASS}],
            rp.STOP_COMPLETED)
        text = json.dumps(summary)
        self.assertEqual("NON_QUALIFYING_MEASUREMENT",
                         summary["qualification_status"])
        for token in ("acceptance_id", "ledger", "campaign", "writer_lock",
                      "RF_VALIDATED", "QUALIFIED"):
            self.assertNotIn(token, text)


# --------------------------------------------- §10.1 §10.15 구조 불변


class StructureTest(unittest.TestCase):
    """bring-up·probe·close는 session당 한 번이고 repeat가 늘리지 않는다."""

    def source(self):
        path = Path(run_cmd.__file__)
        return path.read_text(encoding="utf-8")

    def test_repeat_only_multiplies_the_workload_plan(self):
        text = self.source()
        self.assertIn("execution = [plan[0]] * repeat_count", text)
        # bring-up·probe·close 호출은 loop 밖에 그대로 있어야 한다.
        tree = _ast.parse(text)
        loops = 0
        for node in _ast.walk(tree):
            if isinstance(node, _ast.For):
                body = _ast.dump(node)
                if "_run_workload" in body:
                    loops += 1
                    self.assertNotIn("_bring_up", body)
                    self.assertNotIn("_run_probe", body)
                    self.assertNotIn("_close_with_interrupt_guard", body)
        self.assertGreaterEqual(loops, 1)

    def test_no_new_acceptance_or_ledger_symbols(self):
        """식별자로 본다 — 금지 대상은 symbol이지 주석의 낱말이 아니다."""
        banned = {"acceptance_id", "AcceptanceLedger", "writer_lock",
                  "WriterLock", "campaign_id", "acceptance_ledger"}
        for module in (run_cmd, rp):
            tree = _ast.parse(Path(module.__file__).read_text(encoding="utf-8"))
            names = set()
            for node in _ast.walk(tree):
                if isinstance(node, _ast.Name):
                    names.add(node.id)
                elif isinstance(node, _ast.Attribute):
                    names.add(node.attr)
                elif isinstance(node, (_ast.FunctionDef, _ast.ClassDef)):
                    names.add(node.name)
                elif isinstance(node, _ast.arg):
                    names.add(node.arg)
                elif isinstance(node, _ast.keyword) and node.arg:
                    names.add(node.arg)
                elif isinstance(node, _ast.Constant) and isinstance(
                        node.value, str) and node.value in banned:
                    names.add(node.value)
            overlap = banned & names
            self.assertEqual(set(), overlap, "%s in %s" % (overlap, module))

    def test_no_new_thread_process_or_queue(self):
        text = Path(rp.__file__).read_text(encoding="utf-8")
        for token in ("threading", "multiprocessing", "subprocess",
                      "queue.Queue", "asyncio"):
            self.assertNotIn(token, text)

    def test_repeat_absent_keeps_the_existing_path(self):
        """`--repeat` 없으면 execution 목록이 기존 plan 그대로다."""
        text = self.source()
        self.assertIn("execution = list(plan)", text)
        self.assertIn("if repeat_count is not None and plan:", text)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()


# --------------------------------------------- §3 결선 최종 확인 (구조)


class SessionScopeTest(unittest.TestCase):
    """corpus·bring-up·probe·close는 session당 한 번이고 repeat가 늘리지 않는다."""

    def source(self):
        return Path(run_cmd.__file__).read_text(encoding="utf-8")

    def test_corpus_is_acquired_once_in_bring_up_only(self):
        text = self.source()
        tree = _ast.parse(text)
        callers = []
        for node in _ast.walk(tree):
            if isinstance(node, _ast.FunctionDef):
                body = _ast.dump(node)
                if "acquire_runtime_corpus" in body \
                        and node.name != "acquire_runtime_corpus":
                    callers.append(node.name)
        # corpus는 attempt config 준비에서만 확보된다 (bring-up 경로).
        self.assertEqual(["prepare_attempt_configs"], callers, callers)
        # 호출은 정확히 한 군데다 — trial loop 안에서 다시 만들지 않는다.
        self.assertEqual(
            1, text.count("    runtime_corpus_state = acquire_runtime_corpus("))
        # 그리고 그 준비는 trial loop 밖, session 준비 경로에서만 불린다.
        tree = _ast.parse(text)
        for node in _ast.walk(tree):
            if isinstance(node, _ast.For) and "_run_workload" in _ast.dump(node):
                self.assertNotIn("prepare_attempt_configs", _ast.dump(node))

    def test_trial_loop_does_not_re_acquire_corpus_or_probe(self):
        tree = _ast.parse(self.source())
        for node in _ast.walk(tree):
            if isinstance(node, _ast.For):
                body = _ast.dump(node)
                if "_run_workload" not in body:
                    continue
                for banned in ("acquire_runtime_corpus", "_run_probe",
                               "_bring_up", "_close_with_interrupt_guard"):
                    self.assertNotIn(banned, body, banned)


class Type0ArtifactRootTest(unittest.TestCase):
    """repeat trial만 workload root에 쓰고 single/formal은 기존 위치 그대로다."""

    def owner_source(self):
        from apps import type0_mac_scenario_controller as owner
        return Path(owner.__file__).read_text(encoding="utf-8")

    def test_artifact_root_defaults_to_the_session_run_root(self):
        text = self.owner_source()
        self.assertIn("artifact_root = artifact_root or run_root", text)
        # run-local artifact 네 개가 전부 artifact_root를 쓴다.
        for name in ('"bringup-isolation.json"', "RUN_DETAIL_NAME",
                     '"verdict.json"'):
            self.assertIn("Path(artifact_root) / %s" % name, text)
        self.assertIn("write_events_jsonl(artifact_root, run)", text)
        # session run_root로 직접 쓰는 경로가 남아 있지 않다.
        self.assertNotIn('Path(run_root) / "verdict.json"', text)
        self.assertNotIn("Path(run_root) / RUN_DETAIL_NAME", text)

    def test_child_passes_workload_root_only_in_repeat(self):
        from apps import mass_roc_workload_controller as child
        text = Path(child.__file__).read_text(encoding="utf-8")
        self.assertIn("artifact_root=(run_root if repeat_context else None)",
                      text)
        # event port는 session root stream을 그대로 읽는다.
        self.assertIn("port = Type0EventPort(session_run_root)", text)


class Type0SessionLifecycleTest(unittest.TestCase):
    """repeat session 문서는 trial verdict를 끌어올리지 않는다 (§3)."""

    def test_repeat_reference_replaces_the_single_verdict_merge(self):
        from apps import type0_mac_scenario_controller as owner
        text = Path(owner.__file__).read_text(encoding="utf-8")
        self.assertIn("REPEAT_EXECUTION_MODE", text)
        self.assertIn('payload["execution_mode"] = REPEAT_EXECUTION_MODE', text)
        self.assertIn('payload["not_a_formal_acceptance_artifact"] = True',
                      text)
        self.assertIn(
            'payload["verdict"] = {} if repeat_reference is not None',
            text)

    def test_reference_fields_are_paths_and_digests_only(self):
        reference = run_cmd._type0_repeat_reference(
            Path(tempfile.mkdtemp()),
            {"requested_trials": 2, "completed_trials": 1, "passed_trials": 1,
             "trials": [{"ordinal": 1, "trial_id": "t-1",
                         "workload_id": "w-1", "status": "PASS"}]})
        self.assertEqual(2, reference["requested_trials"])
        self.assertEqual(1, reference["completed_trials"])
        self.assertEqual(1, len(reference["trial_result_refs"]))
        row = reference["trial_result_refs"][0]
        self.assertEqual("w-1", row["workload_id"])
        # 결과 본문을 싣지 않는다 — 경로와 digest만이다.
        self.assertNotIn("result", [key for key in row
                                    if not key.endswith(("_relpath",
                                                         "_sha256"))
                                    and key not in ("workload_id", "trial_id",
                                                    "ordinal", "status")])
