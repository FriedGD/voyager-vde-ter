"""v1.12 — 독립 public scenario 실행 계약 반례시험.

campaign acceptance 구조를 제거한 뒤의 계약을 닫는다.

- 다섯 public ID가 request -> endpoint -> response round-trip에서 그대로 보존된다
- `scenario_family_id`는 모든 public ID에서 공통 상수다
- public ID 변조·family ID 변조·다른 variant 응답 혼입을 거부한다
- stale `run_id`/`session_generation`을 거부한다
- `acceptance_id`·`attempt_id` 없이 정상 command가 통과한다
- control과 공격 4종 모두 exact mapping이다
- child는 lifecycle artifact(`type0-run.json`)를 쓰지 않는다
- run-local lifecycle은 PREPARED -> TERMINAL이며, PREPARED 없이 장치를 열 수 없다
- campaign symbol 잔존 0 (AST/소스 전수)

새 harness·thread·queue·IPC를 만들지 않는다 — 기존 support와 production 함수만 쓴다.
"""

from __future__ import annotations

import ast
import json
import sys
import tempfile
import time
import unittest
from pathlib import Path

_VDETER_ROOT = Path(__file__).resolve().parents[2]
_REPO_ROOT = _VDETER_ROOT.parent
for _path in (str(_REPO_ROOT), str(_VDETER_ROOT), str(_VDETER_ROOT / "src")):
    if _path not in sys.path:
        sys.path.insert(0, _path)

from apps import mass_roc_workload_controller as child  # noqa: E402
from apps import type0_mac_scenario_controller as owner  # noqa: E402
from apps.standalone import run_cmd  # noqa: E402
from apps.standalone import runtime_corpus as _runtime_corpus
from vdeter.b210_system.control_plane import scenario_type0 as seam  # noqa: E402
from vdeter.b210_system.scenarios import type0_mac_profile as profile  # noqa: E402

_CONTROL = "SC-VDE-006-TYPE0-MAC"
_ATTACKS = ("SC-VDE-006-TYPE0-MAC-SI1-LIMIT4",
            "SC-VDE-006-TYPE0-MAC-SI0-LIMIT0",
            "SC-VDE-006-TYPE0-MAC-SI0-LIMIT127",
            "SC-VDE-006-TYPE0-MAC-SI511-LIMIT4")
_ALL_PUBLIC = (_CONTROL,) + _ATTACKS

#: campaign 제거 대상. production 소스에 하나도 남지 않아야 한다.
_REMOVED_SYMBOLS = (
    "acceptance_id", "attempt_id", "--acceptance-id",
    "TYPE0_ACCEPTANCE_ID_ENV", "Type0AcceptanceLedger", "Type0WriterLock",
    "ATTEMPT_OPEN_INTENT", "ATTEMPT_TERMINAL", "ACCEPTANCE_BINDING_MISMATCH",
    "ATTEMPT_ID_MISMATCH", "VARIANT_OUT_OF_ORDER",
    "VARIANT_ALREADY_QUALIFIED", "ACCEPTANCE_CLOSED",
    "isolation_for_run_ids", "open_cycle_ordinal",
    "replay_ledger", "verify_acceptance",
)

_PRODUCTION_SOURCES = (
    "apps/type0_mac_scenario_controller.py",
    "apps/standalone/run_cmd.py",
    "apps/standalone/cli.py",
    "apps/mass_roc_workload_controller.py",
    "VDETER/tools/type0_mac_verify.py",
    "VDETER/src/vdeter/b210_system/control_plane/scenario_type0.py",
    "VDETER/src/vdeter/b210_system/scenarios/type0_mac_profile.py",
    "VDETER/apps/endpoint_launcher.py",
)


def _session(scenario_id, **overrides) -> dict:
    payload = {
        "scenario_id": scenario_id,
        "scenario_family_id": profile.SCENARIO_ID,
        "profile_id": profile.PROFILE_ID,
        "run_id": "type0-run-01",
        "controller_instance_id": "c" * 36,
        "endpoint_instance_id": "e" * 36,
        "session_generation": 5,
        "resolved_config_sha256": "a" * 64,
        "resolved_config_set_sha256": "b" * 64,
        "tbb_manifest_sha256": "c" * 64,
        "endpoint_id": "ROC",
    }
    payload.update(overrides)
    return payload


def _binding(**overrides) -> dict:
    payload = {
        "producer_git_head": "a" * 40,
        "installation_sha256": "b" * 64,
        "config_set_sha256": "c" * 64,
        "tbb_manifest_sha256": "d" * 64,
        "production_semantic_digest": "e" * 64,
        "safe_until_utc_seconds": time.time() + 13 * 3600,
        "required_seconds": _runtime_corpus.budget_seconds(1)["required_seconds"],
    }
    payload.update(overrides)
    return payload


class PublicScenarioIdRoundTripTest(unittest.TestCase):
    """실제 public ID가 request·response 전 구간에서 살아 있다."""

    def test_the_five_public_ids_are_the_exact_mapping(self):
        self.assertEqual(_ALL_PUBLIC, tuple(profile.PUBLIC_SCENARIO_IDS))
        self.assertEqual("baseline",
                         profile.PUBLIC_SCENARIO_VARIANTS[_CONTROL])
        for scenario_id in _ATTACKS:
            with self.subTest(scenario=scenario_id):
                variant = profile.PUBLIC_SCENARIO_VARIANTS[scenario_id]
                self.assertIn(variant, profile.ATTACK_VARIANT_IDS)

    def test_the_request_body_keeps_the_selected_public_id(self):
        for scenario_id in _ALL_PUBLIC:
            with self.subTest(scenario=scenario_id):
                body = seam._session_fields(_session(scenario_id))
                self.assertEqual(scenario_id, body["scenario_id"])
                self.assertEqual(profile.SCENARIO_ID,
                                 body["scenario_family_id"])
                self.assertEqual(profile.PROFILE_ID, body["profile_id"])

    def test_the_family_id_is_the_same_constant_for_every_public_id(self):
        families = {seam._session_fields(_session(item))["scenario_family_id"]
                    for item in _ALL_PUBLIC}
        self.assertEqual({profile.SCENARIO_ID}, families)

    def test_the_public_id_is_never_overwritten_by_the_family_id(self):
        source = (_VDETER_ROOT / "src" / "vdeter" / "b210_system"
                  / "control_plane" / "scenario_type0.py").read_text(
                      encoding="utf-8")
        self.assertNotIn('body["scenario_id"] = SCENARIO_ID', source)
        self.assertNotIn('"scenario_id": SCENARIO_ID,', source)

    def test_a_tampered_public_id_is_refused(self):
        for value in ("SC-VDE-006-TYPE0-MAC-SI9", "SC-VDE-005", "", None):
            with self.subTest(scenario=value):
                with self.assertRaises(seam.ScenarioType0Error) as caught:
                    seam._session_fields(_session(value))
                self.assertEqual("RUN_BINDING_MISMATCH",
                                 caught.exception.reason_code)

    def test_a_tampered_family_id_is_refused(self):
        for value in ("SC-VDE-006", _ATTACKS[0], None):
            with self.subTest(family=value):
                with self.assertRaises(seam.ScenarioType0Error) as caught:
                    seam._session_fields(
                        _session(_CONTROL, scenario_family_id=value))
                self.assertEqual("RUN_BINDING_MISMATCH",
                                 caught.exception.reason_code)

    def test_no_acceptance_or_attempt_field_is_required(self):
        """`acceptance_id`·`attempt_id` 없이 정상 command가 통과한다."""

        body = seam._session_fields(_session(_CONTROL))
        self.assertNotIn("acceptance_id", body)
        self.assertNotIn("attempt_id", body)
        self.assertNotIn("acceptance_id", seam.SESSION_BINDING_FIELDS)
        self.assertNotIn("attempt_id", seam.SESSION_BINDING_FIELDS)
        for name in ("run_id", "scenario_id", "scenario_family_id",
                     "controller_instance_id", "endpoint_instance_id",
                     "session_generation", "resolved_config_sha256",
                     "tbb_manifest_sha256"):
            with self.subTest(field=name):
                self.assertIn(name, seam.SESSION_BINDING_FIELDS)

    def test_the_endpoint_compares_the_public_id_exactly(self):
        source = (_VDETER_ROOT / "src" / "vdeter" / "b210_system"
                  / "control_plane" / "scenario_type0.py").read_text(
                      encoding="utf-8")
        self.assertIn(
            'if body.get("scenario_id") != self._session.get("scenario_id"):',
            source)
        self.assertIn('return "RUN_BINDING_MISMATCH"', source)

    def test_a_response_from_another_variant_is_refused(self):
        source = (_VDETER_ROOT / "src" / "vdeter" / "b210_system"
                  / "control_plane" / "scenario_type0.py").read_text(
                      encoding="utf-8")
        self.assertIn('expected_scenario = self._session.get("scenario_id")',
                      source)
        self.assertIn(
            '"응답의 public scenario ID가 요청 session과 다르다"', source)

    def test_stale_run_and_generation_are_still_refused(self):
        for name in ("run_id", "endpoint_instance_id", "session_generation",
                     "controller_instance_id"):
            with self.subTest(field=name):
                self.assertIn(name, seam._ENDPOINT_LOCAL_BINDING)


class NoCampaignSymbolRemainsTest(unittest.TestCase):
    """production 소스에 campaign symbol이 하나도 없다."""

    def test_no_removed_symbol_is_referenced(self):
        offenders = {}
        for relative in _PRODUCTION_SOURCES:
            text = (_REPO_ROOT / relative).read_text(encoding="utf-8")
            for symbol in _REMOVED_SYMBOLS:
                for line in text.splitlines():
                    if symbol not in line:
                        continue
                    if "risk_acceptance_id" in line:
                        continue
                    # 부재를 명시한 주석은 허용한다.
                    if line.lstrip().startswith("#"):
                        continue
                    offenders.setdefault(relative, []).append(
                        (symbol, line.strip()[:70]))
        self.assertEqual({}, offenders)

    def test_the_owner_module_exports_no_campaign_symbol(self):
        for symbol in ("Type0AcceptanceLedger", "Type0WriterLock",
                       "open_attempt", "close_attempt",
                       "close_unopened_attempt", "plan_attempt",
                       "next_variant", "read_ledger", "derive_ledger_state",
                       "recover_unmatched_intent", "check_budgets",
                       "QUALIFYING", "FINAL_ISOLATION",
                       "MAX_ATTEMPTS_PER_VARIANT", "QUALIFYING_ORDER"):
            with self.subTest(symbol=symbol):
                self.assertFalse(hasattr(owner, symbol))

    def test_every_all_export_resolves(self):
        for module in (owner, run_cmd, child, seam, profile):
            with self.subTest(module=module.__name__):
                unresolved = [name for name in getattr(module, "__all__", ())
                              if not hasattr(module, name)]
                self.assertEqual([], unresolved)


class RunLocalLifecycleTest(unittest.TestCase):
    """PREPARED -> TERMINAL은 그 run root만의 사실이다."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="type0-lifecycle-")
        self.root = Path(self._tmp.name)
        self.addCleanup(self._tmp.cleanup)

    def test_the_lifecycle_file_is_separate_from_the_stage7_run_json(self):
        self.assertEqual("type0-run.json", owner.RUN_DOCUMENT_NAME)
        self.assertEqual("type0-run-detail.json", owner.RUN_DETAIL_NAME)
        self.assertNotEqual(owner.RUN_DOCUMENT_NAME, owner.RUN_ARTIFACT)

    def test_prepare_writes_prepared_and_finalize_writes_terminal(self):
        prepared = owner.prepare_run(
            run_root=str(self.root), run_id="type0-run-01",
            scenario_id=_CONTROL, binding=_binding(),
            controller_instance_id="c" * 36)
        self.assertEqual(owner.PREPARED, owner.read_run_status(self.root))
        document = json.loads(
            (self.root / owner.RUN_DOCUMENT_NAME).read_text(encoding="utf-8"))
        self.assertEqual(_CONTROL, document["scenario_id"])
        self.assertEqual(profile.SCENARIO_ID, document["scenario_family_id"])
        self.assertEqual("baseline", document["variant_id"])
        self.assertNotIn("acceptance_id", document)
        self.assertNotIn("attempt_id", document)

        closed = owner.finalize_run(prepared, device_close_confirmed=True,
                                    verdict={"exit_code": 0},
                                    cleanup_terminal="PASS",
                                    open_wall_clock_seconds=12.0)
        self.assertEqual(owner.TERMINAL, owner.read_run_status(self.root))
        self.assertTrue(closed["terminal"]["device_close_confirmed"])

    def test_an_unconfirmed_close_leaves_the_run_incomplete(self):
        prepared = owner.prepare_run(
            run_root=str(self.root), run_id="type0-run-02",
            scenario_id=_ATTACKS[0], binding=_binding(),
            controller_instance_id="c" * 36)
        closed = owner.finalize_run(prepared, device_close_confirmed=False)
        self.assertIsNone(closed["terminal"])
        self.assertEqual("DEVICE_CLOSE_UNCONFIRMED", closed["reason_code"])
        self.assertEqual(owner.PREPARED, owner.read_run_status(self.root))

    def test_an_incomplete_run_does_not_block_another_run(self):
        first = self.root / "run-a"
        second = self.root / "run-b"
        first.mkdir()
        second.mkdir()
        owner.prepare_run(run_root=str(first), run_id="type0-run-a",
                          scenario_id=_ATTACKS[1], binding=_binding(),
                          controller_instance_id="c" * 36)
        self.assertEqual(owner.PREPARED, owner.read_run_status(first))
        # 전역 상태가 없으므로 다른 run은 그대로 준비된다.
        prepared = owner.prepare_run(
            run_root=str(second), run_id="type0-run-b",
            scenario_id=_ATTACKS[2], binding=_binding(),
            controller_instance_id="c" * 36)
        self.assertTrue(prepared["may_open"])
        self.assertEqual(owner.PREPARED, owner.read_run_status(second))

    def test_an_incomplete_binding_writes_no_prepared_document(self):
        for name in ("producer_git_head", "installation_sha256",
                     "config_set_sha256", "tbb_manifest_sha256",
                     "production_semantic_digest"):
            with self.subTest(field=name):
                target = self.root / ("missing-" + name)
                target.mkdir()
                with self.assertRaises(owner.Type0ScenarioError) as caught:
                    owner.prepare_run(
                        run_root=str(target), run_id="type0-run-x",
                        scenario_id=_CONTROL, binding=_binding(**{name: ""}),
                        controller_instance_id="c" * 36)
                self.assertEqual("RUN_BINDING_INCOMPLETE",
                                 caught.exception.reason_code)
                self.assertIsNone(owner.read_run_status(target))

    def test_an_unknown_public_id_writes_no_prepared_document(self):
        target = self.root / "unknown"
        target.mkdir()
        with self.assertRaises(owner.Type0AcceptanceError):
            owner.prepare_run(run_root=str(target), run_id="type0-run-y",
                              scenario_id="SC-VDE-006-TYPE0-MAC-SI9",
                              binding=_binding(),
                              controller_instance_id="c" * 36)
        self.assertIsNone(owner.read_run_status(target))

    def test_the_child_never_writes_the_lifecycle_file(self):
        controller_source = (_REPO_ROOT / "apps"
                             / "type0_mac_scenario_controller.py").read_text(
                                 encoding="utf-8")
        child_source = (_REPO_ROOT / "apps"
                        / "mass_roc_workload_controller.py").read_text(
                            encoding="utf-8")
        # child 분기와 execute_attempt는 detail 파일만 쓴다.
        self.assertIn("RUN_DETAIL_NAME", controller_source)
        self.assertNotIn("type0-run.json", child_source)
        tree = ast.parse(controller_source)
        execute = next(node for node in ast.walk(tree)
                       if isinstance(node, ast.FunctionDef)
                       and node.name == "execute_attempt")
        body = ast.get_source_segment(controller_source, execute) or ""
        self.assertNotIn("RUN_DOCUMENT_NAME", body)
        self.assertIn("RUN_DETAIL_NAME", body)


class ParentPlanIsRunLocalTest(unittest.TestCase):
    """parent -> child context는 run-local 여섯 값뿐이다."""

    def test_the_plan_fields_are_run_local(self):
        self.assertEqual(
            ("run_id", "scenario_id", "scenario_family_id", "variant_id",
             "controller_instance_id", "config_set_sha256"),
            run_cmd.TYPE0_PLAN_FIELDS)
        for banned in ("purpose", "isolation_for_run_ids",
                       "open_cycle_ordinal", "acceptance_id",
                       "binding_digest"):
            with self.subTest(field=banned):
                self.assertNotIn(banned, run_cmd.TYPE0_PLAN_FIELDS)

    def test_every_public_id_derives_its_variant(self):
        for scenario_id in _ALL_PUBLIC:
            with self.subTest(scenario=scenario_id):
                self.assertEqual(
                    profile.PUBLIC_SCENARIO_VARIANTS[scenario_id],
                    run_cmd.type0_variant_for_scenario(scenario_id))

    def test_the_invocation_carries_no_campaign_field(self):
        invocation = run_cmd.validate_type0_invocation(
            requested_ids=[_ATTACKS[0]], run_id="type0-run-01", tbb_plan_path=None)
        self.assertEqual({"scenario_id", "scenario_family_id", "variant_id",
                          "run_id"}, set(invocation))

    def test_any_attack_runs_without_a_previous_control(self):
        """이전 control 기록 없이 공격을 바로 검증 통과시킨다."""

        for scenario_id in _ATTACKS:
            with self.subTest(scenario=scenario_id):
                invocation = run_cmd.validate_type0_invocation(
                    requested_ids=[scenario_id], run_id="type0-run-solo", tbb_plan_path=None)
                self.assertEqual(scenario_id, invocation["scenario_id"])

    def test_the_attacks_pass_validation_in_reverse_order(self):
        for scenario_id in reversed(_ATTACKS):
            with self.subTest(scenario=scenario_id):
                invocation = run_cmd.validate_type0_invocation(
                    requested_ids=[scenario_id], run_id="type0-run-rev", tbb_plan_path=None)
                self.assertEqual(
                    profile.PUBLIC_SCENARIO_VARIANTS[scenario_id],
                    invocation["variant_id"])

    def test_two_type0_scenarios_are_still_refused(self):
        with self.assertRaises(run_cmd.RunRefusal):
            run_cmd.validate_type0_invocation(
                requested_ids=[_CONTROL, _ATTACKS[0]], run_id="type0-run-01", tbb_plan_path=None)

    def test_mixing_with_another_scenario_is_still_refused(self):
        with self.assertRaises(run_cmd.RunRefusal):
            run_cmd.validate_type0_invocation(
                requested_ids=[_CONTROL, "SC-VDE-005"], run_id="type0-run-01", tbb_plan_path=None)

    def test_there_is_no_implicit_batch(self):
        # 대화형 메뉴와 `run all`을 없앴다 — Type 0 ID는 명시적으로만 실행된다.
        for scenario in (None, "all"):
            with self.subTest(scenario=scenario):
                with self.assertRaises(run_cmd.RunRefusal) as ctx:
                    run_cmd.plan_for(scenario, None)
                self.assertEqual(run_cmd.EXIT_CONFIG, ctx.exception.code)

    def test_the_cli_has_no_acceptance_option(self):
        import argparse

        from apps.standalone import cli

        parser = cli.build_parser()
        run = next(action for action in parser._actions
                   if isinstance(action, argparse._SubParsersAction)
                   ).choices["run"]
        options = {string for action in run._actions
                   for string in action.option_strings}
        self.assertNotIn("--acceptance-id", options)
        self.assertNotIn("--type0-variant", options)


class FormalRunnerTest(unittest.TestCase):
    """formal runner는 기존 CLI를 순서대로 부르는 얇은 도구다."""

    @staticmethod
    def _module():
        import importlib.util

        path = _VDETER_ROOT / "tools" / "type0_mac_formal_runner.py"
        spec = importlib.util.spec_from_file_location("_formal_runner", path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def test_the_order_is_control_four_attacks_control(self):
        runner = self._module()
        self.assertEqual(
            (_CONTROL,) + _ATTACKS + (_CONTROL,), runner.FORMAL_ORDER)

    def test_six_unique_run_ids(self):
        runner = self._module()
        ids = runner.run_ids("type0-formal-x")
        self.assertEqual(6, len(ids))
        self.assertEqual(6, len(set(ids)))

    def test_no_command_carries_an_acceptance_id(self):
        runner = self._module()
        plan = runner.build_plan("/tmp/root", "p")
        for entry in plan:
            with self.subTest(position=entry["position"]):
                self.assertNotIn("--acceptance-id", entry["command"])
                self.assertIn("--run-id", entry["command"])
                self.assertIn(entry["scenario_id"], entry["command"])

    def test_dry_run_executes_nothing(self):
        runner = self._module()
        calls = []
        result = runner.execute("/tmp/root", "p", dry_run=True,
                                runner=lambda command: calls.append(command))
        self.assertEqual([], calls)
        self.assertTrue(result["dry_run"])
        self.assertEqual(6, len(result["run_roots"]))
        for entry in result["runs"]:
            self.assertEqual("DRY_RUN", entry["outcome"])

    def test_the_runner_stops_at_the_first_failure(self):
        runner = self._module()
        calls = []

        def failing(command, env):
            # v1.13 — runner는 bundle corpus 경로를 env로 넘긴다.
            calls.append((command, env.get(runner.BUNDLE_CORPUS_ENV)))
            return 0 if len(calls) < 2 else 3

        with tempfile.TemporaryDirectory() as tmp:
            # 첫 run은 TERMINAL로 만들어 두 번째 호출까지 가게 한다.
            root = Path(tmp)
            first = root / "var" / "runs" / "p-01-control"
            first.mkdir(parents=True)
            (first / owner.RUN_DOCUMENT_NAME).write_text(json.dumps({
                "run_status": "TERMINAL", "device_close_confirmed": True,
                "cleanup_terminal": "PASS"}), encoding="utf-8")
            bundle = root / "bundle"
            prepared = []
            original_prepare = runner.prepare_bundle_corpus
            original_budget = runner.check_remaining_budget
            runner.prepare_bundle_corpus = lambda *a, **k: (
                prepared.append(1) or {"manifest_sha256": "d" * 64,
                                       "validity_minutes": 793})
            runner.check_remaining_budget = lambda *a, **k: {
                "remaining_seconds": 1e9, "required_seconds": 1.0}
            try:
                with self.assertRaises(runner.RunnerError) as caught:
                    runner.execute(str(root), "p", dry_run=False,
                                   runner=failing, bundle_root=str(bundle))
            finally:
                runner.prepare_bundle_corpus = original_prepare
                runner.check_remaining_budget = original_budget
        self.assertEqual(runner.EXIT_RUN_FAILED, caught.exception.code)
        # corpus는 묶음당 한 번만 만든다.
        self.assertEqual(1, len(prepared))
        # 모든 자식이 같은 bundle corpus 경로를 받았다.
        self.assertEqual(1, len({env for _command, env in calls}))
        self.assertTrue(all(env and env.endswith("generated-corpus")
                            for _command, env in calls))
        self.assertEqual(2, len(calls))

    def test_the_runner_refuses_to_continue_past_an_incomplete_run(self):
        runner = self._module()
        calls = []
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            first = root / "var" / "runs" / "p-01-control"
            first.mkdir(parents=True)
            (first / owner.RUN_DOCUMENT_NAME).write_text(
                json.dumps({"run_status": "PREPARED"}), encoding="utf-8")
            original_prepare = runner.prepare_bundle_corpus
            original_budget = runner.check_remaining_budget
            runner.prepare_bundle_corpus = lambda *a, **k: {
                "manifest_sha256": "d" * 64, "validity_minutes": 793}
            runner.check_remaining_budget = lambda *a, **k: {
                "remaining_seconds": 1e9, "required_seconds": 1.0}
            try:
                with self.assertRaises(runner.RunnerError) as caught:
                    runner.execute(
                        str(root), "p", dry_run=False,
                        bundle_root=str(root / "bundle"),
                        runner=lambda command, env: calls.append(command) or 0)
            finally:
                runner.prepare_bundle_corpus = original_prepare
                runner.check_remaining_budget = original_budget
        self.assertEqual(runner.EXIT_INCOMPLETE, caught.exception.code)
        self.assertEqual(1, len(calls))

    def test_the_runner_holds_no_campaign_state(self):
        source = (_VDETER_ROOT / "tools"
                  / "type0_mac_formal_runner.py").read_text(encoding="utf-8")
        for banned in ("acceptance_id", "attempt-ledger", "OPEN_INTENT",
                       "isolation_for_run_ids", "open_cycle_ordinal"):
            with self.subTest(symbol=banned):
                self.assertNotIn(banned, source)


class BundleVerifierTest(unittest.TestCase):
    """verifier는 여섯 독립 run을 순서대로 함께 판정한다."""

    @staticmethod
    def _module():
        import importlib.util

        path = _VDETER_ROOT / "tools" / "type0_mac_verify.py"
        spec = importlib.util.spec_from_file_location("_verify_bundle", path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def test_the_bundle_order_matches_the_formal_order(self):
        verify = self._module()
        self.assertEqual(
            ("baseline", "si1-limit4", "si0-limit0", "si0-limit127",
             "si511-limit4", "baseline"), verify.BUNDLE_ORDER)

    def test_the_ledger_judgment_is_gone(self):
        verify = self._module()
        for symbol in ("replay_ledger", "verify_acceptance",
                       "QUALIFYING_ORDER", "MAX_ATTEMPTS_PER_VARIANT"):
            with self.subTest(symbol=symbol):
                self.assertFalse(hasattr(verify, symbol))
        self.assertTrue(hasattr(verify, "verify_bundle"))

    def test_a_wrong_run_count_is_refused(self):
        verify = self._module()
        with tempfile.TemporaryDirectory() as tmp:
            result = verify.verify_bundle([tmp, tmp])
        codes = {item["code"] for item in result["findings"]}
        self.assertIn("BUNDLE_RUN_COUNT_INVALID", codes)
        self.assertNotEqual(verify.EXIT_OK, result["exit_code"])

    def test_a_missing_lifecycle_file_is_refused(self):
        verify = self._module()
        with tempfile.TemporaryDirectory() as tmp:
            roots = []
            for index in range(6):
                target = Path(tmp) / ("run-%d" % index)
                target.mkdir()
                roots.append(str(target))
            result = verify.verify_bundle(roots)
        codes = {item["code"] for item in result["findings"]}
        self.assertIn("RUN_LIFECYCLE_MISSING", codes)
        self.assertNotEqual(verify.EXIT_OK, result["exit_code"])

    def test_read_run_status_reports_incomplete_for_broken_files(self):
        verify = self._module()
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp)
            (target / verify.RUN_DOCUMENT_NAME).write_text(
                "not json", encoding="utf-8")
            self.assertEqual("INCOMPLETE", verify.read_run_status(target))



class BundleConfigComparisonTest(unittest.TestCase):
    """bundle은 여섯 run의 resolved TOML을 직접 비교한다 (producer 불신).

    run별 `environment_manifest_path`만 다른 묶음은 통과하고, 그 밖의 field 차이는
    `BUNDLE_CONFIG_DIVERGED`로 거부한다. whitelist는 실측 근거로 고정한다 —
    `generate_run_configs()`가 run별로 치환하는 값이 그 하나다.
    """

    _TEMPLATE = """schema_version = 1

[environment]
environment_manifest_path = "{path}"
environment_manifest_sha256 = "{env_sha}"
deployment_manifest_sha256 = "{deploy_sha}"

[radio]
device_selector = "serial=FA00001"
run_mode = "OPERATIONAL"

[scenario_type0_mac]
profile_id = "type0-mac"
"""

    @staticmethod
    def _verify():
        import importlib.util

        path = _VDETER_ROOT / "tools" / "type0_mac_verify.py"
        spec = importlib.util.spec_from_file_location("_verify_cfg", path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def _bundle(self, tmp, *, mutate=None):
        """여섯 run root를 만들고 resolved TOML 세 개씩 쓴다."""

        verify = self._verify()
        roots = []
        for index in range(6):
            root = Path(tmp) / ("run-%02d" % index)
            # production 배치를 그대로 본뜬다 — 생성기는 endpoint TOML을
            # `resolved-configs/endpoints/`에 쓴다 (결함 #8).
            configs = (root / verify.RESOLVED_CONFIG_DIRNAME
                       / verify.RESOLVED_CONFIG_ENDPOINTS_DIRNAME)
            configs.mkdir(parents=True)
            for name in verify.RESOLVED_CONFIG_NAMES:
                text = self._TEMPLATE.format(
                    # run-local: run root가 경로에 들어간다 (정상 차이)
                    path=(configs / "environment_manifest.json").as_posix(),
                    env_sha="e" * 64, deploy_sha="d" * 64)
                if mutate is not None:
                    text = mutate(index, name, text)
                (configs / name).write_text(text, encoding="utf-8")
            roots.append(str(root))
        return verify, roots

    def _compare(self, verify, roots):
        findings = []

        def fail(dimension, code, **extra):
            findings.append((code, extra))

        report = verify.compare_bundle_configs(roots, fail)
        return report, [code for code, _extra in findings]

    def test_the_whitelist_is_exactly_the_measured_run_local_field(self):
        verify = self._verify()
        self.assertEqual(("environment_manifest_path",),
                         verify.RUN_LOCAL_CONFIG_FIELDS)
        self.assertEqual(("environment_manifest_sha256",),
                         verify.CROSS_RUN_CONFIG_FIELDS)

    def test_only_the_run_local_path_differing_passes(self):
        with tempfile.TemporaryDirectory() as tmp:
            verify, roots = self._bundle(tmp)
            report, codes = self._compare(verify, roots)
        self.assertTrue(report["compared"])
        self.assertEqual([], codes)

    def test_a_changed_environment_manifest_sha256_fails(self):
        def mutate(index, name, text):
            if index == 3:
                return text.replace("e" * 64, "9" * 64)
            return text

        with tempfile.TemporaryDirectory() as tmp:
            verify, roots = self._bundle(tmp, mutate=mutate)
            _report, codes = self._compare(verify, roots)
        self.assertIn("BUNDLE_CONFIG_DIVERGED", codes)

    def test_any_other_toml_field_change_fails(self):
        def mutate(index, name, text):
            if index == 2 and name == "mass-a.toml":
                return text.replace('run_mode = "OPERATIONAL"',
                                    'run_mode = "GAIN_CALIBRATION"')
            return text

        with tempfile.TemporaryDirectory() as tmp:
            verify, roots = self._bundle(tmp, mutate=mutate)
            _report, codes = self._compare(verify, roots)
        self.assertIn("BUNDLE_CONFIG_DIVERGED", codes)

    def test_a_missing_resolved_config_is_reported(self):
        with tempfile.TemporaryDirectory() as tmp:
            verify, roots = self._bundle(tmp)
            (Path(roots[0]) / verify.RESOLVED_CONFIG_DIRNAME
             / verify.RESOLVED_CONFIG_ENDPOINTS_DIRNAME
             / "roc.toml").unlink()
            report, codes = self._compare(verify, roots)
        self.assertFalse(report["compared"])
        self.assertIn("BUNDLE_CONFIG_UNREADABLE", codes)

    def test_raw_config_set_digests_are_not_compared_across_runs(self):
        verify = self._verify()
        source = (_VDETER_ROOT / "tools"
                  / "type0_mac_verify.py").read_text(encoding="utf-8")
        # bundle exact-equal 목록에 config_set_sha256이 없다.
        start = source.index("binding_keys = (")
        block = source[start:start + 320]
        self.assertNotIn("config_set_sha256", block)
        for name in ("producer_git_head", "installation_sha256",
                     "tbb_manifest_sha256",
                     "production_semantic_digest"):
            with self.subTest(field=name):
                self.assertIn(name, block)


class InstallationDigestNamingTest(unittest.TestCase):
    """이름과 값을 일치시킨다 — `package_sha256`이라는 거짓 이름은 없다."""

    _TYPE0_SOURCES = (
        "apps/type0_mac_scenario_controller.py",
        "apps/standalone/run_cmd.py",
        "apps/mass_roc_workload_controller.py",
        "VDETER/tools/type0_mac_verify.py",
    )

    def test_no_stale_package_sha256_field_remains(self):
        for relative in self._TYPE0_SOURCES:
            with self.subTest(source=relative):
                text = (_REPO_ROOT / relative).read_text(encoding="utf-8")
                self.assertNotIn("package_sha256", text)

    def test_the_binding_fields_name_the_installation_digest(self):
        self.assertEqual(
            ("producer_git_head", "installation_sha256",
             "config_set_sha256", "tbb_manifest_sha256",
             "production_semantic_digest"), owner.BINDING_FIELDS)

    def test_the_builder_puts_the_installation_digest_in_that_field(self):
        binding = run_cmd.type0_run_binding(
            repo_root=str(_REPO_ROOT),
            digests={"installation_sha256": "1" * 64,
                     "rf_manifest_sha256": "2" * 64,
                     "operation_manifest_sha256": "3" * 64},
            git_head="a" * 40, config_set_sha256="4" * 64,
            tbb_manifest_sha256="5" * 64)
        self.assertEqual("1" * 64, binding["installation_sha256"])
        self.assertNotIn("package_sha256", binding)

    def test_a_tampered_installation_digest_diverges_the_bundle(self):
        import importlib.util

        path = _VDETER_ROOT / "tools" / "type0_mac_verify.py"
        spec = importlib.util.spec_from_file_location("_verify_inst", path)
        verify = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(verify)
        with tempfile.TemporaryDirectory() as tmp:
            roots = []
            for index in range(6):
                root = Path(tmp) / ("run-%02d" % index)
                root.mkdir()
                binding = {name: "7" * 64 for name in owner.BINDING_FIELDS}
                if index == 4:
                    binding["installation_sha256"] = "9" * 64
                (root / verify.RUN_DOCUMENT_NAME).write_text(json.dumps({
                    "run_status": "TERMINAL", "device_close_confirmed": True,
                    "cleanup_terminal": "PASS", "run_id": "r-%02d" % index,
                    "variant_id": verify.BUNDLE_ORDER[index],
                    "producer_binding": binding}), encoding="utf-8")
                roots.append(str(root))
            result = verify.verify_bundle(roots)
        codes = {item["code"] for item in result["findings"]}
        self.assertIn("BUNDLE_BINDING_DIVERGED", codes)
        self.assertNotEqual(verify.EXIT_OK, result["exit_code"])


class ResolvedConfigLayoutTest(unittest.TestCase):
    """verifier가 보는 경로와 생성기가 쓰는 경로가 같아야 한다 (결함 #8).

    배포본 실측: verifier의 `read_resolved_configs`가 실제 run root에서
    0/3을 읽었다. `resolved-configs/` 바로 아래를 보고 있었고 생성기는
    `resolved-configs/endpoints/`에 쓴다. 그 상태로 여섯 run을 다 돌리면 마지막
    bundle 판정이 `BUNDLE_CONFIG_UNREADABLE`로 끝나고, 교차비교와 run별 config-set
    재계산이 둘 다 수행되지 않는다.

    이 결함은 fixture가 production이 아니라 verifier의 가정을 본떴기 때문에
    계약시험을 통과했다.
    """

    @classmethod
    def setUpClass(cls):
        import importlib.util

        spec = importlib.util.spec_from_file_location(
            "_verify_layout", _VDETER_ROOT / "tools" / "type0_mac_verify.py")
        cls.verify = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.verify)

    def test_the_generator_writes_into_the_endpoints_subdirectory(self):
        """생성기 소스가 그 하위 디렉터리를 쓴다는 사실을 고정한다."""

        source = (_REPO_ROOT / "apps" / "standalone"
                  / "local_config.py").read_text(encoding="utf-8")
        self.assertIn('out_dir / "endpoints" / f"{endpoint}.toml"', source)
        self.assertEqual("endpoints",
                         self.verify.RESOLVED_CONFIG_ENDPOINTS_DIRNAME)

    def test_the_production_layout_is_read(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            directory = (root / self.verify.RESOLVED_CONFIG_DIRNAME
                         / self.verify.RESOLVED_CONFIG_ENDPOINTS_DIRNAME)
            directory.mkdir(parents=True)
            for name in self.verify.RESOLVED_CONFIG_NAMES:
                (directory / name).write_text("[x]\n", encoding="utf-8")
            configs = self.verify.read_resolved_configs(root)
        self.assertEqual(len(self.verify.RESOLVED_CONFIG_NAMES), len(configs))

    def test_the_flat_layout_is_not_accepted(self):
        """flat 배치를 읽어주면 결함이 다시 조용해진다."""

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            directory = root / self.verify.RESOLVED_CONFIG_DIRNAME
            directory.mkdir(parents=True)
            for name in self.verify.RESOLVED_CONFIG_NAMES:
                (directory / name).write_text("[x]\n", encoding="utf-8")
            configs = self.verify.read_resolved_configs(root)
        self.assertEqual({}, configs)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
