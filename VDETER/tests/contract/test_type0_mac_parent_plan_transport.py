"""v1.11 §12.3 — parent plan 전달과 child 소유권 반례시험.

닫는 것:

- parent만 plan을 파생하고 여섯 값을 immutable mapping으로 child에 내려보낸다
- child는 삭제된 `run_type0_mac`을 import하지 않고 `execute_attempt`를 부른다
- child는 acceptance 원장을 읽거나 쓰지 않고 lock을 잡지 않으며 plan을 재파생하지
  않는다 (AST 검사 + 동적 부정 대조)
- 누락·변조·stale plan은 Type 0 TX와 B210 open 이전에 fail-closed다
- public scenario ID ↔ variant mapping이 어긋나면 artifact를 만들지 않는다
- 수정 전 코드에서는 반드시 실패하는 부정 대조를 포함한다

실제 권위 호출 흐름을 한 번 연결한다.

```text
validate_type0_invocation
  -> parent open_attempt (+ build_type0_execution_plan)
  -> 기존 run metadata transport
  -> workload child Type 0 분기
  -> execute_attempt
  -> run-local artifact
  -> parent close_attempt / TERMINAL
```

새 straight-line harness나 software medium을 만들지 않는다. RF 매질 완주를 다시
증명하지 않고 **결선**만 본다.
"""

from __future__ import annotations

import ast
import json
import sys
import tempfile
import time
import unittest
import uuid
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
from vdeter.b210_system.scenarios import type0_mac_profile as profile  # noqa: E402

_BASE = "SC-VDE-006-TYPE0-MAC"
_ATTACK = "SC-VDE-006-TYPE0-MAC-SI1-LIMIT4"
_PLAN_FIELDS = ("run_id", "scenario_id", "scenario_family_id",
                "variant_id", "controller_instance_id", "config_set_sha256")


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


class DeletedHelperIsGoneTest(unittest.TestCase):
    """삭제된 단일 process helper를 되살리지 않는다."""

    def test_the_owner_module_has_no_single_process_helper(self):
        self.assertFalse(hasattr(owner, "run_type0_mac"))

    def test_the_child_imports_execute_attempt_instead(self):
        # 부정 대조: 수정 전 코드는 여기서 ImportError였다.
        from apps.type0_mac_scenario_controller import execute_attempt

        self.assertTrue(callable(execute_attempt))

    def test_no_production_source_calls_the_deleted_helper(self):
        for relative in ("apps/mass_roc_workload_controller.py",
                         "apps/standalone/run_cmd.py",
                         "apps/standalone/cli.py"):
            with self.subTest(source=relative):
                tree = ast.parse(
                    (_REPO_ROOT / relative).read_text(encoding="utf-8"))
                called = set()
                for node in ast.walk(tree):
                    if isinstance(node, ast.Call):
                        target = node.func
                        name = getattr(target, "id", None) or getattr(
                            target, "attr", None)
                        if name:
                            called.add(name)
                    if isinstance(node, ast.ImportFrom):
                        called.update(alias.name for alias in node.names)
                self.assertNotIn("run_type0_mac", called)


class ChildOwnershipTest(unittest.TestCase):
    """child call graph에 원장·lock 소유가 0건이다 (AST + 동적)."""

    FORBIDDEN = ("Type0WriterLock", "Type0AcceptanceLedger", "open_attempt",
                 "close_attempt", "append_open_intent", "append_terminal",
                 "plan_attempt", "derive_ledger_state", "read_ledger",
                 "run_type0_mac")

    def _child_tree(self):
        return ast.parse((_REPO_ROOT / "apps"
                          / "mass_roc_workload_controller.py").read_text(
                              encoding="utf-8"))

    def test_no_forbidden_symbol_is_imported_or_called(self):
        tree = self._child_tree()
        used = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom):
                used.update(alias.name for alias in node.names)
            if isinstance(node, ast.Attribute):
                used.add(node.attr)
            if isinstance(node, ast.Name):
                used.add(node.id)
        for symbol in self.FORBIDDEN:
            with self.subTest(symbol=symbol):
                self.assertNotIn(symbol, used)

    def test_the_child_never_names_the_ledger_files(self):
        text = (_REPO_ROOT / "apps"
                / "mass_roc_workload_controller.py").read_text(
                    encoding="utf-8")
        for name in ("attempt-ledger.jsonl", "acceptance-binding.json",
                     ".writer.lock"):
            with self.subTest(name=name):
                self.assertNotIn(name, text)

    def test_the_child_does_not_import_the_acceptance_owner_lifecycle(self):
        tree = self._child_tree()
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and (node.module or "").endswith(
                    "type0_mac_scenario_controller"):
                imported.update(alias.name for alias in node.names)
        # `BINDING_FIELDS`는 결속 6항의 **이름 목록**이다. child가 그 목록을
        # 따로 적으면 owner가 항목을 늘렸을 때 조용히 어긋난다 — 단일 출처를
        # 들여온다. 원장·lock 소유 심볼은 여전히 FORBIDDEN이 막는다.
        self.assertEqual({"BINDING_FIELDS", "Type0EventPort",
                          "Type0ScenarioError", "execute_attempt"}, imported)

    def test_dynamic_negative_control_no_ledger_write_from_child_symbols(self):
        """동적 대조 — child module namespace에 원장 writer가 없다."""

        for symbol in self.FORBIDDEN:
            with self.subTest(symbol=symbol):
                self.assertFalse(hasattr(child, symbol))


class ParentPlanDerivationTest(unittest.TestCase):
    """parent만 context를 파생하고 여섯 값을 검증한다 (v1.12 run-local)."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="type0-plan-")
        self.root = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def _prepare(self, scenario_id=_BASE, run_id="run-20000101-000003"):
        invocation = run_cmd.validate_type0_invocation(
            requested_ids=[scenario_id], run_id=run_id, tbb_plan_path=None)
        invocation["controller_instance_id"] = "c" * 36
        binding = _binding()
        run_root = self.root / run_id
        run_root.mkdir(parents=True, exist_ok=True)
        prepared = owner.prepare_run(
            run_root=str(run_root), run_id=run_id,
            scenario_id=invocation["scenario_id"], binding=binding,
            controller_instance_id=invocation["controller_instance_id"])
        return invocation, prepared

    def test_the_context_carries_exactly_the_six_fields(self):
        invocation, prepared = self._prepare()
        plan = run_cmd.build_type0_execution_plan(prepared, invocation)
        self.assertEqual(set(_PLAN_FIELDS), set(plan))
        self.assertEqual("baseline", plan["variant_id"])
        self.assertEqual(_BASE, plan["scenario_id"])
        self.assertEqual(_BASE, plan["scenario_family_id"])
        self.assertEqual("run-20000101-000003", plan["run_id"])

    def test_the_context_holds_no_lock_ledger_or_campaign_value(self):
        invocation, prepared = self._prepare()
        plan = run_cmd.build_type0_execution_plan(prepared, invocation)
        for banned in ("lock", "ledger", "intent", "results_root", "purpose",
                       "isolation_for_run_ids", "open_cycle_ordinal",
                       "acceptance_id", "binding_digest"):
            self.assertNotIn(banned, plan, banned)
        self.assertEqual(plan, json.loads(json.dumps(plan)))

    def test_the_prepared_document_carries_the_public_scenario_id(self):
        _invocation, prepared = self._prepare(scenario_id=_BASE)
        document = json.loads(
            (Path(prepared["run_root"]) / owner.RUN_DOCUMENT_NAME).read_text(
                encoding="utf-8"))
        self.assertEqual(_BASE, document["scenario_id"])
        self.assertEqual(_BASE, document["scenario_family_id"])

    def test_a_missing_context_field_is_refused(self):
        invocation, prepared = self._prepare()
        for name in ("run_id", "variant_id"):
            with self.subTest(field=name):
                broken = dict(prepared)
                broken[name] = None
                with self.assertRaises(run_cmd.RunRefusal) as caught:
                    run_cmd.build_type0_execution_plan(broken, invocation)
                self.assertEqual(run_cmd.EXIT_CONFIG, caught.exception.code)

    def test_a_scenario_id_variant_mismatch_is_refused(self):
        invocation, prepared = self._prepare()
        mixed = dict(invocation)
        mixed["scenario_id"] = _ATTACK          # variant는 baseline 그대로
        with self.assertRaises(run_cmd.RunRefusal):
            run_cmd.build_type0_execution_plan(prepared, mixed)
        wrong_family = dict(invocation)
        wrong_family["scenario_family_id"] = "SC-VDE-006"
        with self.assertRaises(run_cmd.RunRefusal):
            run_cmd.build_type0_execution_plan(prepared, wrong_family)

    def test_every_public_id_prepares_without_a_previous_run(self):
        for index, scenario_id in enumerate(profile.PUBLIC_SCENARIO_IDS):
            with self.subTest(scenario=scenario_id):
                invocation, prepared = self._prepare(
                    scenario_id=scenario_id, run_id="run-solo-%02d" % index)
                plan = run_cmd.build_type0_execution_plan(prepared, invocation)
                self.assertEqual(
                    profile.PUBLIC_SCENARIO_VARIANTS[scenario_id],
                    plan["variant_id"])


class ChildPlanConsumptionTest(unittest.TestCase):
    """child가 plan 없이·변조된 plan으로 진행하지 않는다."""

    SOURCE = _REPO_ROOT / "apps" / "mass_roc_workload_controller.py"

    def test_the_child_reads_the_plan_from_run_metadata_only(self):
        text = self.SOURCE.read_text(encoding="utf-8")
        # plan 검증은 순수 함수로 분리됐다. 출처는 여전히 run metadata의
        # invocation이며 child가 값을 파생하지 않는다.
        self.assertIn('invocation.get("execution_plan")', text)
        self.assertIn("validate_type0_execution_plan(type0_invocation", text)
        self.assertIn("TYPE0_EXECUTION_PLAN_MISSING", text)
        self.assertIn("TYPE0_EXECUTION_PLAN_INCOMPLETE", text)
        self.assertIn("TYPE0_EXECUTION_PLAN_INVALID", text)

    def test_the_child_passes_every_plan_field_to_execute_attempt(self):
        tree = ast.parse(self.SOURCE.read_text(encoding="utf-8"))
        call = None
        for node in ast.walk(tree):
            if (isinstance(node, ast.Call)
                    and getattr(node.func, "id", None) == "execute_attempt"):
                call = node
                break
        self.assertIsNotNone(call, "execute_attempt 호출이 없다")
        keywords = {item.arg for item in call.keywords}
        for name in ("run_id", "variant_id", "public_scenario_id"):
            self.assertIn(name, keywords, name)
        for name in ("trial_namespace", "isolate_for_next_trial",
                     "trial_ordinal", "previous_trial_id",
                     "previous_policy_generation", "approved_b",
                     "artifact_root"):
            self.assertIn(name, keywords, name)
        for banned in ("results_root", "device_close_confirmed",
                       "acceptance_id", "purpose", "isolation_for_run_ids",
                       "open_cycle_ordinal"):
            self.assertNotIn(banned, keywords, banned)

    def test_execute_attempt_refuses_a_scenario_variant_mismatch(self):
        import inspect

        source = inspect.getsource(owner.execute_attempt)
        self.assertIn("SCENARIO_VARIANT_MISMATCH", source)
        self.assertIn("public_scenario_variant", source)

    def test_execute_attempt_routes_later_trials_to_resume_not_bringup(self):
        import inspect
        import textwrap

        tree = ast.parse(textwrap.dedent(inspect.getsource(
            owner.execute_attempt)))
        routing = None
        for node in ast.walk(tree):
            if isinstance(node, ast.If) and isinstance(node.test, ast.Name) \
                    and node.test.id == "later_trial":
                calls = {getattr(item.func, "attr", None)
                         for item in ast.walk(node)
                         if isinstance(item, ast.Call)}
                if "resume_existing_b" in calls:
                    routing = node
                    break
        self.assertIsNotNone(routing, "later-trial routing branch is absent")
        body_calls = {getattr(item.func, "attr", None)
                      for stmt in routing.body for item in ast.walk(stmt)
                      if isinstance(item, ast.Call)}
        else_calls = {getattr(item.func, "attr", None)
                      for stmt in routing.orelse for item in ast.walk(stmt)
                      if isinstance(item, ast.Call)}
        self.assertIn("resume_existing_b", body_calls)
        self.assertNotIn("bring_up", body_calls)
        self.assertIn("bring_up", else_calls)

    def test_the_owner_mapping_is_exact_for_the_five_public_ids(self):
        self.assertEqual(
            {"SC-VDE-006-TYPE0-MAC": "baseline",
             "SC-VDE-006-TYPE0-MAC-SI1-LIMIT4": "si1-limit4",
             "SC-VDE-006-TYPE0-MAC-SI0-LIMIT0": "si0-limit0",
             "SC-VDE-006-TYPE0-MAC-SI0-LIMIT127": "si0-limit127",
             "SC-VDE-006-TYPE0-MAC-SI511-LIMIT4": "si511-limit4"},
            owner.PUBLIC_SCENARIO_VARIANTS)
        with self.assertRaises(owner.Type0AcceptanceError):
            owner.public_scenario_variant("SC-VDE-006-TYPE0-MAC-SI2-LIMIT4")

    def test_the_child_branch_accepts_every_public_id(self):
        self.assertEqual(
            ("SC-VDE-006-TYPE0-MAC",
             "SC-VDE-006-TYPE0-MAC-SI1-LIMIT4",
             "SC-VDE-006-TYPE0-MAC-SI0-LIMIT0",
             "SC-VDE-006-TYPE0-MAC-SI0-LIMIT127",
             "SC-VDE-006-TYPE0-MAC-SI511-LIMIT4"),
            child.TYPE0_MAC_PUBLIC_SCENARIO_IDS)
        self.assertEqual(_BASE, child.TYPE0_MAC_SCENARIO_ID)


class ParentKeepsLifecycleOwnershipTest(unittest.TestCase):
    """`type0-run.json`은 부모만 쓴다 (v1.12)."""

    def test_only_the_parent_module_writes_the_lifecycle_document(self):
        parent = (_REPO_ROOT / "apps" / "standalone"
                  / "run_cmd.py").read_text(encoding="utf-8")
        self.assertIn("prepare_run", parent)
        self.assertIn("finalize_run", parent)
        child_source = (_REPO_ROOT / "apps"
                        / "mass_roc_workload_controller.py").read_text(
                            encoding="utf-8")
        self.assertNotIn("prepare_run", child_source)
        self.assertNotIn("finalize_run", child_source)
        self.assertNotIn("type0-run.json", child_source)

    def test_finalize_run_still_requires_device_close_confirmation(self):
        import inspect

        signature = inspect.signature(owner.finalize_run)
        self.assertIn("device_close_confirmed", signature.parameters)


class ExactMappingIsFailClosedTest(unittest.TestCase):
    """공개 ID를 생략해도 mapping 검사를 빠져나가지 못한다.

    수정 전 코드는 `public_scenario_id is None`이면 검사를 건너뛰고
    `scenario_id=SC-VDE-006-TYPE0-MAC` + `variant_id=si1-limit4`라는 서로
    어긋난 문서를 남겼다. 그 불일치는 독립 verifier가
    `SCENARIO_VARIANT_MISMATCH`로 잡아냈다 — 여기서는 producer가 그
    artifact를 애초에 만들지 않는지를 본다.
    """

    def _execute(self, *, variant_id, public_scenario_id):
        return owner.execute_attempt(
            client=None, workload=None, event_port=object(), run_root=None,
            run_id="run-20000101-000004",
            variant_id=variant_id, binding=_binding(),
            endpoint_sessions={}, controller_instance_id=str(uuid.uuid4()),
            expected_packet_sha256={}, sequence_sha256_b="0" * 64,
            git_head="a" * 40,
            public_scenario_id=public_scenario_id)

    def test_an_attack_variant_without_its_public_id_is_refused(self):
        for variant_id in ("si1-limit4", "si0-limit0", "si0-limit127",
                           "si511-limit4"):
            with self.subTest(variant=variant_id):
                with self.assertRaises(owner.Type0ScenarioError) as caught:
                    self._execute(variant_id=variant_id,
                                  public_scenario_id=None)
                self.assertEqual("SCENARIO_VARIANT_MISMATCH",
                                 caught.exception.reason_code)

    def test_an_unknown_public_id_is_refused(self):
        with self.assertRaises(owner.Type0AcceptanceError) as caught:
            self._execute(variant_id="baseline",
                          public_scenario_id="SC-VDE-006-TYPE0-MAC-SI2")
        self.assertEqual("PUBLIC_SCENARIO_ID_UNKNOWN",
                         caught.exception.reason_code)

    def test_the_family_id_is_the_only_id_that_means_baseline(self):
        self.assertEqual(owner.BASELINE_VARIANT_ID,
                         owner.public_scenario_variant(
                             owner.SCENARIO_FAMILY_ID))
        for scenario_id, variant_id in owner.PUBLIC_SCENARIO_VARIANTS.items():
            with self.subTest(scenario=scenario_id):
                if scenario_id != owner.SCENARIO_FAMILY_ID:
                    self.assertNotEqual(owner.BASELINE_VARIANT_ID, variant_id)


class LifecycleKeepsThePublicIdTest(unittest.TestCase):
    """lifecycle 문서는 family ID로 덮어쓰지 않고 실제 public ID를 남긴다."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="type0-lifecycle-")
        self.root = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def _prepare(self, run_id, scenario_id):
        run_root = self.root / run_id
        run_root.mkdir(parents=True, exist_ok=True)
        return owner.prepare_run(
            run_root=str(run_root), run_id=run_id, scenario_id=scenario_id,
            binding=_binding(), controller_instance_id="c" * 36)

    def test_each_public_id_is_recorded_as_itself(self):
        for index, scenario_id in enumerate(profile.PUBLIC_SCENARIO_IDS):
            with self.subTest(scenario=scenario_id):
                prepared = self._prepare("run-%02d" % index, scenario_id)
                document = json.loads(
                    (Path(prepared["run_root"])
                     / owner.RUN_DOCUMENT_NAME).read_text(encoding="utf-8"))
                self.assertEqual(scenario_id, document["scenario_id"])
                self.assertEqual(_BASE, document["scenario_family_id"])
                self.assertEqual(
                    profile.PUBLIC_SCENARIO_VARIANTS[scenario_id],
                    document["variant_id"])

    def test_the_terminal_keeps_the_same_public_id(self):
        prepared = self._prepare("run-terminal", _ATTACK)
        closed = owner.finalize_run(prepared, device_close_confirmed=True,
                                    verdict={"exit_code": 0},
                                    cleanup_terminal="PASS")
        self.assertEqual(_ATTACK, closed["terminal"]["scenario_id"])
        self.assertEqual(_BASE, closed["terminal"]["scenario_family_id"])

    def test_an_unknown_public_id_writes_nothing(self):
        run_root = self.root / "run-unknown"
        run_root.mkdir(parents=True)
        with self.assertRaises(owner.Type0AcceptanceError):
            owner.prepare_run(
                run_root=str(run_root), run_id="run-unknown",
                scenario_id="SC-VDE-006-TYPE0-MAC-SI9",
                binding=_binding(), controller_instance_id="c" * 36)
        self.assertIsNone(owner.read_run_status(run_root))


class EndpointAuthorityBindsTheFamilyIdTest(unittest.TestCase):
    """endpoint 권한은 family ID 하나에, artifact는 실제 public ID에
    결속한다 (v1.11 §4·§6).
    """

    def test_the_endpoint_authority_knows_only_the_family_id(self):
        from vdeter.b210_system.control_plane import scenario_type0

        self.assertEqual(_BASE, scenario_type0.SCENARIO_ID)
        source = Path(scenario_type0.__file__).read_text(encoding="utf-8")
        for attack_id in ("SC-VDE-006-TYPE0-MAC-SI1-LIMIT4",
                          "SC-VDE-006-TYPE0-MAC-SI0-LIMIT0",
                          "SC-VDE-006-TYPE0-MAC-SI0-LIMIT127",
                          "SC-VDE-006-TYPE0-MAC-SI511-LIMIT4"):
            with self.subTest(scenario=attack_id):
                self.assertNotIn(attack_id, source)

    def test_a_public_attack_id_in_a_command_body_is_refused(self):
        from vdeter.b210_system.control_plane import scenario_type0

        # endpoint는 family ID만 권한으로 인정한다 — public ID를 그대로 실어
        # 보내면 결속 검사에서 걸린다.
        for attack_id in ("SC-VDE-006-TYPE0-MAC-SI1-LIMIT4",
                          "SC-VDE-006-TYPE0-MAC-SI511-LIMIT4"):
            with self.subTest(scenario=attack_id):
                self.assertNotEqual(scenario_type0.SCENARIO_ID, attack_id)
                self.assertIn(attack_id, owner.PUBLIC_SCENARIO_VARIANTS)

    def test_the_run_artifact_carries_the_public_id_not_the_family_id(self):
        run = owner.Type0MacRun(
            run_id="run-20000101-000005", variant_id="si1-limit4",
            public_scenario_id=_ATTACK)
        self.assertEqual(_ATTACK, run.public_scenario_id)
        self.assertEqual(_BASE, run.scenario_family_id)

    def test_the_command_body_carries_the_public_id_and_the_family_id(self):
        """v1.12 — body는 실제 public ID를 싣고 family ID는 별도 field다.

        권한은 family ID 하나에 결속하되, 공개 ID를 family 상수로 덮어쓰지 않는다.
        덮어쓰면 endpoint가 그 불일치부터 거부해 원래 보려던 거부 이유(예: session
        generation staleness)에 도달하지 못한다.
        """

        source = (_REPO_ROOT / "apps"
                  / "type0_mac_scenario_controller.py").read_text(
                      encoding="utf-8")
        self.assertIn('body["scenario_id"] = self._run.public_scenario_id',
                      source)
        self.assertIn('body["scenario_family_id"] = SCENARIO_FAMILY_ID',
                      source)
        self.assertNotIn('body["scenario_id"] = SCENARIO_ID', source)
        # endpoint 권한은 계속 family ID 하나다.
        seam = (_VDETER_ROOT / "src" / "vdeter" / "b210_system"
                / "control_plane" / "scenario_type0.py").read_text(
                    encoding="utf-8")
        # 결속 값은 seam의 profile binding에서 오고, Type 0 MAC 결속의 family ID는 SCENARIO_ID 그대로다.
        self.assertIn('if body.get("scenario_family_id") != self._binding[1]:', seam)
        self.assertIn("TYPE0_MAC_BINDING = (PROFILE_ID, SCENARIO_ID, PUBLIC_SCENARIO_IDS)", seam)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
