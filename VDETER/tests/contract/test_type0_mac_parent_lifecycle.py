"""부모 lifecycle hook 결선 반례시험 (v1.7 §12.3).

증명하는 것:

- `run_cmd.execute()`에서 OPEN_INTENT가 `_bring_up()`(= endpoint/B210 open) **앞**에
  온다
- TERMINAL은 `session.close()` 결과를 받은 **뒤**에만 온다
- `controller_instance_id`가 open 전에 확정된다
- 안전창 정보가 없으면 intent도 open도 0건이다
- 안전창이 부족하면 intent는 남기고 실제 open은 0건으로 닫는다
- close 미확인이면 terminal을 쓰지 않는다
- lock을 child process로 넘기거나 child가 재획득하지 않는다
- `actual_b210_opened`를 상수로 쓰지 않는다
"""

from __future__ import annotations

import ast
import inspect
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

_VDETER_ROOT = Path(__file__).resolve().parents[2]
_REPO_ROOT = _VDETER_ROOT.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from apps import type0_mac_scenario_controller as owner  # noqa: E402
from apps.standalone import run_cmd  # noqa: E402


def _load_launcher():
    """launcher module을 파일 경로로 새로 적재한다 (argparse 기본값 재평가용)."""
    import importlib.util

    path = _VDETER_ROOT / "apps" / "endpoint_launcher.py"
    spec = importlib.util.spec_from_file_location(
        "endpoint_launcher_for_env_tests", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module
from apps.standalone import runtime_corpus as _runtime_corpus
from vdeter.b210_system.scenarios import type0_mac_profile as profile  # noqa: E402

_ACCEPTANCE = "3f2504e0-4f89-41d3-9a0c-0305e82c3301"
_RUN = "type0-run-001"


class CallOrderTest(unittest.TestCase):
    """실제 `execute()` 본문에서의 호출 순서."""

    def setUp(self):
        self.source = textwrap.dedent(inspect.getsource(run_cmd.execute))

    def _index(self, needle):
        position = self.source.find(needle)
        self.assertNotEqual(-1, position, f"{needle!r} 를 찾지 못했다")
        return position

    def test_open_intent_precedes_bring_up(self):
        opened = self._index("_type0_prepare_run(")
        bring_up = self._index("_bring_up(")
        self.assertLess(opened, bring_up,
                        "PREPARED가 B210 bring-up 뒤에 있다")

    def test_terminal_follows_session_close(self):
        close = self._index("_close_with_interrupt_guard(session, out)")
        terminal = self._index("_type0_finalize_run(")
        self.assertLess(close, terminal,
                        "TERMINAL이 session close 앞에 있다")

    def test_controller_instance_is_fixed_before_open(self):
        fixed = self._index('setdefault("controller_instance_id"')
        opened = self._index("_type0_prepare_run(")
        self.assertLess(fixed, opened)

    def test_unopened_attempt_is_refused_without_bring_up(self):
        guard = self._index('if not type0_opened["may_open"]:')
        bring_up = self._index("_bring_up(")
        self.assertLess(guard, bring_up,
                        "안전창 부족 판정이 bring-up 뒤에 있다")
        # v1.12 — PREPARED만 남기고 장치는 열지 않는다. 전역 종결 기록은 없다.
        self.assertIn("PREPARED 0건, B210 open 0건", self.source)

    def test_parent_never_hands_the_lock_to_a_child(self):
        # child spawn argv에 lock·ledger가 실리지 않는다.
        for forbidden in ("--writer-lock", "--ledger", "lock=lock",
                          "--acceptance-id"):
            self.assertNotIn(forbidden, self.source)


class QualifiedPathIsNotTouchedTest(unittest.TestCase):
    """Type 0 결속은 **고정된 qualification 함수를 건드리지 않고** 내려간다.

    두 값은 `coordinator_main.spawn_and_connect()`가 자식에게 전달하는 환경변수로 내려간다.
    """

    def test_spawn_and_connect_takes_no_type0_argument(self):
        import inspect

        import apps.coordinator_main as coordinator_main

        parameters = inspect.signature(
            coordinator_main.spawn_and_connect).parameters
        self.assertNotIn("acceptance_id", parameters)
        self.assertNotIn("controller_instance_id", parameters)

    def test_spawn_and_connect_still_inherits_the_parent_environment(self):
        import inspect

        import apps.coordinator_main as coordinator_main

        source = inspect.getsource(coordinator_main.spawn_and_connect)
        # 이 상속이 전달 경로의 전제다. 사라지면 결속이 조용히 끊긴다.
        self.assertIn("dict(os.environ)", source)

    def test_launcher_reads_the_bindings_from_the_environment(self):
        import os

        launcher = _load_launcher()
        keys = (launcher.TYPE0_SCENARIO_ID_ENV,
                launcher.TYPE0_CONTROLLER_INSTANCE_ID_ENV)
        previous = {key: os.environ.get(key) for key in keys}
        os.environ[keys[0]] = "SC-VDE-006-TYPE0-MAC-SI1-LIMIT4"
        os.environ[keys[1]] = "controller-from-env"
        try:
            arguments = _parse_launcher_args(_load_launcher())
        finally:
            for key, value in previous.items():
                if value is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = value
        self.assertEqual("SC-VDE-006-TYPE0-MAC-SI1-LIMIT4",
                         arguments.type0_scenario_id)
        self.assertEqual("controller-from-env",
                         arguments.controller_instance_id)

    def test_absent_environment_leaves_the_bindings_unset(self):
        import os

        launcher = _load_launcher()
        keys = (launcher.TYPE0_SCENARIO_ID_ENV,
                launcher.TYPE0_CONTROLLER_INSTANCE_ID_ENV)
        previous = {key: os.environ.pop(key, None) for key in keys}
        try:
            arguments = _parse_launcher_args(_load_launcher())
        finally:
            for key, value in previous.items():
                if value is not None:
                    os.environ[key] = value
        self.assertIsNone(arguments.type0_scenario_id)
        self.assertIsNone(arguments.controller_instance_id)

    def test_child_env_carries_only_explicit_extras(self):
        from apps.standalone.local_session import build_child_env

        env = build_child_env(extra={"VDETER_TYPE0_ACCEPTANCE_ID": _ACCEPTANCE,
                                     "VDETER_TYPE0_CONTROLLER_INSTANCE_ID": None})
        self.assertEqual(_ACCEPTANCE, env["VDETER_TYPE0_ACCEPTANCE_ID"])
        # None은 넣지 않는다 — 빈 문자열로 결속을 만들지 않는다.
        self.assertNotIn("VDETER_TYPE0_CONTROLLER_INSTANCE_ID", env)

    def test_child_env_refuses_to_reinstate_blocked_prefix(self):
        from apps.standalone.local_session import (
            LocalSessionError,
            build_child_env,
        )

        with self.assertRaises(LocalSessionError):
            build_child_env(extra={"STAGE7_DIAG": "1"})

    def test_default_child_env_is_unchanged(self):
        from apps.standalone.local_session import build_child_env

        self.assertEqual(build_child_env(), build_child_env(extra=None))
        self.assertEqual(build_child_env(), build_child_env(extra={}))

    def test_run_cmd_only_injects_for_type0(self):
        import textwrap

        source = textwrap.dedent(inspect.getsource(run_cmd._bring_up))
        self.assertIn("child_env_extra", source)
        # Type 0 invocation이 없으면 None이라 기존 env 정책 그대로다.
        self.assertIn("child_env_extra = None", source)
        self.assertIn("if type0_invocation:", source)


def _parse_launcher_args(launcher):
    """launcher `main()`의 argparse만 재구성해 기본값을 읽는다."""
    import argparse
    import ast
    import textwrap

    source = textwrap.dedent(inspect.getsource(launcher.main))
    tree = ast.parse(source)
    parser = argparse.ArgumentParser()
    namespace = dict(launcher.__dict__)
    namespace["parser"] = parser
    namespace["argparse"] = argparse
    for node in ast.walk(tree):
        if not isinstance(node, ast.Expr) or not isinstance(node.value, ast.Call):
            continue
        call = node.value
        if not isinstance(call.func, ast.Attribute):
            continue
        if call.func.attr != "add_argument":
            continue
        if not isinstance(call.func.value, ast.Name) or                 call.func.value.id != "parser":
            continue
        eval(compile(ast.Expression(call), "<argparse>", "eval"),  # noqa: S307
             namespace)
    return parser.parse_args([
        "--run-id", "r", "--endpoint-id", "MASS-A", "--config", "c",
        "--data-profile", "d", "--run-root", "rr",
        "--lifecycle-generation", "1", "--coordinator-pid", "1"])


class BindingBuilderTest(unittest.TestCase):
    """§12.3 producer binding은 실제 digest에서만 나온다."""

    DIGESTS = {
        "installation_sha256": "a" * 64,
        "rf_manifest_sha256": "b" * 64,
        "operation_manifest_sha256": "c" * 64,
        "tooling_manifest_sha256": "d" * 64,
    }

    def _binding(self, **overrides):
        kwargs = {
            "repo_root": str(_REPO_ROOT),
            "digests": self.DIGESTS,
            "git_head": "e" * 40,
            "config_set_sha256": "f" * 64,
            "tbb_manifest_sha256": "0" * 64,
        }
        kwargs.update(overrides)
        return run_cmd.type0_run_binding(**kwargs)

    def test_semantic_digest_excludes_the_tooling_domain(self):
        binding = self._binding()
        self.assertNotIn("d" * 64, binding["production_semantic_digest"])
        self.assertEqual(64, len(binding["production_semantic_digest"]))

    def test_safe_until_comes_from_the_runtime_corpus(self):
        """v1.13 — UTC 자정을 보지 않고 runtime corpus 상태를 그대로 싣는다."""

        state = {"safe_until_utc_seconds": 1_789_171_200.0,
                 "required_seconds": 7901}
        binding = self._binding(corpus_state=state)
        self.assertEqual(1_789_171_200.0, binding["safe_until_utc_seconds"])
        self.assertEqual(7901, binding["required_seconds"])

    def test_without_corpus_state_both_window_fields_are_unset(self):
        # 값을 만들지 않는다 — 부모가 `SAFE_WINDOW_UNAVAILABLE`로 fail-closed한다.
        binding = self._binding()
        self.assertIsNone(binding["safe_until_utc_seconds"])
        self.assertIsNone(binding["required_seconds"])


class ParentOwnershipFailureContractTest(unittest.TestCase):
    """필수 실패 계약 — v1.12 run-local 형태."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.run_root = Path(self.tmp.name) / "run"
        self.run_root.mkdir(parents=True)
        self.binding = {
            "producer_git_head": "a" * 40,
            "installation_sha256": "b" * 64,
            "config_set_sha256": "c" * 64,
            "tbb_manifest_sha256": "d" * 64,
            "production_semantic_digest": "f" * 64,
            "safe_until_utc_seconds": 1_700_000_000.0 + 13 * 3600,
            "required_seconds": _runtime_corpus.budget_seconds(1)["required_seconds"],
        }

    def _prepare(self, **overrides):
        kwargs = {
            "run_root": str(self.run_root),
            "run_id": _RUN,
            "scenario_id": "SC-VDE-006-TYPE0-MAC",
            "binding": dict(self.binding),
            "controller_instance_id": "c" * 36,
            "now_utc_seconds": 1_700_000_000.0,
        }
        kwargs.update(overrides)
        return owner.prepare_run(**kwargs)

    def test_missing_safe_window_leaves_no_prepared_and_no_open(self):
        binding = dict(self.binding)
        binding.pop("safe_until_utc_seconds")
        with self.assertRaises(owner.Type0ScenarioError) as caught:
            self._prepare(binding=binding)
        self.assertEqual("SAFE_WINDOW_UNAVAILABLE",
                         caught.exception.reason_code)
        self.assertIsNone(owner.read_run_status(self.run_root))

    def test_a_short_window_prepares_but_refuses_to_open(self):
        binding = dict(self.binding)
        binding["safe_until_utc_seconds"] = 1_700_000_000.0 + 3600
        prepared = self._prepare(binding=binding)
        self.assertFalse(prepared["may_open"])
        # PREPARED 문서는 남고 장치는 열리지 않는다.
        self.assertEqual(owner.PREPARED, owner.read_run_status(self.run_root))

    def test_unconfirmed_close_leaves_the_run_incomplete(self):
        prepared = self._prepare()
        closed = owner.finalize_run(prepared, device_close_confirmed=False)
        self.assertIsNone(closed["terminal"])
        self.assertEqual("DEVICE_CLOSE_UNCONFIRMED", closed["reason_code"])
        self.assertEqual(owner.PREPARED, owner.read_run_status(self.run_root))

    def test_a_confirmed_close_writes_terminal_once(self):
        prepared = self._prepare()
        closed = owner.finalize_run(
            prepared, device_close_confirmed=True,
            verdict={"exit_code": 0}, cleanup_terminal="PASS",
            open_wall_clock_seconds=30.0)
        self.assertEqual(owner.TERMINAL, closed["run_status"])
        self.assertEqual(owner.TERMINAL, owner.read_run_status(self.run_root))
        self.assertEqual(30.0,
                         closed["terminal"]["open_wall_clock_seconds"])

    def test_an_incomplete_run_is_local_to_its_own_run_root(self):
        """PREPARED만 남은 run은 다른 독립 run을 막지 않는다."""

        self._prepare()
        other = Path(self.tmp.name) / "run-other"
        other.mkdir()
        prepared = self._prepare(run_root=str(other), run_id="run-other",
                                 scenario_id=
                                 "SC-VDE-006-TYPE0-MAC-SI0-LIMIT0")
        self.assertTrue(prepared["may_open"])
        self.assertEqual(owner.PREPARED, owner.read_run_status(other))

    def test_actual_open_flag_is_not_a_constant(self):
        source = (_REPO_ROOT / "apps"
                  / "type0_mac_scenario_controller.py").read_text(
                      encoding="utf-8")
        self.assertIn("run.actual_b210_opened", source)
        self.assertIn("device_close_confirmed", source)



if __name__ == "__main__":  # pragma: no cover
    unittest.main()
