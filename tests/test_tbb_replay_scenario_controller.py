"""TBB replay 단일 orchestration owner의 Phase 3 RF-off 국소시험.

동결 명세 `three-scenario-rf-delivery-spec.md` `IMPLEMENTATION-FROZEN v1.1.1`
(SHA-256 `cc0efd6f1860158a8205f0cceec3c4853b3ce1d2ec80402686b2ae968befa79a`).

이 파일이 담는 §10.3 항목:

- `P3-01` checkpoint·gate·binding·child checkpoint 코드가 남아 있지 않다.
- `P3-02` 정상 `run_sc_vde_006()` 동작과 step 순서가 Phase 2 기준과 동일하다.

`P3-02`는 실제 production `run_sc_vde_006`을 기존 in-process harness로 돌려
step 이름 순서열을 고정값과 대조한다. 시험 double은 Service 경계만 대신하고,
판정 술어는 production이 채운 step 이름·상태만 본다.

나머지 `P3-03`~`P3-13`은 owner 모듈과 scenario command family가 들어온 뒤 추가한다.
"""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

_REPO = Path(__file__).resolve().parents[1]

if str(_REPO) not in sys.path:
    sys.path.insert(0, str(_REPO))
sys.path.insert(0, str(_REPO / "VDETER" / "src"))

#: 정상 SC-VDE-006의 step 순서 (동결 명세 §5.8.3의 11개 고정 순서열).
#: 이 순서는 기존 실행에서 관측한 순서다.
NORMAL_SC_VDE_006_STEPS = (
    "006-precondition-state",
    "006-steering-transfer",
    "006-steering-ack-transfer",
    "006-steering-ack-correlated",
    "006-control-applied",
    "006-idempotent-resend",
    "006-fallback-transfer",
    "006-fallback-ack-transfer",
    "006-fallback-ack-correlated",
    "006-fallback-applied",
    "006-mass-b-clean",
)

#: 공격 경로 표면에서 부재를 요구하는 토큰. checkpoint 아키텍처의 잔존을 막는다.
_FORBIDDEN_TOKENS = (
    "checkpoint_reached",
    "checkpoint_release",
    "checkpoint_abort",
    "checkpoint_binding",
    "attack_checkpoint",
    "CheckpointBinding",
    "CheckpointDeadlines",
    "CheckpointAbort",
    "ATTACK_CHECKPOINT",
    "--attack-checkpoint",
    "bind_attack_checkpoint",
    "wait_for_release",
    "publish_reached",
)

#: 검사 대상 — 공격 시나리오가 건드리는 표면 전체.
_SURFACE = (
    Path("apps") / "mass_roc_workload_controller.py",
    Path("apps") / "standalone" / "cli.py",
    Path("apps") / "standalone" / "run_cmd.py",
    Path("apps") / "standalone" / "local_config.py",
    Path("VDETER") / "apps" / "coordinator_main.py",
    Path("VDETER") / "apps" / "endpoint_launcher.py",
)


class CheckpointRemovalTest(unittest.TestCase):
    """P3-01 — checkpoint 구조가 코드·시험·파일에 남아 있지 않다."""

    def test_surface_files_carry_no_checkpoint_token(self):
        for relative in _SURFACE:
            path = _REPO / relative
            if not path.is_file():
                continue
            text = path.read_text(encoding="utf-8")
            for token in _FORBIDDEN_TOKENS:
                with self.subTest(path=relative.as_posix(), token=token):
                    self.assertNotIn(token, text)

    def test_no_checkpoint_module_or_gate_file_exists(self):
        self.assertFalse(
            (_REPO / "VDETER" / "src" / "vdeter" / "b210_system" / "scenarios"
             / "attack_checkpoint.py").exists())
        stray = sorted(
            p.relative_to(_REPO).as_posix()
            for p in _REPO.rglob("checkpoint_*.json")
            if ".git" not in p.parts)
        self.assertEqual(stray, [])

    def test_scenarios_package_holds_only_the_profile(self):
        """checkpoint 구현 모듈이 revert로 사라졌음을 확인한다."""

        directory = (_REPO / "VDETER" / "src" / "vdeter" / "b210_system"
                     / "scenarios")
        present = sorted(p.name for p in directory.glob("*.py"))
        # checkpoint 구현 모듈이 없음을 고정한다. exact 목록이므로 예상 밖 파일이
        # 생기면 계속 실패한다. `type0_mac_profile.py`와 `type0_auth_profile.py`는 승인된
        # scenario overlay다.
        self.assertEqual(present, ["__init__.py", "tbb_replay_profile.py",
                                   "type0_auth_profile.py", "type0_mac_profile.py"])

    def test_workload_controller_has_no_checkpoint_argparse_option(self):
        text = (_REPO / "apps" / "mass_roc_workload_controller.py").read_text(
            encoding="utf-8")
        self.assertNotIn("attack-checkpoint", text)
        self.assertNotIn("attack_session_generation", text)


class NormalScVde006EquivalenceTest(unittest.TestCase):
    """P3-02 — 정상 `run_sc_vde_006()`의 step 순서와 결과가 Phase 2 기준과 같다.

    production 경로를 그대로 돌린다. 이 시험이 고정하는 순서열은 이후 어떤
    공격 경로 작업에서도 바뀌면 안 된다.
    """

    @staticmethod
    def _build_harness():
        """harness를 **경로로** 불러온다.

        `VDETER/tests/__init__.py`가 tracked이라 `VDETER/tests`는 `tests`라는
        정규 package다. 두 경로가 함께 sys.path에 있으면 그쪽이 repo root의
        `tests/`를 가려 `from tests.… import`가 실패한다 (Phase 0 baseline이
        기록한 기존 shadowing). 경로 import로 그 의존을 피한다.
        """

        import importlib.util

        path = _REPO / "tests" / "test_mass_roc_stage7_backend.py"
        spec = importlib.util.spec_from_file_location(
            "mass_roc_stage7_backend_harness", path)
        module = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = module
        spec.loader.exec_module(module)
        return module.build_harness

    def _run_normal(self):
        build_harness = self._build_harness()
        with tempfile.TemporaryDirectory() as run_root:
            _services, controller = build_harness(run_root)
            return controller.run_sc_vde_006(standalone=True)

    def test_step_order_matches_the_frozen_sequence(self):
        outcome = self._run_normal()
        observed = tuple(s["name"] for s in outcome["result"]["steps"])
        self.assertEqual(observed, NORMAL_SC_VDE_006_STEPS)

    def test_all_steps_pass_and_result_is_pass(self):
        outcome = self._run_normal()
        failed = [s for s in outcome["result"]["steps"] if s["status"] != "PASS"]
        self.assertEqual(failed, [])
        self.assertEqual(outcome["result"]["status"], "PASS")

    def test_return_mapping_shape_is_unchanged(self):
        outcome = self._run_normal()
        self.assertEqual(sorted(outcome),
                         ["precondition", "precondition_reused", "result"])
        self.assertIsNotNone(outcome["precondition"])
        self.assertEqual(outcome["precondition"]["scenario_id"], "SC-VDE-005")
        self.assertEqual(outcome["precondition"]["status"], "PASS")
        self.assertFalse(outcome["precondition_reused"])

    def test_run_sc_vde_006_is_not_split_into_phase_functions(self):
        """v1.1.1은 prepare/first_steering/remaining 분할을 요구하지 않는다."""

        import ast

        path = _REPO / "apps" / "mass_roc_workload_controller.py"
        tree = ast.parse(path.read_text(encoding="utf-8"))
        names = {node.name for node in ast.walk(tree)
                 if isinstance(node, ast.FunctionDef)}
        for absent in ("prepare_sc_vde_006", "run_sc_vde_006_first_steering",
                       "run_sc_vde_006_remaining"):
            with self.subTest(function=absent):
                self.assertNotIn(absent, names)
        self.assertIn("run_sc_vde_006", names)


if __name__ == "__main__":
    unittest.main()
