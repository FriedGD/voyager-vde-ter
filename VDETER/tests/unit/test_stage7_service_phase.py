"""Check service configuration and coordinator CLI arguments before device access."""

import os
import tempfile
import unittest
from unittest.mock import patch

import apps.coordinator_main as coordinator_main


class _FakeArgs:
    def __init__(self, **kwargs):
        self.phase = kwargs.get("phase")
        self.run_id = kwargs.get("run_id", "svc-test")
        self.workload = kwargs.get("workload", "rr")
        self.scenario_id = kwargs.get("scenario_id", "SC-VDE-005")
        self.certificate_case = kwargs.get("certificate_case", "normal")


def _rr_metadata(**overrides):
    metadata = {
        "qualification_profile": "RESEARCH_READY_MINIMAL",
        "rr_phase": "rr-p2-17",
        "run_id": "svc-test",
        "implicit_retry": 0,
        "data_link_id": 17,
        "phase_deadlines_s": {"rr-p0": 900, "rr-p1": 3600, "rr-p2-17": 4200,
                              "rr-p2-19": 4200, "rr-p3-fault": 2400},
    }
    metadata.update(overrides)
    return metadata


class TC_BINDING_GATE(unittest.TestCase):
    """결속 불일치는 장치 접근 전에 거부된다."""

    def setUp(self):
        self._saved = {}
        for key in ("STAGE7_SVCDBG_ALLOW_RX_READY", "STAGE7_SCENARIO_FILTER"):
            self._saved[key] = os.environ.pop(key, None)

    def tearDown(self):
        # 시험 전에 없던 key는 지우고, 있던 key는 원래 값(빈 문자열 포함)으로 되돌린다.
        for key, value in self._saved.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value

    def test_service_phase_accepts_bound_config(self):
        coordinator_main.validate_rr_binding(
            _FakeArgs(phase="mass-roc-session"), _rr_metadata())

    def test_service_phase_rejects_run_id_mismatch(self):
        with self.assertRaises(SystemExit) as caught:
            coordinator_main.validate_rr_binding(
                _FakeArgs(phase="mass-roc-session"),
                _rr_metadata(run_id="other-run"))
        self.assertIn("SERVICE_BINDING_REJECTED", str(caught.exception))

    def test_service_phase_rejects_debug_switch(self):
        os.environ["STAGE7_SVCDBG_ALLOW_RX_READY"] = "1"
        with self.assertRaises(SystemExit) as caught:
            coordinator_main.validate_rr_binding(
                _FakeArgs(phase="mass-roc-session"), _rr_metadata())
        self.assertIn("STAGE7_SVCDBG_ALLOW_RX_READY", str(caught.exception))

    def test_service_phase_rejects_non_research_ready_profile(self):
        with self.assertRaises(SystemExit):
            coordinator_main.validate_rr_binding(
                _FakeArgs(phase="mass-roc-session"),
                _rr_metadata(qualification_profile=None))

    def test_existing_rr_binding_unchanged(self):
        """기존 RR phase 결속 판정은 그대로다 (additive 변경 확인)."""
        coordinator_main.validate_rr_binding(
            _FakeArgs(phase="rr-p2-17"), _rr_metadata())
        with self.assertRaises(SystemExit) as caught:
            coordinator_main.validate_rr_binding(
                _FakeArgs(phase="rr-p2-17"), _rr_metadata(run_id="other"))
        self.assertIn("RR_BINDING_REJECTED", str(caught.exception))
        # 기존 full-qualification phase는 RR profile config를 계속 거부한다.
        with self.assertRaises(SystemExit):
            coordinator_main.validate_rr_binding(
                _FakeArgs(phase="p2"), _rr_metadata())


class TC_PHASE_DISPATCH(unittest.TestCase):
    """Check the public phase choices and required arguments."""

    def test_public_phase_choices(self):
        expected = {
            "p0", "hold", "p1", "p2", "gaincal", "rr-p0", "rr-p1",
            "rr-p2-17", "rr-p2-19", "rr-p3-fault", "rr-p3-soak-17",
            "rr-p3-soak-19", "mass-roc-session", "mass-roc-session-cold",
            "mass-roc-session-seed",
        }
        # Capture the configured parser before dispatching any phase.
        with patch.object(coordinator_main.argparse.ArgumentParser, "parse_args",
                          autospec=True, side_effect=SystemExit) as parse:
            with self.assertRaises(SystemExit):
                coordinator_main.main([])
        parser = parse.call_args.args[0]
        phase = next(action for action in parser._actions
                     if "--phase" in action.option_strings)
        self.assertTrue(phase.required)
        self.assertSetEqual(set(phase.choices), expected)

    def test_mass_roc_service_phase_is_gone(self):
        """호스트 대화형 메뉴 전용이던 `mass-roc-service` phase는 없앴다."""
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(SystemExit) as caught:
                coordinator_main.main([
                    "--run-id", "svc-x", "--phase", "mass-roc-service",
                    "--run-root", tmp, "--scenario-id", "SC-VDE-005",
                    "--gain-artifact", os.path.join(tmp, "g.json"),
                ])
            self.assertEqual(2, caught.exception.code)

    def test_mass_roc_workload_has_no_all_scenario(self):
        """`all` 일괄 실행은 없다 — argparse가 선택지 밖 값으로 거부한다."""
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(SystemExit) as caught:
                coordinator_main.main([
                    "--run-id", "svc-x", "--phase", "rr-p2-17",
                    "--run-root", tmp, "--workload", "mass-roc",
                    "--scenario-id", "all",
                ])
            self.assertEqual(2, caught.exception.code)

    def test_mass_roc_workload_requires_one_scenario(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(SystemExit) as caught:
                coordinator_main.main([
                    "--run-id", "svc-x", "--phase", "rr-p2-17",
                    "--run-root", tmp, "--workload", "mass-roc",
                ])
            self.assertIn("--scenario-id", str(caught.exception))

    def test_session_phase_requires_gain_artifact(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(SystemExit) as caught:
                coordinator_main.main([
                    "--run-id", "svc-x", "--phase", "mass-roc-session",
                    "--run-root", tmp,
                ])
            self.assertIn("gain-artifact", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
