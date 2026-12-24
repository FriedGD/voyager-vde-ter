"""배포 package 포함 계약 + 정상/공격 scenario registry 분리 (동결 명세 §5.1·§5.6.2).

`VDETER/tools/deploy_standalone_to_pi.py`의 `build_package`는 `git archive --format=tar <head>`
를 쓴다 — 패키지 내용은 작업 트리가 아니라 **커밋의 git blob**이다. TBB replay corpus는
Pi에서 실행 직전에 생성되므로 배포돼야 하는 것은 corpus 데이터가 아니라 **생성기와 그
소비자**다. 커밋되지 않은 도구는 Pi에 존재하지 않는다. 이 시험이 그 경로를 고정한다.

배포 script 자체는 수정하지 않는다 (`DO_NOT_TOUCH`). 이 시험은 script의 동작만 관찰한다.
"""

from __future__ import annotations

import hashlib
import importlib.util
import os
import subprocess
import sys
import unittest
from pathlib import Path

_REPO = Path(__file__).resolve().parents[1]
_DEPLOY_TOOL = _REPO / "VDETER" / "tools" / "deploy_standalone_to_pi.py"

if str(_REPO) not in sys.path:
    sys.path.insert(0, str(_REPO))
sys.path.insert(0, str(_REPO / "VDETER" / "src"))

from vdeter.b210_system.scenarios import tbb_replay_profile as profile_module  # noqa: E402


def _load_deploy_tool():
    spec = importlib.util.spec_from_file_location("deploy_tool_under_test", _DEPLOY_TOOL)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def _git(*arguments: str) -> tuple[int, str]:
    completed = subprocess.run(
        ["git", *arguments], cwd=_REPO, capture_output=True, text=True, check=False
    )
    return completed.returncode, completed.stdout.strip()


def _git_available() -> bool:
    code, _ = _git("rev-parse", "HEAD")
    return code == 0


_PACKAGE_CHECK = _REPO / "VDETER" / "tools" / "tbb_replay_package_check.py"


def expected_package_paths() -> tuple[str, ...]:
    """package에 반드시 있어야 하는 TBB replay 실행 파일의 archive 경로.

    목록의 권위는 배포 전 검사 도구(`tbb_replay_package_check.REQUIRED_PACKAGE_PATHS`)
    하나다 — 여기서 따로 복제하지 않는다.
    """

    spec = importlib.util.spec_from_file_location("tbb_package_check", _PACKAGE_CHECK)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return tuple(sorted(module.REQUIRED_PACKAGE_PATHS))


@unittest.skipUnless(_git_available(), "git 저장소가 필요합니다")
class TrackedArtifactTest(unittest.TestCase):
    """runtime corpus 생성기와 그 소비자가 tracked artifact여야 한다."""

    def test_every_expected_path_is_tracked_at_head(self):
        missing = []
        for path in expected_package_paths():
            code, _ = _git("cat-file", "-e", f"HEAD:{path}")
            if code != 0:
                missing.append(path)
        self.assertEqual(
            [],
            missing,
            "다음 artifact가 HEAD에 커밋되지 않았습니다 — git archive 배포 경로에서 "
            "빠지므로 Pi에 존재하지 않습니다: " + ", ".join(missing),
        )

    def test_toolchain_is_not_excluded_by_gitignore(self):
        for path in expected_package_paths():
            code, output = _git("check-ignore", "-v", path)
            with self.subTest(path=path):
                # check-ignore는 무시 대상일 때만 0을 돌려준다.
                self.assertNotEqual(0, code, f"gitignore가 {path}를 막습니다: {output}")


@unittest.skipUnless(_git_available(), "git 저장소가 필요합니다")
class PackageInclusionTest(unittest.TestCase):
    """`build_package(HEAD)`의 manifest에 scenario artifact가 들어간다."""

    @classmethod
    def setUpClass(cls):
        cls.tool = _load_deploy_tool()
        code, head = _git("rev-parse", "HEAD")
        if code != 0:
            raise unittest.SkipTest("HEAD를 확인할 수 없습니다")
        cls.head = head
        _, cls.manifest = cls.tool.build_package(cls.head)

    def test_excluded_prefixes_do_not_cover_the_toolchain(self):
        for path in expected_package_paths():
            for prefix in self.tool.EXCLUDED_PREFIXES:
                with self.subTest(path=path, prefix=prefix):
                    self.assertFalse(path.startswith(prefix))

    def test_package_includes_the_runtime_corpus_toolchain(self):
        packaged = {entry["path"].replace("\\", "/") for entry in self.manifest["files"]}
        missing = [path for path in expected_package_paths() if path not in packaged]
        self.assertEqual(
            [], missing, "package에서 빠진 scenario artifact: " + ", ".join(missing)
        )

    def test_package_digests_match_tracked_bytes(self):
        by_path = {
            entry["path"].replace("\\", "/"): entry["sha256"]
            for entry in self.manifest["files"]
        }
        for path in expected_package_paths():
            if path not in by_path:
                continue  # 누락은 위 시험이 판정한다.
            code, _ = _git("cat-file", "-e", f"HEAD:{path}")
            if code != 0:
                continue
            blob = subprocess.run(
                ["git", "show", f"HEAD:{path}"],
                cwd=_REPO,
                capture_output=True,
                check=False,
            ).stdout
            with self.subTest(path=path):
                self.assertEqual(hashlib.sha256(blob).hexdigest(), by_path[path])

    def test_corpus_data_is_not_a_package_requirement(self):
        """corpus는 run root에서 생성된다 — 배포 필수 목록에 corpus 데이터가 없다."""
        archive_dir = "VDETER/" + profile_module.CORPUS_DIR_RELPATH + "/"
        for path in expected_package_paths():
            with self.subTest(path=path):
                self.assertFalse(path.startswith(archive_dir))
                self.assertNotIn(profile_module.RUNTIME_CORPUS_DIRNAME, path)
        self.assertIn("apps/standalone/runtime_corpus.py", expected_package_paths())
        self.assertIn("apps/standalone/corpus_builder.py", expected_package_paths())


class PackageCheckInvocationTest(unittest.TestCase):
    """배포 전 검사 도구를 운용자가 실행하는 그대로 — 독립 process, 빈 `PYTHONPATH` — 돌린다.

    시험 process의 `sys.path`에 기대면 도구 자신의 경로 설정 결함이 가려진다(실측: runtime
    corpus 도구 사슬 검사가 `tools`를 import하지 못했는데 in-process 시험은 통과했다).
    """

    def test_the_toolchain_check_imports_from_a_clean_environment(self):
        import json

        env = {key: value for key, value in os.environ.items()
               if key not in ("PYTHONPATH", "PYTHONHOME")}
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        completed = subprocess.run(
            [sys.executable, "-B", str(_PACKAGE_CHECK), "--json"],
            cwd=str(_REPO), env=env, capture_output=True, text=True,
            check=False, timeout=300)
        report = json.loads(completed.stdout)
        failed = [item for item in report["failed"]
                  if item.get("check") in ("RUNTIME_CORPUS_TOOL",
                                           "RUNTIME_CORPUS_RELPATH")]
        self.assertEqual([], failed, completed.stdout[-2000:])
        passed = {item.get("check") for item in report["passed"]}
        self.assertIn("RUNTIME_CORPUS_TOOL", passed)
        self.assertIn("RUNTIME_CORPUS_RELPATH", passed)


class DeployScriptImmutabilityTest(unittest.TestCase):
    """배포 script는 이번 구현에서 수정하지 않는다."""

    def test_deploy_tool_still_uses_git_archive(self):
        text = _DEPLOY_TOOL.read_text(encoding="utf-8")
        self.assertIn('"archive"', text)
        self.assertIn("EXCLUDED_PREFIXES", text)

    def test_deploy_tool_is_unmodified_against_head(self):
        code, _ = _git("rev-parse", "HEAD")
        if code != 0:
            self.skipTest("git 저장소가 필요합니다")
        diff = subprocess.run(
            ["git", "diff", "HEAD", "--", "VDETER/tools/deploy_standalone_to_pi.py"],
            cwd=_REPO,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual("", diff.stdout.strip(), "배포 script가 수정되었습니다")


class ScenarioRegistrySeparationTest(unittest.TestCase):
    """정상 `SC-VDE-006`과 공격 variant는 registry·실행 경로·결과 scope가 분리된다."""

    @classmethod
    def setUpClass(cls):
        from apps.standalone import run_cmd

        cls.run_cmd = run_cmd

    def test_both_scenarios_are_registered_separately(self):
        self.assertIn("SC-VDE-006", self.run_cmd.SCENARIOS)
        self.assertIn("SC-VDE-006-TBB-REPLAY", self.run_cmd.SCENARIOS)
        self.assertNotEqual(
            self.run_cmd.SCENARIOS["SC-VDE-006"],
            self.run_cmd.SCENARIOS["SC-VDE-006-TBB-REPLAY"],
        )

    def test_normal_scenario_label_is_unchanged(self):
        self.assertEqual(
            "MASS-ROC remote control", self.run_cmd.SCENARIOS["SC-VDE-006"]
        )

    def test_there_is_no_implicit_batch(self):
        # 대화형 메뉴와 `run all`을 없앴다 — 공격 ID는 명시적으로만 실행된다.
        from apps.standalone import run_cmd

        for scenario in (None, "all"):
            with self.subTest(scenario=scenario):
                with self.assertRaises(run_cmd.RunRefusal) as ctx:
                    run_cmd.plan_for(scenario, None)
                self.assertEqual(run_cmd.EXIT_CONFIG, ctx.exception.code)

    def test_attack_variant_maps_to_exactly_one_profile(self):
        # 각 공격 scenario ID는 정확히 하나의 overlay profile로만 간다. exact
        # 비교이므로 목록 밖 profile이 생기면 계속 실패한다.
        self.assertEqual(
            {
                "SC-VDE-006-TBB-REPLAY": "tbb-replay-received-at",
                # 공통 명세 6.1 — 같은 replay 경로 위의 방어·기능 프로필.
                "SC-VDE-006-TBB-REPLAY-DEFENSE": "tbb-replay-start-time",
                "SC-VDE-TBB-START-TIME": "tbb-start-time-functional",
                # v1.11 §1 — Type 0 공개 ID 다섯이 같은 overlay profile 하나로 간다.
                "SC-VDE-006-TYPE0-MAC": "type0-mac",
                "SC-VDE-006-TYPE0-MAC-SI1-LIMIT4": "type0-mac",
                "SC-VDE-006-TYPE0-MAC-SI0-LIMIT0": "type0-mac",
                "SC-VDE-006-TYPE0-MAC-SI0-LIMIT127": "type0-mac",
                "SC-VDE-006-TYPE0-MAC-SI511-LIMIT4": "type0-mac",
                # Type 0 방어 확인 — 공격 overlay 위에 MASS-A 인증 수신 기능을 더한 run 프로필.
                "SC-VDE-006-TYPE0-AUTH-DEFENSE": "type0-auth-defense",
                # Type 0 인증 기능 확인 — `SC-VDE-006`의 하위 case가 아닌 독립 overlay profile 하나.
                "SC-VDE-TYPE0-AUTH": "type0-auth",
            },
            self.run_cmd.ATTACK_SCENARIO_PROFILES,
        )

    def test_normal_scenario_has_no_overlay_profile(self):
        self.assertNotIn("SC-VDE-006", self.run_cmd.ATTACK_SCENARIO_PROFILES)

    def test_plan_for_accepts_the_attack_variant(self):
        plan = self.run_cmd.plan_for("SC-VDE-006-TBB-REPLAY", None)
        self.assertEqual([("SC-VDE-006-TBB-REPLAY", "normal")], plan)

    def test_plan_for_still_accepts_the_normal_scenario(self):
        self.assertEqual(
            [("SC-VDE-006", "normal")], self.run_cmd.plan_for("SC-VDE-006", None)
        )

    def test_workload_ids_cannot_collide(self):
        """workload ID tag가 달라 result 디렉터리가 겹치지 않는다.

        production 메서드를 stub self로 직접 호출한다 — tag 파생 규칙이 실제 코드의
        것임을 보장하려고 규칙을 시험에 복제하지 않는다.
        """

        from types import SimpleNamespace

        from apps.standalone.local_session import LocalCoordinatorSession

        derive = LocalCoordinatorSession.next_workload_id
        normal = derive(
            SimpleNamespace(run_id="run-x", _workload_counter=0), "SC-VDE-006", "normal"
        )
        attack = derive(
            SimpleNamespace(run_id="run-x", _workload_counter=0),
            "SC-VDE-006-TBB-REPLAY",
            "normal",
        )
        self.assertNotEqual(normal, attack)
        self.assertTrue(normal.endswith("-sc006-001"), normal)
        self.assertTrue(attack.endswith("-sc006-tbb-replay-001"), attack)


if __name__ == "__main__":
    unittest.main()
