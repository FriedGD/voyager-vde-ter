"""bring-up canonical TBB fixture가 frozen corpus에 고정되는지 (RF run 1 회귀).

실물 실패 재현 근거 (Raspberry Pi, case-55):

```
[launcher] TBB fixture start_time=843350400 validity=2880min
endpoint 조립 실패: CONFIG_SEMANTIC_INVALID
  'tbb.allowlist에 배치 canonical TBB가 없습니다'
  canonical_fingerprint = 7de38f4d555aef33d450925d1b03c5d4c68afe64e6bdb49d57d26e316f6a52ec
```

`wiring.py`는 배치 canonical TBB가 `[tbb.allowlist]` 안에 있기를 요구한다. scenario
overlay의 allowlist는 **frozen corpus manifest가 선언한 start_time**을 담는데, launcher는
배치 fixture를 오늘 UTC 자정으로 만들었다. 그래서 corpus 생성일이 지나면 불변식이 깨진다.

이 파일이 고정하는 것:

1. scenario profile이 없으면 helper가 `None`이고 기존 UTC-자정 경로가 그대로다.
2. scenario profile이 있으면 fixture가 `canonical_bringup_corpus_id` corpus의
   start_time으로 고정된다.
3. 그렇게 만든 배치의 canonical fingerprint가 **corpus allowlist 안에 있다** — 즉 실물이
   거부했던 그 불변식을 이제 만족한다.
4. 오늘 UTC 자정으로 만든 배치는 그 불변식을 만족하지 못한다 (부정 대조 — 시험이
   불변식을 실제로 재고 있음을 보인다).
5. manifest digest 불일치·corpus ID 부재는 오늘 자정으로 후퇴하지 않고 거부된다.
"""

from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import sys
import unittest
from pathlib import Path

from vdeter.b210_system.control_plane import scenario_tbb
from vdeter.b210_system.deployment import (
    build_deployment_profile,
    build_utc_day_tbb_fixture,
)
from vdeter.b210_system.scenarios import tbb_replay_profile as profile
from tests.support.type0_runtime_corpus import provision_runtime_corpus
from vdeter.mac.tbb import (
    build_allowlist_tbb_profile,
    build_wideband_canonical_tbb_profile,
)

_VDETER_ROOT = Path(__file__).resolve().parents[2]
_LAUNCHER_PATH = _VDETER_ROOT / "apps" / "endpoint_launcher.py"


def _load_launcher():
    spec = importlib.util.spec_from_file_location(
        "endpoint_launcher_for_bringup_fixture", _LAUNCHER_PATH)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


launcher = _load_launcher()


def _manifest():
    """production 생성기로 run root에 만든 runtime corpus와 그 manifest.

    체크인 archive corpus는 과거 evidence 재검증용 보존물이라 현재 default slot map과 다를 수
    있다. bring-up fixture 결선은 실제 run이 여는 **생성 경로**(`apps/standalone/runtime_corpus.py`,
    시험 전용 identity)로 시험한다 — allowlist fingerprint는 그 생성기가 production fixture로
    계산한 값이다.
    """

    import atexit
    import shutil
    import tempfile

    run_root = tempfile.mkdtemp(prefix="tbb-bringup-")
    atexit.register(shutil.rmtree, run_root, True)
    provision_runtime_corpus(run_root, identity_root=Path(run_root) / "identity")
    raw = (Path(run_root) / profile.RUNTIME_CORPUS_MANIFEST_RELPATH).read_bytes()
    manifest = profile.validate_corpus_manifest(json.loads(raw.decode("utf-8")))
    return raw, hashlib.sha256(raw).hexdigest(), manifest, run_root


class _Resolved:
    """`vdeter run`이 만든 resolved config 중 이 helper가 읽는 field만."""

    def __init__(self, *, profile_id=scenario_tbb.PROFILE_ID,
                 corpus_id="A", manifest_sha256=None,
                 relpath=profile.RUNTIME_CORPUS_MANIFEST_RELPATH):
        self.scenario_profile_id = profile_id
        self.scenario_canonical_bringup_corpus_id = corpus_id
        self.scenario_corpus_manifest_sha256 = manifest_sha256
        self.scenario_corpus_manifest_relpath = relpath


class BringupFixturePinningTest(unittest.TestCase):
    def setUp(self):
        (self.raw, self.manifest_sha256, self.manifest,
         self.run_root) = _manifest()
        self.entries = profile.allowlist_entries(self.manifest)
        self.approved_fingerprint = bytes.fromhex(
            self.manifest["provisioned_fingerprint"])

    def _deployment(self, fixture):
        return build_deployment_profile(
            expected_fingerprint=self.approved_fingerprint,
            tbb_fixture=fixture,
            tbb_control_station_id=self.manifest["control_station_id"])

    def _allowlist_fingerprints(self, deployment):
        return {
            build_allowlist_tbb_profile(
                deployment,
                bulletin_board_version=item["bulletin_board_version"],
                start_time=item["start_time"], wideband=True
            ).canonical_tbb_fingerprint
            for item in self.entries
        }

    def test_no_scenario_profile_leaves_the_existing_path_untouched(self):
        self.assertIsNone(launcher.scenario_bringup_fixture(
            _Resolved(profile_id=""), self.run_root))
        self.assertIsNone(launcher.scenario_bringup_fixture(
            _Resolved(profile_id="some-other-profile"), self.run_root))

    def test_scenario_profile_pins_the_fixture_to_the_bringup_corpus(self):
        fixture = launcher.scenario_bringup_fixture(
            _Resolved(manifest_sha256=self.manifest_sha256), self.run_root)
        self.assertIsNotNone(fixture)
        canonical_entry = profile.corpus_entry(self.manifest, "A")
        expected = next(
            item["start_time"] for item in self.entries
            if item["bulletin_board_version"]
            == canonical_entry["bulletin_board_version"])
        self.assertEqual(fixture.start_time, expected)
        # 유효창 길이는 날짜 상수가 아니라 **그 corpus가 선언한 창**이다.
        self.assertEqual(
            fixture.validity,
            (canonical_entry["valid_until_utc_seconds"]
             - canonical_entry["valid_from_utc_seconds"]) // 60)

    def test_the_pinned_canonical_is_inside_the_corpus_allowlist(self):
        """실물이 거부했던 `wiring.py` 불변식을 이제 만족한다."""
        fixture = launcher.scenario_bringup_fixture(
            _Resolved(manifest_sha256=self.manifest_sha256), self.run_root)
        deployment = self._deployment(fixture)
        canonical = build_wideband_canonical_tbb_profile(deployment)
        self.assertIn(canonical.canonical_tbb_fingerprint,
                      self._allowlist_fingerprints(deployment))

    def test_the_utc_midnight_fixture_fails_the_same_invariant(self):
        """부정 대조: 실물 실패 조건을 이 시험이 실제로 재고 있다."""
        import time

        fixture = build_utc_day_tbb_fixture(now_epoch_seconds=int(time.time()))
        if fixture.start_time == self.entries[0]["start_time"]:
            self.skipTest("오늘이 corpus 생성일과 같아 부정 대조가 성립하지 않는다")
        deployment = self._deployment(fixture)
        canonical = build_wideband_canonical_tbb_profile(deployment)
        self.assertNotIn(canonical.canonical_tbb_fingerprint,
                         self._allowlist_fingerprints(deployment))

    def test_declared_allowlist_fingerprints_match_the_deployment_computation(self):
        """allowlist 선언값 자체는 두 fixture 어느 쪽에서도 그대로 재현된다."""
        fixture = launcher.scenario_bringup_fixture(
            _Resolved(manifest_sha256=self.manifest_sha256), self.run_root)
        deployment = self._deployment(fixture)
        for item in self.entries:
            built = build_allowlist_tbb_profile(
                deployment,
                bulletin_board_version=item["bulletin_board_version"],
                start_time=item["start_time"], wideband=True)
            self.assertEqual(built.canonical_tbb_fingerprint, item["fingerprint"])

    def test_manifest_digest_mismatch_is_refused_without_falling_back(self):
        with self.assertRaises(launcher.ScenarioBringupFixtureError):
            launcher.scenario_bringup_fixture(
                _Resolved(manifest_sha256="0" * 64), self.run_root)

    def test_missing_bringup_corpus_id_is_refused(self):
        with self.assertRaises(launcher.ScenarioBringupFixtureError):
            launcher.scenario_bringup_fixture(
                _Resolved(corpus_id="", manifest_sha256=self.manifest_sha256),
                self.run_root)

    def test_unreadable_manifest_root_is_refused(self):
        with self.assertRaises(launcher.ScenarioBringupFixtureError):
            launcher.scenario_bringup_fixture(
                _Resolved(manifest_sha256=self.manifest_sha256),
                str(_VDETER_ROOT / "no-such-root"))

    def test_the_archived_checked_in_manifest_is_not_a_runtime_input(self):
        """체크인 corpus 경로를 선언한 resolved config는 거부된다 — 후퇴하지 않는다."""
        with self.assertRaises(launcher.ScenarioBringupFixtureError):
            launcher.scenario_bringup_fixture(
                _Resolved(manifest_sha256=self.manifest_sha256,
                          relpath=profile.CORPUS_MANIFEST_RELPATH),
                str(_VDETER_ROOT))

    def test_the_launcher_wires_the_helper_and_records_the_source(self):
        """결선과 evidence 문구가 실제로 존재한다 (AST + 문자열 확인)."""
        import ast

        text = io.open(_LAUNCHER_PATH, encoding="utf-8").read()
        tree = ast.parse(text)
        called = any(
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "scenario_bringup_fixture"
            for node in ast.walk(tree))
        self.assertTrue(called, "launcher가 helper를 호출하지 않는다")
        self.assertIn("source=", text)
        self.assertIn("SCENARIO_BRINGUP_CORPUS", text)
        self.assertIn("UTC_DAY_MIDNIGHT", text)


if __name__ == "__main__":
    unittest.main()
