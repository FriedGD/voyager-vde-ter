"""모든 시나리오 프로필이 `generate_run_configs`의 프로필 분기를 통과하는지 확인한다.

이전 버전에서 TBB 실행 프로필 정책 조회(`tbb_replay_profile.profile_by_id`)가
`type0-mac`만 제외하고 `type0-auth`는 제외하지 않아, `SC-VDE-TYPE0-AUTH`가 설정 생성
단계에서 `ScenarioProfileError("알 수 없는 TBB scenario profile ID")`로 죽었다
(Pi 실물 run `case-84`, B210 open 전).

runtime corpus 디렉터리를 비워 두면 프로필 분기를 지난 뒤 manifest 읽기에서
`ConfigGenerationError`로 멈춘다. 분기 결함이 있으면 그 전에 다른 예외가 난다.
"""
from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path

_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

import standalone_hub_fixtures as hub  # noqa: E402
from apps.standalone import installation_manifest, local_config  # noqa: E402
from vdeter.b210_system.scenarios import (  # noqa: E402
    tbb_replay_profile,
    type0_auth_profile,
    type0_mac_profile,
)


def _generate(tmp: str, profile_id: str):
    corpus_dir = Path(tmp) / "empty-corpus"
    corpus_dir.mkdir()
    return local_config.generate_run_configs(
        repo_root=hub.REPO, run_root=Path(tmp) / "run", run_id="profile-dispatch",
        rr_phase="rr-p0", hardware=hub.HUB_HARDWARE,
        installation=installation_manifest.measure(hub.REPO),
        installation_verified=True, run_mode="RF_OFF_QUALIFICATION",
        environment_manifest=dict(hub.ENV_MANIFEST), usb_paths=hub.hub_usb_paths(),
        host_machine_id=hub.MACHINE_ID,
        scenario_profile_id=profile_id, runtime_corpus_dir=corpus_dir)


class ScenarioProfileConfigDispatchTest(unittest.TestCase):

    def _assert_reaches_corpus_read(self, profile_id: str):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(local_config.ConfigGenerationError) as caught:
                _generate(tmp, profile_id)
        self.assertIn("manifest", str(caught.exception))
        self.assertNotIn("알 수 없는", str(caught.exception))

    def test_type0_auth_profile_passes_the_profile_branch(self):
        self._assert_reaches_corpus_read(type0_auth_profile.PROFILE_ID)

    def test_type0_mac_profile_passes_the_profile_branch(self):
        self._assert_reaches_corpus_read(type0_mac_profile.PROFILE_ID)

    def test_every_tbb_profile_passes_the_profile_branch(self):
        for profile_id in tbb_replay_profile.PROFILE_IDS:
            with self.subTest(profile_id=profile_id):
                self._assert_reaches_corpus_read(profile_id)

    def test_an_unknown_profile_is_still_refused_by_name(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(local_config.ConfigGenerationError) as caught:
                _generate(tmp, "no-such-profile")
        self.assertIn("알 수 없는 scenario profile ID", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
