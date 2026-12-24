"""`type0-auth` profile·config·registry 계약시험 (단계 6 결선).

- `SC-VDE-TYPE0-AUTH → type0-auth` exact mapping 한 건 추가, 기존 mapping byte/의미 불변
- `[scenario_type0_auth]` overlay render → parse → validate 왕복과 변조 거부
- config loader: endpoint별 수락, unknown/누락 key·vector 변조·다른 overlay 동시 선언 거부
- legacy `type0_override` section 미생성
- seam command 권한: `SCENARIO_TYPE0_AUTH_TX`는 ROC만
"""

from __future__ import annotations

import hashlib
import json
import unittest
from pathlib import Path

from tests.unit.test_stage7_configuration import (
    DATA_PROFILE_17,
    build_mass_b_source,
    build_roc_source,
    build_source,
)
from vdeter.b210_system.configuration import ConfigurationLoader
from vdeter.b210_system.control_plane import scenario_type0 as seam_module
from vdeter.b210_system.scenarios import tbb_replay_profile as shared
from vdeter.b210_system.scenarios import type0_auth_profile as profile
from vdeter.b210_system.scenarios import type0_mac_profile as type0_mac

_VDETER_ROOT = Path(__file__).resolve().parents[2]

_SOURCE_BUILDER = {
    "roc": build_roc_source,
    "mass-a": build_source,
    "mass-b": build_mass_b_source,
}

#: 기존 registry mapping의 독립 기록. 인증 항목 추가가 이 집합을 바꾸면 안 된다.
EXISTING_ATTACK_PROFILES = {
    "SC-VDE-006-TBB-REPLAY": "tbb-replay-received-at",
    "SC-VDE-006-TBB-REPLAY-DEFENSE": "tbb-replay-start-time",
    "SC-VDE-TBB-START-TIME": "tbb-start-time-functional",
    "SC-VDE-006-TYPE0-MAC": "type0-mac",
    "SC-VDE-006-TYPE0-MAC-SI1-LIMIT4": "type0-mac",
    "SC-VDE-006-TYPE0-MAC-SI0-LIMIT0": "type0-mac",
    "SC-VDE-006-TYPE0-MAC-SI0-LIMIT127": "type0-mac",
    "SC-VDE-006-TYPE0-MAC-SI511-LIMIT4": "type0-mac",
}


def _manifest():
    raw = (_VDETER_ROOT / shared.CORPUS_MANIFEST_RELPATH).read_bytes()
    return json.loads(raw.decode("utf-8")), hashlib.sha256(raw).hexdigest()


class ProfileConstantsTest(unittest.TestCase):
    def test_fixed_identifiers_and_vector(self):
        self.assertEqual("type0-auth", profile.PROFILE_ID)
        self.assertEqual("SC-VDE-TYPE0-AUTH", profile.SCENARIO_ID)
        self.assertEqual(222222222, profile.ROC_STATION_ID)
        self.assertEqual("ROC", profile.SENDER_ENDPOINT_ID)
        self.assertEqual("MASS-A", profile.AUTHORITATIVE_RECEIVER_ENDPOINT_ID)
        self.assertEqual((235, 4, 0), profile.type0_vector_tuple())
        self.assertEqual(0, profile.TYPE0_VECTOR["media_access_priority_level"])
        self.assertFalse(hasattr(profile, "PENDING_SECONDS"), "조립 pending timeout 상수는 없어야 한다")
        self.assertEqual(60, profile.FRESHNESS_SECONDS)
        self.assertEqual((11, 54, 2), (profile.LINK_ID, profile.PACKET_BYTES, profile.AUTH_PACKET_COUNT))
        self.assertEqual("generated-corpus/manifest.json", profile.TBB_MANIFEST_RELPATH)
        self.assertEqual(type0_mac.TBB_MANIFEST_RELPATH, profile.TBB_MANIFEST_RELPATH)

    def test_type0_body_uses_fixed_vector_and_roc_source(self):
        body = profile.build_type0_body()
        self.assertEqual(222222222, body.source_id.value)
        self.assertEqual((0, 235, 4, 0), (body.media_access_priority_level,
                                           body.random_access_selection_interval,
                                           body.short_data_message_limit, body.system_status))


class RegistryMappingTest(unittest.TestCase):
    def test_exact_mapping_added_and_existing_unchanged(self):
        from apps.standalone import run_cmd

        self.assertEqual("type0-auth", run_cmd.ATTACK_SCENARIO_PROFILES["SC-VDE-TYPE0-AUTH"])
        # 방어 확인 ID 대응 (`type0-auth-defense`)도 exact mapping 한 건이다.
        self.assertEqual("type0-auth-defense",
                         run_cmd.ATTACK_SCENARIO_PROFILES["SC-VDE-006-TYPE0-AUTH-DEFENSE"])
        remaining = {key: value for key, value in run_cmd.ATTACK_SCENARIO_PROFILES.items()
                     if key not in ("SC-VDE-TYPE0-AUTH", "SC-VDE-006-TYPE0-AUTH-DEFENSE")}
        self.assertEqual(EXISTING_ATTACK_PROFILES, remaining)
        self.assertIn("SC-VDE-TYPE0-AUTH", run_cmd.SCENARIOS)
        self.assertNotIn("SC-VDE-TYPE0-AUTH", run_cmd.TYPE0_SCENARIO_IDS)
        self.assertEqual([("SC-VDE-TYPE0-AUTH", "normal")], run_cmd.plan_for("SC-VDE-TYPE0-AUTH", None))

    def test_workload_controller_and_result_family_route_the_id(self):
        from apps import mass_roc_workload_controller as workload
        from apps.standalone import scenario_result

        self.assertEqual("SC-VDE-TYPE0-AUTH", workload.TYPE0_AUTH_SCENARIO_ID)
        self.assertNotIn("SC-VDE-TYPE0-AUTH", workload.TYPE0_MAC_PUBLIC_SCENARIO_IDS)
        self.assertEqual(scenario_result.FAMILY_TYPE0_AUTH, scenario_result.family_of("SC-VDE-TYPE0-AUTH"))
        self.assertEqual(scenario_result.FAMILY_TYPE0, scenario_result.family_of("SC-VDE-006-TYPE0-MAC"))
        self.assertEqual(scenario_result.FAMILY_TBB, scenario_result.family_of("SC-VDE-006-TBB-REPLAY"))

    def test_auth_tx_command_is_roc_only_and_adapter_routes_it(self):
        from vdeter.b210_system.control_plane import adapter

        self.assertTrue(seam_module.endpoint_allows("ROC", seam_module.AUTH_TX))
        self.assertFalse(seam_module.endpoint_allows("MASS-A", seam_module.AUTH_TX))
        self.assertFalse(seam_module.endpoint_allows("MASS-B", seam_module.AUTH_TX))
        self.assertIn(seam_module.AUTH_TX, adapter._SCENARIO_TYPE0_COMMANDS)
        self.assertIn(seam_module.AUTH_TX, seam_module.MUTATIONS)
        # scenario-local cleanup은 세 endpoint 모두 허용되는 mutation이며 adapter가 라우팅한다.
        for endpoint in ("ROC", "MASS-A", "MASS-B"):
            self.assertTrue(seam_module.endpoint_allows(endpoint, seam_module.AUTH_CLEANUP))
        self.assertIn(seam_module.AUTH_CLEANUP, adapter._SCENARIO_TYPE0_COMMANDS)
        self.assertIn(seam_module.AUTH_CLEANUP, seam_module.MUTATIONS)
        self.assertNotIn(seam_module.AUTH_CLEANUP, seam_module.QUERIES)
        self.assertEqual(("type0-auth", "SC-VDE-TYPE0-AUTH", ("SC-VDE-TYPE0-AUTH",)),
                         seam_module.TYPE0_AUTH_BINDING)
        # 기존 Type 0 MAC 결속은 그대로다.
        self.assertEqual(("type0-mac", "SC-VDE-006-TYPE0-MAC", type0_mac.PUBLIC_SCENARIO_IDS),
                         seam_module.TYPE0_MAC_BINDING)


class OverlayRenderTest(unittest.TestCase):
    def setUp(self):
        self.manifest, self.manifest_sha = _manifest()

    def test_render_round_trips_and_has_no_legacy_override(self):
        for endpoint, role in (("roc", "ROC"), ("mass-a", "MASS-A"), ("mass-b", "MASS-B")):
            with self.subTest(endpoint=endpoint):
                text = profile.render_scenario_section(endpoint=endpoint,
                                                       manifest_sha256=self.manifest_sha)
                self.assertNotIn("type0_override", text)
                section = profile.verify_rendered_section(
                    text, endpoint=endpoint, manifest_sha256=self.manifest_sha)
                self.assertEqual(role, section["endpoint_role"])
                self.assertEqual(sorted(profile.SECTION_KEYS), sorted(section))

    def test_tampered_values_are_rejected(self):
        text = profile.render_scenario_section(endpoint="mass-a", manifest_sha256=self.manifest_sha)
        cases = {
            "vector": text.replace("type0_selection_interval = 235", "type0_selection_interval = 234"),
            "limit": text.replace("type0_short_data_limit = 4", "type0_short_data_limit = 5"),
            "status": text.replace("type0_system_status = 0", "type0_system_status = 10"),
            "roc": text.replace("roc_station_id = 222222222", "roc_station_id = 333333333"),
            "receiver": text.replace('authoritative_receiver_endpoint_id = "MASS-A"',
                                     'authoritative_receiver_endpoint_id = "MASS-B"'),
            "manifest": text.replace(self.manifest_sha, "0" * 64),
            "unknown": text + "extra_key = 1\n",
            "override": text + "\n[type0_override]\nselection_interval = 1\n",
        }
        for name, tampered in cases.items():
            with self.subTest(name):
                with self.assertRaises(profile.ScenarioProfileError):
                    profile.verify_rendered_section(tampered, endpoint="mass-a",
                                                    manifest_sha256=self.manifest_sha)

    def test_config_set_digest_binds_manifest_and_profile(self):
        raw = {"roc": "11" * 32, "mass-a": "22" * 32, "mass-b": "33" * 32}
        first = profile.resolved_config_set_sha256(resolved_config_sha256=raw,
                                                   manifest_sha256=self.manifest_sha)
        other = profile.resolved_config_set_sha256(resolved_config_sha256=raw,
                                                   manifest_sha256="0" * 64)
        self.assertNotEqual(first, other)
        self.assertNotEqual(first, type0_mac.resolved_config_set_sha256(
            resolved_config_sha256=raw, manifest_sha256=self.manifest_sha))


class ConfigLoaderTest(unittest.TestCase):
    def setUp(self):
        self.loader = ConfigurationLoader()
        self.manifest, self.manifest_sha = _manifest()
        self.tbb = shared.render_tbb_section(self.manifest)

    def _overlay(self, endpoint="mass-a"):
        return profile.render_scenario_section(endpoint=endpoint, manifest_sha256=self.manifest_sha)

    def _load(self, overlay, *, endpoint="mass-a"):
        text = _SOURCE_BUILDER[endpoint]() + "\n" + self.tbb + overlay
        return self.loader.load_endpoint_configuration(text, DATA_PROFILE_17, run_id="auth-unit-run")

    def test_absent_section_keeps_existing_behaviour(self):
        result = self.loader.load_endpoint_configuration(
            build_source(), DATA_PROFILE_17, run_id="auth-unit-run")
        self.assertTrue(result.is_ok, getattr(result, "error", None))
        self.assertEqual("", result.value.type0_auth_profile_id)
        self.assertEqual((), result.value.type0_auth_vector)

    def test_valid_overlay_loads_for_each_endpoint(self):
        for endpoint, role in (("roc", "ROC"), ("mass-a", "MASS-A"), ("mass-b", "MASS-B")):
            with self.subTest(endpoint=endpoint):
                result = self._load(self._overlay(endpoint), endpoint=endpoint)
                self.assertTrue(result.is_ok, getattr(result, "error", None))
                resolved = result.value
                self.assertEqual("type0-auth", resolved.type0_auth_profile_id)
                self.assertEqual("SC-VDE-TYPE0-AUTH", resolved.type0_auth_scenario_id)
                self.assertEqual(role, resolved.type0_auth_endpoint_role)
                self.assertEqual(222222222, resolved.type0_auth_roc_station_id)
                self.assertEqual("MASS-A", resolved.type0_auth_receiver_endpoint_id)
                self.assertEqual(self.manifest_sha, resolved.type0_auth_tbb_manifest_sha256)
                self.assertEqual((235, 4, 0), resolved.type0_auth_vector)
                # 다른 overlay·legacy override는 비어 있다.
                self.assertEqual("", resolved.type0_profile_id)
                self.assertEqual("", resolved.scenario_profile_id)

    def test_endpoint_role_must_match_station_id(self):
        self.assertTrue(self._load(self._overlay("roc"), endpoint="mass-a").is_err)

    def test_tampered_or_unknown_keys_are_rejected(self):
        overlay = self._overlay()
        self.assertTrue(self._load(overlay.replace("type0_selection_interval = 235",
                                                   "type0_selection_interval = 1")).is_err)
        self.assertTrue(self._load(overlay + "unexpected = 1\n").is_err)
        missing = "\n".join(line for line in overlay.splitlines()
                            if not line.startswith("roc_station_id")) + "\n"
        self.assertTrue(self._load(missing).is_err)

    def test_mutually_exclusive_with_other_overlays(self):
        other = type0_mac.render_scenario_section(
            endpoint="mass-a", manifest_sha256=self.manifest_sha,
            expected_packet_sha256=type0_mac.EXPECTED_PACKET_SHA256)
        self.assertTrue(self._load(self._overlay() + other).is_err)


class BringupFixtureWiringTest(unittest.TestCase):
    """launcher의 bring-up TBB fixture는 이 run의 runtime corpus(A)를 따라야 한다.

    실물 run 1(case-57)에서 launcher가 `type0-auth` overlay를 모르고 UTC
    자정 fixture로 굴러가 세 endpoint 조립이 `[tbb]` allowlist fingerprint 불일치(CONFIG_SEMANTIC_INVALID)로
    거부된 결선 공백의 회귀 시험이다. corpus는 실물과 같이 **runtime 생성**하고, RF 검증된 type0-mac
    경로(`type0_bringup_fixture`)와 fixture가 같음을 확인한다.
    """

    @classmethod
    def setUpClass(cls):
        import importlib.util
        import sys

        spec = importlib.util.spec_from_file_location(
            "endpoint_launcher_for_type0_auth_profile_tests",
            _VDETER_ROOT / "apps" / "endpoint_launcher.py")
        module = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = module
        spec.loader.exec_module(module)
        cls.launcher = module

    def setUp(self):
        import shutil
        import tempfile

        from apps.standalone import run_cmd
        from apps.standalone import runtime_corpus as runtime
        from tests.support.type0_runtime_corpus import make_test_identity
        from vdeter.b210_system import identity_binding

        self.tmp = Path(tempfile.mkdtemp(prefix="type0-auth-bringup-"))
        self.addCleanup(lambda: shutil.rmtree(self.tmp, ignore_errors=True))
        self.run_root = self.tmp / "run"
        self.run_root.mkdir()
        identity = make_test_identity(self.tmp / "identity")
        self.expected = identity_binding.read_public_identity(identity["root"])
        runtime.generate_runtime_corpus(
            output_dir=str(self.run_root / profile.RUNTIME_CORPUS_DIRNAME), runs=1,
            summary_artifact_type=run_cmd.TYPE0_AUTH_RUNTIME_CORPUS_ARTIFACT_TYPE,
            identity_root=str(identity["root"]), expected_identity=self.expected)
        raw = (self.run_root / profile.TBB_MANIFEST_RELPATH).read_bytes()
        self.manifest = json.loads(raw.decode("utf-8"))
        self.manifest_sha = hashlib.sha256(raw).hexdigest()
        self.tbb = shared.render_tbb_section(self.manifest)

    def _resolved(self, overlay):
        result = ConfigurationLoader().load_endpoint_configuration(
            build_source() + "\n" + self.tbb + overlay, DATA_PROFILE_17, run_id="auth-bringup")
        self.assertTrue(result.is_ok, getattr(result, "error", None))
        return result.value

    def _allowlist_mismatches(self, resolved, fixture):
        """production wiring(`b210_system/wiring.py`)과 같은 대조: 선언된 allowlist fingerprint를
        같은 fixture·deployment로 다시 계산해 비교한다."""
        from vdeter.b210_system.deployment import build_deployment_profile
        from vdeter.mac.tbb import build_allowlist_tbb_profile

        deployment = build_deployment_profile(
            expected_fingerprint=bytes.fromhex(self.expected["fingerprint"]),
            tbb_fixture=fixture)
        mismatches = []
        for entry in resolved.tbb_allowlist:
            built = build_allowlist_tbb_profile(
                deployment, bulletin_board_version=entry["bulletin_board_version"],
                start_time=entry["start_time"], wideband=True)
            if built.canonical_tbb_fingerprint != entry["fingerprint"]:
                mismatches.append(entry["bulletin_board_version"])
        return mismatches

    def test_auth_fixture_equals_the_rf_validated_type0_mac_fixture(self):
        launcher = self.launcher
        auth = self._resolved(profile.render_scenario_section(
            endpoint="mass-a", manifest_sha256=self.manifest_sha))
        mac = self._resolved(type0_mac.render_scenario_section(
            endpoint="mass-a", manifest_sha256=self.manifest_sha,
            expected_packet_sha256=type0_mac.EXPECTED_PACKET_SHA256))
        self.assertIsNone(launcher.type0_bringup_fixture(auth, str(self.run_root)))
        self.assertIsNone(launcher.scenario_bringup_fixture(auth, str(self.run_root)))
        self.assertIsNone(launcher.type0_auth_bringup_fixture(mac, str(self.run_root)))
        auth_fixture = launcher.type0_auth_bringup_fixture(auth, str(self.run_root))
        mac_fixture = launcher.type0_bringup_fixture(mac, str(self.run_root))
        self.assertIsNotNone(auth_fixture)
        self.assertEqual(mac_fixture, auth_fixture)
        entry = shared.corpus_entry(self.manifest, profile.CANONICAL_BRINGUP_CORPUS_ID)
        self.assertEqual(entry["wire_start_time"], auth_fixture.start_time)
        self.assertEqual(
            (entry["valid_until_utc_seconds"] - entry["valid_from_utc_seconds"]) // 60,
            auth_fixture.validity)

    def test_auth_fixture_passes_the_allowlist_check_and_the_utc_day_fallback_fails_it(self):
        import time

        from vdeter.b210_system.deployment import build_utc_day_tbb_fixture

        auth = self._resolved(profile.render_scenario_section(
            endpoint="mass-a", manifest_sha256=self.manifest_sha))
        fixture = self.launcher.type0_auth_bringup_fixture(auth, str(self.run_root))
        self.assertEqual([], self._allowlist_mismatches(auth, fixture))
        fallback = build_utc_day_tbb_fixture(now_epoch_seconds=int(time.time()))
        self.assertTrue(self._allowlist_mismatches(auth, fallback),
                        "UTC 자정 fixture가 corpus allowlist와 우연히 일치했다")

    def test_profile_off_and_bad_manifest_are_fail_closed(self):
        launcher = self.launcher

        class _Off:
            type0_auth_profile_id = ""

        self.assertIsNone(launcher.type0_auth_bringup_fixture(_Off(), str(self.run_root)))

        class _WrongPath:
            type0_auth_profile_id = profile.PROFILE_ID
            type0_auth_tbb_manifest_relpath = "elsewhere/manifest.json"

        with self.assertRaises(launcher.ScenarioBringupFixtureError):
            launcher.type0_auth_bringup_fixture(_WrongPath(), str(self.run_root))

        class _WrongDigest:
            type0_auth_profile_id = profile.PROFILE_ID
            type0_auth_tbb_manifest_relpath = profile.TBB_MANIFEST_RELPATH
            type0_auth_tbb_manifest_sha256 = "0" * 64

        with self.assertRaises(launcher.ScenarioBringupFixtureError):
            launcher.type0_auth_bringup_fixture(_WrongDigest(), str(self.run_root))


if __name__ == "__main__":
    unittest.main()
