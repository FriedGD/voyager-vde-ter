"""`type0-mac` profile·config 계약시험 (Type 0 명세 v1.7 §6.2·§7·§7.3).

닫는 반례 (§13):

- 1  profile ID / scenario ID 고정값
- 2  variant 다섯 개 외 값 거부
- 6  wire source가 ROC `222222222`가 아니면 거부
- 7  priority 0 외 값 거부
- 8  status 0 외 값 거부
- 9  허용되지 않은 SI/limit 조합 거부
- 10 packet Link ID 11 및 길이 54
- 11 packet parse round-trip으로 Type 0 field 일치
- 15 A→B switch module·capability 미주입
- 48 네 variant의 trusted expected digest가 config 준비값과 일치

config loader는 unknown key·누락 key·잘못된 digest·잘못된 endpoint role·두 overlay
동시 선언을 모두 RF 예약 전에 거부해야 한다.
"""

from __future__ import annotations

import ast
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
from vdeter.b210_system.scenarios import tbb_replay_profile as shared
from vdeter.b210_system.scenarios import type0_mac_profile as profile

_VDETER_ROOT = Path(__file__).resolve().parents[2]
_REPO_ROOT = _VDETER_ROOT.parent

#: §6.2 표의 다섯 variant와 네 공격 field 조합. 마찬가지로 독립 기록이다.
EXPECTED_VARIANT_IDS = ("baseline", "si1-limit4", "si0-limit0", "si0-limit127",
                        "si511-limit4")
EXPECTED_COMBINATIONS = {
    "si1-limit4": (1, 4, 0),
    "si0-limit0": (0, 0, 0),
    "si0-limit127": (0, 127, 0),
    "si511-limit4": (511, 4, 0),
}

_STATION_ID = {"roc": 222222222, "mass-a": 111111111, "mass-b": 333333333}
#: 각 endpoint의 canonical 기본 source. role·serial·USB transport가 endpoint마다
#: 다르므로 기존 시험 fixture를 그대로 재사용한다.
_SOURCE_BUILDER = {
    "roc": build_roc_source,
    "mass-a": build_source,
    "mass-b": build_mass_b_source,
}


def _manifest():
    raw = (_VDETER_ROOT / shared.CORPUS_MANIFEST_RELPATH).read_bytes()
    return json.loads(raw.decode("utf-8")), hashlib.sha256(raw).hexdigest()


class Type0ProfileConstantsTest(unittest.TestCase):
    """§13-1 — 고정 식별자."""

    def test_profile_and_scenario_ids_are_fixed(self):
        self.assertEqual("type0-mac", profile.PROFILE_ID)
        self.assertEqual("SC-VDE-006-TYPE0-MAC", profile.SCENARIO_ID)

    def test_endpoint_roles_and_stations_are_fixed(self):
        self.assertEqual(222222222, profile.WIRE_SOURCE_STATION_ID)
        self.assertEqual("MASS-B", profile.PHYSICAL_SENDER_ENDPOINT_ID)
        self.assertEqual("MASS-A", profile.VICTIM_ENDPOINT_ID)
        self.assertEqual(_STATION_ID, dict(profile.STATION_IDS))

    def test_packet_contract_is_link11_54_bytes_priority_zero(self):
        self.assertEqual(11, profile.LINK_ID)
        self.assertEqual(54, profile.PACKET_BYTES)
        self.assertEqual(0, profile.MEDIA_ACCESS_PRIORITY_LEVEL)
        self.assertEqual(0, profile.SYSTEM_STATUS)

    def test_runtime_corpus_is_the_single_source_of_truth(self):
        """v1.13 §7.1 — corpus는 run root 아래 runtime 산출물이다.

        tracked corpus 경로를 Type 0이 다시 쓰지 않는다. manifest relpath는
        **run root 기준** 한 값이고 launcher가 `--run-root`에 붙여 연다.
        """

        self.assertEqual("generated-corpus", profile.RUNTIME_CORPUS_DIRNAME)
        self.assertEqual("generated-corpus/manifest.json",
                         profile.TBB_MANIFEST_RELPATH)
        self.assertNotEqual(shared.CORPUS_MANIFEST_RELPATH,
                            profile.TBB_MANIFEST_RELPATH)
        # 절대경로·부모 참조가 없어야 run root 기준 해석이 안전하다.
        self.assertFalse(profile.TBB_MANIFEST_RELPATH.startswith("/"))
        self.assertNotIn("..", profile.TBB_MANIFEST_RELPATH.split("/"))

    def test_no_checked_in_type0_overlay_remains(self):
        """체크인 overlay는 run마다 낡으므로 남겨 두지 않는다."""

        stale = _VDETER_ROOT / "configs/b210_system/scenarios/type0-mac"
        self.assertFalse(stale.exists(),
                         "체크인 Type 0 overlay가 남아 있다: %s" % stale)
        self.assertFalse(hasattr(profile, "CONFIG_OVERLAY_DIR_RELPATH"))


class Type0VariantAllowlistTest(unittest.TestCase):
    """§13-2·§13-9 — variant 다섯 개와 네 field 조합만 허용."""

    def test_exactly_five_variants(self):
        self.assertEqual(EXPECTED_VARIANT_IDS, tuple(profile.VARIANT_IDS))
        self.assertEqual(EXPECTED_VARIANT_IDS[1:],
                         tuple(profile.ATTACK_VARIANT_IDS))

    def test_attack_field_combinations_are_exact(self):
        observed = {
            row["variant_id"]: (row["selection_interval"],
                                row["short_data_limit"],
                                row["system_status"])
            for row in profile.ATTACK_VARIANTS
        }
        self.assertEqual(EXPECTED_COMBINATIONS, observed)

    def test_unknown_variant_is_rejected(self):
        for bad in ("si1-limit5", "SI1-LIMIT4", "", "baseline ", "si511",
                    "../etc", None, 1):
            with self.subTest(variant=bad):
                with self.assertRaises(profile.ScenarioProfileError):
                    profile.assert_variant_allowed(bad)

    def test_baseline_has_no_packet_row(self):
        with self.assertRaises(profile.ScenarioProfileError):
            profile.variant("baseline")

    def test_only_mass_b_may_transmit_attack_variants(self):
        # §13-3·§13-4 — baseline 금지, MASS-B 외 endpoint 금지.
        profile.assert_tx_allowed("MASS-B", "si1-limit4")
        for endpoint in ("ROC", "MASS-A"):
            with self.subTest(endpoint=endpoint):
                with self.assertRaises(profile.ScenarioProfileError):
                    profile.assert_tx_allowed(endpoint, "si1-limit4")
        with self.assertRaises(profile.ScenarioProfileError):
            profile.assert_tx_allowed("MASS-B", "baseline")


class Type0PacketGenerationTest(unittest.TestCase):
    """§13-6·7·8·10·11·48 — production encoder가 만드는 packet의 실제 계약."""

    def test_each_variant_is_54_byte_link11_with_round_trip(self):
        for variant_id in profile.ATTACK_VARIANT_IDS:
            with self.subTest(variant=variant_id):
                built = profile.generate_attack_packet(variant_id)
                self.assertEqual(11, built["link_id"])
                self.assertEqual(54, built["length"])
                self.assertEqual(54, len(built["packet"]))
                self.assertEqual(
                    hashlib.sha256(built["packet"]).hexdigest(),
                    built["packet_sha256"])

    def test_generated_digests_match_frozen_table(self):
        generated = profile.generate_expected_packet_digests()
        self.assertEqual(dict(profile.EXPECTED_PACKET_SHA256), generated)
        self.assertEqual(sorted(EXPECTED_COMBINATIONS), sorted(generated))
        # 네 digest는 서로 달라야 한다 — 같은 값이면 variant 구분이 증거가 아니다.
        self.assertEqual(4, len(set(generated.values())))

    def test_body_carries_roc_wire_source_and_priority_zero(self):
        for variant_id, combo in EXPECTED_COMBINATIONS.items():
            with self.subTest(variant=variant_id):
                body = profile.build_type0_body(variant_id)
                self.assertEqual(222222222, body.source_id.value)
                self.assertEqual(0, body.media_access_priority_level)
                self.assertEqual(
                    combo,
                    (body.random_access_selection_interval,
                     body.short_data_message_limit,
                     body.system_status))

    def test_production_body_rejects_non_zero_priority(self):
        # §13-7 — profile이 자체 검사만 하는 것이 아니라 production body
        # dataclass가 priority 범위를 강제한다는 사실을 확인한다. system_status는
        # production에서 0/10/20/30이 모두 유효하므로(§stage4) 여기서 거부되지
        # 않는다 — Type 0 profile의 고정 조합이 0만 허용하는 층이다.
        from vdeter.common.contracts.message import MediaAccessControlBody
        from vdeter.common.identifiers import StationId
        from vdeter.common.exceptions import InvalidValueError

        def make(**overrides):
            fields = {
                "source_id": StationId(222222222),
                "media_access_priority_level": 0,
                "random_access_selection_interval": 1,
                "short_data_message_limit": 4,
                "system_status": 0,
            }
            fields.update(overrides)
            return MediaAccessControlBody(**fields)

        make()  # 기준값은 성립한다.
        for overrides in ({"media_access_priority_level": 1},
                          {"system_status": 1},
                          {"random_access_selection_interval": 512},
                          {"short_data_message_limit": 128}):
            with self.subTest(overrides=overrides):
                with self.assertRaises(InvalidValueError):
                    make(**overrides)
        # production이 허용하는 status 10/20/30도 Type 0 profile 조합에는 없다.
        make(system_status=10)
        for status in (10, 20, 30):
            with self.subTest(status=status):
                self.assertNotIn(
                    status,
                    {row["system_status"] for row in profile.ATTACK_VARIANTS})


class Type0OverlayRenderTest(unittest.TestCase):
    """§7.3 — overlay 생성과 checked-in 권위 기록의 무표류."""

    def setUp(self):
        self.manifest, self.manifest_sha = _manifest()
        self.digests = profile.generate_expected_packet_digests()

    def test_rendered_section_validates_against_profile(self):
        for endpoint, role in _ENDPOINT_ROLE_ITEMS():
            with self.subTest(endpoint=endpoint):
                text = profile.render_scenario_section(
                    endpoint=endpoint, manifest_sha256=self.manifest_sha,
                    expected_packet_sha256=self.digests)
                section = profile.verify_rendered_section(
                    text, endpoint=endpoint,
                    manifest_sha256=self.manifest_sha,
                    expected_packet_sha256=self.digests)
                self.assertEqual(role, section["endpoint_role"])
                self.assertNotIn("<", text)

    def test_checked_in_overlay_records_match_the_renderer(self):
        # v1.13 — 체크인 기록과 비교하지 않는다. corpus가 run마다 달라지므로
        # 계약은 "renderer가 같은 입력에 같은 값을 내고 그 값이 runtime corpus를
        # 가리키는가"다.
        for endpoint in ("roc", "mass-a", "mass-b"):
            with self.subTest(endpoint=endpoint):
                first = profile.render_overlay_record(
                    self.manifest, endpoint=endpoint,
                    manifest_sha256=self.manifest_sha,
                    expected_packet_sha256=self.digests)
                second = profile.render_overlay_record(
                    self.manifest, endpoint=endpoint,
                    manifest_sha256=self.manifest_sha,
                    expected_packet_sha256=self.digests)
                self.assertEqual(first, second, "renderer가 결정적이지 않다")
                self.assertIn(
                    'tbb_manifest_relpath = "generated-corpus/manifest.json"',
                    first)
                self.assertIn('tbb_manifest_sha256 = "%s"' % self.manifest_sha,
                              first)
                self.assertIn('canonical_bringup_corpus_id = "A"', first)

    def test_render_rejects_tampered_expected_digest(self):
        tampered = dict(self.digests)
        tampered["si1-limit4"] = "0" * 64
        with self.assertRaises(profile.ScenarioProfileError):
            profile.render_scenario_section(
                endpoint="roc", manifest_sha256=self.manifest_sha,
                expected_packet_sha256=tampered)

    def test_render_rejects_bad_manifest_digest(self):
        for bad in ("", "zz", "A" * 64, None):
            with self.subTest(manifest=bad):
                with self.assertRaises(profile.ScenarioProfileError):
                    profile.render_scenario_section(
                        endpoint="roc", manifest_sha256=bad,
                        expected_packet_sha256=self.digests)

    def test_config_set_digest_binds_manifest(self):
        raw = {"roc": "a" * 64, "mass-a": "b" * 64, "mass-b": "c" * 64}
        base = profile.resolved_config_set_sha256(
            resolved_config_sha256=raw, manifest_sha256=self.manifest_sha)
        self.assertEqual(64, len(base))
        # manifest가 다르면 digest가 달라진다.
        other = profile.resolved_config_set_sha256(
            resolved_config_sha256=raw, manifest_sha256="d" * 64)
        self.assertNotEqual(base, other)
        # TBB replay config-set과 같은 값이 나오지 않는다 — 두 scenario의 결속이
        # 섞이지 않는다.
        self.assertNotEqual(
            base,
            shared.resolved_config_set_sha256(
                resolved_config_sha256=raw,
                manifest_sha256=self.manifest_sha))


def _ENDPOINT_ROLE_ITEMS():
    return (("roc", "ROC"), ("mass-a", "MASS-A"), ("mass-b", "MASS-B"))


class Type0ConfigLoaderTest(unittest.TestCase):
    """§7.3 — resolved config fail-closed 파싱."""

    def setUp(self):
        self.loader = ConfigurationLoader()
        self.manifest, self.manifest_sha = _manifest()
        self.digests = profile.generate_expected_packet_digests()
        self.tbb = shared.render_tbb_section(self.manifest)

    def _overlay(self, endpoint="mass-b"):
        return profile.render_scenario_section(
            endpoint=endpoint, manifest_sha256=self.manifest_sha,
            expected_packet_sha256=self.digests)

    def _load(self, overlay, *, endpoint="mass-b", tbb=None):
        text = _SOURCE_BUILDER[endpoint]()
        text = text + "\n" + (self.tbb if tbb is None else tbb) + overlay
        return self.loader.load_endpoint_configuration(
            text, DATA_PROFILE_17, run_id="type0-unit-run")

    def test_absent_section_keeps_existing_behaviour(self):
        text = build_source()
        result = self.loader.load_endpoint_configuration(
            text, DATA_PROFILE_17, run_id="type0-unit-run")
        self.assertTrue(result.is_ok, getattr(result, "error", None))
        self.assertEqual("", result.value.type0_profile_id)
        self.assertEqual((), result.value.type0_attack_variants)

    def test_valid_overlay_loads_for_each_endpoint(self):
        for endpoint, role in _ENDPOINT_ROLE_ITEMS():
            with self.subTest(endpoint=endpoint):
                result = self._load(self._overlay(endpoint), endpoint=endpoint)
                self.assertTrue(result.is_ok, getattr(result, "error", None))
                resolved = result.value
                self.assertEqual("type0-mac", resolved.type0_profile_id)
                self.assertEqual("SC-VDE-006-TYPE0-MAC",
                                 resolved.type0_scenario_id)
                self.assertEqual(role, resolved.type0_endpoint_role)
                self.assertEqual(222222222,
                                 resolved.type0_wire_source_station_id)
                self.assertEqual("MASS-A", resolved.type0_victim_endpoint_id)
                self.assertEqual(self.manifest_sha,
                                 resolved.type0_tbb_manifest_sha256)
                self.assertEqual(4, len(resolved.type0_attack_variants))
                self.assertEqual(
                    [row["variant_id"]
                     for row in resolved.type0_attack_variants],
                    list(profile.ATTACK_VARIANT_IDS))

    def test_endpoint_role_must_match_station_id(self):
        # MASS-B station에 ROC role overlay를 붙이면 거부한다.
        result = self._load(self._overlay("roc"), endpoint="mass-b")
        self.assertTrue(result.is_err)

    def test_unknown_key_is_rejected(self):
        overlay = self._overlay().replace(
            'victim_endpoint_id = "MASS-A"',
            'victim_endpoint_id = "MASS-A"\nunexpected_key = 1')
        self.assertTrue(self._load(overlay).is_err)

    def test_missing_key_is_rejected(self):
        overlay = "\n".join(
            line for line in self._overlay().splitlines()
            if not line.startswith("canonical_bringup_corpus_id"))
        self.assertTrue(self._load(overlay + "\n").is_err)

    def test_tampered_expected_packet_digest_is_rejected(self):
        overlay = self._overlay().replace(
            self.digests["si0-limit127"], "0" * 64)
        self.assertTrue(self._load(overlay).is_err)

    def test_tampered_wire_source_is_rejected(self):
        for bad in ("333333333", "111111111", "0"):
            with self.subTest(source=bad):
                overlay = self._overlay().replace(
                    "wire_source_station_id = 222222222",
                    f"wire_source_station_id = {bad}")
                self.assertTrue(self._load(overlay).is_err)

    def test_tampered_victim_is_rejected(self):
        overlay = self._overlay().replace(
            'victim_endpoint_id = "MASS-A"', 'victim_endpoint_id = "MASS-B"')
        self.assertTrue(self._load(overlay).is_err)

    def test_tampered_variant_field_is_rejected(self):
        overlay = self._overlay().replace("selection_interval = 511",
                                          "selection_interval = 510")
        self.assertTrue(self._load(overlay).is_err)

    def test_non_zero_system_status_is_rejected(self):
        # production body는 10/20/30을 허용하지만 Type 0 고정 조합은 0뿐이다.
        for status in (10, 20, 30):
            with self.subTest(status=status):
                overlay = self._overlay().replace(
                    "system_status = 0", f"system_status = {status}", 1)
                self.assertTrue(self._load(overlay).is_err)

    def test_tampered_short_data_limit_is_rejected(self):
        overlay = self._overlay().replace("short_data_limit = 127",
                                          "short_data_limit = 126")
        self.assertTrue(self._load(overlay).is_err)

    def test_variant_reordering_is_rejected(self):
        overlay = self._overlay().replace(
            'variant_id = "si1-limit4"', 'variant_id = "si0-limit0"', 1)
        self.assertTrue(self._load(overlay).is_err)

    def test_fifth_variant_row_is_rejected(self):
        extra = (
            "\n[[scenario_type0_mac.attack_variants]]\n"
            'variant_id = "si1-limit4"\n'
            "selection_interval = 1\nshort_data_limit = 4\n"
            "system_status = 0\n"
            f'expected_packet_sha256 = "{self.digests["si1-limit4"]}"\n')
        self.assertTrue(self._load(self._overlay() + extra).is_err)

    def test_baseline_variant_row_is_rejected(self):
        extra = (
            "\n[[scenario_type0_mac.attack_variants]]\n"
            'variant_id = "baseline"\n'
            "selection_interval = 0\nshort_data_limit = 0\n"
            "system_status = 0\n"
            f'expected_packet_sha256 = "{"0" * 64}"\n')
        self.assertTrue(self._load(self._overlay() + extra).is_err)

    def test_wrong_manifest_relpath_is_rejected(self):
        overlay = self._overlay().replace(
            profile.TBB_MANIFEST_RELPATH,
            "configs/b210_system/scenarios/type0-mac/corpus/manifest.json")
        self.assertTrue(self._load(overlay).is_err)

    def test_both_scenario_overlays_declared_is_rejected(self):
        both = self._overlay() + shared.render_scenario_section(
            self.manifest, endpoint="mass-b",
            manifest_sha256=self.manifest_sha)
        self.assertTrue(self._load(both).is_err)

    def test_wrong_tbb_selection_policy_is_rejected(self):
        tbb = self.tbb.replace('selection_policy = "received_at"',
                               'selection_policy = "start_time"')
        self.assertTrue(self._load(self._overlay(), tbb=tbb).is_err)

    def test_non_zero_switch_offset_is_rejected(self):
        tbb = self.tbb.replace("switch_offset_seconds = 0",
                               "switch_offset_seconds = 24")
        self.assertTrue(self._load(self._overlay(), tbb=tbb).is_err)


class Type0SwitchIsolationTest(unittest.TestCase):
    """§13-15 — A→B switch module·command·capability 미주입."""

    def test_profile_module_does_not_import_switch_or_tbb_plan(self):
        source = (_VDETER_ROOT / "src" / "vdeter" / "b210_system"
                  / "scenarios" / "type0_mac_profile.py").read_text(
                      encoding="utf-8")
        tree = ast.parse(source)
        imported = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.extend(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                imported.append(node.module or "")
        for name in imported:
            self.assertNotIn("tbb_switch", name.split("."))
            self.assertNotIn("tbb_plan", name)

    def test_profile_module_does_not_reach_frozen_tbb_owner(self):
        # 주석·docstring의 언급이 아니라 **실제 식별자 사용**만 본다. 문자열
        # 부분일치로 판정하면 "호출하지 않는다"고 적은 문장이 위반으로 잡힌다.
        source = (_VDETER_ROOT / "src" / "vdeter" / "b210_system"
                  / "scenarios" / "type0_mac_profile.py").read_text(
                      encoding="utf-8")
        tree = ast.parse(source)
        used = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Name):
                used.add(node.id)
            elif isinstance(node, ast.Attribute):
                used.add(node.attr)
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    used.update(alias.name.split("."))
                    if alias.asname:
                        used.add(alias.asname)
            elif isinstance(node, ast.ImportFrom):
                used.update((node.module or "").split("."))
                for alias in node.names:
                    used.add(alias.name)
                    if alias.asname:
                        used.add(alias.asname)
        for forbidden in ("_Sequencer", "tbb_replay_scenario_controller",
                          "scenario_tbb", "ScenarioTbbSeam",
                          "ScenarioTbbClient", "tbb_switch", "tbb_plan"):
            self.assertNotIn(forbidden, used)

    def test_profile_reuses_only_shared_manifest_helpers_from_tbb_profile(self):
        # 공유 corpus 계약 함수 재사용은 허용된다(§7.1). 그 밖의 TBB replay
        # symbol을 끌어오지 않는지 import 목록으로 확인한다.
        source = (_VDETER_ROOT / "src" / "vdeter" / "b210_system"
                  / "scenarios" / "type0_mac_profile.py").read_text(
                      encoding="utf-8")
        imported = set()
        for node in ast.walk(ast.parse(source)):
            if isinstance(node, ast.ImportFrom) and                     (node.module or "").endswith("tbb_replay_profile"):
                imported.update(alias.name for alias in node.names)
        self.assertTrue(imported.issubset({"render_tbb_section"}), imported)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
