"""Type 0 공개 실행 계약시험 (Type 0 명세 v1.11 §1·§2·§3).

v1.11은 공격 네 개를 **독립 public scenario ID**로 분리했다. 공격 구현은 한 벌이며
공개 ID만 다섯이다. variant는 scenario ID의 exact mapping에서만 나오고
`--type0-variant`는 완전히 사라졌다.

닫는 반례:

- 다섯 공개 ID가 catalog에 각각 존재하고 암묵적 일괄 실행(메뉴·`run all`)은 없다
- 다섯 ID 모두 내부 `type0-mac` overlay profile 하나로 mapping된다
- `--type0-variant`가 parser·validation·help·invocation·문서 어디에도 없다
- 각 public ID → variant exact mapping
- Type 0 복수 선택 거부, 다른 scenario와 혼합 거부
- `--run-id` 생략 시 자동 할당, 명시값의 경로 이탈·run-ID validator 실패
- `--tbb-plan` 동시 사용을 RF open 전에 거부

모든 거부는 **장치에 손대기 전** exit `EXIT_CONFIG`로 끝나야 한다.
"""

from __future__ import annotations

import argparse
import sys
import unittest
from pathlib import Path

_VDETER_ROOT = Path(__file__).resolve().parents[2]
_REPO_ROOT = _VDETER_ROOT.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from apps.standalone import cli, run_cmd  # noqa: E402

_BASE = "SC-VDE-006-TYPE0-MAC"
_ATTACKS = {
    "SC-VDE-006-TYPE0-MAC-SI1-LIMIT4": "si1-limit4",
    "SC-VDE-006-TYPE0-MAC-SI0-LIMIT0": "si0-limit0",
    "SC-VDE-006-TYPE0-MAC-SI0-LIMIT127": "si0-limit127",
    "SC-VDE-006-TYPE0-MAC-SI511-LIMIT4": "si511-limit4",
}
_ALL_TYPE0 = (_BASE,) + tuple(_ATTACKS)
_OK_UUID = "3f2504e0-4f89-41d3-9a0c-0305e82c3301"
_RUN_ID = "type0-run-001"


def _call(**overrides):
    kwargs = dict(
        requested_ids=[_BASE],
        run_id=_RUN_ID,
        tbb_plan_path=None,
    )
    kwargs.update(overrides)
    return run_cmd.validate_type0_invocation(**kwargs)


class Type0ScenarioRegistryTest(unittest.TestCase):
    """다섯 공개 ID는 독립 항목이고 내부 profile은 하나다."""

    def test_the_five_public_ids_are_registered_individually(self):
        for scenario_id in _ALL_TYPE0:
            with self.subTest(scenario=scenario_id):
                self.assertIn(scenario_id, run_cmd.SCENARIOS)
                self.assertTrue(run_cmd.SCENARIOS[scenario_id].strip())

    def test_the_catalog_labels_distinguish_the_five(self):
        labels = {run_cmd.SCENARIOS[item] for item in _ALL_TYPE0}
        self.assertEqual(len(_ALL_TYPE0), len(labels), labels)
        for scenario_id in _ALL_TYPE0:
            self.assertIn("Type 0", run_cmd.SCENARIOS[scenario_id])

    def test_every_public_id_maps_to_the_single_overlay_profile(self):
        for scenario_id in _ALL_TYPE0:
            with self.subTest(scenario=scenario_id):
                self.assertEqual("type0-mac",
                                 run_cmd.ATTACK_SCENARIO_PROFILES[scenario_id])

    def test_there_is_no_implicit_batch(self):
        # 대화형 메뉴와 `run all`을 없앴다 — 공개 ID는 명시적으로만 실행된다.
        for scenario in (None, "all"):
            with self.subTest(scenario=scenario):
                with self.assertRaises(run_cmd.RunRefusal) as ctx:
                    run_cmd.plan_for(scenario, None)
                self.assertEqual(run_cmd.EXIT_CONFIG, ctx.exception.code)

    def test_plan_for_selects_each_public_id_alone(self):
        for scenario_id in _ALL_TYPE0:
            with self.subTest(scenario=scenario_id):
                self.assertEqual([(scenario_id, "normal")],
                                 run_cmd.plan_for(scenario_id, None))

    def test_the_family_id_is_the_base_public_id(self):
        self.assertEqual(_BASE, run_cmd.TYPE0_SCENARIO_FAMILY_ID)
        self.assertEqual(_BASE, run_cmd.TYPE0_BASE_SCENARIO_ID)
        # 방어 확인 ID(`type0-auth-defense`)가 같은 Type 0 실행 계약 뒤에 한 건 붙는다.
        self.assertEqual(_ALL_TYPE0 + ("SC-VDE-006-TYPE0-AUTH-DEFENSE",),
                         run_cmd.TYPE0_SCENARIO_IDS)

    def test_the_attack_mapping_is_exact(self):
        self.assertEqual(_ATTACKS, run_cmd.TYPE0_ATTACK_SCENARIO_VARIANTS)


class LegacyVariantOptionIsGoneTest(unittest.TestCase):
    """`--type0-variant`는 어디에도 남지 않는다."""

    SOURCES = ("apps/standalone/cli.py", "apps/standalone/run_cmd.py",
               "apps/mass_roc_workload_controller.py",
               "apps/type0_mac_scenario_controller.py")

    def test_no_source_mentions_the_removed_option(self):
        for relative in self.SOURCES:
            with self.subTest(source=relative):
                text = (_REPO_ROOT / relative).read_text(encoding="utf-8")
                self.assertNotIn("--type0-variant", text)

    def test_the_parser_has_no_variant_option(self):
        parser = cli.build_parser()
        run = next(action for action in parser._actions
                   if isinstance(action, argparse._SubParsersAction)
                   ).choices["run"]
        options = {string for action in run._actions
                   for string in action.option_strings}
        self.assertNotIn("--type0-variant", options)
        self.assertNotIn("--acceptance-id", options)
        self.assertIn("--run-id", options)

    def test_validate_takes_no_variant_argument(self):
        import inspect

        signature = inspect.signature(run_cmd.validate_type0_invocation)
        self.assertNotIn("type0_variant", signature.parameters)


class CanonicalUuidTest(unittest.TestCase):

    def test_canonical_lowercase_uuid_is_accepted(self):
        self.assertTrue(run_cmd.is_canonical_uuid(_OK_UUID))

    def test_non_canonical_forms_are_rejected(self):
        for value in ("3F2504E0-4F89-41D3-9A0C-0305E82C3301",
                      "3f2504e04f8941d39a0c0305e82c3301",
                      "3f2504e0-4f89-41d3-9a0c-0305e82c330",
                      "  3f2504e0-4f89-41d3-9a0c-0305e82c3301  ",
                      "../3f2504e0-4f89-41d3-9a0c-0305e82c3301",
                      "", None, 17):
            with self.subTest(value=value):
                self.assertFalse(run_cmd.is_canonical_uuid(value))


class Type0InvocationContractTest(unittest.TestCase):
    """scenario ID에서 variant를 파생하고 결속을 강제한다."""

    def test_the_base_id_derives_the_baseline_variant(self):
        invocation = _call()
        self.assertEqual(_BASE, invocation["scenario_id"])
        self.assertEqual(_BASE, invocation["scenario_family_id"])
        self.assertEqual("baseline", invocation["variant_id"])
        self.assertEqual(_RUN_ID, invocation["run_id"])
        # v1.12 — campaign acceptance/attempt key는 없다.
        self.assertEqual({"scenario_id", "scenario_family_id", "variant_id",
                          "run_id"}, set(invocation))

    def test_each_attack_id_derives_its_exact_variant(self):
        for scenario_id, variant_id in _ATTACKS.items():
            with self.subTest(scenario=scenario_id):
                invocation = _call(requested_ids=[scenario_id])
                self.assertEqual(scenario_id, invocation["scenario_id"])
                self.assertEqual(_BASE, invocation["scenario_family_id"])
                self.assertEqual(variant_id, invocation["variant_id"])

    def test_the_helper_mapping_matches_the_invocation(self):
        for scenario_id in _ALL_TYPE0:
            with self.subTest(scenario=scenario_id):
                expected = ("baseline" if scenario_id == _BASE
                            else _ATTACKS[scenario_id])
                self.assertEqual(
                    expected,
                    run_cmd.type0_variant_for_scenario(scenario_id))

    def test_an_unknown_type0_like_id_is_not_derived(self):
        # suffix 추측·prefix match를 쓰지 않으므로 목록 밖 ID는 catalog에서 먼저
        # 걸린다.
        for scenario_id in ("SC-VDE-006-TYPE0-MAC-SI2-LIMIT4",
                            "SC-VDE-006-TYPE0-MAC-",
                            "sc-vde-006-type0-mac-si1-limit4"):
            with self.subTest(scenario=scenario_id):
                self.assertNotIn(scenario_id, run_cmd.SCENARIOS)
                self.assertIsNone(_call(requested_ids=[scenario_id]))

    def test_non_type0_run_returns_none(self):
        self.assertIsNone(_call(requested_ids=["SC-VDE-005"]))

    def test_two_type0_scenarios_are_refused(self):
        with self.assertRaises(run_cmd.RunRefusal) as caught:
            _call(requested_ids=[_BASE,
                                 "SC-VDE-006-TYPE0-MAC-SI1-LIMIT4"])
        self.assertEqual(run_cmd.EXIT_CONFIG, caught.exception.code)

    def test_mixing_with_another_scenario_is_refused(self):
        for other in ("SC-VDE-005", "SC-VDE-006", "SC-VDE-006-TBB-REPLAY"):
            with self.subTest(other=other):
                with self.assertRaises(run_cmd.RunRefusal) as caught:
                    _call(requested_ids=[_BASE, other])
                self.assertEqual(run_cmd.EXIT_CONFIG, caught.exception.code)

    def test_missing_run_id_is_deferred_to_the_common_allocator(self):
        for scenario_id in _ALL_TYPE0:
            with self.subTest(scenario=scenario_id):
                invocation = _call(requested_ids=[scenario_id], run_id=None)
                self.assertIsNone(invocation["run_id"])
                self.assertEqual(scenario_id, invocation["scenario_id"])

    def test_an_allocated_run_id_closes_the_type0_execution_plan(self):
        invocation = _call(run_id=None)
        allocated = "run-20000101-000001"
        run_cmd.bind_type0_allocated_run_id(invocation, allocated)
        invocation["controller_instance_id"] = "controller-1"
        prepared = {
            "run_id": allocated,
            "variant_id": "baseline",
            "binding": {"config_set_sha256": "a" * 64},
        }
        plan = run_cmd.build_type0_execution_plan(prepared, invocation)
        self.assertEqual(allocated, plan["run_id"])

    def test_an_explicit_run_id_must_equal_the_allocator_result(self):
        invocation = _call(run_id="type0-explicit-001")
        run_cmd.bind_type0_allocated_run_id(invocation, "type0-explicit-001")
        self.assertEqual("type0-explicit-001", invocation["run_id"])
        with self.assertRaises(run_cmd.RunRefusal) as caught:
            run_cmd.bind_type0_allocated_run_id(
                invocation, "run-20000101-000001")
        self.assertEqual(run_cmd.EXIT_CONFIG, caught.exception.code)
        self.assertIn("TYPE0_RUN_ID_ALLOCATION_MISMATCH", str(caught.exception))

    def test_invalid_run_id_is_refused(self):
        for value in ("../escape", "run id", "", "a" * 200):
            with self.subTest(run_id=value):
                with self.assertRaises(run_cmd.RunRefusal):
                    _call(run_id=value)

    def test_incompatible_execution_modes_are_refused(self):
        for kwargs in ({"tbb_plan_path": "/tmp/plan.json"},):
            with self.subTest(**kwargs):
                with self.assertRaises(run_cmd.RunRefusal) as caught:
                    _call(**kwargs)
                self.assertEqual(run_cmd.EXIT_CONFIG, caught.exception.code)


class Type0ExecuteWiringTest(unittest.TestCase):
    """CLI가 실제 `run_cmd.execute`로 결속을 넘긴다."""

    def test_execute_takes_no_campaign_argument(self):
        import inspect

        signature = inspect.signature(run_cmd.execute)
        for banned in ("acceptance_id", "type0_variant"):
            with self.subTest(argument=banned):
                self.assertNotIn(banned, signature.parameters)

    def test_the_cli_forwards_no_acceptance_id(self):
        text = (_REPO_ROOT / "apps" / "standalone" / "cli.py").read_text(
            encoding="utf-8")
        self.assertNotIn("acceptance_id", text)
        self.assertNotIn("--acceptance-id", text)



class SingleImplementationTest(unittest.TestCase):
    """공개 ID만 다섯이고 구현은 한 벌이다 (v1.11 §4)."""

    VARIANT_TOKENS = ("si1-limit4", "si0-limit0", "si0-limit127",
                      "si511-limit4", "si1_limit4", "si0_limit0",
                      "si0_limit127", "si511_limit4")

    def test_there_is_exactly_one_controller_and_one_profile(self):
        # Type 0 MAC family 기준이다. 별도 기능(`type0_auth_*`, `SC-VDE-TYPE0-AUTH`)의 profile·
        # controller는 이 family의 variant가 아니므로 글롭에서 제외한다.
        profiles = sorted(
            (_VDETER_ROOT / "src" / "vdeter" / "b210_system"
             / "scenarios").glob("type0_mac*.py"))
        self.assertEqual(["type0_mac_profile.py"],
                         [item.name for item in profiles])
        controllers = sorted((_REPO_ROOT / "apps").glob("*type0_mac*.py"))
        self.assertEqual(["type0_mac_scenario_controller.py"],
                         [item.name for item in controllers])

    def test_the_overlay_is_rendered_not_checked_in(self):
        """v1.13 — overlay는 run마다 renderer가 만든다. 체크인본은 없다.

        corpus가 run마다 새로 생기므로 allowlist와 manifest digest가 매번 달라진다.
        어떤 체크인 TOML도 다음 run에서 이미 낡으므로 두지 않는다.
        """

        from vdeter.b210_system.scenarios import type0_mac_profile as _profile

        overlay = (_VDETER_ROOT / "configs" / "b210_system" / "scenarios"
                   / "type0-mac")
        self.assertFalse(overlay.exists(),
                         "체크인 Type 0 overlay가 남아 있다: %s" % overlay)
        # 대신 세 endpoint 모두 renderer가 있어야 한다.
        for endpoint in ("roc", "mass-a", "mass-b"):
            with self.subTest(endpoint=endpoint):
                self.assertIn(endpoint, _profile.ENDPOINT_ROLES)
        self.assertTrue(callable(_profile.render_scenario_section))

    def test_no_file_is_named_after_a_variant(self):
        roots = (_REPO_ROOT / "apps", _VDETER_ROOT / "src",
                 _VDETER_ROOT / "configs", _VDETER_ROOT / "tools")
        offenders = []
        for root in roots:
            for path in root.rglob("*"):
                if not path.is_file():
                    continue
                lowered = path.name.lower()
                if any(token in lowered for token in self.VARIANT_TOKENS):
                    offenders.append(str(path))
        self.assertEqual([], offenders)

    def test_the_four_attacks_share_one_profile_module(self):
        from vdeter.b210_system.scenarios import type0_mac_profile as prof

        self.assertEqual(4, len(prof.ATTACK_VARIANT_IDS))
        self.assertEqual(sorted(_ATTACKS.values()),
                         sorted(prof.ATTACK_VARIANT_IDS))
        self.assertEqual(_BASE, prof.SCENARIO_ID)
        self.assertEqual("type0-mac", prof.PROFILE_ID)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
