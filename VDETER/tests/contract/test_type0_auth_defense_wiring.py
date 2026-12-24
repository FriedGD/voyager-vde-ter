"""`SC-VDE-006-TYPE0-AUTH-DEFENSE` 결선·등록·반복 계약시험.

- 방어 공개 ID는 공격 family 접두로 시작하지 않고, 모든 분기는 정확한 ID로 한다.
- 방어 overlay(`[scenario_type0_auth_defense]`)는 `[scenario_type0_mac]` 위에만 선언된다.
  기존 배타 검사(인증 overlay와 공격 overlay를 섞지 않음)는 그대로다.
- launcher: 방어 프로필에서 공격 TX·RX session과 MASS-A 인증 수신 기능이 **동시에**
  결선되고, 표 밖 profile·endpoint에서는 결선되지 않는다.
- repeat: 방어 ID `--repeat 2`가 허용되고, trial 2가 `applied_policy_generation` 요구에
  막히지 않는다. 공격 ID와 `SC-VDE-TYPE0-AUTH`의 기존 반복 규칙은 그대로다.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from tests.unit.test_stage7_configuration import (
    DATA_PROFILE_17,
    build_mass_b_source,
    build_roc_source,
    build_source,
)
from vdeter.b210_system.configuration import ConfigurationLoader
from vdeter.b210_system.scenarios import tbb_replay_profile as shared
from vdeter.b210_system.scenarios import type0_auth_profile as auth
from vdeter.b210_system.scenarios import type0_mac_profile as profile

_VDETER_ROOT = Path(__file__).resolve().parents[2]
_LAUNCHER_PATH = _VDETER_ROOT / "apps" / "endpoint_launcher.py"
DEFENSE_ID = "SC-VDE-006-TYPE0-AUTH-DEFENSE"
ATTACK_PREFIX = "SC-VDE-006-TYPE0-MAC"

_SOURCE_BUILDER = {
    "roc": build_roc_source,
    "mass-a": build_source,
    "mass-b": build_mass_b_source,
}


def _load_launcher():
    spec = importlib.util.spec_from_file_location(
        "endpoint_launcher_for_type0_defense_wiring", _LAUNCHER_PATH)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def _manifest():
    raw = (_VDETER_ROOT / shared.CORPUS_MANIFEST_RELPATH).read_bytes()
    return json.loads(raw.decode("utf-8")), hashlib.sha256(raw).hexdigest()


class IdentifierTest(unittest.TestCase):
    def test_defense_id_does_not_take_the_attack_prefix(self):
        self.assertEqual(DEFENSE_ID, profile.DEFENSE_SCENARIO_ID)
        self.assertFalse(DEFENSE_ID.startswith(ATTACK_PREFIX))
        self.assertEqual("type0-auth-defense", profile.DEFENSE_PROFILE_ID)
        self.assertEqual("si1-limit4", profile.DEFENSE_VARIANT_ID)

    def test_defense_vector_is_the_si1_limit4_attack(self):
        self.assertEqual(
            profile.PUBLIC_SCENARIO_VARIANTS[ATTACK_PREFIX + "-SI1-LIMIT4"],
            profile.DEFENSE_PUBLIC_SCENARIO_VARIANTS[DEFENSE_ID])
        # 공격 다섯 공개 ID 표는 그대로이고, endpoint 결속만 방어 ID를 더 받는다.
        self.assertNotIn(DEFENSE_ID, profile.PUBLIC_SCENARIO_IDS)
        self.assertEqual(5, len(profile.PUBLIC_SCENARIO_IDS))
        self.assertEqual(profile.PUBLIC_SCENARIO_IDS + (DEFENSE_ID,),
                         profile.ENDPOINT_PUBLIC_SCENARIO_IDS)

    def test_the_session_binding_accepts_the_defense_id_only_on_type0_mac(self):
        from vdeter.b210_system.control_plane import scenario_type0 as seam

        self.assertTrue(seam._public_id_allowed(DEFENSE_ID, seam.TYPE0_MAC_BINDING))
        self.assertFalse(seam._public_id_allowed(DEFENSE_ID, seam.TYPE0_AUTH_BINDING))
        self.assertFalse(seam._public_id_allowed(ATTACK_PREFIX + "-SI2-LIMIT4",
                                                 seam.TYPE0_MAC_BINDING))
        session = {"scenario_id": DEFENSE_ID, "scenario_family_id": ATTACK_PREFIX,
                   "run_id": "r", "controller_instance_id": "c",
                   "endpoint_instance_id": "e", "session_generation": 1,
                   "resolved_config_sha256": "0" * 64,
                   "resolved_config_set_sha256": "0" * 64,
                   "tbb_manifest_sha256": "0" * 64}
        body = seam._session_fields(session)
        self.assertEqual(DEFENSE_ID, body["scenario_id"])
        self.assertEqual("type0-mac", body["profile_id"])
        with self.assertRaises(seam.ScenarioType0Error):
            seam._session_fields(session, seam.TYPE0_AUTH_BINDING)

    def test_the_attack_owner_keeps_five_ids_and_resolves_the_defense_variant(self):
        from apps import type0_mac_scenario_controller as attack_owner

        self.assertEqual(5, len(attack_owner.PUBLIC_SCENARIO_VARIANTS))
        self.assertNotIn(DEFENSE_ID, attack_owner.PUBLIC_SCENARIO_VARIANTS)
        self.assertEqual("si1-limit4", attack_owner.public_scenario_variant(DEFENSE_ID))

    def test_registry_maps_the_defense_profile_and_keeps_the_rest(self):
        from apps.standalone import run_cmd

        self.assertEqual("type0-auth-defense",
                         run_cmd.ATTACK_SCENARIO_PROFILES[DEFENSE_ID])
        self.assertIn(DEFENSE_ID, run_cmd.SCENARIOS)
        self.assertIn(DEFENSE_ID, run_cmd.TYPE0_SCENARIO_IDS)
        self.assertEqual("si1-limit4", run_cmd.type0_variant_for_scenario(DEFENSE_ID))
        # 정확히 `SC-VDE-006-TYPE0-MAC`(대조군)는 그대로 baseline이다.
        self.assertEqual("baseline", run_cmd.type0_variant_for_scenario(ATTACK_PREFIX))
        for key in ("SC-VDE-006-TYPE0-MAC-SI1-LIMIT4", "SC-VDE-TYPE0-AUTH"):
            self.assertNotEqual("type0-auth-defense",
                                run_cmd.ATTACK_SCENARIO_PROFILES[key])

    def test_invocation_contract_accepts_the_defense_id_alone(self):
        from apps.standalone import run_cmd

        plan = run_cmd.validate_type0_invocation(
            requested_ids=[DEFENSE_ID], run_id=None, tbb_plan_path=None)
        self.assertEqual("si1-limit4", plan["variant_id"])
        self.assertEqual(ATTACK_PREFIX, plan["scenario_family_id"])
        with self.assertRaises(run_cmd.RunRefusal):
            run_cmd.validate_type0_invocation(
                requested_ids=[DEFENSE_ID, ATTACK_PREFIX + "-SI1-LIMIT4"],
                run_id=None, tbb_plan_path=None)

    def test_workload_and_result_route_the_id_exactly(self):
        from apps import mass_roc_workload_controller as workload
        from apps.standalone import scenario_result

        self.assertEqual(DEFENSE_ID, workload.TYPE0_AUTH_DEFENSE_SCENARIO_ID)
        self.assertNotIn(DEFENSE_ID, workload.TYPE0_MAC_PUBLIC_SCENARIO_IDS)
        self.assertEqual(scenario_result.FAMILY_TYPE0_AUTH_DEFENSE,
                         scenario_result.family_of(DEFENSE_ID))
        self.assertEqual(scenario_result.FAMILY_TYPE0,
                         scenario_result.family_of(ATTACK_PREFIX + "-SI1-LIMIT4"))
        self.assertEqual(scenario_result.FAMILY_TYPE0_AUTH,
                         scenario_result.family_of("SC-VDE-TYPE0-AUTH"))

    def test_runtime_corpus_family_is_the_type0_family_without_bundles(self):
        from apps.standalone import run_cmd

        source = Path(run_cmd.__file__).read_text(encoding="utf-8")
        self.assertIn("_type0.DEFENSE_PROFILE_ID: (_type0.RUNTIME_CORPUS_DIRNAME,", source)


class OverlayConfigTest(unittest.TestCase):
    def setUp(self):
        self.loader = ConfigurationLoader()
        self.manifest, self.manifest_sha = _manifest()
        self.tbb = shared.render_tbb_section(self.manifest)

    def _mac(self, endpoint):
        return profile.render_scenario_section(
            endpoint=endpoint, manifest_sha256=self.manifest_sha,
            expected_packet_sha256=profile.EXPECTED_PACKET_SHA256)

    def _load(self, overlay, *, endpoint="mass-a"):
        text = _SOURCE_BUILDER[endpoint]() + "\n" + self.tbb + overlay
        return self.loader.load_endpoint_configuration(
            text, DATA_PROFILE_17, run_id="defense-unit-run")

    def test_defense_on_top_of_the_attack_overlay_loads_for_each_endpoint(self):
        for endpoint, role in (("roc", "ROC"), ("mass-a", "MASS-A"),
                               ("mass-b", "MASS-B")):
            with self.subTest(endpoint=endpoint):
                result = self._load(self._mac(endpoint)
                                    + profile.render_defense_section(endpoint=endpoint),
                                    endpoint=endpoint)
                self.assertTrue(result.is_ok, getattr(result, "error", None))
                resolved = result.value
                # 공격 결선은 `type0-mac` 그대로다.
                self.assertEqual("type0-mac", resolved.type0_profile_id)
                self.assertEqual("type0-auth-defense", resolved.type0_defense_profile_id)
                self.assertEqual(DEFENSE_ID, resolved.type0_defense_scenario_id)
                self.assertEqual(role, resolved.type0_defense_endpoint_role)
                self.assertEqual("MASS-A", resolved.type0_defense_receiver_endpoint_id)
                self.assertEqual(222222222, resolved.type0_defense_roc_station_id)
                self.assertEqual("", resolved.type0_auth_profile_id)

    def test_attack_overlay_alone_keeps_the_defense_fields_empty(self):
        result = self._load(self._mac("mass-a"))
        self.assertTrue(result.is_ok, getattr(result, "error", None))
        self.assertEqual("", result.value.type0_defense_profile_id)
        self.assertEqual("", result.value.type0_defense_receiver_endpoint_id)

    def test_defense_alone_or_with_the_auth_overlay_is_refused(self):
        defense = profile.render_defense_section(endpoint="mass-a")
        self.assertTrue(self._load(defense).is_err)
        auth_overlay = auth.render_scenario_section(
            endpoint="mass-a", manifest_sha256=self.manifest_sha)
        self.assertTrue(self._load(self._mac("mass-a") + defense + auth_overlay).is_err)

    def test_existing_exclusivity_is_unchanged(self):
        auth_overlay = auth.render_scenario_section(
            endpoint="mass-a", manifest_sha256=self.manifest_sha)
        self.assertTrue(self._load(auth_overlay + self._mac("mass-a")).is_err)
        self.assertTrue(self._load(auth_overlay).is_ok)

    def test_tampered_defense_values_are_refused(self):
        defense = profile.render_defense_section(endpoint="mass-a")
        mac = self._mac("mass-a")
        for old, new in (('receiver_endpoint_id = "MASS-A"', 'receiver_endpoint_id = "MASS-B"'),
                         ('base_profile_id = "type0-mac"', 'base_profile_id = "type0-auth"'),
                         ('endpoint_role = "MASS-A"', 'endpoint_role = "ROC"'),
                         ("roc_station_id = 222222222", "roc_station_id = 333333333")):
            with self.subTest(old=old):
                self.assertTrue(self._load(mac + defense.replace(old, new)).is_err)
        self.assertTrue(self._load(mac + defense + "unexpected = 1\n").is_err)


class _Coordinator:
    """launcher builder가 쓰는 coordinator 표면만 흉내 낸다."""

    def __init__(self):
        self._profile = SimpleNamespace(
            upper_channel=SimpleNamespace(name="VDETER_UPPER_100_TEST"))
        self.deployment = SimpleNamespace(
            expected_tbb_certificate_fingerprint=b"\x01" * 6)
        self.receiver = None
        self.cleared = 0
        self.rx_enabled = False

    def set_type0_auth_receiver(self, capability):
        self.receiver = capability

    def clear_type0_auth_rejections(self):
        self.cleared += 1
        return False

    def set_scenario_rx_enabled(self, value):
        self.rx_enabled = bool(value)


class _Endpoint:
    def __init__(self):
        import threading

        self.coordinator = _Coordinator()
        self.stage4 = SimpleNamespace(mac=SimpleNamespace(coordinator=self.coordinator),
                                      lock=threading.RLock())
        self.link_capability = "unset"

    def set_type0_auth_receiver_capability(self, capability):
        self.link_capability = capability


def _resolved(*, type0="type0-mac", defense="type0-auth-defense",
              receiver="MASS-A", auth_profile=""):
    return SimpleNamespace(
        type0_profile_id=type0, type0_defense_profile_id=defense,
        type0_defense_receiver_endpoint_id=receiver,
        type0_defense_roc_station_id=222222222,
        type0_auth_profile_id=auth_profile)


class LauncherWiringTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.launcher = _load_launcher()

    def _build(self, endpoint_id, resolved):
        endpoint = _Endpoint()
        capability = self.launcher.build_scenario_type0_defense_receiver(
            endpoint_id=endpoint_id, endpoint=endpoint, resolved=resolved,
            session_generation=7)
        return endpoint, capability

    def test_mass_a_receives_the_capability_on_the_defense_profile(self):
        endpoint, capability = self._build("MASS-A", _resolved())
        self.assertIsNotNone(capability)
        self.assertEqual("type0-auth-defense", capability.profile_id)
        self.assertEqual(7, capability.session_generation)
        self.assertEqual(222222222, capability.roc_station_id)
        self.assertIs(capability, endpoint.coordinator.receiver)
        self.assertIs(capability, endpoint.link_capability)
        self.assertEqual(1, endpoint.coordinator.cleared)

    def test_other_endpoints_and_profiles_are_not_wired(self):
        cases = (
            ("ROC", _resolved()),
            ("MASS-B", _resolved()),
            ("MASS-A", _resolved(defense="")),
            ("MASS-A", _resolved(type0="")),
            ("MASS-A", _resolved(type0="type0-auth")),
            ("MASS-A", _resolved(receiver="MASS-B")),
            ("MASS-A", _resolved(type0="", defense="", auth_profile="type0-auth")),
        )
        for endpoint_id, resolved in cases:
            with self.subTest(endpoint=endpoint_id, resolved=vars(resolved)):
                endpoint, capability = self._build(endpoint_id, resolved)
                self.assertIsNone(capability)
                self.assertIsNone(endpoint.coordinator.receiver)
                self.assertEqual("unset", endpoint.link_capability)

    def test_attack_rx_session_is_wired_together_with_the_capability(self):
        endpoint = _Endpoint()
        resolved = _resolved()
        session = self.launcher.build_scenario_type0_rx_session(
            endpoint_id="MASS-A", endpoint=endpoint, resolved=resolved,
            run_root=None)
        capability = self.launcher.build_scenario_type0_defense_receiver(
            endpoint_id="MASS-A", endpoint=endpoint, resolved=resolved,
            session_generation=7)
        self.assertIsNotNone(session)
        self.assertTrue(endpoint.coordinator.rx_enabled)
        self.assertIsNotNone(capability)

    def test_the_auth_seam_stays_closed_on_the_defense_profile(self):
        seam, session = self.launcher.build_scenario_type0_auth_seam(
            endpoint_id="MASS-A", endpoint=_Endpoint(), resolved=_resolved(),
            config_path="unused", run_id="r", session_generation=7,
            run_root="unused")
        self.assertIsNone(seam)
        self.assertIsNone(session)

    def test_main_wires_the_builder_and_the_pump_emits_only_with_it(self):
        source = _LAUNCHER_PATH.read_text(encoding="utf-8")
        self.assertIn("main._scenario_type0_defense_receiver = \\\n"
                      "            build_scenario_type0_defense_receiver(", source)
        self.assertIn('if getattr(main, "_scenario_type0_defense_receiver",\n'
                      "                           None) is not None:\n"
                      "                    try:\n"
                      "                        scenario_type0_rx_rejected_emit(_t0_rx)",
                      source)
        self.assertIn('defense_receiver=getattr(\n'
                      '                            main, "_scenario_type0_defense_receiver", None))',
                      source)


class WorkloadDispatchTest(unittest.TestCase):
    """실행 plan의 공개 ID가 방어면 방어 owner, 공격이면 공격 owner로 간다 (실제 dispatch)."""

    def _session(self, directory, scenario_id, variant_id):
        import shutil

        session = Path(directory) / "session"
        corpus = session / profile.RUNTIME_CORPUS_DIRNAME
        corpus.mkdir(parents=True)
        source = _VDETER_ROOT / shared.CORPUS_MANIFEST_RELPATH
        shutil.copy(source, corpus / "manifest.json")
        manifest_sha = hashlib.sha256((corpus / "manifest.json").read_bytes()).hexdigest()
        digests = {"roc": "1" * 64, "mass-a": "2" * 64, "mass-b": "3" * 64}
        config_set = profile.resolved_config_set_sha256(
            resolved_config_sha256=digests, manifest_sha256=manifest_sha)
        events = session / "evidence" / "scenario_type0"
        events.mkdir(parents=True)
        for endpoint_id, key in (("ROC", "roc"), ("MASS-A", "mass-a"), ("MASS-B", "mass-b")):
            record = {"event": "TYPE0_ENDPOINT_READY", "endpoint_id": endpoint_id,
                      "scenario_id": scenario_id, "scenario_family_id": ATTACK_PREFIX,
                      "run_id": "run-x", "controller_instance_id": "c-1",
                      "endpoint_instance_id": "ei-" + key, "session_generation": 7,
                      "resolved_config_sha256": digests[key],
                      "tbb_manifest_sha256": manifest_sha}
            (events / f"{endpoint_id}.jsonl").write_text(json.dumps(record) + "\n")
        binding = {"producer_git_head": "d" * 40, "installation_sha256": "f" * 64,
                   "config_set_sha256": config_set, "tbb_manifest_sha256": manifest_sha,
                   "production_semantic_digest": "8" * 64}
        (session / "run.json").write_text(json.dumps({"scenario_type0_mac": {
            "scenario_id": scenario_id, "run_id": "run-x", "variant_id": variant_id,
            "controller_instance_id": "c-1", "run_binding": binding,
            "execution_plan": {"run_id": "run-x", "scenario_id": scenario_id,
                               "scenario_family_id": ATTACK_PREFIX,
                               "variant_id": variant_id, "controller_instance_id": "c-1",
                               "config_set_sha256": config_set}}}))
        run_root = session / "workloads" / "w1"
        run_root.mkdir(parents=True)
        (session / "evidence" / "service_events").mkdir(parents=True)
        return session, run_root

    def _dispatch(self, scenario_id, variant_id):
        from unittest import mock

        from apps import mass_roc_workload_controller as workload
        from apps import type0_auth_defense_scenario_controller as defense_owner
        from apps import type0_mac_scenario_controller as attack_owner
        from apps.service_trace import NullTrace

        calls = []

        def fake(kind):
            def attempt(**kwargs):
                calls.append((kind, kwargs))
                run_cls = (defense_owner.Type0AuthDefenseRun if kind == "defense"
                           else attack_owner.Type0MacRun)
                run = run_cls(run_id="run-x", variant_id=variant_id,
                              public_scenario_id=scenario_id)
                run.policy_snapshot_after = {"type0_policy_generation": 3}
                verdict = {"exit_code": 0, "defense_verdict": "DEFENSE_PASS",
                           "reason": None}
                return {"run": run, "verdict": verdict, "cleanup_terminal": "PASS",
                        "reason_code": None}
            return attempt

        with tempfile.TemporaryDirectory() as directory:
            session, run_root = self._session(directory, scenario_id, variant_id)
            controller = SimpleNamespace(workload_id=None, _controller=None)
            with mock.patch.object(defense_owner, "execute_defense_attempt",
                                   fake("defense")), \
                    mock.patch.object(attack_owner, "execute_attempt", fake("attack")):
                payload = workload.run_type0_mac_scenario(
                    controller, str(run_root), "run-x", NullTrace(),
                    events_dir=str(session / "evidence" / "service_events"))
        return calls, payload

    def test_the_defense_id_goes_to_the_defense_owner(self):
        calls, payload = self._dispatch(DEFENSE_ID, "si1-limit4")
        self.assertEqual(["defense"], [kind for kind, _ in calls])
        kwargs = calls[0][1]
        self.assertEqual(DEFENSE_ID, kwargs["public_scenario_id"])
        self.assertEqual("si1-limit4", kwargs["variant_id"])
        self.assertIsNone(payload["applied_policy_generation"])
        self.assertEqual(3, payload["defense_policy_generation"])
        self.assertEqual("DEFENSE_PASS", payload["defense_verdict"])
        self.assertEqual("PASS", payload["result"]["status"])

    def test_the_attack_id_still_goes_to_the_attack_owner(self):
        attack_id = ATTACK_PREFIX + "-SI1-LIMIT4"
        calls, payload = self._dispatch(attack_id, "si1-limit4")
        self.assertEqual(["attack"], [kind for kind, _ in calls])
        self.assertEqual(3, payload["applied_policy_generation"])
        self.assertNotIn("defense_verdict", payload)
        self.assertNotIn("defense_policy_generation", payload)

    def test_run_scenarios_routes_the_defense_id(self):
        from unittest import mock

        from apps import mass_roc_workload_controller as workload
        from apps.service_trace import NullTrace

        with mock.patch.object(workload, "run_type0_mac_scenario",
                               return_value={"result": {"status": "PASS"}}) as routed:
            results = workload.run_scenarios(
                None, DEFENSE_ID, "normal", trace=NullTrace(), run_root="r",
                run_id="run-x", events_dir="e")
        routed.assert_called_once()
        self.assertIn(DEFENSE_ID, results)


class RepeatRulesTest(unittest.TestCase):
    """방어 ID는 정확한 ID 분기로 repeat를 지원한다. 기존 규칙은 그대로다."""

    def setUp(self):
        from apps.standalone import scenario_repeat

        self.repeat = scenario_repeat

    def _defense_payload(self, **overrides):
        payload = {
            "scenario_id": DEFENSE_ID,
            "repeat_isolation": {"repeat_isolation_status": "PASS"},
            "applied_policy_generation": None,
            "defense_policy_generation": 0,
            "defense_verdict": "DEFENSE_PASS",
        }
        payload.update(overrides)
        return payload

    def _result(self, payload, *, status="PASS"):
        return {"status": status, "trial_id": "s-trial-001",
                "quiescence": {"pass": True},
                "scenario": {"results": {payload["scenario_id"]: payload}}}

    def test_family_reset_allows_the_defense_repeat(self):
        allowed, reason, _ = self.repeat.family_reset_status(DEFENSE_ID, 2)
        self.assertTrue(allowed, reason)
        self.assertEqual(self.repeat.query_safe_max_trials(ATTACK_PREFIX + "-SI1-LIMIT4"),
                         self.repeat.query_safe_max_trials(DEFENSE_ID))
        # SC-VDE-TYPE0-AUTH는 여전히 `--repeat 1`만이다.
        allowed, reason, _ = self.repeat.family_reset_status("SC-VDE-TYPE0-AUTH", 2)
        self.assertFalse(allowed)
        self.assertEqual(self.repeat.STOP_RESET_UNAVAILABLE, reason)

    def test_trial_two_is_not_blocked_by_the_applied_generation_rule(self):
        result = self._result(self._defense_payload())
        self.assertEqual([], self.repeat.trial_isolation_problems(result))
        context = self.repeat.build_trial_context(
            session_run_id="s", workload_id="w2", scenario_id=DEFENSE_ID,
            ordinal=2, total=2, previous_result=result)
        self.assertEqual(0, context["previous_policy_generation"])
        self.assertEqual("PASS", context["previous_isolation_status"])
        self.assertEqual("PASS", self.repeat.result_isolation_status(
            result, DEFENSE_ID, has_next_trial=True))

    def test_a_non_pass_defense_trial_stops_the_repeat(self):
        for overrides in ({"defense_verdict": "DEFENSE_FAIL"},
                          {"defense_policy_generation": None},
                          {"repeat_isolation": {"repeat_isolation_status": "FAIL"}}):
            with self.subTest(overrides=overrides):
                result = self._result(self._defense_payload(**overrides))
                self.assertNotEqual([], self.repeat.trial_isolation_problems(result))
                with self.assertRaises(self.repeat.RepeatRefused):
                    self.repeat.build_trial_context(
                        session_run_id="s", workload_id="w2", scenario_id=DEFENSE_ID,
                        ordinal=2, total=2, previous_result=result)

    def test_attack_rule_still_requires_the_applied_generation(self):
        attack_id = ATTACK_PREFIX + "-SI1-LIMIT4"
        payload = self._defense_payload(scenario_id=attack_id)
        result = self._result(payload)
        self.assertIn("applied_policy_generation을 읽을 수 없다",
                      self.repeat.trial_isolation_problems(result))
        with self.assertRaises(self.repeat.RepeatRefused):
            self.repeat.build_trial_context(
                session_run_id="s", workload_id="w2", scenario_id=attack_id,
                ordinal=2, total=2, previous_result=result)

    def test_workload_repeat_context_does_not_demand_an_applied_generation(self):
        from apps import mass_roc_workload_controller as workload

        with tempfile.TemporaryDirectory() as directory:
            context = {
                "artifact_type": workload.REPEAT_CONTEXT_ARTIFACT,
                "session_run_id": "s", "workload_id": "w2",
                "scenario_id": DEFENSE_ID, "trial_id": "s-trial-002",
                "trial_ordinal": 2, "trial_total": 2, "has_next_trial": False,
                "previous_trial_id": "s-trial-001",
                "previous_isolation_status": "PASS",
                "previous_policy_generation": 0,
            }
            Path(directory, workload.REPEAT_CONTEXT_NAME).write_text(
                json.dumps(context), encoding="utf-8")
            loaded = workload.read_repeat_context(
                directory, run_id="s", workload_id="w2", scenario_id=DEFENSE_ID)
            self.assertEqual(0, loaded["previous_policy_generation"])


if __name__ == "__main__":
    unittest.main()
