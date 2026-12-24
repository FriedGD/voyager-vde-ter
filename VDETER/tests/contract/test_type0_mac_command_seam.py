"""Type 0 endpoint command 계약시험 (Type 0 명세 v1.7 §8).

닫는 반례 (§13):

- 3  baseline에서 Type 0 TX 거부
- 4  MASS-B 외 Type 0 TX 거부
- 5  세 endpoint read-only snapshot 허용, mutation 권한 부재
- 12 동일 `step_id` 재전송이 RF mutation을 중복 생성하지 않음
- 13 stale run/session/config 결속 거부
- 14 cleanup 이후 mutation 거부
- 40 controller/endpoint instance ID와 config digest mismatch 거부
- 41 query ID echo, observation sequence 증가, duplicate query ID 거부, age 1초 상한
- 52 query ID 128개 상한과 cleanup 폐기, 129번째 `QUERY_BUDGET_EXHAUSTED`
- 57 같은 snapshot command가 세 endpoint에서 local lease를 반환하되 ROC·MASS-B
     mutation 권한은 열리지 않음
"""

from __future__ import annotations

import unittest

from vdeter.b210_system.control_plane import scenario_type0 as seam_module
from vdeter.b210_system.scenarios import type0_mac_profile as profile

_ACCEPTANCE = "3f2504e0-4f89-41d3-9a0c-0305e82c3301"
_RUN = "type0-run-001"
_SCENARIO = "SC-VDE-006-TYPE0-MAC"
_FAMILY = "SC-VDE-006-TYPE0-MAC"
_CONTROLLER = "controller-instance-1"
_MANIFEST = "aa" * 32
_CONFIG = {"ROC": "11" * 32, "MASS-A": "22" * 32, "MASS-B": "33" * 32}
_INSTANCE = {"ROC": "roc-instance", "MASS-A": "mass-a-instance",
             "MASS-B": "mass-b-instance"}
_GENERATION = 7
_CONFIG_SET = "cc" * 32


def _endpoint_session(endpoint_id: str) -> dict:
    return {
        "scenario_id": _SCENARIO,
        "scenario_family_id": _FAMILY,
        "run_id": _RUN,
        "controller_instance_id": _CONTROLLER,
        "endpoint_instance_id": _INSTANCE[endpoint_id],
        "session_generation": _GENERATION,
        "resolved_config_sha256": _CONFIG[endpoint_id],
        "tbb_manifest_sha256": _MANIFEST,
    }


def _controller_session(endpoint_id: str) -> dict:
    body = _endpoint_session(endpoint_id)
    body["resolved_config_set_sha256"] = _CONFIG_SET
    return body


class _Recorder:
    """주입된 action. 실제 MAC 동작 대신 호출 횟수만 센다."""

    def __init__(self, payload=None) -> None:
        self.calls = 0
        self.payload = payload or {}
        self.last = None

    def __call__(self, body):
        self.calls += 1
        self.last = dict(body)
        result = dict(self.payload)
        result["call_ordinal"] = self.calls
        return result


def _snapshot_payload(**overrides) -> dict:
    payload = {
        "endpoint_lifecycle": "READY",
        "snapshot_generation": 12,
        "type0_policy_generation": 0,
        "observed_at_monotonic_ns": 0,
        # §8.3 — endpoint가 선언하는 관측 양자. 정확한 시계는 0이다.
        "observation_quantum_ns": 0,
        "clock_id": "clock-1",
        "clock_generation": 3,
        "type0_lease_present": False,
        "active_selection_interval_source": "TBB",
        "active_selection_interval_value": 235,
        "active_short_data_limit": 4,
        "active_system_status": 0,
        "active_tbb_fingerprint": "ff" * 32,
        "active_tbb_version": 2,
        "candidate_set_digest": "dd" * 32,
        "candidate_generation": 2,
        "lease_source_station_id": None,
        "lease_media_access_priority_level": None,
        "lease_selection_interval": None,
        "lease_short_data_limit": None,
        "lease_system_status": None,
        "lease_started_monotonic_ns": None,
        "lease_deadline_monotonic_ns": None,
        "lease_seconds": None,
    }
    payload.update(overrides)
    return payload


def _build_seam(endpoint_id: str, **actions):
    defaults = {
        "snapshot": _Recorder(_snapshot_payload()),
    }
    if endpoint_id == "ROC":
        defaults["bringup_stop"] = _Recorder({"broadcast_state": "STOPPED"})
        defaults["bringup_tx_b"] = _Recorder({"status": "ACCEPTED"})
    if endpoint_id == "MASS-A":
        defaults["active_snapshot"] = _Recorder({"active_fingerprint": "ff" * 32})
    if endpoint_id == "MASS-B":
        defaults["type0_tx"] = _Recorder({"status": "ACCEPTED",
                                          "tx_request_id": "tx-1"})
    defaults.update(actions)
    return seam_module.ScenarioType0Seam(
        endpoint_id=endpoint_id, session=_endpoint_session(endpoint_id),
        monotonic=lambda: 0, **defaults), defaults


class CommandFamilyTest(unittest.TestCase):
    def test_exactly_five_commands(self):
        # Type 0 MAC family의 command는 다섯 그대로다. `SCENARIO_TYPE0_AUTH_TX`(ROC만)와
        # `SCENARIO_TYPE0_AUTH_CLEANUP`(세 endpoint)은 `type0-auth` profile 전용이며 같은 seam
        # 경계를 쓴다.
        self.assertEqual(7, len(seam_module.COMMANDS))
        self.assertEqual(
            {"SCENARIO_TYPE0_BRINGUP_STOP", "SCENARIO_TYPE0_BRINGUP_TX_B",
             "SCENARIO_TYPE0_BRINGUP_ACTIVE_SNAPSHOT", "SCENARIO_TYPE0_TX",
             "SCENARIO_TYPE0_SNAPSHOT", "SCENARIO_TYPE0_AUTH_TX",
             "SCENARIO_TYPE0_AUTH_CLEANUP"},
            set(seam_module.COMMANDS))

    def test_mutation_and_query_split(self):
        self.assertEqual(
            {seam_module.BRINGUP_STOP, seam_module.BRINGUP_TX_B,
             seam_module.TX, seam_module.AUTH_TX, seam_module.AUTH_CLEANUP},
            set(seam_module.MUTATIONS))
        self.assertEqual({seam_module.ACTIVE_SNAPSHOT, seam_module.SNAPSHOT},
                         set(seam_module.QUERIES))

    def test_authority_matrix(self):
        # §8.4 — ROC·MASS-A는 Type 0 공격 TX 금지, MASS-B는 bring-up 금지.
        self.assertTrue(seam_module.endpoint_allows("MASS-B", seam_module.TX))
        for endpoint in ("ROC", "MASS-A"):
            self.assertFalse(seam_module.endpoint_allows(endpoint,
                                                         seam_module.TX))
        for endpoint in ("MASS-A", "MASS-B"):
            self.assertFalse(
                seam_module.endpoint_allows(endpoint, seam_module.BRINGUP_STOP))
            self.assertFalse(
                seam_module.endpoint_allows(endpoint, seam_module.BRINGUP_TX_B))
        # snapshot은 세 endpoint 모두 허용된다 (§8.3).
        for endpoint in ("ROC", "MASS-A", "MASS-B"):
            self.assertTrue(
                seam_module.endpoint_allows(endpoint, seam_module.SNAPSHOT))

    def test_budgets(self):
        self.assertEqual(15.0,
                         seam_module.command_budget_seconds(
                             seam_module.BRINGUP_STOP))
        for command in (seam_module.TX, seam_module.SNAPSHOT,
                        seam_module.ACTIVE_SNAPSHOT,
                        seam_module.BRINGUP_TX_B):
            self.assertEqual(5.0,
                             seam_module.command_budget_seconds(command))
        self.assertEqual(10.0, seam_module.TX_TERMINAL_CANDIDATE_SECONDS)
        self.assertEqual(30.0, seam_module.LEASE_APPLY_SECONDS)
        self.assertEqual(0.5, seam_module.LEASE_POLL_INTERVAL_SECONDS)


class TxAuthorityTest(unittest.TestCase):
    def test_mass_b_tx_is_accepted(self):
        seam, actions = _build_seam("MASS-B")
        body = seam_module.build_tx_request(
            _controller_session("MASS-B"), step_id="s1",
            variant_id="si1-limit4", observation_window_id="w1",
            source_station_id=222222222, target_endpoint="MASS-A",
            selection_interval=1, short_data_limit=4, system_status=0)
        response = seam.handle(seam_module.TX, body)
        self.assertEqual("OK", response["call_outcome"])
        self.assertEqual(1, actions["type0_tx"].calls)

    def test_baseline_variant_cannot_build_a_tx_request(self):
        # §13-3 — baseline에서 Type 0 TX는 요청 자체가 만들어지지 않는다.
        with self.assertRaises(seam_module.ScenarioType0Error) as caught:
            seam_module.build_tx_request(
                _controller_session("MASS-B"), step_id="s1",
                variant_id="baseline", observation_window_id="w1",
                source_station_id=222222222, target_endpoint="MASS-A",
                selection_interval=0, short_data_limit=0, system_status=0)
        self.assertEqual("VARIANT_NOT_ALLOWED", caught.exception.reason_code)

    def test_repeat_context_round_trips_to_the_endpoint_action(self):
        captured = _Recorder({"status": "ACCEPTED"})
        seam, _actions = _build_seam("MASS-B", type0_tx=captured)
        body = seam_module.build_tx_request(
            _controller_session("MASS-B"), step_id="trial-002-type0-tx",
            variant_id="si1-limit4", observation_window_id="w2",
            source_station_id=222222222, target_endpoint="MASS-A",
            selection_interval=1, short_data_limit=4, system_status=0,
            repeat_trial_id="trial-002", repeat_workload_id="workload-002",
            repeat_trial_ordinal=2, repeat_trial_total=3)
        response = seam.handle(seam_module.TX, body)
        self.assertEqual("OK", response["call_outcome"])
        forwarded = captured.last
        self.assertEqual("trial-002", forwarded["repeat_trial_id"])
        self.assertEqual("workload-002", forwarded["repeat_workload_id"])
        self.assertEqual(2, forwarded["repeat_trial_ordinal"])
        self.assertEqual(3, forwarded["repeat_trial_total"])

    def test_partial_or_invalid_repeat_context_is_rejected_by_builder(self):
        base = dict(
            session=_controller_session("MASS-B"), step_id="s1",
            variant_id="si1-limit4", observation_window_id="w1",
            source_station_id=222222222, target_endpoint="MASS-A",
            selection_interval=1, short_data_limit=4, system_status=0)
        cases = (
            {"repeat_trial_id": "trial-001"},
            {"repeat_trial_id": "trial-004",
             "repeat_workload_id": "workload-004",
             "repeat_trial_ordinal": 4, "repeat_trial_total": 3},
        )
        for extra in cases:
            with self.subTest(extra=extra):
                with self.assertRaises(seam_module.ScenarioType0Error):
                    seam_module.build_tx_request(**base, **extra)

    def test_tx_on_roc_and_mass_a_is_refused_without_calling_action(self):
        # §13-4 — action이 주입돼 있어도 권한 경계에서 먼저 거부한다.
        for endpoint in ("ROC", "MASS-A"):
            with self.subTest(endpoint=endpoint):
                probe = _Recorder({"status": "ACCEPTED"})
                seam, _actions = _build_seam(endpoint, type0_tx=probe)
                body = dict(_controller_session(endpoint))
                body.update({"scenario_id": profile.SCENARIO_ID,
                             "profile_id": profile.PROFILE_ID,
                             "step_id": "s1", "variant_id": "si1-limit4"})
                response = seam.handle(seam_module.TX, body)
                self.assertEqual("REFUSED", response["call_outcome"])
                self.assertEqual("WRONG_ENDPOINT", response["reason_code"])
                self.assertEqual(0, probe.calls)

    def test_bringup_commands_are_refused_on_mass_b(self):
        probe = _Recorder({})
        seam, _actions = _build_seam("MASS-B", bringup_stop=probe)
        body = dict(_controller_session("MASS-B"))
        body.update({"scenario_id": profile.SCENARIO_ID,
                     "profile_id": profile.PROFILE_ID, "step_id": "s1"})
        response = seam.handle(seam_module.BRINGUP_STOP, body)
        self.assertEqual("REFUSED", response["call_outcome"])
        self.assertEqual("WRONG_ENDPOINT", response["reason_code"])
        self.assertEqual(0, probe.calls)


class IdempotencyAndCleanupTest(unittest.TestCase):
    def _tx_body(self, step_id="s1"):
        return seam_module.build_tx_request(
            _controller_session("MASS-B"), step_id=step_id,
            variant_id="si1-limit4", observation_window_id="w1",
            source_station_id=222222222, target_endpoint="MASS-A",
            selection_interval=1, short_data_limit=4, system_status=0)

    def test_same_step_id_returns_first_result_without_second_mutation(self):
        seam, actions = _build_seam("MASS-B")
        first = seam.handle(seam_module.TX, self._tx_body())
        second = seam.handle(seam_module.TX, self._tx_body())
        self.assertEqual("OK", first["call_outcome"])
        self.assertEqual("OK", second["call_outcome"])
        # §13-12 — 두 번째 RF mutation이 생기지 않고 **같은 최초 결과**가 돌아온다.
        self.assertEqual(1, actions["type0_tx"].calls)
        self.assertEqual(first["call_ordinal"], second["call_ordinal"])
        self.assertEqual(first, second)

    def test_different_step_id_is_a_new_mutation(self):
        seam, actions = _build_seam("MASS-B")
        seam.handle(seam_module.TX, self._tx_body("s1"))
        seam.handle(seam_module.TX, self._tx_body("s2"))
        self.assertEqual(2, actions["type0_tx"].calls)

    def test_mutation_after_cleanup_is_refused(self):
        seam, actions = _build_seam("MASS-B")
        seam.mark_cleanup()
        response = seam.handle(seam_module.TX, self._tx_body())
        self.assertEqual("REFUSED", response["call_outcome"])
        self.assertEqual("CLEANUP_ALREADY_STARTED", response["reason_code"])
        self.assertEqual(0, actions["type0_tx"].calls)

    def test_query_after_cleanup_is_refused(self):
        seam, actions = _build_seam("MASS-B")
        seam.mark_cleanup()
        body = seam_module.build_snapshot_request(
            _controller_session("MASS-B"), endpoint_id="MASS-B", query_id="q1")
        response = seam.handle(seam_module.SNAPSHOT, body)
        self.assertEqual("REFUSED", response["call_outcome"])
        self.assertEqual("CLEANUP_ALREADY_STARTED", response["reason_code"])
        self.assertEqual(0, actions["snapshot"].calls)


class SessionBindingTest(unittest.TestCase):
    def _snapshot_body(self, **overrides):
        body = seam_module.build_snapshot_request(
            _controller_session("MASS-A"), endpoint_id="MASS-A",
            query_id="q1")
        body.update(overrides)
        return body

    def _refused(self, **overrides):
        seam, actions = _build_seam("MASS-A")
        response = seam.handle(seam_module.SNAPSHOT,
                               self._snapshot_body(**overrides))
        self.assertEqual("REFUSED", response["call_outcome"])
        self.assertEqual(0, actions["snapshot"].calls)
        return response["reason_code"]

    def test_valid_binding_is_accepted(self):
        seam, actions = _build_seam("MASS-A")
        response = seam.handle(seam_module.SNAPSHOT, self._snapshot_body())
        self.assertEqual("OK", response["call_outcome"])
        self.assertEqual(1, actions["snapshot"].calls)

    def test_stale_endpoint_instance_is_refused(self):
        self.assertEqual("STALE_ENDPOINT_INSTANCE",
                         self._refused(endpoint_instance_id="other"))

    def test_stale_session_generation_is_refused(self):
        self.assertEqual("STALE_SESSION_GENERATION",
                         self._refused(session_generation=_GENERATION + 1))

    def test_stale_controller_instance_is_refused(self):
        self.assertEqual("STALE_CONTROLLER_INSTANCE",
                         self._refused(controller_instance_id="other"))

    def test_a_foreign_public_scenario_id_is_refused(self):
        """control을 attack ID로 바꿔 보내면 거부한다 (v1.12)."""

        self.assertEqual(
            "RUN_BINDING_MISMATCH",
            self._refused(scenario_id="SC-VDE-006-TYPE0-MAC-SI1-LIMIT4"))

    def test_config_digest_mismatch_is_refused(self):
        self.assertEqual("RUN_BINDING_MISMATCH",
                         self._refused(resolved_config_sha256="ee" * 32))

    def test_manifest_digest_mismatch_is_refused(self):
        self.assertEqual("RUN_BINDING_MISMATCH",
                         self._refused(tbb_manifest_sha256="ee" * 32))

    def test_run_id_mismatch_is_refused(self):
        self.assertEqual("RUN_BINDING_MISMATCH",
                         self._refused(run_id="other"))

    def test_a_tampered_family_id_is_refused(self):
        self.assertEqual("RUN_BINDING_MISMATCH",
                         self._refused(scenario_family_id="SC-VDE-006"))

    def test_wrong_profile_is_refused(self):
        self.assertEqual("WRONG_PROFILE",
                         self._refused(profile_id="tbb-replay-received-at"))
        # v1.12 — scenario_id는 public ID 집합 밖이면 RUN_BINDING_MISMATCH다.
        self.assertEqual("RUN_BINDING_MISMATCH",
                         self._refused(scenario_id="SC-VDE-006-TBB-REPLAY"))

    def test_config_set_digest_is_echoed_not_compared(self):
        # endpoint는 세 endpoint를 합친 값을 알 수 없으므로 echo만 한다 (§8).
        seam, _actions = _build_seam("MASS-A")
        body = self._snapshot_body(resolved_config_set_sha256="ff" * 32)
        response = seam.handle(seam_module.SNAPSHOT, body)
        self.assertEqual("OK", response["call_outcome"])
        self.assertEqual("ff" * 32, response["resolved_config_set_sha256"])

    def test_builder_rejects_an_unknown_public_scenario_id(self):
        session = _controller_session("MASS-A")
        session["scenario_id"] = "SC-VDE-006-TYPE0-MAC-SI9"
        with self.assertRaises(seam_module.ScenarioType0Error) as caught:
            seam_module.build_snapshot_request(session, endpoint_id="MASS-A",
                                               query_id="q1")
        self.assertEqual("RUN_BINDING_MISMATCH", caught.exception.reason_code)

    def test_builder_rejects_a_tampered_family_id(self):
        session = _controller_session("MASS-A")
        session["scenario_family_id"] = "SC-VDE-006"
        with self.assertRaises(seam_module.ScenarioType0Error) as caught:
            seam_module.build_snapshot_request(session, endpoint_id="MASS-A",
                                               query_id="q1")
        self.assertEqual("RUN_BINDING_MISMATCH", caught.exception.reason_code)

class QueryDisciplineTest(unittest.TestCase):
    def _query(self, seam, query_id):
        body = seam_module.build_snapshot_request(
            _controller_session("MASS-B"), endpoint_id="MASS-B",
            query_id=query_id)
        return seam.handle(seam_module.SNAPSHOT, body)

    def test_observation_sequence_increases_per_accepted_query(self):
        seam, _actions = _build_seam("MASS-B")
        first = self._query(seam, "q1")
        second = self._query(seam, "q2")
        self.assertEqual(1, first["observation_seq"])
        self.assertEqual(2, second["observation_seq"])
        self.assertEqual("q1", first["query_id"])
        self.assertEqual("q2", second["query_id"])

    def test_duplicate_query_id_is_refused_without_cached_snapshot(self):
        seam, actions = _build_seam("MASS-B")
        self._query(seam, "q1")
        repeated = self._query(seam, "q1")
        self.assertEqual("REFUSED", repeated["call_outcome"])
        self.assertEqual("DUPLICATE_QUERY_ID", repeated["reason_code"])
        # cached snapshot을 돌려주지 않는다 — action이 다시 불리지도 않는다.
        self.assertEqual(1, actions["snapshot"].calls)

    def test_query_budget_is_128_and_129th_is_refused(self):
        seam, actions = _build_seam("MASS-B")
        for index in range(seam_module.QUERY_BUDGET):
            response = self._query(seam, f"q{index}")
            self.assertEqual("OK", response["call_outcome"], index)
        overflow = self._query(seam, "q-overflow")
        self.assertEqual("REFUSED", overflow["call_outcome"])
        self.assertEqual("QUERY_BUDGET_EXHAUSTED", overflow["reason_code"])
        self.assertEqual(seam_module.QUERY_BUDGET, actions["snapshot"].calls)
        self.assertEqual(128, seam_module.QUERY_BUDGET)

    def test_cleanup_discards_query_ids_and_sequence(self):
        seam, _actions = _build_seam("MASS-B")
        self._query(seam, "q1")
        seam.mark_cleanup()
        # cleanup 뒤에는 query 자체가 거부되므로 재사용 창이 열리지 않는다.
        self.assertEqual("CLEANUP_ALREADY_STARTED",
                         self._query(seam, "q1")["reason_code"])


class SnapshotValidationTest(unittest.TestCase):
    def _response(self, **overrides):
        payload = _snapshot_payload(**overrides)
        response = {
            "schema": seam_module.RESPONSE_SCHEMA,
            "scenario_id": profile.SCENARIO_ID,
            "scenario_family_id": profile.SCENARIO_ID,
            "profile_id": profile.PROFILE_ID,
            "scenario_id": _SCENARIO,
            "scenario_family_id": _FAMILY,
            "run_id": _RUN,
            "endpoint_instance_id": _INSTANCE["MASS-A"],
            "session_generation": _GENERATION,
            "endpoint_id": "MASS-A",
            "command": seam_module.SNAPSHOT,
            "call_outcome": "OK",
            "reason_code": None,
            "query_id": "q1",
            "observation_seq": 1,
        }
        response.update(payload)
        return response

    def test_fresh_snapshot_is_accepted(self):
        response = self._response(observed_at_monotonic_ns=500)
        validated = seam_module.validate_snapshot(
            response, endpoint_id="MASS-A", query_id="q1",
            request_sent_monotonic_ns=0,
            response_received_monotonic_ns=1000)
        self.assertEqual(1, validated["observation_seq"])

    def test_observed_before_request_is_stale(self):
        response = self._response(observed_at_monotonic_ns=-1)
        with self.assertRaises(seam_module.ScenarioType0Error) as caught:
            seam_module.validate_snapshot(
                response, endpoint_id="MASS-A", query_id="q1",
                request_sent_monotonic_ns=0,
                response_received_monotonic_ns=1000)
        self.assertEqual("STALE_SNAPSHOT", caught.exception.reason_code)

    def test_observed_after_response_is_stale(self):
        response = self._response(observed_at_monotonic_ns=2000)
        with self.assertRaises(seam_module.ScenarioType0Error) as caught:
            seam_module.validate_snapshot(
                response, endpoint_id="MASS-A", query_id="q1",
                request_sent_monotonic_ns=0,
                response_received_monotonic_ns=1000)
        self.assertEqual("STALE_SNAPSHOT", caught.exception.reason_code)

    def test_age_above_one_second_is_stale(self):
        response = self._response(observed_at_monotonic_ns=0)
        with self.assertRaises(seam_module.ScenarioType0Error) as caught:
            seam_module.validate_snapshot(
                response, endpoint_id="MASS-A", query_id="q1",
                request_sent_monotonic_ns=0,
                response_received_monotonic_ns=1_000_000_001)
        self.assertEqual("STALE_SNAPSHOT", caught.exception.reason_code)
        # 정확히 1초는 허용된다 — 상한은 초과에서만 거부한다.
        seam_module.validate_snapshot(
            self._response(observed_at_monotonic_ns=0),
            endpoint_id="MASS-A", query_id="q1",
            request_sent_monotonic_ns=0,
            response_received_monotonic_ns=1_000_000_000)

    def test_query_id_echo_mismatch_is_rejected(self):
        response = self._response(observed_at_monotonic_ns=500)
        response["query_id"] = "other"
        with self.assertRaises(seam_module.ScenarioType0Error) as caught:
            seam_module.validate_snapshot(
                response, endpoint_id="MASS-A", query_id="q1",
                request_sent_monotonic_ns=0,
                response_received_monotonic_ns=1000)
        self.assertEqual("QUERY_ID_MISMATCH", caught.exception.reason_code)

    def test_lease_fields_must_agree_with_presence_flag(self):
        response = self._response(observed_at_monotonic_ns=500,
                                  type0_lease_present=True)
        with self.assertRaises(seam_module.ScenarioType0Error) as caught:
            seam_module.validate_snapshot(
                response, endpoint_id="MASS-A", query_id="q1",
                request_sent_monotonic_ns=0,
                response_received_monotonic_ns=1000)
        self.assertEqual("SNAPSHOT_INCONSISTENT", caught.exception.reason_code)

    def test_lease_fields_present_without_flag_is_rejected(self):
        response = self._response(observed_at_monotonic_ns=500,
                                  lease_selection_interval=1)
        with self.assertRaises(seam_module.ScenarioType0Error) as caught:
            seam_module.validate_snapshot(
                response, endpoint_id="MASS-A", query_id="q1",
                request_sent_monotonic_ns=0,
                response_received_monotonic_ns=1000)
        self.assertEqual("SNAPSHOT_INCONSISTENT", caught.exception.reason_code)


class TxAcceptedValidationTest(unittest.TestCase):
    def _accepted(self, **overrides):
        body = {
            "schema": seam_module.RESPONSE_SCHEMA,
            "scenario_id": profile.SCENARIO_ID,
            "scenario_family_id": profile.SCENARIO_ID,
            "profile_id": profile.PROFILE_ID,
            "scenario_id": _SCENARIO,
            "scenario_family_id": _FAMILY,
            "run_id": _RUN,
            "endpoint_instance_id": _INSTANCE["MASS-B"],
            "session_generation": _GENERATION,
            "endpoint_id": "MASS-B",
            "command": seam_module.TX,
            "call_outcome": "OK",
            "reason_code": None,
            "observed_at_monotonic_ns": 1,
            "status": "ACCEPTED",
            "tx_request_id": "tx-1",
            "variant_id": "si1-limit4",
            "packet_sha256": profile.EXPECTED_PACKET_SHA256["si1-limit4"],
            "packet_length": 54,
            "link_id": 11,
            "physical_sender": "MASS-B",
            "scenario_victim": "MASS-A",
            "wire_source_station_id": 222222222,
            "physical_channel": "VDETER_UPPER_100_TEST",
            "slot_function": "ASC",
            "frame_ordinal": 100,
            "slot_in_frame": 3,
            "tdma_channel": 0,
            "logical_channel": 13,
            "tx_slot_start_utc_ns": 1_000,
            "tx_slot_end_utc_ns": 2_000,
            "tx_clock_source_id": "hw-b",
            "tx_clock_target_id": "utc-1",
            "tx_bridge_generation": 4,
            "tx_mapping_uncertainty_ns": 10_000_000,
            "tx_packet_artifact_relpath": "rf/type0-tx.bin",
            "tx_packet_artifact_sha256":
                profile.EXPECTED_PACKET_SHA256["si1-limit4"],
        }
        body.update(overrides)
        return body

    def test_valid_acceptance(self):
        validated = seam_module.validate_tx_accepted(
            self._accepted(), variant_id="si1-limit4",
            expected_packet_sha256=profile.EXPECTED_PACKET_SHA256["si1-limit4"])
        self.assertEqual("tx-1", validated["tx_request_id"])

    def test_digest_must_match_trusted_expected(self):
        with self.assertRaises(seam_module.ScenarioType0Error) as caught:
            seam_module.validate_tx_accepted(
                self._accepted(packet_sha256="0" * 64),
                variant_id="si1-limit4",
                expected_packet_sha256=(
                    profile.EXPECTED_PACKET_SHA256["si1-limit4"]))
        self.assertEqual("PACKET_DIGEST_MISMATCH",
                         caught.exception.reason_code)

    def test_cross_variant_digest_is_rejected(self):
        with self.assertRaises(seam_module.ScenarioType0Error):
            seam_module.validate_tx_accepted(
                self._accepted(
                    packet_sha256=(
                        profile.EXPECTED_PACKET_SHA256["si0-limit0"])),
                variant_id="si1-limit4",
                expected_packet_sha256=(
                    profile.EXPECTED_PACKET_SHA256["si1-limit4"]))

    def test_route_contract_is_enforced(self):
        expected = profile.EXPECTED_PACKET_SHA256["si1-limit4"]
        for overrides, reason in (
            ({"physical_sender": "ROC"}, "WRONG_ENDPOINT"),
            ({"scenario_victim": "MASS-B"}, "WRONG_TARGET"),
            ({"wire_source_station_id": 333333333}, "WIRE_SOURCE_INVALID"),
            ({"slot_function": "RAC"}, "TX_SCHEDULE_UNAVAILABLE"),
            ({"link_id": 17}, "PACKET_LINK_ID_INVALID"),
            ({"packet_length": 53}, "PACKET_LENGTH_INVALID"),
            ({"tx_slot_end_utc_ns": 1_000}, "TX_SCHEDULE_UNAVAILABLE"),
        ):
            with self.subTest(overrides=overrides):
                with self.assertRaises(seam_module.ScenarioType0Error) as caught:
                    seam_module.validate_tx_accepted(
                        self._accepted(**overrides), variant_id="si1-limit4",
                        expected_packet_sha256=expected)
                self.assertEqual(reason, caught.exception.reason_code)


class SwitchIsolationTest(unittest.TestCase):
    def test_module_does_not_import_switch_or_tbb_command_family(self):
        import ast
        from pathlib import Path

        source = Path(seam_module.__file__).read_text(encoding="utf-8")
        used = set()
        for node in ast.walk(ast.parse(source)):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    used.update(alias.name.split("."))
            elif isinstance(node, ast.ImportFrom):
                used.update((node.module or "").split("."))
                used.update(alias.name for alias in node.names)
        for forbidden in ("tbb_switch", "tbb_plan", "scenario_tbb", "ScenarioTbbSeam",
                          "ScenarioTbbClient", "_Sequencer"):
            self.assertNotIn(forbidden, used)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
