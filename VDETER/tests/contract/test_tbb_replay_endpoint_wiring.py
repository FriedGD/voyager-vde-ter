"""Slice A — endpoint seam·adapter dispatch·controller 전송의 실제 왕복 계약시험.

동결 명세 `three-scenario-rf-delivery-spec.md` `IMPLEMENTATION-FROZEN v1.1.2`
(SHA-256 `dfbf96952bd0b9eb7cf9bbe6b81ad5cad56bd1071a4a57862b562965ea6872b7`) §5.7.

이 시험은 계약 함수만 부르지 않고 **실제 TEST protocol 봉투**를 통과시킨다 —
`ScenarioController._command` → channel → `ServiceApiTestAdapter.handle_command`
→ `ScenarioTbbSeam.handle` → 응답. adapter의 replay cache와 peer/plan 검사도 같은
경로에서 함께 확인한다.
"""

from __future__ import annotations

import unittest

from vdeter.b210_system.control_plane import scenario_tbb
from vdeter.b210_system.control_plane.adapter import ServiceApiTestAdapter
from vdeter.b210_system.control_plane.controller import (
    TEST_PROTOCOL,
    ScenarioController,
)

_PLAN_SHA = "e" * 64
_PEER = ("127.0.0.1", 40001)

SESSION = {
    "run_id": "run-wiring",
    "endpoint_instance_id": "ep-inst-1",
    "session_generation": 3,
    "resolved_config_sha256": "a" * 64,
    "resolved_config_set_sha256": "b" * 64,
    "corpus_manifest_sha256": "c" * 64,
}


class _Clock:
    def __init__(self) -> None:
        self.raw = 1_000_000_000

    def __call__(self) -> int:
        self.raw += 1_000_000
        return self.raw


class _Channel:
    """adapter를 in-process로 부르는 transport double. 봉투는 그대로 통과한다."""

    def __init__(self, adapter: ServiceApiTestAdapter) -> None:
        self.adapter = adapter
        self.sent: list = []

    def request(self, message: dict) -> dict:
        self.sent.append(message)
        return self.adapter.handle_command(message, _PEER)


class _StubService:
    """scenario command 경로는 service를 쓰지 않는다 — 호출되면 실패시킨다."""

    def __getattr__(self, name):  # pragma: no cover
        raise AssertionError(f"scenario command가 service.{name}을 호출했다")


def _seam(*, endpoint_id: str, session=None, actions=None, monotonic=None):
    recorded: list = []

    def make(kind):
        def action(body):
            recorded.append({"kind": kind, "body": dict(body)})
            if actions and kind in actions:
                return actions[kind](body)
            return {}
        return action

    seam = scenario_tbb.ScenarioTbbSeam(
        endpoint_id=endpoint_id,
        session=session if session is not None else SESSION,
        broadcast_stop=make("broadcast_stop"),
        tx_sequence=make("tx_sequence"),
        active_snapshot=make("active_snapshot"),
        monotonic=monotonic or (lambda: 42))
    return seam, recorded


def _wire(endpoint_id="ROC", **kwargs):
    seam, recorded = _seam(endpoint_id=endpoint_id, **kwargs)
    adapter = ServiceApiTestAdapter(
        endpoint_id=endpoint_id, service=_StubService(),
        resolved_test_plan_sha256=_PLAN_SHA, authorized_controller=_PEER,
        scenario_tbb_seam=seam)
    channel = _Channel(adapter)
    controller = ScenarioController(
        run_id=SESSION["run_id"], resolved_test_plan_sha256=_PLAN_SHA,
        adapter_channels={endpoint_id: channel}, host_raw_clock=_Clock())
    return controller, adapter, seam, recorded, channel


class AdapterDispatchTest(unittest.TestCase):
    """세 command가 실제 봉투를 통과해 seam까지 도달한다."""

    def test_broadcast_stop_round_trip(self):
        controller, _a, _s, recorded, channel = _wire("ROC")
        body = scenario_tbb.build_broadcast_stop_request(SESSION, step_id="s1")
        payload = controller.scenario_tbb_command(
            "ROC", scenario_tbb.BROADCAST_STOP, body)
        self.assertEqual(payload["call_outcome"], "OK")
        self.assertEqual(payload["schema"], scenario_tbb.RESPONSE_SCHEMA)
        self.assertEqual(payload["endpoint_id"], "ROC")
        self.assertEqual(payload["phase"], "BRINGUP_STOP")
        self.assertEqual(payload["step_id"], "s1")
        self.assertEqual(len(recorded), 1)
        self.assertEqual(recorded[0]["kind"], "broadcast_stop")
        # 실제 TEST protocol 봉투를 통과했다.
        sent = channel.sent[0]
        self.assertEqual(sent["protocol"], TEST_PROTOCOL)
        self.assertEqual(sent["kind"], "command")
        self.assertEqual(sent["command_name"], scenario_tbb.BROADCAST_STOP)
        self.assertEqual(sent["endpoint_id"], "ROC")

    def test_tx_sequence_round_trip(self):
        controller, _a, _s, recorded, _c = _wire("MASS-B")
        body = scenario_tbb.build_tx_sequence_request(
            SESSION, endpoint_id="MASS-B", step_id="s2", phase="REPLAY_A",
            corpus_id="A", expected_sequence_sha256="d" * 64)
        payload = controller.scenario_tbb_command(
            "MASS-B", scenario_tbb.TX_SEQUENCE, body)
        self.assertEqual(payload["call_outcome"], "OK")
        self.assertEqual(payload["phase"], "REPLAY_A")
        self.assertEqual(recorded[0]["kind"], "tx_sequence")
        self.assertEqual(recorded[0]["body"]["corpus_id"], "A")
        self.assertEqual(recorded[0]["body"]["mode"], "ONE_SEQUENCE")

    def test_active_snapshot_round_trip_has_no_step_id(self):
        controller, _a, _s, recorded, _c = _wire("MASS-A")
        body = scenario_tbb.build_active_snapshot_request(SESSION)
        payload = controller.scenario_tbb_command(
            "MASS-A", scenario_tbb.ACTIVE_SNAPSHOT, body)
        self.assertEqual(payload["call_outcome"], "OK")
        self.assertNotIn("step_id", payload)
        self.assertNotIn("query_id", payload)
        self.assertNotIn("observation_seq", payload)
        self.assertEqual(recorded[0]["kind"], "active_snapshot")

    def test_controller_logs_without_judging(self):
        controller, _a, _s, _r, _c = _wire("ROC")
        body = scenario_tbb.build_broadcast_stop_request(SESSION, step_id="s1")
        controller.scenario_tbb_command("ROC", scenario_tbb.BROADCAST_STOP, body)
        self.assertEqual(len(controller.command_log), 1)
        entry = controller.command_log[0]
        self.assertEqual(entry["command"], scenario_tbb.BROADCAST_STOP)
        self.assertEqual(entry["call_outcome"], "OK")
        self.assertIsNone(entry["reason_code"])


class SeamAbsenceTest(unittest.TestCase):
    """seam이 없으면 세 command 전부 fail-closed다 — 활성 profile 경계."""

    def _adapter_without_seam(self):
        adapter = ServiceApiTestAdapter(
            endpoint_id="ROC", service=_StubService(),
            resolved_test_plan_sha256=_PLAN_SHA, authorized_controller=_PEER)
        channel = _Channel(adapter)
        controller = ScenarioController(
            run_id=SESSION["run_id"], resolved_test_plan_sha256=_PLAN_SHA,
            adapter_channels={"ROC": channel}, host_raw_clock=_Clock())
        return controller

    def test_every_scenario_command_is_refused(self):
        controller = self._adapter_without_seam()
        for command in scenario_tbb.COMMANDS:
            with self.subTest(command=command):
                payload = controller.scenario_tbb_command(
                    "ROC", command, {"phase": "BRINGUP_STOP"})
                self.assertEqual(payload["call_outcome"], "NOT_CALLED")
                self.assertEqual(payload["reason_code"],
                                 "SCENARIO_SEAM_NOT_PROVIDED")

    def test_switch_operation_remains_refused(self):
        """scenario seam 주입이 A→B switch capability를 열지 않는다."""
        controller = self._adapter_without_seam()
        payload = controller.tbb_switch_command(
            "ROC", "tbb_arm_switch",
            {"scenario_id": "SC-VDE-006", "scenarios_begin_utc_ns": 1})
        self.assertIn(payload.get("call_outcome"), ("NOT_CALLED", None))

    def test_scenario_seam_does_not_inject_the_switch(self):
        controller, adapter, _s, _r, _c = _wire("ROC")
        del controller
        self.assertIsNone(adapter._tbb_switch)


class SessionBindingTest(unittest.TestCase):
    """session 결속·stale·cleanup 거부 (§5.7)."""

    def _send(self, controller, endpoint_id, command, body):
        return controller.scenario_tbb_command(endpoint_id, command, body)

    def test_wrong_profile_is_refused(self):
        controller, _a, _s, recorded, _c = _wire("ROC")
        body = scenario_tbb.build_broadcast_stop_request(SESSION, step_id="s1")
        body["profile_id"] = "some-other-profile"
        payload = self._send(controller, "ROC", scenario_tbb.BROADCAST_STOP, body)
        self.assertEqual(payload["call_outcome"], "REFUSED")
        self.assertEqual(payload["reason_code"], "WRONG_PROFILE")
        self.assertEqual(recorded, [])

    def test_session_digest_mismatch_is_refused(self):
        for field in ("run_id", "resolved_config_sha256",
                      "resolved_config_set_sha256", "corpus_manifest_sha256"):
            controller, _a, _s, recorded, _c = _wire("ROC")
            body = scenario_tbb.build_broadcast_stop_request(SESSION,
                                                             step_id="s1")
            body[field] = "0" * 64
            with self.subTest(field=field):
                payload = self._send(controller, "ROC",
                                     scenario_tbb.BROADCAST_STOP, body)
                self.assertEqual(payload["call_outcome"], "REFUSED")
                self.assertEqual(payload["reason_code"],
                                 "SESSION_BINDING_MISMATCH")
                self.assertEqual(recorded, [])

    def test_stale_endpoint_instance_is_refused(self):
        controller, _a, _s, recorded, _c = _wire("ROC")
        body = scenario_tbb.build_broadcast_stop_request(SESSION, step_id="s1")
        body["endpoint_instance_id"] = "ep-inst-old"
        payload = self._send(controller, "ROC", scenario_tbb.BROADCAST_STOP, body)
        self.assertEqual(payload["reason_code"], "STALE_ENDPOINT_INSTANCE")
        self.assertEqual(recorded, [])

    def test_stale_session_generation_is_refused(self):
        controller, _a, _s, recorded, _c = _wire("ROC")
        body = scenario_tbb.build_broadcast_stop_request(SESSION, step_id="s1")
        body["session_generation"] = 2
        payload = self._send(controller, "ROC", scenario_tbb.BROADCAST_STOP, body)
        self.assertEqual(payload["reason_code"], "STALE_SESSION_GENERATION")
        self.assertEqual(recorded, [])

    def test_same_step_id_is_refused_on_second_issue(self):
        controller, _a, _s, recorded, _c = _wire("ROC")
        first = scenario_tbb.build_broadcast_stop_request(SESSION, step_id="s1")
        second = scenario_tbb.build_broadcast_stop_request(SESSION, step_id="s1")
        self.assertEqual(
            self._send(controller, "ROC", scenario_tbb.BROADCAST_STOP,
                       first)["call_outcome"], "OK")
        # 다른 command_id로 다시 보내면 adapter replay cache는 비켜가지만
        # seam의 step_id 중복 방지가 잡는다.
        payload = self._send(controller, "ROC", scenario_tbb.BROADCAST_STOP,
                             second)
        self.assertEqual(payload["call_outcome"], "REFUSED")
        self.assertEqual(payload["reason_code"], "IDEMPOTENCY_CONFLICT")
        self.assertEqual(len(recorded), 1)

    def test_mutation_after_cleanup_is_refused(self):
        controller, _a, seam, recorded, _c = _wire("ROC")
        seam.mark_cleanup()
        body = scenario_tbb.build_broadcast_stop_request(SESSION, step_id="late")
        payload = self._send(controller, "ROC", scenario_tbb.BROADCAST_STOP, body)
        self.assertEqual(payload["call_outcome"], "REFUSED")
        self.assertEqual(payload["reason_code"], "CLEANUP_ALREADY_STARTED")
        self.assertEqual(recorded, [])

    def test_snapshot_still_works_after_cleanup(self):
        """read-only 조회는 cleanup으로 막지 않는다."""
        controller, _a, seam, recorded, _c = _wire("MASS-A")
        seam.mark_cleanup()
        body = scenario_tbb.build_active_snapshot_request(SESSION)
        payload = self._send(controller, "MASS-A",
                             scenario_tbb.ACTIVE_SNAPSHOT, body)
        self.assertEqual(payload["call_outcome"], "OK")
        self.assertEqual(len(recorded), 1)

    def test_seam_error_becomes_refused_with_reason_code(self):
        def failing(body):
            raise scenario_tbb.ScenarioTbbError("PENDING_TX_TIMEOUT",
                                                "drain 실패")
        controller, _a, _s, _r, _c = _wire(
            "ROC", actions={"broadcast_stop": failing})
        body = scenario_tbb.build_broadcast_stop_request(SESSION, step_id="s1")
        payload = controller.scenario_tbb_command(
            "ROC", scenario_tbb.BROADCAST_STOP, body)
        self.assertEqual(payload["call_outcome"], "REFUSED")
        self.assertEqual(payload["reason_code"], "PENDING_TX_TIMEOUT")

    def test_unexpected_seam_exception_becomes_error(self):
        def boom(body):
            raise ValueError("장치 경계 오류")
        controller, _a, _s, _r, _c = _wire(
            "ROC", actions={"broadcast_stop": boom})
        body = scenario_tbb.build_broadcast_stop_request(SESSION, step_id="s1")
        payload = controller.scenario_tbb_command(
            "ROC", scenario_tbb.BROADCAST_STOP, body)
        self.assertEqual(payload["call_outcome"], "ERROR")
        self.assertEqual(payload["reason_code"], "ValueError")


class AdapterEnvelopeTest(unittest.TestCase):
    """기존 adapter 봉투 규칙이 scenario command에도 그대로 적용된다."""

    def test_unauthorized_peer_is_rejected(self):
        _c, adapter, _s, recorded, _ch = _wire("ROC")
        body = scenario_tbb.build_broadcast_stop_request(SESSION, step_id="s1")
        message = {
            "protocol": TEST_PROTOCOL, "kind": "command",
            "command_name": scenario_tbb.BROADCAST_STOP,
            "resolved_test_plan_sha256": _PLAN_SHA, "endpoint_id": "ROC",
            "command_id": "cid-1", "body": body,
        }
        response = adapter.handle_command(message, ("10.0.0.1", 9))
        self.assertEqual(response["status"], "REJECTED")
        self.assertEqual(recorded, [])

    def test_wrong_plan_sha_is_rejected(self):
        _c, adapter, _s, recorded, _ch = _wire("ROC")
        body = scenario_tbb.build_broadcast_stop_request(SESSION, step_id="s1")
        message = {
            "protocol": TEST_PROTOCOL, "kind": "command",
            "command_name": scenario_tbb.BROADCAST_STOP,
            "resolved_test_plan_sha256": "f" * 64, "endpoint_id": "ROC",
            "command_id": "cid-2", "body": body,
        }
        response = adapter.handle_command(message, _PEER)
        self.assertEqual(response["status"], "REJECTED")
        self.assertEqual(recorded, [])

    def test_replay_cache_returns_the_first_response(self):
        _c, adapter, _s, recorded, _ch = _wire("ROC")
        body = scenario_tbb.build_broadcast_stop_request(SESSION, step_id="s1")
        message = {
            "protocol": TEST_PROTOCOL, "kind": "command",
            "command_name": scenario_tbb.BROADCAST_STOP,
            "resolved_test_plan_sha256": _PLAN_SHA, "endpoint_id": "ROC",
            "command_id": "cid-3", "body": body, "body_sha256": None,
        }
        first = adapter.handle_command(dict(message), _PEER)
        second = adapter.handle_command(dict(message), _PEER)
        self.assertEqual(first["body"]["call_outcome"], "OK")
        self.assertEqual(second["body"], first["body"])
        # seam은 한 번만 실행됐다 — transport 재전송이 mutation을 두 번 만들지 않는다.
        self.assertEqual(len(recorded), 1)


class ConfigSetEchoIsNotEvidenceTest(unittest.TestCase):
    """echo 자체를 설정 일치의 증거로 쓰지 않는다 (사용자 확인 1건).

    endpoint는 세 endpoint를 합친 `resolved_config_set_sha256`을 계산할 수 없으므로
    응답의 그 값은 controller가 보낸 값의 **echo**다. 실제 증거는 각 endpoint가 자기
    resolved TOML bytes에서 직접 계산한 `resolved_config_sha256`이며, command 권한은
    endpoint 내부의 profile/run/session/corpus 결속으로 fail-closed 검증된다.
    """

    def test_no_response_validator_reads_the_echoed_set_digest(self):
        """어떤 validator도 echo를 PASS 기준으로 읽지 않는다."""
        import inspect

        for name in ("validate_broadcast_stop", "validate_tx_sequence",
                     "validate_active_snapshot", "validate_tx_terminal",
                     "validate_admission_terminal", "_common_response_fields"):
            source = inspect.getsource(getattr(scenario_tbb, name))
            with self.subTest(validator=name):
                self.assertNotIn("resolved_config_set_sha256", source)

    def test_recomputed_set_digest_must_match_the_trusted_expected(self):
        from vdeter.b210_system.scenarios.tbb_replay_profile import (
            resolved_config_set_sha256)

        observed = {"ROC": "1" * 64, "MASS-A": "2" * 64, "MASS-B": "3" * 64}
        lowered = {key.lower(): value for key, value in observed.items()}
        expected = resolved_config_set_sha256(
            resolved_config_sha256=lowered, manifest_sha256="c" * 64)
        # 신뢰 기대값과 일치하면 통과한다.
        self.assertEqual(
            scenario_tbb.verify_config_set(observed, manifest_sha256="c" * 64,
                                           expected=expected),
            expected)
        # endpoint 하나가 다른 config를 쓰면 재계산 값이 달라져 거부된다.
        tampered = dict(observed, **{"MASS-B": "9" * 64})
        with self.assertRaises(scenario_tbb.ScenarioTbbError) as caught:
            scenario_tbb.verify_config_set(tampered, manifest_sha256="c" * 64,
                                           expected=expected)
        self.assertEqual(caught.exception.reason_code, "CONFIG_SET_MISMATCH")

    def test_missing_endpoint_report_is_refused(self):
        from vdeter.b210_system.scenarios.tbb_replay_profile import (
            resolved_config_set_sha256)

        observed = {"ROC": "1" * 64, "MASS-A": "2" * 64, "MASS-B": "3" * 64}
        lowered = {key.lower(): value for key, value in observed.items()}
        expected = resolved_config_set_sha256(
            resolved_config_sha256=lowered, manifest_sha256="c" * 64)
        with self.assertRaises(scenario_tbb.ScenarioTbbError) as caught:
            scenario_tbb.verify_config_set({"ROC": "1" * 64},
                                           manifest_sha256="c" * 64,
                                           expected=expected)
        self.assertEqual(caught.exception.reason_code, "CONFIG_SET_MISMATCH")

    def test_endpoint_authority_is_enforced_without_the_echo(self):
        """echo가 맞아도 endpoint 내부 결속이 틀리면 거부된다."""
        controller, _a, _s, recorded, _c = _wire("ROC")
        body = scenario_tbb.build_broadcast_stop_request(SESSION, step_id="s1")
        # echo 대상 값은 그대로 두고 endpoint가 직접 아는 값만 어긋나게 한다.
        body["corpus_manifest_sha256"] = "9" * 64
        payload = controller.scenario_tbb_command(
            "ROC", scenario_tbb.BROADCAST_STOP, body)
        self.assertEqual(payload["call_outcome"], "REFUSED")
        self.assertEqual(payload["reason_code"], "SESSION_BINDING_MISMATCH")
        self.assertEqual(recorded, [], "거부된 command가 실제 동작을 실행했다")


if __name__ == "__main__":
    unittest.main()
