"""Slice C 보완 — scenario command별 timeout 예산이 **실제 channel 경로**에 적용되는가.

동결 명세 `three-scenario-rf-delivery-spec.md` `IMPLEMENTATION-FROZEN v1.1.2`
(SHA-256 `dfbf96952bd0b9eb7cf9bbe6b81ad5cad56bd1071a4a57862b562965ea6872b7`) §6.7.

실측한 출발점: `apps/mass_roc_workload_controller.py::_AdapterChannel`의 기본
`timeout_s`는 **300초**이고 1초 예산은 A→B arm(`tbb_arm_switch`) 하나에만 준다.
`SCENARIO_TBB_*`는 그 대상이 아니므로 scenario command가 일반 service command처럼
300초를 받았다.

고정하는 계약:

| command | 예산 | 성격 |
|---|---:|---|
| `SCENARIO_TBB_BROADCAST_STOP` | 15초 | sequence drain 포함 **end-to-end** |
| `SCENARIO_TBB_TX_SEQUENCE` | 5초 | 응답만 |
| `SCENARIO_TBB_ACTIVE_SNAPSHOT` | 5초 | 응답만 |

내부 retry 없음. timeout 뒤 같은 command를 자동 재전송하지 않는다.

예산 자체가 초 단위라 실제로 기다리면 시험이 느려진다. 그래서 channel double이
**주어진 예산을 논리적으로 집행**한다 — 모의 소요가 예산을 넘으면 `TimeoutError`다.
예산 **값**과 **전달 여부**, 그리고 재전송 횟수를 판정한다.
"""

from __future__ import annotations

import importlib.util
import sys
import unittest
from pathlib import Path

from vdeter.b210_system.control_plane import scenario_tbb
from vdeter.b210_system.control_plane.controller import ScenarioController

_REPO_ROOT = Path(__file__).resolve().parents[3]
_MRW_PATH = _REPO_ROOT / "apps" / "mass_roc_workload_controller.py"

_PLAN_SHA = "e" * 64

SESSION = {
    "run_id": "run-budget",
    "endpoint_instance_id": "ep-budget",
    "session_generation": 2,
    "resolved_config_sha256": "a" * 64,
    "resolved_config_set_sha256": "b" * 64,
    "corpus_manifest_sha256": "c" * 64,
}


def _load_workload_controller():
    """owner가 쓰는 `_AdapterChannel`을 경로로 불러온다 — `apps`는 package가 아니다."""
    spec = importlib.util.spec_from_file_location(
        "mass_roc_workload_controller_for_budget_tests", _MRW_PATH)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


workload_controller = _load_workload_controller()


class _Clock:
    def __init__(self) -> None:
        self.raw = 1_000_000_000

    def __call__(self) -> int:
        self.raw += 1_000_000
        return self.raw


class _BudgetChannel:
    """주어진 per-call 예산을 논리적으로 집행하는 channel double.

    `simulated_seconds`가 예산을 넘으면 `TimeoutError`다. 재전송 여부를 세기 위해
    모든 호출을 기록한다.
    """

    def __init__(self, *, simulated_seconds: float = 0.0) -> None:
        self.simulated_seconds = simulated_seconds
        self.calls: list = []

    def request(self, message: dict, *, timeout: float | None = None) -> dict:
        self.calls.append({"command_name": message.get("command_name"),
                           "timeout": timeout,
                           "command_id": message.get("command_id")})
        if timeout is not None and self.simulated_seconds > timeout:
            raise TimeoutError(
                f"simulated {self.simulated_seconds}s exceeds budget {timeout}s")
        return {"status": "COMPLETED",
                "body": {"call_outcome": "OK", "reason_code": None}}


class _LegacyChannel:
    """per-call 예산을 받지 않는 구형 transport double."""

    def __init__(self) -> None:
        self.calls: list = []

    def request(self, message: dict) -> dict:
        self.calls.append(message.get("command_name"))
        return {"status": "COMPLETED",
                "body": {"call_outcome": "OK", "reason_code": None}}


def _controller(channel, endpoint_id="ROC"):
    return ScenarioController(
        run_id=SESSION["run_id"], resolved_test_plan_sha256=_PLAN_SHA,
        adapter_channels={endpoint_id: channel}, host_raw_clock=_Clock())


class BudgetTableTest(unittest.TestCase):
    """§6.7 예산 값을 숫자로 고정한다."""

    def test_stop_gets_the_drain_budget(self):
        self.assertEqual(
            scenario_tbb.command_budget_seconds(scenario_tbb.BROADCAST_STOP),
            15.0)
        self.assertEqual(scenario_tbb.BROADCAST_DRAIN_SECONDS, 15.0)

    def test_the_other_two_get_the_response_budget(self):
        for command in (scenario_tbb.TX_SEQUENCE, scenario_tbb.ACTIVE_SNAPSHOT):
            with self.subTest(command=command):
                self.assertEqual(
                    scenario_tbb.command_budget_seconds(command), 5.0)
        self.assertEqual(scenario_tbb.COMMAND_RESPONSE_SECONDS, 5.0)

    def test_the_stop_budget_is_not_a_serial_sum(self):
        """endpoint 내부 drain 예산과 controller 외부 deadline을 더하지 않는다.

        둘 다 15초이고 controller의 시계가 **먼저** 출발하므로(요청이 endpoint에
        닿기 전에 deadline을 찍는다) 실제 상한은 하나의 15초다. 30초가 되는 경로가
        없음을 값으로 고정한다.
        """
        from vdeter.b210_system.control_plane.scenario_tbb import (
            BROADCAST_DRAIN_SECONDS,
            command_budget_seconds,
        )

        controller_budget = command_budget_seconds(scenario_tbb.BROADCAST_STOP)
        endpoint_budget = BROADCAST_DRAIN_SECONDS
        self.assertEqual(controller_budget, endpoint_budget)
        self.assertEqual(controller_budget, 15.0)
        self.assertNotEqual(controller_budget,
                            controller_budget + endpoint_budget)
        # controller 예산이 endpoint 예산보다 작지 않으므로 endpoint가 먼저 구조화
        # 거부를 낼 기회가 있고, 초과 시에는 controller가 전체를 15초로 끊는다.
        self.assertGreaterEqual(controller_budget, endpoint_budget)

    def test_the_stop_budget_covers_the_measured_worst_case_drain(self):
        """최악 drain 7.2초가 15초 안에 들고 5초는 넘는다 (§6.6 실측)."""
        from vdeter.mac.access import SlotFunction
        from vdeter.mac.tbb import STAGE4_BBSC_BOOTSTRAP_V1
        from vdeter.mac.tdma import FRAME_NANOSECONDS

        bbsc = [slot for slot in STAGE4_BBSC_BOOTSTRAP_V1.slots
                if slot.function is SlotFunction.BBSC and slot.transmit_enabled]
        self.assertEqual(len(bbsc), 1)
        worst_case = 3 * FRAME_NANOSECONDS / 1e9
        self.assertAlmostEqual(worst_case, 7.2, places=9)
        self.assertGreater(worst_case, scenario_tbb.COMMAND_RESPONSE_SECONDS)
        self.assertLess(worst_case, scenario_tbb.BROADCAST_DRAIN_SECONDS)


class BudgetReachesTheChannelTest(unittest.TestCase):
    """예산이 실제로 channel 호출까지 전달되는가."""

    def test_stop_passes_fifteen_seconds(self):
        channel = _BudgetChannel()
        controller = _controller(channel)
        body = scenario_tbb.build_broadcast_stop_request(SESSION, step_id="s1")
        controller.scenario_tbb_command("ROC", scenario_tbb.BROADCAST_STOP, body)
        self.assertEqual(len(channel.calls), 1)
        self.assertEqual(channel.calls[0]["timeout"], 15.0)
        entry = controller.command_log[-1]
        self.assertEqual(entry["budget_millis"], 15_000)
        self.assertTrue(entry["budget_enforced"])

    def test_tx_sequence_passes_five_seconds(self):
        channel = _BudgetChannel()
        controller = _controller(channel, "MASS-B")
        body = scenario_tbb.build_tx_sequence_request(
            SESSION, endpoint_id="MASS-B", step_id="s2", phase="REPLAY_A",
            corpus_id="A", expected_sequence_sha256="d" * 64)
        controller.scenario_tbb_command("MASS-B", scenario_tbb.TX_SEQUENCE, body)
        self.assertEqual(channel.calls[0]["timeout"], 5.0)
        self.assertEqual(controller.command_log[-1]["budget_millis"], 5_000)

    def test_active_snapshot_passes_five_seconds(self):
        channel = _BudgetChannel()
        controller = _controller(channel, "MASS-A")
        body = scenario_tbb.build_active_snapshot_request(SESSION)
        controller.scenario_tbb_command(
            "MASS-A", scenario_tbb.ACTIVE_SNAPSHOT, body)
        self.assertEqual(channel.calls[0]["timeout"], 5.0)

    def test_a_legacy_channel_is_not_claimed_as_enforced(self):
        """예산을 받지 않는 transport에는 적용했다고 기록하지 않는다."""
        channel = _LegacyChannel()
        controller = _controller(channel)
        body = scenario_tbb.build_broadcast_stop_request(SESSION, step_id="s1")
        controller.scenario_tbb_command("ROC", scenario_tbb.BROADCAST_STOP, body)
        entry = controller.command_log[-1]
        self.assertFalse(entry["budget_enforced"])
        self.assertEqual(entry["budget_millis"], 15_000)


class TimeoutWithoutRetryTest(unittest.TestCase):
    """예산 초과는 run 실패이고 자동 재전송이 없다 (§6.7)."""

    def _expect_timeout(self, endpoint_id, command, body, *, simulated):
        channel = _BudgetChannel(simulated_seconds=simulated)
        controller = _controller(channel, endpoint_id)
        with self.assertRaises(TimeoutError):
            controller.scenario_tbb_command(endpoint_id, command, body)
        # 재전송 0 — 같은 command를 다시 보내지 않는다.
        self.assertEqual(len(channel.calls), 1,
                         f"자동 재전송 {len(channel.calls) - 1}건")
        return channel

    def test_stop_within_the_budget_succeeds(self):
        """7.2초 drain은 15초 예산 안에서 성공한다."""
        channel = _BudgetChannel(simulated_seconds=7.2)
        controller = _controller(channel)
        body = scenario_tbb.build_broadcast_stop_request(SESSION, step_id="s1")
        payload = controller.scenario_tbb_command(
            "ROC", scenario_tbb.BROADCAST_STOP, body)
        self.assertEqual(payload["call_outcome"], "OK")
        self.assertEqual(len(channel.calls), 1)

    def test_stop_over_fifteen_seconds_times_out_without_retry(self):
        body = scenario_tbb.build_broadcast_stop_request(SESSION, step_id="s1")
        self._expect_timeout("ROC", scenario_tbb.BROADCAST_STOP, body,
                             simulated=15.1)

    def test_tx_sequence_over_five_seconds_times_out_without_retry(self):
        body = scenario_tbb.build_tx_sequence_request(
            SESSION, endpoint_id="MASS-B", step_id="s2", phase="REPLAY_A",
            corpus_id="A", expected_sequence_sha256="d" * 64)
        self._expect_timeout("MASS-B", scenario_tbb.TX_SEQUENCE, body,
                             simulated=5.1)

    def test_active_snapshot_over_five_seconds_times_out(self):
        body = scenario_tbb.build_active_snapshot_request(SESSION)
        self._expect_timeout("MASS-A", scenario_tbb.ACTIVE_SNAPSHOT, body,
                             simulated=5.1)

    def test_a_seven_second_tx_sequence_is_refused_by_the_five_second_budget(self):
        """drain 예산은 stop 전용이다 — TX_SEQUENCE가 15초를 물려받지 않는다."""
        body = scenario_tbb.build_tx_sequence_request(
            SESSION, endpoint_id="ROC", step_id="s3", phase="BASELINE_B",
            corpus_id="B", expected_sequence_sha256="d" * 64)
        self._expect_timeout("ROC", scenario_tbb.TX_SEQUENCE, body,
                             simulated=7.2)


class _RecordingClient:
    """`_AdapterChannel`이 socket으로 넘기는 예산을 그대로 기록한다.

    `_AdapterChannel._request_locked`가 `command_id` 일치로 응답을 짝지으므로 double도
    그 모양을 지킨다 — production이 읽는 field를 시험 double이 비워 두면 안 된다.
    """

    def __init__(self) -> None:
        self.sent: list = []
        self._last_command_id = None

    def send_bounded(self, message: dict, *, timeout: float) -> None:
        self.sent.append({"command_name": message.get("command_name"),
                          "timeout": timeout})
        self._last_command_id = message.get("command_id")

    def recv(self, timeout=None):
        return {"status": "COMPLETED", "command_id": self._last_command_id,
                "body": {}}


class AdapterChannelBudgetTest(unittest.TestCase):
    """실제 owner channel(`_AdapterChannel`)이 예산을 socket까지 내린다."""

    def test_per_call_budget_reaches_the_socket(self):
        client = _RecordingClient()
        channel = workload_controller._AdapterChannel(client)
        channel.request({"command_name": scenario_tbb.BROADCAST_STOP,
                         "command_id": "cmd-stop"}, timeout=15.0)
        self.assertEqual(len(client.sent), 1)
        # socket 예산은 lock 획득 시간을 뺀 잔여이므로 15초 이하이고 0보다 크다.
        self.assertGreater(client.sent[0]["timeout"], 0.0)
        self.assertLessEqual(client.sent[0]["timeout"], 15.0)

    def test_existing_service_command_budget_is_unchanged(self):
        """예산을 주지 않으면 기존 300초 규칙 그대로다."""
        client = _RecordingClient()
        channel = workload_controller._AdapterChannel(client)
        channel.request({"command_name": "invoke_service_inline",
                         "command_id": "cmd-svc"})
        budget = client.sent[0]["timeout"]
        self.assertGreater(budget, 290.0, "기존 service 예산이 줄었다")
        self.assertLessEqual(budget, 300.0)

    def test_switch_command_budget_is_unchanged(self):
        """A→B arm 1초 규칙은 그대로이고, 그 밖의 이름은 이 규칙을 받지 않는다."""
        client = _RecordingClient()
        channel = workload_controller._AdapterChannel(client)
        channel.request({"command_name": "tbb_arm_switch",
                         "command_id": "cmd-switch"})
        budget = client.sent[0]["timeout"]
        self.assertGreater(budget, 0.0)
        self.assertLessEqual(budget, 1.0, "A→B arm 예산이 늘었다")
        channel.request({"command_name": "tbb_arm_switch_extra",
                         "command_id": "cmd-other"})
        self.assertGreater(client.sent[1]["timeout"], 290.0,
                           "이름이 비슷한 다른 명령이 1초 예산을 받았다")

    def test_default_channel_timeout_constant_is_untouched(self):
        import inspect

        signature = inspect.signature(
            workload_controller._AdapterChannel.__init__)
        self.assertEqual(signature.parameters["timeout_s"].default, 300.0,
                         "기존 기본 예산을 바꾸면 service command 의미가 달라진다")


if __name__ == "__main__":
    unittest.main()
