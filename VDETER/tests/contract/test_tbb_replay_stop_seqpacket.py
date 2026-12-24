"""Slice C 보완 — **실제** `SOCK_SEQPACKET` transport와 두 thread 동시 동작 시험.

동결 명세 `three-scenario-rf-delivery-spec.md` `IMPLEMENTATION-FROZEN v1.1.2`
(SHA-256 `dfbf96952bd0b9eb7cf9bbe6b81ad5cad56bd1071a4a57862b562965ea6872b7`)
§5.7·§6.3·§6.4·§6.7.

`test_tbb_replay_broadcaster_stop_production.py`의 `InProcessEnvelopeStopTest`는
`adapter.handle_command()`를 직접 부르는 **in-process** 시험이다. 이 파일은 그것과
달리 실제 transport와 실제 thread 경계를 지난다.

```text
SeqPacketClient (주 thread)
  -> 실제 Unix SOCK_SEQPACKET
  -> launcher `_serve_test_adapter_peers` serve loop thread
  -> ServiceApiTestAdapter
  -> ScenarioTbbSeam
  -> broadcast-stop action
  -> (별도) MAC pump thread 가 drain 을 진행
  -> response
```

**Windows skip 사유.** `AF_UNIX`/`SOCK_SEQPACKET`과 `SO_PEERCRED`(`peer_credentials`)
및 `os.getuid()`는 Windows CPython에 없다. `SeqPacketServer.__init__`이
`socket.SOCK_SEQPACKET`에서, `accept()`가 peer credential 조회에서 바로 실패한다.
가짜 transport로 대체하지 않는다 — POSIX(Linux·WSL)에서 실행하고 Windows에서는
건너뛴다. Pi·RF는 이 시험에서 사용하지 않는다.
"""

from __future__ import annotations

import importlib.util
import os
import socket
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

_POSIX_SEQPACKET = (
    hasattr(socket, "AF_UNIX")
    and hasattr(socket, "SOCK_SEQPACKET")
    and hasattr(os, "getuid")
)
_SKIP_REASON = (
    "실제 SOCK_SEQPACKET 시험은 POSIX 전용이다 — Windows에는 AF_UNIX/"
    "SOCK_SEQPACKET·SO_PEERCRED·os.getuid()가 없다. WSL 또는 Linux에서 실행한다."
)

_VDETER_ROOT = Path(__file__).resolve().parents[2]
_LAUNCHER_PATH = _VDETER_ROOT / "apps" / "endpoint_launcher.py"

_PLAN_SHA = "e" * 64


def _load_launcher():
    spec = importlib.util.spec_from_file_location(
        "endpoint_launcher_for_seqpacket_tests", _LAUNCHER_PATH)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


class _Resolved:
    def __init__(self):
        from vdeter.b210_system.control_plane.scenario_tbb import PROFILE_ID

        self.scenario_profile_id = PROFILE_ID
        self.tbb_selection_policy = "received_at"
        self.scenario_corpus_manifest_sha256 = "c" * 64


class _StubService:
    def __getattr__(self, name):  # pragma: no cover
        raise AssertionError(f"scenario command가 service.{name}을 호출했다")


class _HostClock:
    def __init__(self) -> None:
        self.raw = 1_000_000_000

    def __call__(self) -> int:
        self.raw += 1_000_000
        return self.raw


@unittest.skipUnless(_POSIX_SEQPACKET, _SKIP_REASON)
class RealSeqPacketStopTest(unittest.TestCase):
    """실제 socket + 실제 serve thread + 실제 pump thread."""

    def setUp(self):
        from tests.support.stage4 import (
            build_stage4_software_group,
            drive_stage4_group,
            start_stage4_group,
        )
        from vdeter.b210_system.deployment import ROC_STATION_ID

        self.launcher = _load_launcher()
        self.drive = drive_stage4_group
        self.clock, self.endpoints = build_stage4_software_group(with_type0=False)
        self.roc = next(
            endpoint for endpoint in self.endpoints
            if endpoint.dependencies.configuration.endpoint.station_id
            == ROC_STATION_ID)
        start_stage4_group(self.clock, self.endpoints)
        self.coordinator = self.roc.stage4.mac.coordinator

        self._temp = tempfile.TemporaryDirectory()
        self.addCleanup(self._temp.cleanup)
        config = Path(self._temp.name) / "roc.toml"
        config.write_bytes(b"[endpoint]\n")
        self.config_path = str(config)

        self._stop_event = threading.Event()
        self.addCleanup(self._stop_event.set)
        self._pump_started = threading.Event()
        self._threads: list = []

    def tearDown(self):
        self._stop_event.set()
        for thread in self._threads:
            thread.join(5.0)

    # --- 실제 pump thread ---------------------------------------------------
    def _start_pump_thread(self):
        """launcher `_pump_thread`에 해당하는 실제 별도 thread.

        launcher는 40ms마다 `advance_clock`/`fire_due_timers`/`pump`를 돌린다. software
        group에서는 같은 순서를 `drive_stage4_group`이 수행하므로 그것을 주기 실행한다.
        """
        def loop():
            self._pump_started.set()
            while not self._stop_event.is_set():
                self.drive(self.clock, self.endpoints, 1)
                time.sleep(0.004)

        thread = threading.Thread(target=loop, name="mac-pump", daemon=True)
        self._threads.append(thread)
        thread.start()
        self.assertTrue(self._pump_started.wait(5.0), "pump thread가 기동하지 않았다")
        return thread

    # --- 실제 serve loop thread --------------------------------------------
    def _start_socket_server(self):
        from vdeter.b210_system.control_plane.adapter import ServiceApiTestAdapter
        from vdeter.b210_system.transport import SeqPacketServer

        seam, switch = self.launcher.build_scenario_tbb_seam(
            endpoint_id="ROC", endpoint=self.roc, resolved=_Resolved(),
            config_path=self.config_path, run_id="run-seqpacket",
            session_generation=3, tbb_switch="SWITCH")
        self.assertIsNone(switch, "활성 profile에서 A→B switch capability를 주입하면 안 된다")
        self.seam = seam

        uid = os.getuid()
        adapter = ServiceApiTestAdapter(
            endpoint_id="ROC", service=_StubService(),
            resolved_test_plan_sha256=_PLAN_SHA, authorized_controller=(uid,),
            scenario_tbb_seam=seam)
        # socket 경로는 108 byte 상한이 있으므로 짧게 둔다.
        socket_path = os.path.join(self._temp.name, "roc.sock")
        server = SeqPacketServer(socket_path)
        self.addCleanup(server.close)

        errors: list = []

        def serve():
            try:
                self.launcher._serve_test_adapter_peers(
                    server, adapter, expected_uid=uid,
                    stop_event=self._stop_event)
            except BaseException as error:  # noqa: BLE001
                errors.append(error)

        thread = threading.Thread(target=serve, name="test-adapter", daemon=True)
        self._threads.append(thread)
        thread.start()
        self.serve_errors = errors
        return socket_path, thread

    def _session(self):
        from vdeter.b210_system.control_plane.scenario_tbb import (
            PROFILE_ID,
            SCENARIO_ID,
        )

        return dict(self.seam._session, scenario_id=SCENARIO_ID,
                    profile_id=PROFILE_ID,
                    resolved_config_set_sha256="b" * 64)

    def test_stop_over_a_real_socket_with_a_concurrent_pump_thread(self):
        from vdeter.b210_system.control_plane import scenario_tbb
        from vdeter.b210_system.control_plane.controller import (
            TEST_PROTOCOL,
            ScenarioController,
        )
        from vdeter.b210_system.transport import SeqPacketClient
        from vdeter.common.events import InternalEventType

        pump_thread = self._start_pump_thread()
        socket_path, serve_thread = self._start_socket_server()

        # 두 thread가 동시에 살아 있다.
        self.assertTrue(pump_thread.is_alive())
        for _ in range(100):
            if os.path.exists(socket_path):
                break
            time.sleep(0.02)
        self.assertTrue(os.path.exists(socket_path), "socket이 생성되지 않았다")

        # 진행 중 sequence 지점에서 요청한다 — 최악 drain 구간이다.
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            broadcast = self.coordinator.state.tbb_broadcast
            if (broadcast.next_fragment_index == 2
                    and broadcast.pending_command_id is not None):
                break
            time.sleep(0.005)

        client = SeqPacketClient(socket_path)
        self.addCleanup(client.close)
        channel = _SocketChannel(client)
        controller = ScenarioController(
            run_id="run-seqpacket", resolved_test_plan_sha256=_PLAN_SHA,
            adapter_channels={"ROC": channel}, host_raw_clock=_HostClock())

        body = scenario_tbb.build_broadcast_stop_request(
            self._session(), step_id="tbb-broadcast-stop")
        began = time.monotonic()
        payload = controller.scenario_tbb_command(
            "ROC", scenario_tbb.BROADCAST_STOP, body)
        elapsed = time.monotonic() - began

        self.assertEqual(self.serve_errors, [], f"serve thread 예외: {self.serve_errors}")
        # 실제 socket 왕복으로 응답을 받았다.
        self.assertEqual(channel.sent[0]["protocol"], TEST_PROTOCOL)
        self.assertTrue(channel.received, "socket 응답을 받지 못했다")

        # `NOT_CALLED`가 아니라 규범 응답이다.
        self.assertEqual(payload["call_outcome"], "OK",
                         f"reason={payload.get('reason_code')}")
        validated = scenario_tbb.validate_broadcast_stop(payload)
        self.assertEqual(validated["broadcast_state"], "STOPPED")
        self.assertEqual(validated["pending_tx"], 0)
        self.assertEqual(validated["stop_outcome"],
                         "SEQUENCE_COMPLETED_THEN_STOPPED")

        # end-to-end 예산 안에서 끝났다 — deadlock 없음의 실측 근거다.
        self.assertLess(elapsed, scenario_tbb.BROADCAST_DRAIN_SECONDS,
                        f"실측 {elapsed:.3f}s가 15초 예산을 넘었다")
        self.assertEqual(controller.command_log[-1]["budget_millis"], 15_000)
        self.assertTrue(controller.command_log[-1]["budget_enforced"])
        self.measured_elapsed = elapsed
        # 실측 elapsed를 남긴다 — end-to-end 예산과의 관계를 숫자로 보고하기 위한 것이며
        # 판정은 위 assert가 한다. `pytest -s`로 볼 수 있다.
        print(f"[seqpacket] stop end-to-end elapsed={elapsed:.3f}s "
              f"budget={scenario_tbb.BROADCAST_DRAIN_SECONDS}s "
              f"log={controller.command_log[-1]['elapsed_millis']}ms",
              file=sys.stderr, flush=True)

        # 두 thread가 여전히 살아 있다 — 어느 쪽도 막히지 않았다.
        self.assertTrue(pump_thread.is_alive(), "pump thread가 죽었다")
        self.assertTrue(serve_thread.is_alive(), "serve thread가 죽었다")

        # 이후 새 자동 TX가 없다.
        bus = self.roc.dependencies.internal_event_sink

        def bursts():
            return [event.correlation.packet_id.value
                    for event in bus.events_of(InternalEventType.BURST_SCHEDULED)
                    if event.correlation is not None
                    and event.correlation.packet_id is not None]

        settled = bursts()
        time.sleep(0.5)  # pump thread가 계속 돌아가는 동안 관찰한다.
        self.assertEqual(bursts(), settled, "정지 뒤 새 fragment가 나갔다")
        self.assertEqual(
            self.coordinator.tbb_broadcast_report()["pending_tx"], 0)

    def test_other_endpoint_over_a_real_socket_is_fail_closed(self):
        """MASS-A seam에는 action이 없어 실제 socket 왕복도 `NOT_CALLED`다."""
        from vdeter.b210_system.control_plane import scenario_tbb
        from vdeter.b210_system.control_plane.adapter import ServiceApiTestAdapter
        from vdeter.b210_system.control_plane.controller import ScenarioController
        from vdeter.b210_system.transport import SeqPacketClient, SeqPacketServer

        self._start_pump_thread()
        seam, _switch = self.launcher.build_scenario_tbb_seam(
            endpoint_id="MASS-A", endpoint=self.roc, resolved=_Resolved(),
            config_path=self.config_path, run_id="run-seqpacket-mass",
            session_generation=3, tbb_switch="SWITCH")
        uid = os.getuid()
        adapter = ServiceApiTestAdapter(
            endpoint_id="MASS-A", service=_StubService(),
            resolved_test_plan_sha256=_PLAN_SHA, authorized_controller=(uid,),
            scenario_tbb_seam=seam)
        socket_path = os.path.join(self._temp.name, "mass-a.sock")
        server = SeqPacketServer(socket_path)
        self.addCleanup(server.close)

        def serve():
            try:
                self.launcher._serve_test_adapter_peers(
                    server, adapter, expected_uid=uid,
                    stop_event=self._stop_event)
            except BaseException:  # noqa: BLE001 - tearDown이 정리한다
                pass

        thread = threading.Thread(target=serve, daemon=True)
        self._threads.append(thread)
        thread.start()
        for _ in range(100):
            if os.path.exists(socket_path):
                break
            time.sleep(0.02)

        client = SeqPacketClient(socket_path)
        self.addCleanup(client.close)
        controller = ScenarioController(
            run_id="run-seqpacket-mass", resolved_test_plan_sha256=_PLAN_SHA,
            adapter_channels={"MASS-A": _SocketChannel(client)},
            host_raw_clock=_HostClock())
        session = dict(seam._session,
                       scenario_id=scenario_tbb.SCENARIO_ID,
                       profile_id=scenario_tbb.PROFILE_ID,
                       resolved_config_set_sha256="b" * 64)
        payload = controller.scenario_tbb_command(
            "MASS-A", scenario_tbb.BROADCAST_STOP,
            scenario_tbb.build_broadcast_stop_request(session, step_id="s-x"))
        self.assertEqual(payload["call_outcome"], "NOT_CALLED")
        self.assertEqual(payload["reason_code"], "SCENARIO_SEAM_NOT_PROVIDED")
        self.assertFalse(
            self.coordinator.state.tbb_broadcast.auto_stop_requested)


class _SocketChannel:
    """실제 `SeqPacketClient` 위의 per-call 예산 channel.

    `_AdapterChannel`과 같은 계약(`request(message, *, timeout=None)`)을 지킨다 —
    controller가 예산을 넘길 수 있어야 한다.
    """

    def __init__(self, client) -> None:
        self._client = client
        self.sent: list = []
        self.received: list = []

    def request(self, message: dict, *, timeout: float | None = None) -> dict:
        self.sent.append(message)
        response = self._client.request(message, timeout=timeout)
        self.received.append(response)
        return response


if __name__ == "__main__":
    unittest.main()
