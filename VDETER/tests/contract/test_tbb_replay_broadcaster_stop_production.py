"""Slice C 보완 — broadcaster 정지를 **production 실행 경로**로 입증한다.

동결 명세 `three-scenario-rf-delivery-spec.md` `IMPLEMENTATION-FROZEN v1.1.2`
(SHA-256 `dfbf96952bd0b9eb7cf9bbe6b81ad5cad56bd1071a4a57862b562965ea6872b7`)
§5.7·§6.3·§6.4·§6.7.

`test_tbb_replay_broadcaster_stop.py`는 `TbbBroadcastState`를 직접 조립해 술어를
확인한다. 이 파일은 그것으로 통과시키지 않는다 — 실제 Stage 4 software group을
띄우고 `drive_stage4_group`의 production event loop(clock advance → timer →
pump → radio)로 자동 방송을 돌린 뒤, 판정 근거를 **production 내부 event**
(`BURST_SCHEDULED`)와 dispatcher를 통과한 상태 변화에서만 가져온다.

| 항목 | 이 파일이 쓰는 production 경로 |
|---|---|
| B 실제 sequence 경계 진행 | `drive_stage4_group` → `_on_clock_advanced`/`_on_phy_tx_completed` |
| C 늦은 encode 결과 | `stage4.pump()` → `_on_link_result` → `_apply_link_result` |
| D `pending_tx` 정확도 | 실제 방송 궤적에서 관측 |
| F endpoint 결선 | TEST 봉투 → adapter → seam → launcher action → `MacCoordinator` (**in-process**) |
"""

from __future__ import annotations

import hashlib
import importlib.util
import sys
import tempfile
import unittest
from pathlib import Path

from tests.support.stage4 import (
    build_stage4_software_group,
    drive_stage4_group,
    start_stage4_group,
)
from vdeter.b210_system.control_plane import scenario_tbb
from vdeter.b210_system.control_plane.adapter import ServiceApiTestAdapter
from vdeter.b210_system.control_plane.controller import (
    TEST_PROTOCOL,
    ScenarioController,
)
from vdeter.b210_system.deployment import ROC_STATION_ID
from vdeter.common.contracts.service import ServiceStartRequest
from vdeter.common.events import InternalEventType

_VDETER_ROOT = Path(__file__).resolve().parents[2]
_LAUNCHER_PATH = _VDETER_ROOT / "apps" / "endpoint_launcher.py"


def _load_launcher():
    """launcher를 경로로 불러온다 — `VDETER/apps`는 package가 아니다."""
    spec = importlib.util.spec_from_file_location(
        "endpoint_launcher_for_stop_tests", _LAUNCHER_PATH)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


launcher = _load_launcher()


# --- production group 보조 --------------------------------------------------

def _group():
    clock, endpoints = build_stage4_software_group(with_type0=False)
    roc = next(
        endpoint for endpoint in endpoints
        if endpoint.dependencies.configuration.endpoint.station_id
        == ROC_STATION_ID
    )
    return clock, endpoints, roc


def _bursts(endpoint):
    """이 endpoint가 **실제로 radio에 예약한** burst의 packet ID 목록."""
    bus = endpoint.dependencies.internal_event_sink
    return [
        event.correlation.packet_id.value
        for event in bus.events_of(InternalEventType.BURST_SCHEDULED)
        if event.correlation is not None and event.correlation.packet_id is not None
    ]


def _broadcast(endpoint):
    return endpoint.stage4.mac.coordinator.state.tbb_broadcast


def _drive_until(clock, endpoints, predicate, *, limit=400):
    """production loop을 한 step씩 돌리며 조건을 기다린다."""
    for _ in range(limit):
        if predicate():
            return True
        drive_stage4_group(clock, endpoints, 1)
    return predicate()


class RealSequenceBoundaryTest(unittest.TestCase):
    """B — 진행 중 sequence를 Type 22까지 끝낸 뒤 경계에서 멈춘다 (§6.3)."""

    def setUp(self):
        self.clock, self.endpoints, self.roc = _group()
        start_stage4_group(self.clock, self.endpoints)
        self.coordinator = self.roc.stage4.mac.coordinator

    def test_mid_sequence_stop_finishes_the_sequence_then_stops(self):
        # 1) 두 번째 fragment(21-1)가 terminal 대기 중인 지점까지 실제로 방송한다.
        reached = _drive_until(
            self.clock, self.endpoints,
            lambda: (_broadcast(self.roc).next_fragment_index == 2
                     and _broadcast(self.roc).pending_command_id is not None))
        self.assertTrue(reached, "production loop이 sequence 중간에 도달하지 못했다")
        before = _bursts(self.roc)
        self.assertEqual(_broadcast(self.roc).pending_tx, 3,
                         "in-flight 1 + 잔여 2여야 한다")
        # 이 cycle의 fragment 순서를 미리 붙잡는다 — 경계에서 비워지기 때문이다.
        cycle_ids = [packet.packet_id.value
                     for packet in _broadcast(self.roc).encoded_packets]
        self.assertEqual(len(set(cycle_ids)), 4,
                         "한 cycle 안의 네 fragment는 서로 다른 packet이다")

        # 2) 정지 요청. 중간 fragment를 취소하지 않는다.
        self.assertTrue(self.coordinator.accept_tbb_broadcast_stop())

        # 3) production loop이 21-2 → 22를 계속 내보내고 경계에서 멈춘다.
        stopped = _drive_until(
            self.clock, self.endpoints,
            lambda: _broadcast(self.roc).stop_outcome is not None)
        self.assertTrue(stopped, "sequence 경계에서 정지하지 못했다")
        after = _bursts(self.roc)

        added = after[len(before):]
        # 남은 두 fragment가 **그 순서 그대로** 정확히 한 번씩 나갔다. 중간 절단도,
        # 중복 송신도, 앞 fragment 재전송도 없다. (주기 방송은 cycle마다 같은
        # encoded set을 재사용하므로 전체 목록의 유일성은 계약이 아니다.)
        self.assertEqual(added, cycle_ids[2:],
                         "남은 두 fragment가 순서대로 정확히 한 번씩 나가야 한다")

        report = self.coordinator.tbb_broadcast_report()
        self.assertEqual(report["broadcast_state"], "STOPPED")
        self.assertEqual(report["pending_tx"], 0)
        self.assertEqual(report["stop_outcome"], "SEQUENCE_COMPLETED_THEN_STOPPED")
        self.assertEqual(len(report["last_completed_sequence_sha256"]), 64)

        # 4) 이후 frame tick을 반복해도 새 encode·새 fragment TX가 없다.
        drive_stage4_group(self.clock, self.endpoints, 60)
        self.assertEqual(_bursts(self.roc), after,
                         "정지 뒤 새 fragment가 나갔다")
        self.assertEqual(_broadcast(self.roc).encoded_packets, (),
                         "정지 뒤 encoded_packets가 다시 채워졌다")
        self.assertEqual(self.coordinator.tbb_broadcast_report()["pending_tx"], 0)

    def test_pending_tx_is_exact_along_the_real_trajectory(self):
        """D — 실제 궤적에서 `pending_tx`가 정확한 개수여야 한다."""
        seen: dict[str, int] = {}
        for _ in range(400):
            broadcast = _broadcast(self.roc)
            packets = len(broadcast.encoded_packets)
            in_flight = broadcast.pending_command_id is not None
            index = broadcast.next_fragment_index
            if packets == 4 and in_flight and index == 0:
                # 마지막 Type 22만 in-flight — 잔여 0이므로 정확히 1이어야 한다.
                seen.setdefault("last_fragment_in_flight", broadcast.pending_tx)
            elif packets == 4 and in_flight and index == 3:
                # 3번째 fragment in-flight + 마지막 1개 잔여.
                seen.setdefault("third_in_flight_one_left", broadcast.pending_tx)
            elif packets == 4 and not in_flight and index == 0:
                # cycle 경계 — terminal을 기다리는 작업이 없다.
                seen.setdefault("cycle_boundary_idle", broadcast.pending_tx)
            drive_stage4_group(self.clock, self.endpoints, 1)

        self.assertEqual(seen.get("last_fragment_in_flight"), 1,
                         "마지막 Type 22만 in-flight일 때 1이어야 한다 "
                         "(modulo wrap으로 5가 되면 안 된다)")
        self.assertEqual(seen.get("third_in_flight_one_left"), 2)
        self.assertEqual(seen.get("cycle_boundary_idle"), 0)

    def test_stop_then_full_drain_leaves_zero_pending_and_no_revival(self):
        stopped = _drive_until(
            self.clock, self.endpoints,
            lambda: self.coordinator.accept_tbb_broadcast_stop() or True,
            limit=1)
        self.assertTrue(stopped)
        self.assertTrue(_drive_until(
            self.clock, self.endpoints,
            lambda: _broadcast(self.roc).stop_outcome is not None))
        settled = _bursts(self.roc)
        drive_stage4_group(self.clock, self.endpoints, 120)
        self.assertEqual(_bursts(self.roc), settled)
        self.assertEqual(self.coordinator.tbb_broadcast_report(), {
            "broadcast_state": "STOPPED",
            "pending_tx": 0,
            "stop_outcome": _broadcast(self.roc).stop_outcome,
            "last_completed_sequence_sha256":
                _broadcast(self.roc).last_completed_sequence_sha256,
            "fragments_transmitted": _broadcast(self.roc).fragments_transmitted,
        })


class LateEncodeThroughDispatcherTest(unittest.TestCase):
    """C — encode 대기 중 stop, 늦은 encode 결과를 **실제 dispatcher**로 전달한다."""

    def test_late_link_result_does_not_revive_the_broadcast(self):
        clock, endpoints, roc = _group()
        for endpoint in endpoints:
            configuration = endpoint.dependencies.configuration.endpoint
            started = endpoint.start(ServiceStartRequest(
                local_station_id=configuration.station_id,
                role=configuration.role))
            self.assertFalse(started.is_err, started)
        # `begin_running()`은 encode를 **요청만** 한다 — 결과는 아직 dispatch 전이다.
        ready = roc.stage4.mac.begin_running()
        self.assertFalse(ready.is_err, ready)
        coordinator = roc.stage4.mac.coordinator
        broadcast = _broadcast(roc)
        self.assertIsNotNone(broadcast.pending_command_id,
                             "encode 요청이 pending이어야 한다")
        self.assertEqual(broadcast.encoded_packets, ())
        self.assertEqual(broadcast.pending_tx, 1, "encode 대기는 1이다")
        pending_encode = broadcast.pending_command_id

        # encode 진행 중에 정지를 요청한다.
        self.assertTrue(coordinator.accept_tbb_broadcast_stop())

        # 늦게 도착한 encode 결과가 실제 `_on_link_result` 경로로 들어온다.
        roc.stage4.pump()

        after = _broadcast(roc)
        self.assertEqual(after.encoded_packets, (),
                         "늦은 encode 결과가 encoded_packets를 다시 채웠다")
        self.assertEqual(after.pending_tx, 0)
        self.assertEqual(after.fragments_transmitted, 0, "fragment가 송신됐다")
        self.assertEqual(_bursts(roc), [], "PHY TX가 발생했다")
        self.assertEqual(after.stop_outcome, "STOPPED_BEFORE_SEQUENCE_START")
        self.assertEqual(coordinator.tbb_broadcast_report()["broadcast_state"],
                         "STOPPED")
        # pending record가 정상 terminal 처리됐다 — 유령 pending이 남지 않는다.
        self.assertIsNone(coordinator.state.pending_command(pending_encode))

        # 이후 loop을 계속 돌려도 새 encode·TX가 없다.
        drive_stage4_group(clock, endpoints, 80)
        self.assertEqual(_bursts(roc), [])
        self.assertEqual(_broadcast(roc).encoded_packets, ())
        self.assertEqual(_broadcast(roc).pending_tx, 0)


# --- F: 실제 TEST 봉투 → adapter → seam → launcher action → MAC --------------

_PLAN_SHA = "e" * 64
_PEER = ("127.0.0.1", 40011)


class _HostClock:
    def __init__(self) -> None:
        self.raw = 1_000_000_000

    def __call__(self) -> int:
        self.raw += 1_000_000
        return self.raw


class _Channel:
    """실제 봉투를 adapter로 그대로 넘긴다."""

    def __init__(self, adapter) -> None:
        self.adapter = adapter
        self.sent: list = []

    def request(self, message: dict) -> dict:
        self.sent.append(message)
        return self.adapter.handle_command(message, _PEER)


class _StubService:
    def __getattr__(self, name):  # pragma: no cover
        raise AssertionError(f"scenario command가 service.{name}을 호출했다")


class _Resolved:
    def __init__(self, *, profile_id=scenario_tbb.PROFILE_ID):
        self.scenario_profile_id = profile_id
        self.tbb_selection_policy = "received_at"
        self.scenario_corpus_manifest_sha256 = "c" * 64


class InProcessEnvelopeStopTest(unittest.TestCase):
    """F — `BROADCAST_STOP`이 TEST 봉투로 MAC까지 도달해 규범 응답을 낸다 (§5.7).

    **이것은 in-process protocol 시험이다.** `_Channel.request()`가 실제 socket이 아니라
    `adapter.handle_command()`를 직접 부르므로 봉투·adapter·seam·action·MAC은 실제지만
    transport와 thread 경계는 실제가 아니다. 실제 `SOCK_SEQPACKET`과 두 thread 동시
    동작은 `test_tbb_replay_stop_seqpacket.py`가 따로 시험한다.
    """

    def setUp(self):
        self.clock, self.endpoints, self.roc = _group()
        start_stage4_group(self.clock, self.endpoints)
        self.coordinator = self.roc.stage4.mac.coordinator
        self._temp = tempfile.TemporaryDirectory()
        self.addCleanup(self._temp.cleanup)
        self.config = Path(self._temp.name) / "roc.toml"
        self.config.write_bytes(b"[endpoint]\n")
        self.config_sha = hashlib.sha256(self.config.read_bytes()).hexdigest()
        #: action이 기다리는 동안 실제 MAC loop을 진행시킨다. 실물 launcher에서는
        #: 별도 `_pump_thread`가 이 역할을 하므로 sleep만 하면 된다.
        self.slept: list = []
        self.now = 0.0

    def _monotonic(self):
        return self.now

    def _sleep(self, seconds):
        self.slept.append(seconds)
        self.now += seconds
        drive_stage4_group(self.clock, self.endpoints, 1)

    def _wire(self, endpoint_id, endpoint, *, resolved=None, budget=None):
        seam, switch = launcher.build_scenario_tbb_seam(
            endpoint_id=endpoint_id, endpoint=endpoint,
            resolved=resolved if resolved is not None else _Resolved(),
            config_path=str(self.config), run_id="run-stop-f",
            session_generation=7, tbb_switch="SWITCH",
            broadcast_stop_monotonic=self._monotonic,
            broadcast_stop_sleep=self._sleep,
            broadcast_drain_budget_seconds=budget)
        adapter = ServiceApiTestAdapter(
            endpoint_id=endpoint_id, service=_StubService(),
            resolved_test_plan_sha256=_PLAN_SHA, authorized_controller=_PEER,
            scenario_tbb_seam=seam)
        channel = _Channel(adapter)
        controller = ScenarioController(
            run_id="run-stop-f", resolved_test_plan_sha256=_PLAN_SHA,
            adapter_channels={endpoint_id: channel},
            host_raw_clock=_HostClock())
        return controller, channel, seam, switch

    def _session(self, seam):
        return dict(seam._session,
                    scenario_id=scenario_tbb.SCENARIO_ID,
                    profile_id=scenario_tbb.PROFILE_ID,
                    resolved_config_set_sha256="b" * 64)

    def test_stop_reaches_the_mac_coordinator_and_returns_the_normative_response(self):
        controller, channel, seam, switch = self._wire("ROC", self.roc)
        self.assertIsNone(switch, "활성 profile에서 A→B switch capability를 주입하면 안 된다")
        # 중간 sequence에서 요청한다 — 최악의 drain 구간이다.
        _drive_until(self.clock, self.endpoints,
                     lambda: (_broadcast(self.roc).next_fragment_index == 2
                              and _broadcast(self.roc).pending_command_id
                              is not None))

        body = scenario_tbb.build_broadcast_stop_request(
            self._session(seam), step_id="tbb-broadcast-stop")
        payload = controller.scenario_tbb_command(
            "ROC", scenario_tbb.BROADCAST_STOP, body)

        # TEST protocol 봉투를 통과했다(in-process transport).
        sent = channel.sent[0]
        self.assertEqual(sent["protocol"], TEST_PROTOCOL)
        self.assertEqual(sent["kind"], "command")
        self.assertEqual(sent["command_name"], scenario_tbb.BROADCAST_STOP)

        # `NOT_CALLED`가 아니라 규범 응답이다.
        self.assertEqual(payload["call_outcome"], "OK")
        self.assertIsNone(payload["reason_code"])
        validated = scenario_tbb.validate_broadcast_stop(payload)
        self.assertEqual(validated["broadcast_state"], "STOPPED")
        self.assertEqual(validated["pending_tx"], 0)
        self.assertEqual(validated["stop_outcome"],
                         "SEQUENCE_COMPLETED_THEN_STOPPED")
        self.assertEqual(len(validated["last_completed_sequence_sha256"]), 64)

        # MAC까지 실제로 도달했다 — production state가 바뀌었다.
        self.assertTrue(_broadcast(self.roc).auto_stop_requested)
        self.assertEqual(self.coordinator.tbb_broadcast_report()["broadcast_state"],
                         "STOPPED")
        # 기다리는 동안 MAC이 진행했다(= 동기 대기가 scheduler를 막지 않는다).
        self.assertTrue(self.slept, "drain을 관찰하지 않았다")

    def test_session_binding_and_cleanup_are_not_bypassed(self):
        controller, _c, seam, _p = self._wire("ROC", self.roc)
        session = self._session(seam)

        wrong = scenario_tbb.build_broadcast_stop_request(
            dict(session, run_id="other-run"), step_id="s-wrong")
        refused = controller.scenario_tbb_command(
            "ROC", scenario_tbb.BROADCAST_STOP, wrong)
        self.assertEqual(refused["call_outcome"], "REFUSED")
        self.assertEqual(refused["reason_code"], "SESSION_BINDING_MISMATCH")
        self.assertFalse(_broadcast(self.roc).auto_stop_requested,
                         "결속 실패가 MAC 상태를 바꿨다")

        stale = scenario_tbb.build_broadcast_stop_request(
            dict(session, session_generation=99), step_id="s-stale")
        self.assertEqual(
            controller.scenario_tbb_command(
                "ROC", scenario_tbb.BROADCAST_STOP, stale)["reason_code"],
            "STALE_SESSION_GENERATION")

        seam.mark_cleanup()
        after_cleanup = controller.scenario_tbb_command(
            "ROC", scenario_tbb.BROADCAST_STOP,
            scenario_tbb.build_broadcast_stop_request(session, step_id="s-late"))
        self.assertEqual(after_cleanup["reason_code"], "CLEANUP_ALREADY_STARTED")
        self.assertFalse(_broadcast(self.roc).auto_stop_requested)

    def test_duplicate_step_id_is_refused_without_a_second_mutation(self):
        controller, _c, seam, _p = self._wire("ROC", self.roc)
        session = self._session(seam)
        first = controller.scenario_tbb_command(
            "ROC", scenario_tbb.BROADCAST_STOP,
            scenario_tbb.build_broadcast_stop_request(session, step_id="s1"))
        self.assertEqual(first["call_outcome"], "OK")
        again = controller.scenario_tbb_command(
            "ROC", scenario_tbb.BROADCAST_STOP,
            scenario_tbb.build_broadcast_stop_request(session, step_id="s1"))
        self.assertEqual(again["reason_code"], "IDEMPOTENCY_CONFLICT")

    def test_other_endpoints_stay_fail_closed(self):
        for endpoint_id in ("MASS-A", "MASS-B"):
            with self.subTest(endpoint=endpoint_id):
                controller, _c, seam, _p = self._wire(endpoint_id, self.roc)
                body = scenario_tbb.build_broadcast_stop_request(
                    self._session(seam), step_id="s-x")
                payload = controller.scenario_tbb_command(
                    endpoint_id, scenario_tbb.BROADCAST_STOP, body)
                self.assertEqual(payload["call_outcome"], "NOT_CALLED")
                self.assertEqual(payload["reason_code"],
                                 "SCENARIO_SEAM_NOT_PROVIDED")
                self.assertFalse(_broadcast(self.roc).auto_stop_requested)

    def test_inactive_profile_injects_no_seam_at_all(self):
        seam, switch = launcher.build_scenario_tbb_seam(
            endpoint_id="ROC", endpoint=self.roc,
            resolved=_Resolved(profile_id=""), config_path=str(self.config),
            run_id="run-stop-f", session_generation=7, tbb_switch="SWITCH")
        self.assertIsNone(seam)
        self.assertEqual(switch, "SWITCH")
        self.assertFalse(_broadcast(self.roc).auto_stop_requested)

    def test_drain_budget_exhaustion_is_reported_not_silently_passed(self):
        """예산 안에 STOPPED에 닿지 못하면 규범 실패다 — 통과로 위장하지 않는다."""
        controller, _c, seam, _p = self._wire("ROC", self.roc, budget=0.0)
        _drive_until(self.clock, self.endpoints,
                     lambda: (_broadcast(self.roc).next_fragment_index == 2
                              and _broadcast(self.roc).pending_command_id
                              is not None))
        payload = controller.scenario_tbb_command(
            "ROC", scenario_tbb.BROADCAST_STOP,
            scenario_tbb.build_broadcast_stop_request(
                self._session(seam), step_id="s-budget"))
        self.assertEqual(payload["call_outcome"], "REFUSED")
        self.assertEqual(payload["reason_code"], "PENDING_TX_NOT_DRAINED")
        with self.assertRaises(scenario_tbb.ScenarioTbbError):
            scenario_tbb.validate_broadcast_stop(payload)


class IntegratedStopThenQuiescenceTest(unittest.TestCase):
    """F 통합 — 실제 endpoint + TEST 봉투(in-process) + production owner 단계 하나.

    `BROADCAST_STOP` 요청 → endpoint 결속 검증 → MAC stop → 진행 중 sequence drain
    → `STOPPED` → `pending_tx=0` → 9.6초 quiescence → `QUIESCENT`까지를 한 흐름으로
    확인한다. `broadcast_stop=None`, `NOT_CALLED`, 수동 state 완성, source-text
    assertion을 쓰지 않는다. transport는 in-process다 — 실제 socket은 별 파일이다.

    quiescence 관측 근거는 **production 결선 전체**다. 시험이 event를 조립하지 않는다.

        실제 MacCoordinator 자동 broadcaster
          → `coordinator.tbb_broadcast_report()`      (MAC lock 안의 production report)
          → `ScenarioBroadcasterObserver.poll()`      (production 관측기, pump 자리)
          → `<run_root>/evidence/scenario_tbb/ROC.jsonl` (production JSONL)
          → `_TbbEventPort.drain()`                   (production event port)
          → owner `_step_3_4_stop_and_quiesce()`      (production 판정)
    """

    def setUp(self):
        self.clock, self.endpoints, self.roc = _group()
        start_stage4_group(self.clock, self.endpoints)
        self.coordinator = self.roc.stage4.mac.coordinator
        self._temp = tempfile.TemporaryDirectory()
        self.addCleanup(self._temp.cleanup)
        self.config = Path(self._temp.name) / "roc.toml"
        self.config.write_bytes(b"[endpoint]\n")
        self.run_root = Path(self._temp.name) / "session"
        self.run_root.mkdir()
        self.now = 0.0
        #: 실제 production 관측기. `_wire_observer()`가 만든다.
        self.observer = None
        #: 관측기를 일부러 굶겨 정지 경계 경합을 재현할 때 쓴다.
        self.suppress_polling = False
        self.polls = 0

    # --- 실제 시간 대신 주입 -------------------------------------------------
    def _monotonic(self):
        return self.now

    def _sleep(self, seconds):
        """주입 sleep. 흘린 시간만큼 **실제** MAC loop을 진행시킨다.

        production pump는 loop을 돌릴 때마다 관측기를 한 번 부른다. 여기서도 같은
        자리에서 부른다 — 시험이 event를 만들지 않고 관측기가 만든다.
        """
        self.now += seconds
        # drive step 하나 = 160ms (harness 기본값).
        steps = max(1, int(round(seconds / 0.16)))
        for _ in range(steps):
            drive_stage4_group(self.clock, self.endpoints, 1)
            self._poll_observer()

    def _poll_observer(self):
        if self.observer is None or self.suppress_polling:
            return
        self.polls += 1
        self.observer.poll()

    # --- production 관측기 결선 ---------------------------------------------
    def _wire_observer(self, *, run_id="run-stop-integrated",
                       session_generation=7):
        """production factory로 관측기를 만들고 기준 표본을 한 번 잡는다."""
        observer = launcher.build_scenario_broadcaster_observer(
            endpoint_id="ROC", endpoint=self.roc, resolved=_Resolved(),
            run_root=str(self.run_root), run_id=run_id,
            session_generation=session_generation)
        self.assertIsNotNone(observer, "production 관측기 factory가 None을 냈다")
        # 첫 관측은 기준을 잡는다 — 사건이 아니다.
        self.assertIsNone(observer.poll())
        self.observer = observer
        return observer

    def _event_port(self):
        """production event port. 시험 전용 port를 만들지 않는다."""
        import importlib.util as _ilu

        path = _VDETER_ROOT.parent / "apps" / "mass_roc_workload_controller.py"
        name = "mass_roc_workload_for_stop_tests"
        module = sys.modules.get(name)
        if module is None:
            spec = _ilu.spec_from_file_location(name, path)
            module = _ilu.module_from_spec(spec)
            sys.modules[name] = module
            spec.loader.exec_module(module)
        return module._TbbEventPort(str(self.run_root))

    def _owner(self):
        import importlib.util as _ilu

        owner_path = _VDETER_ROOT.parent / "apps" / "tbb_replay_scenario_controller.py"
        name = "tbb_owner_for_stop_tests"
        module = sys.modules.get(name)
        if module is None:
            spec = _ilu.spec_from_file_location(name, owner_path)
            module = _ilu.module_from_spec(spec)
            sys.modules[name] = module
            spec.loader.exec_module(module)
        return module

    def _manifest(self):
        import json

        manifest_path = (_VDETER_ROOT / "configs" / "b210_system" / "scenarios"
                         / "tbb-replay-received-at" / "corpus" / "manifest.json")
        return json.loads(manifest_path.read_text(encoding="utf-8"))

    def test_stop_then_quiescence_through_the_real_endpoint(self):
        owner = self._owner()
        manifest = self._manifest()

        seam, switch = launcher.build_scenario_tbb_seam(
            endpoint_id="ROC", endpoint=self.roc, resolved=_Resolved(),
            config_path=str(self.config), run_id="run-stop-integrated",
            session_generation=7, tbb_switch="SWITCH",
            broadcast_stop_monotonic=self._monotonic,
            broadcast_stop_sleep=self._sleep)
        self.assertIsNone(switch)
        adapter = ServiceApiTestAdapter(
            endpoint_id="ROC", service=_StubService(),
            resolved_test_plan_sha256=_PLAN_SHA, authorized_controller=_PEER,
            scenario_tbb_seam=seam)
        channel = _Channel(adapter)
        controller = ScenarioController(
            run_id="run-stop-integrated", resolved_test_plan_sha256=_PLAN_SHA,
            adapter_channels={"ROC": channel}, host_raw_clock=_HostClock())

        session = dict(seam._session,
                       scenario_id=scenario_tbb.SCENARIO_ID,
                       profile_id=scenario_tbb.PROFILE_ID,
                       resolved_config_set_sha256="b" * 64)

        def send(endpoint_id, command_name, body):
            return controller.scenario_tbb_command(endpoint_id, command_name, body)

        # 최악의 drain 구간(중간 sequence)에서 시작한다.
        _drive_until(self.clock, self.endpoints,
                     lambda: (_broadcast(self.roc).next_fragment_index == 2
                              and _broadcast(self.roc).pending_command_id
                              is not None))
        self._wire_observer()
        port = self._event_port()

        sequencer = owner._Sequencer(
            client=scenario_tbb.ScenarioTbbClient(session, send),
            workload=None, manifest=manifest, events=port,
            monotonic=self._monotonic, sleep=self._sleep, trace=None,
            readiness=None, broadcaster_observer_declared=True)

        ok = sequencer._step_3_4_stop_and_quiesce()

        self.assertTrue(ok, sequencer.run.reason_code)
        self.assertIsNone(sequencer.run.reason_code)
        self.assertTrue(sequencer.run.reached("AUTO_BROADCAST_STOPPED"))
        self.assertTrue(sequencer.run.reached("QUIESCENT"))

        # MAC까지 실제로 도달했다.
        report = self.coordinator.tbb_broadcast_report()
        self.assertEqual(report["broadcast_state"], "STOPPED")
        self.assertEqual(report["pending_tx"], 0)
        self.assertEqual(report["stop_outcome"], "SEQUENCE_COMPLETED_THEN_STOPPED")

        # 창 evidence가 남았고, 창 안에서 실제 TBB TX가 없었다.
        observation = sequencer.run.quiescence
        self.assertEqual(observation["outcome"], "QUIESCENT")
        self.assertEqual(observation["window_seconds"],
                         scenario_tbb.QUIESCENCE_SECONDS)
        self.assertEqual(observation["violating_events_in_window"], [])
        self.assertTrue(observation["broadcaster_tx_observer_declared"])
        self.assertEqual(observation["fragments_transmitted_at_window_start"],
                         report["fragments_transmitted"])

        # 정지 직전의 남은 fragment는 **실제 관측기**가 창 시작 전에 올렸다.
        before = observation["tbb_tx_events_before_window"]
        self.assertTrue(before, "drain 중 실제 fragment 증가가 관측되지 않았다")
        self.assertTrue(all(record["event"] == scenario_tbb.BROADCASTER_TX_EVENT
                            for record in before))
        # production JSONL이 실제로 생겼고 관측기가 그 파일에 썼다.
        jsonl = self.run_root / "evidence" / "scenario_tbb" / "ROC.jsonl"
        self.assertTrue(jsonl.exists(), "production JSONL이 생기지 않았다")
        self.assertEqual(len(self.observer.events),
                         len(jsonl.read_text(encoding="utf-8").splitlines()))
        # 증가분의 끝이 실제 production counter와 같다 — 시험이 만든 수가 아니다.
        self.assertEqual(before[-1]["fragments_transmitted"],
                         report["fragments_transmitted"])
        # run/session/endpoint/generation 결속이 event마다 실려 있다.
        for record in before:
            self.assertEqual(record["run_id"], "run-stop-integrated")
            self.assertEqual(record["session_generation"], 7)
            self.assertEqual(record["endpoint_id"], "ROC")
            self.assertIn("bridge_generation", record)

        # TEST 봉투를 통과했다(in-process transport).
        self.assertEqual(channel.sent[0]["protocol"], TEST_PROTOCOL)
        self.assertEqual(channel.sent[0]["command_name"],
                         scenario_tbb.BROADCAST_STOP)

    # ================= 반례 =================================================

    def test_a_late_poll_of_pre_stop_fragments_is_not_a_violation(self):
        """정지 경계 경합 — 정지 **이전** 송신을 창 안에서 늦게 관측해도 위반이 아니다.

        production pump는 주기적으로 관측하므로, drain 마지막 fragment가 창이 열린 뒤에
        관측될 수 있다. 관측 시각으로 가르면 거짓 위반이 된다. 정지 시점의 production
        counter로 가르면 그 event는 `late_observed_pre_stop_events`가 된다.
        """
        owner = self._owner()
        manifest = self._manifest()
        seam, _switch = launcher.build_scenario_tbb_seam(
            endpoint_id="ROC", endpoint=self.roc, resolved=_Resolved(),
            config_path=str(self.config), run_id="run-stop-late",
            session_generation=7, tbb_switch="SWITCH",
            broadcast_stop_monotonic=self._monotonic,
            broadcast_stop_sleep=self._sleep)
        adapter = ServiceApiTestAdapter(
            endpoint_id="ROC", service=_StubService(),
            resolved_test_plan_sha256=_PLAN_SHA, authorized_controller=_PEER,
            scenario_tbb_seam=seam)
        controller = ScenarioController(
            run_id="run-stop-late", resolved_test_plan_sha256=_PLAN_SHA,
            adapter_channels={"ROC": _Channel(adapter)},
            host_raw_clock=_HostClock())
        session = dict(seam._session, scenario_id=scenario_tbb.SCENARIO_ID,
                       profile_id=scenario_tbb.PROFILE_ID,
                       resolved_config_set_sha256="b" * 64)

        def send(endpoint_id, command_name, body):
            return controller.scenario_tbb_command(endpoint_id, command_name,
                                                   body)

        _drive_until(self.clock, self.endpoints,
                     lambda: (_broadcast(self.roc).next_fragment_index == 2
                              and _broadcast(self.roc).pending_command_id
                              is not None))
        self._wire_observer(run_id="run-stop-late")
        port = self._event_port()
        # drain 동안 관측기를 굶긴다 — pump lag을 그대로 재현한다.
        self.suppress_polling = True

        sequencer = owner._Sequencer(
            client=scenario_tbb.ScenarioTbbClient(session, send),
            workload=None, manifest=manifest, events=port,
            monotonic=self._monotonic, sleep=self._sleep, trace=None,
            readiness=None, broadcaster_observer_declared=True)

        # 정지까지는 관측 없이 진행한다.
        stop = sequencer.client.broadcast_stop(step_id="tbb-broadcast-stop")
        self.assertEqual(stop["pending_tx"], 0)
        sequencer._fragments_at_stop = int(stop["fragments_transmitted"])
        # 창이 열린 **뒤에** 비로소 관측한다 — 정지 이전 송신이 이제 올라온다.
        self.suppress_polling = False

        observation = sequencer._observe_post_failure_quiescence()

        self.assertEqual(observation["outcome"], "QUIESCENT")
        self.assertEqual(observation["violating_events_in_window"], [])
        late = observation["late_observed_pre_stop_events"]
        self.assertTrue(late, "정지 이전 송신의 늦은 관측이 없었다 — 경합 미재현")
        self.assertTrue(all(
            record["fragments_transmitted"] <= stop["fragments_transmitted"]
            for record in late))

    def test_a_real_broadcaster_tx_inside_the_window_violates(self):
        """창 안의 **실제** broadcaster fragment 송신은 위반이다.

        정지하지 않은 자동 broadcaster를 그대로 돌린다. event는 production 관측기가
        만들고 production JSONL과 event port를 지나 owner가 읽는다.
        """
        owner = self._owner()
        manifest = self._manifest()
        _drive_until(self.clock, self.endpoints,
                     lambda: _broadcast(self.roc).next_fragment_index >= 1)
        self._wire_observer(run_id="run-violation")
        port = self._event_port()

        sequencer = owner._Sequencer(
            client=None, workload=None, manifest=manifest, events=port,
            monotonic=self._monotonic, sleep=self._sleep, trace=None,
            readiness=None, broadcaster_observer_declared=True)
        # 정지 단계를 지나지 않았으므로 경계 기준이 없다 — fail-closed로 전부 위반이다.
        self.assertIsNone(sequencer._fragments_at_stop)

        observation = sequencer._observe_post_failure_quiescence()

        self.assertEqual(observation["outcome"], "QUIESCENCE_VIOLATED")
        violating = observation["violating_events_in_window"]
        self.assertTrue(violating, "실제 broadcaster 송신이 관측되지 않았다")
        self.assertTrue(all(
            record["event"] == scenario_tbb.BROADCASTER_TX_EVENT
            for record in violating))
        # 위반 근거가 실제 production counter 증가다.
        self.assertGreater(violating[-1]["fragments_transmitted"],
                           violating[0]["fragments_transmitted_before"])
        self.assertEqual(violating[0]["broadcast_state"], "RUNNING")

    def test_without_a_declared_observer_quiescence_is_not_claimed(self):
        """관측 결선이 없다고 선언되면 위반 0이어도 `QUIESCENT`라고 하지 않는다."""
        owner = self._owner()
        manifest = self._manifest()
        port = self._event_port()
        sequencer = owner._Sequencer(
            client=None, workload=None, manifest=manifest, events=port,
            monotonic=self._monotonic, sleep=self._sleep, trace=None,
            readiness=None, broadcaster_observer_declared=False)
        observation = sequencer._observe_post_failure_quiescence()
        self.assertEqual(observation["outcome"],
                         "QUIESCENCE_OBSERVER_UNAVAILABLE")
        self.assertEqual(observation["violating_events_in_window"], [])

    def test_the_observer_line_round_trips_through_the_real_event_port(self):
        """관측기가 쓴 줄을 production event port가 그대로 읽는다 (증분 offset 포함)."""
        _drive_until(self.clock, self.endpoints,
                     lambda: _broadcast(self.roc).next_fragment_index >= 1)
        observer = self._wire_observer(run_id="run-roundtrip")
        port = self._event_port()
        self.assertEqual(port.drain(), [])

        # 실제 fragment 하나가 더 송신될 때까지 production loop을 돌린다.
        baseline = self.coordinator.tbb_broadcast_report()["fragments_transmitted"]
        record = None
        for _ in range(400):
            drive_stage4_group(self.clock, self.endpoints, 1)
            record = observer.poll()
            if record is not None:
                break
        self.assertIsNotNone(record, "실제 fragment 증가가 없었다")

        drained = port.drain()
        self.assertEqual(len(drained), 1)
        self.assertEqual(drained[0], record)
        self.assertEqual(drained[0]["fragments_transmitted_before"], baseline)
        self.assertEqual(drained[0]["run_id"], "run-roundtrip")
        self.assertEqual(drained[0]["endpoint_id"], "ROC")
        # 두 번째 drain은 같은 줄을 다시 주지 않는다.
        self.assertEqual(port.drain(), [])

    def test_the_observer_is_only_built_for_roc_and_this_profile(self):
        """관측기는 ROC·이 profile에서만 만들어진다 — 다른 endpoint를 대신하지 않는다."""
        self.assertIsNone(launcher.build_scenario_broadcaster_observer(
            endpoint_id="MASS-A", endpoint=self.roc, resolved=_Resolved(),
            run_root=str(self.run_root), run_id="r", session_generation=1))
        self.assertIsNone(launcher.build_scenario_broadcaster_observer(
            endpoint_id="ROC", endpoint=self.roc,
            resolved=_Resolved(profile_id="other"),
            run_root=str(self.run_root), run_id="r", session_generation=1))


class DrainBudgetArithmeticTest(unittest.TestCase):
    """§6.7 — drain 예산과 실측 최악 drain 시간의 관계를 숫자로 고정한다."""

    def test_worst_case_drain_fits_the_drain_budget_not_the_command_budget(self):
        from vdeter.mac.access import SlotFunction
        from vdeter.mac.tbb import STAGE4_BBSC_BOOTSTRAP_V1
        from vdeter.mac.tdma import FRAME_NANOSECONDS

        bbsc = [slot for slot in STAGE4_BBSC_BOOTSTRAP_V1.slots
                if slot.function is SlotFunction.BBSC and slot.transmit_enabled]
        self.assertEqual(len(bbsc), 1,
                         "bootstrap slot map은 frame당 BBSC TX slot 하나다")
        frame_seconds = FRAME_NANOSECONDS / 1e9
        self.assertEqual(frame_seconds, 2.4)
        # Type 20 직후 stop이면 21-1·21-2·22에 3 frame이 남는다.
        worst_case = 3 * frame_seconds
        self.assertAlmostEqual(worst_case, 7.2, places=9)
        self.assertGreater(worst_case, 5.0,
                           "일반 scenario command 5초 예산으로는 담을 수 없다")
        self.assertLess(worst_case, scenario_tbb.BROADCAST_DRAIN_SECONDS,
                        "§6.7 drain 예산 안에는 든다")
        self.assertEqual(scenario_tbb.BROADCAST_DRAIN_SECONDS, 15.0)


if __name__ == "__main__":
    unittest.main()
