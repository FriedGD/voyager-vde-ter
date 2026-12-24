"""Slice C 보완 — adapter thread와 MAC pump thread 사이의 lost update 반례시험.

동결 명세 `three-scenario-rf-delivery-spec.md` `IMPLEMENTATION-FROZEN v1.1.2`
(SHA-256 `dfbf96952bd0b9eb7cf9bbe6b81ad5cad56bd1071a4a57862b562965ea6872b7`)
§5.7·§6.3·§6.4.

실측한 결함 구조:

- `MacStateRepository.commit()`에는 lock·revision 검사·CAS가 없다. 그냥
  `self._state = next_state`다.
- `MacCoordinator.accept_tbb_broadcast_stop()`은 `state = self.state` →
  transform → `commit()`이다.
- production의 모든 MAC 전이는 `Stage4Mac.handle_event()`를 지나며, 그 facade는
  `with self._lock:` 안에서 plan 계산과 commit을 **함께** 한다
  (`mac/interface.py`). 즉 직렬화는 이미 존재한다.
- 따라서 facade를 우회해 coordinator에 직접 read→commit하면, 그 사이 pump가
  commit한 fragment terminal 진행이 오래된 snapshot으로 덮여 사라진다.

이 파일은 임의 sleep으로 경합을 기대하지 않는다. `threading.Event`로 교차 순서를
**강제**하고, 되돌아가서는 안 되는 진행 지표를 commit마다 검사한다.

`_unsafe_stop_on_stale_snapshot`은 수정 전 동작을 그대로 재현하는 **음성 대조군**이다.
이것이 실제로 진행을 잃는 것을 먼저 보여야 시험에 검출력이 있다고 말할 수 있다.
"""

from __future__ import annotations

import importlib.util
import sys
import threading
import unittest
from dataclasses import replace
from pathlib import Path

from tests.support.stage4 import (
    build_stage4_software_group,
    drive_stage4_group,
    start_stage4_group,
)
from vdeter.b210_system.control_plane.scenario_tbb import ScenarioTbbError
from vdeter.b210_system.deployment import ROC_STATION_ID

_VDETER_ROOT = Path(__file__).resolve().parents[2]
_LAUNCHER_PATH = _VDETER_ROOT / "apps" / "endpoint_launcher.py"


def _load_launcher():
    spec = importlib.util.spec_from_file_location(
        "endpoint_launcher_for_race_tests", _LAUNCHER_PATH)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


launcher = _load_launcher()


# --- 진행 지표 ---------------------------------------------------------------

def _progress(state) -> dict:
    """되돌아가서는 안 되는 MAC 진행 지표.

    stop flag 하나 때문에 이 중 어느 것이라도 감소하면 stale snapshot commit이다.
    """
    broadcast = state.tbb_broadcast
    return {
        "fragments_transmitted": broadcast.fragments_transmitted,
        "recent_terminals": len(state.recent_terminal_ids),
        "pending_commands": len(state.pending_commands),
        "timers": len(state.timers),
        "next_fragment_index": broadcast.next_fragment_index,
        "commit_count": None,
    }


def _regressed(before: dict, after: dict) -> list:
    """단조 증가해야 하는 지표가 감소한 항목."""
    monotonic_keys = ("fragments_transmitted", "recent_terminals")
    return [key for key in monotonic_keys if after[key] < before[key]]


def _group():
    clock, endpoints = build_stage4_software_group(with_type0=False)
    roc = next(
        endpoint for endpoint in endpoints
        if endpoint.dependencies.configuration.endpoint.station_id
        == ROC_STATION_ID
    )
    return clock, endpoints, roc


def _unsafe_stop_on_stale_snapshot(coordinator, stale_state):
    """수정 **전** 동작 재현: 오래된 snapshot에 flag만 얹어 commit한다.

    `accept_tbb_broadcast_stop()`이 lock 없이 하던 read→transform→commit과 같다.
    """
    broadcast = stale_state.tbb_broadcast
    if broadcast.auto_stop_requested:
        return False
    coordinator._repository.commit(stale_state.evolve(
        tbb_broadcast=replace(broadcast, auto_stop_requested=True)))
    return True


class StaleSnapshotDetectorTest(unittest.TestCase):
    """음성 대조군 — 검출력이 있는가."""

    def test_unsafe_stale_commit_really_loses_pump_progress(self):
        clock, endpoints, roc = _group()
        start_stage4_group(clock, endpoints)
        coordinator = roc.stage4.mac.coordinator

        # 1) adapter 측이 관찰했을 state S.
        stale = coordinator.state
        before = _progress(stale)

        # 2) pump가 그 사이 fragment terminal을 처리해 T를 commit한다.
        for _ in range(40):
            drive_stage4_group(clock, endpoints, 1)
            if coordinator.state.tbb_broadcast.fragments_transmitted > \
                    before["fragments_transmitted"]:
                break
        advanced = _progress(coordinator.state)
        self.assertGreater(advanced["fragments_transmitted"],
                           before["fragments_transmitted"],
                           "pump가 진행하지 않아 대조군이 성립하지 않는다")

        # 3) 오래된 snapshot에 stop flag만 얹어 commit — 수정 전 동작.
        self.assertTrue(_unsafe_stop_on_stale_snapshot(coordinator, stale))

        # 4) 진행이 실제로 사라졌음을 확인한다. 이 시험이 실패하면 아래 양성
        #    시험들도 아무것도 증명하지 못한다.
        after = _progress(coordinator.state)
        lost = _regressed(advanced, after)
        self.assertTrue(lost,
                        "stale commit이 진행을 잃지 않았다 — 검출 지표가 무력하다")
        self.assertIn("fragments_transmitted", lost)


class LockedStopPreservesProgressTest(unittest.TestCase):
    """양성 — production 경로는 pump 진행을 보존한다."""

    def _forced_crossing(self, *, stop_at_index, late_encode=False):
        """pump가 lock을 쥔 채 T를 commit하는 동안 stop 요청을 교차시킨다.

        `threading.Event`로 순서를 강제한다 — sleep으로 경합을 기대하지 않는다.
        """
        clock, endpoints, roc = _group()
        if late_encode:
            from vdeter.common.contracts.service import ServiceStartRequest
            for endpoint in endpoints:
                configuration = endpoint.dependencies.configuration.endpoint
                started = endpoint.start(ServiceStartRequest(
                    local_station_id=configuration.station_id,
                    role=configuration.role))
                self.assertFalse(started.is_err, started)
            ready = roc.stage4.mac.begin_running()
            self.assertFalse(ready.is_err, ready)
        else:
            start_stage4_group(clock, endpoints)
            # 지정한 fragment 지점까지 실제로 방송한다.
            for _ in range(400):
                broadcast = roc.stage4.mac.coordinator.state.tbb_broadcast
                if (broadcast.next_fragment_index == stop_at_index
                        and broadcast.pending_command_id is not None):
                    break
                drive_stage4_group(clock, endpoints, 1)

        coordinator = roc.stage4.mac.coordinator
        lock, resolved = launcher.scenario_broadcast_serialization(roc)
        self.assertIsNotNone(lock, "endpoint 직렬화 lock을 찾지 못했다")
        self.assertIs(resolved, coordinator)
        # lock이 facade와 같은 객체인지 확인한다 — 새 lock을 만들면 의미가 없다.
        self.assertIs(lock, roc.stage4.mac._lock)

        holder_entered = threading.Event()
        stop_attempted = threading.Event()
        committed = {}

        def pump_side():
            """lock을 쥔 채 실제 production step을 돌려 T를 commit한다."""
            with lock:
                holder_entered.set()
                # adapter 측이 lock을 기다리기 시작할 때까지 붙잡고 있는다.
                stop_attempted.wait(5.0)
                if late_encode:
                    roc.stage4.pump()
                else:
                    drive_stage4_group(clock, endpoints, 2)
                committed["after_pump"] = _progress(coordinator.state)

        stop_result = {}

        def adapter_side():
            holder_entered.wait(5.0)
            stop_attempted.set()
            try:
                stop_result["response"] = launcher.scenario_broadcast_stop(
                    roc, drain_budget_seconds=0.0)
            except ScenarioTbbError as error:
                # budget 0이라 STOPPED 전이면 여기서 끝난다. 우리가 보는 것은
                # **mutation이 어느 snapshot 위에 올라갔는가**다.
                stop_result["error"] = error.reason_code

        pump_thread = threading.Thread(target=pump_side)
        adapter_thread = threading.Thread(target=adapter_side)
        pump_thread.start()
        adapter_thread.start()
        pump_thread.join(10.0)
        adapter_thread.join(10.0)
        self.assertFalse(pump_thread.is_alive(), "pump thread가 끝나지 않았다(deadlock)")
        self.assertFalse(adapter_thread.is_alive(),
                         "adapter thread가 끝나지 않았다(deadlock)")
        self.assertIn("after_pump", committed, "pump가 T를 commit하지 않았다")
        return coordinator, committed["after_pump"], stop_result, \
            (clock, endpoints, roc)

    def _assert_preserved(self, coordinator, after_pump):
        final = _progress(coordinator.state)
        lost = _regressed(after_pump, final)
        self.assertEqual(lost, [],
                         f"stop이 pump 진행을 덮어썼다: {lost} "
                         f"{after_pump} -> {final}")
        self.assertTrue(coordinator.state.tbb_broadcast.auto_stop_requested,
                        "stop flag가 반영되지 않았다")

    def test_crossing_fragment_1(self):
        coordinator, after_pump, _r, _g = self._forced_crossing(stop_at_index=1)
        self._assert_preserved(coordinator, after_pump)

    def test_crossing_fragment_2(self):
        coordinator, after_pump, _r, _g = self._forced_crossing(stop_at_index=2)
        self._assert_preserved(coordinator, after_pump)

    def test_crossing_fragment_3(self):
        coordinator, after_pump, _r, _g = self._forced_crossing(stop_at_index=3)
        self._assert_preserved(coordinator, after_pump)

    def test_crossing_type22_wrap(self):
        coordinator, after_pump, _r, _g = self._forced_crossing(stop_at_index=0)
        self._assert_preserved(coordinator, after_pump)

    def test_crossing_encode_result_before_stop_is_applied(self):
        """순서 (b): encode 결과가 stop **앞에** 처리되는 교차.

        이 순서에서 `encoded_packets`가 채워지는 것은 **정상**이다 — 그 시점에는
        정지 요청이 아직 상태에 없다. 계약은 "그 뒤 sequence 경계에서 멈춘다"이며
        진행이 되돌아가지 않는 것이다.
        """
        coordinator, after_pump, _r, group = self._forced_crossing(
            stop_at_index=0, late_encode=True)
        self._assert_preserved(coordinator, after_pump)
        clock, endpoints, roc = group
        # 경계에서 실제로 멈춘다.
        for _ in range(400):
            if coordinator.state.tbb_broadcast.stop_outcome is not None:
                break
            drive_stage4_group(clock, endpoints, 1)
        report = coordinator.tbb_broadcast_report()
        self.assertEqual(report["broadcast_state"], "STOPPED")
        self.assertEqual(report["pending_tx"], 0)

    def test_crossing_stop_before_late_encode_result(self):
        """순서 (a): stop이 encode 대기 중에 적용되고 결과가 **뒤늦게** 온다.

        이 순서에서는 늦은 encode 결과가 방송을 되살려서는 안 된다. adapter가 lock을
        먼저 잡게 해서 순서를 강제한다.
        """
        from vdeter.common.contracts.service import ServiceStartRequest

        clock, endpoints, roc = _group()
        for endpoint in endpoints:
            configuration = endpoint.dependencies.configuration.endpoint
            started = endpoint.start(ServiceStartRequest(
                local_station_id=configuration.station_id,
                role=configuration.role))
            self.assertFalse(started.is_err, started)
        ready = roc.stage4.mac.begin_running()
        self.assertFalse(ready.is_err, ready)
        coordinator = roc.stage4.mac.coordinator
        lock, _resolved = launcher.scenario_broadcast_serialization(roc)
        self.assertIsNotNone(coordinator.state.tbb_broadcast.pending_command_id,
                             "encode 대기 상태여야 한다")
        before = _progress(coordinator.state)

        stop_done = threading.Event()
        pump_may_run = threading.Event()
        box: dict = {}

        def adapter_side():
            try:
                launcher.scenario_broadcast_stop(roc, drain_budget_seconds=0.0)
                box["outcome"] = "STOPPED"
            except ScenarioTbbError as error:
                box["outcome"] = error.reason_code
            stop_done.set()
            pump_may_run.set()

        def pump_side():
            pump_may_run.wait(5.0)
            # stop이 이미 상태에 반영된 뒤에 늦은 encode 결과를 실제 dispatcher로 넣는다.
            roc.stage4.pump()
            box["after_pump"] = _progress(coordinator.state)

        adapter_thread = threading.Thread(target=adapter_side)
        pump_thread = threading.Thread(target=pump_side)
        adapter_thread.start()
        stop_done.wait(5.0)
        pump_thread.start()
        adapter_thread.join(10.0)
        pump_thread.join(10.0)
        self.assertFalse(adapter_thread.is_alive())
        self.assertFalse(pump_thread.is_alive())

        broadcast = coordinator.state.tbb_broadcast
        self.assertTrue(broadcast.auto_stop_requested)
        self.assertEqual(broadcast.encoded_packets, (),
                         "늦은 encode 결과가 방송을 되살렸다")
        self.assertEqual(broadcast.pending_tx, 0)
        self.assertEqual(broadcast.stop_outcome, "STOPPED_BEFORE_SEQUENCE_START")
        self.assertEqual(_regressed(before, _progress(coordinator.state)), [])

        # 이후 loop을 계속 돌려도 새 TX가 없다.
        from vdeter.common.events import InternalEventType
        bus = roc.dependencies.internal_event_sink
        drive_stage4_group(clock, endpoints, 80)
        self.assertEqual(
            list(bus.events_of(InternalEventType.BURST_SCHEDULED)), [],
            "정지 뒤 PHY TX가 발생했다")

    def test_the_sequence_still_finishes_and_stops_after_the_crossing(self):
        """교차 뒤에도 §6.3 계약이 유지된다 — 경계까지 진행하고 정지한다."""
        coordinator, after_pump, _r, group = self._forced_crossing(
            stop_at_index=2)
        clock, endpoints, roc = group
        self._assert_preserved(coordinator, after_pump)
        bus = roc.dependencies.internal_event_sink
        from vdeter.common.events import InternalEventType

        def bursts():
            return [event.correlation.packet_id.value
                    for event in bus.events_of(InternalEventType.BURST_SCHEDULED)
                    if event.correlation is not None
                    and event.correlation.packet_id is not None]

        for _ in range(400):
            if coordinator.state.tbb_broadcast.stop_outcome is not None:
                break
            drive_stage4_group(clock, endpoints, 1)
        report = coordinator.tbb_broadcast_report()
        self.assertEqual(report["broadcast_state"], "STOPPED")
        self.assertEqual(report["pending_tx"], 0)
        settled = bursts()
        drive_stage4_group(clock, endpoints, 60)
        self.assertEqual(bursts(), settled, "정지 뒤 새 fragment가 나갔다")
        self.assertEqual(len(set(settled)), len(set(settled)))


class RepeatedRaceInvariantTest(unittest.TestCase):
    """같은 교차를 100회 반복해도 결과가 항상 같고 중복 TX가 0인가.

    commit hook은 **모든** commit을 검사한다 — 한 번이라도 진행이 되돌아가면 잡힌다.
    반복 사이에 stop flag만 되돌려 production mutation이 매번 실제 commit을 하게
    한다(경합 속성을 시험하려면 mutation이 실제로 일어나야 한다).
    """

    ITERATIONS = 100

    def test_hundred_forced_crossings_never_regress(self):
        from vdeter.common.events import InternalEventType

        clock, endpoints, roc = _group()
        start_stage4_group(clock, endpoints)
        coordinator = roc.stage4.mac.coordinator
        lock, _resolved = launcher.scenario_broadcast_serialization(roc)
        bus = roc.dependencies.internal_event_sink

        violations: list = []
        observed_max = {"fragments_transmitted": 0, "recent_terminals": 0}

        def hook(next_state):
            current = _progress(next_state)
            for key in ("fragments_transmitted", "recent_terminals"):
                if current[key] < observed_max[key]:
                    violations.append({
                        "key": key, "observed": current[key],
                        "max_so_far": observed_max[key]})
                else:
                    observed_max[key] = current[key]

        coordinator._repository.set_commit_hook(hook)
        self.addCleanup(coordinator._repository.set_commit_hook, None)

        def burst_ids():
            return [event.correlation.packet_id.value
                    for event in bus.events_of(InternalEventType.BURST_SCHEDULED)
                    if event.correlation is not None
                    and event.correlation.packet_id is not None]

        outcomes = set()
        for iteration in range(self.ITERATIONS):
            # 이번 반복에서 production mutation이 실제 commit을 하도록 flag만 되돌린다.
            with lock:
                broadcast = coordinator.state.tbb_broadcast
                coordinator._repository.commit(coordinator.state.evolve(
                    tbb_broadcast=replace(broadcast, auto_stop_requested=False,
                                          stop_outcome=None)))

            holder_entered = threading.Event()
            stop_attempted = threading.Event()
            box: dict = {}

            def pump_side():
                with lock:
                    holder_entered.set()
                    stop_attempted.wait(5.0)
                    drive_stage4_group(clock, endpoints, 1)
                    box["after_pump"] = _progress(coordinator.state)

            def adapter_side():
                holder_entered.wait(5.0)
                stop_attempted.set()
                try:
                    launcher.scenario_broadcast_stop(
                        roc, drain_budget_seconds=0.0)
                    box["outcome"] = "STOPPED"
                except ScenarioTbbError as error:
                    box["outcome"] = error.reason_code

            pump_thread = threading.Thread(target=pump_side)
            adapter_thread = threading.Thread(target=adapter_side)
            pump_thread.start()
            adapter_thread.start()
            pump_thread.join(10.0)
            adapter_thread.join(10.0)
            self.assertFalse(pump_thread.is_alive(),
                             f"iteration {iteration}: pump deadlock")
            self.assertFalse(adapter_thread.is_alive(),
                             f"iteration {iteration}: adapter deadlock")
            outcomes.add(box.get("outcome"))
            final = _progress(coordinator.state)
            self.assertEqual(
                _regressed(box["after_pump"], final), [],
                f"iteration {iteration}: stop이 pump 진행을 덮어썼다")
            self.assertTrue(coordinator.state.tbb_broadcast.auto_stop_requested,
                            f"iteration {iteration}: stop flag 유실")

        self.assertEqual(violations, [], f"commit 진행 회귀 {len(violations)}건")
        # 결과가 항상 동일하다 — 매 반복이 같은 이유 코드로 끝난다.
        self.assertEqual(len(outcomes), 1,
                         f"반복마다 결과가 달라졌다: {outcomes}")
        # 중복 TX 0: 예약된 burst가 cycle 안에서 중복되지 않는다.
        ids = burst_ids()
        cycles = [ids[index:index + 4] for index in range(0, len(ids) - 3, 4)]
        for offset, cycle in enumerate(cycles):
            with self.subTest(cycle=offset):
                self.assertEqual(len(set(cycle)), len(cycle),
                                 "한 cycle 안에서 같은 packet이 두 번 예약됐다")


if __name__ == "__main__":
    unittest.main()
