"""비상 송신 억제(emergency inhibit) 계약 — worker source 단계까지.

억제는 retune용 일시 lane mute와 다른 동작이다.

- 일시 mute(`set_tx_mute`)는 retune 동안 한 lane의 새 실제 burst만 막고, 원복하면 풀린다.
  대기 중인 zero companion·정상 예약 송신은 건드리지 않는다.
- 비상 억제(`inhibit_tx`)는 활성 lane 전체의 새 송신을 **풀리지 않게** 막고, source에 남은
  미전달 버퍼가 더 이상 비영 샘플을 내보내지 못하게 한다. 이미 시작된 그룹은 길이·예약 시각·
  태그를 유지한 채 남은 샘플만 0으로 바꾸고(동축 두 입력 정렬·burst 종료 보존), 어느 lane도
  시작하지 않은 burst는 버린다.

보장 범위는 worker의 source 단계까지다. source가 이미 내보낸 샘플(GNU Radio 버퍼·UHD·장치
FIFO)은 되돌리지 못하며, 실제 RF 출력이 언제 0이 되는지는 이 시험으로 주장하지 않는다.

fake는 GNU Radio·UHD·PMT 모듈뿐이다(`test_ota_worker`의 엄격한 fake 재사용). source 출력은
GNU Radio 스케줄러가 하는 호출 `work(None, [output])`만 흉내 내 모은다. 설정은 실제
`ConfigurationLoader` 결과, adapter·`PiOperations`·runtime client·coordinator는 실제 코드다.
"""

from __future__ import annotations

import threading
import time
import unittest
import uuid
from types import SimpleNamespace

import numpy

from vdeter.b210_system.b210_worker import DualLaneFlowgraphBackend
from vdeter.b210_system.pi_runtime import PiOperations
from vdeter.b210_system.radio_adapter import LaneB210RadioAdapter
from vdeter.common import time as vdeter_time
from vdeter.common.events import RecordingInternalEventSink
from vdeter.common.identifiers import DeterministicIdSource

from tests.unit.test_ota_worker import (
    COMMON_GAIN_DB,
    SELECTOR,
    SERIAL,
    _FakeRadioModules,
    _StubSidecar,
    _plan,
    _resolved,
)
from tests.unit.test_stage7_coordinator_flow import _build_group, _Clock, _FakeGateEndpoint

#: 명세 literal — 억제 증거의 결과 값.
INHIBITED = "INHIBITED"
FAILED = "FAILED"
NO_WORKER = "NO_WORKER"
BURST = 128
T1, T2, T3 = 5_000_000_000, 6_000_000_000, 7_000_000_000


def _burst(value=0.5 + 0.5j, count=BURST):
    return (numpy.ones(count, dtype=numpy.complex64) * value).astype("<c8").tobytes()


class _SourceTap:
    """GNU Radio 스케줄러가 source에 하는 호출만 흉내 내 출력 샘플·태그를 모은다."""

    def __init__(self, source):
        self.source = source
        self.written = 0
        self.tags = []
        source.nitems_written = lambda _port: self.written
        source.add_item_tag = lambda _port, offset, key, _value: self.tags.append((offset, key))

    def pump(self, count):
        output = numpy.zeros(count, dtype=numpy.complex64)
        produced = self.source.work(None, [output])
        self.written += produced
        return output[:produced].copy()

    def drain(self, chunk=64, limit=10_000):
        emitted = []
        for _ in range(limit):
            out = self.pump(chunk)
            if not len(out):
                break
            emitted.append(out)
        return numpy.concatenate(emitted) if emitted else numpy.zeros(0, numpy.complex64)

    def tag_offsets(self, key):
        return [offset for offset, name in self.tags if name == key]


class BackendEmergencyInhibitTests(_FakeRadioModules):
    def test_ota_in_progress_remainder_is_zeroed_and_unstarted_burst_dropped(self):
        backend = DualLaneFlowgraphBackend(SELECTOR, "fc32", "sc16", active_lanes=(0,))
        backend.submit_tx_group(((0, _burst(), T1),))
        backend.submit_tx_group(((0, _burst(), T2),))
        tap = _SourceTap(backend._tx_sources[0])
        before = tap.pump(32)
        self.assertEqual(32, numpy.count_nonzero(before))

        summary = backend.inhibit_tx()

        self.assertEqual(
            {"inhibited_lanes": [0], "already_inhibited": False, "dropped_bursts": 1,
             "zeroed_bursts": 1, "graph_open": True},
            summary,
        )
        after = tap.drain()
        # 진행 중 burst의 남은 96개는 0으로 나가고, 원래 길이에서 EOB로 끝난다.
        self.assertEqual(BURST - 32, len(after))
        self.assertEqual(0, numpy.count_nonzero(after))
        self.assertEqual([0], tap.tag_offsets("tx_sob"))
        self.assertEqual([BURST - 1], tap.tag_offsets("tx_eob"))
        self.assertEqual(0, len(tap.pump(64)))
        self.assertEqual([True], backend._tx_muted)
        with self.assertRaises(RuntimeError):
            backend.submit_tx_group(((0, _burst(), T3),))

    def test_ota_inhibit_before_any_pickup_drops_every_queued_burst(self):
        backend = DualLaneFlowgraphBackend(SELECTOR, "fc32", "sc16", active_lanes=(0,))
        backend.submit_tx_group(((0, _burst(), T1),))
        backend.submit_tx_group(((0, _burst(), T2),))
        tap = _SourceTap(backend._tx_sources[0])
        summary = backend.inhibit_tx()
        self.assertEqual((2, 0), (summary["dropped_bursts"], summary["zeroed_bursts"]))
        self.assertEqual(0, len(tap.drain()))
        self.assertEqual([], tap.tags)

    def test_coax_lanes_stay_aligned_when_they_are_at_different_positions(self):
        backend = DualLaneFlowgraphBackend(SELECTOR, "fc32", "sc16")
        backend.submit_tx_group(((0, _burst(), T1),))   # g1: lane0 실제, lane1 companion
        backend.submit_tx_group(((1, _burst(), T2),))   # g2: lane1 실제, lane0 companion
        backend.submit_tx_group(((0, _burst(), T3),))   # g3: 아무 lane도 시작 전
        tap0 = _SourceTap(backend._tx_sources[0])
        tap1 = _SourceTap(backend._tx_sources[1])
        tap0.pump(BURST)            # lane0: g1 완료
        tap0.pump(40)               # lane0: g2 진행 중, lane1은 아직 아무것도 내보내지 않음

        summary = backend.inhibit_tx()

        # horizon = g2. lane0: g2 나머지 0, g3 폐기. lane1: g1·g2 0으로 유지, g3 폐기.
        self.assertEqual(2, summary["dropped_bursts"])
        self.assertEqual(3, summary["zeroed_bursts"])
        self.assertEqual([0, 1], summary["inhibited_lanes"])
        after0, after1 = tap0.drain(), tap1.drain()
        self.assertEqual(BURST - 40, len(after0))
        self.assertEqual(2 * BURST, len(after1))
        # 억제 뒤에는 어느 lane도 비영 샘플을 내보내지 않는다 — lane1의 g2는 실제 burst였다.
        self.assertEqual(0, numpy.count_nonzero(after0))
        self.assertEqual(0, numpy.count_nonzero(after1))
        # 두 입력의 burst 경계(시작·끝)가 같은 위치에 남아 dual sink 정렬이 유지된다.
        for key in ("tx_sob", "tx_eob"):
            self.assertEqual(tap0.tag_offsets(key), tap1.tag_offsets(key), key)
        self.assertEqual([0, BURST], tap1.tag_offsets("tx_sob"))
        self.assertEqual([BURST - 1, 2 * BURST - 1], tap1.tag_offsets("tx_eob"))

    def test_retune_unmute_cannot_reopen_an_inhibited_worker(self):
        # 동축 retune transaction이 lane0을 mute한 사이 억제가 오고, 그 뒤 transaction이
        # 자기 mute를 원복하는 순서 (`radio_adapter._restore_owned_mutes`).
        backend = DualLaneFlowgraphBackend(SELECTOR, "fc32", "sc16")
        backend.set_tx_mute(0, True)
        backend.inhibit_tx()
        backend.set_tx_mute(0, False)
        for lane in (0, 1):
            with self.subTest(lane=lane), self.assertRaises(RuntimeError):
                backend.submit_tx_group(((lane, _burst(), T1),))
        # 일시 mute 원복은 그대로 반영되지만 억제는 남는다.
        self.assertEqual([False, True], backend._tx_muted)

    def test_plain_retune_mute_keeps_queued_bursts_untouched(self):
        # 일반 retune mute는 queue를 비우지 않는다 — 동축 정렬 companion과 예약 송신 보존.
        backend = DualLaneFlowgraphBackend(SELECTOR, "fc32", "sc16")
        backend.submit_tx_group(((1, _burst(), T1),))
        backend.set_tx_mute(0, True)
        self.assertEqual([1, 1], [len(backend._tx_sources[lane]._queue) for lane in (0, 1)])
        backend.set_tx_mute(0, False)
        out = _SourceTap(backend._tx_sources[1]).drain()
        self.assertEqual(BURST, numpy.count_nonzero(out))

    def test_duplicate_inhibit_is_idempotent(self):
        backend = DualLaneFlowgraphBackend(SELECTOR, "fc32", "sc16", active_lanes=(0,))
        backend.submit_tx_group(((0, _burst(), T1),))
        backend.inhibit_tx()
        second = backend.inhibit_tx()
        self.assertEqual(
            {"inhibited_lanes": [0], "already_inhibited": True, "dropped_bursts": 0,
             "zeroed_bursts": 0, "graph_open": True},
            second,
        )
        self.assertEqual([True], backend._tx_muted)

    def test_inhibit_after_graph_stop_still_blocks_new_tx(self):
        backend = DualLaneFlowgraphBackend(SELECTOR, "fc32", "sc16", active_lanes=(0,))
        self.assertTrue(backend.stop(1_000_000_000))
        summary = backend.inhibit_tx()
        self.assertFalse(summary["graph_open"])
        with self.assertRaises(RuntimeError):
            backend.submit_tx_group(((0, _burst(), T1),))

    def test_concurrent_submit_source_work_and_inhibit(self):
        for active in ((0,), (0, 1)):
            with self.subTest(active_lanes=active):
                self._race(active)

    def _race(self, active):
        backend = DualLaneFlowgraphBackend(SELECTOR, "fc32", "sc16", active_lanes=active)
        taps = [_SourceTap(backend._tx_sources[lane]) for lane in active]
        inhibited = threading.Event()
        stop = threading.Event()
        violations, emitted_before = [], [0]

        def submitter():
            number = 0
            while not stop.is_set():
                after = inhibited.is_set()
                number += 1
                try:
                    backend.submit_tx_group(((0, _burst(count=32), T1 + number),))
                except RuntimeError:
                    continue
                if after:
                    violations.append(("submit accepted after inhibit", number))

        def pumper():
            while not stop.is_set():
                after = inhibited.is_set()
                for tap in taps:
                    out = tap.pump(7)
                    nonzero = int(numpy.count_nonzero(out))
                    if after and nonzero:
                        violations.append(("non-zero sample after inhibit", nonzero))
                    elif not after:
                        emitted_before[0] += nonzero

        threads = [threading.Thread(target=submitter, daemon=True),
                   threading.Thread(target=pumper, daemon=True)]
        for thread in threads:
            thread.start()
        try:
            deadline = time.monotonic() + 5.0
            while emitted_before[0] < 200 and time.monotonic() < deadline:
                time.sleep(0.001)
            backend.inhibit_tx()
            inhibited.set()
            time.sleep(0.05)
        finally:
            # 억제가 예외로 끝나도 보조 thread를 반드시 멈춘다.
            stop.set()
            for thread in threads:
                thread.join(5.0)
        self.assertGreater(emitted_before[0], 0, "경합 전 실제 송신 샘플이 흘러야 한다")
        self.assertEqual([], violations)


# ---------------------------------------------------------------------------
# PiOperations.do_inhibit — 실제 adapter lease의 실제 backend
# ---------------------------------------------------------------------------


class _InProcessBackendFactory:
    """production factory 호출 형식(positional + OTA keyword)으로 실제 backend를 만든다."""

    def __init__(self):
        self.workers = []

    def __call__(self, *args, **kwargs):
        worker = DualLaneFlowgraphBackend(*args, **kwargs)
        self.workers.append(worker)
        return worker

    @staticmethod
    def discover(_selector):
        return (SERIAL,)


def _leased_operations(*, ota):
    resolved = _resolved(ota)
    clock = vdeter_time.TestTimeSource(
        1_900_000_000_000_000_000, 50_000_000_000,
        utc_clock_id="inhibit-utc", monotonic_clock_id="inhibit-mono",
    )
    factory = _InProcessBackendFactory()
    radio = LaneB210RadioAdapter(
        clock, DeterministicIdSource(4200), RecordingInternalEventSink(),
        resolved=resolved, sidecar=_StubSidecar(((0, "C5"),)), worker_factory=factory,
        monitor_enabled=False,
    )
    opened = radio.open_qualification_lease(
        lease_id="inhibit", rx_gain_db=(COMMON_GAIN_DB, COMMON_GAIN_DB)
    )
    if opened.is_err:
        raise AssertionError(opened.error)
    operations = PiOperations(
        endpoint=SimpleNamespace(dependencies=SimpleNamespace(radio=radio)),
        resolved=resolved, run_root="unused", endpoint_id=resolved.endpoint_id,
    )
    return operations, radio.lease.worker


class _FailingInhibitWorker:
    """억제 RPC가 실패하는 worker (예: 자식 프로세스 응답 시간 초과)."""

    def __init__(self, error):
        self.error = error
        self.calls = 0

    def inhibit_tx(self):
        self.calls += 1
        raise self.error


class DoInhibitTests(_FakeRadioModules):
    def test_ota_inhibit_touches_only_lane_zero_and_records_the_result(self):
        operations, worker = _leased_operations(ota=True)
        self.assertEqual((0,), worker._active_lanes)
        worker.submit_tx_group(((0, _burst(), T1),))
        tap = _SourceTap(worker._tx_sources[0])
        tap.pump(16)

        operations.do_inhibit({"private_code": "TEST", "root_cause_id": str(uuid.uuid4())})

        (record,) = [e for e in operations.evidence if e["kind"] == "inhibit"]
        self.assertEqual(INHIBITED, record["outcome"])
        self.assertEqual("TEST", record["private_code"])
        self.assertEqual([0], record["active_lanes"])
        self.assertEqual([0], record["worker"]["inhibited_lanes"])
        self.assertEqual(0, numpy.count_nonzero(tap.drain()))
        self.assertEqual({0}, self._usrp("sink").touched)

    def test_coax_inhibit_covers_both_lanes(self):
        operations, worker = _leased_operations(ota=False)
        operations.do_inhibit({"private_code": "TEST"})
        (record,) = [e for e in operations.evidence if e["kind"] == "inhibit"]
        self.assertEqual(INHIBITED, record["outcome"])
        self.assertEqual([0, 1], record["active_lanes"])
        self.assertEqual([0, 1], record["worker"]["inhibited_lanes"])
        self.assertEqual([True, True], worker._tx_muted)

    def test_inhibit_failure_is_recorded_and_raised(self):
        from vdeter.radio.b210.isolated_backend import B210BackendTimeout

        operations, _ = _leased_operations(ota=True)
        failing = _FailingInhibitWorker(B210BackendTimeout("inhibit_tx timed out"))
        operations.radio.lease.worker = failing
        with self.assertRaises(B210BackendTimeout):
            operations.do_inhibit({"private_code": "TEST"})
        (record,) = [e for e in operations.evidence if e["kind"] == "inhibit"]
        self.assertEqual(FAILED, record["outcome"])
        self.assertIn("B210BackendTimeout", record["error"])
        self.assertEqual(1, failing.calls)

    def test_no_worker_is_recorded_without_claiming_a_worker_inhibit(self):
        operations, _ = _leased_operations(ota=True)
        operations.radio.close_qualification_lease()
        operations.do_inhibit({"private_code": "TEST"})
        (record,) = [e for e in operations.evidence if e["kind"] == "inhibit"]
        self.assertEqual(NO_WORKER, record["outcome"])
        self.assertNotIn("worker", record)


# ---------------------------------------------------------------------------
# coordinator.emergency_inhibit → runtime client → 실제 PiOperations
# ---------------------------------------------------------------------------


class _InhibitRecordingEndpoint(_FakeGateEndpoint):
    def __init__(self, endpoint_id):
        super().__init__(endpoint_id)
        self.inhibit_flags = []

    def fail_pending_start(self, error, inhibit=False):
        super().fail_pending_start(error, inhibit)
        self.inhibit_flags.append(inhibit)


class RuntimeClientEmergencyInhibitTests(_FakeRadioModules):
    def _group(self, operations):
        coordinator, clients, _ = _build_group(_Clock())
        client = clients["MASS-A"]
        endpoint = _InhibitRecordingEndpoint("MASS-A")
        client._endpoint = endpoint
        client._operations = operations
        return coordinator, client, endpoint

    @staticmethod
    def _inhibit_outcome(client):
        (entry,) = client._outcomes.values()
        return entry

    def test_successful_inhibit_completes_and_closes_the_start_gate(self):
        operations, _ = _leased_operations(ota=True)
        coordinator, client, endpoint = self._group(operations)
        coordinator.emergency_inhibit("TEST_CODE", str(uuid.uuid4()))
        entry = self._inhibit_outcome(client)
        self.assertEqual("COMPLETED", entry["terminal_status"])
        self.assertEqual("TX_INHIBITED", client.state)
        self.assertEqual([True], endpoint.inhibit_flags)

    def test_failed_inhibit_is_rejected_but_the_start_gate_still_closes(self):
        from vdeter.radio.b210.isolated_backend import B210BackendTimeout

        operations, _ = _leased_operations(ota=True)
        operations.radio.lease.worker = _FailingInhibitWorker(B210BackendTimeout("timeout"))
        coordinator, client, endpoint = self._group(operations)
        coordinator.emergency_inhibit("TEST_CODE", str(uuid.uuid4()))
        entry = self._inhibit_outcome(client)
        # 실패를 성공으로 응답하지 않는다.
        self.assertEqual("REJECTED", entry["terminal_status"])
        self.assertEqual("CONTROL_BARRIER_FAILED", entry["private_code"])
        self.assertEqual("TX_INHIBITED", client.state)
        # worker 억제가 실패해도 endpoint start gate는 닫힌다.
        self.assertEqual([True], endpoint.inhibit_flags)
        kinds = [e["kind"] for e in operations.evidence]
        self.assertIn("handler_exception", kinds)
        (record,) = [e for e in operations.evidence if e["kind"] == "inhibit"]
        self.assertEqual(FAILED, record["outcome"])

    def test_repeated_inhibit_command_is_accepted_again(self):
        operations, _ = _leased_operations(ota=True)
        coordinator, client, endpoint = self._group(operations)
        coordinator.emergency_inhibit("FIRST", str(uuid.uuid4()))
        coordinator.emergency_inhibit("SECOND", str(uuid.uuid4()))
        statuses = sorted(e["terminal_status"] for e in client._outcomes.values())
        self.assertEqual(["COMPLETED", "COMPLETED"], statuses)
        records = [e for e in operations.evidence if e["kind"] == "inhibit"]
        self.assertEqual([False, True], [r["worker"]["already_inhibited"] for r in records])


if __name__ == "__main__":
    unittest.main()
