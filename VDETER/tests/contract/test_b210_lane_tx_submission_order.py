"""B210 lane adapter TX 제출 순서: 이미 제출한 burst보다 뒤 시각이 아닌 새 burst를 넣지 않는다.

B210 dual-lane worker는 장치 하나의 TX를 한 sample stream에서 제출 순서대로 내보낸다(그룹에
없는 lane은 같은 시각 zero companion). 그래서 뒤쪽 시각 burst가 먼저 제출된 뒤 그보다 이른
burst가 오면, 그 burst는 앞 burst가 끝난 뒤에야 나가 반드시 늦는다(실측: UHD TIME_ERROR). 같은
시각의 별도 요청도 다른 lane이라 해도 앞 group 뒤에 서므로 같다(한 요청의 dual-lane group은 한 번에
나간다). Stage 3 Radio 계약은 이런 삽입 요청을 거부한다. production `LaneB210RadioAdapter.schedule_tx`를
그대로 부르고, worker는 제출 순서 stream을 흉내내는 시험 double이다. 실제 B210을 열지 않는다.
"""

import os
import sys
import threading
import unittest
import uuid
from types import SimpleNamespace

_HERE = os.path.dirname(os.path.abspath(__file__))
_SRC = os.path.abspath(os.path.join(_HERE, "..", "..", "src"))
if _SRC not in sys.path:
    sys.path.insert(0, _SRC)

from vdeter.b210_system import radio_adapter as RA  # noqa: E402
from vdeter.b210_system.configuration import UPPER_CHANNEL_NAME  # noqa: E402
from vdeter.b210_system.routing import RouteContext, RouteSidecar  # noqa: E402
from vdeter.common.contracts.radio import (  # noqa: E402
    RadioDeviceState,
    RadioTxRequest,
    SAMPLE_FORMAT_CF32LE,
    SampleBlock,
    SampleContinuity,
)
from vdeter.common.errors import ErrorCode  # noqa: E402
from vdeter.common.identifiers import BurstId, PhysicalChannel  # noqa: E402
from vdeter.common.results import Ok  # noqa: E402
from vdeter.common.time import ClockDomain, TimePoint  # noqa: E402

#: hardware ns = UTC ns − 이 값 (시험 bridge).
_UTC_BASE_NS = 1_790_000_000_000_000_000
_SLOT_NS = 26_666_667
_TUNE_HZ = 161_837_500
_CHANNEL = PhysicalChannel(UPPER_CHANNEL_NAME)
_ROC_STATION = 222_222_222
_MASS_A_STATION = 111_111_111


class _StreamWorker:
    """장치 하나의 TX stream: 제출 순서로 실행하고, 앞 burst가 끝나기 전 시각의 burst는 늦는다."""

    def __init__(self) -> None:
        self.submitted = []
        self.late = []
        self._tail_end_ns = None

    def submit_tx_group(self, bursts) -> None:
        start = bursts[0][2]
        self.submitted.append(tuple(lane for lane, _data, _t in bursts))
        if self._tail_end_ns is not None and start < self._tail_end_ns:
            self.late.append(start)
        self._tail_end_ns = max(self._tail_end_ns or 0, start) + _SLOT_NS


class _Sidecar:
    def __init__(self) -> None:
        self.plans = {}
        self.terminals = []

    def reserve_burst(self, burst_id_value, endpoint_id, channel_name, *, pairwise_edge=None):
        return Ok(self.plans[burst_id_value])

    def terminal_burst(self, burst_id_value, outcome):
        self.terminals.append((burst_id_value, outcome))


class _TimeSource:
    def now_monotonic(self):
        return TimePoint.from_nanoseconds(1, ClockDomain.MONOTONIC, "test-monotonic")


class _Probe(RA.LaneB210RadioAdapter):
    """production `schedule_tx`·async 소비를 그대로 쓰고 hardware 시각·publish만 대신한다."""

    __slots__ = ("now_ns", "published")

    def qualification_hardware_time_ns(self):  # noqa: D102
        return Ok(self.now_ns)

    def _publish_locked(self, *args, **kwargs):  # noqa: D102
        self.published.append(args[0] if args else None)

    def _finish_retune_locked(self, parent):  # noqa: D102
        pass

    def _emit_status_changed_locked(self):  # noqa: D102
        pass


def _probe(sidecar=None) -> _Probe:
    probe = object.__new__(_Probe)
    probe._lock = threading.RLock()
    probe._condition = threading.Condition(threading.RLock())
    probe._resolved = SimpleNamespace(
        run_mode="OPERATIONAL", rf_tune_for_channel=lambda _name: _TUNE_HZ)
    probe._terminal_keys = set()
    probe._generation = 0
    probe._tx_parents = {}
    probe._tx_terminal_outcomes = {}
    probe._sidecar = sidecar if sidecar is not None else _Sidecar()
    probe._endpoint_id = "ROC"
    probe._pairwise_edge = None
    probe._bridge = SimpleNamespace(utc_label_to_hardware_ns=lambda ns: ns - _UTC_BASE_NS)
    probe._last_tx_tune_hz = _TUNE_HZ
    probe._lease = SimpleNamespace(worker=_StreamWorker())
    probe._stopping = False
    probe._state = RadioDeviceState.RUNNING
    probe._tx_rejected = {_CHANNEL.name: 0}
    probe._late_command_count = 0
    probe._underflow_count = 0
    probe._time_source = _TimeSource()
    probe._private_faults = []
    probe.now_ns = 0
    probe.published = []
    return probe


def _request(probe, hardware_start_ns, lanes):
    burst = str(uuid.uuid4())
    probe._sidecar.plans[burst] = SimpleNamespace(
        children=tuple((lane, f"C{lane + 1}") for lane in lanes), fanout_scope="ADDRESSED")
    at = TimePoint.from_nanoseconds(_UTC_BASE_NS + hardware_start_ns, ClockDomain.UTC, "test-utc")
    samples = SampleBlock(SAMPLE_FORMAT_CF32LE, 307_200, 8_192, b"\x00" * (8_192 * 8), at,
                          SampleContinuity.CONTIGUOUS)
    return RadioTxRequest(BurstId(burst), _CHANNEL, at, samples)


def _routed_request(probe, hardware_start_ns, destination_station):
    """실제 `RouteSidecar`에 ROC 발신 route를 결속한 요청 (`None`이면 broadcast)."""

    burst = str(uuid.uuid4())
    kind = "BROADCAST" if destination_station is None else "ADDRESSED"
    sidecar = probe._sidecar
    sidecar._bursts[(sidecar.lane_generation, burst)] = RouteContext(
        method_kind="test", source_station_id=_ROC_STATION, destination_kind=kind,
        destination_station_id=destination_station, original_source_station_id=_ROC_STATION,
        original_destination_kind=kind, original_destination_station_id=destination_station,
        request_digest="0" * 64)
    at = TimePoint.from_nanoseconds(_UTC_BASE_NS + hardware_start_ns, ClockDomain.UTC, "test-utc")
    samples = SampleBlock(SAMPLE_FORMAT_CF32LE, 307_200, 8_192, b"\x00" * (8_192 * 8), at,
                          SampleContinuity.CONTIGUOUS)
    return RadioTxRequest(BurstId(burst), _CHANNEL, at, samples)


class LaneTxSubmissionOrderTest(unittest.TestCase):
    def test_earlier_burst_after_a_later_one_is_rejected_before_the_worker(self):
        probe = _probe()
        broadcast = _request(probe, 600_000_000, lanes=(0, 1))
        ack = _request(probe, 440_000_000, lanes=(0,))
        self.assertTrue(probe.schedule_tx(broadcast).is_ok)
        rejected = probe.schedule_tx(ack)
        self.assertTrue(rejected.is_err)
        self.assertEqual(ErrorCode.RADIO_RESOURCE_CONFLICT, rejected.error.code)
        # 늦을 수밖에 없는 burst는 stream에 들어가지 않는다.
        self.assertEqual([(0, 1)], probe._lease.worker.submitted)
        self.assertEqual([], probe._lease.worker.late)
        self.assertNotIn(ack.burst_id.value, probe._tx_parents)
        self.assertEqual(1, probe._tx_rejected[_CHANNEL.name])

    def test_time_ordered_and_adjacent_submissions_are_unchanged(self):
        probe = _probe()
        first = _request(probe, 440_000_000, lanes=(0,))
        second = _request(probe, 600_000_000, lanes=(0, 1))
        adjacent = _request(probe, 600_000_000 + _SLOT_NS, lanes=(1,))
        for request in (first, second, adjacent):
            self.assertTrue(probe.schedule_tx(request).is_ok)
        self.assertEqual([(0,), (0, 1), (1,)], probe._lease.worker.submitted)
        self.assertEqual([], probe._lease.worker.late)
        self.assertEqual(0, probe._tx_rejected[_CHANNEL.name])

    def test_same_time_request_on_the_other_lane_is_rejected(self):
        probe = _probe()
        first = _request(probe, 600_000_000, lanes=(0,))
        second = _request(probe, 600_000_000, lanes=(1,))
        self.assertTrue(probe.schedule_tx(first).is_ok)
        rejected = probe.schedule_tx(second)
        self.assertTrue(rejected.is_err)
        self.assertEqual(ErrorCode.RADIO_RESOURCE_CONFLICT, rejected.error.code)
        # 별도 요청 둘은 각자 zero companion을 달고 stream에 차례로 들어가 두 번째가 겹친다.
        self.assertEqual([(0,)], probe._lease.worker.submitted)
        self.assertEqual([], probe._lease.worker.late)

    def test_one_dual_lane_group_is_a_single_submission(self):
        probe = _probe()
        group = _request(probe, 600_000_000, lanes=(0, 1))
        self.assertTrue(probe.schedule_tx(group).is_ok)
        self.assertEqual([(0, 1)], probe._lease.worker.submitted)
        self.assertEqual([], probe._lease.worker.late)

    def test_order_rejection_creates_no_route_reservation(self):
        sidecar = RouteSidecar()
        probe = _probe(sidecar)
        broadcast = _routed_request(probe, 600_000_000, None)
        earlier = _routed_request(probe, 440_000_000, _MASS_A_STATION)
        same_time = _routed_request(probe, 600_000_000, _MASS_A_STATION)
        self.assertTrue(probe.schedule_tx(broadcast).is_ok)
        for request in (earlier, same_time):
            rejected = probe.schedule_tx(request)
            self.assertTrue(rejected.is_err)
            self.assertEqual(ErrorCode.RADIO_RESOURCE_CONFLICT, rejected.error.code)
            # 거부된 요청은 예약을 만들지 않는다 — RESERVED로 남는 원장 항목이 없다.
            self.assertNotIn((sidecar.lane_generation, request.burst_id.value),
                             sidecar._reservations)
        reserved = [item["reserved_burst"] for item in sidecar.evidence()
                    if item["kind"] == "burst_reserved"]
        self.assertEqual([broadcast.burst_id.value], reserved)
        self.assertEqual([(0, 1)], probe._lease.worker.submitted)

    def test_only_pending_bursts_bound_the_order(self):
        probe = _probe()
        later = _request(probe, 600_000_000, lanes=(0, 1))
        self.assertTrue(probe.schedule_tx(later).is_ok)
        # 앞서 제출한 burst가 terminal이 되면(production BURST_ACK 소비) 더는 순서를 묶지 않는다.
        with probe._condition:
            for _lane in (0, 1):
                probe._consume_async_locked({"outcome": "BURST_ACK", "hardware_time_ns": 600_000_000})
        self.assertNotIn(later.burst_id.value, probe._tx_parents)
        earlier = _request(probe, 440_000_000, lanes=(0,))
        self.assertTrue(probe.schedule_tx(earlier).is_ok)


class SyncRejectedAckReplayTest(unittest.TestCase):
    """순서 거부는 Radio의 동기 거부다 — 기존 수락 전 실패 경로로 MAC에 가서 ACK 재송신을 막지 않는다.

    Runtime의 `_execute_tx`는 Radio 종류와 무관하게 `schedule_tx` 거부를 `DependencyFailedEvent`로
    넘긴다. software group에서 ROC의 첫 MAC ACK 제출을 같은 오류(`RADIO_RESOURCE_CONFLICT`)로
    동기 거부하고, MASS-A 재전송에 대한 재-ACK로 전송이 끝나는지 본다.
    """

    def test_order_rejection_of_an_ack_releases_the_replay_for_the_retransmission(self):
        from unittest import mock

        from tests.support.stage4 import Type0OverrideProfile
        from tests.support.stage5 import (
            MASS_A_STATION_ID,
            ROC_STATION_ID,
            build_stage5_software_group,
            drive_stage5_group,
            received_payloads,
            start_stage5_group,
        )
        from vdeter.common.addressing import Addressed
        from vdeter.common.contracts.service import (
            SubmitTransferRequest,
            TransferState,
            TransferStatusRequest,
        )
        from vdeter.common.errors import ErrorCategory, Layer
        from vdeter.common.identifiers import PayloadFormat
        from vdeter.common.results import internal_error
        from vdeter.radio.software.adapter import SoftwareRadioAdapter
        from vdeter.runtime.endpoint import Stage4Support
        from vdeter.runtime.mac_commands import MacIngressQueue

        class _Lower:
            def next_int(self, low, high):
                return low

            def description(self):
                return "order-test:lower-bound"

        clock, group = build_stage5_software_group(
            type0_override=Type0OverrideProfile(selection_interval=30, short_data_limit=4,
                                                system_status=0),
            random_source_factory=lambda _index: _Lower(),
        )
        start_stage5_group(clock, group, deliver_roc_type0=True)
        stations = group.by_station()
        mass_a = stations[MASS_A_STATION_ID.value]
        roc = stations[ROC_STATION_ID.value]
        seen = []
        state = {"current_ack": None, "rejected": None}
        original_execute = Stage4Support._execute_tx
        original_schedule = SoftwareRadioAdapter.schedule_tx
        original_enqueue = MacIngressQueue.enqueue

        def execute_tx(support, command, request):
            replay_ids = {item.replay_command_id for item in support.mac.state.delivery_ledger
                          if item.replay_command_id is not None}
            state["current_ack"] = (command.command_id
                                    if support is roc.stage4 and command.command_id in replay_ids
                                    else None)
            try:
                return original_execute(support, command, request)
            finally:
                state["current_ack"] = None

        def schedule_tx(adapter, request):
            if (adapter is roc.radio and state["current_ack"] is not None
                    and state["rejected"] is None):
                state["rejected"] = state["current_ack"]
                return internal_error(
                    Layer.RADIO, ErrorCode.RADIO_RESOURCE_CONFLICT, ErrorCategory.RESOURCE,
                    "이미 제출한 뒤쪽 TX 앞에 새 TX를 삽입할 수 없습니다")
            return original_schedule(adapter, request)

        def enqueue(queue, payload, *args, **kwargs):
            if queue is roc.stage4.ingress:
                seen.append((type(payload).__name__, getattr(payload, "command_id", None)))
            return original_enqueue(queue, payload, *args, **kwargs)

        for target, name, replacement in ((Stage4Support, "_execute_tx", execute_tx),
                                          (SoftwareRadioAdapter, "schedule_tx", schedule_tx),
                                          (MacIngressQueue, "enqueue", enqueue)):
            patcher = mock.patch.object(target, name, replacement)
            patcher.start()
            self.addCleanup(patcher.stop)

        payload = b"\x16\x00\xff\x02"
        accepted = mass_a.submit(SubmitTransferRequest(
            destination=Addressed(ROC_STATION_ID),
            payload_format=PayloadFormat("test.stage0.opaque"),
            payload=payload, ack_required=True))
        self.assertTrue(accepted.is_ok, accepted)
        final = None
        for _ in range(1200):
            drive_stage5_group(clock, group, 1)
            final = mass_a.status(TransferStatusRequest(accepted.value.transfer_id)).value.state
            if final in (TransferState.COMPLETED, TransferState.FAILED):
                break
        self.assertIsNotNone(state["rejected"], "ROC MAC ACK 제출이 없었다")
        rejected = state["rejected"]
        # 수락 전 거부는 기존 DependencyFailedEvent로 가고, 수락·완료 event는 없다.
        self.assertEqual(["DependencyFailedEvent"],
                         [kind for kind, cid in seen if cid == rejected])
        self.assertNotIn(rejected, [p.command_id for p in roc.stage4.mac.state.pending_commands])
        self.assertEqual([], [item.key for item in roc.stage4.mac.state.delivery_ledger
                              if item.replay_command_id == rejected])
        # 재-ACK가 나가 전송이 끝난다.
        self.assertIs(TransferState.COMPLETED, final)
        self.assertEqual(1, received_payloads(roc).count(payload))
        group.stop()


if __name__ == "__main__":
    unittest.main()
