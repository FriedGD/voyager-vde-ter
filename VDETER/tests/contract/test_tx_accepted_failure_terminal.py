"""Radio가 수락한 TX가 뒤에 실패하면 그 terminal이 해당 MAC 명령에 전달되는가 (software Runtime).

장치가 burst를 수락한 뒤 실패를 알리면 Radio는 그 burst 상관 ID와 오류를 붙인 `LAYER_ERROR`를
한 번 낸다. Runtime은 이것을 기존 `PhyTxFailedEvent`로 해당 PHY 명령에 결속해야 한다. 결속이
없으면 MAC은 그 명령을 끝까지 "송신 중"으로 들고 있어 ACK 재송신과 bounded sequence가 멈춘다.

RF를 대체하는 것은 software radio fault(`SoftwareRadioFault`)와 software 매질의 burst 취소뿐이다.
매질 취소는 B210에서 늦은 명령이 송출되지 않는 경우를 흉내낸다. 실패 이벤트가 송출 여부를 말하지는
않는다 — 오류가 났지만 매질에는 실린 경우도 따로 확인한다. MAC 상태는 직접 바꾸지 않고, MAC
입력은 통과형 관찰자로만 기록한다.
"""

from __future__ import annotations

import unittest
from collections import defaultdict
from unittest import mock

from tests.support.stage4 import (
    ROC_STATION_ID as STAGE4_ROC_STATION_ID,
    Type0OverrideProfile,
    build_stage4_software_group,
    drive_stage4_group,
    start_stage4_group,
)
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
from vdeter.common.errors import Correlation, ErrorCategory, ErrorCode, Layer
from vdeter.common.events import EventSeverity, InternalEvent, InternalEventType
from vdeter.common.identifiers import BurstId, PayloadFormat
from vdeter.common.results import internal_error
from vdeter.mac.models import TYPE0_AUTH_TX_FAILED
from vdeter.radio.software import SoftwareRadioFault
from vdeter.runtime.endpoint import Stage4Support
from vdeter.runtime.mac_commands import MacIngressQueue

OPAQUE = PayloadFormat("test.stage0.opaque")
FAST_TYPE0 = Type0OverrideProfile(selection_interval=30, short_data_limit=4, system_status=0)
MAX_STEPS = 1200


class _LowerBoundRandom:
    def next_int(self, low: int, high: int) -> int:
        return low

    def description(self) -> str:
        return "tx-failure-test:lower-bound"


class _IngressLog:
    """MAC ingress에 들어간 입력을 (queue별) 기록하는 통과형 관찰자. 동작은 바꾸지 않는다."""

    def __init__(self, test):
        self.by_queue = defaultdict(list)
        original = MacIngressQueue.enqueue
        log = self

        def enqueue(queue, payload, *args, **kwargs):
            error = getattr(payload, "error", None)
            log.by_queue[id(queue)].append(
                (type(payload).__name__, getattr(payload, "command_id", None),
                 getattr(error, "code", None), getattr(payload, "packet_id", None))
            )
            return original(queue, payload, *args, **kwargs)

        patcher = mock.patch.object(MacIngressQueue, "enqueue", enqueue)
        patcher.start()
        test.addCleanup(patcher.stop)

    def for_command(self, endpoint, command_id):
        return [item for item in self.by_queue[id(endpoint.stage4.ingress)] if item[1] == command_id]

    def kinds(self, endpoint, kind):
        return [item for item in self.by_queue[id(endpoint.stage4.ingress)] if item[0] == kind]


def _stage5_group():
    clock, group = build_stage5_software_group(
        type0_override=FAST_TYPE0,
        random_source_factory=lambda _index: _LowerBoundRandom(),
    )
    start_stage5_group(clock, group, deliver_roc_type0=True)
    return clock, group


def _arm_tx_fault(endpoint, burst_value, *, drop):
    """수락된 burst 하나에 production fault API로 늦은 명령 실패를 건다.

    `drop=True`면 그 burst를 software 매질에서도 거둔다(늦은 명령이 송출되지 않는 B210 모형).
    """

    radio = endpoint.radio
    radio._faults = tuple(radio._faults) + (
        SoftwareRadioFault(
            operation="tx",
            error_code=ErrorCode.RADIO_LATE_COMMAND,
            burst_id=BurstId(burst_value),
            adapter_id=radio._endpoint_id,
        ),
    )
    if drop:
        radio._medium.cancel(burst_value, source_endpoint_id=radio._endpoint_id)


def _drop_from_medium(endpoint, burst_value):
    radio = endpoint.radio
    radio._medium.cancel(burst_value, source_endpoint_id=radio._endpoint_id)


def _ack_burst(roc, already=()):
    """ROC ledger의 재-ACK 명령에 대응하는, Runtime이 추적 중인 burst."""

    replay_ids = {
        item.replay_command_id for item in roc.stage4.mac.state.delivery_ledger
        if item.replay_command_id is not None
    }
    for burst_value, (command, _packet_id) in tuple(roc.stage4._burst_commands.items()):
        if burst_value not in already and command.command_id in replay_ids:
            return burst_value, command.command_id
    return None


def _layer_error_event(burst_value=None, *, code=ErrorCode.RADIO_LATE_COMMAND, layer=Layer.RADIO,
                       clock=None):
    """Radio adapter가 내는 것과 같은 모양의 `LAYER_ERROR` (경계 반례용)."""

    correlation = Correlation(burst_id=BurstId(burst_value)) if burst_value is not None else Correlation()
    error = internal_error(layer, code, ErrorCategory.DEVICE, "시험 반례", correlation=correlation).error
    return InternalEvent(
        event_id="tx-failure-test-event",
        event_type=InternalEventType.LAYER_ERROR,
        occurred_at=clock.now_monotonic(),
        severity=EventSeverity.ERROR,
        layer=layer,
        correlation=correlation,
        payload=None,
        error=error,
    )


class ShortDataAckFailureTest(unittest.TestCase):
    """MASS-A → ROC short data(ack 필요). ROC의 MAC ACK burst가 수락 뒤 실패한다."""

    def _run(self, *, fault, drop):
        log = _IngressLog(self)
        clock, group = _stage5_group()
        stations = group.by_station()
        mass_a = stations[MASS_A_STATION_ID.value]
        roc = stations[ROC_STATION_ID.value]
        payload = b"\x16\x00\xff\x01"
        accepted = mass_a.submit(SubmitTransferRequest(
            destination=Addressed(ROC_STATION_ID), payload_format=OPAQUE,
            payload=payload, ack_required=True))
        self.assertTrue(accepted.is_ok, accepted)
        transfer_id = accepted.value.transfer_id
        acks = []
        state = None
        for _ in range(MAX_STEPS):
            drive_stage5_group(clock, group, 1)
            found = _ack_burst(roc, already={item[0] for item in acks})
            if found is not None:
                acks.append(found)
                if len(acks) == 1:
                    if fault:
                        _arm_tx_fault(roc, found[0], drop=drop)
                    elif drop:
                        _drop_from_medium(roc, found[0])
            state = mass_a.status(TransferStatusRequest(transfer_id)).value.state
            if state in (TransferState.COMPLETED, TransferState.FAILED):
                break
        drive_stage5_group(clock, group, 30)
        return log, clock, group, mass_a, roc, transfer_id, payload, acks, state

    def _assert_no_residual(self, roc, command_id):
        self.assertNotIn(command_id, [p.command_id for p in roc.stage4.mac.state.pending_commands])
        self.assertNotIn(command_id, [c.command_id for c, _ in roc.stage4._burst_commands.values()])
        self.assertEqual([], [item.key for item in roc.stage4.mac.state.delivery_ledger
                              if item.replay_command_id == command_id])

    def test_normal_ack_is_unchanged(self):
        log, _clock, group, _mass_a, roc, _tid, payload, acks, state = self._run(fault=False, drop=False)
        self.assertIs(TransferState.COMPLETED, state)
        self.assertGreaterEqual(len(acks), 1)
        command_id = acks[0][1]
        self.assertEqual(["PhyTxAcceptedEvent", "PhyTxCompletedEvent"],
                         [item[0] for item in log.for_command(roc, command_id)])
        self.assertEqual([], log.kinds(roc, "PhyTxFailedEvent"))
        self.assertEqual(1, received_payloads(roc).count(payload))
        self._assert_no_residual(roc, command_id)
        group.stop()

    def test_late_command_not_emitted_releases_ack_and_reacks_retransmission(self):
        log, _clock, group, mass_a, roc, transfer_id, payload, acks, state = self._run(
            fault=True, drop=True)
        self.assertGreaterEqual(len(acks), 2, "실패한 ACK 뒤 재-ACK burst가 없다")
        failed_command = acks[0][1]
        events = log.for_command(roc, failed_command)
        self.assertEqual(["PhyTxAcceptedEvent", "PhyTxFailedEvent"], [item[0] for item in events])
        # 실패 원인과 명령 identity가 보존된다.
        self.assertEqual(ErrorCode.RADIO_LATE_COMMAND, events[1][2])
        self.assertIsNotNone(events[1][3])
        self.assertEqual(events[0][3], events[1][3])
        self._assert_no_residual(roc, failed_command)
        # 다음 데이터 재전송에 대한 재-ACK가 정상 완료되고 송신측이 끝난다.
        self.assertEqual(["PhyTxAcceptedEvent", "PhyTxCompletedEvent"],
                         [item[0] for item in log.for_command(roc, acks[1][1])])
        self.assertIs(TransferState.COMPLETED, state)
        self.assertEqual(1, received_payloads(roc).count(payload))
        group.stop()

    def test_air_loss_only_keeps_existing_reack(self):
        log, _clock, group, _mass_a, roc, _tid, payload, acks, state = self._run(fault=False, drop=True)
        self.assertIs(TransferState.COMPLETED, state)
        self.assertGreaterEqual(len(acks), 2)
        self.assertEqual(["PhyTxAcceptedEvent", "PhyTxCompletedEvent"],
                         [item[0] for item in log.for_command(roc, acks[0][1])])
        self.assertEqual([], log.kinds(roc, "PhyTxFailedEvent"))
        self.assertEqual(1, received_payloads(roc).count(payload))
        group.stop()

    def test_failure_that_was_still_emitted_has_one_terminal_and_keeps_evidence(self):
        log, _clock, group, _mass_a, roc, _tid, _payload, acks, state = self._run(fault=True, drop=False)
        # 매질에는 실렸으므로 송신측은 ACK를 받는다. 실패 이벤트를 "송출 0"으로 해석하지 않는다.
        self.assertIs(TransferState.COMPLETED, state)
        burst_value, command_id = acks[0]
        events = log.for_command(roc, command_id)
        self.assertEqual(["PhyTxAcceptedEvent", "PhyTxFailedEvent"], [item[0] for item in events])
        self._assert_no_residual(roc, command_id)
        sink = roc.dependencies.internal_event_sink
        scheduled = [e for e in sink.events_of(InternalEventType.BURST_SCHEDULED)
                     if e.correlation.burst_id is not None and e.correlation.burst_id.value == burst_value]
        errors = [e for e in sink.events_of(InternalEventType.LAYER_ERROR)
                  if e.correlation.burst_id is not None and e.correlation.burst_id.value == burst_value]
        completed = [e for e in sink.events_of(InternalEventType.BURST_COMPLETED)
                     if e.correlation.burst_id is not None and e.correlation.burst_id.value == burst_value]
        self.assertEqual(1, len(scheduled))
        self.assertEqual(1, len(errors))
        self.assertEqual([], completed)
        group.stop()


class RuntimeBindingBoundaryTest(unittest.TestCase):
    """Runtime 결속의 identity·중복·순서 경계 (같은 software group의 실제 Runtime)."""

    def setUp(self):
        self.log = _IngressLog(self)
        self.clock, self.group = _stage5_group()
        stations = self.group.by_station()
        self.mass_a = stations[MASS_A_STATION_ID.value]
        self.roc = stations[ROC_STATION_ID.value]

    def tearDown(self):
        try:
            self.group.stop()
        except Exception:  # noqa: BLE001 - 이미 정지한 group
            pass

    def _pending_tx_burst(self, endpoint, *, limit=400):
        for _ in range(limit):
            if endpoint.stage4._burst_commands:
                burst_value, (command, packet_id) = next(iter(endpoint.stage4._burst_commands.items()))
                return burst_value, command.command_id, packet_id
            drive_stage5_group(self.clock, self.group, 1)
        self.fail("추적 중인 TX burst가 생기지 않았다")

    def test_wrong_identity_and_rx_errors_are_not_bound(self):
        burst_value, command_id, _packet = self._pending_tx_burst(self.roc)
        for event in (
            _layer_error_event("7f2c1b9e-0000-4000-8000-000000000001", clock=self.clock),
            _layer_error_event(None, clock=self.clock),
            _layer_error_event(None, code=ErrorCode.RADIO_RX_OVERFLOW, clock=self.clock),
            _layer_error_event(burst_value, layer=Layer.PHY, clock=self.clock),
        ):
            self.roc.route_event(event)
        self.assertIn(burst_value, self.roc.stage4._burst_commands)
        self.assertEqual([], self.log.kinds(self.roc, "PhyTxFailedEvent"))
        self.assertIn(command_id, [p.command_id for p in self.roc.stage4.mac.state.pending_commands])

    def test_duplicate_failure_and_late_completion_bind_once(self):
        burst_value, command_id, _packet = self._pending_tx_burst(self.roc)
        event = _layer_error_event(burst_value, clock=self.clock)
        self.roc.route_event(event)
        self.roc.route_event(event)
        failed = [item for item in self.log.kinds(self.roc, "PhyTxFailedEvent") if item[1] == command_id]
        self.assertEqual(1, len(failed))
        late = InternalEvent(
            event_id="tx-failure-test-late-complete",
            event_type=InternalEventType.BURST_COMPLETED,
            occurred_at=self.clock.now_monotonic(),
            severity=EventSeverity.INFO,
            layer=Layer.RADIO,
            correlation=Correlation(burst_id=BurstId(burst_value)),
            payload=None,
        )
        self.assertFalse(self.roc.stage4.on_burst_completed(late))
        self.assertEqual([], [item for item in self.log.kinds(self.roc, "PhyTxCompletedEvent")
                              if item[1] == command_id])
        self.assertNotIn(command_id, [p.command_id for p in self.roc.stage4.mac.state.pending_commands])

    def test_failure_after_completion_is_not_bound(self):
        burst_value, command_id, _packet = self._pending_tx_burst(self.roc)
        for _ in range(400):
            if burst_value not in self.roc.stage4._burst_commands:
                break
            drive_stage5_group(self.clock, self.group, 1)
        self.assertEqual(["PhyTxAcceptedEvent", "PhyTxCompletedEvent"],
                         [item[0] for item in self.log.for_command(self.roc, command_id)])
        self.roc.route_event(_layer_error_event(burst_value, clock=self.clock))
        self.assertEqual([], self.log.kinds(self.roc, "PhyTxFailedEvent"))

    def test_stop_cancellations_stay_with_stop_drain_and_leave_no_residual(self):
        self._pending_tx_burst(self.roc)
        before = len(self.log.kinds(self.roc, "PhyTxFailedEvent"))
        stopped = self.group.stop()
        self.assertTrue(getattr(stopped, "is_ok", True), stopped)
        # stop이 취소한 TX는 기존 stop-drain이 정리한다 — MAC에 실패로 넘기지 않는다.
        self.assertEqual(before, len(self.log.kinds(self.roc, "PhyTxFailedEvent")))
        for endpoint in self.group.endpoints:
            self.assertEqual({}, dict(endpoint.stage4._burst_commands))
            self.assertEqual((), tuple(endpoint.stage4.mac.state.pending_commands))

    def test_previous_session_result_does_not_touch_a_new_session(self):
        burst_value, _command_id, _packet = self._pending_tx_burst(self.roc)
        self.group.stop()
        started = self.group.start()
        self.assertTrue(started.is_ok, started)
        drive_stage5_group(self.clock, self.group, 5)
        before = len(self.log.kinds(self.roc, "PhyTxFailedEvent"))
        self.roc.route_event(_layer_error_event(burst_value, clock=self.clock))
        self.assertEqual(before, len(self.log.kinds(self.roc, "PhyTxFailedEvent")))
        self.assertNotIn(burst_value, self.roc.stage4._burst_commands)


class DataSessionAckFailureTest(unittest.TestCase):
    """MASS-A → ROC Data Session. 수신측 ROC의 Type 13 ACK burst가 수락 뒤 실패한다."""

    def test_session_ack_failure_reaches_mac_once_and_session_completes(self):
        log = _IngressLog(self)
        clock, group = _stage5_group()
        stations = group.by_station()
        mass_a = stations[MASS_A_STATION_ID.value]
        roc = stations[ROC_STATION_ID.value]
        type13 = []
        original = Stage4Support._execute_tx

        def execute_tx(support, command, request):
            original(support, command, request)
            if support is roc.stage4 and bytes(request.packet[:1]) == b"\x0d":
                for burst_value, (stored, _pid) in support._burst_commands.items():
                    if stored.command_id == command.command_id:
                        type13.append((burst_value, command.command_id))

        patcher = mock.patch.object(Stage4Support, "_execute_tx", execute_tx)
        patcher.start()
        self.addCleanup(patcher.stop)
        payload = bytes((0xA1, 0x5E, 0x01)) + bytes(range(256)) * 2
        accepted = mass_a.submit(SubmitTransferRequest(
            destination=Addressed(ROC_STATION_ID), payload_format=OPAQUE,
            payload=payload, ack_required=True))
        self.assertTrue(accepted.is_ok, accepted)
        armed = False
        state = None
        for _ in range(MAX_STEPS):
            drive_stage5_group(clock, group, 1)
            if type13 and not armed:
                _arm_tx_fault(roc, type13[0][0], drop=False)
                armed = True
            state = mass_a.status(TransferStatusRequest(accepted.value.transfer_id)).value.state
            if state in (TransferState.COMPLETED, TransferState.FAILED):
                break
        drive_stage5_group(clock, group, 30)
        self.assertTrue(type13, "ROC Type 13 ACK burst가 없다")
        burst_value, command_id = type13[0]
        self.assertEqual(["PhyTxAcceptedEvent", "PhyTxFailedEvent"],
                         [item[0] for item in log.for_command(roc, command_id)])
        self.assertNotIn(command_id, [p.command_id for p in roc.stage4.mac.state.pending_commands])
        self.assertNotIn(burst_value, roc.stage4._burst_commands)
        self.assertIs(TransferState.COMPLETED, state)
        self.assertEqual(1, received_payloads(roc).count(payload))
        group.stop()


class AuthSequenceAcceptedFailureTest(unittest.TestCase):
    """인증 bounded sequence: Packet 0이 수락 뒤 실패하면 기존 실패 계약으로 끝난다."""

    def _fixture(self):
        clock, endpoints = build_stage4_software_group(with_type0=False)
        roc = next(e for e in endpoints
                   if e.dependencies.configuration.endpoint.station_id == STAGE4_ROC_STATION_ID)
        for endpoint in endpoints:
            endpoint.stage4.mac.coordinator.set_scenario_clock_generation_source(lambda: 7)
        start_stage4_group(clock, endpoints)
        roc.stage4.mac.coordinator.set_type0_auth_sender(True)
        return clock, endpoints, roc

    def _sequence_scheduled_ids(self, roc):
        return [e.correlation.packet_id.value
                for e in roc.dependencies.internal_event_sink.events_of(InternalEventType.BURST_SCHEDULED)
                if e.correlation is not None and e.correlation.packet_id is not None]

    def test_packet0_failure_after_acceptance_ends_flow_without_packet1(self):
        log = _IngressLog(self)
        clock, endpoints, roc = self._fixture()
        coordinator = roc.stage4.mac.coordinator
        self.assertTrue(roc.stage4.mac.accept_type0_auth_tx(
            flow_id="auth-fail", type0_vector=(235, 4, 0)).is_ok)
        armed = None
        flow = None
        for _ in range(MAX_STEPS):
            drive_stage4_group(clock, endpoints, 1, 40_000_000)
            flow = coordinator.type0_auth_tx()
            sequence = flow.sequence if flow is not None else None
            if armed is None and sequence is not None and sequence.fragments[0].state == "IN_FLIGHT":
                command_id = sequence.fragments[0].command_id
                for burst_value, (command, _pid) in roc.stage4._burst_commands.items():
                    if command.command_id == command_id:
                        _arm_tx_fault(roc, burst_value, drop=True)
                        armed = (burst_value, command_id)
            if flow is not None and flow.outcome is not None:
                break
        self.assertIsNotNone(armed, "Packet 0이 수락되지 않았다")
        self.assertEqual(TYPE0_AUTH_TX_FAILED, flow.outcome, flow)
        sequence = flow.sequence
        # 수락 뒤 실패는 TX_FRAGMENT_FAILED, 수락 전 거부는 기존 TX_DEPENDENCY_FAILED로 구분된다.
        self.assertEqual("TX_FRAGMENT_FAILED", sequence.failure_reason)
        self.assertEqual(["FAILED", "SKIPPED_AFTER_FAILURE"], [item.state for item in sequence.fragments])
        self.assertEqual(["PhyTxAcceptedEvent", "PhyTxFailedEvent"],
                         [item[0] for item in log.for_command(roc, armed[1])])
        drive_stage4_group(clock, endpoints, 120, 40_000_000)
        scheduled = self._sequence_scheduled_ids(roc)
        # Packet 0은 한 번만 제출됐고 Packet 1은 제출되지 않았다 (retry·재계획 없음).
        self.assertEqual(1, scheduled.count(sequence.fragments[0].packet_id), "실패 뒤 retry가 있었다")
        self.assertEqual(0, scheduled.count(sequence.fragments[1].packet_id))
        self.assertNotIn(armed[1], [p.command_id for p in roc.stage4.mac.state.pending_commands])


if __name__ == "__main__":
    unittest.main()
