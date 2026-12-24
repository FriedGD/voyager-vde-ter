"""TC-MAC-008 보강: 신규 할당의 활성화 여유를 수신 처리 지연 아래에서 확인한다.

ROC가 ASC로 보낸 Type 4는 수신 MASS가 decode·적용해야 그 LC의 DC 수신 창이 계획된다. 실물
RF에서는 이 처리에 1초 안팎이 걸린다(진단 run 0.96 s, 이전 세션 1.66~1.88 s).
처리가 활성 frame 시작을 넘기면 그 frame 앞부분의 data를 놓치고 Data Session이 ACK timeout으로
끝난다. 소프트웨어 매질은 처리 지연이 0이고 시험 profile의 송신 lead도 0이라 이 경계를 드러내지
못한다. 여기서는 production B210 MAC profile의 송신 lead와 수신 완료 전달 지연을 적용해, ROC→MASS
addressed Data Session이 공지가 놓이는 여러 ASC 위치에서 완료되는지 확인한다. 같은 실행에서
송신측 할당·wire `tdma_frame_delay`·수신측 적용·DC 송수신이 한 activation frame에 결속되고
그 전에는 DC 송수신이 없는지도 확인한다 (`DR-STAGE4-MAC-007`: 신규 할당 `T+2`).

이 시험은 지연 1.8 s에서의 동작을 확인할 뿐이며 실물 처리 지연의 상한을 증명하지 않는다.
"""

from __future__ import annotations

import unittest
from dataclasses import replace
from unittest import mock

from tests.support.stage5 import (
    MASS_A_STATION_ID,
    MASS_B_STATION_ID,
    ROC_STATION_ID,
    STATION_ENDPOINT_IDS,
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
from vdeter.common.identifiers import PayloadFormat
from vdeter.mac.coordinator import MacCoordinator
from vdeter.mac.resources import INITIAL_ALLOCATION_TDMA_FRAME_DELAY
from vdeter.mac.tdma import frame_ordinal_at_nanoseconds, position_at_nanoseconds
from vdeter.radio.software.adapter import SoftwareRadioAdapter

OPAQUE = PayloadFormat("test.stage0.opaque")
#: production B210 MAC profile의 송신 lead (`b210_system/wiring.py`의 `MacRuntimeProfile`:
#: ROC·MASS-A 300 ms, MASS-B 450 ms). endpoint TOML의 `transmit_lead_nanoseconds`는 이 경로에
#: 쓰이지 않는다.
PRODUCTION_TRANSMIT_LEAD_NANOSECONDS = {
    MASS_A_STATION_ID.value: 300_000_000,
    MASS_B_STATION_ID.value: 450_000_000,
    ROC_STATION_ID.value: 300_000_000,
}
#: 실물 RF에서 관측한 Type 4 처리 지연의 상단 (이전 세션 1.66~1.88 s). 보장 상한이 아니다.
RX_PROCESSING_LATENCY_NANOSECONDS = 1_800_000_000
STEP_NANOSECONDS = 20_000_000
CAP_NANOSECONDS = 30_000_000_000
#: readiness Link 17 probe와 같은 길이 (Link 11 short data 부적합 -> Data Session).
PAYLOAD = bytes(range(39))
ROC_ENDPOINT = STATION_ENDPOINT_IDS[ROC_STATION_ID.value]
MASS_A_ENDPOINT = STATION_ENDPOINT_IDS[MASS_A_STATION_ID.value]


def _with_rx_processing_latency(original):
    """수신 창 완료 전달을 창 끝 뒤 일정 시간까지 미룬다 (decode·적용 지연 모형)."""

    def process_due(self):
        if self._configuration is None:
            return original(self)
        now = self._hardware_now_ns_locked()
        held = {
            key: pending
            for key, pending in self._rx_pending.items()
            if pending.hardware_end_ns <= now < pending.hardware_end_ns + RX_PROCESSING_LATENCY_NANOSECONDS
        }
        for key in held:
            del self._rx_pending[key]
        try:
            return original(self)
        finally:
            self._rx_pending.update(held)

    return process_due


class AllocationActivationMarginTest(unittest.TestCase):
    def setUp(self):
        self.transmissions = []  # (endpoint, channel, transmit_at)
        self.rx_requests = []  # (endpoint, channel, start_at)
        self.type4_receipts = []  # (station, wire delay, transmit frame, applied activation)
        original_schedule_tx = SoftwareRadioAdapter.schedule_tx
        original_request_rx = SoftwareRadioAdapter.request_rx
        original_receive_type4 = MacCoordinator._receive_type4
        transmissions, rx_requests, receipts = self.transmissions, self.rx_requests, self.type4_receipts

        def schedule_tx(adapter, request):
            result = original_schedule_tx(adapter, request)
            if result.is_ok:
                transmissions.append(
                    (adapter._endpoint_id, request.channel, request.transmit_at.total_nanoseconds())
                )
            return result

        def request_rx(adapter, request):
            result = original_request_rx(adapter, request)
            if result.is_ok:
                rx_requests.append(
                    (adapter._endpoint_id, request.channel, request.start_at.total_nanoseconds())
                )
            return result

        def receive_type4(coordinator, state, body, *, decoded, **kwargs):
            out = original_receive_type4(coordinator, state, body, decoded=decoded, **kwargs)
            applied = [
                allocation.activation_frame_ordinal
                for allocation in out.lc_allocations
                if (allocation.logical_channel_tx, allocation.logical_channel_rx)
                == (body.logical_channel_tx, body.logical_channel_rx)
            ]
            receipts.append(
                (
                    coordinator.local_station_id.value,
                    body.tdma_frame_delay,
                    frame_ordinal_at_nanoseconds(decoded.received_at.total_nanoseconds()),
                    applied[0] if applied else None,
                )
            )
            return out

        patches = (
            mock.patch.object(
                SoftwareRadioAdapter,
                "_process_due_locked",
                _with_rx_processing_latency(SoftwareRadioAdapter._process_due_locked),
            ),
            mock.patch.object(SoftwareRadioAdapter, "schedule_tx", schedule_tx),
            mock.patch.object(SoftwareRadioAdapter, "request_rx", request_rx),
            mock.patch.object(MacCoordinator, "_receive_type4", receive_type4),
        )
        for patcher in patches:
            patcher.start()
            self.addCleanup(patcher.stop)

    def _session(self, phase_hexslots: int) -> dict:
        clock, group = build_stage5_software_group(with_type0=False)
        try:
            for endpoint in group.endpoints:
                coordinator = endpoint.stage4.mac.coordinator
                station = endpoint.dependencies.configuration.endpoint.station_id.value
                coordinator._profile = replace(
                    coordinator.profile,
                    transmit_lead_nanoseconds=PRODUCTION_TRANSMIT_LEAD_NANOSECONDS[station],
                )
            start_stage5_group(clock, group)
            drive_stage5_group(clock, group, phase_hexslots)
            by_station = group.by_station()
            roc = by_station[ROC_STATION_ID.value]
            mass_a = by_station[MASS_A_STATION_ID.value]
            roc_coordinator = roc.stage4.mac.coordinator
            before = len(received_payloads(mass_a))
            tx_mark = len(self.transmissions)
            rx_mark = len(self.rx_requests)
            t4_mark = len(self.type4_receipts)
            accepted = roc.submit(
                SubmitTransferRequest(
                    destination=Addressed(MASS_A_STATION_ID),
                    payload_format=OPAQUE,
                    payload=PAYLOAD,
                    ack_required=True,
                )
            )
            self.assertTrue(accepted.is_ok, getattr(accepted, "error", None))
            transfer_id = accepted.value.transfer_id
            roc_allocation = None
            state = None
            for _ in range(CAP_NANOSECONDS // STEP_NANOSECONDS):
                drive_stage5_group(clock, group, 1, step_nanoseconds=STEP_NANOSECONDS)
                if roc_allocation is None:
                    roc_allocation = next(
                        (
                            allocation
                            for allocation in roc_coordinator.state.lc_allocations
                            if allocation.issued_by_local
                            and allocation.peer_station_id_value == MASS_A_STATION_ID.value
                        ),
                        None,
                    )
                state = roc.status(TransferStatusRequest(transfer_id)).value
                if state.state in (TransferState.COMPLETED, TransferState.FAILED):
                    break
            self.assertIs(TransferState.COMPLETED, state.state, state)
            self.assertEqual([PAYLOAD], received_payloads(mass_a)[before:])
            self.assertIsNotNone(roc_allocation, "ROC 신규 할당을 관측하지 못했습니다")

            slot_map = roc_coordinator.active_slot_map(roc_coordinator.state)

            def classify(channel, at):
                position = position_at_nanoseconds(at)
                slot = slot_map.slot_at(channel, position.tdma_channel, position.slot_in_frame)
                function = getattr(getattr(slot, "function", None), "name", "")
                return function, getattr(slot, "logical_channel", None), position.slot_in_frame

            data_lc = roc_allocation.logical_channel_tx
            announcement = None
            roc_dc_frames = []
            for endpoint, channel, at in self.transmissions[tx_mark:]:
                if endpoint != ROC_ENDPOINT:
                    continue
                function, lc, hexslot = classify(channel, at)
                if function == "ASC" and announcement is None:
                    announcement = (frame_ordinal_at_nanoseconds(at), hexslot)
                if function == "DC" and lc == data_lc:
                    roc_dc_frames.append(frame_ordinal_at_nanoseconds(at))
            mass_dc_frames = [
                frame_ordinal_at_nanoseconds(at)
                for endpoint, channel, at in self.rx_requests[rx_mark:]
                if endpoint == MASS_A_ENDPOINT and classify(channel, at)[:2] == ("DC", data_lc)
            ]
            mass_type4 = [
                receipt
                for receipt in self.type4_receipts[t4_mark:]
                if receipt[0] == MASS_A_STATION_ID.value
            ]
            return {
                "announcement": announcement,
                "roc_activation": roc_allocation.activation_frame_ordinal,
                "roc_dc_frames": roc_dc_frames,
                "mass_dc_frames": mass_dc_frames,
                "mass_type4": mass_type4,
            }
        finally:
            group.stop()

    def test_TC_MAC_008_roc_session_survives_receiver_processing_latency(self):
        announcement_hexslots = set()
        for phase in range(0, 15, 2):
            with self.subTest(phase=phase):
                observed = self._session(phase)
                self.assertIsNotNone(
                    observed["announcement"], "ROC 할당 공지(ASC 송신)를 찾지 못했습니다"
                )
                transmit_frame, hexslot = observed["announcement"]
                announcement_hexslots.add(hexslot)
                activation = observed["roc_activation"]
                # 송신측 계획: 실제 Type 4 송신 frame T 기준 T+2.
                self.assertEqual(transmit_frame + INITIAL_ALLOCATION_TDMA_FRAME_DELAY, activation)
                # wire 값과 수신측 적용: 같은 T에서 같은 activation.
                self.assertTrue(observed["mass_type4"], "MASS-A가 Type 4를 처리하지 않았습니다")
                for _station, wire_delay, received_frame, applied in observed["mass_type4"]:
                    self.assertEqual(INITIAL_ALLOCATION_TDMA_FRAME_DELAY, wire_delay)
                    self.assertEqual(transmit_frame, received_frame)
                    self.assertEqual(activation, applied)
                # DC 송수신: activation frame에서 시작하고 그 전에는 없다.
                self.assertTrue(observed["roc_dc_frames"])
                self.assertTrue(observed["mass_dc_frames"])
                self.assertEqual(activation, min(observed["roc_dc_frames"]))
                self.assertEqual(activation, min(observed["mass_dc_frames"]))
        # 공지가 frame 앞쪽과 뒤쪽의 여러 ASC에 놓였어야 여유 경계를 실제로 시험한 것이다.
        self.assertGreaterEqual(len(announcement_hexslots), 4, sorted(announcement_hexslots))


if __name__ == "__main__":
    unittest.main()
