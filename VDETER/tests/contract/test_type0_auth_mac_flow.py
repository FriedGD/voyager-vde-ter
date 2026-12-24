"""Type 0 인증 단계 2~5 — bounded sequence 재사용, RX provenance, pending lifecycle, apply gate.

**소프트웨어 검증**이다. 실제 Stage 4 software group(세 endpoint, 공유 software 매질)을
띄우고 production MAC → Runtime → Link command 경계, production codec·parser·signer/trust
store·scheduler·pump·timer 경로로 흐름을 닫는다. RF를 대체하는 것은 software radio 매질과
(RX 반례에서) production Runtime 수신 함수에 대한 Packet 주입이다. state를 직접 lease·terminal로
바꾸지 않는다.
"""

from __future__ import annotations

import hashlib
import unittest
from dataclasses import replace

from tests.support.stage4 import (
    EXPECTED_CERTIFICATE_FINGERPRINT,
    build_stage4_software_group,
    drive_stage4_group,
    start_stage4_group,
)
from vdeter.b210_system.deployment import MASS_A_STATION_ID, MASS_B_STATION_ID, ROC_STATION_ID
from vdeter.common.contracts.link import Type0AuthEncodeRequest, Type0AuthReceiverCapability
from vdeter.common.contracts.mac_execution import (
    MacCommandEnvelope,
    ScheduleWakeupCommand,
    TimerPurpose,
)
from vdeter.common.contracts.phy import PhyRecoveryStatus, RecoveredPacket, RecoveredPacketSet
from vdeter.common.errors import Correlation
from vdeter.common.events import InternalEventType
from vdeter.common.identifiers import LinkId, PacketId, PhysicalChannel
from vdeter.common.time import ClockDomain, TimePoint
from vdeter.link.type0_auth import TYPE1_TIMESTAMP_EPOCH_UTC_SECONDS
from vdeter.mac.models import (
    TYPE0_AUTH_TX_COMPLETED,
    TYPE0_AUTH_TX_FAILED,
    ScenarioTxSequence,
    Stage4Limits,
    TimerRecord,
    Type0AuthTxSequence,
)
from vdeter.mac.tbb import SlotFunction
from vdeter.mac import coordinator as coordinator_module
from vdeter.mac.access import enumerate_function_slots
from vdeter.mac.tdma import (
    EPOCH_2000_UTC_NANOSECONDS,
    FRAME_NANOSECONDS,
    HEXSLOT_NANOSECONDS,
    frame_ordinal_at_nanoseconds,
    frame_ordinal_start_nanoseconds,
)
from vdeter.runtime.endpoint import RxWindowProvenance
from unittest import mock
from vdeter.common.contracts.message import MediaAccessControlBody, Type0AuthRxStatus
from vdeter.mac.coordinator import MacCoordinator
from vdeter.radio.software.adapter import SoftwareRadioAdapter

import importlib.util
import sys
from pathlib import Path

from apps import type0_auth_scenario_controller as owner

_LAUNCHER_PATH = Path(__file__).resolve().parents[2] / "apps" / "endpoint_launcher.py"


def _load_launcher():
    spec = importlib.util.spec_from_file_location(
        "endpoint_launcher_for_type0_auth_flow_tests", _LAUNCHER_PATH)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


class _ResolvedStub:
    """launcher snapshot이 읽는 resolved 필드만 가진 stand-in (type0-auth profile)."""

    def __init__(self):
        self.type0_auth_profile_id = "type0-auth"
        self.type0_auth_scenario_id = "SC-VDE-TYPE0-AUTH"
        self.type0_auth_tbb_manifest_sha256 = "0" * 64
        self.type0_auth_roc_station_id = 222222222
        self.type0_auth_vector = (235, 4, 0)
        self.type0_profile_id = ""
        self.scenario_profile_id = ""

#: production ROC 계획 lead (`b210_system/wiring.py`). harness 기본값 0을 대체한다.
PRODUCTION_ROC_LEAD_NS = 300_000_000
PROFILE_ID = "type0-auth"
VECTOR = (235, 4, 0)
GENERATION = 7
STEP_NS = 160_000_000


def _station(endpoints, station_id):
    return next(
        endpoint for endpoint in endpoints
        if endpoint.dependencies.configuration.endpoint.station_id.value == station_id.value)


def _lease_timers(state):
    return [item for item in state.timers if item.purpose is TimerPurpose.LEASE_EXPIRY]


def _auth_only_timers(state):
    """정상 lease의 LEASE_EXPIRY 외에 인증 흐름이 소유한 timer — 항상 비어 있어야 한다 (pending timer 없음)."""

    return [item for item in state.timers
            if item.timer_id.startswith("type0-auth-")
            and item.purpose is not TimerPurpose.LEASE_EXPIRY]


class _Fixture:
    """세 endpoint software group. ROC는 sender, MASS-A/B는 receiver capability를 받는다."""

    def __init__(self, test, *, receivers=("MASS-A", "MASS-B"), sender=True):
        self.clock, self.endpoints = build_stage4_software_group(with_type0=False)
        self.roc = _station(self.endpoints, ROC_STATION_ID)
        self.mass_a = _station(self.endpoints, MASS_A_STATION_ID)
        self.mass_b = _station(self.endpoints, MASS_B_STATION_ID)
        # 관찰자는 endpoint마다 따로 둔다 — ROC의 scheduler context drift가 수신 측 mapping을
        # 함께 바꾸지 않도록 한다 (production도 endpoint별 bridge generation이다). RX-window
        # provenance는 window **수락 시** 이 관찰자를 고정하므로 start 전에 결선한다 — 뒤에
        # 결선하면 start 직후 수락된 window의 provenance가 비어 그 window에 떨어진 인증 Packet이
        # fail-closed로 거부된다 (production launcher는 session 조립 시 결선한다).
        self.generation = GENERATION
        self.roc_generation = GENERATION
        self.roc.stage4.mac.coordinator.set_scenario_clock_generation_source(
            lambda: self.roc_generation)
        for endpoint in (self.mass_a, self.mass_b):
            endpoint.stage4.mac.coordinator.set_scenario_clock_generation_source(
                lambda: self.generation)
        start_stage4_group(self.clock, self.endpoints)
        self.roc_coordinator = self.roc.stage4.mac.coordinator
        self.roc_coordinator._profile = replace(
            self.roc_coordinator._profile, transmit_lead_nanoseconds=PRODUCTION_ROC_LEAD_NS)
        if sender:
            self.roc_coordinator.set_type0_auth_sender(True)
        self.fingerprint = self.roc_coordinator.deployment.expected_tbb_certificate_fingerprint
        self.capabilities = {}
        for name, endpoint in (("MASS-A", self.mass_a), ("MASS-B", self.mass_b)):
            if name in receivers:
                self.configure_receiver(endpoint)
        self.bus = self.roc.dependencies.internal_event_sink
        self.test = test

    def configure_receiver(self, endpoint, *, session_generation=GENERATION, fingerprint=None):
        coordinator = endpoint.stage4.mac.coordinator
        capability = Type0AuthReceiverCapability(
            profile_id=PROFILE_ID,
            session_generation=session_generation,
            upper_channel_name=coordinator._profile.upper_channel.name,
            roc_station_id=ROC_STATION_ID.value,
            expected_fingerprint=fingerprint or self.fingerprint,
        )
        endpoint._link.configure_type0_auth_receiver(capability)
        coordinator.set_type0_auth_receiver(capability)
        self.capabilities[id(endpoint)] = capability
        return capability

    # --- 진행 -------------------------------------------------------------------

    def drive(self, steps=1):
        drive_stage4_group(self.clock, self.endpoints, steps, STEP_NS)

    def now_utc_ns(self):
        return self.clock.now_utc().total_nanoseconds()

    def accept(self, flow_id="auth-flow-1", vector=VECTOR):
        return self.roc.stage4.mac.accept_type0_auth_tx(flow_id=flow_id, type0_vector=vector)

    def flow(self):
        return self.roc_coordinator.type0_auth_tx()

    def run_tx_to_outcome(self, *, limit=200, on_step=None):
        """ROC pump를 돌려 인증 sequence가 종결될 때까지 진행한다 (in-flight ≤ 1 감시)."""

        for _ in range(limit):
            flow = self.flow()
            if flow is None:
                break
            sequence = flow.sequence
            if sequence is not None:
                in_flight = [item for item in sequence.fragments if item.state == "IN_FLIGHT"]
                self.test.assertLessEqual(len(in_flight), 1, "in-flight Packet이 둘 이상이다")
            if flow.outcome is not None:
                return flow
            if on_step is not None:
                on_step(flow)
            self.drive(1)
        return self.flow()

    def run_until(self, predicate, *, limit=200):
        for _ in range(limit):
            if predicate():
                return True
            self.drive(1)
        return predicate()

    def scheduled_packet_ids(self, bus=None):
        bus = bus or self.bus
        return [event.correlation.packet_id.value
                for event in bus.events_of(InternalEventType.BURST_SCHEDULED)
                if event.correlation is not None and event.correlation.packet_id is not None]

    def slot_function_of(self, fragment):
        slot_map = self.roc_coordinator.active_slot_map(self.roc_coordinator.state)
        for slot in slot_map.slots:
            if (slot.physical_channel.name == fragment.physical_channel_name
                    and slot.tdma_channel == fragment.tdma_channel
                    and slot.slot_in_frame == fragment.slot_in_frame):
                return slot.function
        return None

    # --- RX 주입 (software 검증 전용) -------------------------------------------

    def build_packets(self, *, timestamp=None, vector=VECTOR, signer_link=None):
        """production Link-owned builder로 두 Packet을 만든다 (ROC signer)."""

        from vdeter.common.contracts.message import MediaAccessControlBody
        from vdeter.common.identifiers import StationId

        link = signer_link or self.roc._link
        if timestamp is None:
            timestamp = self.now_utc_ns() // 1_000_000_000 - TYPE1_TIMESTAMP_EPOCH_UTC_SECONDS
        body = MediaAccessControlBody(
            source_id=StationId(ROC_STATION_ID.value),
            media_access_priority_level=0,
            random_access_selection_interval=vector[0],
            short_data_message_limit=vector[1],
            system_status=vector[2],
        )
        result = link.encode_type0_auth(Type0AuthEncodeRequest(
            LinkId(11), body, timestamp, Correlation()))
        self.test.assertTrue(result.is_ok, result)
        return [item.packet for item in result.value.packets]

    def inject(self, endpoint, packet: bytes, *, frame_ordinal, channel=None,
               generation=None, clock_id=None, window="rx-window", received_offset_ns=100_000_000,
               pump=True, packet_id=None, provenance=True, provenance_clock_id=None):
        """Runtime 수신 함수에 recovered Packet 하나를 주입한다 (RF 대체, software 검증).

        `received_at`은 지정 frame 안의 실제 수신 시각이고, provenance는 RX-window 수락 시
        고정한 clock ID·bridge generation이다.
        """

        coordinator = endpoint.stage4.mac.coordinator
        channel = channel or coordinator._profile.upper_channel
        clock_id = clock_id or self.clock.now_utc().clock_id
        received_at = TimePoint.from_nanoseconds(
            TYPE1_TIMESTAMP_EPOCH_UTC_SECONDS * 1_000_000_000
            + frame_ordinal * FRAME_NANOSECONDS + received_offset_ns,
            ClockDomain.UTC, clock_id)
        packet_id = packet_id or endpoint.dependencies.id_source.new_packet_id()
        recovered = RecoveredPacketSet(
            channel=channel, received_at=received_at, status=PhyRecoveryStatus.RECOVERED,
            packets=(RecoveredPacket(
                packet_id=packet_id, link_id=LinkId(11), channel=channel,
                received_at=received_at, packet=packet),))
        pinned = None
        if provenance:
            pinned = RxWindowProvenance(
                command_id=window, channel_name=channel.name,
                start_nanoseconds=received_at.total_nanoseconds(),
                clock_id=provenance_clock_id or clock_id,
                mapping_generation=self.generation if generation is None else generation)
        endpoint._deliver_recovered(recovered, stage4=endpoint.stage4, rx_provenance=pinned)
        if pump:
            endpoint.stage4.pump()
        return received_at

    def current_frame(self):
        return frame_ordinal_at_nanoseconds(self.now_utc_ns())


class _RxWindowHold:
    """MASS software radio에서 지정 channel·frame에 시작한 수신 창의 완료를 붙잡는다 (RF 대체).

    붙잡힌 창은 MAC에 pending RX command로 남는다 — 제때 수신했지만 decode·완료 전달이 늦은
    상태다. `release()` 뒤에는 정상 완료로 끝난다.
    """

    def __init__(self, test, radio, *, channel_name, frame):
        self.radio = radio
        self.channel_name = channel_name
        self.frame = frame
        self.active = True
        self.held_keys = set()
        original = SoftwareRadioAdapter._process_due_locked
        hold = self

        def process_due(adapter):
            if adapter is not hold.radio or not hold.active or adapter._configuration is None:
                return original(adapter)
            held = {
                key: pending
                for key, pending in adapter._rx_pending.items()
                if pending.request.channel.name == hold.channel_name
                and frame_ordinal_at_nanoseconds(pending.request.start_at.total_nanoseconds()) == hold.frame
            }
            for key in held:
                del adapter._rx_pending[key]
            hold.held_keys.update(held)
            try:
                return original(adapter)
            finally:
                adapter._rx_pending.update(held)

        patcher = mock.patch.object(SoftwareRadioAdapter, "_process_due_locked", process_due)
        patcher.start()
        test.addCleanup(patcher.stop)

    def release(self):
        self.active = False


class _MassAView:
    def __init__(self, fixture, endpoint=None):
        self.endpoint = endpoint or fixture.mass_a
        self.coordinator = self.endpoint.stage4.mac.coordinator

    @property
    def state(self):
        return self.coordinator.state

    def terminals(self, outcome=None):
        items = self.coordinator.type0_auth_rx_terminals()
        return [item for item in items if outcome is None or item.outcome == outcome]

    def assert_clean(self, test, *, lease_expected: bool):
        state = self.state
        test.assertIsNone(state.type0_auth_rx, "인증 pending 후보가 남아 있다")
        test.assertEqual([], _auth_only_timers(state), "인증 흐름 소유 timer가 남아 있다")
        test.assertEqual(0, self.endpoint._link.type0_auth_assembler.active_count)
        if lease_expected:
            test.assertIsNotNone(state.type0_lease)
            lease_timers = _lease_timers(state)
            test.assertEqual(1, len(lease_timers))
            test.assertEqual(state.type0_lease.timer_id, lease_timers[0].timer_id)
            test.assertIn(state.type0_lease.timer_id, self.endpoint.stage4._timers)
        else:
            test.assertIsNone(state.type0_lease)
            test.assertEqual([], _lease_timers(state))
        for timer_id, (_deadline, purpose) in self.endpoint.stage4._timers.items():
            if timer_id.startswith("type0-auth-"):
                test.assertIs(purpose, TimerPurpose.LEASE_EXPIRY, timer_id)
                test.assertEqual(state.type0_lease.timer_id if state.type0_lease else None,
                                 timer_id, "lease 없는 인증 timer가 runtime에 남아 있다")


class SequenceFacadeTest(unittest.TestCase):
    """공통 primitive와 두 façade의 길이 불변식."""

    def test_item_count_invariants_are_kept_separately(self):
        self.assertEqual(4, ScenarioTxSequence.ITEM_COUNT)
        self.assertEqual(2, Type0AuthTxSequence.ITEM_COUNT)
        self.assertFalse(ScenarioTxSequence.RECHECK_CONTEXT_ON_COMPLETION)
        self.assertTrue(Type0AuthTxSequence.RECHECK_CONTEXT_ON_COMPLETION)
        self.assertEqual("SEQUENCE_TX_COMPLETED", ScenarioTxSequence.COMPLETED_OUTCOME)
        self.assertEqual("PARTIAL_TX_FAILED", ScenarioTxSequence.FAILED_OUTCOME)
        with self.assertRaises(Exception):
            Type0AuthTxSequence(
                flow_id="f", base_frame=1, slot_map_digest="d", clock_id="c",
                clock_generation=0, horizon_nanoseconds=1, link_id=11,
                certificate_fingerprint="00" * 6, timestamp=1,
                canonical_type0_sha256="0" * 64, fragments=())

    def test_pump_and_terminal_are_shared_functions(self):
        from vdeter.mac import coordinator as module

        self.assertIs(module.MacCoordinator._pump_scenario_tx.__code__.co_consts is not None, True)
        # TBB façade와 인증 façade는 같은 공통 pump/terminal 함수를 호출한다.
        import inspect

        tbb_pump = inspect.getsource(module.MacCoordinator._pump_scenario_tx)
        auth_pump = inspect.getsource(module.MacCoordinator._pump_type0_auth_tx)
        self.assertIn("_pump_bounded_sequence", tbb_pump)
        self.assertIn("_pump_bounded_sequence", auth_pump)
        self.assertIn("_bounded_sequence_terminal",
                      inspect.getsource(module.MacCoordinator._scenario_tx_terminal))
        self.assertIn("_bounded_sequence_terminal",
                      inspect.getsource(module.MacCoordinator._type0_auth_tx_terminal))


class RocAuthTransmitTest(unittest.TestCase):
    def setUp(self):
        self.fixture = _Fixture(self)

    def test_two_packets_on_n_and_n_plus_one_upper_asc_one_in_flight(self):
        fixture = self.fixture
        before_ids = set(fixture.scheduled_packet_ids())
        trigger_utc = fixture.now_utc_ns()
        accepted = fixture.accept()
        self.assertTrue(accepted.is_ok, accepted)
        self.assertEqual("ENCODING", accepted.value.phase)

        flow = fixture.run_tx_to_outcome()
        self.assertEqual(TYPE0_AUTH_TX_COMPLETED, flow.outcome, flow)
        sequence = flow.sequence
        self.assertEqual(2, len(sequence.fragments))
        self.assertEqual([sequence.base_frame, sequence.base_frame + 1],
                         [item.frame_ordinal for item in sequence.fragments])
        self.assertEqual(["TERMINAL", "TERMINAL"], [item.state for item in sequence.fragments])
        self.assertEqual(["PHY_TX_COMPLETED"] * 2,
                         [item.terminal_status for item in sequence.fragments])
        upper = fixture.roc_coordinator._profile.upper_channel.name
        for fragment in sequence.fragments:
            self.assertEqual(upper, fragment.physical_channel_name)
            self.assertIs(SlotFunction.ASC, fixture.slot_function_of(fragment))
            self.assertEqual(54, len(fragment.packet))
            self.assertEqual(hashlib.sha256(fragment.packet).hexdigest(), fragment.packet_sha256)
        self.assertEqual((0, 1), tuple(sequence.fragments[0].packet[12:13] and (0, 1)))
        self.assertEqual(b"\x00\x00\x0c", sequence.fragments[0].packet[:3])
        self.assertEqual(b"\x01\x00\x26\x00", sequence.fragments[0].packet[12:16])
        self.assertEqual(b"\x01\x00\x2c\x01", sequence.fragments[1].packet[:4])
        # Timestamp = 첫 Packet 예약 ASC 시작 UTC의 2000 epoch 초 내림.
        expected_timestamp = (sequence.fragments[0].slot_start_nanoseconds
                              // 1_000_000_000) - TYPE1_TIMESTAMP_EPOCH_UTC_SECONDS
        self.assertEqual(expected_timestamp, sequence.timestamp)
        self.assertEqual(expected_timestamp,
                         int.from_bytes(sequence.fragments[1].packet[40:44], "big"))
        self.assertEqual(fixture.fingerprint.hex(), sequence.certificate_fingerprint)
        # 두 Packet만 제출됐고 순서대로다. legacy unsigned Type 0 TX는 0건이다.
        new_ids = [value for value in fixture.scheduled_packet_ids() if value not in before_ids]
        self.assertEqual([item.packet_id for item in sequence.fragments], new_ids)
        self.assertFalse(fixture.roc_coordinator.state.type0_transmitted)
        self.assertIsNone(fixture.roc_coordinator.state.type0_tx_command_id)
        # trigger 수락부터 전체 sequence terminal까지 기존 10초 예산 안이다.
        self.assertLessEqual(fixture.now_utc_ns() - trigger_utc, 10_000_000_000)
        # 고정 context가 유지됐다.
        self.assertEqual(GENERATION, sequence.clock_generation)
        self.assertEqual(fixture.clock.now_utc().clock_id, sequence.clock_id)

    def test_duplicate_start_and_disabled_sender_are_refused(self):
        fixture = self.fixture
        self.assertTrue(fixture.accept().is_ok)
        second = fixture.accept(flow_id="auth-flow-2")
        self.assertTrue(second.is_err)
        self.assertEqual("TYPE0_AUTH_TX_ALREADY_STARTED", second.error.details.get("reason_code"))
        flow = fixture.run_tx_to_outcome()
        self.assertEqual(TYPE0_AUTH_TX_COMPLETED, flow.outcome)
        self.assertEqual("auth-flow-1", flow.flow_id)
        third = fixture.accept(flow_id="auth-flow-3")
        self.assertEqual("TYPE0_AUTH_TX_ALREADY_STARTED", third.error.details.get("reason_code"))

        other = _Fixture(self, sender=False)
        refused = other.accept()
        self.assertTrue(refused.is_err)
        self.assertEqual("TYPE0_AUTH_SENDER_NOT_ENABLED", refused.error.details.get("reason_code"))
        self.assertIsNone(other.flow())
        # MASS는 sender가 아니다.
        mass = other.mass_a.stage4.mac.accept_type0_auth_tx(flow_id="x", type0_vector=VECTOR)
        self.assertEqual("TYPE0_AUTH_SENDER_NOT_ENABLED", mass.error.details.get("reason_code"))

    def test_invalid_vector_and_clock_generation_unavailable_are_refused(self):
        fixture = self.fixture
        bad = fixture.accept(vector=(600, 4, 0))
        self.assertEqual("TYPE0_AUTH_VECTOR_INVALID", bad.error.details.get("reason_code"))
        fixture.roc_generation = None
        refused = fixture.accept()
        self.assertEqual("TX_CLOCK_GENERATION_UNAVAILABLE", refused.error.details.get("reason_code"))
        self.assertIsNone(fixture.flow())

    def test_context_drift_after_packet0_skips_packet1(self):
        fixture = self.fixture
        before_ids = set(fixture.scheduled_packet_ids())
        fixture.accept()

        def drift(flow):
            # Packet 0 제출 뒤·terminal 전에 drift를 넣는다. default slot map에서는 N의 마지막 ASC와
            # N+1의 첫 ASC 사이가 0.8초라 Packet 0 terminal과 같은 cycle에 Packet 1이 제출될 수
            # 있으므로, terminal을 기다리는 hook은 제출 뒤에 돌 수 있다. drift 검사는 어느 경우든
            # Packet 1 제출 직전 pump에서 일어난다.
            sequence = flow.sequence
            if sequence is not None and sequence.fragments[0].state == "IN_FLIGHT":
                fixture.roc_generation = GENERATION + 1

        flow = fixture.run_tx_to_outcome(on_step=drift)
        self.assertEqual(TYPE0_AUTH_TX_FAILED, flow.outcome)
        self.assertEqual("TX_SCHEDULER_CONTEXT_CHANGED", flow.sequence.failure_reason)
        # 제출 직전에 drift를 검출한 Packet 1이 실패 item이다 (TBB 4-item과 같은 의미).
        self.assertEqual(["TERMINAL", "FAILED"],
                         [item.state for item in flow.sequence.fragments])
        self.assertEqual("1", flow.sequence.failed_fragment_index)
        new_ids = [value for value in fixture.scheduled_packet_ids() if value not in before_ids]
        self.assertEqual([flow.sequence.fragments[0].packet_id], new_ids)
        fixture.drive(60)
        self.assertEqual(new_ids, [value for value in fixture.scheduled_packet_ids()
                                   if value not in before_ids], "retry가 있었다")

    def test_context_drift_after_packet1_submission_fails_at_completion(self):
        fixture = self.fixture
        fixture.accept()

        def drift(flow):
            sequence = flow.sequence
            if sequence is not None and sequence.fragments[1].state == "IN_FLIGHT":
                fixture.roc_generation = GENERATION + 1

        flow = fixture.run_tx_to_outcome(on_step=drift)
        self.assertEqual(TYPE0_AUTH_TX_FAILED, flow.outcome)
        self.assertEqual("TX_SCHEDULER_CONTEXT_CHANGED", flow.sequence.failure_reason)
        # 두 Packet의 실제 PHY terminal은 성공이지만 흐름은 실패다.
        self.assertEqual(["TERMINAL", "TERMINAL"], [item.state for item in flow.sequence.fragments])

    def test_packet0_dependency_failure_skips_packet1_without_retry(self):
        from vdeter.common.errors import ErrorCategory, ErrorCode, Layer
        from vdeter.common.results import internal_error

        fixture = self.fixture
        radio = fixture.roc.dependencies.radio
        cls = type(radio)
        original = cls.schedule_tx
        before_ids = set(fixture.scheduled_packet_ids())
        state = {"failed": False}

        def packet_id_of(request):
            for event in fixture.bus.events_of(InternalEventType.BURST_ENCODED):
                correlation = event.correlation
                if (correlation is not None and correlation.burst_id is not None
                        and correlation.burst_id.value == request.burst_id.value
                        and correlation.packet_id is not None):
                    return correlation.packet_id.value
            return None

        def wrapper(self_radio, request):
            # 인증 Packet 0의 burst만 production radio가 거부하게 한다 (broadcaster burst 제외).
            flow = fixture.flow()
            if (self_radio is radio and not state["failed"] and flow is not None
                    and flow.sequence is not None
                    and packet_id_of(request) == flow.sequence.fragments[0].packet_id):
                state["failed"] = True
                return internal_error(Layer.RADIO, ErrorCode.RADIO_DEVICE_ERROR,
                                      ErrorCategory.RESOURCE, "시험 주입: scheduler rejection")
            return original(self_radio, request)

        cls.schedule_tx = wrapper
        self.addCleanup(setattr, cls, "schedule_tx", original)
        fixture.accept()
        flow = fixture.run_tx_to_outcome()
        self.assertEqual(TYPE0_AUTH_TX_FAILED, flow.outcome)
        self.assertEqual(["FAILED", "SKIPPED_AFTER_FAILURE"],
                         [item.state for item in flow.sequence.fragments])
        self.assertEqual("TX_DEPENDENCY_FAILED", flow.sequence.failure_reason)
        fixture.drive(60)
        self.assertEqual([], [value for value in fixture.scheduled_packet_ids()
                              if value not in before_ids])

    def test_cancel_prevents_remaining_submission(self):
        fixture = self.fixture
        before_ids = set(fixture.scheduled_packet_ids())
        fixture.accept()
        fixture.run_until(lambda: fixture.flow().sequence is not None
                          and fixture.flow().sequence.fragments[0].state in ("IN_FLIGHT", "TERMINAL"))
        self.assertTrue(fixture.roc_coordinator.cancel_type0_auth_tx())
        self.assertFalse(fixture.roc_coordinator.cancel_type0_auth_tx())
        fixture.drive(60)
        flow = fixture.flow()
        self.assertEqual("CANCELLED", flow.phase)
        self.assertEqual(TYPE0_AUTH_TX_FAILED, flow.outcome)
        self.assertEqual(0, flow.pending_tx)
        self.assertEqual("SKIPPED_AFTER_FAILURE", flow.sequence.fragments[1].state)
        new_ids = [value for value in fixture.scheduled_packet_ids() if value not in before_ids]
        self.assertLessEqual(len(new_ids), 1)


#: B210 시간 기반 TX 완결(버스트 종료 +500 ms)을 흉내 내는 ROC TX terminal 지연.
B210_TX_COMPLETION_NS = 500_000_000
#: 위상 위치·terminal 관측·제출 시각을 보기 위한 세밀한 MAC cycle (production 40 ms보다 짧다).
FINE_STEP_NS = 20_000_000
#: 정상 ROC upper ASC 한 slot 길이 (TDMA channel 0).
ASC_SLOT_NS = 26_666_667


def _hexslot(utc_ns):
    return ((utc_ns - EPOCH_2000_UTC_NANOSECONDS) % FRAME_NANOSECONDS) // HEXSLOT_NANOSECONDS


class _TxCompletionHold:
    """ROC software radio의 TX 완료를 burst 끝 + `delay_ns`까지 붙잡는다 (B210 시간 기반 완결 모형).

    software 매질에는 schedule 시점에 버스트가 이미 놓였으므로 수신은 그대로이고, MAC이 보는 TX
    terminal만 늦어진다. completion 의미(성공·실패 판정)는 바꾸지 않는다.
    """

    def __init__(self, test, radio, *, delay_ns):
        self.radio = radio
        self.delay_ns = delay_ns
        original = SoftwareRadioAdapter._process_due_locked
        hold = self

        def process_due(adapter):
            if adapter is not hold.radio or adapter._configuration is None:
                return original(adapter)
            now = adapter._hardware_now_ns_locked()
            held = {
                key: pending
                for key, pending in adapter._tx_pending.items()
                if pending.hardware_end_ns <= now < pending.hardware_end_ns + hold.delay_ns
            }
            for key in held:
                del adapter._tx_pending[key]
            try:
                return original(adapter)
            finally:
                adapter._tx_pending.update(held)

        patcher = mock.patch.object(SoftwareRadioAdapter, "_process_due_locked", process_due)
        patcher.start()
        test.addCleanup(patcher.stop)


class _TxSubmitLog:
    """ROC radio에 TX가 제출된 UTC 시각과 요청 송신 시각 (device 제출 lead 관측)."""

    def __init__(self, test, fixture):
        self.records = []
        radio = fixture.roc.dependencies.radio
        original = SoftwareRadioAdapter.schedule_tx
        log = self

        def schedule_tx(adapter, request):
            if adapter is radio:
                log.records.append((fixture.now_utc_ns(), request.transmit_at.total_nanoseconds()))
            return original(adapter, request)

        patcher = mock.patch.object(SoftwareRadioAdapter, "schedule_tx", schedule_tx)
        patcher.start()
        test.addCleanup(patcher.stop)

    def in_slot(self, fragment):
        start = fragment.slot_start_nanoseconds
        return [(submitted, at) for submitted, at in self.records
                if start <= at < start + ASC_SLOT_NS]


class Packet1SlotSelectionTest(unittest.TestCase):
    """Packet 1 slot = `N+1`에서 Packet 0 terminal 뒤 TX lead를 지킬 수 있는 가장 이른 ASC.

    ROC TX terminal은 B210처럼 burst 끝 +500 ms에 관측되게 하고(`_TxCompletionHold`), MAC lead는
    production ROC 값(300 ms)이다. Packet 0 위치는 trigger 위상으로 정한다.
    """

    def _fixture(self, *, lead_ns=PRODUCTION_ROC_LEAD_NS, delay_ns=B210_TX_COMPLETION_NS):
        fixture = _Fixture(self)
        if lead_ns != PRODUCTION_ROC_LEAD_NS:
            fixture.roc_coordinator._profile = replace(
                fixture.roc_coordinator._profile, transmit_lead_nanoseconds=lead_ns)
        _TxCompletionHold(self, fixture.roc.dependencies.radio, delay_ns=delay_ns)
        return fixture, _TxSubmitLog(self, fixture)

    def _step(self, fixture, steps=1):
        drive_stage4_group(fixture.clock, fixture.endpoints, steps, FINE_STEP_NS)

    def _move_before_packet0_hexslot(self, fixture, hexslot, lead_ns=PRODUCTION_ROC_LEAD_NS):
        """trigger + lead가 목표 hexslot 시작 150 ms 전이 되도록 시계를 옮긴다."""

        now = fixture.now_utc_ns()
        frame_start = now - (now - EPOCH_2000_UTC_NANOSECONDS) % FRAME_NANOSECONDS
        target = frame_start + hexslot * HEXSLOT_NANOSECONDS - lead_ns - 150_000_000
        while target <= now + FINE_STEP_NS:
            target += FRAME_NANOSECONDS
        while fixture.now_utc_ns() + FINE_STEP_NS <= target:
            self._step(fixture)

    def _run(self, fixture, *, frames=12):
        """흐름 종결까지 진행하며 in-flight ≤ 1과 Packet 0 terminal 관측 시각을 기록한다."""

        packet0_terminal = None
        flow = fixture.flow()
        for _ in range(frames * FRAME_NANOSECONDS // FINE_STEP_NS):
            self._step(fixture)
            flow = fixture.flow()
            sequence = flow.sequence if flow is not None else None
            if sequence is not None:
                states = [item.state for item in sequence.fragments]
                self.assertLessEqual(states.count("IN_FLIGHT"), 1, "in-flight Packet이 둘 이상이다")
                if packet0_terminal is None and states[0] == "TERMINAL":
                    packet0_terminal = fixture.now_utc_ns()
            if flow is None or flow.outcome is not None:
                break
        return flow, packet0_terminal

    def _n_plus_one_asc_starts(self, fixture, base_frame):
        coordinator = fixture.roc_coordinator
        slots = enumerate_function_slots(
            slot_map=coordinator.active_slot_map(coordinator.state),
            function=SlotFunction.ASC,
            physical_channel=coordinator._profile.upper_channel,
            from_utc_nanoseconds=frame_ordinal_start_nanoseconds(base_frame + 1),
            until_utc_nanoseconds=frame_ordinal_start_nanoseconds(base_frame + 2),
            transmit=True,
        )
        return [slot.start_nanoseconds for slot in slots]

    def test_packet1_keeps_lead_for_every_packet0_asc(self):
        expected_packet1_hexslot = {4: 4, 6: 4, 8: 4, 10: 4, 12: 4, 14: 6}
        for hexslot, packet1_hexslot in expected_packet1_hexslot.items():
            with self.subTest(packet0_hexslot=hexslot):
                fixture, submits = self._fixture()
                self._move_before_packet0_hexslot(fixture, hexslot)
                accepted = fixture.accept()
                self.assertTrue(accepted.is_ok, accepted)
                provisional = accepted.value.provisional_slots
                flow, packet0_terminal = self._run(fixture)
                self.assertEqual(TYPE0_AUTH_TX_COMPLETED, flow.outcome, flow)
                self.assertEqual(0, flow.replan_count)
                sequence = flow.sequence
                first, second = sequence.fragments
                # 두 slot은 Packet 0 제출 전에 함께 고정됐고 그 뒤 바뀌지 않았다.
                self.assertEqual([(item[0], item[1]) for item in provisional],
                                 [(item.frame_ordinal, item.slot_start_nanoseconds)
                                  for item in sequence.fragments])
                self.assertEqual([sequence.base_frame, sequence.base_frame + 1],
                                 [first.frame_ordinal, second.frame_ordinal])
                self.assertEqual(hexslot, _hexslot(first.slot_start_nanoseconds))
                self.assertEqual(packet1_hexslot, _hexslot(second.slot_start_nanoseconds))
                upper = fixture.roc_coordinator._profile.upper_channel.name
                for fragment in sequence.fragments:
                    self.assertEqual(upper, fragment.physical_channel_name)
                    self.assertIs(SlotFunction.ASC, fixture.slot_function_of(fragment))
                # Packet 1은 terminal(+500 ms)과 lead를 지킬 수 있는 N+1의 가장 이른 ASC다.
                not_before = (first.slot_start_nanoseconds + ASC_SLOT_NS
                              + B210_TX_COMPLETION_NS + PRODUCTION_ROC_LEAD_NS)
                eligible = [start for start in self._n_plus_one_asc_starts(fixture, sequence.base_frame)
                            if start >= not_before]
                self.assertEqual(eligible[0], second.slot_start_nanoseconds)
                # terminal은 모형대로 burst 끝 +500 ms 이후에 관측됐고, Packet 1 제출은 그 뒤다.
                self.assertGreaterEqual(packet0_terminal,
                                        first.slot_start_nanoseconds + ASC_SLOT_NS + B210_TX_COMPLETION_NS)
                self.assertEqual(1, len(submits.in_slot(first)))
                packet1_submits = submits.in_slot(second)
                self.assertEqual(1, len(packet1_submits))
                submitted, transmit_at = packet1_submits[0]
                self.assertGreaterEqual(submitted, packet0_terminal)
                self.assertGreaterEqual(transmit_at - submitted, PRODUCTION_ROC_LEAD_NS)

    def test_first_asc_of_n_plus_one_after_last_asc_reproduces_lead_deficit(self):
        """대조군: terminal 시간을 계산에서 빼면 Packet 0 hexslot 14 뒤 Packet 1이 N+1 첫 ASC(수정 전
        선택)에 놓이고, +500 ms terminal 때문에 기존 `TX_LEAD_DEADLINE_MISSED`로 끝난다."""

        fixture, submits = self._fixture()
        before_ids = set(fixture.scheduled_packet_ids())
        with mock.patch.object(coordinator_module, "TYPE0_AUTH_TX_TERMINAL_SETTLE_NANOSECONDS", 0):
            self._move_before_packet0_hexslot(fixture, 14)
            self.assertTrue(fixture.accept().is_ok)
            flow, _terminal = self._run(fixture)
        sequence = flow.sequence
        first, second = sequence.fragments
        self.assertEqual(14, _hexslot(first.slot_start_nanoseconds))
        self.assertEqual(self._n_plus_one_asc_starts(fixture, sequence.base_frame)[0],
                         second.slot_start_nanoseconds)
        self.assertEqual(TYPE0_AUTH_TX_FAILED, flow.outcome)
        self.assertEqual("TX_LEAD_DEADLINE_MISSED", sequence.failure_reason)
        self.assertEqual(["TERMINAL", "FAILED"], [item.state for item in sequence.fragments])
        self.assertEqual([], submits.in_slot(second))
        self._step(fixture, 120)
        self.assertEqual([first.packet_id],
                         [value for value in fixture.scheduled_packet_ids() if value not in before_ids],
                         "retry가 있었다")

    def test_delay_beyond_margin_fails_with_existing_lead_deadline(self):
        """terminal이 여유(약 290 ms)를 넘게 늦으면 성공으로 위장하지 않고 기존 실패로 끝난다."""

        fixture, submits = self._fixture(delay_ns=B210_TX_COMPLETION_NS + 350_000_000)
        before_ids = set(fixture.scheduled_packet_ids())
        self._move_before_packet0_hexslot(fixture, 12)
        self.assertTrue(fixture.accept().is_ok)
        flow, _terminal = self._run(fixture)
        sequence = flow.sequence
        first, second = sequence.fragments
        self.assertEqual((12, 4), (_hexslot(first.slot_start_nanoseconds),
                                   _hexslot(second.slot_start_nanoseconds)))
        self.assertEqual(TYPE0_AUTH_TX_FAILED, flow.outcome)
        self.assertEqual("TX_LEAD_DEADLINE_MISSED", sequence.failure_reason)
        self.assertEqual("1", sequence.failed_fragment_index)
        self.assertEqual([], submits.in_slot(second))
        self._step(fixture, 120)
        self.assertEqual([first.packet_id],
                         [value for value in fixture.scheduled_packet_ids() if value not in before_ids],
                         "retry가 있었다")

    def test_no_valid_pair_is_refused_before_any_transmission(self):
        """N+1에 terminal·lead를 지킬 ASC가 없으면 Packet 0도 제출하지 않는다 (N+2 이동 없음)."""

        lead = 2_200_000_000
        fixture, _submits = self._fixture(lead_ns=lead)
        before_ids = set(fixture.scheduled_packet_ids())
        self._move_before_packet0_hexslot(fixture, 14, lead_ns=lead)
        refused = fixture.accept()
        self.assertTrue(refused.is_err)
        self.assertEqual("TX_SCHEDULE_UNAVAILABLE", refused.error.details.get("reason_code"))
        self.assertIsNone(fixture.flow())
        self._step(fixture, 240)
        self.assertEqual([], [value for value in fixture.scheduled_packet_ids()
                              if value not in before_ids])
        self.assertFalse(fixture.roc_coordinator.state.type0_transmitted)

    def test_receivers_authenticate_packet1_from_a_later_n_plus_one_asc(self):
        fixture, _submits = self._fixture()
        view = _MassAView(fixture)
        generation_before = view.state.type0_policy_generation
        self._move_before_packet0_hexslot(fixture, 14)
        self.assertTrue(fixture.accept().is_ok)
        flow, _terminal = self._run(fixture)
        self.assertEqual(TYPE0_AUTH_TX_COMPLETED, flow.outcome, flow)
        second = flow.sequence.fragments[1]
        self.assertEqual(6, _hexslot(second.slot_start_nanoseconds))
        self.assertNotEqual(self._n_plus_one_asc_starts(fixture, flow.sequence.base_frame)[0],
                            second.slot_start_nanoseconds)
        for _ in range(200):
            if view.state.type0_lease is not None:
                break
            self._step(fixture, 8)
        self.assertIsNotNone(view.state.type0_lease, view.terminals())
        self.assertEqual(generation_before + 1, view.state.type0_policy_generation)
        view.assert_clean(self, lease_expected=True)
        applied = view.terminals("APPLIED")
        self.assertEqual(1, len(applied))
        record = applied[0]
        self.assertEqual(flow.sequence.base_frame, record.detail("first_frame_ordinal"))
        self.assertEqual(flow.sequence.base_frame + 1, record.detail("verified_frame_ordinal"))
        received = record.detail("verified_received_at_utc_ns")
        self.assertTrue(second.slot_start_nanoseconds <= received
                        < second.slot_start_nanoseconds + HEXSLOT_NANOSECONDS, received)
        self.assertEqual([item.packet for item in flow.sequence.fragments], list(record.packets))
        self.assertEqual(flow.sequence.timestamp, record.detail("signed_timestamp"))


class EndToEndApplyTest(unittest.TestCase):
    """ROC 송신 → MASS-A/B production 수신 → 조립·검증 → lease 적용."""

    def setUp(self):
        self.fixture = _Fixture(self)
        self.mass_a = _MassAView(self.fixture)
        self.mass_b = _MassAView(self.fixture, self.fixture.mass_b)

    def test_mass_a_applies_exactly_once_after_authentication(self):
        fixture = self.fixture
        view = self.mass_a
        generation_before = view.state.type0_policy_generation
        self.assertIsNone(view.state.type0_lease)
        self.assertEqual([], _lease_timers(view.state))
        fixture.accept()
        flow = fixture.run_tx_to_outcome()
        self.assertEqual(TYPE0_AUTH_TX_COMPLETED, flow.outcome)
        completed_utc = fixture.now_utc_ns()
        # 첫 Packet 뒤 lease는 아직 없다 (인증 전 적용 0건). candidate는 있을 수 있다.
        self.assertTrue(fixture.run_until(lambda: view.state.type0_lease is not None, limit=200),
                        view.terminals())
        self.assertLessEqual(fixture.now_utc_ns() - completed_utc, 30_000_000_000)
        state = view.state
        self.assertEqual(generation_before + 1, state.type0_policy_generation)
        lease = state.type0_lease
        self.assertEqual((0, 235, 4, 0), lease.canonical_fields)
        self.assertEqual(ROC_STATION_ID.value, lease.source_id_value)
        view.assert_clean(self, lease_expected=True)
        applied = view.terminals("APPLIED")
        self.assertEqual(1, len(applied))
        record = applied[0]
        self.assertEqual(generation_before, record.detail("policy_generation_before"))
        self.assertEqual(generation_before + 1, record.detail("policy_generation_after"))
        self.assertEqual(fixture.fingerprint.hex(), record.detail("certificate_fingerprint"))
        self.assertEqual(flow.sequence.timestamp, record.detail("signed_timestamp"))
        self.assertTrue(0 <= record.detail("freshness_delta_seconds") <= 60)
        self.assertEqual(1, record.detail("distinct_key_successes"))
        # 60초 pending timer는 없다 — 적용 기록에 pending/교체 timer 식별자가 없다.
        self.assertIsNone(record.detail("pending_timer_id"))
        self.assertIsNone(record.detail("replaced_timer_id"))
        self.assertEqual(lease.timer_id, record.detail("lease_timer_id"))
        self.assertEqual(flow.sequence.base_frame, record.detail("first_frame_ordinal"))
        self.assertEqual(flow.sequence.base_frame + 1, record.detail("verified_frame_ordinal"))
        self.assertEqual(flow.sequence.canonical_type0_sha256,
                         record.detail("canonical_type0_sha256"))
        # exact RX artifact bytes가 TX bytes와 일치한다 (2개, 54B).
        self.assertEqual([item.packet for item in flow.sequence.fragments], list(record.packets))
        # 인증 Packet의 Type 0은 일반 MAC 적용 경로로 가지 않았다 (legacy 기록 없음).
        self.assertIsNone(state.scenario_type0_rx)
        # 늦은 중복 수신·추가 pump가 상태를 바꾸지 않는다.
        fixture.drive(30)
        self.assertEqual(generation_before + 1, view.state.type0_policy_generation)
        self.assertEqual(1, len(view.terminals("APPLIED")))
        # MASS-B도 같은 계약을 독립적으로 따른다 (lease/timer 1:1).
        self.assertTrue(fixture.run_until(lambda: self.mass_b.state.type0_lease is not None))
        self.mass_b.assert_clean(self, lease_expected=True)
        self.assertEqual(1, len(self.mass_b.terminals("APPLIED")))

    def test_pending_candidate_without_timer_is_settled_after_frame_n_plus_one(self):
        """Packet 0만 받은 후보는 timer 없이 보관되고, frame N+1의 수신 창이 모두 종결되면
        정리된다 (60초 timeout 없음). 정리 뒤 도착한 조각 1은 후보를 되살리지 않는다."""

        fixture = self.fixture
        view = self.mass_a
        # Packet 0만 보내도록 두 번째 Packet 제출 전에(Packet 0 in-flight 중) drift로 흐름을 끊는다.
        fixture.accept()

        def drift(flow):
            if flow.sequence is not None and flow.sequence.fragments[0].state == "IN_FLIGHT":
                fixture.roc_generation = GENERATION + 1

        flow = fixture.run_tx_to_outcome(on_step=drift)
        self.assertEqual(TYPE0_AUTH_TX_FAILED, flow.outcome)
        self.assertEqual(["TERMINAL", "FAILED"], [item.state for item in flow.sequence.fragments])
        self.assertTrue(fixture.run_until(lambda: view.state.type0_auth_rx is not None, limit=60))
        candidate = view.state.type0_auth_rx
        base = flow.sequence.base_frame
        self.assertEqual("PENDING", candidate.phase)
        self.assertIsNone(view.state.type0_lease)
        self.assertEqual(0, view.state.type0_policy_generation)
        self.assertEqual(base, candidate.first_frame_ordinal)
        # timer는 없다 — MAC 기록에도, runtime에도.
        self.assertEqual([], _auth_only_timers(view.state))
        self.assertEqual([], [t for t in view.endpoint.stage4._timers if t.startswith("type0-auth-")])
        self.assertEqual(1, view.endpoint._link.type0_auth_assembler.active_count)
        # frame N+1 동안은 유지된다 (N+1의 upper 수신 창이 아직 열려 있거나 계획돼 있다).
        self.assertTrue(fixture.run_until(lambda: fixture.current_frame() == base + 1, limit=60))
        self.assertIsNotNone(view.state.type0_auth_rx)
        self.assertEqual([], view.terminals())
        # frame N+1의 관련 수신 창이 모두 닫힌 뒤(늦어도 N+2 안에) 조각 1 없는 후보를 정리한다.
        self.assertTrue(fixture.run_until(lambda: view.state.type0_auth_rx is None, limit=40))
        self.assertLessEqual(fixture.current_frame(), base + 3)
        view.assert_clean(self, lease_expected=False)
        expired = view.terminals("EXPIRED")
        self.assertEqual(1, len(expired))
        self.assertEqual("TYPE0_AUTH_FRAGMENT1_NOT_RECEIVED", expired[0].reason_code)
        self.assertEqual(base + 1, expired[0].detail("settled_frame_ordinal"))
        self.assertEqual(0, view.state.type0_policy_generation)
        # 이후 cycle·window 종결이 상태를 바꾸지 않는다.
        fixture.drive(20)
        self.assertEqual(1, len(view.terminals()))
        view.assert_clean(self, lease_expected=False)

class ReceiverInjectionTest(unittest.TestCase):
    """RF 대체 Packet 주입으로 수신·pending·apply 반례를 닫는다 (software 검증)."""

    def setUp(self):
        self.fixture = _Fixture(self, receivers=("MASS-A",))
        self.view = _MassAView(self.fixture)
        self.endpoint = self.fixture.mass_a
        # 기존 TBB·MAC 활동과 분리하기 위해 미래 frame을 쓴다.
        self.frame = self.fixture.current_frame() + 2

    def _two(self, **kwargs):
        return self.fixture.build_packets(**kwargs)

    def _timestamp_for_frame(self, frame, delta=0):
        start = frame * FRAME_NANOSECONDS // 1_000_000_000
        return start - delta

    def _happy(self, delta=0):
        timestamp = self._timestamp_for_frame(self.frame + 1, delta)
        first, second = self._two(timestamp=timestamp)
        self.fixture.inject(self.endpoint, first, frame_ordinal=self.frame)
        self.assertIsNotNone(self.view.state.type0_auth_rx)
        self.fixture.inject(self.endpoint, second, frame_ordinal=self.frame + 1)
        return first, second

    def test_verified_pair_applies_with_a_new_lease_timer(self):
        before = len(self.endpoint.stage4._timers)
        self._happy()
        state = self.view.state
        self.assertIsNotNone(state.type0_lease)
        self.assertEqual(1, state.type0_policy_generation)
        self.view.assert_clean(self, lease_expected=True)
        self.assertEqual(before + 1, len(self.endpoint.stage4._timers))
        record = self.view.terminals("APPLIED")[0]
        self.assertEqual(0, record.detail("freshness_delta_seconds"))

    def test_freshness_boundaries(self):
        for delta, expected in ((60, "APPLIED"), (61, "AUTH_FAILED")):
            with self.subTest(delta=delta):
                fixture = _Fixture(self, receivers=("MASS-A",))
                view = _MassAView(fixture)
                frame = fixture.current_frame() + 2
                timestamp = (frame + 1) * FRAME_NANOSECONDS // 1_000_000_000 - delta
                first, second = fixture.build_packets(timestamp=timestamp)
                fixture.inject(fixture.mass_a, first, frame_ordinal=frame)
                fixture.inject(fixture.mass_a, second, frame_ordinal=frame + 1)
                self.assertEqual(1, len(view.terminals(expected)), view.terminals())
                if expected == "APPLIED":
                    self.assertEqual(60, view.terminals()[0].detail("freshness_delta_seconds"))
                    view.assert_clean(self, lease_expected=True)
                else:
                    self.assertEqual("TYPE0_AUTH_FRESHNESS_REJECTED",
                                     view.terminals()[0].reason_code)
                    view.assert_clean(self, lease_expected=False)
                    self.assertEqual(0, view.state.type0_policy_generation)

    def test_negative_freshness_is_rejected(self):
        # signed timestamp가 수신 초보다 미래다.
        timestamp = (self.frame + 1) * FRAME_NANOSECONDS // 1_000_000_000 + 1
        first, second = self._two(timestamp=timestamp)
        self.fixture.inject(self.endpoint, first, frame_ordinal=self.frame)
        self.fixture.inject(self.endpoint, second, frame_ordinal=self.frame + 1)
        self.assertEqual("TYPE0_AUTH_FRESHNESS_REJECTED", self.view.terminals()[0].reason_code)
        self.view.assert_clean(self, lease_expected=False)

    def test_tampered_signature_is_candidate_terminal_failure(self):
        timestamp = self._timestamp_for_frame(self.frame + 1)
        first, second = self._two(timestamp=timestamp)
        region = bytearray(second[:50])
        region[10] ^= 0x01
        from vdeter.link.packet.crc import crc_bytes

        tampered = bytes(region) + crc_bytes(bytes(region))
        self.fixture.inject(self.endpoint, first, frame_ordinal=self.frame)
        self.assertIsNotNone(self.view.state.type0_auth_rx)
        self.fixture.inject(self.endpoint, tampered, frame_ordinal=self.frame + 1)
        failed = self.view.terminals("AUTH_FAILED")
        self.assertEqual(1, len(failed))
        self.assertEqual("TYPE0_AUTH_SIGNATURE_INVALID", failed[0].reason_code)
        self.assertEqual("LINK_TBB_SIGNATURE_INVALID", failed[0].detail("error_code"))
        self.view.assert_clean(self, lease_expected=False)
        self.assertEqual(0, self.view.state.type0_policy_generation)
        # 늦은 조각 1은 pending 없이 거부되고 상태를 바꾸지 않는다.
        self.fixture.inject(self.endpoint, second, frame_ordinal=self.frame + 1)
        self.view.assert_clean(self, lease_expected=False)

    def test_unexpected_fingerprint_and_untrusted_signer(self):
        from tests.support.type0_auth import link_plane, make_signer

        other_signer, _cert, other_fp = make_signer(11, serial=23)
        other_link = link_plane(signer=other_signer)
        timestamp = self._timestamp_for_frame(self.frame + 1)
        first, second = self._two(timestamp=timestamp, signer_link=other_link)
        self.fixture.inject(self.endpoint, first, frame_ordinal=self.frame)
        self.fixture.inject(self.endpoint, second, frame_ordinal=self.frame + 1)
        failed = self.view.terminals("AUTH_FAILED")
        self.assertEqual("TYPE0_AUTH_FINGERPRINT_UNEXPECTED", failed[0].reason_code)
        self.view.assert_clean(self, lease_expected=False)

    def test_wrong_channel_first_packet_creates_nothing(self):
        first, _second = self._two()
        lower = self.view.coordinator._profile.lower_channel
        self.fixture.inject(self.endpoint, first, frame_ordinal=self.frame, channel=lower)
        self.view.assert_clean(self, lease_expected=False)
        self.assertEqual([], self.view.terminals())

    def test_wrong_frame_and_wrong_channel_fragment1_keep_candidate(self):
        timestamp = self._timestamp_for_frame(self.frame + 1)
        first, second = self._two(timestamp=timestamp)
        self.fixture.inject(self.endpoint, first, frame_ordinal=self.frame)
        candidate = self.view.state.type0_auth_rx
        # N+2 (frame 불일치)
        self.fixture.inject(self.endpoint, second, frame_ordinal=self.frame + 2)
        self.assertEqual(candidate, self.view.state.type0_auth_rx)
        # 다른 physical channel
        lower = self.view.coordinator._profile.lower_channel
        self.fixture.inject(self.endpoint, second, frame_ordinal=self.frame + 1, channel=lower)
        self.assertEqual(candidate, self.view.state.type0_auth_rx)
        # 중복 조각 0 / 새 조각 0은 후보를 바꾸지 않는다.
        other_first, _ = self._two(timestamp=timestamp + 1)
        self.fixture.inject(self.endpoint, first, frame_ordinal=self.frame + 1)
        self.fixture.inject(self.endpoint, other_first, frame_ordinal=self.frame + 1)
        self.assertEqual(candidate, self.view.state.type0_auth_rx)
        self.assertEqual([], self.view.terminals())
        # 정확한 N+1 조각 1이 뒤에 오면 완성된다.
        self.fixture.inject(self.endpoint, second, frame_ordinal=self.frame + 1)
        self.view.assert_clean(self, lease_expected=True)

    def test_fragment1_without_candidate_is_stateless_reject(self):
        _first, second = self._two()
        self.fixture.inject(self.endpoint, second, frame_ordinal=self.frame + 1)
        self.view.assert_clean(self, lease_expected=False)
        self.assertEqual([], self.view.terminals())
        self.assertEqual(0, self.view.state.type0_policy_generation)

    def test_mapping_generation_change_removes_candidate(self):
        timestamp = self._timestamp_for_frame(self.frame + 1)
        first, second = self._two(timestamp=timestamp)
        self.fixture.inject(self.endpoint, first, frame_ordinal=self.frame)
        self.fixture.inject(self.endpoint, second, frame_ordinal=self.frame + 1,
                            generation=GENERATION + 1)
        invalidated = self.view.terminals("INVALIDATED")
        self.assertEqual(1, len(invalidated))
        self.assertEqual("TYPE0_AUTH_MAPPING_GENERATION_CHANGED", invalidated[0].reason_code)
        self.view.assert_clean(self, lease_expected=False)

    def test_missing_provenance_or_clock_mismatch_is_rejected(self):
        first, _second = self._two()
        # RX-window provenance 부재 → Link에서 거부, candidate 0.
        self.fixture.inject(self.endpoint, first, frame_ordinal=self.frame, provenance=False)
        self.view.assert_clean(self, lease_expected=False)
        self.assertEqual(0, self.endpoint._link.type0_auth_assembler.active_count)
        self.assertEqual([], self.view.terminals())
        # 수신 시각 clock ID와 고정 provenance clock ID 불일치 → Runtime이 provenance를 넘기지 않는다.
        self.fixture.inject(self.endpoint, first, frame_ordinal=self.frame,
                            provenance_clock_id="other-utc")
        self.view.assert_clean(self, lease_expected=False)
        self.assertEqual([], self.view.terminals())
        # 승인되지 않은 clock domain(endpoint UTC clock이 아님) → MAC이 후보를 즉시 폐기한다.
        self.fixture.inject(self.endpoint, first, frame_ordinal=self.frame, clock_id="other-utc")
        self.view.assert_clean(self, lease_expected=False)
        rejected = self.view.terminals("REJECTED")
        self.assertEqual(1, len(rejected))
        self.assertEqual("TYPE0_AUTH_MAPPING_UNAVAILABLE", rejected[0].reason_code)
        self.assertEqual(0, self.endpoint._link.type0_auth_assembler.active_count)

    def test_profile_off_endpoint_rejects_type1_without_state(self):
        off = self.fixture.mass_b  # receiver capability 없음
        off_view = _MassAView(self.fixture, off)
        first, second = self._two()
        timers = dict(off.stage4._timers)
        self.fixture.inject(off, first, frame_ordinal=self.frame)
        self.fixture.inject(off, second, frame_ordinal=self.frame + 1)
        off_view.assert_clean(self, lease_expected=False)
        self.assertEqual(timers, off.stage4._timers)
        self.assertEqual([], off_view.terminals())
        self.assertEqual(0, off_view.state.type0_policy_generation)

    def test_capability_release_removes_candidate(self):
        first, _second = self._two()
        self.fixture.inject(self.endpoint, first, frame_ordinal=self.frame)
        self.assertIsNotNone(self.view.state.type0_auth_rx)
        self.endpoint.stage4.mac.release_type0_auth_receiver()
        self.endpoint._link.configure_type0_auth_receiver(None)
        self.endpoint.stage4.pump()
        self.view.assert_clean(self, lease_expected=False)
        self.assertEqual("TYPE0_AUTH_CAPABILITY_RELEASED",
                         self.view.terminals("INVALIDATED")[0].reason_code)

    def test_late_fragment1_after_settlement_does_not_revive(self):
        timestamp = self._timestamp_for_frame(self.frame + 1)
        first, second = self._two(timestamp=timestamp)
        self.fixture.inject(self.endpoint, first, frame_ordinal=self.frame)
        self.assertIsNotNone(self.view.state.type0_auth_rx)
        # frame N+1(= self.frame + 1)의 수신 창이 모두 종결될 때까지 유지되고, 그 뒤 정리된다.
        self.assertTrue(self.fixture.run_until(
            lambda: self.fixture.current_frame() == self.frame + 1, limit=80))
        self.assertIsNotNone(self.view.state.type0_auth_rx)
        self.assertTrue(self.fixture.run_until(
            lambda: self.view.state.type0_auth_rx is None, limit=40))
        self.assertEqual(1, len(self.view.terminals("EXPIRED")))
        self.fixture.inject(self.endpoint, second, frame_ordinal=self.frame + 1)
        self.view.assert_clean(self, lease_expected=False)
        self.assertEqual(1, len(self.view.terminals()))

    def test_candidate_is_kept_while_frame_n_plus_one_windows_are_open(self):
        """frame N의 수신 창 종결·frame N+1 진행 중에는 후보를 정리하지 않는다 — 제때 수신한 조각 1의
        처리 기회를 빼앗지 않는다. 적용 뒤의 window 종결은 상태를 바꾸지 않는다."""

        timestamp = self._timestamp_for_frame(self.frame + 1)
        first, second = self._two(timestamp=timestamp)
        self.fixture.inject(self.endpoint, first, frame_ordinal=self.frame)
        self.assertTrue(self.fixture.run_until(
            lambda: self.fixture.current_frame() == self.frame + 1, limit=80))
        self.assertIsNotNone(self.view.state.type0_auth_rx)
        self.assertEqual([], self.view.terminals())
        self.fixture.inject(self.endpoint, second, frame_ordinal=self.frame + 1)
        self.view.assert_clean(self, lease_expected=True)
        self.assertEqual(1, len(self.view.terminals("APPLIED")))
        self.fixture.drive(40)
        self.assertEqual(1, len(self.view.terminals()))
        self.view.assert_clean(self, lease_expected=True)

    def test_applying_candidate_is_not_settled_by_window_closes(self):
        """검증 성공 뒤 lease timer 설치 terminal을 기다리는 후보는 window 종결로 정리되지 않는다."""

        timestamp = self._timestamp_for_frame(self.frame + 1)
        first, second = self._two(timestamp=timestamp)
        self.fixture.inject(self.endpoint, first, frame_ordinal=self.frame)
        self.fixture.inject(self.endpoint, second, frame_ordinal=self.frame + 1, pump=False)
        coordinator = self.view.coordinator
        state = coordinator.state
        self.assertEqual("APPLYING", state.type0_auth_rx.phase)
        late_window_start = (TYPE1_TIMESTAMP_EPOCH_UTC_SECONDS * 1_000_000_000
                             + (self.frame + 2) * FRAME_NANOSECONDS)
        settled = coordinator._type0_auth_settle(
            state, "test-close", [],
            closed_rx_key=("RX", state.type0_auth_rx.physical_channel_name, late_window_start))
        self.assertIs(state.type0_auth_rx, settled.type0_auth_rx)
        self.endpoint.stage4.pump()
        self.assertEqual(1, len(self.view.terminals("APPLIED")))
        self.view.assert_clean(self, lease_expected=True)
    def _hold_next_frame_windows(self):
        coordinator = self.view.coordinator
        return _RxWindowHold(
            self, self.endpoint.dependencies.radio,
            channel_name=coordinator._profile.upper_channel.name, frame=self.frame + 1)

    def _pending_after_frame_n_plus_two(self, hold):
        self.assertTrue(self.fixture.run_until(
            lambda: self.fixture.current_frame() == self.frame + 2, limit=80))
        self.fixture.drive(5)
        self.assertTrue(hold.held_keys, "frame N+1 수신 창을 붙잡지 못했다")
        candidate = self.view.state.type0_auth_rx
        self.assertIsNotNone(candidate, "N+1 수신 창이 미종결인데 후보가 정리됐다")
        self.assertEqual("PENDING", candidate.phase)
        self.assertEqual([], self.view.terminals())

    def test_on_time_fragment1_with_late_decode_is_applied(self):
        """frame N+1에 수신한 조각 1의 decode가 N+2에 끝나도 미수신으로 정리하지 않고 적용한다."""

        first, second = self._two(timestamp=self._timestamp_for_frame(self.frame + 1))
        hold = self._hold_next_frame_windows()
        self.fixture.inject(self.endpoint, first, frame_ordinal=self.frame)
        self._pending_after_frame_n_plus_two(hold)
        self.fixture.inject(self.endpoint, second, frame_ordinal=self.frame + 1)
        hold.release()
        self.fixture.drive(10)
        self.assertEqual(["APPLIED"], [item.outcome for item in self.view.terminals()])
        self.view.assert_clean(self, lease_expected=True)

    def test_on_time_fragment1_with_late_decode_failure_is_auth_failed(self):
        """늦게 끝난 decode가 검증 실패면 미수신(EXPIRED)이 아니라 인증 실패로 끝난다."""

        first, second = self._two(timestamp=self._timestamp_for_frame(self.frame + 1))
        region = bytearray(second[:50])
        region[10] ^= 0x01
        from vdeter.link.packet.crc import crc_bytes

        tampered = bytes(region) + crc_bytes(bytes(region))
        hold = self._hold_next_frame_windows()
        self.fixture.inject(self.endpoint, first, frame_ordinal=self.frame)
        self._pending_after_frame_n_plus_two(hold)
        self.fixture.inject(self.endpoint, tampered, frame_ordinal=self.frame + 1)
        hold.release()
        self.fixture.drive(10)
        self.assertEqual(["AUTH_FAILED"], [item.outcome for item in self.view.terminals()])
        self.assertEqual("TYPE0_AUTH_SIGNATURE_INVALID", self.view.terminals()[0].reason_code)
        self.view.assert_clean(self, lease_expected=False)

    def test_held_frame_n_plus_one_windows_without_fragment1_settle_after_completion(self):
        """조각 1이 없으면 N+1 수신 창이 늦게 완료된 뒤 미수신(EXPIRED)으로 정리한다."""

        first, _second = self._two(timestamp=self._timestamp_for_frame(self.frame + 1))
        hold = self._hold_next_frame_windows()
        self.fixture.inject(self.endpoint, first, frame_ordinal=self.frame)
        self._pending_after_frame_n_plus_two(hold)
        hold.release()
        self.assertTrue(self.fixture.run_until(lambda: self.view.state.type0_auth_rx is None, limit=20))
        expired = self.view.terminals("EXPIRED")
        self.assertEqual(1, len(self.view.terminals()))
        self.assertEqual("TYPE0_AUTH_FRAGMENT1_NOT_RECEIVED", expired[0].reason_code)
        self.assertEqual(self.frame + 1, expired[0].detail("settled_frame_ordinal"))
        self.view.assert_clean(self, lease_expected=False)

    def test_late_result_of_a_removed_candidate_does_not_touch_the_new_candidate(self):
        """제거된 후보에 대한 늦은 Link 결과는 새 후보·timer·lease·generation을 바꾸지 않는다."""

        coordinator = self.view.coordinator
        recorded = []
        original = MacCoordinator._on_type0_auth_rx

        def capture(owner, state, result, staged, *args, **kwargs):
            if owner is coordinator:
                recorded.append(result)
            return original(owner, state, result, staged, *args, **kwargs)

        patcher = mock.patch.object(MacCoordinator, "_on_type0_auth_rx", capture)
        patcher.start()
        self.addCleanup(patcher.stop)
        first, _second = self._two(timestamp=self._timestamp_for_frame(self.frame + 1))
        self.fixture.inject(self.endpoint, first, frame_ordinal=self.frame)
        old = self.view.state.type0_auth_rx
        created = [item for item in recorded if item.status is Type0AuthRxStatus.CANDIDATE_CREATED]
        self.assertEqual(old.candidate, created[-1].candidate)
        self.assertTrue(self.fixture.run_until(lambda: self.view.state.type0_auth_rx is None, limit=80))
        later = self.frame + 4
        first_b, _second_b = self._two(timestamp=self._timestamp_for_frame(later + 1))
        self.fixture.inject(self.endpoint, first_b, frame_ordinal=later)
        new = self.view.state.type0_auth_rx
        self.assertIsNotNone(new)
        self.assertNotEqual(old.candidate, new.candidate)
        state = self.view.state
        late_results = {
            "VERIFIED": replace(
                created[-1], status=Type0AuthRxStatus.VERIFIED, reason_code=None,
                verified_type0=MediaAccessControlBody(
                    source_id=ROC_STATION_ID, media_access_priority_level=0,
                    random_access_selection_interval=235, short_data_message_limit=4,
                    system_status=0),
                certificate_fingerprint=self.fixture.fingerprint, signed_timestamp=1_000,
                freshness_delta_seconds=0, distinct_key_successes=1),
            "AUTH_FAILED": replace(
                created[-1], status=Type0AuthRxStatus.AUTH_FAILED,
                reason_code="TYPE0_AUTH_SIGNATURE_INVALID"),
        }
        for status, late in late_results.items():
            with self.subTest(status=status):
                commands, errors = [], []
                after = coordinator._on_type0_auth_rx(state, late, None, "late-old-result", commands, errors)
                self.assertIs(new, after.type0_auth_rx)
                self.assertEqual(state.timers, after.timers)
                self.assertEqual(state.type0_lease, after.type0_lease)
                self.assertEqual(state.type0_policy_generation, after.type0_policy_generation)
                self.assertEqual([], commands)
                self.assertEqual([], errors)
                record = after.type0_auth_rx_terminals[-1]
                self.assertEqual("LATE_RESULT_IGNORED", record.outcome)
                self.assertEqual(old.candidate.token, record.candidate_token)

    def test_new_fragment0_during_apply_does_not_disturb_the_applying_candidate(self):
        """검증 성공 뒤 lease timer 설치 완료 전 도착한 새 조각 0은 적용 중인 후보를 바꾸지 않는다 (§6.3)."""

        timestamp = self._timestamp_for_frame(self.frame + 1)
        first, second = self._two(timestamp=timestamp)
        self.fixture.inject(self.endpoint, first, frame_ordinal=self.frame)
        self.fixture.inject(self.endpoint, second, frame_ordinal=self.frame + 1, pump=False)
        applying = self.view.state.type0_auth_rx
        self.assertEqual("APPLYING", applying.phase)
        # Link 후보는 N+1 조립에서 비워졌으므로 새 조각 0이 Link 후보로 만들어질 수 있다.
        other_first, _ = self._two(timestamp=timestamp + 1)
        self.fixture.inject(self.endpoint, other_first, frame_ordinal=self.frame + 2, pump=False)
        self.assertEqual(applying, self.view.state.type0_auth_rx, "적용 중인 후보가 바뀌었다")
        rejected = self.view.terminals("REJECTED")
        self.assertEqual(1, len(rejected))
        self.assertEqual("TYPE0_AUTH_APPLY_IN_PROGRESS", rejected[0].reason_code)
        self.assertEqual((), self.view.state.type0_auth_orphan_watch)
        self.endpoint.stage4.pump()
        self.assertEqual(1, len(self.view.terminals("APPLIED")))
        self.assertEqual([], self.view.terminals("LATE_TIMER_INSTALL_COMPENSATED"))
        self.assertEqual(1, self.view.state.type0_policy_generation)
        self.view.assert_clean(self, lease_expected=True)

    def test_unauthenticated_type0_is_refused_on_receiver_and_applied_without_profile(self):
        """`type0-auth` receiver에서 검증되지 않은 Type 0은 기존 lease 함수에 도달하지 않는다 (§6.4).

        같은 평문 Type 0 Packet이 capability 없는 endpoint(MASS-B)에서는 기존 의미대로 적용된다 —
        profile off에서 기존 Type 0 decode/apply 의미가 변하지 않았음을 같은 bytes로 확인한다.
        """

        from tests.support.type0_auth import frozen_registries, scenario_type0
        from vdeter.link.packet.builder import build_packet

        messages, links = frozen_registries()
        plain = build_packet(LinkId(11), (scenario_type0(),), messages, links).value.packet
        health_before = len(self.endpoint.stage4.health.entries())
        self.fixture.inject(self.endpoint, plain, frame_ordinal=self.frame)
        state = self.view.state
        self.assertIsNone(state.type0_lease)
        self.assertEqual(0, state.type0_policy_generation)
        self.assertIsNone(state.scenario_type0_rx)
        self.assertEqual([], self.view.terminals())
        self.view.assert_clean(self, lease_expected=False)
        reasons = [entry[1] for entry in self.endpoint.stage4.health.entries()[health_before:]]
        self.assertIn("TYPE0_AUTH_REQUIRED", reasons)
        # 같은 bytes가 capability 없는 MASS-B에서는 기존 Type 0 적용 경로를 그대로 탄다.
        off = self.fixture.mass_b
        off_view = _MassAView(self.fixture, off)
        self.fixture.inject(off, plain, frame_ordinal=self.frame)
        self.assertIsNotNone(off_view.state.type0_lease)
        self.assertEqual((0, 235, 4, 0), off_view.state.type0_lease.canonical_fields)
        self.assertEqual([], off_view.terminals())

    def test_snapshot_during_apply_shows_no_lease_expiry_timer_without_lease(self):
        """APPLYING(lease timer 설치 terminal 대기) 동안의 snapshot은 provisional timer를 lease 없는
        LEASE_EXPIRY로 보이지 않는다 — 공통 안전 불변식 판정이 거짓 실패를 내지 않는다."""

        launcher = _load_launcher()
        resolved = _ResolvedStub()
        timestamp = self._timestamp_for_frame(self.frame + 1)
        first, second = self._two(timestamp=timestamp)
        self.fixture.inject(self.endpoint, first, frame_ordinal=self.frame)
        self.fixture.inject(self.endpoint, second, frame_ordinal=self.frame + 1, pump=False)
        state = self.view.state
        self.assertEqual("APPLYING", state.type0_auth_rx.phase)
        self.assertIsNone(state.type0_lease)
        # MAC 기록: 인증 소유 timer가 없고 provisional LEASE_EXPIRY 기록도 없다.
        self.assertEqual([], _auth_only_timers(state))
        self.assertEqual([], _lease_timers(state))
        snapshot = launcher.scenario_type0_snapshot(self.endpoint, resolved)
        self.assertEqual(1, snapshot["type0_auth_pending_candidate_count"])
        self.assertNotIn("type0_auth_pending_timer_count", snapshot)
        self.assertEqual(0, snapshot["lease_expiry_timer_count"])
        self.assertFalse(snapshot["type0_lease_present"])
        self.assertIsNone(snapshot["lease_timer_bound"])
        self.assertEqual([], owner.lease_pairing_problems(snapshot, endpoint_id="MASS-A"))
        # 잔류 판정은 아직 pending 중임을 그대로 보인다 (거짓 "0"이 아니다).
        self.assertEqual(1, len(owner.pending_problems(snapshot, endpoint_id="MASS-A")))
        # dependency terminal 뒤에만 lease·generation·timer 기록이 한 전이로 확정된다.
        self.endpoint.stage4.pump()
        after = launcher.scenario_type0_snapshot(self.endpoint, resolved)
        self.assertTrue(after["type0_lease_present"])
        self.assertEqual(1, after["lease_expiry_timer_count"])
        self.assertTrue(after["lease_timer_bound"])
        self.assertEqual(0, after["type0_auth_pending_candidate_count"])
        self.assertEqual([], owner.lease_pairing_problems(after, endpoint_id="MASS-A"))
        self.assertEqual([], owner.pending_problems(after, endpoint_id="MASS-A"))
        self.view.assert_clean(self, lease_expected=True)

    def test_duplicate_and_replacement_against_active_lease(self):
        self._happy()
        state = self.view.state
        lease = state.type0_lease
        deadline = lease.deadline_monotonic_nanoseconds
        generation = state.type0_policy_generation
        # 같은 canonical: idempotent duplicate.
        frame = self.frame + 4
        timestamp = (frame + 1) * FRAME_NANOSECONDS // 1_000_000_000
        first, second = self._two(timestamp=timestamp)
        self.fixture.inject(self.endpoint, first, frame_ordinal=frame)
        self.fixture.inject(self.endpoint, second, frame_ordinal=frame + 1)
        self.assertEqual(1, len(self.view.terminals("DUPLICATE")))
        self.assertEqual(generation, self.view.state.type0_policy_generation)
        self.assertEqual(deadline, self.view.state.type0_lease.deadline_monotonic_nanoseconds)
        self.assertEqual(lease.timer_id, self.view.state.type0_lease.timer_id)
        self.view.assert_clean(self, lease_expected=True)
        # 다른 canonical: 기존 교체 금지.
        frame += 4
        timestamp = (frame + 1) * FRAME_NANOSECONDS // 1_000_000_000
        first, second = self._two(timestamp=timestamp, vector=(100, 4, 0))
        self.fixture.inject(self.endpoint, first, frame_ordinal=frame)
        self.fixture.inject(self.endpoint, second, frame_ordinal=frame + 1)
        forbidden = self.view.terminals("REPLACEMENT_FORBIDDEN")
        self.assertEqual(1, len(forbidden))
        self.assertEqual("TYPE0_OVERRIDE_CHANGE_NOT_SUPPORTED", forbidden[0].reason_code)
        self.assertEqual(generation, self.view.state.type0_policy_generation)
        self.assertEqual(lease, self.view.state.type0_lease)
        self.view.assert_clean(self, lease_expected=True)

    def test_apply_fails_closed_when_active_timers_are_saturated(self):
        """교체할 pending timer가 없으므로 lease timer 설치에는 빈 자리가 필요하다. 상한 포화에서는
        lease·generation을 바꾸지 않고 fail-closed로 끝낸다 (부분 적용 0)."""

        coordinator = self.view.coordinator
        timestamp = self._timestamp_for_frame(self.frame + 1)
        first, second = self._two(timestamp=timestamp)
        self.fixture.inject(self.endpoint, first, frame_ordinal=self.frame)
        # 후보 생성은 timer 용량을 쓰지 않는다 — 그 뒤 상한까지 채운다 (MAC 상태와 runtime 둘 다).
        state = coordinator.state
        far = self.fixture.clock.now_monotonic().total_nanoseconds() + 10**13
        fillers = []
        while len(state.timers) < Stage4Limits.ACTIVE_TIMERS:
            timer_id = "filler-%d" % len(state.timers)
            state = state.with_timer(TimerRecord(timer_id, TimerPurpose.RETRY, far))
            self.endpoint.stage4._timers[timer_id] = (far, TimerPurpose.RETRY)
            fillers.append(timer_id)
        coordinator._repository.commit(state)
        self.assertEqual(Stage4Limits.ACTIVE_TIMERS, len(coordinator.state.timers))
        self.fixture.inject(self.endpoint, second, frame_ordinal=self.frame + 1)
        failed = self.view.terminals("APPLY_FAILED")
        self.assertEqual(1, len(failed))
        self.assertEqual("TYPE0_AUTH_LEASE_TIMER_CAPACITY", failed[0].reason_code)
        self.assertEqual(0, failed[0].detail("policy_generation_after"))
        self.assertIsNone(self.view.state.type0_lease)
        self.assertEqual(0, self.view.state.type0_policy_generation)
        self.assertEqual(Stage4Limits.ACTIVE_TIMERS, len(coordinator.state.timers))
        for timer_id in fillers:
            self.assertIn(timer_id, self.endpoint.stage4._timers)
        self.view.assert_clean(self, lease_expected=False)
    def test_candidate_creation_needs_no_timer_capacity(self):
        coordinator = self.view.coordinator
        state = coordinator.state
        far = self.fixture.clock.now_monotonic().total_nanoseconds() + 10**13
        while len(state.timers) < Stage4Limits.ACTIVE_TIMERS:
            state = state.with_timer(TimerRecord("filler-%d" % len(state.timers),
                                                 TimerPurpose.RETRY, far))
        coordinator._repository.commit(state)
        first, _second = self._two()
        self.fixture.inject(self.endpoint, first, frame_ordinal=self.frame)
        candidate = self.view.state.type0_auth_rx
        self.assertIsNotNone(candidate)
        self.assertEqual("PENDING", candidate.phase)
        self.assertEqual(Stage4Limits.ACTIVE_TIMERS, len(self.view.state.timers))
        self.assertEqual([], _auth_only_timers(self.view.state))
        self.assertEqual([], self.view.terminals())
        self.assertEqual(1, self.endpoint._link.type0_auth_assembler.active_count)
    def test_lease_timer_id_collision_fails_closed(self):
        timestamp = self._timestamp_for_frame(self.frame + 1)
        first, second = self._two(timestamp=timestamp)
        self.fixture.inject(self.endpoint, first, frame_ordinal=self.frame)
        candidate = self.view.state.type0_auth_rx
        colliding = "type0-auth-lease-%s" % candidate.candidate.token
        far = self.fixture.clock.now_monotonic().total_nanoseconds() + 10**13
        self.endpoint.stage4._timers[colliding] = (far, TimerPurpose.RETRY)
        self.fixture.inject(self.endpoint, second, frame_ordinal=self.frame + 1, pump=False)
        self.assertEqual("APPLYING", self.view.state.type0_auth_rx.phase)
        self.endpoint.stage4.pump()
        failed = self.view.terminals("APPLY_FAILED")
        self.assertEqual(1, len(failed))
        self.assertEqual("TYPE0_AUTH_LEASE_TIMER_SCHEDULE_FAILED", failed[0].reason_code)
        self.assertIsNone(self.view.state.type0_lease)
        self.assertEqual(0, self.view.state.type0_policy_generation)
        self.assertEqual((far, TimerPurpose.RETRY), self.endpoint.stage4._timers[colliding])
        del self.endpoint.stage4._timers[colliding]
        self.view.assert_clean(self, lease_expected=False)
    def test_late_lease_timer_installs_are_compensated(self):
        timestamp = self._timestamp_for_frame(self.frame + 1)
        first, second = self._two(timestamp=timestamp)
        self.fixture.inject(self.endpoint, first, frame_ordinal=self.frame)
        self.fixture.inject(self.endpoint, second, frame_ordinal=self.frame + 1, pump=False)
        applying = self.view.state.type0_auth_rx
        self.assertEqual("APPLYING", applying.phase)
        lease_timer_id = applying.apply.lease_timer_id
        # timer 설치 완료 전에 capability 해제가 먼저 후보 제거를 확정했다고 가정한다 (경합).
        self.endpoint.stage4.mac.release_type0_auth_receiver("TYPE0_AUTH_CAPABILITY_RELEASED")
        self.assertIsNone(self.view.state.type0_auth_rx)
        self.assertEqual(1, len(self.view.state.type0_auth_orphan_watch))
        self.endpoint.stage4.pump()
        # 늦은 설치가 만든 이전 candidate 소유 timer만 보상 취소됐다.
        self.assertNotIn(lease_timer_id, self.endpoint.stage4._timers)
        self.assertEqual(0, len(self.view.state.type0_auth_orphan_watch))
        self.assertIsNone(self.view.state.type0_lease)
        self.assertEqual(0, self.view.state.type0_policy_generation)
        compensated = self.view.terminals("LATE_TIMER_INSTALL_COMPENSATED")
        self.assertEqual(1, len(compensated))
        self.assertEqual(lease_timer_id, compensated[0].detail("cancelled_timer_id"))
        self.view.assert_clean(self, lease_expected=False)
    def test_stop_drain_removes_lease_timer_projection_and_candidate(self):
        self._happy()
        self.view.assert_clean(self, lease_expected=True)
        generation = self.view.state.type0_policy_generation
        # 새 pending 후보도 하나 둔다.
        frame = self.frame + 4
        first, _second = self._two(timestamp=(frame + 1) * FRAME_NANOSECONDS // 1_000_000_000)
        self.fixture.inject(self.endpoint, first, frame_ordinal=frame)
        self.assertIsNotNone(self.view.state.type0_auth_rx)
        self.endpoint.stage4.begin_stop("test-stop")
        self.endpoint.stage4.finish_stop()
        state = self.view.state
        self.assertIn(state.lifecycle.value, ("DRAINING", "STOPPED"))
        self.assertIsNone(state.type0_lease)
        self.assertEqual((), state.timers)
        self.assertIsNone(state.type0_auth_rx)
        self.assertIsNone(state.scenario_type0_rx)
        self.assertEqual(generation + 1, state.type0_policy_generation)
        self.assertEqual({}, {k: v for k, v in self.endpoint.stage4._timers.items()
                              if v[1] is TimerPurpose.LEASE_EXPIRY or k.startswith("type0-auth-")})


class RuntimeTimerReplacementTest(unittest.TestCase):
    """Runtime `replaces_timer_id`: 새 timer 선검증 후 교체, 충돌 시 기존 timer 보존."""

    def setUp(self):
        self.fixture = _Fixture(self, receivers=())
        self.support = self.fixture.mass_a.stage4

    def _command(self, timer_id, replaces, deadline_ns, purpose=TimerPurpose.LEASE_EXPIRY):
        return MacCommandEnvelope(
            command_id="cmd-%s" % timer_id, causation_event_id="cause",
            correlation=Correlation(),
            payload=ScheduleWakeupCommand(
                timer_id=timer_id,
                deadline_monotonic=TimePoint.from_nanoseconds(deadline_ns, ClockDomain.MONOTONIC,
                                                              "stage4-monotonic"),
                purpose=purpose, replaces_timer_id=replaces))

    def test_collision_keeps_replaced_timer(self):
        self.support._timers["old"] = (10**15, TimerPurpose.RETRY)
        self.support._timers["new"] = (10**15 + 1, TimerPurpose.RETRY)
        self.support._execute(self._command("new", "old", 10**15 + 2))
        self.assertIn("old", self.support._timers)
        self.assertEqual((10**15 + 1, TimerPurpose.RETRY), self.support._timers["new"])

    def test_success_replaces_in_one_step(self):
        self.support._timers["old"] = (10**15, TimerPurpose.RETRY)
        self.support._execute(self._command("new", "old", 10**15 + 2))
        self.assertNotIn("old", self.support._timers)
        self.assertEqual((10**15 + 2, TimerPurpose.LEASE_EXPIRY), self.support._timers["new"])


if __name__ == "__main__":
    unittest.main()
