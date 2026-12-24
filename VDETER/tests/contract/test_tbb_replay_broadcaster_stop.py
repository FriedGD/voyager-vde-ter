"""Slice C — 자동 broadcaster 정지 반례시험.

동결 명세 `three-scenario-rf-delivery-spec.md` `IMPLEMENTATION-FROZEN v1.1.2`
(SHA-256 `dfbf96952bd0b9eb7cf9bbe6b81ad5cad56bd1071a4a57862b562965ea6872b7`)
§6.3·§6.4.

production `MacCoordinator`를 기존 software group harness로 세우고 방송 상태만
`replace`로 조립한다. 판정 술어는 production이 채운 `TbbBroadcastState`만 본다.

반례 6건:
1. fragment 2 전송 중 stop → sequence를 Type 22까지 끝낸 뒤 정지
2. sequence terminal 직후 stop → 새 sequence 생성 0
3. 정지 뒤에는 자동 TBB TX가 더 생기지 않는다
4. 창 밖 과거 TX·무관 traffic은 quiescence 판정에 영향 없음
5. 정지 뒤 scheduler tick 반복 → 자동 encode/schedule 0
6. encode 요청 진행 중 stop → 늦은 encode terminal → fragment TX 0, 새 encode 0, 정지
"""

from __future__ import annotations

import unittest
from dataclasses import replace

from tests.support.stage4 import build_stage4_software_group
from vdeter.b210_system.deployment import ROC_STATION_ID
from vdeter.common.contracts.link import EncodedPacket, TbbEncodedPacketSet
from vdeter.common.identifiers import DeterministicIdSource, LinkId
from vdeter.mac.models import TbbBroadcastState

_IDS = DeterministicIdSource(6403)


def _encoded_packet():
    """production `EncodedPacket` 하나. 이 시험은 bytes 내용을 판정하지 않는다."""
    crc = bytes([1, 2, 3, 4])
    return EncodedPacket(
        packet_id=_IDS.new_packet_id(), link_id=LinkId(11),
        packet=bytes(50) + crc, message_types=(20,), padding_size=0, crc=crc)


def _encoded_set(fingerprint):
    return TbbEncodedPacketSet(
        packets=tuple(_encoded_packet() for _ in range(4)),
        certificate_fingerprint=fingerprint,
        authentication_sequence=bytes(64))


def _roc():
    clock, endpoints = build_stage4_software_group(with_type0=False)
    coordinator = next(
        endpoint.stage4.mac.coordinator
        for endpoint in endpoints
        if endpoint.dependencies.configuration.endpoint.station_id == ROC_STATION_ID
    )
    return clock, coordinator


class _Envelope:
    event_id = "evt-stop"


class BroadcasterStopTest(unittest.TestCase):
    def setUp(self):
        self.clock, self.roc = _roc()

    def _commit(self, broadcast: TbbBroadcastState):
        state = self.roc.state.evolve(tbb_broadcast=broadcast)
        self.roc._repository.commit(state)
        return state

    def _packets(self, count=4):
        """production `EncodedPacket` tuple. digest 계산 경로가 실제 bytes를 읽는다."""
        if not hasattr(self, "_packet_cache"):
            self._packet_cache = tuple(_encoded_packet() for _ in range(count))
        return self._packet_cache[:count]

    # --- 1 ---------------------------------------------------------------
    def test_stop_mid_sequence_does_not_cut_the_sequence(self):
        """fragment 2 전송 중 stop → 중간 절단 없이 계속 진행한다."""
        mid = TbbBroadcastState(encoded_packets=self._packets(),
                                fragment_count=4, next_fragment_index=2,
                                fragments_transmitted=2)
        state = self._commit(mid)
        self.assertTrue(state.tbb_broadcast.sequence_in_progress)
        self.assertEqual(state.tbb_broadcast.pending_tx, 2)

        self.assertTrue(self.roc.accept_tbb_broadcast_stop())
        after = self.roc.state.tbb_broadcast
        self.assertTrue(after.auto_stop_requested)
        # 아직 정지하지 않았다 — 남은 fragment가 그대로 있다.
        self.assertEqual(after.encoded_packets, self._packets())
        self.assertEqual(after.next_fragment_index, 2)
        self.assertEqual(after.pending_tx, 2)
        self.assertIsNone(after.stop_outcome)

    def test_stop_takes_effect_only_at_the_sequence_boundary(self):
        """index가 0으로 돌아온 순간(= Type 22 종료)에 정지한다."""
        self._commit(TbbBroadcastState(encoded_packets=self._packets(),
                                       fragment_count=4, next_fragment_index=2,
                                       fragments_transmitted=2,
                                       auto_stop_requested=True))
        # Type 22까지 보내고 index가 0으로 돌아온 상태를 만든다.
        boundary = replace(self.roc.state.tbb_broadcast, next_fragment_index=0,
                           fragments_transmitted=4)
        state = self._commit(boundary)
        commands: list = []
        result = self.roc._next_bbsc_transmit(state, "evt-1", commands)
        broadcast = result.tbb_broadcast
        self.assertEqual(broadcast.encoded_packets, ())
        self.assertEqual(broadcast.pending_tx, 0)
        self.assertEqual(broadcast.stop_outcome,
                         "SEQUENCE_COMPLETED_THEN_STOPPED")
        self.assertEqual(commands, [], "정지 시점에 송신을 계획하면 안 된다")

    # --- 2 ---------------------------------------------------------------
    def test_stop_right_after_terminal_creates_no_new_sequence(self):
        state = self._commit(TbbBroadcastState(
            encoded_packets=self._packets(), fragment_count=4,
            next_fragment_index=0, fragments_transmitted=4))
        self.assertTrue(self.roc.accept_tbb_broadcast_stop())
        commands: list = []
        stopped = self.roc._next_bbsc_transmit(self.roc.state, "evt-2", commands)
        self.roc._repository.commit(stopped)
        self.assertEqual(stopped.tbb_broadcast.encoded_packets, ())
        self.assertEqual(stopped.tbb_broadcast.pending_tx, 0)
        self.assertEqual(commands, [])
        # 새 자동 sequence를 열지 않는다.
        opened = self.roc._start_tbb_broadcast(self.roc.state, "evt-3", commands)
        self.assertIs(opened, self.roc.state)
        self.assertEqual(commands, [])
        del state

    def test_stop_before_any_fragment_is_distinguished_in_evidence(self):
        """`next_fragment_index == 0`의 두 의미를 evidence에서 구분한다."""
        self._commit(TbbBroadcastState(encoded_packets=self._packets(),
                                       fragment_count=4, next_fragment_index=0,
                                       fragments_transmitted=0,
                                       auto_stop_requested=True))
        commands: list = []
        stopped = self.roc._next_bbsc_transmit(self.roc.state, "evt-4", commands)
        self.assertEqual(stopped.tbb_broadcast.stop_outcome,
                         "STOPPED_BEFORE_SEQUENCE_START")
        self.assertEqual(commands, [])

    # --- 3 ---------------------------------------------------------------
    def test_no_further_automatic_tx_after_stop(self):
        self._commit(TbbBroadcastState(fragments_transmitted=4,
                                       auto_stop_requested=True,
                                       stop_outcome="SEQUENCE_COMPLETED_THEN_STOPPED"))
        before = self.roc.state.tbb_broadcast.fragments_transmitted
        commands: list = []
        for index in range(6):
            state = self.roc._start_tbb_broadcast(self.roc.state,
                                                  f"evt-tx-{index}", commands)
            self.roc._repository.commit(state)
            state = self.roc._next_bbsc_transmit(self.roc.state,
                                                 f"evt-tx-{index}", commands)
            self.roc._repository.commit(state)
        after = self.roc.state.tbb_broadcast
        self.assertEqual(after.fragments_transmitted, before,
                         "정지 뒤 fragment가 더 나갔다")
        self.assertEqual(after.pending_tx, 0)
        self.assertEqual(commands, [])

    # --- 4 ---------------------------------------------------------------
    def test_quiescence_counts_only_tbb_tx_events(self):
        """창 밖 과거 TX와 무관 traffic은 quiescence 판정 근거가 아니다."""
        from vdeter.b210_system.control_plane.scenario_tbb import is_tbb_tx_event

        # production emitter가 있는 이름만 센다. 예전 두 이름은 emitter가 없어
        # 창 안 위반을 관찰할 수 없었다 (실측 grep 0건).
        counted = ({"event": "SCENARIO_TBB_SEQUENCE_TERMINAL"},
                   {"event": "SCENARIO_TBB_BROADCASTER_TX"})
        ignored = ({"event": "service_published"},
                   {"event": "DATA_RECEIVED", "endpoint_id": "MASS-A"},
                   {"event": "rf_time_post_summary"},
                   {"event": "SCENARIO_TBB_ADMISSION_TERMINAL"},
                   {"event": "session_ready"})
        for record in counted:
            with self.subTest(counted=record["event"]):
                self.assertTrue(is_tbb_tx_event(record))
        for record in ignored:
            with self.subTest(ignored=record["event"]):
                self.assertFalse(is_tbb_tx_event(record))

    def test_pending_tx_zero_is_necessary_not_sufficient(self):
        """`pending_tx == 0`만으로 quiescence를 선언하지 않는다 (§6.4).

        owner는 stop 응답을 받은 뒤 9.6초 창을 따로 관찰한다 — 그 창에서 TBB TX가
        관측되면 `pending_tx`가 0이었어도 실패다.
        """
        from vdeter.b210_system.control_plane import scenario_tbb

        self.assertEqual(scenario_tbb.QUIESCENCE_SECONDS, 9.6)
        # validator는 pending_tx=0을 요구하지만 그것만으로 quiescence를 통과시키지 않는다.
        response = {
            "schema": scenario_tbb.RESPONSE_SCHEMA,
            "scenario_id": scenario_tbb.SCENARIO_ID,
            "profile_id": scenario_tbb.PROFILE_ID,
            "run_id": "r", "endpoint_instance_id": "e", "session_generation": 1,
            "endpoint_id": "ROC", "phase": "BRINGUP_STOP", "call_outcome": "OK",
            "reason_code": None, "observed_at_monotonic_ns": 1,
            "broadcast_state": "STOPPED", "pending_tx": 0,
            "last_completed_sequence_sha256": "d" * 64,
            "stopped_at_monotonic_ns": 1,
            # production은 정지 시점 fragment counter를 함께 낸다 — quiescence 창의
            # 경계 기준이라 validator가 필수로 요구한다.
            "fragments_transmitted": 4,
        }
        body = scenario_tbb.validate_broadcast_stop(response)
        self.assertEqual(body["pending_tx"], 0)
        self.assertEqual(body["fragments_transmitted"], 4)
        # counter가 없으면 경계를 세울 수 없으므로 거부한다.
        without = {key: value for key, value in response.items()
                   if key != "fragments_transmitted"}
        with self.assertRaises(scenario_tbb.ScenarioTbbError):
            scenario_tbb.validate_broadcast_stop(without)
        # `pending_tx == 0`은 필요조건일 뿐이다. 창 관찰 자체는
        # `test_tbb_replay_owner_contract.py`의 `QuiescenceObservationTest`가
        # production owner를 fake clock으로 구동해 입증한다 — source 문자열
        # 존재 확인을 계약시험으로 쓰지 않는다.

    # --- 5 ---------------------------------------------------------------
    def test_repeated_scheduler_ticks_create_no_encode_after_stop(self):
        self._commit(TbbBroadcastState(auto_stop_requested=True,
                                       fragments_transmitted=4,
                                       stop_outcome="SEQUENCE_COMPLETED_THEN_STOPPED"))
        commands: list = []
        for index in range(10):
            state = self.roc._start_tbb_broadcast(self.roc.state,
                                                  f"evt-{index}", commands)
            self.assertIs(state, self.roc.state,
                          "정지 뒤 tick이 상태를 바꿨다")
        self.assertEqual(commands, [], "정지 뒤 encode/schedule이 생성됐다")

    def test_stop_is_idempotent_for_the_same_request(self):
        self._commit(TbbBroadcastState(fragments_transmitted=4))
        self.assertTrue(self.roc.accept_tbb_broadcast_stop())
        # 같은 step_id의 중복 stop은 mutation을 두 번 만들지 않는다.
        self.assertFalse(self.roc.accept_tbb_broadcast_stop())
        self.assertFalse(self.roc.accept_tbb_broadcast_stop())

    # --- 6 ---------------------------------------------------------------
    def test_late_encode_result_does_not_revive_the_broadcast(self):
        """encode 요청 진행 중 stop → 늦은 encode terminal이 방송을 되살리지 않는다."""
        self._commit(TbbBroadcastState(pending_command_id="enc-1",
                                       fragments_transmitted=0))
        # encode 대기도 pending_tx에 잡힌다.
        self.assertEqual(self.roc.state.tbb_broadcast.pending_tx, 1)
        self.assertTrue(self.roc.accept_tbb_broadcast_stop())

        canonical = self.roc.broadcast_profile(self.roc.state)
        result = _encoded_set(canonical.expected_certificate_fingerprint)
        commands: list = []
        outcome = self.roc._apply_link_result(
            self.roc.state, None, result, _Envelope(), commands)
        broadcast = outcome.tbb_broadcast
        self.assertEqual(broadcast.encoded_packets, (),
                         "늦은 encode 결과가 encoded_packets를 다시 채웠다")
        self.assertEqual(broadcast.pending_tx, 0)
        self.assertEqual(broadcast.fragments_transmitted, 0,
                         "fragment가 송신됐다")
        self.assertTrue(broadcast.auto_stop_requested)
        self.assertEqual(commands, [], "송신/encode 명령이 생성됐다")

    def test_late_encode_result_records_stopped_before_sequence_start(self):
        self._commit(TbbBroadcastState(pending_command_id="enc-1",
                                       fragments_transmitted=0,
                                       auto_stop_requested=True))
        canonical = self.roc.broadcast_profile(self.roc.state)
        result = _encoded_set(canonical.expected_certificate_fingerprint)
        outcome = self.roc._apply_link_result(
            self.roc.state, None, result, _Envelope(), [])
        self.assertEqual(outcome.tbb_broadcast.stop_outcome,
                         "STOPPED_BEFORE_SEQUENCE_START")


if __name__ == "__main__":
    unittest.main()
