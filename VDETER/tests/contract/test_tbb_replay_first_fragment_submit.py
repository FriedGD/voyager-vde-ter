"""TBB replay 수락 전이에서 첫 fragment를 제출한다 (§6.6).

`F`는 첫 fragment가 최소 TX lead를 만족하는 **가장 이른** frame이므로 그 slot은 검색 하한
`now + lead` 바로 뒤에 놓일 수 있다. 제출을 다음 MAC pump로 미루면 그 사이에
`slot_start - now`가 lead 아래로 내려가 구조적으로 `TX_LEAD_DEADLINE_MISSED`가 된다 —
실물 REPLAY_A가 그 경우였다(수락 시 여유 57 ms 미만, 첫 fragment 실패·제출 0건).

Type 0 공격·인증의 bounded sequence 수락은 이미 같은 전이에서 제출한다. 이 시험은 TBB replay도
그 규율을 쓰는지, 그러면서 frame 고정·단일 in-flight·성공 terminal 기반 진행·retry 금지·
`ARMED_HORIZON_WAIT`·fail-closed가 모두 그대로인지 고정한다.

production `MacCoordinator`·`Stage4Mac` facade·launcher action과 기존 MASS-B fixture
(`test_tbb_replay_massb_replay_a._Fixture`, production lead 450 ms)를 그대로 쓴다.
"""

from __future__ import annotations

import unittest
from unittest import mock

from tests.contract.test_tbb_replay_massb_replay_a import _Fixture, launcher
from tests.support.stage4 import drive_stage4_group
from vdeter.b210_system.control_plane.scenario_tbb import ScenarioTbbError
from vdeter.b210_system.scenarios import tbb_replay_profile as profile
from vdeter.common.events import InternalEventType
from vdeter.mac.access import enumerate_function_slots
from vdeter.mac.resources import SlotFunction
from vdeter.mac.tdma import FRAME_NANOSECONDS, frame_ordinal_at_nanoseconds

#: launcher 실시간 pump 주기 (`endpoint_launcher` `_pump_stop.wait(0.05)`).
PUMP_PERIOD_NANOSECONDS = 50_000_000

#: 기존 harness drive 보폭.
STEP_NANOSECONDS = 160_000_000


def _next_bbsc_slot_start(coordinator, *, after_nanoseconds: int) -> int:
    slots = enumerate_function_slots(
        slot_map=coordinator.active_slot_map(coordinator.state),
        function=SlotFunction.BBSC,
        physical_channel=coordinator._profile.upper_channel,
        from_utc_nanoseconds=after_nanoseconds,
        until_utc_nanoseconds=after_nanoseconds + 8 * FRAME_NANOSECONDS,
        transmit=True,
    )
    if not slots:
        raise AssertionError("BBSC slot을 찾을 수 없다")
    return slots[0].start_nanoseconds


def _position_clock(fixture, margin_nanoseconds: int) -> int:
    """다음 BBSC slot이 `now + lead + margin`에 오도록 시계를 맞추고 그 slot 시각을 돌려준다.

    시계를 한 번에 뛰지 않는다 — 기존 drive 보폭으로 진행한 뒤 마지막 한 보폭만 부분
    전진한다. 큰 도약은 frame window 계획을 한 cycle에 몰아 production과 다른 경로를 탄다.
    """

    coordinator = fixture.coordinator
    lead = coordinator._profile.transmit_lead_nanoseconds
    now = coordinator._now_utc_nanoseconds()
    target = _next_bbsc_slot_start(
        coordinator, after_nanoseconds=now + lead + 2 * FRAME_NANOSECONDS)
    arrive_at = target - lead - margin_nanoseconds
    while arrive_at - coordinator._now_utc_nanoseconds() >= STEP_NANOSECONDS:
        drive_stage4_group(fixture.clock, fixture.endpoints, 1,
                           step_nanoseconds=STEP_NANOSECONDS)
    remainder = arrive_at - coordinator._now_utc_nanoseconds()
    if remainder:
        fixture.clock.advance(remainder)
    assert coordinator._now_utc_nanoseconds() == arrive_at
    return target


class FirstFragmentSubmittedOnAcceptTest(unittest.TestCase):
    """수락 전이에서 첫 fragment가 정확히 한 번 제출된다."""

    def test_margin_below_one_pump_period_still_transmits(self):
        """수정 전 실패 조건: lead 초과 여유 30 ms + 다음 pump까지 50 ms 경과."""

        fixture = _Fixture(self)
        self.assertEqual(
            450_000_000, fixture.coordinator._profile.transmit_lead_nanoseconds)
        target = _position_clock(fixture, 30_000_000)
        before = list(fixture.scheduled_packet_ids())
        response = fixture.accept("REPLAY_A")

        self.assertEqual(frame_ordinal_at_nanoseconds(target),
                         response["base_frame"])
        # 수락 전이에서 이미 제출됐다 — `PLANNED`로 남지 않는다.
        self.assertEqual("IN_FLIGHT", response["initial_state"])
        sequence = fixture.coordinator.scenario_tx_sequence()
        self.assertEqual(0, sequence.in_flight_index)
        self.assertEqual("IN_FLIGHT", sequence.fragments[0].state)

        # 그 뒤 pump 한 주기가 지나도 lead 실패가 나지 않는다.
        drive_stage4_group(fixture.clock, fixture.endpoints, 1,
                           step_nanoseconds=PUMP_PERIOD_NANOSECONDS)
        sequence = fixture.coordinator.scenario_tx_sequence()
        self.assertIsNone(sequence.outcome)
        self.assertIsNone(sequence.failure_reason)

        sequence = fixture.run_to_outcome(self)
        self.assertEqual("SEQUENCE_TX_COMPLETED", sequence.outcome)
        self.assertEqual(["TERMINAL"] * 4,
                         [item.state for item in sequence.fragments])

    def test_first_fragment_is_dispatched_exactly_once(self):
        """다음 MAC cycle이 첫 fragment를 다시 제출하지 않는다."""

        fixture = _Fixture(self)
        _position_clock(fixture, 30_000_000)
        before = list(fixture.scheduled_packet_ids())
        response = fixture.accept("REPLAY_A")
        first_packet = response["fragment_plan"][0]["packet_id"]
        sequence = fixture.coordinator.scenario_tx_sequence()
        self.assertEqual(0, sequence.in_flight_index)
        # terminal 전에 MAC cycle을 여러 번 돌려도 제출은 하나뿐이다.
        for _ in range(3):
            drive_stage4_group(fixture.clock, fixture.endpoints, 1,
                               step_nanoseconds=PUMP_PERIOD_NANOSECONDS)
            sequence = fixture.coordinator.scenario_tx_sequence()
            self.assertIsNone(sequence.outcome)
            self.assertEqual(0, sequence.in_flight_index)
        self.assertEqual(
            1, len([value for value in fixture.scheduled_packet_ids()
                    if value == first_packet]))
        self.assertEqual(
            1, len([value for value in fixture.scheduled_packet_ids()
                    if value not in before]))

    def test_following_fragments_wait_for_the_previous_success_terminal(self):
        """다음 조각은 이전 조각의 성공 terminal 뒤에만 제출된다."""

        fixture = _Fixture(self)
        _position_clock(fixture, 30_000_000)
        before = list(fixture.scheduled_packet_ids())
        fixture.accept("REPLAY_A")
        seen = []
        for _ in range(400):
            sequence = fixture.coordinator.scenario_tx_sequence()
            new = [value for value in fixture.scheduled_packet_ids()
                   if value not in before]
            terminal = sum(1 for item in sequence.fragments
                           if item.state == "TERMINAL")
            seen.append((terminal, len(new)))
            # 제출 수는 성공 terminal 수 + 진행 중 하나를 넘지 않는다.
            self.assertLessEqual(len(new), terminal + 1)
            self.assertLessEqual(
                len([item for item in sequence.fragments
                     if item.state == "IN_FLIGHT"]), 1)
            if sequence.outcome is not None:
                break
            fixture.drive(1)
        sequence = fixture.coordinator.scenario_tx_sequence()
        self.assertEqual("SEQUENCE_TX_COMPLETED", sequence.outcome)
        self.assertEqual(4, len([value for value in fixture.scheduled_packet_ids()
                                 if value not in before]))
        self.assertIn((4, 4), seen)
        frames = [item.frame_ordinal for item in sequence.fragments]
        self.assertEqual([frames[0] + offset for offset in range(4)], frames)

    def test_first_fragment_outside_horizon_waits_then_transmits(self):
        """horizon 밖 첫 조각은 기존 `ARMED_HORIZON_WAIT`로 남고 wakeup이 제출한다."""

        fixture = _Fixture(self)
        coordinator = fixture.coordinator
        horizon = coordinator._profile.schedule_horizon_nanoseconds
        # 여유를 horizon보다 크게 둔다 — 수락 전이에서는 제출하지 않아야 한다.
        target = _position_clock(fixture, horizon + 200_000_000)
        before = list(fixture.scheduled_packet_ids())
        response = fixture.accept("REPLAY_A")
        self.assertEqual(frame_ordinal_at_nanoseconds(target),
                         response["base_frame"])
        self.assertEqual("ARMED_HORIZON_WAIT", response["initial_state"])
        self.assertIsNone(fixture.coordinator.scenario_tx_sequence().in_flight_index)
        self.assertEqual([], [value for value in fixture.scheduled_packet_ids()
                              if value not in before])
        sequence = fixture.run_to_outcome(self)
        self.assertEqual("SEQUENCE_TX_COMPLETED", sequence.outcome)
        self.assertEqual(4, len([value for value in fixture.scheduled_packet_ids()
                                 if value not in before]))


class AcceptFailClosedTest(unittest.TestCase):
    """계획·제출 단계 실패는 fragment 0건으로 거부된다."""

    def test_real_lead_shortage_at_submission_is_refused(self):
        """계획은 통과하되 제출 직전 lead가 부족하면 수락 자체를 거부하고 제출은 0건이다."""

        fixture = _Fixture(self)
        coordinator = fixture.coordinator
        _position_clock(fixture, 30_000_000)
        before = list(fixture.scheduled_packet_ids())
        original = type(coordinator)._now_utc_nanoseconds
        calls = []

        def shifted(self):
            value = original(self)
            calls.append(value)
            # 첫 읽기(계획)는 실제 시각, 그 뒤(제출 직전 검사)는 200 ms 흐른 시각.
            # launcher deadline 읽기·계획 읽기는 실제 시각, 제출 직전 검사만 200 ms 뒤.
            return value if len(calls) <= 2 else value + 200_000_000

        with mock.patch.object(type(coordinator), "_now_utc_nanoseconds", shifted):
            with self.assertRaises(ScenarioTbbError) as caught:
                fixture.accept("REPLAY_A")
        self.assertEqual("TX_LEAD_DEADLINE_MISSED", caught.exception.reason_code)
        self.assertIsNone(coordinator.scenario_tx_sequence())
        drive_stage4_group(fixture.clock, fixture.endpoints, 1,
                           step_nanoseconds=PUMP_PERIOD_NANOSECONDS)
        self.assertEqual([], [value for value in fixture.scheduled_packet_ids()
                              if value not in before])

    def test_context_drift_before_accept_is_refused(self):
        """고정할 clock generation이 없으면 수락하지 않는다 (기존 fail-closed)."""

        fixture = _Fixture(self, generation_source=lambda: None)
        _position_clock(fixture, 30_000_000)
        before = list(fixture.scheduled_packet_ids())
        with self.assertRaises(ScenarioTbbError) as caught:
            fixture.accept("REPLAY_A")
        self.assertEqual("TX_CLOCK_GENERATION_UNAVAILABLE",
                         caught.exception.reason_code)
        self.assertIsNone(fixture.coordinator.scenario_tx_sequence())
        drive_stage4_group(fixture.clock, fixture.endpoints, 1,
                           step_nanoseconds=PUMP_PERIOD_NANOSECONDS)
        self.assertEqual([], [value for value in fixture.scheduled_packet_ids()
                              if value not in before])

    def test_batch_rejection_leaves_no_state_and_no_reservation(self):
        """batch가 거부되면 상태·pending·예약이 모두 남지 않는다."""

        fixture = _Fixture(self)
        _position_clock(fixture, 30_000_000)
        before = list(fixture.scheduled_packet_ids())
        mac = fixture.mass_b.stage4.mac
        sink = mac._sink

        class _RejectingSink:
            def __init__(self, inner):
                self.inner = inner
                self.submits = 0

            def submit(self, batch):
                self.submits += 1
                from vdeter.common.errors import ErrorCategory, ErrorCode, Layer
                from vdeter.common.results import internal_error
                return internal_error(Layer.MAC, ErrorCode.MAC_RESOURCE_UNAVAILABLE,
                                      ErrorCategory.RESOURCE, "시험용 batch 거부")

            def abort(self, reservation):
                raise AssertionError("submit이 거부되면 abort를 부르지 않는다")

            def publish(self, reservation):
                raise AssertionError("submit이 거부되면 publish를 부르지 않는다")

        rejecting = _RejectingSink(sink)
        mac._sink = rejecting
        try:
            with self.assertRaises(ScenarioTbbError):
                fixture.accept("REPLAY_A")
        finally:
            mac._sink = sink
        self.assertEqual(1, rejecting.submits)
        self.assertIsNone(fixture.coordinator.scenario_tx_sequence())
        drive_stage4_group(fixture.clock, fixture.endpoints, 1,
                           step_nanoseconds=PUMP_PERIOD_NANOSECONDS)
        self.assertEqual([], [value for value in fixture.scheduled_packet_ids()
                              if value not in before])

    def test_failure_after_first_terminal_stops_the_rest(self):
        """첫 조각 뒤 context가 바뀌면 남은 조각은 제출되지 않는다 (기존 규약)."""

        fixture = _Fixture(self)
        _position_clock(fixture, 30_000_000)
        before = list(fixture.scheduled_packet_ids())
        fixture.accept("REPLAY_A")
        # 첫 조각 terminal까지 진행한 뒤 고정 context를 깬다.
        for _ in range(400):
            sequence = fixture.coordinator.scenario_tx_sequence()
            if sequence.fragments[0].state == "TERMINAL":
                break
            fixture.drive(1)
        self.assertEqual("TERMINAL",
                         fixture.coordinator.scenario_tx_sequence().fragments[0].state)
        with fixture.mass_b.stage4.lock:
            state = fixture.coordinator.state
            fixture.coordinator._repository.commit(state.evolve(active_tbb=None))
        sequence = fixture.run_to_outcome(self)
        self.assertEqual("PARTIAL_TX_FAILED", sequence.outcome)
        self.assertEqual("TX_SCHEDULER_CONTEXT_CHANGED", sequence.failure_reason)
        self.assertEqual(1, len([value for value in fixture.scheduled_packet_ids()
                                 if value not in before]))


class UnchangedContractTest(unittest.TestCase):
    """corpus bytes·digest·route·frame 간격과 다른 송신 경로는 불변이다."""

    def test_accepted_sequence_matches_the_frozen_corpus(self):
        fixture = _Fixture(self)
        _position_clock(fixture, 30_000_000)
        loaded = fixture.corpus("A")
        response = fixture.accept("REPLAY_A")
        self.assertEqual(loaded["sequence_sha256"], response["sequence_sha256"])
        self.assertEqual(4, response["fragment_count"])
        declared = profile.corpus_entry(fixture.manifest, "A")
        self.assertEqual([item["sha256"] for item in declared["fragments"]],
                         [item["packet_sha256"] for item in response["fragment_plan"]])
        self.assertEqual(["20", "21-1", "21-2", "22"],
                         [item["fragment_index"] for item in response["fragment_plan"]])
        frames = [item["frame"] for item in response["fragment_plan"]]
        self.assertEqual([frames[0] + offset for offset in range(4)], frames)
        for item in response["fragment_plan"]:
            self.assertEqual([[1, "C6"]], item["child_paths"])
            self.assertEqual("MASS-B", item["physical_source_endpoint"])
            self.assertEqual("MASS-A", item["physical_destination_endpoint"])
            self.assertEqual(222222222, item["wire_source_station_id"])

    def test_encoded_packets_land_on_the_fixed_frames(self):
        fixture = _Fixture(self)
        _position_clock(fixture, 30_000_000)
        response = fixture.accept("REPLAY_A")
        sequence = fixture.run_to_outcome(self)
        self.assertEqual("SEQUENCE_TX_COMPLETED", sequence.outcome)
        encoded = fixture.encoded_frames()
        for item in response["fragment_plan"]:
            self.assertEqual(item["frame"], encoded[item["packet_id"]])

    def test_other_bounded_sequence_accepts_are_untouched(self):
        """Type 0 공격·인증 수락은 여전히 facade의 같은 원자 순서를 쓴다."""

        import inspect

        from vdeter.mac.interface import Stage4Mac

        for name in ("accept_scenario_tx_sequence", "accept_scenario_type0_tx",
                     "accept_type0_auth_tx"):
            source = inspect.getsource(getattr(Stage4Mac, name))
            self.assertIn("with self._lock:", source)
            self.assertIn("self._apply(plan)", source)


if __name__ == "__main__":
    unittest.main()
