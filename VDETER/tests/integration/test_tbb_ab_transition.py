"""A→B TBB 전환 종단 시험 (`TBB-C20`~`TBB-C28`, `TBB-C55`~`TBB-C57b`, `DEC-07`).

ROC 쪽은 **실제 방송 경로**로 본다: 세 endpoint software radio group을 돌려 ROC가 A를
fragment 단위로 내보내고, 기준점 + offset 이후 첫 sequence 경계에서 B로 갈아타는지.

MASS 쪽은 MAC 경계(`_apply_verified_tbb`)로 넣는다. 이 software harness에서는 fragment →
조립 → 서명 검증까지의 수신 경로가 완결되지 않기 때문이다(동결 기준선의 TC-MAC-004도
같은 경계를 쓴다). 그 구간은 실물 RF 검증의 몫이며, 여기서 증명했다고 말하지 않는다.

계측이 아니다 — 시험이 MAC 내부 상태를 직접 단언할 뿐, production에 관측용 표면을
만들지 않는다.
"""

from __future__ import annotations

import unittest
from dataclasses import replace

from tests.support.stage4 import (
    ROC_STATION_ID,
    build_stage4_software_group,
    drive_stage4_group,
)
from vdeter.common.contracts.message import VerifiedTbb
from vdeter.common.contracts.service import ServiceStartRequest
from vdeter.common.identifiers import DeterministicIdSource
from vdeter.mac.models import TbbSelectionPolicy
from vdeter.mac.tbb import build_allowlist_tbb_profile

FRAME_NS = 2_400_000_000
#: `drive_stage4_group`의 한 걸음 = 160 ms. 2 frame(4.8 s) offset이면 교체는 ~55 걸음이다.
STEPS_PAST_SWITCH = 90


class _AbHarness:
    """A/B 전환 하버스. 시험 클래스 둘이 공유한다(상속으로 부모 시험이
    재실행되지 않도록 `unittest.TestCase`를 상속하지 않는다)."""

    def _group(self, *, policy=TbbSelectionPolicy.START_TIME, offset_frames=2):
        clock, endpoints = build_stage4_software_group(with_type0=True)
        roc = next(
            endpoint
            for endpoint in endpoints
            if endpoint.dependencies.configuration.endpoint.station_id == ROC_STATION_ID
        )
        masses = [endpoint for endpoint in endpoints if endpoint is not roc]

        deployment = roc.stage4.mac.coordinator.deployment
        fixture = deployment.tbb_fixture
        # `TBB-C66`: A와 B **둘 다** workload 시작 전에 이미 유효해야 한다. run 준비
        # 계획(`tools/tbb_allowlist_plan.py`)과 같은 모양으로, B가 A보다 늦되 둘 다 과거다.
        profile_a = build_allowlist_tbb_profile(
            deployment,
            bulletin_board_version=1,
            start_time=fixture.start_time - 600,
            wideband=False,
        )
        profile_b = build_allowlist_tbb_profile(
            deployment,
            bulletin_board_version=2,
            start_time=fixture.start_time,
            wideband=False,
        )
        self.assertNotEqual(
            profile_a.canonical_tbb_fingerprint, profile_b.canonical_tbb_fingerprint
        )

        for endpoint in endpoints:
            coordinator = endpoint.stage4.mac.coordinator
            coordinator._profile = replace(
                coordinator.profile,
                canonical_tbb=profile_a,
                tbb_allowlist_profiles=(profile_a, profile_b),
                tbb_selection_policy=policy,
                tbb_broadcast_switch_offset_nanoseconds=(
                    offset_frames * FRAME_NS if endpoint is roc else 0
                ),
            )
        self.ids = DeterministicIdSource(9001)
        self.clock = clock
        return clock, endpoints, roc, masses, profile_a, profile_b

    def _start(self, endpoints):
        for endpoint in endpoints:
            configuration = endpoint.dependencies.configuration.endpoint
            started = endpoint.start(
                ServiceStartRequest(
                    local_station_id=configuration.station_id,
                    role=configuration.role,
                )
            )
            self.assertTrue(started.is_ok, getattr(started, "error", None))
            ready = endpoint.stage4.mac.begin_running()
            self.assertTrue(ready.is_ok, getattr(ready, "error", None))
            endpoint.stage4.pump()

    def _receive(self, endpoint, profile):
        """ROC가 방송 중인 그 board를 MASS의 MAC 경계로 넣는다."""

        coordinator = endpoint.stage4.mac.coordinator
        verified = VerifiedTbb(
            source_id=profile.source_id,
            control_station_id=profile.control_station_id,
            service_capability=profile.service_capability,
            bulletin_board_version=profile.bulletin_board_version,
            bulletin_board=profile.bulletin_board,
            certificate_fingerprint=profile.expected_certificate_fingerprint,
            authentication_sequence=bytes(64),
            fragment_count=1,
            packet_ids=(self.ids.new_packet_id(),),
            received_at=self.clock.now_utc(),
        )
        next_state, error = coordinator._apply_verified_tbb(
            coordinator.state, verified, "tbb-ab-transition", []
        )
        self.assertIsNone(error, error)
        coordinator._repository.commit(next_state)
        return next_state

    def _held(self, endpoint):
        return {
            candidate.fingerprint
            for candidate in endpoint.stage4.mac.state.tbb_candidates
        }

    def _broadcast_fingerprint(self, roc):
        coordinator = roc.stage4.mac.coordinator
        return coordinator.broadcast_profile(
            coordinator.state
        ).canonical_tbb_fingerprint


class AbTransitionTest(_AbHarness, unittest.TestCase):
    # --- ROC: 실제 방송 전환 ---

    def test_roc_broadcast_switches_once_at_a_sequence_boundary(self):
        clock, endpoints, roc, _masses, profile_a, profile_b = self._group()
        self._start(endpoints)

        # A를 방송하고 스스로 A를 적용한다.
        self.assertEqual(profile_a.canonical_tbb_fingerprint, self._broadcast_fingerprint(roc))
        self.assertEqual(
            profile_a.canonical_tbb_fingerprint,
            roc.stage4.mac.state.active_tbb.fingerprint,
        )

        self.assertTrue(roc.stage4.mac.coordinator.accept_workload_reference())
        switch_at = roc.stage4.mac.state.tbb_broadcast.switch_at_nanoseconds
        self.assertIsNotNone(switch_at)
        drive_stage4_group(clock, endpoints, STEPS_PAST_SWITCH)
        self.assertGreater(clock.now_utc().total_nanoseconds(), switch_at)

        broadcast = roc.stage4.mac.state.tbb_broadcast
        self.assertTrue(broadcast.switch_done, "A→B 교체가 일어나지 않았다")
        self.assertEqual(1, broadcast.profile_index)
        self.assertEqual(profile_b.canonical_tbb_fingerprint, self._broadcast_fingerprint(roc))
        # `R-09`: ROC의 자기 활성 TBB가 방송 profile을 따라간다.
        self.assertEqual(
            profile_b.canonical_tbb_fingerprint,
            roc.stage4.mac.state.active_tbb.fingerprint,
        )

    def test_only_one_transition_happens_per_session(self):
        """`DEC-07`: 같은 세션에서 A↔B를 반복하지 않는다."""

        clock, endpoints, roc, _masses, _a, profile_b = self._group()
        self._start(endpoints)
        self.assertTrue(roc.stage4.mac.coordinator.accept_workload_reference())
        drive_stage4_group(clock, endpoints, STEPS_PAST_SWITCH)
        self.assertTrue(roc.stage4.mac.state.tbb_broadcast.switch_done)

        self.assertFalse(roc.stage4.mac.coordinator.accept_workload_reference())
        drive_stage4_group(clock, endpoints, 150)
        self.assertEqual(1, roc.stage4.mac.state.tbb_broadcast.profile_index)
        self.assertEqual(profile_b.canonical_tbb_fingerprint, self._broadcast_fingerprint(roc))

    def test_without_a_switch_plan_the_broadcast_stays_on_a(self):
        """기존 단일 fixture 배치와 동치인가 — 회귀 방지."""

        clock, endpoints, roc, _masses, profile_a, _b = self._group(offset_frames=0)
        self._start(endpoints)
        self.assertFalse(roc.stage4.mac.coordinator.accept_workload_reference())
        drive_stage4_group(clock, endpoints, STEPS_PAST_SWITCH)

        self.assertFalse(roc.stage4.mac.state.tbb_broadcast.switch_done)
        self.assertEqual(0, roc.stage4.mac.state.tbb_broadcast.profile_index)
        self.assertEqual(profile_a.canonical_tbb_fingerprint, self._broadcast_fingerprint(roc))
        self.assertEqual(
            profile_a.canonical_tbb_fingerprint,
            roc.stage4.mac.state.active_tbb.fingerprint,
        )

    def test_broadcast_keeps_cycling_fragments_across_the_switch(self):
        """교체가 방송 순환을 멈추지 않는다 — B sequence가 계속 나가야 한다."""

        clock, endpoints, roc, _masses, _a, profile_b = self._group()
        self._start(endpoints)
        self.assertTrue(roc.stage4.mac.coordinator.accept_workload_reference())
        drive_stage4_group(clock, endpoints, STEPS_PAST_SWITCH)
        self.assertTrue(roc.stage4.mac.state.tbb_broadcast.switch_done)

        seen = set()
        for _ in range(60):
            drive_stage4_group(clock, endpoints, 5)
            seen.add(roc.stage4.mac.state.tbb_broadcast.next_fragment_index)
        self.assertGreater(len(seen), 1, "교체 뒤 fragment 순환이 멈췄다")
        self.assertEqual(profile_b.canonical_tbb_fingerprint, self._broadcast_fingerprint(roc))

    # --- MASS: 두 version 보관과 선택 ---

    def test_mass_holds_both_versions_and_selects_by_start_time(self):
        clock, endpoints, roc, masses, profile_a, profile_b = self._group()
        self._start(endpoints)

        for mass in masses:
            self._receive(mass, profile_a)
            self.assertEqual(
                profile_a.canonical_tbb_fingerprint,
                mass.stage4.mac.state.active_tbb.fingerprint,
            )

        self.assertTrue(roc.stage4.mac.coordinator.accept_workload_reference())
        drive_stage4_group(clock, endpoints, STEPS_PAST_SWITCH)
        self.assertTrue(roc.stage4.mac.state.tbb_broadcast.switch_done)

        for mass in masses:
            self._receive(mass, profile_b)
            held = self._held(mass)
            self.assertIn(profile_a.canonical_tbb_fingerprint, held)
            self.assertIn(profile_b.canonical_tbb_fingerprint, held)
            self.assertEqual(
                profile_b.canonical_tbb_fingerprint,
                mass.stage4.mac.state.active_tbb.fingerprint,
            )

    def test_replaying_a_after_b_does_not_roll_the_active_back(self):
        """공격 관측: `start_time` 정책에서 A replay는 B를 되돌리지 못한다."""

        clock, endpoints, roc, masses, profile_a, profile_b = self._group()
        self._start(endpoints)
        for mass in masses:
            self._receive(mass, profile_a)
        self.assertTrue(roc.stage4.mac.coordinator.accept_workload_reference())
        drive_stage4_group(clock, endpoints, STEPS_PAST_SWITCH)
        for mass in masses:
            self._receive(mass, profile_b)

        # 뒤늦은 A replay.
        for mass in masses:
            self._receive(mass, profile_a)
            self.assertEqual(
                profile_b.canonical_tbb_fingerprint,
                mass.stage4.mac.state.active_tbb.fingerprint,
                "A replay가 활성 TBB를 되돌렸다",
            )

    def test_received_at_policy_lets_a_replay_win(self):
        """같은 전송, 다른 정책 — `received_at`에서는 뒤늦은 A replay가 활성이 된다.

        이것은 **취약점 관측**이지 정상 제품 동작이 아니다. 두 정책이 같은 답을 내면
        정의가 뒤바뀐 것이므로 여기서 잡힌다.
        """

        clock, endpoints, roc, masses, profile_a, profile_b = self._group(
            policy=TbbSelectionPolicy.RECEIVED_AT
        )
        self._start(endpoints)
        for mass in masses:
            self._receive(mass, profile_a)
        self.assertTrue(roc.stage4.mac.coordinator.accept_workload_reference())
        drive_stage4_group(clock, endpoints, STEPS_PAST_SWITCH)
        for mass in masses:
            self._receive(mass, profile_b)
            self.assertEqual(
                profile_b.canonical_tbb_fingerprint,
                mass.stage4.mac.state.active_tbb.fingerprint,
            )

        drive_stage4_group(clock, endpoints, 10)
        for mass in masses:
            self._receive(mass, profile_a)
            self.assertEqual(
                profile_a.canonical_tbb_fingerprint,
                mass.stage4.mac.state.active_tbb.fingerprint,
            )

    def test_transition_does_not_reset_the_data_plane(self):
        """`TBB-C56`: 전환은 Type 0 lease와 LC 할당을 초기화하지 않는다."""

        clock, endpoints, roc, masses, _a, profile_b = self._group()
        self._start(endpoints)
        drive_stage4_group(clock, endpoints, 60)
        self.assertIsNotNone(
            roc.stage4.mac.state.type0_lease, "전환 전에 Type 0 lease가 있어야 한다"
        )
        before = {
            id(endpoint): (
                endpoint.stage4.mac.state.type0_lease is not None,
                endpoint.stage4.mac.state.lc_allocations,
            )
            for endpoint in endpoints
        }

        self.assertTrue(roc.stage4.mac.coordinator.accept_workload_reference())
        drive_stage4_group(clock, endpoints, STEPS_PAST_SWITCH)
        self.assertTrue(roc.stage4.mac.state.tbb_broadcast.switch_done)
        for mass in masses:
            self._receive(mass, profile_b)

        for endpoint in endpoints:
            had_lease, allocations = before[id(endpoint)]
            state = endpoint.stage4.mac.state
            if had_lease:
                self.assertIsNotNone(state.type0_lease, "전환이 Type 0 lease를 해제했다")
            self.assertEqual(
                allocations, state.lc_allocations, "전환이 LC 할당을 초기화했다"
            )


class ScenarioRelativeArmTest(_AbHarness, unittest.TestCase):
    """**명시 timestamp**로 arm한 뒤 교체가 실제로 일어나는가 (v1.5 `TBB-C57c`).

    기존 시험들은 `accept_workload_reference()`를 **인자 없이** 부른다(호출 시각 기준).
    v1.5의 seam은 controller가 준 canonical `scenarios_begin_utc_ns`를 **명시로** 넘긴다.
    그 조합 — 과거 시각으로 arm한 뒤의 교체 — 이 여기서 처음 검증된다.

    실물에서 이것이 깨지면 A만 계속 방송되고 PoC는 `B_NOT_OBSERVED`로 끝난다.
    """

    #: §10.5c 채택값. scenario 시작 기준 5 frame.
    OFFSET_FRAMES = 5
    #: 한 걸음 160 ms. offset 5 frame(12.0 s = 75 걸음) + 경계 대기 최대 1 cycle
    #: (9.6 s = 60 걸음) + 여유. 기존 `STEPS_PAST_SWITCH`(90)는 2 frame 기준이라 모자란다.
    STEPS = 170

    def _armed_group(self, *, skew_ns=0, policy=TbbSelectionPolicy.START_TIME):
        clock, endpoints, roc, masses, profile_a, profile_b = self._group(
            offset_frames=self.OFFSET_FRAMES, policy=policy)
        self._start(endpoints)
        coordinator = roc.stage4.mac.coordinator
        # controller가 찍은 scenario 시작 시각. 전달 지연만큼 **과거**다.
        scenario_begin = coordinator._now_utc_nanoseconds() - skew_ns
        self.assertTrue(coordinator.accept_workload_reference(scenario_begin))
        return clock, endpoints, roc, masses, profile_a, profile_b, scenario_begin

    def test_an_explicit_past_reference_still_switches(self):
        (clock, endpoints, roc, _masses, _a, profile_b,
         scenario_begin) = self._armed_group(skew_ns=FRAME_NS)
        switch_at = roc.stage4.mac.state.tbb_broadcast.switch_at_nanoseconds
        self.assertEqual(scenario_begin + self.OFFSET_FRAMES * FRAME_NS, switch_at,
                         "명시 timestamp가 기준점으로 쓰이지 않았다")
        drive_stage4_group(clock, endpoints, self.STEPS)
        broadcast = roc.stage4.mac.state.tbb_broadcast
        self.assertTrue(broadcast.switch_done, "명시 timestamp로 arm했는데 교체가 없다")
        self.assertEqual(profile_b.canonical_tbb_fingerprint,
                         self._broadcast_fingerprint(roc))

    def test_the_switch_is_not_earlier_than_the_reference_plus_offset(self):
        """교체가 기준점+offset **이전**으로 당겨지지 않는다."""

        (clock, endpoints, roc, _masses, _a, _b,
         scenario_begin) = self._armed_group()
        target = scenario_begin + self.OFFSET_FRAMES * FRAME_NS
        drive_stage4_group(clock, endpoints, self.STEPS)
        self.assertTrue(roc.stage4.mac.state.tbb_broadcast.switch_done)
        self.assertGreaterEqual(clock.now_utc().total_nanoseconds(), target)

    def test_the_switch_still_lands_on_a_sequence_boundary(self):
        """`TBB-C27`: 명시 timestamp로 arm해도 sequence 경계 규칙은 그대로다."""

        (clock, endpoints, roc, _masses, _a, _b, _begin) = self._armed_group()
        drive_stage4_group(clock, endpoints, self.STEPS)
        broadcast = roc.stage4.mac.state.tbb_broadcast
        self.assertTrue(broadcast.switch_done)
        self.assertEqual(1, broadcast.profile_index)

    def test_a_delivery_skew_shifts_the_switch_by_exactly_that_much(self):
        """전달 지연은 기준점을 **그만큼만** 앞당긴다 — 누적되지 않는다."""

        switch_times = {}
        for skew_ns in (0, FRAME_NS // 2, FRAME_NS):
            with self.subTest(skew_ns=skew_ns):
                (_clock, _endpoints, roc, _masses, _a, _b,
                 begin) = self._armed_group(skew_ns=skew_ns)
                switch_at = roc.stage4.mac.state.tbb_broadcast.switch_at_nanoseconds
                switch_times[skew_ns] = switch_at - begin
        self.assertEqual({self.OFFSET_FRAMES * FRAME_NS}, set(switch_times.values()),
                         "기준점 대비 offset이 전달 지연에 따라 달라진다")

    def test_masses_observe_b_after_the_switch(self):
        """교체 뒤 MASS가 B를 받아 보유한다 — PoC가 관측할 대상이 실제로 방송된다."""

        (clock, endpoints, roc, masses, profile_a,
         profile_b, _begin) = self._armed_group()
        for mass in masses:
            self._receive(mass, profile_a)
        drive_stage4_group(clock, endpoints, self.STEPS)
        self.assertEqual(profile_b.canonical_tbb_fingerprint,
                         self._broadcast_fingerprint(roc))
        for mass in masses:
            self._receive(mass, profile_b)
            held = {entry.fingerprint for entry in mass.stage4.mac.state.tbb_candidates}
            self.assertIn(profile_b.canonical_tbb_fingerprint, held,
                          "교체 뒤 MASS가 B를 보유하지 않는다")


    def test_the_arm_is_independent_of_the_selection_policy(self):
        """**arm 2 구성 확인**: `received_at`에서도 arm·교체가 동일하다.

        선택 정책은 **MASS의 선택**을 바꾸지 셋 ROC의 **방송 교체**를 바꾸지 않는다.
        두 arm이 같은 시간표 위에서 돌아야 정책 비교가 성립하므로 여기서 못박는다.
        """

        results = {}
        for policy in (TbbSelectionPolicy.START_TIME, TbbSelectionPolicy.RECEIVED_AT):
            with self.subTest(policy=policy.value):
                (clock, endpoints, roc, _masses, _a, profile_b,
                 begin) = self._armed_group(policy=policy)
                switch_at = roc.stage4.mac.state.tbb_broadcast.switch_at_nanoseconds
                results[policy.value] = switch_at - begin
                drive_stage4_group(clock, endpoints, self.STEPS)
                broadcast = roc.stage4.mac.state.tbb_broadcast
                self.assertTrue(broadcast.switch_done,
                                f"{policy.value}에서 교체가 일어나지 않았다")
                self.assertEqual(profile_b.canonical_tbb_fingerprint,
                                 self._broadcast_fingerprint(roc))
        self.assertEqual({self.OFFSET_FRAMES * FRAME_NS}, set(results.values()),
                         f"정책에 따라 교체 시각이 달라진다: {results}")

    def test_both_policies_hold_both_versions_after_the_switch(self):
        """두 정책 모두에서 MASS가 A와 B를 **둘 다 보유**한다 — 선택만 달라진다."""

        for policy in (TbbSelectionPolicy.START_TIME, TbbSelectionPolicy.RECEIVED_AT):
            with self.subTest(policy=policy.value):
                (clock, endpoints, _roc, masses, profile_a,
                 profile_b, _begin) = self._armed_group(policy=policy)
                for mass in masses:
                    self._receive(mass, profile_a)
                drive_stage4_group(clock, endpoints, self.STEPS)
                for mass in masses:
                    self._receive(mass, profile_b)
                    held = {entry.fingerprint
                            for entry in mass.stage4.mac.state.tbb_candidates}
                    self.assertIn(profile_a.canonical_tbb_fingerprint, held)
                    self.assertIn(profile_b.canonical_tbb_fingerprint, held)


class SwitchLatencyCharacterizationTest(_AbHarness, unittest.TestCase):
    """**characterization** — 교체 이후 구간의 현재 동작을 있는 그대로 기록한다.

    판정 시험이 아니다. 여기서 고정하는 값은 "이렇게 되어야 한다"가 아니라 "현재
    이렇다"이며, 바뀌면 시간표(`§16.11`)를 재산출하라는 신호로 쓴다.

    `_next_bbsc_transmit`은 교체가 성립하면 그 기회에 송신하지 않고 B의 encode를 먼저
    요청한다. 초안은 이 encode 왕복이 **시간표 모델의 누락 항**이라고 적었으나
    **측정으로 기각됐다**: stage7 하버스에서 경계 이후 합계가 9.60 s로 모델
    `SPAN + FRAME`(7.2 + 2.4)과 정확히 같다. encode 왕복 1.60 s는 실재하지만 그 안에
    흡수된다.

    실물과 소프트웨어의 남은 불일치(≥ 15.4 s)는 미해결이다(명세 §16.11c).
    """

    def _measure(self, offset_frames=2, steps=400):
        clock, endpoints, roc, _m, _a, _b = self._group(offset_frames=offset_frames)
        self._start(endpoints)
        self.assertTrue(roc.stage4.mac.coordinator.accept_workload_reference())
        switch_at = roc.stage4.mac.state.tbb_broadcast.switch_at_nanoseconds
        self.assertIsNotNone(switch_at)

        marks = {}
        previous = roc.stage4.mac.state.tbb_broadcast
        for _ in range(steps):
            drive_stage4_group(clock, endpoints, 1)
            now = clock.now_utc().total_nanoseconds()
            current = roc.stage4.mac.state.tbb_broadcast
            if current.profile_index != previous.profile_index:
                marks.setdefault("encode_requested", now)
            if (current.profile_index == 1
                    and current.next_fragment_index != previous.next_fragment_index):
                marks.setdefault("first_fragment", now)
            previous = current
            if "first_fragment" in marks:
                break
        return switch_at, marks

    def test_characterize_the_encode_round_trip_on_the_critical_path(self):
        """현재 encode 왕복이 임계 경로에 **있다**는 사실을 기록한다.

        판정이 아니라 characterization이다. 사전 encode를 적용하면 이 값이 0이 되어
        실패하며, 그때 이 시험을 "임계 경로에 encode가 없다"를 검증하는 형태로 갱신하고
        §16.11 시간표를 재산출하라는 뜻이다.

        주의: 이 왕복(실측 1.60 s)은 모델의 **누락 항이 아니다.** 경계 이후 전체 합계는
        9.60 s로 모델 `SPAN + FRAME`과 같다(`32-chain-measurement.md`).
        """

        switch_at, marks = self._measure()
        self.assertIn("encode_requested", marks, "교체가 일어나지 않았다")
        self.assertIn("first_fragment", marks, "B의 첫 조각이 나가지 않았다")

        boundary_wait = marks["encode_requested"] - switch_at
        encode_round_trip = marks["first_fragment"] - marks["encode_requested"]

        # 경계 대기는 모델이 갖는 항이다 — 한 주기 안이어야 한다.
        self.assertGreaterEqual(boundary_wait, 0)
        self.assertLess(boundary_wait, 4 * FRAME_NS,
                        "경계 대기가 한 TBB 주기를 넘는다 — 모델 전제가 깨졌다")

        self.assertGreater(
            encode_round_trip, 0,
            "encode가 임계 경로에서 빠졌다 — 사전 encode를 적용했다면 이 시험을 갱신하고"
            " §16.11 시간표를 재산출하라",
        )
        self.assertLess(
            encode_round_trip, 2 * FRAME_NS,
            f"encode 왕복이 {encode_round_trip / 1e9:.2f} s로 커졌다 — 시간표를 재산출하라",
        )

    def test_the_boundary_wait_repeats_with_the_broadcast_cycle(self):
        """offset을 한 주기(4 frame) 옮기면 경계 대기가 같아야 한다 — 위상 모델 확인."""

        first_at, first = self._measure(offset_frames=1)
        later_at, later = self._measure(offset_frames=5)
        self.assertEqual(
            first["encode_requested"] - first_at,
            later["encode_requested"] - later_at,
            "4 frame(=1 주기) 차이가 같은 위상을 주지 않는다",
        )


if __name__ == "__main__":
    unittest.main()
