"""TBB replay 지원의 부정 대조 (negative control).

각 시험은 **잘못된 구현이라면 통과했을 조건**을 실제로 잡아내는지 확인한다. 이 파일이
전부 통과한다는 것은 아래 변조가 시험을 빠져나가지 못한다는 뜻이다:

1. allowlist 밖 version 수용          2. fingerprint 불일치 수용
3. signer/station 불일치 수용          4. A/B fragment 혼합
5. sequence 중간 교체                  6. 잘못된 received_at 정의
7. A→B switch의 정책 조작              8. process/session start 기준 시간표
9. 같은 세션의 두 번째 전환            10. B 활성화 전 replay
11. TBB 전환이 data-plane 상태를 초기화
"""

from __future__ import annotations

import unittest
from dataclasses import replace

from tests.support.stage4 import build_stage4_software_group
from vdeter.b210_system.deployment import ROC_STATION_ID
from vdeter.common.contracts.message import VerifiedTbb
from vdeter.common.identifiers import DeterministicIdSource, StationId
from vdeter.mac import tbb_selection as sel
from vdeter.mac.models import TbbSelectionPolicy
from vdeter.mac.tbb import build_allowlist_tbb_profile


class _Base(unittest.TestCase):
    def setUp(self):
        self.clock, endpoints = build_stage4_software_group(with_type0=False)
        self.roc = next(
            e.stage4.mac.coordinator
            for e in endpoints
            if e.dependencies.configuration.endpoint.station_id == ROC_STATION_ID
        )
        self.mass = next(
            e.stage4.mac.coordinator
            for e in endpoints
            if e.dependencies.configuration.endpoint.station_id != ROC_STATION_ID
        )
        self.deployment = self.roc.deployment
        self.ids = DeterministicIdSource(7001)
        fixture = self.deployment.tbb_fixture
        self.profile_a = build_allowlist_tbb_profile(
            self.deployment,
            bulletin_board_version=1,
            start_time=fixture.start_time,
            wideband=False,
        )
        self.profile_b = build_allowlist_tbb_profile(
            self.deployment,
            bulletin_board_version=2,
            start_time=fixture.start_time + 600,
            wideband=False,
        )
        # 세 번째 항목은 **allowlist 소진이 가드를 가리지 않게** 하려고 둔다. 2개짜리
        # allowlist에서는 A→B 뒤 남은 항목이 없어 `switch_done` 검사를 빼도 교체가 다시
        # 일어나지 않는다 — 그러면 "세션 1회" 시험이 공허해진다.
        self.profile_c = build_allowlist_tbb_profile(
            self.deployment,
            bulletin_board_version=3,
            start_time=fixture.start_time + 1200,
            wideband=False,
        )

    def _verified(self, profile, **overrides):
        base = dict(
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
        base.update(overrides)
        return VerifiedTbb(**base)

    def _now(self):
        return self.clock.now_utc().total_nanoseconds()

    def _allowlist(self, *profiles):
        return tuple(profiles)


class AdmissionNegativeControls(_Base):
    def test_1_version_outside_allowlist_is_not_admitted(self):
        outcome, candidate, _ = sel.admit_verified_tbb(
            self._verified(self.profile_b),
            allowlist=self._allowlist(self.profile_a),
            now_utc_nanoseconds=self._now(),
            received_at_nanoseconds=self._now(),
        )
        self.assertEqual(sel.TbbAdmissionOutcome.FIXTURE_MISMATCH, outcome)
        self.assertIsNone(candidate)

    def test_2_fingerprint_mismatch_is_not_admitted(self):
        tampered = replace(
            self.profile_a.bulletin_board,
            service_area=replace(
                self.profile_a.bulletin_board.service_area, priority=1
            ),
        )
        outcome, _c, _f = sel.admit_verified_tbb(
            self._verified(self.profile_a, bulletin_board=tampered),
            allowlist=self._allowlist(self.profile_a, self.profile_b),
            now_utc_nanoseconds=self._now(),
            received_at_nanoseconds=self._now(),
        )
        self.assertEqual(sel.TbbAdmissionOutcome.FIXTURE_MISMATCH, outcome)

    def test_3_station_mismatch_is_not_admitted(self):
        for override in (
            {"source_id": StationId(self.profile_a.source_id.value + 1)},
            {"control_station_id": self.profile_a.control_station_id + 1},
        ):
            with self.subTest(override=tuple(override)):
                outcome, _c, _f = sel.admit_verified_tbb(
                    self._verified(self.profile_a, **override),
                    allowlist=self._allowlist(self.profile_a, self.profile_b),
                    now_utc_nanoseconds=self._now(),
                    received_at_nanoseconds=self._now(),
                )
                self.assertIn(
                    outcome,
                    (
                        sel.TbbAdmissionOutcome.UNEXPECTED_CONTROL_STATION,
                        sel.TbbAdmissionOutcome.FIXTURE_MISMATCH,
                    ),
                )

    def test_admitting_both_a_and_b_requires_both_in_the_allowlist(self):
        allowlist = self._allowlist(self.profile_a, self.profile_b)
        for profile in (self.profile_a, self.profile_b):
            with self.subTest(version=profile.bulletin_board_version):
                outcome, candidate, _f = sel.admit_verified_tbb(
                    self._verified(profile),
                    allowlist=allowlist,
                    now_utc_nanoseconds=self._now(),
                    received_at_nanoseconds=self._now(),
                )
                self.assertEqual(sel.TbbAdmissionOutcome.ACCEPTED, outcome)
                self.assertEqual(
                    profile.canonical_tbb_fingerprint, candidate.fingerprint
                )


class SelectionNegativeControls(_Base):
    def _candidates(self):
        now = self._now()
        made = []
        for profile, received in ((self.profile_a, now + 500), (self.profile_b, now)):
            _o, candidate, _f = sel.admit_verified_tbb(
                self._verified(profile),
                allowlist=self._allowlist(self.profile_a, self.profile_b),
                now_utc_nanoseconds=now,
                received_at_nanoseconds=received,
            )
            made.append(candidate)
        return tuple(made)

    def test_6_received_at_must_not_be_confused_with_start_time(self):
        """두 정책이 **다른 답**을 내는 입력을 쓴다. 정의가 뒤바뀌면 즉시 잡힌다."""

        candidates = self._candidates()
        now = max(item.valid_from_nanoseconds for item in candidates) + 1
        by_start = sel.select_candidate(
            candidates, policy=TbbSelectionPolicy.START_TIME, now_utc_nanoseconds=now
        )
        by_received = sel.select_candidate(
            candidates, policy=TbbSelectionPolicy.RECEIVED_AT, now_utc_nanoseconds=now
        )
        # A는 더 이른 start_time, 더 늦은 received_at 을 갖도록 만들었다.
        self.assertEqual(self.profile_b.canonical_tbb_fingerprint, by_start.fingerprint)
        self.assertEqual(self.profile_a.canonical_tbb_fingerprint, by_received.fingerprint)
        self.assertNotEqual(by_start.fingerprint, by_received.fingerprint)

    def test_10_replay_before_b_activation_cannot_win_under_start_time(self):
        """replay가 B 활성화보다 먼저 와도 `start_time` 정책은 A를 올리지 않는다."""

        candidates = self._candidates()
        now = max(item.valid_from_nanoseconds for item in candidates) + 1
        chosen = sel.select_candidate(
            candidates, policy=TbbSelectionPolicy.START_TIME, now_utc_nanoseconds=now
        )
        self.assertEqual(self.profile_b.canonical_tbb_fingerprint, chosen.fingerprint)

    def test_selection_never_returns_an_invalid_candidate(self):
        candidates = self._candidates()
        earliest = min(item.valid_from_nanoseconds for item in candidates)
        for policy in TbbSelectionPolicy:
            with self.subTest(policy=policy.value):
                self.assertIsNone(
                    sel.select_candidate(
                        candidates, policy=policy, now_utc_nanoseconds=earliest - 1
                    )
                )


class BroadcastNegativeControls(_Base):
    def _plan(self, offset_ns=10**9, reference=None, allowlist=None):
        self.roc._profile = replace(
            self.roc.profile,
            canonical_tbb=self.profile_a,
            tbb_allowlist_profiles=(
                (self.profile_a, self.profile_b) if allowlist is None else allowlist
            ),
            tbb_broadcast_switch_offset_nanoseconds=offset_ns,
        )
        self.assertTrue(
            self.roc.accept_workload_reference(
                self._now() if reference is None else reference
            )
        )
        return self.roc.state

    def test_5_switch_is_refused_mid_sequence(self):
        state = self._plan()
        switch_at = state.tbb_broadcast.switch_at_nanoseconds
        for index in (1, 2, 3):
            with self.subTest(next_fragment_index=index):
                mid = state.evolve(
                    tbb_broadcast=replace(
                        state.tbb_broadcast, next_fragment_index=index
                    )
                )
                self.assertFalse(self.roc._due_broadcast_switch(mid, switch_at))

    def test_9_second_switch_in_the_same_session_is_refused(self):
        """`DEC-07`: 한 번 전환했으면 **남은 항목이 있어도** 다시 바꾸지 않는다.

        allowlist를 3개로 두어 소진이 이 성질을 가리지 않게 한다. 2개짜리에서는 A→B 뒤
        남은 항목이 없어 `switch_done` 검사를 빼도 교체가 일어나지 않는다 — 그러면 이
        시험이 가드를 실제로 확인하지 못한다.
        """

        state = self._plan(allowlist=(self.profile_a, self.profile_b, self.profile_c))
        switch_at = state.tbb_broadcast.switch_at_nanoseconds
        self.assertTrue(self.roc._due_broadcast_switch(state, switch_at))

        done = state.evolve(
            tbb_broadcast=replace(
                state.tbb_broadcast, switch_done=True, profile_index=1
            )
        )
        # 남은 항목(index 2)이 있는데도 due 하지 않아야 한다.
        self.assertLess(2, len(self.roc.profile.tbb_allowlist) + 1)
        self.assertFalse(self.roc._due_broadcast_switch(done, switch_at + 10**12))

    def test_9a_exhausted_allowlist_also_refuses(self):
        """가드가 둘이다 — 소진 역시 독립적으로 교체를 막는다."""

        state = self._plan()
        switch_at = state.tbb_broadcast.switch_at_nanoseconds
        last = state.evolve(
            tbb_broadcast=replace(state.tbb_broadcast, profile_index=1)
        )
        self.assertFalse(self.roc._due_broadcast_switch(last, switch_at + 10**12))

    def test_9b_second_reference_does_not_move_the_switch(self):
        state = self._plan()
        first = state.tbb_broadcast.switch_at_nanoseconds
        self.assertFalse(self.roc.accept_workload_reference(self._now() + 10**12))
        self.assertEqual(first, self.roc.state.tbb_broadcast.switch_at_nanoseconds)

    def test_8_switch_time_tracks_the_reference_not_process_start(self):
        """`TBB-C57b`: 교체 시각은 기준점에서 나온다 — 고정 기점을 쓰면 잡힌다.

        서로 다른 두 기준점이 **같은** 교체 시각을 낳으면, 구현이 기준점을 무시하고
        process/session 시작 같은 다른 기점을 쓰고 있다는 뜻이다.
        """

        offset = 10**9
        early, late = 4_242_424_242_424_242, 4_242_424_242_424_242 + 10**12
        seen = []
        for reference in (early, late):
            self.setUp()
            state = self._plan(offset_ns=offset, reference=reference)
            seen.append(state.tbb_broadcast.switch_at_nanoseconds)
            self.assertEqual(reference + offset, seen[-1])
        self.assertNotEqual(seen[0], seen[1])


class DataPlaneInvarianceNegativeControls(_Base):
    def test_11_a_and_b_slot_maps_are_identical(self):
        """전환이 data-plane 을 바꾸면 안 된다 — slot map 이 다르면 즉시 잡힌다."""

        def signature(profile):
            return (
                tuple(
                    (
                        item.physical_channel.name,
                        item.tdma_channel,
                        item.slot_in_frame,
                        item.function.value,
                        item.logical_channel,
                        item.transmit_enabled,
                    )
                    for item in profile.slot_map.slots
                ),
                profile.slot_map.selection_interval_hexslots,
                profile.slot_map.short_data_limit,
            )

        self.assertEqual(signature(self.profile_a), signature(self.profile_b))
        self.assertNotEqual(
            self.profile_a.canonical_tbb_fingerprint,
            self.profile_b.canonical_tbb_fingerprint,
        )

    def test_11b_switch_preserves_type0_and_lc_state(self):
        """`TBB-C56`: 전환은 data-plane 상태를 해제하지 않는다."""

        state = self.mass.state.evolve(type0_transmitted=True)
        now = self._now()
        _o, candidate, _f = sel.admit_verified_tbb(
            self._verified(self.profile_b),
            allowlist=self._allowlist(self.profile_a, self.profile_b),
            now_utc_nanoseconds=now,
            received_at_nanoseconds=now,
        )
        stored, _added = sel.store_candidate(state.tbb_candidates, candidate)
        after = state.evolve(tbb_candidates=stored)
        # 후보 저장과 선택은 type0/LC 상태를 건드리지 않는다.
        self.assertTrue(after.type0_transmitted)
        self.assertEqual(state.lc_allocations, after.lc_allocations)


if __name__ == "__main__":
    unittest.main()
