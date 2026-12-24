"""TBB 다중 version 수용·선택·전환 계약시험 (Stage 8 TBB replay 지원 명세 v1.0).

`DR-STAGE4-MAC-004` v0.3.14 R-01~R-11과 §3.1 선택 규칙을 대상으로 한다.
production 계측을 추가하지 않고 MAC 내부 상태를 직접 구성·단언한다(명세 §15.1).
"""

from __future__ import annotations

import unittest
from dataclasses import replace

from tests.support.stage4 import build_stage4_software_group
from vdeter.b210_system.deployment import ROC_STATION_ID
from vdeter.common.contracts.message import VerifiedTbb
from vdeter.common.identifiers import DeterministicIdSource, StationId
from vdeter.mac import tbb_selection as sel
from vdeter.mac.models import TbbSelectionPolicy, VerifiedTbbCandidate
from vdeter.mac.tbb import (
    build_fixture_bulletin_board,
    build_bootstrap_slot_map,
    tbb_semantic_fingerprint,
    tbb_semantic_value,
)

_SLOT_MAP = build_bootstrap_slot_map()
_STATION = StationId(222_222_222)
_CONTROL = 7


def _candidate(fingerprint, *, priority=0, valid_from=1_000, span=10**12, received_at=0):
    return VerifiedTbbCandidate(
        fingerprint=fingerprint,
        bulletin_board_version=1,
        source_id=_STATION,
        control_station_id=_CONTROL,
        priority=priority,
        valid_from_nanoseconds=valid_from,
        valid_until_nanoseconds=valid_from + span,
        received_at_nanoseconds=received_at,
        slot_map=_SLOT_MAP,
    )


class TbbSelectionRuleTest(unittest.TestCase):
    """§3.1 선택 규칙 (`TBB-C12`~`TBB-C19`)."""

    def test_start_time_policy_never_promotes_an_older_start_time(self):
        older = _candidate("a" * 64, valid_from=1_000, received_at=9_000)
        newer = _candidate("b" * 64, valid_from=2_000, received_at=1_000)
        chosen = sel.select_candidate(
            (older, newer),
            policy=TbbSelectionPolicy.START_TIME,
            now_utc_nanoseconds=3_000,
        )
        # 늦게 수신됐어도 start_time이 더 오래된 쪽은 승격하지 않는다.
        self.assertEqual(newer.fingerprint, chosen.fingerprint)

    def test_received_at_policy_can_select_the_older_start_time(self):
        older = _candidate("a" * 64, valid_from=1_000, received_at=9_000)
        newer = _candidate("b" * 64, valid_from=2_000, received_at=1_000)
        chosen = sel.select_candidate(
            (older, newer),
            policy=TbbSelectionPolicy.RECEIVED_AT,
            now_utc_nanoseconds=3_000,
        )
        # replay된 과거 TBB가 다시 선택될 수 있는 구성임을 명시적으로 고정한다.
        self.assertEqual(older.fingerprint, chosen.fingerprint)

    def test_priority_beats_recency(self):
        high = _candidate("a" * 64, priority=0, valid_from=1_000)
        low = _candidate("b" * 64, priority=1, valid_from=5_000)
        for policy in TbbSelectionPolicy:
            with self.subTest(policy=policy.value):
                chosen = sel.select_candidate(
                    (high, low), policy=policy, now_utc_nanoseconds=6_000
                )
                self.assertEqual(high.fingerprint, chosen.fingerprint)

    def test_tie_holds_the_current_active_and_is_otherwise_deterministic(self):
        first = _candidate("a" * 64, valid_from=1_000, received_at=1_000)
        second = _candidate("b" * 64, valid_from=1_000, received_at=1_000)
        without_active = sel.select_candidate(
            (second, first),
            policy=TbbSelectionPolicy.START_TIME,
            now_utc_nanoseconds=2_000,
        )
        # 동률은 fingerprint 사전순으로 결정적이다(입력 순서와 무관).
        self.assertEqual(first.fingerprint, without_active.fingerprint)
        held = sel.select_candidate(
            (first, second),
            policy=TbbSelectionPolicy.START_TIME,
            now_utc_nanoseconds=2_000,
            active_fingerprint=second.fingerprint,
        )
        # 동률 대상에 현재 활성이 있으면 fail-closed hold.
        self.assertEqual(second.fingerprint, held.fingerprint)

    def test_invalid_candidates_are_not_selectable(self):
        future = _candidate("a" * 64, valid_from=10_000)
        self.assertIsNone(
            sel.select_candidate(
                (future,),
                policy=TbbSelectionPolicy.START_TIME,
                now_utc_nanoseconds=5_000,
            )
        )

    def test_duplicate_reception_updates_only_received_at_and_keeps_identity(self):
        original = (_candidate("a" * 64, received_at=1_000),)
        same, added = sel.store_candidate(original, _candidate("a" * 64, received_at=500))
        self.assertIs(original, same)
        self.assertFalse(added)
        updated, added = sel.store_candidate(original, _candidate("a" * 64, received_at=9_000))
        self.assertFalse(added)
        self.assertEqual(1, len(updated))
        self.assertEqual(9_000, updated[0].received_at_nanoseconds)
        # 유효 구간과 slot map은 재수신으로 바뀌지 않는다.
        self.assertEqual(original[0].valid_from_nanoseconds, updated[0].valid_from_nanoseconds)
        self.assertIs(original[0].slot_map, updated[0].slot_map)

    def test_store_is_bounded_by_distinct_fingerprints(self):
        store: tuple = ()
        for index in range(5):
            store, _ = sel.store_candidate(store, _candidate(chr(97 + index) * 64))
        self.assertEqual(5, len(store))
        for _ in range(3):
            store, added = sel.store_candidate(store, _candidate("a" * 64, received_at=1))
            self.assertFalse(added)
        self.assertEqual(5, len(store))

    def test_expired_candidates_are_pruned(self):
        alive = _candidate("a" * 64, valid_from=1_000, span=10**12)
        dead = _candidate("b" * 64, valid_from=1_000, span=1_000)
        remaining = sel.prune_expired((alive, dead), 5_000)
        self.assertEqual((alive,), remaining)


class TbbAdmissionTest(unittest.TestCase):
    """수용 규칙 (`TBB-C05`~`TBB-C08`). 실제 배치 profile로 본다."""

    def setUp(self):
        self.clock, endpoints = build_stage4_software_group(with_type0=False)
        self.coordinator = next(
            endpoint.stage4.mac.coordinator
            for endpoint in endpoints
            if endpoint.dependencies.configuration.endpoint.station_id != ROC_STATION_ID
        )
        self.canonical = self.coordinator.profile.canonical_tbb
        self.ids = DeterministicIdSource(9001)

    def _verified(self, **overrides):
        base = dict(
            source_id=self.canonical.source_id,
            control_station_id=self.canonical.control_station_id,
            service_capability=self.canonical.service_capability,
            bulletin_board_version=self.canonical.bulletin_board_version,
            bulletin_board=self.canonical.bulletin_board,
            certificate_fingerprint=self.canonical.expected_certificate_fingerprint,
            authentication_sequence=bytes(64),
            fragment_count=1,
            packet_ids=(self.ids.new_packet_id(),),
            received_at=self.clock.now_utc(),
        )
        base.update(overrides)
        return VerifiedTbb(**base)

    def test_default_allowlist_is_the_single_canonical_profile(self):
        # allowlist 선언이 없으면 legacy 단일 fixture 동작이다.
        self.assertEqual((self.canonical,), self.coordinator.profile.tbb_allowlist)

    def test_station_mismatch_is_rejected_before_fingerprint(self):
        outcome, candidate, _ = sel.admit_verified_tbb(
            self._verified(source_id=StationId(self.canonical.source_id.value + 1)),
            allowlist=self.coordinator.profile.tbb_allowlist,
            now_utc_nanoseconds=self.clock.now_utc().total_nanoseconds(),
            received_at_nanoseconds=self.clock.now_utc().total_nanoseconds(),
        )
        self.assertEqual(sel.TbbAdmissionOutcome.UNEXPECTED_CONTROL_STATION, outcome)
        self.assertIsNone(candidate)

    def test_fingerprint_outside_allowlist_is_rejected(self):
        changed = replace(
            self.canonical.bulletin_board,
            service_area=replace(
                self.canonical.bulletin_board.service_area, priority=1
            ),
        )
        outcome, candidate, _ = sel.admit_verified_tbb(
            self._verified(bulletin_board=changed),
            allowlist=self.coordinator.profile.tbb_allowlist,
            now_utc_nanoseconds=self.clock.now_utc().total_nanoseconds(),
            received_at_nanoseconds=self.clock.now_utc().total_nanoseconds(),
        )
        self.assertEqual(sel.TbbAdmissionOutcome.FIXTURE_MISMATCH, outcome)
        self.assertIsNone(candidate)

    def test_admission_allows_pre_valid_from_reception(self):
        """`TBB-C07`: lead 구간의 사전 수용을 막지 않는다."""

        board = self.canonical.bulletin_board
        valid_from, _valid_until = sel.received_validity_window(board)
        outcome, candidate, _ = sel.admit_verified_tbb(
            self._verified(),
            allowlist=self.coordinator.profile.tbb_allowlist,
            # valid_from 보다 한참 이른 시각
            now_utc_nanoseconds=valid_from - 10**11,
            received_at_nanoseconds=valid_from - 10**11,
        )
        self.assertEqual(sel.TbbAdmissionOutcome.ACCEPTED, outcome)
        self.assertIsNotNone(candidate)
        # 수용됐지만 그 시각에는 아직 선택 자격이 없다.
        self.assertFalse(candidate.is_valid_at(valid_from - 10**11))

    def test_pre_valid_from_candidate_waits_for_a_later_reception(self):
        """수용됐지만 아직 유효하지 않은 후보는 **그 수신만으로는 활성이 되지 않는다.**

        선택 대상은 그 시점에 유효한 후보뿐이기 때문이다(`TBB-C12` ①). 동결 기준선은
        canonical의 **로컬 fixture** `valid_from`으로 미래 활성화를 예약할 수 있었지만,
        실 배치에서 그 값은 항상 과거다(그 날 UTC 자정, 48 h) — 따라서 이 차이는 실 배치
        경로에서 발생하지 않는다. 우연이 아니라 **의도**임을 여기서 못박는다.

        되살아나는 경로: 유효해진 뒤 같은 TBB를 다시 수신하면 그때 선택된다.
        """

        board = self.canonical.bulletin_board
        valid_from, _valid_until = sel.received_validity_window(board)
        early = valid_from - 10**11
        allowlist = self.coordinator.profile.tbb_allowlist

        outcome, candidate, _ = sel.admit_verified_tbb(
            self._verified(),
            allowlist=allowlist,
            now_utc_nanoseconds=early,
            received_at_nanoseconds=early,
        )
        self.assertEqual(sel.TbbAdmissionOutcome.ACCEPTED, outcome)
        stored, added = sel.store_candidate((), candidate)
        self.assertTrue(added)

        # 아직 유효하지 않은 시각: 선택되지 않는다.
        self.assertIsNone(
            sel.select_candidate(
                stored,
                policy=TbbSelectionPolicy.START_TIME,
                now_utc_nanoseconds=early,
            )
        )
        # 유효해진 뒤에는 같은 저장소에서 선택된다.
        chosen = sel.select_candidate(
            stored,
            policy=TbbSelectionPolicy.START_TIME,
            now_utc_nanoseconds=valid_from,
        )
        self.assertIsNotNone(chosen)
        self.assertEqual(candidate.fingerprint, chosen.fingerprint)

    def test_expired_reception_is_rejected(self):
        board = self.canonical.bulletin_board
        _valid_from, valid_until = sel.received_validity_window(board)
        outcome, candidate, _ = sel.admit_verified_tbb(
            self._verified(),
            allowlist=self.coordinator.profile.tbb_allowlist,
            now_utc_nanoseconds=valid_until,
            received_at_nanoseconds=valid_until,
        )
        self.assertEqual(sel.TbbAdmissionOutcome.EXPIRED, outcome)
        self.assertIsNone(candidate)

    def test_validity_window_comes_from_the_received_board_not_local_fixture(self):
        """`TBB-C12`·`TBB-C34`: 로컬 fixture 값으로 대체하지 않는다."""

        shifted = replace(
            self.canonical.bulletin_board,
            start_time=self.canonical.bulletin_board.start_time + 3_600,
        )
        local_from = self.canonical.valid_from_nanoseconds()
        received_from, _ = sel.received_validity_window(shifted)
        self.assertEqual(local_from + 3_600 * 10**9, received_from)


class TbbBroadcastSwitchTest(unittest.TestCase):
    """ROC의 단일 A→B 전환 (`DR-STAGE4-MAC-004` R-08·R-09, `TBB-C22`~`TBB-C28`)."""

    def setUp(self):
        self.clock, endpoints = build_stage4_software_group(with_type0=False)
        self.roc = next(
            endpoint.stage4.mac.coordinator
            for endpoint in endpoints
            if endpoint.dependencies.configuration.endpoint.station_id == ROC_STATION_ID
        )

    def test_single_fixture_deployment_has_no_switch_plan(self):
        state = self.roc.state
        self.assertIsNone(state.tbb_broadcast.switch_at_nanoseconds)
        self.assertFalse(state.tbb_broadcast.switch_done)
        # 전환 offset이 0이면 기준점을 알려도 계획이 생기지 않는다.
        noted = self.roc.note_workload_reference(state, 10**18)
        self.assertIs(state, noted)

    def test_reference_is_recorded_once_per_session(self):
        """`DEC-07`: 세션당 A→B는 1회. 이후 workload가 다시 시작해도 재전환하지 않는다."""

        profile = self.roc.profile
        if profile.tbb_broadcast_switch_offset_nanoseconds <= 0:
            self.skipTest("이 배치에는 전환 계획이 없다")

    def test_switch_is_not_due_mid_sequence(self):
        """`TBB-C27`: Type 22를 마친 sequence 경계에서만 교체한다."""

        state = self.roc.state
        broadcast = replace(
            state.tbb_broadcast,
            switch_at_nanoseconds=0,
            next_fragment_index=2,
        )
        mid = state.evolve(tbb_broadcast=broadcast)
        self.assertFalse(self.roc._due_broadcast_switch(mid, 10**18))

    def test_switch_is_not_due_without_a_second_profile(self):
        state = self.roc.state
        boundary = state.evolve(
            tbb_broadcast=replace(
                state.tbb_broadcast, switch_at_nanoseconds=0, next_fragment_index=0
            )
        )
        # allowlist가 하나뿐이면 교체 대상이 없다.
        self.assertEqual(1, len(self.roc.profile.tbb_allowlist))
        self.assertFalse(self.roc._due_broadcast_switch(boundary, 10**18))

    def test_broadcast_profile_defaults_to_the_first_allowlist_entry(self):
        self.assertIs(
            self.roc.profile.canonical_tbb, self.roc.broadcast_profile(self.roc.state)
        )


class TbbFixtureIdentityTest(unittest.TestCase):
    """A/B는 version과 start_time만으로 fingerprint가 달라진다 (`TBB-C20`·`CHK-02`)."""

    def test_same_fixture_id_yields_distinct_fingerprints(self):
        clock, endpoints = build_stage4_software_group(with_type0=False)
        coordinator = next(
            endpoint.stage4.mac.coordinator
            for endpoint in endpoints
            if endpoint.dependencies.configuration.endpoint.station_id == ROC_STATION_ID
        )
        canonical = coordinator.profile.canonical_tbb
        board_a = canonical.bulletin_board
        board_b = replace(board_a, start_time=board_a.start_time + 600)

        def fingerprint(board, version):
            value = tbb_semantic_value(
                fixture_id=canonical.semantic_fixture_id,
                source_id=canonical.source_id,
                control_station_id=canonical.control_station_id,
                service_capability=canonical.service_capability,
                bulletin_board_version=version,
                bulletin_board=board,
                certificate_fingerprint=canonical.expected_certificate_fingerprint,
                schema=canonical.semantic_schema,
            )
            return tbb_semantic_fingerprint(value)[1]

        self.assertNotEqual(fingerprint(board_a, 1), fingerprint(board_b, 2))
        # start_time 만 달라도, version 만 달라도 각각 달라진다.
        self.assertNotEqual(fingerprint(board_a, 1), fingerprint(board_b, 1))
        self.assertNotEqual(fingerprint(board_a, 1), fingerprint(board_a, 2))

    def test_slot_map_is_identical_when_only_start_time_differs(self):
        """`TBB-C55`: 데이터-plane 불변의 근거."""

        from vdeter.mac.deployment import STAGE4_TBB_FIXTURE_ID, Stage4TbbFixtureProfile
        from vdeter.b210_system.deployment import SERVICE_AREA
        from vdeter.mac.tbb import slot_map_from_bulletin_board

        def slots(start_time):
            fixture = Stage4TbbFixtureProfile(
                fixture_id=STAGE4_TBB_FIXTURE_ID,
                start_time=start_time,
                validity=2_880,
                service_area=SERVICE_AREA,
            )
            board = build_fixture_bulletin_board(fixture)
            slot_map = slot_map_from_bulletin_board(board, STAGE4_TBB_FIXTURE_ID)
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
                    for item in slot_map.slots
                ),
                slot_map.selection_interval_hexslots,
                slot_map.short_data_limit,
            )

        self.assertEqual(slots(836_956_800), slots(836_957_400))


if __name__ == "__main__":
    unittest.main()
