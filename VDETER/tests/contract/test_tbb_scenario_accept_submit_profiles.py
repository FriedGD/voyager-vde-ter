"""TBB 기능·방어 프로필도 수락 전이에서 첫 fragment를 제출한다.

`test_tbb_replay_first_fragment_submit`은 공격 프로필(MASS-B `REPLAY_A`)로만 수락 전이
제출을 고정한다. 기능(`tbb-start-time-functional`)·방어(`tbb-replay-start-time`) 프로필도
같은 `build_scenario_tx_session` → `scenario_tx_sequence` →
`Stage4Mac.accept_scenario_tx_sequence` 경로를 타야 한다. gate 시험
(`test_tbb_scenario_common`)은 가짜 endpoint로 route sidecar 단계까지만 확인하므로, 실제
수락 전이가 그 프로필에서 호출되는지는 여기서 production software group으로 확인한다.

프로필별로 controller가 실제로 쓰는 송신 phase만 시험한다.

- 기능: ROC `BASELINE_B`
- 방어: ROC `BASELINE_B`, MASS-B `REPLAY_A`, ROC `RECOVERY_B`

각 프로필의 manifest는 그 행의 선택 정책으로 배치한다 — 정책이 다르면 session gate가
거부한다.
"""

from __future__ import annotations

import shutil
import tempfile
import unittest
from dataclasses import replace

from tests.contract.test_tbb_replay_first_fragment_submit import (
    PUMP_PERIOD_NANOSECONDS,
    _position_clock,
)
from tests.contract.test_tbb_replay_massb_replay_a import (
    MASS_B_STATION,
    PRODUCTION_MASS_B_LEAD_NS,
    ROC_STATION,
    launcher,
)
from tests.contract.test_tbb_scenario_common import _stage
from tests.support.stage4 import (
    build_stage4_software_group,
    drive_stage4_group,
    start_stage4_group,
)
from vdeter.b210_system.routing import RouteSidecar
from vdeter.b210_system.scenarios.tbb_replay_profile import (
    DEFENSE_PROFILE_ID,
    FUNCTIONAL_PROFILE_ID,
    profile_by_id,
)
from vdeter.common.events import InternalEventType
from vdeter.mac.tdma import frame_ordinal_at_nanoseconds

#: production ROC lead (`b210_system/wiring.py`). MASS-B는 450 ms다.
PRODUCTION_ROC_LEAD_NS = 300_000_000

#: (프로필, 송신 endpoint, phase, corpus) — controller가 그 프로필에서 실제로 쓰는 송신만.
CASES = (
    (FUNCTIONAL_PROFILE_ID, "ROC", "BASELINE_B", "B"),
    (DEFENSE_PROFILE_ID, "ROC", "BASELINE_B", "B"),
    (DEFENSE_PROFILE_ID, "MASS-B", "REPLAY_A", "A"),
    (DEFENSE_PROFILE_ID, "ROC", "RECOVERY_B", "B"),
)


class _Resolved:
    def __init__(self, profile_id: str, manifest_sha256: str) -> None:
        self.scenario_profile_id = profile_id
        self.tbb_selection_policy = profile_by_id(profile_id).selection_policy
        self.scenario_corpus_manifest_sha256 = manifest_sha256


def _station(endpoint) -> int:
    station = endpoint.dependencies.configuration.endpoint.station_id
    return getattr(station, "value", station)


class _ProfileFixture:
    """한 프로필 행의 송신 endpoint 하나와 scenario TX session."""

    GENERATION = 5

    def __init__(self, test, *, profile_id: str, endpoint_id: str) -> None:
        station, lead = {
            "ROC": (ROC_STATION, PRODUCTION_ROC_LEAD_NS),
            "MASS-B": (MASS_B_STATION, PRODUCTION_MASS_B_LEAD_NS),
        }[endpoint_id]
        self.clock, self.endpoints = build_stage4_software_group(with_type0=False)
        self.endpoint = next(item for item in self.endpoints
                             if _station(item) == station)
        start_stage4_group(self.clock, self.endpoints)
        self.coordinator = self.endpoint.stage4.mac.coordinator
        self.coordinator._profile = replace(
            self.coordinator._profile, transmit_lead_nanoseconds=lead)

        run_root = tempfile.mkdtemp(prefix="tbb-accept-profile-")
        test.addCleanup(shutil.rmtree, run_root, True)
        digest, _ = _stage(run_root, profile_by_id(profile_id).selection_policy)
        self.session = launcher.build_scenario_tx_session(
            endpoint_id=endpoint_id, endpoint=self.endpoint,
            resolved=_Resolved(profile_id, digest), run_root=run_root,
            sidecar=RouteSidecar(lane_generation=0),
            clock_generation_source=lambda: self.GENERATION)
        test.assertIsNotNone(
            self.session, f"{profile_id} {endpoint_id} scenario TX session이 없다")
        self.bus = self.endpoint.dependencies.internal_event_sink

    def drive(self, steps=1):
        drive_stage4_group(self.clock, self.endpoints, steps)

    def stop_broadcaster(self, test):
        """ROC scenario TX는 자동 broadcaster 정지 뒤에만 시작한다 (§6.3)."""

        self.coordinator.accept_tbb_broadcast_stop()
        for _ in range(400):
            if self.coordinator.state.tbb_broadcast.stop_outcome is not None:
                break
            self.drive(1)
        report = self.coordinator.tbb_broadcast_report()
        test.assertEqual("STOPPED", report["broadcast_state"])
        test.assertEqual(0, report["pending_tx"])
        self.drive(60)

    def scheduled_packet_ids(self):
        return [event.correlation.packet_id.value
                for event in self.bus.events_of(InternalEventType.BURST_SCHEDULED)
                if event.correlation is not None
                and event.correlation.packet_id is not None]

    def accept(self, phase: str, corpus_id: str):
        loaded = self.session.corpus(corpus_id)
        return launcher.scenario_tx_sequence(self.session, {
            "phase": phase, "corpus_id": corpus_id,
            "expected_sequence_sha256": loaded["sequence_sha256"]})

    def run_to_outcome(self, test, *, limit=400):
        for _ in range(limit):
            sequence = self.coordinator.scenario_tx_sequence()
            test.assertLessEqual(
                len([item for item in sequence.fragments
                     if item.state == "IN_FLIGHT"]), 1)
            if sequence.outcome is not None:
                return sequence
            self.drive(1)
        return self.coordinator.scenario_tx_sequence()


class ProfileAcceptSubmitsFirstFragmentTest(unittest.TestCase):
    """기능·방어 프로필의 모든 송신 phase가 수락 전이에서 첫 fragment를 제출한다."""

    def test_first_fragment_is_submitted_in_the_accepting_transition(self):
        for profile_id, endpoint_id, phase, corpus_id in CASES:
            with self.subTest(profile=profile_id, endpoint=endpoint_id, phase=phase):
                fixture = _ProfileFixture(self, profile_id=profile_id,
                                          endpoint_id=endpoint_id)
                if endpoint_id == "ROC":
                    fixture.stop_broadcaster(self)
                # 수정 전 실패 조건과 같다: lead 초과 여유 30 ms < pump 주기 50 ms.
                target = _position_clock(fixture, 30_000_000)
                before = list(fixture.scheduled_packet_ids())
                response = fixture.accept(phase, corpus_id)

                self.assertEqual(frame_ordinal_at_nanoseconds(target),
                                 response["base_frame"])
                # 수락 전이에서 이미 제출됐다 — 다음 MAC pump를 기다리지 않는다.
                self.assertEqual("IN_FLIGHT", response["initial_state"])
                sequence = fixture.coordinator.scenario_tx_sequence()
                self.assertEqual(0, sequence.in_flight_index)

                drive_stage4_group(fixture.clock, fixture.endpoints, 1,
                                   step_nanoseconds=PUMP_PERIOD_NANOSECONDS)
                sequence = fixture.coordinator.scenario_tx_sequence()
                self.assertIsNone(sequence.failure_reason)
                first_packet = response["fragment_plan"][0]["packet_id"]
                self.assertEqual(1, fixture.scheduled_packet_ids().count(first_packet))

                sequence = fixture.run_to_outcome(self)
                self.assertEqual("SEQUENCE_TX_COMPLETED", sequence.outcome)
                self.assertEqual(4, len([value for value in fixture.scheduled_packet_ids()
                                         if value not in before]))
                frames = [item.frame_ordinal for item in sequence.fragments]
                self.assertEqual([frames[0] + offset for offset in range(4)], frames)


if __name__ == "__main__":
    unittest.main()
