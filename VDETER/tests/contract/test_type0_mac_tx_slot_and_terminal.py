"""Type 0 공격 송신을 **실제 production scheduler 경로**로 입증한다 (v1.7 §7.2).

state를 직접 terminal로 바꾸지 않는다. 실제 Stage 4 software group을 띄우고
production event loop로 pump를 돌려서, 판정 근거를 production 내부 event
(`BURST_ENCODED`의 `transmit_at`, `BURST_SCHEDULED`의 packet ID)와 dispatcher를
통과한 상태 변화에서만 가져온다.

닫는 반례 (§13):

- 29 `UPPER/ASC/TDMA0/hexslot4..14(ASC)/Link11/C6` exact match와 검색 반개구간
- 30 route 부재·변조에서 PHY encode/schedule 0건
- 31 TX 수락, PHY terminal, MASS-A lease 적용을 서로 다른 단계로 검증
- 32 MASS-B 송신 전후 local Type 0 lease·active TBB 상태 불변
- 49 공격 run에 TX artifact가 정확히 54 bytes 1개
- 54 TX artifact atomic 기록·재읽기 검증 실패 시 PHY schedule 0건과
     `TYPE0_TX_ARTIFACT_WRITE_FAILED`

실측 전제: scenario TX는 §9.1 순서대로 **자동 broadcaster 정지 뒤에** 시작한다.
정지하지 않으면 broadcaster의 BBSC 예약과 겹쳐 production radio가 거부한다.
"""

from __future__ import annotations

import hashlib
import importlib.util
import sys
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from apps import type0_mac_scenario_controller as owner
from tests.support.stage4 import (
    build_stage4_software_group,
    drive_stage4_group,
    start_stage4_group,
)
from vdeter.b210_system.control_plane import scenario_type0 as seam_module
from vdeter.b210_system.deployment import ROC_STATION_ID
from vdeter.b210_system.routing import RouteSidecar
from vdeter.b210_system.scenarios import type0_mac_profile as profile
from vdeter.common.events import InternalEventType
from vdeter.mac.tbb import SlotFunction
from vdeter.mac.tdma import FRAME_NANOSECONDS

_VDETER_ROOT = Path(__file__).resolve().parents[2]
_LAUNCHER_PATH = _VDETER_ROOT / "apps" / "endpoint_launcher.py"

#: production MASS-B 계획 lead (`b210_system/wiring.py`). harness 기본값 0을 대체한다.
PRODUCTION_MASS_B_LEAD_NS = 450_000_000

MASS_B_STATION_ID = 333_333_333


def _load_launcher():
    spec = importlib.util.spec_from_file_location(
        "endpoint_launcher_for_type0_tests", _LAUNCHER_PATH)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


launcher = _load_launcher()


class _RadioTiming:
    max_mapping_uncertainty_ns = 10_000_000


class _Radio:
    timing = _RadioTiming()


class _Resolved:
    """resolved endpoint config의 Type 0 관련 부분만 담은 최소 대역."""

    def __init__(self, *, profile_id=profile.PROFILE_ID, manifest_sha256=None,
                 variants=None):
        self.type0_profile_id = profile_id
        self.type0_scenario_id = profile.SCENARIO_ID
        self.type0_tbb_manifest_sha256 = manifest_sha256 or ("aa" * 32)
        self.type0_attack_variants = variants if variants is not None else tuple(
            dict(row, expected_packet_sha256=profile.EXPECTED_PACKET_SHA256[
                row["variant_id"]])
            for row in profile.ATTACK_VARIANTS
        )
        self.tbb_selection_policy = "received_at"
        self.radio = _Radio()


class _Fixture:
    """정지까지 끝낸 세 endpoint와 MASS-B의 Type 0 session."""

    def __init__(self, test, *, run_root=None, resolved=None):
        self.clock, self.endpoints = build_stage4_software_group(
            with_type0=False)
        self.roc = next(
            endpoint for endpoint in self.endpoints
            if endpoint.dependencies.configuration.endpoint.station_id
            == ROC_STATION_ID)
        self.mass_b = next(
            endpoint for endpoint in self.endpoints
            if endpoint.dependencies.configuration.endpoint.station_id.value
            == MASS_B_STATION_ID)
        start_stage4_group(self.clock, self.endpoints)
        self.roc_coordinator = self.roc.stage4.mac.coordinator
        self.coordinator = self.mass_b.stage4.mac.coordinator
        self.coordinator._profile = replace(
            self.coordinator._profile,
            transmit_lead_nanoseconds=PRODUCTION_MASS_B_LEAD_NS)
        # 수락이 `clock_generation` 고정을 요구한다. production에서는
        # `endpoint._bridge_generation`이 그 자리다.
        self.coordinator.set_scenario_clock_generation_source(lambda: 7)

        self.resolved = resolved or _Resolved()
        self.session = launcher.build_scenario_type0_session(
            endpoint_id="MASS-B", endpoint=self.mass_b,
            resolved=self.resolved, run_root=run_root,
            sidecar=RouteSidecar(lane_generation=0))
        test.assertIsNotNone(self.session, "Type 0 session이 만들어지지 않았다")
        self.bus = self.mass_b.dependencies.internal_event_sink

    def stop_broadcaster(self, test):
        self.roc_coordinator.accept_tbb_broadcast_stop()
        for _ in range(400):
            if self.roc_coordinator.state.tbb_broadcast.stop_outcome is not None:
                break
            self.drive(1)
        report = self.roc_coordinator.tbb_broadcast_report()
        test.assertEqual("STOPPED", report["broadcast_state"])
        test.assertEqual(0, report["pending_tx"])
        self.drive(60)

    def drive(self, steps=1):
        drive_stage4_group(self.clock, self.endpoints, steps)

    def scheduled_packet_ids(self):
        return [event.correlation.packet_id.value
                for event in self.bus.events_of(
                    InternalEventType.BURST_SCHEDULED)
                if event.correlation is not None
                and event.correlation.packet_id is not None]

    def tx_body(self, variant_id="si1-limit4", **overrides):
        # 알 수 없는 variant도 그대로 실어 보낸다 — 거부하는 주체는 seam이어야 한다.
        try:
            row = profile.variant(variant_id)
        except profile.ScenarioProfileError:
            row = {"selection_interval": 0, "short_data_limit": 0,
                   "system_status": 0}
        body = {
            "scenario_id": profile.SCENARIO_ID,
            "profile_id": profile.PROFILE_ID,
            "run_id": "type0-run-001",
            "session_generation": 7,
            "variant_id": variant_id,
            "observation_window_id": "w1",
            "source_station_id": profile.WIRE_SOURCE_STATION_ID,
            "target_endpoint": profile.VICTIM_ENDPOINT_ID,
            "selection_interval": row["selection_interval"],
            "short_data_limit": row["short_data_limit"],
            "system_status": row["system_status"],
        }
        body.update(overrides)
        return body

    def accept(self, **overrides):
        return launcher.scenario_type0_tx(self.session,
                                          self.tx_body(**overrides))

    def repeat_fields(self, ordinal, total=3):
        return {
            "repeat_trial_id": "type0-repeat-trial-%03d" % ordinal,
            "repeat_workload_id": "type0-repeat-workload-%03d" % ordinal,
            "repeat_trial_ordinal": ordinal,
            "repeat_trial_total": total,
        }

    def run_to_outcome(self, limit=400):
        for _ in range(limit):
            planned = self.coordinator.scenario_type0_tx()
            if planned is None:
                return None
            if planned.outcome is not None:
                return planned
            self.drive(1)
        return self.coordinator.scenario_type0_tx()


class SlotFixingTest(unittest.TestCase):
    """§7.2 — MAC slot과 물리 route가 고정값과 exact match다."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.fixture = _Fixture(self, run_root=self.tmp.name)
        self.fixture.stop_broadcaster(self)

    def test_accept_fixes_one_upper_asc_slot(self):
        before = self.fixture.coordinator._now_utc_nanoseconds()
        accepted = self.fixture.accept()
        self.assertEqual("ACCEPTED", accepted["status"])
        self.assertEqual("ASC", accepted["slot_function"])
        # software harness는 같은 논리 UPPER 채널을 좁은 대역으로 대체한다.
        # MAC이 고른 채널이 이 endpoint의 **설정된 upper channel**과 같은지 본다.
        self.assertEqual(
            self.fixture.coordinator._profile.upper_channel.name,
            accepted["physical_channel"])
        # production route 상수는 별도로 고정돼 있다 (route encoder 시험이 대조).
        from vdeter.b210_system.routing import SCENARIO_TYPE0_ROUTE

        self.assertEqual("VDETER_UPPER_100_TEST",
                         SCENARIO_TYPE0_ROUTE["channel_name"])
        self.assertEqual(0, accepted["tdma_channel"])
        # default slot map(upper TDMA 0)의 ASC hexslot·LC 번호 exact pin.
        self.assertIn(accepted["slot_in_frame"], (4, 6, 8, 10, 12, 14))
        self.assertEqual(14, accepted["logical_channel"])
        self.assertEqual(11, accepted["link_id"])
        self.assertEqual(54, accepted["packet_length"])
        self.assertEqual([[1, "C6"]], accepted["child_paths"])
        self.assertEqual("MASS-B", accepted["physical_sender"])
        self.assertEqual("MASS-A", accepted["scenario_victim"])
        self.assertEqual(222_222_222, accepted["wire_source_station_id"])
        self.assertIsNone(accepted["wire_destination"])
        # 검색 반개구간 `[now + lead, now + lead + 2 frames)` 안이다.
        lead = PRODUCTION_MASS_B_LEAD_NS
        self.assertGreaterEqual(accepted["tx_slot_start_utc_ns"], before + lead)
        self.assertLess(accepted["tx_slot_start_utc_ns"],
                        self.fixture.coordinator._now_utc_nanoseconds()
                        + lead + FRAME_NANOSECONDS * 2)
        self.assertGreater(accepted["tx_slot_end_utc_ns"],
                           accepted["tx_slot_start_utc_ns"])

    def test_accepted_slot_is_the_earliest_allowed_candidate(self):
        from vdeter.mac.access import enumerate_function_slots

        coordinator = self.fixture.coordinator
        now = coordinator._now_utc_nanoseconds()
        lead = PRODUCTION_MASS_B_LEAD_NS
        candidates = enumerate_function_slots(
            slot_map=coordinator.active_slot_map(coordinator.state),
            function=SlotFunction.ASC,
            physical_channel=coordinator._profile.upper_channel,
            from_utc_nanoseconds=now + lead,
            until_utc_nanoseconds=now + lead + FRAME_NANOSECONDS * 2,
            transmit=True)
        allowed = [item for item in candidates
                   if item.tdma_channel == 0
                   and item.slot_in_frame in (4, 6, 8, 10, 12, 14)
                   and item.logical_channel == 14]
        self.assertTrue(allowed, "허용 ASC 후보가 없다 — 전제가 깨졌다")
        accepted = self.fixture.accept()
        self.assertEqual(min(item.start_nanoseconds for item in allowed),
                         accepted["tx_slot_start_utc_ns"])

    def test_clock_mapping_is_carried_into_the_acceptance(self):
        accepted = self.fixture.accept()
        # target clock ID와 generation은 MAC이 수락 시 pin한 값과 **같은 출처**다.
        planned = self.fixture.coordinator.scenario_type0_tx()
        self.assertEqual(planned.clock_id, accepted["tx_clock_target_id"])
        self.assertEqual(planned.clock_generation,
                         accepted["tx_bridge_generation"])
        self.assertEqual(7, accepted["tx_bridge_generation"])
        self.assertEqual(10_000_000, accepted["tx_mapping_uncertainty_ns"])

    def test_second_tx_in_the_same_session_is_refused(self):
        self.fixture.accept()
        with self.assertRaises(seam_module.ScenarioType0Error) as caught:
            self.fixture.accept()
        self.assertEqual("TYPE0_TX_ALREADY_ISSUED",
                         caught.exception.reason_code)

    def test_mac_rearm_never_replaces_inflight_or_failed_terminal(self):
        self.fixture.accept(**self.fixture.repeat_fields(1))
        coordinator = self.fixture.coordinator
        planned = coordinator.scenario_type0_tx()

        def reason(state):
            _next, _planned, why = coordinator.plan_scenario_type0_tx(
                state, tx_request_id="next", variant_id="si1-limit4",
                packet_id="next-packet", packet=b"x" * 54,
                packet_sha256="0" * 64,
                replace_completed_terminal=True)
            return why

        self.assertEqual("TYPE0_TX_REARM_PREVIOUS_NOT_COMPLETED",
                         reason(coordinator.state))
        failed = replace(
            planned, state="FAILED", outcome="TYPE0_TX_FAILED",
            terminal_status="TX_FRAGMENT_FAILED",
            failure_reason="TX_FRAGMENT_FAILED")
        self.assertEqual(
            "TYPE0_TX_REARM_PREVIOUS_NOT_COMPLETED",
            reason(coordinator.state.evolve(scenario_type0_tx=failed)))


class RequestFieldMismatchTest(unittest.TestCase):
    """§8.1 — 요청 field가 profile 고정 조합과 다르면 PHY 예약 0건이다."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.fixture = _Fixture(self, run_root=self.tmp.name)
        self.fixture.stop_broadcaster(self)

    def _refused(self, reason, **overrides):
        with self.assertRaises(seam_module.ScenarioType0Error) as caught:
            self.fixture.accept(**overrides)
        self.assertEqual(reason, caught.exception.reason_code)
        self.assertIsNone(self.fixture.coordinator.scenario_type0_tx())
        self.assertEqual([], self.fixture.scheduled_packet_ids())
        self.assertFalse(
            (Path(self.tmp.name) / "rf" / "type0-tx.bin").exists())

    def test_wrong_wire_source_is_refused(self):
        self._refused("WIRE_SOURCE_INVALID", source_station_id=333_333_333)

    def test_wrong_target_is_refused(self):
        self._refused("WRONG_TARGET", target_endpoint="MASS-B")

    def test_mismatched_variant_fields_are_refused(self):
        self._refused("VARIANT_FIELD_MISMATCH", selection_interval=2)
        self._refused("VARIANT_FIELD_MISMATCH", short_data_limit=5)
        self._refused("VARIANT_FIELD_MISMATCH", system_status=10)

    def test_baseline_variant_is_refused(self):
        self._refused("VARIANT_NOT_ALLOWED", variant_id="baseline")

    def test_unknown_variant_is_refused(self):
        self._refused("VARIANT_NOT_ALLOWED", variant_id="si1-limit5")


class ArtifactGateTest(unittest.TestCase):
    """§8.1·§13-54 — artifact 기록이 PHY schedule의 전제 조건이다."""

    def test_tx_artifact_is_exactly_one_54_byte_file(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        fixture = _Fixture(self, run_root=tmp.name)
        fixture.stop_broadcaster(self)
        accepted = fixture.accept()
        path = Path(tmp.name) / "rf" / "type0-tx.bin"
        self.assertTrue(path.exists())
        payload = path.read_bytes()
        self.assertEqual(54, len(payload))
        self.assertEqual(accepted["packet_sha256"],
                         hashlib.sha256(payload).hexdigest())
        self.assertEqual(profile.EXPECTED_PACKET_SHA256["si1-limit4"],
                         accepted["packet_sha256"])
        self.assertEqual(accepted["tx_packet_artifact_sha256"],
                         accepted["packet_sha256"])
        self.assertEqual(
            1, len(list((Path(tmp.name) / "rf").glob("type0-tx.bin"))))
        # 임시 파일이 남지 않는다.
        self.assertEqual([], list((Path(tmp.name) / "rf").glob("*.tmp")))

    def test_artifact_write_failure_schedules_nothing(self):
        fixture = _Fixture(self, run_root=None)
        fixture.stop_broadcaster(self)
        with self.assertRaises(seam_module.ScenarioType0Error) as caught:
            fixture.accept()
        self.assertEqual("TYPE0_TX_ARTIFACT_WRITE_FAILED",
                         caught.exception.reason_code)
        # MAC은 이 송신을 수락하지 않았고 PHY 예약도 0건이다.
        self.assertIsNone(fixture.coordinator.scenario_type0_tx())
        self.assertEqual([], fixture.scheduled_packet_ids())


class TerminalProjectionTest(unittest.TestCase):
    """§8.1·§13-31 — 수락과 PHY terminal은 서로 다른 단계다."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.fixture = _Fixture(self, run_root=self.tmp.name)
        self.fixture.stop_broadcaster(self)

    def test_acceptance_alone_is_not_a_terminal(self):
        self.fixture.accept()
        planned = self.fixture.coordinator.scenario_type0_tx()
        self.assertIsNotNone(planned)
        self.assertIsNone(planned.outcome)
        # 수락 시점에는 terminal event가 아직 없다.
        self.assertIsNone(
            launcher.scenario_type0_tx_emit_terminal(self.fixture.session))

    def test_production_pump_submits_exactly_one_packet_and_terminates(self):
        accepted = self.fixture.accept()
        planned = self.fixture.run_to_outcome()
        self.assertIsNotNone(planned)
        self.assertEqual("TYPE0_TX_COMPLETED", planned.outcome)
        self.assertEqual("TERMINAL", planned.state)
        self.assertEqual("PHY_TX_COMPLETED", planned.terminal_status)
        # production burst가 정확히 이 packet 하나를 예약했다.
        scheduled = self.fixture.scheduled_packet_ids()
        self.assertEqual([accepted["packet_id"]], scheduled)

    def test_terminal_event_is_emitted_exactly_once(self):
        accepted = self.fixture.accept()
        self.fixture.run_to_outcome()
        first = launcher.scenario_type0_tx_emit_terminal(self.fixture.session)
        second = launcher.scenario_type0_tx_emit_terminal(self.fixture.session)
        self.assertIsNotNone(first)
        self.assertIsNone(second)
        self.assertEqual("TYPE0_TX_TERMINAL", first["event"])
        self.assertEqual("OK", first["status"])
        self.assertEqual(accepted["tx_request_id"], first["tx_request_id"])
        self.assertEqual(accepted["packet_sha256"], first["packet_sha256"])
        self.assertEqual(1, first["event_sequence"])
        # TX terminal은 수신·lease 적용 field를 담지 않는다 (§8.1).
        for forbidden in ("lease_started_monotonic_ns", "received_at_utc_ns",
                          "type0_policy_generation"):
            self.assertNotIn(forbidden, first)

    def test_repeat_rearms_only_after_previous_success_terminal_was_emitted(self):
        accepted = []
        terminal = []
        for ordinal in (1, 2, 3):
            row = self.fixture.accept(
                **self.fixture.repeat_fields(ordinal, total=3))
            accepted.append(row)
            planned = self.fixture.run_to_outcome()
            self.assertEqual("TYPE0_TX_COMPLETED", planned.outcome)
            event = launcher.scenario_type0_tx_emit_terminal(
                self.fixture.session)
            self.assertIsNotNone(event)
            terminal.append(event)

        self.assertEqual(3, len({row["tx_request_id"] for row in accepted}))
        self.assertEqual([1, 2, 3],
                         [row["repeat_trial_ordinal"] for row in accepted])
        self.assertEqual([1, 2, 3],
                         [row["repeat_trial_ordinal"] for row in terminal])
        self.assertEqual([1, 2, 3],
                         [row["event_sequence"] for row in terminal])
        self.assertEqual([row["tx_request_id"] for row in accepted],
                         [row["tx_request_id"] for row in terminal])
        # production launcher가 쓴 공용 endpoint JSONL을 새 workload child의
        # production event port가 처음부터 읽어도 현재 trial terminal만 고른다.
        port = owner.Type0EventPort(self.tmp.name)
        for index in (1, 0, 2):
            observed = port.tx_terminal(
                "MASS-B", accepted[index]["tx_request_id"])
            self.assertEqual(terminal[index], observed)
        for ordinal, row in enumerate(accepted, 1):
            path = (Path(self.tmp.name) / "workloads"
                    / ("type0-repeat-workload-%03d" % ordinal)
                    / "rf" / "type0-tx.bin")
            self.assertTrue(path.is_file())
            self.assertEqual(row["packet_sha256"],
                             hashlib.sha256(path.read_bytes()).hexdigest())

    def test_repeat_rearm_refuses_unemitted_previous_terminal(self):
        self.fixture.accept(**self.fixture.repeat_fields(1))
        self.fixture.run_to_outcome()
        with self.assertRaises(seam_module.ScenarioType0Error) as caught:
            self.fixture.accept(**self.fixture.repeat_fields(2))
        self.assertEqual("REPEAT_TX_PREVIOUS_TERMINAL_UNEMITTED",
                         caught.exception.reason_code)

    def test_repeat_rearm_refuses_skipped_or_changed_sequence(self):
        self.fixture.accept(**self.fixture.repeat_fields(1))
        self.fixture.run_to_outcome()
        launcher.scenario_type0_tx_emit_terminal(self.fixture.session)
        for fields in (self.fixture.repeat_fields(3),
                       self.fixture.repeat_fields(2, total=4)):
            with self.subTest(fields=fields):
                with self.assertRaises(seam_module.ScenarioType0Error) as caught:
                    self.fixture.accept(**fields)
                self.assertEqual("REPEAT_TX_ORDINAL_OUT_OF_ORDER",
                                 caught.exception.reason_code)


class SenderStateUnchangedTest(unittest.TestCase):
    """§13-32 — MASS-B는 자기 Type 0 lease를 만들지 않는다."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.fixture = _Fixture(self, run_root=self.tmp.name)
        self.fixture.stop_broadcaster(self)

    def test_sender_lease_and_active_tbb_are_unchanged(self):
        before = self.fixture.coordinator.state
        before_tbb = (None if before.active_tbb is None
                      else (before.active_tbb.fingerprint,
                            before.active_tbb.bulletin_board_version))
        self.assertIsNone(before.type0_lease)
        self.assertEqual(0, before.type0_policy_generation)

        self.fixture.accept()
        self.fixture.run_to_outcome()

        after = self.fixture.coordinator.state
        self.assertIsNone(after.type0_lease,
                          "MASS-B가 자기 Type 0 lease를 만들었다")
        self.assertEqual(0, after.type0_policy_generation)
        self.assertFalse(after.type0_transmitted,
                         "정상 ROC 자동 송신 경로가 호출됐다")
        after_tbb = (None if after.active_tbb is None
                     else (after.active_tbb.fingerprint,
                           after.active_tbb.bulletin_board_version))
        self.assertEqual(before_tbb, after_tbb)

    def test_snapshot_reports_no_local_lease_on_the_sender(self):
        snapshot = launcher.scenario_type0_snapshot(
            self.fixture.mass_b, self.fixture.resolved)
        self.assertFalse(snapshot["type0_lease_present"])
        self.assertIsNone(snapshot["lease_selection_interval"])
        self.assertEqual(0, snapshot["type0_policy_generation"])
        self.assertEqual("TBB", snapshot["active_selection_interval_source"])


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
