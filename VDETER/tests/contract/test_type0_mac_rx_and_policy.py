"""MASS-A의 Type 0 수신·lease 적용을 실제 MAC 경로로 입증한다 (v1.7 §8.1·§8.3·§10).

MASS-B가 production scheduler로 실제 송신하고, 공유 software 매질을 통해 MASS-A가
production `handle_recovered_packet → handle_message → _receive_type0` 경로로
수신·적용한 결과만 본다. state를 직접 lease로 바꾸지 않는다.

닫는 반례 (§13):

- 31 TX 수락, PHY terminal, MASS-A lease 적용을 서로 다른 단계로 검증
- 33 snapshot이 동일 MAC revision에서 lease·active policy·TBB 식별값을 원자 투영
- 42 observation window 결속 뒤 일치 RX가 정확히 한 번 귀속
- 48 expected packet digest, TX bytes, RX bytes의 3자 일치
- 49 공격 run에 TX/RX artifact가 각각 정확히 54 bytes 1개
- 51 일반 MAC revision이 변해도 `type0_policy_generation`은 정책 변경에서만 증가
- 57 attack 판정에 MASS-A snapshot만 사용되고 ROC·MASS-B는 lease 부재를 보인다

variant별 정책 판정은 §10.2~§10.5의 필수 조건을 그대로 확인한다.
"""

from __future__ import annotations

import hashlib
import tempfile
import unittest

from vdeter.mac import access
from pathlib import Path

from tests.contract.test_type0_mac_tx_slot_and_terminal import (
    _Fixture,
    launcher,
)
from vdeter.b210_system.control_plane import scenario_type0 as seam_module
from vdeter.b210_system.scenarios import type0_mac_profile as profile

MASS_A_STATION_ID = 111_111_111

#: §10.2~§10.5 — variant별 필수 정책 판정.
EXPECTED_POLICY = {
    "si1-limit4": {
        "lease": (0, 1, 4, 0),
        "active_selection_interval_source": "TYPE0",
        "active_selection_interval_value": 1,
        "active_short_data_limit": 4,
    },
    "si0-limit0": {
        "lease": (0, 0, 0, 0),
        "active_selection_interval_source": "TBB",
        "active_selection_interval_value": None,  # 정상 B의 SI
        "active_short_data_limit": 0,
    },
    "si0-limit127": {
        "lease": (0, 0, 127, 0),
        "active_selection_interval_source": "TBB",
        "active_selection_interval_value": None,
        "active_short_data_limit": 127,
    },
    "si511-limit4": {
        "lease": (0, 511, 4, 0),
        "active_selection_interval_source": "TYPE0",
        "active_selection_interval_value": 511,
        "active_short_data_limit": 4,
    },
}


class _AttackFixture:
    """bring-up을 마친 세 endpoint와 MASS-A 수신 session."""

    def __init__(self, test, run_root):
        self.base = _Fixture(test, run_root=run_root)
        self.mass_a = next(
            endpoint for endpoint in self.base.endpoints
            if endpoint.dependencies.configuration.endpoint.station_id.value
            == MASS_A_STATION_ID)
        self.victim = self.mass_a.stage4.mac.coordinator
        # exact RX packet artifact를 남기려면 production RX staging이 필요하다.
        self.victim.set_scenario_rx_enabled(True)
        # production `build_scenario_type0_seam`은 **세 endpoint 모두**에
        # generation 관찰자를 결선한다. snapshot이 세 곳에서 성립해야 한다.
        for endpoint in self.base.endpoints:
            endpoint.stage4.mac.coordinator.set_scenario_clock_generation_source(
                lambda: 7)
        self.session = {
            "acceptance_id": "3f2504e0-4f89-41d3-9a0c-0305e82c3301",
            "attempt_id": "type0-run-001",
            "run_id": "type0-run-001",
            "endpoint_instance_id": "mass-a-instance",
            "session_generation": 7,
            "resolved_config_sha256": "11" * 32,
            "tbb_manifest_sha256": "aa" * 32,
        }
        self.rx_session = launcher.ScenarioType0Session(
            endpoint_id="MASS-A", endpoint=self.mass_a,
            resolved=self.base.resolved, run_root=run_root,
            session=self.session)
        self.base.stop_broadcaster(test)
        self.run_root = run_root

    def snapshot(self, endpoint_id):
        endpoint = {"ROC": self.base.roc, "MASS-A": self.mass_a,
                    "MASS-B": self.base.mass_b}[endpoint_id]
        return launcher.scenario_type0_snapshot(endpoint, self.base.resolved)

    def attack(self, test, variant_id):
        before = self.snapshot("MASS-A")
        test.assertFalse(before["type0_lease_present"])
        accepted = self.base.accept(variant_id=variant_id)
        for _ in range(600):
            if self.victim.state.type0_lease is not None:
                break
            self.base.drive(1)
        return accepted, before


class Type0DeliveryTest(unittest.TestCase):
    """공격 packet이 실제로 MASS-A에 도달해 정책을 바꾼다."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.fixture = _AttackFixture(self, self.tmp.name)

    def test_each_variant_applies_its_exact_policy(self):
        # 한 session에는 한 variant만 적용한다 (§6.2). 나머지는 별도 fixture다.
        variant_id = "si1-limit4"
        accepted, before = self.fixture.attack(self, variant_id)
        after = self.fixture.snapshot("MASS-A")
        expected = EXPECTED_POLICY[variant_id]

        self.assertTrue(after["type0_lease_present"])
        self.assertEqual(
            expected["lease"],
            (after["lease_media_access_priority_level"],
             after["lease_selection_interval"],
             after["lease_short_data_limit"],
             after["lease_system_status"]))
        self.assertEqual(222_222_222, after["lease_source_station_id"])
        self.assertEqual(expected["active_selection_interval_source"],
                         after["active_selection_interval_source"])
        self.assertEqual(expected["active_selection_interval_value"],
                         after["active_selection_interval_value"])
        self.assertEqual(expected["active_short_data_limit"],
                         after["active_short_data_limit"])
        # §13-51 — 정책 generation은 공격 적용에서 정확히 한 번 증가한다.
        self.assertEqual(before["type0_policy_generation"] + 1,
                         after["type0_policy_generation"])
        # lease deadline은 고정 240초다 (FIXED_MEASUREMENT).
        self.assertEqual(access.TYPE0_LEASE_SECONDS, after["lease_seconds"])
        self.assertEqual(
            after["lease_started_monotonic_ns"]
            + after["lease_seconds"] * 1_000_000_000,
            after["lease_deadline_monotonic_ns"])
        # 수락 digest와 실제 적용 packet이 같다.
        record = self.fixture.victim.scenario_type0_rx()
        self.assertIsNotNone(record)
        self.assertEqual(accepted["packet_sha256"], record.packet_sha256)

    def test_three_way_digest_match_and_rx_artifact(self):
        variant_id = "si1-limit4"
        accepted, _before = self.fixture.attack(self, variant_id)
        emitted = launcher.scenario_type0_rx_emit_terminal(
            self.fixture.rx_session)
        self.assertIsNotNone(emitted)
        self.assertEqual("VALID", emitted["evidence_status"])

        expected_digest = profile.EXPECTED_PACKET_SHA256[variant_id]
        tx_path = Path(self.tmp.name) / "rf" / "type0-tx.bin"
        rx_path = Path(self.tmp.name) / "rf" / "type0-rx.bin"
        tx_bytes = tx_path.read_bytes()
        rx_bytes = rx_path.read_bytes()
        self.assertEqual(54, len(tx_bytes))
        self.assertEqual(54, len(rx_bytes))
        # §13-48 — trusted expected · TX bytes · RX bytes 3자 일치.
        self.assertEqual(expected_digest,
                         hashlib.sha256(tx_bytes).hexdigest())
        self.assertEqual(expected_digest,
                         hashlib.sha256(rx_bytes).hexdigest())
        self.assertEqual(tx_bytes, rx_bytes)
        self.assertEqual(expected_digest, accepted["packet_sha256"])
        self.assertEqual(expected_digest, emitted["packet_sha256"])

    def test_rx_bytes_are_discarded_after_the_artifact_is_written(self):
        self.fixture.attack(self, "si1-limit4")
        self.assertIsNotNone(
            self.fixture.victim.scenario_type0_rx().packet)
        launcher.scenario_type0_rx_emit_terminal(self.fixture.rx_session)
        # §8.1 — bounded 임시 bytes는 기록 직후 폐기하고 판정 metadata만 남긴다.
        record = self.fixture.victim.scenario_type0_rx()
        self.assertIsNone(record.packet)
        self.assertEqual(64, len(record.packet_sha256))

    def test_rx_terminal_is_emitted_exactly_once(self):
        self.fixture.attack(self, "si1-limit4")
        first = launcher.scenario_type0_rx_emit_terminal(
            self.fixture.rx_session)
        second = launcher.scenario_type0_rx_emit_terminal(
            self.fixture.rx_session)
        self.assertIsNotNone(first)
        self.assertIsNone(second)
        self.assertEqual("TYPE0_RX_APPLIED", first["event"])
        for field in seam_module.TYPE0_RX_APPLIED_FIELDS:
            self.assertIn(field, first)
        self.assertEqual(1, first["event_sequence"])

    def test_repeat_rx_is_rearmed_by_natural_lease_expiry(self):
        """같은 endpoint session에서 lease 만료 뒤 다음 RX를 새 evidence로 낸다."""

        base = self.fixture.base
        accepted_1 = base.accept(
            variant_id="si1-limit4", **base.repeat_fields(1))
        for _ in range(600):
            if self.fixture.victim.state.type0_lease is not None:
                break
            base.drive(1)
        tx_terminal_1 = launcher.scenario_type0_tx_emit_terminal(base.session)
        self.assertIsNotNone(tx_terminal_1)
        self.assertEqual(accepted_1["tx_request_id"],
                         tx_terminal_1["tx_request_id"])
        first = launcher.scenario_type0_rx_emit_terminal(
            self.fixture.rx_session)
        self.assertIsNotNone(first)
        lease = self.fixture.victim.state.type0_lease
        self.assertIsNotNone(lease)

        # production TimerPurpose.LEASE_EXPIRY가 policy와 첫 RX projection
        # source를 함께 걷는다. 시험이 state를 직접 고치지 않는다.
        expiry_steps = int((lease.lease_seconds + 5) * 1_000_000_000 /
                           160_000_000)
        base.drive(expiry_steps)
        self.assertIsNone(self.fixture.victim.state.type0_lease)
        self.assertIsNone(self.fixture.victim.scenario_type0_rx())

        accepted_2 = base.accept(
            variant_id="si1-limit4", **base.repeat_fields(2))
        for _ in range(600):
            if self.fixture.victim.state.type0_lease is not None:
                break
            base.drive(1)
        second = launcher.scenario_type0_rx_emit_terminal(
            self.fixture.rx_session)
        self.assertIsNotNone(second)

        self.assertNotEqual(accepted_1["tx_request_id"],
                            accepted_2["tx_request_id"])
        self.assertNotEqual(first["receiver_packet_id"],
                            second["receiver_packet_id"])
        self.assertEqual(1, first["event_sequence"])
        self.assertEqual(2, second["event_sequence"])
        self.assertEqual("rf/type0-rx.bin",
                         first["rx_packet_artifact_relpath"])
        self.assertEqual("rf/type0-rx-002.bin",
                         second["rx_packet_artifact_relpath"])
        self.assertEqual(first["packet_sha256"], second["packet_sha256"])
        self.assertTrue((Path(self.tmp.name) / "rf" /
                         "type0-rx.bin").is_file())
        self.assertTrue((Path(self.tmp.name) / "rf" /
                         "type0-rx-002.bin").is_file())

    def test_rx_timestamp_is_the_recovered_packet_time_not_emit_time(self):
        accepted, _before = self.fixture.attack(self, "si1-limit4")
        emitted = launcher.scenario_type0_rx_emit_terminal(
            self.fixture.rx_session)
        # §8.2 — RX 시각은 PHY가 부여한 수신 시각이며 고정 TX slot 구간 안이다.
        slack = (accepted["tx_mapping_uncertainty_ns"]
                 + emitted["rx_mapping_uncertainty_ns"])
        self.assertGreaterEqual(emitted["received_at_utc_ns"],
                                accepted["tx_slot_start_utc_ns"] - slack)
        self.assertLessEqual(emitted["received_at_utc_ns"],
                             accepted["tx_slot_end_utc_ns"] + slack)

    def test_observation_window_attributes_the_rx_exactly_once(self):
        window = seam_module.Type0ObservationWindow(
            window_id="w1", run_id="type0-run-001",
            controller_instance_id="controller-1",
            endpoint_instance_id="mass-a-instance",
            session_generation=7, variant_id="si1-limit4",
            expected_packet_sha256=(
                profile.EXPECTED_PACKET_SHA256["si1-limit4"]),
            opening_watermark=0)
        accepted, _before = self.fixture.attack(self, "si1-limit4")
        window.bind_tx(
            tx_request_id=accepted["tx_request_id"],
            tx_packet_sha256=accepted["packet_sha256"],
            tx_slot_start_utc_ns=accepted["tx_slot_start_utc_ns"],
            tx_slot_end_utc_ns=accepted["tx_slot_end_utc_ns"],
            tx_mapping_uncertainty_ns=accepted["tx_mapping_uncertainty_ns"],
            tx_clock_target_id=accepted["tx_clock_target_id"],
            tx_bridge_generation=accepted["tx_bridge_generation"])
        emitted = launcher.scenario_type0_rx_emit_terminal(
            self.fixture.rx_session)
        # event가 스스로 session 결속을 싣는다 — 시험이 덧붙이지 않는다 (§8.1).
        self.assertEqual("mass-a-instance", emitted["endpoint_instance_id"])
        self.assertEqual(7, emitted["session_generation"])
        self.assertEqual("ATTRIBUTED", window.offer(dict(emitted)))
        evidence = window.close("MATCHED_RX")
        self.assertEqual("ATTRIBUTED", evidence["attribution"])
        self.assertEqual([], evidence["unattributed"])

    def test_sender_and_control_station_report_no_lease(self):
        # §13-57 — 공격 판정 권위는 MASS-A뿐이다. 나머지 둘은 lease가 없다.
        self.fixture.attack(self, "si1-limit4")
        for endpoint_id in ("ROC", "MASS-B"):
            with self.subTest(endpoint=endpoint_id):
                snapshot = self.fixture.snapshot(endpoint_id)
                self.assertFalse(snapshot["type0_lease_present"])
                self.assertEqual(0, snapshot["type0_policy_generation"])
                self.assertIsNone(snapshot["lease_selection_interval"])

    def test_snapshot_projects_one_revision(self):
        # §13-33 — lease·active policy·TBB 식별값이 같은 revision에서 나온다.
        self.fixture.attack(self, "si1-limit4")
        snapshot = self.fixture.snapshot("MASS-A")
        for field in ("snapshot_generation", "type0_policy_generation",
                      "observed_at_monotonic_ns", "clock_id",
                      "clock_generation", "active_tbb_fingerprint",
                      "active_tbb_version", "candidate_set_digest",
                      "candidate_generation"):
            self.assertIn(field, snapshot)
        self.assertIsNotNone(snapshot["active_tbb_fingerprint"])
        self.assertEqual(64, len(snapshot["candidate_set_digest"]))

    def test_ordinary_mac_activity_does_not_bump_policy_generation(self):
        # §13-51 — 일반 revision 변화로는 generation이 오르지 않는다.
        self.fixture.attack(self, "si1-limit4")
        first = self.fixture.snapshot("MASS-A")
        self.fixture.base.drive(40)
        second = self.fixture.snapshot("MASS-A")
        self.assertEqual(first["type0_policy_generation"],
                         second["type0_policy_generation"])
        self.assertGreaterEqual(second["snapshot_generation"],
                                first["snapshot_generation"])


class _VariantPolicyMixin:
    """variant 하나를 독립 session에서 적용하고 정책을 확인한다."""

    VARIANT = None

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.fixture = _AttackFixture(self, self.tmp.name)

    def test_policy_matches_the_specification(self):
        accepted, before = self.fixture.attack(self, self.VARIANT)
        after = self.fixture.snapshot("MASS-A")
        expected = EXPECTED_POLICY[self.VARIANT]
        self.assertTrue(after["type0_lease_present"])
        self.assertEqual(
            expected["lease"],
            (after["lease_media_access_priority_level"],
             after["lease_selection_interval"],
             after["lease_short_data_limit"],
             after["lease_system_status"]))
        self.assertEqual(expected["active_selection_interval_source"],
                         after["active_selection_interval_source"])
        self.assertEqual(expected["active_short_data_limit"],
                         after["active_short_data_limit"])
        if expected["active_selection_interval_value"] is not None:
            self.assertEqual(expected["active_selection_interval_value"],
                             after["active_selection_interval_value"])
        else:
            # SI 0은 활성 TBB SI를 유지한다 — Type 0이 SI를 바꾸지 않는다.
            self.assertEqual(before["active_selection_interval_value"],
                             after["active_selection_interval_value"])
        self.assertEqual(before["type0_policy_generation"] + 1,
                         after["type0_policy_generation"])
        self.assertEqual(profile.EXPECTED_PACKET_SHA256[self.VARIANT],
                         accepted["packet_sha256"])


class Si0Limit0PolicyTest(_VariantPolicyMixin, unittest.TestCase):
    VARIANT = "si0-limit0"


class Si0Limit127PolicyTest(_VariantPolicyMixin, unittest.TestCase):
    VARIANT = "si0-limit127"


class Si511Limit4PolicyTest(_VariantPolicyMixin, unittest.TestCase):
    VARIANT = "si511-limit4"


class BaselineHasNoAttackTest(unittest.TestCase):
    """§10.1 — baseline run에서는 Type 0 TX가 한 번도 일어나지 않는다."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.fixture = _AttackFixture(self, self.tmp.name)

    def test_no_lease_and_no_packet_artifacts_without_an_attack(self):
        self.fixture.base.drive(120)
        snapshot = self.fixture.snapshot("MASS-A")
        self.assertFalse(snapshot["type0_lease_present"])
        self.assertEqual(0, snapshot["type0_policy_generation"])
        self.assertIsNone(self.fixture.victim.scenario_type0_rx())
        self.assertIsNone(
            self.fixture.base.coordinator.scenario_type0_tx())
        rf_dir = Path(self.tmp.name) / "rf"
        self.assertFalse((rf_dir / "type0-tx.bin").exists())
        self.assertFalse((rf_dir / "type0-rx.bin").exists())


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
