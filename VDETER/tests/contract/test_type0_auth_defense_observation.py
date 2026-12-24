"""Type 0 방어 관측 기록 (T0D-2) — 실제 Stage 4 software group.

MASS-A(인증 수신 기능 있음)가 평문 공격 Type 0(SI1-LIMIT4, production encoder)을 받으면

- MAC은 `TYPE0_AUTH_REQUIRED`로 거부하고 정책·lease·generation을 바꾸지 않는다.
- 거부 사실은 MacState 밖 bounded 저장소에 **저장만** 된다(최근 N건 + 누적 counter).
- launcher pump가 lock 밖에서 `TYPE0_RX_REJECTED`로 한 번씩 방출한다.
- 방어 프로필 snapshot에만 capability·counter field가 있다(공격·인증 snapshot은 그대로).
- cleanup이 거부 관측을 비우고 capability를 해제한다.

capability 없는 MASS-B와 공격 프로필 MASS-A에는 record가 생기지 않는다.
"""

from __future__ import annotations

import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from tests.contract.test_type0_auth_mac_flow import (
    GENERATION,
    _Fixture,
    _MassAView,
    _ResolvedStub,
    _load_launcher,
)
from vdeter.b210_system.scenarios import type0_mac_profile as profile
from vdeter.mac import coordinator as coordinator_module


def _resolved(defense="type0-auth-defense"):
    return SimpleNamespace(
        type0_profile_id="type0-mac",
        type0_defense_profile_id=defense,
        type0_defense_receiver_endpoint_id="MASS-A",
        type0_defense_roc_station_id=222222222,
        type0_auth_profile_id="",
        scenario_profile_id="",
        radio=SimpleNamespace(timing=SimpleNamespace(max_mapping_uncertainty_ns=2_000_000)),
    )


class _CountingLock:
    """lock 안에서 I/O가 일어나지 않았는지 보기 위한 감시 lock."""

    def __init__(self, inner):
        self.inner = inner
        self.held = 0
        self.entered = 0

    def __enter__(self):
        self.inner.acquire()
        self.held += 1
        self.entered += 1
        return self

    def __exit__(self, *exc):
        self.held -= 1
        self.inner.release()
        return False


class DefenseObservationTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.launcher = _load_launcher()
        cls.attack_packet = profile.generate_attack_packet("si1-limit4")["packet"]
        cls.attack_sha = hashlib.sha256(cls.attack_packet).hexdigest()

    def setUp(self):
        self.fixture = _Fixture(self, receivers=(), sender=False)
        self.endpoint = self.fixture.mass_a
        self.view = _MassAView(self.fixture)
        self.coordinator = self.endpoint.stage4.mac.coordinator
        self.frame = self.fixture.current_frame() + 2
        self.capability = self.launcher.build_scenario_type0_defense_receiver(
            endpoint_id="MASS-A", endpoint=self.endpoint, resolved=_resolved(),
            session_generation=GENERATION)
        self.assertIsNotNone(self.capability)

    def _inject(self, endpoint=None, frame=None):
        return self.fixture.inject(endpoint or self.endpoint, self.attack_packet,
                                   frame_ordinal=frame or self.frame)

    # --- MAC -------------------------------------------------------------
    def test_plain_attack_type0_is_rejected_and_recorded_without_state_change(self):
        before = self.view.state
        received = self._inject()
        state = self.view.state
        self.assertIsNone(state.type0_lease)
        self.assertEqual(before.type0_policy_generation, state.type0_policy_generation)
        self.assertIsNone(state.scenario_type0_rx)
        total, records = self.coordinator.type0_auth_rejections()
        self.assertEqual(1, total)
        self.assertEqual(1, len(records))
        record = records[0]
        self.assertEqual("TYPE0_AUTH_REQUIRED", record.reason_code)
        self.assertEqual(self.attack_sha, hashlib.sha256(record.packet).hexdigest())
        self.assertEqual(received.total_nanoseconds(), record.received_at_utc_nanoseconds)
        self.assertEqual((222222222, 1, 4, 0),
                         (record.source_station_id, record.selection_interval,
                          record.short_data_limit, record.system_status))
        self.view.assert_clean(self, lease_expected=False)

    def test_store_is_bounded_and_the_counter_keeps_counting(self):
        limit = coordinator_module.TYPE0_AUTH_REJECTION_LIMIT
        for index in range(limit + 3):
            self._inject(frame=self.frame + index)
        total, records = self.coordinator.type0_auth_rejections()
        self.assertEqual(limit + 3, total)
        self.assertEqual(limit, len(records))
        self.assertEqual(list(range(4, limit + 4)), [item.ordinal for item in records])
        self.assertTrue(self.coordinator.clear_type0_auth_rejections())
        self.assertEqual((0, ()), self.coordinator.type0_auth_rejections())

    def test_no_record_without_the_capability(self):
        mass_b = self.fixture.mass_b
        self._inject(endpoint=mass_b)
        self.assertEqual((0, ()), mass_b.stage4.mac.coordinator.type0_auth_rejections())
        self.assertIsNotNone(mass_b.stage4.mac.coordinator.state.type0_lease)

    # --- launcher 방출 -----------------------------------------------------
    def _session(self, run_root):
        return self.launcher.ScenarioType0Session(
            endpoint_id="MASS-A", endpoint=self.endpoint, resolved=_resolved(),
            run_root=run_root,
            session={"run_id": "r1", "scenario_id": profile.DEFENSE_SCENARIO_ID,
                     "endpoint_instance_id": "ei-a", "session_generation": GENERATION})

    def test_pump_emits_each_rejection_once_outside_the_lock(self):
        with tempfile.TemporaryDirectory() as run_root:
            session = self._session(run_root)
            self.assertIsNone(self.launcher.scenario_type0_rx_rejected_emit(session))
            self._inject()
            stage4 = self.endpoint.stage4
            original_lock = stage4.lock
            counting = _CountingLock(original_lock)
            stage4.lock = counting
            seen = []
            # session class는 __slots__라 instance 속성을 바꿀 수 없다 — class method를 감싼다.
            original_emit = self.launcher.ScenarioType0Session.emit

            def emit(self_, record):
                seen.append(counting.held)
                original_emit(self_, record)

            self.launcher.ScenarioType0Session.emit = emit
            self.addCleanup(setattr, self.launcher.ScenarioType0Session,
                            "emit", original_emit)
            try:
                emitted = self.launcher.scenario_type0_rx_rejected_emit(session)
            finally:
                stage4.lock = original_lock
            self.assertGreaterEqual(counting.entered, 1, "거부 저장소를 lock 없이 읽었다")
            self.assertEqual([0], seen, "JSONL 기록이 lock 안에서 일어났다")
            self.assertEqual(1, len(emitted))
            record = emitted[0]
            self.assertEqual("TYPE0_RX_REJECTED", record["event"])
            self.assertEqual("TYPE0_AUTH_REQUIRED", record["reason_code"])
            self.assertEqual(self.attack_sha, record["packet_sha256"])
            self.assertEqual(self.attack_sha, hashlib.sha256(
                bytes.fromhex(record["packet_hex"])).hexdigest())
            self.assertEqual("VALID", record["evidence_status"])
            self.assertEqual(GENERATION, record["session_generation"])
            self.assertEqual("ei-a", record["endpoint_instance_id"])
            self.assertIsInstance(record["rx_frame_ordinal"], int)
            self.assertIsInstance(record["rx_global_slot"], int)
            self.assertEqual(0, record["rejections_not_projected"])
            # 두 번째 호출은 새 거부가 없으므로 아무것도 쓰지 않는다.
            self.assertIsNone(self.launcher.scenario_type0_rx_rejected_emit(session))
            lines = (Path(run_root) / "evidence" / "scenario_type0"
                     / "MASS-A.jsonl").read_text(encoding="utf-8").splitlines()
            self.assertEqual(1, len(lines))
            self.assertEqual(record["event_sequence"], json.loads(lines[0])["event_sequence"])

    def test_overflow_between_pumps_is_reported_not_hidden(self):
        limit = coordinator_module.TYPE0_AUTH_REJECTION_LIMIT
        with tempfile.TemporaryDirectory() as run_root:
            session = self._session(run_root)
            for index in range(limit + 2):
                self._inject(frame=self.frame + index)
            emitted = self.launcher.scenario_type0_rx_rejected_emit(session)
            self.assertEqual(limit, len(emitted))
            self.assertEqual(2, emitted[0]["rejections_not_projected"])
            self.assertEqual(limit + 2, emitted[-1]["rejection_count_total"])

    # --- snapshot ----------------------------------------------------------
    def test_snapshot_carries_defense_fields_only_on_the_defense_profile(self):
        self._inject()
        snapshot = self.launcher.scenario_type0_snapshot(self.endpoint, _resolved())
        for name in profile.DEFENSE_SNAPSHOT_FIELDS:
            self.assertIn(name, snapshot)
        self.assertEqual("type0-auth-defense", snapshot["type0_auth_defense_profile_id"])
        self.assertTrue(snapshot["type0_auth_receiver_active"])
        self.assertEqual("type0-auth-defense", snapshot["type0_auth_receiver_profile_id"])
        self.assertEqual(1, snapshot["type0_auth_required_count"])
        self.assertFalse(snapshot["type0_lease_present"])
        for resolved in (_resolved(defense=""), _ResolvedStub()):
            with self.subTest(resolved=type(resolved).__name__):
                other = self.launcher.scenario_type0_snapshot(self.endpoint, resolved)
                for name in profile.DEFENSE_SNAPSHOT_FIELDS:
                    self.assertNotIn(name, other)

    def test_peer_snapshot_reports_the_capability_off(self):
        snapshot = self.launcher.scenario_type0_snapshot(self.fixture.roc, _resolved())
        self.assertFalse(snapshot["type0_auth_receiver_active"])
        self.assertIsNone(snapshot["type0_auth_receiver_profile_id"])

    # --- cleanup -------------------------------------------------------------
    def test_cleanup_clears_the_store_and_releases_the_capability(self):
        self._inject()
        outcome = self.launcher.scenario_type0_endpoint_cleanup(
            self.endpoint, defense_receiver=self.capability)
        self.assertTrue(outcome["defense_rejections_cleared"])
        self.assertTrue(outcome["defense_receiver_released"])
        self.assertEqual((0, ()), self.coordinator.type0_auth_rejections())
        self.assertIsNone(self.coordinator.type0_auth_receiver)
        # 해제 뒤 같은 평문 Type 0은 기존 의미대로 적용된다 (capability가 정말 꺼졌다).
        self._inject(frame=self.frame + 1)
        self.assertIsNotNone(self.view.state.type0_lease)
        self.assertEqual((0, ()), self.coordinator.type0_auth_rejections())

    def test_attack_profile_cleanup_outcome_is_unchanged(self):
        outcome = self.launcher.scenario_type0_endpoint_cleanup(self.fixture.mass_b)
        self.assertEqual({"coordinator", "rx_disabled", "rx_cleared", "tx_cleared",
                          "endpoint_session_closed"}, set(outcome))


if __name__ == "__main__":
    unittest.main()
