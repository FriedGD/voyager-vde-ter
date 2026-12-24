"""Type 0 RX observation window 계약시험 (Type 0 명세 v1.7 §8.2).

닫는 반례 (§13):

- 42 observation window 이전·이후·digest 불일치 RX가 각각 `UNATTRIBUTED`로
     보존되고 acceptance에 미사용
- 43 TX 수락 응답 전에 도착한 일치 RX를 inbox가 보존하고 `tx_request_id` 결속 뒤
     정확히 한 번 귀속하며, 두 번째 일치 RX는 `AMBIGUOUS_PREACCEPT_RX`,
     불일치 RX는 즉시 `UNATTRIBUTED`
- 58 TX/RX digest가 같아도 RX 수신 시각이 고정 TX slot 허용창 밖이거나 clock
     mapping이 다르면 `UNATTRIBUTED`

핵심 원칙: Type 0 wire packet에는 run ID가 없으므로 digest 일치만으로 현재 mutation에
귀속하지 않는다. raw event는 삭제하지 않고 이유와 함께 보존한다.
"""

from __future__ import annotations

import unittest

from vdeter.b210_system.control_plane import scenario_type0 as seam_module
from vdeter.b210_system.scenarios import type0_mac_profile as profile

_DIGEST = profile.EXPECTED_PACKET_SHA256["si1-limit4"]
_OTHER_DIGEST = profile.EXPECTED_PACKET_SHA256["si0-limit0"]

_TX_START = 1_000_000_000
_TX_END = 1_000_026_666
_TX_UNCERTAINTY = 10_000_000
_RX_UNCERTAINTY = 10_000_000
_TARGET_CLOCK = "utc-bridge-1"
_BRIDGE_GENERATION = 4
_ENDPOINT_INSTANCE = "mass-a-instance"
_SESSION_GENERATION = 7
_WATERMARK = 5


def _window(**overrides):
    kwargs = {
        "window_id": "w1",
        "run_id": "type0-run-001",
        "controller_instance_id": "controller-1",
        "endpoint_instance_id": _ENDPOINT_INSTANCE,
        "session_generation": _SESSION_GENERATION,
        "variant_id": "si1-limit4",
        "expected_packet_sha256": _DIGEST,
        "opening_watermark": _WATERMARK,
    }
    kwargs.update(overrides)
    return seam_module.Type0ObservationWindow(**kwargs)


def _bind(window):
    return window.bind_tx(
        tx_request_id="tx-1", tx_packet_sha256=_DIGEST,
        tx_slot_start_utc_ns=_TX_START, tx_slot_end_utc_ns=_TX_END,
        tx_mapping_uncertainty_ns=_TX_UNCERTAINTY,
        tx_clock_target_id=_TARGET_CLOCK,
        tx_bridge_generation=_BRIDGE_GENERATION)


def _event(**overrides):
    event = {
        "event": seam_module.TYPE0_RX_APPLIED_EVENT,
        "endpoint_id": "MASS-A",
        "event_sequence": _WATERMARK + 1,
        "endpoint_instance_id": _ENDPOINT_INSTANCE,
        "session_generation": _SESSION_GENERATION,
        "packet_sha256": _DIGEST,
        "received_at_utc_ns": _TX_START + 1_000,
        "rx_clock_source_id": "hw-a",
        "rx_clock_target_id": _TARGET_CLOCK,
        "rx_bridge_generation": _BRIDGE_GENERATION,
        "rx_mapping_uncertainty_ns": _RX_UNCERTAINTY,
    }
    event.update(overrides)
    return event


class AttributionTest(unittest.TestCase):
    def test_matching_event_after_binding_is_attributed_once(self):
        window = _window()
        _bind(window)
        self.assertEqual("ATTRIBUTED", window.offer(_event()))
        self.assertIsNotNone(window.attributed)
        # 두 번째 event는 붙지 않고 보존된다.
        self.assertEqual("UNATTRIBUTED", window.offer(_event(event_sequence=9)))
        evidence = window.evidence()
        self.assertEqual("ATTRIBUTED", evidence["attribution"])
        self.assertEqual(1, len(evidence["unattributed"]))
        self.assertEqual("WINDOW_ALREADY_ATTRIBUTED",
                         evidence["unattributed"][0]["reason"])

    def test_event_at_or_before_watermark_is_unattributed(self):
        for sequence in (_WATERMARK, _WATERMARK - 1, 0):
            with self.subTest(sequence=sequence):
                window = _window()
                _bind(window)
                self.assertEqual("UNATTRIBUTED",
                                 window.offer(_event(event_sequence=sequence)))
                self.assertIsNone(window.attributed)
                self.assertEqual("BEFORE_WATERMARK",
                                 window.evidence()["unattributed"][0]["reason"])

    def test_digest_mismatch_is_unattributed(self):
        window = _window()
        _bind(window)
        self.assertEqual("UNATTRIBUTED",
                         window.offer(_event(packet_sha256=_OTHER_DIGEST)))
        self.assertEqual("DIGEST_MISMATCH",
                         window.evidence()["unattributed"][0]["reason"])

    def test_instance_and_generation_mismatch_is_unattributed(self):
        for overrides, reason in (
            ({"endpoint_instance_id": "other"}, "ENDPOINT_INSTANCE_MISMATCH"),
            ({"session_generation": _SESSION_GENERATION + 1},
             "SESSION_GENERATION_MISMATCH"),
        ):
            with self.subTest(overrides=overrides):
                window = _window()
                _bind(window)
                self.assertEqual("UNATTRIBUTED", window.offer(_event(**overrides)))
                self.assertIsNone(window.attributed)
                self.assertEqual(reason,
                                 window.evidence()["unattributed"][0]["reason"])

    def test_clock_mapping_mismatch_is_unattributed(self):
        # §13-58 — digest가 같아도 clock mapping이 다르면 귀속하지 않는다.
        for overrides, reason in (
            ({"rx_clock_target_id": "other-utc"}, "CLOCK_TARGET_MISMATCH"),
            ({"rx_bridge_generation": _BRIDGE_GENERATION + 1},
             "BRIDGE_GENERATION_MISMATCH"),
        ):
            with self.subTest(overrides=overrides):
                window = _window()
                _bind(window)
                self.assertEqual("UNATTRIBUTED", window.offer(_event(**overrides)))
                self.assertIsNone(window.attributed)
                self.assertEqual(reason,
                                 window.evidence()["unattributed"][0]["reason"])

    def test_rx_timestamp_outside_tx_slot_window_is_unattributed(self):
        # §13-58 — 허용창은 두 mapping 불확실도의 합만큼만 넓어진다.
        slack = _TX_UNCERTAINTY + _RX_UNCERTAINTY
        for received in (_TX_START - slack - 1, _TX_END + slack + 1):
            with self.subTest(received=received):
                window = _window()
                _bind(window)
                self.assertEqual(
                    "UNATTRIBUTED",
                    window.offer(_event(received_at_utc_ns=received)))
                self.assertEqual("OUTSIDE_TX_SLOT_WINDOW",
                                 window.evidence()["unattributed"][0]["reason"])

    def test_rx_timestamp_at_window_edges_is_attributed(self):
        slack = _TX_UNCERTAINTY + _RX_UNCERTAINTY
        for received in (_TX_START - slack, _TX_END + slack):
            with self.subTest(received=received):
                window = _window()
                _bind(window)
                self.assertEqual(
                    "ATTRIBUTED",
                    window.offer(_event(received_at_utc_ns=received)))

    def test_larger_rx_uncertainty_widens_the_window(self):
        window = _window()
        _bind(window)
        received = _TX_END + _TX_UNCERTAINTY + 50_000_000
        self.assertEqual(
            "ATTRIBUTED",
            window.offer(_event(received_at_utc_ns=received,
                                rx_mapping_uncertainty_ns=50_000_000)))

    def test_malformed_timestamps_are_unattributed(self):
        for overrides, reason in (
            ({"received_at_utc_ns": None}, "RX_TIMESTAMP_INVALID"),
            ({"received_at_utc_ns": True}, "RX_TIMESTAMP_INVALID"),
            ({"rx_mapping_uncertainty_ns": None}, "RX_UNCERTAINTY_INVALID"),
            ({"event_sequence": None}, "EVENT_SEQUENCE_INVALID"),
            ({"event_sequence": True}, "EVENT_SEQUENCE_INVALID"),
        ):
            with self.subTest(overrides=overrides):
                window = _window()
                _bind(window)
                self.assertEqual("UNATTRIBUTED", window.offer(_event(**overrides)))
                self.assertEqual(reason,
                                 window.evidence()["unattributed"][0]["reason"])


class PreAcceptInboxTest(unittest.TestCase):
    def test_matching_event_before_binding_is_staged_then_attributed_once(self):
        window = _window()
        self.assertEqual("STAGED_PREACCEPT", window.offer(_event()))
        self.assertIsNone(window.attributed)
        outcome = _bind(window)
        self.assertEqual("ATTRIBUTED", outcome)
        self.assertIsNotNone(window.attributed)
        self.assertEqual([], window.evidence()["unattributed"])

    def test_second_matching_event_before_binding_is_ambiguous(self):
        window = _window()
        window.offer(_event())
        with self.assertRaises(seam_module.ScenarioType0Error) as caught:
            window.offer(_event(event_sequence=_WATERMARK + 2))
        self.assertEqual("AMBIGUOUS_PREACCEPT_RX",
                         caught.exception.reason_code)
        # 두 번째 원문도 삭제하지 않고 보존한다.
        reasons = [item["reason"] for item in window.evidence()["unattributed"]]
        self.assertIn("AMBIGUOUS_PREACCEPT_RX", reasons)

    def test_mismatched_digest_before_binding_is_immediately_unattributed(self):
        window = _window()
        self.assertEqual("UNATTRIBUTED",
                         window.offer(_event(packet_sha256=_OTHER_DIGEST)))
        self.assertEqual("DIGEST_MISMATCH",
                         window.evidence()["unattributed"][0]["reason"])
        # inbox는 비어 있으므로 이후 일치 event가 정상 staging된다.
        self.assertEqual("STAGED_PREACCEPT", window.offer(_event()))

    def test_staged_event_still_fails_binding_rules_after_bind(self):
        # 수락 전에 보존했더라도 결속 뒤 규칙을 만족해야 귀속된다.
        window = _window()
        window.offer(_event(received_at_utc_ns=_TX_START - 10_000_000_000))
        outcome = _bind(window)
        self.assertEqual("UNATTRIBUTED", outcome)
        self.assertIsNone(window.attributed)
        self.assertEqual("OUTSIDE_TX_SLOT_WINDOW",
                         window.evidence()["unattributed"][0]["reason"])

    def test_close_before_binding_preserves_staged_event(self):
        window = _window()
        window.offer(_event())
        evidence = window.close("TX_TIMEOUT")
        self.assertEqual("UNATTRIBUTED", evidence["attribution"])
        self.assertEqual("CLOSED_BEFORE_TX_BINDING",
                         evidence["unattributed"][0]["reason"])
        self.assertEqual("TX_TIMEOUT", evidence["close_reason"])


class BindingDisciplineTest(unittest.TestCase):
    def test_tx_digest_must_match_trusted_expected(self):
        window = _window()
        with self.assertRaises(seam_module.ScenarioType0Error) as caught:
            window.bind_tx(
                tx_request_id="tx-1", tx_packet_sha256=_OTHER_DIGEST,
                tx_slot_start_utc_ns=_TX_START, tx_slot_end_utc_ns=_TX_END,
                tx_mapping_uncertainty_ns=_TX_UNCERTAINTY,
                tx_clock_target_id=_TARGET_CLOCK,
                tx_bridge_generation=_BRIDGE_GENERATION)
        self.assertEqual("PACKET_DIGEST_MISMATCH",
                         caught.exception.reason_code)
        self.assertFalse(window.bound)

    def test_double_binding_is_rejected(self):
        window = _window()
        _bind(window)
        with self.assertRaises(seam_module.ScenarioType0Error) as caught:
            _bind(window)
        self.assertEqual("WINDOW_ALREADY_BOUND", caught.exception.reason_code)

    def test_binding_after_close_is_rejected(self):
        window = _window()
        window.close("CLEANUP")
        with self.assertRaises(seam_module.ScenarioType0Error) as caught:
            _bind(window)
        self.assertEqual("WINDOW_ALREADY_CLOSED", caught.exception.reason_code)

    def test_events_after_close_are_unattributed(self):
        window = _window()
        _bind(window)
        window.close("TX_TERMINAL_FAILED")
        self.assertEqual("UNATTRIBUTED", window.offer(_event()))
        self.assertEqual("WINDOW_CLOSED",
                         window.evidence()["unattributed"][-1]["reason"])

    def test_unknown_variant_is_rejected(self):
        with self.assertRaises(seam_module.ScenarioType0Error):
            _window(variant_id="si1-limit5")

    def test_evidence_preserves_raw_events_unmodified(self):
        window = _window()
        _bind(window)
        original = _event(packet_sha256=_OTHER_DIGEST)
        snapshot = dict(original)
        window.offer(original)
        stored = window.evidence()["unattributed"][0]["event"]
        self.assertEqual(snapshot, stored)

    def test_close_is_idempotent_and_records_first_reason(self):
        window = _window()
        _bind(window)
        first = window.close("MATCHED_RX")
        second = window.close("CLEANUP")
        self.assertEqual("MATCHED_RX", first["close_reason"])
        self.assertEqual("MATCHED_RX", second["close_reason"])


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
