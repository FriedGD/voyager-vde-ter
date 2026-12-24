"""OTA PHY 수신 CFO 포락선 ±3000 Hz — 프로필 분리·합성 IQ 경계·오검출 방지·주입 경로·처리시간.

동축(프로필 미지정 호출)은 종전 ±2200 그대로다. OTA는 coarse·fine·잔여 CFO 보정·경계 판정이
모두 ±3000이어야 한다 (`synchronization.DEFAULT_CFO_SEARCH_MAX_HZ`·`cfo_search_max_hz`).
"""
from __future__ import annotations

import cmath
import math
import random
import time

import pytest

from tests.support.phy11 import canonical_packet, vector_samples
from vdeter.b210_system import rf_profiles
from vdeter.b210_system.phy_facade import DiagnosticPhyFacade, PhyDiagnosticSink
from vdeter.b210_system.rx_decode_worker import LaneDecoder
from vdeter.common.contracts.phy import PhyDecodeRequest
from vdeter.common.contracts.radio import SAMPLE_FORMAT_CF32LE, SampleBlock, SampleContinuity
from vdeter.common.identifiers import DeterministicIdSource, LinkId, PhysicalChannel
from vdeter.common.time import ClockDomain, TimePoint
from vdeter.phy import wideband
from vdeter.phy.burst import synchronization as sync
from vdeter.phy.burst.rrc import to_cf32le
from vdeter.phy.burst.synchronization import (
    DEFAULT_CFO_SEARCH_MAX_HZ,
    NoBurstDetected,
    SynchronizationFailed,
    acquire_candidates,
)
from vdeter.phy.receiver import (
    Phy11Receiver,
    resolve_cfo_search_max_hz,
    rx_cfo_search_envelope,
)
from vdeter.profiles.link_phy import build_combined_phy_profile_registry

L17_PACKET = bytes.fromhex("00000c010203040001017f14") + b"\x51" * 218 + bytes.fromhex("7db2d803")
L17_RATE = wideband.SAMPLE_RATE_HZ      # 307_200
L11_RATE = 76_800
UPPER = PhysicalChannel("VDETER_UPPER_100_TEST")
UTC = TimePoint(1_700_000_000, 0, ClockDomain.UTC, "ota-envelope-utc")
OTA = rf_profiles.OTA_PROFILE
COAX = rf_profiles.COAX_PROFILE


def _rotate(samples, cfo_hz, rate):
    return tuple(value * cmath.exp(1j * 2.0 * math.pi * cfo_hz * index / rate)
                 for index, value in enumerate(samples))


@pytest.fixture(scope="module")
def l17_samples():
    return wideband.encode_slot(17, L17_PACKET).samples


@pytest.fixture(scope="module")
def l11_samples():
    return vector_samples("tx_samples_v1.cf32le")


def _no_recovery(decode, expected_packet):
    """포락선 밖: 예외로 끝나거나(정상), 결과가 있더라도 기대 payload를 수락하면 안 된다."""
    try:
        result = decode()
    except Exception as error:  # noqa: BLE001 - 어떤 수신 실패 예외든 거부로 친다
        return type(error).__name__
    assert result.packet != expected_packet, "포락선 밖 입력이 기대 payload로 수락됐다"
    return "WRONG_PACKET_REJECTED_BY_CALLER"


# --- 프로필과 인자 -------------------------------------------------------------------------

def test_profiles_declare_phy_envelope_separately_from_the_calibration_bound():
    assert COAX.phy_cfo_search_max_hz == 2200.0 == float(DEFAULT_CFO_SEARCH_MAX_HZ)
    assert OTA.phy_cfo_search_max_hz == 3000.0
    # 보정 합격 상한(b_cfo)과 수신 포락선은 다른 필드다 — 둘 다 3000이어도 같은 양이 아니다.
    assert OTA.cfo_accept_bound_hz == 3000.0 and COAX.cfo_accept_bound_hz == 1800.0
    assert resolve_cfo_search_max_hz() == DEFAULT_CFO_SEARCH_MAX_HZ
    assert resolve_cfo_search_max_hz(3000.0) == 3000.0


@pytest.mark.parametrize("bad", [0, -1, float("nan"), float("inf")])
def test_invalid_envelope_is_rejected_before_any_search(bad, l17_samples):
    with pytest.raises(ValueError):
        acquire_candidates(l17_samples, body_symbols=wideband.BODY_SYMBOLS,
                           symbol_rate_hz=wideband.SYMBOL_RATE_HZ, cfo_search_max_hz=bad)


# --- 동축(기본 ±2200) 회귀 -----------------------------------------------------------------

@pytest.mark.parametrize("cfo_hz", [0, 2100, -2100])
def test_default_envelope_still_decodes_inside_2200(cfo_hz, l17_samples, l11_samples):
    w = wideband.WidebandReceiver().decode(_rotate(l17_samples, cfo_hz, L17_RATE), frozenset((17,)))
    assert w.packet == L17_PACKET and abs(w.cfo_hz - cfo_hz) <= 25.0
    l = Phy11Receiver().decode(_rotate(l11_samples, cfo_hz, L11_RATE))
    assert l.packet == canonical_packet() and abs(l.cfo_hz - cfo_hz) <= 25.0


@pytest.mark.parametrize("cfo_hz", [2300, -2600, 2950, 3000])
def test_default_envelope_still_rejects_beyond_2200(cfo_hz, l17_samples, l11_samples):
    kind_w = _no_recovery(
        lambda: wideband.WidebandReceiver().decode(_rotate(l17_samples, cfo_hz, L17_RATE), frozenset((17,))),
        L17_PACKET)
    kind_l = _no_recovery(lambda: Phy11Receiver().decode(_rotate(l11_samples, cfo_hz, L11_RATE)),
                          canonical_packet())
    assert kind_w in ("SynchronizationFailed", "NoBurstDetected")
    assert kind_l in ("SynchronizationFailed", "NoBurstDetected")


# --- OTA ±3000: 양·음, 종전 경계 부근, 새 경계 ---------------------------------------------

@pytest.mark.parametrize("cfo_hz", [2100, -2100, 2300, -2300, 2600, -2600, 2950, -2950, 3000, -3000])
def test_ota_envelope_decodes_both_signs_up_to_3000(cfo_hz, l17_samples, l11_samples):
    w = wideband.WidebandReceiver(cfo_search_max_hz=OTA.phy_cfo_search_max_hz).decode(
        _rotate(l17_samples, cfo_hz, L17_RATE), frozenset((17,)))
    assert w.packet == L17_PACKET and abs(w.cfo_hz - cfo_hz) <= 25.0
    l = Phy11Receiver(cfo_search_max_hz=OTA.phy_cfo_search_max_hz).decode(
        _rotate(l11_samples, cfo_hz, L11_RATE))
    assert l.packet == canonical_packet() and abs(l.cfo_hz - cfo_hz) <= 25.0


@pytest.mark.parametrize("cfo_hz", [3300, -3300, 3600])
def test_ota_envelope_rejects_beyond_3000_without_accepting_a_wrong_payload(cfo_hz, l17_samples, l11_samples):
    kind_w = _no_recovery(
        lambda: wideband.WidebandReceiver(cfo_search_max_hz=3000.0).decode(
            _rotate(l17_samples, cfo_hz, L17_RATE), frozenset((17,))), L17_PACKET)
    kind_l = _no_recovery(
        lambda: Phy11Receiver(cfo_search_max_hz=3000.0).decode(_rotate(l11_samples, cfo_hz, L11_RATE)),
        canonical_packet())
    assert kind_w != "WRONG_PACKET_REJECTED_BY_CALLER" and kind_l != "WRONG_PACKET_REJECTED_BY_CALLER"


def test_noise_only_input_is_no_burst_under_both_envelopes(l17_samples):
    rng = random.Random(1)
    noise = tuple(complex(rng.gauss(0.0, 0.01), rng.gauss(0.0, 0.01)) for _ in range(len(l17_samples)))
    for envelope in (None, 3000.0):
        with pytest.raises(NoBurstDetected):
            wideband.WidebandReceiver(cfo_search_max_hz=envelope).decode(noise, frozenset((17,)))
        with pytest.raises(NoBurstDetected):
            Phy11Receiver(cfo_search_max_hz=envelope).decode(noise[:2048])


def test_fine_and_residual_grids_use_the_same_envelope_not_only_coarse(l11_samples):
    """+2975 Hz: coarse 격자(50 Hz)만 넓히고 fine·잔여 보정이 2200에 묶이면 추정이 2200에 붙는다."""
    result = Phy11Receiver(cfo_search_max_hz=3000.0).decode(_rotate(l11_samples, 2975, L11_RATE))
    assert result.packet == canonical_packet() and abs(result.cfo_hz - 2975) <= 10.0
    acquisition = sync.acquire(_rotate(l11_samples, 2975, L11_RATE), cfo_search_max_hz=3000.0)
    assert abs(acquisition.cfo_hz - 2975) <= 10.0
    body = sync.equalize_body(acquisition, cfo_search_max_hz=3000.0)
    assert body.symbols and math.isfinite(body.noise_variance)


# --- 주입 경로: frozen MultiRatePhy를 거치는 facade·worker ---------------------------------

def _registry():
    registry = build_combined_phy_profile_registry().value
    assert registry.freeze().is_ok
    return registry


def _request(samples):
    return PhyDecodeRequest(
        channel=UPPER,
        samples=SampleBlock(sample_format=SAMPLE_FORMAT_CF32LE, sample_rate_hz=L17_RATE,
                            sample_count=len(samples), data=to_cf32le(samples),
                            first_sample_at=UTC, continuity=SampleContinuity.CONTIGUOUS),
        allowed_link_ids=(LinkId(17),),
    )


def _sink():
    sink = PhyDiagnosticSink(lane_index=0, lane_generation=0)
    sink.begin_window(("VDETER_UPPER_100_TEST", "clock", 0, 26_666_666), 1, 5_000_000_000)
    return sink


def test_context_injection_reaches_receivers_built_without_arguments(l11_samples):
    shifted = _rotate(l11_samples, 2800, L11_RATE)
    with pytest.raises((SynchronizationFailed, NoBurstDetected)):
        Phy11Receiver().decode(shifted)
    with rx_cfo_search_envelope(3000.0):
        assert Phy11Receiver().decode(shifted).packet == canonical_packet()
        # 인스턴스 명시값이 주입값보다 우선한다.
        with pytest.raises((SynchronizationFailed, NoBurstDetected)):
            Phy11Receiver(cfo_search_max_hz=2200).decode(shifted)
    with pytest.raises((SynchronizationFailed, NoBurstDetected)):
        Phy11Receiver().decode(shifted)   # 블록 밖에서는 기본으로 돌아간다


def test_ota_facade_recovers_2800_hz_and_records_profile_and_envelope(l17_samples):
    shifted = _rotate(l17_samples, 2800, L17_RATE)
    registry = _registry()
    default_facade = DiagnosticPhyFacade(registry, _Time(), DeterministicIdSource(0xA0), diagnostic_sink=_sink())
    default = default_facade.decode_samples(_request(shifted))
    assert default.is_err or not default.value.packets
    assert default_facade.cfo_search_max_hz == DEFAULT_CFO_SEARCH_MAX_HZ and default_facade.rf_profile_id is None

    sink = _sink()
    ota_facade = DiagnosticPhyFacade(
        registry, _Time(), DeterministicIdSource(0xA0), diagnostic_sink=sink,
        cfo_search_max_hz=OTA.phy_cfo_search_max_hz, rf_profile_id=OTA.lane_map_profile)
    result = ota_facade.decode_samples(_request(shifted))
    assert result.is_ok and len(result.value.packets) == 1
    assert result.value.packets[0].packet == L17_PACKET
    record = sink.records()[0]
    assert abs(record.cfo_hz - 2800) <= 25.0
    # 적용 프로필과 PHY 포락선을 추정값과 구분해 기록한다.
    assert record.cfo_search_max_hz == 3000.0 and record.rf_profile_id == "OTA_SINGLE_TX_RX_V1"
    # 포락선 밖(3300)은 OTA facade에서도 복원 0.
    beyond = ota_facade.decode_samples(_request(_rotate(l17_samples, 3300, L17_RATE)))
    assert beyond.is_err or not beyond.value.packets


def test_worker_decoder_applies_the_handed_envelope_or_keeps_the_default():
    worker = LaneDecoder(lane_index=0, lane_generation=1, id_source_kind="UUID4", id_source_seed=0,
                         cfo_search_max_hz=3000.0, rf_profile_id="OTA_SINGLE_TX_RX_V1")
    assert worker._facade.cfo_search_max_hz == 3000.0
    assert worker._facade.rf_profile_id == "OTA_SINGLE_TX_RX_V1"
    plain = LaneDecoder(lane_index=0, lane_generation=1, id_source_kind="UUID4", id_source_seed=0)
    assert plain._facade.cfo_search_max_hz == DEFAULT_CFO_SEARCH_MAX_HZ
    assert plain._facade.rf_profile_id is None


class _Time:
    def __init__(self):
        self._mono = TimePoint(10, 0, ClockDomain.MONOTONIC, "ota-envelope-mono")

    def now_utc(self):
        return UTC

    def now_monotonic(self):
        return self._mono


# --- 처리 시간: 포락선 확장 전후 -----------------------------------------------------------

def test_decode_time_growth_from_2200_to_3000_is_bounded(l17_samples, l11_samples, capsys):
    def measure(fn, repeats=2):
        best = math.inf
        for _ in range(repeats):
            start = time.perf_counter()
            fn()
            best = min(best, time.perf_counter() - start)
        return best
    w22 = measure(lambda: wideband.WidebandReceiver().decode(l17_samples, frozenset((17,))))
    w30 = measure(lambda: wideband.WidebandReceiver(cfo_search_max_hz=3000.0).decode(l17_samples, frozenset((17,))))
    l22 = measure(lambda: Phy11Receiver().decode(l11_samples))
    l30 = measure(lambda: Phy11Receiver(cfo_search_max_hz=3000.0).decode(l11_samples))
    with capsys.disabled():
        print(f"\n[decode-time] wideband 2200={w22:.3f}s 3000={w30:.3f}s ratio={w30 / w22:.2f}; "
              f"link11 2200={l22:.3f}s 3000={l30:.3f}s ratio={l30 / l22:.2f}")
    # coarse 격자는 89→121·177→241점(+36%)이지만 전체 복조 시간의 작은 몫이다. 2배를 넘으면 실패.
    assert w30 <= 2.0 * w22 and l30 <= 2.0 * l22
