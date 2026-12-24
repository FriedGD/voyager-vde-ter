"""무선(OTA) 전용 상대 CFO 추정 profile `OTA_TONE_ISOLATED_CFO_V1`.

동축 추정기(`cfo.estimate_block`·`estimate_burst`·`fit_path`: 전대역 lag-1, 최소 90 블록,
MAD 기반 u_k, 상한 1800)는 **그대로 둔다**. 호출자(`hw_operations.measure_cfo_path_rx`)가
RF 프로필이 무선일 때만 이 모듈을 명시적으로 고른다. 일반 추정기 프레임워크가 아니라
무선 전용의 분리된 구현이다.

블록(10 ms, 3,072 sample)마다:
  A. 기존 신호 검사 — `cfo.estimate_block`을 그대로 호출해 RMS·peak·clipping·tone/floor
     검사와 전대역 lag-1 값(`f_lag1_hz`, 비교 진단)을 얻는다. 거부 사유는 기존 이름 그대로다.
  B. 송신 톤 탐색 — periodic Hann 3,072-point DFT의 bin 50..450(기존 관측 대역 −20~+20 kHz)에서
     최대 bin `k0`를 찾고, 탐색 경계(±3 bin)·다른 스펙트럼 선(바닥 중앙값 +15 dB 이상)의
     상대 세기(탐색 대역 어디든 −10 dB 이내 → 모호, 4~8 bin 안 −20 dB 이내 → 근접 간섭)를 검사한다.
     측정 탐색 범위(±20 kHz)와 운용 허용 범위(±3000 Hz)는 다른 양이다 — +3500 Hz 톤은 bin 285로
     식별되어 f_block=+3500으로 측정되고, 판정은 `b_cfo > 상한`(한계 초과)으로 떨어진다.
  C. 정밀 추정 — Hann 스펙트럼에서 `k0±3` bin만 남기고(IFFT) lag-1 위상으로 `f_b`를 구한다
     (`OTA_ISOLATION_HALF_BINS`). 비교값으로 rectangular DFT의 Jacobsen 복소비 보간(Candan 유한 N
     보정)을 같은 `k0`에서 구한다. 두 값의 차이가 `OTA_MISMATCH_MAX_HZ`를 넘으면 블록 무효다.
     전대역 lag-1은 기록만 하고 판정에 쓰지 않는다(조용한 fallback 없음).
  D. 유효성 — A~C 중 하나라도 거부면 `valid=False`와 사유. 무효 블록을 0 Hz로 메우거나 추가
     수집하지 않으며 분모는 수집한 100 블록이다.

버스트: 유효 블록 `OTA_MIN_VALID_BLOCKS`(80) 이상이면 유효 블록 산포 검사
(`OTA_BLOCK_SPREAD_MAX_HZ`)를 거쳐 `f_k = median_even(f_b)`,
`u_k = max(10, 5.5755·MAD/√n + OTA_U_BIAS_MARGIN_HZ + median|f_b − f_interp|)`.
  - 5.5755 = 3(포함 계수) × 1.2533(중앙값 표준오차 √(π/2)) × 1.4826(MAD→σ): 유한 블록의 통계 오차.
  - `OTA_U_BIAS_MARGIN_HZ`(15 Hz): 합성 시험에서 측정한 계통 편향 예산 — 마스크 절단 ≤0.02 Hz,
    게이트 한계 SNR의 잡음 평균 편향 ≤0.7 Hz, 탐지되지 않는 ±3 bin 안 −20 dB 근접 간섭 ≤7 Hz,
    4~8 bin −20 dB 미만 스퍼 ≤1.8 Hz (합 ≈9.5 Hz, 여유 포함 15). **적용 범위**: tone/floor ≥20 dB
    (기존 게이트), 톤 ±3 bin 안에 −20 dB보다 센 간섭선이 없고, 블록 안에서 톤이 정상 상태일 때.
    이 범위 밖(예: −10 dB 근접 간섭)의 편향은 포착하지 못하며 u_k가 수학적 상한을 보장하지 않는다.
  - 두 추정값의 차이만으로 전체 오차를 대신하지 않는다 — 통계 항과 편향 예산을 더한다.

경로: `cfo.fit_path`(OLS `a+b·t`, `r_max`, 120 s horizon, `b_cfo`)를 재사용하고 그 뒤 추세
신뢰성 검사를 더한다 — 어느 burst의 잔차 `|f_k − (a+b·t_k)|`가 `max(100 Hz, 4·u_k)`를 넘으면
선형 추세가 자료와 맞지 않으므로 **측정 실패**다(한계 초과가 아니다). 판정은 세 가지로 구분한다:
`MEASUREMENT_FAILED`(예외) / `CFO_LIMIT_EXCEEDED`(유효 측정, b_cfo > 상한) / `PASS`.

파라미터는 구현 전 합성 IQ 시험으로 정했고
실장비 결과에 맞춰 조정하지 않는다. 두 추정기가 같은 IQ에서 일치한다는 사실만으로 정확성을
입증했다고 보지 않는다 — 참값이 알려진 합성 IQ에 대한 오차가 근거다.
"""

from __future__ import annotations

import math
from dataclasses import dataclass

from .cfo import (
    BLOCK_SAMPLES,
    BLOCKS_PER_BURST,
    CFO_ACCEPT_BOUND_HZ,
    F_TONE_HZ,
    FLOOR_BIN_HIGH,
    FLOOR_BIN_LOW,
    MAD_SCALE,
    MIN_UNCERTAINTY_HZ,
    PEAK_BIN_HIGH,
    PEAK_BIN_LOW,
    SAMPLE_RATE_HZ,
    CfoError,
    PathCfoFit,
    estimate_block,
    fit_path,
    median_even_binary64,
)

OTA_CFO_ALGORITHM_ID = "OTA_TONE_ISOLATED_CFO_V1"
OTA_CFO_ALGORITHM_VERSION = 1
OTA_MIN_VALID_BLOCKS = 80
OTA_WINDOW_ID = "HANN_PERIODIC_3072"
#: 톤 탐색 대역 — 기존 spectral gate의 관측 대역(bin 50..450 = 5~45 kHz, 톤 기준 −20~+20 kHz).
OTA_SEARCH_BIN_LOW = PEAK_BIN_LOW
OTA_SEARCH_BIN_HIGH = PEAK_BIN_HIGH
#: 탐색 경계 보호 — 최대 bin이 경계 3 bin 안이면 분리 대역이 관측 대역을 벗어나므로 식별 실패.
OTA_SEARCH_EDGE_GUARD_BINS = 3
#: 분리 대역 반폭 [bin] — Hann 주엽(±2 bin)이 톤 위치(±0.5 bin)에 상관없이 들어가는 최소 폭.
OTA_ISOLATION_HALF_BINS = 3
#: 2차 후보 탐색에서 제외하는 톤 주변 폭 [bin] (Hann 부엽은 2.5 bin 밖에서 ≤ −31 dB).
OTA_CANDIDATE_EXCLUDE_BINS = 3
#: 스펙트럼 "선"으로 보는 최소 바닥 대비 세기 [dB] — 400 bin 잡음 최대치(바닥 중앙값 +≈10 dB)보다 위.
OTA_LINE_OVER_FLOOR_MIN_DB = 15.0
#: 탐색 대역 어디든 톤 대비 이 값 이내의 다른 선이 있으면 톤 식별 모호.
OTA_AMBIGUITY_MARGIN_DB = 10.0
#: 톤에서 4..8 bin 안의 선이 톤 대비 이 값 이내면 분리 대역을 오염시키는 근접 간섭.
OTA_NEAR_BAND_BINS = 8
OTA_NEAR_BAND_MARGIN_DB = 20.0
#: 대역 분리 lag-1과 Jacobsen 보간의 허용 차 [Hz] — 게이트 한계 SNR 1,500회 합성에서 최대 59 Hz(≈10σ).
OTA_MISMATCH_MAX_HZ = 100.0
#: u_k의 계통 편향 예산 [Hz] (모듈 docstring의 적용 범위 참조).
OTA_U_BIAS_MARGIN_HZ = 15.0
#: 중앙값 표준오차 포함 계수 3 × √(π/2) × MAD→σ.
OTA_MEDIAN_SE_FACTOR = 3.0 * 1.2533 * MAD_SCALE
#: 유효 블록 산포(1.4826·MAD) 상한 [Hz] — 이보다 흩어지면 버스트 대표값이 뜻이 없다(측정 실패).
OTA_BLOCK_SPREAD_MAX_HZ = 300.0
#: 추세 신뢰성 — 잔차 > max(바닥 100 Hz = 1 bin, 4·u_k)면 선형 추세가 자료와 맞지 않는다.
OTA_FIT_RESIDUAL_FLOOR_HZ = 100.0
OTA_FIT_RESIDUAL_U_FACTOR = 4.0
#: 운용 허용 범위 ±3000 Hz(표시용). 측정 탐색 범위(±20 kHz)와 다르며 판정 상한은 호출자가 넘긴다.
OTA_OPERATING_RANGE_HZ = 3_000.0

VERDICT_PASS = "PASS"
VERDICT_LIMIT = "CFO_LIMIT_EXCEEDED"
VERDICT_FAILED = "MEASUREMENT_FAILED"

_BIN_HZ = SAMPLE_RATE_HZ / BLOCK_SAMPLES
_TONE_BIN = int(round(F_TONE_HZ / _BIN_HZ))
_CACHE = {}


def algorithm_record() -> dict:
    """증거에 싣는 알고리즘 식별·적용 설정 (판정값이 아니다)."""

    return {
        "id": OTA_CFO_ALGORITHM_ID,
        "version": OTA_CFO_ALGORITHM_VERSION,
        "min_valid_blocks": OTA_MIN_VALID_BLOCKS,
        "blocks_per_burst": BLOCKS_PER_BURST,
        "block_samples": BLOCK_SAMPLES,
        "window": OTA_WINDOW_ID,
        "search_bins": [OTA_SEARCH_BIN_LOW, OTA_SEARCH_BIN_HIGH],
        "search_range_hz": [(OTA_SEARCH_BIN_LOW - _TONE_BIN) * _BIN_HZ,
                            (OTA_SEARCH_BIN_HIGH - _TONE_BIN) * _BIN_HZ],
        "operating_range_hz": OTA_OPERATING_RANGE_HZ,
        "search_edge_guard_bins": OTA_SEARCH_EDGE_GUARD_BINS,
        "isolation_half_bins": OTA_ISOLATION_HALF_BINS,
        "isolation_half_hz": OTA_ISOLATION_HALF_BINS * _BIN_HZ,
        "candidate_exclude_bins": OTA_CANDIDATE_EXCLUDE_BINS,
        "line_over_floor_min_db": OTA_LINE_OVER_FLOOR_MIN_DB,
        "ambiguity_margin_db": OTA_AMBIGUITY_MARGIN_DB,
        "near_band_bins": OTA_NEAR_BAND_BINS,
        "near_band_margin_db": OTA_NEAR_BAND_MARGIN_DB,
        "mismatch_max_hz": OTA_MISMATCH_MAX_HZ,
        "interp": "JACOBSEN_COMPLEX_RATIO_RECTANGULAR_DFT_WITH_CANDAN_CORRECTION",
        "u_k": {"median_se_factor": OTA_MEDIAN_SE_FACTOR, "bias_margin_hz": OTA_U_BIAS_MARGIN_HZ,
                "plus": "median_abs_mismatch", "min_hz": MIN_UNCERTAINTY_HZ},
        "block_spread_max_hz": OTA_BLOCK_SPREAD_MAX_HZ,
        "fit": "cfo.fit_path (OLS a+b*t, r_max, horizon 120 s) reused",
        "trend_check": {"residual_floor_hz": OTA_FIT_RESIDUAL_FLOOR_HZ,
                        "residual_u_factor": OTA_FIT_RESIDUAL_U_FACTOR},
        "legacy_full_band_lag1": "recorded per block as f_lag1_hz for comparison only; never used for the verdict",
    }


@dataclass(frozen=True, slots=True)
class OtaBlockEstimate:
    """블록 하나의 무선 추정 결과. `valid`·`f_b_hz`·`reason`은 동축 `BlockEstimate`와 같은 뜻이다."""

    valid: bool
    f_b_hz: float | None          # 대역 분리 lag-1 (운영값)
    reason: str                   # VALID | 기존 사유 | OTA_* 사유
    legacy_reason: str            # `cfo.estimate_block`의 사유 그대로
    f_lag1_hz: float | None       # 기존 전대역 lag-1 (비교 진단, 판정 아님)
    f_fft_interp_hz: float | None
    mismatch_hz: float | None
    peak_bin: int | None
    coarse_hz: float | None
    tone_over_floor_db: float | None
    secondary_bin: int | None
    secondary_rel_db: float | None
    secondary_over_floor_db: float | None
    near_band_bin: int | None
    near_band_rel_db: float | None

    def evidence(self) -> dict:
        """블록 진단 행에 더하는 필드 (`summarize_cfo_burst(block_detail=True)`)."""

        def num(value):
            return None if value is None else round(float(value), 3)

        return {
            "algorithm_id": OTA_CFO_ALGORITHM_ID,
            "legacy_reason": self.legacy_reason,
            "f_lag1_hz": None if self.f_lag1_hz is None else repr(float(self.f_lag1_hz)),
            "f_fft_interp_hz": num(self.f_fft_interp_hz),
            "mismatch_hz": num(self.mismatch_hz),
            "ota_peak_bin": self.peak_bin,
            "ota_coarse_hz": num(self.coarse_hz),
            "tone_over_floor_db": num(self.tone_over_floor_db),
            "secondary_bin": self.secondary_bin,
            "secondary_rel_db": num(self.secondary_rel_db),
            "secondary_over_floor_db": num(self.secondary_over_floor_db),
            "near_band_bin": self.near_band_bin,
            "near_band_rel_db": num(self.near_band_rel_db),
        }


def _window(numpy):
    window = _CACHE.get("hann")
    if window is None:
        # periodic Hann (DFT 주기와 맞춤). numpy.hanning(N+1)[:-1].
        window = numpy.hanning(BLOCK_SAMPLES + 1)[:-1].astype(numpy.float64)
        _CACHE["hann"] = window
    return window


def _invalid(reason, legacy, **fields):
    base = dict(valid=False, f_b_hz=None, reason=reason, legacy_reason=legacy.reason,
                f_lag1_hz=legacy.f_b_hz, f_fft_interp_hz=None, mismatch_hz=None, peak_bin=None,
                coarse_hz=None, tone_over_floor_db=None, secondary_bin=None, secondary_rel_db=None,
                secondary_over_floor_db=None, near_band_bin=None, near_band_rel_db=None)
    base.update(fields)
    return OtaBlockEstimate(**base)


def estimate_block_ota(block_cf32le: bytes) -> OtaBlockEstimate:
    """무선 블록 추정 (모듈 docstring A~D)."""

    import numpy

    legacy = estimate_block(block_cf32le)  # 길이 검사·기존 게이트·전대역 lag-1 그대로
    if not legacy.valid:
        return _invalid(legacy.reason, legacy)

    x = numpy.frombuffer(block_cf32le, dtype="<c8").astype(numpy.complex128)
    tiny = 1e-300
    # --- B. 톤 탐색 (Hann) -------------------------------------------------------------------
    spectrum_hann = numpy.fft.fft(_window(numpy) * x, n=BLOCK_SAMPLES, norm=None)
    power = numpy.abs(spectrum_hann) ** 2
    lo, hi = OTA_SEARCH_BIN_LOW, OTA_SEARCH_BIN_HIGH
    band = power[lo:hi + 1]
    k0 = lo + int(numpy.argmax(band))
    p0 = float(power[k0])
    coarse_hz = (k0 - _TONE_BIN) * _BIN_HZ
    if p0 <= 0.0:
        return _invalid("OTA_SPECTRUM_DEGENERATE", legacy, peak_bin=k0, coarse_hz=coarse_hz)
    if k0 - lo < OTA_SEARCH_EDGE_GUARD_BINS or hi - k0 < OTA_SEARCH_EDGE_GUARD_BINS:
        return _invalid("OTA_TONE_AT_SEARCH_EDGE", legacy, peak_bin=k0, coarse_hz=coarse_hz)
    bins = numpy.arange(FLOOR_BIN_LOW, FLOOR_BIN_HIGH + 1)
    floor_values = power[FLOOR_BIN_LOW:FLOOR_BIN_HIGH + 1][
        numpy.abs(bins - k0) > OTA_CANDIDATE_EXCLUDE_BINS]
    floor = float(numpy.median(floor_values))
    if floor <= 0.0:
        return _invalid("OTA_SPECTRUM_DEGENERATE", legacy, peak_bin=k0, coarse_hz=coarse_hz)
    tone_over_floor_db = 10.0 * math.log10(p0 / floor)
    search_bins = numpy.arange(lo, hi + 1)
    distance = numpy.abs(search_bins - k0)
    outside = distance > OTA_CANDIDATE_EXCLUDE_BINS
    secondary_bin = int(search_bins[outside][int(numpy.argmax(band[outside]))])
    secondary_rel_db = 10.0 * math.log10(max(float(power[secondary_bin]), tiny) / p0)
    secondary_over_floor_db = 10.0 * math.log10(max(float(power[secondary_bin]), tiny) / floor)
    near = outside & (distance <= OTA_NEAR_BAND_BINS)
    near_band_bin = int(search_bins[near][int(numpy.argmax(band[near]))])
    near_band_rel_db = 10.0 * math.log10(max(float(power[near_band_bin]), tiny) / p0)
    near_band_over_floor_db = 10.0 * math.log10(max(float(power[near_band_bin]), tiny) / floor)
    found = dict(peak_bin=k0, coarse_hz=coarse_hz, tone_over_floor_db=tone_over_floor_db,
                 secondary_bin=secondary_bin, secondary_rel_db=secondary_rel_db,
                 secondary_over_floor_db=secondary_over_floor_db,
                 near_band_bin=near_band_bin, near_band_rel_db=near_band_rel_db)
    if (secondary_over_floor_db >= OTA_LINE_OVER_FLOOR_MIN_DB
            and secondary_rel_db >= -OTA_AMBIGUITY_MARGIN_DB):
        return _invalid("OTA_TONE_AMBIGUOUS", legacy, **found)
    if (near_band_over_floor_db >= OTA_LINE_OVER_FLOOR_MIN_DB
            and near_band_rel_db >= -OTA_NEAR_BAND_MARGIN_DB):
        return _invalid("OTA_NEAR_BAND_INTERFERER", legacy, **found)
    # --- C. 정밀 추정: 대역 분리 lag-1 (Hann) ↔ Jacobsen 보간 (rectangular) --------------------
    mask = numpy.zeros(BLOCK_SAMPLES, dtype=bool)
    mask[k0 - OTA_ISOLATION_HALF_BINS:k0 + OTA_ISOLATION_HALF_BINS + 1] = True
    isolated = numpy.fft.ifft(numpy.where(mask, spectrum_hann, 0.0), n=BLOCK_SAMPLES, norm=None)
    correlation = complex(numpy.sum(isolated[1:] * numpy.conj(isolated[:-1])))
    if correlation == 0 or not (math.isfinite(correlation.real) and math.isfinite(correlation.imag)):
        return _invalid("OTA_ISOLATION_DEGENERATE", legacy, **found)
    f_iso = SAMPLE_RATE_HZ / (2.0 * math.pi) * math.atan2(correlation.imag, correlation.real) - F_TONE_HZ
    spectrum_rect = numpy.fft.fft(x, n=BLOCK_SAMPLES, norm=None)
    left, centre, right = (complex(spectrum_rect[k0 - 1]), complex(spectrum_rect[k0]),
                           complex(spectrum_rect[k0 + 1]))
    denominator = 2.0 * centre - left - right
    if denominator == 0:
        return _invalid("OTA_INTERP_DEGENERATE", legacy, **found)
    delta = -((right - left) / denominator).real
    delta *= math.tan(math.pi / BLOCK_SAMPLES) / (math.pi / BLOCK_SAMPLES)  # Candan 유한 N 보정
    f_interp = (k0 + delta) * _BIN_HZ - F_TONE_HZ
    if not (math.isfinite(f_iso) and math.isfinite(f_interp)):
        return _invalid("OTA_NON_FINITE", legacy, **found)
    mismatch = abs(f_iso - f_interp)
    found.update(f_fft_interp_hz=f_interp, mismatch_hz=mismatch)
    if mismatch > OTA_MISMATCH_MAX_HZ:
        return _invalid("OTA_ESTIMATE_MISMATCH", legacy, **found)
    return OtaBlockEstimate(valid=True, f_b_hz=f_iso, reason="VALID", legacy_reason=legacy.reason,
                            f_lag1_hz=legacy.f_b_hz, **found)


@dataclass(frozen=True, slots=True)
class OtaBurstEstimate:
    """burst 대표값. `f_k_hz`·`u_k_hz`·`valid_block_count`·`block_estimates`는 `BurstEstimate`와 같다."""

    f_k_hz: float
    u_k_hz: float
    valid_block_count: int
    block_estimates: tuple
    u_stat_hz: float
    mad_hz: float
    block_spread_hz: float
    mismatch_median_hz: float
    reason_counts: dict

    def evidence(self) -> dict:
        return {
            "algorithm_id": OTA_CFO_ALGORITHM_ID,
            "min_valid_blocks": OTA_MIN_VALID_BLOCKS,
            "valid_blocks": self.valid_block_count,
            "invalid_blocks": BLOCKS_PER_BURST - self.valid_block_count,
            "reason_counts": dict(sorted(self.reason_counts.items())),
            "f_k": repr(float(self.f_k_hz)),
            "u_k": repr(float(self.u_k_hz)),
            "u_components": {"u_stat_hz": round(self.u_stat_hz, 3),
                             "bias_margin_hz": OTA_U_BIAS_MARGIN_HZ,
                             "mismatch_median_hz": round(self.mismatch_median_hz, 3),
                             "mad_hz": round(self.mad_hz, 3), "min_hz": MIN_UNCERTAINTY_HZ},
            "block_spread_hz": round(self.block_spread_hz, 3),
        }


def _reason_counts(estimates) -> dict:
    counts = {}
    for item in estimates:
        counts[item.reason] = counts.get(item.reason, 0) + 1
    return counts


def _burst_failure(message, reason, estimates):
    error = CfoError(message)
    # 판정은 그대로다. 거부 사유가 예외와 함께 사라지지 않도록 block 결과와 사유를 싣는다.
    error.block_estimates = tuple(estimates)
    error.ota_reason = reason
    error.ota_reason_counts = _reason_counts(estimates)
    return error


def estimate_burst_ota(burst_cf32le: bytes) -> OtaBurstEstimate:
    """1초(100 블록)의 무선 burst 대표값. 80 블록 미만·산포 초과는 측정 실패(CfoError)."""

    if len(burst_cf32le) != BLOCK_SAMPLES * BLOCKS_PER_BURST * 8:
        raise CfoError("burst는 정확히 1초(307,200 sample)여야 합니다")
    estimates = []
    for index in range(BLOCKS_PER_BURST):
        start = index * BLOCK_SAMPLES * 8
        estimates.append(estimate_block_ota(burst_cf32le[start:start + BLOCK_SAMPLES * 8]))
    valid = [item for item in estimates if item.valid]
    count = len(valid)
    if count < OTA_MIN_VALID_BLOCKS:
        raise _burst_failure(
            f"OTA 유효 block {count}/{BLOCKS_PER_BURST}: {OTA_MIN_VALID_BLOCKS}개 미만은 측정 실패입니다",
            "OTA_MIN_VALID_BLOCKS", estimates)
    values = [item.f_b_hz for item in valid]
    f_k = median_even_binary64(sorted(values))
    deviations = sorted(abs(value - f_k) for value in values)
    mad = median_even_binary64(deviations)
    spread = MAD_SCALE * mad
    if spread > OTA_BLOCK_SPREAD_MAX_HZ:
        raise _burst_failure(
            f"OTA 유효 block 산포 {spread:.1f} Hz > {OTA_BLOCK_SPREAD_MAX_HZ:.0f} Hz: burst 안에서 톤이 "
            "안정적이지 않아 대표값을 신뢰할 수 없습니다", "OTA_BURST_UNSTABLE", estimates)
    mismatch_median = median_even_binary64(sorted(item.mismatch_hz for item in valid))
    u_stat = OTA_MEDIAN_SE_FACTOR * mad / math.sqrt(count)
    u_k = max(MIN_UNCERTAINTY_HZ, u_stat + OTA_U_BIAS_MARGIN_HZ + mismatch_median)
    return OtaBurstEstimate(
        f_k_hz=f_k, u_k_hz=u_k, valid_block_count=count, block_estimates=tuple(estimates),
        u_stat_hz=u_stat, mad_hz=mad, block_spread_hz=spread, mismatch_median_hz=mismatch_median,
        reason_counts=_reason_counts(estimates))


@dataclass(frozen=True, slots=True)
class OtaPathJudgement:
    fit: PathCfoFit
    verdict: str          # PASS | CFO_LIMIT_EXCEEDED
    trend: dict           # 추세 신뢰성 검사 기록

    @property
    def passed(self) -> bool:
        return self.fit.passed


def judge_path_ota(
    burst_estimates, t_k_seconds, horizon_seconds: float,
    accept_bound_hz: float = CFO_ACCEPT_BOUND_HZ,
) -> OtaPathJudgement:
    """`fit_path` 재사용 + 추세 신뢰성 검사. 추세가 자료와 맞지 않으면 CfoError(측정 실패)."""

    fit = fit_path(burst_estimates, t_k_seconds, horizon_seconds, accept_bound_hz=accept_bound_hz)
    residuals = []
    limits = []
    offenders = []
    for index, (t, estimate) in enumerate(zip(t_k_seconds, burst_estimates)):
        residual = abs(estimate.f_k_hz - (fit.a_hz + fit.b_hz_per_s * t))
        limit = max(OTA_FIT_RESIDUAL_FLOOR_HZ, OTA_FIT_RESIDUAL_U_FACTOR * estimate.u_k_hz)
        residuals.append(residual)
        limits.append(limit)
        if residual > limit:
            offenders.append(index)
    trend = {
        "basis": "OTA_TREND_CHECK: residual |f_k-(a+b*t_k)| must be <= max(floor, factor*u_k) for every burst",
        "residual_floor_hz": OTA_FIT_RESIDUAL_FLOOR_HZ,
        "residual_u_factor": OTA_FIT_RESIDUAL_U_FACTOR,
        "residual_hz": [round(value, 3) for value in residuals],
        "limit_hz": [round(value, 3) for value in limits],
        "offending_burst_indices": offenders,
        "max_abs_f_k_hz": round(max(abs(e.f_k_hz) for e in burst_estimates), 3),
        "operating_range_hz": OTA_OPERATING_RANGE_HZ,
        "reliable": not offenders,
    }
    if offenders:
        error = CfoError(
            f"OTA 추세 부적합: burst {offenders}의 잔차가 max({OTA_FIT_RESIDUAL_FLOOR_HZ:.0f} Hz, "
            f"{OTA_FIT_RESIDUAL_U_FACTOR:.0f}·u_k)를 넘어 선형 추세를 신뢰할 수 없습니다")
        error.ota_reason = "OTA_TREND_UNRELIABLE"
        error.ota_trend = trend
        error.ota_fit = fit.evidence()
        raise error
    return OtaPathJudgement(fit=fit, verdict=VERDICT_PASS if fit.passed else VERDICT_LIMIT, trend=trend)


__all__ = (
    "OTA_CFO_ALGORITHM_ID",
    "OTA_CFO_ALGORITHM_VERSION",
    "OTA_MIN_VALID_BLOCKS",
    "OTA_MISMATCH_MAX_HZ",
    "OTA_U_BIAS_MARGIN_HZ",
    "OTA_OPERATING_RANGE_HZ",
    "VERDICT_FAILED",
    "VERDICT_LIMIT",
    "VERDICT_PASS",
    "OtaBlockEstimate",
    "OtaBurstEstimate",
    "OtaPathJudgement",
    "algorithm_record",
    "estimate_block_ota",
    "estimate_burst_ota",
    "judge_path_ota",
)
