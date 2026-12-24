"""무선(OTA) 전용 CFO 추정기 `OTA_TONE_ISOLATED_CFO_V1` 소프트웨어 검증.

합성 IQ는 참값이 알려진 신호다. 여기서 보이는 것은 (1) 동축 추정기·최소 90 블록·상한 1800이 그대로인
것, (2) 무선 79/80/100 유효 블록 경계, (3) 알려진 양·음 CFO, ±3000 경계, 범위 밖 CFO의 식별,
(4) 톤 + DC·이미지·스퍼·잡음·약신호·다중 피크의 처리, (5) 추세 부적합·버스트 불안정의 측정 실패 구분,
(6) 새 u_k가 통계·편향·불일치를 반영하는 것, (7) 진단 저장 유무가 판정에 영향을 주지 않는 것,
(8) 실패 응답·stop 경로의 회귀 없음이다. 두 추정기가 같은 IQ에서 일치한다는 사실은 정확성의 근거로
쓰지 않는다 — 참값 대비 오차만 근거다. 합성 반례는 실장비 원인 확정이 아니다.
"""

from __future__ import annotations

import math

import numpy
import pytest

from vdeter.b210_system import cfo, cfo_ota, hw_operations
from vdeter.b210_system.cfo import (
    BLOCK_SAMPLES,
    BLOCKS_PER_BURST,
    PROBE_SAMPLES,
    CfoError,
    estimate_block,
    estimate_burst,
    fit_path,
)
from vdeter.b210_system.cfo_ota import (
    OTA_MIN_VALID_BLOCKS,
    OTA_MISMATCH_MAX_HZ,
    OTA_U_BIAS_MARGIN_HZ,
    VERDICT_LIMIT,
    VERDICT_PASS,
    estimate_block_ota,
    estimate_burst_ota,
    judge_path_ota,
)

from tests.unit.test_ota_cfo_failure_path import (  # noqa: F401 - autouse fixture 포함
    _RxWorker,
    _entry,
    _ops,
    _rf_off_clock,
    _write_cfo_plan,
)

FS = 307_200.0
A = 0.125
_N = numpy.arange(PROBE_SAMPLES)
T_K = [-6.8 * (9 - k) for k in range(10)]


def _tone(cfo_hz, *, amplitude=A, phase=0.0, samples=PROBE_SAMPLES, start=0):
    k = numpy.arange(start, start + samples)
    return amplitude * numpy.exp(1j * (2 * numpy.pi * (25_000.0 + cfo_hz) * k / FS + phase))


def _noise(samples, per_bin_snr_db, seed, amplitude=A):
    """rectangular 3072-point DFT에서 톤 피크(`amplitude`) 대비 평균 잡음 바닥이 `per_bin_snr_db` 아래인
    복소 백색 잡음. 게이트 한계(≈20 dB) 근처는 톤 진폭을 낮춰(0.02) clipping·peak 검사에 걸리지 않게 만든다."""

    rng = numpy.random.default_rng(seed)
    sigma2 = BLOCK_SAMPLES * amplitude * amplitude / 10 ** (per_bin_snr_db / 10)
    return math.sqrt(sigma2 / 2) * (rng.standard_normal(samples) + 1j * rng.standard_normal(samples))


def _bytes(signal):
    return signal.astype(numpy.complex64).tobytes()


def _burst(cfo_hz=0.0, *, dc=0.0, snr_db=None, seed=0, silent_blocks=0, extra=None, amplitude=A):
    signal = _tone(cfo_hz, amplitude=amplitude) + dc
    if extra is not None:
        signal = signal + extra
    if snr_db is not None:
        signal = signal + _noise(PROBE_SAMPLES, snr_db, seed, amplitude)
    if silent_blocks:
        signal[: silent_blocks * BLOCK_SAMPLES] = 0.0
    return _bytes(signal)


def _block(signal):
    return _bytes(signal[:BLOCK_SAMPLES])


def _fail(burst_bytes, estimator):
    with pytest.raises(CfoError) as info:
        estimator(burst_bytes)
    return info.value


# ============================== 1. 동축 보존 =================================================


def test_coax_estimator_constants_and_behaviour_are_untouched():
    assert cfo.MIN_VALID_BLOCKS == 90 and cfo.CFO_ACCEPT_BOUND_HZ == 1800.0
    assert OTA_MIN_VALID_BLOCKS == 80
    # 89 유효 블록은 동축 실패, 90은 통과 (기존 estimate_burst 그대로).
    error = _fail(_burst(0.0, silent_blocks=11), estimate_burst)
    assert "90개 미만" in str(error) and not hasattr(error, "ota_reason")
    passed = estimate_burst(_burst(0.0, silent_blocks=10))
    assert passed.valid_block_count == 90
    # 동축 u_k는 종전 MAD 식: 깨끗한 톤이면 하한 10 Hz.
    assert passed.u_k_hz == 10.0
    # 동축 측정 결과에는 무선 전용 필드가 없다 (기본 인자).
    worker = _RxWorker([_burst(0.0)] * 10)
    result = hw_operations.measure_cfo_path_rx(worker, _entry("C1", "ROC", "MASS-A"))
    assert "algorithm" not in result and "verdict" not in result and "trend_check" not in result
    assert all("ota" not in b for b in result["bursts"])


def test_coax_profile_run_cfo_keeps_the_legacy_estimator(tmp_path):
    tmp = str(tmp_path)
    # DC 반례: 동축 경로(STAGE7_C1_C6_TRIANGLE_V1)는 종전 전대역 lag-1 그대로 (편향 포함) 평가한다.
    worker = _RxWorker([_burst(0.0, dc=0.40 * A, snr_db=70)] * 10)
    ops = _ops(tmp, "MASS-A", worker)
    ops.resolved.lane_map_profile = "STAGE7_C1_C6_TRIANGLE_V1"
    sha = _write_cfo_plan(tmp, (("C1", "ROC", "MASS-A"),))
    passed = ops.run_cfo({"cfo_plan_sha256": sha})
    records = [e for e in ops.evidence if e["kind"] in ("cfo_rx", "cfo_rx_failed")]
    assert len(records) == 1 and "algorithm" not in records[0] and "verdict" not in records[0]
    assert passed is False and float(records[0]["fit"]["a"]) < -3000.0   # 종전 편향 그대로, 상한 1800


# ============================== 2. 무선 유효 블록 경계 79 / 80 / 100 ========================


@pytest.mark.parametrize("silent, valid, ok", [(21, 79, False), (20, 80, True), (0, 100, True)])
def test_ota_valid_block_boundary(silent, valid, ok):
    burst = _burst(321.0, silent_blocks=silent)
    if not ok:
        error = _fail(burst, estimate_burst_ota)
        assert error.ota_reason == "OTA_MIN_VALID_BLOCKS" and "80개 미만" in str(error)
        assert len(error.block_estimates) == BLOCKS_PER_BURST
        assert error.ota_reason_counts == {"SILENT": silent, "VALID": valid}
        return
    estimate = estimate_burst_ota(burst)
    assert estimate.valid_block_count == valid
    assert estimate.f_k_hz == pytest.approx(321.0, abs=0.5)
    assert estimate.reason_counts == ({"SILENT": silent, "VALID": valid} if silent else {"VALID": 100})
    # 분모는 수집한 100 블록이다 — 무효 블록을 0 Hz로 메우거나 추가 수집하지 않는다.
    assert len(estimate.block_estimates) == BLOCKS_PER_BURST
    assert all(b.f_b_hz is None for b in estimate.block_estimates[:silent])


# ============================== 3. 알려진 CFO·±3000 경계·범위 밖 ==============================


@pytest.mark.parametrize("cfo_hz", [0.0, 1234.5, -2500.0, 2999.5, -3000.0, 3000.0])
def test_known_cfo_is_measured_within_half_a_hertz(cfo_hz):
    estimate = estimate_burst_ota(_burst(cfo_hz, snr_db=40, seed=3))
    assert estimate.valid_block_count == 100
    assert abs(estimate.f_k_hz - cfo_hz) <= 0.5
    assert abs(estimate.f_k_hz - cfo_hz) <= estimate.u_k_hz


@pytest.mark.parametrize("cfo_hz", [3500.0, -3500.0, 7000.0])
def test_out_of_operating_range_tone_is_identified_not_clipped_and_judged_limit_exceeded(cfo_hz):
    bursts = [estimate_burst_ota(_burst(cfo_hz, snr_db=45, seed=k)) for k in range(10)]
    assert all(abs(b.f_k_hz - cfo_hz) <= 0.5 for b in bursts)       # ±3000 안으로 잘리지 않는다
    judgement = judge_path_ota(bursts, T_K, 120.0, accept_bound_hz=3000.0)
    assert judgement.verdict == VERDICT_LIMIT and judgement.fit.passed is False
    assert judgement.fit.b_cfo_hz > 3000.0 and judgement.trend["reliable"] is True
    assert judgement.trend["max_abs_f_k_hz"] == pytest.approx(abs(cfo_hz), abs=0.5)


def test_bound_boundary_counts_u_k_into_b_cfo():
    near = [estimate_burst_ota(_burst(2980.0)) for _ in range(10)]
    over = [estimate_burst_ota(_burst(2990.0)) for _ in range(10)]
    assert judge_path_ota(near, T_K, 120.0, accept_bound_hz=3000.0).verdict == VERDICT_PASS
    # 2990 + u_k(≥15) > 3000: 참값은 안이지만 오차를 더한 b_cfo가 상한을 넘으면 한계 초과다.
    assert judge_path_ota(over, T_K, 120.0, accept_bound_hz=3000.0).verdict == VERDICT_LIMIT


# ============================== 4. 이전 분석의 합성 반례 ======================================


def test_counterexample_dc_biases_legacy_to_minus_3352_but_ota_measures_zero():
    burst = _burst(0.0, dc=0.40 * A, snr_db=70, seed=5)
    legacy = estimate_burst(burst)
    new = estimate_burst_ota(burst)
    assert legacy.f_k_hz == pytest.approx(-3352.0, abs=60.0)      # 기존 전대역 lag-1의 DC 편향
    assert abs(new.f_k_hz) <= 1.0 and new.valid_block_count == 100
    assert all(abs(b.f_lag1_hz - legacy.f_k_hz) < 60.0 for b in new.block_estimates)  # 비교 진단으로 보존
    judgement = judge_path_ota([new] * 10, T_K, 120.0, accept_bound_hz=3000.0)
    assert judgement.verdict == VERDICT_PASS


def test_counterexample_plus_3500_wrongly_passes_legacy_but_ota_rejects_as_limit_exceeded():
    burst = _burst(3500.0, dc=0.40 * A, snr_db=70, seed=6)
    legacy = estimate_burst(burst)
    new = estimate_burst_ota(burst)
    assert legacy.f_k_hz == pytest.approx(-289.0, abs=60.0)       # 기존 추정은 정상 범위처럼 보인다
    assert fit_path([legacy] * 10, T_K, 120.0, accept_bound_hz=3000.0).passed is True
    assert new.f_k_hz == pytest.approx(3500.0, abs=1.0)
    judgement = judge_path_ota([new] * 10, T_K, 120.0, accept_bound_hz=3000.0)
    assert judgement.verdict == VERDICT_LIMIT and judgement.fit.passed is False


# ============================== 5. DC·이미지·스퍼·잡음·약신호·다중 피크 ==========================


def test_negative_image_does_not_bias_the_ota_estimate():
    image = numpy.conj(_tone(0.0, amplitude=A * 0.1))     # −25 kHz, −20 dB
    burst = _burst(0.0, extra=image, snr_db=70)
    legacy = estimate_burst(burst)
    new = estimate_burst_ota(burst)
    assert abs(legacy.f_k_hz) > 300.0 and abs(new.f_k_hz) <= 1.0


@pytest.mark.parametrize("offset_hz, rel_db, reason", [
    (3000.0, -6.0, "OTA_TONE_AMBIGUOUS"),          # 탐색 대역 안 −10 dB 이내의 다른 선
    (500.0, -15.0, "OTA_NEAR_BAND_INTERFERER"),    # 4~8 bin 안 −20 dB 이내
    (500.0, -25.0, "VALID"),                       # 근접이지만 −20 dB 밑: 유효, 편향 ≤ 3 Hz
    (1200.0, -12.0, "VALID"),                      # 9 bin 밖 −10 dB 밑: 유효
])
def test_spectral_lines_are_classified_by_level_and_distance(offset_hz, rel_db, reason):
    spur = _tone(offset_hz, amplitude=A * 10 ** (rel_db / 20), phase=1.0)
    estimate = estimate_block_ota(_block(_tone(0.0) + spur + _noise(PROBE_SAMPLES, 60, 7)))
    assert estimate.reason == reason and estimate.valid == (reason == "VALID")
    assert estimate.legacy_reason == "VALID"                    # 기존 검사는 통과했다 — 새 검사와 구분
    if estimate.valid:
        assert abs(estimate.f_b_hz) <= 3.0
    else:
        assert estimate.f_b_hz is None and estimate.f_lag1_hz is not None


def test_equal_tones_two_bins_apart_fail_the_estimate_mismatch_check():
    estimate = estimate_block_ota(_block(_tone(0.0) + _tone(220.0, phase=1.0) + _noise(PROBE_SAMPLES, 60, 8)))
    assert estimate.reason == "OTA_ESTIMATE_MISMATCH" and estimate.valid is False
    assert estimate.mismatch_hz > OTA_MISMATCH_MAX_HZ
    # 큰 불일치를 평균으로 없애지 않는다: 블록은 무효이고 f_b는 없다.
    assert estimate.f_b_hz is None and estimate.f_fft_interp_hz is not None


def test_equal_tones_far_apart_are_ambiguous_not_averaged():
    estimate = estimate_block_ota(_block(_tone(0.0) + _tone(500.0, phase=1.0) + _noise(PROBE_SAMPLES, 60, 9)))
    assert estimate.reason == "OTA_TONE_AMBIGUOUS" and estimate.secondary_rel_db > -1.0


def test_noise_only_weak_and_out_of_band_tones_fail_with_the_legacy_reason():
    noise_only = _bytes(_noise(PROBE_SAMPLES, 10, 10) * 0.01)
    assert estimate_block_ota(noise_only[:BLOCK_SAMPLES * 8]).reason in ("TONE_RATIO_LOW", "RMS_OUT_OF_RANGE")
    weak = _bytes(_tone(0.0, amplitude=0.001))
    assert estimate_block_ota(weak[:BLOCK_SAMPLES * 8]).reason == "RMS_OUT_OF_RANGE"
    far = _bytes(_tone(20_200.0) + _noise(PROBE_SAMPLES, 60, 11))     # bin 452: 관측 대역 밖
    assert estimate_block_ota(far[:BLOCK_SAMPLES * 8]).reason == "TONE_RATIO_LOW"
    error = _fail(noise_only, estimate_burst_ota)
    assert error.ota_reason == "OTA_MIN_VALID_BLOCKS"


def test_tone_at_the_search_edge_is_an_identification_failure_even_though_legacy_passes():
    edge = _bytes(_tone(19_800.0) + _noise(PROBE_SAMPLES, 60, 12))   # bin 448
    estimate = estimate_block_ota(edge[:BLOCK_SAMPLES * 8])
    assert estimate.reason == "OTA_TONE_AT_SEARCH_EDGE" and estimate.legacy_reason == "VALID"
    assert estimate.peak_bin == 448 and estimate.coarse_hz == 19_800.0


def test_low_snr_at_the_legacy_gate_limit_still_yields_valid_blocks_and_covers_the_truth():
    # 톤/바닥 ≈ 20 dB(기존 게이트 한계 부근)에서 유효 블록 ≥80이고 |f_k − 참| ≤ u_k.
    covered = 0
    for seed in range(8):
        truth = -1500.0 + 400.0 * seed
        estimate = estimate_burst_ota(_burst(truth, snr_db=21.0, seed=100 + seed, amplitude=0.02))
        assert estimate.valid_block_count >= OTA_MIN_VALID_BLOCKS
        covered += abs(estimate.f_k_hz - truth) <= estimate.u_k_hz
        assert estimate.u_stat_hz > 0.5 and estimate.mismatch_median_hz > 0.5
    assert covered == 8


# ============================== 6. u_k 구성과 추세·버스트 신뢰성 ===============================


def test_u_k_adds_statistics_bias_margin_and_mismatch_and_never_shrinks_below_the_margin():
    clean = estimate_burst_ota(_burst(0.0))
    noisy = estimate_burst_ota(_burst(0.0, snr_db=22.0, seed=21, amplitude=0.02))
    assert clean.u_k_hz == pytest.approx(OTA_U_BIAS_MARGIN_HZ + clean.u_stat_hz + clean.mismatch_median_hz)
    assert clean.u_k_hz >= OTA_U_BIAS_MARGIN_HZ >= 10.0
    assert noisy.u_k_hz > clean.u_k_hz
    assert noisy.evidence()["u_components"]["bias_margin_hz"] == OTA_U_BIAS_MARGIN_HZ
    # 두 추정값의 차이만으로 전체 오차를 대신하지 않는다 — mismatch 항은 전체의 일부다.
    assert noisy.u_k_hz > noisy.mismatch_median_hz
    legacy = estimate_burst(_burst(0.0, snr_db=22.0, seed=21, amplitude=0.02))
    assert legacy.u_k_hz > noisy.u_k_hz > 0       # 종전 MAD u_k는 전대역 잡음으로 훨씬 크지만 편향은 못 본다


def test_abrupt_step_between_bursts_is_a_measurement_failure_not_a_pass_or_limit():
    cfos = [0.0] * 5 + [400.0] * 5
    bursts = [estimate_burst_ota(_burst(c)) for c in cfos]
    error = _fail((bursts, T_K), lambda args: judge_path_ota(args[0], args[1], 120.0, accept_bound_hz=3000.0))
    assert error.ota_reason == "OTA_TREND_UNRELIABLE"
    assert error.ota_trend["reliable"] is False and error.ota_trend["offending_burst_indices"]
    assert float(error.ota_fit["b_cfo"]) < 3000.0     # 상한으로는 통과했을 값이지만 측정 실패로 구분한다


def test_smooth_drift_within_the_residual_floor_passes_the_trend_check():
    bursts = [estimate_burst_ota(_burst(50.0 + 1.0 * t)) for t in T_K]      # 1 Hz/s 선형
    judgement = judge_path_ota(bursts, T_K, 120.0, accept_bound_hz=3000.0)
    assert judgement.verdict == VERDICT_PASS and judgement.trend["reliable"]
    assert max(judgement.trend["residual_hz"]) < 5.0
    assert judgement.fit.b_hz_per_s == pytest.approx(1.0, abs=0.05)


def test_frequency_hop_inside_a_burst_is_unstable_not_averaged():
    half = PROBE_SAMPLES // 2
    signal = numpy.concatenate([_tone(1500.0, samples=half), _tone(-1500.0, samples=half, start=half)])
    error = _fail(_bytes(signal), estimate_burst_ota)
    assert error.ota_reason == "OTA_BURST_UNSTABLE"
    assert len(error.block_estimates) == BLOCKS_PER_BURST


# ============================== 7. 진단 저장 on/off·증거 필드·실패 경로 =========================


def test_block_detail_flag_does_not_change_the_ota_verdict():
    bursts = [_burst(c, snr_db=35, seed=k) for k, c in enumerate([0.0, 20.0, -20.0, 10.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0])]
    plain = hw_operations.measure_cfo_path_rx(_RxWorker(list(bursts)), _entry(), accept_bound_hz=3000.0,
                                              ota_estimator=True)
    detail = hw_operations.measure_cfo_path_rx(_RxWorker(list(bursts)), _entry(), accept_bound_hz=3000.0,
                                               ota_estimator=True, block_detail=True)
    for key in ("fit", "b_cfo_hz", "passed", "estimates", "raw_iq_sha256", "verdict", "trend_check", "algorithm"):
        assert plain[key] == detail[key]
    assert plain["verdict"] == VERDICT_PASS and plain["algorithm"]["id"] == "OTA_TONE_ISOLATED_CFO_V1"
    assert plain["algorithm"]["min_valid_blocks"] == 80
    assert all("blocks" not in b for b in plain["bursts"])
    row = detail["bursts"][1]["blocks"][7]
    assert {"f_block_hz", "f_lag1_hz", "f_fft_interp_hz", "mismatch_hz", "legacy_reason",
            "ota_peak_bin", "secondary_rel_db", "near_band_rel_db", "tone_over_floor_db"} <= set(row)
    assert row["algorithm_id"] == "OTA_TONE_ISOLATED_CFO_V1" and row["legacy_reason"] == "VALID"
    expected = estimate_block_ota(bursts[1][7 * BLOCK_SAMPLES * 8:8 * BLOCK_SAMPLES * 8])
    legacy = estimate_block(bursts[1][7 * BLOCK_SAMPLES * 8:8 * BLOCK_SAMPLES * 8])
    assert float(row["f_block_hz"]) == expected.f_b_hz and float(row["f_lag1_hz"]) == legacy.f_b_hz
    assert detail["bursts"][1]["ota"]["u_components"]["bias_margin_hz"] == OTA_U_BIAS_MARGIN_HZ


def test_ota_run_cfo_records_algorithm_verdict_and_measurement_failure_reason(tmp_path):
    tmp = str(tmp_path)
    # 통과 경로
    ops = _ops(tmp, "MASS-A", _RxWorker([_burst(100.0)] * 10))
    sha = _write_cfo_plan(tmp, (("C1", "ROC", "MASS-A"),))
    assert ops.run_cfo({"cfo_plan_sha256": sha}) is True
    (record,) = [e for e in ops.evidence if e["kind"] == "cfo_rx"]
    assert record["verdict"] == VERDICT_PASS and record["algorithm"]["id"] == "OTA_TONE_ISOLATED_CFO_V1"
    assert record["trend_check"]["reliable"] is True and record["estimates"][0]["valid_blocks"] == 100
    assert float(record["fit"]["a"]) == pytest.approx(100.0, abs=0.5)
    # 측정 실패(추세 부적합): 기존 실패 경로 그대로 cfo_rx_failed·stage FIT, 판정 구분 필드 추가
    ops = _ops(tmp, "MASS-B", _RxWorker([_burst(0.0)] * 5 + [_burst(500.0)] * 5))
    sha = _write_cfo_plan(tmp, (("C3", "ROC", "MASS-B"),))
    assert ops.run_cfo({"cfo_plan_sha256": sha}) is False
    (failure,) = [e for e in ops.evidence if e["kind"] == "cfo_rx_failed"]
    assert failure["stage"] == "FIT" and failure["verdict"] == "MEASUREMENT_FAILED"
    assert failure["ota_reason"] == "OTA_TREND_UNRELIABLE" and failure["trend_check"]["offending_burst_indices"]
    assert failure["algorithm"]["min_valid_blocks"] == 80 and failure["fit"] is not None
    # 측정 실패(80 블록 미만): stage ESTIMATE, 사유별 블록 수
    ops = _ops(tmp, "MASS-B", _RxWorker([_burst(0.0, silent_blocks=25)] * 10))
    sha = _write_cfo_plan(tmp, (("C3", "ROC", "MASS-B"),))
    assert ops.run_cfo({"cfo_plan_sha256": sha}) is False
    (failure,) = [e for e in ops.evidence if e["kind"] == "cfo_rx_failed"]
    assert failure["stage"] == "ESTIMATE" and failure["ota_reason"] == "OTA_MIN_VALID_BLOCKS"
    assert failure["ota_reason_counts"] == {"SILENT": 25, "VALID": 75}
    assert failure["bursts"][0]["ota_reason"] == "OTA_MIN_VALID_BLOCKS"
    # 한계 초과: 유효 측정이지만 b_cfo > 3000 — 실패 기록이 아니라 passed False
    ops = _ops(tmp, "MASS-B", _RxWorker([_burst(3400.0)] * 10))
    sha = _write_cfo_plan(tmp, (("C3", "ROC", "MASS-B"),))
    assert ops.run_cfo({"cfo_plan_sha256": sha}) is False
    (record,) = [e for e in ops.evidence if e["kind"] == "cfo_rx"]
    assert record["verdict"] == VERDICT_LIMIT and record["passed"] is False
    assert float(record["fit"]["a"]) == pytest.approx(3400.0, abs=0.5)
