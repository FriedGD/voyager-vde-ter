"""Stage 7 Pi-side 실측 연산 (`stage7` §9.2, §9.3, §13.2, §13.3).

runtime client의 `operations` 실제 구현에 쓰이는 프리미티브다. Linux
`CLOCK_MONOTONIC_RAW`와 dual-lane worker RPC를 사용하며 Windows에서는 import만
가능하다 (실행은 Pi 전용).
"""

from __future__ import annotations

import hashlib
import math
import struct
import time as _time
from dataclasses import dataclass

from .canonical_json import encode_canonical_json
from .cfo import CFO_ACCEPT_BOUND_HZ, estimate_burst, fit_path, generate_probe_vector
from .cfo_ota import (
    VERDICT_FAILED,
    VERDICT_LIMIT,
    VERDICT_PASS,
    algorithm_record as ota_algorithm_record,
    estimate_burst_ota,
    judge_path_ota,
)
from .time_bridge import (
    BracketObservation,
    MAX_BRACKET_NS,
    TimeBridgeError,
    fit_affine,
    select_utc_anchor,
    verify_round_trip,
)

DEVICE_RATE = 307_200
SLOT_SAMPLES = 8_192
PROBE_SAMPLES = 307_200
PROBE_DURATION_NS = 1_000_000_000
MIN_PROBE_SPAN_NS = 60_000_000_000


def read_monotonic_raw_ns() -> int:
    return _time.clock_gettime_ns(_time.CLOCK_MONOTONIC_RAW)  # type: ignore[attr-defined]


def read_realtime_ns() -> int:
    return _time.clock_gettime_ns(_time.CLOCK_REALTIME)  # type: ignore[attr-defined]


def collect_utc_anchor():
    """§13.1: bracket 8회 중 최소 폭 하나 (`≤2,000,000 ns`)."""

    brackets = []
    for _ in range(8):
        raw_before = read_monotonic_raw_ns()
        utc_sample = read_realtime_ns()
        raw_after = read_monotonic_raw_ns()
        brackets.append((raw_before, utc_sample, raw_after))
    return select_utc_anchor(brackets)


#: §13.1 단일 host 공통 anchor. 한 세션의 endpoint들은 coordinator가 한 번 수집한 (UTC, RAW)
#: anchor를 정수 그대로 쓴다. endpoint마다 따로 수집하면 그 사이에 `CLOCK_REALTIME`이
#: `CLOCK_MONOTONIC_RAW`에 대해 움직인 만큼 같은 UTC label이 서로 다른 host raw 시각을 가리킨다.
HOST_TIME_ANCHOR_PROFILE = "STAGE7_SINGLE_HOST_COMMON_UTC_ANCHOR_V1"


def _read_host_text(path: str):
    try:
        with open(path, "r", encoding="ascii") as handle:
            return handle.read().strip() or None
    except OSError:
        return None


def host_clock_identity() -> dict:
    """이 process가 보는 kernel clock domain의 identity (§13.1).

    `CLOCK_MONOTONIC_RAW`는 한 kernel의 한 부팅 안에서만 공통이다. machine-id와 boot_id가 같으면
    같은 clock domain이다. 둘 중 하나라도 읽지 못하면 digest를 만들지 않는다(호출측 fail-closed)."""

    machine_id = _read_host_text("/etc/machine-id")
    boot_id = _read_host_text("/proc/sys/kernel/random/boot_id")
    identity = {
        "profile": HOST_TIME_ANCHOR_PROFILE,
        "clock_source": "CLOCK_MONOTONIC_RAW",
        "machine_id": machine_id,
        "boot_id": boot_id,
        "digest": None,
    }
    if machine_id and boot_id:
        identity["digest"] = hashlib.sha256(
            encode_canonical_json(
                {name: identity[name] for name in ("profile", "clock_source", "machine_id", "boot_id")}
            )
        ).hexdigest()
    return identity


def utc_anchor_id(
    *,
    run_id: str,
    host_raw_anchor_ns: int,
    host_utc_anchor_ns: int,
    bracket_width_ns: int,
    host_clock_identity_sha256: str,
) -> str:
    """공통 anchor의 id. 값·host·세션(run) 가운데 하나라도 다르면 다른 id다."""

    return hashlib.sha256(
        encode_canonical_json(
            {
                "profile": HOST_TIME_ANCHOR_PROFILE,
                "run_id": run_id,
                "host_raw_anchor_ns": int(host_raw_anchor_ns),
                "host_utc_anchor_ns": int(host_utc_anchor_ns),
                "bracket_width_ns": int(bracket_width_ns),
                "host_clock_identity_sha256": host_clock_identity_sha256,
            }
        )
    ).hexdigest()


def canonical_utc_anchor(run_id: str) -> tuple:
    """coordinator가 세션에서 한 번 수집하는 공통 anchor. 반환 `(anchor, record)`.

    `record`는 `configure` body와 evidence에 그대로 쓰는 값이다."""

    anchor = collect_utc_anchor()
    identity = host_clock_identity()
    if not identity["digest"]:
        raise TimeBridgeError(
            "host clock identity(machine-id/boot_id)를 읽지 못해 공통 UTC anchor를 만들 수 없습니다"
        )
    record = {
        "profile": HOST_TIME_ANCHOR_PROFILE,
        "run_id": run_id,
        "host_raw_anchor_ns": int(anchor.host_raw_anchor_ns),
        "host_utc_anchor_ns": int(anchor.host_utc_anchor_ns),
        "bracket_width_ns": int(anchor.bracket_width_ns),
        "host_clock_identity_sha256": identity["digest"],
    }
    record["anchor_id"] = utc_anchor_id(
        run_id=run_id,
        host_raw_anchor_ns=record["host_raw_anchor_ns"],
        host_utc_anchor_ns=record["host_utc_anchor_ns"],
        bracket_width_ns=record["bracket_width_ns"],
        host_clock_identity_sha256=record["host_clock_identity_sha256"],
    )
    return anchor, record


def collect_bracket(worker) -> BracketObservation:
    """§13.2 bracket 하나: raw / hardware / raw.

    process 격리 worker는 RPC 왕복이 bracket 폭에 그대로 더해져 2 ms gate를
    상시 초과한다. worker가 `bracket_hardware_time()`을 제공하면 UHD 호출을
    worker process 안에서 같은 `CLOCK_MONOTONIC_RAW`로 직접 감싼 bracket을
    사용한다 (동일 host이므로 clock 좌표는 같다)."""

    bracket_reader = getattr(worker, "bracket_hardware_time", None)
    if bracket_reader is not None:
        m_before, hardware_ns, m_after = bracket_reader()
        return BracketObservation(
            m_before_ns=int(m_before), hardware_ns=int(hardware_ns), m_after_ns=int(m_after)
        )
    m_before = read_monotonic_raw_ns()
    hardware_ns = int(worker.hardware_time_ns())
    m_after = read_monotonic_raw_ns()
    return BracketObservation(
        m_before_ns=m_before, hardware_ns=hardware_ns, m_after_ns=m_after
    )


#: host-time bracket 선택 규칙 (operational_readiness_and_bringup_spec §13.3, OPT-01).
#: RESTART_SERIES_V1  — 현행(active): wide bracket(>2 ms) 또는 hardware 역행이면 시리즈 전체 폐기·재시작.
#: REJECT_BRACKET_KEEP_SERIES_V1 — 후보(PROPOSED/DISABLED): wide bracket만 객관 기준으로 reject하고 accepted
#:   series는 유지; hardware 역행은 clock epoch 손실로 보아 series 전체 reset. 최소 8개·2 s span·
#:   u_beta ≤ 1 ppm·|d| ≤ 25 ppm·round-trip ≤ 1 ns·600 s hard cap·fit_affine의 residual gate는 동일.
#: 활성화는 RF-off·저장 replay·synthetic adversarial·실물 side-by-side(shadow) 동등성 뒤 별도 승인
#: 대상이다 — production `acquire_host_time`은 baseline을 호출하며 후보는 같은 bracket 스트림 위에서
#: `HostTimeSelectionShadow`로만 병행 평가된다(active 경로 판정에 영향 없음).
HOST_TIME_SELECTION_BASELINE = "RESTART_SERIES_V1"
HOST_TIME_SELECTION_CANDIDATE = "REJECT_BRACKET_KEEP_SERIES_V1"


def _try_fit(observations, min_observations, min_span_ns):
    """공통 fit 게이트 — 두 규칙이 정확히 같은 판정 함수(fit_affine + round-trip)를 쓴다."""
    if not (len(observations) >= min_observations
            and observations[-1].m_sample_ns - observations[0].m_sample_ns >= min_span_ns):
        return None, None
    try:
        fit = fit_affine(observations)
        start = fit.coefficients.forward(observations[0].hardware_ns)
        verify_round_trip(fit.coefficients, start, start + 120_000_000_000)
        return fit, None
    except TimeBridgeError as error:
        return None, error


class HostTimeSelectionShadow:
    """OPT-01 후보 규칙을 **같은 bracket 스트림**에서 병행 평가한다 (판정에 영향 없음).

    baseline이 폐기하는 bracket을 포함해 모든 관측을 받는다. 후보 규칙의 accepted/rejected/reset
    이력과 첫 PASS 시점(관측 index·경과 ns)·fit 요약을 기록해 실물 side-by-side 근거를 남긴다."""

    def __init__(self, *, min_observations: int = 8, min_span_ns: int = 2_000_000_000) -> None:
        self.policy_id = HOST_TIME_SELECTION_CANDIDATE
        self.min_observations = min_observations
        self.min_span_ns = min_span_ns
        self.accepted = []
        self.rejected = []          # {"index", "u_sample_ns", "reason"}
        self.resets = []            # {"index", "reason", "discarded"}
        self.first_pass = None      # {"index", "elapsed_ns", "observations", "span_ns", ...}
        self.fit_errors = 0
        self.observed = 0

    def observe(self, observation, *, index: int, elapsed_ns: int) -> None:
        self.observed += 1
        if observation.u_sample_ns > MAX_BRACKET_NS:
            self.rejected.append({"index": index, "u_sample_ns": observation.u_sample_ns,
                                  "reason": "bracket_wider_than_2ms"})
            return
        if self.accepted and observation.hardware_ns <= self.accepted[-1].hardware_ns:
            self.resets.append({"index": index, "reason": "hardware_time_regression",
                                "discarded": len(self.accepted)})
            self.accepted = []
            return
        self.accepted.append(observation)
        if self.first_pass is not None:
            return
        fit, error = _try_fit(self.accepted, self.min_observations, self.min_span_ns)
        if error is not None:
            self.fit_errors += 1
        if fit is not None:
            self.first_pass = {
                "index": index, "elapsed_ns": int(elapsed_ns),
                "observations": len(self.accepted), "span_ns": fit.span_ns,
                "u_beta_ppm": fit.u_beta_ppm, "d_ppm_num": fit.d_ppm_num,
                "d_ppm_den": fit.d_ppm_den, "max_u_sample_ns": fit.max_u_sample_ns,
                "alpha_num": fit.coefficients.alpha_num, "alpha_den": fit.coefficients.alpha_den,
                "beta_num": fit.coefficients.beta_num, "beta_den": fit.coefficients.beta_den,
            }

    def summary(self, *, baseline_first_pass_index=None, baseline_elapsed_ns=None,
                baseline_restarts=None) -> dict:
        return {
            "kind": "host_time_selection_shadow",
            "policy_id": self.policy_id,
            "active_policy_id": HOST_TIME_SELECTION_BASELINE,
            "activation": "PROPOSED/DISABLED — evaluated in shadow only",
            "observed": self.observed,
            "rejected_brackets": list(self.rejected),
            "resets": list(self.resets),
            "fit_errors_before_pass": self.fit_errors,
            "candidate_first_pass": self.first_pass,
            "baseline_first_pass_index": baseline_first_pass_index,
            "baseline_elapsed_ns": baseline_elapsed_ns,
            "baseline_restarts": list(baseline_restarts or []),
        }


def acquire_host_time_fit(
    worker,
    *,
    min_observations: int = 8,
    min_span_ns: int = 2_000_000_000,
    observation_period_s: float = 1.0,
    max_acquisition_s: float = 600.0,
    restart_log: list | None = None,
    on_observation=None,
    selection_policy: str = HOST_TIME_SELECTION_BASELINE,
    shadow=None,
):
    """§13.2 adaptive acquisition. 실패는 `TimeBridgeError`다.

    `selection_policy=RESTART_SERIES_V1`(기본, active): hardware time 역행·bracket 실패는 표본 선별
    없이 해당 시리즈 전체를 폐기하고, 600초 예산 안이면 빈 시리즈에서 재시작한다 (`0.8.19`).
    `selection_policy=REJECT_BRACKET_KEEP_SERIES_V1`(OPT-01 후보, RF-off/replay 전용): wide bracket만
    reject하고 accepted series는 유지, 역행은 reset. fit 게이트·hard cap·주기는 동일하다.
    `shadow`(HostTimeSelectionShadow)가 주어지면 후보 규칙을 같은 스트림에서 병행 평가한다.
    """

    if selection_policy not in (HOST_TIME_SELECTION_BASELINE, HOST_TIME_SELECTION_CANDIDATE):
        raise TimeBridgeError(f"unknown host-time selection policy: {selection_policy}")
    keep_series = selection_policy == HOST_TIME_SELECTION_CANDIDATE
    observations = []
    started = read_monotonic_raw_ns()
    deadline = started + int(max_acquisition_s * 1e9)
    last_error = None
    index = -1

    def _restart(reason: str):
        nonlocal observations, last_error
        last_error = TimeBridgeError(reason)
        if restart_log is not None:
            restart_log.append({"reason": reason, "discarded": len(observations)})
        observations = []

    while True:
        now = read_monotonic_raw_ns()
        if now > deadline:
            raise TimeBridgeError(
                f"600초 안에 host affine fit이 합격하지 못했습니다: {last_error}"
            )
        observation = collect_bracket(worker)
        index += 1
        if shadow is not None:
            shadow.observe(observation, index=index, elapsed_ns=now - started)
        if observation.u_sample_ns > MAX_BRACKET_NS:
            if keep_series:
                if restart_log is not None:
                    restart_log.append({"reason": "bracket rejected (>2,000,000 ns), series kept",
                                        "discarded": 0})
                last_error = TimeBridgeError("bracket 폭이 2,000,000 ns를 넘습니다")
            else:
                _restart("bracket 폭이 2,000,000 ns를 넘습니다")
            _time.sleep(observation_period_s)
            continue
        if observations and observation.hardware_ns <= observations[-1].hardware_ns:
            _restart("hardware time이 역행했습니다")
            _time.sleep(observation_period_s)
            continue
        observations.append(observation)
        if on_observation is not None:
            on_observation()
        fit, error = _try_fit(observations, min_observations, min_span_ns)
        if fit is not None:
            return fit, tuple(observations)
        if error is not None:
            last_error = error
        _time.sleep(observation_period_s)


def host_affine_fit_summary(
    fit,
    observations,
    *,
    run_id: str,
    endpoint_id: str,
    b210_serial: str,
    radio_generation: int,
    lane_generation: int,
    acquisition_attempt: int,
    provisional_clock_id: str,
) -> dict:
    """§13.2.1 canonical `HostAffineFitSummary` (terminal response body 전용)."""

    artifact = {
        "observations": [
            {
                "m_before_ns": item.m_before_ns,
                "hardware_ns": item.hardware_ns,
                "m_after_ns": item.m_after_ns,
                "m_sample_ns": item.m_sample_ns,
                "u_sample_ns": item.u_sample_ns,
                "u_mid_ns": item.u_mid_ns,
            }
            for item in observations
        ],
        "residuals_ns": list(fit.residuals_ns),
    }
    artifact_sha = hashlib.sha256(
        repr(sorted(artifact["observations"][0].items())).encode("utf-8")
        + repr(artifact["residuals_ns"]).encode("utf-8")
    ).hexdigest()
    d_ppm = fit.d_ppm_exact
    return {
        "summary_type": "HOST_AFFINE_FIT_V1",
        "run_id": run_id,
        "endpoint_id": endpoint_id,
        "b210_serial": b210_serial,
        "radio_generation": radio_generation,
        "lane_generation": lane_generation,
        "acquisition_attempt": acquisition_attempt,
        "provisional_clock_id": provisional_clock_id,
        "h0_ns": fit.coefficients.h0_ns,
        "m0_ns": fit.coefficients.m0_ns,
        "alpha_num": fit.coefficients.alpha_num,
        "alpha_den": fit.coefficients.alpha_den,
        "beta_num": fit.coefficients.beta_num,
        "beta_den": fit.coefficients.beta_den,
        "d_ppm_num": d_ppm.numerator,
        "d_ppm_den": d_ppm.denominator,
        "u_beta_ppm": fit.u_beta_ppm,
        "max_u_sample_ns": fit.max_u_sample_ns,
        "observation_span_ns": fit.span_ns,
        "fit_artifact_sha256": artifact_sha,
        "outcome": "PASS",
    }, artifact


@dataclass(frozen=True, slots=True)
class CfoProbePlanEntry:
    """immutable CFO plan의 directed path 하나 (TX 10회 scheduled hardware time)."""

    path_id: str
    tx_endpoint_id: str
    rx_endpoint_id: str
    tx_lane_index: int
    rx_lane_index: int
    tx_hardware_times_ns: tuple  # 10개, 최소 60초 span


_PROBE_CACHE = {}


def probe_vector_bytes() -> bytes:
    cached = _PROBE_CACHE.get("vector")
    if cached is None:
        cached = generate_probe_vector()
        _PROBE_CACHE["vector"] = cached
    return cached


def probe_vector_sha256() -> str:
    return hashlib.sha256(probe_vector_bytes()).hexdigest()


def transmit_cfo_probe(worker, lane_index: int, tx_hardware_time_ns: int) -> None:
    """canonical probe 1초를 한 lane에 timed 제출한다 (다른 lane inhibit는
    caller/worker gate 소관)."""

    worker.submit_tx_group(((lane_index, probe_vector_bytes(), tx_hardware_time_ns),))


def _wait_for_window_end(worker, window_end_hardware_ns: int) -> None:
    """계획 시각이 미래인 timed 창은 종료 시각 전에는 완료될 수 없다.

    hardware 시계 기준으로 창 종료까지 대기한 뒤에야 timeout 폴링을 시작한다
    (계획이 수십 초 미래일 수 있다 — 벽시계 timeout만 쓰면 창 시작 전에
    포기한다)."""

    while int(worker.hardware_time_ns()) < window_end_hardware_ns:
        _time.sleep(0.05)


def receive_cfo_burst(
    worker, lane_index: int, rx_hardware_time_ns: int, *, timeout_s=8.0, detail=None
):
    """probe 구간 raw `cf32le` 1초를 수신한다 (finite RX).

    `detail`(dict)을 주면 수신 결과를 채운다. 반환값과 판정은 그대로다.
    """

    record = {} if detail is None else detail
    record.update(outcome="TIMEOUT", read_attempts=0)
    worker.submit_rx_lane(lane_index, rx_hardware_time_ns, PROBE_SAMPLES)
    window_end_ns = rx_hardware_time_ns + PROBE_DURATION_NS
    _wait_for_window_end(worker, window_end_ns)
    record["host_raw_ns_window_end_reached"] = read_monotonic_raw_ns()
    deadline = _time.monotonic() + timeout_s
    while _time.monotonic() < deadline:
        result = worker.read_rx_cf32_lane(
            lane_index,
            PROBE_SAMPLES,
            allow_partial=False,
            expected_hardware_time_ns=rx_hardware_time_ns,
        )
        record["read_attempts"] += 1
        if result is not None:
            record["host_raw_ns_read_done"] = read_monotonic_raw_ns()
            segments = result.get("segments", ())
            record["segments"] = len(segments)
            record["overflow_samples"] = result.get("overflow_samples") or 0
            record["bytes"] = sum(len(segment[0]) for segment in segments)
            if len(segments) == 1 and not result.get("overflow_samples"):
                data = segments[0][0]
                if len(data) == PROBE_SAMPLES * 8:
                    record["outcome"] = "OK"
                    return bytes(data), segments[0][1]
            record["outcome"] = "PARTIAL_OR_OVERFLOW"
            return None, None
        _time.sleep(0.02)
    record["host_raw_ns_read_done"] = None
    return None, None


#: CFO 실패 IQ 보존 상한 — 한 경로의 첫 실패 burst 하나, 판정에 쓴 1초(307,200 sample)까지.
CFO_FAILED_IQ_MAX_SAMPLES = PROBE_SAMPLES


#: 잡음 비교 지표 이름과 정의 (`cfo_fft_floor_powers`). 대역 적분 잡음 전력이 아니다.
CFO_NOISE_FLOOR_METRIC = "FFT_NOISE_FLOOR_POWER_INDEX_V1"
CFO_NOISE_FLOOR_DEFINITION = (
    "per 3072-sample block: rectangular DFT, P[k]=|DFT[k]|^2/N^2, median of P[k] for "
    "k=1..1535 excluding tone peak bin (argmax over 50..450) +/-2 - same as estimate_block's "
    "spectral floor; not band-integrated noise; blocks with non-finite samples, clipping "
    "(|I| or |Q| >= 1.0), zero power or a non-positive floor are excluded")


def cfo_fft_floor_powers(burst_cf32le: bytes):
    """CFO block별 FFT 잡음 바닥 전력 지표(선형). 판정에는 쓰지 않는다.

    반환: (block별 선형 전력 — 제외 block은 None, 제외 사유별 개수). 정의는
    `CFO_NOISE_FLOOR_DEFINITION`. 기준 IQ와 시험 증거에 같은 함수를 쓴다.
    """

    import numpy

    from .cfo import (
        BLOCK_SAMPLES,
        FLOOR_BIN_HIGH,
        FLOOR_BIN_LOW,
        PEAK_BIN_HIGH,
        PEAK_BIN_LOW,
        PEAK_EXCLUDE_HALF_WIDTH,
    )

    samples = numpy.frombuffer(burst_cf32le, dtype="<c8")
    blocks = samples[: (samples.size // BLOCK_SAMPLES) * BLOCK_SAMPLES].reshape(
        -1, BLOCK_SAMPLES).astype(numpy.complex128)
    floors, excluded = [], {}
    for block in blocks:
        reason = None
        if not (numpy.isfinite(block.real).all() and numpy.isfinite(block.imag).all()):
            reason = "NON_FINITE"
        elif (numpy.abs(block.real) >= 1.0).any() or (numpy.abs(block.imag) >= 1.0).any():
            reason = "CLIPPING"
        elif float((numpy.abs(block) ** 2).sum()) <= 0.0:
            reason = "SILENT"
        floor = None
        if reason is None:
            power = numpy.abs(numpy.fft.fft(block)) ** 2 / float(BLOCK_SAMPLES ** 2)
            peak_bin = PEAK_BIN_LOW + int(numpy.argmax(power[PEAK_BIN_LOW:PEAK_BIN_HIGH + 1]))
            keep = numpy.ones(FLOOR_BIN_HIGH - FLOOR_BIN_LOW + 1, dtype=bool)
            low = max(FLOOR_BIN_LOW, peak_bin - PEAK_EXCLUDE_HALF_WIDTH)
            high = min(FLOOR_BIN_HIGH, peak_bin + PEAK_EXCLUDE_HALF_WIDTH)
            keep[low - FLOOR_BIN_LOW:high - FLOOR_BIN_LOW + 1] = False
            floor = float(numpy.median(power[FLOOR_BIN_LOW:FLOOR_BIN_HIGH + 1][keep]))
            if not (math.isfinite(floor) and floor > 0.0):
                reason, floor = "SPECTRUM_DEGENERATE", None
        if reason is not None:
            excluded[reason] = excluded.get(reason, 0) + 1
        floors.append(floor)
    return floors, excluded


def summarize_cfo_noise_floor(burst_cf32le: bytes) -> dict:
    """burst 하나의 FFT 잡음 바닥 지표 기록 (block별 dBFS, 제외 사유, 중앙값)."""

    import numpy

    floors, excluded = cfo_fft_floor_powers(burst_cf32le)
    valid = [value for value in floors if value is not None]
    return {
        "metric": CFO_NOISE_FLOOR_METRIC,
        "per_block_dbfs": [None if value is None else round(10.0 * math.log10(value), 4)
                           for value in floors],
        "valid_blocks": len(valid),
        "excluded": dict(sorted(excluded.items())),
        "median_dbfs": (round(10.0 * math.log10(float(numpy.median(valid))), 4)
                        if valid else None),
    }


#: 블록별 FFT 진단 주파수의 정의 (`block_detail`). 판정값이 아니며 실제 CFO의 정답으로 취급하지 않는다.
#: `fft_diag_hz = (peak_bin - tone_bin) * Fs/N` — bin 폭 100 Hz(해상도 한계), peak 탐색은 bin 50..450
#: (5~45 kHz)에 한정되므로 그 밖의 톤 이동은 보이지 않는다. 진단 FFT는 100블록 전부에 대해 NumPy로
#: 계산한다 — 운영 `estimate_block`의 FFT는 에너지 게이트를 통과한 블록에서만 실행된다.
CFO_FFT_DIAG_BASIS = (
    "DIAGNOSTIC_NUMPY_FFT_ALL_BLOCKS: rectangular 3072-point DFT per block (every block, incl. "
    "blocks the operational energy gate rejected); fft_diag_hz=(argmax bin over 50..450 - 250)*100 Hz; "
    "bin width 100 Hz; not an operational estimate and not ground truth")
CFO_FFT_DIAG_RESOLUTION_HZ = 100
CFO_FFT_DIAG_TONE_BIN = 250


def summarize_cfo_burst(burst_cf32le: bytes, block_estimates, *, block_detail: bool = False) -> dict:
    """CFO burst 진단 요약. 판정에는 쓰지 않는다.

    거부 사유별 개수는 판정 경로(`estimate_block`)의 결과 그대로다. RMS·peak·clipping·
    tone 대비 floor는 같은 식을 NumPy float64로 다시 계산한 진단값이다 — 판정의
    `math.fsum` 결과와 마지막 자리까지 같다고 주장하지 않는다.

    `block_detail=True`(무선 진단)면 블록 100개 각각의 운영 결과(`valid`·`reason`·
    `f_block_hz` = `BlockEstimate.f_b_hz` 그대로, invalid면 null)와 NumPy 진단값(FFT peak bin·
    `fft_diag_hz`·RMS·peak·clipping·tone/floor·DC bin·음의 이미지 bin)을 `blocks`에 싣고,
    `fft_diag`에 FFT 기반 비교 요약을 더한다. False면 종전 출력과 같다.
    """

    import numpy

    from .cfo import (
        BLOCK_SAMPLES,
        FLOOR_BIN_HIGH,
        FLOOR_BIN_LOW,
        PEAK_BIN_HIGH,
        PEAK_BIN_LOW,
        PEAK_EXCLUDE_HALF_WIDTH,
    )

    reasons = {}
    for item in block_estimates:
        reasons[item.reason] = reasons.get(item.reason, 0) + 1
    samples = numpy.frombuffer(burst_cf32le, dtype="<c8")
    blocks = samples[: (samples.size // BLOCK_SAMPLES) * BLOCK_SAMPLES].reshape(
        -1, BLOCK_SAMPLES).astype(numpy.complex128)
    power = numpy.abs(blocks) ** 2
    tiny = 1e-30
    rms_dbfs = 10.0 * numpy.log10(numpy.maximum(power.mean(axis=1), tiny))
    peak_dbfs = 10.0 * numpy.log10(numpy.maximum(power.max(axis=1), tiny))
    clipped = (numpy.abs(blocks.real) >= 1.0) | (numpy.abs(blocks.imag) >= 1.0)
    spectrum = numpy.abs(numpy.fft.fft(blocks, axis=1)) ** 2 / float(BLOCK_SAMPLES ** 2)
    band = spectrum[:, PEAK_BIN_LOW:PEAK_BIN_HIGH + 1]
    peak_bins = PEAK_BIN_LOW + numpy.argmax(band, axis=1)
    peak_values = band.max(axis=1)
    ratios = []
    floors = []
    for row, peak_bin, peak_value in zip(spectrum, peak_bins, peak_values):
        keep = numpy.ones(FLOOR_BIN_HIGH - FLOOR_BIN_LOW + 1, dtype=bool)
        low = max(FLOOR_BIN_LOW, peak_bin - PEAK_EXCLUDE_HALF_WIDTH)
        high = min(FLOOR_BIN_HIGH, peak_bin + PEAK_EXCLUDE_HALF_WIDTH)
        if low <= high:
            keep[low - FLOOR_BIN_LOW:high - FLOOR_BIN_LOW + 1] = False
        floor = float(numpy.median(row[FLOOR_BIN_LOW:FLOOR_BIN_HIGH + 1][keep]))
        floors.append(floor)
        ratios.append(10.0 * math.log10(max(float(peak_value), tiny) / max(floor, tiny)))

    def stats(values):
        values = numpy.asarray(values, dtype=float)
        return {"min": round(float(values.min()), 2),
                "median": round(float(numpy.median(values)), 2),
                "max": round(float(values.max()), 2)}

    summary = {
        "block_count": len(block_estimates),
        "valid_blocks": reasons.get("VALID", 0),
        "reason_counts": dict(sorted(reasons.items())),
        "measure_basis": "NUMPY_FLOAT64_RECOMPUTE_FOR_DIAGNOSTICS",
        "rms_dbfs": stats(rms_dbfs),
        "peak_dbfs": stats(peak_dbfs),
        "clipped_samples": int(clipped.sum()),
        "clipped_blocks": int(clipped.any(axis=1).sum()),
        "tone_ratio_db": stats(ratios),
        "tone_peak_bin_median": int(numpy.median(peak_bins)),
        "fft_noise_floor": summarize_cfo_noise_floor(burst_cf32le),
    }
    if not block_detail:
        return summary

    # --- 블록별 진단 (무선 전용; 운영 f_block은 그대로, 나머지는 NumPy 진단값) ----------------
    def dbfs(value):
        return round(10.0 * math.log10(max(float(value), tiny)), 2)

    image_bin = BLOCK_SAMPLES - CFO_FFT_DIAG_TONE_BIN  # -25 kHz (음의 이미지)
    dc_dbfs = [dbfs(row[0]) for row in spectrum]
    image_dbfs = [dbfs(row[image_bin]) for row in spectrum]
    detail = []
    mismatches = []
    for index, item in enumerate(block_estimates):
        if index >= len(peak_bins):
            break
        fft_diag_hz = float((int(peak_bins[index]) - CFO_FFT_DIAG_TONE_BIN)
                            * CFO_FFT_DIAG_RESOLUTION_HZ)
        row = {
            "block_index": index,
            "valid": bool(item.valid),
            "reason": item.reason,
            # 운영 계산값 그대로 (invalid 블록은 원래 계산되지 않았으므로 null).
            "f_block_hz": None if item.f_b_hz is None else repr(float(item.f_b_hz)),
            "f_block_hex": None if item.f_b_hz is None else float(item.f_b_hz).hex(),
            "fft_peak_bin": int(peak_bins[index]),
            "fft_diag_hz": fft_diag_hz,
            "f_block_minus_fft_hz": None,
            "rms_dbfs": round(float(rms_dbfs[index]), 2),
            "peak_dbfs": round(float(peak_dbfs[index]), 2),
            "clipped_samples": int(clipped[index].sum()),
            "tone_ratio_db": round(ratios[index], 2),
            "floor_dbfs": dbfs(floors[index]),
            "dc_bin_dbfs": dc_dbfs[index],
            "image_bin_dbfs": image_dbfs[index],
        }
        if item.f_b_hz is not None:
            diff = float(item.f_b_hz) - fft_diag_hz
            row["f_block_minus_fft_hz"] = round(diff, 2)
            if item.valid:
                mismatches.append(abs(diff))
        # 무선 추정기의 블록 결과(`OtaBlockEstimate`)는 기존 lag-1·보간·후보 정보를 더 싣는다.
        extra = getattr(item, "evidence", None)
        if callable(extra):
            row.update(extra())
        detail.append(row)
    summary["blocks"] = detail
    summary["fft_diag"] = {
        "basis": CFO_FFT_DIAG_BASIS,
        "resolution_hz": CFO_FFT_DIAG_RESOLUTION_HZ,
        "peak_search_bins": [PEAK_BIN_LOW, PEAK_BIN_HIGH],
        "tone_bin": CFO_FFT_DIAG_TONE_BIN,
        "valid_blocks_compared": len(mismatches),
        "f_block_minus_fft_abs_median_hz": (
            round(float(numpy.median(mismatches)), 2) if mismatches else None),
        "dc_bin_dbfs": stats(dc_dbfs),
        "image_bin_dbfs": stats(image_dbfs),
    }
    return summary


def measure_cfo_path_rx(
    worker,
    entry: CfoProbePlanEntry,
    *,
    tx_to_rx_hardware_offset_ns: int = 0,
    on_burst=None,
    accept_bound_hz: float = CFO_ACCEPT_BOUND_HZ,
    block_detail: bool = False,
    ota_estimator: bool = False,
):
    """RX 측: 10개 burst를 수신·추정해 `(burst_estimates, t_k)`를 만든다.

    `ota_estimator=True`(RF 프로필이 무선일 때 caller가 명시적으로 고른다)면 burst 추정을
    `cfo_ota.estimate_burst_ota`(톤 탐색·대역 분리 위상 추정·최소 80 블록)로, 경로 판정을
    `cfo_ota.judge_path_ota`(`fit_path` 재사용 + 추세 신뢰성 검사)로 바꾼다. 수신 흐름·실패
    처리·진단 보존은 같고, 결과에 `algorithm`·`verdict`(PASS / CFO_LIMIT_EXCEEDED)·`trend_check`,
    burst 기록에 `ota`(u_k 구성·사유별 블록 수)를 더한다. 측정 실패(80 블록 미만·산포·추세
    부적합)는 종전처럼 예외로 올라가며 예외 속성 `ota_reason`을 갖는다. False(동축)면 종전과 같다.

    caller가 fit_path로 `B_CFO`를 판정한다. 수신 실패 burst는 측정 실패다.
    `accept_bound_hz`는 fit의 최종 합격 상한이다(RF 프로필 값; 기본 1800 Hz).

    burst별 진단(`bursts`)은 성공하면 반환값에, 실패하면 예외 속성
    (`cfo_stage`·`cfo_diagnostics`·`cfo_failed_burst`)에 싣는다. 판정과 수신 흐름은
    그대로이며 실패는 계속 예외로 올라간다. 실패 IQ는 메모리에만 두고 파일 기록은
    caller가 수신 루프 밖에서 한다.

    `block_detail=True`(무선 진단 보존)면 추가로 (a) 수신에 성공한 모든 burst의 원본
    `cf32le` bytes를 `raw_bursts`(수신 순, 경로당 ≤10개×2,457,600 B)로 — 성공 시 반환값,
    실패 시 예외 속성 `cfo_raw_bursts` — 전달하고, (b) burst 기록에 블록별 진단
    (`summarize_cfo_burst(block_detail=True)`)을 싣고, (c) fit 뒤 `fit_diag`에 burst별
    `|f_k-(a+b*t_k)|+u_k`와 r_max를 결정한 burst index(동률이면 먼저 수신한 것)를 더한다.
    수신 루프 안에서 파일을 쓰거나 대기하지 않으며 f_k·u_k·fit·판정은 플래그와 무관하다.
    """

    estimates = []
    receive_times = []
    raw_hashes = []
    bursts = []
    raw_bursts = []

    algorithm = ota_algorithm_record() if ota_estimator else None

    def fail(error, stage, failed_burst=None):
        error.cfo_stage = stage
        error.cfo_diagnostics = bursts
        error.cfo_failed_burst = failed_burst
        error.cfo_raw_bursts = raw_bursts if block_detail else None
        if ota_estimator:
            error.cfo_algorithm = algorithm
            error.cfo_verdict = VERDICT_FAILED
        return error

    for index, tx_time in enumerate(entry.tx_hardware_times_ns):
        rx_time = tx_time + tx_to_rx_hardware_offset_ns
        receive = {}
        data, actual_time = receive_cfo_burst(
            worker, entry.rx_lane_index, rx_time, detail=receive)
        if on_burst is not None:
            on_burst()
        record = {
            "burst_index": index,
            "scheduled_tx_hardware_ns": tx_time,
            "requested_rx_hardware_ns": rx_time,
            "rx_metadata_hardware_ns": actual_time,
            "receive": receive,
            "sample_count": None if data is None else len(data) // 8,
        }
        bursts.append(record)
        if data is None:
            record["outcome"] = "RECEIVE_FAILED"
            raise fail(
                RuntimeError(f"{entry.path_id}: probe burst 수신 실패 (rx={rx_time})"),
                "RECEIVE")
        raw_hashes.append(hashlib.sha256(data).hexdigest())
        record["raw_iq_sha256"] = raw_hashes[-1]
        if block_detail:
            raw_bursts.append(data)
        try:
            estimate = estimate_burst_ota(data) if ota_estimator else estimate_burst(data)
        except Exception as error:  # noqa: BLE001 - 진단을 싣고 그대로 올린다
            blocks = getattr(error, "block_estimates", None)
            record["outcome"] = "ESTIMATE_FAILED"
            record["error"] = str(error)[:200]
            if ota_estimator:
                record["ota_reason"] = getattr(error, "ota_reason", None)
            if blocks is not None:
                record.update(summarize_cfo_burst(data, blocks, block_detail=block_detail))
            raise fail(error, "ESTIMATE", {
                "burst_index": index,
                "data": data[: CFO_FAILED_IQ_MAX_SAMPLES * 8],
                "truncated": len(data) > CFO_FAILED_IQ_MAX_SAMPLES * 8,
                "scheduled_tx_hardware_ns": tx_time,
                "requested_rx_hardware_ns": rx_time,
                "rx_metadata_hardware_ns": actual_time,
                "host_raw_ns_read_done": receive.get("host_raw_ns_read_done"),
                "reason": str(error)[:200],
                "reason_counts": record.get("reason_counts"),
            })
        record["outcome"] = "VALID"
        record["f_k_hz"] = estimate.f_k_hz
        record["u_k_hz"] = estimate.u_k_hz
        if ota_estimator:
            record["ota"] = estimate.evidence()
        record.update(summarize_cfo_burst(data, estimate.block_estimates,
                                          block_detail=block_detail))
        estimates.append(estimate)
        receive_times.append(actual_time)
    last = receive_times[-1]
    t_values = [(value - last) / 1e9 for value in receive_times]
    judgement = None
    try:
        if ota_estimator:
            judgement = judge_path_ota(estimates, t_values, 120.0, accept_bound_hz=accept_bound_hz)
            fit = judgement.fit
        else:
            fit = fit_path(estimates, t_values, 120.0, accept_bound_hz=accept_bound_hz)
    except Exception as error:  # noqa: BLE001
        raise fail(error, "FIT")
    result = {
        "path_id": entry.path_id,
        "cfo_accept_bound_hz": fit.accept_bound_hz,
        "estimates": [
            {"f_k_hex": e.f_k_hz.hex(), "f_k": repr(e.f_k_hz), "u_k_hex": e.u_k_hz.hex(),
             "valid_blocks": e.valid_block_count}
            for e in estimates
        ],
        "raw_iq_sha256": raw_hashes,
        "fit": fit.evidence(),
        "b_cfo_hz": fit.b_cfo_hz,
        "passed": fit.passed,
        "bursts": bursts,
    }
    if ota_estimator:
        # 판정 구분: 측정 실패는 위에서 예외로 끝났다. 여기는 유효 측정의 통과/한계 초과다.
        result["algorithm"] = algorithm
        result["verdict"] = judgement.verdict
        result["trend_check"] = judgement.trend
    if block_detail:
        # 진단: fit_path의 r_max 식(|f_k-(a+b*t_k)|+u_k)을 burst별로 다시 평가해 r_max를
        # 결정한 burst를 가리킨다(동률이면 먼저 수신한 것). 판정값은 위 `fit`이 유일하다.
        residuals = [abs(e.f_k_hz - (fit.a_hz + fit.b_hz_per_s * t)) + e.u_k_hz
                     for t, e in zip(t_values, estimates)]
        r_max_index = max(range(len(residuals)), key=lambda k: (residuals[k], -k))
        result["fit_diag"] = {
            "basis": "DIAGNOSTIC_REEVALUATION_OF_fit_path_r_max_TERMS",
            "t_k_s": [repr(float(t)) for t in t_values],
            "residual_plus_u_hz": [repr(float(r)) for r in residuals],
            "r_max_burst_index": r_max_index,
        }
        result["raw_bursts"] = raw_bursts
    return result


def link11_calibration_burst_device_bytes() -> bytes:
    """§9.2 Link 11 calibration burst의 device-rate `cf32le` bytes.

    frozen Stage 6 resampler로 native 2,048 sample burst를 8,192 device sample로
    interpolate한다.
    """

    cached = _PROBE_CACHE.get("link11_calibration")
    if cached is not None:
        return cached
    from vdeter.common.identifiers import DeterministicIdSource, LinkId, PhysicalChannel
    from vdeter.common.time import ClockDomain, TimePoint
    from vdeter.common.contracts.phy import PhyEncodeRequest
    from vdeter.phy import resampling
    from vdeter.phy.burst.rrc import from_cf32le, to_cf32le
    from vdeter.phy.transmitter import Link11Phy
    from vdeter.profiles.link_phy import build_combined_phy_profile_registry

    registry = build_combined_phy_profile_registry().value
    assert registry.freeze().is_ok

    class _StaticTime:
        def now_utc(self):
            return TimePoint(2_000_000_000, 0, ClockDomain.UTC, "stage7-cal-utc")

        def now_monotonic(self):
            return TimePoint(10, 0, ClockDomain.MONOTONIC, "stage7-cal-mono")

    ids = DeterministicIdSource(0xCA1)
    phy = Link11Phy(registry, _StaticTime(), ids, sample_format="cf32le")
    # frozen Link packet builder로 CRC 정합 canonical 54B packet을 만든다.
    packet = _link11_canonical_packet()
    encoded = phy.encode_packet(
        PhyEncodeRequest(
            packet_id=ids.new_packet_id(),
            link_id=LinkId(11),
            channel=PhysicalChannel("VDETER_LOWER_100_TEST"),
            transmit_at=TimePoint(2_000_000_100, 0, ClockDomain.UTC, "stage7-cal-utc"),
            packet=packet,
        )
    )
    assert encoded.is_ok, encoded.error
    native = encoded.value.samples
    device_values = resampling.interpolate_slot(from_cf32le(native.data))
    cached = to_cf32le(device_values)
    _PROBE_CACHE["link11_calibration"] = cached
    _PROBE_CACHE["link11_calibration_packet"] = packet
    return cached


def link11_calibration_packet_sha256() -> str:
    """calibration packet(54B)의 SHA-256 — §13.3 decode 결속 검증용."""

    link11_calibration_burst_device_bytes()
    return hashlib.sha256(_PROBE_CACHE["link11_calibration_packet"]).hexdigest()


def capture_slot_window(worker, lane_index: int, rx_hardware_time_ns: int, *, timeout_s=8.0):
    """§13.3 calibration용 정확히 한 device slot(8,192 sample) 창을 수신한다.

    반환: (raw_cf32le_bytes|None, actual_first_sample_hardware_ns|None).
    """

    from vdeter.phy import resampling

    count = resampling.DEVICE_SLOT_SAMPLES
    window_end_ns = rx_hardware_time_ns + (
        count * 1_000_000_000 + resampling.DEVICE_SAMPLE_RATE_HZ - 1
    ) // resampling.DEVICE_SAMPLE_RATE_HZ
    if int(worker.hardware_time_ns()) >= rx_hardware_time_ns:
        # 창 시작이 이미 지났다 — timed stream command가 소급 적용될 수 없으므로
        # 제출하지 않고 즉시 실패를 반환한다 (긴 폴링으로 뒤처짐을 증폭하지
        # 않는다).
        return None, None
    worker.submit_rx_lane(lane_index, rx_hardware_time_ns, count)
    _wait_for_window_end(worker, window_end_ns)
    deadline = _time.monotonic() + timeout_s
    while _time.monotonic() < deadline:
        result = worker.read_rx_cf32_lane(
            lane_index,
            count,
            allow_partial=False,
            expected_hardware_time_ns=rx_hardware_time_ns,
        )
        if result is not None:
            segments = result.get("segments", ())
            if len(segments) == 1 and not result.get("overflow_samples"):
                data = segments[0][0]
                if len(data) == count * 8:
                    return bytes(data), segments[0][1]
            return None, None
        _time.sleep(0.02)
    return None, None


def capture_step_window(
    worker, lane_index: int, start_hardware_ns: int, sample_count: int, *, timeout_s=20.0
):
    """§9.2 step 전체를 하나의 연속 finite 창으로 수신한다.

    반환: (raw_cf32le|None, actual_first_sample_hardware_ns|None). per-burst RPC
    왕복 없이 step당 2회 RPC로 끝나 스케줄 뒤처짐이 없다.
    """

    if int(worker.hardware_time_ns()) >= start_hardware_ns:
        return None, None
    worker.submit_rx_lane(lane_index, start_hardware_ns, sample_count)
    window_end_ns = start_hardware_ns + (
        sample_count * 1_000_000_000 + DEVICE_RATE - 1
    ) // DEVICE_RATE
    _wait_for_window_end(worker, window_end_ns)
    deadline = _time.monotonic() + timeout_s
    while _time.monotonic() < deadline:
        result = worker.read_rx_cf32_lane(
            lane_index,
            sample_count,
            allow_partial=False,
            expected_hardware_time_ns=start_hardware_ns,
        )
        if result is not None:
            segments = result.get("segments", ())
            if len(segments) == 1 and not result.get("overflow_samples"):
                data = segments[0][0]
                if len(data) == sample_count * 8:
                    return bytes(data), segments[0][1]
            return None, None
        _time.sleep(0.05)
    return None, None


def _link11_canonical_packet() -> bytes:
    """Link 11 54-byte canonical calibration packet (CRC 정합)."""

    from vdeter.link.packet.builder import build_packet
    from vdeter.link.messages.builtins import build_message_registry
    from vdeter.profiles.link_phy import build_link_profile_registry
    from vdeter.profiles.models import RegistryScope
    from vdeter.common.contracts.message import MediaAccessControlBody
    from vdeter.common.identifiers import StationId

    message_registry = build_message_registry(RegistryScope.OPERATIONAL, "stage7-cal").value
    link_registry = build_link_profile_registry(RegistryScope.OPERATIONAL, "stage7-cal").value
    for registry in (message_registry, link_registry):
        frozen = registry.freeze()
        assert frozen.is_ok
    body = MediaAccessControlBody(
        source_id=StationId(222222222),
        media_access_priority_level=0,
        random_access_selection_interval=235,
        short_data_message_limit=4,
        system_status=0,
    )
    built = build_packet(
        __import__("vdeter.common.identifiers", fromlist=["LinkId"]).LinkId(11),
        (body,),
        message_registry,
        link_registry,
    )
    assert built.is_ok, built.error
    return built.value.packet


def measure_gain_step_metrics(raw_cf32le: bytes) -> dict:
    """§9.2 accepted samples의 peak/RMS/clipping 측정 (binary64)."""

    count = len(raw_cf32le) // 8
    values = struct.unpack(f"<{count * 2}f", raw_cf32le)
    peak = 0.0
    clipping = 0
    total = 0.0
    for index in range(count):
        real = values[2 * index]
        imag = values[2 * index + 1]
        if abs(real) >= 1.0 or abs(imag) >= 1.0:
            clipping += 1
        magnitude = math.hypot(real, imag)
        if magnitude > peak:
            peak = magnitude
        total += magnitude * magnitude
    rms = math.sqrt(total / count) if count else 0.0
    return {
        "peak_dbfs": (20.0 * math.log10(peak)) if peak > 0 else float("-inf"),
        "rms_dbfs": (20.0 * math.log10(rms)) if rms > 0 else float("-inf"),
        "clipping_samples": clipping,
        "sample_count": count,
    }


def measure_gain_step_metrics_fast(raw_cf32le: bytes) -> dict:
    """`measure_gain_step_metrics`와 동일 정의의 numpy binary64 구현.

    §9.2 step당 100 슬롯 판정이 캡처 일정과 경쟁하지 않도록 빠른 경로를
    제공한다 (수치 정의는 동일: peak/RMS dBFS, clipping |re|/|im|≥1.0)."""

    import numpy

    values = numpy.frombuffer(raw_cf32le, dtype=numpy.dtype("<c8")).astype(
        numpy.complex128
    )
    clipping = int(
        ((numpy.abs(values.real) >= 1.0) | (numpy.abs(values.imag) >= 1.0)).sum()
    )
    magnitude = numpy.abs(values)
    peak = float(magnitude.max()) if values.size else 0.0
    rms = float(numpy.sqrt(numpy.mean(magnitude ** 2))) if values.size else 0.0
    return {
        "peak_dbfs": (20.0 * math.log10(peak)) if peak > 0 else float("-inf"),
        "rms_dbfs": (20.0 * math.log10(rms)) if rms > 0 else float("-inf"),
        "clipping_samples": clipping,
        "sample_count": int(values.size),
    }


#: §9.2 v0.8.20 동축 RMS 허용 범위 (하한, 상한) dBFS — 호출자가 프로필 범위를 주지
#: 않으면 이 값으로 판정한다 (`rf_profiles.COAX_PROFILE.gain_step_rms_window_dbfs`와 같다).
DEFAULT_GAIN_STEP_RMS_WINDOW_DBFS = (-32.0, -12.0)


def gain_step_acceptable(
    metrics: dict, rms_window_dbfs=DEFAULT_GAIN_STEP_RMS_WINDOW_DBFS,
) -> bool:
    """§9.2 v0.8.20: peak ≤ -3 dBFS, clipping 0, RMS는 `rms_window_dbfs` 안(양끝 포함).

    기본 범위는 동축 -32..-12 dBFS다. 무선 등 다른 RF 운용 프로필은 자기 프로필의
    `gain_step_rms_window_dbfs`를 넘긴다. peak·clipping 조건과 metric 계산식은 범위와
    무관하게 동일하다."""

    rms_min, rms_max = rms_window_dbfs
    return (
        metrics["clipping_samples"] == 0
        and metrics["peak_dbfs"] <= -3.0
        and rms_min <= metrics["rms_dbfs"] <= rms_max
    )


__all__ = (
    "CFO_FAILED_IQ_MAX_SAMPLES",
    "CFO_FFT_DIAG_BASIS",
    "CFO_FFT_DIAG_RESOLUTION_HZ",
    "CFO_FFT_DIAG_TONE_BIN",
    "CFO_NOISE_FLOOR_DEFINITION",
    "CFO_NOISE_FLOOR_METRIC",
    "DEFAULT_GAIN_STEP_RMS_WINDOW_DBFS",
    "CfoProbePlanEntry",
    "HOST_TIME_ANCHOR_PROFILE",
    "cfo_fft_floor_powers",
    "acquire_host_time_fit",
    "canonical_utc_anchor",
    "collect_bracket",
    "collect_utc_anchor",
    "gain_step_acceptable",
    "host_affine_fit_summary",
    "host_clock_identity",
    "link11_calibration_burst_device_bytes",
    "measure_cfo_path_rx",
    "measure_gain_step_metrics",
    "probe_vector_bytes",
    "probe_vector_sha256",
    "read_monotonic_raw_ns",
    "read_realtime_ns",
    "receive_cfo_burst",
    "summarize_cfo_burst",
    "summarize_cfo_noise_floor",
    "transmit_cfo_probe",
)
