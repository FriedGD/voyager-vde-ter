"""무선(OTA) CFO 진단 증거 보강 — 블록별 f_block 기록과 원본 burst IQ 제한 보존.

시험 대상은 **진단 보존 경로만**이다. CFO 계산식(`estimate_block`·`estimate_burst`·`fit_path`),
블록 검사, 유효 블록 수 기준, 합격 상한, probe gain·파형·버스트 수·간격·horizon은 바꾸지 않았고
여기서도 바꾸지 않는다. 합성 IQ 반례(톤 25 kHz + DC 성분)는 진단 기록이 가능한지만 보이며
실장비 원인 확정이 아니다.

추가: 무선 프로필의 `run_cfo`는 무선 전용 추정기(`cfo_ota`, 최소 80 블록, 추세 신뢰성
검사)를 쓴다. 그래서 `run_cfo` 기반 시험의 기준 판정은 같은 추정기(`ota=True`)로 만들고, 저장 트리거
③(u_k>1000)·⑤(FFT 불일치>500)는 새 추정기의 유효 burst에서는 도달하지 않으므로 선택 논리를 직접
확인한다. `_measure(ota=False)`는 종전(동축) 추정기 그대로다.
"""

from __future__ import annotations

import hashlib
import json
import os
from types import SimpleNamespace

import numpy
import pytest

from vdeter.b210_system import hw_operations, pi_runtime
from vdeter.b210_system.cfo import (
    BLOCK_SAMPLES,
    BLOCKS_PER_BURST,
    PROBE_SAMPLES,
    CfoError,
    estimate_block,
    estimate_burst,
)
from vdeter.b210_system.cfo_ota import estimate_block_ota
from vdeter.b210_system.pi_runtime import PiOperations

from tests.unit.test_ota_cfo_failure_path import (  # noqa: F401 - autouse fixture 포함
    LOWER_HZ,
    UPPER_HZ,
    _RxWorker,
    _entry,
    _ops,
    _rf_off_clock,
    _write_cfo_plan,
)

FS = 307_200.0
_N = numpy.arange(PROBE_SAMPLES)


def _burst(cfo_hz: float = 0.0, *, amplitude: float = 0.125, dc: float = 0.0,
           silent_blocks: int = 0, split_cfo_hz: float | None = None) -> bytes:
    """합성 1초 probe 수신 IQ. `split_cfo_hz`가 있으면 앞 절반 +, 뒤 절반 − 로 나눈다(u_k 확대)."""

    if split_cfo_hz is None:
        signal = amplitude * numpy.exp(2j * numpy.pi * (25_000.0 + cfo_hz) * _N / FS)
    else:
        half = PROBE_SAMPLES // 2
        first = amplitude * numpy.exp(2j * numpy.pi * (25_000.0 + split_cfo_hz) * _N[:half] / FS)
        second = amplitude * numpy.exp(2j * numpy.pi * (25_000.0 - split_cfo_hz) * _N[half:] / FS)
        signal = numpy.concatenate([first, second])
    signal = signal + dc
    if silent_blocks:
        signal[: silent_blocks * BLOCK_SAMPLES] = 0.0
    return signal.astype(numpy.complex64).tobytes()


def _measure(bursts, block_detail, path="C3", tx="ROC", rx="MASS-B", ota=False):
    worker = _RxWorker(list(bursts))
    return hw_operations.measure_cfo_path_rx(
        worker, _entry(path, tx, rx), accept_bound_hz=3000.0, block_detail=block_detail,
        **({"ota_estimator": True} if ota else {}))


def _verdict_without_detail(bursts, path="C3", tx="ROC", rx="MASS-B", ota=False):
    try:
        result = _measure(bursts, False, path, tx, rx, ota=ota)
    except Exception as error:  # noqa: BLE001
        return ("ERROR", type(error).__name__, getattr(error, "cfo_stage", None))
    return ("OK", result["passed"], result["fit"], result["estimates"])


def _run(tmp, endpoint_id, bursts, paths, **resolved_extra):
    worker = _RxWorker(list(bursts))
    ops = _ops(tmp, endpoint_id, worker)
    for key, value in resolved_extra.items():
        setattr(ops.resolved, key, value)
    sha = _write_cfo_plan(tmp, paths)
    return ops, worker, ops.run_cfo({"cfo_plan_sha256": sha})


def _rx_records(ops):
    return [e for e in ops.evidence if e["kind"] in ("cfo_rx", "cfo_rx_failed")]


def _flush_record(ops):
    (record,) = [e for e in ops.evidence if e["kind"] == "cfo_diag_flush"]
    return record


def _iq_files(tmp):
    directory = os.path.join(tmp, pi_runtime.CFO_DIAG_IQ_DIR)
    if not os.path.isdir(directory):
        return []
    return sorted(f for f in os.listdir(directory) if f.endswith(".cf32le"))


# ============================== 1. 진단 on/off에서 판정값 동일 =============================


@pytest.mark.parametrize("cfos", [
    [0.0, 100.0, -100.0, 50.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0],      # 통과
    [3200.0] * 10,                                                   # 블록 통과·b_cfo 초과
])
def test_block_detail_flag_leaves_f_k_u_k_fit_and_verdict_identical(cfos):
    bursts = [_burst(c) for c in cfos]
    plain = _measure(bursts, False)
    detail = _measure(bursts, True)
    for key in ("estimates", "fit", "b_cfo_hz", "passed", "raw_iq_sha256", "cfo_accept_bound_hz"):
        assert plain[key] == detail[key]
    assert [(b["f_k_hz"], b["u_k_hz"], b["valid_blocks"]) for b in plain["bursts"]] == [
        (b["f_k_hz"], b["u_k_hz"], b["valid_blocks"]) for b in detail["bursts"]]
    # off: 종전 출력 그대로 (원본·블록 표·fit 진단 없음)
    assert "raw_bursts" not in plain and "fit_diag" not in plain
    assert all("blocks" not in b and "fft_diag" not in b for b in plain["bursts"])
    # on: 원본 10개가 입력 bytes 그대로, 블록 표 100개, r_max burst 지정
    assert detail["raw_bursts"] == bursts
    assert all(len(b["blocks"]) == BLOCKS_PER_BURST for b in detail["bursts"])
    assert 0 <= detail["fit_diag"]["r_max_burst_index"] < 10
    assert detail["passed"] == (cfos[0] == 0.0)


def test_r_max_burst_is_the_first_maximum_of_the_same_residual_terms():
    cfos = [0.0] * 10
    cfos[6] = 400.0
    detail = _measure([_burst(c) for c in cfos], True)
    residuals = [float(r) for r in detail["fit_diag"]["residual_plus_u_hz"]]
    assert detail["fit_diag"]["r_max_burst_index"] == 6
    assert max(residuals) == pytest.approx(float(detail["fit"]["r_max"]))


# ============================== 2. 정상 경로: 첫 버스트 + 최종 근거 버스트 ===================


def test_passing_path_keeps_first_and_final_evidence_bursts_with_verified_bytes(tmp_path):
    tmp = str(tmp_path)
    cfos = [0.0] * 10
    cfos[6] = 60.0      # r_max burst(잔차 ~54 Hz < 추세 바닥 100 Hz → 무선 추정기에서도 통과)
    bursts = [_burst(c) for c in cfos]
    ops, worker, passed = _run(tmp, "MASS-A", bursts, (("C1", "ROC", "MASS-A"),),
                               run_id="diag-run-1", b210_serial="FA00002",
                               deployment_manifest_sha256="d" * 64, resolved_sha256="e" * 64)
    assert passed is True
    (record,) = _rx_records(ops)
    assert record["kind"] == "cfo_rx" and record["passed"] is True
    diag = record["diag"]
    assert diag["policy"] == pi_runtime.CFO_DIAG_POLICY_ID
    assert diag["first_burst"] == {"burst_index": 0, "selected": True}
    assert diag["final_evidence_burst"]["burst_index"] == 6 and diag["final_evidence_burst"]["selected"]
    assert [s["burst_index"] for s in diag["selected"]] == [0, 6]
    assert diag["selected"][0]["reasons"] == ["FIRST_BURST"]
    assert diag["selected"][1]["reasons"] == ["FINAL_FIT_EVIDENCE_R_MAX"]
    assert diag["not_saved"] == []
    assert diag["evidence_complete"] is True and diag["counts"]["saved"] == 2
    assert _flush_record(ops)["evidence_complete"] is True
    # 파일: 원본 byte·sample 수·SHA 일치
    assert _iq_files(tmp) == ["MASS-A-C1-burst00.cf32le", "MASS-A-C1-burst06.cf32le"]
    for entry in diag["files"]:
        index = entry["burst_index"]
        data = open(os.path.join(tmp, entry["iq_file"]), "rb").read()
        assert data == bursts[index] and len(data) == PROBE_SAMPLES * 8
        assert hashlib.sha256(data).hexdigest() == entry["iq_sha256"] == record["raw_iq_sha256"][index]
        meta = json.load(open(os.path.join(tmp, entry["metadata_file"]), encoding="utf-8"))
        assert meta["artifact_type"] == pi_runtime.CFO_DIAG_IQ_ARTIFACT_TYPE
        assert meta["run_id"] == "diag-run-1" and meta["rx_b210_serial"] == "FA00002"
        assert meta["deployment_manifest_sha256"] == "d" * 64 and meta["endpoint_plan_sha256"] == "e" * 64
        assert meta["rf_profile_id"] == "OTA_SINGLE_TX_RX_V1" and meta["medium"] == "OTA"
        assert meta["sample_count"] == PROBE_SAMPLES and meta["sample_rate_hz"] == 307200
        assert meta["dtype"].startswith("cf32le") and meta["iq_sha256"] == entry["iq_sha256"]
        assert meta["requested_probe_rx_gain_db"] == 40 and meta["readback_probe_rx_gain_db"] == 40.0
        assert "AT_CFO_PATH_START" in meta["readback_probe_rx_gain_basis"]
        assert meta["rx_lo_readback"]["value"]["rx_lo_hz"] == UPPER_HZ
        assert meta["configure_time_lane_readback"]["basis"].startswith("CONFIGURE_TIME")
        assert "device_temperature" in meta["not_measured"]
        assert meta["scheduled_tx_hardware_ns"] == 10_000_000_000 + index * 6_800_000_000
        assert meta["rx_metadata_hardware_ns"] == meta["requested_rx_hardware_ns"] + 7
        assert isinstance(meta["host_raw_ns_read_done"], int)
        assert float(meta["f_k_hz"]) == pytest.approx(cfos[index], abs=0.1)
        assert meta["blocks_file"] == diag["blocks_file"]["file"]
        assert meta["shared_with_cfo_failed_iq"] is False
    # 블록 표 사이드카: 10 burst × 100 block, 운영 f_block 그대로
    blocks = json.load(open(os.path.join(tmp, diag["blocks_file"]["file"]), encoding="utf-8"))
    assert blocks["artifact_type"] == pi_runtime.CFO_DIAG_BLOCKS_ARTIFACT_TYPE
    assert blocks["burst_count"] == 10 and all(len(b["blocks"]) == 100 for b in blocks["bursts"])
    sample = blocks["bursts"][6]["blocks"][3]
    block_bytes = bursts[6][3 * BLOCK_SAMPLES * 8:4 * BLOCK_SAMPLES * 8]
    expected = estimate_block_ota(block_bytes)          # 무선 운영값(대역 분리 lag-1)
    legacy = estimate_block(block_bytes)                # 종전 전대역 lag-1은 비교 진단으로 남는다
    assert sample["valid"] is True and sample["reason"] == "VALID"
    assert float(sample["f_block_hz"]) == expected.f_b_hz
    assert float.fromhex(sample["f_block_hex"]) == expected.f_b_hz
    assert float(sample["f_lag1_hz"]) == legacy.f_b_hz and sample["legacy_reason"] == "VALID"
    assert blocks["algorithm"]["id"] == "OTA_TONE_ISOLATED_CFO_V1" and "cfo_ota" in blocks["f_block_basis"]
    assert sample["fft_peak_bin"] == 251 and sample["fft_diag_hz"] == 100.0
    assert abs(sample["f_block_minus_fft_hz"] + 40.0) < 1.0
    assert {"rms_dbfs", "peak_dbfs", "clipped_samples", "tone_ratio_db", "floor_dbfs",
            "dc_bin_dbfs", "image_bin_dbfs"} <= set(sample)
    # runtime 증거에는 블록 표가 남지 않는다 (사이드카로 분리).
    assert all("blocks" not in b for b in record["bursts"])
    assert record["bursts"][0]["fft_diag"]["resolution_hz"] == 100
    assert record["bursts"][0]["fft_diag"]["peak_search_bins"] == [50, 450]


# ============================== 3. 이상 조건은 저장만 유발하고 판정은 바꾸지 않는다 ============


def test_each_anomaly_condition_triggers_storage_only(tmp_path):
    tmp = str(tmp_path)
    # 선형 ramp(520 Hz/burst): 무선 추정기의 추세 검사는 통과하고(잔차 ~0) ④ step>500이 매 burst,
    # ② |f_k|>3000이 burst 6부터, ① invalid 블록은 burst 1. b_cfo는 상한을 넘는다(한계 초과, 실패 아님).
    cfos = [520.0 * k for k in range(10)]
    bursts = [_burst(c, silent_blocks=(5 if k == 1 else 0)) for k, c in enumerate(cfos)]
    reference = _verdict_without_detail(bursts, ota=True)
    ops, worker, passed = _run(tmp, "MASS-B", bursts, (("C3", "ROC", "MASS-B"),))
    (record,) = _rx_records(ops)
    assert reference[0] == "OK" and record["passed"] == reference[1] == passed is False
    assert record["fit"] == reference[2] and record["estimates"] == reference[3]
    assert record["verdict"] == "CFO_LIMIT_EXCEEDED"
    diag = record["diag"]
    flags = {e["burst_index"]: e["conditions"] for e in diag["bursts"]}
    assert flags[1]["c1_invalid_blocks"] and not any(flags[0].values())
    assert flags[1]["c4_step_gt_bound"] and not flags[1]["c2_abs_fk_gt_bound"]
    assert flags[6]["c2_abs_fk_gt_bound"] and flags[6]["c4_step_gt_bound"]
    assert not any(flags[k]["c3_uk_gt_bound"] or flags[k]["c5_fft_mismatch_gt_bound"] for k in flags)
    assert diag["bursts"][1]["invalid_blocks"] == 5
    # 시간순 최초 이상 3개(1,2,3)만; 4~9는 한도로 미저장이되 index·사유·조건은 남는다.
    anomaly_selected = [s["burst_index"] for s in diag["selected"]
                        if any(r.startswith("ANOMALY") for r in s["reasons"])]
    assert anomaly_selected == [1, 2, 3]
    (skipped,) = [n for n in diag["not_saved"] if n["burst_index"] == 6]
    assert skipped["reason"].startswith("ANOMALY_LIMIT_PER_PATH") and "c2_abs_fk_gt_bound" in skipped["conditions"]
    selected = [s["burst_index"] for s in diag["selected"]]
    assert selected[0] == 0 and len(selected) <= pi_runtime.CFO_DIAG_IQ_MAX_PER_PATH
    assert len(_iq_files(tmp)) == len(selected) == diag["counts"]["saved"]
    # invalid 블록은 null f_block과 운영 reason을 그대로 둔다 (다시 계산하지 않는다).
    blocks = json.load(open(os.path.join(tmp, diag["blocks_file"]["file"]), encoding="utf-8"))
    burst1 = blocks["bursts"][1]["blocks"]
    assert [b["valid"] for b in burst1[:5]] == [False] * 5
    assert {b["reason"] for b in burst1[:5]} == {"SILENT"}
    assert all(b["f_block_hz"] is None and b["f_block_hex"] is None
               and b["f_block_minus_fft_hz"] is None for b in burst1[:5])
    assert all(b["valid"] and b["f_block_hz"] is not None for b in burst1[5:])
    assert blocks["bursts"][1]["reason_counts"] == {"SILENT": 5, "VALID": 95}


def test_uk_and_fft_mismatch_triggers_still_select_storage_when_present(tmp_path):
    """③ u_k>1000·⑤ FFT 불일치>500은 저장 트리거로 남아 있다 — 새 추정기의 유효 burst에서는 도달하지
    않으므로(산포 초과는 측정 실패, 유효 블록의 f_block은 FFT bin ±350 Hz 안) 선택 논리를 직접 확인한다."""
    ops = _ops(str(tmp_path), "MASS-B", _RxWorker([]))
    raw = [b"\0" * 16] * 4
    bursts = [
        {"burst_index": 0, "sample_count": 2, "f_k_hz": 0.0, "u_k_hz": 10.0, "block_count": 100, "valid_blocks": 100},
        {"burst_index": 1, "sample_count": 2, "f_k_hz": 0.0, "u_k_hz": 1500.0, "block_count": 100, "valid_blocks": 100},
        {"burst_index": 2, "sample_count": 2, "f_k_hz": 0.0, "u_k_hz": 10.0, "block_count": 100, "valid_blocks": 100,
         "fft_diag": {"f_block_minus_fft_abs_median_hz": 600.0}},
        {"burst_index": 3, "sample_count": 2, "f_k_hz": 0.0, "u_k_hz": 10.0, "block_count": 100, "valid_blocks": 100},
    ]
    diag = ops._select_cfo_diag(_entry(), {"bursts": bursts, "fit_diag": {"r_max_burst_index": 3}}, raw)
    flags = {e["burst_index"]: e["conditions"] for e in diag["bursts"]}
    assert flags[1]["c3_uk_gt_bound"] and flags[2]["c5_fft_mismatch_gt_bound"] and not any(flags[0].values())
    assert [(s["burst_index"], s["reasons"]) for s in diag["selected"]] == [
        (0, ["FIRST_BURST"]), (1, ["ANOMALY:c3_uk_gt_bound"]), (2, ["ANOMALY:c5_fft_mismatch_gt_bound"]),
        (3, ["FINAL_FIT_EVIDENCE_R_MAX"])]
    ops._cfo_diag_pending = []


def test_blocks_pass_but_final_b_cfo_exceeds_bound_still_preserves_iq(tmp_path):
    tmp = str(tmp_path)
    # 버스트별 |f_k| ≤ 3000·step 300 < 500 → 이상 조건 없음. 추세 b가 커 b_cfo가 3000을 넘는다.
    cfos = [300.0 * k for k in range(10)]
    bursts = [_burst(c) for c in cfos]
    reference = _verdict_without_detail(bursts, ota=True)
    ops, worker, passed = _run(tmp, "MASS-B", bursts, (("C3", "ROC", "MASS-B"),))
    (record,) = _rx_records(ops)
    assert record["kind"] == "cfo_rx" and passed is False and reference[1] is False
    assert record["verdict"] == "CFO_LIMIT_EXCEEDED"
    assert record["fit"] == reference[2]
    diag = record["diag"]
    assert not any(e["anomalous"] for e in diag["bursts"])
    assert [s["burst_index"] for s in diag["selected"]] == sorted(
        {0, record["fit_diag"]["r_max_burst_index"]})
    assert len(_iq_files(tmp)) == len(diag["selected"]) and diag["evidence_complete"] is True


# ============================== 4. 중복·한도 =============================================


def test_duplicate_selection_shares_one_file_and_run_limit_is_enforced(tmp_path, monkeypatch):
    tmp = str(tmp_path)
    monkeypatch.setattr(pi_runtime, "CFO_DIAG_IQ_MAX_PER_RUN", 3)
    # C3: burst 0이 첫 버스트이자 이상(①)이자 r_max 근거(60 Hz 이탈) → 파일 하나, 사유 셋.
    c3 = [_burst(60.0, silent_blocks=3)] + [_burst(0.0)] * 9
    c5 = [_burst(0.0)] * 5 + [_burst(0.0, silent_blocks=3)] * 5
    ops, worker, passed = _run(tmp, "MASS-B", c3 + c5,
                               (("C3", "ROC", "MASS-B"), ("C5", "MASS-A", "MASS-B")))
    first, second = _rx_records(ops)
    assert first["path_id"] == "C3" and second["path_id"] == "C5"
    (only,) = first["diag"]["selected"]
    assert only["burst_index"] == 0
    assert only["reasons"] == ["FIRST_BURST", "ANOMALY:c1_invalid_blocks", "FINAL_FIT_EVIDENCE_R_MAX"]
    assert first["diag"]["counts"]["saved"] == 1
    # C5: 첫 0 + 이상 5,6,7 + r_max → 5개 후보 중 process 상한(3)까지 2개만 저장.
    c5_diag = second["diag"]
    assert c5_diag["counts"]["saved"] == 2
    limited = [n for n in c5_diag["not_saved"] if n["reason"].startswith("RUN_LIMIT")]
    assert len(limited) == len(c5_diag["selected"]) - 2 and all("selection_reasons" in n for n in limited)
    assert len(_iq_files(tmp)) == 3
    assert _flush_record(ops)["iq_saved"] == 3
    # 판정은 진단과 무관하게 같은 추정기의 결과다.
    assert first["passed"] == _verdict_without_detail(c3, ota=True)[1] is True
    assert second["passed"] == _verdict_without_detail(c5, "C5", "MASS-A", "MASS-B", ota=True)[1] is True


# ============================== 5. 수신 실패·추정 실패·fit 실패 ============================


def test_receive_failure_at_first_burst_records_reason_and_no_file(tmp_path):
    tmp = str(tmp_path)
    worker = _RxWorker([_burst(0.0)] * 10, overflow_at=0)
    ops = _ops(tmp, "MASS-A", worker)
    sha = _write_cfo_plan(tmp, (("C1", "ROC", "MASS-A"),))
    assert ops.run_cfo({"cfo_plan_sha256": sha}) is False
    (failure,) = _rx_records(ops)
    assert failure["stage"] == "RECEIVE" and failure["failed_iq"]["not_saved"]
    diag = failure["diag"]
    assert diag["first_burst"] == {"burst_index": 0, "selected": False, "reason": "RECEIVE_FAILED_NO_IQ"}
    assert diag["final_evidence_burst"] == {"selected": False, "reason": "FIT_NOT_AVAILABLE:RECEIVE"}
    assert diag["selected"] == [] and _iq_files(tmp) == []
    assert diag["evidence_complete"] is True  # 저장 실패가 아니라 수신 실패다


def test_estimate_failure_shares_the_existing_failed_iq_file(tmp_path):
    tmp = str(tmp_path)
    weak = _burst(0.0, amplitude=0.001)
    bursts = [_burst(0.0), weak] + [_burst(0.0)] * 8
    ops, worker, passed = _run(tmp, "MASS-B", bursts, (("C3", "ROC", "MASS-B"),))
    assert passed is False
    (failure,) = _rx_records(ops)
    assert failure["stage"] == "ESTIMATE"
    failed_iq = failure["failed_iq"]
    assert failed_iq["iq_file"].endswith("MASS-B-C3-burst01.cf32le")
    diag = failure["diag"]
    assert [s["burst_index"] for s in diag["selected"]] == [0, 1]
    assert diag["selected"][1]["reasons"] == ["ANOMALY:c1_invalid_blocks"]
    assert diag["final_evidence_burst"]["reason"] == "FIT_NOT_AVAILABLE:ESTIMATE"
    # burst 1은 기존 cfo-failed-iq 파일을 공유한다 — cfo-diag-iq에는 burst00만 쓴다.
    assert _iq_files(tmp) == ["MASS-B-C3-burst00.cf32le"]
    shared = [f for f in diag["files"] if f["burst_index"] == 1][0]
    assert shared["shared_with_cfo_failed_iq"] is True and shared["iq_file"] == failed_iq["iq_file"]
    assert shared["iq_sha256"] == failed_iq["iq_sha256"]
    meta = json.load(open(os.path.join(tmp, shared["metadata_file"]), encoding="utf-8"))
    assert meta["iq_file"] == failed_iq["iq_file"] and meta["cfo_stage"] == "ESTIMATE"
    assert diag["counts"]["shared_with_cfo_failed_iq"] == 1 and _flush_record(ops)["iq_shared"] == 1
    # 블록 표에는 실패 burst의 블록 사유(RMS_OUT_OF_RANGE·null f_block)가 그대로 있다.
    blocks = json.load(open(os.path.join(tmp, diag["blocks_file"]["file"]), encoding="utf-8"))
    assert blocks["burst_count"] == 2
    assert {b["reason"] for b in blocks["bursts"][1]["blocks"]} == {"RMS_OUT_OF_RANGE"}
    assert all(b["f_block_hz"] is None for b in blocks["bursts"][1]["blocks"])


# ============================== 6. 저장 실패·타이밍 ========================================


def test_save_failure_marks_evidence_incomplete_without_changing_the_verdict(tmp_path, monkeypatch):
    tmp = str(tmp_path)

    def broken(path, data):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(pi_runtime, "_write_bytes_atomic", broken)
    bursts = [_burst(0.0)] * 10
    ops, worker, passed = _run(tmp, "MASS-A", bursts, (("C1", "ROC", "MASS-A"),))
    assert passed is True
    (record,) = _rx_records(ops)
    assert record["passed"] is True and record["fit"]["passed"] is True
    diag = record["diag"]
    assert diag["evidence_complete"] is False
    assert diag["counts"]["failed"] == len(diag["selected"]) and diag["counts"]["saved"] == 0
    assert all("No space left" in f["error"] for f in diag["files"])
    assert "No space left" in diag["blocks_file"]["error"]
    flush = _flush_record(ops)
    assert flush["evidence_complete"] is False and flush["iq_failed"] == len(diag["selected"])
    assert _iq_files(tmp) == []


def test_no_file_write_happens_inside_the_receive_loop(tmp_path):
    tmp = str(tmp_path)
    diag_dirs = [os.path.join(tmp, pi_runtime.CFO_DIAG_IQ_DIR),
                 os.path.join(tmp, pi_runtime.CFO_DIAG_BLOCKS_DIR)]
    seen = []

    class _Guard(_RxWorker):
        def read_rx_cf32_lane(self, *args, **kwargs):
            seen.append([os.path.isdir(d) for d in diag_dirs])
            return super().read_rx_cf32_lane(*args, **kwargs)

        def submit_rx_lane(self, *args, **kwargs):
            seen.append([os.path.isdir(d) for d in diag_dirs])
            return super().submit_rx_lane(*args, **kwargs)

    # MASS-B가 C3 뒤 C5를 수신한다 — C3의 선택분도 C5 수신이 끝날 때까지 쓰지 않는다.
    worker = _Guard([_burst(0.0, silent_blocks=3)] + [_burst(0.0)] * 19)
    ops = _ops(tmp, "MASS-B", worker)
    sha = _write_cfo_plan(tmp, (("C3", "ROC", "MASS-B"), ("C5", "MASS-A", "MASS-B")))
    ops.run_cfo({"cfo_plan_sha256": sha})
    assert len(seen) >= 40 and not any(any(flags) for flags in seen)
    assert all(os.path.isdir(d) for d in diag_dirs)
    # 원본 보류 버퍼는 flush 뒤 비어 있다.
    assert ops._cfo_diag_pending == []


# ============================== 7. 동축·시험 seam 회귀 ====================================


def _coax_ops(tmp, worker):
    lanes = {"0": {"tx_center_frequency_hz": LOWER_HZ, "rx_center_frequency_hz": UPPER_HZ,
                   "tx_gain_db": 0.0, "rx_gain_db": 0.0, "tx_antenna": "TX/RX",
                   "rx_antenna": "RX2", "tx_sample_rate_hz": 307200.0,
                   "rx_sample_rate_hz": 307200.0}}
    radio = SimpleNamespace(lease=SimpleNamespace(worker=worker, gain_db=(0, 0),
                                                  readback={"lanes": lanes}))
    endpoint = SimpleNamespace(dependencies=SimpleNamespace(radio=radio),
                               b210_graph={"rf_a_stack": "A", "rf_b_stack": "B"})
    resolved = SimpleNamespace(lane_map_profile="STAGE7_C1_C6_TRIANGLE_V1", run_mode="GAIN_CALIBRATION",
                               endpoint_common_rx_gain_db=None, upper_rf_tune_hz=UPPER_HZ,
                               lower_rf_tune_hz=LOWER_HZ)
    ops = PiOperations(endpoint=endpoint, resolved=resolved, run_root=tmp, endpoint_id="MASS-A")
    times = tuple(10_000_000_000 + k * 6_800_000_000 for k in range(10))
    ops._plan_times_to_hardware = lambda worker, entry, phase="PRE_CORRECTION": times
    ops._wait_until_hardware = lambda worker, hardware_ns: None
    return ops


def test_coax_cfo_rx_evidence_and_files_are_unchanged(tmp_path):
    tmp = str(tmp_path)
    worker = _RxWorker([_burst(0.0)] * 10)
    ops = _coax_ops(tmp, worker)
    os.makedirs(os.path.join(tmp, "plans"), exist_ok=True)
    plan = {"probe_vector_sha256": "ab" * 32, "probe_tx_gain_db": 40, "probe_rx_gain_db": 40,
            "paths": [{"path_id": "C1", "tx_endpoint_id": "ROC", "rx_endpoint_id": "MASS-A",
                       "tx_lane_index": 0, "rx_lane_index": 0, "scheduled_host_raw_ns": [1, 2]}]}
    data = json.dumps(plan, sort_keys=True).encode()
    with open(os.path.join(tmp, "plans", "cfo_plan.json"), "wb") as handle:
        handle.write(data)
    assert ops.run_cfo({"cfo_plan_sha256": hashlib.sha256(data).hexdigest()}) is True
    (record,) = _rx_records(ops)
    assert "diag" not in record and "fit_diag" not in record and "raw_bursts" not in record
    assert all("blocks" not in b and "fft_diag" not in b for b in record["bursts"])
    assert not any(e["kind"] == "cfo_diag_flush" for e in ops.evidence)
    assert not os.path.exists(os.path.join(tmp, pi_runtime.CFO_DIAG_IQ_DIR))
    assert not os.path.exists(os.path.join(tmp, pi_runtime.CFO_DIAG_BLOCKS_DIR))


def test_capture_seam_off_restores_the_previous_ota_output(tmp_path):
    tmp = str(tmp_path)
    worker = _RxWorker([_burst(0.0)] * 10)
    ops = _ops(tmp, "MASS-A", worker)
    ops.cfo_diag_capture = False
    sha = _write_cfo_plan(tmp, (("C1", "ROC", "MASS-A"),))
    assert ops.run_cfo({"cfo_plan_sha256": sha}) is True
    (record,) = _rx_records(ops)
    assert "diag" not in record and _iq_files(tmp) == []
    assert not any(e["kind"] == "cfo_diag_flush" for e in ops.evidence)


# ============================== 8. 합성 반례: FFT 톤 위치 유지·전대역 상관 추정 치우침 =========


def test_synthetic_dc_component_keeps_fft_peak_but_biases_f_block_and_is_recorded():
    """합성 반례(실장비 원인 확정 아님): 25 kHz 톤 + DC 성분. estimate_block의 lag-1 상관 추정은
    DC(0 Hz) 쪽으로 끌려 음의 f_block을 내지만 FFT 피크는 bin 250에 그대로 있다. 진단 기록이
    이 불일치(⑤)와 DC bin 전력을 남기는지만 본다. 운영 추정값은 그대로 보존된다."""

    clean = _burst(0.0)
    biased = _burst(0.0, dc=0.03)
    clean_estimate = estimate_burst(clean)
    biased_estimate = estimate_burst(biased)
    assert abs(clean_estimate.f_k_hz) < 1.0
    assert biased_estimate.f_k_hz < -1000.0 and biased_estimate.valid_block_count == 100
    summary = hw_operations.summarize_cfo_burst(biased, biased_estimate.block_estimates,
                                                block_detail=True)
    assert summary["tone_peak_bin_median"] == 250
    assert summary["fft_diag"]["f_block_minus_fft_abs_median_hz"] > 1000.0
    assert summary["fft_diag"]["valid_blocks_compared"] == 100
    assert summary["fft_diag"]["dc_bin_dbfs"]["median"] > summary["fft_diag"]["image_bin_dbfs"]["median"] + 20.0
    block = summary["blocks"][0]
    assert float(block["f_block_hz"]) == biased_estimate.block_estimates[0].f_b_hz
    assert block["fft_peak_bin"] == 250 and block["fft_diag_hz"] == 0.0
    assert block["f_block_minus_fft_hz"] < -1000.0
    clean_summary = hw_operations.summarize_cfo_burst(clean, clean_estimate.block_estimates,
                                                      block_detail=True)
    assert clean_summary["fft_diag"]["f_block_minus_fft_abs_median_hz"] < 1.0
    # 진단 FFT는 에너지 게이트 탈락 블록에도 계산된다고 명시한다.
    assert "every block" in summary["fft_diag"]["basis"]


def test_estimate_burst_failure_still_carries_every_block_for_the_sidecar():
    with pytest.raises(CfoError) as caught:
        estimate_burst(_burst(0.0, amplitude=0.001))
    blocks = caught.value.block_estimates
    summary = hw_operations.summarize_cfo_burst(_burst(0.0, amplitude=0.001), blocks,
                                                block_detail=True)
    assert len(summary["blocks"]) == BLOCKS_PER_BURST
    assert all(b["f_block_hz"] is None and b["reason"] == "RMS_OUT_OF_RANGE" for b in summary["blocks"])
    assert summary["fft_diag"]["f_block_minus_fft_abs_median_hz"] is None
