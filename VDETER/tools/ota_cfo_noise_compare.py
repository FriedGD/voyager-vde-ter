"""OTA CFO gain 후보의 잡음 비교 (사용자 계산 계약).

기준: TX 40 / RX 40 dB 실행에서 보존한 CFO 실패 burst IQ(경로별 1개, metadata·SHA-256).
시험: `--cfo-only` 실행의 RX endpoint 증거(burst별 `fft_noise_floor.per_block_dbfs`).

지표는 `hw_operations.cfo_fft_floor_powers`의 FFT 잡음 바닥 전력 지표다 — 대역 적분 잡음이
아니고, 수신기 gain·noise figure를 교정한 안테나 입력 잡음도 아니다. 비교용 추정 지표다.

경로별 대표값 = 유효 block 선형 잡음 전력의 중앙값(시험은 그 경로의 모든 수신 burst block).
    N_adjusted_dB = N_measured_dBFS - (RX_gain_readback_dB - 40)
    noise_ratio   = 10 ** ((N_adjusted_dB - N_baseline_adjusted_dB) / 10)
noise_ratio >= 1.10이면 10% 이상 증가(FAIL). 경로마다 판정하고 평균하지 않는다.
비교 조건을 검증할 수 없으면 NOT_EVALUABLE이며 통과로 보지 않는다.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import statistics
import sys

REFERENCE_GAIN_DB = 40.0
NOISE_RATIO_LIMIT = 1.10
SAMPLE_RATE_HZ = 307_200
BURST_SAMPLES = 307_200
#: 기준 실행의 CFO 대표 3경로 (명세 §5.1, OTA lane 0).
PATHS = {"C1": ("ROC", "MASS-A"), "C3": ("ROC", "MASS-B"), "C5": ("MASS-A", "MASS-B")}


class CompareError(ValueError):
    """비교 조건을 검증할 수 없다."""


def median_linear_db(values_db) -> float:
    """dB 값 목록을 선형 전력으로 바꿔 중앙값을 구하고 다시 dB로 돌려준다."""

    linear = [10.0 ** (v / 10.0) for v in values_db]
    if not linear:
        raise CompareError("유효 block이 없다")
    return 10.0 * math.log10(statistics.median(linear))


def adjusted_db(measured_dbfs: float, rx_gain_readback_db: float) -> float:
    return measured_dbfs - (rx_gain_readback_db - REFERENCE_GAIN_DB)


def noise_ratio(trial_adjusted_db: float, baseline_adjusted_db: float) -> float:
    return 10.0 ** ((trial_adjusted_db - baseline_adjusted_db) / 10.0)


def _finite(value) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)


def judge_path(baseline: dict, trial: dict) -> dict:
    """한 경로의 판정. 입력: {"noise_dbfs", "rx_gain_readback_db"} 두 개."""

    out = {"baseline": baseline, "trial": trial}
    for side in (baseline, trial):
        if side is None or not _finite(side.get("noise_dbfs")) \
                or not _finite(side.get("rx_gain_readback_db")):
            out.update(verdict="NOT_EVALUABLE", reason="잡음 또는 RX gain readback 결측·비정상")
            return out
    base_adj = adjusted_db(baseline["noise_dbfs"], baseline["rx_gain_readback_db"])
    trial_adj = adjusted_db(trial["noise_dbfs"], trial["rx_gain_readback_db"])
    ratio = noise_ratio(trial_adj, base_adj)
    out.update(baseline_adjusted_db=base_adj, trial_adjusted_db=trial_adj,
               delta_db=trial_adj - base_adj, noise_ratio=ratio,
               increase_percent=(ratio - 1.0) * 100.0,
               # 경계(정확히 1.10)는 부동소수점 반올림과 무관하게 실패 쪽으로 판정한다.
               verdict="FAIL" if ratio >= NOISE_RATIO_LIMIT * (1.0 - 1e-12) else "PASS")
    return out


def overall(path_results: dict) -> str:
    """모든 기대 경로가 PASS일 때만 PASS. 하나라도 결측이면 NOT_EVALUABLE."""

    verdicts = [path_results.get(p, {}).get("verdict") for p in PATHS]
    if any(v == "FAIL" for v in verdicts):
        return "FAIL"
    if all(v == "PASS" for v in verdicts):
        return "PASS"
    return "NOT_EVALUABLE"


# --------------------------------------------------------------------------- 기준 IQ


def load_baseline(iq_dir: str, floor_fn) -> dict:
    """기준 IQ 디렉터리 → {path_id: {...}}. 검증 실패 경로는 "error"를 담는다."""

    result = {}
    for path_id, (tx, rx) in PATHS.items():
        record = {"path_id": path_id}
        try:
            names = [n for n in os.listdir(iq_dir)
                     if n.startswith(f"{rx}-{path_id}-burst") and n.endswith(".json")]
            if len(names) != 1:
                raise CompareError(f"metadata {len(names)}개 (1개여야 함)")
            meta_path = os.path.join(iq_dir, names[0])
            with open(meta_path, "rb") as handle:
                meta_bytes = handle.read()
            meta = json.loads(meta_bytes)
            with open(meta_path[:-5] + ".cf32le", "rb") as handle:
                data = handle.read()
            checks = {
                "iq_sha256": hashlib.sha256(data).hexdigest() == meta.get("iq_sha256"),
                "dtype": str(meta.get("dtype", "")).startswith("cf32le"),
                "sample_rate": meta.get("sample_rate_hz") == SAMPLE_RATE_HZ,
                "sample_count": meta.get("sample_count") == len(data) // 8 == BURST_SAMPLES,
                "path": (meta.get("path_id"), meta.get("tx_endpoint_id"),
                         meta.get("rx_endpoint_id")) == (path_id, tx, rx),
                "rx_gain": meta.get("requested_probe_rx_gain_db") == REFERENCE_GAIN_DB
                and _finite(meta.get("readback_probe_rx_gain_db")),
            }
            record.update(metadata_file=names[0],
                          metadata_sha256=hashlib.sha256(meta_bytes).hexdigest(),
                          iq_sha256=meta.get("iq_sha256"), checks=checks,
                          rx_gain_readback_db=meta.get("readback_probe_rx_gain_db"),
                          burst_index=meta.get("burst_index"))
            if not all(checks.values()):
                raise CompareError("검증 실패: " + ", ".join(k for k, v in checks.items() if not v))
            floors, excluded = floor_fn(data)
            valid_db = [10.0 * math.log10(v) for v in floors if v is not None]
            record.update(valid_blocks=len(valid_db), excluded=excluded,
                          per_block_dbfs=[round(v, 4) for v in valid_db],
                          noise_dbfs=median_linear_db(valid_db))
        except (OSError, ValueError, KeyError) as error:
            record["error"] = f"{type(error).__name__}: {error}"
        result[path_id] = record
    return result


def baseline_tx_gains(evidence_dir: str) -> dict:
    """기준 실행의 TX 측 CFO probe gain readback (경로별)."""

    gains = {}
    for path_id, (tx, _rx) in PATHS.items():
        try:
            with open(os.path.join(evidence_dir, f"{tx}-runtime.json"), encoding="utf-8") as h:
                evidence = json.load(h)["operations_evidence"]
            (record,) = [e for e in evidence
                         if e.get("kind") == "cfo_tx" and e.get("path_id") == path_id]
            gains[path_id] = record.get("probe_tx_gain_db")
        except (OSError, ValueError, KeyError) as error:
            gains[path_id] = f"error: {type(error).__name__}: {error}"
    return gains


# --------------------------------------------------------------------------- 시험 증거


def load_trial(evidence_dir: str, expected_tx: float, expected_rx: float) -> dict:
    """시험 실행 evidence 디렉터리 → {path_id: {...}}."""

    result = {}
    for path_id, (tx, rx) in PATHS.items():
        record = {"path_id": path_id}
        try:
            with open(os.path.join(evidence_dir, f"{rx}-runtime.json"), encoding="utf-8") as h:
                rx_ev = json.load(h)["operations_evidence"]
            with open(os.path.join(evidence_dir, f"{tx}-runtime.json"), encoding="utf-8") as h:
                tx_ev = json.load(h)["operations_evidence"]
            (rx_rec,) = [e for e in rx_ev if e.get("kind") in ("cfo_rx", "cfo_rx_failed")
                         and e.get("path_id") == path_id]
            (tx_rec,) = [e for e in tx_ev if e.get("kind") == "cfo_tx"
                         and e.get("path_id") == path_id]
            rx_rb = rx_rec["readback"]["probe_rx_gain_db"]
            tx_rb = tx_rec.get("probe_tx_gain_db")
            per_burst, values = [], []
            for burst in rx_rec.get("bursts") or []:
                floor = burst.get("fft_noise_floor")
                if floor is None:
                    per_burst.append({"burst_index": burst.get("burst_index"),
                                      "fft_noise_floor": None})
                    continue
                valid = [v for v in floor["per_block_dbfs"] if v is not None]
                values.extend(valid)
                per_burst.append({"burst_index": burst.get("burst_index"),
                                  "valid_blocks": len(valid), "excluded": floor["excluded"],
                                  "median_dbfs": floor["median_dbfs"]})
            record.update(
                cfo_kind=rx_rec["kind"], cfo_passed=rx_rec.get("passed"),
                cfo_stage=rx_rec.get("stage"), b_cfo_hz=rx_rec.get("b_cfo_hz"),
                bursts_received=len(rx_rec.get("bursts") or []),
                rx_gain_requested_db=rx_rec["requested"]["probe_rx_gain_db"],
                rx_gain_readback_db=rx_rb,
                tx_gain_requested_db=tx_rec["requested"]["probe_tx_gain_db"],
                tx_gain_readback_db=tx_rb,
                gain_match=(rx_rb == expected_rx and tx_rb == expected_tx
                            and rx_rec["requested"]["probe_rx_gain_db"] == expected_rx
                            and tx_rec["requested"]["probe_tx_gain_db"] == expected_tx),
                per_burst=per_burst, valid_blocks=len(values),
                noise_dbfs=median_linear_db(values) if values else None)
        except (OSError, ValueError, KeyError) as error:
            record["error"] = f"{type(error).__name__}: {error}"
        result[path_id] = record
    return result


def compare(baseline: dict, trial: dict) -> dict:
    paths = {}
    for path_id in PATHS:
        base, tri = baseline.get(path_id) or {}, trial.get(path_id) or {}
        if "error" in base or "error" in tri:
            paths[path_id] = {"verdict": "NOT_EVALUABLE",
                              "reason": base.get("error") or tri.get("error")}
            continue
        paths[path_id] = judge_path(
            {"noise_dbfs": base.get("noise_dbfs"),
             "rx_gain_readback_db": base.get("rx_gain_readback_db")},
            {"noise_dbfs": tri.get("noise_dbfs"),
             "rx_gain_readback_db": tri.get("rx_gain_readback_db")})
    return {"paths": paths, "noise_overall": overall(paths)}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--baseline-iq-dir", required=True)
    parser.add_argument("--baseline-evidence-dir", required=True)
    parser.add_argument("--trial-evidence-dir", required=True)
    parser.add_argument("--expect-tx", type=float, required=True)
    parser.add_argument("--expect-rx", type=float, required=True)
    parser.add_argument("--out", required=True)
    args = parser.parse_args(argv)
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))
    from vdeter.b210_system.hw_operations import (
        CFO_NOISE_FLOOR_DEFINITION,
        CFO_NOISE_FLOOR_METRIC,
        cfo_fft_floor_powers,
    )

    baseline = load_baseline(args.baseline_iq_dir, cfo_fft_floor_powers)
    base_tx = baseline_tx_gains(args.baseline_evidence_dir)
    for path_id, value in base_tx.items():
        baseline[path_id]["tx_gain_readback_db"] = value
        if value != REFERENCE_GAIN_DB and "error" not in baseline[path_id]:
            baseline[path_id]["error"] = f"기준 TX gain readback {value!r} != 40"
    trial = load_trial(args.trial_evidence_dir, args.expect_tx, args.expect_rx)
    report = {"metric": CFO_NOISE_FLOOR_METRIC, "definition": CFO_NOISE_FLOOR_DEFINITION,
              "note": "comparison index only; not antenna-referred noise calibrated for "
                      "receiver gain/noise figure",
              "formula": "N_adj = N_meas - (RX_gain_readback - 40); ratio = 10^((N_adj_trial "
                         "- N_adj_baseline)/10); FAIL if ratio >= 1.10",
              "expected_gain_db": {"tx": args.expect_tx, "rx": args.expect_rx},
              "baseline": baseline, "trial": trial, **compare(baseline, trial)}
    with open(args.out, "w", encoding="utf-8") as handle:
        json.dump(report, handle, ensure_ascii=False, indent=1, sort_keys=True)
    for path_id, item in report["paths"].items():
        print(path_id, item.get("verdict"), "ratio=%s" % (
            "%.4f" % item["noise_ratio"] if "noise_ratio" in item else "-"),
            "trial_gain_match=%s" % trial[path_id].get("gain_match"))
    print("noise_overall", report["noise_overall"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
