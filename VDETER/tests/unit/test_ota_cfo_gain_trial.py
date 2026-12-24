"""OTA CFO probe gain 후보 시험 경로와 잡음 비교 계약 (사용자 지시).

- 동축 CFO probe gain 40/40은 그대로이고 OTA는 RF 프로필 값을 쓴다. 시험 후보(A 40/60,
  B 50/50)는 `--cfo-only` OTA cold session에서만 고른다.
- `--cfo-only` session은 start_cfo 뒤 정상 stop으로 끝나며 host fit·gain 탐색·RF-time·
  service·calibration 산출물을 만들지 않는다. CFO 실패는 기존 실패 종료 경로를 탄다.
- 잡음 비교는 FFT 잡음 바닥 전력 지표의 경로별 선형 중앙값을 RX gain readback으로 40 dB
  기준에 환산해 비교하며, 비율 1.10 이상이면 실패다. 경로를 평균하지 않는다.

판정 기준·주파수·파형·gain 탐색 정책은 시험 대상이 아니며 바꾸지 않는다.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import struct
import sys
import uuid
from pathlib import Path
from types import SimpleNamespace

import numpy
import pytest

from apps import coordinator_main as cm
from vdeter.b210_system import hw_operations, pi_runtime
from vdeter.b210_system.rf_profiles import (
    COAX_PROFILE,
    OTA_CFO_TRIAL_CANDIDATES,
    OTA_PROFILE,
)

from tests.unit.test_ota_cfo_failure_path import (
    _GuardedChannel,
    _ops,
    _RxWorker,
    _session_resolved,
    _tone_burst,
    _write_cfo_plan,
    session_seams,  # noqa: F401 - pytest fixture
)
from tests.unit.test_stage7_coordinator_flow import _build_group, _Clock

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))
import ota_cfo_noise_compare as noise  # noqa: E402

CHANNEL_BY_ROLE = {"upper": "VDETER_UPPER_100_TEST", "lower": "VDETER_LOWER_100_TEST"}


@pytest.fixture(autouse=True)
def _rf_off(monkeypatch):
    clock = {"ns": 1_000_000_000_000}

    def fake_clock():
        clock["ns"] += 1_000_000
        return clock["ns"]

    monkeypatch.setattr(hw_operations, "read_monotonic_raw_ns", fake_clock)
    monkeypatch.setattr(hw_operations, "probe_vector_sha256", lambda: "ab" * 32)
    monkeypatch.setattr(pi_runtime, "probe_vector_sha256", lambda: "ab" * 32)


# ============================== 1. 프로필 값과 후보 =====================================


def test_profile_cfo_probe_gains_and_trial_candidates():
    assert COAX_PROFILE.cfo_probe_gain_db == (40, 40)
    # OTA 기본값은 실장비 후보 A 성공값으로 고정했다.
    assert OTA_PROFILE.cfo_probe_gain_db == (40, 60)
    # 평상시 장치 TX gain: 동축은 감쇠기 결선의 0, OTA는 40.
    assert COAX_PROFILE.data_tx_gain_db == 0
    assert OTA_PROFILE.data_tx_gain_db == 40
    assert OTA_CFO_TRIAL_CANDIDATES == {"A": (40, 60), "B": (50, 50)}


# ============================== 2. cold 보정 계획 ======================================


class _RecordingCoordinator:
    def __init__(self):
        self.calls = []
        self._run_id = "run-trial"
        self.inhibited = False

    def faults(self):
        return []

    def run_barrier(self, command_name, bodies, **kwargs):
        self.calls.append(command_name)
        members = kwargs.get("members") or list(bodies)
        if command_name == "acquire_host_time":
            return {m: {"body": {"result": {"outcome": "PASS"}}} for m in members}
        if command_name == "calibrate_rf":
            return {m: {"body": {"result": {"passed": True, "endpoint_common_rx_gain_db": 60,
                                            "lane_candidates": {"0": 60}}}} for m in members}
        return {m: {"body": {"result": None}} for m in members}


def _cold(tmp, profile, **kwargs):
    coordinator = _RecordingCoordinator()
    resolved = {m: SimpleNamespace(source_gain_artifact_sha256=None) for m in cm.ENDPOINT_IDS}
    paths = profile.map_measurement_paths(cm.RR_CFO_PATHS)
    summary = cm._run_readiness_cold_calibration(
        coordinator, resolved, None, str(tmp), present=list(cm.ENDPOINT_IDS),
        paths=paths, channel_by_role=CHANNEL_BY_ROLE, mark=lambda name: None,
        emit=lambda event, **fields: None, rf_profile=profile, **kwargs)
    with open(os.path.join(str(tmp), "plans", "cfo_plan.json"), encoding="utf-8") as handle:
        plan = json.load(handle)
    return coordinator, summary, plan


def test_coax_cold_cfo_plan_keeps_40_40(tmp_path):
    _coordinator, summary, plan = _cold(tmp_path, COAX_PROFILE)
    assert (plan["probe_tx_gain_db"], plan["probe_rx_gain_db"]) == (40, 40)
    assert (summary["probe_tx_gain_db"], summary["probe_rx_gain_db"]) == (40, 40)


def test_ota_cold_cfo_plan_uses_the_profile_default(tmp_path):
    _coordinator, _summary, plan = _cold(tmp_path, OTA_PROFILE)
    assert (plan["probe_tx_gain_db"], plan["probe_rx_gain_db"]) == OTA_PROFILE.cfo_probe_gain_db


@pytest.mark.parametrize("label", ["A", "B"])
def test_cfo_only_trial_plans_the_candidate_and_stops_after_cfo(tmp_path, label):
    gains = OTA_CFO_TRIAL_CANDIDATES[label]
    coordinator, summary, plan = _cold(tmp_path, OTA_PROFILE, cfo_probe_gain_db=gains,
                                       cfo_only=True)
    assert (plan["probe_tx_gain_db"], plan["probe_rx_gain_db"]) == gains
    assert coordinator.calls == ["start_cfo"]
    assert summary["cfo_only"] is True and summary["cfo_paths"] == ["C1", "C3", "C5"]
    # 보정 산출물은 만들지 않는다.
    assert not os.path.exists(os.path.join(str(tmp_path), "evidence", "gain_artifact.json"))
    assert not os.path.exists(os.path.join(str(tmp_path), "plans", "gain_plan.json"))


# ============================== 3. CFO 전용 session ====================================


def _group():
    coordinator, clients, _ = _build_group(_Clock())
    for m in list(coordinator._channels):
        coordinator._channels[m] = _GuardedChannel(coordinator._channels[m])
    return coordinator, clients


def _run_session(tmp_path, coordinator, **kwargs):
    return cm.run_mass_roc_session(
        coordinator, _session_resolved(), None, str(tmp_path), run_id="run-ota-test",
        metadata={}, configs_dir=str(tmp_path), gain_artifact_path=None,
        test_plan_sha=None, processes=None, readiness_cold=True, **kwargs)


def _session_result(tmp_path):
    with open(os.path.join(str(tmp_path), "evidence", "operational_service",
                           "session_result.json"), encoding="utf-8") as handle:
        return json.load(handle)


def test_cfo_only_session_stops_normally_after_cfo(session_seams, tmp_path):  # noqa: F811
    coordinator, clients = _group()
    result = _run_session(tmp_path, coordinator, cfo_only=True, cfo_candidate="A")
    assert result["mass_roc_session"] == "CFO_ONLY_PASS"
    names = [e["command_name"] for e in coordinator.command_log()]
    assert set(names) == {"start_cfo", "stop"}
    for client in clients.values():
        assert client._operations.calls == ["run_cfo", "do_stop"]
        assert client.state == "STOPPED"
    assert not coordinator.inhibited and coordinator.inhibit_attempts() == ()
    record = _session_result(tmp_path)
    assert record["status"] == "CFO_ONLY_PASS"
    assert record["cfo_only"]["candidate"] == "A"
    assert record["cfo_only"]["cfo_probe_gain_db"] == [40, 60]
    assert record["cfo_only"]["cfo_passed"] is True and record["cfo_only"]["normal_stop"] is True
    assert record["failure_shutdown"] is None
    assert record["hardware_lifecycle"]["endpoint_stop"] == 1
    with open(os.path.join(str(tmp_path), "plans", "cfo_plan.json"), encoding="utf-8") as handle:
        plan = json.load(handle)
    assert (plan["probe_tx_gain_db"], plan["probe_rx_gain_db"]) == (40, 60)


def test_cfo_only_session_failure_takes_the_failure_shutdown(session_seams, tmp_path):  # noqa: F811
    coordinator, clients = _group()
    clients["MASS-B"]._operations.run_cfo = lambda body: False
    with pytest.raises(RuntimeError, match="session FAIL"):
        _run_session(tmp_path, coordinator, cfo_only=True, cfo_candidate="B")
    names = [e["command_name"] for e in coordinator.command_log()]
    assert "acquire_host_time" not in names and "calibrate_rf" not in names
    record = _session_result(tmp_path)
    assert record["status"] == "FAIL"
    assert record["cfo_only"]["cfo_passed"] is False
    assert {m: s["outcome"] for m, s in record["failure_shutdown"]["stop"].items()} == {
        m: "STOPPED" for m in cm.ENDPOINT_IDS}


@pytest.mark.parametrize("kwargs,cold,lane_map", [
    ({"cfo_candidate": "A"}, True, "OTA_SINGLE_TX_RX_V1"),
    ({"cfo_only": True}, False, "OTA_SINGLE_TX_RX_V1"),
    ({"cfo_only": True, "cfo_candidate": "C"}, True, "OTA_SINGLE_TX_RX_V1"),
    ({"cfo_only": True, "cfo_candidate": "A"}, True, "STAGE7_C1_C6_TRIANGLE_V1"),
])
def test_session_rejects_invalid_cfo_trial_before_any_barrier(session_seams, tmp_path,  # noqa: F811
                                                              kwargs, cold, lane_map):
    coordinator, _clients = _group()
    resolved = _session_resolved()
    for value in resolved.values():
        value.lane_map_profile = lane_map
    with pytest.raises(RuntimeError):
        cm.run_mass_roc_session(
            coordinator, resolved, None, str(tmp_path), run_id="run-ota-test", metadata={},
            configs_dir=str(tmp_path), gain_artifact_path=None, test_plan_sha=None,
            processes=None, readiness_cold=cold, **kwargs)
    assert coordinator.command_log() == ()


# ============================== 4. gain 적용·복원 =======================================


@pytest.mark.parametrize("label,bursts,expect", [
    ("A", lambda: [_tone_burst(0.03)] * 10, True),
    ("B", lambda: [_tone_burst(0.001)] * 10, False),
])
def test_rx_probe_gain_is_applied_then_restored_to_the_lease_gain(tmp_path, label, bursts,
                                                                  expect):
    tx_gain, rx_gain = OTA_CFO_TRIAL_CANDIDATES[label]
    worker = _RxWorker(bursts())
    ops = _ops(str(tmp_path), "MASS-B", worker)
    os.makedirs(os.path.join(str(tmp_path), "plans"), exist_ok=True)
    sha = _write_cfo_plan(str(tmp_path), (("C3", "ROC", "MASS-B"),))
    path = os.path.join(str(tmp_path), "plans", "cfo_plan.json")
    with open(path, encoding="utf-8") as handle:
        plan = json.load(handle)
    plan["probe_tx_gain_db"], plan["probe_rx_gain_db"] = tx_gain, rx_gain
    data = json.dumps(plan, sort_keys=True).encode()
    with open(path, "wb") as handle:
        handle.write(data)
    sha = hashlib.sha256(data).hexdigest()
    outcome = ops.run_cfo({"cfo_plan_sha256": sha})
    rx_calls = [c for c in worker.calls if c[0] == "rx_gain"]
    # 시험 gain 적용 → (성공·실패 모두) lease gain 0으로 복원.
    assert rx_calls == [("rx_gain", 0, rx_gain), ("rx_gain", 0, 0)]
    (record,) = [e for e in ops.evidence if e["kind"] in ("cfo_rx", "cfo_rx_failed")]
    assert record["requested"] == {"probe_rx_gain_db": rx_gain}
    assert record["readback"]["probe_rx_gain_db"] == float(rx_gain)
    assert (record["kind"] == "cfo_rx_failed") is (outcome is False)
    if outcome is False:
        assert not expect


def test_tx_probe_gain_is_applied_then_restored_to_the_profile_data_gain(tmp_path, monkeypatch):
    # probe 뒤에는 0이 아니라 RF 프로필의 평상시 TX gain(OTA 40 dB)으로 되돌린다. 0으로 두면
    # 이어지는 gain 탐색·데이터 burst가 공중 경로에서 잡음 아래로 묻힌다(실장비).
    worker = _RxWorker([])
    monkeypatch.setattr(pi_runtime, "transmit_cfo_probe",
                        lambda worker, lane, when: worker.submit_tx_group(((lane, b"", when),)))
    ops = _ops(str(tmp_path), "ROC", worker)
    path = os.path.join(str(tmp_path), "plans", "cfo_plan.json")
    _write_cfo_plan(str(tmp_path), (("C1", "ROC", "MASS-A"),))
    with open(path, encoding="utf-8") as handle:
        plan = json.load(handle)
    plan["probe_tx_gain_db"], plan["probe_rx_gain_db"] = 50, 50
    data = json.dumps(plan, sort_keys=True).encode()
    with open(path, "wb") as handle:
        handle.write(data)
    assert ops.run_cfo({"cfo_plan_sha256": hashlib.sha256(data).hexdigest()}) is True
    assert [c for c in worker.calls if c[0] == "tx_gain"] == [
        ("tx_gain", 0, 50), ("tx_gain", 0, OTA_PROFILE.data_tx_gain_db)]
    assert OTA_PROFILE.data_tx_gain_db == 40
    (record,) = [e for e in ops.evidence if e["kind"] == "cfo_tx"]
    assert record["requested"]["probe_tx_gain_db"] == 50 and record["probe_tx_gain_db"] == 50.0


# ============================== 5. 잡음 지표·비교 ======================================


def _noise_burst(level, seed=1, tone=0.05):
    rng = numpy.random.default_rng(seed)
    n = numpy.arange(307_200)
    x = tone * numpy.exp(2j * numpy.pi * 25_150.0 * n / 307_200.0)
    x = x + level * (rng.standard_normal(n.size) + 1j * rng.standard_normal(n.size))
    return x.astype("<c8").tobytes()


def test_floor_metric_excludes_blocks_by_reason():
    data = bytearray(_noise_burst(1e-3))
    struct.pack_into("<2f", data, 0, 1.5, 0.0)                    # block 0 clipping
    struct.pack_into("<2f", data, 3072 * 8, float("nan"), 0.0)    # block 1 non-finite
    data[2 * 3072 * 8:3 * 3072 * 8] = bytes(3072 * 8)             # block 2 silent
    floors, excluded = hw_operations.cfo_fft_floor_powers(bytes(data))
    assert excluded == {"CLIPPING": 1, "NON_FINITE": 1, "SILENT": 1}
    assert floors[:3] == [None, None, None] and all(v > 0 for v in floors[3:])
    summary = hw_operations.summarize_cfo_noise_floor(bytes(data))
    assert summary["valid_blocks"] == 97 and summary["per_block_dbfs"][0] is None
    assert summary["metric"] == hw_operations.CFO_NOISE_FLOOR_METRIC


def test_gain_only_increase_is_zero_percent():
    # RX gain 20 dB 증가와 함께 잡음 dBFS도 20 dB 증가 → 보정 후 0%.
    result = noise.judge_path({"noise_dbfs": -90.0, "rx_gain_readback_db": 40.0},
                              {"noise_dbfs": -70.0, "rx_gain_readback_db": 60.0})
    assert result["verdict"] == "PASS" and abs(result["noise_ratio"] - 1.0) < 1e-12


def test_floor_metric_scales_with_amplitude_like_a_gain_change():
    low = hw_operations.summarize_cfo_noise_floor(_noise_burst(1e-3, tone=0.01))
    high = hw_operations.summarize_cfo_noise_floor(_noise_burst(1e-2, tone=0.1))
    assert abs(high["median_dbfs"] - low["median_dbfs"] - 20.0) < 0.01


@pytest.mark.parametrize("delta_db,verdict", [
    (10 * math.log10(1.10), "FAIL"),            # 정확히 10% → 실패
    (10 * math.log10(1.10) - 1e-6, "PASS"),     # 경계 바로 아래
    (1.0, "FAIL"),                              # +26%
    (-3.0, "PASS"),                             # 감소
])
def test_ten_percent_boundary(delta_db, verdict):
    result = noise.judge_path({"noise_dbfs": -90.0, "rx_gain_readback_db": 40.0},
                              {"noise_dbfs": -70.0 + delta_db, "rx_gain_readback_db": 60.0})
    assert result["verdict"] == verdict


@pytest.mark.parametrize("trial", [
    {"noise_dbfs": None, "rx_gain_readback_db": 60.0},
    {"noise_dbfs": float("nan"), "rx_gain_readback_db": 60.0},
    {"noise_dbfs": -70.0, "rx_gain_readback_db": None},
    {"noise_dbfs": -70.0, "rx_gain_readback_db": float("inf")},
])
def test_missing_or_abnormal_values_are_not_evaluable(trial):
    result = noise.judge_path({"noise_dbfs": -90.0, "rx_gain_readback_db": 40.0}, trial)
    assert result["verdict"] == "NOT_EVALUABLE"


def test_one_failing_path_is_not_hidden_by_the_others():
    paths = {
        "C1": noise.judge_path({"noise_dbfs": -90.0, "rx_gain_readback_db": 40.0},
                               {"noise_dbfs": -75.0, "rx_gain_readback_db": 60.0}),
        "C3": noise.judge_path({"noise_dbfs": -90.0, "rx_gain_readback_db": 40.0},
                               {"noise_dbfs": -69.0, "rx_gain_readback_db": 60.0}),
        "C5": noise.judge_path({"noise_dbfs": -90.0, "rx_gain_readback_db": 40.0},
                               {"noise_dbfs": -75.0, "rx_gain_readback_db": 60.0}),
    }
    mean_delta = sum(p["delta_db"] for p in paths.values()) / 3
    assert mean_delta < 0                       # 평균하면 통과로 보였을 것이다
    assert paths["C3"]["verdict"] == "FAIL" and noise.overall(paths) == "FAIL"
    del paths["C5"]
    paths["C3"] = dict(paths["C1"])
    assert noise.overall(paths) == "NOT_EVALUABLE"


def _write_baseline(directory, path_id, tx, rx, data, **overrides):
    os.makedirs(directory, exist_ok=True)
    base = f"{rx}-{path_id}-burst00"
    with open(os.path.join(directory, base + ".cf32le"), "wb") as handle:
        handle.write(data)
    meta = {"dtype": "cf32le (little-endian interleaved float32 I/Q)", "sample_rate_hz": 307200,
            "sample_count": len(data) // 8, "path_id": path_id, "tx_endpoint_id": tx,
            "rx_endpoint_id": rx, "requested_probe_rx_gain_db": 40,
            "readback_probe_rx_gain_db": 40.0, "burst_index": 0,
            "iq_sha256": hashlib.sha256(data).hexdigest(), **overrides}
    with open(os.path.join(directory, base + ".json"), "w", encoding="utf-8") as handle:
        json.dump(meta, handle)


def test_baseline_iq_is_verified_before_use(tmp_path):
    directory = str(tmp_path / "iq")
    data = _noise_burst(1e-3)
    for path_id, (tx, rx) in noise.PATHS.items():
        _write_baseline(directory, path_id, tx, rx, data)
    baseline = noise.load_baseline(directory, hw_operations.cfo_fft_floor_powers)
    assert all("error" not in r and r["valid_blocks"] == 100 for r in baseline.values())
    # 손상(해시 불일치)·경로 불일치·sample rate 불일치는 비교 불가다.
    _write_baseline(directory, "C1", "ROC", "MASS-A", data, iq_sha256="0" * 64)
    _write_baseline(directory, "C3", "ROC", "MASS-B", data, tx_endpoint_id="MASS-A")
    _write_baseline(directory, "C5", "MASS-A", "MASS-B", data, sample_rate_hz=153600)
    baseline = noise.load_baseline(directory, hw_operations.cfo_fft_floor_powers)
    assert "iq_sha256" in baseline["C1"]["error"]
    assert "path" in baseline["C3"]["error"]
    assert "sample_rate" in baseline["C5"]["error"]
    result = noise.compare(baseline, {p: {"noise_dbfs": -70.0, "rx_gain_readback_db": 60.0}
                                      for p in noise.PATHS})
    assert result["noise_overall"] == "NOT_EVALUABLE"


def _evidence(directory, endpoint, records):
    os.makedirs(directory, exist_ok=True)
    with open(os.path.join(directory, f"{endpoint}-runtime.json"), "w", encoding="utf-8") as h:
        json.dump({"operations_evidence": records}, h)


def test_trial_loader_reads_all_bursts_and_checks_gain_match(tmp_path):
    directory = str(tmp_path / "ev")
    floor = hw_operations.summarize_cfo_noise_floor(_noise_burst(1e-3))
    rx_records = {"MASS-A": [], "MASS-B": []}
    tx_records = {"ROC": [], "MASS-A": []}
    for path_id, (tx, rx) in noise.PATHS.items():
        rx_records[rx].append({
            "kind": "cfo_rx", "path_id": path_id, "passed": True, "b_cfo_hz": 200.0,
            "requested": {"probe_rx_gain_db": 60},
            "readback": {"probe_rx_gain_db": 60.0 if path_id != "C5" else 59.0},
            "bursts": [{"burst_index": k, "fft_noise_floor": floor} for k in range(10)]})
        tx_records[tx].append({"kind": "cfo_tx", "path_id": path_id,
                               "requested": {"probe_tx_gain_db": 40},
                               "probe_tx_gain_db": 40.0})
    for endpoint, records in {**rx_records, "ROC": tx_records["ROC"]}.items():
        if endpoint == "MASS-A":
            records = records + tx_records["MASS-A"]
        _evidence(directory, endpoint, records)
    trial = noise.load_trial(directory, 40.0, 60.0)
    assert trial["C1"]["valid_blocks"] == 1000 and trial["C1"]["bursts_received"] == 10
    assert trial["C1"]["gain_match"] is True and trial["C3"]["gain_match"] is True
    assert trial["C5"]["gain_match"] is False      # readback 59 ≠ 요청 60
    assert abs(trial["C1"]["noise_dbfs"] - floor["median_dbfs"]) < 1e-3


# ============================== 6. 세션 인자·run_cmd ====================================


def test_local_session_passes_cfo_flags_only_when_requested(tmp_path):
    from apps.standalone.local_session import LocalCoordinatorSession

    def session(**kwargs):
        return LocalCoordinatorSession(repo_root=tmp_path, run_id="r", run_root=tmp_path,
                                       configs_dir=tmp_path, gain_artifact_path=None,
                                       phase="mass-roc-session-cold", **kwargs)

    assert "--cfo-only" not in session().build_argv()
    argv = session(cfo_only=True, ota_cfo_candidate="A").build_argv()
    assert argv[-3:] == ["--cfo-only", "--ota-cfo-candidate", "A"]
    assert not any(k.startswith("STAGE7_") and "CFO" in k
                   for k in session(cfo_only=True).build_env())


def test_cli_parses_cfo_only_options():
    from apps.standalone.cli import build_parser

    args = build_parser().parse_args(["run", "SC-VDE-005", "--cfo-only",
                                      "--ota-cfo-candidate", "B"])
    assert args.cfo_only is True and args.ota_cfo_candidate == "B"
    with pytest.raises(SystemExit):
        build_parser().parse_args(["run", "SC-VDE-005", "--cfo-only",
                                   "--ota-cfo-candidate", "C"])


@pytest.mark.parametrize("kwargs,message", [
    ({"ota_cfo_candidate": "A"}, "requires --cfo-only"),
    ({"cfo_only": True, "certificate_case": "both", "scenario": "SC-VDE-001"},
     "cannot be combined"),
])
def test_run_refuses_invalid_cfo_only_combinations_before_any_device(kwargs, message):
    from apps.standalone import run_cmd

    lines = []
    call = {"scenario": "SC-VDE-005", **kwargs}
    code = run_cmd.execute(None, out=lines.append, **call)
    assert code == run_cmd.EXIT_CONFIG
    assert any(message in line for line in lines)


def test_cfo_only_result_needs_session_pass_and_close_cleanup(tmp_path):
    from apps.standalone import run_cmd

    out_dir = tmp_path / "evidence" / "operational_service"
    out_dir.mkdir(parents=True)
    record = {"status": "CFO_ONLY_PASS", "cleanup": {"pass": True},
              "cfo_only": {"candidate": "A", "cfo_probe_gain_db": [40, 60],
                           "cfo_passed": True, "normal_stop": True}}
    (out_dir / "session_result.json").write_text(json.dumps(record), encoding="utf-8")
    verdict = run_cmd.cfo_only_result(tmp_path, {"pass": True})
    assert verdict["result"] == "PASS" and verdict["readiness"] == "NOT_PROMOTED"
    assert run_cmd.cfo_only_result(tmp_path, {"pass": False})["result"] == "FAIL"
    record["status"] = "FAIL"
    record["cfo_only"]["cfo_passed"] = False
    (out_dir / "session_result.json").write_text(json.dumps(record), encoding="utf-8")
    verdict = run_cmd.cfo_only_result(tmp_path, {"pass": True})
    assert verdict["result"] == "FAIL" and verdict["cfo"] == "FAIL"
    assert run_cmd.cfo_only_result(tmp_path / "missing", {"pass": True})["result"] == "FAIL"
