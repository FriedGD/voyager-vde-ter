"""CFO 실패 전달·진단 증거·실패 종료 경로 (OTA 실장비 실패).

실장비 실패에서 확인한 결함을 장치 없이 재현한다.

1. CFO 판정 실패가 `start_cfo` COMMIT `COMPLETED`로 응답되어 다음 준비 단계(host-time)가
   시작되었다. 실패는 그 단계의 실패(`REJECTED`)로 전달되어야 한다.
2. 세션 예외 경로가 `emergency_inhibit`에 UUID가 아닌 `root_cause_id`("session")를 넘겨,
   명령 생성 단계에서 거부되고 어떤 endpoint에도 억제가 전달되지 않았다.
3. 억제 결과(응답 성공·거부·timeout·통신 예외)가 기록되지 않았다.
4. 억제 뒤 coordinator가 stop을 보낼 경로가 없어 launcher가 60 s 뒤 강제 종료되었다.
5. CFO block 거부 사유가 `estimate_burst`의 예외에서 개수만 남기고 사라졌다.

gain·주파수·파형·합격 문턱·CFO 계산식은 시험 대상이 아니며 바꾸지 않는다.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import struct
import uuid
from types import SimpleNamespace

import pytest

from apps import coordinator_main as cm
from vdeter.b210_system import hw_operations, pi_runtime
from vdeter.b210_system.cfo import (
    BLOCK_SAMPLES,
    BLOCKS_PER_BURST,
    PROBE_SAMPLES,
    CfoError,
    estimate_burst,
)
from vdeter.b210_system.coordinator import BarrierFailure
from vdeter.b210_system.pi_runtime import PiOperations

from tests.unit.test_stage7_coordinator_flow import _build_group, _Clock

OTA_LANE_MAP = "OTA_SINGLE_TX_RX_V1"
COAX_LANE_MAP = "STAGE7_C1_C6_TRIANGLE_V1"
OTA_META = {"rf_profile_id": "OTA_SINGLE_TX_RX_V1", "medium": "OTA",
            "path_semantics": "LOGICAL_DIRECTED_LINK"}
UPPER_HZ = 2_451_837_500
LOWER_HZ = 2_447_237_500


def _tone_burst(amplitude: float, cfo_hz: float = 0.0) -> bytes:
    out = bytearray()
    pack = struct.Struct("<2f").pack
    frequency = 25_000.0 + cfo_hz
    for n in range(BLOCK_SAMPLES * BLOCKS_PER_BURST):
        phase = 2.0 * math.pi * frequency * n / 307_200.0
        out += pack(amplitude * math.cos(phase), amplitude * math.sin(phase))
    return bytes(out)


#: RMS -18 dBFS(합격 범위 안)와 -60 dBFS(RMS 하한 -36 dBFS 미만) tone.
STRONG = None
WEAK = None


def _strong():
    global STRONG
    if STRONG is None:
        STRONG = _tone_burst(0.125, 150.0)
    return STRONG


def _weak():
    global WEAK
    if WEAK is None:
        WEAK = _tone_burst(0.001)
    return WEAK


@pytest.fixture(autouse=True)
def _rf_off_clock(monkeypatch):
    clock = {"ns": 1_000_000_000_000}

    def fake_clock():
        clock["ns"] += 1_000_000
        return clock["ns"]

    monkeypatch.setattr(hw_operations, "read_monotonic_raw_ns", fake_clock)
    monkeypatch.setattr(hw_operations, "probe_vector_sha256", lambda: "ab" * 32)
    monkeypatch.setattr(pi_runtime, "probe_vector_sha256", lambda: "ab" * 32)


# ============================== 1. estimate_burst ======================================


def test_normal_burst_estimate_is_unchanged():
    estimate = estimate_burst(_strong())
    assert estimate.valid_block_count == BLOCKS_PER_BURST
    assert abs(estimate.f_k_hz - 150.0) < 0.05
    assert estimate.u_k_hz >= 10.0


def test_failed_burst_keeps_every_block_reason():
    with pytest.raises(CfoError) as caught:
        estimate_burst(_weak())
    blocks = caught.value.block_estimates
    assert len(blocks) == BLOCKS_PER_BURST
    assert {b.reason for b in blocks} == {"RMS_OUT_OF_RANGE"}
    assert not any(b.valid for b in blocks)


# ============================== 2. RX 측 진단 ==========================================


class _RxWorker:
    """CFO 수신만 흉내 낸다. 버스트마다 준비된 data를 돌려준다."""

    def __init__(self, bursts, *, overflow_at=None):
        self.bursts = list(bursts)
        self.overflow_at = overflow_at
        self.submitted = []
        self.calls = []

    def submit_rx_lane(self, lane, hardware_ns, count):
        self.submitted.append((lane, hardware_ns, count))

    def hardware_time_ns(self):
        return 10 ** 15

    def read_rx_cf32_lane(self, lane, count, allow_partial=False,
                          expected_hardware_time_ns=None):
        index = len(self.submitted) - 1
        if self.overflow_at == index:
            return {"segments": [(self.bursts[index], expected_hardware_time_ns)],
                    "overflow_samples": 64}
        return {"segments": [(self.bursts[index], expected_hardware_time_ns + 7)]}

    def set_rx_gain(self, lane, gain):
        self.calls.append(("rx_gain", lane, gain))
        return float(gain)

    def set_tx_gain(self, lane, gain):
        self.calls.append(("tx_gain", lane, gain))
        return float(gain)

    def lo_readback(self):
        return {"tx_lo_hz": self.calls_tx_lo(), "rx_lo_hz": UPPER_HZ}

    def calls_tx_lo(self):
        retunes = [c[1] for c in self.calls if c[0] == "retune"]
        return retunes[-1] if retunes else LOWER_HZ

    def retune_tx_lo(self, frequency, when):
        self.calls.append(("retune", frequency))

    def submit_tx_group(self, children):
        for lane, _data, when in children:
            self.calls.append(("tx", lane, when))

    def set_tx_mute(self, lane, muted):
        raise AssertionError("OTA에는 반대 lane mute가 없다")


def _entry(path_id="C3", tx="ROC", rx="MASS-B"):
    times = tuple(10_000_000_000 + k * 6_800_000_000 for k in range(10))
    return hw_operations.CfoProbePlanEntry(
        path_id=path_id, tx_endpoint_id=tx, rx_endpoint_id=rx,
        tx_lane_index=0, rx_lane_index=0, tx_hardware_times_ns=times)


def test_estimate_failure_carries_burst_diagnostics_and_only_the_first_failed_burst():
    worker = _RxWorker([_strong(), _weak()] + [_strong()] * 8)
    with pytest.raises(CfoError) as caught:
        hw_operations.measure_cfo_path_rx(worker, _entry())
    error = caught.value
    assert error.cfo_stage == "ESTIMATE"
    first, second = error.cfo_diagnostics
    assert first["outcome"] == "VALID" and second["outcome"] == "ESTIMATE_FAILED"
    assert second["reason_counts"] == {"RMS_OUT_OF_RANGE": 100}
    assert first["reason_counts"] == {"VALID": 100}
    assert second["valid_blocks"] == 0 and first["valid_blocks"] == 100
    # 판정 경로와 별도로 다시 계산한 레벨: -60 dBFS tone, -18 dBFS tone.
    assert abs(second["rms_dbfs"]["median"] + 60.0) < 0.1
    assert abs(first["rms_dbfs"]["median"] + 18.06) < 0.1
    assert second["clipped_samples"] == 0
    assert first["tone_ratio_db"]["min"] >= 20.0
    # 시각: 계획 TX 시각, 요청 RX 시각, 장치 metadata 시각, host 관측 시각을 나눠 둔다.
    assert second["scheduled_tx_hardware_ns"] == 10_000_000_000 + 6_800_000_000
    assert second["requested_rx_hardware_ns"] == second["scheduled_tx_hardware_ns"]
    assert second["rx_metadata_hardware_ns"] == second["requested_rx_hardware_ns"] + 7
    assert second["receive"]["outcome"] == "OK"
    assert isinstance(second["receive"]["host_raw_ns_read_done"], int)
    assert second["sample_count"] == PROBE_SAMPLES
    # 실패한 첫 버스트 한 개만, 제한된 길이로 싣는다.
    failed = error.cfo_failed_burst
    assert failed["burst_index"] == 1
    assert len(failed["data"]) == PROBE_SAMPLES * 8 <= hw_operations.CFO_FAILED_IQ_MAX_SAMPLES * 8
    # 실패 뒤 버스트는 수신하지 않는다 (기존 판정 흐름 그대로).
    assert len(worker.submitted) == 2


def test_receive_failure_is_recorded_without_inventing_samples():
    worker = _RxWorker([_strong()] * 10, overflow_at=0)
    with pytest.raises(RuntimeError) as caught:
        hw_operations.measure_cfo_path_rx(worker, _entry())
    error = caught.value
    assert error.cfo_stage == "RECEIVE"
    (record,) = error.cfo_diagnostics
    assert record["outcome"] == "RECEIVE_FAILED"
    assert record["receive"]["outcome"] == "PARTIAL_OR_OVERFLOW"
    assert record["receive"]["overflow_samples"] == 64
    assert record["sample_count"] is None and "rms_dbfs" not in record
    assert error.cfo_failed_burst is None


def test_successful_path_keeps_its_burst_diagnostics():
    worker = _RxWorker([_strong()] * 10)
    result = hw_operations.measure_cfo_path_rx(worker, _entry())
    assert result["passed"] is True
    assert [b["outcome"] for b in result["bursts"]] == ["VALID"] * 10
    assert all(b["valid_blocks"] == 100 for b in result["bursts"])


# ============================== 3. PiOperations 증거·IQ ================================


def _ops(tmp, endpoint_id, worker, readback=True):
    lanes = {"0": {"tx_center_frequency_hz": LOWER_HZ, "rx_center_frequency_hz": UPPER_HZ,
                   "tx_gain_db": 0.0, "rx_gain_db": 0.0, "tx_antenna": "TX/RX",
                   "rx_antenna": "RX2", "tx_sample_rate_hz": 307200.0,
                   "rx_sample_rate_hz": 307200.0}}
    radio = SimpleNamespace(lease=SimpleNamespace(
        worker=worker, gain_db=(0,), readback={"lanes": lanes} if readback else None))
    endpoint = SimpleNamespace(dependencies=SimpleNamespace(radio=radio),
                               b210_graph={"rf_a_stack": "A", "rf_b_stack": None})
    resolved = SimpleNamespace(
        lane_map_profile=OTA_LANE_MAP, run_mode="GAIN_CALIBRATION",
        endpoint_common_rx_gain_db=None, upper_rf_tune_hz=UPPER_HZ, lower_rf_tune_hz=LOWER_HZ)
    ops = PiOperations(endpoint=endpoint, resolved=resolved, run_root=tmp,
                       endpoint_id=endpoint_id)
    times = tuple(10_000_000_000 + k * 6_800_000_000 for k in range(10))
    ops._plan_times_to_hardware = lambda worker, entry, phase="PRE_CORRECTION": times
    ops._wait_until_hardware = lambda worker, hardware_ns: None
    return ops


def _write_cfo_plan(tmp, paths):
    os.makedirs(os.path.join(tmp, "plans"), exist_ok=True)
    plan = {"probe_vector_sha256": "ab" * 32, "probe_tx_gain_db": 40, "probe_rx_gain_db": 40,
            "paths": [{"path_id": p, "tx_endpoint_id": tx, "rx_endpoint_id": rx,
                       "tx_lane_index": 0, "rx_lane_index": 0,
                       "scheduled_host_raw_ns": [1, 2]} for p, tx, rx in paths],
            **OTA_META}
    data = json.dumps(plan, sort_keys=True).encode()
    with open(os.path.join(tmp, "plans", "cfo_plan.json"), "wb") as handle:
        handle.write(data)
    return hashlib.sha256(data).hexdigest()


def test_rx_failure_evidence_has_stage_reasons_readbacks_and_one_bounded_iq_per_path(tmp_path):
    tmp = str(tmp_path)
    # MASS-B는 C3·C5 두 경로의 수신자다. 두 경로 모두 첫 버스트에서 실패한다.
    worker = _RxWorker([_weak()] * 20)
    ops = _ops(tmp, "MASS-B", worker)
    sha = _write_cfo_plan(tmp, (("C3", "ROC", "MASS-B"), ("C5", "MASS-A", "MASS-B")))
    assert ops.run_cfo({"cfo_plan_sha256": sha}) is False
    failures = [e for e in ops.evidence if e["kind"] == "cfo_rx_failed"]
    assert [f["path_id"] for f in failures] == ["C3", "C5"]
    for failure in failures:
        # 기존 키는 그대로 둔다.
        assert "유효 block 0/100" in failure["error"] and failure["probe_rx_gain_db"] == 40.0
        assert failure["stage"] == "ESTIMATE"
        assert failure["rx_endpoint_id"] == "MASS-B" and failure["rx_lane_index"] == 0
        assert failure["requested"] == {"probe_rx_gain_db": 40}
        assert failure["readback"]["probe_rx_gain_db"] == 40.0
        assert failure["readback"]["lo"]["value"] == {"tx_lo_hz": LOWER_HZ, "rx_lo_hz": UPPER_HZ}
        assert failure["readback"]["configure_lane"]["rx_antenna"] == "RX2"
        assert failure["readback"]["configure_lane"]["basis"].startswith("CONFIGURE_TIME")
        assert failure["bursts"][0]["reason_counts"] == {"RMS_OUT_OF_RANGE": 100}
        iq = failure["failed_iq"]
        path = os.path.join(tmp, iq["iq_file"])
        with open(path, "rb") as handle:
            data = handle.read()
        assert len(data) == PROBE_SAMPLES * 8
        assert hashlib.sha256(data).hexdigest() == iq["iq_sha256"]
        with open(os.path.join(tmp, iq["metadata_file"]), encoding="utf-8") as handle:
            meta = json.load(handle)
        assert meta["dtype"].startswith("cf32le")
        assert meta["sample_rate_hz"] == 307200 and meta["sample_count"] == PROBE_SAMPLES
        assert meta["path_id"] == failure["path_id"] and meta["burst_index"] == 0
        assert meta["tx_endpoint_id"] in ("ROC", "MASS-A") and meta["rx_endpoint_id"] == "MASS-B"
        assert meta["iq_sha256"] == iq["iq_sha256"]
        assert meta["failure_stage"] == "ESTIMATE" and "유효 block" in meta["failure_reason"]
        assert meta["requested_probe_rx_gain_db"] == 40
        assert meta["readback_probe_rx_gain_db"] == 40.0
        assert meta["rx_lo_readback_hz"] == UPPER_HZ
    files = sorted(os.listdir(os.path.join(tmp, "evidence", "cfo-failed-iq")))
    assert len([f for f in files if f.endswith(".cf32le")]) == 2  # 경로당 1개


def test_failed_iq_files_are_capped_per_endpoint_process(tmp_path, monkeypatch):
    # 실제 상한은 3(경로 수)이다. 한 endpoint의 수신 경로는 최대 2개라 상한을 1로 낮춰
    # 상한 도달 뒤 저장하지 않는 분기를 시험한다.
    assert pi_runtime.CFO_FAILED_IQ_MAX_FILES == 3
    monkeypatch.setattr(pi_runtime, "CFO_FAILED_IQ_MAX_FILES", 1)
    tmp = str(tmp_path)
    worker = _RxWorker([_weak()] * 20)
    ops = _ops(tmp, "MASS-B", worker)
    sha = _write_cfo_plan(tmp, (("C3", "ROC", "MASS-B"), ("C5", "MASS-A", "MASS-B")))
    assert ops.run_cfo({"cfo_plan_sha256": sha}) is False
    failures = [e for e in ops.evidence if e["kind"] == "cfo_rx_failed"]
    assert [bool(f["failed_iq"].get("iq_file")) for f in failures] == [True, False]
    assert failures[-1]["failed_iq"]["not_saved"].startswith("run 상한")
    files = os.listdir(os.path.join(tmp, "evidence", "cfo-failed-iq"))
    assert len([f for f in files if f.endswith(".cf32le")]) == 1


def test_missing_readback_is_marked_unavailable_not_filled_in(tmp_path):
    tmp = str(tmp_path)
    worker = _RxWorker([_weak()] * 10)
    del_worker = SimpleNamespace(**{k: getattr(worker, k) for k in (
        "submit_rx_lane", "hardware_time_ns", "read_rx_cf32_lane", "set_rx_gain")})
    ops = _ops(tmp, "MASS-A", del_worker, readback=False)
    sha = _write_cfo_plan(tmp, (("C1", "ROC", "MASS-A"),))
    assert ops.run_cfo({"cfo_plan_sha256": sha}) is False
    (failure,) = [e for e in ops.evidence if e["kind"] == "cfo_rx_failed"]
    assert "unavailable" in failure["readback"]["lo"]
    assert "unavailable" in failure["readback"]["configure_lane"]


def test_tx_evidence_records_lo_readback_after_mass_retune(tmp_path, monkeypatch):
    tmp = str(tmp_path)
    worker = _RxWorker([])
    monkeypatch.setattr(pi_runtime, "transmit_cfo_probe",
                        lambda worker, lane, when: worker.submit_tx_group(((lane, b"", when),)))
    ops = _ops(tmp, "MASS-A", worker)
    sha = _write_cfo_plan(tmp, (("C5", "MASS-A", "MASS-B"),))
    assert ops.run_cfo({"cfo_plan_sha256": sha}) is True
    (record,) = [e for e in ops.evidence if e["kind"] == "cfo_tx"]
    assert record["count"] == 10 and record["outcome"] == "SUBMITTED"
    assert record["probe_tx_gain_db"] == 40.0
    assert record["requested"] == {"probe_tx_gain_db": 40, "tx_lo_retune_hz": UPPER_HZ}
    assert record["readback"]["lo_after_retune"]["value"]["tx_lo_hz"] == UPPER_HZ
    assert [b["scheduled_tx_hardware_ns"] for b in record["bursts"]] == [
        10_000_000_000 + k * 6_800_000_000 for k in range(10)]
    assert all(isinstance(b["submit_host_raw_ns"], int) for b in record["bursts"])


def test_tx_failure_midway_is_recorded_and_still_raised(tmp_path, monkeypatch):
    tmp = str(tmp_path)
    worker = _RxWorker([])
    sent = []

    def flaky(worker, lane, when):
        if len(sent) == 3:
            raise RuntimeError("TX emergency inhibit is active")
        sent.append(when)

    monkeypatch.setattr(pi_runtime, "transmit_cfo_probe", flaky)
    ops = _ops(tmp, "ROC", worker)
    sha = _write_cfo_plan(tmp, (("C1", "ROC", "MASS-A"),))
    with pytest.raises(RuntimeError):
        ops.run_cfo({"cfo_plan_sha256": sha})
    (record,) = [e for e in ops.evidence if e["kind"] == "cfo_tx"]
    assert record["count"] == 3 and record["outcome"] == "FAILED"
    assert "inhibit" in record["error"]
    # 실패해도 평상시 장치 TX gain(OTA 프로필 값)으로 되돌린다.
    assert worker.calls[-1] == ("tx_gain", 0, pi_runtime.OTA_PROFILE.data_tx_gain_db)


# ============================== 4. 실패 전달 ============================================


def _cfo_body():
    return {"cfo_plan_sha256": "1" * 64, "path_ids": ["C1", "C3", "C5"],
            "operation_deadline_host_raw_ns": 2_000_000_000_000}


def test_cfo_failure_rejects_the_commit_and_stops_at_the_cfo_barrier():
    coordinator, clients, _ = _build_group(_Clock())
    clients["MASS-A"]._operations.run_cfo = lambda body: False
    with pytest.raises(BarrierFailure, match="MASS-A COMMIT REJECTED"):
        coordinator.run_barrier("start_cfo", {m: _cfo_body() for m in clients},
                                concurrent_commit=True)
    entry = [e for e in coordinator.command_log()
             if e["endpoint_id"] == "MASS-A" and e["barrier_phase"] == "COMMIT"][0]
    assert entry["status"] == "REJECTED"
    outcome = [o for o in clients["MASS-A"]._outcomes.values()
               if o["terminal_status"] == "REJECTED"][0]
    assert outcome["private_code"] == "CFO_OUT_OF_FROZEN_PHY_RANGE"
    assert clients["MASS-A"].state == "TX_INHIBITED"
    # 조정기는 억제하고 다음 단계 barrier를 열지 않는다.
    assert coordinator.inhibited
    with pytest.raises(BarrierFailure):
        coordinator.run_barrier("acquire_host_time", {m: {
            "profile_id": "STAGE7_PI_HOST_AFFINE_TIME_V1", "acquisition_attempt": 1,
            "max_acquisition_ns": 600_000_000_000} for m in clients})
    assert not any(e["command_name"] == "acquire_host_time" for e in coordinator.command_log())


def test_cfo_success_still_completes():
    coordinator, clients, _ = _build_group(_Clock())
    commits = coordinator.run_barrier("start_cfo", {m: _cfo_body() for m in clients},
                                      concurrent_commit=True)
    assert {m: c["body"]["status"] for m, c in commits.items()} == {
        m: "COMPLETED" for m in clients}
    assert {c.state for c in clients.values()} == {"CFO_VALIDATED"}
    assert not coordinator.inhibited


# ============================== 5. 억제 기록과 억제 뒤 stop ==============================


class _TimeoutChannel:
    def __init__(self, inner, fail_on):
        self.inner = inner
        self.fail_on = fail_on

    def request(self, message):
        if message["command_name"] in self.fail_on:
            raise TimeoutError(f"{message['command_name']} 안전명령 30s 응답 초과")
        return self.inner.request(message)

    def send_event(self, event):
        return self.inner.send_event(event)

    def poll_events(self):
        return ()


def test_emergency_inhibit_records_each_endpoint_and_skips_none():
    coordinator, clients, _ = _build_group(_Clock())

    def failing_inhibit(body):
        raise RuntimeError("worker inhibit timeout")

    clients["MASS-B"]._operations.do_inhibit = failing_inhibit
    coordinator._channels["ROC"] = _TimeoutChannel(coordinator._channels["ROC"],
                                                   {"emergency_inhibit"})
    root = str(uuid.uuid4())
    coordinator.emergency_inhibit("TEST_CODE", root)
    attempts = {a["endpoint_id"]: a for a in coordinator.inhibit_attempts()}
    assert attempts["MASS-A"]["outcome"] == "COMPLETED"
    assert attempts["MASS-A"]["endpoint_state"] == "TX_INHIBITED"
    assert attempts["MASS-B"]["outcome"] == "REJECTED"
    assert attempts["MASS-B"]["response_private_code"] == "CONTROL_BARRIER_FAILED"
    assert attempts["ROC"]["outcome"] == "TIMEOUT"
    assert all(a["root_cause_id"] == root and a["private_code"] == "TEST_CODE"
               for a in attempts.values())
    assert "do_inhibit" in clients["MASS-A"]._operations.calls


class _FaultyInhibitChannel:
    """억제 명령에서만 통신 예외를 내거나 응답 형식을 깨뜨리는 channel."""

    def __init__(self, inner, fault):
        self.inner = inner
        self.fault = fault

    def request(self, message):
        if message["command_name"] != "emergency_inhibit":
            return self.inner.request(message)
        if self.fault == "exception":
            raise ConnectionResetError("inhibit socket reset")
        # endpoint는 억제를 처리했지만 응답 body가 깨져 돌아온다.
        return dict(self.inner.request(message), body={})

    def send_event(self, event):
        return self.inner.send_event(event)

    def poll_events(self):
        return ()


@pytest.mark.parametrize("fault, outcome, error_text", [
    ("exception", "EXCEPTION", "ConnectionResetError: inhibit socket reset"),
    ("invalid", "RESPONSE_INVALID", "response body key 집합 위반"),
])
def test_emergency_inhibit_records_communication_exception_and_invalid_reply(
        fault, outcome, error_text):
    """한 endpoint의 억제 통신이 예외(EXCEPTION)·응답 형식 위반(RESPONSE_INVALID)으로 끝나도
    그 결과와 오류 문구가 기록되고 나머지 두 endpoint는 COMPLETED로 억제된다."""
    coordinator, clients, _ = _build_group(_Clock())
    coordinator._channels["MASS-B"] = _FaultyInhibitChannel(coordinator._channels["MASS-B"],
                                                            fault)
    root = str(uuid.uuid4())
    coordinator.emergency_inhibit("TEST_CODE", root)
    assert coordinator.inhibited
    attempts = {a["endpoint_id"]: a for a in coordinator.inhibit_attempts()}
    assert set(attempts) == set(cm.ENDPOINT_IDS)
    faulty = attempts["MASS-B"]
    assert faulty["outcome"] == outcome
    assert error_text in faulty["error"]
    assert "response_private_code" not in faulty and "endpoint_state" not in faulty
    assert faulty["finished_host_raw_ns"] >= faulty["requested_host_raw_ns"]
    # 응답이 깨진 경우 endpoint 자체는 억제를 처리했다; 통신 예외는 endpoint에 닿지 않았다.
    assert ("do_inhibit" in clients["MASS-B"]._operations.calls) is (fault == "invalid")
    for m in ("MASS-A", "ROC"):
        assert attempts[m]["outcome"] == "COMPLETED"
        assert attempts[m]["endpoint_state"] == "TX_INHIBITED"
        assert "do_inhibit" in clients[m]._operations.calls
        assert clients[m].state == "TX_INHIBITED"
    assert all(a["root_cause_id"] == root and a["private_code"] == "TEST_CODE"
               for a in attempts.values())


def test_invalid_inhibit_message_is_recorded_not_swallowed():
    coordinator, clients, _ = _build_group(_Clock())
    coordinator.emergency_inhibit("SERVICE_SESSION_FAIL", "session")
    attempts = coordinator.inhibit_attempts()
    assert [a["outcome"] for a in attempts] == ["MESSAGE_INVALID"] * 3
    assert all("uuid" in a["error"].lower() or "UUID" in a["error"] for a in attempts)


def test_stop_after_failure_works_under_inhibit_and_continues_past_a_failed_endpoint():
    coordinator, clients, _ = _build_group(_Clock())
    coordinator.emergency_inhibit("TEST_CODE", str(uuid.uuid4()))
    # 일반 barrier는 억제 뒤 여전히 열 수 없다.
    with pytest.raises(BarrierFailure, match="TX-inhibited"):
        coordinator.run_barrier("stop", {m: {"stop_at_frame_ordinal": 0,
                                             "stop_deadline_host_raw_ns": 2 * 10 ** 12}
                                         for m in clients})
    coordinator._channels["MASS-A"] = _TimeoutChannel(coordinator._channels["MASS-A"],
                                                      {"stop"})
    outcomes = coordinator.stop_after_failure(
        {m: {"stop_at_frame_ordinal": 0, "stop_deadline_host_raw_ns": 2 * 10 ** 12}
         for m in clients})
    assert outcomes["MASS-A"]["outcome"] == "TIMEOUT"
    for m in ("MASS-B", "ROC"):
        assert outcomes[m]["outcome"] == "STOPPED"
        assert outcomes[m]["prepare"] == "PREPARED" and outcomes[m]["commit"] == "COMPLETED"
        assert clients[m].state == "STOPPED"
        assert "do_stop" in clients[m]._operations.calls
    assert "do_stop" not in clients["MASS-A"]._operations.calls


# ============================== 6. 세션 예외 경로 =======================================


class _GuardedChannel:
    def __init__(self, inner):
        self.inner = inner

    def attach_guard(self, guard):
        pass

    def detach_guard(self):
        pass

    def request(self, message):
        return self.inner.request(message)

    def send_event(self, event):
        return self.inner.send_event(event)

    def poll_events(self):
        return ()


@pytest.fixture()
def session_seams(monkeypatch):
    class _Trace:
        def __init__(self):
            self.events = []

        def emit(self, event, **fields):
            self.events.append((event, fields))

        def close(self):
            pass

    trace = _Trace()
    monkeypatch.setattr(cm, "run_p0_prepare_configure_arm", lambda *a, **k: None)
    monkeypatch.setattr(cm, "_open_session_trace", lambda run_root, run_id: trace)
    monkeypatch.setattr(cm, "_worker_process_count", lambda: 0)
    monkeypatch.setattr(cm, "_rediscover_b210", lambda serials: {})
    monkeypatch.setattr(cm, "_live_b210_speed_map", lambda: {})
    monkeypatch.setattr(cm.subprocess, "run",
                        lambda *a, **k: SimpleNamespace(stdout="throttled=0x0"))
    return trace


def _session_resolved(lane_map=OTA_LANE_MAP):
    return {m: SimpleNamespace(
        lane_map_profile=lane_map, source_gain_artifact_sha256=None,
        b210_serial=f"SER-{m}", resolved_sha256=hashlib.sha256(m.encode()).hexdigest(),
        endpoint=SimpleNamespace(mac=SimpleNamespace(tx_channel=SimpleNamespace(
            name="VDETER_UPPER_100_TEST" if m == "ROC" else "VDETER_LOWER_100_TEST"))))
        for m in cm.ENDPOINT_IDS}


def test_session_failure_inhibits_every_endpoint_then_stops_each(session_seams, tmp_path):
    coordinator, clients, _ = _build_group(_Clock())
    for m in list(coordinator._channels):
        coordinator._channels[m] = _GuardedChannel(coordinator._channels[m])
    # barrier는 COMPLETED지만 MASS-A host fit이 FAIL → 세션 예외. barrier 자체의 억제가
    # 끼지 않으므로 세션 예외 경로의 억제만 시험된다.
    clients["MASS-A"]._operations.acquire_host_time = lambda body: {
        "summary_type": "HOST_AFFINE_FIT_V1", "outcome": "FAIL"}
    clients["ROC"]._operations.do_inhibit = lambda body: (_ for _ in ()).throw(
        RuntimeError("worker inhibit failed"))
    with pytest.raises(RuntimeError, match="session FAIL"):
        cm.run_mass_roc_session(
            coordinator, _session_resolved(), None, str(tmp_path), run_id="run-ota-test",
            metadata={}, configs_dir=str(tmp_path), gain_artifact_path=None,
            test_plan_sha=None, processes=None)
    # 세션 억제가 세 endpoint 모두에 실제로 전달된다.
    for m in ("MASS-A", "MASS-B"):
        assert "do_inhibit" in clients[m]._operations.calls
    # 한 endpoint 억제 실패(ROC)에도 나머지 억제와 종료는 계속된다.
    for m in cm.ENDPOINT_IDS:
        assert "do_stop" in clients[m]._operations.calls
        assert clients[m].state == "STOPPED"
    with open(os.path.join(str(tmp_path), "evidence", "operational_service",
                           "session_result.json"), encoding="utf-8") as handle:
        result = json.load(handle)
    shutdown = result["failure_shutdown"]
    session_attempts = [a for a in shutdown["emergency_inhibit"]
                        if a["private_code"] == "SERVICE_SESSION_FAIL"]
    assert {a["endpoint_id"]: a["outcome"] for a in session_attempts} == {
        "MASS-A": "COMPLETED", "MASS-B": "COMPLETED", "ROC": "REJECTED"}
    assert all(str(uuid.UUID(a["root_cause_id"])) == a["root_cause_id"]
               for a in session_attempts)
    assert {m: s["outcome"] for m, s in shutdown["stop"].items()} == {
        m: "STOPPED" for m in cm.ENDPOINT_IDS}
    # 실패 종료는 정상 종료로 집계하지 않는다.
    assert result["status"] == "FAIL"
    assert result["hardware_lifecycle"]["endpoint_stop"] == 0


def test_coax_session_cfo_failure_inhibits_three_endpoints_and_stops_without_calibration(
        session_seams, tmp_path):
    """동축(C1-C6-STANDARD, lane 0·1) cold 세션에서 start_cfo COMMIT이 한 endpoint의
    CFO_OUT_OF_FROZEN_PHY_RANGE 거부로 끝나면 ① 거부가 그 단계의 실패로 전달되고
    ② 억제가 ROC·MASS-A·MASS-B 모두에 기록·전달되며 ③ 그 뒤 calibrate_rf·host fit·RF-time·
    workload barrier는 열리지 않고 endpoint별 stop으로 FAIL 종료한다."""
    from vdeter.b210_system.rf_profiles import COAX_PROFILE, rf_profile_for_lane_map

    assert rf_profile_for_lane_map(COAX_LANE_MAP) is COAX_PROFILE
    assert COAX_PROFILE.wiring_profile == "C1-C6-STANDARD"
    assert COAX_PROFILE.active_lanes == (0, 1)
    coordinator, clients, _ = _build_group(_Clock())
    for m in list(coordinator._channels):
        coordinator._channels[m] = _GuardedChannel(coordinator._channels[m])
    # 동축 PiOperations.run_cfo가 1800 < b_cfo < 3000 fit에 False를 돌려주는 것과 같은 결과:
    # runtime client는 이를 CFO_OUT_OF_FROZEN_PHY_RANGE 거부로 응답한다.
    clients["MASS-B"]._operations.run_cfo = lambda body: False
    with pytest.raises(RuntimeError, match="session FAIL"):
        cm.run_mass_roc_session(
            coordinator, _session_resolved(COAX_LANE_MAP), None, str(tmp_path),
            run_id="run-coax-test", metadata={}, configs_dir=str(tmp_path),
            gain_artifact_path=None, test_plan_sha=None, processes=None,
            readiness_cold=True)

    # 세션이 쓴 CFO plan은 동축 lane map 그대로다 (lane 변환 없음, probe gain 40/40, OTA meta 없음).
    with open(os.path.join(str(tmp_path), "plans", "cfo_plan.json"), encoding="utf-8") as handle:
        cfo_plan = json.load(handle)
    assert [(p["path_id"], p["tx_endpoint_id"], p["rx_endpoint_id"],
             p["tx_lane_index"], p["rx_lane_index"]) for p in cfo_plan["paths"]] == list(cm.RR_CFO_PATHS)
    assert (cfo_plan["probe_tx_gain_db"], cfo_plan["probe_rx_gain_db"]) == (40, 40)
    assert "rf_profile_id" not in cfo_plan

    log = coordinator.command_log()
    # ① CFO 단계 자체가 REJECTED로 끝난다 (COMPLETED로 다음 단계를 열지 않는다).
    rejected = [e for e in log if e["command_name"] == "start_cfo"
                and e["barrier_phase"] == "COMMIT" and e["status"] == "REJECTED"]
    assert [e["endpoint_id"] for e in rejected] == ["MASS-B"]
    outcome = [o for o in clients["MASS-B"]._outcomes.values()
               if o["terminal_status"] == "REJECTED"][0]
    assert outcome["private_code"] == "CFO_OUT_OF_FROZEN_PHY_RANGE"
    assert "run_cfo" not in clients["MASS-B"]._operations.calls  # 대체 hook이 호출됐다
    for m in ("ROC", "MASS-A"):
        assert "run_cfo" in clients[m]._operations.calls

    # ② 억제가 세 endpoint 모두에 전달·기록된다 (barrier 억제와 세션 억제 둘 다).
    with open(os.path.join(str(tmp_path), "evidence", "operational_service",
                           "session_result.json"), encoding="utf-8") as handle:
        result = json.load(handle)
    shutdown = result["failure_shutdown"]
    by_code = {}
    for attempt in shutdown["emergency_inhibit"]:
        by_code.setdefault(attempt["private_code"], {})[attempt["endpoint_id"]] = attempt
    assert set(by_code) == {"CONTROL_BARRIER_FAILED", "SERVICE_SESSION_FAIL"}
    for code, attempts in by_code.items():
        assert {m: a["outcome"] for m, a in attempts.items()} == {
            "ROC": "COMPLETED", "MASS-A": "COMPLETED", "MASS-B": "COMPLETED"}, code
        assert all(a["endpoint_state"] == "TX_INHIBITED" for a in attempts.values())
        assert all(str(uuid.UUID(a["root_cause_id"])) == a["root_cause_id"]
                   for a in attempts.values())
    for m in cm.ENDPOINT_IDS:
        assert "do_inhibit" in clients[m]._operations.calls
    assert result["inhibited"] is True

    # ③ 거부 뒤에는 억제와 stop만 오간다 — calibrate_rf·acquire_host_time·validate_rf_time·
    #    service/workload barrier는 하나도 열리지 않는다.
    first_reject = log.index(rejected[0])
    after = log[first_reject + 1:]
    inhibit_at = [e["command_name"] for e in after].index("emergency_inhibit")
    # 거부 뒤에 남는 start_cfo는 이미 동시에 보낸 같은 barrier의 COMMIT 응답뿐이다.
    assert all(e["command_name"] == "start_cfo" and e["barrier_phase"] == "COMMIT"
               for e in after[:inhibit_at])
    assert {e["command_name"] for e in after[inhibit_at:]} == {"emergency_inhibit", "stop"}
    assert {e["command_name"] for e in log} == {"start_cfo", "emergency_inhibit", "stop"}
    # barrier 억제 1회 + 세션 억제 1회가 세 endpoint 모두에 갔다.
    assert sum(e["command_name"] == "emergency_inhibit" for e in log) == 2 * len(cm.ENDPOINT_IDS)
    for barrier in ("calibrate_rf", "acquire_host_time", "validate_rf_time",
                    "commit_active_bridge", "start_service"):
        assert not any(e["command_name"] == barrier for e in log), barrier
    assert result["qualification_commands_issued"] == ["start_cfo"] * len(
        result["qualification_commands_issued"])
    assert "calibrate_rf" not in result["phase_elapsed_s"]
    assert "start_cfo" not in result["phase_elapsed_s"]
    for m in cm.ENDPOINT_IDS:
        assert not any(c.startswith("calibrate:") for c in clients[m]._operations.calls)
    assert "BarrierFailure" in result["error"]

    # ④ endpoint별 stop이 모두 STOPPED, 세션은 FAIL — 정상 종료로 집계하지 않는다.
    assert {m: s["outcome"] for m, s in shutdown["stop"].items()} == {
        m: "STOPPED" for m in cm.ENDPOINT_IDS}
    for m in cm.ENDPOINT_IDS:
        assert "do_stop" in clients[m]._operations.calls
        assert clients[m].state == "STOPPED"
    assert result["status"] == "FAIL"
    assert result["workloads"] == []
    assert result["hardware_lifecycle"]["endpoint_stop"] == 0
    assert result["cfo_only"] is None


# ============================== 4. 프로필별 CFO 최종 합격 상한 ==========================
# 실장비 C3(ROC→MASS-B) b_cfo 2105·1959 Hz: 블록 검사는 전부 VALID였고 fit의
# 추세·잔차 합이 1800을 넘었다. 사용자 승인으로 무선의 최종 합격 상한만 3000으로 올린다.
# 여기서는 실제 `measure_cfo_path_rx`·`run_cfo` 경로에서 상한이 전달되고, 바뀌는 것이
# `passed`뿐임을 확인한다 (a·b·r_max·b_cfo·블록 검사 불변).

from vdeter.b210_system.rf_profiles import COAX_PROFILE, OTA_PROFILE

MID = None


def _mid():
    """1800 < b_cfo < 3000이 되는 burst: tone CFO 2400 Hz (fit a ≈ 2400, b ≈ 0, r_max ≈ u_k)."""

    global MID
    if MID is None:
        MID = _tone_burst(0.125, 2400.0)
    return MID


def test_measure_default_bound_is_1800_and_explicit_3000_changes_only_passed():
    default = hw_operations.measure_cfo_path_rx(_RxWorker([_mid()] * 10), _entry())
    ota = hw_operations.measure_cfo_path_rx(_RxWorker([_mid()] * 10), _entry(),
                                            accept_bound_hz=3000.0)
    assert 1800.0 < default["b_cfo_hz"] < 3000.0
    assert default["passed"] is False and default["cfo_accept_bound_hz"] == 1800.0
    assert ota["passed"] is True and ota["cfo_accept_bound_hz"] == 3000.0
    # 같은 입력 → 같은 a·b·r_max·b_cfo (hex 비교). 다른 것은 passed와 상한뿐.
    for key in ("a_hex", "b_hex", "r_max_hex", "horizon_s_hex", "b_cfo_hex"):
        assert default["fit"][key] == ota["fit"][key], key
    assert default["b_cfo_hz"] == ota["b_cfo_hz"]
    assert default["fit"]["passed_at_reference_bound"] is False
    assert ota["fit"]["passed_at_reference_bound"] is False
    assert ota["fit"]["accept_bound_hz"] == repr(3000.0)
    assert [b["outcome"] for b in ota["bursts"]] == ["VALID"] * 10


def test_block_level_failures_still_fail_under_the_3000_bound():
    with pytest.raises(CfoError) as caught:
        hw_operations.measure_cfo_path_rx(_RxWorker([_mid(), _weak()] + [_mid()] * 8), _entry(),
                                          accept_bound_hz=3000.0)
    assert caught.value.cfo_stage == "ESTIMATE"
    assert caught.value.cfo_diagnostics[1]["reason_counts"] == {"RMS_OUT_OF_RANGE": 100}


def test_run_cfo_hands_the_ota_profile_bound_to_the_judgement(tmp_path):
    tmp = str(tmp_path)
    worker = _RxWorker([_mid()] * 20)
    ops = _ops(tmp, "MASS-B", worker)
    sha = _write_cfo_plan(tmp, (("C3", "ROC", "MASS-B"), ("C5", "MASS-A", "MASS-B")))
    assert ops.run_cfo({"cfo_plan_sha256": sha}) is True
    records = [e for e in ops.evidence if e["kind"] == "cfo_rx"]
    assert [r["path_id"] for r in records] == ["C3", "C5"]
    for record in records:
        assert record["rf_profile_id"] == OTA_PROFILE.lane_map_profile
        assert record["cfo_accept_bound_hz"] == 3000.0
        assert 1800.0 < record["b_cfo_hz"] < 3000.0
        assert record["passed"] is True
        assert record["fit"]["accept_bound_hz"] == repr(3000.0)
        assert record["fit"]["passed_at_reference_bound"] is False
        assert record["readback"]["probe_rx_gain_db"] == 40.0


def test_run_cfo_keeps_1800_for_the_coax_profile_on_the_same_input(tmp_path):
    tmp = str(tmp_path)
    worker = _RxWorker([_mid()] * 20)
    ops = _ops(tmp, "MASS-B", worker)
    ops._rf_profile = lambda: COAX_PROFILE
    sha = _write_cfo_plan(tmp, (("C3", "ROC", "MASS-B"), ("C5", "MASS-A", "MASS-B")))
    assert ops.run_cfo({"cfo_plan_sha256": sha}) is False
    records = [e for e in ops.evidence if e["kind"] == "cfo_rx"]
    assert [r["path_id"] for r in records] == ["C3", "C5"]
    for record in records:
        assert record["rf_profile_id"] == COAX_PROFILE.lane_map_profile
        assert record["cfo_accept_bound_hz"] == 1800.0
        assert record["passed"] is False
        assert 1800.0 < record["b_cfo_hz"] < 3000.0
