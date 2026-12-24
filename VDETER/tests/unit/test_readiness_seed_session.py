"""readiness seed path — coordinator 측 RF-off 계약 시험 (장치·RF 없음, fake coordinator).

증명하는 것
  입력 결속 : gain input이 host profile의 PROFILE_SEED 문서 그대로이고 세 resolved config가 그
              digest를 가리켜야 한다. 아니면 barrier를 하나도 보내지 않고 거부한다.
  순서      : start_cfo → acquire_host_time(attempt 1) → calibrate_rf(APPLY_AND_REVERIFY) →
              결과 기록 → candidate durable → quiescent. 탐색 path는 0개다.
  계획 불변 : CFO plan과 재검증 block(warm-up 3 + 판정 100, 120/240 ms, 경로 간 75 s,
              허용치, deadline 1200 s)이 cold path가 만드는 것과 시각 기준점 외에는 같다.
  FAIL      : endpoint 하나라도 재검증 실패(또는 적용 gain이 seed와 다름)면 결과만 남기고
              `SEED_REVALIDATION_FAILED`로 끝난다 — candidate 0, seed 값 불변.
  main()    : seed phase는 --gain-artifact가 필요하고 service phase로 취급되며, binding gate는
              `mass-roc-session`과 같은 규칙을 받는다.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import tempfile

import pytest

from apps import coordinator_main as cm
from vdeter.b210_system import host_profiles

SEED = {"MASS-A": 69, "MASS-B": 69, "ROC": 69}
HUB = host_profiles.PI_POWERED_HUB_PROFILE
SEED_SHA = host_profiles.rx_gain_seed_document_sha256(HUB)


class _Resolved:
    def __init__(self, source=SEED_SHA, resolved_sha="ee" * 32):
        self.source_gain_artifact_sha256 = source
        self.resolved_sha256 = resolved_sha


class _FakeCoordinator:
    def __init__(self, *, passed=None, common=None, inhibited=False, faults=0):
        self.calls = []
        self._run_id = "run-seed-test"
        self.inhibited = inhibited
        self._faults = [object()] * faults
        self._passed = passed or {m: True for m in cm.ENDPOINT_IDS}
        self._common = common or dict(SEED)

    def faults(self):
        return list(self._faults)

    def run_barrier(self, command_name, bodies, **kwargs):
        self.calls.append((command_name, bodies, kwargs))
        members = kwargs.get("members") or list(bodies)
        if command_name == "acquire_host_time":
            return {m: {"body": {"result": {"outcome": "PASS", "alpha_num": 1, "alpha_den": 1,
                                            "beta_num": 1, "beta_den": 1}}} for m in members}
        if command_name == "calibrate_rf":
            return {m: {"body": {"result": {"passed": self._passed[m],
                                            "endpoint_common_rx_gain_db": self._common.get(m),
                                            "lane_candidates": {}}}} for m in members}
        return {m: {"body": {"result": None}} for m in members}


class _ColdCoordinator(_FakeCoordinator):
    """cold path 비교용 — 탐색이 공통 gain을 돌려준다."""


@pytest.fixture(autouse=True)
def _rf_off_hardware_seams(monkeypatch):
    from vdeter.b210_system import hw_operations
    clock = {"ns": 1_000_000_000_000}

    def fake_clock():
        clock["ns"] += 1_000_000
        return clock["ns"]

    monkeypatch.setattr(hw_operations, "read_monotonic_raw_ns", fake_clock)
    monkeypatch.setattr(hw_operations, "probe_vector_sha256", lambda: "ab" * 32)


CHANNELS = {"upper": "VDETER_UPPER_100_TEST", "lower": "VDETER_LOWER_100_TEST"}


def _gain_input(tmp, **over):
    payload = {"endpoint_common_rx_gain_db": dict(SEED),
               "source_gain_artifact_sha256": SEED_SHA,
               "gain_source_policy": "PROFILE_SEED",
               "gain_seed_document": host_profiles.rx_gain_seed_document(HUB)}
    payload.update(over)
    path = os.path.join(tmp, "gain_artifact_input.json")
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(payload, handle)
    return path


def _run_seed(coordinator, run_root, gain_path, *, resolved=None, marks=None, emits=None):
    marks = marks if marks is not None else []
    emits = emits if emits is not None else []
    resolved = resolved or {m: _Resolved() for m in cm.ENDPOINT_IDS}
    return cm._run_readiness_seed_revalidation(
        coordinator, resolved, None, run_root, present=list(cm.ENDPOINT_IDS),
        paths=cm.P2_PATHS, channel_by_role=CHANNELS, mark=marks.append,
        emit=lambda event, **fields: emits.append((event, fields)),
        gain_artifact_path=gain_path)


def _normalized(paths):
    out = []
    for entry in paths:
        times = entry["scheduled_host_raw_ns"]
        item = {k: v for k, v in entry.items()
                if k not in ("scheduled_host_raw_ns", "deadline_host_raw_ns")}
        item["offsets"] = [t - times[0] for t in times]
        out.append(item)
    starts = [p["scheduled_host_raw_ns"][0] for p in paths]
    return out, [b - a for a, b in zip(starts, starts[1:])]


def test_seed_revalidation_order_plan_and_candidate():
    with tempfile.TemporaryDirectory() as tmp:
        coordinator = _FakeCoordinator()
        marks, emits = [], []
        summary = _run_seed(coordinator, tmp, _gain_input(tmp), marks=marks, emits=emits)
        assert [c[0] for c in coordinator.calls] == ["start_cfo", "acquire_host_time",
                                                     "calibrate_rf"]
        assert marks == ["start_cfo", "calibration_host_time", "calibrate_rf",
                         "calibration_sealed", "calibration_quiescent"]
        host = coordinator.calls[1][1]
        assert all(b["acquisition_attempt"] == 1 for b in host.values())
        cal = coordinator.calls[2][1]
        assert all(b["calibration_mode"] == "APPLY_AND_REVERIFY"
                   and b["source_gain_artifact_sha256"] == SEED_SHA
                   and b["operational_config_sha256"] == "ee" * 32
                   and b["path_ids"] == ["C1", "C2", "C3", "C4", "C5", "C6"]
                   for b in cal.values())
        gain_plan = json.load(open(os.path.join(tmp, "plans", "gain_plan.json")))
        assert gain_plan["paths"] == []    # 탐색 없음
        result = json.load(open(os.path.join(tmp, "evidence", "seed_revalidation.json")))
        assert result["artifact_type"] == cm.SEED_REVALIDATION_RESULT_TYPE
        assert result["outcome"] == "PASS" and result["run_id"] == "run-seed-test"
        artifact_bytes = open(os.path.join(tmp, "evidence", "gain_artifact.json"), "rb").read()
        artifact = json.loads(artifact_bytes)
        assert artifact["artifact_type"] == "VDETER_GAIN_SEED_REVALIDATED_V1"
        assert artifact["artifact_type"] != "STAGE7_GAIN_ARTIFACT_V1"
        assert artifact["gain_source_policy"] == "PROFILE_SEED"
        assert artifact["measurement"] == "APPLY_AND_REVERIFY"
        assert artifact["endpoint_common_rx_gain_db"] == SEED
        gain_input = json.load(open(os.path.join(tmp, "evidence", "gain_artifact_input.json")))
        assert gain_input == {"endpoint_common_rx_gain_db": SEED,
                              "source_gain_artifact_sha256":
                                  hashlib.sha256(artifact_bytes).hexdigest()}
        assert summary["artifact_sha256"] == hashlib.sha256(artifact_bytes).hexdigest()
        assert summary["calibration_mode"] == "APPLY_AND_REVERIFY"
        assert summary["gain_source_policy"] == "PROFILE_SEED"
        assert summary["quiescent"] is True and summary["host_time_attempts"] == 2
        assert [e[0] for e in emits] == ["calibration_quiescence"]


def test_seed_cfo_and_revalidation_plans_equal_the_cold_path():
    with tempfile.TemporaryDirectory() as seed_root, tempfile.TemporaryDirectory() as cold_root:
        _run_seed(_FakeCoordinator(), seed_root, _gain_input(seed_root))
        cm._run_readiness_cold_calibration(
            _ColdCoordinator(common={"MASS-A": 66, "MASS-B": 63, "ROC": 72}),
            {m: _Resolved(source=None) for m in cm.ENDPOINT_IDS}, None, cold_root,
            present=list(cm.ENDPOINT_IDS), paths=cm.P2_PATHS, channel_by_role=CHANNELS,
            mark=lambda name: None, emit=lambda event, **fields: None)

        def plan(root, name):
            return json.load(open(os.path.join(root, "plans", name)))

        seed_cfo, cold_cfo = plan(seed_root, "cfo_plan.json"), plan(cold_root, "cfo_plan.json")
        assert _normalized(seed_cfo["paths"]) == _normalized(cold_cfo["paths"])
        assert {k: v for k, v in seed_cfo.items() if k != "paths"} == \
            {k: v for k, v in cold_cfo.items() if k != "paths"}
        seed_reval = plan(seed_root, "gain_plan.json")["revalidation_paths"]
        cold_reval = plan(cold_root, "gain_plan.json")["revalidation_paths"]
        assert _normalized(seed_reval) == _normalized(cold_reval)
        deadline = seed_reval[0]["deadline_host_raw_ns"]
        assert 19 * 60_000_000_000 < deadline - seed_cfo["paths"][0]["scheduled_host_raw_ns"][0] \
            < 21 * 60_000_000_000


@pytest.mark.parametrize("passed,common", [
    ({"MASS-A": False, "MASS-B": True, "ROC": True}, None),
    (None, {"MASS-A": 69, "MASS-B": 72, "ROC": 69}),     # 적용 gain이 seed와 다르면 FAIL
])
def test_seed_revalidation_fail_records_and_stops_without_candidate(passed, common):
    with tempfile.TemporaryDirectory() as tmp:
        coordinator = _FakeCoordinator(passed=passed, common=common)
        with pytest.raises(RuntimeError, match="SEED_REVALIDATION_FAILED"):
            _run_seed(coordinator, tmp, _gain_input(tmp))
        result = json.load(open(os.path.join(tmp, "evidence", "seed_revalidation.json")))
        assert result["outcome"] == "FAIL"
        assert not os.path.exists(os.path.join(tmp, "evidence", "gain_artifact.json"))
        assert host_profiles.PI_POWERED_HUB.rx_gain_seed_db == SEED


@pytest.mark.parametrize("case", ["policy", "document", "digest", "gains", "resolved"])
def test_seed_input_must_be_the_profile_seed_before_any_barrier(case):
    with tempfile.TemporaryDirectory() as tmp:
        resolved = None
        if case == "policy":
            path = _gain_input(tmp, gain_source_policy="MEASURED")
        elif case == "document":
            forged = dict(host_profiles.rx_gain_seed_document(HUB))
            forged["endpoint_rx_gain_seed_db"] = {"MASS-A": 72, "MASS-B": 72, "ROC": 72}
            path = _gain_input(tmp, gain_seed_document=forged,
                               endpoint_common_rx_gain_db=forged["endpoint_rx_gain_seed_db"])
        elif case == "digest":
            path = _gain_input(tmp, source_gain_artifact_sha256="aa" * 32)
        elif case == "gains":
            path = _gain_input(tmp, endpoint_common_rx_gain_db={"MASS-A": 69, "MASS-B": 69,
                                                                "ROC": 75})
        else:
            path = _gain_input(tmp)
            resolved = {m: _Resolved() for m in cm.ENDPOINT_IDS}
            resolved["ROC"] = _Resolved(source="bb" * 32)
        coordinator = _FakeCoordinator()
        with pytest.raises(RuntimeError, match="readiness seed input invalid"):
            _run_seed(coordinator, tmp, path, resolved=resolved)
        assert coordinator.calls == []


def test_seed_quiescence_is_required():
    with tempfile.TemporaryDirectory() as tmp:
        with pytest.raises(RuntimeError, match="CALIBRATION_TO_SERVICE_QUIESCENT"):
            _run_seed(_FakeCoordinator(inhibited=True), tmp, _gain_input(tmp))


def test_main_seed_phase_contract():
    with tempfile.TemporaryDirectory() as tmp:
        with pytest.raises(SystemExit) as caught:
            cm.main(["--run-id", "seed-x", "--phase", "mass-roc-session-seed",
                     "--run-root", tmp])
        assert "--gain-artifact" in str(caught.value)
    alias = cm._binding_gate_arguments(argparse.Namespace(phase="mass-roc-session-seed"))
    assert alias.phase == "mass-roc-session"
    source = open(cm.__file__, encoding="utf-8").read()
    assert '"mass-roc-session", "mass-roc-session-cold", "mass-roc-session-seed",' in source
    assert 'readiness_seed=(arguments.phase == "mass-roc-session-seed")' in source


# ---------------------------------------------------------------- OTA operator preset

from vdeter.b210_system import rf_profiles as _rf  # noqa: E402

PRESET = {"MASS-A": 45, "MASS-B": 41, "ROC": 45}
PRESET_SHA = _rf.rx_gain_operator_preset_document_sha256(_rf.OTA_PROFILE)
OTA_PATHS = _rf.OTA_PROFILE.map_measurement_paths(cm.P2_PATHS)


def _preset_gain_input(tmp, **over):
    payload = {"endpoint_common_rx_gain_db": dict(PRESET),
               "source_gain_artifact_sha256": PRESET_SHA,
               "gain_source_policy": "OPERATOR_PRESET",
               "gain_seed_document": _rf.rx_gain_operator_preset_document(_rf.OTA_PROFILE)}
    payload.update(over)
    path = os.path.join(tmp, "gain_artifact_input.json")
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(payload, handle)
    return path


def _run_declared(coordinator, run_root, gain_path, *, rf_profile, resolved=None, marks=None,
                  emits=None):
    marks = marks if marks is not None else []
    emits = emits if emits is not None else []
    source = PRESET_SHA if rf_profile is _rf.OTA_PROFILE else SEED_SHA
    resolved = resolved or {m: _Resolved(source=source) for m in cm.ENDPOINT_IDS}
    paths = (OTA_PATHS if rf_profile is _rf.OTA_PROFILE else cm.P2_PATHS)
    return cm._run_readiness_seed_revalidation(
        coordinator, resolved, None, run_root, present=list(cm.ENDPOINT_IDS),
        paths=paths, channel_by_role=CHANNELS, mark=marks.append,
        emit=lambda event, **fields: emits.append((event, fields)),
        gain_artifact_path=gain_path, rf_profile=rf_profile)


def test_ota_preset_revalidation_uses_profile_probe_gain_and_seals_a_preset_artifact():
    with tempfile.TemporaryDirectory() as tmp:
        coordinator = _FakeCoordinator(common=dict(PRESET))
        marks, emits = [], []
        summary = _run_declared(coordinator, tmp, _preset_gain_input(tmp),
                                rf_profile=_rf.OTA_PROFILE, marks=marks, emits=emits)
        assert [c[0] for c in coordinator.calls] == ["start_cfo", "acquire_host_time",
                                                     "calibrate_rf"]
        cfo_plan = json.load(open(os.path.join(tmp, "plans", "cfo_plan.json")))
        # OTA: CFO probe gain은 프로필(TX 40 / RX 60), 경로 lane은 0, profile 메타데이터 포함.
        assert (cfo_plan["probe_tx_gain_db"], cfo_plan["probe_rx_gain_db"]) == (40, 60)
        assert all(p["tx_lane_index"] == 0 and p["rx_lane_index"] == 0 for p in cfo_plan["paths"])
        assert cfo_plan["rf_profile_id"] == "OTA_SINGLE_TX_RX_V1" and cfo_plan["medium"] == "OTA"
        gain_plan = json.load(open(os.path.join(tmp, "plans", "gain_plan.json")))
        assert gain_plan["paths"] == [] and gain_plan["rf_profile_id"] == "OTA_SINGLE_TX_RX_V1"
        assert [p["path_id"] for p in gain_plan["revalidation_paths"]] == \
            ["C1", "C2", "C3", "C4", "C5", "C6"]
        cal = coordinator.calls[2][1]
        assert all(b["calibration_mode"] == "APPLY_AND_REVERIFY"
                   and b["source_gain_artifact_sha256"] == PRESET_SHA for b in cal.values())
        result = json.load(open(os.path.join(tmp, "evidence", "seed_revalidation.json")))
        assert result["outcome"] == "PASS" and result["gain_source_policy"] == "OPERATOR_PRESET"
        artifact = json.load(open(os.path.join(tmp, "evidence", "gain_artifact.json")))
        assert artifact["artifact_type"] == "VDETER_GAIN_OPERATOR_PRESET_REVALIDATED_V1"
        assert artifact["gain_source_policy"] == "OPERATOR_PRESET"
        assert artifact["measurement"] == "APPLY_AND_REVERIFY"
        assert artifact["endpoint_common_rx_gain_db"] == PRESET
        assert artifact["seed_document"]["measured"] is False
        assert artifact["rf_profile_id"] == "OTA_SINGLE_TX_RX_V1"
        assert summary["gain_source_policy"] == "OPERATOR_PRESET"
        assert summary["endpoint_common_rx_gain_db"] == PRESET
        assert (summary["probe_tx_gain_db"], summary["probe_rx_gain_db"]) == (40, 60)
        assert summary["medium"] == "OTA" and summary["quiescent"] is True


@pytest.mark.parametrize("passed, common", [
    ({"MASS-A": True, "MASS-B": False, "ROC": True}, dict(PRESET)),
    ({m: True for m in cm.ENDPOINT_IDS}, {**PRESET, "MASS-B": 40}),   # 적용 gain이 preset과 다름
])
def test_ota_preset_revalidation_fail_leaves_a_record_and_no_candidate(passed, common):
    with tempfile.TemporaryDirectory() as tmp:
        coordinator = _FakeCoordinator(passed=passed, common=common)
        with pytest.raises(RuntimeError, match="SEED_REVALIDATION_FAILED: OPERATOR_PRESET"):
            _run_declared(coordinator, tmp, _preset_gain_input(tmp), rf_profile=_rf.OTA_PROFILE)
        result = json.load(open(os.path.join(tmp, "evidence", "seed_revalidation.json")))
        assert result["outcome"] == "FAIL" and result["gain_source_policy"] == "OPERATOR_PRESET"
        assert not os.path.exists(os.path.join(tmp, "evidence", "gain_artifact.json"))


def test_ota_refuses_the_host_seed_and_coax_refuses_the_preset_before_any_barrier():
    with tempfile.TemporaryDirectory() as tmp:
        coordinator = _FakeCoordinator()
        with pytest.raises(RuntimeError, match="OPERATOR_PRESET"):
            _run_declared(coordinator, tmp, _gain_input(tmp), rf_profile=_rf.OTA_PROFILE)
        assert coordinator.calls == []
        with pytest.raises(RuntimeError, match="PROFILE_SEED"):
            _run_declared(coordinator, tmp, _preset_gain_input(tmp), rf_profile=_rf.COAX_PROFILE)
        assert coordinator.calls == []
        # 문서·digest·gain 변조는 각각 거부된다.
        for over, needle in (({"source_gain_artifact_sha256": "ab" * 32}, "digest"),
                             ({"endpoint_common_rx_gain_db": {**PRESET, "MASS-B": 45}},
                              "differ from the declared document"),
                             ({"gain_seed_document": {**_rf.rx_gain_operator_preset_document(
                                 _rf.OTA_PROFILE), "endpoint_rx_gain_db": {**PRESET, "ROC": 48}}},
                              "declared operator preset")):
            with pytest.raises(RuntimeError, match=needle):
                _run_declared(coordinator, tmp, _preset_gain_input(tmp, **over),
                              rf_profile=_rf.OTA_PROFILE)
            assert coordinator.calls == []


def test_coax_seed_path_is_unchanged_by_the_preset():
    with tempfile.TemporaryDirectory() as tmp:
        coordinator = _FakeCoordinator()
        summary = _run_declared(coordinator, tmp, _gain_input(tmp), rf_profile=_rf.COAX_PROFILE)
        cfo_plan = json.load(open(os.path.join(tmp, "plans", "cfo_plan.json")))
        assert (cfo_plan["probe_tx_gain_db"], cfo_plan["probe_rx_gain_db"]) == (40, 40)
        assert "rf_profile_id" not in cfo_plan
        artifact = json.load(open(os.path.join(tmp, "evidence", "gain_artifact.json")))
        assert artifact["artifact_type"] == "VDETER_GAIN_SEED_REVALIDATED_V1"
        assert summary["gain_source_policy"] == "PROFILE_SEED"
        assert summary["endpoint_common_rx_gain_db"] == SEED


def test_main_allows_the_ota_seed_phase_for_the_preset():
    source = open(cm.__file__, encoding="utf-8").read()
    assert ('arguments.phase not in ("mass-roc-session", "mass-roc-session-cold",\n'
            '                                        "mass-roc-session-seed")') in source
    assert 'raise RuntimeError("OTA does not support profile seed revalidation' not in source
