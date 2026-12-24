"""무선(OTA) 보정·운용 시간 계획 계약.

장치·RF 없이 확인하는 것
  coordinator : `run_mass_roc_session`의 RF-time 6경로와 `_run_readiness_cold_calibration`의
                CFO 3경로·gain/재검증 6경로가 OTA에서 lane0으로만 바뀌고 경로 ID·노드·순서·
                시간 간격은 그대로다. OTA plan artifact에만 profile 메타데이터가 붙는다.
                세 노드 profile 혼합과 OTA+미지원 phase는 process spawn 전에 거부한다.
  PiOperations: OTA에는 반대 lane mute가 없고(동축은 기존 1-lane mute 유지), gain 후보는
                경로별로 모아 순서와 무관한 최댓값을 공통 gain으로 삼으며 모든 경로를 그 값으로
                재검증한다. 한 경로라도 후보가 없으면 불합격이다. OTA plan의 profile·lane·노드
                오염은 측정 전에 거부한다.

fake는 lane-map 이름을 실제로 소비한다 — fake worker는 활성 lane 밖 호출을 거부한다. 기대값은
명세 상수로 적고, 검증 대상 함수의 출력을 기대값으로 재사용하지 않는다.
"""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
from types import SimpleNamespace

import pytest

from apps import coordinator_main as cm
from vdeter.b210_system import hw_operations, pi_runtime
from vdeter.b210_system.pi_runtime import PiOperations

COAX_LANE_MAP = "STAGE7_C1_C6_TRIANGLE_V1"
OTA_LANE_MAP = "OTA_SINGLE_TX_RX_V1"
OTA_META = {"rf_profile_id": "OTA_SINGLE_TX_RX_V1", "medium": "OTA",
            "path_semantics": "LOGICAL_DIRECTED_LINK"}
META_KEYS = tuple(OTA_META)

#: 명세 §5.1 — 여섯 방향(경로 ID·노드·순서)은 그대로, OTA lane은 모두 0.
OTA_SIX_PATHS = (
    ("C1", "ROC", "MASS-A", 0, 0),
    ("C2", "MASS-A", "ROC", 0, 0),
    ("C3", "ROC", "MASS-B", 0, 0),
    ("C4", "MASS-B", "ROC", 0, 0),
    ("C5", "MASS-A", "MASS-B", 0, 0),
    ("C6", "MASS-B", "MASS-A", 0, 0),
)
#: 동축 기존 6경로 (현 브랜치 P2_PATHS 값 그대로).
COAX_SIX_PATHS = (
    ("C1", "ROC", "MASS-A", 0, 0),
    ("C2", "MASS-A", "ROC", 0, 0),
    ("C3", "ROC", "MASS-B", 1, 0),
    ("C4", "MASS-B", "ROC", 0, 1),
    ("C5", "MASS-A", "MASS-B", 1, 1),
    ("C6", "MASS-B", "MASS-A", 1, 1),
)
#: CFO 대표 3경로 — OTA lane0화, 동축은 기존 값.
OTA_CFO_PATHS = (("C1", "ROC", "MASS-A", 0, 0), ("C3", "ROC", "MASS-B", 0, 0),
                 ("C5", "MASS-A", "MASS-B", 0, 0))
COAX_CFO_PATHS = (("C1", "ROC", "MASS-A", 0, 0), ("C3", "ROC", "MASS-B", 1, 0),
                  ("C5", "MASS-A", "MASS-B", 1, 1))
CHANNEL_BY_ROLE = {"upper": "VDETER_UPPER_100_TEST", "lower": "VDETER_LOWER_100_TEST"}


def _path_tuples(entries):
    return tuple((e["path_id"], e["tx_endpoint_id"], e["rx_endpoint_id"],
                  e["tx_lane_index"], e["rx_lane_index"]) for e in entries)


@pytest.fixture(autouse=True)
def _rf_off_clock(monkeypatch):
    """CLOCK_MONOTONIC_RAW(POSIX 전용)와 PHY probe vector를 RF-off double로 바꾼다."""
    clock = {"ns": 1_000_000_000_000}

    def fake_clock():
        clock["ns"] += 1_000_000
        return clock["ns"]

    monkeypatch.setattr(hw_operations, "read_monotonic_raw_ns", fake_clock)
    monkeypatch.setattr(hw_operations, "probe_vector_sha256", lambda: "ab" * 32)
    monkeypatch.setattr(pi_runtime, "probe_vector_sha256", lambda: "ab" * 32)


# ============================== coordinator ======================================


class _Channel:
    def attach_guard(self, guard):
        pass


class _Coordinator:
    """run_barrier 호출을 기록한다. `abort_on`의 명령에서 plan을 확보한 뒤 세션을 멈춘다."""

    def __init__(self, *, abort_on=None, common=None):
        self.calls = []
        self._run_id = "run-ota-test"
        self._channels = {m: _Channel() for m in cm.ENDPOINT_IDS}
        self.inhibited = False
        self.abort_on = abort_on
        self._common = common or {"MASS-A": 66, "MASS-B": 63, "ROC": 72}

    def faults(self):
        return []

    def command_log(self):
        return [{"command_name": c[0]} for c in self.calls]

    def emergency_inhibit(self, private_code, root_cause_id):
        self.inhibited = True

    def inhibit_attempts(self):
        return ()

    def stop_after_failure(self, bodies, members=None):
        return {m: {"endpoint_id": m, "outcome": "STOPPED"} for m in bodies}

    def run_barrier(self, command_name, bodies, **kwargs):
        self.calls.append((command_name, bodies, kwargs))
        members = kwargs.get("members") or list(bodies)
        if command_name == self.abort_on:
            raise RuntimeError(f"test abort at {command_name}")
        if command_name == "acquire_host_time":
            return {m: {"body": {"result": {"outcome": "PASS", "alpha_num": 1, "alpha_den": 1,
                                            "beta_num": 1, "beta_den": 1}}} for m in members}
        if command_name == "calibrate_rf":
            return {m: {"body": {"result": {"passed": True,
                                            "endpoint_common_rx_gain_db": self._common[m],
                                            "lane_candidates": {"0": self._common[m]}}}}
                    for m in members}
        return {m: {"body": {"result": None}} for m in members}


def _resolved(lane_maps):
    """세 endpoint의 fake resolved — `lane_map_profile`을 실제 선택값으로 가진다."""
    return {
        m: SimpleNamespace(
            lane_map_profile=lane_maps[m],
            source_gain_artifact_sha256=None,
            b210_serial=f"SER-{m}",
            resolved_sha256=hashlib.sha256(m.encode()).hexdigest(),
            endpoint=SimpleNamespace(mac=SimpleNamespace(tx_channel=SimpleNamespace(
                name=CHANNEL_BY_ROLE["upper"] if m == "ROC" else CHANNEL_BY_ROLE["lower"]))),
        )
        for m in cm.ENDPOINT_IDS
    }


def _all(lane_map):
    return {m: lane_map for m in cm.ENDPOINT_IDS}


def _load_plan(run_root, name):
    with open(os.path.join(run_root, "plans", name), "rb") as handle:
        return json.loads(handle.read())


def _cold(run_root, *, rf_profile=None, paths):
    coordinator = _Coordinator()
    kwargs = {} if rf_profile is None else {"rf_profile": rf_profile}
    summary = cm._run_readiness_cold_calibration(
        coordinator, _resolved(_all(COAX_LANE_MAP)), None, run_root,
        present=list(cm.ENDPOINT_IDS), paths=paths, channel_by_role=CHANNEL_BY_ROLE,
        mark=lambda name: None, emit=lambda event, **fields: None, **kwargs)
    return coordinator, summary


def test_ota_cold_calibration_maps_cfo_three_and_gain_six_paths_to_lane0():
    from vdeter.b210_system.rf_profiles import OTA_PROFILE

    with tempfile.TemporaryDirectory() as tmp:
        coordinator, summary = _cold(tmp, rf_profile=OTA_PROFILE, paths=OTA_SIX_PATHS)
        assert [c[0] for c in coordinator.calls] == ["start_cfo", "acquire_host_time",
                                                     "calibrate_rf"]
        cfo = _load_plan(tmp, "cfo_plan.json")
        # CFO는 여섯 방향으로 늘리지 않고 대표 3경로만, lane0으로.
        assert _path_tuples(cfo["paths"]) == OTA_CFO_PATHS
        assert coordinator.calls[0][1]["ROC"]["path_ids"] == ["C1", "C3", "C5"]
        # 스케줄은 그대로: 10 burst, 6.8 s 간격, 경로 75 s 간격. probe gain은 OTA 기본값
        # TX 40 / RX 60 dB(실장비 후보 A 성공값)이다.
        assert cfo["probe_tx_gain_db"] == 40 and cfo["probe_rx_gain_db"] == 60
        starts = [p["scheduled_host_raw_ns"][0] for p in cfo["paths"]]
        assert [b - a for a, b in zip(starts, starts[1:])] == [75_000_000_000] * 2
        assert all(len(p["scheduled_host_raw_ns"]) == 10 for p in cfo["paths"])
        assert all(b - a == 6_800_000_000 for p in cfo["paths"]
                   for a, b in zip(p["scheduled_host_raw_ns"], p["scheduled_host_raw_ns"][1:]))
        gain = _load_plan(tmp, "gain_plan.json")
        assert _path_tuples(gain["paths"]) == OTA_SIX_PATHS
        assert _path_tuples(gain["revalidation_paths"]) == OTA_SIX_PATHS
        # gain 창·train 길이는 기존 schedule 그대로 (MASS-B TX만 240 ms 간격).
        train = {p["path_id"]: len(p["scheduled_host_raw_ns"]) for p in gain["paths"]}
        assert train == {"C1": 501, "C2": 501, "C3": 501, "C4": 313, "C5": 501, "C6": 313}
        assert all(len(p["scheduled_host_raw_ns"]) == 103 for p in gain["revalidation_paths"])
        # OTA plan artifact 최상위 메타데이터.
        for plan in (cfo, gain):
            assert {k: plan[k] for k in META_KEYS} == OTA_META
        # 명령 body는 그대로 (C1..C6 ID).
        assert coordinator.calls[2][1]["ROC"]["path_ids"] == ["C1", "C2", "C3", "C4", "C5", "C6"]
        assert not any(k in body for k in META_KEYS
                       for call in coordinator.calls for body in call[1].values())
        # gain artifact·결과에 profile 메타데이터, lane_candidates 형태는 그대로.
        with open(os.path.join(tmp, "evidence", "gain_artifact.json"), "rb") as handle:
            artifact = json.loads(handle.read())
        assert {k: artifact[k] for k in META_KEYS} == OTA_META
        assert artifact["lane_candidates"] == {"MASS-A": {"0": 66}, "MASS-B": {"0": 63},
                                               "ROC": {"0": 72}}
        assert {k: summary[k] for k in META_KEYS} == OTA_META
        with open(os.path.join(tmp, "evidence", "gain_artifact_input.json"), "rb") as handle:
            assert set(json.loads(handle.read())) == {"endpoint_common_rx_gain_db",
                                                      "source_gain_artifact_sha256"}


def test_coax_cold_calibration_plans_carry_no_ota_metadata():
    with tempfile.TemporaryDirectory() as tmp:
        _coordinator, summary = _cold(tmp, paths=COAX_SIX_PATHS)
        cfo = _load_plan(tmp, "cfo_plan.json")
        gain = _load_plan(tmp, "gain_plan.json")
        assert _path_tuples(cfo["paths"]) == COAX_CFO_PATHS
        assert _path_tuples(gain["paths"]) == COAX_SIX_PATHS
        assert set(cfo) == {"probe_vector_sha256", "probe_tx_gain_db", "probe_rx_gain_db",
                            "paths"}
        assert set(gain) == {"paths", "revalidation_paths"}
        with open(os.path.join(tmp, "evidence", "gain_artifact.json"), "rb") as handle:
            artifact = json.loads(handle.read())
        assert not any(k in artifact for k in META_KEYS)
        assert not any(k in summary for k in META_KEYS)


@pytest.fixture()
def session_seams(monkeypatch):
    """`run_mass_roc_session`을 RF-off로 돌리는 seam. bring-up 호출을 기록한다."""
    record = {"p0": 0}

    def fake_p0(coordinator, resolved, plan, run_root):
        record["p0"] += 1

    class _Trace:
        def emit(self, event, **fields):
            pass

        def close(self):
            pass

    monkeypatch.setattr(cm, "run_p0_prepare_configure_arm", fake_p0)
    monkeypatch.setattr(cm, "_open_session_trace", lambda run_root, run_id: _Trace())
    monkeypatch.setattr(cm, "_worker_process_count", lambda: 0)
    monkeypatch.setattr(cm, "_rediscover_b210", lambda serials: {})
    monkeypatch.setattr(cm, "_live_b210_speed_map", lambda: {})
    monkeypatch.setattr(cm.subprocess, "run",
                        lambda *a, **k: SimpleNamespace(stdout="throttled=0x0"))
    return record


def _session(run_root, lane_maps, coordinator, *, readiness_seed=False):
    return cm.run_mass_roc_session(
        coordinator, _resolved(lane_maps), None, run_root, run_id="run-ota-test",
        metadata={}, configs_dir=run_root, gain_artifact_path=None, test_plan_sha=None,
        processes=None, readiness_cold=False, readiness_seed=readiness_seed)


@pytest.mark.parametrize("lane_map,expected,meta", [
    (OTA_LANE_MAP, OTA_SIX_PATHS, OTA_META),
    (COAX_LANE_MAP, COAX_SIX_PATHS, None),
])
def test_session_rf_time_plan_maps_six_paths_keeping_order_and_spacing(
        session_seams, lane_map, expected, meta):
    with tempfile.TemporaryDirectory() as tmp:
        coordinator = _Coordinator(abort_on="validate_rf_time")
        with pytest.raises(RuntimeError):
            _session(tmp, _all(lane_map), coordinator)
        plan = _load_plan(tmp, "rf_time_plan.json")
        assert plan["phase"] == "PRE_CORRECTION"
        assert _path_tuples(plan["paths"]) == expected
        starts = [p["scheduled_host_raw_ns"][0] for p in plan["paths"]]
        assert [b - a for a, b in zip(starts, starts[1:])] == [75_000_000_000] * 5
        assert all(len(p["scheduled_host_raw_ns"]) == 10 for p in plan["paths"])
        assert all(b - a == 6_800_000_000 for p in plan["paths"]
                   for a, b in zip(p["scheduled_host_raw_ns"], p["scheduled_host_raw_ns"][1:]))
        if meta is None:
            assert set(plan) == {"phase", "paths"}
        else:
            assert {k: plan[k] for k in META_KEYS} == meta
        body = coordinator.calls[-1][1]["ROC"]
        assert body["path_ids"] == ["C1", "C2", "C3", "C4", "C5", "C6"]
        assert not any(k in body for k in META_KEYS)


def test_session_rejects_mixed_profiles_before_any_barrier(session_seams):
    lane_maps = _all(OTA_LANE_MAP)
    lane_maps["MASS-B"] = COAX_LANE_MAP
    with tempfile.TemporaryDirectory() as tmp:
        coordinator = _Coordinator()
        with pytest.raises(RuntimeError, match="RF 운용 프로필"):
            _session(tmp, lane_maps, coordinator)
    assert coordinator.calls == []
    assert session_seams["p0"] == 0


#: argparse의 phase 선택지 중 OTA를 허용하는 두 session phase 이외 전부.
def _seed_session(run_root, coordinator, gain_input):
    """OTA seed phase 세션 — gain input 파일을 쓰고 run_mass_roc_session을 readiness_seed로 돌린다."""
    import json as _json
    path = os.path.join(run_root, "gain_artifact_input.json")
    with open(path, "w", encoding="utf-8") as handle:
        _json.dump(gain_input, handle)
    source = gain_input["source_gain_artifact_sha256"]
    resolved = _resolved(_all(OTA_LANE_MAP))
    for item in resolved.values():
        item.source_gain_artifact_sha256 = source
        item.resolved_sha256 = "ee" * 32
    return cm.run_mass_roc_session(
        coordinator, resolved, None, run_root, run_id="run-ota-test",
        metadata={}, configs_dir=run_root, gain_artifact_path=path, test_plan_sha=None,
        processes=None, readiness_cold=False, readiness_seed=True)


def test_session_ota_seed_phase_refuses_a_profile_seed_input_before_any_barrier(
        session_seams, tmp_path):
    """OTA seed phase는 운영자 preset(OPERATOR_PRESET) 전용이다 — host profile seed
    입력은 barrier 하나도 보내기 전에 거부된다 (bring-up 1회 뒤, CFO 전)."""
    from vdeter.b210_system import host_profiles
    coordinator = _Coordinator()
    hub = host_profiles.PI_POWERED_HUB_PROFILE
    seed_input = {"endpoint_common_rx_gain_db": {"MASS-A": 69, "MASS-B": 69, "ROC": 69},
                  "source_gain_artifact_sha256": host_profiles.rx_gain_seed_document_sha256(hub),
                  "gain_source_policy": "PROFILE_SEED",
                  "gain_seed_document": host_profiles.rx_gain_seed_document(hub)}
    with pytest.raises(RuntimeError, match="session FAIL"):
        _seed_session(str(tmp_path), coordinator, seed_input)
    assert coordinator.calls == []
    assert session_seams["p0"] == 1
    result = json.loads(open(os.path.join(str(tmp_path), "evidence", "operational_service",
                                          "session_result.json"), encoding="utf-8").read())
    assert result["status"] == "FAIL"
    assert "OPERATOR_PRESET" in result["error"] and "profile seed is coax-only" in result["error"]


def test_session_ota_seed_phase_runs_the_preset_cfo_with_profile_probe_gain(
        session_seams, tmp_path):
    from vdeter.b210_system import rf_profiles
    coordinator = _Coordinator(abort_on="start_cfo")
    preset_input = {
        "endpoint_common_rx_gain_db": {"MASS-A": 45, "MASS-B": 41, "ROC": 45},
        "source_gain_artifact_sha256":
            rf_profiles.rx_gain_operator_preset_document_sha256(rf_profiles.OTA_PROFILE),
        "gain_source_policy": "OPERATOR_PRESET",
        "gain_seed_document": rf_profiles.rx_gain_operator_preset_document(rf_profiles.OTA_PROFILE)}
    with pytest.raises(RuntimeError):
        _seed_session(str(tmp_path), coordinator, preset_input)
    assert [c[0] for c in coordinator.calls] == ["start_cfo"]
    plan = _load_plan(str(tmp_path), "cfo_plan.json")
    assert (plan["probe_tx_gain_db"], plan["probe_rx_gain_db"]) == (40, 60)
    assert plan["rf_profile_id"] == "OTA_SINGLE_TX_RX_V1"
    assert all(p["tx_lane_index"] == 0 and p["rx_lane_index"] == 0 for p in plan["paths"])


UNSUPPORTED_OTA_PHASES = ("p0", "hold", "p1", "p2", "gaincal", "rr-p0", "rr-p1",
                          "rr-p2-17", "rr-p2-19", "rr-p3-fault",
                          "rr-p3-soak-17", "rr-p3-soak-19")


class _SpawnReached(Exception):
    pass


@pytest.fixture()
def main_seams(monkeypatch):
    """`main`의 config 읽기까지만 실제로 돌리고 process spawn·장치 open을 센다."""
    counts = {"spawn": 0, "popen": 0, "lane_maps": None}

    def fake_load_group(run_id, configs_dir, gain_artifact_path):
        return _resolved(counts["lane_maps"]), SimpleNamespace(resolved_sha256="0" * 64)

    def fake_spawn(*args, **kwargs):
        counts["spawn"] += 1
        raise _SpawnReached()

    def fake_popen(*args, **kwargs):
        counts["popen"] += 1
        raise AssertionError("Popen must not be reached")

    monkeypatch.setattr(cm, "load_group", fake_load_group)
    monkeypatch.setattr(cm, "spawn_and_connect", fake_spawn)
    monkeypatch.setattr(cm.subprocess, "Popen", fake_popen)
    monkeypatch.setattr(cm, "validate_rr_binding", lambda arguments, metadata: None)
    monkeypatch.setattr(cm, "_load_run_metadata", lambda configs_dir, gain=None: {})
    return counts


def _main(tmp, phase, extra=()):
    argv = ["--run-id", "r", "--phase", phase, "--run-root", str(tmp), "--configs-dir", str(tmp)]
    if phase in ("mass-roc-session", "mass-roc-session-seed"):
        argv += ["--gain-artifact", os.path.join(str(tmp), "gain.json")]
    return cm.main(argv + list(extra))


@pytest.mark.parametrize("phase", UNSUPPORTED_OTA_PHASES)
def test_main_rejects_ota_with_unsupported_phase_before_spawn(main_seams, tmp_path, phase):
    main_seams["lane_maps"] = _all(OTA_LANE_MAP)
    with pytest.raises(SystemExit) as caught:
        _main(tmp_path, phase)
    assert "OTA" in str(caught.value.code)
    assert main_seams["spawn"] == 0 and main_seams["popen"] == 0


@pytest.mark.parametrize("phase", ("mass-roc-session", "mass-roc-session-cold", "rr-p1"))
def test_main_rejects_mixed_profiles_before_spawn(main_seams, tmp_path, phase):
    lane_maps = _all(COAX_LANE_MAP)
    lane_maps["ROC"] = OTA_LANE_MAP
    main_seams["lane_maps"] = lane_maps
    with pytest.raises(SystemExit) as caught:
        _main(tmp_path, phase)
    assert "RF 운용 프로필" in str(caught.value.code)
    assert main_seams["spawn"] == 0 and main_seams["popen"] == 0


@pytest.mark.parametrize("lane_map,phase", [
    (OTA_LANE_MAP, "mass-roc-session"), (OTA_LANE_MAP, "mass-roc-session-cold"),
    (OTA_LANE_MAP, "mass-roc-session-seed"),   # OTA 운영자 preset 재검증 phase
    (COAX_LANE_MAP, "rr-p1"), (COAX_LANE_MAP, "p0"), (COAX_LANE_MAP, "mass-roc-session"),
    (COAX_LANE_MAP, "mass-roc-session-seed"),
])
def test_main_admits_supported_combinations_up_to_spawn(main_seams, tmp_path, lane_map, phase):
    main_seams["lane_maps"] = _all(lane_map)
    with pytest.raises(_SpawnReached):
        _main(tmp_path, phase)
    assert main_seams["spawn"] == 1


# ============================== PiOperations ======================================


class _Worker:
    """활성 lane 밖 호출을 거부하는 fake worker. 호출을 순서대로 기록한다."""

    def __init__(self, active_lanes):
        self.active_lanes = tuple(active_lanes)
        self.calls = []

    def _lane(self, lane):
        if lane not in self.active_lanes:
            raise AssertionError(f"inactive lane {lane} used (active={self.active_lanes})")

    def set_tx_mute(self, lane, muted):
        self._lane(lane)
        self.calls.append(("mute", lane, muted))

    def set_tx_gain(self, lane, gain):
        self._lane(lane)
        self.calls.append(("tx_gain", lane, gain))
        return gain

    def set_rx_gain(self, lane, gain):
        self._lane(lane)
        self.calls.append(("rx_gain", lane, gain))
        return gain

    def submit_tx_group(self, children):
        for lane, _burst, when in children:
            self._lane(lane)
            self.calls.append(("tx", lane, when))

    def retune_tx_lo(self, frequency, when):
        self.calls.append(("retune", frequency))

    def hardware_time_ns(self):
        return 0

    def poll_async(self):
        return []


_ACTIVE = {COAX_LANE_MAP: (0, 1), OTA_LANE_MAP: (0,)}


def _ops(tmp, endpoint_id, lane_map):
    worker = _Worker(_ACTIVE[lane_map])
    radio = SimpleNamespace(lease=SimpleNamespace(worker=worker,
                                                  gain_db=(0,) * len(_ACTIVE[lane_map])))
    endpoint = SimpleNamespace(
        dependencies=SimpleNamespace(radio=radio),
        b210_graph={"rf_a_stack": "RF-A-STACK",
                    "rf_b_stack": None if lane_map == OTA_LANE_MAP else "RF-B-STACK"})
    resolved = SimpleNamespace(
        lane_map_profile=lane_map, run_mode="GAIN_CALIBRATION",
        endpoint_common_rx_gain_db=None, upper_rf_tune_hz=2_451_837_500,
        lower_rf_tune_hz=2_447_237_500)
    ops = PiOperations(endpoint=endpoint, resolved=resolved, run_root=tmp,
                       endpoint_id=endpoint_id)
    ops._plan_times_to_hardware = (
        lambda worker, entry, phase="PRE_CORRECTION": (10_000_000_000, 20_000_000_000))
    ops._wait_until_hardware = lambda worker, hardware_ns: None
    ops._wait_host_until = lambda host_raw_ns, stop_event=None: None
    return ops, worker


def _write_plan(tmp, name, payload):
    os.makedirs(os.path.join(tmp, "plans"), exist_ok=True)
    data = json.dumps(payload, sort_keys=True).encode()
    with open(os.path.join(tmp, "plans", name), "wb") as handle:
        handle.write(data)
    return hashlib.sha256(data).hexdigest()


def _entry(path, **extra):
    path_id, tx_ep, rx_ep, tx_lane, rx_lane = path
    return {"path_id": path_id, "tx_endpoint_id": tx_ep, "rx_endpoint_id": rx_ep,
            "tx_lane_index": tx_lane, "rx_lane_index": rx_lane,
            "scheduled_host_raw_ns": [1, 2], **extra}


def _cfo_plan(paths, meta):
    return {"probe_vector_sha256": "ab" * 32, "probe_tx_gain_db": 40,
            "probe_rx_gain_db": 40, "paths": [_entry(p) for p in paths], **meta}


@pytest.fixture()
def cfo_seams(monkeypatch):
    measured = []

    def fake_measure(worker, entry, on_burst=None, **kwargs):
        # production이 넘기는 최종 합격 상한(프로필 값)을 그대로 기록한다.
        measured.append((entry.path_id, entry.rx_lane_index, kwargs.get("accept_bound_hz")))
        return {"path_id": entry.path_id, "passed": True}

    monkeypatch.setattr(pi_runtime, "measure_cfo_path_rx", fake_measure)
    monkeypatch.setattr(pi_runtime, "transmit_cfo_probe",
                        lambda worker, lane, when: worker.submit_tx_group(((lane, b"", when),)))
    return measured


def test_ota_cfo_transmits_on_lane0_without_opposite_lane_mute(cfo_seams):
    with tempfile.TemporaryDirectory() as tmp:
        ops, worker = _ops(tmp, "MASS-A", OTA_LANE_MAP)
        sha = _write_plan(tmp, "cfo_plan.json", _cfo_plan(OTA_CFO_PATHS, OTA_META))
        assert ops.run_cfo({"cfo_plan_sha256": sha}) is True
        assert not any(c[0] == "mute" for c in worker.calls)
        # MASS-A: C1 RX(lane0) → C5 TX(lane0, MASS↔MASS LO retune·복원 유지). 무선은 상한 3000.
        assert cfo_seams == [("C1", 0, 3000.0)]
        (rx_record,) = [e for e in ops.evidence if e["kind"] == "cfo_rx"]
        assert (rx_record["rf_profile_id"], rx_record["cfo_accept_bound_hz"]) == (OTA_LANE_MAP, 3000.0)
        assert [c for c in worker.calls if c[0] in ("tx", "retune")] == [
            ("retune", 2_451_837_500), ("tx", 0, 10_000_000_000), ("tx", 0, 20_000_000_000),
            ("retune", 2_447_237_500)]
        # probe gain을 건 뒤 평상시 장치 TX gain(OTA 프로필 값)으로 되돌린다.
        assert [c for c in worker.calls if c[0] == "tx_gain"] == [
            ("tx_gain", 0, 40), ("tx_gain", 0, pi_runtime.OTA_PROFILE.data_tx_gain_db)]


def test_coax_cfo_keeps_opposite_lane_mute_and_restore(cfo_seams):
    with tempfile.TemporaryDirectory() as tmp:
        ops, worker = _ops(tmp, "ROC", COAX_LANE_MAP)
        sha = _write_plan(tmp, "cfo_plan.json", _cfo_plan(COAX_CFO_PATHS, {}))
        assert ops.run_cfo({"cfo_plan_sha256": sha}) is True
        # ROC는 동축 CFO에서 송신만 한다 — 수신 측정 없음.
        assert cfo_seams == []
        mutes = [c for c in worker.calls if c[0] == "mute"]
        # ROC TX: C1(lane0) → lane1 mute/복원, C3(lane1) → lane0 mute/복원.
        assert mutes == [("mute", 1, True), ("mute", 1, False),
                         ("mute", 0, True), ("mute", 0, False)]


def test_coax_cfo_rx_keeps_the_1800_bound(cfo_seams):
    with tempfile.TemporaryDirectory() as tmp:
        ops, _worker = _ops(tmp, "MASS-A", COAX_LANE_MAP)
        sha = _write_plan(tmp, "cfo_plan.json", _cfo_plan(COAX_CFO_PATHS, {}))
        assert ops.run_cfo({"cfo_plan_sha256": sha}) is True
        # 동축 수신 경로(C1 → MASS-A lane0)의 최종 합격 상한은 종전 1800 그대로다.
        assert cfo_seams == [("C1", 0, 1800.0)]
        (rx_record,) = [e for e in ops.evidence if e["kind"] == "cfo_rx"]
        assert (rx_record["rf_profile_id"], rx_record["cfo_accept_bound_hz"]) == (COAX_LANE_MAP, 1800.0)


_CONTAMINATED = {
    "wrong_profile": (OTA_CFO_PATHS, {**OTA_META, "rf_profile_id": COAX_LANE_MAP}),
    "missing_profile": (OTA_CFO_PATHS, {}),
    "wrong_medium": (OTA_CFO_PATHS, {**OTA_META, "medium": "CONDUCTED"}),
    "lane1": ((("C1", "ROC", "MASS-A", 0, 0), ("C3", "ROC", "MASS-B", 1, 0)), OTA_META),
    "node_mismatch": ((("C1", "MASS-B", "MASS-A", 0, 0),), OTA_META),
    "unknown_path": ((("C9", "ROC", "MASS-A", 0, 0),), OTA_META),
}


@pytest.mark.parametrize("kind", sorted(_CONTAMINATED))
def test_ota_cfo_rejects_contaminated_plan_before_any_radio_action(cfo_seams, kind):
    paths, meta = _CONTAMINATED[kind]
    with tempfile.TemporaryDirectory() as tmp:
        ops, worker = _ops(tmp, "ROC", OTA_LANE_MAP)
        sha = _write_plan(tmp, "cfo_plan.json", _cfo_plan(paths, meta))
        assert ops.run_cfo({"cfo_plan_sha256": sha}) is None
        assert worker.calls == [] and cfo_seams == []
        assert ops.evidence[-1]["kind"] == "cfo_plan_rf_profile_mismatch"


# --- gain (§5.2) --------------------------------------------------------------------


def _gain_plan(search, reval, meta):
    return {"paths": [_entry(p) for p in search],
            "revalidation_paths": [_entry(p) for p in reval], **meta}


def _script_gain(ops, candidates):
    """경로별 탐색 후보를 스크립트하고 재검증 gain을 기록한다 (측정 함수 본문은 그대로 둔다)."""
    searched, revalidated = [], []

    def fake_adaptive(worker, stack, lane, path, mode, expected_digest):
        searched.append((path["path_id"], lane, stack))
        return candidates.get(path["path_id"]), False, [{"path": path["path_id"]}]

    def fake_run(worker, stack, lane, entry, steps, mode, expected_digest,
                 judge_from=0, judge_all=False, **_diag_kwargs):
        gain = steps[0]["gain_db"]
        revalidated.append((entry["path_id"], lane, gain))
        return gain, False, [{"applied_db": gain}]

    ops._gain_rx_adaptive = fake_adaptive
    ops._gain_rx_run = fake_run
    return searched, revalidated


ROC_OTA_RX = (("C2", "MASS-A", "ROC", 0, 0), ("C4", "MASS-B", "ROC", 0, 0))
ROC_OTA_TX = (("C1", "ROC", "MASS-A", 0, 0), ("C3", "ROC", "MASS-B", 0, 0))


def _calibrate(tmp, ops, search, reval, meta):
    sha = _write_plan(tmp, "gain_plan.json", _gain_plan(search, reval, meta))
    return ops.run_calibrate({"calibration_mode": "ADAPTIVE_SEARCH_AND_SEAL",
                              "gain_plan_sha256": sha})


@pytest.mark.parametrize("order", ["C2_first", "C4_first"])
def test_ota_gain_common_is_max_of_path_candidates_and_every_path_revalidated(order):
    rx = ROC_OTA_RX if order == "C2_first" else ROC_OTA_RX[::-1]
    search = ROC_OTA_TX + rx
    with tempfile.TemporaryDirectory() as tmp:
        ops, worker = _ops(tmp, "ROC", OTA_LANE_MAP)
        searched, revalidated = _script_gain(ops, {"C2": 24, "C4": 36})
        result = _calibrate(tmp, ops, search, search, OTA_META)
        assert result == {"passed": True, "endpoint_common_rx_gain_db": 36,
                          "lane_candidates": {"0": 36}}
        assert sorted(searched) == [("C2", 0, "RF-A-STACK"), ("C4", 0, "RF-A-STACK")]
        assert sorted(revalidated) == [("C2", 0, 36), ("C4", 0, 36)]
        # 경로별 evidence와 봉인은 그대로 남는다 (탐색 후보 → 공통 gain 재검증 결과).
        searches = {e["path_id"]: e["candidate_db"] for e in ops.evidence
                    if e["kind"] == "gain_search"}
        assert searches == {"C2": 24, "C4": 36}
        assert ops.sealed_rx_gains == {("C2", 0): 36, ("C4", 0): 36}
        assert not any(c[0] == "mute" for c in worker.calls)
        tx_lanes = {c[1] for c in worker.calls if c[0] == "tx"}
        assert tx_lanes == {0}


@pytest.mark.parametrize("seed_previous", [False, True])
def test_ota_gain_missing_path_candidate_fails_and_keeps_tx_obligations(seed_previous):
    search = ROC_OTA_TX + ROC_OTA_RX
    with tempfile.TemporaryDirectory() as tmp:
        ops, worker = _ops(tmp, "ROC", OTA_LANE_MAP)
        if seed_previous:
            # 이전 실행의 봉인값으로 누락 경로를 채우지 않는다.
            ops.sealed_rx_gains[("C2", 0)] = 30
        _searched, revalidated = _script_gain(ops, {"C4": 36})
        result = _calibrate(tmp, ops, search, search, OTA_META)
        assert result["passed"] is False
        assert result["endpoint_common_rx_gain_db"] is None
        assert result["lane_candidates"] == {}
        # C4 하나로 합격하지 않는다 — 공통 gain이 없으니 RX 재검증도 없다.
        assert revalidated == []
        # 다른 endpoint가 기다리는 TX 의무는 탐색·재검증 모두 수행한다 (C1·C3 × 2단계).
        tx_count = sum(1 for c in worker.calls if c[0] == "tx")
        assert tx_count == 2 * 2 * 2


def test_ota_gain_revalidation_failure_on_one_path_fails_the_endpoint():
    search = ROC_OTA_RX
    with tempfile.TemporaryDirectory() as tmp:
        ops, _worker = _ops(tmp, "ROC", OTA_LANE_MAP)
        _script_gain(ops, {"C2": 24, "C4": 36})

        def fake_run(worker, stack, lane, entry, steps, mode, expected_digest,
                     judge_from=0, judge_all=False, **_diag_kwargs):
            gain = steps[0]["gain_db"]
            return (None if entry["path_id"] == "C2" else gain), False, [{"applied_db": gain}]

        ops._gain_rx_run = fake_run
        result = _calibrate(tmp, ops, search, search, OTA_META)
        assert result["passed"] is False and result["endpoint_common_rx_gain_db"] is None


def test_coax_gain_keeps_per_lane_candidates_and_opposite_lane_mute():
    search = (("C1", "ROC", "MASS-A", 0, 0), ("C2", "MASS-A", "ROC", 0, 0),
              ("C4", "MASS-B", "ROC", 0, 1))
    with tempfile.TemporaryDirectory() as tmp:
        ops, worker = _ops(tmp, "ROC", COAX_LANE_MAP)
        searched, revalidated = _script_gain(ops, {"C2": 24, "C4": 36})
        result = _calibrate(tmp, ops, search, search, {})
        assert result == {"passed": True, "endpoint_common_rx_gain_db": 36,
                          "lane_candidates": {"0": 24, "1": 36}}
        assert searched == [("C2", 0, "RF-A-STACK"), ("C4", 1, "RF-B-STACK")]
        assert revalidated == [("C2", 0, 36), ("C4", 1, 36)]
        mutes = [c for c in worker.calls if c[0] == "mute"]
        assert mutes == [("mute", 1, True), ("mute", 1, False)] * 2


@pytest.mark.parametrize("kind", ["wrong_profile", "missing_profile", "lane1_search",
                                  "lane1_reval", "node_mismatch"])
def test_ota_gain_rejects_contaminated_plan(kind):
    search, reval, meta = ROC_OTA_RX, ROC_OTA_RX, OTA_META
    if kind == "wrong_profile":
        meta = {**OTA_META, "path_semantics": "PHYSICAL_CABLE"}
    elif kind == "missing_profile":
        meta = {}
    elif kind == "lane1_search":
        search = (("C2", "MASS-A", "ROC", 0, 0), ("C4", "MASS-B", "ROC", 0, 1))
    elif kind == "lane1_reval":
        reval = (("C2", "MASS-A", "ROC", 0, 0), ("C4", "MASS-B", "ROC", 1, 0))
    else:
        search = (("C2", "MASS-B", "ROC", 0, 0),)
    with tempfile.TemporaryDirectory() as tmp:
        ops, worker = _ops(tmp, "ROC", OTA_LANE_MAP)
        searched, revalidated = _script_gain(ops, {"C2": 24, "C4": 36})
        result = _calibrate(tmp, ops, search, reval, meta)
        assert result == {"passed": False, "endpoint_common_rx_gain_db": None,
                          "lane_candidates": {}}
        assert searched == [] and revalidated == [] and worker.calls == []
        assert ops.evidence[-1]["kind"] == "gain_plan_rf_profile_mismatch"


# --- RF-time (§5.3) -----------------------------------------------------------------


def _rf_time_ops(tmp, endpoint_id, lane_map):
    ops, worker = _ops(tmp, endpoint_id, lane_map)
    ops.provisional_fit = object()
    ops._host_raw_to_hardware = lambda host_raw_ns, phase: int(host_raw_ns)
    measured = []

    def fake_measure(entry, times, phase, expected_digest, body):
        measured.append((entry["path_id"], entry["rx_lane_index"]))
        return {"path_id": entry["path_id"], "outcome": "PASS"}

    ops._measure_rf_time_path = fake_measure
    return ops, worker, measured


def _rf_time_plan(paths, meta):
    return {"phase": "PRE_CORRECTION",
            "paths": [_entry(p, scheduled_host_raw_ns=[10_000_000_000, 20_000_000_000])
                      for p in paths], **meta}


def test_ota_rf_time_accepts_lane0_plan_and_rejects_contamination():
    with tempfile.TemporaryDirectory() as tmp:
        ops, worker, measured = _rf_time_ops(tmp, "MASS-B", OTA_LANE_MAP)
        sha = _write_plan(tmp, "rf_time_plan.json", _rf_time_plan(OTA_SIX_PATHS, OTA_META))
        body = {"rf_time_plan_sha256": sha, "validation_phase": "PRE_CORRECTION"}
        summaries = ops.validate_rf_time(body)
        assert [s["path_id"] for s in summaries] == ["C3", "C5"]
        assert measured == [("C3", 0), ("C5", 0)]
        assert {c[1] for c in worker.calls if c[0] == "tx"} == {0}

        for paths, meta in (
            (OTA_SIX_PATHS, {}),
            (OTA_SIX_PATHS, {**OTA_META, "rf_profile_id": COAX_LANE_MAP}),
            (COAX_SIX_PATHS, OTA_META),
            ((("C4", "MASS-A", "ROC", 0, 0),), OTA_META),
        ):
            ops2, worker2, measured2 = _rf_time_ops(tmp, "MASS-B", OTA_LANE_MAP)
            sha = _write_plan(tmp, "rf_time_plan.json", _rf_time_plan(paths, meta))
            assert ops2.validate_rf_time(
                {"rf_time_plan_sha256": sha, "validation_phase": "PRE_CORRECTION"}) is None
            assert worker2.calls == [] and measured2 == []
            assert ops2.evidence[-1]["kind"] == "rf_time_plan_rf_profile_mismatch"


def test_coax_rf_time_plan_needs_no_profile_fields():
    with tempfile.TemporaryDirectory() as tmp:
        ops, _worker, measured = _rf_time_ops(tmp, "ROC", COAX_LANE_MAP)
        sha = _write_plan(tmp, "rf_time_plan.json", _rf_time_plan(COAX_SIX_PATHS, {}))
        summaries = ops.validate_rf_time(
            {"rf_time_plan_sha256": sha, "validation_phase": "PRE_CORRECTION"})
        assert [s["path_id"] for s in summaries] == ["C2", "C4"]
        assert measured == [("C2", 0), ("C4", 1)]


# ============================== --cfo-only / OTA CFO 후보 ==========================


@pytest.mark.parametrize("extra,lane_map,message", [
    (("--ota-cfo-candidate", "A"), OTA_LANE_MAP, "--cfo-only와 함께"),
    (("--cfo-only", "--ota-cfo-candidate", "A"), COAX_LANE_MAP, "무선(OTA) 프로필에서만"),
])
def test_main_rejects_invalid_cfo_trial_arguments_before_spawn(main_seams, tmp_path, extra,
                                                              lane_map, message):
    main_seams["lane_maps"] = _all(lane_map)
    with pytest.raises(SystemExit) as caught:
        _main(tmp_path, "mass-roc-session-cold", extra)
    assert message in str(caught.value.code)
    assert main_seams["spawn"] == 0 and main_seams["popen"] == 0


def test_main_rejects_cfo_only_outside_cold_session(main_seams, tmp_path):
    main_seams["lane_maps"] = _all(OTA_LANE_MAP)
    with pytest.raises(SystemExit) as caught:
        _main(tmp_path, "mass-roc-session", ("--cfo-only",))
    assert "mass-roc-session-cold에서만" in str(caught.value.code)
    assert main_seams["spawn"] == 0


@pytest.mark.parametrize("extra", [("--cfo-only",), ("--cfo-only", "--ota-cfo-candidate", "B")])
def test_main_admits_ota_cfo_only_up_to_spawn(main_seams, tmp_path, extra):
    main_seams["lane_maps"] = _all(OTA_LANE_MAP)
    with pytest.raises(_SpawnReached):
        _main(tmp_path, "mass-roc-session-cold", extra)
    assert main_seams["spawn"] == 1



# ============================================================ gain step RMS 허용 범위 — 프로필별 분리
# 실장비 `case-66`: 여섯 경로 개별 탐색은 통과했으나 MASS-A의
# 두 수신 경로(C1 ROC→MASS-A, C6 MASS-B→MASS-A) 세기 차 약 21 dB가 동축 허용 폭 20 dB보다
# 넓어 공통 gain 57 dB 재검증에서 C1이 상한(-12)을 넘었다(RMS -9.2). 여기서는 판정식·peak·
# clipping·복조·digest 검사를 그대로 둔 채 RMS 하한만 프로필별로 갈라진 것을 실제
# `_gain_rx_run` 판정 경로(합성 IQ)로 확인한다.

import dataclasses

import numpy

from vdeter.b210_system.rf_profiles import COAX_PROFILE, OTA_PROFILE

COAX_WINDOW = (-32.0, -12.0)
OTA_WINDOW_A = (-37.0, -12.0)
OTA_WINDOW_B = (-42.0, -12.0)
_CHANNEL = "VDETER_UPPER_100_TEST"
_EXPECTED_DIGEST = hw_operations.link11_calibration_packet_sha256()
_SLOT_NS = hw_operations.SLOT_SAMPLES * 1_000_000_000 // hw_operations.DEVICE_RATE
_SPACING_NS = 2 * _SLOT_NS
_T0 = 10_000_000_000
_PAD_SAMPLES = 6_144
_PAD_NS = _PAD_SAMPLES * 1_000_000_000 // hw_operations.DEVICE_RATE


def _metrics(rms, peak=None, clipping=0):
    return {"rms_dbfs": rms, "peak_dbfs": rms if peak is None else peak,
            "clipping_samples": clipping, "sample_count": hw_operations.SLOT_SAMPLES}


def test_gain_step_default_window_is_the_coax_contract_with_inclusive_bounds():
    assert hw_operations.DEFAULT_GAIN_STEP_RMS_WINDOW_DBFS == COAX_WINDOW
    assert COAX_PROFILE.gain_step_rms_window_dbfs == COAX_WINDOW
    # 인자 없이 부르는 기존 호출 호환: 종전 -32..-12 판정 그대로(양끝 포함).
    for rms, expected in ((-32.0, True), (-12.0, True), (-20.0, True),
                          (-32.01, False), (-11.99, False), (-37.0, False),
                          (-42.0, False), (-3.0, False)):
        assert hw_operations.gain_step_acceptable(_metrics(rms)) is expected, rms
        assert hw_operations.gain_step_acceptable(_metrics(rms), COAX_WINDOW) is expected, rms


@pytest.mark.parametrize("window, inside, outside", [
    (OTA_WINDOW_A, (-37.0, -36.9, -12.0, -20.0), (-37.01, -42.0, -11.99, -9.2)),
    (OTA_WINDOW_B, (-42.0, -41.9, -37.0, -12.0), (-42.01, -47.0, -11.99)),
])
def test_gain_step_profile_windows_move_only_the_lower_bound(window, inside, outside):
    # 후보 A(-37)는 실장비 `case-67`의 C6 재검증(-37.6)에서 실패해
    # 프로필 값은 후보 B(-42)다. 두 후보 모두 같은 판정 경로를 지난다.
    assert OTA_PROFILE.gain_step_rms_window_dbfs == OTA_WINDOW_B
    for rms in inside:
        assert hw_operations.gain_step_acceptable(_metrics(rms), window) is True, rms
    for rms in outside:
        assert hw_operations.gain_step_acceptable(_metrics(rms), window) is False, rms


@pytest.mark.parametrize("window", [COAX_WINDOW, OTA_WINDOW_A, OTA_WINDOW_B])
def test_gain_step_peak_or_clipping_rejects_inside_every_window(window):
    assert hw_operations.gain_step_acceptable(_metrics(-20.0, peak=-3.0), window) is True
    assert hw_operations.gain_step_acceptable(_metrics(-20.0, peak=-2.9), window) is False
    assert hw_operations.gain_step_acceptable(_metrics(-20.0, clipping=1), window) is False
    assert hw_operations.gain_step_acceptable(_metrics(-36.0, peak=-1.0), window) is False


def test_profiles_keep_cfo_probe_and_data_tx_gain_while_rms_window_differs():
    assert (COAX_PROFILE.cfo_probe_gain_db, COAX_PROFILE.data_tx_gain_db) == ((40, 40), 0)
    assert (OTA_PROFILE.cfo_probe_gain_db, OTA_PROFILE.data_tx_gain_db) == ((40, 60), 40)
    assert COAX_PROFILE.gain_step_rms_window_dbfs[1] == OTA_PROFILE.gain_step_rms_window_dbfs[1] == -12.0
    assert COAX_PROFILE.gain_step_rms_window_dbfs[0] == -32.0
    assert OTA_PROFILE.gain_step_rms_window_dbfs[0] == -42.0


# --- 실제 _gain_rx_run 판정 경로 (캡처만 합성 IQ로 대체) ---------------------------------

def _two_slots(worker=None, entry=None, phase="PRE_CORRECTION"):
    return (_T0, _T0 + _SPACING_NS)


def _slot_starts(total_samples):
    starts = []
    for k in range(2):
        delta_ns = _PAD_NS + k * _SPACING_NS
        starts.append(int((delta_ns * hw_operations.DEVICE_RATE + 500_000_000) // 1_000_000_000))
    return starts


def _synthetic_capture(monkeypatch, ops, rms_for, *, spike_for=None, clip_for=None):
    """`capture_step_window`를 (경로, gain)→RMS 모델의 상수 진폭 IQ로 바꾼다.

    경로는 `_gain_rx_run` 진입 시 기록하고 gain은 직전 `set_rx_gain` 호출에서 읽는다
    (둘 다 캡처 스레드와 같은 순서). metric 계산·판정·복조 호출 순서는 production 그대로다."""

    current = {"path_id": None}
    calls = []
    original = ops._gain_rx_run

    def tracking(worker, stack, lane, path, steps, mode, digest, **kw):
        current["path_id"] = path["path_id"]
        return original(worker, stack, lane, path, steps, mode, digest, **kw)

    def fake_capture(worker, lane, start_ns, total_samples):
        gain = next(c[2] for c in reversed(worker.calls) if c[0] == "rx_gain")
        rms = rms_for(current["path_id"], gain)
        calls.append((current["path_id"], gain, rms))
        samples = numpy.full(int(total_samples), 10 ** (rms / 20.0), dtype=numpy.complex64)
        for start in _slot_starts(total_samples):
            if spike_for is not None and spike_for(current["path_id"], gain):
                samples[start + 100] = 0.9          # peak -0.9 dBFS, RMS 거의 불변
            if clip_for is not None and clip_for(current["path_id"], gain):
                samples[start + 200] = 1.0          # clipping sample 1
        return samples.tobytes(), int(start_ns)

    ops._gain_rx_run = tracking
    ops._plan_times_to_hardware = _two_slots
    monkeypatch.setattr(hw_operations, "capture_step_window", fake_capture)
    return calls


def _recording_decode(ops, *, fail_below_rms=None):
    """복조는 metric 통과 슬롯에만 호출된다. 호출 인자(기대 digest 포함)와 슬롯 RMS를 남긴다."""

    log = []

    def fake_decode(stack, slot, first_ns, entry, ordinal, digest, phase):
        metrics = hw_operations.measure_gain_step_metrics(slot)
        log.append((entry["path_id"], ordinal, round(metrics["rms_dbfs"], 1), digest, phase))
        if fail_below_rms is not None and metrics["rms_dbfs"] < fail_below_rms:
            return None
        return {"ordinal": ordinal}

    ops._decode_calibration_slot = fake_decode
    return log


def _judge(ops, path_id, gains, **kw):
    path = {"path_id": path_id, "channel": _CHANNEL}
    steps = [{"gain_db": g, "scheduled_host_raw_ns": [1, 2]} for g in gains]
    return ops._gain_rx_run(ops.radio.lease.worker, "RF-A-STACK", 0, path, steps,
                            "SEARCH_AND_SEAL", _EXPECTED_DIGEST, **kw)


def _profile_ops(monkeypatch, tmp, lane_map, *, window=None):
    ops, worker = _ops(tmp, "MASS-A", lane_map)
    ops.radio = ops.endpoint.dependencies.radio
    if window is not None:
        base = OTA_PROFILE if lane_map == OTA_LANE_MAP else COAX_PROFILE
        swapped = dataclasses.replace(base, gain_step_rms_window_dbfs=window)
        if base is OTA_PROFILE:
            monkeypatch.setattr(pi_runtime, "OTA_PROFILE", swapped)
        ops._rf_profile = lambda: swapped
    return ops, worker


@pytest.mark.parametrize("rms, accepted, metrics_fail", [
    (-34.0, 0, 2), (-32.1, 0, 2), (-31.9, 2, 0), (-20.0, 2, 0), (-12.1, 2, 0), (-11.9, 0, 2),
])
def test_coax_judging_keeps_the_minus32_to_minus12_window(monkeypatch, rms, accepted, metrics_fail):
    with tempfile.TemporaryDirectory() as tmp:
        ops, _worker = _profile_ops(monkeypatch, tmp, COAX_LANE_MAP)
        _synthetic_capture(monkeypatch, ops, lambda path_id, gain: rms)
        decode_log = _recording_decode(ops)
        candidate, overload, steps = _judge(ops, "C1", [30])
        assert overload is False
        assert (steps[0]["accepted"], steps[0]["metrics_fail"]) == (accepted, metrics_fail)
        assert candidate == (30 if accepted == 2 else None)
        # metric이 떨어진 슬롯은 복조에 가지 않고, 통과한 슬롯만 기대 digest로 복조한다.
        assert len(decode_log) == accepted
        assert all(item[3] == _EXPECTED_DIGEST for item in decode_log)
        assert (steps[0]["rf_profile_id"], tuple(steps[0]["rms_window_dbfs"])) == (COAX_LANE_MAP, COAX_WINDOW)


@pytest.mark.parametrize("rms, accepted, metrics_fail", [
    (-43.0, 0, 2), (-42.1, 0, 2), (-41.9, 2, 0), (-37.6, 2, 0), (-35.0, 2, 0), (-32.5, 2, 0),
    (-12.1, 2, 0), (-11.9, 0, 2), (-9.2, 0, 2),
])
def test_ota_judging_applies_the_profile_window_candidate_b_minus42_to_minus12(
        monkeypatch, rms, accepted, metrics_fail):
    # -37.6은 실장비 C6 재검증 실측값 — 후보 A에서는 실패, 후보 B에서는 통과해야 한다.
    with tempfile.TemporaryDirectory() as tmp:
        ops, _worker = _profile_ops(monkeypatch, tmp, OTA_LANE_MAP)
        _synthetic_capture(monkeypatch, ops, lambda path_id, gain: rms)
        decode_log = _recording_decode(ops)
        candidate, overload, steps = _judge(ops, "C6", [45])
        assert overload is False
        assert (steps[0]["accepted"], steps[0]["metrics_fail"]) == (accepted, metrics_fail)
        assert candidate == (45 if accepted == 2 else None)
        assert len(decode_log) == accepted
        assert (steps[0]["rf_profile_id"], tuple(steps[0]["rms_window_dbfs"])) == (OTA_LANE_MAP, OTA_WINDOW_B)


@pytest.mark.parametrize("rms, accepted", [(-36.9, 2), (-37.1, 0), (-37.6, 0), (-12.0, 2), (-11.9, 0)])
def test_ota_candidate_a_minus37_flows_through_the_same_judging_path(monkeypatch, rms, accepted):
    with tempfile.TemporaryDirectory() as tmp:
        ops, _worker = _profile_ops(monkeypatch, tmp, OTA_LANE_MAP, window=OTA_WINDOW_A)
        _synthetic_capture(monkeypatch, ops, lambda path_id, gain: rms)
        decode_log = _recording_decode(ops)
        candidate, overload, steps = _judge(ops, "C6", [45])
        assert overload is False
        assert steps[0]["accepted"] == accepted and len(decode_log) == accepted
        assert candidate == (45 if accepted == 2 else None)
        assert tuple(steps[0]["rms_window_dbfs"]) == OTA_WINDOW_A


@pytest.mark.parametrize("defect", ["peak", "clipping"])
def test_ota_peak_or_clipping_inside_rms_window_is_overload_without_decode(monkeypatch, defect):
    with tempfile.TemporaryDirectory() as tmp:
        ops, _worker = _profile_ops(monkeypatch, tmp, OTA_LANE_MAP)
        _synthetic_capture(
            monkeypatch, ops, lambda path_id, gain: -20.0,
            spike_for=(lambda p, g: True) if defect == "peak" else None,
            clip_for=(lambda p, g: True) if defect == "clipping" else None,
        )
        decode_log = _recording_decode(ops)
        candidate, overload, steps = _judge(ops, "C1", [36, 48])
        assert candidate is None and overload is True
        assert steps[0]["overload"] is True and steps[0]["accepted"] == 0
        assert len(steps) == 1            # 과부하는 즉시 중단 — 다음 step을 측정하지 않는다
        assert decode_log == []


def test_ota_rms_pass_is_not_success_when_low_level_decode_fails(monkeypatch):
    with tempfile.TemporaryDirectory() as tmp:
        ops, _worker = _profile_ops(monkeypatch, tmp, OTA_LANE_MAP)
        _synthetic_capture(monkeypatch, ops, lambda path_id, gain: -35.0)
        decode_log = _recording_decode(ops, fail_below_rms=-33.0)
        candidate, overload, steps = _judge(ops, "C6", [48])
        assert overload is False and candidate is None
        assert steps[0]["metrics_fail"] == 0 and steps[0]["accepted"] == 0
        # 첫 복조 실패에서 중단한다(통상 판정): 복조 1회, decode_fail 1.
        assert steps[0]["decode_fail"] == 1 and len(decode_log) == 1
        assert decode_log[0][2] == -35.0 and decode_log[0][3] == _EXPECTED_DIGEST


def test_unknown_lane_map_stops_before_capture_instead_of_assuming_ota(monkeypatch):
    with tempfile.TemporaryDirectory() as tmp:
        ops, worker = _profile_ops(monkeypatch, tmp, OTA_LANE_MAP)
        calls = _synthetic_capture(monkeypatch, ops, lambda path_id, gain: -20.0)
        ops.resolved.lane_map_profile = "OTA_SINGLE_TX_RX_V2"
        with pytest.raises(ValueError):
            _judge(ops, "C1", [36])
        assert calls == []
        assert not any(c[0] == "rx_gain" for c in worker.calls)


# --- MASS-A 실측 모델로 탐색→공통 gain→재검증 전체 경로 -----------------------------------

MASS_A_RX = (("C1", "ROC", "MASS-A", 0, 0), ("C6", "MASS-B", "MASS-A", 0, 0))
MASS_A_GAINS = (36, 48, 57)


def _mass_a_rms(path_id, gain):
    """`case-66` MASS-A 실측에 맞춘 선형 모델(기울기 1 dB/dB):
    C1 36 dB → -30.3, C6 48 dB → -34.5, C6 57 dB → -25.5, C1 57 dB → -9.3."""

    return {"C1": -66.3, "C6": -82.5}[path_id] + gain


def _rms_plan(paths, gains):
    search = []
    for path in paths:
        entry = _entry(path, channel=_CHANNEL, warmup_count=0)
        entry["gain_steps"] = [{"gain_db": g, "scheduled_host_raw_ns": [1, 2]} for g in gains]
        search.append(entry)
    reval = [_entry(path, channel=_CHANNEL, warmup_count=0) for path in paths]
    return {"paths": search, "revalidation_paths": reval, **OTA_META}


def _calibrate_mass_a(monkeypatch, tmp, window):
    ops, worker = _profile_ops(monkeypatch, tmp, OTA_LANE_MAP, window=window)
    _synthetic_capture(monkeypatch, ops, _mass_a_rms)
    decode_log = _recording_decode(ops)
    sha = _write_plan(tmp, "gain_plan.json", _rms_plan(MASS_A_RX, MASS_A_GAINS))
    result = ops.run_calibrate({"calibration_mode": "SEARCH_AND_SEAL", "gain_plan_sha256": sha})
    searches = {e["path_id"]: e for e in ops.evidence if e["kind"] == "gain_search"}
    revals = {e["path_id"]: e for e in ops.evidence if e["kind"] == "gain_revalidate"}
    return ops, result, searches, revals, decode_log


def test_mass_a_model_with_coax_window_reproduces_the_c1_upper_bound_failure(monkeypatch):
    with tempfile.TemporaryDirectory() as tmp:
        _ops_, result, searches, revals, _log = _calibrate_mass_a(monkeypatch, tmp, COAX_WINDOW)
        assert {p: e["candidate_db"] for p, e in searches.items()} == {"C1": 36, "C6": 57}
        # 공통 gain 57에서 C1은 -9.3 → 상한 초과. C6 통과가 C1 실패를 가리지 않는다.
        assert revals["C1"]["common_db"] == revals["C6"]["common_db"] == 57
        assert revals["C1"]["passed"] is False and revals["C6"]["passed"] is True
        assert revals["C1"]["steps"][0]["metrics_fail"] == 2
        assert float(revals["C1"]["steps"][0]["metrics_fail_detail"][0]["rms_dbfs"]) == pytest.approx(-9.3, abs=0.1)
        assert result == {"passed": False, "endpoint_common_rx_gain_db": None,
                          "lane_candidates": {"0": 57}}


@pytest.mark.parametrize("window", [OTA_WINDOW_A, OTA_WINDOW_B])
def test_mass_a_model_with_ota_window_passes_common_gain_48_on_both_paths(monkeypatch, window):
    with tempfile.TemporaryDirectory() as tmp:
        ops, result, searches, revals, decode_log = _calibrate_mass_a(monkeypatch, tmp, window)
        # C6는 48 dB(-34.5)에서 첫 통과 → lane 후보 max(36, 48) = 48.
        assert {p: e["candidate_db"] for p, e in searches.items()} == {"C1": 36, "C6": 48}
        assert result == {"passed": True, "endpoint_common_rx_gain_db": 48,
                          "lane_candidates": {"0": 48}}
        assert revals["C1"]["passed"] is True and revals["C6"]["passed"] is True
        assert ops.sealed_rx_gains == {("C1", 0): 48, ("C6", 0): 48}
        # 개별 탐색과 공통 gain 재검증이 같은 프로필·같은 범위로 판정됐다.
        judged = {(s["rf_profile_id"], tuple(s["rms_window_dbfs"]))
                  for e in list(searches.values()) + list(revals.values()) for s in e["steps"]}
        assert judged == {(OTA_LANE_MAP, window)}
        # RMS 통과 슬롯은 모두 기대 digest로 복조를 거쳤다 (탐색 통과 2×2 + 재검증 2×2).
        assert len(decode_log) == 8 and all(item[3] == _EXPECTED_DIGEST for item in decode_log)
        # 상한은 그대로다: 어떤 window에서도 -12 위 슬롯은 수용되지 않았다.
        assert all(item[2] <= -12.0 for item in decode_log)


# --- 판정 slot 요약 계측 (공통 gain 여유 계산용) --------------------------------------------

def test_step_summary_records_judged_slot_rms_peak_clipping_summary(monkeypatch):
    """통과 slot의 RMS·peak는 종전 증거(실패 detail·warm-up 3개)에 남지 않았다. 판정 slot 전체의
    min/median/max·peak max·clipping 합을 step 요약에 남긴다. 판정식·합격 조건은 그대로다."""
    with tempfile.TemporaryDirectory() as tmp:
        _ops, result, searches, revals, _log = _calibrate_mass_a(monkeypatch, tmp, OTA_WINDOW_B)
        assert result["passed"] is True
        c1 = revals["C1"]["steps"][0]["judged_slot_metrics"]
        c6 = revals["C6"]["steps"][0]["judged_slot_metrics"]
        assert c1["count"] == revals["C1"]["steps"][0]["captured"] == 2
        # 모델: C1 = -66.3 + 48 = -18.3, C6 = -82.5 + 48 = -34.5 (slot 간 동일 → min=median=max)
        assert c1["rms_dbfs_min"] == c1["rms_dbfs_median"] == c1["rms_dbfs_max"] == pytest.approx(-18.3, abs=0.1)
        assert c6["rms_dbfs_min"] == c6["rms_dbfs_median"] == c6["rms_dbfs_max"] == pytest.approx(-34.5, abs=0.1)
        assert c1["peak_dbfs_max"] <= -3.0 and c6["peak_dbfs_max"] <= -3.0
        assert c1["clipping_samples_total"] == 0 and c6["clipping_samples_total"] == 0
        # 탐색 step에도 같은 요약이 있다 (실패 step 포함).
        assert all("judged_slot_metrics" in s for e in searches.values() for s in e["steps"] if s["window"])


def test_judged_slot_summary_also_covers_metric_failed_slots(monkeypatch):
    with tempfile.TemporaryDirectory() as tmp:
        _ops, result, _searches, revals, _log = _calibrate_mass_a(monkeypatch, tmp, COAX_WINDOW)
        assert result["passed"] is False
        step = revals["C1"]["steps"][0]
        assert step["metrics_fail"] == 2 and step["accepted"] == 0
        summary = step["judged_slot_metrics"]
        assert summary["count"] == 2
        assert summary["rms_dbfs_max"] == pytest.approx(-9.3, abs=0.1)


# --- RF-time raw artifact는 canonical JSON(float 금지)이다 -----------------------------------
# 실장비 run case-68: `phy_cfo_search_max_hz`를 float로 넣어
# 세 endpoint 모두 `CanonicalJsonError`로 validate_rf_time 핸들러가 예외 → RF-time PRE FAIL.

class _FacadeStub:
    def __init__(self, envelope, profile):
        self.cfo_search_max_hz = envelope
        self.rf_profile_id = profile


class _StackStub:
    def __init__(self, envelope, profile):
        self.facade = _FacadeStub(envelope, profile)


def _walk_no_float(value, path="$"):
    if isinstance(value, float):
        raise AssertionError(f"float at {path}: {value!r}")
    if isinstance(value, dict):
        for k, v in value.items():
            _walk_no_float(v, f"{path}.{k}")
    elif isinstance(value, (list, tuple)):
        for i, v in enumerate(value):
            _walk_no_float(v, f"{path}[{i}]")


def test_phy_cfo_envelope_evidence_value_is_an_integer_or_none():
    from vdeter.b210_system.pi_runtime import _phy_cfo_envelope_of
    value = _phy_cfo_envelope_of(_StackStub(3000.0, OTA_LANE_MAP))
    assert value == 3000 and isinstance(value, int) and not isinstance(value, bool)
    assert _phy_cfo_envelope_of("RF-A-STACK") is None
    assert _phy_cfo_envelope_of(_StackStub(None, None)) is None


def test_rf_time_raw_artifact_encodes_canonically_with_profile_and_envelope():
    from vdeter.b210_system.canonical_json import encode_canonical_json
    from vdeter.b210_system.pi_runtime import build_rf_time_raw_artifact
    artifact = build_rf_time_raw_artifact(
        run_id="run-x", path_id="C1", phase="PRE_CORRECTION", d_values=[1, -2, 3],
        window_start_offsets=[0, 5, 10], window_rms_dbfs=["-30.1", "-30.2", "-30.0"],
        raw_hashes=["ab" * 32] * 3, decode_count=3, stack=_StackStub(3000.0, OTA_LANE_MAP))
    _walk_no_float(artifact)
    encoded = encode_canonical_json(artifact)          # float이 있으면 CanonicalJsonError
    decoded = json.loads(encoded.decode("utf-8"))
    assert decoded["phy_cfo_search_max_hz"] == 3000 and decoded["rf_profile_id"] == OTA_LANE_MAP
    assert decoded["artifact_type"] == "STAGE7_RF_TIME_RAW_V1" and decoded["decode_count"] == 3
    # facade 없는 시험 seam: 둘 다 None이며 여전히 canonical.
    plain = build_rf_time_raw_artifact(
        run_id="run-x", path_id="C1", phase="POST_CORRECTION", d_values=[], window_start_offsets=[],
        window_rms_dbfs=[], raw_hashes=[], decode_count=0, stack="RF-A-STACK")
    assert plain["phy_cfo_search_max_hz"] is None and plain["rf_profile_id"] is None
    encode_canonical_json(plain)


# --- OTA 공통 gain 재검증의 RMS 탈락 slot IQ 제한 보존 (진단 전용) ----------------------------

def _n_slot_times(n):
    return tuple(_T0 + k * _SPACING_NS for k in range(n))


def _reval_only_plan(paths, slots, meta, *, warmup=0):
    reval = [_entry(p, channel=_CHANNEL, warmup_count=warmup,
                    scheduled_host_raw_ns=list(range(1, slots + 1))) for p in paths]
    return {"paths": [], "revalidation_paths": reval, **meta}


def _apply_reverify(monkeypatch, tmp, lane_map, common_db, rms_model, *, slots=5, warmup=0, meta=None):
    """APPLY_AND_REVERIFY(탐색 없음)로 공통 gain 재검증만 실제 `_gain_rx_run`으로 돌린다."""
    ops, worker = _profile_ops(monkeypatch, tmp, lane_map)
    ops.resolved.endpoint_common_rx_gain_db = common_db
    _synthetic_capture(monkeypatch, ops, rms_model)
    ops._plan_times_to_hardware = lambda worker=None, entry=None, phase="PRE_CORRECTION": _n_slot_times(slots)
    decode_log = _recording_decode(ops)
    plan_meta = OTA_META if lane_map == OTA_LANE_MAP else {}
    if meta is not None:
        plan_meta = meta
    sha = _write_plan(tmp, "gain_plan.json", _reval_only_plan(MASS_A_RX, slots, plan_meta, warmup=warmup))
    result = ops.run_calibrate({"calibration_mode": "APPLY_AND_REVERIFY", "gain_plan_sha256": sha})
    revals = {e["path_id"]: e for e in ops.evidence if e["kind"] == "gain_revalidate"}
    iq = {e["path_id"]: e for e in ops.evidence if e["kind"] == "gain_revalidate_rms_fail_iq"}
    files = sorted(os.listdir(os.path.join(tmp, "evidence", "iq_debug"))) if os.path.isdir(
        os.path.join(tmp, "evidence", "iq_debug")) else []
    return ops, result, revals, iq, files, decode_log


def test_ota_reval_rms_below_min_saves_at_most_three_judged_slots_with_metadata(monkeypatch):
    """공통 gain 20: C1 -46.3·C6 -62.5 → 두 경로 모두 RMS_BELOW_MIN. 5 slot 중 warm-up 1 제외,
    판정 4 slot 가운데 처음 3개만 저장, 1개는 한도 초과로 미저장. 판정 결과는 종전과 같다."""
    with tempfile.TemporaryDirectory() as tmp:
        ops, result, revals, iq, files, decode_log = _apply_reverify(
            monkeypatch, tmp, OTA_LANE_MAP, 20, _mass_a_rms, slots=5, warmup=1)
        assert result["passed"] is False
        for pid in ("C1", "C6"):
            step = revals[pid]["steps"][0]
            assert (step["captured"], step["accepted"], step["metrics_fail"], step["decode_fail"]) == (4, 0, 4, 0)
            ev = iq[pid]
            assert ev["format_version"] == 1 and ev["limit_per_path"] == 3 and ev["rf_profile_id"] == OTA_LANE_MAP
            assert ev["attempts"] == 3 and len(ev["saved"]) == 3 and ev["failed"] == []
            assert ev["not_saved_over_limit"] == 1 and ev["rms_fail_total"] == 4
            assert [s["ordinal"] for s in ev["saved"]] == [1, 2, 3]       # warm-up ordinal 0 제외
            assert {s["reason"] for s in ev["saved"]} == {"RMS_BELOW_MIN"}
            for saved in ev["saved"]:
                cf32 = os.path.join(tmp, "evidence", "iq_debug", saved["file"])
                meta = json.load(open(os.path.join(tmp, "evidence", "iq_debug", saved["meta_file"])))
                data = open(cf32, "rb").read()
                assert len(data) == saved["bytes"] == hw_operations.SLOT_SAMPLES * 8
                assert hashlib.sha256(data).hexdigest() == saved["sha256"] == meta["iq_sha256"]
                assert meta["iq_file"] == saved["file"] and meta["iq_bytes"] == len(data)
                # 저장된 IQ는 원본 레벨 그대로다 (모델 RMS와 일치).
                assert hw_operations.measure_gain_step_metrics_fast(data)["rms_dbfs"] == pytest.approx(
                    _mass_a_rms(pid, 20), abs=0.1)
                assert meta["artifact_type"] == "OTA_REVAL_RMS_FAIL_SLOT_IQ_V1" and meta["format_version"] == 1
                assert meta["rf_profile_id"] == OTA_LANE_MAP and meta["phase_label"] == "APPLY_AND_REVERIFY:REVALIDATE"
                assert meta["path_id"] == pid and meta["rx_endpoint_id"] == "MASS-A" and meta["rx_lane_index"] == 0
                assert meta["tx_endpoint_id"] == {"C1": "ROC", "C6": "MASS-B"}[pid]
                assert meta["is_warmup"] is False and meta["judge_from"] == 1
                assert (meta["sample_format"], meta["sample_rate_hz"], meta["sample_count"]) == (
                    "cf32le", hw_operations.DEVICE_RATE, hw_operations.SLOT_SAMPLES)
                assert meta["rms_window_dbfs"] == [-42.0, -12.0] and meta["rms_fail_reason"] == "RMS_BELOW_MIN"
                assert meta["other_violations"] == [] and meta["clipping_samples"] == 0
                assert meta["rx_gain"] == {"requested_db": 20, "readback_db": 20, "readback_status": "ok"}
                assert meta["tx_gain"]["readback_db"] is None and "미확인" in meta["tx_gain"]["status"]
                assert meta["tx_gain"]["profile_data_tx_gain_db"] == 40
                k = meta["ordinal"]
                assert meta["scheduled_slot"]["hardware_time_ns"] == _T0 + k * _SPACING_NS
                assert meta["scheduled_slot"]["clock_domain"] == "B210_HARDWARE_TIME_NS"
                assert "실제 버스트 도착 시각이 아니다" in meta["scheduled_slot"]["note"]
                assert meta["capture"]["first_sample_hardware_ns"] == _T0 - _PAD_NS
                assert meta["capture"]["extraction_offset_ns"] == _PAD_NS + k * _SPACING_NS
                assert "run_id" in meta and "run_reference" in meta   # 시험 resolved에는 run_id가 없다(None)
        # RMS 탈락 slot은 복조하지 않는다 — 복조는 warm-up(판정 제외)에만 호출됐다.
        assert all(item[1][0] == "warm" for item in decode_log)
        rmsfail = [f for f in files if f.endswith("_rmsfail.cf32")]
        assert len(rmsfail) == 6 and not any(".part" in f for f in files)
        # 기존 성공/warm-up 참조 저장은 그대로 남는다 (경로당 하나).
        assert sum(1 for f in files if f.endswith("_o0_ok.cf32")) == 2


def test_ota_reval_rms_above_max_is_recorded_separately(monkeypatch):
    with tempfile.TemporaryDirectory() as tmp:
        ops, result, revals, iq, files, _log = _apply_reverify(
            monkeypatch, tmp, OTA_LANE_MAP, 60, _mass_a_rms, slots=2)
        # C1 60 dB → -6.3 (상한 초과), C6 60 dB → -22.5 (통과)
        assert revals["C1"]["passed"] is False and revals["C6"]["passed"] is True
        assert set(iq) == {"C1"} and {s["reason"] for s in iq["C1"]["saved"]} == {"RMS_ABOVE_MAX"}
        assert iq["C1"]["attempts"] == 2 and iq["C1"]["not_saved_over_limit"] == 0
        meta = json.load(open(os.path.join(tmp, "evidence", "iq_debug", iq["C1"]["saved"][0]["meta_file"])))
        assert meta["rms_fail_reason"] == "RMS_ABOVE_MAX" and meta["rms_dbfs"] == pytest.approx(-6.3, abs=0.1)


def test_coax_reval_rms_failure_does_not_save_rms_fail_iq(monkeypatch):
    with tempfile.TemporaryDirectory() as tmp:
        ops, result, revals, iq, files, _log = _apply_reverify(
            monkeypatch, tmp, COAX_LANE_MAP, 20, _mass_a_rms, slots=4)
        assert result["passed"] is False and revals["C1"]["steps"][0]["metrics_fail"] == 4
        assert iq == {} and not any("rmsfail" in f for f in files)
        assert ops._rms_fail_iq_budgets == {}


def test_ota_search_step_rms_failure_does_not_save_rms_fail_iq(monkeypatch):
    with tempfile.TemporaryDirectory() as tmp:
        ops, _worker = _profile_ops(monkeypatch, tmp, OTA_LANE_MAP)
        _synthetic_capture(monkeypatch, ops, lambda path_id, gain: -50.0)   # 하한 미달
        _recording_decode(ops)
        candidate, overload, steps = _judge(ops, "C1", [30])
        assert candidate is None and steps[0]["metrics_fail"] == 2
        files = os.listdir(os.path.join(tmp, "evidence", "iq_debug")) if os.path.isdir(
            os.path.join(tmp, "evidence", "iq_debug")) else []
        assert not any("rmsfail" in f for f in files)
        assert not any(e["kind"] == "gain_revalidate_rms_fail_iq" for e in ops.evidence)


def test_rms_fail_iq_budget_persists_per_path_across_calls_and_dedups(monkeypatch):
    with tempfile.TemporaryDirectory() as tmp:
        ops, result, revals, iq, files, _log = _apply_reverify(
            monkeypatch, tmp, OTA_LANE_MAP, 20, _mass_a_rms, slots=4)
        assert iq["C1"]["attempts"] == 3 and iq["C1"]["not_saved_over_limit"] == 1
        before = sorted(f for f in files if "rmsfail" in f)
        # 같은 run(같은 ops)에서 같은 경로를 다시 재검증해도 한도는 초기화되지 않는다.
        sha = _write_plan(tmp, "gain_plan.json", _reval_only_plan(MASS_A_RX, 4, OTA_META))
        ops.run_calibrate({"calibration_mode": "APPLY_AND_REVERIFY", "gain_plan_sha256": sha})
        later = [e for e in ops.evidence if e["kind"] == "gain_revalidate_rms_fail_iq" and e["path_id"] == "C1"][-1]
        assert later["attempts"] == 3 and later["not_saved_over_limit"] == 1 + 4
        after = sorted(f for f in os.listdir(os.path.join(tmp, "evidence", "iq_debug")) if "rmsfail" in f)
        assert after == before


def test_rms_fail_iq_save_failure_is_recorded_and_judgement_unchanged(monkeypatch):
    with tempfile.TemporaryDirectory() as tmp:
        def boom(src, dst):
            raise OSError("disk full (simulated)")
        monkeypatch.setattr(pi_runtime.os, "replace", boom)
        ops, result, revals, iq, files, _log = _apply_reverify(
            monkeypatch, tmp, OTA_LANE_MAP, 20, _mass_a_rms, slots=4)
        assert result["passed"] is False
        step = revals["C1"]["steps"][0]
        assert (step["captured"], step["accepted"], step["metrics_fail"], step["decode_fail"]) == (4, 0, 4, 0)
        ev = iq["C1"]
        assert ev["attempts"] == 3 and ev["saved"] == [] and len(ev["failed"]) == 3
        assert {f["error"] for f in ev["failed"]} == {"OSError"} and ev["not_saved_over_limit"] == 1
        assert not any(f.endswith("_rmsfail.cf32") for f in files)


def test_rms_fail_iq_capture_does_not_change_step_results(monkeypatch):
    def run(capture):
        with tempfile.TemporaryDirectory() as tmp:
            ops, _worker = _profile_ops(monkeypatch, tmp, OTA_LANE_MAP)
            ops.rms_fail_iq_capture = capture
            ops.resolved.endpoint_common_rx_gain_db = 20
            _synthetic_capture(monkeypatch, ops, _mass_a_rms)
            ops._plan_times_to_hardware = lambda worker=None, entry=None, phase="PRE_CORRECTION": _n_slot_times(5)
            _recording_decode(ops)
            sha = _write_plan(tmp, "gain_plan.json", _reval_only_plan(MASS_A_RX, 5, OTA_META, warmup=1))
            result = ops.run_calibrate({"calibration_mode": "APPLY_AND_REVERIFY", "gain_plan_sha256": sha})
            steps = {e["path_id"]: {k: v for k, v in e["steps"][0].items() if k != "start_delta_ns"}
                     for e in ops.evidence if e["kind"] == "gain_revalidate"}
            return result, steps, any(e["kind"] == "gain_revalidate_rms_fail_iq" for e in ops.evidence)
    on = run(True)
    off = run(False)
    assert on[0] == off[0] and on[1] == off[1]
    assert on[2] is True and off[2] is False
