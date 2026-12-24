"""OTA RF 프로필에서 병합된 네 내장 시나리오의 통합 검증 (명세서 §6 단계 5).

대상 profile: `type0-auth`, `type0-auth-defense`, `tbb-replay-start-time`,
`tbb-start-time-functional`. 운영 설정 생성기 → loader → endpoint 조립 → launcher seam →
Link/MAC/PHY → 모의 RF 매질 → 수신·증거까지 실제 경로를 쓴다. corpus는 운영
`run_cmd.acquire_runtime_corpus`가 시험용 root identity로 만든다 (실장비 trust material 없음).

판정 구분: `test_config_*`는 **설정 통과**만 말한다. seam 수준 관찰은 `*ScenarioTest`가
따로 판정하며, 설정 통과를 시나리오 PASS로 쓰지 않는다.

verifier 범위: `*OwnerVerifierTest`는 운영 owner(controller)의 실행 함수부터 offline
verifier(`tools/*_verify.py`)의 최종 판정까지 한 run_root 위에서 잇는다 — 그 class의 PASS만이
verifier PASS다. 네 profile 모두 사슬이 있다: `type0-auth`(`type0_auth_verify`),
`type0-auth-defense`(`type0_auth_defense_verify`), `tbb-replay-start-time`·
`tbb-start-time-functional`(`tbb_replay_verify`). 방어·TBB 사슬의 SC-VDE-005/006 workload는
double이 아니라 운영 `_Type0Workload`/`_TbbWorkload`가 실제 `MassRocScenarioController`로 같은
OTA 매질에서 돌린 결과다. run binding의 설치·production digest는 배포 설치본이 없으므로
software group 표지이며 verifier 판정 입력이 아니다. `*ScenarioTest`는 seam 수준 관찰이고
그 PASS를 verifier PASS로 읽어서는 안 된다. 각 owner class는 **실행 완료**(상태·cleanup)와
**기대 판정과의 일치**(owner 판정·verifier 재판정)를 서로 다른 시험 메서드로 나눠 본다.

B slot map 대기: bring-up TBB는 MASS가 공중으로 받는다. MAC은 선택 시점에 fingerprint를
보고하지만 `activated_at_utc_ns`까지 bootstrap map을 쓰므로, 인증 송신 전에 owner와 같은 규칙
(`_b_slot_map_in_use`: 같은 snapshot의 `observed_at_utc_ns >= activated_at_utc_ns`)으로 기다린다.

모의 RF 매질의 전달은 물리 관찰을 대신한 지점이다. 송신 terminal·억제 응답은 소프트웨어
응답이며 RF 출력 정지 시점의 측정이 아니다.
"""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from tests.integration import test_ota_builtin_scenarios as ota

RUN_ID = ota.RUN_ID
CORPUS_DIRNAME = "generated-corpus"
MANIFEST_RELPATH = CORPUS_DIRNAME + "/manifest.json"
DRIVE_LIMIT = 400  # 기존 OTA 시나리오 시험과 같은 step 상한 (임의 확대 금지)


def provision_profile_corpus(run_root, identity_root, scenario_profile_id):
    """운영 `acquire_runtime_corpus`로 이 run의 corpus를 만든다. family 선택도 운영 표가 한다."""

    from apps.standalone import run_cmd
    from tests.support.type0_runtime_corpus import make_test_identity
    from vdeter.b210_system import identity_binding

    identity = make_test_identity(identity_root)
    state = run_cmd.acquire_runtime_corpus(
        run_root=str(run_root), scenario_profile_id=scenario_profile_id,
        identity_root=str(identity["root"]),
        expected_identity=identity_binding.read_public_identity(identity["root"]),
        environ={})
    if state is None:
        raise AssertionError(f"운영 corpus family 표에 없는 profile: {scenario_profile_id}")
    return identity, state


def build_ota_profile_group(work, scenario_profile_id, *, start_quarter=1):
    """신규 profile용 OTA group. 반환: (group tuple, run_root, generated, identity, texts).

    `ota.build_ota_scenario_group`과 같은 순서이며, corpus 확보와 bring-up fixture 선택만
    신규 profile까지 넓힌다 (기존 하니스는 수정하지 않는다)."""

    from apps import endpoint_launcher as launcher
    from vdeter.b210_system.configuration import ConfigurationLoader

    work = Path(work)
    run_root = work / "run"
    run_root.mkdir(parents=True)
    identity, _state = provision_profile_corpus(run_root, work / "identity",
                                                scenario_profile_id)
    generated, texts, data_profile = ota.generate_endpoint_configs(
        work, ota.OTA_WIRING, scenario_profile_id=scenario_profile_id,
        runtime_corpus_dir=run_root / CORPUS_DIRNAME, identity_root=identity["root"])
    probe = ConfigurationLoader().load_endpoint_configuration(
        texts["ROC"], data_profile, run_id=RUN_ID, operational_gain=ota._gain_for("ROC"))
    if probe.is_err:
        raise AssertionError(probe.error)
    fixture = (launcher.scenario_bringup_fixture(probe.value, str(run_root))
               or launcher.type0_bringup_fixture(probe.value, str(run_root))
               or launcher.type0_auth_bringup_fixture(probe.value, str(run_root)))
    if fixture is None:
        raise AssertionError(f"bring-up fixture 없음: {scenario_profile_id}")
    manifest = json.loads((run_root / MANIFEST_RELPATH).read_bytes())
    valid_from = max(item["valid_from_utc_seconds"] for item in manifest["corpora"])
    valid_until = min(item["valid_until_utc_seconds"] for item in manifest["corpora"])
    run_start = valid_from + (valid_until - valid_from) * start_quarter // 4
    group = ota.build_group(texts, data_profile, ota=True,
                            signer=ota.signer_from_identity(identity), fixture=fixture,
                            run_start_utc_ns=run_start * 1_000_000_000)
    return group, run_root, generated, identity, texts


def _config_path(generated, endpoint_id):
    return str(Path(generated["configs_dir"]) / "endpoints" / f"{endpoint_id.lower()}.toml")


def _capability(endpoint):
    value = endpoint.type0_auth_receiver_capability
    return value() if callable(value) else value


def _lane_requests(group):
    """매질에 실제로 올라간 lane 집합 (delivery log 기준)."""

    lanes = set()
    for entry in group.medium.delivery_log:
        lane = entry.get("lane") if isinstance(entry, dict) else getattr(entry, "lane", None)
        if lane is not None:
            lanes.add(lane)
    return lanes


# ---------------------------------------------------------------------------
# 세션 구동 — 관찰만 모으고 판정은 시험 메서드가 한다
# ---------------------------------------------------------------------------

def _b_slot_map_in_use(snapshot):
    """owner `type0_mac_scenario_controller._b_slot_map_in_use`와 같은 규칙 — 같은 endpoint
    snapshot의 UTC 두 값만 비교한다 (controller monotonic과 섞지 않는다)."""

    from apps import type0_mac_scenario_controller as owner

    return owner._b_slot_map_in_use(snapshot)


#: TBB 활성화 뒤 인증 송신 전에 더 진행하는 frame 수. MAC은 한 frame의 RX 창을 그 frame이
#: 시작되기 전에 계획하므로, 활성화(`activated_at_utc_ns` = frame 경계) 직후의 **첫 frame**은
#: bootstrap map 기준으로 계획된 창만 가진다 — 그 frame 안에서 ROC가 고른 upper ASC
#: (slot 6·8·10·12·14)에는 MASS 수신 창이 없어 첫 인증 Packet이 사라진다(측정:
#: 원본과 병합본에서 동일, slot 4만 수신). 운영 owner는 bring-up 뒤 수십 초 지나 시작하므로
#: 이 frame에 걸리지 않는다. 시험도 같은 시작 조건을 재현한다 — timeout 확대가 아니다.
SETTLE_FRAMES_AFTER_ACTIVATION = 3
FRAME_SECONDS = 2.4


def await_b_slot_map_in_use(group, endpoint_ids, *, step_limit=DRIVE_LIMIT,
                            settle_frames=SETTLE_FRAMES_AFTER_ACTIVATION):
    """bring-up TBB의 slot map이 `endpoint_ids` 모두에서 실제로 쓰일 때까지 group을 구동한다.

    MAC은 선택 시점에 새 fingerprint를 보고하지만 `activated_at_utc_ns`(다음 frame 경계)까지
    bootstrap map을 쓴다. `scenario_active_snapshot`의 `observed_at_utc_ns >= activated_at_utc_ns`
    를 폴링하고, step 상한 안에 쓰이지 않으면 소리 내어 실패한다. 쓰이기 시작한 뒤에는
    `settle_frames` frame을 더 진행해 활성화 첫 frame(위 상수 설명)을 지나 보낸다.
    반환: 마지막 snapshot dict."""

    from apps import endpoint_launcher as launcher
    from vdeter.b210_system.control_plane.scenario_tbb import ScenarioTbbError

    snapshots, last_error = {}, None
    for _ in range(step_limit):
        pending = []
        for endpoint_id in endpoint_ids:
            try:
                snapshot = launcher.scenario_active_snapshot(group.endpoint(endpoint_id),
                                                             group.resolved[endpoint_id])
            except ScenarioTbbError as error:
                last_error = (endpoint_id, repr(error))
                pending.append(endpoint_id)
                continue
            snapshots[endpoint_id] = snapshot
            if not _b_slot_map_in_use(snapshot):
                pending.append(endpoint_id)
        if not pending:
            if settle_frames:
                group.drive_seconds(settle_frames * FRAME_SECONDS)
            return snapshots
        group.drive(1)
    raise AssertionError(
        f"B slot map이 {step_limit} step 안에 쓰이지 않았다: pending={pending} "
        f"last_error={last_error} snapshots={ {k: (v.get('observed_at_utc_ns'), v.get('activated_at_utc_ns')) for k, v in snapshots.items()} }")


def run_type0_auth_session(work):
    """`profile.SCENARIO_ID` (SC-VDE-TYPE0-AUTH): ROC 인증 송신 흐름 하나와 두 MASS의 인증 수신 terminal."""

    from apps import endpoint_launcher as launcher
    from vdeter.b210_system.scenarios import type0_auth_profile as profile

    built, run_root, generated, identity, texts = build_ota_profile_group(
        work, profile.PROFILE_ID)
    group = ota._Group(built).start()
    seams, sessions = {}, {}
    for endpoint_id in group.members:
        seams[endpoint_id], sessions[endpoint_id] = launcher.build_scenario_type0_auth_seam(
            endpoint_id=endpoint_id, endpoint=group.endpoint(endpoint_id),
            resolved=group.resolved[endpoint_id],
            config_path=_config_path(generated, endpoint_id),
            run_id=RUN_ID, session_generation=1, run_root=str(run_root))
    record = {
        "group": group, "run_root": run_root, "generated": generated, "texts": texts,
        "identity": identity, "seams": seams, "sessions": sessions,
        "capability_installed": {ep: _capability(group.endpoint(ep))
                                 for ep in group.members},
        "rejections": {},
    }
    # 기존 거부 조건 — 송신 역할이 아닌 endpoint, 빈 step_id. 어느 것도 흐름을 시작하지 않는다.
    for label, endpoint_id, body in (("wrong_role", "MASS-B", {"step_id": "ota-auth-x"}),
                                     ("wrong_input", "ROC", {"step_id": ""})):
        try:
            launcher.scenario_type0_auth_tx(sessions[endpoint_id], body)
            record["rejections"][label] = None
        except launcher.ScenarioType0Error as error:
            record["rejections"][label] = error
    # bring-up TBB의 B slot map이 두 MASS에서 실제로 쓰일 때까지 기다린 뒤 송신한다 (owner와 같다).
    record["b_in_use"] = await_b_slot_map_in_use(group, profile.RECEIVER_ENDPOINT_IDS)
    delivery_start = len(group.medium.delivery_log)
    mismatch_start = len(group.medium.tune_mismatch_log)
    record["accepted"] = launcher.scenario_type0_auth_tx(sessions["ROC"],
                                                         {"step_id": "ota-auth-1"})
    tx_terminal = None
    rx_terminals = {ep: [] for ep in profile.RECEIVER_ENDPOINT_IDS}
    for _ in range(DRIVE_LIMIT):
        group.drive(1)
        tx_terminal = tx_terminal or launcher.scenario_type0_auth_tx_emit_terminal(
            sessions["ROC"])
        for endpoint_id in rx_terminals:
            rx_terminals[endpoint_id].extend(
                launcher.scenario_type0_auth_rx_emit_terminal(sessions[endpoint_id]) or ())
        if tx_terminal and all(rx_terminals.values()):
            break
    group.drive_seconds(2.0)
    record["tx"], record["rx"] = tx_terminal, rx_terminals
    record["deliveries"] = group.deliveries(delivery_start)
    record["mismatches"] = group.medium.tune_mismatch_log[mismatch_start:]
    record["capability_after"] = {ep: _capability(group.endpoint(ep))
                                  for ep in group.members}
    return record


def _defense_tx(launcher, type0, tx, row):
    # route encoder 계약(routing.py ScenarioType0RouteEncoder): `profile_id`는 family profile
    # `type0.PROFILE_ID`(type0-mac) 하나뿐이고, 방어 변형은 `scenario_id`로 구분한다 — owner
    # `type0_mac_scenario_controller`도 방어 계획에서 `PROFILE_ID`를 보낸다. 배치 profile
    # (`DEFENSE_PROFILE_ID`)은 설정 선택이지 route-seed 값이 아니다.
    return launcher.scenario_type0_tx(tx, {
    "scenario_id": type0.DEFENSE_SCENARIO_ID, "profile_id": type0.PROFILE_ID,
    "run_id": RUN_ID, "session_generation": 1,
    "variant_id": type0.DEFENSE_VARIANT_ID, "observation_window_id": "ota-window",
    "source_station_id": type0.WIRE_SOURCE_STATION_ID,
    "target_endpoint": type0.VICTIM_ENDPOINT_ID,
    "selection_interval": row["selection_interval"],
    "short_data_limit": row["short_data_limit"],
    "system_status": row["system_status"]})


def run_type0_defense_session(work):
    """`SC-VDE-006-TYPE0-AUTH-DEFENSE`: 평문 Type 0 공격 한 건과 MASS-A의 인증 요구 거부."""

    from apps import endpoint_launcher as launcher
    from vdeter.b210_system.scenarios import type0_mac_profile as type0

    built, run_root, generated, identity, texts = build_ota_profile_group(
        work, type0.DEFENSE_PROFILE_ID)
    group = ota._Group(built).start()
    run_root_text = str(run_root)
    tx = launcher.build_scenario_type0_session(
        endpoint_id="MASS-B", endpoint=group.endpoint("MASS-B"),
        resolved=group.resolved["MASS-B"], run_root=run_root_text)
    rx = launcher.build_scenario_type0_rx_session(
        endpoint_id="MASS-A", endpoint=group.endpoint("MASS-A"),
        resolved=group.resolved["MASS-A"], run_root=run_root_text)
    bringup = launcher.build_scenario_type0_bringup_tx_session(
        endpoint_id="ROC", endpoint=group.endpoint("ROC"),
        resolved=group.resolved["ROC"], run_root=run_root_text)
    # 역할별 capability — 운영 launcher처럼 세 endpoint 모두 호출하고 결과를 그대로 기록한다.
    receivers = {
        endpoint_id: launcher.build_scenario_type0_defense_receiver(
            endpoint_id=endpoint_id, endpoint=group.endpoint(endpoint_id),
            resolved=group.resolved[endpoint_id], session_generation=1)
        for endpoint_id in group.members}
    for endpoint_id in group.members:
        launcher.build_scenario_type0_seam(
            endpoint_id=endpoint_id, endpoint=group.endpoint(endpoint_id),
            resolved=group.resolved[endpoint_id],
            config_path=_config_path(generated, endpoint_id),
            run_id=RUN_ID, session_generation=1, scenario_id=type0.DEFENSE_SCENARIO_ID,
            tx_session=tx if endpoint_id == "MASS-B" else None,
            tbb_tx_session=bringup if endpoint_id == "ROC" else None)
    # controlled B bring-up — ROC 방송 정지 뒤 corpus B 한 sequence (기존 type0-mac과 같다).
    launcher.scenario_broadcast_stop(group.endpoint("ROC"), monotonic=group.sim_seconds,
                                     sleep=group.drive_seconds)
    loaded_b = bringup.corpus("B")
    controlled_b = launcher._scenario_type0_bringup_tx_b(
        bringup, {"expected_sequence_sha256": loaded_b["sequence_sha256"]})
    controlled_b_terminal = None
    for _ in range(DRIVE_LIMIT):
        group.drive(1)
        controlled_b_terminal = launcher.scenario_tx_emit_terminal(bringup)
        if controlled_b_terminal:
            break
    group.drive_seconds(5.0)
    record = {
        "group": group, "run_root": run_root, "generated": generated, "texts": texts,
        "identity": identity, "receivers": receivers,
        "controlled_b": controlled_b, "controlled_b_terminal": controlled_b_terminal,
        "active_after_b": {ep: group.active_fingerprint(ep) for ep in group.members},
        "before": launcher.scenario_type0_snapshot(group.endpoint("MASS-A"),
                                                   group.resolved["MASS-A"]),
    }
    delivery_start = len(group.medium.delivery_log)
    row = type0.variant(type0.DEFENSE_VARIANT_ID)
    record.update(accepted=None, accept_error=None, tx=None, rx=None, rejected=[],
                  capability_after={ep: _capability(group.endpoint(ep))
                                    for ep in group.members})
    try:
        record["accepted"] = _defense_tx(launcher, type0, tx, row)
    except launcher.ScenarioType0Error as error:
        # 거부를 숨기지 않는다 — 판정은 시험 메서드가 이 값을 보고 실패로 낸다.
        record["accept_error"] = (repr(error), dict(vars(error)))
        return record
    tx_terminal = rx_terminal = None
    rejected = []
    for _ in range(DRIVE_LIMIT):
        group.drive(1)
        tx_terminal = tx_terminal or launcher.scenario_type0_tx_emit_terminal(tx)
        rx_terminal = rx_terminal or launcher.scenario_type0_rx_emit_terminal(rx)
        rejected.extend(launcher.scenario_type0_rx_rejected_emit(rx) or ())
        if tx_terminal and (rx_terminal or rejected):
            break
    group.drive_seconds(2.0)
    rejected.extend(launcher.scenario_type0_rx_rejected_emit(rx) or ())
    record["tx"], record["rx"], record["rejected"] = tx_terminal, rx_terminal, rejected
    record["deliveries"] = group.deliveries(delivery_start)
    record["after"] = launcher.scenario_type0_snapshot(group.endpoint("MASS-A"),
                                                       group.resolved["MASS-A"])
    record["capability_after"] = {ep: _capability(group.endpoint(ep))
                                  for ep in group.members}
    return record


def _load_tool(name, relpath):
    """`VDETER/tools/*_verify.py`는 package가 아니므로 rf-off 계약 시험과 같이 경로로 적재한다."""

    import importlib.util
    import sys

    path = Path(__file__).resolve().parents[2] / relpath
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module  # dataclass 문자열 annotation 해석에 필요 (rf-off `_load`와 같다)
    spec.loader.exec_module(module)
    return module


def run_type0_auth_owner_session(work):
    """`profile.SCENARIO_ID`를 **owner → seam → Link/MAC/PHY → 모의 RF → 수신·증거 → offline
    verifier**의 전체 사슬로 돌린다. `tests/contract/test_type0_auth_scenario_rf_off.py::_Harness`의
    모양을 OTA Stage-7 group 위에 옮긴 것이다 — 시계는 group 가상 시계, sleep은 group 구동이다."""

    from apps import endpoint_launcher as launcher
    from apps import type0_auth_scenario_controller as owner
    from vdeter.b210_system.control_plane.scenario_type0 import (
        TYPE0_AUTH_BINDING, ScenarioType0Client)
    from vdeter.b210_system.scenarios import type0_auth_profile as profile

    built, run_root, generated, identity, texts = build_ota_profile_group(
        work, profile.PROFILE_ID)
    group = ota._Group(built).start()
    run_root_text = str(run_root)
    seams, sessions = {}, {}
    for endpoint_id in group.members:
        seam, session = launcher.build_scenario_type0_auth_seam(
            endpoint_id=endpoint_id, endpoint=group.endpoint(endpoint_id),
            resolved=group.resolved[endpoint_id],
            config_path=_config_path(generated, endpoint_id),
            run_id=RUN_ID, session_generation=1, run_root=run_root_text)
        seams[endpoint_id], sessions[endpoint_id] = seam, session
        if seam is not None:
            launcher.scenario_type0_emit_endpoint_ready(run_root_text, endpoint_id, seam)
    capability_installed = {ep: _capability(group.endpoint(ep)) for ep in group.members}
    b_in_use = await_b_slot_map_in_use(group, profile.RECEIVER_ENDPOINT_IDS)

    def step(_seconds=None):
        group.drive(1)
        for session in sessions.values():
            if session is None:
                continue
            launcher.scenario_type0_auth_tx_emit_terminal(session)
            launcher.scenario_type0_auth_rx_emit_terminal(session)

    def monotonic_ns():
        # 모의 시계의 정수 ns를 그대로 쓴다 — `sim_seconds()*1e9`는 float 반올림으로 endpoint의
        # `observed_at_monotonic_ns`보다 1 ns 작게 나와 client가 STALE_SNAPSHOT으로 거부한다.
        return int(group.clock.now_monotonic().total_nanoseconds())

    port = owner.Type0AuthEventPort(run_root_text)
    ready = owner.await_endpoints_ready(port, run_id=RUN_ID, monotonic=group.sim_seconds,
                                        sleep=step)
    manifest_sha256 = group.resolved["ROC"].type0_auth_tbb_manifest_sha256
    session = {
        "scenario_id": profile.SCENARIO_ID, "scenario_family_id": profile.SCENARIO_ID,
        "run_id": RUN_ID, "controller_instance_id": "controller-ota-stage7",
        "resolved_config_set_sha256": profile.resolved_config_set_sha256(
            resolved_config_sha256={name.lower(): record["resolved_config_sha256"]
                                    for name, record in ready.items()},
            manifest_sha256=manifest_sha256),
        "tbb_manifest_sha256": manifest_sha256,
    }
    endpoint_sessions = {
        name: {"endpoint_instance_id": record["endpoint_instance_id"],
               "session_generation": record["session_generation"],
               "resolved_config_sha256": record["resolved_config_sha256"]}
        for name, record in ready.items()}
    client = ScenarioType0Client(
        session, lambda ep, name, body: seams[ep].handle(name, body),
        endpoint_sessions=endpoint_sessions, monotonic_ns=monotonic_ns,
        binding=TYPE0_AUTH_BINDING)
    delivery_start = len(group.medium.delivery_log)
    outcome = owner.execute_attempt(
        client=client, event_port=port, run_root=run_root_text, run_id=RUN_ID,
        vector=profile.type0_vector_tuple(), monotonic=group.sim_seconds, sleep=step,
        endpoint_ready=ready)
    group.drive_seconds(2.0)
    verifier = _load_tool("ota_type0_auth_verify", "tools/type0_auth_verify.py")
    return {
        "group": group, "run_root": run_root, "generated": generated, "texts": texts,
        "identity": identity, "seams": seams, "sessions": sessions, "ready": ready,
        "b_in_use": b_in_use, "outcome": outcome, "deliveries": group.deliveries(delivery_start),
        "capability_installed": capability_installed,
        "capability_after": {ep: _capability(group.endpoint(ep)) for ep in group.members},
        "verifier": verifier.verify_run(run_root_text),
    }

# ---------------------------------------------------------------------------
# owner → OTA group → verifier 사슬 (방어·TBB) — 운영 `run_type0_mac_scenario`/
# `run_tbb_replay_scenario`의 결선 순서를 그대로 따르고, transport만 in-process adapter다
# ---------------------------------------------------------------------------

#: owner session 결속의 controller instance ID — 운영 parent가 open 전에 확정하는 값의 시험 대응물.
CONTROLLER_INSTANCE_ID = "controller-ota-stage7"
#: run binding의 설치·production digest 자리에 넣는 표지. 배포 설치본이 아니라 OTA Stage-7
#: software group임을 artifact에 그대로 남긴다 — 어느 verifier도 이 값을 판정에 쓰지 않는다.
SOFTWARE_GROUP_BINDING_MARKER = "OTA-STAGE7-SOFTWARE-GROUP"
#: 방어 owner가 PASS 경로에서 거치는 상태 전부 (`type0_auth_defense_scenario_controller`).
DEFENSE_OWNER_STATES = (
    "ENDPOINTS_READY", "AUTO_A_ACTIVE", "AUTO_BROADCAST_STOPPED", "QUIESCENT", "B_TX",
    "B_VERIFIED_RECEIVED", "B_ACTIVE", "NO_TYPE0_LEASE", "DEFENSE_CAPABILITY_CONFIRMED",
    "BRINGUP_ISOLATION_CLOSED", "SC_VDE_005_PASS", "TYPE0_TX_ACCEPTED", "TYPE0_TX_TERMINAL",
    "TYPE0_RX_REJECTED", "POLICY_UNCHANGED", "SC_VDE_006_TERMINAL", "CLASSIFIED", "CLEANUP",
    "COMPLETE")
#: TBB owner 상태 — 방어(FULL, A→B 복귀 뒤 `COMPLETE` 없음)와 기능(FUNCTIONAL) 행.
TBB_OWNER_STATES_DEFENSE = (
    "RF_READY", "AUTO_A_ACTIVE", "AUTO_BROADCAST_STOPPED", "QUIESCENT", "B_TX",
    "B_VERIFIED_RECEIVED", "B_ACTIVE", "WORKLOAD_COMPLETED", "REPLAY_A_TX",
    "REPLAY_A_VERIFIED_RECEIVED", "ATTACK_STOPPED", "RECOVERY_B_TX",
    "RECOVERY_B_VERIFIED_RECEIVED", "B_ACTIVE_AFTER_RECOVERY", "CLEANUP")
TBB_OWNER_STATES_FUNCTIONAL = (
    "RF_READY", "AUTO_A_ACTIVE", "AUTO_BROADCAST_STOPPED", "QUIESCENT", "B_TX",
    "B_VERIFIED_RECEIVED", "B_ACTIVE", "CLEANUP", "COMPLETE")


def _sha256_hex(data):
    import hashlib

    return hashlib.sha256(data).hexdigest()


def _group_monotonic_ns(group):
    # 모의 시계의 정수 ns — `run_type0_auth_owner_session.monotonic_ns`와 같은 이유로 float를 거치지 않는다.
    return lambda: int(group.clock.now_monotonic().total_nanoseconds())


def build_workload_controller(group, *, type0_seams=None, tbb_seams=None, tbb_switches=None):
    """`ota.run_builtin_scenario`와 같은 조립(실제 controller·adapter·endpoint)에 scenario seam만 adapter에
    더한다. owner command(`scenario_type0_command`/`scenario_tbb_command`)와 workload의 005/006이 운영과
    같은 `ServiceApiTestAdapter` 경로로 같은 endpoint에 닿는다. 반환: (controller, channels, events)."""

    import apps.mass_roc_workload_controller as workload
    from vdeter.b210_system.control_plane.adapter import ServiceApiTestAdapter
    from vdeter.b210_system.control_plane.controller import ScenarioController

    channels = {}
    for endpoint_id, member in group.members.items():
        channels[endpoint_id] = ota._LocalChannel(ServiceApiTestAdapter(
            endpoint_id=endpoint_id, service=member.endpoint,
            resolved_test_plan_sha256=ota.PLAN_SHA, authorized_controller=ota.PEER,
            # seam factory가 돌려준 arm seam을 그대로 둔다 — 이 profile들에서는 None이다.
            tbb_switch=(tbb_switches or {}).get(endpoint_id),
            scenario_type0_seam=(type0_seams or {}).get(endpoint_id),
            scenario_tbb_seam=(tbb_seams or {}).get(endpoint_id)))
    inline = ScenarioController(
        run_id="ota-builtin", resolved_test_plan_sha256=ota.PLAN_SHA,
        adapter_channels=channels,
        host_raw_clock=lambda: group.clock.now_monotonic().total_nanoseconds())
    events = ota._DrivenEventLog(group)
    controller = workload.MassRocScenarioController(
        controller=inline, events=events, now_fn=group.sim_seconds,
        status_timeout_s=600.0, receive_timeout_s=600.0)
    return controller, channels, events


def run_type0_defense_owner_session(work):
    """`SC-VDE-006-TYPE0-AUTH-DEFENSE`를 **owner(`execute_defense_attempt`) → adapter → seam →
    Link/MAC/PHY → 모의 RF → 수신·증거 → offline verifier**로 돌린다. SC-VDE-005/006은 운영
    `_Type0Workload`가 실제 controller로 같은 매질에서 실행한다 (double 아님)."""

    from apps import endpoint_launcher as launcher
    import apps.mass_roc_workload_controller as workload_mod
    from apps import type0_auth_defense_scenario_controller as owner
    from apps.type0_mac_scenario_controller import Type0EventPort
    from vdeter.b210_system.control_plane.scenario_type0 import ScenarioType0Client
    from vdeter.b210_system.scenarios import tbb_replay_profile as shared
    from vdeter.b210_system.scenarios import type0_mac_profile as type0

    built, run_root, generated, identity, texts = build_ota_profile_group(
        work, type0.DEFENSE_PROFILE_ID)
    group = ota._Group(built).start()
    run_root_text = str(run_root)
    tx = rx = bringup = None
    seams, switches, receivers = {}, {}, {}
    for endpoint_id in group.members:
        endpoint, resolved = group.endpoint(endpoint_id), group.resolved[endpoint_id]
        config_path = _config_path(generated, endpoint_id)
        # 운영 launcher처럼 session 결속을 **한 번** 만들어 seam과 TX/RX session이 공유한다 —
        # 그래야 owner가 연 관찰 창과 endpoint가 방출한 event가 같은 session을 가리킨다.
        binding = launcher.type0_session_binding(
            run_id=RUN_ID, scenario_id=type0.DEFENSE_SCENARIO_ID, session_generation=1,
            config_path=config_path, tbb_manifest_sha256=resolved.type0_tbb_manifest_sha256,
            controller_instance_id=CONTROLLER_INSTANCE_ID)
        tx_session = launcher.build_scenario_type0_session(
            endpoint_id=endpoint_id, endpoint=endpoint, resolved=resolved,
            run_root=run_root_text, session=binding)
        rx_session = launcher.build_scenario_type0_rx_session(
            endpoint_id=endpoint_id, endpoint=endpoint, resolved=resolved,
            run_root=run_root_text, session=binding)
        bringup_session = launcher.build_scenario_type0_bringup_tx_session(
            endpoint_id=endpoint_id, endpoint=endpoint, resolved=resolved,
            run_root=run_root_text)
        seam, switch = launcher.build_scenario_type0_seam(
            endpoint_id=endpoint_id, endpoint=endpoint, resolved=resolved,
            config_path=config_path, run_id=RUN_ID, session_generation=1,
            scenario_id=type0.DEFENSE_SCENARIO_ID, session=binding, tx_session=tx_session,
            tbb_tx_session=bringup_session, broadcast_stop_monotonic=group.sim_seconds,
            broadcast_stop_sleep=group.drive_seconds)
        receivers[endpoint_id] = launcher.build_scenario_type0_defense_receiver(
            endpoint_id=endpoint_id, endpoint=endpoint, resolved=resolved, session_generation=1)
        seams[endpoint_id], switches[endpoint_id] = seam, switch
        launcher.scenario_type0_emit_endpoint_ready(run_root_text, endpoint_id, seam)
        tx, rx, bringup = tx or tx_session, rx or rx_session, bringup or bringup_session
    controller, channels, _events = build_workload_controller(
        group, type0_seams=seams, tbb_switches=switches)
    trace = ota._Trace()
    raw = (run_root / type0.TBB_MANIFEST_RELPATH).read_bytes()
    manifest_sha256 = _sha256_hex(raw)
    manifest = shared.validate_corpus_manifest(json.loads(raw))
    approved_b = shared.corpus_entry(manifest, "B")
    port = Type0EventPort(run_root_text)
    ready = workload_mod._type0_await_ready(
        run_root_text, trace, scenario_id=type0.DEFENSE_SCENARIO_ID, run_id=RUN_ID,
        controller_instance_id=CONTROLLER_INSTANCE_ID)
    config_set = type0.resolved_config_set_sha256(
        resolved_config_sha256={name.lower(): record["resolved_config_sha256"]
                                for name, record in ready.items()},
        manifest_sha256=manifest_sha256)
    session = {
        "scenario_id": type0.DEFENSE_SCENARIO_ID, "scenario_family_id": type0.SCENARIO_ID,
        "run_id": RUN_ID, "controller_instance_id": CONTROLLER_INSTANCE_ID,
        "resolved_config_set_sha256": config_set, "tbb_manifest_sha256": manifest_sha256,
    }
    endpoint_sessions = {
        name: {"endpoint_instance_id": record["endpoint_instance_id"],
               "session_generation": record["session_generation"],
               "resolved_config_sha256": record["resolved_config_sha256"]}
        for name, record in ready.items()}

    def _send(endpoint_id, command_name, body):
        return controller._controller.scenario_type0_command(endpoint_id, command_name, body)

    client = ScenarioType0Client(session, _send, endpoint_sessions=endpoint_sessions,
                                 monotonic_ns=_group_monotonic_ns(group))
    workload = workload_mod._Type0Workload(controller, trace)
    binding = {
        "producer_git_head": "0" * 40,
        "installation_sha256": _sha256_hex(SOFTWARE_GROUP_BINDING_MARKER.encode()),
        "config_set_sha256": config_set,
        "tbb_manifest_sha256": manifest_sha256,
        "production_semantic_digest": _sha256_hex(
            (SOFTWARE_GROUP_BINDING_MARKER + "/semantic").encode()),
    }

    def step(seconds=None):
        count = max(1, int(round(float(seconds) / ota.STEP_SECONDS))) if seconds else 1
        group.drive(count)
        launcher.scenario_tx_emit_terminal(bringup)
        launcher.scenario_type0_tx_emit_terminal(tx)
        launcher.scenario_type0_rx_emit_terminal(rx)
        launcher.scenario_type0_rx_rejected_emit(rx)

    roc_coordinator = group.endpoint("ROC").stage4.mac.coordinator
    delivery_start = len(group.medium.delivery_log)
    capability_installed = {ep: _capability(group.endpoint(ep)) for ep in group.members}
    # workload 모듈의 `time`은 `ota.run_builtin_scenario`와 같이 모의 시계로 바꾼다 — 005/006의
    # 대기는 event log poll이 group을 진행시킨다.
    with mock.patch.object(workload_mod, "time", ota._ScenarioTime(roc_coordinator)):
        outcome = owner.execute_defense_attempt(
            client=client, workload=workload, event_port=port, run_root=run_root_text,
            run_id=RUN_ID, variant_id=type0.DEFENSE_VARIANT_ID, binding=binding,
            endpoint_sessions=endpoint_sessions, controller_instance_id=CONTROLLER_INSTANCE_ID,
            expected_packet_sha256=type0.generate_expected_packet_digests(),
            sequence_sha256_b=approved_b["sequence_sha256"],
            git_head=binding["producer_git_head"], monotonic=group.sim_seconds, sleep=step,
            public_scenario_id=type0.DEFENSE_SCENARIO_ID, approved_b=approved_b, trace=trace)
    group.drive_seconds(2.0)
    verifier = _load_tool("ota_type0_auth_defense_verify", "tools/type0_auth_defense_verify.py")
    return {
        "group": group, "run_root": run_root, "generated": generated, "texts": texts,
        "identity": identity, "seams": seams, "receivers": receivers, "ready": ready,
        "outcome": outcome, "workload": workload, "trace": trace, "channels": channels,
        "deliveries": group.deliveries(delivery_start),
        "capability_installed": capability_installed,
        "capability_after": {ep: _capability(group.endpoint(ep)) for ep in group.members},
        "verifier": verifier.verify_defense_run(run_root_text),
    }


class _PumpedTbbPort:
    """owner에게 넘기는 TBB event port. `drain()` 전에 group을 한 step 돌려 launcher가 쓴 줄이
    파일에 있게 한다 (`test_tbb_replay_owner_end_to_end._EventPortView`와 같은 모양)."""

    def __init__(self, port, pump):
        self._port, self._pump = port, pump

    def drain(self):
        self._pump(1)
        return self._port.drain()

    @property
    def ready(self):
        return self._port.ready


def run_tbb_owner_session(work, row):
    """TBB family 행 `row`(`tbb_replay_profile.TbbScenarioProfile`)를 **owner(`run_tbb_replay`) →
    adapter → seam → Link/MAC/PHY → 모의 RF → MASS-A 수신 → evidence 문서 → `tbb_replay_verify`**로
    돌린다. SC-VDE-006은 운영 `_TbbWorkload`가 실제 controller로 실행한다 (FUNCTIONAL 행은 부르지 않는다)."""

    from apps import endpoint_launcher as launcher
    import apps.mass_roc_workload_controller as workload_mod
    from apps import tbb_replay_scenario_controller as owner
    from vdeter.b210_system.control_plane.scenario_tbb import (
        BROADCASTER_OBSERVER_FIELD, ScenarioTbbClient)
    from vdeter.b210_system.scenarios import tbb_replay_profile as tbb

    built, run_root, generated, identity, texts = build_ota_profile_group(work, row.profile_id)
    group = ota._Group(built).start()
    run_root_text = str(run_root)
    sessions = {
        endpoint_id: launcher.build_scenario_tx_session(
            endpoint_id=endpoint_id, endpoint=group.endpoint(endpoint_id),
            resolved=group.resolved[endpoint_id], run_root=run_root_text)
        for endpoint_id in group.members}
    projection = launcher.build_scenario_rx_projection(
        endpoint_id="MASS-A", endpoint=group.endpoint("MASS-A"),
        resolved=group.resolved["MASS-A"], run_root=run_root_text)
    # 자동 broadcaster TX 관측기 — production factory로, ready announce보다 먼저 만든다
    # (운영 `main()` 순서). 첫 poll은 기준을 잡을 뿐 사건이 아니다.
    observer = launcher.build_scenario_broadcaster_observer(
        endpoint_id="ROC", endpoint=group.endpoint("ROC"), resolved=group.resolved["ROC"],
        run_root=run_root_text, run_id=RUN_ID, session_generation=1)
    first_poll = observer.poll() if observer is not None else "NO_OBSERVER"
    seams, switches = {}, {}
    for endpoint_id in group.members:
        seam, switch = launcher.build_scenario_tbb_seam(
            endpoint_id=endpoint_id, endpoint=group.endpoint(endpoint_id),
            resolved=group.resolved[endpoint_id], config_path=_config_path(generated, endpoint_id),
            run_id=RUN_ID, session_generation=1, tbb_switch=None,
            broadcast_stop_monotonic=group.sim_seconds, broadcast_stop_sleep=group.drive_seconds,
            tx_session=sessions[endpoint_id])
        seams[endpoint_id], switches[endpoint_id] = seam, switch
        launcher.scenario_emit_endpoint_ready(
            run_root_text, endpoint_id, seam,
            broadcaster_observer=(observer if endpoint_id == "ROC" else None))
    controller, channels, _events = build_workload_controller(
        group, tbb_seams=seams, tbb_switches=switches)
    trace = ota._Trace()
    raw = (run_root / tbb.RUNTIME_CORPUS_MANIFEST_RELPATH).read_bytes()
    manifest_sha256 = _sha256_hex(raw)
    manifest = tbb.validate_corpus_manifest(json.loads(raw), selection_policy=row.selection_policy)
    port = workload_mod._TbbEventPort(run_root_text)

    def tick(count=1):
        group.drive(count)
        for session in sessions.values():
            if session is not None:  # MASS-A에는 이 family의 TX session이 없다
                launcher.scenario_tx_emit_terminal(session)
        launcher.scenario_rx_emit_terminal(projection)
        if observer is not None:
            observer.poll()

    def sleep(seconds):
        tick(max(1, int(round(float(seconds) / ota.STEP_SECONDS))))

    ready = workload_mod._tbb_await_ready(port, trace)
    for name, record in ready.items():
        if record["corpus_manifest_sha256"] != manifest_sha256:
            raise AssertionError(f"{name}의 corpus manifest digest가 controller와 다르다")
    config_set = tbb.resolved_config_set_sha256(
        resolved_config_sha256={name.lower(): record["resolved_config_sha256"]
                                for name, record in ready.items()},
        manifest_sha256=manifest_sha256, profile_id=row.profile_id)
    session = {
        "run_id": RUN_ID, "endpoint_instance_id": None, "session_generation": None,
        "resolved_config_sha256": None, "resolved_config_set_sha256": config_set,
        "corpus_manifest_sha256": manifest_sha256,
    }
    endpoint_sessions = {
        name: {"endpoint_instance_id": record["endpoint_instance_id"],
               "session_generation": record["session_generation"],
               "resolved_config_sha256": record["resolved_config_sha256"]}
        for name, record in ready.items()}

    def _send(endpoint_id, command_name, body):
        return controller._controller.scenario_tbb_command(endpoint_id, command_name, body)

    client = ScenarioTbbClient(session, _send, endpoint_sessions=endpoint_sessions,
                               monotonic_ns=_group_monotonic_ns(group),
                               expected_selection_policy=manifest["selection_policy"])
    workload = workload_mod._TbbWorkload(controller, trace)
    observer_declared = (ready.get("ROC") or {}).get(BROADCASTER_OBSERVER_FIELD) is True
    roc_coordinator = group.endpoint("ROC").stage4.mac.coordinator
    initial_active = {ep: group.active_fingerprint(ep) for ep in group.members}
    delivery_start = len(group.medium.delivery_log)
    with mock.patch.object(workload_mod, "time", ota._ScenarioTime(roc_coordinator)):
        run = owner.run_tbb_replay(
            client=client, workload=workload, manifest=manifest,
            events=_PumpedTbbPort(port, tick), monotonic=group.sim_seconds, sleep=sleep,
            trace=trace, readiness=lambda: len(ready) == 3,
            broadcaster_observer_declared=observer_declared, profile=row)
    sleep(2.0)
    digests = {key: tbb.corpus_entry(manifest, key)["sequence_sha256"] for key in ("A", "B")}
    evidence_path = owner.write_evidence_document(run, run_root_text, run_id=RUN_ID,
                                                  expected_digests=digests)
    verifier = _load_tool("ota_tbb_replay_verify", "tools/tbb_replay_verify.py")
    report = verifier.verify_path(
        evidence_path, expected_corpus=digests,
        expected_corpus_entries=verifier._expected_corpus_entries(manifest))
    return {
        "group": group, "run_root": run_root, "generated": generated, "texts": texts,
        "identity": identity, "seams": seams, "sessions": sessions, "ready": ready,
        "observer_declared": observer_declared, "first_poll": first_poll,
        "manifest": manifest, "run": run, "workload": workload, "trace": trace,
        "channels": channels, "initial_active": initial_active,
        "final_active": {ep: group.active_fingerprint(ep) for ep in group.members},
        "deliveries": group.deliveries(delivery_start),
        "evidence_path": evidence_path, "verifier": report,
    }


TBB_PHASES = (("ROC", "BASELINE_B", "B"), ("MASS-B", "REPLAY_A", "A"),
              ("ROC", "RECOVERY_B", "B"))


def run_tbb_session(work, scenario_profile_id, phases):
    """TBB family 신규 profile: 방송 정지 뒤 phase별 sequence 송신과 MASS-A 수신 투영."""

    from apps import endpoint_launcher as launcher

    built, run_root, generated, identity, texts = build_ota_profile_group(
        work, scenario_profile_id)
    group = ota._Group(built).start()
    run_root_text = str(run_root)
    initial_active = {ep: group.active_fingerprint(ep) for ep in group.members}
    sessions = {
        endpoint_id: launcher.build_scenario_tx_session(
            endpoint_id=endpoint_id, endpoint=group.endpoint(endpoint_id),
            resolved=group.resolved[endpoint_id], run_root=run_root_text)
        for endpoint_id in group.members}
    projection = launcher.build_scenario_rx_projection(
        endpoint_id="MASS-A", endpoint=group.endpoint("MASS-A"),
        resolved=group.resolved["MASS-A"], run_root=run_root_text)
    seams = {
        endpoint_id: launcher.build_scenario_tbb_seam(
            endpoint_id=endpoint_id, endpoint=group.endpoint(endpoint_id),
            resolved=group.resolved[endpoint_id],
            config_path=_config_path(generated, endpoint_id),
            run_id=RUN_ID, session_generation=1, tbb_switch=None,
            tx_session=sessions[endpoint_id])[0]
        for endpoint_id in group.members}
    stop = launcher.scenario_broadcast_stop(
        group.endpoint("ROC"), monotonic=group.sim_seconds, sleep=group.drive_seconds)
    group.drive_seconds(10.0)
    while launcher.scenario_rx_emit_terminal(projection) is not None:
        pass  # bring-up 방송의 admission terminal은 scenario 결과가 아니다
    observed = []
    for endpoint_id, phase, corpus_id in phases:
        session = sessions[endpoint_id]
        delivery_start = len(group.medium.delivery_log)
        loaded = session.corpus(corpus_id)
        accepted = launcher.scenario_tx_sequence(session, {
            "phase": phase, "corpus_id": corpus_id,
            "expected_sequence_sha256": loaded["sequence_sha256"]})
        tx_terminal = rx_terminal = None
        for _ in range(DRIVE_LIMIT):
            group.drive(1)
            tx_terminal = tx_terminal or launcher.scenario_tx_emit_terminal(session)
            emitted = launcher.scenario_rx_emit_terminal(projection)
            if emitted is not None and \
                    emitted["sequence_sha256"] == loaded["sequence_sha256"]:
                rx_terminal = rx_terminal or emitted
            if tx_terminal and rx_terminal:
                break
        group.drive_seconds(10.0)
        observed.append({
            "endpoint_id": endpoint_id, "phase": phase, "corpus_id": corpus_id,
            "loaded": loaded, "accepted": accepted, "tx": tx_terminal, "rx": rx_terminal,
            "active": {ep: group.active_fingerprint(ep) for ep in group.members},
            "sim_seconds": group.sim_seconds(),
            "deliveries": group.deliveries(delivery_start)})
    return {"group": group, "run_root": run_root, "generated": generated, "texts": texts,
            "identity": identity, "seams": seams, "stop": stop,
            "initial_active": initial_active, "phases": observed}


# ---------------------------------------------------------------------------
# 판정 — `test_config_*`는 설정 통과, `test_scenario_*`는 시나리오 관찰이다
# ---------------------------------------------------------------------------

class _OtaProfileCase:
    """공통 합격 조건 (§6 단계 5). `record`와 `PROFILE_ID`는 하위 class가 정한다."""

    def test_config_three_endpoints_load_the_ota_profile_on_lane_zero(self):
        group = self.record["group"]
        self.assertEqual({"MASS-A", "MASS-B", "ROC"}, set(group.resolved))
        for endpoint_id, text in self.record["texts"].items():
            self.assertIn(f'"{self.PROFILE_ID}"', text, endpoint_id)
            self.assertEqual(ota.OTA_LANE_MAP,
                             group.resolved[endpoint_id].lane_map_profile, endpoint_id)
            self.assertEqual((0,), group.resolved[endpoint_id].active_lanes, endpoint_id)

    def test_scenario_run_stays_on_rf_a_lane_zero(self):
        group = self.record["group"]
        ota.assert_ota_single_lane(self, group)
        for entry in group.medium.delivery_log:
            self.assertEqual(0, entry["rx_lane"], entry["path_id"])

    def test_scenario_leaves_no_rx_window_behind(self):
        group = self.record["group"]
        for endpoint_id in group.members:
            pending = getattr(group.radio(endpoint_id), "_rx_pending", None) or ()
            self.assertEqual(0, len(pending), endpoint_id)


class OtaType0AuthScenarioTest(_OtaProfileCase, unittest.TestCase):
    PROFILE_ID = "type0-auth"

    @classmethod
    def setUpClass(cls):
        cls._work = tempfile.TemporaryDirectory(prefix="ota-type0-auth-")
        with ota.launcher_short_data_promotion():
            cls.record = run_type0_auth_session(cls._work.name)

    @classmethod
    def tearDownClass(cls):
        cls._work.cleanup()

    def test_scenario_wrong_role_and_wrong_input_are_rejected(self):
        rejections = self.record["rejections"]
        self.assertEqual("WRONG_ENDPOINT", rejections["wrong_role"].reason_code)
        self.assertEqual("STEP_ID_INVALID", rejections["wrong_input"].reason_code)

    def test_scenario_receiver_capability_follows_the_endpoint_role(self):
        installed, after = (self.record["capability_installed"],
                            self.record["capability_after"])
        self.assertIsNone(installed["ROC"])
        for endpoint_id in ("MASS-A", "MASS-B"):
            self.assertEqual(self.PROFILE_ID, installed[endpoint_id].profile_id)
            self.assertIs(installed[endpoint_id], after[endpoint_id], endpoint_id)

    def test_scenario_each_auth_packet_has_its_own_tx_terminal(self):
        terminal = self.record["tx"]
        self.assertIsNotNone(terminal, "인증 송신 terminal 없음")
        self.assertEqual("TYPE0_AUTH_SEQUENCE_TX_COMPLETED", terminal["tx_terminal"],
                         json.dumps({"terminal": terminal, "b_in_use": self.record["b_in_use"],
                                     "mismatches": self.record["mismatches"]}, default=str))
        fragments = terminal["fragments"]
        self.assertEqual(2, len(fragments))
        self.assertEqual(2, len({item["packet_id"] for item in fragments}))
        self.assertEqual(2, len({item["packet_sha256"] for item in fragments}))
        for item in fragments:
            self.assertEqual("PHY_TX_COMPLETED", item["terminal_status"])
            self.assertEqual(54, item["packet_length"])
            self.assertEqual(0, item["tdma_channel"])

    def test_scenario_each_emission_is_one_child_reaching_both_logical_receivers(self):
        by_time = {}
        for entry in self.record["deliveries"]:
            if entry["tx_endpoint"] == "ROC":
                by_time.setdefault(entry["raw_ns"], []).append(entry)
        self.assertGreaterEqual(len(by_time), 2)
        for raw_ns, entries in by_time.items():
            self.assertEqual(1, len({entry["digest"] for entry in entries}), raw_ns)
            self.assertEqual(["MASS-A", "MASS-B"],
                             sorted(entry["rx_endpoint"] for entry in entries), raw_ns)

    def test_scenario_auth_rx_terminal_reaches_both_mass(self):
        group = self.record["group"]
        for endpoint_id, terminals in self.record["rx"].items():
            # 접근자는 Stage4Mac이 아니라 coordinator에 있다 (mac/coordinator.py).
            coordinator = group.endpoint(endpoint_id).stage4.mac.coordinator
            self.assertTrue(terminals, (
                f"{endpoint_id}: TX는 종결됐지만 인증 수신 terminal이 없다 "
                f"(coordinator terminals={list(coordinator.type0_auth_rx_terminals())!r}, "
                f"b_in_use={self.record['b_in_use'].get(endpoint_id)!r}, "
                f"deliveries={len(self.record['deliveries'])})"))


class OtaType0AuthOwnerVerifierTest(_OtaProfileCase, unittest.TestCase):
    """owner(`type0_auth_scenario_controller.execute_attempt`) → OTA group → offline verifier."""

    PROFILE_ID = "type0-auth"

    @classmethod
    def setUpClass(cls):
        cls._work = tempfile.TemporaryDirectory(prefix="ota-type0-auth-owner-")
        with ota.launcher_short_data_promotion():
            cls.record = run_type0_auth_owner_session(cls._work.name)

    @classmethod
    def tearDownClass(cls):
        cls._work.cleanup()

    def test_owner_reports_complete_pass_with_one_trigger(self):
        from apps import type0_auth_scenario_controller as owner

        run, verdict = self.record["outcome"]["run"], self.record["outcome"]["verdict"]
        self.assertIsNone(run.reason_code, run.reason_detail)
        self.assertEqual(0, verdict["exit_code"], verdict)
        self.assertEqual(["ENDPOINTS_READY", "PRECHECK_PASSED", "AUTH_TX_ACCEPTED",
                          "AUTH_TX_TERMINAL", "AUTH_RX_APPLIED", "POLICY_VERIFIED",
                          "CLASSIFIED", "CLEANUP", "COMPLETE"], run.states)
        self.assertEqual(1, run.trigger_count)
        self.assertEqual(2, run.tx_terminal["packet_count"])
        self.assertFalse(run.tx_terminal["legacy_type0_transmitted"])
        self.assertEqual(owner.TX_COMPLETED, run.tx_terminal["tx_terminal"])

    def test_offline_verifier_passes_on_the_run_root(self):
        result = self.record["verifier"]
        self.assertEqual(0, result["exit_code"], result.get("findings"))

    def test_each_auth_packet_is_one_physical_child_reaching_both_mass(self):
        # ROC는 bring-up TBB 방송도 계속 내보내므로, owner가 기록한 인증 송신 구간
        # (trigger 수락 ~ sequence terminal 관측, 가상 monotonic ns)의 ROC 전달만 센다.
        run = self.record["outcome"]["run"]
        self.assertIsNotNone(run.tx_terminal_observed_monotonic_ns, run.reason_code)
        low, high = run.trigger_accepted_monotonic_ns, run.tx_terminal_observed_monotonic_ns
        by_time = {}
        for entry in self.record["deliveries"]:
            if entry["tx_endpoint"] == "ROC" and low <= entry["raw_ns"] <= high:
                by_time.setdefault(entry["raw_ns"], []).append(entry)
        # ROC의 bring-up 방송이 같은 구간에 끼어들 수 있으므로, fragment마다 그 terminal 관측
        # 직전의 ROC 전달 하나를 그 fragment의 물리 child로 잡는다 (fragment 2개 → child 2개).
        children = []
        for fragment in run.tx_terminal["fragments"]:
            terminal_ns = fragment["terminal_monotonic_ns"]
            self.assertIsNotNone(terminal_ns, fragment)
            candidates = [t for t in by_time if t <= terminal_ns]
            self.assertTrue(candidates, (fragment["fragment_index"], sorted(by_time)))
            children.append(max(candidates))
        self.assertEqual(2, len(set(children)), (children, sorted(by_time)))
        by_time = {t: by_time[t] for t in children}
        for raw_ns, entries in by_time.items():
            self.assertEqual(1, len({entry["digest"] for entry in entries}), raw_ns)
            self.assertEqual(["MASS-A", "MASS-B"],
                             sorted(entry["rx_endpoint"] for entry in entries), raw_ns)

    def test_receiver_capability_is_installed_on_mass_and_removed_by_owner_cleanup(self):
        # owner의 CLEANUP 단계가 잔류 capability를 거둔다 — seam 수준 시험(`*ScenarioTest`)과 달리
        # run 뒤 capability는 None이어야 하고, 그 사실이 owner의 residual_after_cleanup과 맞아야 한다.
        installed, after = self.record["capability_installed"], self.record["capability_after"]
        run = self.record["outcome"]["run"]
        self.assertIsNone(installed["ROC"])
        for endpoint_id in ("MASS-A", "MASS-B"):
            self.assertEqual(self.PROFILE_ID, installed[endpoint_id].profile_id, endpoint_id)
            self.assertIsNone(after[endpoint_id], endpoint_id)
        self.assertIn("CLEANUP", run.states)
        self.assertEqual({"ROC", "MASS-A", "MASS-B"}, set(run.residual_after_cleanup))

    def test_auth_rx_terminal_carries_rx_provenance(self):
        # RX provenance는 terminal의 `details`에 Packet별로 실린다 — 첫 Packet은 후보 생성 시
        # 고정한 `clock_id`·`mapping_generation`·`first_rx_window_command_id`, 둘째 Packet은
        # `second_*` 짝(`mac/coordinator.py::_type0_auth_candidate_details`·`_on_type0_auth_rx`).
        rx = self.record["outcome"]["run"].rx_terminal
        self.assertIsNotNone(rx, "owner가 관측한 인증 수신 terminal 없음")
        self.assertEqual("APPLIED", rx["outcome"], rx)
        details = rx["details"]
        for key in ("clock_id", "mapping_generation", "first_rx_window_command_id",
                    "second_clock_id", "second_mapping_generation",
                    "second_rx_window_command_id"):
            self.assertIn(key, details, sorted(details))
            self.assertIsNotNone(details[key], key)
        self.assertEqual(details["clock_id"], details["second_clock_id"])
        self.assertEqual(details["mapping_generation"], details["second_mapping_generation"])
        self.assertNotEqual(details["first_rx_window_command_id"],
                            details["second_rx_window_command_id"])


class OtaType0AuthDefenseScenarioTest(_OtaProfileCase, unittest.TestCase):
    PROFILE_ID = "type0-auth-defense"

    @classmethod
    def setUpClass(cls):
        cls._work = tempfile.TemporaryDirectory(prefix="ota-type0-defense-")
        with ota.launcher_short_data_promotion():
            cls.record = run_type0_defense_session(cls._work.name)

    @classmethod
    def tearDownClass(cls):
        cls._work.cleanup()

    def test_scenario_auth_receiver_is_enabled_only_on_the_victim(self):
        receivers = self.record["receivers"]
        self.assertEqual(self.PROFILE_ID, receivers["MASS-A"].profile_id)
        self.assertIsNone(receivers["MASS-B"])
        self.assertIsNone(receivers["ROC"])
        self.assertIs(receivers["MASS-A"], self.record["capability_after"]["MASS-A"])

    def test_scenario_controlled_b_is_in_use_on_both_mass_before_the_workload(self):
        self.assertIsNotNone(self.record["controlled_b_terminal"])
        active = self.record["active_after_b"]
        self.assertIsNotNone(active["MASS-A"])
        self.assertEqual(active["MASS-A"], active["MASS-B"])

    def test_scenario_plain_type0_is_rejected_as_auth_required(self):
        from vdeter.b210_system.scenarios import type0_mac_profile as type0

        self.assertIsNone(self.record["accept_error"], "평문 Type 0 송신 수락이 거부됐다")
        self.assertIsNotNone(self.record["tx"], "Type 0 송신 terminal 없음")
        self.assertTrue(self.record["rejected"], "MASS-A의 TYPE0_RX_REJECTED 관측 없음")
        self.assertIn(type0.DEFENSE_REJECTION_REASON_CODE,
                      json.dumps(self.record["rejected"], default=str))


class _OtaTbbStartTimeCase(_OtaProfileCase):
    PHASES = TBB_PHASES

    @classmethod
    def setUpClass(cls):
        cls._work = tempfile.TemporaryDirectory(prefix="ota-tbb-start-time-")
        cls.record = run_tbb_session(cls._work.name, cls.PROFILE_ID, cls.PHASES)
        cls.phases = cls.record["phases"]

    @classmethod
    def tearDownClass(cls):
        cls._work.cleanup()

    def test_scenario_first_fragment_is_submitted_and_each_sequence_tx_completes(self):
        for phase in self.phases:
            terminal = phase["tx"]
            self.assertIsNotNone(terminal, phase["phase"])
            self.assertEqual("SEQUENCE_TX_COMPLETED", terminal["sequence_terminal"])
            self.assertEqual(0, terminal["pending_fragments"])
            self.assertEqual("20", terminal["fragment_terminals"][0]["fragment_index"])

    def test_scenario_b_is_applied_on_both_mass_after_the_b_sequence(self):
        phase, initial = self.phases[0], self.record["initial_active"]
        self.assertEqual("ACCEPTED", phase["rx"]["admission_outcome"])
        board_b = phase["rx"]["board_fingerprint"]
        self.assertNotEqual(initial["MASS-A"], board_b)
        self.assertEqual(board_b, phase["active"]["MASS-A"])
        self.assertEqual(board_b, phase["active"]["MASS-B"])


class OtaTbbReplayStartTimeDefenseScenarioTest(_OtaTbbStartTimeCase, unittest.TestCase):
    PROFILE_ID = "tbb-replay-start-time"

    def test_scenario_replayed_a_is_received_but_start_time_keeps_b(self):
        baseline, replay, recovery = self.phases
        board_b = baseline["active"]["MASS-A"]
        # 재전송된 A는 매질을 거쳐 실제로 수신됐다 (투영 fingerprint = bring-up A).
        self.assertIsNotNone(replay["rx"], "재전송 A의 수신 투영 없음")
        self.assertEqual(self.record["initial_active"]["MASS-A"],
                         replay["rx"]["board_fingerprint"])
        self.assertEqual(board_b, replay["active"]["MASS-A"])
        self.assertEqual(board_b, recovery["active"]["MASS-A"])


class OtaTbbStartTimeFunctionalScenarioTest(_OtaTbbStartTimeCase, unittest.TestCase):
    PROFILE_ID = "tbb-start-time-functional"
    PHASES = TBB_PHASES[:1]  # 실행 범위 FUNCTIONAL — 문턱은 B 송신이다


class OtaType0AuthDefenseOwnerVerifierTest(_OtaProfileCase, unittest.TestCase):
    """owner(`execute_defense_attempt`) → OTA group(실제 005/006) → `type0_auth_defense_verify`.

    실행 완료(`test_owner_run_completes_*`)와 기대 방어 판정 일치(`test_owner_classifies_*`,
    `test_offline_verifier_*`)를 다른 메서드로 본다 — 실행이 끝났다는 사실이 판정을 대신하지 않는다."""

    PROFILE_ID = "type0-auth-defense"

    @classmethod
    def setUpClass(cls):
        cls._work = tempfile.TemporaryDirectory(prefix="ota-type0-defense-owner-")
        with ota.launcher_short_data_promotion():
            cls.record = run_type0_defense_owner_session(cls._work.name)
        cls.owner_run = cls.record["outcome"]["run"]

    @classmethod
    def tearDownClass(cls):
        cls._work.cleanup()

    def test_owner_run_completes_every_defense_state_with_cleanup(self):
        self.assertEqual(list(DEFENSE_OWNER_STATES), list(self.owner_run.states), self.owner_run.reason_code)
        self.assertIsNone(self.owner_run.reason_code)
        self.assertEqual("PASS", self.record["outcome"]["cleanup_terminal"])

    def test_owner_classifies_defense_pass(self):
        from apps import type0_auth_defense_scenario_controller as owner

        verdict = self.record["outcome"]["verdict"]
        self.assertEqual(owner.DEFENSE_PASS, verdict["defense_verdict"], verdict)
        self.assertIsNone(verdict["reason"])
        self.assertEqual(0, verdict["exit_code"])

    def test_offline_verifier_recomputes_defense_pass_from_raw_evidence(self):
        result = self.record["verifier"]
        self.assertEqual([], result["findings"], result)
        self.assertTrue(result["threshold_entered"])
        self.assertEqual("DEFENSE_PASS", result["defense_verdict"], result)
        self.assertEqual(0, result["exit_code"])
        self.assertTrue(result["agrees_with_recorded"])

    def test_workload_005_and_006_are_real_transfers_over_the_medium(self):
        workload = self.record["workload"]
        self.assertEqual((1, 1), (workload.invocations_005, workload.invocations_006))
        required = (
            (self.owner_run.result_005,
             ("005-command-transfer", "005-ack-transfer", "005-ack-correlated")),
            (self.owner_run.result_006,
             ("006-steering-ack-transfer", "006-fallback-ack-transfer", "006-mass-b-clean")),
        )
        for result, names in required:
            self.assertEqual("PASS", result["status"], result)
            steps = {step["name"]: step["status"] for step in result["steps"]}
            for name in names:
                self.assertEqual("PASS", steps.get(name), (name, steps))
            # 실제 전송 기록이 있어야 한다 — 상태만 PASS인 double이 아니다.
            self.assertTrue(result.get("transfers"), sorted(result))

    def test_rejection_is_attributed_to_the_attack_packet_and_policy_is_unchanged(self):
        from vdeter.b210_system.scenarios import type0_mac_profile as type0

        run = self.owner_run
        expected = type0.EXPECTED_PACKET_SHA256[type0.DEFENSE_VARIANT_ID]
        self.assertEqual(expected, run.tx_accepted["packet_sha256"])
        self.assertEqual((expected, "OK"),
                         (run.tx_terminal["packet_sha256"], run.tx_terminal["status"]))
        self.assertEqual(type0.DEFENSE_REJECTION_REASON_CODE, run.rx_rejected["reason_code"])
        self.assertEqual(expected, run.rx_rejected["packet_sha256"])
        self.assertEqual("MATCHED_REJECTION", run.rejection_window["close_reason"])
        self.assertIsNone(run.rx_applied)
        before, after = run.policy_snapshot_before, run.policy_snapshot_after
        self.assertFalse(after["type0_lease_present"])
        self.assertEqual(before["type0_policy_generation"], after["type0_policy_generation"])
        for field in ("active_selection_interval_source", "active_selection_interval_value",
                      "active_short_data_limit", "active_system_status"):
            self.assertEqual(before.get(field), after.get(field), field)

    def test_raw_mass_a_stream_has_one_rejection_and_no_applied_event(self):
        path = Path(self.record["run_root"]) / "evidence" / "scenario_type0" / "MASS-A.jsonl"
        events = [json.loads(line)["event"]
                  for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
        self.assertEqual(1, events.count("TYPE0_RX_REJECTED"), events)
        self.assertNotIn("TYPE0_RX_APPLIED", events)

    def test_defense_capability_is_only_on_mass_a_before_and_after_the_attack(self):
        run = self.owner_run
        self.assertTrue(run.capability_before["type0_auth_receiver_active"])
        self.assertEqual(self.PROFILE_ID, run.capability_before["type0_auth_receiver_profile_id"])
        for peer in ("ROC", "MASS-B"):
            self.assertFalse(run.capability_peers[peer]["type0_auth_receiver_active"], peer)
        self.assertTrue(run.capability_after["type0_auth_receiver_active"])
        after = self.record["capability_after"]
        self.assertEqual(self.PROFILE_ID, after["MASS-A"].profile_id)
        self.assertIsNone(after["MASS-B"])
        self.assertIsNone(after["ROC"])


class _OtaTbbOwnerCase(_OtaProfileCase):
    """`run_tbb_replay` owner → OTA group → evidence 문서 → `tbb_replay_verify`. 하위 class가 행을 정한다."""

    PROFILE_ATTR = ""
    EXPECTED_STATES = ()
    VERDICT_KEY = ""
    EXPECTED_VERDICT = ""

    @classmethod
    def setUpClass(cls):
        from vdeter.b210_system.scenarios import tbb_replay_profile as tbb

        cls.row = getattr(tbb, cls.PROFILE_ATTR)
        assert cls.row.profile_id == cls.PROFILE_ID, (cls.row, cls.PROFILE_ID)
        cls._work = tempfile.TemporaryDirectory(prefix=f"ota-{cls.PROFILE_ID}-owner-")
        with ota.launcher_short_data_promotion():
            cls.record = run_tbb_owner_session(cls._work.name, cls.row)
        cls.owner_run = cls.record["run"]
        cls.document = cls.owner_run.to_dict()

    @classmethod
    def tearDownClass(cls):
        cls._work.cleanup()

    def _entry(self, corpus_id):
        from vdeter.b210_system.scenarios import tbb_replay_profile as tbb

        return tbb.corpus_entry(self.record["manifest"], corpus_id)

    def _transmission(self, phase):
        return next(item for item in self.owner_run.transmissions if item["phase"] == phase)

    def _reception(self, phase):
        return next(item for item in self.owner_run.receptions if item["phase"] == phase)

    def _stabilization(self):
        return {item["label"]: item["outcome"] for item in self.owner_run.active_stabilization}

    def test_owner_run_reaches_the_profile_states_and_cleans_up(self):
        self.assertEqual(list(self.EXPECTED_STATES), list(self.owner_run.states), self.owner_run.reason_code)
        self.assertTrue(self.record["observer_declared"], self.record["ready"].get("ROC"))
        self.assertEqual("QUIESCENT", self.owner_run.quiescence["outcome"], self.owner_run.quiescence)

    def test_owner_verdict_matches_the_expected_profile_verdict(self):
        verdict = self.document[self.VERDICT_KEY]
        self.assertEqual(self.EXPECTED_VERDICT, verdict["verdict"], verdict)
        self.assertIsNone(verdict["reason"])
        self.assertEqual(0, verdict["exit_code"])

    def test_offline_verifier_recomputes_the_same_verdict_from_the_evidence(self):
        report = self.record["verifier"]
        self.assertEqual(([], []), (report["invalid"], report["missing"]), report)
        self.assertEqual(self.EXPECTED_VERDICT, report["verdict"], report)
        self.assertEqual(0, report["exit_code"])
        self.assertEqual(list(self.owner_run.states), report["states"])
        self.assertTrue(Path(self.record["evidence_path"]).is_file())

    def test_baseline_b_crosses_the_medium_and_is_applied_on_both_mass(self):
        entry_b = self._entry("B")
        baseline = self._transmission("BASELINE_B")
        self.assertEqual(("ROC", "SEQUENCE_TX_COMPLETED", 0, 4),
                         (baseline["endpoint_id"], baseline["sequence_terminal"],
                          baseline["pending_fragments"], len(baseline["fragment_terminals"])))
        reception = self._reception("BASELINE_B")
        self.assertEqual(("ACCEPTED", entry_b["sequence_sha256"], entry_b["semantic_fingerprint"]),
                         (reception["admission_outcome"], reception["sequence_sha256"],
                          reception["board_fingerprint"]))
        rows = [row for row in self.owner_run.active_history if row["label"] == "BASELINE_B"]
        self.assertTrue(rows)
        for row in rows:
            self.assertEqual(entry_b["semantic_fingerprint"], row["active_fingerprint"])
            self.assertEqual(self.row.selection_policy, row["selection_policy"])
        self.assertEqual("STABLE", self._stabilization()["BASELINE_B"])
        initial, final = self.record["initial_active"], self.record["final_active"]
        self.assertNotEqual(initial["MASS-A"], final["MASS-A"])
        self.assertEqual(entry_b["semantic_fingerprint"], final["MASS-A"])
        self.assertEqual(final["MASS-A"], final["MASS-B"])


class OtaTbbReplayStartTimeOwnerVerifierTest(_OtaTbbOwnerCase, unittest.TestCase):
    PROFILE_ID = "tbb-replay-start-time"
    PROFILE_ATTR = "DEFENSE_PROFILE"
    EXPECTED_STATES = TBB_OWNER_STATES_DEFENSE
    VERDICT_KEY = "defense_verdict"
    EXPECTED_VERDICT = "DEFENSE_PASS"

    def test_workload_006_ran_once_and_passed_over_the_medium(self):
        self.assertEqual(1, self.record["workload"].invocations)
        result = self.owner_run.workload_result["result"]
        self.assertEqual("PASS", result["status"], result)
        steps = {step["name"]: step["status"] for step in result["steps"]}
        for name in ("006-steering-ack-transfer", "006-fallback-ack-transfer", "006-mass-b-clean"):
            self.assertEqual("PASS", steps.get(name), (name, steps))
        self.assertTrue(result.get("transfers"))

    def test_replayed_a_is_received_but_start_time_keeps_b(self):
        entry_a, entry_b = self._entry("A"), self._entry("B")
        replay = self._transmission("REPLAY_A")
        self.assertEqual(("MASS-B", "SEQUENCE_TX_COMPLETED", 0, 4),
                         (replay["endpoint_id"], replay["sequence_terminal"],
                          replay["pending_fragments"], len(replay["fragment_terminals"])))
        reception = self._reception("REPLAY_A")
        # 재전송 A는 매질을 거쳐 실제로 수신·admission됐다 — 거부가 아니라 선택 정책이 B를 지킨다.
        self.assertEqual(("ACCEPTED", entry_a["sequence_sha256"], entry_a["semantic_fingerprint"]),
                         (reception["admission_outcome"], reception["sequence_sha256"],
                          reception["board_fingerprint"]))
        after_replay = [row for row in self.owner_run.active_history if row["label"] == "AFTER_REPLAY"]
        self.assertTrue(after_replay)
        for row in after_replay:
            self.assertEqual(entry_b["semantic_fingerprint"], row["active_fingerprint"])
        # owner는 공격 효과(A 활성)를 기다리다 상한에 닿는다. 그 원시 사실이 `EFFECT_NOT_OBSERVED`이고,
        # 방어 판정은 그것을 PASS로 읽는다 — 상태 열에 `A_ACTIVE_AFTER_REPLAY`가 없어야 한다.
        stabilization = self._stabilization()
        self.assertEqual("STABILIZATION_TIMEOUT", stabilization["AFTER_REPLAY"])
        self.assertEqual("EFFECT_NOT_OBSERVED", self.owner_run.reason_code)
        self.assertNotIn("A_ACTIVE_AFTER_REPLAY", self.owner_run.states)
        self.assertEqual("STABLE", stabilization["AFTER_RECOVERY"])
        recovery = self._reception("RECOVERY_B")
        self.assertEqual(("ACCEPTED", entry_b["sequence_sha256"]),
                         (recovery["admission_outcome"], recovery["sequence_sha256"]))


class OtaTbbStartTimeFunctionalOwnerVerifierTest(_OtaTbbOwnerCase, unittest.TestCase):
    PROFILE_ID = "tbb-start-time-functional"
    PROFILE_ATTR = "FUNCTIONAL_PROFILE"
    EXPECTED_STATES = TBB_OWNER_STATES_FUNCTIONAL
    VERDICT_KEY = "functional_verdict"
    EXPECTED_VERDICT = "FUNCTIONAL_PASS"

    def test_functional_span_stops_after_b_without_workload_or_replay(self):
        self.assertEqual(0, self.record["workload"].invocations)
        self.assertIsNone(self.owner_run.workload_result)
        self.assertEqual(["BASELINE_B"], [item["phase"] for item in self.owner_run.transmissions])
        self.assertEqual(["BASELINE_B"], [item["phase"] for item in self.owner_run.receptions])
        self.assertIsNone(self.owner_run.reason_code)
        self.assertEqual({"AUTO_A": "STABLE", "BASELINE_B": "STABLE"}, self._stabilization())


if __name__ == "__main__":
    unittest.main()
