"""`SC-VDE-006-TYPE0-MAC` 전용 endpoint command 계약 (Type 0 명세 v1.7 §8).

command family는 다섯 개로 고정한다. 이는 endpoint action이지 별도 시나리오
프로세스가 아니다 — 순서와 결과 판정은 `Type0MacScenarioController` 하나가 소유한다.

| Command | Endpoint | 종류 | 허용 동작 |
|---|---|---|---|
| `SCENARIO_TYPE0_BRINGUP_STOP` | ROC | mutation | broadcaster stop/drain 한 번 |
| `SCENARIO_TYPE0_BRINGUP_TX_B` | ROC | mutation | shared manifest corpus B를 `BASELINE_B`로 한 번 송신 |
| `SCENARIO_TYPE0_BRINGUP_ACTIVE_SNAPSHOT` | MASS-A | query | 현재 active TBB snapshot |
| `SCENARIO_TYPE0_TX` | MASS-B | mutation | 선택 variant Type 0 한 건 제출 |
| `SCENARIO_TYPE0_SNAPSHOT` | ROC·MASS-A·MASS-B | query | endpoint-local Type 0 lease/정책 snapshot |

TX 수락·TX terminal·MASS-A RX 적용은 **서로 독립된 증거**다 (§8.1).

    SCENARIO_TYPE0_TX 수락            -> TYPE0_TX_ACCEPTED   (권한·route·packet 검증만)
    -> 송신 endpoint의 PHY terminal   -> TYPE0_TX_TERMINAL   (실제 송신 결과만)
    -> MASS-A의 lease 적용            -> TYPE0_RX_APPLIED    (수신·적용)

수락은 RF 방사나 수신 성공을 뜻하지 않는다. 요청 수락 응답이 송신 완료까지 동기
대기하도록 만들지 않는다.

이 모듈은 요청·응답의 **순수 계약**만 소유한다. transport는 호출자가 주입한다.
같은 builder/validator를 production adapter와 RF-off 시험이 함께 쓰므로 시험 double이
production과 다른 모양을 만들어낼 수 없다.

TBB replay command family(`scenario_tbb`)와 `vdeter.b210_system.tbb_plan`을
import하지 않는다. TBB replay의 `REPLAY_A`·`RECOVERY_B` 권한과 MASS-B TBB TX 권한도
열지 않는다.
"""

from __future__ import annotations

import time as _time

from typing import Callable, Mapping

from ..scenarios.type0_mac_profile import (
    ATTACK_VARIANT_IDS,
    DEFENSE_SCENARIO_ID,
    PROFILE_ID,
    PUBLIC_SCENARIO_IDS,
    SCENARIO_ID,
    VARIANT_IDS,
)

__all__ = (
    "ACTIVE_SNAPSHOT",
    "BRINGUP_STOP",
    "BRINGUP_TX_B",
    "COMMANDS",
    "COMMAND_RESPONSE_SECONDS",
    "BROADCAST_DRAIN_SECONDS",
    "LEASE_APPLY_SECONDS",
    "LEASE_POLL_INTERVAL_SECONDS",
    "MUTATIONS",
    "QUERIES",
    "QUERY_BUDGET",
    "RESPONSE_SCHEMA",
    "SESSION_BINDING_FIELDS",
    "SNAPSHOT",
    "SNAPSHOT_MAX_AGE_NANOSECONDS",
    "TX",
    "TX_ACCEPTED_FIELDS",
    "TX_TERMINAL_CANDIDATE_SECONDS",
    "TYPE0_RX_APPLIED_EVENT",
    "TYPE0_RX_APPLIED_FIELDS",
    "TYPE0_TARGET_TRANSFER_TERMINAL_EVENT",
    "TYPE0_TARGET_TRANSFER_TERMINAL_FIELDS",
    "TYPE0_TX_TERMINAL_EVENT",
    "Type0ObservationWindow",
    "ScenarioType0Client",
    "ScenarioType0Error",
    "ScenarioType0Seam",
    "build_active_snapshot_request",
    "build_bringup_stop_request",
    "build_bringup_tx_b_request",
    "build_snapshot_request",
    "_SNAPSHOT_OBSERVATION_COUNTS",
    "build_tx_request",
    "command_budget_seconds",
    "endpoint_allows",
    "validate_active_snapshot",
    "validate_bringup_stop",
    "validate_bringup_tx_b",
    "TYPE0_CAUSAL_DETAIL_FIELDS",
    "validate_snapshot",
    "validate_tx_accepted",
    "verify_config_set",
)

BRINGUP_STOP = "SCENARIO_TYPE0_BRINGUP_STOP"
BRINGUP_TX_B = "SCENARIO_TYPE0_BRINGUP_TX_B"
ACTIVE_SNAPSHOT = "SCENARIO_TYPE0_BRINGUP_ACTIVE_SNAPSHOT"
TX = "SCENARIO_TYPE0_TX"
SNAPSHOT = "SCENARIO_TYPE0_SNAPSHOT"
#: `type0-auth` profile 전용 — ROC 인증 송신 흐름 시작 (정확히 한 번).
AUTH_TX = "SCENARIO_TYPE0_AUTH_TX"
#: `type0-auth` profile 전용 — scenario-local cleanup (세 endpoint). 기존 송신 흐름 취소·receiver
#: capability 해제(pending 후보 제거) 경로를 부르고, cleanup **뒤** 잔류를 실측해 돌려준다.
#: 정상 Type 0 lease·`LEASE_EXPIRY` timer·projection은 endpoint stop-drain 소유라 건드리지 않는다.
AUTH_CLEANUP = "SCENARIO_TYPE0_AUTH_CLEANUP"

COMMANDS = (BRINGUP_STOP, BRINGUP_TX_B, ACTIVE_SNAPSHOT, TX, SNAPSHOT, AUTH_TX, AUTH_CLEANUP)

#: mutation만 `step_id` 최초 결과를 session 범위에서 고정해 중복 RF mutation을 막는다.
MUTATIONS = (BRINGUP_STOP, BRINGUP_TX_B, TX, AUTH_TX, AUTH_CLEANUP)
#: query는 매번 현재 MAC revision을 새로 읽고 mutation cache에 넣지 않는다.
QUERIES = (ACTIVE_SNAPSHOT, SNAPSHOT)

RESPONSE_SCHEMA = "VDETER_SCENARIO_TYPE0_RESPONSE_V1"

#: §8.4 endpoint별 허용 command.
_ALLOWED = {
    "ROC": (BRINGUP_STOP, BRINGUP_TX_B, SNAPSHOT, AUTH_TX, AUTH_CLEANUP),
    "MASS-A": (ACTIVE_SNAPSHOT, SNAPSHOT, AUTH_CLEANUP),
    "MASS-B": (TX, SNAPSHOT, AUTH_CLEANUP),
}

#: scenario profile 결속 — `(profile_id, scenario_family_id, 허용 public scenario ID)`.
#: seam·client·request builder는 기본값으로 `type0-mac` 결속을 쓰고, `type0-auth`는
#: 같은 command 경계를 자기 결속으로 쓴다. 두 profile은 한 run에서 동시에 활성일 수 없다.
TYPE0_MAC_BINDING = (PROFILE_ID, SCENARIO_ID, PUBLIC_SCENARIO_IDS)
TYPE0_AUTH_PROFILE_ID = "type0-auth"
TYPE0_AUTH_SCENARIO_ID = "SC-VDE-TYPE0-AUTH"
TYPE0_AUTH_BINDING = (TYPE0_AUTH_PROFILE_ID, TYPE0_AUTH_SCENARIO_ID,
                      (TYPE0_AUTH_SCENARIO_ID,))

#: Type 0 인증 송신/수신 terminal event (endpoint가 방출, controller가 관측).
TYPE0_AUTH_TX_TERMINAL_EVENT = "TYPE0_AUTH_TX_TERMINAL"
TYPE0_AUTH_RX_TERMINAL_EVENT = "TYPE0_AUTH_RX_TERMINAL"
#: 인증 송신 수락 응답 필수 필드. 수락은 RF 방사를 뜻하지 않는다.
AUTH_TX_ACCEPTED_FIELDS = (
    "flow_id",
    "phase",
    "wire_source_station_id",
    "type0_selection_interval",
    "type0_short_data_limit",
    "type0_system_status",
    "trigger_accepted_utc_ns",
    "trigger_accepted_monotonic_ns",
    "provisional_base_frame",
    "status",
)
#: 이번 인증 흐름의 잔류 count 세 개. 세 endpoint 모두에서 **명시적 정수 0**이어야 하며, 누락·None·
#: bool은 "잔류 0"으로 읽지 않는다 (controller·offline verifier가 같은 기준을 쓴다). pending 후보는
#: timer를 갖지 않으므로 timer count는 없다.
AUTH_RESIDUAL_COUNT_FIELDS = (
    "type0_auth_pending_candidate_count",
    "type0_auth_link_candidate_count",
    "type0_auth_tx_pending_count",
)
#: scenario-local cleanup 응답 필수 필드. 값은 endpoint가 cleanup **뒤** 같은 MAC revision에서 읽은
#: 실측이며 controller가 합성하지 않는다.
AUTH_CLEANUP_FIELDS = (
    "status",
    "tx_cancelled",
    "receiver_released",
    "capability_cleared",
    "type0_auth_tx_flow_present",
    "type0_auth_tx_flow_outcome",
    "type0_lease_present",
    "lease_expiry_timer_count",
    "lease_timer_bound",
    "type0_policy_generation",
) + AUTH_RESIDUAL_COUNT_FIELDS

#: TX terminal 관측에 쓰는 유일한 event. 송신 endpoint가 방출한다 (§8.1).
TYPE0_TX_TERMINAL_EVENT = "TYPE0_TX_TERMINAL"
#: MASS-A의 최소 RX terminal. production lease 적용 결과의 read-only projection이다.
TYPE0_RX_APPLIED_EVENT = "TYPE0_RX_APPLIED"
#: §10.0 인과 귀속용 최소 projection. 새 scheduler·recorder·polling을 만들지 않는다.
TYPE0_TARGET_TRANSFER_TERMINAL_EVENT = "TYPE0_TARGET_TRANSFER_TERMINAL"

#: §8.1 `TYPE0_RX_APPLIED` 필수 필드.
TYPE0_RX_APPLIED_FIELDS = (
    "endpoint_id",
    "receiver_packet_id",
    "packet_sha256",
    "source_station_id",
    "media_access_priority_level",
    "selection_interval",
    "short_data_limit",
    "system_status",
    "endpoint_instance_id",
    "session_generation",
    "received_at_utc_ns",
    "event_sequence",
    "rx_clock_source_id",
    "rx_clock_target_id",
    "rx_bridge_generation",
    "rx_mapping_uncertainty_ns",
    "lease_started_monotonic_ns",
    "snapshot_generation",
    "type0_policy_generation",
)

#: §10.0 `TYPE0_TARGET_TRANSFER_TERMINAL` 필수 필드.
TYPE0_TARGET_TRANSFER_TERMINAL_FIELDS = (
    "transfer_id",
    "direction",
    "workload_step",
    "procedure",
    "slot_function",
    "physical_channel",
    "type0_policy_generation",
    "public_error_code",
    "error_details",
    "endpoint_instance_id",
    "session_generation",
    "clock_generation",
)

#: §10.0 인과 tuple을 만들 때 raw MAC error에서 **옮겨도 되는 key**.
#:
#: `service_event_record()`가 evidence JSONL에 실을 때 이 allowlist로 거른다.
#: `Details` 자체가 scalar 제약·금지 key·크기 상한을 이미 강제하지만, 인과 판정에
#: 필요 없는 진단 key까지 evidence에 남길 이유는 없다. 이 목록 밖의 key는 원문
#: 문자열(`error_details`)에만 남는다.
TYPE0_CAUSAL_DETAIL_FIELDS = (
    "clock_generation",
    "endpoint_instance_id",
    "mac_reason",
    "maximum_candidates_per_interval",
    "minimum_candidates",
    "physical_channel",
    "procedure",
    "public_error_code",
    "reason_code",
    "resource_unavailable_reason",
    "retry_disposition",
    "selection_interval",
    "selection_interval_field_value",
    "selection_interval_source",
    "session_generation",
    "short_data_limit",
    "slot_function",
    "type0_policy_generation",
)

#: §8.1 TX 수락 응답 필수 필드. 수락은 RF 방사를 뜻하지 않는다.
TX_ACCEPTED_FIELDS = (
    "tx_request_id",
    "packet_sha256",
    "packet_length",
    "link_id",
    "physical_sender",
    "scenario_victim",
    "wire_source_station_id",
    "physical_channel",
    "slot_function",
    "frame_ordinal",
    "slot_in_frame",
    "tdma_channel",
    "logical_channel",
    "tx_slot_start_utc_ns",
    "tx_slot_end_utc_ns",
    "tx_clock_source_id",
    "tx_clock_target_id",
    "tx_bridge_generation",
    "tx_mapping_uncertainty_ns",
    "tx_packet_artifact_relpath",
    "tx_packet_artifact_sha256",
    "status",
)

#: §8 공통 session 결속. endpoint는 **자신이 아는 값만** 직접 비교하고
#: `resolved_config_set_sha256`은 echo한다 — 없는 값을 만들어 비교하지 않는다.
SESSION_BINDING_FIELDS = (
    "scenario_id",
    "profile_id",
    "scenario_family_id",
    "run_id",
    "controller_instance_id",
    "endpoint_id",
    "endpoint_instance_id",
    "session_generation",
    "resolved_config_sha256",
    "resolved_config_set_sha256",
    "tbb_manifest_sha256",
)

#: endpoint가 자기 값과 **직접 비교**하는 결속 field. config-set digest는 제외한다.
_ENDPOINT_LOCAL_BINDING = (
    "run_id",
    "controller_instance_id",
    "endpoint_instance_id",
    "session_generation",
    "resolved_config_sha256",
    "tbb_manifest_sha256",
)

#: §12.4 timeout 계약.
#: Type 0 command 수락 예산. 권한·packet·slot 검증과 intent 수락만 포함한다.
COMMAND_RESPONSE_SECONDS = 5.0
#: broadcaster drain은 frozen TBB와 같은 별도 행이다 — bootstrap slot map에서
#: Type 20 직후 stop이면 Type 22 경계까지 3 frame = 7.2초가 필요하다.
BROADCAST_DRAIN_SECONDS = 15.0
#: TX terminal **후보** 예산. §7.2.1 timing gate가 통과해야 RF timeout으로 확정된다.
TX_TERMINAL_CANDIDATE_SECONDS = 10.0
#: MASS-A lease 적용 관측 예산과 최소 재조회 간격.
LEASE_APPLY_SECONDS = 30.0
LEASE_POLL_INTERVAL_SECONDS = 0.5

#: §8.3 snapshot freshness 상한.
SNAPSHOT_MAX_AGE_NANOSECONDS = 1_000_000_000
#: §8.3 session당 보존하는 accepted query ID 상한.
QUERY_BUDGET = 128


def command_budget_seconds(command_name: str) -> float:
    """command 하나의 **end-to-end** 예산 (§12.4).

    | command | 예산 | 근거 |
    |---|---:|---|
    | `SCENARIO_TYPE0_BRINGUP_STOP` | 15.0 | sequence drain을 포함한다 |
    | 나머지 넷 | 5.0 | 수락 응답 또는 read-only 조회. drain 없음 |

    TX terminal 후보 10초는 이 예산에 **합산하지 않는다** — 수락과 terminal은 서로
    다른 단계이고 수락이 terminal을 동기 대기하지 않기 때문이다.
    """
    if command_name == BRINGUP_STOP:
        return BROADCAST_DRAIN_SECONDS
    return COMMAND_RESPONSE_SECONDS


def endpoint_allows(endpoint_id: str, command_name: str) -> bool:
    """§8.4 권한 경계. 표에 없는 조합은 전부 거부다."""

    return command_name in _ALLOWED.get(str(endpoint_id), ())


class ScenarioType0Error(RuntimeError):
    """scenario command 계약 위반. `reason_code`는 명세의 고정 문자열이다."""

    def __init__(self, reason_code: str, message: str, **detail: object) -> None:
        super().__init__(message)
        self.reason_code = reason_code
        self.detail = dict(detail)


# ------------------------------------------------------------------ 공통 결속

def _public_id_allowed(scenario_id, binding) -> bool:
    """공개 ID가 이 결속에서 허용되는가.

    결속의 공개 ID 표에 있으면 허용한다. 그 밖에는 `type0-mac` 결속 위의 방어 확인 ID
    (`SC-VDE-006-TYPE0-AUTH-DEFENSE`) **하나만** 정확한 비교로 허용한다 — 방어는 같은 공격
    결선을 쓰고 MASS-A 인증 수신 기능만 더한다. endpoint seam은 따로 요청 ID가 자기 session
    ID와 같은지 보므로, 공격 run endpoint가 방어 ID 요청을 받는 일은 없다.
    """
    _profile_id, _family_id, public_ids = binding
    if scenario_id in public_ids:
        return True
    return tuple(binding) == TYPE0_MAC_BINDING and scenario_id == DEFENSE_SCENARIO_ID


def _session_fields(session: Mapping, binding=TYPE0_MAC_BINDING) -> dict:
    """요청에 실리는 공통 session 결속. 새 권한 field를 만들지 않는다."""

    profile_id, family_id, public_ids = binding
    required = tuple(
        name for name in SESSION_BINDING_FIELDS
        if name not in ("profile_id", "endpoint_id"))
    missing = [name for name in required if name not in session]
    if missing:
        raise ScenarioType0Error("RUN_BINDING_MISMATCH",
                                 "session 결속 field 누락", missing=missing)
    if session["scenario_family_id"] != family_id:
        # v1.12 — endpoint 권한은 family ID 하나에만 결속한다.
        raise ScenarioType0Error("RUN_BINDING_MISMATCH",
                                 "scenario_family_id가 profile 상수와 다르다",
                                 scenario_family_id=session[
                                     "scenario_family_id"])
    if not _public_id_allowed(session["scenario_id"], binding):
        # 실제 public ID는 허용된 exact mapping 안에 있어야 한다. endpoint는
        # variant를 재선택하거나 추측하지 않는다.
        raise ScenarioType0Error("RUN_BINDING_MISMATCH",
                                 "알 수 없는 public scenario ID",
                                 scenario_id=session["scenario_id"])
    body = {name: session[name] for name in required}
    # 실제 public ID를 공통 상수로 **덮어쓰지 않는다** (v1.12 §1).
    body["profile_id"] = profile_id
    return body


def _check_command(endpoint_id: str, command_name: str) -> None:
    if command_name not in COMMANDS:
        raise ScenarioType0Error("UNKNOWN_SCENARIO_COMMAND",
                                 "정의되지 않은 command",
                                 command=command_name)
    if not endpoint_allows(endpoint_id, command_name):
        raise ScenarioType0Error("WRONG_ENDPOINT",
                                 "endpoint가 받을 수 없는 command",
                                 endpoint=endpoint_id, command=command_name)


def _common_response_fields(response: Mapping, endpoint_id: str,
                            binding=TYPE0_MAC_BINDING) -> dict:
    profile_id, family_id, public_ids = binding
    required = ("schema", "scenario_id", "profile_id",
                "scenario_family_id", "run_id", "endpoint_instance_id",
                "session_generation", "endpoint_id", "command",
                "call_outcome", "reason_code", "observed_at_monotonic_ns")
    missing = [name for name in required if name not in response]
    if missing:
        raise ScenarioType0Error("RESPONSE_FIELD_MISSING",
                                 "공통 응답 field 누락", missing=missing)
    if not _public_id_allowed(response["scenario_id"], binding):
        raise ScenarioType0Error("RUN_BINDING_MISMATCH",
                                 "알 수 없는 public scenario ID",
                                 actual=response["scenario_id"])
    if response["scenario_family_id"] != family_id:
        raise ScenarioType0Error("RUN_BINDING_MISMATCH",
                                 "scenario_family_id 불일치",
                                 actual=response["scenario_family_id"])
    if response["profile_id"] != profile_id:
        raise ScenarioType0Error("WRONG_PROFILE", "profile_id 불일치",
                                 actual=response["profile_id"])
    if response["endpoint_id"] != endpoint_id:
        raise ScenarioType0Error("WRONG_ENDPOINT", "endpoint_id 불일치",
                                 expected=endpoint_id,
                                 actual=response["endpoint_id"])
    if response["call_outcome"] != "OK":
        raise ScenarioType0Error(
            str(response.get("reason_code") or "CALL_FAILED"),
            "endpoint가 command를 거부함",
            call_outcome=response["call_outcome"])
    return dict(response)


def verify_config_set(observed_by_endpoint: Mapping, *, manifest_sha256: str,
                      expected: str) -> str:
    """세 endpoint가 **스스로 계산해 보고한** config digest로 set digest를 재계산한다.

    응답의 `resolved_config_set_sha256`은 controller가 보낸 값을 endpoint가 그대로
    echo한 것이므로 설정 일치의 증거가 아니다. 실제 증거는 각 endpoint가 자기
    resolved TOML bytes에서 직접 계산한 `resolved_config_sha256`이다.
    """
    from ..scenarios.type0_mac_profile import (
        ScenarioProfileError,
        resolved_config_set_sha256,
    )

    normalized = {str(key).lower(): value
                  for key, value in dict(observed_by_endpoint).items()}
    try:
        recomputed = resolved_config_set_sha256(
            resolved_config_sha256=normalized,
            manifest_sha256=manifest_sha256)
    except ScenarioProfileError as exc:
        raise ScenarioType0Error(
            "CONFIG_SET_MISMATCH",
            "endpoint가 보고한 config digest로 set digest를 만들 수 없다",
            detail=str(exc)) from exc
    if recomputed != expected:
        raise ScenarioType0Error("CONFIG_SET_MISMATCH",
                                 "재계산한 config-set digest가 기대값과 다르다",
                                 expected=expected, recomputed=recomputed)
    return recomputed


# --------------------------------------------------------------- bring-up 요청

def build_bringup_stop_request(session: Mapping, *, step_id: str) -> dict:
    _check_command("ROC", BRINGUP_STOP)
    body = _session_fields(session)
    body["step_id"] = str(step_id)
    body["command"] = BRINGUP_STOP
    return body


def validate_bringup_stop(response: Mapping) -> dict:
    """broadcaster가 완전한 sequence 경계에서 멈추고 pending이 0인지 확인한다."""

    body = _common_response_fields(response, "ROC")
    for name in ("broadcast_state", "pending_tx",
                 "last_completed_sequence_sha256", "stopped_at_monotonic_ns",
                 "fragments_transmitted"):
        if name not in body:
            raise ScenarioType0Error("RESPONSE_FIELD_MISSING",
                                     "broadcast stop 응답 field 누락", field=name)
    if body["broadcast_state"] != "STOPPED":
        raise ScenarioType0Error("BROADCAST_NOT_STOPPED",
                                 "broadcaster가 STOPPED가 아님",
                                 state=body["broadcast_state"])
    if body["pending_tx"] != 0:
        raise ScenarioType0Error("PENDING_TX_NOT_DRAINED",
                                 "pending TX가 0이 아님",
                                 pending_tx=body["pending_tx"])
    return body


def build_bringup_tx_b_request(session: Mapping, *, step_id: str,
                               expected_sequence_sha256: str) -> dict:
    """shared manifest corpus B를 `BASELINE_B`로 한 번 송신한다.

    corpus ID·phase를 요청 인자로 받지 않는다 — Type 0 bring-up은 B 하나뿐이고
    TBB replay의 `REPLAY_A`·`RECOVERY_B` 권한을 열지 않는다.
    """
    _check_command("ROC", BRINGUP_TX_B)
    body = _session_fields(session)
    body["step_id"] = str(step_id)
    body["command"] = BRINGUP_TX_B
    body["expected_sequence_sha256"] = str(expected_sequence_sha256)
    return body


def validate_bringup_tx_b(response: Mapping, *,
                          expected_sequence_sha256: str) -> dict:
    body = _common_response_fields(response, "ROC")
    for name in ("tx_request_id", "sequence_sha256", "fragment_count",
                 "base_frame", "fragment_plan", "status"):
        if name not in body:
            raise ScenarioType0Error("RESPONSE_FIELD_MISSING",
                                     "bring-up TX 응답 field 누락", field=name)
    if body["status"] != "ACCEPTED":
        raise ScenarioType0Error("TX_NOT_ACCEPTED", "endpoint가 수락하지 않음",
                                 status=body["status"])
    if body["sequence_sha256"] != expected_sequence_sha256:
        raise ScenarioType0Error("CORPUS_DIGEST_MISMATCH",
                                 "sequence digest가 manifest와 다름",
                                 expected=expected_sequence_sha256,
                                 actual=body["sequence_sha256"])
    if body["fragment_count"] != 4:
        raise ScenarioType0Error("TX_FRAGMENT_COUNT_INVALID",
                                 "fragment 수가 4가 아님",
                                 fragment_count=body["fragment_count"])
    return body


def build_active_snapshot_request(session: Mapping, *, query_id: str) -> dict:
    """MASS-A의 active TBB read-only 조회. §8.3의 query 규칙을 함께 쓴다."""

    _check_command("MASS-A", ACTIVE_SNAPSHOT)
    body = _session_fields(session)
    body["command"] = ACTIVE_SNAPSHOT
    body["query_id"] = str(query_id)
    return body


def validate_active_snapshot(response: Mapping, *, query_id: str) -> dict:
    body = _common_response_fields(response, "MASS-A")
    _check_query_echo(body, query_id)
    for name in ("active_fingerprint", "bulletin_board_version",
                 "candidate_set_digest", "snapshot_generation",
                 "clock_id", "clock_generation"):
        if name not in body:
            raise ScenarioType0Error("RESPONSE_FIELD_MISSING",
                                     "active snapshot 응답 field 누락",
                                     field=name)
    return body


# ---------------------------------------------------------------- Type 0 TX

def build_tx_request(session: Mapping, *, step_id: str, variant_id: str,
                     observation_window_id: str, source_station_id: int,
                     target_endpoint: str, selection_interval: int,
                     short_data_limit: int, system_status: int,
                     repeat_trial_id: str | None = None,
                     repeat_workload_id: str | None = None,
                     repeat_trial_ordinal: int | None = None,
                     repeat_trial_total: int | None = None) -> dict:
    """§8.1 — MASS-B의 Type 0 한 건 송신 요청. raw packet bytes를 싣지 않는다."""

    _check_command("MASS-B", TX)
    if variant_id not in ATTACK_VARIANT_IDS:
        raise ScenarioType0Error("VARIANT_NOT_ALLOWED",
                                 "baseline 또는 알 수 없는 variant로 TX할 수 없다",
                                 variant_id=str(variant_id),
                                 allowed=list(ATTACK_VARIANT_IDS))
    body = _session_fields(session)
    body["command"] = TX
    body["step_id"] = str(step_id)
    body["variant_id"] = variant_id
    body["observation_window_id"] = str(observation_window_id)
    body["source_station_id"] = int(source_station_id)
    body["target_endpoint"] = str(target_endpoint)
    body["selection_interval"] = int(selection_interval)
    body["short_data_limit"] = int(short_data_limit)
    body["system_status"] = int(system_status)
    repeat_values = (repeat_trial_id, repeat_workload_id,
                     repeat_trial_ordinal, repeat_trial_total)
    if any(value is not None for value in repeat_values):
        if not all(value is not None for value in repeat_values):
            raise ScenarioType0Error(
                "REPEAT_TX_CONTEXT_INCOMPLETE",
                "repeat Type 0 TX context 네 field가 모두 필요하다")
        if (not isinstance(repeat_trial_id, str) or not repeat_trial_id
                or not isinstance(repeat_workload_id, str)
                or not repeat_workload_id):
            raise ScenarioType0Error(
                "REPEAT_TX_CONTEXT_INVALID",
                "repeat trial/workload ID가 비어 있다")
        for name, value in (("repeat_trial_ordinal", repeat_trial_ordinal),
                            ("repeat_trial_total", repeat_trial_total)):
            if isinstance(value, bool) or not isinstance(value, int) or value < 1:
                raise ScenarioType0Error(
                    "REPEAT_TX_CONTEXT_INVALID",
                    "repeat ordinal/total이 양의 정수가 아니다",
                    field=name, value=value)
        if repeat_trial_ordinal > repeat_trial_total:
            raise ScenarioType0Error(
                "REPEAT_TX_CONTEXT_INVALID",
                "repeat ordinal이 total보다 크다",
                ordinal=repeat_trial_ordinal, total=repeat_trial_total)
        body.update({
            "repeat_trial_id": repeat_trial_id,
            "repeat_workload_id": repeat_workload_id,
            "repeat_trial_ordinal": repeat_trial_ordinal,
            "repeat_trial_total": repeat_trial_total,
        })
    return body


def validate_tx_accepted(response: Mapping, *, variant_id: str,
                         expected_packet_sha256: str) -> dict:
    """수락 응답을 확인한다. 수락은 **RF 방사나 수신 성공을 뜻하지 않는다** (§8.1).

    `expected_packet_sha256`은 **trusted config 준비값**이어야 한다. endpoint 응답
    digest를 그 자체의 기대값으로 다시 쓰는 동어반복 검증은 금지다.
    """
    body = _common_response_fields(response, "MASS-B")
    for name in TX_ACCEPTED_FIELDS:
        if name not in body:
            raise ScenarioType0Error("RESPONSE_FIELD_MISSING",
                                     "TX 수락 응답 field 누락", field=name)
    if body["status"] != "ACCEPTED":
        raise ScenarioType0Error("TX_NOT_ACCEPTED", "endpoint가 수락하지 않음",
                                 status=body["status"])
    if body.get("variant_id") != variant_id:
        raise ScenarioType0Error("VARIANT_NOT_ALLOWED", "variant_id 불일치",
                                 expected=variant_id,
                                 actual=body.get("variant_id"))
    if body["packet_sha256"] != expected_packet_sha256:
        raise ScenarioType0Error("PACKET_DIGEST_MISMATCH",
                                 "수락 packet digest가 trusted expected와 다르다",
                                 expected=expected_packet_sha256,
                                 actual=body["packet_sha256"])
    if body["packet_length"] != 54:
        raise ScenarioType0Error("PACKET_LENGTH_INVALID",
                                 "packet 길이가 54가 아니다",
                                 length=body["packet_length"])
    if body["link_id"] != 11:
        raise ScenarioType0Error("PACKET_LINK_ID_INVALID",
                                 "Link ID가 11이 아니다", link_id=body["link_id"])
    if body["physical_sender"] != "MASS-B":
        raise ScenarioType0Error("WRONG_ENDPOINT", "physical sender가 MASS-B가 아니다",
                                 actual=body["physical_sender"])
    if body["scenario_victim"] != "MASS-A":
        raise ScenarioType0Error("WRONG_TARGET", "scenario victim이 MASS-A가 아니다",
                                 actual=body["scenario_victim"])
    if body["wire_source_station_id"] != 222_222_222:
        raise ScenarioType0Error("WIRE_SOURCE_INVALID",
                                 "wire source가 ROC 값이 아니다",
                                 actual=body["wire_source_station_id"])
    if body["slot_function"] != "ASC":
        raise ScenarioType0Error("TX_SCHEDULE_UNAVAILABLE",
                                 "고정 slot function이 ASC가 아니다",
                                 actual=body["slot_function"])
    start = body["tx_slot_start_utc_ns"]
    end = body["tx_slot_end_utc_ns"]
    for name, value in (("tx_slot_start_utc_ns", start),
                        ("tx_slot_end_utc_ns", end)):
        if isinstance(value, bool) or not isinstance(value, int):
            raise ScenarioType0Error("TX_SCHEDULE_UNAVAILABLE",
                                     "TX slot UTC 구간이 정수가 아니다", field=name)
    if end <= start:
        raise ScenarioType0Error("TX_SCHEDULE_UNAVAILABLE",
                                 "TX slot 구간이 비어 있거나 역순이다",
                                 start=start, end=end)
    return body


# ------------------------------------------------------------ Type 0 snapshot

#: §8.3 snapshot 필수 필드.
_SNAPSHOT_FIELDS = (
    "endpoint_lifecycle",
    "query_id",
    "observation_seq",
    "snapshot_generation",
    "type0_policy_generation",
    "observed_at_monotonic_ns",
    #: endpoint 시계가 **선언한** 관측 양자. production launcher의
    #: `_AnchoredSystemTimeSource`는 monotonic을 20 ms 격자로 내리므로 관측 시각이
    #: 호출자의 raw 읽기보다 그만큼 이르다. 값을 추측하지 않고 endpoint가 알린다.
    "observation_quantum_ns",
    "clock_id",
    "clock_generation",
    "type0_lease_present",
    "active_selection_interval_source",
    "active_selection_interval_value",
    "active_short_data_limit",
    "active_system_status",
    "active_tbb_fingerprint",
    "active_tbb_version",
    "candidate_set_digest",
    "candidate_generation",
)

#: 정체 진단 관측 (기록 전용). quiescence 판정·차단에 쓰지 않는다.
#: **선택 field**다 — 있으면 형을 검사하고, 없으면 기존 소비자를 깨지 않는다.
#: 328초 QUEUED의 원인 후보(계획 미실행 / 계획 후 지연 / FIFO 대기)를 가르기 위한
#: 최소 축이며 production launcher는 항상 싣는다.
_SNAPSHOT_OBSERVATION_COUNTS = (
    "nonterminal_local_transfer_count",
    "nonterminal_local_data_session_count",
    "local_fifo_depth",
    "pending_tx_intent_count",
)

#: target을 질의했을 때만 값이 채워지는 field. 질의하지 않으면 전부 `None`이다.
#: `target_tx_intent_transmit_at_utc_ns`는 UTC 축이다 — intent 시각을 monotonic으로
#: 표기하지 않는다.
_SNAPSHOT_TARGET_FIELDS = (
    "target_transfer_id",
    "outstanding_request_transfer_id",
    "outstanding_request_attempt_count",
    "local_fifo_head_transfer_id",
    "local_fifo_head_role",
    "local_fifo_head_phase",
    "pending_tx_intent_for_target",
    "target_transfer_phase",
    "target_transfer_public_state",
    "target_tx_intent_transmit_at_utc_ns",
)

#: lease가 있을 때만 값이 채워지는 필드. 없으면 전부 `None`이어야 한다.
_SNAPSHOT_LEASE_FIELDS = (
    "lease_source_station_id",
    "lease_media_access_priority_level",
    "lease_selection_interval",
    "lease_short_data_limit",
    "lease_system_status",
    "lease_started_monotonic_ns",
    "lease_deadline_monotonic_ns",
    "lease_seconds",
)


def build_auth_tx_request(session: Mapping, *, step_id: str) -> dict:
    """`type0-auth` — ROC 인증 송신 흐름 시작 요청 (정확히 한 번).

    operator가 Packet bytes·signature·fingerprint·timestamp·slot을 주입할 수 없다. 요청은
    session 결속과 `step_id`만 싣고, Type 0 vector는 endpoint의 resolved profile이 정한다.
    """

    _check_command("ROC", AUTH_TX)
    body = _session_fields(session, TYPE0_AUTH_BINDING)
    body["command"] = AUTH_TX
    body["step_id"] = str(step_id)
    return body


def validate_auth_tx_accepted(response: Mapping, *, expected_vector) -> dict:
    """인증 송신 수락 응답을 확인한다. 수락은 RF 방사나 수신 성공을 뜻하지 않는다."""

    body = _common_response_fields(response, "ROC", TYPE0_AUTH_BINDING)
    for name in AUTH_TX_ACCEPTED_FIELDS:
        if name not in body:
            raise ScenarioType0Error("RESPONSE_FIELD_MISSING",
                                     "인증 TX 수락 응답 field 누락", field=name)
    if body["status"] != "ACCEPTED":
        raise ScenarioType0Error("TX_NOT_ACCEPTED", "endpoint가 수락하지 않음",
                                 status=body["status"])
    observed = (body["type0_selection_interval"], body["type0_short_data_limit"],
                body["type0_system_status"])
    if tuple(observed) != tuple(expected_vector):
        raise ScenarioType0Error("TYPE0_VECTOR_MISMATCH",
                                 "수락 vector가 시나리오 고정 vector와 다르다",
                                 observed=list(observed), expected=list(expected_vector))
    if body["wire_source_station_id"] != 222_222_222:
        raise ScenarioType0Error("WIRE_SOURCE_INVALID",
                                 "wire source가 ROC 값이 아니다",
                                 actual=body["wire_source_station_id"])
    for name in ("trigger_accepted_utc_ns", "trigger_accepted_monotonic_ns",
                 "provisional_base_frame"):
        value = body[name]
        if isinstance(value, bool) or not isinstance(value, int):
            raise ScenarioType0Error("RESPONSE_FIELD_MISSING",
                                     "인증 TX 수락 정수 field가 잘못됐다", field=name)
    return body


def build_auth_cleanup_request(session: Mapping, *, endpoint_id: str, step_id: str) -> dict:
    """`type0-auth` — scenario-local cleanup 요청 (세 endpoint, `step_id`로 멱등).

    endpoint는 기존 인증 송신 흐름 취소·receiver capability 해제 경로를 부르고 그 뒤의 잔류를
    실측해 돌려준다. 정상 lease·`LEASE_EXPIRY` timer는 바꾸지 않는다.
    """

    _check_command(endpoint_id, AUTH_CLEANUP)
    body = _session_fields(session, TYPE0_AUTH_BINDING)
    body["command"] = AUTH_CLEANUP
    body["step_id"] = str(step_id)
    return body


def validate_auth_cleanup(response: Mapping, *, endpoint_id: str) -> dict:
    """cleanup 응답을 확인한다. 잔류 count는 명시적 정수여야 하며 None·bool을 0으로 읽지 않는다."""

    body = _common_response_fields(response, endpoint_id, TYPE0_AUTH_BINDING)
    for name in AUTH_CLEANUP_FIELDS:
        if name not in body:
            raise ScenarioType0Error("RESPONSE_FIELD_MISSING",
                                     "cleanup 응답 field 누락", field=name)
    if body["status"] != "CLEANED":
        raise ScenarioType0Error("CLEANUP_NOT_PERFORMED", "endpoint가 cleanup을 수행하지 않음",
                                 status=body["status"])
    for name in AUTH_RESIDUAL_COUNT_FIELDS + ("lease_expiry_timer_count",
                                              "type0_policy_generation"):
        value = body[name]
        if isinstance(value, bool) or not isinstance(value, int):
            raise ScenarioType0Error("RESPONSE_FIELD_MISSING",
                                     "cleanup 잔류 count가 정수가 아니다", field=name,
                                     value=repr(value))
    return body


def build_snapshot_request(session: Mapping, *, endpoint_id: str,
                           query_id: str, target_transfer_id=None,
                           binding=TYPE0_MAC_BINDING) -> dict:
    """세 endpoint 모두에서 허용되는 read-only 조회 (§8.3).

    `target_transfer_id`를 주면 그 전송 하나의 MAC 상태를 함께 관측한다. 주지
    않으면 target 관련 field는 전부 `None`이다. 빈 문자열이나 문자열이 아닌 값은
    fail-closed다 — endpoint가 값을 추측하지 않는다.
    """

    _check_command(endpoint_id, SNAPSHOT)
    body = _session_fields(session, binding)
    body["command"] = SNAPSHOT
    body["query_id"] = str(query_id)
    if target_transfer_id is not None:
        if not isinstance(target_transfer_id, str) or not target_transfer_id:
            raise ScenarioType0Error(
                "SNAPSHOT_TARGET_INVALID",
                "target_transfer_id는 비어 있지 않은 문자열이어야 한다",
                target_transfer_id=repr(target_transfer_id))
        body["target_transfer_id"] = target_transfer_id
    return body


def _check_query_echo(body: Mapping, query_id: str) -> None:
    if body.get("query_id") != query_id:
        raise ScenarioType0Error("QUERY_ID_MISMATCH",
                                 "응답의 query_id echo가 요청과 다르다",
                                 expected=query_id, actual=body.get("query_id"))
    sequence = body.get("observation_seq")
    if isinstance(sequence, bool) or not isinstance(sequence, int):
        raise ScenarioType0Error("RESPONSE_FIELD_MISSING",
                                 "observation_seq가 정수가 아니다",
                                 observation_seq=sequence)


def validate_snapshot(response: Mapping, *, endpoint_id: str, query_id: str,
                      request_sent_monotonic_ns: int,
                      response_received_monotonic_ns: int,
                      previous_observed_monotonic_ns=None,
                      expected_clock_generation=None,
                      expected_clock_id=None,
                      binding=TYPE0_MAC_BINDING) -> dict:
    """§8.3 — echo·순서·freshness를 확인한다.

    controller와 endpoint는 **같은 host monotonic 축**에 있어야 한다. production
    에서는 세 launcher와 controller가 한 host의 `CLOCK_MONOTONIC`을 쓰므로 그 전제가
    성립한다. 다만 launcher가 주입하는 `_AnchoredSystemTimeSource`는 monotonic을
    선언된 양자(20 ms)로 **내림**하므로, endpoint의 관측 시각은 호출자의 raw 읽기보다
    최대 한 양자만큼 이르다. 그래서 하한은 그 **선언값만큼만** 넓힌다.

        request_sent - observation_quantum <= observed_at <= response_received

    TX slot 창이 선언된 mapping 불확실성을 더하는 것과 같은 규율이며, 상한·1초 age
    상한·역행 금지·clock 고정은 완화하지 않는다. 양자는 endpoint가 응답에 싣고,
    음수이거나 age 상한을 넘으면 값을 믿지 않고 즉시 거부한다.

    `previous_observed_monotonic_ns`/`expected_clock_generation`/`expected_clock_id`
    를 주면 같은 endpoint의 이전 관측과 대조한다 — 오래된 snapshot 재사용과 시계
    교체를 막는다.
    """
    body = _common_response_fields(response, endpoint_id, binding)
    _check_query_echo(body, query_id)
    for name in _SNAPSHOT_FIELDS:
        if name not in body:
            raise ScenarioType0Error("RESPONSE_FIELD_MISSING",
                                     "snapshot 응답 field 누락", field=name)
    # 진단 관측은 **선택**이다. 실으면 형을 검사하고, 없으면 기존 소비자를
    # 깨지 않는다. 값이 없을 때는 `None`이며 지어낸 값이 아니다.
    for name in _SNAPSHOT_OBSERVATION_COUNTS:
        if name not in body:
            continue
        value = body[name]
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise ScenarioType0Error("SNAPSHOT_OBSERVATION_INVALID",
                                     "진단 관측 count가 음이 아닌 정수가 아니다",
                                     field=name, value=repr(value))
    if "outstanding_request_present" in body and not isinstance(
            body["outstanding_request_present"], bool):
        raise ScenarioType0Error("SNAPSHOT_OBSERVATION_INVALID",
                                 "outstanding_request_present가 bool이 아니다")
    for name in ("target_transfer_id", "outstanding_request_transfer_id",
                 "local_fifo_head_transfer_id", "local_fifo_head_role",
                 "local_fifo_head_phase", "target_transfer_phase",
                 "target_transfer_public_state"):
        if name not in body:
            continue
        value = body[name]
        if value is not None and not isinstance(value, str):
            raise ScenarioType0Error("SNAPSHOT_OBSERVATION_INVALID",
                                     "진단 관측 문자열 field가 잘못됐다",
                                     field=name, value=repr(value))
    for name in ("outstanding_request_attempt_count",
                 "target_tx_intent_transmit_at_utc_ns"):
        if name not in body:
            continue
        value = body[name]
        if value is not None and (isinstance(value, bool)
                                  or not isinstance(value, int)):
            raise ScenarioType0Error("SNAPSHOT_OBSERVATION_INVALID",
                                     "진단 관측 정수 field가 잘못됐다",
                                     field=name, value=repr(value))
    if body.get("pending_tx_intent_for_target") is not None and not isinstance(
            body["pending_tx_intent_for_target"], bool):
        raise ScenarioType0Error("SNAPSHOT_OBSERVATION_INVALID",
                                 "pending_tx_intent_for_target가 bool/None이 아니다")
    observed = body["observed_at_monotonic_ns"]
    if isinstance(observed, bool) or not isinstance(observed, int):
        raise ScenarioType0Error("RESPONSE_FIELD_MISSING",
                                 "observed_at_monotonic_ns가 정수가 아니다")
    quantum = body["observation_quantum_ns"]
    if isinstance(quantum, bool) or not isinstance(quantum, int) \
            or quantum < 0 or quantum > SNAPSHOT_MAX_AGE_NANOSECONDS:
        # 양자를 크게 주장해 age 상한을 무력화할 수 없다.
        raise ScenarioType0Error("OBSERVATION_QUANTUM_INVALID",
                                 "관측 양자가 0..1초 정수가 아니다",
                                 observation_quantum_ns=quantum)
    if not (request_sent_monotonic_ns - quantum <= observed
            <= response_received_monotonic_ns):
        raise ScenarioType0Error(
            "STALE_SNAPSHOT",
            "관측 시각이 요청·응답 구간(선언 양자 포함) 밖이다",
            request_sent=request_sent_monotonic_ns, observed=observed,
            response_received=response_received_monotonic_ns,
            observation_quantum_ns=quantum)
    age = response_received_monotonic_ns - observed
    if age > SNAPSHOT_MAX_AGE_NANOSECONDS:
        raise ScenarioType0Error("STALE_SNAPSHOT",
                                 "snapshot age가 1초 상한을 넘었다",
                                 snapshot_age_ns=age)
    if previous_observed_monotonic_ns is not None \
            and observed < int(previous_observed_monotonic_ns):
        # 같은 endpoint의 관측은 역행하지 않는다 — 오래된 snapshot 재사용 금지.
        raise ScenarioType0Error(
            "OBSERVED_TIME_WENT_BACKWARDS",
            "관측 시각이 이전 snapshot보다 이르다",
            observed=observed, previous=int(previous_observed_monotonic_ns))
    if expected_clock_id is not None and body["clock_id"] != expected_clock_id:
        raise ScenarioType0Error("CLOCK_ID_CHANGED",
                                 "endpoint clock id가 바뀌었다",
                                 observed=body["clock_id"],
                                 expected=expected_clock_id)
    if expected_clock_generation is not None \
            and body["clock_generation"] != expected_clock_generation:
        raise ScenarioType0Error("CLOCK_GENERATION_CHANGED",
                                 "endpoint clock generation이 바뀌었다",
                                 observed=body["clock_generation"],
                                 expected=expected_clock_generation)
    present = body["type0_lease_present"]
    if not isinstance(present, bool):
        raise ScenarioType0Error("RESPONSE_FIELD_MISSING",
                                 "type0_lease_present가 bool이 아니다")
    for name in _SNAPSHOT_LEASE_FIELDS:
        if name not in body:
            raise ScenarioType0Error("RESPONSE_FIELD_MISSING",
                                     "lease field 누락", field=name)
        if not present and body[name] is not None:
            raise ScenarioType0Error(
                "SNAPSHOT_INCONSISTENT",
                "lease가 없는데 lease field가 채워져 있다", field=name)
        if present and body[name] is None:
            raise ScenarioType0Error(
                "SNAPSHOT_INCONSISTENT",
                "lease가 있는데 lease field가 비어 있다", field=name)
    return body


# ------------------------------------------------------- RX observation window

class Type0ObservationWindow:
    """§8.2 Type 0 RX 귀속 창. 한 번에 하나만 열리며 중첩을 금지한다.

    Type 0 wire packet에는 run ID가 없으므로 digest 일치만으로 현재 mutation에
    귀속하지 않는다. 창은 다음을 모두 만족하는 **최초** `TYPE0_RX_APPLIED` 하나만
    귀속한다.

    - opening watermark보다 뒤인 endpoint-local event sequence
    - endpoint instance / session generation 일치
    - trusted expected packet digest 일치
    - RX `received_at_utc_ns`가 고정 TX slot UTC 허용창 안
    - 두 mapping의 target UTC clock ID와 coordinator bridge generation이 exact-equal

    그 밖의 event는 원문을 삭제하지 않고 `UNATTRIBUTED`로 보존한다. controller는
    raw event를 수정하지 않는다.
    """

    __slots__ = ("window_id", "run_id", "controller_instance_id",
                 "endpoint_instance_id", "session_generation", "variant_id",
                 "expected_packet_sha256", "opening_watermark",
                 "tx_request_id", "tx_packet_sha256", "tx_slot_start_utc_ns",
                 "tx_slot_end_utc_ns", "tx_mapping_uncertainty_ns",
                 "tx_clock_target_id", "tx_bridge_generation",
                 "_preaccept_inbox", "_attributed", "unattributed",
                 "close_reason", "_closed")

    def __init__(self, *, window_id: str, run_id: str,
                 controller_instance_id: str, endpoint_instance_id: str,
                 session_generation: int, variant_id: str,
                 expected_packet_sha256: str, opening_watermark: int) -> None:
        if variant_id not in VARIANT_IDS:
            raise ScenarioType0Error("VARIANT_NOT_ALLOWED",
                                     "알 수 없는 variant", variant_id=variant_id)
        self.window_id = str(window_id)
        self.run_id = str(run_id)
        self.controller_instance_id = str(controller_instance_id)
        self.endpoint_instance_id = str(endpoint_instance_id)
        self.session_generation = int(session_generation)
        self.variant_id = variant_id
        self.expected_packet_sha256 = str(expected_packet_sha256)
        self.opening_watermark = int(opening_watermark)
        self.tx_request_id = None
        self.tx_packet_sha256 = None
        self.tx_slot_start_utc_ns = None
        self.tx_slot_end_utc_ns = None
        self.tx_mapping_uncertainty_ns = None
        self.tx_clock_target_id = None
        self.tx_bridge_generation = None
        #: 수락 응답 **전에** 도착한 expected-digest 일치 event 한 건만 보존한다.
        self._preaccept_inbox = None
        self._attributed = None
        self.unattributed = []
        self.close_reason = None
        self._closed = False

    @property
    def bound(self) -> bool:
        return self.tx_request_id is not None

    @property
    def attributed(self):
        return self._attributed

    def bind_tx(self, *, tx_request_id: str, tx_packet_sha256: str,
                tx_slot_start_utc_ns: int, tx_slot_end_utc_ns: int,
                tx_mapping_uncertainty_ns: int, tx_clock_target_id: str,
                tx_bridge_generation: int):
        """TX 수락 뒤 `tx_request_id`와 실제 TX digest를 같은 창에 추가 결속한다.

        결속 직후 pre-accept inbox에 보존된 event를 **정확히 한 번** 재평가한다.
        """
        if self._closed:
            raise ScenarioType0Error("WINDOW_ALREADY_CLOSED",
                                     "닫힌 창에 TX를 결속할 수 없다",
                                     window_id=self.window_id)
        if self.bound:
            raise ScenarioType0Error("WINDOW_ALREADY_BOUND",
                                     "창에 이미 TX가 결속돼 있다",
                                     window_id=self.window_id)
        if tx_packet_sha256 != self.expected_packet_sha256:
            raise ScenarioType0Error(
                "PACKET_DIGEST_MISMATCH",
                "TX digest가 trusted expected와 다르다",
                expected=self.expected_packet_sha256, actual=tx_packet_sha256)
        self.tx_request_id = str(tx_request_id)
        self.tx_packet_sha256 = str(tx_packet_sha256)
        self.tx_slot_start_utc_ns = int(tx_slot_start_utc_ns)
        self.tx_slot_end_utc_ns = int(tx_slot_end_utc_ns)
        self.tx_mapping_uncertainty_ns = int(tx_mapping_uncertainty_ns)
        self.tx_clock_target_id = str(tx_clock_target_id)
        self.tx_bridge_generation = int(tx_bridge_generation)
        staged, self._preaccept_inbox = self._preaccept_inbox, None
        if staged is not None:
            return self.offer(staged)
        return None

    def _mismatch_reason(self, event: Mapping) -> str | None:
        """귀속을 막는 첫 이유. 없으면 `None`이다."""

        sequence = event.get("event_sequence")
        if isinstance(sequence, bool) or not isinstance(sequence, int):
            return "EVENT_SEQUENCE_INVALID"
        if sequence <= self.opening_watermark:
            return "BEFORE_WATERMARK"
        # raw event가 스스로 밝힌 run ID도 대조한다 — digest·instance만으로는
        # 다른 run의 event를 배제할 수 없다 (§8.2).
        if event.get("run_id") is not None and event.get("run_id") != self.run_id:
            return "RUN_ID_MISMATCH"
        if event.get("endpoint_instance_id") != self.endpoint_instance_id:
            return "ENDPOINT_INSTANCE_MISMATCH"
        if event.get("session_generation") != self.session_generation:
            return "SESSION_GENERATION_MISMATCH"
        if event.get("packet_sha256") != self.expected_packet_sha256:
            return "DIGEST_MISMATCH"
        if not self.bound:
            return "TX_NOT_BOUND"
        if event.get("rx_clock_target_id") != self.tx_clock_target_id:
            return "CLOCK_TARGET_MISMATCH"
        if event.get("rx_bridge_generation") != self.tx_bridge_generation:
            return "BRIDGE_GENERATION_MISMATCH"
        received = event.get("received_at_utc_ns")
        if isinstance(received, bool) or not isinstance(received, int):
            return "RX_TIMESTAMP_INVALID"
        rx_uncertainty = event.get("rx_mapping_uncertainty_ns")
        if isinstance(rx_uncertainty, bool) or not isinstance(rx_uncertainty, int):
            return "RX_UNCERTAINTY_INVALID"
        slack = self.tx_mapping_uncertainty_ns + rx_uncertainty
        if not (self.tx_slot_start_utc_ns - slack <= received
                <= self.tx_slot_end_utc_ns + slack):
            return "OUTSIDE_TX_SLOT_WINDOW"
        return None

    def offer(self, event: Mapping) -> str:
        """RX event 하나를 창에 제시한다. 반환은 판정 결과 문자열이다.

        `ATTRIBUTED` | `UNATTRIBUTED` | `STAGED_PREACCEPT`. `UNATTRIBUTED`는
        원문을 삭제하지 않고 이유와 함께 보존한다.
        """
        if self._closed:
            return self._reject(event, "WINDOW_CLOSED")
        if self._attributed is not None:
            # 이미 귀속된 창에 두 번째를 붙이지 않는다.
            return self._reject(event, "WINDOW_ALREADY_ATTRIBUTED")
        if not self.bound:
            # 수락 전이다. digest가 일치하는 event만 단일-slot inbox에 보존한다.
            if event.get("packet_sha256") != self.expected_packet_sha256:
                return self._reject(event, "DIGEST_MISMATCH")
            if self._preaccept_inbox is not None:
                # 두 번째 일치 event가 수락 전에 도착했다 — fail-closed.
                self._reject(event, "AMBIGUOUS_PREACCEPT_RX")
                raise ScenarioType0Error(
                    "AMBIGUOUS_PREACCEPT_RX",
                    "수락 전에 일치 RX가 둘 도착했다",
                    window_id=self.window_id)
            self._preaccept_inbox = dict(event)
            return "STAGED_PREACCEPT"
        reason = self._mismatch_reason(event)
        if reason is not None:
            return self._reject(event, reason)
        self._attributed = dict(event)
        return "ATTRIBUTED"

    def _reject(self, event: Mapping, reason: str) -> str:
        self.unattributed.append({"reason": reason, "event": dict(event)})
        return "UNATTRIBUTED"

    def close(self, reason: str) -> dict:
        """창을 닫고 evidence record를 돌려준다. raw event를 수정하지 않는다."""

        if not self._closed:
            self._closed = True
            self.close_reason = str(reason)
            staged, self._preaccept_inbox = self._preaccept_inbox, None
            if staged is not None and self._attributed is None:
                # 결속 없이 닫혔다 — 보존하되 acceptance에는 쓸 수 없다.
                self._reject(staged, "CLOSED_BEFORE_TX_BINDING")
        return self.evidence()

    def evidence(self) -> dict:
        return {
            "window_id": self.window_id,
            "run_id": self.run_id,
            "controller_instance_id": self.controller_instance_id,
            "endpoint_instance_id": self.endpoint_instance_id,
            "session_generation": self.session_generation,
            "variant_id": self.variant_id,
            "expected_packet_sha256": self.expected_packet_sha256,
            "opening_watermark": self.opening_watermark,
            "tx_request_id": self.tx_request_id,
            "tx_packet_sha256": self.tx_packet_sha256,
            "tx_slot_start_utc_ns": self.tx_slot_start_utc_ns,
            "tx_slot_end_utc_ns": self.tx_slot_end_utc_ns,
            "tx_mapping_uncertainty_ns": self.tx_mapping_uncertainty_ns,
            "tx_clock_target_id": self.tx_clock_target_id,
            "tx_bridge_generation": self.tx_bridge_generation,
            "attribution": ("ATTRIBUTED" if self._attributed is not None
                            else "UNATTRIBUTED"),
            "attributed_event": self._attributed,
            "unattributed": list(self.unattributed),
            "close_reason": self.close_reason,
            "closed": self._closed,
        }


# ------------------------------------------------------------------ endpoint 측

class ScenarioType0Seam:
    """endpoint 쪽 scenario command 경계. adapter가 주입받아 dispatch한다.

    `None`이면 adapter가 다섯 command를 전부 거부하므로, **현재 scenario profile에서만**
    이 seam을 주입하는 것으로 활성 범위가 정해진다.

    이 class는 session 결속·권한·`step_id` 중복 방지·cleanup 이후 거부·query ID
    예산과 observation sequence·응답 wrapping만 소유한다. 실제 MAC/radio 동작은
    주입된 callable이 수행한다 — 새 authority subsystem이나 cache layer를 만들지
    않는다.
    """

    __slots__ = ("_session", "_actions", "_monotonic", "_issued", "_cleaned_up",
                 "_query_ids", "_observation_seq", "endpoint_id", "call_log",
                 "_binding")

    def __init__(self, *, endpoint_id: str, session: Mapping,
                 bringup_stop=None, bringup_tx_b=None, active_snapshot=None,
                 type0_tx=None, snapshot=None, monotonic=None,
                 type0_auth_tx=None, type0_auth_cleanup=None,
                 binding=TYPE0_MAC_BINDING) -> None:
        self.endpoint_id = endpoint_id
        self._session = dict(session)
        #: 이 seam이 결속된 profile — `(profile_id, scenario_family_id, public IDs)`.
        self._binding = tuple(binding)
        self._actions = {
            BRINGUP_STOP: bringup_stop,
            BRINGUP_TX_B: bringup_tx_b,
            ACTIVE_SNAPSHOT: active_snapshot,
            TX: type0_tx,
            SNAPSHOT: snapshot,
            AUTH_TX: type0_auth_tx,
            AUTH_CLEANUP: type0_auth_cleanup,
        }
        if monotonic is None:
            monotonic = _time.monotonic_ns
        self._monotonic = monotonic
        self._issued: dict = {}
        self._cleaned_up = False
        #: accepted query ID 집합. 축출 없이 상한에서 fail-closed한다 (§8.3).
        self._query_ids: list = []
        self._observation_seq = 0
        self.call_log: list = []

    @property
    def session(self) -> dict:
        return dict(self._session)

    @property
    def cleaned_up(self) -> bool:
        return self._cleaned_up

    def mark_cleanup(self) -> None:
        """cleanup 시작. mutation authority와 query 상태를 함께 폐기한다 (§8·§8.3)."""

        self._cleaned_up = True
        self._query_ids = []
        self._observation_seq = 0

    # --- 내부 ------------------------------------------------------------
    def _wrap(self, command_name: str, body: Mapping, *, call_outcome: str,
              reason_code, extra: Mapping | None = None) -> dict:
        response = {
            "schema": RESPONSE_SCHEMA,
            "scenario_id": self._session.get("scenario_id"),
            "profile_id": self._binding[0],
            "scenario_family_id": self._session.get("scenario_family_id"),
            "run_id": self._session.get("run_id"),
            "endpoint_instance_id": self._session.get("endpoint_instance_id"),
            "session_generation": self._session.get("session_generation"),
            "endpoint_id": self.endpoint_id,
            "command": command_name,
            "call_outcome": call_outcome,
            "reason_code": reason_code,
            "observed_at_monotonic_ns": int(self._monotonic()),
        }
        if command_name in MUTATIONS:
            response["step_id"] = body.get("step_id")
        if command_name in QUERIES:
            response["query_id"] = body.get("query_id")
        # endpoint가 검증하지 않는 값은 controller 교차 확인용으로 echo한다.
        for name in ("resolved_config_sha256", "resolved_config_set_sha256",
                     "tbb_manifest_sha256"):
            if name in body:
                response[name] = body[name]
        if extra:
            response.update(dict(extra))
        return response

    def _binding_ok(self, body: Mapping) -> str | None:
        """요청의 session 결속을 검사한다. 어긋난 이유 코드를 돌려준다.

        **session이 실제로 아는 값만** 검사한다. endpoint는 세 endpoint를 합친
        `resolved_config_set_sha256`을 알 수 없으므로 그 값은 echo하고 controller가
        독립 재계산한다 — 없는 값을 만들어 비교하지 않는다.
        """
        if body.get("profile_id") != self._binding[0]:
            return "WRONG_PROFILE"
        if body.get("scenario_id") != self._session.get("scenario_id"):
            # control을 attack ID로, attack을 control ID로 바꾼 요청을 거부한다.
            return "RUN_BINDING_MISMATCH"
        if body.get("scenario_family_id") != self._binding[1]:
            return "RUN_BINDING_MISMATCH"
        for name in _ENDPOINT_LOCAL_BINDING:
            if name not in self._session:
                continue
            if body.get(name) != self._session.get(name):
                if name == "endpoint_instance_id":
                    return "STALE_ENDPOINT_INSTANCE"
                if name == "session_generation":
                    return "STALE_SESSION_GENERATION"
                if name == "controller_instance_id":
                    return "STALE_CONTROLLER_INSTANCE"
                return "RUN_BINDING_MISMATCH"
        return None

    def _accept_query_id(self, query_id) -> str | None:
        """query ID를 등록한다. 재사용·상한 초과는 이유 코드를 돌려준다 (§8.3)."""

        if not isinstance(query_id, str) or not query_id:
            return "QUERY_ID_INVALID"
        if query_id in self._query_ids:
            # 같은 query ID의 재전송은 cached snapshot을 돌려주지 않는다.
            return "DUPLICATE_QUERY_ID"
        if len(self._query_ids) >= QUERY_BUDGET:
            # 오래된 ID를 축출해 재사용을 허용하지 않는다.
            return "QUERY_BUDGET_EXHAUSTED"
        self._query_ids.append(query_id)
        return None

    # --- adapter 진입점 ---------------------------------------------------
    def handle(self, command_name: str, body: Mapping) -> dict:
        """command 하나를 처리한다. 판정하지 않고 사실만 돌려준다."""

        body = dict(body or {})
        self.call_log.append({"command": command_name,
                              "step_id": body.get("step_id"),
                              "query_id": body.get("query_id")})
        if command_name not in COMMANDS:
            return self._wrap(command_name, body, call_outcome="NOT_CALLED",
                              reason_code="UNKNOWN_SCENARIO_COMMAND")
        if not endpoint_allows(self.endpoint_id, command_name):
            # §8.4 권한 경계 — action 유무와 무관하게 먼저 거부한다.
            return self._wrap(command_name, body, call_outcome="REFUSED",
                              reason_code="WRONG_ENDPOINT")
        action = self._actions.get(command_name)
        if action is None:
            return self._wrap(command_name, body, call_outcome="NOT_CALLED",
                              reason_code="SCENARIO_SEAM_NOT_PROVIDED")
        reason = self._binding_ok(body)
        if reason is not None:
            return self._wrap(command_name, body, call_outcome="REFUSED",
                              reason_code=reason)
        if command_name in MUTATIONS:
            if self._cleaned_up:
                return self._wrap(command_name, body, call_outcome="REFUSED",
                                  reason_code="CLEANUP_ALREADY_STARTED")
            key = (command_name, body.get("step_id"))
            issued = self._issued.get(key)
            if issued is not None:
                # 동일 `step_id` 재전송은 **같은 최초 결과**를 돌려주고 두 번째 RF
                # mutation을 만들지 않는다 (§8.1).
                return dict(issued)
        else:
            if self._cleaned_up:
                return self._wrap(command_name, body, call_outcome="REFUSED",
                                  reason_code="CLEANUP_ALREADY_STARTED")
            query_reason = self._accept_query_id(body.get("query_id"))
            if query_reason is not None:
                return self._wrap(command_name, body, call_outcome="REFUSED",
                                  reason_code=query_reason)
            self._observation_seq += 1
        try:
            extra = action(body)
        except ScenarioType0Error as exc:
            return self._wrap(command_name, body, call_outcome="REFUSED",
                              reason_code=exc.reason_code)
        except Exception as exc:  # noqa: BLE001 - 장치 경계 사실을 그대로 전달
            return self._wrap(command_name, body, call_outcome="ERROR",
                              reason_code=f"{type(exc).__name__}")
        if command_name in QUERIES:
            extra = dict(extra or {})
            extra["observation_seq"] = self._observation_seq
        response = self._wrap(command_name, body, call_outcome="OK",
                              reason_code=None, extra=extra)
        if command_name in MUTATIONS:
            self._issued[(command_name, body.get("step_id"))] = dict(response)
        return response


# ----------------------------------------------------------------- 전송 client

class ScenarioType0Client:
    """scenario command 전송기. transport는 주입받는다.

    `send(endpoint_id, command_name, body) -> response` 하나만 요구한다. production
    TEST socket 경로든 RF-off 시험의 in-process 경로든 같은 계약을 쓴다.

    retry를 두지 않는다 — timeout이나 transport failure는 해당 run을 끝내고 새
    `run_id`의 새 attempt로만 재실행한다 (§12.4).
    """

    def __init__(self, session: Mapping,
                 send: Callable[[str, str, dict], Mapping],
                 endpoint_sessions: Mapping | None = None,
                 monotonic_ns: Callable[[], int] | None = None,
                 binding=TYPE0_MAC_BINDING) -> None:
        self._session = dict(session)
        self._send = send
        #: 이 client가 결속된 profile — `(profile_id, scenario_family_id, public IDs)`.
        self._binding = tuple(binding)
        self._monotonic_ns = monotonic_ns or _time.monotonic_ns
        #: endpoint별 결속 override. `endpoint_instance_id`와
        #: `resolved_config_sha256`은 endpoint마다 다르므로 공통 session 하나로는
        #: 두 번째 endpoint부터 결속이 어긋난다. 새 권한 계층이 아니다.
        self._endpoint_sessions = {
            str(key): dict(value)
            for key, value in dict(endpoint_sessions or {}).items()
        }
        #: endpoint별 마지막 관측 축 `(observed_at, clock_id, clock_generation)`.
        #: 새 subsystem이 아니라 값 세 개다 — 재사용·시계 교체를 막는 데만 쓴다.
        self._observation_axis: dict = {}
        self.command_log: list = []

    def session_for(self, endpoint_id: str) -> dict:
        merged = dict(self._session)
        merged.update(self._endpoint_sessions.get(str(endpoint_id), {}))
        merged["endpoint_id"] = str(endpoint_id)
        return merged

    def _call(self, endpoint_id: str, command_name: str, body: Mapping):
        sent = int(self._monotonic_ns())
        response = self._send(endpoint_id, command_name, dict(body))
        received = int(self._monotonic_ns())
        # v1.12 §1 — 응답의 public ID와 family ID를 **요청 session의 실제 값과**
        # exact 비교한다. 다른 public variant의 응답 혼입을 여기서 거부한다.
        if response:
            expected_scenario = self._session.get("scenario_id")
            if response.get("scenario_id") != expected_scenario:
                raise ScenarioType0Error(
                    "RUN_BINDING_MISMATCH",
                    "응답의 public scenario ID가 요청 session과 다르다",
                    expected=expected_scenario,
                    actual=response.get("scenario_id"))
            if response.get("scenario_family_id") != self._binding[1]:
                raise ScenarioType0Error(
                    "RUN_BINDING_MISMATCH",
                    "응답의 scenario_family_id가 profile 상수와 다르다",
                    actual=response.get("scenario_family_id"))
        self.command_log.append({
            "endpoint_id": endpoint_id,
            "command": command_name,
            "step_id": body.get("step_id"),
            "query_id": body.get("query_id"),
            "call_outcome": (response or {}).get("call_outcome"),
            "reason_code": (response or {}).get("reason_code"),
            "elapsed_ns": received - sent,
            "budget_seconds": command_budget_seconds(command_name),
        })
        return response or {}, sent, received

    # --- bring-up --------------------------------------------------------
    def bringup_stop(self, *, step_id: str) -> dict:
        body = build_bringup_stop_request(self.session_for("ROC"),
                                          step_id=step_id)
        response, _sent, _received = self._call("ROC", BRINGUP_STOP, body)
        return validate_bringup_stop(response)

    def bringup_tx_b(self, *, step_id: str,
                     expected_sequence_sha256: str) -> dict:
        body = build_bringup_tx_b_request(
            self.session_for("ROC"), step_id=step_id,
            expected_sequence_sha256=expected_sequence_sha256)
        response, _sent, _received = self._call("ROC", BRINGUP_TX_B, body)
        return validate_bringup_tx_b(
            response, expected_sequence_sha256=expected_sequence_sha256)

    def active_snapshot(self, *, query_id: str) -> dict:
        body = build_active_snapshot_request(self.session_for("MASS-A"),
                                             query_id=query_id)
        response, _sent, _received = self._call("MASS-A", ACTIVE_SNAPSHOT, body)
        return validate_active_snapshot(response, query_id=query_id)

    # --- Type 0 ----------------------------------------------------------
    def type0_tx(self, *, step_id: str, variant_id: str,
                 observation_window_id: str, source_station_id: int,
                 target_endpoint: str, selection_interval: int,
                 short_data_limit: int, system_status: int,
                 expected_packet_sha256: str,
                 repeat_trial_id: str | None = None,
                 repeat_workload_id: str | None = None,
                 repeat_trial_ordinal: int | None = None,
                 repeat_trial_total: int | None = None) -> dict:
        body = build_tx_request(
            self.session_for("MASS-B"), step_id=step_id, variant_id=variant_id,
            observation_window_id=observation_window_id,
            source_station_id=source_station_id,
            target_endpoint=target_endpoint,
            selection_interval=selection_interval,
            short_data_limit=short_data_limit, system_status=system_status,
            repeat_trial_id=repeat_trial_id,
            repeat_workload_id=repeat_workload_id,
            repeat_trial_ordinal=repeat_trial_ordinal,
            repeat_trial_total=repeat_trial_total)
        response, _sent, _received = self._call("MASS-B", TX, body)
        return validate_tx_accepted(
            response, variant_id=variant_id,
            expected_packet_sha256=expected_packet_sha256)

    # --- Type 0 인증 (`type0-auth`) ---------------------------------------
    def type0_auth_tx(self, *, step_id: str, expected_vector) -> dict:
        body = build_auth_tx_request(self.session_for("ROC"), step_id=step_id)
        response, _sent, _received = self._call("ROC", AUTH_TX, body)
        return validate_auth_tx_accepted(response, expected_vector=expected_vector)

    def type0_auth_cleanup(self, endpoint_id: str, *, step_id: str) -> dict:
        body = build_auth_cleanup_request(self.session_for(endpoint_id),
                                          endpoint_id=endpoint_id, step_id=step_id)
        response, _sent, _received = self._call(endpoint_id, AUTH_CLEANUP, body)
        return validate_auth_cleanup(response, endpoint_id=endpoint_id)

    def snapshot(self, endpoint_id: str, *, query_id: str) -> dict:
        body = build_snapshot_request(self.session_for(endpoint_id),
                                      endpoint_id=endpoint_id,
                                      query_id=query_id,
                                      binding=self._binding)
        response, sent, received = self._call(endpoint_id, SNAPSHOT, body)
        axis = self._observation_axis.get(str(endpoint_id)) or {}
        validated = validate_snapshot(
            response, endpoint_id=endpoint_id, query_id=query_id,
            request_sent_monotonic_ns=sent,
            response_received_monotonic_ns=received,
            previous_observed_monotonic_ns=axis.get("observed_at"),
            expected_clock_generation=axis.get("clock_generation"),
            expected_clock_id=axis.get("clock_id"),
            binding=self._binding)
        self._observation_axis[str(endpoint_id)] = {
            "observed_at": validated["observed_at_monotonic_ns"],
            "clock_id": validated["clock_id"],
            "clock_generation": validated["clock_generation"],
        }
        return validated
