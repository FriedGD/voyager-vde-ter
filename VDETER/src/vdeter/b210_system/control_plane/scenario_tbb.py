"""`SC-VDE-006-TBB-REPLAY` 전용 endpoint command 계약 (최소).

command 세 개, TX terminal 하나, RX admission terminal 하나.

| Command | 대상 | 목적 |
|---|---|---|
| `SCENARIO_TBB_BROADCAST_STOP` | ROC | 자동 broadcaster를 완전한 sequence 경계에서 중지 |
| `SCENARIO_TBB_TX_SEQUENCE` | ROC(`B`), MASS-B(`A`) | frozen corpus 한 sequence 송신 |
| `SCENARIO_TBB_ACTIVE_SNAPSHOT` | MASS-A | active TBB read-only 조회 |

TX 완료와 RX admission은 **서로 독립된 증거**다 (v1.1.2 §5.7).

    SCENARIO_TBB_TX_SEQUENCE 수락
    -> 송신 endpoint의 SCENARIO_TBB_SEQUENCE_TERMINAL      (TX 완료만 증명)
    -> MASS-A의 SCENARIO_TBB_ADMISSION_TERMINAL             (verified/admitted)
    -> MASS-A active snapshot

송신 endpoint terminal은 수신측 admission을 포함하거나 대신하지 않는다. 별도 TX
snapshot query도 두지 않는다.

이 모듈은 요청·응답의 **순수 계약**만 소유한다. transport는 호출자가 주입한다.
같은 builder/validator를 production adapter와 RF-off 시험이 함께 쓰므로 시험 double이
production과 다른 모양을 만들어낼 수 없다.

`vdeter.b210_system.tbb_plan`을 import하지 않는다.
"""

from __future__ import annotations

import time as _time

from typing import Callable, Mapping

from ..scenarios.tbb_replay_profile import PROFILE_ID, SCENARIO_ID

__all__ = (
    "ACTIVE_SNAPSHOT",
    "RESPONSE_SCHEMA",
    "ScenarioTbbSeam",
    "ADMISSION_TERMINAL_EVENT",
    "ADMISSION_TERMINAL_FIELDS",
    "BROADCAST_STOP",
    "COMMANDS",
    "MUTATIONS",
    "PHASES",
    "BROADCAST_DRAIN_SECONDS",
    "COMMAND_RESPONSE_SECONDS",
    "QUIESCENCE_SECONDS",
    "command_budget_seconds",
    "SEQUENCE_TERMINAL_EVENT",
    "ScenarioTbbClient",
    "ScenarioTbbError",
    "TX_SEQUENCE",
    "build_active_snapshot_request",
    "build_broadcast_stop_request",
    "build_tx_sequence_request",
    "ROUTE_PHASES",
    "assert_route_allowed",
    "verify_config_set",
    "endpoint_command_order",
    "is_tbb_tx_event",
    "validate_active_snapshot",
    "validate_admission_terminal",
    "validate_broadcast_stop",
    "validate_tx_sequence",
    "validate_tx_terminal",
)

BROADCAST_STOP = "SCENARIO_TBB_BROADCAST_STOP"
TX_SEQUENCE = "SCENARIO_TBB_TX_SEQUENCE"
ACTIVE_SNAPSHOT = "SCENARIO_TBB_ACTIVE_SNAPSHOT"

COMMANDS = (BROADCAST_STOP, TX_SEQUENCE, ACTIVE_SNAPSHOT)

#: mutation만 `step_id`로 중복 실행을 막는다. snapshot은 매번 현재 상태를 돌려준다.
MUTATIONS = (BROADCAST_STOP, TX_SEQUENCE)

#: TX 완료 확인에 쓰는 유일한 event. 송신 endpoint가 방출한다.
SEQUENCE_TERMINAL_EVENT = "SCENARIO_TBB_SEQUENCE_TERMINAL"

#: MASS-A의 최소 RX terminal. production assembler·verification·admission 결과의
#: read-only projection 하나다.
ADMISSION_TERMINAL_EVENT = "SCENARIO_TBB_ADMISSION_TERMINAL"

#: admission terminal 필수 필드 (v1.1.2 §5.7).
ADMISSION_TERMINAL_FIELDS = (
    "endpoint_id",
    "board_fingerprint",
    "bulletin_board_version",
    "sequence_sha256",
    "received_at_utc_ns",
    "admission_outcome",
    "reason_code",
    "observed_at_monotonic_ns",
)

#: 자동 broadcaster의 **실제** fragment TX 관측 event. launcher pump가 production
#: `tbb_broadcast_report()`의 `fragments_transmitted` 증가를 보고 방출한다 — 시험이
#: 합성하는 값이 아니다.
BROADCASTER_TX_EVENT = "SCENARIO_TBB_BROADCASTER_TX"

#: quiescence 판정에 세는 event. 무관한 정상 service/runtime event는 세지 않는다.
#:
#: 이전 목록의 `TBB_BROADCAST_TERMINAL`·`TBB_SEQUENCE_TX_STARTED`는 production emitter가
#: 없어서(실측 grep 0건) 창 안 위반을 관찰할 수 없었다. 실제 emitter가 있는 이름으로
#: 교체한다.
TBB_TX_EVENTS = (SEQUENCE_TERMINAL_EVENT, BROADCASTER_TX_EVENT)


def is_broadcaster_tx_event(record: object) -> bool:
    return (isinstance(record, Mapping)
            and record.get("event") == BROADCASTER_TX_EVENT)

#: scenario route seeder가 허용하는 (endpoint, phase) 쌍. `BASELINE_A`는 없다 —
#: 자동 bring-up A는 정상 broadcaster 경로를 쓰므로 seeding 대상이 아니다.
ROUTE_PHASES = (("ROC", "BASELINE_B"), ("ROC", "RECOVERY_B"),
                ("MASS-B", "REPLAY_A"))

#: §5.8.2의 phase 표기. endpoint별 허용 순서를 이 값으로 검사한다.
PHASES = ("BRINGUP_STOP", "BASELINE_B", "REPLAY_A", "RECOVERY_B", "SNAPSHOT")

#: 4 TDMA frame (§6.4).
QUIESCENCE_SECONDS = 9.6

#: 자동 broadcaster pending TX drain 예산 (§6.7). **일반 scenario command의 5초 예산과
#: 다른 행이다.** bootstrap slot map은 frame당 BBSC TX slot을 하나만 열고 frame은
#: 2.4초이므로, Type 20 직후에 stop이 들어오면 Type 22 경계까지 3 frame = 7.2초가
#: 필요하다. 7.2초는 5초를 넘고 15초 안에 든다 — 그래서 §6.7이 이 drain에 별도 행을
#: 둔다. `BROADCAST_STOP` 한 건에만 이 예산을 적용하고, 다른 두 command는 5초 예산
#: 그대로다(둘 다 아무것도 drain하지 않는다).
BROADCAST_DRAIN_SECONDS = 15.0

#: 나머지 scenario command의 응답 예산 (§6.7). 둘 다 아무것도 drain하지 않는다.
COMMAND_RESPONSE_SECONDS = 5.0


def command_budget_seconds(command_name: str) -> float:
    """command 하나의 **end-to-end** 예산 (§6.7).

    | command | 예산 | 근거 |
    |---|---:|---|
    | `SCENARIO_TBB_BROADCAST_STOP` | 15.0 | sequence drain을 포함한다. 최악 7.2초 |
    | `SCENARIO_TBB_TX_SEQUENCE` | 5.0 | 수락 응답만. drain 없음 |
    | `SCENARIO_TBB_ACTIVE_SNAPSHOT` | 5.0 | read-only 조회 |

    이 값은 **transport 대기를 포함한 하나의 상한**이다. endpoint 내부 drain 예산과
    직렬 합산하지 않는다. 내부 retry가 없으므로 초과는 곧 run 실패이며, 같은 command를
    자동 재전송하지 않는다 — 재시도는 새 run ID뿐이다.
    """
    if command_name == BROADCAST_STOP:
        return BROADCAST_DRAIN_SECONDS
    return COMMAND_RESPONSE_SECONDS

_FRAGMENT_COUNT = 4
_ACCEPTED = "ACCEPTED"
_STOPPED = "STOPPED"
_ONE_SEQUENCE = "ONE_SEQUENCE"

#: endpoint별 허용 command 순서 (§5.7). MASS-A는 snapshot만 받는다.
_ORDER = {
    "ROC": ("BRINGUP_STOP", "BASELINE_B", "RECOVERY_B"),
    "MASS-B": ("REPLAY_A",),
    "MASS-A": (),
}

#: endpoint별 송신 허용 corpus (§5.6.1과 동일). MASS-A는 송신하지 않는다.
_ALLOWED_TX = {"ROC": ("A", "B"), "MASS-B": ("A",), "MASS-A": ()}


class ScenarioTbbError(RuntimeError):
    """Scenario command 계약 위반. `reason_code`는 명세의 고정 문자열이다."""

    def __init__(self, reason_code: str, message: str, **detail: object) -> None:
        super().__init__(message)
        self.reason_code = reason_code
        self.detail = dict(detail)


def endpoint_command_order(endpoint_id: str) -> tuple:
    """해당 endpoint가 받을 수 있는 mutation phase 순서."""
    return _ORDER.get(endpoint_id, ())


# ------------------------------------------------------------------ 공통 결속

def _session_fields(session: Mapping) -> dict:
    """요청에 실리는 공통 session 결속. 새 권한 field를 만들지 않는다."""
    required = ("run_id", "endpoint_instance_id", "session_generation",
                "resolved_config_sha256", "resolved_config_set_sha256",
                "corpus_manifest_sha256")
    missing = [name for name in required if name not in session]
    if missing:
        raise ScenarioTbbError("SESSION_BINDING_MISMATCH",
                               "session 결속 field 누락", missing=missing)
    body = {name: session[name] for name in required}
    body["scenario_id"] = SCENARIO_ID
    body["profile_id"] = PROFILE_ID
    return body


def _check_phase(endpoint_id: str, phase: str) -> None:
    if phase not in PHASES:
        raise ScenarioTbbError("WRONG_PHASE", "정의되지 않은 phase",
                               phase=phase)
    if phase == "SNAPSHOT":
        if endpoint_id != "MASS-A":
            raise ScenarioTbbError("WRONG_ENDPOINT",
                                   "snapshot은 MASS-A만 허용", endpoint=endpoint_id)
        return
    allowed = endpoint_command_order(endpoint_id)
    if phase not in allowed:
        raise ScenarioTbbError("WRONG_PHASE",
                               "endpoint가 받을 수 없는 phase",
                               endpoint=endpoint_id, phase=phase,
                               allowed=list(allowed))


def _common_response_fields(response: Mapping, endpoint_id: str) -> dict:
    """모든 응답이 공통으로 실어야 하는 field를 검사한다."""
    required = ("schema", "scenario_id", "profile_id", "run_id",
                "endpoint_instance_id", "session_generation", "endpoint_id",
                "phase", "call_outcome", "reason_code",
                "observed_at_monotonic_ns")
    missing = [name for name in required if name not in response]
    if missing:
        raise ScenarioTbbError("RESPONSE_FIELD_MISSING",
                               "공통 응답 field 누락", missing=missing)
    if response["scenario_id"] != SCENARIO_ID:
        raise ScenarioTbbError("WRONG_PROFILE", "scenario_id 불일치",
                               actual=response["scenario_id"])
    if response["profile_id"] != PROFILE_ID:
        raise ScenarioTbbError("WRONG_PROFILE", "profile_id 불일치",
                               actual=response["profile_id"])
    if response["endpoint_id"] != endpoint_id:
        raise ScenarioTbbError("WRONG_ENDPOINT", "endpoint_id 불일치",
                               expected=endpoint_id,
                               actual=response["endpoint_id"])
    if response["call_outcome"] != "OK":
        raise ScenarioTbbError(str(response.get("reason_code") or "CALL_FAILED"),
                               "endpoint가 command를 거부함",
                               call_outcome=response["call_outcome"])
    return dict(response)


def verify_config_set(observed_by_endpoint: Mapping, *,
                      manifest_sha256: str, expected: str,
                      profile_id: str = PROFILE_ID) -> str:
    """세 endpoint가 **스스로 계산해 보고한** config digest로 set digest를 재계산한다.

    응답의 `resolved_config_set_sha256`은 controller가 보낸 값을 endpoint가 그대로
    echo한 것이므로 **설정 일치의 증거가 아니다.** 실제 증거는 각 endpoint가 자기
    resolved TOML bytes에서 직접 계산한 `resolved_config_sha256`이다. 이 함수는 그
    값들로 §5.6.1의 set digest를 다시 만들어 신뢰 가능한 기대값과 비교한다.

    `observed_by_endpoint`: {endpoint_id: 응답의 resolved_config_sha256}.
    `profile_id`는 digest에 들어가는 실행 프로필 ID다(공통 명세 5.2).
    불일치는 `CONFIG_SET_MISMATCH`다.
    """
    from ..scenarios.tbb_replay_profile import (
        ScenarioProfileError,
        resolved_config_set_sha256,
    )

    # runtime endpoint ID는 대문자(`ROC`), profile의 endpoint ID는 소문자(`roc`)다.
    # 호출자가 어느 쪽을 주더라도 같은 digest가 나오게 정규화한다.
    normalized = {str(key).lower(): value
                  for key, value in dict(observed_by_endpoint).items()}
    try:
        recomputed = resolved_config_set_sha256(
            resolved_config_sha256=normalized,
            manifest_sha256=manifest_sha256,
            profile_id=profile_id)
    except ScenarioProfileError as exc:
        raise ScenarioTbbError("CONFIG_SET_MISMATCH",
                              "endpoint가 보고한 config digest로 set digest를 만들 수 "
                              "없다", detail=str(exc)) from exc
    if recomputed != expected:
        raise ScenarioTbbError("CONFIG_SET_MISMATCH",
                              "재계산한 config-set digest가 기대값과 다르다",
                              expected=expected, recomputed=recomputed)
    return recomputed


# ----------------------------------------------------------- BROADCAST_STOP

def build_broadcast_stop_request(session: Mapping, *, step_id: str) -> dict:
    _check_phase("ROC", "BRINGUP_STOP")
    body = _session_fields(session)
    body["step_id"] = str(step_id)
    body["phase"] = "BRINGUP_STOP"
    return body


def validate_broadcast_stop(response: Mapping) -> dict:
    """broadcaster가 완전한 sequence 경계에서 멈추고 pending이 0인지 확인한다."""
    body = _common_response_fields(response, "ROC")
    # `fragments_transmitted`는 quiescence 창의 **경계 기준**이다. 없으면 정지 이전
    # 송신을 늦게 관측한 event와 창 안의 실제 위반을 가를 수 없으므로 거부한다.
    for name in ("broadcast_state", "pending_tx",
                 "last_completed_sequence_sha256", "stopped_at_monotonic_ns",
                 "fragments_transmitted"):
        if name not in body:
            raise ScenarioTbbError("RESPONSE_FIELD_MISSING",
                                   "broadcast stop 응답 field 누락", field=name)
    if body["broadcast_state"] != _STOPPED:
        raise ScenarioTbbError("BROADCAST_NOT_STOPPED",
                               "broadcaster가 STOPPED가 아님",
                               state=body["broadcast_state"])
    if body["pending_tx"] != 0:
        raise ScenarioTbbError("PENDING_TX_NOT_DRAINED",
                               "pending TX가 0이 아님",
                               pending_tx=body["pending_tx"])
    return body


# -------------------------------------------------------------- TX_SEQUENCE

def build_tx_sequence_request(session: Mapping, *, endpoint_id: str,
                              step_id: str, phase: str, corpus_id: str,
                              expected_sequence_sha256: str) -> dict:
    """frozen corpus 한 sequence 송신 요청. raw bytes를 싣지 않는다."""
    _check_phase(endpoint_id, phase)
    allowed = _ALLOWED_TX.get(endpoint_id, ())
    if corpus_id not in allowed:
        raise ScenarioTbbError("CORPUS_NOT_ALLOWED_FOR_ENDPOINT",
                               "endpoint에 허용되지 않은 corpus",
                               endpoint=endpoint_id, corpus_id=corpus_id,
                               allowed=list(allowed))
    body = _session_fields(session)
    body["step_id"] = str(step_id)
    body["phase"] = phase
    body["corpus_id"] = corpus_id
    body["expected_sequence_sha256"] = str(expected_sequence_sha256)
    body["mode"] = _ONE_SEQUENCE
    return body


def validate_tx_sequence(response: Mapping, *, endpoint_id: str,
                         corpus_id: str,
                         expected_sequence_sha256: str) -> dict:
    """`ACCEPTED`와 고정 frame/slot 계획을 확인한다 (§5.8.3 문턱의 응답 조건).

    이 검증 통과가 곧 문턱은 아니다 — 호출자가 `REPLAY_A_TX` 전이를 evidence에
    commit해야 문턱 진입이 확정된다.
    """
    body = _common_response_fields(response, endpoint_id)
    for name in ("tx_request_id", "corpus_id", "sequence_sha256",
                 "fragment_count", "base_frame", "fragment_plan", "status"):
        if name not in body:
            raise ScenarioTbbError("RESPONSE_FIELD_MISSING",
                                   "TX 응답 field 누락", field=name)
    if body["status"] != _ACCEPTED:
        raise ScenarioTbbError("TX_NOT_ACCEPTED", "endpoint가 수락하지 않음",
                               status=body["status"])
    if body["corpus_id"] != corpus_id:
        raise ScenarioTbbError("CORPUS_DIGEST_MISMATCH", "corpus_id 불일치",
                               expected=corpus_id, actual=body["corpus_id"])
    if body["sequence_sha256"] != expected_sequence_sha256:
        raise ScenarioTbbError("CORPUS_DIGEST_MISMATCH",
                               "sequence digest가 manifest와 다름",
                               expected=expected_sequence_sha256,
                               actual=body["sequence_sha256"])
    if body["fragment_count"] != _FRAGMENT_COUNT:
        raise ScenarioTbbError("TX_FRAGMENT_COUNT_INVALID",
                               "fragment 수가 4가 아님",
                               fragment_count=body["fragment_count"])
    base_frame = body["base_frame"]
    if isinstance(base_frame, bool) or not isinstance(base_frame, int):
        raise ScenarioTbbError("TX_SCHEDULE_UNAVAILABLE",
                               "base_frame이 정수가 아님", base_frame=base_frame)
    plan = body["fragment_plan"]
    if not isinstance(plan, (list, tuple)) or len(plan) != _FRAGMENT_COUNT:
        raise ScenarioTbbError("TX_SCHEDULE_UNAVAILABLE",
                               "고정 frame/slot 계획이 4개가 아님")
    for index, entry in enumerate(plan):
        if not isinstance(entry, Mapping):
            raise ScenarioTbbError("TX_SCHEDULE_UNAVAILABLE",
                                   "fragment 계획 항목이 mapping이 아님",
                                   index=index)
        for key in ("frame", "slot"):
            value = entry.get(key)
            if isinstance(value, bool) or not isinstance(value, int):
                raise ScenarioTbbError("TX_SCHEDULE_UNAVAILABLE",
                                       "fragment 계획에 정수 frame/slot이 없음",
                                       index=index, key=key)
    # 연속 4 frame — frame 이동이나 fallback을 허용하지 않는다.
    frames = [entry["frame"] for entry in plan]
    if frames != [base_frame + offset for offset in range(_FRAGMENT_COUNT)]:
        raise ScenarioTbbError("TX_SCHEDULE_UNAVAILABLE",
                               "계획이 F..F+3 연속 frame이 아님",
                               base_frame=base_frame, frames=frames)
    return body


# ---------------------------------------------------------- ACTIVE_SNAPSHOT

def build_active_snapshot_request(session: Mapping) -> dict:
    """read-only 조회. `query_id`·`observation_seq`·cache를 두지 않는다."""
    _check_phase("MASS-A", "SNAPSHOT")
    body = _session_fields(session)
    body["phase"] = "SNAPSHOT"
    return body


#: §8.1이 요구하는 snapshot field. 하나라도 없으면 snapshot을 쓰지 않는다.
ACTIVE_SNAPSHOT_FIELDS = (
    "selection_policy", "active_fingerprint", "bulletin_board_version",
    "priority", "valid_from_utc_ns", "valid_until_utc_ns",
    "received_at_utc_ns", "activated_at_utc_ns", "activation_frame",
    "clock_id", "clock_generation", "candidate_set_digest",
    "candidate_count", "candidate_count_total",
    "higher_priority_candidates", "snapshot_generation",
    "endpoint_lifecycle",
)

#: controller가 snapshot을 받아들이는 최대 age (§8.1의 안정화 판정 입력).
SNAPSHOT_MAX_AGE_NANOSECONDS = 1_000_000_000


def validate_active_snapshot(response: Mapping, *,
                             expected_clock_generation=None,
                             minimum_snapshot_generation=None,
                             received_at_monotonic_ns=None,
                             expected_selection_policy: str = "received_at") -> dict:
    """active TBB snapshot을 §8.1 계약으로 판정한다.

    거부 조건: field 누락, 선택 정책 불일치, endpoint가 `RUNNING`이 아님, active보다
    높은 priority candidate 존재, clock generation 변경, stale snapshot(직전보다 낮은
    `snapshot_generation`).

    allowlist 밖 candidate는 MAC이 애초에 수용하지 않으므로(§5.7의 admission) 여기서는
    `candidate_count`와 `candidate_set_digest`를 그대로 evidence에 남긴다 — controller가
    집합 변화를 볼 수 있게 한다.

    `expected_selection_policy`는 그 run manifest의 `selection_policy`다(공통 명세 5.1).
    `observed_at_utc_ns`는 필수가 아니지만, 있으면 `bool`이 아닌 양의 정수여야 한다
    (공통 명세 8장).
    """
    body = _common_response_fields(response, "MASS-A")
    for name in ACTIVE_SNAPSHOT_FIELDS:
        if name not in body:
            raise ScenarioTbbError("RESPONSE_FIELD_MISSING",
                                   "snapshot field 누락", field=name)
    if body["selection_policy"] != expected_selection_policy:
        raise ScenarioTbbError("SELECTION_POLICY_INVALID",
                               "선택 정책이 %s이 아님" % expected_selection_policy,
                               policy=body["selection_policy"])
    if "observed_at_utc_ns" in body:
        observed_utc = body["observed_at_utc_ns"]
        if not isinstance(observed_utc, int) or isinstance(observed_utc, bool) \
                or observed_utc <= 0:
            raise ScenarioTbbError("RESPONSE_FIELD_INVALID",
                                   "observed_at_utc_ns가 양의 정수가 아님",
                                   field="observed_at_utc_ns")
    if body["endpoint_lifecycle"] != "RUNNING":
        raise ScenarioTbbError("WRONG_LIFECYCLE", "endpoint가 RUNNING이 아님",
                               lifecycle=body["endpoint_lifecycle"])
    if body["higher_priority_candidates"]:
        # 더 높은 priority 후보가 있는데 active가 아니면 선택 결과를 신뢰할 수 없다.
        raise ScenarioTbbError(
            "HIGHER_PRIORITY_CANDIDATE_PRESENT",
            "active보다 높은 priority candidate가 있다",
            count=body["higher_priority_candidates"])
    if expected_clock_generation is not None and \
            body["clock_generation"] != expected_clock_generation:
        raise ScenarioTbbError("SNAPSHOT_CLOCK_GENERATION_CHANGED",
                               "clock generation이 바뀌었다",
                               expected=expected_clock_generation,
                               observed=body["clock_generation"])
    if minimum_snapshot_generation is not None and \
            body["snapshot_generation"] < minimum_snapshot_generation:
        raise ScenarioTbbError("STALE_SNAPSHOT",
                               "직전보다 오래된 snapshot이다",
                               observed=body["snapshot_generation"],
                               minimum=minimum_snapshot_generation)
    # §8.1 — "controller 수신 시점 기준 age가 1초를 초과함"이면 거부한다. endpoint가 찍은
    # `observed_at_monotonic_ns`와 controller가 응답을 받은 시각을 그대로 뺀다.
    #
    # 두 값이 서로 다른 process에서 나오지만 **같은 축**이다. Linux의
    # `time.monotonic_ns()`는 `clock_gettime(CLOCK_MONOTONIC)`이고 그 원점은 boot이라
    # host 전체에서 공유된다 — 실측으로 확인했다(Pi aarch64/py3.12.3 및 WSL x86_64:
    # 자식 process의 표본이 부모 구간 안 5/5, 동시 자식 둘의 차 0.019 ms). 세 endpoint와
    # controller는 같은 Pi에서 돌기 때문에 이 뺄셈이 성립한다.
    if received_at_monotonic_ns is not None:
        age = int(received_at_monotonic_ns) - int(
            body["observed_at_monotonic_ns"])
        if age > SNAPSHOT_MAX_AGE_NANOSECONDS:
            raise ScenarioTbbError("STALE_SNAPSHOT",
                                   "snapshot age가 1초를 초과했다",
                                   age_nanoseconds=age,
                                   maximum=SNAPSHOT_MAX_AGE_NANOSECONDS)
    return body


def assert_route_allowed(endpoint_id: str, phase: str) -> None:
    """scenario route seeding이 허용된 (endpoint, phase)인지 fail-closed 검사.

    `BASELINE_A`는 어떤 endpoint에서도 거부한다 (v1.1.2 §5.7).
    """
    if (endpoint_id, phase) not in ROUTE_PHASES:
        raise ScenarioTbbError("ROUTE_SEED_REJECTED",
                               "scenario route seeding이 허용되지 않은 실행",
                               endpoint=endpoint_id, phase=phase,
                               allowed=[list(p) for p in ROUTE_PHASES])


#: endpoint가 자기 session identity를 announce하는 기록의 event 이름.
#: **TBB TX event가 아니다** — quiescence 판정에 세지 않는다.
ENDPOINT_READY_EVENT = "SCENARIO_TBB_ENDPOINT_READY"

#: `ENDPOINT_READY_EVENT` 기록의 필수 field. endpoint가 자기 값만 보고한다 —
#: 세 endpoint를 합친 `resolved_config_set_sha256`은 여기 담지 않는다(§5.6.1대로
#: controller가 재계산한다).
ENDPOINT_READY_FIELDS = ("event", "endpoint_id", "endpoint_instance_id",
                         "session_generation", "run_id",
                         "resolved_config_sha256", "corpus_manifest_sha256")

#: ROC가 자동 broadcaster TX 관측 결선을 실제로 갖췄는지. controller는 이 선언이 없으면
#: `QUIESCENT`를 주장하지 않는다 — 관측 불가와 위반 0을 구분한다.
BROADCASTER_OBSERVER_FIELD = "broadcaster_tx_observer"


def validate_endpoint_ready(record: object) -> dict:
    """endpoint가 announce한 session identity를 검증한다.

    controller는 이 값을 **그대로** 쓴다 — 없는 값을 만들거나 추측하지 않는다.
    """
    if not isinstance(record, Mapping):
        raise ScenarioTbbError("ENDPOINT_READY_INVALID",
                               "endpoint ready 기록이 mapping이 아님")
    if record.get("event") != ENDPOINT_READY_EVENT:
        raise ScenarioTbbError("ENDPOINT_READY_INVALID",
                               "endpoint ready event 이름이 다름",
                               observed=record.get("event"))
    for name in ENDPOINT_READY_FIELDS:
        if record.get(name) is None:
            raise ScenarioTbbError("ENDPOINT_READY_INVALID",
                                   "endpoint ready field 누락", field=name)
    return dict(record)


def is_endpoint_ready_event(record: object) -> bool:
    return (isinstance(record, Mapping)
            and record.get("event") == ENDPOINT_READY_EVENT)


def is_tbb_tx_event(record: object) -> bool:
    """quiescence 판정에 세는 자동 TBB broadcaster/TX event인지."""
    if not isinstance(record, Mapping):
        return False
    return record.get("event") in TBB_TX_EVENTS


def validate_tx_terminal(record: object, *, tx_request_id: str) -> dict:
    """송신 endpoint의 TX terminal. **TX 완료만** 판정한다.

    admission 관련 필드를 읽지 않는다 — MASS-A의 admission은
    `validate_admission_terminal`이 별도로 판정한다.
    """
    if not isinstance(record, Mapping):
        raise ScenarioTbbError("TX_TERMINAL_INVALID",
                               "TX terminal이 mapping이 아님")
    if record.get("event") != SEQUENCE_TERMINAL_EVENT:
        raise ScenarioTbbError("TX_TERMINAL_INVALID",
                               "TX terminal event 이름이 다름",
                               event=record.get("event"))
    if record.get("tx_request_id") != tx_request_id:
        raise ScenarioTbbError("TX_REQUEST_NOT_IN_SESSION",
                               "다른 tx_request_id의 terminal",
                               expected=tx_request_id,
                               actual=record.get("tx_request_id"))
    terminals = record.get("fragment_terminals")
    if not isinstance(terminals, (list, tuple)) or len(terminals) != _FRAGMENT_COUNT:
        raise ScenarioTbbError("PARTIAL_TX_FAILED",
                               "fragment terminal이 4개가 아님")
    for index, entry in enumerate(terminals):
        if not isinstance(entry, Mapping) or entry.get("status") != "OK":
            raise ScenarioTbbError("PARTIAL_TX_FAILED",
                                   "fragment terminal이 OK가 아님", index=index)
    if record.get("sequence_terminal") != "SEQUENCE_TX_COMPLETED":
        raise ScenarioTbbError("TX_FRAGMENT_FAILED",
                               "sequence terminal이 완료가 아님",
                               sequence_terminal=record.get("sequence_terminal"))
    return dict(record)


def validate_admission_terminal(record: object, *,
                                expected_sequence_sha256: str) -> dict:
    """MASS-A의 최소 admission terminal을 판정한다 (v1.1.2 §5.7).

    receiver가 계산한 `sequence_sha256`이 **현재 expected digest 하나**와 일치할
    때만 귀속한다. 불일치는 `ADMISSION_DIGEST_MISMATCH`이며 호출자가 evidence에
    보존하되 acceptance에 사용하지 않는다.
    """
    if not isinstance(record, Mapping):
        raise ScenarioTbbError("ADMISSION_TERMINAL_INVALID",
                               "admission terminal이 mapping이 아님")
    if record.get("event") != ADMISSION_TERMINAL_EVENT:
        raise ScenarioTbbError("ADMISSION_TERMINAL_INVALID",
                               "admission terminal event 이름이 다름",
                               event=record.get("event"))
    missing = [name for name in ADMISSION_TERMINAL_FIELDS if name not in record]
    if missing:
        raise ScenarioTbbError("ADMISSION_TERMINAL_INVALID",
                               "admission terminal 필수 field 누락",
                               missing=missing)
    if record["endpoint_id"] != "MASS-A":
        raise ScenarioTbbError("WRONG_ENDPOINT",
                               "admission terminal은 MASS-A만 방출한다",
                               endpoint=record["endpoint_id"])
    if record["sequence_sha256"] != expected_sequence_sha256:
        raise ScenarioTbbError("ADMISSION_DIGEST_MISMATCH",
                               "receiver 계산 digest가 expected와 다름",
                               expected=expected_sequence_sha256,
                               actual=record["sequence_sha256"])
    # production `TbbAdmissionOutcome`의 값을 그대로 쓴다 — 같은 사실에 시험 전용
    # 별칭을 만들지 않는다(실측: MAC이 내는 값은 `ACCEPTED`다).
    from ...mac.tbb_selection import TbbAdmissionOutcome

    if record["admission_outcome"] != TbbAdmissionOutcome.ACCEPTED:
        raise ScenarioTbbError("ADMISSION_NOT_VERIFIED",
                               "admission outcome이 production ACCEPTED가 아님",
                               admission_outcome=record["admission_outcome"],
                               expected=TbbAdmissionOutcome.ACCEPTED,
                               production_reason=record.get("reason_code"))
    version = record["bulletin_board_version"]
    if isinstance(version, bool) or not isinstance(version, int):
        raise ScenarioTbbError("ADMISSION_TERMINAL_INVALID",
                               "bulletin_board_version이 정수가 아님")
    for name in ("board_fingerprint", "received_at_utc_ns"):
        if record[name] in (None, ""):
            raise ScenarioTbbError("ADMISSION_TERMINAL_INVALID",
                                   "필수 값이 비어 있음", field=name)
    return dict(record)


#: 모든 scenario command 응답의 schema 식별자.
RESPONSE_SCHEMA = "VDETER_SCENARIO_TBB_RESPONSE_V1"


class ScenarioTbbSeam:
    """endpoint 쪽 scenario command 경계. adapter가 주입받아 dispatch한다.

    `None`이면 adapter가 세 command를 전부 거부하므로, **현재 scenario profile에서만**
    이 seam을 주입하는 것으로 활성 범위가 정해진다 (A→B arm seam과 같은 방식).

    이 class는 session 결속·`step_id` 중복 방지·cleanup 이후 거부·응답 wrapping만
    소유한다. 실제 MAC/radio 동작은 주입된 세 callable이 수행한다 — 새 authority
    subsystem이나 cache layer를 만들지 않는다.
    """

    __slots__ = ("_session", "_actions", "_monotonic", "_issued", "_cleaned_up",
                 "endpoint_id", "call_log")

    def __init__(self, *, endpoint_id: str, session: Mapping,
                 broadcast_stop=None, tx_sequence=None, active_snapshot=None,
                 monotonic=None) -> None:
        self.endpoint_id = endpoint_id
        self._session = dict(session)
        self._actions = {
            BROADCAST_STOP: broadcast_stop,
            TX_SEQUENCE: tx_sequence,
            ACTIVE_SNAPSHOT: active_snapshot,
        }
        if monotonic is None:
            import time as _time
            monotonic = _time.monotonic_ns
        self._monotonic = monotonic
        self._issued: dict = {}
        self._cleaned_up = False
        self.call_log: list = []

    @property
    def session(self) -> dict:
        """이 endpoint의 session 결속(사본). announce·evidence 용도다."""
        return dict(self._session)

    def mark_cleanup(self) -> None:
        """cleanup 시작. 이후 mutation은 거부한다."""
        self._cleaned_up = True

    # --- 내부 ------------------------------------------------------------
    def _wrap(self, command_name: str, body: Mapping, *, call_outcome: str,
              reason_code, extra: Mapping | None = None) -> dict:
        response = {
            "schema": RESPONSE_SCHEMA,
            "scenario_id": SCENARIO_ID,
            "profile_id": PROFILE_ID,
            "run_id": self._session.get("run_id"),
            "endpoint_instance_id": self._session.get("endpoint_instance_id"),
            "session_generation": self._session.get("session_generation"),
            "endpoint_id": self.endpoint_id,
            "phase": body.get("phase"),
            "call_outcome": call_outcome,
            "reason_code": reason_code,
            "observed_at_monotonic_ns": int(self._monotonic()),
        }
        if command_name in MUTATIONS:
            response["step_id"] = body.get("step_id")
        # endpoint가 검증하지 않는 값은 controller 교차 확인용으로 echo한다.
        for name in ("resolved_config_sha256", "resolved_config_set_sha256",
                     "corpus_manifest_sha256"):
            if name in body:
                response[name] = body[name]
        if extra:
            response.update(dict(extra))
        return response

    def _binding_ok(self, body: Mapping) -> str | None:
        """요청의 session 결속을 검사한다. 어긋난 이유 코드를 돌려준다.

        **session이 실제로 아는 값만** 검사한다. endpoint는 세 endpoint를 합친
        `resolved_config_set_sha256`을 알 수 없으므로 그 값은 응답에 그대로 echo하고
        controller가 §5.6.1대로 교차 확인한다 — 없는 값을 만들어 비교하지 않는다.
        """
        if body.get("scenario_id") != SCENARIO_ID or \
                body.get("profile_id") != PROFILE_ID:
            return "WRONG_PROFILE"
        for name in ("run_id", "resolved_config_sha256",
                     "resolved_config_set_sha256", "corpus_manifest_sha256"):
            if name not in self._session:
                continue
            if body.get(name) != self._session.get(name):
                return "SESSION_BINDING_MISMATCH"
        if "endpoint_instance_id" in self._session and \
                body.get("endpoint_instance_id") != \
                self._session.get("endpoint_instance_id"):
            return "STALE_ENDPOINT_INSTANCE"
        if "session_generation" in self._session and \
                body.get("session_generation") != \
                self._session.get("session_generation"):
            return "STALE_SESSION_GENERATION"
        return None

    # --- adapter 진입점 ---------------------------------------------------
    def handle(self, command_name: str, body: Mapping) -> dict:
        """command 하나를 처리한다. 판정하지 않고 사실만 돌려준다."""
        body = dict(body or {})
        self.call_log.append({"command": command_name,
                              "phase": body.get("phase"),
                              "step_id": body.get("step_id")})
        if command_name not in COMMANDS:
            return self._wrap(command_name, body, call_outcome="NOT_CALLED",
                              reason_code="UNKNOWN_SCENARIO_COMMAND")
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
            if key in self._issued:
                return self._wrap(command_name, body, call_outcome="REFUSED",
                                  reason_code="IDEMPOTENCY_CONFLICT")
            self._issued[key] = body.get("phase")
        try:
            extra = action(body)
        except ScenarioTbbError as exc:
            return self._wrap(command_name, body, call_outcome="REFUSED",
                              reason_code=exc.reason_code)
        except Exception as exc:  # noqa: BLE001 - 장치 경계 사실을 그대로 전달
            return self._wrap(command_name, body, call_outcome="ERROR",
                              reason_code=f"{type(exc).__name__}")
        return self._wrap(command_name, body, call_outcome="OK",
                          reason_code=None, extra=extra)


# ----------------------------------------------------------------- 전송 client

class ScenarioTbbClient:
    """scenario command 전송기. transport는 주입받는다.

    `send(endpoint_id, command_name, body) -> response` 하나만 요구한다. 기존
    `ScenarioController`의 TEST socket 경로든 RF-off 시험의 in-process 경로든
    같은 계약을 쓴다.

    mutation은 `step_id`로 **중복 실행만** 막는다. cleanup 이후 mutation은 거부한다.
    새 권한 subsystem이나 결과 cache를 만들지 않는다.
    """

    def __init__(self, session: Mapping,
                 send: Callable[[str, str, dict], Mapping],
                 endpoint_sessions: Mapping | None = None,
                 monotonic_ns: Callable[[], int] | None = None,
                 expected_selection_policy: str = "received_at") -> None:
        self._session = dict(session)
        self._send = send
        #: snapshot의 `selection_policy` 기대값. 호출자가 run manifest 값을 넘긴다
        #: (공통 명세 5.1). 주지 않으면 기존 `received_at`이다.
        self._expected_selection_policy = str(expected_selection_policy)
        #: controller 자신의 monotonic. snapshot round trip을 재는 데만 쓴다. 주지
        #: 않으면 `time.monotonic_ns`다 — 기존 동작 그대로다.
        self._monotonic_ns = monotonic_ns or _time.monotonic_ns
        #: endpoint별 결속 override. `endpoint_instance_id`와
        #: `resolved_config_sha256`은 endpoint마다 다르므로 공통 session 하나로는
        #: 두 번째 endpoint부터 `SESSION_BINDING_MISMATCH`가 된다. 주지 않으면
        #: 기존 동작 그대로다 — 새 권한 계층이 아니다.
        self._endpoint_sessions = {
            str(key): dict(value)
            for key, value in dict(endpoint_sessions or {}).items()
        }
        self._issued: dict[tuple, str] = {}
        self._cleaned_up = False
        self.log: list[dict] = []
        #: 직전 snapshot에서 **본** 두 generation. 첫 조회는 기준이 없으므로 `None`이다.
        self._snapshot_clock_generation = None
        self._snapshot_generation = None

    @property
    def session(self) -> dict:
        return dict(self._session)

    def session_for(self, endpoint_id: str) -> dict:
        """그 endpoint에 보낼 결속. override가 없으면 공통 session이다."""
        merged = dict(self._session)
        merged.update(self._endpoint_sessions.get(str(endpoint_id)) or {})
        return merged

    def mark_cleanup(self) -> None:
        """cleanup 시작. 이후 mutation은 거부한다."""
        self._cleaned_up = True

    def _mutate(self, endpoint_id: str, command_name: str, body: dict) -> dict:
        if self._cleaned_up:
            raise ScenarioTbbError("CLEANUP_ALREADY_STARTED",
                                   "cleanup 이후 mutation은 거부한다",
                                   command=command_name)
        key = (endpoint_id, command_name, body["step_id"])
        if key in self._issued:
            raise ScenarioTbbError("IDEMPOTENCY_CONFLICT",
                                   "같은 step_id로 mutation을 다시 실행할 수 없다",
                                   endpoint=endpoint_id, step_id=body["step_id"])
        self._issued[key] = body["phase"]
        return self._call(endpoint_id, command_name, body)

    def _call(self, endpoint_id: str, command_name: str, body: dict) -> dict:
        response = self._send(endpoint_id, command_name, dict(body))
        self.log.append({"endpoint_id": endpoint_id, "command": command_name,
                         "phase": body.get("phase"),
                         "step_id": body.get("step_id"),
                         "call_outcome": (response or {}).get("call_outcome")})
        if not isinstance(response, Mapping):
            raise ScenarioTbbError("RESPONSE_INVALID",
                                   "응답이 mapping이 아님", command=command_name)
        return dict(response)

    # --- 세 command -------------------------------------------------------
    def broadcast_stop(self, *, step_id: str) -> dict:
        body = build_broadcast_stop_request(self.session_for("ROC"),
                                           step_id=step_id)
        return validate_broadcast_stop(
            self._mutate("ROC", BROADCAST_STOP, body))

    def tx_sequence(self, *, endpoint_id: str, step_id: str, phase: str,
                    corpus_id: str, expected_sequence_sha256: str) -> dict:
        assert_route_allowed(endpoint_id, phase)
        body = build_tx_sequence_request(
            self.session_for(endpoint_id), endpoint_id=endpoint_id,
            step_id=step_id,
            phase=phase, corpus_id=corpus_id,
            expected_sequence_sha256=expected_sequence_sha256)
        return validate_tx_sequence(
            self._mutate(endpoint_id, TX_SEQUENCE, body),
            endpoint_id=endpoint_id, corpus_id=corpus_id,
            expected_sequence_sha256=expected_sequence_sha256)

    def active_snapshot(self) -> dict:
        """MASS-A snapshot 하나. clock generation 변경과 stale snapshot을 거부한다.

        결과 cache나 observation counter를 만들지 않는다 — 직전에 **본** generation 두
        개만 들고 다음 조회의 판정 입력으로 쓴다 (§5.7의 "매회 현재 상태만").
        """
        body = build_active_snapshot_request(self.session_for("MASS-A"))
        response = self._call("MASS-A", ACTIVE_SNAPSHOT, body)
        # **응답을 받은 시각**으로 age를 잰다 (§8.1). endpoint가 찍은 시각을 controller
        # 시각으로 대체하지 않는다.
        snapshot = validate_active_snapshot(
            response,
            expected_clock_generation=self._snapshot_clock_generation,
            minimum_snapshot_generation=self._snapshot_generation,
            received_at_monotonic_ns=int(self._monotonic_ns()),
            expected_selection_policy=self._expected_selection_policy)
        self._snapshot_clock_generation = snapshot["clock_generation"]
        self._snapshot_generation = snapshot["snapshot_generation"]
        return snapshot
