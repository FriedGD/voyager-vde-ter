"""동일 시나리오 순차 반복 — 비자격 반복 측정.

이 모듈은 **판정을 소유하지 않는다**. 한 hardware session 안에서 같은 공개
scenario ID 하나를 순차 반복할 수 있는지 gate하고, trial namespace와 close 뒤
요약만 만든다. bring-up·readiness probe·STOP/close는 session당 한 번이고 여기서
늘리지 않는다 (§8.2).

새 process/thread/queue/poller/recorder/ledger/acceptance_id/writer lock을 만들지
않는다. 실패 trial의 자동 재시도는 0이다 (§2).

## family reset 판정 (§8.5, §8.6)

- **Type 0**: `N>1` 지원. workload child가 판정 확정 뒤 `cleanup()` 전에 기존
  snapshot seam으로 production lease 자연 만료와 정책 복귀를 관측한다.
- **TBB replay**: trial 1의 recovery B를 다음 trial의 baseline B로 재사용한다.
  broadcaster를 재시작하거나 A를 reset하지 않는다.

근거는 `family_reset_status()`에 코드로 남겼다. 임의의 reset subsystem·state
직접 수정·숨은 endpoint 재기동을 만들지 않는다.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

SUMMARY_ARTIFACT_TYPE = "VDETER_SCENARIO_REPEAT_SUMMARY_V1"
SUMMARY_FILENAME = "scenario-repeat-summary.json"
AUTHORITY = "DERIVED_NON_AUTHORITATIVE"

#: 이 산출물은 자격 판정이 아니다 (§9).
QUALIFICATION_STATUS = "NON_QUALIFYING_MEASUREMENT"

#: §3.3 — 기존 상한을 늘리지 않는다. workload당 900 s, close·회수·여유 700 s.
TRIAL_BUDGET_SECONDS = 900
CLOSE_BUDGET_SECONDS = 700
SESSION_BUDGET_SECONDS = 14400
#: §8.8 — Type 0 endpoint(MASS-A)의 session 누적 query 상한. 값은 frozen seam
#: `scenario_type0.QUERY_BUDGET`과 같으며 여기서 올리지 않는다. 이름만 준다.
TYPE0_QUERY_BUDGET = 128

STATUS_PASS = "PASS"
STATUS_FAIL = "FAIL"
STATUS_INCOMPLETE = "INCOMPLETE"
STATUS_NOT_RUN = "NOT_RUN"
STATUS_NOT_REQUIRED = "NOT_REQUIRED"

STOP_COMPLETED = "COMPLETED"
STOP_TRIAL_FAILED = "REPEAT_TRIAL_FAILED"
STOP_ISOLATION_FAILED = "REPEAT_TRIAL_ISOLATION_FAILED"
STOP_RESET_UNAVAILABLE = "REPEAT_RESET_UNAVAILABLE"
STOP_BUDGET_INSUFFICIENT = "REPEAT_BUDGET_INSUFFICIENT"
STOP_INTERRUPTED = "REPEAT_INTERRUPTED"


class RepeatRefused(ValueError):
    """CLI 표면 계약 위반. 장치를 열기 전에 거부한다 (§8.1)."""

    def __init__(self, reason_code: str, message: str) -> None:
        super().__init__(message)
        self.reason_code = reason_code


def parse_repeat(value):
    """`--repeat` 값 -> 양의 정수. 주지 않았으면 `None` (기존 경로 그대로)."""

    if value is None:
        return None
    try:
        count = int(value)
    except (TypeError, ValueError):
        raise RepeatRefused("REPEAT_COUNT_INVALID",
                            "--repeat는 1 이상의 정수여야 합니다: %r" % (value,))
    if count < 1:
        raise RepeatRefused("REPEAT_COUNT_INVALID",
                            "--repeat는 1 이상이어야 합니다: %d" % count)
    return count


def validate_surface(*, repeat, scenario, certificate_case=None):
    """§8.1 CLI 표면. scenario ID 하나를 명시해야 하고 --case both와 함께 쓸 수 없다."""

    if repeat is None:
        return
    if not scenario:
        raise RepeatRefused(
            "REPEAT_REQUIRES_EXPLICIT_SCENARIO",
            "--repeat는 공개 scenario ID 하나를 명시해야 합니다")
    if certificate_case == "both":
        raise RepeatRefused(
            "REPEAT_SINGLE_CASE_ONLY",
            "--repeat는 --case both와 함께 쓸 수 없습니다 — 한 실행 계약만 "
            "반복합니다")


def trial_id(run_id, ordinal) -> str:
    """§8.3 — `<session-run-id>-trial-<ordinal:03d>`."""

    return "%s-trial-%03d" % (run_id, int(ordinal))


def budget_sufficient(remaining_session_seconds, remaining_trials) -> bool:
    """§8.8 — 주어진 trial 수와 최종 close를 수용하는가.

    v1.2에서 이 함수 자체는 바뀌지 않았다. 바뀐 것은 **누가 몇을 넣는가**다.
    pre-open은 `remaining_trials=1`로, trial 직전 gate도 `1`로 부른다. 요청한
    `N` 전체를 한 session에 넣으라고 요구하지 않는다.
    """

    try:
        remaining = float(remaining_session_seconds)
    except (TypeError, ValueError):
        return False
    need = int(remaining_trials) * TRIAL_BUDGET_SECONDS + CLOSE_BUDGET_SECONDS
    return remaining >= need


def type0_query_budget_required(repeat_count) -> int:
    """Deterministic MASS-A query upper bound for one repeat session.

    trial 1  = auto-a 1 + b-active 8 + pre-lease 1 + post-attack 1
               + restoration 3                                     = 14
    중간 trial = resume-b 1 + pre-lease 1 + post-attack 1
               + restoration 3                                     =  6
    마지막    = resume-b 1 + pre-lease 1 + post-attack 1            =  3
               (마지막 trial은 다음 trial용 복귀 의무가 없다)

    stale probe는 endpoint가 거부하므로 accepted query를 소비하지 않는다.
    N=20이면 14 + 18*6 + 3 = 125으로 `TYPE0_QUERY_BUDGET`(128) 안이다.
    """

    count = int(repeat_count)
    if count <= 1:
        return 14
    return 14 + max(0, count - 2) * 6 + 3


def query_safe_max_trials(scenario_id) -> int | None:
    """한 session의 endpoint query budget이 허용하는 최대 trial 수 (§8.8).

    시간과 달리 query는 session 전체에 **누적**되므로 pre-open 상한으로 남는다.
    Type 0만 이 상한을 갖고, TBB replay는 갖지 않아 `None`을 돌려준다.

    campaign planner가 session chunk를 나눌 때 쓰는 값이며, 여기서 새 정책을
    만들지 않고 `type0_query_budget_required()`를 그대로 역산한다.
    """

    if not (str(scenario_id or "").startswith(TYPE0_SCENARIO_PREFIX)
            or str(scenario_id or "") == TYPE0_DEFENSE_SCENARIO_ID):
        return None
    count = 1
    while type0_query_budget_required(count + 1) <= TYPE0_QUERY_BUDGET:
        count += 1
    return count


CONTEXT_ARTIFACT_TYPE = "VDETER_REPEAT_TRIAL_CONTEXT_V1"

TYPE0_SCENARIO_PREFIX = "SC-VDE-006-TYPE0-MAC"
#: Type 0 방어 확인. family 접두로 시작하지 않으므로 아래 `startswith` 분기에 걸리지
#: 않는다 — 방어 분기는 전부 이 정확한 ID로 한다. 방어 성공이면 정책이 적용되지 않아
#: 적용 generation(`applied_policy_generation`)이 없고, 대신 불변 관측 generation
#: (`defense_policy_generation`)을 다음 trial로 넘긴다.
TYPE0_DEFENSE_SCENARIO_ID = "SC-VDE-006-TYPE0-AUTH-DEFENSE"
TBB_SCENARIO_ID = "SC-VDE-006-TBB-REPLAY"
#: 방어 확인 시나리오. 공격과 같은 replay 경로·같은 family isolation을 탄다
#: (방어 명세 4.6).
TBB_DEFENSE_SCENARIO_ID = "SC-VDE-006-TBB-REPLAY-DEFENSE"
#: trial 사이 복귀(`RESUME_B`)를 증명하는 TBB scenario. 기능 확인 시나리오
#: (`SC-VDE-TBB-START-TIME`)는 넣지 않는다 — `--repeat 1`만 허용한다(공통 명세 6.3).
TBB_REPEAT_SCENARIO_IDS = (TBB_SCENARIO_ID, TBB_DEFENSE_SCENARIO_ID)


def _scenario_payload(result, scenario_id):
    """coordinator result에서 그 공개 scenario의 payload를 exact lookup한다."""

    scenario = (result or {}).get("scenario") or {}
    results = scenario.get("results") or {}
    body = results.get(str(scenario_id))
    return dict(body) if isinstance(body, dict) else None


def result_isolation_status(result, scenario_id, *, has_next_trial):
    """Return the family-owned isolation result for one completed trial.

    The final trial deliberately has no next-trial restoration obligation.  An
    intermediate trial must carry the family evidence; absence is a failure,
    not an inferred PASS.
    """

    if not has_next_trial:
        return STATUS_NOT_REQUIRED
    name = str(scenario_id or "")
    if name == TYPE0_SCENARIO_PREFIX:
        # Type 0 baseline은 lease를 걸지 않는다 — 복귀시킬 정책이 없으므로
        # 복귀 evidence를 요구하지 않는다. 다음 trial의 `confirm_no_lease()`가
        # 세 endpoint의 lease 부재를 그대로 증명한다.
        return STATUS_NOT_REQUIRED
    if not (name.startswith(TYPE0_SCENARIO_PREFIX)
            or name == TYPE0_DEFENSE_SCENARIO_ID
            or name in TBB_REPEAT_SCENARIO_IDS):
        quiescence = (result or {}).get("quiescence") or {}
        return STATUS_PASS if quiescence.get("pass") is True else STATUS_FAIL
    payload = _scenario_payload(result, scenario_id)
    isolation = (payload or {}).get("repeat_isolation") or {}
    value = isolation.get("repeat_isolation_status")
    return value if value in (STATUS_PASS, STATUS_FAIL) else STATUS_FAIL


def trial_status(scenario_status, isolation_status):
    """Combine the two independent axes into the repeat-loop trial status."""

    if scenario_status == STATUS_INCOMPLETE:
        return STATUS_INCOMPLETE
    if scenario_status == STATUS_PASS and isolation_status in (
            STATUS_PASS, STATUS_NOT_REQUIRED):
        return STATUS_PASS
    return STATUS_FAIL


def build_trial_context(*, session_run_id, workload_id, scenario_id,
                        ordinal, total, previous_result=None) -> dict:
    """workload-local immutable 입력 (§8.3). acceptance도 ledger도 아니다."""

    ordinal, total = int(ordinal), int(total)
    body = {
        "artifact_type": CONTEXT_ARTIFACT_TYPE,
        "session_run_id": session_run_id,
        "workload_id": workload_id,
        "trial_id": trial_id(session_run_id, ordinal),
        "scenario_id": scenario_id,
        "trial_ordinal": ordinal,
        "trial_total": total,
        "has_next_trial": ordinal < total,
    }
    if ordinal > 1:
        previous = _scenario_payload(previous_result, scenario_id)
        if previous is None:
            # production에서는 지원 family만 이 경로에 들어온다. 일반 scenario는
            # `family_reset_status()`가 pre-open에서 막는다. 기존 loop 단위시험이
            # gate만 열어 실행할 때는 top-level quiescence를 isolation 근거로 쓴다.
            if str(scenario_id).startswith(TYPE0_SCENARIO_PREFIX) or \
                    str(scenario_id) == TYPE0_DEFENSE_SCENARIO_ID or \
                    str(scenario_id) in TBB_REPEAT_SCENARIO_IDS:
                raise RepeatRefused(
                    STOP_ISOLATION_FAILED,
                    "직전 trial의 scenario payload를 읽을 수 없습니다")
            quiescence = (previous_result or {}).get("quiescence") or {}
            if quiescence.get("pass") is not True:
                raise RepeatRefused(
                    STOP_ISOLATION_FAILED,
                    "직전 trial의 quiescence가 PASS가 아닙니다")
            body.update({
                "previous_trial_id": (previous_result or {}).get("trial_id"),
                "previous_isolation_status": STATUS_PASS,
            })
            return body
        # Type 0 baseline은 lease·정책 적용이 없어 복귀 evidence와 적용
        # generation을 만들지 않는다. 다음 제출 가능 여부는 quiescence와 다음
        # trial의 `confirm_no_lease()`가 소유한다.
        if str(scenario_id) == TYPE0_SCENARIO_PREFIX or not (
                str(scenario_id).startswith(TYPE0_SCENARIO_PREFIX)
                or str(scenario_id) == TYPE0_DEFENSE_SCENARIO_ID
                or str(scenario_id) in TBB_REPEAT_SCENARIO_IDS):
            quiescence = (previous_result or {}).get("quiescence") or {}
            if quiescence.get("pass") is not True:
                raise RepeatRefused(
                    STOP_ISOLATION_FAILED,
                    "직전 trial의 quiescence가 PASS가 아닙니다")
            body.update({
                "previous_trial_id": (previous_result or {}).get("trial_id"),
                "previous_isolation_status": STATUS_PASS,
            })
            return body
        isolation = previous.get("repeat_isolation") or {}
        if isolation.get("repeat_isolation_status") != STATUS_PASS:
            raise RepeatRefused(
                STOP_ISOLATION_FAILED,
                "직전 trial의 family isolation이 PASS가 아닙니다")
        body.update({
            "previous_trial_id": (previous_result or {}).get("trial_id"),
            "previous_isolation_status": STATUS_PASS,
        })
        if str(scenario_id).startswith(TYPE0_SCENARIO_PREFIX):
            generation = previous.get("applied_policy_generation")
            if not isinstance(generation, int) or isinstance(generation, bool):
                raise RepeatRefused(
                    STOP_ISOLATION_FAILED,
                    "직전 Type 0 trial의 적용 policy generation이 없습니다")
            body["previous_policy_generation"] = generation
        elif str(scenario_id) == TYPE0_DEFENSE_SCENARIO_ID:
            # 방어: 직전 trial은 DEFENSE_PASS여야 하고, 공격 뒤에도 그대로인 관측
            # generation을 다음 trial의 불변 비교 기준으로 넘긴다.
            if previous.get("defense_verdict") != "DEFENSE_PASS":
                raise RepeatRefused(
                    STOP_ISOLATION_FAILED,
                    "직전 방어 trial이 DEFENSE_PASS가 아닙니다")
            generation = previous.get("defense_policy_generation")
            if not isinstance(generation, int) or isinstance(generation, bool):
                raise RepeatRefused(
                    STOP_ISOLATION_FAILED,
                    "직전 방어 trial의 관측 policy generation이 없습니다")
            body["previous_policy_generation"] = generation
    return body


def family_reset_status(scenario_id, repeat_count):
    """(가능 여부, reason, 설명). `N>1`에서 family reset을 증명할 수 있는가.

    **Type 0 — 가능하다.** workload child가 표적 판정을 확정한 뒤
    `controller.cleanup()` 전까지 `ScenarioType0Client`가 살아 있고, 그 구간에서
    기존 `_snapshot()`을 bounded loop로 다시 불러 production
    `TimerPurpose.LEASE_EXPIRY`(FIXED_MEASUREMENT lease 240 s)가 lease를 걷어내고 policy
    generation을 올린 것을 관측할 수 있다. CLI 조회 채널·coordinator 새 control
    channel·state 직접 수정·endpoint 재기동이 필요 없다.

    **TBB replay — 가능하다.** trial 1은 기존 A→stop→B를 그대로 수행하고 B로
    recovery한다. trial 2+는 그 recovery B를 fresh snapshot으로 재검증한 뒤
    workload→replay A→recovery B만 수행한다. broadcaster 재개와 A reset이 없다.
    """

    # v1.2 §8.8 — pre-open은 **trial 하나와 close**만 묻는다. 요청한 N 전체가
    # 한 session에 들어가는지는 여기서 묻지 않고, trial 직전 동적 gate가 매번
    # 다시 계산한다. 상한값(trial 900·close 700·session 14,400)은 그대로다.
    if not budget_sufficient(SESSION_BUDGET_SECONDS, 1):
        required = TRIAL_BUDGET_SECONDS + CLOSE_BUDGET_SECONDS
        return (False, STOP_BUDGET_INSUFFICIENT,
                "repeat 시간 예산이 부족합니다 — trial 하나와 close도 "
                "들어가지 않습니다 (required=%d, available=%d)"
                % (required, SESSION_BUDGET_SECONDS))
    if int(repeat_count) <= 1:
        return True, None, ""
    name = str(scenario_id or "")
    if name.startswith(TYPE0_SCENARIO_PREFIX):
        # endpoint query budget 128. MASS-A의 결정적 최악은 trial 1=32,
        # 중간 trial=8, 마지막=3이다. 시간과 달리 query는 session 전체에 누적
        # 되므로 이 상한은 pre-open에 그대로 남는다 (§8.8).
        required = type0_query_budget_required(repeat_count)
        if required > TYPE0_QUERY_BUDGET:
            return (False, STOP_BUDGET_INSUFFICIENT,
                    "Type 0 repeat query 예산이 부족합니다 "
                    "(required=%d, available=%d)"
                    % (required, TYPE0_QUERY_BUDGET))
        return True, None, ""
    if name == TYPE0_DEFENSE_SCENARIO_ID:
        # 방어 성공이면 lease가 생기지 않으므로 240초 자연 만료 대기가 없다. trial 사이
        # 격리는 MASS-A snapshot 하나(lease 없음·정책 불변)이며, 공격 repeat의 query
        # 상한식이 그 위쪽 경계다.
        required = type0_query_budget_required(repeat_count)
        if required > TYPE0_QUERY_BUDGET:
            return (False, STOP_BUDGET_INSUFFICIENT,
                    "Type 0 방어 repeat query 예산이 부족합니다 "
                    "(required=%d, available=%d)"
                    % (required, TYPE0_QUERY_BUDGET))
        return True, None, ""
    if name in TBB_REPEAT_SCENARIO_IDS:
        # TBB replay에는 Type 0 query 상한을 적용하지 않는다 — 다른 family의
        # 계약이다.
        return True, None, ""
    return (False, STOP_RESET_UNAVAILABLE,
            "%s는 --repeat 1만 지원합니다 — 이 scenario의 trial 사이 초기 상태 "
            "복귀를 증명하는 계약이 없습니다" % name)


def trial_isolation_problems(result) -> list:
    """§8.4 1~4 — 직전 trial이 다음 제출을 허용하는 상태인가.

    workload 결과에 이미 실린 사실만 본다. 새 polling·조회를 하지 않는다.
    """

    problems = []
    if not isinstance(result, dict) or not result:
        return ["이전 trial 결과가 없다"]
    if result.get("status") != STATUS_PASS:
        problems.append("이전 trial status=%s" % result.get("status"))
    scenario = (result.get("scenario") or {}).get("results") or {}
    if len(scenario) == 1:
        payload = next(iter(scenario.values()))
        scenario_id = str((payload or {}).get("scenario_id") or "")
        # Type 0 baseline은 lease도 정책 적용도 하지 않는다 — 복귀 evidence와
        # 적용 generation을 요구하지 않는다. 대신 아래 quiescence 조건과 다음
        # trial의 `confirm_no_lease()`가 다음 제출 가능 여부를 소유한다.
        baseline_control = scenario_id == TYPE0_SCENARIO_PREFIX
        if scenario_id == TYPE0_DEFENSE_SCENARIO_ID:
            # 방어: 적용 generation을 요구하지 않는다. 격리 PASS·DEFENSE_PASS·불변 관측
            # generation이 다음 제출 조건이다.
            isolation = (payload or {}).get("repeat_isolation") or {}
            if isolation.get("repeat_isolation_status") != STATUS_PASS:
                problems.append("family isolation=%s" %
                                isolation.get("repeat_isolation_status"))
            if (payload or {}).get("defense_verdict") != "DEFENSE_PASS":
                problems.append("defense_verdict=%s"
                                % (payload or {}).get("defense_verdict"))
            generation = (payload or {}).get("defense_policy_generation")
            if not isinstance(generation, int) or isinstance(generation, bool):
                problems.append("defense_policy_generation을 읽을 수 없다")
        elif not baseline_control and (
                scenario_id.startswith(TYPE0_SCENARIO_PREFIX)
                or scenario_id in TBB_REPEAT_SCENARIO_IDS):
            isolation = (payload or {}).get("repeat_isolation") or {}
            if isolation.get("repeat_isolation_status") != STATUS_PASS:
                problems.append("family isolation=%s" %
                                isolation.get("repeat_isolation_status"))
            generation = (payload or {}).get("applied_policy_generation")
            if scenario_id.startswith(TYPE0_SCENARIO_PREFIX) and \
                    (not isinstance(generation, int)
                     or isinstance(generation, bool)):
                problems.append("applied_policy_generation을 읽을 수 없다")
        elif baseline_control:
            # baseline인데 정책이 적용됐다면 Type 0이 샌 것이다.
            leaked = (payload or {}).get("applied_policy_generation")
            if isinstance(leaked, int) and not isinstance(leaked, bool):
                problems.append(
                    "baseline인데 정책 generation %s이 적용됐다" % leaked)
    quiescence = result.get("quiescence") or {}
    if quiescence and quiescence.get("pass") is not True:
        problems.append("quiescence pass=%s" % quiescence.get("pass"))
    non_terminal = quiescence.get("non_terminal_transfers")
    if non_terminal:
        problems.append("non_terminal_transfers=%s" % non_terminal)
    pending = quiescence.get("pending_tx")
    if pending:
        problems.append("pending_tx=%s" % pending)
    faults = quiescence.get("faults")
    if faults:
        problems.append("coordinator_faults=%s" % faults)
    return problems


def namespace_conflict(issued, candidate) -> bool:
    """§8.4-5 — 새 trial의 고유 ID가 이전 issued set과 겹치는가."""

    return candidate in set(issued or ())


# ------------------------------------------------------------ 요약 (§9)


def _sha256_of(path) -> str | None:
    try:
        return hashlib.sha256(Path(path).read_bytes()).hexdigest()
    except OSError:
        return None


def build_repeat_summary(*, scenario_id, run_id, requested, trials,
                         stop_reason, hardware_bringup_count,
                         session_close_status, run_root) -> dict:
    """§9 schema. 비율을 만들지 않고 명시 trial 수와 개별 결과만 싣는다."""

    rows = []
    completed = 0
    passed = 0
    stopped_after = 0
    for entry in trials:
        status = entry.get("status")
        ordinal = int(entry.get("ordinal"))
        scenario_status = entry.get("scenario_status", status)
        isolation_status = entry.get(
            "isolation_status",
            STATUS_NOT_REQUIRED if ordinal == int(requested)
            else (STATUS_PASS if status == STATUS_PASS else STATUS_FAIL))
        relpath = None
        digest = None
        if entry.get("workload_id"):
            candidate = (Path(run_root) / "workloads"
                         / str(entry["workload_id"]) / "scenario-result.json")
            if candidate.is_file():
                relpath = "workloads/%s/scenario-result.json" % entry["workload_id"]
                digest = _sha256_of(candidate)
        if status != STATUS_NOT_RUN:
            completed += 1
            stopped_after = max(stopped_after, ordinal)
        if status == STATUS_PASS:
            passed += 1
        rows.append({"ordinal": ordinal,
                     "trial_id": entry.get("trial_id"),
                     "workload_id": entry.get("workload_id"),
                     "scenario_status": scenario_status,
                     "isolation_status": isolation_status,
                     "status": status,
                     "scenario_result_relpath": relpath,
                     "scenario_result_sha256": digest})
    return {
        "artifact_type": SUMMARY_ARTIFACT_TYPE,
        "authority": AUTHORITY,
        "scenario_id": scenario_id,
        "run_id": run_id,
        "requested_trials": int(requested),
        "completed_trials": completed,
        "passed_trials": passed,
        "stopped_after_trial": stopped_after,
        "stop_reason": stop_reason,
        "hardware_bringup_count": int(hardware_bringup_count),
        "session_close_status": session_close_status,
        "trials": rows,
        "qualification_status": QUALIFICATION_STATUS,
    }


def summary_path(run_root) -> Path:
    return Path(run_root) / SUMMARY_FILENAME


def write_repeat_summary(run_root, summary):
    """close 뒤 한 번 기록한다. 이미 있으면 덮어쓰지 않는다."""

    path = summary_path(run_root)
    if path.exists():
        return None
    path.parent.mkdir(parents=True, exist_ok=True)
    staging = path.with_name(path.name + ".partial")
    with open(staging, "w", encoding="utf-8", newline="\n") as handle:
        json.dump(summary, handle, ensure_ascii=True, sort_keys=True, indent=1)
        handle.write("\n")
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(staging, path)
    return path


def render_repeat_summary(summary) -> list:
    """close 뒤 한 번 출력하는 블록 (§9)."""

    if not isinstance(summary, dict) or \
            summary.get("artifact_type") != SUMMARY_ARTIFACT_TYPE:
        return []
    rows = summary.get("trials") or []
    not_run = sum(1 for row in rows if row.get("status") == STATUS_NOT_RUN)
    lines = [
        "",
        "[REPEAT] %s — requested=%s completed=%s passed=%s not_run=%s"
        % (summary.get("scenario_id"), summary.get("requested_trials"),
           summary.get("completed_trials"), summary.get("passed_trials"),
           not_run),
        "  stop_reason=%s stopped_after_trial=%s"
        % (summary.get("stop_reason"), summary.get("stopped_after_trial")),
        "  hardware_bringup_count=%s session_close_status=%s"
        % (summary.get("hardware_bringup_count"),
           summary.get("session_close_status")),
        "  qualification_status=%s" % summary.get("qualification_status"),
    ]
    for row in rows:
        lines.append("  trial %s %-10s %-8s %s"
                     % (row.get("ordinal"), row.get("trial_id") or "-",
                        row.get("status"),
                        row.get("scenario_result_relpath") or "-"))
    return lines
