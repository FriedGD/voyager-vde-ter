"""반복 측정 campaign — session 분할 계획과 offline 집계.

이 모듈은 **RF 경로를 건드리지 않는다**. 하는 일은 둘이다.

1. **planner** — 한 scenario의 목표 횟수를 `vdeter run --repeat N` session으로
   나눈다. 나누는 기준은 기존 admission 계약뿐이다 (§8.8): Type 0 endpoint
   query 상한과 "trial 하나+close" 시간 조건. 시간 쪽은 session 안에서 동적
   gate가 다시 보므로 여기서 예상 소요시간을 추정하지 않는다.
2. **collector** — 끝난 session들의 원본 artifact를 **읽기만** 해서 scenario별
   집계 JSON 하나를 만든다. 원본을 고치거나 덮어쓰지 않는다.

새 thread/process/queue/controller/daemon을 만들지 않는다. 실패 trial을 자동
재실행하지 않는다. 판정 문자열을 새로 만들지 않고 원본이 말한 것만 옮긴다.
"""

from __future__ import annotations

import hashlib
import json
import os

ARTIFACT_TYPE = "VDETER_SCENARIO_MEASUREMENT_SET_V1"

TARGET_VALID_MEASUREMENTS = 20
MINIMUM_VALID_MEASUREMENTS = 10

#: 목표를 채웠을 때의 status. 목표 수를 이름에 넣는다 — target이 10인데
#: "COMPLETE_20"을 쓰면 산출물이 목표를 잘못 말한다.
STATUS_COMPLETE_TEMPLATE = "COMPLETE_%d"
STATUS_COMPLETE = STATUS_COMPLETE_TEMPLATE % TARGET_VALID_MEASUREMENTS
STATUS_PARTIAL = "PARTIAL_MINIMUM_MET"
STATUS_INCOMPLETE = "INCOMPLETE_MINIMUM_NOT_MET"

#: scenario별 산출물 이름. 정확히 이 다섯 개만 만든다.
SCENARIO_FILES = {
    "SC-VDE-006-TBB-REPLAY": "tbb-replay.json",
    # Type 0 음성 대조군 — 접미사 없는 family ID가 baseline이다.
    "SC-VDE-006-TYPE0-MAC": "type0-baseline.json",
    "SC-VDE-006-TYPE0-MAC-SI1-LIMIT4": "type0-si1-limit4.json",
    "SC-VDE-006-TYPE0-MAC-SI0-LIMIT0": "type0-si0-limit0.json",
    "SC-VDE-006-TYPE0-MAC-SI0-LIMIT127": "type0-si0-limit127.json",
    "SC-VDE-006-TYPE0-MAC-SI511-LIMIT4": "type0-si511-limit4.json",
}

#: session 시작 상한과 trial 시도 상한. 무한 재시도를 막는 값이며 판정 기준이
#: 아니다.
MAX_SESSIONS_PER_SCENARIO = 10
MAX_TRIAL_ATTEMPTS_PER_SCENARIO = 30
#: 같은 환경 실패 signature가 이만큼 연속되면 그 scenario를 멈춘다.
MAX_CONSECUTIVE_SAME_FAILURE = 3

SUMMARY_FILENAME = "scenario-repeat-summary.json"
RESULT_FILENAME = "scenario-result.json"


class CampaignRefused(ValueError):
    """계획 단계 fail-closed. 장치를 열기 전에 멈춘다."""

    def __init__(self, reason_code: str, message: str) -> None:
        super().__init__(message)
        self.reason_code = reason_code


# =============================================================================
# planner — session 분할
# =============================================================================


def session_chunk(scenario_id, remaining):
    """이 scenario의 다음 session이 요청할 `--repeat N`.

    시간은 session 안에서 trial마다 다시 보므로 여기서 추정하지 않는다 (§8.8).
    여기서 자르는 것은 **session 전체에 누적되는** Type 0 query 상한뿐이다.
    TBB replay에는 그 상한이 없으므로 남은 횟수를 그대로 요청한다.
    """

    from apps.standalone import scenario_repeat

    remaining = int(remaining)
    if remaining < 1:
        raise CampaignRefused("CAMPAIGN_NO_REMAINING",
                              "남은 측정 횟수가 없습니다: %d" % remaining)
    limit = scenario_repeat.query_safe_max_trials(scenario_id)
    chunk = remaining if limit is None else min(remaining, int(limit))
    allowed, reason, detail = scenario_repeat.family_reset_status(
        scenario_id, chunk)
    if not allowed:
        # planner가 만든 chunk는 production admission을 반드시 통과해야 한다.
        # 통과하지 못하면 장치를 열지 않고 여기서 멈춘다.
        raise CampaignRefused(reason, detail)
    return chunk


def plan_sessions(scenario_id, target=TARGET_VALID_MEASUREMENTS):
    """목표 횟수를 query-safe chunk 목록으로 나눈다 (계획용, 하한 아님).

    실제 수행 수는 session 안 동적 gate가 정한다. 이 목록은 "최소 몇 session을
    열 계획인가"를 보여줄 뿐이며 결과를 미리 고정하지 않는다.
    """

    chunks = []
    remaining = int(target)
    while remaining > 0:
        chunk = session_chunk(scenario_id, remaining)
        chunks.append(chunk)
        remaining -= chunk
    return chunks


def session_may_continue(repeat_summary):
    """끝난 session 다음에 새 session을 열어도 되는가.

    `(가능 여부, 이유)`. budget 부족으로 **정상 종료**했고 close가 PASS일 때만
    이어간다. trial FAIL·isolation FAIL·interrupt·close 실패는 이어가지 않는다 —
    자동 재시도가 아니기 때문이다.
    """

    from apps.standalone import scenario_repeat

    if not isinstance(repeat_summary, dict) or not repeat_summary:
        return False, "repeat summary를 읽을 수 없다"
    close = repeat_summary.get("session_close_status")
    if close != scenario_repeat.STATUS_PASS:
        return False, "session close가 PASS가 아니다 (%s)" % (close,)
    stop = repeat_summary.get("stop_reason")
    if stop == scenario_repeat.STOP_COMPLETED:
        return True, ""
    if stop == scenario_repeat.STOP_BUDGET_INSUFFICIENT:
        return True, ""
    return False, "stop_reason=%s" % (stop,)


def stop_for_repeated_environment_failure(signatures) -> str | None:
    """같은 환경 실패가 연속 `MAX_CONSECUTIVE_SAME_FAILURE`회면 멈춘다.

    `signatures`는 시도 순서대로의 실패 signature 목록이며, 성공한 시도는
    `None`으로 들어와 연속을 끊는다. 무한 재시도를 막는 장치이고 판정 기준을
    완화하지 않는다.
    """

    streak = 0
    current = None
    for signature in signatures:
        if signature is None:
            streak, current = 0, None
            continue
        if signature == current:
            streak += 1
        else:
            streak, current = 1, signature
        if streak >= MAX_CONSECUTIVE_SAME_FAILURE:
            return current
    return None


def next_run_id(campaign_id, scenario_id, session_index) -> str:
    """session마다 새 run ID. 끝난 session을 재사용하지 않는다."""

    short = SCENARIO_FILES[scenario_id].rsplit(".", 1)[0]
    return "%s-%s-session-%03d" % (campaign_id, short, int(session_index))


# =============================================================================
# collector — 원본 artifact 읽기
# =============================================================================


def _sha256_file(path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def _load_json(path):
    with open(path, "r", encoding="utf-8") as handle:
        return json.load(handle)


def _deployment_head(run_root):
    """설치본의 producer head. run root에서 위로 올라가며 배포 manifest를 찾는다.

    실행환경에는 git이 없다 (installation manifest V2도 git 정보를 담지 않는다).
    HEAD를 선언하는 권위 파일은 배포 package manifest 하나뿐이고, Type 0 run은
    그 값을 `run_binding`에 복사해 두지만 TBB replay run은 복사하지 않는다.
    여기서 값을 만들지 않고 그 파일이 선언한 것을 그대로 읽는다.
    """

    current = os.path.abspath(run_root)
    for _ in range(4):
        current = os.path.dirname(current)
        if not current:
            break
        candidate = os.path.join(current, "deploy-package-manifest.json")
        if os.path.isfile(candidate):
            try:
                return _load_json(candidate).get("source_head")
            except (OSError, ValueError):
                return None
    return None


def _session_provenance(run_root) -> dict:
    """session 단위 결속. 없으면 만들지 않고 None으로 남긴다."""

    fields = {
        "producer_git_head": None,
        "installation_sha256": None,
        "rf_manifest_sha256": None,
        "operation_manifest_sha256": None,
        "tooling_manifest_sha256": None,
        "identity_fingerprint": None,
        "corpus_manifest_sha256": None,
    }
    try:
        meta = _load_json(os.path.join(run_root, "run.json"))
    except (OSError, ValueError):
        return fields
    for name in ("installation_sha256", "rf_manifest_sha256",
                 "operation_manifest_sha256", "tooling_manifest_sha256",
                 "identity_fingerprint"):
        fields[name] = meta.get(name)
    type0 = meta.get("scenario_type0_mac") or {}
    binding = type0.get("run_binding") or {}
    fields["producer_git_head"] = (binding.get("producer_git_head")
                                   or _deployment_head(run_root))
    fields["corpus_manifest_sha256"] = (
        binding.get("tbb_manifest_sha256")
        or (meta.get("scenario_tbb_replay") or {}).get(
            "corpus_manifest_sha256"))
    return fields


def _close_facts(run_root) -> dict:
    """close·cleanup 사실. summary.json이 말한 것만 옮긴다."""

    facts = {"session_close_status": None, "cleanup_status": None,
             "session_duration_s": None, "workers_after_stop": None,
             "b210_rediscovered": None}
    try:
        summary = _load_json(os.path.join(run_root, "summary.json"))
    except (OSError, ValueError):
        return facts
    close = summary.get("close") or {}
    closed = close.get("closed") or {}
    cleanup = closed.get("cleanup") or {}
    facts["session_close_status"] = (
        "PASS" if close.get("pass") is True
        else "FAIL" if close.get("pass") is False else None)
    facts["cleanup_status"] = (
        "PASS" if cleanup.get("pass") is True
        else "FAIL" if cleanup.get("pass") is False else None)
    facts["session_duration_s"] = closed.get("duration_s")
    facts["workers_after_stop"] = cleanup.get("workers_after_stop")
    rediscovery = cleanup.get("rediscovery")
    facts["b210_rediscovered"] = (
        all(bool(value) for value in rediscovery.values()) and len(rediscovery) == 3
        if isinstance(rediscovery, dict) and rediscovery else None)
    return facts


def _original_scenario_status(run_root, workload_id):
    """원래 scenario verdict. coordinator가 쓴 workload 결과에서 읽는다."""

    path = os.path.join(run_root, "session", "results",
                        "%s.json" % workload_id)
    try:
        result = _load_json(path)
    except (OSError, ValueError):
        return None
    scenario = result.get("scenario") or {}
    return scenario.get("status")


def _workload_times(run_root, workload_id) -> dict:
    """trial의 시작·종료 시각과 경과. workload trace가 말한 것만 쓴다."""

    times = {"started_utc": None, "terminal_utc": None,
             "elapsed_seconds": None}
    path = os.path.join(run_root, "workloads", workload_id,
                        "workload-trace.jsonl")
    try:
        with open(path, "r", encoding="utf-8") as handle:
            rows = [json.loads(line) for line in handle if line.strip()]
    except (OSError, ValueError):
        return times
    for row in rows:
        if row.get("event") == "workload_begin":
            times["started_utc"] = row.get("t_utc")
        elif row.get("event") == "workload_end":
            times["terminal_utc"] = row.get("t_utc")
            monotonic = row.get("t_monotonic_s")
            if isinstance(monotonic, (int, float)):
                times["elapsed_seconds"] = round(float(monotonic), 3)
    return times


def _measurement_problems(*, trial, result_doc, result_path,
                          declared_sha256, original_status, close_facts,
                          scenario_id, seen_ids) -> list:
    """유효 측정이 **아닌** 이유 목록. 비어 있으면 valid다."""

    problems = []
    for name in ("run_id", "trial_id", "workload_id"):
        value = trial.get(name) if name != "run_id" else trial.get("run_id")
        if not value:
            problems.append("%s가 없다" % name)
    if result_doc is None:
        problems.append("scenario-result.json을 읽을 수 없다: %s" % result_path)
        return problems
    if result_doc.get("status") != "COMPLETE":
        problems.append("scenario-result status=%s (COMPLETE 아님)"
                        % (result_doc.get("status"),))
    if result_doc.get("scenario_id") != scenario_id:
        problems.append("scenario_id가 다르다 (%s)"
                        % (result_doc.get("scenario_id"),))
    if original_status != "PASS":
        problems.append("원래 scenario verdict가 PASS가 아니다 (%s)"
                        % (original_status,))
    evidence = result_doc.get("source_evidence") or []
    if not evidence:
        problems.append("source evidence가 비어 있다")
    for item in evidence:
        if not isinstance(item, dict) or not item.get("relpath") \
                or not item.get("sha256"):
            problems.append("source evidence 항목에 경로/SHA-256이 없다")
            break
    observed = _sha256_file(result_path) if os.path.isfile(result_path) \
        else None
    if declared_sha256 and observed and declared_sha256 != observed:
        problems.append("repeat summary가 선언한 digest와 파일이 다르다")
    # trial evidence가 다른 trial과 섞이지 않았는가.
    if result_doc.get("trial_id") != trial.get("trial_id"):
        problems.append("result의 trial_id가 summary와 다르다 (%s)"
                        % (result_doc.get("trial_id"),))
    if result_doc.get("workload_id") != trial.get("workload_id"):
        problems.append("result의 workload_id가 summary와 다르다 (%s)"
                        % (result_doc.get("workload_id"),))
    # close/cleanup은 **결과가 확인됐는가**로 본다. session close verdict는 그
    # session에서 **다른 trial 하나라도** 실패하면 FAIL이 되므로(설계된 rc=1),
    # 그것만으로 멀쩡한 trial을 무효로 세면 무관한 이유로 측정을 버리게 된다.
    # 대신 장치 해제가 실제로 끝났는지를 요구한다 — cleanup PASS, 잔여 worker 0,
    # B210 3/3 재발견. 이 셋 중 하나라도 어긋나면 유효 측정이 아니다.
    if close_facts.get("session_close_status") is None:
        problems.append("session close 결과가 기록되지 않았다")
    if close_facts.get("cleanup_status") != "PASS":
        problems.append("cleanup이 PASS가 아니다 (%s)"
                        % (close_facts.get("cleanup_status"),))
    if close_facts.get("workers_after_stop") != 0:
        problems.append("정지 후 잔여 worker가 0이 아니다 (%s)"
                        % (close_facts.get("workers_after_stop"),))
    if close_facts.get("b210_rediscovered") is not True:
        problems.append("B210 3/3 재발견이 확인되지 않았다 (%s)"
                        % (close_facts.get("b210_rediscovered"),))
    for name in ("trial_id", "workload_id"):
        value = trial.get(name)
        if value and value in seen_ids[name]:
            problems.append("%s가 다른 측정과 중복이다 (%s)" % (name, value))
    return problems


def collect_scenario(scenario_id, run_roots, *, campaign_id,
                     target=TARGET_VALID_MEASUREMENTS,
                     minimum=MINIMUM_VALID_MEASUREMENTS) -> dict:
    """여러 session의 원본을 읽어 scenario 하나의 집계 객체를 만든다.

    `run_roots`는 session run root 경로 목록이며 **넘어온 순서 그대로** 센다.
    원본을 열어 읽기만 하고 쓰지 않는다.
    """

    measurements = []
    failures = []
    seen = {"trial_id": set(), "workload_id": set()}
    session_count = 0
    for run_root in run_roots:
        session_count += 1
        summary_path = os.path.join(run_root, SUMMARY_FILENAME)
        try:
            summary = _load_json(summary_path)
        except (OSError, ValueError) as error:
            failures.append({
                "run_root": os.path.basename(run_root),
                "kind": "REPEAT_SUMMARY_UNREADABLE",
                "detail": "%s: %s" % (type(error).__name__, error),
            })
            continue
        provenance = _session_provenance(run_root)
        close_facts = _close_facts(run_root)
        for trial in summary.get("trials") or []:
            relpath = trial.get("scenario_result_relpath")
            record = {
                "run_id": summary.get("run_id"),
                "trial_id": trial.get("trial_id"),
                "workload_id": trial.get("workload_id"),
                "trial_status": trial.get("status"),
            }
            if trial.get("status") == "NOT_RUN" or not relpath:
                failures.append(dict(record, kind="NOT_RUN",
                                     detail=summary.get("stop_reason")))
                continue
            result_path = os.path.join(run_root, relpath)
            try:
                result_doc = _load_json(result_path)
            except (OSError, ValueError):
                result_doc = None
            original_status = _original_scenario_status(
                run_root, trial.get("workload_id"))
            problems = _measurement_problems(
                trial=dict(trial, run_id=summary.get("run_id")),
                result_doc=result_doc, result_path=result_path,
                declared_sha256=trial.get("scenario_result_sha256"),
                original_status=original_status, close_facts=close_facts,
                scenario_id=scenario_id, seen_ids=seen)
            if problems:
                failures.append(dict(record, kind="INVALID",
                                     detail="; ".join(problems)))
                continue
            seen["trial_id"].add(trial.get("trial_id"))
            seen["workload_id"].add(trial.get("workload_id"))
            times = _workload_times(run_root, trial.get("workload_id"))
            measurements.append({
                "ordinal": len(measurements) + 1,
                "run_id": summary.get("run_id"),
                "trial_id": trial.get("trial_id"),
                "workload_id": trial.get("workload_id"),
                "scenario_result_relpath": relpath,
                "scenario_result_sha256": trial.get("scenario_result_sha256"),
                "original_scenario_status": original_status,
                "scenario_result_status": result_doc.get("status"),
                "session_close_status": close_facts["session_close_status"],
                "cleanup_status": close_facts["cleanup_status"],
                "workers_after_stop": close_facts["workers_after_stop"],
                "b210_rediscovered": close_facts["b210_rediscovered"],
                "result": result_doc.get("result"),
                "producer_git_head": provenance["producer_git_head"],
                "installation_sha256": provenance["installation_sha256"],
                "rf_manifest_sha256": provenance["rf_manifest_sha256"],
                "operation_manifest_sha256":
                    provenance["operation_manifest_sha256"],
                "tooling_manifest_sha256":
                    provenance["tooling_manifest_sha256"],
                "corpus_manifest_sha256": provenance["corpus_manifest_sha256"],
                "started_utc": times["started_utc"],
                "terminal_utc": times["terminal_utc"],
                "elapsed_seconds": times["elapsed_seconds"],
            })
    valid = len(measurements)
    if valid >= int(target):
        status = STATUS_COMPLETE_TEMPLATE % int(target)
    elif valid >= int(minimum):
        status = STATUS_PARTIAL
    else:
        status = STATUS_INCOMPLETE
    return {
        "artifact_type": ARTIFACT_TYPE,
        "campaign_id": campaign_id,
        "scenario_id": scenario_id,
        "target_valid_measurements": int(target),
        "minimum_valid_measurements": int(minimum),
        "status": status,
        "valid_measurement_count": valid,
        "invalid_or_failed_attempt_count": len(failures),
        "session_count": session_count,
        "measurements": measurements,
        "failures": failures,
        "aggregates": build_aggregates(scenario_id, measurements),
    }


# =============================================================================
# aggregates
# =============================================================================


def _counts(values) -> dict:
    """값별 횟수. null은 버리지 않고 "null" key로 센다."""

    tally = {}
    for value in values:
        key = "null" if value is None else str(value)
        tally[key] = tally.get(key, 0) + 1
    return dict(sorted(tally.items()))


def percentile95(samples):
    """p95 — 정렬 후 **nearest-rank**. 표본이 없으면 None.

    보간하지 않는다. rank = ceil(0.95 * n)이고 1-기반이다. 이 정의를 시험으로
    고정한다 — 구현이 바뀌어도 숫자가 조용히 달라지지 않게 한다.
    """

    ordered = sorted(float(value) for value in samples)
    if not ordered:
        return None
    rank = -(-95 * len(ordered) // 100)  # ceil(0.95 * n), 정수 연산
    return ordered[max(1, rank) - 1]


def _median(ordered):
    count = len(ordered)
    middle = count // 2
    if count % 2:
        return ordered[middle]
    return (ordered[middle - 1] + ordered[middle]) / 2.0


def numeric_stats(values) -> dict:
    """표본 통계. null/NOT_OBSERVED는 0으로 바꾸지 않고 **분모에서 뺀다**."""

    samples = [float(value) for value in values
               if isinstance(value, (int, float))
               and not isinstance(value, bool)]
    missing = len(list(values)) - len(samples)
    if not samples:
        return {"count": 0, "missing_count": missing, "min": None,
                "median": None, "p95": None, "max": None}
    ordered = sorted(samples)
    return {
        "count": len(ordered),
        "missing_count": missing,
        "min": ordered[0],
        "median": _median(ordered),
        "p95": percentile95(ordered),
        "max": ordered[-1],
    }


def _field(measurements, name):
    return [(item.get("result") or {}).get(name) for item in measurements]


def _bool_ratio(values) -> dict:
    """true 비율. null을 false로 바꾸지 않고 따로 센다."""

    true_count = sum(1 for value in values if value is True)
    false_count = sum(1 for value in values if value is False)
    other = len(list(values)) - true_count - false_count
    total = true_count + false_count
    return {
        "true": true_count,
        "false": false_count,
        "null_or_other": other,
        "true_ratio": (true_count / total) if total else None,
    }


def build_aggregates(scenario_id, measurements) -> dict:
    if not str(scenario_id or "").startswith("SC-VDE-006-TYPE0-MAC"):
        return _tbb_aggregates(measurements)
    return _type0_aggregates(measurements)


def _type0_aggregates(measurements) -> dict:
    sent = _field(measurements, "target_short_data_sent_count")
    sent_numeric = [value for value in sent
                    if isinstance(value, int) and not isinstance(value, bool)]
    return {
        "type0_message_tx_status":
            _counts(_field(measurements, "type0_message_tx_status")),
        "policy_apply_status":
            _counts(_field(measurements, "policy_apply_status")),
        "short_data_limit_apply_status":
            _counts(_field(measurements, "short_data_limit_apply_status")),
        "selection_interval_field":
            _counts(_field(measurements, "selection_interval_field")),
        "active_selection_interval_before":
            _counts(_field(measurements, "active_selection_interval_before")),
        "active_selection_interval_after":
            _counts(_field(measurements, "active_selection_interval_after")),
        "active_selection_source_before":
            _counts(_field(measurements, "active_selection_source_before")),
        "active_selection_source_after":
            _counts(_field(measurements, "active_selection_source_after")),
        "rac_candidate_slots":
            _counts(_field(measurements, "rac_candidate_slots")),
        "rac_required_slots":
            _counts(_field(measurements, "rac_required_slots")),
        "short_data_limit_before":
            _counts(_field(measurements, "short_data_limit_before")),
        "short_data_limit_after":
            _counts(_field(measurements, "short_data_limit_after")),
        "target_short_data_result":
            _counts(_field(measurements, "target_short_data_result")),
        "target_short_data_failure_reason":
            _counts(_field(measurements,
                           "target_short_data_failure_reason")),
        "target_short_data_sent_count": _counts(sent),
        "target_short_data_sent_count_total": sum(sent_numeric),
        "target_short_data_terminal_latency_ms": numeric_stats(
            _field(measurements, "target_short_data_terminal_latency_ms")),
    }


def _tbb_aggregates(measurements) -> dict:
    return {
        "replay_transmitted":
            _bool_ratio(_field(measurements, "replay_transmitted")),
        "replay_received":
            _bool_ratio(_field(measurements, "replay_received")),
        "tbb_verification_status":
            _counts(_field(measurements, "tbb_verification_status")),
        "verification_error_code":
            _counts(_field(measurements, "verification_error_code")),
        "rollback_success":
            _bool_ratio(_field(measurements, "rollback_success")),
        "policy_applied":
            _bool_ratio(_field(measurements, "policy_applied")),
        "active_tbb_before":
            _counts(_field(measurements, "active_tbb_before")),
        "active_tbb_before_version":
            _counts(_field(measurements, "active_tbb_before_version")),
        "active_tbb_after":
            _counts(_field(measurements, "active_tbb_after")),
        "active_tbb_after_version":
            _counts(_field(measurements, "active_tbb_after_version")),
        "verification_to_apply_ms": numeric_stats(
            _field(measurements, "verification_to_apply_ms")),
    }


# =============================================================================
# 출력
# =============================================================================


def render(document) -> bytes:
    """결정적 직렬화. 같은 입력이면 byte-identical이다."""

    text = json.dumps(document, ensure_ascii=True, indent=1, sort_keys=True)
    return (text + "\n").encode("utf-8")


def write_scenario_set(document, out_dir) -> str:
    """scenario 집계 하나를 쓰고 경로를 돌려준다. 원본은 건드리지 않는다."""

    name = SCENARIO_FILES[document["scenario_id"]]
    os.makedirs(out_dir, exist_ok=True)
    path = os.path.join(out_dir, name)
    payload = render(document)
    temporary = path + ".tmp"
    with open(temporary, "wb") as handle:
        handle.write(payload)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(temporary, path)
    return path
