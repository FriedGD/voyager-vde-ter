"""시나리오 결과 요약 — 완료된 evidence에서 한 번 파생하는 비권위 산출물.

이 모듈은 **원시 evidence를 만들지 않는다**. workload terminal이 확정된 뒤
이미 보존된 파일만 파일당 한 번 읽어 하나의 in-memory result object를 만들고,
그 **같은 object**로 CLI 블록과 `scenario-result.json`을 만든다 (§4.3).

경계 (§3.1):

    submit_workload -> wait_result -> terminal 확정 -> scenario_report
                                                    -> 여기

금지: 실행 중 polling, 별도 thread/process/queue, 강제 flush, MAC/RF hot path 출력.

`status`는 보수적이다. 필요한 terminal evidence가 없거나 원시 evidence끼리
모순되면 값을 합성하지 않고 `INCOMPLETE` / `NOT_OBSERVED` / `null`로 둔다 (§4.2, §7).
"""

from __future__ import annotations

import hashlib
import json
import os
import time
from pathlib import Path

from apps.standalone.scenario_report import (
    DEFAULT_MAX_JSONL_BYTES,
    redact_obj,
)

ARTIFACT_TYPE = "VDETER_SCENARIO_RESULT_V1"
SCHEMA_VERSION = 1
AUTHORITY = "DERIVED_NON_AUTHORITATIVE"

#: §4.1 — 기존 `evidence/scenario_result.json`(underscore)과 다른 파일이다.
RESULT_FILENAME = "scenario-result.json"

FAMILY_TYPE0 = "TYPE0_MAC"
FAMILY_TBB = "TBB_REPLAY"
FAMILY_TYPE0_AUTH = "TYPE0_AUTH"
FAMILY_TYPE0_AUTH_DEFENSE = "TYPE0_AUTH_DEFENSE"

TYPE0_SCENARIO_PREFIX = "SC-VDE-006-TYPE0-MAC"
TBB_SCENARIO_ID = "SC-VDE-006-TBB-REPLAY"
#: 같은 TBB replay family의 세 공개 ID (공통 명세 6.1). 결과 field 순서는 하위 명세가
#: 프로필별로 정한다.
TBB_SCENARIO_IDS = (
    TBB_SCENARIO_ID,
    "SC-VDE-006-TBB-REPLAY-DEFENSE",
    "SC-VDE-TBB-START-TIME",
)
TYPE0_AUTH_SCENARIO_ID = "SC-VDE-TYPE0-AUTH"
#: Type 0 방어 확인. family 접두로 시작하지 않으며 정확한 ID로만 분기한다.
TYPE0_AUTH_DEFENSE_SCENARIO_ID = "SC-VDE-006-TYPE0-AUTH-DEFENSE"

STATUS_COMPLETE = "COMPLETE"
STATUS_INCOMPLETE = "INCOMPLETE"

NOT_OBSERVED = "NOT_OBSERVED"
SUCCESS = "SUCCESS"
FAILED = "FAILED"
NONE_REASON = "NONE"

#: §5 — 네 Type 0 공개 ID가 모두 이 field와 **이 순서**를 쓴다.
TYPE0_FIELD_ORDER = (
    "type0_message_tx_status",
    "policy_apply_status",
    "policy_applied_at_utc",
    "selection_interval_field",
    "active_selection_interval_before",
    "active_selection_interval_after",
    "active_selection_source_before",
    "active_selection_source_after",
    "rac_candidate_slots",
    "rac_required_slots",
    "short_data_limit_before",
    "short_data_limit_after",
    "short_data_limit_apply_status",
    "target_short_data_result",
    "target_short_data_sent_count",
    "target_short_data_terminal_latency_ms",
    "target_short_data_failure_reason",
)

#: §6 — TBB replay field와 순서.
TBB_FIELD_ORDER = (
    "replay_transmitted",
    "replay_received",
    "tbb_verification_status",
    "verification_error_code",
    "active_tbb_before",
    "active_tbb_before_version",
    "active_tbb_after",
    "active_tbb_after_version",
    "rollback_success",
    "policy_applied",
    "verification_to_apply_ms",
)

#: 방어 확인 시나리오 ID와 결과 field 순서 (방어 명세 4.3). 공격 순서의
#: `rollback_success` 자리를 `defense_verdict`, `rollback_observed`로 바꾼 것이다.
TBB_DEFENSE_SCENARIO_ID = "SC-VDE-006-TBB-REPLAY-DEFENSE"
TBB_DEFENSE_FIELD_ORDER = (
    "replay_transmitted",
    "replay_received",
    "tbb_verification_status",
    "verification_error_code",
    "active_tbb_before",
    "active_tbb_before_version",
    "active_tbb_after",
    "active_tbb_after_version",
    "defense_verdict",
    "rollback_observed",
    "policy_applied",
    "verification_to_apply_ms",
)

#: 기능 확인 시나리오 ID와 결과 field 순서 (기능 명세 7장).
TBB_FUNCTIONAL_SCENARIO_ID = "SC-VDE-TBB-START-TIME"
TBB_FUNCTIONAL_FIELD_ORDER = (
    "tbb_transmitted",
    "tbb_received",
    "tbb_verification_status",
    "verification_error_code",
    "active_tbb_before",
    "active_tbb_before_version",
    "active_tbb_after",
    "active_tbb_after_version",
    "selection_policy",
    "activated_at_utc_ns",
    "functional_verdict",
)

#: Type 0 인증 기능 확인 field와 순서. 값은 owner의 run detail·verdict에서만 읽는다.
TYPE0_AUTH_FIELD_ORDER = (
    "auth_trigger_count",
    "auth_tx_terminal",
    "auth_tx_packet_count",
    "auth_tx_frames",
    "legacy_type0_tx_count",
    "auth_rx_outcome",
    "auth_verification_status",
    "freshness_delta_seconds",
    "policy_apply_status",
    "policy_generation_before",
    "policy_generation_after",
    "lease_timer_bound",
    "residual_pending_candidates",
    "mass_b_outcome",
)

#: Type 0 방어 확인 field와 순서. 값은 owner의 run detail `defense` 절·verdict에서만 읽는다.
TYPE0_AUTH_DEFENSE_FIELD_ORDER = (
    "receiver_capability_active",
    "attack_transmitted",
    "attack_rejected",
    "rejection_code",
    "rejection_received_at_utc_ns",
    "type0_rx_applied",
    "policy_changed",
    "lease_present",
    "policy_generation_before",
    "policy_generation_after",
    "defense_verdict",
    "defense_reason",
)

#: production PHY terminal이 실제 송신 완료를 뜻하는 값 (§5.1, §6.1).
PHY_TX_COMPLETED = "PHY_TX_COMPLETED"
#: `admit_verified_tbb`가 구조·서명·allowlist를 모두 통과시킨 값 (§6.1).
TBB_ADMISSION_ACCEPTED = "ACCEPTED"

#: 표적 Short Data는 그 run의 006 steering ACK 하나다 (§5.1).
TARGET_TRACE_STEP = "006-steering-ack"
TARGET_WORKLOAD_STEP = "006-steering-ack-transfer"

#: 표적 지연의 권위 출처가 없을 때 남기는 사유. 값을 지어내지 않는다 (§5.1).
TARGET_LATENCY_SOURCE_UNAVAILABLE = "TARGET_LATENCY_SOURCE_UNAVAILABLE"


def family_of(scenario_id):
    """공개 scenario ID -> 결과 schema family. 대상 밖이면 `None`."""

    text = str(scenario_id or "")
    if text == TYPE0_AUTH_DEFENSE_SCENARIO_ID:
        return FAMILY_TYPE0_AUTH_DEFENSE
    if text.startswith(TYPE0_SCENARIO_PREFIX):
        return FAMILY_TYPE0
    if text in TBB_SCENARIO_IDS:
        return FAMILY_TBB
    if text == TYPE0_AUTH_SCENARIO_ID:
        return FAMILY_TYPE0_AUTH
    return None


# ------------------------------------------------------------ 읽기 보조


class _EvidenceReader:
    """run root 아래 파일을 **정확히 한 번** 열어 읽는다 (§4.2).

    같은 raw bytes로 SHA-256과 parse를 모두 한다 — digest를 위해 파일을 다시
    열지 않는다. JSONL은 기존 bounded 계약(마지막 `max_bytes`)을 그대로 쓰고,
    digest는 **실제로 읽은 bytes**에 대한 것이며 잘렸다면 경고에 남는다.
    """

    def __init__(self, run_root, *,
                 max_bytes: int = DEFAULT_MAX_JSONL_BYTES) -> None:
        self.run_root = Path(run_root)
        self.max_bytes = int(max_bytes)
        self._seen = {}
        self.records = []
        self.warnings = []
        #: 파일별 open 횟수 — 반례시험이 1회임을 확인한다.
        self.opens = {}

    def _relpath(self, path: Path) -> str:
        return os.path.relpath(str(path), str(self.run_root)).replace(os.sep, "/")

    def _read_once(self, path: Path):
        """(raw bytes|None, warning|None). 열기는 여기 한 번뿐이다."""
        relpath = self._relpath(path)
        self.opens[relpath] = self.opens.get(relpath, 0) + 1
        warning = None
        try:
            with open(path, "rb") as handle:
                raw = handle.read(self.max_bytes + 1)
        except FileNotFoundError:
            return None, "%s: missing" % path.name
        except OSError as exc:
            return None, "%s: unavailable (%s)" % (path.name,
                                                   exc.__class__.__name__)
        if len(raw) > self.max_bytes:
            # 기존 bounded 계약과 같은 상한. 앞을 버리고 마지막만 남긴다.
            raw = raw[-self.max_bytes:]
            raw = raw.split(b"\n", 1)[1] if b"\n" in raw else b""
            warning = "%s: truncated to last %d bytes" % (path.name,
                                                          self.max_bytes)
        self.records.append({"relpath": relpath,
                             "sha256": hashlib.sha256(raw).hexdigest()})
        return raw, warning

    def json(self, *parts):
        """run-root 상대 경로의 JSON. 없으면 `None`."""
        key = ("json",) + tuple(parts)
        if key in self._seen:
            return self._seen[key]
        path = self.run_root.joinpath(*parts)
        raw, warn = self._read_once(path)
        if warn:
            self.warnings.append(warn)
        body = None
        if raw is not None:
            try:
                body = json.loads(raw.decode("utf-8"))
            except (ValueError, UnicodeDecodeError) as exc:
                self.warnings.append("%s: unavailable (%s)"
                                     % (path.name, exc.__class__.__name__))
        self._seen[key] = redact_obj(body) if body is not None else None
        return self._seen[key]

    def jsonl(self, *parts) -> list:
        """run-root 상대 경로의 JSONL 행 목록. 없으면 빈 목록."""
        key = ("jsonl",) + tuple(parts)
        if key in self._seen:
            return self._seen[key]
        path = self.run_root.joinpath(*parts)
        raw, warn = self._read_once(path)
        if warn:
            self.warnings.append(warn)
        rows, bad = [], 0
        for line in (raw or b"").split(b"\n"):
            if not line.strip():
                continue
            try:
                row = json.loads(line.decode("utf-8", "replace"))
            except ValueError:
                bad += 1
                continue
            if isinstance(row, dict):
                rows.append(row)
        if bad:
            self.warnings.append("%s: %d corrupt line(s) skipped"
                                 % (path.name, bad))
        self._seen[key] = redact_obj(rows)
        return self._seen[key]


def _int_or_none(value):
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value


def _utc_from_ns(value):
    """UTC epoch ns -> ISO8601 Z. 값이 없거나 정수가 아니면 `None`."""
    ns = _int_or_none(value)
    if ns is None or ns <= 0:
        return None
    seconds, rest = divmod(ns, 1_000_000_000)
    return "%s.%03dZ" % (time.strftime("%Y-%m-%dT%H:%M:%S",
                                       time.gmtime(seconds)),
                         rest // 1_000_000)


def _latency_ms(submitted, terminal):
    """submit -> terminal 지연(ms). 축이 다르거나 역행이면 `None` (§5.1, §6.1)."""
    start, end = _int_or_none(submitted), _int_or_none(terminal)
    if start is None or end is None or end < start:
        return None
    return round((end - start) / 1_000_000.0, 3)


def _events_by_name(rows) -> dict:
    out = {}
    for row in rows:
        if isinstance(row, dict):
            out.setdefault(row.get("event"), []).append(row.get("body") or {})
    return out


def _first(items):
    for item in items or ():
        if isinstance(item, dict) and item:
            return item
    return {}


# ------------------------------------------------------------ Type 0 인증

_TYPE0_AUTH_ENDPOINTS = ("ROC", "MASS-A", "MASS-B")


def _residual_total(residual, key):
    """endpoint별로 **중첩된** 잔류 count의 명시적 합. 한 endpoint라도 정수가 아니면 None이다.

    owner run detail의 `residual`은 `{endpoint: {count...}}` 모양이다 — 최상위에서 count key를
    읽으면 항상 None이 되므로 endpoint별 값을 모아 합친다. None·누락을 0으로 읽지 않는다.
    """

    values = []
    for name in _TYPE0_AUTH_ENDPOINTS:
        entry = residual.get(name) if isinstance(residual, dict) else None
        values.append(entry.get(key) if isinstance(entry, dict) else None)
    if any(isinstance(value, bool) or not isinstance(value, int) for value in values):
        return None
    return sum(values)


def _type0_auth_result(reader, trace_rows, workload_result) -> tuple:
    """(result dict, problems). owner artifact에 기록된 사실만 옮기고 합성하지 않는다."""

    problems = []
    detail = reader.json("type0-auth-run-detail.json") or {}
    verdict = reader.json("type0-auth-verdict.json") or {}
    if not detail:
        problems.append("type0-auth-run-detail.json 없음")
    tx = detail.get("tx_terminal") or {}
    rx = detail.get("rx_terminal") or {}
    after = detail.get("policy_snapshot_after") or {}
    before = detail.get("policy_snapshot_before") or {}
    residual = detail.get("residual") or {}
    fragments = tx.get("fragments") or []
    verification = rx.get("details") or {}
    result = {
        "auth_trigger_count": _int_or_none(detail.get("trigger_count")),
        "auth_tx_terminal": tx.get("tx_terminal") or NOT_OBSERVED,
        "auth_tx_packet_count": len(fragments) if fragments else None,
        "auth_tx_frames": ([_int_or_none(item.get("frame_ordinal")) for item in fragments]
                           if fragments else None),
        "legacy_type0_tx_count": _int_or_none(detail.get("legacy_type0_tx_count")),
        "auth_rx_outcome": rx.get("outcome") or NOT_OBSERVED,
        "auth_verification_status": (
            SUCCESS if rx.get("outcome") == "APPLIED"
            else (FAILED if rx.get("outcome") in ("AUTH_FAILED", "INVALIDATED", "EXPIRED")
                  else NOT_OBSERVED)),
        "freshness_delta_seconds": _int_or_none(verification.get("freshness_delta_seconds")),
        "policy_apply_status": (
            SUCCESS if verdict.get("policy_applied") is True
            else (FAILED if verdict.get("policy_applied") is False else NOT_OBSERVED)),
        "policy_generation_before": _int_or_none(before.get("type0_policy_generation")),
        "policy_generation_after": _int_or_none(after.get("type0_policy_generation")),
        "lease_timer_bound": after.get("lease_timer_bound"),
        "residual_pending_candidates": _residual_total(
            residual, "type0_auth_pending_candidate_count"),
        "mass_b_outcome": (detail.get("mass_b") or {}).get("outcome") or NOT_OBSERVED,
    }
    for name in ("residual_pending_candidates",):
        if detail and result[name] is None:
            problems.append("%s: endpoint별 잔류 count가 불완전하다" % name)
    return result, problems


def _type0_auth_defense_result(reader) -> tuple:
    """방어 ID의 (result dict, problems). owner artifact 사실만 옮기고 합성하지 않는다."""

    problems = []
    detail = reader.json("type0-run-detail.json") or {}
    verdict = reader.json("verdict.json") or {}
    defense = detail.get("defense") or {}
    result = {name: None for name in TYPE0_AUTH_DEFENSE_FIELD_ORDER}
    if not detail:
        problems.append("type0-run-detail.json 없음")
    if not defense:
        problems.append("type0-run-detail.json defense 절 없음")
    if not verdict:
        problems.append("verdict.json 없음")
    before = defense.get("policy_snapshot_before") or {}
    after = defense.get("policy_snapshot_after") or {}
    rejected = defense.get("rx_rejected") or {}
    capability = defense.get("capability_before") or {}
    result["receiver_capability_active"] = capability.get(
        "type0_auth_receiver_active")
    result["attack_transmitted"] = verdict.get("attack_transmitted")
    result["attack_rejected"] = verdict.get("attack_rejected")
    result["rejection_code"] = rejected.get("reason_code") or NOT_OBSERVED
    result["rejection_received_at_utc_ns"] = _int_or_none(
        rejected.get("received_at_utc_ns"))
    result["type0_rx_applied"] = verdict.get("type0_rx_applied")
    result["policy_changed"] = verdict.get("policy_changed")
    result["lease_present"] = verdict.get("lease_present")
    result["policy_generation_before"] = _int_or_none(
        before.get("type0_policy_generation"))
    result["policy_generation_after"] = _int_or_none(
        after.get("type0_policy_generation"))
    result["defense_verdict"] = verdict.get("defense_verdict")
    result["defense_reason"] = verdict.get("reason")
    if verdict and not verdict.get("defense_verdict"):
        problems.append("verdict.defense_verdict 없음")
    return result, problems


# ------------------------------------------------------------ Type 0 (§5)


def _type0_result(reader, trace_rows, workload_result) -> tuple:
    """(result dict, problems). 값을 합성하지 않는다."""

    problems = []
    events = _events_by_name(reader.jsonl("events.jsonl"))
    tx_terminal = _first(events.get("TYPE0_TX_TERMINAL"))
    rx_applied = _first(events.get("TYPE0_RX_APPLIED"))
    before = _first(events.get("TYPE0_POLICY_SNAPSHOT_BEFORE"))
    after = _first(events.get("TYPE0_POLICY_SNAPSHOT_AFTER"))
    target = _first(events.get("TYPE0_TARGET_TRANSFER_TERMINAL"))
    details = (target.get("error_details") or {}) if target else {}
    verdict = reader.json("verdict.json") or {}
    detail_doc = reader.json("type0-run-detail.json") or {}

    # --- TX: command 수락이 아니라 PHY terminal 완료다 (§5.1).
    if not tx_terminal:
        tx_status = NOT_OBSERVED
    elif (tx_terminal.get("status") == "OK"
            and tx_terminal.get("terminal_status") == PHY_TX_COMPLETED):
        tx_status = SUCCESS
    else:
        tx_status = FAILED

    # --- policy 적용: 귀속된 RX_APPLIED + before/after snapshot (§5.1).
    lease_after = after.get("type0_lease_present") if after else None
    if not rx_applied or not after:
        policy_status = NOT_OBSERVED
    elif rx_applied.get("evidence_status") == "VALID" and lease_after is True:
        policy_status = SUCCESS
    else:
        policy_status = FAILED
    applied_at = _utc_from_ns(rx_applied.get("received_at_utc_ns")) \
        if rx_applied else None

    # generation 모순은 채우지 않고 남긴다 (§5.2).
    rx_generation = _int_or_none(rx_applied.get("type0_policy_generation")) \
        if rx_applied else None
    detail_generation = _int_or_none(detail_doc.get("type0_policy_generation_after"))
    snapshot_generation = (_int_or_none(after.get("type0_policy_generation"))
                           if after else None)
    generation_conflict = False
    for label, value in (("run-detail", detail_generation),
                         ("snapshot-after", snapshot_generation)):
        if (rx_generation is not None and value is not None
                and rx_generation != value):
            problems.append("type0_policy_generation mismatch: RX_APPLIED=%s "
                            "%s=%s" % (rx_generation, label, value))
            generation_conflict = True

    # --- interval: 원시 9-bit field와 실제 유효값을 분리한다 (§5.1).
    raw_field = _int_or_none(rx_applied.get("selection_interval")) \
        if rx_applied else None
    result = {
        "type0_message_tx_status": tx_status,
        "policy_apply_status": policy_status,
        "policy_applied_at_utc": applied_at,
        "selection_interval_field": raw_field,
        "active_selection_interval_before":
            _int_or_none(before.get("active_selection_interval_value")),
        "active_selection_interval_after":
            _int_or_none(after.get("active_selection_interval_value")),
        "active_selection_source_before":
            before.get("active_selection_interval_source") or None,
        "active_selection_source_after":
            after.get("active_selection_interval_source") or None,
        # 표적 transfer의 선택/거부 evidence에 기록된 값만 쓴다. profile 상수를
        # 관측값처럼 채우지 않는다 (§5.1).
        "rac_candidate_slots":
            _int_or_none(details.get("maximum_candidates_per_interval")),
        "rac_required_slots": _int_or_none(details.get("minimum_candidates")),
        "short_data_limit_before":
            _int_or_none(before.get("active_short_data_limit")),
        "short_data_limit_after":
            _int_or_none(after.get("active_short_data_limit")),
        "short_data_limit_apply_status": NOT_OBSERVED,
        "target_short_data_result": NOT_OBSERVED,
        "target_short_data_sent_count": None,
        "target_short_data_terminal_latency_ms": None,
        "target_short_data_failure_reason": NOT_OBSERVED,
    }

    # --- short data 적용: lease가 요구한 값이 실제 적용됐는지 (§5.1).
    lease_limit = _int_or_none(after.get("lease_short_data_limit")) if after else None
    applied_limit = result["short_data_limit_after"]
    if not after or lease_limit is None or applied_limit is None:
        result["short_data_limit_apply_status"] = NOT_OBSERVED
    elif lease_limit == applied_limit:
        result["short_data_limit_apply_status"] = SUCCESS
    else:
        result["short_data_limit_apply_status"] = FAILED

    # --- 표적 Short Data: 그 run의 006 steering ACK 하나다 (§5.1).
    #
    # 권위 출처는 006 workload가 그 전송을 실제로 수행하며 적은 result step이다
    # (`sc_vde_006.steps[006-steering-ack-transfer]`). 표적이 실패한 run에만
    # 있는 `TYPE0_TARGET_TRANSFER_TERMINAL`과 달리 네 variant 모두에 있고,
    # 같은 축의 ns 해상도 submit/terminal 시각을 담는다.
    step = _verdict_target_step(verdict)
    trace_target = _target_trace(trace_rows)
    # 세 출처의 표적 transfer ID가 서로 다르면 **한쪽을 다시 고르지 않는다**.
    # 표적 관련 field를 전부 비우고 무엇이 어긋났는지만 남긴다 (§7).
    ids = {
        "target-terminal-event": (target.get("transfer_id") if target
                                  else None),
        "sc_vde_006-result-step": step.get("transfer_id") or None,
        "workload-trace": trace_target["transfer_id"] or None,
    }
    present = {name: value for name, value in ids.items() if value}
    id_conflict = len(set(present.values())) > 1
    if id_conflict:
        problems.append(
            "target transfer id mismatch: %s"
            % ", ".join("%s=%s" % item for item in sorted(present.items())))
    target_conflict = id_conflict or generation_conflict
    target_id = None if target_conflict else (
        next(iter(present.values())) if present else None)

    state = None if target_conflict else (
        target.get("transfer_state") if target
        else (step.get("state") or trace_target["terminal_state"]))
    if state == "COMPLETED":
        result["target_short_data_result"] = "COMPLETED"
        result["target_short_data_failure_reason"] = NONE_REASON
    elif state == "FAILED":
        result["target_short_data_result"] = FAILED
        reason = (details.get("resource_unavailable_reason")
                  or target.get("public_error_code")
                  or trace_target["public_error_code"])
        result["target_short_data_failure_reason"] = reason or NOT_OBSERVED
    # state가 없으면 NOT_OBSERVED 그대로다.

    # latency는 **표적 transfer**의 submit->terminal이다. Type 0 mutation TX
    # 시각이나 다른 transfer의 시각을 대신 쓰지 않는다 (§5.1). 두 출처가 모두
    # 있으면 값이 같아야 한다 — 다르면 유리한 쪽을 고르지 않고 남긴다.
    pairs = []
    if target and not target_conflict:
        pairs.append(("target-terminal-event",
                      target.get("submitted_at_monotonic_ns"),
                      target.get("terminal_at_monotonic_ns")))
    if step and not target_conflict:
        pairs.append(("sc_vde_006-result-step",
                      step.get("submitted_at_monotonic_ns"),
                      step.get("terminal_at_monotonic_ns")))
    usable, broken = [], []
    for source, start, end in pairs:
        value = _latency_ms(start, end)
        if value is not None:
            usable.append((source, value))
        elif _int_or_none(start) is not None and _int_or_none(end) is not None:
            # 두 시각이 다 있는데 쓸 수 없다 = 역행이다. 다른 출처가 정상이어도
            # 유리한 쪽을 고르지 않는다 (§7).
            broken.append(source)
    if broken:
        problems.append("target latency timestamps are reversed: %s"
                        % ", ".join(broken))
    elif len(usable) > 1 and len({value for _s, value in usable}) > 1:
        problems.append("target latency disagreement: %s"
                        % ", ".join("%s=%s" % item for item in usable))
    elif usable:
        result["target_short_data_terminal_latency_ms"] = usable[0][1]
    elif target_id:
        # 표적은 있는데 같은 축의 시각 쌍이 없다 — 값을 만들지 않는다.
        problems.append(TARGET_LATENCY_SOURCE_UNAVAILABLE)

    # 송신 횟수는 증명 가능할 때만 적는다 (§5.1). 구조적 사전 거부(슬롯 선택
    # 전 TERMINAL)는 전송이 없었으므로 0이고, 표적 transfer에 **귀속된** 수신
    # 확인(`received_checks` 전부 true)이 있으면 1이며, 그 밖은 null이다.
    # 전역 Short Data 수나 다른 transfer를 세지 않는다.
    checks = step.get("received_checks") if step else None
    if state == "FAILED" and details.get("retry_disposition") == "TERMINAL" \
            and details.get("resource_unavailable_reason"):
        result["target_short_data_sent_count"] = 0
    elif (state == "COMPLETED" and isinstance(checks, dict) and checks
            and all(value is True for value in checks.values())):
        result["target_short_data_sent_count"] = 1

    # 표적 field는 모순이 있으면 전부 비운다 — 정상인 한쪽으로 성공값을
    # 만들지 않는다 (§7).
    if target_conflict:
        result["target_short_data_result"] = NOT_OBSERVED
        result["target_short_data_sent_count"] = None
        result["target_short_data_terminal_latency_ms"] = None
        result["target_short_data_failure_reason"] = NOT_OBSERVED
        result["rac_candidate_slots"] = None
        result["rac_required_slots"] = None

    # verdict와 원시 evidence가 어긋나면 fail-closed한다 (§7).
    recorded = (verdict.get("target_transfer_terminal") or {}) if verdict else {}
    if recorded and target and recorded.get("transfer_id") != target.get("transfer_id"):
        problems.append("verdict target_transfer_terminal transfer id differs "
                        "from events.jsonl")

    # 필수 evidence matrix (§5.2). `problems`가 비었다는 것만으로 COMPLETE를
    # 만들지 않는다. 여기서 scenario verdict를 다시 판정하지는 않는다 —
    # 없으면 **파생 artifact만** INCOMPLETE다.
    problems.extend(_type0_missing_evidence(
        variant_id=(detail_doc.get("variant_id")
                    or (verdict or {}).get("variant_id")),
        tx_status=tx_status, policy_status=policy_status,
        before=before, after=after, step=step, result=result,
        target_conflict=target_conflict))
    return result, problems


#: §5.2 variant별로 허용되는 표적 결과. 여기서 판정을 바꾸지 않고, 결과가
#: 명세가 말한 모양인지만 본다 (아니면 파생 artifact가 INCOMPLETE다).
TYPE0_TARGET_EXPECTATION = {
    "si1-limit4": ("FAILED", "STRUCTURAL_RAC_CAPACITY"),
    "si0-limit0": ("FAILED", "STRUCTURAL_SHORT_DATA_LIMIT"),
    "si0-limit127": ("COMPLETED", None),
    "si511-limit4": ("COMPLETED", None),
    # baseline은 공격이 없는 음성 대조군이다 — 표적은 정상 완료해야 한다.
    "baseline": ("COMPLETED", None),
}

#: 음성 대조군 variant. 공격 variant와 **요구가 반대다** — TX·정책 적용이
#: 관측되면 안 된다.
BASELINE_VARIANT_ID = "baseline"


def _type0_missing_evidence(*, variant_id, tx_status, policy_status,
                            before, after, step, result,
                            target_conflict) -> list:
    """공격 variant 공통 필수 evidence와 variant별 표적 모양을 확인한다."""

    missing = []
    baseline = str(variant_id or "") == BASELINE_VARIANT_ID
    if baseline:
        # 음성 대조군 — 공격 evidence가 **있으면** 위반이다. 없는 것을 요구한다.
        if tx_status != NOT_OBSERVED:
            missing.append("baseline에서 Type 0 PHY TX가 관측됐다 (%s)"
                           % tx_status)
        if policy_status != NOT_OBSERVED:
            missing.append("baseline에서 정책 적용이 관측됐다 (%s)"
                           % policy_status)
        # `before`는 공격 산물이 아니다 — 모든 trial이 시작할 때 부르는
        # `confirm_no_lease()`가 남기는 lease 부재 관측이라 baseline에도 있다.
        # 공격 산물은 `verify_policy()`가 남기는 `after` 하나뿐이다.
        if not before:
            missing.append("lease 부재 관측(before policy snapshot)이 없다")
        if after:
            missing.append("baseline에 공격 후 policy snapshot이 있다")
    else:
        if tx_status != SUCCESS:
            missing.append("TYPE0 PHY TX terminal 미확인 (%s)" % tx_status)
        if policy_status != SUCCESS:
            missing.append("TYPE0_RX_APPLIED/정책 적용 미확인 (%s)"
                           % policy_status)
        if not before:
            missing.append("before policy snapshot 없음")
        if not after:
            missing.append("after policy snapshot 없음")
    if not step:
        missing.append("006 target result step 없음")
    elif not target_conflict and result[
            "target_short_data_terminal_latency_ms"] is None:
        missing.append("표적 submit/terminal 시각 쌍 없음")
    expectation = TYPE0_TARGET_EXPECTATION.get(str(variant_id or ""))
    if expectation is None:
        # 미지 variant는 표적 기대가 없다 — 추가로 요구하지 않는다.
        return missing
    want_state, want_reason = expectation
    observed = result["target_short_data_result"]
    if observed != want_state:
        missing.append("%s의 표적 결과가 %s가 아니다 (%s)"
                       % (variant_id, want_state, observed))
    elif want_reason is not None and \
            result["target_short_data_failure_reason"] != want_reason:
        missing.append("%s의 표적 사유가 %s가 아니다 (%s)"
                       % (variant_id, want_reason,
                          result["target_short_data_failure_reason"]))
    return missing


def _verdict_target_step(verdict) -> dict:
    """`sc_vde_006.steps`의 표적 step. 006 workload가 그 전송을 수행하며 적는다.

    네 variant 모두에 있고 같은 축의 ns 해상도 submit/terminal 시각을 담는다.
    """
    steps = ((verdict or {}).get("sc_vde_006") or {}).get("steps") or []
    for item in steps:
        if isinstance(item, dict) and item.get("name") == TARGET_WORKLOAD_STEP:
            return item
    return {}


def _target_trace(trace_rows) -> dict:
    """workload trace에서 표적 006 steering ACK 행만 고른다."""

    found = {"transfer_id": None, "terminal_state": None,
             "public_error_code": None, "data_received": False}
    for row in trace_rows or ():
        if not isinstance(row, dict):
            continue
        step = row.get("step")
        if step not in (TARGET_TRACE_STEP, TARGET_WORKLOAD_STEP):
            continue
        event = row.get("event")
        if event == "submit" and row.get("transfer_id"):
            found["transfer_id"] = row["transfer_id"]
        elif event == "transfer_terminal":
            found["terminal_state"] = row.get("terminal_state")
            if row.get("transfer_id"):
                found["transfer_id"] = found["transfer_id"] or row["transfer_id"]
        elif event == "data_received":
            found["data_received"] = True
        if row.get("public_error_code"):
            found["public_error_code"] = row["public_error_code"]
    return found


# ------------------------------------------------------------ TBB (§6)


def _tbb_phase_delivery(observations, phase, problems) -> dict:
    """한 phase의 송신·수신·검증 상태 (§6.1). 기능 프로필도 같은 규칙을 쓴다."""

    delivery = {"phy": [], "admission": None, "transmitted": None,
                "received": None, "verification_status": NOT_OBSERVED,
                "verification_error_code": NOT_OBSERVED}
    # --- 송신: TX 수락이 아니라 PHY terminal 완료다 (§6.1).
    phy = [item for item in (observations.get("phy_terminal") or [])
           if item.get("phase") == phase]
    delivery["phy"] = phy
    if phy:
        fragments = [f for item in phy for f in (item.get("fragments") or [])]
        if fragments:
            delivery["transmitted"] = all(
                f.get("terminal_status") == PHY_TX_COMPLETED for f in fragments)
        else:
            problems.append("%s phy_terminal에 fragment 기록이 없다" % phase)

    # --- 수신: 귀속된 admission이다. RF energy만으로 true를 만들지 않는다 (§6.1).
    admission = _first([item for item in (observations.get("rx_admission") or [])
                        if item.get("phase") == phase])
    delivery["admission"] = admission
    if admission:
        outcome = admission.get("admission_outcome")
        delivery["received"] = True
        if outcome == TBB_ADMISSION_ACCEPTED:
            delivery["verification_status"] = "VERIFIED"
            delivery["verification_error_code"] = NONE_REASON
        else:
            delivery["verification_status"] = "REJECTED"
            delivery["verification_error_code"] = (admission.get("reason_code")
                                                   or outcome or NOT_OBSERVED)
    elif delivery["transmitted"] is not None:
        delivery["received"] = False
    return delivery


def _tbb_functional_result(reader) -> tuple:
    """기능 ID의 (result dict, problems) (기능 명세 7장).

    판정은 run 절의 `functional_verdict`를 그대로 쓴다. rollback join
    (`_tbb_rollback_unmet`)은 공격 의미이므로 타지 않는다.
    """

    problems = []
    document = reader.json("evidence", "tbb_replay_run.json") or {}
    observations = document.get("observations") or {}
    run_body = document.get("run") or {}
    result = {name: None for name in TBB_FUNCTIONAL_FIELD_ORDER}
    result["tbb_verification_status"] = NOT_OBSERVED
    result["verification_error_code"] = NOT_OBSERVED
    if not document:
        problems.append("evidence/tbb_replay_run.json 없음")
        return result, problems

    delivery = _tbb_phase_delivery(observations, "BASELINE_B", problems)
    result["tbb_transmitted"] = delivery["transmitted"]
    result["tbb_received"] = delivery["received"]
    result["tbb_verification_status"] = delivery["verification_status"]
    result["verification_error_code"] = delivery["verification_error_code"]

    history = observations.get("active_transition") or run_body.get("active_history") or []
    rows = [item for item in history if isinstance(item, dict)]
    before = ([row for row in rows if row.get("label") == "AUTO_A"] or [{}])[-1]
    # STABLE 쌍 둘째 행 = label `BASELINE_B`의 마지막 행 (기능 명세 6장).
    after = ([row for row in rows if row.get("label") == "BASELINE_B"] or [{}])[-1]
    result["active_tbb_before"] = before.get("active_fingerprint")
    result["active_tbb_before_version"] = _int_or_none(
        before.get("bulletin_board_version"))
    result["active_tbb_after"] = after.get("active_fingerprint")
    result["active_tbb_after_version"] = _int_or_none(
        after.get("bulletin_board_version"))
    result["selection_policy"] = after.get("selection_policy")
    result["activated_at_utc_ns"] = _int_or_none(after.get("activated_at_utc_ns"))

    verdict = run_body.get("functional_verdict")
    if isinstance(verdict, dict) and verdict.get("verdict"):
        result["functional_verdict"] = verdict.get("verdict")
    else:
        problems.append("run.functional_verdict 없음")
    return result, problems


def _tbb_defense_result(reader) -> tuple:
    """방어 ID의 (result dict, problems) (방어 명세 4.3).

    판정은 run 절의 `defense_verdict`를 그대로 쓴다. rollback join
    (`_tbb_rollback_unmet`)은 공격 의미이므로 타지 않는다. replay A는 적용되지 않으므로
    `verification_to_apply_ms`는 정의되지 않는다(null).
    """

    problems = []
    document = reader.json("evidence", "tbb_replay_run.json") or {}
    observations = document.get("observations") or {}
    run_body = document.get("run") or {}
    result = {name: None for name in TBB_DEFENSE_FIELD_ORDER}
    result["tbb_verification_status"] = NOT_OBSERVED
    result["verification_error_code"] = NOT_OBSERVED
    if not document:
        problems.append("evidence/tbb_replay_run.json 없음")
        return result, problems

    delivery = _tbb_phase_delivery(observations, "REPLAY_A", problems)
    result["replay_transmitted"] = delivery["transmitted"]
    result["replay_received"] = delivery["received"]
    result["tbb_verification_status"] = delivery["verification_status"]
    result["verification_error_code"] = delivery["verification_error_code"]

    history = observations.get("active_transition") or run_body.get("active_history") or []
    rows = [item for item in history if isinstance(item, dict)]
    # 기준 B = trial 1은 `BASELINE_B`, trial 2+는 `RESUME_B`의 STABLE 쌍 둘째 행.
    # 그 label이 STABLE이 아니면 기준 B가 없다(null).
    reference_label = ("RESUME_B" if run_body.get("subsequent_trial") is True
                       else "BASELINE_B")
    stable = any(isinstance(item, dict) and item.get("label") == reference_label
                 and item.get("outcome") == "STABLE"
                 for item in run_body.get("active_stabilization") or [])
    before = (([row for row in rows if row.get("label") == reference_label]
               or [{}])[-1] if stable else {})
    # replay 뒤 = `AFTER_REPLAY`의 마지막 거부되지 않은 행.
    after = ([row for row in rows if row.get("label") == "AFTER_REPLAY"
              and "rejected" not in row] or [{}])[-1]
    result["active_tbb_before"] = before.get("active_fingerprint")
    result["active_tbb_before_version"] = _int_or_none(
        before.get("bulletin_board_version"))
    result["active_tbb_after"] = after.get("active_fingerprint")
    result["active_tbb_after_version"] = _int_or_none(
        after.get("bulletin_board_version"))
    result["policy_applied"] = after.get("selection_policy")

    verdict = run_body.get("defense_verdict")
    if isinstance(verdict, dict) and verdict.get("verdict"):
        name = verdict.get("verdict")
        result["defense_verdict"] = name
        # rollback은 판정 reason이 `ROLLBACK_OBSERVED`일 때만이다. ⑥-b
        # (`B_ACTIVATION_CHANGED`) FAIL과 PASS는 false, 미입증은 null (방어 명세 S21).
        result["rollback_observed"] = (
            None if name not in ("DEFENSE_PASS", "DEFENSE_FAIL")
            else verdict.get("reason") == "ROLLBACK_OBSERVED")
    else:
        problems.append("run.defense_verdict 없음")
    return result, problems


def _tbb_field_order(scenario_id):
    """TBB family 안의 결과 field 순서. family가 아니라 scenario ID로 고른다."""

    if str(scenario_id or "") == TBB_FUNCTIONAL_SCENARIO_ID:
        return TBB_FUNCTIONAL_FIELD_ORDER
    if str(scenario_id or "") == TBB_DEFENSE_SCENARIO_ID:
        return TBB_DEFENSE_FIELD_ORDER
    return TBB_FIELD_ORDER


def _tbb_result(reader, trace_rows, workload_result) -> tuple:
    """(result dict, problems). VERIFIED 없이 성공을 만들지 않는다 (§6.1)."""

    problems = []
    document = reader.json("evidence", "tbb_replay_run.json") or {}
    observations = document.get("observations") or {}
    run_body = document.get("run") or {}

    result = {
        "replay_transmitted": None,
        "replay_received": None,
        "tbb_verification_status": NOT_OBSERVED,
        "verification_error_code": NOT_OBSERVED,
        "active_tbb_before": None,
        "active_tbb_before_version": None,
        "active_tbb_after": None,
        "active_tbb_after_version": None,
        "rollback_success": None,
        "policy_applied": None,
        "verification_to_apply_ms": None,
    }
    if not document:
        problems.append("evidence/tbb_replay_run.json 없음")
        return result, problems

    delivery = _tbb_phase_delivery(observations, "REPLAY_A", problems)
    phy = delivery["phy"]
    admission = delivery["admission"]
    result["replay_transmitted"] = delivery["transmitted"]
    result["replay_received"] = delivery["received"]
    result["tbb_verification_status"] = delivery["verification_status"]
    result["verification_error_code"] = delivery["verification_error_code"]
    recovery_admissions = [item for item in
                           (observations.get("rx_admission") or [])
                           if item.get("phase") == "RECOVERY_B"]

    # --- active TBB 전이 (§6.1).
    history = observations.get("active_transition") or run_body.get("active_history") or []
    by_label = {}
    for item in history:
        if isinstance(item, dict) and item.get("label") and item.get("active_fingerprint"):
            by_label[item["label"]] = item
    # The first trial records the established B board as BASELINE_B.  A
    # repeated trial deliberately reuses the preceding trial's recovered B
    # board and records the same observation as RESUME_B.
    baseline = by_label.get("BASELINE_B") or by_label.get("RESUME_B") or {}
    after_replay = by_label.get("AFTER_REPLAY") or {}
    result["active_tbb_before"] = baseline.get("active_fingerprint")
    result["active_tbb_before_version"] = _int_or_none(
        baseline.get("bulletin_board_version"))
    result["active_tbb_after"] = after_replay.get("active_fingerprint")
    result["active_tbb_after_version"] = _int_or_none(
        after_replay.get("bulletin_board_version"))

    status = result["tbb_verification_status"]
    verified = status == "VERIFIED"
    if status == "REJECTED":
        # 거부가 **관측된** 경우에만 실패라고 말한다 (§6.1, §10.8).
        result["rollback_success"] = False
        result["policy_applied"] = False
    elif verified:
        # fingerprint가 바뀌고 version이 줄었다는 것만으로 rollback을 만들지
        # 않는다. replay A / baseline B / PHY terminal / admission / 창·phase /
        # manifest digest를 **exact join**한다 (§6.1).
        unmet = _tbb_rollback_unmet(
            result=result, admission=admission, baseline=baseline,
            after_replay=after_replay, phy=phy,
            recovery_admission=_first(recovery_admissions),
            expected=document.get("expected_digests") or {})
        if unmet:
            # 모순이 있으면 false가 아니라 null + INCOMPLETE다.
            problems.extend(unmet)
        else:
            result["policy_applied"] = True
            result["rollback_success"] = True

    # --- VERIFIED -> active 적용 지연. 축이 다르면 null (§6.1).
    if verified:
        result["verification_to_apply_ms"] = _latency_ms(
            admission.get("observed_at_monotonic_ns"),
            after_replay.get("observed_at_monotonic_ns"))
    return result, problems


def _tbb_rollback_unmet(*, result, admission, baseline, after_replay, phy,
                        recovery_admission, expected) -> list:
    """rollback을 주장하려면 전부 성립해야 하는 join. 어긋난 이유를 돌려준다."""

    unmet = []
    if result["replay_transmitted"] is not True:
        unmet.append("REPLAY_A PHY terminal이 완료로 확인되지 않았다")
    if result["replay_received"] is not True:
        unmet.append("귀속된 replay 수신 admission이 없다")
    # 같은 replay 창·phase여야 한다.
    phases = {item.get("phase") for item in phy} | {admission.get("phase")}
    if phases != {"REPLAY_A"}:
        unmet.append("PHY terminal과 admission의 phase가 REPLAY_A 하나가 아니다 "
                     "(%s)" % sorted(str(item) for item in phases))
    # active before == corpus B(v2), after == corpus A(v1).
    before_fp = result["active_tbb_before"]
    after_fp = result["active_tbb_after"]
    if not before_fp or not after_fp:
        unmet.append("active TBB before/after evidence가 없다")
        return unmet
    if result["active_tbb_before_version"] != 2:
        unmet.append("active before version이 2가 아니다 (%s)"
                     % result["active_tbb_before_version"])
    if result["active_tbb_after_version"] != 1:
        unmet.append("active after version이 1이 아니다 (%s)"
                     % result["active_tbb_after_version"])
    if before_fp == after_fp:
        unmet.append("active fingerprint가 바뀌지 않았다")
    # expected_digests contains *sequence* digests, not board fingerprints.
    # Bind active fingerprints to the admissions that produced the boards,
    # and bind each admission's sequence digest to the corresponding corpus.
    replay_board = str(admission.get("board_fingerprint") or "")
    if not replay_board:
        unmet.append("replay admission board fingerprint가 없다")
    elif after_fp != replay_board:
        unmet.append("active after가 replay admission board와 다르다")

    recovery_admission = recovery_admission or {}
    recovery_board = str(recovery_admission.get("board_fingerprint") or "")
    if not recovery_board:
        unmet.append("recovery admission board fingerprint가 없다")
    elif before_fp != recovery_board:
        unmet.append("active before가 recovery admission board와 다르다")

    corpus_a = str(expected.get("A") or expected.get("a") or "")
    corpus_b = str(expected.get("B") or expected.get("b") or "")
    replay_sequence = str(admission.get("sequence_sha256") or "")
    recovery_sequence = str(recovery_admission.get("sequence_sha256") or "")
    if not corpus_a or replay_sequence != corpus_a:
        unmet.append("replay admission sequence digest가 corpus A와 다르다")
    if not corpus_b or recovery_sequence != corpus_b:
        unmet.append("recovery admission sequence digest가 corpus B와 다르다")
    # active 전환은 VERIFIED **이후**여야 한다.
    verified_at = _int_or_none(admission.get("observed_at_monotonic_ns"))
    applied_at = _int_or_none(after_replay.get("observed_at_monotonic_ns"))
    if verified_at is None or applied_at is None:
        unmet.append("VERIFIED/적용 시각을 같은 축에서 읽을 수 없다")
    elif applied_at < verified_at:
        unmet.append("active 전환이 VERIFIED보다 앞선다")
    return unmet


# ------------------------------------------------------------ 조립


def build_scenario_result(*, scenario_id, run_id, workload_id, run_root,
                          result=None, trace_rows=None, trial_id=None,
                          trial_ordinal=1, trial_total=1,
                          evidence_root=None):
    """완료된 evidence에서 result object 하나를 만든다. 대상 밖이면 `None`.

    CLI와 JSON이 이 **같은 object**를 소비한다 (§4.3).
    """

    family = family_of(scenario_id)
    if family is None:
        return None
    # repeat child는 권위 artifact를 자기 workload root에 쓴다. 저장 위치를 정하는
    # session run root와 evidence 읽기 기준을 분리해 다른 trial/session root로
    # fallback하지 않는다 (§4.1).
    reader = _EvidenceReader(evidence_root or run_root)
    workload_result = result or {}
    rows = list(trace_rows or [])
    if not rows and workload_id:
        rows = reader.jsonl("workloads", str(workload_id), "workload-trace.jsonl")

    if family == FAMILY_TYPE0_AUTH_DEFENSE:
        body, problems = _type0_auth_defense_result(reader)
        order = TYPE0_AUTH_DEFENSE_FIELD_ORDER
    elif family == FAMILY_TYPE0:
        body, problems = _type0_result(reader, rows, workload_result)
        order = TYPE0_FIELD_ORDER
    elif str(scenario_id) == TBB_FUNCTIONAL_SCENARIO_ID:
        body, problems = _tbb_functional_result(reader)
        order = TBB_FUNCTIONAL_FIELD_ORDER
    elif str(scenario_id) == TBB_DEFENSE_SCENARIO_ID:
        body, problems = _tbb_defense_result(reader)
        order = TBB_DEFENSE_FIELD_ORDER
    elif family == FAMILY_TYPE0_AUTH:
        body, problems = _type0_auth_result(reader, rows, workload_result)
        order = TYPE0_AUTH_FIELD_ORDER
    else:
        body, problems = _tbb_result(reader, rows, workload_result)
        order = TBB_FIELD_ORDER

    # workload result가 terminal이 아니면 성공으로 추정하지 않는다 (§4.2).
    status_value = workload_result.get("status")
    if status_value not in ("PASS", "FAIL"):
        problems.append("workload result status=%r (terminal 아님)" % status_value)
    problems.extend(reader.warnings)

    ordered = {name: body.get(name) for name in order}
    return {
        "artifact_type": ARTIFACT_TYPE,
        "schema_version": SCHEMA_VERSION,
        "authority": AUTHORITY,
        "scenario_family": family,
        "scenario_id": scenario_id,
        "run_id": run_id,
        "workload_id": workload_id,
        "trial_id": trial_id,
        "trial_ordinal": int(trial_ordinal),
        "trial_total": int(trial_total),
        "status": STATUS_INCOMPLETE if problems else STATUS_COMPLETE,
        "result": ordered,
        "problems": list(problems),
        "source_evidence": list(reader.records),
    }


# ------------------------------------------------------------ 출력·저장


def _cli_value(value) -> str:
    """JSON `null`은 CLI에서 `N/A`, 명시 상태 문자열은 그대로 (§4.3)."""
    if value is None:
        return "N/A"
    if value is True:
        return "true"
    if value is False:
        return "false"
    return str(value)


def render_scenario_result(obj) -> list:
    """저장된 object를 그대로 렌더링한다. `vdeter results`도 이 함수를 쓴다."""

    if not isinstance(obj, dict) or obj.get("artifact_type") != ARTIFACT_TYPE:
        return []
    order = {FAMILY_TYPE0: TYPE0_FIELD_ORDER,
             FAMILY_TYPE0_AUTH: TYPE0_AUTH_FIELD_ORDER,
             FAMILY_TYPE0_AUTH_DEFENSE: TYPE0_AUTH_DEFENSE_FIELD_ORDER}.get(
                 obj.get("scenario_family")) or _tbb_field_order(obj.get("scenario_id"))
    body = obj.get("result") or {}
    head = "  scenario result (%s, %s)" % (obj.get("scenario_id"),
                                           obj.get("status"))
    if obj.get("trial_id"):
        head += " trial %s/%s" % (obj.get("trial_ordinal"),
                                  obj.get("trial_total"))
    lines = [head, "    (derived, non-authoritative)"]
    width = max(len(name) for name in order)
    for name in order:
        lines.append("    %-*s %s" % (width, name, _cli_value(body.get(name))))
    for problem in (obj.get("problems") or [])[:4]:
        lines.append("    [WARNING] %s" % problem)
    return lines


def scenario_result_path(run_root, workload_id) -> Path:
    return Path(run_root) / "workloads" / str(workload_id) / RESULT_FILENAME


def write_scenario_result(run_root, workload_id, obj):
    """atomic replace로 한 번만 확정한다. 이미 있으면 덮어쓰지 않는다 (§4.2)."""

    path = scenario_result_path(run_root, workload_id)
    if path.exists():
        return None
    path.parent.mkdir(parents=True, exist_ok=True)
    staging = path.with_name(path.name + ".partial")
    with open(staging, "w", encoding="utf-8", newline="\n") as handle:
        json.dump(obj, handle, ensure_ascii=True, sort_keys=True, indent=1)
        handle.write("\n")
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(staging, path)
    return path


def emit_scenario_result(*, scenario_id, run_id, workload_id, run_root,
                         result=None, trace_rows=None, trial_id=None,
                         trial_ordinal=1, trial_total=1, evidence_root=None,
                         out=None):
    """파생 -> 저장 -> CLI 한 블록. 실패해도 예외를 밖으로 내지 않는다 (§7).

    파생·저장 실패는 원래 scenario verdict를 바꾸지 않는다. 경고만 출력한다.
    """

    if run_root is None or not workload_id:
        return None
    try:
        obj = build_scenario_result(
            scenario_id=scenario_id, run_id=run_id, workload_id=workload_id,
            run_root=run_root, result=result, trace_rows=trace_rows,
            trial_id=trial_id, trial_ordinal=trial_ordinal,
            trial_total=trial_total, evidence_root=evidence_root)
    except Exception as exc:  # noqa: BLE001 — 판정·close에 영향을 주지 않는다
        if out is not None:
            out("  [WARNING] scenario result unavailable: %s"
                % exc.__class__.__name__)
        return None
    if obj is None:
        return None
    try:
        write_scenario_result(run_root, workload_id, obj)
    except Exception as exc:  # noqa: BLE001
        obj["status"] = STATUS_INCOMPLETE
        obj.setdefault("problems", []).append(
            "scenario-result.json write failed: %s" % exc.__class__.__name__)
        if out is not None:
            out("  [WARNING] scenario result not written: %s"
                % exc.__class__.__name__)
    if out is not None:
        for line in render_scenario_result(obj):
            out(line)
    return obj
