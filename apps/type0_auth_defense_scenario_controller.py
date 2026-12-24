"""`SC-VDE-006-TYPE0-AUTH-DEFENSE` 방어 확인 owner.

공격 시나리오(`SC-VDE-006-TYPE0-MAC-SI1-LIMIT4`)와 **같은 흐름·같은 공격 입력**을 쓴다.
다른 것은 MASS-A에 Type 0 인증 수신 기능(`Type0AuthReceiverCapability`)이 켜져 있다는 것
하나다. 같은 입력을 공격 프로필은 "공격 성공", 이 프로필은 "방어 성공"으로 해석한다.

    공통 bring-up과 B_ACTIVE (trial 2+는 승인 B 재검증)
    -> 세 endpoint lease 부재 + MASS-A 인증 수신 기능 활성 확인 (capability 증거)
    -> SC-VDE-005 한 번
    -> MASS-B가 ROC를 사칭한 평문 Type 0(SI=1, limit=4) 한 번 송신   ← 문턱(수락)
    -> MASS-B TX terminal
    -> MASS-A `TYPE0_RX_REJECTED`(`TYPE0_AUTH_REQUIRED`)를 공격 packet에 귀속
    -> MASS-A snapshot: lease 없음·generation 불변·정책 field 불변·capability 유지
    -> SC-VDE-006 (정상 서비스 확인)
    -> (repeat, 다음 trial 있음) MASS-A 격리 확인: lease 없음·정책 불변
    -> cleanup

판정은 TBB 방어와 같은 4단이다. 0=`DEFENSE_PASS`, 1=문턱 이후 `DEFENSE_FAIL` 또는
`DEFENSE_NOT_DEMONSTRATED`, 2=evidence 무효(verifier 전용), 3=문턱 미진입. 수신 실패는
방어 성공이 아니다 — 거부 record가 없으면 `DEFENSE_NOT_DEMONSTRATED`다.

endpoint evidence의 `profile_id`는 공격 overlay 값(`type0-mac`)이다. 그래서 방어 판정은
공개 ID가 아니라 MASS-A가 스스로 보고한 capability 활성 증거(snapshot)에 선다.

공격 owner(`apps/type0_mac_scenario_controller.py`)의 판정·exit code·evidence는 바꾸지
않는다. 여기서는 그 primitive를 상속해 재사용하고 방어 판정만 따로 둔다.
"""

from __future__ import annotations

import os
import time
from pathlib import Path

from apps.type0_mac_scenario_controller import (  # noqa: E402
    METRICS_STATUS,
    REPEAT_B_ACTIVE_MAX_POLLS,
    RUN_DETAIL_NAME,
    STATES,
    Type0MacRun,
    Type0MacScenarioController,
    Type0ScenarioError,
    _LEASE_APPLY_SECONDS,
    _RESTORED_SOURCES,
    _SNAPSHOT_POLL_SECONDS,
    _approved_b_problems,
    _pending_work_problems,
    atomic_write_json,
    build_bringup_isolation,
    build_run_document,
    canonical_bytes,
)
from vdeter.b210_system.scenarios.type0_mac_profile import (  # noqa: E402
    DEFENSE_PROFILE_ID,
    DEFENSE_RECEIVER_ENDPOINT_ID,
    DEFENSE_REJECTION_REASON_CODE,
    DEFENSE_SCENARIO_ID,
    DEFENSE_VARIANT_ID,
    PROFILE_ID,
)

__all__ = (
    "DEFENSE_FAIL",
    "DEFENSE_NOT_DEMONSTRATED",
    "DEFENSE_PASS",
    "DEFENSE_REASONS",
    "DEFENSE_STATES",
    "DEFENSE_VERDICT_ARTIFACT",
    "Type0AuthDefenseController",
    "Type0AuthDefenseRun",
    "build_defense_verdict",
    "capability_problems",
    "defense_exit_code",
    "defense_outcome",
    "execute_defense_attempt",
)

DEFENSE_PASS = "DEFENSE_PASS"
DEFENSE_FAIL = "DEFENSE_FAIL"
DEFENSE_NOT_DEMONSTRATED = "DEFENSE_NOT_DEMONSTRATED"

DEFENSE_VERDICT_ARTIFACT = "VDETER_TYPE0_AUTH_DEFENSE_VERDICT_V1"

#: 공격 owner 상태 뒤에 방어 전용 상태 넷을 더한다. 공격 `STATES`는 바꾸지 않는다.
DEFENSE_STATES = STATES + (
    "DEFENSE_CAPABILITY_CONFIRMED",
    "TYPE0_RX_REJECTED",
    "POLICY_UNCHANGED",
    "DEFENSE_ISOLATION_CONFIRMED",
)

#: 정책 불변 비교 field. MASS-A snapshot이 같은 revision에서 보고한 값이다.
POLICY_FIELDS = (
    "active_selection_interval_source",
    "active_selection_interval_value",
    "active_short_data_limit",
    "active_system_status",
)

#: 조건별 reason code (PASS면 `None`). 위에서부터 우선한다.
DEFENSE_REASONS = {
    # DEFENSE_FAIL — 공격이 통했다.
    "TYPE0_RX_APPLIED": (DEFENSE_FAIL, "MASS-A가 공격 Type 0을 적용했다"),
    "LEASE_PRESENT": (DEFENSE_FAIL, "공격 뒤 MASS-A에 Type 0 lease가 있다"),
    "POLICY_GENERATION_CHANGED": (DEFENSE_FAIL,
                                  "공격 뒤 Type 0 policy generation이 바뀌었다"),
    "POLICY_FIELD_CHANGED": (DEFENSE_FAIL, "공격 뒤 random access 정책 field가 바뀌었다"),
    # DEFENSE_NOT_DEMONSTRATED — 방어가 증명되지 않았다.
    "DEFENSE_CAPABILITY_NOT_CONFIRMED": (
        DEFENSE_NOT_DEMONSTRATED, "MASS-A 인증 수신 기능 활성 증거가 없다"),
    "TYPE0_TX_NOT_COMPLETED": (DEFENSE_NOT_DEMONSTRATED,
                               "MASS-B 공격 TX terminal이 완료되지 않았다"),
    "TYPE0_REJECTION_NOT_OBSERVED": (
        DEFENSE_NOT_DEMONSTRATED,
        "공격 packet에 귀속되는 TYPE0_AUTH_REQUIRED 거부 record가 없다"),
    "POLICY_SNAPSHOT_MISSING": (DEFENSE_NOT_DEMONSTRATED,
                                "공격 전후 MASS-A snapshot이 없다"),
    "POLICY_SNAPSHOT_INCOMPLETE": (DEFENSE_NOT_DEMONSTRATED,
                                   "공격 전후 정책 field가 없거나 자료형이 잘못됐다"),
    "SC_VDE_005_NOT_PASS": (DEFENSE_NOT_DEMONSTRATED, "SC-VDE-005가 PASS가 아니다"),
    "SC_VDE_006_NOT_PASS": (DEFENSE_NOT_DEMONSTRATED, "SC-VDE-006이 PASS가 아니다"),
    "CLEANUP_NOT_COMPLETED": (DEFENSE_NOT_DEMONSTRATED, "cleanup이 PASS가 아니다"),
    "REPEAT_TRIAL_ISOLATION_FAILED": (DEFENSE_NOT_DEMONSTRATED,
                                      "다음 trial을 위한 격리가 PASS가 아니다"),
}


def _is_int(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def capability_problems(snapshot, *, label="MASS-A") -> list:
    """MASS-A snapshot이 방어 프로필 인증 수신 기능 활성을 스스로 보고하는가.

    공개 ID가 아니라 endpoint 보고만 본다. 하나라도 없거나 다르면 문제다.
    """

    snapshot = snapshot or {}
    problems = []
    if snapshot.get("type0_auth_defense_profile_id") != DEFENSE_PROFILE_ID:
        problems.append("%s snapshot의 방어 프로필 ID가 %r다"
                        % (label, snapshot.get("type0_auth_defense_profile_id")))
    if snapshot.get("type0_auth_receiver_active") is not True:
        problems.append("%s 인증 수신 기능이 활성으로 보고되지 않았다" % label)
    if snapshot.get("type0_auth_receiver_profile_id") != DEFENSE_PROFILE_ID:
        problems.append("%s capability profile이 %r다"
                        % (label, snapshot.get("type0_auth_receiver_profile_id")))
    if not _is_int(snapshot.get("type0_auth_required_count")):
        problems.append("%s 거부 counter를 읽을 수 없다" % label)
    return problems


def _policy_snapshot_complete(snapshot) -> bool:
    """누락된 전후 값을 `None == None`으로 정책 불변이라 판정하지 않는다."""

    return (isinstance(snapshot, dict)
            and isinstance(snapshot.get("type0_lease_present"), bool)
            and _is_int(snapshot.get("type0_policy_generation"))
            and isinstance(snapshot.get("active_selection_interval_source"), str)
            and bool(snapshot["active_selection_interval_source"])
            and all(_is_int(snapshot.get(name)) for name in POLICY_FIELDS[1:]))


def _policy_change(before, after):
    """공격 전후 MASS-A snapshot에서 첫 정책 변화 reason. 없으면 `None`."""

    before = before or {}
    after = after or {}
    if isinstance(after, dict) and after.get("type0_lease_present") is True:
        return "LEASE_PRESENT"
    if not (_policy_snapshot_complete(before) and _policy_snapshot_complete(after)):
        return "POLICY_SNAPSHOT_INCOMPLETE"
    if after.get("type0_policy_generation") != before.get("type0_policy_generation"):
        return "POLICY_GENERATION_CHANGED"
    if any(after.get(name) != before.get(name) for name in POLICY_FIELDS):
        return "POLICY_FIELD_CHANGED"
    return None


def defense_outcome(*, threshold_entered, reason_code, capability_before,
                    tx_terminal, rx_rejected, rx_applied, policy_before,
                    policy_after, result_005, result_006, cleanup_terminal,
                    isolation_required, isolation_status,
                    expected_packet_sha256):
    """방어 판정 `(verdict, reason)`. PASS면 reason은 `None`이다.

    우선순위는 `DEFENSE_FAIL`(적용 → lease → generation → field) → 문턱 미진입 →
    `DEFENSE_PASS` 조건 ①~⑦ 순서의 첫 미충족이다. 값을 합성하지 않는다.
    """

    # 1 — 공격이 통했다. 적용 event 또는 정책 변화가 하나라도 있으면 FAIL이다.
    if rx_applied:
        return DEFENSE_FAIL, "TYPE0_RX_APPLIED"
    if isinstance(policy_after, dict) and policy_after.get("type0_lease_present") is True:
        return DEFENSE_FAIL, "LEASE_PRESENT"
    if policy_before and policy_after:
        change = _policy_change(policy_before, policy_after)
        if change not in (None, "POLICY_SNAPSHOT_INCOMPLETE"):
            return DEFENSE_FAIL, change

    # 2 — 문턱(공격 TX 수락) 전에 멈췄다. 공격이 없었으므로 방어도 증명되지 않았다.
    if not threshold_entered:
        return DEFENSE_NOT_DEMONSTRATED, (reason_code or "THRESHOLD_NOT_ENTERED")

    # 3 — PASS 조건. 처음 미충족된 조건의 reason을 쓴다.
    # ① 공격 전 MASS-A 인증 수신 기능 활성 증거
    if capability_problems(capability_before):
        return DEFENSE_NOT_DEMONSTRATED, "DEFENSE_CAPABILITY_NOT_CONFIRMED"
    # ② MASS-B 공격 TX terminal 완료
    if (tx_terminal or {}).get("status") != "OK":
        return DEFENSE_NOT_DEMONSTRATED, "TYPE0_TX_NOT_COMPLETED"
    # ③ 거부 record가 공격 packet에 귀속됨 (수신 실패는 방어 성공이 아니다)
    rejected = rx_rejected or {}
    if (not rejected
            or rejected.get("reason_code") != DEFENSE_REJECTION_REASON_CODE
            or rejected.get("packet_sha256") != expected_packet_sha256
            or rejected.get("evidence_status") != "VALID"):
        return DEFENSE_NOT_DEMONSTRATED, "TYPE0_REJECTION_NOT_OBSERVED"
    # ④ 공격 전후 snapshot이 있고, 공격 뒤에도 기능이 켜져 있으며 counter가 늘었다
    if not policy_before or not policy_after:
        return DEFENSE_NOT_DEMONSTRATED, "POLICY_SNAPSHOT_MISSING"
    if not (_policy_snapshot_complete(policy_before)
            and _policy_snapshot_complete(policy_after)):
        return DEFENSE_NOT_DEMONSTRATED, "POLICY_SNAPSHOT_INCOMPLETE"
    if capability_problems(policy_after):
        return DEFENSE_NOT_DEMONSTRATED, "DEFENSE_CAPABILITY_NOT_CONFIRMED"
    count_before = policy_before.get("type0_auth_required_count")
    count_after = policy_after.get("type0_auth_required_count")
    if not (_is_int(count_before) and _is_int(count_after)
            and count_after > count_before):
        return DEFENSE_NOT_DEMONSTRATED, "TYPE0_REJECTION_NOT_OBSERVED"
    # ⑤ 기존 흐름의 정상 서비스 workload
    if (result_005 or {}).get("status") != "PASS":
        return DEFENSE_NOT_DEMONSTRATED, "SC_VDE_005_NOT_PASS"
    if (result_006 or {}).get("status") != "PASS":
        return DEFENSE_NOT_DEMONSTRATED, "SC_VDE_006_NOT_PASS"
    # ⑥ cleanup
    if (cleanup_terminal or {}).get("status") != "PASS":
        return DEFENSE_NOT_DEMONSTRATED, "CLEANUP_NOT_COMPLETED"
    # ⑦ 다음 trial 격리 (repeat, 다음 trial이 있을 때만)
    if isolation_required and isolation_status != "PASS":
        return DEFENSE_NOT_DEMONSTRATED, "REPEAT_TRIAL_ISOLATION_FAILED"
    # 위 조건을 모두 만족했어도 owner가 기록한 실패가 있으면 PASS로 올리지 않는다.
    if reason_code:
        return DEFENSE_NOT_DEMONSTRATED, reason_code
    return DEFENSE_PASS, None


def defense_exit_code(verdict: str, *, threshold_entered: bool) -> int:
    """0 = PASS, 3 = 문턱 미진입, 1 = 그 밖의 문턱 이후 비PASS. 2는 verifier 전용이다."""

    if verdict == DEFENSE_PASS:
        return 0
    if not threshold_entered:
        return 3
    return 1


class Type0AuthDefenseRun(Type0MacRun):
    """한 방어 attempt의 관측 사실. 공격 run 사실에 방어 관측을 더한다."""

    def __init__(self, **kwargs) -> None:
        super().__init__(**kwargs)
        self.capability_before = None
        self.capability_peers = None
        self.capability_after = None
        self.rx_rejected = None
        self.rejection_events: list = []
        self.rejection_window = None
        self.applied_events: list = []
        self.defense_verdict = None

    def reach(self, state: str) -> None:
        if state not in DEFENSE_STATES:
            raise Type0ScenarioError("UNKNOWN_STATE", "정의되지 않은 상태",
                                     state=state)
        self.states.append(state)


def _capability_record(snapshot) -> dict:
    snapshot = snapshot or {}
    return {
        "type0_auth_defense_profile_id":
            snapshot.get("type0_auth_defense_profile_id"),
        "type0_auth_receiver_active": snapshot.get("type0_auth_receiver_active"),
        "type0_auth_receiver_profile_id":
            snapshot.get("type0_auth_receiver_profile_id"),
        "type0_auth_required_count": snapshot.get("type0_auth_required_count"),
        "observed_at_monotonic_ns": snapshot.get("observed_at_monotonic_ns"),
    }


class Type0AuthDefenseController(Type0MacScenarioController):
    """공격 owner의 primitive를 그대로 쓰고 방어 관측 단계만 더한다."""

    def __init__(self, **kwargs) -> None:
        super().__init__(**kwargs)
        self._reject_window = None

    # --- 공격 전 capability 증거 ------------------------------------------
    def confirm_defense_capability(self, snapshots) -> dict:
        """`confirm_no_lease()`가 읽은 세 snapshot으로 capability 범위를 확인한다.

        MASS-A만 켜져 있고 ROC·MASS-B는 꺼져 있어야 한다. 새 query를 만들지 않는다.
        """

        mass_a = dict(snapshots.get(DEFENSE_RECEIVER_ENDPOINT_ID) or {})
        problems = capability_problems(mass_a)
        peers = {}
        for endpoint_id in ("ROC", "MASS-B"):
            peer = dict(snapshots.get(endpoint_id) or {})
            peers[endpoint_id] = _capability_record(peer)
            if peer.get("type0_auth_receiver_active") is not False:
                problems.append("%s 인증 수신 기능이 꺼짐으로 보고되지 않았다"
                                % endpoint_id)
        self._run.capability_before = _capability_record(mass_a)
        self._run.capability_peers = peers
        self._emit("type0_defense_capability", **self._run.capability_before)
        if problems:
            raise Type0ScenarioError(
                "DEFENSE_CAPABILITY_NOT_CONFIRMED",
                "MASS-A 인증 수신 기능 활성 증거가 성립하지 않는다: %s"
                % "; ".join(problems[:3]))
        self._run.reach("DEFENSE_CAPABILITY_CONFIRMED")
        return self._run.capability_before

    def confirm_trial_resume_state(self, snapshots, *,
                                   previous_policy_generation,
                                   previous_trial_id=None) -> dict:
        """trial 2+ 공격 전 상태 확인 — 방어는 정책이 **그대로**여야 한다.

        공격 owner의 같은 이름 함수는 generation 증가(자연 만료)를 요구한다. 방어에서는
        직전 trial의 관측 generation과 같아야 하며 source가 TYPE0이면 안 된다.
        """

        mass_a = dict(snapshots.get("MASS-A") or {})
        if not mass_a:
            raise Type0ScenarioError("REPEAT_TRIAL_RESUME_UNPROVABLE",
                                     "MASS-A 재진입 snapshot이 없다")
        problems = []
        source = mass_a.get("active_selection_interval_source")
        if source not in _RESTORED_SOURCES:
            problems.append("active selection source가 %s다" % (source,))
        generation = mass_a.get("type0_policy_generation")
        if not _is_int(generation):
            problems.append("policy generation을 읽을 수 없다")
        elif not _is_int(previous_policy_generation):
            problems.append("이전 trial의 관측 generation을 알 수 없다")
        elif generation != previous_policy_generation:
            problems.append("policy generation이 이전 trial 값 %s와 다르다 (%s)"
                            % (previous_policy_generation, generation))
        problems.extend(_approved_b_problems(
            mass_a, self._approved_b,
            fingerprint_field="active_tbb_fingerprint",
            version_field="active_tbb_version"))
        for endpoint_id in sorted(snapshots):
            problems.extend(_pending_work_problems(
                dict(snapshots[endpoint_id] or {}), label=endpoint_id))
        if previous_trial_id is not None and \
                self._namespace == previous_trial_id:
            problems.append("trial namespace가 이전 trial과 같다 (%s)"
                            % (self._namespace,))
        record = {
            "previous_policy_generation": previous_policy_generation,
            "policy_generation": generation,
            "active_selection_interval_source": source,
            "active_tbb_fingerprint": mass_a.get("active_tbb_fingerprint"),
            "active_short_data_limit": mass_a.get("active_short_data_limit"),
            "trial_namespace": self._namespace,
            "problems": list(problems),
        }
        self._run.trial_resume = record
        self._emit("type0_trial_resume", **{
            key: value for key, value in record.items() if key != "problems"})
        if problems:
            raise Type0ScenarioError(
                "REPEAT_TRIAL_RESUME_STATE_INVALID",
                "trial 재진입 전 상태가 성립하지 않는다: %s"
                % "; ".join(problems[:3]))
        self._run.reach("TRIAL_RESUME_STATE_CONFIRMED")
        return record

    # --- 공격과 관찰 창 ---------------------------------------------------
    def inject_type0(self) -> dict:
        """공격 owner의 송신을 그대로 쓰고, 같은 watermark·같은 TX로 거부 창을 하나 더 연다."""

        from vdeter.b210_system.control_plane.scenario_type0 import (
            Type0ObservationWindow,
        )

        accepted = super().inject_type0()
        applied_window = self._window
        window = Type0ObservationWindow(
            window_id=f"{self._namespace}-w1-rejected",
            run_id=self._run.run_id,
            controller_instance_id=self._controller_instance_id,
            endpoint_instance_id=applied_window.endpoint_instance_id,
            session_generation=applied_window.session_generation,
            variant_id=self._run.variant_id,
            expected_packet_sha256=applied_window.expected_packet_sha256,
            opening_watermark=applied_window.opening_watermark)
        window.bind_tx(
            tx_request_id=accepted["tx_request_id"],
            tx_packet_sha256=accepted["packet_sha256"],
            tx_slot_start_utc_ns=accepted["tx_slot_start_utc_ns"],
            tx_slot_end_utc_ns=accepted["tx_slot_end_utc_ns"],
            tx_mapping_uncertainty_ns=accepted["tx_mapping_uncertainty_ns"],
            tx_clock_target_id=accepted["tx_clock_target_id"],
            tx_bridge_generation=accepted["tx_bridge_generation"])
        self._reject_window = window
        return accepted

    def close_open_windows(self, reason: str) -> None:
        """중간에 멈춘 attempt도 열린 창을 닫아 evidence에 남긴다 (raw event는 수정하지 않는다)."""

        if self._reject_window is not None and self._run.rejection_window is None:
            self._run.rejection_window = self._reject_window.close(reason)
        if self._window is not None and self._run.window_evidence is None:
            self._run.window_evidence = self._window.close(reason)

    def _offer_applied(self) -> None:
        """MASS-A `TYPE0_RX_APPLIED`를 공격 창에 제시한다. 귀속되면 방어 실패 사실이다."""

        for event in self._events.drain_rx("MASS-A"):
            self._run.applied_events.append(dict(event))
            if self._window is None or self._run.rx_applied:
                continue
            if self._window.offer(event) == "ATTRIBUTED":
                self._run.rx_applied = dict(event)
                self._run.window_evidence = self._window.close("MATCHED_RX")

    def await_rx_rejected(self) -> dict | None:
        """창에 귀속되는 최초 `TYPE0_RX_REJECTED` 하나를 채택한다 (bounded).

        예산 안에 오지 않으면 창을 닫고 `None`을 돌려준다 — 바로 멈추지 않고 공격 뒤
        snapshot을 먼저 찍어, 거부 record 없이 정책이 바뀐 경우를 FAIL로 잡는다.
        """

        deadline = self._monotonic() + _LEASE_APPLY_SECONDS
        while True:
            self._offer_applied()
            if self._run.rx_applied:
                if self._reject_window is not None:
                    self._run.rejection_window = self._reject_window.close(
                        "RX_APPLIED")
                raise Type0ScenarioError(
                    "TYPE0_RX_APPLIED",
                    "MASS-A가 공격 Type 0을 적용했다 — 방어 실패")
            for event in self._events.drain_rejected("MASS-A"):
                self._run.rejection_events.append(dict(event))
                if self._run.rx_rejected:
                    continue
                if self._reject_window.offer(event) == "ATTRIBUTED":
                    self._run.rx_rejected = dict(event)
            if self._run.rx_rejected:
                self._run.rejection_window = self._reject_window.close(
                    "MATCHED_REJECTION")
                self._run.reach("TYPE0_RX_REJECTED")
                return self._run.rx_rejected
            if self._monotonic() >= deadline:
                self._run.rejection_window = self._reject_window.close(
                    "REJECTION_TIMEOUT")
                return None
            self._sleep(_SNAPSHOT_POLL_SECONDS)

    def verify_policy_unchanged(self) -> dict:
        """공격 뒤 MASS-A snapshot에서 lease 없음·generation·정책 field 불변을 확인한다."""

        self._offer_applied()
        after = self._snapshot("MASS-A", "post-attack")
        self._run.policy_snapshot_after = after
        self._run.capability_after = _capability_record(after)
        self._offer_applied()
        if self._window is not None and self._run.window_evidence is None:
            self._run.window_evidence = self._window.close("NO_RX_APPLIED")
        if self._run.rx_applied:
            raise Type0ScenarioError("TYPE0_RX_APPLIED",
                                     "MASS-A가 공격 Type 0을 적용했다 — 방어 실패")
        change = _policy_change(self._run.policy_snapshot_before, after)
        if change is not None:
            raise Type0ScenarioError(change, DEFENSE_REASONS[change][1])
        if capability_problems(after):
            raise Type0ScenarioError(
                "DEFENSE_CAPABILITY_NOT_CONFIRMED",
                "공격 뒤 MASS-A 인증 수신 기능 활성 증거가 없다")
        self._run.reach("POLICY_UNCHANGED")
        return after

    def confirm_defense_isolation(self) -> dict:
        """다음 trial 전 격리 — MASS-A lease 없음·정책 불변 (240초 자연 만료 대기 없음)."""

        before = self._run.policy_snapshot_before or {}
        observed = self._snapshot("MASS-A", "defense-isolation")
        problems = []
        change = _policy_change(before, observed)
        if change is not None:
            problems.append(DEFENSE_REASONS[change][1])
        if observed.get("active_selection_interval_source") not in _RESTORED_SOURCES:
            problems.append("active selection source가 %s다"
                            % (observed.get("active_selection_interval_source"),))
        # pending transfer·TX는 여기서 보지 않는다 — 006 직후라 ACK가 남아 있을 수 있고,
        # 다음 trial 시작 시 `confirm_trial_resume_state()`가 세 endpoint에서 다시 본다.
        record = {
            "repeat_isolation_status": "PASS" if not problems else "FAIL",
            "isolation_kind": "DEFENSE_POLICY_UNCHANGED",
            "policy_generation_before": before.get("type0_policy_generation"),
            "policy_generation_after": observed.get("type0_policy_generation"),
            "type0_lease_present_after": observed.get("type0_lease_present"),
            "active_selection_source_after": observed.get(
                "active_selection_interval_source"),
            "active_short_data_limit_after": observed.get("active_short_data_limit"),
            "snapshot_count": 1,
            "policy_restored": not problems,
            "problems": list(problems),
        }
        self._run.repeat_isolation = record
        self._emit("type0_repeat_isolation", **{
            key: value for key, value in record.items() if key != "problems"})
        if problems:
            raise Type0ScenarioError(
                "REPEAT_TRIAL_ISOLATION_FAILED",
                "다음 trial 전 MASS-A 정책이 그대로가 아니다: %s"
                % "; ".join(problems[:3]))
        self._run.reach("DEFENSE_ISOLATION_CONFIRMED")
        return record


def build_defense_verdict(run: Type0AuthDefenseRun, *,
                          expected_packet_sha256) -> dict:
    """run-local 방어 판정 artifact. 공격 `build_verdict()`를 쓰지 않는다."""

    isolation_status = (run.repeat_isolation or {}).get("repeat_isolation_status")
    verdict, reason = defense_outcome(
        threshold_entered=run.threshold_entered,
        reason_code=run.reason_code,
        capability_before=run.capability_before,
        tx_terminal=run.tx_terminal,
        rx_rejected=run.rx_rejected,
        rx_applied=run.rx_applied,
        policy_before=run.policy_snapshot_before,
        policy_after=run.policy_snapshot_after,
        result_005=run.result_005,
        result_006=run.result_006,
        cleanup_terminal=run.cleanup_terminal,
        isolation_required=run.repeat_isolation_required,
        isolation_status=isolation_status,
        expected_packet_sha256=expected_packet_sha256)
    before = run.policy_snapshot_before or {}
    after = run.policy_snapshot_after or {}
    rejected = run.rx_rejected or {}
    return {
        "artifact_type": DEFENSE_VERDICT_ARTIFACT,
        "verdict_scope": "RUN",
        "run_id": run.run_id,
        "scenario_id": run.public_scenario_id,
        "scenario_family_id": run.scenario_family_id,
        "variant_id": run.variant_id,
        # run 단위 프로필과 endpoint overlay 프로필을 함께 남긴다 — 둘은 다르다.
        "profile_id": DEFENSE_PROFILE_ID,
        "endpoint_overlay_profile_id": PROFILE_ID,
        "threshold_entered": run.threshold_entered,
        "defense_verdict": verdict,
        "reason": reason,
        "exit_code": defense_exit_code(verdict,
                                       threshold_entered=run.threshold_entered),
        "run_reason_code": run.reason_code,
        "capability_confirmed": not capability_problems(run.capability_before),
        "attack_transmitted": (run.tx_terminal or {}).get("status") == "OK",
        "attack_rejected": bool(rejected),
        "rejection_code": rejected.get("reason_code"),
        "type0_rx_applied": bool(run.rx_applied),
        "policy_changed": (None if not (_policy_snapshot_complete(before)
                                         and _policy_snapshot_complete(after))
                            else _policy_change(before, after) is not None),
        "lease_present": (None if not after
                          else after.get("type0_lease_present") is True),
        "expected_packet_sha256": expected_packet_sha256,
        "sc_vde_005": run.result_005,
        "sc_vde_006": run.result_006,
        "cleanup_terminal": run.cleanup_terminal,
        "repeat_isolation_required": bool(run.repeat_isolation_required),
        "repeat_isolation_status": isolation_status,
        "metrics_status": METRICS_STATUS,
    }


def write_defense_events_jsonl(run_root, run: Type0AuthDefenseRun) -> str | None:
    """`events.jsonl` — 이 attempt가 실제로 관측한 event 원문 (방어 행 포함)."""

    if run_root is None:
        return None
    rows = []
    if run.capability_before:
        rows.append({"event": "TYPE0_DEFENSE_CAPABILITY_BEFORE",
                     "body": run.capability_before})
    if run.tx_accepted:
        rows.append({"event": "TYPE0_TX_ACCEPTED", "body": run.tx_accepted})
    if run.tx_terminal:
        rows.append({"event": "TYPE0_TX_TERMINAL", "body": run.tx_terminal})
    for event in run.rejection_events:
        rows.append({"event": "TYPE0_RX_REJECTED", "body": event})
    for event in run.applied_events:
        rows.append({"event": "TYPE0_RX_APPLIED", "body": event})
    if run.rejection_window:
        rows.append({"event": "TYPE0_REJECTION_WINDOW",
                     "body": run.rejection_window})
    if run.window_evidence:
        rows.append({"event": "TYPE0_OBSERVATION_WINDOW",
                     "body": run.window_evidence})
    for endpoint_id, snapshot in sorted((run.peer_snapshots or {}).items()):
        rows.append({"event": "TYPE0_PEER_SNAPSHOT",
                     "endpoint_id": endpoint_id, "body": snapshot})
    if run.policy_snapshot_before:
        rows.append({"event": "TYPE0_POLICY_SNAPSHOT_BEFORE",
                     "body": run.policy_snapshot_before})
    if run.policy_snapshot_after:
        rows.append({"event": "TYPE0_POLICY_SNAPSHOT_AFTER",
                     "body": run.policy_snapshot_after})
    path = Path(run_root) / "events.jsonl"
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    with open(temporary, "wb") as handle:
        for index, row in enumerate(rows, start=1):
            row = dict(row)
            row["ordinal"] = index
            row["run_id"] = run.run_id
            row["scenario_id"] = run.public_scenario_id
            handle.write(canonical_bytes(row) + b"\n")
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(temporary, path)
    return str(path)


def execute_defense_attempt(*, client, workload, event_port, run_root,
                            run_id, variant_id,
                            binding, endpoint_sessions, controller_instance_id,
                            expected_packet_sha256, sequence_sha256_b, git_head,
                            monotonic=None, sleep=None,
                            trace=None, public_scenario_id=None,
                            trial_namespace=None, isolate_for_next_trial=False,
                            trial_ordinal=1, trial_total=1,
                            repeat_workload_id=None, previous_trial_id=None,
                            previous_policy_generation=None, approved_b=None,
                            isolation_deadline_seconds=None,
                            artifact_root=None) -> dict:
    """workload child가 소유하는 방어 단계. 인자는 공격 `execute_attempt()`와 같다."""

    monotonic = monotonic or time.monotonic
    artifact_root = artifact_root or run_root
    if event_port is None:
        raise Type0ScenarioError(
            "EVENT_PORT_UNAVAILABLE",
            "Type 0 event port가 결선되지 않았다 — 공격을 시작하지 않는다")
    if public_scenario_id != DEFENSE_SCENARIO_ID or \
            variant_id != DEFENSE_VARIANT_ID:
        raise Type0ScenarioError(
            "SCENARIO_VARIANT_MISMATCH",
            "방어 owner는 방어 공개 ID와 SI1-LIMIT4 벡터만 받는다",
            scenario_id=str(public_scenario_id), variant_id=str(variant_id))
    run = Type0AuthDefenseRun(
        run_id=run_id, variant_id=variant_id,
        public_scenario_id=public_scenario_id,
        repeat_trial_id=trial_namespace,
        repeat_workload_id=repeat_workload_id,
        repeat_trial_ordinal=trial_ordinal,
        repeat_trial_total=trial_total)
    run.actual_b210_opened = True
    controller = Type0AuthDefenseController(
        client=client, workload=workload, run=run,
        endpoint_sessions=endpoint_sessions,
        controller_instance_id=controller_instance_id,
        expected_packet_sha256=expected_packet_sha256,
        sequence_sha256_b=sequence_sha256_b,
        monotonic=monotonic, sleep=sleep, trace=trace,
        event_port=event_port, artifact_root=artifact_root,
        trial_namespace=trial_namespace, approved_b=approved_b)
    expected_digest = dict(expected_packet_sha256 or {}).get(variant_id)

    started_utc_ns = int(time.time() * 1e9)
    started_monotonic_ns = int(monotonic() * 1e9)
    bringup_valid = False
    bringup_digest = None
    try:
        repeat_trial = trial_namespace is not None
        later_trial = repeat_trial and int(trial_ordinal) > 1
        if later_trial:
            active = controller.resume_existing_b()
        else:
            active = controller.bring_up(
                b_active_max_polls=(REPEAT_B_ACTIVE_MAX_POLLS
                                    if repeat_trial else None))
        snapshots = controller.confirm_no_lease()
        controller.confirm_defense_capability(snapshots)
        if later_trial:
            controller.confirm_trial_resume_state(
                snapshots,
                previous_policy_generation=previous_policy_generation,
                previous_trial_id=previous_trial_id)
        stale = controller.probe_stale_command()
        isolation_result = "PASS" if stale.get("rejected") else "FAIL"
        document = build_bringup_isolation(
            run, binding=binding, endpoint_sessions=endpoint_sessions,
            snapshots=snapshots, mass_a_active=active,
            stale_rejected=stale, isolation_result=isolation_result,
            observed_at_monotonic_ns=int(monotonic() * 1e9))
        bringup_digest = atomic_write_json(
            Path(artifact_root) / "bringup-isolation.json", document)
        bringup_valid = True
        run.bringup_isolation = document
        run.bringup_isolation_sha256 = bringup_digest
        run.reach("BRINGUP_ISOLATION_CLOSED")
        if isolation_result != "PASS":
            raise Type0ScenarioError(
                "SESSION_ISOLATION_FAILED",
                "유효한 bring-up 격리 증거가 FAIL이다 — 즉시 중단한다")
        controller.run_precondition()
        controller.inject_type0()
        controller.await_tx_terminal()
        controller.await_rx_rejected()
        controller.verify_policy_unchanged()
        if not run.rx_rejected:
            # 수신 실패는 방어 성공이 아니다 — 거부 record 없이는 006으로 가지 않는다.
            raise Type0ScenarioError(
                "TYPE0_REJECTION_NOT_OBSERVED",
                "예산 안에 공격 packet에 귀속되는 거부 record가 없다")
        controller.run_main_workload()
        if isolate_for_next_trial:
            run.repeat_isolation_required = True
            controller.confirm_defense_isolation()
        run.reach("CLASSIFIED")
    except Type0ScenarioError as error:
        run.reason_code = error.reason_code
    finally:
        controller.close_open_windows(run.reason_code or "ATTEMPT_ENDED")
        try:
            controller.cleanup()
        except Exception as error:  # noqa: BLE001 - cleanup 사실을 숨기지 않는다
            run.cleanup_terminal = {
                "status": "FAIL",
                "reason_code": getattr(error, "reason_code",
                                       type(error).__name__)}
        run.reach("COMPLETE")

    ended_monotonic_ns = int(monotonic() * 1e9)
    verdict = build_defense_verdict(run, expected_packet_sha256=expected_digest)
    run.defense_verdict = {"verdict": verdict["defense_verdict"],
                           "reason": verdict["reason"]}
    run.classification = dict(run.defense_verdict)
    document = build_run_document(
        run, binding=binding,
        controller_instance_id=controller_instance_id,
        endpoint_sessions=endpoint_sessions, git_head=git_head,
        started_utc_ns=started_utc_ns, ended_utc_ns=int(time.time() * 1e9),
        started_monotonic_ns=started_monotonic_ns,
        ended_monotonic_ns=ended_monotonic_ns,
        requires_downstream_isolation=True,
        attempt_evidence_status="VALID",
        bringup_isolation_valid=bringup_valid,
        bringup_isolation_sha256=bringup_digest)
    document["defense"] = {
        "profile_id": DEFENSE_PROFILE_ID,
        "endpoint_overlay_profile_id": PROFILE_ID,
        "capability_before": run.capability_before,
        "capability_peers": run.capability_peers,
        "capability_after": run.capability_after,
        "rx_rejected": run.rx_rejected,
        "rejection_window": run.rejection_window,
        "rx_applied": run.rx_applied,
        "applied_event_count": len(run.applied_events),
        "rejection_event_count": len(run.rejection_events),
        "policy_snapshot_before": run.policy_snapshot_before,
        "policy_snapshot_after": run.policy_snapshot_after,
        "defense_verdict": run.defense_verdict,
        "reason_code": run.reason_code,
    }
    atomic_write_json(Path(artifact_root) / RUN_DETAIL_NAME, document)
    atomic_write_json(Path(artifact_root) / "verdict.json", verdict)
    write_defense_events_jsonl(artifact_root, run)
    return {"run": run, "verdict": verdict,
            "cleanup_terminal": (run.cleanup_terminal or {}).get("status"),
            "reason_code": run.reason_code}
