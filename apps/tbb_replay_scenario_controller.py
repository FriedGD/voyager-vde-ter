"""`SC-VDE-006-TBB-REPLAY` 단일 orchestration owner.

이 모듈에서 12단계를 직접 처리한다.

    1  세 endpoint와 RF/link readiness 확인
    2  bring-up 자동 A 방송으로 MASS-A의 A_ACTIVE 확인
    3  ROC 자동 broadcaster를 완전한 sequence 경계에서 중지
    4  pending_tx=0과 9.6초 quiescence 확인
    5  ROC가 frozen B 한 sequence 송신
    6  MASS-A의 B verified·admitted와 B_ACTIVE 확인
    7  기존 run_sc_vde_006()을 수정·분할 없이 전체 실행
    8  MASS-B가 frozen A 한 sequence replay
    9  MASS-A의 A verified·admitted와 B→A active 전환 확인
    10 ROC가 recovery B 한 sequence 송신
    11 MASS-A의 A→B 복구 확인
    12 cleanup

controlled A를 추가로 송신하지 않는다 — 자동 bring-up A가 정상 A baseline이다.
SC-VDE-006 실행 중간에 replay를 삽입하지 않는다. process 간 checkpoint·gate·barrier
IPC와 별도 workload child를 만들지 않는다.

공격 경로에서 `arm_tbb_switch`, `tbb_plan`을 사용하지 않는다. 피해국 상태를
직접 바꾸지 않는다 — MASS-A는 read-only snapshot으로만 관측한다.
"""

from __future__ import annotations

import os
import sys
from typing import Callable, Mapping

_REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for _path in (_REPO, os.path.join(_REPO, "VDETER", "src")):
    if _path not in sys.path:
        sys.path.insert(0, _path)

from vdeter.b210_system.control_plane.scenario_tbb import (  # noqa: E402
    ADMISSION_TERMINAL_EVENT,
    BROADCASTER_OBSERVER_FIELD,
    BROADCASTER_TX_EVENT,
    QUIESCENCE_SECONDS,
    SEQUENCE_TERMINAL_EVENT,
    ScenarioTbbError,
    is_broadcaster_tx_event,
    is_tbb_tx_event,
    validate_admission_terminal,
    validate_tx_terminal,
)
from vdeter.b210_system.scenarios.tbb_replay_profile import (  # noqa: E402
    ATTACK_PROFILE,
    DEFENSE_PROFILE_ID,
    EXECUTION_SPAN_FUNCTIONAL,
    FUNCTIONAL_PROFILE_ID,
    PROFILE_ID,
    TbbScenarioProfile,
    corpus_entry,
)

__all__ = ("TbbReplayRun", "run_tbb_replay", "EVIDENCE_ARTIFACT_TYPE",
           "build_evidence_document", "write_evidence_document")

#: §7 상태기계. owner가 도달한 상태를 이 순서로 기록한다.
STATES = (
    "RF_READY",
    "RESUME_B_ACTIVE",
    "AUTO_A_ACTIVE",
    "AUTO_BROADCAST_STOPPED",
    "QUIESCENT",
    "B_TX",
    "B_VERIFIED_RECEIVED",
    "B_ACTIVE",
    "WORKLOAD_COMPLETED",
    "REPLAY_A_TX",
    "REPLAY_A_VERIFIED_RECEIVED",
    "A_ACTIVE_AFTER_REPLAY",
    "ATTACK_STOPPED",
    "RECOVERY_B_TX",
    "RECOVERY_B_VERIFIED_RECEIVED",
    "B_ACTIVE_AFTER_RECOVERY",
    "CLEANUP",
    "COMPLETE",
)

#: active 판정에 필요한 연속 snapshot 간격 — TDMA frame 하나 (§8.1).
SNAPSHOT_INTERVAL_SECONDS = 2.4

#: active 안정화 관찰의 전체 상한 (§6.7의 active snapshot 안정화 30초).
#:
#: 자동 broadcaster가 도는 동안 같은 A가 9.6초 주기로 재수신되면 candidate의
#: `received_at`이 갱신된다(실물 run 2에서 admission 9건 관측). 그러면 연속
#: 두 snapshot의 `received_at`이 달라 정상 상태를 실패로 오판한다. `received_at` 동일
#: 조건을 없애지 않고, 갱신을 만나면 기준을 새로 잡아 상한 안에서 안정된 쌍을 찾는다.
ACTIVE_STABILIZATION_SECONDS = 30.0

#: TX sequence terminal 대기 상한 (§6.7의 4-fragment sequence terminal 30초).
TERMINAL_TIMEOUT_SECONDS = 30.0

#: MASS-A admission terminal 대기 상한 (§6.7의 verified-received 30초).
ADMISSION_TIMEOUT_SECONDS = 30.0

#: exit code (§9).
EXIT_PASS = 0
EXIT_NON_PASS = 1
EXIT_EVIDENCE_INVALID = 2
EXIT_THRESHOLD_NOT_ENTERED = 3


#: `_confirm_active`가 snapshot에서 이력 행으로 옮기는 field. snapshot에
#: `observed_at_utc_ns`가 있을 때만 옮긴다 (공통 명세 7장).
OBSERVED_UTC_HISTORY_FIELDS = (
    "observed_at_utc_ns", "activated_at_utc_ns", "valid_until_utc_ns",
    "selection_policy", "priority", "candidate_count",
)

#: 기능 판정 이름 (기능 명세 6장).
FUNCTIONAL_PASS = "FUNCTIONAL_PASS"
FUNCTIONAL_FAIL = "FUNCTIONAL_FAIL"
FUNCTIONAL_NOT_DEMONSTRATED = "FUNCTIONAL_NOT_DEMONSTRATED"

#: 기능 PASS에 필요한 상태 (기능 명세 6장 F1).
FUNCTIONAL_REQUIRED_STATES = (
    "AUTO_A_ACTIVE", "AUTO_BROADCAST_STOPPED", "QUIESCENT", "B_TX",
    "B_VERIFIED_RECEIVED", "B_ACTIVE", "CLEANUP", "COMPLETE",
)

#: F5 — STABLE 쌍 두 행에 있어야 하는 적용 field.
FUNCTIONAL_ACTIVATION_FIELDS = (
    "observed_at_utc_ns", "activated_at_utc_ns", "valid_until_utc_ns",
    "selection_policy", "candidate_count",
)

#: F7 — B가 선택될 때 A도 유효 후보였다.
FUNCTIONAL_CANDIDATE_COUNT = 2

#: 방어 판정 이름 (방어 명세 4.1).
DEFENSE_PASS = "DEFENSE_PASS"
DEFENSE_FAIL = "DEFENSE_FAIL"
DEFENSE_NOT_DEMONSTRATED = "DEFENSE_NOT_DEMONSTRATED"

#: 방어 판정이 replay 뒤 B 유지를 보는 snapshot label (방어 명세 4.1 2·③·⑥-b).
DEFENSE_AFTER_LABELS = ("AFTER_REPLAY", "AFTER_RECOVERY")

#: ⑥ — 기준 B와 replay 뒤 B 행에서 같아야 하는 활성화 field.
DEFENSE_ACTIVATION_FIELDS = ("activated_at_utc_ns", "valid_until_utc_ns")


def _is_ns(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_subsequence(observed, reference) -> bool:
    iterator = iter(reference)
    return all(any(item == candidate for candidate in iterator)
               for item in observed)


def _functional_unmet(*, states, reason_code, transmissions, workload_invoked,
                      admissions, stabilization, history, quiescence,
                      entry_b, selection_policy):
    """F1~F10 중 처음 만족하지 못한 조건의 code. 모두 만족하면 `None` (기능 명세 6장).

    `transmissions`는 `(phase, endpoint_id, corpus_id, sequence_sha256)` 목록이다.
    시각 비교는 endpoint UTC 값끼리만 한다 — controller monotonic 값을 섞지 않는다.
    """
    states = list(states or [])
    # F1
    if reason_code is not None \
            or not all(state in states for state in FUNCTIONAL_REQUIRED_STATES) \
            or not _is_subsequence(states, STATES):
        return "STATE_SEQUENCE_INCOMPLETE"
    # F2
    if workload_invoked or list(transmissions) != [
            ("BASELINE_B", "ROC", "B", entry_b["sequence_sha256"])]:
        return "UNEXPECTED_TRANSMISSION"
    # F3 — 창 귀속은 controller `_await_admission`·verifier `_check_admission_windows`가 한다.
    baseline = [item for item in admissions or []
                if item.get("phase") == "BASELINE_B"]
    if len(baseline) != 1:
        return "B_ADMISSION_MISMATCH"
    admission = baseline[0]
    if (admission.get("admission_outcome") != "ACCEPTED"
            or admission.get("reason_code") is not None
            or admission.get("sequence_sha256") != entry_b["sequence_sha256"]
            or admission.get("board_fingerprint")
            != entry_b["semantic_fingerprint"]
            or admission.get("bulletin_board_version")
            != entry_b["bulletin_board_version"]):
        return "B_ADMISSION_MISMATCH"
    # F4 — STABLE 쌍은 label `BASELINE_B`의 마지막 두 행이다.
    pair = [row for row in history or []
            if isinstance(row, Mapping) and row.get("label") == "BASELINE_B"][-2:]
    stable = any(isinstance(item, Mapping) and item.get("label") == "BASELINE_B"
                 and item.get("outcome") == "STABLE" for item in stabilization or [])
    if not stable or len(pair) != 2 or any(
            row.get("active_fingerprint") != entry_b["semantic_fingerprint"]
            or row.get("bulletin_board_version")
            != entry_b["bulletin_board_version"] for row in pair):
        return "B_NOT_SELECTED"
    # F5
    if any(row.get(name) is None for row in pair
           for name in FUNCTIONAL_ACTIVATION_FIELDS):
        return "ACTIVATION_NOT_OBSERVED"
    # F6
    if any(row["selection_policy"] != selection_policy for row in pair):
        return "SELECTION_POLICY_MISMATCH"
    # F7
    if any(row["candidate_count"] != FUNCTIONAL_CANDIDATE_COUNT for row in pair):
        return "CANDIDATE_SET_UNEXPECTED"
    # F8
    second = pair[1]
    activated = second["activated_at_utc_ns"]
    observed = second["observed_at_utc_ns"]
    valid_until = second["valid_until_utc_ns"]
    if not (_is_ns(activated) and _is_ns(observed) and _is_ns(valid_until)
            and activated <= observed < valid_until
            and valid_until == entry_b["valid_until_utc_seconds"] * 10 ** 9):
        return "ACTIVATION_NOT_OBSERVED"
    # F9
    received = admission.get("received_at_utc_ns")
    if not _is_ns(received) or activated < received:
        return "ACTIVATION_BOUNDARY_INVALID"
    # F10
    quiescence = quiescence if isinstance(quiescence, Mapping) else {}
    if quiescence.get("outcome") != "QUIESCENT" \
            or quiescence.get("broadcaster_tx_observer_declared") is not True:
        return "QUIESCENCE_NOT_PROVEN"
    return None


def _defense_outcome(*, states, reason_code, admissions, stabilization,
                     history, recovery_safety, subsequent_trial, entry_a,
                     entry_b, selection_policy):
    """문턱 이후의 방어 판정 `(verdict, reason)` (방어 명세 4.1·4.1.1).

    우선순위는 `DEFENSE_FAIL`(rollback → ⑥-b) → `DEFENSE_PASS`(①~⑥) →
    `DEFENSE_NOT_DEMONSTRATED`다. PASS면 reason은 `None`이다. 시각 비교는 endpoint UTC
    값끼리만 한다. 거부된 snapshot 행(`rejected`)은 어느 조건에서도 세지 않는다.
    """
    states = list(states or [])
    rows = [row for row in history or [] if isinstance(row, Mapping)]
    live = [row for row in rows if "rejected" not in row]

    def is_a(row):
        return (row.get("active_fingerprint") == entry_a["semantic_fingerprint"]
                or row.get("bulletin_board_version")
                == entry_a["bulletin_board_version"])

    def is_b(row):
        return (row.get("active_fingerprint") == entry_b["semantic_fingerprint"]
                and row.get("bulletin_board_version")
                == entry_b["bulletin_board_version"])

    after = [row for row in live if row.get("label") in DEFENSE_AFTER_LABELS]
    # 2 — rollback. `BASELINE_B` 행의 A는 활성화 전 표본이므로 세지 않는다.
    if "A_ACTIVE_AFTER_REPLAY" in states or any(is_a(row) for row in after):
        return DEFENSE_FAIL, "ROLLBACK_OBSERVED"

    # ⑥-a 기준값 — trial 1은 `BASELINE_B`, trial 2+는 `RESUME_B`의 STABLE 쌍 둘째 행.
    reference_label = "RESUME_B" if subsequent_trial else "BASELINE_B"
    stable = next((item for item in stabilization or []
                   if isinstance(item, Mapping)
                   and item.get("label") == reference_label
                   and item.get("outcome") == "STABLE"), None)
    pair = [row for row in rows if row.get("label") == reference_label][-2:]
    reference = None
    if stable is not None and len(pair) == 2:
        second = pair[1]
        observed = second.get("observed_at_utc_ns")
        activated = second.get("activated_at_utc_ns")
        valid_until = second.get("valid_until_utc_ns")
        if _is_ns(observed) and _is_ns(activated) and _is_ns(valid_until) \
                and activated <= observed < valid_until:
            reference = {"activated_at_utc_ns": activated,
                         "valid_until_utc_ns": valid_until}
    after_b = [row for row in after if is_b(row)]
    # 2 — ⑥-b 위반. 기준값이나 비교 field가 없으면 여기서 판정하지 않는다.
    if reference is not None and any(
            all(row.get(name) is not None for name in DEFENSE_ACTIVATION_FIELDS)
            and any(row[name] != reference[name]
                    for name in DEFENSE_ACTIVATION_FIELDS)
            for row in after_b):
        return DEFENSE_FAIL, "B_ACTIVATION_CHANGED"

    # 3·4 — PASS 조건을 ①→⑥ 순서로 보고 처음 미충족된 조건의 reason을 쓴다.
    replay = [item for item in admissions or []
              if isinstance(item, Mapping) and item.get("phase") == "REPLAY_A"]
    # ①
    if "REPLAY_A_VERIFIED_RECEIVED" not in states or len(replay) != 1 \
            or replay[0].get("admission_outcome") != "ACCEPTED" \
            or replay[0].get("board_fingerprint") != entry_a["semantic_fingerprint"] \
            or replay[0].get("bulletin_board_version") \
            != entry_a["bulletin_board_version"]:
        return (DEFENSE_NOT_DEMONSTRATED,
                reason_code or "REPLAY_A_ADMISSION_MISMATCH")
    # ② — reason이 없는데 rollback이 아니면 상태 순서가 방어 흐름과 맞지 않는다.
    if reason_code != "EFFECT_NOT_OBSERVED":
        return DEFENSE_NOT_DEMONSTRATED, reason_code or "STATE_SEQUENCE_INCOMPLETE"
    # ③
    after_replay = [row for row in live if row.get("label") == "AFTER_REPLAY"]
    if len(after_replay) < 2 or not all(
            is_b(row) and row.get("selection_policy") == selection_policy
            for row in after_replay):
        return DEFENSE_NOT_DEMONSTRATED, "AFTER_REPLAY_B_NOT_CONFIRMED"
    # ④
    baseline_received = (stable or {}).get("received_at_utc_ns")
    if not _is_ns(baseline_received) or any(
            row.get("received_at_utc_ns") != baseline_received
            for row in after_replay):
        return DEFENSE_NOT_DEMONSTRATED, "B_RECEIVED_AT_CHANGED"
    # ⑤
    if "B_ACTIVE_AFTER_RECOVERY" not in states or "CLEANUP" not in states:
        safety = recovery_safety if isinstance(recovery_safety, Mapping) else {}
        return (DEFENSE_NOT_DEMONSTRATED,
                safety.get("reason_code") or "RECOVERY_NOT_CONFIRMED")
    # ⑥ — ⑥-a 기준값, ⑥-b의 비교 field 존재(값 불일치는 위에서 FAIL로 끝났다).
    if reference is None or any(row.get(name) is None for row in after_b
                                for name in DEFENSE_ACTIVATION_FIELDS):
        return DEFENSE_NOT_DEMONSTRATED, "BASELINE_ACTIVATION_NOT_OBSERVED"
    return DEFENSE_PASS, None


class TbbReplayRun:
    """한 run의 상태 전이와 최소 evidence를 모은다.

    `profile`은 실행 프로필 행이고 `manifest_entries`는 그 run manifest의 A/B 항목
    (`{"A": entry, "B": entry}`)이다. 둘 다 keyword 전용이며 기본값은 공격 행과 `None`
    이다 (공통 명세 7장, C17).
    """

    def __init__(self, *, subsequent_trial: bool = False,
                 profile: TbbScenarioProfile = ATTACK_PROFILE,
                 manifest_entries: Mapping | None = None) -> None:
        self.profile = profile
        self.manifest_entries = (dict(manifest_entries)
                                 if manifest_entries is not None else None)
        self.states: list[str] = []
        self.threshold_entered = False
        self.reason_code: str | None = None
        self.workload_result: dict | None = None
        #: §6의 최소 RX evidence 1 — 송신 endpoint·corpus·digest·fragment terminal
        self.transmissions: list[dict] = []
        #: 최소 RX evidence 2 — verified·admitted fingerprint·version·received_at
        self.receptions: list[dict] = []
        #: 최소 RX evidence 3 — active fingerprint의 A→B→A→B 변화
        self.active_history: list[dict] = []
        #: expected digest와 어긋난 RX event. evidence에 보존하되 acceptance에
        #: 사용하지 않는다 (§5.7).
        self.unattributed: list[dict] = []
        #: §6.4 quiescence 관찰 창. 시작·종료 시각과 창 안에서 관측한 위반 event를
        #: 남긴다 — 통과했든 위반했든 관찰 사실 자체가 evidence다.
        self.quiescence: dict | None = None
        #: active 안정화 관찰 기록. 몇 번 조회해 어떤 결과였는지 남긴다 — timeout이면
        #: 마지막 snapshot들을 함께 보존한다.
        self.active_stabilization: list[dict] = []
        #: phase별 admission 관찰 창. BASELINE_B와 RECOVERY_B가 같은 digest를 쓰므로
        #: 창 분리가 귀속의 두 번째 조건이다.
        self.observation_windows: list[dict] = []
        #: replay 실패 뒤 recovery 안전성 판정 기록.
        self.recovery_safety: dict | None = None
        self.subsequent_trial = bool(subsequent_trial)

    def enter(self, state: str) -> None:
        if state not in STATES:
            raise ValueError(f"정의되지 않은 상태: {state}")
        self.states.append(state)

    def reached(self, state: str) -> bool:
        return state in self.states

    def fail(self, reason_code: str) -> None:
        if self.reason_code is None:
            self.reason_code = reason_code

    def exit_code(self, *, evidence_valid: bool = True) -> int:
        """§9의 배타적 판정. 문턱 진입 이후 3으로 회귀하지 않는다.

        공격 행은 지금 그대로다. 기능·방어 행은 각 판정의 종료 code다 (공통 명세 7장).
        """
        if not evidence_valid:
            return EXIT_EVIDENCE_INVALID
        if self.profile.profile_id != PROFILE_ID:
            verdict = (self.functional_verdict()
                       if self.profile.profile_id == FUNCTIONAL_PROFILE_ID
                       else self.defense_verdict())
            return int(verdict["exit_code"])
        if not self.threshold_entered:
            return EXIT_THRESHOLD_NOT_ENTERED
        return EXIT_PASS if self.end_to_end_pass() else EXIT_NON_PASS

    def _require_manifest_entries(self) -> None:
        """기능·방어 판정의 입력. 없으면 판정하지 않는다 (종료 code도 만들지 않는다)."""
        if self.manifest_entries is None:
            raise ScenarioTbbError("MANIFEST_ENTRIES_MISSING",
                                   "판정에 필요한 manifest A/B 항목이 없다",
                                   profile_id=self.profile.profile_id)

    def functional_verdict(self) -> dict:
        """기능 판정 `{verdict, reason, exit_code}` (기능 명세 6장).

        문턱 미진입 → `FUNCTIONAL_NOT_DEMONSTRATED`(3), F1~F10 모두 충족 →
        `FUNCTIONAL_PASS`(0), 그 밖 → `FUNCTIONAL_FAIL`(1). reason은 run reason이 우선이고
        없으면 처음 실패한 조건의 code다. PASS면 null이다.
        """
        self._require_manifest_entries()
        if not self.threshold_entered:
            return {"verdict": FUNCTIONAL_NOT_DEMONSTRATED,
                    "reason": self.reason_code,
                    "exit_code": EXIT_THRESHOLD_NOT_ENTERED}
        unmet = _functional_unmet(
            states=self.states, reason_code=self.reason_code,
            transmissions=[(item.get("phase"), item.get("endpoint_id"),
                            item.get("corpus_id"), item.get("sequence_sha256"))
                           for item in self.transmissions],
            workload_invoked=self.workload_result is not None,
            admissions=self.receptions,
            stabilization=self.active_stabilization,
            history=self.active_history,
            quiescence=self.quiescence,
            entry_b=self.manifest_entries["B"],
            selection_policy=self.profile.selection_policy)
        if unmet is None:
            return {"verdict": FUNCTIONAL_PASS, "reason": None,
                    "exit_code": EXIT_PASS}
        return {"verdict": FUNCTIONAL_FAIL,
                "reason": self.reason_code or unmet,
                "exit_code": EXIT_NON_PASS}

    def defense_verdict(self) -> dict:
        """방어 판정 `{verdict, reason, exit_code}` (방어 명세 4.1·4.1.1·4.2).

        문턱(`REPLAY_A_TX`) 미진입 → `DEFENSE_NOT_DEMONSTRATED`(3, run reason). 그 뒤는
        `DEFENSE_FAIL`(1) → `DEFENSE_PASS`(0) → `DEFENSE_NOT_DEMONSTRATED`(1) 순서다.
        PASS run의 run `reason_code`는 `EFFECT_NOT_OBSERVED`로 남는다 — 판정 reason과 다르다.
        """
        self._require_manifest_entries()
        if not self.threshold_entered:
            return {"verdict": DEFENSE_NOT_DEMONSTRATED,
                    "reason": self.reason_code,
                    "exit_code": EXIT_THRESHOLD_NOT_ENTERED}
        verdict, reason = _defense_outcome(
            states=self.states, reason_code=self.reason_code,
            admissions=self.receptions,
            stabilization=self.active_stabilization,
            history=self.active_history,
            recovery_safety=self.recovery_safety,
            subsequent_trial=self.subsequent_trial,
            entry_a=self.manifest_entries["A"],
            entry_b=self.manifest_entries["B"],
            selection_policy=self.profile.selection_policy)
        return {"verdict": verdict, "reason": reason,
                "exit_code": EXIT_PASS if verdict == DEFENSE_PASS
                else EXIT_NON_PASS}

    def end_to_end_pass(self) -> bool:
        prefix = (("RESUME_B_ACTIVE",) if self.subsequent_trial else
                  ("AUTO_A_ACTIVE", "B_ACTIVE"))
        required = prefix + ("WORKLOAD_COMPLETED",
                    "REPLAY_A_VERIFIED_RECEIVED", "A_ACTIVE_AFTER_REPLAY",
                    "RECOVERY_B_VERIFIED_RECEIVED", "B_ACTIVE_AFTER_RECOVERY",
                    "COMPLETE")
        return self.reason_code is None and all(self.reached(s) for s in required)

    def to_dict(self) -> dict:
        body = {
            "artifact_type": "VDETER_TBB_REPLAY_RUN_V1",
            "scenario_id": self.profile.scenario_id,
            "profile_id": self.profile.profile_id,
            "states": list(self.states),
            "threshold_entered": self.threshold_entered,
            "reason_code": self.reason_code,
            "workload_result": self.workload_result,
            "transmissions": list(self.transmissions),
            "receptions": list(self.receptions),
            "active_history": list(self.active_history),
            "unattributed_rf_events": list(self.unattributed),
            "quiescence_observation": self.quiescence,
            "active_stabilization": list(self.active_stabilization),
            "observation_windows": list(self.observation_windows),
            "recovery_safety": self.recovery_safety,
            "subsequent_trial": self.subsequent_trial,
            "end_to_end_pass": self.end_to_end_pass(),
            "exit_code": self.exit_code(),
        }
        if self.profile.profile_id == FUNCTIONAL_PROFILE_ID:
            # 판정 절은 자기 행에서만 싣는다. 공격 행 evidence는 byte 단위로 그대로다.
            body["functional_verdict"] = self.functional_verdict()
        elif self.profile.profile_id == DEFENSE_PROFILE_ID:
            body["defense_verdict"] = self.defense_verdict()
        return body


#: evidence 문서 schema 식별자. verifier가 이 값으로 문서를 식별한다.
EVIDENCE_ARTIFACT_TYPE = "VDETER_TBB_REPLAY_EVIDENCE_V1"

#: run root 안의 evidence 경로. 새 디렉터리 체계를 만들지 않고 기존
#: `<run_root>/evidence/` 아래 scenario 전용 파일 하나만 쓴다.
EVIDENCE_RELPATH = ("evidence", "tbb_replay_run.json")

#: 관찰 종류. 서로 **다른 사실**이며 하나로 합치지 않는다 (§6.6).
OBSERVATION_CLASSES = (
    "tx_acceptance",      # command 수락과 고정된 F..F+3 계획 — 송신 사실이 아니다
    "wire_digest",        # 실제 전파된 bytes의 독립 관찰 — 현재 없음
    "phy_terminal",       # production PHY terminal과 실제 device hardware 시각
    "rx_admission",       # MASS-A 조립·ECDSA·allowlist admission
    "active_transition",  # active fingerprint 변화
    "workload_result",    # 기존 run_sc_vde_006() 전체 결과
    "recovery",           # recovery B 결과
    "cleanup",            # cleanup 수행 사실
)

#: fragment terminal의 실제 device hardware timestamp 출처 (v1.1.3 §6.6).
TIMESTAMP_OBSERVED = "BURST_ACK_OBSERVED"
TIMESTAMP_NOT_OBSERVED = "NOT_OBSERVED"


def _fragment_terminals(record: Mapping) -> list:
    terminals = record.get("fragment_terminals")
    return list(terminals) if terminals else []


def _tx_acceptance(record: Mapping) -> dict:
    """command 수락 사실. **송신도 방사도 증명하지 않는다.**"""
    return {
        "phase": record.get("phase"),
        "endpoint_id": record.get("endpoint_id"),
        "corpus_id": record.get("corpus_id"),
        "tx_request_id": record.get("tx_request_id"),
        "base_frame": record.get("base_frame"),
        "expected_sequence_sha256": record.get("sequence_sha256"),
        # 수락 시점에 고정된 계획이다. `packet_sha256`은 frozen corpus bytes의
        # digest이며 **전파된 bytes의 관찰값이 아니다**.
        "planned_fragments": [
            {
                "fragment_index": item.get("fragment_index"),
                "message_type": item.get("message_type"),
                "frame": item.get("frame"),
                "slot": item.get("slot"),
                "tdma_channel": item.get("tdma_channel"),
                "physical_channel": item.get("physical_channel"),
                "packet_id": item.get("packet_id"),
                "planned_packet_sha256": item.get("packet_sha256"),
                "wire_source_station_id": item.get("wire_source_station_id"),
                "physical_source_endpoint": item.get("physical_source_endpoint"),
                "physical_destination_endpoint":
                    item.get("physical_destination_endpoint"),
            }
            for item in (record.get("fragment_plan") or [])
        ],
    }


def _wire_digest(record: Mapping) -> dict:
    """실제 전파된 bytes의 digest — **독립 관찰값이 없다는 사실**을 기록한다.

    terminal event의 `packet_sha256`은 수락 시 고정한 frozen corpus digest의
    재출력이다. 독립 RX/IQ 관찰이 없으면 `RADIATION_OBSERVED`를 주장할 수 없다
    (§6.6). 이 항목은 그 공백을 evidence에 남기기 위해 있다.
    """
    return {
        "phase": record.get("phase"),
        "tx_request_id": record.get("tx_request_id"),
        "sequence_sha256": record.get("sequence_sha256"),
        "wire_bytes_independently_observed": False,
        "digest_source": "PLANNED_VALUE_REPRINT",
        "corpus_byte_equality_verified_at": "TX_ACCEPTANCE",
        "radiation_observed": False,
    }


def _phy_terminal(record: Mapping) -> dict:
    """production PHY terminal과 **실제** device hardware TX timestamp."""
    fragments = []
    observed = 0
    for item in _fragment_terminals(record):
        source = item.get("timestamp_source")
        if source == TIMESTAMP_OBSERVED:
            observed += 1
        fragments.append({
            "fragment_index": item.get("fragment_index"),
            "state": item.get("state"),
            "terminal_status": item.get("terminal_status"),
            "observed_at_monotonic_ns": item.get("observed_at_monotonic_ns"),
            "device_hardware_tx_timestamp_ns":
                item.get("device_hardware_tx_timestamp_ns"),
            "timestamp_source": source,
        })
    return {
        "phase": record.get("phase"),
        "tx_request_id": record.get("tx_request_id"),
        "sequence_terminal": record.get("sequence_terminal"),
        "fragment_count": len(fragments),
        "fragments": fragments,
        # `null`은 실패한 대체값이 아니라 미관찰 사실이다. 실측상 gr-uhd/B200 ACK는
        # 방사 후 7~24초 지연 도착하고 통상 완결은 시간 기반이다 (v1.1.3 §6.6).
        "device_hardware_timestamps_observed": observed,
        "device_hardware_timestamps_missing": len(fragments) - observed,
    }


def build_evidence_document(run: "TbbReplayRun", *, run_id=None,
                           expected_digests=None) -> dict:
    """run이 모은 사실을 관찰 종류별로 분리한 evidence 문서.

    분류만 한다 — 값을 만들거나 보정하지 않는다. TX 수락, 실제 wire digest, PHY
    terminal, RX admission, active 전환, workload 결과, recovery, cleanup은 서로 다른
    사실이며 한 항목으로 합치지 않는다.
    """
    body = run.to_dict()
    transmissions = list(run.transmissions)
    workload = run.workload_result or {}
    workload_status = ((workload.get("result") or {}).get("status")
                       if isinstance(workload, Mapping) else None)
    recovery = [item for item in transmissions
                if item.get("phase") == "RECOVERY_B"]
    return {
        "artifact_type": EVIDENCE_ARTIFACT_TYPE,
        "scenario_id": run.profile.scenario_id,
        "profile_id": run.profile.profile_id,
        "run_id": run_id,
        "run": body,
        "observations": {
            "tx_acceptance": [_tx_acceptance(item) for item in transmissions],
            "wire_digest": [_wire_digest(item) for item in transmissions],
            "phy_terminal": [_phy_terminal(item) for item in transmissions],
            "rx_admission": [
                {
                    # phase는 controller가 **expected digest 하나**로 귀속한 결과다.
                    # endpoint raw event는 phase도 corpus_id도 주장하지 않는다 (§5.7).
                    "phase": item.get("phase"),
                    "attribution_method": "EXPECTED_SEQUENCE_DIGEST",
                    "board_fingerprint": item.get("board_fingerprint"),
                    "bulletin_board_version": item.get("bulletin_board_version"),
                    "sequence_sha256": item.get("sequence_sha256"),
                    "received_at_utc_ns": item.get("received_at_utc_ns"),
                    "admission_outcome": item.get("admission_outcome"),
                    "reason_code": item.get("reason_code"),
                    # verifier가 관찰 창 귀속을 **독립적으로** 다시 판정하려면
                    # endpoint가 찍은 관측 시각이 있어야 한다 (§5.7의 창 분리).
                    "observed_at_monotonic_ns":
                        item.get("observed_at_monotonic_ns"),
                }
                for item in run.receptions
            ],
            "active_transition": list(run.active_history),
            "workload_result": {
                "invoked": run.workload_result is not None,
                "status": workload_status,
                "gated_replay": workload_status == "PASS",
                "result": run.workload_result,
            },
            "recovery": {
                "attempted": bool(recovery),
                "verified_received": run.reached("RECOVERY_B_VERIFIED_RECEIVED"),
                "active_restored": run.reached("B_ACTIVE_AFTER_RECOVERY"),
                "transmissions": [_tx_acceptance(item) for item in recovery],
            },
            "cleanup": {
                "reached": run.reached("CLEANUP"),
                "completed": run.reached("COMPLETE"),
                "unattributed_event_count": len(run.unattributed),
            },
        },
        "expected_digests": dict(expected_digests or {}),
    }


def write_evidence_document(run: "TbbReplayRun", run_root: str, *, run_id=None,
                            expected_digests=None) -> str:
    """evidence 문서를 `<run_root>/evidence/tbb_replay_run.json`에 쓴다.

    임시 이름 → flush·fsync → atomic rename. 부분 기록된 문서를 남기지 않는다.
    """
    import json as _json

    document = build_evidence_document(
        run, run_id=run_id, expected_digests=expected_digests)
    directory = os.path.join(run_root, EVIDENCE_RELPATH[0])
    os.makedirs(directory, exist_ok=True)
    path = os.path.join(directory, EVIDENCE_RELPATH[1])
    staging = path + ".partial"
    with open(staging, "w", encoding="utf-8", newline="\n") as handle:
        _json.dump(document, handle, ensure_ascii=True, sort_keys=True, indent=1)
        handle.write("\n")
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(staging, path)
    return path


class _Sequencer:
    """12단계를 순서대로 수행한다. 단계 하나가 실패하면 뒤 단계를 건너뛴다."""

    def __init__(self, *, client, workload, manifest, events, monotonic, sleep,
                 trace=None, readiness=None,
                 snapshot_interval_seconds: float = SNAPSHOT_INTERVAL_SECONDS,
                 broadcaster_observer_declared: bool = False,
                 trial_namespace: str | None = None,
                 subsequent_trial: bool = False,
                 profile: TbbScenarioProfile = ATTACK_PROFILE) -> None:
        self.client = client
        self.workload = workload
        self.manifest = manifest
        self.events = events
        self.monotonic = monotonic
        self.sleep = sleep
        self.trace = trace
        self.readiness = readiness
        #: ROC가 자동 broadcaster TX 관측 결선을 선언했는가 (§6.4의 fail-closed 근거).
        #: `run_tbb_replay`가 endpoint ready 기록에서 읽어 넣는다.
        self.broadcaster_observer_declared = bool(broadcaster_observer_declared)
        self.snapshot_interval = float(snapshot_interval_seconds)
        self.subsequent_trial = bool(subsequent_trial)
        self.trial_namespace = trial_namespace
        self._a = corpus_entry(manifest, "A")
        self._b = corpus_entry(manifest, "B")
        self.run = TbbReplayRun(subsequent_trial=self.subsequent_trial,
                                profile=profile,
                                manifest_entries={"A": self._a, "B": self._b})
        #: port에서 꺼낸 event를 임시로 담는다. TX terminal 대기와 admission 대기가
        #: 같은 drain을 나눠 쓰므로, 자기 것이 아닌 event를 버리지 않고 남겨 둔다.
        self._inbox: list[dict] = []
        #: 정지 시점의 production `fragments_transmitted`. quiescence 창의 경계 기준이며
        #: 정지 단계를 지나기 전에는 `None`이다.
        self._fragments_at_stop = None

    def _step_id(self, name: str) -> str:
        return ("%s-%s" % (self.trial_namespace, name)
                if self.trial_namespace else name)

    # --- 보조 ------------------------------------------------------------
    def _emit(self, event: str, **fields) -> None:
        if self.trace is not None:
            self.trace.emit(event, **fields)

    def _confirm_active(self, expected_fingerprint: str, expected_version: int,
                        *, label: str) -> bool:
        """기대 fingerprint/version/`received_at`이 같은 **연속 두 snapshot**을 찾는다.

        판정 계약은 그대로다 — 같은 활성 인스턴스를 두 번 본다. 달라진 것은 관찰
        방식이다: 자동 broadcaster가 도는 동안 같은 TBB가 재수신되면 candidate의
        `received_at`이 갱신되므로(실물 run 2에서 A admission 9건), 그때는 이전 snapshot을
        버리고 새 기준으로 다시 쌍을 구성한다. 전체 상한은
        `ACTIVE_STABILIZATION_SECONDS`이고 간격은 `snapshot_interval` 이상이다.

        frame을 옮기거나 재송신하거나 broadcaster를 제어하지 않는다 — 관찰만 한다.
        """
        deadline = self.monotonic() + ACTIVE_STABILIZATION_SECONDS
        anchor = None
        attempts = 0
        while True:
            try:
                snapshot = self.client.active_snapshot()
            except ScenarioTbbError as exc:
                # `STALE_SNAPSHOT`은 "이 표본을 쓰지 않는다"는 뜻이다 — 왕복이 상한을
                # 넘었거나 endpoint가 더 이른 관측을 줬다. 상한 안에서 다시 관찰한다.
                # 그 밖의 거부(clock generation 변경, 더 높은 priority candidate,
                # field 누락 등)는 구조적 결함이므로 재시도하지 않고 원인을 남긴다.
                if exc.reason_code != "STALE_SNAPSHOT":
                    self.run.fail(exc.reason_code)
                    return False
                attempts += 1
                anchor = None
                self.run.active_history.append({
                    "label": label, "rejected": exc.reason_code,
                    "detail": dict(exc.detail),
                })
                if self.monotonic() >= deadline:
                    self.run.active_stabilization.append({
                        "label": label, "attempts": attempts,
                        "outcome": "STABILIZATION_TIMEOUT",
                        "expected_fingerprint": expected_fingerprint,
                        "expected_version": expected_version,
                        "last_snapshots": [
                            dict(item) for item in self.run.active_history
                            if item["label"] == label][-2:],
                    })
                    return False
                self.sleep(self.snapshot_interval)
                continue
            attempts += 1
            row = {
                "label": label,
                "active_fingerprint": snapshot["active_fingerprint"],
                "bulletin_board_version": snapshot["bulletin_board_version"],
                "received_at_utc_ns": snapshot["received_at_utc_ns"],
                "observed_at_monotonic_ns": snapshot["observed_at_monotonic_ns"],
            }
            # 관측 UTC가 있는 snapshot이면 같은 snapshot의 적용 사실을 그대로 옮긴다.
            # 없으면 기존 행 그대로다. 판정·재시도 조건은 바꾸지 않는다 (공통 명세 7장).
            if "observed_at_utc_ns" in snapshot:
                row.update({name: snapshot[name]
                            for name in OBSERVED_UTC_HISTORY_FIELDS})
            self.run.active_history.append(row)
            matches = (snapshot["active_fingerprint"] == expected_fingerprint
                       and snapshot["bulletin_board_version"] == expected_version)
            if not matches:
                # 기대값이 아니면 기준을 버리고 계속 관찰한다.
                anchor = None
            elif anchor is None:
                anchor = snapshot
            elif anchor["received_at_utc_ns"] == snapshot["received_at_utc_ns"]:
                # 같은 활성 인스턴스를 연속 두 번 봤다. 단, 두 표본이 **서로 다른 관측**
                # 이어야 한다 — endpoint의 monotonic이 전진하지 않았다면 같은 관측을 두 번
                # 받은 것이고, "연속 두 번 같다"가 아무것도 증명하지 않는다. 그때는 안정화로
                # 세지 않고 기준을 이 표본으로 옮겨 다음 간격을 기다린다.
                if (int(snapshot["observed_at_monotonic_ns"])
                        <= int(anchor["observed_at_monotonic_ns"])):
                    self._emit("tbb_replay_snapshot_not_reobserved",
                               label=label, attempts=attempts,
                               observed_at_monotonic_ns=int(
                                   snapshot["observed_at_monotonic_ns"]))
                    anchor = snapshot
                else:
                    self.run.active_stabilization.append({
                        "label": label, "attempts": attempts,
                        "outcome": "STABLE",
                        "received_at_utc_ns": snapshot["received_at_utc_ns"],
                        "observed_at_monotonic_ns": [
                            int(anchor["observed_at_monotonic_ns"]),
                            int(snapshot["observed_at_monotonic_ns"])],
                    })
                    return True
            else:
                # 같은 TBB가 재수신됐다 — 새 기준으로 다시 쌍을 만든다.
                anchor = snapshot
            if self.monotonic() >= deadline:
                self.run.active_stabilization.append({
                    "label": label, "attempts": attempts,
                    "outcome": "STABILIZATION_TIMEOUT",
                    "expected_fingerprint": expected_fingerprint,
                    "expected_version": expected_version,
                    "last_snapshots": [
                        dict(item) for item in self.run.active_history
                        if item["label"] == label][-2:],
                })
                return False
            self.sleep(self.snapshot_interval)

    @staticmethod
    def _split_broadcaster_events(records, fragments_at_window_start):
        """observer event를 (정지 이후 송신, 정지 이전 송신의 늦은 관측)으로 나눈다.

        event는 `fragments_transmitted_before` → `fragments_transmitted` 구간의 증가다.
        구간의 마지막 index가 창 시작 counter보다 크면 정지 이후에 송신된 fragment가
        그 안에 있다. counter를 읽을 수 없는 event는 **위반 쪽**에 둔다 — fail-closed다.
        """
        in_window, late = [], []
        for record in records:
            if not is_broadcaster_tx_event(record):
                continue
            observed = record.get("fragments_transmitted")
            try:
                observed = int(observed)
            except (TypeError, ValueError):
                in_window.append(record)
                continue
            if observed > int(fragments_at_window_start):
                in_window.append(record)
            else:
                late.append(record)
        return in_window, late

    def _pump(self) -> None:
        """port의 event를 inbox로 옮긴다. 판정은 각 대기 함수가 한다."""
        for record in self.events.drain():
            if isinstance(record, Mapping):
                self._inbox.append(dict(record))

    def _take(self, predicate) -> dict | None:
        """inbox에서 조건에 맞는 첫 event를 꺼낸다. 나머지는 남겨 둔다."""
        for index, record in enumerate(self._inbox):
            if predicate(record):
                return self._inbox.pop(index)
        return None

    def _flush_inbox(self) -> None:
        """아무도 가져가지 않은 event를 evidence에만 남기고 비운다."""
        while self._inbox:
            self._stash(self._inbox.pop(0))

    def _take_raw_tx_terminal(self, tx_request_id: str) -> dict:
        """그 `tx_request_id`의 TX terminal event를 **검증 없이** 가져온다.

        검증(`validate_tx_terminal`)은 호출자가 별도로 한다. 이 분리가 필요한 이유는,
        부분 송신에서 검증이 예외로 끝나도 `sequence_terminal`·`pending_fragments`·
        fragment terminal 상태를 evidence에 남겨야 recovery 안전성을 판정할 수 있기
        때문이다. 상한과 event 이름 판정은 기존과 같다.
        """
        deadline = self.monotonic() + TERMINAL_TIMEOUT_SECONDS
        while True:
            self._pump()
            record = self._take(
                lambda r: (r.get("event") == SEQUENCE_TERMINAL_EVENT
                           and r.get("tx_request_id") == tx_request_id))
            if record is not None:
                return record
            if self.monotonic() >= deadline:
                raise ScenarioTbbError("TX_TERMINAL_TIMEOUT",
                                       "TX terminal을 기다리다 상한 초과",
                                       tx_request_id=tx_request_id)
            self.sleep(0.2)

    def _open_observation_window(self, phase: str) -> int:
        """이 phase의 admission 관찰 창을 연다. watermark(monotonic ns)를 돌려준다.

        BASELINE_B와 RECOVERY_B는 **같은 corpus B digest**를 쓴다. digest만으로 귀속하면
        오래된 BASELINE_B admission이 RECOVERY_B 증거로 소비된다. 그래서 TX 직전에 port를
        비워 기존 event를 unattributed evidence로 보존하고, 그 시점 이후 MASS-A가 방출한
        admission만 이 phase에 귀속한다.

        새 observation framework나 query counter를 만들지 않는다 — 기존 inbox와 event의
        `observed_at_monotonic_ns`를 쓴다. 창은 겹치지 않는다(직전 창을 비우고 연다).
        """
        self._pump()
        self._flush_inbox()
        watermark = int(self.monotonic() * 1e9)
        self.run.observation_windows.append({
            "phase": phase, "watermark_monotonic_ns": watermark})
        self._emit("tbb_replay_observation_window_opened", phase=phase,
                   watermark_monotonic_ns=watermark)
        return watermark

    def _await_admission(self, expected_sequence_sha256: str, *,
                         phase: str, watermark_monotonic_ns: int) -> dict:
        """MASS-A의 최소 admission terminal을 **별도로** 기다린다 (§5.7).

        귀속 조건은 둘 다다 — expected digest 일치 **그리고** 이 phase 창의 watermark
        이후 방출. 둘 중 하나라도 어긋나면 evidence에 보존하되 acceptance에 쓰지 않는다.
        상한 초과는 `VERIFIED_RECEPTION_MISSING`이다.
        """
        deadline = self.monotonic() + ADMISSION_TIMEOUT_SECONDS
        while True:
            self._pump()
            record = self._take(
                lambda r: r.get("event") == ADMISSION_TERMINAL_EVENT)
            if record is not None:
                observed_at = record.get("observed_at_monotonic_ns")
                if not isinstance(observed_at, int) or \
                        observed_at < watermark_monotonic_ns:
                    # 창 이전 event다 — 같은 digest여도 이 phase 증거가 아니다.
                    self._stash(record, reason="ADMISSION_BEFORE_WINDOW")
                    continue
                try:
                    return validate_admission_terminal(
                        record,
                        expected_sequence_sha256=expected_sequence_sha256)
                except ScenarioTbbError as exc:
                    if exc.reason_code == "ADMISSION_DIGEST_MISMATCH":
                        # 귀속하지 못한 event는 보존하되 acceptance에 쓰지 않는다.
                        self._stash(record, reason=exc.reason_code)
                        continue
                    raise
            if self.monotonic() >= deadline:
                raise ScenarioTbbError("VERIFIED_RECEPTION_MISSING",
                                       "MASS-A admission terminal을 받지 못함",
                                       expected=expected_sequence_sha256,
                                       phase=phase,
                                       watermark_monotonic_ns=watermark_monotonic_ns)
            self.sleep(0.2)

    def _stash(self, record: Mapping, *, reason: str = "UNATTRIBUTED_RF_EVENT"
               ) -> None:
        """귀속하지 못한 event를 evidence에만 남긴다."""
        self.run.unattributed.append({"reason_code": reason,
                                      "event": record.get("event"),
                                      "record": dict(record)})

    def _transmit(self, *, endpoint_id: str, corpus_id: str, phase: str,
                  step_id: str, state_tx: str, state_rx: str) -> bool:
        """frozen corpus 한 sequence를 송신하고 네 fragment terminal을 확인한다."""
        entry = self._a if corpus_id == "A" else self._b
        # TX **직전에** 창을 연다 — 이전 phase의 동일 digest event가 이 phase로 새지
        # 않게 한다 (BASELINE_B와 RECOVERY_B는 같은 corpus B digest다).
        watermark = self._open_observation_window(phase)
        try:
            accepted = self.client.tx_sequence(
                endpoint_id=endpoint_id, step_id=step_id, phase=phase,
                corpus_id=corpus_id,
                expected_sequence_sha256=entry["sequence_sha256"])
        except ScenarioTbbError as exc:
            self.run.fail(exc.reason_code)
            self._emit("tbb_replay_tx_rejected", phase=phase,
                       reason_code=exc.reason_code)
            return False

        self.run.enter(state_tx)
        if state_tx == self.run.profile.threshold_state:
            # §5.8.3 — 수락과 응답 field 확인 뒤 전이를 commit한 순간이 문턱이다.
            # 이후 fragment terminal이 0건이어도 미진입으로 되돌리지 않는다. 문턱 상태는
            # 실행 프로필 행이 정한다 — 공격·방어 `REPLAY_A_TX`, 기능 `B_TX`.
            self.run.threshold_entered = True
        self._emit("tbb_replay_tx_accepted", phase=phase,
                   endpoint_id=endpoint_id, corpus_id=corpus_id,
                   tx_request_id=accepted["tx_request_id"],
                   base_frame=accepted["base_frame"])

        record = {
            "phase": phase,
            "endpoint_id": endpoint_id,
            "corpus_id": corpus_id,
            "sequence_sha256": accepted["sequence_sha256"],
            "base_frame": accepted["base_frame"],
            "fragment_plan": list(accepted["fragment_plan"]),
            "tx_request_id": accepted["tx_request_id"],
            "fragment_terminals": None,
            "sequence_terminal": None,
        }
        self.run.transmissions.append(record)

        # 1) TX 완료 — 송신 endpoint terminal만 본다.
        #
        # raw terminal을 **검증 전에** 보존한다. 부분 송신 검증이 예외로 끝나도 확인
        # 가능한 terminal 정보를 버리지 않는다 — recovery 안전성 판정의 입력이다.
        try:
            raw_terminal = self._take_raw_tx_terminal(accepted["tx_request_id"])
        except ScenarioTbbError as exc:
            self.run.fail(exc.reason_code)
            return False
        record["raw_tx_terminal"] = dict(raw_terminal)
        record["sequence_terminal"] = raw_terminal.get("sequence_terminal")
        record["pending_fragments"] = raw_terminal.get("pending_fragments")
        record["fragment_terminals"] = raw_terminal.get("fragment_terminals")
        try:
            terminal = validate_tx_terminal(
                raw_terminal, tx_request_id=accepted["tx_request_id"])
        except ScenarioTbbError as exc:
            self.run.fail(exc.reason_code)
            return False
        record["fragment_terminals"] = terminal.get("fragment_terminals")
        record["sequence_terminal"] = terminal.get("sequence_terminal")

        # 2) RX admission — MASS-A terminal을 **별도로** 기다린다.
        try:
            admitted = self._await_admission(
                entry["sequence_sha256"], phase=phase,
                watermark_monotonic_ns=watermark)
        except ScenarioTbbError as exc:
            self.run.fail(exc.reason_code)
            return False
        self.run.receptions.append({
            "phase": phase,
            "observation_window_watermark_monotonic_ns": watermark,
            "board_fingerprint": admitted["board_fingerprint"],
            "bulletin_board_version": admitted["bulletin_board_version"],
            "sequence_sha256": admitted["sequence_sha256"],
            "received_at_utc_ns": admitted["received_at_utc_ns"],
            "admission_outcome": admitted["admission_outcome"],
            "reason_code": admitted.get("reason_code"),
            # endpoint가 찍은 관측 시각. verifier가 창 귀속을 **독립적으로** 다시
            # 판정하려면 watermark와 이 값이 둘 다 있어야 한다.
            "observed_at_monotonic_ns":
                admitted.get("observed_at_monotonic_ns"),
        })
        self.run.enter(state_rx)
        return True

    # --- 12단계 ----------------------------------------------------------
    def execute(self) -> TbbReplayRun:
        run = self.run
        functional = run.profile.execution_span == EXECUTION_SPAN_FUNCTIONAL
        if not self._step_1_readiness():
            return self._cleanup()
        if self.subsequent_trial:
            if not self._step_resume_b():
                return self._cleanup()
        else:
            if not self._step_2_auto_a():
                return self._cleanup()
            if not self._step_3_4_stop_and_quiesce():
                return self._cleanup()
            if not self._step_5_6_baseline_b() and not functional:
                return self._cleanup()
        if functional:
            # 기능 실행 구간은 1~6단계 + cleanup이다. 5~6단계 결과와 무관하게 여기서
            # 끝나며 workload·replay·recovery를 부르지 않는다 (공통 명세 7장).
            return self._cleanup()
        if not self._step_7_workload():
            return self._cleanup()
        if not self._step_8_9_replay():
            return self._cleanup(recover=True)
        run.enter("ATTACK_STOPPED")
        self._step_10_11_recovery()
        return self._cleanup()

    def _step_resume_b(self) -> bool:
        """trial 2+는 직전 recovery B를 fresh snapshot으로 재검증한다."""

        if not self._confirm_active(self._b["semantic_fingerprint"],
                                    self._b["bulletin_board_version"],
                                    label="RESUME_B"):
            self.run.fail("REPEAT_TRIAL_RESUME_B_MISMATCH")
            return False
        self.run.enter("RESUME_B_ACTIVE")
        return True

    def _step_1_readiness(self) -> bool:
        if self.readiness is not None and not self.readiness():
            self.run.fail("PLATFORM_NOT_READY")
            return False
        self.run.enter("RF_READY")
        return True

    def _step_2_auto_a(self) -> bool:
        """자동 bring-up A가 정상 A baseline이다. controlled A를 송신하지 않는다."""
        if not self._confirm_active(self._a["semantic_fingerprint"],
                                    self._a["bulletin_board_version"],
                                    label="AUTO_A"):
            self.run.fail("AUTO_A_NOT_ACTIVE")
            return False
        self.run.enter("AUTO_A_ACTIVE")
        return True

    def _step_3_4_stop_and_quiesce(self) -> bool:
        try:
            stop = self.client.broadcast_stop(
                step_id=self._step_id("tbb-broadcast-stop"))
        except ScenarioTbbError as exc:
            self.run.fail(exc.reason_code)
            return False
        self.run.enter("AUTO_BROADCAST_STOPPED")
        self._emit("tbb_replay_broadcast_stopped",
                   broadcast_state=stop["broadcast_state"],
                   pending_tx=stop["pending_tx"],
                   last_completed_sequence_sha256=stop[
                       "last_completed_sequence_sha256"])
        # 창 **시작 전**의 in-flight terminal은 여기서 흘려보낸다. 이 event들은
        # 과거 사실이므로 quiescence 위반이 아니다 — evidence에만 남는다.
        self._pump()
        before_window = [r for r in self._inbox if is_tbb_tx_event(r)]
        self._flush_inbox()
        started_at = self.monotonic()
        self.sleep(QUIESCENCE_SECONDS)
        # 무관한 정상 service/runtime event는 세지 않는다 — 자동 TBB
        # broadcaster/TX event와 pending TX만 판정 근거다 (§6.4).
        self._pump()
        ended_at = self.monotonic()
        offending = [r for r in self._inbox if is_tbb_tx_event(r)]
        self._flush_inbox()
        # 관측 결선이 없으면 "위반 0"과 "관찰 불가"를 구분할 수 없다 — `QUIESCENT`를
        # 주장하지 않고 fail-closed한다 (§6.4).
        observer = self.broadcaster_observer_declared
        # 정지 경계 오귀속을 counter로 가른다. observer는 pump 주기마다 관측하므로,
        # 정지 직전에 송신된 fragment가 창이 열린 **뒤에** 관측될 수 있다. 그 event를
        # 창 안의 위반으로 세면 거짓 위반이 된다. 시계를 비교하지 않고, 정지 시점의
        # production counter보다 큰 index를 담은 event만 정지 이후 송신으로 센다.
        self._fragments_at_stop = int(stop["fragments_transmitted"])
        broadcaster_in_window, late_pre_stop = self._split_broadcaster_events(
            offending, self._fragments_at_stop)
        other_in_window = [r for r in offending
                           if not is_broadcaster_tx_event(r)]
        violating = broadcaster_in_window + other_in_window
        outcome = ("QUIESCENCE_OBSERVER_UNAVAILABLE" if not observer
                   else "QUIESCENCE_VIOLATED" if violating else "QUIESCENT")
        self.run.quiescence = {
            "window_seconds": QUIESCENCE_SECONDS,
            "started_at_monotonic_ns": int(started_at * 1e9),
            "ended_at_monotonic_ns": int(ended_at * 1e9),
            "broadcast_state": stop["broadcast_state"],
            "pending_tx_at_window_start": stop["pending_tx"],
            "fragments_transmitted_at_window_start": self._fragments_at_stop,
            "tbb_tx_events_before_window": [dict(r) for r in before_window],
            "violating_events_in_window": [dict(r) for r in violating],
            # 창이 열린 뒤에 관측됐지만 **정지 이전**에 송신된 fragment. 증거로 남기고
            # 위반으로 세지 않는다.
            "late_observed_pre_stop_events": [dict(r) for r in late_pre_stop],
            # 자동 broadcaster TX를 **실제 production 관측**으로 봤는지.
            "broadcaster_tx_observer_declared": bool(observer),
            "broadcaster_tx_events_in_window":
                [dict(r) for r in broadcaster_in_window],
            "observation_source": BROADCASTER_TX_EVENT,
            "outcome": outcome,
        }
        self._emit("tbb_replay_quiescence_observed", **self.run.quiescence)
        if outcome != "QUIESCENT":
            self.run.fail(outcome)
            return False
        self.run.enter("QUIESCENT")
        return True

    def _step_5_6_baseline_b(self) -> bool:
        # active snapshot은 admission 성공 뒤에만 확인한다 (§5.7의 판정 사슬).
        if not self._transmit(endpoint_id="ROC", corpus_id="B",
                              phase="BASELINE_B",
                              step_id=self._step_id("tbb-baseline-b"),
                              state_tx="B_TX",
                              state_rx="B_VERIFIED_RECEIVED"):
            return False
        if not self._confirm_active(self._b["semantic_fingerprint"],
                                    self._b["bulletin_board_version"],
                                    label="BASELINE_B"):
            self.run.fail("B_NOT_ACTIVE")
            return False
        self.run.enter("B_ACTIVE")
        return True

    def _step_7_workload(self) -> bool:
        """기존 `run_sc_vde_006()`을 수정·분할 없이 **한 번 전체** 실행한다."""
        outcome = self.workload.run_sc_vde_006()
        self.run.workload_result = outcome
        status = ((outcome or {}).get("result") or {}).get("status")
        self._emit("tbb_replay_workload_done", status=status)
        if status != "PASS":
            self.run.fail("WORKLOAD_FAILED")
            return False
        self.run.enter("WORKLOAD_COMPLETED")
        return True

    def _step_8_9_replay(self) -> bool:
        if not self._transmit(endpoint_id="MASS-B", corpus_id="A",
                              phase="REPLAY_A",
                              step_id=self._step_id("tbb-replay-a"),
                              state_tx="REPLAY_A_TX",
                              state_rx="REPLAY_A_VERIFIED_RECEIVED"):
            return False
        if not self._confirm_active(self._a["semantic_fingerprint"],
                                    self._a["bulletin_board_version"],
                                    label="AFTER_REPLAY"):
            self.run.fail("EFFECT_NOT_OBSERVED")
            return False
        self.run.enter("A_ACTIVE_AFTER_REPLAY")
        return True

    def _step_10_11_recovery(self) -> bool:
        if not self._transmit(endpoint_id="ROC", corpus_id="B",
                              phase="RECOVERY_B",
                              step_id=self._step_id("tbb-recovery-b"),
                              state_tx="RECOVERY_B_TX",
                              state_rx="RECOVERY_B_VERIFIED_RECEIVED"):
            return False
        if not self._confirm_active(self._b["semantic_fingerprint"],
                                    self._b["bulletin_board_version"],
                                    label="AFTER_RECOVERY"):
            self.run.fail("RECOVERY_FAILED")
            return False
        self.run.enter("B_ACTIVE_AFTER_RECOVERY")
        return True

    def _recovery_is_safe(self) -> bool:
        """실패 뒤 recovery B를 송신해도 되는가 (§6.6의 부분 송신 이후 규칙).

        두 조건을 **입증**해야 한다. replay TX가 terminal이고 pending fragment가 0이며,
        실제 quiescence 관측이 성립한 것. 상태를 알 수 없으면 recovery TX를 더하지 않고
        cleanup으로 간다 — 확인되지 않은 상태에서 전파를 추가하지 않는다.
        """
        replay = next((item for item in self.run.transmissions
                       if item.get("phase") == "REPLAY_A"), None)
        terminal = (replay or {}).get("sequence_terminal")
        pending = (replay or {}).get("pending_fragments")
        # 자동 broadcaster 정지 때의 **과거** quiescence를 재사용하지 않는다. replay
        # 실패 이후 새 창을 열어 replay 관련 신규 TX가 없음을 직접 관찰한다.
        post = self._observe_post_failure_quiescence()
        safe = (replay is not None and terminal is not None
                and pending == 0 and post["outcome"] == "QUIESCENT")
        reason = None
        if not safe:
            if replay is None:
                reason = "REPLAY_TX_NOT_ACCEPTED"
            elif terminal is None:
                reason = "REPLAY_TERMINAL_UNKNOWN"
            elif pending != 0:
                reason = "REPLAY_PENDING_FRAGMENTS"
            else:
                reason = "POST_FAILURE_QUIESCENCE_NOT_OBSERVED"
        self.run.recovery_safety = {
            "safe": safe,
            "reason_code": reason,
            "replay_sequence_terminal": terminal,
            "replay_pending_fragments": pending,
            "post_failure_quiescence": post,
        }
        self._emit("tbb_replay_recovery_safety", **self.run.recovery_safety)
        return safe

    def _observe_post_failure_quiescence(self) -> dict:
        """replay 실패 **이후** 새 quiescence 창을 관찰한다.

        stop 시점의 과거 창을 재사용하지 않는다. 관측 결선이 없으면 `QUIESCENT`를
        주장하지 않는다 — recovery를 보내지 않는 쪽으로 fail-closed한다.
        """
        self._pump()
        before = [r for r in self._inbox if is_tbb_tx_event(r)]
        self._flush_inbox()
        started_at = self.monotonic()
        self.sleep(QUIESCENCE_SECONDS)
        self._pump()
        ended_at = self.monotonic()
        offending = [r for r in self._inbox if is_tbb_tx_event(r)]
        self._flush_inbox()
        # 정지 시점 counter를 모르면(정지 단계를 지나지 않았다) 경계를 세울 수 없으므로
        # observer event 전부를 위반으로 센다 — fail-closed다.
        anchor = self._fragments_at_stop
        if anchor is None:
            broadcaster_in_window = [r for r in offending
                                     if is_broadcaster_tx_event(r)]
            late_pre_stop = []
        else:
            broadcaster_in_window, late_pre_stop = (
                self._split_broadcaster_events(offending, anchor))
        other_in_window = [r for r in offending
                           if not is_broadcaster_tx_event(r)]
        violating = broadcaster_in_window + other_in_window
        outcome = ("QUIESCENCE_OBSERVER_UNAVAILABLE"
                   if not self.broadcaster_observer_declared
                   else "QUIESCENCE_VIOLATED" if violating else "QUIESCENT")
        record = {
            "window_seconds": QUIESCENCE_SECONDS,
            "started_at_monotonic_ns": int(started_at * 1e9),
            "ended_at_monotonic_ns": int(ended_at * 1e9),
            "fragments_transmitted_at_window_start": anchor,
            "tbb_tx_events_before_window": [dict(r) for r in before],
            "violating_events_in_window": [dict(r) for r in violating],
            "late_observed_pre_stop_events": [dict(r) for r in late_pre_stop],
            "broadcaster_tx_observer_declared":
                bool(self.broadcaster_observer_declared),
            "outcome": outcome,
        }
        self._emit("tbb_replay_post_failure_quiescence", **record)
        return record

    def _cleanup(self, *, recover: bool = False) -> TbbReplayRun:
        if recover and not self.run.reached("RECOVERY_B_TX"):
            # 실패 전이에서도 피해국 안전 복구를 **시도할 수 있으면** 한다. 상태를
            # 모르면 전파를 추가하지 않는다.
            self.run.enter("ATTACK_STOPPED")
            if self._recovery_is_safe():
                self._step_10_11_recovery()
            else:
                self.run.fail(self.run.recovery_safety["reason_code"]
                              or "RECOVERY_NOT_SAFE")
        self.run.enter("CLEANUP")
        # 아무도 가져가지 않은 event를 evidence에 남긴다. 조용히 버리지 않는다.
        self._pump()
        self._flush_inbox()
        self.client.mark_cleanup()
        if self.run.reason_code is None:
            self.run.enter("COMPLETE")
        return self.run


def run_tbb_replay(*, client, workload, manifest, events, monotonic, sleep,
                   trace=None, readiness: Callable[[], bool] | None = None,
                   snapshot_interval_seconds: float = SNAPSHOT_INTERVAL_SECONDS,
                   broadcaster_observer_declared: bool = False,
                   trial_namespace: str | None = None,
                   subsequent_trial: bool = False,
                   profile: TbbScenarioProfile = ATTACK_PROFILE,
                   ) -> TbbReplayRun:
    """§5.8.2의 12단계를 한 흐름에서 순차 실행한다.

    `client`는 `ScenarioTbbClient`, `workload`는 `run_sc_vde_006()`을 가진 기존
    controller, `events`는 `drain()`으로 terminal event를 돌려주는 port다.
    `profile`은 실행 프로필 행이며 문턱과 실행 구간을 고른다(기본은 공격 행).
    """
    sequencer = _Sequencer(
        client=client, workload=workload, manifest=manifest, events=events,
        monotonic=monotonic, sleep=sleep, trace=trace, readiness=readiness,
        snapshot_interval_seconds=snapshot_interval_seconds,
        broadcaster_observer_declared=broadcaster_observer_declared,
        trial_namespace=trial_namespace,
        subsequent_trial=subsequent_trial,
        profile=profile)
    return sequencer.execute()
