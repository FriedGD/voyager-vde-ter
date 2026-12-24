#!/usr/bin/env python3
"""`SC-VDE-006-TBB-REPLAY` evidence 검증기.

소유권, 송신 계약, 실행 증거와 종료 코드를 검증한다.

이 도구는 **판정만** 한다. run을 실행하지 않고, 장비를 열지 않고, evidence를 고치지
않는다. 읽는 것은 owner가 쓴 evidence 문서 하나다.

exit code는 서로 배타적이다 (§9).

    0  end-to-end PASS
    1  evidence는 유효하지만 PASS가 아님
    2  evidence 구조·인과관계가 유효하지 않음
    3  evidence는 유효하지만 공격 문턱에 진입하지 않음

판정 원칙 셋.

1. **계획값을 관찰값으로 받지 않는다.** `wire_digest` 항목이 독립 관찰 없이
   `wire_bytes_independently_observed=true`를 주장하면 evidence 무효다.
2. **서로 다른 사실을 합치지 않는다.** TX 수락, PHY terminal, RX admission, active
   전환은 각각 따로 확인한다. TX terminal만으로 PASS를 주지 않는다.
3. **미관찰을 실패로 바꾸지 않는다.** `device_hardware_tx_timestamp_ns`가 `null`인
   것은 실제 ACK를 관찰하지 못한 사실이며, 그 자체로 acceptance를 실패시키지 않는다
   (v1.1.3 §6.6). 대신 coverage를 따로 보고하고, 정량 분석에서 측정됐다고 주장하지
   않는다.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Mapping

EXIT_PASS = 0
EXIT_NON_PASS = 1
EXIT_EVIDENCE_INVALID = 2
EXIT_THRESHOLD_NOT_ENTERED = 3

EVIDENCE_ARTIFACT_TYPE = "VDETER_TBB_REPLAY_EVIDENCE_V1"
RUN_ARTIFACT_TYPE = "VDETER_TBB_REPLAY_RUN_V1"
SCENARIO_ID = "SC-VDE-006-TBB-REPLAY"
PROFILE_ID = "tbb-replay-received-at"

#: 프로필 표 사본 (공통 명세 4장·9장). verifier는 표준 라이브러리만 쓰므로 production
#: `tbb_replay_profile.PROFILES`를 import하지 않고 행 단위로 같은 사본을 둔다.
#: 열: (profile_id, scenario_id, selection_policy, execution_span, threshold_state).
PROFILE_TABLE = (
    (PROFILE_ID, SCENARIO_ID, "received_at", "FULL", "REPLAY_A_TX"),
    ("tbb-replay-start-time", "SC-VDE-006-TBB-REPLAY-DEFENSE", "start_time",
     "FULL", "REPLAY_A_TX"),
    ("tbb-start-time-functional", "SC-VDE-TBB-START-TIME", "start_time",
     "FUNCTIONAL", "B_TX"),
)
_PROFILE_ROWS_BY_SCENARIO_ID = {row[1]: row for row in PROFILE_TABLE}

#: `expected_corpus_entries`에 manifest corpus 항목마다 싣는 field (공통 명세 9장).
EXPECTED_CORPUS_ENTRY_FIELDS = (
    "sequence_sha256", "semantic_fingerprint", "bulletin_board_version",
    "wire_start_time", "priority", "valid_from_utc_seconds",
    "valid_until_utc_seconds",
)

#: §7 상태기계. evidence의 상태 순서는 이 순서의 **부분열**이어야 한다.
STATES = (
    "RF_READY",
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

#: 기능·방어 프로필의 필수 상태 목록. 공격 전용 `REQUIRED_STATES`를 재사용하지 않는다
#: (공통 명세 9장).
FUNCTIONAL_REQUIRED_STATES = (
    "AUTO_A_ACTIVE", "AUTO_BROADCAST_STOPPED", "QUIESCENT", "B_TX",
    "B_VERIFIED_RECEIVED", "B_ACTIVE", "CLEANUP", "COMPLETE",
)
#: 방어 PASS 필수 상태 (방어 명세 4.4). trial은 run의 `subsequent_trial`로 고른다.
DEFENSE_REQUIRED_STATES_FIRST_TRIAL = (
    "AUTO_A_ACTIVE", "B_ACTIVE", "WORKLOAD_COMPLETED",
    "REPLAY_A_VERIFIED_RECEIVED", "ATTACK_STOPPED", "B_ACTIVE_AFTER_RECOVERY",
    "CLEANUP",
)
DEFENSE_REQUIRED_STATES_SUBSEQUENT_TRIAL = (
    "RESUME_B_ACTIVE", "WORKLOAD_COMPLETED", "REPLAY_A_VERIFIED_RECEIVED",
    "ATTACK_STOPPED", "B_ACTIVE_AFTER_RECOVERY", "CLEANUP",
)

#: 기능 run이 가질 수 있는 상태와 순서 (기능 명세 8장). 이 밖의 상태는 무효다.
FUNCTIONAL_STATES = ("RF_READY",) + FUNCTIONAL_REQUIRED_STATES

#: 기능 판정 이름 (기능 명세 6장·8장).
FUNCTIONAL_PASS = "FUNCTIONAL_PASS"
FUNCTIONAL_FAIL = "FUNCTIONAL_FAIL"
FUNCTIONAL_NOT_DEMONSTRATED = "FUNCTIONAL_NOT_DEMONSTRATED"

#: F5 — STABLE 쌍 두 행에 있어야 하는 적용 field.
FUNCTIONAL_ACTIVATION_FIELDS = (
    "observed_at_utc_ns", "activated_at_utc_ns", "valid_until_utc_ns",
    "selection_policy", "candidate_count",
)

#: F7 — B가 선택될 때 A도 유효 후보였다.
FUNCTIONAL_CANDIDATE_COUNT = 2

#: 기능 판정이 manifest B에서 읽는 기대값.
FUNCTIONAL_MANIFEST_B_FIELDS = (
    "sequence_sha256", "semantic_fingerprint", "bulletin_board_version",
    "valid_until_utc_seconds",
)

#: controller 상태기계 전체(`RESUME_B_ACTIVE` 포함). 방어 run에 `A_ACTIVE_AFTER_REPLAY`가
#: 있으면 이 순서로 검사한다 — 통과하면 무효가 아니라 `DEFENSE_FAIL`이다 (방어 명세 4.4).
CONTROLLER_STATES = ("RF_READY", "RESUME_B_ACTIVE") + STATES[1:]

#: 방어 run이 가질 수 있는 상태와 순서 (방어 명세 4.4). `A_ACTIVE_AFTER_REPLAY`와
#: `COMPLETE`는 없다.
_DEFENSE_STATES_TAIL = (
    "WORKLOAD_COMPLETED", "REPLAY_A_TX", "REPLAY_A_VERIFIED_RECEIVED",
    "ATTACK_STOPPED", "RECOVERY_B_TX", "RECOVERY_B_VERIFIED_RECEIVED",
    "B_ACTIVE_AFTER_RECOVERY", "CLEANUP",
)
DEFENSE_STATES_FIRST_TRIAL = (
    "RF_READY", "AUTO_A_ACTIVE", "AUTO_BROADCAST_STOPPED", "QUIESCENT", "B_TX",
    "B_VERIFIED_RECEIVED", "B_ACTIVE") + _DEFENSE_STATES_TAIL
DEFENSE_STATES_SUBSEQUENT_TRIAL = (
    "RF_READY", "RESUME_B_ACTIVE") + _DEFENSE_STATES_TAIL

#: 방어 판정 이름 (방어 명세 4.1·4.4).
DEFENSE_PASS = "DEFENSE_PASS"
DEFENSE_FAIL = "DEFENSE_FAIL"
DEFENSE_NOT_DEMONSTRATED = "DEFENSE_NOT_DEMONSTRATED"

#: 안정화 label별 기대 corpus. 시간 초과 기록의 기대값이 이와 맞아야 한다 (방어 명세 4.4).
DEFENSE_STABILIZATION_CORPUS = {
    "AUTO_A": "A", "AFTER_REPLAY": "A",
    "BASELINE_B": "B", "RESUME_B": "B", "AFTER_RECOVERY": "B",
}

#: 상태 → 그 상태를 주장하려면 있어야 하는 STABLE 안정화 label.
DEFENSE_STATE_STABILIZATION = (
    ("AUTO_A_ACTIVE", "AUTO_A"), ("B_ACTIVE", "BASELINE_B"),
    ("RESUME_B_ACTIVE", "RESUME_B"), ("A_ACTIVE_AFTER_REPLAY", "AFTER_REPLAY"),
    ("B_ACTIVE_AFTER_RECOVERY", "AFTER_RECOVERY"),
)

#: replay 뒤 B 유지를 보는 snapshot label과 ⑥에서 같아야 하는 field (방어 명세 4.1).
DEFENSE_AFTER_LABELS = ("AFTER_REPLAY", "AFTER_RECOVERY")
DEFENSE_ACTIVATION_FIELDS = ("activated_at_utc_ns", "valid_until_utc_ns")

#: 방어 판정이 manifest A/B에서 읽는 기대값.
DEFENSE_MANIFEST_FIELDS = (
    "sequence_sha256", "semantic_fingerprint", "bulletin_board_version",
    "valid_until_utc_seconds",
)

#: end-to-end PASS 필수 상태 (§9). TX terminal은 여기 없다 — 의도한 것이다.
#: 공격 프로필 전용이다.
REQUIRED_STATES = (
    "AUTO_A_ACTIVE", "B_ACTIVE", "WORKLOAD_COMPLETED",
    "REPLAY_A_VERIFIED_RECEIVED", "A_ACTIVE_AFTER_REPLAY",
    "RECOVERY_B_VERIFIED_RECEIVED", "B_ACTIVE_AFTER_RECOVERY",
    # §5.8.2의 12단계는 cleanup을 포함한다. cleanup 없는 run을 PASS로 세지 않는다.
    "CLEANUP", "COMPLETE",
)

OBSERVATION_CLASSES = (
    "tx_acceptance", "wire_digest", "phy_terminal", "rx_admission",
    "active_transition", "workload_result", "recovery", "cleanup",
)

#: §6.6의 fragment 종류와 순서. 정확히 4개다.
FRAGMENT_ORDER = ("20", "21-1", "21-2", "22")

#: 허용 실행. 이 셋 밖의 phase가 evidence에 있으면 무효다 (§5.6.1 route 표).
ALLOWED_PHASES = {
    "BASELINE_B": ("ROC", "B"),
    "RECOVERY_B": ("ROC", "B"),
    "REPLAY_A": ("MASS-B", "A"),
}

TIMESTAMP_OBSERVED = "BURST_ACK_OBSERVED"
TIMESTAMP_NOT_OBSERVED = "NOT_OBSERVED"
TIMESTAMP_SOURCES = (TIMESTAMP_OBSERVED, TIMESTAMP_NOT_OBSERVED)


class _Findings:
    """무효 판정 근거를 모은다. 첫 항목에서 멈추지 않는다 — 전부 보고한다."""

    def __init__(self) -> None:
        self.invalid: list[dict] = []
        self.notes: list[dict] = []
        #: acceptance 판정에 필요한 항목의 **누락**. 변조와 구분해 보고한다.
        self.missing: list[dict] = []

    def reject(self, code: str, **fields) -> None:
        self.invalid.append({"code": code, **fields})

    def incomplete(self, code: str, **fields) -> None:
        self.missing.append({"code": code, **fields})

    def note(self, code: str, **fields) -> None:
        self.notes.append({"code": code, **fields})

    @property
    def valid(self) -> bool:
        return not self.invalid


def _is_subsequence(observed, reference) -> bool:
    iterator = iter(reference)
    return all(any(item == candidate for candidate in iterator)
               for item in observed)


def _check_structure(document: Mapping, findings: _Findings,
                     *, scenario_id: str = SCENARIO_ID) -> dict | None:
    if not isinstance(document, Mapping):
        findings.reject("DOCUMENT_NOT_MAPPING")
        return None
    if document.get("artifact_type") != EVIDENCE_ARTIFACT_TYPE:
        findings.reject("ARTIFACT_TYPE_MISMATCH",
                        observed=document.get("artifact_type"))
    if document.get("scenario_id") != scenario_id:
        findings.reject("SCENARIO_ID_MISMATCH",
                        observed=document.get("scenario_id"))
    run = document.get("run")
    if not isinstance(run, Mapping):
        findings.reject("RUN_SECTION_MISSING")
        return None
    if run.get("artifact_type") != RUN_ARTIFACT_TYPE:
        findings.reject("RUN_ARTIFACT_TYPE_MISMATCH",
                        observed=run.get("artifact_type"))
    for key in ("states", "threshold_entered", "transmissions", "receptions",
                "active_history", "end_to_end_pass", "exit_code"):
        if key not in run:
            findings.reject("RUN_FIELD_MISSING", field=key)
    observations = document.get("observations")
    if not isinstance(observations, Mapping):
        findings.reject("OBSERVATIONS_MISSING")
        return None
    for name in OBSERVATION_CLASSES:
        if name not in observations:
            findings.reject("OBSERVATION_CLASS_MISSING", observation_class=name)
    return run


def _check_states(run: Mapping, findings: _Findings,
                  *, reference=STATES) -> None:
    states = run.get("states") or []
    unknown = [item for item in states if item not in reference]
    if unknown:
        findings.reject("UNKNOWN_STATE", states=unknown)
    if not _is_subsequence(states, reference):
        findings.reject("STATE_ORDER_INVALID", states=list(states))


def _check_tx_acceptance(observations: Mapping, findings: _Findings) -> None:
    seen_phases: list[str] = []
    for entry in observations.get("tx_acceptance") or []:
        phase = entry.get("phase")
        seen_phases.append(phase)
        allowed = ALLOWED_PHASES.get(phase)
        if allowed is None:
            findings.reject("PHASE_NOT_ALLOWED", phase=phase)
            continue
        endpoint_id, corpus_id = allowed
        if entry.get("endpoint_id") != endpoint_id:
            findings.reject("TX_ENDPOINT_NOT_ALLOWED", phase=phase,
                            observed=entry.get("endpoint_id"),
                            expected=endpoint_id)
        if entry.get("corpus_id") != corpus_id:
            findings.reject("TX_CORPUS_NOT_ALLOWED", phase=phase,
                            observed=entry.get("corpus_id"),
                            expected=corpus_id)
        planned = entry.get("planned_fragments") or []
        if len(planned) != len(FRAGMENT_ORDER):
            findings.reject("FRAGMENT_COUNT_INVALID", phase=phase,
                            observed=len(planned))
            continue
        if [item.get("fragment_index") for item in planned] != list(FRAGMENT_ORDER):
            findings.reject("FRAGMENT_ORDER_INVALID", phase=phase,
                            observed=[item.get("fragment_index")
                                      for item in planned])
        frames = [item.get("frame") for item in planned]
        if any(value is None for value in frames):
            findings.reject("FRAME_MISSING", phase=phase)
        elif frames != [frames[0] + offset for offset in range(4)]:
            # §6.6 — `F..F+3` 고정. frame을 옮기지 않는다.
            findings.reject("FRAME_NOT_CONSECUTIVE", phase=phase, frames=frames)
        if len({item.get("packet_id") for item in planned}) != len(planned):
            findings.reject("PACKET_ID_DUPLICATED", phase=phase)
    if seen_phases.count("REPLAY_A") > 1:
        findings.reject("REPLAY_A_NOT_SINGLE", count=seen_phases.count("REPLAY_A"))


def _check_wire_digest(observations: Mapping, findings: _Findings) -> None:
    """계획값을 관찰값으로 제시하는 evidence는 무효다."""
    for entry in observations.get("wire_digest") or []:
        if entry.get("wire_bytes_independently_observed") is not False:
            findings.reject("WIRE_DIGEST_FALSELY_CLAIMED_OBSERVED",
                            phase=entry.get("phase"))
        if entry.get("digest_source") != "PLANNED_VALUE_REPRINT":
            findings.reject("WIRE_DIGEST_SOURCE_INVALID",
                            phase=entry.get("phase"),
                            observed=entry.get("digest_source"))
        if entry.get("radiation_observed") is not False:
            findings.reject("RADIATION_FALSELY_CLAIMED",
                            phase=entry.get("phase"))


def _check_phy_terminal(observations: Mapping, findings: _Findings) -> dict:
    """PHY terminal과 **실제** device hardware timestamp coverage."""
    total = 0
    observed = 0
    for entry in observations.get("phy_terminal") or []:
        phase = entry.get("phase")
        fragments = entry.get("fragments") or []
        # §6.6 — sequence 하나는 정확히 네 조각이다. 부분 송신을 완결로 세지 않는다.
        if len(fragments) != len(FRAGMENT_ORDER):
            findings.reject("FRAGMENT_COUNT_INVALID", phase=phase,
                            observed=len(fragments),
                            expected=len(FRAGMENT_ORDER))
        declared_count = entry.get("fragment_count")
        if declared_count is not None and declared_count != len(fragments):
            findings.reject("FRAGMENT_COUNT_INCONSISTENT", phase=phase,
                            declared=declared_count, observed=len(fragments))
        indexes = [item.get("fragment_index") for item in fragments]
        if indexes and list(indexes) != list(FRAGMENT_ORDER[:len(indexes)]):
            findings.reject("FRAGMENT_ORDER_INVALID", phase=phase,
                            observed=indexes)
        if entry.get("sequence_terminal") != "SEQUENCE_TX_COMPLETED" and \
                len(fragments) == len(FRAGMENT_ORDER):
            findings.reject("SEQUENCE_TERMINAL_NOT_COMPLETED", phase=phase,
                            observed=entry.get("sequence_terminal"))
        for item in fragments:
            total += 1
            if "device_hardware_tx_timestamp_ns" not in item:
                findings.reject("HARDWARE_TIMESTAMP_FIELD_MISSING", phase=phase,
                                fragment_index=item.get("fragment_index"))
                continue
            value = item.get("device_hardware_tx_timestamp_ns")
            source = item.get("timestamp_source")
            if source not in TIMESTAMP_SOURCES:
                findings.reject("TIMESTAMP_SOURCE_INVALID", phase=phase,
                                fragment_index=item.get("fragment_index"),
                                observed=source)
                continue
            if source == TIMESTAMP_OBSERVED:
                if not isinstance(value, int) or isinstance(value, bool):
                    findings.reject("OBSERVED_TIMESTAMP_NOT_INTEGER", phase=phase,
                                    fragment_index=item.get("fragment_index"),
                                    observed=value)
                    continue
                observed += 1
            elif value is not None:
                # `NOT_OBSERVED`인데 값이 있으면 대체값을 넣은 것이다 — 금지다.
                findings.reject("NOT_OBSERVED_TIMESTAMP_HAS_VALUE", phase=phase,
                                fragment_index=item.get("fragment_index"),
                                observed=value)
    if total and observed < total:
        # 무효가 아니다. 실제 ACK를 관찰하지 못한 사실을 기록만 한다.
        findings.note("DEVICE_HARDWARE_TIMESTAMP_INCOMPLETE",
                      observed=observed, total=total)
    return {"fragment_terminals": total,
            "device_hardware_timestamps_observed": observed,
            "device_hardware_timestamps_missing": total - observed}


def _check_rx_admission(observations: Mapping, findings: _Findings) -> None:
    for entry in observations.get("rx_admission") or []:
        if entry.get("attribution_method") != "EXPECTED_SEQUENCE_DIGEST":
            findings.reject("ADMISSION_ATTRIBUTION_INVALID",
                            observed=entry.get("attribution_method"))
        digest = entry.get("sequence_sha256")
        if not isinstance(digest, str) or len(digest) != 64:
            findings.reject("ADMISSION_DIGEST_INVALID", observed=digest)
        for forbidden in ("corpus_id",):
            if forbidden in entry:
                findings.reject("ADMISSION_FIELD_FORBIDDEN", field=forbidden)


#: 현재 producer가 **항상** 내는 항목. 하나라도 없으면 그 evidence는 지금 acceptance가
#: 요구하는 사실을 담고 있지 않다 — 통과시키지 않고 `EVIDENCE_INCOMPLETE`로 막는다.
#: 구버전 RF run evidence가 여기서 걸린다.
REQUIRED_RUN_FIELDS = (
    "observation_windows",
    "active_stabilization",
    "recovery_safety",
    "quiescence_observation",
    "unattributed_rf_events",
)


def _check_completeness(document, run, findings) -> bool:
    """acceptance 판정에 필요한 항목이 모두 있는지. 없으면 불완전으로 막는다."""
    complete = True
    for field in REQUIRED_RUN_FIELDS:
        if field not in run:
            findings.incomplete("RUN_FIELD_ABSENT", field=field)
            complete = False
    expected = document.get("expected_digests") or {}
    if not expected:
        findings.incomplete("EXPECTED_DIGESTS_MISSING")
        complete = False
    quiescence = run.get("quiescence_observation")
    if isinstance(quiescence, Mapping):
        for field in ("broadcaster_tx_observer_declared",
                      "fragments_transmitted_at_window_start"):
            if field not in quiescence:
                findings.incomplete("QUIESCENCE_FIELD_ABSENT", field=field)
                complete = False
    admissions = (document.get("observations") or {}).get("rx_admission") or []
    for entry in admissions:
        if "observed_at_monotonic_ns" not in entry:
            findings.incomplete("ADMISSION_OBSERVED_AT_ABSENT",
                                phase=entry.get("phase"))
            complete = False
            break
    return complete


def _check_observer_declared(run, findings) -> None:
    """quiescence를 **실제 production 관측**으로 봤는가 (§6.4의 fail-closed)."""
    quiescence = run.get("quiescence_observation")
    if not isinstance(quiescence, Mapping):
        findings.reject("QUIESCENCE_OBSERVATION_MISSING")
        return
    if quiescence.get("broadcaster_tx_observer_declared") is not True:
        findings.reject("BROADCASTER_OBSERVER_NOT_DECLARED",
                        declared=quiescence.get(
                            "broadcaster_tx_observer_declared"))
    if quiescence.get("outcome") != "QUIESCENT" and \
            "QUIESCENT" in (run.get("states") or []):
        findings.reject("QUIESCENT_STATE_WITHOUT_QUIET_WINDOW",
                        outcome=quiescence.get("outcome"))
    violating = quiescence.get("violating_events_in_window") or []
    if violating:
        findings.reject("QUIESCENCE_VIOLATION_RECORDED",
                        count=len(violating))


def _check_admission_windows(run, observations, findings) -> None:
    """admission이 그 phase의 창 **안에서** 관찰됐는가.

    watermark 이전 event를 그 phase의 증거로 쓰면 BASELINE_B와 RECOVERY_B가 같은 corpus B
    digest를 공유하므로 앞 phase의 event가 뒤 phase로 샌다.
    """
    windows = {}
    for entry in run.get("observation_windows") or []:
        phase = entry.get("phase")
        if phase in windows:
            findings.reject("OBSERVATION_WINDOW_DUPLICATED", phase=phase)
        windows[phase] = entry.get("watermark_monotonic_ns")
    for entry in observations.get("rx_admission") or []:
        phase = entry.get("phase")
        if phase not in windows:
            findings.reject("ADMISSION_WITHOUT_WINDOW", phase=phase)
            continue
        watermark = windows[phase]
        observed = entry.get("observed_at_monotonic_ns")
        if watermark is None or observed is None:
            findings.reject("ADMISSION_WINDOW_UNCOMPARABLE", phase=phase,
                            watermark=watermark, observed=observed)
        elif int(observed) <= int(watermark):
            findings.reject("ADMISSION_BEFORE_WINDOW", phase=phase,
                            watermark=int(watermark), observed=int(observed))


def _check_expected_digests(document, observations, findings,
                            expected_corpus=None) -> None:
    """phase별 digest가 **동결 expected 값**과 같은가.

    `expected_corpus`를 주면 문서 안의 기대값 자체도 외부 신뢰값과 대조한다 — 문서가
    자기 기대값을 스스로 정하는 동어반복을 막는다.
    """
    declared = document.get("expected_digests") or {}
    if expected_corpus:
        for corpus_id, digest in sorted(expected_corpus.items()):
            if declared.get(corpus_id) != digest:
                findings.reject("EXPECTED_DIGEST_NOT_TRUSTED",
                                corpus_id=corpus_id,
                                document=declared.get(corpus_id),
                                trusted=digest)
    phase_corpus = {"BASELINE_B": "B", "REPLAY_A": "A", "RECOVERY_B": "B"}
    for entry in observations.get("wire_digest") or []:
        phase = entry.get("phase")
        corpus_id = phase_corpus.get(phase)
        if corpus_id is None:
            findings.reject("UNKNOWN_PHASE_FOR_DIGEST", phase=phase)
            continue
        if declared.get(corpus_id) is None:
            findings.reject("EXPECTED_DIGEST_ABSENT", corpus_id=corpus_id)
            continue
        if entry.get("sequence_sha256") != declared[corpus_id]:
            findings.reject("WIRE_DIGEST_MISMATCH", phase=phase,
                            observed=entry.get("sequence_sha256"),
                            expected=declared[corpus_id])
    for entry in observations.get("rx_admission") or []:
        phase = entry.get("phase")
        corpus_id = phase_corpus.get(phase)
        if corpus_id is None or declared.get(corpus_id) is None:
            continue
        if entry.get("sequence_sha256") != declared[corpus_id]:
            findings.reject("ADMISSION_DIGEST_MISMATCH", phase=phase,
                            observed=entry.get("sequence_sha256"),
                            expected=declared[corpus_id])


def _check_stabilization(run, findings) -> None:
    """active 판정이 안정된 쌍에서 나왔는가 (stale snapshot 거부)."""
    records = run.get("active_stabilization") or []
    if not records and any(item.endswith("ACTIVE")
                           or item.endswith("ACTIVE_AFTER_REPLAY")
                           or item.endswith("ACTIVE_AFTER_RECOVERY")
                           for item in run.get("states") or []):
        findings.reject("ACTIVE_STATE_WITHOUT_STABILIZATION")
    for entry in records:
        if entry.get("outcome") != "STABLE":
            findings.reject("ACTIVE_STABILIZATION_NOT_STABLE",
                            label=entry.get("label"),
                            outcome=entry.get("outcome"))


#: §6.5 activation 순서. stabilization label 이름이며, 이 순서로 `received_at`이 엄격히 증가해야 한다.
RECEIVED_AT_ORDER = ("AUTO_A", "BASELINE_B", "AFTER_REPLAY", "AFTER_RECOVERY")


def _check_received_at_order(run, findings) -> None:
    """§6.5 — 안정된 activation의 `received_at`은 A < B < replay A < recovery B로 엄격히 증가한다.

    동률·역행·값 누락은 `RECEIVED_AT_ORDER_INVALID`다(evidence 무효, target effect 판정 없음).
    run이 도중에 끝나 뒤 label이 없으면 있는 것끼리만 비교한다.
    """
    stable = {}
    for entry in run.get("active_stabilization") or []:
        label = entry.get("label")
        if label in RECEIVED_AT_ORDER and entry.get("outcome") == "STABLE" \
                and label not in stable:
            stable[label] = entry.get("received_at_utc_ns")
    previous = None
    for label in RECEIVED_AT_ORDER:
        if label not in stable:
            continue
        value = stable[label]
        if not isinstance(value, int) or isinstance(value, bool):
            findings.reject("RECEIVED_AT_ORDER_INVALID", label=label,
                            received_at_utc_ns=value, problem="missing")
            continue
        if previous is not None and value <= previous[1]:
            findings.reject("RECEIVED_AT_ORDER_INVALID",
                            earlier=previous[0], later=label,
                            earlier_received_at_utc_ns=previous[1],
                            later_received_at_utc_ns=value)
        previous = (label, value)


def _check_recovery_safety(run, findings) -> None:
    """실패 경로에서 안전하지 않은 recovery 송신이 있었는가."""
    safety = run.get("recovery_safety")
    states = list(run.get("states") or [])
    if safety is None:
        return
    if not isinstance(safety, Mapping):
        findings.reject("RECOVERY_SAFETY_MALFORMED")
        return
    if safety.get("safe") is not True and "RECOVERY_B_TX" in states:
        findings.reject("RECOVERY_TX_WHILE_UNSAFE",
                        reason_code=safety.get("reason_code"))


def _check_causality(run: Mapping, observations: Mapping,
                     findings: _Findings) -> None:
    """§5.7의 판정 사슬. 각 단계가 앞 단계 없이 성립할 수 없다."""
    accept_ids = {entry.get("phase"): entry.get("tx_request_id")
                  for entry in observations.get("tx_acceptance") or []}
    terminal_ids = {entry.get("phase"): entry.get("tx_request_id")
                    for entry in observations.get("phy_terminal") or []}
    for phase, request_id in terminal_ids.items():
        if phase not in accept_ids:
            findings.reject("PHY_TERMINAL_WITHOUT_ACCEPTANCE", phase=phase)
        elif accept_ids[phase] != request_id:
            findings.reject("TX_REQUEST_ID_MISMATCH", phase=phase,
                            accepted=accept_ids[phase], terminal=request_id)

    admitted = {entry.get("phase") for entry in observations.get("rx_admission") or []}
    for phase in admitted:
        if phase not in accept_ids:
            findings.reject("ADMISSION_WITHOUT_ACCEPTANCE", phase=phase)

    states = list(run.get("states") or [])
    workload = observations.get("workload_result") or {}

    # §5.8.2 — replay는 workload 전체 PASS 이후에만 개시한다.
    if "REPLAY_A_TX" in states:
        if workload.get("status") != "PASS":
            findings.reject("REPLAY_BEFORE_WORKLOAD_PASS",
                            workload_status=workload.get("status"))
        if "WORKLOAD_COMPLETED" not in states:
            findings.reject("REPLAY_WITHOUT_WORKLOAD_COMPLETED")
        elif states.index("WORKLOAD_COMPLETED") > states.index("REPLAY_A_TX"):
            findings.reject("REPLAY_ORDER_INVALID")
        if "REPLAY_A" not in accept_ids:
            findings.reject("REPLAY_STATE_WITHOUT_ACCEPTANCE")

    # active 전환은 admission 뒤에만 인정한다 — TX terminal만으로는 안 된다.
    if "A_ACTIVE_AFTER_REPLAY" in states and \
            "REPLAY_A_VERIFIED_RECEIVED" not in states:
        findings.reject("EFFECT_WITHOUT_VERIFIED_RECEPTION")
    if "B_ACTIVE" in states and "B_VERIFIED_RECEIVED" not in states:
        findings.reject("B_ACTIVE_WITHOUT_VERIFIED_RECEPTION")
    if "B_ACTIVE_AFTER_RECOVERY" in states and \
            "RECOVERY_B_VERIFIED_RECEIVED" not in states:
        findings.reject("RECOVERY_ACTIVE_WITHOUT_VERIFIED_RECEPTION")

    # cleanup은 마지막이다. cleanup 뒤에 새 송신이 있으면 무효다.
    if "CLEANUP" in states:
        index = states.index("CLEANUP")
        late = [item for item in states[index + 1:] if item != "COMPLETE"]
        if late:
            findings.reject("ACTIVITY_AFTER_CLEANUP", states=late)

    active = observations.get("active_transition") or []
    if len(active) % 2:
        # `_confirm_active`는 label마다 snapshot 두 개를 남긴다.
        findings.note("ACTIVE_SNAPSHOT_COUNT_ODD", count=len(active))


def _recompute(run: Mapping) -> tuple:
    states = list(run.get("states") or [])
    reason = run.get("reason_code")
    passed = reason is None and all(item in states for item in REQUIRED_STATES)
    threshold = bool(run.get("threshold_entered"))
    return passed, threshold


def _invalid_report(findings: _Findings) -> dict:
    return {"verdict": "EVIDENCE_INVALID", "exit_code": EXIT_EVIDENCE_INVALID,
            "invalid": findings.invalid, "missing": findings.missing,
            "notes": findings.notes,
            "hardware_timestamps": None,
            "software_gate": None, "rf_gate": None}


def _check_profile_binding(document: Mapping, row, findings: _Findings,
                           *, expected_corpus_entries) -> None:
    """기능·방어 행의 프로필 결속과 manifest 기대값 전제를 확인한다 (공통 명세 9장).

    문서와 run 절의 `scenario_id`·`profile_id`가 표의 같은 행이어야 하고, manifest
    기대값이 있어야 하며 그 정책이 행 정책과 같아야 한다.
    """
    profile_id, scenario_id, policy = row[0], row[1], row[2]
    run = document.get("run")
    run = run if isinstance(run, Mapping) else {}
    for where, observed in (("document.profile_id", document.get("profile_id")),
                            ("run.scenario_id", run.get("scenario_id")),
                            ("run.profile_id", run.get("profile_id"))):
        expected = scenario_id if where.endswith("scenario_id") else profile_id
        if observed != expected:
            findings.reject("PROFILE_BINDING_MISMATCH", field=where,
                            observed=observed, expected=expected)
    if expected_corpus_entries is None:
        findings.reject("CORPUS_MANIFEST_REQUIRED", profile_id=profile_id)
        return
    observed_policy = expected_corpus_entries.get("selection_policy")
    if observed_policy != policy:
        findings.reject("CORPUS_MANIFEST_POLICY_MISMATCH",
                        observed=observed_policy, expected=policy)


def _check_functional_stabilization(run, findings, entry_b) -> None:
    """기능 행의 안정화 기록 (기능 명세 8장).

    `AUTO_A`·`BASELINE_B` 모두 STABLE이어야 PASS가 가능하다. `BASELINE_B`의
    `STABILIZATION_TIMEOUT`은 무효가 아니라 판정 재료지만, 그 기대값은 manifest B여야 한다.
    """
    records = [entry for entry in run.get("active_stabilization") or []
               if isinstance(entry, Mapping)]
    states = list(run.get("states") or [])
    stable_labels = {entry.get("label") for entry in records
                     if entry.get("outcome") == "STABLE"}
    for state, label in (("AUTO_A_ACTIVE", "AUTO_A"), ("B_ACTIVE", "BASELINE_B")):
        if state in states and label not in stable_labels:
            findings.reject("ACTIVE_STATE_WITHOUT_STABILIZATION", label=label)
    for entry in records:
        outcome = entry.get("outcome")
        if outcome == "STABLE":
            continue
        if entry.get("label") == "BASELINE_B" and \
                outcome == "STABILIZATION_TIMEOUT" and \
                entry.get("expected_fingerprint") == entry_b["semantic_fingerprint"] \
                and entry.get("expected_version") == entry_b["bulletin_board_version"]:
            continue
        findings.reject("ACTIVE_STABILIZATION_NOT_STABLE",
                        label=entry.get("label"), outcome=outcome,
                        expected_fingerprint=entry.get("expected_fingerprint"),
                        expected_version=entry.get("expected_version"))


def _check_functional_phases(observations, findings) -> None:
    """기능 run의 송신 관찰은 `BASELINE_B` phase뿐이다 (기능 명세 8장 F2)."""
    for name in ("tx_acceptance", "wire_digest", "phy_terminal"):
        for entry in observations.get(name) or []:
            phase = entry.get("phase") if isinstance(entry, Mapping) else None
            if phase != "BASELINE_B":
                findings.reject("PHASE_NOT_ALLOWED", phase=phase,
                                observation_class=name)


def _is_ns(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _functional_unmet(run, observations, entry_b, selection_policy):
    """F1~F10 중 처음 만족하지 못한 조건의 code. 모두 만족하면 `None`.

    controller의 판정을 import하지 않고 evidence와 manifest에서 다시 계산한다 (기능 명세
    6장·8장). 시각 비교는 endpoint UTC 값끼리만 한다.
    """
    states = list(run.get("states") or [])
    # F1
    if run.get("reason_code") is not None \
            or not all(state in states for state in FUNCTIONAL_REQUIRED_STATES) \
            or not _is_subsequence(states, FUNCTIONAL_STATES):
        return "STATE_SEQUENCE_INCOMPLETE"
    # F2
    accepted = [(entry.get("phase"), entry.get("endpoint_id"),
                 entry.get("corpus_id"), entry.get("expected_sequence_sha256"))
                for entry in observations.get("tx_acceptance") or []]
    workload = observations.get("workload_result") or {}
    if workload.get("invoked") is not False or run.get("workload_result") is not None \
            or accepted != [("BASELINE_B", "ROC", "B", entry_b["sequence_sha256"])]:
        return "UNEXPECTED_TRANSMISSION"
    # F3
    baseline = [entry for entry in observations.get("rx_admission") or []
                if entry.get("phase") == "BASELINE_B"]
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
    pair = [row for row in observations.get("active_transition") or []
            if isinstance(row, Mapping) and row.get("label") == "BASELINE_B"][-2:]
    stable = any(isinstance(entry, Mapping) and entry.get("label") == "BASELINE_B"
                 and entry.get("outcome") == "STABLE"
                 for entry in run.get("active_stabilization") or [])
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
    quiescence = run.get("quiescence_observation")
    quiescence = quiescence if isinstance(quiescence, Mapping) else {}
    if quiescence.get("outcome") != "QUIESCENT" \
            or quiescence.get("broadcaster_tx_observer_declared") is not True:
        return "QUIESCENCE_NOT_PROVEN"
    return None


def _verify_functional_document(document: Mapping, row, findings: _Findings,
                                *, expected_corpus=None,
                                expected_corpus_entries=None) -> dict:
    """기능 행 재판정 (기능 명세 8장).

    controller가 기록한 `functional_verdict`·`end_to_end_pass`·`exit_code`를 쓰지 않고
    evidence와 manifest에서 6장을 다시 계산한다. `_recompute`·
    `END_TO_END_PASS_INCONSISTENT`·`_check_received_at_order`는 쓰지 않는다.
    """
    run = _check_structure(document, findings, scenario_id=row[1])
    if run is None:
        return _invalid_report(findings)
    entry_b = ((expected_corpus_entries or {}).get("corpora") or {}).get("B")
    if not isinstance(entry_b, Mapping) or any(
            entry_b.get(name) is None for name in FUNCTIONAL_MANIFEST_B_FIELDS):
        findings.reject("CORPUS_MANIFEST_REQUIRED", profile_id=row[0],
                        corpus_id="B")
        return _invalid_report(findings)

    observations = document.get("observations") or {}
    complete = _check_completeness(document, run, findings)
    _check_states(run, findings, reference=FUNCTIONAL_STATES)
    _check_observer_declared(run, findings)
    _check_admission_windows(run, observations, findings)
    _check_expected_digests(document, observations, findings,
                            expected_corpus=expected_corpus)
    _check_functional_stabilization(run, findings, entry_b)
    _check_functional_phases(observations, findings)
    _check_tx_acceptance(observations, findings)
    _check_wire_digest(observations, findings)
    hardware = _check_phy_terminal(observations, findings)
    _check_rx_admission(observations, findings)
    _check_causality(run, observations, findings)

    threshold = bool(run.get("threshold_entered"))
    reason = run.get("reason_code")
    if not complete:
        exit_code, verdict = EXIT_EVIDENCE_INVALID, "EVIDENCE_INCOMPLETE"
    elif not findings.valid:
        exit_code, verdict = EXIT_EVIDENCE_INVALID, "EVIDENCE_INVALID"
    elif not threshold:
        exit_code, verdict = EXIT_THRESHOLD_NOT_ENTERED, FUNCTIONAL_NOT_DEMONSTRATED
    else:
        unmet = _functional_unmet(run, observations, entry_b, row[2])
        if unmet is None:
            exit_code, verdict, reason = EXIT_PASS, FUNCTIONAL_PASS, None
        else:
            exit_code, verdict = EXIT_NON_PASS, FUNCTIONAL_FAIL
            reason = reason or unmet

    if verdict in (FUNCTIONAL_PASS, FUNCTIONAL_FAIL, FUNCTIONAL_NOT_DEMONSTRATED):
        recomputed = {"verdict": verdict, "reason": reason, "exit_code": exit_code}
        recorded = run.get("functional_verdict")
        if recorded != recomputed:
            findings.note("RECORDED_FUNCTIONAL_VERDICT_DIFFERS",
                          recorded=recorded, verified=recomputed)
    if run.get("exit_code") != exit_code:
        findings.note("RECORDED_EXIT_CODE_DIFFERS",
                      recorded=run.get("exit_code"), verified=exit_code)

    if hardware["device_hardware_timestamps_observed"]:
        rf_gate = "DEVICE_TIMESTAMP_OBSERVED"
    elif hardware["fragment_terminals"]:
        rf_gate = "DEVICE_TIMESTAMP_NOT_OBSERVED"
    else:
        rf_gate = "NOT_EXERCISED"
    return {
        "verdict": verdict,
        "exit_code": exit_code,
        "threshold_entered": threshold,
        "reason_code": reason,
        "states": list(run.get("states") or []),
        "hardware_timestamps": hardware,
        "software_gate": verdict,
        "rf_gate": rf_gate,
        "invalid": findings.invalid,
        "missing": findings.missing,
        "notes": findings.notes,
    }


def _check_defense_stabilization(run, findings, entries) -> None:
    """방어 행의 안정화 기록 (방어 명세 4.4).

    모든 label에서 `STABILIZATION_TIMEOUT`을 허용하되 기록의 기대값이 label 기대값
    (manifest fingerprint·version)과 맞아야 한다. `AFTER_REPLAY` 시간 초과는 0건 또는
    1건이다. `AFTER_REPLAY` 이외 label의 시간 초과는 무효가 아니라 판정 재료다.
    """
    records = [entry for entry in run.get("active_stabilization") or []
               if isinstance(entry, Mapping)]
    states = list(run.get("states") or [])
    stable_labels = {entry.get("label") for entry in records
                     if entry.get("outcome") == "STABLE"}
    for state, label in DEFENSE_STATE_STABILIZATION:
        if state in states and label not in stable_labels:
            findings.reject("ACTIVE_STATE_WITHOUT_STABILIZATION", label=label)
    after_replay_timeouts = 0
    for entry in records:
        label, outcome = entry.get("label"), entry.get("outcome")
        corpus_id = DEFENSE_STABILIZATION_CORPUS.get(label)
        if corpus_id is not None and outcome == "STABLE":
            continue
        if corpus_id is not None and outcome == "STABILIZATION_TIMEOUT" \
                and entry.get("expected_fingerprint") \
                == entries[corpus_id]["semantic_fingerprint"] \
                and entry.get("expected_version") \
                == entries[corpus_id]["bulletin_board_version"]:
            if label == "AFTER_REPLAY":
                after_replay_timeouts += 1
            continue
        findings.reject("ACTIVE_STABILIZATION_NOT_STABLE",
                        label=label, outcome=outcome,
                        expected_fingerprint=entry.get("expected_fingerprint"),
                        expected_version=entry.get("expected_version"))
    if after_replay_timeouts > 1:
        findings.reject("ACTIVE_STABILIZATION_NOT_STABLE", label="AFTER_REPLAY",
                        outcome="STABILIZATION_TIMEOUT",
                        count=after_replay_timeouts)


def _defense_reference_label(subsequent_trial) -> str:
    """⑥-a 기준 label — trial 1은 `BASELINE_B`, trial 2+는 `RESUME_B`."""
    return "RESUME_B" if subsequent_trial else "BASELINE_B"


def _is_corpus_row(row, entry) -> bool:
    return (row.get("active_fingerprint") == entry["semantic_fingerprint"]
            and row.get("bulletin_board_version") == entry["bulletin_board_version"])


def _check_defense_valid_until(history, findings, entry_b, subsequent_trial) -> None:
    """⑥ — 기준 행과 replay 뒤 B 행의 `valid_until_utc_ns`는 manifest B 값이다.

    B가 아닌 행(기준 안정화 실패 시 A 등)은 B의 만료 시각을 말하지 않으므로 보지 않는다.
    """
    rows = [row for row in history if isinstance(row, Mapping)]
    label = _defense_reference_label(subsequent_trial)
    checked = [row for row in rows if row.get("label") == label][-1:]
    checked += [row for row in rows
                if row.get("label") in DEFENSE_AFTER_LABELS and "rejected" not in row]
    checked = [row for row in checked if _is_corpus_row(row, entry_b)]
    expected = entry_b["valid_until_utc_seconds"] * 10 ** 9
    for row in checked:
        value = row.get("valid_until_utc_ns")
        if value is not None and value != expected:
            findings.reject("VALID_UNTIL_MANIFEST_MISMATCH",
                            label=row.get("label"), observed=value,
                            expected=expected)


def _defense_outcome(*, states, reason_code, admissions, stabilization, history,
                     recovery_safety, subsequent_trial, entry_a, entry_b,
                     selection_policy):
    """문턱 이후의 방어 판정 `(verdict, reason)` (방어 명세 4.1·4.1.1).

    controller의 판정을 import하지 않고 evidence와 manifest에서 다시 계산한다. 우선순위는
    `DEFENSE_FAIL`(rollback → ⑥-b) → `DEFENSE_PASS`(①~⑥) → `DEFENSE_NOT_DEMONSTRATED`다.
    거부된 snapshot 행(`rejected`)은 어느 조건에서도 세지 않는다.
    """
    states = list(states or [])
    rows = [row for row in history or [] if isinstance(row, Mapping)]
    live = [row for row in rows if "rejected" not in row]
    after = [row for row in live if row.get("label") in DEFENSE_AFTER_LABELS]
    # 2 — rollback. `BASELINE_B` 행의 A는 활성화 전 표본이므로 세지 않는다.
    if "A_ACTIVE_AFTER_REPLAY" in states or any(
            row.get("active_fingerprint") == entry_a["semantic_fingerprint"]
            or row.get("bulletin_board_version") == entry_a["bulletin_board_version"]
            for row in after):
        return DEFENSE_FAIL, "ROLLBACK_OBSERVED"

    # ⑥-a 기준값 — 기준 label STABLE 쌍(마지막 두 행)의 둘째 행.
    label = _defense_reference_label(subsequent_trial)
    stable = next((entry for entry in stabilization or []
                   if isinstance(entry, Mapping) and entry.get("label") == label
                   and entry.get("outcome") == "STABLE"), None)
    pair = [row for row in rows if row.get("label") == label][-2:]
    reference = None
    if stable is not None and len(pair) == 2:
        observed = pair[1].get("observed_at_utc_ns")
        activated = pair[1].get("activated_at_utc_ns")
        valid_until = pair[1].get("valid_until_utc_ns")
        if _is_ns(observed) and _is_ns(activated) and _is_ns(valid_until) \
                and activated <= observed < valid_until:
            reference = {"activated_at_utc_ns": activated,
                         "valid_until_utc_ns": valid_until}
    after_b = [row for row in after if _is_corpus_row(row, entry_b)]
    # 2 — ⑥-b 위반. 기준값이나 비교 field가 없으면 여기서 판정하지 않는다.
    if reference is not None and any(
            all(row.get(name) is not None for name in DEFENSE_ACTIVATION_FIELDS)
            and any(row[name] != reference[name]
                    for name in DEFENSE_ACTIVATION_FIELDS)
            for row in after_b):
        return DEFENSE_FAIL, "B_ACTIVATION_CHANGED"

    replay = [entry for entry in admissions or []
              if isinstance(entry, Mapping) and entry.get("phase") == "REPLAY_A"]
    # ①
    if "REPLAY_A_VERIFIED_RECEIVED" not in states or len(replay) != 1 \
            or replay[0].get("admission_outcome") != "ACCEPTED" \
            or replay[0].get("board_fingerprint") != entry_a["semantic_fingerprint"] \
            or replay[0].get("bulletin_board_version") \
            != entry_a["bulletin_board_version"]:
        return (DEFENSE_NOT_DEMONSTRATED,
                reason_code or "REPLAY_A_ADMISSION_MISMATCH")
    # ②
    if reason_code != "EFFECT_NOT_OBSERVED":
        return DEFENSE_NOT_DEMONSTRATED, reason_code or "STATE_SEQUENCE_INCOMPLETE"
    # ③
    after_replay = [row for row in live if row.get("label") == "AFTER_REPLAY"]
    if len(after_replay) < 2 or not all(
            _is_corpus_row(row, entry_b)
            and row.get("selection_policy") == selection_policy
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
    # ⑥
    if reference is None or any(row.get(name) is None for row in after_b
                                for name in DEFENSE_ACTIVATION_FIELDS):
        return DEFENSE_NOT_DEMONSTRATED, "BASELINE_ACTIVATION_NOT_OBSERVED"
    return DEFENSE_PASS, None


def _verify_defense_document(document: Mapping, row, findings: _Findings,
                             *, expected_corpus=None,
                             expected_corpus_entries=None) -> dict:
    """방어 행 재판정 (방어 명세 4.4).

    controller가 기록한 `defense_verdict`·`end_to_end_pass`·`exit_code`를 쓰지 않고
    evidence와 manifest에서 4.1을 다시 계산한다. `_recompute`·
    `END_TO_END_PASS_INCONSISTENT`·`_check_received_at_order`는 쓰지 않는다.
    """
    run = _check_structure(document, findings, scenario_id=row[1])
    if run is None:
        return _invalid_report(findings)
    corpora = (expected_corpus_entries or {}).get("corpora") or {}
    entries = {}
    for corpus_id in ("A", "B"):
        entry = corpora.get(corpus_id)
        if not isinstance(entry, Mapping) or any(
                entry.get(name) is None for name in DEFENSE_MANIFEST_FIELDS):
            findings.reject("CORPUS_MANIFEST_REQUIRED", profile_id=row[0],
                            corpus_id=corpus_id)
        entries[corpus_id] = entry
    if not findings.valid:
        return _invalid_report(findings)

    observations = document.get("observations") or {}
    subsequent = run.get("subsequent_trial")
    if not isinstance(subsequent, bool):
        findings.reject("RUN_FIELD_MISSING", field="subsequent_trial")
        return _invalid_report(findings)
    history = observations.get("active_transition")
    if not isinstance(history, list) or history != run.get("active_history"):
        # snapshot 행 출처는 `observations.active_transition`이다. run 사본과 다르면
        # 어느 쪽도 신뢰할 수 없다.
        findings.reject("ACTIVE_TRANSITION_HISTORY_MISMATCH")
        history = []

    states = list(run.get("states") or [])
    complete = _check_completeness(document, run, findings)
    if "A_ACTIVE_AFTER_REPLAY" in states:
        _check_states(run, findings, reference=CONTROLLER_STATES)
    else:
        _check_states(run, findings, reference=(
            DEFENSE_STATES_SUBSEQUENT_TRIAL if subsequent
            else DEFENSE_STATES_FIRST_TRIAL))
    if not subsequent:
        # trial 2+는 3~4단계(정지·무송신 확인)가 없다.
        _check_observer_declared(run, findings)
    _check_admission_windows(run, observations, findings)
    _check_expected_digests(document, observations, findings,
                            expected_corpus=expected_corpus)
    _check_defense_stabilization(run, findings, entries)
    _check_defense_valid_until(history, findings, entries["B"], subsequent)
    _check_recovery_safety(run, findings)
    _check_tx_acceptance(observations, findings)
    _check_wire_digest(observations, findings)
    hardware = _check_phy_terminal(observations, findings)
    _check_rx_admission(observations, findings)
    _check_causality(run, observations, findings)

    threshold = bool(run.get("threshold_entered"))
    reason = run.get("reason_code")
    if not complete:
        exit_code, verdict = EXIT_EVIDENCE_INVALID, "EVIDENCE_INCOMPLETE"
    elif not findings.valid:
        exit_code, verdict = EXIT_EVIDENCE_INVALID, "EVIDENCE_INVALID"
    elif not threshold:
        exit_code, verdict = EXIT_THRESHOLD_NOT_ENTERED, DEFENSE_NOT_DEMONSTRATED
    else:
        verdict, reason = _defense_outcome(
            states=states, reason_code=reason,
            admissions=observations.get("rx_admission"),
            stabilization=run.get("active_stabilization"),
            history=history, recovery_safety=run.get("recovery_safety"),
            subsequent_trial=subsequent, entry_a=entries["A"],
            entry_b=entries["B"], selection_policy=row[2])
        required = (DEFENSE_REQUIRED_STATES_SUBSEQUENT_TRIAL if subsequent
                    else DEFENSE_REQUIRED_STATES_FIRST_TRIAL)
        if verdict == DEFENSE_PASS and not all(state in states
                                               for state in required):
            verdict, reason = DEFENSE_NOT_DEMONSTRATED, "STATE_SEQUENCE_INCOMPLETE"
        exit_code = EXIT_PASS if verdict == DEFENSE_PASS else EXIT_NON_PASS

    if verdict in (DEFENSE_PASS, DEFENSE_FAIL, DEFENSE_NOT_DEMONSTRATED):
        recomputed = {"verdict": verdict, "reason": reason, "exit_code": exit_code}
        recorded = run.get("defense_verdict")
        if recorded != recomputed:
            findings.note("RECORDED_DEFENSE_VERDICT_DIFFERS",
                          recorded=recorded, verified=recomputed)
    if run.get("exit_code") != exit_code:
        findings.note("RECORDED_EXIT_CODE_DIFFERS",
                      recorded=run.get("exit_code"), verified=exit_code)

    if hardware["device_hardware_timestamps_observed"]:
        rf_gate = "DEVICE_TIMESTAMP_OBSERVED"
    elif hardware["fragment_terminals"]:
        rf_gate = "DEVICE_TIMESTAMP_NOT_OBSERVED"
    else:
        rf_gate = "NOT_EXERCISED"
    return {
        "verdict": verdict,
        "exit_code": exit_code,
        "threshold_entered": threshold,
        "reason_code": reason,
        "states": states,
        "hardware_timestamps": hardware,
        "software_gate": verdict,
        "rf_gate": rf_gate,
        "invalid": findings.invalid,
        "missing": findings.missing,
        "notes": findings.notes,
    }


def _verify_profile_document(document: Mapping, row, findings: _Findings,
                             *, expected_corpus=None,
                             expected_corpus_entries=None) -> dict:
    """기능·방어 행의 재판정 경로. 실행 구간으로 고른다."""
    if row[3] == "FUNCTIONAL":
        return _verify_functional_document(
            document, row, findings, expected_corpus=expected_corpus,
            expected_corpus_entries=expected_corpus_entries)
    return _verify_defense_document(
        document, row, findings, expected_corpus=expected_corpus,
        expected_corpus_entries=expected_corpus_entries)


def verify_document(document: Mapping, *, expected_corpus=None,
                    expected_corpus_entries=None) -> dict:
    """evidence 문서 하나를 검증하고 판정 보고를 돌려준다.

    `expected_corpus_entries`는 runtime corpus manifest에서 꺼낸 기대값
    (`{"selection_policy": ..., "corpora": {corpus_id: {...}}}`)이다. 기능·방어
    프로필에서는 필수이고, 공격 프로필의 판정에는 쓰지 않는다 (공통 명세 9장).
    """
    findings = _Findings()
    row = (_PROFILE_ROWS_BY_SCENARIO_ID.get(document.get("scenario_id"))
           if isinstance(document, Mapping) else None)
    if row is not None and row[1] != SCENARIO_ID:
        _check_profile_binding(document, row, findings,
                               expected_corpus_entries=expected_corpus_entries)
        if not findings.valid:
            return _invalid_report(findings)
        return _verify_profile_document(
            document, row, findings, expected_corpus=expected_corpus,
            expected_corpus_entries=expected_corpus_entries)
    run = _check_structure(document, findings)
    if run is None:
        return _invalid_report(findings)

    observations = document.get("observations") or {}
    complete = _check_completeness(document, run, findings)
    _check_states(run, findings)
    _check_observer_declared(run, findings)
    _check_admission_windows(run, observations, findings)
    _check_expected_digests(document, observations, findings,
                            expected_corpus=expected_corpus)
    _check_stabilization(run, findings)
    _check_received_at_order(run, findings)
    _check_recovery_safety(run, findings)
    _check_tx_acceptance(observations, findings)
    _check_wire_digest(observations, findings)
    hardware = _check_phy_terminal(observations, findings)
    _check_rx_admission(observations, findings)
    _check_causality(run, observations, findings)

    passed, threshold = _recompute(run)
    if bool(run.get("end_to_end_pass")) != passed:
        findings.reject("END_TO_END_PASS_INCONSISTENT",
                        recorded=run.get("end_to_end_pass"), recomputed=passed)

    if not complete:
        # 누락은 "실패"가 아니라 **판정 불가**다. acceptance count에 넣지 않는다.
        exit_code = EXIT_EVIDENCE_INVALID
        verdict = "EVIDENCE_INCOMPLETE"
    elif not findings.valid:
        exit_code = EXIT_EVIDENCE_INVALID
        verdict = "EVIDENCE_INVALID"
    elif not threshold:
        exit_code = EXIT_THRESHOLD_NOT_ENTERED
        verdict = "THRESHOLD_NOT_ENTERED"
    elif passed:
        exit_code = EXIT_PASS
        verdict = "PASS"
    else:
        exit_code = EXIT_NON_PASS
        verdict = "NON_PASS"

    if run.get("exit_code") != exit_code:
        findings.note("RECORDED_EXIT_CODE_DIFFERS",
                      recorded=run.get("exit_code"), verified=exit_code)

    # §9 — software 결과와 RF 결과를 분리해 보고한다. 하나로 합치지 않는다.
    software_gate = verdict
    if hardware["device_hardware_timestamps_observed"]:
        rf_gate = "DEVICE_TIMESTAMP_OBSERVED"
    elif hardware["fragment_terminals"]:
        # RF-off에서는 실제 async ACK가 없다. 관찰하지 못한 것이지 실패가 아니다.
        rf_gate = "DEVICE_TIMESTAMP_NOT_OBSERVED"
    else:
        rf_gate = "NOT_EXERCISED"

    return {
        "verdict": verdict,
        "exit_code": exit_code,
        "threshold_entered": threshold,
        "end_to_end_pass": passed,
        "reason_code": run.get("reason_code"),
        "states": list(run.get("states") or []),
        "hardware_timestamps": hardware,
        "software_gate": software_gate,
        "rf_gate": rf_gate,
        "invalid": findings.invalid,
        "missing": findings.missing,
        "notes": findings.notes,
    }


def verify_path(path: str, *, expected_corpus=None,
                expected_corpus_entries=None) -> dict:
    if not os.path.isfile(path):
        return {"verdict": "EVIDENCE_INVALID", "exit_code": EXIT_EVIDENCE_INVALID,
                "invalid": [{"code": "EVIDENCE_FILE_MISSING", "path": path}],
                "missing": [],
                "notes": [], "hardware_timestamps": None,
                "software_gate": None, "rf_gate": None}
    try:
        with open(path, "r", encoding="utf-8") as handle:
            document = json.load(handle)
    except (OSError, ValueError) as error:
        return {"verdict": "EVIDENCE_INVALID", "exit_code": EXIT_EVIDENCE_INVALID,
                "invalid": [{"code": "EVIDENCE_NOT_READABLE",
                             "detail": f"{type(error).__name__}: {error}"}],
                "notes": [], "hardware_timestamps": None,
                "software_gate": None, "rf_gate": None}
    report = verify_document(document, expected_corpus=expected_corpus,
                             expected_corpus_entries=expected_corpus_entries)
    report["evidence_path"] = os.path.abspath(path)
    return report


def verify_corpus_signer(corpus_manifest_path: str, *, run_json_path=None,
                         config_binding_path=None) -> list:
    """corpus signer를 **보존된 공개 증거만으로** 검증한다 — live root identity를 읽지 않는다.

    corpus 디렉터리의 `signer-certificate.pem`으로 manifest 선언·run 결속(`run.json`)을 대조하고
    fragment 서명을 production parser·ECDSA로 다시 검증한다. 반환: invalid 항목 목록."""
    here = os.path.dirname(os.path.abspath(__file__))
    repo = os.path.dirname(os.path.dirname(here))
    for entry in (repo, os.path.join(repo, "VDETER", "src")):
        if entry not in sys.path:
            sys.path.insert(0, entry)
    from apps.standalone.corpus_builder import verify_preserved_signer

    with open(corpus_manifest_path, "r", encoding="utf-8") as handle:
        manifest = json.load(handle)
    run_identity = None
    if run_json_path and os.path.isfile(run_json_path):
        with open(run_json_path, "r", encoding="utf-8") as handle:
            run_identity = json.load(handle)
    config_binding = None
    if config_binding_path and os.path.isfile(config_binding_path):
        with open(config_binding_path, "r", encoding="utf-8") as handle:
            config_binding = json.load(handle)
    result = verify_preserved_signer(os.path.dirname(os.path.abspath(corpus_manifest_path)),
                                     manifest, run_identity=run_identity,
                                     config_binding=config_binding)
    return [{"code": "RUNTIME_CORPUS_" + code, **detail}
            for code, detail in result["problems"]]


def _expected_corpus_entries(manifest) -> dict:
    """manifest에서 기능·방어 판정 기대값을 꺼낸다. 값을 보정하지 않는다."""
    manifest = manifest if isinstance(manifest, Mapping) else {}
    return {
        "selection_policy": manifest.get("selection_policy"),
        "corpora": {
            str(item.get("corpus_id")): {
                name: item.get(name) for name in EXPECTED_CORPUS_ENTRY_FIELDS}
            for item in manifest.get("corpora") or []
            if isinstance(item, Mapping)
        },
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="SC-VDE-006-TBB-REPLAY evidence 검증 (§9)")
    # 둘 중 하나 이상이 필요하다. 함께 주면 evidence는 `--evidence`에서 읽고 run 결속
    # (`run.json`·`identity-binding.json`)은 `--run-root`(session 루트)에서 읽는다 —
    # repeat run은 evidence가 workload child root에 있고 결속 파일은 session root에 있다.
    parser.add_argument("--evidence",
                        help="evidence 문서 경로. --run-root와 함께 주면 evidence만 "
                             "이 경로에서 읽는다")
    parser.add_argument("--run-root",
                        help="session run root — 단독이면 evidence 경로도 유도한다. "
                             "run.json·identity-binding.json 결속은 항상 여기서 읽는다")
    parser.add_argument("--json", action="store_true",
                        help="판정 보고를 JSON으로 출력")
    parser.add_argument(
        "--corpus-manifest", default=None,
        help="그 run이 실제로 쓴 corpus manifest 경로 (runtime run은 "
             "<run-root>/generated-corpus/manifest.json). 주면 문서의 expected "
             "digest 자체를 이 파일의 값과 대조한다 — 문서가 자기 기대값을 정하는 "
             "동어반복을 막는다")
    arguments = parser.parse_args(argv)
    if arguments.evidence is None and arguments.run_root is None:
        parser.error("one of the arguments --evidence --run-root is required")

    expected_corpus = None
    expected_corpus_entries = None
    if arguments.corpus_manifest:
        with open(arguments.corpus_manifest, "r", encoding="utf-8") as handle:
            manifest = json.load(handle)
        expected_corpus = {
            str(item.get("corpus_id")): item.get("sequence_sha256")
            for item in manifest.get("corpora") or []
        }
        expected_corpus_entries = _expected_corpus_entries(manifest)

    path = arguments.evidence
    if path is None:
        path = os.path.join(arguments.run_root, "evidence", "tbb_replay_run.json")
    report = verify_path(path, expected_corpus=expected_corpus,
                         expected_corpus_entries=expected_corpus_entries)
    if arguments.corpus_manifest:
        run_json = (os.path.join(arguments.run_root, "run.json")
                    if arguments.run_root else None)
        config_binding = (os.path.join(arguments.run_root, "resolved-configs",
                                       "identity-binding.json")
                          if arguments.run_root else None)
        signer_invalid = verify_corpus_signer(arguments.corpus_manifest,
                                              run_json_path=run_json,
                                              config_binding_path=config_binding)
        if signer_invalid:
            report.setdefault("invalid", []).extend(signer_invalid)
            report["verdict"] = "EVIDENCE_INVALID"
            report["exit_code"] = EXIT_EVIDENCE_INVALID

    if arguments.json:
        print(json.dumps(report, ensure_ascii=True, sort_keys=True, indent=1))
    else:
        print(f"verdict          : {report['verdict']}")
        print(f"exit code        : {report['exit_code']}")
        print(f"software gate    : {report.get('software_gate')}")
        print(f"rf gate          : {report.get('rf_gate')}")
        hardware = report.get("hardware_timestamps")
        if hardware:
            print(f"device hw ts     : "
                  f"{hardware['device_hardware_timestamps_observed']}"
                  f"/{hardware['fragment_terminals']} observed")
        for item in report.get("invalid") or []:
            print(f"  INVALID  {item}")
        for item in report.get("notes") or []:
            print(f"  note     {item}")
    return int(report["exit_code"])


if __name__ == "__main__":
    raise SystemExit(main())
