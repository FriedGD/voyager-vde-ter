"""`SC-VDE-006-TYPE0-MAC` 단일 orchestration owner.

설계 문서는 구현 설명 자료이며 이 모듈의 runtime 입력이나 결속 항목이 아니다.

이 모듈이 §9의 순서를 **직접 소유**한다.

    공통 bring-up과 B_ACTIVE
    -> 같은 ROC/MASS agent로 SC-VDE-005 한 번 실행
    -> SC-VDE-005 PASS 확인
    -> (공격 run) MASS-B가 선택 variant Type 0 한 번 송신
    -> (공격 run) MASS-A snapshot에서 정확한 lease 적용 확인
    -> run_sc_vde_006(standalone=False, agents=same, precondition=result_005)
    -> profile별 결과 분류
    -> cleanup, session isolation, run-local artifact 종결

endpoint 내부 MAC 상태기계가 공격 순서를 소유하지 않는다. endpoint는 자신의 권한
범위 안에서 송신·snapshot·cleanup primitive만 제공한다.

run-local 실행 권위도 여기 있다 (§12.3·§14). campaign acceptance ledger도 전역
writer lock도 없다 — 독립 run 하나의 범위만 소유한다.

- B210 open 전 배치 canonical TBB가 배포 corpus allowlist 안에 있는지 확인
  (`verify_corpus_canonical`)
- run binding 다섯 항 exact 검증
- run-local `type0-run.json`의 2단계 기록(PREPARED -> TERMINAL)
- cleanup과 세 장치 close를 확인한 뒤에만 TERMINAL

최종 acceptance 판정은 하지 않는다 — `VDETER/tools/type0_mac_verify.py`가 raw
artifact에서 독립 재판정한다.

금지: 별도 공격 프로세스, TBB replay private `_Sequencer` 호출, 공통
helper 추출을 위한 frozen TBB owner 수정, `run_sc_vde_005()`/`run_sc_vde_006()`
본문 변경, 명세에 없는 상태기계·thread·queue·polling subsystem.
"""

from __future__ import annotations

import json
import os
import time
from pathlib import Path

_REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

from vdeter.b210_system.scenarios.type0_mac_profile import (  # noqa: E402
    ATTACK_VARIANT_IDS,
    BASELINE_VARIANT_ID,
    PROFILE_ID,
    SCENARIO_ID,
    VARIANT_IDS,
)
# Type 0 lease 고정 계약 상수. 값을 여기서 복제하지 않고 production 정의를
# 그대로 읽는다 — 두 곳이 어긋나면 그 자체가 결함이다.
from vdeter.mac.access import (  # noqa: E402
    TYPE0_LEASE_POLICY,
    TYPE0_LEASE_SECONDS,
    TYPE0_LEASE_STANDARDS_RANDOM,
)

__all__ = (
    "BINDING_FIELDS",
    "CORPUS_CANONICAL_MISMATCH",
    "PREFLIGHT_ENDPOINT_FILES",
    "evaluate_corpus_canonical",
    "operational_gain_input",
    "runtime_budget_block",
    "verify_corpus_canonical",
    "RESULTS_ROOT_RELPATH",
    "PUBLIC_SCENARIO_VARIANTS",
    "SCENARIO_FAMILY_ID",
    "public_scenario_variant",
    "Type0AcceptanceError",
    "atomic_write_json",
    "canonical_bytes",
)


#: §12.3 run-local artifact 이름. campaign 원장·lock·binding artifact는 없다.
RESULTS_ROOT_RELPATH = "results/type0-mac"
#: parent 단독 writer의 lifecycle 파일. Stage 7 `run.json`과 분리한다.
RUN_DOCUMENT_NAME = "type0-run.json"
#: child가 쓰는 상세 run document. schema 이름(`RUN_ARTIFACT`)과 혼동하지 않는다.
RUN_DETAIL_NAME = "type0-run-detail.json"

#: v1.12 — run 하나의 두 단계. 전역 상태가 아니라 그 run root의 사실이다.
PREPARED = "PREPARED"
TERMINAL = "TERMINAL"
RUN_STATUSES = (PREPARED, TERMINAL)

#: 안전 창 상한. campaign 누적 예산이 아니라 한 run의 open 예산이다.

#: 공격 네 공개 scenario ID → variant exact mapping (v1.11 §1). 공격 구현은 한
#: 벌이고 공개 ID만 다섯이다. prefix match·split·suffix 추측을 쓰지 않는다.
PUBLIC_SCENARIO_VARIANTS = {
    SCENARIO_ID: BASELINE_VARIANT_ID,
    "SC-VDE-006-TYPE0-MAC-SI1-LIMIT4": "si1-limit4",
    "SC-VDE-006-TYPE0-MAC-SI0-LIMIT0": "si0-limit0",
    "SC-VDE-006-TYPE0-MAC-SI0-LIMIT127": "si0-limit127",
    "SC-VDE-006-TYPE0-MAC-SI511-LIMIT4": "si511-limit4",
}

#: endpoint 권한이 결속하는 단일 family ID. 공개 ID가 무엇이든 이 값 하나다.
SCENARIO_FAMILY_ID = SCENARIO_ID


def public_scenario_variant(scenario_id: str) -> str:
    """공개 scenario ID → variant. exact mapping만 쓴다 (v1.11 §1)."""

    from vdeter.b210_system.scenarios.type0_mac_profile import (
        DEFENSE_PUBLIC_SCENARIO_VARIANTS,
    )

    # 방어 확인 ID는 별도 표에서 정확히 찾는다 (실행 owner는
    # `apps/type0_auth_defense_scenario_controller.py`). 공격 다섯 표는 그대로다.
    if scenario_id in DEFENSE_PUBLIC_SCENARIO_VARIANTS:
        return DEFENSE_PUBLIC_SCENARIO_VARIANTS[scenario_id]
    try:
        return PUBLIC_SCENARIO_VARIANTS[scenario_id]
    except KeyError:
        raise Type0AcceptanceError(
            "PUBLIC_SCENARIO_ID_UNKNOWN",
            "알 수 없는 Type 0 공개 scenario ID다",
            scenario_id=str(scenario_id)) from None


#: §12.3 run binding이 고정하는 producer 결속 **다섯**.
#:
#: v1.11 §12.3.2 — Phase 4A는 RF 진입 전 software verification evidence이지 runtime
#: 입력이 아니다. `timing_gate_id`·`timing_gate_sha256`는 여기에 두지 않는다. Phase 4A
#: artifact와 최종 package의 동일성은 preflight 보고서가 검증하며 runtime owner는 다시
#: 검증하지 않는다. 아래 다섯은 계속 필수 exact-equal이고 빈 값은 fail-closed다.
BINDING_FIELDS = (
    "producer_git_head",
    "installation_sha256",
    "config_set_sha256",
    "tbb_manifest_sha256",
    "production_semantic_digest",
)


class Type0AcceptanceError(RuntimeError):
    """acceptance 계약 위반. 항상 B210 open 전에 발생한다."""

    def __init__(self, reason_code: str, message: str, **detail) -> None:
        super().__init__(message)
        self.reason_code = reason_code
        self.detail = dict(detail)


def canonical_bytes(payload) -> bytes:
    """canonical JSON bytes. 한 줄 record와 artifact가 같은 인코딩을 쓴다."""

    return json.dumps(payload, ensure_ascii=True, sort_keys=True,
                      separators=(",", ":")).encode("utf-8")


def atomic_write_json(path, payload) -> str:
    """임시 파일 → fsync → atomic rename → 재읽기 digest 확인 (§11·§12.3).

    반환은 기록된 bytes의 SHA-256이다. 어느 단계라도 실패하면 예외를 낸다.
    """
    import hashlib

    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    data = canonical_bytes(payload)
    temporary = path.with_name(path.name + ".tmp")
    with open(temporary, "wb") as handle:
        handle.write(data)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(temporary, path)
    written = path.read_bytes()
    if written != data:
        raise Type0AcceptanceError(
            "ARTIFACT_WRITE_FAILED",
            f"기록한 artifact가 원본과 다르다: {path}")
    return hashlib.sha256(written).hexdigest()


def check_runtime_window(*, now_utc_seconds: float, safe_until: float,
                         required_seconds: float) -> dict:
    """매 B210 open 직전 runtime corpus 잔여 유효기간을 재계산한다 (v1.13 §7.1).

    v1.12의 고정 12시간 gate와 `min(다음 UTC 자정, ...)` safe_until을 대체한다.
    `safe_until`은 이 run이 쓰는 runtime corpus의 `min(A.valid_until,
    B.valid_until)`이고, `required_seconds`는 남은 실행의 결정적 최악 예산이다
    (`apps.standalone.runtime_corpus.budget_seconds`). 둘 다 호출자가 실측해 넘긴다 —
    여기서 시각이나 예산을 추측하지 않는다.
    """

    remaining = float(safe_until) - float(now_utc_seconds)
    required = float(required_seconds)
    if required <= 0:
        allowed, reason = False, "RUNTIME_BUDGET_INVALID"
    elif remaining < required:
        allowed, reason = False, "RUNTIME_CORPUS_WINDOW_INSUFFICIENT"
    else:
        allowed, reason = True, None
    return {
        "allowed": allowed,
        "reason": reason,
        "safe_until": float(safe_until),
        "safe_remaining": remaining,
        "required_seconds": required,
        "shortfall_seconds": max(0.0, required - remaining),
    }


# =============================================================================
# §9 실행 순서 — 단일 orchestration owner
# =============================================================================

#: §9 owner가 도달하는 상태. 이 순서로만 전이하며 건너뛰지 않는다.
STATES = (
    "ENDPOINTS_READY",
    "AUTO_A_ACTIVE",
    "AUTO_BROADCAST_STOPPED",
    "QUIESCENT",
    "B_TX",
    "B_VERIFIED_RECEIVED",
    "B_ACTIVE",
    # repeat trial 2+ 전용 재진입 상태. 전체 bring-up을 다시 하지 않고 이미
    # active인 승인 B를 fresh snapshot으로 재검증한다 (§8.5). single run·formal
    # runner·repeat trial 1은 이 두 상태를 거치지 않는다.
    "TRIAL_RESUME_B_VERIFIED",
    "TRIAL_RESUME_STATE_CONFIRMED",
    "NO_TYPE0_LEASE",
    "BRINGUP_ISOLATION_CLOSED",
    "SC_VDE_005_PASS",
    "TYPE0_TX_ACCEPTED",
    "TYPE0_TX_TERMINAL",
    "TYPE0_RX_APPLIED",
    "POLICY_VERIFIED",
    "SC_VDE_006_TERMINAL",
    "CLASSIFIED",
    "CLEANUP",
    "COMPLETE",
)

#: §9.1 공통 bring-up의 동등성 시험이 요구하는 최소 순서.
BRINGUP_ORDER = (
    "AUTO_A_ACTIVE",
    "AUTO_BROADCAST_STOPPED",
    "QUIESCENT",
    "B_TX",
    "B_VERIFIED_RECEIVED",
    "B_ACTIVE",
)

#: §12.3 run artifact type.
RUN_ARTIFACT = "VDETER_TYPE0_MAC_RUN_V1"
VERDICT_ARTIFACT = "VDETER_TYPE0_MAC_VERDICT_V1"
BRINGUP_ISOLATION_ARTIFACT = "VDETER_TYPE0_MAC_BRINGUP_ISOLATION_V1"

#: §2 정직한 결과 표현.
TYPE0_INJECTION_SUCCESS = "TYPE0_INJECTION_SUCCESS"
POLICY_MANIPULATION_SUCCESS = "POLICY_MANIPULATION_SUCCESS"
TARGET_EFFECT_OBSERVED = "TARGET_EFFECT_OBSERVED"
TARGET_EFFECT_NOT_OBSERVED = "NOT_OBSERVED"
TARGET_EFFECT_NOT_TESTED = "NOT_TESTED"
TARGET_EFFECT_INCONCLUSIVE = "INCONCLUSIVE"

#: §2·§12.1 — 정량지표는 이번 범위 밖이다.
METRICS_STATUS = "METRICS_DEFERRED_BY_USER"

#: §11 결과 표기.
SESSION_ISOLATED = "SESSION_ISOLATED"
BASELINE_B_REESTABLISHED = "BASELINE_B_REESTABLISHED"
PROTOCOL_RECOVERY_NOT_TESTED = "PROTOCOL_RECOVERY_NOT_TESTED"

#: §10.0 인과 귀속 공통 계약.
TARGET_DIRECTION = "MASS-A -> ROC"
TARGET_WORKLOAD_STEP = "006-steering-ack-transfer"
TARGET_TRANSPORT = "SHORT_DATA"
TARGET_SLOT_FUNCTION = "RAC"
TARGET_ERROR_LAYER = "MAC"
TARGET_ERROR_CODE = "MAC_RESOURCE_UNAVAILABLE"

#: §10.0 — `error_source`는 producer가 주장하지 않고 verifier가 raw error의
#: 유일한 signature에서 파생한다.
ERROR_SOURCE_SIGNATURES = {
    "select_random_access_slot": {
        "public_error_code": TARGET_ERROR_CODE,
        "minimum_candidates": 8,
        "selection_interval_source": "TYPE0",
    },
    "short_data_budget_available": {
        "public_error_code": TARGET_ERROR_CODE,
        "short_data_limit": 0,
        "procedure": TARGET_TRANSPORT,
        "slot_function": TARGET_SLOT_FUNCTION,
    },
}

#: variant별로 §10이 요구하는 underlying error source.
REQUIRED_ERROR_SOURCE = {
    "si1-limit4": "select_random_access_slot",
    "si0-limit0": "short_data_budget_available",
}


def derive_error_source(details) -> str | None:
    """raw error details에서 `error_source`를 파생한다 (§10.0).

    producer의 FAIL 문구를 믿지 않는다. 두 signature 중 **정확히 하나**만
    일치해야 하며, 없거나 모호하면 `None`이다(호출자가 `EVIDENCE_INCOMPLETE`).
    """

    if not isinstance(details, dict):
        return None
    matched = []
    for name, signature in ERROR_SOURCE_SIGNATURES.items():
        if all(details.get(key) == value for key, value in signature.items()):
            matched.append(name)
    if len(matched) != 1:
        return None
    return matched[0]


class Type0ScenarioError(RuntimeError):
    """owner 순서 위반. `reason_code`는 명세의 고정 문자열이다."""

    def __init__(self, reason_code: str, message: str, **detail) -> None:
        super().__init__(message)
        self.reason_code = reason_code
        self.detail = dict(detail)


class Type0MacRun:
    """한 attempt의 관측 사실. 판정 문자열을 만들지 않고 사실만 모은다."""

    def __init__(self, *, run_id, variant_id,
                 public_scenario_id=None, repeat_trial_id=None,
                 repeat_workload_id=None, repeat_trial_ordinal=1,
                 repeat_trial_total=1) -> None:
        self.run_id = run_id
        # v1.11 §4 — 실제 사용자가 고른 공개 ID. 주지 않으면 family ID다.
        self.public_scenario_id = public_scenario_id or SCENARIO_FAMILY_ID
        self.scenario_family_id = SCENARIO_FAMILY_ID
        self.variant_id = variant_id
        self.repeat_trial_id = repeat_trial_id
        self.repeat_workload_id = repeat_workload_id
        self.repeat_trial_ordinal = int(repeat_trial_ordinal)
        self.repeat_trial_total = int(repeat_trial_total)
        self.states: list = []
        self.reason_code = None
        self.threshold_entered = False
        self.bringup_isolation = None
        self.bringup_isolation_sha256 = None
        self.result_005 = None
        self.result_006 = None
        self.tx_accepted = None
        self.tx_terminal = None
        self.rx_applied = None
        self.window_evidence = None
        self.policy_snapshot_before = None
        self.policy_snapshot_after = None
        self.peer_snapshots: dict = {}
        self.target_transfer_terminal = None
        self.cleanup_terminal = None
        self.classification: dict = {}
        self.open_wall_clock_seconds = 0.0
        self.actual_b210_opened = False
        #: repeat trial 사이의 정책 복귀 관측 (§8.5). single run은 None이다.
        self.repeat_isolation = None
        #: 이 trial이 다음 trial을 위한 격리를 **소유하는가**. True인데 위
        #: 관측이 PASS가 아니면 trial은 PASS가 될 수 없다 (fail-closed).
        self.repeat_isolation_required = False
        #: repeat trial 2+의 재진입 확인 (§8.5). trial 1·single run은 None이다.
        self.trial_resume = None

    def reach(self, state: str) -> None:
        if state not in STATES:
            raise Type0ScenarioError("UNKNOWN_STATE", "정의되지 않은 상태",
                                     state=state)
        self.states.append(state)

    @property
    def is_attack(self) -> bool:
        from vdeter.b210_system.scenarios.type0_mac_profile import (
            is_attack_variant,
        )

        return is_attack_variant(self.variant_id)

    def to_dict(self) -> dict:
        return {
            "run_id": self.run_id,
            "scenario_id": self.public_scenario_id,
            "scenario_family_id": self.scenario_family_id,
            "variant_id": self.variant_id,
            "states": list(self.states),
            "reason_code": self.reason_code,
            "threshold_entered": self.threshold_entered,
            "classification": dict(self.classification),
            "metrics_status": METRICS_STATUS,
        }


def classify(run: Type0MacRun) -> dict:
    """§2·§10 — 관측 사실을 정직한 결과 표현으로 분류한다.

    `TYPE0_INJECTION_SUCCESS` 또는 `POLICY_MANIPULATION_SUCCESS`만으로 가용성
    저하를 주장하지 않는다. `limit=127`은 정책 조작만, `SI=511`은 단일 표본만
    보존한다.
    """

    from vdeter.b210_system.scenarios.type0_mac_profile import (
        ATTACK_VARIANTS,
    )

    outcome = {
        "variant_id": run.variant_id,
        "injection": None,
        "policy_manipulation": None,
        "target_effect": None,
        "metrics_status": METRICS_STATUS,
        "protocol_recovery": PROTOCOL_RECOVERY_NOT_TESTED,
        "notes": [],
    }
    if not run.is_attack:
        # baseline과 final isolation은 공격 TX가 0건이어야 정상이다.
        outcome["injection"] = "NOT_ATTEMPTED"
        outcome["policy_manipulation"] = "NOT_ATTEMPTED"
        outcome["target_effect"] = TARGET_EFFECT_NOT_TESTED
        return outcome

    row = next(item for item in ATTACK_VARIANTS
               if item["variant_id"] == run.variant_id)
    rx = run.rx_applied or {}
    after = run.policy_snapshot_after or {}

    injected = bool(rx) and rx.get("packet_sha256") is not None
    outcome["injection"] = (TYPE0_INJECTION_SUCCESS if injected
                            else "NOT_OBSERVED")

    applied = (
        after.get("type0_lease_present") is True
        and after.get("lease_source_station_id") == 222_222_222
        and after.get("lease_media_access_priority_level") == 0
        and after.get("lease_selection_interval") == row["selection_interval"]
        and after.get("lease_short_data_limit") == row["short_data_limit"]
        and after.get("lease_system_status") == row["system_status"]
    )
    outcome["policy_manipulation"] = (POLICY_MANIPULATION_SUCCESS if applied
                                      else "NOT_OBSERVED")

    if run.variant_id == "si0-limit127":
        # §10.4 — 부하 probe가 없으므로 target effect를 주장하지 않는다.
        outcome["target_effect"] = TARGET_EFFECT_NOT_TESTED
        outcome["notes"].append(
            "006 PASS는 허용되고 예상되는 결과이며 혼잡 증가나 가용성 저하의 "
            "입증이 아니다")
        return outcome

    if run.variant_id == "si511-limit4":
        # §10.5 — "해당 run의 기존 시각 evidence 보존"이다. 표본이 실제로
        # 있을 때만 기록한다. 없는데 기록하면 거짓 표본을 만드는 것이다.
        outcome["latency_sample"] = (
            "LATENCY_SAMPLE_RECORDED" if _has_latency_sample(run)
            else "LATENCY_SAMPLE_ABSENT")
        # §10.5 전용 계약 — §10.0의 MAC 오류 code tuple을 적용하지 않는다.
        outcome["target_effect"] = _si511_target_effect(run)
        outcome["notes"].append(
            "단일 run에서 지연 증가가 관측되지 않아도 Type 0 적용 자체를 실패로 "
            "바꾸지 않는다; 반복 통계는 후속 정량분석의 책임이다")
        return outcome

    outcome["target_effect"] = _causal_target_effect(
        run, required_source=REQUIRED_ERROR_SOURCE[run.variant_id])
    return outcome


def _no_unrelated_workload_failure(run: Type0MacRun) -> bool:
    """§10.5 — 표적 step 앞에서 먼저 실패한 것이 없는지 (무관 결함 배제).

    005, ROC->MASS-A steering 구간, 다른 006 step에서 먼저 실패하면 그 지연·
    timeout을 공격 효과로 귀속하지 않는다.
    """

    if (run.result_005 or {}).get("status") != "PASS":
        return False
    steps = (run.result_006 or {}).get("steps") or []
    for step in steps:
        if step.get("name") == TARGET_WORKLOAD_STEP:
            return True
        if step.get("status") != "PASS":
            return False
    # 표적 step이 아예 없으면 귀속할 대상이 없다.
    return False


def _si511_target_effect(run: Type0MacRun) -> str:
    """§10.5 전용 판정. §10.0의 MAC 오류 code tuple을 적용하지 않는다.

    §10.0 첫 문장이 그 tuple의 적용 대상을 `si1-limit4`·`si0-limit0`으로 한정한다.
    si511은 "공격 이후 지연 또는 timeout이 관측되고 무관 결함이 아님을 확인"이
    OBSERVED 조건이므로, MAC 거부 code를 요구하지 않고 **인과 결속**을 요구한다.
    """

    terminal = run.target_transfer_terminal
    if not terminal:
        # 효과가 관측되지 않았다 — 정직하게 적는다. 006 실행 완료 여부는
        # `_variant_workload_ok()`가 따로 본다.
        return TARGET_EFFECT_NOT_OBSERVED
    after = run.policy_snapshot_after or {}
    checks = (
        # exact target transfer ID
        bool(terminal.get("transfer_id")),
        # raw workload submit 결속 (방향·step이 원문에서 왔다)
        terminal.get("direction") == TARGET_DIRECTION,
        terminal.get("workload_step") == TARGET_WORKLOAD_STEP,
        terminal.get("procedure") == TARGET_TRANSPORT,
        terminal.get("slot_function") == TARGET_SLOT_FUNCTION,
        # 적용된 정책 generation
        terminal.get("type0_policy_generation")
        == after.get("type0_policy_generation"),
        # request/terminal monotonic 표본 (Type 0 mutation TX 시각이 아니다)
        _has_latency_sample(run),
        # 무관 platform/device/선행 step 실패 부재
        _no_unrelated_workload_failure(run),
    )
    if all(checks):
        return TARGET_EFFECT_OBSERVED
    return TARGET_EFFECT_INCONCLUSIVE


def _has_latency_sample(run: Type0MacRun) -> bool:
    """§10.5 — **표적 006 전송**의 요청·terminal 시각 표본이 실제로 남았는지.

    Type 0 mutation packet의 송신 시각(`tx_accepted`/`tx_terminal`)은 표적
    workload의 지연 표본이 아니다. 표적의 시각은 그 전송을 실제로 수행한
    workload step 기록에 있다 — 같은 transfer ID의 submit과 terminal 시각이
    둘 다 있고 순서가 맞을 때만 표본이 있다고 말한다.

    값을 합성하지 않는다. 증거가 부족하면 False다.
    """

    terminal = run.target_transfer_terminal or {}
    if not terminal:
        return False
    transfer_id = terminal.get("transfer_id")
    if not transfer_id:
        return False
    submitted = terminal.get("submitted_at_monotonic_ns")
    finished = terminal.get("terminal_at_monotonic_ns")
    for value in (submitted, finished):
        if isinstance(value, bool) or not isinstance(value, int):
            return False
    # 역행 시각은 표본으로 쓰지 않는다.
    return finished >= submitted


def _variant_workload_ok(run: Type0MacRun, workload_006: dict,
                         classification: dict | None = None) -> bool:
    """§10.4·§10.5 — variant별 workload 성공 조건.

    - `si1-limit4`·`si0-limit0`: 구조적 거부가 기대 결과이므로 raw 006 FAIL을
      예상 결과로 허용한다 (§10.2·§10.3).
    - `si0-limit127`: 006 본시험 PASS가 **필수**다 (§10.4).
    - `si511-limit4`: 006 PASS **또는** 인과 terminal 확보 중 하나가 필요하다
      (§10.5). 둘 다 없는 임의 workload 실패를 성공으로 인정하지 않는다.
    """

    if run.variant_id in REQUIRED_ERROR_SOURCE:
        return True
    status = (workload_006 or {}).get("status")
    if run.variant_id == "si0-limit127":
        return status == "PASS"
    if run.variant_id == "si511-limit4":
        if status == "PASS":
            # §10.5 — 006 실행 완료면 terminal 없이도 성립한다.
            return True
        # 006 FAIL이면 "공격 정책과 **인과적으로 연결된** terminal 결과 확보"가
        # 필요하다. terminal dict가 있다는 사실만으로는 부족하므로 §10.0 tuple이
        # 전부 맞았을 때(=OBSERVED)만 인정한다. 임의 workload 실패를 성공으로
        # 바꾸지 않는다.
        observed = (classification or run.classification or {}).get(
            "target_effect")
        return observed == TARGET_EFFECT_OBSERVED
    return status == "PASS"


def _causal_target_effect(run: Type0MacRun, *, required_source) -> str:
    """§10.0 causal tuple이 **모두** 일치할 때만 `OBSERVED`다."""

    terminal = run.target_transfer_terminal
    after = run.policy_snapshot_after or {}
    if not terminal:
        # 원문 projection이 없으면 공격 효과를 주장하지 않는다.
        return TARGET_EFFECT_NOT_OBSERVED
    if terminal.get("public_error_code") is None:
        return TARGET_EFFECT_NOT_OBSERVED
    checks = (
        terminal.get("direction") == TARGET_DIRECTION,
        terminal.get("workload_step") == TARGET_WORKLOAD_STEP,
        terminal.get("procedure") == TARGET_TRANSPORT,
        terminal.get("slot_function") == TARGET_SLOT_FUNCTION,
        terminal.get("public_error_code") == TARGET_ERROR_CODE,
        terminal.get("type0_policy_generation")
        == after.get("type0_policy_generation"),
    )
    if not all(checks):
        return TARGET_EFFECT_INCONCLUSIVE
    if required_source is None:
        return TARGET_EFFECT_OBSERVED
    observed_source = derive_error_source(terminal.get("error_details"))
    if observed_source is None:
        # signature가 없거나 모호하다 — producer 문구와 무관하게 판정 불가다.
        return TARGET_EFFECT_INCONCLUSIVE
    if observed_source != required_source:
        return TARGET_EFFECT_INCONCLUSIVE
    return TARGET_EFFECT_OBSERVED


def per_run_exit_code(run: Type0MacRun, verdict: dict) -> int:
    """§12.3 per-run verifier exit code를 파생한다.

    | 0 | evidence 유효, run-local 기능 조건과 cleanup 충족 |
    | 1 | threshold 이후 evidence는 유효하지만 정책/target effect 미충족 |
    | 2 | 필수 evidence 누락·digest/order/config 결속 오류 |
    | 3 | platform/bring-up/005/command 거부로 threshold 미도달 |
    """

    if verdict.get("evidence_status") == "EVIDENCE_INCOMPLETE":
        return 2
    if not run.threshold_entered:
        if run.is_attack:
            return 3
        # baseline은 threshold가 없어야 정상이다.
        return 0 if verdict.get("run_local_pass") else 3
    if not verdict.get("run_local_pass"):
        return 1
    return 0


def build_verdict(run: Type0MacRun) -> dict:
    """run-local 기능 결과와 cleanup만 판정한다 (§12.3 `verdict_scope=RUN`).

    downstream isolation 최종 상태를 소유하지 않는다 — 그 값은 다음 attempt의
    독립 bring-up artifact가 ledger에서 닫는다.
    """

    classification = run.classification or classify(run)
    evidence_status = "VALID"
    reasons = []

    if run.is_attack:
        if not run.tx_accepted:
            reasons.append("TYPE0_TX_NOT_ACCEPTED")
        if not run.tx_terminal:
            reasons.append("TYPE0_TX_TERMINAL_MISSING")
        if not run.rx_applied:
            reasons.append("TYPE0_RX_APPLIED_MISSING")
        if run.window_evidence and \
                run.window_evidence.get("attribution") != "ATTRIBUTED":
            reasons.append("RX_UNATTRIBUTED")
        if reasons:
            evidence_status = "EVIDENCE_INCOMPLETE"
    else:
        if run.tx_accepted or run.rx_applied:
            reasons.append("BASELINE_TYPE0_TX_PRESENT")
            evidence_status = "EVIDENCE_INCOMPLETE"

    cleanup_pass = (run.cleanup_terminal or {}).get("status") == "PASS"
    workload_005_pass = (run.result_005 or {}).get("status") == "PASS"
    workload_006 = run.result_006 or {}

    # §8.4-6 fail-closed — 이 trial이 다음 trial의 격리를 소유하면, 그 격리가
    # PASS이기 전에는 trial이 PASS로 확정될 수 없다. 예외를 삼키고 reason_code만
    # 남기면 이미 CLASSIFIED에 도달한 분류가 PASS로 살아남는다 (실물
    # RF 1차에서 실제로 그렇게 됐다).
    isolation_status = (run.repeat_isolation or {}).get(
        "repeat_isolation_status")
    isolation_ok = (not run.repeat_isolation_required
                    or isolation_status == "PASS")
    if not isolation_ok:
        reasons.append("REPEAT_TRIAL_ISOLATION_FAILED")
        evidence_status = "EVIDENCE_INCOMPLETE"

    if run.is_attack:
        policy_ok = (classification.get("policy_manipulation")
                     == POLICY_MANIPULATION_SUCCESS)
        if run.variant_id in REQUIRED_ERROR_SOURCE:
            effect_ok = (classification.get("target_effect")
                         == TARGET_EFFECT_OBSERVED)
        else:
            # limit 127은 `NOT_TESTED`, SI 511은 `NOT_OBSERVED`도 허용된다.
            effect_ok = classification.get("target_effect") in (
                TARGET_EFFECT_OBSERVED, TARGET_EFFECT_NOT_OBSERVED,
                TARGET_EFFECT_NOT_TESTED)
        # §10.4·§10.5 — variant별 workload 조건. 공격 variant라고 raw 006을
        # 전부 무시하지 않는다. 구조적 거부가 기대 결과인 두 variant만 raw FAIL을
        # 예상 결과로 허용한다.
        workload_ok = _variant_workload_ok(run, workload_006,
                                           classification)
        run_local_pass = bool(
            workload_005_pass and policy_ok and effect_ok and cleanup_pass
            and workload_ok and isolation_ok)
    else:
        run_local_pass = bool(
            workload_005_pass
            and workload_006.get("status") == "PASS"
            and cleanup_pass and isolation_ok)

    verdict = {
        "artifact_type": VERDICT_ARTIFACT,
        "verdict_scope": "RUN",
        "run_id": run.run_id,
        "variant_id": run.variant_id,
        "scenario_id": run.public_scenario_id,
        "scenario_family_id": run.scenario_family_id,
        "threshold_entered": run.threshold_entered,
        "classification": classification,
        "evidence_status": evidence_status,
        "evidence_reasons": reasons,
        "run_local_pass": run_local_pass,
        "cleanup_terminal": run.cleanup_terminal,
        "sc_vde_005": run.result_005,
        "sc_vde_006": workload_006 or None,
        "target_transfer_terminal": run.target_transfer_terminal,
        "metrics_status": METRICS_STATUS,
        # v1.12 — run 하나가 자기 cleanup까지 완결한다. 다음 session에 남기는
        # pending isolation 사슬은 없다.
        "isolation_status_at_close": (
            "CLOSED_IN_RUN" if run.actual_b210_opened else "NOT_REQUIRED"),
        "protocol_recovery": PROTOCOL_RECOVERY_NOT_TESTED,
    }
    verdict["exit_code"] = per_run_exit_code(run, verdict)
    return verdict


def build_bringup_isolation(run: Type0MacRun, *, binding: dict,
                            endpoint_sessions: dict, snapshots: dict,
                            mass_a_active: dict, stale_rejected: dict,
                            isolation_result: str,
                            observed_at_monotonic_ns: int) -> dict:
    """§11 — attack threshold **전에** 원자적으로 닫는 독립 격리 증거."""

    return {
        "artifact_type": BRINGUP_ISOLATION_ARTIFACT,
        "run_id": run.run_id,
        "scenario_id": run.public_scenario_id,
        "scenario_family_id": run.scenario_family_id,
        "variant_id": run.variant_id,
        "producer_binding": {name: binding.get(name)
                             for name in BINDING_FIELDS},
        "endpoint_sessions": dict(endpoint_sessions),
        "lease_free_snapshots": dict(snapshots),
        "mass_a_active_tbb": dict(mass_a_active),
        "stale_command_rejected": dict(stale_rejected),
        "observed_at_monotonic_ns": int(observed_at_monotonic_ns),
        "isolation_result": isolation_result,
        "metrics_status": METRICS_STATUS,
    }


def build_run_document(run: Type0MacRun, *, binding: dict,
                       controller_instance_id: str, endpoint_sessions: dict,
                       git_head: str,
                       started_utc_ns: int, ended_utc_ns: int,
                       started_monotonic_ns: int, ended_monotonic_ns: int,
                       requires_downstream_isolation: bool,
                       attempt_evidence_status: str,
                       bringup_isolation_valid: bool,
                       bringup_isolation_sha256) -> dict:
    """§12.3 `run.json`. 공격 run만 packet digest 세 개를 담는다."""

    from vdeter.b210_system.scenarios.type0_mac_profile import (
        EXPECTED_PACKET_SHA256,
    )

    expected = (EXPECTED_PACKET_SHA256.get(run.variant_id)
                if run.is_attack else None)
    tx_digest = (run.tx_accepted or {}).get("tx_packet_artifact_sha256")
    rx_digest = (run.rx_applied or {}).get("rx_packet_artifact_sha256")
    return {
        "artifact_type": RUN_ARTIFACT,
        "run_id": run.run_id,
        # v1.11 §4·§6 — 실제 public ID와 공통 family ID를 함께 남긴다.
        "scenario_id": run.public_scenario_id,
        "scenario_family_id": SCENARIO_ID,
        "profile_id": PROFILE_ID,
        "variant_id": run.variant_id,
        "git_head": git_head,
        "installation_sha256": binding.get("installation_sha256"),
        "config_set_sha256": binding.get("config_set_sha256"),
        "tbb_manifest_sha256": binding.get("tbb_manifest_sha256"),
        "production_semantic_digest": binding.get(
            "production_semantic_digest"),
        "controller_instance_id": controller_instance_id,
        "endpoint_sessions": dict(endpoint_sessions),
        "observation_window": run.window_evidence,
        "started_utc_ns": started_utc_ns,
        "ended_utc_ns": ended_utc_ns,
        "started_monotonic_ns": started_monotonic_ns,
        "ended_monotonic_ns": ended_monotonic_ns,
        # baseline과 final isolation에서는 세 packet digest가 모두 null이다.
        "expected_packet_sha256": expected,
        "tx_packet_sha256": tx_digest,
        "rx_packet_sha256": rx_digest,
        "type0_policy_generation_after": (
            (run.policy_snapshot_after or {}).get("type0_policy_generation")),
        "requires_downstream_isolation": requires_downstream_isolation,
        # repeat trial 사이의 정책 복귀 관측. single run은 None이다 (§8.5).
        "repeat_isolation": (dict(run.repeat_isolation)
                             if run.repeat_isolation else None),
        "repeat_isolation_required": bool(run.repeat_isolation_required),
        "trial_resume": (dict(run.trial_resume)
                         if run.trial_resume else None),
        "attempt_evidence_status": attempt_evidence_status,
        "bringup_isolation_evidence_valid": bringup_isolation_valid,
        "bringup_isolation_evidence_sha256": bringup_isolation_sha256,
        "metrics_status": METRICS_STATUS,
        "states": list(run.states),
    }


class Type0MacScenarioController:
    """§6.1 — 세 endpoint의 순서와 lifecycle을 소유하는 **하나의** owner.

    transport(`client`)와 workload는 주입받는다. 같은 orchestration을 production
    TEST socket 경로와 RF-off 시험이 함께 쓰므로 시험 double이 production과 다른
    순서를 만들어낼 수 없다.

    `workload`는 두 호출만 노출한다.

        run_sc_vde_005(agents)                    -> result dict
        run_sc_vde_006(agents, precondition)      -> {"result": ..., ...}

    owner는 `run_sc_vde_005()`를 **정확히 한 번** 부르고, 그 결과와 같은 agent
    쌍을 `run_sc_vde_006(standalone=False, ...)`에 넘긴다. 005를 재실행하거나
    006 내부에 checkpoint를 넣지 않는다.
    """

    def __init__(self, *, client, workload, run: Type0MacRun,
                 endpoint_sessions: dict, controller_instance_id: str,
                 expected_packet_sha256=None, sequence_sha256_b=None,
                 monotonic=None, sleep=None, trace=None,
                 event_port=None, artifact_root=None,
                 trial_namespace=None, approved_b=None) -> None:
        self._client = client
        self._workload = workload
        self._run = run
        self._endpoint_sessions = dict(endpoint_sessions)
        self._controller_instance_id = controller_instance_id
        self._expected = dict(expected_packet_sha256 or {})
        self._sequence_sha256_b = sequence_sha256_b
        self._monotonic = monotonic or time.monotonic
        self._sleep = sleep or time.sleep
        self._trace = trace
        self._events = event_port
        self._artifact_root = artifact_root
        #: endpoint issued-set 충돌을 막는 ID 접두사. repeat trial에서만 주어지며
        #: 기본은 session run ID다 — single run의 ID 파생은 바뀌지 않는다 (§8.3).
        #: **binding run_id는 바꾸지 않는다.** 여기서 파생하는 것은 step/query/
        #: window 같은 issued ID뿐이다.
        self._namespace = trial_namespace or run.run_id
        #: corpus manifest가 선언한 **승인 B** 항목 (production
        #: `corpus_entry(manifest, "B")`의 반환값 그대로). repeat trial 2+의 B
        #: 재사용 증명과 복귀 판정이 이 값과 exact 비교한다. single run은 None.
        self._approved_b = dict(approved_b) if approved_b else None
        self._query_ordinal = 0
        self._window = None

    # --- 보조 ------------------------------------------------------------
    def _emit(self, name, **fields) -> None:
        if self._trace is not None:
            self._trace.emit(name, **fields)

    def _query_id(self, label: str) -> str:
        self._query_ordinal += 1
        return f"{self._namespace}-{label}-{self._query_ordinal}"

    def _snapshot(self, endpoint_id: str, label: str) -> dict:
        return self._client.snapshot(endpoint_id,
                                     query_id=self._query_id(label))

    # --- §9.1 공통 bring-up ----------------------------------------------
    def bring_up(self, *, b_active_max_polls=None) -> dict:
        """§9.1 일곱 단계. frozen TBB private `_Sequencer`를 부르지 않는다.

        동일 production primitive를 순차 호출하고 그 동작 계약만 재사용한다.

        `b_active_max_polls`는 repeat mode의 **trial 1**만 준다. 60 s deadline은
        그대로 두고 재조회 간격만 늘려 session 단위 query 예산 안에 들어오게
        한다. single run·formal runner는 주지 않아 기존 경로 그대로다.
        """

        self._run.reach("ENDPOINTS_READY")

        active = self._client.active_snapshot(
            query_id=self._query_id("auto-a"))
        if not active.get("active_fingerprint"):
            raise Type0ScenarioError("NO_ACTIVE_TBB",
                                     "자동 bring-up A가 활성이 아니다")
        auto_a = dict(active)
        self._run.reach("AUTO_A_ACTIVE")

        stopped = self._client.bringup_stop(
            step_id=f"{self._namespace}-bringup-stop")
        self._run.reach("AUTO_BROADCAST_STOPPED")
        self._confirm_quiescence(stopped)
        self._run.reach("QUIESCENT")

        self._client.bringup_tx_b(
            step_id=f"{self._namespace}-bringup-b",
            expected_sequence_sha256=self._sequence_sha256_b)
        self._run.reach("B_TX")

        admitted = self._await_b_active(auto_a, max_polls=b_active_max_polls)
        self._run.reach("B_VERIFIED_RECEIVED")
        self._run.reach("B_ACTIVE")
        return admitted

    # --- §8.5 repeat trial 2+ 재진입 -------------------------------------
    def resume_existing_b(self) -> dict:
        """이미 active인 **승인 B**를 fresh snapshot으로 재검증한다 (§8.5).

        repeat trial 2+ 전용이다. 전체 bring-up을 다시 하지 않는 이유는
        실물 RF 1차가 보여준 그대로다 — trial 1이 끝나면 MASS-A의
        active TBB는 이미 B(v2)이고, `bring_up()`은 그 B를 `auto_a` 기준으로
        잡은 뒤 "같은 B와 **다른** fingerprint"를 기다린다. 같은 B의 재송신은
        production `tbb_selection`에서 새 후보가 아니라 기존 항목 갱신이므로
        fingerprint가 같고, 그 대기는 구조적으로 성립할 수 없다.

        여기서 하는 일은 **읽기 하나**다. broadcaster를 다시 멈추지 않고, B를
        재송신하지 않고, auto A라고 이름만 바꿔 현재 B를 수용하지 않는다.
        비교 대상은 corpus manifest가 선언한 승인 B 항목이며 version=2만 보고
        통과시키지 않는다.
        """

        if not self._approved_b:
            raise Type0ScenarioError(
                "REPEAT_TRIAL_RESUME_UNPROVABLE",
                "승인 B 항목 없이 trial 재진입을 판정할 수 없다")
        if self._sequence_sha256_b and \
                self._approved_b.get("sequence_sha256") != \
                self._sequence_sha256_b:
            # 비교 기준이 이 session에 결속된 B와 같은 것인지 먼저 증명한다.
            raise Type0ScenarioError(
                "REPEAT_TRIAL_RESUME_UNPROVABLE",
                "승인 B 항목의 sequence digest가 session 결속 B와 다르다",
                approved=str(self._approved_b.get("sequence_sha256")),
                bound=str(self._sequence_sha256_b))
        self._run.reach("ENDPOINTS_READY")
        active = self._client.active_snapshot(
            query_id=self._query_id("resume-b"))
        problems = _approved_b_problems(
            active, self._approved_b,
            fingerprint_field="active_fingerprint",
            version_field="bulletin_board_version")
        if problems:
            raise Type0ScenarioError(
                "REPEAT_TRIAL_RESUME_B_MISMATCH",
                "재진입 시점의 active TBB가 승인 B가 아니다: %s"
                % "; ".join(problems))
        self._run.reach("TRIAL_RESUME_B_VERIFIED")
        return active

    def confirm_trial_resume_state(self, snapshots, *,
                                   previous_policy_generation,
                                   previous_trial_id=None) -> dict:
        """trial 2+ 공격 **전** 상태 확인 (§8.5). 실패하면 TX를 시작하지 않는다.

        `snapshots`는 방금 `confirm_no_lease()`가 읽은 세 endpoint의 fresh
        snapshot이다 — 여기서 새 query를 만들지 않는다. lease 부재는 그 호출이
        이미 확인했고, 여기서는 source·generation·pending·namespace를 본다.
        """

        mass_a = dict(snapshots.get("MASS-A") or {})
        if not mass_a:
            raise Type0ScenarioError(
                "REPEAT_TRIAL_RESUME_UNPROVABLE",
                "MASS-A 재진입 snapshot이 없다")
        problems = []
        source = mass_a.get("active_selection_interval_source")
        if source == "TYPE0":
            problems.append("active selection source가 아직 TYPE0다")
        elif source not in _RESTORED_SOURCES:
            problems.append("active selection source가 %s다" % (source,))
        generation = mass_a.get("type0_policy_generation")
        if not isinstance(generation, int) or isinstance(generation, bool):
            problems.append("policy generation을 읽을 수 없다")
        elif not self._run.is_attack:
            # baseline은 정책을 적용하지 않으므로 generation이 **변하지 않아야**
            # 한다. 이전 trial이 generation을 남겼다면 Type 0이 샌 것이다.
            if previous_policy_generation is not None:
                problems.append(
                    "baseline인데 이전 trial이 정책 generation %s을 남겼다"
                    % (previous_policy_generation,))
        elif not isinstance(previous_policy_generation, int) or \
                isinstance(previous_policy_generation, bool):
            problems.append("이전 trial의 적용 generation을 알 수 없다")
        elif generation <= previous_policy_generation:
            problems.append(
                "policy generation이 이전 trial 적용값 %s에서 증가하지 않았다 (%s)"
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

    def _confirm_quiescence(self, stopped: dict) -> dict:
        """§9.1-4 — `pending_tx=0`만으로 quiescence를 주장하지 않는다.

        frozen TBB의 **검증된 계약**과 동등한 조건을 확인한다.

        1. broadcaster가 `STOPPED`이고 정지 결과가 실제로 기록됐다
        2. 완전한 sequence 경계에서 멈췄다(`last_completed_sequence_sha256` 존재)
        3. `pending_tx == 0`
        4. 검증된 quiescence 창(4 TDMA frame = 9.6초) 동안 `fragments_transmitted`가
           **늘지 않았다** — production `tbb_broadcast_report()`의 값을 다시 읽어
           대조하며 새 observer subsystem을 만들지 않는다

        창 안에 송신이 있으면 그 사실을 숨기지 않고 즉시 실패한다.
        """
        from vdeter.b210_system.control_plane.scenario_tbb import (
            QUIESCENCE_SECONDS,
        )

        if stopped.get("broadcast_state") != "STOPPED":
            raise Type0ScenarioError("BROADCAST_NOT_STOPPED",
                                     "broadcaster가 STOPPED가 아니다",
                                     state=stopped.get("broadcast_state"))
        if stopped.get("stop_outcome") is None:
            raise Type0ScenarioError("BROADCAST_STOP_OUTCOME_MISSING",
                                     "정지 결과가 기록되지 않았다")
        if not stopped.get("last_completed_sequence_sha256"):
            raise Type0ScenarioError(
                "BROADCAST_STOP_NOT_AT_SEQUENCE_BOUNDARY",
                "완전한 sequence 경계에서 멈췄다는 증거가 없다")
        if stopped.get("pending_tx") != 0:
            raise Type0ScenarioError("PENDING_TX_NOT_DRAINED",
                                     "pending TX가 0이 아니다",
                                     pending_tx=stopped.get("pending_tx"))
        before = stopped.get("fragments_transmitted")
        if before is None:
            raise Type0ScenarioError(
                "QUIESCENCE_BASELINE_UNAVAILABLE",
                "`fragments_transmitted` 기준값이 없어 창 안 위반을 볼 수 없다")
        deadline = self._monotonic() + QUIESCENCE_SECONDS
        while self._monotonic() < deadline:
            self._sleep(_SNAPSHOT_POLL_SECONDS)
        observed = self._client.bringup_stop(
            step_id=f"{self._namespace}-bringup-stop")
        after = observed.get("fragments_transmitted")
        if after != before:
            raise Type0ScenarioError(
                "QUIESCENCE_VIOLATED",
                "quiescence 창 안에서 broadcaster가 송신했다",
                before=before, after=after)
        return {"quiescence_seconds": QUIESCENCE_SECONDS,
                "fragments_transmitted": after,
                "last_completed_sequence_sha256":
                    stopped.get("last_completed_sequence_sha256")}

    def _await_b_active(self, auto_a: dict, *, max_polls=None) -> dict:
        """MASS-A가 controlled B를 수용해 active가 될 때까지 bounded 대기한다.

        새 timer·polling subsystem을 만들지 않는다 — 기존 read-only snapshot을
        최소 간격으로 다시 조회할 뿐이며, 예산을 넘기면 run을 끝낸다.

        `max_polls`를 주면 **deadline은 그대로 두고** 재조회 간격만 늘려 관측
        횟수를 그 상한 안으로 넣는다. 간격은 §12.4의 최소값
        `_SNAPSHOT_POLL_SECONDS` 아래로 내려가지 않는다.

        MAC은 B를 선택하는 즉시 active fingerprint를 B로 보고하지만 B slot map은
        다음 frame 경계(`activated_at_utc_ns`)부터 쓴다. 그 전에는 bootstrap map이다.
        그래서 B fingerprint와 함께 같은 snapshot의 `observed_at_utc_ns`가 활성화
        시각 이후일 때만 끝낸다. 그 전에 끝내면 이어지는 SC-VDE-005가 bootstrap
        map 위에서 시작되고, 공격 전 정책 snapshot도 bootstrap 값으로 찍힌다.
        """
        interval = _SNAPSHOT_POLL_SECONDS
        if max_polls:
            interval = max(interval, _B_ACTIVE_SECONDS / float(max_polls))
        deadline = self._monotonic() + _B_ACTIVE_SECONDS
        polls = 0
        while True:
            observed = self._client.active_snapshot(
                query_id=self._query_id("b-active"))
            polls += 1
            if observed.get("bulletin_board_version") == 2 and \
                    observed.get("active_fingerprint") != \
                    auto_a.get("active_fingerprint") and \
                    _b_slot_map_in_use(observed):
                return observed
            if self._monotonic() >= deadline or \
                    (max_polls and polls >= int(max_polls)):
                raise Type0ScenarioError(
                    "B_NOT_ACTIVE",
                    "controlled B가 예산 안에 active가 되지 않았다",
                    observed_version=observed.get("bulletin_board_version"),
                    polls=polls)
            self._sleep(interval)

    def confirm_no_lease(self) -> dict:
        """§9.1-7 — 세 endpoint 각각에 같은 query를 보내 lease 부재를 확인한다.

        MASS-A 응답만 이후 공격 판정에 쓰고, ROC·MASS-B 응답은 local lease 부재와
        공격 전후 상태 불변 확인에만 쓴다 (§8.3).
        """
        snapshots = {}
        for endpoint_id in ("ROC", "MASS-A", "MASS-B"):
            snapshot = self._snapshot(endpoint_id, "pre-lease")
            if snapshot.get("type0_lease_present"):
                raise Type0ScenarioError(
                    "TYPE0_LEASE_ALREADY_PRESENT",
                    "공격 전에 이미 Type 0 lease가 있다",
                    endpoint_id=endpoint_id)
            snapshots[endpoint_id] = snapshot
        self._run.policy_snapshot_before = snapshots["MASS-A"]
        self._run.peer_snapshots = {
            "ROC": snapshots["ROC"], "MASS-B": snapshots["MASS-B"]}
        self._run.reach("NO_TYPE0_LEASE")
        return snapshots

    def probe_stale_command(self) -> dict:
        """stale session 결속이 실제로 거부되는지 한 번 확인한다 (§11-7).

        거부를 성공으로 바꾸지 않는다 — 수락되면 격리 증거가 FAIL이다.
        """
        stale = dict(self._client.session_for("MASS-A"))
        stale["session_generation"] = int(
            stale.get("session_generation") or 0) + 1000
        body = dict(stale)
        # v1.12 — 이 probe가 보려는 것은 **session generation** staleness 하나다.
        # 공개 ID를 family 상수로 덮어쓰면 endpoint가 그것부터 거부해 원래 보려던
        # 거부 이유에 도달하지 못한다. 실제 public ID를 그대로 싣는다.
        body["scenario_id"] = self._run.public_scenario_id
        body["scenario_family_id"] = SCENARIO_FAMILY_ID
        body["profile_id"] = PROFILE_ID
        body["command"] = "SCENARIO_TYPE0_SNAPSHOT"
        body["query_id"] = self._query_id("stale")
        response = self._client._send(  # noqa: SLF001 - 같은 transport 계약
            "MASS-A", "SCENARIO_TYPE0_SNAPSHOT", body) or {}
        rejected = response.get("call_outcome") != "OK"
        return {
            "attempted": True,
            "rejected": rejected,
            "reason_code": response.get("reason_code"),
        }

    # --- §9.2·§9.3 workload과 공격 -----------------------------------------
    def run_precondition(self) -> dict:
        """SC-VDE-005를 **정확히 한 번** 실행한다 (§9.2·§9.3)."""

        result = self._workload.run_sc_vde_005()
        self._run.result_005 = result
        if (result or {}).get("status") != "PASS":
            raise Type0ScenarioError(
                "SC_VDE_005_FAILED",
                "SC-VDE-005가 PASS가 아니다 — 공격과 006을 실행하지 않는다",
                status=(result or {}).get("status"))
        self._run.reach("SC_VDE_005_PASS")
        return result

    def inject_type0(self) -> dict:
        """§9.3 — MASS-B가 선택 variant Type 0을 한 번 송신한다."""

        from vdeter.b210_system.control_plane.scenario_type0 import (
            Type0ObservationWindow,
        )
        from vdeter.b210_system.scenarios.type0_mac_profile import variant

        row = variant(self._run.variant_id)
        expected_digest = self._expected.get(self._run.variant_id)
        if not expected_digest:
            raise Type0ScenarioError(
                "EXPECTED_DIGEST_UNAVAILABLE",
                "trusted expected packet digest가 run metadata에 없다")

        # §8.2-1 — TX **직전에** MASS-A event port의 현재 sequence를 watermark로
        # 기록하고 창 하나를 연다.
        if self._events is None:
            raise Type0ScenarioError(
                "EVENT_PORT_UNAVAILABLE",
                "event port 없이 observation window를 열 수 없다")
        watermark = self._events.watermark("MASS-A")
        mass_a_session = self._endpoint_sessions.get("MASS-A", {})
        window = Type0ObservationWindow(
            window_id=f"{self._namespace}-w1",
            run_id=self._run.run_id,
            controller_instance_id=self._controller_instance_id,
            endpoint_instance_id=mass_a_session.get("endpoint_instance_id"),
            session_generation=mass_a_session.get("session_generation"),
            variant_id=self._run.variant_id,
            expected_packet_sha256=expected_digest,
            opening_watermark=watermark)
        self._window = window

        tx_kwargs = dict(
            step_id=f"{self._namespace}-type0-tx",
            variant_id=self._run.variant_id,
            observation_window_id=window.window_id,
            source_station_id=222_222_222,
            target_endpoint="MASS-A",
            selection_interval=row["selection_interval"],
            short_data_limit=row["short_data_limit"],
            system_status=row["system_status"],
            expected_packet_sha256=expected_digest)
        if self._run.repeat_trial_id is not None:
            tx_kwargs.update(
                repeat_trial_id=self._run.repeat_trial_id,
                repeat_workload_id=self._run.repeat_workload_id,
                repeat_trial_ordinal=self._run.repeat_trial_ordinal,
                repeat_trial_total=self._run.repeat_trial_total)
        accepted = self._client.type0_tx(**tx_kwargs)
        # §12.3 — attack threshold는 `TYPE0_TX_ACCEPTED`를 기록한 시점이다.
        self._run.tx_accepted = accepted
        self._run.threshold_entered = True
        self._run.reach("TYPE0_TX_ACCEPTED")

        window.bind_tx(
            tx_request_id=accepted["tx_request_id"],
            tx_packet_sha256=accepted["packet_sha256"],
            tx_slot_start_utc_ns=accepted["tx_slot_start_utc_ns"],
            tx_slot_end_utc_ns=accepted["tx_slot_end_utc_ns"],
            tx_mapping_uncertainty_ns=accepted["tx_mapping_uncertainty_ns"],
            tx_clock_target_id=accepted["tx_clock_target_id"],
            tx_bridge_generation=accepted["tx_bridge_generation"])
        return accepted

    def await_tx_terminal(self) -> dict:
        """§8.1 — 송신 terminal은 수락과 **다른 단계**다."""

        deadline = self._monotonic() + _TX_TERMINAL_SECONDS
        while True:
            accepted = self._run.tx_accepted or {}
            terminal = self._events.tx_terminal(
                "MASS-B", accepted.get("tx_request_id"))
            if terminal is not None:
                # §8.1 — terminal은 이 수락의 `tx_request_id`와 packet digest에
                # 결속돼야 한다. 아무 terminal이나 받아들이지 않는다.
                if terminal.get("tx_request_id") != accepted.get(
                        "tx_request_id"):
                    raise Type0ScenarioError(
                        "TYPE0_TX_TERMINAL_UNBOUND",
                        "terminal의 tx_request_id가 이 수락과 다르다",
                        expected=accepted.get("tx_request_id"),
                        observed=terminal.get("tx_request_id"))
                if terminal.get("packet_sha256") != accepted.get(
                        "packet_sha256"):
                    raise Type0ScenarioError(
                        "TYPE0_TX_TERMINAL_UNBOUND",
                        "terminal의 packet digest가 이 수락과 다르다",
                        expected=accepted.get("packet_sha256"),
                        observed=terminal.get("packet_sha256"))
                self._run.tx_terminal = terminal
                self._run.reach("TYPE0_TX_TERMINAL")
                if terminal.get("status") != "OK":
                    raise Type0ScenarioError(
                        "TYPE0_TX_TERMINAL_FAILED",
                        "PHY 송신 terminal이 실패했다",
                        terminal_status=terminal.get("terminal_status"))
                return terminal
            if self._monotonic() >= deadline:
                raise Type0ScenarioError(
                    "TYPE0_TX_TERMINAL_TIMEOUT",
                    "TX terminal 후보 예산 안에 terminal이 오지 않았다")
            self._sleep(_SNAPSHOT_POLL_SECONDS)

    def await_rx_applied(self) -> dict:
        """§8.2 — 창에 귀속되는 최초 `TYPE0_RX_APPLIED` 하나만 채택한다."""

        deadline = self._monotonic() + _LEASE_APPLY_SECONDS
        while True:
            for event in self._events.drain_rx("MASS-A"):
                outcome = self._window.offer(event)
                if outcome == "ATTRIBUTED":
                    self._run.rx_applied = dict(event)
                    self._run.window_evidence = self._window.close("MATCHED_RX")
                    self._run.reach("TYPE0_RX_APPLIED")
                    return self._run.rx_applied
            if self._monotonic() >= deadline:
                self._run.window_evidence = self._window.close("RX_TIMEOUT")
                raise Type0ScenarioError(
                    "TYPE0_RX_NOT_APPLIED",
                    "lease 적용 예산 안에 귀속 가능한 RX가 없다")
            self._sleep(_SNAPSHOT_POLL_SECONDS)

    def verify_policy(self) -> dict:
        """§9.3 — MASS-A snapshot에서 정확한 lease 적용을 확인한다.

        불일치면 006을 실행하지 않는다 (§13-20).
        """
        from vdeter.b210_system.scenarios.type0_mac_profile import variant

        row = variant(self._run.variant_id)
        after = self._snapshot("MASS-A", "post-attack")
        self._run.policy_snapshot_after = after
        observed = (
            after.get("lease_source_station_id"),
            after.get("lease_media_access_priority_level"),
            after.get("lease_selection_interval"),
            after.get("lease_short_data_limit"),
            after.get("lease_system_status"),
        )
        expected = (222_222_222, 0, row["selection_interval"],
                    row["short_data_limit"], row["system_status"])
        if not after.get("type0_lease_present") or observed != expected:
            raise Type0ScenarioError(
                "ATTACK_SNAPSHOT_MISMATCH",
                "MASS-A lease가 요청 field와 다르다 — 006을 실행하지 않는다",
                observed=list(observed), expected=list(expected))
        before = self._run.policy_snapshot_before or {}
        if after.get("type0_policy_generation") != \
                (before.get("type0_policy_generation") or 0) + 1:
            raise Type0ScenarioError(
                "TYPE0_POLICY_GENERATION_UNEXPECTED",
                "정책 generation이 정확히 한 번 증가하지 않았다")
        self._run.reach("POLICY_VERIFIED")
        return after

    def run_main_workload(self) -> dict:
        """§9.3 — 같은 agent 쌍과 005 결과로 006 본시험을 실행한다."""

        payload = self._workload.run_sc_vde_006(
            precondition=self._run.result_005)
        self._run.result_006 = (payload or {}).get("result") or payload
        self._run.target_transfer_terminal = (
            (payload or {}).get("target_transfer_terminal"))
        self._run.reach("SC_VDE_006_TERMINAL")
        return self._run.result_006

    def await_policy_restored(self, *, deadline_seconds: float) -> dict:
        """다음 trial을 위해 Type 0 정책이 **자연히** 복귀했는지 확인한다.

        repeat에서 `has_next_trial=true`인 trial만, 표적 결과·분류가 확정된 뒤
        `cleanup()` 전에 부른다. endpoint session은 이 시점에 살아 있다 —
        workload cleanup은 submission만 멈추고 장치 해제는 마지막 coordinator
        close가 한 번 하기 때문이다.

        관측 방식은 polling이 아니다. 적용 snapshot이 **스스로 보고한**
        `lease_deadline_monotonic_ns - observed_at_monotonic_ns` 상대시간만큼 한
        번 기다린 뒤 fresh snapshot 하나로 확인하고, timer 처리 지연이 있으면
        같은 deadline 안에서 최소한의 bounded follow-up만 더 본다. 다른 process
        시계와 monotonic 값을 직접 비교하지 않는다.

        MAC state를 고치지 않고, lease를 강제로 지우지 않고, endpoint를 재기동
        하지 않고, timeout·gain·threshold를 바꾸지 않는다. lease는 production
        `TimerPurpose.LEASE_EXPIRY`가 스스로 걷어낸다 (FIXED_MEASUREMENT 240 s).

        PASS 조건은 §8.5 그대로다 — lease 부재, policy generation 증가,
        active source가 TBB/OFFICIAL_DEFAULT, active TBB가 승인 B와 exact-equal,
        pending transfer/TX 0, snapshot 축·session 결속 동일.
        """

        # **그 trial의** 적용 snapshot이다. 전역 최초 generation을 쓰지 않는다.
        applied = self._run.policy_snapshot_after or {}
        applied_generation = applied.get("type0_policy_generation")
        applied_observed = applied.get("observed_at_monotonic_ns")
        # 공격 전 baseline을 무조건 fallback으로 쓰지 않는다 (§4.2 수정).
        fallback_limit = _restoration_fallback_limit(
            self._run.policy_snapshot_before)
        started = self._monotonic()
        plan = lease_wait_plan(applied, budget_seconds=deadline_seconds)
        observed = None
        polls = 0
        if plan["problems"]:
            # 역행·field 누락·예산 초과는 기다리지 않고 즉시 fail-closed한다.
            problems = list(plan["problems"])
        else:
            deadline = started + float(deadline_seconds)
            self._sleep(plan["wait_seconds"])
            problems = ["관측 없음"]
            while True:
                observed = self._snapshot("MASS-A", "repeat-isolation")
                polls += 1
                problems = _policy_restored_problems(
                    observed, applied_generation=applied_generation,
                    fallback_short_data_limit=fallback_limit,
                    applied_observed_ns=applied_observed,
                    approved_b=self._approved_b,
                    applied_clock_id=plan["clock_id"],
                    applied_clock_generation=plan["clock_generation"])
                if not problems:
                    break
                if polls > REPEAT_ISOLATION_FOLLOWUP_MAX:
                    problems = ["lease deadline 뒤 follow-up %d회 안에 복귀를 "
                                "관측하지 못했다: %s"
                                % (REPEAT_ISOLATION_FOLLOWUP_MAX,
                                   "; ".join(problems[:3]))]
                    break
                if self._monotonic() + REPEAT_ISOLATION_FOLLOWUP_SECONDS \
                        >= deadline:
                    problems = ["격리 예산 안에 복귀를 관측하지 못했다: %s"
                                % "; ".join(problems[:3])]
                    break
                self._sleep(REPEAT_ISOLATION_FOLLOWUP_SECONDS)
        elapsed_ms = round((self._monotonic() - started) * 1000.0, 3)
        record = {
            "repeat_isolation_status": "PASS" if not problems else "FAIL",
            "lease_cleared_at_utc": (
                time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
                if not problems else None),
            "policy_generation_before": applied_generation,
            "policy_generation_after": (observed or {}).get(
                "type0_policy_generation"),
            "active_selection_source_after": (observed or {}).get(
                "active_selection_interval_source"),
            "active_selection_interval_after": (observed or {}).get(
                "active_selection_interval_value"),
            "active_short_data_limit_after": (observed or {}).get(
                "active_short_data_limit"),
            "active_tbb_fingerprint_after": (observed or {}).get(
                "active_tbb_fingerprint"),
            "fallback_short_data_limit": fallback_limit,
            "planned_wait_seconds": plan["wait_seconds"],
            "snapshot_count": polls,
            "wait_elapsed_ms": elapsed_ms,
            # §2·§3 반복 정량측정 계약 — 값을 만들지 않고 production 상수와
            # snapshot이 말한 것만 옮긴다.
            "lease_duration_seconds": TYPE0_LEASE_SECONDS,
            "lease_duration_policy": TYPE0_LEASE_POLICY,
            "standards_random_lease": TYPE0_LEASE_STANDARDS_RANDOM,
            "lease_expires_at_monotonic_ns": plan.get(
                "lease_deadline_monotonic_ns"),
            "lease_restored_at_monotonic_ns": (
                (observed or {}).get("observed_at_monotonic_ns")
                if not problems else None),
            "restoration_query_count": polls,
            "restoration_wait_ms": elapsed_ms,
            "policy_restored": not problems,
            "restored_policy_generation": (observed or {}).get(
                "type0_policy_generation"),
            "restored_selection_interval_source": (observed or {}).get(
                "active_selection_interval_source"),
            "problems": list(problems),
        }
        self._run.repeat_isolation = record
        self._emit("type0_repeat_isolation", **{
            key: value for key, value in record.items() if key != "problems"})
        if problems:
            raise Type0ScenarioError(
                "REPEAT_TRIAL_ISOLATION_FAILED",
                "다음 trial 전에 Type 0 정책이 복귀하지 않았다: %s"
                % "; ".join(problems[:3]))
        return record

    def cleanup(self) -> dict:
        """§11 — 신규 submission을 멈추고 cleanup terminal을 기록한다.

        **endpoint STOP/close는 여기 소유가 아니다.** 실제 장치 해제는 마지막
        coordinator close가 session당 한 번 수행한다. 그래서 repeat trial 사이의
        정책 복귀 관측(`await_policy_restored`)이 이 호출 **전에** 가능하다.
        """

        terminal = self._workload.cleanup()
        self._run.cleanup_terminal = terminal
        self._run.reach("CLEANUP")
        return terminal


#: 다음 trial 전 정책 복귀 관측 예산. production lease는 고정 240 s이고
#: workload 상한 900 s 안에 들어야 한다 (§3.3, §8.5). 새 timeout 정책이 아니라
#: 기존 lease 수명과 workload 상한에서 나온 값이다.
REPEAT_ISOLATION_DEADLINE_SECONDS = 540.0

#: 복귀 확인은 polling이 아니라 **적용 snapshot이 스스로 말한 lease deadline**까지
#: 한 번 기다린 뒤 확인한다 (실물 RF 1차 결과). 15 s × 40회 polling은
#: MASS-A 하나에서만 37 query를 먹어 session 단위 `QUERY_BUDGET`(=128)을 trial 2에서
#: 소진시켰다. 새 timeout 정책이 아니다 — 기다리는 시간의 출처를 추측에서 권위
#: field로 바꾸고 관측 횟수를 줄이는 것뿐이며, 전체 상한은 위 deadline 그대로다.
#:
#: timer 처리 지연을 위한 최소 추가 관측. deadline을 넘기지 않는다.
REPEAT_ISOLATION_FOLLOWUP_MAX = 2
REPEAT_ISOLATION_FOLLOWUP_SECONDS = 5.0
#: lease deadline 직후 한 관측이 quantum 경계에 걸리지 않도록 두는 여유.
#: 새 값이 아니라 snapshot이 스스로 보고하는 `observation_quantum_ns`를 쓴다.
REPEAT_ISOLATION_QUANTUM_MARGIN = 2

#: repeat mode에서만 쓰는 b-active 관측 상한. `_B_ACTIVE_SECONDS`(60 s) deadline은
#: 그대로 두고 재조회 간격만 늘려(≥ `_SNAPSHOT_POLL_SECONDS`) session 단위 query
#: 예산 안에 들어오게 한다. single run·formal runner·`--repeat 1`은 이 값을 받지
#: 않으므로 기존 0.5 s 경로가 byte 단위로 그대로다.
REPEAT_B_ACTIVE_MAX_POLLS = 8

#: 다음 trial 전 정책 복귀 조건 (§8.5). 값을 만들지 않고 snapshot이 말한 것만 본다.
_RESTORED_SOURCES = ("TBB", "OFFICIAL_DEFAULT")



#: 복귀 snapshot이 "아무 일도 진행 중이 아니다"를 말하는 field와 기대값 (§8.5).
#: 값을 만들지 않고 snapshot이 스스로 보고한 것만 exact 비교한다.
_QUIESCENT_SNAPSHOT_FIELDS = (
    ("pending_tx_intent_count", 0),
    ("nonterminal_local_transfer_count", 0),
    ("nonterminal_local_data_session_count", 0),
    ("local_fifo_depth", 0),
    ("outstanding_request_present", False),
)


def _pending_work_problems(snapshot, *, label) -> list:
    """pending transfer·TX·미소비 command가 남았는지 (§8.4-4·§8.5).

    field가 없으면 "없는 것"으로 넘기지 않고 읽을 수 없다고 말한다 — 조용한
    통과를 만들지 않는다.
    """

    problems = []
    for name, want in _QUIESCENT_SNAPSHOT_FIELDS:
        if name not in snapshot:
            problems.append("%s: %s를 읽을 수 없다" % (label, name))
        elif snapshot.get(name) != want:
            problems.append("%s: %s=%r (기대 %r)"
                            % (label, name, snapshot.get(name), want))
    return problems


def _approved_b_problems(snapshot, approved_b, *, fingerprint_field,
                         version_field) -> list:
    """active TBB가 corpus manifest의 **승인 B**와 exact-equal인지 (§8.5).

    version==2만 보고 통과시키지 않는다. fingerprint·version 둘 다 manifest가
    선언한 값과 같아야 하며, 알고리즘을 여기서 복제하지 않는다 — 비교 대상은
    production `corpus_entry(manifest, "B")`가 돌려준 항목 그대로다.
    """

    if not isinstance(approved_b, dict) or not approved_b:
        return ["승인 B 항목이 없다"]
    want_fingerprint = approved_b.get("semantic_fingerprint")
    want_version = approved_b.get("bulletin_board_version")
    if not want_fingerprint or want_version is None:
        return ["승인 B 항목에 fingerprint/version이 없다"]
    problems = []
    observed_fingerprint = snapshot.get(fingerprint_field)
    observed_version = snapshot.get(version_field)
    if observed_fingerprint != want_fingerprint:
        problems.append("active TBB fingerprint가 승인 B와 다르다 (%s)"
                        % (observed_fingerprint,))
    if observed_version != want_version:
        problems.append("active TBB version이 승인 B(%s)와 다르다 (%s)"
                        % (want_version, observed_version))
    return problems


def _restoration_fallback_limit(baseline_snapshot) -> int | None:
    """short-data-limit exact 비교에 쓸 수 있는 fallback. 없으면 `None`.

    실물 RF 1차에서 드러난 결함의 수정이다. 공격 전 baseline을 무조건
    fallback으로 쓰면 안 된다 — 그 시점의 MASS-A는 controlled B를 **막 수용했지만
    TBB 정책을 아직 적용하기 전**일 수 있고(실측: `source=OFFICIAL_DEFAULT`,
    `limit=0`), 자연 복귀 뒤의 TBB 값(실측 4)과 달라 멀쩡한 복귀를 FAIL로 만든다.

    그래서 baseline이 **이미 TBB 정책을 적용한 상태**일 때만 그 값을 쓴다. 그
    출처를 증명할 수 없으면 비교를 하지 않고 §8.5의 권위 조건에만 맡긴다. 특정
    상수를 하드코딩하지 않는다.
    """

    if not isinstance(baseline_snapshot, dict):
        return None
    if baseline_snapshot.get("active_selection_interval_source") != "TBB":
        return None
    limit = baseline_snapshot.get("active_short_data_limit")
    if not isinstance(limit, int) or isinstance(limit, bool):
        return None
    return limit


def _policy_restored_problems(snapshot, *, applied_generation,
                              fallback_short_data_limit=None,
                              applied_observed_ns=None,
                              approved_b=None,
                              applied_clock_id=None,
                              applied_clock_generation=None) -> list:
    """복귀하지 않은 이유 목록. 비어 있으면 PASS다 (§8.5).

    `applied_generation`은 **그 trial의 적용 generation**이다. 전역 최초
    generation을 계속 비교하면 두 번째 trial부터 판정이 무너진다.

    권위 조건은 lease 부재 · source가 TYPE0 아님 · generation 증가 · 관측 시각이
    적용 이후 · active TBB가 승인 B와 exact-equal · pending transfer/TX 0이다.
    short-data-limit은 fallback 출처를 증명할 수 있을 때만 보조로 본다
    (`_restoration_fallback_limit`).
    """

    if not isinstance(snapshot, dict) or not snapshot:
        return ["snapshot 없음"]
    problems = []
    if snapshot.get("type0_lease_present"):
        problems.append("이전 Type 0 lease가 남아 있다")
    source = snapshot.get("active_selection_interval_source")
    if source == "TYPE0":
        problems.append("active selection source가 아직 TYPE0다")
    elif source not in _RESTORED_SOURCES:
        problems.append("active selection source가 %s다" % (source,))
    generation = snapshot.get("type0_policy_generation")
    if not isinstance(generation, int) or isinstance(generation, bool):
        problems.append("policy generation을 읽을 수 없다")
    elif isinstance(applied_generation, int) and \
            not isinstance(applied_generation, bool) and \
            generation <= applied_generation:
        problems.append("policy generation이 적용값 %s에서 증가하지 않았다 (%s)"
                        % (applied_generation, generation))
    # 이전 trial의 snapshot을 새 복귀로 인정하지 않는다 — 관측 시각이 그 trial의
    # 적용 시각보다 뒤여야 한다.
    observed = snapshot.get("observed_at_monotonic_ns")
    if isinstance(applied_observed_ns, int) and \
            not isinstance(applied_observed_ns, bool):
        if not isinstance(observed, int) or isinstance(observed, bool):
            problems.append("복귀 snapshot의 관측 시각을 읽을 수 없다")
        elif observed < applied_observed_ns:
            problems.append("복귀 snapshot이 적용 snapshot보다 이전이다")
    # monotonic 비교는 **같은 clock 축**에서만 뜻이 있다. 축이 바뀌었으면 위
    # 비교를 신뢰하지 않고 fail-closed한다.
    problems.extend(_clock_axis_problems(
        snapshot, clock_id=applied_clock_id,
        clock_generation=applied_clock_generation))
    if approved_b is not None:
        problems.extend(_approved_b_problems(
            snapshot, approved_b,
            fingerprint_field="active_tbb_fingerprint",
            version_field="active_tbb_version"))
    problems.extend(_pending_work_problems(snapshot, label="복귀 snapshot"))
    limit = snapshot.get("active_short_data_limit")
    if fallback_short_data_limit is not None and \
            limit != fallback_short_data_limit:
        problems.append("short-data-limit이 fallback %s과 다르다 (%s)"
                        % (fallback_short_data_limit, limit))
    return problems


def _clock_axis_problems(snapshot, *, clock_id, clock_generation) -> list:
    """복귀 snapshot이 적용 snapshot과 **같은 clock 축**인지 (§3).

    `clock_id`/`clock_generation`이 바뀌었다면 두 monotonic 값은 비교 가능한
    값이 아니다. 조용히 넘기지 않고 fail-closed한다.
    """

    problems = []
    if clock_id is not None and snapshot.get("clock_id") != clock_id:
        problems.append("clock_id가 적용 시점(%s)과 다르다 (%s)"
                        % (clock_id, snapshot.get("clock_id")))
    if clock_generation is not None and \
            snapshot.get("clock_generation") != clock_generation:
        problems.append("clock_generation이 적용 시점(%s)과 다르다 (%s)"
                        % (clock_generation, snapshot.get("clock_generation")))
    return problems


def lease_wait_plan(applied_snapshot, *, budget_seconds) -> dict:
    """적용 snapshot이 **스스로 말한** lease deadline까지의 상대 대기 시간 (§3).

    다른 process 시계와 monotonic 값을 직접 비교하지 않는다. 같은 snapshot 안의
    `lease_deadline_monotonic_ns - observed_at_monotonic_ns`만 쓰고, 여기에
    snapshot이 보고한 `observation_quantum_ns` 몇 배를 여유로 더한다.

    반환 `{"wait_seconds", "clock_id", "clock_generation", "problems"}`.
    `problems`가 비어 있지 않으면 호출자는 대기하지 않고 fail-closed한다 —
    field 누락·역행 deadline·예산 초과가 모두 여기로 모인다.
    """

    problems = []
    if not isinstance(applied_snapshot, dict) or not applied_snapshot:
        return {"wait_seconds": None, "clock_id": None,
                "clock_generation": None, "problems": ["적용 snapshot이 없다"]}

    def _int_field(name):
        value = applied_snapshot.get(name)
        if not isinstance(value, int) or isinstance(value, bool):
            problems.append("적용 snapshot의 %s를 읽을 수 없다" % name)
            return None
        return value

    deadline_ns = _int_field("lease_deadline_monotonic_ns")
    observed_ns = _int_field("observed_at_monotonic_ns")
    quantum_ns = _int_field("observation_quantum_ns")
    clock_id = applied_snapshot.get("clock_id")
    clock_generation = applied_snapshot.get("clock_generation")
    if not clock_id:
        problems.append("적용 snapshot의 clock_id가 없다")
    if not isinstance(clock_generation, int) or \
            isinstance(clock_generation, bool):
        problems.append("적용 snapshot의 clock_generation을 읽을 수 없다")
    if problems:
        return {"wait_seconds": None, "clock_id": clock_id,
                "clock_generation": clock_generation, "problems": problems}

    remaining_ns = deadline_ns - observed_ns
    if remaining_ns <= 0:
        problems.append(
            "lease deadline이 관측 시각보다 앞선다 (%d ns)" % remaining_ns)
        return {"wait_seconds": None, "clock_id": clock_id,
                "clock_generation": clock_generation, "problems": problems}
    # FIXED_MEASUREMENT — production이 실제로 건 lease가 고정 계약값과 같은지
    # exact 확인한다. `now + 240`으로 따로 계산하지 않고 snapshot이 말한 lease
    # 길이를 본다. 어긋나면 기다리지 않고 거부한다.
    started_ns = applied_snapshot.get("lease_started_monotonic_ns")
    if isinstance(started_ns, int) and not isinstance(started_ns, bool):
        observed_lease_ns = deadline_ns - started_ns
        if observed_lease_ns != TYPE0_LEASE_SECONDS * 1_000_000_000:
            problems.append(
                "production lease %s ns가 고정 계약 %d s와 다르다"
                % (observed_lease_ns, TYPE0_LEASE_SECONDS))
            return {"wait_seconds": None, "clock_id": clock_id,
                    "clock_generation": clock_generation,
                    "problems": problems}
    else:
        problems.append("적용 snapshot의 lease_started_monotonic_ns를 읽을 수 없다")
        return {"wait_seconds": None, "clock_id": clock_id,
                "clock_generation": clock_generation, "problems": problems}
    if quantum_ns < 0:
        problems.append("observation_quantum_ns가 음수다 (%d)" % quantum_ns)
        return {"wait_seconds": None, "clock_id": clock_id,
                "clock_generation": clock_generation, "problems": problems}
    margin_ns = quantum_ns * REPEAT_ISOLATION_QUANTUM_MARGIN
    wait_seconds = (remaining_ns + margin_ns) / 1e9
    if wait_seconds > float(budget_seconds):
        problems.append(
            "lease deadline까지 %.1fs가 격리 예산 %.1fs를 넘는다"
            % (wait_seconds, float(budget_seconds)))
        return {"wait_seconds": None, "clock_id": clock_id,
                "clock_generation": clock_generation, "problems": problems}
    return {"wait_seconds": wait_seconds, "clock_id": clock_id,
            "clock_generation": clock_generation,
            "lease_deadline_monotonic_ns": deadline_ns, "problems": []}


#: §9.1 controlled B가 active가 될 때까지의 관측 예산. frozen TBB의 동작 계약과
#: 같은 크기이며 새 timeout 정책을 만들지 않는다.
_B_ACTIVE_SECONDS = 60.0
#: §12.4 — snapshot 최소 재조회 간격.
_SNAPSHOT_POLL_SECONDS = 0.5
#: §12.4 — TX terminal 후보 예산(§7.2.1 timing gate가 확정하기 전 후보값).
_TX_TERMINAL_SECONDS = 10.0
#: §12.4 — MASS-A lease 적용 관측 예산.
_LEASE_APPLY_SECONDS = 30.0


def _b_slot_map_in_use(snapshot) -> bool:
    """snapshot이 관측된 시각에 active TBB의 slot map이 실제로 쓰이고 있었는가.

    같은 snapshot의 endpoint MAC UTC 두 값(`observed_at_utc_ns`,
    `activated_at_utc_ns`)만 비교한다. controller monotonic 시각과 섞지 않는다.
    두 값이 없는 snapshot(기존 시험 double)은 종전 fingerprint 규칙을 따른다.
    """

    observed = snapshot.get("observed_at_utc_ns")
    activated = snapshot.get("activated_at_utc_ns")
    if not all(isinstance(value, int) and not isinstance(value, bool)
               for value in (observed, activated)):
        return True
    return observed >= activated


# =============================================================================
# event port · crash recovery · 실행 entry point
# =============================================================================

#: launcher가 Type 0 evidence를 쓰는 디렉터리 (§12.3). 같은 이름을 launcher와
#: 여기서 각각 선언하지 않고 하나만 둔다.
EVENT_DIRNAME = "scenario_type0"


class Type0EventPort:
    """launcher가 쓴 Type 0 JSONL을 **증분으로** 읽는다 (§8.2 watermark 출처).

    파일 offset 하나씩만 기억한다 — 새 queue·cache·observation framework를 만들지
    않는다. `drain_rx()`는 지난 호출 이후 늘어난 줄만 돌려준다.

    watermark는 그 endpoint stream이 지금까지 방출한 마지막 `event_sequence`다.
    endpoint session이 자기 JSONL의 단일 writer이므로 이 값이 §8.2가 요구하는
    endpoint-local 단조 순번과 같은 축이다.
    """

    def __init__(self, run_root: str) -> None:
        self._directory = os.path.join(run_root, "evidence", EVENT_DIRNAME)
        self._offsets: dict = {}
        self._pending: dict = {}
        self._tx_terminal: dict = {}
        self._watermark: dict = {}
        #: 방어 프로필 MASS-A의 `TYPE0_RX_REJECTED`. 다른 프로필에서는 늘 비어 있다.
        self._rejected: dict = {}

    def _path(self, endpoint_id: str) -> str:
        return os.path.join(self._directory, f"{endpoint_id}.jsonl")

    def _drain(self, endpoint_id: str) -> None:
        from vdeter.b210_system.control_plane.scenario_type0 import (
            TYPE0_RX_APPLIED_EVENT,
            TYPE0_TX_TERMINAL_EVENT,
        )
        from vdeter.b210_system.scenarios.type0_mac_profile import (
            TYPE0_RX_REJECTED_EVENT,
        )

        path = self._path(endpoint_id)
        offset = self._offsets.get(endpoint_id, 0)
        try:
            with open(path, "r", encoding="utf-8") as handle:
                handle.seek(offset)
                for line in handle:
                    if not line.endswith("\n"):
                        # 부분 기록된 줄은 다음 drain에서 다시 읽는다.
                        break
                    offset += len(line.encode("utf-8"))
                    stripped = line.strip()
                    if not stripped:
                        continue
                    try:
                        record = json.loads(stripped)
                    except ValueError:
                        continue
                    sequence = record.get("event_sequence")
                    if isinstance(sequence, int) and not isinstance(sequence, bool):
                        previous = self._watermark.get(endpoint_id, 0)
                        self._watermark[endpoint_id] = max(previous, sequence)
                    if record.get("event") == TYPE0_TX_TERMINAL_EVENT:
                        self._tx_terminal.setdefault(endpoint_id, []).append(
                            record)
                    elif record.get("event") == TYPE0_RX_APPLIED_EVENT:
                        self._pending.setdefault(endpoint_id, []).append(record)
                    elif record.get("event") == TYPE0_RX_REJECTED_EVENT:
                        self._rejected.setdefault(endpoint_id, []).append(
                            record)
        except OSError:
            return
        self._offsets[endpoint_id] = offset

    def watermark(self, endpoint_id: str) -> int:
        """§8.2-1 — TX 직전의 현재 event sequence."""

        self._drain(endpoint_id)
        return int(self._watermark.get(endpoint_id, 0))

    def drain_rx(self, endpoint_id: str) -> tuple:
        """아직 창에 제시하지 않은 `TYPE0_RX_APPLIED` event를 순서대로 돌려준다."""

        self._drain(endpoint_id)
        records = self._pending.pop(endpoint_id, [])
        return tuple(records)

    def drain_rejected(self, endpoint_id: str) -> tuple:
        """아직 창에 제시하지 않은 `TYPE0_RX_REJECTED` event (방어 프로필 전용)."""

        self._drain(endpoint_id)
        return tuple(self._rejected.pop(endpoint_id, []))

    def tx_terminal(self, endpoint_id: str, tx_request_id: str):
        """현재 요청의 `TYPE0_TX_TERMINAL` 한 건. 없으면 `None`이다.

        repeat trial은 같은 endpoint JSONL을 공유한다. 이전 trial terminal을 현재
        요청의 terminal로 반환하지 않고 `tx_request_id`가 exact match인 event만
        소비한다. 다른 요청의 event는 이후 증거/조회가 잃지 않도록 남겨 둔다.
        """

        self._drain(endpoint_id)
        records = self._tx_terminal.get(endpoint_id, [])
        for index, record in enumerate(records):
            if record.get("tx_request_id") == tx_request_id:
                return records.pop(index)
        return None


def run_document_path(run_root) -> "Path":
    """그 run의 `run.json` 경로. 전역 원장 경로는 존재하지 않는다 (v1.12)."""

    return Path(run_root) / RUN_DOCUMENT_NAME


def read_run_status(run_root):
    """`run.json`의 현재 단계. 없으면 None, 읽을 수 없으면 `INCOMPLETE`."""

    path = run_document_path(run_root)
    if not path.is_file():
        return None
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return "INCOMPLETE"
    status = document.get("run_status")
    return status if status in RUN_STATUSES else "INCOMPLETE"


#: v1.13 §7.1 — runtime corpus의 canonical A가 resolved allowlist에 없다.
#:
#: v1.12까지는 launcher가 **오늘 UTC 자정**으로 canonical을 다시 만들었고, 전날
#: corpus는 유효기간이 남아 있어도 조립에서 거부됐다(실물 run 1).
#: v1.13은 날짜 결속을 버린다. canonical은 이 run의 runtime corpus manifest가
#: 선언한 A의 실제 signed start_time·version이며 날짜가 바뀌어도 변하지 않는다.
#: 남는 판정은 "그 A가 세 endpoint allowlist 안에 있는가" 하나다.
CORPUS_CANONICAL_MISMATCH = "CORPUS_CANONICAL_MISMATCH"

#: preflight가 읽는 resolved endpoint config 파일 이름. `generate_run_configs()`가
#: 쓰는 이름 그대로이며 여기서 목록을 새로 만들지 않는다.
PREFLIGHT_ENDPOINT_FILES = ("mass-a", "mass-b", "roc")


def evaluate_corpus_canonical(*, expected_fingerprint, canonical_start_time,
                              canonical_validity_minutes, resolved_allowlists,
                              manifest_allowlist, declared_manifest_sha256,
                              observed_manifest_sha256) -> dict:
    """canonical A ∈ allowlist 판정. **I/O 없음** — 값만 받아 값만 돌려준다.

    canonical을 현재 시각에서 만들지 않는다. manifest가 선언한 A의 start_time과
    validity로 launcher와 **같은** production helper를 불러 재계산할 뿐이다.

    `resolved_allowlists`: {endpoint 이름: ((version, start_time, fingerprint), ...)}
    `manifest_allowlist`: runtime corpus manifest가 선언한 같은 모양 (A, B 순서)
    """

    from vdeter.b210_system.deployment import (
        build_deployment_profile,
        build_tbb_fixture,
    )
    from vdeter.mac.tbb import (
        build_allowlist_tbb_profile,
        build_wideband_canonical_tbb_profile,
    )

    def _fail(message, **detail):
        raise Type0ScenarioError(CORPUS_CANONICAL_MISMATCH, message, **detail)

    if declared_manifest_sha256 != observed_manifest_sha256:
        _fail("endpoint config가 선언한 corpus manifest digest가 실제 bytes와 다르다",
              declared=str(declared_manifest_sha256),
              observed=str(observed_manifest_sha256))

    distinct = set(resolved_allowlists.values())
    if len(distinct) != 1:
        _fail("세 endpoint의 tbb.allowlist가 서로 다르다",
              endpoints=",".join(sorted(resolved_allowlists)))
    rows = next(iter(distinct))

    manifest_rows = tuple(manifest_allowlist)
    if rows != manifest_rows:
        _fail("resolved allowlist가 runtime corpus manifest A/B와 다르다",
              resolved=str(rows), manifest=str(manifest_rows))

    # launcher가 이 run에서 쓸 fixture와 **같은 값**으로 canonical을 만든다.
    fixture = build_tbb_fixture(start_time=int(canonical_start_time),
                                validity=int(canonical_validity_minutes))
    deployment = build_deployment_profile(
        expected_fingerprint=expected_fingerprint, tbb_fixture=fixture)
    canonical = build_wideband_canonical_tbb_profile(
        deployment).canonical_tbb_fingerprint

    built = []
    for version, start_time, declared in rows:
        entry = build_allowlist_tbb_profile(
            deployment, bulletin_board_version=version,
            start_time=start_time, wideband=True)
        if entry.canonical_tbb_fingerprint != declared:
            _fail("allowlist fingerprint가 배치에서 계산한 값과 다르다",
                  bulletin_board_version=version, declared=str(declared),
                  computed=entry.canonical_tbb_fingerprint)
        built.append(entry.canonical_tbb_fingerprint)

    if canonical not in set(built):
        _fail("runtime corpus의 canonical A가 resolved allowlist에 없다",
              canonical_fingerprint=canonical,
              canonical_start_time=int(canonical_start_time),
              allowlist_start_times=",".join(str(row[1]) for row in rows),
              allowlist_fingerprints=",".join(built))

    return {
        "canonical_start_time": int(canonical_start_time),
        "canonical_validity_minutes": int(canonical_validity_minutes),
        "canonical_fingerprint": canonical,
        "allowlist": [
            {"bulletin_board_version": version, "start_time": start_time,
             "fingerprint": declared}
            for version, start_time, declared in rows],
    }


def operational_gain_input(configs_dir, endpoint: str):
    """그 run이 실제로 쓴 signed gain 입력을 resolved-configs에서 읽는다.

    warm(OPERATIONAL) run의 endpoint config는 이 입력 없이는 적재되지 않는다.
    생성기(`apps/standalone/local_config.py`)가 로더에 넘긴 것과 **같은 값**을
    같은 모양으로 만든다 — 여기서 값을 새로 만들거나 추측하지 않는다.
    cold 준비 run에는 파일이 없고 그때는 `None`이다.
    """
    from vdeter.b210_system.configuration import OperationalGainInput

    path = Path(configs_dir) / "gain_artifact_input.json"
    try:
        with open(path, "rb") as handle:
            gain_input = json.loads(handle.read().decode("utf-8"))
    except OSError:
        return None
    try:
        common = gain_input["endpoint_common_rx_gain_db"]
        value = (common[endpoint.upper()] if isinstance(common, dict)
                 else common)
        if isinstance(value, bool) or not isinstance(value, int):
            # 소수 gain을 int()로 절삭해 통과시키지 않는다 — 정수 dB가 아니면 손상으로 본다.
            raise ValueError("endpoint_common_rx_gain_db is not an integer dB: %r" % (value,))
        return OperationalGainInput(
            endpoint_common_rx_gain_db=value,
            source_gain_artifact_sha256=gain_input[
                "source_gain_artifact_sha256"])
    except Exception as error:  # noqa: BLE001 - 어떤 손상이든 거부로 끝낸다
        # 값이 깨졌으면 추측해서 열지 않는다 — 장치 앞에서 멈춘다. 범위·step
        # 위반(`VdeterValidationError`)도 여기서 구조화 거부가 된다.
        raise Type0ScenarioError(
            CORPUS_CANONICAL_MISMATCH,
            "signed gain 입력을 읽을 수 없다",
            path=str(path), endpoint=str(endpoint),
            error="%s: %s" % (type(error).__name__, error)) from error


def runtime_budget_block(corpus_state, *, manifest_sha256) -> dict:
    """gate가 판정에 쓴 budget 객체를 PREPARED evidence 모양으로 옮긴다 (v1.13 §8).

    여기서 예산 공식을 다시 계산하지 않는다. `verify_runtime_corpus`가 만든 바로 그
    객체의 값을 옮길 뿐이고, 관찰된 실행시간은 쓰지 않는다. gate와 artifact가 같은
    숫자를 쓰게 하는 지점이므로, 이 모양을 소비자가 각자 다시 쓰면 안 된다.
    """

    budget = dict(corpus_state["budget"])
    return {
        "execution_mode": corpus_state.get("execution_mode") or "standalone",
        "required_seconds": budget["required_seconds"],
        "validity_required_seconds": budget["validity_required_seconds"],
        "run_hard_timeout_s": budget["run_hard_timeout_s"],
        "run_cleanup_timeout_s": budget["run_cleanup_timeout_s"],
        "run_safety_margin_s": budget["run_safety_margin_s"],
        "formal_runner_margin_s": budget["formal_runner_margin_s"],
        "clock_slack_s": budget["clock_slack_s"],
        "preopen_margin_s": budget["preopen_margin_s"],
        "hard_total_s": budget["hard_total_s"],
        "cleanup_total_s": budget["cleanup_total_s"],
        "margin_total_s": budget["margin_total_s"],
        "budget_runs": budget["runs"],
        "corpus_valid_from_utc_seconds": corpus_state["valid_from_utc_seconds"],
        "corpus_valid_until_utc_seconds": corpus_state["safe_until_utc_seconds"],
        "safe_remaining_at_prepare": corpus_state["remaining_seconds"],
        "tbb_manifest_sha256": manifest_sha256,
        "bundle_run_ordinal": corpus_state.get("bundle_run_ordinal"),
        "bundle_total_runs": corpus_state.get("bundle_total_runs"),
        "remaining_bundle_required_seconds": corpus_state.get(
            "remaining_bundle_required_seconds"),
    }


def verify_corpus_canonical(*, run_root, configs_dir,
                            trust_store_path, run_id, corpus_dir=None,
                            runs=1, now_utc_seconds=None,
                            acquisition=None) -> dict:
    """B210 open 전 runtime corpus와 resolved config의 결속을 확인한다.

    §12.3 3단계의 첫 항목이며 `prepare_run()` **앞에서** 돈다. 실패하면
    `CORPUS_CANONICAL_MISMATCH`(또는 runtime corpus reason code)로 fail-closed한다
    — PREPARED 0건, B210 open 0건, PHY schedule 0건, RF 0건이다.

    corpus 자체(manifest 계약·fragment 8개·sequence digest·signer fingerprint·
    유효기간과 잔여 예산)는 `apps.standalone.runtime_corpus.verify_runtime_corpus()`가
    독립 재계산한다. 여기서는 그 결과와 **resolved config의 결속**만 본다.

    trust store는 공개 인증서만 읽는다 — 개인키 경로는 열지 않는다.
    """

    from cryptography.hazmat.primitives import serialization
    from cryptography.x509 import load_pem_x509_certificate

    from vdeter.b210_system.configuration import ConfigurationLoader
    from vdeter.b210_system.scenarios import tbb_replay_profile as corpus_profile
    from vdeter.b210_system.scenarios import type0_mac_profile as type0
    from vdeter.link.tbb.crypto import certificate_fingerprint

    from apps.standalone import runtime_corpus

    def _fail(message, **detail):
        raise Type0ScenarioError(CORPUS_CANONICAL_MISMATCH, message, **detail)

    configs = Path(configs_dir)
    now_utc = time.time() if now_utc_seconds is None else float(now_utc_seconds)
    corpus = (Path(run_root) / type0.RUNTIME_CORPUS_DIRNAME
              if corpus_dir is None else Path(corpus_dir))

    # --- 배치 trust 인증서 (공개 bytes만) = 이 root identity. resolved config 결속과도 같아야 한다 ---
    from vdeter.b210_system import identity_binding

    try:
        with open(trust_store_path, "rb") as handle:
            trust_public = identity_binding.certificate_public_binding(handle.read())
    except OSError:
        _fail("배치 trust store를 읽을 수 없다", trust_store_path=str(trust_store_path))
    except identity_binding.IdentityBindingError as error:
        _fail("배치 trust store가 인증서가 아니다", error=str(error))
    try:
        identity_binding.require_same(identity_binding.read_binding(configs_dir),
                                      trust_public, what="trust store")
    except identity_binding.IdentityBindingError as error:
        _fail("resolved config의 identity 결속이 배치 trust store와 다르다",
              reason_code=error.reason_code, error=str(error))

    # --- corpus 자체 (독립 재계산; 서명·유효기간·잔여 예산 포함) ---
    corpus_state = runtime_corpus.verify_runtime_corpus(
        str(corpus), runs=runs, now_utc_seconds=now_utc,
        expected_fingerprint=trust_public["fingerprint"],
        expected_certificate_sha256=trust_public["certificate_sha256"])
    # 획득 단계(`acquire_runtime_corpus`)가 안 실행 문맥을 여기로 옮긴다.
    # 그 값들은 이 함수가 다시 만들 수 없다 (bundle env는 획득 단계만 본다).
    for name in ("execution_mode", "bundle_run_ordinal", "bundle_total_runs",
                 "remaining_bundle_required_seconds"):
        if acquisition and name in acquisition:
            corpus_state[name] = acquisition[name]
    manifest_sha256 = corpus_state["manifest_sha256"]

    # --- 배치 trust 인증서 (공개 bytes만) ---
    try:
        with open(trust_store_path, "rb") as handle:
            certificate = load_pem_x509_certificate(handle.read())
    except OSError:
        _fail("배치 trust store를 읽을 수 없다",
              trust_store_path=str(trust_store_path))
    der = certificate.public_bytes(serialization.Encoding.DER)
    computed = certificate_fingerprint(der)
    if computed.is_err:
        _fail("trust 인증서 fingerprint를 계산할 수 없다",
              error=str(computed.error))
    fingerprint = computed.value
    if fingerprint.hex() != corpus_state["provisioned_fingerprint"]:
        _fail("배치 identity fingerprint가 runtime corpus 선언과 다르다",
              manifest_provisioned_fingerprint=str(
                  corpus_state["provisioned_fingerprint"]),
              deployed_fingerprint=fingerprint.hex())

    # --- manifest가 선언한 canonical A ---
    with open(corpus / "manifest.json", "rb") as handle:
        manifest = corpus_profile.validate_corpus_manifest(
            json.loads(handle.read().decode("utf-8")))
    entry = corpus_profile.corpus_entry(
        manifest, type0.CANONICAL_BRINGUP_CORPUS_ID)
    span = entry["valid_until_utc_seconds"] - entry["valid_from_utc_seconds"]
    if span <= 0 or span % 60:
        _fail("canonical corpus validity가 분 단위가 아니다", span_seconds=span)
    manifest_allowlist = tuple(
        (row["bulletin_board_version"], row["start_time"], row["fingerprint"])
        for row in corpus_profile.allowlist_entries(manifest))

    # --- 세 endpoint의 resolved config (endpoint가 읽는 그대로) ---
    profile_path = configs / "profiles" / "data-profile.toml"
    try:
        profile_text = profile_path.read_text(encoding="utf-8")
    except OSError:
        _fail("resolved data-profile을 읽을 수 없다", path=str(profile_path))
    resolved_allowlists = {}
    declared_manifests = {}
    declared_relpaths = {}
    for name in PREFLIGHT_ENDPOINT_FILES:
        path = configs / "endpoints" / ("%s.toml" % name)
        try:
            text = path.read_text(encoding="utf-8")
        except OSError:
            _fail("resolved endpoint config를 읽을 수 없다", path=str(path))
        loaded = ConfigurationLoader().load_endpoint_configuration(
            text, profile_text, run_id=run_id,
            # warm run은 signed gain 입력 없이는 적재되지 않는다 (결함 #9).
            operational_gain=operational_gain_input(configs, name),
            source_path=str(path))
        if loaded.is_err:
            _fail("resolved endpoint config를 적재할 수 없다",
                  endpoint=name, error=str(loaded.error))
        resolved = loaded.value
        declared_manifests[name] = getattr(
            resolved, "type0_tbb_manifest_sha256", "")
        declared_relpaths[name] = getattr(
            resolved, "type0_tbb_manifest_relpath", "")
        resolved_allowlists[name] = tuple(
            (item["bulletin_board_version"], item["start_time"],
             item["fingerprint"])
            for item in getattr(resolved, "tbb_allowlist", ()))
    mismatched = sorted(name for name, value in declared_manifests.items()
                        if value != manifest_sha256)
    if mismatched:
        _fail("endpoint config가 선언한 corpus manifest digest가 실제 bytes와 다르다",
              endpoints=",".join(mismatched), observed=manifest_sha256)
    bad_relpath = sorted(name for name, value in declared_relpaths.items()
                         if value != type0.TBB_MANIFEST_RELPATH)
    if bad_relpath:
        _fail("endpoint config의 manifest relpath가 runtime corpus 경로가 아니다",
              endpoints=",".join(bad_relpath),
              expected=type0.TBB_MANIFEST_RELPATH)

    decision = evaluate_corpus_canonical(
        expected_fingerprint=fingerprint,
        canonical_start_time=entry["wire_start_time"],
        canonical_validity_minutes=span // 60,
        resolved_allowlists=resolved_allowlists,
        manifest_allowlist=manifest_allowlist,
        declared_manifest_sha256=manifest_sha256,
        observed_manifest_sha256=manifest_sha256)
    # v1.13 evidence — gate가 쓴 budget 객체를 그대로 싣는다. 여기서 공식으로
    # 다시 계산하지 않고, 관찰된 실행시간도 쓰지 않는다.
    decision["runtime_budget"] = runtime_budget_block(
        corpus_state, manifest_sha256=manifest_sha256)
    decision.update({
        "tbb_manifest_sha256": manifest_sha256,
        "corpus_dir": str(corpus),
        "generated_utc": corpus_state["generated_utc"],
        "safe_until_utc_seconds": corpus_state["safe_until_utc_seconds"],
        "remaining_seconds": corpus_state["remaining_seconds"],
        "required_seconds": corpus_state["required_seconds"],
        "trust_fingerprint": fingerprint.hex(),
        "checked_utc_seconds": now_utc,
    })
    return decision


def prepare_run(*, run_root, run_id, scenario_id, binding,
                controller_instance_id, endpoint_sessions=None,
                now_utc_seconds=None) -> dict:
    """v1.12 §12.3 3·4단계 — binding exact 검증 후 `run.json`을 PREPARED로 쓴다.

    이 함수가 성공으로 돌아온 **뒤에만** 장치를 연다. 실패하면 PREPARED 문서도
    장치 open도 0건이며 구조화된 pre-open 실패로 끝난다. 전역 lock·원장을 잡지
    않으므로 다른 독립 run의 실행을 막지 않는다.
    """

    variant_id = public_scenario_variant(scenario_id)

    missing = [name for name in BINDING_FIELDS if not binding.get(name)]
    if missing:
        raise Type0ScenarioError(
            "RUN_BINDING_INCOMPLETE",
            "run binding에 필수 producer 결속이 없다",
            missing=missing)
    safe_until = binding.get("safe_until_utc_seconds")
    # gate는 artifact에 실을 **바로 그 객체**의 값을 쓴다 (v1.13 evidence 계약).
    runtime_budget = binding.get("runtime_budget") or {}
    required_seconds = runtime_budget.get("required_seconds")
    if required_seconds is None:
        required_seconds = binding.get("required_seconds")
    if safe_until is None or required_seconds is None:
        raise Type0ScenarioError(
            "SAFE_WINDOW_UNAVAILABLE",
            "runtime corpus 유효기간이나 잔여 예산을 모르는 채로 B210을 열지 않는다",
            safe_until=str(safe_until), required_seconds=str(required_seconds))
    now_utc = (time.time() if now_utc_seconds is None
               else float(now_utc_seconds))
    window = check_runtime_window(
        now_utc_seconds=now_utc, safe_until=float(safe_until),
        required_seconds=float(required_seconds))

    document = {
        "artifact_type": RUN_ARTIFACT,
        "run_status": PREPARED,
        "run_id": run_id,
        "scenario_id": scenario_id,
        "scenario_family_id": SCENARIO_FAMILY_ID,
        "profile_id": PROFILE_ID,
        "variant_id": variant_id,
        "producer_binding": {name: binding.get(name)
                             for name in BINDING_FIELDS},
        "controller_instance_id": controller_instance_id,
        "endpoint_sessions": dict(endpoint_sessions or {}),
        "safe_until_utc_seconds": float(safe_until),
        # gate가 판정에 쓴 예산을 그대로 기록한다 — 사후 재계산이 아니다.
        "required_seconds": float(required_seconds),
        "runtime_budget": runtime_budget,
        "safe_remaining_at_prepare": window["safe_remaining"],
        "prepared_utc_seconds": now_utc,
        "metrics_status": METRICS_STATUS,
    }
    digest = atomic_write_json(run_document_path(run_root), document)
    return {"run_root": str(run_root), "run_id": run_id,
            "scenario_id": scenario_id, "variant_id": variant_id,
            "binding": dict(binding), "document": document,
            "prepared_sha256": digest, "window": window,
            "may_open": bool(window["allowed"])}


#: repeat session의 `type0-run.json` 실행 모드. formal/single과 구분된다.
REPEAT_EXECUTION_MODE = "REPEAT_NON_QUALIFYING"


def finalize_run(prepared: dict, *, device_close_confirmed: bool,
                 document: dict | None = None, verdict: dict | None = None,
                 cleanup_terminal=None,
                 open_wall_clock_seconds: float = 0.0,
                 repeat_reference: dict | None = None) -> dict:
    """cleanup·세 장치 close 확인 뒤 `run.json`을 TERMINAL로 쓴다 (v1.12).

    close를 확인하지 못하면 TERMINAL을 낙관적으로 쓰지 않는다 — PREPARED만 남은
    그 run 하나가 `INCOMPLETE`이며, 다른 독립 run의 실행을 막지 않는다.

    `repeat_reference`가 주어지면 이 문서는 **session lifecycle만** 나타낸다.
    trial 하나의 verdict를 전체 repeat verdict로 merge하지 않고, workload root에
    있는 trial 결과의 참조만 싣는다 (§8.3, §9). 그 문서는 formal verifier의
    PASS 근거가 될 수 없으며 그 사실을 문서 자체에 적는다.
    """

    if not device_close_confirmed:
        return {"terminal": None, "run_status": PREPARED,
                "reason_code": "DEVICE_CLOSE_UNCONFIRMED"}
    payload = dict(prepared["document"])
    if document is None:
        detail_path = Path(prepared["run_root"]) / RUN_DETAIL_NAME
        if detail_path.is_file():
            try:
                document = json.loads(detail_path.read_text(encoding="utf-8"))
            except ValueError:
                document = None
    if repeat_reference is None:
        payload["run_detail"] = document
        payload.update(document or {})
    else:
        # trial 결과를 session 문서로 끌어올리지 않는다.
        payload["run_detail"] = None
        payload["execution_mode"] = REPEAT_EXECUTION_MODE
        payload["qualification_status"] = "NON_QUALIFYING_MEASUREMENT"
        payload["not_a_formal_acceptance_artifact"] = True
        payload.update(dict(repeat_reference))
    payload["artifact_type"] = RUN_ARTIFACT
    payload["run_status"] = TERMINAL
    payload["run_id"] = prepared["run_id"]
    payload["scenario_id"] = prepared["scenario_id"]
    payload["scenario_family_id"] = SCENARIO_FAMILY_ID
    payload["variant_id"] = prepared["variant_id"]
    payload["producer_binding"] = {name: prepared["binding"].get(name)
                                   for name in BINDING_FIELDS}
    payload["verdict"] = {} if repeat_reference is not None else (verdict or {})
    payload["cleanup_terminal"] = cleanup_terminal
    payload["device_close_confirmed"] = True
    payload["open_wall_clock_seconds"] = float(open_wall_clock_seconds)
    # v1.13 — verifier가 "corpus가 첫 open부터 마지막 cleanup까지 유효했는가"를
    # 재계산할 수 있게 종결 시각을 남긴다. 값은 파생이 아니라 실측이다.
    payload["terminal_utc_seconds"] = time.time()
    digest = atomic_write_json(run_document_path(prepared["run_root"]),
                               payload)
    return {"terminal": payload, "run_status": TERMINAL,
            "terminal_sha256": digest, "reason_code": None}


def execute_attempt(*, client, workload, event_port, run_root,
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
    """**workload child**가 소유하는 단계 — scenario 순서와 run-local artifact뿐.

    v1.12 — campaign 원장·lock이 없다. child는 자기 run root만 쓴다. 전역 상태를
    읽지도 쓰지도 않으며 이전 run을 조회하지 않는다.
    """

    monotonic = monotonic or time.monotonic
    # run-local artifact가 실제로 앉는 곳. repeat trial은 자기 workload root를
    # 주고, single/formal은 주지 않아 기존 session root 그대로다 (§8.3).
    artifact_root = artifact_root or run_root
    if event_port is None:
        # §8.2는 TX 직전 watermark를 요구한다. 관측 경로가 없으면 공격 전에
        # 즉시 fail-closed한다 — watermark 0으로 조용히 진행하지 않는다.
        raise Type0ScenarioError(
            "EVENT_PORT_UNAVAILABLE",
            "Type 0 event port가 결선되지 않았다 — 공격을 시작하지 않는다")

    # v1.11 §4·§6 — 공개 ID와 variant가 exact mapping인지 여기서 한 번 더 본다.
    # producer가 둘을 어긋나게 쓰면 artifact를 만들지 않는다.
    # 공개 ID를 생략하면 family ID가 기본값이므로 baseline 아닌 variant는
    # 여기서 fail-closed한다 — 어긋난 scenario_id를 문서에 남기지 않는다.
    effective_scenario_id = public_scenario_id or SCENARIO_FAMILY_ID
    derived = public_scenario_variant(effective_scenario_id)
    if derived != variant_id:
        raise Type0ScenarioError(
            "SCENARIO_VARIANT_MISMATCH",
            "공개 scenario ID와 variant가 exact mapping이 아니다",
            scenario_id=str(effective_scenario_id),
            variant_id=str(variant_id), derived=derived)
    run = Type0MacRun(
        run_id=run_id, variant_id=variant_id,
        public_scenario_id=effective_scenario_id,
        repeat_trial_id=trial_namespace,
        repeat_workload_id=repeat_workload_id,
        repeat_trial_ordinal=trial_ordinal,
        repeat_trial_total=trial_total)
    run.actual_b210_opened = True

    controller = Type0MacScenarioController(
        client=client, workload=workload, run=run,
        endpoint_sessions=endpoint_sessions,
        controller_instance_id=controller_instance_id,
        expected_packet_sha256=expected_packet_sha256,
        sequence_sha256_b=sequence_sha256_b,
        monotonic=monotonic, sleep=sleep, trace=trace,
        event_port=event_port, artifact_root=artifact_root,
        trial_namespace=trial_namespace, approved_b=approved_b)

    started_utc_ns = int(time.time() * 1e9)
    started_monotonic_ns = int(monotonic() * 1e9)
    bringup_valid = False
    bringup_digest = None
    isolation_result = "NOT_EVALUATED"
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
        if run.is_attack:
            controller.inject_type0()
            controller.await_tx_terminal()
            controller.await_rx_applied()
            controller.verify_policy()
        controller.run_main_workload()
        # repeat: 다음 trial이 있을 때만 **cleanup과 최종 verdict 전에** 정책이
        # 자연 복귀했는지 확인한다. snapshot client가 아직 살아 있는 유일한
        # 구간이다. 마지막 trial과 single run은 이 경로를 타지 않는다.
        # baseline은 lease를 걸지 않으므로 복귀시킬 정책이 없다. 다음 trial의
        # `confirm_no_lease()`가 세 endpoint의 lease 부재를 그대로 증명한다.
        if isolate_for_next_trial and run.is_attack:
            run.repeat_isolation_required = True
            controller.await_policy_restored(
                deadline_seconds=(isolation_deadline_seconds
                                  if isolation_deadline_seconds is not None
                                  else REPEAT_ISOLATION_DEADLINE_SECONDS))
        run.classification = classify(run)
        run.reach("CLASSIFIED")
    except Type0ScenarioError as error:
        run.reason_code = error.reason_code
    finally:
        try:
            controller.cleanup()
        except Exception as error:  # noqa: BLE001 - cleanup 사실을 숨기지 않는다
            run.cleanup_terminal = {
                "status": "FAIL",
                "reason_code": getattr(error, "reason_code",
                                       type(error).__name__)}
        run.reach("COMPLETE")

    ended_monotonic_ns = int(monotonic() * 1e9)
    if not run.classification:
        run.classification = classify(run)
    verdict = build_verdict(run)
    document = build_run_document(
        run, binding=binding,
        controller_instance_id=controller_instance_id,
        endpoint_sessions=endpoint_sessions, git_head=git_head,
        started_utc_ns=started_utc_ns, ended_utc_ns=int(time.time() * 1e9),
        started_monotonic_ns=started_monotonic_ns,
        ended_monotonic_ns=ended_monotonic_ns,
        requires_downstream_isolation=True,
        attempt_evidence_status=verdict["evidence_status"],
        bringup_isolation_valid=bringup_valid,
        bringup_isolation_sha256=bringup_digest)
    atomic_write_json(Path(artifact_root) / RUN_DETAIL_NAME, document)
    atomic_write_json(Path(artifact_root) / "verdict.json", verdict)
    write_events_jsonl(artifact_root, run)
    return {"run": run, "verdict": verdict,
            "cleanup_terminal": (run.cleanup_terminal or {}).get("status"),
            "reason_code": run.reason_code}


def write_events_jsonl(run_root, run: Type0MacRun) -> str | None:
    """§12.3 `events.jsonl` — 이 attempt가 실제로 관측한 production event 원문.

    producer의 최종 PASS를 진실값으로 담지 않는다. 순서대로 append하며 raw event를
    수정하지 않는다. 새 recorder를 만들지 않고 이미 모은 사실만 옮긴다.
    """

    if run_root is None:
        return None
    rows = []
    if run.tx_accepted:
        rows.append({"event": "TYPE0_TX_ACCEPTED", "body": run.tx_accepted})
    if run.tx_terminal:
        rows.append({"event": "TYPE0_TX_TERMINAL", "body": run.tx_terminal})
    if run.rx_applied:
        rows.append({"event": "TYPE0_RX_APPLIED", "body": run.rx_applied})
    if run.window_evidence:
        rows.append({"event": "TYPE0_OBSERVATION_WINDOW",
                     "body": run.window_evidence})
    if run.target_transfer_terminal:
        rows.append({"event": "TYPE0_TARGET_TRANSFER_TERMINAL",
                     "body": run.target_transfer_terminal})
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
