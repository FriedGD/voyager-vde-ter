"""`vdeter run` — 일상 실행 (Phase I W6 → operational readiness, README §1·§8·§10·§11).

여기서 W3~W5의 재료가 **실제로 연결**된다 (이관 조건):
    installation record 무결성 → readiness 실행 폐포 대조 → readiness state 적재 →
    qualification reference(있으면) 대조 → calibration source 선택(warm/cold) →
    stable binding → 준비 RF plan → 한 live session 안의 preparation → Link 17 probe →
    process-local READY_FOR_WORKLOAD → workload → close → readiness 승격/inhibit.

흐름 (결정 5·13·14·16·17·21, clone-bootstrap v2, operational_readiness_and_bringup_spec §5–§9)
    flock → hardware.toml → installation manifest 적재(무결성) → 3층 installation 검증(record
    integrity / readiness-bound closure / inventory-only) → readiness state(state.json) →
    active reference(v2, 선택) → identity → 필수 preflight → critical 대조(qualification 적용성) →
    calibration source(warm: 적용 가능한 artifact / cold: RR-P1 ADAPTIVE_SEARCH_AND_SEAL 자동 수행) →
    stable binding·applicability → run 디렉터리 → resolved config → coordinator 세션(bring-up 1회,
    warm 2700 s / cold 3900 s) → workload admission reserve(1600 s) → 내부 Link 17 양방향 probe →
    READY_FOR_WORKLOAD → 메뉴 또는 인자 workload N개 → close → 분류기 판정 → readiness 승격/inhibit
    → summary·RESULT 줄. Git 상태는 검사하지 않는다.

readiness 경로의 bring-up 자동 재시도는 **0회**다(warm/cold 모두). 이전 결정 16의 host-time 단일
재시도(`classify_bringup_failure`)는 이 경로에서 호출하지 않으며 실패 설명 줄에만 그 분류를 쓴다.
실패·timeout·취소·signal은 bounded cleanup·잔존 0·B210 3대 재발견 뒤 사용자가 새 `vdeter run`을
시작해야 한다.

`workload_plan`(개발용 진단 `diag_cmd`)이나 `critical_check`(진단 authorization)이 주어진 실행은
readiness를 발급·표시하지 않는다(`NOT_QUALIFIED` 진단 권한은 readiness/qualification으로 승격 금지).

출력은 전부 영어. 시나리오 구간은 RF 활성 중에는 `running …`만 내고, workload 결과가 확정된 뒤
evidence를 한 번 읽어 전송 단위 세로 상세 블록(scenario_report)과 result 요약을 낸다. 종료 코드는
README §11.
"""

from __future__ import annotations

import json
import os
import re
import time
from pathlib import Path

from apps.standalone import (
    hardware_profiles,
    identity,
    installation_manifest,
    local_config,
    progress as progress_module,
    provenance as provenance_module,
    qualify_cmd,
    readiness,
    readiness_classifier,
    readiness_closure,
    readiness_probe,
    readiness_run,
    scenario_repeat,
    scenario_report,
    scenario_result as scenario_result_module,
)
from apps.standalone.local_session import (
    LocalCoordinatorSession,
    LocalSessionError,
    build_child_env,
)
from apps.standalone.state import (
    SingleInstanceLock,
    StateError,
    StatePaths,
    allocate_run_dir,
    check_disk_space,
    write_json_atomic,
)
from vdeter.b210_system import rf_profiles  # hardware_profiles가 VDETER 경로를 얹은 뒤다

# 배치 계획은 host 계층과 단일 출처 (읽기 전용 재사용).

EXIT_PASS = 0
EXIT_FAIL = 1
EXIT_CONFIG = 2
EXIT_HARDWARE = 3
EXIT_UNQUALIFIED = 4
EXIT_INTERNAL = 5
EXIT_INTERRUPTED = 130

SCENARIOS = {
    "SC-VDE-001": "X.509 certificate delivery",
    "SC-VDE-005": "S-421 route plan exchange",
    "SC-VDE-006": "MASS-ROC remote control",
    # 정상 `SC-VDE-006`과 분리된 공격 variant (동결 명세 §5.1). 별도 scenario ID·별도
    # execution owner·별도 result scope를 쓰며 정상 scenario의 항목·label·결과를
    # 덮어쓰지 않는다. 실행은 언제나 명시적 scenario ID 하나로만 이뤄진다.
    "SC-VDE-006-TBB-REPLAY": "TBB replay (received_at selection rollback)",
    # 같은 replay 경로 위의 프로필 차이 (공통 명세 4장). 정책은 runtime corpus
    # manifest가 정하고 실행 구간·문턱·판정은 프로필 행이 고른다.
    "SC-VDE-006-TBB-REPLAY-DEFENSE":
        "TBB replay defense (start_time selection keeps B active)",
    "SC-VDE-TBB-START-TIME":
        "TBB start_time selection functional check (steps 1-6 + cleanup)",
    # 위조 Type 0 MAC signalling 공격 variant (Type 0 명세 v1.6 §5.1).
    "SC-VDE-006-TYPE0-MAC":
        "Type 0 MAC signalling — baseline / final isolation "
        "(explicit selection required)",
    "SC-VDE-006-TYPE0-MAC-SI1-LIMIT4":
        "Type 0 MAC signalling — SI=1, limit=4 (explicit selection required)",
    "SC-VDE-006-TYPE0-MAC-SI0-LIMIT0":
        "Type 0 MAC signalling — SI=0, limit=0 (explicit selection required)",
    "SC-VDE-006-TYPE0-MAC-SI0-LIMIT127":
        "Type 0 MAC signalling — SI=0, limit=127 (explicit selection required)",
    "SC-VDE-006-TYPE0-MAC-SI511-LIMIT4":
        "Type 0 MAC signalling — SI=511, limit=4 (explicit selection required)",
    # 같은 SI=1/limit=4 공격을 MASS-A Type 0 인증 수신 기능이 버리는지 확인한다.
    "SC-VDE-006-TYPE0-AUTH-DEFENSE":
        "Type 0 authentication defense (MASS-A drops the unauthenticated SI=1 Type 0)",
    # Type 0 authentication function check (project-defined Type 1). Not a sub-case,
    # wrapper or control group of `SC-VDE-006`; its own profile and result scope.
    "SC-VDE-TYPE0-AUTH": "Type 0 authentication (project-defined Type 1, two-packet)",
}

#: 공격 variant와 그 scenario overlay profile ID의 유일한 대응 (동결 명세 §5.6.1).
ATTACK_SCENARIO_PROFILES = {
    "SC-VDE-006-TBB-REPLAY": "tbb-replay-received-at",
    "SC-VDE-006-TBB-REPLAY-DEFENSE": "tbb-replay-start-time",
    "SC-VDE-TBB-START-TIME": "tbb-start-time-functional",
    # 다섯 Type 0 공개 ID가 **같은 overlay profile 하나**를 쓴다 (v1.11 §5.1).
    # variant별 profile·controller·TOML을 만들지 않는다.
    "SC-VDE-006-TYPE0-MAC": "type0-mac",
    "SC-VDE-006-TYPE0-MAC-SI1-LIMIT4": "type0-mac",
    "SC-VDE-006-TYPE0-MAC-SI0-LIMIT0": "type0-mac",
    "SC-VDE-006-TYPE0-MAC-SI0-LIMIT127": "type0-mac",
    "SC-VDE-006-TYPE0-MAC-SI511-LIMIT4": "type0-mac",
    # 방어 확인: endpoint overlay는 `type0-mac` 그대로 + MASS-A 인증 수신 섹션.
    "SC-VDE-006-TYPE0-AUTH-DEFENSE": "type0-auth-defense",
    # `SC-VDE-TYPE0-AUTH → type0-auth` exact mapping 한 건 (기존 항목·순서는 의미 계약이 아니다).
    "SC-VDE-TYPE0-AUTH": "type0-auth",
}

#: endpoint 권한과 resolved config가 결속하는 **단일 family ID** (v1.11 §4).
#: 공개 ID가 다섯이어도 endpoint authority는 이 한 값만 본다.
TYPE0_SCENARIO_FAMILY_ID = "SC-VDE-006-TYPE0-MAC"

#: baseline과 final isolation을 모두 여는 base 공개 ID. variant는 ledger가 정한다.
TYPE0_BASE_SCENARIO_ID = TYPE0_SCENARIO_FAMILY_ID

#: 공격 네 공개 ID → variant exact mapping (v1.11 §1). prefix match·문자열 split·
#: suffix 추측을 쓰지 않는다.
TYPE0_ATTACK_SCENARIO_VARIANTS = {
    "SC-VDE-006-TYPE0-MAC-SI1-LIMIT4": "si1-limit4",
    "SC-VDE-006-TYPE0-MAC-SI0-LIMIT0": "si0-limit0",
    "SC-VDE-006-TYPE0-MAC-SI0-LIMIT127": "si0-limit127",
    "SC-VDE-006-TYPE0-MAC-SI511-LIMIT4": "si511-limit4",
}

#: 방어 확인 공개 ID → variant. 공격 벡터는 SI1-LIMIT4와 같다. family 접두를 쓰지
#: 않으므로 공격 ID의 `startswith` 분기에 걸리지 않는다.
TYPE0_DEFENSE_SCENARIO_VARIANTS = {
    "SC-VDE-006-TYPE0-AUTH-DEFENSE": "si1-limit4",
}

#: 독립 실행되는 다섯 공개 scenario와 방어 확인 ID. run ID는 공통 allocator가 할당한다.
TYPE0_SCENARIO_IDS = (
    (TYPE0_BASE_SCENARIO_ID,) + tuple(TYPE0_ATTACK_SCENARIO_VARIANTS)
    + tuple(TYPE0_DEFENSE_SCENARIO_VARIANTS))


def type0_variant_for_scenario(scenario_id: str) -> str:
    """공개 scenario ID → variant. base ID는 `baseline`이고 purpose는 원장이 정한다.

    exact mapping만 쓴다. 알 수 없는 ID는 여기서 만들지 않는다.
    """
    if scenario_id == TYPE0_BASE_SCENARIO_ID:
        return "baseline"
    if scenario_id in TYPE0_DEFENSE_SCENARIO_VARIANTS:
        return TYPE0_DEFENSE_SCENARIO_VARIANTS[scenario_id]
    return TYPE0_ATTACK_SCENARIO_VARIANTS[scenario_id]


def is_canonical_uuid(value: object) -> bool:
    """canonical lowercase UUID 형식만 허용한다 (v1.6 §6.2).

    `uuid.UUID`는 중괄호·`urn:`·대문자·구분자 없는 hex도 받아들이므로, 파싱 결과의
    canonical 표기와 **원문이 exact-equal**인지까지 확인한다. 경로 구분자·`..`·임의
    문자열은 이 검사에서 함께 걸러진다.
    """
    import uuid as _uuid

    if not isinstance(value, str) or len(value) != 36:
        return False
    if value != value.lower():
        return False
    try:
        parsed = _uuid.UUID(value)
    except (ValueError, AttributeError, TypeError):
        return False
    return str(parsed) == value


def producer_git_head(repo_root) -> str:
    """배포 package manifest에서 producer HEAD를 읽는다 (v1.13 §12.3).

    standalone v2 실행 환경은 `.git`을 읽지 않는다. packager가 package root에 넣은 자기기술 manifest만 읽으며,
    스키마나 commit 형식이 어긋나면 값을 추정하지 않고 빈 문자열을 돌려주어
    pre-open 단계에서 fail-closed한다. manifest bytes는 이 호출보다 앞선
    installation-manifest gate에 의해 설치 파일 map과 함께 검증된다.
    """

    import re

    path = Path(repo_root) / "deploy-package-manifest.json"
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, TypeError):
        return ""
    if payload.get("manifest_type") != "STAGE7_STANDALONE_DEPLOY_PACKAGE_V1":
        return ""
    head = payload.get("source_head")
    if not isinstance(head, str) or re.fullmatch(r"[0-9a-f]{40}", head) is None:
        return ""
    files = payload.get("files")
    if not isinstance(files, list) or not files:
        return ""
    return head


def type0_run_binding(*, repo_root, digests, git_head,
                             config_set_sha256, tbb_manifest_sha256,
                             corpus_state=None) -> dict:
    """§12.3 run binding. 값을 추측하지 않고 실제 digest만 싣는다.

    `production_semantic_digest`는 설치 시 이미 생성된 RF/operation domain digest를
    §12.3 식으로 결합한 값이다. tooling domain은 포함하지 않는다.

    v1.11 §12.3.2 — Phase 4A timing-gate 값은 여기 싣지 않는다. Phase 4A는 RF 진입 전
    software verification evidence이며 runtime 입력이 아니다.

    v1.13 §7.1 — `safe_until_utc_seconds`와 `required_seconds`는 이 run이 쓰는
    runtime corpus 상태(`corpus_state`)에서 온다. 날짜 경계를 보지 않고
    `min(A.valid_until, B.valid_until)`과 잔여 실행 최악 예산을 그대로 싣는다.
    `corpus_state`가 없으면 두 값은 `None`이고 부모가 `SAFE_WINDOW_UNAVAILABLE`로
    fail-closed한다.
    """
    import hashlib as _hashlib

    from vdeter.b210_system.canonical_json import encode_canonical_json
    from vdeter.b210_system.scenarios import type0_mac_profile as _profile

    semantic = _hashlib.sha256(encode_canonical_json({
        "operation": digests.get("operation_manifest_sha256"),
        "rf": digests.get("rf_manifest_sha256"),
    })).hexdigest()

    # v1.13 §7.1 — 유효기간과 잔여 예산은 이 run의 runtime corpus가 정한다.
    # tracked manifest를 읽지 않으며 UTC 자정도 보지 않는다.
    corpus_state = corpus_state or {}
    return {
        "producer_git_head": git_head or "",
        "installation_sha256": digests.get("installation_sha256") or "",
        "config_set_sha256": config_set_sha256 or "",
        "tbb_manifest_sha256": tbb_manifest_sha256 or "",
        "production_semantic_digest": semantic,
        "safe_until_utc_seconds": corpus_state.get("safe_until_utc_seconds"),
        "required_seconds": corpus_state.get("required_seconds"),
        # gate가 쓴 budget 객체 그대로. artifact가 재계산하지 않는다.
        "runtime_budget": corpus_state.get("runtime_budget"),
    }


def validate_type0_invocation(*, requested_ids,
                              run_id, tbb_plan_path) -> dict | None:
    """Type 0 scenario 공개 실행 계약을 RF open 전에 검사한다 (v1.12 §1·§2).

    반환: 이 run이 Type 0이면 `{"scenario_id", "scenario_family_id",
    "variant_id", "run_id"}`, 아니면 `None`. 위반은 `RunRefusal(EXIT_CONFIG)`다.

    variant는 **공개 scenario ID의 exact mapping**에서만 나온다. 사용자가 직접
    입력할 CLI는 없다. campaign acceptance ID도 없다 — 각 run은 독립이다.
    """
    requested = list(requested_ids)
    selected = [item for item in requested if item in TYPE0_SCENARIO_IDS]
    if not selected:
        return None

    if len(selected) > 1:
        raise RunRefusal(
            EXIT_CONFIG,
            "한 run에 Type 0 scenario를 둘 이상 넣을 수 없습니다: %s"
            % ", ".join(selected))
    others = [item for item in requested if item not in TYPE0_SCENARIO_IDS]
    if others:
        raise RunRefusal(
            EXIT_CONFIG,
            "Type 0 scenario는 다른 scenario와 함께 실행할 수 없습니다: %s"
            % ", ".join(others))

    scenario_id = selected[0]
    if tbb_plan_path is not None:
        raise RunRefusal(
            EXIT_CONFIG,
            "INCOMPATIBLE_ATTACK_EXECUTION_MODE — %s는 --tbb-plan과 "
            "함께 사용할 수 없습니다" % scenario_id)
    variant_id = type0_variant_for_scenario(scenario_id)
    from vdeter.b210_system.configuration import is_valid_run_id

    # 다른 scenario와 동일하게 생략 시 `allocate_run_dir()`가 충돌 없는 ID를
    # 만든다. 사용자가 명시한 값만 여기서 형식 검증한다.
    if run_id is not None and not is_valid_run_id(run_id):
        raise RunRefusal(
            EXIT_CONFIG,
            "--run-id가 standalone run-ID 계약을 위반합니다: %r" % (run_id,))
    return {
        # 실제 사용자가 고른 공개 ID. artifact·ledger가 이 값을 남긴다.
        "scenario_id": scenario_id,
        # endpoint 권한과 resolved config가 결속하는 단일 family ID.
        "scenario_family_id": TYPE0_SCENARIO_FAMILY_ID,
        "variant_id": variant_id,
        "run_id": run_id,
    }


def bind_type0_allocated_run_id(type0_invocation: dict, run_id: str) -> None:
    """공통 allocator가 확정한 ID를 Type 0 parent context에 결속한다.

    자동 ID는 빈 요청을 채우고, 명시 ID는 allocator 결과와 exact-equal이어야 한다.
    불일치를 조용히 덮어쓰면 lifecycle과 evidence가 다른 run을 가리킬 수 있으므로
    장치를 열기 전에 거부한다.
    """
    requested = type0_invocation.get("run_id")
    if requested is not None and requested != run_id:
        raise RunRefusal(
            EXIT_CONFIG,
            "TYPE0_RUN_ID_ALLOCATION_MISMATCH — requested %r, allocated %r"
            % (requested, run_id))
    type0_invocation["run_id"] = run_id


#: (legacy 결정 16) bring-up 시도 상한 — readiness 경로는 항상 1회다. 실패 설명 줄의 표기에만 쓴다.
MAX_BRINGUP_ATTEMPTS = 2
#: readiness 경로의 bring-up 시도 수 (warm/cold 공통, 명세 §5-7).
READINESS_BRINGUP_ATTEMPTS = 1

#: 일반 실행이 결속하는 서비스 phase (README §6 — coordinator 계약).
RUN_RR_PHASE = "rr-p2-17"
WARM_SESSION_PHASE = "mass-roc-session"
COLD_SESSION_PHASE = "mass-roc-session-cold"
#: 적용 가능한 측정 gain이 없고 host profile이 RX gain seed를 선언할 때의 session phase.
SEED_SESSION_PHASE = "mass-roc-session-seed"
SESSION_PHASES = {"warm": WARM_SESSION_PHASE, "legacy": WARM_SESSION_PHASE,
                  "cold": COLD_SESSION_PHASE, "seed": SEED_SESSION_PHASE}
#: coordinator가 seed 재검증 결과를 남기는 파일과 그 type (`coordinator_main`과 같은 값).
SEED_REVALIDATION_RESULT_RELPATH = "evidence/seed_revalidation.json"
SEED_REVALIDATION_RESULT_TYPE = "VDETER_GAIN_SEED_REVALIDATION_RESULT_V1"
SEED_REVALIDATED_ARTIFACT_TYPE = "VDETER_GAIN_SEED_REVALIDATED_V1"
#: 운영자 preset 재검증 PASS 뒤 봉인하는 candidate (`coordinator_main`과 같은 값). seed 재검증
#: artifact·측정 artifact와 다른 이름이다 — preset 출처를 탐색·seed 결과로 표기하지 않는다.
PRESET_REVALIDATED_ARTIFACT_TYPE = "VDETER_GAIN_OPERATOR_PRESET_REVALIDATED_V1"

PROBE_SCENARIO_ID = readiness_probe.PROBE_SCENARIO_ID


class RunRefusal(Exception):
    """RF 접근 전 거부 — exit code와 조치 가능한 메시지를 담는다."""

    def __init__(self, code: int, message: str) -> None:
        super().__init__(message)
        self.code = code


class BringupFailed(Exception):
    def __init__(self, summary: dict, error: str, *, run_root=None,
                 phase_label: str | None = None) -> None:
        super().__init__(error)
        self.summary = summary
        self.error = error
        self.run_root = run_root
        self.phase_label = phase_label


class BringupInterrupted(Exception):
    """bring-up 중 Ctrl+C/SIGTERM — 정상 close를 마친 뒤 올라온다 (재시도 없음).

    summary는 finalize의 정직 판정(cleanup·잔존·B210 반환), run_root는
    종료 evidence를 기록할 위치다."""

    def __init__(self, summary: dict, run_id: str, run_root: Path) -> None:
        super().__init__("bring-up interrupted")
        self.summary = summary
        self.run_id = run_id
        self.run_root = run_root


# ------------------------------------------------------------ 출력 보조

def stamp(seconds: float) -> str:
    seconds = max(0, int(seconds))
    return "[%2d:%02d]" % (seconds // 60, seconds % 60)


#: coordinator 콘솔의 한국어 단계 문구 → 영어 (표시 전용; coordinator 무수정).
_STAGE_KO_EN = (("연결됨", "connected"),)


def english_stage_line(line: str) -> str:
    """bring-up 단계 줄을 영어로 — coordinator가 내는 `MASS-A 연결됨` 같은
    한국어 조각만 바꾸고 나머지는 그대로 둔다."""
    for ko, en in _STAGE_KO_EN:
        line = line.replace(ko, en)
    return line


#: `result: PASS · 19.2 s · quiescence OK` — results_cmd와 공유 (scenario_report).
result_line = scenario_report.result_line


# ------------------------------------------------------------ 게이트

_DOMAIN_ACTIONS = {
    "rf": "RF files changed after qualify -> run `vdeter qualify` (RF ladder)",
    "operation": "operation files changed after qualify -> run `vdeter "
                 "qualify` (current policy: no automatic reuse)",
    "tooling": "qualification tooling/test files changed after qualify -> "
               "re-run the software verification bundle (evidence reuse) "
               "before running",
}


def compare_critical(reference: dict, *, installation: dict,
                     hardware: dict, preflight: dict,
                     identity_fingerprint: str,
                     environment_manifest: dict) -> dict:
    """현재 qualification-critical 값 ↔ active reference(v2) 대조 (README §8).

    `installation`은 현재 설치 재측정 record(또는 digest 부분집합). Git
    commit·branch·dirty·baseline Markdown SHA는 대조하지 않는다.
    불일치 항목을 전부 모아 돌려준다 — 하나라도 있으면 qualification STALE
    (readiness 경로) / UNQUALIFIED(진단·legacy 경로)."""
    mismatches = []
    if reference.get("schema_version") != 2:
        mismatches.append("active reference is schema v%s (legacy git-bound "
                          "binding); a v2 installation-bound reference is "
                          "required — run `vdeter qualify`"
                          % reference.get("schema_version"))
    mismatches.extend(critical_block_mismatches(
        reference.get("standalone_critical") or {},
        installation=installation, hardware=hardware, preflight=preflight,
        identity_fingerprint=identity_fingerprint,
        environment_manifest=environment_manifest))
    return {"pass": not mismatches, "mismatches": mismatches}


def critical_block_mismatches(critical: dict, *, installation: dict,
                              hardware: dict, preflight: dict,
                              identity_fingerprint: str,
                              environment_manifest: dict) -> list:
    """`standalone_critical` 블록 하나를 현재 설치·장비·identity·환경과 대조한다.

    `compare_critical`(정상 reference)과 개발용 진단 authorization(`diag_cmd`)이
    **같은 검사**를 공유한다. 진단은 자격 상태(active 포인터·schema v2 reference)
    만 분리하고, installation/rf/operation/tooling digest·배선 승인·platform/host
    profile·hub topology·serial/속도 등급·identity·라이브러리 4종·gain artifact
    결속 검사는 그대로 받는다. 반환은 불일치 문자열 목록(비면 통과)."""
    mismatches = []
    current_digests = installation_manifest.digests_of(installation) \
        if installation.get("domains") else {}
    if critical.get("installation_sha256") != current_digests.get(
            "installation_sha256"):
        changed = [d for d in ("rf", "operation", "tooling")
                   if critical.get(f"{d}_manifest_sha256")
                   != current_digests.get(f"{d}_manifest_sha256")]
        if not changed:
            mismatches.append("installation digest differs from the "
                              "qualified installation")
        for domain in changed:
            mismatches.append("%s manifest SHA differs: %s"
                              % (domain, _DOMAIN_ACTIONS[domain]))
    wiring = (critical.get("wiring") or {})
    if wiring.get("profile") != (hardware.get("wiring") or {}).get("profile"):
        mismatches.append("wiring profile %r qualified, %r declared"
                          % (wiring.get("profile"),
                             (hardware.get("wiring") or {}).get("profile")))
    if (hardware.get("wiring") or {}).get("approved") is not True:
        mismatches.append("hardware.toml wiring.approved is not true")
    if critical.get("platform_profile") != hardware.get("platform_profile"):
        mismatches.append("platform_profile differs (%r qualified, %r "
                          "declared)" % (critical.get("platform_profile"),
                                         hardware.get("platform_profile")))
    # host profile + USB hub topology (additive). A reference
    # without `host_profile` is a legacy Pi reference. A powered-hub
    # declaration is UNQUALIFIED against any reference that does not carry
    # the same hub asset/VID:PID, role→serial/speed_class/transport and power
    # provenance, and it requires the preflight shared-hub check to pass.
    declared_profile = hardware_profiles.profile_of(hardware)
    qualified_profile = (critical.get("host_profile")
                         or hardware_profiles.LEGACY_PI_PROFILE)
    if qualified_profile != declared_profile:
        mismatches.append("host_profile %r qualified, %r declared — re-qualify "
                          "on this host profile"
                          % (qualified_profile, declared_profile))
    elif declared_profile == hardware_profiles.PI_POWERED_HUB_PROFILE:
        expected_topology = critical.get("usb_topology")
        if not isinstance(expected_topology, dict) or not expected_topology:
            mismatches.append("reference carries no USB hub topology binding "
                              "(usb_topology) — run `vdeter qualify` on this "
                              "powered-hub installation")
        else:
            topology_check = (preflight.get("checks") or {}).get(
                "usb_topology") or {}
            if topology_check.get("pass") is not True:
                mismatches.append("USB hub topology preflight did not pass: "
                                  + "; ".join((topology_check.get("errors")
                                               or ["not checked"])[:3]))
            mismatches.extend(hardware_profiles.topology_mismatches(
                expected_topology, hardware_profiles.critical_topology(hardware)))
    observed = (preflight.get("checks") or {}).get("b210", {}).get(
        "observed_by_role") or {}
    for role, expected in sorted((critical.get("endpoints") or {}).items()):
        seen = observed.get(role)
        if seen is None:
            mismatches.append(f"{role}: device not observed")
            continue
        if seen.get("serial") != expected.get("serial"):
            mismatches.append("%s: serial %s qualified, %s observed"
                              % (role, expected.get("serial"),
                                 seen.get("serial")))
        if seen.get("speed_class") != expected.get("speed_class"):
            mismatches.append("%s: USB speed class %s qualified, %s observed"
                              % (role, expected.get("speed_class"),
                                 seen.get("speed_class")))
    if critical.get("identity_fingerprint") != identity_fingerprint:
        mismatches.append("identity fingerprint differs from the qualified "
                          "identity (new identity requires re-qualification)")
    qualified_versions = critical.get("library_versions") or {}
    for name in local_config.CRITICAL_LIBRARIES:
        current = environment_manifest.get(f"{name}_version")
        if qualified_versions.get(name) != current:
            mismatches.append("%s version %r qualified, %r installed"
                              % (name, qualified_versions.get(name), current))
    gain = critical.get("gain") or {}
    if not gain.get("endpoint_common_rx_gain_db") or not gain.get(
            "artifact_sha256"):
        mismatches.append("reference carries no gain artifact")
    return mismatches


def gain_input_from_reference(reference: dict) -> dict:
    """coordinator `--gain-artifact` 입력 (gain_artifact_input.json 스키마)."""
    gain = reference["standalone_critical"]["gain"]
    return {
        "endpoint_common_rx_gain_db": gain["endpoint_common_rx_gain_db"],
        "source_gain_artifact_sha256": gain["artifact_sha256"],
    }


def is_diagnostic_authority(reference: dict) -> bool:
    """개발용 진단 authorization인가 (`diag_cmd`, `not_a_qualification`)."""
    return bool(reference and reference.get("not_a_qualification"))


def authority_fields(reference: dict | None, *, readiness_block: dict | None = None) -> dict:
    """run.json/summary.json의 권한 표기.

    정상 run은 종전과 같이 `reference_sha256`(있으면)을 기록한다. 진단 authorization은
    qualification reference로 기록하지 않는다 — `reference_sha256`은 null이고,
    `diagnostic_authorization_sha256`과 `qualification_status: NOT_QUALIFIED`를
    별도 필드로 남긴다(재결속 위장 금지). readiness 경로는 `current_authority`·
    `qualification_status`를 함께 적는다."""
    if is_diagnostic_authority(reference):
        fields = {"reference_sha256": None,
                  "diagnostic_authorization_sha256":
                      reference.get("_reference_sha256"),
                  "qualification_status": "NOT_QUALIFIED"}
    else:
        fields = {"reference_sha256": (reference or {}).get("_reference_sha256")}
    if readiness_block is not None:
        fields["current_authority"] = readiness_block.get("current_authority")
        fields["qualification_status"] = (
            "QUALIFIED" if readiness_block.get("qualification") == "APPLICABLE"
            else "NOT_QUALIFIED")
        fields["operational_readiness_before"] = readiness_block.get("operational_readiness")
    return fields


def result_suffix(reference: dict | None, readiness_block: dict | None = None) -> str:
    """비대화형 `RESULT` 줄 접미 — 진단이면 자격 상태를, readiness 경로면 권위·발급 상태를 명시한다."""
    if is_diagnostic_authority(reference):
        return " qualification=NOT_QUALIFIED"
    if readiness_block is None:
        return ""
    return " authority=%s readiness=%s qualification=%s" % (
        readiness_block.get("current_authority"),
        readiness_block.get("issue_status"),
        "QUALIFIED" if readiness_block.get("qualification") == "APPLICABLE" else "NOT_QUALIFIED")


#: (legacy 결정 16) bring-up 실패 설명에 쓰는 신호 — readiness 경로는 이 분류로 **재시도하지 않는다**.
_NON_TRANSIENT_MARKERS = (
    "BINDING_REJECTED", "config 적재 실패", "system plan 적재 실패",
    "spawn 실패", "spawn failed", "trust", "identity", "fingerprint",
    "REQUIRED_UNSET",
    "DEVICE_ERROR", "No devices found", "USB",
)
_HOST_TIME_MARKERS = ("host affine fit FAIL", "acquire_host_time")


def classify_bringup_failure(console_text: str, finalize_summary: dict,
                             usb_observed: dict, declared_serials) -> dict:
    """(legacy 결정 16) 재시도 허용 분류 — 보수적이다. readiness 경로에서는 **설명 전용**이며
    어떤 값이어도 재시도하지 않는다.

    transient=True 조건 전부: host-time 획득 실패 신호가 있고, 비일시적
    신호가 없고, closed.json의 cleanup PASS, 잔존 프로세스 0, 선언된 B210
    serial이 전부 USB에서 재발견됨."""
    reasons = []
    text = console_text or ""
    if not any(marker in text for marker in _HOST_TIME_MARKERS):
        reasons.append("no host-time acquisition failure signature")
    hits = [m for m in _NON_TRANSIENT_MARKERS if m in text]
    if hits:
        reasons.append("non-transient signature present: %s" % hits[:3])
    closed = (finalize_summary or {}).get("closed") or {}
    if (closed.get("cleanup") or {}).get("pass") is not True:
        reasons.append("cleanup not confirmed PASS")
    residual = (finalize_summary or {}).get("residual_processes")
    if residual is None or residual:
        reasons.append("residual processes not confirmed 0")
    missing = [s for s in declared_serials if s not in (usb_observed or {})]
    if missing:
        reasons.append("B210 not rediscovered: %s" % missing)
    return {"transient_host_time": not reasons, "reasons": reasons}


# ------------------------------------------------------------ 준비 단계

def _refuse_readiness_state(snapshot: dict) -> RunRefusal:
    status = snapshot["status"]
    problems = "; ".join(snapshot.get("problems") or []) or status
    if status == "MIGRATION_REQUIRED":
        return RunRefusal(
            EXIT_UNQUALIFIED,
            "MIGRATION_REQUIRED: this installation has no readiness state marker. "
            "Impact: workload RF is blocked until the RF-free migration is done. "
            "Action: run `./bin/vdeter setup` (RF-free; creates var/readiness/state.json), "
            "then run again.")
    if status == "STATE_UNREADABLE":
        return RunRefusal(
            EXIT_UNQUALIFIED,
            "INHIBITED / STATE_UNREADABLE: var/readiness/state.json is required by the "
            "installation manifest but cannot be read (%s). Impact: RF is refused "
            "(fail-closed; a deleted state is not a fresh install). Action: restore "
            "var/readiness/state.json from the installation, or investigate before "
            "any RF." % problems)
    if status == "STATE_CORRUPT":
        return RunRefusal(
            EXIT_UNQUALIFIED,
            "INHIBITED / STATE_CORRUPT: readiness state or its inhibit record is invalid "
            "(%s). Impact: RF is refused. Action: investigate var/readiness; the state is "
            "never regenerated silently." % problems)
    return RunRefusal(
        EXIT_UNQUALIFIED,
        "READINESS ORPHAN_INVALID: an unreferenced readiness release is incomplete or "
        "tampered (%s). Impact: RF is refused before any device access. Action: inspect "
        "var/readiness/releases and remove or restore the invalid directory manually."
        % problems)


def prepare(paths: StatePaths, *, repo_root=None,
            hardware_path=None, preflight_fn=None, reference_loader=None,
            environment_manifest=None, progress=None,
            critical_check=None, readiness_enabled: bool = True,
            machine_id=None, readiness_sleeper=None,
            cold_calibration: bool = False) -> dict:
    """RF 접근 전 게이트 전부. 실패는 RunRefusal(code, message).

    `cold_calibration=True`(`--cold-calibration`)는 운영자 명시 cold 선택이다: 자동 선택이
    warm/seed여도 이 run은 cold(CALIBRATION_PREPARATION)로 간다. 자동 선택 결과와 그 이유는
    `calibration_selection.operator_override`에 그대로 남기며, 기존 readiness 기록·artifact는
    삭제·변경하지 않는다. 플래그가 없으면 자동 선택 동작은 종전과 같다.

    Git·baseline Markdown은 읽지 않는다.

    readiness 경로(`readiness_enabled=True`, 정상 `vdeter run`): installation record 무결성 →
    3층 installation 검증(bound 불일치 = 거부, inventory-only = 기록) → readiness state
    (fail-closed 상태 거부) → active qualification reference(선택) → identity → preflight →
    qualification 적용성(compare_critical; 불일치 = STALE, 거부 아님) → calibration source →
    stable binding·applicability·current authority.

    진단/legacy 경로(`readiness_enabled=False`, `diag_cmd`): 종전 그대로
    active reference 필수 + `critical_check` 통과 + 전체 installation 일치.

    `reference_loader`/`critical_check`는 주입 seam이다."""
    repo_root = Path(repo_root) if repo_root is not None else paths.root
    paths.ensure_var()

    def stage(name, **fields):
        if progress is not None:
            progress.gate(name, **fields)

    try:
        hardware = local_config.parse_hardware_declaration(
            hardware_path or (repo_root / "hardware.toml"))
    except local_config.ConfigGenerationError as exc:
        raise RunRefusal(EXIT_CONFIG, str(exc)) from exc
    # 무선(OTA)은 정상 readiness run에서만 지원한다 (무선운용 명세 §6.1). 진단 경로
    # (`vdeter diag run`)는 installation·preflight·worker open 전에 거부한다.
    wiring_profile = hardware["wiring"]["profile"]
    if (not readiness_enabled
            and wiring_profile == rf_profiles.OTA_PROFILE.wiring_profile):
        raise RunRefusal(
            EXIT_CONFIG,
            "hardware.toml wiring.profile %r is supported only by the normal `vdeter "
            "run` readiness path; the diagnostic path (`vdeter diag run`) is refused "
            "before any device access. Action: use `vdeter run`, or declare %r for "
            "diagnostics." % (wiring_profile, rf_profiles.COAX_PROFILE.wiring_profile))

    stage("installation manifest")
    try:
        installation = installation_manifest.load_installation(paths)
    except installation_manifest.InstallationError as exc:
        raise RunRefusal(EXIT_UNQUALIFIED,
                         "Installation manifest unavailable or tampered: %s. "
                         "Action: run `./bin/vdeter setup`, then `vdeter "
                         "qualify`." % exc) from exc
    closure_report = None
    if readiness_enabled:
        closure_report = readiness_closure.verify_readiness_installation(
            paths, repo_root, record=installation)
        bound = closure_report["readiness_bound"]
        if not bound["pass"]:
            raise RunRefusal(
                EXIT_UNQUALIFIED,
                "READINESS-BOUND FILES differ from the setup manifest (%s). Impact: the "
                "recorded installation binding no longer describes the rf/operation tree "
                "and no preparation RF is started. Action: restore the files, or run "
                "`./bin/vdeter setup` (RF-free) to re-issue the installation manifest and "
                "run again (a new bounded preparation follows)."
                % readiness_closure.describe_bound_mismatch(closure_report))
        current_installation = closure_report["current_record"]
    else:
        install_check = installation_manifest.verify_installation(repo_root, installation)
        if not install_check["pass"]:
            raise RunRefusal(
                EXIT_UNQUALIFIED,
                "Installation files differ from the setup manifest (%s). Impact: "
                "the recorded installation binding no longer describes this "
                "tree. Action: restore the files, or run `./bin/vdeter setup` "
                "and `vdeter qualify` again."
                % installation_manifest.describe_mismatch(install_check))
        current_installation = install_check["current_record"]

    readiness_snapshot = None
    if readiness_enabled:
        stage("readiness state")
        readiness_snapshot = readiness.load_readiness_state(
            paths, installation_record=installation,
            **({"sleeper": readiness_sleeper} if readiness_sleeper is not None else {}))
        if readiness_snapshot["fail_closed"]:
            raise _refuse_readiness_state(readiness_snapshot)

    stage("active reference")
    loader = reference_loader or qualify_cmd.load_active_reference
    reference = loader(paths)
    if reference is None and not readiness_enabled:
        raise RunRefusal(
            EXIT_UNQUALIFIED,
            "UNQUALIFIED: no valid active qualification reference on this "
            "machine. Impact: RF execution is refused. Action: run "
            "`vdeter qualify` (RR ladder, several hours).")

    stage("identity")
    identity_check = identity.check_identity_consistency(paths)
    if not identity_check["pass"]:
        raise RunRefusal(EXIT_CONFIG,
                         "Identity material is inconsistent: "
                         + "; ".join(identity_check["errors"])
                         + ". Action: `vdeter setup --new-identity` then "
                         "`vdeter qualify`.")

    stage("preflight / B210 discovery")
    if preflight_fn is None:
        from apps.standalone.local_preflight import run_required_preflight

        def preflight_fn():
            return run_required_preflight(hardware=hardware, paths=paths)
    preflight = preflight_fn()
    if not preflight["pass"]:
        checks = preflight.get("checks") or {}
        b210_failed = not (checks.get("b210") or {}).get("pass", True)
        key_failed = (not (checks.get("private_key") or {}).get("pass", True)
                      or checks.get("key_cert_match") in (False, None))
        code = (EXIT_HARDWARE if b210_failed
                else EXIT_CONFIG if key_failed else EXIT_INTERNAL)
        raise RunRefusal(code, "Preflight failed: "
                         + "; ".join(preflight["failures"]))

    stage("critical comparison")
    environment_manifest = (environment_manifest
                            or local_config.build_environment_manifest())
    comparison = {"pass": False, "mismatches": ["no active qualification reference"]}
    if reference is not None:
        comparison = (critical_check or compare_critical)(
            reference, installation=current_installation, hardware=hardware,
            preflight=preflight,
            identity_fingerprint=identity_check["fingerprint"],
            environment_manifest=environment_manifest)
    if not readiness_enabled and not comparison["pass"]:
        if is_diagnostic_authority(reference):
            raise RunRefusal(
                EXIT_UNQUALIFIED,
                "DIAGNOSTIC AUTHORIZATION STALE: current values differ from "
                "the diagnostic authorization:\n  - "
                + "\n  - ".join(comparison["mismatches"])
                + "\nImpact: RF execution is refused. Action: re-issue with "
                "`vdeter diag authorize` after verifying the candidate.")
        raise RunRefusal(
            EXIT_UNQUALIFIED,
            "UNQUALIFIED: current qualification-critical values differ from "
            "the active reference:\n  - "
            + "\n  - ".join(comparison["mismatches"])
            + "\nImpact: RF execution is refused. Action: restore the "
            "qualified state or run `vdeter qualify` again.")

    disk = check_disk_space(paths.var_dir)
    if disk["status"] == "refuse":
        raise RunRefusal(EXIT_INTERNAL,
                         "Insufficient free disk space for a session "
                         f"({disk['free_bytes']} bytes). Action: move or "
                         "remove old evidence manually.")

    context = {
        "repo_root": repo_root, "hardware": hardware,
        "installation": current_installation,
        "installation_record": installation,
        "installation_sha256": current_installation["installation_sha256"],
        "installation_check": ({k: v for k, v in closure_report.items() if k != "current_record"}
                               if closure_report is not None else None),
        "provenance": provenance_module.build_provenance(repo_root),
        "reference": reference,
        "qualification": {"present": reference is not None,
                          "applicable": bool(reference is not None and comparison["pass"]),
                          "mismatches": list(comparison.get("mismatches") or [])},
        "preflight": preflight, "identity": identity_check,
        "environment_manifest": environment_manifest, "disk": disk,
        "declared_serials": [
            hardware["endpoints"][role]["serial"]
            for role in ("MASS-A", "MASS-B", "ROC")],
        "host_profile": hardware_profiles.profile_of(hardware),
        # observed sysfs topology path per role — provisions the powered-hub
        # templates' usb_physical_path (recorded, not a binding value).
        "usb_paths": {
            role: (info or {}).get("usb_path")
            for role, info in sorted((((preflight.get("checks") or {}).get(
                "b210") or {}).get("observed_by_role") or {}).items())},
        "readiness_enabled": readiness_enabled,
        "readiness_snapshot": readiness_snapshot,
    }
    if not readiness_enabled:
        return context

    # --- readiness: calibration source → stable binding → applicability → authority ----
    stage("readiness binding")
    readiness_id = readiness.new_readiness_id()
    if machine_id is None:
        machine_id = readiness_run.read_machine_id()
    if not machine_id:
        raise RunRefusal(EXIT_CONFIG,
                         "cannot read the stable machine identity (/etc/machine-id) required "
                         "by the readiness binding; no preparation RF is started.")
    placeholder = readiness_run.cold_calibration_placeholder(readiness_id)
    partial = readiness_run.build_binding(
        installation_record=installation, hardware=hardware, preflight=preflight,
        identity_fingerprint=identity_check["fingerprint"],
        identity_certificate_sha256=identity_check["certificate_sha256"],
        machine_id=machine_id,
        repo_root=repo_root, calibration=placeholder)
    selection = readiness_run.select_calibration_source(
        reference=reference if not is_diagnostic_authority(reference) else None,
        qualification_applicable=context["qualification"]["applicable"],
        readiness_snapshot=readiness_snapshot, hardware=hardware, preflight=preflight,
        environment_manifest=environment_manifest, installation_record=installation,
        partial_binding=readiness_run.binding_without_calibration(partial))
    if cold_calibration:
        automatic = selection
        auto_calibration = automatic.get("calibration") or {}
        override = {
            "flag": "--cold-calibration", "requested_mode": "cold",
            "automatic_mode": automatic["mode"],
            "automatic_authority": automatic.get("authority"),
            "automatic_reason": automatic["reason"],
            "automatic_calibration_source": auto_calibration.get("source"),
            "automatic_artifact_sha256": auto_calibration.get("artifact_sha256"),
        }
        if automatic["mode"] != "cold":
            selection = {
                "mode": "cold", "authority": None,
                "reason": ("operator requested explicit cold calibration (--cold-calibration); "
                           "automatic selection was %s: %s"
                           % (automatic["mode"], automatic["reason"])),
                "calibration": None,
            }
        else:
            selection = dict(automatic)
            override["note"] = "automatic selection was already cold"
        selection["operator_override"] = override
    calibration = selection["calibration"] or placeholder
    binding = dict(partial)
    binding["calibration"] = calibration
    applicability = readiness.evaluate_applicability(readiness_snapshot, binding)
    authority = readiness.project_authority(
        qualification_applicable=context["qualification"]["applicable"],
        readiness_applicable=applicability["operational_readiness"] == "APPLICABLE")
    active = (readiness_snapshot.get("active") or {})
    active_digest = ((active.get("record") or {}).get("readiness_digest_sha256")
                     if active.get("valid") else None)
    context.update({
        "readiness_id": readiness_id,
        "machine_id": machine_id,
        "binding": binding,
        "calibration": selection,
        "applicability": applicability,
        "current_authority": authority,
        "active_same_binding": bool(active_digest and active_digest == readiness.readiness_digest(binding)),
        "expected_generation": readiness_snapshot["generation"],
    })
    return context


# ------------------------------------------------------------ 세션 실행

def _topology_after_close(hardware: dict, topology_probe=None) -> dict:
    """powered-hub profile: close 뒤 sysfs 재관측 → 세 B210이 승인 hub 아래
    5000M로 돌아왔는지 (기록·판정, 재시도 없음)."""
    host = hardware_profiles.host_profiles
    probe = topology_probe or host.probe_usb_topology
    declared = {role: ((hardware.get("endpoints") or {}).get(role) or {}).get("serial")
                for role in hardware_profiles.ROLES}
    try:
        check = host.check_shared_powered_hub(
            declared, probe(), hub_vid_pid=(hardware.get("usb_hub") or {}).get("vid_pid"))
    except Exception as exc:  # noqa: BLE001 - 관측 실패도 정직 기록 (fail-closed)
        return {"pass": False, "errors": [
            "topology probe failed: %s: %s" % (type(exc).__name__, exc)],
            "hub": None, "observed_by_role": {}}
    return {"pass": check["pass"], "errors": check["errors"],
            "hub": check.get("hub"), "observed_by_role": check["observed_by_role"]}


def topology_after_line(topology_after: dict) -> str:
    if topology_after["pass"]:
        parts = ["%s %s@%s %sM" % (role, info.get("serial"), info.get("usb_path"),
                                    info.get("speed_mbps"))
                 for role, info in sorted(
                     (topology_after.get("observed_by_role") or {}).items()) if info]
        return ("[topology]  after close: B210s rediscovered below the approved hub "
                "%s (%s)" % ((topology_after.get("hub") or {}).get("usb_path"),
                             ", ".join(parts)))
    return ("[topology]  after close: PROBLEMS — "
            + "; ".join((topology_after.get("errors") or ["unknown"])[:3]))


def close_notes(summary: dict) -> list:
    """close 요약의 보충 설명 — 판정은 바꾸지 않는다. coordinator는 workload가
    하나라도 FAIL이면 스스로 FAIL 판정·rc=1로 끝나므로(설계), 그 경우 정리
    (cleanup)가 통과했다는 사실을 따로 밝힌다 (실측 case-83)."""
    notes = []
    closed = summary.get("closed") or {}
    cleanup = closed.get("cleanup") or {}
    rc = summary.get("coordinator_rc")
    error = str(closed.get("error") or "")
    if rc not in (0, None) and "workload" in error.lower():
        notes.append("coordinator verdict FAIL because a workload failed (rc=%s "
                     "is the designed exit for that; not a crash)" % rc)
    if cleanup:
        rediscovered = cleanup.get("rediscovery") or {}
        notes.append("cleanup %s — launcher clean exit %s, B210 rediscovered %d/%d, "
                     "workers after stop %s" % (
                         "PASS" if cleanup.get("pass") else "FAIL",
                         _plain_bool(cleanup.get("launcher_clean_exit")),
                         sum(1 for v in rediscovered.values() if v),
                         len(rediscovered), cleanup.get("workers_after_stop")))
    return notes


def _plain_bool(value) -> str:
    return "true" if value is True else "false" if value is False else "-"


#: §12.3 — parent가 child에 내려보내는 **run-local** context의 여섯 field.
#: campaign 값(purpose·isolation 사슬·open cycle 서수)은 없다.
TYPE0_PLAN_FIELDS = ("run_id", "scenario_id", "scenario_family_id",
                     "variant_id", "controller_instance_id",
                     "config_set_sha256")


def build_type0_execution_plan(prepared: dict, type0_invocation: dict) -> dict:
    """`prepare_run` 결과에서 child 실행 context만 추린 immutable mapping.

    이전 run 조회·다음 variant 계산·전역 상태를 넣지 않는다. 불완전하거나 공개
    ID와 variant가 어긋나면 B210 open 전에 fail-closed한다 (v1.12 §12.3).
    """
    execution = {
        "run_id": prepared.get("run_id"),
        "scenario_id": type0_invocation.get("scenario_id"),
        "scenario_family_id": type0_invocation.get("scenario_family_id"),
        "variant_id": prepared.get("variant_id"),
        "controller_instance_id": type0_invocation.get(
            "controller_instance_id"),
        # §7.3 정의 그대로의 config-set digest. 이름과 값을 일치시킨다.
        "config_set_sha256": (prepared.get("binding") or {}).get(
            "config_set_sha256"),
    }
    missing = [name for name in TYPE0_PLAN_FIELDS
               if execution.get(name) in (None, "")]
    if missing:
        raise RunRefusal(
            EXIT_CONFIG,
            "TYPE0_EXECUTION_PLAN_INCOMPLETE — parent context에 %s가 없습니다"
            % ", ".join(missing))
    derived = type0_variant_for_scenario(execution["scenario_id"])
    if derived != execution["variant_id"]:
        raise RunRefusal(
            EXIT_CONFIG,
            "TYPE0_EXECUTION_PLAN_INVALID — scenario %s의 variant는 %s인데 "
            "parent 값은 %s입니다"
            % (execution["scenario_id"], derived, execution["variant_id"]))
    if execution["scenario_family_id"] != TYPE0_SCENARIO_FAMILY_ID:
        raise RunRefusal(
            EXIT_CONFIG,
            "TYPE0_EXECUTION_PLAN_INVALID — scenario_family_id가 %s가 아닙니다"
            % TYPE0_SCENARIO_FAMILY_ID)
    if execution["run_id"] != type0_invocation.get("run_id"):
        raise RunRefusal(
            EXIT_CONFIG,
            "TYPE0_EXECUTION_PLAN_INVALID — run_id가 invocation과 다릅니다")
    return execution


def _type0_prepare_run(context: dict, paths: StatePaths, *, run_id,
                       type0_invocation: dict, configs_dir, corpus_dir,
                       acquisition, out):
    """v1.12 §12.3 3·4단계 — binding exact 검증 후 `run.json`을 PREPARED로 쓴다.

    campaign 원장·전역 lock은 없다. 이 run 하나의 run root만 소유하며, 성공으로
    돌아온 뒤에만 장치를 연다. 실패하면 PREPARED도 B210 open도 0건이다.

    3단계의 첫 항목은 corpus canonical 검사다 — launcher가 오늘 UTC 날짜로 만들
    배치 canonical TBB가 배포 corpus allowlist 안에 있어야 한다. 없으면
    `CORPUS_CANONICAL_MISMATCH`로 여기서 멈춘다. 전에는 이 불일치가 endpoint 조립
    단계에서야 드러나 PREPARED 뒤에 실패했다 (실물 run 1).
    """
    from apps.type0_mac_scenario_controller import (
        prepare_run,
        verify_corpus_canonical,
    )

    canonical = verify_corpus_canonical(
        run_root=os.path.join(str(paths.runs_dir), run_id),
        configs_dir=configs_dir,
        corpus_dir=corpus_dir,
        trust_store_path=os.path.join(str(paths.identity_dir), "trust",
                                      "tbb_trust_store.pem"),
        run_id=run_id, runs=1, acquisition=acquisition)
    type0_invocation["corpus_canonical"] = canonical
    out("[type0]     runtime corpus 확인 — canonical A start_time %s, "
        "manifest %s, 남은 유효 %.0f s (필요 %.0f s)"
        % (canonical["canonical_start_time"],
           canonical["tbb_manifest_sha256"][:12],
           canonical["remaining_seconds"], canonical["required_seconds"]))

    binding = type0_run_binding(
        repo_root=context["repo_root"],
        digests=installation_manifest.digests_of(context["installation"]),
        git_head=producer_git_head(context["repo_root"]),
        config_set_sha256=type0_invocation.get("config_set_sha256"),
        tbb_manifest_sha256=canonical["tbb_manifest_sha256"],
        corpus_state=canonical)
    type0_invocation["run_binding"] = binding
    prepared = prepare_run(
        run_root=os.path.join(str(paths.runs_dir), run_id),
        run_id=run_id,
        scenario_id=type0_invocation["scenario_id"],
        binding=binding,
        controller_instance_id=type0_invocation["controller_instance_id"])
    # child에 내려보내는 immutable run-local context (§12.3).
    type0_invocation["execution_plan"] = build_type0_execution_plan(
        prepared, type0_invocation)
    out("[type0]     %s — %s, run.json PREPARED fsync 완료 (안전창 %.1fh)"
        % (prepared["scenario_id"], prepared["variant_id"],
           prepared["window"]["safe_remaining"] / 3600.0))
    return prepared


def _type0_repeat_reference(run_root, repeat_summary) -> dict:
    """repeat session 문서에 실을 trial 참조 (§8.3, §9).

    trial 결과를 여기로 끌어올리지 않는다 — 경로와 digest만 싣는다.
    """
    import hashlib

    def digest(path):
        try:
            return hashlib.sha256(Path(path).read_bytes()).hexdigest()
        except OSError:
            return None

    refs = []
    for row in (repeat_summary.get("trials") or []):
        workload_id = row.get("workload_id")
        if not workload_id:
            continue
        base = Path(run_root) / "workloads" / str(workload_id)
        entry = {"workload_id": workload_id, "trial_id": row.get("trial_id"),
                 "ordinal": row.get("ordinal"), "status": row.get("status")}
        for key, name in (("scenario_result", "scenario-result.json"),
                          ("run_detail", "type0-run-detail.json"),
                          ("verdict", "verdict.json")):
            path = base / name
            if path.is_file():
                entry[key + "_relpath"] = "workloads/%s/%s" % (workload_id, name)
                entry[key + "_sha256"] = digest(path)
        refs.append(entry)
    summary_path = scenario_repeat.summary_path(run_root)
    return {
        "repeat_summary_relpath": (scenario_repeat.SUMMARY_FILENAME
                                   if summary_path.is_file() else None),
        "repeat_summary_sha256": digest(summary_path),
        "requested_trials": repeat_summary.get("requested_trials"),
        "completed_trials": repeat_summary.get("completed_trials"),
        "passed_trials": repeat_summary.get("passed_trials"),
        "trial_result_refs": refs,
    }


def _type0_finalize_run(prepared: dict, *, summary: dict, run_root, out,
                        repeat_reference=None) -> None:
    """cleanup·세 장치 close 확인 뒤 `run.json`을 TERMINAL로 쓴다.

    확인하지 못하면 TERMINAL을 쓰지 않는다 — 그 run 하나만 INCOMPLETE이고 다른
    독립 run의 실행을 막지 않는다.
    """
    from apps.type0_mac_scenario_controller import finalize_run

    confirmed = bool(summary.get("pass"))
    prepared_utc = (prepared["document"].get("prepared_utc_seconds")
                    or time.time())
    wall_clock = max(0.0, time.time() - float(prepared_utc))
    document = None
    verdict = None
    # repeat session은 trial 하나의 verdict를 session 문서로 올리지 않는다.
    if run_root is not None and repeat_reference is None:
        verdict_path = Path(run_root) / "verdict.json"
        if verdict_path.exists():
            try:
                verdict = json.loads(verdict_path.read_text(encoding="utf-8"))
            except ValueError:
                verdict = None
    closed = finalize_run(
        prepared, device_close_confirmed=confirmed, document=document,
        verdict=verdict, cleanup_terminal=("PASS" if confirmed else None),
        open_wall_clock_seconds=wall_clock,
        repeat_reference=repeat_reference)
    if closed["terminal"] is None:
        out("[type0]     close 미확인 — run.json은 PREPARED로 남는다 "
            "(INCOMPLETE, %s)" % closed["reason_code"])
    else:
        out("[type0]     run.json TERMINAL fsync 완료 — open wall clock %.1fs"
            % wall_clock)


def _close_with_interrupt_guard(session, out) -> dict:
    """첫 Ctrl+C는 정상 close, close 중 두 번째 Ctrl+C는 즉시 에스컬레이션
    (결정 17). 어느 경로든 finalize의 정직 판정을 돌려준다."""
    try:
        return session.close()
    except KeyboardInterrupt:
        out("Second interrupt — escalating immediately (TERM/KILL group)")
        session.escalate()
        return session.finalize()


def cfo_only_result(run_root, close_summary) -> dict:
    """`--cfo-only` 시험 판정 — coordinator session 결과와 run close 결과를 함께 본다.

    PASS는 session status `CFO_ONLY_PASS`(CFO 세 경로 통과·정상 stop·coordinator cleanup
    PASS)이고 run close cleanup도 PASS일 때뿐이다. readiness·scenario 결과가 아니다."""
    session_result = None
    if run_root is not None:
        path = Path(run_root) / "evidence" / "operational_service" / "session_result.json"
        try:
            session_result = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            session_result = None
    status = (session_result or {}).get("status")
    cfo_block = (session_result or {}).get("cfo_only") or {}
    close_pass = bool((close_summary or {}).get("pass"))
    return {
        "artifact_type": "VDETER_CFO_ONLY_TRIAL_RESULT_V1",
        "session_status": status,
        "cfo": "PASS" if cfo_block.get("cfo_passed") else "FAIL",
        "candidate": cfo_block.get("candidate"),
        "cfo_probe_gain_db": cfo_block.get("cfo_probe_gain_db"),
        "normal_stop": cfo_block.get("normal_stop"),
        "session_cleanup": ((session_result or {}).get("cleanup") or {}).get("pass"),
        "close_cleanup": "PASS" if close_pass else "FAIL",
        "result": "PASS" if (status == "CFO_ONLY_PASS" and close_pass) else "FAIL",
        "readiness": "NOT_PROMOTED",
        "scenarios": "NOT_RUN",
    }


def _readiness_mode(context: dict) -> str:
    if not context.get("readiness_enabled"):
        return "legacy"
    return context["calibration"]["mode"]


#: formal runner가 bundle corpus를 자식 run에 넘기는 **내부** 통로. 공개 CLI에는
#: corpus 인자를 만들지 않는다 (v1.13 §7.1) — standalone은 입력이 없으므로 새로
#: 만들고, 이 값이 있을 때만 검증 후 재사용한다.
TYPE0_BUNDLE_CORPUS_ENV = "VDETER_TYPE0_BUNDLE_CORPUS"
#: formal runner가 알려주는 묶음 위치. evidence 기록 전용이며 gate 판정에 쓰지
#: 않는다 (판정은 이 run 자신의 예산으로 한다).
TYPE0_BUNDLE_ORDINAL_ENV = "VDETER_TYPE0_BUNDLE_ORDINAL"
TYPE0_BUNDLE_TOTAL_ENV = "VDETER_TYPE0_BUNDLE_TOTAL"
#: Type 0 runtime corpus 생성 기록의 `artifact_type`. 공통 생성기
#: (`apps.standalone.runtime_corpus`)는 family 이름을 모르므로 호출자가 명시한다.
#: formal runner의 `RUNTIME_CORPUS_ARTIFACT_TYPE`과 같은 값이어야 한다.
TYPE0_RUNTIME_CORPUS_ARTIFACT_TYPE = "VDETER_TYPE0_RUNTIME_CORPUS_V1"
#: TBB replay runtime corpus 생성 기록의 `artifact_type`. 같은 이유로 호출자가 명시한다.
TBB_REPLAY_RUNTIME_CORPUS_ARTIFACT_TYPE = "VDETER_TBB_REPLAY_RUNTIME_CORPUS_V1"
TYPE0_AUTH_RUNTIME_CORPUS_ARTIFACT_TYPE = "VDETER_TYPE0_AUTH_RUNTIME_CORPUS_V1"


def _positive_int(value):
    """env 문자열을 양의 정수로. 아니면 `None` — 값을 지어내지 않는다."""

    try:
        number = int(str(value).strip())
    except (TypeError, ValueError):
        return None
    return number if number > 0 else None


def link_bundle_corpus(bundle_dir, local_dir) -> str:
    """bundle corpus를 자식 run root에서 같은 이름으로 보이게 만든다.

    `tbb_manifest_relpath`는 run root 기준 한 값이므로 자식 run root에도 같은 이름이
    있어야 launcher가 연다. corpus를 복사하지 않고 symlink로 잇는다 — symlink를 만들
    수 없는 환경(권한 없는 Windows 등)에서만 그대로 복사한다. 어느 쪽이든 bytes는
    같고 자식은 read-only로만 쓴다.
    """
    import shutil

    local = Path(local_dir)
    if local.exists() or local.is_symlink():
        return str(local)
    local.parent.mkdir(parents=True, exist_ok=True)
    try:
        local.symlink_to(Path(bundle_dir), target_is_directory=True)
    except (OSError, NotImplementedError):
        shutil.copytree(str(bundle_dir), str(local))
    return str(local)


def acquire_runtime_corpus(*, run_root, scenario_profile_id, identity_root=None,
                           expected_identity=None, environ=None, now_utc_seconds=None):
    """공격 run이 쓸 runtime corpus를 확보한다. 공격 overlay가 아니면 `None`.

    두 공격 family가 **같은** 공통 생성기(`apps.standalone.runtime_corpus`)를 쓴다. family가
    정하는 것은 corpus 디렉터리 이름과 생성 기록의 `artifact_type`뿐이며, 그 값은
    여기서 명시로 넘긴다 — 공통 모듈은 scenario를 모른다.

    - Type 0 formal 자식: `TYPE0_BUNDLE_CORPUS_ENV`가 가리키는 bundle corpus를
      **검증만** 하고 그대로 쓴다. 재생성하지 않는다.
    - 그 밖(Type 0 standalone, TBB replay): `<run-root>/generated-corpus/`에
      세션당 **한 번** 새로 만든다. repeat trial은 이 corpus를 read-only로 공유한다.

    예산은 family별 상수가 아니라 production session 예산이다 — `runs=1`은 이
    session 하나를 뜻하고, 그 session의 절대 deadline·close·term/kill·여유가
    한 session 안의 모든 trial을 덮는다 (`runtime_corpus.budget_seconds`).

    corpus는 **현재 root identity**(`identity_root`, 공개 값 `expected_identity`)로 만들고
    검증한다. bundle corpus라도 그 identity와 다르면 거부한다.

    실패하면 `RunRefusal`로 끝난다 — resolved config도 `PREPARED`도 B210 open도
    0건이다 (lifecycle 2·3단계).
    """
    from vdeter.b210_system.scenarios import tbb_replay_profile as _tbb
    from vdeter.b210_system.scenarios import type0_auth_profile as _auth
    from vdeter.b210_system.scenarios import type0_mac_profile as _type0

    families = {
        _type0.PROFILE_ID: (_type0.RUNTIME_CORPUS_DIRNAME,
                            TYPE0_RUNTIME_CORPUS_ARTIFACT_TYPE, True),
        _tbb.PROFILE_ID: (_tbb.RUNTIME_CORPUS_DIRNAME,
                          TBB_REPLAY_RUNTIME_CORPUS_ARTIFACT_TYPE, False),
        # 기능·방어 프로필도 같은 TBB family다 — 같은 디렉터리·artifact type이며
        # formal bundle을 받지 않는다 (공통 명세 5.2).
        _tbb.DEFENSE_PROFILE_ID: (_tbb.RUNTIME_CORPUS_DIRNAME,
                                  TBB_REPLAY_RUNTIME_CORPUS_ARTIFACT_TYPE, False),
        _tbb.FUNCTIONAL_PROFILE_ID: (_tbb.RUNTIME_CORPUS_DIRNAME,
                                     TBB_REPLAY_RUNTIME_CORPUS_ARTIFACT_TYPE, False),
        # 인증 기능은 canonical bring-up TBB를 얻기 위해 같은 runtime corpus 기반을 쓴다.
        # 인증 Packet은 corpus 재생이 아니라 실행 중 production builder가 만든다.
        _auth.PROFILE_ID: (_auth.RUNTIME_CORPUS_DIRNAME,
                           TYPE0_AUTH_RUNTIME_CORPUS_ARTIFACT_TYPE, False),
        # 방어 확인은 공격 overlay와 같은 Type 0 corpus family다. formal bundle은 받지 않는다.
        _type0.DEFENSE_PROFILE_ID: (_type0.RUNTIME_CORPUS_DIRNAME,
                                    TYPE0_RUNTIME_CORPUS_ARTIFACT_TYPE, False),
    }
    family = families.get(scenario_profile_id)
    if family is None:
        return None
    corpus_dirname, artifact_type, bundle_allowed = family
    # TBB family만 실행 프로필 행의 정책을 생성·검증에 넘긴다. Type 0은 기본값이다.
    policy = ({"selection_policy":
               _tbb.profile_by_id(scenario_profile_id).selection_policy}
              if scenario_profile_id in _tbb.PROFILE_IDS else {})
    if identity_root is None or not expected_identity:
        raise RunRefusal(EXIT_CONFIG, "runtime corpus requires the current root identity")
    expected = {"expected_fingerprint": expected_identity.get("fingerprint"),
                "expected_certificate_sha256": expected_identity.get("certificate_sha256")}
    environ = os.environ if environ is None else environ
    from apps.standalone import runtime_corpus

    now = time.time() if now_utc_seconds is None else float(now_utc_seconds)
    bundle = ((environ.get(TYPE0_BUNDLE_CORPUS_ENV) or "").strip()
              if bundle_allowed else "")
    local = Path(run_root) / corpus_dirname
    try:
        if bundle:
            # 자식은 **검증만** 한다 — 재생성하지 않는다.
            verified = runtime_corpus.verify_runtime_corpus(
                bundle, runs=1, now_utc_seconds=now, **expected)
            link_bundle_corpus(bundle, local)
            verified["source"] = "FORMAL_BUNDLE"
            verified["execution_mode"] = "formal_bundle"
            verified["bundle_corpus_dir"] = str(bundle)
            verified["corpus_dir"] = str(local)
            ordinal = _positive_int(environ.get(TYPE0_BUNDLE_ORDINAL_ENV))
            total = _positive_int(environ.get(TYPE0_BUNDLE_TOTAL_ENV))
            verified["bundle_run_ordinal"] = ordinal
            verified["bundle_total_runs"] = total
            if ordinal and total and ordinal <= total:
                # 이 시점에 남은 run 전체를 끝내는 데 필요한 예산. 같은 예산
                # 함수에서 나오며 gate 판정에는 쓰지 않는다 (기록용).
                verified["remaining_bundle_required_seconds"] = (
                    runtime_corpus.budget_seconds(
                        total - ordinal + 1)["required_seconds"])
            return verified
        # 생성 **전** 시각을 내려보내지 않는다. generator가 자기 `t_prep`을
        # 스스로 읽으므로, 그 사이 초 경계를 넘기면 방금 만든 corpus가
        # `RUNTIME_CORPUS_NOT_YET_VALID`로 거부된다 (Pi 실측:
        # now 455.93 vs valid_from 456). 호출자가 명시로 주입한 경우에만 전달한다.
        verified = runtime_corpus.generate_runtime_corpus(
            output_dir=str(local), runs=1,
            summary_artifact_type=artifact_type,
            identity_root=str(identity_root),
            expected_identity=expected_identity,
            now_utc_seconds=now_utc_seconds, **policy)
        verified["source"] = "STANDALONE_RUNTIME"
        verified["execution_mode"] = "standalone"
        verified["bundle_run_ordinal"] = None
        verified["bundle_total_runs"] = None
        verified["remaining_bundle_required_seconds"] = None
        return verified
    except runtime_corpus.RuntimeCorpusError as exc:
        raise RunRefusal(
            EXIT_CONFIG,
            "%s: %s (%s)" % (exc.reason_code, exc, exc.detail)) from exc


def prepare_attempt_configs(context: dict, paths: StatePaths, *, run_id,
                            tbb_plan=None, scenario_profile_id=None,
                            reporter=None, mirror=None) -> dict:
    """v1.12 §12.3 1·2단계 — attempt-scoped resolved config 생성과 digest 계산.

    **장치를 열지 않는다.** B210·UHD·endpoint·radio worker를 건드리지 않고 이
    attempt의 run root에 세 endpoint의 resolved TOML을 쓴 뒤, 그 **파일 bytes**로
    §7.3 정의 그대로 `config_set_sha256`을 얻는다. 실패하면 `RunRefusal`로 끝나며
    `type0-run.json` PREPARED도 B210 open도 일어나지 않는다.

    반환값은 `_bring_up`이 그대로 재사용한다 — config를 두 번 만들지 않는다.
    """

    try:
        run_id, run_root = allocate_run_dir(paths.runs_dir, run_id)
    except StateError as exc:
        raise RunRefusal(EXIT_CONFIG, str(exc)) from exc
    presentation = run_root / "presentation"
    if reporter is not None:
        reporter.set_evidence_log(presentation / "progress.log")
    # v1.13 §7.1 lifecycle 2·3단계 — Type 0만 runtime corpus를 확보·검증한다.
    # 일반 SC-VDE-005/006과 TBB replay는 이 경로를 타지 않는다.
    runtime_corpus_state = acquire_runtime_corpus(
        run_root=run_root, scenario_profile_id=scenario_profile_id,
        identity_root=paths.identity_dir, expected_identity=context["identity"])
    if mirror is not None:
        mirror.set_path(presentation / "console.log")
    reference = context["reference"]
    mode = _readiness_mode(context)
    if mode == "cold":
        run_mode, gain_input, phase = "GAIN_CALIBRATION", None, COLD_SESSION_PHASE
        timeout_s = readiness_run.READINESS_COLD_PREPARATION_S
    elif mode == "seed":
        # OPERATIONAL config + host profile seed gain. 재검증은 coordinator가 service 전에 한다.
        # seed path는 cold의 부분집합(탐색 제외)이므로 cold lifecycle 상한을 그대로 쓴다.
        run_mode, phase = "OPERATIONAL", SEED_SESSION_PHASE
        timeout_s = readiness_run.READINESS_COLD_PREPARATION_S
        # host profile seed(PROFILE_SEED) 또는 운영자 preset(OPERATOR_PRESET) — 선택된 calibration의
        # 정책이 정한다. 두 선언 문서는 같은 phase에서 같은 APPLY_AND_REVERIFY로 재검증된다.
        gain_input = readiness_run.declared_gain_input(
            context["calibration"]["calibration"], context["hardware"])
        if gain_input is None:
            raise RunRefusal(EXIT_CONFIG, "seed calibration selected but neither the host profile "
                                          "nor the RF profile declares a RX gain seed/preset")
    else:
        run_mode, phase = "OPERATIONAL", WARM_SESSION_PHASE
        timeout_s = None
        if mode == "warm":
            gain_input = readiness_run.gain_input_for(
                context["calibration"]["calibration"])
        else:
            gain_input = gain_input_from_reference(reference)
    try:
        generated = local_config.generate_run_configs(
            repo_root=context["repo_root"], run_root=run_root, run_id=run_id,
            rr_phase=RUN_RR_PHASE, hardware=context["hardware"],
            installation=context["installation"],
            installation_verified=True,
            provenance=context.get("provenance"),
            run_mode=run_mode,
            gain_input=gain_input,
            environment_manifest=context["environment_manifest"],
            usb_paths=context.get("usb_paths"),
            tbb_plan=tbb_plan, scenario_profile_id=scenario_profile_id,
            runtime_corpus_dir=(None if runtime_corpus_state is None
                                else runtime_corpus_state["corpus_dir"]),
            identity_root=paths.identity_dir)
    except local_config.ConfigGenerationError as exc:
        raise RunRefusal(EXIT_CONFIG, str(exc)) from exc
    gain_path = None
    if gain_input is not None:
        gain_path = Path(generated["configs_dir"]) / "gain_artifact_input.json"
        write_json_atomic(gain_path, gain_input)
    return {"run_id": run_id, "run_root": run_root, "generated": generated,
            "gain_input": gain_input, "gain_path": gain_path,
            "run_mode": run_mode, "phase": phase, "timeout_s": timeout_s,
            "mode": mode, "runtime_corpus": runtime_corpus_state}


def _bring_up(context: dict, paths: StatePaths, *, run_id, session_factory,
              diagnostics, out, clock, reporter=None, mirror=None,
              tbb_plan: dict | None = None,
              scenario_profile_id: str | None = None,
              type0_invocation: dict | None = None,
              prepared: dict | None = None) -> tuple:
    """run 디렉터리 할당 → config 생성 → 세션 spawn → READY 대기.

    warm: OPERATIONAL config + 적용 가능한 gain artifact, phase `mass-roc-session`, 상한 2700 s.
    cold: GAIN_CALIBRATION config(gain 없음), phase `mass-roc-session-cold`, cold lifecycle 3900 s
          (`wait_ready(timeout_s=3900)` 명시 호출 — 기본 인자 2700은 바꾸지 않는다).
    seed: OPERATIONAL config + host profile seed gain, phase `mass-roc-session-seed`, 같은 3900 s.
    실패는 BringupFailed(summary) — summary는 finalize 결과(정직).
    `reporter`가 있으면 bring-up 진행바(BringupTracker)를 구동한다 — 표시 전용."""
    # v1.12 §12.3 — 준비 단계(config 생성·digest)를 부모가 먼저 끝냈으면 그
    # 결과를 그대로 쓴다. config를 두 번 만들지 않는다.
    if prepared is None:
        prepared = prepare_attempt_configs(
            context, paths, run_id=run_id, tbb_plan=tbb_plan,
            scenario_profile_id=scenario_profile_id, reporter=reporter,
            mirror=mirror)
    run_id = prepared["run_id"]
    run_root = prepared["run_root"]
    generated = prepared["generated"]
    gain_input = prepared["gain_input"]
    gain_path = prepared["gain_path"]
    run_mode = prepared["run_mode"]
    phase = prepared["phase"]
    timeout_s = prepared["timeout_s"]
    mode = prepared["mode"]
    reference = context["reference"]
    digests = installation_manifest.digests_of(context["installation"])
    readiness_block = None
    if context.get("readiness_enabled"):
        readiness_block = {
            "current_authority": context["current_authority"],
            "operational_readiness": context["applicability"]["operational_readiness"],
            "qualification": "APPLICABLE" if context["qualification"]["applicable"]
            else ("STALE" if context["qualification"]["present"] else "ABSENT"),
        }
        plan = readiness_run.readiness_plan(
            mode, readiness_id=context["readiness_id"], run_id=run_id,
            calibration=context["calibration"]["calibration"],
            preparation_cap_s=timeout_s or readiness_run.WARM_BRINGUP_TIMEOUT_S)
        (run_root / "plans").mkdir(parents=True, exist_ok=True)
        (run_root / "plans" / "readiness-plan.json").write_bytes(readiness_run.plan_bytes(plan))
        (run_root / "readiness").mkdir(parents=True, exist_ok=True)
        write_json_atomic(run_root / "readiness" / "closure-report.json", {
            "artifact_type": "VDETER_READINESS_INSTALLATION_CHECK_V1",
            **(context.get("installation_check") or {})})
        write_json_atomic(run_root / "readiness" / "preparation.json", {
            "artifact_type": "VDETER_READINESS_PREPARATION_CONTEXT_V1",
            "readiness_id": context["readiness_id"],
            "mode": mode,
            "authority_scope": "RUN_READINESS_PREPARATION",
            "qualification_status": "NOT_QUALIFIED",
            "binding": context["binding"],
            "readiness_digest_sha256": (
                readiness.readiness_digest(context["binding"])
                if mode not in ("cold", "seed") else None),
            "calibration_selection": {k: v for k, v in context["calibration"].items()},
            "applicability": context["applicability"],
            "current_authority": context["current_authority"],
            "qualification": context["qualification"],
            "readiness_state": {
                "status": context["readiness_snapshot"]["status"],
                "generation": context["readiness_snapshot"]["generation"],
                "active_release": ((context["readiness_snapshot"].get("active") or {}).get("release")),
                "orphans": context["readiness_snapshot"]["orphans"],
            },
            "session_reuse_scope": "THIS_RUN_ONLY",
            "cross_command_handoff_allowed": False,
        })
    write_json_atomic(run_root / "run.json", {
        "artifact_type": "STAGE7_STANDALONE_RUN_V1",
        "run_id": run_id,
        **authority_fields(reference, readiness_block=readiness_block),
        "installation_sha256": digests["installation_sha256"],
        "rf_manifest_sha256": digests["rf_manifest_sha256"],
        "operation_manifest_sha256": digests["operation_manifest_sha256"],
        "tooling_manifest_sha256": digests["tooling_manifest_sha256"],
        "identity_fingerprint": context["identity"]["fingerprint"],
        "identity_certificate_sha256": context["identity"].get("certificate_sha256"),
        "requested_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "config_hashes": generated["resolved_sha256"],
        "readiness_mode": mode,
        "readiness_id": context.get("readiness_id"),
        "session_phase": phase,
        # 이 실행에 **실제 적용된** 진단 설정. 요청값이 아니라 자식 env 를 만드는
        # 단일 출처(build_child_env)가 STAGE7_DIAG 를 넣었는지 읽는다.
        "diagnostics": build_child_env(
            diagnostics=diagnostics).get("STAGE7_DIAG") == "1",
        # scenario overlay를 쓴 run에만 있다. session owner가 **trusted expected**
        # config-set을 여기서 읽어 endpoint 관찰값과 비교한다 (§5.6.1). endpoint가
        # echo한 값을 증거로 쓰지 않기 위한 독립 기대값이다.
        **({"scenario_tbb_replay": {
            "profile_id": generated["scenario_profile_id"],
            "corpus_manifest_sha256":
                generated["scenario_corpus_manifest_sha256"],
            "resolved_config_set_sha256":
                generated["resolved_config_set_sha256"],
            # endpoint가 보고하는 것과 **같은 정의**(raw UTF-8/LF file bytes)다.
            "resolved_config_raw_sha256":
                generated["resolved_config_raw_sha256"],
        }} if generated.get("scenario_profile_id") else {}),
        # Type 0 공개 실행 계약의 결속을 run metadata로 넘긴다 (v1.7 §6.2·§12.3).
        # 새 IPC field를 만들지 않고 TBB overlay와 **같은 경로**를 쓴다. workload
        # child가 이 값을 읽어 단일 owner에게 넘긴다.
        **({"scenario_type0_mac": type0_invocation} if type0_invocation else {}),
    })

    # Type 0 세션의 결속 값 두 개를 자식 프로세스에 환경변수로 전달한다.
    child_env_extra = None
    if type0_invocation:
        from apps.endpoint_launcher import (
            TYPE0_SCENARIO_ID_ENV,
            TYPE0_CONTROLLER_INSTANCE_ID_ENV,
        )

        child_env_extra = {
            TYPE0_SCENARIO_ID_ENV: type0_invocation.get("scenario_id"),
            TYPE0_CONTROLLER_INSTANCE_ID_ENV:
                type0_invocation.get("controller_instance_id"),
        }
    # `--cfo-only`일 때만 전달한다 — 정상 run의 session 호출은 그대로다.
    cfo_kwargs = ({"cfo_only": True, "ota_cfo_candidate": context.get("ota_cfo_candidate")}
                  if context.get("cfo_only") else {})
    session = session_factory(
        repo_root=context["repo_root"], run_id=run_id, run_root=run_root,
        configs_dir=generated["configs_dir"], gain_artifact_path=gain_path,
        phase=phase, diagnostics=diagnostics,
        child_env_extra=child_env_extra, **cfo_kwargs)
    if context.get("cfo_only"):
        out("[cfo-only] CFO trial session: candidate=%s — the coordinator stops the session "
            "normally after CFO; no gain search, RF-time, probe, scenario or readiness "
            "promotion" % (context.get("ota_cfo_candidate") or "profile default"))
    out(f"[config]    {run_id} generated and validated")
    if mode == "cold":
        out("Bringing up hardware session — COLD calibration path (CFO -> host fit -> "
            "ADAPTIVE_SEARCH_AND_SEAL -> fresh host fit -> RF-time PRE/POST); hard cap "
            "%d s, no automatic retry" % int(timeout_s))
    elif mode == "seed" and _operator_preset_selected(context):
        out("Bringing up hardware session — OPERATOR PRESET path (preset %s dB, not a measurement "
            "-> CFO -> host fit -> APPLY_AND_REVERIFY on all six paths -> fresh host fit -> RF-time "
            "PRE/POST); hard cap %d s; if the preset fails revalidation this run ends without "
            "workload and NO cold session is opened in this run"
            % (gain_input["endpoint_common_rx_gain_db"], int(timeout_s)))
    elif mode == "seed":
        out("Bringing up hardware session — PROFILE SEED path (seed %s dB -> CFO -> host fit "
            "-> APPLY_AND_REVERIFY -> fresh host fit -> RF-time PRE/POST); hard cap %d s; if the "
            "seed fails revalidation, one COLD calibration session follows in this run"
            % (gain_input["endpoint_common_rx_gain_db"], int(timeout_s)))
    else:
        out("Bringing up hardware session (~20-23 min, once per run; no automatic retry)")
    started = clock()
    tracker = None

    def stage_event(line):
        return "  %s %s" % (stamp(clock() - started), english_stage_line(line))

    if reporter is not None:
        tracker = progress_module.BringupTracker(
            reporter, console_log=getattr(session, "console_log_path",
                                          run_root / "coordinator-console.log"),
            trace_log=run_root / "session-coordinator-trace.jsonl",
            clock=clock, event_formatter=stage_event)
        reporter.tick_hook = tracker.poll

    def on_stage(line):
        # 표시 순서(진행바 100% → 완료 이벤트 → 다음 단계)는 tracker가 지킨다;
        # 같은 줄이 콘솔 tail로 먼저 처리됐으면 다시 내지 않는다.
        if tracker is not None:
            tracker.on_stage_line(line)
            tracker.poll()
        else:
            out(stage_event(line))

    try:
        session.start()
        if timeout_s is not None:
            ready = session.wait_ready(timeout_s=timeout_s, on_stage=on_stage)
        else:
            ready = session.wait_ready(on_stage=on_stage)
    except LocalSessionError as exc:
        phase_label = tracker.failed_at("FAILED") if tracker else None
        if reporter is not None:
            reporter.tick_hook = None
        summary = _close_with_interrupt_guard(session, out)
        summary["console_log_path"] = str(
            getattr(session, "console_log_path", ""))
        raise BringupFailed(summary, str(exc), run_root=run_root,
                            phase_label=phase_label) from exc
    except KeyboardInterrupt:
        # bring-up(최대 ~20분, cold 65분) 중 Ctrl+C/SIGTERM — 전파시키지 않고 정상
        # close(shutdown 마커→cleanup→B210 반환)를 먼저 마친다. close 중
        # 두 번째 인터럽트는 guard가 TERM/KILL로 에스컬레이션한다 (결정 17).
        if tracker is not None:
            tracker.failed_at("INTERRUPTED")
            reporter.tick_hook = None
        out("Interrupt during bring-up — closing session (shutdown -> "
            "cleanup -> release B210s). Press Ctrl+C again to force.")
        summary = _close_with_interrupt_guard(session, out)
        raise BringupInterrupted(summary, run_id, run_root) from None
    if tracker is not None:
        tracker.poll()
        tracker.ready()
        reporter.tick_hook = None
        reporter.close()  # READY 이후에는 진행바를 완전히 종료한다
    out("  %s SESSION READY" % stamp(clock() - started))
    return session, run_id, run_root, ready, started


def _submit(session, scenario_id, certificate_case, *, workload_kind, submit_kwargs):
    """세션이 `workload_kind`를 알면 request에 싣는다 (readiness probe / user 구분)."""
    if getattr(session, "supports_workload_kind", False):
        submit_kwargs = dict(submit_kwargs, workload_kind=workload_kind)
    return session.submit_workload(scenario_id, certificate_case, **submit_kwargs)


def _trial_submit(session, scenario_id, certificate_case, *, workload_kind,
                  submit_kwargs, run_id, ordinal, total,
                  previous_result=None):
    """repeat trial 제출 — workload ID 확정과 같은 호출에서 context를 싣는다.

    session이 context를 모르면(구형 double) 기존 경로 그대로 제출한다.
    """
    if total is None:
        return _submit(session, scenario_id, certificate_case,
                       workload_kind=workload_kind,
                       submit_kwargs=submit_kwargs)
    builder = (lambda workload_id: scenario_repeat.build_trial_context(
        session_run_id=run_id, workload_id=workload_id,
        scenario_id=scenario_id, ordinal=ordinal, total=total,
        previous_result=previous_result))
    return _submit(session, scenario_id, certificate_case,
                   workload_kind=workload_kind,
                   submit_kwargs=dict(submit_kwargs,
                                      repeat_context=builder))


def _run_workload(session, scenario_id, certificate_case, *, out, clock,
                  index=None, total=None,
                  workload_kind=readiness_probe.USER_WORKLOAD_KIND,
                  trial_id=None, trial_ordinal=1, trial_total=1,
                  previous_trial_result=None):
    """READY 이후 workload 하나 — 저 I/O 경로.

    RF 활성 구간(submit→result)에는 `running …`과 settle 안내만 표시하고
    trace 행은 on_trace로 **메모리에 수집만** 한다. 결과 JSON이 확정된 뒤
    (terminal state·verdict·quiescence·non_terminal 포함) 완료 evidence를
    파일당 한 번 읽어(final-result·service_events, scenario_report) 전송
    단위 세로 상세 블록을 출력하고, 마지막에 `result_line` 요약을 낸다.
    service_events 폴링·강제 flush·presentation 파일 갱신·실시간 블록은
    실행 경로에 없다(R1 선택 롤백). 상세 블록 렌더링 실패는 판정·close·
    evidence에 영향을 주지 않는다(경고 한 줄). 판정·timeout·evidence 계약은
    세션 객체가 그대로 소유한다.
    """
    label = scenario_id + (" (%s)" % certificate_case
                           if scenario_id == "SC-VDE-001" else "")
    out("  running " + label)
    submit_kwargs = {
        "on_settle": lambda remaining, prev: out(
            "  settling %.0f s (RX pipeline drain after %s)" % (remaining, prev)),
    }
    session_run_id = (getattr(session, "run_id", None)
                      or Path(getattr(session, "run_root")).name)
    workload_id = _trial_submit(
        session, scenario_id, certificate_case, workload_kind=workload_kind,
        submit_kwargs=submit_kwargs,
        run_id=session_run_id, ordinal=trial_ordinal,
        total=(trial_total if trial_id is not None else None),
        previous_result=previous_trial_result)
    started = clock()
    trace_rows = []
    result = session.wait_result(workload_id, on_trace=trace_rows.append)
    result.setdefault("wall_clock_s", round(clock() - started, 1))
    result.setdefault("workload_id", workload_id)
    result.setdefault("scenario_id", scenario_id)
    result.setdefault("certificate_case", certificate_case)
    result.setdefault("workload_kind", workload_kind)
    # 결과 확정 후에만 evidence를 한 번 읽는다 (RF 활성 구간 출력 없음).
    try:
        for line in scenario_report.workload_report_lines(
                trace_rows, result, run_root=getattr(session, "run_root", None),
                index=index, total=total):
            out(line)
    except Exception as exc:  # noqa: BLE001 - 상세 렌더링 실패가 판정·close·evidence를 바꾸지 않는다
        out("  (workload report rendering failed: %s: %s)" % (type(exc).__name__, exc))
    out(result_line(result))
    # 결과 요약(scenario_result_and_repeat_spec v1.1 §4) — terminal 확정 뒤 완료
    # evidence만 한 번 더 읽어 하나의 object로 CLI·JSON을 만든다. 파생 실패는
    # 판정·close·evidence를 바꾸지 않는다.
    scenario_result_module.emit_scenario_result(
        scenario_id=scenario_id, run_id=session_run_id,
        workload_id=workload_id, run_root=getattr(session, "run_root", None),
        result=result, trace_rows=trace_rows, trial_id=trial_id,
        trial_ordinal=trial_ordinal, trial_total=trial_total,
        evidence_root=(Path(getattr(session, "run_root")) / "workloads"
                       / str(workload_id) if trial_id is not None else None),
        out=out)
    return result


def _run_probe(session, *, out, clock) -> dict:
    """내부 Link 17 양방향 probe — readiness 전용 고정 vector·횟수·상한 (§6.2).

    일반 scenario 성공으로 보고하지 않는다. 반환 {"result", "evaluation", "classification",
    "pass", "workload_id"}. probe 뒤에는 STOP·장치 close·worker 회수·재발견을 하지 않는다."""
    out("[readiness] internal Link 17 bidirectional probe (fixed vector %s, %d transfers, "
        "per-transfer timeout %d s)" % (readiness_probe.probe_plan_sha256()[:12],
                                        len(readiness_probe.PROBE_VECTOR),
                                        readiness_probe.PROBE_LIMITS["status_timeout_s"]))
    workload_id = _submit(session, PROBE_SCENARIO_ID, "normal",
                          workload_kind=readiness_probe.PROBE_WORKLOAD_KIND,
                          submit_kwargs={})
    started = clock()
    result = session.wait_result(workload_id, on_trace=lambda _row: None)
    result.setdefault("workload_id", workload_id)
    result.setdefault("scenario_id", PROBE_SCENARIO_ID)
    result.setdefault("workload_kind", readiness_probe.PROBE_WORKLOAD_KIND)
    result.setdefault("wall_clock_s", round(clock() - started, 1))
    body = ((result.get("scenario") or {}).get("results") or {}).get(PROBE_SCENARIO_ID)
    evaluation = readiness_probe.evaluate_probe_result(body)
    classification = readiness_classifier.classify_workload(result)
    passed = bool(evaluation["pass"] and classification["verdict"] == "PASS"
                  and result.get("status") == "PASS")
    problems = list(evaluation["problems"])
    if classification["verdict"] != "PASS":
        problems.append("classifier verdict %s (%s)" % (classification["verdict"],
                                                        classification["codes"]))
    out("[readiness] Link 17 probe %s (%.1f s)%s" % (
        "PASS" if passed else "FAIL", result.get("wall_clock_s") or 0.0,
        "" if passed else " — " + "; ".join(problems[:3])))
    return {"result": result, "evaluation": evaluation, "classification": classification,
            "pass": passed, "workload_id": workload_id, "problems": problems}


def _stop_after_workload(result, out) -> bool:
    """workload 뒤 다음 workload 제출을 멈춰야 하는지(§14.1, R2).

    quiescence 실패면 멈추고 session을 닫는다.
    """
    if not (result.get("quiescence") or {}).get("pass"):
        out("  session can no longer accept workloads (quiescence failed) — closing")
        return True
    return False


def _admit_or_stop(admission_fn, out) -> bool:
    """workload 제출 직전 absolute reserve 검사 (§5.1.1). False면 제출하지 않고 정상 close만."""
    if admission_fn is None:
        return True
    admission = admission_fn()
    if admission["admitted"]:
        return True
    out("  workload admission refused: remaining absolute session budget %.0f s < reserve "
        "%d s — no new workload is submitted; closing normally"
        % (admission["remaining_s"] or 0.0, admission["reserve_s"]))
    return False


def _repeat_gate(results, ordinal, repeat_count, *, deadline, clock, out):
    """§8.4 — trial `k+1`을 제출해도 되는가. 막으면 stop reason을 돌려준다.

    이미 결과에 실린 사실과 남은 session 예산만 본다. 새 polling·조회·subsystem을
    만들지 않는다. 자동 재시도는 0이다.
    """

    # v1.2 §8.8 — **다음 trial 하나와 close**만 본다. 요청한 N 전체가 남은
    # 시간에 들어가야 한다고 요구하지 않는다. 들어가지 않으면 새 trial을 제출하지
    # 않고 정상 close로 끝내며, 남은 횟수는 상위 campaign이 새 session으로
    # 이어간다. 이미 시작한 trial은 여기서 끊지 않는다 — 이 gate는 제출 전에만
    # 돈다.
    if deadline is not None:
        remaining_seconds = float(deadline) - float(clock())
        if not scenario_repeat.budget_sufficient(remaining_seconds, 1):
            out("  [REPEAT] %s — 남은 %.0f s가 다음 trial 1회와 close를 "
                "수용하지 못한다 (추가 workload 0, 잔여 %d회는 NOT_RUN)"
                % (scenario_repeat.STOP_BUDGET_INSUFFICIENT,
                   remaining_seconds,
                   int(repeat_count) - int(ordinal) + 1))
            return scenario_repeat.STOP_BUDGET_INSUFFICIENT
    if ordinal == 1:
        return None
    problems = scenario_repeat.trial_isolation_problems(
        results[-1] if results else None)
    if problems:
        out("  [REPEAT] %s — %s"
            % (scenario_repeat.STOP_ISOLATION_FAILED, "; ".join(problems[:3])))
        return scenario_repeat.STOP_ISOLATION_FAILED
    return None


def _emit_repeat_summary(*, scenario_id, run_id, run_root, repeat_count,
                         results, stop_reason, close_pass, out):
    """§9 — close 뒤 요약 파일 한 번과 CLI 블록 한 번. 판정을 바꾸지 않는다."""

    trials = []
    for ordinal in range(1, int(repeat_count) + 1):
        if ordinal <= len(results):
            result = results[ordinal - 1]
            raw_status = result.get("status")
            scenario_status = (
                scenario_repeat.STATUS_PASS if raw_status == "PASS"
                else scenario_repeat.STATUS_INCOMPLETE
                if raw_status == "INCOMPLETE"
                else scenario_repeat.STATUS_FAIL)
            isolation_status = scenario_repeat.result_isolation_status(
                result, scenario_id, has_next_trial=ordinal < int(repeat_count))
            status = scenario_repeat.trial_status(
                scenario_status, isolation_status)
            trials.append({"ordinal": ordinal,
                           "trial_id": result.get("trial_id"),
                           "workload_id": result.get("workload_id"),
                           "scenario_status": scenario_status,
                           "isolation_status": isolation_status,
                           "status": status})
        else:
            trials.append({"ordinal": ordinal,
                           "trial_id": scenario_repeat.trial_id(run_id,
                                                                ordinal),
                           "workload_id": None,
                           "scenario_status": scenario_repeat.STATUS_NOT_RUN,
                           "isolation_status": scenario_repeat.STATUS_NOT_REQUIRED,
                           "status": scenario_repeat.STATUS_NOT_RUN})
    if stop_reason is None:
        stop_reason = (scenario_repeat.STOP_COMPLETED
                       if all(item["status"] == scenario_repeat.STATUS_PASS
                              for item in trials)
                       else scenario_repeat.STOP_TRIAL_FAILED)
    try:
        summary = scenario_repeat.build_repeat_summary(
            scenario_id=scenario_id, run_id=run_id, requested=repeat_count,
            trials=trials, stop_reason=stop_reason,
            hardware_bringup_count=1,
            session_close_status="PASS" if close_pass else "FAIL",
            run_root=run_root)
        scenario_repeat.write_repeat_summary(run_root, summary)
        for line in scenario_repeat.render_repeat_summary(summary):
            out(line)
        return summary
    except Exception as exc:  # noqa: BLE001 — 요약 실패가 판정을 바꾸지 않는다
        out("  [WARNING] repeat summary unavailable: %s"
            % exc.__class__.__name__)
        return None


def plan_for(scenario: str | None, certificate_case: str | None) -> list:
    """인자 → workload 계획. 명시적 scenario ID 하나만 받는다.

    대화형 메뉴와 `all` batch는 없앴다. ID를 주지 않으면 장치를 열기 전에
    usage와 사용 가능한 ID를 내고 거부한다.
    """
    if scenario is None:
        raise RunRefusal(
            EXIT_CONFIG,
            "`vdeter run` requires an explicit scenario ID. "
            "Usage: vdeter run <SCENARIO-ID> [--run-id ID] [--repeat N] "
            "[--case normal|forged]. Available: %s"
            % ", ".join(sorted(SCENARIOS)))
    if scenario not in SCENARIOS:
        raise RunRefusal(EXIT_CONFIG, "Unknown scenario %r. Choose one of: %s"
                         % (scenario, ", ".join(sorted(SCENARIOS))))
    if scenario == "SC-VDE-001":
        cases = (["normal", "forged"] if certificate_case == "both"
                 else [certificate_case or "normal"])
        return [(scenario, case) for case in cases]
    return [(scenario, "normal")]


# ------------------------------------------------------------ readiness 마감

def _authority_lines(context: dict) -> list:
    """§4 거부/상태 문구 — what/why, impact, action."""
    lines = []
    applicability = context["applicability"]
    status = applicability["operational_readiness"]
    qual = context["qualification"]
    q_axis = "APPLICABLE" if qual["applicable"] else ("STALE" if qual["present"] else "ABSENT")
    lines.append("VDETER standalone — current_authority=%s operational_readiness=%s "
                 "qualification=%s (workload RF: REQUIRES_LIVE_PREPARATION)"
                 % (context["current_authority"], status, q_axis))
    if qual["present"] and not qual["applicable"]:
        lines.append("[qualification] STALE: %s" % "; ".join(qual["mismatches"][:3]))
    if context["current_authority"] != "QUALIFIED":
        lines.append("[qualification] OPERATIONAL_READY is not QUALIFIED. A full `vdeter qualify` "
                     "is required for official release, publication evidence, or baseline "
                     "freeze.")
    if status == "ABSENT":
        lines.append("[readiness] UNVERIFIED: no applicable active operational-readiness record.")
        lines.append("            Impact: workload RF is blocked until this run completes bounded "
                     "readiness preparation.")
        lines.append("            Action: allow the run preparation to complete, or restore the "
                     "bound environment.")
    elif status == "STALE":
        lines.append("[readiness] READINESS STALE: %s differ from the active record."
                     % "; ".join(applicability["reasons"][:3]))
        lines.append("            Impact: the prior readiness record does not authorize workload "
                     "RF in this environment.")
        lines.append("            Action: restore the recorded values or let this run perform a "
                     "new bounded preparation.")
    elif status == "INHIBITED":
        lines.append("[readiness] INHIBITED (%s): a prior run observed a safety failure on this "
                     "stable binding. Impact: workload RF is blocked until this run's "
                     "preparation PASSes and a new release is promoted. Action: verify the "
                     "hardware, then let this run complete."
                     % ((context["readiness_snapshot"].get("inhibit") or {}).get("reason_code")
                        or "orphan inhibit"))
    elif status == "APPLICABLE":
        lines.append("[readiness] OPERATIONAL_READY: active record %s applies to this stable "
                     "binding; live preparation is still performed in this new session."
                     % (context["readiness_snapshot"]["active"]["release"]))
    selection = context["calibration"]
    if selection["mode"] == "warm":
        lines.append("[readiness] calibration: WARM — %s (%s)" % (
            selection["calibration"]["source"], selection["reason"]))
    elif selection["mode"] == "seed" and _operator_preset_selected(context):
        lines.append("[readiness] calibration: OPERATOR PRESET — %s; this run applies the operator "
                     "RX gain preset %s (OPERATOR_PRESET, not a measurement) and revalidates it "
                     "with APPLY_AND_REVERIFY on all six paths before any workload (hard cap %d s); "
                     "on revalidation FAIL it ends without workload and opens no cold session" % (
                         selection["reason"],
                         selection["calibration"]["endpoint_common_rx_gain_db"],
                         int(readiness_run.READINESS_COLD_PREPARATION_S)))
    elif selection["mode"] == "seed":
        lines.append("[readiness] calibration: SEED — %s; this run applies the host profile seed "
                     "(PROFILE_SEED, not a measurement) and revalidates it with APPLY_AND_REVERIFY "
                     "before any workload (hard cap %d s); on revalidation FAIL it opens exactly "
                     "one COLD calibration session" % (
                         selection["reason"], int(readiness_run.READINESS_COLD_PREPARATION_S)))
    else:
        lines.append("[readiness] calibration: COLD — %s; this run performs the bounded "
                     "CALIBRATION_PREPARATION (RR-P1 ADAPTIVE_SEARCH_AND_SEAL contract) first "
                     "(hard cap %d s, no retry)" % (selection["reason"],
                                                     int(readiness_run.READINESS_COLD_PREPARATION_S)))
    return lines


def _absolute_deadline(ready: dict, spawn_monotonic: float) -> float:
    """coordinator가 ready.json에 실은 절대 deadline(monotonic)과
    spawn+`SESSION_ABSOLUTE_DEADLINE_S`(14400 s) 중 이른 값(보수)."""
    conservative = spawn_monotonic + readiness_run.SESSION_ABSOLUTE_DEADLINE_S
    reported = (ready or {}).get("session_absolute_deadline_monotonic_s")
    if isinstance(reported, (int, float)) and not isinstance(reported, bool):
        return min(float(reported), conservative)
    return conservative


def _finish_readiness(context: dict, paths: StatePaths, lock, *, run_root, run_id,
                      outcome: dict, summary: dict, topology_after, probe: dict | None,
                      ready: dict | None, admission: dict | None, boot_id, out,
                      cold_calibration: dict | None, phase_marks: dict) -> dict:
    """close 뒤 readiness 마감 — candidate 기록 → 승격, 또는 inhibit record → state 참조 추가.

    반환 summary용 readiness block. 어떤 경로도 qualification namespace를 건드리지 않는다."""
    snapshot = context["readiness_snapshot"]
    binding = context["binding"]
    mode = context["calibration"]["mode"]
    block = {
        "enabled": True, "not_a_qualification": True,
        "readiness_id": context["readiness_id"], "mode": mode,
        "status": outcome["readiness_status"], "issue_status": "NOT_PROMOTED",
        "release": None, "generation": None, "inhibit": None,
        "reasons": list(outcome["reasons"]), "termination": outcome["termination"],
        "inhibit_codes": outcome["inhibit_codes"],
        "probe": None if probe is None else {
            "pass": probe["pass"], "workload_id": probe["workload_id"],
            "problems": probe["problems"], "plan_sha256": readiness_probe.probe_plan_sha256()},
        "admission": admission,
        "current_authority": context["current_authority"],
        "operational_readiness": context["applicability"]["operational_readiness"],
        "qualification": ("APPLICABLE" if context["qualification"]["applicable"]
                          else ("STALE" if context["qualification"]["present"] else "ABSENT")),
        "calibration_source": (context["calibration"]["calibration"] or {}).get("source"),
        "workload_verdicts": [
            {"workload_id": r.get("workload_id"), "verdict": v["verdict"], "codes": v["codes"]}
            for r, v in zip(outcome.get("_user_results", []), outcome["workload_verdicts"])],
    }
    close_class = readiness_classifier.classify_close(summary, topology_after)
    checks = {
        "preflight": {"pass": True, "checks": sorted((context["preflight"].get("checks") or {}).keys())},
        "host_time": {"pass": "acquire_host_time" in phase_marks or "readiness_host_time" in phase_marks,
                      "elapsed_s": phase_marks.get("acquire_host_time")},
        "rf_time_pre": {"pass": "rf_time_pre" in phase_marks, "elapsed_s": phase_marks.get("rf_time_pre")},
        "active_bridge": {"pass": "active_bridge" in phase_marks,
                          "elapsed_s": phase_marks.get("active_bridge")},
        "rf_time_post": {"pass": "rf_time_post" in phase_marks,
                         "elapsed_s": phase_marks.get("rf_time_post")},
        "service_admission": {"pass": "service_running" in phase_marks,
                              "elapsed_s": phase_marks.get("service_running")},
        "link17_bidirectional": None if probe is None else {
            "pass": probe["pass"], "evaluation": probe["evaluation"],
            "classification": probe["classification"]},
        "pre_workload_quiescence": {"pass": bool(probe and probe["pass"]
                                                and (probe["result"].get("quiescence") or {}).get("pass"))},
        "calibration": cold_calibration,
        "workload_admission_reserve_s": int(readiness_run.WORKLOAD_ADMISSION_RESERVE_S),
    }
    execution_close = {
        "cleanup": {"pass": bool(summary.get("pass")), "problems": summary.get("problems"),
                    "escalation": summary.get("escalation"),
                    "coordinator_rc": summary.get("coordinator_rc"),
                    "closed_status": (summary.get("closed") or {}).get("status"),
                    "cleanup_detail": ((summary.get("closed") or {}).get("cleanup") or {}),
                    "residual_processes": summary.get("residual_processes"),
                    "classification": close_class},
        "post_close_discovery": {"pass": topology_after["pass"] if topology_after else None,
                                 "topology_after": topology_after},
    }
    session_block = {
        "boot_id": boot_id, "session_id": run_id, "run_root": str(run_root),
        "session_phase": SESSION_PHASES.get(mode, WARM_SESSION_PHASE),
        "ready_at_utc": (ready or {}).get("ready_at_utc"),
        "bridge_generation": ((ready or {}).get("health_baseline") or {}).get("bridge_generation"),
        "active_clock_id": ((ready or {}).get("health_baseline") or {}).get("active_clock_id"),
        "cross_command_handoff_allowed": False, "session_reuse_scope": "THIS_RUN_ONLY",
    }
    extra = {"binding.json": readiness_run.plan_bytes(binding)}
    evidence = readiness_run.collect_run_evidence(
        run_root, probe_workload_id=(probe or {}).get("workload_id"), extra=extra)

    if outcome["promote"]:
        readiness_id = context["readiness_id"]
        record = readiness.build_readiness_record(
            readiness_id=readiness_id, binding=binding, status="PASS",
            record_metadata={"source_run_id": run_id, "mode": mode},
            preparation_checks=checks, execution_close=execution_close, session=session_block,
            qualification_provenance=(
                {"reference_sha256": (context["reference"] or {}).get("_reference_sha256"),
                 "authority": "APPLICABLE"} if context["qualification"]["applicable"] else None),
            observations={"phase_elapsed_s": phase_marks, "safety_policy": readiness_run.SAFETY_POLICY,
                          "inventory_only": (context.get("installation_check") or {}).get("inventory_only"),
                          "ready": {k: v for k, v in (ready or {}).items() if k != "note"}},
            calibration_candidate=cold_calibration,
            workloads=[{"workload_id": r.get("workload_id"), "scenario_id": r.get("scenario_id"),
                        "certificate_case": r.get("certificate_case"), "status": r.get("status"),
                        "workload_kind": r.get("workload_kind"), "verdict": v["verdict"]}
                       for r, v in zip(outcome.get("_user_results", []), outcome["workload_verdicts"])])
        try:
            written = readiness.write_immutable_record(
                paths.readiness_candidate / readiness_id, basename=readiness.RECORD_BASENAME,
                record=record, evidence=evidence, producer="vdeter run")
            writer = readiness.ReadinessWriter(paths, lock)
            new_state = writer.promote(readiness_id, expected_generation=context["expected_generation"])
        except readiness.StaleWriterError as exc:
            block["issue_status"] = "NOT_PROMOTED"
            block["reasons"].append("stale writer: %s" % exc)
            out("[readiness] NOT PROMOTED — %s (candidate kept as inactive evidence)" % exc)
            return block
        except readiness.ReadinessError as exc:
            block["issue_status"] = "NOT_PROMOTED"
            block["reasons"].append("record/promotion error: %s" % exc)
            out("[readiness] NOT PROMOTED — %s" % exc)
            return block
        block.update(issue_status="PROMOTED", release=readiness_id,
                     generation=new_state["generation"], record_sha256=written["sha256"],
                     readiness_digest_sha256=record["readiness_digest_sha256"])
        out("[readiness] PROMOTED — new immutable release %s (generation %d, digest %s…); "
            "OPERATIONAL_READY is not QUALIFIED"
            % (readiness_id, new_state["generation"], record["readiness_digest_sha256"][:12]))
        return block

    if outcome["inhibit"]:
        inhibit_id = readiness.new_readiness_id("inhibit")
        # 알파벳순 첫 코드가 아니라 근인을 고른다(`inhibit_headline_code`).
        # 전체 목록은 아래 detail["codes"]에 그대로 실린다.
        reason_code = (outcome.get("inhibit_headline")
                       or outcome["inhibit_codes"][0])
        evidence_sha = readiness_run.evidence_sha256_of(evidence)
        record = readiness.build_inhibit_record(
            inhibit_id=inhibit_id, binding=binding, reason_code=reason_code,
            source_run_id=run_id, evidence_sha256=evidence_sha,
            detail={"codes": outcome["inhibit_codes"], "termination": outcome["termination"],
                    "close": execution_close, "phase_elapsed_s": phase_marks},
            active_release=((snapshot.get("active") or {}).get("release")),
            observations={"session": session_block})
        try:
            readiness.write_immutable_record(
                paths.readiness_inhibits / inhibit_id, basename=readiness.INHIBIT_BASENAME,
                record=record, evidence=evidence, producer="vdeter run")
            writer = readiness.ReadinessWriter(paths, lock)
            new_state = writer.inhibit(inhibit_id, expected_generation=context["expected_generation"])
        except readiness.ReadinessError as exc:
            block["reasons"].append("inhibit record error: %s" % exc)
            out("[readiness] INHIBIT NOT RECORDED — %s (state unchanged; investigate before RF)" % exc)
            block["issue_status"] = "INHIBIT_RECORD_FAILED"
            return block
        block.update(issue_status="INHIBITED", generation=new_state["generation"],
                     inhibit={"release": inhibit_id, "reason_code": reason_code,
                              "codes": outcome["inhibit_codes"]})
        out("[readiness] INHIBITED — active readiness %s is inhibited (%s); workload RF stays "
            "blocked until a new preparation PASSes and promotes a new release"
            % ((snapshot.get("active") or {}).get("release"), reason_code))
        return block

    out("[readiness] NOT PROMOTED — %s" % ("; ".join(block["reasons"]) or "no readiness issued"))
    if outcome["inhibit_codes"] and not context.get("active_same_binding"):
        out("[readiness] safety codes %s observed but no active release of this stable binding "
            "exists; recorded in the run evidence only" % outcome["inhibit_codes"])
    return block


def execute(paths: StatePaths, *, scenario: str | None = None,
            certificate_case: str | None = None, run_id: str | None = None,
            diagnostics: bool = False, json_summary: bool = False,
            retry: bool = True,
            session_factory=LocalCoordinatorSession,
            preflight_fn=None, reference_loader=None, usb_probe=None,
            environment_manifest=None, repo_root=None,
            hardware_path=None, out=print,
            clock=time.monotonic, progress: bool = True,
            progress_stream=None, progress_ticker: bool = True,
            topology_probe=None,
            critical_check=None, workload_plan=None,
            hold_after_ready_s: float = 0.0, readiness_enabled=None,
            machine_id=None, boot_id=None, readiness_sleeper=None,
            tbb_plan_path=None, repeat=None, cfo_only=False,
            ota_cfo_candidate=None, cold_calibration=False) -> int:
    """`vdeter run` 본체. 반환: 종료 코드 (README §11).

    `cold_calibration=True`(`--cold-calibration`)는 운영자 명시 cold 선택 — `prepare` 참조.

    `progress=False`(`--no-progress`)면 진행바 없이 줄 단위 상태만 출력한다.
    표시 계층은 판정·evidence 결과에 영향을 주지 않는다.

    `workload_plan`(개발용 진단 전용, `diag_cmd`)은 `(scenario_id, case)` 목록으로 비대화형
    계획을 직접 준다 — 빈 목록이면 bring-up→(선택적 `hold_after_ready_s` 동안 READY 유지)→
    close만 수행하는 RX-only 세션이다. 정상 `vdeter run`은 이 인자를 쓰지 않는다.

    `readiness_enabled`(기본 자동): 정상 run(workload_plan·critical_check 없음)에서만
    readiness preparation·probe·승격을 수행한다. `retry`는 readiness 경로에서 무시된다
    (bring-up 시도는 항상 1회)."""
    if readiness_enabled is None:
        readiness_enabled = workload_plan is None and critical_check is None
    # TBB A/B plan: 파일을 넘긴 것 자체가 **A/B mode 요청**이다. 읽기·schema 검증을
    # 여기서 먼저 한다 — 장치·세션에 손대기 전이라 fail-closed가 실효적이다.
    # 배치 fingerprint 대조는 config 생성 단계(`generate_run_configs`)가 수행하며,
    # 그 역시 B210 open 전이다. 어느 단계에서 실패하든 단일 fixture로 되돌아가지 않는다.
    tbb_plan = None
    if tbb_plan_path is not None:
        from vdeter.b210_system.tbb_plan import TbbPlanError, validate_plan

        try:
            raw = Path(tbb_plan_path).read_text(encoding="utf-8")
        except OSError as exc:
            out("Refused (exit %d): TBB plan을 읽지 못했습니다: %s" % (EXIT_CONFIG, exc))
            return EXIT_CONFIG
        try:
            tbb_plan = validate_plan(json.loads(raw))
        except (ValueError, TbbPlanError) as exc:
            out("Refused (exit %d): %s" % (EXIT_CONFIG, exc))
            return EXIT_CONFIG

    # --- 공격 variant의 scenario overlay 선택 (동결 명세 §5.6·§5.6.1) ---------------
    # profile ID만 입력이며 임의 plan 파일을 받지 않는다. `--tbb-plan`과 함께 쓰면
    # 어느 `[tbb]`가 이기는지 암묵 우선순위가 생기므로 RF open 전에 거부한다.
    requested_ids = (
        [str(item[0]) for item in workload_plan]
        if workload_plan is not None
        else ([scenario] if scenario is not None else [])
    )
    # --- 동일 시나리오 반복 (scenario_result_and_repeat_spec v1.1 §8.1) ---------
    # CLI 표면과 family reset 가능 여부를 **장치에 손대기 전** 확정한다. 거부하면
    # bring-up도 RF도 0건이다.
    try:
        repeat_count = scenario_repeat.parse_repeat(repeat)
        scenario_repeat.validate_surface(
            repeat=repeat_count, scenario=scenario,
            certificate_case=certificate_case)
        if repeat_count is not None:
            if workload_plan is not None:
                raise scenario_repeat.RepeatRefused(
                    "REPEAT_REQUIRES_EXPLICIT_SCENARIO",
                    "--repeat는 진단 workload plan과 함께 쓸 수 없습니다")
            allowed, reason, detail = scenario_repeat.family_reset_status(
                scenario, repeat_count)
            if not allowed:
                raise scenario_repeat.RepeatRefused(reason, detail)
    except scenario_repeat.RepeatRefused as exc:
        out("Refused (exit %d): %s — %s" % (EXIT_CONFIG, exc.reason_code, exc))
        return EXIT_CONFIG
    # --- CFO 전용 시험 (`--cfo-only`) — 장치에 손대기 전 조합을 거부한다 -------------
    if ota_cfo_candidate is not None and not cfo_only:
        out("Refused (exit %d): --ota-cfo-candidate requires --cfo-only" % EXIT_CONFIG)
        return EXIT_CONFIG
    if cfo_only and (repeat is not None or tbb_plan_path is not None
                     or workload_plan is not None or certificate_case == "both"):
        out("Refused (exit %d): --cfo-only cannot be combined with --repeat, --tbb-plan, "
            "a diagnostic workload plan or --case both" % EXIT_CONFIG)
        return EXIT_CONFIG

    attack_ids = sorted(
        {item for item in requested_ids if item in ATTACK_SCENARIO_PROFILES}
    )
    scenario_profile_id = None
    if attack_ids:
        if len(attack_ids) > 1:
            out("Refused (exit %d): 한 run에 공격 variant를 둘 이상 넣을 수 없습니다: %s"
                % (EXIT_CONFIG, ", ".join(attack_ids)))
            return EXIT_CONFIG
        if len(set(requested_ids)) > 1:
            out("Refused (exit %d): 공격 variant는 정상 scenario와 같은 run에 섞지 "
                "않습니다 (별도 result scope)" % EXIT_CONFIG)
            return EXIT_CONFIG
        if tbb_plan_path is not None:
            out("Refused (exit %d): INCOMPATIBLE_ATTACK_EXECUTION_MODE — %s는 "
                "--tbb-plan과 함께 사용할 수 없습니다" % (EXIT_CONFIG, attack_ids[0]))
            return EXIT_CONFIG
        scenario_profile_id = ATTACK_SCENARIO_PROFILES[attack_ids[0]]

    # --- Type 0 공개 실행 계약 (v1.6 §6.2) ---------------------------------------
    # variant·run ID·실행 mode를 **장치에 손대기 전** 한 번에 검사한다.
    # 다른 scenario에 Type 0 option을 전달한 경우도 여기서 거부한다.
    try:
        type0_invocation = validate_type0_invocation(
            requested_ids=requested_ids,
            run_id=run_id,
            tbb_plan_path=tbb_plan_path,
        )
    except RunRefusal as exc:
        out("Refused (exit %d): %s" % (exc.code, exc))
        return exc.code
    type0_opened = None
    if type0_invocation is not None:
        # run-local artifact가 사는 곳. §12.3의 고정 경로다.
        type0_invocation["results_root"] = os.path.join(
            str(paths.root), "results", "type0-mac")
        # controller instance는 **open 전에** 부모가 확정한다. endpoint가 이 값을
        # 직접 검증하므로 나중에 만들면 결속이 성립하지 않는다 (§8).
        import uuid as _uuid

        type0_invocation.setdefault("controller_instance_id", str(_uuid.uuid4()))

    try:
        if workload_plan is not None:
            # 항목은 `(scenario, case)`다.
            plan = [(str(item[0]), str(item[1])) for item in workload_plan]
            for scenario_id, case in plan:
                if scenario_id not in SCENARIOS or case not in ("normal", "forged"):
                    raise RunRefusal(EXIT_CONFIG,
                                     "Unknown workload %r/%r in plan" % (scenario_id, case))
        else:
            plan = plan_for(scenario, certificate_case)
            if scenario is not None and not plan:
                raise RunRefusal(EXIT_CONFIG,
                                 "non-interactive workload list is empty — no RF action")
    except RunRefusal as exc:
        out("Refused: " + str(exc))
        return exc.code
    rx_only = workload_plan is not None and not plan
    rx_only_ok = rx_only  # READY 유지 중 coordinator가 죽으면 False

    lock = SingleInstanceLock(paths.lock_path)
    try:
        lock.acquire(diagnostics={"command": "run"})
    except StateError as exc:
        out("Refused: " + str(exc))
        return EXIT_INTERNAL
    # READY 이후(시나리오 구간)에는 진행바·mirror 없이 이 원 sink로만 출력한다.
    terminal_out = out
    mirror = progress_module.MirroredOut(out, None)
    reporter = progress_module.make_reporter(
        plain=not progress, sink=mirror, stream=progress_stream,
        scope="PREFLIGHT",
        evidence_log=paths.var_dir / "progress" / "run.log",
        ticker=progress_ticker)
    out = reporter.log
    try:
        gates = progress_module.GateProgress(reporter, total=7 if readiness_enabled else 5)
        try:
            context = prepare(
                paths, repo_root=repo_root,
                hardware_path=hardware_path, preflight_fn=preflight_fn,
                reference_loader=reference_loader,
                environment_manifest=environment_manifest, progress=gates,
                critical_check=critical_check, readiness_enabled=readiness_enabled,
                machine_id=machine_id, readiness_sleeper=readiness_sleeper,
                cold_calibration=cold_calibration)
        except RunRefusal as exc:
            reporter.finish("FAILED")
            out("Refused (exit %d): %s" % (exc.code, exc))
            return exc.code
        gates.done()
        if cfo_only:
            if _readiness_mode(context) != "cold":
                reporter.finish("FAILED")
                out("Refused (exit %d): --cfo-only needs the cold calibration path "
                    "(selected: %s) — no device opened" % (EXIT_CONFIG, _readiness_mode(context)))
                return EXIT_CONFIG
            context["cfo_only"] = True
            context["ota_cfo_candidate"] = ota_cfo_candidate
        reference = context["reference"]
        readiness_block = None
        if readiness_enabled:
            for line in _authority_lines(context):
                out(line)
            if retry is False:
                out("[readiness] note: --no-retry has no effect — the readiness path never retries")
            readiness_block = {
                "current_authority": context["current_authority"],
                "operational_readiness": context["applicability"]["operational_readiness"],
                "qualification": ("APPLICABLE" if context["qualification"]["applicable"]
                                  else ("STALE" if context["qualification"]["present"] else "ABSENT")),
                "issue_status": "NOT_PROMOTED",
            }
        elif is_diagnostic_authority(reference):
            # 개발용 진단 — QUALIFIED/RESEARCH_READY로 표시하지 않는다.
            out("VDETER standalone — DIAGNOSTIC, NOT_QUALIFIED (authorization "
                "%s, issued %s; not a qualification, no reference is issued)"
                % ((reference.get("_reference_sha256") or "")[:12],
                   reference.get("issued_utc", "?")))
        else:
            out("VDETER standalone — QUALIFIED (reference %s, issued %s)"
                % ((reference.get("_reference_sha256") or "")[:12],
                   reference.get("issued_utc", "?")))
        observed = context["preflight"]["checks"]["b210"]["observed_by_role"]
        out("[preflight] devices 3/3 (%s)" % " · ".join(
            "%s %s %s" % (role, info["serial"],
                          "USB3" if info["speed_class"] == "super" else "USB2")
            for role, info in sorted(observed.items()) if info))
        out("[preflight] identity, config schema, residual processes, "
            "installation manifest — OK")
        if readiness_enabled:
            inventory = (context.get("installation_check") or {}).get("inventory_only") or {}
            changed = sum(len(inventory.get(k) or []) for k in ("added", "removed", "changed"))
            if changed:
                out("[preflight] inventory-only differences outside the readiness execution "
                    "closure: %d file(s) (recorded in evidence; readiness RF not refused)"
                    % changed)
        if hardware_profiles.is_pi_powered_hub(context["hardware"]):
            hub_decl = context["hardware"].get("usb_hub") or {}
            topo = context["preflight"]["checks"].get("usb_topology") or {}
            hub_obs = topo.get("hub") or {}
            out("[preflight] host profile %s — hub %s (%s) at %s %sM, descriptor "
                "self-powered=%s; operator-attested: hub supply connected=%s, "
                "per-B210 DC=%s" % (
                    hardware_profiles.PI_POWERED_HUB_PROFILE,
                    hub_decl.get("asset_id"), hub_decl.get("vid_pid"),
                    hub_obs.get("usb_path"), hub_obs.get("speed_mbps"),
                    hub_obs.get("descriptor_self_powered"),
                    hub_decl.get("self_powered"),
                    hub_decl.get("individual_b210_dc")))
        if context["disk"]["status"] == "warn":
            out("[warning]   free disk space is low (%d MiB)"
                % (context["disk"]["free_bytes"] >> 20))

        if usb_probe is None:
            from apps.standalone.local_preflight import probe_usb_serials
            usb_probe = probe_usb_serials
        if boot_id is None:
            boot_id = readiness_run.read_boot_id()

        attempts = []
        session = None
        active_run_id = None
        run_root = None
        ready = None
        spawn_monotonic = None
        # readiness 경로: bring-up 시도는 정확히 1회다 (warm/cold/seed 모두 implicit retry 0).
        # 유일한 예외는 profile seed 재검증 FAIL 뒤의 cold calibration 1회다
        # (`readiness_run.SEED_COLD_FALLBACK_MAX`) — 그 attempt도 아래 Type 0 준비를 새로 한다.
        # --- Type 0: **B210 open 전** 부모가 소유하는 단계 ---------
        # v1.12 §12.3의 다섯 단계 중 1~4를 여기서 끝낸다:
        #   1) attempt-scoped resolved config 생성  (장치를 열지 않는다)
        #   2) 그 파일 bytes로 config_set_sha256 계산 (§7.3 정의 그대로)
        #   3) run binding 다섯 항 exact 검증
        #   4) type0-run.json PREPARED atomic write + fsync
        # 5) B210 open은 그 뒤 `_bring_up`이 한다. 1·2가 실패하면 intent 0·open 0이다.
        requested_run_id = run_id
        seed_fallback_used = False
        seed_fallback_from = None
        while True:
            attempt_no = len(attempts) + 1
            prepared = None
            if type0_invocation is not None:
                try:
                    prepared = prepare_attempt_configs(
                        context, paths, run_id=run_id, tbb_plan=tbb_plan,
                        scenario_profile_id=scenario_profile_id,
                        reporter=reporter, mirror=mirror)
                except RunRefusal as exc:
                    out("Refused (exit %d): Type 0 pre-open 준비 실패 — "
                        "PREPARED 0건, B210 open 0건 (%s)" % (exc.code, exc))
                    return exc.code
                run_id = prepared["run_id"]
                # 자동 생성·명시 여부와 무관하게 이후 Type 0 lifecycle, corpus,
                # child context와 verifier는 allocator가 확정한 같은 ID를 쓴다.
                bind_type0_allocated_run_id(type0_invocation, run_id)
                # §7.3 정의 그대로, **실제로 쓴 resolved TOML bytes**에서 나온 값이다.
                type0_invocation["config_set_sha256"] = (
                    prepared["generated"].get("resolved_config_set_sha256"))
                try:
                    type0_opened = _type0_prepare_run(
                        context, paths, run_id=run_id,
                        type0_invocation=type0_invocation,
                        configs_dir=prepared["generated"]["configs_dir"],
                        corpus_dir=(prepared["runtime_corpus"] or {}).get(
                            "corpus_dir"),
                        acquisition=prepared["runtime_corpus"],
                        out=out)
                except Exception as type0_error:  # noqa: BLE001
                    reason = getattr(type0_error, "reason_code",
                                     type(type0_error).__name__)
                    out("Refused (exit %d): Type 0 pre-open 결속 — %s (%s) "
                        "— PREPARED 0건, B210 open 0건, RF 0건"
                        % (EXIT_CONFIG, type0_error, reason))
                    return EXIT_CONFIG
                if not type0_opened["may_open"]:
                    # PREPARED만 남기고 장치는 열지 않는다. 그 run 하나가
                    # INCOMPLETE이며 다른 독립 run을 막지 않는다 (v1.12 §12.3).
                    out("Refused (exit %d): Type 0 안전 창 부족 — B210 open 0건 (%s)"
                        % (EXIT_CONFIG, type0_opened["window"]["reason"]))
                    return EXIT_CONFIG
            try:
                session, active_run_id, run_root, ready, spawn_monotonic = _bring_up(
                    context, paths, run_id=run_id,
                    session_factory=session_factory, diagnostics=diagnostics,
                    out=out, clock=clock, reporter=reporter, mirror=mirror,
                    tbb_plan=tbb_plan,
                    scenario_profile_id=scenario_profile_id,
                    type0_invocation=type0_invocation, prepared=prepared)
                attempts.append({"attempt": attempt_no, "run_id": active_run_id, "bringup": "READY",
                                 "mode": _readiness_mode(context),
                                 **({"seed_fallback_from": seed_fallback_from}
                                    if seed_fallback_from else {})})
                break
            except RunRefusal as exc:
                out("Refused (exit %d): %s" % (exc.code, exc))
                return exc.code
            except BringupInterrupted as stopped:
                # 재시도 없음. cleanup·잔존·B210 반환 결과를 evidence로 남긴다.
                summary = stopped.summary
                if summary["pass"]:
                    out("Closed — cleanup PASS, residual processes 0")
                else:
                    out("Closed with problems: "
                        + "; ".join(summary["problems"]))
                    for note in close_notes(summary):
                        out("  note: " + note)
                attempts.append({"attempt": attempt_no, "run_id": stopped.run_id,
                                 "bringup": "INTERRUPTED",
                                 "finalize": summary})
                if readiness_enabled:
                    readiness_block.update(
                        enabled=True, not_a_qualification=True, readiness_id=context["readiness_id"],
                        mode=_readiness_mode(context), status="CANCELLED",
                        termination=readiness_run.TERMINATION_USER_CANCELLED,
                        reasons=["interrupted during bring-up — no readiness is issued"])
                    out("[readiness] NOT PROMOTED — interrupted during bring-up")
                write_json_atomic(stopped.run_root / "summary.json", {
                    "artifact_type": "STAGE7_STANDALONE_RUN_SUMMARY_V1",
                    "run_id": stopped.run_id, "status": "FAIL",
                    "interactive": False, "interrupted": True,
                    "cancelled": True,
                    "interrupted_during": "bring-up",
                    "scenarios_passed": 0, "scenarios_run": 0,
                    "scenarios_planned": len(plan),
                    "workloads": [], "close": summary,
                    "attempts": attempts,
                    "readiness": readiness_block,
                    "diagnostics": build_child_env(
                        diagnostics=diagnostics).get("STAGE7_DIAG") == "1",
                    **authority_fields(reference, readiness_block=readiness_block),
                    "finished_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                                  time.gmtime()),
                })
                out("Evidence: %s   (summary: vdeter results %s)"
                    % (stopped.run_root, stopped.run_id))
                out("RESULT overall=FAIL scenarios=0/%d run-id=%s "
                    "evidence=%s (interrupted during bring-up)%s"
                    % (len(plan), stopped.run_id, stopped.run_root,
                       result_suffix(reference, readiness_block)))
                return EXIT_INTERRUPTED
            except BringupFailed as failed:
                if context.get("cfo_only"):
                    out("[cfo-only] the session ends after CFO by request and never reaches "
                        "READY — readiness is not promoted; the CFO verdict follows below")
                console_text = ""
                try:
                    console_text = Path(
                        failed.summary.get("console_log_path")
                        or "").read_text(encoding="utf-8", errors="replace")
                except (OSError, TypeError):
                    pass
                usb_now = usb_probe()
                classification = classify_bringup_failure(
                    console_text, failed.summary, usb_now,
                    context["declared_serials"])
                phase_marks = ((failed.summary.get("closed") or {}).get("phase_elapsed_s") or {})
                structured = readiness_classifier.classify_bringup(phase_marks, True, ready=False)
                seed_failed = (readiness_enabled and _readiness_mode(context) == "seed"
                               and _seed_revalidation_failed(failed.run_root))
                # 운영자 preset은 같은 invocation에서 cold를 열지 않는다 — 실패 증거를 남기고 끝낸다.
                # cold는 운영자가 새 run-id로 `--cold-calibration`을 시작할 때만 연다.
                seed_cold_fallback = seed_failed and not _operator_preset_selected(context)
                attempts.append({"attempt": attempt_no,
                                 "run_id": (failed.run_root.name
                                            if failed.run_root is not None else None),
                                 "mode": _readiness_mode(context),
                                 **({"seed_revalidation": "FAIL"} if seed_failed else {}),
                                 "bringup": "FAILED", "error": failed.error,
                                 "finalize": failed.summary,
                                 "classification": classification,
                                 "readiness_classification": structured})
                out("Bring-up failed: %s" % failed.error)
                for line in progress_module.bringup_failure_lines(
                        phase_label=failed.phase_label or "bring-up",
                        finalize_summary=failed.summary,
                        classification=classification,
                        console_text=console_text,
                        run_root=failed.run_root, attempt=attempt_no,
                        max_attempts=(attempt_no + 1 if seed_cold_fallback and not seed_fallback_used
                                      else attempt_no if readiness_enabled
                                      else MAX_BRINGUP_ATTEMPTS),
                        declared_serials=context["declared_serials"],
                        usb_observed=usb_now,
                        host_time_detail=(
                            progress_module.host_time_detail_from_evidence(
                                failed.run_root)
                            if failed.run_root is not None else None)):
                    out(line)
                if seed_failed and not seed_cold_fallback:
                    out("[readiness] operator preset revalidation FAILED in %s — workload 0; no "
                        "cold session is opened in this run (start a new `vdeter run "
                        "--cold-calibration` if a fresh search is wanted)" % failed.run_root.name)
                if seed_cold_fallback and not seed_fallback_used:
                    # 원칙은 그대로다 — readiness 경로는 bring-up을 재시도하지 않는다. 예외는
                    # 명세가 정한 한 가지뿐이다: profile seed가 APPLY_AND_REVERIFY를 통과하지 못하면
                    # (workload·TBB·Type 0·RF scenario 0건) 같은 invocation에서 cold calibration
                    # session을 **정확히 한 번** 새로 연다. seed 값은 고치지 않는다.
                    seed_fallback_used = True
                    seed_fallback_from = failed.run_root.name
                    _record_seed_attempt(context, paths, lock, failed=failed, run_id=run_id,
                                         phase_marks=phase_marks, structured=structured,
                                         attempts=attempts, plan=plan, boot_id=boot_id,
                                         diagnostics=diagnostics, out=out)
                    _switch_to_cold_fallback(context, failed.run_root)
                    out("[readiness] profile seed revalidation FAILED in %s — workload 0; "
                        "opening ONE cold calibration session (ADAPTIVE_SEARCH_AND_SEAL) now"
                        % seed_fallback_from)
                    run_id = (None if requested_run_id is None
                              else "%s-cold" % requested_run_id)
                    continue
                out("No retry: the readiness path never retries a bring-up; start a new "
                    "`vdeter run` after checking the hardware"
                    if readiness_enabled else
                    "No retry: " + "; ".join(classification["reasons"] or ["diagnostic run"]))
                if readiness_enabled and failed.run_root is not None:
                    close_class = readiness_classifier.classify_close(failed.summary, None)
                    outcome = readiness_run.decide_outcome(
                        readiness_enabled=True, prepared=False, probe_pass=False,
                        ready_issued=False, termination=readiness_run.TERMINATION_BRINGUP_FAILED,
                        user_results=[], close_class=close_class, topology_after_pass=None,
                        bringup_class=structured, active_same_binding=context["active_same_binding"])
                    outcome["_user_results"] = []
                    readiness_block = _finish_readiness(
                        context, paths, lock, run_root=failed.run_root, run_id=run_id or "-",
                        outcome=outcome, summary=failed.summary, topology_after=None, probe=None,
                        ready=None, admission=None, boot_id=boot_id, out=out,
                        cold_calibration=None, phase_marks=phase_marks)
                    write_json_atomic(failed.run_root / "summary.json", {
                        "artifact_type": "STAGE7_STANDALONE_RUN_SUMMARY_V1",
                        "run_id": failed.run_root.name, "status": "FAIL",
                        "interactive": False, "interrupted": False, "cancelled": False,
                        "bringup_failed": True,
                        "scenarios_passed": 0, "scenarios_run": 0, "scenarios_planned": len(plan),
                        "workloads": [], "close": failed.summary, "attempts": attempts,
                        "readiness": readiness_block,
                        "diagnostics": build_child_env(diagnostics=diagnostics).get("STAGE7_DIAG") == "1",
                        **authority_fields(reference, readiness_block=readiness_block),
                        **({"cfo_only": cfo_only_result(failed.run_root, failed.summary)}
                           if context.get("cfo_only") else {}),
                        "finished_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                    })
                if context.get("cfo_only"):
                    verdict = cfo_only_result(failed.run_root, failed.summary)
                    out("RESULT cfo_only=%s cfo=%s close_cleanup=%s scenarios=not-run "
                        "readiness=NOT_PROMOTED run-id=%s"
                        % (verdict["result"], verdict["cfo"], verdict["close_cleanup"],
                           failed.run_root.name if failed.run_root is not None else "-"))
                    return EXIT_PASS if verdict["result"] == "PASS" else EXIT_FAIL
                out("RESULT overall=FAIL scenarios=0/%d run-id=- evidence=%s%s"
                    % (len(plan), paths.runs_dir, result_suffix(reference, readiness_block)))
                return EXIT_FAIL
        if session is None:
            return EXIT_FAIL

        results = []
        exit_code = EXIT_PASS
        interrupted = False
        termination = readiness_run.TERMINATION_PLAN_COMPLETE
        repeat_stop_reason = None
        probe = None
        ready_issued = False
        admission = None
        cold_calibration = None
        deadline_monotonic = _absolute_deadline(ready, spawn_monotonic)

        def admission_fn():
            return readiness_run.workload_admission(deadline_monotonic - clock())

        # SESSION READY 이후: 저 I/O 경로. 진행바는 이미 닫혔고
        # (bring-up 끝), presentation mirror도 끊는다 — 시나리오 구간에는
        # service_events 폴링·실시간 추적·presentation 파일 갱신이 없다(R1).
        # workload trace·result·evidence 생성은 세션/coordinator 계약 그대로다.
        mirror.set_path(None)
        out = terminal_out
        try:
            if readiness_enabled:
                mode = _readiness_mode(context)
                if mode in ("cold", "seed"):
                    cold_calibration = _seal_calibration_candidate(context, run_root, ready, out)
                    if cold_calibration is None:
                        termination = readiness_run.TERMINATION_BRINGUP_FAILED
                        raise _ReadinessStop("%s calibration candidate not sealed in ready.json"
                                             % mode)
                admission = admission_fn()
                if not admission["admitted"]:
                    termination = readiness_run.TERMINATION_NOT_ADMITTED
                    out("[readiness] READY_FOR_WORKLOAD not issued: remaining absolute budget "
                        "%.0f s < reserve %d s — closing normally without workload"
                        % (admission["remaining_s"] or 0.0, admission["reserve_s"]))
                    raise _ReadinessStop("admission reserve")
                probe = _run_probe(session, out=out, clock=clock)
                if not probe["pass"]:
                    termination = readiness_run.TERMINATION_PROBE_FAILED
                    exit_code = EXIT_FAIL
                    raise _ReadinessStop("probe failed")
                admission = admission_fn()
                if not admission["admitted"]:
                    termination = readiness_run.TERMINATION_NOT_ADMITTED
                    out("[readiness] READY_FOR_WORKLOAD not issued after the probe: remaining "
                        "%.0f s < reserve %d s — closing normally"
                        % (admission["remaining_s"] or 0.0, admission["reserve_s"]))
                    raise _ReadinessStop("admission reserve")
                ready_issued = True
                out("[readiness] READY_FOR_WORKLOAD (process-local lease, this run only; "
                    "remaining absolute budget %.0f s, reserve %d s)"
                    % (admission["remaining_s"], admission["reserve_s"]))
            if rx_only:
                # 개발용 진단 RX-only: workload 제출 0. READY를 유계 시간 동안 유지한 뒤
                # 기존 close 경로로 닫는다(Ctrl+C는 아래 인터럽트 처리와 동일).
                hold = max(0.0, float(hold_after_ready_s or 0.0))
                out("  RX-only session — no workload will be submitted; holding "
                    "READY for %.0f s then closing" % hold)
                held = clock()
                while clock() - held < hold:
                    time.sleep(min(1.0, hold - (clock() - held)))
                    if session.coordinator_exited():
                        out("  coordinator exited during RX-only hold")
                        exit_code = EXIT_FAIL
                        rx_only_ok = False
                        break
            else:
                # `--repeat N`은 같은 계획 항목 하나를 N회 순차 제출한다. bring-up·
                # readiness probe·close는 이미 session당 한 번이므로 여기서
                # workload 수만 늘어난다 (§8.2).
                execution = list(plan)
                if repeat_count is not None and plan:
                    execution = [plan[0]] * repeat_count
                total_units = len(execution)
                for number, entry in enumerate(execution, 1):
                    scenario_id, case = entry[0], entry[1]
                    this_trial_id = None
                    if repeat_count is not None:
                        this_trial_id = scenario_repeat.trial_id(
                            active_run_id, number)
                        stop = _repeat_gate(
                            results, number, repeat_count,
                            deadline=deadline_monotonic, clock=clock,
                            out=out)
                        if stop is not None:
                            repeat_stop_reason = stop
                            termination = readiness_run.TERMINATION_WORKLOAD_STOP
                            break
                    if readiness_enabled and not _admit_or_stop(admission_fn, out):
                        termination = readiness_run.TERMINATION_ADMISSION_RESERVE
                        if repeat_count is not None:
                            repeat_stop_reason = \
                                scenario_repeat.STOP_BUDGET_INSUFFICIENT
                        break
                    result = _run_workload(session, scenario_id, case,
                                           out=out, clock=clock,
                                           index=number, total=total_units,
                                           trial_id=this_trial_id,
                                           trial_ordinal=number,
                                           trial_total=(repeat_count
                                                         if repeat_count
                                                         else 1),
                                           previous_trial_result=(
                                               results[-1] if results else None))
                    if this_trial_id is not None:
                        result["trial_id"] = this_trial_id
                        result["trial_ordinal"] = number
                        result["trial_total"] = repeat_count
                    results.append(result)
                    # R2: scenario 실패·quiescence 실패면 다음 workload 제출 0.
                    if result.get("status") != "PASS" or _stop_after_workload(result, out):
                        termination = readiness_run.TERMINATION_WORKLOAD_STOP
                        if repeat_count is not None:
                            repeat_stop_reason = \
                                scenario_repeat.STOP_TRIAL_FAILED
                        break
        except _ReadinessStop:
            pass
        except KeyboardInterrupt:
            interrupted = True
            termination = readiness_run.TERMINATION_USER_CANCELLED
            if repeat_count is not None and repeat_stop_reason is None:
                repeat_stop_reason = scenario_repeat.STOP_INTERRUPTED
            out("Interrupt — closing session (shutdown -> cleanup -> "
                "release B210s). Press Ctrl+C again to force.")
        except LocalSessionError as exc:
            out("Session error: %s" % exc)
            exit_code = EXIT_FAIL
            termination = readiness_run.TERMINATION_SESSION_ERROR
        finally:
            out("Closing session (endpoint STOP, releasing B210s)...")
            summary = _close_with_interrupt_guard(session, out)
            # --- Type 0: **세 장치 close 확인 뒤** run-local TERMINAL --------
            # close가 확인되지 않으면 terminal을 꾸며 쓰지 않는다 — 다음 실행이
            # unmatched intent 복구 경로로만 종결한다 (§12.3).
            repeat_summary_body = None
            if repeat_count is not None:
                repeat_summary_body = _emit_repeat_summary(
                    scenario_id=scenario, run_id=active_run_id,
                    run_root=run_root, repeat_count=repeat_count,
                    results=results, stop_reason=repeat_stop_reason,
                    close_pass=bool(summary.get("pass")), out=out)
            if type0_opened is not None:
                _type0_finalize_run(
                    type0_opened, summary=summary, run_root=run_root,
                    out=out,
                    repeat_reference=(
                        _type0_repeat_reference(run_root, repeat_summary_body)
                        if repeat_summary_body else None))
                type0_opened = None
            if summary["pass"]:
                out("Closed — cleanup PASS, residual processes 0")
            else:
                out("Closed with problems: " + "; ".join(summary["problems"]))
                for note in close_notes(summary):
                    out("  note: " + note)
                exit_code = EXIT_FAIL
            # powered-hub profile: after the B210s are released,
            # re-observe sysfs — all three must be back below the approved hub
            # at 5000M. Recorded in the summary; a failure is FAIL (no retry).
            topology_after = None
            if hardware_profiles.is_pi_powered_hub(context["hardware"]):
                topology_after = _topology_after_close(context["hardware"],
                                                       topology_probe)
                out(topology_after_line(topology_after))
                if not topology_after["pass"]:
                    exit_code = EXIT_FAIL
            passed = sum(1 for r in results if r.get("status") == "PASS")
            planned = len(plan)
            # repeat는 계획 항목 하나를 N회 돈다 — `len(plan)`(=1)로 세면 N회
            # 전부 PASS여도 FAIL이 된다 (§9). 요청 수 전부 실행·전부 PASS·정상
            # 종료일 때만 PASS다.
            repeat_ok = (repeat_count is None
                         or (len(results) == repeat_count
                             and passed == repeat_count
                             and repeat_stop_reason in
                             (None, scenario_repeat.STOP_COMPLETED)))
            if repeat_count is not None:
                planned = repeat_count
                overall = "PASS" if summary["pass"] and repeat_ok else "FAIL"
            else:
                # RX-only(진단, workload 0)는 bring-up·READY 유지·close·cleanup PASS만으로
                # PASS다. 정상 run은 workload_plan을 쓰지 않으므로 종전 판정식 그대로다.
                overall = ("PASS" if summary["pass"] and (results or rx_only_ok)
                           and passed == len(plan) else "FAIL")
            if topology_after is not None and not topology_after["pass"]:
                overall = "FAIL"
            cancelled = False
            phase_marks = ((summary.get("closed") or {}).get("phase_elapsed_s")
                           or (ready or {}).get("phase_elapsed_s") or {})
            if readiness_enabled:
                close_class = readiness_classifier.classify_close(summary, topology_after)
                bringup_class = readiness_classifier.classify_bringup(phase_marks, False, ready=True)
                outcome = readiness_run.decide_outcome(
                    readiness_enabled=True, prepared=True,
                    probe_pass=bool(probe and probe["pass"]), ready_issued=ready_issued,
                    termination=termination, user_results=results,
                    close_class=close_class,
                    topology_after_pass=None if topology_after is None else topology_after["pass"],
                    bringup_class=bringup_class,
                    active_same_binding=context["active_same_binding"])
                outcome["_user_results"] = results
                if not repeat_ok:
                    # readiness 판정은 그대로 두고 run 판정만 정직하게 FAIL로
                    # 남긴다 — 요청한 trial을 다 돌지 못했다.
                    outcome["promote"] = False
                    outcome["reasons"].append(
                        "repeat trials incomplete (%s/%s PASS, stop=%s)"
                        % (passed, repeat_count, repeat_stop_reason))
                overall = outcome["summary_status"]
                if not repeat_ok:
                    overall = "FAIL"
                cancelled = outcome["cancelled"]
                readiness_block = _finish_readiness(
                    context, paths, lock, run_root=run_root, run_id=active_run_id,
                    outcome=outcome, summary=summary, topology_after=topology_after,
                    probe=probe, ready=ready, admission=admission, boot_id=boot_id, out=out,
                    cold_calibration=cold_calibration, phase_marks=phase_marks)
                if overall == "PASS":
                    exit_code = exit_code or EXIT_PASS
                elif overall == "USER_CANCELLED":
                    exit_code = EXIT_INTERRUPTED
                else:
                    exit_code = exit_code or EXIT_FAIL
            else:
                if overall != "PASS":
                    exit_code = exit_code or EXIT_FAIL
                if interrupted:
                    exit_code = EXIT_INTERRUPTED
            run_summary = {
                "artifact_type": "STAGE7_STANDALONE_RUN_SUMMARY_V1",
                "run_id": active_run_id, "status": overall,
                "interactive": False, "interrupted": interrupted,
                "cancelled": cancelled, "termination": termination,
                "scenarios_passed": passed, "scenarios_run": len(results),
                "scenarios_planned": planned,
                "workloads": results, "close": summary,
                "usb_topology_after_close": topology_after,
                "attempts": attempts,
                "readiness": readiness_block,
                "readiness_probe": None if probe is None else probe["result"],
                "diagnostics": build_child_env(
                    diagnostics=diagnostics).get("STAGE7_DIAG") == "1",
                **authority_fields(reference, readiness_block=readiness_block),
                "finished_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                              time.gmtime()),
            }
            write_json_atomic(run_root / "summary.json", run_summary)
            out("Evidence: %s   (summary: vdeter results %s)"
                % (run_root, active_run_id))
            out("RESULT overall=%s scenarios=%d/%d run-id=%s evidence=%s%s"
                % (overall, passed, len(plan), active_run_id, run_root,
                   result_suffix(reference, readiness_block)))
            if json_summary:
                out(json.dumps(run_summary, ensure_ascii=True, indent=1,
                               default=str))
        return exit_code
    finally:
        reporter.close()
        lock.release()


class _ReadinessStop(Exception):
    """READY 이후 workload 없이 정상 close로 가는 내부 신호 (probe 실패·admission 부족)."""


def _operator_preset_selected(context: dict) -> bool:
    """이 run의 seed phase 선언값이 운영자 RX gain preset(OPERATOR_PRESET)인가 (host profile seed가 아닌)."""
    calibration = (context.get("calibration") or {}).get("calibration") or {}
    return calibration.get("gain_source_policy") == rf_profiles.OPERATOR_RX_GAIN_PRESET_POLICY


def _seed_revalidation_failed(run_root) -> bool:
    """seed session의 실패가 **seed 재검증 FAIL**인가 — coordinator가 남긴 결과 기록만 본다.

    그 밖의 bring-up 실패(host fit·CFO·RF-time·service 등)는 False다 — cold fallback을 열지 않는다."""
    if run_root is None:
        return False
    try:
        record = json.loads((Path(run_root) / SEED_REVALIDATION_RESULT_RELPATH)
                            .read_bytes().decode("utf-8"))
    except (OSError, ValueError):
        return False
    return (isinstance(record, dict)
            and record.get("artifact_type") == SEED_REVALIDATION_RESULT_TYPE
            and record.get("outcome") == "FAIL"
            and record.get("run_id") == Path(run_root).name)


def _record_seed_attempt(context: dict, paths: StatePaths, lock, *, failed, run_id, phase_marks,
                         structured, attempts, plan, boot_id, diagnostics, out) -> None:
    """seed 재검증 FAIL session을 그 run root에 마감한다 (readiness 미발급·evidence 보존)."""
    close_class = readiness_classifier.classify_close(failed.summary, None)
    outcome = readiness_run.decide_outcome(
        readiness_enabled=True, prepared=False, probe_pass=False,
        ready_issued=False, termination=readiness_run.TERMINATION_BRINGUP_FAILED,
        user_results=[], close_class=close_class, topology_after_pass=None,
        bringup_class=structured, active_same_binding=context["active_same_binding"])
    outcome["_user_results"] = []
    block = _finish_readiness(
        context, paths, lock, run_root=failed.run_root, run_id=run_id or "-",
        outcome=outcome, summary=failed.summary, topology_after=None, probe=None,
        ready=None, admission=None, boot_id=boot_id, out=out,
        cold_calibration=None, phase_marks=phase_marks)
    write_json_atomic(failed.run_root / "summary.json", {
        "artifact_type": "STAGE7_STANDALONE_RUN_SUMMARY_V1",
        "run_id": failed.run_root.name, "status": "FAIL",
        "interactive": False, "interrupted": False, "cancelled": False,
        "bringup_failed": True, "seed_revalidation_failed": True,
        "seed_cold_fallback": "STARTED",
        "scenarios_passed": 0, "scenarios_run": 0, "scenarios_planned": len(plan),
        "workloads": [], "close": failed.summary, "attempts": list(attempts),
        "readiness": block,
        "diagnostics": build_child_env(diagnostics=diagnostics).get("STAGE7_DIAG") == "1",
        **authority_fields(context["reference"], readiness_block=block),
        "finished_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    })


def _switch_to_cold_fallback(context: dict, seed_run_root) -> None:
    """seed 재검증 FAIL 뒤 이 invocation의 calibration을 cold로 바꾼다 (같은 readiness_id)."""
    context["calibration"] = {
        "mode": "cold", "authority": None,
        "reason": ("host profile seed failed APPLY_AND_REVERIFY in %s — one cold calibration "
                   "(ADAPTIVE_SEARCH_AND_SEAL) in this invocation" % Path(seed_run_root).name),
        "calibration": None, "seed_fallback_from": Path(seed_run_root).name}
    context["binding"]["calibration"] = readiness_run.cold_calibration_placeholder(
        context["readiness_id"])
    context["applicability"] = readiness.evaluate_applicability(
        context["readiness_snapshot"], context["binding"])
    context["active_same_binding"] = False


def _seal_calibration_candidate(context: dict, run_root: Path, ready: dict, out) -> dict | None:
    """cold/seed path: coordinator가 ready.json에 실은 calibration candidate를 검증하고 binding을 채운다.

    ready.json의 `calibration`(artifact/input SHA·공통 gain)과 run evidence 파일의 실측 SHA가 같아야
    한다. 하나라도 다르면 None — workload 없이 close한다(§5.1.1 6단계 CALIBRATION_CANDIDATE_DURABLE).
    seed path는 추가로 candidate가 seed 재검증 artifact(측정이 아닌 PROFILE_SEED 출처)이고 이 run이
    적용한 seed 문서·gain과 같은지 본다."""
    mode = context["calibration"]["mode"]
    preset = mode == "seed" and _operator_preset_selected(context)
    label = ("operator preset revalidation" if preset
             else "seed revalidation" if mode == "seed" else "cold calibration")
    expected_policy = (rf_profiles.OPERATOR_RX_GAIN_PRESET_POLICY if preset else "PROFILE_SEED")
    expected_artifact_type = (PRESET_REVALIDATED_ARTIFACT_TYPE if preset
                              else SEED_REVALIDATED_ARTIFACT_TYPE)
    calibration = (ready or {}).get("calibration") or {}
    artifact_path = run_root / "evidence" / "gain_artifact.json"
    input_path = run_root / "evidence" / "gain_artifact_input.json"
    problems = []
    try:
        artifact_bytes = artifact_path.read_bytes()
        input_bytes = input_path.read_bytes()
    except OSError as exc:
        out("[readiness] %s candidate missing in run evidence: %s" % (label, exc))
        return None
    artifact_sha = readiness.sha256_hex(artifact_bytes)
    input_sha = readiness.sha256_hex(input_bytes)
    if calibration.get("artifact_sha256") != artifact_sha:
        problems.append("gain_artifact.json sha differs from ready.json")
    if calibration.get("artifact_input_sha256") != input_sha:
        problems.append("gain_artifact_input.json sha differs from ready.json")
    try:
        gain_input = json.loads(input_bytes.decode("utf-8"))
        common = {k: int(v) for k, v in gain_input["endpoint_common_rx_gain_db"].items()}
        if gain_input.get("source_gain_artifact_sha256") != artifact_sha:
            problems.append("gain_artifact_input.json does not reference gain_artifact.json")
    except (ValueError, KeyError, TypeError) as exc:
        problems.append("gain_artifact_input.json unreadable: %s" % exc)
        common = {}
    if set(common) != {"MASS-A", "MASS-B", "ROC"}:
        problems.append("endpoint common gain incomplete: %s" % sorted(common))
    if calibration.get("quiescent") is not True:
        problems.append("coordinator did not confirm CALIBRATION_TO_SERVICE_QUIESCENT")
    seed = context["calibration"]["calibration"] if mode == "seed" else None
    if mode == "seed":
        try:
            artifact = json.loads(artifact_bytes.decode("utf-8"))
        except ValueError as exc:
            artifact = {}
            problems.append("gain_artifact.json unreadable: %s" % exc)
        if artifact.get("artifact_type") != expected_artifact_type:
            problems.append("candidate is not a %s artifact" % label)
        if artifact.get("gain_source_policy") != expected_policy \
                or calibration.get("gain_source_policy") != expected_policy:
            problems.append("candidate does not declare the %s source" % expected_policy)
        if artifact.get("measurement") != "APPLY_AND_REVERIFY" \
                or calibration.get("calibration_mode") != "APPLY_AND_REVERIFY":
            problems.append("candidate was not produced by APPLY_AND_REVERIFY")
        if artifact.get("seed_document_sha256") != seed.get("seed_document_sha256") \
                or calibration.get("seed_document_sha256") != seed.get("seed_document_sha256"):
            problems.append("candidate seed document differs from the seed this run applied")
        if common != seed.get("endpoint_common_rx_gain_db"):
            problems.append("revalidated gain %s differs from the applied seed %s"
                            % (common, seed.get("endpoint_common_rx_gain_db")))
    if problems:
        out("[readiness] %s candidate rejected: %s" % (label, "; ".join(problems)))
        return None
    if mode == "seed":
        sealed = {
            "source": ("readiness_preset_revalidation:%s" if preset
                       else "readiness_seed_revalidation:%s") % context["readiness_id"],
            "gain_source_policy": expected_policy,
            "seed_document_sha256": seed["seed_document_sha256"],
            "artifact_sha256": artifact_sha, "artifact_input_sha256": input_sha,
            "endpoint_common_rx_gain_db": common,
            "calibration_policy_id": (readiness_run.OPERATOR_PRESET_REVALIDATION_POLICY_ID if preset
                                      else readiness_run.SEED_REVALIDATION_POLICY_ID),
        }
    else:
        sealed = {
            "source": "readiness_calibration:%s" % context["readiness_id"],
            "artifact_sha256": artifact_sha, "artifact_input_sha256": input_sha,
            "endpoint_common_rx_gain_db": common,
            "calibration_policy_id": readiness_run.CALIBRATION_POLICY_ID,
        }
    context["binding"]["calibration"] = sealed
    context["calibration"]["calibration"] = sealed
    # cold binding이 확정됐으니 applicability를 다시 계산한다 (active와 같은 binding일 수 있다).
    context["applicability"] = readiness.evaluate_applicability(
        context["readiness_snapshot"], context["binding"])
    active = context["readiness_snapshot"].get("active") or {}
    active_digest = ((active.get("record") or {}).get("readiness_digest_sha256")
                     if active.get("valid") else None)
    context["active_same_binding"] = bool(
        active_digest and active_digest == readiness.readiness_digest(context["binding"]))
    out("[readiness] %s candidate sealed: artifact %s… common gain %s "
        "(inactive until this run's readiness release is promoted)"
        % (label, artifact_sha[:12], common))
    return {
        **sealed,
        "gain_plan_sha256": calibration.get("gain_plan_sha256"),
        "cfo_plan_sha256": calibration.get("cfo_plan_sha256"),
        "host_time_attempts": calibration.get("host_time_attempts"),
        "phase_elapsed_s": calibration.get("phase_elapsed_s"),
        "not_yet_applicable": True,
    }
