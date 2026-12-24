"""공격 scenario runtime corpus — run 시작 시 A/B를 새로 만들고 검증한다.

**scenario family에 의존하지 않는다.** 이 module이 아는 것은 A/B corpus의 생성·검증·
확정과 그 예산뿐이고, scenario ID·variant·판정은 호출자가 소유한다. family 전용 값이
필요한 곳은 호출자가 명시로 넘긴다(숨은 전역·환경변수 없음).

체크인된 corpus 하나를 UTC 날짜별로 재사용하면 날짜가 넘어갈 때 다음 UTC 자정까지
기다려야 한다. 그 정책을 쓰지 않는다 — 실행 시작 시점에 그 실행에 필요한 만큼만
유효한 corpus를 만들어 쓴다.

- standalone `vdeter run <공격 scenario>` : run root 아래 새로 만든다
- formal runner                          : bundle root 아래 **한 번**만 만들고
                                           묶음의 run들이 read-only로 공유한다

날짜 결속이 없으므로 UTC 자정 대기도, same-UTC-day 판정도, 고정 12시간 gate도 없다.
대신 validity가 그 실행의 **결정적 최악 예산 + cleanup 여유**를 덮는지로 판단한다.

예산은 production의 기존 bounded timeout에서만 온다 (평균·추측 금지):

    SESSION_ABSOLUTE_DEADLINE_S  14400 s  apps/standalone/readiness_run.py
    CLOSE_TIMEOUT_S                600 s  동
    CHILD_TERM_S                    30 s  동
    CHILD_KILL_S                    10 s  동
    SAFETY_MARGIN_S                 60 s  동
    ABSOLUTE_RATE_LIMIT_PPM         25    vdeter.b210_system.time_bridge

새 daemon·thread·queue·polling·DB·corpus registry·cache를 만들지 않는다. production
경로(`vdeter run`·Type 0 controller·formal runner·verifier)가 이 module을 직접
import한다. 서명·조립은 `apps/standalone/corpus_builder.py`가 하며 개인키는 그 안에서만
열린다. 명령행 entry point는 얇은 CLI `VDETER/tools/runtime_corpus.py`다.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import shutil
import tempfile

from apps.standalone.readiness_run import (
    CHILD_KILL_S,
    CHILD_TERM_S,
    CLOSE_TIMEOUT_S,
    SAFETY_MARGIN_S,
    SESSION_ABSOLUTE_DEADLINE_S,
)
from vdeter.b210_system import identity_binding
from vdeter.b210_system.scenarios import tbb_replay_profile as corpus_profile
from vdeter.b210_system.time_bridge import ABSOLUTE_RATE_LIMIT_PPM

#: 한 `vdeter run`의 결정적 최악시간. coordinator `MASS-ROC-SESSION` PhaseGuard의
#: 절대 deadline과 같은 값이며 CLI가 `min(보고, spawn+deadline)`으로 다시 조인다.
RUN_HARD_TIMEOUT_S = int(SESSION_ABSOLUTE_DEADLINE_S)
#: 그 run의 cleanup·device close 최악시간.
RUN_CLEANUP_TIMEOUT_S = int(CLOSE_TIMEOUT_S + CHILD_TERM_S + CHILD_KILL_S)
#: run 하나에 붙는 안전 여유.
RUN_SAFETY_MARGIN_S = int(SAFETY_MARGIN_S)
#: formal 묶음 전체에 한 번 붙는 명시 runner 여유.
FORMAL_RUNNER_MARGIN_S = int(SAFETY_MARGIN_S)
#: corpus 확정부터 첫 B210 open까지의 준비 구간(독립 검증·resolved config 생성·
#: config-set digest·PREPARED fsync) 여유. production `SAFETY_MARGIN_S`를 그대로
#: 재사용한다 — 이 구간에는 별도 bounded timeout이 없다. validity에만 더하고 open
#: 직전 재검사에는 넣지 않는다(그때는 이미 소비된 구간이다).
PREOPEN_MARGIN_S = int(SAFETY_MARGIN_S)

#: 확정 전 staging 디렉터리 접두. 확정은 `os.replace`이므로 이 이름은 어떤 산출물에도
#: 남지 않는다 — 실패 시 정리 대상을 찾는 접두일 뿐이다.
STAGING_PREFIX = ".runtime-corpus-"

SECONDS_PER_MINUTE = 60


class RuntimeCorpusError(RuntimeError):
    """runtime corpus 생성·검증 실패. 항상 B210 open 전에 발생한다."""

    def __init__(self, reason_code: str, message: str, **detail) -> None:
        super().__init__(message)
        self.reason_code = reason_code
        self.detail = dict(detail)


def clock_slack_seconds(budget_seconds: int) -> int:
    """기존 규범 rate 상한(25 ppm)만큼의 clock 불확도. 올림한다."""

    return int(math.ceil(budget_seconds * float(ABSOLUTE_RATE_LIMIT_PPM) / 1e6))


def budget_seconds(runs: int = 1) -> dict:
    """`runs`개 run을 끝까지 수행하는 결정적 최악 예산.

    standalone은 `runs=1`, formal 묶음은 `runs=6`이다. formal은 묶음 단위 runner
    여유를 한 번 더 더한다.
    """

    runs = int(runs)
    if runs < 1:
        raise RuntimeCorpusError("RUNTIME_BUDGET_INVALID",
                                 "run 수는 1 이상이어야 한다", runs=runs)
    hard = runs * RUN_HARD_TIMEOUT_S
    cleanup = runs * RUN_CLEANUP_TIMEOUT_S
    margin = runs * RUN_SAFETY_MARGIN_S
    runner = FORMAL_RUNNER_MARGIN_S if runs > 1 else 0
    total = hard + cleanup + margin + runner
    slack = clock_slack_seconds(total)
    execution_required = total + slack
    return {
        "runs": runs,
        "run_hard_timeout_s": RUN_HARD_TIMEOUT_S,
        "run_cleanup_timeout_s": RUN_CLEANUP_TIMEOUT_S,
        "run_safety_margin_s": RUN_SAFETY_MARGIN_S,
        "formal_runner_margin_s": runner,
        "hard_total_s": hard,
        "cleanup_total_s": cleanup,
        "margin_total_s": margin,
        "clock_slack_s": slack,
        "preopen_margin_s": PREOPEN_MARGIN_S,
        # 첫 B210 open 시점에 **남아 있어야 하는** 값.
        "required_seconds": execution_required,
        # corpus를 만들 때 덮어야 하는 값 (준비 구간 포함).
        "validity_required_seconds": execution_required + PREOPEN_MARGIN_S,
    }


def required_validity_minutes(runs: int = 1) -> int:
    """validity field 단위(분)에 맞춰 올린 요구 유효기간."""

    required = budget_seconds(runs)["validity_required_seconds"]
    return int(math.ceil(required / SECONDS_PER_MINUTE))


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def verify_runtime_corpus(corpus_dir, *, runs: int,
                          now_utc_seconds: float,
                          expected_fingerprint: str,
                          expected_certificate_sha256: str,
                          expect_manifest_sha256: str | None = None,
                          selection_policy: str = corpus_profile.SELECTION_POLICY
                          ) -> dict:
    """생성된 corpus를 **독립 재계산**으로 검증한다. 생성기 보고를 믿지 않는다.

    - manifest 계약과 fragment 8개의 digest·길이·Link ID·sequence digest
    - manifest의 signer fingerprint·certificate SHA-256이 **현재 root identity**의 값과
      exact-equal (호출자가 그 root identity에서 읽어 넘긴다 — 고정 승인값 없음)
    - corpus에 보존된 공개 signer certificate가 그 값과 같고, 그 인증서로 fragment 서명이
      검증된다 (다른 root의 corpus는 여기서 닫힌다)
    - A/B 모두 지금 유효하고, 남은 유효기간이 잔여 최악 예산 이상
    """

    corpus_dir = str(corpus_dir)
    manifest_path = os.path.join(corpus_dir, "manifest.json")
    try:
        with open(manifest_path, "rb") as handle:
            raw = handle.read()
    except OSError as error:
        raise RuntimeCorpusError(
            "RUNTIME_CORPUS_MANIFEST_MISSING",
            "runtime corpus manifest를 읽을 수 없다",
            manifest_path=manifest_path) from error
    manifest_sha256 = _sha256(raw)
    if expect_manifest_sha256 is not None and manifest_sha256 != expect_manifest_sha256:
        raise RuntimeCorpusError(
            "RUNTIME_CORPUS_MANIFEST_MISMATCH",
            "runtime corpus manifest digest가 기대값과 다르다",
            declared=str(expect_manifest_sha256), observed=manifest_sha256)
    try:
        manifest = corpus_profile.validate_corpus_manifest(
            json.loads(raw.decode("utf-8")), selection_policy=selection_policy)
    except Exception as error:  # noqa: BLE001 - 구조화해 올린다
        raise RuntimeCorpusError(
            "RUNTIME_CORPUS_MANIFEST_INVALID",
            "runtime corpus manifest 계약 위반",
            error="%s: %s" % (type(error).__name__, error)) from error

    signer = manifest.get("provisioned_fingerprint")
    if not expected_fingerprint or signer != expected_fingerprint:
        raise RuntimeCorpusError(
            "RUNTIME_CORPUS_SIGNER_MISMATCH",
            "runtime corpus의 signer fingerprint가 현재 root identity와 다르다",
            declared=str(signer), expected=str(expected_fingerprint))
    certificate = manifest.get("signer_certificate_sha256")
    if not expected_certificate_sha256 or certificate != expected_certificate_sha256:
        raise RuntimeCorpusError(
            "RUNTIME_CORPUS_SIGNER_MISMATCH",
            "runtime corpus의 signer certificate digest가 현재 root identity와 다르다",
            declared=str(certificate), expected=str(expected_certificate_sha256))
    certificate_path = os.path.join(corpus_dir, identity_binding.SIGNER_CERTIFICATE_BASENAME)
    try:
        with open(certificate_path, "rb") as handle:
            certificate_pem = handle.read()
    except OSError as error:
        raise RuntimeCorpusError(
            "RUNTIME_CORPUS_SIGNER_CERTIFICATE_MISSING",
            "runtime corpus에 공개 signer certificate가 없다",
            path=certificate_path) from error
    try:
        public = identity_binding.certificate_public_binding(certificate_pem)
    except identity_binding.IdentityBindingError as error:
        raise RuntimeCorpusError(
            "RUNTIME_CORPUS_SIGNER_CERTIFICATE_INVALID", str(error)) from error
    if public != {"fingerprint": signer, "certificate_sha256": certificate}:
        raise RuntimeCorpusError(
            "RUNTIME_CORPUS_SIGNER_CERTIFICATE_MISMATCH",
            "보존된 signer certificate가 manifest 선언과 다르다",
            certificate=public, declared={"fingerprint": signer,
                                          "certificate_sha256": certificate})

    # fragment 8개와 sequence digest — production helper가 전부 확인한다.
    for corpus_id in corpus_profile.CORPUS_IDS:
        try:
            corpus_profile.load_corpus_sequence(
                corpus_dir, manifest, corpus_id, corpus_dir_relpath="")
        except Exception as error:  # noqa: BLE001
            raise RuntimeCorpusError(
                "RUNTIME_CORPUS_FRAGMENT_INVALID",
                "runtime corpus fragment·sequence 재검산 실패",
                corpus_id=corpus_id,
                error="%s: %s" % (type(error).__name__, error)) from error

    # 서명 — 보존된 공개 인증서만으로 production parser·ECDSA 재검증.
    from apps.standalone import corpus_builder as builder

    try:
        builder.verify_corpus_signatures(corpus_dir, manifest, certificate_pem)
    except Exception as error:  # noqa: BLE001
        raise RuntimeCorpusError(
            "RUNTIME_CORPUS_SIGNATURE_INVALID",
            "runtime corpus fragment 서명이 보존된 signer certificate로 검증되지 않는다",
            error="%s: %s" % (type(error).__name__, error)) from error

    valid_from = max(entry["valid_from_utc_seconds"]
                     for entry in manifest["corpora"])
    valid_until = min(entry["valid_until_utc_seconds"]
                      for entry in manifest["corpora"])
    now = float(now_utc_seconds)
    if now < valid_from:
        raise RuntimeCorpusError(
            "RUNTIME_CORPUS_NOT_YET_VALID",
            "runtime corpus가 아직 유효하지 않다",
            now=now, valid_from=valid_from)
    if now >= valid_until:
        raise RuntimeCorpusError(
            "RUNTIME_CORPUS_EXPIRED",
            "runtime corpus 유효기간이 지났다",
            now=now, valid_until=valid_until)
    budget = budget_seconds(runs)
    required = budget["required_seconds"]
    remaining = valid_until - now
    if remaining < required:
        raise RuntimeCorpusError(
            "RUNTIME_CORPUS_WINDOW_INSUFFICIENT",
            "남은 corpus 유효기간이 잔여 최악 예산보다 짧다",
            remaining_seconds=remaining, required_seconds=required,
            runs=runs, shortfall_seconds=required - remaining)
    return {
        # gate와 artifact가 **같은 객체**를 쓴다. artifact 작성 시 재계산하지 않는다.
        "budget": budget,
        "corpus_dir": corpus_dir,
        "manifest_sha256": manifest_sha256,
        "provisioned_fingerprint": signer,
        "signer_certificate_sha256": certificate,
        "signer_certificate_file": identity_binding.SIGNER_CERTIFICATE_BASENAME,
        "generated_utc": manifest.get("generated_utc"),
        "safe_until_utc_seconds": valid_until,
        "valid_from_utc_seconds": valid_from,
        "remaining_seconds": remaining,
        "required_seconds": required,
        "runs": int(runs),
        "allowlist": [
            dict(row) for row in corpus_profile.allowlist_entries(manifest)],
    }


def generate_runtime_corpus(*, output_dir, runs: int,
                            summary_artifact_type: str,
                            identity_root,
                            expected_identity: dict,
                            now_utc_seconds=None,
                            selection_policy: str = corpus_profile.SELECTION_POLICY
                            ) -> dict:
    """staging에서 생성·검증하고 **atomic rename**으로 확정한다.

    `identity_root`는 현재 deployment root의 identity 디렉터리이고 `expected_identity`는 그
    root identity를 검증해 얻은 공개 값(fingerprint·certificate_sha256·trust_store_sha256)이다.
    corpus는 그 identity로 서명되며, 공개 signer certificate를 corpus 안에 함께 남긴다.

    실패하면 staging만 지우고 `output_dir`은 만들지 않는다 — 호출자 쪽에서
    `PREPARED`도 B210 open도 0건이다. 확정 뒤에는 read-only로 다룬다.

    `summary_artifact_type`은 호출자가 명시한다. 생성 기록(`generation-summary.json`)의
    `artifact_type`은 scenario family의 evidence 어휘에 속하므로 이 module이 정하지
    않는다 — family 이름을 여기 박으면 공통 구현이 다시 한 family에 묶인다.

    `selection_policy`도 호출자가 실행 프로필 행에서 넘긴다. 생성과 확정 전 재검증이
    같은 값을 쓴다 (공통 명세 5.2). 기본값은 기존 `received_at`이다.
    """

    import time as _time

    from apps.standalone import corpus_builder as builder

    output_dir = str(output_dir)
    if os.path.exists(output_dir):
        raise RuntimeCorpusError(
            "RUNTIME_CORPUS_ALREADY_PRESENT",
            "runtime corpus 경로가 이미 있다 — 재생성·교체하지 않는다",
            output_dir=output_dir)
    minutes = required_validity_minutes(runs)
    parent = os.path.dirname(os.path.abspath(output_dir))
    os.makedirs(parent, exist_ok=True)
    staging = tempfile.mkdtemp(prefix=STAGING_PREFIX, dir=parent)
    try:
        resolved_identity = builder.resolve_identity_root(identity_root)
        preflight = builder.preflight_signer(
            resolved_identity,
            expect_certificate_sha256=expected_identity["certificate_sha256"],
            expect_trust_sha256=expected_identity["trust_store_sha256"],
            expect_fingerprint=expected_identity["fingerprint"])
        built = builder.build_corpus(preflight, output_dir=staging,
                                     runtime_validity_minutes=minutes,
                                     selection_policy=selection_policy)
        builder.write_corpus(built)
        # 공개 signer certificate — offline verifier가 live root 없이 서명을 검증한다.
        from cryptography import x509
        from cryptography.hazmat.primitives import serialization

        certificate_pem = x509.load_der_x509_certificate(
            preflight["_certificate_der"]).public_bytes(serialization.Encoding.PEM)
        with open(os.path.join(staging, identity_binding.SIGNER_CERTIFICATE_BASENAME),
                  "wb") as handle:
            handle.write(certificate_pem)
        # 확정 전에 staging 그대로 독립 재검산한다.
        #
        # `now`는 **생성이 끝난 뒤** 읽는다. generator는 자기 `t_prep`을 스스로
        # 읽고 B.valid_from = t_prep로 잡으므로, 생성 **전** 시각으로 검증하면
        # 그 사이에 초 경계를 넘긴 경우 `RUNTIME_CORPUS_NOT_YET_VALID`가 난다
        # (Pi 실측: now 455.93 vs valid_from 456).
        now = _time.time() if now_utc_seconds is None else float(now_utc_seconds)
        verified = verify_runtime_corpus(
            staging, runs=runs, now_utc_seconds=now,
            expected_fingerprint=expected_identity["fingerprint"],
            expected_certificate_sha256=expected_identity["certificate_sha256"],
            selection_policy=selection_policy)
        # 생성 기록도 staging 안에서 끝낸다. 기록은 확정 뒤 경로를 싣는다.
        verified["corpus_dir"] = output_dir
        verified["validity_minutes"] = minutes
        verified["budget"] = budget_seconds(runs)
        summary_path = os.path.join(staging, "generation-summary.json")
        with open(summary_path, "w", encoding="utf-8", newline="\n") as handle:
            json.dump({"artifact_type": summary_artifact_type,
                       **{k: v for k, v in verified.items() if k != "allowlist"},
                       "allowlist": verified["allowlist"]},
                      handle, ensure_ascii=True, sort_keys=True, indent=1)
        # 확정은 마지막 한 번이다. 이 뒤로 `output_dir`에는 아무것도 쓰지 않는다.
        os.replace(staging, output_dir)
    except RuntimeCorpusError:
        shutil.rmtree(staging, ignore_errors=True)
        raise
    except Exception as error:  # noqa: BLE001 - 구조화해 올린다
        shutil.rmtree(staging, ignore_errors=True)
        raise RuntimeCorpusError(
            "RUNTIME_CORPUS_GENERATION_FAILED",
            "runtime corpus 생성에 실패했다",
            error="%s: %s" % (type(error).__name__, error)) from error
    return verified
