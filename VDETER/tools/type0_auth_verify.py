"""`SC-VDE-TYPE0-AUTH` run의 raw artifact를 독립 재검증하는 offline verifier.

run tree에 보존된 것만 읽는다 — run detail·verdict, endpoint event JSONL, exact TX/RX 54B
artifact, runtime corpus manifest와 그 안의 공개 signer certificate. live deployment root·
mutable identity 파일·endpoint 상태를 읽지 않으며 Pi 접속도 필요 없다.

재검증 순서는 runtime과 같다: `Packet parse → canonical Type 0 encode → signing input 재구성
→ 서명 검증 → freshness`. RAW_FIRST가 아니다. 개인키·전체 인증서 DER·분리 서명 원문을 쓰지
않는다 — wire Packet 안의 서명과 corpus의 공개 certificate만 쓴다.

사용: `python type0_auth_verify.py --run-root <run dir> [--json]`
종료 코드: 0 = 모든 조건 확인, 1 = 조건 위반, 2 = 필수 evidence 부재/손상.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from dataclasses import asdict, dataclass
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[1]
for candidate in (_ROOT / "src", _ROOT, _ROOT.parent):
    text = str(candidate)
    if text not in sys.path:
        sys.path.insert(0, text)

from vdeter.b210_system.scenarios import type0_auth_profile as profile  # noqa: E402
from vdeter.common.identifiers import LinkId  # noqa: E402
from vdeter.link.messages.builtins import build_message_registry  # noqa: E402
from vdeter.link.packet.parser import parse_packet  # noqa: E402
from vdeter.link.tbb.crypto import (  # noqa: E402
    certificate_fingerprint,
    sha256_digest,
    verify_with_certificate,
)
from vdeter.link.type0_auth import (  # noqa: E402
    TYPE0_AUTH_FRESHNESS_SECONDS,
    TYPE1_TIMESTAMP_EPOCH_UTC_SECONDS,
    build_type0_auth_signing_input,
    canonical_type0_bytes,
    classify_auth_packet,
)
from vdeter.profiles.link_phy import build_link_profile_registry  # noqa: E402
from vdeter.profiles.models import RegistryScope  # noqa: E402

RUN_DETAIL_NAME = "type0-auth-run-detail.json"
VERDICT_NAME = "type0-auth-verdict.json"
EVENT_DIRNAME = os.path.join("evidence", "scenario_type0")
SIGNER_CERTIFICATE_BASENAME = "signer-certificate.pem"
TX_COMPLETED = "TYPE0_AUTH_SEQUENCE_TX_COMPLETED"
#: 세 endpoint 모두에서 **명시적 정수 0**이어야 하는 이번 인증 흐름의 잔류 count. 누락·None·bool은
#: 잔류 불명이며 0으로 읽지 않는다 (owner `pending_problems`와 같은 기준).
RESIDUAL_COUNT_FIELDS = (
    "type0_auth_pending_candidate_count",
    "type0_auth_link_candidate_count",
    "type0_auth_tx_pending_count",
)
ENDPOINT_IDS = ("ROC", "MASS-A", "MASS-B")
#: 기존 scenario 대기 예산 (새 상수가 아니라 Type 0 scenario 기반의 10초·30초). endpoint가 기록한
#: monotonic 시각으로 재계산한다 — controller 발견 시각이 아니다.
TX_BUDGET_NS = 10 * 1_000_000_000
RX_BUDGET_NS = 30 * 1_000_000_000

EXIT_PASS = 0
EXIT_FAIL = 1
EXIT_EVIDENCE = 2


@dataclass(frozen=True)
class Finding:
    dimension: str
    code: str
    detail: dict

    def as_dict(self) -> dict:
        return asdict(self)


def _is_int(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _read_json(path: Path):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except OSError:
        return None
    except ValueError:
        return "INVALID"


def _read_jsonl(path: Path) -> list:
    rows = []
    try:
        with open(path, "r", encoding="utf-8") as handle:
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                try:
                    rows.append(json.loads(line))
                except ValueError:
                    rows.append({"event": "INVALID_JSON"})
    except OSError:
        return rows
    return rows


def _registries():
    messages = build_message_registry(RegistryScope.OPERATIONAL).value
    links = build_link_profile_registry(RegistryScope.OPERATIONAL).value
    messages.freeze()
    links.freeze()
    return messages, links


def _load_signer_certificate(run_root: Path):
    """runtime corpus에 보존된 공개 signer certificate DER과 manifest fingerprint."""

    corpus = run_root / profile.RUNTIME_CORPUS_DIRNAME
    manifest = _read_json(corpus / "manifest.json")
    pem_path = corpus / SIGNER_CERTIFICATE_BASENAME
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives import serialization

        certificate = x509.load_pem_x509_certificate(pem_path.read_bytes())
        der = certificate.public_bytes(serialization.Encoding.DER)
    except Exception:  # noqa: BLE001 - 부재/손상은 finding으로 보고한다
        der = None
    return manifest, der


def verify_run(run_root) -> dict:
    run_root = Path(run_root)
    findings: list = []

    def fail(dimension, code, **detail):
        findings.append(Finding(dimension, code, dict(detail)))

    detail = _read_json(run_root / RUN_DETAIL_NAME)
    verdict = _read_json(run_root / VERDICT_NAME)
    if not isinstance(detail, dict):
        fail("evidence", "RUN_DETAIL_MISSING")
        return _result(run_root, findings, EXIT_EVIDENCE)
    if not isinstance(verdict, dict):
        fail("evidence", "VERDICT_MISSING")
    if detail.get("scenario_id") != profile.SCENARIO_ID or detail.get("profile_id") != profile.PROFILE_ID:
        fail("evidence", "SCENARIO_IDENTITY_MISMATCH",
             scenario_id=detail.get("scenario_id"), profile_id=detail.get("profile_id"))

    events = {name: _read_jsonl(run_root / EVENT_DIRNAME / f"{name}.jsonl")
              for name in ("ROC", "MASS-A", "MASS-B")}
    tx_events = [item for item in events["ROC"] if item.get("event") == "TYPE0_AUTH_TX_TERMINAL"]
    if detail.get("trigger_count") != 1:
        fail("tx", "TRIGGER_COUNT_NOT_ONE", observed=detail.get("trigger_count"))
    if len(tx_events) != 1:
        fail("tx", "TX_TERMINAL_COUNT_NOT_ONE", observed=len(tx_events))
    tx = tx_events[0] if tx_events else (detail.get("tx_terminal") or {})
    if tx.get("legacy_type0_transmitted") is not False:
        fail("tx", "LEGACY_TYPE0_TX_NOT_ZERO", observed=tx.get("legacy_type0_transmitted"))
    if tx.get("tx_terminal") != TX_COMPLETED or tx.get("status") != "OK":
        fail("tx", "AUTH_SEQUENCE_NOT_COMPLETED", observed=tx.get("tx_terminal"))
    fragments = tx.get("fragments") or []
    if len(fragments) != profile.AUTH_PACKET_COUNT:
        fail("tx", "AUTH_PACKET_COUNT_INVALID", observed=len(fragments))
    base = tx.get("base_frame")
    if [item.get("frame_ordinal") for item in fragments] != [base, (base or 0) + 1]:
        fail("tx", "TX_FRAMES_NOT_N_N1", frames=[item.get("frame_ordinal") for item in fragments])
    context = (tx.get("slot_map_digest"), tx.get("clock_id"), tx.get("clock_generation"))
    if any(value in (None, "") for value in context):
        fail("tx", "TX_CONTEXT_MISSING")

    # --- exact TX artifacts --------------------------------------------------------
    tx_packets = []
    for item in fragments:
        if item.get("terminal_status") != "PHY_TX_COMPLETED" or item.get("state") != "TERMINAL":
            fail("tx", "TX_FRAGMENT_NOT_COMPLETED", fragment=item.get("fragment_index"))
        relpath = item.get("tx_packet_artifact_relpath")
        if not relpath:
            fail("evidence", "TX_ARTIFACT_MISSING", fragment=item.get("fragment_index"))
            continue
        try:
            payload = (run_root / relpath).read_bytes()
        except OSError:
            fail("evidence", "TX_ARTIFACT_UNREADABLE", relpath=relpath)
            continue
        digest = hashlib.sha256(payload).hexdigest()
        if len(payload) != profile.PACKET_BYTES:
            fail("evidence", "TX_ARTIFACT_LENGTH_INVALID", relpath=relpath, length=len(payload))
        if digest != item.get("packet_sha256") or digest != item.get("tx_packet_artifact_sha256"):
            fail("evidence", "TX_ARTIFACT_DIGEST_MISMATCH", relpath=relpath)
        tx_packets.append(payload)

    # --- MASS-A RX terminal and exact RX artifacts ------------------------------------
    rx_events = [item for item in events["MASS-A"] if item.get("event") == "TYPE0_AUTH_RX_TERMINAL"]
    applied = [item for item in rx_events if item.get("outcome") == "APPLIED"]
    if len(applied) != 1:
        fail("rx", "MASS_A_APPLIED_TERMINAL_COUNT_NOT_ONE", observed=len(applied))
    rx = applied[0] if applied else (detail.get("rx_terminal") or {})
    rx_details = rx.get("details") or {}
    tx_digests = [item.get("packet_sha256") for item in fragments]
    if list(rx.get("rx_packet_sha256") or []) != tx_digests:
        fail("rx", "RX_TX_DIGEST_MISMATCH", rx=rx.get("rx_packet_sha256"), tx=tx_digests)
    rx_packets = []
    for index, artifact in enumerate(rx.get("rx_packet_artifacts") or []):
        relpath = artifact.get("relpath")
        try:
            payload = (run_root / relpath).read_bytes()
        except (OSError, TypeError):
            fail("evidence", "RX_ARTIFACT_UNREADABLE", relpath=relpath)
            continue
        if len(payload) != profile.PACKET_BYTES:
            fail("evidence", "RX_ARTIFACT_LENGTH_INVALID", relpath=relpath, length=len(payload))
        if hashlib.sha256(payload).hexdigest() != artifact.get("sha256"):
            fail("evidence", "RX_ARTIFACT_DIGEST_MISMATCH", relpath=relpath)
        rx_packets.append(payload)
    if len(rx_packets) != 2:
        fail("evidence", "RX_ARTIFACT_COUNT_INVALID", observed=len(rx_packets))
    elif tx_packets and rx_packets != tx_packets:
        fail("rx", "RX_TX_BYTES_MISMATCH")
    for name in ("first_frame_ordinal", "verified_frame_ordinal"):
        if rx_details.get(name) is None:
            fail("rx", "RX_FRAME_MISSING", field=name)
    if (rx_details.get("first_frame_ordinal"), rx_details.get("verified_frame_ordinal")) != \
            (base, (base or 0) + 1):
        fail("rx", "RX_FRAMES_NOT_N_N1",
             frames=[rx_details.get("first_frame_ordinal"), rx_details.get("verified_frame_ordinal")])
    for first, second in (("physical_channel", "second_physical_channel"),
                          ("clock_id", "second_clock_id"),
                          ("mapping_generation", "second_mapping_generation")):
        if rx_details.get(first) is None or rx_details.get(first) != rx_details.get(second):
            fail("rx", "RX_BINDING_MISMATCH", field=first)

    # --- 10초·30초 예산: endpoint가 기록한 monotonic 시각으로 재계산 ---------------------------
    accepted_ns = (detail.get("trigger_accepted") or {}).get("trigger_accepted_monotonic_ns")
    terminal_times = [item.get("terminal_monotonic_ns") for item in fragments]
    if not _is_int(accepted_ns) or not terminal_times or not all(_is_int(v) for v in terminal_times):
        fail("tx", "TX_TIMING_MISSING")
    else:
        last_terminal = max(terminal_times)
        tx_elapsed = last_terminal - accepted_ns
        if tx_elapsed > TX_BUDGET_NS:
            fail("tx", "TX_BUDGET_EXCEEDED", elapsed_ns=tx_elapsed, budget_ns=TX_BUDGET_NS)
        observed = rx.get("observed_at_monotonic_ns")
        if not _is_int(observed):
            fail("rx", "RX_TIMING_MISSING")
        elif observed - last_terminal > RX_BUDGET_NS:
            fail("rx", "RX_BUDGET_EXCEEDED", elapsed_ns=observed - last_terminal,
                 budget_ns=RX_BUDGET_NS)
        # owner가 기록한 대기 마감이 endpoint 시각 기준(수락 +10초, 마지막 terminal +30초)인지 본다.
        wait = detail.get("wait_terminal") or {}
        if wait.get("tx_deadline_monotonic_ns") != accepted_ns + TX_BUDGET_NS:
            fail("tx", "TX_WAIT_DEADLINE_NOT_ENDPOINT_BASED",
                 recorded=wait.get("tx_deadline_monotonic_ns"), expected=accepted_ns + TX_BUDGET_NS)
        if wait.get("rx_deadline_monotonic_ns") != last_terminal + RX_BUDGET_NS:
            fail("rx", "RX_WAIT_DEADLINE_NOT_ENDPOINT_BASED",
                 recorded=wait.get("rx_deadline_monotonic_ns"),
                 expected=last_terminal + RX_BUDGET_NS)

    # --- offline re-verification: parse → canonical → signing input → verify → freshness ----
    manifest, certificate_der = _load_signer_certificate(run_root)
    if certificate_der is None or not isinstance(manifest, dict):
        fail("evidence", "SIGNER_CERTIFICATE_EVIDENCE_MISSING")
    elif len(rx_packets) == 2:
        messages, links = _registries()
        parsed = [parse_packet(LinkId(profile.LINK_ID), packet, messages, links)
                  for packet in rx_packets]
        if any(item.is_err for item in parsed):
            fail("crypto", "RX_PACKET_PARSE_FAILED")
        else:
            first, second = parsed[0].value, parsed[1].value
            if classify_auth_packet(first.messages, first.padding_size) != "FIRST" or \
                    classify_auth_packet(second.messages, second.padding_size) != "SECOND":
                fail("crypto", "RX_PACKET_PATTERN_INVALID")
            else:
                type0 = first.messages[0].body
                fragment0 = first.messages[1].body
                fragment1 = second.messages[0].body
                canonical = canonical_type0_bytes(type0, messages)
                if canonical.is_err:
                    fail("crypto", "CANONICAL_ENCODE_FAILED")
                else:
                    canonical_digest = hashlib.sha256(canonical.value).hexdigest()
                    if canonical_digest != tx.get("canonical_type0_sha256") or \
                            canonical_digest != rx_details.get("canonical_type0_sha256"):
                        fail("crypto", "CANONICAL_DIGEST_MISMATCH", observed=canonical_digest)
                    expected_fp = certificate_fingerprint(certificate_der)
                    fingerprint = fragment1.certificate_fingerprint
                    if expected_fp.is_err or expected_fp.value != fingerprint:
                        fail("crypto", "FINGERPRINT_MISMATCH",
                             wire=fingerprint.hex(),
                             certificate=None if expected_fp.is_err else expected_fp.value.hex())
                    if manifest.get("provisioned_fingerprint") != fingerprint.hex():
                        fail("crypto", "FINGERPRINT_NOT_IN_CORPUS_MANIFEST",
                             manifest=manifest.get("provisioned_fingerprint"))
                    if fingerprint.hex() != tx.get("certificate_fingerprint"):
                        fail("crypto", "FINGERPRINT_TX_EVENT_MISMATCH")
                    signing = build_type0_auth_signing_input(
                        canonical.value, fingerprint, fragment1.timestamp)
                    if signing.is_err:
                        fail("crypto", "SIGNING_INPUT_INVALID")
                    else:
                        signature = fragment0.signature_part + fragment1.signature_part
                        verified = verify_with_certificate(
                            certificate_der, sha256_digest(signing.value), signature)
                        if verified.is_err or not verified.value:
                            fail("crypto", "SIGNATURE_VERIFICATION_FAILED")
                    if fragment1.timestamp != tx.get("signed_timestamp"):
                        fail("crypto", "TIMESTAMP_TX_EVENT_MISMATCH")
                    received_ns = rx_details.get("second_received_at_utc_ns")
                    if isinstance(received_ns, int):
                        delta = received_ns // 1_000_000_000 \
                            - TYPE1_TIMESTAMP_EPOCH_UTC_SECONDS - fragment1.timestamp
                        if not 0 <= delta <= TYPE0_AUTH_FRESHNESS_SECONDS:
                            fail("crypto", "FRESHNESS_OUT_OF_RANGE", delta=delta)
                        if delta != rx_details.get("freshness_delta_seconds"):
                            fail("crypto", "FRESHNESS_EVENT_MISMATCH", recomputed=delta,
                                 event=rx_details.get("freshness_delta_seconds"))
                    else:
                        fail("rx", "RX_RECEIVED_AT_MISSING")
                    observed_type0 = (type0.source_id.value, type0.media_access_priority_level,
                                      type0.random_access_selection_interval,
                                      type0.short_data_message_limit, type0.system_status)
                    expected_type0 = (profile.ROC_STATION_ID, 0,
                                      profile.TYPE0_VECTOR["selection_interval"],
                                      profile.TYPE0_VECTOR["short_data_limit"],
                                      profile.TYPE0_VECTOR["system_status"])
                    if observed_type0 != expected_type0:
                        fail("policy", "TYPE0_VECTOR_MISMATCH", observed=list(observed_type0))

    # --- 적용 전 0건, generation +1, lease/timer 결속, 잔류 0 ------------------------------
    before = detail.get("policy_snapshot_before") or {}
    after = detail.get("policy_snapshot_after") or {}
    if before.get("type0_lease_present") is not False or before.get("lease_expiry_timer_count") != 0:
        fail("precheck", "PRECHECK_STATE_NOT_EMPTY")
    if not _is_int(before.get("type0_policy_generation")):
        # 기준 generation 누락은 비교 성공(None == None)이 아니라 증거 누락이다.
        fail("policy", "GENERATION_BASELINE_MISSING",
             value=repr(before.get("type0_policy_generation")))
    elif rx_details.get("policy_generation_before") != before.get("type0_policy_generation"):
        fail("policy", "GENERATION_BASELINE_MISMATCH")
    if after.get("type0_policy_generation") != (before.get("type0_policy_generation") or 0) + 1:
        fail("policy", "GENERATION_NOT_PLUS_ONE",
             before=before.get("type0_policy_generation"), after=after.get("type0_policy_generation"))
    lease = (after.get("lease_source_station_id"), after.get("lease_media_access_priority_level"),
             after.get("lease_selection_interval"), after.get("lease_short_data_limit"),
             after.get("lease_system_status"))
    expected_lease = (profile.ROC_STATION_ID, 0, profile.TYPE0_VECTOR["selection_interval"],
                      profile.TYPE0_VECTOR["short_data_limit"], profile.TYPE0_VECTOR["system_status"])
    if after.get("type0_lease_present") is not True or lease != expected_lease:
        fail("policy", "APPLIED_LEASE_MISMATCH", observed=list(lease))
    if after.get("lease_expiry_timer_count") != 1 or after.get("lease_timer_bound") is not True:
        fail("policy", "LEASE_TIMER_PAIR_INVALID",
             timers=after.get("lease_expiry_timer_count"), bound=after.get("lease_timer_bound"))
    def check_residual(prefix: str, mapping, endpoint_id: str) -> None:
        """세 count가 존재하고 명시적 정수 0인지 본다. 누락·None·bool은 0이 아니다."""
        if not isinstance(mapping, dict):
            fail("cleanup", prefix + "_SNAPSHOT_MISSING", endpoint_id=endpoint_id)
            return
        for key in RESIDUAL_COUNT_FIELDS:
            if key not in mapping:
                fail("cleanup", prefix + "_KEY_MISSING", endpoint_id=endpoint_id, field=key)
                continue
            value = mapping[key]
            if not _is_int(value):
                fail("cleanup", prefix + "_NOT_EXPLICIT", endpoint_id=endpoint_id, field=key,
                     value=repr(value))
            elif value != 0:
                fail("cleanup", prefix + "_NOT_ZERO", endpoint_id=endpoint_id, field=key,
                     value=value)

    residual = detail.get("residual") or {}
    for endpoint_id in ENDPOINT_IDS:
        check_residual("RESIDUAL", residual.get(endpoint_id), endpoint_id)
    mass_b = (detail.get("peer_snapshots_after") or {}).get("MASS-B")
    if not isinstance(mass_b, dict):
        # 비대상 MASS-B의 사후 snapshot 누락을 "lease 없음·timer 0"으로 읽지 않는다.
        fail("cleanup", "MASS_B_SNAPSHOT_MISSING")
    elif (not isinstance(mass_b.get("type0_lease_present"), bool)
          or not _is_int(mass_b.get("lease_expiry_timer_count"))):
        fail("cleanup", "MASS_B_SNAPSHOT_NOT_EXPLICIT",
             lease_present=repr(mass_b.get("type0_lease_present")),
             timers=repr(mass_b.get("lease_expiry_timer_count")))
    elif mass_b["type0_lease_present"]:
        if mass_b["lease_expiry_timer_count"] != 1 or mass_b.get("lease_timer_bound") is not True:
            fail("cleanup", "MASS_B_LEASE_TIMER_PAIR_INVALID")
    elif mass_b["lease_expiry_timer_count"] != 0:
        fail("cleanup", "MASS_B_TIMER_WITHOUT_LEASE")
    cleanup = detail.get("cleanup_terminal") or {}
    if cleanup.get("status") != "PASS":
        fail("cleanup", "CLEANUP_NOT_PASS", status=cleanup.get("status"))
    cleanup_endpoints = cleanup.get("endpoints")
    if not isinstance(cleanup_endpoints, dict) or set(cleanup_endpoints) != set(ENDPOINT_IDS):
        # scenario-local cleanup은 세 endpoint의 실측 응답으로만 입증된다 — 상수 PASS는 증거가 아니다.
        fail("cleanup", "CLEANUP_ENDPOINTS_INCOMPLETE",
             observed=sorted(cleanup_endpoints) if isinstance(cleanup_endpoints, dict) else None)
    else:
        for endpoint_id in ENDPOINT_IDS:
            entry = cleanup_endpoints[endpoint_id]
            if not isinstance(entry, dict) or entry.get("status") != "CLEANED":
                fail("cleanup", "CLEANUP_ENDPOINT_NOT_CLEANED", endpoint_id=endpoint_id,
                     status=None if not isinstance(entry, dict) else entry.get("status"))
            check_residual("CLEANUP_RESIDUAL", entry, endpoint_id)
            if not isinstance(entry, dict):
                continue
            # owner와 같은 조건을 기록된 cleanup 응답에 대해 재검산한다: lease–timer 1:1 결속과
            # ROC 송신 흐름 terminal. 실행 판정과 독립 verifier의 검증 범위를 같게 둔다.
            present = entry.get("type0_lease_present")
            count = entry.get("lease_expiry_timer_count")
            bound = entry.get("lease_timer_bound")
            if present is True:
                if count != 1 or bound is not True:
                    fail("cleanup", "CLEANUP_LEASE_TIMER_PAIR_INVALID", endpoint_id=endpoint_id,
                         timers=count, bound=bound)
            elif present is False:
                if count != 0:
                    fail("cleanup", "CLEANUP_TIMER_WITHOUT_LEASE", endpoint_id=endpoint_id,
                         timers=count)
            else:
                fail("cleanup", "CLEANUP_LEASE_STATE_MISSING", endpoint_id=endpoint_id)
            if endpoint_id == "ROC" and (
                    entry.get("type0_auth_tx_flow_present") is not True
                    or entry.get("type0_auth_tx_flow_outcome") in (None, "")):
                fail("cleanup", "CLEANUP_TX_FLOW_NOT_TERMINAL", endpoint_id=endpoint_id,
                     present=entry.get("type0_auth_tx_flow_present"),
                     outcome=entry.get("type0_auth_tx_flow_outcome"))
    if isinstance(verdict, dict) and verdict.get("exit_code") == 0 and findings:
        fail("evidence", "VERDICT_PASS_NOT_SUPPORTED_BY_EVIDENCE")
    if isinstance(verdict, dict) and verdict.get("exit_code") != 0 and not findings:
        fail("evidence", "VERDICT_FAIL_WITHOUT_EVIDENCE_PROBLEM", reason=verdict.get("reason_code"))

    evidence_missing = any(item.dimension == "evidence" and item.code.endswith(
        ("MISSING", "UNREADABLE")) for item in findings)
    exit_code = EXIT_PASS if not findings else (EXIT_EVIDENCE if evidence_missing else EXIT_FAIL)
    return _result(run_root, findings, exit_code)


def _result(run_root: Path, findings: list, exit_code: int) -> dict:
    return {
        "artifact_type": "VDETER_TYPE0_AUTH_OFFLINE_VERIFY_V1",
        "run_root": str(run_root),
        "exit_code": exit_code,
        "status": {EXIT_PASS: "VERIFIED", EXIT_FAIL: "FAILED", EXIT_EVIDENCE: "EVIDENCE_INCOMPLETE"}[exit_code],
        "findings": [item.as_dict() for item in findings],
        "live_root_dependency": False,
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run-root", required=True)
    parser.add_argument("--json", action="store_true")
    arguments = parser.parse_args(argv)
    result = verify_run(arguments.run_root)
    if arguments.json:
        print(json.dumps(result, ensure_ascii=True, sort_keys=True, indent=1))
    else:
        print("type0-auth offline verify: %s (%d findings)" % (result["status"], len(result["findings"])))
        for finding in result["findings"]:
            print("  [%s] %s %s" % (finding["dimension"], finding["code"],
                                   json.dumps(finding["detail"], sort_keys=True)))
    return result["exit_code"]


if __name__ == "__main__":
    raise SystemExit(main())
