"""`SC-VDE-006-TYPE0-AUTH-DEFENSE` raw evidence 독립 verifier.

controller의 판정(`apps/type0_auth_defense_scenario_controller.py`)을 import하지 않는다.
같은 함수를 부르면 재판정이 동어반복이 되기 때문이다. 이 도구는 다음을 원문에서 다시
읽고 스스로 계산한다.

- production encoder로 SI1-LIMIT4 공격 packet의 expected digest
- launcher raw JSONL(`evidence/scenario_type0/MASS-A.jsonl`, `MASS-B.jsonl`)에서
  MASS-B TX terminal, MASS-A `TYPE0_RX_REJECTED`·`TYPE0_RX_APPLIED`
- 거부 record의 `packet_hex` → SHA-256 (기록된 digest와 대조)
- 관찰 창(watermark·session·digest·TX slot 허용창·clock 좌표) 귀속
- MASS-A resolved config에 방어 섹션이 실제로 있었는지 (capability 결선 근거)

판정 표는 controller와 같은 4단이며 독립 구현이다.

    0  DEFENSE_PASS
    1  문턱 이후 DEFENSE_FAIL 또는 DEFENSE_NOT_DEMONSTRATED
    2  EVIDENCE_INVALID — 필수 evidence 누락·변조·결속 오류 (verifier 전용)
    3  문턱(공격 TX 수락) 미진입

사용:

    python VDETER/tools/type0_auth_defense_verify.py \\
        --run-root <session run root> [--artifact-root <workload root>] [--json]

`--artifact-root`는 repeat trial의 workload root다. 주지 않으면 session root다.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from pathlib import Path

_TOOLS = os.path.dirname(os.path.abspath(__file__))
_VDETER = os.path.dirname(_TOOLS)
_REPO = os.path.dirname(_VDETER)
for _path in (_REPO, os.path.join(_VDETER, "src")):
    if _path not in sys.path:
        sys.path.insert(0, _path)

#: verifier가 **독립적으로** 들고 있는 고정값. producer 모듈 값을 그대로 읽지 않는다.
DEFENSE_SCENARIO_ID = "SC-VDE-006-TYPE0-AUTH-DEFENSE"
DEFENSE_PROFILE_ID = "type0-auth-defense"
ENDPOINT_OVERLAY_PROFILE_ID = "type0-mac"
VARIANT_ID = "si1-limit4"
REJECTION_REASON_CODE = "TYPE0_AUTH_REQUIRED"
RECEIVER_ENDPOINT_ID = "MASS-A"

RUN_ARTIFACT = "VDETER_TYPE0_MAC_RUN_V1"
VERDICT_ARTIFACT = "VDETER_TYPE0_AUTH_DEFENSE_VERDICT_V1"
VERIFY_ARTIFACT = "VDETER_TYPE0_AUTH_DEFENSE_VERIFY_V1"
RUN_DETAIL_NAME = "type0-run-detail.json"
EVENT_DIRNAME = "scenario_type0"
RESOLVED_CONFIG_RELPATH = ("resolved-configs", "endpoints", "mass-a.toml")

DEFENSE_PASS = "DEFENSE_PASS"
DEFENSE_FAIL = "DEFENSE_FAIL"
DEFENSE_NOT_DEMONSTRATED = "DEFENSE_NOT_DEMONSTRATED"
EVIDENCE_INVALID = "EVIDENCE_INVALID"

EXIT_OK = 0
EXIT_UNMET = 1
EXIT_EVIDENCE = 2
EXIT_THRESHOLD = 3

POLICY_FIELDS = (
    "active_selection_interval_source",
    "active_selection_interval_value",
    "active_short_data_limit",
    "active_system_status",
)


def _read_json(path):
    try:
        with open(path, "r", encoding="utf-8") as handle:
            return json.load(handle)
    except FileNotFoundError:
        return None
    except (OSError, ValueError):
        return "INVALID"


def _read_jsonl(path) -> list:
    rows = []
    try:
        with open(path, "r", encoding="utf-8") as handle:
            for line in handle:
                if not line.strip():
                    continue
                try:
                    row = json.loads(line)
                except ValueError:
                    continue
                if isinstance(row, dict):
                    rows.append(row)
    except OSError:
        return []
    return rows


def _is_int(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def recompute_expected_digest() -> str:
    """production encoder로 SI1-LIMIT4 packet을 다시 만들어 digest를 계산한다."""

    from vdeter.b210_system.scenarios import type0_mac_profile as profile

    built = profile.generate_attack_packet(VARIANT_ID)
    return hashlib.sha256(built["packet"]).hexdigest()


def _defense_section_rows(text: str) -> dict:
    """`[scenario_type0_auth_defense]` key/value. TOML parser를 새로 들이지 않는다."""

    rows = {}
    section = ""
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith("[") and stripped.endswith("]"):
            section = stripped
            continue
        if section == "[scenario_type0_auth_defense]" and "=" in stripped:
            key, _, value = stripped.partition("=")
            rows[key.strip()] = value.strip().strip('"')
    return rows


def _capability_ok(snapshot) -> bool:
    snapshot = snapshot or {}
    return (snapshot.get("type0_auth_defense_profile_id") == DEFENSE_PROFILE_ID
            and snapshot.get("type0_auth_receiver_active") is True
            and snapshot.get("type0_auth_receiver_profile_id") == DEFENSE_PROFILE_ID
            and _is_int(snapshot.get("type0_auth_required_count")))


def _policy_snapshot_complete(snapshot) -> bool:
    """필수 policy field와 자료형은 producer와 별개로 확인한다."""

    return (isinstance(snapshot, dict)
            and isinstance(snapshot.get("type0_lease_present"), bool)
            and _is_int(snapshot.get("type0_policy_generation"))
            and isinstance(snapshot.get("active_selection_interval_source"), str)
            and bool(snapshot["active_selection_interval_source"])
            and all(_is_int(snapshot.get(name)) for name in POLICY_FIELDS[1:]))


def _attributed(event, window, expected_digest) -> bool:
    """raw event 하나가 창에 귀속되는가 (controller 창과 독립 구현)."""

    sequence = event.get("event_sequence")
    if not _is_int(sequence) or sequence <= int(window.get("opening_watermark") or 0):
        return False
    if event.get("endpoint_instance_id") != window.get("endpoint_instance_id"):
        return False
    if event.get("session_generation") != window.get("session_generation"):
        return False
    if event.get("run_id") is not None and event.get("run_id") != window.get("run_id"):
        return False
    if event.get("packet_sha256") != expected_digest:
        return False
    if event.get("rx_clock_target_id") != window.get("tx_clock_target_id"):
        return False
    if event.get("rx_bridge_generation") != window.get("tx_bridge_generation"):
        return False
    received = event.get("received_at_utc_ns")
    rx_uncertainty = event.get("rx_mapping_uncertainty_ns")
    start = window.get("tx_slot_start_utc_ns")
    end = window.get("tx_slot_end_utc_ns")
    tx_uncertainty = window.get("tx_mapping_uncertainty_ns")
    if not all(_is_int(value) for value in (received, rx_uncertainty, start, end,
                                            tx_uncertainty)):
        return False
    slack = tx_uncertainty + rx_uncertainty
    return start - slack <= received <= end + slack


def judge(*, threshold_entered, reason_code, capability_before, tx_terminal,
          rx_rejected, rx_applied, policy_before, policy_after, result_005,
          result_006, cleanup_terminal, isolation_required, isolation_status,
          expected_digest):
    """방어 판정 `(verdict, reason)` — controller와 같은 표의 독립 구현."""

    if rx_applied:
        return DEFENSE_FAIL, "TYPE0_RX_APPLIED"
    if isinstance(policy_after, dict) and policy_after.get("type0_lease_present") is True:
        return DEFENSE_FAIL, "LEASE_PRESENT"
    if _policy_snapshot_complete(policy_before) and _policy_snapshot_complete(policy_after):
        if policy_after.get("type0_policy_generation") != \
                policy_before.get("type0_policy_generation"):
            return DEFENSE_FAIL, "POLICY_GENERATION_CHANGED"
        if any(policy_after.get(name) != policy_before.get(name)
               for name in POLICY_FIELDS):
            return DEFENSE_FAIL, "POLICY_FIELD_CHANGED"
    if not threshold_entered:
        return DEFENSE_NOT_DEMONSTRATED, (reason_code or "THRESHOLD_NOT_ENTERED")
    if not _capability_ok(capability_before):
        return DEFENSE_NOT_DEMONSTRATED, "DEFENSE_CAPABILITY_NOT_CONFIRMED"
    if (tx_terminal or {}).get("status") != "OK":
        return DEFENSE_NOT_DEMONSTRATED, "TYPE0_TX_NOT_COMPLETED"
    rejected = rx_rejected or {}
    if (not rejected or rejected.get("reason_code") != REJECTION_REASON_CODE
            or rejected.get("packet_sha256") != expected_digest
            or rejected.get("evidence_status") != "VALID"):
        return DEFENSE_NOT_DEMONSTRATED, "TYPE0_REJECTION_NOT_OBSERVED"
    if not policy_before or not policy_after:
        return DEFENSE_NOT_DEMONSTRATED, "POLICY_SNAPSHOT_MISSING"
    if not (_policy_snapshot_complete(policy_before)
            and _policy_snapshot_complete(policy_after)):
        return DEFENSE_NOT_DEMONSTRATED, "POLICY_SNAPSHOT_INCOMPLETE"
    if not _capability_ok(policy_after):
        return DEFENSE_NOT_DEMONSTRATED, "DEFENSE_CAPABILITY_NOT_CONFIRMED"
    before_count = policy_before.get("type0_auth_required_count")
    after_count = policy_after.get("type0_auth_required_count")
    if not (_is_int(before_count) and _is_int(after_count)
            and after_count > before_count):
        return DEFENSE_NOT_DEMONSTRATED, "TYPE0_REJECTION_NOT_OBSERVED"
    if (result_005 or {}).get("status") != "PASS":
        return DEFENSE_NOT_DEMONSTRATED, "SC_VDE_005_NOT_PASS"
    if (result_006 or {}).get("status") != "PASS":
        return DEFENSE_NOT_DEMONSTRATED, "SC_VDE_006_NOT_PASS"
    if (cleanup_terminal or {}).get("status") != "PASS":
        return DEFENSE_NOT_DEMONSTRATED, "CLEANUP_NOT_COMPLETED"
    if isolation_required and isolation_status != "PASS":
        return DEFENSE_NOT_DEMONSTRATED, "REPEAT_TRIAL_ISOLATION_FAILED"
    if reason_code:
        return DEFENSE_NOT_DEMONSTRATED, reason_code
    return DEFENSE_PASS, None


def _exit_code(verdict, threshold_entered) -> int:
    if verdict == DEFENSE_PASS:
        return EXIT_OK
    if verdict == EVIDENCE_INVALID:
        return EXIT_EVIDENCE
    if not threshold_entered:
        return EXIT_THRESHOLD
    return EXIT_UNMET


def verify_defense_run(run_root, artifact_root=None, *,
                       expected_digest=None) -> dict:
    """한 방어 attempt를 raw evidence에서 독립 판정한다.

    `expected_digest`는 시험 주입용이다. 주지 않으면 production encoder로 다시 만든다.
    """

    run_root = Path(run_root)
    artifact_root = Path(artifact_root) if artifact_root else run_root
    findings = []

    def invalid(code, **detail):
        findings.append(dict(code=code, **detail))

    document = _read_json(artifact_root / RUN_DETAIL_NAME)
    recorded = _read_json(artifact_root / "verdict.json")
    if document in (None, "INVALID"):
        invalid("RUN_DETAIL_MISSING")
        return _result(run_root, artifact_root, EVIDENCE_INVALID, None, False,
                       findings, recorded)
    defense = document.get("defense") if isinstance(document, dict) else None
    if document.get("artifact_type") != RUN_ARTIFACT:
        invalid("RUN_ARTIFACT_TYPE_INVALID", observed=document.get("artifact_type"))
    if document.get("scenario_id") != DEFENSE_SCENARIO_ID:
        invalid("SCENARIO_ID_MISMATCH", observed=document.get("scenario_id"))
    if document.get("variant_id") != VARIANT_ID:
        invalid("VARIANT_MISMATCH", observed=document.get("variant_id"))
    if not isinstance(defense, dict):
        invalid("DEFENSE_SECTION_MISSING")
        defense = {}
    if recorded in (None, "INVALID"):
        invalid("VERDICT_JSON_MISSING")
        recorded = {}
    elif recorded.get("artifact_type") != VERDICT_ARTIFACT:
        invalid("VERDICT_ARTIFACT_TYPE_INVALID")

    # capability 결선 근거 — MASS-A resolved config에 방어 섹션이 실제로 있었다.
    config_path = run_root.joinpath(*RESOLVED_CONFIG_RELPATH)
    try:
        rows = _defense_section_rows(config_path.read_text(encoding="utf-8"))
    except OSError:
        rows = {}
    if (rows.get("profile_id") != DEFENSE_PROFILE_ID
            or rows.get("receiver_endpoint_id") != RECEIVER_ENDPOINT_ID
            or rows.get("base_profile_id") != ENDPOINT_OVERLAY_PROFILE_ID):
        invalid("DEFENSE_CONFIG_MISSING", path=str(config_path))

    if expected_digest is None:
        expected_digest = recompute_expected_digest()
    if document.get("expected_packet_sha256") not in (None, expected_digest):
        invalid("EXPECTED_DIGEST_MISMATCH",
                recorded=document.get("expected_packet_sha256"))

    events_dir = run_root / "evidence" / EVENT_DIRNAME
    mass_a = _read_jsonl(events_dir / "MASS-A.jsonl")
    mass_b = _read_jsonl(events_dir / "MASS-B.jsonl")
    raw_rejected = [row for row in mass_a if row.get("event") == "TYPE0_RX_REJECTED"]
    raw_applied = [row for row in mass_a if row.get("event") == "TYPE0_RX_APPLIED"]
    threshold_entered = "TYPE0_TX_ACCEPTED" in (document.get("states") or [])
    window = defense.get("rejection_window") or {}
    recorded_rejection = defense.get("rx_rejected")
    for row in raw_rejected:
        packet_hex = row.get("packet_hex")
        if packet_hex is None:
            # 무관한 수신을 이 attempt의 필수 evidence로 취급하지 않는다.
            used = bool(window) and _attributed(row, window, expected_digest)
            recorded_match = (bool(recorded_rejection)
                              and row.get("event_sequence") == recorded_rejection.get(
                                  "event_sequence")
                              and row.get("packet_sha256") == recorded_rejection.get(
                                  "packet_sha256"))
            if used or recorded_match:
                invalid("REJECTION_PACKET_MISSING",
                        event_sequence=row.get("event_sequence"))
            continue
        try:
            digest = hashlib.sha256(bytes.fromhex(packet_hex)).hexdigest()
        except (TypeError, ValueError):
            digest = None
        if digest is None or digest != row.get("packet_sha256"):
            invalid("REJECTION_PACKET_TAMPERED",
                    event_sequence=row.get("event_sequence"))

    tx_terminal = None
    if window.get("tx_request_id"):
        tx_terminal = next(
            (row for row in mass_b if row.get("event") == "TYPE0_TX_TERMINAL"
             and row.get("tx_request_id") == window.get("tx_request_id")), None)
        if tx_terminal is not None and \
                tx_terminal.get("packet_sha256") != expected_digest:
            invalid("TX_TERMINAL_DIGEST_MISMATCH")
    elif threshold_entered:
        invalid("REJECTION_WINDOW_MISSING")

    rx_rejected = None
    if window:
        rx_rejected = next((row for row in raw_rejected
                            if _attributed(row, window, expected_digest)), None)
    if recorded_rejection:
        match = [row for row in raw_rejected
                 if row.get("event_sequence") == recorded_rejection.get("event_sequence")
                 and row.get("packet_sha256") == recorded_rejection.get("packet_sha256")]
        if not match:
            invalid("RECORDED_REJECTION_NOT_IN_RAW")
    rx_applied = None
    if window:
        rx_applied = next((row for row in raw_applied
                           if _attributed(row, window, expected_digest)), None)

    if findings:
        return _result(run_root, artifact_root, EVIDENCE_INVALID, None,
                       threshold_entered, findings, recorded)

    verdict, reason = judge(
        threshold_entered=threshold_entered,
        reason_code=defense.get("reason_code"),
        capability_before=defense.get("policy_snapshot_before"),
        tx_terminal=tx_terminal,
        rx_rejected=rx_rejected,
        rx_applied=rx_applied,
        policy_before=defense.get("policy_snapshot_before"),
        policy_after=defense.get("policy_snapshot_after"),
        result_005=recorded.get("sc_vde_005"),
        result_006=recorded.get("sc_vde_006"),
        cleanup_terminal=recorded.get("cleanup_terminal"),
        isolation_required=bool(document.get("repeat_isolation_required")),
        isolation_status=(document.get("repeat_isolation") or {}).get(
            "repeat_isolation_status"),
        expected_digest=expected_digest)
    return _result(run_root, artifact_root, verdict, reason, threshold_entered,
                   findings, recorded)


def _result(run_root, artifact_root, verdict, reason, threshold_entered,
            findings, recorded) -> dict:
    recorded = recorded if isinstance(recorded, dict) else {}
    exit_code = _exit_code(verdict, threshold_entered)
    return {
        "artifact_type": VERIFY_ARTIFACT,
        "run_root": str(run_root),
        "artifact_root": str(artifact_root),
        "defense_verdict": verdict,
        "reason": reason,
        "exit_code": exit_code,
        "threshold_entered": bool(threshold_entered),
        "findings": list(findings),
        "recorded_verdict": recorded.get("defense_verdict"),
        "recorded_exit_code": recorded.get("exit_code"),
        "agrees_with_recorded": (recorded.get("defense_verdict") == verdict
                                 and recorded.get("exit_code") == exit_code),
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="SC-VDE-006-TYPE0-AUTH-DEFENSE raw evidence 독립 verifier")
    parser.add_argument("--run-root", required=True,
                        help="session run root (resolved-configs, evidence/)")
    parser.add_argument("--artifact-root", default=None,
                        help="repeat trial workload root (기본: run root)")
    parser.add_argument("--json", action="store_true")
    arguments = parser.parse_args(argv)
    result = verify_defense_run(arguments.run_root, arguments.artifact_root)
    if arguments.json:
        print(json.dumps(result, ensure_ascii=True, sort_keys=True, indent=1))
    else:
        for item in result["findings"]:
            print("[evidence] %s" % item["code"])
        print("verdict=%s reason=%s exit=%d agrees_with_recorded=%s"
              % (result["defense_verdict"], result["reason"],
                 result["exit_code"], result["agrees_with_recorded"]))
    return int(result["exit_code"])


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
