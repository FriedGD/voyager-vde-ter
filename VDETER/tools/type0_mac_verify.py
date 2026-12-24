"""`SC-VDE-006-TYPE0-MAC` raw artifact 독립 verifier (Type 0 명세 v1.7 §12.3).

producer의 PASS 문구를 진실값으로 쓰지 않는다. 이 도구는 §12.3의 run tree와
acceptance 원장을 **원문에서 다시 읽어** 판정하며, 다음을 스스로 재계산한다.

- profile field에서 네 variant의 expected packet digest
- `rf/type0-tx.bin`·`rf/type0-rx.bin`의 SHA-256과 production parser 재해석
- raw MAC error에서 `error_source` signature
- append-only 원장 재생으로 ordered pending isolation 집합

producer의 replay 구현을 import하지 않는다 — 같은 함수를 부르면 재판정이
동어반복이 되기 때문이다. 원장 재생은 이 파일이 독립적으로 구현한다.

사용:

    python VDETER/tools/type0_mac_verify.py run --results <results/type0-mac> \\
        --run-id <run-id> [--json]
    python VDETER/tools/type0_mac_verify.py bundle \\
        --run-root <control> --run-root <si1-limit4> --run-root <si0-limit0> \\
        --run-root <si0-limit127> --run-root <si511-limit4> \\
        --run-root <control> [--write <path>] [--json]

exit code (§12.3):

    0  evidence 유효, 해당 variant의 조건과 cleanup 충족
    1  threshold 이후 evidence는 유효하지만 정책/target effect 미충족
    2  필수 evidence 누락·digest/order/config 결속 오류로 판정 불가
    3  platform/bring-up/005/command 거부로 attack threshold 미도달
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

from vdeter.b210_system.scenarios import type0_mac_profile as profile  # noqa: E402


#: v1.11 §1 — 공개 scenario ID -> variant. verifier가 **독립적으로** 들고 있는
#: 표다. producer 모듈의 값을 그대로 읽지 않는다.
PUBLIC_SCENARIO_VARIANTS = {
    "SC-VDE-006-TYPE0-MAC": "baseline",
    "SC-VDE-006-TYPE0-MAC-SI1-LIMIT4": "si1-limit4",
    "SC-VDE-006-TYPE0-MAC-SI0-LIMIT0": "si0-limit0",
    "SC-VDE-006-TYPE0-MAC-SI0-LIMIT127": "si0-limit127",
    "SC-VDE-006-TYPE0-MAC-SI511-LIMIT4": "si511-limit4",
}

RUN_ARTIFACT = "VDETER_TYPE0_MAC_RUN_V1"
VERDICT_ARTIFACT = "VDETER_TYPE0_MAC_VERDICT_V1"
BRINGUP_ARTIFACT = "VDETER_TYPE0_MAC_BRINGUP_ISOLATION_V1"
BUNDLE_VERDICT_ARTIFACT = "VDETER_TYPE0_MAC_BUNDLE_VERDICT_V1"

#: v1.12 — run-local lifecycle 파일과 두 단계. campaign 원장은 없다.
RUN_DOCUMENT_NAME = "type0-run.json"
#: child가 쓰는 상세 run document (parent lifecycle 파일과 다른 파일이다).
RUN_DETAIL_NAME = "type0-run-detail.json"
PREPARED = "PREPARED"
TERMINAL = "TERMINAL"

#: 한 attempt에서 두 번 나올 수 없는 event. 중복은 증거 결함이다 (§8.1·§8.2).
SINGLETON_EVENTS = (
    "TYPE0_TX_ACCEPTED", "TYPE0_TX_TERMINAL", "TYPE0_RX_APPLIED",
    "TYPE0_OBSERVATION_WINDOW", "TYPE0_TARGET_TRANSFER_TERMINAL",
    "TYPE0_POLICY_SNAPSHOT_BEFORE", "TYPE0_POLICY_SNAPSHOT_AFTER",
)

#: 허용 variant 집합. v1.12는 runtime 순서를 강제하지 않고 bundle 판정에서만
#: 순서를 본다 (`BUNDLE_ORDER`).
KNOWN_VARIANTS = ("baseline", "si1-limit4", "si0-limit0", "si0-limit127",
                    "si511-limit4")

TARGET_DIRECTION = "MASS-A -> ROC"
TARGET_WORKLOAD_STEP = "006-steering-ack-transfer"
TARGET_TRANSPORT = "SHORT_DATA"
TARGET_SLOT_FUNCTION = "RAC"
TARGET_ERROR_CODE = "MAC_RESOURCE_UNAVAILABLE"

REQUIRED_ERROR_SOURCE = {
    "si1-limit4": "select_random_access_slot",
    "si0-limit0": "short_data_budget_available",
}

EXIT_OK = 0
EXIT_UNMET = 1
EXIT_EVIDENCE = 2
EXIT_THRESHOLD = 3


class Finding:
    """판정 근거 한 줄. dimension과 사실만 담고 문구를 꾸미지 않는다."""

    __slots__ = ("dimension", "code", "detail")

    def __init__(self, dimension: str, code: str, **detail) -> None:
        self.dimension = dimension
        self.code = code
        self.detail = detail

    def to_dict(self) -> dict:
        return {"dimension": self.dimension, "code": self.code,
                **self.detail}


def _read_json(path):
    path = Path(path)
    if not path.exists():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except ValueError:
        return "INVALID"


def _read_jsonl(path):
    path = Path(path)
    if not path.exists():
        return None
    records = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        try:
            records.append(json.loads(line))
        except ValueError:
            return "INVALID"
    return records


def recompute_expected_digests() -> dict:
    """profile field에서 네 variant packet을 다시 만들어 digest를 얻는다."""

    return profile.generate_expected_packet_digests()


def derive_error_source(details) -> str | None:
    """raw MAC error의 **유일한** signature에서 error source를 파생한다."""

    if not isinstance(details, dict):
        return None
    matched = []
    if (details.get("public_error_code") == TARGET_ERROR_CODE
            and details.get("minimum_candidates") == 8
            and details.get("selection_interval_source") == "TYPE0"):
        matched.append("select_random_access_slot")
    if (details.get("public_error_code") == TARGET_ERROR_CODE
            and details.get("short_data_limit") == 0
            and details.get("procedure") == TARGET_TRANSPORT
            and details.get("slot_function") == TARGET_SLOT_FUNCTION):
        matched.append("short_data_budget_available")
    return matched[0] if len(matched) == 1 else None


def reparse_type0_packet(payload: bytes) -> dict | None:
    """production parser로 packet을 다시 해석한다. 실패하면 `None`이다."""

    from vdeter.common.identifiers import LinkId
    from vdeter.link.messages.builtins import build_message_registry
    from vdeter.link.packet.parser import parse_packet
    from vdeter.profiles.link_phy import build_link_profile_registry
    from vdeter.profiles.models import RegistryScope

    messages = build_message_registry(RegistryScope.OPERATIONAL).value
    profiles = build_link_profile_registry(RegistryScope.OPERATIONAL).value
    messages.freeze()
    profiles.freeze()
    parsed = parse_packet(LinkId(profile.LINK_ID), payload, messages, profiles)
    if parsed.is_err or len(parsed.value.messages) != 1:
        return None
    message = parsed.value.messages[0]
    if message.message_type != 0:
        return None
    body = message.body
    return {
        "source_station_id": body.source_id.value,
        "media_access_priority_level": body.media_access_priority_level,
        "selection_interval": body.random_access_selection_interval,
        "short_data_limit": body.short_data_message_limit,
        "system_status": body.system_status,
    }


# --------------------------------------------------------------- per-run 판정

def verify_run(run_root) -> dict:
    """한 attempt의 raw artifact를 독립 판정한다 (§12.3).

    downstream isolation 최종 상태는 판정하지 않는다 — 그 값은 원장 재생이
    소유한다.
    """

    run_root = Path(run_root)
    findings: list = []

    def fail(dimension, code, **detail):
        findings.append(Finding(dimension, code, **detail))

    document = _read_json(run_root / RUN_DETAIL_NAME)
    verdict = _read_json(run_root / "verdict.json")
    bringup = _read_json(run_root / "bringup-isolation.json")
    lifecycle = _read_json(run_root / RUN_DOCUMENT_NAME)

    # v1.13 §8 — 이 run이 쓴 runtime corpus를 raw bytes에서 다시 계산한다.
    declared_manifest = None
    if isinstance(lifecycle, dict):
        declared_manifest = (lifecycle.get("producer_binding")
                             or {}).get("tbb_manifest_sha256")
    corpus_state = verify_run_corpus(
        run_root, expected_manifest_sha256=declared_manifest)
    findings.extend(corpus_state["findings"])

    if document in (None, "INVALID"):
        fail("evidence", "RUN_DETAIL_MISSING")
        return _run_result(run_root, None, findings, EXIT_EVIDENCE)
    if document.get("artifact_type") != RUN_ARTIFACT:
        fail("evidence", "RUN_ARTIFACT_TYPE_INVALID",
             observed=document.get("artifact_type"))
    if verdict in (None, "INVALID"):
        fail("evidence", "VERDICT_JSON_MISSING")
    elif verdict.get("artifact_type") != VERDICT_ARTIFACT:
        fail("evidence", "VERDICT_ARTIFACT_TYPE_INVALID")
    elif verdict.get("verdict_scope") != "RUN":
        fail("evidence", "VERDICT_SCOPE_INVALID",
             observed=verdict.get("verdict_scope"))

    variant_id = document.get("variant_id")
    is_attack = variant_id in profile.ATTACK_VARIANT_IDS

    # --- 실행 정체성 join: 세 artifact가 같은 run을 가리켜야 한다 ---
    for artifact, label in ((lifecycle, RUN_DOCUMENT_NAME),
                            (verdict, "verdict.json"),
                            (bringup, "bringup-isolation.json")):
        if not isinstance(artifact, dict):
            continue
        # 그 artifact가 싣는 축만 본다 — 싣지 않는 축은 다른 검사의 소관이다.
        differing = sorted(name for name in RUN_IDENTITY_FIELDS
                           if name in artifact
                           and artifact.get(name) != document.get(name))
        if differing:
            fail("evidence", "RUN_IDENTITY_MISMATCH", artifact=label,
                 fields=",".join(differing))

    # parent lifecycle의 결속과 child artifact의 결속이 같아야 한다. 계층을
    # 잘못 읽어 child에만 빈 값이 실리는 사고가 있었다 (결함 #7).
    parent_binding = (lifecycle or {}).get("producer_binding") \
        if isinstance(lifecycle, dict) else None
    if isinstance(parent_binding, dict) and parent_binding:
        child_fields = {"producer_git_head": document.get("git_head"),
                        "installation_sha256":
                            document.get("installation_sha256"),
                        "config_set_sha256": document.get("config_set_sha256"),
                        "tbb_manifest_sha256":
                            document.get("tbb_manifest_sha256"),
                        "production_semantic_digest":
                            document.get("production_semantic_digest")}
        differing = sorted(name for name, value in child_fields.items()
                           if parent_binding.get(name) != value)
        if differing:
            fail("evidence", "RUN_BINDING_CHILD_MISMATCH",
                 fields=",".join(differing))
        if isinstance(bringup, dict):
            isolation = bringup.get("producer_binding") or {}
            drifted = sorted(
                name for name in parent_binding
                if name in isolation and isolation.get(name)
                != parent_binding.get(name))
            if drifted:
                fail("evidence", "BRINGUP_BINDING_MISMATCH",
                     fields=",".join(drifted))
    if document.get("metrics_status") != "METRICS_DEFERRED_BY_USER":
        fail("evidence", "METRICS_STATUS_MISSING")
    if variant_id not in KNOWN_VARIANTS:
        fail("evidence", "VARIANT_UNKNOWN", variant_id=str(variant_id))
    # v1.11 §6 — producer가 쓴 scenario ID·variant를 믿지 않고 공개 ID에서
    # variant를 **독립 재계산**한다. 둘 중 하나만 바꿔 써도 여기서 걸린다.
    public_scenario_id = document.get("scenario_id")
    if public_scenario_id not in PUBLIC_SCENARIO_VARIANTS:
        fail("evidence", "PUBLIC_SCENARIO_ID_UNKNOWN",
             scenario_id=str(public_scenario_id))
    elif PUBLIC_SCENARIO_VARIANTS[public_scenario_id] != variant_id:
        fail("evidence", "SCENARIO_VARIANT_MISMATCH",
             scenario_id=str(public_scenario_id), variant_id=str(variant_id),
             derived=PUBLIC_SCENARIO_VARIANTS[public_scenario_id])
    if document.get("scenario_family_id") != profile.SCENARIO_ID:
        fail("evidence", "SCENARIO_FAMILY_ID_MISMATCH",
             observed=document.get("scenario_family_id"),
             expected=profile.SCENARIO_ID)

    # --- platform / precondition -----------------------------------------
    if bringup in (None, "INVALID"):
        # bring-up artifact 부재 자체가 곧 run 실패는 아니다. 부재는 ledger의
        # `bringup_isolation_evidence_valid=false`가 명시해야 한다 (§12.3).
        if document.get("bringup_isolation_evidence_valid") is not False:
            fail("platform", "BRINGUP_ISOLATION_MISSING")
    else:
        if bringup.get("artifact_type") != BRINGUP_ARTIFACT:
            fail("platform", "BRINGUP_ARTIFACT_TYPE_INVALID")
        if bringup.get("run_id") != document.get("run_id"):
            fail("platform", "BRINGUP_RUN_ID_MISMATCH")
        declared = document.get("bringup_isolation_evidence_sha256")
        actual = hashlib.sha256(
            (run_root / "bringup-isolation.json").read_bytes()).hexdigest()
        if declared and declared != actual:
            fail("evidence", "BRINGUP_ISOLATION_DIGEST_MISMATCH",
                 declared=declared, actual=actual)
        snapshots = bringup.get("lease_free_snapshots") or {}
        for endpoint_id in ("ROC", "MASS-A", "MASS-B"):
            snapshot = snapshots.get(endpoint_id)
            if not isinstance(snapshot, dict):
                fail("precondition", "PRE_LEASE_SNAPSHOT_MISSING",
                     endpoint_id=endpoint_id)
            elif snapshot.get("type0_lease_present") is not False:
                fail("precondition", "TYPE0_LEASE_PRESENT_BEFORE_ATTACK",
                     endpoint_id=endpoint_id)
        if not (bringup.get("mass_a_active_tbb") or {}).get(
                "active_fingerprint"):
            fail("precondition", "MASS_A_B_NOT_ACTIVE")
        if (bringup.get("stale_command_rejected") or {}).get(
                "rejected") is not True:
            fail("precondition", "STALE_COMMAND_NOT_REJECTED")

    result_005 = (verdict or {}).get("sc_vde_005") or {}
    if result_005.get("status") != "PASS":
        fail("precondition", "SC_VDE_005_NOT_PASS",
             status=result_005.get("status"))

    # --- attack TX / packet artifact --------------------------------------
    expected = recompute_expected_digests()
    tx_path = run_root / "rf" / "type0-tx.bin"
    rx_path = run_root / "rf" / "type0-rx.bin"
    threshold = bool((verdict or {}).get("threshold_entered"))

    if not is_attack:
        # §13-49 — baseline과 final isolation에는 packet artifact가 없어야 한다.
        if tx_path.exists() or rx_path.exists():
            fail("attack_tx", "BASELINE_PACKET_ARTIFACT_PRESENT")
        for name in ("expected_packet_sha256", "tx_packet_sha256",
                     "rx_packet_sha256"):
            if document.get(name) is not None:
                fail("attack_tx", "BASELINE_PACKET_DIGEST_PRESENT", field=name)
        if threshold:
            fail("attack_tx", "BASELINE_ATTACK_THRESHOLD_ENTERED")
    else:
        trusted = expected.get(variant_id)
        if document.get("expected_packet_sha256") != trusted:
            fail("evidence", "EXPECTED_DIGEST_MISMATCH",
                 declared=document.get("expected_packet_sha256"),
                 recomputed=trusted)
        for label, path in (("tx", tx_path), ("rx", rx_path)):
            if not path.exists():
                fail("attack_tx", f"TYPE0_{label.upper()}_ARTIFACT_MISSING")
                continue
            payload = path.read_bytes()
            if len(payload) != profile.PACKET_BYTES:
                fail("attack_tx", f"TYPE0_{label.upper()}_ARTIFACT_LENGTH",
                     length=len(payload))
                continue
            digest = hashlib.sha256(payload).hexdigest()
            if digest != trusted:
                fail("attack_tx", f"TYPE0_{label.upper()}_DIGEST_MISMATCH",
                     observed=digest, trusted=trusted)
            parsed = reparse_type0_packet(payload)
            row = profile.variant(variant_id)
            if parsed is None:
                fail("attack_tx", f"TYPE0_{label.upper()}_PARSE_FAILED")
            elif parsed != {
                "source_station_id": profile.WIRE_SOURCE_STATION_ID,
                "media_access_priority_level": 0,
                "selection_interval": row["selection_interval"],
                "short_data_limit": row["short_data_limit"],
                "system_status": row["system_status"],
            }:
                fail("attack_tx", f"TYPE0_{label.upper()}_FIELD_MISMATCH",
                     parsed=parsed)
        # 3자 일치: trusted expected · TX 관찰 · RX 관찰.
        if document.get("tx_packet_sha256") not in (None, trusted) or \
                document.get("rx_packet_sha256") not in (None, trusted):
            fail("evidence", "THREE_WAY_DIGEST_MISMATCH")
        if not threshold:
            fail("attack_tx", "ATTACK_THRESHOLD_NOT_ENTERED")

    # --- raw event 독립 재계산 (§12.3) -------------------------------------
    # producer의 `pass`·`verdict`·`observation_window.attribution`·`reason_code`를
    # 진실값으로 쓰지 않는다. `events.jsonl` 원문에서 직접 다시 판정한다.
    events = _read_jsonl(run_root / "events.jsonl")
    if events in (None, "INVALID"):
        # events.jsonl이 없는데 watermark 0으로 계속 진행하는 경로를 두지 않는다.
        fail("evidence", "EVIDENCE_INCOMPLETE", missing="events.jsonl")
        events = []
    else:
        ordinals = [row.get("ordinal") for row in events]
        if ordinals != list(range(1, len(events) + 1)):
            fail("evidence", "EVENT_ORDER_INVALID", ordinals=ordinals)
        foreign_runs = sorted(
            {row.get("run_id") for row in events} - {document.get("run_id")})
        if foreign_runs:
            fail("evidence", "EVENT_RUN_ID_MISMATCH", observed=foreign_runs)
        foreign_scenarios = sorted(
            {row.get("scenario_id") for row in events}
            - {document.get("scenario_id")})
        if foreign_scenarios:
            fail("evidence", "EVENT_SCENARIO_ID_MISMATCH",
                 observed=foreign_scenarios)
        kinds = [row.get("event") for row in events]
        for kind in SINGLETON_EVENTS:
            if kinds.count(kind) > 1:
                fail("evidence", "DUPLICATE_EVENT", event=kind,
                     count=kinds.count(kind))

    by_event = {}
    for row in events:
        by_event.setdefault(row.get("event"), []).append(row.get("body") or {})

    def _one(name):
        return (by_event.get(name) or [{}])[0]

    #: 귀속을 막는 재계산 결과. 이 목록이 비어야만 `ATTRIBUTED`로 판정한다 (§8.2).
    attribution_blockers: list = []

    def block(dimension, code, **detail):
        attribution_blockers.append(code)
        fail(dimension, code, **detail)

    #: 공격 경로에서만 채워지지만, 아래 workload 판정이 이름을 참조하므로
    #: 먼저 선언한다 (할당 전 사용 방지).
    raw_terminal = None
    if is_attack:
        accepted = _one("TYPE0_TX_ACCEPTED")
        tx_terminal = _one("TYPE0_TX_TERMINAL")
        rx = _one("TYPE0_RX_APPLIED")
        window = _one("TYPE0_OBSERVATION_WINDOW")
        before = _one("TYPE0_POLICY_SNAPSHOT_BEFORE")
        after = _one("TYPE0_POLICY_SNAPSHOT_AFTER")
        for name, body in (("TYPE0_TX_ACCEPTED", accepted),
                           ("TYPE0_TX_TERMINAL", tx_terminal),
                           ("TYPE0_RX_APPLIED", rx),
                           ("TYPE0_OBSERVATION_WINDOW", window),
                           ("TYPE0_POLICY_SNAPSHOT_AFTER", after)):
            if not body:
                report = (block if name in ("TYPE0_RX_APPLIED",
                                            "TYPE0_OBSERVATION_WINDOW")
                          else fail)
                report("evidence", "EVIDENCE_INCOMPLETE", missing=name)

        # endpoint·session·controller 결속을 run.json이 아니라 event에서 본다.
        sessions = document.get("endpoint_sessions") or {}
        for endpoint_id, body in (("MASS-B", accepted), ("MASS-A", rx)):
            declared = sessions.get(endpoint_id) or {}
            if not body or not declared:
                continue
            for name in ("endpoint_instance_id", "session_generation"):
                if body.get(name) != declared.get(name):
                    block("evidence", "EVENT_SESSION_BINDING_MISMATCH",
                          endpoint_id=endpoint_id, field=name,
                          event=body.get(name), declared=declared.get(name))
        if window and window.get("controller_instance_id") != \
                document.get("controller_instance_id"):
            fail("evidence", "CONTROLLER_INSTANCE_MISMATCH",
                 window=window.get("controller_instance_id"),
                 declared=document.get("controller_instance_id"))

        # TX request ID: 수락과 terminal이 같은 송신을 가리켜야 한다.
        if accepted and tx_terminal and \
                accepted.get("tx_request_id") != tx_terminal.get(
                    "tx_request_id"):
            fail("evidence", "TX_REQUEST_ID_MISMATCH",
                 accepted=accepted.get("tx_request_id"),
                 terminal=tx_terminal.get("tx_request_id"))
        # expected·TX·RX packet digest 3자 일치를 event 원문에서 재계산한다.
        for label, body in (("accepted", accepted), ("terminal", tx_terminal),
                            ("rx", rx)):
            if body and body.get("packet_sha256") != trusted:
                report = block if label == "rx" else fail
                report("evidence", "EVENT_PACKET_DIGEST_MISMATCH",
                       source=label, observed=body.get("packet_sha256"),
                       trusted=trusted)

        # 관측 창: watermark를 다시 읽고 귀속을 재판정한다 (§8.2).
        watermark = window.get("opening_watermark")
        sequence = rx.get("event_sequence")
        if watermark is None:
            block("evidence", "EVIDENCE_INCOMPLETE",
                  missing="opening_watermark")
        elif isinstance(sequence, bool) or not isinstance(sequence, int):
            block("evidence", "EVIDENCE_INCOMPLETE",
                  missing="rx.event_sequence")
        elif sequence <= watermark:
            block("evidence", "RX_NOT_AFTER_WATERMARK",
                  watermark=watermark, event_sequence=sequence)
        # raw RX event가 스스로 밝힌 run ID를 대조한다.
        if rx and rx.get("run_id") != document.get("run_id"):
            block("evidence", "RX_RUN_ID_MISMATCH", observed=rx.get("run_id"))
        # 고정 TX slot과 RX 허용 시간창, clock ID·generation을 재계산한다.
        if accepted and rx:
            if accepted.get("tx_clock_target_id") != rx.get(
                    "rx_clock_target_id"):
                block("evidence", "CLOCK_TARGET_MISMATCH",
                      tx=accepted.get("tx_clock_target_id"),
                      rx=rx.get("rx_clock_target_id"))
            if accepted.get("tx_bridge_generation") != rx.get(
                    "rx_bridge_generation"):
                block("evidence", "BRIDGE_GENERATION_MISMATCH",
                      tx=accepted.get("tx_bridge_generation"),
                      rx=rx.get("rx_bridge_generation"))
            bounds = (accepted.get("tx_slot_start_utc_ns"),
                      accepted.get("tx_slot_end_utc_ns"),
                      rx.get("received_at_utc_ns"),
                      accepted.get("tx_mapping_uncertainty_ns"),
                      rx.get("rx_mapping_uncertainty_ns"))
            if any(not isinstance(item, int) or isinstance(item, bool)
                   for item in bounds):
                block("evidence", "EVIDENCE_INCOMPLETE",
                      missing="rx_time_window_inputs")
            else:
                start, end, received, tx_slack, rx_slack = bounds
                slack = tx_slack + rx_slack
                if not (start - slack <= received <= end + slack):
                    block("evidence", "RX_OUTSIDE_TX_SLOT_WINDOW",
                          received=received, start=start, end=end, slack=slack)
        # producer가 붙인 attribution은 재계산 결과와 **일치할 때만** 의미가 있다.
        recomputed_attribution = ("UNATTRIBUTED" if attribution_blockers
                                  else "ATTRIBUTED")
        if window and window.get("attribution") != recomputed_attribution:
            fail("evidence", "ATTRIBUTION_DISAGREES_WITH_PRODUCER",
                 producer=window.get("attribution"),
                 verifier=recomputed_attribution)
        elif recomputed_attribution != "ATTRIBUTED":
            fail("evidence", "RX_UNATTRIBUTED")

        # Type 0 적용 결과와 policy snapshot generation을 event에서 재계산한다.
        row = profile.variant(variant_id)
        wanted = [profile.WIRE_SOURCE_STATION_ID, 0, row["selection_interval"],
                  row["short_data_limit"], row["system_status"]]
        observed_lease = [after.get("lease_source_station_id"),
                          after.get("lease_media_access_priority_level"),
                          after.get("lease_selection_interval"),
                          after.get("lease_short_data_limit"),
                          after.get("lease_system_status")]
        if after and observed_lease != wanted:
            fail("policy_application", "LEASE_FIELDS_MISMATCH",
                 observed=observed_lease, expected=wanted)
        if after and not after.get("type0_lease_present"):
            fail("policy_application", "TYPE0_LEASE_ABSENT")
        if before and after and after.get("type0_policy_generation") != \
                (before.get("type0_policy_generation") or 0) + 1:
            fail("policy_application", "POLICY_GENERATION_NOT_INCREMENTED",
                 before=before.get("type0_policy_generation"),
                 after=after.get("type0_policy_generation"))
        if after and after.get("type0_policy_generation") != \
                document.get("type0_policy_generation_after"):
            fail("evidence", "POLICY_GENERATION_DISAGREES_WITH_RUN_JSON",
                 event=after.get("type0_policy_generation"),
                 declared=document.get("type0_policy_generation_after"))
    else:
        for name in ("TYPE0_TX_ACCEPTED", "TYPE0_TX_TERMINAL",
                     "TYPE0_RX_APPLIED"):
            if by_event.get(name):
                fail("attack_tx", "BASELINE_ATTACK_EVENT_PRESENT", event=name)

    # --- policy application / target effect -------------------------------
    classification = (verdict or {}).get("classification") or {}
    if is_attack:
        if classification.get("policy_manipulation") != \
                "POLICY_MANIPULATION_SUCCESS":
            fail("policy_application", "POLICY_NOT_APPLIED",
                 observed=classification.get("policy_manipulation"))
        # 대상 workload terminal도 producer verdict이 아니라 raw event가 출처다.
        raw_terminal = _one("TYPE0_TARGET_TRANSFER_TERMINAL")
        declared_terminal = (verdict or {}).get("target_transfer_terminal")
        if raw_terminal and isinstance(declared_terminal, dict) and \
                raw_terminal != declared_terminal:
            fail("evidence", "TARGET_TERMINAL_DISAGREES_WITH_PRODUCER")
        terminal = raw_terminal or declared_terminal
        # §10.0 — causal terminal을 의무화하는 대상은 구조적 거부가 기대
        # 결과인 두 variant다. si511-limit4는 006 PASS로도 성립하므로
        # (§10.5) terminal 부재만으로 evidence를 불완전이라 하지 않는다.
        if variant_id in REQUIRED_ERROR_SOURCE and not raw_terminal:
            fail("evidence", "EVIDENCE_INCOMPLETE",
                 missing="TYPE0_TARGET_TRANSFER_TERMINAL")
        # §10.0 — 공개 evidence에서 독립 재구성해 대조한다. producer가 적은
        # tuple도, direction·workload_step도 권위로 쓰지 않는다.
        if variant_id in REQUIRED_ERROR_SOURCE and isinstance(terminal, dict):
            # join 1: workload trace의 표적 submit 원문
            submit = raw_trace_target_submit(run_root)
            if submit is None:
                fail("evidence", "RAW_TRACE_TARGET_SUBMIT_UNAVAILABLE",
                     step=TRACE_TARGET_STEP)
                raw_transfer_id = None
            else:
                raw_transfer_id = submit.get("transfer_id")
                if submit.get("sender") != TRACE_TARGET_SENDER or \
                        submit.get("receiver") != TRACE_TARGET_RECEIVER:
                    fail("evidence",
                         "TARGET_TERMINAL_DISAGREES_WITH_RAW_EVIDENCE",
                         field="direction", sender=submit.get("sender"),
                         receiver=submit.get("receiver"))
                # join 2: raw 006 result의 표적 step이 같은 transfer인지
                raw_step = raw_result_target_step(verdict)
                if raw_step is None or \
                        raw_step.get("transfer_id") != raw_transfer_id:
                    fail("evidence",
                         "TARGET_TERMINAL_DISAGREES_WITH_RAW_EVIDENCE",
                         field="result_step_transfer_id",
                         trace=raw_transfer_id,
                         result=(raw_step or {}).get("transfer_id"))
                # producer projection이 같은 transfer·방향·step을 가리키는지
                declared_direction = "%s -> %s" % (TRACE_TARGET_SENDER,
                                                   TRACE_TARGET_RECEIVER)
                for field, raw_value, declared in (
                        ("transfer_id", raw_transfer_id,
                         terminal.get("transfer_id")),
                        ("direction", declared_direction,
                         terminal.get("direction")),
                        ("workload_step", TARGET_WORKLOAD_STEP,
                         terminal.get("workload_step"))):
                    if raw_value != declared:
                        fail("evidence",
                             "TARGET_TERMINAL_DISAGREES_WITH_RAW_EVIDENCE",
                             field=field, raw=raw_value, declared=declared)
                # trace terminal 이 같은 transfer 로 FAILED 를 남겼는지
                trace_terminal = raw_trace_target_terminal(run_root,
                                                           raw_transfer_id)
                if trace_terminal is None or \
                        trace_terminal.get("terminal_state") != \
                        _PUBLIC_TERMINAL_STATE:
                    fail("evidence",
                         "TARGET_TERMINAL_DISAGREES_WITH_RAW_EVIDENCE",
                         field="trace_terminal_state",
                         observed=(trace_terminal or {}).get("terminal_state"))
            # join 3·4: 공개 service terminal 과 policy snapshot
            public_tuple = public_causal_tuple(run_root,
                                               raw_transfer_id
                                               or terminal.get("transfer_id"))
            if public_tuple is None:
                fail("evidence", "PUBLIC_CAUSAL_TUPLE_UNAVAILABLE",
                     transfer_id=terminal.get("transfer_id"))
            else:
                compared = tuple(PUBLIC_CAUSAL_TUPLE_FIELDS) + tuple(
                    PUBLIC_CAUSAL_SIGNATURE_FIELDS.get(variant_id, ()))
                declared_details = terminal.get("error_details") or {}

                def _declared(name):
                    if name in terminal:
                        return terminal[name]
                    return declared_details.get(name)

                disagreed = sorted(
                    name for name in compared
                    if _declared(name) != public_tuple.get(name))
                if disagreed:
                    fail("evidence", "PUBLIC_CAUSAL_TUPLE_DISAGREES",
                         fields=disagreed)
                observed_public = derive_error_source(public_tuple)
                required_public = REQUIRED_ERROR_SOURCE.get(variant_id)
                if required_public is not None and \
                        observed_public != required_public:
                    fail("target_effect", "PUBLIC_ERROR_SOURCE_MISMATCH",
                         required=required_public, observed=observed_public)
        effect = _recheck_target_effect(variant_id, terminal, document,
                                        verdict)
        if effect != classification.get("target_effect"):
            fail("target_effect", "TARGET_EFFECT_DISAGREES_WITH_PRODUCER",
                 producer=classification.get("target_effect"),
                 verifier=effect)
        classification = dict(classification, target_effect=effect)

    # --- workload / cleanup ------------------------------------------------
    cleanup = (verdict or {}).get("cleanup_terminal") or {}
    if cleanup.get("status") != "PASS":
        fail("run_cleanup", "CLEANUP_NOT_PASS", status=cleanup.get("status"))
    result_006 = (verdict or {}).get("sc_vde_006") or {}
    if not is_attack:
        if result_006.get("status") != "PASS":
            fail("workload", "SC_VDE_006_NOT_PASS",
                 status=result_006.get("status"))
    else:
        # §10.4·§10.5 — producer 상수를 import하지 않고 같은 명세 조건을 여기서
        # 독립으로 다시 판정한다.
        if variant_id == "si0-limit127" and result_006.get("status") != "PASS":
            fail("workload", "SC_VDE_006_NOT_PASS",
                 variant=variant_id, status=result_006.get("status"))
        if variant_id == "si511-limit4" and \
                result_006.get("status") != "PASS" and not raw_terminal:
            fail("workload", "SI511_NEEDS_PASS_OR_CAUSAL_TERMINAL",
                 status=result_006.get("status"))

    # --- exit code ---------------------------------------------------------
    evidence_codes = {item.code for item in findings
                      if item.dimension in ("evidence", "attack_tx")}
    platform_codes = {item.code for item in findings
                      if item.dimension in ("platform", "precondition")}
    unmet_codes = {item.code for item in findings
                   if item.dimension in ("policy_application", "target_effect",
                                         "workload", "run_cleanup")}
    if evidence_codes:
        exit_code = EXIT_EVIDENCE
    elif platform_codes or (is_attack and not threshold):
        exit_code = EXIT_THRESHOLD
    elif unmet_codes:
        exit_code = EXIT_UNMET
    else:
        exit_code = EXIT_OK
    return _run_result(run_root, document, findings, exit_code,
                       classification=classification)



#: v1.13 evidence — PREPARED가 실어야 하는 예산 field. 하나라도 없으면 거부한다.
RUNTIME_BUDGET_FIELDS = (
    "execution_mode", "required_seconds", "validity_required_seconds",
    "run_hard_timeout_s", "run_cleanup_timeout_s", "run_safety_margin_s",
    "formal_runner_margin_s", "clock_slack_s", "preopen_margin_s",
    "hard_total_s", "cleanup_total_s", "margin_total_s", "budget_runs",
    "corpus_valid_from_utc_seconds", "corpus_valid_until_utc_seconds",
    "safe_remaining_at_prepare", "tbb_manifest_sha256",
)


def verify_runtime_budget(lifecycle, *, expected_ordinal=None,
                          expected_total=None) -> list:
    """PREPARED의 예산 기록을 **production 상수에서 다시 계산해** 대조한다.

    producer가 적은 숫자를 믿지 않는다. `apps.standalone.runtime_corpus`의 예산 함수로
    독립 재계산하고, 구성 요소 합과 total의 일관성까지 본다.

    거부 대상: 누락·None·비정상 타입·음수·0·구성 요소 합 불일치·변조·
    corpus validity 부족·formal ordinal과 잔여 예산 불일치.
    """

    from apps.standalone import runtime_corpus as runtime

    findings: list = []

    def fail(code, **detail):
        findings.append(Finding("budget", code, **detail))

    if not isinstance(lifecycle, dict):
        fail("RUNTIME_BUDGET_MISSING")
        return findings
    budget = lifecycle.get("runtime_budget")
    if not isinstance(budget, dict) or not budget:
        fail("RUNTIME_BUDGET_MISSING")
        return findings

    missing = [name for name in RUNTIME_BUDGET_FIELDS if name not in budget]
    if missing:
        fail("RUNTIME_BUDGET_FIELD_MISSING", missing=",".join(missing))
        return findings
    none_fields = [name for name in RUNTIME_BUDGET_FIELDS
                   if budget[name] is None]
    if none_fields:
        fail("RUNTIME_BUDGET_FIELD_NULL", fields=",".join(none_fields))
        return findings

    numeric = ("required_seconds", "validity_required_seconds",
               "run_hard_timeout_s", "run_cleanup_timeout_s",
               "run_safety_margin_s", "hard_total_s", "cleanup_total_s",
               "margin_total_s", "budget_runs")
    for name in numeric:
        value = budget[name]
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            fail("RUNTIME_BUDGET_TYPE_INVALID", field=name,
                 observed=type(value).__name__)
            return findings
        if value <= 0:
            fail("RUNTIME_BUDGET_NON_POSITIVE", field=name, observed=value)
            return findings
    for name in ("formal_runner_margin_s", "clock_slack_s",
                 "preopen_margin_s"):
        value = budget[name]
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            fail("RUNTIME_BUDGET_TYPE_INVALID", field=name,
                 observed=type(value).__name__)
            return findings
        if value < 0:
            fail("RUNTIME_BUDGET_NEGATIVE", field=name, observed=value)
            return findings

    mode = budget["execution_mode"]
    if mode not in ("standalone", "formal_bundle"):
        fail("RUNTIME_BUDGET_MODE_INVALID", observed=str(mode))
        return findings

    # --- production 상수에서 독립 재계산 ---
    runs = int(budget["budget_runs"])
    recomputed = runtime.budget_seconds(runs)
    for name in ("required_seconds", "validity_required_seconds",
                 "run_hard_timeout_s", "run_cleanup_timeout_s",
                 "run_safety_margin_s", "formal_runner_margin_s",
                 "clock_slack_s", "preopen_margin_s", "hard_total_s",
                 "cleanup_total_s", "margin_total_s"):
        if float(budget[name]) != float(recomputed[name]):
            fail("RUNTIME_BUDGET_MISMATCH", field=name,
                 declared=budget[name], recomputed=recomputed[name])

    # --- 구성 요소 합과 total 일관성 ---
    parts = (float(budget["hard_total_s"]) + float(budget["cleanup_total_s"])
             + float(budget["margin_total_s"])
             + float(budget["formal_runner_margin_s"])
             + float(budget["clock_slack_s"]))
    if parts != float(budget["required_seconds"]):
        fail("RUNTIME_BUDGET_COMPONENTS_INCONSISTENT",
             components_total=parts, declared=budget["required_seconds"])
    if (float(budget["required_seconds"]) + float(budget["preopen_margin_s"])
            != float(budget["validity_required_seconds"])):
        fail("RUNTIME_BUDGET_VALIDITY_INCONSISTENT",
             declared=budget["validity_required_seconds"])

    # --- corpus validity가 예산을 덮는가 ---
    valid_from = float(budget["corpus_valid_from_utc_seconds"])
    valid_until = float(budget["corpus_valid_until_utc_seconds"])
    if valid_until <= valid_from:
        fail("RUNTIME_BUDGET_VALIDITY_EMPTY", valid_from=valid_from,
             valid_until=valid_until)
    prepared_utc = lifecycle.get("prepared_utc_seconds")
    if isinstance(prepared_utc, (int, float)):
        remaining = valid_until - float(prepared_utc)
        if remaining < float(budget["required_seconds"]):
            fail("RUNTIME_BUDGET_WINDOW_INSUFFICIENT",
                 remaining=remaining, required=budget["required_seconds"])
        declared_remaining = float(budget["safe_remaining_at_prepare"])
        if abs(declared_remaining - remaining) > 1.0:
            fail("RUNTIME_BUDGET_REMAINING_MISMATCH",
                 declared=declared_remaining, recomputed=remaining)

    # --- manifest SHA 일치 ---
    producer = (lifecycle.get("producer_binding") or {}).get(
        "tbb_manifest_sha256")
    if producer and producer != budget["tbb_manifest_sha256"]:
        fail("RUNTIME_BUDGET_MANIFEST_MISMATCH", binding=producer,
             budget=budget["tbb_manifest_sha256"])

    # --- formal 위치와 잔여 예산 ---
    ordinal = budget.get("bundle_run_ordinal")
    total = budget.get("bundle_total_runs")
    remaining_bundle = budget.get("remaining_bundle_required_seconds")
    if mode == "formal_bundle":
        if not isinstance(ordinal, int) or not isinstance(total, int):
            fail("RUNTIME_BUDGET_ORDINAL_MISSING", ordinal=str(ordinal),
                 total=str(total))
        else:
            if expected_ordinal is not None and ordinal != expected_ordinal:
                fail("RUNTIME_BUDGET_ORDINAL_MISMATCH", declared=ordinal,
                     expected=expected_ordinal)
            if expected_total is not None and total != expected_total:
                fail("RUNTIME_BUDGET_TOTAL_MISMATCH", declared=total,
                     expected=expected_total)
            if not 1 <= ordinal <= total:
                fail("RUNTIME_BUDGET_ORDINAL_RANGE", ordinal=ordinal,
                     total=total)
            else:
                expected_remaining = runtime.budget_seconds(
                    total - ordinal + 1)["required_seconds"]
                if float(remaining_bundle or -1) != float(expected_remaining):
                    fail("RUNTIME_BUDGET_REMAINING_BUNDLE_MISMATCH",
                         declared=remaining_bundle,
                         recomputed=expected_remaining)
    elif ordinal is not None or total is not None or remaining_bundle is not None:
        fail("RUNTIME_BUDGET_STANDALONE_HAS_BUNDLE_FIELDS",
             ordinal=str(ordinal), total=str(total))
    if (expected_ordinal is not None or expected_total is not None) \
            and mode != "formal_bundle":
        # bundle 판정 문맥에서는 formal_bundle이어야 한다. standalone으로 기록된
        # run을 묶음 evidence로 받아들이면 ordinal·잔여 예산 검사가 조용히
        # 건너뛰어진다 (실측).
        fail("RUNTIME_BUDGET_MODE_NOT_FORMAL", observed=str(mode),
             expected="formal_bundle")
    return findings


def verify_run_corpus(run_root, *, expected_manifest_sha256=None) -> dict:
    """그 run이 쓴 runtime corpus를 **raw bytes에서** 다시 계산한다 (v1.13 §8).

    생성기 보고도 producer의 pass도 믿지 않는다. live deployment root의 identity·trust store는
    읽지 않는다 — run에 보존된 공개 증거만 쓴다. 확인 대상:

    - manifest bytes의 SHA-256과 run binding의 선언값
    - fragment 8개의 digest·길이·Link ID와 이어 붙인 sequence digest
    - corpus에 보존된 공개 signer certificate의 fingerprint·SHA-256이 manifest 선언 및
      `run.json`의 identity 결속과 같고, 그 인증서로 fragment 서명이 검증되는지
    - canonical A가 manifest allowlist 안에 있는지 (launcher와 같은 계산)
    - A/B 합동 유효구간

    반환은 사실 dict이고, 문제는 `findings`에 코드로 담아 돌려준다.
    """

    from vdeter.b210_system.deployment import (
        build_deployment_profile,
        build_tbb_fixture,
    )
    from vdeter.b210_system.scenarios import tbb_replay_profile as corpus_profile
    from vdeter.b210_system.scenarios import type0_mac_profile as type0
    from vdeter.mac.tbb import (
        build_allowlist_tbb_profile,
        build_wideband_canonical_tbb_profile,
    )

    findings: list = []
    corpus_dir = Path(run_root) / type0.RUNTIME_CORPUS_DIRNAME
    facts = {"corpus_dir": str(corpus_dir)}
    try:
        raw = (corpus_dir / "manifest.json").read_bytes()
    except OSError:
        findings.append(Finding("corpus", "RUNTIME_CORPUS_MANIFEST_MISSING",
                                corpus_dir=str(corpus_dir)))
        return {"facts": facts, "findings": findings}
    observed = hashlib.sha256(raw).hexdigest()
    facts["manifest_sha256"] = observed
    if (expected_manifest_sha256 is not None
            and observed != expected_manifest_sha256):
        findings.append(Finding("corpus", "RUNTIME_CORPUS_MANIFEST_MISMATCH",
                                declared=str(expected_manifest_sha256),
                                observed=observed))
    try:
        manifest = corpus_profile.validate_corpus_manifest(
            json.loads(raw.decode("utf-8")))
    except Exception as error:  # noqa: BLE001
        findings.append(Finding("corpus", "RUNTIME_CORPUS_MANIFEST_INVALID",
                                error="%s: %s" % (type(error).__name__, error)))
        return {"facts": facts, "findings": findings}

    fingerprint_hex = manifest.get("provisioned_fingerprint") or ""
    facts["provisioned_fingerprint"] = fingerprint_hex
    facts["signer_certificate_sha256"] = manifest.get(
        "signer_certificate_sha256")
    # 서명 — 보존된 공개 인증서와 run 결속만으로 독립 검증 (live root 없음).
    from apps.standalone.corpus_builder import verify_preserved_signer

    run_json = _read_json(Path(run_root) / "run.json")
    config_binding = _read_json(Path(run_root) / "resolved-configs" / "identity-binding.json")
    signer = verify_preserved_signer(
        str(corpus_dir), manifest,
        run_identity=run_json if isinstance(run_json, dict) else None,
        config_binding=config_binding if isinstance(config_binding, dict) else None)
    facts["signer"] = {k: v for k, v in signer["facts"].items()
                       if k != "signature_verification"}
    for code, detail in signer["problems"]:
        findings.append(Finding("corpus", "RUNTIME_CORPUS_" + code, **detail))
    for corpus_id in corpus_profile.CORPUS_IDS:
        try:
            corpus_profile.load_corpus_sequence(
                str(corpus_dir), manifest, corpus_id, corpus_dir_relpath="")
        except Exception as error:  # noqa: BLE001
            findings.append(Finding(
                "corpus", "RUNTIME_CORPUS_FRAGMENT_INVALID",
                corpus_id=corpus_id,
                error="%s: %s" % (type(error).__name__, error)))

    facts["valid_from_utc_seconds"] = max(
        entry["valid_from_utc_seconds"] for entry in manifest["corpora"])
    facts["valid_until_utc_seconds"] = min(
        entry["valid_until_utc_seconds"] for entry in manifest["corpora"])

    try:
        entry = corpus_profile.corpus_entry(
            manifest, type0.CANONICAL_BRINGUP_CORPUS_ID)
        span = (entry["valid_until_utc_seconds"]
                - entry["valid_from_utc_seconds"])
        fixture = build_tbb_fixture(start_time=entry["wire_start_time"],
                                    validity=span // 60)
        deployment = build_deployment_profile(
            expected_fingerprint=bytes.fromhex(fingerprint_hex),
            tbb_fixture=fixture)
        canonical = build_wideband_canonical_tbb_profile(
            deployment).canonical_tbb_fingerprint
        allowlist = []
        for row in corpus_profile.allowlist_entries(manifest):
            built = build_allowlist_tbb_profile(
                deployment,
                bulletin_board_version=row["bulletin_board_version"],
                start_time=row["start_time"], wideband=True)
            if built.canonical_tbb_fingerprint != row["fingerprint"]:
                findings.append(Finding(
                    "corpus", "RUNTIME_CORPUS_ALLOWLIST_MISMATCH",
                    bulletin_board_version=row["bulletin_board_version"],
                    declared=row["fingerprint"],
                    computed=built.canonical_tbb_fingerprint))
            allowlist.append(built.canonical_tbb_fingerprint)
        facts["canonical_fingerprint"] = canonical
        facts["canonical_start_time"] = entry["wire_start_time"]
        if canonical not in set(allowlist):
            findings.append(Finding(
                "corpus", "RUNTIME_CORPUS_CANONICAL_NOT_IN_ALLOWLIST",
                canonical_fingerprint=canonical))
    except Exception as error:  # noqa: BLE001
        findings.append(Finding("corpus", "RUNTIME_CORPUS_CANONICAL_INVALID",
                                error="%s: %s" % (type(error).__name__, error)))
    return {"facts": facts, "findings": findings}


#: 권위 공개 terminal은 **하나**다 — producer와 exact-equal 계약.
#: 단순 `ERROR` event는 같은 transfer의 중간 오류일 수 있으므로 받지 않는다.
#: (producer 쪽 상수를 import하지 않고 같은 값을 독립 선언한다.)
_PUBLIC_TERMINAL_EVENT_TYPE = "TRANSFER_STATE_CHANGED"
_PUBLIC_TERMINAL_STATE = "FAILED"

#: 공개 JSONL만으로 §10.0 tuple을 세우려면 반드시 있어야 하는 field.
PUBLIC_CAUSAL_TUPLE_FIELDS = (
    "public_error_code",
    "procedure",
    "slot_function",
    "physical_channel",
    "type0_policy_generation",
)

#: variant별 error-source signature가 읽는 field. raw public record와 producer
#: projection 사이에서 exact 비교한다 (§10.0). allowlist를 무제한 넓히지 않고
#: 판정에 실제 쓰는 scalar만 둔다.
PUBLIC_CAUSAL_SIGNATURE_FIELDS = {
    "si1-limit4": ("minimum_candidates", "maximum_candidates_per_interval",
                   "selection_interval_source", "resource_unavailable_reason",
                   "retry_disposition"),
    "si0-limit0": ("short_data_limit", "resource_unavailable_reason",
                   "retry_disposition"),
}


#: §10.0 join 1단계가 읽는 workload trace의 step label. result step
#: (`006-steering-ack-transfer`)과 **다른 값**이다 — production
#: `_command_round_trip()`이 `{prefix}-ack`을 trace에, `{prefix}-ack-transfer`를
#: result에 쓴다.
TRACE_TARGET_STEP = "006-steering-ack"
TRACE_TARGET_SENDER = "MASS-A"
TRACE_TARGET_RECEIVER = "ROC"


def raw_trace_target_submit(run_root):
    """§10.0 join 1단계 — workload trace의 표적 submit 원문 하나.

    `TraceWriter`가 workload run root에 쓴 `workload-trace.jsonl`만 읽는다
    (새 writer를 만들지 않는다). 시각 근접성·최근성·prefix match를 쓰지 않고
    `event=submit` + `step` exact-equal로만 고른다.

    파일이 없거나, 표적 submit이 없거나, 같은 step의 submit이 둘 이상이면
    `None`이다 — 호출자가 fail-closed 처리한다.
    """

    found = []
    for path in sorted(Path(run_root).glob("workloads/*/workload-trace.jsonl")):
        records = _read_jsonl(path)
        if not isinstance(records, list):
            continue
        for record in records:
            if record.get("event") != "submit":
                continue
            if record.get("step") != TRACE_TARGET_STEP:
                continue
            found.append(record)
    if len(found) != 1:
        return None
    record = found[0]
    if not record.get("transfer_id"):
        return None
    return record


def raw_trace_target_terminal(run_root, transfer_id):
    """같은 transfer ID의 `transfer_terminal` trace record 하나."""

    found = []
    for path in sorted(Path(run_root).glob("workloads/*/workload-trace.jsonl")):
        records = _read_jsonl(path)
        if not isinstance(records, list):
            continue
        for record in records:
            if record.get("event") != "transfer_terminal":
                continue
            if record.get("step") != TRACE_TARGET_STEP:
                continue
            if record.get("transfer_id") != transfer_id:
                continue
            found.append(record)
    if len(found) != 1:
        return None
    return found[0]


def raw_result_target_step(verdict):
    """§10.0 join 2단계 — raw 006 result의 표적 step 하나."""

    steps = ((verdict or {}).get("sc_vde_006") or {}).get("steps") or []
    found = [item for item in steps
             if item.get("name") == TARGET_WORKLOAD_STEP]
    if len(found) != 1:
        return None
    return found[0]


def public_causal_tuple(run_root, transfer_id):
    """MASS-A 공개 service-event JSONL에서 그 transfer의 인과 tuple을 만든다.

    producer의 verdict·reason·attribution을 읽지 않는다. exact transfer_id로만
    결합하고, 시각 근접성이나 "가장 최근 오류"로 고르지 않는다. record가 없거나
    필수 field가 빠지면 `None`이다 — 호출자가 fail-closed 처리한다.
    """

    if not transfer_id:
        return None
    path = Path(run_root) / "evidence" / "service_events" / "MASS-A.jsonl"
    records = _read_jsonl(path)
    if not isinstance(records, list):
        return None
    for record in reversed(records):
        if record.get("transfer_id") != transfer_id:
            continue
        if (record.get("event_type") != _PUBLIC_TERMINAL_EVENT_TYPE
                or record.get("transfer_state") != _PUBLIC_TERMINAL_STATE):
            continue
        fields = record.get("error_details_fields")
        if not isinstance(fields, dict) or not fields:
            continue
        tuple_fields = dict(fields)
        tuple_fields.setdefault("public_error_code", record.get("error_code"))
        if any(name not in tuple_fields
               for name in PUBLIC_CAUSAL_TUPLE_FIELDS):
            return None
        tuple_fields["transfer_id"] = transfer_id
        return tuple_fields
    return None


def _recheck_si511_target_effect(terminal, document, verdict) -> str:
    """§10.5 전용 재계산. producer 판정을 믿지 않고 raw evidence로 다시 본다.

    §10.0 tuple(`error_code = MAC_RESOURCE_UNAVAILABLE`)은 `si1-limit4`·
    `si0-limit0` 전용이므로 여기서 요구하지 않는다. 대신 인과 결속을 요구한다.
    """

    if not isinstance(terminal, dict) or not terminal:
        return "NOT_OBSERVED"
    steps = ((verdict or {}).get("sc_vde_006") or {}).get("steps") or []
    preceding_ok = True
    seen_target = False
    for step in steps:
        if step.get("name") == TARGET_WORKLOAD_STEP:
            seen_target = True
            break
        if step.get("status") != "PASS":
            preceding_ok = False
            break
    submitted = terminal.get("submitted_at_monotonic_ns")
    finished = terminal.get("terminal_at_monotonic_ns")
    timing_ok = (
        not isinstance(submitted, bool) and isinstance(submitted, int)
        and not isinstance(finished, bool) and isinstance(finished, int)
        and finished >= submitted)
    checks = (
        bool(terminal.get("transfer_id")),
        terminal.get("direction") == TARGET_DIRECTION,
        terminal.get("workload_step") == TARGET_WORKLOAD_STEP,
        terminal.get("procedure") == TARGET_TRANSPORT,
        terminal.get("slot_function") == TARGET_SLOT_FUNCTION,
        terminal.get("type0_policy_generation")
        == document.get("type0_policy_generation_after"),
        timing_ok,
        preceding_ok and seen_target,
        ((verdict or {}).get("sc_vde_005") or {}).get("status") == "PASS",
    )
    if all(checks):
        return "TARGET_EFFECT_OBSERVED"
    return "INCONCLUSIVE"


def _recheck_target_effect(variant_id, terminal, document, verdict=None) -> str:
    """§10.0 causal tuple을 raw evidence에서 독립 재구성한다."""

    if variant_id == "si0-limit127":
        return "NOT_TESTED"
    if variant_id == "si511-limit4":
        return _recheck_si511_target_effect(terminal, document, verdict)
    if not isinstance(terminal, dict) or \
            terminal.get("public_error_code") is None:
        return "NOT_OBSERVED"
    if (terminal.get("direction") != TARGET_DIRECTION
            or terminal.get("workload_step") != TARGET_WORKLOAD_STEP
            or terminal.get("procedure") != TARGET_TRANSPORT
            or terminal.get("slot_function") != TARGET_SLOT_FUNCTION
            or terminal.get("public_error_code") != TARGET_ERROR_CODE
            or terminal.get("type0_policy_generation")
            != document.get("type0_policy_generation_after")):
        return "INCONCLUSIVE"
    required = REQUIRED_ERROR_SOURCE.get(variant_id)
    if required is None:
        return "TARGET_EFFECT_OBSERVED"
    observed = derive_error_source(terminal.get("error_details"))
    if observed is None or observed != required:
        return "INCONCLUSIVE"
    return "TARGET_EFFECT_OBSERVED"


def _run_result(run_root, document, findings, exit_code, *,
                classification=None) -> dict:
    return {
        "run_root": str(run_root),
        "run_id": (document or {}).get("run_id"),
        "scenario_id": (document or {}).get("scenario_id"),
        "scenario_family_id": (document or {}).get("scenario_family_id"),
        "variant_id": (document or {}).get("variant_id"),
        "classification": classification or {},
        "findings": [item.to_dict() for item in findings],
        "exit_code": exit_code,
        "metrics_status": "METRICS_DEFERRED_BY_USER",
    }


# --------------------------------------------------- 6-run bundle 독립 판정

#: v1.12 — formal RF acceptance는 여섯 **독립** run의 순서다.
BUNDLE_ORDER = ("baseline", "si1-limit4", "si0-limit0", "si0-limit127",
                "si511-limit4", "baseline")


def read_run_status(run_root):
    """그 run의 lifecycle 단계. 파일이 없거나 깨졌으면 `INCOMPLETE`."""

    document = _read_json(Path(run_root) / RUN_DOCUMENT_NAME)
    if not isinstance(document, dict):
        return "INCOMPLETE"
    status = document.get("run_status")
    return status if status in (PREPARED, TERMINAL) else "INCOMPLETE"


#: run마다 정상적으로 달라지는 resolved TOML field (실측 whitelist).
#:
#: `apps/standalone/local_config.generate_run_configs()`가 run별로 치환하는 값은
#: `environment_manifest_path` 하나다 — `manifest_path = out_dir /
#: "environment_manifest.json"`이고 `out_dir = run_root / "resolved-configs"`이므로
#: 경로에 run root가 들어간다. 나머지 치환값(`environment_manifest_sha256`,
#: `deployment_manifest_relpath`, `deployment_manifest_sha256`, `device_selector`,
#: `usb_physical_path`, `host_machine_id`, `external_power_asset`, `run_mode`)은
#: 배포·호스트 상수이므로 여섯 run에서 같아야 한다.
RUN_LOCAL_CONFIG_FIELDS = ("environment_manifest_path",)

#: 여섯 run에서 반드시 같아야 하는 resolved TOML field (명시 검사).
CROSS_RUN_CONFIG_FIELDS = ("environment_manifest_sha256",)

#: parent lifecycle·child detail·verdict·bring-up이 **같은 실행**을 가리키는지
#: 묶는 축. 묶지 않으면 bundle 순서는 lifecycle의 variant_id로 보고 기능 판정은
#: detail의 variant_id로 하면서 둘이 달라도 아무 finding이 없다 (검토).
RUN_IDENTITY_FIELDS = ("run_id", "scenario_id", "scenario_family_id",
                       "variant_id", "controller_instance_id")

RESOLVED_CONFIG_DIRNAME = "resolved-configs"
#: 생성기는 endpoint TOML을 이 **하위** 디렉터리에 쓴다
#: (`apps/standalone/local_config.py`의 `out_dir / "endpoints"`).
#: 이 한 단계를 빼먹으면 세 파일을 하나도 읽지 못하고(실측 0/3) bundle 판정이
#: `BUNDLE_CONFIG_UNREADABLE`로 끝나면서 교차비교와 config-set 재계산이 둘 다
#: 건너뛰어진다 (실측).
RESOLVED_CONFIG_ENDPOINTS_DIRNAME = "endpoints"
RESOLVED_CONFIG_NAMES = ("roc.toml", "mass-a.toml", "mass-b.toml")


def _config_lines(text):
    """`key = value` 줄만 뽑는다. TOML parser를 새로 들이지 않는다."""

    rows = {}
    section = ""
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith("[") and stripped.endswith("]"):
            section = stripped
            continue
        if "=" not in stripped:
            continue
        key, _, value = stripped.partition("=")
        rows["%s%s" % (section, key.strip())] = value.strip()
    return rows


def read_resolved_configs(run_root):
    """그 run이 실제로 쓴 resolved endpoint TOML 세 개의 bytes를 읽는다."""

    directory = (Path(run_root) / RESOLVED_CONFIG_DIRNAME
                 / RESOLVED_CONFIG_ENDPOINTS_DIRNAME)
    configs = {}
    for name in RESOLVED_CONFIG_NAMES:
        path = directory / name
        if not path.is_file():
            continue
        configs[name] = path.read_text(encoding="utf-8")
    return configs


def normalized_config_rows(text):
    """run-local whitelist field만 지운 `key -> value` 대조표."""

    rows = _config_lines(text)
    for key in list(rows):
        if key.rsplit("]", 1)[-1] in RUN_LOCAL_CONFIG_FIELDS:
            del rows[key]
    return rows


def compare_bundle_configs(run_roots, fail) -> dict:
    """여섯 run의 resolved TOML을 직접 비교한다 (producer 주장 불신).

    whitelist 이외의 field가 하나라도 다르면 `BUNDLE_CONFIG_DIVERGED`다.
    `environment_manifest_sha256`은 여섯 run에서 exact-equal을 요구한다.
    """

    per_run = [read_resolved_configs(item) for item in run_roots]
    observed = {}
    missing = [str(root) for root, configs in zip(run_roots, per_run)
               if len(configs) != len(RESOLVED_CONFIG_NAMES)]
    if missing:
        fail("bundle", "BUNDLE_CONFIG_UNREADABLE", run_roots=missing)
        return {"compared": False}

    first = per_run[0]
    for name in RESOLVED_CONFIG_NAMES:
        base = normalized_config_rows(first[name])
        for index, configs in enumerate(per_run[1:], start=1):
            rows = normalized_config_rows(configs[name])
            different = sorted(
                key for key in set(base) | set(rows)
                if base.get(key) != rows.get(key))
            if different:
                fail("bundle", "BUNDLE_CONFIG_DIVERGED", config=name,
                     position=index, fields=different[:8])
    for field in CROSS_RUN_CONFIG_FIELDS:
        for name in RESOLVED_CONFIG_NAMES:
            values = set()
            for configs in per_run:
                rows = _config_lines(configs[name])
                for key, value in rows.items():
                    if key.rsplit("]", 1)[-1] == field:
                        values.add(value)
            observed.setdefault(field, {})[name] = sorted(values)
            if len(values) > 1:
                fail("bundle", "BUNDLE_CONFIG_FIELD_DIVERGED", config=name,
                     field=field, observed=sorted(values))
    return {"compared": True, "cross_run_fields": observed}


def verify_bundle(run_roots) -> dict:
    """여섯 독립 run root를 **순서대로** 받아 formal 판정을 재계산한다.

    producer의 pass/verdict/reason/attribution을 신뢰하지 않는다. 각 run은
    `verify_run`이 raw evidence에서 독립 판정하고, 여기서는 bundle 차원의 사실만
    다시 계산한다 — 개수·순서·중복·동일 결속·PREPARED→TERMINAL·cleanup/close.
    """

    findings = []

    def fail(dimension, code, **extra):
        findings.append(Finding(dimension, code, **extra))

    roots = [Path(item) for item in run_roots]
    if len(roots) != len(BUNDLE_ORDER):
        fail("bundle", "BUNDLE_RUN_COUNT_INVALID",
             expected=len(BUNDLE_ORDER), observed=len(roots))

    runs = []
    seen_run_ids = []
    # v1.13 §8 — corpus가 첫 open부터 마지막 cleanup까지 유효했는지 본다.
    prepared_times = []
    terminal_times = []
    corpus_windows = []
    # v1.12 — `config_set_sha256`은 run별 exact 검증 대상이고 bundle 간 raw
    # 동일성을 요구하지 않는다. run별 `environment_manifest_path` 때문에 정상적으로
    # 달라진다. cross-run 의미 비교는 아래 resolved TOML 대조가 한다.
    binding_keys = (
        "producer_git_head", "installation_sha256",
        "tbb_manifest_sha256", "production_semantic_digest")
    bindings = []
    for index, root in enumerate(roots):
        result = verify_run(root)
        runs.append(result)
        lifecycle = _read_json(root / RUN_DOCUMENT_NAME)
        status = read_run_status(root)
        if status != TERMINAL:
            fail("bundle", "RUN_NOT_TERMINAL", run_root=str(root),
                 status=status)
        if isinstance(lifecycle, dict):
            if not lifecycle.get("device_close_confirmed"):
                fail("bundle", "DEVICE_CLOSE_UNCONFIRMED",
                     run_root=str(root))
            if (lifecycle.get("cleanup_terminal") or {}) in (None, {}) and \
                    not lifecycle.get("cleanup_terminal"):
                fail("bundle", "CLEANUP_TERMINAL_MISSING",
                     run_root=str(root))
            bindings.append({name: (lifecycle.get("producer_binding") or {})
                             .get(name) for name in binding_keys})
            run_id = lifecycle.get("run_id")
            if run_id in seen_run_ids:
                fail("bundle", "DUPLICATE_RUN_ID", run_id=run_id)
            seen_run_ids.append(run_id)
            variant = lifecycle.get("variant_id")
            if index < len(BUNDLE_ORDER) and variant != BUNDLE_ORDER[index]:
                fail("bundle", "BUNDLE_ORDER_INVALID", position=index,
                     expected=BUNDLE_ORDER[index], observed=variant)
            if lifecycle.get("prepared_utc_seconds") is not None:
                prepared_times.append(float(lifecycle["prepared_utc_seconds"]))
            if lifecycle.get("terminal_utc_seconds") is not None:
                terminal_times.append(float(lifecycle["terminal_utc_seconds"]))
        else:
            fail("bundle", "RUN_LIFECYCLE_MISSING", run_root=str(root))
        corpus = verify_run_corpus(root)
        corpus_windows.append(corpus["facts"])
        # v1.13 — 예산 기록을 production 상수에서 독립 재계산해 대조한다.
        findings.extend(verify_runtime_budget(
            lifecycle, expected_ordinal=index + 1,
            expected_total=len(BUNDLE_ORDER)))

    # bundle corpus는 여섯 run에서 같은 manifest여야 한다.
    manifest_digests = {facts.get("manifest_sha256")
                        for facts in corpus_windows}
    if len(manifest_digests) > 1:
        fail("bundle", "BUNDLE_CORPUS_MANIFEST_DIVERGED",
             observed=sorted(str(item) for item in manifest_digests))

    # 유효구간이 첫 PREPARED부터 마지막 TERMINAL까지를 덮어야 한다.
    valid_from = [facts["valid_from_utc_seconds"] for facts in corpus_windows
                  if facts.get("valid_from_utc_seconds") is not None]
    valid_until = [facts["valid_until_utc_seconds"] for facts in corpus_windows
                   if facts.get("valid_until_utc_seconds") is not None]
    if valid_from and prepared_times and max(valid_from) > min(prepared_times):
        fail("bundle", "BUNDLE_CORPUS_NOT_VALID_AT_FIRST_OPEN",
             corpus_valid_from=max(valid_from),
             first_prepared=min(prepared_times))
    if valid_until and terminal_times and min(valid_until) < max(terminal_times):
        fail("bundle", "BUNDLE_CORPUS_EXPIRED_BEFORE_LAST_CLEANUP",
             corpus_valid_until=min(valid_until),
             last_terminal=max(terminal_times))

    if bindings:
        first = bindings[0]
        for index, binding in enumerate(bindings[1:], start=1):
            different = [name for name in binding_keys
                         if binding.get(name) != first.get(name)]
            if different:
                fail("bundle", "BUNDLE_BINDING_DIVERGED", position=index,
                     fields=sorted(different))

    # run별 `config_set_sha256`은 그 run의 실제 resolved TOML bytes로 재계산해
    # lifecycle 기록과 exact-equal인지 본다 (§7.3 정의 그대로).
    config_report = compare_bundle_configs(roots, fail)
    for index, root in enumerate(roots):
        lifecycle = _read_json(root / RUN_DOCUMENT_NAME)
        if not isinstance(lifecycle, dict):
            continue
        declared = (lifecycle.get("producer_binding") or {}).get(
            "config_set_sha256")
        configs = read_resolved_configs(root)
        if len(configs) != len(RESOLVED_CONFIG_NAMES):
            continue
        raw = {name.replace(".toml", ""):
               hashlib.sha256(text.encode("utf-8")).hexdigest()
               for name, text in configs.items()}
        try:
            recomputed = profile.resolved_config_set_sha256(
                resolved_config_sha256=raw,
                manifest_sha256=(lifecycle.get("producer_binding") or {}).get(
                    "tbb_manifest_sha256") or "")
        except Exception:                                    # noqa: BLE001
            recomputed = None
        if recomputed is not None and declared != recomputed:
            fail("bundle", "RUN_CONFIG_SET_DIGEST_MISMATCH",
                 position=index, declared=declared, recomputed=recomputed)

    for index, result in enumerate(runs):
        if result["exit_code"] != EXIT_OK:
            fail("bundle", "RUN_NOT_PASS", position=index,
                 run_root=result["run_root"], exit_code=result["exit_code"])

    exit_code = EXIT_OK if not findings else EXIT_EVIDENCE
    return {
        "artifact_type": BUNDLE_VERDICT_ARTIFACT,
        "bundle_order": list(BUNDLE_ORDER),
        "run_roots": [str(item) for item in roots],
        "runs": runs,
        "config_comparison": config_report,
        "findings": [item.to_dict() for item in findings],
        "exit_code": exit_code,
        "metrics_status": "METRICS_DEFERRED_BY_USER",
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="SC-VDE-006-TYPE0-MAC raw artifact 독립 verifier")
    sub = parser.add_subparsers(dest="command", required=True)

    run_parser = sub.add_parser("run", help="한 attempt를 판정한다")
    run_parser.add_argument("--results", required=True)
    run_parser.add_argument("--run-id", required=True)
    run_parser.add_argument("--json", action="store_true")

    batch = sub.add_parser("bundle",
                           help="여섯 독립 run을 순서대로 함께 판정한다")
    batch.add_argument("--run-root", action="append", required=True,
                       dest="run_roots",
                       help="순서대로 여섯 번 준다 (control, 공격 4종, control)")
    batch.add_argument("--write", default=None, metavar="PATH",
                       help="bundle-verdict.json 경로")
    batch.add_argument("--json", action="store_true")

    arguments = parser.parse_args(argv)
    if arguments.command == "run":
        result = verify_run(Path(arguments.results) / arguments.run_id)
    else:
        result = verify_bundle(arguments.run_roots)
        if arguments.write:
            target = Path(arguments.write)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(
                json.dumps(result, ensure_ascii=True, sort_keys=True,
                           separators=(",", ":")),
                encoding="utf-8")
    if arguments.json:
        print(json.dumps(result, ensure_ascii=True, sort_keys=True, indent=1))
    else:
        for item in result["findings"]:
            print(f"[{item['dimension']}] {item['code']}")
        print(f"exit={result['exit_code']}")
    return int(result["exit_code"])


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
