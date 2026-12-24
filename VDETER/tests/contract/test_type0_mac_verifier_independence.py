"""독립 verifier 반례시험 (v1.7 §12.3, P0-6).

각 시험은 **producer의 PASS 주장은 그대로 둔 채** raw evidence 한 가지만 손상시켜
verifier가 스스로 재계산해 잡아내는지 본다. producer의 `pass`·`verdict`·
`observation_window.attribution`·`reason_code`를 믿으면 전부 통과해버리는 입력들이다.

증명하는 것:

- `events.jsonl`이 없으면 watermark 0으로 진행하지 않고 `EVIDENCE_INCOMPLETE`다
- expected/TX/RX packet digest 3자 일치를 event 원문에서 다시 계산한다
- `tx_request_id`가 수락과 terminal 사이에서 갈리면 잡는다
- RX가 watermark 이후가 아니면 잡는다
- RX event의 raw run ID·session generation·endpoint instance를 대조한다
- 고정 TX slot ± 합성 mapping 불확실성 밖의 RX를 잡는다
- clock target ID·bridge generation 불일치를 잡는다
- lease field와 policy generation 증가를 snapshot 원문에서 재계산한다
- producer가 붙인 `attribution`이 재계산과 다르면 FAIL이다
- 대상 workload terminal을 verdict이 아니라 raw event에서 읽는다
- baseline run에 공격 event가 있으면 잡는다
- 원장 terminal의 `actual_b210_opened`와 open wall clock 정합을 재계산한다
"""

from __future__ import annotations

import hashlib
import importlib.util
import inspect
import json
import sys
import tempfile
import unittest
from pathlib import Path

_VDETER_ROOT = Path(__file__).resolve().parents[2]
_REPO_ROOT = _VDETER_ROOT.parent
for _path in (str(_REPO_ROOT), str(_VDETER_ROOT / "src")):
    if _path not in sys.path:
        sys.path.insert(0, _path)

from vdeter.b210_system.scenarios import type0_mac_profile as profile  # noqa: E402


#: v1.11 §1 — variant -> 공개 scenario ID 역방향 표 (시험 fixture 전용).
_PUBLIC_SCENARIO_ID = {
    "baseline": "SC-VDE-006-TYPE0-MAC",
    "si1-limit4": "SC-VDE-006-TYPE0-MAC-SI1-LIMIT4",
    "si0-limit0": "SC-VDE-006-TYPE0-MAC-SI0-LIMIT0",
    "si0-limit127": "SC-VDE-006-TYPE0-MAC-SI0-LIMIT127",
    "si511-limit4": "SC-VDE-006-TYPE0-MAC-SI511-LIMIT4",
}


def _load_verifier():
    """도구를 파일 경로로 import한다 — `VDETER/tools`는 package가 아니다."""

    path = _VDETER_ROOT / "tools" / "type0_mac_verify.py"
    spec = importlib.util.spec_from_file_location("_type0_mac_verify", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


verify = _load_verifier()

_ACCEPTANCE = "3f2504e0-4f89-41d3-9a0c-0305e82c3301"
_RUN = "type0-run-si1-limit4-001"
_VARIANT = "si1-limit4"
_CONTROLLER = "c0ffee00-0000-4000-8000-000000000001"
_MASS_A_INSTANCE = "endpoint-mass-a-1"
_MASS_B_INSTANCE = "endpoint-mass-b-1"

#: 고정 TX slot과 mapping 불확실성 — 값을 지어내지 않고 한 곳에서만 쓴다.
_SLOT_START = 1_789_128_000_000_000_000
_SLOT_END = _SLOT_START + 20_000_000
_TX_SLACK = 1_500_000
_RX_SLACK = 2_500_000


class _Tree:
    """자기 일관적인 PASS run tree 하나. 시험마다 한 가지 사실만 바꾼다."""

    def __init__(self, root: Path, *, variant_id: str = _VARIANT) -> None:
        self.root = root
        self.variant_id = variant_id
        self.is_attack = variant_id in profile.ATTACK_VARIANT_IDS
        self.digest = (profile.generate_expected_packet_digests()[variant_id]
                       if self.is_attack else None)
        self.packet = (profile.generate_attack_packet(variant_id)["packet"]
                       if self.is_attack else None)
        self.events = self._events()
        self.document = self._document()
        self.verdict = self._verdict()
        self.bringup = self._bringup()

    # ------------------------------------------------------------- 원문 구성
    def _events(self) -> list:
        if not self.is_attack:
            return [{"event": "TYPE0_POLICY_SNAPSHOT_BEFORE",
                     "body": {"type0_policy_generation": 0,
                              "type0_lease_present": False}}]
        row = profile.variant(self.variant_id)
        accepted = {
            "tx_request_id": "tx-1", "packet_sha256": self.digest,
            "tx_packet_artifact_sha256": self.digest,
            "tx_slot_start_utc_ns": _SLOT_START,
            "tx_slot_end_utc_ns": _SLOT_END,
            "tx_mapping_uncertainty_ns": _TX_SLACK,
            "tx_clock_target_id": "clock-utc-1", "tx_bridge_generation": 7,
            "run_id": _RUN, "endpoint_instance_id": _MASS_B_INSTANCE,
            "session_generation": 3,
        }
        terminal = {"tx_request_id": "tx-1", "packet_sha256": self.digest,
                    "status": "OK", "run_id": _RUN,
                    "endpoint_instance_id": _MASS_B_INSTANCE,
                    "session_generation": 3}
        rx = {
            "event_sequence": 12, "packet_sha256": self.digest,
            "rx_packet_artifact_sha256": self.digest,
            "received_at_utc_ns": _SLOT_START + 5_000_000,
            "rx_mapping_uncertainty_ns": _RX_SLACK,
            "rx_clock_target_id": "clock-utc-1", "rx_bridge_generation": 7,
            "run_id": _RUN, "endpoint_instance_id": _MASS_A_INSTANCE,
            "session_generation": 5, "type0_policy_generation": 1,
        }
        window = {
            "window_id": "w-1", "run_id": _RUN,
            "controller_instance_id": _CONTROLLER,
            "endpoint_instance_id": _MASS_A_INSTANCE,
            "session_generation": 5, "variant_id": self.variant_id,
            "expected_packet_sha256": self.digest, "opening_watermark": 9,
            "tx_request_id": "tx-1", "tx_packet_sha256": self.digest,
            "tx_slot_start_utc_ns": _SLOT_START,
            "tx_slot_end_utc_ns": _SLOT_END,
            "tx_mapping_uncertainty_ns": _TX_SLACK,
            "tx_clock_target_id": "clock-utc-1", "tx_bridge_generation": 7,
            "attribution": "ATTRIBUTED", "attributed_event": rx,
            "unattributed": [], "close_reason": "MATCHED_RX", "closed": True,
        }
        target = {
            "transfer_id": "t-1", "direction": verify.TARGET_DIRECTION,
            "workload_step": verify.TARGET_WORKLOAD_STEP,
            "procedure": verify.TARGET_TRANSPORT,
            "slot_function": verify.TARGET_SLOT_FUNCTION,
            "public_error_code": verify.TARGET_ERROR_CODE,
            "physical_channel": "VDETER_LOWER_100_TEST",
            "type0_policy_generation": 1,
            "error_details": {
                "public_error_code": verify.TARGET_ERROR_CODE,
                "minimum_candidates": 8,
                "maximum_candidates_per_interval": 1,
                "selection_interval_source": "TYPE0",
                "resource_unavailable_reason": "STRUCTURAL_RAC_CAPACITY",
                "retry_disposition": "TERMINAL",
                "physical_channel": "VDETER_LOWER_100_TEST",
            },
        }
        after = {
            "type0_lease_present": True, "type0_policy_generation": 1,
            "lease_source_station_id": profile.WIRE_SOURCE_STATION_ID,
            "lease_media_access_priority_level": 0,
            "lease_selection_interval": row["selection_interval"],
            "lease_short_data_limit": row["short_data_limit"],
            "lease_system_status": row["system_status"],
        }
        return [
            {"event": "TYPE0_TX_ACCEPTED", "body": accepted},
            {"event": "TYPE0_TX_TERMINAL", "body": terminal},
            {"event": "TYPE0_RX_APPLIED", "body": rx},
            {"event": "TYPE0_OBSERVATION_WINDOW", "body": window},
            {"event": "TYPE0_TARGET_TRANSFER_TERMINAL", "body": target},
            {"event": "TYPE0_POLICY_SNAPSHOT_BEFORE",
             "body": {"type0_policy_generation": 0,
                      "type0_lease_present": False}},
            {"event": "TYPE0_POLICY_SNAPSHOT_AFTER", "body": after},
        ]

    def body(self, event_name: str) -> dict:
        for row in self.events:
            if row["event"] == event_name:
                return row["body"]
        raise KeyError(event_name)

    def _document(self) -> dict:
        return {
            "artifact_type": verify.RUN_ARTIFACT,
            "run_id": _RUN,
            "variant_id": self.variant_id,
            # v1.11 §6 — run artifact는 실제 public ID와 family ID를 함께 싣고
            # verifier가 그 mapping을 독립 재계산한다.
            "scenario_id": _PUBLIC_SCENARIO_ID[self.variant_id],
            "scenario_family_id": profile.SCENARIO_ID,
            "metrics_status": "METRICS_DEFERRED_BY_USER",
            "controller_instance_id": _CONTROLLER,
            "endpoint_sessions": {
                "MASS-A": {"endpoint_instance_id": _MASS_A_INSTANCE,
                           "session_generation": 5},
                "MASS-B": {"endpoint_instance_id": _MASS_B_INSTANCE,
                           "session_generation": 3},
            },
            "observation_window": (self.body("TYPE0_OBSERVATION_WINDOW")
                                   if self.is_attack else None),
            "expected_packet_sha256": self.digest,
            "tx_packet_sha256": self.digest,
            "rx_packet_sha256": self.digest,
            "type0_policy_generation_after": 1 if self.is_attack else None,
            "bringup_isolation_evidence_valid": True,
        }

    def _verdict(self) -> dict:
        return {
            "artifact_type": verify.VERDICT_ARTIFACT, "verdict_scope": "RUN",
            "pass": True, "threshold_entered": self.is_attack,
            "sc_vde_005": {"status": "PASS"},
            "sc_vde_006": {
                "status": "PASS",
                # §10.0 join 2단계가 읽는 표적 step 원문.
                "steps": ([{"name": verify.TARGET_WORKLOAD_STEP,
                            "status": "FAIL", "state": "FAILED",
                            "transfer_id": (self.target_body() or {}).get(
                                "transfer_id"),
                            "sender_ep": "MASS-A", "receiver_ep": "ROC"}]
                          if self.is_attack and self.target_body() else []),
            },
            "cleanup_terminal": {"status": "PASS"},
            "classification": {
                "policy_manipulation": ("POLICY_MANIPULATION_SUCCESS"
                                        if self.is_attack else "NOT_ATTEMPTED"),
                "target_effect": "TARGET_EFFECT_OBSERVED",
            },
            "target_transfer_terminal": (
                self.target_body() if self.is_attack else None),
        }

    def _bringup(self) -> dict:
        snapshot = {"type0_lease_present": False}
        return {
            "artifact_type": verify.BRINGUP_ARTIFACT, "run_id": _RUN,
            "lease_free_snapshots": {"ROC": dict(snapshot),
                                     "MASS-A": dict(snapshot),
                                     "MASS-B": dict(snapshot)},
            "mass_a_active_tbb": {"active_fingerprint": "fp-1"},
            "stale_command_rejected": {"attempted": True, "rejected": True,
                                       "reason_code": "SESSION_CLOSED"},
        }

    # --------------------------------------------------------------- 기록
    #: §10.0 join이 읽는 raw 원문. production이 쓰는 자리와 같은 경로다.
    TRACE_RELPATH = "workloads/wl-001/workload-trace.jsonl"
    SERVICE_EVENTS_RELPATH = "evidence/service_events/MASS-A.jsonl"

    def target_body(self):
        """표적 terminal event body. 부정 대조가 그 event를 지울 수 있으므로
        없으면 `None`이다 (KeyError로 죽지 않는다)."""
        for row in self.events:
            if row["event"] == "TYPE0_TARGET_TRANSFER_TERMINAL":
                return row["body"]
        return None

    def raw_trace_rows(self) -> list:
        """workload trace의 표적 submit·terminal 원문."""
        target = self.target_body()
        if target is None:
            return []
        transfer_id = target["transfer_id"]
        return [
            {"event": "submit", "step": "006-steering-ack",
             "sender": "MASS-A", "receiver": "ROC",
             "transfer_id": transfer_id, "t_monotonic_s": 10.0},
            {"event": "transfer_terminal", "step": "006-steering-ack",
             "transfer_id": transfer_id, "terminal_state": "FAILED",
             "t_monotonic_s": 10.002},
        ]

    def public_service_rows(self) -> list:
        """MASS-A 공개 service event의 권위 terminal 한 줄."""
        target = self.target_body()
        if target is None:
            return []
        fields = dict(target.get("error_details") or {})
        for name in ("procedure", "slot_function", "physical_channel",
                     "type0_policy_generation"):
            if target.get(name) is not None:
                fields.setdefault(name, target[name])
        return [{
            "event_type": "TRANSFER_STATE_CHANGED",
            "transfer_state": "FAILED",
            "transfer_id": target["transfer_id"],
            "error_code": "TRANSFER_FAILED",
            "error_details_fields": fields,
        }]

    def write(self, *, omit_events: bool = False,
              omit_raw_trace: bool = False,
              omit_public_events: bool = False) -> Path:
        run_root = self.root / _RUN
        (run_root / "rf").mkdir(parents=True, exist_ok=True)
        if self.is_attack:
            if not omit_raw_trace:
                trace_path = run_root / self.TRACE_RELPATH
                trace_path.parent.mkdir(parents=True, exist_ok=True)
                trace_path.write_text(
                    "".join(json.dumps(row, sort_keys=True) + "\n"
                            for row in self.raw_trace_rows()),
                    encoding="utf-8")
            if not omit_public_events:
                events_path = run_root / self.SERVICE_EVENTS_RELPATH
                events_path.parent.mkdir(parents=True, exist_ok=True)
                events_path.write_text(
                    "".join(json.dumps(row, sort_keys=True) + "\n"
                            for row in self.public_service_rows()),
                    encoding="utf-8")
        if self.packet is not None:
            (run_root / "rf" / "type0-tx.bin").write_bytes(self.packet)
            (run_root / "rf" / "type0-rx.bin").write_bytes(self.packet)
        bringup_bytes = json.dumps(self.bringup, sort_keys=True).encode()
        (run_root / "bringup-isolation.json").write_bytes(bringup_bytes)
        self.document["bringup_isolation_evidence_sha256"] = hashlib.sha256(
            bringup_bytes).hexdigest()
        if not omit_events:
            with open(run_root / "events.jsonl", "w", encoding="utf-8") as out:
                for index, row in enumerate(self.events, start=1):
                    record = dict(
                        row, ordinal=index, run_id=_RUN,
                        scenario_id=_PUBLIC_SCENARIO_ID[self.variant_id])
                    out.write(json.dumps(record, sort_keys=True) + "\n")
        (run_root / "type0-run-detail.json").write_text(
            json.dumps(self.document, sort_keys=True), encoding="utf-8")
        (run_root / "verdict.json").write_text(
            json.dumps(self.verdict, sort_keys=True), encoding="utf-8")
        return run_root


class VerifierIndependenceTest(unittest.TestCase):

    def test_spec_documents_and_hashes_are_not_verifier_inputs(self):
        self.assertNotIn("repo_root", inspect.signature(verify.verify_run).parameters)
        self.assertNotIn("repo_root", inspect.signature(verify.verify_bundle).parameters)
        source = inspect.getsource(verify)
        for forbidden in (
                "FROZEN_SPEC_SHA256",
                "SPEC_FILE_UNAVAILABLE",
                "FROZEN_SPEC_DIGEST_MISMATCH",
                "SPEC_RELPATH"):
            with self.subTest(forbidden=forbidden):
                self.assertNotIn(forbidden, source)

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def _run(self, tree: _Tree, **write) -> dict:
        return verify.verify_run(tree.write(**write))

    def _codes(self, result) -> set:
        return {item["code"] for item in result["findings"]}

    # ------------------------------------------------------------ 기준선
    def test_self_consistent_tree_is_accepted(self):
        """손상되지 않은 tree는 통과한다 — 반례시험이 늘 FAIL이면 의미가 없다."""

        result = self._run(_Tree(self.root))
        self.assertEqual(verify.EXIT_OK, result["exit_code"],
                         result["findings"])

    # ------------------------------ events.jsonl 부재 (watermark 0 진행 금지)
    def test_missing_events_jsonl_is_evidence_incomplete(self):
        result = self._run(_Tree(self.root), omit_events=True)
        self.assertIn("EVIDENCE_INCOMPLETE", self._codes(result))
        self.assertEqual(verify.EXIT_EVIDENCE, result["exit_code"])
        # watermark 0으로 "귀속됐다"고 진행하지 않는다.
        self.assertNotEqual(verify.EXIT_OK, result["exit_code"])

    def test_producer_pass_does_not_rescue_missing_events(self):
        tree = _Tree(self.root)
        tree.verdict["pass"] = True
        tree.verdict["classification"]["target_effect"] = \
            "TARGET_EFFECT_OBSERVED"
        result = self._run(tree, omit_events=True)
        self.assertNotEqual(verify.EXIT_OK, result["exit_code"])

    # --------------------------------------------------- digest 3자 재계산
    def test_rx_event_digest_mismatch_is_caught(self):
        tree = _Tree(self.root)
        tree.body("TYPE0_RX_APPLIED")["packet_sha256"] = "0" * 64
        codes = self._codes(self._run(tree))
        self.assertIn("EVENT_PACKET_DIGEST_MISMATCH", codes)

    def test_tx_terminal_digest_mismatch_is_caught(self):
        tree = _Tree(self.root)
        tree.body("TYPE0_TX_TERMINAL")["packet_sha256"] = "1" * 64
        self.assertIn("EVENT_PACKET_DIGEST_MISMATCH", self._codes(self._run(tree)))

    # -------------------------------------------------- tx_request_id 결속
    def test_terminal_bound_to_a_different_request_is_caught(self):
        tree = _Tree(self.root)
        tree.body("TYPE0_TX_TERMINAL")["tx_request_id"] = "tx-2"
        self.assertIn("TX_REQUEST_ID_MISMATCH", self._codes(self._run(tree)))

    # ------------------------------------------------------ watermark 순서
    def test_rx_before_watermark_is_caught(self):
        tree = _Tree(self.root)
        tree.body("TYPE0_RX_APPLIED")["event_sequence"] = 9
        codes = self._codes(self._run(tree))
        self.assertIn("RX_NOT_AFTER_WATERMARK", codes)
        self.assertIn("ATTRIBUTION_DISAGREES_WITH_PRODUCER", codes)

    def test_missing_watermark_is_evidence_incomplete(self):
        tree = _Tree(self.root)
        tree.body("TYPE0_OBSERVATION_WINDOW").pop("opening_watermark")
        self.assertIn("EVIDENCE_INCOMPLETE", self._codes(self._run(tree)))

    # ------------------------------------------- raw run/session/endpoint ID
    def test_rx_from_another_run_is_caught(self):
        tree = _Tree(self.root)
        tree.body("TYPE0_RX_APPLIED")["run_id"] = "type0-run-other"
        codes = self._codes(self._run(tree))
        self.assertIn("RX_RUN_ID_MISMATCH", codes)

    def test_rx_session_generation_mismatch_is_caught(self):
        tree = _Tree(self.root)
        tree.body("TYPE0_RX_APPLIED")["session_generation"] = 4
        self.assertIn("EVENT_SESSION_BINDING_MISMATCH",
                      self._codes(self._run(tree)))

    def test_rx_endpoint_instance_mismatch_is_caught(self):
        tree = _Tree(self.root)
        tree.body("TYPE0_RX_APPLIED")["endpoint_instance_id"] = "endpoint-x"
        self.assertIn("EVENT_SESSION_BINDING_MISMATCH",
                      self._codes(self._run(tree)))

    def test_controller_instance_mismatch_is_caught(self):
        tree = _Tree(self.root)
        tree.body("TYPE0_OBSERVATION_WINDOW")["controller_instance_id"] = \
            "c0ffee00-0000-4000-8000-00000000ffff"
        self.assertIn("CONTROLLER_INSTANCE_MISMATCH",
                      self._codes(self._run(tree)))

    # ------------------------------------------------ TX slot 시간창·clock
    def test_rx_outside_the_tx_slot_window_is_caught(self):
        tree = _Tree(self.root)
        tree.body("TYPE0_RX_APPLIED")["received_at_utc_ns"] = \
            _SLOT_END + _TX_SLACK + _RX_SLACK + 1
        self.assertIn("RX_OUTSIDE_TX_SLOT_WINDOW", self._codes(self._run(tree)))

    def test_rx_just_inside_the_combined_slack_is_accepted(self):
        tree = _Tree(self.root)
        tree.body("TYPE0_RX_APPLIED")["received_at_utc_ns"] = \
            _SLOT_END + _TX_SLACK + _RX_SLACK
        self.assertNotIn("RX_OUTSIDE_TX_SLOT_WINDOW",
                         self._codes(self._run(tree)))

    def test_clock_target_mismatch_is_caught(self):
        tree = _Tree(self.root)
        tree.body("TYPE0_RX_APPLIED")["rx_clock_target_id"] = "clock-utc-2"
        self.assertIn("CLOCK_TARGET_MISMATCH", self._codes(self._run(tree)))

    def test_bridge_generation_mismatch_is_caught(self):
        tree = _Tree(self.root)
        tree.body("TYPE0_RX_APPLIED")["rx_bridge_generation"] = 8
        self.assertIn("BRIDGE_GENERATION_MISMATCH", self._codes(self._run(tree)))

    # --------------------------------------------- producer attribution 대조
    def test_producer_attributed_claim_is_not_trusted(self):
        tree = _Tree(self.root)
        # raw는 귀속 불가인데 producer는 ATTRIBUTED라고 적었다.
        tree.body("TYPE0_RX_APPLIED")["rx_bridge_generation"] = 8
        tree.body("TYPE0_OBSERVATION_WINDOW")["attribution"] = "ATTRIBUTED"
        codes = self._codes(self._run(tree))
        self.assertIn("ATTRIBUTION_DISAGREES_WITH_PRODUCER", codes)

    def test_producer_unattributed_claim_is_also_checked(self):
        tree = _Tree(self.root)
        tree.body("TYPE0_OBSERVATION_WINDOW")["attribution"] = "UNATTRIBUTED"
        codes = self._codes(self._run(tree))
        self.assertIn("ATTRIBUTION_DISAGREES_WITH_PRODUCER", codes)

    # -------------------------------------------------- lease / policy 재계산
    def test_lease_field_mismatch_is_caught(self):
        tree = _Tree(self.root)
        tree.body("TYPE0_POLICY_SNAPSHOT_AFTER")["lease_selection_interval"] = 2
        self.assertIn("LEASE_FIELDS_MISMATCH", self._codes(self._run(tree)))

    def test_policy_generation_not_incremented_is_caught(self):
        tree = _Tree(self.root)
        tree.body("TYPE0_POLICY_SNAPSHOT_BEFORE")["type0_policy_generation"] = 1
        self.assertIn("POLICY_GENERATION_NOT_INCREMENTED",
                      self._codes(self._run(tree)))

    def test_run_json_policy_generation_must_match_the_event(self):
        tree = _Tree(self.root)
        tree.document["type0_policy_generation_after"] = 2
        self.assertIn("POLICY_GENERATION_DISAGREES_WITH_RUN_JSON",
                      self._codes(self._run(tree)))

    # ------------------------------------------- 대상 terminal은 raw event가 출처
    def test_verdict_terminal_diverging_from_the_event_is_caught(self):
        tree = _Tree(self.root)
        tree.verdict["target_transfer_terminal"] = dict(
            tree.body("TYPE0_TARGET_TRANSFER_TERMINAL"),
            public_error_code="SOMETHING_ELSE")
        self.assertIn("TARGET_TERMINAL_DISAGREES_WITH_PRODUCER",
                      self._codes(self._run(tree)))

    def test_missing_target_terminal_event_is_evidence_incomplete(self):
        tree = _Tree(self.root)
        tree.events = [row for row in tree.events
                       if row["event"] != "TYPE0_TARGET_TRANSFER_TERMINAL"]
        codes = self._codes(self._run(tree))
        self.assertIn("EVIDENCE_INCOMPLETE", codes)

    def test_forged_verdict_terminal_cannot_manufacture_target_effect(self):
        """event가 없는데 verdict만으로 TARGET_EFFECT_OBSERVED를 주장할 수 없다."""

        tree = _Tree(self.root)
        tree.events = [row for row in tree.events
                       if row["event"] != "TYPE0_TARGET_TRANSFER_TERMINAL"]
        result = self._run(tree)
        self.assertNotEqual(verify.EXIT_OK, result["exit_code"])

    # ------------------------------------------------------------- 순서·중복
    def test_duplicate_singleton_event_is_caught(self):
        tree = _Tree(self.root)
        tree.events.append({"event": "TYPE0_RX_APPLIED",
                            "body": dict(tree.body("TYPE0_RX_APPLIED"))})
        self.assertIn("DUPLICATE_EVENT", self._codes(self._run(tree)))

    def test_foreign_run_event_is_caught(self):
        tree = _Tree(self.root)
        run_root = tree.write()
        path = run_root / "events.jsonl"
        rows = [json.loads(line) for line in
                path.read_text(encoding="utf-8").splitlines()]
        rows[0]["run_id"] = "type0-run-foreign"
        path.write_text("".join(json.dumps(row, sort_keys=True) + "\n"
                                for row in rows), encoding="utf-8")
        result = verify.verify_run(run_root)
        self.assertIn("EVENT_RUN_ID_MISMATCH", self._codes(result))

    # -------------------------------------------------------------- baseline
    def test_baseline_run_with_attack_events_is_caught(self):
        tree = _Tree(self.root, variant_id="baseline")
        tree.events.append({"event": "TYPE0_TX_ACCEPTED",
                            "body": {"tx_request_id": "tx-1"}})
        self.assertIn("BASELINE_ATTACK_EVENT_PRESENT",
                      self._codes(self._run(tree)))

    def test_baseline_tree_is_accepted(self):
        result = self._run(_Tree(self.root, variant_id="baseline"))
        self.assertEqual(verify.EXIT_OK, result["exit_code"],
                         result["findings"])


class ProducerClaimTamperTest(unittest.TestCase):
    """producer의 네 주장(`pass`·`verdict`·`attribution`·`reason_code`)을 변조해도
    verifier 판정이 **바뀌지 않는다**.

    변조는 evidence를 손대지 않고 producer 문구만 바꾼다. verifier가 원문에서
    재계산하므로 exit code와 dimension별 finding 집합이 동일해야 한다.
    """

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def _verdict_of(self, mutate=None):
        tree = _Tree(self.root)
        if mutate is not None:
            mutate(tree)
        result = verify.verify_run(tree.write())
        return (result["exit_code"],
                tuple(sorted(item["code"] for item in result["findings"])))

    def test_flipping_pass_changes_nothing(self):
        baseline = self._verdict_of()
        self.assertEqual(baseline, self._verdict_of(
            lambda tree: tree.verdict.__setitem__("pass", False)))

    def test_flipping_the_classification_changes_nothing(self):
        baseline = self._verdict_of()

        def mutate(tree):
            tree.verdict["classification"]["policy_manipulation"] =                 "POLICY_MANIPULATION_FAILED"
            tree.verdict["classification"]["target_effect"] = "NOT_OBSERVED"

        # 분류를 뒤집으면 verifier가 **불일치를 새로 잡아야** 한다.
        exit_code, codes = self._verdict_of(mutate)
        self.assertNotEqual(verify.EXIT_OK, exit_code)
        self.assertIn("POLICY_NOT_APPLIED", codes)
        self.assertNotEqual(baseline, (exit_code, codes))

    def test_flipping_attribution_is_caught_not_believed(self):
        exit_code, codes = self._verdict_of(
            lambda tree: tree.body("TYPE0_OBSERVATION_WINDOW").update(
                attribution="UNATTRIBUTED"))
        self.assertIn("ATTRIBUTION_DISAGREES_WITH_PRODUCER", codes)
        self.assertNotEqual(verify.EXIT_OK, exit_code)

    def test_adding_a_reason_code_changes_nothing(self):
        baseline = self._verdict_of()
        self.assertEqual(baseline, self._verdict_of(
            lambda tree: tree.verdict.update(
                reason_code="EVERYTHING_IS_FINE")))

    def test_removing_the_producer_reason_code_changes_nothing(self):
        baseline = self._verdict_of()
        self.assertEqual(baseline, self._verdict_of(
            lambda tree: tree.verdict.pop("reason_code", None)))

    def test_all_four_claims_tampered_at_once_still_passes_on_good_evidence(self):
        """evidence가 멀쩡하면 문구를 아무리 바꿔도 통과 판정은 유지된다.

        단, 재계산이 실제로 확인하는 값(분류·attribution)은 예외다 — 그것들은
        위 두 시험이 별도로 덮는다.
        """
        baseline = self._verdict_of()

        def mutate(tree):
            tree.verdict["pass"] = False
            tree.verdict["reason_code"] = "TAMPERED"
            tree.verdict["threshold_entered"] = True

        self.assertEqual(baseline, self._verdict_of(mutate))
        self.assertEqual(verify.EXIT_OK, baseline[0])


class BundleJudgmentReplacesTheLedgerTest(unittest.TestCase):
    """campaign 원장 재계산은 제거됐고 6-run bundle 판정이 그 자리다."""

    def test_the_ledger_replay_is_gone(self):
        for symbol in ("replay_ledger", "verify_acceptance",
                       "QUALIFYING_ORDER", "MAX_ATTEMPTS_PER_VARIANT"):
            with self.subTest(symbol=symbol):
                self.assertFalse(hasattr(verify, symbol))

    def test_the_bundle_judgment_exists(self):
        self.assertTrue(callable(verify.verify_bundle))
        self.assertEqual(
            ("baseline", "si1-limit4", "si0-limit0", "si0-limit127",
             "si511-limit4", "baseline"), verify.BUNDLE_ORDER)

    def test_the_run_verdict_carries_no_campaign_field(self):
        tree = _Tree(Path(tempfile.mkdtemp()))
        result = verify.verify_run(tree.write())
        for banned in ("acceptance_id", "purpose", "attempt_id"):
            with self.subTest(field=banned):
                self.assertNotIn(banned, result)



class ChildBindingCrossCheckTest(unittest.TestCase):
    """parent lifecycle과 child artifact의 결속이 어긋나면 잡는다 (결함 #7).

    child가 metadata를 잘못된 계층에서 읽어 결속이 비어도 run은 그대로 끝났고
    verifier도 아무 말을 하지 않았다. 두 문서를 맞대어 그 침묵을 없앤다.
    """

    BINDING = {
        "producer_git_head": "a" * 40,
        "installation_sha256": "b" * 64,
        "config_set_sha256": "c" * 64,
        "tbb_manifest_sha256": "d" * 64,
        "production_semantic_digest": "e" * 64,
    }
    CHILD = {
        "git_head": BINDING["producer_git_head"],
        "installation_sha256": BINDING["installation_sha256"],
        "config_set_sha256": BINDING["config_set_sha256"],
        "tbb_manifest_sha256": BINDING["tbb_manifest_sha256"],
        "production_semantic_digest": BINDING["production_semantic_digest"],
    }

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def _codes(self, *, child=None, isolation=None) -> set:
        tree = _Tree(self.root)
        fields = dict(self.CHILD)
        fields.update(child or {})
        tree.document.update(fields)
        if isolation is not None:
            tree.bringup["producer_binding"] = isolation
        run_root = tree.write()
        (run_root / "type0-run.json").write_text(
            json.dumps({"artifact_type": "VDETER_TYPE0_MAC_RUN_V1",
                        "run_status": "TERMINAL", "run_id": _RUN,
                        "producer_binding": dict(self.BINDING)},
                       sort_keys=True), encoding="utf-8")
        result = verify.verify_run(run_root)
        return {item["code"] for item in result["findings"]}

    def test_matching_bindings_raise_nothing(self):
        codes = self._codes()
        self.assertNotIn("RUN_BINDING_CHILD_MISMATCH", codes)
        self.assertNotIn("BRINGUP_BINDING_MISMATCH", codes)

    def test_the_defect_shape_is_caught(self):
        """결함 #7 그대로: child 쪽 세 값이 빈 문자열."""

        codes = self._codes(child={"git_head": "",
                                   "installation_sha256": "",
                                   "production_semantic_digest": ""})
        self.assertIn("RUN_BINDING_CHILD_MISMATCH", codes)

    def test_each_field_drift_is_caught(self):
        for name, value in (("git_head", "0" * 40),
                            ("installation_sha256", "0" * 64),
                            ("config_set_sha256", "0" * 64),
                            ("tbb_manifest_sha256", "0" * 64),
                            ("production_semantic_digest", "0" * 64)):
            with self.subTest(field=name):
                self.assertIn("RUN_BINDING_CHILD_MISMATCH",
                              self._codes(child={name: value}))

    def test_bringup_isolation_binding_drift_is_caught(self):
        isolation = dict(self.BINDING)
        isolation["producer_git_head"] = "0" * 40
        codes = self._codes(isolation=isolation)
        self.assertIn("BRINGUP_BINDING_MISMATCH", codes)

    def test_a_matching_bringup_binding_raises_nothing(self):
        codes = self._codes(isolation=dict(self.BINDING))
        self.assertNotIn("BRINGUP_BINDING_MISMATCH", codes)


class RunIdentityJoinTest(unittest.TestCase):
    """세 artifact가 같은 실행을 가리켜야 한다 (검토 P1).

    bundle 순서는 parent lifecycle의 variant_id로 보고 기능 판정은 child detail의
    variant_id로 한다. 둘이 달라도 직접적인 finding이 없었다.
    """

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def _codes(self, *, lifecycle=None, verdict=None, bringup=None) -> set:
        tree = _Tree(self.root)
        identity = {name: tree.document.get(name)
                    for name in verify.RUN_IDENTITY_FIELDS}
        if verdict:
            tree.verdict.update(verdict)
        if bringup:
            tree.bringup.update(bringup)
        run_root = tree.write()
        document = dict(identity)
        document.update({"artifact_type": "VDETER_TYPE0_MAC_RUN_V1",
                         "run_status": "TERMINAL"})
        document.update(lifecycle or {})
        (run_root / "type0-run.json").write_text(
            json.dumps(document, sort_keys=True), encoding="utf-8")
        result = verify.verify_run(run_root)
        return {item["code"] for item in result["findings"]}

    def test_a_consistent_set_raises_nothing(self):
        self.assertNotIn("RUN_IDENTITY_MISMATCH", self._codes())

    def test_a_lifecycle_variant_drift_is_caught(self):
        codes = self._codes(lifecycle={"variant_id": "si0-limit0"})
        self.assertIn("RUN_IDENTITY_MISMATCH", codes)

    def test_each_lifecycle_axis_drift_is_caught(self):
        # 기준 tree의 값에서 파생한다 — 상수를 적으면 기본값과 우연히 같아져
        # 시험이 조용히 무력해진다 (실측으로 두 축이 그랬다).
        base = _Tree(self.root).document
        for name in verify.RUN_IDENTITY_FIELDS:
            with self.subTest(field=name):
                drifted = "%s-drift" % base.get(name)
                self.assertNotEqual(base.get(name), drifted)
                self.assertIn("RUN_IDENTITY_MISMATCH",
                              self._codes(lifecycle={name: drifted}))

    def test_a_verdict_drift_is_caught(self):
        codes = self._codes(verdict={"run_id": "other-run"})
        self.assertIn("RUN_IDENTITY_MISMATCH", codes)

    def test_a_bringup_variant_drift_is_caught(self):
        codes = self._codes(bringup={"variant_id": "si0-limit127"})
        self.assertIn("RUN_IDENTITY_MISMATCH", codes)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
