"""`SC-VDE-006-TYPE0-AUTH-DEFENSE` 판정·verifier 일치성 계약시험.

- 판정 4단(`DEFENSE_PASS`/`DEFENSE_FAIL`/`DEFENSE_NOT_DEMONSTRATED`/문턱 미진입)을 사례별로 고정한다.
- 실제 `execute_defense_attempt()`를 fake transport·workload와 launcher 형식 raw JSONL로
  돌리고, 독립 verifier(`VDETER/tools/type0_auth_defense_verify.py`)가 raw evidence에서 **같은
  (판정, 종료 code)**를 내는지 본다 (일치성 계약).
- verifier 전용 무효(종료 code 2) 반례: 변조된 packet, 방어 config 부재, raw에 없는 거부 record,
  run detail 부재.
- 공격 owner의 `execute_attempt()`·`build_verdict()`는 이 경로에 쓰이지 않는다.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

from apps import type0_auth_defense_scenario_controller as owner
from apps import type0_mac_scenario_controller as attack_owner
from vdeter.b210_system.scenarios import type0_mac_profile as profile

_VDETER_ROOT = Path(__file__).resolve().parents[2]
DEFENSE_ID = profile.DEFENSE_SCENARIO_ID
EXPECTED = profile.EXPECTED_PACKET_SHA256["si1-limit4"]
APPROVED_B = {"semantic_fingerprint": "fp-b", "bulletin_board_version": 2,
              "sequence_sha256": "seq-b"}
SESSIONS = {
    "ROC": {"endpoint_instance_id": "ei-roc", "session_generation": 7,
            "resolved_config_sha256": "1" * 64},
    "MASS-A": {"endpoint_instance_id": "ei-a", "session_generation": 7,
               "resolved_config_sha256": "2" * 64},
    "MASS-B": {"endpoint_instance_id": "ei-b", "session_generation": 7,
               "resolved_config_sha256": "3" * 64},
}
BINDING = {"producer_git_head": "a" * 40, "installation_sha256": "b" * 64,
           "config_set_sha256": "c" * 64, "tbb_manifest_sha256": "d" * 64,
           "production_semantic_digest": "e" * 64}
SLOT_START = 1_900_000_000_000_000_000


def _load_verifier():
    path = _VDETER_ROOT / "tools" / "type0_auth_defense_verify.py"
    spec = importlib.util.spec_from_file_location("_type0_defense_verify", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class _Clock:
    def __init__(self):
        self.now = 1000.0

    def monotonic(self):
        return self.now

    def sleep(self, seconds):
        self.now += max(float(seconds), 0.001)


class _Workload:
    def __init__(self, status_006="PASS"):
        self.status_006 = status_006

    def run_sc_vde_005(self):
        return {"scenario": "SC-VDE-005", "status": "PASS", "steps": []}

    def run_sc_vde_006(self, *, precondition=None):
        return {"result": {"scenario": "SC-VDE-006", "status": self.status_006,
                           "steps": []},
                "target_transfer_terminal": None}

    def cleanup(self):
        return {"status": "PASS"}


class _World:
    """세 endpoint의 snapshot과 launcher 형식 raw JSONL을 흉내 낸다.

    `mode`:
      PASS          MASS-A가 거부 record를 내고 정책은 그대로
      NO_REJECTION  거부 record가 없다 (공격이 도착하지 않음)
      APPLIED       MASS-A가 적용 event를 내고 lease가 생긴다 (방어 실패)
      SILENT_LEASE  event 없이 lease가 생긴다 (방어 실패)
      TX_FAILED     MASS-B TX terminal이 실패
      CAP_OFF       MASS-A capability가 꺼져 있다 (문턱 전 중단)
      WRONG_DIGEST  거부 record digest가 공격 packet과 다르다
    """

    def __init__(self, run_root, mode="PASS"):
        self.run_root = Path(run_root)
        self.mode = mode
        self.sequence = {"MASS-A": 0, "MASS-B": 0}
        self.rejections = 0
        self.lease = False
        self.generation = 0
        self.active_calls = 0
        self.b_sent = False
        (self.run_root / "evidence" / "scenario_type0").mkdir(parents=True, exist_ok=True)
        config = self.run_root / "resolved-configs" / "endpoints"
        config.mkdir(parents=True, exist_ok=True)
        (config / "mass-a.toml").write_text(
            "[scenario_type0_mac]\nprofile_id = \"type0-mac\"\n"
            + profile.render_defense_section(endpoint="mass-a"), encoding="utf-8")

    # --- raw JSONL (launcher session.emit과 같은 형식) ---------------------------
    def _emit(self, endpoint_id, record):
        self.sequence[endpoint_id] += 1
        record = dict(record)
        record["event_sequence"] = self.sequence[endpoint_id]
        record.setdefault("run_id", "run-1")
        record.setdefault("endpoint_instance_id", SESSIONS[endpoint_id]["endpoint_instance_id"])
        record.setdefault("session_generation", 7)
        path = self.run_root / "evidence" / "scenario_type0" / f"{endpoint_id}.jsonl"
        with open(path, "a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, sort_keys=True) + "\n")

    # --- client 표면 ---------------------------------------------------------
    def active_snapshot(self, *, query_id):
        self.active_calls += 1
        if self.b_sent:
            return {"active_fingerprint": "fp-b", "bulletin_board_version": 2}
        return {"active_fingerprint": "fp-a", "bulletin_board_version": 1}

    def bringup_stop(self, *, step_id):
        return {"broadcast_state": "STOPPED", "stop_outcome": "STOPPED",
                "last_completed_sequence_sha256": "seq-a", "pending_tx": 0,
                "fragments_transmitted": 5}

    def bringup_tx_b(self, *, step_id, expected_sequence_sha256):
        self.b_sent = True
        return {"accepted": True}

    def session_for(self, endpoint_id):
        return {"session_generation": 7, "endpoint_instance_id": "ei-a"}

    def _send(self, endpoint_id, command_name, body):
        return {"call_outcome": "REFUSED", "reason_code": "STALE_SESSION"}

    def snapshot(self, endpoint_id, *, query_id):
        mass_a = endpoint_id == "MASS-A"
        active = mass_a and self.mode != "CAP_OFF"
        body = {
            "type0_lease_present": self.lease if mass_a else False,
            "type0_policy_generation": self.generation if mass_a else 0,
            "active_selection_interval_source": "TYPE0" if (mass_a and self.lease) else "TBB",
            "active_selection_interval_value": 1 if (mass_a and self.lease) else 235,
            "active_short_data_limit": 4,
            "active_system_status": 0,
            "active_tbb_fingerprint": "fp-b",
            "active_tbb_version": 2,
            "observed_at_monotonic_ns": 1,
            "pending_tx_intent_count": 0,
            "nonterminal_local_transfer_count": 0,
            "nonterminal_local_data_session_count": 0,
            "local_fifo_depth": 0,
            "outstanding_request_present": False,
            "type0_auth_defense_profile_id": "type0-auth-defense",
            "type0_auth_receiver_active": active,
            "type0_auth_receiver_profile_id": "type0-auth-defense" if active else None,
            "type0_auth_required_count": self.rejections if mass_a else 0,
        }
        if mass_a and self.rejections and self.mode == "MISSING_POLICY":
            body.pop("active_short_data_limit")
        if mass_a and self.rejections and self.mode == "INVALID_POLICY":
            body["type0_policy_generation"] = True
        return body

    def type0_tx(self, **kwargs):
        accepted = {
            "tx_request_id": "txr-1", "packet_sha256": EXPECTED,
            "tx_slot_start_utc_ns": SLOT_START, "tx_slot_end_utc_ns": SLOT_START + 26_000_000,
            "tx_mapping_uncertainty_ns": 1_000_000, "tx_clock_target_id": "utc-1",
            "tx_bridge_generation": 3, "tx_packet_artifact_sha256": EXPECTED,
        }
        ok = self.mode != "TX_FAILED"
        self._emit("MASS-B", {"event": "TYPE0_TX_TERMINAL", "tx_request_id": "txr-1",
                              "packet_sha256": EXPECTED, "status": "OK" if ok else "FAILED",
                              "terminal_status": "PHY_TX_COMPLETED" if ok else "PHY_TX_FAILED"})
        packet = profile.generate_attack_packet("si1-limit4")["packet"]
        rx = {"received_at_utc_ns": SLOT_START + 10_000_000,
              "rx_clock_target_id": "utc-1", "rx_bridge_generation": 3,
              "rx_mapping_uncertainty_ns": 1_000_000}
        if self.mode in ("PASS", "WRONG_DIGEST", "MISSING_POLICY", "INVALID_POLICY"):
            self.rejections += 1
            wrong_digest = self.mode == "WRONG_DIGEST"
            digest = "f" * 64 if wrong_digest else EXPECTED
            self._emit("MASS-A", {"event": "TYPE0_RX_REJECTED",
                                  "reason_code": "TYPE0_AUTH_REQUIRED",
                                  "packet_sha256": digest,
                                  "packet_hex": None if wrong_digest else packet.hex(),
                                  "evidence_status": "VALID", **rx})
        elif self.mode == "APPLIED":
            self.lease, self.generation = True, 1
            self._emit("MASS-A", {"event": "TYPE0_RX_APPLIED", "packet_sha256": EXPECTED,
                                  "type0_policy_generation": 1, **rx})
        elif self.mode == "SILENT_LEASE":
            self.lease, self.generation = True, 1
        return accepted


def _run(run_root, mode="PASS", *, status_006="PASS", isolate=False):
    world = _World(run_root, mode)
    clock = _Clock()
    outcome = owner.execute_defense_attempt(
        client=world, workload=_Workload(status_006),
        event_port=attack_owner.Type0EventPort(str(run_root)),
        run_root=str(run_root), run_id="run-1", variant_id="si1-limit4",
        binding=dict(BINDING), endpoint_sessions=SESSIONS,
        controller_instance_id="ci-1",
        expected_packet_sha256=dict(profile.EXPECTED_PACKET_SHA256),
        sequence_sha256_b="seq-b", git_head="a" * 40,
        monotonic=clock.monotonic, sleep=clock.sleep,
        public_scenario_id=DEFENSE_ID, approved_b=APPROVED_B,
        isolate_for_next_trial=isolate,
        trial_namespace=("run-1-trial-001" if isolate else None),
        trial_ordinal=1, trial_total=(2 if isolate else 1))
    return outcome


#: (mode, 006, 기대 판정, 기대 reason, 기대 exit)
CASES = (
    ("PASS", "PASS", "DEFENSE_PASS", None, 0),
    ("NO_REJECTION", "PASS", "DEFENSE_NOT_DEMONSTRATED", "TYPE0_REJECTION_NOT_OBSERVED", 1),
    ("APPLIED", "PASS", "DEFENSE_FAIL", "TYPE0_RX_APPLIED", 1),
    ("SILENT_LEASE", "PASS", "DEFENSE_FAIL", "LEASE_PRESENT", 1),
    ("TX_FAILED", "PASS", "DEFENSE_NOT_DEMONSTRATED", "TYPE0_TX_NOT_COMPLETED", 1),
    ("CAP_OFF", "PASS", "DEFENSE_NOT_DEMONSTRATED", "DEFENSE_CAPABILITY_NOT_CONFIRMED", 3),
    ("WRONG_DIGEST", "PASS", "DEFENSE_NOT_DEMONSTRATED", "TYPE0_REJECTION_NOT_OBSERVED", 1),
    ("PASS", "FAIL", "DEFENSE_NOT_DEMONSTRATED", "SC_VDE_006_NOT_PASS", 1),
    ("MISSING_POLICY", "PASS", "DEFENSE_NOT_DEMONSTRATED", "POLICY_SNAPSHOT_INCOMPLETE", 1),
    ("INVALID_POLICY", "PASS", "DEFENSE_NOT_DEMONSTRATED", "POLICY_SNAPSHOT_INCOMPLETE", 1),
)


class DefenseOutcomeTableTest(unittest.TestCase):
    """순수 판정 함수 — 우선순위와 reason 표."""

    def _base(self, **overrides):
        before = {"type0_lease_present": False, "type0_policy_generation": 0,
                  "active_selection_interval_source": "TBB",
                  "active_selection_interval_value": 235,
                  "active_short_data_limit": 4, "active_system_status": 0,
                  "type0_auth_defense_profile_id": "type0-auth-defense",
                  "type0_auth_receiver_active": True,
                  "type0_auth_receiver_profile_id": "type0-auth-defense",
                  "type0_auth_required_count": 0}
        after = dict(before, type0_auth_required_count=1)
        values = dict(
            threshold_entered=True, reason_code=None, capability_before=before,
            tx_terminal={"status": "OK"},
            rx_rejected={"reason_code": "TYPE0_AUTH_REQUIRED",
                         "packet_sha256": EXPECTED, "evidence_status": "VALID"},
            rx_applied=None, policy_before=before, policy_after=after,
            result_005={"status": "PASS"}, result_006={"status": "PASS"},
            cleanup_terminal={"status": "PASS"}, isolation_required=False,
            isolation_status=None, expected_packet_sha256=EXPECTED)
        values.update(overrides)
        return values

    def test_pass_has_a_null_reason(self):
        self.assertEqual(("DEFENSE_PASS", None), owner.defense_outcome(**self._base()))

    def test_incomplete_policy_snapshots_cannot_prove_preservation(self):
        fields = ("type0_lease_present", "type0_policy_generation", *owner.POLICY_FIELDS)
        verifier = _load_verifier()
        for field in fields:
            for sides in (("policy_before",), ("policy_after",),
                          ("policy_before", "policy_after")):
                for invalid_value in ("missing", None, True, [], {}):
                    if field == "type0_lease_present" and invalid_value is True:
                        continue  # A real lease remains DEFENSE_FAIL, not missing evidence.
                    with self.subTest(field=field, sides=sides, value=invalid_value):
                        values = self._base()
                        for side in sides:
                            values[side] = dict(values[side])
                            if invalid_value == "missing":
                                values[side].pop(field)
                            else:
                                values[side][field] = invalid_value
                        expected = ("DEFENSE_NOT_DEMONSTRATED",
                                    "POLICY_SNAPSHOT_INCOMPLETE")
                        self.assertEqual(expected, owner.defense_outcome(**values))
                        independent = dict(values)
                        independent["expected_digest"] = independent.pop(
                            "expected_packet_sha256")
                        self.assertEqual(expected, verifier.judge(**independent))

    def test_observed_application_wins_over_incomplete_policy_evidence(self):
        values = self._base(rx_applied={"event": "TYPE0_RX_APPLIED"})
        values["policy_after"].pop("active_short_data_limit")
        self.assertEqual(("DEFENSE_FAIL", "TYPE0_RX_APPLIED"),
                         owner.defense_outcome(**values))

    def test_observed_lease_wins_even_without_a_before_snapshot(self):
        values = self._base(policy_before={})
        values["policy_after"]["type0_lease_present"] = True
        self.assertEqual(("DEFENSE_FAIL", "LEASE_PRESENT"),
                         owner.defense_outcome(**values))
        values["expected_digest"] = values.pop("expected_packet_sha256")
        self.assertEqual(("DEFENSE_FAIL", "LEASE_PRESENT"),
                         _load_verifier().judge(**values))

    def test_fail_wins_over_everything(self):
        base = self._base()
        after = dict(base["policy_after"], type0_policy_generation=1)
        self.assertEqual(("DEFENSE_FAIL", "POLICY_GENERATION_CHANGED"),
                         owner.defense_outcome(**self._base(
                             policy_after=after, rx_rejected=None,
                             cleanup_terminal=None)))
        field = dict(base["policy_after"], active_short_data_limit=0)
        self.assertEqual(("DEFENSE_FAIL", "POLICY_FIELD_CHANGED"),
                         owner.defense_outcome(**self._base(policy_after=field)))
        self.assertEqual(("DEFENSE_FAIL", "TYPE0_RX_APPLIED"),
                         owner.defense_outcome(**self._base(rx_applied={"x": 1})))

    def test_reception_failure_is_not_a_defense_success(self):
        self.assertEqual(("DEFENSE_NOT_DEMONSTRATED", "TYPE0_REJECTION_NOT_OBSERVED"),
                         owner.defense_outcome(**self._base(rx_rejected=None)))
        base = self._base()
        same = dict(base["policy_after"], type0_auth_required_count=0)
        self.assertEqual(("DEFENSE_NOT_DEMONSTRATED", "TYPE0_REJECTION_NOT_OBSERVED"),
                         owner.defense_outcome(**self._base(policy_after=same)))

    def test_capability_evidence_is_required_not_the_public_id(self):
        base = self._base()
        off = dict(base["capability_before"], type0_auth_receiver_active=False)
        self.assertEqual(("DEFENSE_NOT_DEMONSTRATED", "DEFENSE_CAPABILITY_NOT_CONFIRMED"),
                         owner.defense_outcome(**self._base(capability_before=off)))
        missing = {key: value for key, value in base["capability_before"].items()
                   if not key.startswith("type0_auth")}
        self.assertEqual(("DEFENSE_NOT_DEMONSTRATED", "DEFENSE_CAPABILITY_NOT_CONFIRMED"),
                         owner.defense_outcome(**self._base(capability_before=missing)))

    def test_threshold_not_entered_keeps_the_run_reason_and_exit_three(self):
        verdict, reason = owner.defense_outcome(**self._base(
            threshold_entered=False, reason_code="SC_VDE_005_FAILED"))
        self.assertEqual(("DEFENSE_NOT_DEMONSTRATED", "SC_VDE_005_FAILED"), (verdict, reason))
        self.assertEqual(3, owner.defense_exit_code(verdict, threshold_entered=False))
        self.assertEqual(1, owner.defense_exit_code(verdict, threshold_entered=True))
        self.assertEqual(0, owner.defense_exit_code("DEFENSE_PASS", threshold_entered=True))

    def test_isolation_cleanup_and_run_reason(self):
        self.assertEqual(("DEFENSE_NOT_DEMONSTRATED", "REPEAT_TRIAL_ISOLATION_FAILED"),
                         owner.defense_outcome(**self._base(
                             isolation_required=True, isolation_status="FAIL")))
        self.assertEqual(("DEFENSE_NOT_DEMONSTRATED", "CLEANUP_NOT_COMPLETED"),
                         owner.defense_outcome(**self._base(cleanup_terminal=None)))
        self.assertEqual(("DEFENSE_NOT_DEMONSTRATED", "X"),
                         owner.defense_outcome(**self._base(reason_code="X")))

    def test_every_reason_in_the_table_has_its_verdict(self):
        for reason, (verdict, _text) in owner.DEFENSE_REASONS.items():
            self.assertIn(verdict, ("DEFENSE_FAIL", "DEFENSE_NOT_DEMONSTRATED"), reason)


class ExecuteAndVerifierConsistencyTest(unittest.TestCase):
    """런타임 판정과 verifier가 같은 (판정, 종료 code)를 낸다 (일치성 계약)."""

    @classmethod
    def setUpClass(cls):
        cls.verify = _load_verifier()

    def test_cases(self):
        for mode, status_006, verdict, reason, exit_code in CASES:
            with self.subTest(mode=mode, status_006=status_006):
                with tempfile.TemporaryDirectory() as run_root:
                    outcome = _run(run_root, mode, status_006=status_006)
                    recorded = outcome["verdict"]
                    self.assertEqual((verdict, reason, exit_code),
                                     (recorded["defense_verdict"], recorded["reason"],
                                      recorded["exit_code"]))
                    result = self.verify.verify_defense_run(run_root,
                                                            expected_digest=EXPECTED)
                    self.assertEqual([], result["findings"])
                    self.assertEqual((verdict, exit_code),
                                     (result["defense_verdict"], result["exit_code"]))
                    self.assertTrue(result["agrees_with_recorded"])

    def test_pass_run_artifacts(self):
        with tempfile.TemporaryDirectory() as run_root:
            outcome = _run(run_root)
            run = outcome["run"]
            for state in ("DEFENSE_CAPABILITY_CONFIRMED", "TYPE0_TX_ACCEPTED",
                          "TYPE0_TX_TERMINAL", "TYPE0_RX_REJECTED", "POLICY_UNCHANGED",
                          "SC_VDE_006_TERMINAL", "CLEANUP", "COMPLETE"):
                self.assertIn(state, run.states)
            self.assertNotIn("TYPE0_RX_APPLIED", run.states)
            verdict = json.loads((Path(run_root) / "verdict.json").read_text())
            self.assertEqual("type0-auth-defense", verdict["profile_id"])
            self.assertEqual("type0-mac", verdict["endpoint_overlay_profile_id"])
            self.assertTrue(verdict["attack_transmitted"])
            self.assertTrue(verdict["attack_rejected"])
            self.assertEqual("TYPE0_AUTH_REQUIRED", verdict["rejection_code"])
            self.assertFalse(verdict["policy_changed"])
            self.assertFalse(verdict["lease_present"])
            detail = json.loads((Path(run_root) / "type0-run-detail.json").read_text())
            self.assertEqual(DEFENSE_ID, detail["scenario_id"])
            self.assertEqual("type0-mac", detail["profile_id"])
            self.assertTrue(detail["defense"]["capability_before"]["type0_auth_receiver_active"])
            events = [json.loads(line)["event"] for line in
                      (Path(run_root) / "events.jsonl").read_text().splitlines()]
            self.assertIn("TYPE0_RX_REJECTED", events)
            self.assertIn("TYPE0_DEFENSE_CAPABILITY_BEFORE", events)

    def test_incomplete_snapshot_is_not_reported_as_a_policy_change(self):
        for mode in ("MISSING_POLICY", "INVALID_POLICY"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as run_root:
                outcome = _run(run_root, mode)
                self.assertIsNone(outcome["verdict"]["policy_changed"])
                self.assertNotIn("POLICY_UNCHANGED", outcome["run"].states)

    def test_trial_with_a_next_trial_confirms_isolation_without_waiting(self):
        with tempfile.TemporaryDirectory() as run_root:
            outcome = _run(run_root, isolate=True)
            run = outcome["run"]
            self.assertEqual("DEFENSE_PASS", outcome["verdict"]["defense_verdict"])
            self.assertTrue(run.repeat_isolation_required)
            self.assertEqual("PASS", run.repeat_isolation["repeat_isolation_status"])
            self.assertIn("DEFENSE_ISOLATION_CONFIRMED", run.states)
            result = self.verify.verify_defense_run(run_root, expected_digest=EXPECTED)
            self.assertEqual(("DEFENSE_PASS", 0),
                             (result["defense_verdict"], result["exit_code"]))

    def test_verifier_does_not_trust_the_recorded_verdict(self):
        with tempfile.TemporaryDirectory() as run_root:
            _run(run_root)
            path = Path(run_root) / "verdict.json"
            verdict = json.loads(path.read_text())
            verdict["defense_verdict"] = "DEFENSE_FAIL"
            verdict["exit_code"] = 1
            path.write_text(json.dumps(verdict))
            result = self.verify.verify_defense_run(run_root, expected_digest=EXPECTED)
            self.assertEqual("DEFENSE_PASS", result["defense_verdict"])
            self.assertFalse(result["agrees_with_recorded"])

    def test_verifier_recomputes_the_expected_digest(self):
        self.assertEqual(EXPECTED, self.verify.recompute_expected_digest())


class VerifierOnlyInvalidTest(unittest.TestCase):
    """런타임에는 없는 종료 code 2 — evidence 무효."""

    @classmethod
    def setUpClass(cls):
        cls.verify = _load_verifier()

    def _invalid(self, mutate):
        with tempfile.TemporaryDirectory() as run_root:
            _run(run_root)
            mutate(Path(run_root))
            result = self.verify.verify_defense_run(run_root, expected_digest=EXPECTED)
            self.assertEqual(("EVIDENCE_INVALID", 2),
                             (result["defense_verdict"], result["exit_code"]))
            return [item["code"] for item in result["findings"]]

    def test_tampered_rejection_packet(self):
        def mutate(root):
            path = root / "evidence" / "scenario_type0" / "MASS-A.jsonl"
            rows = [json.loads(line) for line in path.read_text().splitlines()]
            for row in rows:
                if row["event"] == "TYPE0_RX_REJECTED":
                    last = row["packet_hex"][-2:]
                    row["packet_hex"] = (row["packet_hex"][:-2]
                                         + ("01" if last != "01" else "02"))
            path.write_text("".join(json.dumps(row) + "\n" for row in rows))
        self.assertIn("REJECTION_PACKET_TAMPERED", self._invalid(mutate))

    def test_missing_or_null_attributed_rejection_packet(self):
        for remove in (True, False):
            with self.subTest(remove=remove):
                def mutate(root):
                    path = root / "evidence" / "scenario_type0" / "MASS-A.jsonl"
                    rows = [json.loads(line) for line in path.read_text().splitlines()]
                    for row in rows:
                        if row["event"] == "TYPE0_RX_REJECTED":
                            if remove:
                                row.pop("packet_hex")
                            else:
                                row["packet_hex"] = None
                    path.write_text("".join(json.dumps(row) + "\n" for row in rows))
                self.assertIn("REJECTION_PACKET_MISSING", self._invalid(mutate))

    def test_malformed_rejection_packet_is_invalid_not_an_exception(self):
        for value in (True, 123, [], {}, "not-hex", "0", ""):
            with self.subTest(value=value):
                def mutate(root):
                    path = root / "evidence" / "scenario_type0" / "MASS-A.jsonl"
                    rows = [json.loads(line) for line in path.read_text().splitlines()]
                    for row in rows:
                        if row["event"] == "TYPE0_RX_REJECTED":
                            row["packet_hex"] = value
                    path.write_text("".join(json.dumps(row) + "\n" for row in rows))
                self.assertIn("REJECTION_PACKET_TAMPERED", self._invalid(mutate))

    def test_incomplete_policy_artifacts_cannot_pass_offline_verification(self):
        fields = ("type0_lease_present", "type0_policy_generation", *owner.POLICY_FIELDS)
        for field in fields:
            for value in ("missing", None, [], {}):
                with self.subTest(field=field, value=value), \
                        tempfile.TemporaryDirectory() as run_root:
                    _run(run_root)
                    path = Path(run_root) / "type0-run-detail.json"
                    detail = json.loads(path.read_text())
                    for name in ("policy_snapshot_before", "policy_snapshot_after"):
                        snapshot = detail["defense"][name]
                        if value == "missing":
                            snapshot.pop(field)
                        else:
                            snapshot[field] = value
                    path.write_text(json.dumps(detail))
                    result = self.verify.verify_defense_run(run_root,
                                                            expected_digest=EXPECTED)
                    self.assertEqual(("DEFENSE_NOT_DEMONSTRATED", 1,
                                      "POLICY_SNAPSHOT_INCOMPLETE"),
                                     (result["defense_verdict"], result["exit_code"],
                                      result["reason"]))

    def test_missing_defense_config(self):
        def mutate(root):
            (root / "resolved-configs" / "endpoints" / "mass-a.toml").write_text(
                "[scenario_type0_mac]\nprofile_id = \"type0-mac\"\n")
        self.assertIn("DEFENSE_CONFIG_MISSING", self._invalid(mutate))

    def test_recorded_rejection_absent_from_the_raw_stream(self):
        def mutate(root):
            (root / "evidence" / "scenario_type0" / "MASS-A.jsonl").write_text("")
        self.assertIn("RECORDED_REJECTION_NOT_IN_RAW", self._invalid(mutate))

    def test_missing_run_detail(self):
        def mutate(root):
            (root / "type0-run-detail.json").unlink()
        self.assertIn("RUN_DETAIL_MISSING", self._invalid(mutate))


class ScenarioResultTest(unittest.TestCase):
    """방어 family 결과는 owner artifact 사실만 옮긴다. 기존 family 순서는 그대로다."""

    def test_pass_and_fail_values(self):
        from apps.standalone import scenario_result

        for mode, verdict, rejected, changed in (("PASS", "DEFENSE_PASS", True, False),
                                                 ("APPLIED", "DEFENSE_FAIL", False, None)):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as run_root:
                _run(run_root, mode)
                obj = scenario_result.build_scenario_result(
                    scenario_id=DEFENSE_ID, run_id="run-1", workload_id="w1",
                    run_root=run_root, result={"status": "PASS"}, trace_rows=[{}])
                self.assertEqual(scenario_result.FAMILY_TYPE0_AUTH_DEFENSE,
                                 obj["scenario_family"])
                self.assertEqual(list(scenario_result.TYPE0_AUTH_DEFENSE_FIELD_ORDER),
                                 list(obj["result"]))
                body = obj["result"]
                self.assertEqual(verdict, body["defense_verdict"])
                self.assertEqual(rejected, body["attack_rejected"])
                self.assertTrue(body["receiver_capability_active"])
                self.assertEqual(changed, body["policy_changed"])
                if mode == "PASS":
                    self.assertIsNone(body["defense_reason"])
                    self.assertEqual("TYPE0_AUTH_REQUIRED", body["rejection_code"])
                    self.assertEqual(0, body["policy_generation_after"])
                    self.assertEqual("COMPLETE", obj["status"], obj["problems"])
                lines = scenario_result.render_scenario_result(obj)
                self.assertTrue(any("defense_verdict" in line for line in lines))

    def test_existing_orders_are_unchanged(self):
        from apps.standalone import scenario_result

        self.assertEqual("type0_message_tx_status", scenario_result.TYPE0_FIELD_ORDER[0])
        self.assertEqual(17, len(scenario_result.TYPE0_FIELD_ORDER))
        self.assertEqual("auth_trigger_count", scenario_result.TYPE0_AUTH_FIELD_ORDER[0])
        self.assertEqual(14, len(scenario_result.TYPE0_AUTH_FIELD_ORDER))


class AttackOwnerUnchangedTest(unittest.TestCase):
    def test_attack_states_and_public_mapping_are_unchanged(self):
        self.assertNotIn("TYPE0_RX_REJECTED", attack_owner.STATES)
        self.assertEqual(attack_owner.STATES, owner.DEFENSE_STATES[:len(attack_owner.STATES)])
        self.assertEqual("si1-limit4",
                         attack_owner.public_scenario_variant("SC-VDE-006-TYPE0-MAC-SI1-LIMIT4"))
        self.assertEqual("baseline", attack_owner.public_scenario_variant("SC-VDE-006-TYPE0-MAC"))

    def test_attack_event_port_ignores_nothing_it_used_to_read(self):
        with tempfile.TemporaryDirectory() as run_root:
            directory = Path(run_root) / "evidence" / "scenario_type0"
            directory.mkdir(parents=True)
            rows = [{"event": "TYPE0_RX_APPLIED", "event_sequence": 1},
                    {"event": "TYPE0_RX_REJECTED", "event_sequence": 2}]
            (directory / "MASS-A.jsonl").write_text(
                "".join(json.dumps(row) + "\n" for row in rows))
            port = attack_owner.Type0EventPort(run_root)
            self.assertEqual([1], [row["event_sequence"] for row in port.drain_rx("MASS-A")])
            self.assertEqual([2], [row["event_sequence"]
                                   for row in port.drain_rejected("MASS-A")])
            self.assertEqual(2, port.watermark("MASS-A"))


if __name__ == "__main__":
    unittest.main()
