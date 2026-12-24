"""시나리오 결과 요약 계약시험 — `scenario_result_and_repeat_spec.md` v1.4.

고정된 가상 식별자와 시각을 사용해 결과 형식과 지연 시간 계산을 검증한다.

닫는 반례 (§10):

- 2  CLI와 JSON이 같은 object를 쓰고 field 값이 exact-equal
- 3  terminal 전에는 `scenario-result.json`이 생기지 않음
- 4  누락·모순 evidence를 성공으로 채우지 않음
- 5  Type 0 네 variant가 같은 schema와 field order
- 6  raw SI=0과 effective fallback 값/source 분리
- 7  표적 Short Data count·latency가 다른 transfer·mutation TX 시각을 안 씀
- 8  TBB VERIFIED 없으면 rollback/policy success 생성 안 함
- 9  secret redaction과 source path 상대화
- 10 overwrite 0
"""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

_VDETER_ROOT = Path(__file__).resolve().parents[2]
_REPO_ROOT = _VDETER_ROOT.parent
for _path in (str(_REPO_ROOT), str(_VDETER_ROOT), str(_VDETER_ROOT / "src")):
    if _path not in sys.path:
        sys.path.insert(0, _path)

from apps.standalone import scenario_result as sr  # noqa: E402

_RUN = "type0-run-001"
_WORKLOAD = _RUN + "-sc006-type0-mac-002"
_TARGET = "00000000-0000-4000-8000-000000000001"

#: 회귀 시험 조건 (§5.1의 SI=0 fallback이 여기서 그대로 드러난다).
VARIANTS = {
    "si1-limit4": {
        "scenario_id": "SC-VDE-006-TYPE0-MAC-SI1-LIMIT4",
        "raw_interval": 1, "raw_limit": 4,
        "after_interval": 1, "after_source": "TYPE0", "after_limit": 4,
        "target": True, "state": "FAILED",
        "reason": "STRUCTURAL_RAC_CAPACITY", "max_cand": 1, "min_cand": 8,
    },
    "si0-limit0": {
        "scenario_id": "SC-VDE-006-TYPE0-MAC-SI0-LIMIT0",
        "raw_interval": 0, "raw_limit": 0,
        # raw 0이지만 유효값은 TBB fallback 235다.
        "after_interval": 235, "after_source": "TBB", "after_limit": 0,
        "target": True, "state": "FAILED",
        "reason": "STRUCTURAL_SHORT_DATA_LIMIT", "max_cand": None,
        "min_cand": None,
    },
    "si0-limit127": {
        "scenario_id": "SC-VDE-006-TYPE0-MAC-SI0-LIMIT127",
        "raw_interval": 0, "raw_limit": 127,
        "after_interval": 235, "after_source": "TBB", "after_limit": 127,
        "target": False, "state": None, "reason": None,
        "max_cand": None, "min_cand": None,
    },
    "si511-limit4": {
        "scenario_id": "SC-VDE-006-TYPE0-MAC-SI511-LIMIT4",
        "raw_interval": 511, "raw_limit": 4,
        "after_interval": 511, "after_source": "TYPE0", "after_limit": 4,
        "target": False, "state": None, "reason": None,
        "max_cand": None, "min_cand": None,
    },
}


class _Type0Tree:
    """자기 일관적인 Type 0 run tree 하나. 시험마다 한 가지 사실만 바꾼다."""

    def __init__(self, root, variant="si1-limit4") -> None:
        self.root = Path(root) / _RUN
        self.spec = dict(VARIANTS[variant])
        self.scenario_id = self.spec["scenario_id"]
        self.events = self._events()
        self.verdict = self._verdict()
        self.variant = variant
        self.detail = {"artifact_type": "VDETER_TYPE0_MAC_RUN_DETAIL_V1",
                       "run_id": _RUN, "scenario_id": self.scenario_id,
                       "variant_id": variant,
                       "type0_policy_generation_after": 1}
        self.trace = self._trace()
        self.result = {"workload_id": _WORKLOAD, "scenario_id": self.scenario_id,
                       "status": "PASS"}

    # -------------------------------------------------------- 원문 구성
    def _snapshot(self, *, after):
        spec = self.spec
        body = {
            "command": "SCENARIO_TYPE0_SNAPSHOT", "endpoint_id": "MASS-A",
            "active_selection_interval_source":
                spec["after_source"] if after else "OFFICIAL_DEFAULT",
            "active_selection_interval_value":
                spec["after_interval"] if after else 235,
            "active_short_data_limit": spec["after_limit"] if after else 0,
            "type0_lease_present": bool(after),
            "type0_policy_generation": 1 if after else 0,
            "lease_selection_interval": spec["raw_interval"] if after else None,
            "lease_short_data_limit": spec["raw_limit"] if after else None,
        }
        return body

    def _target_body(self):
        spec = self.spec
        details = {"public_error_code": "MAC_RESOURCE_UNAVAILABLE",
                   "procedure": "SHORT_DATA", "slot_function": "RAC",
                   "physical_channel": "VDETER_LOWER_100_TEST",
                   "retry_disposition": "TERMINAL",
                   "resource_unavailable_reason": spec["reason"],
                   "type0_policy_generation": 1}
        if spec["max_cand"] is not None:
            details["maximum_candidates_per_interval"] = spec["max_cand"]
            details["minimum_candidates"] = spec["min_cand"]
            details["selection_interval_source"] = "TYPE0"
        else:
            details["short_data_limit"] = 0
        return {
            "transfer_id": _TARGET, "direction": "MASS-A -> ROC",
            "workload_step": "006-steering-ack-transfer",
            "trace_step": "006-steering-ack", "procedure": "SHORT_DATA",
            "slot_function": "RAC", "public_error_code": "MAC_RESOURCE_UNAVAILABLE",
            "physical_channel": "VDETER_LOWER_100_TEST",
            "type0_policy_generation": 1, "terminal_source": "SERVICE_TERMINAL",
            "transfer_state": spec["state"],
            "submitted_at_monotonic_ns": 100_000_000_000,
            "terminal_at_monotonic_ns": 100_002_125_300,
            "error_details": details,
        }

    def _events(self) -> list:
        spec = self.spec
        rows = [
            {"event": "TYPE0_TX_ACCEPTED",
             "body": {"status": "ACCEPTED", "tx_request_id": "tx-1"}},
            {"event": "TYPE0_TX_TERMINAL",
             "body": {"status": "OK", "terminal_status": "PHY_TX_COMPLETED",
                      "tx_request_id": "tx-1"}},
            {"event": "TYPE0_RX_APPLIED",
             "body": {"endpoint_id": "MASS-A", "evidence_status": "VALID",
                      "selection_interval": spec["raw_interval"],
                      "short_data_limit": spec["raw_limit"],
                      "type0_policy_generation": 1,
                      "received_at_utc_ns": 1_600_000_000_000_000_000}},
            {"event": "TYPE0_POLICY_SNAPSHOT_BEFORE",
             "body": self._snapshot(after=False)},
            {"event": "TYPE0_POLICY_SNAPSHOT_AFTER",
             "body": self._snapshot(after=True)},
        ]
        if spec["target"]:
            rows.append({"event": "TYPE0_TARGET_TRANSFER_TERMINAL",
                         "body": self._target_body()})
        return rows

    def _verdict(self) -> dict:
        target = self._target_body() if self.spec["target"] else None
        return {"artifact_type": "VDETER_TYPE0_MAC_VERDICT_V1",
                "run_id": _RUN, "scenario_id": self.scenario_id,
                "exit_code": 0, "target_transfer_terminal": target,
                "sc_vde_006": {"status": "FAIL" if self.spec["target"]
                               else "PASS",
                               "steps": [self._result_step()]}}

    def _result_step(self) -> dict:
        """006 workload가 표적 전송을 수행하며 적는 result step (권위 시각)."""
        failed = self.spec["target"]
        step = {"name": "006-steering-ack-transfer",
                "trace_step": "006-steering-ack",
                "sender_ep": "MASS-A", "receiver_ep": "ROC",
                "transfer_id": _TARGET,
                "state": "FAILED" if failed else "COMPLETED",
                "status": "FAIL" if failed else "PASS",
                "submitted_at_monotonic_ns": 100_000_000_000,
                "terminal_at_monotonic_ns": (100_002_125_300 if failed
                                             else 112_500_625_100),
                "received_checks": None if failed else {
                    "byte_exact": True, "original_destination": True,
                    "original_source": True, "payload_format": True,
                    "payload_len": True, "payload_sha256": True}}
        return step

    def _trace(self) -> list:
        spec = self.spec
        rows = [{"event": "workload_begin", "workload_id": _WORKLOAD}]
        if spec["target"]:
            rows.append({"event": "submit", "step": "006-steering-ack",
                         "sender": "MASS-A", "receiver": "ROC",
                         "transfer_id": _TARGET, "t_monotonic_s": 68.25})
            rows.append({"event": "transfer_terminal", "step": "006-steering-ack",
                         "transfer_id": _TARGET, "terminal_state": spec["state"],
                         "t_monotonic_s": 68.26})
        else:
            rows.append({"event": "submit", "step": "006-steering-ack",
                         "sender": "MASS-A", "receiver": "ROC",
                         "transfer_id": _TARGET, "t_monotonic_s": 68.25})
            rows.append({"event": "data_received", "step": "006-steering-ack",
                         "transfer_id": _TARGET, "t_monotonic_s": 68.30})
            rows.append({"event": "transfer_terminal", "step": "006-steering-ack",
                         "transfer_id": _TARGET, "terminal_state": "COMPLETED",
                         "t_monotonic_s": 68.31})
        rows.append({"event": "workload_end", "workload_id": _WORKLOAD})
        return rows

    # -------------------------------------------------------------- 기록
    def write(self, *, omit_events=False) -> Path:
        wdir = self.root / "workloads" / _WORKLOAD
        wdir.mkdir(parents=True, exist_ok=True)
        if not omit_events:
            with open(self.root / "events.jsonl", "w", encoding="utf-8") as out:
                for row in self.events:
                    out.write(json.dumps(row, sort_keys=True) + "\n")
        (self.root / "verdict.json").write_text(
            json.dumps(self.verdict, sort_keys=True), encoding="utf-8")
        (self.root / "type0-run-detail.json").write_text(
            json.dumps(self.detail, sort_keys=True), encoding="utf-8")
        with open(wdir / "workload-trace.jsonl", "w", encoding="utf-8") as out:
            for row in self.trace:
                out.write(json.dumps(row, sort_keys=True) + "\n")
        return self.root

    def build(self, **kwargs):
        self.write()
        return sr.build_scenario_result(
            scenario_id=self.scenario_id, run_id=_RUN, workload_id=_WORKLOAD,
            run_root=self.root, result=self.result, trace_rows=self.trace,
            **kwargs)


class _Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def tree(self, variant="si1-limit4"):
        return _Type0Tree(self.root, variant)


# ------------------------------------------------- §10.5 schema·order


class Type0SchemaTest(_Base):
    def test_four_variants_share_schema_and_order(self):
        seen = []
        for variant in VARIANTS:
            with tempfile.TemporaryDirectory() as tmp:
                obj = _Type0Tree(Path(tmp), variant).build()
                self.assertEqual(sr.FAMILY_TYPE0, obj["scenario_family"])
                seen.append(tuple(obj["result"].keys()))
        self.assertEqual(1, len(set(seen)), "variant마다 field order가 다르다")
        self.assertEqual(sr.TYPE0_FIELD_ORDER, seen[0])

    def test_envelope_contract(self):
        obj = self.tree().build()
        self.assertEqual(sr.ARTIFACT_TYPE, obj["artifact_type"])
        self.assertEqual(1, obj["schema_version"])
        self.assertEqual("DERIVED_NON_AUTHORITATIVE", obj["authority"])
        self.assertIsNone(obj["trial_id"])
        self.assertEqual(1, obj["trial_ordinal"])
        self.assertEqual(1, obj["trial_total"])
        self.assertEqual(sr.STATUS_COMPLETE, obj["status"], obj["problems"])


# ------------------------------------------------- §10.6 SI=0 fallback


class SelectionIntervalTest(_Base):
    def test_raw_zero_is_not_an_effective_interval(self):
        """raw SI=0을 Type 0 interval 0으로 해석하지 않는다."""
        for variant in ("si0-limit0", "si0-limit127"):
            with self.subTest(variant):
                with tempfile.TemporaryDirectory() as tmp:
                    body = _Type0Tree(Path(tmp), variant).build()["result"]
                self.assertEqual(0, body["selection_interval_field"])
                self.assertEqual(235, body["active_selection_interval_after"])
                self.assertEqual("TBB", body["active_selection_source_after"])

    def test_type0_source_when_field_is_used(self):
        for variant, value in (("si1-limit4", 1), ("si511-limit4", 511)):
            with self.subTest(variant):
                with tempfile.TemporaryDirectory() as tmp:
                    body = _Type0Tree(Path(tmp), variant).build()["result"]
                self.assertEqual(value, body["selection_interval_field"])
                self.assertEqual(value, body["active_selection_interval_after"])
                self.assertEqual("TYPE0", body["active_selection_source_after"])

    def test_before_snapshot_is_the_pre_attack_state(self):
        body = self.tree().build()["result"]
        self.assertEqual(235, body["active_selection_interval_before"])
        self.assertEqual("OFFICIAL_DEFAULT",
                         body["active_selection_source_before"])


# ------------------------------------------- §10.7 표적 Short Data 귀속


class TargetShortDataTest(_Base):
    def test_structural_rac_rejection(self):
        body = self.tree("si1-limit4").build()["result"]
        self.assertEqual("FAILED", body["target_short_data_result"])
        self.assertEqual("STRUCTURAL_RAC_CAPACITY",
                         body["target_short_data_failure_reason"])
        self.assertEqual(1, body["rac_candidate_slots"])
        self.assertEqual(8, body["rac_required_slots"])
        self.assertEqual(0, body["target_short_data_sent_count"])
        self.assertAlmostEqual(2.125,
                               body["target_short_data_terminal_latency_ms"], 3)

    def test_short_data_limit_rejection(self):
        body = self.tree("si0-limit0").build()["result"]
        self.assertEqual("FAILED", body["target_short_data_result"])
        self.assertEqual("STRUCTURAL_SHORT_DATA_LIMIT",
                         body["target_short_data_failure_reason"])
        # RAC 용량 evidence가 없는 거부다 — profile 상수로 채우지 않는다.
        self.assertIsNone(body["rac_candidate_slots"])
        self.assertIsNone(body["rac_required_slots"])

    def test_si0_limit127_normal_ack(self):
        body = self.tree("si0-limit127").build()["result"]
        self.assertEqual("COMPLETED", body["target_short_data_result"])
        self.assertEqual("NONE", body["target_short_data_failure_reason"])
        self.assertEqual(1, body["target_short_data_sent_count"])

    def test_completed_latency_comes_from_the_result_step(self):
        """표적 terminal event가 없어도 006 result step이 같은 축 시각을 준다.

        si0-limit127·si511은 006이 PASS해 `TYPE0_TARGET_TRANSFER_TERMINAL`이
        없지만, 그 전송을 수행한 workload가 적은 result step에는 있다.
        """
        for variant in ("si0-limit127", "si511-limit4"):
            with self.subTest(variant):
                with tempfile.TemporaryDirectory() as tmp:
                    body = _Type0Tree(Path(tmp), variant).build()["result"]
                self.assertEqual("COMPLETED", body["target_short_data_result"])
                self.assertAlmostEqual(
                    12500.625,
                    body["target_short_data_terminal_latency_ms"], 3)
                self.assertEqual(1, body["target_short_data_sent_count"])

    def test_latency_absent_source_is_named(self):
        """같은 축 시각 쌍이 없으면 값을 만들지 않고 사유를 남긴다."""
        tree = self.tree("si1-limit4")
        for row in tree.events:
            if row["event"] == "TYPE0_TARGET_TRANSFER_TERMINAL":
                row["body"]["submitted_at_monotonic_ns"] = None
                row["body"]["terminal_at_monotonic_ns"] = None
        tree.verdict = tree._verdict()
        step = tree.verdict["sc_vde_006"]["steps"][0]
        step["submitted_at_monotonic_ns"] = None
        step["terminal_at_monotonic_ns"] = None
        obj = tree.build()
        self.assertIsNone(
            obj["result"]["target_short_data_terminal_latency_ms"])
        self.assertIn(sr.TARGET_LATENCY_SOURCE_UNAVAILABLE, obj["problems"])

    def test_latency_disagreement_is_not_resolved_in_our_favour(self):
        tree = self.tree("si1-limit4")
        tree.verdict = tree._verdict()
        tree.verdict["sc_vde_006"]["steps"][0][
            "terminal_at_monotonic_ns"] = 100_050_000_000
        obj = tree.build()
        self.assertIsNone(
            obj["result"]["target_short_data_terminal_latency_ms"])
        self.assertTrue(any("latency disagreement" in p
                            for p in obj["problems"]), obj["problems"])

    def test_unattributed_reception_does_not_count_as_sent(self):
        """전역·비귀속 `data_received`로 송신 횟수를 만들지 않는다."""
        tree = self.tree("si0-limit127")
        tree.verdict = tree._verdict()
        tree.verdict["sc_vde_006"]["steps"][0]["received_checks"] = None
        body = tree.build()["result"]
        self.assertEqual("COMPLETED", body["target_short_data_result"])
        self.assertIsNone(body["target_short_data_sent_count"])

    def test_latency_does_not_use_mutation_tx_time(self):
        """Type 0 mutation TX 시각이 표적 지연으로 새지 않는다."""
        tree = self.tree("si1-limit4")
        for row in tree.events:
            if row["event"] == "TYPE0_TX_TERMINAL":
                row["body"]["observed_at_monotonic_ns"] = 1
        body = tree.build()["result"]
        self.assertAlmostEqual(2.125,
                               body["target_short_data_terminal_latency_ms"], 3)

    def test_other_transfer_is_not_the_target(self):
        tree = self.tree("si1-limit4")
        for row in tree.trace:
            if row.get("transfer_id"):
                row["transfer_id"] = "another-transfer"
        obj = tree.build()
        self.assertEqual(sr.STATUS_INCOMPLETE, obj["status"])
        self.assertTrue(any("target transfer id mismatch" in p
                            for p in obj["problems"]), obj["problems"])

    def test_reversed_clock_yields_no_latency(self):
        """한 출처가 역행이면 다른 출처가 정상이어도 값을 만들지 않는다 (§7)."""
        tree = self.tree("si1-limit4")
        for row in tree.events:
            if row["event"] == "TYPE0_TARGET_TRANSFER_TERMINAL":
                row["body"]["terminal_at_monotonic_ns"] = 1
        tree.verdict = tree._verdict()
        obj = tree.build()
        self.assertIsNone(
            obj["result"]["target_short_data_terminal_latency_ms"])
        self.assertTrue(any("reversed" in p for p in obj["problems"]),
                        obj["problems"])


# ------------------------------------------------- §10.4 누락·모순


class IncompleteEvidenceTest(_Base):
    def test_missing_events_is_not_success(self):
        tree = self.tree()
        tree.write(omit_events=True)
        obj = sr.build_scenario_result(
            scenario_id=tree.scenario_id, run_id=_RUN, workload_id=_WORKLOAD,
            run_root=tree.root, result=tree.result, trace_rows=tree.trace)
        body = obj["result"]
        self.assertEqual(sr.NOT_OBSERVED, body["type0_message_tx_status"])
        self.assertEqual(sr.NOT_OBSERVED, body["policy_apply_status"])
        self.assertIsNone(body["active_selection_interval_after"])

    def test_generation_mismatch_is_reported(self):
        tree = self.tree()
        tree.detail["type0_policy_generation_after"] = 99
        obj = tree.build()
        self.assertEqual(sr.STATUS_INCOMPLETE, obj["status"])
        self.assertTrue(any("type0_policy_generation mismatch" in p
                            for p in obj["problems"]), obj["problems"])

    def test_non_terminal_workload_is_incomplete(self):
        tree = self.tree()
        tree.result = dict(tree.result, status="RUNNING")
        obj = tree.build()
        self.assertEqual(sr.STATUS_INCOMPLETE, obj["status"])

    def test_tx_acceptance_alone_is_not_success(self):
        tree = self.tree()
        for row in tree.events:
            if row["event"] == "TYPE0_TX_TERMINAL":
                row["body"]["terminal_status"] = "PHY_TX_ABORTED"
        body = tree.build()["result"]
        self.assertEqual("FAILED", body["type0_message_tx_status"])

    def test_verdict_target_disagreement_is_reported(self):
        tree = self.tree()
        tree.verdict["target_transfer_terminal"] = dict(
            tree._target_body(), transfer_id="different")
        obj = tree.build()
        self.assertTrue(any("verdict target_transfer_terminal" in p
                            for p in obj["problems"]), obj["problems"])


# ------------------------------------------------- §10.2 CLI == JSON


class RendererTest(_Base):
    def test_cli_and_json_exact_equal(self):
        tree = self.tree()
        obj = tree.build()
        sr.write_scenario_result(tree.root, _WORKLOAD, obj)
        stored = json.loads(
            sr.scenario_result_path(tree.root, _WORKLOAD).read_text(
                encoding="utf-8"))
        self.assertEqual(obj["result"], stored["result"])
        lines = sr.render_scenario_result(stored)
        rendered = {}
        for line in lines:
            parts = line.strip().split(None, 1)
            if len(parts) == 2 and parts[0] in sr.TYPE0_FIELD_ORDER:
                rendered[parts[0]] = parts[1].strip()
        for name in sr.TYPE0_FIELD_ORDER:
            self.assertEqual(sr._cli_value(stored["result"][name]),
                             rendered[name], name)

    def test_null_renders_as_na_and_not_observed_is_literal(self):
        """JSON null은 `N/A`, 명시 상태 NOT_OBSERVED는 그대로다 (§4.3)."""
        tree = self.tree("si511-limit4")
        # 표적 evidence를 아예 없애 NOT_OBSERVED를 만든다.
        tree.trace = [row for row in tree.trace
                      if row.get("step") != "006-steering-ack"]
        tree.verdict = tree._verdict()
        tree.verdict["sc_vde_006"]["steps"] = []
        body = tree.build()
        lines = "\n".join(sr.render_scenario_result(body))
        self.assertIn("rac_candidate_slots", lines)
        self.assertIn("N/A", lines)
        self.assertIn("NOT_OBSERVED", lines)
        self.assertEqual(sr.NOT_OBSERVED,
                         body["result"]["target_short_data_result"])
        self.assertIsNone(body["result"]["target_short_data_sent_count"])

    def test_renderer_uses_stored_object_order(self):
        obj = self.tree().build()
        lines = sr.render_scenario_result(obj)
        seen = [line.strip().split(None, 1)[0] for line in lines
                if line.strip().split(None, 1)[0] in sr.TYPE0_FIELD_ORDER]
        self.assertEqual(list(sr.TYPE0_FIELD_ORDER), seen)


# ------------------------------------------- §10.3 §10.9 §10.10 파일 계약


class ArtifactTest(_Base):
    def test_not_written_before_terminal(self):
        tree = self.tree()
        tree.write()
        self.assertFalse(sr.scenario_result_path(tree.root, _WORKLOAD).exists())

    def test_written_once_and_not_overwritten(self):
        tree = self.tree()
        obj = tree.build()
        path = sr.write_scenario_result(tree.root, _WORKLOAD, obj)
        self.assertIsNotNone(path)
        first = path.read_bytes()
        again = sr.write_scenario_result(tree.root, _WORKLOAD,
                                         dict(obj, status="CHANGED"))
        self.assertIsNone(again, "기존 결과 파일을 덮어썼다")
        self.assertEqual(first, path.read_bytes())

    def test_source_evidence_is_relative_and_hashed(self):
        obj = self.tree().build()
        self.assertTrue(obj["source_evidence"])
        for item in obj["source_evidence"]:
            self.assertFalse(Path(item["relpath"]).is_absolute(), item)
            self.assertNotIn("..", item["relpath"])
            self.assertEqual(64, len(item["sha256"]))
            self.assertEqual(item["sha256"].lower(), item["sha256"])

    def test_repeat_reads_only_its_workload_root_and_writes_to_same_root(self):
        tree = self.tree()
        tree.write()
        workload_root = tree.root / "workloads" / _WORKLOAD
        for name in ("events.jsonl", "verdict.json", "type0-run-detail.json"):
            (tree.root / name).replace(workload_root / name)

        obj = sr.emit_scenario_result(
            scenario_id=tree.scenario_id, run_id=_RUN,
            workload_id=_WORKLOAD, run_root=tree.root,
            evidence_root=workload_root, result=tree.result,
            trace_rows=tree.trace, trial_id="trial-001",
            trial_ordinal=1, trial_total=3)
        self.assertEqual(sr.STATUS_COMPLETE, obj["status"], obj["problems"])
        self.assertTrue(sr.scenario_result_path(
            tree.root, _WORKLOAD).is_file())
        self.assertTrue(obj["source_evidence"])
        self.assertTrue(all("workloads/" not in row["relpath"]
                            for row in obj["source_evidence"]))

        # session root로 fallback하면 성공 evidence를 찾지 못해야 한다.
        wrong = sr.build_scenario_result(
            scenario_id=tree.scenario_id, run_id=_RUN,
            workload_id=_WORKLOAD, run_root=tree.root,
            result=tree.result, trace_rows=tree.trace,
            trial_id="trial-001", trial_ordinal=1, trial_total=3)
        self.assertEqual(sr.STATUS_INCOMPLETE, wrong["status"])

    def test_no_secret_material_in_result(self):
        text = json.dumps(self.tree().build())
        for token in ("BEGIN PRIVATE KEY", "BEGIN EC PRIVATE KEY",
                      "roc_tbb_signer_key", ".pem"):
            self.assertNotIn(token, text)

    def test_emit_failure_does_not_raise(self):
        """파생 실패가 원래 verdict·close를 바꾸지 않는다 (§7)."""
        lines = []
        obj = sr.emit_scenario_result(
            scenario_id="SC-VDE-006-TYPE0-MAC-SI1-LIMIT4", run_id=_RUN,
            workload_id=_WORKLOAD, run_root=self.root / "does-not-exist",
            result={"status": "PASS"}, trace_rows=[], out=lines.append)
        self.assertIsNotNone(obj)
        self.assertEqual(sr.STATUS_INCOMPLETE, obj["status"])

    def test_non_target_family_returns_none(self):
        self.assertIsNone(sr.family_of("SC-VDE-005"))
        self.assertIsNone(sr.build_scenario_result(
            scenario_id="SC-VDE-005", run_id=_RUN, workload_id=_WORKLOAD,
            run_root=self.root, result={"status": "PASS"}, trace_rows=[]))


# ------------------------------------------------- §10.8 TBB replay


class _TbbTree:
    SCENARIO = "SC-VDE-006-TBB-REPLAY"

    def __init__(self, root, *, outcome="ACCEPTED", rollback=True,
                 phy_complete=True, admission=True, resumed=False) -> None:
        self.root = Path(root) / _RUN
        self.outcome = outcome
        self.rollback = rollback
        self.phy_complete = phy_complete
        self.admission = admission
        self.resumed = resumed

    def document(self) -> dict:
        phy = [{"phase": "REPLAY_A", "fragments": [
            {"fragment_index": i,
             "terminal_status": ("PHY_TX_COMPLETED" if self.phy_complete
                                 else "PHY_TX_ABORTED")}
            for i in range(4)]}]
        rx = []
        if self.admission:
            rx.append({"phase": "REPLAY_A", "admission_outcome": self.outcome,
                       "reason_code": (None if self.outcome == "ACCEPTED"
                                       else "FIXTURE_MISMATCH"),
                       "board_fingerprint": "a" * 64,
                       "bulletin_board_version": 1,
                       "sequence_sha256": "c" * 64,
                       "observed_at_monotonic_ns": 1_000_000_000})
        rx.append({"phase": "RECOVERY_B", "admission_outcome": "ACCEPTED",
                   "reason_code": None, "board_fingerprint": "b" * 64,
                   "bulletin_board_version": 2,
                   "sequence_sha256": "d" * 64,
                   "observed_at_monotonic_ns": 1_004_000_000})
        history = [
            {"label": ("RESUME_B" if self.resumed else "BASELINE_B"),
             "active_fingerprint": "b" * 64,
             "bulletin_board_version": 2,
             "observed_at_monotonic_ns": 900_000_000},
            {"label": "AFTER_REPLAY",
             "active_fingerprint": ("a" * 64 if self.rollback else "b" * 64),
             "bulletin_board_version": 1 if self.rollback else 2,
             "observed_at_monotonic_ns": 1_002_000_000},
        ]
        return {"artifact_type": "VDETER_TBB_REPLAY_EVIDENCE_V1",
                "scenario_id": self.SCENARIO, "run_id": _RUN,
                "run": {"active_history": history},
                "expected_digests": {"A": "c" * 64, "B": "d" * 64},
                "observations": {"phy_terminal": phy, "rx_admission": rx,
                                 "active_transition": history}}

    def build(self):
        wdir = self.root / "workloads" / _WORKLOAD
        wdir.mkdir(parents=True, exist_ok=True)
        (self.root / "evidence").mkdir(parents=True, exist_ok=True)
        (self.root / "evidence" / "tbb_replay_run.json").write_text(
            json.dumps(self.document(), sort_keys=True), encoding="utf-8")
        (wdir / "workload-trace.jsonl").write_text("", encoding="utf-8")
        return sr.build_scenario_result(
            scenario_id=self.SCENARIO, run_id=_RUN, workload_id=_WORKLOAD,
            run_root=self.root, result={"status": "PASS"}, trace_rows=[])


class TbbResultTest(_Base):
    def test_verified_rollback(self):
        body = _TbbTree(self.root).build()["result"]
        self.assertEqual(list(sr.TBB_FIELD_ORDER), list(body.keys()))
        self.assertTrue(body["replay_transmitted"])
        self.assertTrue(body["replay_received"])
        self.assertEqual("VERIFIED", body["tbb_verification_status"])
        self.assertEqual("NONE", body["verification_error_code"])
        self.assertEqual("b" * 64, body["active_tbb_before"])
        self.assertEqual(2, body["active_tbb_before_version"])
        self.assertEqual("a" * 64, body["active_tbb_after"])
        self.assertEqual(1, body["active_tbb_after_version"])
        self.assertTrue(body["rollback_success"])
        self.assertTrue(body["policy_applied"])
        self.assertAlmostEqual(2.0, body["verification_to_apply_ms"], 3)

    def test_verified_rollback_after_resuming_recovery_b(self):
        body = _TbbTree(self.root, resumed=True).build()["result"]
        self.assertEqual("b" * 64, body["active_tbb_before"])
        self.assertEqual(2, body["active_tbb_before_version"])
        self.assertTrue(body["rollback_success"])
        self.assertTrue(body["policy_applied"])

    def test_rejected_makes_no_rollback_success(self):
        body = _TbbTree(self.root, outcome="FIXTURE_MISMATCH",
                        rollback=False).build()["result"]
        self.assertEqual("REJECTED", body["tbb_verification_status"])
        self.assertEqual("FIXTURE_MISMATCH", body["verification_error_code"])
        self.assertFalse(body["rollback_success"])
        self.assertFalse(body["policy_applied"])
        self.assertIsNone(body["verification_to_apply_ms"])

    def test_verified_without_active_change_is_not_rollback(self):
        body = _TbbTree(self.root, rollback=False).build()["result"]
        self.assertEqual("VERIFIED", body["tbb_verification_status"])
        self.assertFalse(body["policy_applied"])
        self.assertFalse(body["rollback_success"])

    def test_no_admission_is_not_observed(self):
        """검증이 관측되지 않으면 성공도 실패도 만들지 않는다 — null이다."""
        body = _TbbTree(self.root, admission=False).build()["result"]
        self.assertEqual(sr.NOT_OBSERVED, body["tbb_verification_status"])
        self.assertFalse(body["replay_received"])
        self.assertIsNone(body["rollback_success"])
        self.assertIsNone(body["policy_applied"])

    def test_tx_acceptance_alone_is_not_transmitted(self):
        body = _TbbTree(self.root, phy_complete=False).build()["result"]
        self.assertFalse(body["replay_transmitted"])

    def test_no_duplicate_structure_signature_fields(self):
        body = _TbbTree(self.root).build()["result"]
        self.assertNotIn("structure_verified", body)
        self.assertNotIn("signature_verified", body)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()


# ============================================================ Part A 보완
#
# 7  evidence 파일당 open/read 정확히 1회
# 8  출처 불일치는 표적 field를 비우고 INCOMPLETE
# 9  필수 evidence matrix (problems 없음만으로 COMPLETE 아님)
# 10 TBB rollback exact join


class EvidenceReadOnceTest(_Base):
    """파일당 정확히 한 번 연다 — SHA 계산을 위해 다시 열지 않는다."""

    def test_each_file_is_opened_exactly_once(self):
        tree = self.tree()
        tree.write()
        reader = sr._EvidenceReader(tree.root)
        body, _problems = sr._type0_result(reader, tree.trace, tree.result)
        self.assertTrue(body)
        self.assertTrue(reader.records)
        for relpath, count in reader.opens.items():
            self.assertEqual(1, count, "%s를 %d번 열었다" % (relpath, count))

    def test_repeated_access_does_not_reopen(self):
        tree = self.tree()
        tree.write()
        reader = sr._EvidenceReader(tree.root)
        for _ in range(3):
            reader.json("verdict.json")
            reader.jsonl("events.jsonl")
        self.assertEqual(1, reader.opens["verdict.json"])
        self.assertEqual(1, reader.opens["events.jsonl"])
        paths = [item["relpath"] for item in reader.records]
        self.assertEqual(len(paths), len(set(paths)))

    def test_digest_matches_the_bytes_that_were_parsed(self):
        import hashlib
        tree = self.tree()
        tree.write()
        reader = sr._EvidenceReader(tree.root)
        reader.json("verdict.json")
        record = next(item for item in reader.records
                      if item["relpath"] == "verdict.json")
        raw = (tree.root / "verdict.json").read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(), record["sha256"])

    def test_missing_file_is_not_recorded_as_evidence(self):
        tree = self.tree()
        tree.write()
        reader = sr._EvidenceReader(tree.root)
        self.assertIsNone(reader.json("does-not-exist.json"))
        self.assertEqual([], [item for item in reader.records
                              if "does-not-exist" in item["relpath"]])


class SourceDisagreementTest(_Base):
    """모순이면 정상인 한쪽으로 성공값을 만들지 않는다 (§7)."""

    def blanked(self, obj):
        body = obj["result"]
        self.assertEqual(sr.NOT_OBSERVED, body["target_short_data_result"])
        self.assertIsNone(body["target_short_data_sent_count"])
        self.assertIsNone(body["target_short_data_terminal_latency_ms"])
        self.assertEqual(sr.NOT_OBSERVED,
                         body["target_short_data_failure_reason"])
        self.assertIsNone(body["rac_candidate_slots"])
        self.assertIsNone(body["rac_required_slots"])
        self.assertEqual(sr.STATUS_INCOMPLETE, obj["status"])

    def test_terminal_event_vs_result_step_id_mismatch(self):
        tree = self.tree("si1-limit4")
        tree.verdict = tree._verdict()
        tree.verdict["sc_vde_006"]["steps"][0]["transfer_id"] = "other-id"
        obj = tree.build()
        self.blanked(obj)
        self.assertTrue(any("transfer id mismatch" in p
                            for p in obj["problems"]), obj["problems"])

    def test_trace_vs_result_step_id_mismatch(self):
        tree = self.tree("si1-limit4")
        for row in tree.trace:
            if row.get("transfer_id"):
                row["transfer_id"] = "trace-other"
        obj = tree.build()
        self.blanked(obj)

    def test_policy_generation_mismatch_blanks_the_target(self):
        tree = self.tree("si1-limit4")
        tree.detail["type0_policy_generation_after"] = 7
        obj = tree.build()
        self.blanked(obj)
        self.assertTrue(any("type0_policy_generation mismatch" in p
                            for p in obj["problems"]), obj["problems"])

    def test_snapshot_generation_mismatch_is_caught(self):
        tree = self.tree("si1-limit4")
        for row in tree.events:
            if row["event"] == "TYPE0_POLICY_SNAPSHOT_AFTER":
                row["body"]["type0_policy_generation"] = 9
        obj = tree.build()
        self.assertTrue(any("snapshot-after" in p for p in obj["problems"]),
                        obj["problems"])
        self.blanked(obj)


class CompletenessMatrixTest(_Base):
    """problems가 비었다는 것만으로 COMPLETE를 만들지 않는다 (§5.2)."""

    def test_all_four_variants_are_complete_with_full_evidence(self):
        for variant in VARIANTS:
            with self.subTest(variant):
                with tempfile.TemporaryDirectory() as tmp:
                    obj = _Type0Tree(Path(tmp), variant).build()
                self.assertEqual(sr.STATUS_COMPLETE, obj["status"],
                                 obj["problems"])

    def test_missing_tx_terminal_is_incomplete(self):
        tree = self.tree()
        tree.events = [row for row in tree.events
                       if row["event"] != "TYPE0_TX_TERMINAL"]
        obj = tree.build()
        self.assertEqual(sr.STATUS_INCOMPLETE, obj["status"])
        self.assertTrue(any("PHY TX terminal" in p for p in obj["problems"]))

    def test_missing_rx_applied_is_incomplete(self):
        tree = self.tree()
        tree.events = [row for row in tree.events
                       if row["event"] != "TYPE0_RX_APPLIED"]
        obj = tree.build()
        self.assertEqual(sr.STATUS_INCOMPLETE, obj["status"])

    def test_missing_before_snapshot_is_incomplete(self):
        tree = self.tree()
        tree.events = [row for row in tree.events
                       if row["event"] != "TYPE0_POLICY_SNAPSHOT_BEFORE"]
        obj = tree.build()
        self.assertEqual(sr.STATUS_INCOMPLETE, obj["status"])
        self.assertTrue(any("before policy snapshot" in p
                            for p in obj["problems"]))

    def test_missing_result_step_is_incomplete(self):
        tree = self.tree()
        tree.verdict = tree._verdict()
        tree.verdict["sc_vde_006"]["steps"] = []
        obj = tree.build()
        self.assertEqual(sr.STATUS_INCOMPLETE, obj["status"])
        self.assertTrue(any("target result step" in p
                            for p in obj["problems"]))

    def test_wrong_target_shape_for_the_variant_is_incomplete(self):
        """si1-limit4가 COMPLETED로 끝나면 파생 artifact는 INCOMPLETE다."""
        tree = self.tree("si1-limit4")
        for row in tree.events:
            if row["event"] == "TYPE0_TARGET_TRANSFER_TERMINAL":
                row["body"]["transfer_state"] = "COMPLETED"
        tree.verdict = tree._verdict()
        tree.verdict["target_transfer_terminal"]["transfer_state"] = "COMPLETED"
        tree.verdict["sc_vde_006"]["steps"][0]["state"] = "COMPLETED"
        obj = tree.build()
        self.assertEqual(sr.STATUS_INCOMPLETE, obj["status"])
        self.assertTrue(any("FAILED" in p for p in obj["problems"]),
                        obj["problems"])

    def test_wrong_reason_for_the_variant_is_incomplete(self):
        tree = self.tree("si1-limit4")
        for row in tree.events:
            if row["event"] == "TYPE0_TARGET_TRANSFER_TERMINAL":
                row["body"]["error_details"]["resource_unavailable_reason"] = (
                    "STRUCTURAL_SHORT_DATA_LIMIT")
        tree.verdict = tree._verdict()
        obj = tree.build()
        self.assertEqual(sr.STATUS_INCOMPLETE, obj["status"])
        self.assertTrue(any("STRUCTURAL_RAC_CAPACITY" in p
                            for p in obj["problems"]), obj["problems"])

    def test_formatter_does_not_change_the_scenario_verdict(self):
        """파생 artifact가 INCOMPLETE여도 원래 verdict는 그대로다."""
        tree = self.tree()
        tree.events = [row for row in tree.events
                       if row["event"] != "TYPE0_TX_TERMINAL"]
        obj = tree.build()
        self.assertEqual(sr.STATUS_INCOMPLETE, obj["status"])
        stored = json.loads(
            (tree.root / "verdict.json").read_text(encoding="utf-8"))
        self.assertEqual(0, stored["exit_code"])


class TbbRollbackJoinTest(_Base):
    """fingerprint 변경 + version 감소만으로 rollback을 만들지 않는다 (§6.1)."""

    def test_full_join_yields_rollback(self):
        body = _TbbTree(self.root).build()["result"]
        self.assertTrue(body["rollback_success"])
        self.assertTrue(body["policy_applied"])

    def patched(self, mutate):
        tree = _TbbTree(self.root)
        original = tree.document

        def document():
            body = original()
            mutate(body)
            body["run"]["active_history"] = body["observations"][
                "active_transition"]
            return body

        tree.document = document
        return tree.build()

    def test_digest_mismatch_is_null_not_false(self):
        def mutate(body):
            body["expected_digests"] = {"A": "e" * 64, "B": "d" * 64}
        obj = self.patched(mutate)
        self.assertIsNone(obj["result"]["rollback_success"])
        self.assertIsNone(obj["result"]["policy_applied"])
        self.assertEqual(sr.STATUS_INCOMPLETE, obj["status"])

    def test_replay_board_fingerprint_mismatch_is_refused(self):
        def mutate(body):
            body["observations"]["rx_admission"][0][
                "board_fingerprint"] = "e" * 64
        obj = self.patched(mutate)
        self.assertIsNone(obj["result"]["rollback_success"])
        self.assertEqual(sr.STATUS_INCOMPLETE, obj["status"])

    def test_recovery_sequence_digest_mismatch_is_refused(self):
        def mutate(body):
            body["observations"]["rx_admission"][-1][
                "sequence_sha256"] = "e" * 64
        obj = self.patched(mutate)
        self.assertIsNone(obj["result"]["rollback_success"])
        self.assertEqual(sr.STATUS_INCOMPLETE, obj["status"])

    def test_apply_before_verified_is_refused(self):
        def mutate(body):
            for item in body["observations"]["active_transition"]:
                if item["label"] == "AFTER_REPLAY":
                    item["observed_at_monotonic_ns"] = 1
        obj = self.patched(mutate)
        self.assertIsNone(obj["result"]["rollback_success"])
        self.assertTrue(any("VERIFIED" in p for p in obj["problems"]),
                        obj["problems"])

    def test_wrong_versions_are_refused(self):
        def mutate(body):
            for item in body["observations"]["active_transition"]:
                if item["label"] == "AFTER_REPLAY":
                    item["bulletin_board_version"] = 2
        obj = self.patched(mutate)
        self.assertIsNone(obj["result"]["rollback_success"])

    def test_phase_mismatch_is_refused(self):
        def mutate(body):
            body["observations"]["phy_terminal"][0]["phase"] = "RECOVERY_B"
        obj = self.patched(mutate)
        self.assertIsNone(obj["result"]["rollback_success"])

    def test_no_phy_terminal_is_refused(self):
        obj = _TbbTree(self.root, phy_complete=False).build()
        self.assertIsNone(obj["result"]["rollback_success"])
        self.assertEqual(sr.STATUS_INCOMPLETE, obj["status"])
