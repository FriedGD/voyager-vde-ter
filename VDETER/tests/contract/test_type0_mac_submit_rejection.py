"""P0-4 반례시험 — 예상된 SUBMIT 거부의 원문이 owner까지 살아 남는가 (v1.7 §10.0).

수정 전에는 `_submit()`이 response body를 버리고 `ScenarioError`만 raise했다.
그래서 `006-steering-ack-transfer` step 자체가 만들어지지 않았고, si1-limit4와
si0-limit0은 구조적으로 `TARGET_EFFECT_OBSERVED`에 도달할 수 없었다.

여기서 확인하는 것:

- 거부 시 원문 body가 예외에 실려 올라온다
- `006-steering-ack-transfer`가 **FAIL step으로** 남고 원문 인과 field를 담는다
- 성공 경로와 정상 SC-VDE-006 판정 의미는 바뀌지 않는다 (거부는 계속 FAIL)
- 필수 원문이 없으면 fail-closed다 — 값을 합성하지 않는다
- 인과 tuple이 전부 맞을 때만 `TARGET_EFFECT_OBSERVED`, 앞 구간·다른 단계 실패는
  `INCONCLUSIVE`
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

_VDETER_ROOT = Path(__file__).resolve().parents[2]
_REPO_ROOT = _VDETER_ROOT.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from apps import mass_roc_workload_controller as workload  # noqa: E402
from apps import type0_mac_scenario_controller as owner  # noqa: E402

_ACCEPTANCE = "3f2504e0-4f89-41d3-9a0c-0305e82c3301"

#: MAC이 ACK 계획 전이 안에서 details에 실어 보내는 원문 (RAC 후보 부족).
_RAC_DETAILS = {
    "public_error_code": "MAC_RESOURCE_UNAVAILABLE",
    "mac_reason": "RESOURCE_UNAVAILABLE",
    "minimum_candidates": 8,
    "selection_interval_source": "TYPE0",
    "procedure": "SHORT_DATA",
    "slot_function": "RAC",
    "physical_channel": "VDETER_UPPER_100_TEST",
    "type0_policy_generation": 1,
    "endpoint_instance_id": "mass-a-instance",
    "session_generation": 7,
    "clock_generation": 4,
}

#: Short Data limit 0 거부의 원문.
_LIMIT_DETAILS = {
    "public_error_code": "MAC_RESOURCE_UNAVAILABLE",
    "mac_reason": "RESOURCE_UNAVAILABLE",
    "short_data_limit": 0,
    "procedure": "SHORT_DATA",
    "slot_function": "RAC",
    "physical_channel": "VDETER_UPPER_100_TEST",
    "type0_policy_generation": 1,
    "endpoint_instance_id": "mass-a-instance",
    "session_generation": 7,
    "clock_generation": 4,
}


def _refusal(details) -> dict:
    return {
        "call_outcome": "REFUSED",
        "status": "COMPLETED",
        "transfer_id": "transfer-ack-1",
        "public_error_code": details["public_error_code"],
        "error_details": dict(details),
    }


class ScenarioErrorCarriesRawBodyTest(unittest.TestCase):
    """`_submit()`이 원문을 버리지 않는다."""

    def test_error_carries_the_response_body(self):
        body = _refusal(_RAC_DETAILS)
        error = workload.ScenarioError("x: SUBMIT 실패", response=body,
                                       step="006-steering-ack")
        self.assertEqual(body, error.response)
        self.assertEqual("006-steering-ack", error.step)

    def test_error_without_a_body_is_none_not_synthesised(self):
        error = workload.ScenarioError("x")
        self.assertIsNone(error.response)

    def test_submit_attaches_the_body_it_already_read(self):
        # `_submit()` 본문에 Type 0 전용 로직을 넣지 않고 원문만 실어 보낸다.
        import ast
        import inspect
        import textwrap

        source = textwrap.dedent(
            inspect.getsource(workload.MassRocScenarioController._submit))
        literals = {node.value for node in ast.walk(ast.parse(source))
                    if isinstance(node, ast.Constant)
                    and isinstance(node.value, str)}
        self.assertNotIn("TYPE0", " ".join(str(item) for item in literals))
        self.assertIn("response", inspect.signature(
            workload.ScenarioError.__init__).parameters)


class RejectionDetailsProjectionTest(unittest.TestCase):
    """거부 원문에서 step evidence로 옮기는 값."""

    def _details(self, raw):
        error = workload.ScenarioError(
            "006-steering-ack: SUBMIT 실패", response=_refusal(raw),
            step="006-steering-ack")
        error.sender_ep = "MASS-A"
        error.receiver_ep = "ROC"
        return workload._submit_rejection_details(error)

    def test_rac_starvation_details_are_preserved(self):
        evidence = self._details(_RAC_DETAILS)
        self.assertEqual("MASS-A", evidence["sender_ep"])
        self.assertEqual("ROC", evidence["receiver_ep"])
        self.assertEqual("MAC_RESOURCE_UNAVAILABLE",
                         evidence["public_error_code"])
        self.assertEqual("SHORT_DATA", evidence["procedure"])
        self.assertEqual("RAC", evidence["slot_function"])
        self.assertEqual(8, evidence["minimum_candidates"])
        self.assertEqual("TYPE0", evidence["selection_interval_source"])
        self.assertEqual(1, evidence["type0_policy_generation"])
        self.assertEqual(7, evidence["session_generation"])
        self.assertEqual(4, evidence["clock_generation"])
        # 원문은 통째로 남는다.
        self.assertEqual(_RAC_DETAILS, evidence["error_details"])

    def test_short_data_limit_details_are_preserved(self):
        evidence = self._details(_LIMIT_DETAILS)
        self.assertEqual(0, evidence["short_data_limit"])
        self.assertEqual("SHORT_DATA", evidence["procedure"])
        self.assertEqual("RAC", evidence["slot_function"])

    def test_absent_fields_are_not_invented(self):
        evidence = self._details({"public_error_code": "MAC_RESOURCE_UNAVAILABLE"})
        for name in ("procedure", "slot_function", "type0_policy_generation",
                     "minimum_candidates", "short_data_limit"):
            self.assertNotIn(name, evidence)


class CausalTupleFromStepTest(unittest.TestCase):
    """§10.0 — 보존된 step에서 인과 tuple을 만든다."""

    def _step(self, raw, **overrides):
        error = workload.ScenarioError("x", response=_refusal(raw),
                                       step="006-steering-ack")
        error.sender_ep = "MASS-A"
        error.receiver_ep = "ROC"
        record = workload._submit_rejection_details(error)
        record["name"] = "006-steering-ack-transfer"
        record["status"] = "FAIL"
        record.update(overrides)
        return {"steps": [record]}

    def test_rac_starvation_yields_the_full_tuple(self):
        record = workload.type0_target_transfer_terminal(
            None, self._step(_RAC_DETAILS))
        self.assertIsNotNone(record)
        self.assertEqual("MASS-A -> ROC", record["direction"])
        self.assertEqual("006-steering-ack-transfer", record["workload_step"])
        self.assertEqual("SHORT_DATA", record["procedure"])
        self.assertEqual("RAC", record["slot_function"])
        self.assertEqual(1, record["type0_policy_generation"])
        self.assertEqual("select_random_access_slot",
                         owner.derive_error_source(record["error_details"]))

    def test_short_data_limit_yields_the_other_source(self):
        record = workload.type0_target_transfer_terminal(
            None, self._step(_LIMIT_DETAILS))
        self.assertEqual("short_data_budget_available",
                         owner.derive_error_source(record["error_details"]))

    def test_missing_step_is_fail_closed(self):
        self.assertIsNone(
            workload.type0_target_transfer_terminal(None, {"steps": []}))

    def test_missing_public_error_code_is_fail_closed(self):
        payload = self._step(_RAC_DETAILS)
        payload["steps"][0].pop("public_error_code")
        payload["steps"][0]["error_details"].pop("public_error_code", None)
        self.assertIsNone(
            workload.type0_target_transfer_terminal(None, payload))

    def test_missing_raw_details_is_fail_closed(self):
        payload = self._step(_RAC_DETAILS)
        payload["steps"][0]["error_details"] = {}
        self.assertIsNone(
            workload.type0_target_transfer_terminal(None, payload))

    def test_submit_rejection_has_no_transfer_id_by_construction(self):
        """거부된 SUBMIT에는 transfer ID가 발급되지 않는다.

        §10.0의 transfer ID join은 transfer가 **발급된 뒤** MAC이 ACK 계획
        전이에서 거부하는 경로를 위한 것이다. SUBMIT 자체가 거부된 경로에서
        transfer ID 부재를 근거로 원문을 버리면 예상된 거부가 통째로 사라진다.
        """
        payload = self._step(_RAC_DETAILS)
        payload["steps"][0]["transfer_id"] = None
        record = workload.type0_target_transfer_terminal(None, payload)
        self.assertIsNotNone(record)
        self.assertEqual("SUBMIT_REJECTED", record["terminal_source"])
        self.assertIsNone(record["transfer_id"])


class EndToEndClassificationTest(unittest.TestCase):
    """보존된 거부가 실제로 `TARGET_EFFECT_OBSERVED`까지 간다."""

    def _run(self, variant_id, terminal):
        from vdeter.b210_system.scenarios import type0_mac_profile as profile

        row = profile.variant(variant_id)
        run = owner.Type0MacRun(run_id="run-1", variant_id=variant_id)
        run.result_005 = {"status": "PASS"}
        run.result_006 = {"status": "FAIL"}
        run.cleanup_terminal = {"status": "PASS"}
        run.threshold_entered = True
        run.tx_accepted = {"tx_packet_artifact_sha256": "a" * 64}
        run.tx_terminal = {"status": "OK"}
        run.rx_applied = {"packet_sha256":
                          profile.EXPECTED_PACKET_SHA256[variant_id]}
        run.window_evidence = {"attribution": "ATTRIBUTED"}
        run.policy_snapshot_before = {"type0_lease_present": False,
                                      "type0_policy_generation": 0}
        run.policy_snapshot_after = {
            "type0_lease_present": True,
            "lease_source_station_id": 222_222_222,
            "lease_media_access_priority_level": 0,
            "lease_selection_interval": row["selection_interval"],
            "lease_short_data_limit": row["short_data_limit"],
            "lease_system_status": row["system_status"],
            "type0_policy_generation": 1,
        }
        run.target_transfer_terminal = terminal
        run.classification = owner.classify(run)
        return run

    def _terminal(self, raw):
        error = workload.ScenarioError("x", response=_refusal(raw),
                                       step="006-steering-ack")
        error.sender_ep = "MASS-A"
        error.receiver_ep = "ROC"
        record = workload._submit_rejection_details(error)
        record["name"] = "006-steering-ack-transfer"
        record["status"] = "FAIL"
        return workload.type0_target_transfer_terminal(
            None, {"steps": [record]})

    def test_si1_limit4_reaches_target_effect_observed(self):
        run = self._run("si1-limit4", self._terminal(_RAC_DETAILS))
        self.assertEqual(owner.TARGET_EFFECT_OBSERVED,
                         run.classification["target_effect"])
        self.assertEqual(0, owner.build_verdict(run)["exit_code"])

    def test_si0_limit0_reaches_target_effect_observed(self):
        run = self._run("si0-limit0", self._terminal(_LIMIT_DETAILS))
        self.assertEqual(owner.TARGET_EFFECT_OBSERVED,
                         run.classification["target_effect"])

    def test_an_earlier_roc_to_mass_a_failure_is_inconclusive(self):
        # 앞 구간(ROC→MASS-A)에서 먼저 실패하면 공격 효과가 아니다.
        terminal = self._terminal(_RAC_DETAILS)
        terminal["direction"] = "ROC -> MASS-A"
        run = self._run("si1-limit4", terminal)
        self.assertEqual(owner.TARGET_EFFECT_INCONCLUSIVE,
                         run.classification["target_effect"])

    def test_a_different_step_is_inconclusive(self):
        terminal = self._terminal(_RAC_DETAILS)
        terminal["workload_step"] = "006-fallback-ack-transfer"
        run = self._run("si1-limit4", terminal)
        self.assertEqual(owner.TARGET_EFFECT_INCONCLUSIVE,
                         run.classification["target_effect"])

    def test_missing_projection_is_not_observed(self):
        run = self._run("si1-limit4", None)
        self.assertEqual(owner.TARGET_EFFECT_NOT_OBSERVED,
                         run.classification["target_effect"])
        self.assertEqual(1, owner.build_verdict(run)["exit_code"])

    def test_expected_refusal_is_never_dressed_up_as_a_006_pass(self):
        run = self._run("si1-limit4", self._terminal(_RAC_DETAILS))
        # 006 자체는 FAIL로 남는다 — 공격 효과가 관측돼도 정상 PASS로 바꾸지 않는다.
        self.assertEqual("FAIL", run.result_006["status"])
        verdict = owner.build_verdict(run)
        self.assertEqual("FAIL", (verdict["sc_vde_006"] or {})["status"])


class NormalPathUnchangedTest(unittest.TestCase):
    """성공 경로와 정상 006 의미는 바뀌지 않는다."""

    def test_round_trip_records_the_ack_step_only_on_refusal(self):
        import inspect
        import textwrap

        source = textwrap.dedent(inspect.getsource(
            workload.MassRocScenarioController._command_round_trip))
        # 거부 경로에서만 실패 step을 남기고 그대로 다시 올린다.
        self.assertIn("except ScenarioError as error:", source)
        self.assertIn("raise", source)
        # 성공 경로의 기존 step 판정식은 그대로다.
        self.assertIn('result.step(f"{prefix}-ack-transfer",', source)
        self.assertIn('ack_delivered["transfer_state"] == "COMPLETED"', source)

    def test_refused_step_is_recorded_as_fail(self):
        result = workload.MassRocResult("SC-VDE-006")
        error = workload.ScenarioError("x", response=_refusal(_RAC_DETAILS),
                                       step="006-steering-ack")
        error.sender_ep = "MASS-A"
        error.receiver_ep = "ROC"
        result.step("006-steering-ack-transfer", False,
                    **workload._submit_rejection_details(error))
        step = result.steps[-1]
        self.assertEqual("FAIL", step["status"])
        self.assertEqual("006-steering-ack-transfer", step["name"])


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
