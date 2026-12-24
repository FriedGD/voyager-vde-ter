"""Phase 4A timing gate 계약시험 (v1.7 §15 Phase 4A · §12.3 `timing-gate.json`).

전량 20회는 도구로 따로 돌린다 — 여기서는 **계약**을 고정한다: 산출 artifact가
명세가 요구하는 값을 담는지, 측정 층이 §13.1 두 번째 층으로 표기되는지, 경계
반례에서 PHY encode/schedule이 0건인지, 판정 이름이 두 고정 문자열뿐인지.

느린 조립(세 endpoint software group)을 반복당 한 번 하므로 반복 수를 줄여 돌린다.
반복 수를 줄여도 계약은 같다 — 20회 판정 자체는 도구 실행 결과가 소유한다.
"""

from __future__ import annotations

import importlib.util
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


def _load_gate():
    path = _VDETER_ROOT / "tools" / "type0_mac_timing_gate.py"
    spec = importlib.util.spec_from_file_location("_type0_timing_gate", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


gate = _load_gate()


class TimingGateContractTest(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory(prefix="type0-gate-contract-")
        cls.document = gate.run_gate(run_root=cls._tmp.name, repetitions=2)

    @classmethod
    def tearDownClass(cls):
        cls._tmp.cleanup()

    # ------------------------------------------------------------ 판정 이름
    def test_result_is_one_of_the_two_frozen_names(self):
        self.assertIn(self.document["result"],
                      (gate.PASS_NAME, gate.FAIL_NAME))
        self.assertEqual("TYPE0_RF_OFF_SOFTWARE_PATH_TIMING_GATE_PASS",
                         gate.PASS_NAME)
        self.assertEqual("TYPE0_RF_OFF_SOFTWARE_PATH_TIMING_GATE_FAILED",
                         gate.FAIL_NAME)

    def test_short_run_still_passes_its_own_samples(self):
        self.assertEqual(gate.PASS_NAME, self.document["result"],
                         self.document["failures"])

    # ------------------------------------------------------------ 측정 층 표기
    def test_layer_is_declared_as_the_in_process_second_layer(self):
        self.assertEqual("IN_PROCESS_PRODUCTION_OBJECT_RADIO_DATAPATH",
                         self.document["gate_layer"])
        note = self.document["gate_layer_note"]
        for phrase in ("OS process", "B210", "RF"):
            self.assertIn(phrase, note)

    def test_zero_device_open_and_zero_emission_are_recorded(self):
        facts = self.document["structural_facts"]
        self.assertEqual(0, facts["b210_open_count"])
        self.assertEqual(0, facts["rf_emission_count"])

    def test_replaced_worker_is_structurally_test_only(self):
        facts = self.document["structural_facts"]
        self.assertEqual("SoftwareRadioAdapter", facts["radio_adapter_class"])
        self.assertTrue(facts["radio_adapter_module"].startswith("vdeter.radio"))
        self.assertIn("tests.support", facts["injected_from"])
        # production 조립 경로에는 software adapter 선택지가 없다.
        self.assertFalse(facts["production_wiring_mentions_software_adapter"])
        self.assertFalse(facts["launcher_mentions_software_adapter"])

    # ---------------------------------------------------------- 결속·계약 값
    def test_document_carries_the_required_bindings(self):
        from vdeter.b210_system.scenarios import type0_mac_profile as profile

        self.assertEqual("VDETER_TYPE0_MAC_TIMING_GATE_V1",
                         self.document["artifact_type"])
        self.assertEqual(profile.SCENARIO_ID, self.document["scenario_id"])
        # v1.13 — config-set은 run마다 다르다. Phase 4A는 run이 아니므로
        # 고정 digest를 싣지 않고 그 사실을 scope로 명시한다.
        self.assertIsNone(self.document["config_set_sha256"])
        self.assertEqual("PER_RUN_RUNTIME_CORPUS",
                         self.document["config_set_scope"])
        # git HEAD는 git이 닿지 않는 환경(예: WSL에서 Windows worktree)에서는
        # 값을 만들지 않고 null로 남긴다. 값이 있으면 40자 SHA여야 한다.
        head = self.document["git_head"]
        self.assertTrue(head is None or len(head) == 40, head)
        self.assertEqual("METRICS_DEFERRED_BY_USER",
                         self.document["metrics_status"])

    def test_route_contract_is_the_production_constant(self):
        from vdeter.b210_system.routing import SCENARIO_TYPE0_ROUTE

        self.assertEqual(dict(SCENARIO_TYPE0_ROUTE),
                         self.document["route_contract"])

    def test_expected_packet_digests_are_the_frozen_table(self):
        from vdeter.b210_system.scenarios import type0_mac_profile as profile

        self.assertEqual(dict(profile.EXPECTED_PACKET_SHA256),
                         self.document["expected_packet_sha256"])

    # ------------------------------------------------------------- 개별 표본
    def test_every_sample_is_preserved_individually(self):
        samples = self.document["samples"]
        self.assertEqual(self.document["repetitions"], len(samples))
        self.assertEqual(list(range(1, len(samples) + 1)),
                         [item["ordinal"] for item in samples])
        resolution = self.document["monotonic_resolution_ns"]
        self.assertGreater(resolution, 0)
        for sample in samples:
            # host monotonic 원시 표본 — 요약으로 대체하지 않는다.
            self.assertGreater(sample["accept_to_terminal_ns"], 0)
            # 수락 구간은 host 시계 해상도보다 짧을 수 있다. Windows monotonic은
            # 약 15.6 ms 해상도라 0 ns로 측정되는 표본이 정상이다(실측). 0을
            # 실패로 보면 시계 해상도를 결함으로 오인한다.
            self.assertGreaterEqual(sample["command_accept_ns"], 0)
            self.assertEqual(sample["total_ns"],
                             sample["command_accept_ns"]
                             + sample["accept_to_terminal_ns"])

    def test_samples_verify_packet_slot_route_and_ordering(self):
        from vdeter.b210_system.scenarios import type0_mac_profile as profile

        for sample in self.document["samples"]:
            self.assertEqual(profile.PACKET_BYTES, sample["packet_length"])
            self.assertEqual(profile.LINK_ID, sample["link_id"])
            self.assertEqual("ASC", sample["slot_function"])
            self.assertEqual(0, sample["tdma_channel"])
            self.assertIn(sample["slot_in_frame"], (4, 6, 8, 10, 12, 14))
            self.assertEqual([[1, "C6"]], sample["child_paths"])
            self.assertEqual("MASS-B", sample["physical_sender"])
            self.assertEqual("MASS-A", sample["scenario_victim"])
            self.assertEqual(222_222_222, sample["wire_source_station_id"])
            self.assertTrue(sample["packet_digest_matches_trusted"])
            self.assertTrue(sample["terminal_bound_to_accept"])
            self.assertTrue(sample["terminal_after_accept"])
            self.assertEqual(1, sample["scheduled_bursts"])

    def test_statistics_cover_min_max_median_and_p95(self):
        for name in ("command_accept", "accept_to_terminal", "total"):
            block = self.document["statistics"][name]
            for field in ("min_ns", "max_ns", "median_ns", "p95_ns", "count"):
                self.assertIn(field, block)
            self.assertLessEqual(block["min_ns"], block["median_ns"])
            self.assertLessEqual(block["median_ns"], block["max_ns"])
            self.assertLessEqual(block["p95_ns"], block["max_ns"])

    # ------------------------------------------------------------ 예산 유도
    def test_budgets_come_from_the_spec_not_from_the_measurement(self):
        derivation = self.document["budget_derivation"]
        self.assertEqual(5.0, derivation["command_response_budget_seconds"])
        self.assertEqual(10.0, derivation["tx_terminal_budget_seconds"])
        # 측정 뒤 타당성만 판정한다 — 예산 값 자체는 바뀌지 않는다.
        self.assertEqual(gate.COMMAND_RESPONSE_BUDGET_SECONDS,
                         derivation["command_response_budget_seconds"])
        self.assertEqual(gate.TX_TERMINAL_BUDGET_SECONDS,
                         derivation["tx_terminal_budget_seconds"])

    def test_budget_plausibility_uses_the_observed_maximum(self):
        derivation = self.document["budget_derivation"]
        self.assertEqual(self.document["statistics"]["accept_to_terminal"]["max_ns"],
                         derivation["observed_max_accept_to_terminal_ns"])
        self.assertTrue(derivation["tx_terminal_budget_plausible"])
        self.assertTrue(derivation["command_budget_plausible"])

    # ----------------------------------------------------------- 경계 반례
    def test_boundary_counterexamples_schedule_nothing(self):
        cases = {item["case"]: item
                 for item in self.document["boundary_counterexamples"]}
        for name in ("baseline_variant_refused", "wrong_wire_source_refused",
                     "unknown_variant_refused", "wrong_victim_refused",
                     "wrong_system_status_refused"):
            self.assertIn(name, cases)
            self.assertTrue(cases[name]["refused"], name)
            self.assertEqual(0, cases[name]["scheduled_bursts"], name)

    # ------------------------------------------------------------- atomic write
    def test_write_is_atomic_and_digest_is_reread_from_disk(self):
        import hashlib

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "nested" / "timing-gate.json"
            digest = gate.write_document(path, self.document)
            self.assertTrue(path.exists())
            self.assertFalse(path.with_name(path.name + ".tmp").exists())
            self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(),
                             digest)
            reread = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(json.dumps(self.document, sort_keys=True),
                             json.dumps(reread, sort_keys=True))


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
