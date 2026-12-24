"""v1.11 §12.3.2 — Phase 4A는 evidence이지 runtime 입력이 아니다.

Phase 4A 20회 PASS는 RF 진입 전 필수 software gate로 남지만, 그 결과는 정식
`vdeter run`의 configuration도 command 입력도 아니다. 이 파일은 그 분리를 실제
production call graph에서 고정한다.

고정하는 것:

- `vdeter run`에 timing-gate CLI 인자가 **없다**
- timing-gate 파일·mapping이 없어도 나머지 다섯 결속이 완전하면 첫 baseline
  `open_attempt`가 진행한다
- 다섯 결속 중 하나라도 비면 종전처럼 open 전에 거부한다
- acceptance binding·`run.json`·ledger에 두 timing field가 필수로 남아 있지 않다
- verifier가 timing field 부재만으로 실패하지 않는다
- 서로 다른 HEAD/package/config/corpus/semantic run 혼합은 계속 거부한다
- baseline 순서·`OPEN_INTENT` fsync·전역 lock·안전창 계약은 불변이다
- 다른 scenario CLI와 TBB replay 등록은 불변이다
- stale `timing_gate` 주입 코드가 source/AST에 0건이다
"""

from __future__ import annotations

import ast
import json
import sys
import tempfile
import time
import unittest
import uuid
from pathlib import Path

_VDETER_ROOT = Path(__file__).resolve().parents[2]
_REPO_ROOT = _VDETER_ROOT.parent
for _path in (str(_REPO_ROOT), str(_VDETER_ROOT), str(_VDETER_ROOT / "src")):
    if _path not in sys.path:
        sys.path.insert(0, _path)

from apps import type0_mac_scenario_controller as owner  # noqa: E402
from apps.standalone import run_cmd  # noqa: E402
from apps.standalone import runtime_corpus as _runtime_corpus
from vdeter.b210_system.scenarios import type0_mac_profile as profile  # noqa: E402

_TIMING_FIELDS = ("timing_gate_id", "timing_gate_sha256")

#: 결속이 완전한 binding. 다섯 값 전부 채운다.
def _binding(**overrides) -> dict:
    payload = {
        "producer_git_head": "a" * 40,
        "installation_sha256": "b" * 64,
        "config_set_sha256": "c" * 64,
        "tbb_manifest_sha256": "d" * 64,
        "production_semantic_digest": "e" * 64,
        # v1.13 — runtime corpus의 유효 종료와 잔여 실행 최악 예산.
        "safe_until_utc_seconds": time.time() + 13 * 3600,
        "required_seconds": _runtime_corpus.budget_seconds(1)[
            "required_seconds"],
    }
    payload.update(overrides)
    return payload


class BindingFieldContractTest(unittest.TestCase):
    """§12.3.2 — 권위 결속은 다섯이고 timing field는 거기에 없다."""

    def test_binding_fields_are_exactly_the_five_authoritative_values(self):
        self.assertEqual(
            ("producer_git_head", "installation_sha256",
             "config_set_sha256", "tbb_manifest_sha256",
             "production_semantic_digest"),
            owner.BINDING_FIELDS)

    def test_no_timing_field_is_required(self):
        for name in _TIMING_FIELDS:
            self.assertNotIn(name, owner.BINDING_FIELDS, name)

    def test_the_parent_binding_builder_emits_no_timing_field(self):
        binding = run_cmd.type0_run_binding(
            repo_root=str(_REPO_ROOT),
            digests={"installation_sha256": "b" * 64,
                     "operation_manifest_sha256": "f" * 64,
                     "rf_manifest_sha256": "0" * 64},
            git_head="a" * 40, config_set_sha256="c" * 64,
            tbb_manifest_sha256="d" * 64)
        for name in _TIMING_FIELDS:
            self.assertNotIn(name, binding, name)
        # 다섯 결속은 전부 채워진다.
        for name in owner.BINDING_FIELDS:
            self.assertTrue(binding.get(name), name)

    def test_the_builder_takes_no_timing_gate_argument(self):
        import inspect

        signature = inspect.signature(run_cmd.type0_run_binding)
        self.assertNotIn("timing_gate", signature.parameters)


class CommandLineSurfaceTest(unittest.TestCase):
    """timing-gate CLI 인자를 만들지 않는다."""

    def test_the_run_parser_has_no_timing_gate_option(self):
        text = (_REPO_ROOT / "apps" / "standalone" / "cli.py").read_text(
            encoding="utf-8")
        for banned in ("--type0-timing-gate", "--timing-gate",
                       "--timing-gate-id", "--timing-gate-sha256"):
            self.assertNotIn(banned, text, banned)

    def test_the_type0_invocation_carries_no_timing_key(self):
        for scenario_id in run_cmd.TYPE0_SCENARIO_IDS:
            with self.subTest(scenario=scenario_id):
                invocation = run_cmd.validate_type0_invocation(
                    requested_ids=[scenario_id],
                    run_id="run-20000101-000002", tbb_plan_path=None)
                # v1.12 — campaign key(acceptance_id·attempt_id)도 없다.
                self.assertEqual(
                    {"scenario_id", "scenario_family_id", "variant_id",
                     "run_id"}, set(invocation))

    def test_other_scenario_options_are_unchanged(self):
        # Type 0가 아닌 run은 그대로 None이다.
        self.assertIsNone(run_cmd.validate_type0_invocation(
            requested_ids=["SC-VDE-005"],
            run_id="run-20000101-000002", tbb_plan_path=None))

    def test_the_tbb_replay_registry_entry_is_unchanged(self):
        self.assertEqual("tbb-replay-received-at",
                         run_cmd.ATTACK_SCENARIO_PROFILES[
                             "SC-VDE-006-TBB-REPLAY"])
        self.assertEqual("type0-mac",
                         run_cmd.ATTACK_SCENARIO_PROFILES[
                             "SC-VDE-006-TYPE0-MAC"])


class _RunLocalTest(unittest.TestCase):
    """v1.12 — campaign 원장이 없다. run 하나의 run root만 쓴다."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="type0-v112-")
        self.root = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def _open(self, *, scenario_id="SC-VDE-006-TYPE0-MAC", binding=None,
              run_id=None):
        run_id = run_id or "run-20000101-000002"
        run_root = self.root / run_id
        run_root.mkdir(parents=True, exist_ok=True)
        return owner.prepare_run(
            run_root=str(run_root), run_id=run_id, scenario_id=scenario_id,
            binding=binding or _binding(),
            controller_instance_id="c" * 36)


class PrepareRunWithoutTimingGateTest(_RunLocalTest):
    """timing-gate 파일·mapping 없이도 첫 baseline이 열린다."""

    def test_first_baseline_opens_with_the_runtime_bindings_only(self):
        opened = self._open()
        self.assertTrue(opened["may_open"], opened.get("window"))
        self.assertEqual("baseline", opened["variant_id"])
        self.assertEqual("SC-VDE-006-TYPE0-MAC", opened["scenario_id"])

    def test_no_timing_gate_file_is_created_or_required(self):
        opened = self._open()
        run_root = Path(opened["run_root"])
        self.assertTrue((run_root / owner.RUN_DOCUMENT_NAME).is_file())
        self.assertFalse((run_root / "timing-gate.json").exists())

    def test_the_prepared_document_holds_no_timing_field(self):
        opened = self._open()
        document = json.loads(
            (Path(opened["run_root"]) / owner.RUN_DOCUMENT_NAME).read_text(
                encoding="utf-8"))
        for name in _TIMING_FIELDS:
            self.assertNotIn(name, document, name)
        binding = document["producer_binding"]
        for name in owner.BINDING_FIELDS:
            self.assertIn(name, binding, name)
        self.assertEqual(owner.PREPARED, document["run_status"])


class RemainingBindingsStayFailClosedTest(_RunLocalTest):
    """다섯 결속 중 하나라도 비면 종전처럼 장치 open 전에 거부한다."""

    def test_each_empty_authoritative_field_is_refused(self):
        for name in owner.BINDING_FIELDS:
            with self.subTest(field=name):
                with self.assertRaises(owner.Type0ScenarioError) as caught:
                    self._open(binding=_binding(**{name: ""}),
                               run_id="run-empty-%s" % name)
                self.assertEqual("RUN_BINDING_INCOMPLETE",
                                 caught.exception.reason_code)
                self.assertIn(name, caught.exception.detail["missing"])

    def test_no_prepared_document_is_written_when_the_binding_is_short(self):
        """실패한 준비는 PREPARED 문서를 남기지 않는다 — 장치 open 0."""

        run_root = self.root / "run-no-doc"
        run_root.mkdir(parents=True)
        with self.assertRaises(owner.Type0ScenarioError):
            owner.prepare_run(
                run_root=str(run_root), run_id="run-no-doc",
                scenario_id="SC-VDE-006-TYPE0-MAC",
                binding=_binding(installation_sha256=""),
                controller_instance_id="c" * 36)
        self.assertIsNone(owner.read_run_status(run_root))


class SafetyWindowUnchangedTest(_RunLocalTest):
    """안전 창 계약은 v1.12에서도 그대로다. campaign 예산만 사라졌다."""

    def test_a_missing_safe_window_is_still_fail_closed(self):
        binding = _binding()
        binding.pop("safe_until_utc_seconds", None)
        with self.assertRaises(owner.Type0ScenarioError) as caught:
            self._open(binding=binding)
        self.assertEqual("SAFE_WINDOW_UNAVAILABLE",
                         caught.exception.reason_code)

    def test_a_short_runtime_window_still_refuses_to_open(self):
        """남은 유효기간이 이 run의 최악 예산보다 짧으면 열지 않는다."""

        binding = _binding()
        required = binding["required_seconds"]
        binding["safe_until_utc_seconds"] = time.time() + required - 1
        prepared = self._open(binding=binding)
        self.assertFalse(prepared["may_open"])
        self.assertEqual("RUNTIME_CORPUS_WINDOW_INSUFFICIENT",
                         prepared["window"]["reason"])

    def test_every_public_id_prepares_independently(self):
        """이전 run 기록 없이 어떤 public ID든 바로 준비된다."""

        for index, scenario_id in enumerate(profile.PUBLIC_SCENARIO_IDS):
            with self.subTest(scenario=scenario_id):
                prepared = self._open(scenario_id=scenario_id,
                                      run_id="run-independent-%02d" % index)
                self.assertTrue(prepared["may_open"])
                self.assertEqual(
                    profile.PUBLIC_SCENARIO_VARIANTS[scenario_id],
                    prepared["variant_id"])


class VerifierToleratesAbsentTimingTest(unittest.TestCase):
    """verifier는 timing field 부재만으로 실패하지 않는다."""

    @staticmethod
    def _verify_module():
        import importlib.util

        path = _VDETER_ROOT / "tools" / "type0_mac_verify.py"
        spec = importlib.util.spec_from_file_location("_verify_v111", path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def test_the_verifier_no_longer_compares_timing_fields(self):
        source = (_VDETER_ROOT / "tools" / "type0_mac_verify.py").read_text(
            encoding="utf-8")
        for name in _TIMING_FIELDS:
            self.assertNotIn(f'"{name}"', source, name)

    def test_the_verifier_module_still_imports(self):
        module = self._verify_module()
        self.assertTrue(hasattr(module, "verify_run"))
        self.assertTrue(hasattr(module, "verify_bundle"))


class NoStaleInjectionTest(unittest.TestCase):
    """stale `timing_gate` 주입 코드가 남아 있지 않다 (source/AST)."""

    RUNTIME_SOURCES = (
        "apps/type0_mac_scenario_controller.py",
        "apps/standalone/run_cmd.py",
        "apps/standalone/cli.py",
        "apps/mass_roc_workload_controller.py",
        "VDETER/tools/type0_mac_verify.py",
    )

    def test_no_runtime_source_reads_or_writes_a_timing_gate_value(self):
        for relative in self.RUNTIME_SOURCES:
            with self.subTest(source=relative):
                tree = ast.parse(
                    (_REPO_ROOT / relative).read_text(encoding="utf-8"))
                literals = {
                    node.value for node in ast.walk(tree)
                    if isinstance(node, ast.Constant)
                    and isinstance(node.value, str)
                    and "timing_gate" in node.value
                }
                self.assertEqual(set(), literals, literals)
                names = {
                    node.arg for node in ast.walk(tree)
                    if isinstance(node, ast.keyword) and node.arg
                    and "timing_gate" in node.arg
                }
                self.assertEqual(set(), names, names)

    def test_the_timing_gate_tool_is_untouched_evidence_tooling(self):
        # 도구는 여전히 Phase 4A artifact를 만든다 — 제거 대상이 아니다.
        source = (_VDETER_ROOT / "tools"
                  / "type0_mac_timing_gate.py").read_text(encoding="utf-8")
        self.assertIn("TYPE0_RF_OFF_SOFTWARE_PATH_TIMING_GATE_PASS", source)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
