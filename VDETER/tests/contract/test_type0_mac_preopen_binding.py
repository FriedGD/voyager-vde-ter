"""v1.12 §12.3 — pre-open 준비 순서와 run binding 다섯 항 반례시험.

v1.12가 고친 것은 부모 단계의 **순서** 하나다.

```text
1) attempt-scoped resolved config 생성   (장치를 열지 않는다)
2) config_set_sha256 계산                (§7.3 정의 그대로, 실제 파일 bytes)
3) run binding 다섯 항 exact 검증
4) type0-run.json PREPARED atomic write + fsync
5) B210 open
```

닫는 반례:

- config 생성 전에는 config-set digest를 계산하지 않는다 (호출 순서 자체를 본다)
- config 생성 실패 → intent 0 / open 0
- resolved config 누락·변조 → intent 또는 open 이전에 거부
- config-set을 계산한 파일이 endpoint가 소비하는 그 파일이다
- PREPARED에 남는 다섯 binding이 run artifact·verifier 입력과 exact-equal이다
- package provenance 누락·변조 거부, manifest bytes 변조 거부
- `.git` 없는 배포 tree에서도 producer HEAD가 정확히 복원된다
- PREPARED fsync 이전에는 B210 open 경로가 존재하지 않는다
- 기존 ledger 순서·attempt budget·cleanup 계약은 그대로다

새 harness·thread·queue·polling·transport를 만들지 않는다.
"""

from __future__ import annotations

import ast
import hashlib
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

from apps import type0_mac_scenario_controller as owner  # noqa: E402
from apps.standalone import run_cmd  # noqa: E402
from vdeter.b210_system.scenarios import type0_mac_profile as profile  # noqa: E402

_RUN_CMD_SOURCE = (_REPO_ROOT / "apps" / "standalone"
                   / "run_cmd.py").read_text(encoding="utf-8")
_HEAD = "b" * 40


def _package_manifest(root: Path, *, head=_HEAD, **overrides) -> Path:
    payload = {
        "manifest_type": "STAGE7_STANDALONE_DEPLOY_PACKAGE_V1",
        "generated_utc": "2026-09-24T00:00:00Z",
        "source_head": head,
        "file_count": 1,
        "files": [{"path": "apps/standalone/run_cmd.py",
                   "sha256": "c" * 64}],
    }
    payload.update(overrides)
    target = root / "deploy-package-manifest.json"
    target.write_text(json.dumps(payload, sort_keys=True), encoding="utf-8")
    return target


class PreOpenOrderTest(unittest.TestCase):
    """준비 → binding → PREPARED → open 순서가 코드에 실제로 박혀 있다."""

    def test_config_preparation_precedes_the_prepare_run_call(self):
        tree = ast.parse(_RUN_CMD_SOURCE)
        execute = next(node for node in ast.walk(tree)
                       if isinstance(node, ast.FunctionDef)
                       and node.name == "execute")
        order = []
        for node in ast.walk(execute):
            if isinstance(node, ast.Call):
                name = getattr(node.func, "id", None)
                if name in ("prepare_attempt_configs", "_type0_prepare_run",
                            "_bring_up"):
                    order.append((node.lineno, name))
        order.sort()
        names = [name for _lineno, name in order]
        self.assertIn("prepare_attempt_configs", names)
        self.assertIn("_type0_prepare_run", names)
        self.assertIn("_bring_up", names)
        self.assertLess(names.index("prepare_attempt_configs"),
                        names.index("_type0_prepare_run"))
        self.assertLess(names.index("_type0_prepare_run"),
                        names.index("_bring_up"))

    def test_the_digest_is_taken_from_the_prepared_configs(self):
        # 들여쓰기에 묶이지 않도록 공백을 접어 비교한다 (bring-up loop 안으로 옮겨져도 같은 문장이다).
        folded = " ".join(_RUN_CMD_SOURCE.split())
        self.assertIn(
            'type0_invocation["config_set_sha256"] = ( '
            'prepared["generated"].get("resolved_config_set_sha256"))',
            folded)

    def test_preparation_opens_no_device(self):
        """준비 단계 함수가 radio/uhd/endpoint를 건드리지 않는다."""

        tree = ast.parse(_RUN_CMD_SOURCE)
        prepare = next(node for node in ast.walk(tree)
                       if isinstance(node, ast.FunctionDef)
                       and node.name == "prepare_attempt_configs")
        body = ast.get_source_segment(_RUN_CMD_SOURCE, prepare) or ""
        for banned in ("session_factory", "uhd", "usrp", "radio_worker",
                       "spawn", "wait_ready", "b210_open"):
            with self.subTest(banned=banned):
                self.assertNotIn(banned, body)

    def test_bring_up_reuses_the_prepared_configs(self):
        import inspect

        signature = inspect.signature(run_cmd._bring_up)
        self.assertIn("prepared", signature.parameters)
        self.assertIn('if prepared is None:', _RUN_CMD_SOURCE)

    def test_prepared_still_precedes_every_device_open(self):
        """§12.3 안전 계약 불변 — intent 없이 여는 경로가 없다."""

        tree = ast.parse(_RUN_CMD_SOURCE)
        execute = next(node for node in ast.walk(tree)
                       if isinstance(node, ast.FunctionDef)
                       and node.name == "execute")
        opens = [node.lineno for node in ast.walk(execute)
                 if isinstance(node, ast.Call)
                 and getattr(node.func, "id", None) == "_bring_up"]
        intents = [node.lineno for node in ast.walk(execute)
                   if isinstance(node, ast.Call)
                   and getattr(node.func, "id", None) == "_type0_prepare_run"]
        self.assertTrue(opens and intents)
        self.assertLess(max(intents), min(opens))


class ProducerHeadFromProvenanceTest(unittest.TestCase):
    """`.git` 없는 배포 tree에서도 provenance manifest로 HEAD를 복원한다."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="type0-prov-")
        self.root = Path(self._tmp.name)
        self.addCleanup(self._tmp.cleanup)

    def test_head_is_read_from_the_deployment_provenance(self):
        _package_manifest(self.root)
        self.assertFalse((self.root / ".git").exists())
        self.assertEqual(_HEAD, run_cmd.producer_git_head(self.root))

    def test_a_missing_provenance_yields_no_invented_value(self):
        self.assertEqual("", run_cmd.producer_git_head(self.root))

    def test_a_tampered_provenance_is_refused(self):
        for overrides in ({"manifest_type": "SOMETHING_ELSE"},
                          {"files": []},
                          {"files": None}):
            with self.subTest(**overrides):
                _package_manifest(self.root, **overrides)
                self.assertEqual("", run_cmd.producer_git_head(self.root))

    def test_a_non_commit_head_is_refused(self):
        for head in ("", "abc", "g" * 40, "A" * 40):
            with self.subTest(head=head):
                _package_manifest(self.root, head=head)
                self.assertEqual("", run_cmd.producer_git_head(self.root))

    def test_the_directory_name_is_never_used_as_the_head(self):
        named = self.root / ("vdeter-type0-mac-rf-" + "d" * 40)
        (named / "VDETER").mkdir(parents=True)
        self.assertEqual("", run_cmd.producer_git_head(named))


class CorpusManifestDigestTest(unittest.TestCase):
    """parent가 배포된 manifest 파일 bytes에서 직접 계산한다."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="type0-manifest-")
        self.root = Path(self._tmp.name)
        self.addCleanup(self._tmp.cleanup)
        # v1.13 — manifest는 **run root** 아래 runtime corpus에 있다.
        self.path = self.root / profile.TBB_MANIFEST_RELPATH
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def _digest(self):
        """verifier가 쓰는 것과 같은 계산 — 파일 bytes의 SHA-256."""

        from apps.standalone import runtime_corpus as runtime

        try:
            raw = self.path.read_bytes()
        except OSError:
            return ""
        observed = hashlib.sha256(raw).hexdigest()
        # runtime 도구도 같은 값을 쓴다 (별도 규칙을 만들지 않는다).
        self.assertEqual(observed, runtime._sha256(raw))
        return observed

    def test_the_digest_is_the_file_bytes(self):
        raw = b'{"artifact_type": "VDETER_TBB_REPLAY_CORPUS_V1"}'
        self.path.write_bytes(raw)
        self.assertEqual(hashlib.sha256(raw).hexdigest(), self._digest())

    def test_tampered_bytes_change_the_digest(self):
        self.path.write_bytes(b"{}")
        first = self._digest()
        self.path.write_bytes(b"{} ")
        self.assertNotEqual(first, self._digest())

    def test_a_missing_manifest_yields_no_invented_value(self):
        self.path.unlink(missing_ok=True)
        self.assertEqual("", self._digest())

    def test_the_removed_tracked_corpus_helper_is_gone(self):
        """tracked corpus digest helper는 v1.13에서 소비자가 없어 제거했다."""

        self.assertFalse(hasattr(run_cmd, "deployed_corpus_manifest_sha256"))
        self.assertNotIn("deployed_corpus_manifest_sha256", _RUN_CMD_SOURCE)

    def test_the_caller_supplied_value_is_not_trusted(self):
        """binding은 호출자 인자가 아니라 parent 재계산값을 싣는다.

        v1.13 — 값의 출처가 tracked corpus에서 **이 run의 runtime corpus**로
        옮겨갔다. `verify_corpus_canonical()`이 실제 manifest bytes에서 다시
        계산한 digest(`canonical["tbb_manifest_sha256"]`)만 binding에 들어간다.
        """

        self.assertIn('tbb_manifest_sha256=canonical["tbb_manifest_sha256"]',
                      _RUN_CMD_SOURCE)
        self.assertNotIn(
            'tbb_manifest_sha256=type0_invocation.get("tbb_manifest_sha256")',
            _RUN_CMD_SOURCE)
        # corpus 상태도 통째로 parent가 계산한 것을 넘긴다.
        self.assertIn("corpus_state=canonical", _RUN_CMD_SOURCE)


class BindingSourcesAreAuthoritativeTest(unittest.TestCase):
    """다섯 항이 모두 권위 파일에서 나오고, 하나라도 비면 pre-open 실패다."""

    def test_the_binding_call_uses_the_installation_digests(self):
        self.assertIn(
            "digests=installation_manifest.digests_of(context[\"installation\"])",
            _RUN_CMD_SOURCE)
        self.assertNotIn('digests=context.get("digests") or {}',
                         _RUN_CMD_SOURCE)

    def test_the_binding_call_uses_the_deployment_provenance(self):
        self.assertIn("git_head=producer_git_head(context[\"repo_root\"])",
                      _RUN_CMD_SOURCE)
        self.assertNotIn(
            'git_head=(context.get("provenance") or {}).get("git_commit")',
            _RUN_CMD_SOURCE)

    def test_all_five_fields_are_produced(self):
        binding = run_cmd.type0_run_binding(
            repo_root=str(_REPO_ROOT),
            digests={"installation_sha256": "1" * 64,
                     "rf_manifest_sha256": "2" * 64,
                     "operation_manifest_sha256": "3" * 64},
            git_head=_HEAD, config_set_sha256="4" * 64,
            tbb_manifest_sha256="5" * 64)
        for name in owner.BINDING_FIELDS:
            with self.subTest(field=name):
                self.assertTrue(binding.get(name), name)
        self.assertEqual(5, len(owner.BINDING_FIELDS))

    def test_an_empty_field_fails_closed_before_the_document(self):
        for missing in ("producer_git_head", "installation_sha256",
                        "config_set_sha256", "tbb_manifest_sha256"):
            with self.subTest(field=missing):
                binding = {name: "7" * 64 for name in owner.BINDING_FIELDS}
                binding["safe_until_utc_seconds"] = 1 << 40
                binding[missing] = ""
                with tempfile.TemporaryDirectory() as tmp:
                    with self.assertRaises(owner.Type0ScenarioError) as caught:
                        owner.prepare_run(
                            run_root=tmp, run_id="type0-run-x",
                            scenario_id="SC-VDE-006-TYPE0-MAC",
                            binding=binding,
                            controller_instance_id="c" * 36)
                    self.assertEqual("RUN_BINDING_INCOMPLETE",
                                     caught.exception.reason_code)
                    # PREPARED 문서가 없다 = 장치 open 0건.
                    self.assertIsNone(owner.read_run_status(tmp))

    def test_the_five_binding_fields_reach_the_run_artifact(self):
        """PREPARED record와 run.json이 같은 다섯 값을 싣는다."""

        source = (_REPO_ROOT / "apps"
                  / "type0_mac_scenario_controller.py").read_text(
                      encoding="utf-8")
        # run artifact는 ledger가 싣는 것과 같은 binding dict에서 읽는다.
        for name in ("installation_sha256", "config_set_sha256",
                     "tbb_manifest_sha256"):
            with self.subTest(field=name):
                self.assertTrue('binding.get("%s")' % name in source, name)
        with self.subTest(field="production_semantic_digest"):
            self.assertTrue('"production_semantic_digest": binding.get('
                            in source)
        # PREPARED record는 BINDING_FIELDS 전체를 그대로 복사한다.
        self.assertTrue('"producer_binding": {name: binding.get(name)'
                        in source)


class PreparationFailureLeavesNoIntentTest(unittest.TestCase):
    """config 생성/검증 실패는 intent 0·open 0의 pre-open 실패다."""

    def test_execute_returns_before_prepared_when_preparation_refuses(self):
        self.assertIn("Type 0 pre-open 준비 실패", _RUN_CMD_SOURCE)
        self.assertIn("PREPARED 0건, B210 open 0건", _RUN_CMD_SOURCE)
        tree = ast.parse(_RUN_CMD_SOURCE)
        execute = next(node for node in ast.walk(tree)
                       if isinstance(node, ast.FunctionDef)
                       and node.name == "execute")
        prepare_line = min(node.lineno for node in ast.walk(execute)
                           if isinstance(node, ast.Call)
                           and getattr(node.func, "id", None)
                           == "prepare_attempt_configs")
        intent_line = min(node.lineno for node in ast.walk(execute)
                          if isinstance(node, ast.Call)
                          and getattr(node.func, "id", None)
                          == "_type0_prepare_run")
        self.assertLess(prepare_line, intent_line)

    def test_generation_errors_become_a_run_refusal(self):
        self.assertIn("except local_config.ConfigGenerationError as exc:",
                      _RUN_CMD_SOURCE)
        self.assertIn("raise RunRefusal(EXIT_CONFIG, str(exc)) from exc",
                      _RUN_CMD_SOURCE)


class ConfigSetIsTheConsumedFileTest(unittest.TestCase):
    """digest를 계산한 파일이 endpoint가 소비하는 그 파일이다 (§7.3)."""

    def test_the_digest_comes_from_the_written_resolved_bytes(self):
        source = (_REPO_ROOT / "apps" / "standalone"
                  / "local_config.py").read_text(encoding="utf-8")
        # 기대값은 endpoint가 보고하는 것과 **같은 정의**(raw file bytes)다.
        self.assertIn("raw_sha", source)
        self.assertIn("resolved_config_sha256=raw_sha", source)

    def test_the_profile_requires_all_three_endpoints(self):
        with self.assertRaises(profile.ScenarioProfileError):
            profile.resolved_config_set_sha256(
                resolved_config_sha256={"ROC": "a" * 64},
                manifest_sha256="b" * 64)

    def test_a_tampered_resolved_digest_changes_the_config_set(self):
        good = {name: "%d" % index * 64 if False else ("%x" % (index + 1)) * 64
                for index, name in enumerate(profile.endpoint_ids())}
        first = profile.resolved_config_set_sha256(
            resolved_config_sha256=good, manifest_sha256="b" * 64)
        tampered = dict(good)
        first_key = sorted(tampered)[0]
        tampered[first_key] = "9" * 64
        second = profile.resolved_config_set_sha256(
            resolved_config_sha256=tampered, manifest_sha256="b" * 64)
        self.assertNotEqual(first, second)

    def test_a_tampered_manifest_digest_changes_the_config_set(self):
        good = {name: ("%x" % (index + 1)) * 64
                for index, name in enumerate(profile.endpoint_ids())}
        first = profile.resolved_config_set_sha256(
            resolved_config_sha256=good, manifest_sha256="b" * 64)
        second = profile.resolved_config_set_sha256(
            resolved_config_sha256=good, manifest_sha256="c" * 64)
        self.assertNotEqual(first, second)


class UnchangedContractsTest(unittest.TestCase):
    """cleanup·close 확인과 다섯 결속 계약은 그대로다."""

    def test_finalize_run_still_requires_device_close_confirmation(self):
        import inspect

        self.assertIn("device_close_confirmed",
                      inspect.signature(owner.finalize_run).parameters)

    def test_the_open_budget_now_comes_from_the_runtime_corpus(self):
        """v1.13 — 고정 12시간 상한을 없애고 실행 예산으로 바꿨다."""

        from apps.standalone import runtime_corpus as runtime

        self.assertFalse(hasattr(owner, "MAX_OPEN_WALL_CLOCK_SECONDS"))
        self.assertFalse(hasattr(owner, "check_safe_window"))
        window = owner.check_runtime_window(
            now_utc_seconds=1_000.0, safe_until=1_000.0 + 90_663,
            required_seconds=90_663)
        self.assertTrue(window["allowed"])
        short = owner.check_runtime_window(
            now_utc_seconds=1_000.0, safe_until=1_000.0 + 90_662,
            required_seconds=90_663)
        self.assertFalse(short["allowed"])
        self.assertEqual("RUNTIME_CORPUS_WINDOW_INSUFFICIENT", short["reason"])
        self.assertEqual(1, short["shortfall_seconds"])
        # 예산은 production timeout 합에서 온다. 숫자 하나만 고정하면 어느 항이
        # 바뀌었는지 모르므로 항별로 고정한다 (session 절대 deadline 14400 s 기준).
        budget = runtime.budget_seconds(6)
        self.assertEqual(14_400, budget["run_hard_timeout_s"])
        self.assertEqual(600 + 30 + 10, budget["run_cleanup_timeout_s"])
        self.assertEqual(60, budget["run_safety_margin_s"])
        self.assertEqual(60, budget["formal_runner_margin_s"])
        self.assertEqual(6 * 14_400, budget["hard_total_s"])
        self.assertEqual(6 * 640, budget["cleanup_total_s"])
        self.assertEqual(6 * 60, budget["margin_total_s"])
        # 25 ppm clock 불확도: ceil(90_660 * 25e-6) = ceil(2.2665) = 3
        self.assertEqual(3, budget["clock_slack_s"])
        self.assertEqual(86_400 + 3_840 + 360 + 60 + 3, budget["required_seconds"])
        self.assertEqual(90_663, budget["required_seconds"])
        self.assertEqual(90_663 + 60, budget["validity_required_seconds"])

    def test_binding_fields_are_exactly_the_five_runtime_values(self):
        self.assertEqual(
            ("producer_git_head", "installation_sha256",
             "config_set_sha256", "tbb_manifest_sha256",
             "production_semantic_digest"), owner.BINDING_FIELDS)

    def test_the_campaign_budget_constants_are_gone(self):
        for symbol in ("MAX_ATTEMPTS_PER_VARIANT", "MAX_OPEN_CYCLES",
                       "MAX_FINAL_ISOLATION_ATTEMPTS"):
            with self.subTest(symbol=symbol):
                self.assertFalse(hasattr(owner, symbol))



if __name__ == "__main__":  # pragma: no cover
    unittest.main()
