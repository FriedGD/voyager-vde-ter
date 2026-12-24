"""A 보완 — ROC의 관측기 선언이 owner까지 **실제로** 전달되는지.

닫는 결함: `run_tbb_replay_scenario()`가 `run_tbb_replay()`를 부를 때
`broadcaster_observer_declared`를 넘기지 않아 값이 언제나 기본 `False`였다. 그래서
ROC가 관측 결선을 선언했더라도 owner는 `QUIESCENCE_OBSERVER_UNAVAILABLE`로 fail-closed
했고, 반대로 선언이 없는데 통과하는 일은 없었지만 **선언이 아무 효과도 없었다**.

이 파일은 source 문자열을 보지 않는다. 다음 실제 경로를 지난다.

    launcher `scenario_emit_endpoint_ready(..., broadcaster_observer=...)`
      -> <session>/evidence/scenario_tbb/<endpoint>.jsonl   (production JSONL)
      -> `_TbbEventPort.drain()`                            (production event port)
      -> `_tbb_await_ready()`                               (production 대기)
      -> `run_tbb_replay_scenario()`                        (production 결선)
      -> `run_tbb_replay(broadcaster_observer_declared=...)` (경계에서 관측)

owner 실행 자체는 이 시험의 대상이 아니므로 `run_tbb_replay`만 경계에서 가로채 kwargs를
관측한다. 그 앞의 모든 단계는 production 코드다.
"""

from __future__ import annotations

import importlib.util
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

_VDETER_ROOT = Path(__file__).resolve().parents[2]
_REPO_ROOT = _VDETER_ROOT.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from vdeter.b210_system.control_plane.scenario_tbb import (  # noqa: E402
    BROADCASTER_OBSERVER_FIELD,
    ScenarioTbbSeam,
)
from vdeter.b210_system.scenarios import tbb_replay_profile as profile  # noqa: E402
from tests.support.tbb_runtime_corpus import stage_archived_corpus  # noqa: E402

_LAUNCHER = _VDETER_ROOT / "apps" / "endpoint_launcher.py"


def _load_launcher():
    spec = importlib.util.spec_from_file_location(
        "endpoint_launcher_for_observer_tests", _LAUNCHER)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


launcher = _load_launcher()

_CONFIG_SHA = {"ROC": "1a" * 32, "MASS-A": "2b" * 32, "MASS-B": "3c" * 32}


class _Trace:
    """production trace port 모양. emit만 쓴다."""

    def __init__(self):
        self.events: list = []

    def emit(self, event, **fields):
        self.events.append({"event": event, **fields})

    def of(self, event):
        return [item for item in self.events if item["event"] == event]


class _Controller:
    """`_TbbWorkload`가 들고만 있는 controller 자리. 여기서는 불리지 않는다."""

    def __init__(self):
        self._controller = None


class ObserverDeclarationWiringTest(unittest.TestCase):
    """ROC 선언이 owner 인자까지 도달한다 — 그리고 대체되지 않는다."""

    def setUp(self):
        self._temp = tempfile.TemporaryDirectory()
        self.addCleanup(self._temp.cleanup)
        self.root = Path(self._temp.name)
        # session run root에 production과 같은 runtime corpus 배치를 둔다.
        self.manifest_sha, _manifest = stage_archived_corpus(self.root)

    # --- production 결선 보조 -------------------------------------------------
    def _seam(self, endpoint_id):
        """production seam. session 결속만 쓰이고 action은 불리지 않는다."""
        return ScenarioTbbSeam(
            endpoint_id=endpoint_id,
            session={
                "run_id": "run-observer",
                "endpoint_instance_id": f"instance-{endpoint_id}",
                "session_generation": 3,
                "resolved_config_sha256": _CONFIG_SHA[endpoint_id],
                "corpus_manifest_sha256": self.manifest_sha,
            })

    def _announce(self, declarations):
        """launcher의 **실제** emitter로 세 endpoint ready 줄을 쓴다."""
        for endpoint_id, observer in declarations.items():
            record = launcher.scenario_emit_endpoint_ready(
                str(self.root), endpoint_id, self._seam(endpoint_id),
                broadcaster_observer=observer)
            self.assertIsNotNone(record,
                                 f"{endpoint_id} ready 줄이 쓰이지 않았다")
        path = (self.root / "evidence" / "scenario_tbb")
        self.assertTrue(path.is_dir(), "production JSONL 디렉터리가 없다")

    def _write_run_json(self):
        """preparation이 남기는 trusted config-set을 실제 profile 함수로 만든다."""
        raw = {key.lower(): value for key, value in _CONFIG_SHA.items()}
        config_set = profile.resolved_config_set_sha256(
            resolved_config_sha256=raw, manifest_sha256=self.manifest_sha)
        payload = {
            "artifact_type": "STAGE7_STANDALONE_RUN_V1",
            "run_id": "run-observer",
            "scenario_tbb_replay": {
                "profile_id": profile.PROFILE_ID,
                "corpus_manifest_sha256": self.manifest_sha,
                "resolved_config_set_sha256": config_set,
                "resolved_config_raw_sha256": raw,
            },
        }
        with open(self.root / "run.json", "w", encoding="utf-8") as handle:
            json.dump(payload, handle)

    def _run(self, declarations, *, repeat_context=None):
        """production `run_tbb_replay_scenario()`를 돌리고 owner 인자를 관측한다."""
        import apps.mass_roc_workload_controller as workload_module
        import apps.tbb_replay_scenario_controller as owner_module

        self._announce(declarations)
        self._write_run_json()
        if repeat_context is not None:
            workload_root = self.root / "workload"
            workload_root.mkdir(parents=True, exist_ok=True)
            (workload_root / "repeat-context.json").write_text(
                json.dumps(repeat_context, sort_keys=True), encoding="utf-8")

        captured: dict = {}
        real = owner_module.run_tbb_replay

        def capture(**kwargs):
            captured.update(kwargs)
            return owner_module.TbbReplayRun()

        owner_module.run_tbb_replay = capture
        self.addCleanup(setattr, owner_module, "run_tbb_replay", real)

        trace = _Trace()
        events_dir = os.path.join(str(self.root), "evidence",
                                  "service_events")
        os.makedirs(events_dir, exist_ok=True)
        payload = workload_module.run_tbb_replay_scenario(
            _Controller(), os.path.join(str(self.root), "workload"),
            "run-observer", trace, events_dir=events_dir)
        return captured, trace, payload

    # --- 반례 ---------------------------------------------------------------
    def test_a_declared_observer_reaches_the_owner(self):
        captured, trace, _payload = self._run(
            {"ROC": object(), "MASS-A": None, "MASS-B": None})
        self.assertIs(captured["broadcaster_observer_declared"], True)
        declared = trace.of("tbb_replay_broadcaster_observer")
        self.assertEqual(len(declared), 1)
        self.assertTrue(declared[0]["declared"])
        self.assertEqual(declared[0]["source_endpoint"], "ROC")

    def test_an_undeclared_observer_stays_false(self):
        captured, trace, _payload = self._run(
            {"ROC": None, "MASS-A": None, "MASS-B": None})
        self.assertIs(captured["broadcaster_observer_declared"], False)
        self.assertFalse(
            trace.of("tbb_replay_broadcaster_observer")[0]["declared"])

    def test_mass_declarations_do_not_substitute_for_roc(self):
        """MASS-A/B가 선언해도 ROC가 아니면 False다 — 관측 대상은 ROC 하나다."""
        captured, _trace, _payload = self._run(
            {"ROC": None, "MASS-A": object(), "MASS-B": object()})
        self.assertIs(captured["broadcaster_observer_declared"], False)

    def test_repeat_context_selects_subsequent_mode_and_namespace(self):
        context = {
            "artifact_type": "VDETER_REPEAT_TRIAL_CONTEXT_V1",
            "session_run_id": "run-observer",
            "workload_id": None,
            "trial_id": "run-observer-trial-002",
            "scenario_id": profile.SCENARIO_ID,
            "trial_ordinal": 2,
            "trial_total": 3,
            "has_next_trial": True,
            "previous_trial_id": "run-observer-trial-001",
            "previous_isolation_status": "PASS",
        }
        captured, trace, _payload = self._run(
            {"ROC": object(), "MASS-A": None, "MASS-B": None},
            repeat_context=context)
        self.assertTrue(captured["subsequent_trial"])
        self.assertEqual("run-observer-trial-002",
                         captured["trial_namespace"])
        rows = trace.of("tbb_replay_repeat_trial")
        self.assertEqual(1, len(rows))
        self.assertEqual(2, rows[0]["trial_ordinal"])

    def test_a_ready_record_without_the_field_is_treated_as_undeclared(self):
        """field 자체가 없는 옛 형식 줄은 선언으로 세지 않는다 (fail-closed)."""
        import apps.mass_roc_workload_controller as workload_module
        import apps.tbb_replay_scenario_controller as owner_module

        self._announce({"ROC": object(), "MASS-A": None, "MASS-B": None})
        # ROC 줄에서 선언 field만 지운다 — 다른 결속은 그대로다.
        path = self.root / "evidence" / "scenario_tbb" / "ROC.jsonl"
        lines = []
        for line in path.read_text(encoding="utf-8").splitlines():
            record = json.loads(line)
            record.pop(BROADCASTER_OBSERVER_FIELD, None)
            lines.append(json.dumps(record, ensure_ascii=True, sort_keys=True))
        path.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
        self._write_run_json()

        captured: dict = {}
        real = owner_module.run_tbb_replay

        def capture(**kwargs):
            captured.update(kwargs)
            return owner_module.TbbReplayRun()

        owner_module.run_tbb_replay = capture
        self.addCleanup(setattr, owner_module, "run_tbb_replay", real)

        events_dir = os.path.join(str(self.root), "evidence", "service_events")
        os.makedirs(events_dir, exist_ok=True)
        workload_module.run_tbb_replay_scenario(
            _Controller(), os.path.join(str(self.root), "workload"),
            "run-observer", _Trace(), events_dir=events_dir)
        self.assertIs(captured["broadcaster_observer_declared"], False)

    def test_the_declaration_field_comes_from_the_real_emitter(self):
        """선언 값은 launcher가 **관측기 존재**로 계산한다 — 시험이 쓴 값이 아니다."""
        self._announce({"ROC": object(), "MASS-A": None, "MASS-B": None})
        path = self.root / "evidence" / "scenario_tbb" / "ROC.jsonl"
        record = json.loads(path.read_text(encoding="utf-8").splitlines()[0])
        self.assertIs(record[BROADCASTER_OBSERVER_FIELD], True)
        mass = json.loads((self.root / "evidence" / "scenario_tbb"
                           / "MASS-A.jsonl").read_text(
                              encoding="utf-8").splitlines()[0])
        self.assertIs(mass[BROADCASTER_OBSERVER_FIELD], False)


if __name__ == "__main__":
    unittest.main()
