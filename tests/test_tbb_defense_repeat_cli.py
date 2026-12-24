"""TBB 방어 시나리오 반복 실행 — `vdeter run --repeat` 경로.

새 harness를 만들지 않는다. `test_standalone_run_cli`의 fake session factory와 `run()`을 그대로
써서 run_cmd → `family_reset_status` → session → trial context까지 production 경로로 지난다.
B210은 열지 않는다. workload child 쪽(방어 판정 → isolation → 다음 trial 제출)은
`VDETER/tests/contract/test_tbb_defense_scenario.py`가 담당한다.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

_HERE = Path(__file__).resolve().parent
_REPO_ROOT = _HERE.parent
for _path in (str(_HERE), str(_REPO_ROOT), str(_REPO_ROOT / "VDETER" / "src")):
    if _path not in sys.path:
        sys.path.insert(0, _path)

import standalone_v2_fixtures as fx  # noqa: E402
import test_standalone_run_cli as rc  # noqa: E402
from apps.standalone import run_cmd, scenario_repeat as rp  # noqa: E402
from vdeter.b210_system.scenarios import tbb_replay_profile as profile  # noqa: E402


def _run(tmp_path, scenario_id, **overrides):
    paths, _ = fx.prepare_environment(str(tmp_path))
    factory = rc.make_session_factory()
    code, lines = rc.run(paths, factory, scenario=scenario_id, **overrides)
    return factory, code, lines


def test_defense_repeat_two_passes_family_reset_and_opens_the_session(tmp_path):
    factory, code, lines = _run(tmp_path, profile.DEFENSE_SCENARIO_ID, repeat=2,
                                run_id="defense-repeat-two")
    assert not any(rp.STOP_RESET_UNAVAILABLE in line for line in lines), lines
    assert code != run_cmd.EXIT_CONFIG, lines
    assert len(factory.instances) == 1
    session = factory.instances[0]
    # 첫 trial의 context가 방어 ID와 "다음 trial 있음"으로 child에 넘어간다.
    contexts = sorted(session.run_root.glob("workloads/*/repeat-context.json"))
    assert contexts, lines
    first = json.loads(contexts[0].read_text(encoding="utf-8"))
    assert first["scenario_id"] == profile.DEFENSE_SCENARIO_ID
    assert (first["trial_ordinal"], first["trial_total"], first["has_next_trial"]) \
        == (1, 2, True)


def test_functional_repeat_two_is_still_refused_before_any_device(tmp_path):
    factory, code, lines = _run(tmp_path, profile.FUNCTIONAL_SCENARIO_ID, repeat=2,
                                run_id="functional-repeat-two")
    assert factory.instances == []
    assert code == run_cmd.EXIT_CONFIG
    assert any(rp.STOP_RESET_UNAVAILABLE in line for line in lines), lines
