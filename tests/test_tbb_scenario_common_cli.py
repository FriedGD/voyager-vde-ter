"""TBB 시나리오 공통 결선 — `vdeter run` 경로.

새 harness를 만들지 않는다. `test_standalone_run_cli`의 fake session factory와 `run()`을
그대로 써서 run_cmd → 등록 표 → runtime corpus 생성 → resolved config 생성 → run metadata
→ workload 제출 → trial context까지 **production 경로**로 지난다. B210은 열지 않는다.

workload child 쪽 결선(행 해석·결과 key·owner 인자)은
`VDETER/tests/contract/test_tbb_scenario_common.py`가 담당한다. 여기서는 parent가 그
child에게 넘기는 입력(run.json 프로필·trial context)이 child의 검사를 통과하는지 본다.
"""

from __future__ import annotations

import json
import sys
import tomllib
from pathlib import Path

_HERE = Path(__file__).resolve().parent
_REPO_ROOT = _HERE.parent
for _path in (str(_HERE), str(_REPO_ROOT), str(_REPO_ROOT / "VDETER" / "src")):
    if _path not in sys.path:
        sys.path.insert(0, _path)

import pytest  # noqa: E402

import standalone_v2_fixtures as fx  # noqa: E402
import test_standalone_run_cli as rc  # noqa: E402
from apps.standalone import cli, run_cmd, scenario_repeat as rp  # noqa: E402
from apps.standalone import scenario_result  # noqa: E402
from vdeter.b210_system.scenarios import tbb_replay_profile as profile  # noqa: E402
from vdeter.b210_system.scenarios import type0_auth_profile as auth_profile  # noqa: E402

_NEW_ROWS = (profile.DEFENSE_PROFILE, profile.FUNCTIONAL_PROFILE)


def _run(tmp_path, scenario_id, **overrides):
    paths, _ = fx.prepare_environment(str(tmp_path))
    factory = rc.make_session_factory()
    code, lines = rc.run(paths, factory, scenario=scenario_id, **overrides)
    return factory, code, lines


# ------------------------------------------------------------- 등록 표


@pytest.mark.parametrize(
    "old_id,new_id,profile_id,family",
    (
        ("SC-VDE-006-TBB-START-TIME", "SC-VDE-TBB-START-TIME",
         profile.FUNCTIONAL_PROFILE_ID, scenario_result.FAMILY_TBB),
        ("SC-TYPE0-AUTH", "SC-VDE-TYPE0-AUTH",
         auth_profile.PROFILE_ID, scenario_result.FAMILY_TYPE0_AUTH),
    ),
)
def test_functional_scenario_rename_keeps_profile_and_result_family(
        old_id, new_id, profile_id, family):
    assert new_id in run_cmd.SCENARIOS
    assert run_cmd.ATTACK_SCENARIO_PROFILES[new_id] == profile_id
    assert run_cmd.plan_for(new_id, None) == [(new_id, "normal")]
    assert scenario_result.family_of(new_id) == family
    assert rp.family_reset_status(new_id, 2)[0] is False
    assert old_id not in run_cmd.SCENARIOS
    assert old_id not in run_cmd.ATTACK_SCENARIO_PROFILES
    with pytest.raises(run_cmd.RunRefusal):
        run_cmd.plan_for(old_id, None)


def test_registration_tables_carry_both_new_ids():
    for row in _NEW_ROWS:
        assert row.scenario_id in run_cmd.SCENARIOS
        assert run_cmd.ATTACK_SCENARIO_PROFILES[row.scenario_id] == row.profile_id
        assert run_cmd.plan_for(row.scenario_id, None) == [(row.scenario_id, "normal")]
        assert scenario_result.family_of(row.scenario_id) == scenario_result.FAMILY_TBB
    assert run_cmd.ATTACK_SCENARIO_PROFILES[profile.SCENARIO_ID] == profile.PROFILE_ID
    assert scenario_result.family_of("SC-VDE-006-TBB") is None


def test_cli_help_lists_the_new_ids():
    parser = cli.build_parser()
    run = next(action for action in parser._subparsers._group_actions
               if hasattr(action, "choices")).choices["run"]
    help_text = next(action.help for action in run._actions
                     if action.dest == "scenario")
    for row in _NEW_ROWS:
        assert row.scenario_id in help_text


# ------------------------------------------------------------- T9 run 경로


@pytest.mark.parametrize("row", _NEW_ROWS, ids=lambda row: row.profile_id)
def test_a_new_id_runs_with_its_own_profile_end_to_end(tmp_path, row):
    factory, code, lines = _run(tmp_path, row.scenario_id,
                                run_id="common-" + row.profile_id)
    assert code != run_cmd.EXIT_CONFIG, lines
    assert len(factory.instances) == 1
    session = factory.instances[0]
    assert session.submitted == [(row.scenario_id, "normal")]
    root = session.run_root

    # run metadata — workload child가 실행 프로필을 읽는 단일 출처다.
    metadata = json.loads((root / "run.json").read_text(encoding="utf-8"))
    assert metadata["scenario_tbb_replay"]["profile_id"] == row.profile_id

    # runtime corpus manifest — 정책의 단일 출처다.
    manifest = json.loads((root / profile.RUNTIME_CORPUS_MANIFEST_RELPATH)
                          .read_text(encoding="utf-8"))
    assert manifest["selection_policy"] == row.selection_policy
    profile.validate_corpus_manifest(manifest, selection_policy=row.selection_policy)

    # resolved config — MAC이 실제로 쓰는 정책과 행 ID.
    for endpoint in ("roc", "mass-a", "mass-b"):
        text = (root / "resolved-configs" / "endpoints" / f"{endpoint}.toml") \
            .read_text(encoding="utf-8")
        data = tomllib.loads(text)
        assert data["tbb"]["selection_policy"] == row.selection_policy, endpoint
        assert data["scenario_tbb_replay"]["profile_id"] == row.profile_id, endpoint
        assert data["scenario_tbb_replay"]["scenario_id"] == row.scenario_id, endpoint

    # config-set digest는 실행 프로필 ID로 계산됐다 — 공격 ID로 다시 계산하면 다르다.
    trusted = metadata["scenario_tbb_replay"]["resolved_config_set_sha256"]
    raw = metadata["scenario_tbb_replay"]["resolved_config_raw_sha256"]
    manifest_sha = metadata["scenario_tbb_replay"]["corpus_manifest_sha256"]
    lowered = {key.lower(): value for key, value in raw.items()}
    assert trusted == profile.resolved_config_set_sha256(
        resolved_config_sha256=lowered, manifest_sha256=manifest_sha,
        profile_id=row.profile_id)
    assert trusted != profile.resolved_config_set_sha256(
        resolved_config_sha256=lowered, manifest_sha256=manifest_sha)


def test_the_attack_id_still_runs_with_received_at(tmp_path):
    factory, code, lines = _run(tmp_path, profile.SCENARIO_ID, run_id="common-attack")
    assert code != run_cmd.EXIT_CONFIG, lines
    root = factory.instances[0].run_root
    manifest = json.loads((root / profile.RUNTIME_CORPUS_MANIFEST_RELPATH)
                          .read_text(encoding="utf-8"))
    assert manifest["selection_policy"] == "received_at"
    metadata = json.loads((root / "run.json").read_text(encoding="utf-8"))
    assert metadata["scenario_tbb_replay"]["profile_id"] == profile.PROFILE_ID


@pytest.mark.parametrize("row", _NEW_ROWS, ids=lambda row: row.profile_id)
def test_a_new_id_with_tbb_plan_is_refused_before_any_device(tmp_path, row):
    from test_standalone_tbb_plan_wiring import _plan

    plan_path = tmp_path / "plan.json"
    plan_path.write_text(json.dumps(_plan(expected_fingerprint=b"\x01" * 6)),
                         encoding="utf-8")
    factory, code, lines = _run(tmp_path / "run", row.scenario_id,
                                tbb_plan_path=str(plan_path))
    assert factory.instances == []
    assert code == run_cmd.EXIT_CONFIG
    assert any("INCOMPATIBLE_ATTACK_EXECUTION_MODE" in line for line in lines), lines


@pytest.mark.parametrize("row", _NEW_ROWS, ids=lambda row: row.profile_id)
def test_a_new_id_is_not_mixed_with_a_normal_scenario(tmp_path, row):
    factory, code, lines = _run(
        tmp_path, None,
        workload_plan=[(row.scenario_id, "normal"), ("SC-VDE-006", "normal")])
    assert factory.instances == []
    assert code == run_cmd.EXIT_CONFIG
    assert any("섞지" in line for line in lines), lines


def test_two_tbb_variants_are_not_mixed(tmp_path):
    factory, code, lines = _run(
        tmp_path, None,
        workload_plan=[(profile.FUNCTIONAL_SCENARIO_ID, "normal"),
                       (profile.DEFENSE_SCENARIO_ID, "normal")])
    assert factory.instances == []
    assert code == run_cmd.EXIT_CONFIG


# ------------------------------------------------------------- T10 반복


def test_functional_repeat_two_is_refused_before_any_device(tmp_path):
    factory, code, lines = _run(tmp_path, profile.FUNCTIONAL_SCENARIO_ID, repeat=2,
                                run_id="common-functional-repeat")
    assert factory.instances == [], "장치를 여는 session이 만들어졌다"
    assert code == run_cmd.EXIT_CONFIG
    assert any(rp.STOP_RESET_UNAVAILABLE in line for line in lines), lines


@pytest.mark.parametrize("row", _NEW_ROWS, ids=lambda row: row.profile_id)
def test_explicit_repeat_one_context_passes_the_child_check(tmp_path, row):
    """6.2 — `--repeat 1`도 trial context를 쓴다. child는 실행 ID로 대조해야 통과한다."""
    import apps.mass_roc_workload_controller as workload

    run_id = "common-repeat-one-" + row.profile_id
    factory, code, lines = _run(tmp_path, row.scenario_id, repeat=1, run_id=run_id)
    assert code != run_cmd.EXIT_CONFIG, lines
    session = factory.instances[0]
    contexts = sorted(session.run_root.glob("workloads/*/repeat-context.json"))
    assert len(contexts) == 1
    child_root = contexts[0].parent
    workload_id = child_root.name
    context = workload.read_repeat_context(
        str(child_root), run_id=run_id, workload_id=workload_id,
        scenario_id=row.scenario_id)
    assert context["scenario_id"] == row.scenario_id
    assert context["has_next_trial"] is False
    # 공격 ID로 대조하면 멈춘다 — 이 결선이 빠졌을 때의 증상이다.
    with pytest.raises(RuntimeError, match="REPEAT_CONTEXT_MISMATCH"):
        workload.read_repeat_context(
            str(child_root), run_id=run_id, workload_id=workload_id,
            scenario_id=profile.SCENARIO_ID)
    # child의 실행 프로필 해석도 같은 run metadata로 통과한다.
    assert workload._tbb_run_profile(str(session.run_root), row.scenario_id) is \
        profile.profile_by_id(row.profile_id)
