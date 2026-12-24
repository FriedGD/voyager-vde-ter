"""`vdeter run <id> --repeat N`의 **동적** 계약 — 기존 run CLI harness 재사용.

새 harness를 만들지 않는다. `test_standalone_run_cli`의 fake session factory와
`run()`을 그대로 쓴다.

확인하는 것 (§10.1, §10.10, §10.13~§10.16):

- bring-up 정확히 1회, close 정확히 1회, workload만 N회
- trial ID·workload_id·artifact 고유, overwrite 0
- 첫 FAIL 뒤 남은 trial submit 0
- budget 부족에서 추가 workload 0, bounded final close
- v1.2: 요청 N이 한 session에 다 안 들어가도 pre-open은 열고, 다음 trial
  하나가 안 들어갈 때 동적 gate가 정상 close로 끝낸다
- `--repeat` 없는 실행의 submit·artifact 불변
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

_HERE = Path(__file__).resolve().parent
_REPO_ROOT = _HERE.parent
for _path in (str(_HERE), str(_REPO_ROOT)):
    if _path not in sys.path:
        sys.path.insert(0, _path)

import standalone_v2_fixtures as fx  # noqa: E402
import test_standalone_run_cli as rc  # noqa: E402
from apps.standalone import run_cmd, scenario_repeat as rp  # noqa: E402


SCENARIO = "SC-VDE-006"


def _allow_repeat(monkey_target=rp):
    """production은 N>1을 거부한다. loop 자체를 동적으로 보려면 gate만 연다."""
    original = monkey_target.family_reset_status
    monkey_target.family_reset_status = (
        lambda scenario_id, repeat_count: (True, None, ""))
    return original


def _restore(original, monkey_target=rp):
    monkey_target.family_reset_status = original


def _run_repeat(tmp, repeat, *, script=None, **overrides):
    paths, _ = fx.prepare_environment(tmp)
    factory = rc.make_session_factory(script)
    code, lines = rc.run(paths, factory, scenario=SCENARIO,
                         repeat=repeat, **overrides)
    return paths, factory, code, lines


def _session(factory):
    assert len(factory.instances) == 1, factory.instances
    return factory.instances[0]


def _summary(session):
    path = rp.summary_path(session.run_root)
    if not path.is_file():
        return None
    return json.loads(path.read_text(encoding="utf-8"))


# ------------------------------------------------- §10.15 구조 횟수


def test_repeat_runs_one_bringup_n_workloads_one_close(tmp_path):
    original = _allow_repeat()
    try:
        _paths, factory, _code, lines = _run_repeat(str(tmp_path), 3)
    finally:
        _restore(original)
    session = _session(factory)
    # bring-up은 session 1개 = 1회, close도 1회다.
    assert session.started is True
    assert session.closed is True
    assert len(factory.instances) == 1
    # workload만 N회 제출됐다 (readiness probe는 submitted에 들어가지 않는다).
    assert len(session.submitted) == 3, session.submitted
    assert len(getattr(session, "probes", [])) == 1, "readiness probe가 1회가 아니다"
    assert sum(1 for line in lines if line.startswith("Closing session")) == 1


def test_repeat_one_still_emits_trial_metadata_and_summary(tmp_path):
    _paths, factory, _code, _lines = _run_repeat(str(tmp_path), 1)
    session = _session(factory)
    assert len(session.submitted) == 1
    summary = _summary(session)
    assert summary is not None
    assert summary["requested_trials"] == 1
    assert summary["completed_trials"] == 1
    assert summary["hardware_bringup_count"] == 1
    assert summary["qualification_status"] == "NON_QUALIFYING_MEASUREMENT"
    assert summary["trials"][0]["trial_id"].endswith("-trial-001")


# ------------------------------------------------- §10.10 고유성·overwrite


def test_trial_ids_and_workload_roots_are_unique(tmp_path):
    original = _allow_repeat()
    try:
        _paths, factory, _code, _lines = _run_repeat(str(tmp_path), 3)
    finally:
        _restore(original)
    session = _session(factory)
    summary = _summary(session)
    trial_ids = [row["trial_id"] for row in summary["trials"]]
    workload_ids = [row["workload_id"] for row in summary["trials"]]
    # run id는 실제 할당된 session run id여야 한다 — 인자 None이 새면
    # "None-trial-001"이 되어 시험이 헛돈다.
    assert summary["run_id"], summary
    assert summary["run_id"] == session.run_root.name
    assert all(workload_ids), workload_ids
    assert len(set(trial_ids)) == 3, trial_ids
    assert len(set(workload_ids)) == 3, workload_ids
    assert trial_ids == [summary["run_id"] + "-trial-%03d" % n
                         for n in (1, 2, 3)]
    roots = [session.run_root / "workloads" / wid for wid in workload_ids]
    assert len(set(roots)) == 3


def test_summary_is_written_once(tmp_path):
    _paths, factory, _code, _lines = _run_repeat(str(tmp_path), 1)
    session = _session(factory)
    path = rp.summary_path(session.run_root)
    first = path.read_bytes()
    again = rp.write_repeat_summary(session.run_root, {"artifact_type": "x"})
    assert again is None
    assert path.read_bytes() == first


# ------------------------------------------------- §10.13 첫 실패 뒤 정지


def test_first_failure_blocks_the_remaining_trials(tmp_path):
    original = _allow_repeat()
    try:
        _paths, factory, _code, _lines = _run_repeat(
            str(tmp_path), 3,
            script={"results": {SCENARIO: {"status": "FAIL"}}})
    finally:
        _restore(original)
    session = _session(factory)
    # 첫 trial이 FAIL이면 2·3번째는 제출되지 않는다.
    assert len(session.submitted) == 1, session.submitted
    summary = _summary(session)
    assert summary["completed_trials"] == 1
    assert summary["passed_trials"] == 0
    assert summary["stopped_after_trial"] == 1
    for ordinal in (1, 2):
        assert summary["trials"][ordinal]["status"] == rp.STATUS_NOT_RUN
        assert summary["trials"][ordinal]["workload_id"] is None
    assert summary["stop_reason"] == rp.STOP_TRIAL_FAILED
    # close는 여전히 한 번 수행된다.
    assert session.closed is True


# ------------------------------------------------- §10.14 budget 부족


def test_budget_shortfall_adds_no_workload_and_closes(tmp_path):
    original = _allow_repeat()
    budget = rp.budget_sufficient
    # 남은 session 예산이 부족한 상황만 주입한다 — 판정식은 그대로 둔다.
    rp.budget_sufficient = lambda remaining, trials: False
    try:
        _paths, factory, _code, lines = _run_repeat(str(tmp_path), 2)
    finally:
        rp.budget_sufficient = budget
        _restore(original)
    session = _session(factory)
    assert session.submitted == [], session.submitted
    assert session.closed is True
    summary = _summary(session)
    assert summary["completed_trials"] == 0
    assert summary["stop_reason"] == rp.STOP_BUDGET_INSUFFICIENT
    assert all(row["status"] == rp.STATUS_NOT_RUN
               for row in summary["trials"])
    assert any(rp.STOP_BUDGET_INSUFFICIENT in line for line in lines)


# ------------------------------------------------- §10.1 기존 경로 불변


def test_without_repeat_nothing_changes(tmp_path):
    paths, _ = fx.prepare_environment(str(tmp_path))
    factory = rc.make_session_factory()
    code, lines = rc.run(paths, factory, scenario=SCENARIO)
    session = _session(factory)
    assert len(session.submitted) == 1
    # repeat summary artifact를 만들지 않는다.
    assert not rp.summary_path(session.run_root).is_file()
    assert not any("[REPEAT]" in line for line in lines)
    assert code == run_cmd.EXIT_PASS


def test_production_refuses_repeat_above_one_before_any_device(tmp_path):
    """N>1은 bring-up 전에 거부된다 — session 생성 0, RF 0."""
    paths, _ = fx.prepare_environment(str(tmp_path))
    factory = rc.make_session_factory()
    code, lines = rc.run(paths, factory, scenario=SCENARIO, repeat=2)
    assert factory.instances == [], "장치를 여는 session이 만들어졌다"
    assert code == run_cmd.EXIT_CONFIG
    assert any(rp.STOP_RESET_UNAVAILABLE in line for line in lines), lines


def test_repeat_surface_violations_are_refused_before_any_device(tmp_path):
    for overrides in ({"scenario": None, "repeat": 2},
                      {"scenario": "all", "repeat": 2},
                      {"scenario": SCENARIO, "repeat": "0"},
                      {"scenario": SCENARIO, "repeat": "x"}):
        paths, _ = fx.prepare_environment(str(tmp_path / str(id(overrides))))
        factory = rc.make_session_factory()
        code, _lines = rc.run(paths, factory, **overrides)
        assert factory.instances == [], overrides
        assert code == run_cmd.EXIT_CONFIG, overrides


def test_repeat_large_n_is_no_longer_refused_before_any_device(tmp_path):
    """v1.2 §8.8 — 요청 N 전체가 한 session에 안 들어가도 pre-open은 연다.

    v1.1은 `N*900+700`이 session 예산을 넘는다는 이유만으로 거부했다. 실측
    trial이 100~140 s인 TBB replay까지 막던 규칙이다. 이제는 장치를 열고, 다음
    trial이 안 들어가는 시점에 동적 gate가 정상 close로 끝낸다.
    """
    over = 20
    assert over * rp.TRIAL_BUDGET_SECONDS + rp.CLOSE_BUDGET_SECONDS \
        > rp.SESSION_BUDGET_SECONDS
    for scenario in ("SC-VDE-006-TYPE0-MAC-SI1-LIMIT4",
                     "SC-VDE-006-TBB-REPLAY"):
        paths, _ = fx.prepare_environment(
            str(tmp_path / scenario.replace("/", "_")))
        factory = rc.make_session_factory()
        code, lines = rc.run(paths, factory, scenario=scenario, repeat=over,
                             run_id="repeat-large-n-%s" % scenario[-8:].lower())
        # 어떤 이유로 끝나든 **시간 예산 거부**는 더 이상 나오지 않는다.
        assert not any(rp.STOP_BUDGET_INSUFFICIENT in line
                       for line in lines), (scenario, lines)
    # TBB는 이 harness에서 끝까지 간다 — session이 실제로 열린다. corpus는 fixture
    # root 자신의 identity로 서명된다(고정 승인값·환경변수 없음).
    paths, _ = fx.prepare_environment(str(tmp_path / "tbb-opens"))
    factory = rc.make_session_factory()
    code, lines = rc.run(paths, factory, scenario="SC-VDE-006-TBB-REPLAY",
                         repeat=over, run_id="repeat-large-n-opens")
    assert code != run_cmd.EXIT_CONFIG, lines
    assert len(factory.instances) == 1


def test_pre_open_still_refuses_when_one_trial_and_close_do_not_fit(tmp_path):
    """한 trial과 close도 못 담으면 장치를 열기 전에 거부한다 (gate 유지)."""

    original = rp.SESSION_BUDGET_SECONDS
    rp.SESSION_BUDGET_SECONDS = rp.TRIAL_BUDGET_SECONDS + \
        rp.CLOSE_BUDGET_SECONDS - 1
    try:
        for scenario in ("SC-VDE-006-TYPE0-MAC-SI1-LIMIT4",
                         "SC-VDE-006-TBB-REPLAY"):
            paths, _ = fx.prepare_environment(
                str(tmp_path / scenario.replace("/", "_")))
            factory = rc.make_session_factory()
            code, lines = rc.run(
                paths, factory, scenario=scenario, repeat=2,
                run_id="repeat-tiny-%s" % scenario[-8:].lower())
            assert factory.instances == [], scenario
            assert code == run_cmd.EXIT_CONFIG, scenario
            assert any(rp.STOP_BUDGET_INSUFFICIENT in line
                       for line in lines), lines
    finally:
        rp.SESSION_BUDGET_SECONDS = original


def test_type0_query_budget_chunk_is_refused_before_any_device(tmp_path):
    """Type 0 query 상한을 넘는 chunk는 pre-open에서 fail-closed다."""

    over = rp.query_safe_max_trials("SC-VDE-006-TYPE0-MAC-SI1-LIMIT4") + 1
    paths, _ = fx.prepare_environment(str(tmp_path / "type0-query"))
    factory = rc.make_session_factory()
    code, lines = rc.run(paths, factory,
                         scenario="SC-VDE-006-TYPE0-MAC-SI1-LIMIT4",
                         repeat=over, run_id="repeat-query-over")
    assert factory.instances == []
    assert code == run_cmd.EXIT_CONFIG
    assert any("query" in line for line in lines), lines


def test_tbb_is_not_subject_to_type0_query_budget(tmp_path):
    """같은 N이 TBB에서는 거부되지 않는다 — 다른 family 계약이다."""

    over = rp.query_safe_max_trials("SC-VDE-006-TYPE0-MAC-SI1-LIMIT4") + 1
    paths, _ = fx.prepare_environment(str(tmp_path / "tbb-query"))
    factory = rc.make_session_factory()
    code, lines = rc.run(paths, factory, scenario="SC-VDE-006-TBB-REPLAY",
                         repeat=over, run_id="repeat-tbb-not-capped")
    assert code != run_cmd.EXIT_CONFIG, lines
    assert len(factory.instances) == 1


# ------------------------------------------------- §9 전체 PASS·count


def _run_summary(session):
    path = session.run_root / "summary.json"
    if not path.is_file():
        return None
    return json.loads(path.read_text(encoding="utf-8"))


def test_all_trials_pass_gives_overall_pass(tmp_path):
    original = _allow_repeat()
    try:
        _paths, factory, code, _lines = _run_repeat(str(tmp_path), 3)
    finally:
        _restore(original)
    session = _session(factory)
    assert code == run_cmd.EXIT_PASS
    run_summary = _run_summary(session)
    assert run_summary["status"] == "PASS", run_summary
    assert run_summary["scenarios_planned"] == 3
    assert run_summary["scenarios_run"] == 3
    assert run_summary["scenarios_passed"] == 3
    repeat = _summary(session)
    assert repeat["stop_reason"] == rp.STOP_COMPLETED
    # repeat summary와 run summary의 수가 exact-equal이어야 한다.
    assert repeat["requested_trials"] == run_summary["scenarios_planned"]
    assert repeat["completed_trials"] == run_summary["scenarios_run"]
    assert repeat["passed_trials"] == run_summary["scenarios_passed"]


def test_one_failed_trial_gives_overall_fail(tmp_path):
    original = _allow_repeat()
    try:
        _paths, factory, code, _lines = _run_repeat(
            str(tmp_path), 3,
            script={"results": {SCENARIO: {"status": "FAIL"}}})
    finally:
        _restore(original)
    session = _session(factory)
    assert code != run_cmd.EXIT_PASS
    run_summary = _run_summary(session)
    assert run_summary["status"] == "FAIL"
    assert run_summary["scenarios_planned"] == 3
    assert run_summary["scenarios_run"] == 1
    assert run_summary["scenarios_passed"] == 0
    repeat = _summary(session)
    assert repeat["requested_trials"] == run_summary["scenarios_planned"]
    assert repeat["completed_trials"] == run_summary["scenarios_run"]
    assert repeat["passed_trials"] == run_summary["scenarios_passed"]


def test_not_run_trials_give_overall_fail(tmp_path):
    original = _allow_repeat()
    budget = rp.budget_sufficient
    calls = {"n": 0}

    def once_then_short(remaining, trials):
        calls["n"] += 1
        return calls["n"] <= 1

    rp.budget_sufficient = once_then_short
    try:
        _paths, factory, code, _lines = _run_repeat(str(tmp_path), 3)
    finally:
        rp.budget_sufficient = budget
        _restore(original)
    session = _session(factory)
    assert code != run_cmd.EXIT_PASS
    run_summary = _run_summary(session)
    assert run_summary["status"] == "FAIL"
    assert run_summary["scenarios_planned"] == 3
    assert run_summary["scenarios_run"] == 1
    repeat = _summary(session)
    assert repeat["stop_reason"] == rp.STOP_BUDGET_INSUFFICIENT
    assert sum(1 for row in repeat["trials"]
               if row["status"] == rp.STATUS_NOT_RUN) == 2


def test_repeat_one_keeps_single_semantics(tmp_path):
    _paths, factory, code, _lines = _run_repeat(str(tmp_path), 1)
    session = _session(factory)
    assert code == run_cmd.EXIT_PASS
    run_summary = _run_summary(session)
    assert run_summary["scenarios_planned"] == 1
    assert run_summary["scenarios_run"] == 1
    assert run_summary["scenarios_passed"] == 1
    assert run_summary["status"] == "PASS"


def test_without_repeat_planned_stays_len_plan(tmp_path):
    paths, _ = fx.prepare_environment(str(tmp_path))
    factory = rc.make_session_factory()
    code, _lines = rc.run(paths, factory, scenario=SCENARIO)
    session = _session(factory)
    run_summary = _run_summary(session)
    assert code == run_cmd.EXIT_PASS
    assert run_summary["scenarios_planned"] == 1
    assert run_summary["scenarios_run"] == 1
