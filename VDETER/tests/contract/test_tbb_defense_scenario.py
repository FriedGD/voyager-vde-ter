"""TBB 방어 확인 시나리오 국소 시험.

이 파일이 담는 것: `defense_verdict()` 각 조건과 4.1.1 reason, ⑥-a·⑥-b(trial 1·trial 2+ 기준값),
4.5 일치성 계약과 verifier 전용 무효 반례·런타임 전용 사례, `exit_code()`·`to_dict()`, workload
payload 매핑(`result.reason`·`repeat_isolation`), 결과 field, `scenario_repeat` 5곳 결선과
`DEFENSE_PASS` trial 뒤 다음 trial 제출, 별도 필수 상태 상수 2개.

새 harness를 만들지 않는다. owner double은 기능 시험의 `_FunctionalEndpoints`(production
launcher 모양 snapshot·TX)를 그대로 쓰고, 그 위에 MAC `start_time` 선택만 흉내 낸다 — 후보마다
`received_at`을 따로 두고 Start Time이 늦은 B를 고르며, active가 바뀔 때만 활성화 시각을 새로
정한다(`coordinator.py` 2440~2444행과 같은 모양). workload 경계는 공통 시험의 것을 쓴다.
"""

from __future__ import annotations

import copy
import json
import types
import unittest
from pathlib import Path
from unittest import mock

from vdeter.b210_system.control_plane import scenario_tbb
from vdeter.b210_system.control_plane.scenario_tbb import ScenarioTbbClient
from vdeter.b210_system.scenarios.tbb_replay_profile import (
    DEFENSE_PROFILE,
    FUNCTIONAL_PROFILE,
    corpus_entry,
)

from tests.contract import test_tbb_functional_scenario as ft
from tests.contract import test_tbb_replay_owner_contract as oc
from tests.contract import test_tbb_scenario_common as common

owner = oc.owner
verifier = common.verifier

#: 활성화 시각을 바꾸는 반례의 이동량 — TDMA frame 하나.
_FRAME_NS = 2_400_000_000


class _DefenseEndpoints(ft._FunctionalEndpoints):
    """`start_time` 선택을 흉내 내는 double.

    후보마다 `received_at`을 따로 둔다. 같은 priority이므로 B가 후보에 있으면 B를 고른다.
    active가 바뀔 때만 `activated_at`을 새로 정하고, 같은 active면 그대로 둔다. A replay는
    A 후보의 `received_at`만 갱신한다.
    """

    def __init__(self, manifest, events, clock, *, initial, **kwargs):
        super().__init__(manifest, events, clock, **kwargs)
        self.candidates = {initial: self.received_at}
        if initial == "B":
            # trial 2+ — 직전 trial이 A를 수용하고 B로 복구한 상태다.
            self.candidates["A"] = self.received_at - 5
        self.active_id = initial
        self.activated_at = self.received_at + 1
        self.replayed = False
        self.recovered = False
        #: replay A를 받으면 A를 고른다 (`received_at` 정책처럼 — rollback 반례).
        self.roll_back_on_replay = False
        #: replay 창에서 B가 재수신된다 (B `received_at`만 바뀐다).
        self.b_reception_on_replay = False
        #: replay 뒤 B의 활성화 시각이 바뀐다 (⑥-b 반례).
        self.reactivate_b_on_replay = False
        #: B를 받아도 A를 유지한다 (`BASELINE_B` 시간 초과).
        self.hold_a = False
        #: recovery 뒤 A로 보이는 snapshot 수.
        self.show_a_after_recovery = 0
        #: recovery 뒤 snapshot을 모두 오래된 관측으로 낸다 (`AFTER_RECOVERY` 시간 초과).
        self.stale_after_recovery = False
        #: replay 전 B snapshot(기준 행)의 관측 UTC. `False`면 field를 싣지 않는다.
        self.reference_utc = True
        #: 기준 행의 `observed_at_utc_ns = activated_at + offset`.
        self.reference_observed_offset = None

    def _select(self, phase):
        if self.roll_back_on_replay and phase == "REPLAY_A":
            return "A"
        if self.hold_a or "B" not in self.candidates:
            return "A"
        return "B"

    def _tx_sequence(self, endpoint_id, body, phase):
        pending_before = len(self.events.pending)
        response = super()._tx_sequence(endpoint_id, body, phase)
        corpus_id = body["corpus_id"]
        entry = corpus_entry(self.manifest, corpus_id)
        for record in self.events.pending[pending_before:]:
            if record.get("event") != scenario_tbb.ADMISSION_TERMINAL_EVENT \
                    or record["admission_outcome"] != "ACCEPTED" \
                    or record["sequence_sha256"] != entry["sequence_sha256"]:
                continue
            self.candidates[corpus_id] = record["received_at_utc_ns"]
            if phase == "REPLAY_A":
                self.replayed = True
                if self.b_reception_on_replay:
                    self.candidates["B"] += 7
                if self.reactivate_b_on_replay:
                    self.activated_at += _FRAME_NS
            if phase == "RECOVERY_B":
                self.recovered = True
            selected = self._select(phase)
            if selected != self.active_id:
                self.active_id = selected
                self.activated_at = self.candidates[selected] + 1
        # 기반 double은 수신 순서로 active를 바꾼다 — 선택 결과로 되돌린다.
        active = corpus_entry(self.manifest, self.active_id)
        self.active_fingerprint = active["semantic_fingerprint"]
        self.active_version = active["bulletin_board_version"]
        self.received_at = self.candidates[self.active_id]
        return response

    def send(self, endpoint_id, command_name, body):
        response = super().send(endpoint_id, command_name, body)
        if command_name != scenario_tbb.ACTIVE_SNAPSHOT:
            return response
        response["activated_at_utc_ns"] = self.activated_at
        response["candidate_count"] = len(self.candidates)
        if self.recovered and self.show_a_after_recovery > 0:
            self.show_a_after_recovery -= 1
            a = corpus_entry(self.manifest, "A")
            response.update({
                "active_fingerprint": a["semantic_fingerprint"],
                "bulletin_board_version": a["bulletin_board_version"],
                "received_at_utc_ns": self.candidates["A"],
                "valid_until_utc_ns": a["valid_until_utc_seconds"] * 10 ** 9})
        if self.recovered and self.stale_after_recovery:
            response["observed_at_monotonic_ns"] -= 2 * 10 ** 9
        if not self.replayed and self.active_id == "B":
            if not self.reference_utc:
                response.pop("observed_at_utc_ns", None)
            elif self.reference_observed_offset is not None:
                response["observed_at_utc_ns"] = (self.activated_at
                                                  + self.reference_observed_offset)
        return response


def _run(*, subsequent=False, initial=None, workload_status="PASS", omit=(),
         reject=(), partial=(), omit_terminal=(), refuse=(), observer_declared=True,
         post_failure_tx=False, **hooks):
    manifest = oc._manifest()
    clock, events = oc.FakeClock(), oc.Events()
    initial = initial or ("B" if subsequent else "A")
    entry = corpus_entry(manifest, initial)
    endpoints = _DefenseEndpoints(
        manifest, events, clock, initial=initial,
        active_fingerprint=entry["semantic_fingerprint"],
        active_version=entry["bulletin_board_version"])
    for name, value in hooks.items():
        assert hasattr(endpoints, name), name
        setattr(endpoints, name, value)
    endpoints.omit_admission = set(omit)
    endpoints.reject_admission = set(reject)
    endpoints.partial_phases = set(partial)
    endpoints.omit_terminal = set(omit_terminal)
    endpoints.refuse_tx = set(refuse)
    client = ScenarioTbbClient(oc.SESSION, endpoints.send,
                               monotonic_ns=lambda: int(clock.now * 1e9),
                               expected_selection_policy="start_time")
    workload = oc.RecordingWorkload(workload_status)
    sleep = (oc._tx_during_window(clock, events, endpoints) if post_failure_tx
             else clock.sleep)
    run = owner.run_tbb_replay(
        client=client, workload=workload, manifest=manifest, events=events,
        monotonic=clock.monotonic, sleep=sleep,
        broadcaster_observer_declared=observer_declared,
        trial_namespace="run-p3-trial-002" if subsequent else None,
        subsequent_trial=subsequent, profile=DEFENSE_PROFILE)
    return run, endpoints


def _document(run):
    return owner.build_evidence_document(run, run_id="run-defense",
                                         expected_digests=ft._expected_digests())


def _verify(document, entries=None):
    return verifier.verify_document(
        document, expected_corpus=ft._expected_digests(),
        expected_corpus_entries=ft._entries() if entries is None else entries)


def _runtime(run):
    verdict = run.defense_verdict()
    return verdict["verdict"], verdict["exit_code"]


def _pair(report):
    return report["verdict"], report["exit_code"]


def _codes(report):
    return ([item["code"] for item in report["invalid"]]
            + [item["code"] for item in report["missing"]])


def _rows(run, label):
    return [row for row in run.active_history if row.get("label") == label]


_PASS = ("DEFENSE_PASS", 0)
_FAIL = ("DEFENSE_FAIL", 1)
_NOT_DEMONSTRATED = ("DEFENSE_NOT_DEMONSTRATED", 1)
_NOT_ENTERED = ("DEFENSE_NOT_DEMONSTRATED", 3)
_INVALID = ("EVIDENCE_INVALID", 2)


# ----------------------------------------------------------------- 정상 흐름


class DefenseFlowTest(unittest.TestCase):
    """정책만 `start_time`일 때 기존 12단계가 남기는 증거 (방어 명세 3.2)."""

    def test_trial_one_keeps_b_and_recovers(self):
        run, endpoints = _run()
        self.assertEqual(
            ["RF_READY", "AUTO_A_ACTIVE", "AUTO_BROADCAST_STOPPED", "QUIESCENT",
             "B_TX", "B_VERIFIED_RECEIVED", "B_ACTIVE", "WORKLOAD_COMPLETED",
             "REPLAY_A_TX", "REPLAY_A_VERIFIED_RECEIVED", "ATTACK_STOPPED",
             "RECOVERY_B_TX", "RECOVERY_B_VERIFIED_RECEIVED",
             "B_ACTIVE_AFTER_RECOVERY", "CLEANUP"], run.states)
        self.assertEqual("EFFECT_NOT_OBSERVED", run.reason_code)
        self.assertTrue(run.threshold_entered)
        self.assertFalse(run.end_to_end_pass())
        self.assertTrue(run.recovery_safety["safe"])
        self.assertEqual({"verdict": "DEFENSE_PASS", "reason": None, "exit_code": 0},
                         run.defense_verdict())
        b = corpus_entry(endpoints.manifest, "B")
        after = _rows(run, "AFTER_REPLAY")
        self.assertGreaterEqual(len(after), 2)
        self.assertTrue(all(row["active_fingerprint"] == b["semantic_fingerprint"]
                            for row in after))
        self.assertEqual({"start_time"}, {row["selection_policy"] for row in after})

    def test_subsequent_trial_starts_from_resume_b(self):
        run, _ = _run(subsequent=True)
        self.assertEqual(
            ["RF_READY", "RESUME_B_ACTIVE", "WORKLOAD_COMPLETED", "REPLAY_A_TX",
             "REPLAY_A_VERIFIED_RECEIVED", "ATTACK_STOPPED", "RECOVERY_B_TX",
             "RECOVERY_B_VERIFIED_RECEIVED", "B_ACTIVE_AFTER_RECOVERY", "CLEANUP"],
            run.states)
        self.assertEqual(_PASS, _runtime(run))


# ----------------------------------------------------------------- 판정 조건


class DefenseVerdictConditionTest(unittest.TestCase):
    """4.1 각 조건과 4.1.1 reason."""

    def assertVerdict(self, run, pair, reason):
        verdict = run.defense_verdict()
        self.assertEqual(pair, (verdict["verdict"], verdict["exit_code"]))
        self.assertEqual(reason, verdict["reason"])

    def test_threshold_not_entered_keeps_the_run_reason(self):
        for kwargs, reason in (({"workload_status": "FAIL"}, "WORKLOAD_FAILED"),
                               ({"hold_a": True}, "B_NOT_ACTIVE"),
                               ({"omit": {"BASELINE_B"}}, "VERIFIED_RECEPTION_MISSING"),
                               ({"subsequent": True, "initial": "A"},
                                "REPEAT_TRIAL_RESUME_B_MISMATCH")):
            with self.subTest(reason=reason):
                run, _ = _run(**kwargs)
                self.assertFalse(run.threshold_entered)
                self.assertVerdict(run, _NOT_ENTERED, reason)

    def test_rollback_after_replay_is_a_defense_fail(self):
        for subsequent in (False, True):
            with self.subTest(subsequent=subsequent):
                run, _ = _run(subsequent=subsequent, roll_back_on_replay=True)
                self.assertIn("A_ACTIVE_AFTER_REPLAY", run.states)
                self.assertVerdict(run, _FAIL, "ROLLBACK_OBSERVED")

    def test_a_seen_during_recovery_is_a_rollback(self):
        run, _ = _run(show_a_after_recovery=2)
        self.assertIn("B_ACTIVE_AFTER_RECOVERY", run.states)
        self.assertVerdict(run, _FAIL, "ROLLBACK_OBSERVED")

    def test_a_in_baseline_rows_is_not_a_rollback(self):
        """B는 다음 frame 경계에 활성화된다 — 그 앞 `BASELINE_B` 표본의 A는 정상이다."""
        run, endpoints = _run()
        a = corpus_entry(endpoints.manifest, "A")
        first = _rows(run, "BASELINE_B")[0]
        index = run.active_history.index(first)
        run.active_history.insert(index, dict(
            first, active_fingerprint=a["semantic_fingerprint"],
            bulletin_board_version=a["bulletin_board_version"]))
        self.assertVerdict(run, _PASS, None)

    def test_rejected_rows_are_not_counted(self):
        run, endpoints = _run()
        a = corpus_entry(endpoints.manifest, "A")
        run.active_history.append({"label": "AFTER_REPLAY", "rejected": "STALE_SNAPSHOT",
                                   "active_fingerprint": a["semantic_fingerprint"],
                                   "detail": {}})
        self.assertVerdict(run, _PASS, None)

    def test_b_activation_changed_is_a_defense_fail(self):
        run, _ = _run(reactivate_b_on_replay=True)
        self.assertNotIn("A_ACTIVE_AFTER_REPLAY", run.states)
        self.assertVerdict(run, _FAIL, "B_ACTIVATION_CHANGED")

    def test_b_valid_until_changed_is_a_defense_fail(self):
        run, _ = _run()
        for row in _rows(run, "AFTER_RECOVERY"):
            row["valid_until_utc_ns"] += 1
        self.assertVerdict(run, _FAIL, "B_ACTIVATION_CHANGED")

    def test_replay_admission_problems(self):
        for kwargs, reason in (({"omit": {"REPLAY_A"}}, "VERIFIED_RECEPTION_MISSING"),
                               ({"reject": {"REPLAY_A"}}, "ADMISSION_NOT_VERIFIED")):
            with self.subTest(reason=reason):
                run, _ = _run(**kwargs)
                self.assertTrue(run.threshold_entered)
                self.assertVerdict(run, _NOT_DEMONSTRATED, reason)

    def test_replay_admission_mismatch_without_run_reason(self):
        run, endpoints = _run()
        replay = next(item for item in run.receptions if item["phase"] == "REPLAY_A")
        replay["board_fingerprint"] = corpus_entry(
            endpoints.manifest, "B")["semantic_fingerprint"]
        run.reason_code = None
        self.assertVerdict(run, _NOT_DEMONSTRATED, "REPLAY_A_ADMISSION_MISMATCH")

    def test_another_run_reason_is_not_demonstrated(self):
        run, _ = _run()
        run.reason_code = "SNAPSHOT_CLOCK_GENERATION_CHANGED"
        self.assertVerdict(run, _NOT_DEMONSTRATED, "SNAPSHOT_CLOCK_GENERATION_CHANGED")

    def test_after_replay_must_show_b_with_start_time(self):
        cases = {
            "one row": lambda rows: rows[1:],
            "policy": lambda rows: [dict(row, selection_policy="received_at")
                                    for row in rows],
            "no policy": lambda rows: [{key: value for key, value in row.items()
                                        if key != "selection_policy"} for row in rows],
        }
        for name, change in cases.items():
            with self.subTest(case=name):
                run, _ = _run()
                after = _rows(run, "AFTER_REPLAY")
                keep = [row for row in run.active_history if row not in after]
                index = run.active_history.index(after[0])
                changed = change(after)
                if name == "one row":
                    changed = [after[-1]]
                run.active_history[:] = keep[:index] + changed + keep[index:]
                self.assertVerdict(run, _NOT_DEMONSTRATED, "AFTER_REPLAY_B_NOT_CONFIRMED")

    def test_b_received_at_changed(self):
        run, _ = _run(b_reception_on_replay=True)
        self.assertVerdict(run, _NOT_DEMONSTRATED, "B_RECEIVED_AT_CHANGED")

    def test_recovery_not_confirmed(self):
        run, _ = _run(post_failure_tx=True)
        self.assertNotIn("RECOVERY_B_TX", run.states)
        self.assertVerdict(run, _NOT_DEMONSTRATED,
                           "POST_FAILURE_QUIESCENCE_NOT_OBSERVED")
        run, _ = _run(stale_after_recovery=True)
        self.assertNotIn("B_ACTIVE_AFTER_RECOVERY", run.states)
        self.assertVerdict(run, _NOT_DEMONSTRATED, "RECOVERY_NOT_CONFIRMED")

    def test_baseline_activation_not_observed(self):
        for kwargs in ({"reference_utc": False}, {"reference_observed_offset": -1}):
            for subsequent in (False, True):
                with self.subTest(subsequent=subsequent, **kwargs):
                    run, _ = _run(subsequent=subsequent, **kwargs)
                    self.assertVerdict(run, _NOT_DEMONSTRATED,
                                       "BASELINE_ACTIVATION_NOT_OBSERVED")

    def test_reference_boundary(self):
        """⑥-a: `activated ≤ observed`의 같은 ns는 충족이다."""
        run, _ = _run(reference_observed_offset=0)
        self.assertVerdict(run, _PASS, None)

    def test_subsequent_trial_takes_the_reference_from_resume_b(self):
        run, _ = _run(subsequent=True)
        self.assertEqual([], _rows(run, "BASELINE_B"))
        self.assertEqual(2, len(_rows(run, "RESUME_B")))
        self.assertVerdict(run, _PASS, None)
        # 기준값이 RESUME_B에서 온다 — 그 행을 바꾸면 ⑥-b 위반이다.
        _rows(run, "RESUME_B")[-1]["activated_at_utc_ns"] -= 1
        self.assertVerdict(run, _FAIL, "B_ACTIVATION_CHANGED")
        # trial 1의 기준 label(`BASELINE_B`)을 쓰면 기준 STABLE이 없다 — ④가 먼저 걸린다.
        run.subsequent_trial = False
        self.assertVerdict(run, _NOT_DEMONSTRATED, "B_RECEIVED_AT_CHANGED")

    def test_manifest_entries_are_required(self):
        run = owner.TbbReplayRun(profile=DEFENSE_PROFILE)
        with self.assertRaises(scenario_tbb.ScenarioTbbError) as caught:
            run.defense_verdict()
        self.assertEqual("MANIFEST_ENTRIES_MISSING", caught.exception.reason_code)


# ----------------------------------------------------------------- exit code·to_dict


class DefenseRunRecordTest(unittest.TestCase):
    """4.2 — 방어 행 `exit_code()`와 run 절의 `defense_verdict`."""

    def test_exit_code_and_run_section_carry_the_verdict(self):
        for kwargs, pair in (({}, _PASS), ({"roll_back_on_replay": True}, _FAIL),
                             ({"omit": {"REPLAY_A"}}, _NOT_DEMONSTRATED),
                             ({"workload_status": "FAIL"}, _NOT_ENTERED)):
            with self.subTest(pair=pair):
                run, _ = _run(**kwargs)
                body = run.to_dict()
                self.assertEqual(pair, (body["defense_verdict"]["verdict"],
                                        body["defense_verdict"]["exit_code"]))
                self.assertEqual(pair[1], run.exit_code())
                self.assertEqual(pair[1], body["exit_code"])
                self.assertNotIn("functional_verdict", body)
        run, _ = _run()
        self.assertEqual("EFFECT_NOT_OBSERVED", run.to_dict()["reason_code"])
        self.assertIsNone(run.to_dict()["defense_verdict"]["reason"])

    def test_other_rows_carry_no_defense_section(self):
        attack, _, _ = common._run(common.ATTACK_PROFILE, utc=False)
        self.assertNotIn("defense_verdict", attack.to_dict())
        functional, _, _ = ft._run()
        self.assertNotIn("defense_verdict", functional.to_dict())


# ----------------------------------------------------------------- 4.5 일치성 계약


def _contract_cases():
    """(이름, run 생성, 기대 쌍, 기대 reason)."""
    return (
        ("normal trial 1", lambda: _run(), _PASS, None),
        ("normal trial 2+", lambda: _run(subsequent=True), _PASS, None),
        ("A active after replay trial 1",
         lambda: _run(roll_back_on_replay=True), _FAIL, "ROLLBACK_OBSERVED"),
        ("A active after replay trial 2+",
         lambda: _run(subsequent=True, roll_back_on_replay=True), _FAIL,
         "ROLLBACK_OBSERVED"),
        ("A during recovery", lambda: _run(show_a_after_recovery=2), _FAIL,
         "ROLLBACK_OBSERVED"),
        ("replay admission missing", lambda: _run(omit={"REPLAY_A"}),
         _NOT_DEMONSTRATED, "VERIFIED_RECEPTION_MISSING"),
        ("replay admission not accepted", lambda: _run(reject={"REPLAY_A"}),
         _NOT_DEMONSTRATED, "ADMISSION_NOT_VERIFIED"),
        ("recovery not safe", lambda: _run(post_failure_tx=True),
         _NOT_DEMONSTRATED, "POST_FAILURE_QUIESCENCE_NOT_OBSERVED"),
        ("recovery not confirmed", lambda: _run(stale_after_recovery=True),
         _NOT_DEMONSTRATED, "RECOVERY_NOT_CONFIRMED"),
        ("B received_at changed", lambda: _run(b_reception_on_replay=True),
         _NOT_DEMONSTRATED, "B_RECEIVED_AT_CHANGED"),
        ("RESUME_B mismatch", lambda: _run(subsequent=True, initial="A"),
         _NOT_ENTERED, "REPEAT_TRIAL_RESUME_B_MISMATCH"),
        ("B_NOT_ACTIVE", lambda: _run(hold_a=True), _NOT_ENTERED, "B_NOT_ACTIVE"),
        ("baseline admission missing", lambda: _run(omit={"BASELINE_B"}),
         _NOT_ENTERED, "VERIFIED_RECEPTION_MISSING"),
        ("WORKLOAD_FAILED", lambda: _run(workload_status="FAIL"), _NOT_ENTERED,
         "WORKLOAD_FAILED"),
        ("B activation changed", lambda: _run(reactivate_b_on_replay=True), _FAIL,
         "B_ACTIVATION_CHANGED"),
        ("reference without observed UTC", lambda: _run(reference_utc=False),
         _NOT_DEMONSTRATED, "BASELINE_ACTIVATION_NOT_OBSERVED"),
        ("reference observed before activation",
         lambda: _run(reference_observed_offset=-1), _NOT_DEMONSTRATED,
         "BASELINE_ACTIVATION_NOT_OBSERVED"),
        ("reference from RESUME_B",
         lambda: _run(subsequent=True, reference_observed_offset=0), _PASS, None),
    )


class DefenseContractTest(unittest.TestCase):
    """4.5 — 런타임과 verifier의 (판정, 종료 code)가 같다."""

    def test_runtime_and_verifier_agree(self):
        for name, build, pair, reason in _contract_cases():
            with self.subTest(case=name):
                run, _ = build()
                report = _verify(_document(run))
                self.assertEqual([], _codes(report), name)
                self.assertEqual(pair, _runtime(run))
                self.assertEqual(pair, _pair(report))
                self.assertEqual(reason, run.defense_verdict()["reason"])
                self.assertEqual(reason, report["reason_code"])
                notes = [item["code"] for item in report["notes"]]
                self.assertNotIn("RECORDED_DEFENSE_VERDICT_DIFFERS", notes)
                self.assertNotIn("RECORDED_EXIT_CODE_DIFFERS", notes)

    def test_verifier_does_not_trust_the_recorded_verdict(self):
        run, _ = _run(roll_back_on_replay=True)
        document = _document(run)
        document["run"]["defense_verdict"] = {"verdict": "DEFENSE_PASS",
                                              "reason": None, "exit_code": 0}
        document["run"]["exit_code"] = 0
        document["run"]["end_to_end_pass"] = False
        report = _verify(document)
        self.assertEqual(_FAIL, _pair(report))
        notes = [item["code"] for item in report["notes"]]
        self.assertIn("RECORDED_DEFENSE_VERDICT_DIFFERS", notes)
        self.assertIn("RECORDED_EXIT_CODE_DIFFERS", notes)

    def test_the_verifier_requires_the_defense_states_for_pass(self):
        run, _ = _run()
        document = _document(run)
        document["run"]["states"].remove("ATTACK_STOPPED")
        report = _verify(document)
        self.assertEqual(_NOT_DEMONSTRATED, _pair(report))
        self.assertEqual("STATE_SEQUENCE_INCOMPLETE", report["reason_code"])

    def test_required_state_constants_are_separate_from_the_attack_list(self):
        self.assertEqual(("AUTO_A_ACTIVE", "B_ACTIVE", "WORKLOAD_COMPLETED",
                          "REPLAY_A_VERIFIED_RECEIVED", "ATTACK_STOPPED",
                          "B_ACTIVE_AFTER_RECOVERY", "CLEANUP"),
                         verifier.DEFENSE_REQUIRED_STATES_FIRST_TRIAL)
        self.assertEqual(("RESUME_B_ACTIVE", "WORKLOAD_COMPLETED",
                          "REPLAY_A_VERIFIED_RECEIVED", "ATTACK_STOPPED",
                          "B_ACTIVE_AFTER_RECOVERY", "CLEANUP"),
                         verifier.DEFENSE_REQUIRED_STATES_SUBSEQUENT_TRIAL)
        self.assertIn("A_ACTIVE_AFTER_REPLAY", verifier.REQUIRED_STATES)
        self.assertNotIn("RESUME_B_ACTIVE", verifier.STATES)

    def test_trial_is_taken_from_subsequent_trial(self):
        """trial 판별은 상태 유무가 아니라 `subsequent_trial`이다."""
        run, _ = _run(subsequent=True)
        document = _document(run)
        document["run"]["subsequent_trial"] = False
        report = _verify(document)
        self.assertEqual(_INVALID, _pair(report))
        self.assertIn("UNKNOWN_STATE", _codes(report))


class DefenseRuntimeOnlyTest(unittest.TestCase):
    """verifier가 무효(2)로 보는 사례 — 계약 밖이며 런타임 판정만 본다."""

    def test_cases(self):
        for name, kwargs, pair, code in (
                ("partial replay", {"partial": {"REPLAY_A"}}, _NOT_DEMONSTRATED,
                 "FRAGMENT_COUNT_INVALID"),
                ("replay terminal timeout", {"omit_terminal": {"REPLAY_A"}},
                 _NOT_DEMONSTRATED, "FRAGMENT_COUNT_INVALID"),
                ("AUTO_A timeout", {"initial": "none"}, _NOT_ENTERED,
                 "QUIESCENCE_OBSERVATION_MISSING"),
                ("quiescence observer missing", {"observer_declared": False},
                 _NOT_ENTERED, "BROADCASTER_OBSERVER_NOT_DECLARED")):
            with self.subTest(case=name):
                if kwargs.get("initial") == "none":
                    run, _ = _run(hold_a=True, initial="B")
                    # trial 1에서 B로 시작하면 AUTO_A가 시간 초과된다.
                    self.assertEqual("AUTO_A_NOT_ACTIVE", run.reason_code)
                else:
                    run, _ = _run(**kwargs)
                self.assertEqual(pair, _runtime(run))
                report = _verify(_document(run))
                self.assertEqual(_INVALID, _pair(report))
                self.assertIn(code, _codes(report))


class DefenseVerifierInvalidTest(unittest.TestCase):
    """4.5 verifier 전용 무효 반례."""

    def setUp(self):
        self.run, self.endpoints = _run()
        self.document = _document(self.run)
        self.assertEqual(_PASS, _pair(_verify(self.document)))

    def assertInvalid(self, document, code, entries=None):
        report = _verify(document, entries)
        self.assertEqual(_INVALID, _pair(report))
        self.assertIn(code, _codes(report))

    def test_manifest_missing_or_with_another_policy(self):
        report = verifier.verify_document(self.document,
                                          expected_corpus=ft._expected_digests())
        self.assertEqual(_INVALID, _pair(report))
        self.assertIn("CORPUS_MANIFEST_REQUIRED", _codes(report))
        self.assertInvalid(self.document, "CORPUS_MANIFEST_POLICY_MISMATCH",
                           common._entries("received_at"))
        entries = ft._entries()
        del entries["corpora"]["A"]
        self.assertInvalid(self.document, "CORPUS_MANIFEST_REQUIRED", entries)

    def test_ids(self):
        document = copy.deepcopy(self.document)
        document["run"]["profile_id"] = FUNCTIONAL_PROFILE.profile_id
        self.assertInvalid(document, "PROFILE_BINDING_MISMATCH")
        document = copy.deepcopy(self.document)
        document["profile_id"] = "tbb-replay-unknown"
        self.assertInvalid(document, "PROFILE_BINDING_MISMATCH")
        document = copy.deepcopy(self.document)
        document["scenario_id"] = "SC-VDE-006-TBB-REPLAY-UNKNOWN"
        self.assertInvalid(document, "SCENARIO_ID_MISMATCH")

    def test_timeout_with_another_expected_value(self):
        document = copy.deepcopy(self.document)
        b = corpus_entry(self.endpoints.manifest, "B")
        for entry in document["run"]["active_stabilization"]:
            if entry["label"] == "AFTER_REPLAY":
                entry["expected_fingerprint"] = b["semantic_fingerprint"]
                entry["expected_version"] = b["bulletin_board_version"]
        self.assertInvalid(document, "ACTIVE_STABILIZATION_NOT_STABLE")

    def test_two_after_replay_timeouts(self):
        document = copy.deepcopy(self.document)
        records = document["run"]["active_stabilization"]
        timeout = next(entry for entry in records if entry["label"] == "AFTER_REPLAY")
        records.insert(records.index(timeout), copy.deepcopy(timeout))
        self.assertInvalid(document, "ACTIVE_STABILIZATION_NOT_STABLE")

    def test_expected_digests_missing(self):
        document = copy.deepcopy(self.document)
        document["expected_digests"] = {}
        report = _verify(document)
        self.assertEqual(("EVIDENCE_INCOMPLETE", 2), _pair(report))
        self.assertIn("EXPECTED_DIGESTS_MISSING", _codes(report))

    def test_active_transition_differs_from_active_history(self):
        document = copy.deepcopy(self.document)
        document["observations"]["active_transition"].pop()
        self.assertInvalid(document, "ACTIVE_TRANSITION_HISTORY_MISMATCH")

    def test_valid_until_differs_from_the_manifest(self):
        document = copy.deepcopy(self.document)
        for key in ("run", "observations"):
            rows = (document["run"]["active_history"] if key == "run"
                    else document["observations"]["active_transition"])
            for row in rows:
                if row.get("valid_until_utc_ns") is not None:
                    row["valid_until_utc_ns"] += 10 ** 9
        self.assertInvalid(document, "VALID_UNTIL_MANIFEST_MISMATCH")

    def test_complete_state_without_rollback_is_invalid(self):
        document = copy.deepcopy(self.document)
        document["run"]["states"].append("COMPLETE")
        self.assertInvalid(document, "UNKNOWN_STATE")

    def test_attack_stabilization_timeout_is_still_invalid(self):
        """공격 프로필의 `STABILIZATION_TIMEOUT`은 지금처럼 무효다."""
        run, _, _, _, _ = oc._build(omit={"REPLAY_A"})
        manifest = oc._manifest()
        document = owner.build_evidence_document(
            run, run_id="run", expected_digests={
                key: corpus_entry(manifest, key)["sequence_sha256"]
                for key in ("A", "B")})
        run2, _ = _run()
        attack_like = copy.deepcopy(document)
        attack_like["run"]["active_stabilization"].append(
            next(entry for entry in run2.active_stabilization
                 if entry["outcome"] == "STABILIZATION_TIMEOUT"))
        report = verifier.verify_document(attack_like)
        self.assertEqual(2, report["exit_code"])
        self.assertIn("ACTIVE_STABILIZATION_NOT_STABLE", _codes(report))


# ----------------------------------------------------------------- workload 매핑


class DefenseWorkloadMappingTest(unittest.TestCase):
    """4.2 — payload `status`·`repeat_isolation_status`·`result.reason`은 방어 판정이다."""

    def setUp(self):
        self.harness = common.WorkloadRunTbbReplayScenarioTest(
            "test_each_row_reaches_the_owner_with_its_profile")
        self.harness.setUp()
        self.addCleanup(self.harness.doCleanups)
        self.harness._prepare(DEFENSE_PROFILE)

    def _payload(self, run, *, ordinal=None, total=2, previous_result=None):
        import apps.mass_roc_workload_controller as workload
        import apps.tbb_replay_scenario_controller as owner_module
        from apps.standalone import scenario_repeat as rp

        root = self.harness.root
        workload_root = root / ("workload-%s" % ordinal if ordinal else "workload")
        workload_root.mkdir(exist_ok=True)
        if ordinal is not None:
            # parent가 제출 때 만드는 것과 같은 context다 (`run_cmd._trial_submit`).
            context = rp.build_trial_context(
                session_run_id="run-common", workload_id=None,
                scenario_id=DEFENSE_PROFILE.scenario_id, ordinal=ordinal,
                total=total, previous_result=previous_result)
            (workload_root / "repeat-context.json").write_text(
                json.dumps(context), encoding="utf-8")
        events_dir = root / "evidence" / "service_events"
        events_dir.mkdir(parents=True, exist_ok=True)
        captured = {}

        def fake(**kwargs):
            captured.update(kwargs)
            return run

        with mock.patch.object(owner_module, "run_tbb_replay", fake):
            payload = workload.run_tbb_replay_scenario(
                types.SimpleNamespace(_controller=None), str(workload_root),
                "run-common", common._Trace(), events_dir=str(events_dir),
                scenario_id=DEFENSE_PROFILE.scenario_id)
        return payload, captured

    def test_pass_maps_to_pass_with_a_null_reason(self):
        run, _ = _run()
        payload, captured = self._payload(run)
        self.assertIs(DEFENSE_PROFILE, captured["profile"])
        self.assertEqual({"scenario_id": DEFENSE_PROFILE.scenario_id,
                          "status": "PASS", "reason": None},
                         {key: payload["result"][key]
                          for key in ("scenario_id", "status", "reason")})
        self.assertFalse(payload["end_to_end_pass"])
        self.assertEqual("EFFECT_NOT_OBSERVED", payload["reason_code"])
        # coordinator 최상위 status로 올리는 고리다 (`run_tbb_replay_scenario` → `_result_ok`).
        import apps.mass_roc_workload_controller as workload
        self.assertTrue(workload._result_ok(payload))
        self.assertEqual(run.defense_verdict(), payload["defense_verdict"])
        evidence = json.loads(Path(payload["evidence_path"]).read_text("utf-8"))
        self.assertEqual(payload["defense_verdict"], evidence["run"]["defense_verdict"])
        self.assertEqual(0, evidence["run"]["exit_code"])

    def test_non_pass_takes_the_verdict_reason(self):
        for kwargs, reason in (({"roll_back_on_replay": True}, "ROLLBACK_OBSERVED"),
                               ({"b_reception_on_replay": True}, "B_RECEIVED_AT_CHANGED"),
                               ({"workload_status": "FAIL"}, "WORKLOAD_FAILED")):
            with self.subTest(reason=reason):
                run, _ = _run(**kwargs)
                payload, _ = self._payload(run)
                self.assertEqual(("FAIL", reason), (payload["result"]["status"],
                                                    payload["result"]["reason"]))
                import apps.mass_roc_workload_controller as workload
                self.assertFalse(workload._result_ok(payload))

    def test_rollback_does_not_pass_the_trial_isolation(self):
        """공격 의미의 `end_to_end_pass`가 참이어도 방어 trial은 다음으로 넘어가지 않는다."""
        run, _ = _run(roll_back_on_replay=True)
        self.assertTrue(run.end_to_end_pass())
        payload, _ = self._payload(run, ordinal=1)
        self.assertEqual("FAIL", payload["repeat_isolation"]["repeat_isolation_status"])
        self.assertEqual("FAIL", payload["result"]["status"])

    def test_defense_pass_trial_is_followed_by_the_next_submission(self):
        """`DEFENSE_PASS` trial → isolation PASS → `trial_isolation_problems()` 빈 목록 →
        다음 trial 제출 → trial 2는 `RESUME_B`로 시작하고 같은 B가 PASS다."""
        from apps.standalone import run_cmd, scenario_repeat as rp

        run, _ = _run()
        payload, captured = self._payload(run, ordinal=1)
        self.assertFalse(captured["subsequent_trial"])
        self.assertEqual("PASS", payload["repeat_isolation"]["repeat_isolation_status"])
        self.assertEqual("B", payload["repeat_isolation"]["active_tbb"])
        result = {"status": "PASS", "trial_id": "run-common-trial-001",
                  "scenario": {"results": {DEFENSE_PROFILE.scenario_id: payload}},
                  "quiescence": {"pass": True}}
        self.assertEqual([], rp.trial_isolation_problems(result))
        self.assertEqual(rp.STATUS_PASS, rp.result_isolation_status(
            result, DEFENSE_PROFILE.scenario_id, has_next_trial=True))
        out = []
        self.assertIsNone(run_cmd._repeat_gate([result], 2, 2, deadline=None,
                                               clock=lambda: 0.0, out=out.append))
        context = rp.build_trial_context(
            session_run_id="run-common", workload_id="w2",
            scenario_id=DEFENSE_PROFILE.scenario_id, ordinal=2, total=2,
            previous_result=result)
        self.assertEqual(rp.STATUS_PASS, context["previous_isolation_status"])

        second, _ = _run(subsequent=True)
        payload2, captured2 = self._payload(second, ordinal=2, previous_result=result)
        self.assertTrue(captured2["subsequent_trial"])
        self.assertEqual("run-common-trial-002", captured2["trial_namespace"])
        self.assertEqual("PASS", payload2["result"]["status"])
        self.assertEqual("NOT_REQUIRED",
                         payload2["repeat_isolation"]["repeat_isolation_status"])

    def test_a_failed_defense_trial_stops_the_repeat(self):
        from apps.standalone import run_cmd, scenario_repeat as rp

        run, _ = _run(b_reception_on_replay=True)
        payload, _ = self._payload(run, ordinal=1)
        result = {"status": "FAIL",
                  "scenario": {"results": {DEFENSE_PROFILE.scenario_id: payload}},
                  "quiescence": {"pass": True}}
        problems = rp.trial_isolation_problems(result)
        self.assertIn("family isolation=FAIL", problems)
        out = []
        self.assertEqual(rp.STOP_ISOLATION_FAILED, run_cmd._repeat_gate(
            [result], 2, 2, deadline=None, clock=lambda: 0.0, out=out.append))


# ----------------------------------------------------------------- 반복 결선


class DefenseRepeatWiringTest(unittest.TestCase):
    """4.6 — `scenario_repeat.py` 5곳은 공격·방어 ID 집합이고 기능 ID는 넣지 않는다."""

    def setUp(self):
        from apps.standalone import scenario_repeat as rp
        self.rp = rp

    def test_the_repeat_set(self):
        self.assertEqual(("SC-VDE-006-TBB-REPLAY", "SC-VDE-006-TBB-REPLAY-DEFENSE"),
                         self.rp.TBB_REPEAT_SCENARIO_IDS)
        self.assertNotIn(FUNCTIONAL_PROFILE.scenario_id, self.rp.TBB_REPEAT_SCENARIO_IDS)

    def test_family_reset_status(self):
        self.assertEqual((True, None, ""),
                         self.rp.family_reset_status(DEFENSE_PROFILE.scenario_id, 2))
        allowed, reason, _ = self.rp.family_reset_status(
            FUNCTIONAL_PROFILE.scenario_id, 2)
        self.assertEqual((False, self.rp.STOP_RESET_UNAVAILABLE), (allowed, reason))

    def test_result_isolation_status_reads_the_family_payload(self):
        result = {"scenario": {"results": {DEFENSE_PROFILE.scenario_id: {
            "repeat_isolation": {"repeat_isolation_status": "FAIL"}}}},
            "quiescence": {"pass": True}}
        # 일반 scenario처럼 quiescence로 PASS를 만들지 않는다.
        self.assertEqual(self.rp.STATUS_FAIL, self.rp.result_isolation_status(
            result, DEFENSE_PROFILE.scenario_id, has_next_trial=True))

    def test_build_trial_context_requires_the_family_payload(self):
        with self.assertRaises(self.rp.RepeatRefused) as caught:
            self.rp.build_trial_context(
                session_run_id="r", workload_id="w",
                scenario_id=DEFENSE_PROFILE.scenario_id, ordinal=2, total=2,
                previous_result={"quiescence": {"pass": True}})
        self.assertEqual(self.rp.STOP_ISOLATION_FAILED, caught.exception.reason_code)
        with self.assertRaises(self.rp.RepeatRefused):
            self.rp.build_trial_context(
                session_run_id="r", workload_id="w",
                scenario_id=DEFENSE_PROFILE.scenario_id, ordinal=2, total=2,
                previous_result={"scenario": {"results": {
                    DEFENSE_PROFILE.scenario_id: {"repeat_isolation": {
                        "repeat_isolation_status": "FAIL"}}}},
                    "quiescence": {"pass": True}})

    def test_trial_isolation_problems_reads_the_family_payload(self):
        result = {"status": "PASS", "scenario": {"results": {
            DEFENSE_PROFILE.scenario_id: {
                "scenario_id": DEFENSE_PROFILE.scenario_id,
                "repeat_isolation": {"repeat_isolation_status": "FAIL"}}}},
            "quiescence": {"pass": True}}
        self.assertEqual(["family isolation=FAIL"],
                         self.rp.trial_isolation_problems(result))


# ----------------------------------------------------------------- 결과 field


class DefenseScenarioResultTest(unittest.TestCase):
    """4.3 — 방어 field 순서와 값."""

    def _result(self, run):
        import tempfile
        from apps.standalone import scenario_result

        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        owner.write_evidence_document(run, str(root), run_id="run-defense",
                                      expected_digests=ft._expected_digests())
        return scenario_result.build_scenario_result(
            scenario_id=DEFENSE_PROFILE.scenario_id, run_id="run-defense",
            workload_id="w1", run_root=str(root),
            result={"status": "PASS"}, trace_rows=[{}])

    def test_field_order(self):
        from apps.standalone import scenario_result

        self.assertEqual(
            ("replay_transmitted", "replay_received", "tbb_verification_status",
             "verification_error_code", "active_tbb_before", "active_tbb_before_version",
             "active_tbb_after", "active_tbb_after_version", "defense_verdict",
             "rollback_observed", "policy_applied", "verification_to_apply_ms"),
            scenario_result.TBB_DEFENSE_FIELD_ORDER)
        run, _ = _run()
        obj = self._result(run)
        self.assertEqual(list(scenario_result.TBB_DEFENSE_FIELD_ORDER),
                         list(obj["result"]))
        lines = scenario_result.render_scenario_result(obj)
        self.assertEqual(list(scenario_result.TBB_DEFENSE_FIELD_ORDER),
                         [line.split()[0] for line in lines[2:2 + 12]])
        self.assertNotIn("rollback_success", obj["result"])

    def test_values_for_a_pass(self):
        run, endpoints = _run()
        obj = self._result(run)
        a = corpus_entry(endpoints.manifest, "A")
        b = corpus_entry(endpoints.manifest, "B")
        self.assertEqual("COMPLETE", obj["status"], obj["problems"])
        self.assertEqual({
            "replay_transmitted": True, "replay_received": True,
            "tbb_verification_status": "VERIFIED", "verification_error_code": "NONE",
            "active_tbb_before": b["semantic_fingerprint"],
            "active_tbb_before_version": 2,
            "active_tbb_after": b["semantic_fingerprint"],
            "active_tbb_after_version": 2,
            "defense_verdict": "DEFENSE_PASS", "rollback_observed": False,
            "policy_applied": "start_time", "verification_to_apply_ms": None},
            obj["result"])
        self.assertNotEqual(a["semantic_fingerprint"], obj["result"]["active_tbb_after"])

    def test_values_for_fail_and_not_demonstrated(self):
        run, endpoints = _run(roll_back_on_replay=True)
        obj = self._result(run)
        a = corpus_entry(endpoints.manifest, "A")
        self.assertEqual(("DEFENSE_FAIL", True, a["semantic_fingerprint"], 1),
                         (obj["result"]["defense_verdict"],
                          obj["result"]["rollback_observed"],
                          obj["result"]["active_tbb_after"],
                          obj["result"]["active_tbb_after_version"]))
        self.assertIsNone(obj["result"]["verification_to_apply_ms"])
        run, _ = _run(omit={"REPLAY_A"})
        obj = self._result(run)
        self.assertEqual(("DEFENSE_NOT_DEMONSTRATED", None, False, "NOT_OBSERVED"),
                         (obj["result"]["defense_verdict"],
                          obj["result"]["rollback_observed"],
                          obj["result"]["replay_received"],
                          obj["result"]["tbb_verification_status"]))

    def test_b_activation_changed_is_a_fail_without_rollback(self):
        """⑥-b FAIL은 rollback이 아니다 — `rollback_observed = false` (방어 명세 S21)."""
        run, endpoints = _run(reactivate_b_on_replay=True)
        obj = self._result(run)
        b = corpus_entry(endpoints.manifest, "B")
        self.assertEqual(("DEFENSE_FAIL", False, b["semantic_fingerprint"]),
                         (obj["result"]["defense_verdict"],
                          obj["result"]["rollback_observed"],
                          obj["result"]["active_tbb_after"]))
        self.assertEqual("B_ACTIVATION_CHANGED", run.defense_verdict()["reason"])

    def test_before_is_null_without_a_stable_reference(self):
        run, _ = _run(hold_a=True)
        obj = self._result(run)
        self.assertIsNone(obj["result"]["active_tbb_before"])
        self.assertEqual("DEFENSE_NOT_DEMONSTRATED", obj["result"]["defense_verdict"])

    def test_subsequent_trial_takes_before_from_resume_b(self):
        run, endpoints = _run(subsequent=True)
        obj = self._result(run)
        self.assertEqual(corpus_entry(endpoints.manifest, "B")["semantic_fingerprint"],
                         obj["result"]["active_tbb_before"])
        self.assertEqual("DEFENSE_PASS", obj["result"]["defense_verdict"])

    def test_the_attack_and_functional_orders_are_unchanged(self):
        from apps.standalone import scenario_result

        self.assertIn("rollback_success", scenario_result.TBB_FIELD_ORDER)
        self.assertIs(scenario_result.TBB_FIELD_ORDER,
                      scenario_result._tbb_field_order("SC-VDE-006-TBB-REPLAY"))
        self.assertIs(scenario_result.TBB_FUNCTIONAL_FIELD_ORDER,
                      scenario_result._tbb_field_order(FUNCTIONAL_PROFILE.scenario_id))


if __name__ == "__main__":
    unittest.main()
