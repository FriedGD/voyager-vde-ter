"""TBB Start Time 기능 확인 시나리오 국소 시험.

이 파일이 담는 것: FT1 실행 구간, FT2 문턱 결선, FT3 F1~F10 단독 위반, FT4 8.1 일치성 계약과
런타임 전용 사례·verifier 전용 무효 반례, FT5 이력 행 field, FT6 결과 field, FT8 F8 경계,
FT10 workload payload 매핑. FT7·FT9(`--repeat`)는 공통 T9·T10
(`tests/test_tbb_scenario_common_cli.py`)이 같은 결선을 이미 시험한다.

새 harness를 만들지 않는다. owner double은 `test_tbb_replay_owner_contract`, workload 경계는
`test_tbb_scenario_common`의 것을 쓴다. double은 production launcher처럼 snapshot에 관측 UTC와
적용 field를 싣고, TX 계획·terminal을 verifier가 받아들이는 production 모양으로 낸다.
"""

from __future__ import annotations

import copy
import json
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

from vdeter.b210_system.control_plane import scenario_tbb
from vdeter.b210_system.control_plane.scenario_tbb import ScenarioTbbClient
from vdeter.b210_system.scenarios.tbb_replay_profile import (
    FUNCTIONAL_PROFILE,
    corpus_entry,
)

from tests.contract import test_tbb_replay_owner_contract as oc
from tests.contract import test_tbb_scenario_common as common

owner = oc.owner
verifier = common.verifier

_FRAGMENTS = ("20", "21-1", "21-2", "22")
_BASE_UTC_NS = 1_790_000_000_000_000_000


class _FunctionalEndpoints(oc.FakeEndpoints):
    """production launcher 모양의 snapshot·TX를 내는 double.

    snapshot: `observed_at_utc_ns`(endpoint UTC), active corpus의 `valid_until_utc_ns`,
    B 수락 뒤 `candidate_count = 2`. `activated_at_utc_ns`는 기존 double대로
    `received_at + 1`이다.
    """

    def __init__(self, manifest, events, clock, **kwargs):
        super().__init__(manifest, events, clock, **kwargs)
        self.policy = "start_time"
        #: B가 수락된 뒤의 snapshot 정책. `None`이면 `policy`.
        self.policy_after_b = None
        self.utc = True
        self.candidate_count_after_b = 2
        #: 둘째 이후 B snapshot의 `observed_at_utc_ns`를 activated 기준으로 고정한다.
        self.observed_offset_after_b = None
        #: B를 수락해도 active를 A로 둔다 (BASELINE_B 안정화 시간 초과).
        self.hold_active_a = False
        self._b_admitted = False

    def send(self, endpoint_id, command_name, body):
        response = super().send(endpoint_id, command_name, body)
        if command_name != scenario_tbb.ACTIVE_SNAPSHOT:
            return response
        active_id = ("B" if response["active_fingerprint"]
                     == corpus_entry(self.manifest, "B")["semantic_fingerprint"]
                     else "A")
        entry = corpus_entry(self.manifest, active_id)
        response["selection_policy"] = (self.policy_after_b
                                        if self._b_admitted and self.policy_after_b
                                        else self.policy)
        response["valid_until_utc_ns"] = entry["valid_until_utc_seconds"] * 10 ** 9
        response["candidate_count"] = (self.candidate_count_after_b
                                       if self._b_admitted else 1)
        if self.utc:
            observed = _BASE_UTC_NS + int(self.clock.now * 1e9)
            if self._b_admitted and self.observed_offset_after_b is not None:
                observed = (response["activated_at_utc_ns"]
                            + self.observed_offset_after_b)
            response["observed_at_utc_ns"] = observed
        return response

    def _tx_sequence(self, endpoint_id, body, phase):
        before = (self.active_fingerprint, self.active_version, self.received_at)
        pending_before = len(self.events.pending)
        response = super()._tx_sequence(endpoint_id, body, phase)
        if "tx_request_id" not in response:
            return response
        base = response["base_frame"]
        response["fragment_plan"] = [
            {"fragment_index": name, "message_type": 20 + index,
             "frame": base + index, "slot": 3, "tdma_channel": 1,
             "physical_channel": "WIDEBAND_UPPER",
             "packet_id": "%s-%d" % (response["tx_request_id"], index),
             "packet_sha256": str(index) * 64,
             "wire_source_station_id": 222_222_222,
             "physical_source_endpoint": endpoint_id,
             "physical_destination_endpoint": "MASS-A"}
            for index, name in enumerate(_FRAGMENTS)]
        for record in self.events.pending[pending_before:]:
            if record.get("event") == scenario_tbb.SEQUENCE_TERMINAL_EVENT:
                count = len(record["fragment_terminals"])
                record["fragment_terminals"] = [
                    {"index": index, "status": "OK", "fragment_index": name,
                     "state": "TERMINAL", "terminal_status": "PHY_TX_COMPLETED",
                     "observed_at_monotonic_ns": int(self.clock.now * 1e9) + index,
                     "device_hardware_tx_timestamp_ns": None,
                     "timestamp_source": "NOT_OBSERVED"}
                    for index, name in enumerate(_FRAGMENTS[:count])]
            if record.get("event") == scenario_tbb.ADMISSION_TERMINAL_EVENT:
                # 실물 admission은 TX 뒤에 관측된다. 창 watermark와 같은 ns이면 verifier가
                # 기존 경계 규칙(`<=` 거부)으로 창 이전 event로 본다.
                record["observed_at_monotonic_ns"] += 1
            if record.get("event") == scenario_tbb.ADMISSION_TERMINAL_EVENT \
                    and record["admission_outcome"] == "ACCEPTED" \
                    and body["corpus_id"] == "B":
                self._b_admitted = True
                if self.hold_active_a:
                    self.active_fingerprint, self.active_version, _ = before
        return response


def _run(*, initial="A", refuse=False, partial=False, omit_terminal=False,
         omit_admission=False, reject_admission=False, observer_declared=True,
         sleep_hook=None, workload=None, **endpoint_overrides):
    manifest = oc._manifest()
    clock, events = oc.FakeClock(), oc.Events()
    start = corpus_entry(manifest, initial) if initial in ("A", "B") else None
    endpoints = _FunctionalEndpoints(
        manifest, events, clock,
        active_fingerprint=(start["semantic_fingerprint"] if start else "e" * 64),
        active_version=(start["bulletin_board_version"] if start else 9))
    for name, value in endpoint_overrides.items():
        setattr(endpoints, name, value)
    phase = {"BASELINE_B"}
    endpoints.refuse_tx = phase if refuse else set()
    endpoints.partial_phases = phase if partial else set()
    endpoints.omit_terminal = phase if omit_terminal else set()
    endpoints.omit_admission = phase if omit_admission else set()
    endpoints.reject_admission = phase if reject_admission else set()
    if sleep_hook is not None:
        original = clock.sleep
        clock.sleep = lambda seconds: sleep_hook(seconds, original, events)
    client = ScenarioTbbClient(oc.SESSION, endpoints.send,
                               monotonic_ns=lambda: int(clock.now * 1e9),
                               expected_selection_policy="start_time")
    workload = workload or oc.RecordingWorkload()
    run = owner.run_tbb_replay(
        client=client, workload=workload, manifest=manifest, events=events,
        monotonic=clock.monotonic, sleep=clock.sleep,
        broadcaster_observer_declared=observer_declared,
        profile=FUNCTIONAL_PROFILE)
    return run, endpoints, workload


def _expected_digests():
    manifest = oc._manifest()
    return {key: corpus_entry(manifest, key)["sequence_sha256"] for key in ("A", "B")}


def _entries():
    return common._entries("start_time")


def _document(run):
    return owner.build_evidence_document(run, run_id="run-functional",
                                         expected_digests=_expected_digests())


def _verify(document, entries=None):
    return verifier.verify_document(
        document, expected_corpus=_expected_digests(),
        expected_corpus_entries=_entries() if entries is None else entries)


def _runtime_pair(run):
    verdict = run.functional_verdict()
    return verdict["verdict"], verdict["exit_code"]


def _verifier_pair(report):
    return report["verdict"], report["exit_code"]


def _pair_rows(run):
    return [row for row in run.active_history if row.get("label") == "BASELINE_B"][-2:]


def _codes(report):
    return ([item["code"] for item in report["invalid"]]
            + [item["code"] for item in report["missing"]])


_PASS = ("FUNCTIONAL_PASS", 0)
_FAIL = ("FUNCTIONAL_FAIL", 1)
_NOT_DEMONSTRATED = ("FUNCTIONAL_NOT_DEMONSTRATED", 3)
_INVALID = ("EVIDENCE_INVALID", 2)


# ----------------------------------------------------------------- FT1·FT2


class FunctionalSpanTest(unittest.TestCase):
    """FT1 — 상태 표 5.1 순서, workload·MASS-B·recovery 호출 0회."""

    def test_the_run_follows_the_state_table_and_touches_nothing_else(self):
        run, endpoints, workload = _run()
        self.assertEqual(["RF_READY", "AUTO_A_ACTIVE", "AUTO_BROADCAST_STOPPED",
                          "QUIESCENT", "B_TX", "B_VERIFIED_RECEIVED", "B_ACTIVE",
                          "CLEANUP", "COMPLETE"], run.states)
        self.assertEqual([], workload.calls)
        self.assertIsNone(run.workload_result)
        self.assertNotIn("MASS-B", [item["endpoint_id"] for item in endpoints.requests])
        self.assertEqual(["BASELINE_B"], [item["phase"] for item in run.transmissions])
        self.assertIsNone(run.recovery_safety)


class ThresholdWiringTest(unittest.TestCase):
    """FT2 — `B_TX` 수락이 문턱이고 판정이 그 값을 쓴다."""

    def test_accepted_b_tx_enters_the_threshold_and_the_verdict_sees_it(self):
        run, _, _ = _run()
        self.assertTrue(run.threshold_entered)
        self.assertEqual(_PASS, _runtime_pair(run))
        self.assertEqual(0, run.exit_code())
        self.assertEqual(0, run.to_dict()["exit_code"])

    def test_a_threshold_after_b_tx_never_falls_back_to_three(self):
        run, _, _ = _run(omit_admission=True)
        self.assertTrue(run.threshold_entered)
        self.assertEqual(1, run.exit_code())

    def test_a_refused_b_tx_stays_before_the_threshold(self):
        run, _, _ = _run(refuse=True)
        self.assertFalse(run.threshold_entered)
        self.assertEqual(3, run.exit_code())
        self.assertEqual(run.reason_code, run.functional_verdict()["reason"])


# ----------------------------------------------------------------- FT3


class SingleConditionTest(unittest.TestCase):
    """FT3 — F1~F10 단독 위반. run reason이 없으면 처음 실패한 조건의 code다."""

    def _check(self, mutate, code, *, verifier_pair=_FAIL):
        run, _, _ = _run()
        self.assertEqual(_PASS, _runtime_pair(run))
        mutate(run)
        verdict = run.functional_verdict()
        self.assertEqual(("FUNCTIONAL_FAIL", code, 1),
                         (verdict["verdict"], verdict["reason"], verdict["exit_code"]))
        report = _verify(_document(run))
        self.assertEqual(verifier_pair, _verifier_pair(report), _codes(report))
        if verifier_pair == _FAIL:
            self.assertEqual(code, report["reason_code"])
        return report

    def test_f1_state_sequence(self):
        self._check(lambda run: run.states.remove("COMPLETE"),
                    "STATE_SEQUENCE_INCOMPLETE")

    def test_f2_extra_replay_transmission(self):
        def mutate(run):
            extra = dict(run.transmissions[0], phase="REPLAY_A",
                         endpoint_id="MASS-B", corpus_id="A")
            run.transmissions.append(extra)
        # verifier에서는 기능 목록 밖 phase 송신 기록이 무효다 (8.1 verifier 전용 반례).
        report = self._check(mutate, "UNEXPECTED_TRANSMISSION", verifier_pair=_INVALID)
        self.assertIn("PHASE_NOT_ALLOWED", _codes(report))

    def test_f2_workload_result_present(self):
        def mutate(run):
            run.workload_result = {"result": {"status": "PASS"}}
        self._check(mutate, "UNEXPECTED_TRANSMISSION")

    def test_f2_digest_other_than_manifest_b(self):
        def mutate(run):
            run.transmissions[0]["sequence_sha256"] = "0" * 64
        # 문서 기대값과 다른 digest는 verifier에서 무효다 (기존 digest 검사).
        self._check(mutate, "UNEXPECTED_TRANSMISSION", verifier_pair=_INVALID)

    def test_f3_admission_fingerprint(self):
        def mutate(run):
            run.receptions[0]["board_fingerprint"] = "0" * 64
        self._check(mutate, "B_ADMISSION_MISMATCH")

    def test_f3_admission_version(self):
        def mutate(run):
            run.receptions[0]["bulletin_board_version"] = 1
        self._check(mutate, "B_ADMISSION_MISMATCH")

    def test_f4_pair_fingerprint(self):
        def mutate(run):
            _pair_rows(run)[0]["active_fingerprint"] = "0" * 64
        self._check(mutate, "B_NOT_SELECTED")

    def test_f4_without_a_stable_record(self):
        def mutate(run):
            run.active_stabilization[:] = [
                item for item in run.active_stabilization
                if item["label"] != "BASELINE_B"]
        # B_ACTIVE 상태가 STABLE 기록 없이 있으면 verifier에서는 무효다.
        report = self._check(mutate, "B_NOT_SELECTED", verifier_pair=_INVALID)
        self.assertIn("ACTIVE_STATE_WITHOUT_STABILIZATION", _codes(report))

    def test_f5_missing_field(self):
        def mutate(run):
            del _pair_rows(run)[0]["selection_policy"]
        self._check(mutate, "ACTIVATION_NOT_OBSERVED")

    def test_f6_selection_policy(self):
        def mutate(run):
            _pair_rows(run)[1]["selection_policy"] = "received_at"
        self._check(mutate, "SELECTION_POLICY_MISMATCH")

    def test_f7_candidate_count(self):
        def mutate(run):
            _pair_rows(run)[0]["candidate_count"] = 1
        self._check(mutate, "CANDIDATE_SET_UNEXPECTED")

    def test_f8_valid_until_other_than_manifest_b(self):
        def mutate(run):
            _pair_rows(run)[1]["valid_until_utc_ns"] += 10 ** 9
        self._check(mutate, "ACTIVATION_NOT_OBSERVED")

    def test_f9_activation_before_reception(self):
        def mutate(run):
            second = _pair_rows(run)[1]
            run.receptions[0]["received_at_utc_ns"] = second["activated_at_utc_ns"] + 1
        self._check(mutate, "ACTIVATION_BOUNDARY_INVALID")

    def test_f10_quiescence(self):
        def mutate(run):
            run.quiescence["broadcaster_tx_observer_declared"] = False
        # 관측 결선 미선언은 verifier에서 무효다 (`_check_observer_declared` 그대로).
        self._check(mutate, "QUIESCENCE_NOT_PROVEN", verifier_pair=_INVALID)

    def test_run_reason_takes_precedence(self):
        run, _, _ = _run()
        _pair_rows(run)[0]["candidate_count"] = 1
        run.fail("B_NOT_ACTIVE")
        verdict = run.functional_verdict()
        self.assertEqual(("FUNCTIONAL_FAIL", "B_NOT_ACTIVE"),
                         (verdict["verdict"], verdict["reason"]))

    def test_pass_has_no_reason(self):
        run, _, _ = _run()
        self.assertEqual({"verdict": "FUNCTIONAL_PASS", "reason": None, "exit_code": 0},
                         run.functional_verdict())


# ----------------------------------------------------------------- FT4 (8.1)


class ConsistencyContractTest(unittest.TestCase):
    """FT4 — 8.1 계약 사례: 런타임과 verifier의 (판정, 종료 code)가 같다."""

    _CASES = (
        ("정상", {}, _PASS, None),
        ("B 송신 수락 거부", {"refuse": True}, _NOT_DEMONSTRATED, "TX_SEQUENCE_REFUSED"),
        ("B admission 없음", {"omit_admission": True}, _FAIL,
         "VERIFIED_RECEPTION_MISSING"),
        ("B admission 거부", {"reject_admission": True}, _FAIL,
         "ADMISSION_NOT_VERIFIED"),
        ("BASELINE_B 시간 초과", {"hold_active_a": True}, _FAIL, "B_NOT_ACTIVE"),
        ("candidate_count = 1", {"candidate_count_after_b": 1}, _FAIL,
         "CANDIDATE_SET_UNEXPECTED"),
        ("observed_at_utc_ns 없음", {"utc": False}, _FAIL, "ACTIVATION_NOT_OBSERVED"),
        ("observed < activated", {"observed_offset_after_b": -1}, _FAIL,
         "ACTIVATION_NOT_OBSERVED"),
        ("6단계 snapshot received_at", {"policy_after_b": "received_at"}, _FAIL,
         "SELECTION_POLICY_INVALID"),
    )

    def test_runtime_and_verifier_agree(self):
        for name, kwargs, expected, reason in self._CASES:
            with self.subTest(case=name):
                run, _, _ = _run(**kwargs)
                self.assertEqual(expected, _runtime_pair(run))
                self.assertEqual(reason, run.functional_verdict()["reason"])
                document = _document(run)
                self.assertEqual(expected[1], document["run"]["exit_code"])
                report = _verify(document)
                self.assertEqual(expected, _verifier_pair(report),
                                 (report["invalid"], report["missing"]))
                self.assertEqual(reason, report["reason_code"])
                self.assertNotIn("RECORDED_FUNCTIONAL_VERDICT_DIFFERS",
                                 [item["code"] for item in report["notes"]])
                self.assertNotIn("RECORDED_EXIT_CODE_DIFFERS",
                                 [item["code"] for item in report["notes"]])

    def test_baseline_b_timeout_record_with_another_expectation_is_invalid(self):
        run, _, _ = _run(hold_active_a=True)
        record = next(item for item in run.active_stabilization
                      if item["label"] == "BASELINE_B")
        self.assertEqual("STABILIZATION_TIMEOUT", record["outcome"])
        record["expected_fingerprint"] = "0" * 64
        report = _verify(_document(run))
        self.assertEqual(_INVALID, _verifier_pair(report))
        self.assertIn("ACTIVE_STABILIZATION_NOT_STABLE", _codes(report))

    def test_a_tampered_recorded_verdict_is_noted_not_trusted(self):
        run, _, _ = _run(candidate_count_after_b=1)
        document = _document(run)
        document["run"]["functional_verdict"] = {"verdict": "FUNCTIONAL_PASS",
                                                 "reason": None, "exit_code": 0}
        document["run"]["exit_code"] = 0
        document["run"]["end_to_end_pass"] = True
        report = _verify(document)
        self.assertEqual(_FAIL, _verifier_pair(report))
        notes = [item["code"] for item in report["notes"]]
        self.assertIn("RECORDED_FUNCTIONAL_VERDICT_DIFFERS", notes)
        self.assertIn("RECORDED_EXIT_CODE_DIFFERS", notes)


def _quiescence_violation(seconds, original, events):
    original(seconds)
    if seconds == scenario_tbb.QUIESCENCE_SECONDS:
        events.push({"event": scenario_tbb.SEQUENCE_TERMINAL_EVENT,
                     "tx_request_id": "stray-in-window"})


class RuntimeOnlyCaseTest(unittest.TestCase):
    """FT4 — verifier가 무효(2)로 보는 사례. 런타임 판정만 계약하고 verifier는 무효다."""

    _CASES = (
        ("AUTO_A 시간 초과", {"initial": None}, _NOT_DEMONSTRATED, "AUTO_A_NOT_ACTIVE"),
        ("무송신 위반", {"sleep_hook": _quiescence_violation}, _NOT_DEMONSTRATED,
         "QUIESCENCE_VIOLATED"),
        ("2단계 SELECTION_POLICY_INVALID", {"policy": "received_at"},
         _NOT_DEMONSTRATED, "SELECTION_POLICY_INVALID"),
        # 사용자 결정(A): 부분 송신·TX terminal 시간 초과는 공통 명세 9장의
        # `_check_phy_terminal` 재사용 규칙대로 verifier 무효다 — 명세 8.1에서 이동.
        ("B 부분 송신", {"partial": True}, _FAIL, "PARTIAL_TX_FAILED"),
        ("B TX terminal 시간 초과", {"omit_terminal": True}, _FAIL,
         "TX_TERMINAL_TIMEOUT"),
    )

    def test_runtime_verdicts_and_verifier_invalidity(self):
        for name, kwargs, expected, reason in self._CASES:
            with self.subTest(case=name):
                run, _, _ = _run(**kwargs)
                self.assertEqual(expected, _runtime_pair(run))
                self.assertEqual(reason, run.reason_code)
                self.assertEqual(reason, run.functional_verdict()["reason"])
                report = _verify(_document(run))
                self.assertEqual(_INVALID, _verifier_pair(report), _codes(report))


class VerifierOnlyInvalidTest(unittest.TestCase):
    """FT4 — verifier 전용 무효 반례. 정상 evidence 한 곳만 바꾼다."""

    def setUp(self):
        run, _, _ = _run()
        self.document = _document(run)
        self.assertEqual(_PASS, _verifier_pair(_verify(self.document)))

    def _assert_invalid(self, document, code, entries=None):
        report = _verify(document, entries)
        self.assertEqual(_INVALID, _verifier_pair(report))
        self.assertIn(code, _codes(report))

    def test_manifest_missing(self):
        report = verifier.verify_document(self.document, expected_corpus=None,
                                          expected_corpus_entries=None)
        self.assertEqual(_INVALID, _verifier_pair(report))
        self.assertIn("CORPUS_MANIFEST_REQUIRED", _codes(report))

    def test_manifest_without_corpus_b(self):
        entries = _entries()
        entries["corpora"].pop("B")
        self._assert_invalid(self.document, "CORPUS_MANIFEST_REQUIRED", entries)

    def test_manifest_policy_mismatch(self):
        self._assert_invalid(self.document, "CORPUS_MANIFEST_POLICY_MISMATCH",
                             common._entries("received_at"))

    def test_document_and_run_ids(self):
        for where in ("document", "run"):
            with self.subTest(where=where):
                document = copy.deepcopy(self.document)
                target = document if where == "document" else document["run"]
                target["profile_id"] = "tbb-replay-start-time"
                self._assert_invalid(document, "PROFILE_BINDING_MISMATCH")

    def test_state_outside_the_functional_list(self):
        document = copy.deepcopy(self.document)
        states = document["run"]["states"]
        states.insert(states.index("CLEANUP"), "WORKLOAD_COMPLETED")
        self._assert_invalid(document, "UNKNOWN_STATE")

    def test_replay_a_transmission_record(self):
        document = copy.deepcopy(self.document)
        observations = document["observations"]
        for name in ("tx_acceptance", "wire_digest", "phy_terminal"):
            extra = copy.deepcopy(observations[name][0])
            extra["phase"] = "REPLAY_A"
            observations[name].append(extra)
        self._assert_invalid(document, "PHASE_NOT_ALLOWED")

    def test_quiescence_missing_or_violated(self):
        document = copy.deepcopy(self.document)
        document["run"]["quiescence_observation"] = None
        self._assert_invalid(document, "QUIESCENCE_OBSERVATION_MISSING")
        document = copy.deepcopy(self.document)
        document["run"]["quiescence_observation"]["violating_events_in_window"] = [
            {"event": scenario_tbb.SEQUENCE_TERMINAL_EVENT}]
        self._assert_invalid(document, "QUIESCENCE_VIOLATION_RECORDED")


# ----------------------------------------------------------------- FT5·FT8


class ActivationRowTest(unittest.TestCase):
    """FT5 — STABLE 쌍 행이 snapshot의 적용 field를 그대로 싣는다."""

    def test_the_stable_pair_carries_the_snapshot_fields(self):
        run, _, _ = _run()
        manifest = oc._manifest()
        b = corpus_entry(manifest, "B")
        pair = _pair_rows(run)
        self.assertEqual(2, len(pair))
        for row in pair:
            self.assertEqual("start_time", row["selection_policy"])
            self.assertEqual(2, row["candidate_count"])
            self.assertEqual(b["valid_until_utc_seconds"] * 10 ** 9,
                             row["valid_until_utc_ns"])
            self.assertIsInstance(row["observed_at_utc_ns"], int)

    def test_without_utc_the_rows_stay_as_before(self):
        run, _, _ = _run(utc=False)
        for row in _pair_rows(run):
            self.assertNotIn("observed_at_utc_ns", row)
            self.assertNotIn("selection_policy", row)


class ActivationBoundaryTest(unittest.TestCase):
    """FT8 — F8 경계: 같은 ns는 PASS, 1 ns 이른 값은 FAIL, `valid_until`과 같으면 FAIL."""

    def _both(self, adjust):
        run, _, _ = _run()
        adjust(_pair_rows(run)[1])
        return _runtime_pair(run), _verifier_pair(_verify(_document(run)))

    def test_observed_equal_to_activated_passes(self):
        def adjust(row):
            row["observed_at_utc_ns"] = row["activated_at_utc_ns"]
        self.assertEqual((_PASS, _PASS), self._both(adjust))

    def test_observed_one_ns_before_activated_fails(self):
        def adjust(row):
            row["observed_at_utc_ns"] = row["activated_at_utc_ns"] - 1
        self.assertEqual((_FAIL, _FAIL), self._both(adjust))

    def test_observed_equal_to_valid_until_fails(self):
        def adjust(row):
            row["observed_at_utc_ns"] = row["valid_until_utc_ns"]
        self.assertEqual((_FAIL, _FAIL), self._both(adjust))

    def test_observed_one_ns_before_valid_until_passes(self):
        def adjust(row):
            row["observed_at_utc_ns"] = row["valid_until_utc_ns"] - 1
        self.assertEqual((_PASS, _PASS), self._both(adjust))


# ----------------------------------------------------------------- FT6


class ScenarioResultTest(unittest.TestCase):
    """FT6 — `scenario_result` 기능 field 순서와 값."""

    def _result(self, run, status):
        from apps.standalone import scenario_result

        with tempfile.TemporaryDirectory() as temp:
            owner.write_evidence_document(run, temp, run_id="run-functional",
                                          expected_digests=_expected_digests())
            obj = scenario_result.build_scenario_result(
                scenario_id=FUNCTIONAL_PROFILE.scenario_id, run_id="run-functional",
                workload_id="w1", run_root=temp, result={"status": status},
                trace_rows=[{"event": "noop"}])
        return scenario_result, obj

    def test_field_order_and_values(self):
        run, _, _ = _run()
        module, obj = self._result(run, "PASS")
        manifest = oc._manifest()
        a, b = corpus_entry(manifest, "A"), corpus_entry(manifest, "B")
        self.assertEqual(module.FAMILY_TBB, obj["scenario_family"])
        self.assertEqual(list(module.TBB_FUNCTIONAL_FIELD_ORDER), list(obj["result"]))
        after = _pair_rows(run)[1]
        self.assertEqual({
            "tbb_transmitted": True,
            "tbb_received": True,
            "tbb_verification_status": "VERIFIED",
            "verification_error_code": "NONE",
            "active_tbb_before": a["semantic_fingerprint"],
            "active_tbb_before_version": 1,
            "active_tbb_after": b["semantic_fingerprint"],
            "active_tbb_after_version": 2,
            "selection_policy": "start_time",
            "activated_at_utc_ns": after["activated_at_utc_ns"],
            "functional_verdict": "FUNCTIONAL_PASS",
        }, obj["result"])
        self.assertEqual("COMPLETE", obj["status"], obj["problems"])
        lines = module.render_scenario_result(obj)
        rendered = [line.split()[0] for line in lines[2:]]
        self.assertEqual(list(module.TBB_FUNCTIONAL_FIELD_ORDER), rendered)

    def test_a_failed_run_keeps_the_existing_vocabulary(self):
        run, _, _ = _run(omit_admission=True)
        _, obj = self._result(run, "FAIL")
        self.assertEqual(True, obj["result"]["tbb_transmitted"])
        self.assertEqual(False, obj["result"]["tbb_received"])
        self.assertEqual("NOT_OBSERVED", obj["result"]["tbb_verification_status"])
        self.assertEqual("FUNCTIONAL_FAIL", obj["result"]["functional_verdict"])

    def test_the_attack_id_keeps_its_fields(self):
        from apps.standalone import scenario_result

        lines = scenario_result.render_scenario_result({
            "artifact_type": scenario_result.ARTIFACT_TYPE,
            "scenario_family": scenario_result.FAMILY_TBB,
            "scenario_id": scenario_result.TBB_SCENARIO_ID, "result": {}})
        self.assertEqual(list(scenario_result.TBB_FIELD_ORDER),
                         [line.split()[0] for line in lines[2:]])


# ----------------------------------------------------------------- FT10


class WorkloadPayloadMappingTest(unittest.TestCase):
    """FT10 — workload payload `result`는 기능 판정에서 나온다."""

    def setUp(self):
        self.harness = common.WorkloadRunTbbReplayScenarioTest(
            "test_each_row_reaches_the_owner_with_its_profile")
        self.harness.setUp()
        self.addCleanup(self.harness.doCleanups)
        self.harness._prepare(FUNCTIONAL_PROFILE)

    def _payload(self, run):
        import apps.mass_roc_workload_controller as workload
        import apps.tbb_replay_scenario_controller as owner_module

        root = self.harness.root
        workload_root = root / "workload"
        workload_root.mkdir(exist_ok=True)
        events_dir = root / "evidence" / "service_events"
        events_dir.mkdir(parents=True, exist_ok=True)
        trace = common._Trace()
        with mock.patch.object(owner_module, "run_tbb_replay",
                               lambda **kwargs: run):
            payload = workload.run_tbb_replay_scenario(
                types.SimpleNamespace(_controller=None), str(workload_root),
                "run-common", trace, events_dir=str(events_dir),
                scenario_id=FUNCTIONAL_PROFILE.scenario_id)
        evidence = json.loads(Path(payload["evidence_path"]).read_text("utf-8"))
        return payload, evidence, trace

    def test_a_passing_run_maps_to_pass(self):
        run, _, _ = _run()
        payload, evidence, trace = self._payload(run)
        self.assertEqual({"scenario_id": FUNCTIONAL_PROFILE.scenario_id,
                          "status": "PASS", "reason": None},
                         {key: payload["result"][key]
                          for key in ("scenario_id", "status", "reason")})
        self.assertFalse(payload["end_to_end_pass"])
        self.assertEqual(evidence["run"]["functional_verdict"],
                         payload["functional_verdict"])
        self.assertEqual(0, evidence["run"]["exit_code"])
        end = [item for item in trace.events if item["event"] == "tbb_replay_owner_end"]
        self.assertEqual(("PASS", None, 0),
                         (end[0]["status"], end[0]["reason"], end[0]["exit_code"]))

    def test_mixed_transmissions_map_to_fail_with_the_verdict_reason(self):
        for name in ("replay", "workload"):
            with self.subTest(mixed=name):
                run, _, _ = _run()
                if name == "replay":
                    run.transmissions.append(dict(run.transmissions[0],
                                                  phase="REPLAY_A",
                                                  endpoint_id="MASS-B",
                                                  corpus_id="A"))
                else:
                    run.workload_result = {"result": {"status": "PASS"}}
                payload, evidence, _ = self._payload(run)
                self.assertEqual("FUNCTIONAL_FAIL",
                                 payload["functional_verdict"]["verdict"])
                self.assertEqual(("FAIL", "UNEXPECTED_TRANSMISSION"),
                                 (payload["result"]["status"],
                                  payload["result"]["reason"]))
                self.assertEqual(1, evidence["run"]["exit_code"])

    def test_a_run_reason_is_the_payload_reason(self):
        run, _, _ = _run(omit_admission=True)
        payload, _, _ = self._payload(run)
        self.assertEqual(("FAIL", "VERIFIED_RECEPTION_MISSING"),
                         (payload["result"]["status"], payload["result"]["reason"]))


if __name__ == "__main__":
    unittest.main()
