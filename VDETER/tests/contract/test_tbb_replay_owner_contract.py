"""단일 orchestration owner의 Phase 3 RF-off 계약시험 (`P3-03`~`P3-13`).

동결 명세 `three-scenario-rf-delivery-spec.md` `IMPLEMENTATION-FROZEN v1.1.1`
(SHA-256 `dfbf96952bd0b9eb7cf9bbe6b81ad5cad56bd1071a4a57862b562965ea6872b7`) §10.3.

v1.1.2에서 TX terminal과 RX admission terminal이 분리됐다. double도 두 event를
따로 방출한다 — 송신 endpoint terminal에 admission을 싣지 않는다.

시험 double은 endpoint transport 경계만 대신한다. 응답은 production과 같은
`scenario_tbb` 계약 field로 만들고, 판정 술어는 owner가 기록한 상태·evidence만 본다.
`P3-01`·`P3-02`는 `tests/test_tbb_replay_scenario_controller.py`가 담당한다.
"""

from __future__ import annotations

import json
import unittest
from pathlib import Path

from vdeter.b210_system.control_plane import scenario_tbb
from vdeter.b210_system.control_plane.scenario_tbb import (
    ScenarioTbbClient,
    ScenarioTbbError,
)
from vdeter.b210_system.scenarios.tbb_replay_profile import corpus_entry

import importlib.util
import sys

_VDETER_ROOT = Path(__file__).resolve().parents[2]
_REPO = _VDETER_ROOT.parent
_MANIFEST = (_VDETER_ROOT / "configs" / "b210_system" / "scenarios"
             / "tbb-replay-received-at" / "corpus" / "manifest.json")
_OWNER_PATH = _REPO / "apps" / "tbb_replay_scenario_controller.py"


def _load_owner():
    """owner를 경로로 불러온다 — `apps/`는 package가 아니다."""
    spec = importlib.util.spec_from_file_location(
        "tbb_replay_scenario_controller_under_test", _OWNER_PATH)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


owner = _load_owner()

SESSION = {
    "run_id": "run-p3",
    "endpoint_instance_id": "ep-1",
    "session_generation": 1,
    "resolved_config_sha256": "a" * 64,
    "resolved_config_set_sha256": "b" * 64,
    "corpus_manifest_sha256": "c" * 64,
}


def _manifest() -> dict:
    return json.loads(_MANIFEST.read_text(encoding="utf-8"))


class FakeClock:
    """주입 가능한 monotonic. `sleep`은 시간만 전진시킨다."""

    def __init__(self) -> None:
        self.now = 1000.0
        self.slept: list[float] = []

    def monotonic(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.slept.append(float(seconds))
        self.now += float(seconds)


class Events:
    """terminal event port. `drain()`이 지난 호출 이후의 event를 돌려준다."""

    def __init__(self) -> None:
        self.pending: list[dict] = []
        self.drains = 0

    def push(self, record: dict) -> None:
        self.pending.append(record)

    def drain(self) -> list:
        self.drains += 1
        out, self.pending = self.pending, []
        return out


class FakeEndpoints:
    """세 command에 production 계약 모양으로 응답한다."""

    def __init__(self, manifest: dict, events: Events, clock: FakeClock,
                 *, active_fingerprint: str, active_version: int) -> None:
        self.manifest = manifest
        self.events = events
        self.clock = clock
        self.active_fingerprint = active_fingerprint
        #: production은 MAC repository commit 수와 bridge generation을 낸다. double도
        #: 단조 증가하는 값을 내어 stale snapshot 거부 경로를 실제로 통과한다.
        self._snapshot_generation = 0
        self.clock_generation = 3
        self.active_version = active_version
        self.received_at = 1_000_000
        #: production `tbb_broadcast_report()`의 fragment counter. 정지 시점 값이
        #: quiescence 창의 경계 기준이 된다.
        self.fragments_transmitted = 4
        #: 정지 응답을 낸 시점의 counter. 반례가 창 경계를 넘는 event를 만들 때 쓴다.
        self.stopped_counter = None
        self.requests: list[dict] = []
        #: 이 phase의 TX를 partial 로 만든다.
        self.partial_phases: set[str] = set()
        #: 이 phase의 admission outcome을 REJECTED로 만든다.
        self.reject_admission: set[str] = set()
        #: 이 phase에서 admission terminal을 아예 방출하지 않는다.
        self.omit_admission: set[str] = set()
        #: 이 phase의 admission digest를 어긋나게 만든다.
        self.wrong_digest: set[str] = set()
        #: 이 phase의 TX_SEQUENCE를 production처럼 REFUSED로 돌려준다.
        self.refuse_tx: set[str] = set()
        #: 이 phase의 TX terminal event를 아예 방출하지 않는다 (terminal timeout).
        self.omit_terminal: set[str] = set()
        #: quiescence 창에 섞어 넣을 무관한 event.
        self.noise_events: list[dict] = []
        self._tx = 0

    def _common(self, endpoint_id: str, phase: str) -> dict:
        return {
            "schema": "VDETER_SCENARIO_TBB_RESPONSE_V1",
            "scenario_id": scenario_tbb.SCENARIO_ID,
            "profile_id": scenario_tbb.PROFILE_ID,
            "run_id": SESSION["run_id"],
            "endpoint_instance_id": SESSION["endpoint_instance_id"],
            "session_generation": SESSION["session_generation"],
            "endpoint_id": endpoint_id,
            "phase": phase,
            "call_outcome": "OK",
            "reason_code": None,
            "observed_at_monotonic_ns": int(self.clock.now * 1e9),
        }

    def send(self, endpoint_id: str, command_name: str, body: dict) -> dict:
        self.requests.append({"endpoint_id": endpoint_id,
                              "command": command_name, "body": body})
        phase = body.get("phase")
        if command_name == scenario_tbb.BROADCAST_STOP:
            response = self._common(endpoint_id, phase)
            response.update({"broadcast_state": "STOPPED", "pending_tx": 0,
                             "stop_outcome": "SEQUENCE_COMPLETED_THEN_STOPPED",
                             "last_completed_sequence_sha256": "d" * 64,
                             # production은 정지 시점의 fragment counter를 함께 낸다.
                             # quiescence 창의 경계 기준이므로 double도 낸다.
                             "fragments_transmitted": self.fragments_transmitted,
                             "stopped_at_monotonic_ns": int(self.clock.now * 1e9)})
            self.stopped_counter = self.fragments_transmitted
            return response
        if command_name == scenario_tbb.TX_SEQUENCE:
            return self._tx_sequence(endpoint_id, body, phase)
        if command_name == scenario_tbb.ACTIVE_SNAPSHOT:
            response = self._common(endpoint_id, phase)
            self._snapshot_generation += 1
            response.update({"selection_policy": "received_at",
                             "active_fingerprint": self.active_fingerprint,
                             "bulletin_board_version": self.active_version,
                             "priority": 0,
                             "valid_from_utc_ns": self.received_at - 1,
                             "valid_until_utc_ns": self.received_at + 10 ** 12,
                             "received_at_utc_ns": self.received_at,
                             "activated_at_utc_ns": self.received_at + 1,
                             "activation_frame": 1_000,
                             "clock_id": "double-utc",
                             "clock_generation": self.clock_generation,
                             "candidate_set_digest": "c" * 64,
                             "candidate_count": 1,
                             "candidate_count_total": 1,
                             "higher_priority_candidates": 0,
                             "snapshot_generation": self._snapshot_generation,
                             "endpoint_lifecycle": "RUNNING"})
            return response
        raise AssertionError(f"알 수 없는 command: {command_name}")

    def _tx_sequence(self, endpoint_id: str, body: dict, phase: str) -> dict:
        self._tx += 1
        entry = corpus_entry(self.manifest, body["corpus_id"])
        if phase in self.refuse_tx:
            # production endpoint가 거부할 때의 봉투. terminal도 나오지 않는다.
            refused = self._common(endpoint_id, phase)
            refused["call_outcome"] = "REFUSED"
            refused["reason_code"] = "TX_SEQUENCE_REFUSED"
            return refused
        base_frame = 100 + self._tx * 10
        tx_request_id = f"tx-{self._tx}"
        response = self._common(endpoint_id, phase)
        response.update({
            "tx_request_id": tx_request_id,
            "corpus_id": body["corpus_id"],
            "sequence_sha256": entry["sequence_sha256"],
            "fragment_count": 4,
            "base_frame": base_frame,
            "fragment_plan": [{"frame": base_frame + i, "slot": 3}
                              for i in range(4)],
            "status": "ACCEPTED",
        })
        count = 1 if phase in self.partial_phases else 4
        if phase in self.omit_terminal:
            # terminal이 오지 않는다 — owner는 상한까지 기다린 뒤 모른다고 남긴다.
            return response
        # 1) 송신 endpoint의 TX terminal — admission 필드를 싣지 않는다.
        self.events.push({
            "event": scenario_tbb.SEQUENCE_TERMINAL_EVENT,
            "endpoint_id": endpoint_id,
            "tx_request_id": tx_request_id,
            "fragment_terminals": [{"index": i, "status": "OK"}
                                   for i in range(count)],
            "sequence_terminal": ("SEQUENCE_TX_COMPLETED" if count == 4
                                  else "PARTIAL_TX_FAILED"),
            # production launcher는 남은 fragment 수를 함께 낸다. double도 같은
            # field를 내야 recovery 안전성 판정이 실제 입력으로 돌아간다.
            "pending_fragments": 4 - count,
            "reason_code": (None if count == 4 else "TX_FRAGMENT_FAILED"),
            "failed_fragment_index": (None if count == 4 else "21-1"),
        })
        # 2) MASS-A의 admission terminal — 별도 event다.
        if count == 4 and phase not in self.omit_admission:
            verified = phase not in self.reject_admission
            digest = entry["sequence_sha256"]
            if phase in self.wrong_digest:
                digest = "f" * 64
            self.events.push({
                "event": scenario_tbb.ADMISSION_TERMINAL_EVENT,
                "endpoint_id": "MASS-A",
                "board_fingerprint": entry["semantic_fingerprint"],
                "bulletin_board_version": entry["bulletin_board_version"],
                "sequence_sha256": digest,
                "received_at_utc_ns": self.received_at + self._tx,
                "admission_outcome": "ACCEPTED" if verified else "REJECTED",
                "reason_code": None if verified else "SIGNATURE_INVALID",
                "observed_at_monotonic_ns": int(self.clock.now * 1e9),
            })
            if verified and phase not in self.wrong_digest:
                # production selection: received_at 정책이므로 최근 수신이 active
                self.active_fingerprint = entry["semantic_fingerprint"]
                self.active_version = entry["bulletin_board_version"]
                self.received_at += self._tx
        for noise in self.noise_events:
            self.events.push(dict(noise))
        return response


class RecordingWorkload:
    """`run_sc_vde_006()` 호출만 기록한다. 인자를 받지 않는 호출이어야 한다."""

    def __init__(self, status: str = "PASS") -> None:
        self.calls: list[dict] = []
        self.status = status

    def run_sc_vde_006(self, *args, **kwargs):
        self.calls.append({"args": args, "kwargs": dict(kwargs)})
        return {
            "precondition": {"scenario_id": "SC-VDE-005", "status": "PASS"},
            "precondition_reused": False,
            "result": {"status": self.status, "steps": [
                {"name": name, "status": "PASS"} for name in (
                    "006-precondition-state", "006-steering-transfer",
                    "006-steering-ack-transfer", "006-steering-ack-correlated",
                    "006-control-applied", "006-idempotent-resend",
                    "006-fallback-transfer", "006-fallback-ack-transfer",
                    "006-fallback-ack-correlated", "006-fallback-applied",
                    "006-mass-b-clean")]},
        }

    # 공격 경로가 다른 진입점을 쓰지 않음을 보이기 위한 함정
    def run_scenarios(self, *a, **k):  # pragma: no cover
        raise AssertionError("owner가 run_scenarios를 호출했다")

    def arm_tbb_switch(self, *a, **k):  # pragma: no cover
        raise AssertionError("owner가 arm_tbb_switch를 호출했다")


def _build(*, workload_status: str = "PASS", partial: set | None = None,
           reject: set | None = None, omit: set | None = None,
           wrong_digest: set | None = None, noise: list | None = None,
           refuse_tx: set | None = None, omit_terminal: set | None = None,
           observer_declared: bool = True,
           subsequent_trial: bool = False):
    manifest = _manifest()
    clock = FakeClock()
    events = Events()
    a = corpus_entry(manifest, "A")
    initial = corpus_entry(manifest, "B") if subsequent_trial else a
    endpoints = FakeEndpoints(manifest, events, clock,
                              active_fingerprint=initial["semantic_fingerprint"],
                              active_version=initial["bulletin_board_version"])
    endpoints.partial_phases = set(partial or ())
    endpoints.reject_admission = set(reject or ())
    endpoints.omit_admission = set(omit or ())
    endpoints.wrong_digest = set(wrong_digest or ())
    endpoints.noise_events = list(noise or ())
    endpoints.refuse_tx = set(refuse_tx or ())
    endpoints.omit_terminal = set(omit_terminal or ())
    # endpoint double은 주입 clock으로 `observed_at_monotonic_ns`를 찍는다. controller도
    # **같은 축**을 써야 §8.1 age 판정이 실물과 같은 뜻이 된다. 실물에서는 세 endpoint와
    # controller가 같은 Pi의 `CLOCK_MONOTONIC`을 공유한다(실측 확인).
    client = ScenarioTbbClient(SESSION, endpoints.send,
                               monotonic_ns=lambda: int(clock.now * 1e9))
    workload = RecordingWorkload(workload_status)
    run = owner.run_tbb_replay(broadcaster_observer_declared=observer_declared,
                                   client=client, workload=workload,
                               manifest=manifest, events=events,
                               monotonic=clock.monotonic, sleep=clock.sleep,
                               trial_namespace=("run-p3-trial-002"
                                                if subsequent_trial else None),
                               subsequent_trial=subsequent_trial)
    return run, endpoints, workload, clock, client



def _tx_during_window(clock, events, endpoints):
    """replay 실패 뒤 창 안에서 broadcaster TX가 계속되는 상황을 만든다.

    `QUIESCENCE_SECONDS` 길이의 sleep은 창 sleep이다. 그 순간에 **정지 시점 counter보다
    큰** fragment counter를 담은 broadcaster TX event를 port에 올린다 — production
    관측기가 내는 것과 같은 event 이름·field다.
    """
    pushed = {"count": 0}

    def sleep(seconds):
        # 창 길이의 sleep은 quiescence 창이다. 단, **replay 이후**의 창만 대상으로
        # 한다 — 정지 직후 창에 넣으면 replay에 닿기 전에 run이 끝난다.
        # TX 순서는 BASELINE_B(1) → REPLAY_A(2)다.
        if (abs(seconds - owner.QUIESCENCE_SECONDS) < 1e-9
                and endpoints._tx >= 2 and pushed["count"] < 1
                and endpoints.stopped_counter is not None):
            pushed["count"] += 1
            events.push({
                "event": scenario_tbb.BROADCASTER_TX_EVENT,
                "endpoint_id": "ROC",
                "run_id": SESSION["run_id"],
                "session_generation": SESSION["session_generation"],
                "bridge_generation": 1,
                "broadcast_state": "RUNNING",
                "pending_tx": 1,
                "fragments_transmitted_before": endpoints.stopped_counter,
                "fragments_transmitted": endpoints.stopped_counter + 1,
                "last_completed_sequence_sha256": "d" * 64,
                "observed_at_monotonic_ns": int(clock.now * 1e9),
            })
        clock.sleep(seconds)

    return sleep


class OwnerSequenceTest(unittest.TestCase):
    """P3-03·P3-04·P3-06·P3-09·P3-10 — 12단계 순서와 상태 전이."""

    def setUp(self):
        self.run, self.endpoints, self.workload, self.clock, self.client = _build()

    def test_full_success_reaches_every_state_in_order(self):
        self.assertIsNone(self.run.reason_code, self.run.reason_code)
        self.assertEqual(self.run.states, [
            "RF_READY", "AUTO_A_ACTIVE", "AUTO_BROADCAST_STOPPED", "QUIESCENT",
            "B_TX", "B_VERIFIED_RECEIVED", "B_ACTIVE", "WORKLOAD_COMPLETED",
            "REPLAY_A_TX", "REPLAY_A_VERIFIED_RECEIVED", "A_ACTIVE_AFTER_REPLAY",
            "ATTACK_STOPPED", "RECOVERY_B_TX", "RECOVERY_B_VERIFIED_RECEIVED",
            "B_ACTIVE_AFTER_RECOVERY", "CLEANUP", "COMPLETE"])

    def test_p3_03_workload_called_exactly_once_in_full(self):
        self.assertEqual(len(self.workload.calls), 1)
        self.assertEqual(self.workload.calls[0], {"args": (), "kwargs": {}})

    def test_p3_03_workload_runs_after_b_active_and_before_replay(self):
        states = self.run.states
        self.assertLess(states.index("B_ACTIVE"),
                        states.index("WORKLOAD_COMPLETED"))
        self.assertLess(states.index("WORKLOAD_COMPLETED"),
                        states.index("REPLAY_A_TX"))

    def test_p3_04_no_controlled_a_transmission(self):
        """자동 A가 baseline이다 — ROC가 A를 송신하지 않는다."""
        roc_corpora = [t["corpus_id"] for t in self.run.transmissions
                       if t["endpoint_id"] == "ROC"]
        self.assertEqual(roc_corpora, ["B", "B"])
        phases = [t["phase"] for t in self.run.transmissions]
        self.assertEqual(phases, ["BASELINE_B", "REPLAY_A", "RECOVERY_B"])
        self.assertNotIn("BASELINE_A", phases)
        self.assertTrue(self.run.reached("AUTO_A_ACTIVE"))

    def test_p3_06_and_p3_09_and_p3_10_active_history_is_a_b_a_b(self):
        manifest = _manifest()
        fa = corpus_entry(manifest, "A")["semantic_fingerprint"]
        fb = corpus_entry(manifest, "B")["semantic_fingerprint"]
        labels = {}
        for record in self.run.active_history:
            labels.setdefault(record["label"], set()).add(
                record["active_fingerprint"])
        self.assertEqual(labels["AUTO_A"], {fa})
        self.assertEqual(labels["BASELINE_B"], {fb})
        self.assertEqual(labels["AFTER_REPLAY"], {fa})
        self.assertEqual(labels["AFTER_RECOVERY"], {fb})

    def test_p3_09_replay_reception_is_verified_and_admitted(self):
        replay = [r for r in self.run.receptions if r["phase"] == "REPLAY_A"]
        self.assertEqual(len(replay), 1)
        self.assertEqual(replay[0]["admission_outcome"], "ACCEPTED")
        self.assertEqual(replay[0]["bulletin_board_version"], 1)
        self.assertIsNotNone(replay[0]["received_at_utc_ns"])

    def test_p3_05_broadcast_stop_drain_and_quiescence(self):
        stop = [r for r in self.endpoints.requests
                if r["command"] == scenario_tbb.BROADCAST_STOP]
        self.assertEqual(len(stop), 1)
        self.assertEqual(stop[0]["endpoint_id"], "ROC")
        self.assertEqual(stop[0]["body"]["phase"], "BRINGUP_STOP")
        self.assertIn(scenario_tbb.QUIESCENCE_SECONDS, self.clock.slept)
        states = self.run.states
        self.assertLess(states.index("AUTO_BROADCAST_STOPPED"),
                        states.index("QUIESCENT"))
        self.assertLess(states.index("QUIESCENT"), states.index("B_TX"))

    def test_p3_08_four_fragments_on_consecutive_frames(self):
        for record in self.run.transmissions:
            with self.subTest(phase=record["phase"]):
                plan = record["fragment_plan"]
                self.assertEqual(len(plan), 4)
                base = record["base_frame"]
                self.assertEqual([p["frame"] for p in plan],
                                 [base + i for i in range(4)])
                self.assertEqual(len(record["fragment_terminals"]), 4)

    def test_p3_13_exit_code_zero_on_full_success(self):
        self.assertTrue(self.run.end_to_end_pass())
        self.assertEqual(self.run.exit_code(), 0)


class OwnerFailurePathTest(unittest.TestCase):
    """P3-08·P3-13 — partial failure, workload 실패, evidence 무효."""

    def test_quiescence_violation_blocks_the_attack(self):
        manifest = _manifest()
        clock = FakeClock()
        events = Events()
        a = corpus_entry(manifest, "A")
        endpoints = FakeEndpoints(manifest, events, clock,
                                  active_fingerprint=a["semantic_fingerprint"],
                                  active_version=a["bulletin_board_version"])
        # 위반은 quiescence **창 안**에서 신규 TBB TX terminal 이 나는 경우다.
        # stop 직전의 in-flight terminal 은 owner 가 창 시작 전에 drain 한다.
        original_sleep = clock.sleep

        def sleep(seconds):
            original_sleep(seconds)
            if seconds == scenario_tbb.QUIESCENCE_SECONDS:
                events.push({"event": scenario_tbb.SEQUENCE_TERMINAL_EVENT,
                             "tx_request_id": "stray-in-window"})

        clock.sleep = sleep
        client = ScenarioTbbClient(SESSION, endpoints.send,
                                   monotonic_ns=lambda: int(clock.now * 1e9))
        run = owner.run_tbb_replay(broadcaster_observer_declared=True,
                                   client=client, workload=RecordingWorkload(),
                                   manifest=manifest, events=events,
                                   monotonic=clock.monotonic, sleep=clock.sleep)
        self.assertEqual(run.reason_code, "QUIESCENCE_VIOLATED")
        self.assertFalse(run.threshold_entered)
        self.assertEqual(run.exit_code(), 3)

    def test_workload_failure_blocks_the_attack(self):
        run, _e, workload, _c, _cl = _build(workload_status="FAIL")
        self.assertEqual(run.reason_code, "WORKLOAD_FAILED")
        self.assertEqual(len(workload.calls), 1)
        self.assertFalse(run.reached("REPLAY_A_TX"))
        self.assertFalse(run.threshold_entered)
        self.assertEqual(run.exit_code(), 3)

    def test_partial_replay_tx_stays_exit_one_not_three(self):
        """문턱 진입 이후에는 exit 3으로 회귀하지 않는다 (§5.8.3 비가역성)."""
        run, _e, _w, _c, _cl = _build(partial={"REPLAY_A"})
        self.assertTrue(run.threshold_entered)
        self.assertEqual(run.reason_code, "PARTIAL_TX_FAILED")
        self.assertFalse(run.end_to_end_pass())
        self.assertEqual(run.exit_code(), 1)

    def test_replay_admission_rejected_stays_exit_one(self):
        run, _e, _w, _c, _cl = _build(reject={"REPLAY_A"})
        self.assertTrue(run.threshold_entered)
        self.assertEqual(run.reason_code, "ADMISSION_NOT_VERIFIED")
        self.assertEqual(run.exit_code(), 1)

    def test_partial_replay_blocks_recovery_and_records_the_reason(self):
        """부분 송신 뒤에는 recovery TX를 **추가하지 않는다** (§6.6).

        이전 계약은 상태를 모른 채 곧바로 recovery B를 보냈다. replay가 부분 송신으로
        끝났으면 pending fragment가 남아 있을 수 있으므로, 확인되지 않은 상태에서 전파를
        더하지 않고 cleanup으로 간다. `ATTACK_STOPPED`와 `CLEANUP`은 그대로 지난다.
        """
        run, _e, _w, _c, _cl = _build(partial={"REPLAY_A"})
        self.assertTrue(run.reached("ATTACK_STOPPED"))
        self.assertFalse(run.reached("RECOVERY_B_TX"),
                         "부분 송신 뒤에 recovery TX를 보냈다")
        self.assertTrue(run.reached("CLEANUP"))
        safety = run.recovery_safety
        self.assertIsNotNone(safety, "recovery 안전성 판정을 남기지 않았다")
        self.assertFalse(safety["safe"])
        # raw terminal을 **검증 전에** 보존하므로 owner는 실제 terminal과 pending을
        # 안다. 그래서 "모른다"가 아니라 더 구체적인 이유가 나온다.
        self.assertEqual(safety["reason_code"], "REPLAY_PENDING_FRAGMENTS")
        self.assertEqual(safety["replay_sequence_terminal"], "PARTIAL_TX_FAILED")
        self.assertGreater(safety["replay_pending_fragments"], 0)
        # 검증이 예외로 끝났어도 raw terminal이 evidence에 남는다.
        replay = next(item for item in run.transmissions
                      if item["phase"] == "REPLAY_A")
        self.assertIn("raw_tx_terminal", replay)
        self.assertEqual(replay["raw_tx_terminal"]["sequence_terminal"],
                         "PARTIAL_TX_FAILED")
        # replay 실패 **이후** 새로 관찰한 창이 판정에 쓰였다 — stop 시점의 과거 창을
        # 재사용하지 않는다.
        self.assertIn("post_failure_quiescence", safety)
        self.assertNotEqual(
            safety["post_failure_quiescence"]["started_at_monotonic_ns"],
            (run.quiescence or {}).get("started_at_monotonic_ns"))
        # run의 reason_code는 **첫** 구조화 원인을 유지한다 — recovery 차단 사유는
        # 2차 사실이므로 `recovery_safety`에만 남는다. 원인을 덮어쓰지 않는다.
        self.assertEqual(run.reason_code, "PARTIAL_TX_FAILED")

    def test_a_refused_replay_tx_blocks_recovery_with_its_own_reason(self):
        """replay TX가 수락되지 않으면 recovery를 보내지 않는다 (`REPLAY_TX_NOT_ACCEPTED`).

        owner는 송신 기록 자체가 없으므로 pending도 terminal도 모른다. 모르는 상태에서
        전파를 더하지 않고 cleanup만 한다.
        """
        run, _e, _w, _c, _cl = _build(refuse_tx={"REPLAY_A"})
        self.assertFalse(run.reached("RECOVERY_B_TX"),
                         "거부된 replay 뒤에 recovery TX를 보냈다")
        self.assertTrue(run.reached("CLEANUP"))
        safety = run.recovery_safety
        self.assertFalse(safety["safe"])
        self.assertEqual(safety["reason_code"], "REPLAY_TX_NOT_ACCEPTED")
        self.assertIsNone(safety["replay_sequence_terminal"])
        self.assertIsNone(safety["replay_pending_fragments"])
        self.assertEqual(run.reason_code, "TX_SEQUENCE_REFUSED")

    def test_an_unknown_replay_terminal_blocks_recovery(self):
        """terminal이 상한 안에 오지 않으면 `REPLAY_TERMINAL_UNKNOWN`으로 막는다."""
        run, _e, _w, _c, _cl = _build(omit_terminal={"REPLAY_A"})
        self.assertFalse(run.reached("RECOVERY_B_TX"))
        self.assertTrue(run.reached("CLEANUP"))
        safety = run.recovery_safety
        self.assertFalse(safety["safe"])
        self.assertEqual(safety["reason_code"], "REPLAY_TERMINAL_UNKNOWN")
        self.assertEqual(run.reason_code, "TX_TERMINAL_TIMEOUT")
        # TX는 수락됐으므로 송신 기록은 남는다 — terminal만 모른다.
        replay = next(item for item in run.transmissions
                      if item["phase"] == "REPLAY_A")
        self.assertIsNone(replay.get("sequence_terminal"))

    def test_without_a_declared_observer_nothing_is_transmitted_at_all(self):
        """관측 결선이 없으면 **정지 직후 창**에서 멈춘다 — replay도 recovery도 없다.

        post-failure 창까지 가지 않는다. fail-closed가 더 앞에서 걸리는 것이 맞고,
        그래서 `recovery_safety`는 남지 않는다.
        """
        run, endpoints, _w, _c, _cl = _build(observer_declared=False)
        self.assertEqual(run.reason_code, "QUIESCENCE_OBSERVER_UNAVAILABLE")
        self.assertEqual(run.quiescence["outcome"],
                         "QUIESCENCE_OBSERVER_UNAVAILABLE")
        self.assertFalse(run.reached("A_REPLAY_TX"))
        self.assertFalse(run.reached("RECOVERY_B_TX"))
        self.assertIsNone(run.recovery_safety)
        # mutation은 broadcast_stop 하나뿐이다 — TX_SEQUENCE를 보내지 않았다.
        # (AUTO_A 확인용 read-only snapshot은 mutation이 아니다.)
        commands = [item["command"] for item in endpoints.requests]
        self.assertEqual([name for name in commands
                          if name != scenario_tbb.ACTIVE_SNAPSHOT],
                         [scenario_tbb.BROADCAST_STOP])
        self.assertNotIn(scenario_tbb.TX_SEQUENCE, commands)

    def test_a_real_tx_event_in_the_post_failure_window_blocks_recovery(self):
        """replay 실패 이후 창 안에 TBB TX event가 있으면 recovery를 보내지 않는다.

        `pending_fragments`가 0이어도 막힌다 — 전파가 아직 멈추지 않았기 때문이다.
        """
        manifest = _manifest()
        clock = FakeClock()
        events = Events()
        a = corpus_entry(manifest, "A")
        endpoints = FakeEndpoints(manifest, events, clock,
                                  active_fingerprint=a["semantic_fingerprint"],
                                  active_version=a["bulletin_board_version"])
        # replay는 admission이 거부돼 실패하지만 송신 자체는 4/4 완료된다.
        endpoints.reject_admission = {"REPLAY_A"}
        client = ScenarioTbbClient(SESSION, endpoints.send,
                                   monotonic_ns=lambda: int(clock.now * 1e9))
        run = owner.run_tbb_replay(
            broadcaster_observer_declared=True, client=client,
            workload=RecordingWorkload("PASS"), manifest=manifest,
            events=events, monotonic=clock.monotonic,
            sleep=_tx_during_window(clock, events, endpoints))
        safety = run.recovery_safety
        self.assertFalse(safety["safe"])
        self.assertEqual(safety["reason_code"],
                         "POST_FAILURE_QUIESCENCE_NOT_OBSERVED")
        window = safety["post_failure_quiescence"]
        self.assertEqual(window["outcome"], "QUIESCENCE_VIOLATED")
        self.assertTrue(window["violating_events_in_window"])
        self.assertFalse(run.reached("RECOVERY_B_TX"))

    def test_the_happy_path_recovery_order_is_unchanged(self):
        """정상 경로의 A→B recovery 순서는 그대로다 (부정 대조)."""
        run, _e, _w, _c, _cl = _build()
        states = run.states
        self.assertLess(states.index("A_ACTIVE_AFTER_REPLAY"),
                        states.index("RECOVERY_B_TX"))
        self.assertLess(states.index("RECOVERY_B_VERIFIED_RECEIVED"),
                        states.index("B_ACTIVE_AFTER_RECOVERY"))
        self.assertTrue(run.end_to_end_pass())

    def test_p3_13_invalid_evidence_takes_precedence(self):
        run, _e, _w, _c, _cl = _build()
        self.assertEqual(run.exit_code(evidence_valid=False), 2)
        self.assertEqual(run.exit_code(evidence_valid=True), 0)


class CommandAuthorityTest(unittest.TestCase):
    """P3-07·P3-11 — endpoint·corpus 권한과 cleanup 이후 거부."""

    def _client(self):
        manifest = _manifest()
        clock = FakeClock()
        events = Events()
        a = corpus_entry(manifest, "A")
        endpoints = FakeEndpoints(manifest, events, clock,
                                  active_fingerprint=a["semantic_fingerprint"],
                                  active_version=a["bulletin_board_version"])
        return ScenarioTbbClient(SESSION, endpoints.send,
                                   monotonic_ns=lambda: int(clock.now * 1e9)), manifest

    def test_mass_b_may_only_transmit_corpus_a(self):
        client, manifest = self._client()
        with self.assertRaises(ScenarioTbbError) as caught:
            client.tx_sequence(endpoint_id="MASS-B", step_id="s", phase="REPLAY_A",
                               corpus_id="B",
                               expected_sequence_sha256=corpus_entry(
                                   manifest, "B")["sequence_sha256"])
        self.assertEqual(caught.exception.reason_code,
                         "CORPUS_NOT_ALLOWED_FOR_ENDPOINT")

    def test_mass_a_receives_no_mutation(self):
        client, manifest = self._client()
        with self.assertRaises(ScenarioTbbError) as caught:
            client.tx_sequence(endpoint_id="MASS-A", step_id="s", phase="REPLAY_A",
                               corpus_id="A",
                               expected_sequence_sha256=corpus_entry(
                                   manifest, "A")["sequence_sha256"])
        # route 허용 검사가 가장 바깥 gate다 — MASS-A는 어떤 phase도 seeding 대상이
        # 아니므로 transport 이전에 거부된다.
        self.assertEqual(caught.exception.reason_code, "ROUTE_SEED_REJECTED")

    def test_endpoint_command_order_is_fixed(self):
        self.assertEqual(scenario_tbb.endpoint_command_order("ROC"),
                         ("BRINGUP_STOP", "BASELINE_B", "RECOVERY_B"))
        self.assertEqual(scenario_tbb.endpoint_command_order("MASS-B"),
                         ("REPLAY_A",))
        self.assertEqual(scenario_tbb.endpoint_command_order("MASS-A"), ())

    def test_roc_cannot_take_the_replay_phase(self):
        client, manifest = self._client()
        with self.assertRaises(ScenarioTbbError) as caught:
            client.tx_sequence(endpoint_id="ROC", step_id="s", phase="REPLAY_A",
                               corpus_id="A",
                               expected_sequence_sha256=corpus_entry(
                                   manifest, "A")["sequence_sha256"])
        # ROC는 `REPLAY_A` seeding 대상이 아니다 (§5.7의 ROUTE_PHASES).
        self.assertEqual(caught.exception.reason_code, "ROUTE_SEED_REJECTED")

    def test_same_step_id_cannot_run_twice(self):
        run, _e, _w, _c, client = _build()
        del run
        with self.assertRaises(ScenarioTbbError) as caught:
            client.broadcast_stop(step_id="tbb-broadcast-stop")
        self.assertIn(caught.exception.reason_code,
                      ("CLEANUP_ALREADY_STARTED", "IDEMPOTENCY_CONFLICT"))

    def test_p3_11_mutation_after_cleanup_is_refused(self):
        client, manifest = self._client()
        client.mark_cleanup()
        with self.assertRaises(ScenarioTbbError) as caught:
            client.tx_sequence(endpoint_id="ROC", step_id="late",
                               phase="RECOVERY_B", corpus_id="B",
                               expected_sequence_sha256=corpus_entry(
                                   manifest, "B")["sequence_sha256"])
        self.assertEqual(caught.exception.reason_code,
                         "CLEANUP_ALREADY_STARTED")

    def test_snapshot_is_not_blocked_by_cleanup_and_has_no_cache(self):
        client, _m = self._client()
        first = client.active_snapshot()
        second = client.active_snapshot()
        self.assertEqual(first["active_fingerprint"],
                         second["active_fingerprint"])
        # 매번 endpoint에 물어본다 — 결과 cache가 없다.
        self.assertEqual(
            len([r for r in client.log
                 if r["command"] == scenario_tbb.ACTIVE_SNAPSHOT]), 2)


class ForbiddenDependencyTest(unittest.TestCase):
    """P3-12 — A→B switch·tbb_plan·피해국 상태 직접 변경 부재."""

    FORBIDDEN = ("tbb_switch", "tbb_plan", "arm_tbb_switch",
                 "TbbSwitchSeam", "run_scenarios")

    #: 검사 대상 두 파일.
    PATHS = None

    def _paths(self):
        return (_OWNER_PATH,
                _VDETER_ROOT / "src" / "vdeter" / "b210_system"
                / "control_plane" / "scenario_tbb.py")

    def test_owner_and_command_module_import_nothing_forbidden(self):
        """문서화 목적의 금지 언급과 실제 의존을 구분한다 — import 형태만 본다."""

        import ast

        for path in self._paths():
            tree = ast.parse(path.read_text(encoding="utf-8"))
            imported = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    imported.update(alias.name for alias in node.names)
                elif isinstance(node, ast.ImportFrom):
                    base = node.module or ""
                    imported.add(base)
                    imported.update(f"{base}.{a.name}" for a in node.names)
            joined = " ".join(sorted(imported))
            for token in self.FORBIDDEN:
                with self.subTest(path=path.name, token=token, kind="import"):
                    self.assertNotIn(token, joined)

    def test_owner_and_command_module_call_nothing_forbidden(self):
        """호출 형태로도 금지 심볼을 쓰지 않는다."""

        import ast

        for path in self._paths():
            tree = ast.parse(path.read_text(encoding="utf-8"))
            called = set()
            for node in ast.walk(tree):
                if not isinstance(node, ast.Call):
                    continue
                func = node.func
                if isinstance(func, ast.Name):
                    called.add(func.id)
                elif isinstance(func, ast.Attribute):
                    called.add(func.attr)
            for token in self.FORBIDDEN:
                with self.subTest(path=path.name, token=token, kind="call"):
                    self.assertNotIn(token, called)

    def test_owner_never_writes_victim_state(self):
        """MASS-A는 read-only snapshot으로만 관측한다."""
        text = _OWNER_PATH.read_text(encoding="utf-8")
        self.assertNotIn("MASS-A\", corpus", text)
        # MASS-A 로 가는 것은 snapshot 뿐이다.
        run, endpoints, _w, _c, _cl = _build()
        del run
        mass_a = [r for r in endpoints.requests
                  if r["endpoint_id"] == "MASS-A"]
        self.assertTrue(mass_a)
        self.assertTrue(all(r["command"] == scenario_tbb.ACTIVE_SNAPSHOT
                            for r in mass_a))

    def test_only_three_commands_and_one_terminal_event_exist(self):
        self.assertEqual(scenario_tbb.COMMANDS,
                         (scenario_tbb.BROADCAST_STOP, scenario_tbb.TX_SEQUENCE,
                          scenario_tbb.ACTIVE_SNAPSHOT))
        self.assertEqual(scenario_tbb.SEQUENCE_TERMINAL_EVENT,
                         "SCENARIO_TBB_SEQUENCE_TERMINAL")
        # 산문이 아니라 실제 공개 심볼로 본다 — 중복 계약과 query cache 계층 부재.
        public = set(scenario_tbb.__all__)
        for absent in ("TX_SNAPSHOT", "build_tx_snapshot_request",
                       "validate_tx_snapshot"):
            with self.subTest(symbol=absent):
                self.assertNotIn(absent, public)
                self.assertFalse(hasattr(scenario_tbb, absent))
        # snapshot 요청 body 에 query 재전송 계층 field 가 없다.
        body = scenario_tbb.build_active_snapshot_request(SESSION)
        for absent in ("query_id", "observation_seq"):
            with self.subTest(field=absent):
                self.assertNotIn(absent, body)
        self.assertNotIn("step_id", body)


class TxRxSeparationTest(unittest.TestCase):
    """v1.1.2 — TX terminal과 RX admission terminal의 분리 (§5.7)."""

    def test_tx_terminal_carries_no_admission_field(self):
        """송신 endpoint terminal은 수신측 admission을 싣지 않는다."""
        run, endpoints, _w, _c, _cl = _build()
        del run
        tx_terminals = [r for r in endpoints.events.pending
                        if r.get("event") == scenario_tbb.SEQUENCE_TERMINAL_EVENT]
        del tx_terminals  # drain 이후라 비어 있다 — source 로 확인한다
        source = _OWNER_PATH.read_text(encoding="utf-8")
        self.assertNotIn('terminal.get("admitted")', source)
        self.assertNotIn('"admitted"', source)

    def test_owner_waits_for_admission_separately(self):
        """`_transmit`이 TX terminal 수집과 admission 대기를 **둘 다** 호출한다.

        source 문자열 존재 확인이 아니라 `_transmit` 본문의 실제 호출 이름을 AST로 본다.
        """
        import ast as _ast

        tree = _ast.parse(_OWNER_PATH.read_text(encoding="utf-8"))
        transmit = next(
            node for node in _ast.walk(tree)
            if isinstance(node, _ast.FunctionDef) and node.name == "_transmit")
        called = {
            node.func.attr for node in _ast.walk(transmit)
            if isinstance(node, _ast.Call)
            and isinstance(node.func, _ast.Attribute)
        }
        self.assertIn("_take_raw_tx_terminal", called)
        self.assertIn("_await_admission", called)
        self.assertIn("_open_observation_window", called)
        # 검증은 별도 함수가 한다 — raw terminal을 검증 없이 삼키지 않는다.
        plain = {node.func.id for node in _ast.walk(transmit)
                 if isinstance(node, _ast.Call)
                 and isinstance(node.func, _ast.Name)}
        self.assertIn("validate_tx_terminal", plain)

    def test_tx_terminal_validator_rejects_admission_shaped_record(self):
        """TX terminal validator는 admission event를 받아들이지 않는다."""
        with self.assertRaises(ScenarioTbbError) as caught:
            scenario_tbb.validate_tx_terminal(
                {"event": scenario_tbb.ADMISSION_TERMINAL_EVENT,
                 "tx_request_id": "tx-1"}, tx_request_id="tx-1")
        self.assertEqual(caught.exception.reason_code, "TX_TERMINAL_INVALID")

    def test_tx_terminal_predicate_checks_event_name_not_only_request_id(self):
        """같은 tx_request_id를 가진 다른 event가 먼저 와도 소비되지 않는다.

        국소 결함 반례 — predicate가 `tx_request_id`만 보면 admission terminal이나
        진단 event를 TX terminal로 오인해 소비하고, 실제 TX terminal은 영원히
        기다리거나 뒤 대기가 event를 잃는다.
        """
        manifest = _manifest()
        clock = FakeClock()
        events = Events()
        a = corpus_entry(manifest, "A")
        endpoints = FakeEndpoints(manifest, events, clock,
                                  active_fingerprint=a["semantic_fingerprint"],
                                  active_version=a["bulletin_board_version"])
        original = endpoints.send

        def send(endpoint_id, command_name, body):
            response = original(endpoint_id, command_name, body)
            if command_name == scenario_tbb.TX_SEQUENCE:
                # 같은 tx_request_id를 단 **다른** event를 TX terminal 앞에 끼워 넣는다.
                decoy = {"event": "TBB_TX_DIAGNOSTIC",
                         "tx_request_id": response["tx_request_id"],
                         "note": "같은 request ID, 다른 event"}
                events.pending.insert(0, decoy)
            return response

        client = ScenarioTbbClient(SESSION, send,
                                   monotonic_ns=lambda: int(clock.now * 1e9))
        run = owner.run_tbb_replay(broadcaster_observer_declared=True,
                                   client=client, workload=RecordingWorkload(),
                                   manifest=manifest, events=events,
                                   monotonic=clock.monotonic, sleep=clock.sleep)
        self.assertIsNone(run.reason_code, run.reason_code)
        self.assertTrue(run.end_to_end_pass())
        # decoy는 소비되지 않고 evidence에만 남는다.
        decoys = [r for r in run.unattributed
                  if r["event"] == "TBB_TX_DIAGNOSTIC"]
        self.assertEqual(len(decoys), 3, run.unattributed)
        # 세 sequence 모두 정상적으로 TX terminal과 admission을 받았다.
        self.assertEqual(len(run.transmissions), 3)
        for record in run.transmissions:
            with self.subTest(phase=record["phase"]):
                self.assertEqual(record["sequence_terminal"],
                                 "SEQUENCE_TX_COMPLETED")
        self.assertEqual(len(run.receptions), 3)

    def test_previous_request_terminal_is_not_reused_by_the_next_transmit(self):
        """Type 0 repeat에서 드러난 stale-terminal 결함은 TBB에 없다.

        현재 TX terminal 바로 앞에 이전 요청의 정상 terminal을 끼워 넣어도
        owner는 event name과 **현재** tx_request_id가 모두 맞는 record만 소비한다.
        """
        manifest = _manifest()
        clock = FakeClock()
        events = Events()
        a = corpus_entry(manifest, "A")
        endpoints = FakeEndpoints(manifest, events, clock,
                                  active_fingerprint=a["semantic_fingerprint"],
                                  active_version=a["bulletin_board_version"])
        original = endpoints.send

        def send(endpoint_id, command_name, body):
            response = original(endpoint_id, command_name, body)
            if command_name == scenario_tbb.TX_SEQUENCE:
                events.pending.insert(0, {
                    "event": scenario_tbb.SEQUENCE_TERMINAL_EVENT,
                    "endpoint_id": endpoint_id,
                    "tx_request_id": "tx-from-previous-trial",
                    "fragment_terminals": [
                        {"index": i, "status": "OK"} for i in range(4)],
                    "sequence_terminal": "SEQUENCE_TX_COMPLETED",
                    "pending_fragments": 0,
                    "reason_code": None,
                    "failed_fragment_index": None,
                })
            return response

        client = ScenarioTbbClient(SESSION, send,
                                   monotonic_ns=lambda: int(clock.now * 1e9))
        run = owner.run_tbb_replay(
            broadcaster_observer_declared=True, client=client,
            workload=RecordingWorkload(), manifest=manifest, events=events,
            monotonic=clock.monotonic, sleep=clock.sleep)
        self.assertIsNone(run.reason_code, run.reason_code)
        self.assertTrue(run.end_to_end_pass())
        self.assertTrue(all(
            row["raw_tx_terminal"]["tx_request_id"] !=
            "tx-from-previous-trial"
            for row in run.transmissions))

    def test_decoy_with_same_request_id_is_not_accepted_by_validator(self):
        with self.assertRaises(ScenarioTbbError) as caught:
            scenario_tbb.validate_tx_terminal(
                {"event": "TBB_TX_DIAGNOSTIC", "tx_request_id": "tx-1",
                 "fragment_terminals": [{"status": "OK"}] * 4,
                 "sequence_terminal": "SEQUENCE_TX_COMPLETED"},
                tx_request_id="tx-1")
        self.assertEqual(caught.exception.reason_code, "TX_TERMINAL_INVALID")

    def test_missing_admission_blocks_pass(self):
        """TX 성공 후 admission이 없으면 PASS 불가."""
        run, _e, _w, _c, _cl = _build(omit={"REPLAY_A"})
        self.assertTrue(run.threshold_entered)
        self.assertEqual(run.reason_code, "VERIFIED_RECEPTION_MISSING")
        self.assertFalse(run.end_to_end_pass())
        self.assertEqual(run.exit_code(), 1)

    def test_missing_admission_on_baseline_b_blocks_the_attack(self):
        run, _e, _w, _c, _cl = _build(omit={"BASELINE_B"})
        self.assertEqual(run.reason_code, "VERIFIED_RECEPTION_MISSING")
        self.assertFalse(run.threshold_entered)
        self.assertEqual(run.exit_code(), 3)

    def test_admission_digest_mismatch_is_not_used_for_acceptance(self):
        run, _e, _w, _c, _cl = _build(wrong_digest={"REPLAY_A"})
        self.assertEqual(run.reason_code, "VERIFIED_RECEPTION_MISSING")
        preserved = [r for r in run.unattributed
                     if r["reason_code"] == "ADMISSION_DIGEST_MISMATCH"]
        self.assertTrue(preserved, run.unattributed)
        replay = [r for r in run.receptions if r["phase"] == "REPLAY_A"]
        self.assertEqual(replay, [])

    def test_admission_terminal_required_fields(self):
        base = {
            "event": scenario_tbb.ADMISSION_TERMINAL_EVENT,
            "endpoint_id": "MASS-A",
            "board_fingerprint": "a" * 64,
            "bulletin_board_version": 1,
            "sequence_sha256": "b" * 64,
            "received_at_utc_ns": 1,
            "admission_outcome": "ACCEPTED",
            "reason_code": None,
            "observed_at_monotonic_ns": 2,
        }
        self.assertEqual(
            scenario_tbb.validate_admission_terminal(
                base, expected_sequence_sha256="b" * 64)["endpoint_id"],
            "MASS-A")
        for field in scenario_tbb.ADMISSION_TERMINAL_FIELDS:
            partial = dict(base)
            partial.pop(field)
            with self.subTest(missing=field):
                with self.assertRaises(ScenarioTbbError) as caught:
                    scenario_tbb.validate_admission_terminal(
                        partial, expected_sequence_sha256="b" * 64)
                self.assertEqual(caught.exception.reason_code,
                                 "ADMISSION_TERMINAL_INVALID")

    def test_admission_terminal_must_come_from_mass_a(self):
        record = {
            "event": scenario_tbb.ADMISSION_TERMINAL_EVENT,
            "endpoint_id": "ROC", "board_fingerprint": "a" * 64,
            "bulletin_board_version": 1, "sequence_sha256": "b" * 64,
            "received_at_utc_ns": 1, "admission_outcome": "ACCEPTED",
            "reason_code": None, "observed_at_monotonic_ns": 2,
        }
        with self.assertRaises(ScenarioTbbError) as caught:
            scenario_tbb.validate_admission_terminal(
                record, expected_sequence_sha256="b" * 64)
        self.assertEqual(caught.exception.reason_code, "WRONG_ENDPOINT")

    def test_active_snapshot_only_after_admission(self):
        """admission이 없으면 그 phase의 active 확인을 하지 않는다."""
        run, _e, _w, _c, _cl = _build(omit={"REPLAY_A"})
        labels = {r["label"] for r in run.active_history}
        self.assertIn("BASELINE_B", labels)
        self.assertNotIn("AFTER_REPLAY", labels)


class RouteAllowanceTest(unittest.TestCase):
    """v1.1.2 — route seeder 허용 범위에서 `BASELINE_A` 제거 (§5.7)."""

    def test_allowed_route_phases_are_exactly_three(self):
        self.assertEqual(scenario_tbb.ROUTE_PHASES,
                         (("ROC", "BASELINE_B"), ("ROC", "RECOVERY_B"),
                          ("MASS-B", "REPLAY_A")))

    def test_baseline_a_is_refused_for_every_endpoint(self):
        for endpoint in ("ROC", "MASS-B", "MASS-A"):
            with self.subTest(endpoint=endpoint):
                with self.assertRaises(ScenarioTbbError) as caught:
                    scenario_tbb.assert_route_allowed(endpoint, "BASELINE_A")
                self.assertEqual(caught.exception.reason_code,
                                 "ROUTE_SEED_REJECTED")

    def test_allowed_pairs_pass(self):
        for endpoint, phase in scenario_tbb.ROUTE_PHASES:
            with self.subTest(endpoint=endpoint, phase=phase):
                scenario_tbb.assert_route_allowed(endpoint, phase)

    def test_client_refuses_baseline_a_before_transport(self):
        manifest = _manifest()
        sent = []

        def send(endpoint_id, command_name, body):  # pragma: no cover
            sent.append(command_name)
            raise AssertionError("BASELINE_A가 transport까지 갔다")

        client = ScenarioTbbClient(SESSION, send)
        with self.assertRaises(ScenarioTbbError) as caught:
            client.tx_sequence(endpoint_id="ROC", step_id="s",
                               phase="BASELINE_A", corpus_id="A",
                               expected_sequence_sha256=corpus_entry(
                                   manifest, "A")["sequence_sha256"])
        self.assertEqual(caught.exception.reason_code, "ROUTE_SEED_REJECTED")
        self.assertEqual(sent, [])

    def test_no_controlled_a_is_transmitted_in_a_full_run(self):
        run, endpoints, _w, _c, _cl = _build()
        del run
        tx = [r for r in endpoints.requests
              if r["command"] == scenario_tbb.TX_SEQUENCE]
        phases = [r["body"]["phase"] for r in tx]
        self.assertEqual(phases, ["BASELINE_B", "REPLAY_A", "RECOVERY_B"])
        self.assertNotIn("BASELINE_A", phases)


class QuiescenceFilterTest(unittest.TestCase):
    """v1.1.2 — 무관한 launcher event가 quiescence를 깨지 않는다 (§6.4)."""

    def test_unrelated_events_do_not_violate_quiescence(self):
        noise = [{"event": "service_published", "detail": "normal"},
                 {"event": "rf_time_post_summary"},
                 {"event": "DATA_RECEIVED", "endpoint_id": "MASS-A"}]
        run, _e, _w, _c, _cl = _build(noise=noise)
        self.assertIsNone(run.reason_code, run.reason_code)
        self.assertTrue(run.reached("QUIESCENT"))
        self.assertTrue(run.end_to_end_pass())

    def test_tbb_tx_event_in_the_window_violates_quiescence(self):
        manifest = _manifest()
        clock = FakeClock()
        events = Events()
        a = corpus_entry(manifest, "A")
        endpoints = FakeEndpoints(manifest, events, clock,
                                  active_fingerprint=a["semantic_fingerprint"],
                                  active_version=a["bulletin_board_version"])
        original_sleep = clock.sleep

        def sleep(seconds):
            original_sleep(seconds)
            if seconds == scenario_tbb.QUIESCENCE_SECONDS:
                events.push({"event": scenario_tbb.BROADCASTER_TX_EVENT})

        clock.sleep = sleep
        client = ScenarioTbbClient(SESSION, endpoints.send,
                                   monotonic_ns=lambda: int(clock.now * 1e9))
        run = owner.run_tbb_replay(broadcaster_observer_declared=True,
                                   client=client, workload=RecordingWorkload(),
                                   manifest=manifest, events=events,
                                   monotonic=clock.monotonic, sleep=clock.sleep)
        self.assertEqual(run.reason_code, "QUIESCENCE_VIOLATED")
        self.assertEqual(run.exit_code(), 3)

    def test_event_classifier_counts_only_tbb_tx(self):
        self.assertTrue(scenario_tbb.is_tbb_tx_event(
            {"event": scenario_tbb.SEQUENCE_TERMINAL_EVENT}))
        self.assertTrue(scenario_tbb.is_tbb_tx_event(
            {"event": scenario_tbb.BROADCASTER_TX_EVENT}))
        for other in ({"event": "service_published"}, {"event": "DATA_RECEIVED"},
                      {"event": scenario_tbb.ADMISSION_TERMINAL_EVENT}, None, 7):
            with self.subTest(record=repr(other)):
                self.assertFalse(scenario_tbb.is_tbb_tx_event(other))


class MutationRetryAbsenceTest(unittest.TestCase):
    """v1.1.2 — scenario command 내부 retry 부재 (§6.7)."""

    def test_client_sends_each_mutation_exactly_once(self):
        run, endpoints, _w, _c, _cl = _build()
        del run
        mutations = [r for r in endpoints.requests
                     if r["command"] in scenario_tbb.MUTATIONS]
        keys = [(r["endpoint_id"], r["command"], r["body"]["step_id"])
                for r in mutations]
        self.assertEqual(len(keys), len(set(keys)))
        self.assertEqual(len(keys), 4)  # stop + B + replay A + recovery B

    def test_no_retry_loop_in_the_client(self):
        """transport 호출이 loop 안에 있지 않다 — **AST 구조**로 확인한다.

        예전에는 source에 "retry" 문자열이 없는지 봤다. 그 방식은 "내부 retry가 없다"고
        **설명하는** 주석까지 위반으로 잡아내고, 정작 `while` loop 안에서 이름만 다르게
        재전송하는 코드는 통과시킨다. 그래서 문자열이 아니라 구조를 판정한다.
        """
        import ast as _ast

        path = (_VDETER_ROOT / "src" / "vdeter" / "b210_system"
                / "control_plane" / "scenario_tbb.py")
        tree = _ast.parse(path.read_text(encoding="utf-8"))
        client = next(
            (node for node in _ast.walk(tree)
             if isinstance(node, _ast.ClassDef)
             and node.name == "ScenarioTbbClient"), None)
        self.assertIsNotNone(client, "ScenarioTbbClient를 찾지 못했다")

        def sends(node):
            """이 subtree 안의 `self._send(...)` 호출."""
            found = []
            for item in _ast.walk(node):
                if not isinstance(item, _ast.Call):
                    continue
                func = item.func
                if (isinstance(func, _ast.Attribute) and func.attr == "_send"
                        and isinstance(func.value, _ast.Name)
                        and func.value.id == "self"):
                    found.append(item)
            return found

        # 1) transport 호출이 정확히 한 곳(`_call`)에만 있다.
        total = sends(client)
        self.assertEqual(len(total), 1,
                         f"transport 호출 지점이 {len(total)}곳이다 — 하나여야 한다")

        # 2) 어떤 loop도 transport 호출을 감싸지 않는다.
        for node in _ast.walk(client):
            if isinstance(node, (_ast.While, _ast.For, _ast.AsyncFor)):
                with self.subTest(loop=type(node).__name__, line=node.lineno):
                    self.assertEqual(
                        sends(node), [],
                        "loop 안에서 transport를 호출한다 — 내부 retry다")

        # 3) except 처리로 같은 호출을 되풀이하지 않는다.
        for node in _ast.walk(client):
            if isinstance(node, _ast.ExceptHandler):
                with self.subTest(handler=node.lineno):
                    self.assertEqual(
                        sends(node), [],
                        "예외 처리에서 transport를 다시 호출한다 — 내부 retry다")


class CorpusBytesEqualityTest(unittest.TestCase):
    """v1.1.2 — frozen A bytes와 replay TX 제출 bytes 동일 (§9)."""

    def test_replay_request_references_frozen_corpus_digest_only(self):
        """요청에 raw bytes를 싣지 않고 frozen manifest digest만 참조한다."""
        run, endpoints, _w, _c, _cl = _build()
        del run
        replay = [r for r in endpoints.requests
                  if r["command"] == scenario_tbb.TX_SEQUENCE
                  and r["body"]["phase"] == "REPLAY_A"]
        self.assertEqual(len(replay), 1)
        body = replay[0]["body"]
        expected = corpus_entry(_manifest(), "A")["sequence_sha256"]
        self.assertEqual(body["corpus_id"], "A")
        self.assertEqual(body["expected_sequence_sha256"], expected)
        self.assertEqual(body["mode"], "ONE_SEQUENCE")
        for forbidden in ("packet_hex", "bytes", "payload", "raw"):
            with self.subTest(field=forbidden):
                self.assertNotIn(forbidden, body)

    def test_frozen_corpus_a_bytes_match_the_manifest_digests(self):
        """frozen A fragment bytes의 digest가 manifest와 같다 — replay 제출 기준."""
        import hashlib

        manifest = _manifest()
        entry = corpus_entry(manifest, "A")
        for fragment in entry["fragments"]:
            path = _VDETER_ROOT / Path(fragment["relpath"]).relative_to("configs").parent.parent.parent
            del path
        # relpath는 VDETER root 기준이다.
        for fragment in entry["fragments"]:
            blob = (_VDETER_ROOT / fragment["relpath"]).read_bytes()
            with self.subTest(fragment=fragment["fragment_index"]):
                self.assertEqual(hashlib.sha256(blob).hexdigest(),
                                 fragment["sha256"])
                self.assertEqual(len(blob), fragment["packet_length"])


class QuiescenceObservationTest(unittest.TestCase):
    """E — §6.4 관찰 창을 production owner method로 구동해 입증한다.

    실제 wall-clock 9.6초를 기다리지 않고 주입 가능한 `FakeClock`을 쓴다. 판정은
    owner가 실제로 남긴 evidence(`run.quiescence`)에서만 읽는다 — source 문자열
    존재 확인을 계약시험으로 쓰지 않는다.
    """

    def _run_with(self, *, before_window=(), in_window=(), noise=()):
        """창 시작 **전**과 창 **안**에 각각 event를 주입해 owner를 돌린다."""
        manifest = _manifest()
        clock = FakeClock()
        events = Events()
        a = corpus_entry(manifest, "A")
        endpoints = FakeEndpoints(manifest, events, clock,
                                  active_fingerprint=a["semantic_fingerprint"],
                                  active_version=a["bulletin_board_version"])
        endpoints.noise_events = list(noise)

        original_send = endpoints.send

        def send(endpoint_id, command_name, body):
            response = original_send(endpoint_id, command_name, body)
            if command_name == scenario_tbb.BROADCAST_STOP:
                # stop 응답 직후 = 창 시작 **전**. 정지 직전의 in-flight terminal이
                # 여기 도착한다 — 과거 사실이므로 위반이 아니다.
                for record in before_window:
                    events.push(dict(record))
            return response

        endpoints.send = send
        original_sleep = clock.sleep

        def sleep(seconds):
            original_sleep(seconds)
            if seconds == scenario_tbb.QUIESCENCE_SECONDS:
                for record in in_window:
                    events.push(dict(record))

        clock.sleep = sleep
        client = ScenarioTbbClient(SESSION, endpoints.send,
                                   monotonic_ns=lambda: int(clock.now * 1e9))
        run = owner.run_tbb_replay(broadcaster_observer_declared=True,
                                   client=client, workload=RecordingWorkload(),
                                   manifest=manifest, events=events,
                                   monotonic=clock.monotonic, sleep=clock.sleep)
        return run

    def test_window_is_recorded_in_evidence_when_quiescent(self):
        run = self._run_with()
        observation = run.quiescence
        self.assertIsNotNone(observation, "관찰 창 evidence가 없다")
        self.assertEqual(observation["outcome"], "QUIESCENT")
        self.assertEqual(observation["window_seconds"],
                         scenario_tbb.QUIESCENCE_SECONDS)
        self.assertEqual(observation["broadcast_state"], "STOPPED")
        self.assertEqual(observation["pending_tx_at_window_start"], 0)
        self.assertEqual(observation["violating_events_in_window"], [])
        # 창 시작·종료가 실제로 기록됐고 창 길이가 9.6초다.
        span = (observation["ended_at_monotonic_ns"]
                - observation["started_at_monotonic_ns"])
        self.assertAlmostEqual(span / 1e9, scenario_tbb.QUIESCENCE_SECONDS,
                               places=6)
        self.assertTrue(run.reached("QUIESCENT"))
        self.assertIn("quiescence_observation", run.to_dict())

    def test_tbb_tx_before_the_window_is_ignored_but_preserved(self):
        past = {"event": scenario_tbb.SEQUENCE_TERMINAL_EVENT,
                "tx_request_id": "in-flight-at-stop"}
        run = self._run_with(before_window=[past])
        self.assertIsNone(run.reason_code, run.reason_code)
        self.assertTrue(run.reached("QUIESCENT"))
        observation = run.quiescence
        self.assertEqual(observation["outcome"], "QUIESCENT")
        self.assertEqual(
            [record["tx_request_id"]
             for record in observation["tbb_tx_events_before_window"]],
            ["in-flight-at-stop"],
            "창 시작 전 TBB TX는 무시하되 evidence에는 남아야 한다")
        self.assertEqual(observation["violating_events_in_window"], [])
        self.assertTrue(run.end_to_end_pass())

    def test_tbb_tx_inside_the_window_violates_and_is_preserved(self):
        stray = {"event": scenario_tbb.BROADCASTER_TX_EVENT,
                 "detail": "stray-in-window"}
        run = self._run_with(in_window=[stray])
        self.assertEqual(run.reason_code, "QUIESCENCE_VIOLATED")
        self.assertFalse(run.reached("QUIESCENT"))
        self.assertFalse(run.threshold_entered)
        observation = run.quiescence
        self.assertEqual(observation["outcome"], "QUIESCENCE_VIOLATED")
        self.assertEqual(
            [record["detail"]
             for record in observation["violating_events_in_window"]],
            ["stray-in-window"])
        self.assertEqual(run.exit_code(), 3)

    def test_unrelated_events_inside_the_window_do_not_violate(self):
        unrelated = [{"event": "service_published"},
                     {"event": "DATA_RECEIVED", "endpoint_id": "MASS-A"},
                     {"event": scenario_tbb.ADMISSION_TERMINAL_EVENT,
                      "endpoint_id": "MASS-A"}]
        run = self._run_with(in_window=unrelated)
        self.assertIsNone(run.reason_code, run.reason_code)
        self.assertEqual(run.quiescence["outcome"], "QUIESCENT")
        self.assertEqual(run.quiescence["violating_events_in_window"], [])
        self.assertTrue(run.reached("QUIESCENT"))

    def test_past_event_before_window_and_violation_inside_are_separated(self):
        run = self._run_with(
            before_window=[{"event": scenario_tbb.BROADCASTER_TX_EVENT, "detail": "past"}],
            in_window=[{"event": scenario_tbb.BROADCASTER_TX_EVENT, "detail": "inside"}])
        self.assertEqual(run.reason_code, "QUIESCENCE_VIOLATED")
        observation = run.quiescence
        self.assertEqual(
            [r["detail"] for r in observation["tbb_tx_events_before_window"]],
            ["past"])
        self.assertEqual(
            [r["detail"] for r in observation["violating_events_in_window"]],
            ["inside"])


class RepeatResumeContractTest(unittest.TestCase):
    """v1.1 — trial 2+는 recovery B에서 바로 재개한다."""

    def test_subsequent_trial_skips_auto_a_stop_and_baseline_b(self):
        run, endpoints, workload, _clock, _client = _build(
            subsequent_trial=True)
        self.assertTrue(run.end_to_end_pass(), run.reason_code)
        self.assertIn("RESUME_B_ACTIVE", run.states)
        self.assertNotIn("AUTO_A_ACTIVE", run.states)
        self.assertNotIn("AUTO_BROADCAST_STOPPED", run.states)
        self.assertNotIn("B_TX", run.states)
        commands = [row["command"] for row in endpoints.requests]
        self.assertNotIn(scenario_tbb.BROADCAST_STOP, commands)
        phases = [row["body"].get("phase") for row in endpoints.requests
                  if row["command"] == scenario_tbb.TX_SEQUENCE]
        self.assertEqual(["REPLAY_A", "RECOVERY_B"], phases)
        self.assertEqual(1, len(workload.calls))

    def test_subsequent_trial_namespaces_every_mutation(self):
        _run, endpoints, _workload, _clock, _client = _build(
            subsequent_trial=True)
        step_ids = [row["body"].get("step_id") for row in endpoints.requests
                    if row["command"] in scenario_tbb.MUTATIONS]
        self.assertTrue(step_ids)
        self.assertTrue(all(step.startswith("run-p3-trial-002-")
                            for step in step_ids), step_ids)

    def test_subsequent_trial_fails_before_tx_when_b_is_not_active(self):
        manifest = _manifest()
        clock = FakeClock()
        events = Events()
        a = corpus_entry(manifest, "A")
        endpoints = FakeEndpoints(
            manifest, events, clock,
            active_fingerprint=a["semantic_fingerprint"],
            active_version=a["bulletin_board_version"])
        client = ScenarioTbbClient(
            SESSION, endpoints.send,
            monotonic_ns=lambda: int(clock.now * 1e9))
        run = owner.run_tbb_replay(
            client=client, workload=RecordingWorkload(), manifest=manifest,
            events=events, monotonic=clock.monotonic, sleep=clock.sleep,
            broadcaster_observer_declared=True,
            trial_namespace="run-p3-trial-002", subsequent_trial=True)
        self.assertEqual("REPEAT_TRIAL_RESUME_B_MISMATCH", run.reason_code)
        self.assertEqual([], [r for r in endpoints.requests
                              if r["command"] in scenario_tbb.MUTATIONS])


if __name__ == "__main__":
    unittest.main()
