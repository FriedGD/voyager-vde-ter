"""1.x 결선 결함 반례시험 — A→B switch 미호출, AUTO_A 경합, quiescence, 창, recovery 안전성.

각 시험은 **수정 전 조건이 실패함**을 함께 보인다(부정 대조). 그래야 시험이 그 불변식을
실제로 재고 있다고 말할 수 있다.
"""

from __future__ import annotations

import ast
import importlib.util
import io
import sys
import unittest
from pathlib import Path

_VDETER_ROOT = Path(__file__).resolve().parents[2]
_REPO_ROOT = _VDETER_ROOT.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from vdeter.b210_system.control_plane import scenario_tbb  # noqa: E402

_OWNER_PATH = _REPO_ROOT / "apps" / "tbb_replay_scenario_controller.py"
_WORKLOAD_PATH = _REPO_ROOT / "apps" / "mass_roc_workload_controller.py"


def _load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


owner = _load(_OWNER_PATH, "tbb_owner_for_hardening")


# =============================================== 1.1 A→B switch 미호출

class AttackVariantCallsNoSwitchTest(unittest.TestCase):
    """공격 wrapper는 A→B switch 경로를 전혀 호출하지 않는다 (§5.6.2).

    owner module만 훑지 않는다 — 공격 variant wrapper의 **실제 호출 그래프**를 따라간다.
    """

    FORBIDDEN_NAMES = ("arm_tbb_switch", "tbb_switch_command", "tbb_arm_switch")
    FORBIDDEN_PREFIX = "tbb_switch"
    FORBIDDEN_MODULE = "vdeter.b210_system.control_plane.tbb_switch"

    def setUp(self):
        self.text = io.open(_WORKLOAD_PATH, encoding="utf-8").read()
        self.tree = ast.parse(self.text)

    def _function(self, class_name, method_name):
        for node in ast.walk(self.tree):
            if isinstance(node, ast.ClassDef) and node.name == class_name:
                for item in node.body:
                    if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)) \
                            and item.name == method_name:
                        return item
        self.fail(f"{class_name}.{method_name} 를 찾지 못했다")

    def _calls_in(self, node):
        names = set()
        for inner in ast.walk(node):
            if not isinstance(inner, ast.Call):
                continue
            func = inner.func
            if isinstance(func, ast.Name):
                names.add(func.id)
            elif isinstance(func, ast.Attribute):
                names.add(func.attr)
        return names

    def test_the_attack_wrapper_does_not_arm_the_switch(self):
        wrapper = self._function("_TbbWorkload", "run_sc_vde_006")
        called = self._calls_in(wrapper)
        for name in self.FORBIDDEN_NAMES:
            self.assertNotIn(name, called,
                             f"공격 wrapper가 {name}을 호출한다")
        offenders = sorted(n for n in called
                           if n.startswith(self.FORBIDDEN_PREFIX))
        self.assertEqual(offenders, [], f"공격 wrapper가 switch 호출: {offenders}")
        self.assertIn("run_sc_vde_006", called,
                      "공격 wrapper가 production run_sc_vde_006을 부르지 않는다")

    def test_the_owner_branch_does_not_reach_any_switch_symbol(self):
        """분기 함수 전체(`run_tbb_replay_scenario`)까지 따라간다."""
        for node in ast.walk(self.tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) \
                    and node.name == "run_tbb_replay_scenario":
                called = self._calls_in(node)
                offenders = sorted(
                    n for n in called
                    if n.startswith(self.FORBIDDEN_PREFIX)
                    or n in self.FORBIDDEN_NAMES)
                self.assertEqual(offenders, [], f"owner 분기가 switch 호출: {offenders}")
                return
        self.fail("run_tbb_replay_scenario 를 찾지 못했다")

    def test_the_owner_module_never_calls_or_imports_a_switch_symbol(self):
        """docstring이 금지 사항을 **서술**하는 것은 위반이 아니다 — AST로 본다."""
        tree = ast.parse(io.open(_OWNER_PATH, encoding="utf-8").read())
        imported, called = set(), set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                imported.add(node.module or "")
                imported.update(alias.name for alias in node.names)
            elif isinstance(node, ast.Call):
                func = node.func
                if isinstance(func, ast.Name):
                    called.add(func.id)
                elif isinstance(func, ast.Attribute):
                    called.add(func.attr)
        offenders = sorted(
            n for n in called | imported
            if n.startswith(self.FORBIDDEN_PREFIX) or n in self.FORBIDDEN_NAMES)
        self.assertEqual(offenders, [], f"owner가 switch symbol 사용: {offenders}")
        self.assertFalse([n for n in imported
                          if n.startswith(self.FORBIDDEN_MODULE)])

    def test_the_normal_sc_vde_006_path_still_arms(self):
        """정상 경로의 기존 동작은 바뀌지 않았다 (부정 대조)."""
        for node in ast.walk(self.tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) \
                    and node.name == "run_scenarios":
                self.assertIn("arm_tbb_switch", self._calls_in(node),
                              "정상 SC-VDE-006 경로에서 arm_tbb_switch가 사라졌다")
                return
        self.fail("run_scenarios 를 찾지 못했다")


# =============================================== 1.2 AUTO_A 경합

class _SnapshotClient:
    """`active_snapshot()`만 제공한다. 반복 admission을 시각으로 모사한다."""

    def __init__(self, fingerprint, version, *, received_at_sequence,
                 raises=()):
        self.fingerprint = fingerprint
        self.version = version
        self._received = list(received_at_sequence)
        self.calls = 0
        #: 이 호출 번호(0부터)에서 production client가 낼 거부 reason_code.
        self.raises = dict(raises)

    def active_snapshot(self):
        reason = self.raises.get(self.calls)
        if reason is not None:
            self.calls += 1
            raise scenario_tbb.ScenarioTbbError(reason, "거부된 표본")
        value = self._received[min(self.calls, len(self._received) - 1)]
        self.calls += 1
        return {
            "selection_policy": "received_at",
            "active_fingerprint": self.fingerprint,
            "bulletin_board_version": self.version,
            "received_at_utc_ns": value,
            "observed_at_monotonic_ns": self.calls * 1_000_000,
            "endpoint_lifecycle": "RUNNING",
        }


class _Clock:
    def __init__(self):
        self.now = 0.0

    def monotonic(self):
        return self.now

    def sleep(self, seconds):
        self.now += float(seconds)


def _sequencer(client, clock, *, manifest=None):
    import types

    sequencer = object.__new__(owner._Sequencer)
    sequencer.client = client
    sequencer.monotonic = clock.monotonic
    sequencer.sleep = clock.sleep
    sequencer.trace = None
    sequencer.snapshot_interval = owner.SNAPSHOT_INTERVAL_SECONDS
    sequencer.run = owner.TbbReplayRun()
    sequencer.broadcaster_observer_declared = True
    #: production `__init__`이 잡는 quiescence 창의 경계 기준. 정지 단계를 지나기
    #: 전에는 `None`이며, 그때는 observer event 전부를 위반으로 센다 (fail-closed).
    sequencer._fragments_at_stop = None
    sequencer._inbox = []
    sequencer.events = types.SimpleNamespace(drain=lambda: [])
    return sequencer


class AutoAStabilizationTest(unittest.TestCase):
    """반복 A admission이 있어도 상한 안에서 안정된 쌍을 찾는다."""

    FP = "a" * 64

    def test_a_stable_pair_is_found_immediately_when_nothing_re_arrives(self):
        clock = _Clock()
        client = _SnapshotClient(self.FP, 1, received_at_sequence=[100, 100])
        sequencer = _sequencer(client, clock)
        self.assertTrue(sequencer._confirm_active(self.FP, 1, label="AUTO_A"))
        record = sequencer.run.active_stabilization[-1]
        self.assertEqual(record["outcome"], "STABLE")
        self.assertEqual(record["attempts"], 2)

    def test_a_stale_sample_is_re_observed_within_the_cap(self):
        """`STALE_SNAPSHOT`은 표본 하나를 버릴 뿐이다 — 상한 안에서 다시 관찰한다.

        왕복이 한 번 느렸다고 run을 죽이지 않는다. 대신 그 표본을 쓰지 않고, 거부 사실을
        evidence에 남기고 다음 간격을 기다린다.
        """
        clock = _Clock()
        client = _SnapshotClient(self.FP, 1, received_at_sequence=[100, 100],
                                 raises={0: "STALE_SNAPSHOT"})
        sequencer = _sequencer(client, clock)
        self.assertTrue(sequencer._confirm_active(self.FP, 1, label="AUTO_A"))
        record = sequencer.run.active_stabilization[-1]
        self.assertEqual(record["outcome"], "STABLE")
        rejected = [item for item in sequencer.run.active_history
                    if item.get("rejected")]
        self.assertEqual(len(rejected), 1)
        self.assertEqual(rejected[0]["rejected"], "STALE_SNAPSHOT")

    def test_repeated_stale_samples_end_in_a_recorded_timeout(self):
        """상한까지 계속 stale이면 통과시키지 않고 timeout으로 남긴다."""
        clock = _Clock()
        client = _SnapshotClient(
            self.FP, 1, received_at_sequence=[100],
            raises={index: "STALE_SNAPSHOT" for index in range(200)})
        sequencer = _sequencer(client, clock)
        self.assertFalse(sequencer._confirm_active(self.FP, 1, label="AUTO_A"))
        self.assertEqual(sequencer.run.active_stabilization[-1]["outcome"],
                         "STABILIZATION_TIMEOUT")
        self.assertGreaterEqual(clock.now, owner.ACTIVE_STABILIZATION_SECONDS)

    def test_a_clock_generation_change_is_not_retried(self):
        """구조적 거부는 재시도하지 않는다 — 원인을 그대로 남기고 멈춘다."""
        clock = _Clock()
        client = _SnapshotClient(
            self.FP, 1, received_at_sequence=[100, 100],
            raises={0: "SNAPSHOT_CLOCK_GENERATION_CHANGED"})
        sequencer = _sequencer(client, clock)
        self.assertFalse(sequencer._confirm_active(self.FP, 1, label="AUTO_A"))
        self.assertEqual(sequencer.run.reason_code,
                         "SNAPSHOT_CLOCK_GENERATION_CHANGED")
        self.assertEqual(client.calls, 1, "거부 후에도 다시 조회했다")
        self.assertEqual(sequencer.run.active_stabilization, [])

    def test_a_higher_priority_candidate_is_not_retried(self):
        clock = _Clock()
        client = _SnapshotClient(
            self.FP, 1, received_at_sequence=[100, 100],
            raises={0: "HIGHER_PRIORITY_CANDIDATE_PRESENT"})
        sequencer = _sequencer(client, clock)
        self.assertFalse(sequencer._confirm_active(self.FP, 1, label="AUTO_A"))
        self.assertEqual(sequencer.run.reason_code,
                         "HIGHER_PRIORITY_CANDIDATE_PRESENT")
        self.assertEqual(client.calls, 1)

    def test_a_stable_pair_requires_two_distinct_observations(self):
        """같은 관측을 두 번 받으면 안정화로 세지 않는다.

        endpoint가 cache된 응답을 두 번 주면 "연속 두 번 같다"가 아무것도 증명하지
        못한다. 그래서 endpoint monotonic이 전진한 쌍만 STABLE이다.
        """
        clock = _Clock()

        class _FrozenObservationClient(_SnapshotClient):
            def active_snapshot(self):
                snapshot = super().active_snapshot()
                # 관측 시각이 전진하지 않는다 — 같은 표본을 다시 준 셈이다.
                snapshot["observed_at_monotonic_ns"] = 5_000_000
                return snapshot

        client = _FrozenObservationClient(self.FP, 1,
                                          received_at_sequence=[100])
        sequencer = _sequencer(client, clock)
        self.assertFalse(sequencer._confirm_active(self.FP, 1, label="AUTO_A"))
        self.assertEqual(sequencer.run.active_stabilization[-1]["outcome"],
                         "STABILIZATION_TIMEOUT")

    def test_a_repeated_admission_between_snapshots_restarts_the_pair(self):
        """9.6초마다 재수신되는 조건 — 경계를 snapshot 사이에 넣는다."""
        clock = _Clock()
        # 2.4초 간격 조회에서 네 번째부터 새 received_at으로 안정된다.
        client = _SnapshotClient(
            self.FP, 1, received_at_sequence=[100, 200, 300, 300, 300])
        sequencer = _sequencer(client, clock)
        self.assertTrue(sequencer._confirm_active(self.FP, 1, label="AUTO_A"))
        record = sequencer.run.active_stabilization[-1]
        self.assertEqual(record["outcome"], "STABLE")
        self.assertGreaterEqual(record["attempts"], 4)
        self.assertLessEqual(clock.now, owner.ACTIVE_STABILIZATION_SECONDS)

    def test_endless_re_admission_times_out_and_keeps_evidence(self):
        """부정 대조: 계속 갱신되면 상한에서 실패하고 마지막 snapshot을 남긴다."""
        clock = _Clock()
        client = _SnapshotClient(
            self.FP, 1, received_at_sequence=list(range(1, 400)))
        sequencer = _sequencer(client, clock)
        self.assertFalse(sequencer._confirm_active(self.FP, 1, label="AUTO_A"))
        record = sequencer.run.active_stabilization[-1]
        self.assertEqual(record["outcome"], "STABILIZATION_TIMEOUT")
        self.assertEqual(len(record["last_snapshots"]), 2)
        self.assertGreaterEqual(clock.now, owner.ACTIVE_STABILIZATION_SECONDS)

    def test_a_wrong_fingerprint_never_stabilizes(self):
        clock = _Clock()
        client = _SnapshotClient("b" * 64, 1, received_at_sequence=[5, 5])
        sequencer = _sequencer(client, clock)
        self.assertFalse(sequencer._confirm_active(self.FP, 1, label="AUTO_A"))

    def test_the_interval_is_at_least_one_tdma_frame(self):
        clock = _Clock()
        client = _SnapshotClient(self.FP, 1, received_at_sequence=[7, 7])
        sequencer = _sequencer(client, clock)
        sequencer._confirm_active(self.FP, 1, label="AUTO_A")
        self.assertGreaterEqual(clock.now, owner.SNAPSHOT_INTERVAL_SECONDS)


# =============================================== 1.3 quiescence

class QuiescenceObservationTest(unittest.TestCase):
    """관측 결선이 없으면 `QUIESCENT`를 주장하지 않는다."""

    def test_the_phantom_event_names_are_gone(self):
        """production emitter가 없던 두 이름은 판정 목록에서 빠졌다."""
        self.assertNotIn("TBB_BROADCAST_TERMINAL", scenario_tbb.TBB_TX_EVENTS)
        self.assertNotIn("TBB_SEQUENCE_TX_STARTED", scenario_tbb.TBB_TX_EVENTS)
        self.assertIn(scenario_tbb.BROADCASTER_TX_EVENT,
                      scenario_tbb.TBB_TX_EVENTS)

    def test_the_broadcaster_event_has_a_real_production_emitter(self):
        """이름을 내는 production 코드가 실제로 있다 (grep 0건이던 문제)."""
        launcher = io.open(
            _VDETER_ROOT / "apps" / "endpoint_launcher.py", encoding="utf-8"
        ).read()
        self.assertIn("BROADCASTER_TX_EVENT", launcher)
        self.assertIn("tbb_broadcast_report", launcher)
        self.assertIn("fragments_transmitted", launcher)

    def test_is_broadcaster_tx_event_matches_only_that_name(self):
        self.assertTrue(scenario_tbb.is_broadcaster_tx_event(
            {"event": scenario_tbb.BROADCASTER_TX_EVENT}))
        self.assertFalse(scenario_tbb.is_broadcaster_tx_event(
            {"event": scenario_tbb.SEQUENCE_TERMINAL_EVENT}))
        self.assertFalse(scenario_tbb.is_broadcaster_tx_event(None))

    def test_ready_record_declares_the_observer(self):
        self.assertEqual(scenario_tbb.BROADCASTER_OBSERVER_FIELD,
                         "broadcaster_tx_observer")


# =============================================== 1.4 관찰 창

class AdmissionWindowTest(unittest.TestCase):
    """같은 corpus B digest를 phase별 창으로 구분한다."""

    DIGEST = "d" * 64

    def _sequencer_with_inbox(self, records):
        import types

        clock = _Clock()
        sequencer = _sequencer(None, clock)
        sequencer.events = types.SimpleNamespace(drain=lambda: [])
        sequencer._inbox = list(records)
        return sequencer, clock

    def _admission(self, observed_at):
        return {
            "event": scenario_tbb.ADMISSION_TERMINAL_EVENT,
            "endpoint_id": "MASS-A",
            "board_fingerprint": "f" * 64,
            "bulletin_board_version": 2,
            "sequence_sha256": self.DIGEST,
            "received_at_utc_ns": 5,
            "admission_outcome": "ACCEPTED",
            "reason_code": None,
            "observed_at_monotonic_ns": observed_at,
        }

    def test_an_admission_before_the_window_is_not_attributed(self):
        """부정 대조: 창 이전 동일 digest event는 소비되지 않는다."""
        sequencer, _clock = self._sequencer_with_inbox([self._admission(10)])
        with self.assertRaises(scenario_tbb.ScenarioTbbError) as caught:
            sequencer._await_admission(self.DIGEST, phase="RECOVERY_B",
                                       watermark_monotonic_ns=1_000)
        self.assertEqual(caught.exception.reason_code,
                         "VERIFIED_RECEPTION_MISSING")
        reasons = [item["reason_code"] for item in sequencer.run.unattributed]
        self.assertIn("ADMISSION_BEFORE_WINDOW", reasons)

    def test_an_admission_after_the_window_is_attributed(self):
        sequencer, _clock = self._sequencer_with_inbox([self._admission(2_000)])
        admitted = sequencer._await_admission(
            self.DIGEST, phase="RECOVERY_B", watermark_monotonic_ns=1_000)
        self.assertEqual(admitted["sequence_sha256"], self.DIGEST)

    def test_a_missing_monotonic_stamp_is_refused(self):
        record = self._admission(0)
        record["observed_at_monotonic_ns"] = None
        sequencer, _clock = self._sequencer_with_inbox([record])
        with self.assertRaises(scenario_tbb.ScenarioTbbError):
            sequencer._await_admission(self.DIGEST, phase="RECOVERY_B",
                                       watermark_monotonic_ns=1_000)


# =============================================== 1.5 recovery 안전성

class RecoverySafetyTest(unittest.TestCase):
    """replay 상태를 모르면 recovery TX를 추가하지 않는다."""

    def _sequencer_with_run(self, *, terminal, pending, quiescence):
        """replay 실패 후 상태를 만든다.

        `quiescence`는 이제 **replay 실패 이후 새로 관찰하는** 창의 결과다. stop 시점의
        과거 창을 재사용하지 않으므로, 관측 결선 선언과 inbox로 그 결과를 만든다.
        """
        clock = _Clock()
        sequencer = _sequencer(None, clock)
        sequencer.run.transmissions.append({
            "phase": "REPLAY_A", "sequence_terminal": terminal,
            "pending_fragments": pending})
        if quiescence == "QUIESCENCE_OBSERVER_UNAVAILABLE":
            sequencer.broadcaster_observer_declared = False
        elif quiescence == "QUIESCENCE_VIOLATED":
            sequencer._inbox = [
                {"event": scenario_tbb.BROADCASTER_TX_EVENT}]
        return sequencer

    def test_terminal_and_zero_pending_and_quiescent_is_safe(self):
        sequencer = self._sequencer_with_run(
            terminal="SEQUENCE_TX_COMPLETED", pending=0, quiescence="QUIESCENT")
        self.assertTrue(sequencer._recovery_is_safe())
        self.assertIsNone(sequencer.run.recovery_safety["reason_code"])

    def test_unknown_terminal_is_not_safe(self):
        sequencer = self._sequencer_with_run(
            terminal=None, pending=0, quiescence="QUIESCENT")
        self.assertFalse(sequencer._recovery_is_safe())
        self.assertEqual(sequencer.run.recovery_safety["reason_code"],
                         "REPLAY_TERMINAL_UNKNOWN")

    def test_pending_fragments_are_not_safe(self):
        sequencer = self._sequencer_with_run(
            terminal="PARTIAL_TX_FAILED", pending=2, quiescence="QUIESCENT")
        self.assertFalse(sequencer._recovery_is_safe())
        self.assertEqual(sequencer.run.recovery_safety["reason_code"],
                         "REPLAY_PENDING_FRAGMENTS")

    def test_unobserved_quiescence_is_not_safe(self):
        sequencer = self._sequencer_with_run(
            terminal="SEQUENCE_TX_COMPLETED", pending=0,
            quiescence="QUIESCENCE_OBSERVER_UNAVAILABLE")
        self.assertFalse(sequencer._recovery_is_safe())
        self.assertEqual(sequencer.run.recovery_safety["reason_code"],
                         "POST_FAILURE_QUIESCENCE_NOT_OBSERVED")

    def test_no_replay_acceptance_is_not_safe(self):
        clock = _Clock()
        sequencer = _sequencer(None, clock)
        sequencer.run.quiescence = {"outcome": "QUIESCENT"}
        self.assertFalse(sequencer._recovery_is_safe())
        self.assertEqual(sequencer.run.recovery_safety["reason_code"],
                         "REPLAY_TX_NOT_ACCEPTED")


if __name__ == "__main__":
    unittest.main()
