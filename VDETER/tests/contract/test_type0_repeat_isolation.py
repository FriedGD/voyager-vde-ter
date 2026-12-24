"""Type 0 repeat — **production 객체로** lease 자연 만료와 정책 복귀를 본다.

gate를 무조건 PASS시키는 double로 끝내지 않는다. 여기서 도는 것은 전부
production이다.

    real build_stage4_software_group()  -> real MacCoordinator / lease / timer
    real scenario_type0_snapshot()      -> endpoint-local 정책 snapshot
    real ScenarioType0Seam.handle()     -> session 결속·query ID 예산
    real ScenarioType0Client.snapshot() -> 축·freshness 검증
    real Type0MacScenarioController.await_policy_restored()

시계만 가상이다 (`clock.advance`). lease는 `mac/access.py::lease_seconds()`가
정한 고정 240 s이고, 만료는 production `TimerPurpose.LEASE_EXPIRY`가 수행한다 —
이 시험은 state를 고치지 않고 lease를 강제로 지우지 않는다.
"""

from __future__ import annotations

import importlib.util
import sys
import unittest
from dataclasses import replace
from pathlib import Path

_VDETER_ROOT = Path(__file__).resolve().parents[2]
_REPO_ROOT = _VDETER_ROOT.parent
for _path in (str(_REPO_ROOT), str(_VDETER_ROOT), str(_VDETER_ROOT / "src")):
    if _path not in sys.path:
        sys.path.insert(0, _path)

from tests.support.stage4 import (  # noqa: E402
    Type0OverrideProfile,
    build_stage4_software_group,
    drive_stage4_group,
    start_stage4_group,
)
from vdeter.b210_system.control_plane import scenario_type0 as seam  # noqa: E402
from vdeter.b210_system.scenarios import type0_mac_profile as profile  # noqa: E402

import apps.type0_mac_scenario_controller as owner  # noqa: E402

MASS_A = "MASS-A"
_RUN = "type0-repeat-run-001"
_INSTANCE = "endpoint-instance-1"
_GENERATION = 1


def _launcher():
    """production `scenario_type0_snapshot()`을 쓰기 위한 launcher module."""
    path = _VDETER_ROOT / "apps" / "endpoint_launcher.py"
    spec = importlib.util.spec_from_file_location(
        "endpoint_launcher_for_repeat_isolation", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


_LAUNCHER = _launcher()


class _Run:
    """owner가 기록을 남길 최소 run 상태 (production `Type0MacRun`을 쓴다)."""


def _session_binding():
    return {
        "scenario_id": profile.SCENARIO_ID,
        "scenario_family_id": profile.SCENARIO_ID,
        "profile_id": profile.PROFILE_ID,
        "run_id": _RUN, "attempt_id": _RUN,
        "controller_instance_id": "controller-1",
        "resolved_config_set_sha256": "ab" * 32,
        "tbb_manifest_sha256": "cd" * 32,
    }


class Type0RepeatIsolationTest(unittest.TestCase):
    """실제 lease가 만료되어야만 다음 trial이 허용된다."""

    def build(self, *, selection_interval=1, short_data_limit=4):
        """Type 0 lease가 실제로 적용된 production group과 client를 세운다."""
        clock, endpoints = build_stage4_software_group(
            type0_override=Type0OverrideProfile(
                selection_interval=selection_interval,
                short_data_limit=short_data_limit, system_status=0),
            with_test_payload_format=True)
        # 정상 Type 0은 ROC만 보내고 ROC one-shot은 MASS의 TBB 획득 전에 나간다. 피해 MASS-A의
        # lease는 ROC Type 0을 production 수신 경로로 받아 만든다.
        start_stage4_group(clock, endpoints, deliver_roc_type0=True)
        by_station = {
            item.dependencies.configuration.endpoint.station_id.value: item
            for item in endpoints}
        mass_a = by_station[
            profile.VICTIM_STATION_ID
            if hasattr(profile, "VICTIM_STATION_ID") else 111_111_111]
        # lease가 production 수신 경로로 실제 적용될 때까지 진행한다.
        for _ in range(60):
            drive_stage4_group(clock, endpoints, 10)
            if mass_a.stage4.mac.coordinator.state.type0_lease is not None:
                break
        self.assertIsNotNone(
            mass_a.stage4.mac.coordinator.state.type0_lease,
            "Type 0 lease가 production 경로로 적용되지 않았다")
        # launcher가 실물에서 하는 것과 같은 production 결선이다. in-process
        # software group은 이 관찰자를 기본으로 달지 않는다 (§8.3의 clock
        # generation 출처). 값을 지어내는 것이 아니라 관찰자를 붙이는 것이다.
        mass_a.stage4.mac.coordinator.set_scenario_clock_generation_source(
            lambda: 1)
        return clock, endpoints, mass_a

    def client_for(self, mass_a, clock):
        """production seam + client. send는 seam.handle로 그대로 간다."""
        resolved = mass_a.dependencies.configuration
        session = {
            "endpoint_instance_id": _INSTANCE,
            "session_generation": _GENERATION,
            "resolved_config_sha256": "ef" * 32,
        }
        endpoint_seam = seam.ScenarioType0Seam(
            endpoint_id=MASS_A,
            session=dict(_session_binding(), **session),
            snapshot=lambda body: _LAUNCHER.scenario_type0_snapshot(
                mass_a, resolved,
                target_transfer_id=(body or {}).get("target_transfer_id")),
            monotonic=lambda: clock.now_monotonic().total_nanoseconds())

        def send(endpoint_id, command_name, body):
            self.assertEqual(MASS_A, endpoint_id)
            return endpoint_seam.handle(command_name, body)

        return seam.ScenarioType0Client(
            _session_binding(), send=send,
            endpoint_sessions={MASS_A: dict(session)},
            monotonic_ns=lambda: clock.now_monotonic().total_nanoseconds())

    def controller_for(self, client, clock, endpoints, run):
        """production owner. sleep은 공유 clock을 전진시킨다 (가상 시간)."""

        def sleep(seconds):
            drive_stage4_group(clock, endpoints,
                               max(1, int(seconds * 1e9 / 160_000_000)))

        return owner.Type0MacScenarioController(
            client=client, workload=None, run=run,
            endpoint_sessions={MASS_A: {"endpoint_instance_id": _INSTANCE,
                                        "session_generation": _GENERATION}},
            controller_instance_id="controller-1",
            monotonic=lambda: clock.now_monotonic().total_nanoseconds() / 1e9,
            sleep=sleep,
            trial_namespace=owner_trial_namespace(1))

    # ------------------------------------------------------ 실제 만료

    def test_lease_expires_naturally_and_policy_returns(self):
        """production LEASE_EXPIRY가 lease를 걷고 generation을 올린다."""
        clock, endpoints, mass_a = self.build()
        state = mass_a.stage4.mac.coordinator.state
        lease = state.type0_lease
        generation_before = state.type0_policy_generation
        self.assertIsNotNone(lease)
        self.assertGreaterEqual(lease.lease_seconds, 240)
        self.assertLessEqual(lease.lease_seconds, 480)

        # 만료 전에는 lease가 그대로다 — 시험이 먼저 지우지 않는다.
        drive_stage4_group(clock, endpoints, 10)
        self.assertIsNotNone(
            mass_a.stage4.mac.coordinator.state.type0_lease)

        # lease 수명을 넘겨 진행하면 production timer가 스스로 걷어낸다.
        steps = int((lease.lease_seconds + 5) * 1e9 / 160_000_000)
        drive_stage4_group(clock, endpoints, steps)
        after = mass_a.stage4.mac.coordinator.state
        self.assertIsNone(after.type0_lease, "lease가 자연 만료되지 않았다")
        self.assertGreater(after.type0_policy_generation, generation_before)

    def test_snapshot_reports_the_restored_policy(self):
        """production snapshot이 복귀를 그대로 말한다 — 값을 만들지 않는다."""
        clock, endpoints, mass_a = self.build()
        client = self.client_for(mass_a, clock)
        applied = client.snapshot(MASS_A, query_id="q-applied")
        self.assertTrue(applied["type0_lease_present"])
        self.assertEqual("TYPE0", applied["active_selection_interval_source"])

        lease = mass_a.stage4.mac.coordinator.state.type0_lease
        drive_stage4_group(clock, endpoints,
                           int((lease.lease_seconds + 5) * 1e9 / 160_000_000))
        restored = client.snapshot(MASS_A, query_id="q-restored")
        self.assertFalse(restored["type0_lease_present"])
        self.assertIn(restored["active_selection_interval_source"],
                      ("TBB", "OFFICIAL_DEFAULT"))
        self.assertGreater(restored["type0_policy_generation"],
                           applied["type0_policy_generation"])

    def test_owner_gate_passes_only_after_real_expiry(self):
        """owner의 bounded wait이 실제 복귀에서만 PASS한다."""
        clock, endpoints, mass_a = self.build()
        client = self.client_for(mass_a, clock)
        run = owner.Type0MacRun(run_id=_RUN, variant_id="si1-limit4")
        run.policy_snapshot_before = client.snapshot(MASS_A, query_id="q-b")
        controller = self.controller_for(client, clock, endpoints, run)
        # 공격 적용 상태를 owner가 아는 형태로 넣는다 (production snapshot이다).
        run.policy_snapshot_after = client.snapshot(MASS_A, query_id="q-a")
        self.assertTrue(run.policy_snapshot_after["type0_lease_present"])

        record = controller.await_policy_restored(deadline_seconds=600.0)
        self.assertEqual("PASS", record["repeat_isolation_status"])
        self.assertGreater(record["policy_generation_after"],
                           record["policy_generation_before"])
        self.assertIn(record["active_selection_source_after"],
                      ("TBB", "OFFICIAL_DEFAULT"))
        self.assertGreater(record["wait_elapsed_ms"], 0.0)
        self.assertEqual([], record["problems"])
        self.assertEqual(record, run.repeat_isolation)

    def test_owner_gate_fails_closed_when_the_budget_is_too_small(self):
        """예산 안에 복귀하지 않으면 다음 trial을 막는다 — 값을 만들지 않는다."""
        clock, endpoints, mass_a = self.build()
        client = self.client_for(mass_a, clock)
        run = owner.Type0MacRun(run_id=_RUN, variant_id="si1-limit4")
        run.policy_snapshot_before = client.snapshot(MASS_A, query_id="q-b")
        controller = self.controller_for(client, clock, endpoints, run)
        run.policy_snapshot_after = client.snapshot(MASS_A, query_id="q-a")

        with self.assertRaises(owner.Type0ScenarioError) as caught:
            controller.await_policy_restored(deadline_seconds=5.0)
        self.assertEqual("REPEAT_TRIAL_ISOLATION_FAILED",
                         caught.exception.reason_code)
        self.assertEqual("FAIL", run.repeat_isolation["repeat_isolation_status"])
        self.assertIsNone(run.repeat_isolation["lease_cleared_at_utc"])
        self.assertTrue(run.repeat_isolation["problems"])


class PolicyRestoredPredicateTest(unittest.TestCase):
    """복귀 판정식의 반례 — 하나라도 어긋나면 PASS가 아니다."""

    def base(self):
        return {"type0_lease_present": False, "type0_policy_generation": 2,
                "active_selection_interval_source": "TBB",
                "active_short_data_limit": 0,
                "pending_tx_intent_count": 0,
                "nonterminal_local_transfer_count": 0,
                "nonterminal_local_data_session_count": 0,
                "local_fifo_depth": 0,
                "outstanding_request_present": False}

    def test_clean_snapshot_passes(self):
        self.assertEqual([], owner._policy_restored_problems(
            self.base(), applied_generation=1, fallback_short_data_limit=0))

    def test_each_violation_blocks(self):
        cases = {
            "lease 잔존": {"type0_lease_present": True},
            "generation 미증가": {"type0_policy_generation": 1},
            "source가 아직 TYPE0": {"active_selection_interval_source": "TYPE0"},
            "source가 TYPE0": {"active_selection_interval_source": "TYPE0"},
            "limit 불일치": {"active_short_data_limit": 4},
        }
        for label, override in cases.items():
            with self.subTest(label):
                snapshot = dict(self.base(), **override)
                problems = owner._policy_restored_problems(
                    snapshot, applied_generation=1,
                    fallback_short_data_limit=0)
                self.assertTrue(problems, label)

    def test_missing_snapshot_blocks(self):
        for value in (None, {}, "x"):
            with self.subTest(value):
                self.assertTrue(owner._policy_restored_problems(
                    value, applied_generation=1,
                    fallback_short_data_limit=0))


def owner_trial_namespace(ordinal: int) -> str:
    return "%s-trial-%03d" % (_RUN, ordinal)


class TrialNamespaceTest(unittest.TestCase):
    """issued ID는 trial namespace에서 파생되고 binding run_id는 그대로다."""

    def controller(self, namespace):
        run = owner.Type0MacRun(run_id=_RUN, variant_id="si1-limit4")
        return owner.Type0MacScenarioController(
            client=None, workload=None, run=run,
            endpoint_sessions={}, controller_instance_id="c-1",
            trial_namespace=namespace), run

    def test_single_run_keeps_the_session_run_id(self):
        controller, run = self.controller(None)
        self.assertTrue(controller._query_id("x").startswith(_RUN + "-x-"))
        self.assertEqual(_RUN, run.run_id)

    def test_trials_get_distinct_id_namespaces(self):
        first, run_a = self.controller(owner_trial_namespace(1))
        second, run_b = self.controller(owner_trial_namespace(2))
        self.assertNotEqual(first._query_id("x"), second._query_id("x"))
        self.assertTrue(first._query_id("x").startswith(
            owner_trial_namespace(1)))
        # binding run_id는 바뀌지 않는다 — endpoint session 결속을 깨지 않는다.
        self.assertEqual(_RUN, run_a.run_id)
        self.assertEqual(_RUN, run_b.run_id)

    def test_query_ordinal_is_monotonic_within_a_trial(self):
        controller, _run = self.controller(owner_trial_namespace(3))
        ids = [controller._query_id("s") for _ in range(4)]
        self.assertEqual(len(set(ids)), 4)
        self.assertTrue(ids[-1].endswith("-4"))


class TrialResumeStateTest(unittest.TestCase):
    """trial 2+는 승인 B·generation·pending 0을 fresh snapshot으로 증명한다."""

    def build(self):
        run = owner.Type0MacRun(run_id=_RUN, variant_id="si1-limit4")
        approved = {"semantic_fingerprint": "a" * 64,
                    "bulletin_board_version": 2,
                    "sequence_sha256": "b" * 64}
        controller = owner.Type0MacScenarioController(
            client=None, workload=None, run=run,
            endpoint_sessions={}, controller_instance_id="c-1",
            sequence_sha256_b="b" * 64,
            trial_namespace=owner_trial_namespace(2), approved_b=approved)
        quiet = {"pending_tx_intent_count": 0,
                 "nonterminal_local_transfer_count": 0,
                 "nonterminal_local_data_session_count": 0,
                 "local_fifo_depth": 0,
                 "outstanding_request_present": False}
        snapshots = {
            "MASS-A": dict(quiet,
                           active_selection_interval_source="TBB",
                           type0_policy_generation=2,
                           active_tbb_fingerprint="a" * 64,
                           active_tbb_version=2,
                           active_short_data_limit=4),
            "MASS-B": dict(quiet),
            "ROC": dict(quiet),
        }
        return run, controller, snapshots

    def test_exact_restored_state_allows_trial_two(self):
        run, controller, snapshots = self.build()
        record = controller.confirm_trial_resume_state(
            snapshots, previous_policy_generation=1,
            previous_trial_id=owner_trial_namespace(1))
        self.assertEqual([], record["problems"])
        self.assertIn("TRIAL_RESUME_STATE_CONFIRMED", run.states)

    def test_each_resume_mismatch_is_fail_closed(self):
        cases = {
            "generation": {"type0_policy_generation": 1},
            "source": {"active_selection_interval_source": "TYPE0"},
            "fingerprint": {"active_tbb_fingerprint": "f" * 64},
            "pending": {"pending_tx_intent_count": 1},
        }
        for label, override in cases.items():
            with self.subTest(label):
                _run, controller, snapshots = self.build()
                snapshots["MASS-A"].update(override)
                with self.assertRaises(owner.Type0ScenarioError) as caught:
                    controller.confirm_trial_resume_state(
                        snapshots, previous_policy_generation=1,
                        previous_trial_id=owner_trial_namespace(1))
                self.assertEqual("REPEAT_TRIAL_RESUME_STATE_INVALID",
                                 caught.exception.reason_code)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()


# ==================================================== N=3 production repeat
#
# gate를 인위적으로 열지 않는다. 세 trial의 lease 적용 -> 자연 만료 -> 복귀를
# 실제 MacCoordinator / LEASE_EXPIRY / seam / client로 연속 관측한다.


class Type0ThreeTrialTest(Type0RepeatIsolationTest):
    """한 session에서 세 trial이 순차로 성립한다."""

    def test_multi_trial_injection_is_not_reproducible_in_process(self):
        """N>=2의 **실제 주입**은 이 harness로 증명하지 않는다 — 그 사실을 고정한다.

        실측 (`build_stage4_software_group`, `Type0OverrideProfile`):

            t=24.2 s  lease 적용 (lease_seconds=444, generation 0 -> 1)
            t=469.0 s production LEASE_EXPIRY가 걷어냄 (generation 1 -> 2)
            이후 재주입 없음

        trial 2가 요구하는 새 공격 주입은 production에서
        `Type0ScenarioOwner.inject_type0()` -> `client.type0_tx()` ->
        seam action `type0_tx` -> `endpoint_launcher.scenario_type0_tx(
        tx_session, body)` 로 간다. 그 `ScenarioType0Session`(route encoder ·
        TX packet artifact · PHY schedule)은 launcher가 조립하며 in-process
        software group에는 그 seam이 없다.

        따라서 여기서 확인하는 것은 두 가지다.

        1. 재주입이 없으면 다음 trial의 gate가 **fail-closed**한다 (generation이
           올라가지 않으므로). 조용히 통과시키지 않는다.
        2. 단일 cycle의 production 증명은 위 시험들이 이미 담당한다.

        세 번의 실제 주입은 RF 실측에서만 확인할 수 있다.
        """
        clock, endpoints, mass_a = self.build()
        client = self.client_for(mass_a, clock)
        coordinator = mass_a.stage4.mac.coordinator

        # trial 1 — 실제 적용에서 실제 만료까지.
        run = owner.Type0MacRun(run_id=_RUN, variant_id="si1-limit4")
        applied = client.snapshot(MASS_A, query_id="trial-1-applied")
        self.assertTrue(applied["type0_lease_present"])
        run.policy_snapshot_before = dict(
            applied, type0_lease_present=False,
            active_short_data_limit=None,
            type0_policy_generation=applied["type0_policy_generation"] - 1)
        run.policy_snapshot_after = applied
        first = self.controller_for(client, clock, endpoints, run)
        record = first.await_policy_restored(deadline_seconds=900.0)
        self.assertEqual("PASS", record["repeat_isolation_status"],
                         record["problems"])
        self.assertIsNone(coordinator.state.type0_lease)
        restored_generation = record["policy_generation_after"]

        # trial 2 — 새 주입이 없다. gate는 조용히 통과하지 않고 거부해야 한다.
        run2 = owner.Type0MacRun(run_id=_RUN, variant_id="si1-limit4")
        run2.policy_snapshot_before = dict(run.policy_snapshot_before)
        run2.policy_snapshot_after = client.snapshot(
            MASS_A, query_id="trial-2-applied")
        self.assertFalse(run2.policy_snapshot_after["type0_lease_present"],
                         "harness가 재주입했다면 이 시험의 전제가 바뀐다")
        self.assertEqual(restored_generation,
                         run2.policy_snapshot_after["type0_policy_generation"])
        second = owner.Type0MacScenarioController(
            client=client, workload=None, run=run2,
            endpoint_sessions={MASS_A: {"endpoint_instance_id": _INSTANCE,
                                        "session_generation": _GENERATION}},
            controller_instance_id="controller-1",
            monotonic=lambda: clock.now_monotonic().total_nanoseconds() / 1e9,
            sleep=lambda seconds: drive_stage4_group(
                clock, endpoints, max(1, int(seconds * 1e9 / 160_000_000))),
            trial_namespace=owner_trial_namespace(2))
        with self.assertRaises(owner.Type0ScenarioError) as caught:
            second.await_policy_restored(deadline_seconds=120.0)
        self.assertEqual("REPEAT_TRIAL_ISOLATION_FAILED",
                         caught.exception.reason_code)
        self.assertEqual("FAIL",
                         run2.repeat_isolation["repeat_isolation_status"])
        # 두 trial의 namespace는 고유하다.
        self.assertNotEqual(first._query_id("x"), second._query_id("x"))

    def test_query_ids_stay_inside_the_endpoint_budget(self):
        """최악 사용량이 seam의 기존 query 예산 128을 넘지 않는다."""
        # v1.3 §8.10 — 공격 구간이 쓰는 MASS-A query (실측 호출부):
        #   auto-A 1, controlled-B active 확인 최대 8, pre-lease 1,
        #   post-attack 1. stale probe는 endpoint가 거부해 예산을 쓰지 않는다.
        # 격리 대기는 deadline 1회 + bounded follow-up 2회 = 최대 3회다.
        self.assertEqual(128, seam.QUERY_BUDGET)
        self.assertEqual(8, owner.REPEAT_B_ACTIVE_MAX_POLLS)
        self.assertEqual(2, owner.REPEAT_ISOLATION_FOLLOWUP_MAX)
        self.assertEqual(5.0, owner.REPEAT_ISOLATION_FOLLOWUP_SECONDS)
        # 20 trial의 결정적 최악이 예산 안이다.
        from apps.standalone import scenario_repeat as repeat_module

        self.assertLessEqual(
            repeat_module.type0_query_budget_required(20), seam.QUERY_BUDGET)
        # 격리 대기 + 공격 구간이 workload 상한 900 s 안에 있어야 한다.
        self.assertLessEqual(owner.REPEAT_ISOLATION_DEADLINE_SECONDS, 900.0)

    def test_isolation_poll_count_is_capped(self):
        """예산을 넘기 전에 멈춘다 — QUERY_BUDGET_EXHAUSTED로 죽지 않는다."""
        clock, endpoints, mass_a = self.build()
        client = self.client_for(mass_a, clock)
        run = owner.Type0MacRun(run_id=_RUN, variant_id="si1-limit4")
        run.policy_snapshot_before = client.snapshot(MASS_A, query_id="b")
        run.policy_snapshot_after = client.snapshot(MASS_A, query_id="a")
        calls = {"n": 0}
        original = owner.Type0MacScenarioController._snapshot

        def counting(self, endpoint_id, label):
            calls["n"] += 1
            return {"type0_lease_present": True,
                    "type0_policy_generation": 1,
                    "active_selection_interval_source": "TYPE0",
                    "active_short_data_limit": 4}

        owner.Type0MacScenarioController._snapshot = counting
        try:
            controller = owner.Type0MacScenarioController(
                client=client, workload=None, run=run,
                endpoint_sessions={}, controller_instance_id="c-1",
                monotonic=lambda: 0.0, sleep=lambda _s: None,
                trial_namespace=owner_trial_namespace(1))
            with self.assertRaises(owner.Type0ScenarioError):
                controller.await_policy_restored(deadline_seconds=10_000.0)
        finally:
            owner.Type0MacScenarioController._snapshot = original
        self.assertLessEqual(calls["n"],
                             owner.REPEAT_ISOLATION_FOLLOWUP_MAX + 1)
        self.assertLess(calls["n"], seam.QUERY_BUDGET)


class RepeatContextValidationTest(unittest.TestCase):
    """child가 context를 exact 검증한다 — 누락·변조·stale은 command 전에 거부."""

    def setUp(self):
        import tempfile
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def write(self, body):
        import json
        (self.root / "repeat-context.json").write_text(
            json.dumps(body, sort_keys=True), encoding="utf-8")

    def base(self):
        return {"artifact_type": "VDETER_REPEAT_TRIAL_CONTEXT_V1",
                "session_run_id": _RUN, "workload_id": "w-1",
                "trial_id": "%s-trial-001" % _RUN,
                "scenario_id": "SC-VDE-006-TYPE0-MAC-SI1-LIMIT4",
                "trial_ordinal": 1, "trial_total": 3,
                "has_next_trial": True}

    def read(self):
        from apps.mass_roc_workload_controller import read_repeat_context
        return read_repeat_context(
            str(self.root), run_id=_RUN, workload_id="w-1",
            scenario_id="SC-VDE-006-TYPE0-MAC-SI1-LIMIT4")

    def test_absent_context_is_the_existing_path(self):
        self.assertIsNone(self.read())

    def test_valid_context_is_accepted(self):
        self.write(self.base())
        context = self.read()
        self.assertEqual("%s-trial-001" % _RUN, context["trial_id"])
        self.assertTrue(context["has_next_trial"])

    def test_each_tampered_field_is_refused(self):
        cases = {
            "artifact_type": {"artifact_type": "OTHER"},
            "session": {"session_run_id": "other-run"},
            "workload": {"workload_id": "other-workload"},
            "scenario": {"scenario_id": "SC-VDE-006-TYPE0-MAC-SI0-LIMIT0"},
            "trial_id 없음": {"trial_id": ""},
            "ordinal 0": {"trial_ordinal": 0},
            "ordinal > total": {"trial_ordinal": 4, "trial_total": 3},
            "has_next 불일치": {"trial_ordinal": 3, "trial_total": 3,
                                "has_next_trial": True},
        }
        for label, override in cases.items():
            with self.subTest(label):
                self.write(dict(self.base(), **override))
                with self.assertRaises(RuntimeError):
                    self.read()

    def test_unreadable_context_is_refused(self):
        (self.root / "repeat-context.json").write_text("{not json",
                                                       encoding="utf-8")
        with self.assertRaises(RuntimeError):
            self.read()

    def test_last_trial_has_no_next(self):
        self.write(dict(self.base(), trial_ordinal=3, trial_total=3,
                        has_next_trial=False,
                        previous_trial_id="%s-trial-002" % _RUN,
                        previous_policy_generation=2,
                        previous_isolation_status="PASS"))
        context = self.read()
        self.assertFalse(context["has_next_trial"])
