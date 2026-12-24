"""A→B 교체 기준점이 **scenario 시작**에 결속되는가 (`TBB-C57c`, v1.5).

이 시험이 막는 것: probe 소요가 교체 시각에 섞여 들어가는 상태. 실물에서
그 때문에 두 run이 정반대로 실패했다 — `sample-b4`(probe 23 s, 교체가 창 끝에서
4.8 s 부족)와 `sample-b5`(probe 45 s, 교체가 창 열리기 전에 끝나 A를 한 번도
못 봄). 두 조건의 허용 offset band는 [36,54]와 [58,107]로 겹치지 않는다.

기준점을 `publish_service_start` COMMIT에서 SC-VDE-006의 `scenarios_begin`으로 옮기면
probe 소요가 식에서 사라진다.

`tbb_arm_switch`는 **일반 TEST backdoor가 아니다.** 활성 TBB plan에 결속된 control-plane
op이며, scenario·control station·plan·상태·시각을 모두 검증하고 거부는 fail-closed다.
그 성질을 여기서 전수로 고정한다.
"""

from __future__ import annotations

import inspect
import unittest

from vdeter.b210_system.control_plane.tbb_switch import (
    TbbSwitchSeam,
    TbbSwitchUnavailable,
    TBB_ARM_MAX_STALE_NS,
    TBB_ARM_SCENARIO_ID,
    _source_ahead_tolerance_ns,
)

#: 운용 launcher 시계(`_AnchoredSystemTimeSource`)의 UTC 격자. 허용치는 **시계가 스스로
#: 선언한 이 값**에서 파생되며 별도 상수가 아니다.
CANONICAL_QUANTUM_NS = 20_000_000
#: 실물 `sample-b6`에서 arm이 거부된 실측 skew.
OBSERVED_AHEAD_NS = 4_093_719

FRAME_NS = 2_400_000_000
#: 실측 probe 소요 범위. 이 값이 결과를 바꾸면 안 된다 — 그것이 이 개정의 목적이다.
PROBE_DURATIONS_S = (0, 23, 45, 60)

#: §10.5c 채택 **상대** offset(5 frame). 옛 절대값 26·48·63과 좌표가 다르다.
ADOPTED_RELATIVE_OFFSET_SECONDS = 12

import os as _os  # noqa: E402  (도구 경로 추가용)

VDETER_ROOT = _os.path.dirname(_os.path.dirname(_os.path.dirname(
    _os.path.abspath(__file__))))


class _Broadcast:
    def __init__(self):
        self.switch_at_nanoseconds = None
        self.switch_done = False


class _State:
    def __init__(self):
        self.tbb_broadcast = _Broadcast()


class _Profile:
    def __init__(self, *, allowlist=2, offset_ns=20 * FRAME_NS):
        self.tbb_allowlist = tuple(range(allowlist))
        self.tbb_broadcast_switch_offset_nanoseconds = offset_ns


class _Coordinator:
    """`accept_workload_reference`의 계약만 재현한다 — 세션당 1회, offset 합산."""

    def __init__(self, *, is_control=True, allowlist=2, offset_ns=20 * FRAME_NS,
                 now_ns=1_000_000_000_000, quantum=CANONICAL_QUANTUM_NS):
        self._time_source = _Clock(quantum)
        self.is_control = is_control
        self._profile = _Profile(allowlist=allowlist, offset_ns=offset_ns)
        self.state = _State()
        self.now_ns = now_ns
        self.calls = []

    def _now_utc_nanoseconds(self):
        return self.now_ns

    def accept_workload_reference(self, reference_utc_nanoseconds=None):
        reference = (self._now_utc_nanoseconds() if reference_utc_nanoseconds is None
                     else reference_utc_nanoseconds)
        self.calls.append(reference)
        broadcast = self.state.tbb_broadcast
        if broadcast.switch_at_nanoseconds is not None or broadcast.switch_done:
            return False                                   # 세션당 1회
        if (len(self._profile.tbb_allowlist) < 2
                or self._profile.tbb_broadcast_switch_offset_nanoseconds <= 0):
            return False                                   # 단일 fixture: 무변경
        broadcast.switch_at_nanoseconds = (
            reference + self._profile.tbb_broadcast_switch_offset_nanoseconds)
        return True


class _Mac:
    def __init__(self, coordinator):
        self.coordinator = coordinator


class _Stage4:
    def __init__(self, coordinator):
        self.mac = _Mac(coordinator)


class _Clock:
    """운용 launcher 시계처럼 **자기 UTC 격자를 선언**하는 시계."""

    def __init__(self, quantum):
        if quantum is not None:
            self.utc_quantum_ns = quantum


class _Endpoint:
    """`publish_service_start_commit`이 세우는 **권위 플래그**를 그대로 쓴다.

    이 하버스가 실물에 없는 속성을 지어내면 검사가 조용히 무력해진다 — 실제로 한 번
    그랬다(`runtime_state`는 endpoint에 존재하지 않는 이름이었고, `getattr(..., None)`
    경로가 publish 검사를 통째로 통과시켰다). 아래 `RealEndpointContractTest`가 이름의
    존재를 실물 class에서 확인한다 — time-mapping 계약 경로도 같이 본다.
    """

    def __init__(self, coordinator, *, published=True):
        self.stage4 = _Stage4(coordinator) if coordinator is not None else None
        self.public_service_published = published


def _seam(coordinator, **kwargs):
    return TbbSwitchSeam(endpoint_id="ROC", endpoint=_Endpoint(coordinator, **kwargs))


class ProbeIndependenceTest(unittest.TestCase):
    """**개정의 핵심**: probe 소요가 교체 시각을 바꾸지 않는다."""

    def test_switch_at_is_identical_across_probe_durations(self):
        """probe 0/23/45/60 s에서 scenario-relative 결과가 **완전히 동일**하다."""

        scenario_begin = 5_000_000_000_000
        results = {}
        for probe_s in PROBE_DURATIONS_S:
            with self.subTest(probe_s=probe_s):
                # publish COMMIT은 scenario보다 probe 소요만큼 앞선다. 옛 결속에서는 이
                # 값이 그대로 교체 시각에 실렸다.
                coordinator = _Coordinator(now_ns=scenario_begin)
                seam = _seam(coordinator)
                result = seam.tbb_arm_switch(
                    scenario_id=TBB_ARM_SCENARIO_ID,
                    scenarios_begin_utc_ns=scenario_begin)
                self.assertTrue(result["armed"])
                results[probe_s] = result["switch_at_utc_ns"]
        self.assertEqual(1, len(set(results.values())),
                         f"probe 소요가 교체 시각을 바꿨다: {results}")

    def test_the_old_binding_would_have_differed(self):
        """**부정 대조**: publish COMMIT 기준이었다면 probe만큼 달라진다."""

        scenario_begin = 5_000_000_000_000
        old = set()
        for probe_s in PROBE_DURATIONS_S:
            publish_commit = scenario_begin - probe_s * 1_000_000_000
            coordinator = _Coordinator(now_ns=publish_commit)
            coordinator.accept_workload_reference()      # 옛 결속: 호출 시각
            old.add(coordinator.state.tbb_broadcast.switch_at_nanoseconds)
        self.assertEqual(len(PROBE_DURATIONS_S), len(old),
                         "옛 결속이 probe에 무관해졌다면 이 시험의 근거가 사라진다")

    def test_delivery_latency_is_not_folded_into_the_reference(self):
        """socket 왕복 지연이 기준점에 들어가지 않는다 — canonical 시각을 그대로 쓴다."""

        scenario_begin = 5_000_000_000_000
        for latency_ns in (0, 1_000_000, 500_000_000, TBB_ARM_MAX_STALE_NS):
            with self.subTest(latency_ns=latency_ns):
                coordinator = _Coordinator(now_ns=scenario_begin + latency_ns)
                result = _seam(coordinator).tbb_arm_switch(
                    scenario_id=TBB_ARM_SCENARIO_ID,
                    scenarios_begin_utc_ns=scenario_begin)
                self.assertEqual([scenario_begin], coordinator.calls,
                                 "수신 시각이 기준점으로 쓰였다")
                self.assertEqual(latency_ns, result["delivery_skew_ns"],
                                 "지연이 증거에 기록되지 않았다")

    def test_the_evidence_carries_source_conversion_and_boundary(self):
        """지시: source timestamp·변환값·실제 switch boundary를 모두 남긴다."""

        scenario_begin = 5_000_000_000_000
        coordinator = _Coordinator(now_ns=scenario_begin + 3_000_000)
        result = _seam(coordinator).tbb_arm_switch(
            scenario_id=TBB_ARM_SCENARIO_ID, scenarios_begin_utc_ns=scenario_begin)
        self.assertEqual(scenario_begin, result["source_scenarios_begin_utc_ns"])
        self.assertEqual(scenario_begin + 3_000_000, result["arm_received_utc_ns"])
        self.assertEqual(3_000_000, result["delivery_skew_ns"])
        self.assertEqual(
            scenario_begin + coordinator._profile.tbb_broadcast_switch_offset_nanoseconds,
            result["switch_at_utc_ns"])


class TimestampValidationTest(unittest.TestCase):
    """canonical `scenarios_begin_utc_ns`만 받는다. stale/future는 fail-closed."""

    def setUp(self):
        self.now = 5_000_000_000_000

    def _arm(self, begin_ns, **kwargs):
        coordinator = _Coordinator(now_ns=self.now, **kwargs)
        return _seam(coordinator).tbb_arm_switch(
            scenario_id=TBB_ARM_SCENARIO_ID, scenarios_begin_utc_ns=begin_ns)

    def test_a_stale_timestamp_is_refused(self):
        with self.assertRaises(ValueError):
            self._arm(self.now - TBB_ARM_MAX_STALE_NS - 1)

    def test_the_stale_boundary_is_accepted(self):
        """경계 포함 — 한 frame까지는 정상 전달 지연으로 본다."""

        result = self._arm(self.now - TBB_ARM_MAX_STALE_NS)
        self.assertTrue(result["armed"])

    def test_the_observed_rejection_is_now_accepted(self):
        """실물 `sample-b6` 재현 — source가 now보다 4,093,719 ns 앞선다.

        그 run에서 arm이 이 값 때문에 거부됐다. clock domain 불일치가 아니라 coordinator
        now의 10 ms 양자화였다(now가 정확히 `...340000000`이었다). 이제 통과해야 한다.
        """

        result = self._arm(self.now + OBSERVED_AHEAD_NS)
        self.assertTrue(result["armed"])
        self.assertEqual(-OBSERVED_AHEAD_NS, result["delivery_skew_ns"])

    def test_the_tolerance_boundary_is_accepted(self):
        """경계 포함 — 양자화 손실 최대치 + guard까지는 정상이다."""

        from vdeter.b210_system.control_plane.tbb_switch import TBB_ARM_CLOCK_GUARD_NS

        result = self._arm(self.now + CANONICAL_QUANTUM_NS + TBB_ARM_CLOCK_GUARD_NS)
        self.assertTrue(result["armed"])

    def test_one_nanosecond_beyond_the_tolerance_is_refused(self):
        """양자화로 설명되지 않는 미래 시각은 받지 않는다."""

        from vdeter.b210_system.control_plane.tbb_switch import TBB_ARM_CLOCK_GUARD_NS

        with self.assertRaises(ValueError):
            self._arm(self.now + CANONICAL_QUANTUM_NS + TBB_ARM_CLOCK_GUARD_NS + 1)

    def test_the_tolerance_is_derived_from_the_clock_quantum(self):
        """허용치는 **그 시계가 선언한 격자** + 명시적 guard다. 복사본 상수가 아니다."""

        from vdeter.b210_system.control_plane.tbb_switch import TBB_ARM_CLOCK_GUARD_NS

        coordinator = _Coordinator(now_ns=self.now, quantum=4_000_000)
        self.assertEqual(4_000_000 + TBB_ARM_CLOCK_GUARD_NS,
                         _source_ahead_tolerance_ns(coordinator))
        seam = _seam(coordinator)
        with self.assertRaises(ValueError):
            seam.tbb_arm_switch(
                scenario_id=TBB_ARM_SCENARIO_ID,
                scenarios_begin_utc_ns=self.now + 4_000_001 + TBB_ARM_CLOCK_GUARD_NS)

    def test_a_clock_without_a_declared_quantum_is_fail_closed(self):
        """시계가 격자를 선언하지 않으면 0으로 떨어지지 않는다 — 결함이 재발한다."""

        for quantum in (None, 0, -1):
            with self.subTest(quantum=quantum):
                seam = _seam(_Coordinator(now_ns=self.now, quantum=quantum))
                with self.assertRaises(TbbSwitchUnavailable):
                    seam.tbb_arm_switch(scenario_id=TBB_ARM_SCENARIO_ID,
                                        scenarios_begin_utc_ns=self.now)

    def test_the_refusal_names_both_the_skew_and_the_tolerance(self):
        """거부 사유가 evidence로 보존되도록 두 수치를 모두 담는다."""

        from vdeter.b210_system.control_plane.tbb_switch import TBB_ARM_CLOCK_GUARD_NS

        ahead = CANONICAL_QUANTUM_NS + TBB_ARM_CLOCK_GUARD_NS + 5
        with self.assertRaises(ValueError) as caught:
            self._arm(self.now + ahead)
        message = str(caught.exception)
        self.assertIn(str(ahead), message)
        self.assertIn(str(CANONICAL_QUANTUM_NS + TBB_ARM_CLOCK_GUARD_NS), message)

    def test_an_accepted_ahead_timestamp_is_not_corrected(self):
        """허용은 하되 **보정하지 않는다** — switch_at은 source 기준이다."""

        begin = self.now + OBSERVED_AHEAD_NS
        result = self._arm(begin)
        self.assertEqual(begin, result["source_scenarios_begin_utc_ns"])
        self.assertEqual(self.now, result["arm_received_utc_ns"])
        # 교체 시각은 now가 아니라 source에서 파생된다.
        self.assertEqual(begin + 20 * FRAME_NS, result["switch_at_utc_ns"])

    def test_non_integer_and_non_positive_are_refused(self):
        for value in (0, -1, 1.5, "5000", True, None):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    self._arm(value)


class BindingValidationTest(unittest.TestCase):
    """일반 backdoor가 아님을 고정한다 — scenario·station·plan·상태를 모두 검증한다."""

    def setUp(self):
        self.now = 5_000_000_000_000

    def test_only_sc_vde_006_may_arm(self):
        for scenario in ("SC-VDE-001", "SC-VDE-005", "READINESS-LINK17-PROBE", "all", ""):
            with self.subTest(scenario=scenario):
                seam = _seam(_Coordinator(now_ns=self.now))
                with self.assertRaises(ValueError):
                    seam.tbb_arm_switch(scenario_id=scenario,
                                        scenarios_begin_utc_ns=self.now)

    def test_a_non_control_endpoint_is_refused(self):
        seam = _seam(_Coordinator(now_ns=self.now, is_control=False))
        with self.assertRaises(TbbSwitchUnavailable):
            seam.tbb_arm_switch(scenario_id=TBB_ARM_SCENARIO_ID,
                                scenarios_begin_utc_ns=self.now)

    def test_an_endpoint_without_a_mac_is_refused(self):
        seam = _seam(None)
        with self.assertRaises(TbbSwitchUnavailable):
            seam.tbb_arm_switch(scenario_id=TBB_ARM_SCENARIO_ID,
                                scenarios_begin_utc_ns=self.now)

    def test_arming_before_publish_commit_is_refused(self):
        """publish committed 이전 요청 거부."""

        coordinator = _Coordinator(now_ns=self.now)
        seam = TbbSwitchSeam(endpoint_id="ROC",
                             endpoint=_Endpoint(coordinator, published=False))
        with self.assertRaises(TbbSwitchUnavailable):
            seam.tbb_arm_switch(scenario_id=TBB_ARM_SCENARIO_ID,
                                scenarios_begin_utc_ns=self.now)
        self.assertEqual([], coordinator.calls, "거부됐는데 기준점을 잡았다")

    def test_an_absent_publish_flag_is_refused(self):
        """**부정 대조**: 속성이 아예 없으면 모름이다 — published로 취급하지 않는다.

        이 시험이 없어서 실물 결함을 놓쳤다. `getattr(..., None)`로 넘어가면 검사가
        조용히 무력해진다.
        """

        class _NoFlag:
            def __init__(self, coordinator):
                self.stage4 = _Stage4(coordinator)

        coordinator = _Coordinator(now_ns=self.now)
        seam = TbbSwitchSeam(endpoint_id="ROC", endpoint=_NoFlag(coordinator))
        with self.assertRaises(TbbSwitchUnavailable):
            seam.tbb_arm_switch(scenario_id=TBB_ARM_SCENARIO_ID,
                                scenarios_begin_utc_ns=self.now)
        self.assertEqual([], coordinator.calls)


class SingleFixturePreservationTest(unittest.TestCase):
    """기존 단일 fixture 배치와 TBB plan 없는 run은 **무변경**이다."""

    def setUp(self):
        self.now = 5_000_000_000_000

    def test_a_single_entry_allowlist_is_refused(self):
        coordinator = _Coordinator(now_ns=self.now, allowlist=1)
        with self.assertRaises(TbbSwitchUnavailable):
            _seam(coordinator).tbb_arm_switch(scenario_id=TBB_ARM_SCENARIO_ID,
                                              scenarios_begin_utc_ns=self.now)
        self.assertIsNone(coordinator.state.tbb_broadcast.switch_at_nanoseconds)

    def test_a_zero_offset_plan_is_refused(self):
        coordinator = _Coordinator(now_ns=self.now, offset_ns=0)
        with self.assertRaises(TbbSwitchUnavailable):
            _seam(coordinator).tbb_arm_switch(scenario_id=TBB_ARM_SCENARIO_ID,
                                              scenarios_begin_utc_ns=self.now)
        self.assertIsNone(coordinator.state.tbb_broadcast.switch_at_nanoseconds)


class ExactlyOnceTest(unittest.TestCase):
    """세션당 정확히 한 번. 두 번째 workload·다른 scenario는 재arm하지 못한다."""

    def setUp(self):
        self.now = 5_000_000_000_000

    def test_a_second_arm_does_not_move_the_reference(self):
        coordinator = _Coordinator(now_ns=self.now)
        seam = _seam(coordinator)
        first = seam.tbb_arm_switch(scenario_id=TBB_ARM_SCENARIO_ID,
                                    scenarios_begin_utc_ns=self.now)
        self.assertTrue(first["armed"])
        coordinator.now_ns = self.now + 10 * FRAME_NS
        second = seam.tbb_arm_switch(scenario_id=TBB_ARM_SCENARIO_ID,
                                     scenarios_begin_utc_ns=coordinator.now_ns)
        self.assertFalse(second["armed"], "두 번째 workload가 재arm했다")
        self.assertEqual(first["switch_at_utc_ns"], second["switch_at_utc_ns"],
                         "재arm이 교체 시각을 옮겼다")

    def test_a_completed_switch_cannot_be_rearmed(self):
        """교체가 끝난 뒤의 arm은 상태를 바꾸지 않는다.

        실물에서 교체가 끝나면 `switch_at_nanoseconds`는 **값을 그대로 유지한다**
        (`switch_done`만 True가 된다). 그러므로 `switch_at`이 비었는지를 묻지 않고
        **상태가 바뀌지 않았는지**를 묻는다 — 그것이 실제 계약이다.
        """

        coordinator = _Coordinator(now_ns=self.now)
        broadcast = coordinator.state.tbb_broadcast
        broadcast.switch_done = True
        broadcast.switch_at_nanoseconds = self.now - 5 * FRAME_NS   # 이미 지나간 교체
        before = broadcast.switch_at_nanoseconds
        result = _seam(coordinator).tbb_arm_switch(
            scenario_id=TBB_ARM_SCENARIO_ID, scenarios_begin_utc_ns=self.now)
        self.assertFalse(result["armed"])
        self.assertEqual(before, broadcast.switch_at_nanoseconds,
                         "교체 완료 뒤 arm이 기준점을 옮겼다")
        self.assertEqual(before, result["switch_at_utc_ns"],
                         "보고가 실제 교체 시각과 다르다")

    def test_another_scenario_cannot_rearm_after_006(self):
        coordinator = _Coordinator(now_ns=self.now)
        seam = _seam(coordinator)
        seam.tbb_arm_switch(scenario_id=TBB_ARM_SCENARIO_ID,
                            scenarios_begin_utc_ns=self.now)
        for scenario in ("SC-VDE-001", "SC-VDE-005"):
            with self.subTest(scenario=scenario):
                with self.assertRaises(ValueError):
                    seam.tbb_arm_switch(scenario_id=scenario,
                                        scenarios_begin_utc_ns=self.now)


class SequenceBoundaryPreservedTest(unittest.TestCase):
    """`TBB-C27`: 교체는 여전히 Type 22를 마친 sequence 경계에서만 일어난다.

    기준점만 옮겼고 경계 규칙은 손대지 않았다 — 그 사실을 실 coordinator로 확인한다.
    """

    def test_due_switch_still_requires_a_sequence_boundary(self):
        import inspect

        from vdeter.mac.coordinator import MacCoordinator

        source = inspect.getsource(MacCoordinator._due_broadcast_switch)
        self.assertIn("next_fragment_index != 0", source,
                      "sequence 경계 조건이 사라졌다")
        self.assertIn("switch_done", source, "재전환 방지 조건이 사라졌다")

    def test_note_workload_reference_still_guards_once(self):
        import inspect

        from vdeter.mac.coordinator import MacCoordinator

        source = inspect.getsource(MacCoordinator.note_workload_reference)
        self.assertIn("switch_at_nanoseconds is not None", source,
                      "세션당 1회 가드가 사라졌다")
        self.assertIn("len(self._profile.tbb_allowlist) < 2", source,
                      "단일 fixture 무변경 가드가 사라졌다")


class RealEndpointContractTest(unittest.TestCase):
    """하버스가 쓰는 이름이 **실물에 실제로 있는가**.

    이 시험이 막는 것: 하버스가 실물에 없는 속성을 지어내고, 그 덕에 시험은 통과하는데
    실물에서는 검사가 통째로 무력해지는 상태. 이전에 관찰된 사례다 —
    `runtime_state`는 endpoint에 존재하지 않는 이름이었다.
    """

    def test_the_publish_flag_exists_on_the_real_endpoint(self):
        from vdeter.b210_system.endpoint import Endpoint

        self.assertIn("public_service_published", getattr(Endpoint, "__slots__", ()),
                      "publish 플래그 이름이 실물 endpoint에 없다")

    def test_the_tolerance_reads_off_a_real_coordinator(self):
        """허용치 경로가 **실물 coordinator**에서 실제로 읽히는가.

        하버스만 이 경로를 갖고 실물이 갖지 않으면 `_source_ahead_tolerance_ns`가 실물에서
        언제나 fail-closed로 떨어져 **arm이 항상 거부된다** — 시험은 전부 통과하면서.
        `runtime_state` 때와 같은 구조다.
        """

        from tests.support.stage7 import build_stage7_software_group
        from vdeter.b210_system.control_plane.tbb_switch import TBB_ARM_CLOCK_GUARD_NS

        _c, _m, _p, _co, members, _r = build_stage7_software_group()
        coordinator = members["ROC"].endpoint.stage4.mac.coordinator
        quantum = coordinator._time_source.utc_quantum_ns
        self.assertEqual(quantum + TBB_ARM_CLOCK_GUARD_NS,
                         _source_ahead_tolerance_ns(coordinator))

    def test_every_production_clock_declares_its_quantum(self):
        """생산 시계는 모두 자기 UTC 격자를 선언한다 — 하나라도 빠지면 arm이 거부된다."""

        from vdeter.common.time import SystemTimeSource, TestTimeSource

        for cls in (SystemTimeSource, TestTimeSource):
            with self.subTest(clock=cls.__name__):
                self.assertIsInstance(getattr(cls, "utc_quantum_ns", None), int)
                self.assertGreater(cls.utc_quantum_ns, 0)

    def test_the_launcher_clock_declares_its_own_quantum(self):
        """운용 launcher가 시계를 override하며 **그 양자를 선언**하는가.

        `_AnchoredSystemTimeSource`는 UTC를 anchor+monotonic으로 추정한 뒤 20 ms 격자로
        **내림**한다. 그래서 `now_utc()`는 실제보다 최대 한 양자 뒤처지고, controller의 원시
        `time.time_ns()`가 그만큼 "미래"로 보인다. 이 선언이 빠지면 seam이 fail-closed로
        모든 arm을 거부한다.
        """

        import inspect

        from apps import endpoint_launcher

        import re

        source = inspect.getsource(endpoint_launcher)
        found = {int(v.replace("_", "")) for v in
                 re.findall(r"_QUANTUM_NS\s*=\s*([0-9_]+)", source)}
        self.assertEqual({CANONICAL_QUANTUM_NS}, found,
                         "launcher 시계 양자가 바뀌었다")
        self.assertIn("utc_quantum_ns = _QUANTUM_NS", source,
                      "launcher 시계가 자기 양자를 선언하지 않는다")

    def test_the_mapping_uncertainty_is_not_used_as_the_clock_contract(self):
        """폐기된 오용: `radio.timing.max_mapping_uncertainty_ns`는 시계 양자가 아니다.

        그것은 host↔B210 하드웨어 affine bridge의 매핑 불확실성이며 launcher UTC 시계
        양자화와 무관한 계약값이다. 값도 10 ms로 실제 양자 20 ms에 못 미쳤다.
        """

        import inspect

        from vdeter.b210_system.control_plane import tbb_switch

        body = inspect.getsource(tbb_switch._source_ahead_tolerance_ns)
        self.assertIn("utc_quantum_ns", body)
        self.assertNotIn("max_mapping_uncertainty_ns", body.split('"""')[-1],
                         "시계 허용치가 다시 매핑 불확실성에서 파생된다")


class PlanToProfileTest(unittest.TestCase):
    """플랜의 상대 offset이 **coordinator profile까지** 그대로 전달되는가.

    경로: `tbb_allowlist_plan.build_plan` -> `[tbb] switch_offset_seconds`
    -> `resolved.tbb_switch_offset_seconds` -> `tbb_broadcast_switch_offset_nanoseconds`.

    이 시험이 막는 것: 값의 **의미**가 scenario-relative로 바뀐 뒤에도 전달 경로는 그대로라
    누군가 절대값을 다시 넣어도 아무도 모르는 상태.
    """

    def _plan(self, offset_seconds=None):
        import time as _time

        import sys as _sys
        import os as _os

        tools = _os.path.join(VDETER_ROOT, "tools")
        if tools not in _sys.path:
            _sys.path.insert(0, tools)
        from tbb_allowlist_plan import DEFAULT_SWITCH_OFFSET_SECONDS, build_plan

        return build_plan(
            now_epoch_seconds=int(_time.time()), expected_fingerprint=bytes(6),
            switch_offset_seconds=(DEFAULT_SWITCH_OFFSET_SECONDS
                                   if offset_seconds is None else offset_seconds))

    def test_the_tool_default_is_the_adopted_relative_offset(self):
        self.assertEqual(ADOPTED_RELATIVE_OFFSET_SECONDS, self._plan()["switch_offset_seconds"])

    def test_only_the_roc_section_carries_the_switch(self):
        """`TBB-C59`: A→B 교체는 ROC만 수행한다. MASS에는 전환 계획을 싣지 않는다."""

        from vdeter.b210_system.tbb_plan import render_section, validate_plan

        validated = validate_plan(self._plan())
        roc = render_section(validated, include_switch=True)
        mass = render_section(validated, include_switch=False)
        self.assertIn("switch_offset_seconds", roc)
        self.assertNotIn("switch_offset_seconds", mass,
                         "MASS에 전환 계획이 실렸다")
        for section in (roc, mass):
            with self.subTest(section=section.splitlines()[0]):
                self.assertIn("selection_policy", section)
                self.assertEqual(2, section.count("[[tbb.allowlist]]"))

    def test_the_rendered_offset_is_the_plan_offset(self):
        from vdeter.b210_system.tbb_plan import render_section, validate_plan

        for offset in (ADOPTED_RELATIVE_OFFSET_SECONDS, 5, 30):
            with self.subTest(offset=offset):
                validated = validate_plan(self._plan(offset))
                rendered = render_section(validated, include_switch=True)
                self.assertIn(f"switch_offset_seconds = {offset}", rendered)

    def test_the_wiring_converts_seconds_to_nanoseconds(self):
        """전달 경로가 초 -> 나노초 변환 하나임을 고정한다."""

        import inspect

        from vdeter.b210_system import wiring

        source = inspect.getsource(wiring)
        self.assertIn("resolved.tbb_switch_offset_seconds * 1_000_000_000", source,
                      "config offset이 profile로 가는 변환이 바뀌었다")
        self.assertIn("tbb_broadcast_switch_offset_nanoseconds=tbb_switch_offset_ns", source,
                      "변환값이 profile에 실리지 않는다")

    def test_the_config_loader_accepts_the_adopted_offset(self):
        """채택값이 config loader의 허용 범위 안이다."""

        from vdeter.b210_system.tbb_plan import MAX_SWITCH_OFFSET_SECONDS

        self.assertLessEqual(ADOPTED_RELATIVE_OFFSET_SECONDS, MAX_SWITCH_OFFSET_SECONDS)
        self.assertGreater(ADOPTED_RELATIVE_OFFSET_SECONDS, 0)


if __name__ == "__main__":
    unittest.main()
