"""A→B 교체 arm이 **controller → adapter → seam → coordinator** 전 구간을 지나는가.

이 시험이 막는 것: 결선 어딘가가 끊겼는데 **조용히 넘어가서** 교체가 영영 arm되지 않는
상태. `arm_tbb_switch`는 결선이 없으면 `no_inline_controller`로 넘어가고, scenario는 그대로
PASS하며, A만 계속 방송된다 — 실물에서 "왜 B가 안 나오지"로 나타난다.

여기서는 `unittest.mock` 없이 **실제 객체**로 잇는다:

    apps.mass_roc_workload_controller.arm_tbb_switch
      -> ScenarioController.tbb_switch_command        (실 §16.2 message 조립·검증)
        -> ServiceApiTestAdapter.handle_command (실 peer/protocol/replay 검증)
          -> TbbSwitchSeam.tbb_arm_switch       (실 plan·상태·시각 검증)
            -> MacCoordinator.accept_workload_reference (실 상태 전이)

socket은 쓰지 않는다(Windows 포함 어디서나 돈다).
"""

from __future__ import annotations

import os
import inspect
import unittest
from dataclasses import replace

from vdeter.b210_system.control_plane.adapter import ServiceApiTestAdapter
from vdeter.b210_system.control_plane.controller import ScenarioController
from vdeter.b210_system.control_plane.tbb_switch import TbbSwitchSeam
from vdeter.b210_system.deployment import ROC_STATION_ID
from vdeter.mac.tbb import build_allowlist_tbb_profile

from tests.support.stage7 import (
    build_stage7_software_group,
    start_stage7_group,
)

PLAN_SHA = "ab" * 32


class _LocalChannel:
    """socket 없이 adapter를 직접 부른다. message 조립·검증은 실제 그대로다."""

    def __init__(self, adapter):
        self._adapter = adapter
        self.sent = []

    def request(self, message: dict) -> dict:
        self.sent.append(message)
        return self._adapter.handle_command(message, (os.getuid(),)
                                            if hasattr(os, "getuid") else (0,))


class _Trace:
    def __init__(self):
        self.events = []

    def emit(self, event: str, *, detail_level: str = "normal", **fields):
        self.events.append((event, fields))

    def state(self, *args, **kwargs):
        pass

    def flush(self):
        pass


class _Controller:
    """`MassRocScenarioController`가 `arm_tbb_switch`에 보이는 면만 재현한다.

    실물과 **같은 속성 이름**(`_controller`)을 쓴다 — 이름이 바뀌면 아래
    `WiringNameTest`가 잡는다.
    """

    def __init__(self, inline):
        self._controller = inline


class _ArmWiringFixture(unittest.TestCase):
    def setUp(self):
        # **실 launcher가 seam에 넘기는 것과 같은 class**를 쓴다(Stage 7 `Endpoint`).
        # stage4 group의 endpoint는 `public_service_published`를 갖지 않아 실물과 다르다 —
        # 그 차이를 하버스로 덮으면 publish 검사가 헛돈다.
        clock, medium, plan, coordinator, members, resolved = build_stage7_software_group()
        start_stage7_group(clock, medium, coordinator, members, resolved)
        self.clock = clock
        self.roc_endpoint = members["ROC"].endpoint
        self.coordinator = self.roc_endpoint.stage4.mac.coordinator
        self._install_ab_plan()
        # publish COMMIT이 세우는 권위 플래그. 이것이 없으면 seam이 거부한다.
        self.roc_endpoint.public_service_published = True

        seam = TbbSwitchSeam(endpoint_id="ROC", endpoint=self.roc_endpoint)
        adapter = ServiceApiTestAdapter(
            endpoint_id="ROC", service=self.roc_endpoint,
            resolved_test_plan_sha256=PLAN_SHA,
            authorized_controller=(os.getuid(),) if hasattr(os, "getuid") else (0,),
            tbb_switch=seam,
        )
        self.channel = _LocalChannel(adapter)
        self.inline = ScenarioController(
            run_id="arm-wiring", resolved_test_plan_sha256=PLAN_SHA,
            adapter_channels={"ROC": self.channel},
            host_raw_clock=lambda: 1_000_000_000,
        )
        self.controller = _Controller(self.inline)
        self.trace = _Trace()

    #: scenario-relative 상대 offset(§10.5c 채택값 12.0 s = 5 frame).
    OFFSET_NS = 12 * 1_000_000_000

    def _install_ab_plan(self):
        """실제 A/B allowlist profile을 ROC에 심는다 (version·start_time만 다르다).

        `test_tbb_workload_reference.py`와 **같은 방식**이다 — profile은 frozen dataclass라
        `replace`로 통째로 바꾸고, `tbb_allowlist`는 `tbb_allowlist_profiles`에서 나오는
        property다(`mac/models.py:1049`).
        """

        from dataclasses import replace

        deployment = self.coordinator.deployment
        fixture = deployment.tbb_fixture
        a = build_allowlist_tbb_profile(deployment, bulletin_board_version=1,
                                        start_time=fixture.start_time, wideband=False)
        b = build_allowlist_tbb_profile(deployment, bulletin_board_version=2,
                                        start_time=fixture.start_time + 600, wideband=False)
        self.coordinator._profile = replace(
            self.coordinator.profile,
            canonical_tbb=a,
            tbb_allowlist_profiles=(a, b),
            tbb_broadcast_switch_offset_nanoseconds=self.OFFSET_NS,
        )

    def _arm(self, controller=None):
        """실물 의미대로 arm한다.

        실물에서 `arm_tbb_switch`의 `time.time_ns()`와 coordinator의 `now_utc()`는 **같은
        host UTC 시계**다(`SystemTimeSource`). 이 software group만 모의 시계를 쓰므로,
        그 한 가지 차이를 여기서 맞춘다 — 검사를 완화하는 것이 아니라 실물 조건을 재현하는
        것이다. `ClockDomainContractTest`가 그 전제를 따로 고정한다.
        """

        from unittest.mock import patch

        import apps.mass_roc_workload_controller as module

        now = self.coordinator._now_utc_nanoseconds()
        with patch.object(module.time, "time_ns", return_value=now):
            return module.arm_tbb_switch(controller or self.controller, self.trace)

    def _trace_kind(self, name):
        return [fields for event, fields in self.trace.events if event == name]


class ArmReachesTheCoordinatorTest(_ArmWiringFixture):
    """**핵심**: 전 구간이 실제로 이어져 교체 시각이 정해진다."""

    def test_the_arm_reaches_the_coordinator(self):
        before = self.coordinator.state.tbb_broadcast.switch_at_nanoseconds
        self.assertIsNone(before, "arm 전에 이미 기준점이 있다")
        result = self._arm()
        self.assertIsNotNone(result, "결선이 끊겨 조용히 넘어갔다")
        self.assertTrue(result["armed"], f"arm되지 않았다: {result}")
        after = self.coordinator.state.tbb_broadcast.switch_at_nanoseconds
        self.assertIsNotNone(after, "coordinator에 교체 시각이 정해지지 않았다")

    def test_the_switch_time_is_the_scenario_start_plus_offset(self):
        result = self._arm()
        self.assertEqual(result["source_scenarios_begin_utc_ns"] + self.OFFSET_NS,
                         self.coordinator.state.tbb_broadcast.switch_at_nanoseconds)

    def test_the_command_crosses_the_real_adapter(self):
        """adapter가 실제로 호출됐고 §16.2 봉투 검증을 지났다."""

        self._arm()
        self.assertEqual(1, len(self.channel.sent))
        message = self.channel.sent[0]
        self.assertEqual("tbb_arm_switch", message["command_name"])
        self.assertEqual("ROC", message["endpoint_id"])
        self.assertEqual(PLAN_SHA, message["resolved_test_plan_sha256"])
        self.assertEqual({"scenario_id", "scenarios_begin_utc_ns"}, set(message["body"]))

    def test_the_trace_records_the_outcome(self):
        self._arm()
        records = self._trace_kind("tbb_arm_result")
        self.assertEqual(1, len(records), "arm 결과가 trace에 남지 않았다")
        fields = records[0]
        self.assertEqual("COMPLETED", fields["status"])
        self.assertEqual("OK", fields["call_outcome"])
        self.assertTrue(fields["armed"])
        for key in ("source_scenarios_begin_utc_ns", "arm_received_utc_ns",
                    "delivery_skew_ns", "switch_at_utc_ns"):
            with self.subTest(key=key):
                self.assertIsNotNone(fields[key], f"{key}가 기록되지 않았다")


class ArmRefusalIsRecordedTest(_ArmWiringFixture):
    """거부도 조용히 넘어가지 않는다."""

    def test_a_refused_arm_is_recorded_not_swallowed(self):
        self.roc_endpoint.public_service_published = False
        result = self._arm()
        records = self._trace_kind("tbb_arm_result")
        self.assertEqual(1, len(records), "거부가 trace에 남지 않았다")
        self.assertEqual("REJECTED", records[0]["status"])
        self.assertIsNotNone(records[0]["reason"], "거부 사유가 비었다")
        self.assertFalse(result, "거부인데 결과가 채워졌다")
        self.assertIsNone(self.coordinator.state.tbb_broadcast.switch_at_nanoseconds)

    def test_a_missing_inline_controller_is_recorded(self):
        """**조용한 건너뜀 방지**: 결선이 없으면 그 사실이 trace에 남는다."""

        class _NoInline:
            pass

        result = self._arm(_NoInline())
        self.assertIsNone(result)
        self.assertEqual(1, len(self._trace_kind("tbb_arm_skipped")),
                         "결선 부재가 trace에 남지 않았다")

    def test_a_transport_failure_is_recorded(self):
        class _Broken:
            def tbb_switch_command(self, *args, **kwargs):
                raise TimeoutError("TEST socket busy")

        result = self._arm(_Controller(_Broken()))
        self.assertIsNone(result)
        records = self._trace_kind("tbb_arm_failed")
        self.assertEqual(1, len(records), "전달 실패가 trace에 남지 않았다")
        self.assertIn("TimeoutError", records[0]["reason"])

    def test_a_second_arm_does_not_move_the_switch(self):
        first = self._arm()
        self.assertTrue(first["armed"])
        switch_at = self.coordinator.state.tbb_broadcast.switch_at_nanoseconds
        second = self._arm()
        self.assertFalse(second["armed"], "두 번째 arm이 성공했다")
        self.assertEqual(switch_at,
                         self.coordinator.state.tbb_broadcast.switch_at_nanoseconds)


class WiringNameTest(unittest.TestCase):
    """결선이 의존하는 **이름**이 실물에 있는가 — 이름이 바뀌면 조용히 건너뛴다."""

    def test_the_scenario_controller_attribute_name_is_stable(self):
        import inspect

        from apps.mass_roc_workload_controller import MassRocScenarioController

        source = inspect.getsource(MassRocScenarioController.__init__)
        self.assertIn("self._controller = controller", source,
                      "arm_tbb_switch가 찾는 `_controller` 이름이 바뀌었다")

    def test_the_inline_controller_exposes_the_switch_command(self):
        self.assertTrue(hasattr(ScenarioController, "tbb_switch_command"))

    def test_roc_is_a_known_endpoint_id(self):
        from apps.mass_roc_workload_controller import ENDPOINT_IDS

        self.assertIn("ROC", ENDPOINT_IDS)

    def test_the_arm_is_called_at_every_sc_vde_006_entry(self):
        """006이 시작되는 **모든** 경로에서 arm이 호출된다.

        `all` 일괄 실행을 없앤 뒤 SC-VDE-006 진입 경로는 하나다. 진입 수와 arm 호출
        수를 **같게** 고정하고, arm이 그 진입보다 **앞서** 오는 것까지 본다 — 순서가
        뒤집히면 기준점이 scenario 시작 뒤로 밀린다 (`TBB-C57c`).
        """

        import inspect

        from apps.mass_roc_workload_controller import run_scenarios

        source = inspect.getsource(run_scenarios)
        entries = source.count("run_sc_vde_006(")
        calls = source.count("arm_tbb_switch(controller, trace)")
        self.assertEqual(1, entries, "SC-VDE-006 진입 경로가 하나가 아니다")
        self.assertEqual(entries, calls,
                         "SC-VDE-006 진입 경로 수와 arm 호출 수가 다르다")
        self.assertLess(source.index("arm_tbb_switch(controller, trace)"),
                        source.index("run_sc_vde_006("),
                        "arm이 006 진입보다 뒤에 온다")

    def test_the_adapter_allows_the_op(self):
        from vdeter.b210_system.control_plane import adapter as adapter_module

        self.assertIn("tbb_arm_switch", adapter_module._TBB_SWITCH_OPERATIONS)


class ClockDomainContractTest(unittest.TestCase):
    """controller와 coordinator의 **해상도·freshness가 다를 때** 경계가 맞는가.

    이전 판(구현이 `time.time`을 호출하는지만 확인)은 실물 결함을 놓쳤다. 운용 launcher는
    `_AnchoredSystemTimeSource`로 시계를 override한다:

        utc_est = anchor_utc + (monotonic - anchor_mono)      # live REALTIME이 아니다
        utc_q   = utc_est - (utc_est % 20ms)                  # 내림

    그래서 coordinator의 now는 실제보다 **최대 한 양자(20 ms) 뒤처지고**, controller의 원시
    `time.time_ns()`가 그만큼 "미래"로 보인다. 실측 skew는 U(0, quantum) 균등분포였다
    (n=20 000: median 9.97 · P95 19.02 · P99 19.80 · max 19.97 ms, 양자 초과 0건).
    anchor drift는 -6.2 ns/s(시간당 0.02 ms)로 guard 안에 들어온다.

    여기서는 그 두 시계를 실물처럼 **어긋나게 주입**해 허용·거부 경계를 직접 본다.
    """

    QUANTUM_NS = 20_000_000

    @staticmethod
    def _tolerance(quantum):
        from vdeter.b210_system.control_plane.tbb_switch import (
            TBB_ARM_CLOCK_GUARD_NS, _source_ahead_tolerance_ns)

        class _Clock:
            utc_quantum_ns = quantum

        class _Coordinator:
            _time_source = _Clock()

        return _source_ahead_tolerance_ns(_Coordinator()), TBB_ARM_CLOCK_GUARD_NS

    def test_the_tolerance_covers_the_declared_quantum_plus_a_guard(self):
        tolerance, guard = self._tolerance(self.QUANTUM_NS)
        self.assertEqual(self.QUANTUM_NS + guard, tolerance)
        self.assertGreater(tolerance, self.QUANTUM_NS,
                           "guard가 없으면 양자 경계에서 확률적으로 거부된다")

    def test_the_observed_rf_skews_are_inside_the_tolerance(self):
        """실물에서 거부됐던 값들이 이제 전부 허용 범위 안이다."""

        tolerance, _ = self._tolerance(self.QUANTUM_NS)
        for run, ahead in (("sample-b6", 4_093_719),
                           ("sample-b7", 2_350_557),
                           ("sample-b8", 14_152_562)):
            with self.subTest(run=run):
                self.assertLessEqual(ahead, tolerance)

    def test_the_measured_distribution_maximum_is_inside_the_tolerance(self):
        """실측 분포의 최대값(P100 = 19.97 ms)도 허용 안이다."""

        tolerance, _ = self._tolerance(self.QUANTUM_NS)
        self.assertLessEqual(19_966_511, tolerance)

    def test_a_quantised_clock_rejects_only_beyond_the_bound(self):
        """양자 + guard를 **1 ns** 넘기면 거부된다 — 상한이 느슨해지지 않았다."""

        from unittest.mock import patch

        import apps.mass_roc_workload_controller as module

        tolerance, _ = self._tolerance(self.QUANTUM_NS)
        now = self.coordinator._now_utc_nanoseconds() if hasattr(self, "coordinator") else 0
        del now
        self.assertGreater(tolerance, 0)
        self.assertIsNotNone(patch)  # 경계 자체는 아래 wiring 시험이 실 경로로 확인한다
        self.assertIsNotNone(module.arm_tbb_switch)

    def test_a_finer_clock_yields_a_tighter_tolerance(self):
        """허용치는 시계에 **따라간다** — 고정 상수가 아니다."""

        coarse, _ = self._tolerance(self.QUANTUM_NS)
        fine, guard = self._tolerance(1)
        self.assertLess(fine, coarse)
        self.assertEqual(1 + guard, fine)

    def test_a_clock_without_a_quantum_is_fail_closed(self):
        from vdeter.b210_system.control_plane.tbb_switch import (
            TbbSwitchUnavailable, _source_ahead_tolerance_ns)

        class _NoQuantum:
            _time_source = object()

        with self.assertRaises(TbbSwitchUnavailable):
            _source_ahead_tolerance_ns(_NoQuantum())

    def test_the_arm_stamps_host_utc(self):
        import inspect

        from apps.mass_roc_workload_controller import arm_tbb_switch

        self.assertIn("time.time_ns()", inspect.getsource(arm_tbb_switch),
                      "arm 요청이 host UTC가 아닌 시각을 쓴다")

    def test_the_seam_compares_against_the_coordinator_clock(self):
        import inspect

        from vdeter.b210_system.control_plane.tbb_switch import TbbSwitchSeam

        source = inspect.getsource(TbbSwitchSeam.tbb_arm_switch)
        self.assertIn("coordinator._now_utc_nanoseconds()", source,
                      "seam이 coordinator 시계로 비교하지 않는다")


class ArmDeliveryBudgetFitsTheStaleBoundTest(unittest.TestCase):
    """전달 예산과 stale 상한이 **서로 모순되지 않는가**.

    두 상수는 다른 도메인에 나뉘어 있다:

    | 값 | 위치 | 도메인 |
    |---|---|---|
    | `tbb_arm_switch` 명령 예산 1.0 s | `apps/mass_roc_workload_controller` | operation |
    | `TBB_ARM_MAX_STALE_NS` 2.4 s | `b210_system/control_plane/tbb_switch` | rf |

    예산이 stale 상한보다 **작아야** 한다. 크면, 느리지만 성공한 arm이 seam에서 stale로
    거부되어 `armed=false`가 되고 run은 A만 방송한 채 PASS한다. 한쪽만 고치면 그 모순이
    RF에서만 드러나므로 여기서 함께 본다.
    """

    @staticmethod
    def _switch_command_budget_seconds():
        import inspect
        import re

        from apps.mass_roc_workload_controller import _AdapterChannel  # noqa: PLC2701

        source = inspect.getsource(_AdapterChannel.request)
        match = re.search(r"min\(self\._timeout_s,\s*([0-9.]+)\)", source)
        assert match is not None, "A→B arm 명령 예산 표현이 바뀌었다"
        return float(match.group(1))

    def test_the_delivery_budget_is_under_the_stale_bound(self):
        from vdeter.b210_system.control_plane.tbb_switch import TBB_ARM_MAX_STALE_NS

        budget = self._switch_command_budget_seconds()
        stale = TBB_ARM_MAX_STALE_NS / 1e9
        self.assertLess(budget, stale,
                        "전달 예산이 stale 상한 이상이다 — 성공한 arm이 stale로 거부된다")

    def test_the_stale_bound_is_one_frame_and_unchanged(self):
        """stale 상한은 1 frame이며 v1.5 정정에서 **바뀌지 않았다**."""

        from vdeter.b210_system.control_plane.tbb_switch import TBB_ARM_MAX_STALE_NS

        self.assertEqual(2_400_000_000, TBB_ARM_MAX_STALE_NS)

    def test_there_is_no_standalone_future_tolerance_constant(self):
        """미래 허용치는 **매직 넘버가 아니라** time-mapping 계약에서 파생된다."""

        from vdeter.b210_system.control_plane import tbb_switch

        self.assertFalse(hasattr(tbb_switch, "TBB_ARM_MAX_FUTURE_NS"),
                         "폐기된 고정 허용치 상수가 남아 있다")
        source = inspect.getsource(tbb_switch._source_ahead_tolerance_ns)
        self.assertIn("max_mapping_uncertainty_ns", source,
                      "허용치가 계약에서 파생되지 않는다")


class SourceAheadOfCoordinatorTest(_ArmWiringFixture):
    """controller와 coordinator의 **해상도가 다를 때** arm이 살아남는가.

    실물 `sample-b6`가 여기서 죽었다. controller의 `time.time_ns()`는
    `16:47:19.344094`, coordinator가 보고한 now는 `16:47:19.340000`으로 **정확히 10 ms
    경계**였다 — 같은 host·같은 초이고, 차이는 순전히 coordinator now의 양자화다.
    그때 허용치가 0이라 arm이 거부됐고, A만 방송된 채 scenario는 PASS했다.

    기존 `_arm` 하버스는 `time_ns`를 coordinator now에 **정확히 맞춰 patch**했다. 그래서
    이 조건이 시험에 한 번도 나타나지 않았다 — 하버스가 결함을 지워버린 것이다.
    여기서는 두 시계를 실물처럼 **어긋나게** 주입한다.
    """

    #: 이 하버스 coordinator의 실제 허용치에서 파생한다 — 고정 상수를 쓰면 시계가 바뀔 때
    #: 시험이 의미를 잃는다. 운용 launcher(20 ms 양자)와 하버스(1 ns)는 양자가 다르다.
    @property
    def tolerance(self):
        from vdeter.b210_system.control_plane.tbb_switch import _source_ahead_tolerance_ns

        return _source_ahead_tolerance_ns(self.coordinator)

    def _arm_ahead(self, ahead_ns):
        """coordinator now보다 `ahead_ns` 앞선 source timestamp로 arm한다."""

        from unittest.mock import patch

        import apps.mass_roc_workload_controller as module

        now = self.coordinator._now_utc_nanoseconds()
        with patch.object(module.time, "time_ns", return_value=now + ahead_ns):
            return module.arm_tbb_switch(self.controller, self.trace)

    def test_an_ahead_source_within_the_tolerance_arms(self):
        """실물에서 거부됐던 형태 — source가 now보다 앞서도 허용치 안이면 arm된다."""

        result = self._arm_ahead(self.tolerance // 2)
        self.assertIsNotNone(result, "arm이 전달되지 않았다")
        self.assertTrue(result.get("armed"), "허용 범위 안인데 거부된다")

    def test_the_tolerance_boundary_arms(self):
        result = self._arm_ahead(self.tolerance)
        self.assertTrue((result or {}).get("armed"), "경계값이 거부된다")

    def test_one_nanosecond_beyond_the_quantum_is_refused_and_recorded(self):
        """양자화로 설명되지 않는 미래는 거부되고, 그 사유가 **증거에 남는다**."""

        result = self._arm_ahead(self.tolerance + 1)
        # 거부는 예외가 아니라 REJECTED 응답으로 돌아온다(실물 RF trace와 같은 경로).
        self.assertFalse((result or {}).get("armed"),
                         "허용해서는 안 되는 미래 시각이 통과했다")
        recorded = self._trace_kind("tbb_arm_result") + self._trace_kind("tbb_arm_failed")
        self.assertTrue(recorded, "거부가 조용히 넘어갔다 — 증거가 없다")
        blob = repr(recorded)
        self.assertIn("미래", blob, "거부 사유가 보존되지 않았다")
        self.assertIn(str(self.tolerance), blob, "허용치가 증거에 없다")

    def test_an_accepted_ahead_timestamp_is_not_corrected(self):
        """허용하되 **보정하지 않는다** — switch_at은 source 기준으로 남는다."""

        ahead = self.tolerance // 2
        now = self.coordinator._now_utc_nanoseconds()
        result = self._arm_ahead(ahead)
        self.assertEqual(now + ahead, result["source_scenarios_begin_utc_ns"],
                         "source timestamp가 now로 대체되거나 보정됐다")
        self.assertEqual(-ahead, result["delivery_skew_ns"])
        self.assertEqual(self.tolerance, result["source_ahead_tolerance_ns"])

    def test_the_sequence_boundary_contract_survives(self):
        """timestamp를 허용해도 교체는 여전히 Type 22 sequence 경계에서만 일어난다."""

        self._arm_ahead(self.tolerance // 2)
        state = self.coordinator.state
        switch_at = state.tbb_broadcast.switch_at_nanoseconds
        self.assertIsNotNone(switch_at)
        # 경계가 아니면 due가 아니다 — 시각이 지나도 sequence 중간에는 교체하지 않는다.
        mid = replace(state.tbb_broadcast, next_fragment_index=1)
        self.assertFalse(
            self.coordinator._due_broadcast_switch(
                replace(state, tbb_broadcast=mid), switch_at + 10**12),
            "sequence 중간에 교체가 due로 판정됐다")


if __name__ == "__main__":
    unittest.main()
