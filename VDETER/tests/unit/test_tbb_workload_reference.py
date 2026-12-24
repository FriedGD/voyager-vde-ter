"""세션 기준점 신호 계약시험 (`TBB-C57`·`TBB-C57c`, `DEC-07`).

**v1.5 개정**: 기준점은 `publish_service_start` COMMIT이 **아니라** PoC가 관측하는
`SC-VDE-006`의 `scenarios_begin`이다.

왜 옮겼는가: publish COMMIT과 SC-VDE-006 사이에는 운용 readiness 경로의 Link 17 probe가
끼고, 그 소요가 실측 **17~52 s**로 변동한다. `T_switch`는 probe가 돌기 **전에** plan에
고정되므로 그 변동을 흡수할 수 없다. 같은 후보의 연속 두 run에서 probe가 23 s -> 45 s로
뛰며 교체가 관측 창의 정반대 끝에 떨어졌다 — `sample-b4`(창 끝에서 4.8 s 부족)와
`sample-b5`(창 열리기 전에 교체 완료, A를 한 번도 못 봄). 두 조건의 허용 band는
[36,54]와 [58,107]로 겹치지 않는다.

scenario 시작을 기준점으로 삼으면 probe 소요가 식에서 **사라진다**.

신호는 ROC의 A→B 방송 교체 시각만 정하며 서명·fingerprint·allowlist와 무관하다. 세션당
1회이고, 전환 계획이 없는 배치에서는 아무 상태도 바뀌지 않는다.
"""

from __future__ import annotations

import pathlib
import unittest
from dataclasses import replace

from tests.support.stage4 import build_stage4_software_group
from vdeter.b210_system.deployment import ROC_STATION_ID
from vdeter.mac.tbb import build_allowlist_tbb_profile


class WorkloadReferenceTest(unittest.TestCase):
    def setUp(self):
        self.clock, endpoints = build_stage4_software_group(with_type0=False)
        self.roc = next(
            endpoint.stage4.mac.coordinator
            for endpoint in endpoints
            if endpoint.dependencies.configuration.endpoint.station_id == ROC_STATION_ID
        )
        self.mass = next(
            endpoint.stage4.mac.coordinator
            for endpoint in endpoints
            if endpoint.dependencies.configuration.endpoint.station_id != ROC_STATION_ID
        )
        self.deployment = self.roc.deployment

    def _ab_profiles(self):
        """실제 A/B profile 쌍. version과 start_time만 다르다 (`TBB-C20`)."""

        fixture = self.deployment.tbb_fixture
        a = build_allowlist_tbb_profile(
            self.deployment,
            bulletin_board_version=1,
            start_time=fixture.start_time,
            wideband=False,
        )
        b = build_allowlist_tbb_profile(
            self.deployment,
            bulletin_board_version=2,
            start_time=fixture.start_time + 600,
            wideband=False,
        )
        return a, b

    def _install_switch_plan(self, offset_ns):
        a, b = self._ab_profiles()
        self.roc._profile = replace(
            self.roc.profile,
            canonical_tbb=a,
            tbb_allowlist_profiles=(a, b),
            tbb_broadcast_switch_offset_nanoseconds=offset_ns,
        )

    def _now(self):
        return self.clock.now_utc().total_nanoseconds()

    # --- 전환 계획이 없는 배치 ---

    def test_without_a_switch_plan_nothing_changes(self):
        """전환 offset이 0인 기존 배치는 신호를 받아도 상태가 그대로다."""

        before = self.roc.state
        self.assertFalse(self.roc.accept_workload_reference())
        self.assertIs(before, self.roc.state)

    def test_non_control_endpoint_ignores_the_reference(self):
        before = self.mass.state
        self.assertFalse(self.mass.accept_workload_reference())
        self.assertIs(before, self.mass.state)

    def test_a_single_entry_allowlist_is_still_no_plan(self):
        a, _b = self._ab_profiles()
        self.roc._profile = replace(
            self.roc.profile,
            canonical_tbb=a,
            tbb_allowlist_profiles=(a,),
            tbb_broadcast_switch_offset_nanoseconds=26 * 10**9,
        )
        self.assertFalse(self.roc.accept_workload_reference())
        self.assertIsNone(self.roc.state.tbb_broadcast.switch_at_nanoseconds)

    # --- 기준점 ---

    def test_reference_is_the_calling_instant(self):
        """`TBB-C57b`: 기준점은 호출 시각이다 — 시각을 밖에서 실어 나르지 않는다."""

        offset = 26 * 10**9
        self._install_switch_plan(offset)
        before = self._now()
        self.assertTrue(self.roc.accept_workload_reference())
        switch_at = self.roc.state.tbb_broadcast.switch_at_nanoseconds
        self.assertGreaterEqual(switch_at, before + offset)
        self.assertLessEqual(switch_at, self._now() + offset)

    def test_reference_is_taken_once_per_session(self):
        """`DEC-07`: 두 번째 호출은 기준점을 옮기지 않는다."""

        self._install_switch_plan(26 * 10**9)
        self.assertTrue(self.roc.accept_workload_reference())
        first = self.roc.state.tbb_broadcast.switch_at_nanoseconds
        self.clock.advance(60 * 10**9)
        self.assertFalse(self.roc.accept_workload_reference())
        self.assertEqual(first, self.roc.state.tbb_broadcast.switch_at_nanoseconds)

    def test_an_explicit_reference_is_honoured(self):
        """명시 인자는 그대로 쓴다 — 시험이 결정적 시각을 고정할 수 있어야 한다."""

        offset = 26 * 10**9
        self._install_switch_plan(offset)
        reference = 4_242_424_242_424_242
        self.assertTrue(self.roc.accept_workload_reference(reference))
        self.assertEqual(
            reference + offset, self.roc.state.tbb_broadcast.switch_at_nanoseconds
        )

    # --- 교체 경계 ---

    def test_switch_becomes_due_only_at_a_sequence_boundary(self):
        """`TBB-C27`: Type 22를 마친 경계에서만 교체가 due 하다."""

        self._install_switch_plan(10**9)
        self.assertTrue(self.roc.accept_workload_reference())
        state = self.roc.state
        switch_at = state.tbb_broadcast.switch_at_nanoseconds

        # 아직 시각 전
        self.assertFalse(self.roc._due_broadcast_switch(state, switch_at - 1))
        # 시각은 됐지만 sequence 중간
        mid = state.evolve(
            tbb_broadcast=replace(state.tbb_broadcast, next_fragment_index=2)
        )
        self.assertFalse(self.roc._due_broadcast_switch(mid, switch_at))
        # 시각 + 경계
        self.assertTrue(self.roc._due_broadcast_switch(state, switch_at))
        # 이미 전환한 뒤에는 다시 due 하지 않는다
        done = state.evolve(
            tbb_broadcast=replace(state.tbb_broadcast, switch_done=True)
        )
        self.assertFalse(self.roc._due_broadcast_switch(done, switch_at))



class _RecordingMac:
    """`accept_workload_reference` 호출만 세는 최소 대역. 상태를 노출하지 않는다."""

    def __init__(self, *, is_control=True, raises=False):
        self.is_control = is_control
        self.raises = raises
        self.calls = 0

    def accept_workload_reference(self, reference_utc_nanoseconds=None):
        self.calls += 1
        if self.raises:
            raise RuntimeError("전환 신호 실패")
        return True


class _FakeStage4:
    def __init__(self, coordinator):
        self.mac = type("_Mac", (), {"coordinator": coordinator})()


class _FakeEndpoint:
    """publish commit만 흉내 내는 최소 endpoint."""

    def __init__(self, coordinator=None, *, ok=True):
        self.ok = ok
        self.published = False
        if coordinator is not None:
            self.stage4 = _FakeStage4(coordinator)

    def set_lifecycle_generation(self, generation):
        pass

    def publish_service_start_commit(self):
        from vdeter.common.results import Err, Ok

        self.published = True
        if not self.ok:
            return Err("publish 실패")
        return Ok("started")


class PublishBarrierNoLongerAnchorsTest(unittest.TestCase):
    """`TBB-C57c`: publish barrier는 **더는 기준점을 잡지 않는다**.

    publish/readiness의 나머지 의미는 그대로다 — 상태 전이, 실패 처리, MAC 없는 endpoint의
    정상 publish 모두 보존된다. 바뀐 것은 기준점 결속 하나뿐이다.
    """

    def _client(self, endpoint):
        from vdeter.b210_system.runtime_client import EndpointRuntimeClient

        return EndpointRuntimeClient(
            endpoint_id="ROC",
            run_id="tbb-anchor-run",
            plan_sha256="0" * 64,
            lifecycle_generation=1,
            endpoint=endpoint,
            operations=None,
            event_sender=None,
            host_raw_clock=lambda: 1_000_000_000,
        )

    def _publish(self, client, phase):
        return client._handle_publish_service_start(
            {"barrier_phase": phase, "body": {}, "body_sha256": "0" * 64}
        )

    # --- 기준점을 잡지 않는다 ---------------------------------------------------

    def test_commit_does_not_take_the_reference(self):
        """**부정 대조**: 옛 결속으로 되돌리면 여기가 실패한다."""

        mac = _RecordingMac()
        client = self._client(_FakeEndpoint(mac))
        client.state = "TBB_ACTIVE"
        self._publish(client, "COMMIT")
        self.assertEqual(0, mac.calls,
                         "publish COMMIT이 기준점을 잡았다 — probe 소요가 다시 끼어든다")

    def test_prepare_phase_does_not_take_the_reference(self):
        mac = _RecordingMac()
        client = self._client(_FakeEndpoint(mac))
        client.state = "TBB_ACTIVE"
        self._publish(client, "PREPARE")
        self.assertEqual(0, mac.calls)

    def test_process_start_does_not_take_the_reference(self):
        mac = _RecordingMac()
        self._client(_FakeEndpoint(mac))
        self.assertEqual(0, mac.calls)

    def test_no_runtime_handler_takes_the_reference_any_more(self):
        """어떤 barrier handler도 기준점을 잡지 않는다 — 결속은 scenario 경계로 옮겼다."""

        import inspect

        from vdeter.b210_system.runtime_client import EndpointRuntimeClient

        takers = []
        for name, member in inspect.getmembers(
            EndpointRuntimeClient, predicate=inspect.isfunction
        ):
            if not name.startswith("_handle_"):
                continue
            if "accept_workload_reference" in inspect.getsource(member):
                takers.append(name)
        self.assertEqual([], takers,
                         f"barrier handler가 기준점을 잡는다: {takers}")

    # --- publish/readiness 의미 보존 ----------------------------------------------

    def test_publish_still_transitions_to_running(self):
        client = self._client(_FakeEndpoint(_RecordingMac()))
        client.state = "TBB_ACTIVE"
        response = self._publish(client, "COMMIT")
        self.assertEqual("RUNNING", client.state)
        self.assertEqual("COMPLETED", response["body"]["status"])

    def test_a_failed_publish_still_rejects(self):
        endpoint = _FakeEndpoint(_RecordingMac(), ok=False)
        client = self._client(endpoint)
        client.state = "TBB_ACTIVE"
        response = self._publish(client, "COMMIT")
        self.assertNotEqual("RUNNING", client.state)
        self.assertEqual("REJECTED", response["body"]["status"])

    def test_endpoint_without_a_mac_publishes_normally(self):
        endpoint = _FakeEndpoint(None)
        client = self._client(endpoint)
        client.state = "TBB_ACTIVE"
        response = self._publish(client, "COMMIT")
        self.assertEqual("COMPLETED", response["body"]["status"])
        self.assertTrue(endpoint.published)

    def test_prepare_still_gates_on_state(self):
        client = self._client(_FakeEndpoint(_RecordingMac()))
        client.state = "CONFIGURED"
        response = self._publish(client, "PREPARE")
        self.assertEqual("REJECTED", response["body"]["status"])


class ExactlyOnceTest(unittest.TestCase):
    """`TBB-C57b` 조건 1a: 기준점은 세션의 **첫 workload에서 정확히 한 번** 잡힌다.

    보장은 세 겹이고, 각 겹을 따로 확인한다.

    ① `run_barrier`가 endpoint당 COMMIT을 한 번만 보낸다 (coordinator 쪽).
    ② endpoint의 exact replay cache가 같은 `command_id` 재전송에 **handler를 다시 부르지
       않고** 캐시 응답을 준다.
    ③ `note_workload_reference` 자체가 멱등이다 — 기준점이 이미 있으면 바꾸지 않는다.

    ②가 뚫려도 ③이 막고, ③이 뚫려도 ②가 막는다. 어느 하나에만 기대지 않는다.
    """

    def _roc_with_plan(self, offset_ns=26 * 10**9):
        clock, endpoints = build_stage4_software_group(with_type0=False)
        roc = next(
            endpoint.stage4.mac.coordinator
            for endpoint in endpoints
            if endpoint.dependencies.configuration.endpoint.station_id == ROC_STATION_ID
        )
        deployment = roc.deployment
        fixture = deployment.tbb_fixture
        a = build_allowlist_tbb_profile(
            deployment,
            bulletin_board_version=1,
            start_time=fixture.start_time,
            wideband=False,
        )
        b = build_allowlist_tbb_profile(
            deployment,
            bulletin_board_version=2,
            start_time=fixture.start_time + 600,
            wideband=False,
        )
        roc._profile = replace(
            roc.profile,
            canonical_tbb=a,
            tbb_allowlist_profiles=(a, b),
            tbb_broadcast_switch_offset_nanoseconds=offset_ns,
        )
        return clock, roc

    def test_layer3_repeated_references_are_taken_once(self):
        """③ 신호가 여러 번 와도 MAC 기준점은 한 번만 잡힌다."""

        clock, roc = self._roc_with_plan()
        self.assertTrue(roc.accept_workload_reference())
        first = roc.state.tbb_broadcast.switch_at_nanoseconds

        for step in range(1, 6):
            clock.advance(30 * 10**9)
            self.assertFalse(
                roc.accept_workload_reference(),
                f"{step}번째 신호가 기준점을 다시 잡았다",
            )
            self.assertEqual(first, roc.state.tbb_broadcast.switch_at_nanoseconds)

    def test_layer2_handle_command_dedupes_before_dispatch(self):
        """② `handle_command`의 exact replay cache 조회가 handler dispatch보다 앞이다."""

        import inspect

        from vdeter.b210_system.runtime_client import EndpointRuntimeClient

        source = inspect.getsource(EndpointRuntimeClient.handle_command)
        lookup = source.index("self._replay.get(command_id)")
        dispatch = source.index("handler = getattr(self,")
        self.assertLess(
            lookup, dispatch, "replay cache 조회가 handler dispatch보다 뒤에 있다"
        )
        self.assertIn("return cached_response", source)

    def test_layer1_run_barrier_has_no_retransmit_loop(self):
        """① `run_barrier`의 COMMIT 전송에 재시도 루프가 없다."""

        import ast
        import inspect
        import textwrap

        from vdeter.b210_system.coordinator import RuntimeCoordinator

        source = textwrap.dedent(inspect.getsource(RuntimeCoordinator.run_barrier))
        function = ast.parse(source).body[0]
        whiles = [node for node in ast.walk(function) if isinstance(node, ast.While)]
        self.assertEqual([], whiles, "run_barrier에 while 재시도 루프가 있다")
        names = {
            node.id for node in ast.walk(function) if isinstance(node, ast.Name)
        } | {
            node.attr for node in ast.walk(function) if isinstance(node, ast.Attribute)
        }
        for banned in ("retry", "resend", "retransmit"):
            self.assertFalse(
                any(banned in name.lower() for name in names),
                f"run_barrier가 {banned} 관련 이름을 쓴다",
            )

    def test_the_scenario_seam_is_the_only_taker(self):
        """기준점을 잡는 곳은 `TbbSwitchSeam.tbb_arm_switch` 하나다."""

        import inspect

        from vdeter.b210_system.control_plane import tbb_switch
        from vdeter.b210_system import runtime_client

        takers = []
        for module in (tbb_switch, runtime_client):
            for name, member in inspect.getmembers(module, inspect.isclass):
                for method_name, method in inspect.getmembers(member, inspect.isfunction):
                    try:
                        source = inspect.getsource(method)
                    except (OSError, TypeError):
                        continue
                    if "accept_workload_reference(" in source:
                        takers.append(f"{name}.{method_name}")
        self.assertEqual(["TbbSwitchSeam.tbb_arm_switch"], sorted(set(takers)))


class ShortRunAndCancelTest(unittest.TestCase):
    """`TBB-C57b` 조건 1d: 짧은 시나리오·두 번째 workload·취소/timeout.

    재전환이 없고, 정지 뒤 늦은 예약 송신이 남지 않아야 한다.
    """

    def setUp(self):
        self.clock, endpoints = build_stage4_software_group(with_type0=False)
        self.roc = next(
            endpoint.stage4.mac.coordinator
            for endpoint in endpoints
            if endpoint.dependencies.configuration.endpoint.station_id == ROC_STATION_ID
        )
        deployment = self.roc.deployment
        fixture = deployment.tbb_fixture
        self.a = build_allowlist_tbb_profile(
            deployment,
            bulletin_board_version=1,
            start_time=fixture.start_time,
            wideband=False,
        )
        self.b = build_allowlist_tbb_profile(
            deployment,
            bulletin_board_version=2,
            start_time=fixture.start_time + 600,
            wideband=False,
        )
        self.c = build_allowlist_tbb_profile(
            deployment,
            bulletin_board_version=3,
            start_time=fixture.start_time + 1200,
            wideband=False,
        )

    def _plan(self, offset_ns, allowlist=None):
        self.roc._profile = replace(
            self.roc.profile,
            canonical_tbb=self.a,
            tbb_allowlist_profiles=allowlist or (self.a, self.b),
            tbb_broadcast_switch_offset_nanoseconds=offset_ns,
        )

    def test_a_short_scenario_ending_before_the_switch_does_not_switch(self):
        """workload가 교체 시각 전에 끝나면 전환이 일어나지 않는다 — A만 방송된다."""

        self._plan(600 * 10**9)
        self.assertTrue(self.roc.accept_workload_reference())
        state = self.roc.state
        switch_at = state.tbb_broadcast.switch_at_nanoseconds
        early = switch_at - 500 * 10**9
        self.assertFalse(self.roc._due_broadcast_switch(state, early))
        self.assertEqual(0, state.tbb_broadcast.profile_index)
        self.assertFalse(state.tbb_broadcast.switch_done)

    def test_stop_drain_clears_the_schedule_so_nothing_fires_later(self):
        """`R-11`: 정지 경로가 교체 예약과 encode된 fragment를 남기지 않는다."""

        self._plan(10**9)
        self.assertTrue(self.roc.accept_workload_reference())
        self.assertIsNotNone(self.roc.state.tbb_broadcast.switch_at_nanoseconds)

        drained = self.roc._on_stop_drain(self.roc.state, "cause", [])
        broadcast = drained.tbb_broadcast
        self.assertIsNone(broadcast.switch_at_nanoseconds, "정지 뒤 교체 예약이 남았다")
        self.assertEqual((), broadcast.encoded_packets, "정지 뒤 송신 대상이 남았다")
        self.assertIsNone(broadcast.pending_command_id)
        self.assertEqual(0, broadcast.profile_index)
        self.assertEqual((), drained.tbb_candidates)
        self.assertEqual((), drained.tbb_assembly_contexts)
        self.assertIsNone(drained.active_tbb)

    def test_after_stop_drain_no_switch_can_become_due(self):
        """정지 뒤에는 시각이 아무리 흘러도 교체가 due 하지 않는다."""

        self._plan(10**9)
        self.assertTrue(self.roc.accept_workload_reference())
        drained = self.roc._on_stop_drain(self.roc.state, "cause", [])
        now = self.clock.now_utc().total_nanoseconds()
        for ahead in (10**9, 10**12, 10**15):
            with self.subTest(ahead=ahead):
                self.assertFalse(self.roc._due_broadcast_switch(drained, now + ahead))

    def test_tbb_expiry_abort_leaves_no_candidates(self):
        """만료 중단 경로가 후보를 남기지 않는다 — 늦은 재선택이 없다."""

        self._plan(10**9)
        aborted = self.roc._abort_on_tbb_expiry(self.roc.state, "cause", [])
        self.assertEqual((), aborted.tbb_candidates)
        self.assertIsNone(aborted.active_tbb)

    def test_a_second_workload_cannot_rearm_the_switch(self):
        """두 번째 workload의 기준점 신호는 거절된다 — 남은 항목이 있어도 마찬가지다."""

        self._plan(10**9, allowlist=(self.a, self.b, self.c))
        self.assertTrue(self.roc.accept_workload_reference())
        first = self.roc.state.tbb_broadcast.switch_at_nanoseconds

        switched = self.roc.state.evolve(
            tbb_broadcast=replace(
                self.roc.state.tbb_broadcast, profile_index=1, switch_done=True
            )
        )
        self.roc._repository.commit(switched)

        for step in range(3):
            self.clock.advance(120 * 10**9)
            self.assertFalse(
                self.roc.accept_workload_reference(),
                f"{step + 2}번째 workload가 기준점을 다시 잡았다",
            )
        state = self.roc.state
        self.assertEqual(first, state.tbb_broadcast.switch_at_nanoseconds)
        self.assertEqual(1, state.tbb_broadcast.profile_index)
        self.assertEqual(3, len(self.roc.profile.tbb_allowlist))
        self.assertFalse(
            self.roc._due_broadcast_switch(
                state, self.clock.now_utc().total_nanoseconds() + 10**12
            )
        )


class TheArmIsTheOnlyProductionAnchorTest(unittest.TestCase):
    """기준점을 잡는 **생산 경로 호출자가 arm 하나뿐인가**.

    v1.5에서 `runtime_client._note_workload_reference`(publish COMMIT 경로)를 제거했다.
    다른 곳에서 인자 없이 `accept_workload_reference()`를 부르면 그쪽이 **먼저** 기준점을
    선점하고, 뒤이은 arm은 once-per-session 규칙에 걸려 `armed=false`로 조용히 거부된다.
    그 run은 교체가 `scenarios_begin + 12.0 s`가 아닌 엉뚱한 시각에 걸리거나 아예 A만
    방송한 채 **PASS로 끝난다** — PoC는 `B_NOT_OBSERVED`만 남긴다.

    그래서 호출자 집합 자체를 고정한다. 새 호출자를 들이려면 이 시험을 먼저 고쳐야 한다.
    """

    ALLOWED = {
        # 정의와 그 내부 사용.
        "src/vdeter/mac/coordinator.py",
        # 유일한 생산 호출자 — §16.2 TEST socket으로 들어오는 arm.
        "src/vdeter/b210_system/control_plane/tbb_switch.py",
    }

    def test_no_other_production_caller_anchors_the_session(self):
        import os

        vdeter = pathlib.Path(__file__).resolve().parents[2]
        roots = [(vdeter, "src"), (vdeter.parent, "apps")]
        found = set()
        for base, top in roots:
            for dirpath, _dirnames, filenames in os.walk(base / top):
                for name in filenames:
                    if not name.endswith(".py"):
                        continue
                    path = pathlib.Path(dirpath) / name
                    text = path.read_text(encoding="utf-8", errors="replace")
                    if "accept_workload_reference" not in text:
                        continue
                    found.add(path.relative_to(base).as_posix())
        self.assertEqual(
            self.ALLOWED, found,
            "기준점을 잡는 생산 호출자 집합이 바뀌었다 — arm이 선점당하면 교체가 "
            "엉뚱한 시각에 걸리거나 A만 방송한 채 run이 PASS한다")

    def test_the_arm_passes_an_explicit_reference(self):
        """arm은 수신 시각이 아니라 canonical `scenarios_begin`을 넘긴다."""

        import inspect

        from vdeter.b210_system.control_plane.tbb_switch import TbbSwitchSeam

        source = inspect.getsource(TbbSwitchSeam.tbb_arm_switch)
        self.assertIn("accept_workload_reference(int(scenarios_begin_utc_ns))", source,
                      "arm이 인자 없이 불러 호출 시각을 기준점으로 삼는다")


if __name__ == "__main__":
    unittest.main()
