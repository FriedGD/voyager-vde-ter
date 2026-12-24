"""무선(OTA) 단일 stack graph·route·증거 계약.

§8.1 `test_ota_routing_graph.py` 행 전체를 담는다.

- graph(2단계): 한 stack graph, `rf_b_stack is None`, canonical identity, 재시작 보존,
  실행 중 profile 변경 거부
- route(3단계 P7): 여섯 addressed route와 단일 방송, 잘못된 채널·source·pairwise 거부,
  sidecar·endpoint 재시작의 profile 보존, OTA 전용 RF 기록
- scenario guard(P8): TBB baseline/replay/recovery seeding과 Type0 route 검사·encode
- 증거 전달(P9): launcher 수락 evidence의 RF 필드, 단일 TX ACK와 수신자 성공 구분

기대값은 명세 §4.1·§4.3의 **문자 그대로의 상수**로 적는다. 검증 대상(route 표·seeder)의
출력을 기대값으로 재사용하지 않는다. 동축 기대값은 기존 값 그대로다.
"""

from __future__ import annotations

import dataclasses
import hashlib
import importlib.util
import json
import shutil
import sys
import tempfile
import time
import unittest
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from vdeter.b210_system import routing
from vdeter.b210_system.configuration import ConfigurationLoader
from vdeter.b210_system.routing import RouteContext, RouteSidecar, resolve_lane_plan_route
from vdeter.b210_system.support import _LogicalWindow
from vdeter.b210_system.wiring import RestartFactory, build_b210_endpoint
from vdeter.common.errors import ErrorCategory, ErrorCode, Layer
from vdeter.common.results import internal_error

from tests.support.stage4 import HAS_CRYPTO, crypto_dependencies, deployment_profile
from tests.support.stage7 import stage7_test_signer
from tests.unit.test_stage7_configuration import (
    DATA_PROFILE_17,
    build_mass_b_source,
    build_roc_source,
    build_source,
)

COAX_LANE_MAP = "STAGE7_C1_C6_TRIANGLE_V1"
OTA_LANE_MAP = "OTA_SINGLE_TX_RX_V1"
COAX_LINE = f'lane_map_profile = "{COAX_LANE_MAP}"'
OTA_LINE = f'lane_map_profile = "{OTA_LANE_MAP}"'
STATIONS = {"MASS-A": 111111111, "ROC": 222222222, "MASS-B": 333333333}
BUILDERS = {"MASS-A": build_source, "ROC": build_roc_source, "MASS-B": build_mass_b_source}


class _UnusedWorker:
    """graph 조립은 worker를 열지 않는다 — 열리면 시험이 실패해야 한다."""

    def __init__(self, *args, **kwargs):
        raise AssertionError("graph 조립 중 worker가 열리면 안 됩니다")

    @staticmethod
    def discover(_selector):
        return ()


def _load(endpoint_id, *, ota):
    mutate = (lambda text: text.replace(COAX_LINE, OTA_LINE)) if ota else None
    loaded = ConfigurationLoader().load_endpoint_configuration(
        BUILDERS[endpoint_id](mutate=mutate), DATA_PROFILE_17, run_id="ota-graph-unit"
    )
    if loaded.is_err:
        raise AssertionError(loaded.error)
    return loaded.value


@unittest.skipUnless(HAS_CRYPTO, "cryptography extra가 필요합니다")
class OtaGraphTests(unittest.TestCase):
    def _build(self, endpoint_id="MASS-A", *, ota=True):
        resolved = _load(endpoint_id, ota=ota)
        signer, certificate_der, fingerprint = stage7_test_signer()
        built = build_b210_endpoint(
            resolved,
            deployment_profile(expected_fingerprint=fingerprint),
            crypto_dependencies=crypto_dependencies(
                signer, certificate_der, is_control=endpoint_id == "ROC"
            ),
            worker_factory=_UnusedWorker,
            host_raw_clock=time.monotonic_ns,
        )
        self.assertTrue(built.is_ok, getattr(built, "error", None))
        return built.value

    def _assert_single_stack(self, endpoint):
        graph = endpoint.b210_graph
        rf_a = graph["rf_a_stack"]
        self.assertIsNotNone(rf_a)
        self.assertIsNone(graph["rf_b_stack"])
        self.assertEqual(0, rf_a.lane_index)
        self.assertIs(endpoint._phy, rf_a.facade)
        self.assertIs(endpoint._phy_radio_bridge, rf_a.bridge)
        self.assertEqual((rf_a,), graph["dispatcher"]._stacks)
        self.assertEqual(
            {"sidecar", "wrapper", "rf_a_stack", "rf_b_stack", "dispatcher",
             "lane_generation", "hardware_clock_id"} - set(graph),
            set(),
        )
        self.assertIsNone(endpoint._validate_effective_graph())

    def test_ota_graph_has_one_real_stack_and_no_rf_b(self):
        for endpoint_id in ("MASS-A", "ROC", "MASS-B"):
            with self.subTest(endpoint=endpoint_id):
                self._assert_single_stack(self._build(endpoint_id))

    def test_graph_facades_carry_the_profile_phy_cfo_envelope(self):
        """RF 프로필의 PHY 수신 CFO 포락선이 lane facade와 graph에 실린다 (OTA 3000, 동축 2200)."""
        graph = self._build(ota=True).b210_graph
        self.assertEqual(3000.0, graph["phy_cfo_search_max_hz"])
        self.assertEqual(3000.0, graph["rf_a_stack"].facade.cfo_search_max_hz)
        self.assertEqual(OTA_LANE_MAP, graph["rf_a_stack"].facade.rf_profile_id)
        coax = self._build(ota=False).b210_graph
        self.assertEqual(2200.0, coax["phy_cfo_search_max_hz"])
        for stack in (coax["rf_a_stack"], coax["rf_b_stack"]):
            self.assertEqual(2200.0, stack.facade.cfo_search_max_hz)
            self.assertEqual(COAX_LANE_MAP, stack.facade.rf_profile_id)

    def test_coax_graph_keeps_two_isolated_stacks(self):
        endpoint = self._build(ota=False)
        graph = endpoint.b210_graph
        self.assertEqual([0, 1], [graph["rf_a_stack"].lane_index, graph["rf_b_stack"].lane_index])
        self.assertIsNot(graph["rf_a_stack"].facade, graph["rf_b_stack"].facade)
        self.assertEqual(2, len(graph["dispatcher"]._stacks))
        self.assertIsNone(endpoint._validate_effective_graph())

    def test_ota_restart_rebuilds_the_same_single_stack_shape(self):
        endpoint = self._build()
        sidecar = endpoint.b210_graph["sidecar"]
        base = endpoint.b210_graph["lane_generation"]
        seen = [endpoint.b210_graph["rf_a_stack"]]
        for cycle in range(1, 4):
            with endpoint._service_lock:
                endpoint._reset_stage5_runtime_locked()
            graph = endpoint.b210_graph
            self.assertEqual(base + cycle, graph["lane_generation"])
            self.assertIs(sidecar, graph["sidecar"])
            for old in seen:
                self.assertIsNot(old, graph["rf_a_stack"])
            seen.append(graph["rf_a_stack"])
            self._assert_single_stack(endpoint)
        self.assertIsInstance(endpoint._b210_restart_factory, RestartFactory)
        self.assertEqual(3, endpoint._b210_restart_factory.call_count)
        self.assertFalse(endpoint._tx_inhibited)

    def test_ota_validation_rejects_a_second_stack_or_an_aliased_rf_b(self):
        endpoint = self._build()
        graph = endpoint.b210_graph
        coax_graph = self._build(ota=False).b210_graph
        for rf_b in (graph["rf_a_stack"], coax_graph["rf_b_stack"]):
            with self.subTest(rf_b=rf_b.lane_index):
                graph["rf_b_stack"] = rf_b
                self.assertIsNotNone(endpoint._validate_effective_graph())
        graph["rf_b_stack"] = None
        self.assertIsNone(endpoint._validate_effective_graph())
        graph["rf_a_stack"] = coax_graph["rf_b_stack"]
        self.assertIsNotNone(endpoint._validate_effective_graph())

    def test_single_stack_dispatcher_closes_a_window_on_lane_zero_alone(self):
        # §7.2 검증 전용: support.py 무수정으로 한 stack에서 창 완료·오류가 끝난다.
        endpoint = self._build()
        radio = endpoint.dependencies.radio
        dispatcher = endpoint.b210_graph["dispatcher"]
        finished = []
        dispatcher._support = SimpleNamespace(
            _endpoint=SimpleNamespace(_radio=radio),
            finish_logical_window=lambda command, key, **kwargs: finished.append(
                (command, key, kwargs)
            ),
        )
        window = _LogicalWindow(("VDETER_UPPER_100_TEST", 1), "command", True)
        window.expected_lanes = set(radio.rx_lanes_for("VDETER_UPPER_100_TEST"))
        self.assertEqual({0}, window.expected_lanes)
        dispatcher._windows[window.key] = window
        error = internal_error(
            Layer.RADIO, ErrorCode.RADIO_RX_TIMEOUT, ErrorCategory.DEVICE, "lane RX terminal 오류"
        ).error
        dispatcher._lane_terminal(window, 0, error=error)
        self.assertEqual([("command", window.key, {"error": error})], finished)
        self.assertNotIn(window.key, dispatcher._windows)

    def test_coax_validation_still_requires_two_stacks(self):
        endpoint = self._build(ota=False)
        endpoint.b210_graph["rf_b_stack"] = None
        self.assertIsNotNone(endpoint._validate_effective_graph())

    def test_profile_change_during_operation_is_refused_not_converted(self):
        for ota_first in (True, False):
            with self.subTest(built_as="OTA" if ota_first else "COAX"):
                endpoint = self._build(ota=ota_first)
                graph_before = endpoint.b210_graph
                other = _load("MASS-A", ota=not ota_first)
                endpoint._b210_resolved = dataclasses.replace(
                    endpoint._b210_resolved,
                    lane_map_profile=other.lane_map_profile,
                    lanes=other.lanes,
                )
                self.assertIsNotNone(endpoint._validate_effective_graph())
                with endpoint._service_lock:
                    endpoint._reset_stage5_runtime_locked()
                # 재시작이 새 profile 모양으로 graph를 바꾸지 않고 거부한다.
                self.assertIs(graph_before, endpoint.b210_graph)
                self.assertTrue(endpoint._tx_inhibited)
                self.assertIsNotNone(endpoint._validate_effective_graph())


# ---------------------------------------------------------------------------
# 3단계 P7 — OTA route 표·profile 선택·단일 방송·OTA 전용 기록
# ---------------------------------------------------------------------------

UPPER = "VDETER_UPPER_100_TEST"
LOWER = "VDETER_LOWER_100_TEST"
OTA_BROADCAST_ID = "OTA_ROC_BROADCAST"
RF_KEYS = (
    "rf_profile_id",
    "medium",
    "path_semantics",
    "logical_path_ids",
    "intended_receiver_endpoints",
)
OTA_RF_IDENTITY = {
    "rf_profile_id": "OTA_SINGLE_TX_RX_V1",
    "medium": "OTA",
    "path_semantics": "LOGICAL_DIRECTED_LINK",
}

#: 명세 §4.1 표: (송신, 대상) → (논리 채널, OTA children, 논리 방향, 의도된 수신자).
OTA_SPEC_ROUTES = {
    ("ROC", "MASS-A"): (UPPER, ((0, "C1"),), ("C1",), ("MASS-A",)),
    ("MASS-A", "ROC"): (LOWER, ((0, "C2"),), ("C2",), ("ROC",)),
    ("ROC", "MASS-B"): (UPPER, ((0, "C3"),), ("C3",), ("MASS-B",)),
    ("MASS-B", "ROC"): (LOWER, ((0, "C4"),), ("C4",), ("ROC",)),
    ("MASS-A", "MASS-B"): (UPPER, ((0, "C5"),), ("C5",), ("MASS-B",)),
    ("MASS-B", "MASS-A"): (UPPER, ((0, "C6"),), ("C6",), ("MASS-A",)),
}
OTA_SPEC_BROADCAST = (UPPER, ((0, OTA_BROADCAST_ID),), ("C1", "C3"), ("MASS-A", "MASS-B"))

#: 기존 동축 §15.1 값 — 바꾸지 않는다.
COAX_SPEC_ROUTES = {
    ("ROC", "MASS-A"): (UPPER, ((0, "C1"),)),
    ("ROC", "MASS-B"): (UPPER, ((1, "C3"),)),
    ("ROC", "BROADCAST"): (UPPER, ((0, "C1"), (1, "C3"))),
    ("MASS-A", "ROC"): (LOWER, ((0, "C2"),)),
    ("MASS-B", "ROC"): (LOWER, ((0, "C4"),)),
    ("MASS-A", "MASS-B"): (UPPER, ((1, "C5"),)),
    ("MASS-B", "MASS-A"): (UPPER, ((1, "C6"),)),
}


def _context(source, destination):
    broadcast = destination == "BROADCAST"
    return RouteContext(
        method_kind="build_packet",
        source_station_id=STATIONS[source],
        destination_kind="BROADCAST" if broadcast else "ADDRESSED",
        destination_station_id=None if broadcast else STATIONS[destination],
        original_source_station_id=None,
        original_destination_kind=None,
        original_destination_station_id=None,
        request_digest="0" * 64,
    )


def _route_private_code(error):
    return (error.error.details.as_dict() or {}).get("stage7_private_code")


def _bind_burst(sidecar, source, destination, burst_id_value, *, seed=1):
    """sidecar에 packet route를 promote하고 burst를 결속한다. packet ID 값을 돌려준다."""

    from vdeter.common.identifiers import DeterministicIdSource

    broadcast = destination == "BROADCAST"
    route = {
        "source": STATIONS[source],
        "destination": ("BROADCAST", None) if broadcast else ("ADDRESSED", STATIONS[destination]),
        "original_source": None,
        "original_destination": None,
    }
    pending = sidecar.begin_pending("build_packet", "0" * 64, route)
    assert pending.is_ok, pending
    packet_id = DeterministicIdSource(seed).new_packet_id()
    promoted = sidecar.promote_packets(pending.value, (packet_id,), link_id=11)
    assert promoted.is_ok, promoted
    bound = sidecar.bind_burst(packet_id.value, burst_id_value)
    assert bound.is_ok, bound
    return packet_id.value


def _reserved_records(sidecar):
    return [item for item in sidecar.evidence() if item["kind"] == "burst_reserved"]


class OtaRouteResolverTests(unittest.TestCase):
    def test_six_addressed_ota_routes_are_single_lane_zero_children(self):
        for (source, destination), (channel, children, _logical, _rx) in OTA_SPEC_ROUTES.items():
            with self.subTest(route=(source, destination)):
                resolved, error = resolve_lane_plan_route(
                    source, _context(source, destination), channel,
                    lane_map_profile=OTA_LANE_MAP,
                )
                self.assertIsNone(error)
                self.assertEqual((children, (), "SINGLE_CHILD"), resolved)

    def test_ota_roc_broadcast_is_one_physical_burst_not_two_children(self):
        resolved, error = resolve_lane_plan_route(
            "ROC", _context("ROC", "BROADCAST"), UPPER, lane_map_profile=OTA_LANE_MAP
        )
        self.assertIsNone(error)
        self.assertEqual((((0, OTA_BROADCAST_ID),), (), "OTA_SINGLE_TX_BROADCAST"), resolved)

    def test_coax_routes_are_unchanged_by_default_and_by_explicit_profile(self):
        for kwargs in ({}, {"lane_map_profile": COAX_LANE_MAP}):
            for (source, destination), (channel, children) in COAX_SPEC_ROUTES.items():
                with self.subTest(kwargs=kwargs, route=(source, destination)):
                    resolved, error = resolve_lane_plan_route(
                        source, _context(source, destination), channel, **kwargs
                    )
                    self.assertIsNone(error)
                    scope = "TWO_CHILD_BROADCAST" if len(children) == 2 else "SINGLE_CHILD"
                    self.assertEqual((children, (), scope), resolved)

    def test_route_tables_are_the_spec_values_and_no_deleted_fanout_is_back(self):
        from vdeter.b210_system import ipc

        self.assertEqual(
            {key: (channel, children) for key, (channel, children, _l, _r)
             in OTA_SPEC_ROUTES.items()}
            | {("ROC", "BROADCAST"): OTA_SPEC_BROADCAST[:2]},
            routing.OTA_ROUTE_TABLE,
        )
        self.assertEqual(COAX_SPEC_ROUTES, routing.CANONICAL_ROUTE_TABLE)
        self.assertEqual({"MASS-A": (0, "C1"), "MASS-B": (1, "C3")}, routing.PAIRWISE_EDGE_CHILD)
        self.assertNotIn(OTA_BROADCAST_ID, ipc.PATH_IDS)
        for name in ("BROADCAST_FANOUT_CHILDREN", "broadcast_fanout_optin"):
            self.assertFalse(hasattr(routing, name), name)
        for name in ("set_wired_broadcast_optin", "bind_broadcast_fanout_burst"):
            self.assertFalse(hasattr(RouteSidecar, name), name)
        self.assertEqual(
            ["burst_id_value", "lane_generation", "channel_name", "children", "skipped",
             "route", "fanout_scope"],
            [field.name for field in dataclasses.fields(routing.LaneExecutionPlan)],
        )

    def test_ota_rejects_wrong_source_channel_and_destination(self):
        cases = (
            ("ROC", _context("MASS-A", "ROC"), LOWER),  # source가 local endpoint와 다름
            ("ROC", _context("ROC", "MASS-A"), LOWER),  # 논리 채널 불일치
            ("MASS-A", _context("MASS-A", "ROC"), UPPER),
            ("MASS-A", _context("MASS-A", "BROADCAST"), UPPER),  # MASS 방송 없음
            ("ROC", _context("ROC", "BROADCAST"), LOWER),
        )
        for endpoint_id, context, channel in cases:
            with self.subTest(endpoint=endpoint_id, channel=channel):
                resolved, error = resolve_lane_plan_route(
                    endpoint_id, context, channel, lane_map_profile=OTA_LANE_MAP
                )
                self.assertIsNone(resolved)
                self.assertEqual("LANE_ROUTE_INVALID", _route_private_code(error))

    def test_ota_rejects_any_pairwise_edge(self):
        for destination, channel in (("BROADCAST", UPPER), ("MASS-A", UPPER)):
            for edge in ("MASS-A", "MASS-B"):
                with self.subTest(destination=destination, edge=edge):
                    resolved, error = resolve_lane_plan_route(
                        "ROC", _context("ROC", destination), channel,
                        pairwise_edge=edge, lane_map_profile=OTA_LANE_MAP,
                    )
                    self.assertIsNone(resolved)
                    self.assertEqual("LANE_ROUTE_INVALID", _route_private_code(error))
        # 동축 pairwise는 기존 그대로다.
        resolved, error = resolve_lane_plan_route(
            "ROC", _context("ROC", "BROADCAST"), UPPER, pairwise_edge="MASS-B"
        )
        self.assertIsNone(error)
        self.assertEqual(
            (((1, "C3"),), ((0, "C1", "SKIPPED_ABSENT_BY_PLAN"),), "PAIRWISE_SINGLE_CHILD"),
            resolved,
        )

    def test_unknown_lane_map_profile_is_a_route_error(self):
        resolved, error = resolve_lane_plan_route(
            "ROC", _context("ROC", "MASS-A"), UPPER, lane_map_profile="OTA-SINGLE-TX-RX-V1"
        )
        self.assertIsNone(resolved)
        self.assertEqual("LANE_ROUTE_INVALID", _route_private_code(error))


class OtaRouteSidecarTests(unittest.TestCase):
    def test_sidecar_holds_the_profile_with_coax_default(self):
        self.assertEqual(COAX_LANE_MAP, RouteSidecar().lane_map_profile)
        self.assertEqual(OTA_LANE_MAP, RouteSidecar(lane_map_profile=OTA_LANE_MAP).lane_map_profile)
        with self.assertRaises(ValueError):
            RouteSidecar(lane_map_profile="C1-C6-STANDARD")

    def test_ota_reservation_records_the_rf_meaning_fields(self):
        expected = dict(OTA_SPEC_ROUTES)
        expected[("ROC", "BROADCAST")] = OTA_SPEC_BROADCAST
        for (source, destination), (channel, children, logical, receivers) in expected.items():
            with self.subTest(route=(source, destination)):
                sidecar = RouteSidecar(lane_map_profile=OTA_LANE_MAP)
                _bind_burst(sidecar, source, destination, "burst-1")
                reserved = sidecar.reserve_burst("burst-1", source, channel)
                self.assertTrue(reserved.is_ok, getattr(reserved, "error", None))
                scope = ("OTA_SINGLE_TX_BROADCAST" if destination == "BROADCAST"
                         else "SINGLE_CHILD")
                self.assertEqual((children, (), scope), (
                    reserved.value.children, reserved.value.skipped, reserved.value.fanout_scope
                ))
                (record,) = _reserved_records(sidecar)
                self.assertEqual(children, record["children"])
                for key, value in OTA_RF_IDENTITY.items():
                    self.assertEqual(value, record[key])
                self.assertEqual(logical, tuple(record["logical_path_ids"]))
                self.assertEqual(receivers, tuple(record["intended_receiver_endpoints"]))

    def test_coax_reservation_records_have_no_new_keys(self):
        for (source, destination), (channel, children) in COAX_SPEC_ROUTES.items():
            with self.subTest(route=(source, destination)):
                sidecar = RouteSidecar()
                _bind_burst(sidecar, source, destination, "burst-1")
                self.assertTrue(sidecar.reserve_burst("burst-1", source, channel).is_ok)
                (record,) = _reserved_records(sidecar)
                self.assertEqual(
                    {"kind", "lane_generation", "reserved_burst", "children", "skipped",
                     "fanout_scope"},
                    set(record),
                )
                self.assertEqual(children, record["children"])

    def test_ota_pairwise_reservation_is_refused(self):
        sidecar = RouteSidecar(lane_map_profile=OTA_LANE_MAP)
        _bind_burst(sidecar, "ROC", "BROADCAST", "burst-1")
        refused = sidecar.reserve_burst("burst-1", "ROC", UPPER, pairwise_edge="MASS-A")
        self.assertTrue(refused.is_err)
        self.assertEqual([], _reserved_records(sidecar))

    def test_restart_resets_the_ledger_and_keeps_the_profile(self):
        sidecar = RouteSidecar(lane_map_profile=OTA_LANE_MAP)
        _bind_burst(sidecar, "ROC", "BROADCAST", "burst-1")
        self.assertTrue(sidecar.reserve_burst("burst-1", "ROC", UPPER).is_ok)
        sidecar.restart(1)
        self.assertEqual(OTA_LANE_MAP, sidecar.lane_map_profile)
        self.assertIsNone(sidecar.burst_context("burst-1"))
        _bind_burst(sidecar, "ROC", "BROADCAST", "burst-1", seed=2)
        again = sidecar.reserve_burst("burst-1", "ROC", UPPER)
        self.assertTrue(again.is_ok, getattr(again, "error", None))
        self.assertEqual(((0, OTA_BROADCAST_ID),), again.value.children)
        self.assertEqual(1, again.value.lane_generation)


@unittest.skipUnless(HAS_CRYPTO, "cryptography extra가 필요합니다")
class OtaEndpointRouteProfileTests(unittest.TestCase):
    _build = OtaGraphTests._build

    def test_endpoint_sidecar_carries_the_profile_across_rebuilds(self):
        for ota, expected in ((True, OTA_LANE_MAP), (False, COAX_LANE_MAP)):
            with self.subTest(expected=expected):
                endpoint = self._build(ota=ota)
                sidecar = endpoint.b210_graph["sidecar"]
                self.assertEqual(expected, sidecar.lane_map_profile)
                self.assertIs(sidecar, endpoint.dependencies.radio._sidecar)
                for _ in range(2):
                    with endpoint._service_lock:
                        endpoint._reset_stage5_runtime_locked()
                    self.assertIs(sidecar, endpoint.b210_graph["sidecar"])
                    self.assertEqual(expected, endpoint.b210_graph["sidecar"].lane_map_profile)
                self.assertEqual(2, endpoint._b210_restart_factory.call_count)
                self.assertFalse(endpoint._tx_inhibited)

    def test_rebuild_without_a_previous_sidecar_uses_the_resolved_profile(self):
        endpoint = self._build(ota=True)
        endpoint._b210_graph = None
        endpoint._b210_restart_factory.rebuild(endpoint)
        self.assertEqual(OTA_LANE_MAP, endpoint.b210_graph["sidecar"].lane_map_profile)
        self.assertEqual(1, endpoint.b210_graph["lane_generation"])

    def test_rebuild_refuses_a_sidecar_whose_profile_differs(self):
        endpoint = self._build(ota=True)
        graph_before = endpoint.b210_graph
        graph_before["sidecar"] = RouteSidecar(lane_map_profile=COAX_LANE_MAP)
        with endpoint._service_lock:
            endpoint._reset_stage5_runtime_locked()
        self.assertIs(graph_before, endpoint.b210_graph)
        self.assertTrue(endpoint._tx_inhibited)
        self.assertEqual(COAX_LANE_MAP, graph_before["sidecar"].lane_map_profile)


# ---------------------------------------------------------------------------
# 3단계 P8 — scenario guard: profile별 독립 기대 child
# ---------------------------------------------------------------------------

_VDETER_ROOT = Path(__file__).resolve().parents[2]

#: 명세 §4.3 — profile별 허용 물리 child (실행 route 표와 독립된 문자 상수).
OTA_TBB_EXPECTED = {
    ("ROC", "BASELINE_B"): (((0, OTA_BROADCAST_ID),), ("C1", "C3"), ("MASS-A", "MASS-B")),
    ("ROC", "RECOVERY_B"): (((0, OTA_BROADCAST_ID),), ("C1", "C3"), ("MASS-A", "MASS-B")),
    ("MASS-B", "REPLAY_A"): (((0, "C6"),), ("C6",), ("MASS-A",)),
}
COAX_TBB_EXPECTED = {
    ("ROC", "BASELINE_B"): ((0, "C1"), (1, "C3")),
    ("ROC", "RECOVERY_B"): ((0, "C1"), (1, "C3")),
    ("MASS-B", "REPLAY_A"): ((1, "C6"),),
}
TBB_CORPUS = {"BASELINE_B": "B", "RECOVERY_B": "B", "REPLAY_A": "A"}


class _RegistryConfiguration:
    class endpoint:
        from vdeter.profiles.models import RegistryScope

        scope = RegistryScope.OPERATIONAL
        code_version = "ota-route-scenario-test"


class _FixedClock:
    def __init__(self):
        from vdeter.common.time import ClockDomain, TimePoint

        self._utc = TimePoint.from_nanoseconds(
            1_700_000_000_000_000_000, ClockDomain.UTC, "ota-route-utc")
        self._mono = TimePoint.from_nanoseconds(
            1_000_000_000, ClockDomain.MONOTONIC, "ota-route-mono")

    def now_utc(self):
        return self._utc

    def now_monotonic(self):
        return self._mono


def _registries():
    from vdeter.runtime.wiring import build_registries

    built = build_registries(_RegistryConfiguration())
    if built.is_err:  # pragma: no cover
        raise AssertionError(built.error)
    return built.value


def _checked_in_corpus(corpus_id):
    """시험 전용 — 체크인 corpus를 읽는다 (production 입력이 아니다)."""

    from vdeter.b210_system.scenarios import tbb_replay_profile as profile

    raw = (_VDETER_ROOT / profile.CORPUS_MANIFEST_RELPATH).read_bytes()
    manifest = profile.validate_corpus_manifest(json.loads(raw.decode("utf-8")))
    return profile.load_corpus_sequence(
        str(_VDETER_ROOT), manifest, corpus_id,
        manifest_sha256=hashlib.sha256(raw).hexdigest())


def _tbb_seeder(endpoint_id, lane_map_profile, registries=None):
    from vdeter.common.identifiers import DeterministicIdSource

    registries = registries or _registries()
    sidecar = RouteSidecar(lane_generation=0, lane_map_profile=lane_map_profile)
    ids = DeterministicIdSource(4242)
    seeder = routing.ScenarioTbbRouteSeeder(
        sidecar, endpoint_id=endpoint_id,
        message_registry=registries.message_codec,
        link_profile_registry=registries.link_profile,
        id_source=ids)
    return sidecar, seeder, ids


def _promoted(sidecar):
    return [item for item in sidecar.evidence() if item["kind"] == "route_call_promoted"]


class OtaScenarioTbbSeederTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.registries = _registries()
        cls.corpus = {name: _checked_in_corpus(name) for name in ("A", "B")}

    def _seed(self, endpoint_id, phase, lane_map_profile):
        sidecar, seeder, ids = _tbb_seeder(endpoint_id, lane_map_profile, self.registries)
        corpus_id = TBB_CORPUS[phase]
        result = seeder.seed(phase=phase, corpus_id=corpus_id,
                             fragments=self.corpus[corpus_id]["fragments"])
        return sidecar, seeder, ids, result

    def test_ota_seeding_uses_the_single_tx_children_and_adds_rf_fields(self):
        for (endpoint_id, phase), (children, logical, receivers) in OTA_TBB_EXPECTED.items():
            with self.subTest(endpoint=endpoint_id, phase=phase):
                _sidecar, seeder, _ids, result = self._seed(endpoint_id, phase, OTA_LANE_MAP)
                self.assertTrue(result.is_ok, getattr(result, "error", None))
                self.assertEqual(4, len(result.value))
                self.assertEqual(1, seeder.seed_count)
                for entry in result.value:
                    self.assertEqual(children, entry["child_paths"])
                    for key, value in OTA_RF_IDENTITY.items():
                        self.assertEqual(value, entry[key])
                    self.assertEqual(logical, tuple(entry["logical_path_ids"]))
                    self.assertEqual(receivers, tuple(entry["intended_receiver_endpoints"]))
                    self.assertEqual(222_222_222, entry["wire_source_station_id"])
                    self.assertEqual(UPPER, entry["channel"])

    def test_coax_seeding_is_unchanged_and_has_no_rf_fields(self):
        for (endpoint_id, phase), children in COAX_TBB_EXPECTED.items():
            with self.subTest(endpoint=endpoint_id, phase=phase):
                _sidecar, _seeder, _ids, result = self._seed(endpoint_id, phase, COAX_LANE_MAP)
                self.assertTrue(result.is_ok, getattr(result, "error", None))
                for entry in result.value:
                    self.assertEqual(children, entry["child_paths"])
                    for key in RF_KEYS:
                        self.assertNotIn(key, entry)

    def test_ota_expected_children_are_independent_of_the_execution_table(self):
        # 실행 표를 바꿔도 seeder가 조용히 따라가지 않는다 — 독립 상수와 다르면 거부.
        tampered = {
            ("ROC", "BROADCAST"): (UPPER, ((0, "C1"),)),
            ("MASS-B", "MASS-A"): (UPPER, ((0, "C5"),)),
        }
        with mock.patch.dict(routing.OTA_ROUTE_TABLE, tampered):
            for endpoint_id, phase in OTA_TBB_EXPECTED:
                with self.subTest(endpoint=endpoint_id, phase=phase):
                    sidecar, seeder, _ids, result = self._seed(endpoint_id, phase, OTA_LANE_MAP)
                    self.assertTrue(result.is_err)
                    self.assertEqual(0, seeder.seed_count)
                    self.assertEqual([], _promoted(sidecar))
            # 동축 seeding은 OTA 표 변경과 무관하다.
            _sidecar, _seeder, _ids, coax = self._seed("ROC", "BASELINE_B", COAX_LANE_MAP)
            self.assertTrue(coax.is_ok, getattr(coax, "error", None))

    def test_ota_keeps_the_phase_corpus_and_byte_guards(self):
        sidecar, seeder, _ids = _tbb_seeder("MASS-B", OTA_LANE_MAP, self.registries)
        self.assertTrue(seeder.seed(phase="BASELINE_B", corpus_id="B",
                                    fragments=self.corpus["B"]["fragments"]).is_err)
        roc_sidecar, roc, _ids = _tbb_seeder("ROC", OTA_LANE_MAP, self.registries)
        self.assertTrue(roc.seed(phase="BASELINE_B", corpus_id="A",
                                 fragments=self.corpus["A"]["fragments"]).is_err)
        broken = [dict(item) for item in self.corpus["B"]["fragments"]]
        broken[1]["packet"] = bytes(54)
        self.assertTrue(roc.seed(phase="BASELINE_B", corpus_id="B", fragments=broken).is_err)
        self.assertEqual([], _promoted(sidecar))
        self.assertEqual([], _promoted(roc_sidecar))

    def test_ota_seeded_broadcast_reserves_one_burst_through_the_phy_facade(self):
        from vdeter.b210_system.phy_facade import DiagnosticPhyFacade, PhyDiagnosticSink
        from vdeter.common.contracts.phy import PhyEncodeRequest
        from vdeter.common.identifiers import LinkId
        from vdeter.mac.tbb import UPPER_CHANNEL

        sidecar, _seeder, ids, result = self._seed("ROC", "BASELINE_B", OTA_LANE_MAP)
        self.assertTrue(result.is_ok, getattr(result, "error", None))
        clock = _FixedClock()
        facade = DiagnosticPhyFacade(
            self.registries.phy_profile, clock, ids,
            diagnostic_sink=PhyDiagnosticSink(lane_index=0, lane_generation=0),
            route_sidecar=sidecar)
        entry = result.value[0]
        encoded = facade.encode_packet(PhyEncodeRequest(
            packet_id=entry["packet_id"], link_id=LinkId(11), channel=UPPER_CHANNEL,
            transmit_at=clock.now_utc(), packet=entry["packet"]))
        self.assertTrue(encoded.is_ok, getattr(encoded, "error", None))
        burst = encoded.value.burst_id.value
        plan = sidecar.reserve_burst(burst, "ROC", UPPER)
        self.assertTrue(plan.is_ok, getattr(plan, "error", None))
        self.assertEqual(((0, OTA_BROADCAST_ID),), plan.value.children)
        self.assertEqual("OTA_SINGLE_TX_BROADCAST", plan.value.fanout_scope)
        (record,) = _reserved_records(sidecar)
        self.assertEqual(("MASS-A", "MASS-B"), tuple(record["intended_receiver_endpoints"]))


def _type0_encoder(lane_map_profile, endpoint_id="MASS-B"):
    from vdeter.common.identifiers import DeterministicIdSource
    from vdeter.link.messages.builtins import build_message_registry
    from vdeter.profiles.link_phy import build_link_profile_registry
    from vdeter.profiles.models import RegistryScope

    messages = build_message_registry(RegistryScope.OPERATIONAL).value
    profiles = build_link_profile_registry(RegistryScope.OPERATIONAL).value
    messages.freeze()
    profiles.freeze()
    sidecar = RouteSidecar(lane_map_profile=lane_map_profile)
    encoder = routing.ScenarioType0RouteEncoder(
        sidecar, endpoint_id=endpoint_id, message_registry=messages,
        link_profile_registry=profiles, id_source=DeterministicIdSource(7))
    return sidecar, encoder


def _type0_seed(encoder, variant_id="si1-limit4", **overrides):
    from vdeter.b210_system.scenarios import type0_mac_profile as profile

    kwargs = {
        "variant_id": variant_id,
        "profile_id": profile.PROFILE_ID,
        "scenario_id": profile.SCENARIO_ID,
        "run_id": "ota-type0-run",
        "session_generation": 7,
        "expected_packet_sha256": profile.EXPECTED_PACKET_SHA256[variant_id],
    }
    kwargs.update(overrides)
    return encoder.encode_and_seed(**kwargs)


class OtaScenarioType0EncoderTests(unittest.TestCase):
    def test_route_check_selects_the_profile_child(self):
        for lane_map_profile, children in ((OTA_LANE_MAP, ((0, "C6"),)),
                                           (COAX_LANE_MAP, ((1, "C6"),))):
            with self.subTest(profile=lane_map_profile):
                _sidecar, encoder = _type0_encoder(lane_map_profile)
                checked = encoder._check_route()
                self.assertTrue(checked.is_ok, getattr(checked, "error", None))
                self.assertEqual(children, checked.value)

    def test_ota_encode_adds_rf_fields_and_reserves_lane_zero_c6(self):
        sidecar, encoder = _type0_encoder(OTA_LANE_MAP)
        result = _type0_seed(encoder)
        self.assertTrue(result.is_ok, getattr(result, "error", None))
        entry = result.value
        self.assertEqual(((0, "C6"),), entry["child_paths"])
        for key, value in OTA_RF_IDENTITY.items():
            self.assertEqual(value, entry[key])
        self.assertEqual(("C6",), tuple(entry["logical_path_ids"]))
        self.assertEqual(("MASS-A",), tuple(entry["intended_receiver_endpoints"]))
        self.assertEqual(222_222_222, entry["wire_source_station_id"])
        self.assertIsNone(entry["wire_destination"])
        sidecar.bind_burst(entry["packet_id"].value, "type0-burst")
        plan = sidecar.reserve_burst("type0-burst", "MASS-B", UPPER)
        self.assertTrue(plan.is_ok, getattr(plan, "error", None))
        self.assertEqual((((0, "C6"),), "SINGLE_CHILD"),
                         (plan.value.children, plan.value.fanout_scope))

    def test_coax_encode_is_unchanged_and_has_no_rf_fields(self):
        _sidecar, encoder = _type0_encoder(COAX_LANE_MAP)
        result = _type0_seed(encoder)
        self.assertTrue(result.is_ok, getattr(result, "error", None))
        self.assertEqual(((1, "C6"),), result.value["child_paths"])
        for key in RF_KEYS:
            self.assertNotIn(key, result.value)

    def test_ota_expected_child_is_independent_of_the_execution_table(self):
        with mock.patch.dict(routing.OTA_ROUTE_TABLE,
                             {("MASS-B", "MASS-A"): (UPPER, ((0, "C5"),))}):
            sidecar, encoder = _type0_encoder(OTA_LANE_MAP)
            self.assertTrue(encoder._check_route().is_err)
            self.assertTrue(_type0_seed(encoder).is_err)
            self.assertEqual(0, encoder.seed_count)
            self.assertEqual([], _promoted(sidecar))

    def test_ota_keeps_the_endpoint_digest_and_profile_guards(self):
        _sidecar, roc = _type0_encoder(OTA_LANE_MAP, endpoint_id="ROC")
        self.assertTrue(_type0_seed(roc).is_err)
        sidecar, encoder = _type0_encoder(OTA_LANE_MAP)
        self.assertTrue(_type0_seed(encoder, expected_packet_sha256="00" * 32).is_err)
        self.assertTrue(_type0_seed(encoder, profile_id="tbb-replay").is_err)
        self.assertEqual([], _promoted(sidecar))


# ---------------------------------------------------------------------------
# 3단계 P9 — launcher 수락 evidence 전달, 단일 TX ACK와 수신자 성공 구분
# ---------------------------------------------------------------------------

_LAUNCHER_PATH = _VDETER_ROOT / "apps" / "endpoint_launcher.py"


def _load_launcher():
    spec = importlib.util.spec_from_file_location(
        "endpoint_launcher_for_ota_route_tests", _LAUNCHER_PATH)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


launcher = _load_launcher()


def _software_group(test):
    from tests.support.stage4 import build_stage4_software_group, start_stage4_group

    clock, endpoints = build_stage4_software_group(with_type0=False)
    start_stage4_group(clock, endpoints)
    by_station = {
        endpoint.dependencies.configuration.endpoint.station_id.value: endpoint
        for endpoint in endpoints
    }
    return clock, endpoints, by_station


def _stop_roc_broadcaster(test, clock, endpoints, roc):
    from tests.support.stage4 import drive_stage4_group

    coordinator = roc.stage4.mac.coordinator
    coordinator.accept_tbb_broadcast_stop()
    for _ in range(400):
        if coordinator.state.tbb_broadcast.stop_outcome is not None:
            break
        drive_stage4_group(clock, endpoints, 1)
    test.assertEqual("STOPPED", coordinator.tbb_broadcast_report()["broadcast_state"])
    drive_stage4_group(clock, endpoints, 60)


class _TbbResolved:
    def __init__(self, manifest_sha256):
        from vdeter.b210_system.control_plane import scenario_tbb

        self.scenario_profile_id = scenario_tbb.PROFILE_ID
        self.tbb_selection_policy = "received_at"
        self.scenario_corpus_manifest_sha256 = manifest_sha256


class _Type0Timing:
    max_mapping_uncertainty_ns = 10_000_000


class _Type0Resolved:
    def __init__(self):
        from vdeter.b210_system.scenarios import type0_mac_profile as profile

        self.type0_profile_id = profile.PROFILE_ID
        self.type0_scenario_id = profile.SCENARIO_ID
        self.type0_tbb_manifest_sha256 = "aa" * 32
        self.type0_attack_variants = tuple(
            dict(row, expected_packet_sha256=profile.EXPECTED_PACKET_SHA256[row["variant_id"]])
            for row in profile.ATTACK_VARIANTS
        )
        self.tbb_selection_policy = "received_at"
        self.radio = SimpleNamespace(timing=_Type0Timing())


class OtaLauncherEvidenceTests(unittest.TestCase):
    def _run_root(self):
        run_root = tempfile.mkdtemp(prefix="ota-route-")
        self.addCleanup(shutil.rmtree, run_root, True)
        return run_root

    def _tbb_accept(self, lane_map_profile):
        from tests.support.tbb_runtime_corpus import stage_archived_corpus

        clock, endpoints, stations = _software_group(self)
        roc = stations[222_222_222]
        coordinator = roc.stage4.mac.coordinator
        coordinator._profile = replace(
            coordinator._profile, transmit_lead_nanoseconds=300_000_000)
        run_root = self._run_root()
        manifest_sha256, _manifest = stage_archived_corpus(run_root)
        session = launcher.build_scenario_tx_session(
            endpoint_id="ROC", endpoint=roc, resolved=_TbbResolved(manifest_sha256),
            run_root=run_root,
            sidecar=RouteSidecar(lane_generation=0, lane_map_profile=lane_map_profile),
            clock_generation_source=lambda: 7)
        self.assertIsNotNone(session)
        _stop_roc_broadcaster(self, clock, endpoints, roc)
        loaded = session.corpus("B")
        return launcher.scenario_tx_sequence(session, {
            "phase": "BASELINE_B", "corpus_id": "B",
            "expected_sequence_sha256": loaded["sequence_sha256"],
        })

    def _type0_accept(self, lane_map_profile):
        from vdeter.b210_system.scenarios import type0_mac_profile as profile

        clock, endpoints, stations = _software_group(self)
        roc, mass_b = stations[222_222_222], stations[333_333_333]
        coordinator = mass_b.stage4.mac.coordinator
        coordinator._profile = replace(
            coordinator._profile, transmit_lead_nanoseconds=450_000_000)
        coordinator.set_scenario_clock_generation_source(lambda: 7)
        session = launcher.build_scenario_type0_session(
            endpoint_id="MASS-B", endpoint=mass_b, resolved=_Type0Resolved(),
            run_root=self._run_root(),
            sidecar=RouteSidecar(lane_generation=0, lane_map_profile=lane_map_profile))
        self.assertIsNotNone(session)
        _stop_roc_broadcaster(self, clock, endpoints, roc)
        row = profile.variant("si1-limit4")
        return launcher.scenario_type0_tx(session, {
            "scenario_id": profile.SCENARIO_ID,
            "profile_id": profile.PROFILE_ID,
            "run_id": "ota-type0-run",
            "session_generation": 7,
            "variant_id": "si1-limit4",
            "observation_window_id": "w1",
            "source_station_id": profile.WIRE_SOURCE_STATION_ID,
            "target_endpoint": profile.VICTIM_ENDPOINT_ID,
            "selection_interval": row["selection_interval"],
            "short_data_limit": row["short_data_limit"],
            "system_status": row["system_status"],
        })

    def test_tbb_accepted_evidence_forwards_ota_rf_fields_only_for_ota(self):
        ota = self._tbb_accept(OTA_LANE_MAP)
        coax = self._tbb_accept(COAX_LANE_MAP)
        self.assertEqual("ACCEPTED", ota["status"])
        self.assertEqual(set(coax), set(ota))  # outer schema 불변
        self.assertEqual(4, len(ota["fragment_plan"]))
        for item in ota["fragment_plan"]:
            self.assertEqual([[0, OTA_BROADCAST_ID]], item["child_paths"])
            for key, value in OTA_RF_IDENTITY.items():
                self.assertEqual(value, item[key])
            self.assertEqual(["C1", "C3"], item["logical_path_ids"])
            self.assertEqual(["MASS-A", "MASS-B"], item["intended_receiver_endpoints"])
        for item in coax["fragment_plan"]:
            self.assertEqual([[0, "C1"], [1, "C3"]], item["child_paths"])
            for key in RF_KEYS:
                self.assertNotIn(key, item)
        # evidence는 JSON 왕복에서 모양이 바뀌지 않는다.
        self.assertEqual(ota["fragment_plan"],
                         json.loads(json.dumps(ota["fragment_plan"], default=str)))

    def test_type0_accepted_evidence_forwards_ota_rf_fields_only_for_ota(self):
        ota = self._type0_accept(OTA_LANE_MAP)
        coax = self._type0_accept(COAX_LANE_MAP)
        self.assertEqual("ACCEPTED", ota["status"])
        self.assertEqual([[0, "C6"]], ota["child_paths"])
        for key, value in OTA_RF_IDENTITY.items():
            self.assertEqual(value, ota[key])
        self.assertEqual(["C6"], ota["logical_path_ids"])
        self.assertEqual(["MASS-A"], ota["intended_receiver_endpoints"])
        self.assertEqual([[1, "C6"]], coax["child_paths"])
        for key in RF_KEYS:
            self.assertNotIn(key, coax)
        self.assertEqual(set(RF_KEYS), set(ota) - set(coax))


from tests.unit.test_ota_worker import (  # noqa: E402 - P5 adapter harness 재사용
    COMMON_GAIN_DB,
    _AdapterCase,
    _RecordingFactory,
)


class OtaSingleTxAckTests(_AdapterCase):
    """단일 OTA TX의 lane0 ACK 하나는 TX 결과일 뿐 두 수신자의 성공이 아니다 (§4.2)."""

    BURST = "00000000-0000-4000-8000-000000000001"

    def _roc_adapter(self, *, ota):
        from vdeter.b210_system.configuration import OperationalGainInput
        from vdeter.b210_system.radio_adapter import LaneB210RadioAdapter
        from vdeter.common import time as vdeter_time
        from vdeter.common.events import RecordingInternalEventSink
        from vdeter.common.identifiers import DeterministicIdSource

        mutate = (lambda text: text.replace(COAX_LINE, OTA_LINE)) if ota else None
        loaded = ConfigurationLoader().load_endpoint_configuration(
            build_roc_source(run_mode="OPERATIONAL", mutate=mutate),
            DATA_PROFILE_17,
            run_id="ota-worker-unit",
            operational_gain=OperationalGainInput(
                endpoint_common_rx_gain_db=COMMON_GAIN_DB,
                source_gain_artifact_sha256=hashlib.sha256(b"ota-route-gain").hexdigest(),
            ),
        )
        self.assertTrue(loaded.is_ok, getattr(loaded, "error", None))
        resolved = loaded.value
        clock = vdeter_time.TestTimeSource(
            self.UTC0, self.MONO0, utc_clock_id="ota-utc", monotonic_clock_id="ota-mono"
        )
        factory = _RecordingFactory()
        sidecar = RouteSidecar(
            lane_generation=0, lane_map_profile=OTA_LANE_MAP if ota else COAX_LANE_MAP
        )
        radio = LaneB210RadioAdapter(
            clock, DeterministicIdSource(4100), RecordingInternalEventSink(),
            resolved=resolved, sidecar=sidecar, worker_factory=factory,
            monitor_enabled=False,
        )
        return SimpleNamespace(
            resolved=resolved, clock=clock, factory=factory, sidecar=sidecar, radio=radio
        )

    def _broadcast(self, *, ota):
        from vdeter.common.identifiers import PhysicalChannel

        case = self._roc_adapter(ota=ota)
        worker = self._run(case)
        packet = _bind_burst(case.sidecar, "ROC", "BROADCAST", self.BURST)
        request, hardware, accepted = self._tx(case, worker, PhysicalChannel(UPPER))
        self.assertEqual(self.BURST, request.burst_id.value)
        self.assertTrue(accepted.is_ok, getattr(accepted, "error", None))
        return case, worker, packet, hardware

    @staticmethod
    def _terminals(sidecar):
        return [item for item in sidecar.evidence() if item["kind"] == "burst_terminal"]

    def test_one_lane_zero_ack_completes_one_tx_and_names_no_receiver_success(self):
        case, worker, packet, hardware = self._broadcast(ota=True)
        self.assertEqual([("submit_tx_group", (0,))],
                         [c for c in worker.calls if c[0] == "submit_tx_group"])
        case.radio.poll_once()
        state = case.radio.tx_burst_state(self.BURST)
        self.assertTrue(state["terminal"])
        self.assertEqual({0: "COMPLETED"}, state["children"])
        self.assertEqual({0}, set(state["child_hardware"]))
        self.assertEqual(hardware, state["child_hardware"][0]["ack_hardware_ns"])
        (record,) = _reserved_records(case.sidecar)
        self.assertEqual(((0, OTA_BROADCAST_ID),), record["children"])
        self.assertEqual(("MASS-A", "MASS-B"), tuple(record["intended_receiver_endpoints"]))
        # TX 원장의 종결은 burst 하나에 한 번뿐이다 — 수신자별 성공으로 복제되지 않는다.
        self.assertEqual([(self.BURST, "COMPLETED")],
                         [(t["terminal_burst"], t["outcome"]) for t in self._terminals(case.sidecar)])
        for receiver in ("MASS-A", "MASS-B"):
            self.assertNotIn(receiver, json.dumps(state, default=str))
        # launcher 시각은 실제 hardware ACK 하나다 (host 추정값 대체 없음).
        session = SimpleNamespace(radio=case.radio, sidecar=case.sidecar)
        self.assertEqual((hardware, "BURST_ACK_OBSERVED"),
                         launcher.scenario_tx_hardware_timestamp(session, packet))

    def test_one_lane_zero_failure_fails_the_tx_without_a_timestamp(self):
        case, worker, packet, hardware = self._broadcast(ota=True)
        worker.async_events = [
            {"outcome": "UNDERFLOW", "hardware_time_ns": hardware, "channel": 0}
        ]
        case.radio.poll_once()
        state = case.radio.tx_burst_state(self.BURST)
        self.assertEqual((True, {0: "FAILED"}), (state["terminal"], state["children"]))
        (terminal,) = self._terminals(case.sidecar)
        self.assertNotEqual("COMPLETED", terminal["outcome"])
        session = SimpleNamespace(radio=case.radio, sidecar=case.sidecar)
        self.assertEqual((None, "NOT_OBSERVED"),
                         launcher.scenario_tx_hardware_timestamp(session, packet))

    def test_coax_broadcast_still_fans_out_two_children(self):
        case, worker, _packet, _hardware = self._broadcast(ota=False)
        self.assertEqual([("submit_tx_group", (0, 1))],
                         [c for c in worker.calls if c[0] == "submit_tx_group"])
        case.radio.poll_once()
        state = case.radio.tx_burst_state(self.BURST)
        self.assertEqual({0: "COMPLETED", 1: "COMPLETED"}, state["children"])
        (record,) = _reserved_records(case.sidecar)
        for key in RF_KEYS:
            self.assertNotIn(key, record)


if __name__ == "__main__":
    unittest.main()
