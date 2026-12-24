"""`ScenarioType0RouteEncoder` 계약시험 (Type 0 명세 v1.7 §7.2).

닫는 반례 (§13):

- 10 packet Link ID 11 및 길이 54 확인
- 11 packet parse round-trip으로 Type 0 field 일치 확인
- 28 기존 ROC/control Type 0 자동 송신 경로를 MASS-B 공격 route로 재사용하지 않음
- 29 허용 physical sender/scenario victim, immutable wire source,
     `UPPER/ASC/TDMA0/hexslot4..14(ASC)/Link11/C6` exact match
- 30 route 부재·변조·stale generation에서 PHY encode/schedule 0건
- 47 normal `RouteAwareLinkPort`의 local-source 검사는 유지되고 scenario encoder만
     MASS-B/C6 route를 seed
- 48 trusted expected packet digest가 config 준비값·TX bytes와 일치
"""

from __future__ import annotations

import unittest

from vdeter.b210_system import routing
from vdeter.b210_system.scenarios import type0_mac_profile as profile
from vdeter.common.identifiers import DeterministicIdSource


def _registries():
    from vdeter.link.messages.builtins import build_message_registry
    from vdeter.profiles.link_phy import build_link_profile_registry
    from vdeter.profiles.models import RegistryScope

    messages = build_message_registry(RegistryScope.OPERATIONAL).value
    profiles = build_link_profile_registry(RegistryScope.OPERATIONAL).value
    messages.freeze()
    profiles.freeze()
    return messages, profiles


def _encoder(endpoint_id="MASS-B", sidecar=None):
    messages, profiles = _registries()
    sidecar = sidecar or routing.RouteSidecar()
    encoder = routing.ScenarioType0RouteEncoder(
        sidecar, endpoint_id=endpoint_id, message_registry=messages,
        link_profile_registry=profiles, id_source=DeterministicIdSource(7))
    return sidecar, encoder


def _seed(encoder, **overrides):
    kwargs = {
        "variant_id": "si1-limit4",
        "profile_id": profile.PROFILE_ID,
        "scenario_id": profile.SCENARIO_ID,
        "run_id": "type0-run-001",
        "session_generation": 7,
        "expected_packet_sha256": profile.EXPECTED_PACKET_SHA256["si1-limit4"],
    }
    kwargs.update(overrides)
    return encoder.encode_and_seed(**kwargs)


class RouteConstantTest(unittest.TestCase):
    def test_route_row_is_exact(self):
        row = routing.SCENARIO_TYPE0_ROUTE
        self.assertEqual("MASS-B", row["physical_source_endpoint"])
        self.assertEqual("MASS-A", row["physical_destination_endpoint"])
        self.assertEqual("VDETER_UPPER_100_TEST", row["channel_name"])
        self.assertEqual(222_222_222, row["wire_source_station_id"])
        self.assertEqual(((1, "C6"),), row["expected_child_paths"])

    def test_route_row_agrees_with_canonical_table(self):
        entry = routing.CANONICAL_ROUTE_TABLE[("MASS-B", "MASS-A")]
        channel, children = entry
        self.assertEqual(routing.SCENARIO_TYPE0_ROUTE["channel_name"], channel)
        self.assertEqual(routing.SCENARIO_TYPE0_ROUTE["expected_child_paths"],
                         tuple(children))

    def test_packet_constants(self):
        self.assertEqual(11, routing.SCENARIO_TYPE0_LINK_ID)
        self.assertEqual(54, routing.SCENARIO_TYPE0_PACKET_BYTES)
        # Type 0 wire body에는 destination field가 없다 (§7.2).
        self.assertIsNone(routing.SCENARIO_TYPE0_WIRE_DESTINATION)

    def test_tbb_replay_routes_are_untouched(self):
        # frozen TBB replay의 route 표를 Type 0이 바꾸지 않는다.
        self.assertEqual(
            {("ROC", "BASELINE_B"), ("ROC", "RECOVERY_B"),
             ("MASS-B", "REPLAY_A")},
            set(routing.SCENARIO_TBB_ROUTES))


class EncodeAndSeedTest(unittest.TestCase):
    def test_each_variant_seeds_one_54_byte_link11_packet(self):
        for variant_id, digest in profile.EXPECTED_PACKET_SHA256.items():
            with self.subTest(variant=variant_id):
                sidecar, encoder = _encoder()
                result = _seed(encoder, variant_id=variant_id,
                               expected_packet_sha256=digest)
                self.assertTrue(result.is_ok, getattr(result, "error", None))
                entry = result.value
                self.assertEqual(11, entry["link_id"])
                self.assertEqual(54, entry["length"])
                self.assertEqual(54, len(entry["packet"]))
                self.assertEqual(digest, entry["packet_sha256"])
                self.assertEqual("MASS-B", entry["physical_source_endpoint"])
                self.assertEqual("MASS-A",
                                 entry["physical_destination_endpoint"])
                self.assertEqual(222_222_222, entry["wire_source_station_id"])
                self.assertIsNone(entry["wire_destination"])
                self.assertEqual(((1, "C6"),), entry["child_paths"])
                self.assertEqual(1, encoder.seed_count)
                self.assertEqual(1, len(sidecar._packets))

    def test_packet_round_trips_through_production_parser(self):
        from vdeter.common.identifiers import LinkId
        from vdeter.link.packet.parser import parse_packet

        messages, profiles = _registries()
        _sidecar, encoder = _encoder()
        result = _seed(encoder, variant_id="si511-limit4",
                       expected_packet_sha256=(
                           profile.EXPECTED_PACKET_SHA256["si511-limit4"]))
        parsed = parse_packet(LinkId(11), result.value["packet"], messages,
                              profiles)
        self.assertTrue(parsed.is_ok)
        body = parsed.value.messages[0].body
        self.assertEqual(222_222_222, body.source_id.value)
        self.assertEqual(0, body.media_access_priority_level)
        self.assertEqual(511, body.random_access_selection_interval)
        self.assertEqual(4, body.short_data_message_limit)
        self.assertEqual(0, body.system_status)

    def test_two_variants_produce_distinct_packets(self):
        _sidecar, encoder = _encoder()
        first = _seed(encoder, variant_id="si1-limit4",
                      expected_packet_sha256=(
                          profile.EXPECTED_PACKET_SHA256["si1-limit4"]))
        second = _seed(encoder, variant_id="si0-limit0",
                       expected_packet_sha256=(
                           profile.EXPECTED_PACKET_SHA256["si0-limit0"]))
        self.assertNotEqual(first.value["packet"], second.value["packet"])


class RejectionTest(unittest.TestCase):
    """§13-30 — 어느 검증이 실패해도 packet 결속 0건이다."""

    def _rejected(self, *, endpoint_id="MASS-B", **overrides):
        sidecar, encoder = _encoder(endpoint_id)
        result = _seed(encoder, **overrides)
        self.assertTrue(result.is_err)
        self.assertEqual(0, encoder.seed_count)
        self.assertEqual(0, len(sidecar._packets))
        # pending route-call도 남기지 않는다.
        self.assertEqual(0, len(sidecar._pending))
        return result

    def test_roc_and_mass_a_cannot_seed(self):
        for endpoint_id in ("ROC", "MASS-A"):
            with self.subTest(endpoint=endpoint_id):
                self._rejected(endpoint_id=endpoint_id)

    def test_baseline_and_unknown_variants_are_rejected(self):
        for variant_id in ("baseline", "si1-limit5", "", None):
            with self.subTest(variant=variant_id):
                self._rejected(variant_id=variant_id)

    def test_other_profile_or_scenario_is_rejected(self):
        self._rejected(profile_id="tbb-replay-received-at")
        self._rejected(scenario_id="SC-VDE-006-TBB-REPLAY")
        self._rejected(scenario_id="SC-VDE-006")

    def test_tampered_expected_digest_is_rejected(self):
        self._rejected(expected_packet_sha256="0" * 64)

    def test_cross_variant_expected_digest_is_rejected(self):
        self._rejected(variant_id="si0-limit0",
                       expected_packet_sha256=(
                           profile.EXPECTED_PACKET_SHA256["si1-limit4"]))


class NormalRoutePathUnchangedTest(unittest.TestCase):
    """§13-28·§13-47 — 정상 경로의 local-source 검사는 그대로다."""

    def test_general_encode_route_still_requires_roc_source_for_type0(self):
        from vdeter.common.contracts.link import LinkPacketEncodeRequest
        from vdeter.common.contracts.message import MediaAccessControlBody
        from vdeter.common.errors import Correlation
        from vdeter.common.contracts.link import MessageEncodeRequest
        from vdeter.common.identifiers import LinkId, StationId

        body = MediaAccessControlBody(
            source_id=StationId(333_333_333),
            media_access_priority_level=0,
            random_access_selection_interval=1,
            short_data_message_limit=4,
            system_status=0,
        )
        request = LinkPacketEncodeRequest(
            link_id=LinkId(11),
            messages=(MessageEncodeRequest(body=body,
                                           correlation=Correlation()),),
            correlation=Correlation(),
        )
        route, error = routing.extract_general_encode_route(
            request, roc_station_id=222_222_222)
        self.assertIsNone(route)
        self.assertIsNotNone(error)

    def test_lane_plan_rejects_roc_sourced_type0_from_mass_b(self):
        # 이것이 §7.2가 말하는 "MASS-B에서 그대로 부르면 거부된다"의 실측이다.
        context = routing.RouteContext(
            method_kind="encode_packet",
            source_station_id=222_222_222,
            destination_kind="BROADCAST",
            destination_station_id=None,
            original_source_station_id=None,
            original_destination_kind=None,
            original_destination_station_id=None,
            request_digest="0" * 64,
        )
        resolved, error = routing.resolve_lane_plan_route(
            "MASS-B", context, "VDETER_UPPER_100_TEST")
        self.assertIsNone(resolved)
        self.assertIsNotNone(error)

    def test_scenario_encoder_does_not_touch_general_route_helpers(self):
        import ast
        import inspect

        source = inspect.getsource(routing.ScenarioType0RouteEncoder)
        used = set()
        for node in ast.walk(ast.parse(source)):
            if isinstance(node, ast.Name):
                used.add(node.id)
            elif isinstance(node, ast.Attribute):
                used.add(node.attr)
        for forbidden in ("extract_general_encode_route",
                          "resolve_lane_plan_route",
                          "bind_broadcast_fanout_burst",
                          "ScenarioTbbRouteSeeder",
                          "QualificationRouteSeeder",
                          "schedule_group_tx",
                          "_plan_type0_transmission"):
            self.assertNotIn(forbidden, used)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
