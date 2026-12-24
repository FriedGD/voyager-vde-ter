"""Slice D 보완 — scenario route 결속을 **production PHY facade**로 RF-off 검증한다.

동결 명세 `three-scenario-rf-delivery-spec.md` `IMPLEMENTATION-FROZEN v1.1.2`
(SHA-256 `dfbf96952bd0b9eb7cf9bbe6b81ad5cad56bd1071a4a57862b562965ea6872b7`) §5.7.

`test_tbb_replay_roc_tx_sequence.py`는 software group의 PHY를 쓰므로 route **강제**를
확인하지 못한다. 이 파일은 운영 조립과 같은 `DiagnosticPhyFacade` + `RouteSidecar`를
직접 세워서 강제 경로를 RF-off로 입증한다 — `b210_system/wiring.py`가 lane 0에
`route_sidecar=sidecar`로 붙이는 그 조합이다.

`DiagnosticPhyFacade.encode_packet()`의 production 순서:

1. `route_sidecar.lookup_packet(packet_id)` — route entry가 없으면 **encode 전에** 거부
2. frozen PHY delegate encode를 정확히 한 번
3. 같은 `(packet_id, burst_id)`를 `bind_burst`로 atomic 결속하고
   `wire_packet_digest = sha256(request.packet)`을 기록

qualification seeder(`QualificationRouteSeeder`), A→B switch 경로(`tbb_switch.*`),
`bind_broadcast_fanout_burst`를 쓰지 않는다 — 시험 본문이 그것을
import하지 않음도 함께 고정한다.
"""

from __future__ import annotations

import ast
import hashlib
import json
import unittest
from dataclasses import replace
from pathlib import Path

from vdeter.b210_system.phy_facade import DiagnosticPhyFacade, PhyDiagnosticSink
from vdeter.b210_system.routing import (
    ScenarioTbbRouteSeeder,
    RouteSidecar,
)
from vdeter.b210_system.scenarios import tbb_replay_profile as profile
from vdeter.common.contracts.phy import PhyEncodeRequest
from vdeter.common.identifiers import (
    DeterministicIdSource,
    LinkId,
    PacketId,
)
from vdeter.mac.tbb import UPPER_CHANNEL
from vdeter.profiles.models import RegistryScope
from vdeter.runtime.wiring import build_registries

_VDETER_ROOT = Path(__file__).resolve().parents[2]
_THIS_FILE = Path(__file__)


class _RegistryConfiguration:
    class endpoint:
        scope = RegistryScope.OPERATIONAL
        code_version = "scenario-route-binding-test"


class _Clock:
    """UTC/monotonic을 고정 반환하는 최소 time source."""

    def __init__(self) -> None:
        from vdeter.common.time import ClockDomain, TimePoint

        self._utc = TimePoint.from_nanoseconds(
            1_700_000_000_000_000_000, ClockDomain.UTC, "route-test-utc")
        self._mono = TimePoint.from_nanoseconds(
            1_000_000_000, ClockDomain.MONOTONIC, "route-test-mono")

    def now_utc(self):
        return self._utc

    def now_monotonic(self):
        return self._mono


def _registries():
    built = build_registries(_RegistryConfiguration())
    if built.is_err:  # pragma: no cover
        raise AssertionError(built.error)
    return built.value


def _frozen_b():
    raw = (_VDETER_ROOT / profile.CORPUS_MANIFEST_RELPATH).read_bytes()
    manifest = profile.validate_corpus_manifest(json.loads(raw.decode("utf-8")))
    loaded = profile.load_corpus_sequence(
        str(_VDETER_ROOT), manifest, "B",
        manifest_sha256=hashlib.sha256(raw).hexdigest())
    return manifest, loaded


class _Harness:
    """운영 조립과 같은 facade/sidecar 한 벌."""

    def __init__(self, *, lane_generation=0):
        self.registries = _registries()
        self.clock = _Clock()
        self.ids = DeterministicIdSource(4242)
        self.sidecar = RouteSidecar(lane_generation=lane_generation)
        self.sink = PhyDiagnosticSink(lane_index=0,
                                     lane_generation=lane_generation)
        self.facade = DiagnosticPhyFacade(
            self.registries.phy_profile, self.clock, self.ids,
            diagnostic_sink=self.sink, route_sidecar=self.sidecar)
        self.seeder = ScenarioTbbRouteSeeder(
            self.sidecar, endpoint_id="ROC",
            message_registry=self.registries.message_codec,
            link_profile_registry=self.registries.link_profile,
            id_source=self.ids)

    def encode(self, packet_id, packet):
        return self.facade.encode_packet(PhyEncodeRequest(
            packet_id=packet_id, link_id=LinkId(11), channel=UPPER_CHANNEL,
            transmit_at=self.clock.now_utc(), packet=packet))


class SeededRouteEncodeTest(unittest.TestCase):
    """seed된 ROC B packet은 production facade를 통과하고 burst에 결속된다."""

    def setUp(self):
        self.manifest, self.loaded = _frozen_b()
        self.harness = _Harness()
        seeded = self.harness.seeder.seed(
            phase="BASELINE_B", corpus_id="B",
            fragments=self.loaded["fragments"])
        self.assertFalse(seeded.is_err, getattr(seeded, "error", None))
        self.entries = seeded.value
        self.assertEqual(len(self.entries), 4)

    def test_every_seeded_fragment_encodes_and_binds_with_the_frozen_digest(self):
        declared = {item["fragment_index"]: item["sha256"]
                    for item in profile.corpus_entry(self.manifest,
                                                     "B")["fragments"]}
        for entry in self.entries:
            with self.subTest(fragment=entry["fragment_index"]):
                result = self.harness.encode(entry["packet_id"],
                                             entry["packet"])
                self.assertFalse(result.is_err,
                                 f"facade encode 실패: "
                                 f"{getattr(result, 'error', None)}")
                burst = result.value
                # 같은 packet_id가 burst로 결속됐다.
                self.assertEqual(burst.packet_id.value,
                                 entry["packet_id"].value)
                context = self.harness.sidecar.burst_context(
                    burst.burst_id.value)
                self.assertIsNotNone(context,
                                     "packet→burst route 결속이 없다")
                # `bind_burst`가 계산한 wire digest가 frozen manifest 값과 같다.
                self.assertEqual(context.wire_packet_digest,
                                 declared[entry["fragment_index"]])
                self.assertEqual(context.wire_packet_digest,
                                 entry["packet_sha256"])
                # route는 ROC → BROADCAST, UPPER다.
                self.assertEqual(context.source_station_id, 222_222_222)
                self.assertEqual(context.destination_kind, "BROADCAST")
                self.assertIsNone(context.destination_station_id)

    def test_the_sidecar_evidence_records_the_scenario_seed(self):
        kinds = [item["kind"] for item in self.harness.sidecar.evidence()]
        self.assertIn("route_call_promoted", kinds)
        promoted = next(item for item in self.harness.sidecar.evidence()
                        if item["kind"] == "route_call_promoted")
        self.assertEqual(promoted["link_id"], 11)
        self.assertEqual(len(promoted["promoted_ids"]), 4)
        self.assertEqual(
            sorted(promoted["promoted_ids"]),
            sorted(entry["packet_id"].value for entry in self.entries))


class FailClosedRouteTest(unittest.TestCase):
    """seed되지 않았거나 변조된 것은 encode 전에 거부된다."""

    def setUp(self):
        self.manifest, self.loaded = _frozen_b()
        self.harness = _Harness()

    def test_an_unseeded_packet_id_is_refused_before_encode(self):
        fragment = self.loaded["fragments"][0]
        stranger = self.harness.ids.new_packet_id()
        result = self.harness.encode(stranger, fragment["packet"])
        self.assertTrue(result.is_err,
                        "seed되지 않은 packet_id가 encode를 통과했다")
        # burst도 만들어지지 않았다.
        self.assertEqual(
            [item for item in self.harness.sidecar.evidence()
             if item["kind"] == "burst_bound"], [])

    def test_a_tampered_packet_id_after_seeding_is_refused(self):
        seeded = self.harness.seeder.seed(
            phase="BASELINE_B", corpus_id="B",
            fragments=self.loaded["fragments"])
        self.assertFalse(seeded.is_err)
        entry = seeded.value[0]
        tampered = PacketId(
            entry["packet_id"].value[:-1]
            + ("0" if entry["packet_id"].value[-1] != "0" else "1"))
        result = self.harness.encode(tampered, entry["packet"])
        self.assertTrue(result.is_err, "변조된 packet_id가 통과했다")

    def test_a_stale_route_generation_is_refused(self):
        seeded = self.harness.seeder.seed(
            phase="BASELINE_B", corpus_id="B",
            fragments=self.loaded["fragments"])
        self.assertFalse(seeded.is_err)
        entry = seeded.value[0]
        # lane restart로 route generation이 올라간다 — 이전 generation의 route는
        # 더 이상 유효하지 않다.
        self.harness.sidecar.restart(self.harness.sidecar.lane_generation + 1)
        result = self.harness.encode(entry["packet_id"], entry["packet"])
        self.assertTrue(result.is_err, "stale route generation이 통과했다")

    def test_tampered_bytes_are_refused_at_seed_time(self):
        """변조된 bytes는 route 결속 자체를 받지 못한다."""
        broken = [dict(item) for item in self.loaded["fragments"]]
        broken[1]["packet"] = bytes(54)
        seeded = self.harness.seeder.seed(phase="BASELINE_B", corpus_id="B",
                                          fragments=broken)
        self.assertTrue(seeded.is_err, "변조된 bytes가 seed됐다")
        # 하나라도 실패하면 아무 packet도 결속하지 않는다.
        self.assertEqual(
            [item for item in self.harness.sidecar.evidence()
             if item["kind"] == "route_call_promoted"], [])

    def test_tampered_bytes_after_seeding_change_the_observed_wire_digest(self):
        """seed 뒤 bytes를 바꿔 보내면 wire digest가 frozen 값과 달라져 드러난다.

        facade는 **제출한 bytes**로 digest를 계산하므로, 계획값을 되읽는 것이 아니라
        실제 송신 bytes의 독립 관찰값이다.
        """
        seeded = self.harness.seeder.seed(
            phase="BASELINE_B", corpus_id="B",
            fragments=self.loaded["fragments"])
        self.assertFalse(seeded.is_err)
        entry = seeded.value[0]
        tampered = bytes(54)
        self.assertNotEqual(tampered, entry["packet"])
        result = self.harness.encode(entry["packet_id"], tampered)
        self.assertFalse(result.is_err)
        context = self.harness.sidecar.burst_context(result.value.burst_id.value)
        self.assertEqual(context.wire_packet_digest,
                         hashlib.sha256(tampered).hexdigest())
        self.assertNotEqual(context.wire_packet_digest, entry["packet_sha256"],
                            "변조된 bytes가 frozen digest와 같게 관측됐다")

    def test_a_wrong_wire_source_is_refused_at_seed_time(self):
        """immutable wire source가 ROC가 아니면 결속하지 않는다 (§5.7)."""
        manifest_a = profile.load_corpus_sequence(
            str(_VDETER_ROOT), self.manifest, "A")
        # corpus A는 ROC가 서명했으므로 wire source 자체는 ROC다. 대신 phase/corpus
        # 조합으로 거부되는지 확인한다 — `BASELINE_B`에 A를 실을 수 없다.
        seeded = self.harness.seeder.seed(phase="BASELINE_B", corpus_id="A",
                                          fragments=manifest_a["fragments"])
        self.assertTrue(seeded.is_err)

    def test_mass_b_may_only_seed_replay_a(self):
        """Slice E가 MASS-B `REPLAY_A`를 열었다 — 그 하나만이다.

        MASS-B가 corpus B(=ROC의 B sequence)를 seed하거나 ROC의 phase를 쓰는 것은
        여전히 거부된다. `REPLAY_A`는 corpus A로만 성립한다.
        """
        seeder = ScenarioTbbRouteSeeder(
            self.harness.sidecar, endpoint_id="MASS-B",
            message_registry=self.harness.registries.message_codec,
            link_profile_registry=self.harness.registries.link_profile,
            id_source=self.harness.ids)
        # corpus B를 MASS-B가 보내려 하면 거부다 (이 파일의 `self.loaded`는 B다).
        self.assertTrue(
            seeder.seed(phase="REPLAY_A", corpus_id="B",
                        fragments=self.loaded["fragments"]).is_err)
        # ROC 전용 phase도 거부다.
        for phase in ("BASELINE_B", "RECOVERY_B", "BASELINE_A"):
            with self.subTest(phase=phase):
                self.assertTrue(
                    seeder.seed(phase=phase, corpus_id="B",
                                fragments=self.loaded["fragments"]).is_err)
        # `REPLAY_A` + corpus A는 Slice E에서 허용된다 — 별 파일이 상세 검증한다.
        from vdeter.b210_system.routing import SCENARIO_TBB_ROUTES

        self.assertIn(("MASS-B", "REPLAY_A"), SCENARIO_TBB_ROUTES)


class ForbiddenDependencyTest(unittest.TestCase):
    """이 시험과 seeder가 금지 경로를 쓰지 않는다 (§5.7)."""

    def _imported_names(self, path: Path):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        names = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                names.update(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                module = node.module or ""
                names.add(module)
                names.update(f"{module}.{alias.name}" for alias in node.names)
        return names

    def test_this_test_does_not_use_switch_or_qualification_paths(self):
        names = self._imported_names(_THIS_FILE)
        for forbidden in ("tbb_switch", "tbb_plan"):
            for name in names:
                with self.subTest(name=name, forbidden=forbidden):
                    self.assertNotIn(forbidden, name)
        body = _THIS_FILE.read_text(encoding="utf-8")
        for token in ("QualificationRouteSeeder", "bind_broadcast_fanout_burst",
                      "schedule_group_tx", "tbb_switch"):
            with self.subTest(token=token):
                # 문자열 언급은 docstring의 금지 서술뿐이어야 하므로 **호출**이
                # 없음을 AST로 확인한다.
                tree = ast.parse(body)
                calls = [
                    node for node in ast.walk(tree)
                    if isinstance(node, ast.Call)
                    and (getattr(node.func, "id", None) == token
                         or getattr(node.func, "attr", None) == token)
                ]
                self.assertEqual(calls, [], f"{token}을 호출한다")

    def test_the_seeder_source_calls_no_forbidden_helper(self):
        source = (_VDETER_ROOT / "src" / "vdeter" / "b210_system"
                  / "routing.py").read_text(encoding="utf-8")
        tree = ast.parse(source)
        seeder = next(node for node in ast.walk(tree)
                      if isinstance(node, ast.ClassDef)
                      and node.name == "ScenarioTbbRouteSeeder")
        forbidden = {"bind_broadcast_fanout_burst", "schedule_group_tx",
                     "seed_qualification", "set_wired_broadcast_optin"}
        for node in ast.walk(seeder):
            if isinstance(node, ast.Call):
                attr = getattr(node.func, "attr", None)
                with self.subTest(attr=attr):
                    self.assertNotIn(attr, forbidden)


class PlannedVersusObservedDigestTest(unittest.TestCase):
    """계획값 재출력과 실제 관찰값을 구분해 기록한다."""

    def test_terminal_event_digest_is_the_planned_value_not_an_observation(self):
        """`SCENARIO_TBB_SEQUENCE_TERMINAL`의 `packet_sha256`은 **계획값의 재출력**이다.

        수락 시 sequence에 고정한 값을 그대로 낸다 — 실제 송신 bytes를 다시 해싱한
        독립 관찰값이 아니다. 독립 관찰값은 이 파일이 확인하는 route sidecar의
        `wire_packet_digest`이고, 그것을 terminal event와 결합하는 일과 device
        hardware TX timestamp 결합은 **후속 evidence writer 범위**로 남아 있다.
        """
        import importlib.util
        import sys

        launcher_path = _VDETER_ROOT / "apps" / "endpoint_launcher.py"
        spec = importlib.util.spec_from_file_location(
            "endpoint_launcher_for_digest_scope", launcher_path)
        module = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = module
        spec.loader.exec_module(module)

        source = launcher_path.read_text(encoding="utf-8")
        start = source.index("def scenario_tx_emit_terminal(")
        end = source.index("\ndef ", start + 1)
        region = source[start:end]
        # terminal event는 sequence에 고정된 값을 읽는다.
        self.assertIn('"packet_sha256": item.packet_sha256', region)
        # 같은 자리에서 bytes를 다시 해싱하지 않는다 — 했다면 독립 관찰이라고 주장할
        # 수 있으나, 현재 계약은 계획값 재출력이다.
        self.assertNotIn("sha256(", region)
        # sidecar의 wire digest는 이 파일이 따로 검증한다.
        self.assertTrue(hasattr(RouteSidecar, "burst_context"))


if __name__ == "__main__":
    unittest.main()
