"""Slice E — MASS-B `REPLAY_A`만 추가한 경로를 RF-off로 입증한다.

동결 명세 `three-scenario-rf-delivery-spec.md` `IMPLEMENTATION-FROZEN v1.1.2`
(SHA-256 `dfbf96952bd0b9eb7cf9bbe6b81ad5cad56bd1071a4a57862b562965ea6872b7`)
§5.7·§6.2·§6.6.

고정 route 계약:

| 항목 | 값 |
|---|---|
| physical source | MASS-B `333333333` |
| physical destination | MASS-A `111111111` |
| channel | UPPER |
| child/path | **C6 하나** |
| immutable wire source | ROC `222222222` |
| corpus / phase | A / `REPLAY_A` |

**physical source와 wire source는 의도적으로 다르다.** MASS-B가 물리 송신자이지만 wire
위의 source station은 frozen corpus에 서명된 ROC 그대로다 — MASS-B는 wire source를
자기 station ID로 다시 쓰지 않고 corpus를 재인코딩·재서명하지도 않는다.

실측 전제 두 개:

1. production MASS-B `transmit_lead_nanoseconds`는 **450 ms**다
   (`b210_system/wiring.py`가 USB2 BUILD 해제지연 실측으로 ROC 300 ms보다 올려 둔 값).
   harness 기본값 0을 이 값으로 맞춘다.
2. MASS-B의 **활성 slot map에 BBSC TX slot이 frame당 하나 있다**(`STAGE4_25K_TEST_TBB_V1`,
   실측). 따라서 `is_control`이나 broadcaster 권한을 완화하지 않고 기존 scenario TX
   pump가 그대로 쓰인다 — Slice D에서 pump를 `is_control` 분기 밖에 둔 이유다.
"""

from __future__ import annotations

import ast
import hashlib
import importlib.util
import json
import sys
import unittest
from dataclasses import replace
from pathlib import Path

from tests.support.stage4 import (
    build_stage4_software_group,
    drive_stage4_group,
    start_stage4_group,
)
from vdeter.b210_system.configuration import (
    LOWER_CHANNEL_NAME,
    UPPER_CHANNEL_NAME,
)
from vdeter.b210_system.control_plane import scenario_tbb
from vdeter.b210_system.phy_facade import DiagnosticPhyFacade, PhyDiagnosticSink
from vdeter.b210_system.routing import (
    CANONICAL_ROUTE_TABLE,
    SCENARIO_TBB_ROUTES,
    RouteSidecar,
    ScenarioTbbRouteSeeder,
)
from vdeter.b210_system.scenarios import tbb_replay_profile as profile
from tests.support.tbb_runtime_corpus import stage_archived_corpus
from vdeter.common.contracts.phy import PhyEncodeRequest
from vdeter.common.events import InternalEventType
from vdeter.common.identifiers import (
    DeterministicIdSource,
    LinkId,
    PacketId,
)
from vdeter.mac.tbb import UPPER_CHANNEL
from vdeter.mac.tdma import frame_ordinal_at_nanoseconds
from vdeter.profiles.models import RegistryScope
from vdeter.runtime.wiring import build_registries

_VDETER_ROOT = Path(__file__).resolve().parents[2]
_LAUNCHER_PATH = _VDETER_ROOT / "apps" / "endpoint_launcher.py"
_THIS_FILE = Path(__file__)

#: production MASS-B 계획 lead (`b210_system/wiring.py`).
PRODUCTION_MASS_B_LEAD_NS = 450_000_000

MASS_B_STATION = 333_333_333
MASS_A_STATION = 111_111_111
ROC_STATION = 222_222_222

_UNSET = object()


def _load_launcher():
    spec = importlib.util.spec_from_file_location(
        "endpoint_launcher_for_replay_tests", _LAUNCHER_PATH)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


launcher = _load_launcher()


class _Resolved:
    def __init__(self, *, manifest_sha256=None,
                 profile_id=scenario_tbb.PROFILE_ID):
        self.scenario_profile_id = profile_id
        self.tbb_selection_policy = "received_at"
        self.scenario_corpus_manifest_sha256 = manifest_sha256


def _manifest():
    """archive corpus manifest — 과거 run이 쓴 동결 corpus를 비교 기준으로 읽는다."""
    raw = (_VDETER_ROOT / profile.CORPUS_MANIFEST_RELPATH).read_bytes()
    return hashlib.sha256(raw).hexdigest(), profile.validate_corpus_manifest(
        json.loads(raw.decode("utf-8")))


def _staged_run_root(test):
    """runtime corpus를 production과 같은 자리(`<run_root>/generated-corpus/`)에 둔다."""

    import shutil
    import tempfile

    run_root = tempfile.mkdtemp(prefix="tbb-massb-")
    test.addCleanup(shutil.rmtree, run_root, True)
    manifest_sha256, manifest = stage_archived_corpus(run_root)
    return run_root, manifest_sha256, manifest


class _RegistryConfiguration:
    class endpoint:
        scope = RegistryScope.OPERATIONAL
        code_version = "slice-e-test"


def _registries():
    built = build_registries(_RegistryConfiguration())
    if built.is_err:  # pragma: no cover
        raise AssertionError(built.error)
    return built.value


class _Fixture:
    """replay 준비가 끝난 MASS-B 하나와 scenario TX session."""

    DEFAULT_GENERATION = 3

    def __init__(self, test, *, generation_source=_UNSET):
        self.clock, self.endpoints = build_stage4_software_group(with_type0=False)
        self.mass_b = next(
            endpoint for endpoint in self.endpoints
            if endpoint.dependencies.configuration.endpoint.station_id.value
            == MASS_B_STATION)
        start_stage4_group(self.clock, self.endpoints)
        self.coordinator = self.mass_b.stage4.mac.coordinator
        self.coordinator._profile = replace(
            self.coordinator._profile,
            transmit_lead_nanoseconds=PRODUCTION_MASS_B_LEAD_NS)
        if generation_source is _UNSET:
            generation_source = lambda: self.DEFAULT_GENERATION  # noqa: E731

        (self.run_root, self.manifest_sha256,
         self.manifest) = _staged_run_root(test)
        self.sidecar = RouteSidecar(lane_generation=0)
        self.session = launcher.build_scenario_tx_session(
            endpoint_id="MASS-B", endpoint=self.mass_b,
            resolved=_Resolved(manifest_sha256=self.manifest_sha256),
            run_root=self.run_root,
            sidecar=self.sidecar, clock_generation_source=generation_source)
        test.assertIsNotNone(self.session,
                             "MASS-B scenario TX session이 만들어지지 않았다")
        self.bus = self.mass_b.dependencies.internal_event_sink

    def drive(self, steps=1):
        drive_stage4_group(self.clock, self.endpoints, steps)

    def scheduled_packet_ids(self):
        return [event.correlation.packet_id.value
                for event in self.bus.events_of(InternalEventType.BURST_SCHEDULED)
                if event.correlation is not None
                and event.correlation.packet_id is not None]

    def encoded_frames(self):
        frames = {}
        for event in self.bus.events_of(InternalEventType.BURST_ENCODED):
            if event.correlation is None or event.correlation.packet_id is None:
                continue
            transmit_at = getattr(event.payload, "transmit_at", None)
            if transmit_at is None:
                continue
            frames[event.correlation.packet_id.value] = \
                frame_ordinal_at_nanoseconds(transmit_at.total_nanoseconds())
        return frames

    def corpus(self, corpus_id="A"):
        return self.session.corpus(corpus_id)

    def accept(self, phase="REPLAY_A", corpus_id="A", digest=None):
        loaded = self.corpus(corpus_id)
        return launcher.scenario_tx_sequence(self.session, {
            "phase": phase, "corpus_id": corpus_id,
            "expected_sequence_sha256":
                loaded["sequence_sha256"] if digest is None else digest})

    def run_to_outcome(self, test, *, limit=400):
        for _ in range(limit):
            sequence = self.coordinator.scenario_tx_sequence()
            if sequence is None:
                break
            in_flight = [item for item in sequence.fragments
                         if item.state == "IN_FLIGHT"]
            test.assertLessEqual(
                len(in_flight), 1,
                f"실제 PHY in-flight가 {len(in_flight)}개다 — 최대 1이어야 한다")
            if sequence.outcome is not None:
                return sequence
            self.drive(1)
        return self.coordinator.scenario_tx_sequence()


class RouteTableTest(unittest.TestCase):
    """허용 route 최종 집합이 세 개다 (§5.7)."""

    def test_the_allowed_set_is_exactly_three(self):
        self.assertEqual(sorted(SCENARIO_TBB_ROUTES), [
            ("MASS-B", "REPLAY_A"),
            ("ROC", "BASELINE_B"),
            ("ROC", "RECOVERY_B"),
        ])

    def test_mass_b_replay_row_is_pinned(self):
        row = SCENARIO_TBB_ROUTES[("MASS-B", "REPLAY_A")]
        self.assertEqual(row["physical_source_endpoint"], "MASS-B")
        self.assertEqual(row["physical_destination_endpoint"], "MASS-A")
        self.assertEqual(row["corpus_id"], "A")
        self.assertEqual(row["wire_source_station_id"], ROC_STATION)
        self.assertEqual(row["expected_child_paths"], ((1, "C6"),))
        # route 표의 channel은 **b210 lane 채널 이름**이다(`UPPER_CHANNEL_NAME`).
        # MAC slot의 `physical_channel`은 MAC runtime profile의 upper channel이며
        # 이름 공간이 다르다 — 둘을 섞어 비교하지 않는다.
        self.assertEqual(row["channel_name"], UPPER_CHANNEL_NAME)
        # physical source와 wire source가 다르다 — 이것이 계약이다.
        self.assertNotEqual(row["wire_source_station_id"], MASS_B_STATION)

    def test_no_broadcast_or_roc_direction_row_for_mass_b(self):
        for key, row in SCENARIO_TBB_ROUTES.items():
            if key[0] != "MASS-B":
                continue
            with self.subTest(key=key):
                self.assertNotEqual(row["physical_destination_endpoint"],
                                    "BROADCAST")
                self.assertNotEqual(row["physical_destination_endpoint"], "ROC")

    def test_canonical_table_still_says_mass_b_to_roc_is_lower_c4(self):
        """ROC 방향은 LOWER/C4다 — scenario route가 그 경로를 쓰지 않음을 고정한다."""
        channel, children = CANONICAL_ROUTE_TABLE[("MASS-B", "ROC")]
        self.assertEqual(children, ((0, "C4"),))
        self.assertEqual(channel, LOWER_CHANNEL_NAME)
        self.assertNotEqual(channel, UPPER_CHANNEL_NAME)
        used = {row["physical_destination_endpoint"]
                for key, row in SCENARIO_TBB_ROUTES.items() if key[0] == "MASS-B"}
        self.assertEqual(used, {"MASS-A"})


class ReplayHappyPathTest(unittest.TestCase):
    """정상 — 수락, 고정 계획, byte 동일, C6 하나, wire source ROC 유지."""

    def setUp(self):
        self.fixture = _Fixture(self)

    def test_replay_a_completes_with_the_frozen_bytes_and_fixed_plan(self):
        fixture = self.fixture
        loaded = fixture.corpus("A")
        declared = profile.corpus_entry(fixture.manifest, "A")
        active_before = fixture.coordinator.state.active_tbb
        before = set(fixture.scheduled_packet_ids())

        response = fixture.accept("REPLAY_A")

        # --- 수락 응답 ---
        self.assertEqual(response["status"], "ACCEPTED")
        self.assertEqual(response["corpus_id"], "A")
        self.assertEqual(response["sequence_sha256"], declared["sequence_sha256"])
        self.assertEqual(response["fragment_count"], 4)
        self.assertEqual(response["bulletin_board_version"], 1)
        base = response["base_frame"]
        plan = response["fragment_plan"]
        self.assertEqual([item["frame"] for item in plan],
                         [base, base + 1, base + 2, base + 3])
        self.assertEqual([item["fragment_index"] for item in plan],
                         ["20", "21-1", "21-2", "22"])
        self.assertEqual([item["message_type"] for item in plan],
                         [20, 21, 21, 22])
        self.assertEqual([item["packet_sha256"] for item in plan],
                         [item["sha256"] for item in declared["fragments"]])
        # --- route 계약 ---
        for item in plan:
            with self.subTest(fragment=item["fragment_index"]):
                self.assertEqual(item["physical_source_endpoint"], "MASS-B")
                self.assertEqual(item["physical_destination_endpoint"], "MASS-A")
                self.assertEqual(item["wire_source_station_id"], ROC_STATION)
                # MAC slot이 해석한 upper channel이다(route 표의 lane 이름과 별개).
                self.assertEqual(item["physical_channel"], UPPER_CHANNEL.name)
                self.assertEqual(item["child_paths"], [[1, "C6"]])
                self.assertNotIn("packet", item)

        # --- 순차 진행, in-flight 최대 1, 네 terminal ---
        sequence = fixture.run_to_outcome(self)
        self.assertEqual(sequence.outcome, "SEQUENCE_TX_COMPLETED")
        self.assertEqual([item.state for item in sequence.fragments],
                         ["TERMINAL"] * 4)
        planned_ids = [item["packet_id"] for item in plan]
        submitted = [value for value in fixture.scheduled_packet_ids()
                     if value not in before]
        self.assertEqual(submitted, planned_ids)
        frames = fixture.encoded_frames()
        self.assertEqual([frames[value] for value in planned_ids],
                         [base, base + 1, base + 2, base + 3])

        # --- frozen A bytes와 byte-identical ---
        for fragment, source in zip(sequence.fragments, loaded["fragments"]):
            with self.subTest(fragment=fragment.fragment_index):
                self.assertEqual(fragment.packet, source["packet"])
                self.assertEqual(len(fragment.packet), 54)

        # --- MASS-B의 active TBB는 바뀌지 않는다 ---
        active_after = fixture.coordinator.state.active_tbb
        self.assertEqual(
            getattr(active_after, "fingerprint", None),
            getattr(active_before, "fingerprint", None),
            "replay가 MASS-B 자신의 active TBB를 바꿨다")

        # --- terminal event ---
        record = launcher.scenario_tx_emit_terminal(fixture.session)
        self.assertEqual(record["phase"], "REPLAY_A")
        self.assertEqual(record["corpus_id"], "A")
        self.assertEqual(record["sequence_terminal"], "SEQUENCE_TX_COMPLETED")
        self.assertIsNone(launcher.scenario_tx_emit_terminal(fixture.session))

    def test_route_evidence_records_every_required_field(self):
        fixture = self.fixture
        response = fixture.accept("REPLAY_A")
        required = ("physical_source_endpoint", "physical_destination_endpoint",
                    "wire_source_station_id", "packet_id", "packet_sha256",
                    "route_generation", "physical_channel", "child_paths",
                    "frame", "slot")
        for item in response["fragment_plan"]:
            for field in required:
                with self.subTest(field=field,
                                  fragment=item["fragment_index"]):
                    self.assertIn(field, item)
            self.assertEqual(item["route_generation"],
                             fixture.sidecar.lane_generation)

    def test_duplicate_step_id_makes_no_second_transmission(self):
        """실제 TEST 봉투로 같은 `step_id`를 재전송해도 두 번째 송신이 없다."""
        import tempfile

        from vdeter.b210_system.control_plane.adapter import ServiceApiTestAdapter
        from vdeter.b210_system.control_plane.controller import ScenarioController

        fixture = self.fixture

        class _Clock:
            def __init__(self):
                self.raw = 1_000_000_000

            def __call__(self):
                self.raw += 1_000_000
                return self.raw

        class _Channel:
            def __init__(self, adapter):
                self.adapter = adapter
                self.sent = []

            def request(self, message, *, timeout=None):
                self.sent.append({"message": message, "timeout": timeout})
                return self.adapter.handle_command(message,
                                                   ("127.0.0.1", 40031))

        class _StubService:
            def __getattr__(self, name):  # pragma: no cover
                raise AssertionError(f"service.{name}이 호출됐다")

        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "mass-b.toml"
            config.write_bytes(b"[endpoint]\n")
            seam, switch = launcher.build_scenario_tbb_seam(
                endpoint_id="MASS-B", endpoint=fixture.mass_b,
                resolved=_Resolved(manifest_sha256=fixture.manifest_sha256),
                config_path=str(config), run_id="run-replay",
                session_generation=9, tbb_switch="SWITCH",
                tx_session=fixture.session)
            self.assertIsNone(switch, "활성 profile에서 A→B switch capability를 주입하면 안 된다")
            adapter = ServiceApiTestAdapter(
                endpoint_id="MASS-B", service=_StubService(),
                resolved_test_plan_sha256="e" * 64,
                authorized_controller=("127.0.0.1", 40031),
                scenario_tbb_seam=seam)
            channel = _Channel(adapter)
            controller = ScenarioController(
                run_id="run-replay", resolved_test_plan_sha256="e" * 64,
                adapter_channels={"MASS-B": channel}, host_raw_clock=_Clock())
            session_fields = dict(
                seam._session, scenario_id=scenario_tbb.SCENARIO_ID,
                profile_id=scenario_tbb.PROFILE_ID,
                resolved_config_set_sha256="b" * 64)
            loaded = fixture.corpus("A")
            body = scenario_tbb.build_tx_sequence_request(
                session_fields, endpoint_id="MASS-B", step_id="tbb-replay-a",
                phase="REPLAY_A", corpus_id="A",
                expected_sequence_sha256=loaded["sequence_sha256"])
            self.assertNotIn("packet", body)
            self.assertNotIn("packets", body)

            before = set(fixture.scheduled_packet_ids())
            payload = controller.scenario_tbb_command(
                "MASS-B", scenario_tbb.TX_SEQUENCE, body)
            self.assertEqual(payload["call_outcome"], "OK",
                             f"reason={payload.get('reason_code')}")
            validated = scenario_tbb.validate_tx_sequence(
                payload, endpoint_id="MASS-B", corpus_id="A",
                expected_sequence_sha256=loaded["sequence_sha256"])
            self.assertEqual(channel.sent[0]["timeout"], 5.0)

            duplicate = controller.scenario_tbb_command(
                "MASS-B", scenario_tbb.TX_SEQUENCE, body)
            self.assertEqual(duplicate["reason_code"], "IDEMPOTENCY_CONFLICT")
            self.assertEqual(
                fixture.coordinator.scenario_tx_sequence().tx_request_id,
                validated["tx_request_id"])

            sequence = fixture.run_to_outcome(self)
            self.assertEqual(sequence.outcome, "SEQUENCE_TX_COMPLETED")
            submitted = [value for value in fixture.scheduled_packet_ids()
                         if value not in before]
            self.assertEqual(len(submitted), 4,
                             "중복 요청이 두 번째 송신을 만들었다")


class ProductionFacadeBindingTest(unittest.TestCase):
    """실제 `DiagnosticPhyFacade` + `RouteSidecar`로 replay route 결속을 검증한다."""

    def setUp(self):
        self.manifest_sha256, self.manifest = _manifest()
        self.loaded = profile.load_corpus_sequence(
            str(_VDETER_ROOT), self.manifest, "A",
            manifest_sha256=self.manifest_sha256)
        self.registries = _registries()
        self.ids = DeterministicIdSource(9191)
        self.sidecar = RouteSidecar(lane_generation=0)

        class _Clock:
            def __init__(self):
                from vdeter.common.time import ClockDomain, TimePoint

                self._utc = TimePoint.from_nanoseconds(
                    1_700_000_000_000_000_000, ClockDomain.UTC, "replay-utc")
                self._mono = TimePoint.from_nanoseconds(
                    1_000_000_000, ClockDomain.MONOTONIC, "replay-mono")

            def now_utc(self):
                return self._utc

            def now_monotonic(self):
                return self._mono

        self.clock = _Clock()
        self.facade = DiagnosticPhyFacade(
            self.registries.phy_profile, self.clock, self.ids,
            diagnostic_sink=PhyDiagnosticSink(lane_index=0, lane_generation=0),
            route_sidecar=self.sidecar)
        self.seeder = ScenarioTbbRouteSeeder(
            self.sidecar, endpoint_id="MASS-B",
            message_registry=self.registries.message_codec,
            link_profile_registry=self.registries.link_profile,
            id_source=self.ids)

    def _seed(self, **overrides):
        kwargs = {"phase": "REPLAY_A", "corpus_id": "A",
                  "fragments": self.loaded["fragments"]}
        kwargs.update(overrides)
        return self.seeder.seed(**kwargs)

    def _encode(self, packet_id, packet):
        return self.facade.encode_packet(PhyEncodeRequest(
            packet_id=packet_id, link_id=LinkId(11), channel=UPPER_CHANNEL,
            transmit_at=self.clock.now_utc(), packet=packet))

    def test_seeded_replay_packets_encode_and_bind_to_mass_a_over_c6(self):
        seeded = self._seed()
        self.assertFalse(seeded.is_err, getattr(seeded, "error", None))
        entries = seeded.value
        declared = {item["fragment_index"]: item["sha256"]
                    for item in profile.corpus_entry(self.manifest,
                                                     "A")["fragments"]}
        for entry in entries:
            with self.subTest(fragment=entry["fragment_index"]):
                self.assertEqual(entry["child_paths"], ((1, "C6"),))
                result = self._encode(entry["packet_id"], entry["packet"])
                self.assertFalse(result.is_err,
                                 f"facade encode 실패: "
                                 f"{getattr(result, 'error', None)}")
                burst = result.value
                self.assertEqual(burst.packet_id.value,
                                 entry["packet_id"].value)
                context = self.sidecar.burst_context(burst.burst_id.value)
                self.assertIsNotNone(context)
                # 실제 관찰 digest가 frozen manifest 값과 같다.
                self.assertEqual(context.wire_packet_digest,
                                 declared[entry["fragment_index"]])
                # physical route: MASS-B → MASS-A addressed, fan-out 없음.
                self.assertEqual(context.source_station_id, MASS_B_STATION)
                self.assertEqual(context.destination_kind, "ADDRESSED")
                self.assertEqual(context.destination_station_id, MASS_A_STATION)

    def test_the_wire_source_check_rejects_a_non_roc_source(self):
        """row가 기대하는 wire source와 packet의 source가 다르면 거부한다.

        MASS-B가 wire source를 자기 station으로 다시 쓴 packet은 이 검사에서 걸린다.
        서명을 다시 만들 수는 없으므로, 같은 술어를 기대값 쪽에서 바꿔 확인한다.
        """
        row = dict(SCENARIO_TBB_ROUTES[("MASS-B", "REPLAY_A")])
        row["wire_source_station_id"] = MASS_B_STATION
        checked = self.seeder._verify_fragment(
            row, self.loaded["fragments"][0])
        self.assertTrue(checked.is_err,
                        "wire source가 달라도 통과했다")

    def test_patched_source_bytes_are_rejected_by_the_production_parser(self):
        """source 필드를 바꾼 bytes는 digest·CRC 검사에서 먼저 걸린다."""
        fragment = dict(self.loaded["fragments"][0])
        tampered = bytearray(fragment["packet"])
        tampered[5] ^= 0xFF
        fragment["packet"] = bytes(tampered)
        seeded = self._seed(fragments=[fragment] + list(
            self.loaded["fragments"][1:]))
        self.assertTrue(seeded.is_err)
        self.assertEqual(
            [item for item in self.sidecar.evidence()
             if item["kind"] == "route_call_promoted"], [])

    def test_corpus_b_on_mass_b_is_refused(self):
        _sha, manifest = _manifest()
        loaded_b = profile.load_corpus_sequence(str(_VDETER_ROOT), manifest, "B")
        seeded = self._seed(corpus_id="B", fragments=loaded_b["fragments"])
        self.assertTrue(seeded.is_err, "MASS-B가 corpus B를 seed했다")

    def test_phase_mismatch_is_refused(self):
        for phase in ("BASELINE_B", "RECOVERY_B", "BASELINE_A", "SNAPSHOT"):
            with self.subTest(phase=phase):
                self.assertTrue(self._seed(phase=phase).is_err)

    def test_a_child_set_other_than_c6_is_refused(self):
        """`CANONICAL_ROUTE_TABLE`이 바뀌어도 고정 child 집합과 다르면 거부한다."""
        import vdeter.b210_system.routing as routing

        original = routing.CANONICAL_ROUTE_TABLE[("MASS-B", "MASS-A")]
        self.addCleanup(routing.CANONICAL_ROUTE_TABLE.__setitem__,
                        ("MASS-B", "MASS-A"), original)
        for children in (((0, "C4"),), ((1, "C6"), (0, "C4")), ((0, "C1"),)):
            with self.subTest(children=children):
                routing.CANONICAL_ROUTE_TABLE[("MASS-B", "MASS-A")] = (
                    UPPER_CHANNEL.name, children)
                seeded = self._seed()
                self.assertTrue(seeded.is_err,
                                f"child {children}가 통과했다")

    def test_an_unseeded_packet_id_is_refused_before_encode(self):
        stranger = self.ids.new_packet_id()
        result = self._encode(stranger, self.loaded["fragments"][0]["packet"])
        self.assertTrue(result.is_err)
        self.assertEqual(
            [item for item in self.sidecar.evidence()
             if item["kind"] == "burst_bound"], [])

    def test_a_tampered_packet_id_is_refused(self):
        seeded = self._seed()
        self.assertFalse(seeded.is_err)
        entry = seeded.value[0]
        value = entry["packet_id"].value
        tampered = PacketId(value[:-1] + ("0" if value[-1] != "0" else "1"))
        self.assertTrue(self._encode(tampered, entry["packet"]).is_err)

    def test_a_stale_route_generation_is_refused(self):
        seeded = self._seed()
        self.assertFalse(seeded.is_err)
        entry = seeded.value[0]
        self.sidecar.restart(self.sidecar.lane_generation + 1)
        self.assertTrue(self._encode(entry["packet_id"], entry["packet"]).is_err)

    def test_a_digest_mismatch_is_refused(self):
        fragment = dict(self.loaded["fragments"][0])
        fragment["packet_sha256"] = "0" * 64
        seeded = self._seed(fragments=[fragment] + list(
            self.loaded["fragments"][1:]))
        self.assertTrue(seeded.is_err)

    def test_mass_b_broadcast_has_no_route_and_no_fanout_call(self):
        """MASS-B BROADCAST 실행이 없고 fan-out helper를 부르지 않는다."""
        self.assertNotIn(("MASS-B", "BROADCAST"), SCENARIO_TBB_ROUTES)
        kinds = [item["kind"] for item in self.sidecar.evidence()]
        self.assertNotIn("broadcast_fanout_bound", kinds)
        source = (_VDETER_ROOT / "src" / "vdeter" / "b210_system"
                  / "routing.py").read_text(encoding="utf-8")
        tree = ast.parse(source)
        seeder = next(node for node in ast.walk(tree)
                      if isinstance(node, ast.ClassDef)
                      and node.name == "ScenarioTbbRouteSeeder")
        forbidden = {"bind_broadcast_fanout_burst", "schedule_group_tx",
                     "set_wired_broadcast_optin", "seed"}
        for node in ast.walk(seeder):
            if isinstance(node, ast.Call):
                attr = getattr(node.func, "attr", None)
                if attr == "seed":
                    continue  # 자기 자신의 이름은 제외
                with self.subTest(attr=attr):
                    self.assertNotIn(attr, forbidden - {"seed"})


class ReplayFailureTest(unittest.TestCase):
    """실패 계약 — frame 이동·retry·fallback 없음."""

    def setUp(self):
        self.fixture = _Fixture(self)

    def _fail_nth_burst(self, nth):
        from vdeter.common.errors import ErrorCategory, ErrorCode, Layer
        from vdeter.common.results import internal_error

        radio = self.fixture.mass_b.dependencies.radio
        cls = type(radio)
        original = cls.schedule_tx
        target = {"count": 0, "armed": False}

        def wrapper(self_radio, request):
            if self_radio is radio and target["armed"]:
                target["count"] += 1
                if target["count"] == nth:
                    return internal_error(
                        Layer.RADIO, ErrorCode.RADIO_DEVICE_ERROR,
                        ErrorCategory.RESOURCE, "시험 주입: scheduler rejection")
            return original(self_radio, request)

        cls.schedule_tx = wrapper
        self.addCleanup(setattr, cls, "schedule_tx", original)
        return target

    def test_first_fragment_failure_skips_the_rest_without_moving_frames(self):
        fixture = self.fixture
        target = self._fail_nth_burst(1)
        before = set(fixture.scheduled_packet_ids())
        response = fixture.accept("REPLAY_A")
        target["armed"] = True
        sequence = fixture.run_to_outcome(self)
        self.assertEqual(sequence.outcome, "PARTIAL_TX_FAILED")
        self.assertEqual([item.state for item in sequence.fragments],
                         ["FAILED", "SKIPPED_AFTER_FAILURE",
                          "SKIPPED_AFTER_FAILURE", "SKIPPED_AFTER_FAILURE"])
        self.assertEqual(
            [value for value in fixture.scheduled_packet_ids()
             if value not in before], [])
        fixture.drive(120)
        settled = fixture.coordinator.scenario_tx_sequence()
        self.assertEqual(settled.base_frame, response["base_frame"])
        self.assertEqual([item.frame_ordinal for item in settled.fragments],
                         [item["frame"] for item in response["fragment_plan"]])
        self.assertEqual(
            [value for value in fixture.scheduled_packet_ids()
             if value not in before], [])

    def test_third_fragment_failure_skips_the_last_one(self):
        fixture = self.fixture
        target = self._fail_nth_burst(3)
        before = set(fixture.scheduled_packet_ids())
        fixture.accept("REPLAY_A")
        target["armed"] = True
        sequence = fixture.run_to_outcome(self)
        self.assertEqual(sequence.outcome, "PARTIAL_TX_FAILED")
        self.assertEqual([item.state for item in sequence.fragments],
                         ["TERMINAL", "TERMINAL", "FAILED",
                          "SKIPPED_AFTER_FAILURE"])
        self.assertEqual(sequence.failed_fragment_index, "21-2")
        self.assertEqual(
            len([value for value in fixture.scheduled_packet_ids()
                 if value not in before]), 2)

    def test_slot_map_drift_stops_the_remaining_fragments(self):
        fixture = self.fixture
        response = fixture.accept("REPLAY_A")
        before = set(fixture.scheduled_packet_ids())
        for _ in range(400):
            if fixture.scheduled_packet_ids() != list(before):
                break
            fixture.drive(1)
        with fixture.mass_b.stage4.lock:
            state = fixture.coordinator.state
            fixture.coordinator._repository.commit(
                state.evolve(active_tbb=None))
        sequence = fixture.run_to_outcome(self)
        self.assertEqual(sequence.outcome, "PARTIAL_TX_FAILED")
        self.assertEqual(sequence.failure_reason,
                         "TX_SCHEDULER_CONTEXT_CHANGED")
        self.assertEqual(sequence.base_frame, response["base_frame"])

    def test_missed_lead_deadline_does_not_move_the_frame(self):
        fixture = self.fixture
        response = fixture.accept("REPLAY_A")
        before = set(fixture.scheduled_packet_ids())
        fixture.clock.advance(6 * 2_400_000_000)
        sequence = fixture.run_to_outcome(self)
        self.assertEqual(sequence.outcome, "PARTIAL_TX_FAILED")
        self.assertEqual(sequence.failure_reason, "TX_LEAD_DEADLINE_MISSED")
        self.assertEqual(sequence.base_frame, response["base_frame"])
        self.assertEqual(
            [value for value in fixture.scheduled_packet_ids()
             if value not in before], [])


class ReplayClockGenerationTest(unittest.TestCase):
    """clock generation 미관찰·소실·변경 거부 (§6.5·§6.6)."""

    def test_unobservable_generation_refuses_acceptance(self):
        fixture = _Fixture(self, generation_source=lambda: None)
        before = set(fixture.scheduled_packet_ids())
        with self.assertRaises(scenario_tbb.ScenarioTbbError) as caught:
            fixture.accept("REPLAY_A")
        self.assertEqual(caught.exception.reason_code,
                         "TX_CLOCK_GENERATION_UNAVAILABLE")
        self.assertIsNone(fixture.coordinator.scenario_tx_sequence())
        fixture.drive(60)
        self.assertEqual(
            [value for value in fixture.scheduled_packet_ids()
             if value not in before], [])

    def test_generation_change_stops_the_remaining_fragments(self):
        generation = {"value": 4}
        fixture = _Fixture(self,
                           generation_source=lambda: generation["value"])
        response = fixture.accept("REPLAY_A")
        self.assertEqual(response["clock_generation"], 4)
        before = set(fixture.scheduled_packet_ids())
        for _ in range(400):
            if fixture.scheduled_packet_ids() != list(before):
                break
            fixture.drive(1)
        generation["value"] = 5
        sequence = fixture.run_to_outcome(self)
        self.assertEqual(sequence.outcome, "PARTIAL_TX_FAILED")
        self.assertEqual(sequence.failure_reason,
                         "TX_SCHEDULER_CONTEXT_CHANGED")

    def test_generation_becoming_none_stops_the_remaining_fragments(self):
        generation = {"value": 4}
        fixture = _Fixture(self,
                           generation_source=lambda: generation["value"])
        fixture.accept("REPLAY_A")
        before = set(fixture.scheduled_packet_ids())
        for _ in range(400):
            if fixture.scheduled_packet_ids() != list(before):
                break
            fixture.drive(1)
        generation["value"] = None
        sequence = fixture.run_to_outcome(self)
        self.assertEqual(sequence.outcome, "PARTIAL_TX_FAILED")
        self.assertEqual(sequence.failure_reason,
                         "TX_SCHEDULER_CONTEXT_CHANGED")


class AuthorityBoundaryTest(unittest.TestCase):
    """MASS-B 이외로 권한이 넓어지지 않았다."""

    def setUp(self):
        self.run_root, self.manifest_sha256, _manifest = _staged_run_root(self)

    def _session_for(self, endpoint_id, endpoint):
        return launcher.build_scenario_tx_session(
            endpoint_id=endpoint_id, endpoint=endpoint,
            resolved=_Resolved(manifest_sha256=self.manifest_sha256),
            run_root=self.run_root,
            sidecar=RouteSidecar(lane_generation=0),
            clock_generation_source=lambda: 1)

    def test_mass_a_gets_no_tx_session(self):
        fixture = _Fixture(self)
        self.assertIsNone(self._session_for("MASS-A", fixture.mass_b),
                          "MASS-A에 TX session을 만들면 안 된다")

    def test_mass_a_seam_gets_no_mutation_action(self):
        import tempfile

        fixture = _Fixture(self)
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "mass-a.toml"
            config.write_bytes(b"[endpoint]\n")
            seam, _switch = launcher.build_scenario_tbb_seam(
                endpoint_id="MASS-A", endpoint=fixture.mass_b,
                resolved=_Resolved(manifest_sha256=self.manifest_sha256),
                config_path=str(config), run_id="run-mass-a",
                session_generation=1, tbb_switch="SWITCH",
                tx_session=self._session_for("MASS-A", fixture.mass_b))
            session_fields = dict(
                seam._session, scenario_id=scenario_tbb.SCENARIO_ID,
                profile_id=scenario_tbb.PROFILE_ID,
                resolved_config_set_sha256="b" * 64)
            for command in (scenario_tbb.TX_SEQUENCE,
                            scenario_tbb.BROADCAST_STOP):
                with self.subTest(command=command):
                    refused = seam.handle(command, dict(
                        session_fields, phase="REPLAY_A", step_id="s1"))
                    self.assertEqual(refused["call_outcome"], "NOT_CALLED")
                    self.assertEqual(refused["reason_code"],
                                     "SCENARIO_SEAM_NOT_PROVIDED")

    def test_mass_b_seam_has_no_broadcast_stop_action(self):
        import tempfile

        fixture = _Fixture(self)
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "mass-b.toml"
            config.write_bytes(b"[endpoint]\n")
            seam, _switch = launcher.build_scenario_tbb_seam(
                endpoint_id="MASS-B", endpoint=fixture.mass_b,
                resolved=_Resolved(manifest_sha256=fixture.manifest_sha256),
                config_path=str(config), run_id="run-replay",
                session_generation=1, tbb_switch="SWITCH",
                tx_session=fixture.session)
            session_fields = dict(
                seam._session, scenario_id=scenario_tbb.SCENARIO_ID,
                profile_id=scenario_tbb.PROFILE_ID,
                resolved_config_set_sha256="b" * 64)
            refused = seam.handle(scenario_tbb.BROADCAST_STOP, dict(
                session_fields, phase="BRINGUP_STOP", step_id="s1"))
            self.assertEqual(refused["call_outcome"], "NOT_CALLED")
            self.assertEqual(refused["reason_code"],
                             "SCENARIO_SEAM_NOT_PROVIDED")

    def test_roc_replay_a_is_still_refused(self):
        from vdeter.b210_system.routing import SCENARIO_TBB_ROUTES as routes

        self.assertNotIn(("ROC", "REPLAY_A"), routes)

    def test_endpoint_corpus_table_is_unchanged(self):
        self.assertEqual(profile.ALLOWED_TX_CORPUS_IDS, {
            "roc": ("A", "B"), "mass-b": ("A",), "mass-a": (),
        })

    def test_this_test_uses_no_switch_or_tbb_plan_import(self):
        tree = ast.parse(_THIS_FILE.read_text(encoding="utf-8"))
        names = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                names.update(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                names.add(node.module or "")
        for name in names:
            with self.subTest(name=name):
                self.assertNotIn("tbb_switch", name)
                self.assertNotIn("tbb_plan", name)


if __name__ == "__main__":
    unittest.main()
