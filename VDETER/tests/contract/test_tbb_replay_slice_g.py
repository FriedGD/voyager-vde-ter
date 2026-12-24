"""Slice G — owner 결선·evidence writer·verifier·cleanup 계약시험 (RF-off).

동결 명세 `three-scenario-rf-delivery-spec.md` `IMPLEMENTATION-FROZEN v1.1.3`
§5.7 · §5.8 · §6.6 · §9.

증명하는 것 다섯.

1. **실제 device hardware TX timestamp가 evidence에 실린다.** packet→burst 결속은
   production `RouteAwarePhyFacade.encode_packet`이 남긴 sidecar 기록이고, 시각은
   production radio 원장의 nullable 관찰값이다. 관찰하지 못하면 `null` +
   `NOT_OBSERVED`이며 planned/monotonic 대체값을 넣지 않는다.
2. **cleanup이 기존 endpoint `RLock` 아래에서 RX/TX/authority를 비운다.**
3. **cleanup 이후 command가 거부된다.**
4. **evidence writer가 관찰 종류를 분리한다.** 계획값을 관찰값으로 제시하지 않는다.
5. **verifier의 exit code 0/1/2/3이 배타적이다.**
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import sys
import threading
import unittest
from pathlib import Path

from tests.support.stage4 import (
    build_stage4_software_group,
    drive_stage4_group,
    start_stage4_group,
)
from vdeter.b210_system import radio_adapter as RA
from vdeter.b210_system.control_plane import scenario_tbb
from vdeter.b210_system.phy_facade import DiagnosticPhyFacade, PhyDiagnosticSink
from vdeter.b210_system.routing import RouteSidecar, ScenarioTbbRouteSeeder
from vdeter.b210_system.scenarios import tbb_replay_profile as profile
from tests.support.tbb_runtime_corpus import stage_archived_corpus
from vdeter.common.contracts.phy import PhyEncodeRequest
from vdeter.common.identifiers import (
    BurstId,
    DeterministicIdSource,
    LinkId,
    PhysicalChannel,
)
from vdeter.common.time import ClockDomain, TimePoint
from vdeter.mac.tbb import UPPER_CHANNEL
from vdeter.profiles.models import RegistryScope
from vdeter.runtime.wiring import build_registries

_VDETER_ROOT = Path(__file__).resolve().parents[2]
_REPO_ROOT = _VDETER_ROOT.parent
_LAUNCHER_PATH = _VDETER_ROOT / "apps" / "endpoint_launcher.py"
_OWNER_PATH = _REPO_ROOT / "apps" / "tbb_replay_scenario_controller.py"
_VERIFIER_PATH = _VDETER_ROOT / "tools" / "tbb_replay_verify.py"

ROC_STATION = 222_222_222
MASS_A_STATION = 111_111_111


def _load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


launcher = _load(_LAUNCHER_PATH, "endpoint_launcher_for_slice_g")
owner = _load(_OWNER_PATH, "tbb_replay_owner_for_slice_g")
verifier = _load(_VERIFIER_PATH, "tbb_replay_verify_for_slice_g")


class _Resolved:
    def __init__(self, *, manifest_sha256=None,
                 profile_id=scenario_tbb.PROFILE_ID):
        self.scenario_profile_id = profile_id
        self.tbb_selection_policy = "received_at"
        self.scenario_corpus_manifest_sha256 = manifest_sha256


class _RegistryConfiguration:
    class endpoint:
        scope = RegistryScope.OPERATIONAL
        code_version = "slice-g-test"


def _registries():
    built = build_registries(_RegistryConfiguration())
    if built.is_err:  # pragma: no cover
        raise AssertionError(built.error)
    return built.value




def _manifest():
    """archive corpus manifest — 과거 run이 쓴 동결 corpus를 비교 기준으로 읽는다."""
    raw = (_VDETER_ROOT / profile.CORPUS_MANIFEST_RELPATH).read_bytes()
    return hashlib.sha256(raw).hexdigest(), profile.validate_corpus_manifest(
        json.loads(raw.decode("utf-8")))


# ------------------------------------------------- production radio 원장 probe

class _Point:
    @staticmethod
    def of(ns):
        return TimePoint.from_nanoseconds(int(ns), ClockDomain.MONOTONIC,
                                          "slice-g")


class _TimeSource:
    def now_monotonic(self):
        return _Point.of(5_000_000)


class _NullSidecarForRadio:
    def terminal_burst(self, burst_id_value, outcome):
        pass


class _RadioProbe(RA.LaneB210RadioAdapter):
    """production `_consume_async_locked`/`tx_burst_state`를 그대로 쓴다."""

    __slots__ = ()

    def _publish_locked(self, *args, **kwargs):
        pass

    def _finish_retune_locked(self, parent):
        pass


def _radio_probe():
    probe = object.__new__(_RadioProbe)
    probe._tx_parents = {}
    probe._rx_children = {}
    probe._terminal_keys = set()
    probe._tx_terminal_outcomes = {}
    probe._time_source = _TimeSource()
    probe._sidecar = _NullSidecarForRadio()
    probe._underflow_count = 0
    probe._late_command_count = 0
    probe._condition = threading.RLock()
    return probe


class _Request:
    __slots__ = ("burst_id", "channel")

    def __init__(self, burst_id_value):
        self.burst_id = BurstId(burst_id_value)
        self.channel = PhysicalChannel("WIDEBAND_UPPER")


def _submit_and_ack(probe, burst_id_value, *, start, end, ack):
    """production 경로로 burst 하나를 확정한다. `ack=None`이면 미관찰이다."""
    child = RA._TxChild(lane_index=0, path_id="C6",
                        hardware_start_ns=start, hardware_end_ns=end)
    parent = RA._TxParent(key=("b", burst_id_value),
                          request=_Request(burst_id_value),
                          children={0: child}, fanout_scope="ADDRESSED")
    probe._tx_parents[burst_id_value] = parent
    with probe._condition:
        if ack is None:
            # 시간 기반 완결과 같은 결과: ACK 없이 terminal.
            child.state = "COMPLETED"
            child.completed_at = _Point.of(9_000_000)
            probe._maybe_complete_parent_locked(parent)
        else:
            probe._consume_async_locked(
                {"outcome": "BURST_ACK", "hardware_time_ns": ack})
    return parent


# ------------------------------------------------------------------ fixture

class _RocFixture:
    """ROC 하나와 scenario TX session. production sidecar/seeder를 쓴다."""

    def __init__(self, test, *, run_root=None):
        self.clock, self.endpoints = build_stage4_software_group(with_type0=False)
        self.roc = next(
            endpoint for endpoint in self.endpoints
            if endpoint.dependencies.configuration.endpoint.station_id.value
            == ROC_STATION)
        start_stage4_group(self.clock, self.endpoints)
        self.coordinator = self.roc.stage4.mac.coordinator
        if run_root is None:
            import shutil
            import tempfile

            run_root = tempfile.mkdtemp(prefix="tbb-slice-g-")
            test.addCleanup(shutil.rmtree, run_root, True)
        # runtime corpus는 production과 같은 자리(`<run_root>/generated-corpus/`)다.
        self.manifest_sha256, self.manifest = stage_archived_corpus(run_root)
        self.sidecar = RouteSidecar(lane_generation=0)
        self.session = launcher.build_scenario_tx_session(
            endpoint_id="ROC", endpoint=self.roc,
            resolved=_Resolved(manifest_sha256=self.manifest_sha256),
            run_root=run_root,
            sidecar=self.sidecar,
            clock_generation_source=lambda: 3)
        test.assertIsNotNone(self.session)

    def accept(self, phase="BASELINE_B", corpus_id="B"):
        loaded = self.session.corpus(corpus_id)
        return launcher.scenario_tx_sequence(self.session, {
            "phase": phase, "corpus_id": corpus_id,
            "expected_sequence_sha256": loaded["sequence_sha256"]})


# ============================================ 1) hardware timestamp 투영

class ProductionBurstBindingTest(unittest.TestCase):
    """packet→burst 결속의 출처가 production encode 경로임을 확인한다."""

    def test_encode_packet_records_the_burst_binding_the_launcher_reads(self):
        registries = _registries()
        sidecar = RouteSidecar(lane_generation=0)
        ids = DeterministicIdSource(9911)
        sink = PhyDiagnosticSink(lane_index=0, lane_generation=0)

        class _Clock:
            def now_utc(self):
                return TimePoint.from_nanoseconds(
                    10_000_000_000, ClockDomain.UTC, "test-utc")

            def now_monotonic(self):
                return _Point.of(1)

        facade = DiagnosticPhyFacade(
            registries.phy_profile, _Clock(), ids,
            diagnostic_sink=sink, route_sidecar=sidecar)
        seeder = ScenarioTbbRouteSeeder(
            sidecar, endpoint_id="ROC",
            message_registry=registries.message_codec,
            link_profile_registry=registries.link_profile, id_source=ids)
        manifest_sha256, manifest = _manifest()
        loaded = profile.load_corpus_sequence(
            str(_VDETER_ROOT), manifest, "B", manifest_sha256=manifest_sha256)
        seeded = seeder.seed(phase="BASELINE_B", corpus_id="B",
                             fragments=loaded["fragments"])
        self.assertFalse(seeded.is_err, getattr(seeded, "error", None))
        entry = seeded.value[0]
        result = facade.encode_packet(PhyEncodeRequest(
            packet_id=entry["packet_id"], link_id=LinkId(11),
            channel=UPPER_CHANNEL,
            transmit_at=_Clock().now_utc(), packet=entry["packet"]))
        self.assertFalse(result.is_err, getattr(result, "error", None))

        bound = [item for item in sidecar.evidence()
                 if item.get("kind") == "burst_bound"]
        self.assertEqual(len(bound), 1)
        self.assertEqual(bound[0]["bound_packet"], entry["packet_id"].value)
        self.assertEqual(bound[0]["bound_burst"], result.value.burst_id.value)

        # launcher가 읽는 helper가 **이 기록**을 찾는다.
        class _Session:
            sidecar = None
            radio = None

        session = _Session()
        session.sidecar = sidecar
        found = launcher._scenario_tx_burst_ids(session, entry["packet_id"].value)
        self.assertEqual(found, (result.value.burst_id.value,))


class HardwareTimestampProjectionTest(unittest.TestCase):
    """terminal event의 두 field가 실제 관찰 상태를 그대로 반영한다."""

    class _Session:
        def __init__(self, sidecar, radio):
            self.sidecar = sidecar
            self.radio = radio

    def _session(self, *, radio):
        sidecar = RouteSidecar(lane_generation=0)
        return self._Session(sidecar, radio), sidecar

    def _bind(self, sidecar, packet_id, burst_id):
        """production `bind_burst`를 쓰려면 packet route entry가 먼저 있어야 한다."""
        registries = _registries()
        ids = DeterministicIdSource(7777)
        seeder = ScenarioTbbRouteSeeder(
            sidecar, endpoint_id="ROC",
            message_registry=registries.message_codec,
            link_profile_registry=registries.link_profile, id_source=ids)
        manifest_sha256, manifest = _manifest()
        loaded = profile.load_corpus_sequence(
            str(_VDETER_ROOT), manifest, "B", manifest_sha256=manifest_sha256)
        seeded = seeder.seed(phase="BASELINE_B", corpus_id="B",
                             fragments=loaded["fragments"])
        self.assertFalse(seeded.is_err, getattr(seeded, "error", None))
        entry = seeded.value[0]
        bound = sidecar.bind_burst(entry["packet_id"].value, burst_id)
        self.assertFalse(bound.is_err, getattr(bound, "error", None))
        return entry["packet_id"].value

    def test_observed_ack_is_reported_as_burst_ack_observed(self):
        probe = _radio_probe()
        burst = str(BurstId("0192f3aa-1111-4aaa-8aaa-aaaaaaaaaaaa").value)
        session, sidecar = self._session(radio=probe)
        packet_id = self._bind(sidecar, None, burst)
        _submit_and_ack(probe, burst, start=1_000_000_000,
                        end=1_002_000_000, ack=1_001_234_567)
        value, source = launcher.scenario_tx_hardware_timestamp(session, packet_id)
        self.assertEqual(value, 1_001_234_567)
        self.assertEqual(source, launcher.SCENARIO_TX_TIMESTAMP_OBSERVED)

    def test_time_based_completion_is_reported_as_not_observed(self):
        probe = _radio_probe()
        burst = "0192f3aa-2222-4aaa-8aaa-aaaaaaaaaaaa"
        session, sidecar = self._session(radio=probe)
        packet_id = self._bind(sidecar, None, burst)
        _submit_and_ack(probe, burst, start=1_000_000_000,
                        end=1_002_000_000, ack=None)
        value, source = launcher.scenario_tx_hardware_timestamp(session, packet_id)
        self.assertIsNone(value)
        self.assertEqual(source, launcher.SCENARIO_TX_TIMESTAMP_NOT_OBSERVED)

    def test_late_ack_after_terminal_is_picked_up_by_the_final_query(self):
        """terminal 확정 뒤 도착한 실제 ACK를 마지막 조회가 반영한다."""
        probe = _radio_probe()
        burst = "0192f3aa-3333-4aaa-8aaa-aaaaaaaaaaaa"
        session, sidecar = self._session(radio=probe)
        packet_id = self._bind(sidecar, None, burst)
        _submit_and_ack(probe, burst, start=1_000_000_000,
                        end=1_002_000_000, ack=None)
        self.assertEqual(
            launcher.scenario_tx_hardware_timestamp(session, packet_id),
            (None, launcher.SCENARIO_TX_TIMESTAMP_NOT_OBSERVED))
        with probe._condition:
            probe._consume_async_locked(
                {"outcome": "BURST_ACK", "hardware_time_ns": 1_001_800_000})
        self.assertEqual(
            launcher.scenario_tx_hardware_timestamp(session, packet_id),
            (1_001_800_000, launcher.SCENARIO_TX_TIMESTAMP_OBSERVED))

    def test_no_radio_means_not_observed_not_a_substitute(self):
        session, sidecar = self._session(radio=None)
        packet_id = self._bind(sidecar, None,
                               "0192f3aa-4444-4aaa-8aaa-aaaaaaaaaaaa")
        self.assertEqual(
            launcher.scenario_tx_hardware_timestamp(session, packet_id),
            (None, launcher.SCENARIO_TX_TIMESTAMP_NOT_OBSERVED))

    def test_unbound_packet_is_not_observed(self):
        probe = _radio_probe()
        session, _sidecar = self._session(radio=probe)
        self.assertEqual(
            launcher.scenario_tx_hardware_timestamp(session, "no-such-packet"),
            (None, launcher.SCENARIO_TX_TIMESTAMP_NOT_OBSERVED))


class TerminalEventCarriesTimestampFieldsTest(unittest.TestCase):
    """실제 sequence terminal event가 두 field를 **항상** 담는다."""

    def test_every_fragment_terminal_has_both_fields(self):
        fixture = _RocFixture(self)
        fixture.accept()
        for _ in range(400):
            sequence = fixture.coordinator.scenario_tx_sequence()
            if sequence is None or sequence.outcome is not None:
                break
            drive_stage4_group(fixture.clock, fixture.endpoints, 1)
        record = launcher.scenario_tx_emit_terminal(fixture.session)
        self.assertIsNotNone(record, "terminal event가 방출되지 않았다")
        self.assertEqual(len(record["fragment_terminals"]), 4)
        for item in record["fragment_terminals"]:
            self.assertIn("device_hardware_tx_timestamp_ns", item)
            self.assertIn(item["timestamp_source"],
                          (launcher.SCENARIO_TX_TIMESTAMP_OBSERVED,
                           launcher.SCENARIO_TX_TIMESTAMP_NOT_OBSERVED))
            if item["timestamp_source"] == \
                    launcher.SCENARIO_TX_TIMESTAMP_NOT_OBSERVED:
                # 미관찰이면 반드시 `null`이다 — 대체값을 넣지 않는다.
                self.assertIsNone(item["device_hardware_tx_timestamp_ns"])


# ==================================================== 2·3) cleanup과 stale 거부

class CleanupPrimitiveTest(unittest.TestCase):
    """`clear_scenario_tx()`는 최소 primitive다."""

    def test_clear_scenario_tx_discards_the_sequence_and_authority(self):
        fixture = _RocFixture(self)
        fixture.accept()
        self.assertIsNotNone(fixture.coordinator.scenario_tx_sequence())
        with fixture.roc.stage4.lock:
            changed = fixture.coordinator.clear_scenario_tx()
        self.assertTrue(changed)
        self.assertIsNone(fixture.coordinator.scenario_tx_sequence())
        # authority를 내려놨으므로 다음 수락은 fail-closed다.
        self.assertIsNone(fixture.coordinator.scenario_clock_generation())

    def test_clear_scenario_tx_is_a_no_op_when_there_is_nothing(self):
        fixture = _RocFixture(self)
        with fixture.roc.stage4.lock:
            self.assertFalse(fixture.coordinator.clear_scenario_tx())

    def test_acceptance_after_cleanup_is_refused_fail_closed(self):
        fixture = _RocFixture(self)
        with fixture.roc.stage4.lock:
            fixture.coordinator.clear_scenario_tx()
        with self.assertRaises(scenario_tbb.ScenarioTbbError) as caught:
            fixture.accept()
        self.assertEqual(caught.exception.reason_code,
                         "TX_CLOCK_GENERATION_UNAVAILABLE")


class EndpointCleanupTest(unittest.TestCase):
    """cleanup이 한 임계구역에서 RX·TX·authority를 비우고 stale을 거부한다."""

    def test_cleanup_clears_rx_tx_and_marks_the_seam(self):
        fixture = _RocFixture(self)
        fixture.accept()
        seam, _switch = launcher.build_scenario_tbb_seam(
            endpoint_id="ROC", endpoint=fixture.roc,
            resolved=_Resolved(manifest_sha256=fixture.manifest_sha256),
            config_path=str(_VDETER_ROOT / profile.CORPUS_MANIFEST_RELPATH),
            run_id="run-slice-g", session_generation=1, tbb_switch=None,
            tx_session=fixture.session)
        self.assertIsNotNone(seam)
        fixture.coordinator.set_scenario_rx_enabled(True)
        outcome = launcher.scenario_endpoint_cleanup(
            fixture.roc, seam=seam, tx_session=fixture.session)
        self.assertTrue(outcome["coordinator"])
        self.assertTrue(outcome["rx_disabled"])
        self.assertTrue(outcome["tx_cleared"])
        self.assertTrue(outcome["seam_marked"])
        self.assertIsNone(fixture.coordinator.scenario_tx_sequence())
        self.assertIsNone(fixture.coordinator.scenario_rx_terminal())

    def test_stale_mutation_after_cleanup_is_refused(self):
        fixture = _RocFixture(self)
        seam, _switch = launcher.build_scenario_tbb_seam(
            endpoint_id="ROC", endpoint=fixture.roc,
            resolved=_Resolved(manifest_sha256=fixture.manifest_sha256),
            config_path=str(_VDETER_ROOT / profile.CORPUS_MANIFEST_RELPATH),
            run_id="run-slice-g", session_generation=1, tbb_switch=None,
            tx_session=fixture.session)
        session = seam.session
        body = scenario_tbb.build_tx_sequence_request(
            dict(session, resolved_config_set_sha256=None),
            endpoint_id="ROC", step_id="stale-1", phase="BASELINE_B",
            corpus_id="B",
            expected_sequence_sha256=fixture.session.corpus("B")[
                "sequence_sha256"])
        launcher.scenario_endpoint_cleanup(fixture.roc, seam=seam)
        response = seam.handle(scenario_tbb.TX_SEQUENCE, body)
        self.assertEqual(response["call_outcome"], "REFUSED")
        self.assertEqual(response["reason_code"], "CLEANUP_ALREADY_STARTED")

    def test_seam_exposes_its_session_without_leaking_the_mapping(self):
        fixture = _RocFixture(self)
        seam, _switch = launcher.build_scenario_tbb_seam(
            endpoint_id="ROC", endpoint=fixture.roc,
            resolved=_Resolved(manifest_sha256=fixture.manifest_sha256),
            config_path=str(_VDETER_ROOT / profile.CORPUS_MANIFEST_RELPATH),
            run_id="run-slice-g", session_generation=1, tbb_switch=None,
            tx_session=fixture.session)
        first = seam.session
        first["run_id"] = "tampered"
        self.assertEqual(seam.session["run_id"], "run-slice-g")


class EndpointReadyAnnounceTest(unittest.TestCase):
    """endpoint가 자기 session identity를 event port stream에 알린다."""

    def test_announce_writes_one_validatable_record(self):
        import tempfile

        fixture = _RocFixture(self)
        seam, _switch = launcher.build_scenario_tbb_seam(
            endpoint_id="ROC", endpoint=fixture.roc,
            resolved=_Resolved(manifest_sha256=fixture.manifest_sha256),
            config_path=str(_VDETER_ROOT / profile.CORPUS_MANIFEST_RELPATH),
            run_id="run-slice-g", session_generation=7, tbb_switch=None,
            tx_session=fixture.session)
        with tempfile.TemporaryDirectory() as root:
            record = launcher.scenario_emit_endpoint_ready(root, "ROC", seam)
            self.assertIsNotNone(record)
            validated = scenario_tbb.validate_endpoint_ready(record)
            self.assertEqual(validated["endpoint_id"], "ROC")
            self.assertEqual(validated["session_generation"], 7)
            self.assertEqual(validated["run_id"], "run-slice-g")
            path = Path(root) / "evidence" / "scenario_tbb" / "ROC.jsonl"
            lines = [line for line in path.read_text(
                encoding="utf-8").splitlines() if line.strip()]
            self.assertEqual(len(lines), 1)
            self.assertEqual(json.loads(lines[0])["event"],
                             scenario_tbb.ENDPOINT_READY_EVENT)
            # 세 endpoint를 합쳐야 나오는 값은 담지 않는다.
            self.assertNotIn("resolved_config_set_sha256", record)

    def test_announce_is_not_counted_as_a_tbb_tx_event(self):
        record = {"event": scenario_tbb.ENDPOINT_READY_EVENT}
        self.assertFalse(scenario_tbb.is_tbb_tx_event(record))
        self.assertTrue(scenario_tbb.is_endpoint_ready_event(record))

    def test_missing_field_is_rejected(self):
        record = {"event": scenario_tbb.ENDPOINT_READY_EVENT,
                  "endpoint_id": "ROC"}
        with self.assertRaises(scenario_tbb.ScenarioTbbError):
            scenario_tbb.validate_endpoint_ready(record)


class PerEndpointSessionBindingTest(unittest.TestCase):
    """client가 endpoint별 결속을 쓴다 — 공통 session 하나로는 성립하지 않는다."""

    def _client(self):
        sent = []

        def _send(endpoint_id, command_name, body):
            sent.append((endpoint_id, command_name, dict(body)))
            return {"schema": scenario_tbb.RESPONSE_SCHEMA,
                    "call_outcome": "OK", "reason_code": None}

        base = {"run_id": "r", "endpoint_instance_id": None,
                "session_generation": None, "resolved_config_sha256": None,
                "resolved_config_set_sha256": "s" * 64,
                "corpus_manifest_sha256": "m" * 64}
        per = {
            "ROC": {"endpoint_instance_id": "roc-instance",
                    "session_generation": 1,
                    "resolved_config_sha256": "a" * 64},
            "MASS-B": {"endpoint_instance_id": "massb-instance",
                       "session_generation": 1,
                       "resolved_config_sha256": "b" * 64},
            "MASS-A": {"endpoint_instance_id": "massa-instance",
                       "session_generation": 1,
                       "resolved_config_sha256": "c" * 64},
        }
        return scenario_tbb.ScenarioTbbClient(base, _send,
                                             endpoint_sessions=per), sent

    def test_each_endpoint_gets_its_own_instance_and_config_digest(self):
        client, _sent = self._client()
        self.assertEqual(client.session_for("ROC")["endpoint_instance_id"],
                         "roc-instance")
        self.assertEqual(client.session_for("MASS-B")["resolved_config_sha256"],
                         "b" * 64)
        # override가 없는 endpoint는 공통 session 그대로다.
        self.assertEqual(client.session_for("UNKNOWN")["run_id"], "r")

    def test_without_overrides_the_shared_session_is_used_unchanged(self):
        def _send(endpoint_id, command_name, body):
            return {"schema": scenario_tbb.RESPONSE_SCHEMA,
                    "call_outcome": "OK", "reason_code": None}

        base = {"run_id": "r", "endpoint_instance_id": "one",
                "session_generation": 1, "resolved_config_sha256": "a" * 64,
                "resolved_config_set_sha256": "s" * 64,
                "corpus_manifest_sha256": "m" * 64}
        client = scenario_tbb.ScenarioTbbClient(base, _send)
        self.assertEqual(client.session_for("ROC"), base)
        self.assertEqual(client.session_for("MASS-A"), base)


# ============================================== 4) evidence writer

def _fake_transmission(phase, endpoint_id, corpus_id, *, observed=False,
                       base_frame=100):
    fragments = ("20", "21-1", "21-2", "22")
    return {
        "phase": phase,
        "endpoint_id": endpoint_id,
        "corpus_id": corpus_id,
        "sequence_sha256": "d" * 64,
        "base_frame": base_frame,
        "tx_request_id": f"tx-{phase}",
        "fragment_plan": [
            {"fragment_index": name, "message_type": 20 + index,
             "frame": base_frame + index, "slot": 0, "tdma_channel": 1,
             "physical_channel": "WIDEBAND_UPPER",
             "packet_id": f"p-{phase}-{index}",
             "packet_sha256": f"{index}" * 64,
             "wire_source_station_id": 222_222_222,
             "physical_source_endpoint": endpoint_id,
             "physical_destination_endpoint": "MASS-A"}
            for index, name in enumerate(fragments)
        ],
        "fragment_terminals": [
            {"fragment_index": name, "state": "TERMINAL",
             "terminal_status": "COMPLETED",
             "observed_at_monotonic_ns": 1_000 + index,
             "device_hardware_tx_timestamp_ns": (
                 2_000_000_000 + index if observed else None),
             "timestamp_source": ("BURST_ACK_OBSERVED" if observed
                                  else "NOT_OBSERVED")}
            for index, name in enumerate(fragments)
        ],
        "sequence_terminal": "SEQUENCE_TX_COMPLETED",
    }


def _passing_run(*, observed=False):
    run = owner.TbbReplayRun()
    for state in ("RF_READY", "AUTO_A_ACTIVE", "AUTO_BROADCAST_STOPPED",
                  "QUIESCENT", "B_TX", "B_VERIFIED_RECEIVED", "B_ACTIVE",
                  "WORKLOAD_COMPLETED"):
        run.enter(state)
    run.workload_result = {"result": {"status": "PASS"}}
    run.transmissions.append(
        _fake_transmission("BASELINE_B", "ROC", "B", observed=observed))
    run.enter("REPLAY_A_TX")
    run.threshold_entered = True
    run.transmissions.append(
        _fake_transmission("REPLAY_A", "MASS-B", "A", observed=observed,
                           base_frame=200))
    run.enter("REPLAY_A_VERIFIED_RECEIVED")
    run.enter("A_ACTIVE_AFTER_REPLAY")
    run.enter("ATTACK_STOPPED")
    run.enter("RECOVERY_B_TX")
    run.transmissions.append(
        _fake_transmission("RECOVERY_B", "ROC", "B", observed=observed,
                           base_frame=300))
    run.enter("RECOVERY_B_VERIFIED_RECEIVED")
    run.enter("B_ACTIVE_AFTER_RECOVERY")
    # production은 TX 직전에 phase별 관찰 창을 열고 watermark를 남긴다. admission은
    # 그 watermark **이후**의 관측 시각을 갖는다 — 합성 run도 같은 모양이어야 한다.
    for index, phase in enumerate(("BASELINE_B", "REPLAY_A", "RECOVERY_B")):
        watermark = 1_000 + index * 100
        run.observation_windows.append(
            {"phase": phase, "watermark_monotonic_ns": watermark})
        run.receptions.append({
            "phase": phase, "board_fingerprint": "f" * 64,
            "bulletin_board_version": 1, "sequence_sha256": "d" * 64,
            "received_at_utc_ns": 5, "admission_outcome": "ACCEPTED",
            "reason_code": None,
            "observation_window_watermark_monotonic_ns": watermark,
            "observed_at_monotonic_ns": watermark + 10})
        run.active_history.extend([
            {"label": phase, "active_fingerprint": "f" * 64,
             "bulletin_board_version": 1, "received_at_utc_ns": 5,
             "observed_at_monotonic_ns": 6}] * 2)
        run.active_stabilization.append(
            {"label": phase, "attempts": 2, "outcome": "STABLE",
             "received_at_utc_ns": 5})
    # production은 정지 직후 창을 실제 관측기로 관찰한다.
    run.quiescence = {
        "window_seconds": 9.6,
        "started_at_monotonic_ns": 900,
        "ended_at_monotonic_ns": 1_000,
        "broadcast_state": "STOPPED",
        "pending_tx_at_window_start": 0,
        "fragments_transmitted_at_window_start": 16,
        "tbb_tx_events_before_window": [],
        "violating_events_in_window": [],
        "late_observed_pre_stop_events": [],
        "broadcaster_tx_observer_declared": True,
        "broadcaster_tx_events_in_window": [],
        "observation_source": "SCENARIO_TBB_BROADCASTER_TX",
        "outcome": "QUIESCENT",
    }
    run.enter("CLEANUP")
    run.enter("COMPLETE")
    return run


_EXPECTED_DIGESTS = {"A": "d" * 64, "B": "d" * 64}


def _evidence(run, **kwargs):
    """production 호출자와 같은 인자로 evidence 문서를 만든다."""
    kwargs.setdefault("expected_digests", dict(_EXPECTED_DIGESTS))
    return owner.build_evidence_document(run, **kwargs)


class EvidenceWriterTest(unittest.TestCase):
    """관찰 종류를 분리하고 계획값을 관찰값으로 제시하지 않는다."""

    def test_all_observation_classes_are_present(self):
        document = _evidence(_passing_run(), run_id="r1")
        self.assertEqual(document["artifact_type"],
                         owner.EVIDENCE_ARTIFACT_TYPE)
        for name in owner.OBSERVATION_CLASSES:
            self.assertIn(name, document["observations"])

    def test_wire_digest_is_never_claimed_as_observed(self):
        document = _evidence(_passing_run(), run_id="r1")
        for entry in document["observations"]["wire_digest"]:
            self.assertFalse(entry["wire_bytes_independently_observed"])
            self.assertEqual(entry["digest_source"], "PLANNED_VALUE_REPRINT")
            self.assertFalse(entry["radiation_observed"])

    def test_planned_digest_is_labelled_planned(self):
        document = _evidence(_passing_run(), run_id="r1")
        planned = document["observations"]["tx_acceptance"][0][
            "planned_fragments"][0]
        self.assertIn("planned_packet_sha256", planned)
        self.assertNotIn("packet_sha256", planned)

    def test_hardware_timestamp_coverage_is_counted_honestly(self):
        missing = _evidence(_passing_run(observed=False))
        for entry in missing["observations"]["phy_terminal"]:
            self.assertEqual(entry["device_hardware_timestamps_observed"], 0)
            self.assertEqual(entry["device_hardware_timestamps_missing"], 4)
        seen = _evidence(_passing_run(observed=True))
        for entry in seen["observations"]["phy_terminal"]:
            self.assertEqual(entry["device_hardware_timestamps_observed"], 4)
            self.assertEqual(entry["device_hardware_timestamps_missing"], 0)

    def test_admission_attribution_is_recorded_as_digest_based(self):
        document = _evidence(_passing_run())
        for entry in document["observations"]["rx_admission"]:
            self.assertEqual(entry["attribution_method"],
                             "EXPECTED_SEQUENCE_DIGEST")

    def test_workload_gate_and_recovery_and_cleanup_are_separate_facts(self):
        document = _evidence(_passing_run())
        observations = document["observations"]
        self.assertTrue(observations["workload_result"]["invoked"])
        self.assertTrue(observations["workload_result"]["gated_replay"])
        self.assertTrue(observations["recovery"]["attempted"])
        self.assertTrue(observations["recovery"]["active_restored"])
        self.assertTrue(observations["cleanup"]["completed"])

    def test_write_is_atomic_and_leaves_no_partial_file(self):
        import tempfile

        with tempfile.TemporaryDirectory() as root:
            path = owner.write_evidence_document(_passing_run(), root,
                                                 run_id="r1")
            self.assertTrue(Path(path).is_file())
            self.assertFalse(Path(path + ".partial").exists())
            document = json.loads(Path(path).read_text(encoding="utf-8"))
            self.assertEqual(document["run_id"], "r1")


# ================================================== 5) verifier exit code

class VerifierExitCodeTest(unittest.TestCase):
    """0/1/2/3이 서로 배타적이다."""

    def test_pass_run_is_exit_zero(self):
        document = _evidence(_passing_run(), run_id="r")
        report = verifier.verify_document(document)
        self.assertEqual(report["invalid"], [])
        self.assertEqual(report["exit_code"], verifier.EXIT_PASS)
        self.assertEqual(report["verdict"], "PASS")

    def test_threshold_not_entered_is_exit_three(self):
        run = _passing_run()
        run.threshold_entered = False
        report = verifier.verify_document(
            _evidence(run, run_id="r"))
        self.assertEqual(report["exit_code"],
                         verifier.EXIT_THRESHOLD_NOT_ENTERED)

    def test_failed_run_after_threshold_is_exit_one(self):
        run = _passing_run()
        run.fail("EFFECT_NOT_OBSERVED")
        report = verifier.verify_document(
            _evidence(run, run_id="r"))
        self.assertEqual(report["exit_code"], verifier.EXIT_NON_PASS)

    def test_missing_observation_class_is_exit_two(self):
        document = _evidence(_passing_run(), run_id="r")
        document["observations"].pop("phy_terminal")
        report = verifier.verify_document(document)
        self.assertEqual(report["exit_code"], verifier.EXIT_EVIDENCE_INVALID)
        self.assertIn("OBSERVATION_CLASS_MISSING",
                      [item["code"] for item in report["invalid"]])

    def test_claiming_an_observed_wire_digest_is_invalid(self):
        document = _evidence(_passing_run(), run_id="r")
        document["observations"]["wire_digest"][0][
            "wire_bytes_independently_observed"] = True
        report = verifier.verify_document(document)
        self.assertEqual(report["exit_code"], verifier.EXIT_EVIDENCE_INVALID)
        self.assertIn("WIRE_DIGEST_FALSELY_CLAIMED_OBSERVED",
                      [item["code"] for item in report["invalid"]])

    def test_substituting_a_timestamp_while_claiming_not_observed_is_invalid(self):
        document = _evidence(_passing_run(), run_id="r")
        document["observations"]["phy_terminal"][0]["fragments"][0][
            "device_hardware_tx_timestamp_ns"] = 12345
        report = verifier.verify_document(document)
        self.assertEqual(report["exit_code"], verifier.EXIT_EVIDENCE_INVALID)
        self.assertIn("NOT_OBSERVED_TIMESTAMP_HAS_VALUE",
                      [item["code"] for item in report["invalid"]])

    def test_null_timestamp_alone_does_not_fail_acceptance(self):
        report = verifier.verify_document(
            _evidence(_passing_run(observed=False)))
        self.assertEqual(report["exit_code"], verifier.EXIT_PASS)
        self.assertEqual(report["rf_gate"], "DEVICE_TIMESTAMP_NOT_OBSERVED")
        self.assertIn("DEVICE_HARDWARE_TIMESTAMP_INCOMPLETE",
                      [item["code"] for item in report["notes"]])

    def test_observed_timestamps_are_reported_on_the_rf_gate(self):
        report = verifier.verify_document(
            _evidence(_passing_run(observed=True)))
        self.assertEqual(report["rf_gate"], "DEVICE_TIMESTAMP_OBSERVED")
        self.assertEqual(report["hardware_timestamps"]
                         ["device_hardware_timestamps_observed"], 12)

    def test_replay_without_workload_pass_is_invalid(self):
        run = _passing_run()
        run.workload_result = {"result": {"status": "FAIL"}}
        report = verifier.verify_document(
            _evidence(run, run_id="r"))
        self.assertEqual(report["exit_code"], verifier.EXIT_EVIDENCE_INVALID)
        self.assertIn("REPLAY_BEFORE_WORKLOAD_PASS",
                      [item["code"] for item in report["invalid"]])

    def test_two_replay_a_acceptances_are_invalid(self):
        run = _passing_run()
        run.transmissions.append(
            _fake_transmission("REPLAY_A", "MASS-B", "A", base_frame=400))
        report = verifier.verify_document(
            _evidence(run, run_id="r"))
        self.assertIn("REPLAY_A_NOT_SINGLE",
                      [item["code"] for item in report["invalid"]])

    def test_non_consecutive_frames_are_invalid(self):
        run = _passing_run()
        run.transmissions[0]["fragment_plan"][2]["frame"] = 999
        report = verifier.verify_document(
            _evidence(run, run_id="r"))
        self.assertIn("FRAME_NOT_CONSECUTIVE",
                      [item["code"] for item in report["invalid"]])

    def test_effect_without_verified_reception_is_invalid(self):
        run = _passing_run()
        run.states.remove("REPLAY_A_VERIFIED_RECEIVED")
        report = verifier.verify_document(
            _evidence(run, run_id="r"))
        self.assertIn("EFFECT_WITHOUT_VERIFIED_RECEPTION",
                      [item["code"] for item in report["invalid"]])

    def test_wrong_endpoint_for_a_phase_is_invalid(self):
        run = _passing_run()
        run.transmissions[1]["endpoint_id"] = "ROC"
        report = verifier.verify_document(
            _evidence(run, run_id="r"))
        self.assertIn("TX_ENDPOINT_NOT_ALLOWED",
                      [item["code"] for item in report["invalid"]])

    def test_missing_evidence_file_is_exit_two(self):
        report = verifier.verify_path("/nonexistent/evidence.json")
        self.assertEqual(report["exit_code"], verifier.EXIT_EVIDENCE_INVALID)

    def test_cli_returns_the_same_exit_code(self):
        import tempfile

        with tempfile.TemporaryDirectory() as root:
            owner.write_evidence_document(
                _passing_run(), root, run_id="r",
                expected_digests=dict(_EXPECTED_DIGESTS))
            self.assertEqual(verifier.main(["--run-root", root]),
                             verifier.EXIT_PASS)


if __name__ == "__main__":
    unittest.main()
