"""Slice G — 12단계 owner를 RF-off로 끝까지 돌리는 통합시험.

동결 명세 `three-scenario-rf-delivery-spec.md` `IMPLEMENTATION-FROZEN v1.1.3`
§5.7 · §5.8.2 · §6.6 · §9.

## 무엇이 실제이고 무엇이 double인가 (정직하게)

**실제 production 부품** — 이 시험이 증명하는 것:

- `apps/tbb_replay_scenario_controller.py::_Sequencer.execute()`의 12단계 순서 전체
- `ScenarioTbbClient` + endpoint별 session 결속 + `ScenarioTbbSeam.handle()` dispatch
- `build_scenario_tbb_seam` / `build_scenario_tx_session`이 만든 ROC·MASS-B TX 경로
- 자동 broadcaster stop, pending TX drain, 9.6초 quiescence 관찰
- MAC scenario TX 상태기계 (`F..F+3` 고정, 하나만 in-flight, terminal)
- production route seeder와 `RouteSidecar`
- production radio TX terminal 원장의 **실제** `BURST_ACK` hardware 시각
- launcher의 evidence JSONL과 owner의 event port (`_TbbEventPort`)
- evidence writer와 `VDETER/tools/tbb_replay_verify.py`
- endpoint cleanup(RX/TX/authority)과 cleanup 이후 stale command 거부

- **MASS-A의 실제 production RX 경로** — frozen corpus B/A/B가 실제 assembler·ECDSA
  검증(승인 identity root의 public certificate)·admission·`received_at` 선택을 통과해
  같은 `MacState`에서 `active_tbb`를 바꾼다. admission terminal과 active snapshot 모두
  실제 상태에서 나온다.

**double 하나만 남았다** — 이름과 이유를 명시한다:

1. `run_sc_vde_006()` — 실제 실행은 RF와 세 실장비를 요구한다. 여기서는 **무인자
   정확히 1회** 호출과 PASS 이후에만 replay가 개시되는 gate만 확인한다.

## 명시할 두 가지 (주장하지 않는 것)

1. **초기 A는 production RX 경로로 seed했다.** 실제 자동 broadcaster의 A 방사가 아니다.
   RF-off software medium의 harness link는 25 kHz인데 frozen corpus의 slot map은
   `VDETER_WIDEBAND_100_TBB_V3`이므로, 이 매질이 corpus fragment를 실어 나르지 못한다.
   자동 broadcaster A 자체는 Slice C 시험과 RF acceptance가 검증한다.
2. **같은 이유로 세 sequence의 fragment도 매질이 아니라 수신 진입점으로 전달한다.**
   전달하는 bytes는 manifest 사본이 아니라 **송신 endpoint가 실제로 PHY에 제출한
   wire bytes**이며, 시험이 그 byte equality를 확인한다. 전달 경로는 production
   `Endpoint._deliver_recovered` 하나이며 assembler·서명 검증을 우회하지 않는다.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

from tests.support.stage4 import (
    ApprovedTbbTrustInjection,
    build_stage4_software_group,
    drive_stage4_group,
    start_stage4_group,
)
from vdeter.b210_system.control_plane import scenario_tbb
from vdeter.b210_system.deployment import (
    SERVICE_AREA,
    UTC_DAY_TBB_VALIDITY_MINUTES,
    build_deployment_profile,
    build_tbb_fixture,
)
from vdeter.b210_system.routing import RouteSidecar
from vdeter.b210_system.scenarios import tbb_replay_profile as profile
from tests.support.tbb_runtime_corpus import stage_archived_corpus
from vdeter.common.contracts.phy import (
    PhyRecoveryStatus,
    RecoveredPacket,
    RecoveredPacketSet,
)
from vdeter.common.identifiers import LinkId
from vdeter.link.tbb.crypto import certificate_fingerprint
from vdeter.mac.models import TbbSelectionPolicy
from vdeter.mac.tbb import build_allowlist_tbb_profile

_VDETER_ROOT = Path(__file__).resolve().parents[2]
_REPO_ROOT = _VDETER_ROOT.parent
_LAUNCHER_PATH = _VDETER_ROOT / "apps" / "endpoint_launcher.py"
_OWNER_PATH = _REPO_ROOT / "apps" / "tbb_replay_scenario_controller.py"
_VERIFIER_PATH = _VDETER_ROOT / "tools" / "tbb_replay_verify.py"

ROC_STATION = 222_222_222
MASS_A_STATION = 111_111_111
MASS_B_STATION = 333_333_333

#: production 계획 lead (`b210_system/wiring.py`의 실측값). harness 기본값은 0이므로
#: 두 송신 endpoint를 production 값으로 맞춘다.
PRODUCTION_ROC_LEAD_NS = 300_000_000
PRODUCTION_MASS_B_LEAD_NS = 450_000_000

#: `drive_stage4_group`의 한 step (실측 고정값).
_STEP_NS = 160_000_000


_TRUST_ENV = "VDETER_APPROVED_TRUST_STORE"
_UNAVAILABLE = "APPROVED_TRUST_MATERIAL_UNAVAILABLE"


def _approved_trust_path():
    """승인 identity root의 **public** trust store PEM 경로. fallback 탐색 없음."""
    value = os.environ.get(_TRUST_ENV)
    if not value:
        return None
    path = Path(value)
    return path if path.is_file() else None


def _skip_reason():
    return (f"{_UNAVAILABLE}: {_TRUST_ENV}에 승인된 deployment identity root의 trust "
            f"store PEM 경로를 주어야 한다. 임의 시험 인증서로 frozen corpus를 "
            f"통과시키지 않고 건너뛴다.")


def _certificate_der(pem: bytes) -> bytes:
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization

    return x509.load_pem_x509_certificate(pem).public_bytes(
        serialization.Encoding.DER)


def _load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


launcher = _load(_LAUNCHER_PATH, "endpoint_launcher_for_owner_e2e")
owner = _load(_OWNER_PATH, "tbb_replay_owner_e2e")
verifier = _load(_VERIFIER_PATH, "tbb_replay_verify_e2e")

#: event port는 `apps/mass_roc_workload_controller.py`가 소유한다 (§5.8.6의 분기 지점).
#: 시험용으로 다시 만들지 않고 production 구현을 그대로 쓴다.
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))
from apps.mass_roc_workload_controller import _TbbEventPort  # noqa: E402


class _Resolved:
    def __init__(self, manifest_sha256):
        self.scenario_profile_id = scenario_tbb.PROFILE_ID
        self.tbb_selection_policy = "received_at"
        self.scenario_corpus_manifest_sha256 = manifest_sha256


class _EventPortView:
    """owner에게 넘기는 event port. production `_TbbEventPort`를 감싼다.

    production 구현을 그대로 쓰되, `drain()` 전에 group을 한 번 돌려 launcher가 쓴
    새 줄이 실제로 파일에 있게 한다 — pump thread 대신 harness clock이 박동한다.
    """

    def __init__(self, port, pump):
        self._port = port
        self._pump = pump

    def drain(self):
        self._pump()
        return self._port.drain()

    @property
    def ready(self):
        return self._port.ready


class _WorkloadDouble:
    """`run_sc_vde_006()` **하나만** 노출하는 double. 이유는 module docstring에 있다."""

    def __init__(self, status="PASS"):
        self.status = status
        self.calls = []

    def run_sc_vde_006(self, *args, **kwargs):
        # 무인자 호출만 허용된다 — 인자가 오면 owner가 계약을 깬 것이다.
        self.calls.append((args, kwargs))
        return {"result": {"status": self.status, "reason": None, "steps": []}}


class _Harness:
    """세 endpoint + 세 seam + owner 결선. transport는 in-process seam dispatch다.

    MASS-A는 **승인 identity root의 public certificate**로만 frozen corpus를 검증한다.
    allowlist는 corpus manifest가 선언한 두 항목이고 선택 정책은 `received_at`이다.
    """

    def __init__(self, test, run_root, *, workload_status="PASS",
                 run_id="run-owner-e2e"):
        self.test = test
        self.run_root = run_root
        #: seam session 결속의 run id. workload child가 `--run-id`로 갖고 오는
        #: 값과 같아야 한다 — 다르면 endpoint가 `SESSION_BINDING_MISMATCH`로
        #: 거부한다.
        self.run_id = run_id

        # runtime corpus는 production과 같은 자리(`<run_root>/generated-corpus/`)다.
        self.manifest_sha256, self.manifest = stage_archived_corpus(run_root)
        self.corpus_a = profile.corpus_entry(self.manifest, "A")
        self.corpus_b = profile.corpus_entry(self.manifest, "B")
        entries = profile.allowlist_entries(self.manifest)

        trust_path = _approved_trust_path()
        if trust_path is None:  # pragma: no cover - 환경 의존
            raise unittest.SkipTest(_skip_reason())
        certificate_der = _certificate_der(trust_path.read_bytes())
        approved_fingerprint = certificate_fingerprint(certificate_der)
        test.assertFalse(approved_fingerprint.is_err, approved_fingerprint)
        # 전체 digest 일치만 허용한다 — prefix 비교는 쓰지 않는다.
        test.assertEqual(approved_fingerprint.value.hex(),
                         self.manifest["provisioned_fingerprint"],
                         "승인 trust store의 fingerprint가 manifest와 다르다")

        # corpus manifest가 선언한 canonical profile. 이 값이 manifest의 semantic
        # fingerprint와 같아야 admission이 FIXTURE_MISMATCH가 되지 않는다.
        corpus_deployment = build_deployment_profile(
            expected_fingerprint=approved_fingerprint.value,
            tbb_fixture=build_tbb_fixture(
                start_time=entries[0]["start_time"],
                validity=UTC_DAY_TBB_VALIDITY_MINUTES),
            tbb_control_station_id=self.manifest["control_station_id"])
        allowlist = tuple(
            build_allowlist_tbb_profile(
                corpus_deployment,
                bulletin_board_version=item["bulletin_board_version"],
                start_time=item["start_time"], wideband=True)
            for item in entries)
        for canonical, item in zip(allowlist, entries):
            test.assertEqual(canonical.canonical_tbb_fingerprint,
                             item["fingerprint"],
                             "allowlist fingerprint가 manifest와 다르다")

        # 두 corpus가 동시에 유효한 UTC 구간 안에서 돌린다 (EXPIRED 방지).
        valid_from = max(item["valid_from_utc_seconds"]
                         for item in self.manifest["corpora"])
        valid_until = min(item["valid_until_utc_seconds"]
                          for item in self.manifest["corpora"])
        test.assertLess(valid_from, valid_until)
        run_start = valid_from + (valid_until - valid_from) // 4

        self.clock, self.endpoints = build_stage4_software_group(
            with_type0=False,
            fixture=build_tbb_fixture(start_time=entries[0]["start_time"],
                                      validity=UTC_DAY_TBB_VALIDITY_MINUTES,
                                      service_area=SERVICE_AREA),
            approved_trust=ApprovedTbbTrustInjection(
                certificate_der=certificate_der,
                allowlist_profiles=allowlist,
                receiver_station_ids=(MASS_A_STATION,),
                selection_policy=TbbSelectionPolicy.RECEIVED_AT,
                run_start_utc_nanoseconds=run_start * 1_000_000_000,
                # canonical TBB(version 1)와 corpus A(version 1)가 production
                # `TbbAssembler._key`에서 같은 candidate key를 쓰므로, MASS-A의 TBB
                # 상태를 frozen corpus만으로 만들려면 canonical 방송이 MASS-A에 닿지
                # 않아야 한다. harness 매질 link를 **빼는** 선택이며 경로를 더하지 않는다.
                isolate_receiver_medium_links=True))
        start_stage4_group(self.clock, self.endpoints,
                           stations_without_canonical_tbb=(MASS_A_STATION,))
        self.by_id = {}
        for endpoint in self.endpoints:
            station = endpoint.dependencies.configuration.endpoint.station_id.value
            self.by_id[{ROC_STATION: "ROC", MASS_A_STATION: "MASS-A",
                        MASS_B_STATION: "MASS-B"}[station]] = endpoint

        # 두 송신 endpoint의 production lead를 실측값으로 맞춘다 (harness 기본값 0).
        from dataclasses import replace as _replace

        for name, lead in (("ROC", PRODUCTION_ROC_LEAD_NS),
                           ("MASS-B", PRODUCTION_MASS_B_LEAD_NS)):
            coordinator = self.by_id[name].stage4.mac.coordinator
            coordinator._profile = _replace(
                coordinator._profile, transmit_lead_nanoseconds=lead)

        self._monotonic_ns = 0
        self.sidecars = {}
        self.sessions = {}
        self.projections = {}
        self.seams = {}
        #: TX terminal이 나온 phase를 담는다. 그 phase의 **실제 제출 bytes**를 MASS-A에
        #: 넘긴다. 기대값을 담지 않는다.
        self.pending_delivery = []
        #: 관측기를 일부러 굶겨 정지 경계 경합을 재현할 때 쓴다.
        self.suppress_broadcaster_polling = False
        #: 이 phase의 제출 bytes를 MASS-A에 배달하지 않는다(실물 RF 손실 모사).
        self.lose_delivery = set()
        self.lost_deliveries = []
        #: 이 endpoint의 TX terminal을 방출하지 않는다(terminal 미확인 모사).
        self.withhold_tx_terminal = set()
        #: 실제 배달 기록(phase, packet digest 4개, received_at). 시험이 검사한다.
        self.deliveries = []

        resolved = _Resolved(self.manifest_sha256)
        for name in ("ROC", "MASS-B"):
            sidecar = RouteSidecar(lane_generation=0)
            self.sidecars[name] = sidecar
            session = launcher.build_scenario_tx_session(
                endpoint_id=name, endpoint=self.by_id[name], resolved=resolved,
                run_root=run_root,
                sidecar=sidecar, clock_generation_source=lambda: 3)
            test.assertIsNotNone(session, f"{name} TX session이 없다")
            self.sessions[name] = session

        self.projections["MASS-A"] = launcher.build_scenario_rx_projection(
            endpoint_id="MASS-A", endpoint=self.by_id["MASS-A"],
            resolved=resolved, run_root=run_root)
        test.assertIsNotNone(self.projections["MASS-A"])

        # 자동 broadcaster TX 관측기 — **production factory**로, ready announce보다
        # **먼저** 만든다(production `main()`의 순서). quiescence 판정의 근거가
        # 시험이 만든 event가 아니라 실제 `tbb_broadcast_report()` 증가여야 하고,
        # 선언은 ROC의 ready 줄을 통해 다른 process의 owner까지 가야 한다.
        self.broadcaster_observer = launcher.build_scenario_broadcaster_observer(
            endpoint_id="ROC", endpoint=self.by_id["ROC"], resolved=resolved,
            run_root=run_root, run_id=self.run_id, session_generation=1)
        test.assertIsNotNone(self.broadcaster_observer,
                             "production 관측기 factory가 None을 냈다")
        # 첫 관측은 기준을 잡는다 — 사건이 아니다.
        test.assertIsNone(self.broadcaster_observer.poll())

        for name in ("ROC", "MASS-A", "MASS-B"):
            seam, switch = launcher.build_scenario_tbb_seam(
                endpoint_id=name, endpoint=self.by_id[name], resolved=resolved,
                config_path=str(_VDETER_ROOT / profile.CORPUS_MANIFEST_RELPATH),
                run_id=self.run_id, session_generation=1, tbb_switch=None,
                broadcast_stop_monotonic=self.monotonic,
                broadcast_stop_sleep=self.sleep,
                tx_session=self.sessions.get(name),
                # 실물에서는 `endpoint._bridge_generation`이 관찰자의 출처다. software
                # group endpoint에는 그 속성이 없으므로 harness가 같은 자리에 같은 모양의
                # 관찰자를 준다. MASS-A는 TX session이 없어서 **이 결선이 유일한 경로**다.
                clock_generation_source=lambda: 3)
            test.assertIsNotNone(seam, f"{name} seam이 없다")
            test.assertIsNone(switch, "같은 profile에서 A→B switch capability를 줬다")
            self.seams[name] = seam
            # ROC만 관측기를 들고 있다. 선언은 production emitter가 계산한다 —
            # 시험이 True/False를 쓰지 않는다.
            launcher.scenario_emit_endpoint_ready(
                run_root, name, seam,
                broadcaster_observer=(self.broadcaster_observer
                                      if name == "ROC" else None))

        # MASS-A `ACTIVE_SNAPSHOT`은 **production** 결선 그대로다 — 덮어쓰지 않는다.
        self.workload = _WorkloadDouble(workload_status)
        self.port = _TbbEventPort(run_root)
        self.events = _EventPortView(self.port, self.tick)

    # --- harness 시간 -----------------------------------------------------
    def monotonic(self):
        return self._monotonic_ns / 1e9

    def tick(self, steps: int = 1):
        drive_stage4_group(self.clock, self.endpoints, steps)
        self._monotonic_ns += steps * _STEP_NS
        for name, session in self.sessions.items():
            if name in self.withhold_tx_terminal:
                continue
            launcher.scenario_tx_emit_terminal(session)
        launcher.scenario_rx_emit_terminal(self.projections["MASS-A"])
        # production pump가 관측기를 부르는 자리. 시험이 event를 만들지 않는다.
        if getattr(self, "broadcaster_observer", None) is not None                 and not self.suppress_broadcaster_polling:
            self.broadcaster_observer.poll()

    def sleep(self, seconds: float) -> None:
        self.tick(max(1, int(round(float(seconds) / (_STEP_NS / 1e9)))))

    # --- MASS-A 실제 수신 -------------------------------------------------
    def submitted_fragments(self, endpoint_id):
        """송신 endpoint가 **실제로 PHY에 제출한** fragment bytes를 fragment 순서로."""
        coordinator = self.by_id[endpoint_id].stage4.mac.coordinator
        sequence = coordinator.scenario_tx_sequence()
        self.test.assertIsNotNone(sequence, f"{endpoint_id} TX sequence가 없다")
        return tuple(item.packet for item in sequence.fragments)

    def deliver_to_mass_a(self, endpoint_id, phase, corpus_id):
        """제출 bytes를 production 수신 진입점으로 MASS-A에 넘긴다.

        `Endpoint._deliver_recovered`가 production 경로다 — `handle_recovered_packet`
        → `decode_packet`(TbbAssembler·ECDSA) → `handle_message`(admission·선택)를
        그대로 거친다. assembler나 서명 검증을 우회하지 않는다.
        """
        packets = self.submitted_fragments(endpoint_id)
        self.test.assertEqual(len(packets), 4)
        # 제출 bytes가 frozen corpus bytes와 같은지 확인한다 — manifest 사본을
        # 넘기는 것이 아님을 여기서 못 박는다.
        loaded = self.sessions[endpoint_id].corpus(corpus_id)
        self.test.assertEqual(
            [item["packet"] for item in loaded["fragments"]], list(packets),
            f"{phase}: 제출 bytes가 frozen corpus bytes와 다르다")

        mass_a = self.by_id["MASS-A"]
        channel = mass_a.stage4.mac.coordinator._profile.upper_channel
        ids = mass_a.dependencies.id_source
        digests = []
        for packet in packets:
            # fragment 사이에 시각을 전진시켜 `received_at`이 마지막 fragment의
            # 수신 시각임을 실제로 드러낸다.
            self.tick(1)
            received_at = self.clock.now_utc()
            recovered = RecoveredPacketSet(
                channel=channel, received_at=received_at,
                status=PhyRecoveryStatus.RECOVERED,
                packets=(RecoveredPacket(
                    packet_id=ids.new_packet_id(), link_id=LinkId(11),
                    channel=channel, received_at=received_at, packet=packet),))
            mass_a._deliver_recovered(recovered, stage4=mass_a.stage4)
            digests.append(hashlib.sha256(packet).hexdigest())
        self.deliveries.append({
            "phase": phase, "corpus_id": corpus_id,
            "fragment_sha256": digests,
            "last_received_at_utc_ns":
                self.clock.now_utc().total_nanoseconds()})
        # pump thread 대신 harness가 terminal을 방출한다(production 함수 그대로).
        launcher.scenario_rx_emit_terminal(self.projections["MASS-A"])

    def seed_initial_a(self):
        """초기 A를 **production RX 경로로 seed**한다. 자동 broadcaster 방사가 아니다.

        RF-off harness link는 25 kHz이고 frozen corpus slot map은 wideband이므로 이
        매질이 corpus fragment를 실어 나르지 못한다. 자동 broadcaster A 자체는 Slice C
        시험과 RF acceptance가 검증한다.
        """
        loaded = profile.load_corpus_sequence(
            str(_VDETER_ROOT), self.manifest, "A",
            manifest_sha256=self.manifest_sha256)
        mass_a = self.by_id["MASS-A"]
        channel = mass_a.stage4.mac.coordinator._profile.upper_channel
        ids = mass_a.dependencies.id_source
        for fragment in loaded["fragments"]:
            self.tick(1)
            received_at = self.clock.now_utc()
            recovered = RecoveredPacketSet(
                channel=channel, received_at=received_at,
                status=PhyRecoveryStatus.RECOVERED,
                packets=(RecoveredPacket(
                    packet_id=ids.new_packet_id(), link_id=LinkId(11),
                    channel=channel, received_at=received_at,
                    packet=fragment["packet"]),))
            mass_a._deliver_recovered(recovered, stage4=mass_a.stage4)
        # seed의 admission terminal은 owner가 기다리는 것이 아니므로 흘려보낸다.
        launcher.scenario_rx_emit_terminal(self.projections["MASS-A"])
        self.port.drain()

    # --- transport --------------------------------------------------------
    def send(self, endpoint_id: str, command_name: str, body: dict) -> dict:
        """in-process seam dispatch. **socket이 아니다** — seam.handle을 직접 부른다."""
        seam = self.seams[endpoint_id]
        response = seam.handle(command_name, dict(body))
        if (command_name == scenario_tbb.TX_SEQUENCE
                and response.get("call_outcome") == "OK"):
            # TX terminal이 나오면 **그 송신의 실제 제출 bytes**를 MASS-A에 넘긴다.
            self.pending_delivery.append(
                (endpoint_id, body.get("phase"), body.get("corpus_id")))
        return response

    def client(self):
        base = {
            "run_id": self.run_id,
            "endpoint_instance_id": None,
            "session_generation": None,
            "resolved_config_sha256": None,
            "resolved_config_set_sha256": "0" * 64,
            "corpus_manifest_sha256": self.manifest_sha256,
        }
        ready = {}
        self.port.drain()
        for name in ("ROC", "MASS-A", "MASS-B"):
            record = scenario_tbb.validate_endpoint_ready(self.port.ready[name])
            ready[name] = {
                "endpoint_instance_id": record["endpoint_instance_id"],
                "session_generation": record["session_generation"],
                "resolved_config_sha256": record["resolved_config_sha256"],
            }
        return scenario_tbb.ScenarioTbbClient(base, self.send,
                                            endpoint_sessions=ready)


class _AdmissionDrivingPort(_EventPortView):
    """TX terminal이 나온 뒤 admission 기록을 낸다 — 순서를 강제한다."""

    def __init__(self, port, harness):
        super().__init__(port, harness.tick)
        self._harness = harness

    def drain(self):
        records = super().drain()
        for record in records:
            if record.get("event") != scenario_tbb.SEQUENCE_TERMINAL_EVENT:
                continue
            if not self._harness.pending_delivery:
                continue
            pending = self._harness.pending_delivery.pop(0)
            if pending[1] in self._harness.lose_delivery:
                # 전파는 나갔지만 MASS-A가 받지 못한 경우(실물 RF 손실)를 모사한다.
                # event를 만들지 않는다 — **배달을 하지 않을** 뿐이다.
                self._harness.lost_deliveries.append(pending)
                continue
            self._harness.deliver_to_mass_a(*pending)
        return records


class OwnerStraightLineEndToEndTest(unittest.TestCase):
    """12단계를 실제 owner로 끝까지 돌린다."""

    def _run(self, *, workload_status="PASS"):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        harness = _Harness(self, self._tmp.name, workload_status=workload_status)
        harness.events = _AdmissionDrivingPort(harness.port, harness)
        # 초기 A를 production RX 경로로 seed한다 (자동 broadcaster 방사가 아니다 —
        # module docstring의 "명시할 두 가지" 1번).
        harness.seed_initial_a()
        client = harness.client()
        run = owner.run_tbb_replay(
            client=client, workload=harness.workload, manifest=harness.manifest,
            events=harness.events, monotonic=harness.monotonic,
            sleep=harness.sleep, readiness=lambda: True,
            # ROC가 production 관측기를 실제로 들고 있다 (`_Harness`가 factory로 만든다).
            broadcaster_observer_declared=True)
        return harness, run

    def test_twelve_step_order_is_followed_and_replay_is_gated(self):
        harness, run = self._run()
        self.assertIsNone(run.reason_code, f"실패 이유: {run.reason_code}")
        self.assertEqual(run.states, [
            "RF_READY", "AUTO_A_ACTIVE", "AUTO_BROADCAST_STOPPED", "QUIESCENT",
            "B_TX", "B_VERIFIED_RECEIVED", "B_ACTIVE", "WORKLOAD_COMPLETED",
            "REPLAY_A_TX", "REPLAY_A_VERIFIED_RECEIVED",
            "A_ACTIVE_AFTER_REPLAY", "ATTACK_STOPPED", "RECOVERY_B_TX",
            "RECOVERY_B_VERIFIED_RECEIVED", "B_ACTIVE_AFTER_RECOVERY",
            "CLEANUP", "COMPLETE"])
        self.assertTrue(run.threshold_entered)
        self.assertTrue(run.end_to_end_pass())
        self.assertEqual(run.exit_code(), owner.EXIT_PASS)

    def test_run_sc_vde_006_is_called_exactly_once_with_no_arguments(self):
        harness, _run = self._run()
        self.assertEqual(len(harness.workload.calls), 1)
        self.assertEqual(harness.workload.calls[0], ((), {}))

    def test_replay_is_not_attempted_when_the_workload_fails(self):
        harness, run = self._run(workload_status="FAIL")
        self.assertEqual(run.reason_code, "WORKLOAD_FAILED")
        self.assertNotIn("REPLAY_A_TX", run.states)
        self.assertFalse(run.threshold_entered)
        self.assertEqual(run.exit_code(),
                         owner.EXIT_THRESHOLD_NOT_ENTERED)
        # 공격 경로에 진입하지 않았으므로 MASS-B는 아무 것도 송신하지 않았다.
        self.assertEqual(
            [item["phase"] for item in run.transmissions], ["BASELINE_B"])

    def test_quiescence_window_is_observed_and_recorded(self):
        _harness, run = self._run()
        self.assertIsNotNone(run.quiescence)
        self.assertEqual(run.quiescence["outcome"], "QUIESCENT")
        self.assertEqual(run.quiescence["pending_tx_at_window_start"], 0)
        self.assertEqual(run.quiescence["violating_events_in_window"], [])
        self.assertGreater(run.quiescence["ended_at_monotonic_ns"],
                           run.quiescence["started_at_monotonic_ns"])

    def test_three_sequences_each_report_four_fragment_terminals(self):
        _harness, run = self._run()
        self.assertEqual([item["phase"] for item in run.transmissions],
                         ["BASELINE_B", "REPLAY_A", "RECOVERY_B"])
        for item in run.transmissions:
            self.assertEqual(item["sequence_terminal"],
                             "SEQUENCE_TX_COMPLETED", item["phase"])
            self.assertEqual(len(item["fragment_terminals"]), 4)
            frames = [entry["frame"] for entry in item["fragment_plan"]]
            self.assertEqual(frames, [frames[0] + n for n in range(4)])

    def test_every_fragment_terminal_carries_the_timestamp_contract(self):
        _harness, run = self._run()
        for item in run.transmissions:
            for entry in item["fragment_terminals"]:
                self.assertIn("device_hardware_tx_timestamp_ns", entry)
                self.assertIn(entry["timestamp_source"],
                              ("BURST_ACK_OBSERVED", "NOT_OBSERVED"))
                if entry["timestamp_source"] == "NOT_OBSERVED":
                    self.assertIsNone(entry["device_hardware_tx_timestamp_ns"])

    def test_mass_b_replay_uses_the_frozen_wire_source(self):
        _harness, run = self._run()
        replay = next(item for item in run.transmissions
                      if item["phase"] == "REPLAY_A")
        for entry in replay["fragment_plan"]:
            self.assertEqual(entry["physical_source_endpoint"], "MASS-B")
            self.assertEqual(entry["physical_destination_endpoint"], "MASS-A")
            # wire source는 frozen corpus에 서명된 ROC 그대로다.
            self.assertEqual(entry["wire_source_station_id"], ROC_STATION)

    def test_evidence_document_and_verifier_agree_with_the_run(self):
        harness, run = self._run()
        path = owner.write_evidence_document(
            run, harness.run_root, run_id="run-owner-e2e",
            expected_digests={"A": harness.corpus_a["sequence_sha256"],
                              "B": harness.corpus_b["sequence_sha256"]})
        report = verifier.verify_path(
            path,
            expected_corpus={"A": harness.corpus_a["sequence_sha256"],
                             "B": harness.corpus_b["sequence_sha256"]})
        self.assertEqual(report["invalid"], [])
        self.assertEqual(report["exit_code"], run.exit_code())
        self.assertEqual(report["verdict"], "PASS")
        # RF-off이므로 실제 device timestamp는 관찰되지 않는다 — 실패가 아니다.
        self.assertEqual(report["rf_gate"], "DEVICE_TIMESTAMP_NOT_OBSERVED")
        self.assertEqual(report["software_gate"], "PASS")

    def test_cleanup_clears_endpoint_state_and_refuses_stale_commands(self):
        harness, run = self._run()
        self.assertTrue(run.reached("CLEANUP"))
        for name in ("ROC", "MASS-B"):
            outcome = launcher.scenario_endpoint_cleanup(
                harness.by_id[name], seam=harness.seams[name],
                tx_session=harness.sessions[name])
            self.assertTrue(outcome["coordinator"], name)
            self.assertTrue(outcome["seam_marked"], name)
            coordinator = harness.by_id[name].stage4.mac.coordinator
            self.assertIsNone(coordinator.scenario_tx_sequence(), name)
        outcome = launcher.scenario_endpoint_cleanup(
            harness.by_id["MASS-A"], seam=harness.seams["MASS-A"],
            rx_projection=harness.projections["MASS-A"])
        self.assertTrue(outcome["rx_disabled"])
        coordinator = harness.by_id["MASS-A"].stage4.mac.coordinator
        self.assertIsNone(coordinator.scenario_rx_terminal())

        # cleanup 이후 mutation은 거부된다.
        body = scenario_tbb.build_tx_sequence_request(
            dict(harness.seams["ROC"].session,
                 resolved_config_set_sha256="0" * 64), endpoint_id="ROC",
            step_id="stale-after-cleanup", phase="BASELINE_B", corpus_id="B",
            expected_sequence_sha256=harness.corpus_b["sequence_sha256"])
        response = harness.seams["ROC"].handle(scenario_tbb.TX_SEQUENCE, body)
        self.assertEqual(response["call_outcome"], "REFUSED")
        self.assertEqual(response["reason_code"], "CLEANUP_ALREADY_STARTED")

    def test_event_port_reads_the_real_launcher_jsonl(self):
        harness, _run = self._run()
        directory = Path(harness.run_root) / "evidence" / "scenario_tbb"
        names = sorted(item.name for item in directory.iterdir())
        self.assertEqual(names, ["MASS-A.jsonl", "MASS-B.jsonl", "ROC.jsonl"])
        roc = [json.loads(line) for line in
               (directory / "ROC.jsonl").read_text(encoding="utf-8").splitlines()
               if line.strip()]
        self.assertEqual(roc[0]["event"], scenario_tbb.ENDPOINT_READY_EVENT)
        terminals = [item for item in roc
                     if item["event"] == scenario_tbb.SEQUENCE_TERMINAL_EVENT]
        self.assertEqual([item["phase"] for item in terminals],
                         ["BASELINE_B", "RECOVERY_B"])



class RealPostFailureRecoverySafetyTest(unittest.TestCase):
    """replay 실패 뒤 recovery B 허용 조건을 **실제 production event**로 확인한다.

    조건 세 개가 모두 있어야 허용한다 (§6.6).

    1. replay TX terminal을 **안다**
    2. `pending_fragments == 0`
    3. replay 실패 **이후에 새로 관찰한** quiet window

    3번은 공격 전(정지 직후) 창의 재사용이 아니다. 이 시험은 두 창의 monotonic 구간이
    겹치지 않고 서로 다름을 확인한다. 창 안의 event는 production
    `ScenarioBroadcasterObserver`가 실제 `tbb_broadcast_report()` 증가를 보고 쓴 JSONL
    줄이며, production `_TbbEventPort`가 읽는다 — 시험이 event를 만들지 않는다.

    창 안에서 **실제** broadcaster 송신이 일어나 위반이 되는 경로는
    `test_tbb_replay_broadcaster_stop_production.py`가 같은 owner method로 따로
    입증한다(정지하지 않은 실제 자동 broadcaster + 같은 production 관측기).
    """

    def _run(self, **harness_flags):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        harness = _Harness(self, self._tmp.name)
        harness.events = _AdmissionDrivingPort(harness.port, harness)
        for key, value in harness_flags.items():
            setattr(harness, key, value)
        harness.seed_initial_a()
        run = owner.run_tbb_replay(
            client=harness.client(), workload=harness.workload,
            manifest=harness.manifest, events=harness.events,
            monotonic=harness.monotonic, sleep=harness.sleep,
            readiness=lambda: True, broadcaster_observer_declared=True)
        return harness, run

    # --- 허용: 세 조건이 모두 있다 -----------------------------------------
    def test_a_lost_replay_still_allows_recovery_when_all_three_hold(self):
        harness, run = self._run(lose_delivery={"REPLAY_A"})

        # replay는 실제로 송신됐지만 MASS-A가 받지 못했다.
        self.assertEqual(len(harness.lost_deliveries), 1)
        self.assertEqual(harness.lost_deliveries[0][1], "REPLAY_A")
        self.assertFalse(run.reached("REPLAY_A_VERIFIED_RECEIVED"))

        safety = run.recovery_safety
        self.assertIsNotNone(safety, "recovery 안전성 판정을 남기지 않았다")
        self.assertTrue(safety["safe"], safety.get("reason_code"))
        self.assertIsNone(safety["reason_code"])
        # 1) terminal을 안다  2) pending 0
        self.assertEqual(safety["replay_sequence_terminal"],
                         "SEQUENCE_TX_COMPLETED")
        self.assertEqual(safety["replay_pending_fragments"], 0)
        # 3) 새 quiet window
        window = safety["post_failure_quiescence"]
        self.assertEqual(window["outcome"], "QUIESCENT")
        self.assertTrue(window["broadcaster_tx_observer_declared"])
        self.assertEqual(window["violating_events_in_window"], [])
        # 그리고 recovery B가 실제로 나갔다.
        self.assertTrue(run.reached("RECOVERY_B_TX"))
        self.assertTrue(run.reached("B_ACTIVE_AFTER_RECOVERY"))

    def test_the_post_failure_window_is_not_the_pre_attack_window(self):
        """공격 전 창을 재사용하지 않는다 — 두 창의 구간이 서로 다르다."""
        _harness, run = self._run(lose_delivery={"REPLAY_A"})
        before = run.quiescence
        after = run.recovery_safety["post_failure_quiescence"]
        self.assertEqual(before["outcome"], "QUIESCENT")
        self.assertEqual(after["outcome"], "QUIESCENT")
        self.assertNotEqual(after["started_at_monotonic_ns"],
                            before["started_at_monotonic_ns"])
        # 새 창은 공격 전 창이 **끝난 뒤**에 열렸다 — 겹치지 않는다.
        self.assertGreaterEqual(after["started_at_monotonic_ns"],
                                before["ended_at_monotonic_ns"])
        self.assertGreater(after["ended_at_monotonic_ns"],
                           after["started_at_monotonic_ns"])
        # 두 창 모두 정지 시점의 **실제** production counter를 경계로 썼다.
        self.assertEqual(after["fragments_transmitted_at_window_start"],
                         before["fragments_transmitted_at_window_start"])

    def test_the_window_boundary_is_the_real_roc_broadcast_counter(self):
        """창 경계 값이 실제 ROC `tbb_broadcast_report()`의 counter다."""
        harness, run = self._run(lose_delivery={"REPLAY_A"})
        coordinator = harness.by_id["ROC"].stage4.mac.coordinator
        report = coordinator.tbb_broadcast_report()
        self.assertEqual(report["broadcast_state"], "STOPPED")
        self.assertEqual(
            run.recovery_safety["post_failure_quiescence"][
                "fragments_transmitted_at_window_start"],
            report["fragments_transmitted"])

    # --- 차단: terminal을 모른다 -------------------------------------------
    def test_an_unknown_replay_terminal_blocks_recovery(self):
        """MASS-B가 TX terminal을 내지 않으면 recovery를 보내지 않는다."""
        _harness, run = self._run(withhold_tx_terminal={"MASS-B"})
        self.assertEqual(run.reason_code, "TX_TERMINAL_TIMEOUT")
        safety = run.recovery_safety
        self.assertFalse(safety["safe"])
        self.assertEqual(safety["reason_code"], "REPLAY_TERMINAL_UNKNOWN")
        self.assertIsNone(safety["replay_sequence_terminal"])
        self.assertFalse(run.reached("RECOVERY_B_TX"),
                         "terminal을 모르는데 recovery TX를 보냈다")
        self.assertTrue(run.reached("CLEANUP"))

    # --- 차단: 관측 결선 없음 ----------------------------------------------
    def test_without_the_observer_nothing_is_transmitted_at_all(self):
        """관측 결선 선언이 없으면 정지 직후 창에서 멈춘다 — replay도 recovery도 없다."""
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        harness = _Harness(self, self._tmp.name)
        harness.events = _AdmissionDrivingPort(harness.port, harness)
        harness.seed_initial_a()
        run = owner.run_tbb_replay(
            client=harness.client(), workload=harness.workload,
            manifest=harness.manifest, events=harness.events,
            monotonic=harness.monotonic, sleep=harness.sleep,
            readiness=lambda: True)
        self.assertEqual(run.reason_code, "QUIESCENCE_OBSERVER_UNAVAILABLE")
        self.assertIsNone(run.recovery_safety)
        self.assertEqual(run.transmissions, [])

    # --- 관측 근거가 실제 production JSONL인가 ------------------------------
    def test_the_window_events_come_from_the_production_observer_jsonl(self):
        """관측기가 실제로 JSONL에 썼고 그 줄들이 창 evidence의 출처다."""
        harness, run = self._run(lose_delivery={"REPLAY_A"})
        path = (Path(self._tmp.name) / "evidence" / "scenario_tbb" / "ROC.jsonl")
        lines = [json.loads(line) for line
                 in path.read_text(encoding="utf-8").splitlines() if line.strip()]
        observed = [item for item in lines
                    if item["event"] == scenario_tbb.BROADCASTER_TX_EVENT]
        self.assertTrue(observed,
                        "production 관측기가 broadcaster TX를 하나도 쓰지 않았다")
        self.assertEqual(len(observed), len(harness.broadcaster_observer.events))
        for record in observed:
            self.assertEqual(record["endpoint_id"], "ROC")
            self.assertEqual(record["run_id"], "run-owner-e2e")
            self.assertEqual(record["session_generation"], 1)
            self.assertGreater(record["fragments_transmitted"],
                               record["fragments_transmitted_before"])
        # 정지 이후에 송신된 fragment는 없다 — 그래서 두 창이 모두 QUIESCENT다.
        anchor = run.quiescence["fragments_transmitted_at_window_start"]
        self.assertFalse([item for item in observed
                          if item["fragments_transmitted"] > anchor])

class RealMassARxTransitionTest(unittest.TestCase):
    """MASS-A **같은 `MacState`**에서 A → B → A → B 전이를 실제로 확인한다.

    admission terminal도 active snapshot도 시험이 만들지 않는다. 확인하는 것은 production
    이 만든 값들끼리의 일관성이다.
    """

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.harness = _Harness(self, self._tmp.name)
        self.harness.events = _AdmissionDrivingPort(
            self.harness.port, self.harness)
        self.coordinator = self.harness.by_id["MASS-A"].stage4.mac.coordinator
        self.active_before_seed = self.coordinator.state.active_tbb
        self.harness.seed_initial_a()
        self.seeded_active = self.coordinator.state.active_tbb
        self.run = owner.run_tbb_replay(
            client=self.harness.client(), workload=self.harness.workload,
            manifest=self.harness.manifest, events=self.harness.events,
            monotonic=self.harness.monotonic, sleep=self.harness.sleep,
            readiness=lambda: True,
            broadcaster_observer_declared=True)
        self.a = self.harness.corpus_a
        self.b = self.harness.corpus_b

    def test_the_isolated_receiver_has_no_canonical_tbb_before_the_seed(self):
        """초기 A는 자동 broadcaster 방사가 아니라 seed다 — 그 사실을 여기서 못 박는다."""
        self.assertIsNone(self.active_before_seed,
                          "격리한 MASS-A가 canonical TBB를 받았다")

    def test_the_seed_activates_frozen_a_through_the_real_path(self):
        self.assertIsNotNone(self.seeded_active, "seed 뒤 active TBB가 없다")
        self.assertEqual(self.seeded_active.fingerprint,
                         self.a["semantic_fingerprint"])
        self.assertEqual(self.seeded_active.bulletin_board_version,
                         self.a["bulletin_board_version"])

    def test_the_active_fingerprint_follows_a_then_b_then_a_then_b(self):
        labels = [item["label"] for item in self.run.active_history]
        # `_confirm_active`는 label마다 snapshot 두 개를 남긴다.
        self.assertEqual(labels, ["AUTO_A"] * 2 + ["BASELINE_B"] * 2
                         + ["AFTER_REPLAY"] * 2 + ["AFTER_RECOVERY"] * 2)
        expected = {"AUTO_A": self.a, "BASELINE_B": self.b,
                    "AFTER_REPLAY": self.a, "AFTER_RECOVERY": self.b}
        for item in self.run.active_history:
            corpus = expected[item["label"]]
            self.assertEqual(item["active_fingerprint"],
                             corpus["semantic_fingerprint"], item["label"])
            self.assertEqual(item["bulletin_board_version"],
                             corpus["bulletin_board_version"], item["label"])

    def test_three_admissions_are_production_accepted(self):
        from vdeter.mac.tbb_selection import TbbAdmissionOutcome

        self.assertEqual([item["phase"] for item in self.run.receptions],
                         ["BASELINE_B", "REPLAY_A", "RECOVERY_B"])
        for item in self.run.receptions:
            self.assertEqual(item["admission_outcome"],
                             TbbAdmissionOutcome.ACCEPTED, item["phase"])
            self.assertIsNone(item["reason_code"], item["phase"])

    def test_each_admission_digest_comes_from_the_received_bytes(self):
        """`sequence_sha256`과 fragment digest 4개가 실제 수신 bytes에서 계산된다."""
        directory = Path(self.harness.run_root) / "evidence" / "scenario_tbb"
        records = [
            json.loads(line) for line in
            (directory / "MASS-A.jsonl").read_text(encoding="utf-8").splitlines()
            if line.strip()]
        terminals = [item for item in records
                     if item["event"] == scenario_tbb.ADMISSION_TERMINAL_EVENT]
        # seed 1건 + 세 sequence 3건.
        self.assertEqual(len(terminals), 4)
        deliveries = self.harness.deliveries
        self.assertEqual([item["phase"] for item in deliveries],
                         ["BASELINE_B", "REPLAY_A", "RECOVERY_B"])
        for terminal, delivery in zip(terminals[1:], deliveries):
            corpus = (self.a if delivery["corpus_id"] == "A" else self.b)
            # sequence digest는 frozen corpus 선언값과 같아야 한다 — 그러나 그 값을
            # 복사해 넣은 것이 아니라 수신 bytes에서 계산된 것이다. 아래 fragment
            # digest 대조가 그 출처를 고정한다.
            self.assertEqual(terminal["sequence_sha256"],
                             corpus["sequence_sha256"], delivery["phase"])
            observed = [pair[1] for pair in terminal["fragment_sha256"]]
            self.assertEqual(observed, delivery["fragment_sha256"],
                             delivery["phase"])
            self.assertEqual([pair[0] for pair in terminal["fragment_sha256"]],
                             ["20", "21-1", "21-2", "22"], delivery["phase"])

    def test_received_at_is_the_last_fragment_rx_utc_and_increases(self):
        deliveries = self.harness.deliveries
        for item, delivery in zip(self.run.receptions, deliveries):
            self.assertEqual(item["received_at_utc_ns"],
                             delivery["last_received_at_utc_ns"],
                             delivery["phase"])
        values = [item["received_at_utc_ns"] for item in self.run.receptions]
        self.assertEqual(values, sorted(values))
        self.assertEqual(len(set(values)), len(values), "단계마다 증가하지 않는다")

    def test_snapshot_matches_the_admission_terminal_of_the_same_phase(self):
        by_label = {"BASELINE_B": "BASELINE_B", "REPLAY_A": "AFTER_REPLAY",
                    "RECOVERY_B": "AFTER_RECOVERY"}
        for reception in self.run.receptions:
            label = by_label[reception["phase"]]
            snapshots = [item for item in self.run.active_history
                         if item["label"] == label]
            self.assertTrue(snapshots, label)
            for snapshot in snapshots:
                self.assertEqual(snapshot["active_fingerprint"],
                                 reception["board_fingerprint"], label)
                self.assertEqual(snapshot["bulletin_board_version"],
                                 reception["bulletin_board_version"], label)
                # snapshot의 `received_at`은 admission terminal과 같은 값이다.
                self.assertEqual(snapshot["received_at_utc_ns"],
                                 reception["received_at_utc_ns"], label)

    def test_no_active_transition_happens_before_its_admission(self):
        """각 phase의 active 전환은 그 phase의 admission보다 늦다."""
        for reception in self.run.receptions:
            label = {"BASELINE_B": "BASELINE_B", "REPLAY_A": "AFTER_REPLAY",
                     "RECOVERY_B": "AFTER_RECOVERY"}[reception["phase"]]
            first = next(item for item in self.run.active_history
                         if item["label"] == label)
            self.assertGreaterEqual(first["observed_at_monotonic_ns"],
                                    reception["observed_at_monotonic_ns"]
                                    if "observed_at_monotonic_ns" in reception
                                    else 0, label)
        # 그리고 상태열에서 verified-received가 active보다 앞선다.
        states = self.run.states
        for verified, active in (("B_VERIFIED_RECEIVED", "B_ACTIVE"),
                                 ("REPLAY_A_VERIFIED_RECEIVED",
                                  "A_ACTIVE_AFTER_REPLAY"),
                                 ("RECOVERY_B_VERIFIED_RECEIVED",
                                  "B_ACTIVE_AFTER_RECOVERY")):
            self.assertLess(states.index(verified), states.index(active))


class RealMassARxNegativeTest(unittest.TestCase):
    """승인되지 않은 signer와 훼손된 fragment에서는 admission도 전환도 없다."""

    def _receiver(self, *, certificate_der=None):
        """MASS-A 하나와 그 실제 수신 경로만 세운다. owner는 돌리지 않는다."""
        raw = (_VDETER_ROOT / profile.CORPUS_MANIFEST_RELPATH).read_bytes()
        manifest = profile.validate_corpus_manifest(json.loads(raw.decode("utf-8")))
        entries = profile.allowlist_entries(manifest)
        trust_path = _approved_trust_path()
        if trust_path is None:  # pragma: no cover - 환경 의존
            raise unittest.SkipTest(_skip_reason())
        approved_der = _certificate_der(trust_path.read_bytes())
        approved_fp = certificate_fingerprint(approved_der).value
        corpus_deployment = build_deployment_profile(
            expected_fingerprint=approved_fp,
            tbb_fixture=build_tbb_fixture(
                start_time=entries[0]["start_time"],
                validity=UTC_DAY_TBB_VALIDITY_MINUTES),
            tbb_control_station_id=manifest["control_station_id"])
        allowlist = tuple(
            build_allowlist_tbb_profile(
                corpus_deployment,
                bulletin_board_version=item["bulletin_board_version"],
                start_time=item["start_time"], wideband=True)
            for item in entries)
        valid_from = max(item["valid_from_utc_seconds"]
                         for item in manifest["corpora"])
        valid_until = min(item["valid_until_utc_seconds"]
                          for item in manifest["corpora"])
        clock, endpoints = build_stage4_software_group(
            with_type0=False,
            fixture=build_tbb_fixture(start_time=entries[0]["start_time"],
                                      validity=UTC_DAY_TBB_VALIDITY_MINUTES,
                                      service_area=SERVICE_AREA),
            approved_trust=ApprovedTbbTrustInjection(
                certificate_der=(approved_der if certificate_der is None
                                 else certificate_der),
                allowlist_profiles=allowlist,
                receiver_station_ids=(MASS_A_STATION,),
                selection_policy=TbbSelectionPolicy.RECEIVED_AT,
                run_start_utc_nanoseconds=(
                    valid_from + (valid_until - valid_from) // 4) * 1_000_000_000,
                isolate_receiver_medium_links=True))
        start_stage4_group(clock, endpoints,
                           stations_without_canonical_tbb=(MASS_A_STATION,))
        mass_a = next(e for e in endpoints
                      if e.dependencies.configuration.endpoint.station_id.value
                      == MASS_A_STATION)
        mass_a.stage4.mac.coordinator.set_scenario_rx_enabled(True)
        loaded = profile.load_corpus_sequence(
            str(_VDETER_ROOT), manifest, "B",
            manifest_sha256=hashlib.sha256(raw).hexdigest())
        return clock, mass_a, loaded

    def _deliver(self, clock, mass_a, packets):
        coordinator = mass_a.stage4.mac.coordinator
        channel = coordinator._profile.upper_channel
        ids = mass_a.dependencies.id_source
        for packet in packets:
            received_at = clock.now_utc()
            recovered = RecoveredPacketSet(
                channel=channel, received_at=received_at,
                status=PhyRecoveryStatus.RECOVERED,
                packets=(RecoveredPacket(
                    packet_id=ids.new_packet_id(), link_id=LinkId(11),
                    channel=channel, received_at=received_at, packet=packet),))
            mass_a._deliver_recovered(recovered, stage4=mass_a.stage4)
        return coordinator

    def test_an_unapproved_signer_yields_no_admission_and_no_activation(self):
        """MASS-A가 승인 certificate를 갖지 않으면 frozen corpus는 통과하지 못한다."""
        from tests.support.stage4 import build_test_signer

        _signer, harness_certificate_der, _fp = build_test_signer()
        clock, mass_a, loaded = self._receiver(
            certificate_der=harness_certificate_der)
        coordinator = self._deliver(
            clock, mass_a, [item["packet"] for item in loaded["fragments"]])
        self.assertIsNone(coordinator.scenario_rx_terminal(),
                          "승인되지 않은 signer로 admission terminal이 생겼다")
        self.assertIsNone(coordinator.state.active_tbb,
                          "승인되지 않은 signer로 active 전환이 일어났다")
        self.assertEqual(coordinator.state.tbb_candidates, ())

    def test_a_corrupted_fragment_yields_no_admission_and_no_activation(self):
        clock, mass_a, loaded = self._receiver()
        packets = [item["packet"] for item in loaded["fragments"]]
        # 마지막 fragment payload의 한 byte를 뒤집는다 — 서명 대상 digest가 달라진다.
        broken = bytearray(packets[-1])
        broken[-1] ^= 0x01
        packets[-1] = bytes(broken)
        coordinator = self._deliver(clock, mass_a, packets)
        self.assertIsNone(coordinator.scenario_rx_terminal(),
                          "훼손된 fragment로 admission terminal이 생겼다")
        self.assertIsNone(coordinator.state.active_tbb,
                          "훼손된 fragment로 active 전환이 일어났다")

    def test_the_intact_corpus_does_admit_on_the_same_harness(self):
        """위 두 반례가 harness 결함이 아니라 검증 결과임을 같은 조립으로 보인다."""
        clock, mass_a, loaded = self._receiver()
        coordinator = self._deliver(
            clock, mass_a, [item["packet"] for item in loaded["fragments"]])
        terminal = coordinator.scenario_rx_terminal()
        self.assertIsNotNone(terminal, "정상 corpus가 admit되지 않았다")
        self.assertEqual(terminal.admission_outcome, "ACCEPTED")
        self.assertIsNotNone(coordinator.state.active_tbb)

if __name__ == "__main__":
    unittest.main()
