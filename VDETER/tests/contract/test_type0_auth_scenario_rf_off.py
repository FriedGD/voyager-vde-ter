"""`SC-VDE-TYPE0-AUTH` RF 전 통합시험 (명세 9.2) — production seam·client·owner·evidence·verifier.

**소프트웨어 검증**이다. 실제 Stage 4 software group(세 endpoint)에 production launcher의
`type0-auth` seam/session을 결선하고, owner(`apps/type0_auth_scenario_controller.py`)가 in-process
transport로 같은 command 경계를 통해 흐름을 닫는다. RF를 대체하는 것은 software radio 매질과
가상 시계뿐이다. 인증 Packet은 corpus 재생이 아니라 production Link-owned builder가 실행 중
만든다. 결과 run tree는 offline verifier로 다시 검증한다.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import sys
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from apps import type0_auth_scenario_controller as owner
from tests.support.stage4 import (
    build_stage4_software_group,
    build_test_signer,
    drive_stage4_group,
    start_stage4_group,
)
from tests.support.tbb_runtime_corpus import stage_archived_corpus
from vdeter.b210_system.control_plane.scenario_type0 import (
    TYPE0_AUTH_BINDING,
    ScenarioType0Client,
)
from vdeter.b210_system.deployment import MASS_A_STATION_ID, MASS_B_STATION_ID, ROC_STATION_ID
from vdeter.b210_system.scenarios import type0_auth_profile as profile
from vdeter.common.contracts.mac_execution import TimerPurpose

_VDETER_ROOT = Path(__file__).resolve().parents[2]
_LAUNCHER_PATH = _VDETER_ROOT / "apps" / "endpoint_launcher.py"
_VERIFIER_PATH = _VDETER_ROOT / "tools" / "type0_auth_verify.py"

PRODUCTION_ROC_LEAD_NS = 300_000_000
STEP_NS = 160_000_000
GENERATION = 7


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


launcher = _load("endpoint_launcher_for_type0_auth_tests", _LAUNCHER_PATH)
verifier = _load("type0_auth_verify_for_tests", _VERIFIER_PATH)


class _Resolved:
    def __init__(self, manifest_sha256, *, profile_id=profile.PROFILE_ID):
        self.type0_auth_profile_id = profile_id
        self.type0_auth_scenario_id = profile.SCENARIO_ID
        self.type0_auth_tbb_manifest_sha256 = manifest_sha256
        self.type0_auth_roc_station_id = profile.ROC_STATION_ID
        self.type0_auth_vector = profile.type0_vector_tuple()
        self.type0_profile_id = ""
        self.scenario_profile_id = ""


def _station(endpoints, station_id):
    return next(endpoint for endpoint in endpoints
                if endpoint.dependencies.configuration.endpoint.station_id.value == station_id.value)


class _Harness:
    """세 software endpoint + production seam/session + in-process client."""

    RUN_ID = "type0-auth-rf-off-001"

    def __init__(self, test, *, profile_on=True):
        self.test = test
        self.run_root = tempfile.mkdtemp(prefix="type0-auth-")
        test.addCleanup(self._cleanup_tmp)
        self.manifest_sha256, _manifest = stage_archived_corpus(self.run_root)
        self.clock, self.endpoints = build_stage4_software_group(with_type0=False)
        self.by_id = {
            "ROC": _station(self.endpoints, ROC_STATION_ID),
            "MASS-A": _station(self.endpoints, MASS_A_STATION_ID),
            "MASS-B": _station(self.endpoints, MASS_B_STATION_ID),
        }
        # RX-window provenance는 window 수락 시 clock generation 관찰자를 고정하므로 start 전에
        # 결선한다 (production launcher는 session 조립 시 결선한다; 아래 seam build가 같은 값을
        # 다시 결선한다).
        for endpoint in self.by_id.values():
            endpoint.stage4.mac.coordinator.set_scenario_clock_generation_source(
                lambda: GENERATION)
        start_stage4_group(self.clock, self.endpoints)
        roc_coordinator = self.by_id["ROC"].stage4.mac.coordinator
        roc_coordinator._profile = replace(roc_coordinator._profile,
                                           transmit_lead_nanoseconds=PRODUCTION_ROC_LEAD_NS)
        self.resolved = _Resolved(self.manifest_sha256,
                                  profile_id=profile.PROFILE_ID if profile_on else "")
        self.seams = {}
        self.sessions = {}
        for endpoint_id, endpoint in self.by_id.items():
            config_path = os.path.join(self.run_root, f"{endpoint_id}.toml")
            with open(config_path, "w", encoding="utf-8") as handle:
                handle.write(f"# resolved config stand-in for {endpoint_id}\n")
            seam, session = launcher.build_scenario_type0_auth_seam(
                endpoint_id=endpoint_id, endpoint=endpoint, resolved=self.resolved,
                config_path=config_path, run_id=self.RUN_ID, session_generation=GENERATION,
                run_root=self.run_root, clock_generation_source=lambda: GENERATION)
            self.seams[endpoint_id] = seam
            self.sessions[endpoint_id] = session
            if seam is not None:
                launcher.scenario_type0_emit_endpoint_ready(self.run_root, endpoint_id, seam)
        # ROC의 scheduler context 관찰자만 따로 둔다 — 시험이 drift를 주입해도 수신 측 mapping은
        # 그대로다 (production도 endpoint별 bridge generation이다).
        self.roc_generation = GENERATION
        roc_coordinator.set_scenario_clock_generation_source(lambda: self.roc_generation)
        #: 각 step 뒤에 부르는 시험 hook (drift 주입·상태 관찰).
        self.on_step = None
        self.port = owner.Type0AuthEventPort(self.run_root)

    def _cleanup_tmp(self):
        import shutil

        shutil.rmtree(self.run_root, ignore_errors=True)

    # --- 가상 시계·pump ----------------------------------------------------------
    def monotonic(self) -> float:
        return self.clock.now_monotonic().total_nanoseconds() / 1e9

    def monotonic_ns(self) -> int:
        return self.clock.now_monotonic().total_nanoseconds()

    def step(self, _seconds=None):
        drive_stage4_group(self.clock, self.endpoints, 1, STEP_NS)
        for session in self.sessions.values():
            if session is None:
                continue
            launcher.scenario_type0_auth_tx_emit_terminal(session)
            launcher.scenario_type0_auth_rx_emit_terminal(session)
        if self.on_step is not None:
            self.on_step()

    def drive(self, steps):
        for _ in range(steps):
            self.step()

    # --- controller 결선 ---------------------------------------------------------
    def ready(self):
        return owner.await_endpoints_ready(self.port, run_id=self.RUN_ID,
                                           monotonic=self.monotonic, sleep=self.step)

    def client(self, ready):
        session = {
            "scenario_id": profile.SCENARIO_ID,
            "scenario_family_id": profile.SCENARIO_ID,
            "run_id": self.RUN_ID,
            "controller_instance_id": "controller-rf-off",
            "resolved_config_set_sha256": profile.resolved_config_set_sha256(
                resolved_config_sha256={name.lower(): record["resolved_config_sha256"]
                                        for name, record in ready.items()},
                manifest_sha256=self.manifest_sha256),
            "tbb_manifest_sha256": self.manifest_sha256,
        }
        endpoint_sessions = {
            name: {"endpoint_instance_id": record["endpoint_instance_id"],
                   "session_generation": record["session_generation"],
                   "resolved_config_sha256": record["resolved_config_sha256"]}
            for name, record in ready.items()
        }

        def send(endpoint_id, command_name, body):
            return self.seams[endpoint_id].handle(command_name, body)

        return ScenarioType0Client(session, send, endpoint_sessions=endpoint_sessions,
                                   monotonic_ns=self.monotonic_ns, binding=TYPE0_AUTH_BINDING)

    def execute(self, client, ready, *, run_root=None, query_namespace=None):
        return owner.execute_attempt(
            client=client, event_port=self.port, run_root=run_root or self.run_root,
            run_id=self.RUN_ID, vector=profile.type0_vector_tuple(),
            monotonic=self.monotonic, sleep=self.step, endpoint_ready=ready,
            query_namespace=query_namespace)

    def state(self, endpoint_id):
        return self.by_id[endpoint_id].stage4.mac.coordinator.state


class HappyPathTest(unittest.TestCase):
    def setUp(self):
        self.harness = _Harness(self)

    def test_end_to_end_pass_and_offline_verifier(self):
        harness = self.harness
        ready = harness.ready()
        self.assertEqual({"ROC", "MASS-A", "MASS-B"}, set(ready))
        client = harness.client(ready)
        outcome = harness.execute(client, ready)
        run, verdict = outcome["run"], outcome["verdict"]
        self.assertIsNone(run.reason_code, run.reason_detail)
        self.assertEqual(0, verdict["exit_code"], verdict)
        self.assertEqual(["ENDPOINTS_READY", "PRECHECK_PASSED", "AUTH_TX_ACCEPTED",
                          "AUTH_TX_TERMINAL", "AUTH_RX_APPLIED", "POLICY_VERIFIED",
                          "CLASSIFIED", "CLEANUP", "COMPLETE"], run.states)
        self.assertEqual(1, run.trigger_count)
        tx = run.tx_terminal
        self.assertEqual(2, tx["packet_count"])
        self.assertFalse(tx["legacy_type0_transmitted"])
        # trigger 수락 → 전체 sequence terminal 10초, terminal → MASS-A 적용 30초 (가상 시계).
        self.assertLessEqual(run.tx_terminal_observed_monotonic_ns - run.trigger_accepted_monotonic_ns,
                             10_000_000_000)
        rx_observed = run.rx_terminal["observed_at_monotonic_ns"]
        self.assertLessEqual(rx_observed - run.tx_terminal_observed_monotonic_ns, 30_000_000_000)
        # MASS-A 권위: 적용 전 0건, 적용 후 generation +1, lease/LEASE_EXPIRY 1쌍, 잔류 0.
        before, after = run.policy_snapshot_before, run.policy_snapshot_after
        self.assertFalse(before["type0_lease_present"])
        self.assertEqual(0, before["lease_expiry_timer_count"])
        self.assertEqual(before["type0_policy_generation"] + 1, after["type0_policy_generation"])
        self.assertTrue(after["type0_lease_present"])
        self.assertEqual((222222222, 0, 235, 4, 0), (
            after["lease_source_station_id"], after["lease_media_access_priority_level"],
            after["lease_selection_interval"], after["lease_short_data_limit"],
            after["lease_system_status"]))
        self.assertEqual(1, after["lease_expiry_timer_count"])
        self.assertTrue(after["lease_timer_bound"])
        self.assertEqual(set(owner.ENDPOINTS), set(run.residual))
        for endpoint_id, residual in run.residual.items():
            self.assertEqual({name: 0 for name in residual}, residual, endpoint_id)
        # scenario-local cleanup은 실측이다: 세 endpoint가 응답하고 cleanup 뒤 잔류 0, lease 불변.
        cleanup = run.cleanup_terminal
        self.assertEqual("PASS", cleanup["status"], cleanup)
        self.assertEqual(set(owner.ENDPOINTS), set(cleanup["endpoints"]))
        self.assertTrue(cleanup["endpoints"]["MASS-A"]["receiver_released"])
        self.assertTrue(cleanup["endpoints"]["MASS-A"]["type0_lease_present"])
        self.assertEqual(1, cleanup["endpoints"]["MASS-A"]["lease_expiry_timer_count"])
        self.assertFalse(cleanup["endpoints"]["ROC"]["tx_cancelled"])
        self.assertEqual(owner.TX_COMPLETED,
                         cleanup["endpoints"]["ROC"]["type0_auth_tx_flow_outcome"])
        self.assertEqual(set(owner.ENDPOINTS), set(run.residual_after_cleanup))
        for endpoint_id, residual in run.residual_after_cleanup.items():
            self.assertEqual({name: 0 for name in residual}, residual, endpoint_id)
        self.assertIsNone(harness.state("MASS-A").type0_auth_rx)
        self.assertIsNone(harness.by_id["MASS-A"]._link.type0_auth_assembler.capability)
        # 10초·30초 예산은 endpoint가 기록한 monotonic 시각으로 판정됐다.
        self.assertLessEqual(run.wait_terminal["tx_elapsed_ns"], run.wait_terminal["tx_budget_ns"])
        self.assertLessEqual(run.wait_terminal["rx_elapsed_ns"], run.wait_terminal["rx_budget_ns"])
        self.assertTrue(verdict["conditions"]["tx_within_budget"])
        self.assertTrue(verdict["conditions"]["rx_within_budget"])
        # exact artifact: TX 2건·RX 2건 각 54B, digest 일치.
        rf = Path(harness.run_root) / "rf"
        tx_files = sorted(rf.glob("type0-auth-tx-*.bin"))
        rx_files = sorted(rf.glob("type0-auth-rx-*.bin"))
        self.assertEqual(2, len(tx_files))
        self.assertGreaterEqual(len(rx_files), 2)
        for path in tx_files + rx_files:
            self.assertEqual(54, len(path.read_bytes()))
        self.assertEqual([hashlib.sha256(path.read_bytes()).hexdigest() for path in tx_files],
                         run.rx_terminal["rx_packet_sha256"])
        # 결과 파일.
        detail = json.loads((Path(harness.run_root) / owner.RUN_DETAIL_NAME).read_text("utf-8"))
        self.assertEqual(owner.RUN_DETAIL_ARTIFACT, detail["artifact_type"])
        self.assertEqual(0, detail["legacy_type0_tx_count"])
        # 인증 Packet의 Type 0은 일반 적용 경로로 가지 않았다.
        mass_a_state = harness.state("MASS-A")
        self.assertIsNone(mass_a_state.scenario_type0_rx)
        self.assertEqual([], [t.timer_id for t in mass_a_state.timers
                              if t.timer_id.startswith("type0-auth-")
                              and t.purpose is not TimerPurpose.LEASE_EXPIRY])
        # scenario result family가 run detail을 읽는다.
        from apps.standalone import scenario_result

        obj = scenario_result.build_scenario_result(
            scenario_id=profile.SCENARIO_ID, run_id=harness.RUN_ID, workload_id="w1",
            run_root=harness.run_root, result={"status": "PASS"})
        self.assertEqual("TYPE0_AUTH", obj["scenario_family"])
        self.assertEqual("SUCCESS", obj["result"]["auth_verification_status"])
        self.assertEqual("SUCCESS", obj["result"]["policy_apply_status"])
        self._verify_offline(harness, expect_exit=0)

    def _verify_offline(self, harness, *, expect_exit):
        """runtime corpus 자리의 공개 signer certificate로 offline 재검증한다.

        archive corpus의 signer는 software group의 시험 signer가 아니므로, 시험은 corpus
        디렉터리에 시험 signer의 **공개 certificate**와 fingerprint만 둔다 (개인키 없음).
        """
        from cryptography import x509
        from cryptography.hazmat.primitives import serialization

        _signer, certificate_der, fingerprint = build_test_signer()
        corpus = Path(harness.run_root) / profile.RUNTIME_CORPUS_DIRNAME
        pem = x509.load_der_x509_certificate(certificate_der).public_bytes(
            serialization.Encoding.PEM)
        (corpus / "signer-certificate.pem").write_bytes(pem)
        manifest_path = corpus / "manifest.json"
        manifest = json.loads(manifest_path.read_text("utf-8"))
        manifest["provisioned_fingerprint"] = fingerprint.hex()
        manifest_path.write_text(json.dumps(manifest, sort_keys=True), encoding="utf-8")
        result = verifier.verify_run(harness.run_root)
        self.assertEqual(expect_exit, result["exit_code"], result["findings"])
        return result

    def test_offline_verifier_rejects_tampered_rx_artifact(self):
        harness = self.harness
        ready = harness.ready()
        outcome = harness.execute(harness.client(ready), ready)
        self.assertEqual(0, outcome["verdict"]["exit_code"])
        rx_files = sorted((Path(harness.run_root) / "rf").glob("type0-auth-rx-*.bin"))
        payload = bytearray(rx_files[1].read_bytes())
        payload[20] ^= 0x01
        rx_files[1].write_bytes(bytes(payload))
        result = self._verify_offline(harness, expect_exit=1)
        codes = {item["code"] for item in result["findings"]}
        self.assertIn("RX_ARTIFACT_DIGEST_MISMATCH", codes)

    def test_second_attempt_is_refused_at_precheck_without_touching_lease(self):
        harness = self.harness
        ready = harness.ready()
        first = harness.execute(harness.client(ready), ready)
        self.assertEqual(0, first["verdict"]["exit_code"])
        state = harness.state("MASS-A")
        lease, timers = state.type0_lease, tuple(state.timers)
        generation = state.type0_policy_generation
        second_root = tempfile.mkdtemp(prefix="type0-auth-second-")
        self.addCleanup(lambda: __import__("shutil").rmtree(second_root, ignore_errors=True))
        # 같은 endpoint session 안의 두 번째 attempt — issued ID만 다른 namespace를 쓴다.
        second = harness.execute(harness.client(ready), ready, run_root=second_root,
                                 query_namespace="attempt-2")
        self.assertEqual("PRECHECK_REFUSED", second["reason_code"])
        self.assertEqual(0, second["run"].trigger_count)
        self.assertEqual(1, second["verdict"]["exit_code"])
        after = harness.state("MASS-A")
        self.assertEqual(lease, after.type0_lease)
        self.assertEqual(timers, tuple(after.timers))
        self.assertEqual(generation, after.type0_policy_generation)


class BoundedFailureTest(unittest.TestCase):
    def test_rx_not_applied_terminates_within_budget_with_zero_residual(self):
        harness = _Harness(self)
        ready = harness.ready()
        # MASS-A receiver capability를 해제한다 — Packet은 Link에서 거부되고 candidate가 없다.
        mass_a = harness.by_id["MASS-A"]
        mass_a.stage4.mac.release_type0_auth_receiver("TEST")
        mass_a._link.configure_type0_auth_receiver(None)
        # snapshot 결속은 capability와 무관하게 성립해야 하므로 coordinator capability만 복원하지 않는다.
        outcome = harness.execute(harness.client(ready), ready)
        run = outcome["run"]
        self.assertEqual("AUTH_RX_APPLY_TIMEOUT", run.reason_code)
        self.assertEqual("TIMEOUT", run.wait_terminal["rx"])
        self.assertEqual(1, run.trigger_count)
        self.assertEqual("AUTH_TX_TERMINAL", run.states[3])
        self.assertLessEqual(harness.monotonic_ns() - run.tx_terminal_observed_monotonic_ns,
                             31_000_000_000)
        self.assertEqual(1, outcome["verdict"]["exit_code"])
        state = harness.state("MASS-A")
        self.assertIsNone(state.type0_lease)
        self.assertIsNone(state.type0_auth_rx)
        self.assertEqual(0, state.type0_policy_generation)

    def test_packet1_loss_candidate_is_gone_without_a_timer(self):
        """Packet 0만 수신된 뒤 흐름이 실패하면 후보는 frame N+1 수신 종결 또는 scenario cleanup으로
        제거되고, 인증 소유 timer는 어느 시점에도 없다."""

        harness = _Harness(self)
        ready = harness.ready()
        roc = harness.by_id["ROC"].stage4.mac.coordinator
        mass_a = harness.by_id["MASS-A"].stage4.mac.coordinator
        seen = {"candidate": False}

        def on_step():
            flow = roc.type0_auth_tx()
            if (flow is not None and flow.sequence is not None
                    and flow.sequence.fragments[0].state == "IN_FLIGHT"):
                # Packet 0 제출 뒤(terminal 전) scheduler context drift → Packet 1은 제출 직전 pump에서
                # 거부돼 제출되지 않는다. (default slot map에서는 N/N+1 ASC 간격이 0.8초까지 줄어
                # terminal을 기다리는 hook은 Packet 1 제출 뒤에 돌 수 있다.)
                harness.roc_generation = GENERATION + 1
            if mass_a.state.type0_auth_rx is not None:
                seen["candidate"] = True

        harness.on_step = on_step
        outcome = harness.execute(harness.client(ready), ready)
        run = outcome["run"]
        self.assertEqual("AUTH_TX_FAILED", run.reason_code, run.reason_detail)
        self.assertTrue(seen["candidate"], "MASS-A에 Packet 0 pending 후보가 만들어지지 않았다")
        cleanup = run.cleanup_terminal
        self.assertEqual("PASS", cleanup["status"], cleanup)
        self.assertTrue(cleanup["endpoints"]["MASS-A"]["receiver_released"])
        self.assertEqual(0, cleanup["endpoints"]["MASS-A"]["type0_auth_pending_candidate_count"])
        self.assertNotIn("type0_auth_pending_timer_count", cleanup["endpoints"]["MASS-A"])
        self.assertEqual(0, cleanup["endpoints"]["MASS-A"]["type0_auth_link_candidate_count"])
        self.assertEqual("TYPE0_AUTH_SEQUENCE_TX_FAILED",
                         cleanup["endpoints"]["ROC"]["type0_auth_tx_flow_outcome"])
        self.assertEqual(0, cleanup["endpoints"]["ROC"]["type0_auth_tx_pending_count"])
        state = harness.state("MASS-A")
        self.assertIsNone(state.type0_auth_rx)
        self.assertEqual([], [t.timer_id for t in state.timers if t.timer_id.startswith("type0-auth-")])
        self.assertIsNone(state.type0_lease)
        self.assertEqual(0, state.type0_policy_generation)
        self.assertEqual(1, outcome["verdict"]["exit_code"])
        self.assertFalse(outcome["verdict"]["conditions"]["rx_applied_bound_to_tx"])

    def test_tx_dependency_failure_terminates_without_retry(self):
        from vdeter.common.errors import ErrorCategory, ErrorCode, Layer
        from vdeter.common.events import InternalEventType
        from vdeter.common.results import internal_error

        harness = _Harness(self)
        ready = harness.ready()
        roc = harness.by_id["ROC"]
        radio = roc.dependencies.radio
        cls = type(radio)
        original = cls.schedule_tx
        bus = roc.dependencies.internal_event_sink
        coordinator = roc.stage4.mac.coordinator
        marker = {"failed": False}

        def packet_id_of(request):
            for event in bus.events_of(InternalEventType.BURST_ENCODED):
                correlation = event.correlation
                if (correlation is not None and correlation.burst_id is not None
                        and correlation.burst_id.value == request.burst_id.value
                        and correlation.packet_id is not None):
                    return correlation.packet_id.value
            return None

        def wrapper(self_radio, request):
            flow = coordinator.type0_auth_tx()
            if (self_radio is radio and not marker["failed"] and flow is not None
                    and flow.sequence is not None
                    and packet_id_of(request) == flow.sequence.fragments[0].packet_id):
                marker["failed"] = True
                return internal_error(Layer.RADIO, ErrorCode.RADIO_DEVICE_ERROR,
                                      ErrorCategory.RESOURCE, "시험 주입: scheduler rejection")
            return original(self_radio, request)

        cls.schedule_tx = wrapper
        self.addCleanup(setattr, cls, "schedule_tx", original)
        outcome = harness.execute(harness.client(ready), ready)
        run = outcome["run"]
        self.assertEqual("AUTH_TX_FAILED", run.reason_code)
        self.assertEqual("TX_DEPENDENCY_FAILED", run.tx_terminal["reason_code"])
        self.assertEqual(["FAILED", "SKIPPED_AFTER_FAILURE"],
                         [item["state"] for item in run.tx_terminal["fragments"]])
        self.assertEqual(1, outcome["verdict"]["exit_code"])
        harness.drive(40)
        self.assertEqual("TYPE0_AUTH_SEQUENCE_TX_FAILED", coordinator.type0_auth_tx().outcome)
        self.assertIsNone(harness.state("MASS-A").type0_lease)
        self.assertIsNone(harness.state("MASS-A").type0_auth_rx)


class ProfileOffTest(unittest.TestCase):
    def test_no_seam_without_profile(self):
        harness = _Harness(self, profile_on=False)
        self.assertEqual({None}, set(harness.seams.values()))
        for endpoint_id, endpoint in harness.by_id.items():
            coordinator = endpoint.stage4.mac.coordinator
            self.assertFalse(coordinator.type0_auth_sender_enabled)
            self.assertIsNone(coordinator.type0_auth_receiver)
            self.assertIsNone(endpoint._link.type0_auth_assembler.capability)
        refused = harness.by_id["ROC"].stage4.mac.accept_type0_auth_tx(
            flow_id="x", type0_vector=profile.type0_vector_tuple())
        self.assertTrue(refused.is_err)


if __name__ == "__main__":
    unittest.main()
