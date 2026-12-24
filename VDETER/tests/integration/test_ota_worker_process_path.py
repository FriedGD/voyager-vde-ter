"""무선(OTA) 설정 → 실제 worker 프로세스 → 송신 제출·비상 억제 통합 시험 (명세 §13).

## 실제로 실행하는 것
- 설정: `hardware.toml`(`OTA-SINGLE-TX-RX-V1`) → `generate_run_configs`(RF 프로필 변환 포함) →
  `ConfigurationLoader` (`test_ota_builtin_scenarios.generate_endpoint_configs` 재사용)
- 조립: `endpoint_launcher.main`과 같은 순서 — `build_b210_endpoint`(worker factory 기본값 =
  production `IsolatedDualLaneWorker`) → `PiOperations` → `EndpointRuntimeClient`
- 명령: 실제 `RuntimeCoordinator`가 만든 IPC 명령을 runtime client가 처리한다
  (configure COMMIT → `do_configure` → `open_qualification_lease`, emergency_inhibit, stop)
- worker: **실제 `spawn` 자식 프로세스와 실제 pipe RPC**. 자식 안에서 실제
  `DualLaneFlowgraphBackend`가 생성·설정·readback·connect/start를 수행한다.
- 송신 제출: cold 보정의 최초 RF 송신 요청과 같은 `hw_operations.transmit_cfo_probe`

## 모의 처리한 것 (경계)
- GNU Radio·UHD·PMT 모듈 (`tests.support.fake_gr_uhd_process`, 자식 프로세스까지 적용).
  실제 드라이버의 버퍼·flow control·EOB·장치 FIFO 동작은 흉내 내지 않는다.
- configure PREPARE의 sysfs serial 확인(운영체제 관측)은 실행하지 않고 COMMIT만 보낸다.
- coordinator·launcher 프로세스와 socket은 쓰지 않는다 — client는 in-process channel로 받는다.
  `endpoint_launcher.main` 자체(인자·socket·신뢰 자료 적재)는 실행하지 않는다.

기대값은 명세 literal이다. 모의 TX 제출은 수신 성공이 아니며 이 시험은 수신을 주장하지 않는다.
"""

from __future__ import annotations

import glob
import hashlib
import json
import os
import sys
import tempfile
import time
import unittest
import uuid
from pathlib import Path

from tests.support.stage4 import HAS_CRYPTO

#: 명세 literal
OTA_WIRING = "OTA-SINGLE-TX-RX-V1"
OTA_LANE_MAP = "OTA_SINGLE_TX_RX_V1"
TX_ANTENNA, RX_ANTENNA = "TX/RX", "RX2"
LOWER_HZ, UPPER_HZ = 2_447_237_500, 2_451_837_500
PROBE_SAMPLES = 307_200          # §9.3 CFO probe 1초 (device 307,200 S/s)
ENDPOINT = "MASS-A"               # MASS-A는 평상시 하위 채널로 송신·상위 채널로 수신한다
_FAKE_MODULES = ("gnuradio", "gnuradio.gr", "gnuradio.uhd", "pmt")


@unittest.skipUnless(HAS_CRYPTO, "cryptography extra가 필요합니다")
class OtaWorkerProcessPathTests(unittest.TestCase):
    def setUp(self):
        from tests.support import fake_gr_uhd_process as fake

        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.work = Path(temporary.name)
        shim = self.work / "shim"
        for relpath, text in fake.SHIM_FILES.items():
            path = shim / relpath
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
        self.state_dir = self.work / "fake-uhd-state"
        self.state_dir.mkdir()
        saved_modules = {name: sys.modules.pop(name, None) for name in _FAKE_MODULES}
        saved_env = {key: os.environ.get(key) for key in (fake.STATE_DIR_ENV, fake.RX_ANTENNA_ENV)}
        sys.path.insert(0, str(shim))
        os.environ[fake.STATE_DIR_ENV] = str(self.state_dir)
        os.environ.pop(fake.RX_ANTENNA_ENV, None)

        def restore():
            sys.path.remove(str(shim))
            for name in _FAKE_MODULES:
                sys.modules.pop(name, None)
                if saved_modules[name] is not None:
                    sys.modules[name] = saved_modules[name]
            for key, value in saved_env.items():
                if value is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = value

        self.addCleanup(restore)
        self.fake = fake

    # --- 조립 ---------------------------------------------------------------

    def _assemble(self):
        """생성 설정 → loader → launcher와 같은 순서의 endpoint·operations·client 조립."""

        from tests.integration.test_ota_builtin_scenarios import RUN_ID, generate_endpoint_configs
        from tests.support.stage4 import crypto_dependencies, deployment_profile
        from tests.support.stage7 import stage7_test_signer
        from tests.unit.test_stage7_coordinator_flow import _Channel, _plan
        from vdeter.b210_system.configuration import ConfigurationLoader, OperationalGainInput
        from vdeter.b210_system.coordinator import RuntimeCoordinator
        from vdeter.b210_system.pi_runtime import PiOperations
        from vdeter.b210_system.runtime_client import EndpointRuntimeClient
        from vdeter.b210_system.wiring import build_b210_endpoint

        generated_root = self.work / "gen"
        generated_root.mkdir()
        _generated, texts, data_profile = generate_endpoint_configs(generated_root, OTA_WIRING)
        self.assertIn(f'lane_map_profile = "{OTA_LANE_MAP}"', texts[ENDPOINT])
        loaded = ConfigurationLoader().load_endpoint_configuration(
            texts[ENDPOINT], data_profile, run_id=RUN_ID,
            operational_gain=OperationalGainInput(
                endpoint_common_rx_gain_db=0,
                source_gain_artifact_sha256=hashlib.sha256(b"process-path").hexdigest(),
            ),
        )
        self.assertTrue(loaded.is_ok, getattr(loaded, "error", None))
        resolved = loaded.value
        self.assertEqual((0,), resolved.active_lanes)
        signer, certificate_der, fingerprint = stage7_test_signer()
        built = build_b210_endpoint(
            resolved,
            deployment_profile(expected_fingerprint=fingerprint),
            crypto_dependencies=crypto_dependencies(signer, certificate_der, is_control=False),
            host_raw_clock=time.monotonic_ns,
            monitor_enabled=True,
        )
        self.assertTrue(built.is_ok, getattr(built, "error", None))
        endpoint = built.value
        operations = PiOperations(
            endpoint=endpoint, resolved=resolved, run_root=str(self.work), endpoint_id=ENDPOINT,
        )
        plan = _plan()
        client = EndpointRuntimeClient(
            endpoint_id=ENDPOINT, run_id=RUN_ID, plan_sha256=plan.resolved_sha256,
            lifecycle_generation=1, endpoint=endpoint, operations=operations,
            event_sender=lambda _message: True, host_raw_clock=time.monotonic_ns,
        )
        coordinator_ref = [None]
        coordinator = RuntimeCoordinator(
            plan, {ENDPOINT: _Channel(client, coordinator_ref)}, host_raw_clock=time.monotonic_ns,
            run_id=RUN_ID, present_members=(ENDPOINT,),
        )
        coordinator_ref[0] = coordinator
        radio = endpoint.dependencies.radio
        self.addCleanup(radio.close_qualification_lease)
        return resolved, operations, client, coordinator, radio

    def _command(self, coordinator, name, body):
        return coordinator._make_command(
            name, ENDPOINT, body, barrier_id=str(uuid.uuid4()), barrier_phase="COMMIT",
            barrier_manifest_sha256="6" * 64,
        )

    def _configure(self, resolved, client, coordinator, anchor_fields=None):
        # 세션 공통 UTC anchor는 production `configure` barrier와 같은 생성기
        # (`_utc_anchor_body_fields` → `canonical_utc_anchor`)에서 받는다. 상수를 넣지 않는다.
        body = {
            "endpoint_config_sha256": resolved.resolved_sha256,
            "expected_serial": resolved.b210_serial,
            "usb_physical_path": resolved.host_execution.usb_physical_path,
            "radio_generation": 1,
        }
        body.update(coordinator._utc_anchor_body_fields() if anchor_fields is None
                    else anchor_fields)
        message = self._command(coordinator, "configure", body)
        return client.handle_command(message)["body"]

    def _stop(self, client, coordinator):
        message = self._command(coordinator, "stop", {
            "stop_at_frame_ordinal": 0,
            "stop_deadline_host_raw_ns": time.monotonic_ns() + 30_000_000_000,
        })
        return client.handle_command(message)["body"]

    def _child_state(self, worker_pid):
        paths = glob.glob(str(self.state_dir / f"state-{worker_pid}.json"))
        self.assertEqual(1, len(paths), "자식 프로세스가 종료 때 상태를 남겨야 한다")
        return json.loads(Path(paths[0]).read_text(encoding="utf-8"))

    def _usrp(self, state, kind):
        (usrp,) = [u for u in state["usrps"] if u["kind"] == kind]
        return usrp

    def _assert_channel_zero_device(self, state):
        sink, source = self._usrp(state, "sink"), self._usrp(state, "source")
        # 생성 시점부터 channel 0 하나만 열고, channel 0만 만졌다.
        self.assertEqual(([0], [0]), (sink["channels"], source["channels"]))
        self.assertEqual(([0], [0]), (sink["touched"], source["touched"]))
        self.assertEqual({"0": TX_ANTENNA}, sink["antenna"])
        self.assertEqual({"0": RX_ANTENNA}, source["antenna"])
        self.assertEqual({"0": LOWER_HZ}, sink["freq"])
        self.assertEqual({"0": UPPER_HZ}, source["freq"])
        from vdeter.b210_system.rf_profiles import OTA_PROFILE

        # TX gain = OTA 프로필의 평상시 장치 값(lease plan). 동축은 0이다.
        self.assertEqual({"0": OTA_PROFILE.data_tx_gain_db}, sink["gain"])
        self.assertEqual({"0": 0}, source["gain"])     # endpoint 공통 RX gain 0 dB 입력

    # --- 시험 ---------------------------------------------------------------

    def test_real_worker_process_receives_the_profile_and_the_tx_request(self):
        from vdeter.b210_system.hw_operations import transmit_cfo_probe

        resolved, _operations, client, coordinator, radio = self._assemble()
        body = self._configure(resolved, client, coordinator)
        self.assertEqual("COMPLETED", body["status"], body)
        worker = radio.lease.worker
        pid = worker._process.pid
        self.assertNotEqual(os.getpid(), pid)
        self.assertTrue(worker._process.is_alive())
        self.assertEqual({"tx_lo_hz": LOWER_HZ, "rx_lo_hz": UPPER_HZ}, worker.lo_readback())
        tx_time = 9_000_000_000
        transmit_cfo_probe(worker, 0, tx_time)
        self.assertEqual("COMPLETED", self._stop(client, coordinator)["status"])
        self.assertFalse(worker._process.is_alive())
        state = self._child_state(pid)
        self.assertTrue(state["started"])
        self._assert_channel_zero_device(state)
        self.assertEqual([], self._usrp(state, "source")["stream_commands"])
        # 실제 pipe로 넘어간 probe가 자식의 lane0 source에 예약 시각·태그와 함께 있었다.
        (lane,) = state["tx_source_output_at_stop"].keys()
        output = state["tx_source_output_at_stop"][lane]
        self.assertEqual("0", lane)
        self.assertEqual(PROBE_SAMPLES, output["samples"])
        self.assertGreater(output["nonzero"], 0)
        tags = {(t["key"], t["offset"]) for t in output["tags"]}
        self.assertEqual({("tx_time", 0), ("tx_sob", 0), ("tx_eob", PROBE_SAMPLES - 1)}, tags)
        (time_tag,) = [t for t in output["tags"] if t["key"] == "tx_time"]
        self.assertEqual(tx_time, time_tag["hardware_time_ns"])

    def test_inactive_channel_access_fails_inside_the_child_process(self):
        from vdeter.radio.b210.isolated_backend import B210BackendRemoteError

        resolved, _operations, client, coordinator, radio = self._assemble()
        self.assertEqual("COMPLETED", self._configure(resolved, client, coordinator)["status"])
        worker = radio.lease.worker
        with self.assertRaisesRegex(B210BackendRemoteError, r"channel 1 is not open \(\[0\]\)"):
            worker.set_rx_gain(1, 10)
        with self.assertRaisesRegex(B210BackendRemoteError, "활성 lane이 아닌 burst"):
            worker.submit_tx_group(((1, bytes(64), 9_000_000_000),))
        with self.assertRaisesRegex(B210BackendRemoteError, "활성 lane이 아닌 RX"):
            worker.submit_rx_lane(1, 9_000_000_000, 8)
        pid = worker._process.pid
        self._stop(client, coordinator)
        self._assert_channel_zero_device(self._child_state(pid))

    def test_emergency_inhibit_crosses_the_process_and_clears_the_pending_probe(self):
        from vdeter.b210_system.hw_operations import transmit_cfo_probe
        from vdeter.radio.b210.isolated_backend import B210BackendRemoteError

        resolved, operations, client, coordinator, radio = self._assemble()
        self.assertEqual("COMPLETED", self._configure(resolved, client, coordinator)["status"])
        worker = radio.lease.worker
        pid = worker._process.pid
        transmit_cfo_probe(worker, 0, 9_000_000_000)
        coordinator.emergency_inhibit("PROCESS_PATH_TEST", str(uuid.uuid4()))
        self.assertEqual("TX_INHIBITED", client.state)
        (record,) = [e for e in operations.evidence if e["kind"] == "inhibit"]
        self.assertEqual("INHIBITED", record["outcome"])
        self.assertEqual([0], record["active_lanes"])
        self.assertEqual(
            {"inhibited_lanes": [0], "already_inhibited": False, "dropped_bursts": 1,
             "zeroed_bursts": 0, "graph_open": True},
            record["worker"],
        )
        with self.assertRaisesRegex(B210BackendRemoteError, "emergency inhibit"):
            transmit_cfo_probe(worker, 0, 10_000_000_000)
        # 억제 뒤에도 stop은 허용되며 worker 프로세스가 정리된다.
        self.assertEqual("COMPLETED", self._stop(client, coordinator)["status"])
        self.assertFalse(worker._process.is_alive())
        state = self._child_state(pid)
        self._assert_channel_zero_device(state)
        self.assertEqual(
            {"0": {"samples": 0, "nonzero": 0, "tags": []}}, state["tx_source_output_at_stop"]
        )

    def test_configure_carries_the_coordinator_session_anchor(self):
        # 같은 coordinator 세션에서는 몇 번을 읽어도 같은 anchor이고, 그 값이 설치된다.
        resolved, operations, client, coordinator, _radio = self._assemble()
        first = coordinator._utc_anchor_body_fields()
        self.assertEqual(first, coordinator._utc_anchor_body_fields())
        self.assertEqual("COMPLETED", self._configure(resolved, client, coordinator)["status"])
        self.assertEqual(first["utc_anchor_id"], operations.anchor_id)

    def test_a_tampered_or_foreign_session_anchor_is_rejected_by_configure(self):
        # 잘못된 anchor는 production `PiOperations._common_anchor_acceptable`이 거부한다:
        # 값이 바뀐 anchor와, 다른 run(다른 group)에서 만든 정상 anchor 모두 id가 맞지 않는다.
        from vdeter.b210_system.hw_operations import canonical_utc_anchor

        resolved, operations, client, coordinator, _radio = self._assemble()
        genuine = coordinator._utc_anchor_body_fields()
        tampered = dict(genuine, utc_anchor_utc_ns=genuine["utc_anchor_utc_ns"] + 1)
        foreign_record = canonical_utc_anchor("another-group-run")[1]
        foreign = {
            "utc_anchor_id": foreign_record["anchor_id"],
            "utc_anchor_raw_ns": foreign_record["host_raw_anchor_ns"],
            "utc_anchor_utc_ns": foreign_record["host_utc_anchor_ns"],
            "utc_anchor_bracket_ns": foreign_record["bracket_width_ns"],
            "host_clock_identity_sha256": foreign_record["host_clock_identity_sha256"],
        }
        for label, fields in (("tampered", tampered), ("foreign", foreign)):
            with self.subTest(label):
                body = self._configure(resolved, client, coordinator, anchor_fields=fields)
                self.assertNotEqual("COMPLETED", body["status"], body)
                self.assertIsNone(operations.anchor_id)
        reasons = [item["reason"] for item in operations.evidence
                   if item.get("kind") == "host_time_anchor_rejected"]
        self.assertEqual(["anchor_id_mismatch", "anchor_id_mismatch"], reasons)

    def test_wrong_rx_antenna_readback_from_the_child_rejects_configure(self):
        os.environ[self.fake.RX_ANTENNA_ENV] = TX_ANTENNA
        resolved, operations, client, coordinator, radio = self._assemble()
        body = self._configure(resolved, client, coordinator)
        self.assertEqual("REJECTED", body["status"])
        self.assertIsNone(radio.lease.worker)
        self.assertEqual("NONE", radio.lease.state)
        (failure,) = [e for e in operations.evidence if e["kind"] == "configure_failed"]
        self.assertIn("antenna", failure["error"])
        states = [json.loads(Path(p).read_text(encoding="utf-8"))
                  for p in glob.glob(str(self.state_dir / "state-*.json"))]
        (state,) = states
        # readback 검증 실패는 connect/start 이전이다 — graph를 연결·시작하지 않았다.
        self.assertFalse(state["started"])
        self.assertEqual(0, state["connections"])


if __name__ == "__main__":
    unittest.main()
