"""Type 0 control-plane **실제 subprocess** gate (v1.7 §13.1 첫 번째 층).

```text
부모(이 시험) ScenarioType0Client
  -> production ScenarioController.scenario_type0_command  (TEST protocol envelope)
  -> production _AdapterChannel + SeqPacketClient
  -> 실제 OS process 경계 · 실제 AF_UNIX SOCK_SEQPACKET
  -> 자식 launcher `_serve_test_adapter_peers` serve thread
  -> production ServiceApiTestAdapter
  -> production ScenarioType0Seam
```

자식은 `tests/support/type0_endpoint_child.py`이며, launcher `main()`이 Type 0
profile에서 부르는 production 결선 함수들을 같은 순서로 부른다. 결속 생성기·ready
announce·event writer·cleanup은 전부 production 구현이다 — 시험 double로 갈아끼우지
않는다.

**RF-off 한계 (명시).** B210을 열지 않고 RF를 쓰지 않는다. 세 endpoint는 자식 **하나**
안에서 `SoftwareRadioMedium`을 공유한다 — cross-process RF medium을 새로 만들지 않기
때문이다. 이 층은 radio datapath를 판정하지 않는다(§13.1 두 번째 층 소관). 이 시험
결과를 "세 endpoint launcher subprocess radio datapath를 RF-off로 검증했다"고
표현하지 않는다.

증명하는 것 (P0-2·3·5):

- ROC만 controlled B 송신 session을 받고 corpus/phase는 Type 0가 고정한다
- `REPLAY_A`·`RECOVERY_B`·MASS-B TBB TX 권한과 `ScenarioTbbSeam`이 열리지 않는다
- 세 endpoint가 `TYPE0_ENDPOINT_READY`를 내고 결속이 전부 exact-equal이다
- 결속 누락·불일치·stale이 **실제 endpoint에서** 거부된다
- endpoint별 권한 범위(TX는 MASS-B, active snapshot은 MASS-A)가 socket 너머에서 지켜진다
- cleanup이 seam 권한과 RX staging을 내리고, 이후 command가 거부된다
- A→B switch capability가 주입되지 않는다
"""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

_VDETER_ROOT = Path(__file__).resolve().parents[2]
_REPO_ROOT = _VDETER_ROOT.parent
for _path in (str(_REPO_ROOT), str(_VDETER_ROOT), str(_VDETER_ROOT / "src")):
    if _path not in sys.path:
        sys.path.insert(0, _path)

_POSIX_SEQPACKET = (
    hasattr(socket, "AF_UNIX")
    and hasattr(socket, "SOCK_SEQPACKET")
    and hasattr(os, "getuid")
    and sys.platform != "win32"
)
_SKIP_REASON = (
    "실제 subprocess + SOCK_SEQPACKET 경계는 POSIX 전용이다 — Windows에는 "
    "AF_UNIX/SOCK_SEQPACKET·SO_PEERCRED·os.getuid()가 없다. WSL/Linux에서 실행한다."
)

_RUN = "type0-run-boundary-001"
_SCENARIO = "SC-VDE-006-TYPE0-MAC"
_CONTROLLER = "c0ffee00-0000-4000-8000-000000000001"
_PLAN_SHA = "e" * 64
_CONFIG_SET_SHA = "ab" * 32
_SESSION_GENERATION = 3
_ENDPOINTS = ("ROC", "MASS-A", "MASS-B")
_EVENT_DIRNAME = "scenario_type0"
_READY_EVENT = "TYPE0_ENDPOINT_READY"


class _HostClock:
    def __init__(self) -> None:
        self.raw = 1_000_000_000

    def __call__(self) -> int:
        self.raw += 1_000_000
        return self.raw


@unittest.skipUnless(_POSIX_SEQPACKET, _SKIP_REASON)
class Type0ProcessBoundaryTest(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        from tests.support.type0_runtime_corpus import provision_runtime_corpus
        from vdeter.b210_system.scenarios import type0_mac_profile as profile

        cls.profile = profile
        # socket 경로에는 `sun_path` 108 byte 상한이 있으므로 짧은 곳에 둔다.
        cls._sockets = tempfile.TemporaryDirectory(prefix="t0s", dir="/tmp")
        cls._work = tempfile.TemporaryDirectory(prefix="type0-boundary-")
        work = Path(cls._work.name)
        cls.run_root = work / "run"
        cls.config_dir = work / "configs"
        cls.run_root.mkdir(parents=True)
        cls.config_dir.mkdir(parents=True)
        # endpoint마다 내용이 달라야 `resolved_config_sha256`이 갈린다.
        for endpoint_id in _ENDPOINTS:
            (cls.config_dir / f"{endpoint_id}.toml").write_text(
                f"[endpoint]\nid = \"{endpoint_id}\"\n", encoding="utf-8")
        # v1.13 §7.1.1 — production은 Type 0 실행 시작 시
        # `<run-root>/generated-corpus/`에 runtime corpus를 만들고 자식 launcher가
        # 거기서 manifest를 연다. 저장소 tracked corpus는 폐기됐으므로 이 층도 같은
        # 자리에 같은 production 도구로 만든다.
        cls.corpus = provision_runtime_corpus(
            cls.run_root, identity_root=work / "identity")
        cls.summary_path = work / "child-summary.json"
        cls.child_log_path = work / "child.log"

        environment = dict(os.environ)
        environment["PYTHONPATH"] = os.pathsep.join(
            [str(_REPO_ROOT), str(_VDETER_ROOT), str(_VDETER_ROOT / "src")])
        environment["PYTHONDONTWRITEBYTECODE"] = "1"
        cls.child_log = open(cls.child_log_path, "wb")
        cls.child = subprocess.Popen(
            [sys.executable, "-m", "tests.support.type0_endpoint_child",
             "--run-id", _RUN, "--type0-scenario-id", _SCENARIO,
             "--controller-instance-id", _CONTROLLER,
             "--run-root", str(cls.run_root),
             "--socket-dir", cls._sockets.name,
             "--config-dir", str(cls.config_dir),
             "--summary", str(cls.summary_path),
             "--session-generation", str(_SESSION_GENERATION),
             "--test-plan-sha", _PLAN_SHA],
            cwd=str(_VDETER_ROOT), env=environment,
            stdout=cls.child_log, stderr=subprocess.STDOUT,
            stdin=subprocess.DEVNULL)
        try:
            cls.ready = cls._await_ready()
            cls._connect()
        except BaseException:
            cls._terminate_child()
            cls.child_log.close()
            raise

    @classmethod
    def tearDownClass(cls):
        for client in getattr(cls, "clients", {}).values():
            try:
                client.close()
            except OSError:
                pass
        cls._terminate_child()
        cls.child_log.close()
        cls._sockets.cleanup()
        cls._work.cleanup()

    # ------------------------------------------------------------- harness
    @classmethod
    def _child_output(cls) -> str:
        try:
            cls.child_log.flush()
            return cls.child_log_path.read_text(encoding="utf-8",
                                                errors="replace")
        except OSError:  # pragma: no cover
            return ""

    @classmethod
    def _terminate_child(cls):
        child = getattr(cls, "child", None)
        if child is None or child.poll() is not None:
            return
        child.terminate()
        try:
            child.wait(timeout=60)
        except subprocess.TimeoutExpired:  # pragma: no cover
            child.kill()
            child.wait(timeout=10)

    @classmethod
    def _await_ready(cls) -> dict:
        """production ready announce(JSONL)만 읽는다 — 새 대기 채널을 만들지 않는다."""

        directory = cls.run_root / "evidence" / _EVENT_DIRNAME
        deadline = time.monotonic() + 180.0
        ready: dict = {}
        while time.monotonic() < deadline:
            if cls.child.poll() is not None:
                raise AssertionError(
                    "자식이 ready 전에 종료했다 (rc=%s)\n%s"
                    % (cls.child.returncode, cls._child_output()))
            for endpoint_id in _ENDPOINTS:
                path = directory / f"{endpoint_id}.jsonl"
                if endpoint_id in ready or not path.exists():
                    continue
                for line in path.read_text(encoding="utf-8").splitlines():
                    if not line.strip():
                        continue
                    record = json.loads(line)
                    if record.get("event") == _READY_EVENT:
                        ready[endpoint_id] = record
            if len(ready) == len(_ENDPOINTS):
                return ready
            time.sleep(0.05)
        raise AssertionError("ready announce 대기 초과: %s\n%s"
                             % (sorted(ready), cls._child_output()))

    @classmethod
    def _connect(cls):
        """production `_AdapterChannel` + `SeqPacketClient`로 실제 socket에 붙는다."""

        from apps.mass_roc_workload_controller import _AdapterChannel
        from vdeter.b210_system.control_plane.controller import (
            ScenarioController,
        )
        from vdeter.b210_system.transport import SeqPacketClient

        cls.clients = {}
        channels = {}
        for endpoint_id in _ENDPOINTS:
            socket_path = os.path.join(cls._sockets.name,
                                       f"{endpoint_id}.test.sock")
            deadline = time.monotonic() + 60.0
            client = None
            while time.monotonic() < deadline:
                if os.path.exists(socket_path):
                    try:
                        client = SeqPacketClient(socket_path)
                        break
                    except OSError:
                        pass
                time.sleep(0.05)
            if client is None:
                raise AssertionError(f"{endpoint_id} socket 연결 실패\n%s"
                                     % cls._child_output())
            cls.clients[endpoint_id] = client
            channels[endpoint_id] = _AdapterChannel(client, timeout_s=60.0)
        cls.controller = ScenarioController(
            run_id=_RUN, resolved_test_plan_sha256=_PLAN_SHA,
            adapter_channels=channels, host_raw_clock=_HostClock())

    def _sessions(self) -> dict:
        """ready announce가 알려준 endpoint별 결속. 값을 추측하지 않는다."""

        from vdeter.b210_system.scenarios import type0_mac_profile as profile

        sessions = {}
        for endpoint_id, record in self.ready.items():
            sessions[endpoint_id] = {
                "scenario_id": profile.SCENARIO_ID,
                "profile_id": profile.PROFILE_ID,
                "scenario_id": record["scenario_id"],
                "scenario_family_id": record["scenario_family_id"],
                "run_id": record["run_id"],
                "controller_instance_id": record["controller_instance_id"],
                "endpoint_instance_id": record["endpoint_instance_id"],
                "session_generation": record["session_generation"],
                "resolved_config_sha256": record["resolved_config_sha256"],
                "resolved_config_set_sha256": _CONFIG_SET_SHA,
                "tbb_manifest_sha256": record["tbb_manifest_sha256"],
            }
        return sessions

    def _snapshot_body(self, endpoint_id, *, query_id, **overrides) -> dict:
        body = dict(self._sessions()[endpoint_id])
        body["endpoint_id"] = endpoint_id
        body["query_id"] = query_id
        body.update(overrides)
        return body

    def _send(self, endpoint_id, command_name, body) -> dict:
        return self.controller.scenario_type0_command(endpoint_id,
                                                      command_name, body)

    # ---------------------------------------------------------------- P0-3
    def test_all_three_endpoints_announce_ready(self):
        self.assertEqual(sorted(_ENDPOINTS), sorted(self.ready))

    def test_ready_records_carry_every_binding_field(self):
        for endpoint_id, record in self.ready.items():
            for name in ("scenario_id", "scenario_family_id", "run_id",
                         "controller_instance_id", "endpoint_instance_id",
                         "session_generation", "resolved_config_sha256",
                         "tbb_manifest_sha256"):
                self.assertIsNotNone(record.get(name),
                                     f"{endpoint_id}.{name} 누락")

    def test_shared_bindings_are_exact_equal_across_endpoints(self):
        for name in ("scenario_id", "scenario_family_id", "run_id",
                     "controller_instance_id", "tbb_manifest_sha256",
                     "session_generation"):
            values = {record[name] for record in self.ready.values()}
            self.assertEqual(1, len(values), f"{name}이 endpoint마다 다르다: {values}")

    def test_declared_bindings_match_the_parent(self):
        record = self.ready["MASS-A"]
        self.assertEqual(_SCENARIO, record["scenario_id"])
        self.assertEqual(_RUN, record["run_id"])
        self.assertEqual(_CONTROLLER, record["controller_instance_id"])
        self.assertEqual(_SESSION_GENERATION, record["session_generation"])

    def test_endpoint_instance_ids_are_distinct_per_endpoint(self):
        instances = {record["endpoint_instance_id"]
                     for record in self.ready.values()}
        self.assertEqual(len(_ENDPOINTS), len(instances))

    def test_config_digests_are_distinct_and_match_the_real_files(self):
        import hashlib

        for endpoint_id, record in self.ready.items():
            raw = (self.config_dir / f"{endpoint_id}.toml").read_bytes()
            self.assertEqual(hashlib.sha256(raw).hexdigest(),
                             record["resolved_config_sha256"])

    # ------------------------------------------ 실제 socket 왕복 (정상 경로)
    def test_snapshot_round_trips_over_the_real_socket(self):
        from vdeter.b210_system.control_plane.scenario_type0 import SNAPSHOT

        for endpoint_id in _ENDPOINTS:
            payload = self._send(
                endpoint_id, SNAPSHOT,
                self._snapshot_body(endpoint_id,
                                    query_id=f"{endpoint_id}-ok-1"))
            self.assertEqual("OK", payload.get("call_outcome"),
                             f"{endpoint_id}: {payload}")
            self.assertEqual(f"{endpoint_id}-ok-1", payload.get("query_id"))
            # 응답이 그 endpoint의 결속을 그대로 싣는다.
            self.assertEqual(self.ready[endpoint_id]["endpoint_instance_id"],
                             payload.get("endpoint_instance_id"))

    def test_observation_sequence_increases_per_endpoint(self):
        from vdeter.b210_system.control_plane.scenario_type0 import SNAPSHOT

        first = self._send("MASS-A", SNAPSHOT,
                           self._snapshot_body("MASS-A", query_id="seq-1"))
        second = self._send("MASS-A", SNAPSHOT,
                            self._snapshot_body("MASS-A", query_id="seq-2"))
        self.assertLess(int(first["observation_seq"]),
                        int(second["observation_seq"]))

    def test_duplicate_query_id_is_refused_at_the_real_endpoint(self):
        from vdeter.b210_system.control_plane.scenario_type0 import SNAPSHOT

        body = self._snapshot_body("ROC", query_id="dup-1")
        self.assertEqual("OK",
                         self._send("ROC", SNAPSHOT, body).get("call_outcome"))
        repeat = self._send("ROC", SNAPSHOT,
                            self._snapshot_body("ROC", query_id="dup-1"))
        self.assertEqual("REFUSED", repeat.get("call_outcome"))
        self.assertEqual("DUPLICATE_QUERY_ID", repeat.get("reason_code"))

    # ------------------------------------------------ 결속 누락·불일치·stale
    def test_missing_controller_instance_id_is_refused(self):
        from vdeter.b210_system.control_plane.scenario_type0 import SNAPSHOT

        body = self._snapshot_body("MASS-A", query_id="bind-missing")
        body.pop("controller_instance_id")
        payload = self._send("MASS-A", SNAPSHOT, body)
        self.assertEqual("REFUSED", payload.get("call_outcome"))
        # 없는 결속을 "검사 생략"으로 넘기지 않는다 — endpoint가 자기 값과 비교해 거부한다.
        self.assertEqual("STALE_CONTROLLER_INSTANCE",
                         payload.get("reason_code"))

    def test_mismatched_controller_instance_id_is_refused(self):
        from vdeter.b210_system.control_plane.scenario_type0 import SNAPSHOT

        payload = self._send(
            "MASS-A", SNAPSHOT,
            self._snapshot_body(
                "MASS-A", query_id="bind-wrong-controller",
                controller_instance_id="c0ffee00-0000-4000-8000-0000000000ff"))
        self.assertEqual("REFUSED", payload.get("call_outcome"))
        self.assertEqual("STALE_CONTROLLER_INSTANCE",
                         payload.get("reason_code"))

    def test_stale_session_generation_is_refused(self):
        from vdeter.b210_system.control_plane.scenario_type0 import SNAPSHOT

        payload = self._send(
            "MASS-A", SNAPSHOT,
            self._snapshot_body("MASS-A", query_id="bind-stale",
                                session_generation=_SESSION_GENERATION + 1000))
        self.assertEqual("REFUSED", payload.get("call_outcome"))
        self.assertEqual("STALE_SESSION_GENERATION",
                         payload.get("reason_code"))

    def test_foreign_endpoint_instance_id_is_refused(self):
        from vdeter.b210_system.control_plane.scenario_type0 import SNAPSHOT

        other = self.ready["ROC"]["endpoint_instance_id"]
        payload = self._send(
            "MASS-A", SNAPSHOT,
            self._snapshot_body("MASS-A", query_id="bind-foreign-instance",
                                endpoint_instance_id=other))
        self.assertEqual("REFUSED", payload.get("call_outcome"))
        self.assertEqual("STALE_ENDPOINT_INSTANCE", payload.get("reason_code"))

    def test_foreign_run_id_is_refused(self):
        from vdeter.b210_system.control_plane.scenario_type0 import SNAPSHOT

        payload = self._send(
            "MASS-B", SNAPSHOT,
            self._snapshot_body("MASS-B", query_id="bind-foreign-run",
                                run_id="type0-run-other"))
        self.assertEqual("REFUSED", payload.get("call_outcome"))
        self.assertEqual("RUN_BINDING_MISMATCH", payload.get("reason_code"))

    def test_a_foreign_public_scenario_id_is_refused(self):
        """v1.12 — control을 attack ID로 바꾼 요청은 실제 endpoint가 거부한다."""

        from vdeter.b210_system.control_plane.scenario_type0 import SNAPSHOT

        payload = self._send(
            "MASS-B", SNAPSHOT,
            self._snapshot_body(
                "MASS-B", query_id="bind-foreign-scenario",
                scenario_id="SC-VDE-006-TYPE0-MAC-SI1-LIMIT4"))
        self.assertEqual("REFUSED", payload.get("call_outcome"))
        self.assertEqual("RUN_BINDING_MISMATCH", payload.get("reason_code"))

    # -------------------------------------- endpoint별 권한 범위 (socket 너머)
    def test_type0_tx_is_refused_on_roc_and_mass_a(self):
        from vdeter.b210_system.control_plane.scenario_type0 import TX

        for endpoint_id in ("ROC", "MASS-A"):
            body = dict(self._sessions()[endpoint_id])
            body["endpoint_id"] = endpoint_id
            body["step_id"] = f"{endpoint_id}-tx-forbidden"
            payload = self._send(endpoint_id, TX, body)
            self.assertEqual("REFUSED", payload.get("call_outcome"),
                             f"{endpoint_id}에서 Type 0 TX가 열렸다: {payload}")
            # §8.4 권한 경계가 action 유무보다 먼저 거부한다.
            self.assertEqual("WRONG_ENDPOINT", payload.get("reason_code"))

    def test_active_snapshot_is_only_available_on_mass_a(self):
        from vdeter.b210_system.control_plane.scenario_type0 import (
            ACTIVE_SNAPSHOT,
        )

        for endpoint_id in ("ROC", "MASS-B"):
            body = dict(self._sessions()[endpoint_id])
            body["endpoint_id"] = endpoint_id
            body["query_id"] = f"{endpoint_id}-active-forbidden"
            payload = self._send(endpoint_id, ACTIVE_SNAPSHOT, body)
            self.assertEqual("REFUSED", payload.get("call_outcome"))
            self.assertEqual("WRONG_ENDPOINT", payload.get("reason_code"))

    def test_bringup_actions_are_only_available_on_roc(self):
        from vdeter.b210_system.control_plane.scenario_type0 import (
            BRINGUP_STOP,
            BRINGUP_TX_B,
        )

        for endpoint_id in ("MASS-A", "MASS-B"):
            for command in (BRINGUP_STOP, BRINGUP_TX_B):
                body = dict(self._sessions()[endpoint_id])
                body["endpoint_id"] = endpoint_id
                body["step_id"] = f"{endpoint_id}-{command}-forbidden"
                payload = self._send(endpoint_id, command, body)
                self.assertEqual("REFUSED", payload.get("call_outcome"),
                                 f"{endpoint_id}/{command}: {payload}")
                self.assertEqual("WRONG_ENDPOINT", payload.get("reason_code"))

    # ------------------------------------------------ 자식이 남긴 결선 사실
    def _summary(self) -> dict:
        # summary는 자식이 SIGTERM 뒤 cleanup까지 마치고 쓴다.
        self._terminate_child()
        deadline = time.monotonic() + 60.0
        while time.monotonic() < deadline:
            if self.summary_path.exists():
                raw = self.summary_path.read_text(encoding="utf-8")
                if raw.strip():
                    return json.loads(raw)
            time.sleep(0.05)
        raise AssertionError("자식 summary가 나오지 않았다\n%s"
                             % self._child_output())

    def test_zz_child_wiring_and_cleanup_facts(self):
        """이름의 `zz`는 순서 때문이다 — 이 시험이 자식을 종료시킨다."""

        from vdeter.b210_system.control_plane.scenario_type0 import (
            ACTIVE_SNAPSHOT,
            BRINGUP_STOP,
            BRINGUP_TX_B,
            SNAPSHOT,
            TX,
        )

        summary = self._summary()
        self.assertEqual([], summary["serve_errors"])
        endpoints = summary["endpoints"]

        # --- P0-2: controlled B 송신 session은 ROC 하나 ----------------------
        self.assertTrue(endpoints["ROC"]["bringup_tx_session"])
        for endpoint_id in ("MASS-A", "MASS-B"):
            self.assertFalse(endpoints[endpoint_id]["bringup_tx_session"],
                             f"{endpoint_id}에 controlled B session이 결선됐다")
        # Type 0 공격 TX session은 MASS-B 하나.
        self.assertTrue(endpoints["MASS-B"]["type0_tx_session"])
        for endpoint_id in ("ROC", "MASS-A"):
            self.assertFalse(endpoints[endpoint_id]["type0_tx_session"])
        # RX staging은 victim MASS-A 하나.
        self.assertTrue(endpoints["MASS-A"]["type0_rx_session"])
        for endpoint_id in ("ROC", "MASS-B"):
            self.assertFalse(endpoints[endpoint_id]["type0_rx_session"])

        # --- action 범위 ---------------------------------------------------
        self.assertEqual([BRINGUP_STOP, BRINGUP_TX_B, SNAPSHOT],
                         sorted(endpoints["ROC"]["actions"]))
        self.assertEqual([ACTIVE_SNAPSHOT, SNAPSHOT],
                         sorted(endpoints["MASS-A"]["actions"]))
        self.assertEqual([SNAPSHOT, TX],
                         sorted(endpoints["MASS-B"]["actions"]))

        # --- A→B switch capability는 같은 profile에서 주입되지 않는다 -------
        for endpoint_id in _ENDPOINTS:
            self.assertIsNone(endpoints[endpoint_id]["tbb_switch"])
            self.assertTrue(endpoints[endpoint_id]["ready_emitted"])

        # --- P0-5: cleanup이 권한과 RX staging을 내린다 ----------------------
        for endpoint_id in _ENDPOINTS:
            cleanup = summary["cleanup"][endpoint_id]
            self.assertTrue(cleanup["coordinator"], endpoint_id)
            self.assertTrue(cleanup["rx_disabled"], endpoint_id)
            self.assertTrue(cleanup["seam_marked"], endpoint_id)
            self.assertTrue(cleanup["cleaned_up"], endpoint_id)
            self.assertTrue(cleanup["endpoint_session_closed"], endpoint_id)
            refusal = summary["post_cleanup_refusal"][endpoint_id]
            self.assertTrue(refusal["refused"],
                            f"{endpoint_id}: cleanup 뒤 command가 통과했다 "
                            f"{refusal}")
            self.assertEqual("CLEANUP_ALREADY_STARTED",
                             refusal["reason_code"])
        # 공격 run이 아니므로 어떤 endpoint도 Type 0 TX/RX terminal을 내지 않았다.
        self.assertFalse(summary["cleanup"]["MASS-B"]["type0_tx_emitted"])
        self.assertFalse(summary["cleanup"]["MASS-A"]["type0_rx_emitted"])
        self.assertEqual(0, summary["cleanup"]["ROC"]["bringup_tx_emitted_count"])


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
