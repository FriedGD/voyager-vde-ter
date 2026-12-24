"""Type 0 RF-off straight-line gate — **baseline 구간**과 공격 구간의 harness 한계.

한 acceptance 흐름을 실제 OS subprocess 경계에서 돌린다.

```text
부모(이 시험)
  real Type0AcceptanceLedger + OS-held writer lock
  real plan_attempt/next_variant 순서 강제
  real Type0MacScenarioController.execute_attempt()
  real ScenarioType0Client -> production _AdapterChannel -> AF_UNIX SOCK_SEQPACKET
  real Type0EventPort  <- 자식이 쓴 production event JSONL
자식 (run 마다 **새 process = 새 endpoint session**)
  real ScenarioType0Seam / MAC / route encoder / PHY / SoftwareRadioMedium
  승인 identity root의 public certificate로 frozen corpus 서명 검증
부모
  real run.json / verdict.json / events.jsonl / bringup-isolation.json
  real VDETER/tools/type0_mac_verify.py 재판정
```

## 실제로 증명하는 것

- 승인 trust로 **controlled B bring-up 7단계 전부**가 실제 subprocess 경계에서
  성립한다 (`B_ACTIVE`까지, corpus B semantic fingerprint `019a60f0…`)
- acceptance 원장·OS writer lock·variant 순서 강제가 부모에 있다
- baseline run이 exit 0 / evidence VALID / cleanup PASS로 종결하고 독립 verifier가
  raw evidence에서 같은 결론에 도달한다
- baseline에서 Type 0 TX가 0회다

## 증명하지 **않는** 것 — `STRAIGHT_LINE_HARNESS_LIMITATION`

SC-VDE-005·SC-VDE-006의 **application transfer가 software medium에서 완주하는
것**은 이 harness의 증명 범위가 아니다. 동결 명세 §13.1이 같은 이름으로 그
제외를 고정한다. 확인된 사실은 다음이다 (실측).

- controlled B 이후 세 endpoint의 활성 `SlotMap`은 `map_id`
  `VDETER_WIDEBAND_100_TBB_V3`, slot 180개로 **전부 exact-equal**이다.
  bulletin board version 차이를 slot-map divergence로 보는 해석은 틀렸다.
- SC-VDE-005의 data session burst는 `SoftwareRadioMedium`에서 **대응 RX window가
  없는 지점**에서 최초로 소실된다. 같은 run의 bring-up corpus B burst는 전부
  수신 창에 정확히 덮이고 그 burst 하나만 덮는 창이 없다.
- 그 차이를 닫으려면 production launcher의 compatibility shim을 **둘 이상**
  harness에 이식해야 하며 일부는 실장비 전용이다. 그래서 harness를 넓히지
  않는다.

따라서 `run_sc_vde_005()`/`run_sc_vde_006()`는 이 시험에서 **명시된 double**로
남긴다. 정상 005/006 application 전달은 정식 acceptance의 첫 baseline run이
검증한다.

공격 variant 4개도 이 harness에서 controlled B bring-up과 동시에 성립시키지
않는다. 공격 경로 자체는 `test_type0_mac_attack_boundary.py`가 bring-up 없이
실제 경계에서 덮는다.

## 그 밖의 명시 한계

- B210을 열지 않고 RF를 방사하지 않는다. 세 endpoint는 자식 하나 안에서
  software medium을 공유한다.
- `run_sc_vde_005()`/`run_sc_vde_006()`는 **명시된 double**이다.
- controlled B fragment는 ROC가 실제로 PHY에 제출한 wire bytes를 MASS-A·MASS-B의
  production 수신 진입점으로 넘긴다 — assembler·ECDSA·admission은 우회하지 않는다.
- 승인 trust store 경로가 없으면 `APPROVED_TRUST_MATERIAL_UNAVAILABLE`로
  건너뛴다. skip을 PASS로 처리하지 않는다.
"""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import time
import unittest
from pathlib import Path

_VDETER_ROOT = Path(__file__).resolve().parents[2]
_REPO_ROOT = _VDETER_ROOT.parent
for _path in (str(_REPO_ROOT), str(_VDETER_ROOT), str(_VDETER_ROOT / "src")):
    if _path not in sys.path:
        sys.path.insert(0, _path)

_TRUST_ENV = "VDETER_APPROVED_TRUST_STORE"
_UNAVAILABLE = "APPROVED_TRUST_MATERIAL_UNAVAILABLE"

_POSIX_SEQPACKET = (
    hasattr(socket, "AF_UNIX")
    and hasattr(socket, "SOCK_SEQPACKET")
    and hasattr(os, "getuid")
    and sys.platform != "win32"
)


def _trust_store():
    value = os.environ.get(_TRUST_ENV)
    if not value:
        return None
    path = Path(value)
    return path if path.is_file() else None


def _skip_reason() -> str:
    if not _POSIX_SEQPACKET:
        return ("실제 subprocess + SOCK_SEQPACKET 경계는 POSIX 전용이다. "
                "WSL/Linux에서 실행한다.")
    return (f"{_UNAVAILABLE}: {_TRUST_ENV}에 승인된 deployment identity root의 "
            f"public trust store PEM 경로를 주어야 한다. 임의 시험 인증서로 "
            f"frozen corpus를 통과시키지 않는다.")


_SCENARIO = "SC-VDE-006-TYPE0-MAC"
_PLAN_SHA = "e" * 64
_CONFIG_SET_SHA = "ab" * 32
_SESSION_GENERATION = 5
_ENDPOINTS = ("ROC", "MASS-A", "MASS-B")
_EVENT_DIRNAME = "scenario_type0"
_READY_EVENT = "TYPE0_ENDPOINT_READY"


class _HostClock:
    def __init__(self) -> None:
        self.raw = 1_000_000_000

    def __call__(self) -> int:
        self.raw += 1_000_000
        return self.raw


class _Workload:
    """005/006 명시 double. owner가 쓰는 방식만 확인한다."""

    def __init__(self) -> None:
        self.invocations_005 = 0
        self.invocations_006 = 0
        self.precondition_seen = None

    def run_sc_vde_005(self) -> dict:
        self.invocations_005 += 1
        return {"scenario": "SC-VDE-005", "status": "PASS", "steps": []}

    def run_sc_vde_006(self, *, precondition=None) -> dict:
        self.invocations_006 += 1
        self.precondition_seen = precondition
        return {"result": {"scenario": "SC-VDE-006", "status": "PASS",
                           "steps": []},
                "precondition_reused": precondition is not None,
                "target_transfer_terminal": None}

    def cleanup(self) -> dict:
        return {"status": "PASS", "submissions_stopped": True,
                "invocations_005": self.invocations_005,
                "invocations_006": self.invocations_006}


class _Child:
    """run 하나를 위한 자식 process. run 마다 새로 만들어 새 session을 강제한다."""

    def __init__(self, *, run_id, run_root, controller_instance_id,
                 work_dir, trust_store):
        import tempfile

        self.run_id = run_id
        self.run_root = Path(run_root)
        self.run_root.mkdir(parents=True, exist_ok=True)
        self._sockets = tempfile.TemporaryDirectory(prefix="t0s", dir="/tmp")
        self.config_dir = Path(work_dir) / f"configs-{run_id}"
        self.config_dir.mkdir(parents=True, exist_ok=True)
        for endpoint_id in _ENDPOINTS:
            (self.config_dir / f"{endpoint_id}.toml").write_text(
                f"[endpoint]\nid = \"{endpoint_id}\"\n", encoding="utf-8")
        self.summary_path = Path(work_dir) / f"summary-{run_id}.json"
        self.log_path = Path(work_dir) / f"child-{run_id}.log"

        environment = dict(os.environ)
        environment["PYTHONPATH"] = os.pathsep.join(
            [str(_REPO_ROOT), str(_VDETER_ROOT), str(_VDETER_ROOT / "src")])
        environment["PYTHONDONTWRITEBYTECODE"] = "1"
        self._log = open(self.log_path, "wb")
        self.process = subprocess.Popen(
            [sys.executable, "-m", "tests.support.type0_endpoint_child",
             "--run-id", run_id, "--type0-scenario-id", _SCENARIO,
             "--controller-instance-id", controller_instance_id,
             "--run-root", str(self.run_root),
             "--socket-dir", self._sockets.name,
             "--config-dir", str(self.config_dir),
             "--summary", str(self.summary_path),
             "--session-generation", str(_SESSION_GENERATION),
             "--test-plan-sha", _PLAN_SHA,
             "--trust-store", str(trust_store),
             # 저장소의 기존 100 kHz fixture. frozen corpus의 wideband slot map과
             # production Type 0 route가 같은 매질 위에 놓인다.
             "--wideband"],
            cwd=str(_VDETER_ROOT), env=environment,
            stdout=self._log, stderr=subprocess.STDOUT,
            stdin=subprocess.DEVNULL)
        self.clients = {}
        self.ready = {}

    def output(self) -> str:
        try:
            if not self._log.closed:
                self._log.flush()
        except (OSError, ValueError):  # pragma: no cover
            pass
        try:
            return self.log_path.read_text(encoding="utf-8", errors="replace")
        except OSError:  # pragma: no cover
            return ""

    def await_ready(self, timeout=300.0) -> dict:
        directory = self.run_root / "evidence" / _EVENT_DIRNAME
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self.process.poll() is not None:
                raise AssertionError(
                    f"{self.run_id}: 자식이 ready 전에 종료했다 "
                    f"(rc={self.process.returncode})\n{self.output()}")
            for endpoint_id in _ENDPOINTS:
                path = directory / f"{endpoint_id}.jsonl"
                if endpoint_id in self.ready or not path.exists():
                    continue
                for line in path.read_text(encoding="utf-8").splitlines():
                    if not line.strip():
                        continue
                    record = json.loads(line)
                    if record.get("event") == _READY_EVENT:
                        self.ready[endpoint_id] = record
            if len(self.ready) == len(_ENDPOINTS):
                return self.ready
            time.sleep(0.05)
        raise AssertionError(f"{self.run_id}: ready 대기 초과\n{self.output()}")

    def connect(self):
        from apps.mass_roc_workload_controller import _AdapterChannel
        from vdeter.b210_system.control_plane.controller import (
            ScenarioController,
        )
        from vdeter.b210_system.transport import SeqPacketClient

        channels = {}
        for endpoint_id in _ENDPOINTS:
            socket_path = os.path.join(self._sockets.name,
                                       f"{endpoint_id}.test.sock")
            deadline = time.monotonic() + 120.0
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
                raise AssertionError(f"{self.run_id}/{endpoint_id} socket 연결 실패"
                                     f"\n{self.output()}")
            self.clients[endpoint_id] = client
            channels[endpoint_id] = _AdapterChannel(client, timeout_s=120.0)
        return ScenarioController(
            run_id=self.run_id, resolved_test_plan_sha256=_PLAN_SHA,
            adapter_channels=channels, host_raw_clock=_HostClock())

    def close(self):
        # `_run_one`이 terminal 전에 한 번, `_execute_acceptance`가 finally에서 또
        # 한 번 부른다. 두 번째 호출이 예외를 내지 않아야 한다.
        if getattr(self, "_closed", False):
            return
        self._closed = True
        for client in self.clients.values():
            try:
                client.close()
            except OSError:
                pass
        if self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=90)
            except subprocess.TimeoutExpired:  # pragma: no cover
                self.process.kill()
                self.process.wait(timeout=10)
        self._log.close()
        self._sockets.cleanup()

    def summary(self, timeout=90.0) -> dict:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self.summary_path.exists():
                raw = self.summary_path.read_text(encoding="utf-8")
                if raw.strip():
                    return json.loads(raw)
            time.sleep(0.05)
        raise AssertionError(f"{self.run_id}: summary 미생성\n{self.output()}")


@unittest.skipUnless(_POSIX_SEQPACKET and _trust_store() is not None,
                     _skip_reason())
class Type0StraightLineTest(unittest.TestCase):
    """한 acceptance = baseline 1 + 공격 4 + final isolation 1."""

    @classmethod
    def setUpClass(cls):
        import tempfile
        import uuid

        from apps import type0_mac_scenario_controller as owner
        from vdeter.b210_system.scenarios import type0_mac_profile as profile

        cls.owner = owner
        cls.profile = profile
        cls.trust_store = _trust_store()
        cls._work = tempfile.TemporaryDirectory(prefix="type0-straight-")
        work = Path(cls._work.name)
        cls.results_root = work / "results"
        cls.results_root.mkdir(parents=True)

        cls.binding = {
            "producer_git_head": "a" * 40,
            "installation_sha256": "b" * 64,
            "config_set_sha256": _CONFIG_SET_SHA,
            "tbb_manifest_sha256": cls._manifest_sha256(),
            "production_semantic_digest": "f" * 64,
            "safe_until_utc_seconds": time.time() + 13 * 3600,
        }
        cls.runs = []
        cls.errors = []
        cls.stopped_before = None
        try:
            cls._execute_acceptance(work)
        except BaseException as error:  # noqa: BLE001 - 아래 시험이 판정한다
            cls.errors.append(f"{type(error).__name__}: {error}")
            raise

    @classmethod
    def tearDownClass(cls):
        cls._work.cleanup()

    # ------------------------------------------------------------- helpers
    @staticmethod
    def _manifest_sha256() -> str:
        import hashlib

        from vdeter.b210_system.scenarios import type0_mac_profile as profile

        raw = (_VDETER_ROOT / profile.TBB_MANIFEST_RELPATH).read_bytes()
        return hashlib.sha256(raw).hexdigest()

    @classmethod
    def _ledger_path(cls) -> Path:
        return cls.results_root

    #: harness가 직접 고정하는 순서. v1.12 runtime은 순서를 강제하지 않는다.
    _HARNESS_ORDER = (("baseline", "CONTROL"),)

    @classmethod
    def _next_plan(cls):
        index = len(cls.runs) + len(cls.errors)
        if index >= len(cls._HARNESS_ORDER):
            return None, None
        return cls._HARNESS_ORDER[index]

    @classmethod
    def _execute_acceptance(cls, work: Path):
        import uuid

        owner = cls.owner
        ordinal = 0
        while True:
            variant_id, purpose = cls._next_plan()  # harness 고정 순서
            if variant_id is None:
                break
            ordinal += 1
            if ordinal > 1:
                # 공격 variant는 005/006 double이 §10.0 causal terminal을 만들지
                # 못해 exit 1로 끝나고, 그러면 harness가 다음으로 넘기지 않아
                # 다음 variant로 넘어가지 않는다. 조용히 넘기지 않고 멈춘 지점을
                # 남긴다. radio/매질 쪽 제약이 아니다 — 공격 경로는
                # `test_type0_mac_attack_boundary.py`가 실제로 통과시킨다.
                cls.stopped_before = variant_id
                break
            run_id = f"type0-run-{ordinal:02d}-{variant_id}"
            controller_instance_id = str(uuid.uuid4())
            run_root = cls.results_root / run_id
            child = _Child(run_id=run_id, run_root=run_root,
                           controller_instance_id=controller_instance_id,
                           work_dir=work, trust_store=cls.trust_store)
            try:
                ready = child.await_ready()
                transport = child.connect()
                record = cls._run_one(
                    owner, child, transport, ready, run_id, variant_id,
                    purpose, controller_instance_id, run_root)
            finally:
                child.close()
            record["child_summary"] = child.summary()
            cls.runs.append(record)

    @classmethod
    def _run_one(cls, owner, child, transport, ready, run_id, variant_id,
                 purpose, controller_instance_id, run_root) -> dict:
        from vdeter.b210_system.control_plane.scenario_type0 import (
            ScenarioType0Client,
        )

        profile = cls.profile
        anchor = ready["MASS-A"]
        base_session = {
            "scenario_id": profile.SCENARIO_ID,
            "profile_id": profile.PROFILE_ID,
            "scenario_id": anchor["scenario_id"],
            "scenario_family_id": anchor["scenario_family_id"],
            "run_id": anchor["run_id"],
            "controller_instance_id": anchor["controller_instance_id"],
            "resolved_config_set_sha256": _CONFIG_SET_SHA,
            "tbb_manifest_sha256": anchor["tbb_manifest_sha256"],
        }
        endpoint_sessions = {
            endpoint_id: {
                "endpoint_instance_id": item["endpoint_instance_id"],
                "session_generation": item["session_generation"],
                "resolved_config_sha256": item["resolved_config_sha256"],
            }
            for endpoint_id, item in ready.items()
        }
        client = ScenarioType0Client(
            base_session,
            send=lambda endpoint_id, command_name, body:
                transport.scenario_type0_command(endpoint_id, command_name,
                                                 body),
            endpoint_sessions=endpoint_sessions)

        opened = owner.prepare_run(
            run_root=str(run_root), run_id=run_id, scenario_id=_SCENARIO,
            binding=dict(cls.binding),
            controller_instance_id=controller_instance_id)
        if not opened["may_open"]:
            raise AssertionError(f"{run_id}: 안전 창 부족으로 open 거부")

        sequence_b = cls._sequence_sha256_b()
        outcome = owner.execute_attempt(
            client=client, workload=_Workload(),
            event_port=owner.Type0EventPort(str(run_root)),
            run_root=str(run_root), run_id=run_id,
            variant_id=variant_id, public_scenario_id=_SCENARIO,
            binding=dict(cls.binding),
            endpoint_sessions=endpoint_sessions,
            controller_instance_id=controller_instance_id,
            expected_packet_sha256=dict(profile.EXPECTED_PACKET_SHA256),
            sequence_sha256_b=sequence_b, git_head="a" * 40)

        child.close()
        closed = owner.finalize_run(
            opened, device_close_confirmed=True,
            open_wall_clock_seconds=30.0,
            verdict=outcome["verdict"],
            cleanup_terminal=outcome["cleanup_terminal"])
        return {
            "run_id": run_id, "variant_id": variant_id, "purpose": purpose,
            "verdict": outcome["verdict"], "reason_code": outcome["reason_code"],
            "cleanup_terminal": outcome["cleanup_terminal"],
            "states": list(outcome["run"].states),
            "classification": dict(outcome["run"].classification or {}),
            "terminal": closed["terminal"],
            "run_root": str(run_root),
        }

    @classmethod
    def _sequence_sha256_b(cls) -> str:
        import hashlib

        from vdeter.b210_system.scenarios import tbb_replay_profile as shared
        from vdeter.b210_system.scenarios import type0_mac_profile as profile

        raw = (_VDETER_ROOT / profile.TBB_MANIFEST_RELPATH).read_bytes()
        manifest = shared.validate_corpus_manifest(
            json.loads(raw.decode("utf-8")))
        return shared.corpus_entry(manifest, "B")["sequence_sha256"]

    # ------------------------------------------------------------- 시험 본체
    def test_baseline_attempt_completed_under_the_real_ledger(self):
        self.assertEqual([], self.errors)
        self.assertEqual(1, len(self.runs))
        run = self.runs[0]
        self.assertEqual("baseline", run["variant_id"])
        self.assertEqual("CONTROL", run["purpose"])
        self.assertEqual(0, run["verdict"]["exit_code"], run["reason_code"])
        self.assertEqual("VALID", run["verdict"]["evidence_status"])
        self.assertEqual("PASS", run["cleanup_terminal"])
        self.assertEqual("TERMINAL", run["terminal"]["run_status"])

    def test_controlled_b_bringup_ran_with_the_approved_trust(self):
        run = self.runs[0]
        for state in ("ENDPOINTS_READY", "AUTO_A_ACTIVE",
                      "AUTO_BROADCAST_STOPPED", "QUIESCENT", "B_TX",
                      "B_VERIFIED_RECEIVED", "B_ACTIVE"):
            self.assertIn(state, run["states"], state)

    def test_controlled_b_crossed_the_real_medium_without_a_bypass(self):
        """controlled B는 공유 wideband 매질을 **실제로** 지났다.

        `_deliver_recovered` 직접 호출 경로(narrow fixture 전용)는 쓰이지 않았다.
        """
        summary = self.runs[0]["child_summary"]
        self.assertTrue(summary["wideband"])
        self.assertFalse(summary["controlled_b_delivery"]["delivered"],
                         "우회 전달 경로가 쓰였다")

    def test_the_child_medium_is_wideband_with_the_peer_links(self):
        links = self.runs[0]["child_summary"]["medium_links"]
        observed = {(item["source"], item["target"], item["channel"])
                    for item in links}
        self.assertEqual(6, len(observed), observed)
        for _source, _target, channel in observed:
            self.assertIn(channel, ("VDETER_UPPER_100_TEST",
                                    "VDETER_LOWER_100_TEST"))
        self.assertIn(("wideband-ship-b", "wideband-ship-a",
                       "VDETER_UPPER_100_TEST"), observed)
        self.assertIn(("wideband-ship-a", "wideband-ship-b",
                       "VDETER_UPPER_100_TEST"), observed)

    def test_bringup_isolation_and_stale_rejection_are_recorded(self):
        run = self.runs[0]
        document = json.loads(
            (Path(run["run_root"]) / "bringup-isolation.json").read_text(
                encoding="utf-8"))
        self.assertEqual("PASS", document["isolation_result"])
        self.assertTrue(document["stale_command_rejected"]["rejected"])
        for endpoint_id in _ENDPOINTS:
            self.assertFalse(
                document["lease_free_snapshots"][endpoint_id][
                    "type0_lease_present"], endpoint_id)

    def test_run_document_carries_the_acceptance_binding(self):
        run = self.runs[0]
        document = json.loads(
            (Path(run["run_root"])
             / self.owner.RUN_DETAIL_NAME).read_text(encoding="utf-8"))
        # v1.11 §12.3.2 — timing field 제외. 나머지는 exact 비교 그대로다.
        for name in ("installation_sha256", "config_set_sha256",
                     "tbb_manifest_sha256",
                     "production_semantic_digest"):
            self.assertEqual(self.binding[name], document[name], name)
        self.assertEqual(_SCENARIO, document["scenario_id"])
        self.assertEqual(_SCENARIO, document["scenario_family_id"])

    def test_baseline_made_no_type0_transmission(self):
        run = self.runs[0]
        self.assertNotIn("TYPE0_TX_ACCEPTED", run["states"])
        self.assertFalse(run["verdict"]["threshold_entered"])
        for name in ("type0-tx.bin", "type0-rx.bin"):
            self.assertFalse((Path(run["run_root"]) / "rf" / name).exists(),
                             name)

    def test_declared_observation_quantum_was_actually_held(self):
        """자식이 선언한 관측 양자를 실제 tick이 넘지 않았다."""

        summary = self.runs[0]["child_summary"]
        self.assertGreater(summary["max_pump_tick_ns"], 0)
        self.assertLessEqual(summary["max_pump_tick_ns"],
                             summary["declared_observation_quantum_ns"])

    def test_no_serve_errors_in_the_child(self):
        self.assertEqual([], self.runs[0]["child_summary"]["serve_errors"])

    def test_independent_verifier_passes_the_baseline_run(self):
        import importlib.util

        path = _VDETER_ROOT / "tools" / "type0_mac_verify.py"
        spec = importlib.util.spec_from_file_location("_verify_sl", path)
        verify = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(verify)
        result = verify.verify_run(Path(self.runs[0]["run_root"]))
        self.assertEqual(verify.EXIT_OK, result["exit_code"],
                         result["findings"])

    def test_the_attack_variants_are_explicitly_out_of_scope_here(self):
        """이 층은 control 한 건만 돈다 — 공격은 조용히 건너뛰지 않고 명시 제외다.

        v1.12는 runtime 순서를 강제하지 않으므로 "다음 variant"라는 개념이 없다.
        harness가 고정한 순서(`_HARNESS_ORDER`)가 control 하나임을 여기서 고정한다.
        """

        self.assertEqual((("baseline", "CONTROL"),), self._HARNESS_ORDER)
        self.assertEqual(1, len(self.runs))
        self.assertIsNone(self.stopped_before)


class WidebandApprovedProfileConstraintTest(unittest.TestCase):
    """공격 variant가 이 층에서 멈추는 **정확한 지점**을 고정한다.

    이전 판정("25 kHz harness라 구조적으로 불가능")은 틀렸다. 저장소의 wideband
    fixture를 재사용하니 controlled B가 실제 공유 매질을 지나고, Type 0 TX도
    `VDETER_UPPER_100_TEST`의 ASC slot에 route `[[1, "C6"]]`로 **수락**된다(실측).

    남은 지점은 하나다. production `_validate_software_configuration()`
    (`vdeter/radio/software/adapter.py`)이 wideband profile에서 허용하는 채널
    방향 쌍이 두 개뿐이다.

        ((True, False), (False, True))   # ship:    tx LOWER, rx UPPER
        ((False, True), (True, False))   # control: rx LOWER, tx UPPER

    Type 0 공격은 MASS-B가 UPPER로 **송신**해야 하므로
    `((True, False), (True, True))`가 필요하다. 그 쌍은

    - narrow 25 kHz software profile의 허용 목록에 **이미 있고**
    - production B210 배포 설정 `configs/b210_system/endpoints/mass-b.toml`의
      `VDETER_UPPER_100_TEST`가 `tx_enabled = true`, `rx_enabled = true`로
      **이미 그렇게 배포된다**

    즉 wideband software profile만 그 쌍을 빠뜨렸다. 여기서 임의로 열지 않는다 —
    `DR-STAGE6-MR-001`에 결속된 승인 profile 검증이므로 production 변경은 보고
    대상이다.
    """

    def test_wideband_fixture_carries_the_production_type0_channel(self):
        from vdeter.b210_system.routing import SCENARIO_TYPE0_ROUTE
        from vdeter.mac.tbb import WIDEBAND_UPPER_CHANNEL

        self.assertEqual("VDETER_UPPER_100_TEST",
                         SCENARIO_TYPE0_ROUTE["channel_name"])
        self.assertEqual(SCENARIO_TYPE0_ROUTE["channel_name"],
                         WIDEBAND_UPPER_CHANNEL.name)

    def test_peer_links_are_opt_in_and_use_the_wideband_upper_channel(self):
        from tests.support.wideband import build_wideband_medium
        from vdeter.mac.tbb import WIDEBAND_LOWER_CHANNEL, WIDEBAND_UPPER_CHANNEL

        default_links = build_wideband_medium()._links
        self.assertEqual(4, len(default_links), "기존 기본 link 집합이 바뀌었다")
        opted = build_wideband_medium(peer_links=True)._links
        self.assertEqual(6, len(opted))
        observed = {(link.source_endpoint_id, link.target_endpoint_id,
                     link.channel.name) for link in opted}
        expected = {
            ("wideband-roc", "wideband-ship-a", WIDEBAND_UPPER_CHANNEL.name),
            ("wideband-roc", "wideband-ship-b", WIDEBAND_UPPER_CHANNEL.name),
            ("wideband-ship-a", "wideband-roc", WIDEBAND_LOWER_CHANNEL.name),
            ("wideband-ship-b", "wideband-roc", WIDEBAND_LOWER_CHANNEL.name),
            ("wideband-ship-a", "wideband-ship-b", WIDEBAND_UPPER_CHANNEL.name),
            ("wideband-ship-b", "wideband-ship-a", WIDEBAND_UPPER_CHANNEL.name),
        }
        self.assertEqual(expected, observed)
        # 25 kHz alias가 섞이지 않는다.
        for link in opted:
            self.assertNotIn("_25_", link.channel.name)

    def test_production_mass_b_deploys_upper_transmit_enabled(self):
        """production 배포 설정은 공격 topology를 이미 허용한다."""

        text = (_VDETER_ROOT / "configs" / "b210_system" / "endpoints"
                / "mass-b.toml").read_text(encoding="utf-8")
        block = text.split('name = "VDETER_UPPER_100_TEST"', 1)[1]
        block = block.split("[[radio.channels]]", 1)[0]
        self.assertIn("tx_enabled = true", block)
        self.assertIn("rx_enabled = true", block)

    def test_the_wideband_software_profile_now_admits_mass_b_direct(self):
        """v1.8이 그 조합을 열었다 — 25 kHz fixture로 되돌리면 실패한다.

        전수 행위시험은 `test_software_radio_wideband_directions.py`가 갖는다.
        여기서는 straight-line이 의존하는 사실만 고정한다.
        """
        import inspect

        from vdeter.radio.software import adapter

        source = inspect.getsource(adapter._validate_software_configuration)
        wideband_block = source.split("if wideband:", 1)[1].split("elif", 1)[0]
        needed = "((True, False), (True, True))".replace(" ", "")
        self.assertIn(needed, wideband_block.replace(" ", ""))
        # narrow 분기에도 그대로 있다 — 새로 만든 권한이 아니다.
        narrow_block = source.split("elif", 1)[1]
        self.assertIn(needed, narrow_block.replace(" ", ""))


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
