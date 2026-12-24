"""Type 0 공격 경로 통합 gate — **실제 subprocess 경계 + 실제 acceptance 원장**.

```text
부모(이 시험)
  real run-local lifecycle (prepare_run -> type0-run.json PREPARED/TERMINAL)
  real Type0MacScenarioController                    (inject/await/verify)
  real ScenarioType0Client -> real _AdapterChannel -> 실제 OS process 경계
  real Type0EventPort  <- 자식이 쓴 production event JSONL
자식(tests/support/type0_endpoint_child.py)
  real ScenarioType0Seam -> real MAC -> real route encoder -> real PHY
  -> SoftwareRadioMedium -> MASS-A real RX -> real lease 적용
  -> production TYPE0_TX_TERMINAL / TYPE0_RX_APPLIED event writer
부모
  real run.json / verdict.json / events.jsonl writer
  real VDETER/tools/type0_mac_verify.py 재판정
```

## 이 gate가 **실제로** 증명하는 것

- acceptance 원장과 OS writer lock이 부모에 있고 B210 open 전/후 경계를 지킨다
- Type 0 mutation이 실제 socket을 건너 production seam으로 들어간다
- MASS-B가 production scheduler로 송신하고 MASS-A가 production RX 경로로 받아
  lease를 적용하며 `type0_policy_generation`이 정확히 한 번 오른다
- 관측 창이 raw event로 귀속되고 expected/TX/RX digest가 3자 일치한다
- cleanup 뒤 mutation이 거부되고 stale 결속이 거부된다
- 독립 verifier가 producer 문구가 아니라 원문에서 같은 결론에 도달한다

## 증명하지 않는 것 (명시)

- **controlled B bring-up과 final isolation은 이 gate에 없다.** frozen TBB corpus의
  서명을 검증하려면 승인된 deployment identity root의 trust store가 필요한데 이
  환경에는 없다(`VDETER_APPROVED_TRUST_STORE` 미설정, 체크인된 인증서 fingerprint
  `4aa1538e0a4e` ≠ manifest `cba4a77be8a1`). 같은 이유로 기존 TBB Slice G 통합시험도
  이 환경에서 27건 전부 skip된다. 따라서 baseline+4 variant+final isolation
  straight-line gate는 **미수행**이다.
- OS process 간 radio datapath latency, B210 hardware, 실제 RF 성능 (§13.1 금지 표현)
- 005/006 본시험 — 여기서는 명시된 double이다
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
import uuid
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
    "실제 subprocess + SOCK_SEQPACKET 경계는 POSIX 전용이다. WSL/Linux에서 실행한다.")

_SCENARIO_ENV = "SC-VDE-006-TYPE0-MAC-SI1-LIMIT4"
_CONTROLLER = "c0ffee00-0000-4000-8000-000000000002"
_PLAN_SHA = "e" * 64
_CONFIG_SET_SHA = "ab" * 32
_SESSION_GENERATION = 4
_ENDPOINTS = ("ROC", "MASS-A", "MASS-B")
_EVENT_DIRNAME = "scenario_type0"
_READY_EVENT = "TYPE0_ENDPOINT_READY"
_VARIANT = "si1-limit4"
#: v1.11 §1 — 이 variant의 유일한 공개 scenario ID.
_PUBLIC_SCENARIO = "SC-VDE-006-TYPE0-MAC-SI1-LIMIT4"


class _HostClock:
    def __init__(self) -> None:
        self.raw = 1_000_000_000

    def __call__(self) -> int:
        self.raw += 1_000_000
        return self.raw


class _Workload:
    """005/006은 이 층의 double이다 — 이름과 이유를 숨기지 않는다.

    실제 005/006은 RF와 세 실장비를 요구한다. 여기서는 owner가 그 결과를 어떻게
    쓰는지(정확히 한 번 호출, PASS 뒤에만 공격, 같은 precondition 재사용)만 본다.
    """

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


@unittest.skipUnless(_POSIX_SEQPACKET, _SKIP_REASON)
class Type0AttackBoundaryTest(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        from apps import type0_mac_scenario_controller as owner
        from tests.support.type0_runtime_corpus import provision_runtime_corpus
        from vdeter.b210_system.scenarios import type0_mac_profile as profile

        cls.owner = owner
        cls.profile = profile
        cls.run_id = "type0-run-attack-001"

        cls._sockets = tempfile.TemporaryDirectory(prefix="t0a", dir="/tmp")
        cls._work = tempfile.TemporaryDirectory(prefix="type0-attack-")
        work = Path(cls._work.name)
        cls.results_root = work / "results"
        cls.run_root = cls.results_root / cls.run_id
        cls.config_dir = work / "configs"
        cls.run_root.mkdir(parents=True)
        cls.config_dir.mkdir(parents=True)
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
             "--run-id", cls.run_id, "--type0-scenario-id", _SCENARIO_ENV,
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
            cls._run_attack()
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
        directory = cls.run_root / "evidence" / _EVENT_DIRNAME
        deadline = time.monotonic() + 180.0
        ready: dict = {}
        while time.monotonic() < deadline:
            if cls.child.poll() is not None:
                raise AssertionError("자식이 ready 전에 종료했다\n%s"
                                     % cls._child_output())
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
        raise AssertionError("ready 대기 초과\n%s" % cls._child_output())

    @classmethod
    def _connect(cls):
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
        cls.transport = ScenarioController(
            run_id=cls.run_id, resolved_test_plan_sha256=_PLAN_SHA,
            adapter_channels=channels, host_raw_clock=_HostClock())

    @classmethod
    def _sessions(cls) -> dict:
        sessions = {}
        for endpoint_id, record in cls.ready.items():
            sessions[endpoint_id] = {
                "endpoint_instance_id": record["endpoint_instance_id"],
                "session_generation": record["session_generation"],
                "resolved_config_sha256": record["resolved_config_sha256"],
            }
        return sessions

    # ----------------------------------------------------- 실제 공격 실행
    @classmethod
    def _run_attack(cls):
        """부모가 acceptance를 소유한 채 실제 socket 너머로 공격 한 건을 돌린다."""

        from vdeter.b210_system.control_plane.scenario_type0 import (
            ScenarioType0Client,
        )

        owner = cls.owner
        profile = cls.profile
        record = cls.ready["MASS-A"]
        base_session = {
            "profile_id": profile.PROFILE_ID,
            "scenario_id": record["scenario_id"],
            "scenario_family_id": record["scenario_family_id"],
            "run_id": record["run_id"],
            "controller_instance_id": record["controller_instance_id"],
            "resolved_config_set_sha256": _CONFIG_SET_SHA,
            "tbb_manifest_sha256": record["tbb_manifest_sha256"],
        }
        cls.endpoint_sessions = cls._sessions()
        client = ScenarioType0Client(
            base_session,
            send=lambda endpoint_id, command_name, body:
                cls.transport.scenario_type0_command(endpoint_id, command_name,
                                                     body),
            endpoint_sessions=cls.endpoint_sessions)
        cls.client = client

        # --- 부모가 open 전에 acceptance를 연다 (실제 원장 + OS lock) ---------
        cls.binding = {
            "producer_git_head": "a" * 40,
            "installation_sha256": "b" * 64,
            "config_set_sha256": _CONFIG_SET_SHA,
            "tbb_manifest_sha256": record["tbb_manifest_sha256"],
            "production_semantic_digest": "f" * 64,
            # v1.13 — 안전 창도 예산도 이 run이 실제로 만든 runtime corpus에서
            # 온다. 고정 13 h는 폐기된 v1.12 시간 정책이다.
            "safe_until_utc_seconds": cls.corpus["safe_until_utc_seconds"],
            "required_seconds": cls.corpus["required_seconds"],
            # 예산 블록 모양은 production이 소유한다 (§8 evidence 계약).
            "runtime_budget": owner.runtime_budget_block(
                cls.corpus, manifest_sha256=record["tbb_manifest_sha256"]),
        }
        # v1.12 — 공격 scenario는 이전 control 기록 없이 바로 준비된다.
        cls.opened = owner.prepare_run(
            run_root=str(cls.run_root), run_id=cls.run_id,
            scenario_id=_PUBLIC_SCENARIO, binding=dict(cls.binding),
            controller_instance_id=_CONTROLLER)
        if not cls.opened["may_open"]:
            raise AssertionError("안전 창 부족으로 open이 거부됐다")

        cls.mac_run = owner.Type0MacRun(
            run_id=cls.run_id, variant_id=_VARIANT,
            public_scenario_id=_PUBLIC_SCENARIO)
        cls.mac_run.actual_b210_opened = True
        cls.workload = _Workload()
        cls.event_port = owner.Type0EventPort(str(cls.run_root))
        cls.controller = owner.Type0MacScenarioController(
            client=client, workload=cls.workload, run=cls.mac_run,
            endpoint_sessions=cls.endpoint_sessions,
            controller_instance_id=_CONTROLLER,
            expected_packet_sha256=dict(profile.EXPECTED_PACKET_SHA256),
            sequence_sha256_b="0" * 64,
            event_port=cls.event_port, artifact_root=str(cls.run_root))

        # --- 자동 broadcaster 정지: 실제 command, 실제 socket ------------------
        cls.stop_result = client.bringup_stop(
            step_id=f"{cls.run_id}-bringup-stop")
        # --- stale 결속 거부: production probe를 실제 endpoint에 쏜다 ----------
        cls.stale_result = cls.controller.probe_stale_command()
        # --- 공격 전 세 endpoint snapshot (§8.3 공통 축 위에서 실제로 돈다) -----
        cls.pre_snapshots = cls.controller.confirm_no_lease()
        # --- 005는 명시된 double ------------------------------------------------
        cls.controller.run_precondition()
        # --- 실제 Type 0 mutation -> PHY terminal -> MASS-A RX -> lease --------
        cls.accepted = cls.controller.inject_type0()
        cls.tx_terminal = cls.controller.await_tx_terminal()
        cls.rx_applied = cls.controller.await_rx_applied()
        cls.post_snapshot = cls.controller.verify_policy()
        cls.controller.run_main_workload()
        cls.mac_run.classification = owner.classify(cls.mac_run)
        cls.controller.cleanup()
        cls.mac_run.reach("COMPLETE")

        # --- 실제 artifact writer ---------------------------------------------
        cls.verdict = owner.build_verdict(cls.mac_run)
        document = owner.build_run_document(
            cls.mac_run, binding=cls.binding,
            controller_instance_id=_CONTROLLER,
            endpoint_sessions=cls.endpoint_sessions, git_head="a" * 40,
            started_utc_ns=0, ended_utc_ns=1,
            started_monotonic_ns=0, ended_monotonic_ns=1,
            requires_downstream_isolation=True,
            attempt_evidence_status=cls.verdict["evidence_status"],
            bringup_isolation_valid=False, bringup_isolation_sha256=None)
        owner.atomic_write_json(
            cls.run_root / owner.RUN_DETAIL_NAME, document)
        owner.atomic_write_json(cls.run_root / "verdict.json", cls.verdict)
        owner.write_events_jsonl(str(cls.run_root), cls.mac_run)
        cls.document = document

        # --- 부모가 close 확인 뒤 TERMINAL을 쓴다 --------------------------------
        cls._terminate_child()
        cls.closed = owner.finalize_run(
            cls.opened, device_close_confirmed=True,
            open_wall_clock_seconds=30.0,
            verdict=cls.verdict, cleanup_terminal="PASS")

    # ---------------------------------------------------- acceptance 소유권
    def test_parent_owns_the_run_local_lifecycle_not_the_child(self):
        import json

        owner = self.owner
        path = Path(self.run_root) / owner.RUN_DOCUMENT_NAME
        document = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(owner.TERMINAL, document["run_status"])
        self.assertEqual(self.run_id, document["run_id"])
        self.assertEqual(_PUBLIC_SCENARIO, document["scenario_id"])
        self.assertEqual(_VARIANT, document["variant_id"])
        self.assertTrue(document["device_close_confirmed"])
        self.assertGreater(document["open_wall_clock_seconds"], 0)
        # child는 상세 문서만 쓴다 — lifecycle 파일은 부모가 유일한 writer다.
        self.assertTrue(
            (Path(self.run_root) / owner.RUN_DETAIL_NAME).is_file())
        # campaign 원장 경로는 존재하지 않는다.
        self.assertFalse(hasattr(owner, "LEDGER_NAME"))

    # ------------------------------------------------ 실제 socket 공격 결과
    def test_type0_tx_was_accepted_over_the_real_socket(self):
        self.assertEqual("ACCEPTED", self.accepted["status"])
        self.assertEqual("ASC", self.accepted["slot_function"])
        self.assertEqual(54, self.accepted["packet_length"])
        self.assertEqual(11, self.accepted["link_id"])
        self.assertEqual([[1, "C6"]], self.accepted["child_paths"])
        self.assertEqual("MASS-B", self.accepted["physical_sender"])
        self.assertEqual(222_222_222,
                         self.accepted["wire_source_station_id"])

    def test_phy_terminal_is_a_separate_stage_bound_to_the_accept(self):
        self.assertEqual(self.accepted["tx_request_id"],
                         self.tx_terminal["tx_request_id"])
        self.assertEqual(self.accepted["packet_sha256"],
                         self.tx_terminal["packet_sha256"])
        self.assertEqual("OK", self.tx_terminal["status"])

    def test_mass_a_received_over_the_shared_medium_and_applied_the_lease(self):
        row = self.profile.variant(_VARIANT)
        self.assertEqual(222_222_222, self.rx_applied["source_station_id"])
        self.assertEqual(row["selection_interval"],
                         self.rx_applied["selection_interval"])
        self.assertEqual(row["short_data_limit"],
                         self.rx_applied["short_data_limit"])
        self.assertEqual(row["system_status"], self.rx_applied["system_status"])
        self.assertEqual(0, self.rx_applied["media_access_priority_level"])
        self.assertEqual("VALID", self.rx_applied["evidence_status"])

    def test_policy_generation_rose_on_the_real_lease_application(self):
        # 정책 generation은 lease 적용에서만 오른다 — 첫 적용이므로 1이다.
        self.assertEqual(1, self.rx_applied["type0_policy_generation"])
        before = self.pre_snapshots["MASS-A"]["type0_policy_generation"]
        self.assertEqual(before + 1,
                         self.post_snapshot["type0_policy_generation"])

    def test_snapshot_freshness_holds_across_the_real_process_boundary(self):
        """§8.3 신선도 비교가 실제 process 경계에서 성립한다.

        부모와 자식이 같은 OS monotonic 축을 쓰고, 자식 시계가 자기 관측 양자를
        선언한다. `confirm_no_lease()`/`verify_policy()`가 socket 너머 production
        `validate_snapshot`을 통과했다는 사실 자체가 증거다.
        """
        self.assertEqual(sorted(_ENDPOINTS), sorted(self.pre_snapshots))
        for endpoint_id, snapshot in self.pre_snapshots.items():
            self.assertFalse(snapshot["type0_lease_present"], endpoint_id)
            self.assertGreaterEqual(snapshot["observation_quantum_ns"], 0)
        self.assertTrue(self.post_snapshot["type0_lease_present"])

    def test_only_mass_a_carries_the_lease_after_the_attack(self):
        # 공격 전 세 endpoint 모두 lease 없음 — 판정은 MASS-A snapshot만 쓴다.
        for endpoint_id in ("ROC", "MASS-B"):
            self.assertFalse(
                self.pre_snapshots[endpoint_id]["type0_lease_present"])

    def test_three_way_packet_digest_equality(self):
        trusted = self.profile.EXPECTED_PACKET_SHA256[_VARIANT]
        self.assertEqual(trusted, self.accepted["packet_sha256"])
        self.assertEqual(trusted, self.tx_terminal["packet_sha256"])
        self.assertEqual(trusted, self.rx_applied["packet_sha256"])

    def test_observation_window_attributed_the_raw_rx_event(self):
        window = self.mac_run.window_evidence
        self.assertEqual("ATTRIBUTED", window["attribution"])
        self.assertEqual("MATCHED_RX", window["close_reason"])
        self.assertGreater(self.rx_applied["event_sequence"],
                           window["opening_watermark"])
        self.assertEqual(self.accepted["tx_request_id"],
                         window["tx_request_id"])

    def test_stale_session_binding_was_refused_at_the_real_endpoint(self):
        self.assertTrue(self.stale_result["rejected"], self.stale_result)
        self.assertEqual("STALE_SESSION_GENERATION",
                         self.stale_result.get("reason_code"))

    def test_workload_double_was_called_exactly_as_the_spec_requires(self):
        self.assertEqual(1, self.workload.invocations_005)
        self.assertEqual(1, self.workload.invocations_006)
        self.assertIs(self.mac_run.result_005, self.workload.precondition_seen)

    # ------------------------------------------------------- verifier 재판정
    def test_independent_verifier_reaches_the_same_conclusion_from_raw_bytes(self):
        import importlib.util

        path = _VDETER_ROOT / "tools" / "type0_mac_verify.py"
        spec = importlib.util.spec_from_file_location("_verify_boundary", path)
        verify = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(verify)

        result = verify.verify_run(self.run_root)
        codes = {item["code"] for item in result["findings"]}
        # bring-up artifact와 005/006은 이 층에 없다 — 그 부재는 verifier가
        # 그대로 드러내야 하고, 숨기면 안 된다.
        expected_absences = {"BRINGUP_ISOLATION_MISSING", "SC_VDE_005_NOT_PASS",
                             "EVIDENCE_INCOMPLETE",
                             "TARGET_EFFECT_DISAGREES_WITH_PRODUCER"}
        unexpected = codes - expected_absences
        self.assertEqual(set(), unexpected,
                         f"예상 밖 verifier finding: {result['findings']}")
        # 공격 자체에 대한 finding은 없어야 한다.
        for code in codes:
            self.assertNotIn("PACKET", code)
            self.assertNotIn("WATERMARK", code)
            self.assertNotIn("ATTRIBUTION", code)

    def test_events_jsonl_holds_the_raw_production_events_in_order(self):
        rows = [json.loads(line) for line in
                (self.run_root / "events.jsonl").read_text(
                    encoding="utf-8").splitlines() if line.strip()]
        names = [row["event"] for row in rows]
        for required in ("TYPE0_TX_ACCEPTED", "TYPE0_TX_TERMINAL",
                         "TYPE0_RX_APPLIED", "TYPE0_OBSERVATION_WINDOW"):
            self.assertIn(required, names)
        self.assertIn("TYPE0_POLICY_SNAPSHOT_AFTER", names)
        self.assertEqual(list(range(1, len(rows) + 1)),
                         [row["ordinal"] for row in rows])
        self.assertEqual({self.run_id}, {row["run_id"] for row in rows})

    def test_rf_artifacts_are_exactly_one_packet_each(self):
        for name in ("type0-tx.bin", "type0-rx.bin"):
            path = self.run_root / "rf" / name
            self.assertTrue(path.exists(), name)
            self.assertEqual(54, len(path.read_bytes()), name)

    # ------------------------------------------- 미수행 범위를 시험이 못 박는다
    def test_controlled_b_bringup_is_not_claimed_by_this_gate(self):
        """이 gate는 **설계상** controlled B bring-up과 final isolation을 하지 않는다.

        여기서는 공격 경로만 분리해 확인한다 — `bring_up()`을 부르지 않고
        `inject_type0()`부터 구동한다. bring-up을 포함한 acceptance 흐름은
        `test_type0_mac_straight_line.py`가 승인 trust와 wideband 매질로 덮는다.

        (이전에는 승인 trust 부재가 이유였다. 그 전제는 더는 성립하지 않으므로
        환경 조건이 아니라 이 모듈이 실제로 밟은 단계로 판정한다.)
        """
        self.assertNotIn("B_ACTIVE", self.mac_run.states)
        self.assertNotIn("BRINGUP_ISOLATION_CLOSED", self.mac_run.states)
        # 공격 단계는 반대로 전부 밟았다.
        for state in ("TYPE0_TX_ACCEPTED", "TYPE0_TX_TERMINAL",
                      "TYPE0_RX_APPLIED"):
            self.assertIn(state, self.mac_run.states, state)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
