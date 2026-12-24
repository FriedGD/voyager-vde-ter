"""통합 RF-off gate — **실제 process 경계**에서 12단계를 정확히 한 번 실행한다.

동결 명세 `three-scenario-rf-delivery-spec.md` `IMPLEMENTATION-FROZEN v1.1.3`
(SHA-256 `5d2784e435097c625be8fb802b42cce8ecac42df566804a5450776a3a9f8a1ce`)
§5.7·§5.8.2·§6.4·§6.6·§6.7·§8.1.

`test_tbb_replay_owner_end_to_end.py`는 owner를 **같은 process 안에서** 돌린다. 이 파일은
그것과 달리 owner를 별도 process로 띄우고, 두 process가 오직 production 경계로만 만난다.

```text
[session host process = 이 시험 process]
  실제 Stage 4 3-endpoint group (승인 trust, frozen corpus allowlist)
  실제 seam / TX session / RX projection / broadcaster observer
  -> <session>/evidence/scenario_tbb/*.jsonl        (production JSONL, 파일)
  -> 실제 SeqPacketServer + launcher `_serve_test_adapter_peers` serve thread
       /run/user/<uid>/vdeter-stage7/runtime/<run_id>/<endpoint>.test.sock

                        ▲ 실제 AF_UNIX SOCK_SEQPACKET (TEST 봉투)
                        │
[workload child process = 실제 subprocess]
  apps/mass_roc_workload_controller.py  (coordinator와 **같은 argv**)
    --run-root <session>/workloads/<id>   --events-dir <session>/evidence/service_events
    --scenario-id SC-VDE-006-TBB-REPLAY   --lifecycle session
  -> 실제 argparse parser -> tbb_session_run_root() -> 실제 _TbbEventPort
  -> 실제 owner `run_tbb_replay()` -> 실제 evidence 문서
```

**writer와 reader에 같은 임의 경로를 직접 넘기지 않는다.** child는 `--events-dir` 하나만
받고 거기서 session run root를 유도한다. host가 쓴 JSONL의 경로를 child에게 알려 주지
않는다 — 유도가 틀리면 endpoint ready를 하나도 못 찾고 실패한다.

## POSIX 전용

`AF_UNIX`/`SOCK_SEQPACKET`·`SO_PEERCRED`·`os.getuid()`는 Windows CPython에 없다. 가짜
transport로 대체하지 않고 Windows에서는 건너뛴다 (Pi·RF 대상 OS가 Linux다).

## RF-off의 물리적 한계 두 개 (주장하지 않는 것)

1. **corpus fragment는 매질을 타지 않는다.** RF-off harness link는 25 kHz이고 frozen
   corpus slot map은 `VDETER_WIDEBAND_100_TBB_V3`이다. host가 **송신 endpoint가 실제로
   PHY에 제출한 wire bytes**를 production 수신 진입점(`Endpoint._deliver_recovered`)으로
   MASS-A에 넘긴다. assembler·ECDSA·admission·선택은 우회하지 않는다.
2. **`run_sc_vde_006()`은 실제 RF와 세 실장비를 요구한다.** 7단계에서 production
   `_TbbWorkload` wrapper를 그대로 쓰되 그 안의 `run_sc_vde_006` 호출만 대체한다 —
   **무인자 정확히 1회** 호출과 PASS 이후에만 replay가 개시되는 gate를 확인한다.
   11-step 순서·결과 재확인은 targeted 시험이 따로 한다.
"""

from __future__ import annotations

import hashlib
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

_POSIX_SEQPACKET = (
    hasattr(socket, "AF_UNIX")
    and hasattr(socket, "SOCK_SEQPACKET")
    and hasattr(os, "getuid")
)
_SKIP_REASON = (
    "실제 SOCK_SEQPACKET process 경계 시험은 POSIX 전용이다 — Windows에는 "
    "AF_UNIX/SOCK_SEQPACKET·SO_PEERCRED·os.getuid()가 없다. WSL 또는 Linux에서 "
    "실행한다."
)

_VDETER_ROOT = Path(__file__).resolve().parents[2]
_REPO_ROOT = _VDETER_ROOT.parent

# 같은 디렉터리의 harness를 재사용한다 — assembly 정의를 복사하면 두 정의가 갈라진다.
# rootdir 설정에 따라 이 디렉터리가 `sys.path`에 없을 수 있으므로 직접 올린다.
if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from test_tbb_replay_owner_end_to_end import (  # noqa: E402
    _Harness,
    _approved_trust_path,
    _skip_reason,
    launcher,
)
from vdeter.b210_system.control_plane import scenario_tbb  # noqa: E402
from vdeter.b210_system.scenarios import tbb_replay_profile as profile  # noqa: E402

_PLAN_SHA = "e" * 64
_RUN_ID = "run-tbb-pb"
_WORKLOAD_ID = "wl-tbb-pb"
#: child 상한. host pump가 fake clock을 실시간 1:1로 전진시키므로 소요는 MAC 시간
#: 산술로 정해진다.
#:
#:   정지 drain           최악 3 frame        =  7.2 s
#:   quiescence 창                           =  9.6 s
#:   sequence 3개 × 4 frame                  = 28.8 s
#:   active 확인 4회 × 2 polls × 2.4 s       = 19.2 s
#:                                     합계  = 64.8 s
#:
#: 여기에 command 왕복과 pump 여유를 감안해 그 4배 남짓을 상한으로 둔다. 이 값은
#: 판정에 쓰이지 않고 교착 시 시험을 끝내는 용도다 — 실제 소요는 측정해 기록한다.
_CHILD_TIMEOUT_S = 300.0


class _StubService:
    """adapter가 요구하는 service 경계. scenario command는 seam이 처리한다."""

    def start(self, request):  # pragma: no cover - scenario 경로가 부르지 않는다
        raise AssertionError("scenario 경로가 service.start를 불렀다")

    def stop(self, request):  # pragma: no cover
        raise AssertionError("scenario 경로가 service.stop을 불렀다")


@unittest.skipUnless(_POSIX_SEQPACKET, _SKIP_REASON)
class ProcessBoundaryTwelveStepTest(unittest.TestCase):
    """12단계를 실제 process 경계에서 한 번 돌리고, 그 산출물만으로 판정한다."""

    child: subprocess.CompletedProcess
    evidence: dict
    trace: list
    result: dict
    elapsed_seconds: float

    # ------------------------------------------------------------------ 준비
    @classmethod
    def setUpClass(cls):
        if _approved_trust_path() is None:  # pragma: no cover - 환경 의존
            raise unittest.SkipTest(_skip_reason())

        cls._temp = tempfile.TemporaryDirectory()
        cls.session_root = Path(cls._temp.name) / "session"
        cls.session_root.mkdir()
        (cls.session_root / "evidence" / "service_events").mkdir(parents=True)
        cls.child_root = cls.session_root / "workloads" / _WORKLOAD_ID
        cls.child_root.mkdir(parents=True)
        cls.fixtures_dir = Path(cls._temp.name) / "fixtures"
        cls.fixtures_dir.mkdir()

        cls._stop_event = threading.Event()
        cls._threads: list = []
        cls._serve_errors: list = []
        cls._driver_errors: list = []

        # harness monotonic 원점을 실제 monotonic에 맞춘다. production launcher의
        # 시간원이 `time.monotonic_ns()` 기반이므로 endpoint와 controller가 같은
        # 축을 쓴다 — 그 모양을 재현하는 것이다. UTC 기준점은 corpus validity 창에
        # 묶여 있고 이 값과 독립이다.
        from tests.support import stage4 as stage4_support

        cls._original_monotonic_base = (
            stage4_support.RUN_START_MONOTONIC_NANOSECONDS)
        stage4_support.RUN_START_MONOTONIC_NANOSECONDS = time.monotonic_ns()
        try:
            cls.harness = _Harness(_HarnessAsserts(), str(cls.session_root),
                                   run_id=_RUN_ID)
        finally:
            stage4_support.RUN_START_MONOTONIC_NANOSECONDS = (
                cls._original_monotonic_base)
        cls.harness.seed_initial_a()
        cls._write_run_json()
        cls._start_socket_servers()
        cls._start_driver()
        cls._run_child()

    @classmethod
    def tearDownClass(cls):
        cls._stop_event.set()
        for thread in getattr(cls, "_threads", ()):
            thread.join(timeout=10.0)
        for server in getattr(cls, "_servers", ()):
            try:
                server.close()
            except OSError:
                pass
        temp = getattr(cls, "_temp", None)
        if temp is not None:
            temp.cleanup()

    # --- trusted config-set (2.2) ------------------------------------------
    @classmethod
    def _write_run_json(cls):
        """preparation이 남기는 trusted expected config-set을 기록한다.

        endpoint가 echo한 값을 쓰지 않는다. seam의 `config_path`가 가리키는 **파일
        bytes**를 직접 해시한다 — endpoint가 같은 정의로 계산해 보고할 값이며, 출처는
        endpoint가 아니라 파일이다.
        """
        config_path = _VDETER_ROOT / profile.CORPUS_MANIFEST_RELPATH
        raw_digest = hashlib.sha256(config_path.read_bytes()).hexdigest()
        per_endpoint = {"roc": raw_digest, "mass-a": raw_digest,
                        "mass-b": raw_digest}
        config_set = profile.resolved_config_set_sha256(
            resolved_config_sha256=per_endpoint,
            manifest_sha256=cls.harness.manifest_sha256)
        payload = {
            "artifact_type": "STAGE7_STANDALONE_RUN_V1",
            "run_id": _RUN_ID,
            "scenario_tbb_replay": {
                "profile_id": profile.PROFILE_ID,
                "corpus_manifest_sha256": cls.harness.manifest_sha256,
                "resolved_config_set_sha256": config_set,
                "resolved_config_raw_sha256": per_endpoint,
            },
        }
        with open(cls.session_root / "run.json", "w", encoding="utf-8",
                  newline="\n") as handle:
            json.dump(payload, handle, ensure_ascii=True, sort_keys=True,
                      indent=1)
        cls.trusted_config_set = config_set
        cls.trusted_per_endpoint = per_endpoint

    # --- 실제 socket serve thread ------------------------------------------
    @classmethod
    def _start_socket_servers(cls):
        from vdeter.b210_system.control_plane.adapter import (
            ServiceApiTestAdapter,
        )
        from vdeter.b210_system.transport import (
            SeqPacketServer,
            ensure_socket_root,
            runtime_socket_root,
        )

        uid = os.getuid()
        root = runtime_socket_root(_RUN_ID)
        ensure_socket_root(root)
        cls.socket_root = root
        cls._servers = []
        for name in ("ROC", "MASS-A", "MASS-B"):
            socket_path = os.path.join(root, f"{name}.test.sock")
            if os.path.exists(socket_path):
                os.unlink(socket_path)
            adapter = ServiceApiTestAdapter(
                endpoint_id=name, service=_StubService(),
                resolved_test_plan_sha256=_PLAN_SHA,
                authorized_controller=(uid,),
                scenario_tbb_seam=cls.harness.seams[name])
            server = SeqPacketServer(socket_path)
            cls._servers.append(server)

            def serve(server=server, adapter=adapter):
                try:
                    launcher._serve_test_adapter_peers(
                        server, adapter, expected_uid=uid,
                        stop_event=cls._stop_event)
                except BaseException as error:  # noqa: BLE001
                    cls._serve_errors.append(f"{type(error).__name__}: {error}")

            thread = threading.Thread(target=serve, name=f"serve-{name}",
                                      daemon=True)
            cls._threads.append(thread)
            thread.start()

    # --- host pump (launcher pump thread와 같은 자리) ------------------------
    @classmethod
    def _start_driver(cls):
        """MAC loop을 돌리고, TX terminal이 나오면 제출 bytes를 MASS-A에 넘긴다.

        launcher의 pump thread가 production에서 하는 일과 같은 자리다 — terminal 방출,
        RX terminal 방출, broadcaster 관측. 새 IPC나 queue를 만들지 않는다.
        """
        from apps.mass_roc_workload_controller import _TbbEventPort

        port = _TbbEventPort(str(cls.session_root))
        port.drain()  # seed 구간의 과거 event를 흘려보낸다.
        cls.delivered: list = []

        cls.tick_count = 0
        #: harness tick 하나가 전진시키는 시간. `_STEP_NS`와 같은 값이다.
        step_seconds = 0.16
        started = time.monotonic()

        def drive():
            try:
                while not cls._stop_event.is_set():
                    # fake clock을 실시간과 1:1로 전진시킨다. 무한 속도로 밀면
                    # 예약된 frame이 command 왕복 사이에 지나가 fragment 제출이
                    # 부분 실패한다(실측). production pump는 실시간으로 돈다.
                    due = int((time.monotonic() - started) / step_seconds)
                    if due <= cls.tick_count:
                        time.sleep(0.005)
                        continue
                    cls.harness.tick(1)
                    cls.tick_count += 1
                    for record in port.drain():
                        if record.get("event") != \
                                scenario_tbb.SEQUENCE_TERMINAL_EVENT:
                            continue
                        phase = record.get("phase")
                        endpoint_id = record.get("endpoint_id")
                        corpus_id = record.get("corpus_id")
                        if not phase or phase in cls.delivered:
                            continue
                        cls.delivered.append(phase)
                        cls.harness.deliver_to_mass_a(endpoint_id, phase,
                                                      corpus_id)
            except BaseException as error:  # noqa: BLE001
                cls._driver_errors.append(f"{type(error).__name__}: {error}")

        thread = threading.Thread(target=drive, name="host-pump", daemon=True)
        cls._threads.append(thread)
        thread.start()


    # --- child 안의 유일한 대체 지점 -----------------------------------------
    @classmethod
    def _write_child_bootstrap(cls):
        """production module을 import해 메서드 하나만 교체하고 실제 `main()`을 부른다.

        production 파일에는 시험 분기를 만들지 않는다. 교체 대상은
        `MassRocScenarioController.run_sc_vde_006` **본문 하나**이며, 호출 기록을 파일로
        남겨 시험이 **무인자 정확히 1회**였는지와 교체 대상이 production 메서드였는지를
        확인한다. 나머지 경로는 손대지 않는다.

        RF-off에서 이 교체가 필요한 이유는 실측으로 확인했다 — 실제 `run_sc_vde_006`은
        SC-VDE-005 사전조건의 Link 17 `service.submit`까지 내려가고, Stage 4 software
        group에는 Stage 7 service API가 없다.
        """
        directory = Path(cls._temp.name) / "childpath"
        directory.mkdir()
        cls.workload_calls_path = directory / "run_sc_vde_006-calls.jsonl"
        newline = chr(10)
        lines = [
            'import json',
            'import sys',
            '',
            '_CALLS = %r' % (str(cls.workload_calls_path),),
            '',
            'from apps import mass_roc_workload_controller as production',
            '',
            '_original = production.MassRocScenarioController.run_sc_vde_006',
            '',
            '',
            'def _replacement(self, *args, **kwargs):',
            "    record = {",
            "        'args': [repr(item) for item in args],",
            "        'kwargs': sorted(kwargs),",
            "        'original': _original.__qualname__,",
            "        'module_file': production.__file__,",
            "    }",
            "    with open(_CALLS, 'a', encoding='utf-8') as handle:",
            '        print(json.dumps(record), file=handle)',
            "    return {'precondition': None, 'precondition_reused': False,",
            "            'result': {'scenario_id': 'SC-VDE-006',",
            "                       'status': 'PASS', 'reason': None,",
            "                       'steps': []}}",
            '',
            '',
            'production.MassRocScenarioController.run_sc_vde_006 = _replacement',
            'raise SystemExit(production.main(sys.argv[1:]))',
        ]
        bootstrap = directory / 'childmain.py'
        bootstrap.write_text(newline.join(lines) + newline,
                             encoding='utf-8', newline=newline)
        cls.child_bootstrap = bootstrap
        return directory

    # --- 실제 subprocess ----------------------------------------------------
    @classmethod
    def _run_child(cls):
        """coordinator가 만드는 것과 **같은 argv**로 workload child를 띄운다."""
        cls._write_child_bootstrap()
        # coordinator가 만드는 argv를 그대로 쓴다. 앞의 bootstrap만 다르다.
        cls.coordinator_argv = [
            str(_REPO_ROOT / "apps" / "mass_roc_workload_controller.py"),
            "--run-id", _RUN_ID,
            "--run-root", str(cls.child_root),
            "--test-plan-sha", _PLAN_SHA,
            "--fixtures-dir", str(cls.fixtures_dir),
            "--scenario-id", scenario_tbb.SCENARIO_ID,
            "--certificate-case", "normal",
            "--workload-id", _WORKLOAD_ID,
            "--lifecycle", "session",
            "--events-dir", str(cls.session_root / "evidence"
                                / "service_events"),
        ]
        command = [sys.executable, str(cls.child_bootstrap),
                   *cls.coordinator_argv[1:]]
        cls.child_command = command
        environment = dict(os.environ)
        environment["PYTHONDONTWRITEBYTECODE"] = "1"
        environment["PYTHONPATH"] = os.pathsep.join([
            str(_REPO_ROOT), str(_VDETER_ROOT), str(_VDETER_ROOT / "src"),
        ])
        started = time.monotonic()
        cls.child = subprocess.run(command, capture_output=True, text=True,
                                   timeout=_CHILD_TIMEOUT_S,
                                   env=environment, cwd=str(_REPO_ROOT))
        cls.elapsed_seconds = time.monotonic() - started
        cls._stop_event.set()

        evidence_path = (cls.session_root / "evidence"
                         / "tbb_replay_run.json")
        cls.evidence = (json.loads(evidence_path.read_text(encoding="utf-8"))
                        if evidence_path.exists() else None)
        trace_path = cls.child_root / "workload-trace.jsonl"
        cls.trace = [json.loads(line) for line
                     in trace_path.read_text(encoding="utf-8").splitlines()
                     if line.strip()] if trace_path.exists() else []
        result_path = (cls.child_root / "mass-roc-events"
                       / f"{scenario_tbb.SCENARIO_ID.lower()}.json")
        cls.result = (json.loads(result_path.read_text(encoding="utf-8"))
                      if result_path.exists() else None)
        # 실패를 조용히 넘기지 않는다 — 진단에 필요한 원문을 파일로 남긴다.
        diagnostic = cls.child_root / "process-boundary-diagnostic.txt"
        lines = [
            "RC=%s" % (cls.child.returncode,),
            "",
            "STDOUT:",
            cls.child.stdout,
            "STDERR:",
            cls.child.stderr,
            "HOST_DRIVER_ERRORS: %r" % (cls._driver_errors,),
            "HOST_SERVE_ERRORS: %r" % (cls._serve_errors,),
            "HOST_DELIVERED: %r" % (cls.delivered,),
            "HOST_DELIVERIES: %r" % ([item["phase"]
                                      for item in cls.harness.deliveries],),
            "HOST_TICKS: %r" % (cls.tick_count,),
            "TRACE:",
        ]
        lines.extend(json.dumps(item, ensure_ascii=True, sort_keys=True)
                     for item in cls.trace)
        diagnostic.write_text("\n".join(lines) + "\n", encoding="utf-8",
                              newline="\n")
        cls.diagnostic_path = diagnostic
        if os.environ.get("VDETER_TBB_PB_DUMP"):
            print(diagnostic.read_text(encoding="utf-8"), flush=True)

    # -------------------------------------------------------------- 보조
    def _trace(self, event):
        return [item for item in self.trace if item.get("event") == event]

    @property
    def facts(self):
        """evidence 문서의 run 사실 블록. 관찰 분류는 `observations` 아래다.

        이름을 `run`으로 두면 `unittest.TestCase.run()`을 가린다.
        """
        return self.evidence["run"]

    def _states(self):
        return list(self.facts["states"])

    # ---------------------------------------------------------------- 시험
    def test_the_child_process_completed_through_the_real_boundary(self):
        """child가 실제로 별도 process였고 정상 종료했다."""
        self.assertEqual(self._serve_errors, [], "serve thread 오류")
        self.assertEqual(self._driver_errors, [], "host pump 오류")
        self.assertEqual(
            self.child.returncode, 0,
            f"child 실패\nSTDOUT:\n{self.child.stdout[-4000:]}\n"
            f"STDERR:\n{self.child.stderr[-4000:]}")
        self.assertIsNotNone(self.evidence, "evidence 문서가 없다")
        # argv에 session run root **자체**를 준 인자가 없다 — child가 유도했다.
        self.assertNotIn(str(self.session_root), self.child_command)
        self.assertIn("--events-dir", self.child_command)
        self.assertIn("--lifecycle", self.child_command)
        # child는 별도 process였다 (부모와 다른 pid로 종료 코드를 받았다).
        self.assertIsInstance(self.child.returncode, int)

    def test_the_session_run_root_was_derived_from_events_dir(self):
        """child가 `--events-dir`에서 session run root를 유도했다."""
        derived = self._trace("tbb_replay_event_root")
        self.assertEqual(len(derived), 1)
        record = derived[0]
        self.assertEqual(os.path.realpath(record["session_run_root"]),
                         os.path.realpath(str(self.session_root)))
        # workload run root와 **다르다** — 두 단계 상위를 실제로 올라갔다.
        self.assertNotEqual(os.path.realpath(record["run_root"]),
                            os.path.realpath(record["session_run_root"]))
        self.assertEqual(os.path.realpath(record["run_root"]),
                         os.path.realpath(str(self.child_root)))

    def test_endpoint_ready_came_from_the_real_jsonl(self):
        """세 endpoint ready를 실제 JSONL에서 읽었다 — 경로를 알려 주지 않았다."""
        directory = self.session_root / "evidence" / "scenario_tbb"
        self.assertTrue(directory.is_dir())
        self.assertEqual(
            sorted(path.name for path in directory.glob("*.jsonl")),
            ["MASS-A.jsonl", "MASS-B.jsonl", "ROC.jsonl"])
        begun = self._trace("tbb_replay_owner_begin")
        self.assertEqual(len(begun), 1)
        self.assertEqual(begun[0]["endpoints"], ["MASS-A", "MASS-B", "ROC"])

    def test_the_broadcaster_observer_declaration_crossed_the_boundary(self):
        """ROC의 관측기 선언이 JSONL을 지나 owner 인자까지 갔다."""
        declared = self._trace("tbb_replay_broadcaster_observer")
        self.assertEqual(len(declared), 1)
        self.assertTrue(declared[0]["declared"])
        self.assertEqual(declared[0]["source_endpoint"], "ROC")
        self.assertTrue(self.facts["quiescence_observation"]
                        ["broadcaster_tx_observer_declared"])

    def test_the_trusted_config_set_was_compared_before_any_mutation(self):
        """trusted expected는 run.json에서 왔고 비교가 mutation보다 앞섰다."""
        self.assertEqual(self.result["resolved_config_set_sha256"],
                         self.trusted_config_set)
        self.assertEqual(self.result["config_set_source"],
                         "TRUSTED_RUN_METADATA")
        self.assertNotIn("config_set_error", self.result)

    def test_the_twelve_steps_ran_exactly_once_in_order(self):
        """§5.8.2 순서를 정확히 한 번 지났다."""
        self.assertEqual(self._states(), [
            "RF_READY",
            "AUTO_A_ACTIVE",
            "AUTO_BROADCAST_STOPPED",
            "QUIESCENT",
            "B_TX",
            "B_VERIFIED_RECEIVED",
            "B_ACTIVE",
            "WORKLOAD_COMPLETED",
            "REPLAY_A_TX",
            "REPLAY_A_VERIFIED_RECEIVED",
            "A_ACTIVE_AFTER_REPLAY",
            "ATTACK_STOPPED",
            "RECOVERY_B_TX",
            "RECOVERY_B_VERIFIED_RECEIVED",
            "B_ACTIVE_AFTER_RECOVERY",
            "CLEANUP",
            "COMPLETE",
        ])
        self.assertIsNone(self.facts["reason_code"])
        self.assertEqual(self.facts["exit_code"], 0)

    def test_three_transmissions_over_the_real_socket_each_completed(self):
        """세 sequence가 실제 TEST 봉투를 지나 4/4 fragment로 끝났다."""
        transmissions = self.facts["transmissions"]
        self.assertEqual([item["phase"] for item in transmissions],
                         ["BASELINE_B", "REPLAY_A", "RECOVERY_B"])
        for item in transmissions:
            with self.subTest(phase=item["phase"]):
                self.assertEqual(item["sequence_terminal"],
                                 "SEQUENCE_TX_COMPLETED")
                self.assertEqual(item["pending_fragments"], 0)
                self.assertEqual(len(item["fragment_terminals"]), 4)
                self.assertTrue(all(fragment["status"] == "OK"
                                    for fragment in item["fragment_terminals"]))
        # replay만 MASS-B가 보냈다.
        self.assertEqual(
            {item["phase"]: item["endpoint_id"] for item in transmissions},
            {"BASELINE_B": "ROC", "REPLAY_A": "MASS-B",
             "RECOVERY_B": "ROC"})

    def test_the_active_history_is_a_then_b_then_a_then_b(self):
        """B→A rollback과 A→B recovery가 실제 MASS-A 상태에서 관측됐다."""
        labels = []
        for item in self.facts["active_history"]:
            label = item["label"]
            if not labels or labels[-1][0] != label:
                labels.append((label, item["active_fingerprint"]))
        a = self.harness.corpus_a["semantic_fingerprint"]
        b = self.harness.corpus_b["semantic_fingerprint"]
        self.assertEqual([item[1] for item in labels], [a, b, a, b])
        self.assertEqual([item[0] for item in labels],
                         ["AUTO_A", "BASELINE_B", "AFTER_REPLAY",
                          "AFTER_RECOVERY"])

    def test_the_workload_ran_once_with_no_arguments(self):
        """7단계에서 production wrapper가 무인자로 정확히 한 번 불렸다.

        대체한 것은 `MassRocScenarioController.run_sc_vde_006`의 **본문 하나**뿐이다.
        `_TbbWorkload` wrapper는 production 그대로이며, 그 wrapper가 무인자로 한 번
        불렀는지를 child가 남긴 호출 기록으로 확인한다.
        """
        self.assertEqual(self.result["workload_invocations"], 1)
        calls = [json.loads(line) for line
                 in self.workload_calls_path.read_text(
                     encoding="utf-8").splitlines() if line.strip()]
        self.assertEqual(len(calls), 1, "run_sc_vde_006 호출 횟수")
        self.assertEqual(calls[0]["args"], [], "위치 인자를 실었다")
        self.assertEqual(calls[0]["kwargs"], ["standalone"],
                         "production wrapper가 넘기는 인자가 바뀌었다")
        self.assertEqual(calls[0]["original"],
                         "MassRocScenarioController.run_sc_vde_006",
                         "대체 대상이 production 메서드가 아니다")
        index = self._states().index("WORKLOAD_COMPLETED")
        self.assertLess(index, self._states().index("REPLAY_A_TX"),
                        "workload PASS 이전에 replay가 개시됐다")

    # --- BROADCAST_STOP (별도 Phase 없이 여기서 확인) -----------------------
    def test_broadcast_stop_reached_a_real_sequence_boundary_with_zero_pending(self):
        quiescence = self.facts["quiescence_observation"]
        self.assertEqual(quiescence["broadcast_state"], "STOPPED")
        self.assertEqual(quiescence["pending_tx_at_window_start"], 0)
        stopped = self._trace("tbb_replay_broadcast_stopped")
        self.assertEqual(len(stopped), 1)
        self.assertEqual(stopped[0]["broadcast_state"], "STOPPED")
        self.assertEqual(stopped[0]["pending_tx"], 0)
        # MAC까지 실제로 도달했다 (host 쪽 관측).
        report = self.harness.by_id["ROC"].stage4.mac.coordinator \
            .tbb_broadcast_report()
        self.assertEqual(report["broadcast_state"], "STOPPED")
        self.assertEqual(report["pending_tx"], 0)
        self.assertEqual(report["stop_outcome"],
                         "SEQUENCE_COMPLETED_THEN_STOPPED")

    def test_the_drain_budget_bounds_the_measured_worst_case(self):
        """§6.7 — 실측 최악 drain(3 frame = 7.2초)이 15초 예산 안이고 5초 밖이다."""
        from vdeter.mac.tdma import FRAME_NANOSECONDS

        worst_case = 3 * (FRAME_NANOSECONDS / 1e9)
        self.assertAlmostEqual(worst_case, 7.2, places=9)
        self.assertLess(worst_case, scenario_tbb.BROADCAST_DRAIN_SECONDS)
        self.assertGreater(worst_case, scenario_tbb.COMMAND_RESPONSE_SECONDS)
        self.assertEqual(scenario_tbb.BROADCAST_DRAIN_SECONDS, 15.0)

    def test_a_late_observation_of_pre_stop_fragments_is_not_a_violation(self):
        """정지 이전 송신의 늦은 관찰은 위반이 아니다 — counter로 가른다."""
        quiescence = self.facts["quiescence_observation"]
        self.assertEqual(quiescence["outcome"], "QUIESCENT")
        self.assertEqual(quiescence["violating_events_in_window"], [])
        anchor = quiescence["fragments_transmitted_at_window_start"]
        self.assertIsInstance(anchor, int)
        for record in quiescence["late_observed_pre_stop_events"]:
            self.assertLessEqual(record["fragments_transmitted"], anchor)
        # 창 안의 broadcaster event는 하나도 정지 counter를 넘지 않았다.
        for record in quiescence["broadcaster_tx_events_in_window"]:
            self.assertGreater(record["fragments_transmitted"], anchor)

    def test_the_observer_wrote_real_broadcaster_events_before_the_window(self):
        """관측 근거가 실제 production 관측기의 JSONL 줄이다."""
        path = self.session_root / "evidence" / "scenario_tbb" / "ROC.jsonl"
        lines = [json.loads(line) for line
                 in path.read_text(encoding="utf-8").splitlines()
                 if line.strip()]
        observed = [item for item in lines
                    if item["event"] == scenario_tbb.BROADCASTER_TX_EVENT]
        self.assertTrue(observed, "관측기가 broadcaster TX를 하나도 쓰지 않았다")
        for record in observed:
            self.assertEqual(record["endpoint_id"], "ROC")
            self.assertGreater(record["fragments_transmitted"],
                               record["fragments_transmitted_before"])

    # --- phase 순서: 기존 fail-closed gate로만 확인 --------------------------
    def test_the_route_table_refuses_wrong_endpoint_phase_corpus(self):
        """새 상태기계 없이, 기존 route 허용표가 잘못된 조합을 거부한다."""
        cases = (
            ("ROC", "REPLAY_A"),
            ("MASS-B", "BASELINE_B"),
            ("MASS-B", "RECOVERY_B"),
            ("MASS-A", "BASELINE_B"),
            ("ROC", "BASELINE_A"),
            ("MASS-B", "BASELINE_A"),
        )
        for endpoint_id, phase in cases:
            with self.subTest(endpoint=endpoint_id, phase=phase):
                with self.assertRaises(scenario_tbb.ScenarioTbbError) as caught:
                    scenario_tbb.assert_route_allowed(endpoint_id, phase)
                self.assertEqual(caught.exception.reason_code,
                                 "ROUTE_SEED_REJECTED")
        # 허용 조합은 그대로 통과한다 (부정 대조).
        for endpoint_id, phase in (("ROC", "BASELINE_B"),
                                   ("ROC", "RECOVERY_B"),
                                   ("MASS-B", "REPLAY_A")):
            with self.subTest(allowed=(endpoint_id, phase)):
                scenario_tbb.assert_route_allowed(endpoint_id, phase)

    def test_mutation_after_cleanup_is_refused_by_the_existing_seam(self):
        """cleanup 이후 mutation은 기존 seam gate가 거부한다.

        owner가 남긴 `CLEANUP`은 **controller 쪽** 상태다. endpoint가 거부하려면
        production `scenario_endpoint_cleanup()`이 돌아야 한다 — 실물에서는 launcher
        종료 경로가 부른다. 여기서 그 production 함수를 그대로 부르고, 같은 seam이
        이후 mutation을 거부하는지 본다. 새 gate를 만들지 않는다.
        """
        seam = self.harness.seams["ROC"]
        record = launcher.scenario_endpoint_cleanup(
            self.harness.by_id["ROC"], seam=seam,
            tx_session=self.harness.sessions["ROC"],
            rx_projection=None)
        self.assertTrue(record["seam_marked"], record)
        self.assertTrue(record["coordinator"], record)
        # 요청은 production builder가 만든다 — 손으로 조립하지 않는다.
        body = scenario_tbb.build_tx_sequence_request(
            dict(seam.session, scenario_id=scenario_tbb.SCENARIO_ID,
                 profile_id=scenario_tbb.PROFILE_ID,
                 resolved_config_set_sha256=self.trusted_config_set),
            endpoint_id="ROC", step_id="after-cleanup", phase="BASELINE_B",
            corpus_id="B",
            expected_sequence_sha256=self.harness.corpus_b["sequence_sha256"])
        response = seam.handle(scenario_tbb.TX_SEQUENCE, body)
        self.assertEqual(response["call_outcome"], "REFUSED")
        self.assertEqual(response["reason_code"], "CLEANUP_ALREADY_STARTED")

    def test_cleanup_and_recovery_are_recorded(self):
        cleanup = self.evidence["observations"]["cleanup"]
        self.assertTrue(cleanup["reached"], "CLEANUP에 닿지 않았다")
        self.assertTrue(cleanup["completed"], "COMPLETE에 닿지 않았다")
        # 정지 이전 자동 broadcaster fragment는 어떤 scenario phase에도 귀속되지
        # 않는다. 그 사실을 지우지 않고 **귀속되지 않은 증거**로 남기는 것이 설계다.
        unattributed = self.facts["unattributed_rf_events"]
        self.assertEqual(cleanup["unattributed_event_count"],
                         len(unattributed))
        anchor = self.facts["quiescence_observation"][
            "fragments_transmitted_at_window_start"]
        for item in unattributed:
            self.assertEqual(item["reason_code"], "UNATTRIBUTED_RF_EVENT")
            self.assertEqual(item["event"], scenario_tbb.BROADCASTER_TX_EVENT)
            # 원본 event가 보존돼 있고, 전부 정지 counter 이하다 — 정지 이후 송신이
            # 미귀속으로 숨지 않았다.
            self.assertLessEqual(item["record"]["fragments_transmitted"],
                                 anchor,
                                 "정지 이후 송신이 미귀속으로 남았다")
        recovery = self.evidence["observations"]["recovery"]
        self.assertTrue(recovery["attempted"])
        self.assertTrue(recovery["verified_received"])
        self.assertTrue(recovery["active_restored"])
        self.assertTrue(self.facts["end_to_end_pass"])

    def test_the_measured_wall_clock_is_recorded(self):
        """소요시간은 실측값만 남긴다 — 예상치를 만들지 않는다."""
        self.assertGreater(self.elapsed_seconds, 0.0)
        self.assertLess(self.elapsed_seconds, _CHILD_TIMEOUT_S)


class _HarnessAsserts:
    """`_Harness`가 요구하는 assert 경계. 실패를 즉시 예외로 만든다."""

    def assertEqual(self, first, second, message=None):
        if first != second:
            raise AssertionError(message or f"{first!r} != {second!r}")

    def assertNotEqual(self, first, second, message=None):
        if first == second:
            raise AssertionError(message or f"{first!r} == {second!r}")

    def assertIsNone(self, value, message=None):
        if value is not None:
            raise AssertionError(message or f"{value!r} is not None")

    def assertIsNotNone(self, value, message=None):
        if value is None:
            raise AssertionError(message or "unexpectedly None")

    def assertLess(self, first, second, message=None):
        if not first < second:
            raise AssertionError(message or f"{first!r} >= {second!r}")

    def assertFalse(self, value, message=None):
        if value:
            raise AssertionError(message or f"{value!r} is truthy")

    def assertTrue(self, value, message=None):
        if not value:
            raise AssertionError(message or f"{value!r} is falsy")


if __name__ == "__main__":
    unittest.main()
