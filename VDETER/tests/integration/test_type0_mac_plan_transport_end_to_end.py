"""v1.11 §12.3 — parent plan 전달 **전체 경계** 반례시험.

한 번의 실행이 다음 경계를 끝까지 통과한다. 중간을 잘라 흉내 내지 않는다.

```text
run_cmd.validate_type0_invocation
  -> owner.prepare_run                  (부모: type0-run.json PREPARED)
  -> run_cmd.build_type0_execution_plan (부모만 plan을 파생)
  -> 기존 run metadata transport        (type0_invocation["execution_plan"])
  -> mass_roc_workload_controller.run_scenarios  실제 Type 0 분기
  -> run_type0_mac_scenario -> owner.execute_attempt
  -> run-local artifact (run.json / verdict.json / events.jsonl)
  -> owner.finalize_run                 (부모: type0-run.json TERMINAL)
```

새 controller·process·thread·queue·polling·IPC 경로를 만들지 않는다. endpoint는
기존 `tests/support/type0_endpoint_child.py` 자식 하나이고, 자식 기동·연결 코드는
`test_type0_mac_straight_line.py`의 것을 그대로 재사용한다. 005/006은 명세가 이미
double로 지정한 층이며 그 double만 둔다 — 나머지는 전부 production이다.

닫는 반례:

- 삭제된 `run_type0_mac` import 오류가 없고 child가 `execute_attempt`를 부른다
- 여섯 plan field가 부모 → child로 exact-equal 전달된다
- 공개 scenario ID ↔ variant mapping이 artifact까지 일치한다
- plan 누락·변조·stale은 Type 0 TX와 artifact 생성 **이전에** fail-closed다
- child 구간에서 원장 byte가 한 번도 바뀌지 않는다 (read 0 / write 0 / lock 0)
- `type0-run.json`의 PREPARED와 TERMINAL은 부모만 기록한다
- close 미확인이면 terminal을 낙관적으로 쓰지 않는다
- Type 0가 아닌 기존 workload 분기는 plan을 받지 않는다

**RF-off 한계 (명시).** B210을 열지 않고 RF를 쓰지 않는다. 이 시험은 결선과 소유권만
판정하며 radio datapath나 RF evidence를 판정하지 않는다.
"""

from __future__ import annotations

import ast
import builtins
import json
import os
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

from apps import mass_roc_workload_controller as child_mod  # noqa: E402
from apps import type0_mac_scenario_controller as owner  # noqa: E402
from apps.standalone import run_cmd  # noqa: E402
from tests.support.type0_runtime_corpus import (  # noqa: E402
    provision_runtime_corpus,
)
from tests.integration.test_type0_mac_straight_line import (  # noqa: E402
    _Child,
    _POSIX_SEQPACKET,
    _skip_reason,
    _trust_store,
)
from vdeter.b210_system.scenarios import type0_mac_profile as profile  # noqa: E402

_BASE = "SC-VDE-006-TYPE0-MAC"
_ATTACK = "SC-VDE-006-TYPE0-MAC-SI1-LIMIT4"
_PLAN_FIELDS = ("run_id", "scenario_id", "scenario_family_id",
                "variant_id", "controller_instance_id", "config_set_sha256")


class _WorkloadDouble:
    """005/006 명시 double + 실제 transport 전달자.

    `_Type0Workload`가 부르는 두 함수만 노출한다. owner가 쓰는 방식은 바꾸지 않는다.
    """

    def __init__(self, transport) -> None:
        self._controller = transport
        self.invocations_005 = 0
        self.invocations_006 = 0

    def run_sc_vde_005(self, *, agents=None):
        self.invocations_005 += 1
        return _Result({"scenario": "SC-VDE-005", "status": "PASS",
                        "steps": []})

    def run_sc_vde_006(self, *, standalone=None, agents=None,
                       precondition=None):
        self.invocations_006 += 1
        return {"result": {"scenario": "SC-VDE-006", "status": "PASS",
                           "steps": [{"name": "006-steering-ack-transfer",
                                      "status": "PASS"}]},
                "precondition_reused": precondition is not None}


class _Result:
    def __init__(self, payload) -> None:
        self._payload = payload

    def to_dict(self):
        return dict(self._payload)


class _GuardedPaths:
    """시험 전용 file-open trap.

    child 구간 동안 **정확히 그 parent lifecycle 파일과 child 상세 파일**을 열면
    즉시 실패한다. production subsystem·IPC를 만들지 않고 이 시험 process 안에서
    `builtins.open`/`os.open`만 감싼다. 경로 비교는 `realpath` exact-equal이며
    접두사 일치를 쓰지 않는다 — 같은 디렉터리의 다른 파일은 건드리지 않는다.
    """

    def __init__(self, *paths) -> None:
        self.guarded = {os.path.realpath(str(item)) for item in paths}
        self.attempts: list = []
        self._open = None
        self._os_open = None

    def _check(self, target) -> None:
        try:
            resolved = os.path.realpath(os.fspath(target))
        except TypeError:          # fd 등 경로가 아닌 인자
            return
        if resolved in self.guarded:
            self.attempts.append(resolved)
            raise AssertionError(
                "child 구간에서 lifecycle/상세 파일을 열었다: %s" % resolved)

    def __enter__(self):
        self._open = builtins.open
        self._os_open = os.open
        trap = self

        def guarded_open(file, *args, **kwargs):
            trap._check(file)
            return trap._open(file, *args, **kwargs)

        def guarded_os_open(path, *args, **kwargs):
            trap._check(path)
            return trap._os_open(path, *args, **kwargs)

        builtins.open = guarded_open
        os.open = guarded_os_open
        return self

    def __exit__(self, *exc_info):
        builtins.open = self._open
        os.open = self._os_open
        return False


def _binding(manifest_sha256: str):
    return {
        "producer_git_head": "a" * 40,
        "installation_sha256": "b" * 64,
        "config_set_sha256": "c" * 64,
        "tbb_manifest_sha256": manifest_sha256,
        "production_semantic_digest": "d" * 64,
    }


@unittest.skipUnless(_POSIX_SEQPACKET, _skip_reason())
class Type0PlanTransportEndToEndTest(unittest.TestCase):
    """실제 call graph를 한 번 끝까지 통과시키고 그 사실만 판정한다."""

    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory(prefix="t0-plan-e2e-")
        work = Path(cls._tmp.name)
        cls.results_root = work / "results"
        cls.results_root.mkdir(parents=True)
        cls.run_id = "type0-run-e2e-baseline"
        # session run root. 실제 coordinator는 child에게 그 아래
        # `workloads/<id>`를 주고 evidence는 session root에 쌓인다.
        cls.run_root = work / cls.run_id
        cls.run_root.mkdir(parents=True)
        cls.workload_root = cls.run_root / "workloads" / "w1"
        cls.workload_root.mkdir(parents=True)
        cls.events_dir = cls.run_root / "evidence" / "service_events"
        cls.events_dir.mkdir(parents=True)
        cls.controller_instance_id = str(uuid.uuid4())

        # v1.13 — 실행 시작 시 만드는 runtime corpus다. 승인 identity를 쓰지 않고
        # 시험 전용 identity로 만들며, 그 identity의 public trust store를 자식에게
        # 준다. 저장소 trust 자료와 승인 개인키는 건드리지 않는다.
        cls.corpus = provision_runtime_corpus(
            cls.run_root, identity_root=work / "identity")
        cls.manifest_sha256 = cls.corpus["manifest_sha256"]

        # --- 1) 공개 실행 계약 (production) -----------------------------
        cls.invocation = run_cmd.validate_type0_invocation(
            requested_ids=[_BASE],
            run_id=cls.run_id, tbb_plan_path=None)
        cls.invocation["controller_instance_id"] = cls.controller_instance_id

        # --- 2) 실제 자식 기동 (resolved config를 endpoint가 만든다) -----
        cls.child = _Child(run_id=cls.run_id, run_root=cls.run_root,
                           controller_instance_id=cls.controller_instance_id,
                           work_dir=work,
                           trust_store=cls.corpus["identity"]["trust_store"])
        cls.negative = {}
        cls.payload = None
        cls.closed = None
        cls.opened = None
        try:
            cls.ready = cls.child.await_ready()
            transport = cls.child.connect()
            cls.workload = _WorkloadDouble(transport)

            # --- 3) 실제 관측 config에서 config-set digest (§7.3 정의) ---
            observed = {name.lower(): record["resolved_config_sha256"]
                        for name, record in cls.ready.items()}
            config_set = profile.resolved_config_set_sha256(
                resolved_config_sha256=observed,
                manifest_sha256=cls.manifest_sha256)
            cls.binding = _binding(cls.manifest_sha256)
            cls.binding["config_set_sha256"] = config_set
            # v1.13 — 안전 창과 예산은 이 run이 만든 corpus에서 온다. 예산 블록
            # 모양은 production이 소유한다 (고정 13 h는 폐기된 v1.12 정책이다).
            cls.binding["safe_until_utc_seconds"] =                 cls.corpus["safe_until_utc_seconds"]
            cls.binding["required_seconds"] = cls.corpus["required_seconds"]
            cls.binding["runtime_budget"] = owner.runtime_budget_block(
                cls.corpus, manifest_sha256=cls.manifest_sha256)

            # --- 4) 부모 prepare_run + context 파생 (production) ---------
            cls.opened = owner.prepare_run(
                run_root=str(cls.run_root), run_id=cls.run_id,
                scenario_id=cls.invocation["scenario_id"],
                binding=dict(cls.binding),
                controller_instance_id=cls.controller_instance_id)
            cls.plan = run_cmd.build_type0_execution_plan(cls.opened,
                                                          cls.invocation)

            # parent가 실제로 쓰는 모양 그대로다 — 결속 6항은 `run_binding`
            # 아래에 있고 최상위에는 실행 결속만 있다 (run_cmd).
            cls.transported = dict(cls.invocation)
            cls.transported["execution_plan"] = dict(cls.plan)
            cls.transported["controller_instance_id"] = \
                cls.controller_instance_id
            cls.transported["run_binding"] = dict(cls.binding)
            # child는 이 파일에서 invocation을 읽는다 (production fallback 경로).
            # production `run.json`처럼 이 root identity의 공개 결속도 싣는다 — verifier가
            # 보존 인증서와 대조한다.
            (cls.run_root / "run.json").write_text(
                json.dumps({"scenario_type0_mac": cls.transported,
                            "identity_fingerprint":
                                cls.corpus["identity"]["fingerprint_hex"],
                            "identity_certificate_sha256":
                                cls.corpus["identity"]["certificate_sha256"]},
                           sort_keys=True), encoding="utf-8")

            # 감시 대상은 parent 단독 lifecycle 파일과 child 상세 파일이다.
            cls.ledger_path = cls.run_root / owner.RUN_DOCUMENT_NAME
            cls.lock_path = cls.run_root / owner.RUN_DETAIL_NAME
            cls.ledger_before_child = cls.ledger_path.read_bytes()

            # 4a) plan이 깨진 경우는 artifact 이전에 멈춘다.
            cls.negative = cls._collect_negative_cases()
            cls.artifact_absent_after_negatives = not (
                cls.run_root / owner.RUN_DETAIL_NAME).exists()

            # 4b) 정상 경로 한 번 — file-open trap을 건 채로 돈다. child가 원장
            #     이나 writer lock 파일을 열면 여기서 즉시 실패한다.
            cls.trap = _GuardedPaths(cls.ledger_path, cls.lock_path)
            with cls.trap:
                # production 호출 모양: run-root는 workload 하위, events-dir로
                # session root를 되찾고, invocation은 run metadata에서 읽는다.
                cls.payload = child_mod.run_scenarios(
                    cls.workload, _BASE, None, trace=None,
                    run_root=str(cls.workload_root), run_id=cls.run_id,
                    events_dir=str(cls.events_dir))[_BASE]
        finally:
            cls.ledger_after_child = cls.ledger_path.read_bytes()
            cls.child.close()

        # --- 5) 부모 finalize_run / TERMINAL ----------------------------
        verdict = (cls.payload or {}).get("verdict") or {}
        cls.closed = owner.finalize_run(
            cls.opened, device_close_confirmed=True,
            open_wall_clock_seconds=30.0, verdict=verdict,
            cleanup_terminal=(cls.payload or {}).get("cleanup_terminal"))

    @classmethod
    def tearDownClass(cls):
        try:
            lock = (cls.opened or {}).get("lock")
            if lock is not None:
                lock.release()
        except Exception:  # pragma: no cover - 이미 놓았으면 무시
            pass
        cls._tmp.cleanup()

    @classmethod
    def _collect_negative_cases(cls) -> dict:
        """plan 누락·변조·stale을 실제 child 분기에 먹여 본다."""

        cases = {
            "missing": None,
            "incomplete": dict(cls.plan, variant_id=None),
            "wrong_family": dict(cls.plan, scenario_family_id="SC-VDE-006"),
            "stale_variant": dict(cls.plan, variant_id="si1-limit4"),
        }
        captured = {}
        for name, broken in cases.items():
            payload = dict(cls.transported)
            if broken is None:
                payload.pop("execution_plan", None)
            else:
                payload["execution_plan"] = broken
            try:
                child_mod.run_scenarios(
                    cls.workload, _BASE, None, trace=None,
                    run_root=str(cls.workload_root), run_id=cls.run_id,
                    events_dir=str(cls.events_dir),
                    type0_invocation=payload)
            except Exception as error:  # noqa: BLE001 - 종류를 그대로 본다
                captured[name] = (type(error).__name__, str(error),
                                  getattr(error, "reason_code", None))
            else:
                captured[name] = None
        return captured

    # ------------------------------------------------- 삭제된 symbol 부재
    def test_the_whole_boundary_ran_without_the_deleted_helper(self):
        self.assertIsNotNone(self.payload, "정상 경로가 끝까지 가지 못했다")
        self.assertFalse(hasattr(owner, "run_type0_mac"))
        source = (_REPO_ROOT / "apps"
                  / "mass_roc_workload_controller.py").read_text(
                      encoding="utf-8")
        tree = ast.parse(source)
        imported = {alias.name for node in ast.walk(tree)
                    if isinstance(node, ast.ImportFrom)
                    and (node.module or "").endswith(
                        "type0_mac_scenario_controller")
                    for alias in node.names}
        self.assertIn("execute_attempt", imported)
        self.assertNotIn("run_type0_mac", imported)

    # -------------------------------------------------- 여섯 field 전달
    def test_the_six_plan_fields_arrived_exact_equal(self):
        carried = self.payload["execution_plan"]
        self.assertEqual(set(_PLAN_FIELDS), set(carried))
        self.assertEqual(self.plan, carried)
        for name in _PLAN_FIELDS:
            with self.subTest(field=name):
                self.assertEqual(self.plan[name], carried[name])

    def test_the_child_received_no_lock_ledger_or_writer_path(self):
        for banned in ("lock", "ledger", "intent", "results_root",
                       "device_close_confirmed"):
            with self.subTest(field=banned):
                self.assertNotIn(banned, self.payload["execution_plan"])

    # --------------------------------------------- public ID ↔ variant
    def test_the_artifact_carries_the_public_id_and_its_variant(self):
        document = json.loads(
            (self.run_root / owner.RUN_DETAIL_NAME).read_text(
                encoding="utf-8"))
        self.assertEqual(_BASE, document["scenario_id"])
        self.assertEqual(_BASE, document["scenario_family_id"])
        self.assertEqual("baseline", document["variant_id"])
        self.assertEqual(_BASE, document["scenario_family_id"])
        self.assertEqual(self.run_id, document["run_id"])
        self.assertEqual(_BASE, self.payload["result"]["scenario_id"])
        self.assertEqual(_BASE, self.payload["result"]["scenario_family_id"])

    # ------------------------------------------------- plan fail-closed
    def test_a_missing_or_tampered_plan_fails_closed_before_the_artifact(self):
        for name, expected in (("missing", "TYPE0_EXECUTION_PLAN_MISSING"),
                               ("incomplete",
                                "TYPE0_EXECUTION_PLAN_INCOMPLETE"),
                               ("wrong_family",
                                "TYPE0_EXECUTION_PLAN_INVALID")):
            with self.subTest(case=name):
                captured = self.negative[name]
                self.assertIsNotNone(captured, f"{name}이 통과해 버렸다")
                self.assertIn(expected, captured[1])

    def test_a_stale_variant_is_refused_before_any_endpoint_command(self):
        """plan의 variant가 invocation과 다르면 **plan 결속 단계**에서 멈춘다.

        예전에는 owner의 ID↔variant 검사(`SCENARIO_VARIANT_MISMATCH`)가 잡았다.
        지금은 child가 plan 여섯 값을 invocation과 묶으면서 더 이른 지점, 즉
        manifest 읽기·ready 대기·endpoint command 이전에 거부한다. owner의 자체
        검사는 그대로 있고 계약시험
        (`test_type0_mac_parent_plan_transport.py::…variant_mismatch`)이 덮는다.
        """

        captured = self.negative["stale_variant"]
        self.assertIsNotNone(captured, "stale variant가 통과해 버렸다")
        self.assertEqual("RuntimeError", captured[0])
        self.assertIn("TYPE0_EXECUTION_PLAN_INVALID", captured[1])
        self.assertIn("variant_id", captured[1])

    def test_no_artifact_was_written_by_any_refused_plan(self):
        self.assertTrue(self.artifact_absent_after_negatives,
                        "거부된 plan이 run artifact를 남겼다")

    # -------------------------------------------------- child write 0
    def test_no_ledger_write_happened_while_the_child_ran(self):
        """byte-identical은 **write 0의 동적 증거로만** 쓴다.

        같은 byte라는 사실은 "읽지 않았다"를 뜻하지 않는다. read 0은 아래 trap과
        transport/AST 증거가 따로 닫는다.
        """

        self.assertEqual(self.ledger_before_child, self.ledger_after_child)

    # --------------------------------------------------- child read 0
    def test_no_ledger_or_lock_file_was_opened_by_the_child(self):
        """동적 부정 대조 — child 구간에 원장/lock 파일 open 시도가 0건이다."""

        self.assertEqual([], self.trap.attempts)
        self.assertEqual(
            {os.path.realpath(str(self.ledger_path)),
             os.path.realpath(str(self.lock_path))},
            self.trap.guarded)

    def test_the_trap_actually_fires_on_a_real_ledger_read(self):
        """양성 대조 — trap이 비어 있는 감시자가 아님을 확인한다."""

        trap = _GuardedPaths(self.ledger_path, self.lock_path)
        with trap:
            with self.assertRaises(AssertionError):
                open(str(self.ledger_path), "rb").close()
            with self.assertRaises(AssertionError):
                os.open(str(self.lock_path), os.O_RDONLY)
            # 같은 디렉터리의 다른 파일은 통과해야 한다 — 접두사 감시가 아니다.
            sibling = self.run_root / "verdict.json"
            self.assertTrue(sibling.is_file(), sibling)
            with open(str(sibling), "rb") as handle:
                self.assertTrue(handle.read())
        self.assertEqual(2, len(trap.attempts))

    def test_no_lifecycle_path_or_object_reached_the_child(self):
        """read 0의 나머지 근거 — child가 lifecycle 파일 위치를 모른다."""

        serialized = json.dumps(self.transported, default=str)
        for needle in (str(self.ledger_path), owner.RUN_DOCUMENT_NAME):
            with self.subTest(needle=needle):
                self.assertNotIn(needle, serialized)
        for key in ("lock", "ledger", "intent", "results_root",
                    "lifecycle_path", "acceptance_id"):
            with self.subTest(key=key):
                self.assertNotIn(key, self.transported)
                self.assertNotIn(key, self.payload["execution_plan"])

    def test_only_the_parent_wrote_prepared_then_terminal(self):
        document = json.loads(
            self.ledger_path.read_text(encoding="utf-8"))
        self.assertEqual(owner.TERMINAL, document["run_status"])
        self.assertEqual(_BASE, document["scenario_id"])
        self.assertEqual(_BASE, document["scenario_family_id"])
        self.assertEqual(self.run_id, document["run_id"])
        self.assertTrue(document["device_close_confirmed"])
        self.assertIsNotNone(self.closed["terminal"])
        # child 구간에서는 PREPARED 그대로였다 (byte-identical).
        prepared = json.loads(self.ledger_before_child.decode("utf-8"))
        self.assertEqual(owner.PREPARED, prepared["run_status"])

    def test_the_child_module_never_names_a_ledger_or_lock_symbol(self):
        source = (_REPO_ROOT / "apps"
                  / "mass_roc_workload_controller.py").read_text(
                      encoding="utf-8")
        for symbol in ("Type0AcceptanceLedger", "Type0WriterLock",
                       "prepare_run", "finalize_run", "append_open_intent",
                       "append_terminal", "read_ledger", "derive_ledger_state",
                       "next_variant", "plan_attempt"):
            with self.subTest(symbol=symbol):
                self.assertNotIn(symbol, source)
                self.assertFalse(hasattr(child_mod, symbol))

    # ------------------------------------------------- cleanup·close 계약
    def test_close_without_device_confirmation_writes_no_terminal(self):
        run_root = Path(self._tmp.name) / "run-unconfirmed"
        run_root.mkdir(parents=True, exist_ok=True)
        opened = owner.prepare_run(
            run_root=str(run_root), run_id="type0-run-unconfirmed",
            scenario_id=_BASE, binding=dict(self.binding),
            controller_instance_id="c" * 36)
        closed = owner.finalize_run(
            opened, device_close_confirmed=False,
            open_wall_clock_seconds=1.0,
            verdict={"exit_code": 0, "evidence_status": "VALID"},
            cleanup_terminal="PASS")
        self.assertIsNone(closed["terminal"])
        self.assertEqual("DEVICE_CLOSE_UNCONFIRMED", closed["reason_code"])
        # PREPARED만 남는다 — 그 run 하나가 INCOMPLETE다.
        self.assertEqual(owner.PREPARED, owner.read_run_status(run_root))

    # --------------------------------------- Type 0가 아닌 경로 불변
    def test_only_the_type0_branch_receives_the_plan(self):
        tree = ast.parse((_REPO_ROOT / "apps"
                          / "mass_roc_workload_controller.py").read_text(
                              encoding="utf-8"))
        function = next(node for node in ast.walk(tree)
                        if isinstance(node, ast.FunctionDef)
                        and node.name == "run_scenarios")
        passing = [node for node in ast.walk(function)
                   if isinstance(node, ast.Call)
                   and any(keyword.arg == "type0_invocation"
                           for keyword in node.keywords)]
        self.assertEqual(1, len(passing))
        self.assertEqual("run_type0_mac_scenario",
                         getattr(passing[0].func, "id", None))

    def test_the_independent_verifier_accepts_this_real_artifact_tree(self):
        """합성 fixture가 아니라 **이 실행이 실제로 남긴** artifact를 판정한다.

        runtime corpus도 그 자리에 있으므로 `verify_run_corpus`가 raw bytes에서
        manifest·fragment·서명자·canonical allowlist를 다시 계산한다.
        """

        import importlib.util

        spec = importlib.util.spec_from_file_location(
            "_verify_e2e", _VDETER_ROOT / "tools" / "type0_mac_verify.py")
        verify = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(verify)
        result = verify.verify_run(self.run_root)
        codes = {item["code"] for item in result["findings"]}
        # 이 층에 없는 것(005/006 실제 통과, downstream isolation)은 verifier가
        # 그대로 드러내야 한다 — 숨기지 않는다.
        allowed = {"SC_VDE_005_NOT_PASS", "EVIDENCE_INCOMPLETE",
                   "TARGET_EFFECT_DISAGREES_WITH_PRODUCER"}
        self.assertEqual(set(), codes - allowed,
                         f"예상 밖 verifier finding: {result['findings']}")
        # 결속·정체성·corpus는 이 실행에서 실제로 맞아야 한다.
        for banned in ("RUN_BINDING_CHILD_MISMATCH", "BRINGUP_BINDING_MISMATCH",
                       "RUN_IDENTITY_MISMATCH", "RUNTIME_CORPUS_MANIFEST_MISSING",
                       "RUNTIME_CORPUS_ALLOWLIST_MISMATCH",
                       "RUNTIME_CORPUS_CANONICAL_NOT_IN_ALLOWLIST"):
            self.assertNotIn(banned, codes)

    def test_the_workload_double_was_used_exactly_once_each(self):
        self.assertEqual(1, self.workload.invocations_005)
        self.assertEqual(1, self.workload.invocations_006)
        self.assertEqual({"sc_vde_005": 1, "sc_vde_006": 1},
                         self.payload["workload_invocations"])


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
