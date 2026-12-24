"""외부 검토 P0 반례시험 — 소유권·결선 결함이 실제로 닫혔는지 (v1.7).

각 시험은 **수정 전이라면 실패**하는 반례다.

- P0-1 acceptance lifecycle 소유권: 부모가 open 전에 lock·OPEN_INTENT를 소유하고,
  child는 원장·lock에 손대지 않으며, TERMINAL은 close 확인 뒤에만 실제 open→close
  wall clock으로 기록된다. `safe_until` 누락은 fallback 없이 fail-closed다.
- P0-2 controlled B 결선: Type 0 profile에서 ROC만 bring-up TX session을 받는다.
- P0-3 ready/binding: ready record가 결속을 모두 싣고 seam이
  `controller_instance_id`를 실제로 검사한다.
- P0-5 cleanup: Type 0 seam이 cleanup에서 폐기되고 RX staging이 꺼진다.
- 부가: event port 미결선 fail-closed, TX terminal의 request/digest 결속,
  RX window의 raw `run_id` 대조.
"""

from __future__ import annotations

import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path

_VDETER_ROOT = Path(__file__).resolve().parents[2]
_REPO_ROOT = _VDETER_ROOT.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from apps import type0_mac_scenario_controller as owner  # noqa: E402
from apps.standalone import runtime_corpus as _runtime_corpus
from vdeter.b210_system.control_plane import scenario_type0 as seam_module  # noqa: E402
from vdeter.b210_system.scenarios import type0_mac_profile as profile  # noqa: E402

_ACCEPTANCE = "3f2504e0-4f89-41d3-9a0c-0305e82c3301"
_RUN = "type0-run-001"
_SCENARIO = "SC-VDE-006-TYPE0-MAC"
_CONTROLLER = "controller-instance-1"

_BINDING = {
    "producer_git_head": "a" * 40,
    "installation_sha256": "b" * 64,
    "config_set_sha256": "c" * 64,
    "tbb_manifest_sha256": "d" * 64,
    "production_semantic_digest": "f" * 64,
    "safe_until_utc_seconds": 1_700_000_000.0 + 13 * 3600,
    "required_seconds": _runtime_corpus.budget_seconds(1)["required_seconds"],
}


def _load_launcher():
    path = _VDETER_ROOT / "apps" / "endpoint_launcher.py"
    spec = importlib.util.spec_from_file_location(
        "endpoint_launcher_for_p0_tests", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


launcher = _load_launcher()


class RunLocalOwnershipTest(unittest.TestCase):
    """P0-1 — 부모가 장치 open 전/후를 소유한다 (v1.12 run-local).

    campaign 원장·전역 lock이 없다. 부모가 `type0-run.json`을 PREPARED로 쓴 뒤에만
    장치를 열고, cleanup·device close 확인 뒤 TERMINAL로 닫는다.
    """

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.run_root = Path(self.tmp.name) / "run"
        self.run_root.mkdir(parents=True)

    def _prepare(self, **overrides):
        kwargs = {
            "run_root": str(self.run_root),
            "run_id": _RUN,
            "scenario_id": "SC-VDE-006-TYPE0-MAC",
            "binding": dict(_BINDING),
            "controller_instance_id": _CONTROLLER,
            "now_utc_seconds": 1_700_000_000.0,
        }
        kwargs.update(overrides)
        return owner.prepare_run(**kwargs)

    def test_prepared_is_durable_before_any_open(self):
        prepared = self._prepare()
        self.assertTrue(prepared["may_open"])
        self.assertEqual(owner.PREPARED, owner.read_run_status(self.run_root))
        document = json.loads(
            (self.run_root / owner.RUN_DOCUMENT_NAME).read_text(
                encoding="utf-8"))
        self.assertEqual(owner.PREPARED, document["run_status"])
        self.assertEqual(owner.RUN_ARTIFACT, document["artifact_type"])
        # 전역 lock 객체는 존재하지 않는다.
        self.assertNotIn("lock", prepared)
        self.assertNotIn("ledger", prepared)

    def test_missing_safe_until_is_fail_closed_with_zero_opens(self):
        binding = dict(_BINDING)
        binding.pop("safe_until_utc_seconds")
        with self.assertRaises(owner.Type0ScenarioError) as caught:
            self._prepare(binding=binding)
        self.assertEqual("SAFE_WINDOW_UNAVAILABLE",
                         caught.exception.reason_code)
        # PREPARED 문서가 없다 = 장치 open 0건.
        self.assertIsNone(owner.read_run_status(self.run_root))

    def test_short_safe_window_prepares_but_forbids_open(self):
        binding = dict(_BINDING)
        binding["safe_until_utc_seconds"] = 1_700_000_000.0 + 3600
        prepared = self._prepare(binding=binding)
        self.assertFalse(prepared["may_open"])
        self.assertEqual(owner.PREPARED, owner.read_run_status(self.run_root))

    def test_terminal_records_the_real_open_to_close_wall_clock(self):
        prepared = self._prepare()
        closed = owner.finalize_run(
            prepared, device_close_confirmed=True,
            open_wall_clock_seconds=1234.5,
            verdict={"exit_code": 0, "evidence_status": "VALID"},
            cleanup_terminal="PASS")
        self.assertEqual(1234.5,
                         closed["terminal"]["open_wall_clock_seconds"])
        self.assertEqual(owner.TERMINAL, owner.read_run_status(self.run_root))

    def test_the_run_local_binding_is_recorded_in_full(self):
        prepared = self._prepare()
        document = json.loads(
            (self.run_root / owner.RUN_DOCUMENT_NAME).read_text(
                encoding="utf-8"))
        binding = document["producer_binding"]
        for name in owner.BINDING_FIELDS:
            with self.subTest(field=name):
                self.assertEqual(_BINDING[name], binding[name])

    def test_the_owner_has_no_campaign_lifecycle_symbol(self):
        for symbol in ("open_attempt", "close_attempt",
                       "close_unopened_attempt", "Type0AcceptanceLedger",
                       "Type0WriterLock", "read_ledger"):
            with self.subTest(symbol=symbol):
                self.assertFalse(hasattr(owner, symbol))


class BringupTxSessionTest(unittest.TestCase):
    """P0-2 — Type 0 profile에서 ROC만 controlled B session을 받는다."""

    class _Resolved:
        def __init__(self, *, type0=True):
            self.type0_profile_id = profile.PROFILE_ID if type0 else ""
            self.scenario_profile_id = ""
            self.type0_tbb_manifest_sha256 = None

    def test_tbb_builder_still_returns_none_for_type0(self):
        # 이것이 결함의 근거였다 — TBB builder는 Type 0에서 항상 None이다.
        self.assertIsNone(launcher.build_scenario_tx_session(
            endpoint_id="ROC", endpoint=object(),
            resolved=self._Resolved(), run_root=None))

    def test_type0_builder_is_roc_only(self):
        for endpoint_id in ("MASS-A", "MASS-B"):
            with self.subTest(endpoint=endpoint_id):
                self.assertIsNone(
                    launcher.build_scenario_type0_bringup_tx_session(
                        endpoint_id=endpoint_id, endpoint=object(),
                        resolved=self._Resolved(), run_root=None))

    def test_type0_builder_is_inactive_outside_the_profile(self):
        self.assertIsNone(launcher.build_scenario_type0_bringup_tx_session(
            endpoint_id="ROC", endpoint=object(),
            resolved=self._Resolved(type0=False), run_root=None))

    def test_bringup_tx_b_is_fixed_to_baseline_b(self):
        import ast
        import inspect

        source = inspect.getsource(launcher._scenario_type0_bringup_tx_b)
        tree = ast.parse(source)
        literals = {node.value for node in ast.walk(tree)
                    if isinstance(node, ast.Constant)
                    and isinstance(node.value, str)}
        self.assertIn("BASELINE_B", literals)
        for forbidden in ("REPLAY_A", "RECOVERY_B"):
            self.assertNotIn(forbidden, literals)


class ReadyBindingTest(unittest.TestCase):
    """P0-3 — ready record와 controller instance 결속."""

    def test_binding_carries_controller_instance_when_given(self):
        with tempfile.TemporaryDirectory() as tmp:
            config = Path(tmp) / "roc.toml"
            config.write_bytes(b"x = 1\n")
            binding = launcher.type0_session_binding(
                run_id=_RUN, scenario_id=_SCENARIO, session_generation=7,
                config_path=str(config), tbb_manifest_sha256="d" * 64,
                controller_instance_id=_CONTROLLER)
        self.assertEqual(_CONTROLLER, binding["controller_instance_id"])
        self.assertEqual(_SCENARIO, binding["scenario_id"])
        self.assertEqual(profile.SCENARIO_ID,
                         binding["scenario_family_id"])

    def test_seam_actually_rejects_a_foreign_controller_instance(self):
        # 결속이 session에 실려야 seam이 검사한다. 없으면 조용히 통과했다.
        session = {
            "scenario_id": _SCENARIO,
            "scenario_family_id": profile.SCENARIO_ID, "run_id": _RUN,
            "controller_instance_id": _CONTROLLER,
            "endpoint_instance_id": "mass-a-instance", "session_generation": 7,
            "resolved_config_sha256": "11" * 32,
            "tbb_manifest_sha256": "d" * 64,
        }
        calls = []
        seam = seam_module.ScenarioType0Seam(
            endpoint_id="MASS-A", session=session, monotonic=lambda: 0,
            snapshot=lambda body: calls.append(body) or {})
        body = seam_module.build_snapshot_request(
            dict(session, resolved_config_set_sha256="cc" * 32),
            endpoint_id="MASS-A", query_id="q1")
        body["controller_instance_id"] = "someone-else"
        response = seam.handle(seam_module.SNAPSHOT, body)
        self.assertEqual("REFUSED", response["call_outcome"])
        self.assertEqual("STALE_CONTROLLER_INSTANCE", response["reason_code"])
        self.assertEqual([], calls)

    def test_ready_record_carries_every_binding_field(self):
        with tempfile.TemporaryDirectory() as tmp:
            config = Path(tmp) / "roc.toml"
            config.write_bytes(b"x = 1\n")
            binding = launcher.type0_session_binding(
                run_id=_RUN, scenario_id=_SCENARIO, session_generation=7,
                config_path=str(config), tbb_manifest_sha256="d" * 64,
                controller_instance_id=_CONTROLLER)
            seam = seam_module.ScenarioType0Seam(
                endpoint_id="ROC", session=binding, monotonic=lambda: 0)
            record = launcher.scenario_type0_emit_endpoint_ready(
                tmp, "ROC", seam)
            self.assertIsNotNone(record)
            path = Path(tmp) / "evidence" / "scenario_type0" / "ROC.jsonl"
            written = json.loads(path.read_text(encoding="utf-8").strip())
        for field in ("scenario_id", "scenario_family_id", "run_id",
                      "controller_instance_id", "endpoint_instance_id",
                      "session_generation", "resolved_config_sha256",
                      "tbb_manifest_sha256"):
            self.assertIsNotNone(written.get(field), field)
        self.assertEqual("TYPE0_ENDPOINT_READY", written["event"])
        # endpoint가 모르는 config-set digest는 주장하지 않는다.
        self.assertNotIn("resolved_config_set_sha256", written)


class CleanupWiringTest(unittest.TestCase):
    """P0-5 — Type 0 seam이 실제 cleanup에 전달된다."""

    class _Coordinator:
        def __init__(self):
            self.rx_enabled = True
            self.rx_cleared = False
            self.tx_cleared = False

        def set_scenario_rx_enabled(self, value):
            self.rx_enabled = value

        def clear_scenario_rx(self):
            self.rx_cleared = True
            return True

        def clear_scenario_tx(self):
            self.tx_cleared = True
            return True

    def test_cleanup_marks_the_seam_and_disables_rx_staging(self):
        coordinator = self._Coordinator()

        class _Stage4:
            lock = __import__("threading").RLock()

            class mac:
                pass

        endpoint = type("E", (), {})()
        stage4 = _Stage4()
        stage4.mac = coordinator
        endpoint.stage4 = stage4

        seam = seam_module.ScenarioType0Seam(
            endpoint_id="MASS-A", session={}, monotonic=lambda: 0)
        outcome = launcher.scenario_type0_endpoint_cleanup(
            endpoint, seam=seam)
        self.assertTrue(outcome["seam_marked"])
        self.assertTrue(outcome["cleaned_up"])
        self.assertFalse(coordinator.rx_enabled)
        self.assertTrue(coordinator.rx_cleared)
        self.assertTrue(seam.cleaned_up)

    def test_launcher_shutdown_passes_the_type0_seam(self):
        source = (_VDETER_ROOT / "apps" / "endpoint_launcher.py").read_text(
            encoding="utf-8")
        shutdown = source.split("scenario cleanup은 **pump thread가 멈춘 뒤**")[1]
        self.assertIn("scenario_type0_endpoint_cleanup", shutdown)
        self.assertIn("_scenario_type0_seam", shutdown)


class ObservationBindingTest(unittest.TestCase):
    """부가 지적 — event port·TX terminal·RX run_id 결속."""

    def test_window_rejects_a_foreign_run_id(self):
        window = seam_module.Type0ObservationWindow(
            window_id="w1", run_id=_RUN, controller_instance_id=_CONTROLLER,
            endpoint_instance_id="mass-a-instance", session_generation=7,
            variant_id="si1-limit4",
            expected_packet_sha256=(
                profile.EXPECTED_PACKET_SHA256["si1-limit4"]),
            opening_watermark=0)
        window.bind_tx(
            tx_request_id="tx-1",
            tx_packet_sha256=profile.EXPECTED_PACKET_SHA256["si1-limit4"],
            tx_slot_start_utc_ns=1_000, tx_slot_end_utc_ns=2_000,
            tx_mapping_uncertainty_ns=0, tx_clock_target_id="utc-1",
            tx_bridge_generation=4)
        event = {
            "event_sequence": 1, "run_id": "some-other-run",
            "endpoint_instance_id": "mass-a-instance", "session_generation": 7,
            "packet_sha256": profile.EXPECTED_PACKET_SHA256["si1-limit4"],
            "received_at_utc_ns": 1_500, "rx_clock_target_id": "utc-1",
            "rx_bridge_generation": 4, "rx_mapping_uncertainty_ns": 0,
        }
        self.assertEqual("UNATTRIBUTED", window.offer(event))
        self.assertEqual("RUN_ID_MISMATCH",
                         window.evidence()["unattributed"][0]["reason"])

    def test_execute_attempt_fails_closed_without_an_event_port(self):
        with self.assertRaises(owner.Type0ScenarioError) as caught:
            owner.execute_attempt(
                client=None, workload=None, event_port=None, run_root=None,
                run_id=_RUN,
                variant_id="si1-limit4", binding=dict(_BINDING),
                endpoint_sessions={}, controller_instance_id=_CONTROLLER,
                expected_packet_sha256={}, sequence_sha256_b="0" * 64,
                git_head="a" * 40)
        self.assertEqual("EVENT_PORT_UNAVAILABLE",
                         caught.exception.reason_code)

    def test_tx_terminal_must_bind_to_this_request_and_digest(self):
        import ast
        import inspect
        import textwrap

        source = textwrap.dedent(inspect.getsource(
            owner.Type0MacScenarioController.await_tx_terminal))
        literals = {node.value for node in ast.walk(ast.parse(source))
                    if isinstance(node, ast.Constant)
                    and isinstance(node.value, str)}
        self.assertIn("TYPE0_TX_TERMINAL_UNBOUND", literals)
        self.assertIn("tx_request_id", literals)
        self.assertIn("packet_sha256", literals)

    def test_quiescence_is_not_asserted_from_pending_tx_alone(self):
        import ast
        import inspect
        import textwrap

        source = textwrap.dedent(inspect.getsource(
            owner.Type0MacScenarioController._confirm_quiescence))
        literals = {node.value for node in ast.walk(ast.parse(source))
                    if isinstance(node, ast.Constant)
                    and isinstance(node.value, str)}
        self.assertIn("QUIESCENCE_VIOLATED", literals)
        self.assertIn("BROADCAST_STOP_NOT_AT_SEQUENCE_BOUNDARY", literals)
        self.assertIn("fragments_transmitted", literals)


class EventsJsonlTest(unittest.TestCase):
    """P0-6 일부 — `events.jsonl`이 실제로 생성된다 (§12.3)."""

    def test_events_jsonl_is_written_with_raw_bodies(self):
        run = owner.Type0MacRun(
            run_id=_RUN, variant_id="si1-limit4",
            public_scenario_id="SC-VDE-006-TYPE0-MAC-SI1-LIMIT4")
        run.tx_accepted = {"tx_request_id": "tx-1", "packet_sha256": "a" * 64}
        run.tx_terminal = {"status": "OK", "tx_request_id": "tx-1"}
        run.rx_applied = {"packet_sha256": "a" * 64, "event_sequence": 1}
        run.window_evidence = {"attribution": "ATTRIBUTED"}
        with tempfile.TemporaryDirectory() as tmp:
            path = owner.write_events_jsonl(tmp, run)
            self.assertIsNotNone(path)
            rows = [json.loads(line) for line
                    in Path(path).read_text(encoding="utf-8").splitlines()
                    if line.strip()]
        events = [row["event"] for row in rows]
        self.assertIn("TYPE0_TX_ACCEPTED", events)
        self.assertIn("TYPE0_TX_TERMINAL", events)
        self.assertIn("TYPE0_RX_APPLIED", events)
        self.assertIn("TYPE0_OBSERVATION_WINDOW", events)
        # 원문을 수정하지 않고 순서대로 보존한다.
        self.assertEqual(list(range(1, len(rows) + 1)),
                         [row["ordinal"] for row in rows])
        self.assertEqual({_RUN}, {row["run_id"] for row in rows})
        self.assertEqual("tx-1", rows[0]["body"]["tx_request_id"])


class Type0TerminalCorrelationTest(unittest.TestCase):
    """repeat trial은 같은 endpoint stream에서 자기 terminal만 소비한다."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.run_root = Path(self.tmp.name)
        self.event_dir = self.run_root / "evidence" / owner.EVENT_DIRNAME
        self.event_dir.mkdir(parents=True)
        self.path = self.event_dir / "MASS-B.jsonl"

    def _write(self, *records):
        self.path.write_text(
            "".join(json.dumps(record, sort_keys=True) + "\n"
                    for record in records),
            encoding="utf-8")

    @staticmethod
    def _terminal(sequence, request_id, digest):
        return {
            "event": seam_module.TYPE0_TX_TERMINAL_EVENT,
            "event_sequence": sequence,
            "endpoint_id": "MASS-B",
            "tx_request_id": request_id,
            "packet_sha256": digest,
            "status": "OK",
            "terminal_status": "PHY_TX_COMPLETED",
        }

    def test_second_trial_skips_the_first_trials_terminal(self):
        first = self._terminal(1, "tx-trial-001", "a" * 64)
        second = self._terminal(2, "tx-trial-002", "b" * 64)
        self._write(first, second)

        port = owner.Type0EventPort(str(self.run_root))
        self.assertEqual(
            "tx-trial-002",
            port.tx_terminal("MASS-B", "tx-trial-002")["tx_request_id"])
        # 다른 요청의 terminal은 버리지 않고 그 요청이 조회할 때 돌려준다.
        self.assertEqual(
            "tx-trial-001",
            port.tx_terminal("MASS-B", "tx-trial-001")["tx_request_id"])

    def test_unknown_request_does_not_consume_an_existing_terminal(self):
        first = self._terminal(1, "tx-trial-001", "a" * 64)
        self._write(first)

        port = owner.Type0EventPort(str(self.run_root))
        self.assertIsNone(port.tx_terminal("MASS-B", "tx-unknown"))
        self.assertEqual(
            first, port.tx_terminal("MASS-B", "tx-trial-001"))


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
