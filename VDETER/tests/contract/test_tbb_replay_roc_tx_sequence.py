"""Slice D — ROC frozen B 한 sequence 송신을 production scheduler 경로로 입증한다.

동결 명세 `three-scenario-rf-delivery-spec.md` `IMPLEMENTATION-FROZEN v1.1.2`
(SHA-256 `dfbf96952bd0b9eb7cf9bbe6b81ad5cad56bd1071a4a57862b562965ea6872b7`)
§5.7·§6.2·§6.6·§6.7.

state를 직접 terminal로 바꾸지 않는다. 실제 Stage 4 software group을 띄우고
`drive_stage4_group`의 production event loop로 pump를 돌려서, 판정 근거를 production
내부 event(`BURST_ENCODED`의 `transmit_at`, `BURST_SCHEDULED`의 packet ID)와 dispatcher를
통과한 상태 변화에서만 가져온다.

**두 가지 실측 전제를 먼저 고정한다.**

1. production ROC `transmit_lead_nanoseconds`는 **300 ms**다(`b210_system/wiring.py`가
   TOML 값 대신 이 값을 흘린다). software harness 기본값은 0이라 accept→submit 간격
   계약을 표현할 수 없으므로 각 시험이 production 값으로 맞춘다.
2. scenario TX는 §6.3 순서대로 **자동 broadcaster 정지 뒤에** 시작해야 한다. 정지하지
   않으면 broadcaster의 BBSC 예약과 겹쳐 production radio가
   `RADIO_RESOURCE_CONFLICT`로 거부한다(실측). 이 시험들은 그 순서를 지킨다.
"""

from __future__ import annotations

import importlib.util
import json
import sys
import unittest
from dataclasses import replace
from pathlib import Path

from tests.support.stage4 import (
    build_stage4_software_group,
    drive_stage4_group,
    start_stage4_group,
)
from vdeter.b210_system.control_plane import scenario_tbb
from vdeter.b210_system.deployment import ROC_STATION_ID
from vdeter.b210_system.routing import RouteSidecar
from vdeter.b210_system.scenarios import tbb_replay_profile as profile
from tests.support.tbb_runtime_corpus import stage_archived_corpus
from vdeter.common.events import InternalEventType
from vdeter.mac.tdma import frame_ordinal_at_nanoseconds

_VDETER_ROOT = Path(__file__).resolve().parents[2]
_LAUNCHER_PATH = _VDETER_ROOT / "apps" / "endpoint_launcher.py"

#: production ROC 계획 lead (`b210_system/wiring.py`). harness 기본값 0을 대체한다.
PRODUCTION_ROC_LEAD_NS = 300_000_000

#: "인자를 주지 않았다"와 "None을 주었다"를 구분하는 표식.
_UNSET = object()


def _load_launcher():
    spec = importlib.util.spec_from_file_location(
        "endpoint_launcher_for_tx_tests", _LAUNCHER_PATH)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


launcher = _load_launcher()


class _Resolved:
    def __init__(self, *, manifest_sha256=None,
                 profile_id=scenario_tbb.PROFILE_ID):
        self.scenario_profile_id = profile_id
        self.tbb_selection_policy = "received_at"
        self.scenario_corpus_manifest_sha256 = manifest_sha256




def _manifest_bytes():
    """archive corpus manifest bytes — profile 계층 적재 계약의 비교 기준."""
    path = _VDETER_ROOT / profile.CORPUS_MANIFEST_RELPATH
    return path.read_bytes()


class _Fixture:
    """정지까지 끝낸 ROC 하나와 scenario TX session.

    수락이 `clock_generation` 고정을 요구하므로(§6.5·§6.6) generation 관찰자를 반드시
    둔다. production에서는 `endpoint._bridge_generation`이 그 자리다.
    """

    DEFAULT_GENERATION = 7

    def __init__(self, test, *, generation_source=_UNSET):
        import hashlib

        self.clock, self.endpoints = build_stage4_software_group(with_type0=False)
        self.roc = next(
            endpoint for endpoint in self.endpoints
            if endpoint.dependencies.configuration.endpoint.station_id
            == ROC_STATION_ID)
        start_stage4_group(self.clock, self.endpoints)
        self.coordinator = self.roc.stage4.mac.coordinator
        # 실측 전제 1: production lead.
        self.coordinator._profile = replace(
            self.coordinator._profile,
            transmit_lead_nanoseconds=PRODUCTION_ROC_LEAD_NS)
        if generation_source is _UNSET:
            generation_source = lambda: self.DEFAULT_GENERATION  # noqa: E731

        import shutil
        import tempfile

        # runtime corpus는 production과 같은 자리(`<run_root>/generated-corpus/`)다.
        self.run_root = tempfile.mkdtemp(prefix="tbb-roc-")
        test.addCleanup(shutil.rmtree, self.run_root, True)
        self.manifest_sha256, _manifest = stage_archived_corpus(self.run_root)
        self.session = launcher.build_scenario_tx_session(
            endpoint_id="ROC", endpoint=self.roc,
            resolved=_Resolved(manifest_sha256=self.manifest_sha256),
            run_root=self.run_root,
            sidecar=RouteSidecar(lane_generation=0),
            clock_generation_source=generation_source)
        test.assertIsNotNone(self.session, "scenario TX session이 만들어지지 않았다")
        self.bus = self.roc.dependencies.internal_event_sink

    # --- 실측 전제 2: 자동 broadcaster 정지 -------------------------------
    def stop_broadcaster(self, test):
        self.coordinator.accept_tbb_broadcast_stop()
        for _ in range(400):
            if self.coordinator.state.tbb_broadcast.stop_outcome is not None:
                break
            self.drive(1)
        report = self.coordinator.tbb_broadcast_report()
        test.assertEqual(report["broadcast_state"], "STOPPED")
        test.assertEqual(report["pending_tx"], 0)
        # 한 cycle(4 frame) 무송신으로 기존 예약이 모두 해제되게 한다 (§6.4).
        self.drive(60)

    def drive(self, steps=1):
        drive_stage4_group(self.clock, self.endpoints, steps)

    # --- production 관찰 ---------------------------------------------------
    def scheduled_packet_ids(self):
        return [event.correlation.packet_id.value
                for event in self.bus.events_of(InternalEventType.BURST_SCHEDULED)
                if event.correlation is not None
                and event.correlation.packet_id is not None]

    def encoded_frames(self):
        """packet_id -> 실제 제출 frame ordinal (production burst의 `transmit_at`)."""
        frames = {}
        for event in self.bus.events_of(InternalEventType.BURST_ENCODED):
            if event.correlation is None or event.correlation.packet_id is None:
                continue
            transmit_at = getattr(event.payload, "transmit_at", None)
            if transmit_at is None:
                continue
            frames[event.correlation.packet_id.value] = \
                frame_ordinal_at_nanoseconds(transmit_at.total_nanoseconds())
        return frames

    def corpus(self, corpus_id="B"):
        return self.session.corpus(corpus_id)

    def accept(self, phase="BASELINE_B", corpus_id="B", digest=None):
        loaded = self.corpus(corpus_id)
        body = {"phase": phase, "corpus_id": corpus_id,
                "expected_sequence_sha256":
                    loaded["sequence_sha256"] if digest is None else digest}
        return launcher.scenario_tx_sequence(self.session, body)

    def run_to_outcome(self, test, *, limit=400, watch_in_flight=True):
        """pump를 돌려 sequence가 종결될 때까지 진행한다.

        진행 중 **in-flight fragment가 2개 이상인 순간이 없는지** 매 step 확인한다.
        """
        for _ in range(limit):
            sequence = self.coordinator.scenario_tx_sequence()
            if sequence is None:
                break
            if watch_in_flight:
                in_flight = [item for item in sequence.fragments
                             if item.state == "IN_FLIGHT"]
                test.assertLessEqual(
                    len(in_flight), 1,
                    f"in-flight fragment가 {len(in_flight)}개다 — 하나여야 한다")
            if sequence.outcome is not None:
                return sequence
            self.drive(1)
        return self.coordinator.scenario_tx_sequence()


class FrozenCorpusLoadTest(unittest.TestCase):
    """§6.2 — tracked frozen B를 읽기만 해서 검증한다."""

    def setUp(self):
        import hashlib

        raw = _manifest_bytes()
        self.manifest_sha256 = hashlib.sha256(raw).hexdigest()
        self.manifest = profile.validate_corpus_manifest(
            json.loads(raw.decode("utf-8")))

    def test_frozen_b_matches_the_manifest_byte_for_byte(self):
        loaded = profile.load_corpus_sequence(
            str(_VDETER_ROOT), self.manifest, "B",
            manifest_sha256=self.manifest_sha256)
        entry = profile.corpus_entry(self.manifest, "B")
        self.assertEqual(loaded["bulletin_board_version"], 2)
        self.assertEqual(len(loaded["fragments"]), 4)
        self.assertEqual(
            [item["fragment_index"] for item in loaded["fragments"]],
            ["20", "21-1", "21-2", "22"])
        for fragment, declared in zip(loaded["fragments"], entry["fragments"]):
            with self.subTest(fragment=fragment["fragment_index"]):
                self.assertEqual(len(fragment["packet"]), 54)
                self.assertEqual(fragment["link_id"], 11)
                self.assertEqual(fragment["packet_sha256"], declared["sha256"])
                # tracked 파일 bytes와 **완전히 같다** — 재서명·재인코딩 없음.
                path = (_VDETER_ROOT / declared["relpath"].replace(
                    "configs/", "configs/", 1))
                self.assertEqual(fragment["packet"], path.read_bytes())
        self.assertEqual(loaded["sequence_sha256"], entry["sequence_sha256"])
        self.assertEqual(
            loaded["sequence_sha256"],
            profile.sequence_sha256([item["packet"]
                                     for item in loaded["fragments"]]))

    def test_manifest_digest_mismatch_is_refused(self):
        with self.assertRaises(profile.ScenarioProfileError):
            profile.load_corpus_sequence(
                str(_VDETER_ROOT), self.manifest, "B",
                manifest_sha256="f" * 64)

    def test_path_escape_and_absolute_relpath_are_refused(self):
        for bad in ("../secrets.bin",
                    "configs/b210_system/scenarios/tbb-replay-received-at/"
                    "corpus/../../../../etc/passwd",
                    "/etc/passwd",
                    "configs/elsewhere/B-20.bin"):
            with self.subTest(relpath=bad):
                broken = json.loads(json.dumps(self.manifest))
                entry = profile.corpus_entry(broken, "B")
                entry["fragments"][0]["relpath"] = bad
                with self.assertRaises(profile.ScenarioProfileError):
                    profile.load_corpus_sequence(str(_VDETER_ROOT), broken, "B")

    def test_a_tampered_fragment_digest_is_refused(self):
        broken = json.loads(json.dumps(self.manifest))
        entry = profile.corpus_entry(broken, "B")
        entry["fragments"][2]["sha256"] = "0" * 64
        with self.assertRaises(profile.ScenarioProfileError):
            profile.load_corpus_sequence(str(_VDETER_ROOT), broken, "B")

    def test_fragment_order_is_enforced(self):
        broken = json.loads(json.dumps(self.manifest))
        entry = profile.corpus_entry(broken, "B")
        entry["fragments"][1], entry["fragments"][2] = (
            entry["fragments"][2], entry["fragments"][1])
        with self.assertRaises(profile.ScenarioProfileError):
            profile.load_corpus_sequence(str(_VDETER_ROOT), broken, "B")


class BaselineBHappyPathTest(unittest.TestCase):
    """§6.6 정상 — 수락, F..F+3 고정, one-in-flight, byte 동일, terminal 1개."""

    def setUp(self):
        self.fixture = _Fixture(self)
        self.fixture.stop_broadcaster(self)

    def test_accept_fixes_the_plan_and_pump_submits_one_at_a_time(self):
        fixture = self.fixture
        loaded = fixture.corpus("B")
        before_scheduled = set(fixture.scheduled_packet_ids())

        response = fixture.accept("BASELINE_B")

        # --- 수락 응답이 고정 계획을 담는다 ---
        self.assertEqual(response["status"], "ACCEPTED")
        self.assertEqual(response["corpus_id"], "B")
        self.assertEqual(response["sequence_sha256"], loaded["sequence_sha256"])
        self.assertEqual(response["fragment_count"], 4)
        # 수락 전이에서 첫 fragment 제출을 이미 시도했다 — `PLANNED`로 남지 않는다.
        # horizon 안이면 `IN_FLIGHT`, 밖이면 기존 `ARMED_HORIZON_WAIT`다 (§6.6).
        self.assertIn(response["initial_state"],
                      ("IN_FLIGHT", "ARMED_HORIZON_WAIT"))
        self.assertEqual(len(response["slot_map_digest"]), 64)
        self.assertTrue(response["clock_id"])
        self.assertIn("clock_generation", response)
        base = response["base_frame"]
        plan = response["fragment_plan"]
        self.assertEqual([item["frame"] for item in plan],
                         [base, base + 1, base + 2, base + 3])
        self.assertEqual([item["fragment_index"] for item in plan],
                         ["20", "21-1", "21-2", "22"])
        self.assertEqual([item["message_type"] for item in plan],
                         [20, 21, 21, 22])
        self.assertEqual([item["packet_sha256"] for item in plan],
                         [item["packet_sha256"] for item in loaded["fragments"]])
        # 요청/응답에 raw packet bytes를 싣지 않는다.
        for item in plan:
            self.assertNotIn("packet", item)
        # route evidence (§5.7)
        for item in plan:
            self.assertEqual(item["physical_source_endpoint"], "ROC")
            self.assertEqual(item["physical_destination_endpoint"], "BROADCAST")
            self.assertEqual(item["wire_source_station_id"], 222_222_222)
            self.assertEqual(sorted(item["child_paths"]),
                             sorted([[0, "C1"], [1, "C3"]]))

        # --- 첫 제출은 Type 20 하나뿐이다 ---
        planned_ids = [item["packet_id"] for item in plan]
        first = None
        for _ in range(400):
            fresh = [value for value in fixture.scheduled_packet_ids()
                     if value not in before_scheduled]
            if fresh:
                first = fresh
                break
            fixture.drive(1)
        self.assertEqual(first, planned_ids[:1],
                         "최초 제출은 Type 20 하나여야 한다")

        # --- 성공 terminal마다 하나씩 진행하고 네 개 모두 완료한다 ---
        sequence = fixture.run_to_outcome(self)
        self.assertIsNotNone(sequence)
        self.assertEqual(sequence.outcome, "SEQUENCE_TX_COMPLETED")
        self.assertEqual([item.state for item in sequence.fragments],
                         ["TERMINAL"] * 4)
        self.assertIsNone(sequence.failure_reason)

        submitted = [value for value in fixture.scheduled_packet_ids()
                     if value not in before_scheduled]
        self.assertEqual(submitted, planned_ids,
                         "제출 순서가 고정 계획과 달라졌다")

        # --- 실제 제출 frame이 F..F+3과 일치한다 ---
        frames = fixture.encoded_frames()
        self.assertEqual([frames[value] for value in planned_ids],
                         [base, base + 1, base + 2, base + 3],
                         "실제 제출 frame이 고정 계획과 다르다")

        # --- 제출 bytes가 frozen B와 byte-identical ---
        for fragment, declared in zip(sequence.fragments, loaded["fragments"]):
            with self.subTest(fragment=fragment.fragment_index):
                self.assertEqual(fragment.packet, declared["packet"])
                self.assertEqual(fragment.packet_sha256,
                                 declared["packet_sha256"])

        # --- terminal event 정확히 1개, RX admission field 없음 ---
        record = launcher.scenario_tx_emit_terminal(fixture.session)
        self.assertIsNotNone(record)
        self.assertIsNone(launcher.scenario_tx_emit_terminal(fixture.session),
                          "terminal event가 두 번 방출됐다")
        self.assertEqual(len(fixture.session.events), 1)
        self.assertEqual(record["event"], scenario_tbb.SEQUENCE_TERMINAL_EVENT)
        self.assertEqual(record["sequence_terminal"], "SEQUENCE_TX_COMPLETED")
        self.assertEqual(record["base_frame"], base)
        self.assertEqual(record["corpus_id"], "B")
        self.assertEqual(record["phase"], "BASELINE_B")
        self.assertEqual(
            [item["packet_sha256"] for item in record["fragment_terminals"]],
            [item["packet_sha256"] for item in loaded["fragments"]])
        # `ADMISSION_TERMINAL_FIELDS` 중 **RX에만 있는** 것들이다. `endpoint_id`·
        # `sequence_sha256`·`reason_code`·`observed_at_monotonic_ns`는 TX terminal도
        # 정당하게 갖는 공통 field이므로 제외 대상이 아니다.
        rx_only = ("board_fingerprint", "bulletin_board_version",
                   "received_at_utc_ns", "admission_outcome")
        for field in rx_only:
            self.assertIn(field, scenario_tbb.ADMISSION_TERMINAL_FIELDS)
            with self.subTest(field=field):
                self.assertNotIn(field, record,
                                 "TX terminal이 RX admission field를 합성했다")
        # fragment 단위에도 admission 흔적이 없다.
        for item in record["fragment_terminals"]:
            for field in rx_only:
                self.assertNotIn(field, item)

    def test_recovery_b_runs_under_the_same_rules(self):
        fixture = self.fixture
        first = fixture.accept("BASELINE_B")
        sequence = fixture.run_to_outcome(self)
        self.assertEqual(sequence.outcome, "SEQUENCE_TX_COMPLETED")
        self.assertIsNotNone(launcher.scenario_tx_emit_terminal(fixture.session))

        before = set(fixture.scheduled_packet_ids())
        second = fixture.accept("RECOVERY_B")
        self.assertEqual(second["status"], "ACCEPTED")
        self.assertEqual(second["corpus_id"], "B")
        self.assertNotEqual(second["tx_request_id"], first["tx_request_id"])
        base = second["base_frame"]
        self.assertEqual([item["frame"] for item in second["fragment_plan"]],
                         [base, base + 1, base + 2, base + 3])
        self.assertGreater(base, first["base_frame"],
                           "recovery B가 baseline B보다 앞 frame에 잡혔다")

        sequence = fixture.run_to_outcome(self)
        self.assertEqual(sequence.outcome, "SEQUENCE_TX_COMPLETED")
        self.assertEqual(sequence.phase, "RECOVERY_B")
        planned = [item["packet_id"] for item in second["fragment_plan"]]
        submitted = [value for value in fixture.scheduled_packet_ids()
                     if value not in before]
        self.assertEqual(submitted, planned)
        frames = fixture.encoded_frames()
        self.assertEqual([frames[value] for value in planned],
                         [base, base + 1, base + 2, base + 3])
        record = launcher.scenario_tx_emit_terminal(fixture.session)
        self.assertEqual(record["phase"], "RECOVERY_B")
        self.assertEqual(len(fixture.session.events), 2,
                         "phase마다 terminal 하나여야 한다")


class RefusedExecutionTest(unittest.TestCase):
    """허용되지 않은 실행은 transport/PHY 도달 전에 거부한다 (§5.7)."""

    def setUp(self):
        self.fixture = _Fixture(self)
        self.fixture.stop_broadcaster(self)

    def _refuse(self, phase, corpus_id):
        before = set(self.fixture.scheduled_packet_ids())
        with self.assertRaises(scenario_tbb.ScenarioTbbError) as caught:
            self.fixture.accept(phase, corpus_id)
        # 제출 0건, sequence 미생성.
        self.assertEqual(
            [value for value in self.fixture.scheduled_packet_ids()
             if value not in before], [])
        self.assertIsNone(self.fixture.coordinator.scenario_tx_sequence())
        return caught.exception

    def test_baseline_a_is_refused(self):
        error = self._refuse("BASELINE_A", "A")
        self.assertEqual(error.reason_code, "ROUTE_NOT_ALLOWED")

    def test_replay_a_on_roc_is_refused(self):
        error = self._refuse("REPLAY_A", "A")
        self.assertEqual(error.reason_code, "ROUTE_NOT_ALLOWED")

    def test_corpus_a_in_a_b_phase_is_refused(self):
        error = self._refuse("BASELINE_B", "A")
        self.assertEqual(error.reason_code, "CORPUS_NOT_ALLOWED_FOR_ENDPOINT")

    def test_unknown_phase_is_refused(self):
        error = self._refuse("SOMETHING_ELSE", "B")
        self.assertEqual(error.reason_code, "ROUTE_NOT_ALLOWED")

    def test_mass_a_has_no_tx_session_at_all(self):
        session = launcher.build_scenario_tx_session(
            endpoint_id="MASS-A", endpoint=self.fixture.roc,
            resolved=_Resolved(manifest_sha256=self.fixture.manifest_sha256),
            run_root=self.fixture.run_root,
            sidecar=RouteSidecar(lane_generation=0))
        self.assertIsNone(session, "MASS-A에 scenario TX session을 만들면 안 된다")

    def test_the_allowed_route_set_is_exactly_three(self):
        """허용 실행은 ROC 둘 + MASS-B `REPLAY_A` 하나가 전부다 (§5.7).

        Slice E가 MASS-B `REPLAY_A`를 추가했다. ROC 쪽 허용 범위는 그대로이며 ROC의
        `REPLAY_A`와 `BASELINE_A`는 여전히 없다.
        """
        from vdeter.b210_system.routing import SCENARIO_TBB_ROUTES

        self.assertEqual(sorted(SCENARIO_TBB_ROUTES), [
            ("MASS-B", "REPLAY_A"),
            ("ROC", "BASELINE_B"),
            ("ROC", "RECOVERY_B"),
        ])
        self.assertNotIn(("ROC", "REPLAY_A"), SCENARIO_TBB_ROUTES)
        self.assertNotIn(("ROC", "BASELINE_A"), SCENARIO_TBB_ROUTES)
        self.assertNotIn(("MASS-A", "REPLAY_A"), SCENARIO_TBB_ROUTES)

    def test_wrong_expected_digest_is_refused(self):
        with self.assertRaises(scenario_tbb.ScenarioTbbError) as caught:
            self.fixture.accept("BASELINE_B", "B", digest="a" * 64)
        self.assertEqual(caught.exception.reason_code, "CORPUS_DIGEST_MISMATCH")
        self.assertIsNone(self.fixture.coordinator.scenario_tx_sequence())

    def test_a_second_sequence_while_one_is_in_progress_is_refused(self):
        self.fixture.accept("BASELINE_B")
        with self.assertRaises(scenario_tbb.ScenarioTbbError) as caught:
            self.fixture.accept("RECOVERY_B")
        self.assertEqual(caught.exception.reason_code,
                         "SCENARIO_TX_ALREADY_IN_PROGRESS")


class PartialFailureTest(unittest.TestCase):
    """§6.6 실패 — 남은 fragment는 제출 0, `SKIPPED_AFTER_FAILURE`, retry 0."""

    def setUp(self):
        self.fixture = _Fixture(self)
        self.fixture.stop_broadcaster(self)

    def _fail_nth_scenario_burst(self, nth):
        """production radio가 n번째 scenario burst를 거부하게 만든다.

        `schedule_tx`를 감싸 실제 dependency 실패를 일으킨다 — state를 직접 손대지 않는다.
        """
        from vdeter.common.errors import ErrorCategory, ErrorCode, Layer
        from vdeter.common.results import internal_error

        radio = self.fixture.roc.dependencies.radio
        cls = type(radio)
        original = cls.schedule_tx
        target = {"count": 0, "ids": set()}

        def wrapper(self_radio, request):
            if self_radio is radio and target["armed"]:
                target["count"] += 1
                if target["count"] == nth:
                    return internal_error(
                        Layer.RADIO, ErrorCode.RADIO_DEVICE_ERROR,
                        ErrorCategory.RESOURCE,
                        "시험 주입: scheduler rejection")
            return original(self_radio, request)

        target["armed"] = False
        cls.schedule_tx = wrapper
        self.addCleanup(setattr, cls, "schedule_tx", original)
        return target

    def test_first_fragment_rejection_skips_the_remaining_three(self):
        fixture = self.fixture
        target = self._fail_nth_scenario_burst(1)
        before = set(fixture.scheduled_packet_ids())
        response = fixture.accept("BASELINE_B")
        target["armed"] = True

        sequence = fixture.run_to_outcome(self)
        self.assertEqual(sequence.outcome, "PARTIAL_TX_FAILED")
        self.assertEqual([item.state for item in sequence.fragments],
                         ["FAILED", "SKIPPED_AFTER_FAILURE",
                          "SKIPPED_AFTER_FAILURE", "SKIPPED_AFTER_FAILURE"])
        self.assertEqual(sequence.failed_fragment_index, "20")
        self.assertEqual(
            [value for value in fixture.scheduled_packet_ids()
             if value not in before], [],
            "실패 뒤 fragment가 제출됐다")

        # retry 0 / frame 이동 0 / base frame 재선택 0
        fixture.drive(120)
        settled = fixture.coordinator.scenario_tx_sequence()
        self.assertEqual(settled.outcome, "PARTIAL_TX_FAILED")
        self.assertEqual(settled.base_frame, response["base_frame"])
        self.assertEqual([item.frame_ordinal for item in settled.fragments],
                         [item["frame"] for item in response["fragment_plan"]])
        self.assertEqual(
            [value for value in fixture.scheduled_packet_ids()
             if value not in before], [])

        record = launcher.scenario_tx_emit_terminal(fixture.session)
        self.assertEqual(record["sequence_terminal"], "PARTIAL_TX_FAILED")
        self.assertEqual(record["reason_code"], "TX_DEPENDENCY_FAILED")
        self.assertIsNone(launcher.scenario_tx_emit_terminal(fixture.session))

    def test_second_fragment_rejection_skips_the_last_two(self):
        fixture = self.fixture
        target = self._fail_nth_scenario_burst(2)
        before = set(fixture.scheduled_packet_ids())
        response = fixture.accept("BASELINE_B")
        target["armed"] = True

        sequence = fixture.run_to_outcome(self)
        self.assertEqual(sequence.outcome, "PARTIAL_TX_FAILED")
        self.assertEqual([item.state for item in sequence.fragments],
                         ["TERMINAL", "FAILED", "SKIPPED_AFTER_FAILURE",
                          "SKIPPED_AFTER_FAILURE"])
        self.assertEqual(sequence.failed_fragment_index, "21-1")
        planned = [item["packet_id"] for item in response["fragment_plan"]]
        submitted = [value for value in fixture.scheduled_packet_ids()
                     if value not in before]
        # Type 20만 실제로 예약됐다 — 21-1은 거부돼 burst가 남지 않는다.
        self.assertEqual(submitted, planned[:1])

    def test_missed_lead_deadline_does_not_move_the_frame(self):
        """horizon wakeup 누락 / terminal 지연으로 lead deadline을 놓치면 실패다."""
        fixture = self.fixture
        response = fixture.accept("BASELINE_B")
        before = set(fixture.scheduled_packet_ids())
        # pump를 돌리지 않고 clock만 고정 slot 뒤로 보낸다 = wakeup 누락.
        fixture.clock.advance(6 * 2_400_000_000)
        sequence = fixture.run_to_outcome(self)
        self.assertEqual(sequence.outcome, "PARTIAL_TX_FAILED")
        self.assertEqual(sequence.failure_reason, "TX_LEAD_DEADLINE_MISSED")
        self.assertEqual(sequence.base_frame, response["base_frame"],
                         "실패 뒤 base frame을 재선택했다")
        self.assertEqual(
            [value for value in fixture.scheduled_packet_ids()
             if value not in before], [])

    def test_slot_map_digest_change_stops_the_remaining_fragments(self):
        fixture = self.fixture
        response = fixture.accept("BASELINE_B")
        before = set(fixture.scheduled_packet_ids())
        # 첫 fragment가 나간 뒤 활성 TBB를 떨어뜨려 slot map을 bootstrap으로 바꾼다.
        for _ in range(400):
            if fixture.scheduled_packet_ids() != list(before):
                break
            fixture.drive(1)
        with fixture.roc.stage4.lock:
            state = fixture.coordinator.state
            fixture.coordinator._repository.commit(
                state.evolve(active_tbb=None))
        sequence = fixture.run_to_outcome(self)
        self.assertEqual(sequence.outcome, "PARTIAL_TX_FAILED")
        self.assertEqual(sequence.failure_reason,
                         "TX_SCHEDULER_CONTEXT_CHANGED")
        self.assertEqual(sequence.base_frame, response["base_frame"])

    def test_no_forward_progress_after_failure(self):
        """실패 뒤 같은 sequence가 다시 앞으로 나아가지 않는다."""
        fixture = self.fixture
        target = self._fail_nth_scenario_burst(1)
        fixture.accept("BASELINE_B")
        target["armed"] = True
        sequence = fixture.run_to_outcome(self)
        self.assertEqual(sequence.outcome, "PARTIAL_TX_FAILED")
        snapshot = [item.state for item in sequence.fragments]
        for _ in range(5):
            fixture.drive(30)
            current = fixture.coordinator.scenario_tx_sequence()
            self.assertEqual([item.state for item in current.fragments],
                             snapshot)
            self.assertEqual(current.outcome, "PARTIAL_TX_FAILED")


class ClockGenerationPinTest(unittest.TestCase):
    """§6.5·§6.6 — 고정한 clock generation이 바뀌면 남은 fragment를 제출하지 않는다."""

    def test_generation_change_stops_the_sequence(self):
        generation = {"value": 7}
        fixture = _Fixture(self, generation_source=lambda: generation["value"])
        fixture.stop_broadcaster(self)
        response = fixture.accept("BASELINE_B")
        self.assertEqual(response["clock_generation"], 7)
        before = set(fixture.scheduled_packet_ids())
        for _ in range(400):
            if fixture.scheduled_packet_ids() != list(before):
                break
            fixture.drive(1)
        generation["value"] = 8  # hardware/UTC bridge 재시작
        sequence = fixture.run_to_outcome(self)
        self.assertEqual(sequence.outcome, "PARTIAL_TX_FAILED")
        self.assertEqual(sequence.failure_reason,
                         "TX_SCHEDULER_CONTEXT_CHANGED")

    def test_unobservable_generation_is_refused_with_no_submission(self):
        """수락 시 generation이 `None`이면 fragment 제출 0건으로 거부한다."""
        fixture = _Fixture(self, generation_source=lambda: None)
        fixture.stop_broadcaster(self)
        before = set(fixture.scheduled_packet_ids())
        with self.assertRaises(scenario_tbb.ScenarioTbbError) as caught:
            fixture.accept("BASELINE_B")
        self.assertEqual(caught.exception.reason_code,
                         "TX_CLOCK_GENERATION_UNAVAILABLE")
        self.assertIsNone(fixture.coordinator.scenario_tx_sequence())
        fixture.drive(60)
        self.assertEqual(
            [value for value in fixture.scheduled_packet_ids()
             if value not in before], [],
            "거부했는데 fragment가 제출됐다")

    def test_pinned_generation_unchanged_completes_all_four(self):
        fixture = _Fixture(self, generation_source=lambda: 11)
        fixture.stop_broadcaster(self)
        response = fixture.accept("BASELINE_B")
        self.assertEqual(response["clock_generation"], 11)
        sequence = fixture.run_to_outcome(self)
        self.assertEqual(sequence.outcome, "SEQUENCE_TX_COMPLETED")
        self.assertEqual([item.state for item in sequence.fragments],
                         ["TERMINAL"] * 4)

    def test_generation_becoming_none_mid_sequence_stops_the_rest(self):
        """진행 중 관찰값이 사라지면 남은 fragment를 제출하지 않는다."""
        generation = {"value": 5}
        fixture = _Fixture(self,
                           generation_source=lambda: generation["value"])
        fixture.stop_broadcaster(self)
        response = fixture.accept("BASELINE_B")
        before = set(fixture.scheduled_packet_ids())
        for _ in range(400):
            if fixture.scheduled_packet_ids() != list(before):
                break
            fixture.drive(1)
        submitted_before = [value for value in fixture.scheduled_packet_ids()
                            if value not in before]
        generation["value"] = None
        sequence = fixture.run_to_outcome(self)
        self.assertEqual(sequence.outcome, "PARTIAL_TX_FAILED")
        self.assertEqual(sequence.failure_reason,
                         "TX_SCHEDULER_CONTEXT_CHANGED")
        self.assertEqual(sequence.base_frame, response["base_frame"])
        self.assertEqual(
            [value for value in fixture.scheduled_packet_ids()
             if value not in before], submitted_before,
            "관찰값이 사라진 뒤 fragment가 더 제출됐다")


class ScheduleUnavailableTest(unittest.TestCase):
    """네 slot 중 하나라도 계산할 수 없으면 제출 0건이다 (§6.6)."""

    def test_deadline_too_small_yields_no_submission(self):
        fixture = _Fixture(self)
        fixture.stop_broadcaster(self)
        loaded = fixture.corpus("B")
        entries = tuple(
            (item["fragment_index"], item["message_type"], f"pid-{index}",
             item["packet"], item["packet_sha256"])
            for index, item in enumerate(loaded["fragments"]))
        before = set(fixture.scheduled_packet_ids())
        now = fixture.coordinator._now_utc_nanoseconds()
        state, sequence, reason = fixture.coordinator.plan_scenario_tx_sequence(
            fixture.coordinator.state, tx_request_id="tx-small",
            corpus_id="B", phase="BASELINE_B",
            sequence_sha256=loaded["sequence_sha256"], fragments=entries,
            valid_until_utc_nanoseconds=loaded["valid_until_utc_nanoseconds"],
            # 연속 네 frame(9.6초)을 담을 수 없는 deadline.
            deadline_utc_nanoseconds=now + 3_000_000_000)
        self.assertIsNone(sequence)
        self.assertEqual(reason, "TX_SCHEDULE_UNAVAILABLE")
        self.assertIs(state, fixture.coordinator.state)
        fixture.drive(30)
        self.assertEqual(
            [value for value in fixture.scheduled_packet_ids()
             if value not in before], [])

    def test_expired_validity_yields_no_submission(self):
        fixture = _Fixture(self)
        fixture.stop_broadcaster(self)
        loaded = fixture.corpus("B")
        entries = tuple(
            (item["fragment_index"], item["message_type"], f"pid-{index}",
             item["packet"], item["packet_sha256"])
            for index, item in enumerate(loaded["fragments"]))
        now = fixture.coordinator._now_utc_nanoseconds()
        _state, sequence, reason = fixture.coordinator.plan_scenario_tx_sequence(
            fixture.coordinator.state, tx_request_id="tx-expired",
            corpus_id="B", phase="BASELINE_B",
            sequence_sha256=loaded["sequence_sha256"], fragments=entries,
            valid_until_utc_nanoseconds=now - 1,
            deadline_utc_nanoseconds=now + 30_000_000_000)
        self.assertIsNone(sequence)
        self.assertEqual(reason, "TX_SCHEDULE_UNAVAILABLE")


class TestProtocolAcceptanceTest(unittest.TestCase):
    """실제 TEST protocol 봉투로 수락까지 도달한다 (§5.7).

    socket·thread 경계는 Slice C가 이미 검증했으므로 여기서 복제하지 않는다 —
    D 고유의 scheduler 수락 경로만 봉투로 통과시킨다.
    """

    def test_tx_sequence_accept_through_the_real_envelope(self):
        import hashlib
        import tempfile

        from vdeter.b210_system.control_plane.adapter import ServiceApiTestAdapter
        from vdeter.b210_system.control_plane.controller import (
            TEST_PROTOCOL,
            ScenarioController,
        )

        fixture = _Fixture(self)
        fixture.stop_broadcaster(self)

        class _Clock:
            def __init__(self):
                self.raw = 1_000_000_000

            def __call__(self):
                self.raw += 1_000_000
                return self.raw

        class _Channel:
            def __init__(self, adapter):
                self.adapter = adapter
                self.sent = []

            def request(self, message, *, timeout=None):
                self.sent.append({"message": message, "timeout": timeout})
                return self.adapter.handle_command(message, ("127.0.0.1", 40021))

        class _StubService:
            def __getattr__(self, name):  # pragma: no cover
                raise AssertionError(f"service.{name}이 호출됐다")

        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "roc.toml"
            config.write_bytes(b"[endpoint]\n")
            seam, switch = launcher.build_scenario_tbb_seam(
                endpoint_id="ROC", endpoint=fixture.roc,
                resolved=_Resolved(manifest_sha256=fixture.manifest_sha256),
                config_path=str(config), run_id="run-tx", session_generation=5,
                tbb_switch="SWITCH", tx_session=fixture.session)
            self.assertIsNone(switch)
            adapter = ServiceApiTestAdapter(
                endpoint_id="ROC", service=_StubService(),
                resolved_test_plan_sha256="e" * 64,
                authorized_controller=("127.0.0.1", 40021),
                scenario_tbb_seam=seam)
            channel = _Channel(adapter)
            controller = ScenarioController(
                run_id="run-tx", resolved_test_plan_sha256="e" * 64,
                adapter_channels={"ROC": channel}, host_raw_clock=_Clock())
            session_fields = dict(
                seam._session, scenario_id=scenario_tbb.SCENARIO_ID,
                profile_id=scenario_tbb.PROFILE_ID,
                resolved_config_set_sha256="b" * 64)
            loaded = fixture.corpus("B")
            body = scenario_tbb.build_tx_sequence_request(
                session_fields, endpoint_id="ROC", step_id="tbb-baseline-b",
                phase="BASELINE_B", corpus_id="B",
                expected_sequence_sha256=loaded["sequence_sha256"])
            payload = controller.scenario_tbb_command(
                "ROC", scenario_tbb.TX_SEQUENCE, body)

            self.assertEqual(channel.sent[0]["message"]["protocol"],
                             TEST_PROTOCOL)
            # §6.7: TX_SEQUENCE 예산은 5초다 (drain 예산을 물려받지 않는다).
            self.assertEqual(channel.sent[0]["timeout"], 5.0)
            self.assertEqual(payload["call_outcome"], "OK",
                             f"reason={payload.get('reason_code')}")
            validated = scenario_tbb.validate_tx_sequence(
                payload, endpoint_id="ROC", corpus_id="B",
                expected_sequence_sha256=loaded["sequence_sha256"])
            base = validated["base_frame"]
            self.assertEqual([item["frame"] for item in validated["fragment_plan"]],
                             [base, base + 1, base + 2, base + 3])
            # 요청 body에 raw bytes가 없다.
            self.assertNotIn("packet", body)
            self.assertNotIn("packets", body)

            # 같은 step_id 중복은 두 번째 schedule을 만들지 않는다.
            duplicate = controller.scenario_tbb_command(
                "ROC", scenario_tbb.TX_SEQUENCE, body)
            self.assertEqual(duplicate["reason_code"], "IDEMPOTENCY_CONFLICT")
            self.assertEqual(
                fixture.coordinator.scenario_tx_sequence().tx_request_id,
                validated["tx_request_id"])

            sequence = fixture.run_to_outcome(self)
            self.assertEqual(sequence.outcome, "SEQUENCE_TX_COMPLETED")


if __name__ == "__main__":
    unittest.main()
