"""Slice F — MASS-A bounded RX ledger와 admission terminal projection.

동결 명세 `three-scenario-rf-delivery-spec.md` `IMPLEMENTATION-FROZEN v1.1.2`
(SHA-256 `dfbf96952bd0b9eb7cf9bbe6b81ad5cad56bd1071a4a57862b562965ea6872b7`) §5.7.

## 실측한 production RX call graph

`runtime/endpoint.py::_deliver_recovered`가 packet 하나마다 **엄격히 순차**로 돈다.

```text
radio RX → phy.decode_samples → RecoveredPacketSet
  → mac.handle_recovered_packet(...)        ① raw bytes + receiver packet ID + 수신 UTC
       (`RecoveredPacket`이 셋을 한 곳에 갖는 유일한 지점)
  → link.decode_packet(LinkDecodeRequest(packet_id, link_id, received_at, packet))
       → TbbAssembler.process(...)          ② fragment index 확정(assembler 내부)
       → 완성 시 VerifiedTbb(packet_ids=ordered_packet_ids(),
                             received_at=**조립을 완성한 fragment**의 수신 UTC)  ③④
  → mac.handle_message(MacMessageInput(decoded, channel))
       → _promote_scenario_rx(...)          staging → bounded ledger
       → _apply_verified_tbb(...)           ⑤ admission → MacState, 같은 transition에서 투영
```

**전체가 한 revision인 것은 아니다.** 두 transition이다.

1. `handle_recovered_packet` transition에서 raw staging을 commit한다.
2. packet ID가 결속된 decode 결과를 넘긴 뒤, 다음 `handle_message` transition에서
   승격·verified·admission·terminal을 **동일 revision**으로 commit한다.

안전 근거는 네 가지다 — `Stage4Mac`의 동일 endpoint `RLock`, staged packet ID와 decoded
packet ID의 exact match, 최종 ledger·verified·admission 결합이 한 `handle_message`
revision, 그리고 lock을 쥔 채 I/O·대기를 하지 않는 것.

`link/tbb/assembly.py`는 **수정하지 않았다**. 필요한 모든 값이 이미 노출돼 있다 —
`VerifiedTbb.packet_ids`(fragment index 정렬), `.received_at`, `.bulletin_board_version`,
그리고 `TbbAssemblyUpdate.packet_ids`/`.received_fragment_count`.

## 실측한 환경 제약 (정직하게 남긴다)

TBB fragment message는 `decoded.messages`에 **오지 않는다**(assembler가 소비한다,
실측 `msgs=0 updates=1`). 그래서 fragment 순서의 권위는 assembler의
`ordered_packet_ids()` 하나이며 이 구현은 그 순서의 위치로 `20 → 21-1 → 21-2 → 22`를
붙인다. 같은 사실의 두 번째 출처를 만들지 않는다.

harness trust store의 인증서(`ce47ce66…`)는 frozen corpus signer(`04c7be9b…`)와 다르다.
그래서 software harness에서 frozen corpus는 **네 번째 fragment에서**
`LINK_TBB_FINGERPRINT_MISMATCH`로 거부된다(실측). 앞 세 fragment는 실제 production
경로를 정상 통과한다. frozen corpus의 **verified** digest 일치는 배포 identity root
trust store가 있는 endpoint에서만 성립하며, 이 파일은 그 사실을 반례로 고정한다.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import sys
import unittest
from pathlib import Path

from tests.support.stage4 import (
    build_stage4_software_group,
    drive_stage4_group,
    start_stage4_group,
)
from vdeter.b210_system.control_plane import scenario_tbb
from vdeter.b210_system.deployment import ROC_STATION_ID
from vdeter.b210_system.scenarios import tbb_replay_profile as profile
from vdeter.common.contracts.link import LinkDecodeRequest
from vdeter.common.identifiers import DeterministicIdSource, LinkId
from vdeter.mac.models import SCENARIO_RX_FRAGMENT_ORDER, SCENARIO_RX_MAX_FRAGMENTS

_VDETER_ROOT = Path(__file__).resolve().parents[2]
_LAUNCHER_PATH = _VDETER_ROOT / "apps" / "endpoint_launcher.py"
_THIS_FILE = Path(__file__)

MASS_A_STATION = 111_111_111


def _load_launcher():
    spec = importlib.util.spec_from_file_location(
        "endpoint_launcher_for_rx_tests", _LAUNCHER_PATH)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


launcher = _load_launcher()


class _Resolved:
    def __init__(self, *, profile_id=scenario_tbb.PROFILE_ID):
        self.scenario_profile_id = profile_id
        self.tbb_selection_policy = "received_at"
        self.scenario_corpus_manifest_sha256 = None


def _frozen(corpus_id):
    raw = (_VDETER_ROOT / profile.CORPUS_MANIFEST_RELPATH).read_bytes()
    manifest = profile.validate_corpus_manifest(json.loads(raw.decode("utf-8")))
    return manifest, profile.load_corpus_sequence(
        str(_VDETER_ROOT), manifest, corpus_id,
        manifest_sha256=hashlib.sha256(raw).hexdigest())


class _Group:
    """RX ledger를 bring-up **전에** 켠 세 endpoint group."""

    def __init__(self, *, enable_rx=True):
        self.clock, self.endpoints = build_stage4_software_group(with_type0=False)
        self.mass_a = next(
            endpoint for endpoint in self.endpoints
            if endpoint.dependencies.configuration.endpoint.station_id.value
            == MASS_A_STATION)
        self.roc = next(
            endpoint for endpoint in self.endpoints
            if endpoint.dependencies.configuration.endpoint.station_id
            == ROC_STATION_ID)
        self.coordinator = self.mass_a.stage4.mac.coordinator
        self.roc_coordinator = self.roc.stage4.mac.coordinator
        if enable_rx:
            self.coordinator.set_scenario_rx_enabled(True)
        #: commit마다 불변식을 검사한 기록.
        self.violations = []
        self.terminal_revisions = []
        self.max_ledger = 0
        #: commit마다 관측한 staging slot. 시험이 실제 수신 bytes/시각을 여기서 모은다.
        self.staged_observations = []

    def install_invariants(self, test):
        """모든 commit에서 bounded map과 폐기 시점을 검사한다."""

        repository = self.coordinator._repository
        seen = {"terminal": None}

        def hook(next_state):
            size = len(next_state.scenario_rx)
            self.max_ledger = max(self.max_ledger, size)
            if size > SCENARIO_RX_MAX_FRAGMENTS:
                self.violations.append(("ledger_overflow", size))
            packet_ids = [item.packet_id for item in next_state.scenario_rx]
            if len(set(packet_ids)) != len(packet_ids):
                self.violations.append(("duplicate_packet_id", packet_ids))
            self.staged_observations.append(next_state.scenario_rx_staged)
            terminal = next_state.scenario_rx_terminal
            # terminal이 **처음 생긴 revision**만 본다. 그 뒤 revision에서는 다음
            # sequence의 fragment가 이미 들어와 있을 수 있고 그것은 정상이다.
            if terminal is not None and terminal is not seen["terminal"]:
                self.terminal_revisions.append({
                    "ledger": size,
                    "staged": next_state.scenario_rx_staged is not None,
                    "sequence_sha256": terminal.sequence_sha256,
                })
            seen["terminal"] = terminal

        repository.set_commit_hook(hook)
        test.addCleanup(repository.set_commit_hook, None)

    def start(self):
        start_stage4_group(self.clock, self.endpoints)

    def drive(self, steps=1):
        drive_stage4_group(self.clock, self.endpoints, steps)

    def wait_terminal(self, *, limit=400):
        for _ in range(limit):
            terminal = self.coordinator.scenario_rx_terminal()
            if terminal is not None:
                return terminal
            self.drive(1)
        return self.coordinator.scenario_rx_terminal()

    def stop_broadcaster(self, test):
        self.roc_coordinator.accept_tbb_broadcast_stop()
        for _ in range(400):
            if self.roc_coordinator.state.tbb_broadcast.stop_outcome is not None:
                break
            self.drive(1)
        test.assertEqual(
            self.roc_coordinator.tbb_broadcast_report()["broadcast_state"],
            "STOPPED")
        self.drive(60)


class ProductionRxAdmissionTest(unittest.TestCase):
    """전 production 경로 — 실제 수신 bytes에서 digest를 만들고 admission과 결합한다."""

    def setUp(self):
        self.group = _Group()
        self.group.install_invariants(self)
        self.group.start()

    def test_admission_terminal_carries_the_eight_required_fields(self):
        group = self.group
        terminal = group.wait_terminal()
        self.assertIsNotNone(terminal, "admission terminal이 방출되지 않았다")

        # --- 8 필수 field (endpoint_id는 launcher가 붙인다) ---
        self.assertEqual(terminal.admission_outcome, "ACCEPTED")
        self.assertIsNone(terminal.reason_code)
        self.assertEqual(terminal.bulletin_board_version, 1)
        self.assertEqual(len(terminal.board_fingerprint), 64)
        self.assertEqual(len(terminal.sequence_sha256), 64)
        self.assertGreater(terminal.received_at_utc_ns, 0)
        self.assertGreater(terminal.observed_at_monotonic_ns, 0)

        # --- board_fingerprint는 production admission 결과다 ---
        self.assertEqual(terminal.board_fingerprint,
                         group.coordinator.state.active_tbb.fingerprint)

        # --- fragment digest 네 개가 고정 순서다 ---
        self.assertEqual([item[0] for item in terminal.fragment_sha256],
                         list(SCENARIO_RX_FRAGMENT_ORDER))
        for _index, digest in terminal.fragment_sha256:
            self.assertEqual(len(digest), 64)

        # --- raw event는 corpus/phase를 주장하지 않는다 ---
        self.assertNotIn("corpus_id", terminal.__slots__)
        self.assertNotIn("phase", terminal.__slots__)

    def test_sequence_digest_equals_independent_recomputation(self):
        """실제 수신 raw bytes를 따로 모아 digest를 독립 재계산해 비교한다."""
        group = self.group
        terminal = group.wait_terminal()
        observed = {item.packet_id: item.packet
                    for item in group.staged_observations if item is not None}
        self.assertIsNotNone(terminal)
        # terminal의 fragment digest 순서대로 bytes를 찾아 이어 붙인다.
        by_digest = {hashlib.sha256(value).hexdigest(): value
                     for value in observed.values()}
        ordered = []
        for _index, digest in terminal.fragment_sha256:
            self.assertIn(digest, by_digest,
                          "terminal digest에 대응하는 수신 bytes가 없다")
            ordered.append(by_digest[digest])
        self.assertEqual(len(ordered), 4)
        recomputed = hashlib.sha256(b"".join(ordered)).hexdigest()
        self.assertEqual(terminal.sequence_sha256, recomputed,
                         "sequence digest가 실제 수신 bytes concatenation과 다르다")
        # profile의 manifest 규칙과 같은 함수로도 같은 값이 나온다.
        self.assertEqual(profile.sequence_sha256(ordered), recomputed)

    def test_received_at_is_the_assembly_completing_fragment_rx_utc(self):
        """`received_at_utc_ns`가 마지막 fragment의 production 수신 UTC다."""
        group = self.group
        terminal = group.wait_terminal()
        stamps = [item.received_at_utc_nanoseconds
                  for item in group.staged_observations if item is not None]
        self.assertIsNotNone(terminal)
        self.assertIn(terminal.received_at_utc_ns, stamps,
                      "received_at이 실제 수신 시각 집합에 없다")
        self.assertEqual(terminal.received_at_utc_ns, max(
            value for value in stamps
            if value <= terminal.received_at_utc_ns),
            "received_at이 마지막으로 수신한 fragment의 시각이 아니다")
        # event 방출 시각(monotonic)과 다른 축이다 — 같은 값을 쓰지 않는다.
        self.assertNotEqual(terminal.received_at_utc_ns,
                            terminal.observed_at_monotonic_ns)

    def test_bounded_map_never_exceeds_four_and_is_discarded_at_terminal(self):
        group = self.group
        terminal = group.wait_terminal()
        self.assertIsNotNone(terminal)
        group.drive(120)  # 여러 sequence를 더 돌린다
        self.assertEqual(group.violations, [],
                         f"bounded map 불변식 위반 {group.violations}")
        self.assertLessEqual(group.max_ledger, SCENARIO_RX_MAX_FRAGMENTS)
        self.assertTrue(group.terminal_revisions, "terminal revision 기록이 없다")
        for revision in group.terminal_revisions:
            with self.subTest(revision=revision):
                # terminal이 생긴 그 revision에서 ledger와 staging이 비어 있다.
                self.assertEqual(revision["ledger"], 0,
                                 "terminal 시점에 ledger가 남아 있다")
                self.assertFalse(revision["staged"],
                                 "terminal 시점에 raw staging이 남아 있다")

    def test_consecutive_sequences_each_get_one_terminal(self):
        group = self.group
        digests = []
        for _ in range(3):
            terminal = group.wait_terminal()
            self.assertIsNotNone(terminal)
            digests.append(terminal.sequence_sha256)
            # 꺼내면 비워진다 — 같은 terminal이 두 번 방출되지 않는다.
            self.assertIsNotNone(group.coordinator.take_scenario_rx_terminal())
            self.assertIsNone(group.coordinator.take_scenario_rx_terminal())
        self.assertEqual(len(digests), 3)
        # 같은 fixture를 반복 방송하므로 digest는 같다 — 중요한 것은 매번 하나씩이라는 것.
        self.assertTrue(all(len(value) == 64 for value in digests))

    def test_launcher_projection_stamps_endpoint_id_and_omits_corpus_phase(self):
        group = self.group
        group.wait_terminal()
        projection = launcher.build_scenario_rx_projection(
            endpoint_id="MASS-A", endpoint=group.mass_a,
            resolved=_Resolved(), run_root=None)
        self.assertIsNotNone(projection)
        record = launcher.scenario_rx_emit_terminal(projection)
        self.assertIsNotNone(record, "projection이 terminal을 내보내지 않았다")
        self.assertEqual(record["event"], scenario_tbb.ADMISSION_TERMINAL_EVENT)
        self.assertEqual(record["endpoint_id"], "MASS-A")
        for field in scenario_tbb.ADMISSION_TERMINAL_FIELDS:
            with self.subTest(field=field):
                self.assertIn(field, record)
        self.assertNotIn("corpus_id", record)
        self.assertNotIn("phase", record)
        # 두 번째 방출은 없다.
        self.assertIsNone(launcher.scenario_rx_emit_terminal(projection))
        self.assertEqual(len(projection.events), 1)

    def test_only_mass_a_gets_an_rx_projection(self):
        group = self.group
        for endpoint_id in ("ROC", "MASS-B"):
            with self.subTest(endpoint=endpoint_id):
                self.assertIsNone(launcher.build_scenario_rx_projection(
                    endpoint_id=endpoint_id, endpoint=group.mass_a,
                    resolved=_Resolved(), run_root=None))
        self.assertIsNone(launcher.build_scenario_rx_projection(
            endpoint_id="MASS-A", endpoint=group.mass_a,
            resolved=_Resolved(profile_id=""), run_root=None))


class DisabledLedgerTest(unittest.TestCase):
    """scenario profile이 아니면 ledger도 staging도 만들지 않는다."""

    def test_nothing_is_recorded_when_disabled(self):
        group = _Group(enable_rx=False)
        group.start()
        group.drive(60)
        self.assertEqual(group.coordinator.state.scenario_rx, ())
        self.assertIsNone(group.coordinator.state.scenario_rx_staged)
        self.assertIsNone(group.coordinator.scenario_rx_terminal())


class PartialAndTamperedRxTest(unittest.TestCase):
    """반례 — 불완전·중복·변조·검증 실패에서 성공 terminal이 없다."""

    def setUp(self):
        self.group = _Group()
        self.group.install_invariants(self)
        self.group.start()
        self.group.stop_broadcaster(self)
        # 정지 뒤 남은 terminal을 비워 시험 구간을 깨끗하게 만든다.
        while self.group.coordinator.take_scenario_rx_terminal() is not None:
            pass
        self.ids = DeterministicIdSource(31337)

    def _deliver(self, fragments, *, packet_ids=None):
        """production RX 경로로 직접 배달한다 — `handle_recovered_packet` → decode → `handle_message`."""
        from vdeter.common.contracts.phy import RecoveredPacket, RecoveredPacketSet
        from vdeter.common.contracts.mac import MacMessageInput
        from vdeter.common.contracts.phy import PhyRecoveryStatus
        from vdeter.mac.tbb import UPPER_CHANNEL

        mass_a = self.group.mass_a
        results = []
        for index, fragment in enumerate(fragments):
            packet_id = (packet_ids[index] if packet_ids is not None
                         else self.ids.new_packet_id())
            now = self.group.coordinator._utc(
                self.group.coordinator._now_utc_nanoseconds())
            recovered = RecoveredPacketSet(
                channel=UPPER_CHANNEL, received_at=now,
                status=PhyRecoveryStatus.RECOVERED,
                packets=(RecoveredPacket(
                    packet_id=packet_id, link_id=LinkId(11),
                    channel=UPPER_CHANNEL, received_at=now,
                    packet=fragment["packet"]),))
            action = mass_a.stage4.mac.handle_recovered_packet(recovered)
            self.assertFalse(action.is_err, action)
            decoded = mass_a._link.decode_packet(LinkDecodeRequest(
                packet_id=packet_id, link_id=LinkId(11), received_at=now,
                packet=fragment["packet"]))
            if decoded.is_err:
                results.append(("decode_err", decoded.error))
                continue
            handled = mass_a.stage4.mac.handle_message(
                MacMessageInput(decoded=decoded.value, channel=UPPER_CHANNEL))
            results.append(("handled", handled))
        return results

    def test_three_fragments_produce_no_success_terminal(self):
        _manifest, loaded = _frozen("B")
        self._deliver(loaded["fragments"][:3])
        self.assertIsNone(self.group.coordinator.scenario_rx_terminal(),
                          "3개만 받았는데 terminal이 생겼다")
        self.assertEqual(len(self.group.coordinator.state.scenario_rx), 3)

    def test_frozen_corpus_fourth_fragment_is_refused_by_the_trust_store(self):
        """harness trust store는 frozen corpus signer와 다르다 — production code 보존."""
        _manifest, loaded = _frozen("B")
        results = self._deliver(loaded["fragments"])
        kinds = [item[0] for item in results]
        self.assertEqual(kinds[:3], ["handled"] * 3,
                         "앞 세 fragment는 production 경로를 통과해야 한다")
        self.assertEqual(kinds[3], "decode_err",
                         "네 번째 fragment가 거부되지 않았다")
        error = results[3][1]
        self.assertEqual(getattr(error.code, "value", str(error.code)),
                         "LINK_TBB_FINGERPRINT_MISMATCH")
        # 성공 terminal은 없다.
        self.assertIsNone(self.group.coordinator.scenario_rx_terminal())

    def test_frozen_fragment_digests_match_the_manifest_on_the_real_path(self):
        """실제 RX 경로로 들어온 frozen bytes의 digest가 manifest 값과 같다."""
        manifest, loaded = _frozen("A")
        entry = profile.corpus_entry(manifest, "A")
        self._deliver(loaded["fragments"][:3])
        ledger = self.group.coordinator.state.scenario_rx
        self.assertEqual(len(ledger), 3)
        declared = [item["sha256"] for item in entry["fragments"][:3]]
        self.assertEqual([item.packet_sha256 for item in ledger], declared,
                         "실제 수신 bytes digest가 manifest와 다르다")

    def test_a_single_tampered_byte_changes_the_observed_digest(self):
        _manifest, loaded = _frozen("B")
        fragment = dict(loaded["fragments"][0])
        clean = fragment["packet"]
        tampered = bytearray(clean)
        tampered[20] ^= 0x01
        fragment["packet"] = bytes(tampered)
        self._deliver([fragment])
        ledger = self.group.coordinator.state.scenario_rx
        if ledger:
            self.assertNotEqual(ledger[0].packet_sha256,
                                hashlib.sha256(clean).hexdigest())
        # CRC 검사에서 먼저 걸릴 수도 있다 — 어느 쪽이든 성공 terminal은 없다.
        self.assertIsNone(self.group.coordinator.scenario_rx_terminal())

    def test_a_duplicate_packet_id_does_not_grow_the_map(self):
        _manifest, loaded = _frozen("B")
        packet_id = self.ids.new_packet_id()
        self._deliver([loaded["fragments"][0]], packet_ids=[packet_id])
        first = len(self.group.coordinator.state.scenario_rx)
        self._deliver([loaded["fragments"][0]], packet_ids=[packet_id])
        self.assertEqual(len(self.group.coordinator.state.scenario_rx), first,
                         "같은 packet ID가 entry를 늘렸다")

    def test_a_fifth_packet_cannot_grow_the_map(self):
        _manifest, loaded = _frozen("B")
        # 20, 21-1, 21-2 를 넣고(3), 같은 candidate에 21-1을 한 번 더 시도한다.
        self._deliver(loaded["fragments"][:3])
        self.assertEqual(len(self.group.coordinator.state.scenario_rx), 3)
        for _ in range(4):
            self._deliver([loaded["fragments"][1]])
        self.assertLessEqual(len(self.group.coordinator.state.scenario_rx),
                             SCENARIO_RX_MAX_FRAGMENTS,
                             "map이 4를 넘었다")
        self.assertEqual(self.group.violations, [])

    def test_a_new_type20_clears_the_previous_sequence_entries(self):
        """이전 sequence의 stale packet이 새 sequence에 결합되지 않는다."""
        _manifest, b_loaded = _frozen("B")
        _manifest_a, a_loaded = _frozen("A")
        self._deliver(b_loaded["fragments"][:3])
        before = [item.packet_sha256
                  for item in self.group.coordinator.state.scenario_rx]
        self.assertEqual(len(before), 3)
        # 다른 corpus의 Type 20이 들어오면 새 sequence다.
        self._deliver(a_loaded["fragments"][:1])
        after = [item.packet_sha256
                 for item in self.group.coordinator.state.scenario_rx]
        self.assertEqual(len(after), 1, "이전 sequence entry가 남았다")
        self.assertNotIn(before[0], after)

    def test_mixing_a_and_b_fragments_yields_no_success_terminal(self):
        _manifest, b_loaded = _frozen("B")
        _manifest_a, a_loaded = _frozen("A")
        mixed = [b_loaded["fragments"][0], a_loaded["fragments"][1],
                 b_loaded["fragments"][2], a_loaded["fragments"][3]]
        self._deliver(mixed)
        self.assertIsNone(self.group.coordinator.scenario_rx_terminal(),
                          "A/B를 섞었는데 성공 terminal이 생겼다")


class CleanupDiscardTest(unittest.TestCase):
    """cleanup과 RX 비활성화에서 raw bytes·ledger·미방출 terminal이 남지 않는다."""

    def setUp(self):
        self.group = _Group()
        self.group.install_invariants(self)
        self.group.start()

    def test_clear_primitive_drops_everything(self):
        group = self.group
        group.wait_terminal()
        # terminal을 소비하지 않은 상태에서 정리한다.
        self.assertIsNotNone(group.coordinator.scenario_rx_terminal())
        with group.mass_a.stage4.lock:
            self.assertTrue(group.coordinator.clear_scenario_rx())
        self.assertEqual(group.coordinator.state.scenario_rx, ())
        self.assertIsNone(group.coordinator.state.scenario_rx_staged)
        self.assertIsNone(group.coordinator.state.scenario_rx_terminal)
        with group.mass_a.stage4.lock:
            self.assertFalse(group.coordinator.clear_scenario_rx())

    def test_disabling_rx_is_a_cleanup(self):
        group = self.group
        group.wait_terminal()
        group.coordinator.set_scenario_rx_enabled(False)
        self.assertEqual(group.coordinator.state.scenario_rx, ())
        self.assertIsNone(group.coordinator.state.scenario_rx_staged)
        self.assertIsNone(group.coordinator.state.scenario_rx_terminal)
        # 끈 뒤에는 더 기록되지 않는다.
        group.drive(60)
        self.assertEqual(group.coordinator.state.scenario_rx, ())
        self.assertIsNone(group.coordinator.state.scenario_rx_staged)

    def test_no_raw_bytes_remain_in_state_after_cleanup(self):
        """state 어디에도 raw packet bytes가 남지 않는다."""
        group = self.group
        group.wait_terminal()
        with group.mass_a.stage4.lock:
            group.coordinator.clear_scenario_rx()
        state = group.coordinator.state
        self.assertEqual(
            [item for item in state.scenario_rx], [],
            "ledger에 raw bytes가 남았다")
        self.assertIsNone(state.scenario_rx_staged)


class EvidenceChainTest(unittest.TestCase):
    """TX terminal만으로는 verified reception을 주장할 수 없다 (§5.7)."""

    def test_tx_and_rx_terminals_are_separate_events(self):
        self.assertNotEqual(scenario_tbb.SEQUENCE_TERMINAL_EVENT,
                            scenario_tbb.ADMISSION_TERMINAL_EVENT)
        # TX terminal의 field에는 admission 결과가 없다.
        source = (_VDETER_ROOT / "apps" / "endpoint_launcher.py").read_text(
            encoding="utf-8")
        start = source.index("def scenario_tx_emit_terminal(")
        end = source.index("\ndef ", start + 1)
        tx_region = source[start:end]
        for field in ("admission_outcome", "board_fingerprint",
                      "received_at_utc_ns"):
            with self.subTest(field=field):
                self.assertNotIn(field, tx_region,
                                 "TX terminal이 admission field를 합성했다")

    def test_admission_terminal_does_not_claim_corpus_or_phase(self):
        source = (_VDETER_ROOT / "apps" / "endpoint_launcher.py").read_text(
            encoding="utf-8")
        start = source.index("def scenario_rx_emit_terminal(")
        end = source.index("\ndef ", start + 1)
        rx_region = source[start:end]
        for token in ('"corpus_id"', '"phase"'):
            with self.subTest(token=token):
                self.assertNotIn(token, rx_region)


if __name__ == "__main__":
    unittest.main()
