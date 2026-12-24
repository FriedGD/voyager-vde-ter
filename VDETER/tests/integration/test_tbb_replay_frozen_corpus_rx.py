"""Slice F 보완 — frozen A/B를 **승인된 trust store**로 끝까지 검증하는 RX integration.

동결 명세 `three-scenario-rf-delivery-spec.md` `IMPLEMENTATION-FROZEN v1.1.2`
(SHA-256 `dfbf96952bd0b9eb7cf9bbe6b81ad5cad56bd1071a4a57862b562965ea6872b7`)
§5.7·§6.2.

`test_tbb_replay_rx_admission.py`의 성공 terminal은 **software harness의 자체 signer**
TBB로 검증된 것이다. frozen A/B는 harness trust certificate가 corpus signer와 달라
네 번째 fragment에서 `LINK_TBB_FINGERPRINT_MISMATCH`로 거부된다. 그래서 그 파일만으로는
"frozen corpus verified"라고 말할 수 없다 — 이 파일이 그 공백을 닫는다.

새 production 수신 경로나 decoder를 만들지 않는다. `runtime/endpoint.py::_deliver_recovered`
와 **같은 순서**로 production 부품을 직접 돌린다.

```text
frozen raw fragment 4개
 → mac.handle_recovered_packet(RecoveredPacketSet)     raw staging (transition 1)
 → link.decode_packet(LinkDecodeRequest)               production Link parser
      → TbbAssembler.process(...)                      기존 assembler
      → verify_tbb_digest(...)                         production ECDSA
 → mac.handle_message(MacMessageInput)                 승격 + admission + terminal
                                                        (transition 2, 동일 revision)
 → SCENARIO_TBB_ADMISSION_TERMINAL
```

## atomicity 구조 (정확히)

전체가 한 revision인 것이 **아니다**. 두 transition이다.

1. `handle_recovered_packet` transition에서 raw staging을 commit한다.
2. packet ID가 결속된 decode 결과를 넘긴 뒤, 다음 `handle_message` transition에서
   승격·verified·admission·terminal을 **동일 revision**으로 commit한다.

안전 근거는 네 가지다 — `Stage4Mac`의 동일 endpoint `RLock`, staged packet ID와 decoded
packet ID의 exact match, 최종 결합이 한 `handle_message` revision, 그리고 lock을 쥔 채
I/O·대기를 하지 않는 것. 새 lock·transaction manager·IPC를 만들지 않는다.

## 승인된 trust material

`VDETER_APPROVED_TRUST_STORE`(PEM 경로)가 주어질 때만 실행한다. 없으면 SKIP이며 **다른
signer로 우연히 성공하지 않는다**. production fingerprint 검사·signature verification·
allowlist를 완화하지 않고, private key를 읽지 않으며, tracked repo trust 디렉터리로
fallback하지 않는다.

기대값(전체 digest 일치만 통과, prefix 금지):

- trust store DER SHA-256 == manifest `signer_certificate_sha256`
- 6-byte fingerprint == manifest `provisioned_fingerprint`
"""

from __future__ import annotations

import hashlib
import json
import os
import unittest
from pathlib import Path
from threading import RLock

from vdeter.b210_system.scenarios import tbb_replay_profile as profile
from vdeter.common.contracts.link import LinkDecodeRequest
from vdeter.common.contracts.mac import MacMessageInput
from vdeter.common.contracts.phy import (
    PhyRecoveryStatus,
    RecoveredPacket,
    RecoveredPacketSet,
)
from vdeter.common.identifiers import DeterministicIdSource, LinkId, StationId
from vdeter.common.random_source import SeededRandomSource
from vdeter.common.results import Ok
from vdeter.common.time import TestTimeSource
from vdeter.link.data_plane import LinkDataPlane
from vdeter.link.messages.builtins import build_message_registry
from vdeter.link.tbb.crypto import TrustedTbbCertificate, certificate_fingerprint
from vdeter.mac.coordinator import MacCoordinator
from vdeter.mac.interface import Stage4Mac
from vdeter.mac.models import (
    SCENARIO_RX_FRAGMENT_ORDER,
    MacStateRepository,
)
from vdeter.mac.tbb import (
    WIDEBAND_LOWER_CHANNEL,
    WIDEBAND_UPPER_CHANNEL,
    build_allowlist_tbb_profile,
)
from vdeter.profiles.link_phy import (
    build_link_profile_registry,
    build_phy_profile_registry,
)
from vdeter.profiles.models import RegistryScope
from vdeter.runtime.mac_commands import EndpointHealthLog, MacCommandOutbox

_VDETER_ROOT = Path(__file__).resolve().parents[2]

_TRUST_ENV = "VDETER_APPROVED_TRUST_STORE"
_UNAVAILABLE = "APPROVED_TRUST_MATERIAL_UNAVAILABLE"

def _expected_sequence():
    """corpus A/B의 기대 sequence digest — **동결 manifest**에서 읽는다 (§6.2).

    corpus는 UTC 날짜마다 재생성되므로 digest를 코드에 박으면 재생성마다 시험을 고쳐야
    한다. 권위는 manifest이고, manifest 선언값이 실제 fragment bytes와 같은지는
    `validate_corpus_manifest`와 `tbb_replay_package_check.py`가 따로 확인한다.
    """
    import json as _json

    from vdeter.b210_system.scenarios import tbb_replay_profile as _profile

    path = _VDETER_ROOT / _profile.CORPUS_MANIFEST_RELPATH
    manifest = _profile.validate_corpus_manifest(
        _json.loads(path.read_text(encoding="utf-8")))
    return {str(item["corpus_id"]): item["sequence_sha256"]
            for item in manifest["corpora"]}


#: corpus A/B의 기대 sequence digest (§6.2 frozen 값, manifest 권위).
EXPECTED_SEQUENCE = _expected_sequence()
EXPECTED_VERSION = {"A": 1, "B": 2}


def _approved_trust_path():
    value = os.environ.get(_TRUST_ENV)
    if not value:
        return None
    path = Path(value)
    return path if path.is_file() else None


def _manifest():
    raw = (_VDETER_ROOT / profile.CORPUS_MANIFEST_RELPATH).read_bytes()
    return raw, profile.validate_corpus_manifest(json.loads(raw.decode("utf-8")))


class _ApprovedTrustStore:
    """승인 identity root의 trust store PEM **하나만** 신뢰한다.

    fallback 탐색을 하지 않는다 — 생성자가 받은 인증서가 전부다. production
    `verify_tbb_digest`가 이 store에서 받은 인증서로 서명을 검증하며, 검증 로직 자체는
    건드리지 않는다.
    """

    __slots__ = ("_certificates",)

    def __init__(self, certificates: tuple) -> None:
        self._certificates = tuple(certificates)

    def find_approved_certificates(self, fingerprint, received_at):
        return Ok(self._certificates)


def _certificate_der(pem: bytes) -> bytes:
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization

    return x509.load_pem_x509_certificate(pem).public_bytes(
        serialization.Encoding.DER)


class _Stack:
    """승인 trust store를 쓰는 MASS-A 수신 stack 하나.

    production 부품만 조립한다 — `LinkDataPlane`, `MacCoordinator`, `Stage4Mac`.
    """

    def __init__(self, *, trust_pem: bytes, manifest: dict, corpus_id: str,
                 now_utc_nanoseconds: int):
        from vdeter.b210_system.deployment import (
            UTC_DAY_TBB_VALIDITY_MINUTES,
            build_deployment_profile,
            build_tbb_fixture,
        )
        from vdeter.link.tbb.crypto import LinkCryptoDependencies
        from vdeter.mac.models import MacRuntimeProfile, TbbSelectionPolicy

        certificate_der = _certificate_der(trust_pem)
        computed = certificate_fingerprint(certificate_der)
        assert not computed.is_err, computed
        self.fingerprint_bytes = computed.value

        messages = build_message_registry(RegistryScope.OPERATIONAL).value
        link_profiles = build_link_profile_registry(RegistryScope.OPERATIONAL).value
        phy_profiles = build_phy_profile_registry(RegistryScope.OPERATIONAL).value
        messages.freeze()
        link_profiles.freeze()
        phy_profiles.freeze()

        self.clock = TestTimeSource(now_utc_nanoseconds)
        self.ids = DeterministicIdSource(90210)
        trust = _ApprovedTrustStore(
            (TrustedTbbCertificate("identity-root", certificate_der),))
        # MASS-A는 signer를 쓰지 않는다 — 수신·검증만 한다.
        self.link = LinkDataPlane(
            self.ids, messages, link_profiles,
            crypto_dependencies=LinkCryptoDependencies(None, trust))

        # allowlist는 manifest가 선언한 A·B 두 항목이다 (§5.6.1).
        entries = profile.allowlist_entries(manifest)
        # deployment는 corpus manifest가 선언한 control station을 그대로 쓴다.
        deployment = build_deployment_profile(
            expected_fingerprint=self.fingerprint_bytes,
            tbb_fixture=build_tbb_fixture(
                start_time=entries[0]["start_time"],
                validity=UTC_DAY_TBB_VALIDITY_MINUTES),
            tbb_control_station_id=manifest["control_station_id"],
        )
        allowlist = tuple(
            build_allowlist_tbb_profile(
                deployment,
                bulletin_board_version=item["bulletin_board_version"],
                start_time=item["start_time"],
                wideband=True)
            for item in entries)
        # allowlist fingerprint가 manifest의 semantic fingerprint와 같아야 한다 —
        # 다르면 admission이 FIXTURE_MISMATCH가 되므로 조립 단계에서 확인한다.
        self.allowlist_fingerprints = {
            item["bulletin_board_version"]: item["fingerprint"]
            for item in entries}
        for canonical, item in zip(allowlist, entries):
            assert canonical.canonical_tbb_fingerprint == item["fingerprint"], (
                "allowlist fingerprint가 manifest semantic fingerprint와 다르다")

        self.profile = MacRuntimeProfile(
            canonical_tbb=allowlist[0],
            deployment_fingerprint=allowlist[0].canonical_tbb_fingerprint,
            local_station_id=StationId(111_111_111),
            is_control=False,
            transmit_lead_nanoseconds=300_000_000,
            receive_lead_nanoseconds=20_000_000,
            channel_switch_gap_nanoseconds=0,
            sample_rate_hz=25_000,
            schedule_horizon_nanoseconds=840_000_000,
            # corpus는 `wideband=True` slot map으로 생성됐다(manifest
            # `slot_map_identical=True`). 그래서 wideband alias를 쓴다.
            lower_channel=WIDEBAND_LOWER_CHANNEL,
            upper_channel=WIDEBAND_UPPER_CHANNEL,
            tbb_allowlist_profiles=allowlist,
            # §6.1 scenario 정책. 선택 순서만 바꾸며 검증은 동일하다.
            tbb_selection_policy=TbbSelectionPolicy.RECEIVED_AT,
        )
        self.repository = MacStateRepository()
        self.coordinator = MacCoordinator(
            profile=self.profile, deployment=deployment,
            time_source=self.clock, random_source=SeededRandomSource(7),
            id_source=self.ids, link_profile_registry=link_profiles,
            phy_profile_registry=phy_profiles, repository=self.repository)
        self.coordinator.set_scenario_rx_enabled(True)
        self.lock = RLock()
        self.outbox = MacCommandOutbox(self.ids, self.lock, EndpointHealthLog())
        self.mac = Stage4Mac(self.coordinator, self.repository, self.outbox,
                             self.lock, self.ids)
        self.corpus_id = corpus_id
        #: commit 관찰 기록.
        self.terminal_revisions = []
        self.max_ledger = 0
        self.staged = []
        self._install_hook()

    def _install_hook(self):
        seen = {"terminal": None}

        def hook(next_state):
            self.max_ledger = max(self.max_ledger, len(next_state.scenario_rx))
            if next_state.scenario_rx_staged is not None:
                self.staged.append(next_state.scenario_rx_staged)
            terminal = next_state.scenario_rx_terminal
            if terminal is not None and terminal is not seen["terminal"]:
                self.terminal_revisions.append({
                    "ledger": len(next_state.scenario_rx),
                    "staged": next_state.scenario_rx_staged is not None,
                })
            seen["terminal"] = terminal

        self.repository.set_commit_hook(hook)

    def deliver(self, fragment, *, packet_id=None):
        """`_deliver_recovered`와 같은 순서로 fragment 하나를 배달한다."""
        packet_id = packet_id or self.ids.new_packet_id()
        received_at = self.clock.now_utc()
        recovered = RecoveredPacketSet(
            channel=WIDEBAND_UPPER_CHANNEL, received_at=received_at,
            status=PhyRecoveryStatus.RECOVERED,
            packets=(RecoveredPacket(
                packet_id=packet_id, link_id=LinkId(11), channel=WIDEBAND_UPPER_CHANNEL,
                received_at=received_at, packet=fragment["packet"]),))
        action = self.mac.handle_recovered_packet(recovered)
        if action.is_err:
            return ("recovered_err", action.error, received_at)
        decoded = self.link.decode_packet(LinkDecodeRequest(
            packet_id=packet_id, link_id=LinkId(11), received_at=received_at,
            packet=fragment["packet"]))
        if decoded.is_err:
            return ("decode_err", decoded.error, received_at)
        handled = self.mac.handle_message(
            MacMessageInput(decoded=decoded.value, channel=WIDEBAND_UPPER_CHANNEL))
        return ("handled", handled, received_at)


def _skip_reason():
    if _approved_trust_path() is None:
        return (f"{_UNAVAILABLE}: {_TRUST_ENV}에 승인된 deployment identity root의 "
                f"trust store PEM 경로를 주어야 한다. 기본 개발환경에서는 다른 "
                f"signer로 우연히 성공시키지 않고 건너뛴다.")
    return None


@unittest.skipIf(_skip_reason() is not None, _skip_reason() or "")
class ApprovedTrustMaterialTest(unittest.TestCase):
    """승인 public trust material의 **전체 digest**를 확인한다 (prefix 금지)."""

    def setUp(self):
        self.raw, self.manifest = _manifest()
        self.trust_pem = _approved_trust_path().read_bytes()

    def test_trust_store_der_digest_matches_the_manifest_signer(self):
        observed = hashlib.sha256(_certificate_der(self.trust_pem)).hexdigest()
        expected = self.manifest["signer_certificate_sha256"]
        # manifest는 **DER canonical** digest를 기록한다(generator `preflight_signer`).
        self.assertEqual(observed, expected,
                         "trust store DER digest가 manifest signer와 다르다")
        self.assertEqual(len(expected), 64)

    def test_provisioned_fingerprint_matches_the_manifest(self):
        computed = certificate_fingerprint(_certificate_der(self.trust_pem))
        self.assertFalse(computed.is_err)
        self.assertEqual(computed.value.hex(),
                         self.manifest["provisioned_fingerprint"])

    def test_prefix_match_is_not_accepted(self):
        expected = self.manifest["signer_certificate_sha256"]
        observed = hashlib.sha256(_certificate_der(self.trust_pem)).hexdigest()
        self.assertEqual(observed, expected)
        # prefix만 같은 값은 통과가 아니다.
        self.assertNotEqual(observed, expected[:32])
        self.assertTrue(observed.startswith(expected[:12]))
        self.assertEqual(observed, expected)

    def test_tracked_repo_trust_is_not_the_approved_root(self):
        """tracked repo trust로 fallback하면 안 된다 — 다른 인증서다."""
        tracked = (_VDETER_ROOT / "configs" / "b210_system" / "trust"
                   / "tbb_trust_store.pem")
        if not tracked.is_file():
            self.skipTest("tracked trust store가 없다")
        self.assertNotEqual(
            hashlib.sha256(_certificate_der(tracked.read_bytes())).hexdigest(),
            self.manifest["signer_certificate_sha256"],
            "tracked repo trust가 승인 root와 같다면 이 대조는 무의미하다")


@unittest.skipIf(_skip_reason() is not None, _skip_reason() or "")
class FrozenCorpusPositiveRxTest(unittest.TestCase):
    """frozen A/B 4/4 production verification + admission terminal."""

    def setUp(self):
        self.raw, self.manifest = _manifest()
        self.trust_pem = _approved_trust_path().read_bytes()

    def _run_corpus(self, corpus_id):
        entry = profile.corpus_entry(self.manifest, corpus_id)
        loaded = profile.load_corpus_sequence(
            str(_VDETER_ROOT), self.manifest, corpus_id,
            manifest_sha256=hashlib.sha256(self.raw).hexdigest())
        # corpus 자신의 validity 안으로 시계를 둔다 (§6.2). 재서명하지 않는다.
        middle = (entry["valid_from_utc_seconds"]
                  + entry["valid_until_utc_seconds"]) // 2
        stack = _Stack(trust_pem=self.trust_pem, manifest=self.manifest,
                       corpus_id=corpus_id,
                       now_utc_nanoseconds=middle * 1_000_000_000)
        results = []
        for fragment in loaded["fragments"]:
            results.append(stack.deliver(fragment))
            # fragment 간 수신 시각을 벌려 마지막 fragment를 식별할 수 있게 한다.
            stack.clock.advance(1_000_000)
        return stack, entry, loaded, results

    def _assert_corpus(self, corpus_id):
        stack, entry, loaded, results = self._run_corpus(corpus_id)
        kinds = [item[0] for item in results]
        self.assertEqual(kinds, ["handled"] * 4,
                         f"{corpus_id}: 네 fragment가 모두 production 경로를 "
                         f"통과해야 한다 — {results}")

        # --- frozen bytes byte-identical + fragment digest 일치 ---
        declared = entry["fragments"]
        for fragment, source in zip(loaded["fragments"], declared):
            with self.subTest(fragment=source["fragment_index"]):
                path = _VDETER_ROOT / source["relpath"]
                self.assertEqual(fragment["packet"], path.read_bytes())
                self.assertEqual(fragment["packet_sha256"], source["sha256"])

        terminal = stack.coordinator.scenario_rx_terminal()
        self.assertIsNotNone(terminal,
                             f"{corpus_id}: admission terminal이 없다")

        # --- 8 필수 값 ---
        self.assertEqual(terminal.admission_outcome, "ACCEPTED")
        self.assertIsNone(terminal.reason_code)
        self.assertEqual(terminal.bulletin_board_version,
                         EXPECTED_VERSION[corpus_id])
        self.assertEqual(terminal.sequence_sha256,
                         EXPECTED_SEQUENCE[corpus_id],
                         f"{corpus_id}: sequence digest가 frozen 값과 다르다")
        self.assertEqual(terminal.sequence_sha256, entry["sequence_sha256"])
        self.assertEqual(terminal.board_fingerprint,
                         entry["semantic_fingerprint"],
                         f"{corpus_id}: board fingerprint가 manifest semantic "
                         f"fingerprint와 다르다")
        self.assertGreater(terminal.observed_at_monotonic_ns, 0)

        # --- fragment digest 네 개가 manifest와 순서까지 일치 ---
        self.assertEqual(
            [item[0] for item in terminal.fragment_sha256],
            list(SCENARIO_RX_FRAGMENT_ORDER))
        self.assertEqual(
            [item[1] for item in terminal.fragment_sha256],
            [item["sha256"] for item in declared])

        # --- received_at이 마지막 fragment의 production RX UTC ---
        stamps = [item[2].total_nanoseconds() for item in results]
        self.assertEqual(terminal.received_at_utc_ns, stamps[-1],
                         f"{corpus_id}: received_at이 마지막 fragment 수신 "
                         f"UTC가 아니다")
        self.assertEqual(terminal.received_at_utc_ns, max(stamps))

        # --- terminal 정확히 1건, 그 revision에서 raw bytes 0건 ---
        self.assertEqual(len(stack.terminal_revisions), 1,
                         f"{corpus_id}: terminal이 {len(stack.terminal_revisions)}건")
        self.assertEqual(stack.terminal_revisions[0]["ledger"], 0)
        self.assertFalse(stack.terminal_revisions[0]["staged"])
        self.assertLessEqual(stack.max_ledger, 4)
        self.assertEqual(stack.coordinator.state.scenario_rx, ())
        self.assertIsNone(stack.coordinator.state.scenario_rx_staged)

        # --- take는 1회 ---
        with stack.lock:
            self.assertIsNotNone(
                stack.coordinator.take_scenario_rx_terminal())
            self.assertIsNone(stack.coordinator.take_scenario_rx_terminal())
        return stack, terminal

    def test_frozen_a_is_verified_and_admitted(self):
        _stack, terminal = self._assert_corpus("A")
        self.assertEqual(terminal.bulletin_board_version, 1)

    def test_frozen_b_is_verified_and_admitted(self):
        _stack, terminal = self._assert_corpus("B")
        self.assertEqual(terminal.bulletin_board_version, 2)

    def test_a_and_b_use_the_same_approved_trust_store(self):
        digest = hashlib.sha256(_certificate_der(self.trust_pem)).hexdigest()
        self.assertEqual(digest, self.manifest["signer_certificate_sha256"])
        for corpus_id in ("A", "B"):
            with self.subTest(corpus=corpus_id):
                _stack, terminal = self._assert_corpus(corpus_id)
                self.assertEqual(terminal.admission_outcome, "ACCEPTED")

    def test_a_tampered_fragment_is_refused_by_production_verification(self):
        """1 byte 변조는 production 검증에서 거부되고 성공 terminal이 없다."""
        entry = profile.corpus_entry(self.manifest, "B")
        loaded = profile.load_corpus_sequence(
            str(_VDETER_ROOT), self.manifest, "B",
            manifest_sha256=hashlib.sha256(self.raw).hexdigest())
        middle = (entry["valid_from_utc_seconds"]
                  + entry["valid_until_utc_seconds"]) // 2
        stack = _Stack(trust_pem=self.trust_pem, manifest=self.manifest,
                       corpus_id="B",
                       now_utc_nanoseconds=middle * 1_000_000_000)
        fragments = [dict(item) for item in loaded["fragments"]]
        tampered = bytearray(fragments[2]["packet"])
        tampered[30] ^= 0x01
        fragments[2]["packet"] = bytes(tampered)
        for fragment in fragments:
            stack.deliver(fragment)
            stack.clock.advance(1_000_000)
        self.assertIsNone(stack.coordinator.scenario_rx_terminal(),
                          "변조된 sequence가 성공 terminal을 만들었다")
        self.assertEqual(stack.terminal_revisions, [])
        self.assertLessEqual(stack.max_ledger, 4)

    def test_cleanup_discards_staging_ledger_and_pending_terminal(self):
        """cleanup(=RX 비활성화)에서 raw bytes와 미방출 terminal이 남지 않는다."""
        entry = profile.corpus_entry(self.manifest, "A")
        loaded = profile.load_corpus_sequence(
            str(_VDETER_ROOT), self.manifest, "A",
            manifest_sha256=hashlib.sha256(self.raw).hexdigest())
        middle = (entry["valid_from_utc_seconds"]
                  + entry["valid_until_utc_seconds"]) // 2
        stack = _Stack(trust_pem=self.trust_pem, manifest=self.manifest,
                       corpus_id="A",
                       now_utc_nanoseconds=middle * 1_000_000_000)
        # 세 fragment만 배달해 ledger에 raw bytes가 남은 상태를 만든다.
        for fragment in loaded["fragments"][:3]:
            stack.deliver(fragment)
            stack.clock.advance(1_000_000)
        self.assertEqual(len(stack.coordinator.state.scenario_rx), 3)

        with stack.lock:
            cleared = stack.coordinator.clear_scenario_rx()
        self.assertTrue(cleared)
        self.assertEqual(stack.coordinator.state.scenario_rx, ())
        self.assertIsNone(stack.coordinator.state.scenario_rx_staged)
        self.assertIsNone(stack.coordinator.state.scenario_rx_terminal)
        # 두 번째 호출은 상태를 바꾸지 않는다.
        with stack.lock:
            self.assertFalse(stack.coordinator.clear_scenario_rx())

    def test_cleanup_also_drops_an_unemitted_terminal(self):
        _stack, _terminal = None, None
        entry = profile.corpus_entry(self.manifest, "B")
        loaded = profile.load_corpus_sequence(
            str(_VDETER_ROOT), self.manifest, "B",
            manifest_sha256=hashlib.sha256(self.raw).hexdigest())
        middle = (entry["valid_from_utc_seconds"]
                  + entry["valid_until_utc_seconds"]) // 2
        stack = _Stack(trust_pem=self.trust_pem, manifest=self.manifest,
                       corpus_id="B",
                       now_utc_nanoseconds=middle * 1_000_000_000)
        for fragment in loaded["fragments"]:
            stack.deliver(fragment)
            stack.clock.advance(1_000_000)
        self.assertIsNotNone(stack.coordinator.state.scenario_rx_terminal)
        with stack.lock:
            self.assertTrue(stack.coordinator.clear_scenario_rx())
        self.assertIsNone(stack.coordinator.state.scenario_rx_terminal)
        self.assertEqual(stack.coordinator.state.scenario_rx, ())


class UnavailableTrustMaterialTest(unittest.TestCase):
    """승인 material이 없으면 다른 signer로 우연히 성공하지 않는다."""

    def test_skip_reason_is_explicit(self):
        if _approved_trust_path() is not None:
            self.skipTest("승인 trust material이 제공되어 있다")
        reason = _skip_reason()
        self.assertIsNotNone(reason)
        self.assertIn(_UNAVAILABLE, reason)
        self.assertIn(_TRUST_ENV, reason)


if __name__ == "__main__":
    unittest.main()
