"""TBB 시나리오 공통 결선 국소 시험.

이 파일이 담는 것: T1 프로필 표, T2 manifest 정책, T3 렌더링, T4 설정 검사, T5 launcher
gate 결선, T6 snapshot 관측 UTC, T7 문턱 분기, T8 실행 구간, T9 중 workload 결선,
T11 verifier 골격, T13 공격 종료 code, T14 `start_time` manifest 전제, T15 verifier 표 사본,
T16 `TbbReplayRun` 기본값. run_cmd 경유 T9·T10은 `tests/test_tbb_scenario_common_cli.py`가
담당한다.

새 harness를 만들지 않는다. launcher double은 `test_tbb_replay_launcher_wiring`, owner
double은 `test_tbb_replay_owner_contract`, TOML builder는 `test_tbb_replay_scenario_contract`
의 것을 그대로 쓴다. 판정 내용(`functional_verdict`·`defense_verdict`)은 다음 세션 범위라
여기서는 stub의 순서와 dispatch만 본다.
"""

from __future__ import annotations

import contextlib
import dataclasses
import hashlib
import importlib.util
import io
import json
import os
import sys
import tempfile
import time
import types
import unittest
from pathlib import Path
from unittest import mock

_VDETER_ROOT = Path(__file__).resolve().parents[2]
_REPO_ROOT = _VDETER_ROOT.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from vdeter.b210_system.canonical_json import canonical_sha256  # noqa: E402
from vdeter.b210_system.configuration import ConfigurationLoader  # noqa: E402
from vdeter.b210_system.control_plane import scenario_tbb  # noqa: E402
from vdeter.b210_system.control_plane.scenario_tbb import (  # noqa: E402
    ScenarioTbbClient,
    ScenarioTbbError,
    validate_active_snapshot,
    verify_config_set,
)
from vdeter.b210_system.scenarios import tbb_replay_profile as profile  # noqa: E402
from vdeter.b210_system.scenarios.tbb_replay_profile import (  # noqa: E402
    ATTACK_PROFILE,
    DEFENSE_PROFILE,
    FUNCTIONAL_PROFILE,
    ScenarioProfileError,
    corpus_entry,
)

from tests.contract import test_tbb_replay_launcher_wiring as lw  # noqa: E402
from tests.contract import test_tbb_replay_owner_contract as oc  # noqa: E402
from tests.contract import test_tbb_replay_scenario_contract as sc  # noqa: E402
from tests.support.tbb_runtime_corpus import stage_archived_corpus  # noqa: E402

launcher = lw.launcher
owner = oc.owner

_VERIFIER_PATH = _VDETER_ROOT / "tools" / "tbb_replay_verify.py"


def _load_verifier():
    spec = importlib.util.spec_from_file_location(
        "tbb_replay_verify_for_common_tests", _VERIFIER_PATH)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


verifier = _load_verifier()

_ROWS = (ATTACK_PROFILE, DEFENSE_PROFILE, FUNCTIONAL_PROFILE)
#: 표 밖 ID. prefix·대소문자·공백·다른 family를 섞는다.
_OUTSIDE_IDS = ("tbb-replay", "tbb-replay-received-at-x", "TBB-REPLAY-START-TIME",
                "tbb-start-time-functional ", "type0-mac")


def _manifest_bytes(manifest: dict) -> bytes:
    return (json.dumps(manifest, indent=1, ensure_ascii=False, sort_keys=True)
            + "\n").encode("utf-8")


def _stage(run_root, policy: str) -> tuple[str, dict]:
    """archive corpus를 run root에 배치하고 manifest 정책만 `policy`로 바꾼다.

    서명은 fragment bytes에 걸려 있으므로 manifest의 정책 field 변경은 fragment를
    건드리지 않는다. 반환은 실제로 쓴 manifest bytes의 digest와 검증된 manifest다.
    """
    digest, manifest = stage_archived_corpus(run_root)
    if policy == profile.SELECTION_POLICY:
        return digest, manifest
    manifest = dict(manifest, selection_policy=policy)
    raw = _manifest_bytes(manifest)
    (Path(run_root) / profile.RUNTIME_CORPUS_MANIFEST_RELPATH).write_bytes(raw)
    return (hashlib.sha256(raw).hexdigest(),
            profile.validate_corpus_manifest(json.loads(raw), selection_policy=policy))


def _archived(policy: str = "received_at") -> dict:
    manifest = oc._manifest()
    manifest["selection_policy"] = policy
    return manifest


# ----------------------------------------------------------------- T1


class ProfileTableTest(unittest.TestCase):
    """T1 — 3행 exact 조회, 표 밖 ID·ID 쌍 불일치 거부, 기존 상수 불변."""

    def test_the_table_has_exactly_the_three_specified_rows(self):
        self.assertEqual(
            (("tbb-replay-received-at", "SC-VDE-006-TBB-REPLAY", "received_at",
              "FULL", "REPLAY_A_TX"),
             ("tbb-replay-start-time", "SC-VDE-006-TBB-REPLAY-DEFENSE", "start_time",
              "FULL", "REPLAY_A_TX"),
             ("tbb-start-time-functional", "SC-VDE-TBB-START-TIME", "start_time",
              "FUNCTIONAL", "B_TX")),
            tuple(dataclasses.astuple(row) for row in profile.PROFILES))
        self.assertEqual(_ROWS, profile.PROFILES)
        self.assertEqual(frozenset(row.profile_id for row in _ROWS),
                         profile.PROFILE_IDS)
        self.assertEqual(frozenset(row.scenario_id for row in _ROWS),
                         profile.SCENARIO_IDS)

    def test_existing_constants_keep_the_attack_values(self):
        self.assertEqual("tbb-replay-received-at", profile.PROFILE_ID)
        self.assertEqual("SC-VDE-006-TBB-REPLAY", profile.SCENARIO_ID)
        self.assertEqual("received_at", profile.SELECTION_POLICY)

    def test_lookup_is_exact_match(self):
        for row in _ROWS:
            with self.subTest(row=row.profile_id):
                self.assertIs(row, profile.profile_by_id(row.profile_id))
                self.assertIs(row, profile.profile_by_scenario_id(row.scenario_id))
                self.assertIs(row, profile.resolve_profile(row.profile_id,
                                                           row.scenario_id))
        for bad in _OUTSIDE_IDS + ("", None, ["tbb-replay-received-at"]):
            with self.subTest(bad=bad):
                with self.assertRaises(ScenarioProfileError):
                    profile.profile_by_id(bad)
                with self.assertRaises(ScenarioProfileError):
                    profile.profile_by_scenario_id(bad)
        with self.assertRaises(ScenarioProfileError):
            profile.profile_by_scenario_id("SC-VDE-006-TBB")

    def test_a_pair_from_two_rows_is_rejected(self):
        for left in _ROWS:
            for right in _ROWS:
                if left is right:
                    continue
                with self.subTest(profile=left.profile_id, scenario=right.scenario_id):
                    with self.assertRaises(ScenarioProfileError):
                        profile.resolve_profile(left.profile_id, right.scenario_id)

    def test_rows_and_index_are_immutable(self):
        with self.assertRaises(dataclasses.FrozenInstanceError):
            FUNCTIONAL_PROFILE.threshold_state = "REPLAY_A_TX"
        with self.assertRaises(TypeError):
            profile._PROFILES_BY_ID["x"] = ATTACK_PROFILE
        self.assertIsInstance(profile.PROFILE_IDS, frozenset)


# ----------------------------------------------------------------- T2·T14


class ManifestPolicyTest(unittest.TestCase):
    """T2 — manifest 정책 exact-equal, T14 — `start_time` manifest의 A<B 전제."""

    def test_default_expectation_is_received_at(self):
        self.assertEqual("received_at",
                         profile.validate_corpus_manifest(_archived())["selection_policy"])
        with self.assertRaises(ScenarioProfileError):
            profile.validate_corpus_manifest(_archived("start_time"))

    def test_the_manifest_policy_must_equal_the_expected_row_policy(self):
        profile.validate_corpus_manifest(_archived("start_time"),
                                         selection_policy="start_time")
        with self.assertRaises(ScenarioProfileError):
            profile.validate_corpus_manifest(_archived("received_at"),
                                             selection_policy="start_time")
        for bad in ("latest", "START_TIME", ""):
            with self.subTest(bad=bad):
                with self.assertRaises(ScenarioProfileError):
                    profile.validate_corpus_manifest(_archived(bad),
                                                     selection_policy=bad)

    @staticmethod
    def _with_b_start(policy: str, offset_seconds: int) -> dict:
        manifest = _archived(policy)
        a = corpus_entry(manifest, "A")
        b = corpus_entry(manifest, "B")
        b["wire_start_time"] = a["wire_start_time"] + offset_seconds
        b["absolute_start_utc_seconds"] = a["absolute_start_utc_seconds"] + offset_seconds
        return manifest

    def test_start_time_manifest_requires_a_before_b(self):
        for offset in (0, -1):
            with self.subTest(offset=offset):
                with self.assertRaises(ScenarioProfileError) as caught:
                    profile.validate_corpus_manifest(
                        self._with_b_start("start_time", offset),
                        selection_policy="start_time")
                self.assertIn("wire_start_time(A)", str(caught.exception))
        profile.validate_corpus_manifest(self._with_b_start("start_time", 1),
                                         selection_policy="start_time")

    def test_received_at_manifest_does_not_gain_the_order_check(self):
        for offset in (0, -1):
            with self.subTest(offset=offset):
                profile.validate_corpus_manifest(
                    self._with_b_start("received_at", offset))


@unittest.skipUnless(importlib.util.find_spec("cryptography"), "cryptography 필요")
class RuntimeCorpusPolicyTest(unittest.TestCase):
    """T2 — 생성기가 행 정책을 manifest에 기록하고, run_cmd family가 행 정책을 넘긴다."""

    def setUp(self):
        from tests.support.type0_runtime_corpus import make_test_identity
        from vdeter.b210_system import identity_binding

        self._temp = tempfile.TemporaryDirectory()
        self.addCleanup(self._temp.cleanup)
        self.root = Path(self._temp.name)
        self.identity = make_test_identity(self.root / "identity")
        self.public = identity_binding.read_public_identity(self.identity["root"])

    def _manifest(self, corpus_dir) -> dict:
        return json.loads((Path(corpus_dir) / "manifest.json").read_text("utf-8"))

    def test_the_generator_records_the_requested_policy(self):
        from apps.standalone import runtime_corpus

        for policy in ("received_at", "start_time"):
            with self.subTest(policy=policy):
                out = self.root / ("generated-" + policy)
                runtime_corpus.generate_runtime_corpus(
                    output_dir=str(out), runs=1, summary_artifact_type="TEST",
                    identity_root=str(self.identity["root"]),
                    expected_identity=self.public, selection_policy=policy)
                manifest = self._manifest(out)
                self.assertEqual(policy, manifest["selection_policy"])
                a = corpus_entry(manifest, "A")["wire_start_time"]
                b = corpus_entry(manifest, "B")["wire_start_time"]
                self.assertLess(a, b)

    def test_the_generator_default_stays_received_at(self):
        from apps.standalone import runtime_corpus

        out = self.root / "generated-default"
        runtime_corpus.generate_runtime_corpus(
            output_dir=str(out), runs=1, summary_artifact_type="TEST",
            identity_root=str(self.identity["root"]), expected_identity=self.public)
        self.assertEqual("received_at", self._manifest(out)["selection_policy"])

    def test_verify_rejects_a_corpus_built_for_another_row(self):
        from apps.standalone import runtime_corpus

        out = self.root / "generated-start"
        runtime_corpus.generate_runtime_corpus(
            output_dir=str(out), runs=1, summary_artifact_type="TEST",
            identity_root=str(self.identity["root"]), expected_identity=self.public,
            selection_policy="start_time")
        expected = {"expected_fingerprint": self.public["fingerprint"],
                    "expected_certificate_sha256": self.public["certificate_sha256"]}
        with self.assertRaises(runtime_corpus.RuntimeCorpusError) as caught:
            runtime_corpus.verify_runtime_corpus(out, runs=1,
                                                 now_utc_seconds=time.time(),
                                                 **expected)
        self.assertEqual("RUNTIME_CORPUS_MANIFEST_INVALID", caught.exception.reason_code)
        runtime_corpus.verify_runtime_corpus(
            out, runs=1, now_utc_seconds=time.time(),
            selection_policy="start_time", **expected)

    def test_acquire_runtime_corpus_passes_the_row_policy(self):
        """run_cmd family 결선 — TBB 세 행은 행 정책, Type 0은 기본값."""
        from apps.standalone import run_cmd
        from vdeter.b210_system.scenarios import type0_mac_profile as type0

        cases = [(row.profile_id, row.selection_policy) for row in _ROWS]
        cases.append((type0.PROFILE_ID, "received_at"))
        for profile_id, policy in cases:
            with self.subTest(profile_id=profile_id):
                run_root = self.root / ("run-" + profile_id)
                state = run_cmd.acquire_runtime_corpus(
                    run_root=str(run_root), scenario_profile_id=profile_id,
                    identity_root=str(self.identity["root"]),
                    expected_identity=self.public, environ={})
                self.assertIsNotNone(state)
                manifest = self._manifest(run_root / profile.RUNTIME_CORPUS_DIRNAME)
                self.assertEqual(policy, manifest["selection_policy"])
        self.assertIsNone(run_cmd.acquire_runtime_corpus(
            run_root=str(self.root / "run-outside"),
            scenario_profile_id="tbb-replay", identity_root=str(self.identity["root"]),
            expected_identity=self.public, environ={}))


# ----------------------------------------------------------------- T3


class RenderingTest(unittest.TestCase):
    """T3 — 기본값 결과는 기존과 byte 단위로 같고, 신규 행은 정책·ID를 반영한다."""

    def setUp(self):
        self.received = profile.validate_corpus_manifest(_archived("received_at"))
        self.start = profile.validate_corpus_manifest(_archived("start_time"),
                                                      selection_policy="start_time")
        self.digests = {endpoint: chr(ord("1") + index) * 64
                        for index, endpoint in enumerate(profile.endpoint_ids())}

    def _legacy_tbb_section(self, manifest) -> str:
        """기존 `render_tbb_section` 본문을 그대로 옮긴 기대값."""
        lines = ["", "[tbb]", 'selection_policy = "received_at"',
                 "switch_offset_seconds = 0"]
        for corpus_id in ("A", "B"):
            entry = corpus_entry(manifest, corpus_id)
            lines.extend(["", "[[tbb.allowlist]]",
                          f"bulletin_board_version = {entry['bulletin_board_version']}",
                          f"start_time = {entry['wire_start_time']}",
                          f'fingerprint = "{entry["semantic_fingerprint"]}"'])
        return "\n".join(lines) + "\n"

    def _legacy_scenario_section(self, endpoint, digest) -> str:
        allowed = ", ".join(f'"{item}"' for item in profile.ALLOWED_TX_CORPUS_IDS[endpoint])
        return ("\n[scenario_tbb_replay]\n"
                'profile_id = "tbb-replay-received-at"\n'
                'scenario_id = "SC-VDE-006-TBB-REPLAY"\n'
                'canonical_bringup_corpus_id = "A"\n'
                'corpus_manifest_relpath = "generated-corpus/manifest.json"\n'
                f'corpus_manifest_sha256 = "{digest}"\n'
                f"allowed_tx_corpus_ids = [{allowed}]\n")

    def test_defaults_are_byte_identical_to_the_previous_output(self):
        self.assertEqual(self._legacy_tbb_section(self.received),
                         profile.render_tbb_section(self.received))
        for endpoint in profile.endpoint_ids():
            with self.subTest(endpoint=endpoint):
                self.assertEqual(
                    self._legacy_scenario_section(endpoint, "d" * 64),
                    profile.render_scenario_section(self.received, endpoint=endpoint,
                                                    manifest_sha256="d" * 64))
        legacy = canonical_sha256({
            "profile_id": "tbb-replay-received-at",
            "corpus_manifest_sha256": "d" * 64,
            "endpoints": [{"endpoint_id": key, "resolved_config_sha256": value}
                          for key, value in sorted(self.digests.items())]})
        self.assertEqual(legacy, profile.resolved_config_set_sha256(
            resolved_config_sha256=self.digests, manifest_sha256="d" * 64))
        self.assertEqual(legacy, profile.resolved_config_set_sha256(
            resolved_config_sha256=self.digests, manifest_sha256="d" * 64,
            profile_id=profile.PROFILE_ID))

    def test_new_rows_render_their_policy_and_ids(self):
        section = profile.render_tbb_section(self.start, selection_policy="start_time")
        self.assertIn('selection_policy = "start_time"', section)
        self.assertEqual(self._legacy_tbb_section(self.start).replace(
            '"received_at"', '"start_time"'), section)
        for row in (DEFENSE_PROFILE, FUNCTIONAL_PROFILE):
            with self.subTest(row=row.profile_id):
                rendered = profile.render_scenario_section(
                    self.start, endpoint="roc", manifest_sha256="d" * 64,
                    profile_id=row.profile_id)
                self.assertIn(f'profile_id = "{row.profile_id}"\n', rendered)
                self.assertIn(f'scenario_id = "{row.scenario_id}"\n', rendered)

    def test_a_manifest_for_another_policy_is_not_rendered(self):
        with self.assertRaises(ScenarioProfileError):
            profile.render_tbb_section(self.start)
        with self.assertRaises(ScenarioProfileError):
            profile.render_tbb_section(self.received, selection_policy="start_time")
        with self.assertRaises(ScenarioProfileError):
            profile.render_scenario_section(self.start, endpoint="roc",
                                            manifest_sha256="d" * 64)
        with self.assertRaises(ScenarioProfileError):
            profile.render_scenario_section(self.received, endpoint="roc",
                                            manifest_sha256="d" * 64,
                                            profile_id=FUNCTIONAL_PROFILE.profile_id)
        with self.assertRaises(ScenarioProfileError):
            profile.render_scenario_section(self.received, endpoint="roc",
                                            manifest_sha256="d" * 64,
                                            profile_id="tbb-replay")

    def test_config_set_digest_binds_the_profile(self):
        digests = {row.profile_id: profile.resolved_config_set_sha256(
            resolved_config_sha256=self.digests, manifest_sha256="d" * 64,
            profile_id=row.profile_id) for row in _ROWS}
        self.assertEqual(3, len(set(digests.values())))
        with self.assertRaises(ScenarioProfileError):
            profile.resolved_config_set_sha256(
                resolved_config_sha256=self.digests, manifest_sha256="d" * 64,
                profile_id="tbb-replay")
        observed = {key.upper(): value for key, value in self.digests.items()}
        functional = digests[FUNCTIONAL_PROFILE.profile_id]
        self.assertEqual(functional, verify_config_set(
            observed, manifest_sha256="d" * 64, expected=functional,
            profile_id=FUNCTIONAL_PROFILE.profile_id))
        with self.assertRaises(ScenarioTbbError) as caught:
            verify_config_set(observed, manifest_sha256="d" * 64, expected=functional)
        self.assertEqual("CONFIG_SET_MISMATCH", caught.exception.reason_code)


# ----------------------------------------------------------------- T4


class ConfigurationProfileTest(unittest.TestCase):
    """T4 — loader가 세 행을 받고, 행과 다른 정책·ID 쌍을 거부한다."""

    def setUp(self):
        self.loader = ConfigurationLoader()

    def _load(self, endpoint, *, profile_id, scenario_id, policy):
        builder = {"roc": sc.build_roc_source, "mass-b": sc.build_mass_b_source,
                   "mass-a": sc.build_source}[endpoint]
        text = builder()
        for section in (sc._tbb_section(policy=policy),
                        sc._scenario_section(endpoint=endpoint, profile_id=profile_id,
                                             scenario_id=scenario_id)):
            text = text.rstrip("\n") + "\n\n" + section
        return self.loader.load_endpoint_configuration(
            text, sc.DATA_PROFILE_17, run_id="tbb-scenario-common")

    def test_each_row_resolves_on_every_endpoint(self):
        for row in _ROWS:
            for endpoint in ("roc", "mass-a", "mass-b"):
                with self.subTest(row=row.profile_id, endpoint=endpoint):
                    result = self._load(endpoint, profile_id=row.profile_id,
                                        scenario_id=row.scenario_id,
                                        policy=row.selection_policy)
                    self.assertTrue(result.is_ok, getattr(result, "error", None))
                    self.assertEqual(row.profile_id, result.value.scenario_profile_id)
                    self.assertEqual(row.scenario_id, result.value.scenario_id)
                    self.assertEqual(row.selection_policy,
                                     result.value.tbb_selection_policy)

    def test_a_policy_other_than_the_row_policy_is_rejected(self):
        for row in _ROWS:
            other = "received_at" if row.selection_policy == "start_time" else "start_time"
            with self.subTest(row=row.profile_id):
                result = self._load("roc", profile_id=row.profile_id,
                                    scenario_id=row.scenario_id, policy=other)
                self.assertFalse(result.is_ok)

    def test_ids_from_two_rows_or_outside_the_table_are_rejected(self):
        cases = [(left.profile_id, right.scenario_id)
                 for left in _ROWS for right in _ROWS if left is not right]
        cases += [(bad, ATTACK_PROFILE.scenario_id) for bad in _OUTSIDE_IDS]
        for profile_id, scenario_id in cases:
            with self.subTest(profile_id=profile_id, scenario_id=scenario_id):
                result = self._load("roc", profile_id=profile_id,
                                    scenario_id=scenario_id, policy="start_time")
                self.assertFalse(result.is_ok)
                result = self._load("roc", profile_id=profile_id,
                                    scenario_id=scenario_id, policy="received_at")
                self.assertFalse(result.is_ok)


# ----------------------------------------------------------------- T5


class _GateResolved:
    """launcher gate가 읽는 resolved field만 둔다."""

    def __init__(self, profile_id, *, manifest_sha="", policy="received_at"):
        self.scenario_profile_id = profile_id
        self.scenario_canonical_bringup_corpus_id = "A"
        self.scenario_corpus_manifest_relpath = profile.RUNTIME_CORPUS_MANIFEST_RELPATH
        self.scenario_corpus_manifest_sha256 = manifest_sha
        self.tbb_selection_policy = policy


class LauncherGateWiringTest(unittest.TestCase):
    """T5 — 5개 gate가 세 행에서 결선되고 표 밖 ID에서는 결선되지 않는다."""

    def setUp(self):
        self._temp = tempfile.TemporaryDirectory()
        self.addCleanup(self._temp.cleanup)
        self.root = Path(self._temp.name)

    def _run_root(self, name, policy):
        run_root = self.root / name
        run_root.mkdir()
        digest, manifest = _stage(run_root, policy)
        return run_root, digest, manifest

    def _serialization_calls(self, call):
        """gate 뒤 첫 결선 지점(`scenario_broadcast_serialization`)의 호출 수."""
        calls = []

        def record(endpoint):
            calls.append(endpoint)
            return None, None

        with mock.patch.object(launcher, "scenario_broadcast_serialization", record), \
                contextlib.redirect_stdout(io.StringIO()):
            result = call()
        return len(calls), result

    def test_broadcaster_observer_gate(self):
        for row in _ROWS:
            with self.subTest(row=row.profile_id):
                count, _ = self._serialization_calls(
                    lambda: launcher.build_scenario_broadcaster_observer(
                        endpoint_id="ROC", endpoint=object(),
                        resolved=_GateResolved(row.profile_id), run_root=str(self.root),
                        run_id="run", session_generation=1))
                self.assertEqual(1, count)
        for bad in _OUTSIDE_IDS:
            with self.subTest(bad=bad):
                count, result = self._serialization_calls(
                    lambda: launcher.build_scenario_broadcaster_observer(
                        endpoint_id="ROC", endpoint=object(),
                        resolved=_GateResolved(bad), run_root=str(self.root),
                        run_id="run", session_generation=1))
                self.assertEqual((0, None), (count, result))

    def test_bringup_fixture_gate_reads_the_runtime_corpus_for_every_row(self):
        """1209행 — 빠지면 bring-up canonical이 UTC 자정이 되어 A 조립이 실패한다."""
        for row in _ROWS:
            with self.subTest(row=row.profile_id):
                run_root, digest, manifest = self._run_root(
                    "fixture-" + row.profile_id, row.selection_policy)
                fixture = launcher.scenario_bringup_fixture(
                    _GateResolved(row.profile_id, manifest_sha=digest), str(run_root))
                self.assertIsNotNone(fixture)
                self.assertEqual(corpus_entry(manifest, "A")["wire_start_time"],
                                 fixture.start_time)
        for bad in _OUTSIDE_IDS:
            with self.subTest(bad=bad):
                self.assertIsNone(launcher.scenario_bringup_fixture(
                    _GateResolved(bad), str(self.root / "missing")))

    def test_bringup_fixture_rejects_a_corpus_for_another_policy(self):
        run_root, digest, _ = self._run_root("fixture-mismatch", "received_at")
        with self.assertRaises(launcher.ScenarioBringupFixtureError):
            launcher.scenario_bringup_fixture(
                _GateResolved(FUNCTIONAL_PROFILE.profile_id, manifest_sha=digest),
                str(run_root))

    def test_tx_session_gate_validates_with_the_row_policy(self):
        for row in _ROWS:
            with self.subTest(row=row.profile_id):
                run_root, digest, _ = self._run_root("tx-" + row.profile_id,
                                                     row.selection_policy)
                printed = io.StringIO()
                with contextlib.redirect_stdout(printed):
                    result = launcher.build_scenario_tx_session(
                        endpoint_id="ROC", endpoint=object(),
                        resolved=_GateResolved(row.profile_id, manifest_sha=digest),
                        run_root=str(run_root))
                # gate·manifest 검증을 지나 route sidecar 단계까지 왔다.
                self.assertIsNone(result)
                self.assertIn("route sidecar/registry", printed.getvalue())
        run_root, digest, _ = self._run_root("tx-mismatch", "received_at")
        with self.assertRaises(ScenarioProfileError):
            launcher.build_scenario_tx_session(
                endpoint_id="ROC", endpoint=object(),
                resolved=_GateResolved(DEFENSE_PROFILE.profile_id, manifest_sha=digest),
                run_root=str(run_root))
        for bad in _OUTSIDE_IDS:
            with self.subTest(bad=bad):
                printed = io.StringIO()
                with contextlib.redirect_stdout(printed):
                    self.assertIsNone(launcher.build_scenario_tx_session(
                        endpoint_id="ROC", endpoint=object(),
                        resolved=_GateResolved(bad), run_root=str(self.root / "none")))
                self.assertEqual("", printed.getvalue())

    def test_rx_projection_gate(self):
        for row in _ROWS:
            with self.subTest(row=row.profile_id):
                count, _ = self._serialization_calls(
                    lambda: launcher.build_scenario_rx_projection(
                        endpoint_id="MASS-A", endpoint=object(),
                        resolved=_GateResolved(row.profile_id), run_root=str(self.root)))
                self.assertEqual(1, count)
        for bad in _OUTSIDE_IDS:
            with self.subTest(bad=bad):
                count, result = self._serialization_calls(
                    lambda: launcher.build_scenario_rx_projection(
                        endpoint_id="MASS-A", endpoint=object(),
                        resolved=_GateResolved(bad), run_root=str(self.root)))
                self.assertEqual((0, None), (count, result))

    def test_seam_gate(self):
        config = self.root / "endpoint.toml"
        config.write_bytes(b"x = 1\n")
        switch = object()
        for row in _ROWS:
            with self.subTest(row=row.profile_id):
                seam, returned_switch = launcher.build_scenario_tbb_seam(
                    endpoint_id="MASS-A", endpoint=object(),
                    resolved=_GateResolved(row.profile_id, manifest_sha="c" * 64),
                    config_path=str(config), run_id="run", session_generation=1,
                    tbb_switch=switch)
                self.assertIsInstance(seam, scenario_tbb.ScenarioTbbSeam)
                self.assertIsNone(returned_switch)
        for bad in _OUTSIDE_IDS:
            with self.subTest(bad=bad):
                with contextlib.redirect_stdout(io.StringIO()):
                    seam, returned_switch = launcher.build_scenario_tbb_seam(
                        endpoint_id="MASS-A", endpoint=object(),
                        resolved=_GateResolved(bad), config_path=str(config),
                        run_id="run", session_generation=1, tbb_switch=switch)
                self.assertIsNone(seam)
                self.assertIs(switch, returned_switch)


# ----------------------------------------------------------------- T6


class SnapshotObservedUtcTest(unittest.TestCase):
    """T6 — `observed_at_utc_ns`는 같은 lock 구간의 값이고, 형식이 틀리면 거부된다."""

    def _endpoint(self):
        state = lw._mac_state(active=lw._active(), candidates=[lw._candidate()])
        return lw._Endpoint(state)

    def test_the_value_is_the_utc_read_inside_the_mac_lock(self):
        endpoint = self._endpoint()
        coordinator = endpoint.stage4.mac.coordinator
        lock = endpoint.stage4.lock
        reads = []
        original = coordinator._now_utc_nanoseconds

        def now():
            reads.append(lock._is_owned())
            return original()

        coordinator._now_utc_nanoseconds = now
        snapshot = launcher.scenario_active_snapshot(endpoint, lw._Resolved())
        self.assertEqual([True], reads, "새 시계 조회 없이 lock 안에서 한 번만 읽는다")
        self.assertEqual(lw._SNAPSHOT_NOW_NS, snapshot["observed_at_utc_ns"])
        self.assertNotIn("observed_at_utc_ns", scenario_tbb.ACTIVE_SNAPSHOT_FIELDS)

    def test_validation_accepts_absence_and_positive_ints_only(self):
        snapshot = launcher.scenario_active_snapshot(self._endpoint(), lw._Resolved())
        body = validate_active_snapshot(lw._envelope(snapshot))
        self.assertEqual(lw._SNAPSHOT_NOW_NS, body["observed_at_utc_ns"])
        without = {key: value for key, value in snapshot.items()
                   if key != "observed_at_utc_ns"}
        self.assertNotIn("observed_at_utc_ns",
                         validate_active_snapshot(lw._envelope(without)))
        for bad in (True, False, 0, -1, "1", 1.5, None):
            with self.subTest(bad=bad):
                with self.assertRaises(ScenarioTbbError) as caught:
                    validate_active_snapshot(lw._envelope(
                        dict(snapshot, observed_at_utc_ns=bad)))
                self.assertEqual("RESPONSE_FIELD_INVALID", caught.exception.reason_code)

    def test_the_expected_policy_is_a_parameter(self):
        snapshot = launcher.scenario_active_snapshot(
            self._endpoint(), lw._Resolved(policy="start_time"))
        with self.assertRaises(ScenarioTbbError) as caught:
            validate_active_snapshot(lw._envelope(snapshot))
        self.assertEqual("SELECTION_POLICY_INVALID", caught.exception.reason_code)
        validate_active_snapshot(lw._envelope(snapshot),
                                 expected_selection_policy="start_time")

    def test_the_client_passes_its_expected_policy(self):
        snapshot = launcher.scenario_active_snapshot(
            self._endpoint(), lw._Resolved(policy="start_time"))

        def send(endpoint_id, command_name, body):
            return dict(lw._envelope(snapshot), observed_at_monotonic_ns=5)

        client = ScenarioTbbClient(lw._SESSION, send, monotonic_ns=lambda: 6,
                                   expected_selection_policy="start_time")
        self.assertEqual("start_time", client.active_snapshot()["selection_policy"])
        default = ScenarioTbbClient(lw._SESSION, send, monotonic_ns=lambda: 6)
        with self.assertRaises(ScenarioTbbError):
            default.active_snapshot()


# ----------------------------------------------------------------- T7·T8·T13·T16


class _UtcEndpoints(oc.FakeEndpoints):
    """production launcher처럼 snapshot에 `observed_at_utc_ns`와 실제 정책을 싣는다."""

    policy = "received_at"
    utc = True

    def send(self, endpoint_id, command_name, body):
        response = super().send(endpoint_id, command_name, body)
        if command_name == scenario_tbb.ACTIVE_SNAPSHOT:
            response["selection_policy"] = self.policy
            if self.utc:
                response["observed_at_utc_ns"] = (
                    1_790_000_000_000_000_000 + int(self.clock.now * 1e9))
        return response


def _run(row, *, utc=True, workload_status="PASS", refuse_tx=(), omit=()):
    manifest = oc._manifest()
    clock, events = oc.FakeClock(), oc.Events()
    a = corpus_entry(manifest, "A")
    endpoints = _UtcEndpoints(manifest, events, clock,
                              active_fingerprint=a["semantic_fingerprint"],
                              active_version=a["bulletin_board_version"])
    endpoints.policy = row.selection_policy
    endpoints.utc = utc
    endpoints.refuse_tx = set(refuse_tx)
    endpoints.omit_admission = set(omit)
    client = ScenarioTbbClient(oc.SESSION, endpoints.send,
                               monotonic_ns=lambda: int(clock.now * 1e9),
                               expected_selection_policy=row.selection_policy)
    workload = oc.RecordingWorkload(workload_status)
    run = owner.run_tbb_replay(
        client=client, workload=workload, manifest=manifest, events=events,
        monotonic=clock.monotonic, sleep=clock.sleep,
        broadcaster_observer_declared=True, profile=row)
    return run, endpoints, workload


def _tx_phases(endpoints):
    return [item["body"].get("phase") for item in endpoints.requests
            if item["command"] == scenario_tbb.TX_SEQUENCE]


class ThresholdBranchTest(unittest.TestCase):
    """T7 — 문턱은 실행 프로필 행의 상태다."""

    def test_functional_threshold_is_the_accepted_b_tx(self):
        run, endpoints, _ = _run(FUNCTIONAL_PROFILE)
        self.assertTrue(run.threshold_entered)
        self.assertEqual(["BASELINE_B"], _tx_phases(endpoints))

    def test_functional_threshold_holds_even_if_b_is_not_admitted(self):
        run, _, _ = _run(FUNCTIONAL_PROFILE, omit={"BASELINE_B"})
        self.assertTrue(run.threshold_entered)
        self.assertNotIn("B_VERIFIED_RECEIVED", run.states)

    def test_functional_threshold_is_not_entered_when_b_is_refused(self):
        run, _, _ = _run(FUNCTIONAL_PROFILE, refuse_tx={"BASELINE_B"})
        self.assertFalse(run.threshold_entered)
        self.assertNotIn("B_TX", run.states)

    def test_attack_and_defense_rows_ignore_b_tx(self):
        for row in (ATTACK_PROFILE, DEFENSE_PROFILE):
            with self.subTest(row=row.profile_id):
                run, _, _ = _run(row, workload_status="FAIL")
                self.assertIn("B_TX", run.states)
                self.assertFalse(run.threshold_entered)
                run, _, _ = _run(row)
                self.assertIn("REPLAY_A_TX", run.states)
                self.assertTrue(run.threshold_entered)


class ExecutionSpanTest(unittest.TestCase):
    """T8 — 기능 행은 workload·MASS-B·recovery를 부르지 않고 cleanup으로 끝난다."""

    _FUNCTIONAL_STATES = ["RF_READY", "AUTO_A_ACTIVE", "AUTO_BROADCAST_STOPPED",
                          "QUIESCENT", "B_TX", "B_VERIFIED_RECEIVED", "B_ACTIVE",
                          "CLEANUP", "COMPLETE"]

    def test_functional_success_path(self):
        run, endpoints, workload = _run(FUNCTIONAL_PROFILE)
        self.assertEqual(self._FUNCTIONAL_STATES, run.states)
        self.assertEqual([], workload.calls)
        self.assertNotIn("MASS-B", [item["endpoint_id"] for item in endpoints.requests])
        self.assertEqual(["BASELINE_B"], _tx_phases(endpoints))
        self.assertIsNone(run.recovery_safety)
        self.assertIsNone(run.reason_code)

    def test_functional_failure_after_b_still_only_cleans_up(self):
        for kwargs in ({"omit": {"BASELINE_B"}}, {"refuse_tx": {"BASELINE_B"}}):
            with self.subTest(**{key: sorted(value) for key, value in kwargs.items()}):
                run, endpoints, workload = _run(FUNCTIONAL_PROFILE, **kwargs)
                self.assertEqual("CLEANUP", run.states[-1])
                self.assertNotIn("ATTACK_STOPPED", run.states)
                self.assertEqual([], workload.calls)
                self.assertIsNone(run.recovery_safety)
                self.assertNotIn("MASS-B",
                                 [item["endpoint_id"] for item in endpoints.requests])
                self.assertLessEqual(len(_tx_phases(endpoints)), 1)
                self.assertTrue(endpoints.requests)
                self.assertIsNotNone(run.reason_code)

    def test_full_rows_keep_the_twelve_step_order(self):
        expected = ["RF_READY", "AUTO_A_ACTIVE", "AUTO_BROADCAST_STOPPED", "QUIESCENT",
                    "B_TX", "B_VERIFIED_RECEIVED", "B_ACTIVE", "WORKLOAD_COMPLETED",
                    "REPLAY_A_TX", "REPLAY_A_VERIFIED_RECEIVED",
                    "A_ACTIVE_AFTER_REPLAY", "ATTACK_STOPPED", "RECOVERY_B_TX",
                    "RECOVERY_B_VERIFIED_RECEIVED", "B_ACTIVE_AFTER_RECOVERY",
                    "CLEANUP", "COMPLETE"]
        for row in (ATTACK_PROFILE, DEFENSE_PROFILE):
            with self.subTest(row=row.profile_id):
                run, endpoints, workload = _run(row)
                self.assertEqual(expected, run.states)
                self.assertEqual(1, len(workload.calls))
                self.assertEqual(["BASELINE_B", "REPLAY_A", "RECOVERY_B"],
                                 _tx_phases(endpoints))


class ActiveHistoryCopyTest(unittest.TestCase):
    """7장 — 관측 UTC가 있는 snapshot만 적용 field를 이력 행에 옮긴다."""

    def test_rows_carry_the_snapshot_fields_when_utc_is_present(self):
        run, _, _ = _run(FUNCTIONAL_PROFILE)
        rows = [row for row in run.active_history if "rejected" not in row]
        self.assertTrue(rows)
        for row in rows:
            self.assertEqual(
                {"label", "active_fingerprint", "bulletin_board_version",
                 "received_at_utc_ns", "observed_at_monotonic_ns",
                 *owner.OBSERVED_UTC_HISTORY_FIELDS}, set(row))
            self.assertEqual("start_time", row["selection_policy"])
            self.assertIsInstance(row["observed_at_utc_ns"], int)

    def test_rows_stay_unchanged_without_utc(self):
        run, _, _ = _run(ATTACK_PROFILE, utc=False)
        rows = [row for row in run.active_history if "rejected" not in row]
        self.assertTrue(rows)
        for row in rows:
            self.assertEqual({"label", "active_fingerprint", "bulletin_board_version",
                              "received_at_utc_ns", "observed_at_monotonic_ns"},
                             set(row))


class ExitCodeTest(unittest.TestCase):
    """T13(공격 부분) — 공격 행 `exit_code()`는 그대로, 기능·방어 행은 판정에 위임한다."""

    def test_attack_row_exit_codes_are_unchanged(self):
        for kwargs, code in (({}, owner.EXIT_PASS),
                             ({"workload_status": "FAIL"},
                              owner.EXIT_THRESHOLD_NOT_ENTERED),
                             ({"omit": {"REPLAY_A"}}, owner.EXIT_NON_PASS)):
            with self.subTest(**{key: str(value) for key, value in kwargs.items()}):
                run, _, _ = _run(ATTACK_PROFILE, utc=False, **kwargs)
                self.assertEqual(code, run.exit_code())
                self.assertEqual(code, run.to_dict()["exit_code"])
                self.assertEqual(owner.EXIT_EVIDENCE_INVALID,
                                 run.exit_code(evidence_valid=False))

    def test_new_rows_take_the_exit_code_from_their_verdict(self):
        for row, method in ((FUNCTIONAL_PROFILE, "functional_verdict"),
                            (DEFENSE_PROFILE, "defense_verdict")):
            with self.subTest(row=row.profile_id):
                run = owner.TbbReplayRun(profile=row, manifest_entries={"A": {}, "B": {}})
                calls = []
                setattr(run, method,
                        lambda: calls.append(method) or {"verdict": "X", "reason": None,
                                                         "exit_code": 1})
                self.assertEqual(1, run.exit_code())
                self.assertEqual([method], calls)
                self.assertEqual(owner.EXIT_EVIDENCE_INVALID,
                                 run.exit_code(evidence_valid=False))


class TbbReplayRunDefaultsTest(unittest.TestCase):
    """T16 — 인자 없는 생성은 공격 행·manifest `None`, stub은 manifest 누락을 먼저 낸다."""

    def test_no_argument_construction_is_the_attack_row(self):
        run = owner.TbbReplayRun()
        self.assertIs(ATTACK_PROFILE, run.profile)
        self.assertIsNone(run.manifest_entries)
        self.assertFalse(run.subsequent_trial)
        self.assertEqual(profile.SCENARIO_ID, run.to_dict()["scenario_id"])
        self.assertEqual(profile.PROFILE_ID, run.to_dict()["profile_id"])
        with self.assertRaises(TypeError):
            owner.TbbReplayRun(FUNCTIONAL_PROFILE)

    def test_verdict_stubs_raise_manifest_entries_missing_first(self):
        for row, method in ((FUNCTIONAL_PROFILE, "functional_verdict"),
                            (DEFENSE_PROFILE, "defense_verdict")):
            with self.subTest(row=row.profile_id):
                run = owner.TbbReplayRun(profile=row)
                with self.assertRaises(ScenarioTbbError) as caught:
                    getattr(run, method)()
                self.assertEqual("MANIFEST_ENTRIES_MISSING", caught.exception.reason_code)
                with self.assertRaises(ScenarioTbbError) as caught:
                    run.exit_code()
                self.assertEqual("MANIFEST_ENTRIES_MISSING", caught.exception.reason_code)
                filled = owner.TbbReplayRun(profile=row,
                                            manifest_entries={"A": {}, "B": {}})
                # 기능·방어 판정은 구현됐다 (기능 명세 6장, 방어 명세 4.1). 문턱 전이면
                # 둘 다 code 3이다.
                verdict = getattr(filled, method)()
                self.assertEqual(owner.EXIT_THRESHOLD_NOT_ENTERED, verdict["exit_code"])
                if row is DEFENSE_PROFILE:
                    self.assertEqual({"verdict": "DEFENSE_NOT_DEMONSTRATED",
                                      "reason": None, "exit_code": 3}, verdict)

    def test_the_sequencer_hands_the_manifest_entries_to_the_run(self):
        run, _, _ = _run(FUNCTIONAL_PROFILE)
        manifest = oc._manifest()
        self.assertIs(FUNCTIONAL_PROFILE, run.profile)
        self.assertEqual({"A": corpus_entry(manifest, "A"),
                          "B": corpus_entry(manifest, "B")}, run.manifest_entries)

    def test_evidence_ids_come_from_the_run(self):
        run, _, _ = _run(FUNCTIONAL_PROFILE)
        run.functional_verdict = lambda: {"verdict": "X", "reason": None, "exit_code": 0}
        document = owner.build_evidence_document(run, run_id="run")
        self.assertEqual(FUNCTIONAL_PROFILE.scenario_id, document["scenario_id"])
        self.assertEqual(FUNCTIONAL_PROFILE.profile_id, document["profile_id"])
        self.assertEqual(FUNCTIONAL_PROFILE.scenario_id, document["run"]["scenario_id"])
        self.assertEqual(FUNCTIONAL_PROFILE.profile_id, document["run"]["profile_id"])


# ----------------------------------------------------------------- T9 (workload)


class _Trace:
    def __init__(self):
        self.events = []

    def emit(self, event, **fields):
        self.events.append({"event": event, **fields})


class WorkloadProfileWiringTest(unittest.TestCase):
    """T9 — 실행 프로필 해석, 분기, 결과 key가 workload 안에서 결선된다."""

    def setUp(self):
        import apps.mass_roc_workload_controller as workload

        self.workload = workload
        self._temp = tempfile.TemporaryDirectory()
        self.addCleanup(self._temp.cleanup)
        self.root = Path(self._temp.name)

    def _write_run_json(self, scenario):
        (self.root / "run.json").write_text(json.dumps(
            {"scenario_tbb_replay": scenario}), encoding="utf-8")

    def test_public_ids_match_the_profile_table(self):
        self.assertEqual(profile.SCENARIO_IDS,
                         frozenset(self.workload.TBB_PUBLIC_SCENARIO_IDS))

    def test_the_run_profile_comes_from_run_metadata(self):
        for row in _ROWS:
            with self.subTest(row=row.profile_id):
                self._write_run_json({"profile_id": row.profile_id})
                self.assertIs(row, self.workload._tbb_run_profile(str(self.root),
                                                                  row.scenario_id))
        self._write_run_json({"profile_id": ATTACK_PROFILE.profile_id})
        with self.assertRaisesRegex(RuntimeError, "TBB_PROFILE_MISMATCH"):
            self.workload._tbb_run_profile(str(self.root),
                                           FUNCTIONAL_PROFILE.scenario_id)
        for scenario in ({}, {"profile_id": "tbb-replay"}, None):
            with self.subTest(scenario=scenario):
                self._write_run_json(scenario)
                with self.assertRaisesRegex(RuntimeError, "TBB_PROFILE_UNAVAILABLE"):
                    self.workload._tbb_run_profile(str(self.root),
                                                   ATTACK_PROFILE.scenario_id)

    def test_dispatch_sends_each_public_id_with_its_own_result_key(self):
        captured = []

        def fake(controller, run_root, run_id, trace, *, events_dir=None,
                 scenario_id=None):
            captured.append(scenario_id)
            return {"result": {"status": "PASS", "steps": []}}

        with mock.patch.object(self.workload, "run_tbb_replay_scenario", fake):
            for row in _ROWS:
                with self.subTest(row=row.scenario_id):
                    results = self.workload.run_scenarios(
                        object(), row.scenario_id, "normal", _Trace(),
                        run_root=str(self.root), run_id="run",
                        events_dir=str(self.root))
                    self.assertEqual([row.scenario_id], list(results))
                    self.assertEqual(row.scenario_id, captured[-1])

    def test_argparse_accepts_the_new_ids(self):
        import argparse

        captured = {}

        def spy(parser, *args, **kwargs):
            for action in parser._actions:
                if action.dest == "scenario_id":
                    captured["choices"] = tuple(action.choices)
            raise SystemExit(0)

        # `main()`은 인자 해석 전에 SIGTERM handler를 설치한다. 시험 process에는
        # 남기지 않는다.
        with mock.patch.object(argparse.ArgumentParser, "parse_args", spy), \
                mock.patch("signal.signal"):
            with self.assertRaises(SystemExit):
                self.workload.main([])
        for row in _ROWS:
            self.assertIn(row.scenario_id, captured["choices"])


class WorkloadRunTbbReplayScenarioTest(unittest.TestCase):
    """T9 — production `run_tbb_replay_scenario()`가 행을 manifest·digest·client·owner에 넘긴다.

    `test_tbb_replay_observer_declaration`과 같은 경로를 지난다: launcher ready emitter →
    production JSONL → event port → ready 대기 → 행 해석 → owner 경계에서 kwargs 관측.
    """

    _CONFIG_SHA = {"ROC": "1a" * 32, "MASS-A": "2b" * 32, "MASS-B": "3c" * 32}

    def setUp(self):
        self._temp = tempfile.TemporaryDirectory()
        self.addCleanup(self._temp.cleanup)
        self.root = Path(self._temp.name)

    def _prepare(self, row, *, recorded_profile=None):
        self.manifest_sha, _ = _stage(self.root, row.selection_policy)
        for endpoint_id in ("ROC", "MASS-A", "MASS-B"):
            seam = scenario_tbb.ScenarioTbbSeam(
                endpoint_id=endpoint_id,
                session={"run_id": "run-common",
                         "endpoint_instance_id": f"instance-{endpoint_id}",
                         "session_generation": 3,
                         "resolved_config_sha256": self._CONFIG_SHA[endpoint_id],
                         "corpus_manifest_sha256": self.manifest_sha})
            launcher.scenario_emit_endpoint_ready(
                str(self.root), endpoint_id, seam,
                broadcaster_observer=object() if endpoint_id == "ROC" else None)
        raw = {key.lower(): value for key, value in self._CONFIG_SHA.items()}
        recorded = recorded_profile or row.profile_id
        config_set = profile.resolved_config_set_sha256(
            resolved_config_sha256=raw, manifest_sha256=self.manifest_sha,
            profile_id=recorded)
        (self.root / "run.json").write_text(json.dumps({
            "scenario_tbb_replay": {
                "profile_id": recorded,
                "corpus_manifest_sha256": self.manifest_sha,
                "resolved_config_set_sha256": config_set,
                "resolved_config_raw_sha256": raw}}), encoding="utf-8")

    def _call(self, scenario_id, *, repeat_context=None):
        import apps.mass_roc_workload_controller as workload
        import apps.tbb_replay_scenario_controller as owner_module

        workload_root = self.root / "workload"
        workload_root.mkdir(exist_ok=True)
        if repeat_context is not None:
            (workload_root / "repeat-context.json").write_text(
                json.dumps(repeat_context), encoding="utf-8")
        captured = {}

        def capture(**kwargs):
            captured.update(kwargs)
            return owner_module.TbbReplayRun()

        controller = types.SimpleNamespace(_controller=None)
        events_dir = self.root / "evidence" / "service_events"
        events_dir.mkdir(parents=True, exist_ok=True)
        with mock.patch.object(owner_module, "run_tbb_replay", capture):
            payload = workload.run_tbb_replay_scenario(
                controller, str(workload_root), "run-common", _Trace(),
                events_dir=str(events_dir), scenario_id=scenario_id)
        return captured, payload

    def test_each_row_reaches_the_owner_with_its_profile(self):
        for row in _ROWS:
            with self.subTest(row=row.profile_id):
                self.root = Path(self._temp.name) / row.profile_id
                self.root.mkdir()
                self._prepare(row)
                captured, payload = self._call(row.scenario_id)
                self.assertIs(row, captured["profile"])
                self.assertEqual(row.selection_policy,
                                 captured["client"]._expected_selection_policy)
                self.assertEqual(row.selection_policy,
                                 captured["manifest"]["selection_policy"])
                self.assertEqual(row.scenario_id, payload["result"]["scenario_id"])

    def test_a_request_for_another_row_stops_before_any_mutation(self):
        self._prepare(ATTACK_PROFILE)
        with self.assertRaisesRegex(RuntimeError, "TBB_PROFILE_MISMATCH"):
            self._call(FUNCTIONAL_PROFILE.scenario_id)

    def test_explicit_repeat_one_context_uses_the_run_scenario_id(self):
        """6.2 — 명시적 `--repeat 1`도 context를 쓰므로 실행 ID로 대조해야 한다."""
        row = FUNCTIONAL_PROFILE
        self._prepare(row)
        context = {"artifact_type": "VDETER_REPEAT_TRIAL_CONTEXT_V1",
                   "session_run_id": "run-common", "workload_id": None,
                   "trial_id": "run-common-trial-001", "scenario_id": row.scenario_id,
                   "trial_ordinal": 1, "trial_total": 1, "has_next_trial": False}
        captured, payload = self._call(row.scenario_id, repeat_context=context)
        self.assertEqual("run-common-trial-001", captured["trial_namespace"])
        self.assertFalse(captured["subsequent_trial"])
        self.assertEqual("NOT_REQUIRED",
                         payload["repeat_isolation"]["repeat_isolation_status"])


# ----------------------------------------------------------------- T11·T15


def _document(row, **overrides):
    run = owner.TbbReplayRun()
    body = run.to_dict()
    body.update({"scenario_id": row.scenario_id, "profile_id": row.profile_id})
    document = owner.build_evidence_document(run, run_id="run")
    document.update({"scenario_id": row.scenario_id, "profile_id": row.profile_id,
                     "run": body})
    document.update(overrides)
    return document


def _entries(policy):
    return verifier._expected_corpus_entries(_archived(policy))


class VerifierSkeletonTest(unittest.TestCase):
    """T11 — 프로필 분기, 기능·방어의 manifest 필수·정책 일치, 공격 경로 불변."""

    def test_new_rows_require_the_corpus_manifest(self):
        for row in (FUNCTIONAL_PROFILE, DEFENSE_PROFILE):
            with self.subTest(row=row.profile_id):
                report = verifier.verify_document(_document(row))
                self.assertEqual(verifier.EXIT_EVIDENCE_INVALID, report["exit_code"])
                self.assertIn("CORPUS_MANIFEST_REQUIRED",
                              [item["code"] for item in report["invalid"]])

    def test_a_manifest_policy_other_than_the_row_is_invalid(self):
        for row in (FUNCTIONAL_PROFILE, DEFENSE_PROFILE):
            with self.subTest(row=row.profile_id):
                report = verifier.verify_document(
                    _document(row), expected_corpus_entries=_entries("received_at"))
                self.assertEqual(verifier.EXIT_EVIDENCE_INVALID, report["exit_code"])
                self.assertIn("CORPUS_MANIFEST_POLICY_MISMATCH",
                              [item["code"] for item in report["invalid"]])

    def test_ids_from_two_rows_are_invalid(self):
        document = _document(FUNCTIONAL_PROFILE,
                             profile_id=DEFENSE_PROFILE.profile_id)
        report = verifier.verify_document(
            document, expected_corpus_entries=_entries("start_time"))
        self.assertEqual(verifier.EXIT_EVIDENCE_INVALID, report["exit_code"])
        self.assertIn("PROFILE_BINDING_MISMATCH",
                      [item["code"] for item in report["invalid"]])

    def test_a_valid_skeleton_reaches_the_profile_path_stub(self):
        for row in (FUNCTIONAL_PROFILE, DEFENSE_PROFILE):
            with self.subTest(row=row.profile_id):
                # 기능·방어 경로는 구현됐다 (기능 명세 8장, 방어 명세 4.4). 빈 run은 판정
                # 불가다.
                report = verifier.verify_document(
                    _document(row), expected_corpus_entries=_entries("start_time"))
                self.assertEqual(verifier.EXIT_EVIDENCE_INVALID, report["exit_code"])

    def test_the_attack_path_ignores_the_new_keyword(self):
        run, _, _ = _run(ATTACK_PROFILE, utc=False)
        manifest = oc._manifest()
        document = owner.build_evidence_document(
            run, run_id="run",
            expected_digests={key: corpus_entry(manifest, key)["sequence_sha256"]
                              for key in ("A", "B")})
        plain = verifier.verify_document(document)
        self.assertEqual(plain, verifier.verify_document(
            document, expected_corpus_entries=_entries("start_time")))
        self.assertEqual(plain, verifier.verify_document(
            document, expected_corpus_entries=None))
        # 공격 경로를 탔다 — 프로필 결속 검사·stub은 나오지 않는다.
        codes = [item["code"] for item in plain["invalid"]]
        self.assertNotIn("CORPUS_MANIFEST_REQUIRED", codes)
        self.assertNotIn("PROFILE_BINDING_MISMATCH", codes)
        self.assertNotIn("SCENARIO_ID_MISMATCH", codes)

    def test_main_passes_the_manifest_entries_down(self):
        with tempfile.TemporaryDirectory() as temp:
            evidence = Path(temp) / "evidence.json"
            evidence.write_text(json.dumps(_document(FUNCTIONAL_PROFILE)),
                                encoding="utf-8")
            manifest_path = Path(temp) / "manifest.json"
            manifest_path.write_text(json.dumps(_archived("start_time")),
                                     encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(verifier.EXIT_EVIDENCE_INVALID,
                                 verifier.main(["--evidence", str(evidence)]))
            seen = {}

            def capture(document, *, expected_corpus=None,
                        expected_corpus_entries=None):
                seen["entries"] = expected_corpus_entries
                return {"verdict": "X", "exit_code": 0, "invalid": [], "notes": []}

            with mock.patch.object(verifier, "verify_document", capture), \
                    mock.patch.object(verifier, "verify_corpus_signer", lambda *a, **k: []), \
                    contextlib.redirect_stdout(io.StringIO()):
                verifier.main(["--evidence", str(evidence),
                               "--corpus-manifest", str(manifest_path)])
        manifest = _archived("start_time")
        self.assertEqual("start_time", seen["entries"]["selection_policy"])
        self.assertEqual(
            {name: corpus_entry(manifest, "B")[name]
             for name in verifier.EXPECTED_CORPUS_ENTRY_FIELDS},
            seen["entries"]["corpora"]["B"])

    def test_profile_state_placeholders_exist_and_attack_states_are_untouched(self):
        self.assertEqual(("AUTO_A_ACTIVE", "AUTO_BROADCAST_STOPPED", "QUIESCENT",
                          "B_TX", "B_VERIFIED_RECEIVED", "B_ACTIVE", "CLEANUP",
                          "COMPLETE"), verifier.FUNCTIONAL_REQUIRED_STATES)
        self.assertEqual(("AUTO_A_ACTIVE", "B_ACTIVE", "WORKLOAD_COMPLETED",
                          "REPLAY_A_VERIFIED_RECEIVED", "ATTACK_STOPPED",
                          "B_ACTIVE_AFTER_RECOVERY", "CLEANUP"),
                         verifier.DEFENSE_REQUIRED_STATES_FIRST_TRIAL)
        self.assertEqual(("RESUME_B_ACTIVE", "WORKLOAD_COMPLETED",
                          "REPLAY_A_VERIFIED_RECEIVED", "ATTACK_STOPPED",
                          "B_ACTIVE_AFTER_RECOVERY", "CLEANUP"),
                         verifier.DEFENSE_REQUIRED_STATES_SUBSEQUENT_TRIAL)
        self.assertIn("WORKLOAD_COMPLETED", verifier.REQUIRED_STATES)


class VerifierEvidenceAndRunRootTest(unittest.TestCase):
    """`--evidence`와 `--run-root`를 함께 받는다 — 결속은 `--run-root`(session 루트)에서.

    repeat run은 evidence를 workload child root에 쓰고 `run.json`·`identity-binding.json`은
    session root에 남는다. 하나만 주는 기존 사용법은 그대로다.
    """

    def setUp(self):
        self._temp = tempfile.TemporaryDirectory()
        self.addCleanup(self._temp.cleanup)
        self.session = Path(self._temp.name) / "session"
        self.child = self.session / "workloads" / "w-001"
        (self.child / "evidence").mkdir(parents=True)
        (self.session / "evidence").mkdir(parents=True)
        run, _, _ = _run(ATTACK_PROFILE, utc=False)
        document = json.dumps(owner.build_evidence_document(run, run_id="run"))
        self.child_evidence = self.child / "evidence" / "tbb_replay_run.json"
        self.child_evidence.write_text(document, encoding="utf-8")
        self.session_evidence = self.session / "evidence" / "tbb_replay_run.json"
        self.session_evidence.write_text(document, encoding="utf-8")
        self.manifest = self.session / "manifest.json"
        self.manifest.write_text(json.dumps(_archived()), encoding="utf-8")

    def _main(self, argv):
        """`verify_path`와 `verify_corpus_signer`가 받은 경로를 관측한다."""
        seen = {}
        real_verify_path = verifier.verify_path

        def verify_path(path, **kwargs):
            seen["evidence"] = path
            return real_verify_path(path, **kwargs)

        def signer(manifest_path, *, run_json_path=None, config_binding_path=None):
            seen["run_json"] = run_json_path
            seen["config_binding"] = config_binding_path
            return []

        with mock.patch.object(verifier, "verify_path", verify_path), \
                mock.patch.object(verifier, "verify_corpus_signer", signer), \
                contextlib.redirect_stdout(io.StringIO()):
            code = verifier.main(argv)
        return code, seen

    def test_both_read_evidence_from_evidence_and_binding_from_run_root(self):
        _, seen = self._main(["--evidence", str(self.child_evidence),
                              "--run-root", str(self.session),
                              "--corpus-manifest", str(self.manifest)])
        self.assertEqual(str(self.child_evidence), seen["evidence"])
        self.assertEqual(os.path.join(str(self.session), "run.json"), seen["run_json"])
        self.assertEqual(os.path.join(str(self.session), "resolved-configs",
                                      "identity-binding.json"), seen["config_binding"])

    def test_evidence_alone_keeps_no_run_binding(self):
        _, seen = self._main(["--evidence", str(self.child_evidence),
                              "--corpus-manifest", str(self.manifest)])
        self.assertEqual(str(self.child_evidence), seen["evidence"])
        self.assertIsNone(seen["run_json"])
        self.assertIsNone(seen["config_binding"])

    def test_run_root_alone_derives_both(self):
        _, seen = self._main(["--run-root", str(self.session),
                              "--corpus-manifest", str(self.manifest)])
        self.assertEqual(str(self.session_evidence), seen["evidence"])
        self.assertEqual(os.path.join(str(self.session), "run.json"), seen["run_json"])
        self.assertEqual(os.path.join(str(self.session), "resolved-configs",
                                      "identity-binding.json"), seen["config_binding"])

    def test_the_report_is_the_same_whichever_way_the_evidence_is_named(self):
        """결속 검사가 없을 때 판정은 evidence 경로 지정 방식과 무관하다."""
        reports = []
        for argv in (["--evidence", str(self.child_evidence), "--json"],
                     ["--evidence", str(self.child_evidence),
                      "--run-root", str(self.session), "--json"]):
            printed = io.StringIO()
            with contextlib.redirect_stdout(printed):
                code = verifier.main(argv)
            reports.append((code, json.loads(printed.getvalue())))
        self.assertEqual(reports[0], reports[1])

    def test_neither_is_a_usage_error(self):
        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as caught:
                verifier.main(["--json"])
        self.assertEqual(2, caught.exception.code)


@unittest.skipUnless(importlib.util.find_spec("cryptography"), "cryptography 필요")
class VerifierRunRootBindingTest(unittest.TestCase):
    """실제 signer 검사 — `--evidence`와 `--run-root`를 함께 주면 run 결속이 수행된다."""

    def setUp(self):
        from apps.standalone import runtime_corpus
        from tests.support.type0_runtime_corpus import make_test_identity
        from vdeter.b210_system import identity_binding

        self._temp = tempfile.TemporaryDirectory()
        self.addCleanup(self._temp.cleanup)
        root = Path(self._temp.name)
        identity = make_test_identity(root / "identity")
        self.public = identity_binding.read_public_identity(identity["root"])
        self.session = root / "session"
        corpus = self.session / profile.RUNTIME_CORPUS_DIRNAME
        runtime_corpus.generate_runtime_corpus(
            output_dir=str(corpus), runs=1, summary_artifact_type="TEST",
            identity_root=str(identity["root"]), expected_identity=self.public)
        self.manifest = corpus / "manifest.json"
        child = self.session / "workloads" / "w-001" / "evidence"
        child.mkdir(parents=True)
        run, _, _ = _run(ATTACK_PROFILE, utc=False)
        self.evidence = child / "tbb_replay_run.json"
        self.evidence.write_text(json.dumps(owner.build_evidence_document(run)),
                                 encoding="utf-8")

    def _write_run_json(self, fingerprint):
        (self.session / "run.json").write_text(json.dumps({
            "identity_fingerprint": fingerprint,
            "identity_certificate_sha256": self.public["certificate_sha256"]}),
            encoding="utf-8")

    def _codes(self, argv):
        printed = io.StringIO()
        with contextlib.redirect_stdout(printed):
            verifier.main(argv + ["--json"])
        return [item["code"] for item in json.loads(printed.getvalue())["invalid"]]

    def test_a_wrong_run_identity_is_caught_only_with_run_root(self):
        self._write_run_json("00" * 6)
        both = self._codes(["--evidence", str(self.evidence),
                            "--run-root", str(self.session),
                            "--corpus-manifest", str(self.manifest)])
        alone = self._codes(["--evidence", str(self.evidence),
                             "--corpus-manifest", str(self.manifest)])
        self.assertIn("RUNTIME_CORPUS_RUN_IDENTITY_MISMATCH", both)
        self.assertNotIn("RUNTIME_CORPUS_RUN_IDENTITY_MISMATCH", alone)

    def test_a_matching_run_identity_adds_no_binding_finding(self):
        self._write_run_json(self.public["fingerprint"])
        codes = self._codes(["--evidence", str(self.evidence),
                             "--run-root", str(self.session),
                             "--corpus-manifest", str(self.manifest)])
        self.assertEqual([], [code for code in codes
                              if code.startswith("RUNTIME_CORPUS_")])


class VerifierProfileTableCopyTest(unittest.TestCase):
    """T15 — verifier 사본이 production 표와 행 단위로 같다."""

    def test_rows_match(self):
        self.assertEqual(tuple(dataclasses.astuple(row) for row in profile.PROFILES),
                         verifier.PROFILE_TABLE)
        self.assertEqual(profile.SCENARIO_ID, verifier.SCENARIO_ID)
        self.assertEqual(profile.PROFILE_ID, verifier.PROFILE_ID)


if __name__ == "__main__":
    unittest.main()
