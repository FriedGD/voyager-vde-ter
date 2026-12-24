"""Type 0 runtime corpus 계약시험 (명세 v1.13 §7.1).

v1.13은 UTC 날짜별 corpus·다음 자정 대기·수동 갱신을 폐기한다. Type 0 실행은 시작
시점에 그 실행에 필요한 만큼만 유효한 corpus를 새로 만들어 쓴다. 그래서 날짜가
바뀌어도, 전날 만든 corpus라도 validity 안이면 그대로 쓸 수 있다.

닫는 반례:

- standalone `vdeter run`마다 새 corpus / 두 run의 manifest가 서로 다름
- formal runner는 corpus를 정확히 한 번만 만들고 여섯 run이 공유
- formal 자식이 corpus를 재생성하지 않음
- UTC 자정을 넘겨도 validity 안이면 PASS (v1.12의 same-day 거부를 폐기)
- expired / not-yet-valid 거부
- validity가 잔여 최악 예산보다 1 ns 부족하면 open 0, 정확히 경계면 허용
- manifest·fragment·sequence·signature 변조 거부
- signer fingerprint 불일치 거부
- canonical A가 allowlist 밖이면 거부 / 세 endpoint allowlist 불일치 거부
- generator 실패 시 PREPARED 0 / B210 open 0
- Type 0이 아닌 scenario에서 generator 호출 0
- 일반 SC-VDE-005/006·TBB replay 불변
- acceptance/attempt/ledger symbol 재도입 0

생성기는 승인 identity에 결속돼 있다. 시험은 임시 identity를 만들고 그 pin을
해당 시험 안에서만 바꿔 쓴다 — 승인 identity와 저장소 trust 자료는 건드리지 않는다.
identity 불일치 거부는 pin을 바꾸지 않은 별도 반례로 닫는다.
"""

from __future__ import annotations

import ast
import datetime
import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from apps import type0_mac_scenario_controller as owner
from apps.standalone import run_cmd
from apps.standalone import corpus_builder as builder
from tools import type0_mac_formal_runner as formal
from apps.standalone import runtime_corpus as runtime
from vdeter.b210_system.scenarios import tbb_replay_profile as corpus_profile
from vdeter.b210_system.scenarios import type0_mac_profile as profile
from tests.support.type0_runtime_corpus import make_test_identity

_VDETER_ROOT = Path(__file__).resolve().parents[2]
_REPO_ROOT = _VDETER_ROOT.parent
#: 2000-01-01T00:00:00Z — TBB wire start_time의 epoch. 독립 기록이다.
_TBB_EPOCH_UNIX = 946_684_800


#: identity 생성기는 integration 층과 **같은 것**을 쓴다 — 두 벌로 두면 어긋난다.
_make_identity = make_test_identity


class _RuntimeCorpusFixture(unittest.TestCase):
    """임시 identity root 하나 — 그 root의 공개 값이 기대값이다 (고정 승인값 없음)."""

    @classmethod
    def setUpClass(cls):
        from vdeter.b210_system import identity_binding

        cls.tmp = Path(tempfile.mkdtemp(prefix="type0-runtime-"))
        cls.identity = _make_identity(cls.tmp / "identity")
        cls.expected = identity_binding.read_public_identity(cls.identity["root"])
        cls.verify_kwargs = {
            "expected_fingerprint": cls.expected["fingerprint"],
            "expected_certificate_sha256": cls.expected["certificate_sha256"]}

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def generate(self, name, *, runs=1, now_utc_seconds=None):
        target = self.tmp / name / profile.RUNTIME_CORPUS_DIRNAME
        return runtime.generate_runtime_corpus(
            output_dir=str(target), runs=runs,
            summary_artifact_type=run_cmd.TYPE0_RUNTIME_CORPUS_ARTIFACT_TYPE,
            identity_root=str(self.identity["root"]),
            expected_identity=self.expected,
            now_utc_seconds=now_utc_seconds)


class BudgetPolicyTest(unittest.TestCase):
    """예산은 production의 기존 bounded timeout 합이다 — 평균·추측 0."""

    def test_budget_terms_come_from_production_timeouts(self):
        from apps.standalone import readiness_run

        self.assertEqual(int(readiness_run.SESSION_ABSOLUTE_DEADLINE_S),
                         runtime.RUN_HARD_TIMEOUT_S)
        self.assertEqual(
            int(readiness_run.CLOSE_TIMEOUT_S + readiness_run.CHILD_TERM_S
                + readiness_run.CHILD_KILL_S),
            runtime.RUN_CLEANUP_TIMEOUT_S)
        self.assertEqual(int(readiness_run.SAFETY_MARGIN_S),
                         runtime.RUN_SAFETY_MARGIN_S)

    def test_required_includes_every_run_and_its_cleanup(self):
        one = runtime.budget_seconds(1)
        six = runtime.budget_seconds(6)
        self.assertEqual(6 * runtime.RUN_HARD_TIMEOUT_S, six["hard_total_s"])
        self.assertEqual(6 * runtime.RUN_CLEANUP_TIMEOUT_S,
                         six["cleanup_total_s"])
        self.assertEqual(6 * runtime.RUN_SAFETY_MARGIN_S, six["margin_total_s"])
        self.assertEqual(runtime.FORMAL_RUNNER_MARGIN_S,
                         six["formal_runner_margin_s"])
        self.assertEqual(0, one["formal_runner_margin_s"])
        self.assertEqual(
            six["hard_total_s"] + six["cleanup_total_s"]
            + six["margin_total_s"] + six["formal_runner_margin_s"]
            + six["clock_slack_s"],
            six["required_seconds"])

    def test_validity_rounds_up_to_the_minute_and_covers_preparation(self):
        for runs in (1, 6):
            with self.subTest(runs=runs):
                budget = runtime.budget_seconds(runs)
                minutes = runtime.required_validity_minutes(runs)
                self.assertGreaterEqual(minutes * 60,
                                        budget["validity_required_seconds"])
                self.assertLess((minutes - 1) * 60,
                                budget["validity_required_seconds"])
                self.assertEqual(budget["required_seconds"]
                                 + runtime.PREOPEN_MARGIN_S,
                                 budget["validity_required_seconds"])

    def test_clock_slack_uses_the_existing_rate_limit(self):
        from vdeter.b210_system.time_bridge import ABSOLUTE_RATE_LIMIT_PPM

        self.assertEqual(25, int(ABSOLUTE_RATE_LIMIT_PPM))
        self.assertEqual(1, runtime.clock_slack_seconds(40_000))
        self.assertEqual(2, runtime.clock_slack_seconds(47_462))

    def test_invalid_run_count_is_fail_closed(self):
        for runs in (0, -1):
            with self.subTest(runs=runs):
                with self.assertRaises(runtime.RuntimeCorpusError):
                    runtime.budget_seconds(runs)

    def test_no_fixed_twelve_hour_gate_remains_in_type0_production(self):
        """고정 12시간 gate와 UTC 자정 safe_until이 심볼로 남아 있지 않다.

        설명 주석은 "무엇을 없앴는지" 적기 위해 그 이름을 인용할 수 있다 — 그래서
        문자열 훑기가 아니라 **심볼 유무와 실행 코드**로 본다.
        """

        for gone in ("MAX_OPEN_WALL_CLOCK_SECONDS", "check_safe_window",
                     "safe_until_utc_seconds"):
            with self.subTest(symbol=gone):
                self.assertFalse(hasattr(owner, gone),
                                 "%s가 아직 controller에 있다" % gone)
        self.assertTrue(hasattr(owner, "check_runtime_window"))
        for path in (Path(owner.__file__), Path(run_cmd.__file__),
                     Path(runtime.__file__), Path(formal.__file__)):
            with self.subTest(module=path.name):
                tree = ast.parse(path.read_text(encoding="utf-8"))
                for node in ast.walk(tree):
                    if isinstance(node, ast.Constant) and node.value == 43200:
                        raise AssertionError("%s에 43200 리터럴이 있다" % path.name)


class RuntimeCorpusGenerationTest(_RuntimeCorpusFixture):
    """생성·검증 기구."""

    def test_generated_corpus_is_not_anchored_to_utc_midnight(self):
        result = self.generate("gen-anchor")
        manifest = json.loads(
            (Path(result["corpus_dir"]) / "manifest.json").read_text("utf-8"))
        a = corpus_profile.corpus_entry(manifest, "A")
        self.assertNotEqual(0, a["absolute_start_utc_seconds"] % 86_400,
                            "A가 UTC 자정에 결속됐다")
        b = corpus_profile.corpus_entry(manifest, "B")
        self.assertLess(a["absolute_start_utc_seconds"],
                        b["absolute_start_utc_seconds"])

    def test_validity_covers_the_declared_budget(self):
        result = self.generate("gen-validity", runs=6)
        self.assertEqual(runtime.required_validity_minutes(6),
                         result["validity_minutes"])
        self.assertGreaterEqual(result["remaining_seconds"],
                                result["required_seconds"])

    def test_fragments_are_flat_and_reload(self):
        result = self.generate("gen-flat")
        corpus_dir = Path(result["corpus_dir"])
        manifest = json.loads(
            (corpus_dir / "manifest.json").read_text("utf-8"))
        names = []
        for entry in manifest["corpora"]:
            for fragment in entry["fragments"]:
                names.append(fragment["relpath"])
                self.assertNotIn("/", fragment["relpath"])
                self.assertTrue((corpus_dir / fragment["relpath"]).is_file())
        self.assertEqual(8, len(names))
        for corpus_id in corpus_profile.CORPUS_IDS:
            corpus_profile.load_corpus_sequence(
                str(corpus_dir), manifest, corpus_id, corpus_dir_relpath="")

    def test_two_standalone_runs_get_different_corpora(self):
        first = self.generate("gen-first")
        second = self.generate("gen-second")
        self.assertNotEqual(first["manifest_sha256"],
                            second["manifest_sha256"])
        self.assertNotEqual(first["corpus_dir"], second["corpus_dir"])

    def test_existing_directory_is_refused(self):
        result = self.generate("gen-once")
        with self.assertRaises(runtime.RuntimeCorpusError) as caught:
            runtime.generate_runtime_corpus(
                output_dir=result["corpus_dir"], runs=1,
                summary_artifact_type=run_cmd.TYPE0_RUNTIME_CORPUS_ARTIFACT_TYPE,
                identity_root=str(self.identity["root"]), expected_identity=self.expected)
        self.assertEqual("RUNTIME_CORPUS_ALREADY_PRESENT",
                         caught.exception.reason_code)

    def test_generator_failure_leaves_no_corpus_directory(self):
        target = self.tmp / "gen-fail" / profile.RUNTIME_CORPUS_DIRNAME
        with self.assertRaises(runtime.RuntimeCorpusError):
            runtime.generate_runtime_corpus(
                output_dir=str(target), runs=1,
                summary_artifact_type=run_cmd.TYPE0_RUNTIME_CORPUS_ARTIFACT_TYPE,
                identity_root=str(self.tmp / "no-such-identity"),
                expected_identity=self.expected)
        self.assertFalse(target.exists(), "실패했는데 corpus가 남았다")
        leftovers = [p for p in (self.tmp / "gen-fail").glob(
            runtime.STAGING_PREFIX + "*")]
        self.assertEqual([], leftovers, "staging이 남았다")

    def test_another_roots_identity_is_refused(self):
        """다른 root의 identity로는 이 root의 corpus를 만들지 못한다."""
        other = _make_identity(self.tmp / "other-identity")
        self.assertNotEqual(self.identity["fingerprint_hex"],
                            other["fingerprint_hex"])
        target = self.tmp / "gen-other" / profile.RUNTIME_CORPUS_DIRNAME
        with self.assertRaises(runtime.RuntimeCorpusError):
            runtime.generate_runtime_corpus(
                output_dir=str(target), runs=1,
                summary_artifact_type=run_cmd.TYPE0_RUNTIME_CORPUS_ARTIFACT_TYPE,
                identity_root=str(other["root"]), expected_identity=self.expected)
        self.assertFalse(target.exists())


class PublicationAtomicityTest(_RuntimeCorpusFixture):
    """확정(`os.replace`)은 마지막 한 번이다 — 생성 기록까지 staging에서 끝낸다.

    이전 구현에서는 확정 **뒤**에 `generation-summary.json`을 썼다. 그 쓰기가 실패하면
    함수는 실패했는데 `output_dir`이 남았고, 재시도는 `RUNTIME_CORPUS_ALREADY_PRESENT`로
    막혔다. 실패하면 `output_dir`이 없어야 하고, 확정 뒤에는 read-only다.
    """

    SUMMARY = "generation-summary.json"

    def _target(self, name):
        return self.tmp / name / profile.RUNTIME_CORPUS_DIRNAME

    def _generate_into(self, target, *, summary_artifact_type=None):
        return runtime.generate_runtime_corpus(
            output_dir=str(target), runs=1,
            summary_artifact_type=(summary_artifact_type
                                   or run_cmd.TYPE0_RUNTIME_CORPUS_ARTIFACT_TYPE),
            identity_root=str(self.identity["root"]),
            expected_identity=self.expected)

    def _assert_no_output_and_retry_succeeds(self, target, caught):
        self.assertEqual("RUNTIME_CORPUS_GENERATION_FAILED", caught.exception.reason_code)
        self.assertFalse(target.exists(), "실패했는데 output_dir이 남았다")
        self.assertEqual([], sorted(p.name for p in target.parent.glob(
            runtime.STAGING_PREFIX + "*")), "staging이 남았다")
        retried = self._generate_into(target)
        self.assertEqual(str(target), retried["corpus_dir"])
        self.assertTrue((target / self.SUMMARY).is_file())

    def test_summary_open_failure_leaves_no_output_and_retry_succeeds(self):
        target = self._target("atomic-open")
        real_open = open

        def failing_open(file, mode="r", *args, **kwargs):
            if os.path.basename(str(file)) == self.SUMMARY and "w" in mode:
                raise OSError(28, "No space left on device (injected)")
            return real_open(file, mode, *args, **kwargs)

        with mock.patch.object(runtime, "open", failing_open, create=True):
            with self.assertRaises(runtime.RuntimeCorpusError) as caught:
                self._generate_into(target)
        self.assertIn("OSError", caught.exception.detail["error"])
        self._assert_no_output_and_retry_succeeds(target, caught)

    def test_summary_serialization_failure_leaves_no_output_and_retry_succeeds(self):
        target = self._target("atomic-json")
        with self.assertRaises(runtime.RuntimeCorpusError) as caught:
            self._generate_into(target, summary_artifact_type=object())
        self.assertIn("TypeError", caught.exception.detail["error"])
        self._assert_no_output_and_retry_succeeds(target, caught)

    def test_publication_failure_leaves_no_output_and_retry_succeeds(self):
        target = self._target("atomic-replace")
        real_replace = os.replace

        def failing_replace(src, dst, *args, **kwargs):
            if os.path.abspath(str(dst)) == os.path.abspath(str(target)):
                raise OSError(5, "Input/output error (injected)")
            return real_replace(src, dst, *args, **kwargs)

        with mock.patch.object(runtime.os, "replace", failing_replace):
            with self.assertRaises(runtime.RuntimeCorpusError) as caught:
                self._generate_into(target)
        self._assert_no_output_and_retry_succeeds(target, caught)

    def test_publication_is_the_last_step_and_nothing_is_written_after_it(self):
        target = self._target("atomic-order")
        real_replace = os.replace
        real_open = open
        published = []
        writes_after = []

        def recording_replace(src, dst, *args, **kwargs):
            if os.path.abspath(str(dst)) == os.path.abspath(str(target)):
                published.append({
                    name: (Path(src) / name).read_bytes()
                    for name in sorted(os.listdir(src))})
            return real_replace(src, dst, *args, **kwargs)

        def recording_open(file, mode="r", *args, **kwargs):
            if published and any(flag in mode for flag in "wax+"):
                writes_after.append(str(file))
            return real_open(file, mode, *args, **kwargs)

        with mock.patch.object(runtime.os, "replace", recording_replace), \
                mock.patch.object(runtime, "open", recording_open, create=True):
            result = self._generate_into(target)

        self.assertEqual(1, len(published), "확정은 정확히 한 번이다")
        self.assertIn(self.SUMMARY, published[0], "생성 기록이 확정 전에 staging에 없다")
        final = {name: (target / name).read_bytes() for name in sorted(os.listdir(target))}
        self.assertEqual(published[0], final, "확정 뒤 output_dir이 바뀌었다")
        self.assertEqual([], writes_after, "확정 뒤 쓰기가 있었다")
        self.assertEqual(11, len(final))  # fragment 8개 + manifest·certificate·summary
        self.assertEqual(8, len([name for name in final if name.endswith(".bin")]))

        summary = json.loads(final[self.SUMMARY])
        expected = json.loads(json.dumps(
            {"artifact_type": run_cmd.TYPE0_RUNTIME_CORPUS_ARTIFACT_TYPE,
             **{k: v for k, v in result.items() if k != "allowlist"},
             "allowlist": result["allowlist"]}))
        self.assertEqual(expected, summary)
        # 기록과 반환값은 staging이 아니라 확정된 경로를 싣는다.
        self.assertEqual(str(target), summary["corpus_dir"])
        self.assertEqual(str(target), result["corpus_dir"])
        self.assertNotIn(runtime.STAGING_PREFIX, final[self.SUMMARY].decode("utf-8"))


class RuntimeCorpusWindowTest(_RuntimeCorpusFixture):
    """유효기간·예산 경계."""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.corpus = cls().generate.__func__(cls(), "window", runs=6)

    def _verify(self, *, runs, now):
        return runtime.verify_runtime_corpus(
            self.corpus["corpus_dir"], runs=runs, now_utc_seconds=now,
            **self.verify_kwargs)

    def test_exact_boundary_is_allowed(self):
        required = runtime.budget_seconds(6)["required_seconds"]
        at_boundary = self.corpus["safe_until_utc_seconds"] - required
        state = self._verify(runs=6, now=at_boundary)
        self.assertEqual(required, state["required_seconds"])
        self.assertGreaterEqual(state["remaining_seconds"], required)

    def test_one_step_short_is_refused(self):
        """경계보다 조금이라도 늦으면 거부한다.

        UNIX epoch 크기의 float64에서 1 ns는 표현되지 않는다(ULP ≈ 2.4e-7 s).
        그래서 표현 가능한 **최소** 증분(`nextafter`)을 쓴다 — 1 ns보다 더 엄격한
        조건이며, 이보다 작은 차이는 이 시계 표현으로는 존재하지 않는다.
        """

        import math

        required = runtime.budget_seconds(6)["required_seconds"]
        boundary = self.corpus["safe_until_utc_seconds"] - required
        short = math.nextafter(boundary, math.inf)
        self.assertGreater(short, boundary)
        with self.assertRaises(runtime.RuntimeCorpusError) as caught:
            self._verify(runs=6, now=short)
        self.assertEqual("RUNTIME_CORPUS_WINDOW_INSUFFICIENT",
                         caught.exception.reason_code)
        self.assertGreater(caught.exception.detail["shortfall_seconds"], 0)

    #: 자정 통과 대조용 **고정** 생성 시각. 벽시계로 생성하면 다음 UTC 자정까지의
    #: 거리가 0~24 h 사이 아무 값이라 결과가 실행 시각에 따라 달라졌다. 두 값은 모두
    #: 시험 identity 인증서 유효기간(2026-01-01..2046-01-01) 안이다.
    _T_PREP_NOON_UTC = int(datetime.datetime(
        2026, 10, 1, 12, 0, 0, tzinfo=datetime.timezone.utc).timestamp())
    _T_PREP_AFTER_MIDNIGHT_UTC = int(datetime.datetime(
        2026, 10, 1, 0, 30, 0, tzinfo=datetime.timezone.utc).timestamp())

    def _generate_at(self, name, *, t_prep):
        """생성 시각을 `t_prep`으로 고정한 runs=6 corpus.

        builder가 한 번 읽는 `time.time_ns()`만 바꾼다 — 유효기간(runs=6 예산)과
        검증 경로는 production 그대로다. 생성 직후 검증 시각도 같은 기준으로 준다.
        """

        with mock.patch.object(builder.time, "time_ns",
                               new=lambda: t_prep * 1_000_000_000):
            return self.generate(name, runs=6, now_utc_seconds=t_prep + 1)

    def _verify_corpus(self, corpus, *, runs, now):
        return runtime.verify_runtime_corpus(
            corpus["corpus_dir"], runs=runs, now_utc_seconds=now,
            **self.verify_kwargs)

    def test_crossing_utc_midnight_is_fine_while_valid(self):
        """자정 통과 자체는 오류가 아니다 — v1.12의 same-day 거부를 폐기했다.

        양성 대조: 정오(UTC)에 생성한 corpus는 다음 자정이 12 h 뒤이고, 자정 뒤에도
        1-run 예산이 충분히 남는다. 날짜가 바뀌었는데도 통과해야 한다.
        """

        corpus = self._generate_at("midnight-positive",
                                   t_prep=self._T_PREP_NOON_UTC)
        generated = corpus["valid_from_utc_seconds"]
        self.assertEqual(self._T_PREP_NOON_UTC, generated)
        midnight = ((generated // 86_400) + 1) * 86_400
        self.assertLess(midnight, corpus["safe_until_utc_seconds"],
                        "이 corpus는 자정을 넘기지 않는다 — 반례 전제 불성립")
        required = runtime.budget_seconds(1)["required_seconds"]
        self.assertGreaterEqual(
            corpus["safe_until_utc_seconds"] - (midnight + 1), required,
            "양성 대조 전제 불성립: 자정 뒤 남은 유효기간이 1-run 예산보다 짧다")
        self.assertNotEqual(generated // 86_400, (midnight + 1) // 86_400,
                            "검증 시각이 생성 시각과 같은 UTC 날짜다")
        state = self._verify_corpus(corpus, runs=1, now=midnight + 1)
        self.assertGreater(state["remaining_seconds"], 0)

    def test_crossing_utc_midnight_short_remainder_is_window_refusal(self):
        """자정 뒤 남은 유효기간이 1-run 예산보다 짧으면 **예산 부족**으로만 거부한다.

        부정 대조: 00:30Z에 생성한 corpus는 다음 자정이 23.5 h 뒤라 약 25.2 h
        유효기간 중 자정 뒤에는 약 1.7 h만 남는다. 거부 이유는 날짜 변경이 아니라
        `RUNTIME_CORPUS_WINDOW_INSUFFICIENT`이고 shortfall은 정확히 그 차이다.
        """

        corpus = self._generate_at("midnight-negative",
                                   t_prep=self._T_PREP_AFTER_MIDNIGHT_UTC)
        generated = corpus["valid_from_utc_seconds"]
        self.assertEqual(self._T_PREP_AFTER_MIDNIGHT_UTC, generated)
        midnight = ((generated // 86_400) + 1) * 86_400
        self.assertLess(midnight, corpus["safe_until_utc_seconds"],
                        "이 corpus는 자정을 넘기지 않는다 — 반례 전제 불성립")
        required = runtime.budget_seconds(1)["required_seconds"]
        remaining = corpus["safe_until_utc_seconds"] - (midnight + 1)
        self.assertLess(remaining, required,
                        "부정 대조 전제 불성립: 자정 뒤 남은 유효기간이 1-run 예산 이상이다")
        with self.assertRaises(runtime.RuntimeCorpusError) as caught:
            self._verify_corpus(corpus, runs=1, now=midnight + 1)
        self.assertEqual("RUNTIME_CORPUS_WINDOW_INSUFFICIENT",
                         caught.exception.reason_code)
        self.assertEqual(remaining, caught.exception.detail["remaining_seconds"])
        self.assertEqual(required - remaining,
                         caught.exception.detail["shortfall_seconds"])

    def test_expired_corpus_is_refused(self):
        with self.assertRaises(runtime.RuntimeCorpusError) as caught:
            self._verify(runs=1, now=self.corpus["safe_until_utc_seconds"])
        self.assertEqual("RUNTIME_CORPUS_EXPIRED",
                         caught.exception.reason_code)

    def test_not_yet_valid_corpus_is_refused(self):
        with self.assertRaises(runtime.RuntimeCorpusError) as caught:
            self._verify(runs=1,
                         now=self.corpus["valid_from_utc_seconds"] - 1)
        self.assertEqual("RUNTIME_CORPUS_NOT_YET_VALID",
                         caught.exception.reason_code)

    def test_remaining_run_count_lowers_the_requirement(self):
        now = self.corpus["valid_from_utc_seconds"] + 1
        six = self._verify(runs=6, now=now)["required_seconds"]
        one = self._verify(runs=1, now=now)["required_seconds"]
        self.assertLess(one, six)


class RuntimeCorpusTamperTest(_RuntimeCorpusFixture):
    """변조 반례 — 전부 거부한다."""

    def setUp(self):
        self.result = self.generate("tamper-%s" % self.id().rsplit(".", 1)[-1])
        self.dir = Path(self.result["corpus_dir"])
        self.now = self.result["valid_from_utc_seconds"] + 1

    def _verify(self):
        return runtime.verify_runtime_corpus(
            str(self.dir), runs=1, now_utc_seconds=self.now, **self.verify_kwargs)

    def test_unmodified_corpus_passes(self):
        state = self._verify()
        self.assertEqual(self.result["manifest_sha256"],
                         state["manifest_sha256"])

    def test_fragment_byte_tamper_is_refused(self):
        target = next(self.dir.glob("A-2*.bin"))
        raw = bytearray(target.read_bytes())
        raw[0] ^= 0xFF
        target.write_bytes(bytes(raw))
        with self.assertRaises(runtime.RuntimeCorpusError) as caught:
            self._verify()
        self.assertEqual("RUNTIME_CORPUS_FRAGMENT_INVALID",
                         caught.exception.reason_code)

    def test_manifest_sequence_digest_tamper_is_refused(self):
        path = self.dir / "manifest.json"
        manifest = json.loads(path.read_text("utf-8"))
        manifest["corpora"][0]["sequence_sha256"] = "0" * 64
        path.write_text(json.dumps(manifest), encoding="utf-8")
        with self.assertRaises(runtime.RuntimeCorpusError) as caught:
            self._verify()
        self.assertIn(caught.exception.reason_code,
                      ("RUNTIME_CORPUS_FRAGMENT_INVALID",
                       "RUNTIME_CORPUS_MANIFEST_INVALID"))

    def test_signer_fingerprint_tamper_is_refused(self):
        path = self.dir / "manifest.json"
        manifest = json.loads(path.read_text("utf-8"))
        manifest["provisioned_fingerprint"] = "ffffffffffff"
        path.write_text(json.dumps(manifest), encoding="utf-8")
        with self.assertRaises(runtime.RuntimeCorpusError) as caught:
            self._verify()
        self.assertEqual("RUNTIME_CORPUS_SIGNER_MISMATCH",
                         caught.exception.reason_code)

    def test_signer_certificate_digest_tamper_is_refused(self):
        path = self.dir / "manifest.json"
        manifest = json.loads(path.read_text("utf-8"))
        manifest["signer_certificate_sha256"] = "0" * 64
        path.write_text(json.dumps(manifest), encoding="utf-8")
        with self.assertRaises(runtime.RuntimeCorpusError) as caught:
            self._verify()
        self.assertEqual("RUNTIME_CORPUS_SIGNER_MISMATCH",
                         caught.exception.reason_code)

    def test_expected_manifest_digest_mismatch_is_refused(self):
        with self.assertRaises(runtime.RuntimeCorpusError) as caught:
            runtime.verify_runtime_corpus(
                str(self.dir), runs=1, now_utc_seconds=self.now,
                expect_manifest_sha256="0" * 64, **self.verify_kwargs)
        self.assertEqual("RUNTIME_CORPUS_MANIFEST_MISMATCH",
                         caught.exception.reason_code)

    def test_missing_manifest_is_refused(self):
        (self.dir / "manifest.json").unlink()
        with self.assertRaises(runtime.RuntimeCorpusError) as caught:
            self._verify()
        self.assertEqual("RUNTIME_CORPUS_MANIFEST_MISSING",
                         caught.exception.reason_code)


class CanonicalDecisionTest(_RuntimeCorpusFixture):
    """canonical A ∈ allowlist 판정 — 시각이 아니라 manifest가 정한다."""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        instance = cls()
        cls.result = instance.generate.__func__(instance, "canonical")
        cls.manifest = json.loads(
            (Path(cls.result["corpus_dir"]) / "manifest.json").read_text("utf-8"))
        entry = corpus_profile.corpus_entry(cls.manifest, "A")
        cls.start_time = entry["wire_start_time"]
        cls.validity = (entry["valid_until_utc_seconds"]
                        - entry["valid_from_utc_seconds"]) // 60
        cls.rows = tuple(
            (row["bulletin_board_version"], row["start_time"],
             row["fingerprint"])
            for row in corpus_profile.allowlist_entries(cls.manifest))

    def _evaluate(self, *, rows=None, manifest_rows=None, endpoints=None,
                  declared="m", observed="m", start_time=None, validity=None):
        rows = self.rows if rows is None else rows
        if endpoints is None:
            endpoints = {name: rows for name in owner.PREFLIGHT_ENDPOINT_FILES}
        return owner.evaluate_corpus_canonical(
            expected_fingerprint=self.identity["fingerprint"],
            canonical_start_time=(self.start_time if start_time is None
                                  else start_time),
            canonical_validity_minutes=(self.validity if validity is None
                                        else validity),
            resolved_allowlists=endpoints,
            manifest_allowlist=(self.rows if manifest_rows is None
                                else manifest_rows),
            declared_manifest_sha256=declared,
            observed_manifest_sha256=observed)

    def test_manifest_canonical_is_in_the_allowlist(self):
        decision = self._evaluate()
        self.assertEqual(self.start_time, decision["canonical_start_time"])
        self.assertEqual(self.rows[0][2], decision["canonical_fingerprint"])

    def test_decision_does_not_depend_on_wall_clock(self):
        """같은 manifest면 언제 물어도 같은 canonical이 나온다."""

        first = self._evaluate()
        second = self._evaluate()
        self.assertEqual(first["canonical_fingerprint"],
                         second["canonical_fingerprint"])
        self.assertNotIn("now_utc_seconds",
                         ast.unparse(_function_node(owner,
                                                    "evaluate_corpus_canonical")))

    def test_canonical_outside_the_allowlist_is_refused(self):
        with self.assertRaises(owner.Type0ScenarioError) as caught:
            self._evaluate(start_time=self.start_time + 86_400)
        self.assertEqual(owner.CORPUS_CANONICAL_MISMATCH,
                         caught.exception.reason_code)

    def test_allowlist_fingerprint_tamper_is_refused(self):
        bad = list(self.rows)
        bad[0] = (bad[0][0], bad[0][1], "0" * 64)
        with self.assertRaises(owner.Type0ScenarioError) as caught:
            self._evaluate(rows=tuple(bad), manifest_rows=tuple(bad))
        self.assertEqual(owner.CORPUS_CANONICAL_MISMATCH,
                         caught.exception.reason_code)

    def test_resolved_allowlist_diverging_from_manifest_is_refused(self):
        bad = (self.rows[0],)
        with self.assertRaises(owner.Type0ScenarioError) as caught:
            self._evaluate(rows=bad)
        self.assertEqual(owner.CORPUS_CANONICAL_MISMATCH,
                         caught.exception.reason_code)

    def test_endpoints_with_different_allowlists_are_refused(self):
        endpoints = {name: self.rows
                     for name in owner.PREFLIGHT_ENDPOINT_FILES}
        endpoints["roc"] = (self.rows[1], self.rows[0])
        with self.assertRaises(owner.Type0ScenarioError) as caught:
            self._evaluate(endpoints=endpoints)
        self.assertEqual(owner.CORPUS_CANONICAL_MISMATCH,
                         caught.exception.reason_code)

    def test_declared_manifest_digest_mismatch_is_refused(self):
        with self.assertRaises(owner.Type0ScenarioError) as caught:
            self._evaluate(declared="a" * 64, observed="b" * 64)
        self.assertEqual(owner.CORPUS_CANONICAL_MISMATCH,
                         caught.exception.reason_code)


def _function_node(module, name):
    source = Path(module.__file__).read_text(encoding="utf-8")
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.FunctionDef) and node.name == name:
            return node
    raise AssertionError("%s를 찾지 못했다" % name)


class AcquisitionScopeTest(unittest.TestCase):
    """공격 overlay만 이 경로를 탄다 — 일반 scenario는 generator를 부르지 않는다."""

    def test_normal_run_returns_none_without_touching_the_generator(self):
        calls = []
        saved = {name: getattr(runtime, name)
                 for name in ("generate_runtime_corpus", "verify_runtime_corpus")}

        def trap(name):
            def _trap(*_args, **_kwargs):
                calls.append(name)
                raise AssertionError("일반 scenario가 runtime corpus에 닿았다")
            return _trap

        for name in saved:
            setattr(runtime, name, trap(name))
        try:
            for scenario_profile_id in (None, "", "some-other-profile"):
                with self.subTest(profile=scenario_profile_id):
                    result = run_cmd.acquire_runtime_corpus(
                        run_root="/nonexistent/run",
                        scenario_profile_id=scenario_profile_id,
                        identity_root="/nonexistent/identity",
                        expected_identity={"fingerprint": "00" * 6,
                                           "certificate_sha256": "00" * 32},
                        environ={})
                    self.assertIsNone(result)
        finally:
            for name, value in saved.items():
                setattr(runtime, name, value)
        self.assertEqual([], calls)

    def test_both_attack_families_use_the_same_generator(self):
        """TBB replay와 Type 0이 같은 공통 생성기를 쓴다 — family는 이름만 다르다."""
        from vdeter.b210_system.scenarios import tbb_replay_profile as tbb

        node = _function_node(run_cmd, "acquire_runtime_corpus")
        text = ast.unparse(node)
        self.assertIn("_type0.PROFILE_ID", text)
        self.assertIn("_tbb.PROFILE_ID", text)
        self.assertEqual(1, text.count("runtime_corpus.generate_runtime_corpus("))
        self.assertIn("TBB_REPLAY_RUNTIME_CORPUS_ARTIFACT_TYPE", text)
        self.assertEqual(profile.RUNTIME_CORPUS_DIRNAME, tbb.RUNTIME_CORPUS_DIRNAME)

    def test_tbb_replay_never_reuses_a_formal_bundle(self):
        """formal bundle 통로는 Type 0 전용이다 — TBB는 환경변수로 corpus를 받지 않는다."""
        node = _function_node(run_cmd, "acquire_runtime_corpus")
        text = ast.unparse(node)
        self.assertIn("if bundle_allowed else ''", text)

    def test_bundle_env_is_an_internal_channel_not_a_cli_flag(self):
        cli = Path(run_cmd.__file__).parent / "cli.py"
        text = cli.read_text(encoding="utf-8")
        self.assertNotIn("corpus", text.lower())
        self.assertEqual("VDETER_TYPE0_BUNDLE_CORPUS",
                         run_cmd.TYPE0_BUNDLE_CORPUS_ENV)
        self.assertEqual(run_cmd.TYPE0_BUNDLE_CORPUS_ENV,
                         formal.BUNDLE_CORPUS_ENV)

    def test_child_reuses_the_bundle_corpus_without_regenerating(self):
        node = _function_node(run_cmd, "acquire_runtime_corpus")
        text = ast.unparse(node)
        self.assertIn("verify_runtime_corpus", text)
        self.assertIn("generate_runtime_corpus", text)
        # bundle 분기는 verify만 하고 generate로 내려가지 않는다.
        self.assertLess(text.index("verify_runtime_corpus"),
                        text.index("generate_runtime_corpus"))
        self.assertIn("FORMAL_BUNDLE", text)


class FormalRunnerCorpusTest(unittest.TestCase):
    """묶음 corpus는 한 번만 만들고 여섯 run이 공유한다."""

    def test_runner_generates_the_corpus_exactly_once(self):
        node = _function_node(formal, "execute")
        text = ast.unparse(node)
        self.assertEqual(1, text.count("prepare_bundle_corpus"))
        self.assertNotIn("for", text.split("prepare_bundle_corpus")[0][-200:])

    def test_runner_rechecks_the_remaining_budget_before_each_run(self):
        node = _function_node(formal, "execute")
        text = ast.unparse(node)
        self.assertIn("check_remaining_budget", text)
        self.assertIn("remaining_runs=len(plan) - index", text)

    def test_runner_passes_the_corpus_through_the_internal_env(self):
        node = _function_node(formal, "execute")
        text = ast.unparse(node)
        self.assertIn("BUNDLE_CORPUS_ENV", text)
        self.assertIn("bundle_corpus_dir(bundle_root)", text)

    def test_dry_run_creates_no_corpus_and_executes_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = formal.execute(tmp, "type0-formal-unit", dry_run=True)
        self.assertTrue(result["dry_run"])
        self.assertIsNone(result["bundle_corpus_manifest_sha256"])
        self.assertEqual(6, len(result["runs"]))
        self.assertEqual(6, len({row["run_id"] for row in result["runs"]}))
        self.assertTrue(all(row["outcome"] == "DRY_RUN"
                            for row in result["runs"]))

    def test_formal_order_is_control_attacks_control(self):
        self.assertEqual(
            ("SC-VDE-006-TYPE0-MAC",
             "SC-VDE-006-TYPE0-MAC-SI1-LIMIT4",
             "SC-VDE-006-TYPE0-MAC-SI0-LIMIT0",
             "SC-VDE-006-TYPE0-MAC-SI0-LIMIT127",
             "SC-VDE-006-TYPE0-MAC-SI511-LIMIT4",
             "SC-VDE-006-TYPE0-MAC"), formal.FORMAL_ORDER)
        self.assertEqual(6, formal.FORMAL_RUN_COUNT)


class ProductionNameResolutionTest(unittest.TestCase):
    """import 누락 반례 — 실물 묶음이 `sys` 미import로 멈췄다.

    그 실패는 B210 open 전 `prepare_attempt_configs`에서 났으므로 open 0·RF 0이었지만,
    묶음을 한 번 버렸다. 같은 종류가 다시 들어오지 않게 Type 0 production 모듈의
    이름 해소를 시험으로 고정한다.
    """

    MODULES = (
        "apps/type0_mac_scenario_controller.py",
        "apps/standalone/run_cmd.py",
        "apps/standalone/local_config.py",
        "apps/mass_roc_workload_controller.py",
        "VDETER/apps/endpoint_launcher.py",
        "apps/standalone/runtime_corpus.py",
        "VDETER/tools/runtime_corpus.py",
        "VDETER/tools/type0_mac_formal_runner.py",
        "VDETER/tools/type0_mac_verify.py",
    )

    def _undefined(self, path):
        """scope를 보며 Load 이름이 어디에도 묶이지 않은 곳을 찾는다."""

        import builtins

        source = Path(path).read_text(encoding="utf-8")
        tree = ast.parse(source)
        base = set(dir(builtins)) | {"__file__", "__name__", "__doc__",
                                     "__package__", "__spec__", "__debug__"}
        found = []

        def bound(node):
            names = set()
            args = getattr(node, "args", None)
            if args is not None:
                for group in (args.posonlyargs, args.args, args.kwonlyargs):
                    names.update(item.arg for item in group)
                for item in (args.vararg, args.kwarg):
                    if item is not None:
                        names.add(item.arg)

            def walk(current):
                if isinstance(current, (ast.FunctionDef, ast.AsyncFunctionDef,
                                        ast.ClassDef)):
                    names.add(current.name)
                    return
                if isinstance(current, ast.Lambda):
                    return
                if isinstance(current, (ast.Import, ast.ImportFrom)):
                    for alias in current.names:
                        names.add(alias.asname or alias.name.split(".")[0])
                elif isinstance(current, ast.Name) and isinstance(
                        current.ctx, (ast.Store, ast.Del)):
                    names.add(current.id)
                elif isinstance(current, ast.ExceptHandler) and current.name:
                    names.add(current.name)
                elif isinstance(current, (ast.Global, ast.Nonlocal)):
                    names.update(current.names)
                for child in ast.iter_child_nodes(current):
                    walk(child)

            for item in getattr(node, "body", []) or []:
                walk(item)
            return names

        def scopes(node):
            out = []

            def walk(current):
                if isinstance(current, (ast.FunctionDef, ast.AsyncFunctionDef,
                                        ast.ClassDef)):
                    out.append(current)
                    return
                if isinstance(current, ast.Lambda):
                    return
                for child in ast.iter_child_nodes(current):
                    walk(child)

            for item in getattr(node, "body", []) or []:
                walk(item)
            return out

        def loads(node):
            out = []

            def walk(current):
                if isinstance(current, (ast.FunctionDef, ast.AsyncFunctionDef,
                                        ast.ClassDef, ast.Lambda)):
                    return
                if isinstance(current, ast.Name) and isinstance(current.ctx,
                                                                ast.Load):
                    out.append((current.id, current.lineno))
                for child in ast.iter_child_nodes(current):
                    walk(child)

            for item in getattr(node, "body", []) or []:
                walk(item)
            return out

        def visit(node, enclosing, label):
            local = bound(node)
            for child in ast.walk(node):
                if isinstance(child, ast.comprehension):
                    for target in ast.walk(child.target):
                        if isinstance(target, ast.Name):
                            local.add(target.id)
            visible = enclosing | local
            for name, lineno in loads(node):
                if name not in visible:
                    found.append((lineno, label, name))
            for inner in scopes(node):
                if isinstance(inner, ast.ClassDef):
                    for method in scopes(inner):
                        visit(method, visible,
                              "%s.%s" % (inner.name, getattr(method, "name",
                                                             "?")))
                else:
                    visit(inner, visible, inner.name)

        visit(tree, base, "<module>")
        return found

    def test_every_type0_production_name_resolves(self):
        for relative in self.MODULES:
            with self.subTest(module=relative):
                missing = self._undefined(_REPO_ROOT / relative)
                self.assertEqual([], missing,
                                 "미정의 이름: %s" % (missing,))

    def test_run_cmd_imports_every_module_it_uses(self):
        """실제로 났던 결함(`sys`를 import 없이 사용)을 이름으로 못 박는다.

        runtime corpus가 production module로 옮겨 가면서 `run_cmd`는 `sys`를 더 쓰지 않는다.
        쓰지 않는 import를 강요하지 않고, **쓰면 반드시 module 수준에서 import**했는지 본다.
        """

        tree = ast.parse(
            (_REPO_ROOT / "apps/standalone/run_cmd.py").read_text("utf-8"))
        top = set()
        for node in tree.body:
            if isinstance(node, ast.Import):
                top.update(alias.asname or alias.name.split(".")[0]
                           for alias in node.names)
        used = {node.value.id for node in ast.walk(tree)
                if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name)}
        self.assertIn("os", used)
        for name in ("sys", "os"):
            if name in used:
                with self.subTest(module=name):
                    self.assertIn(name, top)


class GenerationClockTest(_RuntimeCorpusFixture):
    """생성 시각 함정 — Pi 실측으로 드러난 결함.

    generator는 자기 `t_prep`을 스스로 읽고 B.valid_from = t_prep로 잡는다. 호출자가
    **생성 전** 시각을 검증값으로 내려보내면, 그 사이 초 경계를 넘긴 경우 방금 만든
    corpus가 `RUNTIME_CORPUS_NOT_YET_VALID`로 거부된다 (실측 now 455.93 vs
    valid_from 456). 따라서 호출자는 시각을 주입하지 않고 도구가 생성 **뒤**에 읽는다.
    """

    def test_the_tool_reads_the_clock_after_generation(self):
        node = _function_node(runtime, "generate_runtime_corpus")
        body = ast.unparse(node)
        write = body.index("write_corpus")
        read = body.index("_time.time()")
        self.assertLess(write, read,
                        "생성 전에 검증 시각을 읽으면 경계에서 자기 corpus를 거부한다")

    def test_the_caller_does_not_inject_a_pre_generation_clock(self):
        node = _function_node(run_cmd, "acquire_runtime_corpus")
        body = ast.unparse(node)
        # generate 호출에는 주입 인자를 그대로 넘긴다 (지역 `now`가 아니다).
        start = body.index("generate_runtime_corpus")
        segment = body[start:start + 260]
        self.assertIn("now_utc_seconds=now_utc_seconds", segment)
        self.assertNotIn("now_utc_seconds=now)", segment)

    def test_repeated_generation_never_rejects_its_own_corpus(self):
        """실제로 여러 번 만들어도 자기 corpus를 거부하지 않는다."""

        for index in range(6):
            with self.subTest(index=index):
                result = self.generate("clock-%d" % index)
                self.assertGreaterEqual(result["remaining_seconds"],
                                        result["required_seconds"])


class ManifestPathBaseTest(unittest.TestCase):
    """manifest relpath는 **run root**에 붙인다 — VDETER root가 아니다.

    v1.13에서 `TBB_MANIFEST_RELPATH`를 run root 기준으로 바꿨는데, 같은 값을 VDETER
    root에 붙이는 소비자가 남아 실물 run 1이 ROC launcher에서
    `FileNotFoundError: .../VDETER/generated-corpus/manifest.json`으로 죽었다.
    모든 소비자가 run root를 base로 쓰는지 AST로 못 박는다.
    """

    #: production과 **시험 harness**를 함께 본다. harness가 빠졌던 동안 WSL
    #: integration 20+건이 setUp에서 죽었고 Windows에서는 그 경로가 skip돼
    #: 보이지 않았다 (실측).
    CONSUMERS = (
        "VDETER/apps/endpoint_launcher.py",
        "apps/mass_roc_workload_controller.py",
        "apps/type0_mac_scenario_controller.py",
        "apps/standalone/run_cmd.py",
        "VDETER/tests/support/type0_endpoint_child.py",
    )

    #: workload child의 `--run-root`는 `<session>/workloads/<id>`이고 corpus는
    #: session root에 있다. 그 모듈에서 base가 그냥 `run_root`면 실제로는 없는
    #: 경로를 연다 — "run_root"라는 부분 문자열만 보면 둘을 구분하지 못한다
    #: (외부 검토 P0).
    SESSION_BASE_MODULES = ("apps/mass_roc_workload_controller.py",)

    def test_every_join_uses_a_run_root_base(self):
        for relative in self.CONSUMERS:
            with self.subTest(module=relative):
                tree = ast.parse(
                    (_REPO_ROOT / relative).read_text(encoding="utf-8"))
                for node in ast.walk(tree):
                    if not isinstance(node, ast.Call):
                        continue
                    text = ast.unparse(node)
                    if "TBB_MANIFEST_RELPATH" not in text:
                        continue
                    if not (text.startswith("os.path.join")
                            or "/ " in text):
                        continue
                    base = ast.unparse(node.args[0]) if node.args else ""
                    expected = ("session_run_root"
                                if relative in self.SESSION_BASE_MODULES
                                else "run_root")
                    self.assertIn(
                        expected, base,
                        "%s: manifest를 %s 에 붙인다 — %s여야 한다"
                        % (relative, base, expected))

    def test_no_consumer_joins_it_to_the_vdeter_root(self):
        for relative in self.CONSUMERS:
            with self.subTest(module=relative):
                text = (_REPO_ROOT / relative).read_text(encoding="utf-8")
                for banned in ("vdeter_root, profile.TBB_MANIFEST_RELPATH",
                               "root, profile.TBB_MANIFEST_RELPATH",
                               '"VDETER" / _profile.TBB_MANIFEST_RELPATH'):
                    self.assertNotIn(banned, text)

    def test_the_relpath_is_run_root_relative_and_safe(self):
        self.assertEqual("generated-corpus/manifest.json",
                         profile.TBB_MANIFEST_RELPATH)
        self.assertFalse(profile.TBB_MANIFEST_RELPATH.startswith("/"))
        self.assertNotIn("..", profile.TBB_MANIFEST_RELPATH.split("/"))


class RequiredSecondsEvidenceTest(unittest.TestCase):
    """PREPARED가 gate와 **같은** 예산 객체를 기록하고 verifier가 재계산한다.

    실물 묶음에서 `type0-run.json.required_seconds`가 `None`이었다.
    gate는 정상 동작했지만 값이 evidence에 남지 않아 사후 판정이 불가능했다.
    """

    def setUp(self):
        from tools import type0_mac_verify as verifier

        self.verifier = verifier
        self.budget = runtime.budget_seconds(1)
        self.valid_from = 1_790_000_000.0
        self.valid_until = self.valid_from + runtime.required_validity_minutes(1) * 60

    def _budget_block(self, **overrides):
        block = {
            "execution_mode": "standalone",
            "required_seconds": self.budget["required_seconds"],
            "validity_required_seconds": self.budget["validity_required_seconds"],
            "run_hard_timeout_s": self.budget["run_hard_timeout_s"],
            "run_cleanup_timeout_s": self.budget["run_cleanup_timeout_s"],
            "run_safety_margin_s": self.budget["run_safety_margin_s"],
            "formal_runner_margin_s": self.budget["formal_runner_margin_s"],
            "clock_slack_s": self.budget["clock_slack_s"],
            "preopen_margin_s": self.budget["preopen_margin_s"],
            "hard_total_s": self.budget["hard_total_s"],
            "cleanup_total_s": self.budget["cleanup_total_s"],
            "margin_total_s": self.budget["margin_total_s"],
            "budget_runs": 1,
            "corpus_valid_from_utc_seconds": self.valid_from,
            "corpus_valid_until_utc_seconds": self.valid_until,
            "safe_remaining_at_prepare": self.valid_until - self.valid_from,
            "tbb_manifest_sha256": "a" * 64,
            "bundle_run_ordinal": None,
            "bundle_total_runs": None,
            "remaining_bundle_required_seconds": None,
        }
        block.update(overrides)
        return block

    def _lifecycle(self, block=None, **overrides):
        payload = {
            "prepared_utc_seconds": self.valid_from,
            "producer_binding": {"tbb_manifest_sha256": "a" * 64},
            "runtime_budget": self._budget_block() if block is None else block,
        }
        payload.update(overrides)
        return payload

    def _codes(self, lifecycle, **kwargs):
        return [f.code for f in
                self.verifier.verify_runtime_budget(lifecycle, **kwargs)]

    # --- 정상 ---------------------------------------------------------
    def test_standalone_normal_passes(self):
        self.assertEqual([], self._codes(self._lifecycle()))

    def test_formal_ordinals_decrease_the_remaining_budget(self):
        total = 6
        previous = None
        for ordinal in range(1, total + 1):
            with self.subTest(ordinal=ordinal):
                remaining = runtime.budget_seconds(
                    total - ordinal + 1)["required_seconds"]
                if previous is not None:
                    self.assertLess(remaining, previous)
                previous = remaining
                block = self._budget_block(
                    execution_mode="formal_bundle",
                    bundle_run_ordinal=ordinal, bundle_total_runs=total,
                    remaining_bundle_required_seconds=remaining)
                self.assertEqual([], self._codes(
                    self._lifecycle(block), expected_ordinal=ordinal,
                    expected_total=total))

    # --- 누락·None ----------------------------------------------------
    def test_missing_block_is_refused(self):
        self.assertEqual(["RUNTIME_BUDGET_MISSING"],
                         self._codes({"runtime_budget": None}))

    def test_missing_field_is_refused(self):
        block = self._budget_block()
        del block["required_seconds"]
        self.assertEqual(["RUNTIME_BUDGET_FIELD_MISSING"],
                         self._codes(self._lifecycle(block)))

    def test_null_field_is_refused(self):
        block = self._budget_block(required_seconds=None)
        self.assertEqual(["RUNTIME_BUDGET_FIELD_NULL"],
                         self._codes(self._lifecycle(block)))

    def test_the_exact_historical_gap_is_refused(self):
        """실제로 났던 모양 — required_seconds 없이 safe_until만 있는 문서."""

        self.assertEqual(["RUNTIME_BUDGET_MISSING"], self._codes(
            {"prepared_utc_seconds": self.valid_from,
             "safe_until_utc_seconds": self.valid_until}))

    # --- 변조 ---------------------------------------------------------
    def test_one_second_tamper_either_way_is_refused(self):
        for delta in (-1, +1):
            with self.subTest(delta=delta):
                block = self._budget_block(
                    required_seconds=self.budget["required_seconds"] + delta)
                codes = self._codes(self._lifecycle(block))
                self.assertIn("RUNTIME_BUDGET_MISMATCH", codes)

    def test_component_tamper_is_refused(self):
        block = self._budget_block(
            cleanup_total_s=self.budget["cleanup_total_s"] - 1)
        codes = self._codes(self._lifecycle(block))
        self.assertIn("RUNTIME_BUDGET_MISMATCH", codes)
        self.assertIn("RUNTIME_BUDGET_COMPONENTS_INCONSISTENT", codes)

    def test_non_positive_and_bad_type_are_refused(self):
        for value, expected in ((0, "RUNTIME_BUDGET_NON_POSITIVE"),
                                (-5, "RUNTIME_BUDGET_NON_POSITIVE"),
                                ("7901", "RUNTIME_BUDGET_TYPE_INVALID"),
                                (True, "RUNTIME_BUDGET_TYPE_INVALID")):
            with self.subTest(value=value):
                block = self._budget_block(required_seconds=value)
                self.assertEqual([expected], self._codes(
                    self._lifecycle(block)))

    def test_manifest_mismatch_is_refused(self):
        block = self._budget_block(tbb_manifest_sha256="b" * 64)
        self.assertIn("RUNTIME_BUDGET_MANIFEST_MISMATCH",
                      self._codes(self._lifecycle(block)))

    # --- validity 경계 -------------------------------------------------
    def test_exact_boundary_passes(self):
        required = self.budget["required_seconds"]
        block = self._budget_block(
            corpus_valid_until_utc_seconds=self.valid_from + required,
            safe_remaining_at_prepare=required)
        self.assertEqual([], self._codes(self._lifecycle(block)))

    def test_one_step_short_validity_is_refused(self):
        import math

        required = self.budget["required_seconds"]
        short = math.nextafter(self.valid_from + required, -math.inf)
        block = self._budget_block(
            corpus_valid_until_utc_seconds=short,
            safe_remaining_at_prepare=short - self.valid_from)
        self.assertIn("RUNTIME_BUDGET_WINDOW_INSUFFICIENT",
                      self._codes(self._lifecycle(block)))

    # --- formal 위치 ---------------------------------------------------
    def test_wrong_ordinal_is_refused(self):
        block = self._budget_block(
            execution_mode="formal_bundle", bundle_run_ordinal=2,
            bundle_total_runs=6,
            remaining_bundle_required_seconds=runtime.budget_seconds(
                5)["required_seconds"])
        self.assertIn("RUNTIME_BUDGET_ORDINAL_MISMATCH", self._codes(
            self._lifecycle(block), expected_ordinal=3, expected_total=6))

    def test_wrong_remaining_bundle_budget_is_refused(self):
        block = self._budget_block(
            execution_mode="formal_bundle", bundle_run_ordinal=3,
            bundle_total_runs=6,
            remaining_bundle_required_seconds=1.0)
        self.assertIn("RUNTIME_BUDGET_REMAINING_BUNDLE_MISMATCH", self._codes(
            self._lifecycle(block), expected_ordinal=3, expected_total=6))

    def test_standalone_with_bundle_fields_is_refused(self):
        block = self._budget_block(bundle_run_ordinal=1, bundle_total_runs=6)
        self.assertIn("RUNTIME_BUDGET_STANDALONE_HAS_BUNDLE_FIELDS",
                      self._codes(self._lifecycle(block)))

    # --- producer 신뢰 금지 --------------------------------------------
    def test_producer_pass_claim_cannot_change_the_verdict(self):
        block = self._budget_block(required_seconds=1.0)
        lifecycle = self._lifecycle(block)
        lifecycle["pass"] = True
        lifecycle["verdict"] = {"pass": True, "result": "PASS"}
        lifecycle["run_status"] = "TERMINAL"
        self.assertIn("RUNTIME_BUDGET_MISMATCH", self._codes(lifecycle))

    # --- gate와 artifact가 같은 객체 -------------------------------------
    def test_gate_and_artifact_share_one_object(self):
        node = _function_node(owner, "prepare_run")
        text = ast.unparse(node)
        self.assertIn("runtime_budget = binding.get('runtime_budget')", text)
        self.assertIn("required_seconds = runtime_budget.get('required_seconds')",
                      text)
        self.assertIn("'runtime_budget': runtime_budget", text)

    def test_the_artifact_does_not_recompute_the_budget(self):
        node = _function_node(owner, "prepare_run")
        text = ast.unparse(node)
        self.assertNotIn("budget_seconds", text)
        self.assertNotIn("required_validity_minutes", text)


class ExecutionModePlumbingTest(unittest.TestCase):
    """formal 자식의 실행 문맥이 artifact까지 전달된다.

    실측 결함: corpus는 bundle symlink로 정확히 공유되고 manifest
    SHA도 같았는데, artifact의 `execution_mode`가 `standalone`이고 ordinal/total이
    None이었다. `verify_corpus_canonical`이 `verify_runtime_corpus`를 자체적으로 다시
    불러 그 결과를 corpus_state로 썼기 때문에 획득 단계가 담은 값이 사라졌다.
    """

    def test_verify_corpus_canonical_takes_the_acquisition_context(self):
        import inspect

        self.assertIn("acquisition",
                      inspect.signature(owner.verify_corpus_canonical).parameters)

    def test_the_acquisition_fields_are_copied_into_the_state(self):
        node = _function_node(owner, "verify_corpus_canonical")
        text = ast.unparse(node)
        for name in ("execution_mode", "bundle_run_ordinal",
                     "bundle_total_runs",
                     "remaining_bundle_required_seconds"):
            with self.subTest(field=name):
                self.assertIn(name, text)
        self.assertIn("if acquisition and name in acquisition", text)

    def test_the_caller_passes_the_acquisition_result(self):
        node = _function_node(run_cmd, "_type0_prepare_run")
        text = ast.unparse(node)
        self.assertIn("acquisition=acquisition", text)
        source = Path(run_cmd.__file__).read_text(encoding="utf-8")
        self.assertIn("acquisition=prepared['runtime_corpus']", source.replace('"', "'"))

    def test_bundle_branch_marks_formal_mode(self):
        node = _function_node(run_cmd, "acquire_runtime_corpus")
        text = ast.unparse(node)
        self.assertIn("'formal_bundle'", text)
        self.assertIn("'standalone'", text)
        self.assertIn("TYPE0_BUNDLE_ORDINAL_ENV", text)
        self.assertIn("TYPE0_BUNDLE_TOTAL_ENV", text)

    def test_verifier_refuses_standalone_mode_in_a_bundle_context(self):
        from tools import type0_mac_verify as verifier
        from apps.standalone import runtime_corpus as rt

        budget = rt.budget_seconds(1)
        valid_from = 1_790_000_000.0
        valid_until = valid_from + rt.required_validity_minutes(1) * 60
        block = {
            "execution_mode": "standalone",
            "required_seconds": budget["required_seconds"],
            "validity_required_seconds": budget["validity_required_seconds"],
            "run_hard_timeout_s": budget["run_hard_timeout_s"],
            "run_cleanup_timeout_s": budget["run_cleanup_timeout_s"],
            "run_safety_margin_s": budget["run_safety_margin_s"],
            "formal_runner_margin_s": budget["formal_runner_margin_s"],
            "clock_slack_s": budget["clock_slack_s"],
            "preopen_margin_s": budget["preopen_margin_s"],
            "hard_total_s": budget["hard_total_s"],
            "cleanup_total_s": budget["cleanup_total_s"],
            "margin_total_s": budget["margin_total_s"],
            "budget_runs": 1,
            "corpus_valid_from_utc_seconds": valid_from,
            "corpus_valid_until_utc_seconds": valid_until,
            "safe_remaining_at_prepare": valid_until - valid_from,
            "tbb_manifest_sha256": "a" * 64,
            "bundle_run_ordinal": None,
            "bundle_total_runs": None,
            "remaining_bundle_required_seconds": None,
        }
        lifecycle = {"prepared_utc_seconds": valid_from,
                     "producer_binding": {"tbb_manifest_sha256": "a" * 64},
                     "runtime_budget": block}
        # standalone 판정 문맥에서는 통과한다.
        self.assertEqual([], [f.code for f in
                              verifier.verify_runtime_budget(lifecycle)])
        # bundle 판정 문맥에서는 거부한다 — 이것이 전에 조용히 통과했던 구멍이다.
        codes = [f.code for f in verifier.verify_runtime_budget(
            lifecycle, expected_ordinal=1, expected_total=6)]
        self.assertIn("RUNTIME_BUDGET_MODE_NOT_FORMAL", codes)


class ChildScenarioIdAcceptanceTest(unittest.TestCase):
    """자식 workload controller가 Type 0 공개 ID 다섯을 받아들인다.

    실물 run 1: bring-up이 SESSION READY까지 완주하고 Link 17
    probe도 PASS했는데, Type 0 workload child가 1.5초 만에 exit 2로 죽었다.

        --scenario-id: invalid choice: 'SC-VDE-006-TYPE0-MAC'

    v1.11에서 공개 ID 다섯을 도입할 때 자식 argparse choices를 확장하지 않아
    parent가 보낸 공개 ID가 장치 앞에서 거부됐다. dispatch 분기
    (`TYPE0_MAC_PUBLIC_SCENARIO_IDS`)는 이미 있었으므로 choices만 비어 있었다.
    문자열을 두 곳에 적지 않도록 상수를 그대로 펼쳐 쓴다.
    """

    def _parser_choices(self):
        import argparse
        import inspect

        from apps import mass_roc_workload_controller as child

        # main()의 parser를 실제로 만들어 choices를 읽는다 — 소스 문자열 훑기가
        # 아니라 argparse가 실제로 받아들이는 집합을 본다.
        source = inspect.getsource(child.main)
        namespace = dict(vars(child))
        namespace["argparse"] = argparse
        captured = {}

        class _Recorder(argparse.ArgumentParser):
            def add_argument(self, *args, **kwargs):
                if args and args[0] == "--scenario-id":
                    captured["choices"] = tuple(kwargs.get("choices") or ())
                    raise _Done()
                return None

            def parse_args(self, *a, **k):  # pragma: no cover
                raise _Done()

        class _Done(Exception):
            pass

        namespace["argparse"] = type("M", (), {
            "ArgumentParser": _Recorder,
            "Namespace": argparse.Namespace})
        body = source.replace("def main(argv=None) -> int:", "def _probe():", 1)
        exec(compile(body, "<probe>", "exec"), namespace)  # noqa: S102
        try:
            namespace["_probe"]()
        except _Done:
            pass
        return captured.get("choices", ())

    def test_every_public_id_is_an_accepted_choice(self):
        choices = self._parser_choices()
        self.assertTrue(choices, "choices를 읽지 못했다")
        for scenario_id in profile.PUBLIC_SCENARIO_IDS:
            with self.subTest(scenario=scenario_id):
                self.assertIn(scenario_id, choices)

    def test_the_neighbour_choices_are_unchanged(self):
        choices = self._parser_choices()
        for scenario_id in ("SC-VDE-001", "SC-VDE-005", "SC-VDE-006",
                            "none", "READINESS-LINK17-PROBE",
                            "SC-VDE-006-TBB-REPLAY"):
            with self.subTest(scenario=scenario_id):
                self.assertIn(scenario_id, choices)
        # `all` 일괄 실행은 없앴다.
        self.assertNotIn("all", choices)

    def test_choices_reuse_the_single_constant(self):
        """공개 ID 문자열을 choices에 다시 적지 않는다."""

        from apps import mass_roc_workload_controller as child

        source = Path(child.__file__).read_text(encoding="utf-8")
        head = source[:source.index('parser.add_argument("--certificate-case"')]
        block = head[head.index('"--scenario-id"'):]
        self.assertIn("TYPE0_MAC_PUBLIC_SCENARIO_IDS", block)
        for scenario_id in profile.PUBLIC_SCENARIO_IDS:
            if scenario_id == "SC-VDE-006-TYPE0-MAC":
                continue  # family 상수와 같은 문자열이라 별도로 나타날 수 있다
            self.assertNotIn(scenario_id, block)

    def test_dispatch_and_choices_use_the_same_set(self):
        from apps import mass_roc_workload_controller as child

        self.assertEqual(tuple(profile.PUBLIC_SCENARIO_IDS),
                         child.TYPE0_MAC_PUBLIC_SCENARIO_IDS)
        source = Path(child.__file__).read_text(encoding="utf-8")
        self.assertIn("elif scenario_id in TYPE0_MAC_PUBLIC_SCENARIO_IDS:",
                      source)


class UnchangedNeighbourTest(unittest.TestCase):
    """일반 SC-VDE-005/006과 TBB replay 경로 의미 불변."""

    def test_the_builder_has_no_date_bound_mode(self):
        """체크인·UTC-day corpus를 만드는 모드는 없다 — validity는 호출자가 준다."""
        import inspect

        parameter = inspect.signature(builder.build_corpus).parameters[
            "runtime_validity_minutes"]
        self.assertIs(inspect.Parameter.empty, parameter.default)
        text = ast.unparse(_function_node(builder, "build_corpus"))
        self.assertNotIn("utc_midnight", text)
        self.assertNotIn("UTC_DAY_TBB_VALIDITY_MINUTES", text)
        self.assertNotIn("CORPUS_DIR_RELPATH", text)
        self.assertFalse(hasattr(builder, "main"),
                         "builder 단독 CLI가 남아 있다 — 생성 진입점은 runtime_corpus 하나다")

    def test_archived_corpus_relpath_contract_is_unchanged(self):
        """체크인 corpus는 archive로 그대로 남는다 — runtime 입력이 아닐 뿐이다."""
        self.assertEqual(
            "configs/b210_system/scenarios/tbb-replay-received-at/corpus",
            corpus_profile.CORPUS_DIR_RELPATH)
        manifest_path = _VDETER_ROOT / corpus_profile.CORPUS_MANIFEST_RELPATH
        self.assertTrue(manifest_path.is_file())
        manifest = corpus_profile.validate_corpus_manifest(
            json.loads(manifest_path.read_text("utf-8")))
        for entry in manifest["corpora"]:
            for fragment in entry["fragments"]:
                self.assertTrue(fragment["relpath"].startswith(
                    corpus_profile.CORPUS_DIR_RELPATH + "/"))

    def test_tbb_replay_bringup_fixture_reads_the_runtime_manifest(self):
        """TBB replay bring-up도 run root의 runtime corpus에서 창을 읽는다."""
        launcher = _VDETER_ROOT / "apps/endpoint_launcher.py"
        node = _function_node(
            type("M", (), {"__file__": str(launcher)}),
            "scenario_bringup_fixture")
        text = ast.unparse(node)
        self.assertIn("_TBB_PROFILE_ID", text)
        self.assertIn("RUNTIME_CORPUS_MANIFEST_RELPATH", text)
        self.assertIn("valid_until_utc_seconds", text)
        self.assertNotIn("UTC_DAY_TBB_VALIDITY_MINUTES", text)
        self.assertNotIn("CORPUS_MANIFEST_RELPATH)", text.replace(
            "RUNTIME_CORPUS_MANIFEST_RELPATH", ""))

    def test_type0_launcher_reads_the_runtime_manifest(self):
        launcher = _VDETER_ROOT / "apps/endpoint_launcher.py"
        node = _function_node(
            type("M", (), {"__file__": str(launcher)}),
            "type0_bringup_fixture")
        text = ast.unparse(node)
        self.assertIn("wire_start_time", text)
        self.assertNotIn("build_utc_day_tbb_fixture", text)
        self.assertNotIn("utc_midnight", text)

    def test_no_acceptance_or_ledger_symbols_return(self):
        for path in (Path(owner.__file__), Path(run_cmd.__file__),
                     Path(formal.__file__), Path(runtime.__file__)):
            with self.subTest(module=path.name):
                text = path.read_text(encoding="utf-8")
                # "campaign"은 "campaign 구조는 없다"는 주석으로만 남아 있다 —
                # 심볼 재도입 여부만 본다.
                for banned in ("acceptance_id", "attempt_id",
                               "AcceptanceLedger", "ATTEMPT_OPEN_INTENT",
                               "Type0AcceptanceLedger", "open_cycle_ordinal"):
                    self.assertNotIn(banned, text)


class Type0WorkloadInvocationTest(unittest.TestCase):
    """Type 0 workload가 invocation을 run metadata에서 읽는 경로 (v1.7 §6.2).

    실물 bundle case-63 run 1: bring-up이
    진행되는 동안 `run_type0_mac_scenario`가 **첫 문장**에서 죽는 상태였다.

        UnboundLocalError: cannot access local variable 'session_run_root'

    metadata fallback이 session run root를 쓰는데 그 대입이 13줄 뒤에 있었다.
    production 호출부(`main` -> `run_scenarios`)는 invocation을 넘기지 않으므로 그
    분기는 **항상** 실행된다. 즉 이 경로는 선택지가 아니라 유일한 경로다.
    """

    @classmethod
    def setUpClass(cls):
        from apps import mass_roc_workload_controller as workload
        from apps.service_trace import NullTrace

        cls.workload = workload
        cls.trace = NullTrace()

    def test_missing_metadata_raises_the_structured_error(self):
        """metadata가 없으면 구조화된 거부다 — UnboundLocalError가 아니다."""

        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(Exception) as caught:
                self.workload.run_type0_mac_scenario(
                    None, directory, "run-x", self.trace)
        self.assertNotIsInstance(caught.exception, UnboundLocalError)
        self.assertIsInstance(caught.exception, RuntimeError)
        self.assertIn("TYPE0_INVOCATION_MISSING", str(caught.exception))

    def test_the_invocation_comes_from_the_session_run_json(self):
        """session run root의 `run.json`을 실제로 읽고 그 다음 단계로 넘어간다.

        다음 단계는 runtime corpus manifest이므로, corpus가 없는 이 시험에서는
        manifest 부재로 실패해야 한다. 그 실패가 곧 invocation을 읽었다는 증거다.
        """

        with tempfile.TemporaryDirectory() as directory:
            session = Path(directory) / "session"
            events = session / "evidence" / "service_events"
            events.mkdir(parents=True)
            run_root = session / "workloads" / "w1"
            run_root.mkdir(parents=True)
            binding = {
                "producer_git_head": "d" * 40,
                "installation_sha256": "f" * 64,
                "config_set_sha256": "3" * 64,
                "tbb_manifest_sha256": "b" * 64,
                "production_semantic_digest": "8" * 64,
            }
            # plan 검증이 manifest 읽기보다 앞서므로 실제 shape 그대로 담는다.
            (session / "run.json").write_text(json.dumps({
                "scenario_type0_mac": {
                    "scenario_id": "SC-VDE-006-TYPE0-MAC",
                    "run_id": "run-x", "variant_id": "baseline",
                    "controller_instance_id": "c-1",
                    "run_binding": binding,
                    "execution_plan": {
                        "run_id": "run-x",
                        "scenario_id": "SC-VDE-006-TYPE0-MAC",
                        "scenario_family_id": "SC-VDE-006-TYPE0-MAC",
                        "variant_id": "baseline",
                        "controller_instance_id": "c-1",
                        "config_set_sha256": binding["config_set_sha256"]}}}),
                encoding="utf-8")
            with self.assertRaises(Exception) as caught:
                self.workload.run_type0_mac_scenario(
                    None, str(run_root), "run-x", self.trace,
                    events_dir=str(events))
        self.assertNotIsInstance(caught.exception, UnboundLocalError)
        self.assertIsInstance(caught.exception, OSError)
        self.assertIn(profile.RUNTIME_CORPUS_DIRNAME, str(caught.exception))

    def test_the_session_root_is_bound_before_the_fallback(self):
        node = _function_node(_workload_module(), "run_type0_mac_scenario")
        bind = use = None
        for inner in ast.walk(node):
            if isinstance(inner, ast.Name) and inner.id == "session_run_root":
                if isinstance(inner.ctx, ast.Store):
                    bind = inner.lineno if bind is None else min(bind,
                                                                 inner.lineno)
                else:
                    use = inner.lineno if use is None else min(use, inner.lineno)
        self.assertIsNotNone(bind)
        self.assertIsNotNone(use)
        self.assertLess(bind, use,
                        "session_run_root를 대입 전에 쓰면 UnboundLocalError다")

    def test_the_fallback_is_the_production_path(self):
        """production 경로가 fallback에 의존함을 못 박는다.

        `run_scenarios`의 invocation 인자는 기본값 None이고 `main`은 그 인자를
        채우지 않는다. 그래서 metadata fallback은 선택지가 아니라 실제 경로다 —
        위 두 시험이 그 경로를 실제로 돌려야 하는 이유다.
        """

        import inspect

        module = _workload_module()
        parameter = inspect.signature(
            module.run_scenarios).parameters["type0_invocation"]
        self.assertIsNone(parameter.default)
        self.assertIn("run_scenarios(",
                      ast.unparse(_function_node(module, "main")))
        # dispatch는 다섯 공개 ID를 단일 owner로 보낸다.
        source = Path(module.__file__).read_text(encoding="utf-8")
        self.assertIn("scenario_id in TYPE0_MAC_PUBLIC_SCENARIO_IDS", source)


def _workload_module():
    from apps import mass_roc_workload_controller as workload

    return workload


class UseBeforeAssignmentTest(unittest.TestCase):
    """Type 0 production 경로에 **할당 전 사용**이 없어야 한다.

    이름 해소 검사(`ProductionNameResolutionTest`)는 어느 scope에도 없는 이름만
    본다. `session_run_root`는 같은 함수에서 나중에 묶이므로 그 검사를 통과했고,
    실물에서 UnboundLocalError로 드러났다. 흐름 순서를 직접 본다.

    판정: 한 함수의 직접 scope에서 어떤 지역 이름의 첫 load 줄이 첫 bind 줄보다
    앞이면 결함이다. parameter·global·nonlocal·import·except 이름·comprehension
    대상은 bind로 센다. 중첩 함수/lambda 본문은 별도 scope이므로 보지 않는다.
    """

    FILES = (
        "apps/type0_mac_scenario_controller.py",
        "apps/standalone/run_cmd.py",
        "apps/standalone/local_config.py",
        "apps/mass_roc_workload_controller.py",
        "VDETER/apps/endpoint_launcher.py",
        "VDETER/src/vdeter/b210_system/scenarios/type0_mac_profile.py",
        "VDETER/src/vdeter/b210_system/scenarios/tbb_replay_profile.py",
        "apps/standalone/runtime_corpus.py",
        "VDETER/tools/runtime_corpus.py",
        "VDETER/tools/type0_mac_formal_runner.py",
        "VDETER/tools/type0_mac_verify.py",
        "apps/standalone/corpus_builder.py",
        "VDETER/tools/type0_mac_timing_gate.py",
        "VDETER/tests/support/type0_endpoint_child.py",
    )

    _SCOPES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)

    @classmethod
    def _direct_nodes(cls, node):
        stack = list(ast.iter_child_nodes(node))
        while stack:
            current = stack.pop()
            yield current
            if isinstance(current, cls._SCOPES):
                continue
            stack.extend(ast.iter_child_nodes(current))

    @classmethod
    def _parameters(cls, node):
        args = node.args
        names = []
        for group in (args.posonlyargs, args.args, args.kwonlyargs):
            names.extend(item.arg for item in group)
        for extra in (args.vararg, args.kwarg):
            if extra is not None:
                names.append(extra.arg)
        return names

    @classmethod
    def _offences(cls, function):
        skip = set(cls._parameters(function))
        for inner in cls._direct_nodes(function):
            # comprehension 대상은 그 comprehension의 scope다. 여러 줄
            # comprehension은 원소식(load)이 `for` 절(store)보다 앞 줄에 온다.
            if isinstance(inner, ast.comprehension):
                skip.update(sub.id for sub in ast.walk(inner.target)
                            if isinstance(sub, ast.Name))
        binds: dict = {}
        loads: dict = {}
        for inner in cls._direct_nodes(function):
            if isinstance(inner, (ast.Global, ast.Nonlocal)):
                skip.update(inner.names)
            elif isinstance(inner, ast.arg):
                skip.add(inner.arg)
            elif isinstance(inner, ast.Name):
                table = (binds if isinstance(inner.ctx, (ast.Store, ast.Del))
                         else loads)
                if inner.id not in table or inner.lineno < table[inner.id]:
                    table[inner.id] = inner.lineno
            elif isinstance(inner, (ast.Import, ast.ImportFrom)):
                for alias in inner.names:
                    name = (alias.asname or alias.name).split(".")[0]
                    if name not in binds or inner.lineno < binds[name]:
                        binds[name] = inner.lineno
            elif isinstance(inner, ast.ExceptHandler) and inner.name:
                if inner.name not in binds or inner.lineno < binds[inner.name]:
                    binds[inner.name] = inner.lineno
        return [(name, load, binds[name])
                for name, load in sorted(loads.items())
                if name not in skip and name in binds and load < binds[name]]

    def test_no_production_function_uses_a_local_before_assigning_it(self):
        for relative in self.FILES:
            with self.subTest(module=relative):
                tree = ast.parse(
                    (_REPO_ROOT / relative).read_text(encoding="utf-8"))
                found = []
                for node in ast.walk(tree):
                    if isinstance(node, (ast.FunctionDef,
                                         ast.AsyncFunctionDef)):
                        found.extend(
                            (node.name, *item) for item in self._offences(node))
                self.assertEqual(
                    [], found,
                    "%s: 할당 전 사용 %s" % (relative, found))

    def test_the_check_catches_the_shape_it_was_written_for(self):
        """검사가 그 결함 모양을 실제로 잡는지 자기 반례로 확인한다."""

        source = ("def f(a):\n"
                  "    g(later)\n"
                  "    later = a\n")
        function = ast.parse(source).body[0]
        self.assertEqual([("later", 2, 3)], self._offences(function))


class Type0RunBindingTest(unittest.TestCase):
    """child 결속 6종은 parent가 확정한 `run_binding`에서 온다 (§12.3).

    정지된 실물 run 1의 `run.json`을 그대로 본뜬 모양이다. parent는
    결속을 `scenario_type0_mac["run_binding"]` 아래에 싣는데 child가 최상위에서
    읽고 있었다. 그래서 producer_git_head·installation_sha256·
    production_semantic_digest가 조용히 ""가 된 채 공격 artifact에 실렸다.
    run은 계속 진행되므로 이 결함은 스스로 드러나지 않는다.
    """

    CONFIG_SET = "3" * 64
    MANIFEST = "b" * 64

    def metadata(self, **overrides):
        """실물 shape: 최상위 실행 결속 + 그 아래 `run_binding`."""

        binding = {
            "producer_git_head": "d" * 40,
            "installation_sha256": "f" * 64,
            "config_set_sha256": self.CONFIG_SET,
            "tbb_manifest_sha256": self.MANIFEST,
            "production_semantic_digest": "8" * 64,
            "safe_until_utc_seconds": 1_790_320_747,
        }
        binding.update(overrides.pop("binding", {}))
        invocation = {
            "scenario_id": "SC-VDE-006-TYPE0-MAC",
            "run_id": "type0-run-1",
            "variant_id": "baseline",
            "controller_instance_id": "c-1",
            "config_set_sha256": self.CONFIG_SET,
            "run_binding": binding,
        }
        invocation.update(overrides)
        return invocation

    def build(self, invocation, **kwargs):
        from apps.mass_roc_workload_controller import type0_run_binding

        arguments = {"config_set_sha256": self.CONFIG_SET,
                     "manifest_sha256": self.MANIFEST}
        arguments.update(kwargs)
        return type0_run_binding(invocation, **arguments)

    def test_every_binding_field_carries_the_parent_value(self):
        binding = self.build(self.metadata())
        self.assertEqual("d" * 40, binding["producer_git_head"])
        self.assertEqual("f" * 64, binding["installation_sha256"])
        self.assertEqual("8" * 64, binding["production_semantic_digest"])
        self.assertEqual(1_790_320_747, binding["safe_until_utc_seconds"])

    def test_the_top_level_is_not_the_source(self):
        """최상위에 다른 값이 있어도 `run_binding`이 이긴다."""

        invocation = self.metadata(producer_git_head="0" * 40,
                                   installation_sha256="0" * 64,
                                   production_semantic_digest="0" * 64)
        binding = self.build(invocation)
        self.assertEqual("d" * 40, binding["producer_git_head"])
        self.assertEqual("f" * 64, binding["installation_sha256"])
        self.assertEqual("8" * 64, binding["production_semantic_digest"])

    def test_the_old_flat_shape_is_refused_not_silently_empty(self):
        invocation = self.metadata()
        flat = {key: value for key, value in invocation.items()
                if key != "run_binding"}
        flat.update({"producer_git_head": "d" * 40,
                     "installation_sha256": "f" * 64})
        with self.assertRaises(RuntimeError) as caught:
            self.build(flat)
        self.assertIn("TYPE0_RUN_BINDING_MISSING", str(caught.exception))

    def test_an_empty_binding_field_is_refused(self):
        for name in ("producer_git_head", "installation_sha256",
                     "production_semantic_digest"):
            with self.subTest(field=name):
                invocation = self.metadata(binding={name: ""})
                with self.assertRaises(RuntimeError) as caught:
                    self.build(invocation)
                self.assertIn("TYPE0_RUN_BINDING_INCOMPLETE",
                              str(caught.exception))
                self.assertIn(name, str(caught.exception))

    def test_an_absent_binding_field_is_refused_not_filled_in(self):
        """없는 값을 관측값으로 보충하지 않는다 (검토 P2).

        parent가 확정한 immutable 5항 계약이므로, 빠졌다면 그것 자체가 거부 사유다.
        """

        for name in ("config_set_sha256", "tbb_manifest_sha256"):
            with self.subTest(field=name):
                invocation = self.metadata()
                invocation["run_binding"].pop(name)
                with self.assertRaises(RuntimeError) as caught:
                    self.build(invocation)
                self.assertIn("TYPE0_RUN_BINDING_INCOMPLETE",
                              str(caught.exception))
                self.assertIn(name, str(caught.exception))

    def test_a_declared_value_that_disagrees_with_observation_is_refused(self):
        cases = {
            "config_set_sha256": {"config_set_sha256": "9" * 64},
            "tbb_manifest_sha256": {"manifest_sha256": "9" * 64},
        }
        for field, override in cases.items():
            with self.subTest(field=field):
                with self.assertRaises(RuntimeError) as caught:
                    self.build(self.metadata(), **override)
                self.assertIn("TYPE0_RUN_BINDING_MISMATCH",
                              str(caught.exception))
                self.assertIn(field, str(caught.exception))

    def test_the_adapter_uses_this_function(self):
        """adapter가 최상위에서 다시 읽지 않는다."""

        from apps import mass_roc_workload_controller as module

        text = ast.unparse(_function_node(module, "run_type0_mac_scenario"))
        self.assertIn("type0_run_binding(", text)
        for field in ("producer_git_head", "installation_sha256",
                      "production_semantic_digest"):
            self.assertNotIn("type0_invocation.get('%s')" % field, text)


class Type0SessionCorpusPathTest(unittest.TestCase):
    """workload child는 corpus manifest를 **session root**에서 연다 (검토 P0).

    coordinator는 workload child에게 `--run-root <session>/workloads/<id>`를 준다
    (`VDETER/apps/coordinator_main.py`). runtime corpus는 session root의
    `generated-corpus/`에 있다 — 실물 run에서도 workload root에는 그 디렉터리가
    없다(실측). workload root에 붙이면 argparse 수정 직후 다음 단계에서
    FileNotFoundError로 controlled B 이전에 멈춘다.
    """

    RUN_ID = "type0-run-session-1"
    SCENARIO = "SC-VDE-006-TYPE0-MAC"

    def _tree(self, tmp, *, manifest_at):
        """실제 배치를 본뜬다: session root + 그 아래 workloads/<id>."""

        session = Path(tmp) / "session"
        events = session / "evidence" / "service_events"
        events.mkdir(parents=True)
        workload_root = session / "workloads" / "w1"
        workload_root.mkdir(parents=True)
        binding = {
            "producer_git_head": "d" * 40,
            "installation_sha256": "f" * 64,
            "config_set_sha256": "3" * 64,
            "tbb_manifest_sha256": "b" * 64,
            "production_semantic_digest": "8" * 64,
        }
        plan = {"run_id": self.RUN_ID, "scenario_id": self.SCENARIO,
                "scenario_family_id": self.SCENARIO, "variant_id": "baseline",
                "controller_instance_id": "c-1",
                "config_set_sha256": binding["config_set_sha256"]}
        (session / "run.json").write_text(json.dumps({
            "scenario_type0_mac": {
                "scenario_id": self.SCENARIO, "run_id": self.RUN_ID,
                "variant_id": "baseline", "controller_instance_id": "c-1",
                "run_binding": binding, "execution_plan": plan}}),
            encoding="utf-8")
        base = session if manifest_at == "session" else workload_root
        corpus = base / profile.RUNTIME_CORPUS_DIRNAME
        corpus.mkdir(parents=True)
        # 계약을 통과하지 못하는 manifest다 — 읽히기만 하면 그 다음 단계에서
        # 검증 오류가 나고, 그게 곧 "session root에서 열었다"는 증거다.
        (corpus / "manifest.json").write_text(
            json.dumps({"artifact_type": "NOT_A_CORPUS"}), encoding="utf-8")
        return session, workload_root

    def _run(self, workload_root, session):
        from apps import mass_roc_workload_controller as workload
        from apps.service_trace import NullTrace

        return workload.run_type0_mac_scenario(
            None, str(workload_root), self.RUN_ID, NullTrace(),
            events_dir=str(session / "evidence" / "service_events"))

    def test_the_session_corpus_is_opened(self):
        with tempfile.TemporaryDirectory() as tmp:
            session, workload_root = self._tree(tmp, manifest_at="session")
            with self.assertRaises(Exception) as caught:
                self._run(workload_root, session)
        # 파일은 찾았고 내용 검증에서 걸렸다.
        self.assertNotIsInstance(caught.exception, OSError)

    def test_a_corpus_in_the_workload_root_is_not_used(self):
        """workload root에 두면 못 찾아야 한다 — 그 경로를 보고 있으면 안 된다."""

        with tempfile.TemporaryDirectory() as tmp:
            session, workload_root = self._tree(tmp, manifest_at="workload")
            with self.assertRaises(OSError) as caught:
                self._run(workload_root, session)
        message = str(caught.exception)
        self.assertIn("session", message)
        self.assertNotIn(os.path.join("workloads", "w1"), message)


class Type0ExecutionPlanJoinTest(unittest.TestCase):
    """plan 여섯 값을 invocation과 exact-equal로 묶는다 (검토 P1).

    이전에는 scenario_family_id·run_id·config_set_sha256 셋만 봤다. scenario_id와
    variant_id를 **함께** 다른 유효 조합으로 바꾸면 owner 내부의 ID↔variant 검사도
    통과한다. 그러면 endpoint session은 invocation의 ID로 도는데 artifact에는 plan의
    다른 ID가 남는다.
    """

    RUN_ID = "type0-run-plan-1"
    SCENARIO = "SC-VDE-006-TYPE0-MAC"

    def invocation(self, *, plan=None, **overrides):
        base_plan = {"run_id": self.RUN_ID, "scenario_id": self.SCENARIO,
                     "scenario_family_id": self.SCENARIO,
                     "variant_id": "baseline",
                     "controller_instance_id": "c-1",
                     "config_set_sha256": "3" * 64}
        base_plan.update(plan or {})
        invocation = {"scenario_id": self.SCENARIO, "run_id": self.RUN_ID,
                      "variant_id": "baseline",
                      "controller_instance_id": "c-1",
                      "execution_plan": base_plan}
        invocation.update(overrides)
        return invocation

    def validate(self, invocation):
        from apps.mass_roc_workload_controller import (
            validate_type0_execution_plan,
        )

        return validate_type0_execution_plan(invocation, run_id=self.RUN_ID)

    def test_a_consistent_plan_is_accepted(self):
        plan = self.validate(self.invocation())
        self.assertEqual(self.SCENARIO, plan["scenario_id"])

    def test_a_missing_plan_is_refused(self):
        invocation = self.invocation()
        invocation.pop("execution_plan")
        with self.assertRaises(RuntimeError) as caught:
            self.validate(invocation)
        self.assertIn("TYPE0_EXECUTION_PLAN_MISSING", str(caught.exception))

    def test_each_missing_field_is_refused(self):
        for name in ("run_id", "scenario_id", "scenario_family_id",
                     "variant_id", "controller_instance_id",
                     "config_set_sha256"):
            with self.subTest(field=name):
                with self.assertRaises(RuntimeError) as caught:
                    self.validate(self.invocation(plan={name: None}))
                self.assertIn("TYPE0_EXECUTION_PLAN_INCOMPLETE",
                              str(caught.exception))
                self.assertIn(name, str(caught.exception))

    def test_each_identity_field_must_match_the_invocation(self):
        cases = {
            "run_id": "other-run",
            "scenario_id": "SC-VDE-006-TYPE0-MAC-SI1-LIMIT4",
            "scenario_family_id": "SC-VDE-006",
            "variant_id": "si1-limit4",
            "controller_instance_id": "c-2",
        }
        for name, value in cases.items():
            with self.subTest(field=name):
                with self.assertRaises(RuntimeError) as caught:
                    self.validate(self.invocation(plan={name: value}))
                self.assertIn("TYPE0_EXECUTION_PLAN_INVALID",
                              str(caught.exception))
                self.assertIn(name, str(caught.exception))

    def test_a_valid_but_different_pair_is_refused(self):
        """ID와 variant를 **함께** 바꾼 유효 조합도 거부한다.

        owner 내부의 ID↔variant 검사만으로는 통과하는 조합이다.
        """

        with self.assertRaises(RuntimeError) as caught:
            self.validate(self.invocation(plan={
                "scenario_id": "SC-VDE-006-TYPE0-MAC-SI0-LIMIT0",
                "variant_id": "si0-limit0"}))
        self.assertIn("TYPE0_EXECUTION_PLAN_INVALID", str(caught.exception))

    def test_a_plan_variant_that_the_public_id_does_not_derive_is_refused(self):
        """invocation까지 함께 조작한 경우 — 공개 ID에서 유도한 variant로 막는다."""

        invocation = self.invocation(
            variant_id="si0-limit0",
            plan={"variant_id": "si0-limit0"})
        with self.assertRaises(RuntimeError) as caught:
            self.validate(invocation)
        self.assertIn("variant_id", str(caught.exception))

    def test_the_adapter_validates_before_any_endpoint_command(self):
        """plan 검증이 ready 대기·manifest 읽기보다 앞선다."""

        from apps import mass_roc_workload_controller as module

        text = ast.unparse(_function_node(module, "run_type0_mac_scenario"))
        plan_at = text.index("validate_type0_execution_plan(")
        for later in ("TBB_MANIFEST_RELPATH", "_type0_await_ready(",
                      "execute_attempt(client"):
            self.assertLess(plan_at, text.index(later), later)


class OperationalGainInputTest(unittest.TestCase):
    """warm run의 pre-open 결속은 signed gain 입력으로 config를 연다 (결함 #9).

    bundle case-64: run 1(cold)은 TERMINAL까지 갔고 run 2(warm)가
    pre-open에서 거부됐다 — `CONFIG_SEMANTIC_INVALID: OPERATIONAL run은 signed
    gain artifact 입력이 필요합니다`. 생성기는 `OperationalGainInput`을 만들어
    로더에 넘기는데 결속 검사는 인자 없이 열고 있었다. cold run에는 그 파일이 없어
    이 경로가 run 2에서 처음 드러났다.

    gain 값을 여기서 만들지 않는다 — 그 run이 실제로 쓴 값을 그대로 읽는다.
    """

    GAIN = {"endpoint_common_rx_gain_db": {"MASS-A": 69, "MASS-B": 69,
                                           "ROC": 69},
            "source_gain_artifact_sha256": "3" * 64}

    def _dir(self, payload=None):
        directory = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, directory, ignore_errors=True)
        if payload is not None:
            (directory / "gain_artifact_input.json").write_text(
                json.dumps(payload), encoding="utf-8")
        return directory

    def test_a_cold_run_without_the_file_needs_no_gain(self):
        self.assertIsNone(owner.operational_gain_input(self._dir(), "roc"))

    def test_each_endpoint_gets_its_own_value(self):
        directory = self._dir(self.GAIN)
        for endpoint in owner.PREFLIGHT_ENDPOINT_FILES:
            with self.subTest(endpoint=endpoint):
                value = owner.operational_gain_input(directory, endpoint)
                self.assertEqual(69, value.endpoint_common_rx_gain_db)
                self.assertEqual("3" * 64, value.source_gain_artifact_sha256)

    def test_a_scalar_gain_applies_to_every_endpoint(self):
        # 0..75 dB 정수 계약을 지키는 값이어야 한다 (production 검사). 동축의 3 dB step은
        # RF 프로필을 아는 ConfigurationLoader가 강제한다 (OTA 운영자 preset 1 dB 허용).
        directory = self._dir(dict(self.GAIN,
                                   endpoint_common_rx_gain_db=60))
        value = owner.operational_gain_input(directory, "mass-a")
        self.assertEqual(60, value.endpoint_common_rx_gain_db)

    def test_a_value_outside_the_gain_contract_is_refused(self):
        """범위·step 위반을 조용히 통과시키지 않는다 — gain을 임의로 쓰지 않는다."""

        # 입력 타입은 0..75 정수만 본다(61은 1 dB 단위 정수라 여기서는 통과하고 동축
        # loader가 3 dB step으로 거부한다). 범위 밖·소수는 여전히 여기서 거부된다.
        for bad in (76, 100, -3, 40.5):
            with self.subTest(gain=bad):
                directory = self._dir(dict(self.GAIN,
                                           endpoint_common_rx_gain_db=bad))
                with self.assertRaises(owner.Type0ScenarioError) as caught:
                    owner.operational_gain_input(directory, "roc")
                self.assertEqual(owner.CORPUS_CANONICAL_MISMATCH,
                                 caught.exception.reason_code)

    def test_the_value_is_not_invented_when_an_endpoint_is_missing(self):
        broken = {"endpoint_common_rx_gain_db": {"ROC": 69},
                  "source_gain_artifact_sha256": "3" * 64}
        with self.assertRaises(owner.Type0ScenarioError) as caught:
            owner.operational_gain_input(self._dir(broken), "mass-a")
        self.assertEqual(owner.CORPUS_CANONICAL_MISMATCH,
                         caught.exception.reason_code)

    def test_a_missing_digest_is_refused(self):
        broken = {"endpoint_common_rx_gain_db": 69}
        with self.assertRaises(owner.Type0ScenarioError):
            owner.operational_gain_input(self._dir(broken), "roc")

    def test_the_preopen_check_passes_it_to_the_loader(self):
        node = _function_node(owner, "verify_corpus_canonical")
        text = ast.unparse(node)
        self.assertIn("operational_gain=operational_gain_input(", text)

    def test_the_generator_builds_the_same_shape(self):
        """생성기와 같은 두 field로 만든다 — 한쪽만 바뀌면 warm run이 막힌다."""

        source = (_REPO_ROOT / "apps" / "standalone"
                  / "local_config.py").read_text(encoding="utf-8")
        self.assertIn("OperationalGainInput(", source)
        # 두 곳 모두 정수 dB만 결속하고 소수를 int()로 절삭하지 않는다 (같은 모양).
        self.assertIn("endpoint_common_rx_gain_db=value", source)
        self.assertNotIn("endpoint_common_rx_gain_db=int(value)", source)
        owner_source = Path(owner.__file__).read_text(encoding="utf-8")
        self.assertIn("gain_artifact_input.json", owner_source)
        self.assertIn("endpoint_common_rx_gain_db=value", owner_source)
        self.assertNotIn("endpoint_common_rx_gain_db=int(value)", owner_source)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
