"""deployment root identity — 반례 시험 (RF·SSH·Git 없음).

각 deployment root는 자기 `<root>/identity/`만 쓴다. 이 파일이 고정하는 것:

  생성      : 완전 부재일 때만 staging → os.replace로 원자 확정, key 0600. 두 root는 다른 identity.
              생성 도중 실패는 권위 identity 0건·staging 0건. 부분·손상은 보충하지 않고 거부.
  정합      : manifest V1 fingerprint ↔ 인증서 fingerprint·SHA ↔ trust store byte-exact ↔
              개인키 유도 공개키. 하나라도 어긋나면 거부.
  경로      : identity 디렉터리·하위 디렉터리·다섯 파일 어느 것도 symlink 불가, 밖으로 풀리면 거부.
  혼입      : 다른 root의 corpus·인증서·trust store·resolved config 결속은 B210 open 전에 거부.
  교체      : `--new-identity` 뒤 이전 identity의 corpus·readiness·qualification은 재사용되지 않고
              과거 evidence는 그대로 남는다.
  offline   : verifier는 live root 없이 보존된 공개 인증서로 서명을 검증하고 변조를 거부한다.
  잔존 0    : production 코드에 고정 fingerprint·certificate SHA·identity-root 환경변수 참조 0건.
"""

from __future__ import annotations

import ast
import hashlib
import json
import os
import shutil
import sys
import tempfile
from pathlib import Path

import pytest

_REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_HERE = os.path.dirname(os.path.abspath(__file__))
for _entry in (_REPO, _HERE, os.path.join(_REPO, "VDETER"), os.path.join(_REPO, "VDETER", "src")):
    if _entry not in sys.path:
        sys.path.insert(0, _entry)

import standalone_v2_fixtures as fx  # noqa: E402
from apps.standalone import identity, local_config, run_cmd, state  # noqa: E402
from apps.standalone import runtime_corpus  # noqa: E402
from vdeter.b210_system import identity_binding  # noqa: E402

POSIX = os.name == "posix"


def make_root(tmp, name="root") -> state.StatePaths:
    paths = state.StatePaths(Path(tmp) / name)
    paths.root.mkdir(parents=True, exist_ok=True)
    identity.ensure_identity(paths)
    return paths


def expected_of(paths) -> dict:
    return identity.verify_identity(paths)


def corpus_in(paths, target: Path, *, runs=1) -> dict:
    public = expected_of(paths)
    return runtime_corpus.generate_runtime_corpus(
        output_dir=str(target), runs=runs, summary_artifact_type="IDENTITY_TEST_CORPUS_V1",
        identity_root=str(paths.identity_dir), expected_identity=public)


def verify(corpus_dir, paths, now):
    public = expected_of(paths)
    return runtime_corpus.verify_runtime_corpus(
        str(corpus_dir), runs=1, now_utc_seconds=now,
        expected_fingerprint=public["fingerprint"],
        expected_certificate_sha256=public["certificate_sha256"])


# ---------------------------------------------------------------- 생성

def test_each_root_generates_its_own_identity_atomically_with_key_0600():
    with tempfile.TemporaryDirectory() as tmp:
        a, b = make_root(tmp, "a"), make_root(tmp, "b")
        fa, fb = expected_of(a), expected_of(b)
        assert fa["fingerprint"] != fb["fingerprint"]
        assert fa["certificate_sha256"] != fb["certificate_sha256"]
        assert [p for p in a.root.iterdir() if p.name.startswith(identity.STAGING_PREFIX)] == []
        if POSIX:
            key = identity.identity_paths(a)["key"]
            assert oct(key.stat().st_mode & 0o777) == oct(0o600)
        manifest = identity.load_identity_manifest(a)
        assert manifest["artifact_type"] == "STAGE7_STANDALONE_IDENTITY_V1"
        assert set(manifest) == {"artifact_type", "created_utc", "subject_common_name",
                                 "certificate_fingerprint", "previous_fingerprint", "note"}
        again = identity.ensure_identity(a)
        assert again["created"] is False and again["fingerprint"] == fa["fingerprint"]


def test_failure_during_generation_leaves_no_authoritative_identity(monkeypatch):
    with tempfile.TemporaryDirectory() as tmp:
        paths = state.StatePaths(Path(tmp) / "root")
        paths.root.mkdir(parents=True)
        real_write = identity._write_file

        def failing_write(path, data, **kwargs):
            if Path(path).name == "identity-manifest.json":
                raise OSError("disk full (injected)")
            return real_write(path, data, **kwargs)

        monkeypatch.setattr(identity, "_write_file", failing_write)
        with pytest.raises(OSError):
            identity.ensure_identity(paths)
        assert not paths.identity_dir.exists()
        assert [p for p in paths.root.iterdir() if p.name.startswith(identity.STAGING_PREFIX)] == []
        monkeypatch.setattr(identity, "_write_file", real_write)
        assert identity.ensure_identity(paths)["created"] is True


@pytest.mark.parametrize("missing", ["key", "certificate", "trust_store", "fingerprint",
                                     "manifest"])
def test_partial_identity_is_refused_not_repaired(missing):
    with tempfile.TemporaryDirectory() as tmp:
        paths = make_root(tmp)
        identity.identity_paths(paths)[missing].unlink()
        with pytest.raises(identity.IdentityError, match="partially present"):
            identity.ensure_identity(paths)
        assert not identity.identity_paths(paths)[missing].exists()


# ---------------------------------------------------------------- 정합

def _swap_public_records(target, source):
    for name in ("certificate", "trust_store", "fingerprint", "manifest"):
        shutil.copyfile(identity.identity_paths(source)[name],
                        identity.identity_paths(target)[name])


def test_key_certificate_mismatch_is_refused():
    with tempfile.TemporaryDirectory() as tmp:
        a, b = make_root(tmp, "a"), make_root(tmp, "b")
        _swap_public_records(a, b)          # 공개 기록은 서로 일관되지만 key는 a의 것
        with pytest.raises(identity.IdentityError, match="IDENTITY_KEY_CERTIFICATE_MISMATCH"):
            identity.verify_identity(a)


def test_another_roots_trust_store_is_refused():
    with tempfile.TemporaryDirectory() as tmp:
        a, b = make_root(tmp, "a"), make_root(tmp, "b")
        shutil.copyfile(identity.identity_paths(b)["trust_store"],
                        identity.identity_paths(a)["trust_store"])
        with pytest.raises(identity.IdentityError, match="IDENTITY_TRUST_STORE_MISMATCH"):
            identity.verify_identity(a)


def test_manifest_fingerprint_tamper_is_refused():
    with tempfile.TemporaryDirectory() as tmp:
        paths = make_root(tmp)
        manifest_path = identity.identity_paths(paths)["manifest"]
        manifest = json.loads(manifest_path.read_text("utf-8"))
        manifest["certificate_fingerprint"] = "ffffffffffff"
        manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
        with pytest.raises(identity.IdentityError, match="IDENTITY_FINGERPRINT_MISMATCH"):
            identity.verify_identity(paths)


@pytest.mark.skipif(not POSIX, reason="file mode is enforced on the POSIX target")
def test_private_key_mode_must_be_0600():
    with tempfile.TemporaryDirectory() as tmp:
        paths = make_root(tmp)
        os.chmod(identity.identity_paths(paths)["key"], 0o644)
        with pytest.raises(identity.IdentityError, match="IDENTITY_KEY_MODE"):
            identity.verify_identity(paths)


# ---------------------------------------------------------------- 경로

def _symlink_or_skip(target, link, *, directory=False):
    try:
        os.symlink(target, link, target_is_directory=directory)
    except (OSError, NotImplementedError):
        pytest.skip("symlink not permitted here")


@pytest.mark.parametrize("name", ["certificate", "trust_store", "fingerprint", "manifest", "key"])
def test_symlinked_identity_file_is_refused(name):
    with tempfile.TemporaryDirectory() as tmp:
        paths = make_root(tmp)
        path = identity.identity_paths(paths)[name]
        real = path.with_name(path.name + ".real")
        path.rename(real)
        _symlink_or_skip(real, path)
        with pytest.raises(identity.IdentityError, match="IDENTITY_PATH_SYMLINK"):
            identity.verify_identity(paths)


def test_identity_resolving_outside_its_root_is_refused():
    with tempfile.TemporaryDirectory() as tmp:
        other = make_root(tmp, "other")
        paths = state.StatePaths(Path(tmp) / "root")
        paths.root.mkdir()
        _symlink_or_skip(other.identity_dir, paths.identity_dir, directory=True)
        with pytest.raises(identity.IdentityError, match="IDENTITY_PATH_SYMLINK"):
            identity.verify_identity(paths)
        with pytest.raises(identity.IdentityError, match="symlink"):
            identity.ensure_identity(paths)
        # 하위 디렉터리가 밖으로 풀려도 거부한다.
        mine = make_root(tmp, "mine")
        trust = mine.identity_dir / "trust"
        moved = Path(tmp) / "outside-trust"
        shutil.move(str(trust), str(moved))
        _symlink_or_skip(moved, trust, directory=True)
        with pytest.raises(identity.IdentityError):
            identity.verify_identity(mine)


def test_new_identity_on_a_symlinked_identity_does_not_touch_the_target():
    with tempfile.TemporaryDirectory() as tmp:
        other = make_root(tmp, "other")
        before = {p.name: p.read_bytes() for p in other.identity_dir.rglob("*") if p.is_file()}
        paths = state.StatePaths(Path(tmp) / "root")
        paths.root.mkdir()
        _symlink_or_skip(other.identity_dir, paths.identity_dir, directory=True)
        result = identity.new_identity(paths)
        assert result["created"] is True and result["destroyed_private_key"] is False
        assert not paths.identity_dir.is_symlink()
        assert expected_of(paths)["fingerprint"] != expected_of(other)["fingerprint"]
        after = {p.name: p.read_bytes() for p in other.identity_dir.rglob("*") if p.is_file()}
        assert before == after


# ---------------------------------------------------------------- 혼입 (B210 open 전)

def test_another_roots_corpus_is_refused_before_open():
    with tempfile.TemporaryDirectory() as tmp:
        a, b = make_root(tmp, "a"), make_root(tmp, "b")
        corpus_b = corpus_in(b, Path(tmp) / "run-b" / "generated-corpus")
        now = corpus_b["valid_from_utc_seconds"] + 1
        with pytest.raises(runtime_corpus.RuntimeCorpusError) as caught:
            verify(corpus_b["corpus_dir"], a, now)
        assert caught.value.reason_code == "RUNTIME_CORPUS_SIGNER_MISMATCH"
        # config 생성기도 이 root identity와 다른 corpus를 overlay에 쓰지 않는다.
        from vdeter.b210_system.scenarios import tbb_replay_profile
        with pytest.raises(local_config.ConfigGenerationError, match="IDENTITY_CORPUS_MISMATCH"):
            local_config.generate_run_configs(
                repo_root=_REPO, run_root=Path(tmp) / "run-a", run_id="run-a",
                rr_phase="rr-p2-17", hardware=fx.HARDWARE,
                installation=fx.repo_installation_record(), installation_verified=True,
                run_mode="OPERATIONAL",
                gain_input={"endpoint_common_rx_gain_db": {"MASS-A": 69, "MASS-B": 69,
                                                           "ROC": 69},
                            "source_gain_artifact_sha256": "ab" * 32},
                environment_manifest=dict(fx.ENV_MANIFEST),
                scenario_profile_id=tbb_replay_profile.PROFILE_ID,
                runtime_corpus_dir=corpus_b["corpus_dir"],
                identity_root=a.identity_dir)


def test_config_set_binds_the_root_identity():
    with tempfile.TemporaryDirectory() as tmp:
        paths = make_root(tmp)
        generated = local_config.generate_run_configs(
            repo_root=_REPO, run_root=Path(tmp) / "run", run_id="run-x", rr_phase="rr-p2-17",
            hardware=fx.HARDWARE, installation=fx.repo_installation_record(),
            installation_verified=True, run_mode="OPERATIONAL",
            gain_input={"endpoint_common_rx_gain_db": {"MASS-A": 69, "MASS-B": 69, "ROC": 69},
                        "source_gain_artifact_sha256": "ab" * 32},
            environment_manifest=dict(fx.ENV_MANIFEST), identity_root=paths.identity_dir)
        binding = identity_binding.read_binding(generated["configs_dir"])
        public = expected_of(paths)
        assert binding["fingerprint"] == public["fingerprint"]
        assert binding["certificate_sha256"] == public["certificate_sha256"]
        assert generated["identity_binding"] == public


# ---------------------------------------------------------------- 교체

def test_new_identity_invalidates_corpus_readiness_and_qualification():
    with tempfile.TemporaryDirectory() as tmp:
        paths, _ = fx.prepare_environment(tmp, qualified=True)
        hardware_path = Path(tmp) / "hardware.toml"

        def prepare():
            return run_cmd.prepare(paths, repo_root=_REPO, hardware_path=hardware_path,
                                   preflight_fn=fx.fake_preflight,
                                   environment_manifest=dict(fx.ENV_MANIFEST),
                                   machine_id=fx.MACHINE_ID)

        before = prepare()
        assert before["qualification"]["applicable"] is True
        old_binding = dict(before["binding"])
        old_corpus = corpus_in(paths, Path(tmp) / "var" / "runs" / "old" / "generated-corpus")
        evidence = {p: p.read_bytes() for p in Path(old_corpus["corpus_dir"]).iterdir()}
        old_fp = expected_of(paths)["fingerprint"]

        rotated = identity.new_identity(paths)
        assert rotated["previous_fingerprint"] == old_fp
        archive = Path(rotated["archived_to"])
        assert archive.parent == paths.identity_archive
        assert json.loads((archive / "identity-manifest.json").read_text("utf-8"))[
            "certificate_fingerprint"] == old_fp
        assert not any(p.name.endswith("key.pem") for p in archive.iterdir())

        after = prepare()
        assert after["qualification"]["applicable"] is False
        assert any("identity" in m for m in after["qualification"]["mismatches"])
        assert after["binding"]["identity_fingerprint"] != old_binding["identity_fingerprint"]
        assert (after["binding"]["identity_certificate_sha256"]
                != old_binding["identity_certificate_sha256"])
        with pytest.raises(runtime_corpus.RuntimeCorpusError) as caught:
            verify(old_corpus["corpus_dir"], paths, old_corpus["valid_from_utc_seconds"] + 1)
        assert caught.value.reason_code == "RUNTIME_CORPUS_SIGNER_MISMATCH"
        # 과거 evidence는 그대로다.
        assert {p: p.read_bytes() for p in Path(old_corpus["corpus_dir"]).iterdir()} == evidence


def test_readiness_release_of_the_old_identity_is_not_applicable():
    import test_standalone_run_cli as harness

    with tempfile.TemporaryDirectory() as tmp:
        paths, _ = fx.prepare_environment(tmp, qualified=False)
        code, lines = harness.run(paths, harness.make_session_factory())
        assert code == run_cmd.EXIT_PASS, lines
        identity.new_identity(paths)
        context = run_cmd.prepare(paths, repo_root=_REPO,
                                  hardware_path=Path(tmp) / "hardware.toml",
                                  preflight_fn=fx.fake_preflight,
                                  environment_manifest=dict(fx.ENV_MANIFEST),
                                  machine_id=fx.MACHINE_ID)
        assert context["applicability"]["operational_readiness"] != "APPLICABLE"
        assert context["current_authority"] != "OPERATIONAL_READY"


# ---------------------------------------------------------------- offline verifier

def _type0_run(tmp, paths):
    from vdeter.b210_system.scenarios import type0_mac_profile

    run_root = Path(tmp) / "evidence-run"
    corpus = corpus_in(paths, run_root / type0_mac_profile.RUNTIME_CORPUS_DIRNAME)
    public = expected_of(paths)
    (run_root / "run.json").write_text(json.dumps({
        "identity_fingerprint": public["fingerprint"],
        "identity_certificate_sha256": public["certificate_sha256"]}), encoding="utf-8")
    return run_root, corpus


def _signer_codes(result):
    return sorted(f.code for f in result["findings"]
                  if "SIGN" in f.code or "IDENTITY" in f.code)


def test_offline_verifier_needs_no_live_root():
    from tools import type0_mac_verify

    with tempfile.TemporaryDirectory() as tmp:
        paths = make_root(tmp)
        run_root, _corpus = _type0_run(tmp, paths)
        shutil.rmtree(paths.root)                  # live deployment root가 없다
        result = type0_mac_verify.verify_run_corpus(run_root)
        assert _signer_codes(result) == []
        assert result["facts"]["signer"]["certificate_fingerprint"] == \
            result["facts"]["provisioned_fingerprint"]


def test_offline_verifier_rejects_tampered_certificate_signature_and_binding():
    from tools import type0_mac_verify
    from vdeter.b210_system.scenarios import type0_mac_profile

    with tempfile.TemporaryDirectory() as tmp:
        paths, other = make_root(tmp, "a"), make_root(tmp, "b")
        run_root, _corpus = _type0_run(tmp, paths)
        corpus_dir = run_root / type0_mac_profile.RUNTIME_CORPUS_DIRNAME
        certificate = corpus_dir / identity_binding.SIGNER_CERTIFICATE_BASENAME
        original = certificate.read_bytes()
        other_pem = identity.identity_paths(other)["certificate"].read_bytes()

        # (a) 인증서만 바꾸면 manifest 선언과 어긋난다.
        certificate.write_bytes(other_pem)
        assert "RUNTIME_CORPUS_SIGNER_CERTIFICATE_MISMATCH" in _signer_codes(
            type0_mac_verify.verify_run_corpus(run_root))

        # (b) 선언·인증서·run 결속을 모두 다른 identity로 맞춰도 서명이 검증되지 않는다.
        manifest_path = corpus_dir / "manifest.json"
        manifest = json.loads(manifest_path.read_text("utf-8"))
        public_other = expected_of(other)
        manifest["provisioned_fingerprint"] = public_other["fingerprint"]
        manifest["signer_certificate_sha256"] = public_other["certificate_sha256"]
        manifest_path.write_text(json.dumps(manifest, indent=1, sort_keys=True), encoding="utf-8")
        (run_root / "run.json").write_text(json.dumps({
            "identity_fingerprint": public_other["fingerprint"],
            "identity_certificate_sha256": public_other["certificate_sha256"]}),
            encoding="utf-8")
        assert "RUNTIME_CORPUS_SIGNATURE_INVALID" in _signer_codes(
            type0_mac_verify.verify_run_corpus(run_root))

        # (c) run 결속의 certificate SHA 변조.
        certificate.write_bytes(original)
        public = expected_of(paths)
        manifest["provisioned_fingerprint"] = public["fingerprint"]
        manifest["signer_certificate_sha256"] = public["certificate_sha256"]
        manifest_path.write_text(json.dumps(manifest, indent=1, sort_keys=True), encoding="utf-8")
        (run_root / "run.json").write_text(json.dumps({
            "identity_fingerprint": public["fingerprint"],
            "identity_certificate_sha256": "0" * 64}), encoding="utf-8")
        assert "RUNTIME_CORPUS_RUN_IDENTITY_MISMATCH" in _signer_codes(
            type0_mac_verify.verify_run_corpus(run_root))

        # (d) resolved config의 identity 결속이 다른 root를 가리킨다.
        (run_root / "run.json").write_text(json.dumps({
            "identity_fingerprint": public["fingerprint"],
            "identity_certificate_sha256": public["certificate_sha256"]}), encoding="utf-8")
        configs = run_root / "resolved-configs"
        configs.mkdir()
        identity_binding.write_binding(configs, public_other)
        assert "RUNTIME_CORPUS_CONFIG_IDENTITY_MISMATCH" in _signer_codes(
            type0_mac_verify.verify_run_corpus(run_root))


def test_runtime_verify_refuses_missing_or_swapped_signer_certificate():
    with tempfile.TemporaryDirectory() as tmp:
        a, b = make_root(tmp, "a"), make_root(tmp, "b")
        corpus = corpus_in(a, Path(tmp) / "run" / "generated-corpus")
        now = corpus["valid_from_utc_seconds"] + 1
        certificate = Path(corpus["corpus_dir"]) / identity_binding.SIGNER_CERTIFICATE_BASENAME
        certificate.write_bytes(identity.identity_paths(b)["certificate"].read_bytes())
        with pytest.raises(runtime_corpus.RuntimeCorpusError) as caught:
            verify(corpus["corpus_dir"], a, now)
        assert caught.value.reason_code == "RUNTIME_CORPUS_SIGNER_CERTIFICATE_MISMATCH"
        certificate.unlink()
        with pytest.raises(runtime_corpus.RuntimeCorpusError) as caught:
            verify(corpus["corpus_dir"], a, now)
        assert caught.value.reason_code == "RUNTIME_CORPUS_SIGNER_CERTIFICATE_MISSING"


# ---------------------------------------------------------------- 잔존 0

PRODUCTION_ROOTS = ("apps", "VDETER/apps", "VDETER/src")
FORBIDDEN = ("APPROVED_FINGERPRINT", "APPROVED_CERTIFICATE_SHA256", "cba4a77be8a1",
             "04c7be9b562b1573bc7fd2f6aa58cafe7cd6889f625d43a28383eaef5e87d7bf",
             "VDETER_STANDALONE_IDENTITY_ROOT")


def test_production_has_no_fixed_identity_or_identity_environment_variable():
    offenders = []
    for root in PRODUCTION_ROOTS:
        for path in sorted((Path(_REPO) / root).rglob("*.py")):
            text = path.read_text(encoding="utf-8")
            for needle in FORBIDDEN:
                if needle in text:
                    offenders.append("%s: %s" % (path.relative_to(_REPO).as_posix(), needle))
    assert offenders == []


def _environment_key(node):
    """`os.environ.get(k)`·`os.getenv(k)`·`os.environ[k]`·`environ.get(k)`의 상수 key."""
    if isinstance(node, ast.Call) and node.args and isinstance(node.args[0], ast.Constant):
        func = node.func
        if isinstance(func, ast.Attribute) and func.attr in ("get", "getenv", "pop", "setdefault"):
            target = func.value
            if (func.attr == "getenv"
                    or (isinstance(target, ast.Attribute) and target.attr == "environ")
                    or (isinstance(target, ast.Name) and target.id in ("environ", "env"))):
                return node.args[0].value
    if isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Constant):
        target = node.value
        if (isinstance(target, ast.Attribute) and target.attr == "environ") or \
                (isinstance(target, ast.Name) and target.id in ("environ", "env")):
            return node.slice.value
    return None


def test_production_reads_no_identity_path_from_the_environment():
    """환경변수에서 identity 경로를 꺼내거나 넣는 코드가 없다 (AST)."""
    offenders = []
    for root in PRODUCTION_ROOTS:
        for path in sorted((Path(_REPO) / root).rglob("*.py")):
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                key = _environment_key(node)
                if isinstance(key, str) and "IDENTITY" in key.upper():
                    offenders.append("%s:%d %s" % (path.relative_to(_REPO).as_posix(),
                                                   node.lineno, key))
    assert offenders == []
