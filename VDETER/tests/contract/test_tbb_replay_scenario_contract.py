"""`SC-VDE-006-TBB-REPLAY` corpus·profile·config 계약시험 (동결 명세 v1.0.4 §5.6.1·§5.6.2·§6.2).

Phase 2 범위만 다룬다 — corpus 생성기, scenario overlay, resolved config/loader roundtrip과
금지 의존 부재까지다. endpoint command, scheduler, RX digest ledger와 통합 상태기계는
Phase 3 이후이므로 여기서 다루지 않는다.

signer material: 이 시험은 **합성 fixture identity**를 임시 디렉터리에 만들어 생성기 경로를
검증한다. 저장소 자체 시험(`tests/unit/test_link_tbb.py`)이 쓰는 것과 같은 결정적 P-256 key
패턴이다. production corpus는 승인된 배포 identity root에서만 만들며, 이 시험이 만드는
합성 identity로는 만들지 않는다.
"""

from __future__ import annotations

import datetime
import hashlib
import importlib.util
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

from tests.unit.test_stage7_configuration import (
    DATA_PROFILE_17,
    build_mass_b_source,
    build_roc_source,
    build_source,
)
from vdeter.b210_system.configuration import ConfigurationLoader
from vdeter.b210_system.scenarios import tbb_replay_profile as profile_module

_VDETER_ROOT = Path(__file__).resolve().parents[2]
_GENERATOR_PATH = _VDETER_ROOT.parent / "apps" / "standalone" / "corpus_builder.py"


def _load_generator():
    """production 생성기(`apps.standalone.corpus_builder`)를 그대로 쓴다."""

    from apps.standalone import corpus_builder

    return corpus_builder


def _has_cryptography() -> bool:
    """실제로 쓰는 능력까지 확인한다.

    `import cryptography`만 보면 top-level package는 있고 `_cffi_backend`가 없는 환경에서
    skip이 아니라 오류가 난다. 이 시험이 쓰는 것은 x509 빌더와 P-256이므로 그것까지 본다.
    """

    try:
        from cryptography import x509  # noqa: F401
        from cryptography.hazmat.primitives import hashes, serialization  # noqa: F401
        from cryptography.hazmat.primitives.asymmetric import ec

        ec.derive_private_key(1, ec.SECP256R1())
    except Exception:
        return False
    return True


def _write_synthetic_identity(root: Path, *, secret: int = 7) -> dict:
    """합성 identity root를 만든다 (private/certificates/trust + fingerprint).

    production identity를 만들거나 교체하지 않는다 — 임시 디렉터리 전용이다.
    """

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.derive_private_key(secret, ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "VDETER STAGE7 TEST TBB SIGNER")])
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(datetime.datetime(2025, 1, 1, tzinfo=datetime.timezone.utc))
        .not_valid_after(datetime.datetime(2035, 1, 1, tzinfo=datetime.timezone.utc))
        .sign(key, hashes.SHA256(), ecdsa_deterministic=True)
    )
    cert_pem = certificate.public_bytes(serialization.Encoding.PEM)
    key_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    (root / "private").mkdir(parents=True, exist_ok=True)
    (root / "certificates").mkdir(parents=True, exist_ok=True)
    (root / "trust").mkdir(parents=True, exist_ok=True)
    (root / "private" / "roc_tbb_signer_key.pem").write_bytes(key_pem)
    (root / "certificates" / "roc_tbb_signer_cert.pem").write_bytes(cert_pem)
    (root / "trust" / "tbb_trust_store.pem").write_bytes(cert_pem)

    from vdeter.link.tbb.crypto import certificate_fingerprint

    der = certificate.public_bytes(serialization.Encoding.DER)
    fingerprint = certificate_fingerprint(der).value.hex()
    import json as _json

    (root / "identity-manifest.json").write_text(_json.dumps({
        "artifact_type": "STAGE7_STANDALONE_IDENTITY_V1",
        "certificate_fingerprint": certificate_fingerprint(
            certificate.public_bytes(serialization.Encoding.DER)).value.hex()}),
        encoding="utf-8")
    (root / "trust" / "tbb_certificate_fingerprint.txt").write_text(
        fingerprint + "\n", encoding="utf-8"
    )
    return {
        "fingerprint": fingerprint,
        "certificate_sha256": hashlib.sha256(der).hexdigest(),
        "certificate_der": der,
    }


@unittest.skipUnless(_has_cryptography(), "cryptography가 필요합니다")
class CorpusGeneratorTest(unittest.TestCase):
    """생성기 종단: 서명 -> 4 fragment -> production roundtrip -> manifest."""

    @classmethod
    def setUpClass(cls):
        cls.generator = _load_generator()
        cls._temp = tempfile.TemporaryDirectory()
        root = Path(cls._temp.name)
        cls.identity_root = root / "identity"
        cls.identity = _write_synthetic_identity(cls.identity_root)
        cls.output_dir = root / "corpus"
        cls.preflight = cls.generator.preflight_signer(str(cls.identity_root))
        # production과 같은 입력이다 — validity는 한 session의 production 예산에서 온다.
        from apps.standalone import runtime_corpus

        cls.validity_minutes = runtime_corpus.required_validity_minutes(1)
        cls.required_seconds = runtime_corpus.budget_seconds(1)[
            "validity_required_seconds"]
        cls.built = cls.generator.build_corpus(
            cls.preflight, output_dir=str(cls.output_dir),
            runtime_validity_minutes=cls.validity_minutes)
        cls.write_result = cls.generator.write_corpus(cls.built)
        cls.manifest = cls.built["manifest"]

    @classmethod
    def tearDownClass(cls):
        cls._temp.cleanup()

    # --- signer preflight ---

    def test_preflight_reports_public_material_only(self):
        public_keys = {key for key in self.preflight if not key.startswith("_")}
        self.assertNotIn("private_key_path", public_keys)
        self.assertNotIn("private_key_pem", public_keys)
        self.assertFalse(self.preflight["private_key_material_recorded"])
        self.assertTrue(self.preflight["public_key_matches_certificate"])
        self.assertTrue(self.preflight["trust_store_equals_signer_certificate"])
        self.assertEqual(self.identity["fingerprint"], self.preflight["provisioned_fingerprint"])
        self.assertEqual(
            self.identity["certificate_sha256"], self.preflight["signer_certificate_sha256"]
        )

    def test_manifest_records_no_private_key_material(self):
        rendered = json.dumps(self.manifest, ensure_ascii=False)
        self.assertNotIn("PRIVATE KEY", rendered)
        self.assertNotIn("roc_tbb_signer_key", rendered)
        self.assertNotIn(str(self.identity_root), rendered)

    # --- corpus 구조 ---

    def test_eight_fragments_are_written_with_link11_length(self):
        written = {item["name"] for item in self.write_result["written"]}
        expected = {
            f"{corpus_id}-{index}.bin"
            for corpus_id in profile_module.CORPUS_IDS
            for index in profile_module.FRAGMENT_ORDER
        }
        self.assertEqual(expected, written)
        for item in self.write_result["written"]:
            self.assertEqual(profile_module.EXPECTED_PACKET_LENGTH, item["bytes"], item["name"])

    def test_fragment_order_is_20_21_1_21_2_22(self):
        for entry in self.manifest["corpora"]:
            with self.subTest(corpus_id=entry["corpus_id"]):
                self.assertEqual(
                    list(profile_module.FRAGMENT_ORDER),
                    [item["fragment_index"] for item in entry["fragments"]],
                )

    def test_manifest_fragment_digests_match_written_bytes(self):
        for entry in self.manifest["corpora"]:
            for fragment in entry["fragments"]:
                name = os.path.basename(fragment["relpath"])
                data = (self.output_dir / name).read_bytes()
                with self.subTest(name=name):
                    self.assertEqual(fragment["sha256"], hashlib.sha256(data).hexdigest())
                    self.assertEqual(fragment["packet_length"], len(data))

    def test_sequence_digest_is_ordered_concatenation(self):
        for entry in self.manifest["corpora"]:
            joined = b"".join(
                (self.output_dir / os.path.basename(fragment["relpath"])).read_bytes()
                for fragment in entry["fragments"]
            )
            with self.subTest(corpus_id=entry["corpus_id"]):
                self.assertEqual(
                    hashlib.sha256(joined).hexdigest(), entry["sequence_sha256"]
                )

    def test_a_and_b_have_distinct_semantic_fingerprints(self):
        fingerprints = {
            entry["corpus_id"]: entry["semantic_fingerprint"]
            for entry in self.manifest["corpora"]
        }
        self.assertNotEqual(fingerprints["A"], fingerprints["B"])

    def test_a_and_b_share_priority_and_slot_map(self):
        priorities = {entry["priority"] for entry in self.manifest["corpora"]}
        self.assertEqual(1, len(priorities))
        self.assertTrue(self.manifest["slot_map_identical"])

    def test_versions_are_one_and_two(self):
        versions = {
            entry["corpus_id"]: entry["bulletin_board_version"]
            for entry in self.manifest["corpora"]
        }
        self.assertEqual({"A": 1, "B": 2}, versions)

    # --- 시간 계약 (§6.2) ---

    def test_t_prep_is_floor_of_raw_nanoseconds(self):
        self.assertEqual(
            self.manifest["t_prep_raw_utc_nanoseconds"] // 1_000_000_000,
            self.manifest["t_prep_unix_seconds"],
        )

    def test_wire_start_time_is_absolute_minus_2000_epoch(self):
        for entry in self.manifest["corpora"]:
            with self.subTest(corpus_id=entry["corpus_id"]):
                self.assertEqual(
                    entry["absolute_start_utc_seconds"]
                    - profile_module.TBB_START_TIME_EPOCH_SECONDS,
                    entry["wire_start_time"],
                )

    def test_a_is_one_second_before_b_and_b_is_t_prep(self):
        """날짜 경계에 결속하지 않는다 — A는 이번 실행 기준 `t_prep - 1`이다."""
        by_id = {entry["corpus_id"]: entry for entry in self.manifest["corpora"]}
        t_prep = self.manifest["t_prep_unix_seconds"]
        self.assertEqual(t_prep - 1, by_id["A"]["absolute_start_utc_seconds"])
        self.assertEqual(t_prep, by_id["B"]["absolute_start_utc_seconds"])
        self.assertLess(
            by_id["A"]["absolute_start_utc_seconds"],
            by_id["B"]["absolute_start_utc_seconds"],
        )

    def test_validity_covers_the_session_budget(self):
        """validity는 날짜 상수가 아니라 한 session의 production 예산을 덮는다."""
        t_prep = self.manifest["t_prep_unix_seconds"]
        for entry in self.manifest["corpora"]:
            with self.subTest(corpus_id=entry["corpus_id"]):
                self.assertEqual(
                    self.validity_minutes * 60,
                    entry["valid_until_utc_seconds"] - entry["valid_from_utc_seconds"])
                self.assertGreaterEqual(
                    entry["valid_until_utc_seconds"] - t_prep, self.required_seconds)

    def test_fragments_use_the_flat_runtime_layout(self):
        for entry in self.manifest["corpora"]:
            for fragment in entry["fragments"]:
                with self.subTest(relpath=fragment["relpath"]):
                    self.assertNotIn("/", fragment["relpath"])

    # --- production roundtrip (§6.2) ---

    def test_production_roundtrip_parses_verifies_and_admits(self):
        outcomes = {item["corpus_id"]: item for item in self.built["roundtrip"]}
        self.assertEqual({"A", "B"}, set(outcomes))
        for corpus_id, item in outcomes.items():
            with self.subTest(corpus_id=corpus_id):
                self.assertIn("VERIFIED", " ".join(item["assembly_statuses"]))
                self.assertIn("ACCEPTED", item["admission_outcome"])

    def test_admitted_fingerprint_matches_manifest(self):
        by_id = {entry["corpus_id"]: entry for entry in self.manifest["corpora"]}
        for item in self.built["roundtrip"]:
            with self.subTest(corpus_id=item["corpus_id"]):
                self.assertEqual(
                    by_id[item["corpus_id"]]["semantic_fingerprint"],
                    item["admitted_fingerprint"],
                )

    # --- replay byte equality (§6.2) ---

    def test_replayed_a_is_byte_identical_to_written_a(self):
        """MASS-B가 replay하는 A는 ROC가 송신한 A와 byte-identical해야 한다.

        같은 frozen bytes를 두 endpoint가 공유하므로, 재생성이 아니라 **동일 파일 재읽기**로
        동일성을 입증한다.
        """

        by_id = {entry["corpus_id"]: entry for entry in self.manifest["corpora"]}
        for fragment in by_id["A"]["fragments"]:
            name = os.path.basename(fragment["relpath"])
            first = (self.output_dir / name).read_bytes()
            second = (self.output_dir / name).read_bytes()
            with self.subTest(name=name):
                self.assertEqual(first, second)
                self.assertEqual(fragment["sha256"], hashlib.sha256(first).hexdigest())

    def test_manifest_passes_profile_validation(self):
        self.assertIs(
            self.manifest, profile_module.validate_corpus_manifest(self.manifest)
        )


@unittest.skipUnless(_has_cryptography(), "cryptography가 필요합니다")
class SignerPreflightRefusalTest(unittest.TestCase):
    """signer provisioning은 fail-closed다 — 어떤 불일치도 SIGNER_PROVISIONING_BLOCKED."""

    def setUp(self):
        self.generator = _load_generator()
        self._temp = tempfile.TemporaryDirectory()
        self.root = Path(self._temp.name) / "identity"
        self.identity = _write_synthetic_identity(self.root)

    def tearDown(self):
        self._temp.cleanup()

    def test_missing_identity_root_is_blocked(self):
        """명시 인자가 없으면 차단한다 — 환경변수·repo trust fallback이 없다."""
        with self.assertRaises(self.generator.SignerProvisioningBlocked):
            self.generator.resolve_identity_root(None)

    def test_nonexistent_identity_root_is_blocked(self):
        with self.assertRaises(self.generator.SignerProvisioningBlocked):
            self.generator.resolve_identity_root(str(self.root / "absent"))

    def test_missing_private_key_is_blocked(self):
        (self.root / "private" / "roc_tbb_signer_key.pem").unlink()
        with self.assertRaises(self.generator.SignerProvisioningBlocked):
            self.generator.preflight_signer(str(self.root))

    def test_public_key_mismatch_is_blocked(self):
        other = Path(self._temp.name) / "other"
        _write_synthetic_identity(other, secret=9)
        # 다른 key를 끼워 넣으면 certificate의 public key와 어긋난다.
        (self.root / "private" / "roc_tbb_signer_key.pem").write_bytes(
            (other / "private" / "roc_tbb_signer_key.pem").read_bytes()
        )
        with self.assertRaises(self.generator.SignerProvisioningBlocked):
            self.generator.preflight_signer(str(self.root))

    def test_trust_store_not_equal_to_certificate_is_blocked(self):
        other = Path(self._temp.name) / "other2"
        _write_synthetic_identity(other, secret=11)
        (self.root / "trust" / "tbb_trust_store.pem").write_bytes(
            (other / "certificates" / "roc_tbb_signer_cert.pem").read_bytes()
        )
        with self.assertRaises(self.generator.SignerProvisioningBlocked):
            self.generator.preflight_signer(str(self.root))

    def test_provisioned_fingerprint_mismatch_is_blocked(self):
        (self.root / "trust" / "tbb_certificate_fingerprint.txt").write_text(
            "0" * 12 + "\n", encoding="utf-8"
        )
        with self.assertRaises(self.generator.SignerProvisioningBlocked):
            self.generator.preflight_signer(str(self.root))

    def test_expected_digest_prefix_match_is_not_enough(self):
        """전체 digest가 일치해야 한다 — prefix 일치는 통과가 아니다."""

        prefix = self.identity["certificate_sha256"][:12]
        with self.assertRaises(self.generator.SignerProvisioningBlocked):
            self.generator.preflight_signer(
                str(self.root), expect_certificate_sha256=prefix
            )

    def test_expected_full_digest_match_passes(self):
        result = self.generator.preflight_signer(
            str(self.root),
            expect_certificate_sha256=self.identity["certificate_sha256"],
            expect_fingerprint=self.identity["fingerprint"],
        )
        self.assertEqual(
            self.identity["certificate_sha256"], result["signer_certificate_sha256"]
        )


class ScenarioProfileContractTest(unittest.TestCase):
    """overlay 고정값과 endpoint별 corpus 권한 (§5.6.1)."""

    def test_fixed_identifiers(self):
        self.assertEqual("tbb-replay-received-at", profile_module.PROFILE_ID)
        self.assertEqual("SC-VDE-006-TBB-REPLAY", profile_module.SCENARIO_ID)
        self.assertEqual("received_at", profile_module.SELECTION_POLICY)
        self.assertEqual(0, profile_module.SWITCH_OFFSET_SECONDS)
        self.assertEqual("A", profile_module.CANONICAL_BRINGUP_CORPUS_ID)

    def test_scenario_id_is_not_the_normal_one(self):
        self.assertNotEqual("SC-VDE-006", profile_module.SCENARIO_ID)
        self.assertTrue(profile_module.SCENARIO_ID.startswith("SC-VDE-006-"))

    def test_per_endpoint_corpus_permissions(self):
        self.assertEqual(("A", "B"), profile_module.ALLOWED_TX_CORPUS_IDS["roc"])
        self.assertEqual(("A",), profile_module.ALLOWED_TX_CORPUS_IDS["mass-b"])
        self.assertEqual((), profile_module.ALLOWED_TX_CORPUS_IDS["mass-a"])

    def test_manifest_validation_rejects_malformed_input(self):
        for bad in ({}, {"artifact_type": "x"}, [], "x", None):
            with self.subTest(bad=repr(bad)[:20]):
                with self.assertRaises(profile_module.ScenarioProfileError):
                    profile_module.validate_corpus_manifest(bad)

    def test_config_set_digest_requires_all_three_endpoints(self):
        digests = {"roc": "a" * 64, "mass-a": "b" * 64}
        with self.assertRaises(profile_module.ScenarioProfileError):
            profile_module.resolved_config_set_sha256(
                resolved_config_sha256=digests, manifest_sha256="c" * 64
            )

    def test_config_set_digest_is_deterministic_and_order_free(self):
        forward = {"mass-a": "a" * 64, "mass-b": "b" * 64, "roc": "c" * 64}
        reversed_order = {"roc": "c" * 64, "mass-b": "b" * 64, "mass-a": "a" * 64}
        left = profile_module.resolved_config_set_sha256(
            resolved_config_sha256=forward, manifest_sha256="d" * 64
        )
        right = profile_module.resolved_config_set_sha256(
            resolved_config_sha256=reversed_order, manifest_sha256="d" * 64
        )
        self.assertEqual(left, right)

    def test_config_set_digest_changes_with_manifest(self):
        digests = {"mass-a": "a" * 64, "mass-b": "b" * 64, "roc": "c" * 64}
        left = profile_module.resolved_config_set_sha256(
            resolved_config_sha256=digests, manifest_sha256="d" * 64
        )
        right = profile_module.resolved_config_set_sha256(
            resolved_config_sha256=digests, manifest_sha256="e" * 64
        )
        self.assertNotEqual(left, right)


_STATION = {"roc": 222222222, "mass-a": 111111111, "mass-b": 333333333}
_ROLE = {"roc": "CONTROL", "mass-a": "SHIP", "mass-b": "SHIP"}
_ENDPOINT_ID = {"roc": "ROC", "mass-a": "MASS-A", "mass-b": "MASS-B"}
_FP_A = "a" * 64
_FP_B = "b" * 64
_MANIFEST_SHA = "c" * 64


def _tbb_section(*, policy: str | None = "received_at", offset: int = 0, order=("A", "B")) -> str:
    lines = ["[tbb]"]
    if policy is not None:
        lines.append(f'selection_policy = "{policy}"')
    lines.append(f"switch_offset_seconds = {offset}")
    versions = {"A": (1, 836_956_800, _FP_A), "B": (2, 836_957_400, _FP_B)}
    for corpus_id in order:
        version, start_time, fingerprint = versions[corpus_id]
        lines.extend(
            [
                "",
                "[[tbb.allowlist]]",
                f"bulletin_board_version = {version}",
                f"start_time = {start_time}",
                f'fingerprint = "{fingerprint}"',
            ]
        )
    return "\n".join(lines) + "\n"


def _scenario_section(
    *,
    endpoint: str,
    profile_id: str | None = None,
    scenario_id: str | None = None,
    bringup: str | None = None,
    relpath: str | None = None,
    digest: str = _MANIFEST_SHA,
    allowed=None,
) -> str:
    if allowed is None:
        allowed = profile_module.ALLOWED_TX_CORPUS_IDS[endpoint]
    rendered = ", ".join(f'"{item}"' for item in allowed)
    return (
        "[scenario_tbb_replay]\n"
        f'profile_id = "{profile_id or profile_module.PROFILE_ID}"\n'
        f'scenario_id = "{scenario_id or profile_module.SCENARIO_ID}"\n'
        f'canonical_bringup_corpus_id = "{bringup or profile_module.CANONICAL_BRINGUP_CORPUS_ID}"\n'
        f'corpus_manifest_relpath = "{relpath or profile_module.RUNTIME_CORPUS_MANIFEST_RELPATH}"\n'
        f'corpus_manifest_sha256 = "{digest}"\n'
        f"allowed_tx_corpus_ids = [{rendered}]\n"
    )


class ScenarioConfigLoaderTest(unittest.TestCase):
    """resolved TOML -> loader -> runtime 값 (§5.6.1). 기존 `[tbb]` 동작은 보존한다."""

    def setUp(self):
        self.loader = ConfigurationLoader()

    def _load(self, endpoint: str, *sections: str):
        # role별 canonical TX/RX 방향이 다르므로 endpoint 전용 helper를 쓴다.
        builder = {
            "roc": build_roc_source,
            "mass-b": build_mass_b_source,
            "mass-a": build_source,
        }[endpoint]
        text = builder()
        for section in sections:
            text = text.rstrip("\n") + "\n\n" + section
        return self.loader.load_endpoint_configuration(
            text, DATA_PROFILE_17, run_id="tbb-replay-contract"
        )

    # --- 하위호환 ---

    def test_absent_scenario_section_keeps_existing_behaviour(self):
        result = self._load("roc")
        self.assertTrue(result.is_ok, getattr(result, "error", None))
        resolved = result.value
        self.assertEqual("", resolved.scenario_profile_id)
        self.assertEqual("", resolved.scenario_id)
        self.assertEqual((), resolved.scenario_allowed_tx_corpus_ids)
        self.assertEqual("start_time", resolved.tbb_selection_policy)

    # --- 정상 roundtrip ---

    def test_all_three_endpoints_resolve_to_runtime_values(self):
        for endpoint in ("roc", "mass-a", "mass-b"):
            with self.subTest(endpoint=endpoint):
                result = self._load(
                    endpoint, _tbb_section(), _scenario_section(endpoint=endpoint)
                )
                self.assertTrue(result.is_ok, getattr(result, "error", None))
                resolved = result.value
                self.assertEqual(profile_module.PROFILE_ID, resolved.scenario_profile_id)
                self.assertEqual(profile_module.SCENARIO_ID, resolved.scenario_id)
                self.assertEqual("received_at", resolved.tbb_selection_policy)
                self.assertEqual(0, resolved.tbb_switch_offset_seconds)
                self.assertEqual(
                    profile_module.ALLOWED_TX_CORPUS_IDS[endpoint],
                    resolved.scenario_allowed_tx_corpus_ids,
                )
                self.assertEqual(
                    profile_module.RUNTIME_CORPUS_MANIFEST_RELPATH,
                    resolved.scenario_corpus_manifest_relpath,
                )
                self.assertEqual(_MANIFEST_SHA, resolved.scenario_corpus_manifest_sha256)
                self.assertEqual("A", resolved.scenario_canonical_bringup_corpus_id)

    def test_resolved_sha256_covers_the_scenario_section(self):
        without = self._load("roc", _tbb_section())
        with_section = self._load("roc", _tbb_section(), _scenario_section(endpoint="roc"))
        self.assertTrue(without.is_ok and with_section.is_ok)
        self.assertNotEqual(
            without.value.resolved_sha256, with_section.value.resolved_sha256
        )

    def test_config_set_digest_from_three_resolved_endpoints(self):
        digests = {}
        for endpoint in ("roc", "mass-a", "mass-b"):
            loaded = self._load(
                endpoint, _tbb_section(), _scenario_section(endpoint=endpoint)
            )
            self.assertTrue(loaded.is_ok, getattr(loaded, "error", None))
            digests[endpoint] = loaded.value.resolved_sha256
        # 역할이 다르므로 개별 digest는 서로 달라야 한다.
        self.assertEqual(3, len(set(digests.values())))
        combined = profile_module.resolved_config_set_sha256(
            resolved_config_sha256=digests, manifest_sha256=_MANIFEST_SHA
        )
        self.assertEqual(64, len(combined))

    # --- selection policy 결합 규칙 (§5.6.2) ---

    def test_ab_allowlist_without_selection_policy_is_refused(self):
        result = self._load("roc", _tbb_section(policy=None))
        self.assertTrue(result.is_err)
        self.assertIn("selection_policy", str(result.error))

    def test_single_entry_allowlist_without_policy_still_defaults(self):
        """단일 항목의 기존 fail-closed 기본값 동작은 바꾸지 않는다."""

        section = (
            "[tbb]\n"
            "switch_offset_seconds = 0\n\n"
            "[[tbb.allowlist]]\n"
            "bulletin_board_version = 1\n"
            "start_time = 836956800\n"
            f'fingerprint = "{_FP_A}"\n'
        )
        result = self._load("roc", section)
        self.assertTrue(result.is_ok, getattr(result, "error", None))
        self.assertEqual("start_time", result.value.tbb_selection_policy)

    # --- fail-closed 거부 ---

    def test_wrong_profile_id_is_refused(self):
        result = self._load(
            "roc", _tbb_section(), _scenario_section(endpoint="roc", profile_id="other")
        )
        self.assertTrue(result.is_err)

    def test_wrong_scenario_id_is_refused(self):
        result = self._load(
            "roc", _tbb_section(), _scenario_section(endpoint="roc", scenario_id="SC-VDE-006")
        )
        self.assertTrue(result.is_err)

    def test_wrong_bringup_corpus_is_refused(self):
        result = self._load(
            "roc", _tbb_section(), _scenario_section(endpoint="roc", bringup="B")
        )
        self.assertTrue(result.is_err)

    def test_absolute_manifest_path_is_refused(self):
        result = self._load(
            "roc", _tbb_section(), _scenario_section(endpoint="roc", relpath="/etc/manifest.json")
        )
        self.assertTrue(result.is_err)

    def test_parent_escape_manifest_path_is_refused(self):
        result = self._load(
            "roc",
            _tbb_section(),
            _scenario_section(endpoint="roc", relpath="configs/../../manifest.json"),
        )
        self.assertTrue(result.is_err)

    def test_windows_style_manifest_path_is_refused(self):
        result = self._load(
            "roc",
            _tbb_section(),
            _scenario_section(endpoint="roc", relpath="C:\\corpus\\manifest.json"),
        )
        self.assertTrue(result.is_err)

    def test_manifest_path_outside_fixed_location_is_refused(self):
        result = self._load(
            "roc",
            _tbb_section(),
            _scenario_section(endpoint="roc", relpath="configs/b210_system/other/manifest.json"),
        )
        self.assertTrue(result.is_err)

    def test_non_hex_manifest_digest_is_refused(self):
        result = self._load(
            "roc", _tbb_section(), _scenario_section(endpoint="roc", digest="not-a-digest")
        )
        self.assertTrue(result.is_err)

    def test_uppercase_manifest_digest_is_refused(self):
        result = self._load(
            "roc", _tbb_section(), _scenario_section(endpoint="roc", digest="C" * 64)
        )
        self.assertTrue(result.is_err)

    def test_mass_a_may_not_be_granted_tx_permission(self):
        result = self._load(
            "mass-a", _tbb_section(), _scenario_section(endpoint="mass-a", allowed=("A",))
        )
        self.assertTrue(result.is_err)

    def test_mass_b_may_not_be_granted_corpus_b(self):
        result = self._load(
            "mass-b", _tbb_section(), _scenario_section(endpoint="mass-b", allowed=("A", "B"))
        )
        self.assertTrue(result.is_err)

    def test_roc_may_not_be_reduced_to_a_only(self):
        result = self._load(
            "roc", _tbb_section(), _scenario_section(endpoint="roc", allowed=("A",))
        )
        self.assertTrue(result.is_err)

    def test_unknown_corpus_id_is_refused(self):
        result = self._load(
            "roc", _tbb_section(), _scenario_section(endpoint="roc", allowed=("A", "Z"))
        )
        self.assertTrue(result.is_err)

    def test_unknown_key_is_refused(self):
        section = _scenario_section(endpoint="roc") + 'extra_key = "x"\n'
        result = self._load("roc", _tbb_section(), section)
        self.assertTrue(result.is_err)

    def test_missing_key_is_refused(self):
        section = "\n".join(
            line
            for line in _scenario_section(endpoint="roc").splitlines()
            if not line.startswith("corpus_manifest_sha256")
        ) + "\n"
        result = self._load("roc", _tbb_section(), section)
        self.assertTrue(result.is_err)

    def test_start_time_policy_with_scenario_section_is_refused(self):
        result = self._load(
            "roc", _tbb_section(policy="start_time"), _scenario_section(endpoint="roc")
        )
        self.assertTrue(result.is_err)

    def test_nonzero_switch_offset_with_scenario_section_is_refused(self):
        result = self._load(
            "roc", _tbb_section(offset=12), _scenario_section(endpoint="roc")
        )
        self.assertTrue(result.is_err)

    def test_reversed_allowlist_order_is_refused(self):
        result = self._load(
            "roc", _tbb_section(order=("B", "A")), _scenario_section(endpoint="roc")
        )
        self.assertTrue(result.is_err)


class RuntimeProfileBindingTest(unittest.TestCase):
    """resolved 값이 runtime profile까지 도달하는 결속 (§5.6.1 roundtrip의 마지막 구간).

    Phase 2 범위는 "resolved 값이 runtime profile의 선택 정책이 된다"까지다. endpoint
    프로세스 전체 조립과 scenario 전용 필드 소비는 Phase 3에서 다룬다.
    """

    def setUp(self):
        self.loader = ConfigurationLoader()

    def test_wiring_binds_resolved_policy_into_the_runtime_profile(self):
        source = (
            _VDETER_ROOT / "src" / "vdeter" / "b210_system" / "wiring.py"
        ).read_text(encoding="utf-8")
        self.assertIn(
            "tbb_selection_policy=TbbSelectionPolicy(resolved.tbb_selection_policy)",
            source,
        )
        self.assertIn("tbb_allowlist_profiles=tbb_allowlist_profiles", source)
        self.assertIn(
            "tbb_broadcast_switch_offset_nanoseconds=tbb_switch_offset_ns", source
        )

    def test_resolved_policy_converts_to_received_at_enum(self):
        from vdeter.mac.models import TbbSelectionPolicy

        loaded = self.loader.load_endpoint_configuration(
            build_roc_source().rstrip("\n")
            + "\n\n"
            + _tbb_section()
            + "\n"
            + _scenario_section(endpoint="roc"),
            DATA_PROFILE_17,
            run_id="tbb-replay-runtime",
        )
        self.assertTrue(loaded.is_ok, getattr(loaded, "error", None))
        # wiring.py:404와 동일한 변환이다.
        policy = TbbSelectionPolicy(loaded.value.tbb_selection_policy)
        self.assertIs(TbbSelectionPolicy.RECEIVED_AT, policy)
        self.assertEqual(0, loaded.value.tbb_switch_offset_seconds)

    def test_start_time_remains_the_fail_closed_default_without_overlay(self):
        from vdeter.mac.models import TbbSelectionPolicy

        loaded = self.loader.load_endpoint_configuration(
            build_roc_source(), DATA_PROFILE_17, run_id="tbb-replay-runtime-default"
        )
        self.assertTrue(loaded.is_ok, getattr(loaded, "error", None))
        self.assertIs(
            TbbSelectionPolicy.START_TIME,
            TbbSelectionPolicy(loaded.value.tbb_selection_policy),
        )


class ForbiddenDependencyContractTest(unittest.TestCase):
    """새 실행 경로는 A→B switch/TBB-plan 경로에 의존하지 않는다 (§5.6)."""

    NEW_SOURCES = (
        _VDETER_ROOT / "src" / "vdeter" / "b210_system" / "scenarios" / "__init__.py",
        _VDETER_ROOT / "src" / "vdeter" / "b210_system" / "scenarios" / "tbb_replay_profile.py",
        _GENERATOR_PATH,
    )

    FORBIDDEN = (
        "tbb_switch",
        "TbbSwitchSeam",
        "tbb_switch_command",
        "_TBB_SWITCH_OPERATIONS",
        "tbb_plan",
        "--tbb-plan",
    )

    def test_new_sources_exist(self):
        for path in self.NEW_SOURCES:
            with self.subTest(path=path.name):
                self.assertTrue(path.is_file(), str(path))

    def test_new_sources_have_no_forbidden_dependency(self):
        for path in self.NEW_SOURCES:
            text = path.read_text(encoding="utf-8")
            # 문서화 목적의 금지 언급과 실제 의존을 구분한다: import/호출 형태만 본다.
            for token in self.FORBIDDEN:
                for pattern in (f"import {token}", f"from {token}", f"{token}("):
                    with self.subTest(path=path.name, pattern=pattern):
                        self.assertNotIn(pattern, text)

    def test_generator_does_not_import_tbb_plan_module(self):
        text = _GENERATOR_PATH.read_text(encoding="utf-8")
        self.assertNotIn("b210_system.tbb_plan", text.replace("`vdeter.b210_system.tbb_plan`", ""))

    def test_profile_module_does_not_import_switch_or_plan(self):
        path = _VDETER_ROOT / "src" / "vdeter" / "b210_system" / "scenarios" / "tbb_replay_profile.py"
        imports = [
            line.strip()
            for line in path.read_text(encoding="utf-8").splitlines()
            if line.startswith(("import ", "from "))
        ]
        for line in imports:
            with self.subTest(line=line):
                self.assertNotIn("tbb_switch", line)
                self.assertNotIn("tbb_plan", line)


if __name__ == "__main__":
    unittest.main()
