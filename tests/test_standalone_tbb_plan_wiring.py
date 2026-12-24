"""TBB A/B plan → `generate_run_configs` → resolved TOML → loader 종단 시험.

이 파일이 막는 회귀: `[tbb]` 문자열을 loader에 직접 넣는 시험만 통과하고, 정작 실물
run의 config 생성기가 그 섹션을 만들지 않아 **기능이 한 줄도 실행되지 않는** 상태.
실물 RF 준비에서 실제로 그 상태였다.

여기서는 기존 powered-hub harness를 그대로 써서 **실제 생성기**를 돌린다.
"""

from __future__ import annotations

import copy
import json
import os
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path

_REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _REPO not in sys.path:
    sys.path.insert(0, _REPO)
sys.path.insert(0, os.path.join(_REPO, "VDETER", "src"))

from standalone_hub_fixtures import (  # noqa: E402
    HUB_HARDWARE,
    generate,
    hub_usb_paths,
)
from vdeter.b210_system.tbb_plan import TbbPlanError, validate_plan  # noqa: E402

_FP_HEX = "0badc0ffee11"
#: 2026-07-10 12:00:00 UTC 근방 (Unix epoch)
_NOON_UNIX = 946_684_800 + 836_956_800 + 43_200
_ENDPOINTS = ("mass-a", "mass-b", "roc")


def _plan(**overrides):
    sys.path.insert(0, os.path.join(_REPO, "VDETER", "tools"))
    try:
        from tbb_allowlist_plan import build_plan
    finally:
        sys.path.pop(0)
    base = dict(now_epoch_seconds=_NOON_UNIX,
                expected_fingerprint=bytes.fromhex(_FP_HEX),
                switch_offset_seconds=26)
    base.update(overrides)
    return build_plan(**base)


class _Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.certificate_pem, cls.fingerprint, cls.key_pem = _make_certificate()

    def _identity_root(self, tmp):
        """plan을 만든 인증서와 **같은** identity root (production identity와 같은 다섯 파일)."""

        root = Path(tmp) / "identity"
        for sub in ("private", "certificates", "trust"):
            (root / sub).mkdir(parents=True, exist_ok=True)
        (root / "private" / "roc_tbb_signer_key.pem").write_bytes(self.key_pem)
        (root / "certificates" / "roc_tbb_signer_cert.pem").write_bytes(self.certificate_pem)
        (root / "trust" / "tbb_trust_store.pem").write_bytes(self.certificate_pem)
        (root / "trust" / "tbb_certificate_fingerprint.txt").write_text(
            self.fingerprint.hex() + "\n", encoding="utf-8")
        (root / "identity-manifest.json").write_text(json.dumps({
            "artifact_type": "STAGE7_STANDALONE_IDENTITY_V1",
            "certificate_fingerprint": self.fingerprint.hex()}), encoding="utf-8")
        return root

    def _plan(self, **overrides):
        overrides.setdefault("expected_fingerprint", self.fingerprint)
        return _plan(**overrides)

    def _generate(self, tmp, plan, *, identity_root=None):
        return generate(
            tmp, copy.deepcopy(HUB_HARDWARE), usb_paths=hub_usb_paths(),
            tbb_plan=plan,
            identity_root=identity_root if identity_root is not None
            else self._identity_root(tmp),
        )

    def _resolved(self, generated, endpoint):
        path = Path(generated["configs_dir"]) / "endpoints" / f"{endpoint}.toml"
        return path.read_text(encoding="utf-8")


def _make_certificate():
    """자기서명 인증서 하나와 그 6-byte fingerprint를 만든다.

    fingerprint는 DER에서 파생하므로 **원하는 값을 미리 정할 수 없다**(2^48 탐색).
    인증서를 먼저 만들고 그 값으로 plan을 만든다 — 실제 운용 순서와도 같다.
    """

    import datetime

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    from vdeter.link.tbb.crypto import certificate_fingerprint

    key = ec.derive_private_key(0x1234_5678_9ABC_DEF0, ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "tbb-plan-test")])
    start = datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(0x5157)
        .not_valid_before(start)
        .not_valid_after(start + datetime.timedelta(days=3650))
        .sign(key, hashes.SHA256())
    )
    der = certificate.public_bytes(serialization.Encoding.DER)
    computed = certificate_fingerprint(der)
    if computed.is_err:
        raise AssertionError(f"fingerprint 계산 실패: {computed.error}")
    key_pem = key.private_bytes(serialization.Encoding.PEM,
                                serialization.PrivateFormat.PKCS8,
                                serialization.NoEncryption())
    return certificate.public_bytes(serialization.Encoding.PEM), computed.value, key_pem


class TbbSectionReachesResolvedConfigTest(_Base):
    """`[tbb]`가 **실제 생성된** resolved TOML에 존재하는가."""

    def test_every_endpoint_gets_the_tbb_section(self):
        plan = validate_plan(self._plan())
        with tempfile.TemporaryDirectory() as tmp:
            generated = self._generate(tmp, plan)
            for endpoint in _ENDPOINTS:
                with self.subTest(endpoint=endpoint):
                    parsed = tomllib.loads(self._resolved(generated, endpoint))
                    self.assertIn("tbb", parsed, "resolved TOML에 [tbb]가 없다")
                    section = parsed["tbb"]
                    self.assertEqual(
                        plan["selection_policy"], section["selection_policy"]
                    )
                    self.assertEqual(2, len(section["allowlist"]))
                    self.assertEqual(
                        [item["fingerprint"] for item in plan["allowlist"]],
                        [item["fingerprint"] for item in section["allowlist"]],
                    )

    def test_only_roc_carries_the_switch_offset(self):
        """A→B 교체는 ROC만 한다."""

        plan = validate_plan(self._plan())
        with tempfile.TemporaryDirectory() as tmp:
            generated = self._generate(tmp, plan)
            roc = tomllib.loads(self._resolved(generated, "roc"))["tbb"]
            self.assertEqual(26, roc["switch_offset_seconds"])
            for endpoint in ("mass-a", "mass-b"):
                with self.subTest(endpoint=endpoint):
                    section = tomllib.loads(self._resolved(generated, endpoint))["tbb"]
                    self.assertNotIn("switch_offset_seconds", section)

    def test_both_policies_reach_the_mass_endpoints(self):
        """두 arm이 각각 별도 run이다 — 정책이 MASS 설정에 실제로 도달해야 한다."""

        for policy in ("start_time", "received_at"):
            with self.subTest(policy=policy):
                plan = validate_plan(self._plan(selection_policy=policy))
                with tempfile.TemporaryDirectory() as tmp:
                    generated = self._generate(tmp, plan)
                    for endpoint in ("mass-a", "mass-b"):
                        section = tomllib.loads(
                            self._resolved(generated, endpoint))["tbb"]
                        self.assertEqual(policy, section["selection_policy"])


class ResolvedShaBindsTheSectionTest(_Base):
    """resolved SHA-256이 `[tbb]`를 포함하는가 — 사후 변조가 잡히는가."""

    def test_the_sha_changes_with_the_section(self):
        with tempfile.TemporaryDirectory() as tmp:
            identity = self._identity_root(tmp)
            plain = generate(tmp + "/a", copy.deepcopy(HUB_HARDWARE),
                             usb_paths=hub_usb_paths())
            start_time = self._generate(
                tmp + "/b", validate_plan(self._plan()), identity_root=identity)
            received = self._generate(
                tmp + "/c",
                validate_plan(self._plan(selection_policy="received_at")),
                identity_root=identity)
        digests = {
            "no-tbb": plain["resolved_sha256"]["roc"],
            "start_time": start_time["resolved_sha256"]["roc"],
            "received_at": received["resolved_sha256"]["roc"],
        }
        self.assertEqual(3, len(set(digests.values())), f"SHA가 겹쳤다: {digests}")

    def test_editing_the_section_afterwards_breaks_the_binding(self):
        """생성 뒤 `[tbb]`를 고치면 재계산 SHA가 달라진다."""

        from vdeter.b210_system.configuration import ConfigurationLoader

        plan = validate_plan(self._plan())
        with tempfile.TemporaryDirectory() as tmp:
            generated = self._generate(tmp, plan)
            path = Path(generated["configs_dir"]) / "endpoints" / "roc.toml"
            original = path.read_text(encoding="utf-8")
            tampered = original.replace(
                'selection_policy = "start_time"',
                'selection_policy = "received_at"',
            )
            self.assertNotEqual(original, tampered, "변조가 적용되지 않았다")
            profile = (Path(generated["configs_dir"]) / "profiles"
                       / "data-profile.toml").read_text(encoding="utf-8")
            loader = ConfigurationLoader()
            again = loader.load_endpoint_configuration(
                tampered, profile, run_id="pi-hub-test")
            self.assertTrue(again.is_ok, getattr(again, "error", None))
            self.assertNotEqual(
                generated["resolved_sha256"]["roc"],
                again.value.resolved_sha256,
                "사후 변조가 resolved SHA에 드러나지 않는다",
            )


class FailClosedTest(_Base):
    """A/B mode 요청인데 plan이 불완전하면 **config 생성 단계에서** 거부한다."""

    def _expect_refusal(self, tmp, plan, needle, *, identity_root=None):
        from apps.standalone.local_config import ConfigGenerationError

        with self.assertRaises((ConfigGenerationError, TbbPlanError)) as caught:
            self._generate(tmp, plan, identity_root=identity_root)
        self.assertIn(needle, str(caught.exception))

    def test_incomplete_plan_is_refused(self):
        good = self._plan()
        with tempfile.TemporaryDirectory() as tmp:
            broken = json.loads(json.dumps(good))
            broken["allowlist"][1].pop("fingerprint")
            self._expect_refusal(tmp, broken, "필수 key가 없습니다")

    def test_plan_for_another_certificate_is_refused(self):
        """fingerprint 불일치는 **장치를 열기 전에** 잡힌다."""

        other = _plan(expected_fingerprint=bytes(6))  # 다른 인증서로 준비한 plan
        with tempfile.TemporaryDirectory() as tmp:
            self._expect_refusal(tmp, other, "계산한 값과 다릅니다")

    def test_no_silent_fallback_to_single_fixture(self):
        """거부는 예외다 — `[tbb]` 없는 config를 조용히 내놓지 않는다."""

        from apps.standalone.local_config import ConfigGenerationError

        broken = json.loads(json.dumps(self._plan()))
        broken["selection_policy"] = "most_recent"
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises((ConfigGenerationError, TbbPlanError)):
                self._generate(tmp, broken)
            produced = list((Path(tmp) / "run" / "resolved-configs"
                             / "endpoints").glob("*.toml"))
            self.assertEqual([], produced, "거부했는데 config가 남았다")


class LegacyCompatibilityTest(_Base):
    """plan을 주지 않은 기존 run은 **byte 단위로** 종전과 같아야 한다."""

    def test_without_a_plan_no_tbb_section_appears(self):
        with tempfile.TemporaryDirectory() as tmp:
            generated = generate(tmp, copy.deepcopy(HUB_HARDWARE),
                                 usb_paths=hub_usb_paths())
            for endpoint in _ENDPOINTS:
                with self.subTest(endpoint=endpoint):
                    text = self._resolved(generated, endpoint)
                    self.assertNotIn("[tbb]", text)
                    self.assertNotIn("selection_policy", text)

    def test_legacy_output_is_stable_apart_from_the_run_path(self):
        """plan이 없으면 두 번 생성해도 같은 결과다.

        `environment_manifest_path`만 run root에 따라 달라지므로 그 한 줄을 정규화하고
        비교한다 — 그것이 plan 결선과 무관한 값임을 함께 못박는다.
        """

        import re

        def normalise(text):
            return re.sub(r'environment_manifest_path = "[^"]*"',
                          'environment_manifest_path = "<run>"', text)

        with tempfile.TemporaryDirectory() as tmp:
            first = generate(tmp + "/1", copy.deepcopy(HUB_HARDWARE),
                             usb_paths=hub_usb_paths())
            second = generate(tmp + "/2", copy.deepcopy(HUB_HARDWARE),
                              usb_paths=hub_usb_paths())
            for endpoint in _ENDPOINTS:
                with self.subTest(endpoint=endpoint):
                    self.assertEqual(
                        normalise(self._resolved(first, endpoint)),
                        normalise(self._resolved(second, endpoint)),
                    )
                    self.assertNotIn("[tbb]", self._resolved(first, endpoint))


if __name__ == "__main__":
    unittest.main()
