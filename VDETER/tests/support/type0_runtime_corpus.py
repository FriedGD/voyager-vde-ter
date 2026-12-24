"""Type 0 runtime corpus를 시험 run root에 만든다 (명세 v1.13 §7.1.1).

production은 Type 0 실행을 시작할 때 `<run-root>/generated-corpus/`에 그 실행에
필요한 만큼만 유효한 corpus를 만든다. 자식 launcher도 거기서 manifest를 연다.
integration 층은 B210을 열지 않지만 **같은 자리에 같은 도구로** 만든다 — 시험
전용 corpus 배치를 따로 두면 production이 실제로 여는 경로를 시험하지 못한다.

생성기는 호출자가 넘긴 identity root와 그 root의 공개 값으로만 서명·검증한다(고정 승인값
없음). 여기서는 시험 전용 임시 P-256 identity root를 만들어 **명시로** 넘긴다. 다른 root의
identity와 저장소 trust 자료는 읽지도 쓰지도 않으며, 개인키는 이 프로세스 밖으로 나가지 않는다.
"""

from __future__ import annotations

import datetime
import hashlib
from pathlib import Path


def make_test_identity(root) -> dict:
    """시험 전용 P-256 signer identity. 승인 identity를 쓰지 않는다."""

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    from vdeter.link.tbb.crypto import certificate_fingerprint

    root = Path(root)
    for part in ("private", "certificates", "trust"):
        (root / part).mkdir(parents=True, exist_ok=True)
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, "TYPE0 RUNTIME TEST SIGNER")])
    certificate = (
        x509.CertificateBuilder().subject_name(name).issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.datetime(2026, 1, 1,
                                            tzinfo=datetime.timezone.utc))
        .not_valid_after(datetime.datetime(2046, 1, 1,
                                           tzinfo=datetime.timezone.utc))
        .sign(key, hashes.SHA256()))
    pem = certificate.public_bytes(serialization.Encoding.PEM)
    der = certificate.public_bytes(serialization.Encoding.DER)
    (root / "private" / "roc_tbb_signer_key.pem").write_bytes(
        key.private_bytes(serialization.Encoding.PEM,
                          serialization.PrivateFormat.PKCS8,
                          serialization.NoEncryption()))
    (root / "certificates" / "roc_tbb_signer_cert.pem").write_bytes(pem)
    (root / "trust" / "tbb_trust_store.pem").write_bytes(pem)
    fingerprint = certificate_fingerprint(der).value
    (root / "trust" / "tbb_certificate_fingerprint.txt").write_text(
        fingerprint.hex(), encoding="utf-8")
    # 기존 identity-manifest V1 기록 — production identity와 같은 권위 파일이다.
    import json

    (root / "identity-manifest.json").write_text(json.dumps({
        "artifact_type": "STAGE7_STANDALONE_IDENTITY_V1",
        "certificate_fingerprint": fingerprint.hex(),
        "subject_common_name": "TYPE0 RUNTIME TEST SIGNER",
        "previous_fingerprint": None}), encoding="utf-8")
    return {
        "root": root,
        "fingerprint": fingerprint,
        "fingerprint_hex": fingerprint.hex(),
        "certificate_sha256": hashlib.sha256(der).hexdigest(),
        "trust_store": root / "trust" / "tbb_trust_store.pem",
    }


def provision_runtime_corpus(run_root, *, identity_root, runs=1,
                             now_utc_seconds=None) -> dict:
    """production 생성기로 `<run_root>/generated-corpus/`를 만든다.

    반환은 생성기가 돌려준 검증 사실 그대로다 (`budget`·유효구간·manifest digest).
    호출자는 이 값으로 결속을 채운다 — 시험이 예산을 손으로 다시 계산하지 않는다.
    """

    from apps.standalone.run_cmd import TYPE0_RUNTIME_CORPUS_ARTIFACT_TYPE
    from apps.standalone import runtime_corpus as runtime
    from vdeter.b210_system.scenarios import type0_mac_profile as profile

    from vdeter.b210_system import identity_binding

    identity = make_test_identity(identity_root)
    state = runtime.generate_runtime_corpus(
        output_dir=str(Path(run_root) / profile.RUNTIME_CORPUS_DIRNAME),
        runs=runs,
        summary_artifact_type=TYPE0_RUNTIME_CORPUS_ARTIFACT_TYPE,
        identity_root=str(identity["root"]),
        expected_identity=identity_binding.read_public_identity(identity["root"]),
        now_utc_seconds=now_utc_seconds)
    state["identity"] = identity
    return state
