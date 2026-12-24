"""identity 저장소 — 생성·검증·재생성 (Phase I W4, README §2, 결정 7-⑤·11; 개정).

각 deployment root는 **자기** `<root>/identity/` 하나만 쓴다. root끼리 identity를 복사·이동·
symlink·import·승계하지 않으며 machine-global 저장소도 없다 — root마다 fingerprint가 다른 것이
정상이다. 새 root는 UNVERIFIED/NOT_QUALIFIED로 시작한다.

재료는 기존 `VDETER/tools/provision_b210_trust.py`와 같다(P-256 self-signed TEST TBB signer,
PKCS8 PEM, trust store = signer cert, 6-byte fingerprint). 기록은 기존
`identity-manifest.json` V1 그대로다 — 필드를 더하지 않는다.

정책
    - `ensure_identity`: identity가 **완전히 없을 때만** 생성한다. 생성은 같은 filesystem의
      staging 디렉터리에 전부 만든 뒤 `os.replace`로 한 번에 확정한다 — 중간 실패는 권위
      identity를 남기지 않는다. 일부만 있거나 손상된 identity는 보충·재생성하지 않고 거부한다.
    - `verify_identity`: 경로(symlink·root 밖 금지) → manifest V1 fingerprint → 실제
      certificate fingerprint/SHA-256 → trust store byte-exact → private key에서 유도한 공개키 ==
      certificate 공개키 → key mode 0600. 하드코딩된 승인값과 비교하지 않는다.
    - `new_identity`: 명시적 교체 전용 — 공개 기록(인증서·trust store·fingerprint·manifest)만
      `<root>/identity-archive/<시각>/`에 보관하고 **기존 개인키는 보관 없이 폐기**한 뒤 새로
      만든다. 이전 identity에 결속된 corpus·readiness·qualification·run 결속은 fingerprint와
      certificate SHA가 달라져 기계적으로 재사용되지 않는다. 과거 evidence는 고치지 않는다.
    - 개인키 원문·해시·경로는 어떤 산출물·로그에도 기록하지 않는다.
"""

from __future__ import annotations

import datetime
import json
import os
import shutil
import stat
import sys
import tempfile
import time
from pathlib import Path

SUBJECT_COMMON_NAME = "VDETER STAGE7 TEST TBB SIGNER"

KEY_NAME = "roc_tbb_signer_key.pem"
CERT_NAME = "roc_tbb_signer_cert.pem"
STORE_NAME = "tbb_trust_store.pem"
FINGERPRINT_NAME = "tbb_certificate_fingerprint.txt"

#: 생성 staging 디렉터리 접두 (root 바로 아래 — identity/와 같은 filesystem).
STAGING_PREFIX = ".identity-staging-"


class IdentityError(RuntimeError):
    """identity 저장소 계약 위반 — RF 접근 전 거부."""


def _ensure_vdeter_importable(repo_root: Path) -> None:
    for entry in (repo_root / "VDETER", repo_root / "VDETER" / "src"):
        text = str(entry)
        if text not in sys.path:
            sys.path.insert(0, text)


def _binding_module(paths):
    _ensure_vdeter_importable(paths.root)
    from vdeter.b210_system import identity_binding

    return identity_binding


IDENTITY_MANIFEST_TYPE = "STAGE7_STANDALONE_IDENTITY_V1"


def identity_paths(paths) -> dict:
    return {
        "key": paths.identity_private / KEY_NAME,
        "certificate": paths.identity_certificates / CERT_NAME,
        "trust_store": paths.identity_trust / STORE_NAME,
        "fingerprint": paths.identity_trust / FINGERPRINT_NAME,
        "manifest": paths.identity_manifest,
    }


def load_identity_manifest(paths):
    """manifest V1 (symlink면 읽지 않는다)."""
    if paths.identity_manifest.is_symlink():
        return None
    try:
        manifest = json.loads(paths.identity_manifest.read_bytes())
    except (OSError, ValueError):
        return None
    if not isinstance(manifest, dict) or manifest.get("artifact_type") != IDENTITY_MANIFEST_TYPE:
        return None
    return manifest


def _present_entries(paths) -> dict:
    """다섯 파일 각각이 (symlink 포함) 존재하는가."""
    return {name: (path.is_symlink() or path.exists())
            for name, path in identity_paths(paths).items()}


def _stray_files(directory: Path) -> list:
    """identity 디렉터리 안의 파일(디렉터리가 아닌 것) 목록 — symlink 포함."""
    found = []
    for base, dirs, files in os.walk(directory, followlinks=False):
        for name in files:
            found.append(os.path.join(base, name))
        for name in dirs:
            if os.path.islink(os.path.join(base, name)):
                found.append(os.path.join(base, name))
    return sorted(found)


def verify_identity(paths, *, check_private_key: bool = True) -> dict:
    """현재 root identity의 exact 정합 (공개 자료 + 개인키 공개키 대조).

    반환: {"fingerprint", "certificate_sha256", "trust_store_sha256"}. 실패는 IdentityError."""
    binding = _binding_module(paths)
    try:
        # identity root = identity 디렉터리의 부모(`StatePaths`가 `<root>/identity`로 정한다).
        public = binding.read_public_identity(paths.identity_dir,
                                              root=paths.identity_dir.parent)
    except binding.IdentityBindingError as exc:
        raise IdentityError("%s: %s" % (exc.reason_code, exc)) from exc
    if not check_private_key:
        return public
    key_path = identity_paths(paths)["key"]
    if os.name == "posix":
        mode = stat.S_IMODE(os.stat(key_path).st_mode)
        if mode != 0o600:
            raise IdentityError("IDENTITY_KEY_MODE: private key mode is %s, not 0600"
                                % oct(mode))
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization

    try:
        key = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
    except Exception as exc:  # noqa: BLE001 - 원문·경로를 싣지 않는다
        raise IdentityError("IDENTITY_KEY_INVALID: private key is not a PEM key (%s)"
                            % type(exc).__name__) from None
    certificate = x509.load_pem_x509_certificate(
        identity_paths(paths)["certificate"].read_bytes())
    spki = (serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    if key.public_key().public_bytes(*spki) != certificate.public_key().public_bytes(*spki):
        raise IdentityError("IDENTITY_KEY_CERTIFICATE_MISMATCH: private key does not match "
                            "the signer certificate")
    return public


def _write_file(path: Path, data: bytes, *, mode: int = 0o644) -> None:
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    try:
        os.write(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)
    try:
        os.chmod(path, mode)
    except OSError:
        pass  # Windows 개발 환경 — 대상(Ubuntu)에서는 적용되고 verify가 검증한다


def _fsync_dir(directory: Path) -> None:
    if os.name != "posix":
        return
    fd = os.open(str(directory), os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _generate_into(staging: Path, *, now=None, previous_fingerprint=None, repo_root=None) -> str:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    from vdeter.link.tbb.crypto import certificate_fingerprint

    for sub in ("private", "certificates", "trust"):
        (staging / sub).mkdir()
    try:
        os.chmod(staging / "private", 0o700)
    except OSError:
        pass
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, SUBJECT_COMMON_NAME)])
    start = now or datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name).issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(start)
        .not_valid_after(start + datetime.timedelta(days=20 * 365))
        .sign(key, hashes.SHA256())
    )
    cert_pem = certificate.public_bytes(serialization.Encoding.PEM)
    fingerprint = certificate_fingerprint(certificate.public_bytes(serialization.Encoding.DER))
    if fingerprint.is_err:
        raise IdentityError(f"fingerprint computation failed: {fingerprint.error}")
    fingerprint_hex = fingerprint.value.hex()
    _write_file(staging / "private" / KEY_NAME,
                key.private_bytes(serialization.Encoding.PEM,
                                  serialization.PrivateFormat.PKCS8,
                                  serialization.NoEncryption()),
                mode=0o600)
    del key
    _write_file(staging / "certificates" / CERT_NAME, cert_pem)
    _write_file(staging / "trust" / STORE_NAME, cert_pem)
    _write_file(staging / "trust" / FINGERPRINT_NAME, (fingerprint_hex + "\n").encode("ascii"))
    manifest = {
        "artifact_type": IDENTITY_MANIFEST_TYPE,
        "created_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "subject_common_name": SUBJECT_COMMON_NAME,
        "certificate_fingerprint": fingerprint_hex,
        "previous_fingerprint": previous_fingerprint,
        "note": ("Identity for the TEST profile only. Neither the private key nor its hash is "
                 "recorded in any artifact. A new identity is UNQUALIFIED until "
                 "re-qualification."),
    }
    _write_file(staging / "identity-manifest.json",
                json.dumps(manifest, ensure_ascii=True, sort_keys=True, indent=1).encode("utf-8"))
    for sub in ("private", "certificates", "trust"):
        _fsync_dir(staging / sub)
    _fsync_dir(staging)
    return fingerprint_hex


def ensure_identity(paths, *, now=None,
                    previous_fingerprint: str | None = None) -> dict:
    """identity가 완전히 없으면 만들고, 온전하면 그대로 둔다 (멱등 — 결정 11).

    반환: {"created": bool, "fingerprint", "certificate_sha256"}. 부분·손상·symlink는
    보충하지 않고 거부한다 — 명시적 `--new-identity`로만 정리한다."""
    identity_dir = paths.identity_dir
    if identity_dir.is_symlink():
        raise IdentityError(
            "identity directory is a symlink — another root's identity is never reused; "
            "remove it with `vdeter setup --new-identity`")
    present = _present_entries(paths)
    if all(present.values()):
        verified = verify_identity(paths)
        return {"created": False, "fingerprint": verified["fingerprint"],
                "certificate_sha256": verified["certificate_sha256"]}
    if any(present.values()) or (identity_dir.is_dir() and _stray_files(identity_dir)):
        broken = [name for name, exists in present.items() if not exists]
        raise IdentityError(
            f"identity is only partially present (missing: {broken}) — not "
            "repaired automatically; regenerate it explicitly with "
            "`vdeter setup --new-identity`")

    _ensure_vdeter_importable(paths.root)
    deployment_root = identity_dir.parent
    deployment_root.mkdir(parents=True, exist_ok=True)
    # staging은 identity/와 **같은 디렉터리**(같은 filesystem)에 만든다 — os.replace가 원자적이다.
    staging = Path(tempfile.mkdtemp(prefix=STAGING_PREFIX, dir=str(deployment_root)))
    try:
        _generate_into(staging, now=now, previous_fingerprint=previous_fingerprint)
        if identity_dir.exists():
            shutil.rmtree(identity_dir)  # 빈 하위 디렉터리뿐이다 (위에서 파일 0 확인)
        os.replace(staging, identity_dir)
        _fsync_dir(deployment_root)
    except BaseException:
        shutil.rmtree(staging, ignore_errors=True)
        raise
    verified = verify_identity(paths)
    return {"created": True, "fingerprint": verified["fingerprint"],
            "certificate_sha256": verified["certificate_sha256"]}


def check_identity_consistency(paths) -> dict:
    """run·status·qualify·diag의 identity gate — `verify_identity` 결과를 dict로 돌려준다.

    반환: {"pass", "fingerprint", "certificate_sha256", "trust_store_sha256", "errors"}."""
    try:
        verified = verify_identity(paths)
    except IdentityError as exc:
        return {"pass": False, "fingerprint": None, "certificate_sha256": None,
                "trust_store_sha256": None, "errors": [str(exc)]}
    except OSError as exc:
        return {"pass": False, "fingerprint": None, "certificate_sha256": None,
                "trust_store_sha256": None, "errors": ["identity unreadable: %s" % exc]}
    return {"pass": True, "fingerprint": verified["fingerprint"],
            "certificate_sha256": verified["certificate_sha256"],
            "trust_store_sha256": verified["trust_store_sha256"], "errors": []}


def new_identity(paths) -> dict:
    """명시적 교체 (결정 11): 공개 기록만 archive, 개인키는 폐기, 새 identity를 원자적으로 만든다.

    다른 root를 가리키는 symlink는 링크만 지운다 — 대상은 건드리지 않는다.
    반환: ensure_identity 결과 + {"archived_to", "destroyed_private_key"}."""
    identity_dir = paths.identity_dir
    previous = load_identity_manifest(paths) if not identity_dir.is_symlink() else None
    previous_fingerprint = (previous or {}).get("certificate_fingerprint")
    archived_to = None
    destroyed = False
    if identity_dir.is_symlink():
        identity_dir.unlink()
    elif identity_dir.is_dir():
        files = identity_paths(paths)
        known = {str(path) for path in files.values()}
        unknown = [path for path in _stray_files(identity_dir) if path not in known]
        if unknown:
            raise IdentityError(
                "identity directory holds unexpected entries %s — not removed automatically; "
                "remove them and retry" % unknown)
        stamp = time.strftime("%Y%m%d-%H%M%S", time.gmtime())
        archive_dir = paths.identity_archive / stamp
        suffix = 1
        while archive_dir.exists():
            suffix += 1
            archive_dir = paths.identity_archive / f"{stamp}-{suffix}"
        for name in ("certificate", "trust_store", "fingerprint", "manifest"):
            path = files[name]
            if path.is_symlink():
                path.unlink()
            elif path.is_file():
                archive_dir.mkdir(parents=True, exist_ok=True)
                shutil.move(str(path), str(archive_dir / path.name))
                archived_to = archive_dir
        key = files["key"]
        if key.is_symlink():
            key.unlink()
        elif key.is_file():
            key.unlink()  # 개인키는 보관하지 않는다 (결정 11)
            destroyed = True
        shutil.rmtree(identity_dir)
    result = ensure_identity(paths, previous_fingerprint=previous_fingerprint)
    result["archived_to"] = str(archived_to) if archived_to else None
    result["destroyed_private_key"] = destroyed
    result["previous_fingerprint"] = previous_fingerprint
    return result
