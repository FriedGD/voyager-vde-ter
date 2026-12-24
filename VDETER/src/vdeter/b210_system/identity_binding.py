"""Deployment-root identity binding — layout, path guards and public values.

Every deployment root owns exactly one identity, under `<root>/identity/`. Roots never
share, copy, move, symlink or import an identity, and there is no machine-global store;
two roots having different fingerprints is normal. This module is the single definition
of that layout for every consumer that must not import `apps.standalone` (the endpoint
launcher, the config generator, the runtime corpus and the offline verifiers).

What it checks, without reading the private key:

- the identity directory and each of its five files is a regular file or directory,
  not a symlink, and resolves inside `<root>/identity/` (when the root is known);
- `identity-manifest.json` is the existing V1 record and names the fingerprint;
- the trust store is byte-exact equal to the signer certificate;
- the fingerprint file, the manifest and the certificate agree on the fingerprint.

The private-key checks (mode 0600, derived public key == certificate public key) live
in the production identity module that owns the key (`apps/standalone/identity.py`).

`identity-binding.json` is the public binding the config generator writes into a run's
resolved config directory. The launcher compares its own trust store against it before
the device is opened, so a resolved config and a trust store from different roots cannot
be combined. `signer-certificate.pem` is the public signer certificate a runtime corpus
carries so an offline verifier can check the signatures without any live root.
"""

from __future__ import annotations

import hashlib
import json
import os

IDENTITY_DIRNAME = "identity"
KEY_RELPATH = ("private", "roc_tbb_signer_key.pem")
CERTIFICATE_RELPATH = ("certificates", "roc_tbb_signer_cert.pem")
TRUST_STORE_RELPATH = ("trust", "tbb_trust_store.pem")
FINGERPRINT_RELPATH = ("trust", "tbb_certificate_fingerprint.txt")
MANIFEST_RELPATH = ("identity-manifest.json",)
#: the existing identity record. Kept as V1 — no field is added to it.
IDENTITY_MANIFEST_TYPE = "STAGE7_STANDALONE_IDENTITY_V1"

#: public binding written next to a run's resolved configs.
BINDING_BASENAME = "identity-binding.json"
BINDING_TYPE = "VDETER_IDENTITY_PUBLIC_BINDING_V1"
#: public signer certificate stored inside a runtime corpus directory.
SIGNER_CERTIFICATE_BASENAME = "signer-certificate.pem"

_FILES = {
    "key": KEY_RELPATH,
    "certificate": CERTIFICATE_RELPATH,
    "trust_store": TRUST_STORE_RELPATH,
    "fingerprint": FINGERPRINT_RELPATH,
    "manifest": MANIFEST_RELPATH,
}


class IdentityBindingError(RuntimeError):
    """identity layout/binding contract violation — always before a device is opened."""

    def __init__(self, reason_code: str, message: str) -> None:
        super().__init__(message)
        self.reason_code = reason_code


def identity_dir_of(root) -> str:
    """`<root>/identity` — the only identity location of a deployment root."""
    return os.path.join(os.fspath(root), IDENTITY_DIRNAME)


def identity_files(identity_dir) -> dict:
    base = os.fspath(identity_dir)
    return {name: os.path.join(base, *relpath) for name, relpath in _FILES.items()}


def check_paths(identity_dir, *, root=None, names=tuple(_FILES)) -> dict:
    """Refuse symlinks and paths that resolve outside the identity directory.

    With `root`, the identity directory itself must resolve to `<root>/identity`.
    Returns the file map. Checks only the named files (default: all five)."""
    identity_dir = os.fspath(identity_dir)
    if os.path.islink(identity_dir):
        raise IdentityBindingError(
            "IDENTITY_PATH_SYMLINK", f"identity directory is a symlink: {identity_dir}")
    if not os.path.isdir(identity_dir):
        raise IdentityBindingError(
            "IDENTITY_MISSING", f"identity directory does not exist: {identity_dir}")
    real_dir = os.path.realpath(identity_dir)
    if root is not None:
        expected = os.path.realpath(identity_dir_of(root))
        if real_dir != expected:
            raise IdentityBindingError(
                "IDENTITY_PATH_OUTSIDE_ROOT",
                f"identity directory resolves to {real_dir}, not {expected}")
    files = identity_files(identity_dir)
    for name in names:
        path = files[name]
        if os.path.islink(path):
            raise IdentityBindingError(
                "IDENTITY_PATH_SYMLINK", f"identity {name} is a symlink: {path}")
        if not os.path.isfile(path):
            raise IdentityBindingError(
                "IDENTITY_FILE_MISSING", f"identity {name} is missing: {path}")
        real = os.path.realpath(path)
        if not real.startswith(real_dir + os.sep):
            raise IdentityBindingError(
                "IDENTITY_PATH_OUTSIDE_ROOT",
                f"identity {name} resolves outside {real_dir}: {real}")
        # every directory between the file and the identity root must be real too
        parent = os.path.dirname(path)
        while os.path.realpath(parent) != real_dir and os.path.dirname(parent) != parent:
            if os.path.islink(parent):
                raise IdentityBindingError(
                    "IDENTITY_PATH_SYMLINK", f"identity subdirectory is a symlink: {parent}")
            parent = os.path.dirname(parent)
    return files


def certificate_public_binding(certificate_pem: bytes) -> dict:
    """{"fingerprint", "certificate_sha256"} of a PEM certificate.

    The certificate SHA-256 is taken over the DER bytes; the fingerprint is the
    production 6-byte TBB certificate fingerprint."""
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization

    from vdeter.link.tbb.crypto import certificate_fingerprint

    try:
        certificate = x509.load_pem_x509_certificate(certificate_pem)
    except Exception as error:  # noqa: BLE001 - reported as a contract violation
        raise IdentityBindingError(
            "IDENTITY_CERTIFICATE_INVALID",
            f"certificate is not a PEM X.509 certificate ({type(error).__name__})") from error
    der = certificate.public_bytes(serialization.Encoding.DER)
    computed = certificate_fingerprint(der)
    if computed.is_err:
        raise IdentityBindingError("IDENTITY_CERTIFICATE_INVALID",
                                   f"certificate fingerprint failed: {computed.error}")
    return {"fingerprint": computed.value.hex(),
            "certificate_sha256": hashlib.sha256(der).hexdigest()}


def read_public_identity(identity_dir, *, root=None) -> dict:
    """Public consistency of one identity directory (no private key access).

    Returns {"fingerprint", "certificate_sha256", "trust_store_sha256"}."""
    files = check_paths(identity_dir, root=root)
    try:
        with open(files["manifest"], "rb") as handle:
            manifest = json.loads(handle.read().decode("utf-8"))
    except (OSError, ValueError) as error:
        raise IdentityBindingError("IDENTITY_MANIFEST_INVALID",
                                   f"identity-manifest.json unreadable: {error}") from error
    if not isinstance(manifest, dict) or manifest.get("artifact_type") != IDENTITY_MANIFEST_TYPE:
        raise IdentityBindingError("IDENTITY_MANIFEST_INVALID",
                                   "identity-manifest.json is not the identity V1 record")
    with open(files["certificate"], "rb") as handle:
        certificate_pem = handle.read()
    with open(files["trust_store"], "rb") as handle:
        trust_pem = handle.read()
    if trust_pem != certificate_pem:
        raise IdentityBindingError(
            "IDENTITY_TRUST_STORE_MISMATCH",
            "trust store is not byte-exact equal to the signer certificate")
    public = certificate_public_binding(certificate_pem)
    with open(files["fingerprint"], "rb") as handle:
        recorded = handle.read().decode("ascii", errors="replace").strip().lower()
    observed = {"manifest": manifest.get("certificate_fingerprint"),
                "fingerprint_file": recorded, "certificate": public["fingerprint"]}
    if len(set(observed.values())) != 1:
        raise IdentityBindingError(
            "IDENTITY_FINGERPRINT_MISMATCH",
            f"fingerprint mismatch between identity records: {observed}")
    return {"fingerprint": public["fingerprint"],
            "certificate_sha256": public["certificate_sha256"],
            "trust_store_sha256": public["certificate_sha256"]}


def binding_document(public: dict) -> dict:
    return {"artifact_type": BINDING_TYPE,
            "fingerprint": public["fingerprint"],
            "certificate_sha256": public["certificate_sha256"],
            "trust_store_sha256": public["trust_store_sha256"]}


def write_binding(configs_dir, public: dict) -> str:
    path = os.path.join(os.fspath(configs_dir), BINDING_BASENAME)
    data = (json.dumps(binding_document(public), ensure_ascii=True, sort_keys=True,
                       indent=1) + "\n").encode("utf-8")
    with open(path, "wb") as handle:
        handle.write(data)
    return path


def read_binding(configs_dir) -> dict:
    path = os.path.join(os.fspath(configs_dir), BINDING_BASENAME)
    try:
        with open(path, "rb") as handle:
            document = json.loads(handle.read().decode("utf-8"))
    except (OSError, ValueError) as error:
        raise IdentityBindingError(
            "IDENTITY_BINDING_MISSING",
            f"resolved config set carries no identity binding ({path})") from error
    if (not isinstance(document, dict) or document.get("artifact_type") != BINDING_TYPE
            or not all(isinstance(document.get(k), str) and document.get(k)
                       for k in ("fingerprint", "certificate_sha256", "trust_store_sha256"))):
        raise IdentityBindingError("IDENTITY_BINDING_INVALID",
                                   f"identity binding is malformed ({path})")
    return document


def require_same(binding: dict, public: dict, *, what: str) -> None:
    """Fail-closed unless `public` names exactly the identity in `binding`."""
    for key in ("fingerprint", "certificate_sha256"):
        if binding.get(key) != public.get(key):
            raise IdentityBindingError(
                "IDENTITY_BINDING_MISMATCH",
                f"{what} {key} {public.get(key)!r} differs from the resolved config "
                f"binding {binding.get(key)!r}")


__all__ = (
    "BINDING_BASENAME",
    "BINDING_TYPE",
    "CERTIFICATE_RELPATH",
    "FINGERPRINT_RELPATH",
    "IDENTITY_DIRNAME",
    "IDENTITY_MANIFEST_TYPE",
    "IdentityBindingError",
    "KEY_RELPATH",
    "MANIFEST_RELPATH",
    "SIGNER_CERTIFICATE_BASENAME",
    "TRUST_STORE_RELPATH",
    "binding_document",
    "certificate_public_binding",
    "check_paths",
    "identity_dir_of",
    "identity_files",
    "read_binding",
    "read_public_identity",
    "require_same",
    "write_binding",
)
