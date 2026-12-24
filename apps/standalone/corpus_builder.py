"""A/B TBB corpus builder — runtime corpus 생성기가 쓰는 서명·조립 단계 (§6.2·§5.5).

production TBB builder와 signer로 A(version 1)와 B(version 2)의 signed 4-fragment raw
corpus를 만들고 production 경로로 roundtrip 검증한다. 호출자는
`apps/standalone/runtime_corpus.py` 하나다 — 그쪽이 staging·독립 검증·atomic 확정과 예산을 소유하고, 이 module은 그 run에
필요한 validity로 corpus bytes와 manifest만 만든다. 날짜에 결속한 체크인 corpus를 만드는
모드와 단독 CLI는 없다.

금지 사항 (명세 §5.6·§6.2)

- `vdeter.b210_system.tbb_plan`을 import하지 않으며 plan artifact를 만들지도 읽지도 않는다.
- signer material을 즉석 생성하거나 교체하지 않는다.
- repo-tree trust fallback과 다른 worktree 탐색을 하지 않는다.
- private key 원문·경로를 stdout, 로그 또는 evidence에 기록하지 않는다.

signer 경계

corpus generator와 정상 bring-up을 수행하는 ROC control endpoint만 private key를 읽는다.
MASS-A/MASS-B는 같은 identity root의 trust store만 읽는다. 이 module은 호출자가 **명시로**
넘긴 identity root(production은 현재 deployment root의 `StatePaths.identity_dir`)만 쓰고,
환경변수·다른 root·배포 tree의 trust 디렉터리로 fallback하지 않는다. 경로는 symlink·root 밖을
거부한다. 어떤 검증이라도 실패하면 `SignerProvisioningBlocked`를 올린다.

`verify_corpus_signatures`는 corpus에 보존된 **공개 인증서만으로** fragment 서명을 다시
검증한다 — live identity를 읽지 않으므로 offline verifier도 같은 함수를 쓴다.
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import time

from vdeter.b210_system.deployment import (
    SERVICE_AREA,
    build_deployment_profile,
    build_tbb_fixture,
)
from vdeter.b210_system.scenarios import tbb_replay_profile as profile_module
from vdeter.common.contracts.link import (
    LinkDecodeRequest,
    TbbEncodeRequest,
)
from vdeter.common.contracts.message import TbbAssemblyStatus
from vdeter.common.errors import Correlation
from vdeter.common.identifiers import DeterministicIdSource
from vdeter.common.results import Ok
from vdeter.common.time import ClockDomain, TimePoint
from vdeter.link.data_plane import LinkDataPlane
from vdeter.link.messages.builtins import build_message_registry
from vdeter.link.tbb.crypto import (
    LinkCryptoDependencies,
    TrustedTbbCertificate,
    certificate_fingerprint,
    create_cryptography_tbb_signer,
)
from vdeter.mac.tbb import (
    TBB_START_TIME_EPOCH_SECONDS,
    build_allowlist_tbb_profile,
)
from vdeter.mac.tbb_selection import admit_verified_tbb
from vdeter.profiles.link_phy import build_link_profile_registry
from vdeter.profiles.models import RegistryScope

NS_PER_SECOND = 1_000_000_000

#: `generator_commit`을 읽는 저장소 위치. 배포 tree(git 없음)에서는 빈 문자열이 된다.
_VDETER_ROOT = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "VDETER")

#: manifest `generator_tool` — corpus bytes를 만든 module의 저장소 상대경로.
GENERATOR_TOOL = "apps/standalone/corpus_builder.py"

#: identity root 안의 고정 상대경로 (§6.2). 다른 위치를 탐색하지 않는다.
_KEY_RELPATH = ("private", "roc_tbb_signer_key.pem")
_CERT_RELPATH = ("certificates", "roc_tbb_signer_cert.pem")
_TRUST_RELPATH = ("trust", "tbb_trust_store.pem")
_FINGERPRINT_RELPATH = ("trust", "tbb_certificate_fingerprint.txt")

#: deterministic packet ID seed. packet ID는 local handle이며 wire bytes에 영향이 없다.
_ID_SEED = 20260921


class SignerProvisioningBlocked(RuntimeError):
    """signer material 계약 위반. corpus를 만들지 않고 종료한다."""


class CorpusGenerationError(RuntimeError):
    """corpus 생성 계약 위반."""


class _PemTrustStore:
    """identity root의 trust store PEM 하나만 신뢰하는 trust store.

    fallback 탐색을 하지 않는다 — 생성자가 받은 인증서 집합이 전부다.
    """

    __slots__ = ("_certificates",)

    def __init__(self, certificates: tuple) -> None:
        self._certificates = tuple(certificates)

    def find_approved_certificates(self, fingerprint, received_at):
        return Ok(self._certificates)


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _plain_int(value) -> int:
    """`LinkId`·`MessageType` 같은 값 객체에서 정수를 꺼낸다.

    manifest는 JSON이므로 wrapper가 아니라 순수 정수를 담아야 한다.
    """

    inner = getattr(value, "value", value)
    return int(inner)


def _read_bytes(path: str, *, what: str) -> bytes:
    try:
        with open(path, "rb") as handle:
            return handle.read()
    except OSError as error:
        raise SignerProvisioningBlocked(
            f"{what}를 읽을 수 없습니다 ({type(error).__name__})"
        ) from error


def _pem_certificate_to_der(pem: bytes, *, what: str) -> bytes:
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives import serialization
    except ImportError as error:  # pragma: no cover - 환경 의존
        raise SignerProvisioningBlocked(
            "cryptography 모듈이 없어 certificate를 해석할 수 없습니다"
        ) from error
    try:
        certificate = x509.load_pem_x509_certificate(pem)
    except Exception as error:
        raise SignerProvisioningBlocked(
            f"{what}가 PEM X.509 인증서로 해석되지 않습니다 ({type(error).__name__})"
        ) from error
    return certificate.public_bytes(serialization.Encoding.DER)


def resolve_identity_root(explicit: str | None) -> str:
    """identity root를 **명시 인자로만** 결정한다 (§5.6.2).

    인자가 없으면 차단한다. 환경변수·repo-tree trust 디렉터리·다른 worktree를 탐색하지
    않는다 — 그 fallback이 바로 금지 대상이다. 디렉터리와 다섯 파일은 symlink가 아니고
    디렉터리 안으로 풀려야 한다.
    """

    from vdeter.b210_system import identity_binding

    if not explicit:
        raise SignerProvisioningBlocked(
            "identity root가 주어지지 않았습니다 — 환경변수·repo-tree trust fallback과 "
            "다른 root 탐색은 금지입니다")
    root = os.path.abspath(os.fspath(explicit))
    try:
        identity_binding.check_paths(root)
    except identity_binding.IdentityBindingError as error:
        raise SignerProvisioningBlocked(
            f"identity root를 쓸 수 없습니다 ({error.reason_code})") from error
    return root


def preflight_signer(
    identity_root: str,
    *,
    expect_certificate_sha256: str | None = None,
    expect_trust_sha256: str | None = None,
    expect_fingerprint: str | None = None,
) -> dict:
    """signer provisioning 검증. 공개 정보만 반환한다 (§6.2).

    private key 원문과 경로는 반환값에 넣지 않는다. 확인하는 것은 다음이다.

    1. 고정 상대경로의 key/certificate/trust store/fingerprint 존재
    2. private key에서 유도한 public key == certificate의 public key
    3. trust store == signer certificate (self-signed trust anchor)
    4. provisioned fingerprint == certificate에서 계산한 6-byte fingerprint
    5. 기대 digest가 주어지면 **전체 digest 일치** (prefix 비교가 아니다)
    """

    key_path = os.path.join(identity_root, *_KEY_RELPATH)
    cert_path = os.path.join(identity_root, *_CERT_RELPATH)
    trust_path = os.path.join(identity_root, *_TRUST_RELPATH)
    fingerprint_path = os.path.join(identity_root, *_FINGERPRINT_RELPATH)

    # private key는 존재 확인과 서명 준비에만 쓴다. 내용·경로를 반환하지 않는다.
    key_pem = _read_bytes(key_path, what="signer private key")
    cert_pem = _read_bytes(cert_path, what="signer certificate")
    trust_pem = _read_bytes(trust_path, what="trust store")
    fingerprint_text = _read_bytes(fingerprint_path, what="provisioned fingerprint")

    certificate_der = _pem_certificate_to_der(cert_pem, what="signer certificate")
    trust_der = _pem_certificate_to_der(trust_pem, what="trust store")

    if trust_der != certificate_der:
        raise SignerProvisioningBlocked(
            "trust store가 signer certificate와 다릅니다 — 같은 anchor여야 합니다"
        )

    try:
        from cryptography.hazmat.primitives import serialization
    except ImportError as error:  # pragma: no cover - 환경 의존
        raise SignerProvisioningBlocked("cryptography 모듈이 없습니다") from error
    try:
        private_key = serialization.load_pem_private_key(key_pem, password=None)
    except Exception as error:
        raise SignerProvisioningBlocked(
            f"private key가 PEM으로 해석되지 않습니다 ({type(error).__name__})"
        ) from error
    del key_pem  # 원문을 더 들고 있지 않는다.

    from cryptography import x509

    certificate = x509.load_der_x509_certificate(certificate_der)
    derived_public = private_key.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    certificate_public = certificate.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    if derived_public != certificate_public:
        raise SignerProvisioningBlocked(
            "private key에서 유도한 public key가 signer certificate와 다릅니다"
        )

    computed = certificate_fingerprint(certificate_der)
    if computed.is_err:
        raise SignerProvisioningBlocked("certificate fingerprint를 계산할 수 없습니다")
    fingerprint_bytes = computed.value
    fingerprint_hex = fingerprint_bytes.hex()
    provisioned = fingerprint_text.decode("ascii", errors="replace").strip().lower()
    if provisioned != fingerprint_hex:
        raise SignerProvisioningBlocked(
            "provisioned fingerprint가 certificate에서 계산한 값과 다릅니다"
        )

    certificate_sha256 = _sha256_hex(certificate_der)
    trust_sha256 = _sha256_hex(trust_der)
    # PEM **파일 bytes**의 digest. Phase 0 evidence가 기록한 값이 이것이므로 기대값
    # 비교는 같은 표현끼리 한다. manifest에는 표현에 독립적인 DER digest를 남긴다.
    certificate_pem_sha256 = _sha256_hex(cert_pem)
    trust_pem_sha256 = _sha256_hex(trust_pem)

    # 기대값이 주어지면 **전체 digest**로 비교한다. prefix 일치는 통과가 아니다.
    # certificate/trust 기대값은 PEM 파일 digest 또는 DER digest 어느 쪽이든 받되,
    # 둘 중 하나와 **정확히** 같아야 한다.
    for label, expected, candidates in (
        ("certificate", expect_certificate_sha256, (certificate_pem_sha256, certificate_sha256)),
        ("trust store", expect_trust_sha256, (trust_pem_sha256, trust_sha256)),
        ("fingerprint", expect_fingerprint, (fingerprint_hex,)),
    ):
        if expected is None:
            continue
        normalized = expected.strip().lower()
        if normalized not in candidates:
            raise SignerProvisioningBlocked(
                f"{label} digest가 기대값과 정확히 일치하지 않습니다 "
                "(prefix 일치는 통과가 아닙니다)"
            )

    signer = create_cryptography_tbb_signer(
        serialization_private_bytes(private_key), certificate_der
    )
    if signer.is_err:
        raise SignerProvisioningBlocked("production signer를 만들 수 없습니다")

    return {
        "identity_root_provided": True,
        "signer_certificate_sha256": certificate_sha256,
        "trust_store_sha256": trust_sha256,
        "signer_certificate_pem_sha256": certificate_pem_sha256,
        "trust_store_pem_sha256": trust_pem_sha256,
        "provisioned_fingerprint": fingerprint_hex,
        "public_key_matches_certificate": True,
        "trust_store_equals_signer_certificate": True,
        "private_key_material_recorded": False,
        "_signer": signer.value,
        "_certificate_der": certificate_der,
        "_fingerprint_bytes": fingerprint_bytes,
    }


def serialization_private_bytes(private_key) -> bytes:
    """production signer factory에 넘길 PKCS8 DER bytes.

    메모리 안에서만 쓰이며 파일·로그·evidence에 남기지 않는다.
    """

    from cryptography.hazmat.primitives import serialization

    return private_key.private_bytes(
        serialization.Encoding.DER,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


def _git_head() -> str:
    try:
        completed = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=_VDETER_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError:
        return ""
    return completed.stdout.strip() if completed.returncode == 0 else ""


def build_corpus(preflight: dict, *, output_dir: str,
                 runtime_validity_minutes: int,
                 selection_policy: str = profile_module.SELECTION_POLICY) -> dict:
    """A/B corpus를 생성하고 production 경로로 roundtrip 검증한다.

    반환은 manifest dict다. 파일은 호출자가 쓴다.

    UTC 날짜에 결속하지 않는다. 한 번 읽은 실제 `t_prep`을 기준으로 A = `t_prep - 1`,
    B = `t_prep`을 잡고 두 항목 모두 호출자(`apps/standalone/runtime_corpus.py`)가 production
    예산에서 계산한 `runtime_validity_minutes`를 쓴다. A < B와 "T_prep에 A·B 모두
    유효"(TBB-C66)를 그대로 만족한다. 미래 날짜를 합성하지 않는다.

    `selection_policy`는 실행 프로필 행의 정책이며 manifest `selection_policy`에 그대로
    기록된다. 이후 소비자는 이 manifest 값을 정책의 단일 출처로 쓴다 (공통 명세 5.1).
    """

    runtime_validity_minutes = _plain_int(runtime_validity_minutes)
    if not 1 <= runtime_validity_minutes <= 64800:
        raise CorpusGenerationError(
            "runtime_validity_minutes는 1..64800 분이어야 합니다 "
            f"(받은 값: {runtime_validity_minutes})")

    signer = preflight["_signer"]
    certificate_der = preflight["_certificate_der"]
    fingerprint_bytes = preflight["_fingerprint_bytes"]

    # --- trusted UTC를 **한 번만** 읽는다 (§6.2). 이후 A/B가 같은 기준을 공유한다.
    raw_ns = time.time_ns()
    t_prep = raw_ns // NS_PER_SECOND  # floor. 반올림하지 않는다.
    validity_minutes = runtime_validity_minutes
    # 날짜 경계가 아니라 이번 실행 기준으로 잡는다. A < B는 구성상 항상 성립한다.
    a_absolute = t_prep - 1
    b_absolute = t_prep
    a_wire = a_absolute - TBB_START_TIME_EPOCH_SECONDS
    b_wire = b_absolute - TBB_START_TIME_EPOCH_SECONDS
    for label, wire in (("A", a_wire), ("B", b_wire)):
        if not 0 <= wire <= (1 << 32) - 1:
            raise CorpusGenerationError(f"{label} wire start_time이 범위를 벗어났습니다")

    deployment = build_deployment_profile(
        expected_fingerprint=fingerprint_bytes,
        tbb_fixture=build_tbb_fixture(
            start_time=a_wire,
            validity=validity_minutes,
            service_area=SERVICE_AREA,
        ),
    )

    ids = DeterministicIdSource(_ID_SEED)
    messages = build_message_registry(RegistryScope.OPERATIONAL).value
    profiles = build_link_profile_registry(RegistryScope.OPERATIONAL).value
    messages.freeze()
    profiles.freeze()
    trust = _PemTrustStore((TrustedTbbCertificate("identity-root", certificate_der),))
    link = LinkDataPlane(
        ids,
        messages,
        profiles,
        crypto_dependencies=LinkCryptoDependencies(signer, trust),
    )

    corpus_profiles = {}
    corpora = []
    for corpus_id, wire_start, absolute_start in (
        ("A", a_wire, a_absolute),
        ("B", b_wire, b_absolute),
    ):
        version = profile_module.BULLETIN_BOARD_VERSIONS[corpus_id]
        tbb_profile = build_allowlist_tbb_profile(
            deployment,
            bulletin_board_version=version,
            start_time=wire_start,
            wideband=True,
        )
        corpus_profiles[corpus_id] = tbb_profile

        encoded = link.encode_tbb(
            TbbEncodeRequest(
                tbb_profile.source_id,
                tbb_profile.control_station_id,
                tbb_profile.service_capability,
                version,
                tbb_profile.bulletin_board,
                Correlation(),
            )
        )
        if encoded.is_err:
            raise CorpusGenerationError(
                f"{corpus_id} encode_tbb 실패: {getattr(encoded, 'error', None)}"
            )
        packets = encoded.value.packets
        if len(packets) != profile_module.FRAGMENT_COUNT:
            raise CorpusGenerationError(
                f"{corpus_id} fragment 수가 {len(packets)}개입니다 — 정확히 4개여야 합니다"
            )

        fragments = []
        concatenated = bytearray()
        for position, packet in enumerate(packets):
            raw = bytes(packet.packet)
            if len(raw) != profile_module.EXPECTED_PACKET_LENGTH:
                raise CorpusGenerationError(
                    f"{corpus_id} fragment {position} 길이가 "
                    f"{len(raw)}bytes입니다 — Link 11 기대값은 54입니다"
                )
            index = profile_module.FRAGMENT_ORDER[position]
            name = f"{corpus_id}-{index}.bin"
            # corpus 디렉터리 자체가 base인 flat layout이다.
            relpath = name
            concatenated.extend(raw)
            fragments.append(
                {
                    "fragment_index": index,
                    "message_type": _plain_int(packet.message_types[0]),
                    "link_id": _plain_int(packet.link_id),
                    "packet_length": len(raw),
                    "physical_channel": "UPPER",
                    "relpath": relpath,
                    "sha256": _sha256_hex(raw),
                    "_bytes": raw,
                    "_name": name,
                    # roundtrip에 그대로 쓰는 값 객체. manifest에는 들어가지 않는다.
                    "_link_id": packet.link_id,
                }
            )

        valid_from = (TBB_START_TIME_EPOCH_SECONDS + wire_start) * NS_PER_SECOND
        valid_until = valid_from + validity_minutes * 60 * NS_PER_SECOND
        corpora.append(
            {
                "corpus_id": corpus_id,
                "bulletin_board_version": version,
                "absolute_start_utc_seconds": absolute_start,
                "wire_start_time": wire_start,
                "valid_from_utc_seconds": valid_from // NS_PER_SECOND,
                "valid_until_utc_seconds": valid_until // NS_PER_SECOND,
                "priority": tbb_profile.bulletin_board.service_area.priority,
                "semantic_fixture_id": tbb_profile.semantic_fixture_id,
                "semantic_fingerprint": tbb_profile.canonical_tbb_fingerprint,
                "fragments": fragments,
                "sequence_sha256": _sha256_hex(bytes(concatenated)),
            }
        )

    # --- A/B 불변 대조 (§6.2) ---
    profile_a = corpus_profiles["A"]
    profile_b = corpus_profiles["B"]
    signature_a = _slot_signature(profile_a)
    signature_b = _slot_signature(profile_b)
    if signature_a != signature_b:
        raise CorpusGenerationError("A/B slot map이 다릅니다 — 동일해야 합니다")
    if profile_a.canonical_tbb_fingerprint == profile_b.canonical_tbb_fingerprint:
        raise CorpusGenerationError("A/B semantic fingerprint가 같습니다 — 달라야 합니다")
    if corpora[0]["priority"] != corpora[1]["priority"]:
        raise CorpusGenerationError("A/B priority가 다릅니다 — 같아야 합니다")

    # --- production 경로 roundtrip: parser + ECDSA + allowlist (§6.2) ---
    allowlist = (profile_a, profile_b)
    roundtrip = []
    for entry in corpora:
        roundtrip.append(
            _roundtrip_verify(
                link,
                entry,
                allowlist=allowlist,
                now_ns=(TBB_START_TIME_EPOCH_SECONDS + b_wire) * NS_PER_SECOND,
            )
        )

    manifest = {
        "artifact_type": profile_module.CORPUS_ARTIFACT_TYPE,
        "generator_commit": _git_head(),
        "generator_tool": GENERATOR_TOOL,
        "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t_prep)),
        "t_prep_unix_seconds": t_prep,
        "t_prep_raw_utc_nanoseconds": raw_ns,
        "trusted_clock_id": "host.utc.time_ns",
        "trusted_clock_generation": 0,
        "signer_certificate_sha256": preflight["signer_certificate_sha256"],
        "provisioned_fingerprint": preflight["provisioned_fingerprint"],
        "source_station_id": profile_a.source_id.value,
        "control_station_id": profile_a.control_station_id,
        "selection_policy": selection_policy,
        "slot_map_digest": _sha256_hex(repr(signature_a).encode("utf-8")),
        "slot_map_identical": True,
        "corpora": [
            {
                key: (
                    [
                        {
                            inner: value
                            for inner, value in fragment.items()
                            if not inner.startswith("_")
                        }
                        for fragment in entry["fragments"]
                    ]
                    if key == "fragments"
                    else entry[key]
                )
                for key in (
                    "corpus_id",
                    "bulletin_board_version",
                    "absolute_start_utc_seconds",
                    "wire_start_time",
                    "valid_from_utc_seconds",
                    "valid_until_utc_seconds",
                    "priority",
                    "semantic_fixture_id",
                    "semantic_fingerprint",
                    "fragments",
                    "sequence_sha256",
                )
            }
            for entry in corpora
        ],
    }
    # 계약 소유자는 profile module이다. 소비자가 거부할 manifest를 내놓지 않는다.
    profile_module.validate_corpus_manifest(manifest, selection_policy=selection_policy)

    return {
        "manifest": manifest,
        "files": [
            (fragment["_name"], fragment["_bytes"])
            for entry in corpora
            for fragment in entry["fragments"]
        ],
        "roundtrip": roundtrip,
        "output_dir": output_dir,
    }


def _slot_signature(tbb_profile) -> tuple:
    return tuple(
        (
            item.physical_channel.name,
            item.tdma_channel,
            item.slot_in_frame,
            item.function.value,
            item.logical_channel,
            item.transmit_enabled,
        )
        for item in tbb_profile.slot_map.slots
    )


def _roundtrip_verify(link, entry: dict, *, allowlist: tuple, now_ns: int) -> dict:
    """생성 직후 production parser·ECDSA·allowlist roundtrip (§6.2)."""

    received = TimePoint(now_ns // NS_PER_SECOND, now_ns % NS_PER_SECOND, ClockDomain.UTC, "corpus.roundtrip")
    statuses = []
    verified = None
    ids = DeterministicIdSource(_ID_SEED + 1)
    for fragment in entry["fragments"]:
        decoded = link.decode_packet(
            LinkDecodeRequest(
                ids.new_packet_id(),
                fragment["_link_id"],
                received,
                fragment["_bytes"],
            )
        )
        if decoded.is_err:
            raise CorpusGenerationError(
                f"{entry['corpus_id']} fragment {fragment['fragment_index']} "
                f"decode 실패: {getattr(decoded, 'error', None)}"
            )
        updates = decoded.value.tbb_assembly_updates
        if updates:
            statuses.append(str(updates[0].status))
        if decoded.value.verified_tbbs:
            verified = decoded.value.verified_tbbs[0]
    if verified is None:
        raise CorpusGenerationError(
            f"{entry['corpus_id']} 4-fragment 조립이 VERIFIED에 도달하지 못했습니다"
        )
    if str(TbbAssemblyStatus.VERIFIED) not in statuses:
        raise CorpusGenerationError(f"{entry['corpus_id']} VERIFIED status가 없습니다")

    outcome, candidate, fingerprint = admit_verified_tbb(
        verified,
        allowlist=allowlist,
        now_utc_nanoseconds=now_ns,
        received_at_nanoseconds=now_ns,
    )
    if candidate is None or fingerprint != entry["semantic_fingerprint"]:
        raise CorpusGenerationError(
            f"{entry['corpus_id']} allowlist admission 실패: outcome={outcome}"
        )
    return {
        "corpus_id": entry["corpus_id"],
        "assembly_statuses": statuses,
        "admission_outcome": str(outcome),
        "admitted_fingerprint": fingerprint,
        "priority": candidate.priority,
    }


def verify_corpus_signatures(corpus_dir: str, manifest: dict, certificate_pem: bytes) -> list:
    """보존된 **공개 인증서만으로** corpus fragment 서명을 다시 검증한다.

    live identity·trust store를 읽지 않는다. production parser·ECDSA로 corpus마다 4-fragment
    조립이 VERIFIED에 이르고, 그 TBB가 manifest allowlist(A/B) 안에서 manifest의 semantic
    fingerprint로 수용돼야 한다(`build_corpus`의 roundtrip과 같은 규칙). 반환: corpus별 사실.
    실패는 `CorpusGenerationError`."""

    from cryptography import x509
    from cryptography.hazmat.primitives import serialization

    from vdeter.common.identifiers import LinkId

    try:
        certificate = x509.load_pem_x509_certificate(certificate_pem)
    except Exception as error:  # noqa: BLE001
        raise CorpusGenerationError(
            f"signer certificate를 해석할 수 없습니다 ({type(error).__name__})") from error
    certificate_der = certificate.public_bytes(serialization.Encoding.DER)
    computed = certificate_fingerprint(certificate_der)
    if computed.is_err:
        raise CorpusGenerationError("signer certificate fingerprint를 계산할 수 없습니다")
    entries = {entry["corpus_id"]: entry for entry in manifest["corpora"]}
    a_entry, b_entry = entries["A"], entries["B"]
    validity_minutes = (a_entry["valid_until_utc_seconds"]
                        - a_entry["valid_from_utc_seconds"]) // 60
    deployment = build_deployment_profile(
        expected_fingerprint=computed.value,
        tbb_fixture=build_tbb_fixture(start_time=a_entry["wire_start_time"],
                                      validity=validity_minutes,
                                      service_area=SERVICE_AREA),
    )
    allowlist = tuple(
        build_allowlist_tbb_profile(deployment,
                                    bulletin_board_version=entries[corpus_id]["bulletin_board_version"],
                                    start_time=entries[corpus_id]["wire_start_time"],
                                    wideband=True)
        for corpus_id in profile_module.CORPUS_IDS)
    messages = build_message_registry(RegistryScope.OPERATIONAL).value
    profiles = build_link_profile_registry(RegistryScope.OPERATIONAL).value
    messages.freeze()
    profiles.freeze()
    trust = _PemTrustStore((TrustedTbbCertificate("corpus-signer", certificate_der),))
    now_ns = (TBB_START_TIME_EPOCH_SECONDS + b_entry["wire_start_time"]) * NS_PER_SECOND
    facts = []
    for corpus_id in profile_module.CORPUS_IDS:
        try:
            loaded = profile_module.load_corpus_sequence(
                corpus_dir, manifest, corpus_id, corpus_dir_relpath="")
        except Exception as error:  # noqa: BLE001
            raise CorpusGenerationError(
                f"{corpus_id} fragment를 읽을 수 없습니다: {type(error).__name__}: {error}"
            ) from error
        link = LinkDataPlane(DeterministicIdSource(_ID_SEED + 2), messages, profiles,
                             crypto_dependencies=LinkCryptoDependencies(None, trust))
        entry = {
            "corpus_id": corpus_id,
            "semantic_fingerprint": entries[corpus_id]["semantic_fingerprint"],
            "fragments": [{"fragment_index": item["fragment_index"],
                           "_bytes": item["packet"],
                           "_link_id": LinkId(item["link_id"])}
                          for item in loaded["fragments"]],
        }
        facts.append(_roundtrip_verify(link, entry, allowlist=allowlist, now_ns=now_ns))
    return facts


def verify_preserved_signer(corpus_dir: str, manifest: dict, *, run_identity=None,
                            config_binding=None) -> dict:
    """offline verifier용 — 보존된 **공개** 증거만으로 corpus signer를 독립 검증한다.

    live deployment root·identity·trust store를 읽지 않고, 그 root가 있다고 가정하지도 않는다.
    corpus 안의 `signer-certificate.pem`에서 fingerprint·certificate SHA-256을 계산해 manifest
    선언과 대조하고(`run_identity`를 주면 run 결속의, `config_binding`을 주면 resolved config
    `identity-binding.json`의 fingerprint·certificate SHA와도), 그
    인증서로 fragment 서명을 production parser·ECDSA로 다시 검증한다. 문자열끼리만 비교하지
    않는다. 반환: {"facts", "problems": [(code, detail)]}."""

    from vdeter.b210_system import identity_binding

    problems = []
    facts = {"signer_certificate_file": identity_binding.SIGNER_CERTIFICATE_BASENAME}
    path = os.path.join(corpus_dir, identity_binding.SIGNER_CERTIFICATE_BASENAME)
    try:
        with open(path, "rb") as handle:
            certificate_pem = handle.read()
    except OSError:
        problems.append(("SIGNER_CERTIFICATE_MISSING", {"path": path}))
        return {"facts": facts, "problems": problems}
    try:
        public = identity_binding.certificate_public_binding(certificate_pem)
    except identity_binding.IdentityBindingError as error:
        problems.append(("SIGNER_CERTIFICATE_INVALID", {"error": str(error)}))
        return {"facts": facts, "problems": problems}
    facts.update(certificate_fingerprint=public["fingerprint"],
                 certificate_sha256=public["certificate_sha256"])
    declared = {"fingerprint": manifest.get("provisioned_fingerprint"),
                "certificate_sha256": manifest.get("signer_certificate_sha256")}
    if public != declared:
        problems.append(("SIGNER_CERTIFICATE_MISMATCH",
                         {"certificate": public, "manifest": declared}))
    if run_identity is not None:
        recorded = {"fingerprint": run_identity.get("identity_fingerprint"),
                    "certificate_sha256": run_identity.get("identity_certificate_sha256")}
        if recorded != public:
            problems.append(("RUN_IDENTITY_MISMATCH",
                             {"certificate": public, "run_binding": recorded}))
    if config_binding is not None:
        bound = {"fingerprint": config_binding.get("fingerprint"),
                 "certificate_sha256": config_binding.get("certificate_sha256")}
        if bound != public:
            problems.append(("CONFIG_IDENTITY_MISMATCH",
                             {"certificate": public, "resolved_config": bound}))
    try:
        facts["signature_verification"] = verify_corpus_signatures(
            corpus_dir, manifest, certificate_pem)
    except Exception as error:  # noqa: BLE001
        problems.append(("SIGNATURE_INVALID",
                         {"error": "%s: %s" % (type(error).__name__, error)}))
    return {"facts": facts, "problems": problems}


def write_corpus(built: dict) -> dict:
    """corpus bytes와 manifest를 출력 디렉터리에 쓴다. 기존 파일은 덮어쓴다."""

    output_dir = built["output_dir"]
    os.makedirs(output_dir, exist_ok=True)
    written = []
    for name, data in built["files"]:
        path = os.path.join(output_dir, name)
        with open(path, "wb") as handle:
            handle.write(data)
        written.append({"name": name, "sha256": _sha256_hex(data), "bytes": len(data)})
    manifest_bytes = (
        json.dumps(built["manifest"], indent=1, ensure_ascii=False, sort_keys=True) + "\n"
    ).encode("utf-8")
    manifest_path = os.path.join(output_dir, "manifest.json")
    with open(manifest_path, "wb") as handle:
        handle.write(manifest_bytes)
    return {
        "written": written,
        "manifest_sha256": _sha256_hex(manifest_bytes),
        "manifest_bytes": len(manifest_bytes),
    }
