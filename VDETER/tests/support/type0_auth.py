"""Type 0 인증(프로젝트 정의 Type 1) 시험 fixture.

production codec·registry·Packet builder/parser·TBB signer/trust store를 그대로 쓴다. 여기서
만드는 인증서와 key는 시험용 값이며 규범 값이 아니다.
"""

from __future__ import annotations

import datetime
import unittest

from vdeter.common.contracts.link import LinkRxContext, Type0AuthReceiverCapability
from vdeter.common.contracts.message import MediaAccessControlBody
from vdeter.common.identifiers import DeterministicIdSource, PhysicalChannel, StationId
from vdeter.common.results import Ok
from vdeter.common.time import ClockDomain, TimePoint
from vdeter.link.messages.builtins import build_message_registry
from vdeter.profiles.link_phy import build_link_profile_registry
from vdeter.profiles.models import RegistryScope

try:  # optional cryptography extra
    from cryptography import x509  # noqa: F401

    HAS_CRYPTO = True
except Exception:  # pragma: no cover - optional dependency
    HAS_CRYPTO = False

ROC_STATION = 222_222_222
UPPER = "upper"
LOWER = "lower"
UTC_CLOCK = "type0-auth-utc"
EPOCH_2000_NS = 946_684_800 * 1_000_000_000
FRAME_NS = 2_400_000_000


def scenario_type0(source: int = ROC_STATION, *, selection_interval: int = 235,
                   short_data_limit: int = 4, system_status: int = 0) -> MediaAccessControlBody:
    return MediaAccessControlBody(
        source_id=StationId(source),
        media_access_priority_level=0,
        random_access_selection_interval=selection_interval,
        short_data_message_limit=short_data_limit,
        system_status=system_status,
    )


def frozen_registries():
    messages = build_message_registry(RegistryScope.OPERATIONAL).value
    links = build_link_profile_registry(RegistryScope.OPERATIONAL, "stage1-link-0.5.3").value
    messages.freeze()
    links.freeze()
    return messages, links


def make_key_and_certificate(scalar: int, *, serial: int = 11,
                             common_name: str = "VDETER TYPE0 AUTH TEST"):
    """결정적 P-256 key와 self-signed certificate DER."""

    if not HAS_CRYPTO:
        raise unittest.SkipTest("optional cryptography extra is not installed")
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.derive_private_key(scalar, ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(serial)
        .not_valid_before(datetime.datetime(2020, 1, 1, tzinfo=datetime.timezone.utc))
        .not_valid_after(datetime.datetime(2040, 1, 1, tzinfo=datetime.timezone.utc))
        .sign(key, hashes.SHA256(), ecdsa_deterministic=True)
    )
    certificate_der = certificate.public_bytes(serialization.Encoding.DER)
    private_der = key.private_bytes(
        serialization.Encoding.DER,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    return private_der, certificate_der


def make_signer(scalar: int = 7, *, serial: int = 11):
    from vdeter.link.tbb.crypto import certificate_fingerprint, create_cryptography_tbb_signer

    private_der, certificate_der = make_key_and_certificate(scalar, serial=serial)
    signer = create_cryptography_tbb_signer(private_der, certificate_der).value
    return signer, certificate_der, certificate_fingerprint(certificate_der).value


class RecordingTrustStore:
    """주어진 인증서 tuple을 그대로 돌려주고 조회 인자를 기록한다."""

    __slots__ = ("certificates", "calls")

    def __init__(self, certificates) -> None:
        self.certificates = tuple(certificates)
        self.calls = []

    def find_approved_certificates(self, fingerprint, received_at):
        self.calls.append((fingerprint, received_at))
        return Ok(self.certificates)


def trusted(*certificate_ders):
    from vdeter.link.tbb.crypto import TrustedTbbCertificate

    return tuple(
        TrustedTbbCertificate("cert-%d" % index, der)
        for index, der in enumerate(certificate_ders)
    )


def link_plane(*, signer=None, trust_store=None, seed: int = 4100):
    from vdeter.link.data_plane import LinkDataPlane
    from vdeter.link.tbb.crypto import LinkCryptoDependencies

    messages, links = frozen_registries()
    return LinkDataPlane(
        DeterministicIdSource(seed),
        messages,
        links,
        crypto_dependencies=LinkCryptoDependencies(signer, trust_store),
    )


def capability(expected_fingerprint: bytes, *, session_generation: int = 3,
               upper: str = UPPER, roc_station: int = ROC_STATION,
               profile_id: str = "type0-auth") -> Type0AuthReceiverCapability:
    return Type0AuthReceiverCapability(
        profile_id=profile_id,
        session_generation=session_generation,
        upper_channel_name=upper,
        roc_station_id=roc_station,
        expected_fingerprint=expected_fingerprint,
    )


def utc_at(nanoseconds: int, clock_id: str = UTC_CLOCK) -> TimePoint:
    return TimePoint.from_nanoseconds(nanoseconds, ClockDomain.UTC, clock_id)


def frame_start(frame_ordinal: int) -> int:
    return EPOCH_2000_NS + frame_ordinal * FRAME_NS


def rx_context(frame_ordinal: int, *, channel: str = UPPER, generation: int = 0,
               clock_id: str = UTC_CLOCK, window: str = "rx-window-1") -> LinkRxContext:
    return LinkRxContext(
        frame_ordinal=frame_ordinal,
        physical_channel=PhysicalChannel(channel),
        clock_id=clock_id,
        mapping_generation=generation,
        rx_window_command_id=window,
    )
