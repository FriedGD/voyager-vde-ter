"""Link-owned Type 0 인증: 프로젝트 정의 Type 1 두 조각의 송신 builder와 수신 assembler.

송신은 Type 0 body → 기존 Type 0 codec canonical encode(12 bytes) → fingerprint 6 bytes·
timestamp 4 bytes 결합(22 bytes) → SHA-256 → 기존 TBB signer(P-256, P1363 `r||s`) 순서다.
수신은 Packet parse → Type 0 canonical 재인코딩 → 같은 22 bytes 재구성 → 기존 TBB verifier다.
raw Type 0 slice를 따로 보존하지 않으며 수기 encoder를 만들지 않는다.

Link는 Packet exact-pattern 판정, 조각 보관·조립, 인증서 선택과 서명·freshness 검증을
소유한다. frame ordinal은 계산하지 않는다 — Runtime이 canonical TDMA 함수로 계산해
`LinkRxContext`로 넘긴 값만 비교한다. pending 후보 정리와 lease 적용은 MAC 소유다.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass

from ..common.contracts.link import (
    EncodedPacket,
    LinkRxContext,
    Type0AuthCandidateControlRequest,
    Type0AuthCandidateControlResult,
    Type0AuthEncodedPacketSet,
    Type0AuthEncodeRequest,
    Type0AuthReceiverCapability,
)
from ..common.contracts.message import (
    TYPE0_AUTH_FRAGMENT0_SIGNATURE_BYTES,
    TYPE0_AUTH_SIGNATURE_BYTES,
    TYPE0_AUTH_TIMESTAMP_MAX,
    MediaAccessControlBody,
    ProjectType1AuthFragmentBody,
    Type0AuthCandidateRef,
    Type0AuthRxResult,
    Type0AuthRxStatus,
)
from ..common.errors import Correlation, Details, ErrorCategory, ErrorCode, Layer
from ..common.identifiers import LinkId, PacketId
from ..common.results import InternalResult, Ok, internal_error
from ..common.time import ClockDomain, TimePoint
from .packet.builder import build_packet
from .tbb.crypto import (
    certificate_fingerprint,
    get_signer_certificate,
    sha256_digest,
    sign_tbb_digest,
    verify_tbb_digest,
)

#: Type 1 timestamp epoch — 2000-01-01 00:00:00 UTC, unsigned 32-bit 초 (wire 의미).
TYPE1_TIMESTAMP_EPOCH_UTC_SECONDS = 946_684_800
#: freshness 수락 범위 `0 <= received_seconds - signed_timestamp <= 60`.
TYPE0_AUTH_FRESHNESS_SECONDS = 60
#: 두 인증 Packet의 Message 영역과 CRC 포함 길이.
TYPE0_AUTH_MESSAGE_REGION_BYTES = 50
TYPE0_AUTH_PACKET_BYTES = 54
TYPE0_AUTH_FRAGMENT1_PADDING_BYTES = 6
TYPE0_AUTH_LINK_ID = 11

_NANOSECONDS_PER_SECOND = 1_000_000_000

#: candidate와 결속할 수 없는 Packet 단위 거부 사유 (기존 candidate 불변).
REJECT_CAPABILITY_INACTIVE = "TYPE0_AUTH_CAPABILITY_INACTIVE"
REJECT_PATTERN_INVALID = "TYPE0_AUTH_PACKET_PATTERN_INVALID"
REJECT_RX_PROVENANCE_MISSING = "TYPE0_AUTH_RX_PROVENANCE_MISSING"
REJECT_CLOCK_DOMAIN = "TYPE0_AUTH_RX_CLOCK_MISMATCH"
REJECT_WRONG_CHANNEL = "TYPE0_AUTH_WRONG_PHYSICAL_CHANNEL"
REJECT_WRONG_LINK = "TYPE0_AUTH_WRONG_LINK_ID"
REJECT_CANDIDATE_PENDING = "TYPE0_AUTH_CANDIDATE_ALREADY_PENDING"
REJECT_NO_CANDIDATE = "TYPE0_AUTH_NO_PENDING_CANDIDATE"
REJECT_WRONG_FRAME = "TYPE0_AUTH_FRAGMENT1_NOT_NEXT_FRAME"

#: candidate-terminal 사유.
INVALIDATED_MAPPING_CHANGED = "TYPE0_AUTH_MAPPING_GENERATION_CHANGED"
FAILED_SOURCE_MISMATCH = "TYPE0_AUTH_SOURCE_MISMATCH"
FAILED_FINGERPRINT_UNEXPECTED = "TYPE0_AUTH_FINGERPRINT_UNEXPECTED"
FAILED_CERTIFICATE = "TYPE0_AUTH_CERTIFICATE_REJECTED"
FAILED_SIGNATURE = "TYPE0_AUTH_SIGNATURE_INVALID"
FAILED_FRESHNESS = "TYPE0_AUTH_FRESHNESS_REJECTED"
FAILED_TIME_UNAVAILABLE = "TYPE0_AUTH_TIME_UNAVAILABLE"
FAILED_CANONICAL = "TYPE0_AUTH_CANONICAL_ENCODE_FAILED"
FAILED_CRYPTO_UNAVAILABLE = "TYPE0_AUTH_CRYPTO_UNAVAILABLE"

_CERTIFICATE_ERROR_CODES = frozenset({
    ErrorCode.LINK_TBB_CERTIFICATE_NOT_FOUND,
    ErrorCode.LINK_TBB_FINGERPRINT_MISMATCH,
    ErrorCode.LINK_TBB_CERTIFICATE_MALFORMED,
    ErrorCode.LINK_TBB_CRYPTO_PROFILE_UNSUPPORTED,
    ErrorCode.LINK_TBB_TRUST_STORE_NOT_CONFIGURED,
})


def _error(code: str, category: ErrorCategory, message: str, *,
           packet_id: PacketId | None = None, **details):
    return internal_error(
        Layer.LINK,
        code,
        category,
        message,
        correlation=Correlation(packet_id=packet_id),
        details=Details.of(**details) if details else Details(),
    )


def _reject(reason: str, message: str, *, packet_id: PacketId | None = None, **details):
    """Packet 단위 원자 거부. candidate가 있으면 그대로 둔다."""

    return _error(
        ErrorCode.LINK_PACKET_CONTENT_INVALID,
        ErrorCategory.PROTOCOL,
        message,
        packet_id=packet_id,
        reason_code=reason,
        **details,
    )


# --- 서명 입력 ---------------------------------------------------------------


def canonical_type0_bytes(body: MediaAccessControlBody, message_registry) -> InternalResult[bytes]:
    """기존 Type 0 codec이 반환하는 완전한 Message 12 bytes (`Type+Length+body`)."""

    if not isinstance(body, MediaAccessControlBody):
        return _error(ErrorCode.LINK_INVALID_MESSAGE_FIELD, ErrorCategory.VALIDATION,
                      "Type 0 body가 필요합니다")
    found = message_registry.lookup(0)
    if found.is_err:
        return _error(ErrorCode.LINK_CODEC_NOT_REGISTERED, ErrorCategory.UNSUPPORTED,
                      "Type 0 codec이 등록되지 않았습니다")
    encoded = found.value.codec.encode(body)
    if encoded.is_err:
        return encoded
    if len(encoded.value) != 12:
        return _error(ErrorCode.LINK_MESSAGE_LENGTH_INVALID, ErrorCategory.INTERNAL,
                      "canonical Type 0이 12 bytes가 아닙니다")
    return encoded


def build_type0_auth_signing_input(canonical_type0: bytes, fingerprint: bytes,
                                   timestamp: int) -> InternalResult[bytes]:
    """canonical Type 0 12B ‖ fingerprint 6B ‖ timestamp 4B big-endian = 22B."""

    if not isinstance(canonical_type0, bytes) or len(canonical_type0) != 12 or canonical_type0[:3] != b"\x00\x00\x0c":
        return _error(ErrorCode.LINK_INVALID_MESSAGE_FIELD, ErrorCategory.VALIDATION,
                      "canonical Type 0은 Type/Length를 포함한 12 bytes여야 합니다")
    if not isinstance(fingerprint, bytes) or len(fingerprint) != 6:
        return _error(ErrorCode.LINK_INVALID_MESSAGE_FIELD, ErrorCategory.VALIDATION,
                      "certificate fingerprint는 6 bytes여야 합니다")
    if (isinstance(timestamp, bool) or not isinstance(timestamp, int)
            or not 0 <= timestamp <= TYPE0_AUTH_TIMESTAMP_MAX):
        return _error(ErrorCode.LINK_INVALID_MESSAGE_FIELD, ErrorCategory.VALIDATION,
                      "timestamp가 unsigned 32-bit 범위를 벗어났습니다",
                      reason_code="TYPE0_AUTH_TIMESTAMP_OUT_OF_RANGE")
    return Ok(canonical_type0 + fingerprint + timestamp.to_bytes(4, "big"))


def timestamp_seconds_of(utc: TimePoint) -> int:
    """UTC 시각을 2000 epoch 초로 내림한다 (modular wrap 없음, 범위 검사는 호출자)."""

    return (utc.total_nanoseconds() // _NANOSECONDS_PER_SECOND) - TYPE1_TIMESTAMP_EPOCH_UTC_SECONDS


def freshness_delta_seconds(received_at: TimePoint, signed_timestamp: int) -> int:
    """`received_seconds - signed_timestamp`를 일반 정수로 계산한다 (2^32 wrap 금지)."""

    return timestamp_seconds_of(received_at) - int(signed_timestamp)


# --- 송신 builder --------------------------------------------------------------


def encode_type0_auth(request: Type0AuthEncodeRequest, signer, id_source,
                      message_registry, link_profile_registry
                      ) -> InternalResult[Type0AuthEncodedPacketSet]:
    """인증 Packet 두 건을 만든다. 실패 시 부분 결과를 반환하지 않는다."""

    if not isinstance(request, Type0AuthEncodeRequest):
        return _error(ErrorCode.INVALID_REQUEST, ErrorCategory.VALIDATION,
                      "Type0AuthEncodeRequest가 필요합니다")
    if request.link_id.value != TYPE0_AUTH_LINK_ID:
        return _error(ErrorCode.LINK_UNSUPPORTED_LINK_ID, ErrorCategory.VALIDATION,
                      "Type 0 인증 Packet은 Link ID 11만 허용합니다",
                      link_id=request.link_id.value)
    timestamp = request.timestamp
    if not 0 <= timestamp <= TYPE0_AUTH_TIMESTAMP_MAX:
        return _error(ErrorCode.LINK_INVALID_MESSAGE_FIELD, ErrorCategory.VALIDATION,
                      "송신 timestamp가 unsigned 32-bit 범위를 벗어났습니다",
                      reason_code="TYPE0_AUTH_TIMESTAMP_OUT_OF_RANGE")
    canonical = canonical_type0_bytes(request.type0, message_registry)
    if canonical.is_err:
        return canonical
    certificate = get_signer_certificate(signer)
    if certificate.is_err:
        return certificate
    fingerprint = certificate_fingerprint(certificate.value)
    if fingerprint.is_err:
        return fingerprint
    signing_input = build_type0_auth_signing_input(
        canonical.value, fingerprint.value, timestamp)
    if signing_input.is_err:
        return signing_input
    signed = sign_tbb_digest(signer, sha256_digest(signing_input.value))
    if signed.is_err:
        return signed
    _, signature = signed.value
    if len(signature) != TYPE0_AUTH_SIGNATURE_BYTES:
        return _error(ErrorCode.LINK_TBB_CRYPTO_PROVIDER_INVALID, ErrorCategory.INTERNAL,
                      "signer가 64 bytes P1363 서명을 반환하지 않았습니다")
    head = signature[:TYPE0_AUTH_FRAGMENT0_SIGNATURE_BYTES]
    tail = signature[TYPE0_AUTH_FRAGMENT0_SIGNATURE_BYTES:]
    fragment0 = ProjectType1AuthFragmentBody(fragment_number=0, signature_part=head)
    fragment1 = ProjectType1AuthFragmentBody(
        fragment_number=1,
        signature_part=tail,
        certificate_fingerprint=fingerprint.value,
        timestamp=timestamp,
    )
    first = build_packet(request.link_id, (request.type0, fragment0),
                         message_registry, link_profile_registry)
    if first.is_err:
        return first
    second = build_packet(request.link_id, (fragment1,),
                          message_registry, link_profile_registry)
    if second.is_err:
        return second
    if (len(first.value.packet) != TYPE0_AUTH_PACKET_BYTES
            or first.value.padding_size != 0
            or len(second.value.packet) != TYPE0_AUTH_PACKET_BYTES
            or second.value.padding_size != TYPE0_AUTH_FRAGMENT1_PADDING_BYTES):
        return _error(ErrorCode.LINK_PROFILE_MISMATCH, ErrorCategory.INTERNAL,
                      "인증 Packet 배치가 50B Message 영역·54B Packet과 다릅니다")
    packets = []
    for built in (first.value, second.value):
        packets.append(EncodedPacket(
            packet_id=id_source.new_packet_id(),
            link_id=request.link_id,
            packet=built.packet,
            message_types=built.message_types,
            padding_size=built.padding_size,
            crc=built.crc,
        ))
    return Ok(Type0AuthEncodedPacketSet(
        packets=tuple(packets),
        certificate_fingerprint=fingerprint.value,
        timestamp=timestamp,
        canonical_type0_sha256=hashlib.sha256(canonical.value).hexdigest(),
    ))


# --- 수신 assembler ------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class _Candidate:
    ref: Type0AuthCandidateRef
    profile_id: str
    type0: MediaAccessControlBody
    canonical_type0: bytes
    canonical_type0_sha256: str
    signature_head: bytes
    packet_id: PacketId
    frame_ordinal: int
    received_at: TimePoint
    channel_name: str
    clock_id: str
    mapping_generation: int
    rx_window_command_id: str


def classify_auth_packet(messages, padding_size: int):
    """Type 1을 포함한 Packet의 exact pattern을 판정한다.

    반환 `"FIRST"`(Type 0 12B + 조각 0 38B, padding 0), `"SECOND"`(조각 1 44B + padding 6),
    `None`(Type 1이 없어 인증 Packet이 아님), `"INVALID"`(Type 1이 있으나 pattern 위반).
    """

    if not any(message.message_type == 1 for message in messages):
        return None
    if (
        len(messages) == 2
        and messages[0].message_type == 0
        and messages[0].length == 12
        and messages[1].message_type == 1
        and messages[1].length == 38
        and messages[1].body.fragment_number == 0
        and padding_size == 0
    ):
        return "FIRST"
    if (
        len(messages) == 1
        and messages[0].message_type == 1
        and messages[0].length == 44
        and messages[0].body.fragment_number == 1
        and padding_size == TYPE0_AUTH_FRAGMENT1_PADDING_BYTES
    ):
        return "SECOND"
    return "INVALID"


class Type0AuthAssembler:
    """endpoint당 인증 candidate 최대 하나를 보관·조립·검증한다.

    candidate 생성 전에 receiver capability를 집행한다. capability가 없으면 Type 1 Packet은
    원자적으로 거부되고 candidate가 만들어지지 않는다.
    """

    __slots__ = ("_trust_store", "_capability", "_candidate", "_restart_epoch", "_next_sequence")

    def __init__(self, trust_store, *, restart_epoch: int = 0, next_sequence: int = 1) -> None:
        self._trust_store = trust_store
        self._capability: Type0AuthReceiverCapability | None = None
        self._candidate: _Candidate | None = None
        self._restart_epoch = restart_epoch
        self._next_sequence = next_sequence

    @property
    def restart_epoch(self) -> int:
        return self._restart_epoch

    @property
    def next_sequence(self) -> int:
        return self._next_sequence

    @property
    def capability(self) -> Type0AuthReceiverCapability | None:
        return self._capability

    @property
    def active_count(self) -> int:
        return 0 if self._candidate is None else 1

    def candidate_ref(self) -> Type0AuthCandidateRef | None:
        return None if self._candidate is None else self._candidate.ref

    def configure(self, capability: Type0AuthReceiverCapability | None) -> None:
        """capability를 설정·해제한다. 해제는 기존 candidate를 함께 폐기한다."""

        if capability is not None and not isinstance(capability, Type0AuthReceiverCapability):
            raise TypeError("Type0AuthReceiverCapability가 필요합니다")
        if capability != self._capability:
            self._candidate = None
        self._capability = capability

    def control(self, request: Type0AuthCandidateControlRequest
                ) -> InternalResult[Type0AuthCandidateControlResult]:
        if not isinstance(request, Type0AuthCandidateControlRequest):
            return _error(ErrorCode.INVALID_REQUEST, ErrorCategory.VALIDATION,
                          "Type0AuthCandidateControlRequest가 필요합니다")
        removed = False
        if self._candidate is not None and self._candidate.ref == request.candidate:
            self._candidate = None
            removed = True
        return Ok(Type0AuthCandidateControlResult(
            kind=request.kind,
            candidate=request.candidate,
            removed=removed,
            active_candidate_count=self.active_count,
        ))

    # --- 수신 ---

    def process(self, *, packet_id: PacketId, link_id: LinkId, received_at: TimePoint,
                rx_context: LinkRxContext | None, messages, padding_size: int,
                message_registry) -> InternalResult[Type0AuthRxResult]:
        pattern = classify_auth_packet(messages, padding_size)
        capability = self._capability
        if capability is None:
            return _reject(REJECT_CAPABILITY_INACTIVE,
                           "type0-auth receiver capability가 없어 Type 1 Packet을 거부합니다",
                           packet_id=packet_id)
        if pattern == "INVALID" or pattern is None:
            return _reject(REJECT_PATTERN_INVALID,
                           "Type 1 Packet이 인증 exact pattern과 다릅니다",
                           packet_id=packet_id)
        if link_id.value != TYPE0_AUTH_LINK_ID:
            return _reject(REJECT_WRONG_LINK, "인증 Packet은 Link ID 11에서만 받습니다",
                           packet_id=packet_id, link_id=link_id.value)
        if rx_context is None:
            return _reject(REJECT_RX_PROVENANCE_MISSING,
                           "RX-window provenance가 없어 인증 Packet을 거부합니다",
                           packet_id=packet_id)
        if (received_at.clock_domain is not ClockDomain.UTC
                or received_at.clock_id != rx_context.clock_id):
            return _reject(REJECT_CLOCK_DOMAIN,
                           "수신 시각의 clock domain/ID가 고정한 mapping과 다릅니다",
                           packet_id=packet_id)
        if pattern == "FIRST":
            return self._first(packet_id, received_at, rx_context, messages,
                               capability, message_registry)
        return self._second(packet_id, received_at, rx_context, messages[0].body,
                            capability, message_registry)

    def _first(self, packet_id, received_at, rx_context, messages, capability,
               message_registry):
        if rx_context.physical_channel.name != capability.upper_channel_name:
            return _reject(REJECT_WRONG_CHANNEL,
                           "첫 인증 Packet이 configured upper physical channel이 아닙니다",
                           packet_id=packet_id,
                           physical_channel=rx_context.physical_channel.name)
        if self._candidate is not None:
            # 새 조각 0·중복 조각 0은 기존 후보를 바꾸지 않는다.
            return _reject(REJECT_CANDIDATE_PENDING,
                           "pending candidate가 있어 새 조각 0을 거부합니다",
                           packet_id=packet_id)
        type0 = messages[0].body
        canonical = canonical_type0_bytes(type0, message_registry)
        if canonical.is_err:
            return _reject(FAILED_CANONICAL, "Type 0 canonical encode에 실패했습니다",
                           packet_id=packet_id)
        ref = Type0AuthCandidateRef(
            session_generation=capability.session_generation,
            restart_epoch=self._restart_epoch,
            sequence=self._next_sequence,
        )
        self._next_sequence += 1
        candidate = _Candidate(
            ref=ref,
            profile_id=capability.profile_id,
            type0=type0,
            canonical_type0=canonical.value,
            canonical_type0_sha256=hashlib.sha256(canonical.value).hexdigest(),
            signature_head=messages[1].body.signature_part,
            packet_id=packet_id,
            frame_ordinal=rx_context.frame_ordinal,
            received_at=received_at,
            channel_name=rx_context.physical_channel.name,
            clock_id=rx_context.clock_id,
            mapping_generation=rx_context.mapping_generation,
            rx_window_command_id=rx_context.rx_window_command_id,
        )
        self._candidate = candidate
        return Ok(self._result(Type0AuthRxStatus.CANDIDATE_CREATED, candidate,
                               packet_id, received_at, rx_context))

    def _second(self, packet_id, received_at, rx_context, fragment, capability,
                message_registry):
        candidate = self._candidate
        if candidate is None:
            return _reject(REJECT_NO_CANDIDATE, "pending candidate 없이 조각 1이 도착했습니다",
                           packet_id=packet_id)
        if (rx_context.physical_channel.name != candidate.channel_name
                or rx_context.physical_channel.name != capability.upper_channel_name):
            return _reject(REJECT_WRONG_CHANNEL,
                           "조각 1의 physical channel이 첫 Packet과 다릅니다",
                           packet_id=packet_id,
                           physical_channel=rx_context.physical_channel.name)
        if (rx_context.clock_id != candidate.clock_id
                or rx_context.mapping_generation != candidate.mapping_generation):
            # 결속이 깨졌다 — 서로 다른 mapping 세대의 frame 숫자를 비교하지 않는다.
            self._candidate = None
            return Ok(self._result(Type0AuthRxStatus.CANDIDATE_INVALIDATED, candidate,
                                   packet_id, received_at, rx_context,
                                   reason_code=INVALIDATED_MAPPING_CHANGED))
        if rx_context.frame_ordinal != candidate.frame_ordinal + 1:
            return _reject(REJECT_WRONG_FRAME, "조각 1이 frame N+1에서 수신되지 않았습니다",
                           packet_id=packet_id,
                           frame_ordinal=rx_context.frame_ordinal,
                           candidate_frame_ordinal=candidate.frame_ordinal)
        # 여기부터 정확한 N+1 조각 1과 candidate가 결속됐다. 실패는 candidate-terminal이다.
        self._candidate = None
        return Ok(self._verify(candidate, fragment, packet_id, received_at, rx_context,
                               capability))

    def _verify(self, candidate, fragment, packet_id, received_at, rx_context, capability):
        def failed(reason, error_code=None):
            return self._result(Type0AuthRxStatus.AUTH_FAILED, candidate, packet_id,
                                received_at, rx_context, reason_code=reason,
                                error_code=error_code)

        # 2. pending Type 0 Source ID == configured ROC
        if candidate.type0.source_id.value != capability.roc_station_id:
            return failed(FAILED_SOURCE_MISMATCH)
        fingerprint = fragment.certificate_fingerprint
        # 3. configured ROC expected fingerprint를 먼저 대조한다.
        if fingerprint != capability.expected_fingerprint:
            return failed(FAILED_FINGERPRINT_UNEXPECTED)
        signing_input = build_type0_auth_signing_input(
            candidate.canonical_type0, fingerprint, fragment.timestamp)
        if signing_input.is_err:
            return failed(FAILED_CANONICAL, signing_input.error.code)
        signature = candidate.signature_head + fragment.signature_part
        # 3·4. 조각 1 실제 수신 UTC에 승인된 인증서 → distinct public key 정확히 하나에서 성공.
        verified = verify_tbb_digest(
            self._trust_store,
            fingerprint,
            received_at,
            sha256_digest(signing_input.value),
            signature,
        )
        if verified.is_err:
            code = verified.error.code
            if code in _CERTIFICATE_ERROR_CODES:
                reason = FAILED_CERTIFICATE
            elif code in (ErrorCode.LINK_TBB_SIGNATURE_INVALID,
                          ErrorCode.LINK_TBB_CERTIFICATE_AMBIGUOUS):
                reason = FAILED_SIGNATURE
            else:
                reason = FAILED_CRYPTO_UNAVAILABLE
            return failed(reason, code)
        # 5. freshness — 일반 정수 산술, wrap 없음.
        delta = freshness_delta_seconds(received_at, fragment.timestamp)
        if not 0 <= delta <= TYPE0_AUTH_FRESHNESS_SECONDS:
            return failed(FAILED_FRESHNESS)
        return self._result(
            Type0AuthRxStatus.VERIFIED, candidate, packet_id, received_at, rx_context,
            verified_type0=candidate.type0,
            certificate_fingerprint=fingerprint,
            signed_timestamp=fragment.timestamp,
            freshness_delta_seconds=delta,
            distinct_key_successes=verified.value,
        )

    @staticmethod
    def _result(status, candidate: _Candidate, packet_id, received_at, rx_context, **extra):
        return Type0AuthRxResult(
            status=status,
            candidate=candidate.ref,
            profile_id=candidate.profile_id,
            packet_id=packet_id,
            received_at=received_at,
            frame_ordinal=rx_context.frame_ordinal,
            physical_channel_name=rx_context.physical_channel.name,
            clock_id=rx_context.clock_id,
            mapping_generation=rx_context.mapping_generation,
            rx_window_command_id=rx_context.rx_window_command_id,
            first_packet_id=candidate.packet_id,
            first_received_at=candidate.received_at,
            first_frame_ordinal=candidate.frame_ordinal,
            canonical_type0_sha256=candidate.canonical_type0_sha256,
            source_station_id=candidate.type0.source_id.value,
            **extra,
        )


__all__ = (
    "TYPE0_AUTH_FRESHNESS_SECONDS",
    "TYPE0_AUTH_PACKET_BYTES",
    "TYPE1_TIMESTAMP_EPOCH_UTC_SECONDS",
    "Type0AuthAssembler",
    "build_type0_auth_signing_input",
    "canonical_type0_bytes",
    "classify_auth_packet",
    "encode_type0_auth",
    "freshness_delta_seconds",
    "timestamp_seconds_of",
)
