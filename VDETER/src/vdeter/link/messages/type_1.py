"""VDETER 프로젝트 정의 Type 1 — Type 0 인증 조각 codec.

ITU-R M.2092-2 표준 Message가 아니다. 출처는 VDETER 프로젝트 정의 확장이며 application
Signed Segment Type 1과도 별개다. wire는 `Type 1B + Length 2B + Fragment 1B` header 뒤에
조각 0은 서명 앞 34 bytes(Length 38), 조각 1은 서명 뒤 30 bytes·fingerprint 6 bytes·
timestamp 4 bytes big-endian(Length 44)을 둔다. 다른 Length/Fragment 조합은 거부한다.

이 codec은 operational registry에 등록되지만 일반 encode allowlist에는 들어가지 않는다 —
인증 Packet은 Link-owned 인증 builder만 만든다.
"""

from ...common.contracts.message import (
    TYPE0_AUTH_FRAGMENT0_SIGNATURE_BYTES,
    TYPE0_AUTH_FRAGMENT1_SIGNATURE_BYTES,
    TYPE0_AUTH_FINGERPRINT_BYTES,
    ProjectType1AuthFragmentBody,
)
from ...common.errors import ErrorCode
from .codec_base import MessageCodecBase, MessageWireError, Reader, u8, u32

TYPE1_MESSAGE_TYPE = 1
TYPE1_FRAGMENT0_LENGTH = 4 + TYPE0_AUTH_FRAGMENT0_SIGNATURE_BYTES  # 38
TYPE1_FRAGMENT1_LENGTH = (
    4 + TYPE0_AUTH_FRAGMENT1_SIGNATURE_BYTES + TYPE0_AUTH_FINGERPRINT_BYTES + 4
)  # 44


def _encode(body: ProjectType1AuthFragmentBody) -> bytes:
    if body.fragment_number == 0:
        return u8(0) + body.signature_part
    return b"".join((
        u8(1),
        body.signature_part,
        body.certificate_fingerprint,
        u32(body.timestamp),
    ))


def _decode(reader: Reader) -> ProjectType1AuthFragmentBody:
    # Length는 base가 slice 전체 길이와 대조했다. 여기서는 Fragment와 Length 조합을 고정한다.
    declared = len(reader.data) + 3
    fragment = reader.uint(1)
    if fragment == 0 and declared == TYPE1_FRAGMENT0_LENGTH:
        return ProjectType1AuthFragmentBody(
            fragment_number=0,
            signature_part=reader.take(TYPE0_AUTH_FRAGMENT0_SIGNATURE_BYTES),
        )
    if fragment == 1 and declared == TYPE1_FRAGMENT1_LENGTH:
        return ProjectType1AuthFragmentBody(
            fragment_number=1,
            signature_part=reader.take(TYPE0_AUTH_FRAGMENT1_SIGNATURE_BYTES),
            certificate_fingerprint=reader.take(TYPE0_AUTH_FINGERPRINT_BYTES),
            timestamp=reader.uint(4),
        )
    raise MessageWireError(
        ErrorCode.LINK_MESSAGE_LENGTH_INVALID,
        "Type 1 Length/Fragment 조합이 38/0 또는 44/1이 아닙니다",
    )


class Type1Codec(MessageCodecBase):
    """프로젝트 정의 Type 1 인증 조각 codec (고정 길이 38 또는 44)."""

    __slots__ = ()

    def __init__(self) -> None:
        super().__init__(
            TYPE1_MESSAGE_TYPE,
            ProjectType1AuthFragmentBody,
            _encode,
            _decode,
            minimum_length=TYPE1_FRAGMENT0_LENGTH,
            maximum_length=TYPE1_FRAGMENT1_LENGTH,
        )

    def encode(self, message):
        encoded = super().encode(message)
        if encoded.is_err:
            return encoded
        expected = (
            TYPE1_FRAGMENT0_LENGTH
            if message.fragment_number == 0
            else TYPE1_FRAGMENT1_LENGTH
        )
        if len(encoded.value) != expected:
            return self._error(MessageWireError(
                ErrorCode.LINK_MESSAGE_LENGTH_INVALID,
                "Type 1 조각 길이가 고정값과 다릅니다",
            ))
        return encoded
