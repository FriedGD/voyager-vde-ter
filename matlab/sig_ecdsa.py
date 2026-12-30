"""MATLAB에서 부르는 ECDSA 창구 (G1192 7.1.4: ECDSA, SHA-256, secp256r1).

서명은 IEEE P1363 고정 길이 형식(r || s, 32 B + 32 B = 64 B)으로 주고받는다 [M.2092 A4-4.15].
cryptography는 DER 형식을 쓰므로 여기서 바꿔 준다.
서명 nonce는 RFC 6979 결정적 방식이라 같은 키·같은 데이터면 서명이 같다(재현성).
이 파일을 고치면 MATLAB을 재시작해야 반영된다.
"""
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature, encode_dss_signature)

_CURVE = ec.SECP256R1()
_ALG = ec.ECDSA(hashes.SHA256(), deterministic_signing=True)


def keypair(secret):
    """비밀 스칼라(정수)로 키 쌍을 만든다. 반환: (비밀 스칼라 32 B, 공개 키 65 B 비압축)."""
    priv = ec.derive_private_key(int(secret), _CURVE)
    pub = priv.public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
    return priv.private_numbers().private_value.to_bytes(32, "big"), pub


def sign(priv32, data):
    """data에 서명한다. 반환: r || s 64 B."""
    priv = ec.derive_private_key(int.from_bytes(bytes(priv32), "big"), _CURVE)
    r, s = decode_dss_signature(priv.sign(bytes(data), _ALG))
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def verify(pub65, data, sig64):
    """서명이 맞으면 True. 서명 길이가 64 B가 아니거나 공개 키가 곡선 위에 없어도 False."""
    sig64 = bytes(sig64)
    if len(sig64) != 64:
        return False
    try:
        pub = ec.EllipticCurvePublicKey.from_encoded_point(_CURVE, bytes(pub65))
        der = encode_dss_signature(int.from_bytes(sig64[:32], "big"),
                                   int.from_bytes(sig64[32:], "big"))
        pub.verify(der, bytes(data), _ALG)
        return True
    except (InvalidSignature, ValueError):
        return False
