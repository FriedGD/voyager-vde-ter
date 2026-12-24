"""Type 0 인증 단계 1 — 프로젝트 정의 Type 1 wire/codec, registry, 서명 입력, Link-owned builder.

명세 9.1 `Type 1 codec`·`signing`·`freshness`(산술)·`command/routing` 행의 국소·계약 시험이다.
production codec·registry·Packet builder/parser·TBB signer를 그대로 쓴다.
"""

from __future__ import annotations

import hashlib
import unittest

from vdeter.common.contracts.link import (
    LinkDecodeRequest,
    LinkPacketEncodeRequest,
    Type0AuthEncodeRequest,
)
from vdeter.common.contracts.message import (
    MessageEncodeRequest,
    ProjectType1AuthFragmentBody,
)
from vdeter.common.errors import Correlation, ErrorCode
from vdeter.common.exceptions import InvalidValueError
from vdeter.common.identifiers import DeterministicIdSource, LinkId, PacketId, StationId
from vdeter.common.time import ClockDomain, TimePoint
from vdeter.link.data_plane import GENERAL_ENCODE_MESSAGE_TYPES, OWNED_BUILD_MESSAGE_TYPES
from vdeter.link.messages.builtins import build_message_registry
from vdeter.link.messages.registry import validate_message_registry_alignment
from vdeter.link.packet.crc import crc_bytes
from vdeter.link.packet.parser import parse_packet
from vdeter.link.tbb.crypto import P256_ORDER, sha256_digest, verify_with_certificate
from vdeter.link.type0_auth import (
    TYPE1_TIMESTAMP_EPOCH_UTC_SECONDS,
    build_type0_auth_signing_input,
    canonical_type0_bytes,
    freshness_delta_seconds,
)
from vdeter.profiles.link_phy import build_message_profile_registry
from vdeter.profiles.models import RegistryScope

from tests.support.type0_auth import (
    HAS_CRYPTO,
    ROC_STATION,
    frozen_registries,
    link_plane,
    make_signer,
    scenario_type0,
)

#: signer scalar 7·SI 235·limit 4·status 0·timestamp 812,345,678의 결정적 golden Packet.
GOLDEN_TIMESTAMP = 812_345_678
GOLDEN_PACKET0 = bytes.fromhex(
    "00000c0d3ed78e0000eb040001002600528aaf81f41278542fd26543062d3aa0092a1a65af86"
    "584c6483b53586b9cd346d9ae4b07b46"
)
GOLDEN_PACKET1 = bytes.fromhex(
    "01002c0104d17b1a12278d669c0a5a47b5b2b7d56ae2e1e17c1e4648627bbd6ddfa8399c43bf"
    "6e40306b694e5151515151518cc89763"
)
GOLDEN_FINGERPRINT = bytes.fromhex("399c43bf6e40")

#: 기존 13개 표준 Message entry의 출처 (ITU-R M.2092-2 02/2026). Type 1 추가로 바뀌면 안 된다.
STANDARD_LOCATIONS = {
    0: "Table 36", 4: "Table 37", 13: "Table 38", 20: "Table 42", 21: "Table 45",
    22: "Table 46", 74: "Table 49", 75: "Table 50", 76: "Table 51", 81: "§A4-4.9.13",
    90: "Table 39", 92: "Table 40", 93: "Table 41",
}


def _codec(message_type: int):
    messages, _ = frozen_registries()
    return messages.lookup(message_type).value.codec


class Type1CodecTest(unittest.TestCase):
    def setUp(self):
        self.codec = _codec(1)

    def test_fragment0_golden_38_bytes(self):
        body = ProjectType1AuthFragmentBody(0, bytes(range(34)))
        encoded = self.codec.encode(body).value
        self.assertEqual(38, len(encoded))
        self.assertEqual(b"\x01\x00\x26\x00" + bytes(range(34)), encoded)
        self.assertEqual(body, self.codec.decode(encoded).value)

    def test_fragment1_golden_44_bytes(self):
        body = ProjectType1AuthFragmentBody(
            1, bytes(range(30)), bytes.fromhex("a1a2a3a4a5a6"), 0x01020304)
        encoded = self.codec.encode(body).value
        self.assertEqual(44, len(encoded))
        self.assertEqual(
            b"\x01\x00\x2c\x01" + bytes(range(30)) + bytes.fromhex("a1a2a3a4a5a6")
            + b"\x01\x02\x03\x04",
            encoded,
        )
        self.assertEqual(body, self.codec.decode(encoded).value)

    def test_wrong_length_fragment_combinations_rejected(self):
        frag0 = b"\x01\x00\x26\x00" + bytes(34)
        frag1 = b"\x01\x00\x2c\x01" + bytes(40)
        cases = {
            "len38-frag1": b"\x01\x00\x26\x01" + bytes(34),
            "len44-frag0": b"\x01\x00\x2c\x00" + bytes(40),
            "frag2": b"\x01\x00\x26\x02" + bytes(34),
            "len39": b"\x01\x00\x27\x00" + bytes(35),
            "len43": b"\x01\x00\x2b\x01" + bytes(39),
            "len37": b"\x01\x00\x25\x00" + bytes(33),
            "len45": b"\x01\x00\x2d\x01" + bytes(41),
        }
        for name, raw in cases.items():
            with self.subTest(name):
                decoded = self.codec.decode(raw)
                self.assertTrue(decoded.is_err)
                self.assertEqual(ErrorCode.LINK_MESSAGE_LENGTH_INVALID, decoded.error.code)
        self.assertTrue(self.codec.decode(frag0).is_ok)
        self.assertTrue(self.codec.decode(frag1).is_ok)

    def test_truncated_and_extra_body_rejected(self):
        frag1 = b"\x01\x00\x2c\x01" + bytes(40)
        self.assertTrue(self.codec.decode(frag1[:-1]).is_err)  # Length와 slice 불일치
        self.assertTrue(self.codec.decode(frag1 + b"\x00").is_err)
        self.assertTrue(self.codec.decode(b"\x01\x00").is_err)

    def test_body_field_combinations_are_fixed(self):
        with self.assertRaises(InvalidValueError):
            ProjectType1AuthFragmentBody(0, bytes(33))
        with self.assertRaises(InvalidValueError):
            ProjectType1AuthFragmentBody(0, bytes(34), bytes(6), 0)
        with self.assertRaises(InvalidValueError):
            ProjectType1AuthFragmentBody(1, bytes(30), None, 0)
        with self.assertRaises(InvalidValueError):
            ProjectType1AuthFragmentBody(1, bytes(30), bytes(5), 0)
        with self.assertRaises(InvalidValueError):
            ProjectType1AuthFragmentBody(2, bytes(34))

    def test_timestamp_unsigned_32_bit_bounds(self):
        for value in (0, (1 << 32) - 1):
            body = ProjectType1AuthFragmentBody(1, bytes(30), bytes(6), value)
            encoded = self.codec.encode(body).value
            self.assertEqual(value, int.from_bytes(encoded[-4:], "big"))
        for value in (-1, 1 << 32):
            with self.subTest(value=value):
                with self.assertRaises(InvalidValueError):
                    ProjectType1AuthFragmentBody(1, bytes(30), bytes(6), value)


class Type1PacketPlacementTest(unittest.TestCase):
    """두 Packet의 Message 영역 50B, CRC 포함 54B, padding·CRC 오류."""

    def setUp(self):
        self.messages, self.links = frozen_registries()

    def _parse(self, packet: bytes):
        return parse_packet(LinkId(11), packet, self.messages, self.links)

    def test_golden_packets_have_exact_layout(self):
        self.assertEqual(54, len(GOLDEN_PACKET0))
        self.assertEqual(54, len(GOLDEN_PACKET1))
        self.assertEqual(crc_bytes(GOLDEN_PACKET0[:50]), GOLDEN_PACKET0[50:])
        self.assertEqual(crc_bytes(GOLDEN_PACKET1[:50]), GOLDEN_PACKET1[50:])
        self.assertEqual(b"\x00\x00\x0c", GOLDEN_PACKET0[:3])
        self.assertEqual(b"\x01\x00\x26\x00", GOLDEN_PACKET0[12:16])
        self.assertEqual(b"\x01\x00\x2c\x01", GOLDEN_PACKET1[:4])
        self.assertEqual(b"\x51" * 6, GOLDEN_PACKET1[44:50])
        first = self._parse(GOLDEN_PACKET0).value
        self.assertEqual((0, 1), tuple(item.message_type for item in first.messages))
        self.assertEqual(0, first.padding_size)
        second = self._parse(GOLDEN_PACKET1).value
        self.assertEqual((1,), tuple(item.message_type for item in second.messages))
        self.assertEqual(6, second.padding_size)

    def test_padding_and_crc_errors_rejected_atomically(self):
        region = bytearray(GOLDEN_PACKET1[:50])
        region[47] = 0x00
        bad_padding = bytes(region) + crc_bytes(bytes(region))
        self.assertEqual(ErrorCode.LINK_PADDING_INVALID, self._parse(bad_padding).error.code)
        bad_crc = GOLDEN_PACKET1[:50] + bytes(4)
        self.assertEqual(ErrorCode.LINK_CRC_MISMATCH, self._parse(bad_crc).error.code)
        short = GOLDEN_PACKET0[:53]
        self.assertEqual(ErrorCode.LINK_PACKET_LENGTH_INVALID, self._parse(short).error.code)


class Type1RegistryTest(unittest.TestCase):
    def test_type1_is_project_defined_and_standard_entries_unchanged(self):
        codecs = build_message_registry(RegistryScope.OPERATIONAL).value
        profiles = build_message_profile_registry(RegistryScope.OPERATIONAL, "stage1-link-0.5.3").value
        self.assertTrue(validate_message_registry_alignment(profiles, codecs).is_ok)
        entries = {entry.message_type: entry for entry in codecs.entries()}
        type1 = entries.pop(1)
        self.assertEqual("VDETER project-defined extension", type1.source.document)
        self.assertNotIn("M.2092", type1.source.document + type1.source.edition + type1.source.location)
        self.assertEqual("ProjectType1AuthFragmentBody", type1.dto_name)
        profile = {entry.message_type: entry for entry in profiles.entries()}[1]
        self.assertEqual(type1.source, profile.source)
        self.assertNotIn("M.2092", profile.name + profile.description)
        self.assertEqual(set(STANDARD_LOCATIONS), set(entries))
        for message_type, entry in entries.items():
            with self.subTest(message_type=message_type):
                self.assertEqual("ITU-R M.2092-2", entry.source.document)
                self.assertEqual("02/2026", entry.source.edition)
                self.assertEqual(STANDARD_LOCATIONS[message_type], entry.source.location)
                self.assertTrue(entry.codec_ref.startswith(
                    f"vdeter.link.messages.type_{message_type}.Type{message_type}Codec"))

    def test_registry_fingerprint_is_deterministic(self):
        first = build_message_registry(RegistryScope.OPERATIONAL).value.freeze().value
        second = build_message_registry(RegistryScope.OPERATIONAL).value.freeze().value
        self.assertEqual(first, second)
        self.assertEqual(14, first.entry_count)

    def test_type1_not_in_general_encode_allowlist(self):
        self.assertNotIn(1, GENERAL_ENCODE_MESSAGE_TYPES)
        self.assertNotIn(1, OWNED_BUILD_MESSAGE_TYPES)
        self.assertEqual(frozenset((0, 4, 13, 90)), GENERAL_ENCODE_MESSAGE_TYPES)


class Type0CanonicalTest(unittest.TestCase):
    def setUp(self):
        self.messages, _ = frozen_registries()
        self.codec = self.messages.lookup(0).value.codec

    def test_canonical_is_complete_12_byte_message(self):
        canonical = canonical_type0_bytes(scenario_type0(), self.messages).value
        self.assertEqual(12, len(canonical))
        self.assertEqual(b"\x00\x00\x0c", canonical[:3])
        self.assertEqual(ROC_STATION.to_bytes(4, "big"), canonical[3:7])
        self.assertEqual(bytes((0, 0, 235, 4, 0)), canonical[7:12])

    def test_encode_decode_round_trip_for_every_accepted_field_value(self):
        sources = (1, ROC_STATION, (1 << 32) - 1)
        checked = 0
        for source in sources:
            for interval in range(512):
                for limit in range(128):
                    for status in (0, 10, 20, 30):
                        raw = (b"\x00\x00\x0c" + source.to_bytes(4, "big") + b"\x00"
                               + interval.to_bytes(2, "big") + bytes((limit, status)))
                        decoded = self.codec.decode(raw)
                        self.assertTrue(decoded.is_ok, raw.hex())
                        self.assertEqual(raw, self.codec.encode(decoded.value).value)
                        checked += 1
        self.assertEqual(3 * 512 * 128 * 4, checked)

    def test_non_accepted_type0_inputs_are_rejected(self):
        base = b"\x00\x00\x0c" + ROC_STATION.to_bytes(4, "big")
        for raw in (
            base + b"\x01\x00\xeb\x04\x00",  # priority != 0
            base + b"\x00\x02\x00\x04\x00",  # SI 512
            base + b"\x00\x00\xeb\x80\x00",  # limit 128
            base + b"\x00\x00\xeb\x04\x05",  # system status 5
            b"\x00\x00\x0c\x00\x00\x00\x00\x00\x00\xeb\x04\x00",  # source 0
        ):
            with self.subTest(raw=raw.hex()):
                self.assertTrue(self.codec.decode(raw).is_err)


class SigningInputTest(unittest.TestCase):
    def test_exact_22_byte_order(self):
        canonical = bytes.fromhex("00000c0d3ed78e0000eb0400")
        fingerprint = bytes.fromhex("010203040506")
        signing = build_type0_auth_signing_input(canonical, fingerprint, 0x0A0B0C0D).value
        self.assertEqual(22, len(signing))
        self.assertEqual(canonical + fingerprint + bytes.fromhex("0a0b0c0d"), signing)

    def test_signing_input_rejects_wrong_shapes(self):
        canonical = bytes.fromhex("00000c0d3ed78e0000eb0400")
        fingerprint = bytes(6)
        self.assertTrue(build_type0_auth_signing_input(canonical[3:], fingerprint, 0).is_err)
        self.assertTrue(build_type0_auth_signing_input(canonical, bytes(5), 0).is_err)
        self.assertTrue(build_type0_auth_signing_input(canonical, fingerprint, -1).is_err)
        self.assertTrue(build_type0_auth_signing_input(canonical, fingerprint, 1 << 32).is_err)


class FreshnessArithmeticTest(unittest.TestCase):
    """signed timestamp와 수신 UTC 초의 일반 정수 차 (modular wrap 금지)."""

    @staticmethod
    def _utc(seconds_since_2000: int, nanos: int = 0) -> TimePoint:
        total = (TYPE1_TIMESTAMP_EPOCH_UTC_SECONDS + seconds_since_2000) * 1_000_000_000 + nanos
        return TimePoint.from_nanoseconds(total, ClockDomain.UTC, "utc")

    def test_delta_floors_received_time(self):
        self.assertEqual(0, freshness_delta_seconds(self._utc(1000, 999_999_999), 1000))
        self.assertEqual(60, freshness_delta_seconds(self._utc(1060, 500), 1000))
        self.assertEqual(61, freshness_delta_seconds(self._utc(1061), 1000))
        self.assertEqual(-1, freshness_delta_seconds(self._utc(999, 999_999_999), 1000))

    def test_no_modular_wrap(self):
        # signed timestamp가 uint32 최대값이고 수신이 그보다 앞서면 음수다 (wrap해 작은 양수가 되지 않는다).
        self.assertEqual(-((1 << 32) - 1 - 5), freshness_delta_seconds(self._utc(5), (1 << 32) - 1))
        self.assertGreater(freshness_delta_seconds(self._utc((1 << 32) + 3), 1), 60)


@unittest.skipUnless(HAS_CRYPTO, "optional cryptography extra is not installed")
class Type0AuthBuilderTest(unittest.TestCase):
    def setUp(self):
        self.signer, self.certificate, self.fingerprint = make_signer(7)
        self.plane = link_plane(signer=self.signer)

    def _encode(self, timestamp=GOLDEN_TIMESTAMP, body=None, link=11):
        return self.plane.encode_type0_auth(Type0AuthEncodeRequest(
            LinkId(link), body or scenario_type0(), timestamp, Correlation()))

    def test_golden_two_packets(self):
        result = self._encode().value
        self.assertEqual(GOLDEN_FINGERPRINT, self.fingerprint)
        self.assertEqual(GOLDEN_FINGERPRINT, result.certificate_fingerprint)
        self.assertEqual(GOLDEN_TIMESTAMP, result.timestamp)
        self.assertEqual(GOLDEN_PACKET0, result.packets[0].packet)
        self.assertEqual(GOLDEN_PACKET1, result.packets[1].packet)
        self.assertEqual((0, 1), result.packets[0].message_types)
        self.assertEqual((1,), result.packets[1].message_types)
        self.assertEqual((0, 6), (result.packets[0].padding_size, result.packets[1].padding_size))
        self.assertNotEqual(result.packets[0].packet_id, result.packets[1].packet_id)
        canonical = GOLDEN_PACKET0[:12]
        self.assertEqual(hashlib.sha256(canonical).hexdigest(), result.canonical_type0_sha256)

    def test_signature_is_p1363_low_s_over_exact_22_bytes(self):
        result = self._encode().value
        signature = result.packets[0].packet[16:50] + result.packets[1].packet[4:34]
        self.assertEqual(64, len(signature))
        r = int.from_bytes(signature[:32], "big")
        s = int.from_bytes(signature[32:], "big")
        self.assertTrue(1 <= r < P256_ORDER)
        self.assertTrue(1 <= s <= P256_ORDER // 2, "low-S")
        signing_input = GOLDEN_PACKET0[:12] + self.fingerprint + GOLDEN_TIMESTAMP.to_bytes(4, "big")
        self.assertTrue(verify_with_certificate(
            self.certificate, sha256_digest(signing_input), signature).value)
        # Packet CRC·padding·Type 1 header·raw slice 전체로는 검증되지 않는다.
        for wrong in (GOLDEN_PACKET0[3:12] + self.fingerprint + GOLDEN_TIMESTAMP.to_bytes(4, "big"),
                      GOLDEN_PACKET0[:50],
                      signing_input + GOLDEN_PACKET1[44:50]):
            self.assertFalse(verify_with_certificate(
                self.certificate, sha256_digest(wrong), signature).value)

    def test_der_signature_is_not_the_wire_form(self):
        from cryptography.hazmat.primitives.asymmetric import utils

        result = self._encode().value
        signature = result.packets[0].packet[16:50] + result.packets[1].packet[4:34]
        der = utils.encode_dss_signature(
            int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:], "big"))
        self.assertNotEqual(64, len(der))
        signing_input = GOLDEN_PACKET0[:12] + self.fingerprint + GOLDEN_TIMESTAMP.to_bytes(4, "big")
        self.assertFalse(verify_with_certificate(
            self.certificate, sha256_digest(signing_input), der).value)

    def test_builder_is_deterministic(self):
        first = self._encode().value
        second = link_plane(signer=self.signer, seed=9).encode_type0_auth(
            Type0AuthEncodeRequest(LinkId(11), scenario_type0(), GOLDEN_TIMESTAMP, Correlation())).value
        self.assertEqual([p.packet for p in first.packets], [p.packet for p in second.packets])

    def test_out_of_range_timestamp_is_not_encoded(self):
        for value in (-1, 1 << 32):
            with self.subTest(value=value):
                result = self._encode(timestamp=value)
                self.assertTrue(result.is_err)
                self.assertEqual("TYPE0_AUTH_TIMESTAMP_OUT_OF_RANGE",
                                 result.error.details.get("reason_code"))
        self.assertTrue(self._encode(timestamp=0).is_ok)
        self.assertTrue(self._encode(timestamp=(1 << 32) - 1).is_ok)

    def test_only_link_11(self):
        result = self._encode(link=17)
        self.assertTrue(result.is_err)
        self.assertEqual(ErrorCode.LINK_UNSUPPORTED_LINK_ID, result.error.code)

    def test_missing_signer_is_structured(self):
        plane = link_plane(signer=None)
        result = plane.encode_type0_auth(Type0AuthEncodeRequest(
            LinkId(11), scenario_type0(), GOLDEN_TIMESTAMP, Correlation()))
        self.assertEqual(ErrorCode.LINK_TBB_SIGNER_NOT_CONFIGURED, result.error.code)

    def test_general_encode_request_with_type1_body_rejected(self):
        body = ProjectType1AuthFragmentBody(0, bytes(34))
        result = self.plane.encode_packet(LinkPacketEncodeRequest(
            LinkId(11), (MessageEncodeRequest(body, Correlation()),), Correlation()))
        self.assertTrue(result.is_err)
        self.assertEqual(ErrorCode.LINK_MESSAGE_BUILD_PATH_REQUIRED, result.error.code)
        mixed = self.plane.encode_packet(LinkPacketEncodeRequest(
            LinkId(11),
            (MessageEncodeRequest(scenario_type0(), Correlation()),
             MessageEncodeRequest(body, Correlation())),
            Correlation()))
        self.assertEqual(ErrorCode.LINK_MESSAGE_BUILD_PATH_REQUIRED, mixed.error.code)


@unittest.skipUnless(HAS_CRYPTO, "optional cryptography extra is not installed")
class Type0AuthRouteBindingTest(unittest.TestCase):
    """builder는 route-aware Link wrapper와 sidecar에 ROC→broadcast로 결속된다."""

    def setUp(self):
        from vdeter.b210_system.routing import RouteAwareLinkPort, RouteSidecar

        self.signer, _, _ = make_signer(7)
        self.sidecar = RouteSidecar()
        self.port = RouteAwareLinkPort(
            link_plane(signer=self.signer), self.sidecar, roc_station_id=ROC_STATION)

    def test_two_packet_ids_bound_to_roc_broadcast(self):
        result = self.port.encode_type0_auth(Type0AuthEncodeRequest(
            LinkId(11), scenario_type0(), GOLDEN_TIMESTAMP, Correlation()))
        self.assertTrue(result.is_ok, result)
        for packet in result.value.packets:
            context = self.sidecar.lookup_packet(packet.packet_id.value).value
            self.assertEqual(ROC_STATION, context.source_station_id)
            self.assertEqual("BROADCAST", context.destination_kind)
            self.assertEqual("encode_type0_auth", context.method_kind)
        promoted = [item for item in self.sidecar.evidence() if item["kind"] == "route_call_promoted"]
        self.assertEqual(1, len(promoted))
        self.assertEqual(2, len(promoted[0]["promoted_ids"]))
        self.assertEqual(1, self.port.delegate_calls.get("encode_type0_auth"))

    def test_non_roc_source_rejected_before_delegate(self):
        result = self.port.encode_type0_auth(Type0AuthEncodeRequest(
            LinkId(11), scenario_type0(source=111_111_111), GOLDEN_TIMESTAMP, Correlation()))
        self.assertTrue(result.is_err)
        self.assertNotIn("encode_type0_auth", self.port.delegate_calls)
        self.assertEqual((), tuple(item for item in self.sidecar.evidence()
                                   if item["kind"] == "route_call_promoted"))


class Type1ProfileOffDecodeTest(unittest.TestCase):
    """capability가 없으면 Type 1 Packet은 부분 적용 없이 거부되고 candidate가 없다."""

    def test_type1_packet_rejected_without_capability(self):
        plane = link_plane()
        for packet in (GOLDEN_PACKET0, GOLDEN_PACKET1):
            decoded = plane.decode_packet(LinkDecodeRequest(
                PacketId(DeterministicIdSource(5).new_packet_id().value), LinkId(11),
                TimePoint.from_nanoseconds(10**18, ClockDomain.UTC, "utc"), packet))
            self.assertTrue(decoded.is_err)
            self.assertEqual("TYPE0_AUTH_CAPABILITY_INACTIVE",
                             decoded.error.details.get("reason_code"))
        self.assertEqual(0, plane.type0_auth_assembler.active_count)

    def test_plain_type0_decode_unchanged(self):
        from vdeter.link.packet.builder import build_packet

        messages, links = frozen_registries()
        built = build_packet(LinkId(11), (scenario_type0(),), messages, links).value
        plane = link_plane()
        decoded = plane.decode_packet(LinkDecodeRequest(
            DeterministicIdSource(6).new_packet_id(), LinkId(11),
            TimePoint.from_nanoseconds(10**18, ClockDomain.UTC, "utc"), built.packet)).value
        self.assertEqual(1, len(decoded.messages))
        self.assertEqual(scenario_type0(), decoded.messages[0].body)
        self.assertIsNone(decoded.type0_auth)
        self.assertEqual(StationId(ROC_STATION), decoded.messages[0].body.source_id)


if __name__ == "__main__":
    unittest.main()
