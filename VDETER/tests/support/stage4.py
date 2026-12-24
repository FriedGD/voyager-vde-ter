"""Stage 4 MAC 시험 fixture (`stage4_mac_baseline.md` §7).

고정 `TimeSource`, seed와 ID로 3-endpoint Software Radio scenario를 재현 가능하게 만든다.
배치 값(station ID·TBB control station·service area)과 profile 조립기는 production module
`vdeter.b210_system.deployment`의 것을 재사용하고, 여기서는 결정적 시험 기본값(고정 TBB 유효창·시험
fingerprint·Type 0 override·signer·trust store)만 주입한다. 인증서는 시험용 값이며 규범 값이 아니다.
"""

from __future__ import annotations

import datetime
import unittest
from dataclasses import dataclass, replace
from pathlib import Path

from vdeter.common.contracts.service import ServiceRole
from vdeter.common.identifiers import StationId
from vdeter.common.results import Ok
from vdeter.mac.deployment import (
    MacDeploymentProfile,
    Stage4TbbFixtureProfile,
    Type0OverrideProfile,
)
from vdeter.mac.tbb import TBB_START_TIME_EPOCH_SECONDS
from vdeter.b210_system.deployment import (
    MASS_A_STATION_ID,
    MASS_B_STATION_ID,
    MEMBER_STATION_IDS,
    ROC_STATION_ID,
    SERVICE_AREA,
    TBB_CONTROL_STATION_ID,
    build_deployment_profile,
    build_tbb_fixture,
)

try:  # optional cryptography extra
    from cryptography import x509  # noqa: F401

    HAS_CRYPTO = True
except Exception:  # pragma: no cover - optional dependency
    HAS_CRYPTO = False

#: 구성원 station ID(MASS_A/ROC/MASS_B, MEMBER_STATION_IDS)·TBB_CONTROL_STATION_ID·SERVICE_AREA는
#: production 배치 module `vdeter.b210_system.deployment`에서 import한 같은 객체다(위). 시험 전용 값은
#: 아래 고정 유효창·시험 fingerprint·Type 0 override·signer·trust store다.

#: 2000-01-01 이후 초. 아래 `RUN_START_UTC_NANOSECONDS`가 이 구간 안에 있다.
FIXTURE_START_TIME = 800_000_000
FIXTURE_VALIDITY_MINUTES = 60

#: 고정 시험 UTC. `valid_from` 직후의 분 경계다.
RUN_START_UTC_NANOSECONDS = (
    TBB_START_TIME_EPOCH_SECONDS + FIXTURE_START_TIME
) * 1_000_000_000
RUN_START_MONOTONIC_NANOSECONDS = 5_000_000_000

EXPECTED_CERTIFICATE_FINGERPRINT = bytes.fromhex("a1b2c3d4e5f6")


def tbb_fixture() -> Stage4TbbFixtureProfile:
    """결정적 시험 기본값(고정 start_time 800,000,000 s·60분)을 주입한 production TBB fixture."""
    return build_tbb_fixture(
        start_time=FIXTURE_START_TIME,
        validity=FIXTURE_VALIDITY_MINUTES,
        service_area=SERVICE_AREA,
    )


def deployment_profile(
    *,
    expected_fingerprint: bytes = EXPECTED_CERTIFICATE_FINGERPRINT,
    type0_override: Type0OverrideProfile | None = None,
    member_station_ids=MEMBER_STATION_IDS,
    roc_station_id: StationId = ROC_STATION_ID,
    tbb_control_station_id: int = TBB_CONTROL_STATION_ID,
    fixture: Stage4TbbFixtureProfile | None = None,
) -> MacDeploymentProfile:
    """시험 기본값(시험 fingerprint·`tbb_fixture()`)을 주입한 production 배치 profile."""
    return build_deployment_profile(
        expected_fingerprint=expected_fingerprint,
        tbb_fixture=fixture or tbb_fixture(),
        type0_override=type0_override,
        member_station_ids=member_station_ids,
        roc_station_id=roc_station_id,
        tbb_control_station_id=tbb_control_station_id,
    )


def default_type0_override() -> Type0OverrideProfile:
    return Type0OverrideProfile(selection_interval=235, short_data_limit=4, system_status=0)


@dataclass(frozen=True)
class ApprovedTbbTrustInjection:
    """승인 identity root를 쓰는 **시험 전용** 선택 주입 (Slice G2).

    담는 것은 **public certificate DER 하나**다 — private key를 읽지도 담지도 않는다.
    `find_approved_certificates`는 주어진 인증서 집합만 보고 fallback 탐색을 하지
    않는다(repo tree·다른 worktree·환경변수 재탐색 없음).

    `build_stage4_software_group(approved_trust=None)`이 기본값이며, 그 경로는 이
    class를 전혀 건드리지 않는다 — 기존 시험 동작은 의미상 불변이다.
    """

    #: 승인 identity root의 public certificate (DER). 호출자가 승인된 PEM에서 읽어 준다.
    certificate_der: bytes
    #: corpus manifest가 선언한 canonical TBB profile들. 수신 station의 allowlist에
    #: **덧붙인다** — 기존 group canonical 항목을 지우지 않는다.
    allowlist_profiles: tuple = ()
    #: allowlist·selection policy를 적용할 station ID. 비어 있으면 아무 endpoint도
    #: 바뀌지 않는다.
    receiver_station_ids: tuple = ()
    #: 수신 station의 TBB 선택 정책. `None`이면 그대로 둔다.
    selection_policy: object = None
    #: group clock의 시작 UTC. `None`이면 기존 `RUN_START_UTC_NANOSECONDS`다.
    run_start_utc_nanoseconds: int | None = None
    #: True면 software medium에서 **수신 station으로 들어오는 link를 제외**한다.
    #:
    #: 근거(실측): production `TbbAssembler._key`는
    #: `(source_id, control_station_id, bulletin_board_version)`이고 group canonical
    #: TBB의 version은 module 상수 `FIXTURE_BULLETIN_BOARD_VERSION = 1`이다. corpus A도
    #: version 1이므로 둘이 같은 candidate key를 써서 조립이 섞인다. `assembly.py`는
    #: 수정 금지 대상이고 이 상수는 주입 지점이 없으므로, 수신 station의 TBB 상태를
    #: frozen corpus만으로 만들려면 canonical 방송이 그 station에 닿지 않아야 한다.
    #: 경로를 **더하는** 것이 아니라 harness 매질 link를 **빼는** 선택이다.
    isolate_receiver_medium_links: bool = False


class _FingerprintFilteringTrustStore:
    """요청된 fingerprint와 **일치하는** 인증서만 돌려준다.

    production `verify_tbb_digest`는 store가 돌려준 인증서의 fingerprint가 요청과
    다르면 `LINK_TBB_FINGERPRINT_MISMATCH`로 거부한다. 따라서 여러 signer를 신뢰하려면
    store가 걸러야 한다 — 실제 trust store가 하는 일과 같다. 검증 로직은 건드리지
    않는다.
    """

    __slots__ = ("_certificates", "calls")

    def __init__(self, certificates) -> None:
        from vdeter.link.tbb.crypto import certificate_fingerprint

        indexed = []
        for item in certificates:
            computed = certificate_fingerprint(item.certificate_der)
            if computed.is_err:
                raise AssertionError(computed.error)
            indexed.append((computed.value, item))
        self._certificates = tuple(indexed)
        self.calls = []

    def find_approved_certificates(self, fingerprint, received_at):
        self.calls.append((fingerprint, received_at))
        return Ok(tuple(item for actual, item in self._certificates
                        if actual == fingerprint))


class _StaticTrustStore:
    """기대 fingerprint로 승인 certificate를 돌려주는 시험 trust store."""

    __slots__ = ("_certificates", "calls")

    def __init__(self, certificates) -> None:
        self._certificates = tuple(certificates)
        self.calls = []

    def find_approved_certificates(self, fingerprint, received_at):
        self.calls.append((fingerprint, received_at))
        return Ok(self._certificates)


class _EmptyTrustStore:
    __slots__ = ()

    def find_approved_certificates(self, fingerprint, received_at):
        return Ok(())


def build_test_signer():
    """P-256 시험 signer와 certificate DER, 그 fingerprint를 만든다."""

    if not HAS_CRYPTO:
        raise unittest.SkipTest("optional cryptography extra is not installed")
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    from vdeter.link.tbb.crypto import certificate_fingerprint, create_cryptography_tbb_signer

    key = ec.derive_private_key(7, ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "VDETER STAGE4 TEST")])
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(4)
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
    signer = create_cryptography_tbb_signer(private_der, certificate_der).value
    fingerprint = certificate_fingerprint(certificate_der).value
    return signer, certificate_der, fingerprint


def crypto_dependencies(signer, certificate_der, *, is_control: bool,
                        approved_certificate_der: bytes | None = None):
    """endpoint 하나의 Link crypto 의존.

    `approved_certificate_der`를 주지 않으면 **기존과 동일한** `_StaticTrustStore`
    하나짜리 store다. 주면 시험 signer와 승인 identity root를 함께 신뢰하되
    fingerprint로 걸러 돌려주는 store가 된다 — 승인 signer의 private key는 어디에도
    없으므로 이 endpoint가 승인 identity로 서명할 수는 없다(수신 검증 전용).
    """
    from vdeter.link.tbb.crypto import LinkCryptoDependencies, TrustedTbbCertificate

    if approved_certificate_der is None:
        trust = _StaticTrustStore((TrustedTbbCertificate("stage4", certificate_der),))
    else:
        trust = _FingerprintFilteringTrustStore((
            TrustedTbbCertificate("stage4", certificate_der),
            TrustedTbbCertificate("identity-root", approved_certificate_der),
        ))
    return LinkCryptoDependencies(
        tbb_signer=signer if is_control else None, tbb_trust_store=trust
    )


ROLE_BY_STATION = {
    MASS_A_STATION_ID.value: ServiceRole.SHIP,
    ROC_STATION_ID.value: ServiceRole.CONTROL,
    MASS_B_STATION_ID.value: ServiceRole.SHIP,
}


def _stage4_configuration(station_id: StationId, role: ServiceRole, endpoint_id: str):
    """동결 Stage 3 Software Radio 설정에서 Stage 4 endpoint 설정을 만든다."""

    from vdeter.config.loader import load_configuration

    root = Path(__file__).resolve().parents[2]
    name = (
        "radio_software_control.toml"
        if role is ServiceRole.CONTROL
        else "radio_software_ship.toml"
    )
    text = (root / "configs" / name).read_text(encoding="utf-8")
    original_endpoint = (
        "software-control" if role is ServiceRole.CONTROL else "software-ship"
    )
    original_station = 222222222 if role is ServiceRole.CONTROL else 111111111
    text = text.replace(f'id = "{original_endpoint}"', f'id = "{endpoint_id}"')
    text = text.replace(
        f"station_id = {original_station}", f"station_id = {station_id.value}"
    )
    loaded = load_configuration(text, "<stage4-test>")
    if loaded.is_err:
        raise AssertionError(loaded.error)
    return loaded.value


def build_stage4_software_group(
    *,
    monotonic_start_nanoseconds: int | None = None,
    observation_quantum_nanoseconds: int | None = None,
    with_type0: bool = True,
    type0_override: Type0OverrideProfile | None = None,
    with_test_payload_format: bool = False,
    random_source_factory=None,
    fixture: Stage4TbbFixtureProfile | None = None,
    approved_trust: "ApprovedTbbTrustInjection | None" = None,
):
    """결정적인 세 endpoint Software Radio group을 정식 시험에서 재사용한다.

    `approved_trust`는 Slice G2 전용 선택 주입이다. `None`(기본)이면 아래 어느 값도
    바뀌지 않는다 — trust store, clock 시작 시각, allowlist, selection policy가 모두
    종전과 같다.
    """

    from vdeter.common.events import RecordingInternalEventSink, RecordingServiceEventSink
    from vdeter.common.identifiers import DeterministicIdSource
    from vdeter.common.random_source import SeededRandomSource
    from vdeter.common.time import TestTimeSource
    from vdeter.profiles.models import RegistryScope
    from vdeter.radio.software import (
        SoftwareRadioAdapter,
        SoftwareRadioLink,
        SoftwareRadioMedium,
    )
    from vdeter.runtime.wiring import (
        EndpointDependencies,
        InternalEventBus,
        build_registries,
        build_stage4_group,
    )
    from vdeter.mac.tbb import LOWER_CHANNEL, UPPER_CHANNEL

    class _RegistryConfiguration:
        class endpoint:
            scope = RegistryScope.OPERATIONAL
            code_version = "stage4-test"

    registries = build_registries(_RegistryConfiguration())
    if registries.is_err:
        raise AssertionError(registries.error)
    selected_registries = registries.value
    if with_test_payload_format:
        from vdeter.presentation.registry import build_payload_format_registry

        payload_registry = build_payload_format_registry(
            RegistryScope.TEST, "stage4-test-payload"
        )
        if payload_registry.is_err:
            raise AssertionError(payload_registry.error)
        frozen = payload_registry.value.freeze()
        if frozen.is_err:
            raise AssertionError(frozen.error)
        selected_registries = replace(
            selected_registries, payload_format=payload_registry.value
        )
    run_start_utc = RUN_START_UTC_NANOSECONDS
    if approved_trust is not None and \
            approved_trust.run_start_utc_nanoseconds is not None:
        # corpus validity 창 안에서 돌려야 admission이 EXPIRED가 되지 않는다.
        run_start_utc = int(approved_trust.run_start_utc_nanoseconds)
    # 기존 time-source 주입 seam. 기본값을 주지 않으면 종전 상수 그대로이므로
    # 기존 시험의 결정성은 바뀌지 않는다. subprocess 경계 시험만 부모와 같은
    # OS monotonic 원점을 넘겨 §8.3 관측 축을 공유한다 — MAC scheduling은 여전히
    # 이 결정적 가상 시계가 소유한다.
    monotonic_start = (RUN_START_MONOTONIC_NANOSECONDS
                       if monotonic_start_nanoseconds is None
                       else int(monotonic_start_nanoseconds))
    clock_class = TestTimeSource
    if observation_quantum_nanoseconds is not None:
        # 관측 양자를 **선언하는** harness 시계. production launcher의
        # `_AnchoredSystemTimeSource`가 `utc_quantum_ns`로 자기 monotonic 내림
        # 폭을 알리는 것과 같은 방식이다(§8.3). `TestTimeSource`는 `__slots__`라
        # instance 속성을 추가할 수 없으므로 slot 하나만 더한 subclass를 쓴다.
        class _DeclaredQuantumTimeSource(TestTimeSource):
            __slots__ = ("utc_quantum_ns",)

        clock_class = _DeclaredQuantumTimeSource
    clock = clock_class(
        run_start_utc,
        monotonic_start,
        utc_clock_id="stage4-utc",
        monotonic_clock_id="stage4-monotonic",
    )
    if observation_quantum_nanoseconds is not None:
        clock.utc_quantum_ns = int(observation_quantum_nanoseconds)
    station_endpoint = {
        MASS_A_STATION_ID.value: "stage4-mass-a",
        ROC_STATION_ID.value: "stage4-roc",
        MASS_B_STATION_ID.value: "stage4-mass-b",
    }
    links = []
    for target in ("stage4-mass-a", "stage4-mass-b"):
        links.append(SoftwareRadioLink("stage4-roc", target, UPPER_CHANNEL, 0))
    for source in ("stage4-mass-a", "stage4-mass-b"):
        links.append(SoftwareRadioLink(source, "stage4-roc", LOWER_CHANNEL, 0))
    links.extend(
        (
            SoftwareRadioLink("stage4-mass-a", "stage4-mass-b", UPPER_CHANNEL, 0),
            SoftwareRadioLink("stage4-mass-b", "stage4-mass-a", UPPER_CHANNEL, 0),
        )
    )
    if approved_trust is not None and approved_trust.isolate_receiver_medium_links:
        isolated = {station_endpoint[int(value)]
                    for value in approved_trust.receiver_station_ids
                    if int(value) in station_endpoint}
        links = [link for link in links
                 if link.target_endpoint_id not in isolated]
    medium = SoftwareRadioMedium(tuple(links))
    signer, certificate_der, fingerprint = build_test_signer()
    descriptors = []
    crypto_by_station = {}
    for index, station_id in enumerate(MEMBER_STATION_IDS):
        role = ROLE_BY_STATION[station_id.value]
        endpoint_id = station_endpoint[station_id.value]
        configuration = _stage4_configuration(station_id, role, endpoint_id)
        internal = InternalEventBus(RecordingInternalEventSink())
        dependencies = EndpointDependencies(
            configuration=configuration,
            time_source=clock,
            random_source=(
                random_source_factory(index)
                if random_source_factory is not None
                else SeededRandomSource(500 + index)
            ),
            id_source=DeterministicIdSource(2000 + index),
            radio=SoftwareRadioAdapter(
                clock,
                DeterministicIdSource(1000 + index),
                internal,
                endpoint_id=endpoint_id,
                medium=medium,
            ),
            registries=selected_registries,
            internal_event_sink=internal,
            service_event_sink=RecordingServiceEventSink(),
        )
        selected_override = type0_override
        if selected_override is None and with_type0:
            selected_override = default_type0_override()
        deployment = deployment_profile(
            expected_fingerprint=fingerprint,
            type0_override=selected_override,
            fixture=fixture,
        )
        descriptors.append((dependencies, deployment))
        crypto_by_station[station_id.value] = crypto_dependencies(
            signer, certificate_der, is_control=role is ServiceRole.CONTROL,
            approved_certificate_der=(
                approved_trust.certificate_der
                if approved_trust is not None else None),
        )
    built = build_stage4_group(
        tuple(descriptors), crypto_by_station=crypto_by_station
    )
    if built.is_err:
        raise AssertionError(built.error)
    endpoints = built.value
    apply_approved_trust_allowlist(endpoints, approved_trust)
    return clock, endpoints


def apply_approved_trust_allowlist(endpoints, approved_trust) -> None:
    """수신 station의 allowlist에 corpus canonical 항목을 **덧붙이고** 선택 정책만
    바꾼다. group builder는 세 endpoint가 **같은** deployment일 때만 조립하므로
    (`validate_endpoint_group`) deployment 자체는 건드리지 않는다.

    stage4 group과 wideband group이 같은 규칙을 쓰도록 한 곳에 둔다.
    """
    if approved_trust is None or not approved_trust.receiver_station_ids:
        return
    wanted = {int(value) for value in approved_trust.receiver_station_ids}
    for endpoint in endpoints:
        station = endpoint.dependencies.configuration.endpoint.station_id.value
        if station not in wanted:
            continue
        coordinator = endpoint.stage4.mac.coordinator
        current = coordinator._profile
        # `MacRuntimeProfile`은 allowlist가 비어 있지 않으면 `canonical_tbb`가
        # 그 안에 있기를 요구한다(models.py의 불변식). 그래서 group canonical을
        # 맨 앞에 두고 corpus 항목을 덧붙인다 — 기존 항목을 지우지 않는다.
        merged = [current.canonical_tbb]
        seen = {current.canonical_tbb.canonical_tbb_fingerprint}
        for item in tuple(current.tbb_allowlist_profiles or ()) + tuple(
                approved_trust.allowlist_profiles):
            if item.canonical_tbb_fingerprint in seen:
                continue
            seen.add(item.canonical_tbb_fingerprint)
            merged.append(item)
        updates = {"tbb_allowlist_profiles": tuple(merged)}
        if approved_trust.selection_policy is not None:
            updates["tbb_selection_policy"] = approved_trust.selection_policy
        coordinator._profile = replace(current, **updates)


def drive_stage4_group(clock, endpoints, steps: int, step_nanoseconds: int = 160_000_000):
    """공유 clock과 세 endpoint dispatcher를 결정적 순서로 진행한다."""

    for _ in range(steps):
        clock.advance(step_nanoseconds)
        for endpoint in endpoints:
            endpoint.radio.process_due()
        for endpoint in endpoints:
            support = endpoint.stage4
            support.advance_clock()
            while support.has_due_timer():
                support.fire_due_timers()
            support.pump()


def start_stage4_group(clock, endpoints, acquisition_steps: int = 80, *,
                       stations_without_canonical_tbb=(), deliver_roc_type0=False):
    """세 endpoint를 RUNNING으로 올리고 canonical TBB/Type 0 획득까지 진행한다.

    `stations_without_canonical_tbb`는 Slice G2 전용 선택 인자다. 기본 `()`이면 세
    endpoint 모두 canonical TBB를 획득해야 하며 **기존 동작과 같다**. 값을 주면 그
    station은 획득 검사에서 제외한다 — `isolate_receiver_medium_links`로 canonical
    방송을 받지 않게 한 수신 station이 그 대상이며, 그 station의 TBB 상태는 frozen
    corpus가 production 수신 경로로 만든다.
    """

    from vdeter.common.contracts.service import ServiceStartRequest

    for endpoint in endpoints:
        configuration = endpoint.dependencies.configuration.endpoint
        started = endpoint.start(
            ServiceStartRequest(
                local_station_id=configuration.station_id, role=configuration.role
            )
        )
        if started.is_err:
            raise AssertionError(started.error)
        ready = endpoint.stage4.mac.begin_running()
        if ready.is_err:
            raise AssertionError(ready.error)
        endpoint.stage4.pump()
    drive_stage4_group(clock, endpoints, acquisition_steps)
    exempt = {int(value) for value in stations_without_canonical_tbb}
    missing = [
        endpoint.dependencies.configuration.endpoint.station_id.value
        for endpoint in endpoints
        if endpoint.stage4.mac.state.active_tbb is None
        and endpoint.dependencies.configuration.endpoint.station_id.value
        not in exempt
    ]
    if missing:
        raise AssertionError(
            f"canonical TBB acquisition did not complete: {missing}")
    if deliver_roc_type0:
        # MASS lease가 전제인 시험 전용 (정상 Type 0은 ROC만 보낸다, `deliver_roc_type0_to_members`).
        deliver_roc_type0_to_members(clock, endpoints)


def deliver_roc_type0_to_members(clock, endpoints) -> None:
    """시험 group 전용: ROC의 정상 Type 0을 MASS의 production 수신 경로로 전달한다.

    정상 자동 Type 0은 ROC만 보낸다(`DR-STAGE4-MAC-005`). ROC는 자기 TBB 활성 직후 첫 upper
    ASC에서 한 번 보내는데, 그 시점의 MASS는 아직 canonical TBB를 획득하지 못해 ASC를 듣지
    않으므로 시험 group의 MASS에는 lease가 생기지 않는다. MASS lease가 전제인 시험은 이 함수로
    ROC의 Link가 encode한 같은 Type 0 Packet을 각 MASS의 `_deliver_recovered`(production 수신
    경로)에 넣는다. 무선 전달·수신 시각만 시험이 대신하고, Link 복호·MAC 적용·lease 시작은
    production이다.
    """

    from vdeter.common.contracts.link import LinkPacketEncodeRequest
    from vdeter.common.contracts.message import MediaAccessControlBody, MessageEncodeRequest
    from vdeter.common.contracts.phy import (
        PhyRecoveryStatus,
        RecoveredPacket,
        RecoveredPacketSet,
    )
    from vdeter.common.errors import Correlation
    from vdeter.common.identifiers import LinkId

    roc = next(
        endpoint for endpoint in endpoints if endpoint.stage4.mac.coordinator.is_control
    )
    deployment = roc.stage4.mac.coordinator.deployment
    override = deployment.type0_override
    if override is None:
        raise AssertionError("ROC deployment에 Type 0 override가 없다")
    body = MediaAccessControlBody(
        source_id=deployment.roc_station_id,
        media_access_priority_level=0,
        random_access_selection_interval=override.selection_interval,
        short_data_message_limit=override.short_data_limit,
        system_status=override.system_status,
    )
    encoded = roc._link.encode_packet(
        LinkPacketEncodeRequest(
            link_id=LinkId(11),
            messages=(MessageEncodeRequest(body=body, correlation=Correlation()),),
            correlation=Correlation(),
        )
    )
    if encoded.is_err:
        raise AssertionError(encoded.error)
    for endpoint in endpoints:
        coordinator = endpoint.stage4.mac.coordinator
        if coordinator.is_control:
            continue
        channel = coordinator.profile.upper_channel
        received_at = clock.now_utc()
        recovered = RecoveredPacketSet(
            channel=channel,
            received_at=received_at,
            status=PhyRecoveryStatus.RECOVERED,
            packets=(
                RecoveredPacket(
                    packet_id=endpoint.dependencies.id_source.new_packet_id(),
                    link_id=LinkId(11),
                    channel=channel,
                    received_at=received_at,
                    packet=encoded.value.packet,
                ),
            ),
        )
        endpoint._deliver_recovered(recovered, stage4=endpoint.stage4)
        endpoint.stage4.pump()
        if coordinator.state.type0_lease is None:
            raise AssertionError(
                f"MASS {coordinator.local_station_id.value}가 ROC Type 0을 적용하지 않았다")
