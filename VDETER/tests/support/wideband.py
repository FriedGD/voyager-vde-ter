"""wideband 2-PC 통합 시험 fixture (`DR-STAGE6-MR-001` §13.2).

Stage 5 fixture와 같은 station/역할/서명 값 위에서, 정확히 두 개의 100 kHz Physical
Channel alias와 combined three-entry `phy_profile` registry를 사용하는 Software Radio
group을 재현 가능하게 만든다.
"""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path

from tests.support.stage4 import (
    MASS_A_STATION_ID,
    MASS_B_STATION_ID,
    MEMBER_STATION_IDS,
    ROC_STATION_ID,
    ROLE_BY_STATION,
    RUN_START_MONOTONIC_NANOSECONDS,
    RUN_START_UTC_NANOSECONDS,
    Type0OverrideProfile,
    build_test_signer,
    crypto_dependencies,
    apply_approved_trust_allowlist,
    default_type0_override,
    deployment_profile,
)
from vdeter.common.contracts.service import ServiceRole
from vdeter.common.events import RecordingInternalEventSink, RecordingServiceEventSink
from vdeter.common.identifiers import DeterministicIdSource, StationId
from vdeter.common.random_source import SeededRandomSource
from vdeter.common.time import TestTimeSource
from vdeter.config.loader import load_configuration
from vdeter.mac.tbb import WIDEBAND_LOWER_CHANNEL, WIDEBAND_UPPER_CHANNEL
from vdeter.presentation.registry import build_payload_format_registry
from vdeter.profiles.models import RegistryScope
from vdeter.profiles.payload_formats import STAGE5_PAYLOAD_CONTENT_VERSION
from vdeter.radio.software import (
    SoftwareRadioAdapter,
    SoftwareRadioLink,
    SoftwareRadioMedium,
)
from vdeter.runtime.wiring import (
    EndpointDependencies,
    InternalEventBus,
    build_registries,
    build_wideband_group,
)

VDETER_ROOT = Path(__file__).resolve().parents[2]

STATION_ENDPOINT_IDS = {
    MASS_A_STATION_ID.value: "wideband-ship-a",
    ROC_STATION_ID.value: "wideband-roc",
    MASS_B_STATION_ID.value: "wideband-ship-b",
}


class _RegistryConfiguration:
    class endpoint:
        scope = RegistryScope.OPERATIONAL
        code_version = "wideband-test"


def wideband_configuration(
    station_id: StationId, role: ServiceRole, endpoint_id: str, data_link_id: int
):
    """wideband Software config에서 endpoint 설정 snapshot을 만든다."""

    name = (
        "wideband_software_control.toml"
        if role is ServiceRole.CONTROL
        else "wideband_software_ship.toml"
    )
    text = (VDETER_ROOT / "configs" / name).read_text(encoding="utf-8")
    original_endpoint = (
        "wideband-software-control" if role is ServiceRole.CONTROL else "wideband-software-ship"
    )
    original_station = 222222222 if role is ServiceRole.CONTROL else 111111111
    text = text.replace(f'id = "{original_endpoint}"', f'id = "{endpoint_id}"')
    text = text.replace(
        f"station_id = {original_station}", f"station_id = {station_id.value}"
    )
    text = text.replace("data_link_id = 17", f"data_link_id = {data_link_id}")
    loaded = load_configuration(text, "<wideband-test>")
    if loaded.is_err:
        raise AssertionError(loaded.error)
    return loaded.value


def build_wideband_registries(payload_scope: RegistryScope = RegistryScope.TEST):
    """combined three-entry registry 묶음. payload registry scope만 선택 가능하다."""

    registries = build_registries(_RegistryConfiguration(), combined_phy=True)
    if registries.is_err:
        raise AssertionError(registries.error)
    selected = registries.value
    payload = build_payload_format_registry(payload_scope, STAGE5_PAYLOAD_CONTENT_VERSION)
    if payload.is_err:
        raise AssertionError(payload.error)
    frozen = payload.value.freeze()
    if frozen.is_err:
        raise AssertionError(frozen.error)
    return replace(selected, payload_format=payload.value)


def build_wideband_medium(*, peer_links: bool = False) -> SoftwareRadioMedium:
    """기본 link 집합은 종전과 **완전히 같다** (ROC↔두 ship, 4개).

    `peer_links=True`는 `SC-VDE-006-TYPE0-MAC` straight-line 전용 선택지다. 두 ship
    사이의 UPPER link 둘을 **추가**한다 — production route table이 MASS-A→MASS-B를
    child path C5로, MASS-B→MASS-A를 C6로 싣는 그 구간이다. 기존 호출자는 인자를
    주지 않으므로 link 집합이 바뀌지 않는다.
    """
    links = []
    for target in ("wideband-ship-a", "wideband-ship-b"):
        links.append(SoftwareRadioLink("wideband-roc", target, WIDEBAND_UPPER_CHANNEL, 0))
    for source in ("wideband-ship-a", "wideband-ship-b"):
        links.append(SoftwareRadioLink(source, "wideband-roc", WIDEBAND_LOWER_CHANNEL, 0))
    if peer_links:
        links.append(SoftwareRadioLink(
            "wideband-ship-a", "wideband-ship-b", WIDEBAND_UPPER_CHANNEL, 0))
        links.append(SoftwareRadioLink(
            "wideband-ship-b", "wideband-ship-a", WIDEBAND_UPPER_CHANNEL, 0))
    return SoftwareRadioMedium(tuple(links))


def build_wideband_software_group(
    *,
    data_link_id: int = 17,
    payload_scope: RegistryScope = RegistryScope.TEST,
    with_type0: bool = True,
    type0_override: Type0OverrideProfile | None = None,
    service_sink_factory=None,
    policy=None,
    registries=None,
    configuration_mutator=None,
    peer_links: bool = False,
    approved_trust=None,
    fixture=None,
    monotonic_start_nanoseconds: int | None = None,
    observation_quantum_nanoseconds: int | None = None,
):
    """결정적인 Ship A, Ship B, ROC wideband group을 만든다. 아직 시작하지 않은 상태다.

    아래 다섯 인자는 `SC-VDE-006-TYPE0-MAC` straight-line 전용 선택지다. 전부
    기본값이면 기존 호출자와 **완전히 같은** group이 나온다.

    - `peer_links`: 두 ship 사이 UPPER link 추가 (Type 0 공격 구간)
    - `approved_trust`: 승인 identity root의 **public** certificate와 corpus
      allowlist 주입. private key는 어디에도 없다 — 수신 검증 전용이다.
    - `fixture`: frozen corpus가 선언한 TBB fixture
    - `monotonic_start_nanoseconds`: §8.3 관측 축을 부모와 맞추기 위한 원점
    - `observation_quantum_nanoseconds`: 이 시계가 **선언하는** 관측 양자
    """

    registries = registries or build_wideband_registries(payload_scope)
    run_start_utc = RUN_START_UTC_NANOSECONDS
    if approved_trust is not None and \
            approved_trust.run_start_utc_nanoseconds is not None:
        # corpus 유효 구간 안에서 돌려야 admission이 EXPIRED가 되지 않는다.
        run_start_utc = int(approved_trust.run_start_utc_nanoseconds)
    monotonic_start = (RUN_START_MONOTONIC_NANOSECONDS
                       if monotonic_start_nanoseconds is None
                       else int(monotonic_start_nanoseconds))
    clock_class = TestTimeSource
    if observation_quantum_nanoseconds is not None:
        # 관측 양자를 **선언하는** harness 시계. production launcher의
        # `_AnchoredSystemTimeSource`가 `utc_quantum_ns`로 알리는 것과 같은
        # 방식이다 (§8.3). `TestTimeSource`는 `__slots__`라 slot 하나를 더한다.
        class _DeclaredQuantumTimeSource(TestTimeSource):
            __slots__ = ("utc_quantum_ns",)

        clock_class = _DeclaredQuantumTimeSource
    clock = clock_class(
        run_start_utc,
        monotonic_start,
        utc_clock_id="wideband-utc",
        monotonic_clock_id="wideband-monotonic",
    )
    if observation_quantum_nanoseconds is not None:
        clock.utc_quantum_ns = int(observation_quantum_nanoseconds)
    medium = build_wideband_medium(peer_links=peer_links)
    signer, certificate_der, fingerprint = build_test_signer()
    descriptors = []
    crypto_by_station = {}
    for index, station_id in enumerate(MEMBER_STATION_IDS):
        role = ROLE_BY_STATION[station_id.value]
        endpoint_id = STATION_ENDPOINT_IDS[station_id.value]
        configuration = wideband_configuration(station_id, role, endpoint_id, data_link_id)
        if configuration_mutator is not None:
            configuration = configuration_mutator(endpoint_id, configuration)
        internal = InternalEventBus(RecordingInternalEventSink())
        service_sink = (
            service_sink_factory(endpoint_id)
            if service_sink_factory is not None
            else RecordingServiceEventSink()
        )
        dependencies = EndpointDependencies(
            configuration=configuration,
            time_source=clock,
            random_source=SeededRandomSource(900 + index),
            id_source=DeterministicIdSource(6000 + index),
            radio=SoftwareRadioAdapter(
                clock,
                DeterministicIdSource(5000 + index),
                internal,
                endpoint_id=endpoint_id,
                medium=medium,
            ),
            registries=registries,
            internal_event_sink=internal,
            service_event_sink=service_sink,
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
            # 시험 signer와 승인 identity root를 **fingerprint로 걸러** 함께
            # 신뢰하는 기존 store를 그대로 쓴다. fingerprint를 무시하는 static
            # fallback을 만들지 않는다.
            approved_certificate_der=(approved_trust.certificate_der
                                      if approved_trust is not None else None),
        )
    built = build_wideband_group(
        tuple(descriptors), crypto_by_station=crypto_by_station, policy=policy
    )
    if built.is_err:
        raise AssertionError(built.error)
    group = built.value
    # 반환 형태는 종전과 같은 `Stage5Group`이다 — 기존 호출자가 바뀌지 않는다.
    apply_approved_trust_allowlist(group.endpoints, approved_trust)
    return clock, group


def build_wideband_descriptors(*, data_link_id: int = 17, with_type0: bool = True):
    """group 조립 없이 descriptor tuple만 만든다 (negative case 검증용)."""

    registries = build_wideband_registries(RegistryScope.TEST)
    clock = TestTimeSource(
        RUN_START_UTC_NANOSECONDS,
        RUN_START_MONOTONIC_NANOSECONDS,
        utc_clock_id="wideband-utc",
        monotonic_clock_id="wideband-monotonic",
    )
    medium = build_wideband_medium()
    signer, certificate_der, fingerprint = build_test_signer()
    descriptors = []
    crypto_by_station = {}
    for index, station_id in enumerate(MEMBER_STATION_IDS):
        role = ROLE_BY_STATION[station_id.value]
        endpoint_id = STATION_ENDPOINT_IDS[station_id.value]
        configuration = wideband_configuration(station_id, role, endpoint_id, data_link_id)
        internal = InternalEventBus(RecordingInternalEventSink())
        dependencies = EndpointDependencies(
            configuration=configuration,
            time_source=clock,
            random_source=SeededRandomSource(900 + index),
            id_source=DeterministicIdSource(6000 + index),
            radio=SoftwareRadioAdapter(
                clock,
                DeterministicIdSource(5000 + index),
                internal,
                endpoint_id=endpoint_id,
                medium=medium,
            ),
            registries=registries,
            internal_event_sink=internal,
            service_event_sink=RecordingServiceEventSink(),
        )
        override = default_type0_override() if with_type0 else None
        deployment = deployment_profile(
            expected_fingerprint=fingerprint, type0_override=override
        )
        descriptors.append((dependencies, deployment))
        crypto_by_station[station_id.value] = crypto_dependencies(
            signer, certificate_der, is_control=role is ServiceRole.CONTROL
        )
    return clock, tuple(descriptors), crypto_by_station
