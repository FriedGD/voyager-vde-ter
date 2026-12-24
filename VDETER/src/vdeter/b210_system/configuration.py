"""Stage 7 additive schema v4 configuration loader (`stage7_b210_system_baseline.md` §15).

`ConfigurationLoader`와 private immutable `ResolvedConfiguration`이
schema v4를 전담한다. 이 loader는 frozen `load_configuration()`과
`RadioAdapterKind(...)`를 호출하거나 기존 `build_radio_adapter()`로 결과를 보내지
않는다. `build_b210_endpoint()`만 `ResolvedConfiguration`을 받을 수
있다.

- source schema v4의 top-level key 집합은 frozen v3 공통 table에
  `host_execution|stage7`을 더한 닫힌 집합이다.
- 공통 table은 v3와 같은 key·type·범위를 사용한다.
- `[radio]`와 그 하위 table은 §15의 Stage 7 규칙으로 대체한다.
- `REQUIRED_UNSET`은 exact serial, `host_execution` provisioning field와
  `[[radio.channels]].rx_gain_db`에만 쓸 수 있고 resolved object에는 placeholder가
  하나도 남을 수 없다.
"""

from __future__ import annotations

from dataclasses import dataclass

from ..common.contracts.radio import (
    SAMPLE_FORMAT_CF32LE,
    ClockReference,
    RadioB210StreamConfiguration,
    RadioChannelBinding,
    RadioChannelSetting,
    RadioConfiguration,
    RadioResourceLimits,
    RadioTimingConfiguration,
    RadioTimingProfile,
)
from ..common.contracts.service import ServiceRole
from ..common.errors import Details, ErrorCategory, ErrorCode, Layer
from ..common.exceptions import VdeterValidationError
from ..common.identifiers import LinkId, PhysicalChannel, StationId
from ..common.results import Ok, internal_error
from ..config.models import (
    EndpointConfig,
    IdSourceKind,
    LinkConfig,
    LoggingConfig,
    MacConfig,
    PhyConfig,
    RandomSourceKind,
    SecurityConfig,
    ServiceConfig,
    SourceSelection,
    TestScopeConfig,
    TimeSourceKind,
)
from ..profiles.models import RegistryScope
from .canonical_json import canonical_sha256, encode_canonical_json, sha256_hex
from .host_profiles import (
    HOST_PROFILES as _HOST_PROFILES,
    NOT_A_DC_ASSET,
    PI_POWERED_HUB_PROFILE,
    POWER_EXTERNAL_DC_ASSET,
    POWER_PI_BUS,
    POWER_POWERED_USB3_HUB_BUS,
    TRANSPORT_POWERED_USB3_HUB_5000M,
    USB_TRANSPORTS as _USB_TRANSPORTS,
)
from .host_profiles import profile as _host_profile
from .rf_profiles import OTA_PROFILE, rf_profile_for_lane_map

try:  # Python 3.11 이상
    import tomllib as _toml
except ModuleNotFoundError:  # pragma: no cover - 환경 의존
    _toml = None

# --- canonical literal (§3, §9, §10, §13, §15) --------------------------------

SOURCE_SCHEMA_VERSION = 4
SYSTEM_ADAPTER_KIND = "b210-stage7-affine"
HOST_PROFILE = "STAGE7_PI5_NATIVE_2XUSB3_1XUSB2_V1"
PI_POWER_PROFILE = "PI5_5V5A_HIGH_CURRENT"
#: additive host profile: the same Raspberry Pi 5 with all three
#: B210s on ONE self-powered USB3 hub (every link 5000M, hub bus power, no
#: per-B210 DC asset). The Pi profile above keeps its exact per-endpoint
#: transport/power rules; both are defined once in `host_profiles`.
HOST_PROFILE_PI_POWERED_HUB = PI_POWERED_HUB_PROFILE
HOST_PROFILE_TABLE = _HOST_PROFILES
#: powered-hub profile `usb_transport` / `external_power_asset` literals.
POWERED_USB3_HUB_TRANSPORT = TRANSPORT_POWERED_USB3_HUB_5000M
POWERED_USB3_HUB_BUS_POWER = POWER_POWERED_USB3_HUB_BUS
LANE_MAP_PROFILE = "STAGE7_C1_C6_TRIANGLE_V1"
PHY_FACADE = "STAGE7_DIAGNOSTIC_PHY_V1"
TIMING_STATUS_PROJECTION = "STAGE7_PUBLIC_UNAVAILABLE_PRIVATE_AFFINE_V1"
CLOCK_BRIDGE_PROFILE = "STAGE7_PI_HOST_AFFINE_TIME_V1"
CFO_PROFILE = "STAGE7_RAW_TONE_CFO_V1"
CFO_NUMERIC_PROFILE = "STAGE7_NUMPY_FFT3072_BINARY64_V1"
TBB_FIXTURE_ID = "VDETER_WIDEBAND_100_TBB_V3"
SOURCE_REGISTRY_FINGERPRINT = (
    "0a2b8cb8a72727bd54c05c5dd6e6ac5aeeec7a0b51f6ebe41a72bfa2482ae5d2"
)
FIXTURE_CLASSIFICATION = "USER_ACCEPTED_UNATTENUATED_FUNCTIONAL_CONDUCTED_V1"

FREQUENCY_TRANSLATION_HZ = 2_290_000_000
LOWER_LOGICAL_CENTER_HZ = 157_237_500
UPPER_LOGICAL_CENTER_HZ = 161_837_500
LOWER_RF_TUNE_HZ = 2_447_237_500
UPPER_RF_TUNE_HZ = 2_451_837_500
DEVICE_SAMPLE_RATE_HZ = 307_200
WAVEFORM_BANDWIDTH_HZ = 100_000
ANALOG_BANDWIDTH_HZ = 200_000
MASTER_CLOCK_RATE_HZ = 30_720_000

RUN_MODES = ("RF_OFF_QUALIFICATION", "GAIN_CALIBRATION", "OPERATIONAL")
ENDPOINT_IDS = ("MASS-A", "MASS-B", "ROC")
PATH_IDS = ("C1", "C2", "C3", "C4", "C5", "C6")
REQUIRED_UNSET = "REQUIRED_UNSET"

LOWER_CHANNEL_NAME = "VDETER_LOWER_100_TEST"
UPPER_CHANNEL_NAME = "VDETER_UPPER_100_TEST"
CANONICAL_CHANNEL_NAMES = (LOWER_CHANNEL_NAME, UPPER_CHANNEL_NAME)

#: canonical usb_transport values (single definition: host_profiles.USB_TRANSPORTS).
USB_TRANSPORTS = _USB_TRANSPORTS

#: §15 stage7 table의 exact 고정 정수 값.
FIXED_INTEGERS = {
    "frequency_translation_hz": FREQUENCY_TRANSLATION_HZ,
    "lower_rf_tune_hz": LOWER_RF_TUNE_HZ,
    "upper_rf_tune_hz": UPPER_RF_TUNE_HZ,
    "max_bridge_generations": 3,
    "host_time_min_observations": 8,
    "host_time_min_span_s": 2,
    "host_time_max_acquisition_s": 600,
    "host_time_observation_period_s": 1,
    "host_time_max_bracket_ns": 2_000_000,
    "host_time_tracking_period_s": 5,
    "rf_time_reference_max_gap_s": 5,
    "rf_time_loss_gap_s": 10,
    "active_command_horizon_s": 120,
    "cfo_accept_bound_hz": 1_800,
}

#: §15 stage7 table의 exact 고정 문자열 값. `lane_map_profile`은 RF 운용 프로필
#: 선택값이므로 여기서 빼고 `rf_profiles`의 두 표준 이름으로 따로 검증한다.
FIXED_STRINGS = {
    "phy_facade": PHY_FACADE,
    "timing_status_projection": TIMING_STATUS_PROJECTION,
    "clock_bridge_profile": CLOCK_BRIDGE_PROFILE,
    "cfo_profile": CFO_PROFILE,
    "cfo_numeric_profile": CFO_NUMERIC_PROFILE,
    "registry_fingerprint": SOURCE_REGISTRY_FINGERPRINT,
    "tbb_fixture_id": TBB_FIXTURE_ID,
}

# --- 닫힌 key 집합 (§15) -------------------------------------------------------

_TOP_LEVEL_KEYS = frozenset(
    {
        "schema_version",
        "endpoint",
        "service",
        "link",
        "mac",
        "phy",
        "radio",
        "logging",
        "sources",
        "security",
        "test",
        "host_execution",
        "stage7",
        # TBB 다중 version 선택 정책·allowlist (`DR-STAGE4-MAC-004` v0.3.14 §3.1).
        # **선택적 섹션**이다 — 없으면 기존 단일 fixture 동작이 그대로 유지된다.
        "tbb",
        # `SC-VDE-006-TBB-REPLAY` scenario overlay
        # (`three-scenario-rf-delivery-spec.md` §5.6.1). **선택적 섹션**이며 선언하면
        # fail-closed로 검증한다. 기존 `[tbb]` 검증 방식은 바꾸지 않는다.
        "scenario_tbb_replay",
        # `SC-VDE-006-TYPE0-MAC` scenario overlay
        # (`type0_mac_attack_rf_delivery_spec.md` v1.7 §7.3). **선택적 섹션**이며
        # 선언하면 fail-closed로 검증한다. 두 scenario overlay는 상호 배타적이다.
        "scenario_type0_mac",
        # `SC-VDE-TYPE0-AUTH` scenario overlay (Type 0 인증 기능 확인). **선택적 섹션**이며
        # 선언하면 fail-closed로 검증한다. 다른 두 scenario overlay와 상호 배타적이다.
        "scenario_type0_auth",
        # `SC-VDE-006-TYPE0-AUTH-DEFENSE` 방어 overlay. **선택적 섹션**이며
        # `[scenario_type0_mac]` 위에만 선언할 수 있다(MASS-A 인증 수신 기능 하나만 켠다).
        "scenario_type0_auth_defense",
    }
)

#: `[tbb]` 섹션 허용 key. unknown key는 기존대로 오류다.
_TBB_KEYS = frozenset({"selection_policy", "allowlist", "switch_offset_seconds"})
#: `[[tbb.allowlist]]` 항목 허용 key. fingerprint는 run 준비가 산출한 기대값이며
#: endpoint가 같은 파라미터로 board를 만들어 **대조**한다(불일치는 시작 거부).
_TBB_ENTRY_KEYS = frozenset({"bulletin_board_version", "start_time", "fingerprint"})
#: `[scenario_tbb_replay]` 섹션 허용 key (§5.6.1). 전부 필수이며 unknown key는 오류다.
_SCENARIO_TBB_REPLAY_KEYS = frozenset(
    {
        "profile_id",
        "scenario_id",
        "canonical_bringup_corpus_id",
        "corpus_manifest_relpath",
        "corpus_manifest_sha256",
        "allowed_tx_corpus_ids",
    }
)
#: scenario overlay가 허용하는 corpus ID 집합. 임의 문자열을 받지 않는다.
_SCENARIO_CORPUS_IDS = ("A", "B")
_RADIO_KEYS = frozenset(
    {
        "adapter",
        "device_selector",
        "clock_reference",
        "sample_format",
        "timing",
        "resource_limits",
        "b210_stream",
        "channels",
    }
)
_TIMING_KEYS = frozenset(
    {
        "profile",
        "clock_source",
        "time_source",
        "pps_source",
        "mapping_attempt_count",
        "mapping_valid_for_nanoseconds",
        "max_mapping_uncertainty_ns",
    }
)
_RESOURCE_LIMIT_KEYS = frozenset(
    {
        "tx_queue_max_count",
        "tx_queue_max_bytes",
        "rx_window_max_count",
        "rx_queue_max_count",
        "rx_queue_max_bytes",
        "stop_timeout_ns",
    }
)
_B210_STREAM_KEYS = frozenset({"master_clock_rate_hz", "cpu_format", "otw_format"})
#: v3 wideband channel key 집합에서 hardware key 네 개를 금지한 Stage 7 channel key.
_CHANNEL_KEYS = frozenset(
    {
        "name",
        "center_frequency_hz",
        "sample_rate_hz",
        "tx_gain_db",
        "rx_gain_db",
        "waveform_bandwidth_hz",
        "analog_bandwidth_hz",
        "tx_enabled",
        "rx_enabled",
    }
)
_FORBIDDEN_CHANNEL_KEYS = frozenset(
    {"tx_device_channel", "rx_device_channel", "tx_antenna", "rx_antenna"}
)
_HOST_EXECUTION_KEYS = (
    "profile",
    "provider_id",
    "provider_version",
    "host_os_id",
    "host_os_version",
    "host_machine_id",
    "pi_model_revision",
    "pi_power_profile",
    "usb_transport",
    "usb_physical_path",
    "external_power_asset",
    "environment_manifest_path",
    "environment_manifest_sha256",
)
#: host_execution에서 source template의 `REQUIRED_UNSET`을 허용하는 provisioning field.
_HOST_EXECUTION_PROVISIONING_KEYS = frozenset(
    {
        "host_os_id",
        "host_os_version",
        "host_machine_id",
        "pi_model_revision",
        "usb_transport",
        "usb_physical_path",
        "external_power_asset",
        "environment_manifest_path",
        "environment_manifest_sha256",
    }
)
_KEYS = (
    "run_mode",
    "lane_map_profile",
    "frequency_translation_hz",
    "lower_rf_tune_hz",
    "upper_rf_tune_hz",
    "phy_facade",
    "timing_status_projection",
    "clock_bridge_profile",
    "max_bridge_generations",
    "host_time_min_observations",
    "host_time_min_span_s",
    "host_time_max_acquisition_s",
    "host_time_observation_period_s",
    "host_time_max_bracket_ns",
    "host_time_tracking_period_s",
    "rf_time_reference_max_gap_s",
    "rf_time_loss_gap_s",
    "active_command_horizon_s",
    "cfo_profile",
    "cfo_numeric_profile",
    "cfo_accept_bound_hz",
    "deployment_manifest_relpath",
    "deployment_manifest_sha256",
    "registry_fingerprint",
    "tbb_fixture_id",
)
_COMMON_SECTION_KEYS = {
    "endpoint": frozenset({"id", "role", "station_id", "scope", "code_version"}),
    "service": frozenset({"max_payload_bytes", "max_concurrent_transfers"}),
    "link": frozenset({"supported_link_ids"}),
    # Stage 7의 data_link_id는 단일 data profile이 소유한다. endpoint file에는
    # 두지 않는다 (보수적 권장안; §11/§15).
    "mac": frozenset({"link_id", "tx_channel", "rx_channel", "transmit_lead_nanoseconds"}),
    "phy": frozenset({"sample_rate_hz"}),
    "logging": frozenset({"jsonl_enabled", "console_enabled"}),
    "sources": frozenset({"time", "random", "id", "seed"}),
    "security": frozenset({"private_key_ref", "certificate_ref", "trust_store_ref"}),
    "test": frozenset({"peer_station_id"}),
}
_REQUIRED_COMMON_SECTIONS = ("endpoint", "service", "link", "mac", "phy")
_DATA_PROFILE_KEYS = frozenset({"data_link_id"})

MAX_U63 = (1 << 63) - 1
MAX_U31 = (1 << 31) - 1

#: role별 (lower, upper)의 (tx_enabled, rx_enabled) canonical 방향 (§15).
_EXPECTED_DIRECTIONS = {
    ServiceRole.CONTROL: ((False, True), (True, False)),
    ServiceRole.SHIP: ((True, False), (True, True)),
}

# --- role별 canonical lane map (§5, §15.1) ------------------------------------

#: endpoint_id -> lane_index(0=RF_A,1=RF_B) -> {"tx_path","rx_path","tx_channel","rx_channel"}
CANONICAL_LANE_MAP = {
    "ROC": (
        {"tx_path": "C1", "rx_path": "C2", "tx_channel": UPPER_CHANNEL_NAME, "rx_channel": LOWER_CHANNEL_NAME},
        {"tx_path": "C3", "rx_path": "C4", "tx_channel": UPPER_CHANNEL_NAME, "rx_channel": LOWER_CHANNEL_NAME},
    ),
    "MASS-A": (
        {"tx_path": "C2", "rx_path": "C1", "tx_channel": LOWER_CHANNEL_NAME, "rx_channel": UPPER_CHANNEL_NAME},
        {"tx_path": "C5", "rx_path": "C6", "tx_channel": UPPER_CHANNEL_NAME, "rx_channel": UPPER_CHANNEL_NAME},
    ),
    "MASS-B": (
        {"tx_path": "C4", "rx_path": "C3", "tx_channel": LOWER_CHANNEL_NAME, "rx_channel": UPPER_CHANNEL_NAME},
        {"tx_path": "C6", "rx_path": "C5", "tx_channel": UPPER_CHANNEL_NAME, "rx_channel": UPPER_CHANNEL_NAME},
    ),
}

#: 무선(OTA) lane0의 물리 포트 표시. C1..C6 중 하나를 대표 케이블처럼 넣지 않는다.
OTA_RF_A_TX_PATH = "OTA_RF_A_TX"
OTA_RF_A_RX_PATH = "OTA_RF_A_RX"

#: §7 canonical role/station 표.
CANONICAL_ROLES = {
    "MASS-A": (ServiceRole.SHIP, 111_111_111),
    "MASS-B": (ServiceRole.SHIP, 333_333_333),
    "ROC": (ServiceRole.CONTROL, 222_222_222),
}


def _error(code: str, message: str, **details):
    return internal_error(
        Layer.RUNTIME,
        code,
        ErrorCategory.VALIDATION,
        message,
        details=Details.of(**details) if details else Details(),
    )


def _schema_error(message: str, **details):
    return _error(ErrorCode.CONFIG_SCHEMA_INVALID, message, **details)


def _semantic_error(message: str, **details):
    return _error(ErrorCode.CONFIG_SEMANTIC_INVALID, message, **details)


def _check_unknown(section: str, data: dict, allowed):
    unknown = sorted(set(data) - set(allowed))
    if unknown:
        return _error(
            ErrorCode.CONFIG_UNKNOWN_FIELD,
            f"[{section}]에 알 수 없는 field가 있습니다",
            section=section,
            unknown_fields=tuple(unknown),
        )
    return None


def _require_table(section: str, data: dict):
    content = data.get(section)
    if not isinstance(content, dict):
        return None, _schema_error(f"[{section}] table이 필수입니다", section=section)
    return content, None


def _require_key(section: str, data: dict, key: str):
    if key not in data:
        return _schema_error(
            f"[{section}]에 필수 field {key}가 없습니다", section=section, field=key
        )
    return None


def _int_value(section: str, key: str, value, low: int, high: int):
    if isinstance(value, bool) or not isinstance(value, int):
        return None, _schema_error(
            f"[{section}].{key}는 bool이 아닌 TOML integer여야 합니다", section=section, field=key
        )
    if not low <= value <= high:
        return None, _semantic_error(
            f"[{section}].{key} 범위 초과", section=section, field=key, value=value
        )
    return value, None


def _string_value(section: str, key: str, value):
    if not isinstance(value, str):
        return None, _schema_error(
            f"[{section}].{key}는 문자열이어야 합니다", section=section, field=key
        )
    return value, None


def _bool_value(section: str, key: str, value):
    if not isinstance(value, bool):
        return None, _schema_error(
            f"[{section}].{key}는 bool이어야 합니다", section=section, field=key
        )
    return value, None


def is_valid_run_id(value: object) -> bool:
    if not isinstance(value, str) or not 1 <= len(value) <= 64:
        return False
    allowed = "abcdefghijklmnopqrstuvwxyz0123456789._-"
    if value[0] not in "abcdefghijklmnopqrstuvwxyz0123456789":
        return False
    return all(character in allowed for character in value)


def is_valid_sha256(value: object) -> bool:
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(character in "0123456789abcdef" for character in value)
    )


def is_valid_relpath(value: object) -> bool:
    if not isinstance(value, str) or not value:
        return False
    if len(value.encode("utf-8")) > 256:
        return False
    if value.startswith("/") or "\\" in value or ":" in value:
        return False
    segments = value.split("/")
    return all(segment not in ("", ".", "..") for segment in segments)


def is_exact_serial(value: object) -> bool:
    if not isinstance(value, str) or not 1 <= len(value) <= 32:
        return False
    return (
        value.isascii()
        and value.isprintable()
        and not any(character.isspace() for character in value)
        and "," not in value
        and "=" not in value
    )


# --- resolved 구성 요소 --------------------------------------------------------


@dataclass(frozen=True, slots=True)
class HostExecutionPlan:
    """resolved `[host_execution]` (placeholder 0)."""

    profile: str
    provider_id: str
    provider_version: str
    host_os_id: str
    host_os_version: str
    host_machine_id: str
    pi_model_revision: str
    pi_power_profile: str
    usb_transport: str
    usb_physical_path: str
    external_power_asset: str
    environment_manifest_path: str
    environment_manifest_sha256: str

    def as_json_value(self) -> dict:
        return {key: getattr(self, key) for key in _HOST_EXECUTION_KEYS}


@dataclass(frozen=True, slots=True)
class LaneBinding:
    """한 physical lane(RF_A/RF_B)의 canonical 결선."""

    lane_index: int
    lane_id: str
    tx_path: str
    rx_path: str
    tx_channel: str
    rx_channel: str
    tx_antenna: str
    rx_antenna: str

    def as_json_value(self) -> dict:
        return {
            "lane_index": self.lane_index,
            "lane_id": self.lane_id,
            "tx_path": self.tx_path,
            "rx_path": self.rx_path,
            "tx_channel": self.tx_channel,
            "rx_channel": self.rx_channel,
            "tx_antenna": self.tx_antenna,
            "rx_antenna": self.rx_antenna,
        }


@dataclass(frozen=True, slots=True)
class TimePlan:
    """resolved `[stage7]` 시간·CFO parameter."""

    clock_bridge_profile: str
    max_bridge_generations: int
    host_time_min_observations: int
    host_time_min_span_s: int
    host_time_max_acquisition_s: int
    host_time_observation_period_s: int
    host_time_max_bracket_ns: int
    host_time_tracking_period_s: int
    rf_time_reference_max_gap_s: int
    rf_time_loss_gap_s: int
    active_command_horizon_s: int
    cfo_profile: str
    cfo_numeric_profile: str
    cfo_accept_bound_hz: int

    def as_json_value(self) -> dict:
        return {name: getattr(self, name) for name in self.__slots__}


@dataclass(frozen=True, slots=True)
class OperationalGainInput:
    """OPERATIONAL run에 결속하는 signed gain artifact 입력 (§9.2)."""

    endpoint_common_rx_gain_db: int
    source_gain_artifact_sha256: str

    def __post_init__(self) -> None:
        # 정수 dB 0..75만 받는다 (§9.2 v0.8.16 탐색 상한 75 dB). 동축의 3 dB step 계약은 RF 프로필을
        # 아는 loader(`ConfigurationLoader`)가 그대로 강제한다 — 무선(OTA)은 운영자 preset
        # (45/45/41)이 1 dB 단위라 입력 타입 단계에서는 step을 묶지 않는다.
        # 소수 gain은 여기서 거부되며 조용히 반올림되지 않는다.
        if (
            isinstance(self.endpoint_common_rx_gain_db, bool)
            or not isinstance(self.endpoint_common_rx_gain_db, int)
            or not 0 <= self.endpoint_common_rx_gain_db <= 75
        ):
            raise VdeterValidationError(
                "endpoint_common_rx_gain_db: 0..75 dB 정수여야 합니다"
            )
        if not is_valid_sha256(self.source_gain_artifact_sha256):
            raise VdeterValidationError("source_gain_artifact_sha256: sha256이 아닙니다")


@dataclass(frozen=True, slots=True)
class ResolvedConfiguration:
    """run별 immutable endpoint resolved config (§15).

    TEST controller/scenario plan은 이 object의 field가 아니다. common endpoint
    projection의 `schema_version`은 frozen constructor가 허용하는 `3`이지만
    `source_schema_version=4`와 Stage 7 fingerprint를 함께 보존하며 v3
    loader/group으로 재입력하지 않는다.
    """

    source_schema_version: int
    run_id: str
    run_mode: str
    endpoint_id: str
    b210_serial: str
    endpoint: EndpointConfig
    radio: RadioConfiguration
    host_execution: HostExecutionPlan
    time_plan: TimePlan
    lane_map_profile: str
    #: 동축은 RF_A·RF_B 두 개, 무선(OTA)은 lane0 하나.
    lanes: tuple[LaneBinding, ...]
    frequency_translation_hz: int
    lower_rf_tune_hz: int
    upper_rf_tune_hz: int
    data_link_id: int
    phy_facade: str
    timing_status_projection: str
    deployment_manifest_relpath: str
    deployment_manifest_sha256: str
    registry_fingerprint: str
    tbb_fixture_id: str
    endpoint_common_rx_gain_db: int
    source_gain_artifact_sha256: str | None
    source_sha256: str
    source_path: str
    data_profile_sha256: str
    resolved_canonical_bytes: bytes
    resolved_sha256: str
    #: `[tbb] selection_policy`. 선언이 없으면 fail-closed 기본값 `start_time` (`TBB-C16`).
    tbb_selection_policy: str = "start_time"
    #: `[[tbb.allowlist]]` 항목들(version·start_time·fingerprint). 비어 있으면 단일
    #: canonical fixture만 수용한다 (`TBB-C04`). wildcard는 없다.
    tbb_allowlist: tuple[dict, ...] = ()
    #: `[tbb] switch_offset_seconds`. 0이면 A→B 전환 계획이 없다 (`TBB-C59`).
    tbb_switch_offset_seconds: int = 0
    #: `[scenario_tbb_replay]` resolved 값 (동결 명세 §5.6.1). 선언이 없으면 전부
    #: 비어 있고 기존 동작이 유지된다 — 빈 `scenario_profile_id`가 "overlay 없음"이다.
    scenario_profile_id: str = ""
    scenario_id: str = ""
    scenario_canonical_bringup_corpus_id: str = ""
    scenario_corpus_manifest_relpath: str = ""
    scenario_corpus_manifest_sha256: str = ""
    #: 이 endpoint가 송신할 수 있는 corpus ID. MASS-A는 빈 tuple이다.
    scenario_allowed_tx_corpus_ids: tuple[str, ...] = ()
    #: `[scenario_type0_mac]` resolved 값 (Type 0 명세 v1.7 §7.3). 선언이 없으면
    #: 전부 비어 있고 기존 동작이 유지된다 — 빈 `type0_profile_id`가 "overlay 없음"이다.
    type0_profile_id: str = ""
    type0_scenario_id: str = ""
    type0_endpoint_role: str = ""
    type0_canonical_bringup_corpus_id: str = ""
    type0_tbb_manifest_relpath: str = ""
    type0_tbb_manifest_sha256: str = ""
    type0_wire_source_station_id: int = 0
    type0_victim_endpoint_id: str = ""
    #: 네 공격 variant 행(변경 불가 순서). 각 항목은 profile 고정 조합과
    #: trusted expected packet SHA-256을 담는다.
    type0_attack_variants: tuple[dict, ...] = ()
    #: `[scenario_type0_auth]` resolved 값 (Type 0 인증 기능). 선언이 없으면 전부
    #: 비어 있고 기존 동작이 유지된다 — 빈 `type0_auth_profile_id`가 "overlay 없음"이다.
    type0_auth_profile_id: str = ""
    type0_auth_scenario_id: str = ""
    type0_auth_endpoint_role: str = ""
    type0_auth_tbb_manifest_relpath: str = ""
    type0_auth_tbb_manifest_sha256: str = ""
    type0_auth_roc_station_id: int = 0
    type0_auth_receiver_endpoint_id: str = ""
    #: `(selection_interval, short_data_limit, system_status)` 고정 vector. priority는 0이다.
    type0_auth_vector: tuple[int, ...] = ()
    #: `[scenario_type0_auth_defense]` resolved 값. 선언이 없으면 전부 비어 있고 기존
    #: 동작이 유지된다 — 빈 `type0_defense_profile_id`가 "overlay 없음"이다.
    type0_defense_profile_id: str = ""
    type0_defense_scenario_id: str = ""
    type0_defense_endpoint_role: str = ""
    type0_defense_receiver_endpoint_id: str = ""
    type0_defense_roc_station_id: int = 0

    @property
    def active_lanes(self) -> tuple[int, ...]:
        """선택된 RF 운용 프로필의 활성 lane (canonical JSON에는 싣지 않는다)."""
        return rf_profile_for_lane_map(self.lane_map_profile).active_lanes

    def rf_tune_for_channel(self, channel_name: str) -> int:
        if channel_name == LOWER_CHANNEL_NAME:
            return self.lower_rf_tune_hz
        if channel_name == UPPER_CHANNEL_NAME:
            return self.upper_rf_tune_hz
        raise VdeterValidationError(f"알 수 없는 logical channel: {channel_name}")


def _resolved_json_value(
    *,
    run_id: str,
    run_mode: str,
    endpoint_id: str,
    b210_serial: str,
    endpoint: EndpointConfig,
    radio: RadioConfiguration,
    host_execution: HostExecutionPlan,
    time_plan: TimePlan,
    lane_map_profile: str,
    lanes,
    data_link_id: int,
    deployment_manifest_relpath: str,
    deployment_manifest_sha256: str,
    endpoint_common_rx_gain_db: int,
    source_gain_artifact_sha256,
    source_sha256: str,
    data_profile_sha256: str,
) -> dict:
    channels = []
    for setting, binding in zip(radio.channels, radio.channel_bindings):
        channels.append(
            {
                "name": setting.channel.name,
                "center_frequency_hz": setting.center_frequency_hz,
                "sample_rate_hz": setting.sample_rate_hz,
                "tx_gain_db": setting.tx_gain_db,
                "rx_gain_db": setting.rx_gain_db,
                "waveform_bandwidth_hz": binding.waveform_bandwidth_hz,
                "analog_bandwidth_hz": binding.analog_bandwidth_hz,
                "tx_enabled": binding.tx_enabled,
                "rx_enabled": binding.rx_enabled,
            }
        )
    return {
        "resolved_type": "STAGE7_RESOLVED_ENDPOINT_CONFIG_V1",
        "source_schema_version": SOURCE_SCHEMA_VERSION,
        "run_id": run_id,
        "run_mode": run_mode,
        "endpoint_id": endpoint_id,
        "b210_serial": b210_serial,
        "role": endpoint.role.value,
        "station_id": endpoint.station_id.value,
        "scope": endpoint.scope.value,
        "code_version": endpoint.code_version,
        "service": {
            "max_payload_bytes": endpoint.service.max_payload_bytes,
            "max_concurrent_transfers": endpoint.service.max_concurrent_transfers,
        },
        "link": {
            "supported_link_ids": [item.value for item in endpoint.link.supported_link_ids]
        },
        "mac": {
            "link_id": endpoint.mac.link_id.value,
            "tx_channel": endpoint.mac.tx_channel.name,
            "rx_channel": endpoint.mac.rx_channel.name,
            "transmit_lead_nanoseconds": endpoint.mac.transmit_lead_nanoseconds,
            "data_link_id": endpoint.mac.data_link_id.value,
        },
        "phy": {"sample_rate_hz": endpoint.phy.sample_rate_hz},
        "sources": {
            "time": endpoint.sources.time.value,
            "random": endpoint.sources.random.value,
            "id": endpoint.sources.id.value,
            "seed": endpoint.sources.seed,
        },
        "logging": {
            "jsonl_enabled": endpoint.logging.jsonl_enabled,
            "console_enabled": endpoint.logging.console_enabled,
        },
        "security": {
            "private_key_ref": endpoint.security.private_key_ref,
            "certificate_ref": endpoint.security.certificate_ref,
            "trust_store_ref": endpoint.security.trust_store_ref,
        },
        "radio": {
            "adapter": radio.adapter_kind,
            "device_selector": radio.device_selector,
            "clock_reference": radio.clock_reference.value,
            "sample_format": radio.sample_format,
            "channels": channels,
        },
        "host_execution": host_execution.as_json_value(),
        "stage7": {
            "run_mode": run_mode,
            "lane_map_profile": lane_map_profile,
            "frequency_translation_hz": FREQUENCY_TRANSLATION_HZ,
            "lower_rf_tune_hz": LOWER_RF_TUNE_HZ,
            "upper_rf_tune_hz": UPPER_RF_TUNE_HZ,
            "phy_facade": PHY_FACADE,
            "timing_status_projection": TIMING_STATUS_PROJECTION,
            "deployment_manifest_relpath": deployment_manifest_relpath,
            "deployment_manifest_sha256": deployment_manifest_sha256,
            "registry_fingerprint": SOURCE_REGISTRY_FINGERPRINT,
            "tbb_fixture_id": TBB_FIXTURE_ID,
            **time_plan.as_json_value(),
        },
        "lanes": [lane.as_json_value() for lane in lanes],
        "data_link_id": data_link_id,
        "endpoint_common_rx_gain_db": endpoint_common_rx_gain_db,
        "source_gain_artifact_sha256": source_gain_artifact_sha256,
        "source_sha256": source_sha256,
        "data_profile_sha256": data_profile_sha256,
    }


def load_data_profile(text: str):
    """단일 `data-profile.toml`을 해석한다. `data_link_id`는 17 또는 19만 허용한다."""

    if _toml is None:  # pragma: no cover - 환경 의존
        return _error(ErrorCode.CONFIG_PARSE_FAILED, "TOML parser가 없습니다")
    try:
        data = _toml.loads(text)
    except Exception as error:  # noqa: BLE001
        return _error(ErrorCode.CONFIG_PARSE_FAILED, f"TOML parse 실패: {error}")
    unknown = _check_unknown("<data-profile>", data, _DATA_PROFILE_KEYS)
    if unknown is not None:
        return unknown
    missing = _require_key("<data-profile>", data, "data_link_id")
    if missing is not None:
        return missing
    value = data["data_link_id"]
    if isinstance(value, bool) or not isinstance(value, int) or value not in (17, 19):
        return _semantic_error(
            "data_link_id는 17 또는 19만 허용합니다", data_link_id=str(value)
        )
    return Ok(value)


class ConfigurationLoader:
    """schema v4 endpoint file 하나와 data profile 하나를 run별 immutable
    resolved config로 만든다."""

    __slots__ = ()

    def load_endpoint_configuration(
        self,
        text: str,
        data_profile_text: str,
        *,
        run_id: str,
        operational_gain: OperationalGainInput | None = None,
        source_path: str = "",
    ):
        if _toml is None:  # pragma: no cover - 환경 의존
            return _error(ErrorCode.CONFIG_PARSE_FAILED, "TOML parser가 없습니다")
        if not is_valid_run_id(run_id):
            return _semantic_error("run_id 형식이 잘못되었습니다", run_id=str(run_id))
        data_link = load_data_profile(data_profile_text)
        if data_link.is_err:
            return data_link
        data_link_id = data_link.value
        try:
            data = _toml.loads(text)
        except Exception as error:  # noqa: BLE001
            return _error(ErrorCode.CONFIG_PARSE_FAILED, f"TOML parse 실패: {error}")

        # --- top level ---
        unknown = _check_unknown("<root>", data, _TOP_LEVEL_KEYS)
        if unknown is not None:
            return unknown
        if data.get("schema_version") != SOURCE_SCHEMA_VERSION:
            return _schema_error(
                "schema_version은 integer literal 4여야 합니다",
                schema_version=str(data.get("schema_version")),
            )
        if isinstance(data.get("schema_version"), bool):
            return _schema_error("schema_version은 bool이 아닌 integer여야 합니다")
        for section in (*_REQUIRED_COMMON_SECTIONS, "radio", "host_execution", "stage7"):
            if section not in data:
                return _schema_error(f"[{section}] table이 필수입니다", section=section)

        # --- 공통 table (v3와 같은 key·type·범위) ---
        for section, allowed in _COMMON_SECTION_KEYS.items():
            content = data.get(section)
            if content is None:
                continue
            if not isinstance(content, dict):
                return _schema_error(f"[{section}]는 table이어야 합니다", section=section)
            unknown = _check_unknown(section, content, allowed)
            if unknown is not None:
                return unknown
        for section in _REQUIRED_COMMON_SECTIONS:
            required = {
                "endpoint": ("id", "role", "station_id", "scope", "code_version"),
                "service": ("max_payload_bytes", "max_concurrent_transfers"),
                "link": ("supported_link_ids",),
                "mac": ("link_id", "tx_channel", "rx_channel", "transmit_lead_nanoseconds"),
                "phy": ("sample_rate_hz",),
            }[section]
            for key in required:
                missing = _require_key(section, data[section], key)
                if missing is not None:
                    return missing

        # --- radio table (§15 Stage 7 규칙) ---
        radio_section, error = _require_table("radio", data)
        if error is not None:
            return error
        unknown = _check_unknown("radio", radio_section, _RADIO_KEYS)
        if unknown is not None:
            return unknown
        for key in _RADIO_KEYS:
            missing = _require_key("radio", radio_section, key)
            if missing is not None:
                return missing
        if radio_section["adapter"] != SYSTEM_ADAPTER_KIND:
            return _semantic_error(
                "radio.adapter는 b210-stage7-affine이어야 합니다",
                adapter=str(radio_section["adapter"]),
            )
        if radio_section["clock_reference"] != "INTERNAL":
            return _semantic_error("radio.clock_reference는 INTERNAL이어야 합니다")
        if radio_section["sample_format"] != SAMPLE_FORMAT_CF32LE:
            return _semantic_error("radio.sample_format은 cf32le여야 합니다")
        selector, error = _string_value("radio", "device_selector", radio_section["device_selector"])
        if error is not None:
            return error
        if not selector.startswith("serial="):
            return _semantic_error(
                "radio.device_selector는 serial=<exact-serial>이어야 합니다"
            )
        serial = selector[len("serial="):]
        serial_is_placeholder = serial == REQUIRED_UNSET
        if not serial_is_placeholder and not is_exact_serial(serial):
            return _semantic_error("radio.device_selector serial이 잘못되었습니다")

        timing_section = radio_section["timing"]
        if not isinstance(timing_section, dict):
            return _schema_error("[radio.timing]는 table이어야 합니다")
        unknown = _check_unknown("radio.timing", timing_section, _TIMING_KEYS)
        if unknown is not None:
            return unknown
        for key in _TIMING_KEYS:
            missing = _require_key("radio.timing", timing_section, key)
            if missing is not None:
                return missing
        if (
            timing_section["profile"] != "INTERNAL_FREE_RUNNING"
            or timing_section["clock_source"] != "INTERNAL"
            or timing_section["time_source"] != "INTERNAL"
            or timing_section["pps_source"] != "NONE"
            or timing_section["mapping_attempt_count"] != 8
            or timing_section["mapping_valid_for_nanoseconds"] != 1_000_000_000
            or timing_section["max_mapping_uncertainty_ns"] != 10_000_000
        ):
            return _semantic_error(
                "radio.timing은 INTERNAL_FREE_RUNNING/INTERNAL/INTERNAL/NONE과 "
                "canonical 8/1000000000/10000000이어야 합니다"
            )
        for key in ("mapping_attempt_count", "mapping_valid_for_nanoseconds", "max_mapping_uncertainty_ns"):
            if isinstance(timing_section[key], bool):
                return _schema_error(f"radio.timing.{key}는 bool이 아닌 integer여야 합니다")

        limits_section = radio_section["resource_limits"]
        if not isinstance(limits_section, dict):
            return _schema_error("[radio.resource_limits]는 table이어야 합니다")
        unknown = _check_unknown("radio.resource_limits", limits_section, _RESOURCE_LIMIT_KEYS)
        if unknown is not None:
            return unknown
        for key in _RESOURCE_LIMIT_KEYS:
            missing = _require_key("radio.resource_limits", limits_section, key)
            if missing is not None:
                return missing
            if isinstance(limits_section[key], bool) or not isinstance(limits_section[key], int):
                return _schema_error(
                    f"radio.resource_limits.{key}는 bool이 아닌 integer여야 합니다"
                )

        stream_section = radio_section["b210_stream"]
        if not isinstance(stream_section, dict):
            return _schema_error("[radio.b210_stream]는 table이어야 합니다")
        unknown = _check_unknown("radio.b210_stream", stream_section, _B210_STREAM_KEYS)
        if unknown is not None:
            return unknown
        for key in _B210_STREAM_KEYS:
            missing = _require_key("radio.b210_stream", stream_section, key)
            if missing is not None:
                return missing
        if (
            stream_section["master_clock_rate_hz"] != MASTER_CLOCK_RATE_HZ
            or isinstance(stream_section["master_clock_rate_hz"], bool)
            or stream_section["cpu_format"] != "fc32"
            or stream_section["otw_format"] != "sc16"
        ):
            return _semantic_error("radio.b210_stream은 30720000/fc32/sc16이어야 합니다")

        channels = radio_section["channels"]
        if not isinstance(channels, list) or len(channels) != 2:
            return _schema_error(
                "[[radio.channels]]는 lower/upper 두 entry여야 합니다"
            )

        # --- host_execution ---
        host_section, error = _require_table("host_execution", data)
        if error is not None:
            return error
        unknown = _check_unknown("host_execution", host_section, _HOST_EXECUTION_KEYS)
        if unknown is not None:
            return unknown
        host_values = {}
        for key in _HOST_EXECUTION_KEYS:
            missing = _require_key("host_execution", host_section, key)
            if missing is not None:
                return missing
            value, error = _string_value("host_execution", key, host_section[key])
            if error is not None:
                return error
            host_values[key] = value
        if host_values["profile"] not in HOST_PROFILE_TABLE:
            return _semantic_error(
                "host_execution.profile이 canonical Stage 7 profile이 아닙니다",
                profile=host_values["profile"],
            )
        if host_values["provider_id"] != "none" or host_values["provider_version"] != "none":
            return _semantic_error("host_execution.provider_id/version은 canonical none이어야 합니다")
        if host_values["pi_power_profile"] != PI_POWER_PROFILE:
            return _semantic_error("host_execution.pi_power_profile이 승인값과 다릅니다")
        for key, value in host_values.items():
            if value == REQUIRED_UNSET and key not in _HOST_EXECUTION_PROVISIONING_KEYS:
                return _semantic_error(
                    "REQUIRED_UNSET은 provisioning field에만 허용됩니다", field=key
                )

        # --- tbb (선택적, `DR-STAGE4-MAC-004` v0.3.14 §3.1) ---
        # 선언이 없으면 기존 단일 fixture 동작을 그대로 유지한다. 선언하면 unknown key를
        # 기존 정책대로 오류로 처리하고, 값은 fail-closed로 검증한다.
        tbb_policy = "start_time"
        tbb_allowlist: tuple = ()
        tbb_switch_offset = 0
        if "tbb" in data:
            tbb_section = data["tbb"]
            if not isinstance(tbb_section, dict):
                return _semantic_error("tbb는 table이어야 합니다")
            unknown = _check_unknown("tbb", tbb_section, _TBB_KEYS)
            if unknown is not None:
                return unknown
            tbb_policy = tbb_section.get("selection_policy", "start_time")
            if tbb_policy not in ("start_time", "received_at"):
                return _semantic_error(
                    "tbb.selection_policy는 start_time|received_at이어야 합니다",
                    selection_policy=str(tbb_policy),
                )
            entries = tbb_section.get("allowlist", [])
            if not isinstance(entries, list):
                return _semantic_error("tbb.allowlist는 table 배열이어야 합니다")
            if len(entries) > 4:
                # 유계 상한. A/B 교체에는 두 항목이면 충분하다 (`TBB-C02`).
                return _semantic_error("tbb.allowlist는 최대 4개입니다")
            parsed = []
            for entry in entries:
                if not isinstance(entry, dict):
                    return _semantic_error("tbb.allowlist 항목은 table이어야 합니다")
                unknown = _check_unknown("tbb.allowlist", entry, _TBB_ENTRY_KEYS)
                if unknown is not None:
                    return unknown
                for key in _TBB_ENTRY_KEYS:
                    if key not in entry:
                        return _semantic_error(
                            "tbb.allowlist 항목에 필수 key가 없습니다", field=key
                        )
                version = entry["bulletin_board_version"]
                start_time = entry["start_time"]
                fingerprint = entry["fingerprint"]
                if (
                    isinstance(version, bool)
                    or not isinstance(version, int)
                    or not 0 <= version <= 65535
                ):
                    return _semantic_error(
                        "tbb.allowlist.bulletin_board_version은 0..65535 정수여야 합니다"
                    )
                if (
                    isinstance(start_time, bool)
                    or not isinstance(start_time, int)
                    or not 0 <= start_time <= (1 << 32) - 1
                ):
                    return _semantic_error(
                        "tbb.allowlist.start_time은 0..2^32-1 정수여야 합니다"
                    )
                if not isinstance(fingerprint, str) or not is_valid_sha256(fingerprint):
                    return _semantic_error(
                        "tbb.allowlist.fingerprint는 64자 lowercase hex여야 합니다"
                    )
                parsed.append(
                    {
                        "bulletin_board_version": version,
                        "start_time": start_time,
                        "fingerprint": fingerprint,
                    }
                )
            if len({item["fingerprint"] for item in parsed}) != len(parsed):
                return _semantic_error("tbb.allowlist에 중복 fingerprint가 있습니다")
            if len({item["bulletin_board_version"] for item in parsed}) != len(parsed):
                return _semantic_error("tbb.allowlist에 중복 version이 있습니다")
            tbb_allowlist = tuple(parsed)
            # allowlist가 2개 이상이면 **선택 정책을 명시해야 한다** — 다중 version을
            # 수용하면서 정책만 생략하면 admission은 둘 다 받고 순위는 조용히
            # `start_time`으로 후퇴한다. 그 조합은 거부한다
            # (`three-scenario-rf-delivery-spec.md` §5.6.2). 단일/무 allowlist의 기존
            # fail-closed 기본값 동작은 그대로 둔다.
            if len(tbb_allowlist) >= 2 and "selection_policy" not in tbb_section:
                return _semantic_error(
                    "tbb.allowlist가 2개 이상이면 tbb.selection_policy를 명시해야 "
                    "합니다 — 기본값 start_time으로 후퇴하지 않습니다",
                    allowlist_size=str(len(tbb_allowlist)),
                )
            tbb_switch_offset = tbb_section.get("switch_offset_seconds", 0)
            if (
                isinstance(tbb_switch_offset, bool)
                or not isinstance(tbb_switch_offset, int)
                or not 0 <= tbb_switch_offset <= 3_600
            ):
                return _semantic_error(
                    "tbb.switch_offset_seconds는 0..3600 정수여야 합니다",
                    switch_offset_seconds=str(tbb_switch_offset),
                )
            if tbb_switch_offset > 0 and len(tbb_allowlist) < 2:
                return _semantic_error(
                    "tbb.switch_offset_seconds > 0 이면 allowlist가 2개 이상이어야 합니다"
                )
            if len(tbb_allowlist) >= 2:
                times = [item["start_time"] for item in tbb_allowlist]
                if times != sorted(times) or len(set(times)) != len(times):
                    # A -> B 순서가 곧 방송 순서다. start_time 오름차순을 강제해
                    # "B가 A보다 늦다"(TBB-C63)를 설정 단계에서 못박는다.
                    return _semantic_error(
                        "tbb.allowlist는 start_time 오름차순이어야 하며 중복이 없어야 합니다"
                    )

        # --- scenario_tbb_replay (선택적, 동결 명세 §5.6.1) ---
        # 선언이 없으면 기존 동작을 그대로 유지한다. 선언하면 전 key 필수 + unknown key
        # 오류 + 값 fail-closed이며, RF open 전에 거부한다. 기존 `[tbb]` 검증은 손대지
        # 않는다 — overlay가 `[tbb]` 내용을 공급하되 검증 방식은 바꾸지 않는다.
        scenario_profile_id = ""
        scenario_scenario_id = ""
        scenario_bringup_corpus_id = ""
        scenario_manifest_relpath = ""
        scenario_manifest_sha256 = ""
        scenario_allowed_tx_corpus_ids: tuple = ()
        if "scenario_tbb_replay" in data:
            from .scenarios import tbb_replay_profile as _profile

            scenario_section = data["scenario_tbb_replay"]
            if not isinstance(scenario_section, dict):
                return _semantic_error("scenario_tbb_replay는 table이어야 합니다")
            unknown = _check_unknown(
                "scenario_tbb_replay", scenario_section, _SCENARIO_TBB_REPLAY_KEYS
            )
            if unknown is not None:
                return unknown
            for key in sorted(_SCENARIO_TBB_REPLAY_KEYS):
                if key not in scenario_section:
                    return _semantic_error(
                        "scenario_tbb_replay에 필수 key가 없습니다", field=key
                    )

            # 프로필 표의 행 하나를 exact match로 고른다. 두 ID가 표의 **같은 행**이어야
            # 한다 (공통 명세 5.2). 행 밖의 ID·행이 섞인 쌍은 거부한다.
            scenario_profile_id = scenario_section["profile_id"]
            if not isinstance(scenario_profile_id, str) or \
                    scenario_profile_id not in _profile.PROFILE_IDS:
                return _semantic_error(
                    "scenario_tbb_replay.profile_id가 고정값과 다릅니다",
                    profile_id=str(scenario_profile_id),
                )
            scenario_row = _profile.profile_by_id(scenario_profile_id)
            scenario_scenario_id = scenario_section["scenario_id"]
            if scenario_scenario_id != scenario_row.scenario_id:
                return _semantic_error(
                    "scenario_tbb_replay.scenario_id가 고정값과 다릅니다",
                    scenario_id=str(scenario_scenario_id),
                )
            scenario_bringup_corpus_id = scenario_section["canonical_bringup_corpus_id"]
            if scenario_bringup_corpus_id != _profile.CANONICAL_BRINGUP_CORPUS_ID:
                return _semantic_error(
                    "scenario_tbb_replay.canonical_bringup_corpus_id는 A여야 합니다",
                    canonical_bringup_corpus_id=str(scenario_bringup_corpus_id),
                )

            scenario_manifest_relpath = scenario_section["corpus_manifest_relpath"]
            # 절대경로·`..`·역슬래시·드라이브 콜론을 모두 거부한다. 실제 VDETER root
            # 이탈과 symlink/junction 해석은 배포본에서 bytes를 읽는 쪽이 재검증한다.
            if not is_valid_relpath(scenario_manifest_relpath):
                return _semantic_error(
                    "scenario_tbb_replay.corpus_manifest_relpath가 상대경로 계약을 "
                    "위반합니다 (절대경로·`..`·역슬래시·콜론 금지)",
                    corpus_manifest_relpath=str(scenario_manifest_relpath),
                )
            if scenario_manifest_relpath != _profile.RUNTIME_CORPUS_MANIFEST_RELPATH:
                return _semantic_error(
                    "scenario_tbb_replay.corpus_manifest_relpath가 고정 경로와 다릅니다",
                    corpus_manifest_relpath=str(scenario_manifest_relpath),
                )

            scenario_manifest_sha256 = scenario_section["corpus_manifest_sha256"]
            if not isinstance(scenario_manifest_sha256, str) or not is_valid_sha256(
                scenario_manifest_sha256
            ):
                return _semantic_error(
                    "scenario_tbb_replay.corpus_manifest_sha256은 64자 lowercase hex여야 합니다"
                )

            allowed = scenario_section["allowed_tx_corpus_ids"]
            if not isinstance(allowed, list):
                return _semantic_error(
                    "scenario_tbb_replay.allowed_tx_corpus_ids는 배열이어야 합니다"
                )
            for corpus_id in allowed:
                if corpus_id not in _SCENARIO_CORPUS_IDS:
                    return _semantic_error(
                        "scenario_tbb_replay.allowed_tx_corpus_ids에 알 수 없는 corpus ID가 "
                        "있습니다",
                        corpus_id=str(corpus_id),
                    )
            if len(set(allowed)) != len(allowed):
                return _semantic_error(
                    "scenario_tbb_replay.allowed_tx_corpus_ids에 중복이 있습니다"
                )
            scenario_allowed_tx_corpus_ids = tuple(allowed)

            # endpoint별 송신 허용 집합은 station ID로 교차검증한다 (§5.6.1 표).
            # ROC=A,B / MASS-B=A / MASS-A=빈 배열 이외는 거부한다.
            station_to_endpoint = {
                value: key for key, value in _profile.STATION_IDS.items()
            }
            declared_station = data.get("endpoint", {})
            declared_station = (
                declared_station.get("station_id")
                if isinstance(declared_station, dict)
                else None
            )
            scenario_endpoint = station_to_endpoint.get(declared_station)
            if scenario_endpoint is None:
                return _semantic_error(
                    "scenario_tbb_replay는 scenario endpoint station ID에서만 허용됩니다",
                    station_id=str(declared_station),
                )
            expected_allowed = _profile.ALLOWED_TX_CORPUS_IDS[scenario_endpoint]
            if scenario_allowed_tx_corpus_ids != expected_allowed:
                return _semantic_error(
                    "scenario_tbb_replay.allowed_tx_corpus_ids가 endpoint 고정값과 "
                    "다릅니다",
                    endpoint=scenario_endpoint,
                    expected=",".join(expected_allowed),
                    declared=",".join(scenario_allowed_tx_corpus_ids),
                )

            # overlay가 선언됐으면 `[tbb]`도 scenario 계약을 만족해야 한다.
            if tbb_policy != scenario_row.selection_policy:
                return _semantic_error(
                    "scenario_tbb_replay 선언 시 tbb.selection_policy는 %s이어야 "
                    "합니다" % scenario_row.selection_policy,
                    selection_policy=str(tbb_policy),
                )
            if tbb_switch_offset != _profile.SWITCH_OFFSET_SECONDS:
                return _semantic_error(
                    "scenario_tbb_replay 선언 시 tbb.switch_offset_seconds는 0이어야 합니다",
                    switch_offset_seconds=str(tbb_switch_offset),
                )
            if len(tbb_allowlist) != len(_profile.CORPUS_IDS):
                return _semantic_error(
                    "scenario_tbb_replay 선언 시 tbb.allowlist는 A/B 두 항목이어야 합니다",
                    allowlist_size=str(len(tbb_allowlist)),
                )
            expected_versions = [
                _profile.BULLETIN_BOARD_VERSIONS[corpus_id]
                for corpus_id in _profile.CORPUS_IDS
            ]
            declared_versions = [
                item["bulletin_board_version"] for item in tbb_allowlist
            ]
            if declared_versions != expected_versions:
                return _semantic_error(
                    "tbb.allowlist 순서가 A(version 1) -> B(version 2)가 아닙니다",
                    declared_versions=",".join(str(item) for item in declared_versions),
                )

        # --- scenario_type0_mac (선택적, Type 0 명세 v1.7 §7.3) ---
        # 선언이 없으면 기존 동작을 그대로 유지한다. 선언하면 profile module이
        # 소유한 단일 검증 함수로 전 key 필수 + unknown key 오류 + 값 fail-closed를
        # 적용한다 — generator와 loader가 서로 다른 계약을 만들 수 없다.
        type0_profile_id = ""
        type0_scenario_id = ""
        type0_endpoint_role = ""
        type0_bringup_corpus_id = ""
        type0_manifest_relpath = ""
        type0_manifest_sha256 = ""
        type0_wire_source = 0
        type0_victim = ""
        type0_variants: tuple = ()
        if "scenario_type0_mac" in data:
            from .scenarios import type0_mac_profile as _type0

            if "scenario_tbb_replay" in data:
                # 두 overlay가 같은 `[tbb]`를 두고 경쟁하면 어느 scenario 계약이
                # 이기는지 암묵 우선순위가 생긴다. RF 예약 전에 거부한다.
                return _semantic_error(
                    "scenario_tbb_replay와 scenario_type0_mac을 동시에 선언할 수 "
                    "없습니다"
                )
            type0_section = data["scenario_type0_mac"]
            if not isinstance(type0_section, dict):
                return _semantic_error("scenario_type0_mac은 table이어야 합니다")

            # endpoint 고정 ID와 `endpoint_role`을 교차 검증한다 (§7.3).
            station_to_endpoint = {
                value: key for key, value in _type0.STATION_IDS.items()
            }
            declared_station = data.get("endpoint", {})
            declared_station = (
                declared_station.get("station_id")
                if isinstance(declared_station, dict)
                else None
            )
            type0_endpoint = station_to_endpoint.get(declared_station)
            if type0_endpoint is None:
                return _semantic_error(
                    "scenario_type0_mac은 scenario endpoint station ID에서만 "
                    "허용됩니다",
                    station_id=str(declared_station),
                )
            try:
                validated = _type0.validate_section(
                    type0_section,
                    endpoint_role=_type0.ENDPOINT_ROLES[type0_endpoint],
                )
            except _type0.ScenarioProfileError as exc:
                return _semantic_error(str(exc))

            # overlay가 선언됐으면 `[tbb]`도 공유 corpus 계약을 만족해야 한다.
            # 공통 bring-up이 frozen TBB A/B를 그대로 쓰기 때문이다 (§7.1).
            from .scenarios import tbb_replay_profile as _shared

            if tbb_policy != _shared.SELECTION_POLICY:
                return _semantic_error(
                    "scenario_type0_mac 선언 시 tbb.selection_policy는 received_at"
                    "이어야 합니다",
                    selection_policy=str(tbb_policy),
                )
            if tbb_switch_offset != _shared.SWITCH_OFFSET_SECONDS:
                return _semantic_error(
                    "scenario_type0_mac 선언 시 tbb.switch_offset_seconds는 0이어야 "
                    "합니다",
                    switch_offset_seconds=str(tbb_switch_offset),
                )
            if len(tbb_allowlist) != len(_shared.CORPUS_IDS):
                return _semantic_error(
                    "scenario_type0_mac 선언 시 tbb.allowlist는 A/B 두 항목이어야 "
                    "합니다",
                    allowlist_size=str(len(tbb_allowlist)),
                )
            expected_versions = [
                _shared.BULLETIN_BOARD_VERSIONS[corpus_id]
                for corpus_id in _shared.CORPUS_IDS
            ]
            declared_versions = [
                item["bulletin_board_version"] for item in tbb_allowlist
            ]
            if declared_versions != expected_versions:
                return _semantic_error(
                    "tbb.allowlist 순서가 A(version 1) -> B(version 2)가 아닙니다",
                    declared_versions=",".join(
                        str(item) for item in declared_versions
                    ),
                )

            type0_profile_id = validated["profile_id"]
            type0_scenario_id = validated["scenario_id"]
            type0_endpoint_role = validated["endpoint_role"]
            type0_bringup_corpus_id = validated["canonical_bringup_corpus_id"]
            type0_manifest_relpath = validated["tbb_manifest_relpath"]
            type0_manifest_sha256 = validated["tbb_manifest_sha256"]
            type0_wire_source = validated["wire_source_station_id"]
            type0_victim = validated["victim_endpoint_id"]
            type0_variants = tuple(
                dict(row) for row in validated["attack_variants"]
            )
            # 절대경로·`..`·역슬래시는 profile 고정 상대경로 대조 앞에서 이미
            # 걸러지지만, 배포본 경로 계약을 같은 함수로 다시 확인한다.
            if not is_valid_relpath(type0_manifest_relpath):
                return _semantic_error(
                    "scenario_type0_mac.tbb_manifest_relpath가 상대경로 계약을 "
                    "위반합니다 (절대경로·`..`·역슬래시·콜론 금지)",
                    tbb_manifest_relpath=str(type0_manifest_relpath),
                )

        # --- scenario_type0_auth (선택적, Type 0 인증 기능 확인) ---
        # 선언이 없으면 기존 동작을 그대로 유지한다. 선언하면 profile module의 단일
        # 검증 함수로 전 key 필수 + unknown key 오류 + 값 fail-closed를 적용한다.
        type0_auth_profile_id = ""
        type0_auth_scenario_id = ""
        type0_auth_endpoint_role = ""
        type0_auth_manifest_relpath = ""
        type0_auth_manifest_sha256 = ""
        type0_auth_roc_station = 0
        type0_auth_receiver = ""
        type0_auth_vector: tuple = ()
        if "scenario_type0_auth" in data:
            from .scenarios import type0_auth_profile as _auth

            if "scenario_tbb_replay" in data or "scenario_type0_mac" in data:
                return _semantic_error(
                    "scenario_type0_auth는 다른 scenario overlay와 동시에 선언할 수 없습니다"
                )
            auth_section = data["scenario_type0_auth"]
            if not isinstance(auth_section, dict):
                return _semantic_error("scenario_type0_auth는 table이어야 합니다")
            station_to_endpoint = {
                value: key for key, value in _auth.STATION_IDS.items()
            }
            declared_station = data.get("endpoint", {})
            declared_station = (
                declared_station.get("station_id")
                if isinstance(declared_station, dict)
                else None
            )
            auth_endpoint = station_to_endpoint.get(declared_station)
            if auth_endpoint is None:
                return _semantic_error(
                    "scenario_type0_auth는 scenario endpoint station ID에서만 허용됩니다",
                    station_id=str(declared_station),
                )
            try:
                validated = _auth.validate_section(
                    auth_section, endpoint_role=_auth.ENDPOINT_ROLES[auth_endpoint],
                )
            except _auth.ScenarioProfileError as exc:
                return _semantic_error(str(exc))

            # overlay가 선언됐으면 `[tbb]`도 공유 corpus 계약을 만족해야 한다 — 공통
            # bring-up이 runtime corpus A를 그대로 쓰기 때문이다.
            from .scenarios import tbb_replay_profile as _shared

            if tbb_policy != _shared.SELECTION_POLICY:
                return _semantic_error(
                    "scenario_type0_auth 선언 시 tbb.selection_policy는 received_at이어야 합니다",
                    selection_policy=str(tbb_policy),
                )
            if tbb_switch_offset != _shared.SWITCH_OFFSET_SECONDS:
                return _semantic_error(
                    "scenario_type0_auth 선언 시 tbb.switch_offset_seconds는 0이어야 합니다",
                    switch_offset_seconds=str(tbb_switch_offset),
                )
            if len(tbb_allowlist) != len(_shared.CORPUS_IDS):
                return _semantic_error(
                    "scenario_type0_auth 선언 시 tbb.allowlist는 A/B 두 항목이어야 합니다",
                    allowlist_size=str(len(tbb_allowlist)),
                )
            type0_auth_profile_id = validated["profile_id"]
            type0_auth_scenario_id = validated["scenario_id"]
            type0_auth_endpoint_role = validated["endpoint_role"]
            type0_auth_manifest_relpath = validated["tbb_manifest_relpath"]
            type0_auth_manifest_sha256 = validated["tbb_manifest_sha256"]
            type0_auth_roc_station = int(validated["roc_station_id"])
            type0_auth_receiver = validated["authoritative_receiver_endpoint_id"]
            type0_auth_vector = (
                int(validated["type0_selection_interval"]),
                int(validated["type0_short_data_limit"]),
                int(validated["type0_system_status"]),
            )
            if not is_valid_relpath(type0_auth_manifest_relpath):
                return _semantic_error(
                    "scenario_type0_auth.tbb_manifest_relpath가 상대경로 계약을 위반합니다",
                    tbb_manifest_relpath=str(type0_auth_manifest_relpath),
                )

        # --- scenario_type0_auth_defense (선택적, Type 0 방어 확인) ---
        # `[scenario_type0_mac]` 공격 결선 위에만 선언한다. 인증 overlay와 TBB replay
        # overlay와는 섞지 않는다 — 기존 두 배타 검사의 의미는 그대로다.
        type0_defense_profile_id = ""
        type0_defense_scenario_id = ""
        type0_defense_endpoint_role = ""
        type0_defense_receiver = ""
        type0_defense_roc_station = 0
        if "scenario_type0_auth_defense" in data:
            from .scenarios import type0_mac_profile as _defense

            if "scenario_type0_mac" not in data:
                return _semantic_error(
                    "scenario_type0_auth_defense는 scenario_type0_mac 위에만 선언할 수 있습니다"
                )
            if "scenario_type0_auth" in data or "scenario_tbb_replay" in data:
                return _semantic_error(
                    "scenario_type0_auth_defense는 scenario_type0_auth·scenario_tbb_replay와 "
                    "동시에 선언할 수 없습니다"
                )
            defense_section = data["scenario_type0_auth_defense"]
            if not isinstance(defense_section, dict):
                return _semantic_error("scenario_type0_auth_defense는 table이어야 합니다")
            station_to_endpoint = {
                value: key for key, value in _defense.STATION_IDS.items()
            }
            declared_station = data.get("endpoint", {})
            declared_station = (
                declared_station.get("station_id")
                if isinstance(declared_station, dict)
                else None
            )
            defense_endpoint = station_to_endpoint.get(declared_station)
            if defense_endpoint is None:
                return _semantic_error(
                    "scenario_type0_auth_defense는 scenario endpoint station ID에서만 허용됩니다",
                    station_id=str(declared_station),
                )
            try:
                validated = _defense.validate_defense_section(
                    defense_section,
                    endpoint_role=_defense.ENDPOINT_ROLES[defense_endpoint],
                )
            except _defense.ScenarioProfileError as exc:
                return _semantic_error(str(exc))
            if type0_profile_id != validated["base_profile_id"]:
                return _semantic_error(
                    "scenario_type0_auth_defense.base_profile_id가 scenario_type0_mac "
                    "profile과 다릅니다",
                    type0_profile_id=str(type0_profile_id),
                )
            type0_defense_profile_id = validated["profile_id"]
            type0_defense_scenario_id = validated["scenario_id"]
            type0_defense_endpoint_role = validated["endpoint_role"]
            type0_defense_receiver = validated["receiver_endpoint_id"]
            type0_defense_roc_station = int(validated["roc_station_id"])

        # --- stage7 ---
        stage7_section, error = _require_table("stage7", data)
        if error is not None:
            return error
        unknown = _check_unknown("stage7", stage7_section, _KEYS)
        if unknown is not None:
            return unknown
        for key in _KEYS:
            missing = _require_key("stage7", stage7_section, key)
            if missing is not None:
                return missing
        run_mode = stage7_section["run_mode"]
        if run_mode not in RUN_MODES:
            return _semantic_error(
                "stage7.run_mode는 RF_OFF_QUALIFICATION|GAIN_CALIBRATION|OPERATIONAL이어야 합니다",
                run_mode=str(run_mode),
            )
        # lane-map은 두 표준 RF 운용 프로필 이름만 허용한다 (그 밖은 기존 설정 오류).
        lane_map_profile = stage7_section["lane_map_profile"]
        try:
            rf_profile = rf_profile_for_lane_map(lane_map_profile)
        except ValueError:
            return _semantic_error(
                "stage7.lane_map_profile가 표준 RF 운용 프로필이 아닙니다",
                field="lane_map_profile",
                value=str(lane_map_profile),
            )
        for key, expected in FIXED_STRINGS.items():
            if stage7_section[key] != expected:
                return _semantic_error(
                    f"stage7.{key}가 canonical literal과 다릅니다",
                    field=key,
                    value=str(stage7_section[key]),
                )
        for key, expected in FIXED_INTEGERS.items():
            value = stage7_section[key]
            if isinstance(value, bool) or not isinstance(value, int):
                return _schema_error(f"stage7.{key}는 bool이 아닌 integer여야 합니다")
            if value != expected:
                return _semantic_error(
                    f"stage7.{key}가 이 문서의 고정값과 다릅니다", field=key, value=value
                )
            if not 0 <= value <= MAX_U63:
                return _semantic_error(f"stage7.{key} 범위 초과", field=key)
        for key in ("deployment_manifest_relpath", "deployment_manifest_sha256"):
            if stage7_section[key] == REQUIRED_UNSET:
                return _semantic_error(
                    "REQUIRED_UNSET은 이 field에 허용되지 않습니다", field=key
                )
        if not is_valid_relpath(stage7_section["deployment_manifest_relpath"]):
            return _semantic_error("stage7.deployment_manifest_relpath가 relpath 규칙에 어긋납니다")
        if not is_valid_sha256(stage7_section["deployment_manifest_sha256"]):
            return _semantic_error("stage7.deployment_manifest_sha256이 sha256이 아닙니다")

        # --- 공통 table 값 구성 (frozen v3와 같은 type/범위 규칙) ---
        endpoint_section = data["endpoint"]
        endpoint_id = endpoint_section.get("id")
        if endpoint_id not in ENDPOINT_IDS:
            return _semantic_error(
                "endpoint.id는 MASS-A|MASS-B|ROC여야 합니다", endpoint_id=str(endpoint_id)
            )
        expected_role, expected_station = CANONICAL_ROLES[endpoint_id]
        sources_section = data.get("sources", {})
        logging_section = data.get("logging", {})
        security_section = data.get("security", {})
        test_section = data.get("test", {})
        try:
            endpoint_config = EndpointConfig(
                schema_version=3,
                endpoint_id=endpoint_section["id"],
                role=ServiceRole(endpoint_section["role"]),
                station_id=StationId(endpoint_section["station_id"]),
                scope=RegistryScope(endpoint_section["scope"]),
                code_version=endpoint_section["code_version"],
                service=ServiceConfig(
                    max_payload_bytes=data["service"]["max_payload_bytes"],
                    max_concurrent_transfers=data["service"]["max_concurrent_transfers"],
                ),
                link=LinkConfig(
                    supported_link_ids=tuple(
                        LinkId(value) for value in data["link"]["supported_link_ids"]
                    )
                ),
                mac=MacConfig(
                    link_id=LinkId(data["mac"]["link_id"]),
                    tx_channel=PhysicalChannel(data["mac"]["tx_channel"]),
                    rx_channel=PhysicalChannel(data["mac"]["rx_channel"]),
                    transmit_lead_nanoseconds=data["mac"]["transmit_lead_nanoseconds"],
                    data_link_id=LinkId(data_link_id),
                ),
                phy=PhyConfig(sample_rate_hz=data["phy"]["sample_rate_hz"]),
                sources=SourceSelection(
                    time=TimeSourceKind(sources_section.get("time", "SYSTEM")),
                    random=RandomSourceKind(sources_section.get("random", "SYSTEM")),
                    id=IdSourceKind(sources_section.get("id", "UUID4")),
                    seed=sources_section.get("seed"),
                ),
                logging=LoggingConfig(
                    jsonl_enabled=logging_section.get("jsonl_enabled", True),
                    console_enabled=logging_section.get("console_enabled", False),
                ),
                security=SecurityConfig(
                    private_key_ref=security_section.get("private_key_ref", ""),
                    certificate_ref=security_section.get("certificate_ref", ""),
                    trust_store_ref=security_section.get("trust_store_ref", ""),
                ),
                test=TestScopeConfig(
                    peer_station_id=(
                        StationId(test_section["peer_station_id"])
                        if "peer_station_id" in test_section
                        else None
                    )
                ),
            )
        except (VdeterValidationError, ValueError) as error:
            return _semantic_error(f"설정 값이 올바르지 않습니다: {error}")

        if endpoint_config.role is not expected_role:
            return _semantic_error(
                "endpoint role이 §7 canonical mapping과 다릅니다",
                endpoint_id=endpoint_id,
                role=endpoint_config.role.value,
            )
        if endpoint_config.station_id.value != expected_station:
            return _semantic_error(
                "station ID가 §7 canonical mapping과 다릅니다",
                endpoint_id=endpoint_id,
                station_id=endpoint_config.station_id.value,
            )
        if endpoint_config.mac.link_id.value != 11:
            return _semantic_error("mac.link_id(제어)는 11이어야 합니다")
        supported = {value.value for value in endpoint_config.link.supported_link_ids}
        if supported != {11, 17, 19}:
            return _semantic_error(
                "link.supported_link_ids는 {11, 17, 19}여야 합니다",
                supported=tuple(sorted(supported)),
            )
        if endpoint_config.phy.sample_rate_hz != DEVICE_SAMPLE_RATE_HZ:
            return _semantic_error("phy.sample_rate_hz는 307200이어야 합니다")
        if (
            endpoint_config.mac.tx_channel.name not in CANONICAL_CHANNEL_NAMES
            or endpoint_config.mac.rx_channel.name not in CANONICAL_CHANNEL_NAMES
        ):
            return _semantic_error("mac.tx_channel/rx_channel이 wideband channel이 아닙니다")

        # --- channels 해석 (§15) ---
        expected_directions = _EXPECTED_DIRECTIONS[endpoint_config.role]
        by_name = {}
        for channel in channels:
            if not isinstance(channel, dict):
                return _schema_error("radio.channels 항목은 table이어야 합니다")
            forbidden = sorted(set(channel) & _FORBIDDEN_CHANNEL_KEYS)
            if forbidden:
                return _schema_error(
                    "source channel에 hardware key를 둘 수 없습니다",
                    fields=tuple(forbidden),
                )
            unknown = _check_unknown("radio.channels", channel, _CHANNEL_KEYS)
            if unknown is not None:
                return unknown
            for key in _CHANNEL_KEYS:
                missing = _require_key("radio.channels", channel, key)
                if missing is not None:
                    return missing
            by_name[channel.get("name")] = channel
        if tuple(item.get("name") for item in channels) != CANONICAL_CHANNEL_NAMES:
            return _semantic_error(
                "radio.channels는 canonical alias 순서의 lower/upper 두 entry여야 합니다"
            )

        resolved_settings = []
        resolved_bindings = []
        expected_centers = {
            LOWER_CHANNEL_NAME: LOWER_LOGICAL_CENTER_HZ,
            UPPER_CHANNEL_NAME: UPPER_LOGICAL_CENTER_HZ,
        }
        common_gain = 0
        gain_artifact = None
        if run_mode == "OPERATIONAL":
            if operational_gain is None:
                return _semantic_error(
                    "OPERATIONAL run은 signed gain artifact 입력이 필요합니다"
                )
            common_gain = operational_gain.endpoint_common_rx_gain_db
            gain_artifact = operational_gain.source_gain_artifact_sha256
            # 동축 §9.2 계약: 공통 gain은 3 dB step이다(탐색 격자·seed 69). 무선(OTA)만 운영자
            # preset의 1 dB 값을 허용한다 — 동축 입력에는 어떤 완화도 없다.
            if rf_profile is not OTA_PROFILE and common_gain % 3 != 0:
                return _semantic_error(
                    "endpoint_common_rx_gain_db: 동축은 0..75 dB, 3 dB step이어야 합니다",
                    value=common_gain,
                )
        elif operational_gain is not None:
            return _semantic_error(
                "RF-off/gain-calibration run에는 gain artifact를 결속할 수 없습니다"
            )

        for index, name in enumerate(CANONICAL_CHANNEL_NAMES):
            channel = by_name[name]
            tx_enabled, error = _bool_value("radio.channels", "tx_enabled", channel["tx_enabled"])
            if error is not None:
                return error
            rx_enabled, error = _bool_value("radio.channels", "rx_enabled", channel["rx_enabled"])
            if error is not None:
                return error
            if (tx_enabled, rx_enabled) != expected_directions[index]:
                return _semantic_error(
                    "role별 TX/RX enable이 §15 canonical 방향과 다릅니다", channel=name
                )
            for key, expected in (
                ("center_frequency_hz", expected_centers[name]),
                ("sample_rate_hz", DEVICE_SAMPLE_RATE_HZ),
                ("waveform_bandwidth_hz", WAVEFORM_BANDWIDTH_HZ),
                ("analog_bandwidth_hz", ANALOG_BANDWIDTH_HZ),
                ("tx_gain_db", 0),
            ):
                value = channel[key]
                if isinstance(value, bool) or not isinstance(value, int) or value != expected:
                    return _semantic_error(
                        f"radio.channels.{key}가 고정값과 다릅니다", channel=name, field=key
                    )
            rx_gain_source = channel["rx_gain_db"]
            if rx_gain_source == REQUIRED_UNSET:
                if not rx_enabled:
                    return _semantic_error(
                        "RX-disabled channel의 rx_gain_db는 canonical 0이어야 합니다",
                        channel=name,
                    )
                resolved_rx_gain = common_gain if run_mode == "OPERATIONAL" else 0
            elif isinstance(rx_gain_source, bool) or not isinstance(rx_gain_source, int):
                return _schema_error(
                    "rx_gain_db는 integer 또는 REQUIRED_UNSET이어야 합니다", channel=name
                )
            else:
                if not rx_enabled:
                    if rx_gain_source != 0:
                        return _semantic_error(
                            "RX-disabled channel의 rx_gain_db는 canonical 0이어야 합니다",
                            channel=name,
                        )
                    resolved_rx_gain = 0
                else:
                    expected_gain = common_gain if run_mode == "OPERATIONAL" else 0
                    if rx_gain_source != expected_gain:
                        return _semantic_error(
                            "rx_gain_db가 run_mode의 resolved gain과 다릅니다",
                            channel=name,
                            value=rx_gain_source,
                        )
                    resolved_rx_gain = expected_gain
            resolved_settings.append(
                RadioChannelSetting(
                    channel=PhysicalChannel(name),
                    center_frequency_hz=expected_centers[name],
                    sample_rate_hz=DEVICE_SAMPLE_RATE_HZ,
                    tx_gain_db=0,
                    rx_gain_db=resolved_rx_gain,
                )
            )
            resolved_bindings.append(
                RadioChannelBinding(
                    channel=PhysicalChannel(name),
                    waveform_bandwidth_hz=WAVEFORM_BANDWIDTH_HZ,
                    analog_bandwidth_hz=ANALOG_BANDWIDTH_HZ,
                    tx_enabled=tx_enabled,
                    rx_enabled=rx_enabled,
                    tx_device_channel=None,
                    rx_device_channel=None,
                    tx_antenna=None,
                    rx_antenna=None,
                )
            )

        # --- resolved placeholder 검증 ---
        if serial_is_placeholder:
            return _semantic_error(
                "resolved config에는 exact serial placeholder가 남을 수 없습니다",
                endpoint_id=endpoint_id,
            )
        placeholders = tuple(
            key for key, value in host_values.items() if value == REQUIRED_UNSET
        )
        if placeholders:
            return _semantic_error(
                "resolved config에는 host_execution placeholder가 남을 수 없습니다",
                fields=placeholders,
            )
        if host_values["usb_transport"] not in USB_TRANSPORTS:
            return _semantic_error(
                "usb_transport가 canonical mapping이 아닙니다",
                usb_transport=host_values["usb_transport"],
            )
        # endpoint별 canonical transport·전원 규칙은 host profile 정의 한 곳
        # (`host_profiles`)에서 가져온다. legacy Pi profile은 종전 값 그대로
        # (MASS-B = USB2 480M + 실제 외부 DC asset, MASS-A/ROC = USB3 + Pi bus);
        # powered-hub profile은 세 endpoint 전부 hub 5000M + hub bus power.
        host_definition = _host_profile(host_values["profile"])
        expected_transport = host_definition.usb_transport[endpoint_id]
        if host_values["usb_transport"] != expected_transport:
            return _semantic_error(
                "endpoint별 canonical USB transport와 다릅니다",
                endpoint_id=endpoint_id,
                usb_transport=host_values["usb_transport"],
            )
        power_rule = host_definition.power_source[endpoint_id]
        if power_rule == POWER_EXTERNAL_DC_ASSET:
            # 실제 DC asset ID만 허용 — Pi bus/none/placeholder는 물론 powered-hub
            # 전원 token도 DC asset으로 위장할 수 없다 (fail-closed).
            if host_values["external_power_asset"] in NOT_A_DC_ASSET:
                return _semantic_error(
                    "MASS-B external_power_asset은 실제 외부 DC asset ID여야 합니다"
                )
        elif power_rule == POWER_PI_BUS:
            if host_values["external_power_asset"] != POWER_PI_BUS:
                return _semantic_error(
                    "ROC/MASS-A external_power_asset은 PI_BUS_POWER여야 합니다",
                    endpoint_id=endpoint_id,
                )
        elif host_values["external_power_asset"] != power_rule:
            return _semantic_error(
                "powered-hub profile의 external_power_asset은 모든 endpoint에서 "
                "POWERED_USB3_HUB_BUS_POWER여야 합니다 (개별 DC asset·PI_BUS_POWER 불가)",
                endpoint_id=endpoint_id,
                external_power_asset=host_values["external_power_asset"],
            )
        if not is_valid_sha256(host_values["environment_manifest_sha256"]):
            return _semantic_error("environment_manifest_sha256이 sha256이 아닙니다")

        try:
            timing = RadioTimingConfiguration(
                profile=RadioTimingProfile.INTERNAL_FREE_RUNNING,
                clock_source=ClockReference.INTERNAL,
                time_source=ClockReference.INTERNAL,
                pps_source=ClockReference.NONE,
                mapping_attempt_count=8,
                mapping_valid_for_nanoseconds=1_000_000_000,
                max_mapping_uncertainty_ns=10_000_000,
            )
            limits = RadioResourceLimits(**limits_section)
            stream = RadioB210StreamConfiguration(
                master_clock_rate_hz=MASTER_CLOCK_RATE_HZ,
                cpu_format="fc32",
                otw_format="sc16",
            )
            radio_config = RadioConfiguration(
                adapter_kind=SYSTEM_ADAPTER_KIND,
                device_selector=selector,
                clock_reference=ClockReference.INTERNAL,
                channels=tuple(resolved_settings),
                sample_format=SAMPLE_FORMAT_CF32LE,
                timing=timing,
                resource_limits=limits,
                channel_bindings=tuple(resolved_bindings),
                b210_stream=stream,
            )
        except (VdeterValidationError, ValueError) as error:
            return _semantic_error(f"Radio 설정 값이 올바르지 않습니다: {error}")

        host_execution = HostExecutionPlan(**host_values)
        time_plan = TimePlan(
            clock_bridge_profile=CLOCK_BRIDGE_PROFILE,
            max_bridge_generations=3,
            host_time_min_observations=8,
            host_time_min_span_s=2,
            host_time_max_acquisition_s=600,
            host_time_observation_period_s=1,
            host_time_max_bracket_ns=2_000_000,
            host_time_tracking_period_s=5,
            rf_time_reference_max_gap_s=5,
            rf_time_loss_gap_s=10,
            active_command_horizon_s=120,
            cfo_profile=CFO_PROFILE,
            cfo_numeric_profile=CFO_NUMERIC_PROFILE,
            # 실제 판정(`pi_runtime.run_cfo` → `cfo.fit_path`)이 쓰는 RF 프로필 상한을 그대로
            # 적는다 — 동축 1800, 무선 3000. 표시가 판정과 어긋나지 않게 한다.
            cfo_accept_bound_hz=int(rf_profile.cfo_accept_bound_hz),
        )
        if rf_profile.active_lanes == (0,):
            # 무선(OTA): RF-A lane0 하나. 포트는 OTA 식별자로, 채널은 endpoint 기본 MAC 채널이다.
            lane_entries = (
                {
                    "tx_path": OTA_RF_A_TX_PATH,
                    "rx_path": OTA_RF_A_RX_PATH,
                    "tx_channel": endpoint_config.mac.tx_channel.name,
                    "rx_channel": endpoint_config.mac.rx_channel.name,
                },
            )
        else:
            lane_entries = CANONICAL_LANE_MAP[endpoint_id]
        lanes = tuple(
            LaneBinding(
                lane_index=index,
                lane_id="RF_A" if index == 0 else "RF_B",
                tx_path=entry["tx_path"],
                rx_path=entry["rx_path"],
                tx_channel=entry["tx_channel"],
                rx_channel=entry["rx_channel"],
                tx_antenna="TX/RX",
                rx_antenna="RX2",
            )
            for index, entry in enumerate(lane_entries)
        )

        source_sha256 = sha256_hex(text.encode("utf-8"))
        data_profile_sha256 = sha256_hex(data_profile_text.encode("utf-8"))
        resolved_value = _resolved_json_value(
            run_id=run_id,
            run_mode=run_mode,
            endpoint_id=endpoint_id,
            b210_serial=serial,
            endpoint=endpoint_config,
            radio=radio_config,
            host_execution=host_execution,
            time_plan=time_plan,
            lane_map_profile=rf_profile.lane_map_profile,
            lanes=lanes,
            data_link_id=data_link_id,
            deployment_manifest_relpath=stage7_section["deployment_manifest_relpath"],
            deployment_manifest_sha256=stage7_section["deployment_manifest_sha256"],
            endpoint_common_rx_gain_db=common_gain,
            source_gain_artifact_sha256=gain_artifact,
            source_sha256=source_sha256,
            data_profile_sha256=data_profile_sha256,
        )
        resolved_bytes = encode_canonical_json(resolved_value)
        return Ok(
            ResolvedConfiguration(
                source_schema_version=SOURCE_SCHEMA_VERSION,
                run_id=run_id,
                run_mode=run_mode,
                endpoint_id=endpoint_id,
                b210_serial=serial,
                endpoint=endpoint_config,
                radio=radio_config,
                host_execution=host_execution,
                time_plan=time_plan,
                lane_map_profile=rf_profile.lane_map_profile,
                lanes=lanes,
                frequency_translation_hz=FREQUENCY_TRANSLATION_HZ,
                lower_rf_tune_hz=LOWER_RF_TUNE_HZ,
                upper_rf_tune_hz=UPPER_RF_TUNE_HZ,
                data_link_id=data_link_id,
                phy_facade=PHY_FACADE,
                timing_status_projection=TIMING_STATUS_PROJECTION,
                deployment_manifest_relpath=stage7_section["deployment_manifest_relpath"],
                deployment_manifest_sha256=stage7_section["deployment_manifest_sha256"],
                registry_fingerprint=SOURCE_REGISTRY_FINGERPRINT,
                tbb_fixture_id=TBB_FIXTURE_ID,
                endpoint_common_rx_gain_db=common_gain,
                source_gain_artifact_sha256=gain_artifact,
                source_sha256=source_sha256,
                source_path=source_path,
                data_profile_sha256=data_profile_sha256,
                resolved_canonical_bytes=resolved_bytes,
                resolved_sha256=canonical_sha256(resolved_value),
                tbb_selection_policy=tbb_policy,
                tbb_allowlist=tbb_allowlist,
                tbb_switch_offset_seconds=tbb_switch_offset,
                scenario_profile_id=scenario_profile_id,
                scenario_id=scenario_scenario_id,
                scenario_canonical_bringup_corpus_id=scenario_bringup_corpus_id,
                scenario_corpus_manifest_relpath=scenario_manifest_relpath,
                scenario_corpus_manifest_sha256=scenario_manifest_sha256,
                scenario_allowed_tx_corpus_ids=scenario_allowed_tx_corpus_ids,
                type0_profile_id=type0_profile_id,
                type0_scenario_id=type0_scenario_id,
                type0_endpoint_role=type0_endpoint_role,
                type0_canonical_bringup_corpus_id=type0_bringup_corpus_id,
                type0_tbb_manifest_relpath=type0_manifest_relpath,
                type0_tbb_manifest_sha256=type0_manifest_sha256,
                type0_wire_source_station_id=type0_wire_source,
                type0_victim_endpoint_id=type0_victim,
                type0_attack_variants=type0_variants,
                type0_auth_profile_id=type0_auth_profile_id,
                type0_auth_scenario_id=type0_auth_scenario_id,
                type0_auth_endpoint_role=type0_auth_endpoint_role,
                type0_auth_tbb_manifest_relpath=type0_auth_manifest_relpath,
                type0_auth_tbb_manifest_sha256=type0_auth_manifest_sha256,
                type0_auth_roc_station_id=type0_auth_roc_station,
                type0_auth_receiver_endpoint_id=type0_auth_receiver,
                type0_auth_vector=type0_auth_vector,
                type0_defense_profile_id=type0_defense_profile_id,
                type0_defense_scenario_id=type0_defense_scenario_id,
                type0_defense_endpoint_role=type0_defense_endpoint_role,
                type0_defense_receiver_endpoint_id=type0_defense_receiver,
                type0_defense_roc_station_id=type0_defense_roc_station,
            )
        )


__all__ = (
    "CANONICAL_CHANNEL_NAMES",
    "CANONICAL_LANE_MAP",
    "CANONICAL_ROLES",
    "ENDPOINT_IDS",
    "FREQUENCY_TRANSLATION_HZ",
    "LOWER_CHANNEL_NAME",
    "LOWER_LOGICAL_CENTER_HZ",
    "LOWER_RF_TUNE_HZ",
    "OTA_RF_A_RX_PATH",
    "OTA_RF_A_TX_PATH",
    "PATH_IDS",
    "POWERED_USB3_HUB_BUS_POWER",
    "POWERED_USB3_HUB_TRANSPORT",
    "REQUIRED_UNSET",
    "RUN_MODES",
    "SYSTEM_ADAPTER_KIND",
    "CFO_NUMERIC_PROFILE",
    "CFO_PROFILE",
    "CLOCK_BRIDGE_PROFILE",
    "FIXTURE_CLASSIFICATION",
    "HOST_PROFILE",
    "HOST_PROFILE_TABLE",
    "HOST_PROFILE_PI_POWERED_HUB",
    "LANE_MAP_PROFILE",
    "PHY_FACADE",
    "SOURCE_REGISTRY_FINGERPRINT",
    "SOURCE_SCHEMA_VERSION",
    "TBB_FIXTURE_ID",
    "TIMING_STATUS_PROJECTION",
    "ConfigurationLoader",
    "HostExecutionPlan",
    "LaneBinding",
    "OperationalGainInput",
    "ResolvedConfiguration",
    "TimePlan",
    "UPPER_CHANNEL_NAME",
    "UPPER_LOGICAL_CENTER_HZ",
    "UPPER_RF_TUNE_HZ",
    "is_exact_serial",
    "is_valid_relpath",
    "is_valid_run_id",
    "is_valid_sha256",
    "load_data_profile",
)
