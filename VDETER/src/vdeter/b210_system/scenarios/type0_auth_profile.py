"""`type0-auth` immutable scenario overlay — `SC-VDE-TYPE0-AUTH` 기능 확인 시나리오.

이 module이 소유하는 것은 **고정 overlay**다. scenario ID가 선택되면 `[tbb]`와
`[scenario_type0_auth]` 두 섹션의 내용이 여기서 결정된다. 호출자가 임의 plan 파일,
임의 `[tbb]` 문자열, Type 0 vector·인증서·timeout을 주입할 수 없다.

bring-up TBB의 단일 source-of-truth는 이 run의 runtime corpus manifest다 (Type 0 MAC
profile과 같은 상대경로 계약). 인증 Type 0/Type 1 Packet은 corpus에서 읽지 않고 실행 중
production Link-owned builder가 signer·scheduler로 만든다.

legacy `type0_override`를 설정·재사용하지 않는다 — 이 run에서 Type 0을 포함하는 송신은
인증 흐름의 Packet 0 하나뿐이다.

fail-closed 원칙: manifest·template가 없거나 한 필드라도 계약을 벗어나면 섹션을
만들지 않고 `ScenarioProfileError`를 낸다.
"""

from __future__ import annotations

from ..canonical_json import canonical_sha256

#: scenario registry가 쓰는 profile ID.
PROFILE_ID = "type0-auth"
#: 공개 scenario ID. `SC-VDE-006`의 하위 case·wrapper·대조군이 아니다.
SCENARIO_ID = "SC-VDE-TYPE0-AUTH"

#: endpoint 역할. ROC가 인증 Packet sender, MASS-A가 기능 PASS 권위 receiver다.
STATION_IDS = {"roc": 222222222, "mass-b": 333333333, "mass-a": 111111111}
ROC_STATION_ID = 222222222
SENDER_ENDPOINT_ID = "ROC"
AUTHORITATIVE_RECEIVER_ENDPOINT_ID = "MASS-A"
NON_AUTHORITATIVE_RECEIVER_ENDPOINT_ID = "MASS-B"
RECEIVER_ENDPOINT_IDS = (AUTHORITATIVE_RECEIVER_ENDPOINT_ID,
                         NON_AUTHORITATIVE_RECEIVER_ENDPOINT_ID)

#: Link / 물리 채널 / Packet 계약.
LINK_ID = 11
PACKET_BYTES = 54
AUTH_PACKET_COUNT = 2

#: 기능 확인 Type 0 vector — 독립 시나리오 상수 (priority 0·SI 235·limit 4·status 0).
TYPE0_VECTOR = {
    "media_access_priority_level": 0,
    "selection_interval": 235,
    "short_data_limit": 4,
    "system_status": 0,
}
#: 서명 freshness 수락 범위(초). 조립 pending 후보는 timer 없이 frame N+1 수신 종결로 정리한다.
FRESHNESS_SECONDS = 60

#: bring-up canonical TBB는 runtime corpus의 A다.
CANONICAL_BRINGUP_CORPUS_ID = "A"
RUNTIME_CORPUS_DIRNAME = "generated-corpus"
#: run root 기준 상대경로 (Type 0 MAC profile과 같은 계약).
TBB_MANIFEST_RELPATH = RUNTIME_CORPUS_DIRNAME + "/manifest.json"

#: `[scenario_type0_auth]` 허용 key. 전부 필수이며 unknown key는 오류다.
SECTION_KEYS = (
    "profile_id",
    "scenario_id",
    "endpoint_role",
    "canonical_bringup_corpus_id",
    "tbb_manifest_relpath",
    "tbb_manifest_sha256",
    "roc_station_id",
    "authoritative_receiver_endpoint_id",
    "type0_selection_interval",
    "type0_short_data_limit",
    "type0_system_status",
)

ENDPOINT_ROLES = {"roc": "ROC", "mass-a": "MASS-A", "mass-b": "MASS-B"}


class ScenarioProfileError(ValueError):
    """scenario overlay 계약 위반. RF 예약 전에 발생한다."""


def _is_sha256(value: object) -> bool:
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(character in "0123456789abcdef" for character in value)
    )


def _require(condition: bool, message: str, **details: object) -> None:
    if not condition:
        if details:
            rendered = " ".join(
                f"{key}={value!r}" for key, value in sorted(details.items()))
            raise ScenarioProfileError(f"{message} ({rendered})")
        raise ScenarioProfileError(message)


def endpoint_ids() -> tuple:
    """config-set digest가 요구하는 정렬된 endpoint ID."""
    return tuple(sorted(ENDPOINT_ROLES))


def type0_vector_tuple() -> tuple:
    """MAC 인증 송신 수락에 넘기는 `(selection_interval, short_data_limit, system_status)`."""

    return (TYPE0_VECTOR["selection_interval"], TYPE0_VECTOR["short_data_limit"],
            TYPE0_VECTOR["system_status"])


def build_type0_body():
    """고정 vector로 production `MediaAccessControlBody`를 만든다. Source ID는 ROC다."""

    from ...common.contracts.message import MediaAccessControlBody
    from ...common.identifiers import StationId

    return MediaAccessControlBody(
        source_id=StationId(ROC_STATION_ID),
        media_access_priority_level=TYPE0_VECTOR["media_access_priority_level"],
        random_access_selection_interval=TYPE0_VECTOR["selection_interval"],
        short_data_message_limit=TYPE0_VECTOR["short_data_limit"],
        system_status=TYPE0_VECTOR["system_status"],
    )


# --------------------------------------------------------------- overlay 생성

def render_tbb_section(manifest: dict) -> str:
    """세 endpoint 공통 `[tbb]` 섹션 본문 — 공유 corpus manifest renderer 재사용."""

    from .tbb_replay_profile import render_tbb_section as _render

    return _render(manifest)


def render_scenario_section(*, endpoint: str, manifest_sha256: str) -> str:
    """endpoint별 `[scenario_type0_auth]` 섹션 본문.

    profile 상수와 manifest digest만으로 본문을 만들고 곧바로 다시 파싱해
    `validate_section()`으로 대조한다 — generator와 config loader가 같은 검증 함수를
    공유한다. legacy `type0_override` section은 만들지 않는다.
    """

    _require(endpoint in ENDPOINT_ROLES, "알 수 없는 endpoint입니다",
             endpoint=str(endpoint))
    _require(_is_sha256(manifest_sha256),
             "tbb_manifest_sha256이 64자 lowercase hex가 아닙니다")
    lines = [
        "",
        "[scenario_type0_auth]",
        f'profile_id = "{PROFILE_ID}"',
        f'scenario_id = "{SCENARIO_ID}"',
        f'endpoint_role = "{ENDPOINT_ROLES[endpoint]}"',
        f'canonical_bringup_corpus_id = "{CANONICAL_BRINGUP_CORPUS_ID}"',
        f'tbb_manifest_relpath = "{TBB_MANIFEST_RELPATH}"',
        f'tbb_manifest_sha256 = "{manifest_sha256}"',
        f"roc_station_id = {ROC_STATION_ID}",
        f'authoritative_receiver_endpoint_id = "{AUTHORITATIVE_RECEIVER_ENDPOINT_ID}"',
        f"type0_selection_interval = {TYPE0_VECTOR['selection_interval']}",
        f"type0_short_data_limit = {TYPE0_VECTOR['short_data_limit']}",
        f"type0_system_status = {TYPE0_VECTOR['system_status']}",
    ]
    text = "\n".join(lines) + "\n"
    verify_rendered_section(text, endpoint=endpoint, manifest_sha256=manifest_sha256)
    return text


def verify_rendered_section(text: str, *, endpoint: str, manifest_sha256: str) -> dict:
    """치환된 overlay 본문을 다시 파싱해 profile 계약과 대조한다 (fail-closed)."""

    try:
        import tomllib
    except ModuleNotFoundError:  # pragma: no cover - Python 3.10 배포본
        import tomli as tomllib  # type: ignore[no-redef]

    try:
        parsed = tomllib.loads(text)
    except Exception as error:  # noqa: BLE001 - 계약 위반을 그대로 전달
        raise ScenarioProfileError(
            f"type0-auth overlay가 TOML이 아닙니다: {error}") from error
    section = parsed.get("scenario_type0_auth")
    _require(isinstance(section, dict),
             "overlay에 [scenario_type0_auth] table이 없습니다", endpoint=endpoint)
    _require("type0_override" not in parsed and "type0_override" not in section,
             "type0-auth overlay는 legacy type0_override를 만들지 않습니다")
    validate_section(section, endpoint_role=ENDPOINT_ROLES[endpoint],
                     manifest_sha256=manifest_sha256)
    return section


def _exact_int(value: object, expected: int) -> bool:
    return not isinstance(value, bool) and isinstance(value, int) and value == expected


def validate_section(section, *, endpoint_role: str,
                     manifest_sha256: str | None = None) -> dict:
    """`[scenario_type0_auth]` 값 전체를 profile 고정값과 대조한다.

    unknown key, 누락 key, 다른 vector, 다른 ROC source, 다른 권위 receiver, 다른 manifest
    경로/digest를 모두 거부한다. config loader와 generator가 같은 함수를 쓴다.
    """

    _require(isinstance(section, dict), "scenario_type0_auth는 table이어야 합니다")
    unknown = sorted(set(section) - set(SECTION_KEYS))
    _require(not unknown, "scenario_type0_auth에 알 수 없는 key가 있습니다",
             unknown=unknown)
    for key in SECTION_KEYS:
        _require(key in section, "scenario_type0_auth에 필수 key가 없습니다", field=key)

    _require(section["profile_id"] == PROFILE_ID,
             "scenario_type0_auth.profile_id가 고정값과 다릅니다",
             profile_id=str(section["profile_id"]))
    _require(section["scenario_id"] == SCENARIO_ID,
             "scenario_type0_auth.scenario_id가 고정값과 다릅니다",
             scenario_id=str(section["scenario_id"]))
    _require(section["endpoint_role"] == endpoint_role,
             "scenario_type0_auth.endpoint_role이 endpoint 고정 ID와 다릅니다",
             declared=str(section["endpoint_role"]), expected=endpoint_role)
    _require(section["canonical_bringup_corpus_id"] == CANONICAL_BRINGUP_CORPUS_ID,
             "scenario_type0_auth.canonical_bringup_corpus_id는 A여야 합니다",
             declared=str(section["canonical_bringup_corpus_id"]))
    _require(section["tbb_manifest_relpath"] == TBB_MANIFEST_RELPATH,
             "scenario_type0_auth.tbb_manifest_relpath가 runtime corpus 단일 경로와 다릅니다",
             declared=str(section["tbb_manifest_relpath"]))
    declared_manifest = section["tbb_manifest_sha256"]
    _require(_is_sha256(declared_manifest),
             "scenario_type0_auth.tbb_manifest_sha256은 64자 lowercase hex여야 합니다")
    if manifest_sha256 is not None:
        _require(declared_manifest == manifest_sha256,
                 "scenario_type0_auth.tbb_manifest_sha256이 실제 manifest bytes와 다릅니다",
                 declared=str(declared_manifest), actual=manifest_sha256)
    _require(_exact_int(section["roc_station_id"], ROC_STATION_ID),
             "scenario_type0_auth.roc_station_id가 ROC 값이 아닙니다",
             declared=str(section["roc_station_id"]))
    _require(section["authoritative_receiver_endpoint_id"] == AUTHORITATIVE_RECEIVER_ENDPOINT_ID,
             "scenario_type0_auth.authoritative_receiver_endpoint_id가 MASS-A가 아닙니다",
             declared=str(section["authoritative_receiver_endpoint_id"]))
    for key, field in (("type0_selection_interval", "selection_interval"),
                       ("type0_short_data_limit", "short_data_limit"),
                       ("type0_system_status", "system_status")):
        _require(_exact_int(section[key], TYPE0_VECTOR[field]),
                 "scenario_type0_auth Type 0 vector가 고정 시나리오 값과 다릅니다",
                 field=key, declared=str(section[key]), expected=str(TYPE0_VECTOR[field]))
    return dict(section)


def resolved_config_set_sha256(*, resolved_config_sha256: dict,
                               manifest_sha256: str) -> str:
    """공통 config-set digest. endpoint ID 오름차순 `(endpoint_id, sha256)`과 profile·scenario
    ID, manifest SHA-256을 canonical JSON으로 직렬화한 SHA-256이다."""

    _require(_is_sha256(manifest_sha256),
             "tbb_manifest_sha256이 64자 lowercase hex가 아닙니다")
    expected = endpoint_ids()
    _require(tuple(sorted(resolved_config_sha256)) == expected,
             "config-set digest 입력의 endpoint 집합이 다릅니다",
             expected=list(expected), actual=sorted(resolved_config_sha256))
    for endpoint, digest in sorted(resolved_config_sha256.items()):
        _require(_is_sha256(digest),
                 "resolved_config_sha256이 64자 lowercase hex가 아닙니다",
                 endpoint=endpoint)
    payload = {
        "profile_id": PROFILE_ID,
        "scenario_id": SCENARIO_ID,
        "tbb_manifest_sha256": manifest_sha256,
        "endpoints": [
            {"endpoint_id": endpoint,
             "resolved_config_sha256": resolved_config_sha256[endpoint]}
            for endpoint in sorted(resolved_config_sha256)
        ],
    }
    return canonical_sha256(payload)


__all__ = (
    "AUTHORITATIVE_RECEIVER_ENDPOINT_ID",
    "AUTH_PACKET_COUNT",
    "CANONICAL_BRINGUP_CORPUS_ID",
    "ENDPOINT_ROLES",
    "FRESHNESS_SECONDS",
    "LINK_ID",
    "NON_AUTHORITATIVE_RECEIVER_ENDPOINT_ID",
    "PACKET_BYTES",
    "PROFILE_ID",
    "RECEIVER_ENDPOINT_IDS",
    "ROC_STATION_ID",
    "RUNTIME_CORPUS_DIRNAME",
    "SCENARIO_ID",
    "SECTION_KEYS",
    "SENDER_ENDPOINT_ID",
    "STATION_IDS",
    "TBB_MANIFEST_RELPATH",
    "TYPE0_VECTOR",
    "ScenarioProfileError",
    "build_type0_body",
    "endpoint_ids",
    "render_scenario_section",
    "render_tbb_section",
    "resolved_config_set_sha256",
    "type0_vector_tuple",
    "validate_section",
    "verify_rendered_section",
)
