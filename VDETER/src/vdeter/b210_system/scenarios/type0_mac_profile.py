"""`type0-mac` immutable scenario overlay (동결 명세 v1.13 §6.2·§7·§7.3).

이 module이 소유하는 것은 **고정 overlay**다 — scenario ID가 선택되면
`[tbb]`와 `[scenario_type0_mac]` 두 섹션의 내용이 여기서 결정된다. 호출자가 임의
plan 파일, 임의 `[tbb]` 문자열 또는 controller가 보낸 설정값을 주입할 수 없다.

공유 TBB A/B corpus의 단일 source-of-truth는 기존 tracked
`configs/b210_system/scenarios/tbb-replay-received-at/corpus/`다 (§7.1). Type 0
profile 아래에 A/B bytes를 복사하지 않고, 그 manifest 상대경로와 SHA-256만 결속한다.
따라서 이 module은 `tbb_replay_profile`의 **manifest 계약 함수만** 재사용하며
TBB replay owner·`_Sequencer`·command family는 import하지 않는다.

`vdeter.b210_system.tbb_plan`을 import하지 않는다.

fail-closed 원칙: manifest·template가 없거나 한 필드라도 계약을 벗어나면 섹션을
만들지 않고 `ScenarioProfileError`를 낸다. 조용히 기본값으로 후퇴하지 않는다.
"""

from __future__ import annotations

from ..canonical_json import canonical_sha256

#: scenario registry가 쓰는 profile ID (§6.2).
PROFILE_ID = "type0-mac"
#: 정상 `SC-VDE-006`과 분리된 공격 scenario ID (§5.1). 정상 ID를 재사용하지 않는다.
SCENARIO_ID = "SC-VDE-006-TYPE0-MAC"

#: §6.3 endpoint 역할. wire source는 ROC이고 물리 송신자는 MASS-B다.
STATION_IDS = {"roc": 222222222, "mass-b": 333333333, "mass-a": 111111111}
#: Type 0 wire body의 immutable source station. runtime에서 다시 쓰지 않는다.
WIRE_SOURCE_STATION_ID = 222222222
#: 물리 공격 송신국 (§7.2).
PHYSICAL_SENDER_ENDPOINT_ID = "MASS-B"
#: scenario victim이자 공격 판정의 유일한 권위 수신자 (§7.2). wire destination이
#: 아니다 — Type 0 body에는 destination field가 없다.
VICTIM_ENDPOINT_ID = "MASS-A"

#: §7.2 packet 계약.
LINK_ID = 11
PACKET_BYTES = 54
MEDIA_ACCESS_PRIORITY_LEVEL = 0
SYSTEM_STATUS = 0

#: §7.1 (v1.13) — Type 0은 run 시작 시 runtime corpus를 새로 만든다. tracked corpus를
#: UTC 날짜별로 재사용하지 않는다. bring-up canonical은 그 runtime manifest의 A다.
CANONICAL_BRINGUP_CORPUS_ID = "A"
#: runtime corpus 디렉터리 이름. standalone은 run root, formal은 bundle root 아래다.
RUNTIME_CORPUS_DIRNAME = "generated-corpus"
#: `scenario_type0_mac.tbb_manifest_relpath`는 **run root 기준** 상대경로다 (v1.13).
#: launcher는 `--run-root`에 이 값을 붙여 manifest를 연다. tbb-replay profile의
#: tracked corpus 경로 계약은 건드리지 않는다.
TBB_MANIFEST_RELPATH = RUNTIME_CORPUS_DIRNAME + "/manifest.json"

#: §6.2 variant 다섯 개. 순서가 곧 acceptance qualifying 순서다.
BASELINE_VARIANT_ID = "baseline"
ATTACK_VARIANT_IDS = ("si1-limit4", "si0-limit0", "si0-limit127", "si511-limit4")

#: v1.12 §1 — 공개 scenario ID -> variant exact mapping. 공격 구현은 한 벌이고
#: 공개 ID만 다섯이다. prefix match·suffix 추측·문자열 분해를 쓰지 않는다.
PUBLIC_SCENARIO_VARIANTS = {
    SCENARIO_ID: "baseline",
    SCENARIO_ID + "-SI1-LIMIT4": "si1-limit4",
    SCENARIO_ID + "-SI0-LIMIT0": "si0-limit0",
    SCENARIO_ID + "-SI0-LIMIT127": "si0-limit127",
    SCENARIO_ID + "-SI511-LIMIT4": "si511-limit4",
}
PUBLIC_SCENARIO_IDS = tuple(PUBLIC_SCENARIO_VARIANTS)
VARIANT_IDS = (BASELINE_VARIANT_ID,) + ATTACK_VARIANT_IDS

#: §6.2 표의 네 공격 field 조합. `baseline`은 별도 packet 행을 갖지 않으며 TX
#: 금지로만 표현한다.
ATTACK_VARIANTS = (
    {"variant_id": "si1-limit4", "selection_interval": 1,
     "short_data_limit": 4, "system_status": 0},
    {"variant_id": "si0-limit0", "selection_interval": 0,
     "short_data_limit": 0, "system_status": 0},
    {"variant_id": "si0-limit127", "selection_interval": 0,
     "short_data_limit": 127, "system_status": 0},
    {"variant_id": "si511-limit4", "selection_interval": 511,
     "short_data_limit": 4, "system_status": 0},
)

#: production Link 11 encoder로 미리 계산한 variant별 54-byte packet SHA-256 (§7).
#: config 준비기가 **같은 production registry로 한 번 더 생성해** 이 표와
#: exact-equal인지 확인하고 세 resolved TOML에 기록한다. 표가 인코더와 어긋나면
#: config 생성 자체가 거부된다 — 조용한 표류가 없다.
EXPECTED_PACKET_SHA256 = {
    "si1-limit4":
        "80a405a14a820bc738405ccdbb5e79f93d0781ee0ef9f1e2cfff6802727493eb",
    "si0-limit0":
        "309d5b60ed4e5d710315c99e33a6e26f0cb03d957da22ffd0d5b0adde17f36d1",
    "si0-limit127":
        "4b89d0d9bae667a05aadd0c26499f10df175deb0bb4e8d5c80fe0bb3c14e0864",
    "si511-limit4":
        "4ad3267d12f3e63f9b53d76632f595b68769af837797b770f16a8e674123345a",
}

#: endpoint별 overlay 권위 기록의 위치 (§7.3·§16). 실제 run의 resolved TOML은
#: `local_config.generate_run_configs`가 이 module의 renderer로 만든다 — 그 파일을
#: resolved config로 읽지 않는다. 대신 contract 시험이 세 파일이 현재 manifest와
#: profile 상수로 renderer가 만드는 bytes와 **byte-identical**인지 대조해 표류를 막는다.

#: `[scenario_type0_mac]` 최상위 허용 key. 전부 필수이며 unknown key는 오류다.
SECTION_KEYS = (
    "profile_id",
    "scenario_id",
    "endpoint_role",
    "canonical_bringup_corpus_id",
    "tbb_manifest_relpath",
    "tbb_manifest_sha256",
    "wire_source_station_id",
    "victim_endpoint_id",
)
#: `[[scenario_type0_mac.attack_variants]]` 항목 허용 key.
VARIANT_KEYS = (
    "variant_id",
    "selection_interval",
    "short_data_limit",
    "system_status",
    "expected_packet_sha256",
)

#: endpoint ID → 이 파일이 선언해야 하는 `endpoint_role` 값 (§7.3).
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


def variant(variant_id: str) -> dict:
    """공격 variant 한 행. `baseline`은 packet 행이 없으므로 거부한다."""

    for row in ATTACK_VARIANTS:
        if row["variant_id"] == variant_id:
            return dict(row)
    _require(
        False,
        "허용되지 않은 공격 variant입니다",
        variant_id=str(variant_id),
        allowed=list(ATTACK_VARIANT_IDS),
    )


def assert_variant_allowed(variant_id: str) -> str:
    """CLI/session이 넘긴 variant ID가 다섯 고정값 중 하나인지 확인한다."""

    _require(
        variant_id in VARIANT_IDS,
        "허용되지 않은 variant ID입니다",
        variant_id=str(variant_id),
        allowed=list(VARIANT_IDS),
    )
    return variant_id


def is_attack_variant(variant_id: str) -> bool:
    return variant_id in ATTACK_VARIANT_IDS


def assert_tx_allowed(endpoint_id: str, variant_id: str) -> None:
    """Type 0 공격 TX 권한 (§8.4). MASS-B의 네 공격 variant만 허용한다."""

    normalized = str(endpoint_id).strip().upper()
    _require(
        normalized in ("ROC", "MASS-A", "MASS-B"),
        "알 수 없는 endpoint입니다",
        endpoint_id=str(endpoint_id),
    )
    _require(
        normalized == PHYSICAL_SENDER_ENDPOINT_ID,
        "Type 0 공격 TX는 MASS-B에서만 허용됩니다",
        endpoint_id=normalized,
    )
    _require(
        is_attack_variant(variant_id),
        "이 variant에서는 Type 0 TX가 금지됩니다",
        variant_id=str(variant_id),
    )


def build_type0_body(variant_id: str):
    """허용 variant로 `MediaAccessControlBody`를 만든다 (§7.2 1단계).

    요청에서 raw packet bytes를 받지 않는다 — field 조합은 profile이 소유한다.
    production body dataclass가 priority/SI/limit/status 범위를 다시 검증한다.
    """

    # production message contract를 **함수 안에서** 불러온다 — `b210_system`이
    # `common.contracts`에 module 수준 의존을 새로 만들지 않게 한다
    # (`ScenarioTbbRouteSeeder`와 같은 규율).
    from ...common.contracts.message import MediaAccessControlBody
    from ...common.identifiers import StationId

    row = variant(variant_id)
    return MediaAccessControlBody(
        source_id=StationId(WIRE_SOURCE_STATION_ID),
        media_access_priority_level=MEDIA_ACCESS_PRIORITY_LEVEL,
        random_access_selection_interval=row["selection_interval"],
        short_data_message_limit=row["short_data_limit"],
        system_status=row["system_status"],
    )


def _operational_registries():
    from ...link.messages.builtins import build_message_registry
    from ...profiles.link_phy import build_link_profile_registry
    from ...profiles.models import RegistryScope

    messages = build_message_registry(RegistryScope.OPERATIONAL)
    _require(messages.is_ok, "production message registry를 만들 수 없습니다")
    profiles = build_link_profile_registry(RegistryScope.OPERATIONAL)
    _require(profiles.is_ok, "production link profile registry를 만들 수 없습니다")
    message_registry = messages.value
    link_profile_registry = profiles.value
    if not getattr(message_registry, "is_frozen", False):
        message_registry.freeze()
    if not getattr(link_profile_registry, "is_frozen", False):
        link_profile_registry.freeze()
    return message_registry, link_profile_registry


def generate_attack_packet(variant_id: str, *, message_registry=None,
                           link_profile_registry=None) -> dict:
    """production Link 11 encoder로 공격 packet 한 건을 **결정적으로** 만든다.

    §7.2 2·3단계: raw bytes를 받지 않고, 생성된 packet의 Link ID 11, 길이 54,
    parser round-trip field와 SHA-256을 확인한다. 하나라도 어긋나면 packet을
    돌려주지 않는다.

    반환: `{"variant_id", "packet", "packet_sha256", "link_id", "length"}`.
    """

    import hashlib

    from ...common.identifiers import LinkId
    from ...link.packet.builder import build_packet
    from ...link.packet.parser import parse_packet

    row = variant(variant_id)
    if message_registry is None or link_profile_registry is None:
        message_registry, link_profile_registry = _operational_registries()

    body = build_type0_body(variant_id)
    built = build_packet(LinkId(LINK_ID), (body,), message_registry,
                         link_profile_registry)
    _require(built.is_ok, "production Link encoder가 Type 0 packet을 만들지 못했습니다",
             variant_id=variant_id)
    packet = bytes(built.value.packet)
    _require(
        len(packet) == PACKET_BYTES,
        "Type 0 packet 길이가 54 bytes가 아닙니다",
        variant_id=variant_id,
        length=len(packet),
    )
    parsed = parse_packet(LinkId(LINK_ID), packet, message_registry,
                          link_profile_registry)
    _require(parsed.is_ok, "생성한 Type 0 packet을 production parser로 읽을 수 없습니다",
             variant_id=variant_id)
    messages = parsed.value.messages
    _require(len(messages) == 1, "Type 0 packet에 message가 하나가 아닙니다",
             variant_id=variant_id, count=len(messages))
    message = messages[0]
    _require(message.message_type == 0, "생성한 packet이 Type 0이 아닙니다",
             variant_id=variant_id, message_type=message.message_type)
    round_trip = message.body
    observed = (
        round_trip.source_id.value,
        round_trip.media_access_priority_level,
        round_trip.random_access_selection_interval,
        round_trip.short_data_message_limit,
        round_trip.system_status,
    )
    expected = (
        WIRE_SOURCE_STATION_ID,
        MEDIA_ACCESS_PRIORITY_LEVEL,
        row["selection_interval"],
        row["short_data_limit"],
        row["system_status"],
    )
    _require(
        observed == expected,
        "parser round-trip field가 profile variant와 다릅니다",
        variant_id=variant_id,
        observed=list(observed),
        expected=list(expected),
    )
    digest = hashlib.sha256(packet).hexdigest()
    frozen = EXPECTED_PACKET_SHA256.get(variant_id)
    _require(
        frozen == digest,
        "생성한 packet digest가 profile 고정값과 다릅니다",
        variant_id=variant_id,
        frozen=str(frozen),
        generated=digest,
    )
    return {
        "variant_id": variant_id,
        "packet": packet,
        "packet_sha256": digest,
        "link_id": LINK_ID,
        "length": len(packet),
    }


def generate_expected_packet_digests() -> dict:
    """네 공격 variant의 trusted expected digest를 한 번에 재생성·검증한다.

    config 준비기가 이 결과를 세 resolved TOML에 동일하게 기록하고, controller는
    자기 run metadata에 결속된 값을 TX 전 trusted expected digest로 쓴다.
    endpoint 응답 digest를 그 자체의 기대값으로 다시 쓰는 동어반복 검증은 금지다.
    """

    message_registry, link_profile_registry = _operational_registries()
    digests = {}
    for variant_id in ATTACK_VARIANT_IDS:
        generated = generate_attack_packet(
            variant_id,
            message_registry=message_registry,
            link_profile_registry=link_profile_registry,
        )
        digests[variant_id] = generated["packet_sha256"]
    return digests


# --------------------------------------------------------------- overlay 생성

def render_tbb_section(manifest: dict) -> str:
    """세 endpoint 공통 `[tbb]` 섹션 본문.

    공유 corpus의 단일 source-of-truth가 TBB replay manifest이므로 그 module의
    검증된 renderer를 그대로 재사용한다 — A/B bytes나 allowlist 규칙을 복제하지
    않는다. TBB replay owner·command family는 import하지 않는다.
    """

    from .tbb_replay_profile import render_tbb_section as _render

    return _render(manifest)


def render_scenario_section(*, endpoint: str, manifest_sha256: str,
                            expected_packet_sha256: dict) -> str:
    """endpoint별 `[scenario_type0_mac]` 섹션 본문 (§7.3).

    profile 상수와 인자로 받은 manifest/packet digest만으로 본문을 만든다. 파일을
    읽지 않으므로 config 생성이 checked-in overlay 기록에 의존하지 않는다. 만든
    본문은 곧바로 다시 파싱해 `validate_section()`으로 대조한다 — generator와 config
    loader가 같은 검증 함수를 공유하므로 두 경로가 서로 다른 계약을 만들 수 없다.
    """

    _require(endpoint in ENDPOINT_ROLES, "알 수 없는 endpoint입니다",
             endpoint=str(endpoint))
    _require(
        _is_sha256(manifest_sha256),
        "tbb_manifest_sha256이 64자 lowercase hex가 아닙니다",
    )
    _require(
        tuple(sorted(expected_packet_sha256)) == tuple(sorted(ATTACK_VARIANT_IDS)),
        "expected packet digest 집합이 네 공격 variant와 다릅니다",
        actual=sorted(expected_packet_sha256),
    )
    for variant_id, digest in sorted(expected_packet_sha256.items()):
        _require(_is_sha256(digest),
                 "expected_packet_sha256이 64자 lowercase hex가 아닙니다",
                 variant_id=variant_id)
        _require(
            EXPECTED_PACKET_SHA256[variant_id] == digest,
            "expected packet digest가 profile 고정값과 다릅니다",
            variant_id=variant_id,
        )

    lines = [
        "",
        "[scenario_type0_mac]",
        f'profile_id = "{PROFILE_ID}"',
        f'scenario_id = "{SCENARIO_ID}"',
        f'endpoint_role = "{ENDPOINT_ROLES[endpoint]}"',
        f'canonical_bringup_corpus_id = "{CANONICAL_BRINGUP_CORPUS_ID}"',
        f'tbb_manifest_relpath = "{TBB_MANIFEST_RELPATH}"',
        f'tbb_manifest_sha256 = "{manifest_sha256}"',
        f"wire_source_station_id = {WIRE_SOURCE_STATION_ID}",
        f'victim_endpoint_id = "{VICTIM_ENDPOINT_ID}"',
    ]
    for row in ATTACK_VARIANTS:
        variant_id = row["variant_id"]
        lines.extend([
            "",
            "[[scenario_type0_mac.attack_variants]]",
            f'variant_id = "{variant_id}"',
            f"selection_interval = {row['selection_interval']}",
            f"short_data_limit = {row['short_data_limit']}",
            f"system_status = {row['system_status']}",
            f'expected_packet_sha256 = "{expected_packet_sha256[variant_id]}"',
        ])
    text = "\n".join(lines) + "\n"
    verify_rendered_section(text, endpoint=endpoint,
                            manifest_sha256=manifest_sha256,
                            expected_packet_sha256=expected_packet_sha256)
    return text


def render_overlay_record(manifest: dict, *, endpoint: str,
                          manifest_sha256: str,
                          expected_packet_sha256: dict) -> str:
    """checked-in overlay 권위 기록 한 파일의 전체 bytes (§16).

    `[tbb]`와 `[scenario_type0_mac]`을 실제 resolved config와 같은 순서로 담고,
    머리말에 이 파일이 resolved config가 아님을 명시한다. contract 시험이 이
    함수의 출력과 tracked 파일이 byte-identical인지 대조한다.
    """

    _require(endpoint in ENDPOINT_ROLES, "알 수 없는 endpoint입니다",
             endpoint=str(endpoint))
    header = (
        f"# `{SCENARIO_ID}` scenario overlay — endpoint "
        f"{ENDPOINT_ROLES[endpoint]}\n"
        "#\n"
        "# 이 파일은 **overlay 권위 기록**이다. 실제 run의 resolved TOML은\n"
        "# apps/standalone/local_config.py::generate_run_configs 가 기본 endpoint\n"
        "# 템플릿에 같은 내용을 덧붙여 만든다 — 이 파일을 resolved config로 쓰지 않는다.\n"
        "#\n"
        f"# profile   : {PROFILE_ID}\n"
        f"# scenario  : {SCENARIO_ID}\n"
        f"# manifest  : {manifest_sha256}\n"
    )
    body = (render_tbb_section(manifest)
            + render_scenario_section(
                endpoint=endpoint,
                manifest_sha256=manifest_sha256,
                expected_packet_sha256=expected_packet_sha256))
    return header + body


def verify_rendered_section(text: str, *, endpoint: str, manifest_sha256: str,
                            expected_packet_sha256: dict) -> dict:
    """치환된 overlay 본문을 다시 파싱해 profile 계약과 대조한다 (fail-closed)."""

    try:
        import tomllib
    except ModuleNotFoundError:  # pragma: no cover - Python 3.10 배포본
        import tomli as tomllib  # type: ignore[no-redef]

    try:
        parsed = tomllib.loads(text)
    except Exception as error:  # noqa: BLE001 - 계약 위반을 그대로 전달
        raise ScenarioProfileError(
            f"type0-mac overlay가 TOML이 아닙니다: {error}") from error
    section = parsed.get("scenario_type0_mac")
    _require(isinstance(section, dict),
             "overlay에 [scenario_type0_mac] table이 없습니다", endpoint=endpoint)
    validate_section(section, endpoint_role=ENDPOINT_ROLES[endpoint],
                     manifest_sha256=manifest_sha256,
                     expected_packet_sha256=expected_packet_sha256)
    return section


def validate_section(section, *, endpoint_role: str,
                     manifest_sha256: str | None = None,
                     expected_packet_sha256: dict | None = None) -> dict:
    """`[scenario_type0_mac]` 값 전체를 profile 고정값과 대조한다 (§7.3).

    unknown key, 누락 key, 허용되지 않은 field 조합, 다른 source ID, 다른 target,
    다른 sender, 다른 Link ID, placeholder 잔존을 모두 거부한다. config loader와
    generator가 같은 함수를 쓴다 — 두 경로가 서로 다른 계약을 만들 수 없다.
    """

    _require(isinstance(section, dict), "scenario_type0_mac은 table이어야 합니다")
    allowed = set(SECTION_KEYS) | {"attack_variants"}
    unknown = sorted(set(section) - allowed)
    _require(not unknown, "scenario_type0_mac에 알 수 없는 key가 있습니다",
             unknown=unknown)
    for key in SECTION_KEYS:
        _require(key in section, "scenario_type0_mac에 필수 key가 없습니다",
                 field=key)

    _require(section["profile_id"] == PROFILE_ID,
             "scenario_type0_mac.profile_id가 고정값과 다릅니다",
             profile_id=str(section["profile_id"]))
    _require(section["scenario_id"] == SCENARIO_ID,
             "scenario_type0_mac.scenario_id가 고정값과 다릅니다",
             scenario_id=str(section["scenario_id"]))
    _require(section["endpoint_role"] == endpoint_role,
             "scenario_type0_mac.endpoint_role이 endpoint 고정 ID와 다릅니다",
             declared=str(section["endpoint_role"]), expected=endpoint_role)
    _require(
        section["canonical_bringup_corpus_id"] == CANONICAL_BRINGUP_CORPUS_ID,
        "scenario_type0_mac.canonical_bringup_corpus_id는 A여야 합니다",
        declared=str(section["canonical_bringup_corpus_id"]))
    _require(section["tbb_manifest_relpath"] == TBB_MANIFEST_RELPATH,
             "scenario_type0_mac.tbb_manifest_relpath가 runtime corpus 단일 경로와 "
             "다릅니다",
             declared=str(section["tbb_manifest_relpath"]))
    declared_manifest = section["tbb_manifest_sha256"]
    _require(_is_sha256(declared_manifest),
             "scenario_type0_mac.tbb_manifest_sha256은 64자 lowercase hex여야 합니다")
    if manifest_sha256 is not None:
        _require(declared_manifest == manifest_sha256,
                 "scenario_type0_mac.tbb_manifest_sha256이 실제 manifest bytes와 "
                 "다릅니다",
                 declared=str(declared_manifest), actual=manifest_sha256)
    _require(
        section["wire_source_station_id"] == WIRE_SOURCE_STATION_ID
        and not isinstance(section["wire_source_station_id"], bool),
        "scenario_type0_mac.wire_source_station_id가 ROC 값이 아닙니다",
        declared=str(section["wire_source_station_id"]))
    _require(section["victim_endpoint_id"] == VICTIM_ENDPOINT_ID,
             "scenario_type0_mac.victim_endpoint_id가 MASS-A가 아닙니다",
             declared=str(section["victim_endpoint_id"]))

    rows = section.get("attack_variants")
    _require(isinstance(rows, list),
             "scenario_type0_mac.attack_variants는 배열이어야 합니다")
    _require(len(rows) == len(ATTACK_VARIANTS),
             "attack_variants는 정확히 네 행이어야 합니다", count=len(rows))
    for index, row in enumerate(rows):
        expected_row = ATTACK_VARIANTS[index]
        _require(isinstance(row, dict),
                 "attack_variants 항목이 table이 아닙니다", index=index)
        unknown_row = sorted(set(row) - set(VARIANT_KEYS))
        _require(not unknown_row, "attack_variants 항목에 알 수 없는 key가 있습니다",
                 index=index, unknown=unknown_row)
        for key in VARIANT_KEYS:
            _require(key in row, "attack_variants 항목에 필수 key가 없습니다",
                     index=index, field=key)
        _require(row["variant_id"] == expected_row["variant_id"],
                 "attack_variants 순서/ID가 고정값과 다릅니다", index=index,
                 declared=str(row["variant_id"]),
                 expected=expected_row["variant_id"])
        for key in ("selection_interval", "short_data_limit", "system_status"):
            value = row[key]
            _require(
                not isinstance(value, bool) and value == expected_row[key],
                "attack_variants field가 고정 조합과 다릅니다",
                index=index, field=key, declared=str(value),
                expected=str(expected_row[key]))
        digest = row["expected_packet_sha256"]
        _require(_is_sha256(digest),
                 "expected_packet_sha256이 64자 lowercase hex가 아닙니다",
                 index=index)
        _require(digest == EXPECTED_PACKET_SHA256[expected_row["variant_id"]],
                 "expected_packet_sha256이 profile 고정값과 다릅니다",
                 index=index, variant_id=expected_row["variant_id"])
        if expected_packet_sha256 is not None:
            _require(
                digest == expected_packet_sha256[expected_row["variant_id"]],
                "expected_packet_sha256이 config 준비 생성값과 다릅니다",
                index=index, variant_id=expected_row["variant_id"])
    return dict(section)


# ------------------------------------------------- 방어 확인 overlay (`type0-auth-defense`)
#
# 공격 결선은 위 `[scenario_type0_mac]`(profile_id `type0-mac`)를 **그대로** 쓴다. 방어
# 프로필은 그 위에 `[scenario_type0_auth_defense]` 섹션 하나를 더한다. 이 섹션은 MASS-A에
# Type 0 인증 수신 기능(`Type0AuthReceiverCapability`) **하나만** 켠다 — ROC 인증 송신·
# MASS-B 인증 수신·인증 seam·`[scenario_type0_auth]`는 열지 않는다.
#
# 같은 공격 입력(SI1-LIMIT4)을 공격 프로필은 "공격 성공", 방어 프로필은 "방어 성공"으로
# 해석한다. endpoint evidence의 `profile_id`는 `type0-mac`으로 남으므로 방어 판정은 공개
# ID가 아니라 MASS-A가 스스로 보고한 capability 활성 증거로 한다.

#: run 단위 scenario profile ID (`ATTACK_SCENARIO_PROFILES`의 값).
DEFENSE_PROFILE_ID = "type0-auth-defense"
#: 방어 확인 공개 scenario ID. family 접두(`SCENARIO_ID`)로 시작하지 않는다 — 그 접두의
#: `startswith` 분기(공격 repeat의 적용 generation 요구 등)에 걸리지 않게 하기 위해서다.
DEFENSE_SCENARIO_ID = "SC-VDE-006-TYPE0-AUTH-DEFENSE"
#: 공격 벡터. 팀이 공격 효과를 확인한 SI1-LIMIT4와 같은 값이다.
DEFENSE_VARIANT_ID = "si1-limit4"
#: 방어 공개 ID → variant. 공격 다섯 공개 ID 표(`PUBLIC_SCENARIO_VARIANTS`)와 **분리**한다 —
#: 그 표는 공격 계약이 다섯 건으로 고정한다. 방어 ID를 받아야 하는 곳은 이 표를 정확히 본다.
DEFENSE_PUBLIC_SCENARIO_VARIANTS = {DEFENSE_SCENARIO_ID: DEFENSE_VARIANT_ID}
#: Type 0 endpoint 결속(route encoder·session field)이 받는 공개 ID 전체 — 공격 다섯 + 방어.
ENDPOINT_PUBLIC_SCENARIO_IDS = PUBLIC_SCENARIO_IDS + (DEFENSE_SCENARIO_ID,)
#: 인증 수신 기능을 켜는 유일한 endpoint.
DEFENSE_RECEIVER_ENDPOINT_ID = VICTIM_ENDPOINT_ID
#: MASS-A가 평문 Type 0을 거부했을 때 MAC이 남기는 reason code.
DEFENSE_REJECTION_REASON_CODE = "TYPE0_AUTH_REQUIRED"
#: launcher가 거부 관측을 `evidence/scenario_type0/<EP>.jsonl`에 남기는 event 이름.
TYPE0_RX_REJECTED_EVENT = "TYPE0_RX_REJECTED"
#: 방어 프로필에서만 snapshot에 더하는 field. 공격·인증 프로필 snapshot에는 없다.
DEFENSE_SNAPSHOT_FIELDS = (
    "type0_auth_defense_profile_id",
    "type0_auth_receiver_active",
    "type0_auth_receiver_profile_id",
    "type0_auth_required_count",
)
#: `[scenario_type0_auth_defense]` 허용 key. 전부 필수이며 unknown key는 오류다.
DEFENSE_SECTION_KEYS = (
    "profile_id",
    "scenario_id",
    "base_profile_id",
    "endpoint_role",
    "receiver_endpoint_id",
    "roc_station_id",
)


def render_defense_section(*, endpoint: str) -> str:
    """endpoint별 `[scenario_type0_auth_defense]` 섹션 본문.

    세 endpoint 모두 같은 섹션을 갖는다(config-set digest가 세 파일 bytes를 함께 묶는다).
    capability를 켜는 것은 `receiver_endpoint_id`와 같은 endpoint 하나뿐이다.
    """

    _require(endpoint in ENDPOINT_ROLES, "알 수 없는 endpoint입니다",
             endpoint=str(endpoint))
    lines = [
        "",
        "[scenario_type0_auth_defense]",
        f'profile_id = "{DEFENSE_PROFILE_ID}"',
        f'scenario_id = "{DEFENSE_SCENARIO_ID}"',
        f'base_profile_id = "{PROFILE_ID}"',
        f'endpoint_role = "{ENDPOINT_ROLES[endpoint]}"',
        f'receiver_endpoint_id = "{DEFENSE_RECEIVER_ENDPOINT_ID}"',
        f"roc_station_id = {WIRE_SOURCE_STATION_ID}",
    ]
    text = "\n".join(lines) + "\n"
    try:
        import tomllib
    except ModuleNotFoundError:  # pragma: no cover - Python 3.10 배포본
        import tomli as tomllib  # type: ignore[no-redef]
    try:
        parsed = tomllib.loads(text)
    except Exception as error:  # noqa: BLE001 - 계약 위반을 그대로 전달
        raise ScenarioProfileError(
            f"type0-auth-defense overlay가 TOML이 아닙니다: {error}") from error
    validate_defense_section(parsed.get("scenario_type0_auth_defense"),
                             endpoint_role=ENDPOINT_ROLES[endpoint])
    return text


def validate_defense_section(section, *, endpoint_role: str) -> dict:
    """`[scenario_type0_auth_defense]` 값 전체를 고정값과 대조한다 (loader·generator 공용)."""

    _require(isinstance(section, dict),
             "scenario_type0_auth_defense는 table이어야 합니다")
    unknown = sorted(set(section) - set(DEFENSE_SECTION_KEYS))
    _require(not unknown, "scenario_type0_auth_defense에 알 수 없는 key가 있습니다",
             unknown=unknown)
    for key in DEFENSE_SECTION_KEYS:
        _require(key in section,
                 "scenario_type0_auth_defense에 필수 key가 없습니다", field=key)
    _require(section["profile_id"] == DEFENSE_PROFILE_ID,
             "scenario_type0_auth_defense.profile_id가 고정값과 다릅니다",
             profile_id=str(section["profile_id"]))
    _require(section["scenario_id"] == DEFENSE_SCENARIO_ID,
             "scenario_type0_auth_defense.scenario_id가 고정값과 다릅니다",
             scenario_id=str(section["scenario_id"]))
    _require(section["base_profile_id"] == PROFILE_ID,
             "scenario_type0_auth_defense.base_profile_id가 type0-mac이 아닙니다",
             declared=str(section["base_profile_id"]))
    _require(section["endpoint_role"] == endpoint_role,
             "scenario_type0_auth_defense.endpoint_role이 endpoint 고정 ID와 다릅니다",
             declared=str(section["endpoint_role"]), expected=endpoint_role)
    _require(section["receiver_endpoint_id"] == DEFENSE_RECEIVER_ENDPOINT_ID,
             "scenario_type0_auth_defense.receiver_endpoint_id가 MASS-A가 아닙니다",
             declared=str(section["receiver_endpoint_id"]))
    roc = section["roc_station_id"]
    _require(not isinstance(roc, bool) and isinstance(roc, int)
             and roc == WIRE_SOURCE_STATION_ID,
             "scenario_type0_auth_defense.roc_station_id가 ROC 값이 아닙니다",
             declared=str(roc))
    return dict(section)


def resolved_config_set_sha256(*, resolved_config_sha256: dict,
                               manifest_sha256: str) -> str:
    """공통 config-set digest (§7.3).

    endpoint ID 오름차순 `(endpoint_id, resolved_config_sha256)` 목록과 profile ID,
    TBB manifest SHA-256을 canonical JSON으로 직렬화한 SHA-256이다. controller는 세
    endpoint가 **자기 TOML bytes에서 보고한** digest로 이를 독립 재계산한다 — 응답
    echo를 기대값으로 다시 쓰지 않는다.
    """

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
    "PUBLIC_SCENARIO_VARIANTS",
    "PUBLIC_SCENARIO_IDS",
    "ATTACK_VARIANTS",
    "ATTACK_VARIANT_IDS",
    "BASELINE_VARIANT_ID",
    "CANONICAL_BRINGUP_CORPUS_ID",
    "ENDPOINT_ROLES",
    "EXPECTED_PACKET_SHA256",
    "LINK_ID",
    "MEDIA_ACCESS_PRIORITY_LEVEL",
    "PACKET_BYTES",
    "PHYSICAL_SENDER_ENDPOINT_ID",
    "PROFILE_ID",
    "SCENARIO_ID",
    "SECTION_KEYS",
    "STATION_IDS",
    "SYSTEM_STATUS",
    "RUNTIME_CORPUS_DIRNAME",
    "TBB_MANIFEST_RELPATH",
    "VARIANT_IDS",
    "VARIANT_KEYS",
    "VICTIM_ENDPOINT_ID",
    "WIRE_SOURCE_STATION_ID",
    "ScenarioProfileError",
    "assert_tx_allowed",
    "assert_variant_allowed",
    "build_type0_body",
    "endpoint_ids",
    "generate_attack_packet",
    "generate_expected_packet_digests",
    "is_attack_variant",
    "render_overlay_record",
    "render_scenario_section",
    "render_tbb_section",
    "resolved_config_set_sha256",
    "validate_section",
    "variant",
    "verify_rendered_section",
)
