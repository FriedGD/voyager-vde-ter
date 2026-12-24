"""`tbb-replay-received-at` immutable scenario overlay (동결 명세 §5.6.1·§5.6.2·§6.2).

이 module이 소유하는 것은 **고정 overlay**다 — profile ID가 선택되면 `[tbb]`와
`[scenario_tbb_replay]` 두 섹션의 내용이 여기서 결정된다. 호출자가 임의 plan 파일,
임의 `[tbb]` 문자열 또는 controller가 보낸 설정값을 주입할 수는 없다.

기존 `--tbb-plan` 경로(`vdeter.b210_system.tbb_plan`)와 **완전히 독립**이다. 이 module은
그것을 import하지 않고, plan artifact를 만들지도 읽지도 않는다.

fail-closed 원칙: manifest가 없거나 한 필드라도 계약을 벗어나면 섹션을 만들지 않고
`ScenarioProfileError`를 낸다. 조용히 기본값으로 후퇴하지 않는다.
"""

from __future__ import annotations

from dataclasses import dataclass
from types import MappingProxyType

from ..canonical_json import canonical_sha256

#: scenario registry가 쓰는 profile ID (§5.6.1).
PROFILE_ID = "tbb-replay-received-at"
#: 정상 `SC-VDE-006`과 분리된 공격 variant ID (§5.1). 정상 ID를 재사용하지 않는다.
SCENARIO_ID = "SC-VDE-006-TBB-REPLAY"

#: 공격 프로필의 선택 정책 (§6.1). 기능·방어 프로필의 정책은 아래 프로필 표가 정한다.
SELECTION_POLICY = "received_at"

#: manifest `selection_policy`가 가질 수 있는 값. 이 밖의 값은 어떤 프로필도 받지 않는다.
SELECTION_POLICIES = ("received_at", "start_time")

#: 실행 구간 (공통 명세 4장). `FULL`은 12단계, `FUNCTIONAL`은 1~6단계 + cleanup이다.
EXECUTION_SPAN_FULL = "FULL"
EXECUTION_SPAN_FUNCTIONAL = "FUNCTIONAL"

#: 방어 확인 프로필 (공통 명세 4장). 공격과 같은 12단계를 `start_time` 정책으로 돈다.
DEFENSE_PROFILE_ID = "tbb-replay-start-time"
DEFENSE_SCENARIO_ID = "SC-VDE-006-TBB-REPLAY-DEFENSE"
#: 기능 확인 프로필 (공통 명세 4장). 1~6단계 + cleanup만 돈다.
FUNCTIONAL_PROFILE_ID = "tbb-start-time-functional"
FUNCTIONAL_SCENARIO_ID = "SC-VDE-TBB-START-TIME"


@dataclass(frozen=True)
class TbbScenarioProfile:
    """프로필 표 한 행 (공통 명세 4장). 판정 소유는 행에 넣지 않는다."""

    profile_id: str
    scenario_id: str
    selection_policy: str
    execution_span: str
    threshold_state: str


#: 닫힌 프로필 표. 행 순서는 공통 명세 4장 표 순서다.
ATTACK_PROFILE = TbbScenarioProfile(
    PROFILE_ID, SCENARIO_ID, SELECTION_POLICY, EXECUTION_SPAN_FULL, "REPLAY_A_TX")
DEFENSE_PROFILE = TbbScenarioProfile(
    DEFENSE_PROFILE_ID, DEFENSE_SCENARIO_ID, "start_time", EXECUTION_SPAN_FULL,
    "REPLAY_A_TX")
FUNCTIONAL_PROFILE = TbbScenarioProfile(
    FUNCTIONAL_PROFILE_ID, FUNCTIONAL_SCENARIO_ID, "start_time",
    EXECUTION_SPAN_FUNCTIONAL, "B_TX")
PROFILES = (ATTACK_PROFILE, DEFENSE_PROFILE, FUNCTIONAL_PROFILE)

_PROFILES_BY_ID = MappingProxyType({row.profile_id: row for row in PROFILES})
_PROFILES_BY_SCENARIO_ID = MappingProxyType({row.scenario_id: row for row in PROFILES})

#: 표에 있는 profile ID 집합. launcher gate는 이 집합으로 결선 여부를 정한다.
PROFILE_IDS = frozenset(_PROFILES_BY_ID)
#: 표에 있는 공개 scenario ID 집합.
SCENARIO_IDS = frozenset(_PROFILES_BY_SCENARIO_ID)
#: 세 endpoint 모두에 명시한다. 자동 A→B 전환을 금지한다 (§5.6.1).
SWITCH_OFFSET_SECONDS = 0
#: bring-up canonical TBB는 allowlist 첫 항목 A다 (§5.6.1).
CANONICAL_BRINGUP_CORPUS_ID = "A"

#: runtime corpus 상대경로는 **그 run의 run root** 기준이다. corpus는 실행 직전에
#: `apps/standalone/runtime_corpus.py`가 이 디렉터리에 만들고, launcher·controller·verifier가
#: 같은 경로로 읽는다. 날짜·체크인 corpus에 결속하지 않는다.
RUNTIME_CORPUS_DIRNAME = "generated-corpus"
RUNTIME_CORPUS_MANIFEST_RELPATH = RUNTIME_CORPUS_DIRNAME + "/manifest.json"

#: **archive 전용** — 과거 evidence 재검증에 쓰는 체크인 corpus의 배포본 VDETER root
#: 기준 상대경로다. runtime 입력이 아니며 production 소비자는 0이다. 보존 이유는
#: 그 corpus로 만들어진 과거 run evidence를 지금도 다시 검증할 수 있어야 하는 것뿐이다.
CORPUS_DIR_RELPATH = "configs/b210_system/scenarios/tbb-replay-received-at/corpus"
CORPUS_MANIFEST_RELPATH = CORPUS_DIR_RELPATH + "/manifest.json"

#: corpus ID와 그 bulletin-board version (§6.2). A가 과거, B가 현재다.
CORPUS_IDS = ("A", "B")
BULLETIN_BOARD_VERSIONS = {"A": 1, "B": 2}

#: 한 sequence의 fragment 순서 (§6.6). sequence digest도 이 순서로 연결한다.
FRAGMENT_ORDER = ("20", "21-1", "21-2", "22")
FRAGMENT_COUNT = 4

#: TBB wire `start_time`의 epoch (§6.2). 2000-01-01T00:00:00Z.
TBB_START_TIME_EPOCH_SECONDS = 946_684_800

#: endpoint별 송신 허용 corpus (§5.6.1 표). MASS-A는 송신하지 않는다.
ALLOWED_TX_CORPUS_IDS = {
    "roc": ("A", "B"),
    "mass-b": ("A",),
    "mass-a": (),
}

#: endpoint ID → station ID (§5.1). 기존 endpoint TOML의 값과 일치해야 한다.
STATION_IDS = {"roc": 222222222, "mass-b": 333333333, "mass-a": 111111111}

#: corpus manifest의 artifact type (§6.2).
CORPUS_ARTIFACT_TYPE = "VDETER_TBB_REPLAY_CORPUS_V1"

#: manifest 최상위 필수 key. unknown key는 오류다 (fail-closed).
_MANIFEST_REQUIRED_KEYS = frozenset(
    {
        "artifact_type",
        "generator_commit",
        "generator_tool",
        "generated_utc",
        "t_prep_unix_seconds",
        "t_prep_raw_utc_nanoseconds",
        "trusted_clock_id",
        "trusted_clock_generation",
        "signer_certificate_sha256",
        "provisioned_fingerprint",
        "source_station_id",
        "control_station_id",
        "selection_policy",
        "slot_map_digest",
        "slot_map_identical",
        "corpora",
    }
)

#: corpus 항목 필수 key.
_CORPUS_REQUIRED_KEYS = frozenset(
    {
        "corpus_id",
        "bulletin_board_version",
        "absolute_start_utc_seconds",
        "wire_start_time",
        "valid_from_utc_seconds",
        "valid_until_utc_seconds",
        "priority",
        "semantic_fixture_id",
        "semantic_fingerprint",
        "fragments",
        "sequence_sha256",
    }
)

#: fragment 항목 필수 key.
_FRAGMENT_REQUIRED_KEYS = frozenset(
    {
        "fragment_index",
        "message_type",
        "link_id",
        "packet_length",
        "physical_channel",
        "relpath",
        "sha256",
    }
)

#: Link ID는 11로 고정한다 (§6.6).
EXPECTED_LINK_ID = 11
#: production Link 11 profile의 packet length 기대값 (§6.6).
EXPECTED_PACKET_LENGTH = 54


class ScenarioProfileError(ValueError):
    """scenario overlay 계약 위반. RF open 전에 발생한다."""


def _is_sha256(value: object) -> bool:
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(character in "0123456789abcdef" for character in value)
    )


def _require(condition: bool, message: str, **details: object) -> None:
    if not condition:
        if details:
            rendered = " ".join(f"{key}={value!r}" for key, value in sorted(details.items()))
            raise ScenarioProfileError(f"{message} ({rendered})")
        raise ScenarioProfileError(message)


def endpoint_ids() -> tuple[str, ...]:
    """overlay가 다루는 endpoint ID. 정렬 순서를 고정한다."""

    return tuple(sorted(ALLOWED_TX_CORPUS_IDS))


def profile_by_id(profile_id: object) -> TbbScenarioProfile:
    """profile ID로 표의 행을 찾는다. exact match만 하고 표에 없으면 거부한다."""

    row = _PROFILES_BY_ID.get(profile_id) if isinstance(profile_id, str) else None
    _require(row is not None, "알 수 없는 TBB scenario profile ID입니다",
             profile_id=profile_id)
    assert row is not None  # for type checkers
    return row


def profile_by_scenario_id(scenario_id: object) -> TbbScenarioProfile:
    """공개 scenario ID로 표의 행을 찾는다. exact match만 하고 표에 없으면 거부한다."""

    row = (_PROFILES_BY_SCENARIO_ID.get(scenario_id)
           if isinstance(scenario_id, str) else None)
    _require(row is not None, "알 수 없는 TBB scenario ID입니다",
             scenario_id=scenario_id)
    assert row is not None  # for type checkers
    return row


def resolve_profile(profile_id: object, scenario_id: object) -> TbbScenarioProfile:
    """profile ID와 scenario ID가 표의 **같은 행**인지 확인하고 그 행을 돌려준다."""

    row = profile_by_id(profile_id)
    _require(row.scenario_id == scenario_id,
             "profile ID와 scenario ID가 프로필 표의 같은 행이 아닙니다",
             profile_id=profile_id, scenario_id=scenario_id)
    return row


def validate_corpus_manifest(manifest: object, *,
                             selection_policy: str = SELECTION_POLICY) -> dict:
    """corpus manifest를 fail-closed로 검증한다.

    반환은 검증된 manifest다. 한 항목이라도 계약을 벗어나면 예외를 낸다 — 부분 통과나
    기본값 보정은 하지 않는다.

    `selection_policy`는 실행 프로필 행이 받아들이는 manifest 정책이다(공통 명세 5.1).
    manifest 값과 exact-equal이어야 한다. `start_time`이면 Start Time 비교 전제인
    `wire_start_time(A) < wire_start_time(B)`도 여기서 확인한다.
    """

    _require(selection_policy in SELECTION_POLICIES,
             "기대 selection_policy가 received_at·start_time이 아닙니다",
             selection_policy=selection_policy)

    _require(isinstance(manifest, dict), "corpus manifest는 object여야 합니다")
    assert isinstance(manifest, dict)  # for type checkers

    present = frozenset(manifest)
    missing = _MANIFEST_REQUIRED_KEYS - present
    _require(not missing, "corpus manifest에 필수 key가 없습니다", missing=sorted(missing))
    unknown = present - _MANIFEST_REQUIRED_KEYS
    _require(not unknown, "corpus manifest에 unknown key가 있습니다", unknown=sorted(unknown))

    _require(
        manifest["artifact_type"] == CORPUS_ARTIFACT_TYPE,
        "corpus manifest artifact_type이 다릅니다",
        artifact_type=manifest["artifact_type"],
    )
    _require(
        manifest["selection_policy"] == selection_policy,
        f"corpus manifest selection_policy는 {selection_policy}이어야 합니다",
        selection_policy=manifest["selection_policy"],
    )
    _require(
        _is_sha256(manifest["signer_certificate_sha256"]),
        "signer_certificate_sha256이 64자 lowercase hex가 아닙니다",
    )
    _require(
        manifest["slot_map_identical"] is True,
        "A/B slot map이 동일하지 않습니다 — 이번 단계는 동일 slot map만 허용합니다",
    )

    t_prep = manifest["t_prep_unix_seconds"]
    _require(
        isinstance(t_prep, int) and not isinstance(t_prep, bool) and t_prep > 0,
        "t_prep_unix_seconds는 양의 정수여야 합니다",
    )
    raw_ns = manifest["t_prep_raw_utc_nanoseconds"]
    _require(
        isinstance(raw_ns, int) and not isinstance(raw_ns, bool) and raw_ns > 0,
        "t_prep_raw_utc_nanoseconds는 양의 정수여야 합니다",
    )
    _require(
        raw_ns // 1_000_000_000 == t_prep,
        "t_prep_unix_seconds가 raw nanoseconds의 floor division과 다릅니다",
    )

    corpora = manifest["corpora"]
    _require(isinstance(corpora, list), "corpora는 배열이어야 합니다")
    _require(
        len(corpora) == len(CORPUS_IDS),
        "corpora 항목 수가 다릅니다",
        expected=len(CORPUS_IDS),
        actual=len(corpora),
    )

    seen_ids: list[str] = []
    fingerprints: list[str] = []
    priorities: list[int] = []
    for entry in corpora:
        _require(isinstance(entry, dict), "corpora 항목은 object여야 합니다")
        entry_keys = frozenset(entry)
        entry_missing = _CORPUS_REQUIRED_KEYS - entry_keys
        _require(
            not entry_missing, "corpus 항목에 필수 key가 없습니다", missing=sorted(entry_missing)
        )
        entry_unknown = entry_keys - _CORPUS_REQUIRED_KEYS
        _require(
            not entry_unknown,
            "corpus 항목에 unknown key가 있습니다",
            unknown=sorted(entry_unknown),
        )

        corpus_id = entry["corpus_id"]
        _require(corpus_id in CORPUS_IDS, "알 수 없는 corpus_id입니다", corpus_id=corpus_id)
        seen_ids.append(corpus_id)
        _require(
            entry["bulletin_board_version"] == BULLETIN_BOARD_VERSIONS[corpus_id],
            "corpus의 bulletin_board_version이 고정값과 다릅니다",
            corpus_id=corpus_id,
        )
        _require(
            _is_sha256(entry["semantic_fingerprint"]),
            "semantic_fingerprint가 64자 lowercase hex가 아닙니다",
            corpus_id=corpus_id,
        )
        _require(
            _is_sha256(entry["sequence_sha256"]),
            "sequence_sha256이 64자 lowercase hex가 아닙니다",
            corpus_id=corpus_id,
        )
        fingerprints.append(entry["semantic_fingerprint"])
        priorities.append(entry["priority"])

        wire = entry["wire_start_time"]
        absolute = entry["absolute_start_utc_seconds"]
        _require(
            isinstance(wire, int) and not isinstance(wire, bool) and 0 <= wire <= (1 << 32) - 1,
            "wire_start_time은 0..2^32-1 정수여야 합니다",
            corpus_id=corpus_id,
        )
        _require(
            isinstance(absolute, int) and not isinstance(absolute, bool),
            "absolute_start_utc_seconds는 정수여야 합니다",
            corpus_id=corpus_id,
        )
        _require(
            absolute - TBB_START_TIME_EPOCH_SECONDS == wire,
            "wire_start_time이 absolute_start - 946684800과 다릅니다",
            corpus_id=corpus_id,
        )

        fragments = entry["fragments"]
        _require(isinstance(fragments, list), "fragments는 배열이어야 합니다", corpus_id=corpus_id)
        _require(
            len(fragments) == FRAGMENT_COUNT,
            "fragment 수는 정확히 4개여야 합니다",
            corpus_id=corpus_id,
            actual=len(fragments),
        )
        for position, fragment in enumerate(fragments):
            _require(isinstance(fragment, dict), "fragment 항목은 object여야 합니다")
            fragment_keys = frozenset(fragment)
            fragment_missing = _FRAGMENT_REQUIRED_KEYS - fragment_keys
            _require(
                not fragment_missing,
                "fragment 항목에 필수 key가 없습니다",
                missing=sorted(fragment_missing),
            )
            fragment_unknown = fragment_keys - _FRAGMENT_REQUIRED_KEYS
            _require(
                not fragment_unknown,
                "fragment 항목에 unknown key가 있습니다",
                unknown=sorted(fragment_unknown),
            )
            _require(
                fragment["fragment_index"] == FRAGMENT_ORDER[position],
                "fragment 순서가 20 -> 21-1 -> 21-2 -> 22가 아닙니다",
                corpus_id=corpus_id,
                position=position,
                fragment_index=fragment["fragment_index"],
            )
            _require(
                fragment["link_id"] == EXPECTED_LINK_ID,
                "fragment link_id는 11이어야 합니다",
                corpus_id=corpus_id,
            )
            _require(
                fragment["packet_length"] == EXPECTED_PACKET_LENGTH,
                "fragment packet_length가 Link 11 기대값과 다릅니다",
                corpus_id=corpus_id,
                packet_length=fragment["packet_length"],
            )
            _require(
                _is_sha256(fragment["sha256"]),
                "fragment sha256이 64자 lowercase hex가 아닙니다",
                corpus_id=corpus_id,
            )
            relpath = fragment["relpath"]
            # tracked corpus는 고정 디렉터리 아래를 가리키고, Type 0 runtime corpus는
            # corpus 디렉터리 자체가 base인 flat 파일 이름을 쓴다 (v1.13 §7.1).
            # 두 경우 모두 부모 참조·절대경로·하위 경로는 허용하지 않는다.
            _require(
                isinstance(relpath, str)
                and (relpath.startswith(CORPUS_DIR_RELPATH + "/")
                     or ("/" not in relpath and "\\" not in relpath
                         and relpath not in ("", ".", ".."))),
                "fragment relpath가 corpus 디렉터리 밖입니다",
                corpus_id=corpus_id,
                relpath=relpath,
            )

    _require(
        sorted(seen_ids) == sorted(CORPUS_IDS),
        "corpora가 A와 B를 각각 한 번 담고 있지 않습니다",
        seen=sorted(seen_ids),
    )
    _require(
        len(set(fingerprints)) == len(fingerprints),
        "A와 B의 semantic fingerprint가 같습니다 — 서로 달라야 합니다",
    )
    _require(
        len(set(priorities)) == 1,
        "A와 B의 priority가 다릅니다 — 동일해야 합니다",
        priorities=priorities,
    )
    if selection_policy == "start_time":
        # Start Time 비교가 A를 과거로 판정하려면 생성된 corpus가 그 전제를 만족해야
        # 한다. 장치를 열기 전에 확정한다 (공통 명세 5.2, C15). `received_at` 경로에는
        # 더하지 않는다 — 공격·Type 0 동작을 바꾸지 않는다.
        start_a = corpus_entry(manifest, "A")["wire_start_time"]
        start_b = corpus_entry(manifest, "B")["wire_start_time"]
        _require(
            start_a < start_b,
            "start_time manifest의 wire_start_time(A)가 B보다 이르지 않습니다",
            wire_start_time_a=start_a,
            wire_start_time_b=start_b,
        )
    return manifest


def corpus_entry(manifest: dict, corpus_id: str) -> dict:
    """검증된 manifest에서 corpus 항목 하나를 꺼낸다."""

    for entry in manifest["corpora"]:
        if entry["corpus_id"] == corpus_id:
            return entry
    raise ScenarioProfileError(f"corpus {corpus_id!r}가 manifest에 없습니다")


def sequence_sha256(fragment_bytes) -> str:
    """corpus manifest와 **같은 규칙**의 sequence digest (§6.6).

    fragment bytes를 `20 → 21-1 → 21-2 → 22` 순서로 이어 붙여 SHA-256을 낸다.
    `apps/standalone/corpus_builder.py`가 manifest를 만들 때 쓴 규칙과 동일하며,
    별도 규칙을 만들지 않는다.
    """

    import hashlib

    digest = hashlib.sha256()
    for payload in fragment_bytes:
        digest.update(payload)
    return digest.hexdigest()


def _resolved_corpus_path(vdeter_root: str, relpath: str,
                          corpus_dir_relpath: str | None = None) -> str:
    """corpus 파일의 실제 경로. 경로 이탈과 symlink 우회를 거부한다.

    기본은 지금까지와 같다 — `relpath`는 manifest가 선언한 **VDETER root 기준**
    상대경로이고 `CORPUS_DIR_RELPATH` 아래여야 한다 (§5.6.1).

    `corpus_dir_relpath=""`를 주면 **flat layout**이다: `vdeter_root` 자체가 corpus
    디렉터리이고 `relpath`는 파일 이름 하나다. Type 0 runtime corpus가 이 모양이다
    (v1.13 §7.1). 절대경로·부모 참조·디렉터리 이탈 symlink 거부는 두 경우 모두
    동일하게 적용한다.
    """

    import os

    if corpus_dir_relpath is None:
        corpus_dir_relpath = CORPUS_DIR_RELPATH
    if os.path.isabs(relpath) or relpath.startswith(("/", "\\")):
        raise ScenarioProfileError(
            f"corpus relpath가 절대경로입니다: {relpath!r}")
    normalized = relpath.replace("\\", "/")
    if ".." in normalized.split("/"):
        raise ScenarioProfileError(
            f"corpus relpath에 부모 참조가 있습니다: {relpath!r}")
    if corpus_dir_relpath:
        if not normalized.startswith(corpus_dir_relpath + "/"):
            raise ScenarioProfileError(
                f"corpus relpath가 corpus 디렉터리 밖입니다: {relpath!r}")
    elif "/" in normalized:
        raise ScenarioProfileError(
            f"flat corpus relpath에 하위 경로가 있습니다: {relpath!r}")
    corpus_root = os.path.realpath(os.path.join(vdeter_root, corpus_dir_relpath))
    resolved = os.path.realpath(os.path.join(vdeter_root, normalized))
    # symlink를 따라간 뒤에도 corpus 디렉터리 안이어야 한다.
    if os.path.commonpath([corpus_root, resolved]) != corpus_root:
        raise ScenarioProfileError(
            f"corpus 경로가 symlink로 디렉터리를 벗어났습니다: {relpath!r}")
    if not os.path.isfile(resolved):
        raise ScenarioProfileError(f"corpus 파일이 없습니다: {relpath!r}")
    return resolved


def load_corpus_sequence(vdeter_root: str, manifest: dict, corpus_id: str,
                         *, manifest_sha256: str | None = None,
                         corpus_dir_relpath: str | None = None) -> dict:
    """frozen corpus 한 sequence를 **읽기만** 해서 검증된 형태로 돌려준다 (§6.2·§6.6).

    runtime에서 재서명·재인코딩하지 않는다 — tracked bytes를 그대로 쓴다. 검증 항목:

    - `manifest_sha256`을 주면 resolved profile 값과 일치해야 한다
    - fragment 정확히 4개, 순서 `20 → 21-1 → 21-2 → 22`
    - 각 파일의 SHA-256이 manifest 값과 일치
    - 각 packet이 `EXPECTED_PACKET_LENGTH` bytes
    - 모든 fragment의 Link ID가 `EXPECTED_LINK_ID`
    - 이어 붙인 sequence digest가 manifest의 `sequence_sha256`과 일치

    반환에는 raw bytes가 들어 있다. **호출자는 이 bytes를 request body에 실어서는 안
    된다** — 요청은 digest만 참조한다 (§5.7).
    """

    import hashlib
    import json
    import os

    if manifest_sha256 is not None:
        # flat layout(`corpus_dir_relpath=""`)에서는 base 자체가 corpus 디렉터리다.
        manifest_at = (os.path.join(vdeter_root, "manifest.json")
                       if corpus_dir_relpath == ""
                       else _manifest_path(vdeter_root))
        with open(manifest_at, "rb") as handle:
            observed = hashlib.sha256(handle.read()).hexdigest()
        if observed != manifest_sha256:
            raise ScenarioProfileError(
                "corpus manifest digest가 resolved profile과 다릅니다",
            )
        del json  # manifest는 이미 검증된 dict로 들어온다

    entry = corpus_entry(manifest, corpus_id)
    fragments = entry["fragments"]
    _require(len(fragments) == FRAGMENT_COUNT,
             f"corpus {corpus_id} fragment 수가 {FRAGMENT_COUNT}가 아닙니다",
             observed=len(fragments))
    observed_order = tuple(item["fragment_index"] for item in fragments)
    _require(observed_order == FRAGMENT_ORDER,
             f"corpus {corpus_id} fragment 순서가 다릅니다",
             observed=list(observed_order))

    loaded = []
    for fragment in fragments:
        path = _resolved_corpus_path(vdeter_root, fragment["relpath"],
                                     corpus_dir_relpath)
        with open(path, "rb") as handle:
            payload = handle.read()
        digest = hashlib.sha256(payload).hexdigest()
        _require(digest == fragment["sha256"],
                 f"corpus {corpus_id} {fragment['fragment_index']} bytes digest 불일치",
                 expected=fragment["sha256"], observed=digest)
        _require(len(payload) == EXPECTED_PACKET_LENGTH,
                 f"corpus {corpus_id} {fragment['fragment_index']} packet 길이가 "
                 f"{EXPECTED_PACKET_LENGTH} bytes가 아닙니다",
                 observed=len(payload))
        _require(fragment["link_id"] == EXPECTED_LINK_ID,
                 f"corpus {corpus_id} {fragment['fragment_index']} Link ID가 "
                 f"{EXPECTED_LINK_ID}이 아닙니다",
                 observed=fragment["link_id"])
        loaded.append({
            "fragment_index": fragment["fragment_index"],
            "message_type": fragment["message_type"],
            "link_id": fragment["link_id"],
            "physical_channel": fragment["physical_channel"],
            "packet": payload,
            "packet_sha256": digest,
        })

    recomputed = sequence_sha256([item["packet"] for item in loaded])
    _require(recomputed == entry["sequence_sha256"],
             f"corpus {corpus_id} sequence digest 불일치",
             expected=entry["sequence_sha256"], observed=recomputed)

    return {
        "corpus_id": corpus_id,
        "bulletin_board_version": entry["bulletin_board_version"],
        "semantic_fingerprint": entry["semantic_fingerprint"],
        "sequence_sha256": recomputed,
        "valid_from_utc_nanoseconds": entry["valid_from_utc_seconds"] * 1_000_000_000,
        "valid_until_utc_nanoseconds": entry["valid_until_utc_seconds"] * 1_000_000_000,
        "fragments": tuple(loaded),
    }


def _manifest_path(vdeter_root: str) -> str:
    import os

    return os.path.join(vdeter_root, CORPUS_MANIFEST_RELPATH)


def assert_tx_allowed(endpoint_id: str, corpus_id: str) -> None:
    """이 endpoint가 이 corpus를 송신할 수 있는가 (§5.6.1 표). fail-closed다."""

    allowed = ALLOWED_TX_CORPUS_IDS.get(endpoint_id.strip().lower())
    if allowed is None:
        raise ScenarioProfileError(
            f"알 수 없는 endpoint입니다: {endpoint_id!r}")
    if corpus_id not in allowed:
        raise ScenarioProfileError(
            f"{endpoint_id}는 corpus {corpus_id!r}를 송신할 수 없습니다")


def allowlist_entries(manifest: dict) -> tuple[dict, ...]:
    """`[[tbb.allowlist]]`에 넣을 항목을 **A, B 순서로** 만든다 (§5.6.1).

    순서가 곧 bring-up canonical(A)과 후속(B)의 순서다. 정렬을 호출자에게 맡기지 않는다.
    """

    entries = []
    for corpus_id in CORPUS_IDS:
        entry = corpus_entry(manifest, corpus_id)
        entries.append(
            {
                "bulletin_board_version": entry["bulletin_board_version"],
                "start_time": entry["wire_start_time"],
                "fingerprint": entry["semantic_fingerprint"],
            }
        )
    return tuple(entries)


def render_tbb_section(manifest: dict, *,
                       selection_policy: str = SELECTION_POLICY) -> str:
    """세 endpoint 공통 `[tbb]` 섹션 본문.

    `selection_policy`를 **항상 명시**한다 — 생략하면 loader가 fail-closed 기본값
    `start_time`으로 후퇴하므로, overlay는 그 경로를 만들지 않는다. 값은 실행 프로필
    행의 정책으로 검증된 manifest 값이다 (공통 명세 5.1).
    """

    validated = validate_corpus_manifest(manifest, selection_policy=selection_policy)
    lines = [
        "",
        "[tbb]",
        f'selection_policy = "{validated["selection_policy"]}"',
        f"switch_offset_seconds = {SWITCH_OFFSET_SECONDS}",
    ]
    for entry in allowlist_entries(manifest):
        lines.extend(
            [
                "",
                "[[tbb.allowlist]]",
                f"bulletin_board_version = {entry['bulletin_board_version']}",
                f"start_time = {entry['start_time']}",
                f'fingerprint = "{entry["fingerprint"]}"',
            ]
        )
    return "\n".join(lines) + "\n"


def render_scenario_section(manifest: dict, *, endpoint: str, manifest_sha256: str,
                            profile_id: str = PROFILE_ID) -> str:
    """endpoint별 `[scenario_tbb_replay]` 섹션 본문 (§5.6.1).

    `profile_id`는 실행 프로필 행을 고른다. 섹션의 `profile_id`·`scenario_id`는 그 행의
    값이고 manifest는 그 행의 정책으로 검증한다 (공통 명세 5.2).
    """

    row = profile_by_id(profile_id)
    validate_corpus_manifest(manifest, selection_policy=row.selection_policy)
    _require(endpoint in ALLOWED_TX_CORPUS_IDS, "알 수 없는 endpoint입니다", endpoint=endpoint)
    _require(
        _is_sha256(manifest_sha256),
        "corpus_manifest_sha256이 64자 lowercase hex가 아닙니다",
    )
    allowed = ALLOWED_TX_CORPUS_IDS[endpoint]
    rendered = ", ".join(f'"{corpus_id}"' for corpus_id in allowed)
    return (
        "\n"
        "[scenario_tbb_replay]\n"
        f'profile_id = "{row.profile_id}"\n'
        f'scenario_id = "{row.scenario_id}"\n'
        f'canonical_bringup_corpus_id = "{CANONICAL_BRINGUP_CORPUS_ID}"\n'
        f'corpus_manifest_relpath = "{RUNTIME_CORPUS_MANIFEST_RELPATH}"\n'
        f'corpus_manifest_sha256 = "{manifest_sha256}"\n'
        f"allowed_tx_corpus_ids = [{rendered}]\n"
    )


def resolved_config_set_sha256(
    *, resolved_config_sha256: dict, manifest_sha256: str,
    profile_id: str = PROFILE_ID,
) -> str:
    """공통 config-set digest (§5.6.1).

    endpoint ID 순으로 정렬한 `(endpoint_id, resolved_config_sha256)` 목록과 scenario
    profile ID, corpus manifest SHA-256을 canonical JSON으로 직렬화한 SHA-256이다.
    세 endpoint의 개별 digest는 역할이 달라 서로 같을 필요가 없지만, 이 값과
    `corpus_manifest_sha256`은 controller와 세 endpoint가 모두 동일하게 보고해야 한다.

    `profile_id`는 실행 프로필 ID다. digest에 들어가므로 digest 일치가 곧 프로필 일치다
    (공통 명세 5.4).
    """

    profile_by_id(profile_id)
    _require(
        _is_sha256(manifest_sha256),
        "corpus_manifest_sha256이 64자 lowercase hex가 아닙니다",
    )
    expected = endpoint_ids()
    _require(
        tuple(sorted(resolved_config_sha256)) == expected,
        "config-set digest 입력의 endpoint 집합이 다릅니다",
        expected=list(expected),
        actual=sorted(resolved_config_sha256),
    )
    for endpoint, digest in sorted(resolved_config_sha256.items()):
        _require(
            _is_sha256(digest),
            "resolved_config_sha256이 64자 lowercase hex가 아닙니다",
            endpoint=endpoint,
        )
    payload = {
        "profile_id": profile_id,
        "corpus_manifest_sha256": manifest_sha256,
        "endpoints": [
            {"endpoint_id": endpoint, "resolved_config_sha256": resolved_config_sha256[endpoint]}
            for endpoint in sorted(resolved_config_sha256)
        ],
    }
    return canonical_sha256(payload)


__all__ = (
    "ATTACK_PROFILE",
    "DEFENSE_PROFILE",
    "DEFENSE_PROFILE_ID",
    "DEFENSE_SCENARIO_ID",
    "EXECUTION_SPAN_FULL",
    "EXECUTION_SPAN_FUNCTIONAL",
    "FUNCTIONAL_PROFILE",
    "FUNCTIONAL_PROFILE_ID",
    "FUNCTIONAL_SCENARIO_ID",
    "PROFILES",
    "PROFILE_IDS",
    "SCENARIO_IDS",
    "SELECTION_POLICIES",
    "TbbScenarioProfile",
    "profile_by_id",
    "profile_by_scenario_id",
    "resolve_profile",
    "ALLOWED_TX_CORPUS_IDS",
    "BULLETIN_BOARD_VERSIONS",
    "CANONICAL_BRINGUP_CORPUS_ID",
    "CORPUS_ARTIFACT_TYPE",
    "CORPUS_DIR_RELPATH",
    "RUNTIME_CORPUS_DIRNAME",
    "RUNTIME_CORPUS_MANIFEST_RELPATH",
    "CORPUS_IDS",
    "CORPUS_MANIFEST_RELPATH",
    "EXPECTED_LINK_ID",
    "EXPECTED_PACKET_LENGTH",
    "FRAGMENT_COUNT",
    "FRAGMENT_ORDER",
    "PROFILE_ID",
    "SCENARIO_ID",
    "SELECTION_POLICY",
    "STATION_IDS",
    "SWITCH_OFFSET_SECONDS",
    "TBB_START_TIME_EPOCH_SECONDS",
    "ScenarioProfileError",
    "allowlist_entries",
    "assert_tx_allowed",
    "corpus_entry",
    "load_corpus_sequence",
    "endpoint_ids",
    "render_scenario_section",
    "render_tbb_section",
    "resolved_config_set_sha256",
    "sequence_sha256",
    "validate_corpus_manifest",
)
