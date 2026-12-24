"""TBB A/B run-preparation plan — schema·검증·렌더링 (`TBB-C41`·`TBB-C42`).

**이 module이 plan 계약의 소유자다.** `VDETER/tools/tbb_allowlist_plan.py`는 이 계약의
**producer**일 뿐이고, config 생성 경로(`apps/standalone/local_config.py`)는 여기만 쓴다.
배포물에 들어가지 않는 `tools`를 런타임에 import 하지 않기 위해서다.

plan은 그 run의 A/B TBB를 확정한다:

- `selection_policy` — `start_time` | `received_at` (배치가 고른다. A→B switch는 못 고친다)
- `switch_offset_seconds` — 기준점(`publish_service_start` COMMIT)에서 A→B 교체까지 (`TBB-C57b`)
- `allowlist` — A, B 두 항목의 version·start_time·semantic fingerprint

fail-closed다. A/B mode를 **요청했는데**(= plan을 넘겼는데) plan이 없거나 불완전하거나
배치와 fingerprint가 어긋나면 **B210을 열기 전에** 거부한다. 조용히 단일 fixture로
되돌아가지 않는다.
"""

from __future__ import annotations

ARTIFACT_TYPE = "VDETER_TBB_AB_PLAN_V1"

#: plan 최상위 필수 key.
REQUIRED_KEYS = frozenset({
    "artifact_type",
    "selection_policy",
    "switch_offset_seconds",
    "allowlist",
})
#: `allowlist` 항목의 필수 key.
ENTRY_KEYS = frozenset({"bulletin_board_version", "start_time", "fingerprint"})
#: 허용 정책. 값은 `MacRuntimeProfile.tbb_selection_policy`와 같은 문자열이다.
POLICIES = ("start_time", "received_at")
#: A/B 교체에는 두 항목이면 충분하다. 상한을 둬서 유계로 만든다 (`TBB-C02`).
MAX_ENTRIES = 4
#: `switch_offset_seconds` 허용 범위. config loader와 같은 값이다.
MAX_SWITCH_OFFSET_SECONDS = 3_600


class TbbPlanError(ValueError):
    """plan이 계약을 만족하지 않는다. 호출자는 이것을 RF 이전 거부로 다뤄야 한다."""


def _require(condition, message: str) -> None:
    if not condition:
        raise TbbPlanError(message)


def _integer(value, low: int, high: int, name: str) -> int:
    _require(
        not isinstance(value, bool) and isinstance(value, int) and low <= value <= high,
        f"tbb plan: {name}은 {low}..{high} 정수여야 합니다 (받은 값 {value!r})",
    )
    return value


def validate_plan(plan) -> dict:
    """plan을 검증해 정규화한 dict를 돌려준다. 실패는 :class:`TbbPlanError`.

    unknown key는 허용한다 — producer가 근거 값(`t_prep_*` 등)을 함께 싣기 때문이다.
    다만 **소비되는 값**은 전부 여기서 형식·범위를 확인한다.
    """

    _require(isinstance(plan, dict), "tbb plan: table이어야 합니다")
    missing = sorted(REQUIRED_KEYS - set(plan))
    _require(not missing, f"tbb plan: 필수 key가 없습니다 — {', '.join(missing)}")
    _require(
        plan["artifact_type"] == ARTIFACT_TYPE,
        f"tbb plan: artifact_type이 {ARTIFACT_TYPE}이어야 합니다 "
        f"(받은 값 {plan['artifact_type']!r})",
    )

    policy = plan["selection_policy"]
    _require(
        policy in POLICIES,
        f"tbb plan: selection_policy는 {'|'.join(POLICIES)}여야 합니다 (받은 값 {policy!r})",
    )
    offset = _integer(
        plan["switch_offset_seconds"], 0, MAX_SWITCH_OFFSET_SECONDS,
        "switch_offset_seconds",
    )

    entries = plan["allowlist"]
    _require(isinstance(entries, (list, tuple)), "tbb plan: allowlist는 배열이어야 합니다")
    _require(entries, "tbb plan: allowlist가 비어 있습니다")
    _require(
        len(entries) <= MAX_ENTRIES,
        f"tbb plan: allowlist는 최대 {MAX_ENTRIES}개입니다 (받은 개수 {len(entries)})",
    )

    normalised = []
    for index, entry in enumerate(entries):
        _require(isinstance(entry, dict), f"tbb plan: allowlist[{index}]가 table이 아닙니다")
        entry_missing = sorted(ENTRY_KEYS - set(entry))
        _require(
            not entry_missing,
            f"tbb plan: allowlist[{index}]에 필수 key가 없습니다 — {', '.join(entry_missing)}",
        )
        version = _integer(
            entry["bulletin_board_version"], 0, 65_535,
            f"allowlist[{index}].bulletin_board_version",
        )
        start_time = _integer(
            entry["start_time"], 0, (1 << 32) - 1, f"allowlist[{index}].start_time"
        )
        fingerprint = entry["fingerprint"]
        _require(
            isinstance(fingerprint, str)
            and len(fingerprint) == 64
            and fingerprint == fingerprint.lower()
            and all(character in "0123456789abcdef" for character in fingerprint),
            f"tbb plan: allowlist[{index}].fingerprint는 64자 lowercase hex여야 합니다",
        )
        normalised.append(
            {
                "bulletin_board_version": version,
                "start_time": start_time,
                "fingerprint": fingerprint,
            }
        )

    prints = [item["fingerprint"] for item in normalised]
    versions = [item["bulletin_board_version"] for item in normalised]
    times = [item["start_time"] for item in normalised]
    _require(len(set(prints)) == len(prints), "tbb plan: allowlist에 중복 fingerprint가 있습니다")
    _require(len(set(versions)) == len(versions), "tbb plan: allowlist에 중복 version이 있습니다")
    _require(
        times == sorted(times) and len(set(times)) == len(times),
        "tbb plan: allowlist는 start_time 오름차순이어야 하며 중복이 없어야 합니다 (`TBB-C63`)",
    )
    if offset > 0:
        _require(
            len(normalised) >= 2,
            "tbb plan: switch_offset_seconds > 0 이면 allowlist가 2개 이상이어야 합니다",
        )

    return {
        "artifact_type": ARTIFACT_TYPE,
        "selection_policy": policy,
        "switch_offset_seconds": offset,
        "allowlist": normalised,
    }


def verify_against_deployment(plan: dict, *, expected_fingerprint: bytes,
                              wideband: bool = True) -> dict:
    """plan의 fingerprint가 **이 배치에서 계산한 값**과 같은지 확인한다.

    같은 파라미터로 board를 다시 만들어 semantic fingerprint를 대조한다. 어긋나면
    `TbbPlanError`다 — 다른 인증서·다른 service area·다른 대역으로 준비한 plan이
    조용히 통과하지 못하게 한다. 이 검사는 **장치를 열기 전에** 돌 수 있다.

    `plan`은 이미 :func:`validate_plan`을 통과한 것이어야 한다.
    """

    from ..mac.tbb import build_allowlist_tbb_profile
    from .deployment import build_deployment_profile, build_tbb_fixture

    _require(
        isinstance(expected_fingerprint, (bytes, bytearray))
        and len(expected_fingerprint) == 6,
        "tbb plan: expected_fingerprint는 6 bytes여야 합니다",
    )
    entries = plan["allowlist"]
    # 배치 canonical(A)은 allowlist의 첫 항목이다 — launcher가 그 날 UTC 자정으로
    # 독립 계산하는 값과 같아야 한다 (`TBB-C64`).
    deployment = build_deployment_profile(
        expected_fingerprint=bytes(expected_fingerprint),
        tbb_fixture=build_tbb_fixture(
            start_time=entries[0]["start_time"],
            validity=_deployment_validity(),
        ),
    )
    mismatches = []
    for entry in entries:
        profile = build_allowlist_tbb_profile(
            deployment,
            bulletin_board_version=entry["bulletin_board_version"],
            start_time=entry["start_time"],
            wideband=wideband,
        )
        if profile.canonical_tbb_fingerprint != entry["fingerprint"]:
            mismatches.append(
                {
                    "bulletin_board_version": entry["bulletin_board_version"],
                    "declared": entry["fingerprint"],
                    "computed": profile.canonical_tbb_fingerprint,
                }
            )
    _require(
        not mismatches,
        "tbb plan: 선언된 fingerprint가 이 배치에서 계산한 값과 다릅니다 — "
        + "; ".join(
            f"version={item['bulletin_board_version']} "
            f"declared={item['declared'][:16]}… computed={item['computed'][:16]}…"
            for item in mismatches
        ),
    )
    return plan


def _deployment_validity() -> int:
    from .deployment import UTC_DAY_TBB_VALIDITY_MINUTES

    return UTC_DAY_TBB_VALIDITY_MINUTES


def render_section(plan: dict, *, include_switch: bool) -> str:
    """endpoint TOML에 붙일 `[tbb]` 블록.

    `include_switch`가 거짓이면 `switch_offset_seconds`를 쓰지 않는다 — A→B 교체는
    **ROC만** 수행하므로 MASS endpoint에는 전환 계획을 싣지 않는다. 수용 allowlist와
    선택 정책은 세 endpoint가 모두 갖는다.

    `plan`은 이미 :func:`validate_plan`을 통과한 것이어야 한다.
    """

    lines = ["", "[tbb]", f'selection_policy = "{plan["selection_policy"]}"']
    if include_switch:
        lines.append(f"switch_offset_seconds = {plan['switch_offset_seconds']}")
    lines.append("")
    for entry in plan["allowlist"]:
        lines.append("[[tbb.allowlist]]")
        lines.append(f"bulletin_board_version = {entry['bulletin_board_version']}")
        lines.append(f"start_time = {entry['start_time']}")
        lines.append(f'fingerprint = "{entry["fingerprint"]}"')
        lines.append("")
    return "\n".join(lines)


__all__ = (
    "ARTIFACT_TYPE",
    "ENTRY_KEYS",
    "MAX_ENTRIES",
    "MAX_SWITCH_OFFSET_SECONDS",
    "POLICIES",
    "REQUIRED_KEYS",
    "TbbPlanError",
    "render_section",
    "validate_plan",
    "verify_against_deployment",
)
