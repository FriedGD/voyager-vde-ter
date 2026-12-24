"""TBB 수용·선택 규칙 (`DR-STAGE4-MAC-004` §3.1; 도입 기록은 Stage 8 TBB replay 지원 명세 §6~§7).

**수용(admission) ≠ 선택(selection).** 수용 실패는 오류이고, 수용된 후보가 선택되지 않는
것은 정상이며 오류 code를 만들지 않는다(`TBB-C05`·`TBB-C13`).

이 module은 순수 함수만 둔다. 상태 전이·command 발행·시각 조회는 coordinator가 한다.
계측·trace·evidence를 만들지 않는다.
"""

from __future__ import annotations

from ..common.contracts.message import VerifiedTbb
from ..common.exceptions import InvalidValueError
from .models import TbbSelectionPolicy, VerifiedTbbCandidate
from .tbb import (
    CanonicalStage4TbbProfile,
    TBB_START_TIME_EPOCH_SECONDS,
    VALIDITY_UNIT_NANOSECONDS,
    received_tbb_fingerprint,
)
from .tdma import NANOSECONDS_PER_SECOND


class TbbAdmissionOutcome:
    """`admit_verified_tbb`의 판정 종류. 오류 code는 coordinator가 붙인다."""

    #: allowlist와 일치하고 만료되지 않음 — 후보로 수용한다.
    ACCEPTED = "ACCEPTED"
    #: 배치 station identity와 다르다.
    UNEXPECTED_CONTROL_STATION = "UNEXPECTED_CONTROL_STATION"
    #: allowlist 중 어느 fingerprint와도 같지 않다.
    FIXTURE_MISMATCH = "FIXTURE_MISMATCH"
    #: 이미 만료됐다(`now >= valid_until`).
    EXPIRED = "EXPIRED"


def received_validity_window(bulletin_board) -> tuple[int, int]:
    """수신 TBB **자신의** `start_time`·`validity`로 유효 구간을 계산한다 (`TBB-C12`·`TBB-C34`).

    로컬 fixture 값으로 대체하지 않는다. 반환은 `[valid_from, valid_until)` UTC 나노초다.
    """

    valid_from = (
        TBB_START_TIME_EPOCH_SECONDS + bulletin_board.start_time
    ) * NANOSECONDS_PER_SECOND
    valid_until = valid_from + bulletin_board.validity * VALIDITY_UNIT_NANOSECONDS
    return valid_from, valid_until


def allowlist_entry_for(
    verified: VerifiedTbb, allowlist: tuple[CanonicalStage4TbbProfile, ...]
) -> tuple[CanonicalStage4TbbProfile | None, str]:
    """수신 TBB의 semantic fingerprint와 정확히 일치하는 allowlist 항목을 찾는다.

    wildcard나 "서명만 유효하면 수용"은 사용하지 않는다(`TBB-C08`). 각 항목의
    `semantic_fixture_id`·`semantic_schema`로 투영해 **그 항목의 기준으로** 비교한다.
    반환은 `(항목 또는 None, 계산된 fingerprint)`이며 fingerprint는 첫 항목 기준이다.
    """

    if not allowlist:
        raise InvalidValueError("allowlist_entry_for: allowlist가 비어 있습니다")
    first_fingerprint = ""
    for index, entry in enumerate(allowlist):
        _canonical, fingerprint = received_tbb_fingerprint(
            verified, entry.semantic_fixture_id, schema=entry.semantic_schema
        )
        if index == 0:
            first_fingerprint = fingerprint
        if fingerprint == entry.canonical_tbb_fingerprint:
            return entry, fingerprint
    return None, first_fingerprint


def admit_verified_tbb(
    verified: VerifiedTbb,
    *,
    allowlist: tuple[CanonicalStage4TbbProfile, ...],
    now_utc_nanoseconds: int,
    received_at_nanoseconds: int,
) -> tuple[str, VerifiedTbbCandidate | None, str]:
    """수용 판정 (`TBB-C05`). 활성 TBB 유무와 무관하게 같은 순서로 본다.

    ① station identity → ② allowlist fingerprint → ③ 만료 여부. 서명·trust 검증은 Link가
    이미 끝냈다. `valid_from <= now`는 **수용 조건이 아니다**(`TBB-C07`) — lead 구간의 사전
    수용을 허용해야 하기 때문이다.

    반환은 `(outcome, candidate 또는 None, fingerprint)`.
    """

    entry, fingerprint = allowlist_entry_for(verified, allowlist)
    reference = allowlist[0]
    if (
        verified.source_id.value != reference.source_id.value
        or verified.control_station_id != reference.control_station_id
    ):
        return TbbAdmissionOutcome.UNEXPECTED_CONTROL_STATION, None, fingerprint
    if entry is None:
        return TbbAdmissionOutcome.FIXTURE_MISMATCH, None, fingerprint
    valid_from, valid_until = received_validity_window(verified.bulletin_board)
    if now_utc_nanoseconds >= valid_until:
        return TbbAdmissionOutcome.EXPIRED, None, fingerprint
    candidate = VerifiedTbbCandidate(
        fingerprint=fingerprint,
        bulletin_board_version=verified.bulletin_board_version,
        source_id=verified.source_id,
        control_station_id=verified.control_station_id,
        priority=verified.bulletin_board.service_area.priority,
        valid_from_nanoseconds=valid_from,
        valid_until_nanoseconds=valid_until,
        received_at_nanoseconds=received_at_nanoseconds,
        slot_map=entry.slot_map,
    )
    return TbbAdmissionOutcome.ACCEPTED, candidate, fingerprint


def store_candidate(
    candidates: tuple[VerifiedTbbCandidate, ...], candidate: VerifiedTbbCandidate
) -> tuple[tuple[VerifiedTbbCandidate, ...], bool]:
    """fingerprint를 key로 후보를 저장한다 (`TBB-C02`·`TBB-C46`).

    동일 fingerprint 재수신은 **새 항목을 추가하지 않고 기존 항목을 갱신**한다. 갱신되는
    것은 `received_at_nanoseconds`뿐이며, 활성 상태나 활성화 시각은 이 함수가 건드리지
    않는다. 반환은 `(새 저장소, 신규 여부)`.
    """

    for index, existing in enumerate(candidates):
        if existing.fingerprint == candidate.fingerprint:
            if candidate.received_at_nanoseconds <= existing.received_at_nanoseconds:
                # 바뀔 것이 없으면 **같은 tuple을 그대로** 돌려준다. duplicate 재수신이
                # 무의미한 state 교체를 만들지 않게 한다 (`TBB-C46`).
                return candidates, False
            updated = VerifiedTbbCandidate(
                fingerprint=existing.fingerprint,
                bulletin_board_version=existing.bulletin_board_version,
                source_id=existing.source_id,
                control_station_id=existing.control_station_id,
                priority=existing.priority,
                valid_from_nanoseconds=existing.valid_from_nanoseconds,
                valid_until_nanoseconds=existing.valid_until_nanoseconds,
                received_at_nanoseconds=candidate.received_at_nanoseconds,
                slot_map=existing.slot_map,
            )
            return candidates[:index] + (updated,) + candidates[index + 1 :], False
    return candidates + (candidate,), True


def prune_expired(
    candidates: tuple[VerifiedTbbCandidate, ...], now_utc_nanoseconds: int
) -> tuple[VerifiedTbbCandidate, ...]:
    """만료 후보를 저장소에서 제거한다 (`TBB-C49`·`TBB-C51`)."""

    return tuple(
        item for item in candidates if not item.is_expired_at(now_utc_nanoseconds)
    )


def select_candidate(
    candidates: tuple[VerifiedTbbCandidate, ...],
    *,
    policy: TbbSelectionPolicy,
    now_utc_nanoseconds: int,
    active_fingerprint: str | None = None,
) -> VerifiedTbbCandidate | None:
    """선택 규칙 (`TBB-C12`~`TBB-C14`). 결정적이어야 한다.

    ① 그 시점에 유효한 후보만 대상 → ② `priority`가 더 높은(값이 작은) 쪽 →
    ③ 정책이 정하는 recency → ④ fingerprint 사전순 오름차순.
    ④의 동률 대상에 현재 활성 TBB가 포함되면 **현재 활성을 유지**한다(fail-closed hold).
    """

    if not isinstance(policy, TbbSelectionPolicy):
        raise InvalidValueError("select_candidate: TbbSelectionPolicy가 필요합니다")
    eligible = [item for item in candidates if item.is_valid_at(now_utc_nanoseconds)]
    if not eligible:
        return None

    def recency(item: VerifiedTbbCandidate) -> int:
        if policy is TbbSelectionPolicy.RECEIVED_AT:
            return item.received_at_nanoseconds
        return item.valid_from_nanoseconds

    best = min(
        eligible,
        key=lambda item: (item.priority, -recency(item), item.fingerprint),
    )
    if active_fingerprint is None:
        return best
    tied = [
        item
        for item in eligible
        if item.priority == best.priority and recency(item) == recency(best)
    ]
    for item in tied:
        if item.fingerprint == active_fingerprint:
            # fail-closed hold: 동률이면 이미 확정된 활성을 유지한다.
            return item
    return best


__all__ = (
    "TbbAdmissionOutcome",
    "admit_verified_tbb",
    "allowlist_entry_for",
    "prune_expired",
    "received_validity_window",
    "select_candidate",
    "store_candidate",
)
