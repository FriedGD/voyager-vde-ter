"""Type 0 lease, RAC 후보 선택과 Short Data limit (`DR-STAGE4-MAC-005`, `006`, `007`).

active SI 우선순위는 유효 Type 0 field(1..511 hexslots) → 활성 TBB field(1..511 hexslots)
→ 둘 다 0일 때만 M.2092-2 §A4-4.21의 official default `235 physical slots`다. 따라서
canonical fixture의 비영 TBB 값 `235`는 official default와 숫자만 같을 뿐 `235 hexslots`다.
"""

from __future__ import annotations

from dataclasses import dataclass

from ..common.errors import Details, ErrorCategory, ErrorCode, Layer
from ..common.identifiers import PhysicalChannel
from ..common.results import Ok, internal_error
from .deployment import OUT_OF_SERVICE_STATUS, SYSTEM_STATUS_NORMAL
from .models import (
    ActiveTbb,
    ShortDataFrameCounter,
    Type0Lease,
)
from .tbb import (
    OFFICIAL_DEFAULT_SELECTION_INTERVAL_PHYSICAL_SLOTS,
    SlotFunction,
    SlotMap,
)
from .tdma import (
    CHANNEL_OFFSETS_NANOSECONDS,
    FRAME_NANOSECONDS,
    HEXSLOT_NANOSECONDS,
    NANOSECONDS_PER_MINUTE,
    TDMA_CHANNEL_COUNT,
    channel_slot_duration_nanoseconds,
    position_at_nanoseconds,
    slot_start_nanoseconds,
)

#: Type 0 lease 수명. **반복 정량측정 계약(FIXED_MEASUREMENT)**이라 `DR-STAGE4-
#: MAC-005`의 240..480초 균등 선택 대신 하한값 240초로 고정한다. 이 배치의 결과는
#: 240초로 정규화한 반복 측정이며, 랜덤 lease 분포에 대한 표준 적합성 주장을 하지
#: 않는다 (`standards_random_lease=false`).
TYPE0_LEASE_SECONDS = 240
#: 결과·명세가 함께 싣는 정책 이름. 값을 만들지 않고 이 상수 하나를 가리킨다.
TYPE0_LEASE_POLICY = "FIXED_MEASUREMENT"
#: 랜덤 lease 표준 적합성 주장 여부. 고정 lease이므로 거짓이다.
TYPE0_LEASE_STANDARDS_RANDOM = False

#: `DR-STAGE4-MAC-006`의 최소 RAC 후보 수.
MINIMUM_RAC_CANDIDATES = 8

#: `DR-STAGE4-MAC-010`의 완료 profile 최대 field SI와 retry gap.
MAX_SELECTION_INTERVAL_FIELD = 511
MAX_SI_NANOSECONDS = MAX_SELECTION_INTERVAL_FIELD * HEXSLOT_NANOSECONDS
MAX_RETRY_GAP_NANOSECONDS = 2 * MAX_SI_NANOSECONDS + FRAME_NANOSECONDS


def _error(code: str, category: ErrorCategory, message: str, **details):
    return internal_error(
        Layer.MAC,
        code,
        category,
        message,
        details=Details.of(**details) if details else Details(),
    )


@dataclass(frozen=True, slots=True)
class ActiveSelectionInterval:
    """현재 유효한 SI와 그 출처. 단위 구분을 보존한다."""

    source: str
    field_value: int
    duration_nanoseconds: int
    is_official_default: bool


def official_default_interval_nanoseconds(reference_utc_nanoseconds: int) -> int:
    """official default `235 physical slots`의 정수 경계 지속시간.

    현재 기준 physical slot부터 235 slots 뒤 경계까지를 정수 경계 함수로 계산하며 고정
    반올림 slot 길이를 누적하지 않는다.
    """

    position = position_at_nanoseconds(reference_utc_nanoseconds)
    start = position.slot_start_nanoseconds()
    hexslot_index = position.hexslot_index
    tdma_channel = position.tdma_channel
    minute_start = position.minute_start_nanoseconds
    remaining = OFFICIAL_DEFAULT_SELECTION_INTERVAL_PHYSICAL_SLOTS
    end = start
    while remaining:
        end = end + channel_slot_duration_nanoseconds(tdma_channel)
        tdma_channel += 1
        if tdma_channel == TDMA_CHANNEL_COUNT:
            tdma_channel = 0
            hexslot_index += 1
            if hexslot_index * HEXSLOT_NANOSECONDS >= NANOSECONDS_PER_MINUTE:
                hexslot_index = 0
                minute_start += NANOSECONDS_PER_MINUTE
            end = slot_start_nanoseconds(minute_start, hexslot_index, 0)
        remaining -= 1
    return end - start


def active_selection_interval(
    *,
    lease: Type0Lease | None,
    slot_map: SlotMap | None,
    reference_utc_nanoseconds: int,
) -> ActiveSelectionInterval:
    """Type 0 → TBB → official default 순의 active SI (`DR-STAGE4-MAC-006`)."""

    if lease is not None and lease.selection_interval:
        return ActiveSelectionInterval(
            source="TYPE0",
            field_value=lease.selection_interval,
            duration_nanoseconds=lease.selection_interval * HEXSLOT_NANOSECONDS,
            is_official_default=False,
        )
    tbb_value = slot_map.selection_interval_hexslots if slot_map is not None else 0
    if tbb_value:
        return ActiveSelectionInterval(
            source="TBB",
            field_value=tbb_value,
            duration_nanoseconds=tbb_value * HEXSLOT_NANOSECONDS,
            is_official_default=False,
        )
    return ActiveSelectionInterval(
        source="OFFICIAL_DEFAULT",
        field_value=OFFICIAL_DEFAULT_SELECTION_INTERVAL_PHYSICAL_SLOTS,
        duration_nanoseconds=official_default_interval_nanoseconds(reference_utc_nanoseconds),
        is_official_default=True,
    )


def active_short_data_limit(
    *, lease: Type0Lease | None, slot_map: SlotMap | None
) -> int:
    """override lease가 있으면 그 값을, 없으면 활성 TBB 값을 사용한다."""

    if lease is not None:
        return lease.short_data_limit
    return slot_map.short_data_limit if slot_map is not None else 0


def active_system_status(lease: Type0Lease | None) -> int:
    return lease.system_status if lease is not None else SYSTEM_STATUS_NORMAL


def blocks_new_admission(lease: Type0Lease | None) -> bool:
    """`system_status=20/30`은 신규 RAC 요청·Short Data를 차단한다."""

    return active_system_status(lease) in OUT_OF_SERVICE_STATUS


def lease_seconds() -> int:
    """Type 0 lease 수명 — 고정 240초 (`FIXED_MEASUREMENT`).

    난수를 쓰지 않는다. `RandomSource`를 받아 버리는 형식적 호출도 남기지
    않는다 — 호출 자체가 없어야 다른 난수 소비자의 순서가 바뀌지 않는다.
    """

    return TYPE0_LEASE_SECONDS


#: 구조적 자원 부족의 structured marker. 재시도로 해소될 수 없는 거부임을
#: 상위 계층이 **시나리오를 모른 채** 알 수 있게 한다.
RESOURCE_UNAVAILABLE_REASON_STRUCTURAL_RAC = "STRUCTURAL_RAC_CAPACITY"

#: active short-data limit가 0 이하라 정책이 바뀌기 전에는 어떤 Short Data도
#: 허용되지 않는다. 양수 limit의 frame 예산 소진과 **다른 사유**다.
RESOURCE_UNAVAILABLE_REASON_STRUCTURAL_SHORT_DATA_LIMIT = (
    "STRUCTURAL_SHORT_DATA_LIMIT")

#: 그 거부의 재시도 처분. 상위 계층은 이 값만 보고 terminal 여부를 정한다.
#: 사유 이름을 개별 분기하지 않게 하려는 것이 이 field의 목적이다.
RETRY_DISPOSITION_TERMINAL = "TERMINAL"


@dataclass(frozen=True, slots=True)
class SlotCandidate:
    """RAC/ASC/DSCH 후보 slot 하나."""

    physical_channel: PhysicalChannel
    tdma_channel: int
    slot_in_frame: int
    frame_ordinal: int
    logical_channel: int
    start_nanoseconds: int
    duration_nanoseconds: int

    @property
    def end_nanoseconds(self) -> int:
        return self.start_nanoseconds + self.duration_nanoseconds


def enumerate_function_slots(
    *,
    slot_map: SlotMap,
    function: SlotFunction,
    physical_channel: PhysicalChannel,
    from_utc_nanoseconds: int,
    until_utc_nanoseconds: int,
    transmit: bool | None = None,
) -> tuple[SlotCandidate, ...]:
    """반개구간 `[from, until)` 안에서 해당 function의 slot 시작을 오름차순으로 모은다."""

    from .tdma import EPOCH_2000_UTC_NANOSECONDS, frame_ordinal_at_nanoseconds

    if until_utc_nanoseconds <= from_utc_nanoseconds:
        return ()
    entries = slot_map.slots_for(
        physical_channel=physical_channel, function=function, transmit=transmit
    )
    if not entries:
        return ()
    first_frame = frame_ordinal_at_nanoseconds(from_utc_nanoseconds)
    last_frame = frame_ordinal_at_nanoseconds(max(until_utc_nanoseconds - 1, from_utc_nanoseconds))
    candidates: list[SlotCandidate] = []
    for frame_ordinal in range(first_frame, last_frame + 1):
        frame_start = EPOCH_2000_UTC_NANOSECONDS + frame_ordinal * FRAME_NANOSECONDS
        for entry in entries:
            start = (
                frame_start
                + entry.slot_in_frame * HEXSLOT_NANOSECONDS
                + CHANNEL_OFFSETS_NANOSECONDS[entry.tdma_channel]
            )
            if start < from_utc_nanoseconds or start >= until_utc_nanoseconds:
                continue
            candidates.append(
                SlotCandidate(
                    physical_channel=entry.physical_channel,
                    tdma_channel=entry.tdma_channel,
                    slot_in_frame=entry.slot_in_frame,
                    frame_ordinal=frame_ordinal,
                    logical_channel=entry.logical_channel,
                    start_nanoseconds=start,
                    duration_nanoseconds=channel_slot_duration_nanoseconds(entry.tdma_channel),
                )
            )
    candidates.sort(key=lambda item: (item.start_nanoseconds, item.tdma_channel))
    return tuple(candidates)


def maximum_rac_candidates_per_interval(
    *,
    slot_map: SlotMap,
    physical_channel: PhysicalChannel,
    interval_nanoseconds: int,
    reference_utc_nanoseconds: int,
) -> int:
    """모든 SI 시작 위상에서 단일 SI 구간에 들어갈 수 있는 RAC 후보의 **최대** 수.

    현재 점유(occupied)는 보지 않는다 — 이 값은 slot map·채널·SI 길이만으로
    정해지는 이론적 용량이다. 현재 후보 수와 구분해야 "지금 막혔다"와 "언제
    다시 시도해도 막힌다"를 가를 수 있다.

    정확성 근거
      slot 시작은 `frame_ordinal * FRAME_NANOSECONDS + f(entry)`이고
      `SlotMap.slots_for()`는 frame을 인자로 받지 않는다. 그래서 후보 배치는
      **1 frame 주기로 정확히 반복**된다. 반개구간 `[w, w+D)`의 후보 수는 w가
      커질 때 후보를 지날 때만 변하므로 최대는 **어떤 후보 시작에 정확히 맞춘
      w**에서 달성된다. 따라서 한 주기 안의 후보 시작만 검사하면 전 위상에 대한
      최대값이 나온다 — 근사가 아니라 정확값이다.

    반환값은 **실제 exact maximum**이다. 최소 개수에 도달했다고 조기 종료하지
    않는다 — evidence의 `maximum_candidates_per_interval`이 참값이어야 판정
    근거를 사후에 재현할 수 있다. 실행량은 한 주기 안 후보 수만큼으로 유계이며
    (frame당 RAC entry 수, 실측 14개) 거부 경로에서만 든다. 성공 경로와 slot
    선택 의미는 건드리지 않는다.
    """

    from .tdma import EPOCH_2000_UTC_NANOSECONDS, frame_ordinal_at_nanoseconds

    if interval_nanoseconds <= 0:
        return 0
    period_start = (
        EPOCH_2000_UTC_NANOSECONDS
        + frame_ordinal_at_nanoseconds(reference_utc_nanoseconds)
        * FRAME_NANOSECONDS
    )
    period = enumerate_function_slots(
        slot_map=slot_map,
        function=SlotFunction.RAC,
        physical_channel=physical_channel,
        from_utc_nanoseconds=period_start,
        until_utc_nanoseconds=period_start + FRAME_NANOSECONDS,
        transmit=True,
    )
    if not period:
        return 0
    best = 0
    for candidate in period:
        count = len(
            enumerate_function_slots(
                slot_map=slot_map,
                function=SlotFunction.RAC,
                physical_channel=physical_channel,
                from_utc_nanoseconds=candidate.start_nanoseconds,
                until_utc_nanoseconds=(
                    candidate.start_nanoseconds + interval_nanoseconds
                ),
                transmit=True,
            )
        )
        if count > best:
            best = count
    return best


def select_random_access_slot(
    *,
    slot_map: SlotMap,
    physical_channel: PhysicalChannel,
    from_utc_nanoseconds: int,
    interval: ActiveSelectionInterval,
    random_source,
    occupied_starts: frozenset,
):
    """SI 안에서 최소 8개 후보를 확보하고 주입 난수로 균등 선택한다.

    부족하면 점유 slot을 포함하지 않고 다음 SI를 **한 번만** 계산한다. 그래도 부족하면
    무기한 SI를 넘기지 않고 `RESOURCE_UNAVAILABLE`로 끝낸다.
    """

    window_start = from_utc_nanoseconds
    for attempt in range(2):
        window_end = window_start + interval.duration_nanoseconds
        candidates = tuple(
            item
            for item in enumerate_function_slots(
                slot_map=slot_map,
                function=SlotFunction.RAC,
                physical_channel=physical_channel,
                from_utc_nanoseconds=window_start,
                until_utc_nanoseconds=window_end,
                transmit=True,
            )
            if item.start_nanoseconds not in occupied_starts
        )
        if len(candidates) >= MINIMUM_RAC_CANDIDATES:
            index = random_source.next_int(0, len(candidates) - 1)
            return Ok(candidates[index])
        if attempt == 0:
            window_start = window_end
    # 지금 두 SI에서 실패했다는 사실만으로는 재시도가 무의미하다고 말할 수 없다 —
    # 위상이 달라지면 이후 SI에서 8개가 생길 수 있다. 그래서 **모든 위상**에서의
    # 이론적 최대치를 따로 계산해, 그 최대치조차 최소 개수에 못 미칠 때만
    # "구조적"으로 표시한다. 점유 때문에 지금만 부족한 경우는 표시하지 않는다.
    maximum = maximum_rac_candidates_per_interval(
        slot_map=slot_map,
        physical_channel=physical_channel,
        interval_nanoseconds=interval.duration_nanoseconds,
        reference_utc_nanoseconds=from_utc_nanoseconds,
    )
    details = {
        "minimum_candidates": MINIMUM_RAC_CANDIDATES,
        "selection_interval_source": interval.source,
        "selection_interval_field_value": interval.field_value,
        "maximum_candidates_per_interval": maximum,
        # §10.0 인과 tuple의 필수 field. 이 거부를 만든 채널을 그대로 적는다.
        "physical_channel": physical_channel.name,
    }
    if maximum < MINIMUM_RAC_CANDIDATES:
        # 같은 slot map·채널·SI 길이가 유지되는 한 어떤 미래 재시도도 성공할 수
        # 없다. SI 정책이나 slot map이 바뀐 뒤의 제출은 별개 요청이다.
        details["resource_unavailable_reason"] = (
            RESOURCE_UNAVAILABLE_REASON_STRUCTURAL_RAC)
        details["retry_disposition"] = RETRY_DISPOSITION_TERMINAL
    return _error(
        ErrorCode.MAC_RESOURCE_UNAVAILABLE,
        ErrorCategory.RESOURCE,
        "SI 두 번 안에서 최소 RAC 후보를 확보하지 못했습니다",
        **details,
    )


def short_data_counter_key(
    physical_channel: PhysicalChannel, utc_nanoseconds: int
) -> tuple:
    """`(physical_channel, minute_start_utc.nanoseconds, tdma_frame_index 0..24)`."""

    position = position_at_nanoseconds(utc_nanoseconds)
    return (
        physical_channel.name,
        position.minute_start_nanoseconds,
        position.tdma_frame_index,
    )


def short_data_budget_available(
    *, counters: tuple, key: tuple, limit: int
) -> bool:
    """limit이 0이면 제한이 없다고 보지 않고 송신을 허용하지 않는다."""

    if limit <= 0:
        return False
    for counter in counters:
        if counter.key == key:
            return counter.count < limit
    return True


def incremented_counter(counters: tuple, key: tuple) -> ShortDataFrameCounter:
    for counter in counters:
        if counter.key == key:
            return ShortDataFrameCounter(
                physical_channel_name=counter.physical_channel_name,
                minute_start_nanoseconds=counter.minute_start_nanoseconds,
                tdma_frame_index=counter.tdma_frame_index,
                count=counter.count + 1,
            )
    return ShortDataFrameCounter(
        physical_channel_name=key[0],
        minute_start_nanoseconds=key[1],
        tdma_frame_index=key[2],
        count=1,
    )


def tbb_slot_map(active: ActiveTbb | None, bootstrap: SlotMap) -> SlotMap:
    """활성 TBB가 있으면 그 slot map, 없으면 bootstrap을 쓴다."""

    return bootstrap if active is None else active.slot_map


__all__ = (
    "ActiveSelectionInterval",
    "MAX_RETRY_GAP_NANOSECONDS",
    "MAX_SELECTION_INTERVAL_FIELD",
    "MAX_SI_NANOSECONDS",
    "MINIMUM_RAC_CANDIDATES",
    "SlotCandidate",
    "TYPE0_LEASE_POLICY",
    "TYPE0_LEASE_SECONDS",
    "TYPE0_LEASE_STANDARDS_RANDOM",
    "active_selection_interval",
    "active_short_data_limit",
    "active_system_status",
    "blocks_new_admission",
    "enumerate_function_slots",
    "incremented_counter",
    "lease_seconds",
    "official_default_interval_nanoseconds",
    "select_random_access_slot",
    "short_data_budget_available",
    "short_data_counter_key",
    "tbb_slot_map",
)
