"""MAC 계층 내부 model (`stage0_baseline.md` §4.1.1, §8; `stage4_mac_baseline.md` §6).

공개 경계 DTO는 `common.contracts.mac`과 `common.contracts.mac_execution`에 있다
(decision record `DR-STAGE0-001`, `DR-STAGE4-MAC-001`).

Stage 4 runtime 상태는 작고 유한한 immutable snapshot이며 memory에만 둔다. profile이나
config에 쓰지 않고 endpoint 재시작 시 복원하지 않는다. `MacStateRepository.commit()`은
검증이 끝난 snapshot reference를 한 번 교체하는 all-or-nothing operation이다.
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from enum import Enum
from typing import ClassVar

from ..common.addressing import RouteAddresses
from ..common.contracts.mac_execution import (
    AckReplayContext,
    MacCommandEnvelope,
    RxDeliveryProcedure,
    TimerPurpose,
)
from ..common.contracts.service import TransferState
from ..common.exceptions import InvalidValueError, VdeterInternalError
from ..common.identifiers import (
    LinkId,
    PhysicalChannel,
    SessionHandle,
    StationId,
    TransferId,
)
from ..common.time import TimePoint
from .tbb import CanonicalStage4TbbProfile, SlotMap

# --- Stage 0 호환 model (동결 stub이 계속 사용한다) ---


@dataclass(frozen=True, slots=True)
class MacPlanningDefaults:
    """설정으로 주입되는 계획 기본값. 규범 profile 값이 아니다."""

    link_id: LinkId
    tx_channel: PhysicalChannel
    rx_channel: PhysicalChannel
    transmit_lead_nanoseconds: int

    def __post_init__(self) -> None:
        if not isinstance(self.link_id, LinkId):
            raise InvalidValueError("MacPlanningDefaults.link_id: LinkId여야 합니다")
        for name in ("tx_channel", "rx_channel"):
            if not isinstance(getattr(self, name), PhysicalChannel):
                raise InvalidValueError(f"MacPlanningDefaults.{name}: PhysicalChannel이어야 합니다")
        value = self.transmit_lead_nanoseconds
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise InvalidValueError(
                "MacPlanningDefaults.transmit_lead_nanoseconds: 0 이상의 정수여야 합니다"
            )


@dataclass(frozen=True, slots=True)
class SessionRecord:
    """활성 Data Session의 runtime 상태 snapshot. wire field가 아니다."""

    session_handle: SessionHandle
    transfer_id: TransferId | None
    opened_at: TimePoint
    active: bool = True

    def __post_init__(self) -> None:
        if not isinstance(self.session_handle, SessionHandle):
            raise InvalidValueError("SessionRecord.session_handle: SessionHandle이어야 합니다")
        if self.transfer_id is not None and not isinstance(self.transfer_id, TransferId):
            raise InvalidValueError("SessionRecord.transfer_id: TransferId여야 합니다")
        if not isinstance(self.opened_at, TimePoint):
            raise InvalidValueError("SessionRecord.opened_at: TimePoint여야 합니다")
        if not isinstance(self.active, bool):
            raise InvalidValueError("SessionRecord.active: bool이어야 합니다")

    def closed(self) -> "SessionRecord":
        return SessionRecord(
            session_handle=self.session_handle,
            transfer_id=self.transfer_id,
            opened_at=self.opened_at,
            active=False,
        )


# --- Stage 4 단순 유한 상한 (`DR-STAGE4-MAC-012`) ---


class Stage4Limits:
    """PoC 상한. 초과는 축출이 아니라 구조화 거부로 처리한다."""

    LOCAL_TRANSFER_FIFO = 16
    INGRESS_EVENTS = 64
    COMMAND_OUTBOX = 64
    COMMAND_BATCH = 64
    PENDING_DEPENDENCY_TOTAL = 96
    PENDING_DEPENDENCY_RX = 68
    PENDING_DEPENDENCY_NON_CLEANUP_NON_RX = 20
    PENDING_DEPENDENCY_CLEANUP_RESERVE = 8
    ACTIVE_TIMERS = 32
    RECENT_TERMINAL_IDS = 256
    RX_DELIVERY_LEDGER = 32
    OUTSTANDING_RESOURCE_REQUEST_PER_MASS = 1
    ACTIVE_DATA_SESSION = 1
    MAX_RESOURCE_REQUEST_ATTEMPTS = 3
    MAX_SHORT_DATA_RETRANSMISSION = 3
    MAX_FRAGMENT_RETRANSMISSION = 3
    ACK_LEDGER_FRAMES = 3

    #: Radio scheduling horizon 밖이라 대기 중인 송신 의도 상한.
    SCHEDULED_TX_INTENTS = 32

    #: current/next frame에서 horizon 진입을 기다리는 RX window key 상한.
    DEFERRED_RX_WINDOWS = 68

    #: one-frame lookahead의 정상 RX pending 최대치.
    RX_WINDOWS_IDLE_MASS = 20
    RX_WINDOWS_IDLE_ROC = 19
    RX_WINDOWS_ACTIVE_MASS = 34
    RX_WINDOWS_ACTIVE_ROC = 33


class PendingCommandClass(str, Enum):
    """96 pending dependency quota의 세 class."""

    RX = "RX"
    NON_CLEANUP_NON_RX = "NON_CLEANUP_NON_RX"
    CLEANUP = "CLEANUP"


class EndpointLifecycle(str, Enum):
    INITIAL = "INITIAL"
    RUNNING = "RUNNING"
    DRAINING = "DRAINING"
    STOPPED = "STOPPED"


class LcState(str, Enum):
    """`FREE -> RESERVED -> ACTIVE -> FREE` (`DR-STAGE4-MAC-009`)."""

    FREE = "FREE"
    RESERVED = "RESERVED"
    ACTIVE = "ACTIVE"
    EXTERNAL_RESERVED = "EXTERNAL_RESERVED"


class TransferRole(str, Enum):
    LOCAL_SHORT_DATA = "LOCAL_SHORT_DATA"
    LOCAL_DATA_SESSION = "LOCAL_DATA_SESSION"
    RELAY_SECOND_HOP = "RELAY_SECOND_HOP"


class TransferPhase(str, Enum):
    """MAC 내부 진행 단계. 공개 `TransferState`와 1:1이 아니다."""

    QUEUED = "QUEUED"
    AWAITING_RESOURCE = "AWAITING_RESOURCE"
    BUILDING = "BUILDING"
    TRANSMITTING = "TRANSMITTING"
    WAITING_ACK = "WAITING_ACK"
    TERMINAL = "TERMINAL"


class DeliveryRecordState(str, Enum):
    PENDING_DELIVERY = "PENDING_DELIVERY"
    LIVE = "LIVE"


class AckPendingState(str, Enum):
    ACK_NONE = "ACK_NONE"
    ACK_PENDING = "ACK_PENDING"
    ACK_SENT = "ACK_SENT"


# --- immutable map helper (tuple-of-pairs) ---


def map_get(entries: tuple, key, default=None):
    for entry_key, value in entries:
        if entry_key == key:
            return value
    return default


def map_put(entries: tuple, key, value) -> tuple:
    """key가 있으면 자리를 유지하며 교체하고, 없으면 끝에 추가한다."""

    for index, (entry_key, _) in enumerate(entries):
        if entry_key == key:
            return entries[:index] + ((key, value),) + entries[index + 1 :]
    return entries + ((key, value),)


def map_remove(entries: tuple, key) -> tuple:
    return tuple(entry for entry in entries if entry[0] != key)


def map_has(entries: tuple, key) -> bool:
    return any(entry_key == key for entry_key, _ in entries)


# --- Stage 4 runtime record ---


@dataclass(frozen=True, slots=True)
class ActiveTbb:
    """활성 TBB snapshot 하나. Link 후보 cache를 중복하지 않는다."""

    fingerprint: str
    bulletin_board_version: int
    source_id: StationId
    control_station_id: int
    valid_from_nanoseconds: int
    valid_until_nanoseconds: int
    activation_nanoseconds: int
    slot_map: SlotMap

    def is_active_at(self, utc_nanoseconds: int) -> bool:
        return (
            self.activation_nanoseconds <= utc_nanoseconds < self.valid_until_nanoseconds
        )


class TbbSelectionPolicy(str, Enum):
    """같은 priority 안에서 recency를 정하는 배치 정책 (`DR-STAGE4-MAC-004` §3.1; 도입 기록은 Stage 8 TBB replay 지원 명세 §7.3).

    M.2092-2 §A4-4.13은 "most recent valid TBB with the highest priority"를 요구하지만
    **"most recent"의 정의를 주지 않는다.** 그래서 배치가 고른다. 두 값은 **선택 순서만**
    바꾸며 서명·trust·validity·station ID·allowlist 검증은 완전히 동일하다(`TBB-C02b`).
    """

    #: TBB payload의 `start_time`이 더 늦은 쪽. 기본이자 fail-closed 값(`TBB-C16`).
    #: 더 오래된 `start_time`은 절대 승격시키지 않는다.
    START_TIME = "start_time"
    #: 검증 완료(마지막 fragment) 수신 시각이 더 늦은 쪽(`TBB-C17`). replay된 과거 TBB가
    #: 다시 선택될 수 있는 구성이며, 표준의 유일한 해석이라고 주장하지 않는다(`TBB-C02c`).
    RECEIVED_AT = "received_at"


@dataclass(frozen=True, slots=True)
class VerifiedTbbCandidate:
    """검증·수용이 끝난 TBB 후보 하나 (`TBB-C01`·`TBB-C02`).

    저장소의 key는 semantic fingerprint다. 용량은 provision된 allowlist 크기와 같고
    allowlist 밖은 수용되지 않으므로 구조적으로 유계다 — 별도 축출 정책이 필요 없다.
    """

    fingerprint: str
    bulletin_board_version: int
    source_id: StationId
    control_station_id: int
    priority: int
    valid_from_nanoseconds: int
    valid_until_nanoseconds: int
    #: 마지막 fragment가 검증 완료된 시각(UTC ns). `received_at` 정책의 정렬 key다.
    received_at_nanoseconds: int
    slot_map: SlotMap

    def __post_init__(self) -> None:
        if not isinstance(self.fingerprint, str) or len(self.fingerprint) != 64:
            raise InvalidValueError("VerifiedTbbCandidate.fingerprint가 잘못되었습니다")
        if not isinstance(self.source_id, StationId):
            raise InvalidValueError("VerifiedTbbCandidate.source_id가 잘못되었습니다")
        if not isinstance(self.slot_map, SlotMap):
            raise InvalidValueError("VerifiedTbbCandidate.slot_map이 잘못되었습니다")
        for name, low, high in (
            ("bulletin_board_version", 0, 65535),
            ("control_station_id", 0, 255),
            ("priority", 0, 3),
        ):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
                raise InvalidValueError(
                    f"VerifiedTbbCandidate.{name}: {low}..{high} 정수여야 합니다"
                )
        for name in (
            "valid_from_nanoseconds",
            "valid_until_nanoseconds",
            "received_at_nanoseconds",
        ):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise InvalidValueError(f"VerifiedTbbCandidate.{name}: 0 이상의 정수여야 합니다")
        if self.valid_until_nanoseconds <= self.valid_from_nanoseconds:
            raise InvalidValueError(
                "VerifiedTbbCandidate: valid_until은 valid_from보다 커야 합니다"
            )

    def is_valid_at(self, utc_nanoseconds: int) -> bool:
        """선택 자격 (`TBB-C12`). 수용 조건은 만료만 보므로 이것과 다르다(`TBB-C07`)."""

        return self.valid_from_nanoseconds <= utc_nanoseconds < self.valid_until_nanoseconds

    def is_expired_at(self, utc_nanoseconds: int) -> bool:
        return utc_nanoseconds >= self.valid_until_nanoseconds


@dataclass(frozen=True, slots=True)
class TbbCandidateContext:
    """MAC이 보존하는 재획득 candidate context 하나.

    `TBB-C10`: allowlist에 선언된 key마다 하나씩, 최대 allowlist 크기만큼 동시에 보유한다.
    """

    source_id_value: int
    control_station_id: int
    bulletin_board_version: int
    timer_id: str
    deadline_frame_ordinal: int
    first_fragment_frame_ordinal: int

    @property
    def key(self) -> tuple:
        return (self.source_id_value, self.control_station_id, self.bulletin_board_version)


@dataclass(frozen=True, slots=True)
class TbbBroadcastState:
    """ROC의 BBSC 순환 방송 진행 상태."""

    next_fragment_index: int = 0
    fragment_count: int = 0
    pending_command_id: str | None = None
    encoded_packets: tuple = ()
    certificate_fingerprint: bytes | None = None
    #: 지금 방송 중인 allowlist 항목 index (`DR-STAGE4-MAC-004` R-08). 0은 A다.
    profile_index: int = 0
    #: A→B 교체 시각(UTC ns). 세션 기준점(`publish_service_start` COMMIT)에서 **한 번만**
    #: 정해진다 (`TBB-C57`·`TBB-C57b`). `None`이면 전환 계획이 없다 — 기존 단일 fixture 동작.
    switch_at_nanoseconds: int | None = None
    #: 이 세션에서 전환이 이미 일어났는가. `DEC-07`: 세션당 A→B는 **1회**이며
    #: 이후 workload에서 다시 전환하지 않고 A로 되돌아가지도 않는다.
    switch_done: bool = False
    #: 자동 방송 정지 요청 (TBB replay scenario, 동결 명세 v1.1.2 §6.3·§6.4).
    #: 참이면 **새 자동 sequence를 열지 않는다.** 진행 중인 sequence는 Type 22까지
    #: 정상 pacing으로 끝낸다 — 중간 fragment를 취소하지 않는다.
    auto_stop_requested: bool = False
    #: 이 방송 상태에서 실제로 PHY에 제출된 fragment 누계. 정지 시
    #: `next_fragment_index == 0`의 두 의미(직전 sequence 종료 / 첫 fragment 전)를
    #: 구분하는 근거다.
    fragments_transmitted: int = 0
    #: 정지 결과. `SEQUENCE_COMPLETED_THEN_STOPPED` 또는
    #: `STOPPED_BEFORE_SEQUENCE_START`. 정지하지 않았으면 `None`이다.
    stop_outcome: str | None = None
    #: 마지막으로 Type 22까지 끝낸 자동 sequence의 SHA-256. corpus manifest와 같은 규칙
    #: (fragment bytes를 `20 → 21-1 → 21-2 → 22` 순서로 이어 붙인 digest)으로 계산한다.
    #: **manifest의 A digest를 그대로 주장하지 않는다** — 자동 broadcaster는 자기 서명으로
    #: 직접 encode하므로 wire bytes가 frozen corpus A와 같다고 보장되지 않는다.
    last_completed_sequence_sha256: str | None = None

    @property
    def pending_tx(self) -> int:
        """**실제로 terminal에 도달하지 않은** 자동 TBB 작업 수.

        정확한 개수를 돌려준다 — evidence에 부정확한 값을 기록하지 않는다.

        | 상태 | 값 |
        |---|---:|
        | encode 요청 대기(`encoded_packets` 비어 있고 pending 있음) | 1 |
        | fragment 하나 in-flight + 이 cycle 잔여 `r`개 | `1 + r` |
        | 마지막 Type 22만 in-flight(잔여 0) | 1 |
        | in-flight 없음, 이 cycle 잔여 `r`개 | `r` |
        | 완전 정지 | 0 |

        `next_fragment_index`는 제출 직후 `(index + 1) % 4`로 **wrap**하므로 마지막
        Type 22가 in-flight일 때 index가 0이 된다. 이때 `len - index`를 그대로 쓰면
        잔여가 4로 계산돼 실제 1건이 5로 부풀었다 — 그 wrap을 여기서 걷어낸다.
        `encoded_packets`가 있는 채로 `pending_command_id`가 있는 상태는 **fragment
        in-flight 하나뿐**이다. `_request_broadcast_encode`가 encode를 요청할 때
        `encoded_packets=()`로 비우므로 encode 대기와 겹칠 수 없다.

        cycle 경계(in-flight 없음, index 0)에서는 0이다. 방송이 곧 새 cycle을 열더라도
        **지금 terminal을 기다리는 작업은 없다.** §6.4 barrier가 `pending_tx == 0`만으로
        성립하지 않는 이유가 이것이며, 판정에는 `broadcast_state == STOPPED`와 마지막
        TBB terminal 이후 9.6초 무송신 관찰이 함께 필요하다.
        """

        if self.pending_command_id is not None:
            if not self.encoded_packets:
                # encode 요청이 나갔고 결과를 기다린다.
                return 1
            remaining = len(self.encoded_packets) - self.next_fragment_index
            if self.next_fragment_index == 0:
                # 방금 마지막 fragment를 제출해 index가 wrap했다 — 잔여는 없다.
                remaining = 0
            return 1 + remaining
        if self.encoded_packets and self.next_fragment_index != 0:
            return len(self.encoded_packets) - self.next_fragment_index
        return 0

    @property
    def sequence_in_progress(self) -> bool:
        """이 cycle의 fragment를 하나 이상 제출했고 아직 Type 22 terminal 전인가.

        `next_fragment_index != 0`이면 진행 중이다. index가 0으로 wrap한 뒤에도
        마지막 Type 22가 in-flight면 sequence는 아직 끝나지 않았으므로 참이다.
        """

        if not self.encoded_packets:
            return False
        if self.next_fragment_index != 0:
            return True
        return self.pending_command_id is not None


@dataclass(frozen=True, slots=True)
class Type0Lease:
    """endpoint-local 공통 monotonic lease (`DR-STAGE4-MAC-005`)."""

    source_id_value: int
    media_access_priority_level: int
    selection_interval: int
    short_data_limit: int
    system_status: int
    started_monotonic_nanoseconds: int
    lease_seconds: int
    timer_id: str

    @property
    def deadline_monotonic_nanoseconds(self) -> int:
        return self.started_monotonic_nanoseconds + self.lease_seconds * 1_000_000_000

    @property
    def canonical_fields(self) -> tuple:
        return (
            self.media_access_priority_level,
            self.selection_interval,
            self.short_data_limit,
            self.system_status,
        )


@dataclass(frozen=True, slots=True)
class LcAllocation:
    """station·session별 use map 항목. 현재 frame과 다음 세 frame까지 유지한다."""

    logical_channel_tx: int
    logical_channel_rx: int
    owner_station_id_value: int
    peer_station_id_value: int
    state: LcState
    activation_frame_ordinal: int
    last_valid_frame_ordinal: int
    tdma_channel: int
    issued_by_local: bool

    @property
    def key(self) -> tuple:
        base = (self.logical_channel_tx, self.logical_channel_rx, self.owner_station_id_value)
        # Heard occupancy is not a grant to this station. Keep it in a separate
        # key namespace so another addressee's renewal cannot replace our grant.
        if self.state is LcState.EXTERNAL_RESERVED:
            return (*base, "external", self.peer_station_id_value)
        return base


@dataclass(frozen=True, slots=True)
class OutstandingResourceRequest:
    """MASS 송신-side outstanding Type 90 context."""

    transfer_id: TransferId
    attempt_count: int
    timer_id: str | None
    route: RouteAddresses
    terminal_capabilities: int
    priority: int
    physical_channel_name: str
    last_tx_command_id: str | None = None


@dataclass(frozen=True, slots=True)
class ResourceRequestCandidate:
    """닫힌 epoch 안의 MASS별 후보 record 하나."""

    node_source_id_value: int
    received_at_nanoseconds: int
    physical_slot_index: int
    route: RouteAddresses
    terminal_capabilities: int
    priority: int
    duplicate_count: int = 1
    conflicting: bool = False

    @property
    def order_key(self) -> tuple:
        return (
            self.received_at_nanoseconds,
            self.physical_slot_index,
            self.node_source_id_value,
        )


@dataclass(frozen=True, slots=True)
class ResourceRequestEpoch:
    """ROC의 frame 단위 request epoch (`DR-STAGE4-MAC-007`)."""

    minute_start_nanoseconds: int
    tdma_frame_index: int
    candidates: tuple[ResourceRequestCandidate, ...] = ()
    open_rx_command_ids: tuple[str, ...] = ()
    closed: bool = False

    @property
    def key(self) -> tuple:
        return (self.minute_start_nanoseconds, self.tdma_frame_index)


@dataclass(frozen=True, slots=True)
class RequestChain:
    """ROC 수신-side request chain. MASS별로 분리한다."""

    node_source_id_value: int
    route: RouteAddresses
    terminal_capabilities: int
    priority: int
    logical_channel_tx: int
    logical_channel_rx: int
    activation_frame: int
    activation_resync_used: bool = False
    data_observed: bool = False


@dataclass(frozen=True, slots=True)
class TransferContext:
    """송신 transfer 하나의 MAC 진행 상태."""

    transfer_id: TransferId
    role: TransferRole
    phase: TransferPhase
    route: RouteAddresses
    ack_required: bool
    presentation_size: int
    public_state: TransferState
    session_handle: SessionHandle | None = None
    link_id: LinkId | None = None
    physical_channel_name: str | None = None
    retransmission_number: int = 0
    session_frame_index: int = 0
    logical_channel_tx: int | None = None
    logical_channel_rx: int | None = None
    ack_timer_id: str | None = None
    pending_packet_ids: tuple[str, ...] = ()
    frame_ledger: tuple = ()
    absent_ack_frames: int = 0
    total_fragments: int = 0
    next_fragment_index: int = 0
    current_frame_fragment_count: int = 0
    building_frame_packet_ids: tuple[str, ...] = ()
    retry_fragment_keys: tuple[tuple[int, int], ...] = ()
    relay_source_transfer_id: str | None = None
    first_tx_accepted: bool = False


@dataclass(frozen=True, slots=True)
class RxFrameReception:
    """수신 Data Session 최근 frame의 position 관측 상태."""

    session_frame_index: int
    frame_fragment_count: int
    received_positions: tuple[int, ...] = ()
    terminal_observed: bool = False

    @property
    def complete(self) -> bool:
        return self.received_positions == tuple(
            range(1, self.frame_fragment_count + 1)
        )


@dataclass(frozen=True, slots=True)
class RxSessionContext:
    """수신 Data Session context. Link `OPEN` 성공 뒤에만 fragment를 넘긴다."""

    session_handle: SessionHandle
    route: RouteAddresses
    peer_station_id_value: int
    logical_channel_rx: int
    opened: bool = False
    open_command_id: str | None = None
    session_frame_index: int = 0
    last_frame_ordinal: int = 0
    pending_packet_id: object = None
    pending_link_id: object = None
    pending_received_at: object = None
    pending_message: object = None
    seen_packet_id_values: tuple[str, ...] = ()
    seen_fragment_keys: tuple[tuple, ...] = ()
    frame_receptions: tuple[RxFrameReception, ...] = ()


@dataclass(frozen=True, slots=True)
class RelayRecord:
    """ROC bounded relay FIFO의 한 항목."""

    relay_transfer_id: TransferId
    original_route: RouteAddresses
    second_hop_route: RouteAddresses
    presentation_data: bytes
    analyze_command_id: str | None = None
    admitted: bool = False
    first_hop_ack_completed: bool = False
    first_hop_ledger_key: bytes | None = None
    requirement: object = None
    second_hop_started: bool = False


@dataclass(frozen=True, slots=True)
class DeliveryLedgerRecord:
    """`RecentRxDeliveryLedger`의 한 record (`DR-STAGE4-MAC-010`)."""

    key: bytes
    procedure: RxDeliveryProcedure
    state: DeliveryRecordState
    payload_length: int
    payload_digest: bytes
    first_received_frame_ordinal: int
    completion_frame_ordinal: int | None = None
    expires_after_frame: int | None = None
    highest_retransmission_number: int | None = None
    ack_state: AckPendingState = AckPendingState.ACK_NONE
    replay_context: AckReplayContext | None = None
    replay_command_id: str | None = None
    last_replay_scheduled_frame: int | None = None
    pending_delivery_key: tuple | None = None

    def order_key(self) -> tuple:
        anchor = (
            self.first_received_frame_ordinal
            if self.state is DeliveryRecordState.PENDING_DELIVERY
            else self.completion_frame_ordinal
        )
        return (anchor if anchor is not None else 0, self.key)


@dataclass(frozen=True, slots=True)
class ScheduledTxIntent:
    """Radio scheduling horizon 밖이라 아직 command로 내보내지 않은 송신 의도.

    slot 선택은 이미 끝났고 protocol 가시 동작(선택한 slot, 난수, SI 의미)은 바뀌지 않는다.
    horizon 안에 들어오면 그대로 build/encode command를 만든다.
    """

    intent_id: str
    kind: str
    transmit_at_nanoseconds: int
    channel_name: str
    correlation_transfer_id: str | None = None
    build_request: object = None
    encode_request: object = None
    ledger_key: bytes | None = None
    resource_chain_station_ids: tuple[int, ...] = ()

    def __post_init__(self) -> None:
        if self.kind not in ("BUILD", "ENCODE"):
            raise InvalidValueError("ScheduledTxIntent.kind는 BUILD 또는 ENCODE여야 합니다")
        if (self.build_request is None) == (self.encode_request is None):
            raise InvalidValueError("ScheduledTxIntent: build/encode request 중 정확히 하나가 필요합니다")
        if (
            not isinstance(self.resource_chain_station_ids, tuple)
            or any(
                isinstance(item, bool) or not isinstance(item, int) or item <= 0
                for item in self.resource_chain_station_ids
            )
            or len(set(self.resource_chain_station_ids))
            != len(self.resource_chain_station_ids)
        ):
            raise InvalidValueError(
                "ScheduledTxIntent.resource_chain_station_ids: unique positive int tuple이어야 합니다"
            )


@dataclass(frozen=True, slots=True)
class PendingCommandRecord:
    """실행 중인 dependency command 하나."""

    command_id: str
    command_class: PendingCommandClass
    payload_kind: str
    accepted: bool = False
    request_key: tuple = ()
    held_result: object = None
    held_terminal: object = None


@dataclass(frozen=True, slots=True)
class TimerRecord:
    timer_id: str
    purpose: TimerPurpose
    deadline_monotonic_nanoseconds: int


@dataclass(frozen=True, slots=True)
class ShortDataFrameCounter:
    """`(physical_channel, minute_start_utc.nanoseconds, tdma_frame_index)` 별 RAC 송신 수."""

    physical_channel_name: str
    minute_start_nanoseconds: int
    tdma_frame_index: int
    count: int

    @property
    def key(self) -> tuple:
        return (
            self.physical_channel_name,
            self.minute_start_nanoseconds,
            self.tdma_frame_index,
        )


#: scenario TX fragment 상태 (동결 명세 v1.1.2 §6.6).
#:
#: `ARMED_HORIZON_WAIT`는 **이미 확정된** frame/slot/packet을 보존한 deferred intent이며
#: 실제 PHY in-flight가 아니다. 기준점 production `schedule_horizon_nanoseconds`는
#: 840,000,000ns로 fragment 사이 frame 간격 2.4초보다 짧아서, 앞 fragment terminal 직후에
#: 다음 fragment를 PHY에 바로 제출할 수 없기 때문에 이 상태가 필요하다.
SCENARIO_TX_FRAGMENT_STATES = (
    "PLANNED",
    "ARMED_HORIZON_WAIT",
    "IN_FLIGHT",
    "TERMINAL",
    "FAILED",
    "SKIPPED_AFTER_FAILURE",
)

#: sequence 종결 결과.
SCENARIO_TX_COMPLETED = "SEQUENCE_TX_COMPLETED"
SCENARIO_TX_PARTIAL_FAILED = "PARTIAL_TX_FAILED"

#: `SC-VDE-006-TYPE0-MAC` 공격 송신 한 건의 상태 (Type 0 명세 v1.6 §7.2).
#: fragment sequence와 달리 packet은 **정확히 하나**이고 slot 이동·재계획·재송신이
#: 없으므로 실패 상태에서 다음 후보로 넘어가지 않는다.
SCENARIO_TYPE0_TX_STATES = (
    "ARMED",
    "ARMED_HORIZON_WAIT",
    "IN_FLIGHT",
    "TERMINAL",
    "FAILED",
)

#: Type 0 공격 송신 종결 결과.
SCENARIO_TYPE0_TX_COMPLETED = "TYPE0_TX_COMPLETED"
SCENARIO_TYPE0_TX_FAILED = "TYPE0_TX_FAILED"


@dataclass(frozen=True, slots=True)
class ScenarioTxFragment:
    """frozen corpus fragment 하나의 **고정된** 송신 계획과 terminal 사실.

    `frame_ordinal`·`slot_start_nanoseconds`·`packet_id`·`packet_sha256`는 command 수락
    시점에 정해지고 그 뒤 **다시 계산하지 않는다** (§6.6). retry, 다음 BBSC fallback,
    base-frame 재계산이 없으므로 이 값들을 바꾸는 경로 자체를 두지 않는다.
    """

    fragment_index: str
    message_type: int
    packet_id: str
    packet: bytes
    packet_sha256: str
    frame_ordinal: int
    slot_start_nanoseconds: int
    tdma_channel: int
    slot_in_frame: int
    physical_channel_name: str
    state: str = "PLANNED"
    command_id: str | None = None
    #: production PHY terminal의 monotonic 시각. **device hardware TX timestamp가 아니다** —
    #: 그 값은 radio/burst 계층이 소유하며 launcher가 terminal event에 따로 투영한다 (§6.6).
    terminal_monotonic_nanoseconds: int | None = None
    terminal_status: str | None = None

    def __post_init__(self) -> None:
        if self.state not in SCENARIO_TX_FRAGMENT_STATES:
            raise InvalidValueError(
                f"ScenarioTxFragment.state가 허용값이 아닙니다 ({self.state!r})"
            )
        if not isinstance(self.packet, bytes) or not self.packet:
            raise InvalidValueError("ScenarioTxFragment.packet: 비어 있지 않은 bytes")
        if len(self.packet_sha256) != 64:
            raise InvalidValueError("ScenarioTxFragment.packet_sha256: SHA-256 hex")


#: bounded sequence 공통 primitive의 최대 item 수. 기존 TBB 4-fragment 상한을 넘지 않는다.
BOUNDED_TX_SEQUENCE_MAX_ITEMS = 4


class _BoundedTxSequence:
    """bounded TX sequence 공통 primitive (private).

    계획 고정·단일 in-flight·terminal 진행·첫 실패 중단에 필요한 조회만 공유한다. 길이
    불변식은 각 façade(TBB 4-item, Type 0 인증 2-item)가 `ITEM_COUNT`로 스스로 유지한다.
    pump·terminal 처리는 coordinator의 같은 공통 함수가 수행한다 — 복제 pump가 없다.
    """

    __slots__ = ()

    ITEM_COUNT: ClassVar[int] = 0
    COMPLETED_OUTCOME: ClassVar[str] = ""
    FAILED_OUTCOME: ClassVar[str] = ""
    #: 마지막 item 성공 terminal에서 `COMPLETED` 확정 직전에 scheduler context를 다시
    #: 검사하는가. TBB는 기존 의미대로 False, Type 0 인증은 True다.
    RECHECK_CONTEXT_ON_COMPLETION: ClassVar[bool] = False

    @property
    def next_index(self) -> int | None:
        """아직 제출하지 않은 첫 fragment index. 없으면 `None`이다."""

        for index, item in enumerate(self.fragments):
            if item.state in ("PLANNED", "ARMED_HORIZON_WAIT"):
                return index
        return None

    @property
    def in_flight_index(self) -> int | None:
        """실제 PHY in-flight fragment index. `ARMED_HORIZON_WAIT`는 in-flight가 아니다."""

        for index, item in enumerate(self.fragments):
            if item.state == "IN_FLIGHT":
                return index
        return None

    @property
    def pending_tx(self) -> int:
        """아직 terminal에 도달하지 않은 fragment 수."""

        return sum(
            1 for item in self.fragments
            if item.state in ("PLANNED", "ARMED_HORIZON_WAIT", "IN_FLIGHT")
        )

    def fragment_by_command(self, command_id: str):
        """`command_id`로 in-flight fragment를 찾는다. `(index, fragment)` 또는 `None`."""

        for index, item in enumerate(self.fragments):
            if item.state == "IN_FLIGHT" and item.command_id == command_id:
                return index, item
        return None


@dataclass(frozen=True, slots=True)
class ScenarioTxSequence(_BoundedTxSequence):
    """한 sequence(정확히 4 fragment)의 고정 송신 계획 (§6.6).

    수락 시점에 slot map·scheduler clock을 **한 번** 읽어 기준 frame `F`와 `F..F+3`의
    BBSC slot 네 개를 확정한다. `slot_map_digest`·`clock_id`·`clock_generation`도 같은
    순간에 고정하며, 네 번째 terminal 전에 이 값이 바뀌면 남은 fragment를 제출하지 않고
    `TX_SCHEDULER_CONTEXT_CHANGED`로 실패한다.
    """

    ITEM_COUNT: ClassVar[int] = 4
    COMPLETED_OUTCOME: ClassVar[str] = SCENARIO_TX_COMPLETED
    FAILED_OUTCOME: ClassVar[str] = SCENARIO_TX_PARTIAL_FAILED
    RECHECK_CONTEXT_ON_COMPLETION: ClassVar[bool] = False

    tx_request_id: str
    corpus_id: str
    phase: str
    sequence_sha256: str
    base_frame: int
    slot_map_digest: str
    clock_id: str
    #: 수락 순간에 관찰해 **고정한** hardware/UTC bridge generation (§6.5·§6.6).
    #: 관찰할 수 없으면 sequence 자체를 수락하지 않으므로 이 값은 항상 실측값이다.
    clock_generation: int
    horizon_nanoseconds: int
    link_id: int
    fragments: tuple = ()
    outcome: str | None = None
    failure_reason: str | None = None
    failed_fragment_index: str | None = None

    def __post_init__(self) -> None:
        if len(self.fragments) != 4:
            raise InvalidValueError("ScenarioTxSequence.fragments: 정확히 4개여야 합니다")
        frames = [item.frame_ordinal for item in self.fragments]
        if frames != [self.base_frame + offset for offset in range(4)]:
            raise InvalidValueError(
                "ScenarioTxSequence: fragment frame이 F..F+3 연속이 아닙니다"
            )
        if self.outcome is not None and self.outcome not in (
            SCENARIO_TX_COMPLETED, SCENARIO_TX_PARTIAL_FAILED
        ):
            raise InvalidValueError("ScenarioTxSequence.outcome이 허용값이 아닙니다")


#: Type 0 인증 2-item sequence 종결 결과.
TYPE0_AUTH_TX_COMPLETED = "TYPE0_AUTH_SEQUENCE_TX_COMPLETED"
TYPE0_AUTH_TX_FAILED = "TYPE0_AUTH_SEQUENCE_TX_FAILED"


@dataclass(frozen=True, slots=True)
class Type0AuthTxSequence(_BoundedTxSequence):
    """Type 0 인증 Packet 정확히 2개의 고정 송신 계획 (frame `N`, `N+1`의 upper ASC).

    Packet ID·digest·frame·slot·slot-map digest·clock ID/generation을 PHY 제출 전에 한 번
    고정한다. Packet 0 성공 terminal 뒤에만 Packet 1을 제출하며, 실패·slot miss·context
    drift에서 retry·재계획·fallback 없이 실패로 끝난다. 마지막 성공 terminal에서도 context를
    다시 검사한다.
    """

    ITEM_COUNT: ClassVar[int] = 2
    COMPLETED_OUTCOME: ClassVar[str] = TYPE0_AUTH_TX_COMPLETED
    FAILED_OUTCOME: ClassVar[str] = TYPE0_AUTH_TX_FAILED
    RECHECK_CONTEXT_ON_COMPLETION: ClassVar[bool] = True

    flow_id: str
    base_frame: int
    slot_map_digest: str
    clock_id: str
    clock_generation: int
    horizon_nanoseconds: int
    link_id: int
    certificate_fingerprint: str
    timestamp: int
    canonical_type0_sha256: str
    fragments: tuple = ()
    outcome: str | None = None
    failure_reason: str | None = None
    failed_fragment_index: str | None = None

    def __post_init__(self) -> None:
        if len(self.fragments) != self.ITEM_COUNT:
            raise InvalidValueError("Type0AuthTxSequence.fragments: 정확히 2개여야 합니다")
        if len(self.fragments) > BOUNDED_TX_SEQUENCE_MAX_ITEMS:
            raise InvalidValueError("bounded sequence 상한을 넘습니다")
        frames = [item.frame_ordinal for item in self.fragments]
        if frames != [self.base_frame, self.base_frame + 1]:
            raise InvalidValueError("Type0AuthTxSequence: frame이 N, N+1이 아닙니다")
        if self.outcome is not None and self.outcome not in (
            TYPE0_AUTH_TX_COMPLETED, TYPE0_AUTH_TX_FAILED
        ):
            raise InvalidValueError("Type0AuthTxSequence.outcome이 허용값이 아닙니다")


#: 인증 송신 흐름 단계. `ENCODING`은 provisional slot으로 Link builder 결과를 기다리는 중이며
#: 아직 PHY 제출이 없다. `SEQUENCE`는 두 Packet과 context를 고정한 뒤다.
TYPE0_AUTH_TX_PHASES = ("ENCODING", "SEQUENCE", "FAILED", "CANCELLED")


@dataclass(frozen=True, slots=True)
class Type0AuthTxFlow:
    """ROC 인증 송신 흐름 최대 1개 (MAC 송신 흐름 안의 bounded 상태)."""

    flow_id: str
    phase: str
    trigger_accepted_utc_nanoseconds: int
    trigger_accepted_monotonic_nanoseconds: int
    type0_vector: tuple
    provisional_base_frame: int | None = None
    #: `((frame_ordinal, slot_start_ns, tdma_channel, slot_in_frame, channel_name), ...)`
    provisional_slots: tuple = ()
    provisional_timestamp: int | None = None
    provisional_context: tuple = ()
    encode_command_id: str | None = None
    replan_count: int = 0
    sequence: Type0AuthTxSequence | None = None
    failure_reason: str | None = None

    def __post_init__(self) -> None:
        if self.phase not in TYPE0_AUTH_TX_PHASES:
            raise InvalidValueError(f"Type0AuthTxFlow.phase가 허용값이 아닙니다 ({self.phase!r})")
        if self.phase == "SEQUENCE" and self.sequence is None:
            raise InvalidValueError("SEQUENCE 단계에는 고정 sequence가 필요합니다")

    @property
    def outcome(self) -> str | None:
        if self.sequence is not None:
            if self.phase == "CANCELLED" and self.sequence.outcome is None:
                return TYPE0_AUTH_TX_FAILED
            return self.sequence.outcome
        if self.phase in ("FAILED", "CANCELLED"):
            return TYPE0_AUTH_TX_FAILED
        return None

    @property
    def pending_tx(self) -> int:
        if self.sequence is None or self.phase == "CANCELLED":
            return 0
        return self.sequence.pending_tx


#: Type 0 인증 수신 candidate 단계.
TYPE0_AUTH_RX_PHASES = ("PENDING", "APPLYING")


@dataclass(frozen=True, slots=True)
class Type0AuthApplyPending:
    """검증 성공 뒤 정상 `LEASE_EXPIRY` timer 설치 dependency terminal을 기다리는 provisional 적용.

    provisional lease와 generation은 dependency terminal 전에 외부 성공 상태가 아니다.
    """

    command_id: str
    lease_timer_id: str
    lease: Type0Lease
    verified_packet_id: str
    verified_received_at_utc_nanoseconds: int
    verified_frame_ordinal: int
    certificate_fingerprint: str
    signed_timestamp: int
    freshness_delta_seconds: int
    distinct_key_successes: int
    #: 조각 1 Packet의 수신 결속(`second_*` 사실). terminal evidence에 그대로 합쳐진다.
    second_details: tuple = ()


@dataclass(frozen=True, slots=True)
class Type0AuthRxCandidate:
    """MAC이 lifecycle 권위를 갖는 인증 pending 후보 하나 (endpoint당 최대 1개).

    pending 후보는 timer를 갖지 않는다. 조각 1이 오지 않으면 frame `N+1`의 관련 수신 창이
    모두 종결된 뒤 MAC이 정리한다 (`_type0_auth_settle`). 조립 timeout 상수는 없다.
    """

    candidate: object  # Type0AuthCandidateRef
    profile_id: str
    first_packet_id: str
    first_frame_ordinal: int
    first_received_at_utc_nanoseconds: int
    physical_channel_name: str
    clock_id: str
    mapping_generation: int
    rx_window_command_id: str
    canonical_type0_sha256: str
    phase: str = "PENDING"
    apply: Type0AuthApplyPending | None = None
    #: 이 candidate에 결속된 실제 수신 Packet bytes (exact RX artifact, 최대 2개, terminal에서 폐기).
    rx_packets: tuple = ()

    def __post_init__(self) -> None:
        if self.phase not in TYPE0_AUTH_RX_PHASES:
            raise InvalidValueError("Type0AuthRxCandidate.phase가 허용값이 아닙니다")
        if (self.phase == "APPLYING") != (self.apply is not None):
            raise InvalidValueError("APPLYING 단계에서만 provisional 적용이 있습니다")


@dataclass(frozen=True, slots=True)
class Type0AuthRxTerminal:
    """인증 candidate 하나의 terminal 사실 (evidence projection용, bounded)."""

    candidate_token: str
    outcome: str
    reason_code: str | None
    observed_at_monotonic_nanoseconds: int
    details: tuple = ()
    #: exact RX artifact bytes. launcher가 기록한 뒤 `clear_type0_auth_rx_terminal_packets()`로 폐기한다.
    packets: tuple = ()

    def detail(self, key: str, default=None):
        for name, value in self.details:
            if name == key:
                return value
        return default


#: MAC이 보존하는 인증 terminal evidence 상한.
TYPE0_AUTH_RX_TERMINAL_LIMIT = 16


@dataclass(frozen=True, slots=True)
class Type0AuthOrphanWatch:
    """제거된 candidate가 진행 중이던 `LEASE_EXPIRY` timer 설치 하나.

    완료가 늦게 오면 exact timer ID·candidate token 결속으로 그 timer만 보상 취소한다.
    """

    command_id: str
    lease_timer_id: str
    candidate_token: str


@dataclass(frozen=True, slots=True)
class ScenarioType0Tx:
    """MASS-B의 Type 0 공격 송신 **한 건**의 고정 계획과 terminal 사실 (v1.6 §7.2).

    수락 시점에 slot map·scheduler clock을 한 번 읽어 upper ASC slot 하나를 고정한다.
    `slot_map_digest`·`clock_id`·`clock_generation`도 같은 순간에 고정하며, terminal
    전에 이 값이 바뀌면 packet을 제출하지 않고 `TX_SCHEDULER_CONTEXT_CHANGED`로
    실패한다. slot 이동, 재계획, 재송신, fallback route는 없다 — 실패는 곧 run 종료다.

    packet bytes는 `ScenarioType0RouteEncoder`가 production Link encoder로 만들고
    검증한 뒤 route를 결속한 것이며, 이 계층은 그것을 다시 만들지 않는다.
    """

    tx_request_id: str
    variant_id: str
    packet_id: str
    packet: bytes
    packet_sha256: str
    link_id: int
    frame_ordinal: int
    slot_start_nanoseconds: int
    slot_end_nanoseconds: int
    tdma_channel: int
    slot_in_frame: int
    logical_channel: int
    physical_channel_name: str
    slot_map_digest: str
    clock_id: str
    #: 수락 순간에 관찰해 고정한 hardware/UTC bridge generation. 관찰할 수 없으면
    #: 수락 자체를 하지 않으므로 이 값은 항상 실측값이다.
    clock_generation: int
    #: TX slot UTC 구간을 RX 귀속에 쓸 때 더하는 mapping 불확실도 (§8.2).
    mapping_uncertainty_nanoseconds: int
    horizon_nanoseconds: int
    state: str = "ARMED"
    command_id: str | None = None
    terminal_monotonic_nanoseconds: int | None = None
    terminal_status: str | None = None
    outcome: str | None = None
    failure_reason: str | None = None

    def __post_init__(self) -> None:
        if self.state not in SCENARIO_TYPE0_TX_STATES:
            raise InvalidValueError(
                f"ScenarioType0Tx.state가 허용값이 아닙니다 ({self.state!r})"
            )
        if not isinstance(self.packet, bytes) or not self.packet:
            raise InvalidValueError("ScenarioType0Tx.packet: 비어 있지 않은 bytes")
        if len(self.packet_sha256) != 64:
            raise InvalidValueError("ScenarioType0Tx.packet_sha256: SHA-256 hex")
        if self.slot_end_nanoseconds <= self.slot_start_nanoseconds:
            raise InvalidValueError(
                "ScenarioType0Tx: slot 구간이 비어 있거나 역순입니다")
        if self.outcome is not None and self.outcome not in (
            SCENARIO_TYPE0_TX_COMPLETED, SCENARIO_TYPE0_TX_FAILED
        ):
            raise InvalidValueError("ScenarioType0Tx.outcome이 허용값이 아닙니다")

    @property
    def is_pending(self) -> bool:
        """아직 terminal에 도달하지 않았는가."""

        return self.outcome is None


@dataclass(frozen=True, slots=True)
class ScenarioType0RxApplied:
    """MASS-A가 Type 0을 수신해 lease를 적용한 사실 **한 건** (v1.6 §8.1).

    `packet`은 exact RX artifact를 기록한 직후 `clear_packet()`으로 폐기한다 —
    범용 packet recorder도 장기 RX ledger도 아니다. lease 시작 시각은 RF 송신
    요청/수락 시각이 아니라 Link 검증 뒤 `handle_message()`가 Type 0을 성공
    수락한 endpoint-local monotonic ingress 시각이다.

    `received_at_utc_nanoseconds`는 PHY가 부여한 **recovered packet 수신 시각**이며
    event 방출 시각이 아니다 (§8.2의 TX slot 시간창 판정이 이 값을 쓴다).
    """

    receiver_packet_id: str
    packet_sha256: str
    source_station_id: int
    media_access_priority_level: int
    selection_interval: int
    short_data_limit: int
    system_status: int
    received_at_utc_nanoseconds: int
    lease_started_monotonic_nanoseconds: int
    type0_policy_generation: int
    packet: bytes | None = None

    def __post_init__(self) -> None:
        if len(self.packet_sha256) != 64:
            raise InvalidValueError(
                "ScenarioType0RxApplied.packet_sha256: SHA-256 hex")
        if self.packet is not None and (
            not isinstance(self.packet, bytes) or not self.packet
        ):
            raise InvalidValueError(
                "ScenarioType0RxApplied.packet: 비어 있지 않은 bytes 또는 None")

    def clear_packet(self) -> "ScenarioType0RxApplied":
        """artifact 기록 뒤 bounded 임시 bytes를 폐기한 사본."""

        if self.packet is None:
            return self
        return replace(self, packet=None)


#: scenario RX ledger의 fragment 순서 (§6.6). sequence digest도 이 순서로 잇는다.
SCENARIO_RX_FRAGMENT_ORDER = ("20", "21-1", "21-2", "22")
SCENARIO_RX_MAX_FRAGMENTS = 4


@dataclass(frozen=True, slots=True)
class ScenarioRxStaged:
    """직전 `handle_recovered_packet`이 넘긴 raw packet **한 건**.

    ledger가 아니다 — 한 slot이며 다음 recovered packet이 덮어쓴다. production RX가
    packet bytes·receiver packet ID·수신 UTC를 한 곳에 갖는 지점이 거기뿐이므로
    (`RecoveredPacket`), decode 결과가 TBB fragment로 확인될 때까지만 들고 있는다.
    """

    packet_id: str
    packet: bytes
    received_at_utc_nanoseconds: int

    def __post_init__(self) -> None:
        if not isinstance(self.packet, bytes) or not self.packet:
            raise InvalidValueError("ScenarioRxStaged.packet: 비어 있지 않은 bytes")


@dataclass(frozen=True, slots=True)
class ScenarioRxFragment:
    """조립 중인 sequence의 수신 fragment 하나 (§5.7 최소 RX evidence).

    `packet`은 terminal(성공 또는 admission 거부) 직후 폐기한다. 장기 raw packet
    저장소가 아니며 범용 MAC RX ledger도 아니다 — 현재 sequence의 네 packet뿐이다.

    **fragment index를 여기 담지 않는다.** TBB fragment message는 `decoded.messages`에
    오지 않고 assembler가 소비하므로(실측), 순서의 권위는 assembler의
    `ordered_packet_ids()` 하나다. terminal을 만들 때 그 순서의 위치로 `20 → 21-1 →
    21-2 → 22`를 붙인다 — 같은 사실의 두 번째 출처를 만들지 않는다.
    """

    packet_id: str
    packet: bytes
    packet_sha256: str
    received_at_utc_nanoseconds: int

    def __post_init__(self) -> None:
        if not isinstance(self.packet, bytes) or not self.packet:
            raise InvalidValueError("ScenarioRxFragment.packet: 비어 있지 않은 bytes")
        if len(self.packet_sha256) != 64:
            raise InvalidValueError("ScenarioRxFragment.packet_sha256: SHA-256 hex")


@dataclass(frozen=True, slots=True)
class ScenarioAdmissionTerminal:
    """MASS-A production RX 결과의 **read-only projection** 하나 (§5.7).

    authoritative 결과를 여러 계층 event로 쪼개지 않는다 — 성공이면 하나, admission
    거부면 production reason code를 보존한 하나다.

    **`corpus_id`와 `phase`를 담지 않는다.** raw endpoint event는 corpus나 phase를
    주장하지 않으며, 귀속은 controller가 현재 expected sequence digest 하나와 대조해
    수행한다.
    """

    #: `endpoint_id`는 여기 두지 않는다 — MAC은 station ID만 알고 endpoint 이름은
    #: launcher가 소유한다. 투영 시 launcher가 붙인다 (§5.5의 event projection wiring).
    board_fingerprint: str | None
    bulletin_board_version: int | None
    sequence_sha256: str | None
    received_at_utc_ns: int | None
    admission_outcome: str
    reason_code: str | None
    observed_at_monotonic_ns: int
    #: 네 fragment의 `(fragment_index, 실제 수신 digest)`를 assembler 순서로 담는다.
    #: 수신 raw bytes에서 계산한 값이며 admission 판정 입력이 아니다(증거용).
    fragment_sha256: tuple = ()

    def __post_init__(self) -> None:
        if not self.admission_outcome:
            raise InvalidValueError(
                "ScenarioAdmissionTerminal.admission_outcome이 비어 있습니다")


@dataclass(frozen=True, slots=True)
class MacState:
    """검증이 끝난 immutable MAC 상태 snapshot.

    모든 collection은 tuple이므로 snapshot 사이에 공유되는 mutable 구조가 없다.
    """

    lifecycle: EndpointLifecycle = EndpointLifecycle.INITIAL
    active_tbb: ActiveTbb | None = None
    #: 조립 재획득 context. `TBB-C10`에 따라 allowlist key마다 하나씩 동시에 존재할 수 있다.
    tbb_assembly_contexts: tuple[TbbCandidateContext, ...] = ()
    #: 검증·수용이 끝난 TBB 후보 저장소 (`TBB-C01`·`TBB-C02`). fingerprint가 key이며
    #: 용량은 allowlist 크기와 같다.
    tbb_candidates: tuple[VerifiedTbbCandidate, ...] = ()
    tbb_broadcast: TbbBroadcastState = field(default_factory=TbbBroadcastState)
    tbb_expiry_timer_id: str | None = None
    type0_lease: Type0Lease | None = None
    type0_transmitted: bool = False
    type0_tx_command_id: str | None = None
    #: active Type 0 정책이 바뀔 때만 증가하는 generation (v1.6 §8.3). session 시작
    #: 시 0이며, Type 0 lease의 성공 적용·lease 만료·명시적 session cleanup에서만
    #: 오른다. 일반 transfer·counter·timer poll로는 증가하지 않으므로 전체 MAC
    #: repository commit과 분리해 공격 후 정책 동일성을 비교할 수 있다.
    type0_policy_generation: int = 0
    lc_allocations: tuple[LcAllocation, ...] = ()
    outstanding_request: OutstandingResourceRequest | None = None
    request_epochs: tuple[ResourceRequestEpoch, ...] = ()
    request_chains: tuple[RequestChain, ...] = ()
    transfers: tuple[TransferContext, ...] = ()
    local_fifo: tuple[str, ...] = ()
    relay_records: tuple[RelayRecord, ...] = ()
    rx_sessions: tuple[RxSessionContext, ...] = ()
    delivery_ledger: tuple[DeliveryLedgerRecord, ...] = ()
    pending_commands: tuple[PendingCommandRecord, ...] = ()
    timers: tuple[TimerRecord, ...] = ()
    recent_terminal_ids: tuple[str, ...] = ()
    short_data_counters: tuple[ShortDataFrameCounter, ...] = ()
    planned_rx_windows: tuple[tuple, ...] = ()
    planned_frame_ordinals: tuple[int, ...] = ()
    seeded: bool = False
    stop_drain_timer_id: str | None = None
    stop_cleanup_commands: tuple[MacCommandEnvelope, ...] = ()
    delivery_pending: tuple[tuple, ...] = ()
    tx_intents: tuple[ScheduledTxIntent, ...] = ()
    deferred_rx_windows: tuple[tuple, ...] = ()
    #: 진행 중인 scenario TX sequence. 한 시점에 **하나뿐**이다 (동결 명세 v1.1.2 §6.6).
    #: scenario profile이 아닌 run에서는 끝까지 `None`이며 기존 동작이 그대로다.
    scenario_tx: ScenarioTxSequence | None = None
    #: MASS-B의 Type 0 공격 송신 한 건 (v1.6 §7.2). `type0-mac` profile이 아닌
    #: run에서는 항상 `None`이다.
    scenario_type0_tx: ScenarioType0Tx | None = None
    #: MASS-A의 Type 0 수신·lease 적용 한 건 (v1.6 §8.1). 마찬가지로 다른 profile
    #: 에서는 항상 `None`이다.
    scenario_type0_rx: ScenarioType0RxApplied | None = None
    #: 직전 recovered packet 한 건의 staging slot. ledger가 아니다.
    scenario_rx_staged: ScenarioRxStaged | None = None
    #: 조립 중인 sequence의 수신 fragment. **최대 4개**이며 terminal 직후 비운다.
    scenario_rx: tuple = ()
    #: 방출 대기 중인 admission terminal 한 건. launcher가 투영한 뒤 비운다.
    scenario_rx_terminal: ScenarioAdmissionTerminal | None = None
    #: ROC Type 0 인증 송신 흐름 최대 1개. `type0-auth` sender가 아니면 항상 `None`이다.
    type0_auth_tx: Type0AuthTxFlow | None = None
    #: Type 0 인증 수신 pending 후보 최대 1개. receiver capability가 없으면 항상 `None`이다.
    type0_auth_rx: Type0AuthRxCandidate | None = None
    #: 인증 candidate terminal 사실 (bounded). evidence 투영용이며 판정 입력이 아니다.
    type0_auth_rx_terminals: tuple = ()
    #: 늦은 replacement 완료의 보상 취소 대상 (bounded).
    type0_auth_orphan_watch: tuple = ()

    def scenario_rx_fragment(self, packet_id_value: str):
        """ledger에서 packet ID로 fragment를 찾는다. 없으면 `None`이다."""

        for item in self.scenario_rx:
            if item.packet_id == packet_id_value:
                return item
        return None

    def evolve(self, **changes) -> "MacState":
        """검증이 끝난 새 snapshot을 만든다. 현재 snapshot은 바꾸지 않는다."""

        return replace(self, **changes)

    # --- 조회 helper ---

    def transfer(self, transfer_id: TransferId) -> TransferContext | None:
        for item in self.transfers:
            if item.transfer_id.value == transfer_id.value:
                return item
        return None

    def transfer_by_value(self, transfer_id_value: str) -> TransferContext | None:
        for item in self.transfers:
            if item.transfer_id.value == transfer_id_value:
                return item
        return None

    def with_transfer(self, context: TransferContext) -> "MacState":
        replaced = False
        items = []
        for item in self.transfers:
            if item.transfer_id.value == context.transfer_id.value:
                items.append(context)
                replaced = True
            else:
                items.append(item)
        if not replaced:
            items.append(context)
        return self.evolve(transfers=tuple(items))

    def without_transfer(self, transfer_id: TransferId) -> "MacState":
        return self.evolve(
            transfers=tuple(
                item for item in self.transfers if item.transfer_id.value != transfer_id.value
            )
        )

    def pending_command(self, command_id: str) -> PendingCommandRecord | None:
        for item in self.pending_commands:
            if item.command_id == command_id:
                return item
        return None

    def with_pending_command(self, record: PendingCommandRecord) -> "MacState":
        replaced = False
        items = []
        for item in self.pending_commands:
            if item.command_id == record.command_id:
                items.append(record)
                replaced = True
            else:
                items.append(item)
        if not replaced:
            items.append(record)
        return self.evolve(pending_commands=tuple(items))

    def without_pending_command(self, command_id: str) -> "MacState":
        return self.evolve(
            pending_commands=tuple(
                item for item in self.pending_commands if item.command_id != command_id
            )
        )

    def pending_count(self, command_class: PendingCommandClass) -> int:
        return sum(1 for item in self.pending_commands if item.command_class is command_class)

    def timer(self, timer_id: str) -> TimerRecord | None:
        for item in self.timers:
            if item.timer_id == timer_id:
                return item
        return None

    def with_timer(self, record: TimerRecord) -> "MacState":
        replaced = False
        items = []
        for item in self.timers:
            if item.timer_id == record.timer_id:
                items.append(record)
                replaced = True
            else:
                items.append(item)
        if not replaced:
            items.append(record)
        return self.evolve(timers=tuple(items))

    def without_timer(self, timer_id: str) -> "MacState":
        return self.evolve(
            timers=tuple(item for item in self.timers if item.timer_id != timer_id)
        )

    def request_chain(self, node_source_id_value: int) -> RequestChain | None:
        for item in self.request_chains:
            if item.node_source_id_value == node_source_id_value:
                return item
        return None

    def with_request_chain(self, chain: RequestChain) -> "MacState":
        replaced = False
        items = []
        for item in self.request_chains:
            if item.node_source_id_value == chain.node_source_id_value:
                items.append(chain)
                replaced = True
            else:
                items.append(item)
        if not replaced:
            items.append(chain)
        return self.evolve(request_chains=tuple(items))

    def without_request_chain(self, node_source_id_value: int) -> "MacState":
        return self.evolve(
            request_chains=tuple(
                item
                for item in self.request_chains
                if item.node_source_id_value != node_source_id_value
            )
        )

    def epoch(self, key: tuple) -> ResourceRequestEpoch | None:
        for item in self.request_epochs:
            if item.key == key:
                return item
        return None

    def with_epoch(self, epoch: ResourceRequestEpoch) -> "MacState":
        replaced = False
        items = []
        for item in self.request_epochs:
            if item.key == epoch.key:
                items.append(epoch)
                replaced = True
            else:
                items.append(item)
        if not replaced:
            items.append(epoch)
        return self.evolve(request_epochs=tuple(items))

    def ledger_record(self, key: bytes) -> DeliveryLedgerRecord | None:
        for item in self.delivery_ledger:
            if item.key == key:
                return item
        return None

    def with_ledger_record(self, record: DeliveryLedgerRecord) -> "MacState":
        replaced = False
        items = []
        for item in self.delivery_ledger:
            if item.key == record.key:
                items.append(record)
                replaced = True
            else:
                items.append(item)
        if not replaced:
            items.append(record)
        return self.evolve(delivery_ledger=tuple(items))

    def without_ledger_record(self, key: bytes) -> "MacState":
        return self.evolve(
            delivery_ledger=tuple(item for item in self.delivery_ledger if item.key != key)
        )

    def rx_session(self, session_handle_value: str) -> RxSessionContext | None:
        for item in self.rx_sessions:
            if item.session_handle.value == session_handle_value:
                return item
        return None

    def rx_session_for_channel(self, logical_channel_rx: int) -> RxSessionContext | None:
        for item in self.rx_sessions:
            if item.logical_channel_rx == logical_channel_rx:
                return item
        return None

    def with_rx_session(self, context: RxSessionContext) -> "MacState":
        replaced = False
        items = []
        for item in self.rx_sessions:
            if item.session_handle.value == context.session_handle.value:
                items.append(context)
                replaced = True
            else:
                items.append(item)
        if not replaced:
            items.append(context)
        return self.evolve(rx_sessions=tuple(items))

    def without_rx_session(self, session_handle_value: str) -> "MacState":
        return self.evolve(
            rx_sessions=tuple(
                item
                for item in self.rx_sessions
                if item.session_handle.value != session_handle_value
            )
        )

    def relay_record(self, relay_transfer_id_value: str) -> RelayRecord | None:
        for item in self.relay_records:
            if item.relay_transfer_id.value == relay_transfer_id_value:
                return item
        return None

    def with_relay_record(self, record: RelayRecord) -> "MacState":
        replaced = False
        items = []
        for item in self.relay_records:
            if item.relay_transfer_id.value == record.relay_transfer_id.value:
                items.append(record)
                replaced = True
            else:
                items.append(item)
        if not replaced:
            items.append(record)
        return self.evolve(relay_records=tuple(items))

    def without_relay_record(self, relay_transfer_id_value: str) -> "MacState":
        return self.evolve(
            relay_records=tuple(
                item
                for item in self.relay_records
                if item.relay_transfer_id.value != relay_transfer_id_value
            )
        )

    def active_data_session_count(self) -> int:
        return sum(
            1
            for item in self.transfers
            if item.role is not TransferRole.LOCAL_SHORT_DATA
            and item.phase is not TransferPhase.TERMINAL
        ) + len(self.rx_sessions)

    def with_tx_intent(self, intent: ScheduledTxIntent) -> "MacState":
        return self.evolve(tx_intents=self.tx_intents + (intent,))

    def without_tx_intent(self, intent_id: str) -> "MacState":
        return self.evolve(
            tx_intents=tuple(item for item in self.tx_intents if item.intent_id != intent_id)
        )

    def with_deferred_rx_window(self, key: tuple) -> "MacState":
        if key in self.deferred_rx_windows:
            return self
        if len(self.deferred_rx_windows) >= Stage4Limits.DEFERRED_RX_WINDOWS:
            return self
        return self.evolve(deferred_rx_windows=self.deferred_rx_windows + (key,))

    def without_deferred_rx_window(self, key: tuple) -> "MacState":
        return self.evolve(
            deferred_rx_windows=tuple(
                item for item in self.deferred_rx_windows if item != key
            )
        )

    def with_recent_terminal(self, identifier: str) -> "MacState":
        if identifier in self.recent_terminal_ids:
            return self
        items = self.recent_terminal_ids + (identifier,)
        if len(items) > Stage4Limits.RECENT_TERMINAL_IDS:
            items = items[len(items) - Stage4Limits.RECENT_TERMINAL_IDS :]
        return self.evolve(recent_terminal_ids=items)

    def short_data_counter(self, key: tuple) -> ShortDataFrameCounter | None:
        for item in self.short_data_counters:
            if item.key == key:
                return item
        return None

    def with_short_data_counter(self, counter: ShortDataFrameCounter) -> "MacState":
        replaced = False
        items = []
        for item in self.short_data_counters:
            if item.key == counter.key:
                items.append(counter)
                replaced = True
            else:
                items.append(item)
        if not replaced:
            items.append(counter)
        # counter는 frame 단위 유한 상태다. 최근 두 frame 분량만 유지한다.
        if len(items) > 8:
            items = sorted(items, key=lambda entry: entry.key)[-8:]
        return self.evolve(short_data_counters=tuple(items))


INITIAL_MAC_STATE = MacState()


class MacStateRepository:
    """immutable snapshot 하나만 보유하는 all-or-nothing state repository.

    `commit(next_state)`은 검증이 끝난 snapshot reference를 한 번 교체한다. 교체 전 validation
    실패나 주입 예외는 기존 state를 그대로 남기고, 교체 뒤에는 예외를 내지 않는다.
    """

    __slots__ = ("_state", "_commit_hook", "_commit_count")

    def __init__(self, state: MacState | None = None) -> None:
        self._state = state if state is not None else INITIAL_MAC_STATE
        if not isinstance(self._state, MacState):
            raise InvalidValueError("MacStateRepository: MacState가 필요합니다")
        self._commit_hook = None
        self._commit_count = 0

    @property
    def state(self) -> MacState:
        return self._state

    @property
    def commit_count(self) -> int:
        return self._commit_count

    def set_commit_hook(self, hook) -> None:
        """시험이 commit 실패를 주입하는 경로. 운영 wiring은 사용하지 않는다."""

        self._commit_hook = hook

    def commit(self, next_state: MacState) -> None:
        if not isinstance(next_state, MacState):
            raise InvalidValueError("MacStateRepository.commit: MacState가 필요합니다")
        hook = self._commit_hook
        if hook is not None:
            # 교체 전에 실행한다. hook 예외는 기존 state를 그대로 남긴다.
            hook(next_state)
        self._state = next_state
        self._commit_count += 1

    def replace_for_restart(self, state: MacState) -> None:
        if not isinstance(state, MacState):
            raise VdeterInternalError("MacStateRepository.replace_for_restart: MacState가 필요합니다")
        self._state = state
        self._commit_hook = None


@dataclass(frozen=True, slots=True)
class MacRuntimeProfile:
    """endpoint 조립 시 주입하는 Stage 4 실행 profile."""

    canonical_tbb: CanonicalStage4TbbProfile
    deployment_fingerprint: str
    local_station_id: StationId
    is_control: bool
    transmit_lead_nanoseconds: int
    receive_lead_nanoseconds: int
    channel_switch_gap_nanoseconds: int
    sample_rate_hz: int
    #: Radio가 수락하는 가장 먼 미래 송수신 시각까지의 거리. 0이면 상한이 없다.
    schedule_horizon_nanoseconds: int = 0
    #: `DR-STAGE6-MR-001` §13.2.2: 할당 DC/DSCH의 immutable Link ID. 기본 11은 legacy와
    #: byte-exact 동일 경로다. BBSC/RAC/ASC/Short Data 제어는 항상 Link 11이다.
    data_link_id: int = 11
    #: 이 배치의 lower/upper Physical Channel alias. 기본값은 동결 Stage 4 25 kHz alias다.
    lower_channel: PhysicalChannel = PhysicalChannel("VDETER_LOWER_25_TEST")
    upper_channel: PhysicalChannel = PhysicalChannel("VDETER_UPPER_25_TEST")
    #: 수용 allowlist (`TBB-C04`·`TBB-C05`). **비어 있으면 `(canonical_tbb,)`와 같다** —
    #: 기존 단일 fixture 배치는 값을 주지 않으므로 동작이 byte 단위로 보존된다.
    #: `tbb_allowlist` property로 읽는다.
    tbb_allowlist_profiles: tuple[CanonicalStage4TbbProfile, ...] = ()
    #: 같은 priority 안의 recency 정책 (`TBB-C15`). 기본이자 fail-closed 값은 `START_TIME`.
    tbb_selection_policy: TbbSelectionPolicy = TbbSelectionPolicy.START_TIME
    #: 세션 기준점(`TBB-C57b`)에서 A→B 교체까지의 offset (ns). **0이면 전환 계획이 없다** —
    #: 기존 단일 fixture 배치는 값을 주지 않으므로 동작이 그대로 보존된다 (`TBB-C59`).
    tbb_broadcast_switch_offset_nanoseconds: int = 0

    @property
    def tbb_allowlist(self) -> tuple[CanonicalStage4TbbProfile, ...]:
        """수용 allowlist. 선언이 없으면 canonical 하나뿐인 legacy 동작이다."""

        return self.tbb_allowlist_profiles or (self.canonical_tbb,)

    def __post_init__(self) -> None:
        if not isinstance(self.canonical_tbb, CanonicalStage4TbbProfile):
            raise InvalidValueError("MacRuntimeProfile.canonical_tbb가 잘못되었습니다")
        if not isinstance(self.tbb_allowlist_profiles, tuple) or any(
            not isinstance(item, CanonicalStage4TbbProfile)
            for item in self.tbb_allowlist_profiles
        ):
            raise InvalidValueError(
                "MacRuntimeProfile.tbb_allowlist_profiles: CanonicalStage4TbbProfile tuple이어야 합니다"
            )
        if self.tbb_allowlist_profiles:
            prints = [item.canonical_tbb_fingerprint for item in self.tbb_allowlist_profiles]
            if len(set(prints)) != len(prints):
                raise InvalidValueError(
                    "MacRuntimeProfile.tbb_allowlist_profiles: fingerprint가 중복되었습니다"
                )
            if self.canonical_tbb.canonical_tbb_fingerprint not in prints:
                raise InvalidValueError(
                    "MacRuntimeProfile.tbb_allowlist_profiles: canonical_tbb가 allowlist에 없습니다"
                )
        if not isinstance(self.tbb_selection_policy, TbbSelectionPolicy):
            raise InvalidValueError(
                "MacRuntimeProfile.tbb_selection_policy: TbbSelectionPolicy여야 합니다"
            )
        value = self.tbb_broadcast_switch_offset_nanoseconds
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise InvalidValueError(
                "MacRuntimeProfile.tbb_broadcast_switch_offset_nanoseconds: 0 이상의 정수여야 합니다"
            )
        if not isinstance(self.local_station_id, StationId):
            raise InvalidValueError("MacRuntimeProfile.local_station_id가 잘못되었습니다")
        if not isinstance(self.is_control, bool):
            raise InvalidValueError("MacRuntimeProfile.is_control: bool이어야 합니다")
        for name in (
            "transmit_lead_nanoseconds",
            "receive_lead_nanoseconds",
            "channel_switch_gap_nanoseconds",
            "schedule_horizon_nanoseconds",
        ):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise InvalidValueError(f"MacRuntimeProfile.{name}: 0 이상의 정수여야 합니다")
        if (
            isinstance(self.sample_rate_hz, bool)
            or not isinstance(self.sample_rate_hz, int)
            or self.sample_rate_hz <= 0
        ):
            raise InvalidValueError("MacRuntimeProfile.sample_rate_hz: 양의 정수여야 합니다")
        if self.data_link_id not in (11, 17, 19):
            raise InvalidValueError("MacRuntimeProfile.data_link_id: 11, 17 또는 19여야 합니다")
        for name in ("lower_channel", "upper_channel"):
            if not isinstance(getattr(self, name), PhysicalChannel):
                raise InvalidValueError(f"MacRuntimeProfile.{name}: PhysicalChannel이어야 합니다")
        if self.lower_channel.name == self.upper_channel.name:
            raise InvalidValueError("MacRuntimeProfile: lower/upper alias가 같을 수 없습니다")


__all__ = (
    "ActiveTbb",
    "AckPendingState",
    "DeliveryLedgerRecord",
    "DeliveryRecordState",
    "EndpointLifecycle",
    "INITIAL_MAC_STATE",
    "LcAllocation",
    "LcState",
    "MacPlanningDefaults",
    "MacRuntimeProfile",
    "MacState",
    "MacStateRepository",
    "OutstandingResourceRequest",
    "PendingCommandClass",
    "PendingCommandRecord",
    "RelayRecord",
    "RequestChain",
    "ResourceRequestCandidate",
    "ResourceRequestEpoch",
    "RxSessionContext",
    "ScheduledTxIntent",
    "SessionRecord",
    "ShortDataFrameCounter",
    "Stage4Limits",
    "TbbBroadcastState",
    "TbbCandidateContext",
    "TimerRecord",
    "TransferContext",
    "TransferPhase",
    "TransferRole",
    "Type0Lease",
    "map_get",
    "map_has",
    "map_put",
    "map_remove",
)
