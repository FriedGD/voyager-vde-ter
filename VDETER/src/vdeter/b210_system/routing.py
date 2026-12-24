"""Stage 7 TX route 결속 (`stage7_b210_system_baseline.md` §15, §15.1).

`RouteAwareLinkPort`는 frozen `LinkPort`의 아홉 method를 모두 구현하고
정확히 한 `LinkDataPlane` delegate를 소유한다. route-aware `build_packet`,
`encode_packet`, `encode_tbb`는 §15.1 extractor와 sidecar transaction을 적용한 뒤
delegate의 같은 method를 정확히 한 번 호출하고, 나머지 여섯 method는 request
object를 변경하지 않은 채 delegate에 정확히 한 번 전달한다.

frozen Runtime의 `link_command_id`는 wrapper method 인자가 아니므로 route key로
추측하거나 thread-local/stack inspection으로 가져오지 않는다.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from threading import RLock

from ..common.addressing import Address, AddressKind
from ..common.contracts.link import (
    LinkAnalyzeRequest,
    LinkBuildRequest,
    LinkDecodeRequest,
    LinkFragmentProcessRequest,
    LinkPacketEncodeRequest,
    LinkReassemblyControlRequest,
    LinkTransferControlRequest,
    TbbAssemblyControlRequest,
    TbbEncodeRequest,
    Type0AuthCandidateControlRequest,
    Type0AuthEncodeRequest,
)
from ..common.contracts.message import (
    BODY_TYPE_TO_MESSAGE_TYPE,
    MediaAccessControlBody,
    PaddingBody,
    ResourceRequestBody,
)
from ..common.contracts.phy import PhyEncodeRequest
from ..common.errors import Details, ErrorCategory, ErrorCode, Layer
from ..common.exceptions import SerializationError
from ..common.identifiers import DeterministicIdSource, LinkId, PhysicalChannel
from ..common.results import Err, Ok, internal_error
from ..common.serialization import to_reference_json
from ..common.time import ClockDomain, TimePoint
from .canonical_json import encode_canonical_json, sha256_hex
from .configuration import LOWER_CHANNEL_NAME, UPPER_CHANNEL_NAME
from .errors import PrivateErrorCode
from .rf_profiles import COAX_PROFILE, OTA_PROFILE, rf_profile_for_lane_map

MAX_U63 = (1 << 63) - 1

#: §7 canonical station ↔ endpoint 표.
STATION_TO_ENDPOINT = {
    111_111_111: "MASS-A",
    333_333_333: "MASS-B",
    222_222_222: "ROC",
}
ENDPOINT_TO_STATION = {value: key for key, value in STATION_TO_ENDPOINT.items()}

#: §15.1 canonical mapping.
#: key는 (tx_endpoint, destination_endpoint | "BROADCAST"),
#: value는 (channel, ((lane_index, path_id), ...)).
CANONICAL_ROUTE_TABLE = {
    ("ROC", "MASS-A"): (UPPER_CHANNEL_NAME, ((0, "C1"),)),
    ("ROC", "MASS-B"): (UPPER_CHANNEL_NAME, ((1, "C3"),)),
    ("ROC", "BROADCAST"): (UPPER_CHANNEL_NAME, ((0, "C1"), (1, "C3"))),
    ("MASS-A", "ROC"): (LOWER_CHANNEL_NAME, ((0, "C2"),)),
    ("MASS-B", "ROC"): (LOWER_CHANNEL_NAME, ((0, "C4"),)),
    ("MASS-A", "MASS-B"): (UPPER_CHANNEL_NAME, ((1, "C5"),)),
    ("MASS-B", "MASS-A"): (UPPER_CHANNEL_NAME, ((1, "C6"),)),
}

#: §17.1 P1 signed single-child subset: qualification_edge → 유지되는 ROC child.
PAIRWISE_EDGE_CHILD = {
    "MASS-A": (0, "C1"),
    "MASS-B": (1, "C3"),
}

#: 무선(OTA) ROC 방송의 **한 물리 TX burst** 식별자. 논리 경로 C1..C6가 아니며
#: IPC 보정 `PATH_IDS`에 넣지 않는다.
OTA_ROC_BROADCAST_PATH_ID = "OTA_ROC_BROADCAST"

#: 무선 운용 명세 §4.1 mapping. 논리 채널은 동축과 같고 모든 child는 RF-A lane 0이다.
#: ROC 방송은 C1·C3 두 child가 아니라 burst 하나다 (같은 lane0에 두 전송을 만들지 않는다).
OTA_ROUTE_TABLE = {
    ("ROC", "MASS-A"): (UPPER_CHANNEL_NAME, ((0, "C1"),)),
    ("ROC", "MASS-B"): (UPPER_CHANNEL_NAME, ((0, "C3"),)),
    ("ROC", "BROADCAST"): (UPPER_CHANNEL_NAME, ((0, OTA_ROC_BROADCAST_PATH_ID),)),
    ("MASS-A", "ROC"): (LOWER_CHANNEL_NAME, ((0, "C2"),)),
    ("MASS-B", "ROC"): (LOWER_CHANNEL_NAME, ((0, "C4"),)),
    ("MASS-A", "MASS-B"): (UPPER_CHANNEL_NAME, ((0, "C5"),)),
    ("MASS-B", "MASS-A"): (UPPER_CHANNEL_NAME, ((0, "C6"),)),
}

#: OTA ROC 방송의 측정용 논리 방향과 의도된 논리 수신자 (§4.1 마지막 행).
OTA_BROADCAST_LOGICAL_PATH_IDS = ("C1", "C3")
OTA_BROADCAST_INTENDED_RECEIVERS = ("MASS-A", "MASS-B")


def _route_table_for(lane_map_profile: str):
    """profile의 실행 route 표. 두 표준 lane-map 이외는 `None`이다."""

    try:
        profile = rf_profile_for_lane_map(lane_map_profile)
    except ValueError:
        return None
    return OTA_ROUTE_TABLE if profile is OTA_PROFILE else CANONICAL_ROUTE_TABLE


def _ota_rf_fields(destination_endpoint: str, children) -> dict:
    """§4.2 OTA 전용 RF 의미 필드. 동축 기록에는 붙이지 않는다.

    송신 사실의 의미만 적는다 — 의도된 논리 수신자이지 수신 성공이 아니다.
    """

    if destination_endpoint == "BROADCAST":
        logical = OTA_BROADCAST_LOGICAL_PATH_IDS
        receivers = OTA_BROADCAST_INTENDED_RECEIVERS
    else:
        logical = tuple(path_id for _lane, path_id in children)
        receivers = (destination_endpoint,)
    return {
        "rf_profile_id": OTA_PROFILE.lane_map_profile,
        "medium": OTA_PROFILE.medium,
        "path_semantics": OTA_PROFILE.path_semantics,
        "logical_path_ids": logical,
        "intended_receiver_endpoints": receivers,
    }


def _child_labels(children) -> tuple:
    """오류 detail용 child 표기 (`"lane:path"` tuple). detail은 중첩 tuple을 받지 않는다."""

    return tuple(f"{lane}:{path_id}" for lane, path_id in children)


def _destination_endpoint_of(context) -> str | None:
    """route context의 물리 대상 endpoint (방송은 `"BROADCAST"`)."""

    if context.destination_kind == "BROADCAST":
        return "BROADCAST"
    return STATION_TO_ENDPOINT.get(context.destination_station_id)


_ROUTE_BEARING_GENERAL_TYPES = frozenset({0, 4, 13, 90})


def _private_error(private_code: PrivateErrorCode, message: str, **details):
    """§15.2: private code를 기존 internal `ErrorCode`로 한 번 투영한다."""

    return internal_error(
        Layer.RUNTIME,
        ErrorCode.INTERNAL_ERROR,
        ErrorCategory.INTERNAL,
        message,
        details=Details.of(stage7_private_code=private_code.value, **details),
    )


@dataclass(frozen=True, slots=True)
class RouteContext:
    """§15.1 sidecar가 보존하는 immutable route context."""

    method_kind: str
    source_station_id: int
    destination_kind: str  # "ADDRESSED" | "BROADCAST"
    destination_station_id: int | None
    original_source_station_id: int | None
    original_destination_kind: str | None
    original_destination_station_id: int | None
    request_digest: str
    wire_packet_digest: str | None = None

    def destination_key(self):
        return (self.destination_kind, self.destination_station_id)


@dataclass(frozen=True, slots=True)
class LaneExecutionPlan:
    """Burst→물리 lane 배치 계획. `LaneB210RadioAdapter`가 소비한다."""

    burst_id_value: str
    lane_generation: int
    channel_name: str
    children: tuple  # ((lane_index, path_id), ...)
    skipped: tuple  # ((lane_index, path_id, "SKIPPED_ABSENT_BY_PLAN"), ...)
    route: RouteContext
    # "SINGLE_CHILD" | "TWO_CHILD_BROADCAST" | "PAIRWISE_SINGLE_CHILD" | "OTA_SINGLE_TX_BROADCAST"
    fanout_scope: str


def _address_key(address: Address):
    if address.kind is AddressKind.BROADCAST:
        return ("BROADCAST", None)
    return ("ADDRESSED", address.station_id.value)


def canonical_request_digest(request) -> str | None:
    """frozen `to_reference_json` 결과의 §16 canonical bytes SHA-256 (실패 시 None)."""

    try:
        reference = to_reference_json(request)
        return sha256_hex(encode_canonical_json(_jsonable(reference)))
    except (SerializationError, ValueError, TypeError):
        return None


def _jsonable(value):
    """reference JSON 값을 canonical encoder 입력으로 정규화한다."""

    if isinstance(value, dict):
        return {key: _jsonable(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_jsonable(item) for item in value]
    return value


def extract_build_route(request: LinkBuildRequest):
    """`LinkBuildRequest.plan.route`가 authoritative source다 (§15.1 표)."""

    route = request.plan.route
    has_node_source = route.node_source is not None
    has_node_destination = route.node_destination is not None
    if has_node_source and has_node_destination:
        source = route.node_source.station_id.value
        destination = _address_key(route.node_destination.address)
    elif not has_node_source and not has_node_destination:
        source = route.original_source.station_id.value
        destination = _address_key(route.original_destination.address)
    else:
        return None, _private_error(
            PrivateErrorCode.LANE_ROUTE_AMBIGUOUS,
            "route의 node field가 한쪽만 있습니다",
        )
    return (
        {
            "source": source,
            "destination": destination,
            "original_source": route.original_source.station_id.value,
            "original_destination": _address_key(route.original_destination.address),
        },
        None,
    )


def extract_general_encode_route(request: LinkPacketEncodeRequest, *, roc_station_id: int):
    """Type 0·4·13·90 route 추출 (§15.1 표). padding은 route-neutral이다."""

    extracted = []
    for message in request.messages:
        body = message.body
        message_type = BODY_TYPE_TO_MESSAGE_TYPE[type(body)]
        if isinstance(body, PaddingBody):
            continue
        if message_type not in _ROUTE_BEARING_GENERAL_TYPES:
            # frozen Link가 build-path 오류로 거부할 입력이다. wrapper는 route를
            # 추측하지 않고 delegate 오류를 그대로 반환하도록 통과시킨다.
            return None, None
        if isinstance(body, MediaAccessControlBody):
            if body.source_id.value != roc_station_id:
                return None, _private_error(
                    PrivateErrorCode.LANE_ROUTE_INVALID,
                    "Stage 7 Type 0은 ROC source만 허용합니다",
                    source_station_id=body.source_id.value,
                )
            extracted.append(
                {
                    "source": body.source_id.value,
                    "destination": ("BROADCAST", None),
                    "original_source": None,
                    "original_destination": None,
                }
            )
        elif isinstance(body, ResourceRequestBody):
            extracted.append(
                {
                    "source": body.node_source_id.value,
                    "destination": _address_key(body.node_destination),
                    "original_source": body.original_source_id.value,
                    "original_destination": _address_key(body.original_destination),
                }
            )
        else:  # Type 4 / Type 13
            extracted.append(
                {
                    "source": body.source_id.value,
                    "destination": _address_key(body.destination),
                    "original_source": None,
                    "original_destination": None,
                }
            )
    if not extracted:
        return None, _private_error(
            PrivateErrorCode.LANE_ROUTE_CONTEXT_MISSING,
            "route-bearing Message가 없습니다",
        )
    # §15.1: effective source·destination kind/value가 하나라도 다르면 ambiguous.
    # Type 4·13은 original 의미가 없는 body이므로(표의 `source_id → destination`)
    # original을 주장하는 Message(Type 90)와의 혼합은 충돌이 아니다. original은
    # 그것을 실제로 가진 Message들 사이에서만 exact 일치해야 한다 (frozen ROC
    # ASC 경로는 [Type 90, Type 4]를 한 encode로 묶는다).
    first = extracted[0]
    for candidate in extracted[1:]:
        if (
            candidate["source"] != first["source"]
            or candidate["destination"] != first["destination"]
        ):
            return None, _private_error(
                PrivateErrorCode.LANE_ROUTE_AMBIGUOUS,
                "한 encode request에 서로 다른 route가 섞여 있습니다",
            )
    original_claims = {
        (entry["original_source"], entry["original_destination"])
        for entry in extracted
        if entry["original_source"] is not None
        or entry["original_destination"] is not None
    }
    if len(original_claims) > 1:
        return None, _private_error(
            PrivateErrorCode.LANE_ROUTE_AMBIGUOUS,
            "한 encode request에 서로 다른 original route가 섞여 있습니다",
        )
    original_source, original_destination = (
        next(iter(original_claims)) if original_claims else (None, None)
    )
    return (
        {
            "source": first["source"],
            "destination": first["destination"],
            "original_source": original_source,
            "original_destination": original_destination,
        },
        None,
    )


def resolve_lane_plan_route(
    endpoint_id: str,
    context: RouteContext,
    channel_name: str,
    *,
    pairwise_edge: str | None = None,
    lane_map_profile: str = COAX_PROFILE.lane_map_profile,
):
    """§15.1 canonical mapping으로 (children, skipped, fanout_scope)를 결정한다.

    source·destination·channel 검사는 profile과 무관하게 기존 canonical 표로 한 뒤
    profile의 실행 표에서 child를 고른다. 무선(OTA)은 모든 child가 lane 0이고 ROC
    방송은 burst 하나(`OTA_SINGLE_TX_BROADCAST`)이며 pairwise 선택을 허용하지 않는다.
    """

    source_endpoint = STATION_TO_ENDPOINT.get(context.source_station_id)
    if source_endpoint != endpoint_id:
        return None, _private_error(
            PrivateErrorCode.LANE_ROUTE_INVALID,
            "route source가 local endpoint와 다릅니다",
            source_station_id=context.source_station_id,
            endpoint_id=endpoint_id,
        )
    if context.destination_kind == "BROADCAST":
        destination_endpoint = "BROADCAST"
    else:
        destination_endpoint = STATION_TO_ENDPOINT.get(context.destination_station_id)
        if destination_endpoint is None:
            return None, _private_error(
                PrivateErrorCode.LANE_ROUTE_INVALID,
                "destination station이 canonical member가 아닙니다",
                destination_station_id=context.destination_station_id,
            )
    entry = CANONICAL_ROUTE_TABLE.get((endpoint_id, destination_endpoint))
    if entry is None:
        return None, _private_error(
            PrivateErrorCode.LANE_ROUTE_INVALID,
            "canonical route 표에 없는 조합입니다",
            endpoint_id=endpoint_id,
            destination=str(destination_endpoint),
        )
    expected_channel, children = entry
    if channel_name != expected_channel:
        return None, _private_error(
            PrivateErrorCode.LANE_ROUTE_INVALID,
            "logical channel이 canonical mapping과 다릅니다",
            channel=channel_name,
            expected_channel=expected_channel,
        )
    table = _route_table_for(lane_map_profile)
    if table is None:
        return None, _private_error(
            PrivateErrorCode.LANE_ROUTE_INVALID,
            "알 수 없는 RF lane-map profile입니다",
            lane_map_profile=str(lane_map_profile),
        )
    if table is OTA_ROUTE_TABLE:
        if pairwise_edge is not None:
            return None, _private_error(
                PrivateErrorCode.LANE_ROUTE_INVALID,
                "무선(OTA) profile에서는 pairwise edge를 허용하지 않습니다",
                qualification_edge=str(pairwise_edge),
            )
        ota_entry = table.get((endpoint_id, destination_endpoint))
        if ota_entry is None:
            return None, _private_error(
                PrivateErrorCode.LANE_ROUTE_INVALID,
                "OTA route 표에 없는 조합입니다",
                endpoint_id=endpoint_id,
                destination=str(destination_endpoint),
            )
        ota_channel, ota_children = ota_entry
        if ota_channel != expected_channel:
            return None, _private_error(
                PrivateErrorCode.LANE_ROUTE_INVALID,
                "OTA route 표의 channel이 canonical mapping과 다릅니다",
                channel=ota_channel,
                expected_channel=expected_channel,
            )
        fanout_scope = (
            "OTA_SINGLE_TX_BROADCAST"
            if destination_endpoint == "BROADCAST"
            else "SINGLE_CHILD"
        )
        return (ota_children, (), fanout_scope), None
    skipped = ()
    fanout_scope = "SINGLE_CHILD" if len(children) == 1 else "TWO_CHILD_BROADCAST"
    if destination_endpoint == "BROADCAST" and pairwise_edge is not None:
        kept = PAIRWISE_EDGE_CHILD.get(pairwise_edge)
        if kept is None:
            return None, _private_error(
                PrivateErrorCode.LANE_ROUTE_INVALID,
                "signed qualification edge가 잘못되었습니다",
                qualification_edge=str(pairwise_edge),
            )
        skipped = tuple(
            (lane, path, "SKIPPED_ABSENT_BY_PLAN")
            for lane, path in children
            if (lane, path) != kept
        )
        children = (kept,)
        fanout_scope = "PAIRWISE_SINGLE_CHILD"
    return (children, skipped, fanout_scope), None


class _PendingEntry:
    __slots__ = ("ordinal", "method_kind", "request_digest", "route")

    def __init__(self, ordinal, method_kind, request_digest, route) -> None:
        self.ordinal = ordinal
        self.method_kind = method_kind
        self.request_digest = request_digest
        self.route = route


class _BurstReservation:
    __slots__ = ("state", "plan", "terminal")

    def __init__(self, plan) -> None:
        self.state = "RESERVED"
        self.plan = plan
        self.terminal = None


class RouteSidecar:
    """route-call→Packet→Burst→reservation ledger (§15.1)."""

    __slots__ = (
        "_lock",
        "_lane_generation",
        "_next_ordinal",
        "_pending",
        "_packets",
        "_bursts",
        "_reservations",
        "_evidence",
        "_lane_map_profile",
    )

    def __init__(
        self,
        *,
        lane_generation: int = 0,
        lane_map_profile: str = COAX_PROFILE.lane_map_profile,
    ) -> None:
        # 두 표준 lane-map만 허용한다 (알 수 없는 값은 ValueError). 재시작해도 바꾸지 않는다.
        rf_profile_for_lane_map(lane_map_profile)
        self._lane_map_profile = lane_map_profile
        self._lock = RLock()
        self._lane_generation = lane_generation
        self._next_ordinal = 0
        self._pending = {}
        self._packets = {}
        self._bursts = {}
        self._reservations = {}
        self._evidence = []

    @property
    def lane_generation(self) -> int:
        return self._lane_generation

    @property
    def lane_map_profile(self) -> str:
        """이 sidecar가 route를 고르는 RF lane-map profile (생성 뒤 불변)."""

        return self._lane_map_profile

    def evidence(self) -> tuple:
        with self._lock:
            return tuple(self._evidence)

    def _record(self, kind: str, **fields) -> None:
        self._evidence.append(
            {"kind": kind, "lane_generation": self._lane_generation, **fields}
        )

    # --- pending route-call --------------------------------------------------

    def begin_pending(self, method_kind: str, request_digest: str, route: dict):
        with self._lock:
            if self._next_ordinal > MAX_U63:
                return _private_error(
                    PrivateErrorCode.LANE_ROUTE_INVALID,
                    "route_call_ordinal이 u63를 초과했습니다",
                )
            ordinal = self._next_ordinal
            self._next_ordinal += 1
            entry = _PendingEntry(ordinal, method_kind, request_digest, route)
            self._pending[(self._lane_generation, ordinal)] = entry
            return Ok(entry)

    def abort_pending(self, entry: _PendingEntry, reason: str) -> None:
        with self._lock:
            removed = self._pending.pop((self._lane_generation, entry.ordinal), None)
            if removed is not None:
                self._record(
                    "route_call_aborted",
                    ordinal=entry.ordinal,
                    reason=reason,
                    request_digest=entry.request_digest,
                )

    def promote_packets(self, entry: _PendingEntry, packet_ids, *, link_id: int):
        """delegate 성공 시 한 lock transaction에서 모든 Packet ID를 atomic promote한다."""

        with self._lock:
            key = (self._lane_generation, entry.ordinal)
            if key not in self._pending:
                return _private_error(
                    PrivateErrorCode.STALE_LANE_EVENT,
                    "pending route-call이 이미 폐기되었습니다",
                    ordinal=entry.ordinal,
                )
            for packet_id in packet_ids:
                if (self._lane_generation, packet_id.value) in self._packets:
                    self._record(
                        "route_call_collision",
                        ordinal=entry.ordinal,
                        colliding_id=packet_id.value,
                    )
                    self._pending.pop(key, None)
                    return _private_error(
                        PrivateErrorCode.LANE_ROUTE_INVALID,
                        "Packet ID가 이미 다른 route에 결속되어 있습니다",
                        local_id=packet_id.value,
                    )
            context = RouteContext(
                method_kind=entry.method_kind,
                source_station_id=entry.route["source"],
                destination_kind=entry.route["destination"][0],
                destination_station_id=entry.route["destination"][1],
                original_source_station_id=entry.route.get("original_source"),
                original_destination_kind=(
                    entry.route["original_destination"][0]
                    if entry.route.get("original_destination")
                    else None
                ),
                original_destination_station_id=(
                    entry.route["original_destination"][1]
                    if entry.route.get("original_destination")
                    else None
                ),
                request_digest=entry.request_digest,
            )
            for packet_id in packet_ids:
                self._packets[(self._lane_generation, packet_id.value)] = context
            self._pending.pop(key, None)
            self._record(
                "route_call_promoted",
                ordinal=entry.ordinal,
                promoted_ids=tuple(item.value for item in packet_ids),
                link_id=link_id,
                request_digest=entry.request_digest,
            )
            return Ok(context)

    # --- Packet → Burst ------------------------------------------------------

    def lookup_packet(self, packet_id_value: str):
        with self._lock:
            context = self._packets.get((self._lane_generation, packet_id_value))
            if context is None:
                return _private_error(
                    PrivateErrorCode.LANE_ROUTE_CONTEXT_MISSING,
                    "Packet route entry가 없습니다",
                    local_id=packet_id_value,
                )
            return Ok(context)

    def bind_burst(self, packet_id_value: str, burst_id_value: str, *, wire_packet_digest=None):
        with self._lock:
            context = self._packets.get((self._lane_generation, packet_id_value))
            if context is None:
                return _private_error(
                    PrivateErrorCode.LANE_ROUTE_CONTEXT_MISSING,
                    "Packet route entry가 없어 Burst를 결속할 수 없습니다",
                    local_id=packet_id_value,
                )
            existing = self._bursts.get((self._lane_generation, burst_id_value))
            if existing is not None and existing is not context:
                return _private_error(
                    PrivateErrorCode.LANE_ROUTE_INVALID,
                    "Burst ID가 이미 다른 route에 결속되어 있습니다",
                    local_id=burst_id_value,
                )
            if wire_packet_digest is not None:
                context = replace(context, wire_packet_digest=wire_packet_digest)
            self._bursts[(self._lane_generation, burst_id_value)] = context
            self._record(
                "burst_bound", bound_packet=packet_id_value, bound_burst=burst_id_value
            )
            return Ok(context)

    def burst_context(self, burst_id_value):
        with self._lock:
            return self._bursts.get((self._lane_generation, burst_id_value))

    def release_packet(self, packet_id_value: str) -> None:
        """transfer/Packet terminal에서 packet entry를 폐기한다."""

        with self._lock:
            if self._packets.pop((self._lane_generation, packet_id_value), None) is not None:
                self._record("packet_released", released_id=packet_id_value)

    # --- Burst reservation ---------------------------------------------------

    def reserve_burst(
        self,
        burst_id_value: str,
        endpoint_id: str,
        channel_name: str,
        *,
        pairwise_edge: str | None = None,
    ):
        """`RadioTxRequest.burst_id`로 entry를 reserve해 `LaneExecutionPlan`을 만든다."""

        with self._lock:
            context = self._bursts.get((self._lane_generation, burst_id_value))
            if context is None:
                return _private_error(
                    PrivateErrorCode.LANE_ROUTE_CONTEXT_MISSING,
                    "Burst route entry가 없습니다",
                    local_id=burst_id_value,
                )
            reservation = self._reservations.get((self._lane_generation, burst_id_value))
            if reservation is not None:
                if reservation.state == "TERMINAL":
                    # exact replay는 cached terminal만 관측한다.
                    return Ok(reservation.plan)
                return _private_error(
                    PrivateErrorCode.LANE_ROUTE_INVALID,
                    "Burst reservation이 이미 RESERVED 상태입니다",
                    local_id=burst_id_value,
                )
            resolved, error = resolve_lane_plan_route(
                endpoint_id,
                context,
                channel_name,
                pairwise_edge=pairwise_edge,
                lane_map_profile=self._lane_map_profile,
            )
            if error is not None:
                return error
            children, skipped, fanout_scope = resolved
            plan = LaneExecutionPlan(
                burst_id_value=burst_id_value,
                lane_generation=self._lane_generation,
                channel_name=channel_name,
                children=children,
                skipped=skipped,
                route=context,
                fanout_scope=fanout_scope,
            )
            self._reservations[(self._lane_generation, burst_id_value)] = _BurstReservation(plan)
            rf_fields = {}
            if self._lane_map_profile == OTA_PROFILE.lane_map_profile:
                # §4.2: OTA 기록에만 RF 의미 필드를 더한다. 동축 행은 기존 키 그대로다.
                rf_fields = _ota_rf_fields(_destination_endpoint_of(context), children)
            self._record(
                "burst_reserved",
                reserved_burst=burst_id_value,
                children=children,
                skipped=skipped,
                fanout_scope=fanout_scope,
                **rf_fields,
            )
            return Ok(plan)

    def terminal_burst(self, burst_id_value: str, outcome: str) -> None:
        with self._lock:
            reservation = self._reservations.get((self._lane_generation, burst_id_value))
            if reservation is not None and reservation.state != "TERMINAL":
                reservation.state = "TERMINAL"
                reservation.terminal = outcome
                self._record(
                    "burst_terminal", terminal_burst=burst_id_value, outcome=outcome
                )

    # --- 종료·재시작 (§15.1.3 순서) -------------------------------------------

    def restart(self, new_lane_generation: int) -> None:
        with self._lock:
            if new_lane_generation <= self._lane_generation:
                raise ValueError("lane_generation은 단조 증가해야 합니다")
            for _key, entry in tuple(self._pending.items()):
                self._record(
                    "route_call_finalized_on_restart",
                    ordinal=entry.ordinal,
                    request_digest=entry.request_digest,
                )
            self._pending.clear()
            for (_generation, packet_id), _context in tuple(self._packets.items()):
                self._record("packet_finalized_on_restart", released_id=packet_id)
            self._packets.clear()
            for (_generation, burst_id), reservation in tuple(self._reservations.items()):
                if reservation.state != "TERMINAL":
                    self._record("burst_cancelled_on_restart", cancelled_burst=burst_id)
            self._reservations.clear()
            self._bursts.clear()
            self._lane_generation = new_lane_generation
            self._next_ordinal = 0


class RouteAwareLinkPort:
    """frozen `LinkPort` 아홉 method wrapper (§15)."""

    __slots__ = ("_delegate", "_sidecar", "_roc_station_id", "delegate_calls")

    def __init__(self, delegate, sidecar: RouteSidecar, *, roc_station_id: int) -> None:
        self._delegate = delegate
        self._sidecar = sidecar
        self._roc_station_id = roc_station_id
        #: 시험 spy: method 이름 → delegate 호출 횟수.
        self.delegate_calls = {}

    @property
    def sidecar(self) -> RouteSidecar:
        return self._sidecar

    @property
    def delegate(self):
        return self._delegate

    def _count(self, name: str) -> None:
        self.delegate_calls[name] = self.delegate_calls.get(name, 0) + 1

    # --- 여섯 pass-through ---------------------------------------------------

    def analyze_transfer(self, request: LinkAnalyzeRequest):
        self._count("analyze_transfer")
        return self._delegate.analyze_transfer(request)

    def decode_packet(self, request: LinkDecodeRequest):
        self._count("decode_packet")
        return self._delegate.decode_packet(request)

    def process_fragment(self, request: LinkFragmentProcessRequest):
        self._count("process_fragment")
        return self._delegate.process_fragment(request)

    def control_reassembly(self, request: LinkReassemblyControlRequest):
        self._count("control_reassembly")
        return self._delegate.control_reassembly(request)

    def control_transfer(self, request: LinkTransferControlRequest):
        self._count("control_transfer")
        return self._delegate.control_transfer(request)

    def control_tbb_assembly(self, request: TbbAssemblyControlRequest):
        self._count("control_tbb_assembly")
        return self._delegate.control_tbb_assembly(request)

    # --- route-aware 세 method -----------------------------------------------

    def _route_call(self, method_kind: str, request, route, delegate_method, packet_ids_of):
        digest = canonical_request_digest(request)
        if digest is None:
            return _private_error(
                PrivateErrorCode.LANE_ROUTE_INVALID,
                "reference serialization이 실패해 delegate를 호출하지 않습니다",
                method_kind=method_kind,
            )
        pending = self._sidecar.begin_pending(method_kind, digest, route)
        if pending.is_err:
            return pending
        entry = pending.value
        result = delegate_method(request)
        self._count(method_kind)
        if result.is_err:
            self._sidecar.abort_pending(entry, "delegate_error")
            return result
        promoted = self._sidecar.promote_packets(
            entry, packet_ids_of(result.value), link_id=self._link_id_of(result.value)
        )
        if promoted.is_err:
            # delegate success를 public 성공으로 노출하기 전의 sidecar 불변식
            # 실패만 Stage 7 pre-RF 오류로 닫는다.
            return promoted
        return result

    @staticmethod
    def _link_id_of(value) -> int:
        link_id = getattr(value, "link_id", None)
        if link_id is not None:
            return link_id.value
        packets = getattr(value, "packets", ())
        if packets:
            return packets[0].link_id.value
        return -1

    def build_packet(self, request: LinkBuildRequest):
        if not isinstance(request, LinkBuildRequest):
            self._count("build_packet")
            return self._delegate.build_packet(request)
        route, error = extract_build_route(request)
        if error is not None:
            return error
        return self._route_call(
            "build_packet",
            request,
            route,
            self._delegate.build_packet,
            lambda value: (value.packet_id,),
        )

    def encode_packet(self, request: LinkPacketEncodeRequest):
        if not isinstance(request, LinkPacketEncodeRequest):
            self._count("encode_packet")
            return self._delegate.encode_packet(request)
        route, error = extract_general_encode_route(
            request, roc_station_id=self._roc_station_id
        )
        if error is not None:
            return error
        if route is None:
            # wrong build path 입력: frozen Link의 build-path 오류를 그대로 반환한다.
            self._count("encode_packet")
            return self._delegate.encode_packet(request)
        return self._route_call(
            "encode_packet",
            request,
            route,
            self._delegate.encode_packet,
            lambda value: (value.packet_id,),
        )

    def encode_tbb(self, request: TbbEncodeRequest):
        if not isinstance(request, TbbEncodeRequest):
            self._count("encode_tbb")
            return self._delegate.encode_tbb(request)
        if request.source_id.value != self._roc_station_id:
            return _private_error(
                PrivateErrorCode.LANE_ROUTE_INVALID,
                "TBB encode는 ROC source만 허용합니다",
                source_station_id=request.source_id.value,
            )
        route = {
            "source": request.source_id.value,
            "destination": ("BROADCAST", None),
            "original_source": None,
            "original_destination": None,
        }
        return self._route_call(
            "encode_tbb",
            request,
            route,
            self._delegate.encode_tbb,
            lambda value: tuple(packet.packet_id for packet in value.packets),
        )

    # --- Type 0 인증 (가산) -----------------------------------------------------

    def encode_type0_auth(self, request: Type0AuthEncodeRequest):
        """Link-owned 인증 builder의 두 Packet ID를 ROC→broadcast route에 결속한다.

        일반 `encode_packet` 표면이나 route evidence를 우회하지 않는다. ROC source가 아닌
        Type 0은 delegate를 호출하기 전에 거부한다.
        """

        if not isinstance(request, Type0AuthEncodeRequest):
            self._count("encode_type0_auth")
            return self._delegate.encode_type0_auth(request)
        if request.type0.source_id.value != self._roc_station_id:
            return _private_error(
                PrivateErrorCode.LANE_ROUTE_INVALID,
                "Type 0 인증 encode는 ROC source만 허용합니다",
                source_station_id=request.type0.source_id.value,
            )
        route = {
            "source": request.type0.source_id.value,
            "destination": ("BROADCAST", None),
            "original_source": None,
            "original_destination": None,
        }
        return self._route_call(
            "encode_type0_auth",
            request,
            route,
            self._delegate.encode_type0_auth,
            lambda value: tuple(packet.packet_id for packet in value.packets),
        )

    def control_type0_auth_candidate(self, request: Type0AuthCandidateControlRequest):
        self._count("control_type0_auth_candidate")
        return self._delegate.control_type0_auth_candidate(request)

    def configure_type0_auth_receiver(self, capability) -> None:
        self._delegate.configure_type0_auth_receiver(capability)

    @property
    def type0_auth_assembler(self):
        return self._delegate.type0_auth_assembler


# --- Scenario TBB replay route seeder (§5.7) --------------------------


#: scenario 전용 route 허용 표 (§5.7 "Pre-encoded corpus route binding").
#:
#: 허용 실행은 **정확히 세 개**다. 그 밖의 (endpoint, phase) 조합은 fail-closed로
#: 거부된다. `BASELINE_A`는 표에 없다 — 자동 bring-up A가 정상 A baseline이므로
#: scenario seeding 대상이 아니다 (v1.1.2에서 제거됨).
#:
#: MASS-B `REPLAY_A`에서 **physical source와 wire source는 의도적으로 다르다**. 물리
#: 송신자는 MASS-B이고 wire 위의 source station은 frozen corpus에 서명된 ROC 그대로다.
#: MASS-B는 wire source를 자기 station ID로 다시 쓰지 않으며 corpus를 재인코딩·재서명
#: 하지도 않는다.
#:
#: `expected_child_paths`는 이 실행에서 허용되는 물리 child를 **명시 고정**한다.
#: `CANONICAL_ROUTE_TABLE`을 읽어 쓰기만 하면 그 표가 바뀔 때 조용히 따라가므로,
#: 여기 값과 exact-equal인지 seeder가 다시 확인한다.
SCENARIO_TBB_ROUTES = {
    ("ROC", "BASELINE_B"): {
        "physical_source_endpoint": "ROC",
        "physical_destination_endpoint": "BROADCAST",
        "channel_name": UPPER_CHANNEL_NAME,
        "wire_source_station_id": 222_222_222,
        "corpus_id": "B",
        "expected_child_paths": ((0, "C1"), (1, "C3")),
    },
    ("ROC", "RECOVERY_B"): {
        "physical_source_endpoint": "ROC",
        "physical_destination_endpoint": "BROADCAST",
        "channel_name": UPPER_CHANNEL_NAME,
        "wire_source_station_id": 222_222_222,
        "corpus_id": "B",
        "expected_child_paths": ((0, "C1"), (1, "C3")),
    },
    ("MASS-B", "REPLAY_A"): {
        "physical_source_endpoint": "MASS-B",
        "physical_destination_endpoint": "MASS-A",
        "channel_name": UPPER_CHANNEL_NAME,
        # immutable wire source — 물리 송신자(MASS-B 333333333)와 다르다.
        "wire_source_station_id": 222_222_222,
        "corpus_id": "A",
        "expected_child_paths": ((1, "C6"),),
    },
}

#: 무선(OTA) profile에서 허용되는 물리 child (무선 운용 명세 §4.3). 위 `expected_child_paths`
#: (동축)와 같은 역할의 **명시 고정값**이며 `OTA_ROUTE_TABLE`에서 읽지 않는다 — seeder가
#: 실행 표와 exact-equal인지 다시 확인한다.
SCENARIO_TBB_OTA_EXPECTED_CHILD_PATHS = {
    ("ROC", "BASELINE_B"): ((0, "OTA_ROC_BROADCAST"),),
    ("ROC", "RECOVERY_B"): ((0, "OTA_ROC_BROADCAST"),),
    ("MASS-B", "REPLAY_A"): ((0, "C6"),),
}

#: scenario corpus fragment의 기대 Link ID와 packet 길이 (§6.6).
SCENARIO_TBB_LINK_ID = 11
SCENARIO_TBB_PACKET_BYTES = 54
SCENARIO_TBB_SEED_TYPE = "VDETER_SCENARIO_TBB_ROUTE_V1"


def scenario_tbb_fragment_index(message) -> str | None:
    """decode된 message에서 corpus fragment index를 읽는다.

    Type 20은 `"20"`, Type 21은 `fragment_number`에 따라 `"21-1"`/`"21-2"`, Type 22는
    `"22"`다. 다른 type은 `None`이며 호출자가 거부한다.
    """

    if message.message_type == 20:
        return "20"
    if message.message_type == 21:
        number = getattr(message.body, "fragment_number", None)
        return None if number is None else "21-%d" % number
    if message.message_type == 22:
        return "22"
    return None


class ScenarioTbbRouteSeeder:
    """TBB replay scenario 전용 packet route seeder (§5.7).

    production PHY facade는 encode 전에 `packet_id`에 결속된 route entry를 요구하고,
    route source station이 local endpoint와 다르면 거부한다. pre-encoded corpus는 정상
    `encode_tbb`를 거치지 않으므로 이 seeder가 **검증된 packet context를 PHY encode 전에**
    공급한다. 그 뒤로는 기존 packet→burst bind, `reserve_burst`, `schedule_tx`,
    hardware terminal 경로를 그대로 쓴다.

    완화하지 않는 것: 일반 `CANONICAL_ROUTE_TABLE`, 정상 route source 검사, `is_control`,
    TBB broadcaster·signer 권한. 호출하지 않는 것: `QualificationRouteSeeder`.
    """

    __slots__ = (
        "_sidecar",
        "_endpoint_id",
        "_message_registry",
        "_link_profile_registry",
        "_id_source",
        "seed_count",
    )

    def __init__(self, sidecar: RouteSidecar, *, endpoint_id: str,
                 message_registry, link_profile_registry, id_source) -> None:
        self._sidecar = sidecar
        self._endpoint_id = endpoint_id
        self._message_registry = message_registry
        self._link_profile_registry = link_profile_registry
        self._id_source = id_source
        self.seed_count = 0

    def _reject(self, message: str, **details):
        return _private_error(PrivateErrorCode.LANE_ROUTE_INVALID, message,
                              **details)

    def _verify_fragment(self, row: dict, fragment: dict):
        """raw packet을 **production parser**로 읽어 계약을 확인한다.

        assembly 상태를 건드리지 않는 순수 parse다 — `decode_packet`처럼 TBB assembler에
        먹이지 않는다. 그래야 MASS-B가 replay A를 실어도 자기 active TBB가 바뀌지 않는다
        (Slice E 전제이며 ROC에서도 같은 규율을 지킨다).
        """

        if fragment["link_id"] != SCENARIO_TBB_LINK_ID:
            return self._reject("scenario fragment의 Link ID가 11이 아닙니다",
                                link_id=fragment["link_id"])
        if len(fragment["packet"]) != SCENARIO_TBB_PACKET_BYTES:
            return self._reject("scenario fragment packet 길이가 54 bytes가 아닙니다",
                                length=len(fragment["packet"]))
        observed = sha256_hex(fragment["packet"])
        if observed != fragment["packet_sha256"]:
            return self._reject("scenario fragment bytes가 manifest digest와 다릅니다",
                                expected=fragment["packet_sha256"],
                                observed=observed)
        # production parser를 **함수 안에서** 불러온다 — `b210_system`이 `link` 구현에
        # module 수준 의존을 새로 만들지 않게 한다.
        from ..link.packet.parser import parse_packet

        parsed = parse_packet(LinkId(SCENARIO_TBB_LINK_ID), fragment["packet"],
                              self._message_registry, self._link_profile_registry)
        if parsed.is_err:
            return self._reject("scenario fragment를 production parser로 읽을 수 "
                                "없습니다")
        messages = parsed.value.messages
        if len(messages) != 1:
            return self._reject("scenario fragment에 message가 하나가 아닙니다",
                                count=len(messages))
        message = messages[0]
        if message.message_type != fragment["message_type"]:
            return self._reject("scenario fragment message type이 manifest와 다릅니다",
                                expected=fragment["message_type"],
                                observed=message.message_type)
        index = scenario_tbb_fragment_index(message)
        if index != fragment["fragment_index"]:
            return self._reject("scenario fragment index가 manifest와 다릅니다",
                                expected=fragment["fragment_index"],
                                observed=index)
        wire_source = getattr(message.body, "source_id", None)
        wire_value = getattr(wire_source, "value", None)
        if wire_value != row["wire_source_station_id"]:
            # immutable wire source다 — 물리 송신자가 누구든 wire source는 바뀌지 않는다.
            return self._reject("scenario fragment의 wire source station이 다릅니다",
                                expected=row["wire_source_station_id"],
                                observed=wire_value)
        return Ok(index)

    def seed(self, *, phase: str, corpus_id: str, fragments):
        """한 sequence의 네 fragment route를 **한 transaction에서** 결속한다.

        성공하면 `Ok((entry, ...))`이고 각 entry는 route evidence를 담는다. 하나라도
        검증에 실패하면 pending route-call을 버리고 **아무 packet도 결속하지 않는다**.
        """

        row = SCENARIO_TBB_ROUTES.get((self._endpoint_id, phase))
        if row is None:
            return self._reject(
                "scenario route가 허용되지 않은 (endpoint, phase)입니다",
                endpoint=self._endpoint_id, phase=phase)
        if row["corpus_id"] != corpus_id:
            return self._reject("이 phase에 허용되지 않은 corpus입니다",
                                phase=phase, expected=row["corpus_id"],
                                corpus_id=corpus_id)
        if row["physical_source_endpoint"] != self._endpoint_id:
            return self._reject("physical source endpoint가 local endpoint와 다릅니다",
                                expected=row["physical_source_endpoint"],
                                endpoint=self._endpoint_id)
        if len(fragments) != 4:
            return self._reject("scenario sequence fragment 수가 4가 아닙니다",
                                count=len(fragments))
        # sidecar의 RF profile로 실행 route 표를 고르고, 허용 child는 profile별
        # 독립 고정값과 비교한다 (무선 운용 명세 §4.3).
        table = _route_table_for(self._sidecar.lane_map_profile)
        if table is None:
            return self._reject("알 수 없는 RF lane-map profile입니다")
        ota = table is OTA_ROUTE_TABLE
        expected_child_paths = (
            SCENARIO_TBB_OTA_EXPECTED_CHILD_PATHS.get((self._endpoint_id, phase))
            if ota else row["expected_child_paths"])
        children = table.get(
            (row["physical_source_endpoint"],
             row["physical_destination_endpoint"]))
        if children is None:
            return self._reject("canonical route table에 없는 물리 경로입니다")
        channel_name, child_paths = children
        if channel_name != row["channel_name"]:
            return self._reject("canonical route table의 channel이 다릅니다",
                                expected=row["channel_name"],
                                observed=channel_name)
        if tuple(child_paths) != expected_child_paths:
            # 허용 child를 표에서 읽어 쓰기만 하면 실행 route 표 변경을
            # 조용히 따라간다. 고정값과 exact-equal이어야 한다 (§5.7).
            return self._reject("허용된 물리 child 집합이 아닙니다",
                                expected=_child_labels(expected_child_paths or ()),
                                observed=_child_labels(child_paths))
        rf_fields = (
            _ota_rf_fields(row["physical_destination_endpoint"], child_paths)
            if ota else {})

        verified = []
        for fragment in fragments:
            checked = self._verify_fragment(row, fragment)
            if checked.is_err:
                return checked
            verified.append(fragment)

        destination_station = None
        destination_kind = "BROADCAST"
        if row["physical_destination_endpoint"] != "BROADCAST":
            destination_kind = "ADDRESSED"
            destination_station = ENDPOINT_TO_STATION[
                row["physical_destination_endpoint"]]
        route = {
            "source": ENDPOINT_TO_STATION[row["physical_source_endpoint"]],
            "destination": (destination_kind, destination_station),
            "original_source": None,
            "original_destination": None,
        }
        digest = sha256_hex(encode_canonical_json({
            "seed_type": SCENARIO_TBB_SEED_TYPE,
            "phase": phase,
            "corpus_id": corpus_id,
            "fragment_sha256": [item["packet_sha256"] for item in verified],
            "wire_source_station_id": row["wire_source_station_id"],
        }))
        pending = self._sidecar.begin_pending(
            "scenario_tbb_seed", digest, route)
        if pending.is_err:
            return pending
        packet_ids = tuple(self._id_source.new_packet_id()
                           for _ in verified)
        promoted = self._sidecar.promote_packets(
            pending.value, packet_ids, link_id=SCENARIO_TBB_LINK_ID)
        if promoted.is_err:
            return promoted
        self.seed_count += 1
        entries = []
        for packet_id, fragment in zip(packet_ids, verified):
            entries.append({
                "packet_id": packet_id,
                "packet_sha256": fragment["packet_sha256"],
                "fragment_index": fragment["fragment_index"],
                "message_type": fragment["message_type"],
                "packet": fragment["packet"],
                "physical_source_endpoint": row["physical_source_endpoint"],
                "physical_destination_endpoint":
                    row["physical_destination_endpoint"],
                "wire_source_station_id": row["wire_source_station_id"],
                "channel": row["channel_name"],
                "route_generation": self._sidecar.lane_generation,
                "child_paths": tuple(child_paths),
                # OTA 결과에만 §4.2 RF 의미 필드가 붙는다.
                **rf_fields,
            })
        return Ok(tuple(entries))


#: `SC-VDE-006-TYPE0-MAC` 공격 route (Type 0 명세 v1.7 §7.2). 단 하나뿐이며
#: profile·run/session·variant에만 결속된 시험 전용 capability다. 정상 scenario나
#: 다른 profile에서는 존재하지 않는다.
#:
#: `CANONICAL_ROUTE_TABLE`을 읽어 쓰기만 하면 그 표가 바뀔 때 조용히 따라가므로,
#: 여기 고정값과 exact-equal인지 encoder가 다시 확인한다.
SCENARIO_TYPE0_ROUTE = {
    "physical_source_endpoint": "MASS-B",
    "physical_destination_endpoint": "MASS-A",
    "channel_name": UPPER_CHANNEL_NAME,
    # immutable wire source — 물리 송신자(MASS-B 333333333)와 다르다. runtime에서
    # MASS-B station ID로 다시 쓰지 않는다 (§6.3).
    "wire_source_station_id": 222_222_222,
    "expected_child_paths": ((1, "C6"),),
}

#: 무선(OTA) profile에서 허용되는 물리 child (무선 운용 명세 §4.3). 동축
#: `expected_child_paths`와 같은 역할의 명시 고정값이며 `OTA_ROUTE_TABLE`에서 읽지 않는다.
SCENARIO_TYPE0_OTA_EXPECTED_CHILD_PATHS = ((0, "C6"),)

#: Type 0 공격 packet의 기대 Link ID와 길이 (§7.2).
SCENARIO_TYPE0_LINK_ID = 11
SCENARIO_TYPE0_PACKET_BYTES = 54
SCENARIO_TYPE0_SEED_TYPE = "VDETER_SCENARIO_TYPE0_ROUTE_V1"
#: Type 0 wire body에는 destination field가 없다. `target_endpoint`는 scenario
#: 권한·evidence 결속 값이지 wire destination이 아니다 (§7.2).
SCENARIO_TYPE0_WIRE_DESTINATION = None


class ScenarioType0RouteEncoder:
    """`SC-VDE-006-TYPE0-MAC` 전용 Type 0 packet encoder 겸 route seeder (§7.2).

    일반 `RouteAwareLinkPort.encode_packet()`은 Type 0 wire source ROC를 route
    source로 해석하므로, MASS-B에서 그대로 부르면 `resolve_lane_plan_route()`의
    local-source 검사에 걸려 거부된다. 이 encoder는 그 검사를 **완화하지 않고**,
    검증된 packet에 대해서만 물리 route(MASS-B → MASS-A, UPPER, 동축 child `((1,"C6"),)`,
    무선 child `((0,"C6"),)`)
    를 PHY encode 전에 원자적으로 공급한다. 그 뒤로는 기존 packet→burst bind,
    `reserve_burst`, `schedule_tx`, hardware terminal 경로를 그대로 쓴다.

    수행 순서 (§7.2):

    1. profile의 허용 variant로 `MediaAccessControlBody`를 endpoint 안에서 생성
    2. 기존 production Link encoder delegate로 packet 생성 — 요청에서 raw bytes를
       받지 않는다
    3. Link ID 11, 길이 54, parser round-trip field와 SHA-256 검증
    4. `RouteSidecar`에 physical source/destination과 UPPER/C6을 atomic seed

    슬롯 고정과 PHY 제출은 MAC이 소유한다 — 이 class는 schedule하지 않는다.

    완화하지 않는 것: 일반 `CANONICAL_ROUTE_TABLE`, `extract_general_encode_route()`,
    `resolve_lane_plan_route()`의 local-source 검사, `RouteAwareLinkPort`,
    `is_control` gate, 정상 ROC `type0_override`.
    호출하지 않는 것: `ScenarioTbbRouteSeeder`, `QualificationRouteSeeder`.
    """

    __slots__ = (
        "_sidecar",
        "_endpoint_id",
        "_message_registry",
        "_link_profile_registry",
        "_id_source",
        "seed_count",
    )

    def __init__(self, sidecar: RouteSidecar, *, endpoint_id: str,
                 message_registry, link_profile_registry, id_source) -> None:
        self._sidecar = sidecar
        self._endpoint_id = endpoint_id
        self._message_registry = message_registry
        self._link_profile_registry = link_profile_registry
        self._id_source = id_source
        self.seed_count = 0

    def _reject(self, message: str, **details):
        return _private_error(PrivateErrorCode.LANE_ROUTE_INVALID, message,
                              **details)

    def _check_route(self):
        """허용 endpoint와 canonical 물리 경로를 확인한다. fail-closed다."""

        row = SCENARIO_TYPE0_ROUTE
        if row["physical_source_endpoint"] != self._endpoint_id:
            return self._reject(
                "Type 0 공격 route는 MASS-B에서만 허용됩니다",
                expected=row["physical_source_endpoint"],
                endpoint=self._endpoint_id)
        # sidecar의 RF profile로 실행 route 표를 고르고, 허용 child는 profile별
        # 독립 고정값과 비교한다 (무선 운용 명세 §4.3).
        table = _route_table_for(self._sidecar.lane_map_profile)
        if table is None:
            return self._reject("알 수 없는 RF lane-map profile입니다")
        expected_child_paths = (
            SCENARIO_TYPE0_OTA_EXPECTED_CHILD_PATHS
            if table is OTA_ROUTE_TABLE else row["expected_child_paths"])
        entry = table.get(
            (row["physical_source_endpoint"],
             row["physical_destination_endpoint"]))
        if entry is None:
            return self._reject("canonical route table에 없는 물리 경로입니다")
        channel_name, child_paths = entry
        if channel_name != row["channel_name"]:
            return self._reject("canonical route table의 channel이 다릅니다",
                                expected=row["channel_name"],
                                observed=channel_name)
        if tuple(child_paths) != expected_child_paths:
            # 허용 child를 표에서 읽어 쓰기만 하면 실행 route 표 변경을
            # 조용히 따라간다. 고정값과 exact-equal이어야 한다 (§7.2).
            return self._reject("허용된 물리 child 집합이 아닙니다",
                                expected=_child_labels(expected_child_paths),
                                observed=_child_labels(child_paths))
        return Ok(tuple(child_paths))

    def _build_and_verify(self, variant_id: str, expected_packet_sha256: str):
        """production Link encoder로 packet을 만들고 계약을 재검산한다."""

        # production Link/profile 구현을 **함수 안에서** 불러온다 —
        # `b210_system`이 `link`/`scenarios`에 module 수준 의존을 새로 만들지
        # 않게 한다 (`ScenarioTbbRouteSeeder`와 같은 규율).
        from .scenarios import type0_mac_profile as profile

        try:
            built = profile.generate_attack_packet(
                variant_id,
                message_registry=self._message_registry,
                link_profile_registry=self._link_profile_registry,
            )
        except profile.ScenarioProfileError as error:
            return self._reject("Type 0 packet을 생성·검증할 수 없습니다",
                                variant_id=str(variant_id),
                                detail=str(error))
        if built["link_id"] != SCENARIO_TYPE0_LINK_ID:
            return self._reject("Type 0 packet의 Link ID가 11이 아닙니다",
                                link_id=built["link_id"])
        if built["length"] != SCENARIO_TYPE0_PACKET_BYTES:
            return self._reject("Type 0 packet 길이가 54 bytes가 아닙니다",
                                length=built["length"])
        observed = sha256_hex(built["packet"])
        if observed != built["packet_sha256"]:
            return self._reject("Type 0 packet digest 재계산이 어긋납니다",
                                expected=built["packet_sha256"],
                                observed=observed)
        # trusted expected digest는 **config 준비값**이며 요청/응답에서 유도하지
        # 않는다 (§7.3). 여기서 exact 비교해 어긋나면 route를 결속하지 않는다.
        if expected_packet_sha256 != observed:
            return self._reject(
                "생성한 Type 0 packet이 trusted expected digest와 다릅니다",
                variant_id=str(variant_id),
                expected=str(expected_packet_sha256),
                observed=observed)
        return Ok(built)

    def encode_and_seed(self, *, variant_id: str, profile_id: str,
                        scenario_id: str, run_id: str, session_generation,
                        expected_packet_sha256: str):
        """packet 한 건을 만들고 그 route를 **한 transaction에서** 결속한다.

        성공하면 `Ok(entry)`이고 entry가 route evidence와 packet bytes를 담는다.
        어느 검증이라도 실패하면 pending route-call을 버리고 **아무 packet도
        결속하지 않는다** — PHY 예약은 0건이다.
        """

        from .scenarios import type0_mac_profile as profile

        # v1.12 — 공개 scenario ID는 다섯이고 profile은 하나다. 공개 ID를
        # family 상수와 직접 비교하지 않고 허용 mapping 안에 있는지 본다.
        if (profile_id != profile.PROFILE_ID
                or scenario_id not in profile.ENDPOINT_PUBLIC_SCENARIO_IDS):
            return self._reject("Type 0 route는 type0-mac profile 전용입니다",
                                profile_id=str(profile_id),
                                scenario_id=str(scenario_id))
        try:
            profile.assert_tx_allowed(self._endpoint_id, variant_id)
        except profile.ScenarioProfileError as error:
            return self._reject("Type 0 TX 권한이 없습니다",
                                endpoint=self._endpoint_id,
                                variant_id=str(variant_id),
                                detail=str(error))
        checked = self._check_route()
        if checked.is_err:
            return checked
        child_paths = checked.value

        built = self._build_and_verify(variant_id, expected_packet_sha256)
        if built.is_err:
            return built
        packet = built.value

        row = SCENARIO_TYPE0_ROUTE
        route = {
            "source": ENDPOINT_TO_STATION[row["physical_source_endpoint"]],
            # 물리 addressed route다. Type 0 wire body의 destination이 아니다.
            "destination": ("ADDRESSED",
                            ENDPOINT_TO_STATION[
                                row["physical_destination_endpoint"]]),
            "original_source": None,
            "original_destination": None,
        }
        digest = sha256_hex(encode_canonical_json({
            "seed_type": SCENARIO_TYPE0_SEED_TYPE,
            "profile_id": profile_id,
            "scenario_id": scenario_id,
            "run_id": str(run_id),
            "session_generation": (None if session_generation is None
                                   else int(session_generation)),
            "variant_id": variant_id,
            "packet_sha256": packet["packet_sha256"],
            "wire_source_station_id": row["wire_source_station_id"],
        }))
        pending = self._sidecar.begin_pending(
            "scenario_type0_seed", digest, route)
        if pending.is_err:
            return pending
        packet_id = self._id_source.new_packet_id()
        promoted = self._sidecar.promote_packets(
            pending.value, (packet_id,), link_id=SCENARIO_TYPE0_LINK_ID)
        if promoted.is_err:
            return promoted
        self.seed_count += 1
        return Ok({
            "packet_id": packet_id,
            "packet": packet["packet"],
            "packet_sha256": packet["packet_sha256"],
            "link_id": SCENARIO_TYPE0_LINK_ID,
            "length": packet["length"],
            "variant_id": variant_id,
            "physical_source_endpoint": row["physical_source_endpoint"],
            "physical_destination_endpoint":
                row["physical_destination_endpoint"],
            "wire_source_station_id": row["wire_source_station_id"],
            "wire_destination": SCENARIO_TYPE0_WIRE_DESTINATION,
            "channel": row["channel_name"],
            "route_generation": self._sidecar.lane_generation,
            "child_paths": tuple(child_paths),
            "route_seed_digest": digest,
            # OTA 결과에만 §4.2 RF 의미 필드가 붙는다.
            **(_ota_rf_fields(row["physical_destination_endpoint"], child_paths)
               if self._sidecar.lane_map_profile == OTA_PROFILE.lane_map_profile
               else {}),
        })


# --- TEST-only raw-PHY qualification route seeder (§15) -----------------------


@dataclass(frozen=True, slots=True)
class QualificationPhyRequest:
    """signed qualification step에 결속된 private immutable raw-PHY 요청."""

    step_id: str
    source_endpoint_id: str
    destination_endpoint_id: str
    path_id: str
    link_id: int
    channel_name: str
    transmit_at: TimePoint
    packet: bytes


@dataclass(frozen=True, slots=True)
class SignedQualificationStep:
    """signed immutable qualification plan의 한 step (plan hash에 결속)."""

    step_id: str
    plan_sha256: str
    source_endpoint_id: str
    destination_endpoint_id: str
    path_id: str
    link_id: int
    channel_name: str
    packet_sha256: str
    run_mode: str  # GAIN_CALIBRATION | OPERATIONAL


class QualificationRouteSeeder:
    """TEST-only capability: Link call 없는 raw PHY/CFO/gain 자격 route를
    같은 sidecar ledger에 결속한다. production Service/MAC, P2/P3 normal data
    composition과 application에는 조립하지 않는다."""

    __slots__ = (
        "_sidecar",
        "_steps",
        "_id_source",
        "_endpoint_id",
        "_run_mode",
        "_expected_clock_id",
        "call_count",
    )

    def __init__(
        self,
        sidecar: RouteSidecar,
        signed_steps,
        *,
        endpoint_id: str,
        run_mode: str,
        deterministic_seed: int,
        expected_clock_id: str,
    ) -> None:
        if run_mode not in ("GAIN_CALIBRATION", "OPERATIONAL"):
            raise ValueError("seeder는 GAIN_CALIBRATION|OPERATIONAL에서만 조립할 수 있습니다")
        self._sidecar = sidecar
        self._steps = {step.step_id: step for step in signed_steps}
        self._id_source = DeterministicIdSource(deterministic_seed)
        self._endpoint_id = endpoint_id
        self._run_mode = run_mode
        self._expected_clock_id = expected_clock_id
        self.call_count = 0

    def seed(self, request: QualificationPhyRequest, phy_facade):
        step = self._steps.get(request.step_id)
        if step is None:
            return _private_error(
                PrivateErrorCode.LANE_ROUTE_INVALID,
                "signed qualification step이 아닙니다",
                step_id=request.step_id,
            )
        if (
            step.source_endpoint_id != request.source_endpoint_id
            or step.destination_endpoint_id != request.destination_endpoint_id
            or step.path_id != request.path_id
            or step.link_id != request.link_id
            or step.channel_name != request.channel_name
            or step.run_mode != self._run_mode
            or step.source_endpoint_id != self._endpoint_id
        ):
            return _private_error(
                PrivateErrorCode.LANE_ROUTE_INVALID,
                "qualification step field가 signed plan과 exact-equal이 아닙니다",
                step_id=request.step_id,
            )
        if sha256_hex(request.packet) != step.packet_sha256:
            return _private_error(
                PrivateErrorCode.LANE_ROUTE_INVALID,
                "Packet bytes가 signed fixture digest와 다릅니다",
                step_id=request.step_id,
            )
        if (
            request.transmit_at.clock_domain is not ClockDomain.UTC
            or request.transmit_at.clock_id != self._expected_clock_id
        ):
            return _private_error(
                PrivateErrorCode.LANE_ROUTE_INVALID,
                "transmit_at이 현재 qualification active clock이 아닙니다",
                step_id=request.step_id,
            )
        destination_station = ENDPOINT_TO_STATION[step.destination_endpoint_id]
        route = {
            "source": ENDPOINT_TO_STATION[step.source_endpoint_id],
            "destination": ("ADDRESSED", destination_station),
            "original_source": None,
            "original_destination": None,
        }
        digest = sha256_hex(
            encode_canonical_json(
                {
                    "seed_type": "STAGE7_QUALIFICATION_ROUTE_V1",
                    "step_id": step.step_id,
                    "plan_sha256": step.plan_sha256,
                    "fixture_sha256": step.packet_sha256,
                }
            )
        )
        pending = self._sidecar.begin_pending("qualification_seed", digest, route)
        if pending.is_err:
            return pending
        packet_id = self._id_source.new_packet_id()
        promoted = self._sidecar.promote_packets(
            pending.value, (packet_id,), link_id=request.link_id
        )
        if promoted.is_err:
            return promoted
        phy_request = PhyEncodeRequest(
            packet_id=packet_id,
            link_id=LinkId(request.link_id),
            channel=PhysicalChannel(request.channel_name),
            transmit_at=request.transmit_at,
            packet=request.packet,
        )
        self.call_count += 1
        return phy_facade.encode_packet(phy_request)


__all__ = (
    "CANONICAL_ROUTE_TABLE",
    "OTA_BROADCAST_INTENDED_RECEIVERS",
    "OTA_BROADCAST_LOGICAL_PATH_IDS",
    "OTA_ROC_BROADCAST_PATH_ID",
    "OTA_ROUTE_TABLE",
    "SCENARIO_TBB_OTA_EXPECTED_CHILD_PATHS",
    "SCENARIO_TYPE0_OTA_EXPECTED_CHILD_PATHS",
    "SCENARIO_TBB_LINK_ID",
    "SCENARIO_TBB_PACKET_BYTES",
    "SCENARIO_TBB_ROUTES",
    "SCENARIO_TBB_SEED_TYPE",
    "SCENARIO_TYPE0_LINK_ID",
    "SCENARIO_TYPE0_PACKET_BYTES",
    "SCENARIO_TYPE0_ROUTE",
    "SCENARIO_TYPE0_SEED_TYPE",
    "SCENARIO_TYPE0_WIRE_DESTINATION",
    "ScenarioTbbRouteSeeder",
    "ScenarioType0RouteEncoder",
    "scenario_tbb_fragment_index",
    "ENDPOINT_TO_STATION",
    "LaneExecutionPlan",
    "PAIRWISE_EDGE_CHILD",
    "STATION_TO_ENDPOINT",
    "QualificationPhyRequest",
    "QualificationRouteSeeder",
    "RouteAwareLinkPort",
    "RouteContext",
    "RouteSidecar",
    "SignedQualificationStep",
    "canonical_request_digest",
    "extract_build_route",
    "extract_general_encode_route",
    "resolve_lane_plan_route",
)
