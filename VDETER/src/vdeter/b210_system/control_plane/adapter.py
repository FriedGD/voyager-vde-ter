"""Stage 7 TEST-only Service API adapter (`stage7` §4.3, §16.2).

`ServiceApiTestAdapter`는 Scenario Controller의 immutable 기능 input을
process-local public `VdeService` 호출로 바꾸고 결과를 public
`ServiceResult`/`ServiceEvent`만으로 판정한다. Presentation/Link/MAC/PHY/Radio
port, repository, queue 또는 private Runtime method를 직접 호출·변조하지 않는다.
"""

from __future__ import annotations

import hashlib

from ...common.addressing import Addressed, Broadcast
from ...common.contracts.service import (
    CancelTransferRequest,
    ServiceStartRequest,
    ServiceStopRequest,
    SubmitTransferRequest,
    TransferStatusRequest,
)
from ...common.identifiers import PayloadFormat, StationId, TransferId
from ...common.serialization import to_reference_json
from ..canonical_json import encode_canonical_json, sha256_hex
from ..ipc import TEST_PROTOCOL, body_sha256_of

_SERVICE_OPERATIONS = ("START", "SUBMIT", "STATUS", "CANCEL", "STOP")

#: §16.2 최소 확장 — inline command는 동적 payload가 필요한 두 연산만 연다.
#: START/STOP/CANCEL은 기존 access-controlled fixture 경로를 그대로 쓴다.
_INLINE_OPERATIONS = ("SUBMIT", "STATUS")

#: inline request의 허용 키 (fail-closed: 그 외 키는 CONTROL_MESSAGE_INVALID).
#: 임의 파일 경로·임의 객체 직렬화는 받지 않는다 — canonical 값만.
_INLINE_SUBMIT_KEYS = frozenset(
    {"destination", "payload_format", "payload_base64", "ack_required",
     "payload_sha256"}
)
_INLINE_STATUS_KEYS = frozenset({"transfer_id"})

#: TBB A→B 교체 arm op (stage-4 MAC baseline `DR-STAGE4-MAC-004` R-08).
#: arm seam이 주입되지 않은 설치에서는 REJECTED다 — 조용한 대체 경로는 없다.
_TBB_SWITCH_OPERATIONS = ("tbb_arm_switch",)

#: TBB replay scenario 전용 command (동결 명세 v1.1.2 §5.7). seam이 주입되지 않으면
#: 전부 거부한다 — arm op과 같은 fail-closed 방식이다.
_SCENARIO_TBB_COMMANDS = ("SCENARIO_TBB_BROADCAST_STOP",
                          "SCENARIO_TBB_TX_SEQUENCE",
                          "SCENARIO_TBB_ACTIVE_SNAPSHOT")

#: Type 0 MAC signalling scenario 전용 command (Type 0 명세 v1.7 §8). seam이
#: 주입되지 않으면 전부 거부한다 — TBB replay command와 같은 fail-closed 방식이며
#: 두 family는 서로 주입되지 않는다.
_SCENARIO_TYPE0_COMMANDS = ("SCENARIO_TYPE0_BRINGUP_STOP",
                            "SCENARIO_TYPE0_BRINGUP_TX_B",
                            "SCENARIO_TYPE0_BRINGUP_ACTIVE_SNAPSHOT",
                            "SCENARIO_TYPE0_TX",
                            "SCENARIO_TYPE0_SNAPSHOT",
                            # `type0-auth` profile 전용 — 같은 seam 경계·같은 fail-closed 규율.
                            "SCENARIO_TYPE0_AUTH_TX",
                            "SCENARIO_TYPE0_AUTH_CLEANUP")

#: A→B 교체 arm body의 **정확한** 허용 키(fail-closed: 그 외 키는 거부).
#: A→B 교체 arm. 활성 TBB plan에 결속된 control-plane op이며 일반 backdoor가 아니다 —
#: seam이 scenario·control station·plan·상태·시각을 모두 검증하고 거부는 fail-closed다.
_TBB_ARM_KEYS = frozenset({"scenario_id", "scenarios_begin_utc_ns"})


def _jsonable(value):
    if isinstance(value, dict):
        return {key: _jsonable(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_jsonable(item) for item in value]
    return value


def _artifact_digest(dto) -> str:
    return sha256_hex(encode_canonical_json(_jsonable(to_reference_json(dto))))


class ServiceApiTestAdapter:
    """endpoint composition root에 TEST run에서만 주입되는 adapter."""

    __slots__ = (
        "endpoint_id",
        "_service",
        "_resolved_test_plan_sha256",
        "_authorized_controller",
        "_fixtures",
        "_fault_hooks",
        "_tbb_switch",
        "_scenario_tbb",
        "_scenario_type0",
        "_replay",
        "call_log",
        "artifacts",
    )

    def __init__(
        self,
        *,
        endpoint_id: str,
        service,
        resolved_test_plan_sha256: str,
        authorized_controller: tuple,
        fixtures: dict | None = None,
        fault_hooks: dict | None = None,
        tbb_switch=None,
        scenario_tbb_seam=None,
        scenario_type0_seam=None,
    ) -> None:
        self.endpoint_id = endpoint_id
        self._service = service
        #: TBB A→B arm seam(`tbb_switch.TbbSwitchSeam`). None이면 arm op은 거부된다.
        self._tbb_switch = tbb_switch
        #: TBB replay scenario 경계. None이면 scenario command는 전부 거부된다 —
        #: 현재 scenario profile에서만 주입한다 (동결 명세 v1.1.2 §5.7).
        self._scenario_tbb = scenario_tbb_seam
        #: Type 0 MAC signalling scenario 경계. 같은 fail-closed 규율이며 TBB replay
        #: seam과 **동시에 주입되지 않는다** (두 overlay는 상호 배타적이다).
        self._scenario_type0 = scenario_type0_seam
        self._resolved_test_plan_sha256 = resolved_test_plan_sha256
        self._authorized_controller = tuple(authorized_controller)
        #: local access-controlled fixture: relpath → exact bytes (§16.2).
        self._fixtures = dict(fixtures or {})
        #: TC-STAGE7-012/014/016/017 signed allowlist의 fault hook.
        self._fault_hooks = dict(fault_hooks or {})
        self._replay = {}
        self.call_log = []
        self.artifacts = {}

    def register_fixture(self, relpath: str, data: bytes) -> None:
        self._fixtures[relpath] = data

    # --- §16.2 command 처리 ----------------------------------------------------

    def handle_command(self, message: dict, peer: tuple) -> dict:
        if tuple(peer) != self._authorized_controller:
            return self._reject(message, "CONTROL_PEER_INVALID")
        if (
            message.get("protocol") != TEST_PROTOCOL
            or message.get("kind") != "command"
            or message.get("resolved_test_plan_sha256") != self._resolved_test_plan_sha256
            or message.get("endpoint_id") != self.endpoint_id
        ):
            return self._reject(message, "CONTROL_MESSAGE_INVALID")
        command_id = message.get("command_id")
        exact = encode_canonical_json(_jsonable(message))
        cached = self._replay.get(command_id)
        if cached is not None:
            cached_bytes, cached_response = cached
            if cached_bytes == exact:
                return cached_response
            return self._reject(message, "CONTROL_MESSAGE_INVALID")
        name = message.get("command_name")
        # 8구간 계측(진단 전용): dispatch 진입 시각. replay 캐시 적중 뒤이므로
        # 실제로 일을 시작하는 지점이다.
        import time as _t
        dispatch_ns = _t.monotonic_ns()
        if name == "invoke_service_fixture":
            response = self._invoke_service_fixture(message)
        elif name == "invoke_service_inline":
            response = self._invoke_service_inline(message)
        elif name == "inject_test_fault":
            response = self._inject_test_fault(message)
        elif name == "test_status":
            response = self._test_status(message)
        elif name in _TBB_SWITCH_OPERATIONS:
            response = self._tbb_switch_command(name, message)
        elif name in _SCENARIO_TBB_COMMANDS:
            response = self._scenario_tbb_command(name, message)
        elif name in _SCENARIO_TYPE0_COMMANDS:
            response = self._scenario_type0_command(name, message)
        else:
            response = self._reject(message, "CONTROL_MESSAGE_INVALID")
        body = response.get("body")
        if isinstance(body, dict):
            timing = body.get("transport_timing")
            if not isinstance(timing, dict):
                timing = {}
                body["transport_timing"] = timing
            if len(timing) < 16:
                timing["t_dispatch"] = int(dispatch_ns)
                timing["t_handler_done"] = int(_t.monotonic_ns())
        self._replay[command_id] = (exact, response)
        return response

    def _response(self, message, status, body):
        response = dict(message)
        response["kind"] = "response"
        response["status"] = status
        response["request_body_sha256"] = message.get("body_sha256")
        response["body"] = body
        response["body_sha256"] = body_sha256_of(body)
        return response

    def _reject(self, message, code):
        return self._response(
            message,
            "REJECTED",
            {
                "service_operation": (message.get("body") or {}).get("service_operation"),
                "call_outcome": "NOT_CALLED",
                "public_result_artifact_sha256": None,
                "public_error_code": None,
            },
        )

    def _scenario_tbb_command(self, name: str, message) -> dict:
        """scenario command 하나를 seam에 넘긴다. 판정하지 않는다.

        seam이 없으면 `call_outcome=NOT_CALLED`로 거부한다 — 활성 scenario profile이
        아닌 run에서 scenario command가 통과하지 않게 하는 fail-closed 경계다.
        """
        body = message.get("body") or {}
        if self._scenario_tbb is None:
            return self._response(message, "COMPLETED", {
                "schema": "VDETER_SCENARIO_TBB_RESPONSE_V1",
                "endpoint_id": self.endpoint_id,
                "phase": body.get("phase"),
                "call_outcome": "NOT_CALLED",
                "reason_code": "SCENARIO_SEAM_NOT_PROVIDED",
            })
        self.call_log.append((name, body.get("phase")))
        return self._response(message, "COMPLETED",
                              self._scenario_tbb.handle(name, body))

    def _scenario_type0_command(self, name: str, message) -> dict:
        """Type 0 scenario command 하나를 seam에 넘긴다. 판정하지 않는다.

        seam이 없으면 `call_outcome=NOT_CALLED`로 거부한다 — 활성 scenario profile이
        아닌 run에서 Type 0 command가 통과하지 않게 하는 fail-closed 경계다.
        """
        body = message.get("body") or {}
        if self._scenario_type0 is None:
            return self._response(message, "COMPLETED", {
                "schema": "VDETER_SCENARIO_TYPE0_RESPONSE_V1",
                "endpoint_id": self.endpoint_id,
                "command": name,
                "call_outcome": "NOT_CALLED",
                "reason_code": "SCENARIO_SEAM_NOT_PROVIDED",
            })
        self.call_log.append((name, body.get("variant_id")))
        return self._response(message, "COMPLETED",
                              self._scenario_type0.handle(name, body))

    def _invoke_service_fixture(self, message) -> dict:
        body = message.get("body") or {}
        operation = body.get("service_operation")
        if operation not in _SERVICE_OPERATIONS:
            return self._reject(message, "CONTROL_MESSAGE_INVALID")
        relpath = body.get("local_fixture_relpath")
        fixture = self._fixtures.get(relpath)
        if fixture is None or hashlib.sha256(fixture).hexdigest() != body.get(
            "local_fixture_sha256"
        ):
            return self._reject(message, "CONTROL_MESSAGE_INVALID")
        request = self._build_request(operation, fixture)
        if request is None:
            return self._reject(message, "CONTROL_MESSAGE_INVALID")
        method = {
            "START": self._service.start,
            "SUBMIT": self._service.submit,
            "STATUS": self._service.status,
            "CANCEL": self._service.cancel,
            "STOP": self._service.stop,
        }[operation]
        self.call_log.append((operation, relpath))
        result = method(request)
        if result.is_ok:
            digest = _artifact_digest(result.value)
            self.artifacts[digest] = result.value
            response_body = {
                "service_operation": operation,
                "call_outcome": "OK",
                "public_result_artifact_sha256": digest,
                "public_error_code": None,
            }
        else:
            import sys as _sys
            print(f"[test-adapter] {operation} ERR: {str(result.error)[:300]}",
                  file=_sys.stderr, flush=True)
            digest = _artifact_digest(result.error)
            self.artifacts[digest] = result.error
            response_body = {
                "service_operation": operation,
                "call_outcome": "ERR",
                "public_result_artifact_sha256": digest,
                "public_error_code": result.error.code,
            }
        return self._response(message, "COMPLETED", response_body)

    def _build_request(self, operation: str, fixture: bytes):
        """local fixture bytes(canonical JSON)를 공개 request DTO로 만든다."""

        try:
            from ..canonical_json import decode_canonical_json

            value = decode_canonical_json(fixture)
        except Exception:  # noqa: BLE001
            return None
        try:
            if operation == "START":
                return ServiceStartRequest(
                    local_station_id=StationId(value["local_station_id"]),
                    role=__import__(
                        "vdeter.common.contracts.service", fromlist=["ServiceRole"]
                    ).ServiceRole(value["role"]),
                    config_ref=value.get("config_ref", ""),
                )
            if operation == "SUBMIT":
                destination = (
                    Broadcast()
                    if value["destination"] == "BROADCAST"
                    else Addressed(StationId(value["destination"]))
                )
                import base64

                return SubmitTransferRequest(
                    destination=destination,
                    payload_format=PayloadFormat(value["payload_format"]),
                    payload=base64.b64decode(value["payload_base64"]),
                    ack_required=bool(value["ack_required"]),
                )
            if operation == "STATUS":
                return TransferStatusRequest(transfer_id=TransferId(value["transfer_id"]))
            if operation == "CANCEL":
                return CancelTransferRequest(transfer_id=TransferId(value["transfer_id"]))
            if operation == "STOP":
                return ServiceStopRequest(reason=value.get("reason", ""))
        except Exception:  # noqa: BLE001
            return None
        return None

    # --- §16.2 최소 확장: inline Service request (동적 MASS/ROC payload) -------
    #
    # fixture 경로는 시작 시 적재된 bytes만 호출할 수 있어, MASS가 런타임에
    # 만든 application ACK를 제출할 수 없고 submit이 발급한 public transfer
    # ID도 controller에 돌아가지 않았다. inline 경로는 canonical 값만 담은
    # request로 public `SubmitTransferRequest`/`TransferStatusRequest`를
    # 만들어 실제 `service.submit()`/`service.status()`를 호출하고, public
    # ID/state만 응답에 담는다. private repository/queue/MAC/PHY는 만지지
    # 않으며 private/internal identifier는 노출하지 않는다.

    def _reject_inline(self, message):
        return self._response(
            message,
            "REJECTED",
            {
                "service_operation": (message.get("body") or {}).get("service_operation"),
                "call_outcome": "NOT_CALLED",
                "public_result_artifact_sha256": None,
                "public_error_code": None,
                "transfer_id": None,
                "transfer_state": None,
            },
        )

    def _invoke_service_inline(self, message) -> dict:
        body = message.get("body") or {}
        operation = body.get("service_operation")
        if operation not in _INLINE_OPERATIONS:
            return self._reject_inline(message)
        value = body.get("request")
        if not isinstance(value, dict):
            return self._reject_inline(message)
        request = self._build_inline_request(operation, value)
        if request is None:
            return self._reject_inline(message)
        method = {"SUBMIT": self._service.submit, "STATUS": self._service.status}[
            operation
        ]
        self.call_log.append((f"{operation}_INLINE", body.get("step_id")))
        result = method(request)
        response_body = {
            "service_operation": operation,
            "transfer_id": None,
            "transfer_state": None,
        }
        if result.is_ok:
            digest = _artifact_digest(result.value)
            self.artifacts[digest] = result.value
            response_body.update(
                {
                    "call_outcome": "OK",
                    "public_result_artifact_sha256": digest,
                    "public_error_code": None,
                }
            )
            if operation == "SUBMIT":
                response_body["transfer_id"] = result.value.transfer_id.value
            else:  # STATUS
                response_body["transfer_id"] = result.value.transfer_id.value
                response_body["transfer_state"] = result.value.state.value
        else:
            digest = _artifact_digest(result.error)
            self.artifacts[digest] = result.error
            response_body.update(
                {
                    "call_outcome": "ERR",
                    "public_result_artifact_sha256": digest,
                    "public_error_code": result.error.code,
                }
            )
        return self._response(message, "COMPLETED", response_body)

    def _build_inline_request(self, operation: str, value: dict):
        """canonical inline 값으로 공개 request DTO를 만든다. 위반이면 None."""

        import base64

        try:
            if operation == "SUBMIT":
                if set(value) != _INLINE_SUBMIT_KEYS:
                    return None
                destination = value["destination"]
                # SC-VDE 동적 제출은 addressed 전용이다 — broadcast/문자열 금지.
                if isinstance(destination, bool) or not isinstance(destination, int):
                    return None
                encoded = value["payload_base64"]
                if not isinstance(encoded, str):
                    return None
                payload = base64.b64decode(encoded.encode("ascii"), validate=True)
                digest = value["payload_sha256"]
                if (
                    not isinstance(digest, str)
                    or hashlib.sha256(payload).hexdigest() != digest
                ):
                    return None
                if not isinstance(value["ack_required"], bool):
                    return None
                return SubmitTransferRequest(
                    destination=Addressed(StationId(destination)),
                    payload_format=PayloadFormat(value["payload_format"]),
                    payload=payload,
                    ack_required=value["ack_required"],
                )
            if operation == "STATUS":
                if set(value) != _INLINE_STATUS_KEYS:
                    return None
                return TransferStatusRequest(
                    transfer_id=TransferId(value["transfer_id"])
                )
        except Exception:  # noqa: BLE001
            return None
        return None

    def _inject_test_fault(self, message) -> dict:
        body = message.get("body") or {}
        fault_id = body.get("fault_fixture_id")
        hook = self._fault_hooks.get(fault_id)
        if hook is None:
            return self._response(
                message,
                "REJECTED",
                {
                    "fault_fixture_id": fault_id,
                    "call_outcome": "NOT_CALLED",
                    "fault_artifact_sha256": None,
                    "private_code": "FAULT_NOT_ALLOWLISTED",
                },
            )
        try:
            artifact = hook(body)
        except Exception as error:  # noqa: BLE001
            return self._response(
                message,
                "COMPLETED",
                {
                    "fault_fixture_id": fault_id,
                    "call_outcome": "ERR",
                    "fault_artifact_sha256": None,
                    "private_code": type(error).__name__[:64],
                },
            )
        digest = None
        if artifact is not None:
            digest = sha256_hex(encode_canonical_json(_jsonable(artifact)))
        return self._response(
            message,
            "COMPLETED",
            {
                "fault_fixture_id": fault_id,
                "call_outcome": "OK",
                "fault_artifact_sha256": digest,
                "private_code": None,
            },
        )

    # --- TBB A→B 교체 arm op (`DR-STAGE4-MAC-004` R-08) --------------------------------
    #
    # workload controller가 SC-VDE-006 시작 시각을 canonical 값으로 실어 보내면 launcher 안의 arm
    # seam이 ROC MAC coordinator에 기준점을 결속한다. canonical 값만 오간다(private 객체·handle은
    # 노출하지 않는다). seam이 주입되지 않았으면 거부다.

    def _tbb_switch_reject(self, message, reason: str):
        return self._response(
            message,
            "REJECTED",
            {"tbb_switch_operation": message.get("command_name"), "call_outcome": "NOT_CALLED",
             "reason": reason, "result": None},
        )

    def _tbb_switch_command(self, name: str, message) -> dict:
        from .tbb_switch import TbbSwitchUnavailable

        if self._tbb_switch is None:
            # 기본값은 "쓸 수 없음"이다. 조용히 진행하지 않는다.
            return self._tbb_switch_reject(message, "TBB_SWITCH_UNAVAILABLE")
        body = message.get("body") or {}
        try:
            result = self._tbb_switch_invoke(name, body)
        except TbbSwitchUnavailable as error:
            return self._tbb_switch_reject(message, str(error)[:200])
        except (ValueError, KeyError, TypeError) as error:
            return self._tbb_switch_reject(message, f"{type(error).__name__}: {str(error)[:160]}")
        except Exception as error:  # noqa: BLE001 - 장치 오류는 ERR로 회신(세션은 상위가 판정)
            return self._response(
                message, "COMPLETED",
                {"tbb_switch_operation": name, "call_outcome": "ERR",
                 "reason": type(error).__name__[:64], "result": None},
            )
        self.call_log.append((name, None))
        return self._response(
            message, "COMPLETED",
            {"tbb_switch_operation": name, "call_outcome": "OK", "reason": None, "result": result},
        )

    def _tbb_switch_invoke(self, name: str, body: dict):
        if name != "tbb_arm_switch":
            raise ValueError(f"알 수 없는 op: {name!r}")
        if set(body) != _TBB_ARM_KEYS:
            raise ValueError("tbb_arm_switch body key 집합 위반")
        scenario_id = body["scenario_id"]
        begin_ns = body["scenarios_begin_utc_ns"]
        if not isinstance(scenario_id, str) or not scenario_id:
            raise ValueError("scenario_id는 비어 있지 않은 문자열이어야 합니다")
        if type(begin_ns) is not int:
            raise ValueError("scenarios_begin_utc_ns는 정수여야 합니다")
        return self._tbb_switch.tbb_arm_switch(scenario_id=scenario_id,
                                               scenarios_begin_utc_ns=begin_ns)

    def _test_status(self, message) -> dict:
        query = (message.get("body") or {}).get("query_command_id")
        if query is None:
            body = {
                "query_command_id": None,
                "lookup_state": "UNKNOWN",
                "terminal_status": None,
                "terminal_response_sha256": None,
                "private_code": None,
            }
            return self._response(message, "COMPLETED", body)
        cached = self._replay.get(query)
        if cached is None:
            body = {
                "query_command_id": query,
                "lookup_state": "UNKNOWN",
                "terminal_status": None,
                "terminal_response_sha256": None,
                "private_code": None,
            }
        else:
            _bytes, response = cached
            body = {
                "query_command_id": query,
                "lookup_state": "TERMINAL",
                "terminal_status": response.get("status"),
                "terminal_response_sha256": response.get("body_sha256"),
                "private_code": None,
            }
        return self._response(message, "COMPLETED", body)


__all__ = ("ServiceApiTestAdapter",)
