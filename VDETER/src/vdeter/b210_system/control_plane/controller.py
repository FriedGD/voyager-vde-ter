"""Stage 7 TEST-only Scenario Controller (`stage7` §16.2).

test runner와 evidence collector를 합친 별도 process 로직이다. SUT나 운영
dependency가 아니며 Runtime Coordinator, endpoint와 worker의 기능을 대신하지
않는다. 시험 API fixture·fault injection·반복·사후 비교만 소유한다.
"""

from __future__ import annotations

import hashlib
import time as _time
import uuid as _uuid

from ..canonical_json import encode_canonical_json
from ..ipc import TEST_PROTOCOL, body_sha256_of


class ScenarioController:
    """§16.2 test command 발행자. transport는 주입형이다.

    `adapter_channels`: {endpoint_id: channel} — channel.request(message)가
    endpoint test adapter의 response를 반환한다.
    """

    __slots__ = (
        "run_id",
        "resolved_test_plan_sha256",
        "_channels",
        "_host_raw_clock",
        "command_log",
    )

    def __init__(
        self,
        *,
        run_id: str,
        resolved_test_plan_sha256: str,
        adapter_channels: dict,
        host_raw_clock,
    ) -> None:
        self.run_id = run_id
        self.resolved_test_plan_sha256 = resolved_test_plan_sha256
        self._channels = dict(adapter_channels)
        self._host_raw_clock = host_raw_clock
        self.command_log = []

    def _command(self, endpoint_id: str, command_name: str, body: dict) -> dict:
        issued = int(self._host_raw_clock())
        message = {
            "protocol": TEST_PROTOCOL,
            "kind": "command",
            "command_name": command_name,
            "run_id": self.run_id,
            "resolved_test_plan_sha256": self.resolved_test_plan_sha256,
            "command_id": str(_uuid.uuid4()),
            "endpoint_id": endpoint_id,
            "expected_lifecycle_generation": 1,
            "expected_bridge_generation": 0,
            "issued_host_raw_ns": issued,
            "deadline_host_raw_ns": issued + 30_000_000_000,
            "request_body_sha256": None,
            "body_sha256": None,
            "body": body,
        }
        digest = body_sha256_of(body)
        message["request_body_sha256"] = digest
        message["body_sha256"] = digest
        return message

    def invoke_service_fixture(
        self,
        endpoint_id: str,
        *,
        scenario_id: str,
        step_id: str,
        service_operation: str,
        local_fixture_relpath: str,
        local_fixture_sha256: str,
        trigger_host_raw_ns: int | None = None,
    ) -> dict:
        message = self._command(
            endpoint_id,
            "invoke_service_fixture",
            {
                "scenario_id": scenario_id,
                "step_id": step_id,
                "service_operation": service_operation,
                "local_fixture_relpath": local_fixture_relpath,
                "local_fixture_sha256": local_fixture_sha256,
                "trigger_host_raw_ns": (
                    trigger_host_raw_ns
                    if trigger_host_raw_ns is not None
                    else int(self._host_raw_clock())
                ),
            },
        )
        response = self._channels[endpoint_id].request(message)
        self.command_log.append(
            {
                "endpoint_id": endpoint_id,
                "command": "invoke_service_fixture",
                "step_id": step_id,
                "status": response.get("status"),
                "call_outcome": (response.get("body") or {}).get("call_outcome"),
            }
        )
        return response

    def invoke_service_inline(
        self,
        endpoint_id: str,
        *,
        scenario_id: str,
        step_id: str,
        service_operation: str,
        request: dict,
        trigger_host_raw_ns: int | None = None,
    ) -> dict:
        """§16.2 최소 확장 — canonical inline 값으로 SUBMIT/STATUS를 시킨다.

        adapter가 inline 값으로 public request DTO를 만들어 실제
        `service.submit()`/`service.status()`를 호출하고, 응답 body에 public
        transfer_id/transfer_state만 담아 돌려준다.
        """
        message = self._command(
            endpoint_id,
            "invoke_service_inline",
            {
                "scenario_id": scenario_id,
                "step_id": step_id,
                "service_operation": service_operation,
                "request": dict(request),
                "trigger_host_raw_ns": (
                    trigger_host_raw_ns
                    if trigger_host_raw_ns is not None
                    else int(self._host_raw_clock())
                ),
            },
        )
        response = self._channels[endpoint_id].request(message)
        body = response.get("body") or {}
        self.command_log.append(
            {
                "endpoint_id": endpoint_id,
                "command": "invoke_service_inline",
                "step_id": step_id,
                "service_operation": service_operation,
                "status": response.get("status"),
                "call_outcome": body.get("call_outcome"),
                "transfer_id": body.get("transfer_id"),
                "transfer_state": body.get("transfer_state"),
            }
        )
        return response

    def inject_test_fault(
        self,
        endpoint_id: str,
        *,
        scenario_id: str,
        step_id: str,
        fault_fixture_id: str,
        target_correlation_sha256: str,
        trigger_host_raw_ns: int | None = None,
    ) -> dict:
        message = self._command(
            endpoint_id,
            "inject_test_fault",
            {
                "scenario_id": scenario_id,
                "step_id": step_id,
                "fault_fixture_id": fault_fixture_id,
                "target_correlation_sha256": target_correlation_sha256,
                "trigger_host_raw_ns": (
                    trigger_host_raw_ns
                    if trigger_host_raw_ns is not None
                    else int(self._host_raw_clock())
                ),
            },
        )
        response = self._channels[endpoint_id].request(message)
        self.command_log.append(
            {
                "endpoint_id": endpoint_id,
                "command": "inject_test_fault",
                "step_id": step_id,
                "status": response.get("status"),
            }
        )
        return response

    def test_status(self, endpoint_id: str, query_command_id: str | None) -> dict:
        message = self._command(
            endpoint_id, "test_status", {"query_command_id": query_command_id}
        )
        return self._channels[endpoint_id].request(message)

    def scenario_tbb_command(self, endpoint_id: str, command_name: str,
                             body: dict) -> dict:
        """TBB replay scenario command 하나를 보내고 응답 body를 돌려준다.

        판정하지 않는다 — 호출자가 `call_outcome`/`reason_code`를 보고 결정한다.
        거부를 성공으로 바꾸거나 결과를 합성하지 않는다. retry를 두지 않는다
        (동결 명세 v1.1.2 §6.7).
        """
        from .scenario_tbb import command_budget_seconds

        budget = command_budget_seconds(command_name)
        message = self._command(endpoint_id, command_name, dict(body))
        channel = self._channels[endpoint_id]
        began = _time.monotonic()
        # 예산은 **transport 대기를 포함한** 하나의 상한이다. channel이 per-call
        # 예산을 받으면 그대로 넘기고, 받지 않는 transport(시험 double 등)는 기존
        # 동작을 유지한다 — 없는 예산을 적용했다고 주장하지 않는다.
        if self._channel_takes_timeout(channel):
            response = channel.request(message, timeout=budget)
        else:
            response = channel.request(message)
        elapsed = _time.monotonic() - began
        payload = response.get("body") or {}
        self.command_log.append({
            "endpoint_id": endpoint_id,
            "command": command_name,
            "phase": body.get("phase"),
            "step_id": body.get("step_id"),
            "status": response.get("status"),
            "call_outcome": payload.get("call_outcome"),
            "reason_code": payload.get("reason_code"),
            # 예산과 실측 elapsed를 함께 남긴다 — 양립 여부를 숫자로 확인한다.
            "budget_millis": int(budget * 1000),
            "elapsed_millis": int(elapsed * 1000),
            "budget_enforced": self._channel_takes_timeout(channel),
        })
        return payload

    def scenario_type0_command(self, endpoint_id: str, command_name: str,
                               body: dict) -> dict:
        """Type 0 scenario command 하나를 보내고 응답 body를 돌려준다.

        판정하지 않는다 — 호출자가 `call_outcome`/`reason_code`를 보고 결정한다.
        거부를 성공으로 바꾸거나 결과를 합성하지 않는다. retry를 두지 않는다
        (Type 0 명세 v1.7 §12.4).

        `scenario_tbb_command()`를 재사용하지 않는 이유는 예산 출처가 다르기
        때문이다 — 그 함수는 TBB 계약에서 예산을 읽으므로 Type 0의 bring-up stop을
        15초가 아닌 5초로 잘못 적용한다.
        """
        from .scenario_type0 import command_budget_seconds

        budget = command_budget_seconds(command_name)
        message = self._command(endpoint_id, command_name, dict(body))
        channel = self._channels[endpoint_id]
        began = _time.monotonic()
        if self._channel_takes_timeout(channel):
            response = channel.request(message, timeout=budget)
        else:
            response = channel.request(message)
        elapsed = _time.monotonic() - began
        payload = response.get("body") or {}
        self.command_log.append({
            "endpoint_id": endpoint_id,
            "command": command_name,
            "step_id": body.get("step_id"),
            "query_id": body.get("query_id"),
            "variant_id": body.get("variant_id"),
            "status": response.get("status"),
            "call_outcome": payload.get("call_outcome"),
            "reason_code": payload.get("reason_code"),
            "budget_millis": int(budget * 1000),
            "elapsed_millis": int(elapsed * 1000),
            "budget_enforced": self._channel_takes_timeout(channel),
        })
        return payload

    @staticmethod
    def _channel_takes_timeout(channel) -> bool:
        """channel이 per-call 예산을 받는가. retry를 만들지 않고 한 번만 검사한다."""
        import inspect

        request = getattr(channel, "request", None)
        if request is None:
            return False
        try:
            parameters = inspect.signature(request).parameters
        except (TypeError, ValueError):  # pragma: no cover - C 구현 등
            return False
        if "timeout" in parameters:
            return True
        return any(item.kind is inspect.Parameter.VAR_KEYWORD
                   for item in parameters.values())

    def tbb_switch_command(self, endpoint_id: str, command_name: str, body: dict) -> dict:
        """TBB A→B arm op(`tbb_arm_switch`) 하나를 보내고 응답을 그대로 돌려준다.

        판정하지 않는다 — 호출자가 `status`/`call_outcome`/`reason`을 보고 결정한다. 거부를
        성공으로 바꾸거나 결과를 합성하지 않는다(장치 경계의 사실만 전달).
        """

        # 8구간 계측: `_command`의 canonical JSON 계산이 `t_request_enter`보다 앞선 구간이다.
        # 진입 시각을 여기서 찍어 그 몫을 복원한다. 판정에 쓰지 않는다.
        import time as _t
        enter_ns = _t.monotonic_ns()
        message = self._command(endpoint_id, command_name, dict(body))
        response = self._channels[endpoint_id].request(message)
        payload = response.get("body") or {}
        entry = {
            "endpoint_id": endpoint_id,
            "command": command_name,
            "status": response.get("status"),
            "call_outcome": payload.get("call_outcome"),
            "reason": payload.get("reason"),
        }
        # 8구간 계측(진단 전용). 정수 ns만, 유계.
        timing = payload.get("transport_timing")
        if isinstance(timing, dict) and len(timing) < 16:
            timing["t_tbb_switch_cmd_enter"] = int(enter_ns)
        if isinstance(timing, dict) and timing:
            entry["transport_timing"] = {
                str(k)[:24]: int(v) for k, v in list(timing.items())[:16]
                if isinstance(v, int) and not isinstance(v, bool)}
        owner = payload.get("request_lock_owner_command")
        if isinstance(owner, str) and owner:
            entry["request_lock_owner_command"] = owner[:32]
        self.command_log.append(entry)
        return response

    @staticmethod
    def fixture_bytes(value: dict) -> tuple:
        """(exact bytes, sha256) — source endpoint의 local fixture preload용."""

        data = encode_canonical_json(value)
        return data, hashlib.sha256(data).hexdigest()


__all__ = ("ScenarioController",)
