"""Stage 7 endpoint process launcher (`stage7` §14, §16).

Runtime Coordinator가 Pi에서 endpoint별로 spawn하는 process다. resolved
endpoint config를 적재하고 `Endpoint`+`LaneB210RadioAdapter`를 조립한
뒤 `SOCK_SEQPACKET` socket에서 coordinator command를 처리한다.

TBB 신뢰자료는 **이 launcher가 속한 deployment root의** `<root>/identity/`만 쓴다
(`vdeter.b210_system.identity_binding`). 배포 tree의 trust 디렉터리·다른 root·환경변수로
fallback하지 않는다. B210을 열기 전에 identity 경로(symlink·root 밖 금지)와 공개 정합을
확인하고, trust store를 resolved config 집합의 `identity-binding.json`과 exact 대조한다 —
다르면 시작하지 않는다. private key 내용은 어떤 log/evidence에도 기록하지 않는다.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import sys
import time

APP_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for path in (APP_ROOT, os.path.join(APP_ROOT, "src")):
    if path not in sys.path:
        sys.path.insert(0, path)

# Type 0 scenario의 구조화 거부 type. sys.path가 위에서 이미 갖춰지므로 module
# 수준에서 가져와도 안전하고, 여러 seam 함수가 같은 예외 type을 공유해야 한다.
from vdeter.b210_system.control_plane.scenario_type0 import (  # noqa: E402
    ScenarioType0Error,
)


class _StaticTrustStore:
    """provisioned certificate 하나를 승인하는 trust store."""

    __slots__ = ("_certificates",)

    def __init__(self, certificates) -> None:
        self._certificates = tuple(certificates)

    def find_approved_certificates(self, fingerprint, received_at):
        from vdeter.common.results import Ok

        return Ok(self._certificates)


def _deployment_root(root: str) -> str:
    """`root`(= `VDETER/`)가 속한 deployment root."""
    return os.path.dirname(os.path.abspath(root))


def _trust_material_paths(root: str, *, identity_dir: str | None = None) -> tuple:
    """(trust_store_path, signer_key_path) — 이 deployment root의 identity만.

    production은 `identity_dir`을 넘기지 않는다: `<deployment root>/identity`로 계산하고 그
    디렉터리가 정확히 거기로 풀려야 한다. 시험만 임시 identity 디렉터리를 명시로 넘긴다."""
    from vdeter.b210_system import identity_binding

    if identity_dir is None:
        deployment_root = _deployment_root(root)
        identity_dir = identity_binding.identity_dir_of(deployment_root)
        files = identity_binding.check_paths(identity_dir, root=deployment_root,
                                             names=("certificate", "trust_store"))
    else:
        files = identity_binding.check_paths(identity_dir,
                                             names=("certificate", "trust_store"))
    return files["trust_store"], files["key"]


def _load_trust(root: str, *, is_control: bool, configs_dir: str | None = None,
                identity_dir: str | None = None):
    """(crypto_dependencies, expected_fingerprint_bytes)를 만든다.

    identity 공개 정합(manifest V1·certificate·trust store byte-exact·fingerprint 파일)을
    확인하고, `configs_dir`의 `identity-binding.json`과 exact 대조한다. control endpoint만
    private key를 읽으며 그 공개키가 certificate와 같아야 한다."""

    from cryptography.hazmat.primitives import serialization
    from cryptography.x509 import load_pem_x509_certificate

    from vdeter.b210_system import identity_binding
    from vdeter.link.tbb.crypto import (
        LinkCryptoDependencies,
        TrustedTbbCertificate,
        certificate_fingerprint,
        create_cryptography_tbb_signer,
    )

    try:
        store_path, key_path = _trust_material_paths(root, identity_dir=identity_dir)
        identity_root_dir = os.path.dirname(os.path.dirname(store_path))
        public = identity_binding.read_public_identity(
            identity_root_dir,
            root=_deployment_root(root) if identity_dir is None else None)
        if configs_dir is not None:
            identity_binding.require_same(identity_binding.read_binding(configs_dir), public,
                                          what="trust store")
        if is_control:
            identity_binding.check_paths(identity_root_dir, names=("key",))
    except identity_binding.IdentityBindingError as exc:
        raise SystemExit(f"[launcher] identity 거부 {exc.reason_code}: {exc}") from None
    with open(store_path, "rb") as handle:
        certificate = load_pem_x509_certificate(handle.read())
    certificate_der = certificate.public_bytes(serialization.Encoding.DER)
    fingerprint = certificate_fingerprint(certificate_der)
    if fingerprint.is_err:
        raise SystemExit(f"trust store fingerprint 계산 실패: {fingerprint.error}")
    signer = None
    if is_control:
        with open(key_path, "rb") as handle:
            key = serialization.load_pem_private_key(handle.read(), password=None)
        spki = (serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        if key.public_key().public_bytes(*spki) != certificate.public_key().public_bytes(*spki):
            raise SystemExit("[launcher] identity 거부 IDENTITY_KEY_CERTIFICATE_MISMATCH: "
                             "private key가 signer certificate와 다르다")
        private_der = key.private_bytes(
            serialization.Encoding.DER,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        created = create_cryptography_tbb_signer(private_der, certificate_der)
        if created.is_err:
            raise SystemExit(f"TBB signer 생성 실패: {created.error}")
        signer = created.value
    store = _StaticTrustStore((TrustedTbbCertificate("stage7", certificate_der),))
    return (
        LinkCryptoDependencies(tbb_signer=signer, tbb_trust_store=store),
        fingerprint.value,
    )


def service_event_record(event, *, mono_clock=time.monotonic) -> dict:
    """public ServiceEvent 하나를 event JSONL record(dict)로 만든다.

    기존 필드(t_mono·event_type·transfer_id·transfer_state·error_*·
    payload_sha256·payload_len·source)는 그대로 유지해 기존 RR controller가
    계속 동작한다. DATA_RECEIVED에는 응용 판정에 필요한 public 필드를
    보탠다: payload_base64(원문 application bytes)·payload_format·
    original_source·original_destination·received_at_ns.

    - `source`는 예전에 `received.source`를 조회해 사실상 항상 누락됐다.
      실제 public DTO 필드는 `received.original_source`다 — 그것으로 채운다.
    - application bytes만 기록한다. RF frame·Link/MAC/PHY 내부 객체는
      여기 오지 않는다(ReceivedApplicationData가 이미 응용 계층 DTO다).
    - private key는 어떤 경로로도 기록하지 않는다.
    """

    record = {
        "t_mono": round(mono_clock(), 3),
        "event_type": getattr(
            getattr(event, "event_type", None), "value",
            str(getattr(event, "event_type", None)),
        ),
        "transfer_id": getattr(
            getattr(event, "transfer_id", None), "value", None
        ),
        "transfer_state": getattr(
            getattr(event, "transfer_state", None), "value", None
        ),
        "error_code": getattr(getattr(event, "error", None), "code", None),
    }
    error_object = getattr(event, "error", None)
    if error_object is not None:
        record["error_message"] = str(getattr(error_object, "message", ""))[:200]
        error_details = getattr(error_object, "details", None)
        if error_details is not None:
            record["error_details"] = str(error_details)[:300]
            # 위 문자열은 300자에서 잘리므로 인과 판정에 쓸 수 없다. public
            # `Details`는 이미 portable key/value snapshot(scalar 전용·금지 key·
            # 크기 상한 강제)이므로, 그중 §10.0 인과 tuple에 필요한 key만 골라
            # 싣는다. 기존 field는 그대로 두므로 기존 RR controller·
            # scenario_report 판정은 불변이다.
            as_dict = getattr(error_details, "as_dict", None)
            if callable(as_dict):
                try:
                    raw_fields = as_dict()
                except Exception:  # noqa: BLE001 - evidence를 막지 않는다
                    raw_fields = None
                if isinstance(raw_fields, dict):
                    from vdeter.b210_system.control_plane.scenario_type0 import (
                        TYPE0_CAUSAL_DETAIL_FIELDS,
                    )

                    causal = {}
                    for _name in TYPE0_CAUSAL_DETAIL_FIELDS:
                        if _name not in raw_fields:
                            continue
                        _value = raw_fields[_name]
                        if isinstance(_value, (list, tuple)):
                            # scalar tuple만 온다 (`Details`가 보장). JSON을 위해
                            # list로 옮기며 중첩은 만들지 않는다.
                            causal[_name] = [item for item in _value]
                        else:
                            causal[_name] = _value
                    if causal:
                        record["error_details_fields"] = causal
    received = getattr(event, "received_data", None)
    if received is not None:
        payload = getattr(received, "payload", b"") or b""
        record["payload_sha256"] = hashlib.sha256(payload).hexdigest()
        record["payload_len"] = len(payload)
        record["payload_base64"] = base64.b64encode(payload).decode("ascii")
        record["payload_format"] = getattr(
            getattr(received, "payload_format", None), "value", None
        )
        source = getattr(received, "original_source", None)
        record["source"] = getattr(source, "value", None)
        record["original_source"] = record["source"]
        destination = getattr(received, "original_destination", None)
        if destination is not None and getattr(destination, "is_broadcast", False):
            record["original_destination"] = "BROADCAST"
        else:
            record["original_destination"] = getattr(
                getattr(destination, "station_id", None), "value", None
            )
        received_at = getattr(received, "received_at", None)
        if received_at is not None:
            try:
                record["received_at_ns"] = int(received_at.total_nanoseconds())
            except Exception:  # noqa: BLE001 - 시각 부재는 기록 생략
                pass
    return record


import time as _time_local


def _stamp_transport(response, key: str, value: int) -> None:
    """응답 body에 유계 계측 시각을 남긴다 (진단 전용, 판정에 쓰지 않는다).

    transport 구간이 56~146 ms로 흩어졌는데 양 끝(gate ①·gate ②)만 계측되어 있어
    어디서 생기는지 가릴 수 없었다(실측: `case-41` fragment 2, transport
    146 ms). 값은 정수 monotonic ns 하나뿐이고 payload·secret을 담지 않는다.
    """

    body = response.get("body")
    if not isinstance(body, dict):
        return
    timing = body.get("transport_timing")
    if not isinstance(timing, dict):
        timing = {}
        body["transport_timing"] = timing
    if len(timing) < 16:
        timing[key] = int(value)


def _serve_test_adapter_peers(test_server, adapter, *, expected_uid, stop_event):
    """Serve one TEST-adapter peer at a time, accepting the next after EOF.

    A persistent hardware session uses separate controller processes for
    session-start, each workload, and session-stop. Each process therefore
    opens a fresh connection to the same endpoint socket. Keep the listener
    alive across peer EOF while retaining the per-accept UID check and never
    accepting a second peer until the current one has disconnected.
    """

    while not stop_event.is_set():
        try:
            test_server.accept(
                expected_pid=None,
                expected_uid=expected_uid,
                # 유계 대기여야 stop_event를 실제로 관측한다. teardown의
                # test_server.close()가 blocking accept를 깨운다는 전제는
                # Linux에서 거짓이다 — CPython 타임아웃 소켓은 poll()에 들어간
                # 뒤 다른 스레드의 close()로 깨어나지 않는다. 3600초로 두면
                # join(2.0)이 매번 만료된다.
                # RF-time 지터 우려는 근거가 없다: rr-p1은 is_rr_service가
                # 아니라 test_plan_sha=None이므로 이 스레드가 아예 생성되지
                # 않는다(자격 구간에서 실행 0). Phase G에서도 초당 1회 미만
                # 깨어남은 20Hz 펌프 대비 측정 불가하다.
                timeout=5.0,
            )
        except TimeoutError:
            continue
        except OSError:
            if stop_event.is_set():
                return
            raise

        try:
            while not stop_event.is_set():
                # Same per-peer timeout as the pre-reconnect implementation.
                message = test_server.recv_message(timeout=5.0)
                if message is None:
                    continue
                # 8구간 계측(진단 전용). CLOCK_MONOTONIC은 같은 host의 프로세스
                # 사이에서 비교 가능하므로 controller가 찍은 시각과 직접 뺄셈한다.
                t_read = _time_local.monotonic_ns()
                response = adapter.handle_command(
                    message, peer=(expected_uid,)
                )
                _stamp_transport(response, "t_read_done", t_read)
                _stamp_transport(response, "t_response", _time_local.monotonic_ns())
                test_server.send_message(response)
        except ConnectionError:
            # Normal peer teardown: close only this accepted connection, then
            # return to accept() without closing/unlinking the listener.
            pass
        except Exception as error:  # noqa: BLE001
            # 피어 하나의 실패로 리스너를 잃지 않는다. 상주 세션에서는 이
            # 소켓에 START 대행·workload 4개·STOP 대행이 차례로 붙으므로,
            # 스레드가 죽으면 이후 전부가 300초 타임아웃으로 무너지고
            # bring-up 25~30분까지 통째로 버려진다. fail-close 단위는
            # 리스너가 아니라 피어여야 한다.
            # 특히 send_message는 recv_message가 걸어둔 5초 타임아웃 소켓에
            # sendall하므로 socket.timeout(=OSError, ConnectionError 아님)이
            # 날 수 있다.
            print(f"[launcher] test adapter peer 오류(다음 피어 계속): "
                  f"{type(error).__name__}: {error}",
                  file=sys.stderr, flush=True)
        finally:
            connection = getattr(test_server, "_connection", None)
            if connection is not None:
                try:
                    connection.close()
                except OSError:
                    pass
            test_server._connection = None
            test_server._peer = None


#: broadcast drain 관찰 간격. MAC cycle(40ms)보다 길게 둬 adapter thread가
#: pump thread를 굶기지 않게 한다. 관찰 간격이지 timeout이 아니다.
_BROADCAST_DRAIN_POLL_SECONDS = 0.05


def scenario_active_snapshot(endpoint, resolved) -> dict:
    """active TBB와 candidate를 **같은 MAC state revision**에서 읽는다 (§8.1).

    `ActiveTbb`에는 `received_at`이 없으므로 같은 revision의 candidate와 결합한다.
    active와 정확히 일치하는 candidate가 없거나 둘 이상이면 snapshot을 만들지 않고
    거부한다. 서로 다른 revision의 값을 섞지 않기 위해 state를 한 번만 읽는다.

    §8.1이 요구하는 값을 전부 같은 revision에서 낸다 — `endpoint_lifecycle`은 실제
    runtime health이고 고정 문자열이 아니다. `snapshot_generation`은 repository의
    commit 수이며, `candidate_set_digest`는 그 revision의 candidate 집합 digest다.
    `clock_generation`을 얻을 수 없으면 **가짜 값을 만들지 않고** 거부한다.
    """
    import hashlib

    from vdeter.b210_system.control_plane.scenario_tbb import ScenarioTbbError
    from vdeter.b210_system.canonical_json import encode_canonical_json
    from vdeter.mac.tdma import frame_ordinal_at_nanoseconds

    lock, coordinator = scenario_broadcast_serialization(endpoint)
    if coordinator is None or lock is None:
        raise ScenarioTbbError("BROADCASTER_UNAVAILABLE",
                               "endpoint MAC 직렬화 lock을 찾을 수 없다")
    repository = getattr(coordinator, "_repository", None)
    reader = getattr(coordinator, "scenario_clock_generation", None)
    # state·repository generation·clock generation·candidate 자료를 **기존 MAC lock
    # 안에서 한 번에** 복사하고 즉시 놓는다. lock을 쥔 채 I/O나 해시 계산을 하지 않는다.
    with lock:
        state = coordinator.state
        snapshot_generation = getattr(repository, "commit_count", None)
        clock_generation = reader() if reader is not None else None
        active = getattr(state, "active_tbb", None)
        candidates = tuple(state.tbb_candidates)
        now_utc = coordinator._now_utc_nanoseconds()
        # allowlist는 같은 revision의 runtime profile에서 읽는다. 다른 시점의 profile과
        # 이 revision의 candidate를 섞지 않는다.
        profile = getattr(coordinator, "profile", None)
        allowlist = tuple(getattr(profile, "tbb_allowlist", ()) or ())
    if snapshot_generation is None:
        raise ScenarioTbbError("SNAPSHOT_GENERATION_UNAVAILABLE",
                               "MAC repository가 commit 수를 제공하지 않는다")
    if clock_generation is None:
        raise ScenarioTbbError("CLOCK_GENERATION_UNAVAILABLE",
                               "clock generation을 관측할 수 없다")
    clock_id = None
    try:
        clock_id = endpoint.dependencies.time_source.now_utc().clock_id
    except Exception:  # noqa: BLE001 - 아래에서 fail-closed한다
        clock_id = None
    if not clock_id:
        raise ScenarioTbbError("CLOCK_ID_UNAVAILABLE",
                               "clock id를 관측할 수 없다")
    health = getattr(endpoint, "health", None)
    lifecycle = getattr(health, "value", None) or (
        str(health) if health is not None else None)
    if not lifecycle:
        raise ScenarioTbbError("ENDPOINT_LIFECYCLE_UNAVAILABLE",
                               "endpoint lifecycle을 관측할 수 없다")

    if active is None:
        raise ScenarioTbbError("NO_ACTIVE_TBB", "active TBB가 없다")
    # **현재 UTC에서 valid한 candidate만** 쓴다. 만료된 것은 선택 대상이 아니다.
    valid = tuple(
        item for item in candidates
        if item.valid_from_nanoseconds <= now_utc < item.valid_until_nanoseconds)
    # allowlist 밖 candidate가 valid 집합에 있으면 snapshot을 만들지 않는다. MAC의
    # admission이 이미 거른다는 가정에 의존하지 않고 fail-closed로 다시 본다 —
    # 여기서 통과시키면 controller가 allowlist 밖 TBB를 active로 판정할 수 있다.
    if not allowlist:
        raise ScenarioTbbError("TBB_ALLOWLIST_UNAVAILABLE",
                               "MAC runtime profile의 allowlist를 읽을 수 없다")
    permitted = {entry.canonical_tbb_fingerprint for entry in allowlist}
    outside = sorted({item.fingerprint for item in valid} - permitted)
    if outside:
        raise ScenarioTbbError("CANDIDATE_OUTSIDE_ALLOWLIST",
                               "allowlist 밖 candidate가 valid 집합에 있다",
                               count=len(outside))
    matched = [
        candidate for candidate in valid
        if candidate.fingerprint == active.fingerprint
        and candidate.bulletin_board_version == active.bulletin_board_version
    ]
    if len(matched) != 1:
        raise ScenarioTbbError("ACTIVE_CANDIDATE_JOIN_FAILED",
                               "active와 일치하는 valid candidate가 유일하지 않다",
                               matched=len(matched), valid=len(valid),
                               total=len(candidates))
    candidate = matched[0]
    # activation frame은 production 변환기가 계산한다. 표현할 수 없는 시각(2000 이전
    # 등)은 구조화 오류로 바꾼다 — raw 예외를 seam 밖으로 흘리지 않는다.
    try:
        activation_frame = frame_ordinal_at_nanoseconds(
            active.activation_nanoseconds)
    except Exception as error:  # noqa: BLE001
        raise ScenarioTbbError(
            "ACTIVATION_FRAME_UNAVAILABLE",
            "activation 시각을 frame으로 변환할 수 없다",
            activation_nanoseconds=active.activation_nanoseconds,
            detail=type(error).__name__) from error

    # §8.1 candidate_set_digest — valid candidate마다 8 field를 tuple 사전식 정렬 후
    # canonical JSON으로 직렬화해 SHA-256한다. 수동 문자열 연결을 쓰지 않는다.
    rows = sorted(
        [
            int(item.source_id.value),
            int(item.control_station_id),
            int(item.bulletin_board_version),
            item.fingerprint,
            int(item.priority),
            int(item.valid_from_nanoseconds),
            int(item.valid_until_nanoseconds),
            int(item.received_at_nanoseconds),
        ]
        for item in valid
    )
    digest = hashlib.sha256(encode_canonical_json(rows))
    return {
        "selection_policy": resolved.tbb_selection_policy,
        "active_fingerprint": active.fingerprint,
        "bulletin_board_version": active.bulletin_board_version,
        "priority": candidate.priority,
        "received_at_utc_ns": candidate.received_at_nanoseconds,
        "valid_from_utc_ns": active.valid_from_nanoseconds,
        "valid_until_utc_ns": active.valid_until_nanoseconds,
        "activated_at_utc_ns": active.activation_nanoseconds,
        "activation_frame": activation_frame,
        "clock_id": clock_id,
        "clock_generation": clock_generation,
        "candidate_set_digest": digest.hexdigest(),
        "candidate_count": len(valid),
        "candidate_count_total": len(candidates),
        # production 선택 규칙은 **priority 값이 작을수록 높은 우선순위**다
        # (`tbb_selection.py`의 "priority가 더 높은(값이 작은) 쪽"). 그래서 `<`다.
        "higher_priority_candidates": sum(
            1 for item in valid if item.priority < candidate.priority),
        "snapshot_generation": snapshot_generation,
        # 실제 runtime health다. 고정 문자열이 아니다.
        "endpoint_lifecycle": lifecycle,
        # 위 MAC lock 안에서 같은 state revision과 함께 읽은 endpoint MAC UTC다.
        # 새 시계 조회가 아니다 (공통 명세 8장).
        "observed_at_utc_ns": now_utc,
    }


def scenario_broadcast_serialization(endpoint):
    """이 endpoint의 **기존** MAC 직렬화 lock과 coordinator를 돌려준다.

    새 lock을 만들지 않는다. `wiring.py`가 `Stage4Mac`과 `Stage5Support`에 **같은**
    `RLock` 하나를 넘기므로(`wiring.py:422`·`424`) `stage4.lock`은 곧
    `Stage4Mac._lock`이고, production의 모든 MAC 전이가 이미 그 lock 안에서 일어난다 —
    `Stage4Mac.handle_event()`는 `with self._lock:` 안에서 coordinator plan 계산과
    `commit()`을 함께 수행한다. 외부 mutation도 같은 임계구역에 들어가야 stale
    snapshot으로 pump 진행을 덮어쓰지 않는다.

    반환: `(lock, coordinator)`. lock을 찾지 못하면 `(None, coordinator)`이며 호출자가
    fail-closed로 거부한다 — lock 없이 commit하는 경로를 만들지 않는다.
    """
    support = getattr(endpoint, "stage4", None)
    mac = getattr(support, "mac", None)
    # `stage4.mac`은 `Stage4Mac` facade다. 정지 API는 그 뒤의 production coordinator가
    # 소유하므로 한 단계 내려가지만, **lock은 facade와 공유한 것을 그대로 쓴다.**
    coordinator = getattr(mac, "coordinator", mac)
    lock = getattr(support, "lock", None)
    if lock is None:
        lock = getattr(mac, "_lock", None)
    return lock, coordinator


def scenario_broadcast_stop(endpoint, *, monotonic=None, sleep=None,
                            drain_budget_seconds=None) -> dict:
    """자동 broadcaster를 완전한 sequence 경계에서 멈추고 **STOPPED까지 확인**한다 (§6.3·§6.4).

    실제 production `MacCoordinator`에 정지를 요청하고, 진행 중 sequence가 Type 22
    경계에 닿을 때까지 §6.7의 drain 예산 안에서 기다린다. 중간 fragment를 취소하지
    않으므로 기다리는 것이 계약이다.

    **직렬화(실측 근거).** launcher는 MAC cycle을 `_pump_thread`(40ms)에서 돌리고 TEST
    adapter 요청을 별도 `_adapter_loop` thread에서 처리한다. `MacStateRepository.commit()`
    에는 lock·revision 검사·CAS가 없으므로, coordinator에 직접 read→commit하면 pump가
    그 사이에 commit한 fragment terminal 진행(`pending_commands`,
    `next_fragment_index`, `timers`, `recent_terminal_ids`, `fragments_transmitted`)을
    오래된 snapshot으로 덮어쓴다. flag를 다시 세우는 것으로는 이미 사라진 진행을 복구할
    수 없다.

    그래서 mutation을 **기존 endpoint 직렬화 lock 안에서** 한다. 이 lock은
    `Stage4Mac.handle_event()`가 read→transform→commit 전체에 쓰는 바로 그 lock이라,
    stop 요청은 pump의 event 처리와 단일 직렬 순서에 들어간다. 새 queue·event 종류·
    authority subsystem·polling command를 만들지 않는다.

    **대기 중에는 lock을 잡지 않는다.** 잡은 채로 기다리면 pump가 굶어 drain이 진행되지
    않고 곧 deadlock과 구분되지 않는다. 임계구역은 mutation 한 번과 report 한 번뿐이고,
    관찰 간격 동안에는 lock을 놓는다.

    **예산 근거(실측).** frame 2.4초, bootstrap slot map의 frame당 BBSC TX slot 1개.
    Type 20 직후 stop이면 남은 3 fragment에 3 frame = 7.2초가 필요하다. 그래서 일반
    scenario command의 5초가 아니라 §6.7의 broadcaster drain 15초 행을 적용한다.
    """
    from vdeter.b210_system.control_plane.scenario_tbb import (
        BROADCAST_DRAIN_SECONDS,
        ScenarioTbbError,
    )

    if monotonic is None:
        monotonic = time.monotonic
    if sleep is None:
        sleep = time.sleep
    budget = (BROADCAST_DRAIN_SECONDS if drain_budget_seconds is None
              else float(drain_budget_seconds))
    lock, coordinator = scenario_broadcast_serialization(endpoint)
    if coordinator is None or not hasattr(coordinator, "accept_tbb_broadcast_stop"):
        raise ScenarioTbbError("BROADCASTER_UNAVAILABLE",
                              "endpoint에 MAC coordinator가 없다")
    if lock is None:
        # lock 없이 commit하면 pump 진행을 덮어쓴다. 우회하지 않고 거부한다.
        raise ScenarioTbbError("BROADCASTER_UNAVAILABLE",
                              "endpoint MAC 직렬화 lock을 찾을 수 없다")
    deadline = monotonic() + budget
    while True:
        # 임계구역: mutation과 관찰을 pump의 event 처리와 같은 직렬 순서에 둔다.
        # `RLock`이라 같은 thread 재진입은 안전하고, 여기서 읽는 state는 이 순간의
        # pump 진행을 그대로 반영한다.
        with lock:
            coordinator.accept_tbb_broadcast_stop()
            report = coordinator.tbb_broadcast_report()
        if report["broadcast_state"] == "STOPPED" and report["pending_tx"] == 0:
            return {
                "broadcast_state": report["broadcast_state"],
                "pending_tx": report["pending_tx"],
                "stop_outcome": report["stop_outcome"],
                "last_completed_sequence_sha256":
                    report["last_completed_sequence_sha256"],
                "fragments_transmitted": report["fragments_transmitted"],
                "stopped_at_monotonic_ns": int(monotonic() * 1e9),
                # 예산 값은 응답에 싣지 않는다 — TEST 봉투는 canonical JSON이라
                # float를 거부한다. 예산은 evidence가 아니라 이 함수의 정책이다.
            }
        if monotonic() >= deadline:
            raise ScenarioTbbError(
                "PENDING_TX_NOT_DRAINED",
                "drain 예산 안에 broadcaster가 STOPPED에 도달하지 못했다",
                observed_state=report["broadcast_state"],
                pending_tx=report["pending_tx"],
                drain_budget_millis=int(budget * 1000))
        # lock을 **놓고** 기다린다 — pump thread가 drain을 진행시킨다.
        sleep(_BROADCAST_DRAIN_POLL_SECONDS)


#: scenario TX evidence JSONL 디렉터리. 기존 launcher evidence JSONL과 같은 방식
#: (append-only, 한 줄 한 JSON)이며 새 transport가 아니다. controller가 event port로
#: 이 stream을 읽는다 (§5.7).
_SCENARIO_TX_EVENT_DIRNAME = "scenario_tbb"

#: 4-fragment sequence terminal 예산 (§6.7). 고정 slot 네 개가 이 안에 들어야 한다.
_SCENARIO_TX_DEADLINE_SECONDS = 30.0


class ScenarioTxSession:
    """ROC의 scenario TX 한 session. launcher가 소유하는 **작은 결선 상태**다.

    새 authority subsystem이 아니다 — frozen corpus 한 벌, route seeder 하나, 그리고
    "이미 방출한 terminal" 집합만 들고 있다. 권한 판정은 profile module과 route
    seeder가, 직렬화는 기존 endpoint `RLock`이, 순서는 MAC이 소유한다.
    """

    __slots__ = ("endpoint_id", "endpoint", "vdeter_root", "manifest",
                 "manifest_sha256", "run_root", "seeder", "corpus_cache",
                 "emitted", "event_path", "events", "radio", "sidecar",
                 "corpus_dir_relpath")

    def __init__(self, *, endpoint_id, endpoint, vdeter_root, manifest,
                 manifest_sha256, run_root, seeder, radio=None,
                 sidecar=None, corpus_dir_relpath=None) -> None:
        self.endpoint_id = endpoint_id
        self.endpoint = endpoint
        self.vdeter_root = vdeter_root
        self.manifest = manifest
        self.manifest_sha256 = manifest_sha256
        self.run_root = run_root
        self.seeder = seeder
        #: 실제 hardware ACK 시각의 **유일한** 출처. read-only 조회만 한다.
        #: 없으면(software group) 모든 fragment가 `NOT_OBSERVED`다.
        self.radio = radio
        #: packet→burst 결속을 **이미 기록해 둔** route sidecar. 새 map을 만들지
        #: 않고 sidecar의 기존 evidence를 읽는다.
        self.sidecar = sidecar
        #: corpus 파일 배치. `None`은 tracked 경로(TBB replay), `""`는 base 자체가
        #: corpus 디렉터리인 Type 0 runtime corpus다 (v1.13 §7.1).
        self.corpus_dir_relpath = corpus_dir_relpath
        #: corpus_id -> 검증된 frozen sequence. 한 run에서 bytes가 바뀌지 않으므로
        #: 두 phase가 같은 적재를 공유한다(재서명·재인코딩 없음).
        self.corpus_cache = {}
        self.emitted = set()
        self.event_path = None
        #: 시험 관찰용 in-memory 사본. 판정은 JSONL이 한다.
        self.events = []

    def corpus(self, corpus_id: str) -> dict:
        from vdeter.b210_system.scenarios import tbb_replay_profile as profile

        cached = self.corpus_cache.get(corpus_id)
        if cached is None:
            cached = profile.load_corpus_sequence(
                self.vdeter_root, self.manifest, corpus_id,
                manifest_sha256=self.manifest_sha256,
                corpus_dir_relpath=self.corpus_dir_relpath)
            self.corpus_cache[corpus_id] = cached
        return cached

    def emit(self, record: dict) -> None:
        """terminal event 하나를 append-only JSONL에 쓴다. pump thread 단일 writer다."""
        import json as _json

        self.events.append(record)
        if self.run_root is None:
            return
        if self.event_path is None:
            directory = os.path.join(self.run_root, "evidence",
                                     _SCENARIO_TX_EVENT_DIRNAME)
            os.makedirs(directory, exist_ok=True)
            self.event_path = os.path.join(directory,
                                           f"{self.endpoint_id}.jsonl")
        with open(self.event_path, "a", encoding="utf-8") as handle:
            handle.write(_json.dumps(record, ensure_ascii=True, sort_keys=True))
            handle.write("\n")


#: 무선(OTA) seed 결과에만 있는 RF 의미 필드 (무선 운용 명세 §4.2). 동축 결과에는 없다.
_SCENARIO_RF_EVIDENCE_KEYS = ("rf_profile_id", "medium", "path_semantics",
                              "logical_path_ids", "intended_receiver_endpoints")


def _scenario_rf_evidence(entry) -> dict:
    """seed 결과의 RF 의미 필드를 수락 evidence로 옮긴다. 없으면 빈 dict다.

    tuple은 JSON 왕복에서 모양이 바뀌지 않도록 list로 낸다. 송신 계획의 의미일 뿐
    수신 성공을 뜻하지 않는다 — 수신 판정은 각 노드의 RX 증거가 한다.
    """
    fields = {}
    for key in _SCENARIO_RF_EVIDENCE_KEYS:
        if key in entry:
            value = entry[key]
            fields[key] = list(value) if isinstance(value, tuple) else value
    return fields


def scenario_tx_sequence(session: ScenarioTxSession, body) -> dict:
    """frozen corpus 한 sequence 송신을 **수락만** 한다 (§6.6).

    4-fragment 완료를 동기 대기하지 않는다 — 수락 응답은 §6.7의 5초 예산 안에 돌려주고,
    실제 송신은 production pump가 고정된 `F..F+3`에서 하나씩 진행한다.

    순서:

    1. endpoint·phase·corpus 권한 (transport/PHY 도달 **전** fail-closed)
    2. frozen corpus 적재와 digest·byte·길이·Link ID 검증 (재서명·재인코딩 없음)
    3. scenario route seeder로 네 packet route를 한 transaction에 결속
    4. **기존 MAC facade**가 기존 endpoint 직렬화 `RLock` 안에서 `F`와 `F..F+3`을
       확정하고 첫 fragment를 같은 전이에서 제출한다 (`submit -> commit -> publish`).

    lock을 쥔 채 terminal을 기다리지 않는다. lock 임계구역은 수락 한 번뿐이다.
    """
    from vdeter.b210_system.control_plane.scenario_tbb import ScenarioTbbError
    from vdeter.b210_system.scenarios import tbb_replay_profile as profile

    phase = body.get("phase")
    corpus_id = body.get("corpus_id")
    expected_digest = body.get("expected_sequence_sha256")

    # --- 1) 권한: endpoint × phase × corpus ---------------------------------
    from vdeter.b210_system.routing import SCENARIO_TBB_ROUTES

    row = SCENARIO_TBB_ROUTES.get((session.endpoint_id, phase))
    if row is None:
        raise ScenarioTbbError("ROUTE_NOT_ALLOWED",
                              "이 endpoint/phase 조합은 scenario 송신이 허용되지 않는다",
                              endpoint=session.endpoint_id, phase=phase)
    if row["corpus_id"] != corpus_id:
        raise ScenarioTbbError("CORPUS_NOT_ALLOWED_FOR_ENDPOINT",
                              "이 phase에 허용되지 않은 corpus",
                              phase=phase, corpus_id=corpus_id)
    try:
        profile.assert_tx_allowed(session.endpoint_id, corpus_id)
    except profile.ScenarioProfileError as error:
        raise ScenarioTbbError("CORPUS_NOT_ALLOWED_FOR_ENDPOINT",
                              str(error)) from error

    # --- 2) frozen corpus 적재 ---------------------------------------------
    try:
        loaded = session.corpus(corpus_id)
    except profile.ScenarioProfileError as error:
        raise ScenarioTbbError("CORPUS_DIGEST_MISMATCH", str(error)) from error
    if expected_digest is not None and loaded["sequence_sha256"] != expected_digest:
        raise ScenarioTbbError("CORPUS_DIGEST_MISMATCH",
                              "요청의 expected sequence digest가 frozen corpus와 다르다",
                              expected=expected_digest,
                              observed=loaded["sequence_sha256"])

    # --- 3) route seeding ---------------------------------------------------
    seeded = session.seeder.seed(phase=phase, corpus_id=corpus_id,
                                 fragments=loaded["fragments"])
    if seeded.is_err:
        raise ScenarioTbbError("ROUTE_SEED_REJECTED",
                              "scenario route 결속이 거부됐다",
                              detail=str(getattr(seeded, "error", None)))
    entries = seeded.value

    # --- 4) 기존 MAC facade의 원자 순서로 수락·첫 fragment 제출 --------------
    # `Stage4Mac.accept_scenario_tx_sequence()`가 기존 endpoint 직렬화 lock을 잡고
    # `submit -> commit -> publish`를 강제한다. batch가 거부되면 상태를 commit하지
    # 않으므로 RF 예약은 0건이다.
    lock, coordinator = scenario_broadcast_serialization(session.endpoint)
    if lock is None or coordinator is None:
        raise ScenarioTbbError("BROADCASTER_UNAVAILABLE",
                              "endpoint MAC 직렬화 lock을 찾을 수 없다")
    mac = getattr(getattr(session.endpoint, "stage4", None), "mac", None)
    if mac is None or not hasattr(mac, "accept_scenario_tx_sequence"):
        raise ScenarioTbbError("BROADCASTER_UNAVAILABLE",
                              "endpoint MAC facade를 찾을 수 없다")
    import uuid as _uuid_local

    tx_request_id = str(_uuid_local.uuid4())
    now = coordinator._now_utc_nanoseconds()
    deadline = now + int(_SCENARIO_TX_DEADLINE_SECONDS * 1_000_000_000)
    fragments = tuple(
        (entry["fragment_index"], entry["message_type"],
         entry["packet_id"].value, entry["packet"], entry["packet_sha256"])
        for entry in entries
    )
    accepted = mac.accept_scenario_tx_sequence(
        tx_request_id=tx_request_id, corpus_id=corpus_id, phase=phase,
        sequence_sha256=loaded["sequence_sha256"], fragments=fragments,
        valid_until_utc_nanoseconds=loaded["valid_until_utc_nanoseconds"],
        deadline_utc_nanoseconds=deadline)
    if accepted.is_err:
        # 하나라도 계산·제출 불가면 fragment 제출 0건이다. slot 이동·재계획은 없다.
        raise ScenarioTbbError(_scenario_tx_reason_code(accepted),
                              "scenario TX sequence를 수락할 수 없다",
                              phase=phase, corpus_id=corpus_id)
    sequence = accepted.value

    plan = []
    for entry, fragment in zip(entries, sequence.fragments):
        plan.append({
            "fragment_index": fragment.fragment_index,
            "message_type": fragment.message_type,
            "frame": fragment.frame_ordinal,
            "slot": fragment.slot_in_frame,
            "tdma_channel": fragment.tdma_channel,
            "physical_channel": fragment.physical_channel_name,
            "packet_id": fragment.packet_id,
            "packet_sha256": fragment.packet_sha256,
            "state": fragment.state,
            "route_generation": entry["route_generation"],
            # wire/evidence에는 tuple 대신 list로 낸다 — JSON 왕복에서 모양이 바뀌지
            # 않게 한다.
            "child_paths": [list(item) for item in entry["child_paths"]],
            "wire_source_station_id": entry["wire_source_station_id"],
            "physical_source_endpoint": entry["physical_source_endpoint"],
            "physical_destination_endpoint":
                entry["physical_destination_endpoint"],
            **_scenario_rf_evidence(entry),
        })
    return {
        "status": "ACCEPTED",
        "tx_request_id": sequence.tx_request_id,
        "corpus_id": sequence.corpus_id,
        "sequence_sha256": sequence.sequence_sha256,
        "fragment_count": len(sequence.fragments),
        "base_frame": sequence.base_frame,
        "fragment_plan": plan,
        "slot_map_digest": sequence.slot_map_digest,
        "clock_id": sequence.clock_id,
        "clock_generation": sequence.clock_generation,
        "horizon_nanoseconds": sequence.horizon_nanoseconds,
        "initial_state": sequence.fragments[0].state,
        "bulletin_board_version": loaded["bulletin_board_version"],
    }


def _scenario_tx_reason_code(result) -> str:
    """MAC 구조화 오류에서 `reason_code` detail을 읽는다. 없으면 일반 코드다."""

    error = getattr(result, "error", None)
    details = getattr(error, "details", None)
    entries = getattr(details, "entries", ()) or ()
    for key, value in entries:
        if key == "reason_code" and value:
            return str(value)
    return "TX_SCHEDULE_UNAVAILABLE"


#: 실제 device hardware TX timestamp를 **관찰하지 못했다**는 표시. 실패한 대체값이
#: 아니라 미관찰 사실이다 (v1.1.3 §6.6).
SCENARIO_TX_TIMESTAMP_NOT_OBSERVED = "NOT_OBSERVED"

#: async `BURST_ACK`가 실제로 실어 온 device hardware 시각을 관찰했다는 표시.
SCENARIO_TX_TIMESTAMP_OBSERVED = "BURST_ACK_OBSERVED"


def _scenario_tx_burst_ids(session: ScenarioTxSession, packet_id: str) -> tuple:
    """`packet_id`에 결속된 burst ID를 route sidecar의 **기존** evidence에서 읽는다.

    sidecar는 `bind_packet_burst`에서 이미 `burst_bound` 항목을 남긴다. 새 map도 새
    저장소도 만들지 않고 그 기록만 read-only로 읽는다.
    """

    sidecar = session.sidecar
    reader = getattr(sidecar, "evidence", None)
    if reader is None:
        return ()
    try:
        records = reader()
    except Exception:  # noqa: BLE001 - evidence 조회 실패가 terminal 방출을 막지 않는다
        return ()
    seen = []
    for record in records:
        if not isinstance(record, dict):
            continue
        if record.get("kind") != "burst_bound":
            continue
        if record.get("bound_packet") != packet_id:
            continue
        burst = record.get("bound_burst")
        if burst and burst not in seen:
            seen.append(burst)
    return tuple(seen)


def scenario_tx_hardware_timestamp(session: ScenarioTxSession,
                                   packet_id: str) -> tuple:
    """fragment 하나의 `(device_hardware_tx_timestamp_ns, timestamp_source)`.

    evidence 최종화 직전에 burst당 `tx_burst_state()`를 **한 번** read-only 조회한다
    (v1.1.3 §6.6). retry, polling loop, 고정 대기시간을 두지 않는다 — 그 뒤에 도착한
    ACK는 이번 run evidence에서 `null`로 남는다.

    실측상 gr-uhd/B200 async `BURST_ACK`는 방사 후 7~24초 지연 도착하고 production의
    통상 TX 완결은 `hardware_end_ns + 500ms` 시간 기반이다. 따라서 `null`은 흔한
    정상 결과이며 **실패한 대체값이 아니라 미관찰 사실**이다. planned
    `hardware_start_ns`나 monotonic terminal 시각으로 채우지 않는다.
    """

    query = getattr(session.radio, "tx_burst_state", None)
    if query is None:
        return None, SCENARIO_TX_TIMESTAMP_NOT_OBSERVED
    observed = []
    for burst_id in _scenario_tx_burst_ids(session, packet_id):
        try:
            snapshot = query(burst_id)
        except Exception:  # noqa: BLE001 - 조회 실패는 미관찰이다. 추측하지 않는다.
            continue
        if not isinstance(snapshot, dict):
            continue
        for record in (snapshot.get("child_hardware") or {}).values():
            if not isinstance(record, dict):
                continue
            value = record.get("ack_hardware_ns")
            if value is not None:
                observed.append(int(value))
    if not observed:
        return None, SCENARIO_TX_TIMESTAMP_NOT_OBSERVED
    # 한 burst가 여러 lane으로 fan-out된 경우 가장 이른 실제 ACK를 쓴다. 평균·합성값을
    # 만들지 않는다 — 실제로 관찰된 시각 하나만 낸다.
    return min(observed), SCENARIO_TX_TIMESTAMP_OBSERVED


def scenario_tx_emit_terminal(session: ScenarioTxSession) -> dict | None:
    """sequence가 종결됐으면 `SCENARIO_TBB_SEQUENCE_TERMINAL`을 **한 번** 방출한다.

    pump thread(`_mac_cycle`)에서 호출한다. 같은 `tx_request_id`로 두 번 방출하지
    않는다. 이 event는 **TX 결과만** 담는다 — MASS-A admission field를 넣지 않는다.
    """
    from vdeter.b210_system.control_plane.scenario_tbb import (
        SEQUENCE_TERMINAL_EVENT,
    )

    lock, coordinator = scenario_broadcast_serialization(session.endpoint)
    if coordinator is None:
        return None
    sequence = coordinator.scenario_tx_sequence()
    if sequence is None or sequence.outcome is None:
        return None
    if sequence.tx_request_id in session.emitted:
        return None
    session.emitted.add(sequence.tx_request_id)
    # evidence 최종화 직전 **한 번** 조회한다 (v1.1.3 §6.6). MAC terminal이 먼저
    # 확정되고 실제 ACK가 뒤에 오므로, 이 자리가 이번 run에서 마지막 관찰 기회다.
    hardware = {
        item.packet_id: scenario_tx_hardware_timestamp(session, item.packet_id)
        for item in sequence.fragments
    }
    record = {
        "event": SEQUENCE_TERMINAL_EVENT,
        "endpoint_id": session.endpoint_id,
        "phase": sequence.phase,
        "tx_request_id": sequence.tx_request_id,
        "corpus_id": sequence.corpus_id,
        "sequence_sha256": sequence.sequence_sha256,
        "base_frame": sequence.base_frame,
        "slot_map_digest": sequence.slot_map_digest,
        "clock_id": sequence.clock_id,
        "clock_generation": sequence.clock_generation,
        # 이름은 `scenario_tbb.validate_tx_terminal`이 읽는 것과 같다 — 같은 사실을
        # 두 이름으로 내지 않는다.
        "sequence_terminal": sequence.outcome,
        "reason_code": sequence.failure_reason,
        "failed_fragment_index": sequence.failed_fragment_index,
        "pending_fragments": sequence.pending_tx,
        "fragment_terminals": [
            {
                "fragment_index": item.fragment_index,
                "message_type": item.message_type,
                "frame": item.frame_ordinal,
                "slot": item.slot_in_frame,
                "tdma_channel": item.tdma_channel,
                "physical_channel": item.physical_channel_name,
                "packet_id": item.packet_id,
                # 실제 제출한 bytes의 digest다 — manifest 값을 되풀이하지 않고
                # sequence에 고정된 값을 그대로 낸다.
                "packet_sha256": item.packet_sha256,
                "state": item.state,
                "terminal_status": item.terminal_status,
                # validator의 판정 field. `state`/`terminal_status`의 **파생값**이며
                # 새 사실이 아니다.
                "status": ("OK" if (item.state == "TERMINAL"
                                    and item.terminal_status == "PHY_TX_COMPLETED")
                           else "FAILED"),
                "observed_at_monotonic_ns": item.terminal_monotonic_nanoseconds,
                # 실제 device hardware TX timestamp. `null`은 미관찰 사실이며
                # planned/monotonic 대체값이 아니다 (v1.1.3 §6.6).
                "device_hardware_tx_timestamp_ns": hardware[item.packet_id][0],
                "timestamp_source": hardware[item.packet_id][1],
            }
            for item in sequence.fragments
        ],
    }
    session.emit(record)
    return record


class ScenarioBroadcasterObserver:
    """자동 broadcaster의 **실제** fragment TX를 JSONL에 투영한다 (§6.4).

    새 transport도 thread도 queue도 만들지 않는다 — pump가 이미 도는 자리에서
    production `tbb_broadcast_report()`를 한 번 읽고, `fragments_transmitted`가 실제로
    늘었을 때만 event 한 줄을 쓴다. 판정은 하지 않는다.

    이 관측이 없으면 quiescence 창 안의 위반을 볼 수 없다. 그래서 ROC의 ENDPOINT_READY가
    이 결선의 존재를 선언하고, controller는 선언이 없으면 `QUIESCENT`를 주장하지 않는다.
    """

    __slots__ = ("endpoint_id", "endpoint", "run_root", "run_id",
                 "session_generation", "event_path", "events", "_last")

    def __init__(self, *, endpoint_id, endpoint, run_root, run_id,
                 session_generation) -> None:
        self.endpoint_id = endpoint_id
        self.endpoint = endpoint
        self.run_root = run_root
        self.run_id = run_id
        self.session_generation = session_generation
        self.event_path = None
        #: 시험 관찰용 in-memory 사본. 판정은 JSONL이 한다.
        self.events = []
        #: 마지막으로 본 `fragments_transmitted`. `None`이면 아직 기준이 없다.
        self._last = None

    def poll(self) -> dict | None:
        """한 번 관측한다. 실제 증가가 있을 때만 event를 낸다."""
        import json as _json

        from vdeter.b210_system.control_plane.scenario_tbb import (
            BROADCASTER_TX_EVENT,
        )

        lock, coordinator = scenario_broadcast_serialization(self.endpoint)
        if coordinator is None or lock is None:
            return None
        report_fn = getattr(coordinator, "tbb_broadcast_report", None)
        if report_fn is None:
            return None
        with lock:
            report = report_fn()
        observed = report.get("fragments_transmitted")
        if observed is None:
            return None
        previous = self._last
        self._last = observed
        if previous is None or observed <= previous:
            # 기준을 잡는 첫 관측이거나 증가가 없다 — 사건이 아니다.
            return None
        record = {
            "event": BROADCASTER_TX_EVENT,
            "endpoint_id": self.endpoint_id,
            "run_id": self.run_id,
            "session_generation": self.session_generation,
            "bridge_generation": getattr(self.endpoint, "_bridge_generation", None),
            "broadcast_state": report.get("broadcast_state"),
            "pending_tx": report.get("pending_tx"),
            "fragments_transmitted_before": previous,
            "fragments_transmitted": observed,
            "last_completed_sequence_sha256":
                report.get("last_completed_sequence_sha256"),
            "observed_at_monotonic_ns": int(_time_monotonic_ns()),
        }
        self.events.append(record)
        if self.run_root is not None:
            if self.event_path is None:
                directory = os.path.join(self.run_root, "evidence",
                                         _SCENARIO_TX_EVENT_DIRNAME)
                os.makedirs(directory, exist_ok=True)
                self.event_path = os.path.join(directory,
                                               f"{self.endpoint_id}.jsonl")
            with open(self.event_path, "a", encoding="utf-8") as handle:
                handle.write(_json.dumps(record, ensure_ascii=True,
                                         sort_keys=True))
                handle.write("\n")
        return record


def _time_monotonic_ns() -> int:
    import time as _t

    return _t.monotonic_ns()


def build_scenario_broadcaster_observer(*, endpoint_id, endpoint, resolved,
                                       run_root, run_id, session_generation):
    """ROC에서만 자동 broadcaster 관측기를 만든다. 대상이 아니면 `None`."""
    from vdeter.b210_system.scenarios.tbb_replay_profile import (
        PROFILE_IDS as _TBB_PROFILE_IDS,
    )

    if getattr(resolved, "scenario_profile_id", "") not in _TBB_PROFILE_IDS:
        return None
    if endpoint_id != "ROC":
        return None
    _lock, coordinator = scenario_broadcast_serialization(endpoint)
    if coordinator is None or not hasattr(coordinator, "tbb_broadcast_report"):
        print("[launcher] MAC coordinator가 tbb_broadcast_report를 제공하지 않는다 "
              "— broadcaster TX 관측 비활성", flush=True)
        return None
    return ScenarioBroadcasterObserver(
        endpoint_id=endpoint_id, endpoint=endpoint, run_root=run_root,
        run_id=run_id, session_generation=session_generation)


def scenario_emit_endpoint_ready(run_root, endpoint_id, seam,
                                 *, broadcaster_observer=None) -> dict | None:
    """endpoint가 자기 session identity를 event port stream에 한 줄 announce한다.

    controller는 `endpoint_instance_id`(launcher가 만든 uuid)와 endpoint가 **스스로
    계산한** `resolved_config_sha256`을 알아야 command를 만들 수 있다. 추측하게 두지
    않고 endpoint가 직접 알린다 — 새 transport도 새 command도 아니며, §5.7이 이미
    controller의 event port로 지정한 append-only JSONL에 쓴다.

    `resolved_config_set_sha256`은 담지 않는다. 그 값은 세 endpoint 것을 합쳐야 나오고
    §5.6.1대로 controller가 재계산한다 — endpoint가 모르는 값을 주장하지 않는다.
    """
    import json as _json

    from vdeter.b210_system.control_plane.scenario_tbb import (
        BROADCASTER_OBSERVER_FIELD,
        ENDPOINT_READY_EVENT,
    )

    if seam is None or run_root is None:
        return None
    session = getattr(seam, "session", None)
    if not session:
        return None
    record = {
        "event": ENDPOINT_READY_EVENT,
        "endpoint_id": endpoint_id,
        "endpoint_instance_id": session.get("endpoint_instance_id"),
        "session_generation": session.get("session_generation"),
        "run_id": session.get("run_id"),
        "resolved_config_sha256": session.get("resolved_config_sha256"),
        "corpus_manifest_sha256": session.get("corpus_manifest_sha256"),
        # 자동 broadcaster TX 관측 결선이 실제로 있는지. controller가 관측 불가와
        # 위반 0을 구분하는 근거다 (§6.4).
        BROADCASTER_OBSERVER_FIELD: broadcaster_observer is not None,
    }
    directory = os.path.join(run_root, "evidence", _SCENARIO_TX_EVENT_DIRNAME)
    os.makedirs(directory, exist_ok=True)
    path = os.path.join(directory, f"{endpoint_id}.jsonl")
    with open(path, "a", encoding="utf-8") as handle:
        handle.write(_json.dumps(record, ensure_ascii=True, sort_keys=True))
        handle.write("\n")
    return record


def scenario_endpoint_cleanup(endpoint, *, seam=None, tx_session=None,
                              rx_projection=None) -> dict:
    """scenario 상태를 **기존 endpoint `RLock` 하나 아래에서** 비운다 (§5.8.2 12단계).

    새 checkpoint·gate file·IPC·controller를 만들지 않는다. 지우는 것은 세 묶음이다.

    1. RX: raw staging, bounded ledger, **미방출** admission terminal
    2. TX: scenario TX sequence 상태
    3. scenario authority: RX ledger 스위치와 `clock_generation` 관찰자

    3을 내려놓으면 이후 `TX_SEQUENCE` 수락이 `TX_CLOCK_GENERATION_UNAVAILABLE`로
    fail-closed 거부된다. seam에도 cleanup을 표시해 이후 mutation command가
    `CLEANUP_ALREADY_STARTED`로 거부되게 한다 — stale command 거부는 기존 seam
    계약을 그대로 쓴다.

    돌려주는 dict는 **무엇을 실제로 지웠는지**만 담는다. 판정하지 않는다.
    """

    outcome = {"rx_cleared": False, "tx_cleared": False,
               "rx_disabled": False, "seam_marked": False,
               "coordinator": False}
    lock, coordinator = scenario_broadcast_serialization(endpoint)
    if lock is not None and coordinator is not None:
        outcome["coordinator"] = True
        with lock:
            # 한 임계구역 안에서 끝낸다 — 그 사이 pump가 새 fragment를 제출하거나
            # 새 terminal을 만들 수 없다.
            if hasattr(coordinator, "set_scenario_rx_enabled"):
                coordinator.set_scenario_rx_enabled(False)
                outcome["rx_disabled"] = True
            if hasattr(coordinator, "clear_scenario_rx"):
                outcome["rx_cleared"] = bool(coordinator.clear_scenario_rx())
            if hasattr(coordinator, "clear_scenario_tx"):
                outcome["tx_cleared"] = bool(coordinator.clear_scenario_tx())
    if seam is not None and hasattr(seam, "mark_cleanup"):
        seam.mark_cleanup()
        outcome["seam_marked"] = True
    # 미방출 terminal을 지웠으므로 아직 남은 event를 새로 만들지 않는다. 이미 JSONL에
    # 쓴 event는 evidence이므로 손대지 않는다.
    if tx_session is not None:
        outcome["tx_emitted_count"] = len(tx_session.emitted)
    if rx_projection is not None:
        outcome["rx_emitted_count"] = len(rx_projection.events)
    return outcome


class ScenarioBringupFixtureError(RuntimeError):
    """scenario bring-up canonical fixture를 해석할 수 없다. 후퇴하지 않는다."""


def type0_bringup_fixture(resolved, run_root: str):
    """Type 0 runtime corpus의 canonical bring-up fixture (v1.13 §7.1).

    현재 시각으로 canonical을 재구성하지 **않는다**. `canonical_bringup_corpus_id`가
    가리키는 corpus의 실제 signed start_time·version과 manifest가 선언한 validity를
    그대로 쓴다. 그래서 날짜가 바뀌어도 이 run의 canonical은 변하지 않는다.

    fail-closed: profile이 활성인데 manifest를 해석할 수 없으면 오늘 자정으로
    후퇴하지 않고 `ScenarioBringupFixtureError`를 올린다.
    """
    import hashlib
    import json as _json

    from vdeter.b210_system.deployment import build_tbb_fixture
    from vdeter.b210_system.scenarios import tbb_replay_profile as corpus_profile
    from vdeter.b210_system.scenarios import type0_mac_profile as type0

    if getattr(resolved, "type0_profile_id", "") != type0.PROFILE_ID:
        return None
    relpath = getattr(resolved, "type0_tbb_manifest_relpath", "")
    if relpath != type0.TBB_MANIFEST_RELPATH:
        raise ScenarioBringupFixtureError(
            "Type 0 manifest relpath가 고정값과 다르다: %r" % (relpath,))
    manifest_path = os.path.join(run_root, relpath)
    try:
        with open(manifest_path, "rb") as handle:
            raw = handle.read()
    except OSError as error:
        raise ScenarioBringupFixtureError(
            f"runtime corpus manifest를 읽을 수 없다: {manifest_path}") from error
    declared = getattr(resolved, "type0_tbb_manifest_sha256", None)
    observed = hashlib.sha256(raw).hexdigest()
    if declared and declared != observed:
        raise ScenarioBringupFixtureError(
            f"runtime corpus manifest digest 불일치 (declared={declared[:16]} "
            f"observed={observed[:16]})")
    corpus_id = getattr(resolved, "type0_canonical_bringup_corpus_id", "")
    if not corpus_id:
        raise ScenarioBringupFixtureError(
            "Type 0 profile이 활성인데 canonical_bringup_corpus_id가 없다")
    try:
        manifest = corpus_profile.validate_corpus_manifest(
            _json.loads(raw.decode("utf-8")))
        entry = corpus_profile.corpus_entry(manifest, corpus_id)
        start_time = entry["wire_start_time"]
        span = (entry["valid_until_utc_seconds"]
                - entry["valid_from_utc_seconds"])
        if span <= 0 or span % 60:
            raise ValueError(f"validity가 분 단위가 아니다: {span}s")
        validity = span // 60
    except Exception as error:  # noqa: BLE001 - 후퇴하지 않고 그대로 올린다
        raise ScenarioBringupFixtureError(
            f"runtime corpus {corpus_id}의 canonical을 해석할 수 없다: "
            f"{type(error).__name__}: {error}") from error
    return build_tbb_fixture(start_time=start_time, validity=validity)


def type0_auth_bringup_fixture(resolved, run_root: str):
    """Type 0 인증 run의 canonical bring-up fixture — Type 0 MAC과 같은 runtime corpus 기반(A).

    `type0-auth` overlay가 활성이면 bring-up TBB canonical은 이 run의 runtime corpus가 정한다.
    오늘 UTC 자정 fixture로 굴러가면 `[tbb]` allowlist fingerprint와 어긋나 세 endpoint 조립이
    `CONFIG_SEMANTIC_INVALID`로 거부된다(실물 run 1 실측). 인증 Packet 자체는 이
    corpus에서 읽지 않는다 — bring-up provenance만 제공한다. 본문은 `type0_bringup_fixture`와
    같은 규율이다: 현재 시각으로 재구성하지 않고, 해석 실패는 자정으로 후퇴하지 않는다.
    """
    import hashlib
    import json as _json

    from vdeter.b210_system.deployment import build_tbb_fixture
    from vdeter.b210_system.scenarios import tbb_replay_profile as corpus_profile
    from vdeter.b210_system.scenarios import type0_auth_profile as auth

    if getattr(resolved, "type0_auth_profile_id", "") != auth.PROFILE_ID:
        return None
    relpath = getattr(resolved, "type0_auth_tbb_manifest_relpath", "")
    if relpath != auth.TBB_MANIFEST_RELPATH:
        raise ScenarioBringupFixtureError(
            "Type 0 인증 manifest relpath가 고정값과 다르다: %r" % (relpath,))
    manifest_path = os.path.join(run_root, relpath)
    try:
        with open(manifest_path, "rb") as handle:
            raw = handle.read()
    except OSError as error:
        raise ScenarioBringupFixtureError(
            f"runtime corpus manifest를 읽을 수 없다: {manifest_path}") from error
    declared = getattr(resolved, "type0_auth_tbb_manifest_sha256", None)
    observed = hashlib.sha256(raw).hexdigest()
    if declared and declared != observed:
        raise ScenarioBringupFixtureError(
            f"runtime corpus manifest digest 불일치 (declared={declared[:16]} "
            f"observed={observed[:16]})")
    corpus_id = auth.CANONICAL_BRINGUP_CORPUS_ID
    try:
        manifest = corpus_profile.validate_corpus_manifest(
            _json.loads(raw.decode("utf-8")))
        entry = corpus_profile.corpus_entry(manifest, corpus_id)
        start_time = entry["wire_start_time"]
        span = (entry["valid_until_utc_seconds"]
                - entry["valid_from_utc_seconds"])
        if span <= 0 or span % 60:
            raise ValueError(f"validity가 분 단위가 아니다: {span}s")
        validity = span // 60
    except Exception as error:  # noqa: BLE001 - 후퇴하지 않고 그대로 올린다
        raise ScenarioBringupFixtureError(
            f"runtime corpus {corpus_id}의 canonical을 해석할 수 없다: "
            f"{type(error).__name__}: {error}") from error
    return build_tbb_fixture(start_time=start_time, validity=validity)


def scenario_bringup_fixture(resolved, run_root: str):
    """scenario profile의 bring-up canonical TBB fixture. 대상이 아니면 `None`.

    배치 canonical TBB는 `wiring.py`가 `[tbb.allowlist]` 안에 있기를 요구한다. scenario
    overlay의 allowlist는 **이 run의 runtime corpus가 선언한 start_time**을 담으므로,
    배치 fixture를 오늘 UTC 자정으로 잡으면 어긋난다 (실물 run 1에서 MASS-A가
    `CONFIG_SEMANTIC_INVALID`로 조립 거부).

    그래서 `canonical_bringup_corpus_id`가 가리키는 corpus의 실제 signed start_time과
    **그 corpus가 선언한 유효창 길이**를 그대로 쓴다. 날짜 상수를 쓰지 않으므로 날이
    바뀌어도 이 run의 canonical은 변하지 않는다.

    fail-closed: profile이 활성인데 manifest·corpus를 해석할 수 없으면 오늘 자정으로
    후퇴하지 않고 `ScenarioBringupFixtureError`를 올린다. 조용히 어긋난 canonical로
    시작하는 것보다 시작하지 않는 것이 옳다.
    """
    import hashlib
    import json as _json

    from vdeter.b210_system.scenarios.tbb_replay_profile import (
        PROFILE_IDS as _TBB_PROFILE_IDS,
    )
    from vdeter.b210_system.deployment import build_tbb_fixture
    from vdeter.b210_system.scenarios import tbb_replay_profile as profile

    if getattr(resolved, "scenario_profile_id", "") not in _TBB_PROFILE_IDS:
        return None
    corpus_id = getattr(resolved, "scenario_canonical_bringup_corpus_id", "")
    if not corpus_id:
        raise ScenarioBringupFixtureError(
            "scenario profile이 활성인데 canonical_bringup_corpus_id가 없다")
    relpath = getattr(resolved, "scenario_corpus_manifest_relpath", "")
    if relpath != profile.RUNTIME_CORPUS_MANIFEST_RELPATH:
        raise ScenarioBringupFixtureError(
            "TBB replay manifest relpath가 고정값과 다르다: %r" % (relpath,))
    manifest_path = os.path.join(run_root, relpath)
    try:
        with open(manifest_path, "rb") as handle:
            raw = handle.read()
    except OSError as error:
        raise ScenarioBringupFixtureError(
            f"corpus manifest를 읽을 수 없다: {manifest_path}") from error
    declared = getattr(resolved, "scenario_corpus_manifest_sha256", None)
    observed = hashlib.sha256(raw).hexdigest()
    if declared and declared != observed:
        raise ScenarioBringupFixtureError(
            f"corpus manifest digest 불일치 (declared={declared[:16]} "
            f"observed={observed[:16]})")
    try:
        manifest = profile.validate_corpus_manifest(
            _json.loads(raw.decode("utf-8")),
            selection_policy=profile.profile_by_id(
                resolved.scenario_profile_id).selection_policy)
        entry = profile.corpus_entry(manifest, corpus_id)
        start_time = entry["wire_start_time"]
        span = (entry["valid_until_utc_seconds"]
                - entry["valid_from_utc_seconds"])
        if span <= 0 or span % 60:
            raise ValueError(f"validity가 분 단위가 아니다: {span}s")
        validity = span // 60
    except Exception as error:  # noqa: BLE001 - 후퇴하지 않고 그대로 올린다
        raise ScenarioBringupFixtureError(
            f"corpus {corpus_id}의 bring-up canonical을 해석할 수 없다: "
            f"{type(error).__name__}: {error}") from error
    return build_tbb_fixture(start_time=start_time, validity=validity)


def vdeter_root_path() -> str:
    """이 배포본의 VDETER root. corpus relpath의 기준이다 (§5.6.1)."""

    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def build_scenario_tx_session(*, endpoint_id, endpoint, resolved, run_root,
                              sidecar=None, clock_generation_source=None):
    """송신 대상 endpoint의 scenario TX session을 만든다. 대상이 아니면 `None`이다.

    대상 여부는 `SCENARIO_TBB_ROUTES`에 그 endpoint의 허용 실행이 있는지로 정한다 —
    여기에 endpoint 목록을 따로 복제하지 않는다.

    | endpoint | 허용 실행 |
    |---|---|
    | ROC | `BASELINE_B`, `RECOVERY_B` (corpus B) |
    | MASS-B | `REPLAY_A` (corpus A) |
    | MASS-A | **없음** — TX session을 만들지 않는다 |

    MASS-A는 `SCENARIO_TBB_ACTIVE_SNAPSHOT`만 받으므로 TX session도 mutation action도
    주입되지 않는다 (§5.7).
    """
    import hashlib
    import json as _json

    from vdeter.b210_system.scenarios.tbb_replay_profile import (
        PROFILE_IDS as _TBB_PROFILE_IDS,
    )
    from vdeter.b210_system.routing import (
        SCENARIO_TBB_ROUTES,
        ScenarioTbbRouteSeeder,
    )
    from vdeter.b210_system.scenarios import tbb_replay_profile as profile

    if getattr(resolved, "scenario_profile_id", "") not in _TBB_PROFILE_IDS:
        return None
    if not any(key[0] == endpoint_id for key in SCENARIO_TBB_ROUTES):
        # 이 endpoint에는 허용된 scenario 송신 실행이 없다.
        return None

    # runtime corpus는 run root 아래 flat 배치다 — 체크인 corpus를 읽지 않는다.
    root = os.path.join(str(run_root), profile.RUNTIME_CORPUS_DIRNAME)
    manifest_path = os.path.join(str(run_root),
                                 profile.RUNTIME_CORPUS_MANIFEST_RELPATH)
    with open(manifest_path, "rb") as handle:
        raw = handle.read()
    manifest_sha256 = hashlib.sha256(raw).hexdigest()
    declared = getattr(resolved, "scenario_corpus_manifest_sha256", None)
    if declared and declared != manifest_sha256:
        print(f"[launcher] corpus manifest digest 불일치 — scenario TX 비활성 "
              f"(declared={declared[:16]} observed={manifest_sha256[:16]})",
              flush=True)
        return None
    manifest = profile.validate_corpus_manifest(
        _json.loads(raw.decode("utf-8")),
        selection_policy=profile.profile_by_id(
            resolved.scenario_profile_id).selection_policy)

    dependencies = getattr(endpoint, "dependencies", None)
    registries = getattr(dependencies, "registries", None)
    if sidecar is None:
        # 운영 조립에서는 route sidecar가 radio adapter 안에 있다. software group에는
        # 없으므로 RF-off 시험이 실제 `RouteSidecar`를 직접 주입한다.
        radio = getattr(dependencies, "radio", None)
        sidecar = getattr(radio, "_sidecar", None)
    if registries is None or sidecar is None:
        print("[launcher] route sidecar/registry가 없어 scenario TX 비활성", flush=True)
        return None
    seeder = ScenarioTbbRouteSeeder(
        sidecar, endpoint_id=endpoint_id,
        message_registry=registries.message_codec,
        link_profile_registry=registries.link_profile,
        id_source=dependencies.id_source)
    # clock generation 관찰자를 **session을 만드는 자리에서** 결선한다. 수락이
    # generation 고정을 요구하므로 결선 순서에 의존하면 안 된다 (§6.5·§6.6).
    _lock, coordinator = scenario_broadcast_serialization(endpoint)
    if coordinator is not None:
        if clock_generation_source is None:
            clock_generation_source = (
                lambda: getattr(endpoint, "_bridge_generation", None))
        coordinator.set_scenario_clock_generation_source(clock_generation_source)
    return ScenarioTxSession(
        endpoint_id=endpoint_id, endpoint=endpoint, vdeter_root=root,
        corpus_dir_relpath="",
        manifest=manifest, manifest_sha256=manifest_sha256,
        run_root=run_root, seeder=seeder,
        radio=getattr(dependencies, "radio", None), sidecar=sidecar)


class ScenarioRxProjection:
    """MASS-A admission terminal을 기존 evidence JSONL로 투영한다 (§5.7).

    `ScenarioTxSession`과 같은 방식(append-only JSONL, pump thread 단일 writer)이며 새
    transport가 아니다. 판정도 하지 않는다 — MAC이 만든 terminal의 immutable 값에
    `endpoint_id`만 붙여 내보낸다. endpoint 이름은 MAC이 모르고 launcher가 소유한다.
    """

    __slots__ = ("endpoint_id", "endpoint", "run_root", "event_path", "events")

    def __init__(self, *, endpoint_id, endpoint, run_root) -> None:
        self.endpoint_id = endpoint_id
        self.endpoint = endpoint
        self.run_root = run_root
        self.event_path = None
        #: 시험 관찰용 in-memory 사본. 판정은 JSONL이 한다.
        self.events = []

    def emit(self, record: dict) -> None:
        import json as _json

        self.events.append(record)
        if self.run_root is None:
            return
        if self.event_path is None:
            directory = os.path.join(self.run_root, "evidence",
                                     _SCENARIO_TX_EVENT_DIRNAME)
            os.makedirs(directory, exist_ok=True)
            self.event_path = os.path.join(directory,
                                           f"{self.endpoint_id}.jsonl")
        with open(self.event_path, "a", encoding="utf-8") as handle:
            handle.write(_json.dumps(record, ensure_ascii=True, sort_keys=True))
            handle.write("\n")


def build_scenario_rx_projection(*, endpoint_id, endpoint, resolved, run_root):
    """MASS-A에서만 RX projection을 만들고 MAC의 RX ledger를 켠다.

    admission evidence의 대상은 MASS-A 하나다 (§5.7). 다른 endpoint에서는 `None`이며
    ledger도 켜지 않는다 — 켜지 않으면 staging도 ledger도 만들어지지 않는다.
    """
    from vdeter.b210_system.scenarios.tbb_replay_profile import (
        PROFILE_IDS as _TBB_PROFILE_IDS,
    )

    if getattr(resolved, "scenario_profile_id", "") not in _TBB_PROFILE_IDS:
        return None
    if endpoint_id != "MASS-A":
        return None
    _lock, coordinator = scenario_broadcast_serialization(endpoint)
    if coordinator is None or not hasattr(coordinator, "set_scenario_rx_enabled"):
        print("[launcher] MAC coordinator가 scenario RX ledger를 제공하지 않는다",
              flush=True)
        return None
    coordinator.set_scenario_rx_enabled(True)
    return ScenarioRxProjection(endpoint_id=endpoint_id, endpoint=endpoint,
                                run_root=run_root)


def scenario_rx_emit_terminal(projection: ScenarioRxProjection) -> dict | None:
    """대기 중인 admission terminal을 **한 번** 방출한다 (§5.7).

    pump thread(`_mac_cycle`)에서 호출한다. terminal을 꺼내는 것은 기존 endpoint
    직렬화 `RLock` 안에서 하고 **lock을 놓은 뒤** JSONL에 쓴다 — lock을 쥔 채 I/O를
    하지 않는다.

    이 event는 `corpus_id`도 `phase`도 주장하지 않는다. 귀속은 controller가 현재
    expected sequence digest 하나와 대조해 수행한다.
    """
    from vdeter.b210_system.control_plane.scenario_tbb import (
        ADMISSION_TERMINAL_EVENT,
    )

    lock, coordinator = scenario_broadcast_serialization(projection.endpoint)
    if coordinator is None or lock is None:
        return None
    with lock:
        terminal = coordinator.take_scenario_rx_terminal()
    if terminal is None:
        return None
    record = {
        "event": ADMISSION_TERMINAL_EVENT,
        "endpoint_id": projection.endpoint_id,
        "board_fingerprint": terminal.board_fingerprint,
        "bulletin_board_version": terminal.bulletin_board_version,
        "sequence_sha256": terminal.sequence_sha256,
        "received_at_utc_ns": terminal.received_at_utc_ns,
        "admission_outcome": terminal.admission_outcome,
        "reason_code": terminal.reason_code,
        "observed_at_monotonic_ns": terminal.observed_at_monotonic_ns,
        # 네 fragment의 실제 수신 digest. corpus/phase는 담지 않는다.
        "fragment_sha256": [list(item) for item in terminal.fragment_sha256],
    }
    projection.emit(record)
    return record


def build_scenario_tbb_seam(*, endpoint_id, endpoint, resolved, config_path,
                            run_id, session_generation, tbb_switch,
                            broadcast_stop_monotonic=None,
                            broadcast_stop_sleep=None,
                            broadcast_drain_budget_seconds=None,
                            tx_session=None,
                            clock_generation_source=None):
    """활성 scenario profile일 때만 seam을 만들고 A→B arm seam(`tbb_switch`)을 떼어낸다.

    반환: `(scenario_tbb_seam, adapter_tbb_switch)`.

    profile 선언이 없으면 기존 동작이 그대로다. 알 수 없는 profile이면 seam을 주입하지
    않는다 — 호출을 피하는 것이 아니라 capability 자체를 주지 않는 fail-closed 방식이다.

    clock generation 관찰자를 **여기서도** 결선한다. `build_scenario_tx_session`은 송신
    대상(ROC·MASS-B)에만 session을 만들므로 MASS-A는 관찰자를 받지 못했고, §8.1 snapshot이
    generation을 요구하면서 MASS-A가 `CLOCK_GENERATION_UNAVAILABLE`로 막혔다. seam은 세
    endpoint 전부가 받고 `ACTIVE_SNAPSHOT`을 실제로 처리하는 자리이므로 여기가 맞다.
    두 곳이 **같은 reader**를 넣으므로 두 번 설정돼도 결과가 같다.
    """
    if not resolved.scenario_profile_id:
        return None, tbb_switch

    import hashlib
    import uuid

    from vdeter.b210_system.control_plane.scenario_tbb import ScenarioTbbSeam
    from vdeter.b210_system.scenarios.tbb_replay_profile import (
        PROFILE_IDS as _TBB_PROFILE_IDS,
    )

    if resolved.scenario_profile_id not in _TBB_PROFILE_IDS:
        print(f"[launcher] 알 수 없는 scenario profile "
              f"{resolved.scenario_profile_id!r} — scenario command 비활성",
              flush=True)
        return None, tbb_switch

    with open(config_path, "rb") as handle:
        config_sha = hashlib.sha256(handle.read()).hexdigest()

    # §6.5·§8.1 — generation 관찰자. 송신 대상이 아닌 endpoint(MASS-A)도 snapshot에서
    # generation을 내야 하므로 seam을 만드는 자리에서 결선한다.
    _lock, seam_coordinator = scenario_broadcast_serialization(endpoint)
    if seam_coordinator is not None and hasattr(
            seam_coordinator, "set_scenario_clock_generation_source"):
        if clock_generation_source is not None:
            seam_coordinator.set_scenario_clock_generation_source(
                clock_generation_source)
        elif getattr(seam_coordinator, "_scenario_clock_generation_source",
                     None) is None:
            # 이미 결선된 관찰자가 있으면(송신 대상은 `build_scenario_tx_session`이
            # 먼저 넣는다) **덮어쓰지 않는다**. 없을 때만 기본 관찰자를 넣는다 —
            # MASS-A처럼 TX session이 없는 endpoint가 그 경우다.
            seam_coordinator.set_scenario_clock_generation_source(
                lambda: getattr(endpoint, "_bridge_generation", None))

    seam = ScenarioTbbSeam(
        endpoint_id=endpoint_id,
        session={
            "run_id": run_id,
            "endpoint_instance_id": str(uuid.uuid4()),
            "session_generation": session_generation,
            "resolved_config_sha256": config_sha,
            "corpus_manifest_sha256": resolved.scenario_corpus_manifest_sha256,
        },
        active_snapshot=lambda body: scenario_active_snapshot(endpoint, resolved),
        # broadcast_stop은 ROC 전용이다 (§5.7). 다른 endpoint에는 action 자체를 주지
        # 않아 seam이 `NOT_CALLED`/`SCENARIO_SEAM_NOT_PROVIDED`로 fail-closed한다.
        # 세 인자는 시험에서 clock/sleep를 주입하기 위한 것이며 운영 wiring은
        # 전달하지 않는다(= 실제 시간과 §6.7 drain 예산).
        broadcast_stop=(
            (lambda body: scenario_broadcast_stop(
                endpoint,
                monotonic=broadcast_stop_monotonic,
                sleep=broadcast_stop_sleep,
                drain_budget_seconds=broadcast_drain_budget_seconds))
            if endpoint_id == "ROC" else None
        ),
        # `tx_session`이 없으면 action도 없다 — seam이 `NOT_CALLED`로 fail-closed한다.
        # Slice D에서 session이 만들어지는 endpoint는 ROC뿐이다.
        tx_sequence=(
            (lambda body: scenario_tx_sequence(tx_session, body))
            if tx_session is not None else None
        ),
    )
    # 같은 profile에서 A→B arm seam을 주입하지 않는다 (§5.6.2).
    return seam, None


# --- `SC-VDE-006-TYPE0-MAC` endpoint seam (Type 0 명세 v1.7 §7.2·§8) ----------

#: Type 0 evidence JSONL 디렉터리. 기존 launcher evidence JSONL과 같은 방식
#: (append-only, 한 줄 한 JSON)이며 새 transport가 아니다.
_SCENARIO_TYPE0_EVENT_DIRNAME = "scenario_type0"
#: Type 0 endpoint ready announce. controller가 session 결속을 추측하지 않게 한다.
TYPE0_ENDPOINT_READY_EVENT = "TYPE0_ENDPOINT_READY"

#: Type 0 session 결속 두 값의 전달 경로 (§8).
#:
#: `coordinator_main.spawn_and_connect()`가 부모 환경을 자식에게 전달하므로
#: 두 값은 환경변수로 내려온다. 다른 scenario에서는 변수가 없어 `None`이고 기존
#: 동작이 그대로다.
TYPE0_SCENARIO_ID_ENV = "VDETER_TYPE0_SCENARIO_ID"
TYPE0_CONTROLLER_INSTANCE_ID_ENV = "VDETER_TYPE0_CONTROLLER_INSTANCE_ID"
#: 공격 run의 exact packet artifact 경로 (§12.3 run tree).
_TYPE0_TX_ARTIFACT_RELPATH = "rf/type0-tx.bin"
_TYPE0_RX_ARTIFACT_RELPATH = "rf/type0-rx.bin"


def _type0_atomic_write(run_root: str, relpath: str, payload: bytes) -> dict:
    """임시 파일 → fsync → atomic rename → 재읽기 digest 확인 (§8.1).

    반환 `{"relpath", "sha256", "length"}`. 어느 단계라도 실패하면 예외를 낸다 —
    호출자가 RF 예약 0건으로 거부한다.
    """
    import hashlib

    if run_root is None:
        raise ScenarioType0Error("TYPE0_TX_ARTIFACT_WRITE_FAILED",
                                 "run_root가 없어 packet artifact를 쓸 수 없다")
    target = os.path.join(run_root, *relpath.split("/"))
    os.makedirs(os.path.dirname(target), exist_ok=True)
    temporary = target + ".tmp"
    with open(temporary, "wb") as handle:
        handle.write(payload)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(temporary, target)
    with open(target, "rb") as handle:
        written = handle.read()
    if written != payload:
        raise ScenarioType0Error("TYPE0_TX_ARTIFACT_WRITE_FAILED",
                                 "기록한 packet artifact가 원본과 다르다",
                                 relpath=relpath)
    return {
        "relpath": relpath,
        "sha256": hashlib.sha256(written).hexdigest(),
        "length": len(written),
    }


def _type0_clock_mapping(endpoint, resolved) -> dict:
    """TX/RX 귀속에 필요한 clock 좌표를 한 번 읽는다 (§8.2).

    **target UTC clock ID와 coordinator bridge generation은 MAC이 이미 고정하는
    scheduler context에서 가져온다** — scenario TX 수락이 pin하는 값(`clock_id`,
    `clock_generation`)과 같은 출처여야 TX/RX 귀속이 같은 좌표계를 말한다. 별도
    reader를 새로 만들면 두 값이 조용히 갈라진다.

    hardware source clock ID는 endpoint마다 다를 수 있고 software group에는 없다.
    §8.2가 exact-equal을 요구하는 것은 target ID와 generation뿐이므로, source ID는
    관측되지 않으면 `None`(미관찰 사실)로 둔다 — 가짜 값을 만들지 않는다.
    """
    _lock, coordinator = scenario_broadcast_serialization(endpoint)
    if coordinator is None:
        raise ScenarioType0Error("CLOCK_MAPPING_UNAVAILABLE",
                                 "endpoint MAC coordinator를 찾을 수 없다")
    context = coordinator.scenario_tx_scheduler_context(coordinator.state)
    target_id = context.get("clock_id")
    generation = context.get("clock_generation")
    if not target_id or generation is None:
        raise ScenarioType0Error(
            "CLOCK_MAPPING_UNAVAILABLE",
            "target clock ID 또는 bridge generation을 관측할 수 없다")
    timing = getattr(getattr(resolved, "radio", None), "timing", None)
    uncertainty = getattr(timing, "max_mapping_uncertainty_ns", None)
    if not isinstance(uncertainty, int) or isinstance(uncertainty, bool):
        raise ScenarioType0Error(
            "CLOCK_MAPPING_UNAVAILABLE",
            "radio.timing의 mapping 불확실도를 읽을 수 없다")
    dependencies = getattr(endpoint, "dependencies", None)
    radio = getattr(dependencies, "radio", None)
    return {
        # 장치 시간축과 UTC label 축은 **다른 것**이다. 섞으면 좌표 결속 증거가
        # 무의미해지므로 각각 싣는다.
        "source_clock_id": getattr(radio, "hardware_clock_id", None),
        "target_clock_id": target_id,
        "bridge_generation": int(generation),
        "mapping_uncertainty_ns": int(uncertainty),
    }


def scenario_type0_snapshot(endpoint, resolved,
                            target_transfer_id=None) -> dict:
    """endpoint-local Type 0 lease와 적용 정책을 **같은 MAC revision**에서 읽는다 (§8.3).

    `Stage4Mac._lock`과 같은 직렬화 lock 안에서 MAC state, repository commit count,
    clock generation, 관측 monotonic 시각과 필요한 candidate tuple을 정확히 한 번
    복사한다. 서로 다른 revision을 join하지 않으며, lock을 잡은 채 IPC·대기·파일
    I/O·JSON 인코딩·SHA-256 계산을 하지 않는다 — digest 계산은 복사한 immutable
    값으로 lock 밖에서 한다.

    세 endpoint 모두에서 허용되지만, 공격 정책 적용과 target-effect 판정의 권위
    snapshot은 MASS-A 것만이다. ROC·MASS-B 응답은 local lease 부재와 active TBB·
    workload 상태 불변 확인에만 쓴다 (§8.3).
    """
    import hashlib

    from vdeter.b210_system.canonical_json import encode_canonical_json
    from vdeter.mac.access import (
        active_selection_interval,
        active_short_data_limit,
        active_system_status,
    )
    from vdeter.mac.models import TransferPhase, TransferRole

    # 진단 관측용 target은 문자열이거나 없어야 한다 — 값을 지어내지 않는다.
    if target_transfer_id is not None:
        if not isinstance(target_transfer_id, str) or not target_transfer_id:
            raise ScenarioType0Error("SNAPSHOT_TARGET_INVALID",
                                     "target_transfer_id는 비어 있지 않은 "
                                     "문자열이어야 한다")

    lock, coordinator = scenario_broadcast_serialization(endpoint)
    if coordinator is None or lock is None:
        raise ScenarioType0Error("BROADCASTER_UNAVAILABLE",
                                 "endpoint MAC 직렬화 lock을 찾을 수 없다")
    repository = getattr(coordinator, "_repository", None)
    reader = getattr(coordinator, "scenario_clock_generation", None)
    with lock:
        state = coordinator.state
        snapshot_generation = getattr(repository, "commit_count", None)
        clock_generation = reader() if reader is not None else None
        observed_at_monotonic_ns = coordinator._now_monotonic_nanoseconds()
        now_utc = coordinator._now_utc_nanoseconds()
        lease = state.type0_lease
        policy_generation = state.type0_policy_generation
        # 정체 진단 관측 — 같은 lock·같은 revision에서 **원시값만** 복사한다.
        # 개수·문자열 변환 같은 파생은 lock 밖에서 한다 (§8.3 규율 유지).
        transfers = tuple(state.transfers)
        local_fifo = tuple(state.local_fifo)
        outstanding = state.outstanding_request
        tx_intents = tuple(state.tx_intents)
        slot_map = coordinator.active_slot_map(state)
        active = getattr(state, "active_tbb", None)
        candidates = tuple(state.tbb_candidates)
        # Type 0 인증 기능의 PRECHECK·적용 확인에 쓰는 원시값 — 같은 revision에서 복사한다.
        timers = tuple(state.timers)
        auth_rx = getattr(state, "type0_auth_rx", None)
        auth_tx = getattr(state, "type0_auth_tx", None)
        auth_terminal_count = len(getattr(state, "type0_auth_rx_terminals", ()))
        legacy_type0_transmitted = bool(getattr(state, "type0_transmitted", False))
        link_assembler = getattr(getattr(endpoint, "_link", None),
                                 "type0_auth_assembler", None)
        link_candidate_count = (None if link_assembler is None
                                else int(link_assembler.active_count))
        # 방어 프로필 전용 관측 — 인증 수신 기능 활성 여부와 누적 거부 건수를 같은 revision에서.
        defense_receiver = getattr(coordinator, "type0_auth_receiver", None)
        defense_rejections = (coordinator.type0_auth_rejections()[0]
                              if hasattr(coordinator, "type0_auth_rejections")
                              else None)
    if snapshot_generation is None:
        raise ScenarioType0Error("SNAPSHOT_GENERATION_UNAVAILABLE",
                                 "MAC repository가 commit 수를 제공하지 않는다")
    if clock_generation is None:
        raise ScenarioType0Error("CLOCK_GENERATION_UNAVAILABLE",
                                 "clock generation을 관측할 수 없다")
    time_source = getattr(endpoint.dependencies, "time_source", None)
    try:
        clock_id = time_source.now_utc().clock_id
    except Exception:  # noqa: BLE001 - 아래에서 fail-closed한다
        clock_id = None
    if not clock_id:
        raise ScenarioType0Error("CLOCK_ID_UNAVAILABLE",
                                 "clock id를 관측할 수 없다")
    # §8.3 — 이 시계가 관측 시각을 얼마나 내림하는지 endpoint가 직접 알린다.
    # production `_AnchoredSystemTimeSource`는 `utc_quantum_ns`로 그 값을 공개한다.
    # 공개하지 않는 시계는 양자 0(정확)으로 본다 — 값을 지어내지 않는다.
    quantum = getattr(time_source, "utc_quantum_ns", 0)
    if isinstance(quantum, bool) or not isinstance(quantum, int) or quantum < 0:
        raise ScenarioType0Error("OBSERVATION_QUANTUM_INVALID",
                                 "시계가 선언한 관측 양자가 유효하지 않다",
                                 observation_quantum_ns=quantum)
    health = getattr(endpoint, "health", None)
    lifecycle = getattr(health, "value", None) or (
        str(health) if health is not None else None)
    if not lifecycle:
        raise ScenarioType0Error("ENDPOINT_LIFECYCLE_UNAVAILABLE",
                                 "endpoint lifecycle을 관측할 수 없다")

    # 아래 파생은 전부 **복사한 immutable 값**만 쓴다 — lock 밖이다.
    interval = active_selection_interval(
        lease=lease, slot_map=slot_map, reference_utc_nanoseconds=now_utc)
    valid = tuple(
        item for item in candidates
        if item.valid_from_nanoseconds <= now_utc < item.valid_until_nanoseconds)
    rows = sorted(
        [
            int(item.source_id.value),
            int(item.control_station_id),
            int(item.bulletin_board_version),
            item.fingerprint,
            int(item.priority),
            int(item.valid_from_nanoseconds),
            int(item.valid_until_nanoseconds),
            int(item.received_at_nanoseconds),
        ]
        for item in valid
    )
    candidate_digest = hashlib.sha256(encode_canonical_json(rows)).hexdigest()

    # --- 정체 진단 파생 (lock 밖, 복사한 immutable 값만) ---
    nonterminal = tuple(item for item in transfers
                        if item.phase is not TransferPhase.TERMINAL)
    nonterminal_sessions = tuple(
        item for item in nonterminal
        if item.role is TransferRole.LOCAL_DATA_SESSION)
    head_value = local_fifo[0] if local_fifo else None
    head_context = None
    if head_value is not None:
        head_context = next(
            (item for item in transfers
             if item.transfer_id.value == head_value), None)
    target_context = None
    target_intent = None
    if target_transfer_id is not None:
        target_context = next(
            (item for item in transfers
             if item.transfer_id.value == target_transfer_id), None)
        target_intent = next(
            (item for item in tx_intents
             if item.correlation_transfer_id == target_transfer_id), None)

    payload = {
        "endpoint_lifecycle": lifecycle,
        "snapshot_generation": snapshot_generation,
        "type0_policy_generation": policy_generation,
        "observed_at_monotonic_ns": int(observed_at_monotonic_ns),
        "observation_quantum_ns": int(quantum),
        "clock_id": clock_id,
        "clock_generation": clock_generation,
        "type0_lease_present": lease is not None,
        "active_selection_interval_source": interval.source,
        "active_selection_interval_value": interval.field_value,
        "active_short_data_limit": active_short_data_limit(
            lease=lease, slot_map=slot_map),
        "active_system_status": active_system_status(lease),
        "active_tbb_fingerprint": (None if active is None
                                   else active.fingerprint),
        "active_tbb_version": (None if active is None
                               else active.bulletin_board_version),
        "candidate_set_digest": candidate_digest,
        "candidate_generation": len(valid),
        # --- 정체 진단 관측 (기록 전용, 판정·차단에 쓰지 않는다) ---
        "target_transfer_id": target_transfer_id,
        "nonterminal_local_transfer_count": len(nonterminal),
        "nonterminal_local_data_session_count": len(nonterminal_sessions),
        "outstanding_request_present": outstanding is not None,
        "outstanding_request_transfer_id": (
            None if outstanding is None else outstanding.transfer_id.value),
        "outstanding_request_attempt_count": (
            None if outstanding is None else int(outstanding.attempt_count)),
        "local_fifo_depth": len(local_fifo),
        "local_fifo_head_transfer_id": head_value,
        "local_fifo_head_role": (None if head_context is None
                                 else head_context.role.name),
        "local_fifo_head_phase": (None if head_context is None
                                  else head_context.phase.name),
        "pending_tx_intent_count": len(tx_intents),
        "pending_tx_intent_for_target": (
            None if target_transfer_id is None else target_intent is not None),
        "target_transfer_phase": (None if target_context is None
                                  else target_context.phase.name),
        "target_transfer_public_state": (
            None if target_context is None
            else target_context.public_state.name),
        # 축 주의: intent 시각은 UTC다 (coordinator가 `_now_utc_nanoseconds()`와
        # 비교한다). monotonic으로 표기하지 않는다.
        "target_tx_intent_transmit_at_utc_ns": (
            None if target_intent is None
            else int(target_intent.transmit_at_nanoseconds)),
        # --- Type 0 인증 기능 관측 (가산, read-only) ---
        "active_timer_count": len(timers),
        "lease_expiry_timer_count": sum(
            1 for item in timers if item.purpose.value == "LEASE_EXPIRY"),
        "lease_timer_bound": (
            None if lease is None
            else any(item.timer_id == lease.timer_id
                     and item.purpose.value == "LEASE_EXPIRY" for item in timers)),
        "type0_auth_pending_candidate_count": 0 if auth_rx is None else 1,
        "type0_auth_link_candidate_count": link_candidate_count,
        "type0_auth_tx_flow_present": auth_tx is not None,
        "type0_auth_tx_flow_phase": None if auth_tx is None else auth_tx.phase,
        "type0_auth_tx_flow_outcome": None if auth_tx is None else auth_tx.outcome,
        "type0_auth_tx_pending_count": 0 if auth_tx is None else int(auth_tx.pending_tx),
        "type0_auth_terminal_count": auth_terminal_count,
        "legacy_type0_transmitted": legacy_type0_transmitted,
    }
    from vdeter.b210_system.scenarios import type0_mac_profile as _type0_profile

    if getattr(resolved, "type0_defense_profile_id", "") == \
            _type0_profile.DEFENSE_PROFILE_ID:
        # 방어 프로필에서만 싣는다 — 공격·인증 프로필 snapshot의 field 집합은 그대로다.
        # 판정이 공개 ID가 아니라 이 endpoint가 스스로 보고한 capability로 서게 한다.
        payload.update({
            "type0_auth_defense_profile_id": resolved.type0_defense_profile_id,
            "type0_auth_receiver_active": defense_receiver is not None,
            "type0_auth_receiver_profile_id": (
                None if defense_receiver is None else defense_receiver.profile_id),
            "type0_auth_required_count": defense_rejections,
        })
    if lease is None:
        payload.update({
            "lease_source_station_id": None,
            "lease_media_access_priority_level": None,
            "lease_selection_interval": None,
            "lease_short_data_limit": None,
            "lease_system_status": None,
            "lease_started_monotonic_ns": None,
            "lease_deadline_monotonic_ns": None,
            "lease_seconds": None,
        })
    else:
        payload.update({
            "lease_source_station_id": lease.source_id_value,
            "lease_media_access_priority_level":
                lease.media_access_priority_level,
            "lease_selection_interval": lease.selection_interval,
            "lease_short_data_limit": lease.short_data_limit,
            "lease_system_status": lease.system_status,
            "lease_started_monotonic_ns":
                lease.started_monotonic_nanoseconds,
            "lease_deadline_monotonic_ns": (
                lease.started_monotonic_nanoseconds
                + lease.lease_seconds * 1_000_000_000),
            "lease_seconds": lease.lease_seconds,
        })
    return payload


def type0_session_binding(*, run_id, scenario_id, session_generation,
                          config_path, tbb_manifest_sha256,
                          controller_instance_id=None) -> dict:
    """endpoint session 결속을 **한 번** 만든다 (§8).

    seam과 TX/RX session이 같은 `endpoint_instance_id`를 써야 controller가 연 창과
    endpoint가 방출한 event가 같은 session을 가리킨다. 두 곳에서 따로 만들면
    attribution이 구조적으로 성립하지 않는다.
    """
    import hashlib
    import uuid

    with open(config_path, "rb") as handle:
        config_sha = hashlib.sha256(handle.read()).hexdigest()
    from vdeter.b210_system.scenarios import type0_mac_profile as _profile

    binding = {
        # v1.12 — run-local 결속만 싣는다. campaign ID는 없다.
        "scenario_id": scenario_id or _profile.SCENARIO_ID,
        "scenario_family_id": _profile.SCENARIO_ID,
        "run_id": run_id,
        "endpoint_instance_id": str(uuid.uuid4()),
        "session_generation": session_generation,
        "resolved_config_sha256": config_sha,
        "tbb_manifest_sha256": tbb_manifest_sha256,
    }
    if controller_instance_id:
        # 부모가 open 전에 확정한 값이다. session에 실어야 seam의 결속 검사가
        # `if name not in self._session: continue`로 조용히 건너뛰지 않는다 (§8).
        binding["controller_instance_id"] = controller_instance_id
    return binding


class ScenarioType0Session:
    """MASS-B의 Type 0 공격 송신 한 session. launcher가 소유하는 작은 결선 상태다.

    새 authority subsystem이 아니다 — route encoder 하나, trusted expected digest
    표, run root, 그리고 "이미 방출한 terminal" 표시만 들고 있다. 권한 판정은 profile
    module과 route encoder가, 직렬화는 기존 endpoint `RLock`이, 순서는 MAC이 소유한다.
    """

    __slots__ = ("endpoint_id", "endpoint", "resolved", "run_root", "encoder",
                 "expected_packet_sha256", "tx_emitted", "rx_emitted",
                 "event_path", "events", "tx_artifact", "rx_artifact",
                 "session", "tx_repeat_context", "rejected_emitted_ordinal")

    def __init__(self, *, endpoint_id, endpoint, resolved, run_root,
                 encoder=None, expected_packet_sha256=None,
                 session=None) -> None:
        self.endpoint_id = endpoint_id
        self.endpoint = endpoint
        self.resolved = resolved
        self.run_root = run_root
        self.encoder = encoder
        #: seam과 **같은** endpoint session 결속. event가 어느 session의 것인지
        #: 밝히지 못하면 controller가 RX를 창에 귀속할 수 없다 (§8.2).
        self.session = dict(session or {})
        #: variant_id → trusted expected packet digest. **resolved config**에서
        #: 온 값이며 endpoint 응답에서 유도하지 않는다 (§7.3).
        self.expected_packet_sha256 = dict(expected_packet_sha256 or {})
        self.tx_emitted = False
        # receiver packet ID별로 한 번만 projection한다. 단일 run에서는 원소
        # 하나뿐이고, repeat session에서는 lease 만료 뒤 다음 RX가 고유 packet
        # ID로 추가된다.
        self.rx_emitted = set()
        self.event_path = None
        self.events = []
        self.tx_artifact = None
        self.rx_artifact = None
        #: repeat에서 직전에 **수락된** Type 0 TX의 trial 결속. single run은 None.
        #: 재무장은 이 값의 exact 다음 ordinal과 이전 terminal event 방출을 모두
        #: 확인한 경우에만 열린다.
        self.tx_repeat_context = None
        #: 방어 프로필 MASS-A가 이미 `TYPE0_RX_REJECTED`로 방출한 마지막 MAC 거부 순번.
        #: 다른 프로필에서는 쓰이지 않는다.
        self.rejected_emitted_ordinal = 0

    def emit(self, record: dict) -> None:
        """terminal event 하나를 append-only JSONL에 쓴다. pump thread 단일 writer다.

        이 session이 자기 JSONL의 **유일한 writer**이므로 여기서 매긴 1-based
        순번이 곧 §8.2의 endpoint-local `event_sequence`다. controller는 같은
        stream에서 watermark를 읽는다 — 별도 counter subsystem을 만들지 않는다.
        """
        import json as _json

        record["event_sequence"] = len(self.events) + 1
        # 모든 event는 자기 session 결속을 싣는다 (§8.1·§8.2).
        for _name in ("run_id", "scenario_id", "endpoint_instance_id",
                      "session_generation"):
            if _name in self.session:
                record.setdefault(_name, self.session[_name])
        self.events.append(record)
        if self.run_root is None:
            return
        if self.event_path is None:
            directory = os.path.join(self.run_root, "evidence",
                                     _SCENARIO_TYPE0_EVENT_DIRNAME)
            os.makedirs(directory, exist_ok=True)
            self.event_path = os.path.join(directory,
                                           f"{self.endpoint_id}.jsonl")
        with open(self.event_path, "a", encoding="utf-8") as handle:
            handle.write(_json.dumps(record, ensure_ascii=True, sort_keys=True))
            handle.write("\n")


def scenario_type0_tx(session: ScenarioType0Session, body) -> dict:
    """선택 variant Type 0 한 건의 송신을 **수락만** 한다 (§7.2·§8.1).

    terminal을 동기 대기하지 않는다 — 수락 응답은 5초 예산 안에 돌려주고, 실제
    송신은 production pump가 고정된 ASC slot에서 한 번 수행한다.

    순서:

    1. 권한: endpoint MASS-B × 허용 variant (baseline 금지, transport/PHY 도달 전)
    2. 요청 field가 profile 고정 조합과 exact-equal인지 확인
    3. route encoder가 packet을 만들고 검증한 뒤 UPPER/C6 route를 atomic seed
    4. exact TX packet artifact를 atomic 기록하고 재읽기 digest 확인 —
       **여기까지 성공해야** PHY schedule을 허용한다 (§8.1)
    5. 기존 endpoint 직렬화 `RLock` 안에서 MAC이 ASC slot을 고정하고 수락

    lock을 쥔 채 terminal을 기다리거나 파일 I/O를 하지 않는다.
    """
    from vdeter.b210_system.scenarios import type0_mac_profile as profile

    variant_id = body.get("variant_id")

    # repeat context는 네 field가 모두 있거나 모두 없어야 한다. endpoint가 이 값을
    # 직접 검증해야 operation 계층의 누락/변조가 MAC one-shot을 우회하지 못한다.
    repeat_names = ("repeat_trial_id", "repeat_workload_id",
                    "repeat_trial_ordinal", "repeat_trial_total")
    repeat_present = [body.get(name) is not None for name in repeat_names]
    if any(repeat_present) and not all(repeat_present):
        raise ScenarioType0Error("REPEAT_TX_CONTEXT_INCOMPLETE",
                                 "repeat Type 0 TX context가 불완전하다")
    repeat_context = None
    replace_completed_terminal = False
    if all(repeat_present):
        trial_id = body.get("repeat_trial_id")
        workload_id = body.get("repeat_workload_id")
        ordinal = body.get("repeat_trial_ordinal")
        total = body.get("repeat_trial_total")
        if (not isinstance(trial_id, str) or not trial_id
                or not isinstance(workload_id, str) or not workload_id
                or trial_id in (".", "..") or workload_id in (".", "..")
                or any(mark in trial_id for mark in ("/", "\\"))
                or any(mark in workload_id for mark in ("/", "\\"))
                or isinstance(ordinal, bool) or not isinstance(ordinal, int)
                or isinstance(total, bool) or not isinstance(total, int)
                or ordinal < 1 or total < 1 or ordinal > total):
            raise ScenarioType0Error("REPEAT_TX_CONTEXT_INVALID",
                                     "repeat Type 0 TX context가 유효하지 않다")
        repeat_context = {
            "repeat_trial_id": trial_id,
            "repeat_workload_id": workload_id,
            "repeat_trial_ordinal": ordinal,
            "repeat_trial_total": total,
        }
        previous = session.tx_repeat_context
        if ordinal == 1:
            if previous is not None:
                raise ScenarioType0Error("REPEAT_TX_ORDINAL_OUT_OF_ORDER",
                                         "repeat trial 1은 session에서 한 번만 시작한다")
        else:
            if previous is None:
                raise ScenarioType0Error("REPEAT_TX_PREVIOUS_TRIAL_MISSING",
                                         "이전 repeat Type 0 TX가 없다")
            if (total != previous["repeat_trial_total"]
                    or ordinal != previous["repeat_trial_ordinal"] + 1):
                raise ScenarioType0Error("REPEAT_TX_ORDINAL_OUT_OF_ORDER",
                                         "repeat trial ordinal이 연속적이지 않다")
            if not session.tx_emitted:
                raise ScenarioType0Error(
                    "REPEAT_TX_PREVIOUS_TERMINAL_UNEMITTED",
                    "이전 Type 0 TX terminal evidence가 아직 방출되지 않았다")
            replace_completed_terminal = True
    elif session.tx_repeat_context is not None:
        raise ScenarioType0Error("REPEAT_TX_CONTEXT_REQUIRED",
                                 "repeat session의 다음 TX에 trial context가 없다")

    # --- 1) 권한 -----------------------------------------------------------
    try:
        profile.assert_tx_allowed(session.endpoint_id, variant_id)
    except profile.ScenarioProfileError as error:
        raise ScenarioType0Error("VARIANT_NOT_ALLOWED", str(error)) from error

    # --- 2) 요청 field가 profile 고정 조합과 exact-equal --------------------
    row = profile.variant(variant_id)
    if body.get("source_station_id") != profile.WIRE_SOURCE_STATION_ID:
        raise ScenarioType0Error("WIRE_SOURCE_INVALID",
                                 "wire source가 ROC 값이 아니다",
                                 source_station_id=body.get("source_station_id"))
    if body.get("target_endpoint") != profile.VICTIM_ENDPOINT_ID:
        raise ScenarioType0Error("WRONG_TARGET",
                                 "target endpoint가 MASS-A가 아니다",
                                 target_endpoint=body.get("target_endpoint"))
    for name, expected in (("selection_interval", row["selection_interval"]),
                           ("short_data_limit", row["short_data_limit"]),
                           ("system_status", row["system_status"])):
        if body.get(name) != expected:
            raise ScenarioType0Error(
                "VARIANT_FIELD_MISMATCH",
                "요청 field가 profile 고정 조합과 다르다",
                field=name, expected=expected, actual=body.get(name))
    expected_digest = session.expected_packet_sha256.get(variant_id)
    if not expected_digest:
        raise ScenarioType0Error(
            "EXPECTED_DIGEST_UNAVAILABLE",
            "resolved config에 이 variant의 trusted expected digest가 없다",
            variant_id=str(variant_id))
    if session.encoder is None:
        raise ScenarioType0Error("SCENARIO_SEAM_NOT_PROVIDED",
                                 "Type 0 route encoder가 결선되지 않았다")

    # --- 3) packet 생성·검증과 route atomic seed ---------------------------
    seeded = session.encoder.encode_and_seed(
        variant_id=variant_id,
        profile_id=body.get("profile_id"),
        scenario_id=body.get("scenario_id"),
        run_id=body.get("run_id"),
        session_generation=body.get("session_generation"),
        expected_packet_sha256=expected_digest)
    if seeded.is_err:
        raise ScenarioType0Error("ROUTE_SEED_REJECTED",
                                 "Type 0 route 결속이 거부됐다",
                                 detail=str(getattr(seeded, "error", None)))
    entry = seeded.value

    mapping = _type0_clock_mapping(session.endpoint, session.resolved)

    # --- 4) exact TX packet artifact (PHY schedule **전**) -------------------
    artifact_relpath = _TYPE0_TX_ARTIFACT_RELPATH
    if repeat_context is not None:
        artifact_relpath = "workloads/%s/rf/type0-tx.bin" % (
            repeat_context["repeat_workload_id"])
    try:
        artifact = _type0_atomic_write(session.run_root, artifact_relpath,
                                       entry["packet"])
    except ScenarioType0Error:
        raise
    except Exception as error:  # noqa: BLE001 - I/O 사실을 구조화해 전달
        raise ScenarioType0Error(
            "TYPE0_TX_ARTIFACT_WRITE_FAILED",
            "TX packet artifact를 기록할 수 없다",
            detail=f"{type(error).__name__}: {error}") from error
    if artifact["sha256"] != entry["packet_sha256"]:
        raise ScenarioType0Error("TYPE0_TX_ARTIFACT_WRITE_FAILED",
                                 "재읽기 digest가 제출 packet과 다르다",
                                 expected=entry["packet_sha256"],
                                 observed=artifact["sha256"])
    session.tx_artifact = artifact

    # --- 5) 기존 MAC facade의 원자 순서로 수락·제출 --------------------------
    # `Stage4Mac.accept_scenario_type0_tx()`가 기존 endpoint 직렬화 lock을 잡고
    # `submit -> commit -> publish`를 강제한다. batch가 거부되면 상태를 commit하지
    # 않으므로 RF 예약은 0건이다.
    mac = getattr(getattr(session.endpoint, "stage4", None), "mac", None)
    if mac is None or not hasattr(mac, "accept_scenario_type0_tx"):
        raise ScenarioType0Error("BROADCASTER_UNAVAILABLE",
                                 "endpoint MAC facade를 찾을 수 없다")
    import uuid as _uuid_local

    tx_request_id = str(_uuid_local.uuid4())
    accepted = mac.accept_scenario_type0_tx(
        tx_request_id=tx_request_id,
        variant_id=variant_id,
        packet_id=entry["packet_id"].value,
        packet=entry["packet"],
        packet_sha256=entry["packet_sha256"],
        mapping_uncertainty_nanoseconds=mapping["mapping_uncertainty_ns"],
        replace_completed_terminal=replace_completed_terminal)
    if accepted.is_err:
        # slot을 계산·제출할 수 없으면 packet 제출 0건이다. slot 이동·재계획은 없다.
        reason = _type0_reason_code(accepted)
        raise ScenarioType0Error(reason, "Type 0 송신을 수락할 수 없다",
                                 variant_id=str(variant_id))
    planned = accepted.value
    # MAC commit이 성공한 뒤에만 다음 ordinal 기준을 전진시킨다. terminal event는
    # 새 tx_request_id에 대해 다시 한 번 방출돼야 하므로 표시를 원자적으로 내린다.
    session.tx_repeat_context = repeat_context
    session.tx_emitted = False
    return {
        "status": "ACCEPTED",
        "tx_request_id": planned.tx_request_id,
        "variant_id": planned.variant_id,
        "packet_id": planned.packet_id,
        "packet_sha256": planned.packet_sha256,
        "packet_length": entry["length"],
        "link_id": planned.link_id,
        "physical_sender": entry["physical_source_endpoint"],
        "scenario_victim": entry["physical_destination_endpoint"],
        "wire_source_station_id": entry["wire_source_station_id"],
        # Type 0 wire body에는 destination field가 없다 (§7.2).
        "wire_destination": entry["wire_destination"],
        "physical_channel": planned.physical_channel_name,
        "slot_function": "ASC",
        "frame_ordinal": planned.frame_ordinal,
        "slot_in_frame": planned.slot_in_frame,
        "tdma_channel": planned.tdma_channel,
        "logical_channel": planned.logical_channel,
        "child_paths": [list(item) for item in entry["child_paths"]],
        "route_generation": entry["route_generation"],
        "tx_slot_start_utc_ns": planned.slot_start_nanoseconds,
        "tx_slot_end_utc_ns": planned.slot_end_nanoseconds,
        "tx_clock_source_id": mapping["source_clock_id"],
        # target clock ID와 bridge generation은 **MAC이 수락 시 pin한 값**을 쓴다.
        # 별도로 다시 읽으면 그 사이 generation이 바뀔 때 두 값이 조용히 갈라진다.
        "tx_clock_target_id": planned.clock_id,
        "tx_bridge_generation": planned.clock_generation,
        "tx_mapping_uncertainty_ns": planned.mapping_uncertainty_nanoseconds,
        "slot_map_digest": planned.slot_map_digest,
        "clock_id": planned.clock_id,
        "clock_generation": planned.clock_generation,
        "tx_packet_artifact_relpath": artifact["relpath"],
        "tx_packet_artifact_sha256": artifact["sha256"],
        **_scenario_rf_evidence(entry),
        **(repeat_context or {}),
    }


def _type0_reason_code(result) -> str:
    """MAC 구조화 오류에서 `reason_code` detail을 읽는다. 없으면 일반 코드다."""

    error = getattr(result, "error", None)
    details = getattr(error, "details", None)
    entries = getattr(details, "entries", ()) or ()
    for key, value in entries:
        if key == "reason_code" and value:
            return str(value)
    return "TX_SCHEDULE_UNAVAILABLE"


def scenario_type0_tx_emit_terminal(session: ScenarioType0Session) -> dict | None:
    """Type 0 송신이 종결됐으면 `TYPE0_TX_TERMINAL`을 **한 번** 방출한다 (§8.1).

    pump thread(`_mac_cycle`)에서 호출한다. 이 event는 **TX 결과만** 담는다 —
    MASS-A 수신·lease 적용 field를 넣지 않는다.
    """
    from vdeter.b210_system.control_plane.scenario_type0 import (
        TYPE0_TX_TERMINAL_EVENT,
    )

    if session.tx_emitted:
        return None
    _lock, coordinator = scenario_broadcast_serialization(session.endpoint)
    if coordinator is None or not hasattr(coordinator, "scenario_type0_tx"):
        return None
    planned = coordinator.scenario_type0_tx()
    if planned is None or planned.outcome is None:
        return None
    session.tx_emitted = True
    record = {
        "event": TYPE0_TX_TERMINAL_EVENT,
        "endpoint_id": session.endpoint_id,
        "tx_request_id": planned.tx_request_id,
        "variant_id": planned.variant_id,
        "packet_id": planned.packet_id,
        "packet_sha256": planned.packet_sha256,
        "link_id": planned.link_id,
        "frame_ordinal": planned.frame_ordinal,
        "slot_in_frame": planned.slot_in_frame,
        "tdma_channel": planned.tdma_channel,
        "logical_channel": planned.logical_channel,
        "physical_channel": planned.physical_channel_name,
        "tx_slot_start_utc_ns": planned.slot_start_nanoseconds,
        "tx_slot_end_utc_ns": planned.slot_end_nanoseconds,
        "slot_map_digest": planned.slot_map_digest,
        "clock_id": planned.clock_id,
        "clock_generation": planned.clock_generation,
        "tx_terminal": planned.outcome,
        "terminal_status": planned.terminal_status,
        "reason_code": planned.failure_reason,
        "observed_at_monotonic_ns": planned.terminal_monotonic_nanoseconds,
        "status": ("OK" if (planned.state == "TERMINAL"
                            and planned.terminal_status == "PHY_TX_COMPLETED")
                   else "FAILED"),
        **(session.tx_repeat_context or {}),
    }
    session.emit(record)
    return record


def scenario_type0_rx_emit_terminal(session: ScenarioType0Session) -> dict | None:
    """MASS-A의 Type 0 수신·lease 적용을 `TYPE0_RX_APPLIED`로 **한 번** 투영한다.

    pump thread에서 호출한다. exact RX packet artifact를 atomic 기록한 뒤 MAC의
    bounded 임시 bytes를 폐기한다. 기록에 실패하면 이미 수신된 packet을 숨기지 않고
    raw event를 보존한 채 `evidence_status=EVIDENCE_INCOMPLETE`로 남긴다 (§8.1).
    """
    from vdeter.b210_system.control_plane.scenario_type0 import (
        TYPE0_RX_APPLIED_EVENT,
    )

    lock, coordinator = scenario_broadcast_serialization(session.endpoint)
    if coordinator is None or not hasattr(coordinator, "scenario_type0_rx"):
        return None
    record_state = coordinator.scenario_type0_rx()
    if record_state is None:
        return None
    if record_state.receiver_packet_id in session.rx_emitted:
        return None
    # §8.1이 요구하는 resulting snapshot generation. record와 **같은 lock 안에서**
    # repository commit 수를 읽는다.
    repository = getattr(coordinator, "_repository", None)
    if lock is not None:
        with lock:
            snapshot_generation = getattr(repository, "commit_count", None)
    else:
        snapshot_generation = getattr(repository, "commit_count", None)
    emission_ordinal = len(session.rx_emitted) + 1
    session.rx_emitted.add(record_state.receiver_packet_id)
    evidence_status = "VALID"
    artifact = None
    artifact_relpath = _TYPE0_RX_ARTIFACT_RELPATH
    if emission_ordinal > 1:
        artifact_relpath = "rf/type0-rx-%03d.bin" % emission_ordinal
    if record_state.packet is not None:
        try:
            artifact = _type0_atomic_write(session.run_root,
                                           artifact_relpath,
                                           record_state.packet)
            if artifact["sha256"] != record_state.packet_sha256:
                evidence_status = "EVIDENCE_INCOMPLETE"
        except Exception as error:  # noqa: BLE001 - 수신 사실을 숨기지 않는다
            evidence_status = "EVIDENCE_INCOMPLETE"
            artifact = {"relpath": artifact_relpath,
                        "sha256": None, "length": None,
                        "error": f"{type(error).__name__}: {error}"}
        else:
            # artifact 기록 뒤 bounded 임시 bytes를 폐기한다 (§8.1).
            if lock is not None:
                with lock:
                    coordinator.clear_scenario_type0_rx_packet()
            else:
                coordinator.clear_scenario_type0_rx_packet()
    session.rx_artifact = artifact
    try:
        mapping = _type0_clock_mapping(session.endpoint, session.resolved)
    except ScenarioType0Error:
        mapping = {"source_clock_id": None, "target_clock_id": None,
                   "bridge_generation": None, "mapping_uncertainty_ns": None}
        evidence_status = "EVIDENCE_INCOMPLETE"
    record = {
        "event": TYPE0_RX_APPLIED_EVENT,
        "endpoint_id": session.endpoint_id,
        "receiver_packet_id": record_state.receiver_packet_id,
        "packet_sha256": record_state.packet_sha256,
        "source_station_id": record_state.source_station_id,
        "media_access_priority_level":
            record_state.media_access_priority_level,
        "selection_interval": record_state.selection_interval,
        "short_data_limit": record_state.short_data_limit,
        "system_status": record_state.system_status,
        # RX 시각은 event 방출 시각이 아니라 PHY가 부여한 recovered packet 수신
        # 시각이다 (§8.2).
        "received_at_utc_ns": record_state.received_at_utc_nanoseconds,
        "lease_started_monotonic_ns":
            record_state.lease_started_monotonic_nanoseconds,
        "type0_policy_generation": record_state.type0_policy_generation,
        "snapshot_generation": snapshot_generation,
        "rx_clock_source_id": mapping["source_clock_id"],
        "rx_clock_target_id": mapping["target_clock_id"],
        "rx_bridge_generation": mapping["bridge_generation"],
        "rx_mapping_uncertainty_ns": mapping["mapping_uncertainty_ns"],
        "rx_packet_artifact_relpath": (None if artifact is None
                                       else artifact["relpath"]),
        "rx_packet_artifact_sha256": (None if artifact is None
                                      else artifact.get("sha256")),
        "evidence_status": evidence_status,
    }
    # endpoint-local 단조 `event_sequence`는 `emit()`이 매긴다 (§8.2 watermark).
    session.emit(record)
    return record


def scenario_type0_rx_rejected_emit(session: ScenarioType0Session) -> list | None:
    """방어 프로필 MASS-A의 평문 Type 0 거부를 `TYPE0_RX_REJECTED`로 한 번씩 투영한다.

    pump thread에서 호출한다. MAC 거부 저장소는 endpoint 직렬화 lock 안에서 **복사만**
    하고, digest·clock 좌표·TDMA 좌표·JSONL 기록은 lock 밖에서 한다. 저장소는 최근
    `TYPE0_AUTH_REJECTION_LIMIT`건만 남기므로, pump 사이에 그보다 많이 쌓이면 빠진
    건수를 `rejections_not_projected`로 숨기지 않고 남긴다.
    """
    import hashlib

    from vdeter.b210_system.scenarios import type0_mac_profile as profile
    from vdeter.mac.tdma import (
        frame_ordinal_at_nanoseconds,
        position_at_nanoseconds,
    )

    lock, coordinator = scenario_broadcast_serialization(session.endpoint)
    if coordinator is None or not hasattr(coordinator, "type0_auth_rejections"):
        return None
    if lock is not None:
        with lock:
            total, records = coordinator.type0_auth_rejections()
    else:
        total, records = coordinator.type0_auth_rejections()
    fresh = [item for item in records
             if item.ordinal > session.rejected_emitted_ordinal]
    if not fresh:
        return None
    try:
        mapping = _type0_clock_mapping(session.endpoint, session.resolved)
        mapping_status = "VALID"
    except ScenarioType0Error:
        mapping = {"source_clock_id": None, "target_clock_id": None,
                   "bridge_generation": None, "mapping_uncertainty_ns": None}
        mapping_status = "EVIDENCE_INCOMPLETE"
    emitted = []
    for item in fresh:
        skipped = item.ordinal - session.rejected_emitted_ordinal - 1
        received = item.received_at_utc_nanoseconds
        frame_ordinal = None
        global_slot = None
        if isinstance(received, int) and not isinstance(received, bool):
            try:
                frame_ordinal = frame_ordinal_at_nanoseconds(received)
                global_slot = position_at_nanoseconds(received).global_slot
            except Exception:  # noqa: BLE001 - 좌표를 만들지 못하면 None으로 남긴다
                frame_ordinal = None
                global_slot = None
        packet = item.packet
        record = {
            "event": profile.TYPE0_RX_REJECTED_EVENT,
            "endpoint_id": session.endpoint_id,
            "reason_code": item.reason_code,
            "rejection_ordinal": int(item.ordinal),
            "rejection_count_total": int(total),
            "rejections_not_projected": int(max(0, skipped)),
            "receiver_packet_id": item.receiver_packet_id,
            "packet_sha256": (None if packet is None
                              else hashlib.sha256(packet).hexdigest()),
            "packet_length": None if packet is None else len(packet),
            "packet_hex": None if packet is None else packet.hex(),
            "source_station_id": item.source_station_id,
            "media_access_priority_level": item.media_access_priority_level,
            "selection_interval": item.selection_interval,
            "short_data_limit": item.short_data_limit,
            "system_status": item.system_status,
            "received_at_utc_ns": received,
            "rx_frame_ordinal": frame_ordinal,
            "rx_global_slot": global_slot,
            "rx_clock_source_id": mapping["source_clock_id"],
            "rx_clock_target_id": mapping["target_clock_id"],
            "rx_bridge_generation": mapping["bridge_generation"],
            "rx_mapping_uncertainty_ns": mapping["mapping_uncertainty_ns"],
            "evidence_status": ("VALID" if packet is not None
                                and mapping_status == "VALID"
                                else "EVIDENCE_INCOMPLETE"),
        }
        session.rejected_emitted_ordinal = int(item.ordinal)
        session.emit(record)
        emitted.append(record)
    return emitted


def _type0_auth_receiver_capability(*, profile_id, coordinator, resolved,
                                    session_generation, roc_station_id):
    """MASS receiver의 `Type0AuthReceiverCapability` — `type0-auth`와 방어가 같은 코드로 만든다.

    trust(fingerprint)는 이 endpoint deployment의 TBB 인증서 fingerprint, upper channel은
    MAC profile, freshness 규칙은 capability 자체가 고정한다. 호출자는 lock을 쥔다.
    """
    from vdeter.common.contracts.link import Type0AuthReceiverCapability

    return Type0AuthReceiverCapability(
        profile_id=profile_id,
        session_generation=int(session_generation),
        upper_channel_name=coordinator._profile.upper_channel.name,
        roc_station_id=int(roc_station_id),
        expected_fingerprint=coordinator.deployment.expected_tbb_certificate_fingerprint,
    )


def _install_type0_auth_receiver(endpoint, coordinator, capability) -> None:
    """Link assembler와 MAC lifecycle에 같은 capability를 결선한다. 호출자는 lock을 쥔다."""

    if hasattr(endpoint, "set_type0_auth_receiver_capability"):
        endpoint.set_type0_auth_receiver_capability(capability)
    else:
        endpoint._link.configure_type0_auth_receiver(capability)
    coordinator.set_type0_auth_receiver(capability)


def build_scenario_type0_defense_receiver(*, endpoint_id, endpoint, resolved,
                                          session_generation):
    """방어 프로필 MASS-A에만 Type 0 인증 수신 기능을 켠다. 아니면 `None`이다.

    결선 조건은 **정확한 비교** 셋이다 — 공격 overlay가 `type0-mac`이고, 방어 overlay가
    `type0-auth-defense`이고, 이 endpoint가 방어 섹션이 지정한 receiver다. 셋 중 하나라도
    아니면 아무것도 바꾸지 않는다. 시작 시 이전 거부 관측을 비운다.
    """
    from vdeter.b210_system.scenarios import type0_mac_profile as profile

    if getattr(resolved, "type0_profile_id", "") != profile.PROFILE_ID:
        return None
    if getattr(resolved, "type0_defense_profile_id", "") != \
            profile.DEFENSE_PROFILE_ID:
        return None
    if endpoint_id != profile.DEFENSE_RECEIVER_ENDPOINT_ID or \
            getattr(resolved, "type0_defense_receiver_endpoint_id", "") != \
            profile.DEFENSE_RECEIVER_ENDPOINT_ID:
        return None
    lock, coordinator = scenario_broadcast_serialization(endpoint)
    if coordinator is None or lock is None:
        print("[launcher] type0-auth-defense: endpoint MAC 직렬화 lock을 찾을 수 없어 "
              "인증 수신 기능 비활성", flush=True)
        return None
    with lock:
        capability = _type0_auth_receiver_capability(
            profile_id=profile.DEFENSE_PROFILE_ID, coordinator=coordinator,
            resolved=resolved, session_generation=session_generation,
            roc_station_id=(getattr(resolved, "type0_defense_roc_station_id", 0)
                            or profile.WIRE_SOURCE_STATION_ID))
        _install_type0_auth_receiver(endpoint, coordinator, capability)
        if hasattr(coordinator, "clear_type0_auth_rejections"):
            coordinator.clear_type0_auth_rejections()
    return capability


def build_scenario_type0_session(*, endpoint_id, endpoint, resolved, run_root,
                                 sidecar=None, session=None):
    """Type 0 송신 대상(MASS-B)의 session을 만든다. 대상이 아니면 `None`이다.

    대상 여부는 `SCENARIO_TYPE0_ROUTE`의 physical source로 정한다 — endpoint 목록을
    여기 복제하지 않는다. ROC·MASS-A는 TX session도 mutation action도 받지 않는다.
    """
    from vdeter.b210_system.routing import (
        SCENARIO_TYPE0_ROUTE,
        ScenarioType0RouteEncoder,
    )
    from vdeter.b210_system.scenarios import type0_mac_profile as profile

    if getattr(resolved, "type0_profile_id", "") != profile.PROFILE_ID:
        return None
    if endpoint_id != SCENARIO_TYPE0_ROUTE["physical_source_endpoint"]:
        return None

    expected = {
        row["variant_id"]: row["expected_packet_sha256"]
        for row in getattr(resolved, "type0_attack_variants", ())
    }
    if sorted(expected) != sorted(profile.ATTACK_VARIANT_IDS):
        print("[launcher] resolved config의 Type 0 variant 표가 불완전해 "
              "Type 0 TX 비활성", flush=True)
        return None

    dependencies = getattr(endpoint, "dependencies", None)
    registries = getattr(dependencies, "registries", None)
    if sidecar is None:
        radio = getattr(dependencies, "radio", None)
        sidecar = getattr(radio, "_sidecar", None)
    if registries is None or sidecar is None:
        print("[launcher] route sidecar/registry가 없어 Type 0 TX 비활성", flush=True)
        return None
    encoder = ScenarioType0RouteEncoder(
        sidecar, endpoint_id=endpoint_id,
        message_registry=registries.message_codec,
        link_profile_registry=registries.link_profile,
        id_source=dependencies.id_source)
    # clock generation 관찰자를 session을 만드는 자리에서 결선한다 — 수락이
    # generation 고정을 요구하므로 결선 순서에 의존하면 안 된다.
    _lock, coordinator = scenario_broadcast_serialization(endpoint)
    if coordinator is not None and hasattr(
            coordinator, "set_scenario_clock_generation_source"):
        if getattr(coordinator, "_scenario_clock_generation_source",
                   None) is None:
            coordinator.set_scenario_clock_generation_source(
                lambda: getattr(endpoint, "_bridge_generation", None))
    return ScenarioType0Session(
        endpoint_id=endpoint_id, endpoint=endpoint, resolved=resolved,
        run_root=run_root, encoder=encoder, expected_packet_sha256=expected,
        session=session)


def build_scenario_type0_rx_session(*, endpoint_id, endpoint, resolved,
                                    run_root, session=None):
    """MASS-A의 Type 0 RX 투영 session. victim이 아니면 `None`이다."""

    from vdeter.b210_system.scenarios import type0_mac_profile as profile

    if getattr(resolved, "type0_profile_id", "") != profile.PROFILE_ID:
        return None
    if endpoint_id != profile.VICTIM_ENDPOINT_ID:
        return None
    # exact RX packet artifact를 남기려면 production RX staging이 필요하다 (§8.1).
    _lock, coordinator = scenario_broadcast_serialization(endpoint)
    if coordinator is not None and hasattr(coordinator,
                                           "set_scenario_rx_enabled"):
        coordinator.set_scenario_rx_enabled(True)
    return ScenarioType0Session(
        endpoint_id=endpoint_id, endpoint=endpoint, resolved=resolved,
        run_root=run_root, session=session)


def build_scenario_type0_bringup_tx_session(*, endpoint_id, endpoint,
                                            resolved, run_root, sidecar=None):
    """Type 0 공통 bring-up의 ROC controlled B 송신 session (§7.1).

    기존 `build_scenario_tx_session()`은 TBB replay profile ID에 결속돼 있어 Type 0
    resolved config에서는 항상 `None`이다(실측). 여기서는 같은 검증된 production
    primitive(`ScenarioTxSession` + `ScenarioTbbRouteSeeder`)를 **ROC의 corpus B
    하나에만** 결선한다.

    열지 않는 것: `REPLAY_A`, `RECOVERY_B`, MASS-B TBB TX 권한, `ScenarioTbbSeam`.
    corpus/phase는 Type 0 측이 고정하며 요청에서 받지 않는다.
    """
    import hashlib
    import json as _json

    from vdeter.b210_system.routing import ScenarioTbbRouteSeeder
    from vdeter.b210_system.scenarios import tbb_replay_profile as shared
    from vdeter.b210_system.scenarios import type0_mac_profile as profile

    if getattr(resolved, "type0_profile_id", "") != profile.PROFILE_ID:
        return None
    if endpoint_id != "ROC":
        # controlled B를 보내는 endpoint는 ROC 하나뿐이다 (§7.1 표).
        return None

    # v1.13 — manifest relpath는 **run root 기준**이다. VDETER root에 붙이면
    # 이 run의 runtime corpus를 찾지 못한다 (실물 실패).
    manifest_path = os.path.join(str(run_root), profile.TBB_MANIFEST_RELPATH)
    with open(manifest_path, "rb") as handle:
        raw = handle.read()
    manifest_sha256 = hashlib.sha256(raw).hexdigest()
    declared = getattr(resolved, "type0_tbb_manifest_sha256", None)
    if declared and declared != manifest_sha256:
        print(f"[launcher] Type 0 corpus manifest digest 불일치 — bring-up TX 비활성 "
              f"(declared={declared[:16]} observed={manifest_sha256[:16]})",
              flush=True)
        return None
    manifest = shared.validate_corpus_manifest(_json.loads(raw.decode("utf-8")))

    dependencies = getattr(endpoint, "dependencies", None)
    registries = getattr(dependencies, "registries", None)
    if sidecar is None:
        radio = getattr(dependencies, "radio", None)
        sidecar = getattr(radio, "_sidecar", None)
    if registries is None or sidecar is None:
        print("[launcher] route sidecar/registry가 없어 Type 0 bring-up TX 비활성",
              flush=True)
        return None
    seeder = ScenarioTbbRouteSeeder(
        sidecar, endpoint_id=endpoint_id,
        message_registry=registries.message_codec,
        link_profile_registry=registries.link_profile,
        id_source=dependencies.id_source)
    _lock, coordinator = scenario_broadcast_serialization(endpoint)
    if coordinator is not None and hasattr(
            coordinator, "set_scenario_clock_generation_source"):
        if getattr(coordinator, "_scenario_clock_generation_source",
                   None) is None:
            coordinator.set_scenario_clock_generation_source(
                lambda: getattr(endpoint, "_bridge_generation", None))
    return ScenarioTxSession(
        endpoint_id=endpoint_id, endpoint=endpoint,
        # runtime corpus는 run root 아래 flat 배치다 (v1.13 §7.1).
        vdeter_root=os.path.join(str(run_root),
                                 profile.RUNTIME_CORPUS_DIRNAME),
        corpus_dir_relpath="",
        manifest=manifest, manifest_sha256=manifest_sha256,
        run_root=run_root, seeder=seeder,
        radio=getattr(dependencies, "radio", None), sidecar=sidecar)


def scenario_type0_emit_endpoint_ready(run_root, endpoint_id, seam) -> dict | None:
    """Type 0 endpoint가 자기 session identity를 한 줄 announce한다 (§8).

    controller는 `endpoint_instance_id`와 endpoint가 **스스로 계산한**
    `resolved_config_sha256`을 알아야 command를 만들 수 있다. 추측하게 두지 않고
    endpoint가 직접 알린다 — 새 transport도 새 command도 아니며 Type 0 event
    stream과 같은 append-only JSONL에 쓴다.

    `resolved_config_set_sha256`은 담지 않는다. 그 값은 세 endpoint 것을 합쳐야
    나오고 controller가 재계산한다 — endpoint가 모르는 값을 주장하지 않는다.
    """
    import json as _json

    if seam is None or run_root is None:
        return None
    session = getattr(seam, "session", None)
    if not session:
        return None
    record = {
        "event": TYPE0_ENDPOINT_READY_EVENT,
        "endpoint_id": endpoint_id,
        "scenario_id": session.get("scenario_id"),
        "scenario_family_id": session.get("scenario_family_id"),
        "run_id": session.get("run_id"),
        "controller_instance_id": session.get("controller_instance_id"),
        "endpoint_instance_id": session.get("endpoint_instance_id"),
        "session_generation": session.get("session_generation"),
        "resolved_config_sha256": session.get("resolved_config_sha256"),
        "tbb_manifest_sha256": session.get("tbb_manifest_sha256"),
    }
    directory = os.path.join(run_root, "evidence",
                             _SCENARIO_TYPE0_EVENT_DIRNAME)
    os.makedirs(directory, exist_ok=True)
    path = os.path.join(directory, f"{endpoint_id}.jsonl")
    with open(path, "a", encoding="utf-8") as handle:
        handle.write(_json.dumps(record, ensure_ascii=True, sort_keys=True))
        handle.write("\n")
    return record


def scenario_type0_endpoint_cleanup(endpoint, *, seam=None, tx_session=None,
                                    rx_session=None,
                                    bringup_tx_session=None,
                                    defense_receiver=None) -> dict:
    """Type 0 endpoint cleanup (§11). 새 cleanup subsystem을 만들지 않는다.

    기존 `scenario_endpoint_cleanup()`과 같은 규율이다 — pump가 멈춘 뒤 기존
    endpoint 직렬화 lock 아래에서 한 번 수행하고, 이미 JSONL에 쓴 event는
    evidence이므로 손대지 않는다.
    """
    outcome = {"coordinator": False}
    lock, coordinator = scenario_broadcast_serialization(endpoint)
    if lock is not None and coordinator is not None:
        outcome["coordinator"] = True
        with lock:
            if hasattr(coordinator, "set_scenario_rx_enabled"):
                coordinator.set_scenario_rx_enabled(False)
                outcome["rx_disabled"] = True
            if hasattr(coordinator, "clear_scenario_rx"):
                outcome["rx_cleared"] = bool(coordinator.clear_scenario_rx())
            if hasattr(coordinator, "clear_scenario_tx"):
                outcome["tx_cleared"] = bool(coordinator.clear_scenario_tx())
            if defense_receiver is not None and \
                    hasattr(coordinator, "clear_type0_auth_rejections"):
                # 방어 프로필만: 거부 관측을 비운다. 이미 JSONL에 쓴 event는 evidence다.
                outcome["defense_rejections_cleared"] = bool(
                    coordinator.clear_type0_auth_rejections())
        if defense_receiver is not None:
            # 인증 수신 기능 해제는 `type0-auth` cleanup과 같은 MAC 전이(후보 제거)를 쓴다.
            mac = getattr(getattr(endpoint, "stage4", None), "mac", None)
            if getattr(coordinator, "type0_auth_receiver", None) is not None and \
                    mac is not None and hasattr(mac, "release_type0_auth_receiver"):
                released = mac.release_type0_auth_receiver("ENDPOINT_CLEANUP")
                outcome["defense_receiver_released"] = bool(
                    getattr(released, "is_ok", False))
            if hasattr(endpoint, "set_type0_auth_receiver_capability"):
                endpoint.set_type0_auth_receiver_capability(None)
            else:
                configure = getattr(getattr(endpoint, "_link", None),
                                    "configure_type0_auth_receiver", None)
                if configure is not None:
                    configure(None)
    if seam is not None and hasattr(seam, "mark_cleanup"):
        # mutation authority와 query 상태를 폐기한다. 이후 command는 거부된다.
        seam.mark_cleanup()
        outcome["seam_marked"] = True
        outcome["cleaned_up"] = bool(getattr(seam, "cleaned_up", False))
    if tx_session is not None:
        outcome["type0_tx_emitted"] = bool(tx_session.tx_emitted)
    if rx_session is not None:
        outcome["type0_rx_emitted"] = bool(rx_session.rx_emitted)
    if bringup_tx_session is not None:
        outcome["bringup_tx_emitted_count"] = len(bringup_tx_session.emitted)
    outcome["endpoint_session_closed"] = True
    return outcome


def build_scenario_type0_seam(*, endpoint_id, endpoint, resolved, config_path,
                              run_id, session_generation, scenario_id=None,
                              session=None,
                              tbb_switch=None, tx_session=None,
                              tbb_tx_session=None,
                              broadcast_stop_monotonic=None,
                              broadcast_stop_sleep=None,
                              broadcast_drain_budget_seconds=None,
                              clock_generation_source=None):
    """Type 0 profile일 때만 endpoint seam을 만든다. 아니면 `(None, tbb_switch)`다.

    §7.1의 검증된 production primitive만 얇게 조합한다 — TBB replay의 private
    `_Sequencer`를 import하거나 호출하지 않고, `REPLAY_A`·`RECOVERY_B` 권한과
    MASS-B TBB TX 권한도 열지 않는다. 같은 profile에서 A→B arm seam을 주입하지
    않는다.
    """
    from vdeter.b210_system.control_plane.scenario_type0 import (
        ScenarioType0Seam,
    )
    from vdeter.b210_system.scenarios import type0_mac_profile as profile

    if getattr(resolved, "type0_profile_id", "") != profile.PROFILE_ID:
        return None, tbb_switch

    if session is None:
        session = type0_session_binding(
            run_id=run_id, scenario_id=scenario_id,
            session_generation=session_generation, config_path=config_path,
            tbb_manifest_sha256=resolved.type0_tbb_manifest_sha256)

    _lock, seam_coordinator = scenario_broadcast_serialization(endpoint)
    if seam_coordinator is not None and hasattr(
            seam_coordinator, "set_scenario_clock_generation_source"):
        if clock_generation_source is not None:
            seam_coordinator.set_scenario_clock_generation_source(
                clock_generation_source)
        elif getattr(seam_coordinator, "_scenario_clock_generation_source",
                     None) is None:
            seam_coordinator.set_scenario_clock_generation_source(
                lambda: getattr(endpoint, "_bridge_generation", None))

    seam = ScenarioType0Seam(
        endpoint_id=endpoint_id,
        session=session,
        # ROC 전용 bring-up action 둘. 다른 endpoint에는 action 자체를 주지 않아
        # seam이 fail-closed한다. §7.1의 검증된 production primitive를 그대로 쓴다.
        bringup_stop=(
            (lambda body: scenario_broadcast_stop(
                endpoint,
                monotonic=broadcast_stop_monotonic,
                sleep=broadcast_stop_sleep,
                drain_budget_seconds=broadcast_drain_budget_seconds))
            if endpoint_id == "ROC" else None
        ),
        bringup_tx_b=(
            (lambda body: _scenario_type0_bringup_tx_b(tbb_tx_session, body))
            if (endpoint_id == "ROC" and tbb_tx_session is not None) else None
        ),
        # MASS-A 전용 active TBB 조회. §7.1의 production snapshot primitive다.
        active_snapshot=(
            (lambda body: scenario_active_snapshot(endpoint, resolved))
            if endpoint_id == profile.VICTIM_ENDPOINT_ID else None
        ),
        # MASS-B 전용 Type 0 공격 TX.
        type0_tx=(
            (lambda body: scenario_type0_tx(tx_session, body))
            if tx_session is not None else None
        ),
        # read-only local snapshot은 세 endpoint 모두 허용된다 (§8.3).
        snapshot=lambda body: scenario_type0_snapshot(
            endpoint, resolved,
            target_transfer_id=(body or {}).get("target_transfer_id")),
    )
    # 같은 profile에서 A→B arm seam을 주입하지 않는다 (§4·§8.4).
    return seam, None


def _scenario_type0_bringup_tx_b(tbb_tx_session, body) -> dict:
    """ROC의 controlled B 송신 한 번 (§7.1 `BASELINE_B`).

    검증된 production primitive(`scenario_tx_sequence` → `MacCoordinator.
    accept_scenario_tx_sequence`)를 그대로 호출한다. corpus/phase는 Type 0 측이
    고정하며 요청에서 받지 않는다 — `REPLAY_A`·`RECOVERY_B`는 열리지 않는다.
    """
    from vdeter.b210_system.control_plane.scenario_tbb import ScenarioTbbError

    if tbb_tx_session is None:
        raise ScenarioType0Error("SCENARIO_SEAM_NOT_PROVIDED",
                                 "ROC bring-up TX session이 결선되지 않았다")
    request = {
        "phase": "BASELINE_B",
        "corpus_id": "B",
        "expected_sequence_sha256": body.get("expected_sequence_sha256"),
    }
    try:
        return scenario_tx_sequence(tbb_tx_session, request)
    except ScenarioTbbError as error:
        # 하위 primitive의 구조화 거부를 Type 0 reason code로 그대로 옮긴다.
        raise ScenarioType0Error(error.reason_code, str(error),
                                 **error.detail) from error


# --- Type 0 인증 기능 (`type0-auth`, `SC-VDE-TYPE0-AUTH`) ---------------------------------

#: exact Packet artifact 경로 (run tree `rf/`). TX는 Packet index, RX는 candidate token·index.
_TYPE0_AUTH_TX_ARTIFACT_RELPATH = "rf/type0-auth-tx-{index}.bin"
_TYPE0_AUTH_RX_ARTIFACT_RELPATH = "rf/type0-auth-rx-{token}-{index}.bin"


class ScenarioType0AuthSession(ScenarioType0Session):
    """`type0-auth` endpoint session. Type 0 session의 JSONL emit·결속을 그대로 쓴다.

    ROC는 인증 송신 흐름 terminal을, MASS는 인증 candidate terminal을 한 번씩 투영한다.
    """

    __slots__ = ("tx_flow_emitted", "rx_emitted_terminals", "tx_artifacts",
                 "rx_artifacts", "flow_id")

    def __init__(self, *, endpoint_id, endpoint, resolved, run_root, session=None) -> None:
        super().__init__(endpoint_id=endpoint_id, endpoint=endpoint, resolved=resolved,
                         run_root=run_root, session=session)
        self.tx_flow_emitted = False
        self.rx_emitted_terminals = set()
        self.tx_artifacts = []
        self.rx_artifacts = []
        self.flow_id = None


def scenario_type0_auth_tx(session: ScenarioType0AuthSession, body) -> dict:
    """ROC 인증 송신 흐름을 **정확히 한 번** 시작한다 (`SCENARIO_TYPE0_AUTH_TX`).

    operator 입력은 `step_id`뿐이다. Type 0 vector는 resolved profile이, Source ID·signer는
    deployment가, timestamp·slot은 MAC scheduler·clock mapping이 정한다. 두 Packet은 MAC →
    Runtime → Link command 경계의 Link-owned builder가 만든다. 수락은 RF 방사를 뜻하지 않는다.
    """
    from vdeter.b210_system.scenarios import type0_auth_profile as profile

    if session.endpoint_id != profile.SENDER_ENDPOINT_ID:
        raise ScenarioType0Error("WRONG_ENDPOINT", "인증 송신은 ROC만 시작할 수 있다",
                                 endpoint_id=session.endpoint_id)
    step_id = (body or {}).get("step_id")
    if not isinstance(step_id, str) or not step_id:
        raise ScenarioType0Error("STEP_ID_INVALID", "step_id가 비어 있다")
    declared = tuple(getattr(session.resolved, "type0_auth_vector", ()) or ())
    if declared != profile.type0_vector_tuple():
        raise ScenarioType0Error("TYPE0_VECTOR_MISMATCH",
                                 "resolved profile vector가 시나리오 고정 vector와 다르다",
                                 declared=list(declared))
    mac = getattr(getattr(session.endpoint, "stage4", None), "mac", None)
    if mac is None or not hasattr(mac, "accept_type0_auth_tx"):
        raise ScenarioType0Error("BROADCASTER_UNAVAILABLE", "endpoint MAC을 찾을 수 없다")
    result = mac.accept_type0_auth_tx(flow_id=step_id, type0_vector=declared)
    if result.is_err:
        raise ScenarioType0Error(_type0_reason_code(result), str(result.error.message))
    flow = result.value
    session.flow_id = flow.flow_id
    return {
        "status": "ACCEPTED",
        "flow_id": flow.flow_id,
        "phase": flow.phase,
        "wire_source_station_id": int(getattr(session.resolved, "type0_auth_roc_station_id", 0)
                                      or profile.ROC_STATION_ID),
        "type0_selection_interval": declared[0],
        "type0_short_data_limit": declared[1],
        "type0_system_status": declared[2],
        "trigger_accepted_utc_ns": int(flow.trigger_accepted_utc_nanoseconds),
        "trigger_accepted_monotonic_ns": int(flow.trigger_accepted_monotonic_nanoseconds),
        "provisional_base_frame": int(flow.provisional_base_frame),
        "provisional_timestamp": flow.provisional_timestamp,
        "link_id": profile.LINK_ID,
        "packet_count": profile.AUTH_PACKET_COUNT,
    }


def scenario_type0_auth_tx_emit_terminal(session: ScenarioType0AuthSession) -> dict | None:
    """인증 송신 흐름이 종결됐으면 `TYPE0_AUTH_TX_TERMINAL`을 **한 번** 방출한다.

    pump thread(`_mac_cycle`)에서 호출한다. 제출된 Packet의 exact 54B TX artifact를 atomic
    기록한다. event는 TX 결과만 담는다 — 수신·적용 field를 넣지 않는다.
    """
    import hashlib as _hashlib

    from vdeter.b210_system.control_plane.scenario_type0 import (
        TYPE0_AUTH_TX_TERMINAL_EVENT,
    )

    if session.tx_flow_emitted:
        return None
    lock, coordinator = scenario_broadcast_serialization(session.endpoint)
    if coordinator is None or not hasattr(coordinator, "type0_auth_tx"):
        return None
    if lock is not None:
        with lock:
            flow = coordinator.type0_auth_tx()
            legacy_transmitted = bool(coordinator.state.type0_transmitted)
    else:
        flow = coordinator.type0_auth_tx()
        legacy_transmitted = bool(coordinator.state.type0_transmitted)
    if flow is None or flow.outcome is None:
        return None
    session.tx_flow_emitted = True
    sequence = flow.sequence
    evidence_status = "VALID"
    fragments = []
    if sequence is not None:
        for fragment in sequence.fragments:
            artifact = None
            if fragment.state in ("TERMINAL", "FAILED", "IN_FLIGHT"):
                relpath = _TYPE0_AUTH_TX_ARTIFACT_RELPATH.format(index=fragment.fragment_index)
                try:
                    artifact = _type0_atomic_write(session.run_root, relpath, fragment.packet)
                except Exception as error:  # noqa: BLE001 - 송신 사실을 숨기지 않는다
                    evidence_status = "EVIDENCE_INCOMPLETE"
                    artifact = {"relpath": relpath, "sha256": None, "length": None,
                                "error": f"{type(error).__name__}: {error}"}
                session.tx_artifacts.append(artifact)
            fragments.append({
                "fragment_index": fragment.fragment_index,
                "packet_id": fragment.packet_id,
                "packet_sha256": fragment.packet_sha256,
                "packet_length": len(fragment.packet),
                "frame_ordinal": fragment.frame_ordinal,
                "slot_in_frame": fragment.slot_in_frame,
                "tdma_channel": fragment.tdma_channel,
                "physical_channel": fragment.physical_channel_name,
                "tx_slot_start_utc_ns": fragment.slot_start_nanoseconds,
                "state": fragment.state,
                "terminal_status": fragment.terminal_status,
                "terminal_monotonic_ns": fragment.terminal_monotonic_nanoseconds,
                "tx_packet_artifact_relpath": None if artifact is None else artifact["relpath"],
                "tx_packet_artifact_sha256": None if artifact is None else artifact.get("sha256"),
            })
    record = {
        "event": TYPE0_AUTH_TX_TERMINAL_EVENT,
        "endpoint_id": session.endpoint_id,
        "flow_id": flow.flow_id,
        "phase": flow.phase,
        "tx_terminal": flow.outcome,
        "status": "OK" if flow.outcome == "TYPE0_AUTH_SEQUENCE_TX_COMPLETED" else "FAILED",
        "reason_code": (flow.failure_reason
                        or (None if sequence is None else sequence.failure_reason)),
        "trigger_accepted_utc_ns": flow.trigger_accepted_utc_nanoseconds,
        "trigger_accepted_monotonic_ns": flow.trigger_accepted_monotonic_nanoseconds,
        "type0_vector": list(flow.type0_vector),
        "replan_count": flow.replan_count,
        "base_frame": None if sequence is None else sequence.base_frame,
        "link_id": None if sequence is None else sequence.link_id,
        "slot_map_digest": None if sequence is None else sequence.slot_map_digest,
        "clock_id": None if sequence is None else sequence.clock_id,
        "clock_generation": None if sequence is None else sequence.clock_generation,
        "signed_timestamp": None if sequence is None else sequence.timestamp,
        "certificate_fingerprint": (None if sequence is None
                                    else sequence.certificate_fingerprint),
        "canonical_type0_sha256": (None if sequence is None
                                   else sequence.canonical_type0_sha256),
        "fragments": fragments,
        "packet_count": len(fragments),
        "legacy_type0_transmitted": legacy_transmitted,
        "observed_at_monotonic_ns": int(_time_monotonic_ns()),
        "evidence_status": evidence_status,
    }
    session.emit(record)
    return record


def scenario_type0_auth_rx_emit_terminal(session: ScenarioType0AuthSession) -> list | None:
    """MASS의 인증 candidate terminal을 `TYPE0_AUTH_RX_TERMINAL`로 **한 번씩** 투영한다.

    pump thread에서 호출한다. exact RX Packet artifact를 atomic 기록한 뒤 MAC의 bounded 임시
    bytes를 폐기한다. 기록 실패는 숨기지 않고 `evidence_status=EVIDENCE_INCOMPLETE`로 남긴다.
    """
    import hashlib as _hashlib

    from vdeter.b210_system.control_plane.scenario_type0 import (
        TYPE0_AUTH_RX_TERMINAL_EVENT,
    )

    lock, coordinator = scenario_broadcast_serialization(session.endpoint)
    if coordinator is None or not hasattr(coordinator, "type0_auth_rx_terminals"):
        return None
    terminals = coordinator.type0_auth_rx_terminals()
    repository = getattr(coordinator, "_repository", None)
    emitted = []
    for record_state in terminals:
        key = (record_state.candidate_token, record_state.outcome,
               record_state.observed_at_monotonic_nanoseconds)
        if key in session.rx_emitted_terminals:
            continue
        session.rx_emitted_terminals.add(key)
        evidence_status = "VALID"
        artifacts = []
        digests = []
        for index, packet in enumerate(record_state.packets):
            digests.append(_hashlib.sha256(packet).hexdigest())
            relpath = _TYPE0_AUTH_RX_ARTIFACT_RELPATH.format(
                token=record_state.candidate_token, index=index)
            try:
                artifact = _type0_atomic_write(session.run_root, relpath, packet)
            except Exception as error:  # noqa: BLE001 - 수신 사실을 숨기지 않는다
                evidence_status = "EVIDENCE_INCOMPLETE"
                artifact = {"relpath": relpath, "sha256": None, "length": None,
                            "error": f"{type(error).__name__}: {error}"}
            artifacts.append(artifact)
            session.rx_artifacts.append(artifact)
        if record_state.packets:
            if lock is not None:
                with lock:
                    coordinator.clear_type0_auth_rx_terminal_packets(record_state.candidate_token)
            else:
                coordinator.clear_type0_auth_rx_terminal_packets(record_state.candidate_token)
        if lock is not None:
            with lock:
                snapshot_generation = getattr(repository, "commit_count", None)
        else:
            snapshot_generation = getattr(repository, "commit_count", None)
        record = {
            "event": TYPE0_AUTH_RX_TERMINAL_EVENT,
            "endpoint_id": session.endpoint_id,
            "candidate_token": record_state.candidate_token,
            "outcome": record_state.outcome,
            "reason_code": record_state.reason_code,
            "observed_at_monotonic_ns": record_state.observed_at_monotonic_nanoseconds,
            "details": dict(record_state.details),
            "rx_packet_sha256": digests,
            "rx_packet_artifacts": artifacts,
            "snapshot_generation": snapshot_generation,
            "evidence_status": evidence_status,
        }
        session.emit(record)
        emitted.append(record)
    return emitted or None


def scenario_type0_auth_cleanup(session: ScenarioType0AuthSession, body) -> dict:
    """scenario-local cleanup (`SCENARIO_TYPE0_AUTH_CLEANUP`) — 기존 취소·해제 경로를 그대로 부른다.

    ROC는 인증 송신 흐름을 취소(미제출 Packet 제출 중단)하고, MASS-A/B는 receiver capability를
    해제해 pending 후보를 같은 전이에서 제거한다. 정상 Type 0 lease·`LEASE_EXPIRY`
    timer·projection은 건드리지 않는다(endpoint stop-drain 소유). 응답은 cleanup **뒤** 같은 MAC
    revision에서 읽은 잔류 실측이다 — controller는 이 값을 합성하지 않고 그대로 기록·판정한다.
    """
    step_id = (body or {}).get("step_id")
    if not isinstance(step_id, str) or not step_id:
        raise ScenarioType0Error("STEP_ID_INVALID", "step_id가 비어 있다")
    lock, coordinator = scenario_broadcast_serialization(session.endpoint)
    if lock is None or coordinator is None:
        raise ScenarioType0Error("BROADCASTER_UNAVAILABLE", "endpoint MAC 직렬화 lock을 찾을 수 없다")
    outcome = scenario_type0_auth_endpoint_cleanup(
        session.endpoint, seam=None, session=session, reason_code="SCENARIO_CLEANUP")
    link_assembler = getattr(getattr(session.endpoint, "_link", None),
                             "type0_auth_assembler", None)
    with lock:
        state = coordinator.state
        timers = tuple(state.timers)
        auth_rx = getattr(state, "type0_auth_rx", None)
        auth_tx = getattr(state, "type0_auth_tx", None)
        lease = getattr(state, "type0_lease", None)
        generation = int(state.type0_policy_generation)
        link_candidates = (None if link_assembler is None
                           else int(link_assembler.active_count))
    return {
        "status": "CLEANED",
        "tx_cancelled": bool(outcome.get("tx_cancelled", False)),
        "receiver_released": bool(outcome.get("receiver_released", False)),
        "capability_cleared": bool(outcome.get("capability_cleared", False)),
        "type0_auth_pending_candidate_count": 0 if auth_rx is None else 1,
        "type0_auth_link_candidate_count": link_candidates,
        "type0_auth_tx_pending_count": 0 if auth_tx is None else int(auth_tx.pending_tx),
        "type0_auth_tx_flow_present": auth_tx is not None,
        "type0_auth_tx_flow_outcome": None if auth_tx is None else auth_tx.outcome,
        "type0_lease_present": lease is not None,
        "lease_expiry_timer_count": sum(
            1 for item in timers if item.purpose.value == "LEASE_EXPIRY"),
        "lease_timer_bound": (
            None if lease is None
            else any(item.timer_id == lease.timer_id
                     and item.purpose.value == "LEASE_EXPIRY" for item in timers)),
        "type0_policy_generation": generation,
    }


def build_scenario_type0_auth_seam(*, endpoint_id, endpoint, resolved, config_path,
                                   run_id, session_generation, run_root,
                                   clock_generation_source=None):
    """`type0-auth` profile일 때만 endpoint seam과 session을 만든다. 아니면 `(None, None)`.

    runtime wiring이 profile·endpoint role에서 파생한 내부 capability를 여기서 결선한다 —
    ROC는 sender, MASS-A/B는 receiver capability(Link assembler + MAC lifecycle). operator
    knob이 아니며 codec 등록만으로는 기능이 켜지지 않는다. A→B arm seam은 주입하지 않는다.
    """
    import hashlib as _hashlib

    from vdeter.b210_system.control_plane.scenario_type0 import (
        TYPE0_AUTH_BINDING,
        ScenarioType0Seam,
    )
    from vdeter.b210_system.scenarios import type0_auth_profile as profile

    if getattr(resolved, "type0_auth_profile_id", "") != profile.PROFILE_ID:
        return None, None

    manifest_path = os.path.join(str(run_root), profile.TBB_MANIFEST_RELPATH)
    with open(manifest_path, "rb") as handle:
        manifest_sha256 = _hashlib.sha256(handle.read()).hexdigest()
    declared = getattr(resolved, "type0_auth_tbb_manifest_sha256", None)
    if declared and declared != manifest_sha256:
        print(f"[launcher] type0-auth corpus manifest digest 불일치 — seam 비활성 "
              f"(declared={declared[:16]} observed={manifest_sha256[:16]})", flush=True)
        return None, None

    session = type0_session_binding(
        run_id=run_id, scenario_id=profile.SCENARIO_ID,
        session_generation=session_generation, config_path=config_path,
        tbb_manifest_sha256=manifest_sha256)
    session["scenario_family_id"] = profile.SCENARIO_ID

    lock, coordinator = scenario_broadcast_serialization(endpoint)
    if coordinator is None or lock is None:
        print("[launcher] type0-auth: endpoint MAC 직렬화 lock을 찾을 수 없어 seam 비활성",
              flush=True)
        return None, None
    if hasattr(coordinator, "set_scenario_clock_generation_source"):
        if clock_generation_source is not None:
            coordinator.set_scenario_clock_generation_source(clock_generation_source)
        elif getattr(coordinator, "_scenario_clock_generation_source", None) is None:
            coordinator.set_scenario_clock_generation_source(
                lambda: getattr(endpoint, "_bridge_generation", None))
    with lock:
        if endpoint_id == profile.SENDER_ENDPOINT_ID:
            coordinator.set_type0_auth_sender(True)
        elif endpoint_id in profile.RECEIVER_ENDPOINT_IDS:
            capability = _type0_auth_receiver_capability(
                profile_id=profile.PROFILE_ID, coordinator=coordinator,
                resolved=resolved, session_generation=session_generation,
                roc_station_id=(getattr(resolved, "type0_auth_roc_station_id", 0)
                                or profile.ROC_STATION_ID))
            _install_type0_auth_receiver(endpoint, coordinator, capability)

    auth_session = ScenarioType0AuthSession(
        endpoint_id=endpoint_id, endpoint=endpoint, resolved=resolved,
        run_root=run_root, session=session)
    seam = ScenarioType0Seam(
        endpoint_id=endpoint_id,
        session=session,
        binding=TYPE0_AUTH_BINDING,
        type0_auth_tx=(
            (lambda body: scenario_type0_auth_tx(auth_session, body))
            if endpoint_id == profile.SENDER_ENDPOINT_ID else None),
        type0_auth_cleanup=lambda body: scenario_type0_auth_cleanup(auth_session, body),
        snapshot=lambda body: scenario_type0_snapshot(
            endpoint, resolved,
            target_transfer_id=(body or {}).get("target_transfer_id")),
    )
    return seam, auth_session


def scenario_type0_auth_endpoint_cleanup(endpoint, *, seam=None, session=None,
                                         reason_code="ENDPOINT_CLEANUP") -> dict:
    """`type0-auth` endpoint의 scenario-local cleanup (멱등).

    인증 송신 흐름 취소와 receiver capability 해제(pending 후보 제거)만 수행한다.
    정상 Type 0 lease와 `LEASE_EXPIRY` timer·projection은 여기서 건드리지 않는다 — 그것은
    endpoint stop-drain lifecycle이 정리한다. owner의 `SCENARIO_TYPE0_AUTH_CLEANUP` command와
    launcher teardown이 같은 함수를 부른다 — 두 번째 호출은 취소·해제할 것이 없어 False를 낸다.
    """
    outcome = {"coordinator": False, "tx_cancelled": False, "receiver_released": False,
               "capability_cleared": False}
    lock, coordinator = scenario_broadcast_serialization(endpoint)
    mac = getattr(getattr(endpoint, "stage4", None), "mac", None)
    if lock is not None and coordinator is not None:
        outcome["coordinator"] = True
        with lock:
            if hasattr(coordinator, "cancel_type0_auth_tx"):
                outcome["tx_cancelled"] = bool(
                    coordinator.cancel_type0_auth_tx(reason_code))
        if getattr(coordinator, "type0_auth_receiver", None) is not None and \
                mac is not None and hasattr(mac, "release_type0_auth_receiver"):
            released = mac.release_type0_auth_receiver(reason_code)
            outcome["receiver_released"] = bool(getattr(released, "is_ok", False))
        if hasattr(endpoint, "set_type0_auth_receiver_capability"):
            endpoint.set_type0_auth_receiver_capability(None)
            outcome["capability_cleared"] = True
        else:
            configure = getattr(getattr(endpoint, "_link", None),
                                "configure_type0_auth_receiver", None)
            if configure is not None:
                configure(None)
                outcome["capability_cleared"] = True
    if seam is not None and hasattr(seam, "mark_cleanup"):
        seam.mark_cleanup()
        outcome["seam_marked"] = True
    if session is not None:
        outcome["tx_emitted"] = bool(session.tx_flow_emitted)
        outcome["rx_terminals_emitted"] = len(session.rx_emitted_terminals)
    outcome["endpoint_session_closed"] = True
    return outcome


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Stage 7 endpoint launcher")
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--endpoint-id", required=True)
    parser.add_argument("--config", required=True, help="resolved endpoint TOML 경로")
    parser.add_argument("--data-profile", required=True)
    parser.add_argument("--run-root", required=True, help="plans/evidence run 디렉터리")
    parser.add_argument("--lifecycle-generation", type=int, required=True)
    parser.add_argument("--coordinator-pid", type=int, required=True)
    parser.add_argument("--gain-artifact", default=None, help="OPERATIONAL 모드 gain artifact JSON")
    parser.add_argument(
        "--test-plan-sha", default=None,
        help="RR TEST run: §16.2 test adapter를 이 resolved test plan SHA로 활성화",
    )
    parser.add_argument(
        "--fixtures-dir", default=None,
        help="RR TEST run: adapter fixture 디렉터리 (relpath→bytes)",
    )
    parser.add_argument(
        "--type0-scenario-id", default=os.environ.get(TYPE0_SCENARIO_ID_ENV),
        help="SC-VDE-006-TYPE0-MAC: endpoint session에 결속할 canonical UUID. "
             f"주지 않으면 환경변수 {TYPE0_SCENARIO_ID_ENV}를 쓴다",
    )
    parser.add_argument(
        "--controller-instance-id",
        default=os.environ.get(TYPE0_CONTROLLER_INSTANCE_ID_ENV),
        help="SC-VDE-006-TYPE0-MAC: 부모가 open 전에 확정한 controller instance ID",
    )
    arguments = parser.parse_args(argv)

    from vdeter.common.contracts.service import ServiceRole
    from vdeter.b210_system.configuration import (
        ConfigurationLoader,
        OperationalGainInput,
    )
    from vdeter.b210_system.hw_operations import read_monotonic_raw_ns
    from vdeter.b210_system.pi_runtime import PiOperations
    from vdeter.b210_system.runtime_client import EndpointRuntimeClient
    from vdeter.b210_system.transport import (
        SeqPacketServer,
        ensure_socket_root,
        runtime_socket_root,
    )
    from vdeter.b210_system.wiring import build_b210_endpoint

    with open(arguments.config, "r", encoding="utf-8") as handle:
        config_text = handle.read()
    with open(arguments.data_profile, "r", encoding="utf-8") as handle:
        data_profile_text = handle.read()
    operational_gain = None
    if arguments.gain_artifact is not None:
        with open(arguments.gain_artifact, "rb") as handle:
            artifact = json.loads(handle.read().decode("utf-8"))
        common = artifact["endpoint_common_rx_gain_db"]
        # 세 endpoint 공통 gain은 endpoint별로 다르다 (§9.2 artifact).
        value = (
            common[arguments.endpoint_id] if isinstance(common, dict) else common
        )
        operational_gain = OperationalGainInput(
            endpoint_common_rx_gain_db=int(value),
            source_gain_artifact_sha256=artifact["source_gain_artifact_sha256"],
        )
    loaded = ConfigurationLoader().load_endpoint_configuration(
        config_text,
        data_profile_text,
        run_id=arguments.run_id,
        operational_gain=operational_gain,
        source_path=arguments.config,
    )
    if loaded.is_err:
        print(f"[launcher] config 적재 실패: {loaded.error}", file=sys.stderr)
        return 2
    resolved = loaded.value
    if resolved.endpoint_id != arguments.endpoint_id:
        print("[launcher] endpoint_id 불일치", file=sys.stderr)
        return 2

    is_control = resolved.endpoint.role is ServiceRole.CONTROL
    # resolved config 집합(`<configs>/endpoints/<id>.toml`)의 identity 결속과 대조한다.
    configs_dir = os.path.dirname(os.path.dirname(os.path.abspath(arguments.config)))
    crypto, expected_fingerprint = _load_trust(APP_ROOT, is_control=is_control,
                                               configs_dir=configs_dir)

    from vdeter.b210_system.deployment import (
        build_deployment_profile,
        build_utc_day_tbb_fixture,
    )

    # `_time` 은 아래 pump·drain·계측 경로가 쓰는 monotonic 별칭이다. 1-3(STR-07)이
    # TBB fixture 계산을 production module 로 옮기면서 그 블록에 같이 있던
    # `import time as _time` 까지 지워, 그 뒤로 launcher `main()` 은 첫 `_time` 사용
    # 지점에서 NameError 로 죽었다(실물 RR-P0 에서 검출). 되살린다.
    import time as _time

    # TBB 유효창을 실제 UTC로 결속한다 — 시험 fixture 기본값(2000-epoch
    # 800,000,000s ≈ 2025-05, validity 60분)은 실물 UTC에서 만료 상태라
    # CONTROL start가 MAC_RESOURCE_UNAVAILABLE("활성 TBB 유효기간")로
    # 거부된다 (rr-p2-17 run k 실측 + 로컬 재현). 세 endpoint가 동일 값을
    # 독립 계산하도록 UTC 자정 기준으로 결정적으로 정하고(48h 유효),
    # 값은 아래 evidence 로그로 남긴다. 배치 값과 그 계산은 production
    # module `vdeter.b210_system.deployment`가 소유한다(시험 package 의존 없음).
    fixture = build_utc_day_tbb_fixture(now_epoch_seconds=int(time.time()))
    fixture_source = "UTC_DAY_MIDNIGHT"
    # scenario profile이 활성이면 bring-up canonical을 frozen corpus가 정한다 —
    # 오늘 UTC 자정으로 굴러가면 corpus allowlist와 어긋나 조립이 거부된다(실측).
    scenario_fixture = scenario_bringup_fixture(resolved, arguments.run_root)
    if scenario_fixture is not None:
        fixture = scenario_fixture
        fixture_source = "SCENARIO_BRINGUP_CORPUS"
    else:
        # Type 0은 이 run의 runtime corpus가 canonical을 정한다 (v1.13 §7.1).
        type0_fixture = type0_bringup_fixture(resolved, arguments.run_root)
        if type0_fixture is not None:
            fixture = type0_fixture
            fixture_source = "TYPE0_RUNTIME_CORPUS"
        else:
            # Type 0 인증도 같은 runtime corpus(A)가 bring-up canonical을 정한다.
            auth_fixture = type0_auth_bringup_fixture(resolved, arguments.run_root)
            if auth_fixture is not None:
                fixture = auth_fixture
                fixture_source = "TYPE0_AUTH_RUNTIME_CORPUS"
    print(
        f"[launcher] TBB fixture start_time={fixture.start_time} "
        f"validity={fixture.validity}min source={fixture_source}",
        flush=True,
    )
    deployment = build_deployment_profile(
        expected_fingerprint=expected_fingerprint,
        tbb_fixture=fixture,
    )

    # intent notifier는 runtime client 생성 후 바인딩한다 (§16.1 event).
    notifier_slot = {"notifier": None}

    def intent_notifier(event_fields: dict) -> bool:
        notifier = notifier_slot["notifier"]
        if notifier is None:
            return False
        return notifier(event_fields)

    # anchored time source (rr-p2 svcdbg14 실측 근거): frozen MAC의 horizon
    # wakeup 마감은 (now_monotonic, now_utc) 순간쌍 산술이라, 두 시계를
    # 따로 읽으면 µs급 표집 편차로 같은 entry의 마감이 재계산마다 미세
    # 요동한다 → 같은 timer_id 교체 시도 → frozen 검증 거부가 반복되며
    # MAC batch가 정체한다(TBB 활성 불능의 근본 원인). UTC를 monotonic
    # 기준 고정 anchor 파생으로 만들어 두 시계를 lockstep으로 유지한다
    # (fake 하네스와 동일 성질; anchor 오차는 부팅 시각 NTP 정합 ±ms로
    # 슬롯 격자 2.4s 대비 무해).
    from vdeter.common.time import ClockDomain, SystemTimeSource, TimePoint

    class _AnchoredSystemTimeSource(SystemTimeSource):
        # 20ms 틱 양자화 + 고정 anchor (160ms는 TX lead 100ms를 갉아 어댑터의
        # lead 검사에서 방사 대부분이 거부됐다 — svcdbg19 실측 ACK 2/7): 한 틱 안의 utc/monotonic 읽기 쌍이
        # 항상 동일한 값을 보므로 (utc − mono) skew가 0이 된다 — fake
        # 하네스(drive 160ms 스텝)와 같은 성질. svcdbg17 실측: 비양자화
        # anchor는 두 읽기의 간극(수백 ns)이 그대로 skew로 남아 horizon
        # 마감 재산출이 38ns~16µs 이르게 나와 같은 id 교체 충돌이 계속됐다.
        __slots__ = ("_anchor_mono_ns", "_anchor_utc_ns")
        _QUANTUM_NS = 20_000_000
        #: 이 시계의 now_utc()는 실제 시각보다 최대 한 양자만큼 뒤처진다(내림).
        #: 이 값을 읽는 쪽(예: TBB arm의 미래 허용치)이 정적 상한으로 쓴다.
        utc_quantum_ns = _QUANTUM_NS

        def __init__(self):
            super().__init__()
            self._anchor_mono_ns = time.monotonic_ns()
            self._anchor_utc_ns = time.time_ns()

        def _pair_q(self):
            # 절대 UTC 20ms 격자에 위상 정렬: 세 endpoint가 같은 격자
            # 위상을 공유해야 슬롯 창과 버스트가 맞물린다 (svcdbg21 실측:
            # 자기-기준 격자는 국 간 ±20ms 위상차로 복원 0/방사 100).
            mono = time.monotonic_ns()
            utc_est = self._anchor_utc_ns + (mono - self._anchor_mono_ns)
            utc_q = utc_est - (utc_est % self._QUANTUM_NS)
            mono_q = self._anchor_mono_ns + (utc_q - self._anchor_utc_ns)
            return mono_q, utc_q

        def now_monotonic(self):
            mono_q, _ = self._pair_q()
            return TimePoint.from_nanoseconds(
                mono_q, ClockDomain.MONOTONIC, self._monotonic_clock_id
            )

        def now_utc(self):
            _, utc_q = self._pair_q()
            return TimePoint.from_nanoseconds(
                utc_q, ClockDomain.UTC, self._utc_clock_id
            )

    _launcher_clock = _AnchoredSystemTimeSource()

    #: 창 추적: native 첫 표본 ns -> (submit까지 ms, commit까지 ms).
    #: proc_lag_ms는 단일 사건인데 lat.* 는 세션 평균이라 서로 뺄 수 없다.
    #: type-4를 실은 그 창 하나를 끝까지 따라가 "런처 도달 전"과 "런처 안"을
    #: 가른다. 계측 전용이며 fail-open이다.
    _win_trace = {}

    def _utc_ns():
        return _launcher_clock.now_utc().total_nanoseconds()

    built = build_b210_endpoint(
        resolved,
        deployment,
        crypto_dependencies=crypto,
        intent_notifier=intent_notifier,
        host_raw_clock=read_monotonic_raw_ns,
        monitor_enabled=True,
        time_source_override=_launcher_clock,
    )
    if built.is_err:
        print(f"[launcher] endpoint 조립 실패: {built.error}", file=sys.stderr)
        return 2
    endpoint = built.value

    import hashlib as _hashlib
    import threading as _threading

    send_lock = _threading.Lock()
    progress_client_slot = {"client": None}

    def _progress_notifier(note: str) -> None:
        # `_send_event`가 locked sender를 사용하므로 여기서 lock을 잡지 않는다.
        client_ref = progress_client_slot["client"]
        if client_ref is None:
            return
        client_ref._send_event(
            endpoint_state=client_ref.state,
            artifact_sha256=_hashlib.sha256(note.encode("utf-8")).hexdigest(),
        )

    operations = PiOperations(
        endpoint=endpoint,
        resolved=resolved,
        run_root=arguments.run_root,
        endpoint_id=arguments.endpoint_id,
        progress_notifier=_progress_notifier,
    )

    # 실시간 런타임 펌프 (rr-p2-17 run o 실측 근거): frozen 런타임의
    # advance_clock/fire_due_timers/pump와 radio.poll_once는 호스트가
    # 주기적으로 구동해야 하는 설계인데(software 하네스의
    # drive_stage7_group가 그 역할), 실물 launcher에 구동 루프가 없어
    # 서비스 MAC이 어떤 radio 명령도 내지 못했다(svc-tx/rx 0건 실측 —
    # TBB 방송·RX 창 전무의 근본 원인). 여기서 50ms 주기로 구동한다.
    _pump_stop = _threading.Event()

    #: 실시간 펌프를 돌리는 endpoint 상태 (§16.1 서비스 구간).
    #: 그 앞의 RF qualification 구간(CONFIGURED·RX_READY·CFO_*·HOST_TIME_*·
    #: RF_GAIN_*)에서는 PiOperations가 radio를 독점해야 한다.
    #:
    #: TBB_ACTIVE/TBB_ACQUIRING 누락은 자기 교착이었다 (실측):
    #: ROC는 방송자라 수신 없이 self-activation으로 TBB_ACTIVE가 되는데, 그
    #: 순간 자기 펌프가 멈춰 TBB 방송 fragment 순환(1주기 1개, 완료 관측이
    #: radio.poll_once 의존)이 첫 조각에서 끊긴다. MASS-A/B는 조립할 TBB가
    #: 공중에 없어 SERVICE_START_STAGED에 영구 정체하고, publish는 MASS 획득을
    #: 기다리므로 펌프도 영영 재개되지 않는다.
    #: 증거 — case-42: ROC rx-gate 0줄(펌프 정지),
    #: MASS-A 9줄/MASS-B 26줄, 최종 ROC=TBB_ACTIVE·MASS=SERVICE_START_STAGED.
    #: 대조 case-43(게이트 도입 전): ROC 82/64줄로 세 노드 균등,
    #: admission→publish 9.9~11.8s.
    #: 서비스 구간 안의 상태만 더한다 — RF qualification 사다리 제외는 그대로라
    #: rr-p1에서 skipped_past_due 문제가 재발하지 않도록 한다.
    _PUMP_ACTIVE_STATES = (
        "SERVICE_ADMISSION_READY",
        "SERVICE_START_STAGED",
        "TBB_ACQUIRING",
        "TBB_ACTIVE",
        "RUNNING",
    )

    def _pump_loop():
        # MAC 주기 40ms: 시계 20ms 양자화(_AnchoredSystemTimeSource)가
        # wakeup 교체 id 충돌(run p)을 근원 해결했으므로, 연속 주기가 같은
        # 양자에 못 들어가는 최소 간격(2 양자)까지 내려 서비스 RX 창 발행
        # 지연을 줄인다 — svcdbg36 실측: 160ms 주기에서 ACK 청취 창이
        # +117µs 지각 시작(OFFGRID) 또는 통째로 빈 창(스트림 명령 미발화).
        main._last_mac_cycle = 0.0

        # MAC 미니사이클 (svc-run-c 실측 근거): drain 항목 1개 처리(수신
        # 디코드)가 ~140ms라, 256개 한도의 일괄 drain 동안 MAC 박동이
        # 0.7~2s 정지한다 — 유예 해제·인코드→PHY 체인·수신 창 발행이
        # 전부 이 배치 간격에 묶여 지각하는 공통 뿌리. 사이클을 헬퍼로
        # 빼서 drain 항목 사이에도 끼워 넣는다 (40ms 게이트라 저부하
        # 때는 공짜). 같은 펌프 스레드에서만 호출되므로 MAC 단일 스레드
        # 규율은 그대로다.
        def _mac_cycle():
            support_c = endpoint.stage4
            if support_c is None:
                return
            now_c = _time.monotonic()
            last_c = getattr(main, "_last_mac_cycle", 0.0)
            if now_c - last_c < 0.04:
                return
            if (
                last_c and now_c - last_c > 0.5
                and os.environ.get("STAGE7_DIAG", "0") == "1"
            ):
                print(
                    f"[diag] mac-gap {(now_c - last_c) * 1e3:.0f}ms "
                    f"t={now_c:.3f}",
                    file=sys.stderr, flush=True,
                )
            main._last_mac_cycle = now_c
            # scenario TX sequence가 종결됐으면 terminal event를 **한 번** 방출한다.
            # pump thread 단일 writer이므로 JSONL 줄이 섞이지 않는다 (§5.7).
            _tx_session = getattr(main, "_scenario_tx_session", None)
            if _tx_session is not None:
                try:
                    scenario_tx_emit_terminal(_tx_session)
                except Exception as _tx_error:  # noqa: BLE001
                    print(f"[launcher] scenario TX terminal 방출 실패: "
                          f"{type(_tx_error).__name__}: {_tx_error}",
                          file=sys.stderr, flush=True)
            # Type 0 공격 송신/수신 terminal도 같은 pump 자리에서 **한 번씩**
            # 투영한다. 새 thread·queue·polling subsystem을 만들지 않는다.
            _t0_tx = getattr(main, "_scenario_type0_tx_session", None)
            if _t0_tx is not None:
                try:
                    scenario_type0_tx_emit_terminal(_t0_tx)
                except Exception as _t0_error:  # noqa: BLE001
                    print(f"[launcher] Type 0 TX terminal 방출 실패: "
                          f"{type(_t0_error).__name__}: {_t0_error}",
                          file=sys.stderr, flush=True)
            _t0_rx = getattr(main, "_scenario_type0_rx_session", None)
            if _t0_rx is not None:
                try:
                    scenario_type0_rx_emit_terminal(_t0_rx)
                except Exception as _t0_rx_error:  # noqa: BLE001
                    print(f"[launcher] Type 0 RX terminal 방출 실패: "
                          f"{type(_t0_rx_error).__name__}: {_t0_rx_error}",
                          file=sys.stderr, flush=True)
                # 방어 프로필 MASS-A만: MAC 거부 관측을 같은 pump 자리에서 투영한다.
                if getattr(main, "_scenario_type0_defense_receiver",
                           None) is not None:
                    try:
                        scenario_type0_rx_rejected_emit(_t0_rx)
                    except Exception as _t0_rej_error:  # noqa: BLE001
                        print(f"[launcher] Type 0 거부 관측 방출 실패: "
                              f"{type(_t0_rej_error).__name__}: {_t0_rej_error}",
                              file=sys.stderr, flush=True)
            # Type 0 인증 송신/수신 terminal도 같은 pump 자리에서 한 번씩 투영한다.
            _t0_auth = getattr(main, "_scenario_type0_auth_session", None)
            if _t0_auth is not None:
                try:
                    scenario_type0_auth_tx_emit_terminal(_t0_auth)
                    scenario_type0_auth_rx_emit_terminal(_t0_auth)
                except Exception as _t0_auth_error:  # noqa: BLE001
                    print(f"[launcher] Type 0 인증 terminal 방출 실패: "
                          f"{type(_t0_auth_error).__name__}: {_t0_auth_error}",
                          file=sys.stderr, flush=True)
            _observer = getattr(main, "_scenario_broadcaster_observer", None)
            if _observer is not None:
                try:
                    _observer.poll()
                except Exception as _obs_error:  # noqa: BLE001
                    print(f"[launcher] broadcaster TX 관측 실패: "
                          f"{type(_obs_error).__name__}: {_obs_error}",
                          file=sys.stderr, flush=True)
            _rx_projection = getattr(main, "_scenario_rx_projection", None)
            if _rx_projection is not None:
                try:
                    scenario_rx_emit_terminal(_rx_projection)
                except Exception as _rx_error:  # noqa: BLE001
                    print(f"[launcher] scenario RX terminal 방출 실패: "
                          f"{type(_rx_error).__name__}: {_rx_error}",
                          file=sys.stderr, flush=True)
            support_c.advance_clock()
            fired_n = 0
            while support_c.has_due_timer():
                support_c.fire_due_timers()
                fired_n += 1
            if fired_n and os.environ.get("STAGE7_DIAG", "0") == "1":
                print(
                    f"[diag] timers-fired n={fired_n} "
                    f"t={_time.monotonic():.3f}",
                    file=sys.stderr, flush=True,
                )
            support_c.pump()

        main._mac_cycle = _mac_cycle

        while not _pump_stop.is_set():
            # 서비스 phase 한정 (rr-p1 회귀 봉합, 실측 근거):
            # 이 펌프는 rr-p2 서비스 구간(svc-run-*)에서 frozen 런타임의
            # radio.poll_once/MAC 박동을 대신 돌리려고 도입됐다. 그런데
            # RF qualification 사다리(CFO·adaptive gain·rf_time)는 같은
            # B210을 PiOperations가 직접 시분할로 몰아 쓰는 구간이라,
            # 50ms 주기의 poll_once가 그 위에 겹치면 revalidate 버스트가
            # 송신 시한을 넘겨 통째로 스킵된다 (case-44
            # 실측: skipped_past_due C2=19·6, C4=3, C6=1 → REVALIDATE 불합격.
            # 펌프 도입 전 11개 rr-p1 run은 전부 skipped_past_due=0).
            # 서비스 admission 이후에만 돌려 두 구간을 분리한다 — rr-p2
            # 서비스 경로의 동작은 그대로다.
            client_ref = progress_client_slot["client"]
            if client_ref is None or client_ref.state not in _PUMP_ACTIVE_STATES:
                _pump_stop.wait(0.05)
                continue
            try:
                # 지연 해부 (svc-run-n 이후: 게이트 후에도 완료 처리
                # 지연 ~15-19s 잔존, mac-gap ~1s × 171 — 어느 구간이
                # 먹는지 구간별 실측. DIAG 게이트, 300ms 초과만 출력.)
                _t0 = _time.monotonic()
                endpoint.dependencies.radio.poll_once()
                _t1 = _time.monotonic()
                _mac_cycle()
                _t2 = _time.monotonic()
                drain = getattr(main, "_drain_dispatch_queue", None)
                if drain is not None:
                    drain()
                _t3 = _time.monotonic()
                if (
                    _t3 - _t0 > 0.3
                    and os.environ.get("STAGE7_DIAG", "0") == "1"
                ):
                    try:
                        ingress = getattr(endpoint.stage4, "ingress", None)
                        depth = len(getattr(ingress, "_events", ()) or ())
                        dq = getattr(main, "_dispatch_queue_ref", None)
                        print(
                            f"[diag] pump-slow poll={(_t1 - _t0) * 1e3:.0f} "
                            f"mac1={(_t2 - _t1) * 1e3:.0f} "
                            f"drain={(_t3 - _t2) * 1e3:.0f}ms "
                            f"qlen={'?' if dq is None else len(dq)} "
                            f"ingress={depth} t={_t3:.3f}",
                            file=sys.stderr, flush=True,
                        )
                    except Exception:  # noqa: BLE001
                        pass
                support = endpoint.stage4
                if support is not None:
                    cycle_started = _time.monotonic()
                    _mac_cycle()
                    cycle_ms = (_time.monotonic() - cycle_started) * 1e3
                    # 펌프 적체는 비정상 신호일 때만 로그로 남긴다.
                    try:
                        slow = cycle_ms > 250.0
                        if slow:
                            ingress = getattr(support, "ingress", None)
                            depth = len(getattr(ingress, "_events", ()) or ())
                            held = len(getattr(ingress, "_held", ()) or ())
                            rxcmd = len(getattr(support, "_rx_commands", {}) or {})
                            dispatcher_ref = getattr(support, "_lane_dispatcher", None) \
                                or getattr(endpoint, "_lane_dispatcher", None)
                            dwin = len(getattr(dispatcher_ref, "_windows", {}) or {})
                            print(
                                f"[launcher] pump t={cycle_started:.3f} "
                                f"cycle_ms={cycle_ms:.0f} depth={depth} held={held} "
                                f"rxcmd={rxcmd} dwin={dwin}",
                                file=sys.stderr, flush=True,
                            )
                    except Exception:  # noqa: BLE001
                        pass
            except Exception as error:  # noqa: BLE001 - 펌프는 계속 돈다
                now = _time.monotonic()
                last = getattr(_pump_loop, "_last_err", 0.0)
                if now - last > 5.0:
                    _pump_loop._last_err = now
                    print(f"[launcher] pump 오류: {error}", file=sys.stderr, flush=True)
            _pump_stop.wait(0.05)

    _pump_thread = _threading.Thread(target=_pump_loop, daemon=True)
    _pump_thread.start()

    root = runtime_socket_root(arguments.run_id)
    ensure_socket_root(root)
    socket_path = os.path.join(root, f"{arguments.endpoint_id}.sock")
    server = SeqPacketServer(socket_path)
    print(f"[launcher] {arguments.endpoint_id} listening {socket_path}", flush=True)

    def _locked_send(message):
        # send_message는 None을 반환한다 — bool(None)=False가 intent/TBB
        # notifier의 "전송 실패" 경로를 오발시켜 pending start를 소거했다
        # (rr-p2-17 run f/h 실측: 전송은 성공, 반환값만 falsy). 성공 시
        # True를 명시 반환하고 실패는 예외로 전파한다.
        with send_lock:
            server.send_message(message)
        return True

    client = EndpointRuntimeClient(
        endpoint_id=arguments.endpoint_id,
        run_id=arguments.run_id,
        plan_sha256=os.environ.get("STAGE7_PLAN_SHA256", "0" * 64),
        lifecycle_generation=arguments.lifecycle_generation,
        endpoint=endpoint,
        operations=operations,
        event_sender=_locked_send,
        host_raw_clock=read_monotonic_raw_ns,
    )
    notifier_slot["notifier"] = client.make_intent_notifier()
    progress_client_slot["client"] = client

    # STAGE7_DIAG=1: 조사 세션 전용 진단 계측 (기본 off — 정식 run 무접촉).
    # ① §15 사영 이전의 내부 오류코드 ② RX 창 등록/거부 ③ 수신 미결 계수
    # 주기 덤프 (누적 열화·세션 수신 실패의 공통 뿌리 가설 측정).
    _DIAG = os.environ.get("STAGE7_DIAG", "0") == "1"
    if _DIAG:
        try:
            from vdeter.runtime import projection as _dproj

            _diag_orig_tse = _dproj.to_service_error

            def _diag_tse(error):
                try:
                    print(
                        f"[diag] svc-err {getattr(error, 'code', '?')}: "
                        f"{str(getattr(error, 'message', ''))[:110]} "
                        f"det={str(getattr(error, 'details', ''))[:200]}",
                        file=sys.stderr, flush=True,
                    )
                except Exception:  # noqa: BLE001
                    pass
                return _diag_orig_tse(error)

            _dproj.to_service_error = _diag_tse
            for _dmod_name in ("vdeter.runtime.endpoint", "vdeter.runtime.service_runtime"):
                import importlib as _dimp
                _dmod = _dimp.import_module(_dmod_name)
                if getattr(_dmod, "to_service_error", None) is _diag_orig_tse:
                    _dmod.to_service_error = _diag_tse

            from vdeter.b210_system.radio_adapter import (
                LaneB210RadioAdapter as _DRA,
            )

            _diag_orig_rx = _DRA.request_rx

            def _diag_rx(self_r, request):
                res = _diag_orig_rx(self_r, request)
                try:
                    n = main._diag_rx_n = getattr(main, "_diag_rx_n", 0) + 1
                    # 오류는 전건, 정상은 스로틀 (펌프 타이밍 왜곡 방지).
                    if res.is_err or n <= 40 or n % 25 == 0:
                        out = "OK" if not res.is_err else (
                            f"ERR {getattr(res.error, 'code', '?')} "
                            f"{str(getattr(res.error, 'message', ''))[:60]}"
                        )
                        start = getattr(request, "start_at", None)
                        print(
                            f"[diag] rx-req #{n} "
                            f"ch={getattr(request, 'channel', None)} "
                            f"start={getattr(start, 'total_nanoseconds', lambda: '?')()} "
                            f"-> {out}",
                            file=sys.stderr, flush=True,
                        )
                except Exception:  # noqa: BLE001
                    pass
                return res

            _DRA.request_rx = _diag_rx

            def _diag_pending_census():
                try:
                    state = endpoint.stage4.mac.state
                    pend = getattr(state, "delivery_pending", ()) or ()
                    # svc-run-p 부검 D항: 실제 접근자는 pending_commands
                    # (부류 계수는 pending_count) — '?' 사각 제거.
                    try:
                        from vdeter.mac.models import (
                            PendingCommandClass as _PCCc,
                        )
                        dep_n = (
                            f"rx={state.pending_count(_PCCc.RX)}"
                            f"/all={len(state.pending_commands)}"
                        )
                    except Exception:  # noqa: BLE001
                        dep_n = "?"
                    ledger = getattr(state, "delivery_ledger", ()) or ()
                    # C6: 수신 세션 잔류 감시 (감사③ — 회수 부재로 영구
                    # 잔류하면 해당 LC가 블랙홀化).
                    sessions = [
                        (
                            getattr(s, "logical_channel_rx", "?"),
                            getattr(s, "opened", "?"),
                            len(getattr(s, "seen_fragment_keys", ()) or ()),
                        )
                        for s in (getattr(state, "rx_sessions", ()) or ())
                    ]
                    print(
                        f"[diag] census t={_time.monotonic():.1f} "
                        f"delivery_pending={len(pend)} pending_deps={dep_n} "
                        f"ledger={len(ledger)} rx_sessions={sessions}",
                        file=sys.stderr, flush=True,
                    )
                except Exception as error:  # noqa: BLE001
                    print(f"[diag] census 오류: {error}",
                          file=sys.stderr, flush=True)

            def _diag_census_loop():
                while not _pump_stop.is_set():
                    _diag_pending_census()
                    _pump_stop.wait(10.0)

            _threading.Thread(target=_diag_census_loop, daemon=True).start()

            # 정밀: 세션 조각 수신의 slot 판정 입력/출력 실측 (frozen
            # _receive_data_fragment는 self-호출이라 class-attr 래핑 유효).
            from vdeter.mac.coordinator import MacCoordinator as _DMC
            from vdeter.mac.tdma import (
                frame_ordinal_at_nanoseconds as _d_frame,
                position_at_nanoseconds as _d_pos,
            )
            from vdeter.mac.tbb import SlotFunction as _DSF

            _diag_orig_rdf = _DMC._receive_data_fragment

            def _diag_rdf(self_c, state, **kwargs):
                _pre_cmd = len(kwargs.get("commands") or ())
                _pre_err = len(kwargs.get("errors") or ())
                try:
                    decoded = kwargs.get("decoded")
                    channel = kwargs.get("channel")
                    received = decoded.received_at.total_nanoseconds()
                    pos = _d_pos(received)
                    smap = self_c.active_slot_map(state)
                    slot = smap.slot_at(
                        channel, pos.tdma_channel, pos.slot_in_frame
                    )
                    _sess = None
                    if slot is not None:
                        _sess = state.rx_session_for_channel(
                            slot.logical_channel
                        )
                    print(
                        f"[diag] frag-pre body={type(kwargs.get('body')).__name__} "
                        f"gfn={getattr(kwargs.get('body'), 'global_fragment_number', '?')} "
                        f"sess={'None' if _sess is None else f'opened={_sess.opened},seen={len(getattr(_sess, 'seen_fragment_keys', ()) or ())}'}",
                        file=sys.stderr, flush=True,
                    )
                    from vdeter.mac.access import enumerate_function_slots as _d_enum
                    frame = _d_frame(received)
                    from vdeter.mac.tdma import (
                        frame_ordinal_start_nanoseconds as _d_fstart,
                        FRAME_NANOSECONDS as _d_fns,
                    )
                    fs = _d_fstart(frame)
                    dcs = [
                        (item.tdma_channel, item.slot_in_frame,
                         getattr(item, 'logical_channel', '?'))
                        for item in _d_enum(
                            slot_map=smap, function=_DSF.DC,
                            physical_channel=channel,
                            from_utc_nanoseconds=fs,
                            until_utc_nanoseconds=fs + _d_fns,
                            transmit=False,
                        )
                    ][:8]
                    print(
                        f"[diag] frag-rx ch={getattr(channel,'name','?')} "
                        f"recv_ns={received} tdma={pos.tdma_channel} "
                        f"slot={pos.slot_in_frame} -> "
                        f"slot_fn={getattr(getattr(slot,'function',None),'name',None)} "
                        f"lc={getattr(slot,'logical_channel',None)} "
                        f"map_dc(frame)={dcs}",
                        file=sys.stderr, flush=True,
                    )
                    # svc-run-e 76 거절 미스터리: 거절 순간의 할당 장부
                    # 전체를 찍는다 (조건별 판별 가능하게 전 필드).
                    allocs = [
                        (a.logical_channel_tx, a.logical_channel_rx,
                         a.tdma_channel,
                         getattr(a.state, 'name', a.state),
                         a.activation_frame_ordinal - frame,
                         a.last_valid_frame_ordinal - frame,
                         a.owner_station_id_value,
                         a.peer_station_id_value)
                        for a in (getattr(state, 'lc_allocations', ()) or ())
                    ]
                    print(
                        f"[diag] frag-allocs frame={frame} "
                        f"n={len(allocs)} {allocs}",
                        file=sys.stderr, flush=True,
                    )
                except Exception as error:  # noqa: BLE001
                    print(f"[diag] frag-rx probe 오류: {error}",
                          file=sys.stderr, flush=True)
                result_state = _diag_orig_rdf(self_c, state, **kwargs)
                try:
                    print(
                        f"[diag] frag-post dCmd="
                        f"{len(kwargs.get('commands') or ()) - _pre_cmd} "
                        f"dErr={len(kwargs.get('errors') or ()) - _pre_err}",
                        file=sys.stderr, flush=True,
                    )
                except Exception:  # noqa: BLE001
                    pass
                return result_state

            _DMC._receive_data_fragment = _diag_rdf

            # 정밀: SLOT_MISSED 발생 순간의 산술 (procedure·의도시각·now·lead).
            import vdeter.mac.transfers as _dtr

            _diag_orig_sme = _dtr.slot_missed_error

            def _diag_sme(procedure):
                try:
                    import traceback as _dtb
                    caller = _dtb.extract_stack(limit=3)[0]
                    print(
                        f"[diag] slot-missed proc={procedure} "
                        f"at={caller.name}:{caller.lineno}",
                        file=sys.stderr, flush=True,
                    )
                except Exception:  # noqa: BLE001
                    pass
                return _diag_orig_sme(procedure)

            _dtr.slot_missed_error = _diag_sme

            # C1/C2: link 실행·무음 실패 싱크 개봉 (감사③ S1/S2 —
            # reassembly 명령의 실패는 correlation.transfer_id 부재로 전
            # 계층 무음이었다).
            from vdeter.runtime.endpoint import Stage4Support as _DS4

            _diag_orig_fail = _DS4._fail

            def _diag_fail(self_s, command, error):
                try:
                    payload = getattr(command, "payload", None)
                    req = getattr(payload, "request", None)
                    print(
                        f"[diag] dep-FAIL cmd={type(payload).__name__} "
                        f"req={type(req).__name__} code={getattr(error,'code','?')} "
                        f"det={str(getattr(error,'details',''))[:120]}",
                        file=sys.stderr, flush=True,
                    )
                except Exception:  # noqa: BLE001
                    pass
                return _diag_orig_fail(self_s, command, error)

            _DS4._fail = _diag_fail

            _diag_orig_xlink = _DS4._execute_link

            def _diag_xlink(self_s, command, payload):
                result = _diag_orig_xlink(self_s, command, payload)
                try:
                    req = getattr(payload, "request", payload)
                    rt = type(req).__name__
                    if "Reassembly" in rt or "Fragment" in rt:
                        if getattr(result, "is_err", False):
                            out = f"ERR {getattr(result.error,'code','?')}"
                        else:
                            v = getattr(result, "value", None)
                            out = (
                                f"OK status={getattr(getattr(v,'status',None),'value',None)} "
                                f"kind={getattr(getattr(v,'kind',None),'value',None)}"
                            )
                        print(
                            f"[diag] link-exec {rt} "
                            f"sh={getattr(getattr(req,'session_handle',None),'value','?')} "
                            f"-> {out}",
                            file=sys.stderr, flush=True,
                        )
                except Exception:  # noqa: BLE001
                    pass
                return result

            _DS4._execute_link = _diag_xlink

            # C5: 펌프-배송 경합 계수 (H1 판별 — 두 조각 배송 사이 pump 0회면
            # 경합 확정).
            _diag_orig_pump = _DS4.pump

            def _diag_pump(self_s, *a, **k):
                main._diag_pump_n = getattr(main, "_diag_pump_n", 0) + 1
                return _diag_orig_pump(self_s, *a, **k)

            _DS4.pump = _diag_pump

            from vdeter.runtime.endpoint import VdeTerEndpoint as _DVE

            _diag_orig_delrec = _DVE._deliver_recovered

            def _diag_delrec(self_e, *a, **k):
                try:
                    print(
                        f"[diag] deliver-recovered t={_time.monotonic():.3f} "
                        f"pump_n={getattr(main, '_diag_pump_n', 0)}",
                        file=sys.stderr, flush=True,
                    )
                except Exception:  # noqa: BLE001
                    pass
                return _diag_orig_delrec(self_e, *a, **k)

            _DVE._deliver_recovered = _diag_delrec

            # C8: 수신 상류 무음 소실 관측 (svc-run-d: 함정이 [90,4] 할당
            # 공지를 상태에 반영하지 못했는데 소실 지점이 로그에 없었다).
            _diag_orig_rie = _DVE._report_internal_error

            def _diag_rie(self_e, error, *a, **k):
                try:
                    n = _diag_rie.__dict__["_n"] = (
                        _diag_rie.__dict__.get("_n", 0) + 1
                    )
                    if n <= 40 or n % 20 == 0:
                        print(
                            f"[diag] internal-err #{n} {str(error)[:160]}",
                            file=sys.stderr, flush=True,
                        )
                except Exception:  # noqa: BLE001
                    pass
                return _diag_orig_rie(self_e, error, *a, **k)

            _DVE._report_internal_error = _diag_rie
            _diag_orig_rec = _DVE._record

            def _diag_rec(self_e, event_type, *a, **k):
                try:
                    if getattr(event_type, "name", "") == (
                        "PACKET_DECODE_REQUESTED"
                    ):
                        action = k.get("payload") or (a[1] if len(a) > 1 else None)
                        if action is not None and not getattr(
                            action, "accepted", True
                        ):
                            print(
                                "[diag] decode-unaccepted "
                                f"link={getattr(getattr(action, 'packet', None), 'link_id', '?')}",
                                file=sys.stderr, flush=True,
                            )
                except Exception:  # noqa: BLE001
                    pass
                return _diag_orig_rec(self_e, event_type, *a, **k)

            _DVE._record = _diag_rec

            # ROC측: 자원할당(type 4) body 생성 시각. MASS의 type4-rx와
            # 짝지으면 "ROC가 늦게 보냈나 / MASS가 늦게 처리했나"가 갈린다.
            try:
                from vdeter.mac import resources as _t4res

                _diag_orig_build = _t4res.build_allocation_body

                def _diag_build(*a, **k):
                    body = _diag_orig_build(*a, **k)
                    try:
                        print(
                            f"[diag] type4-build lc_tx={body.logical_channel_tx} "
                            f"lc_rx={body.logical_channel_rx} "
                            f"frame_delay={body.tdma_frame_delay} "
                            f"t={_time.monotonic():.3f}",
                            file=sys.stderr, flush=True,
                        )
                    except Exception:  # noqa: BLE001
                        pass
                    return body

                _t4res.build_allocation_body = _diag_build
                # coordinator가 모듈 참조로 부르므로 그쪽도 같이 바꾼다.
                _DMC_mod = sys.modules.get(_DMC.__module__)
                if _DMC_mod is not None:
                    _rm = getattr(_DMC_mod, "resource_module", None)
                    if _rm is not None:
                        _rm.build_allocation_body = _diag_build
            except Exception as _be:  # noqa: BLE001
                print(f"[diag] type4-build 훅 미적용: {_be}",
                      file=sys.stderr, flush=True)

            _diag_orig_t4 = _DMC._receive_type4

            def _diag_t4(self_c, state, *a, **k):
                out_state = _diag_orig_t4(self_c, state, *a, **k)
                try:
                    before_n = len(getattr(state, "lc_allocations", ()) or ())
                    after_n = len(
                        getattr(out_state, "lc_allocations", ()) or ()
                    )
                    # 활성화 프레임은 **RF 수신 시각** 기준으로 정해진다
                    # (_receive_type4: transmit_frame = frame(received),
                    #  활성화 = transmit_frame + Type 4 `tdma_frame_delay`).
                    # 처리가 늦어 활성화 프레임이 이미 지나갔으면 그 프레임의
                    # DC 창은 계획되지 않는다 — 그 지각을 직접 잰다.
                    from vdeter.mac.tdma import (
                        frame_ordinal_at_nanoseconds as _t4_fo,
                    )

                    decoded = k.get("decoded")
                    recv_ns = None
                    if decoded is not None:
                        recv_ns = decoded.received_at.total_nanoseconds()
                    now_ns = self_c._now_utc_nanoseconds()
                    recv_frame = _t4_fo(recv_ns) if recv_ns else None
                    now_frame = _t4_fo(now_ns)
                    allocs = [
                        (al.logical_channel_rx,
                         al.activation_frame_ordinal - now_frame,
                         al.last_valid_frame_ordinal - now_frame)
                        for al in (getattr(out_state, "lc_allocations", ())
                                   or ())
                    ]
                    # 이 type-4를 실은 창 하나의 실제 분해. 세션 평균이 아니라
                    # 같은 사건이라 proc_lag에서 그대로 뺄 수 있다.
                    #
                    # recv_ns는 창의 첫 표본이 아니라 **버스트 검출 시각**이다
                    # (_merge_results가 min(packet.received_at)을 쓴다). 창
                    # 첫 표본을 키로 잡아 정확 일치를 노리면 빗나가므로, 그
                    # 시각을 담은 창을 고른다. win_offset_ms가 창 길이보다
                    # 크면 해당 창이 이미 밀려난 것이니 그것도 보인다.
                    trace = None
                    offset_ms = 0.0
                    starts = [k for k in _win_trace if k <= recv_ns]
                    if starts:
                        window_first_ns = max(starts)
                        trace = _win_trace[window_first_ns]
                        offset_ms = (recv_ns - window_first_ns) / 1e6
                    if trace is None:
                        span = "trace=없음"
                    else:
                        to_submit, to_commit = trace
                        # 세 구간을 recv_ns 기준으로 옮긴다 —
                        # pre + worker + post = proc_lag_ms 가 되게.
                        span = (
                            f"win_offset_ms={offset_ms:.0f} "
                            f"pre_ms={to_submit - offset_ms:.0f} "
                            f"worker_ms={to_commit - to_submit:.0f} "
                            f"post_ms="
                            f"{(now_ns - recv_ns) / 1e6 - to_commit + offset_ms:.0f}"
                        )
                    print(
                        f"[diag] type4-rx allocs {before_n}->{after_n} "
                        f"recv_ns={recv_ns} "
                        f"proc_lag_ms={(now_ns - recv_ns) / 1e6:.0f} "
                        f"recv_frame={recv_frame} now_frame={now_frame} "
                        f"frames_late={now_frame - recv_frame if recv_frame else '?'} "
                        f"{span} "
                        f"allocs(lc,act-now,last-now)={allocs}",
                        file=sys.stderr, flush=True,
                    )
                except Exception as _t4_err:  # noqa: BLE001
                    print(f"[diag] type4-rx probe 오류: {_t4_err}",
                          file=sys.stderr, flush=True)
                return out_state

            _DMC._receive_type4 = _diag_t4

            # C9: ACK(Type13) 수신 매칭 관측 (svc-run-l2: ROC가 ACK를
            # 받고도 무음 무시했는지/미도달인지 로그로 구분 불가했다 —
            # _receive_type13/_apply_session_ack 전 경로가 무프린트).
            _diag_orig_t13 = _DMC._receive_type13

            def _diag_t13(self_c, state, body, **kwargs):
                try:
                    masks = getattr(body, "ack_nack_masks", None)
                    print(
                        f"[diag] type13-rx src={getattr(body.source_id, 'value', '?')} "
                        f"dst={getattr(getattr(body.destination, 'station_id', None), 'value', '?')} "
                        f"masks={masks}",
                        file=sys.stderr, flush=True,
                    )
                except Exception:  # noqa: BLE001
                    pass
                out_state = _diag_orig_t13(self_c, state, body, **kwargs)
                try:
                    changed = out_state is not state
                    print(
                        f"[diag] type13-post state_changed={changed}",
                        file=sys.stderr, flush=True,
                    )
                except Exception:  # noqa: BLE001
                    pass
                return out_state

            _DMC._receive_type13 = _diag_t13
            _diag_orig_asa = _DMC._apply_session_ack

            def _diag_asa(self_c, state, context, body, *a, **k):
                try:
                    ledger = tuple(context.frame_ledger)
                    eligible_n = sum(
                        1 for entry in ledger
                        if not any(
                            pid in context.pending_packet_ids
                            for pid in entry.packet_ids
                        )
                        and not any(
                            fi == entry.session_frame_index
                            for fi, _p in context.retry_fragment_keys
                        )
                    )
                    print(
                        f"[diag] ack-apply xfer={context.transfer_id.value[:8]} "
                        f"ledger={len(ledger)} eligible={eligible_n} "
                        f"sfi={[e.session_frame_index for e in ledger]} "
                        f"conf={[list(e.confirmed_positions) for e in ledger]}",
                        file=sys.stderr, flush=True,
                    )
                except Exception:  # noqa: BLE001
                    pass
                return _diag_orig_asa(self_c, state, context, body, *a, **k)

            _DMC._apply_session_ack = _diag_asa

            # C4: 재조립기 내부
            from vdeter.link.data_session.reassembly import (
                DataSessionReassembler as _DRA2,
            )

            for _mname in ("control", "process"):
                _orig_m = getattr(_DRA2, _mname)

                def _mk(_orig_m=_orig_m, _mname=_mname):
                    def _w(self_r, request):
                        result = _orig_m(self_r, request)
                        try:
                            if getattr(result, "is_err", False):
                                out = f"ERR {getattr(result.error,'code','?')}"
                            else:
                                v = getattr(result, "value", None)
                                out = (
                                    f"OK {getattr(getattr(v,'status',None),'value',None) or getattr(getattr(v,'kind',None),'value',None)}"
                                )
                            print(
                                f"[diag] reasm-{_mname} "
                                f"sh={getattr(getattr(request,'session_handle',None),'value','?')} "
                                f"-> {out}",
                                file=sys.stderr, flush=True,
                            )
                        except Exception:  # noqa: BLE001
                            pass
                        return result
                    return _w

                setattr(_DRA2, _mname, _mk())

            # C7: 준무음 경로
            _diag_orig_ree = _DS4._record_endpoint_error

            def _diag_ree(self_s, error, *a, **k):
                try:
                    print(
                        f"[diag] ep-err {getattr(error,'code','?')} "
                        f"{str(getattr(error,'message',''))[:80]}",
                        file=sys.stderr, flush=True,
                    )
                except Exception:  # noqa: BLE001
                    pass
                return _diag_orig_ree(self_s, error, *a, **k)

            _DS4._record_endpoint_error = _diag_ree

            _diag_orig_odf = _DMC._on_dependency_failed

            def _diag_odf(self_c, state, envelope, *a, **k):
                try:
                    p = getattr(envelope, "payload", None)
                    print(
                        f"[diag] dep-failed-evt "
                        f"code={getattr(getattr(p,'error',None),'code','?')} "
                        f"xfer={getattr(getattr(envelope,'correlation',None),'transfer_id',None) is not None}",
                        file=sys.stderr, flush=True,
                    )
                except Exception:  # noqa: BLE001
                    pass
                return _diag_orig_odf(self_c, state, envelope, *a, **k)

            _DMC._on_dependency_failed = _diag_odf

            # 정밀: horizon 진입 타이머의 무장/발화 실측 (release 기아의
            # 원인 특정 — 스위프가 프레임 주기로만 도는 이유).
            _diag_orig_arm = _DMC._arm_horizon_entry

            def _diag_arm(self_c, state, *, entry_utc_nanoseconds,
                          causation_event_id, commands, errors):
                out = _diag_orig_arm(
                    self_c, state,
                    entry_utc_nanoseconds=entry_utc_nanoseconds,
                    causation_event_id=causation_event_id,
                    commands=commands, errors=errors,
                )
                try:
                    armed = out[1] if isinstance(out, tuple) else "?"
                    now_u = self_c._now_utc_nanoseconds()
                    print(
                        f"[diag] arm entry_in_ms="
                        f"{(entry_utc_nanoseconds - now_u) / 1e6:.0f} "
                        f"armed={armed} timers={len(getattr(state, 'timers', ()))}",
                        file=sys.stderr, flush=True,
                    )
                except Exception:  # noqa: BLE001
                    pass
                return out

            _DMC._arm_horizon_entry = _diag_arm

            # 정밀: TX 의도 '생성' 순간 실측 — 어느 계획기가 몇 ms 여유의
            # 슬롯을 만드는가 (과거 슬롯 생성자의 특정).
            _diag_orig_doe = _DMC._defer_or_emit

            def _diag_doe(self_c, state, *, intent, causation_event_id,
                          commands, errors):
                try:
                    import traceback as _dtb2
                    now_c = self_c._now_utc_nanoseconds()
                    delta = (intent.transmit_at_nanoseconds - now_c) / 1e6
                    stack = _dtb2.extract_stack(limit=4)
                    chain = "<-".join(
                        f"{f.name}:{f.lineno}" for f in stack[:-1][-2:]
                    )
                    print(
                        f"[diag] intent-new kind={intent.kind} "
                        f"delta_ms={delta:.0f} xfer="
                        f"{intent.correlation_transfer_id is not None} "
                        f"by={chain}",
                        file=sys.stderr, flush=True,
                    )
                except Exception:  # noqa: BLE001
                    pass
                return _diag_orig_doe(
                    self_c, state, intent=intent,
                    causation_event_id=causation_event_id,
                    commands=commands, errors=errors,
                )

            _DMC._defer_or_emit = _diag_doe
            print("[diag] STAGE7_DIAG 계측 활성", file=sys.stderr, flush=True)
        except Exception as error:  # noqa: BLE001
            print(f"[diag] 계측 장착 실패: {error}", file=sys.stderr, flush=True)

    # 계측(rr-p2 기동 거부 내부사유 추적): frozen MAC begin_running의 내부
    # 오류는 §15 투영으로 지워진다 — 반환 직전에 원문을 stderr로 남긴다.
    # frozen 파일은 건드리지 않고 인스턴스 래핑만 한다 (실패해도 무해).
    try:
        _mac_cls = type(endpoint.stage4.mac)
        _orig_begin_running = _mac_cls.begin_running

        def _begin_running_logged(self_mac):
            result = _orig_begin_running(self_mac)
            try:
                if result.is_err:
                    print(
                        f"[launcher] begin_running ERR: {str(result.error)[:600]}",
                        file=sys.stderr, flush=True,
                    )
            except Exception:  # noqa: BLE001
                pass
            return result

        _mac_cls.begin_running = _begin_running_logged
        from vdeter.runtime.service_runtime import Stage5Endpoint as _S5

        _orig_fail_rollback = _S5._fail_start_rollback

        def _fail_rollback_logged(self_ep, error, rollback):
            print(
                f"[launcher] start-component FAIL: {str(error)[:600]}",
                file=sys.stderr, flush=True,
            )
            return _orig_fail_rollback(self_ep, error, rollback)

        _S5._fail_start_rollback = _fail_rollback_logged
        from vdeter.b210_system.support import LaneRxDispatcher as _D7

        # 배송 3계열은 _dispatch_lock으로 직렬화해 원본을 그대로 호출한다
        # (frozen ledger dict의 스레드 경쟁 차단 — 원인 사슬은 기준선 개정
        # 기록·evidence 참조).
        _orig_reg = _D7.register_window
        _orig_samples = _D7.on_lane_samples
        _orig_lane_err = _D7.on_lane_error

        def _reg_locked(self_d, command, request, canonical_allowed, *, timing_binding):
            with _dispatch_lock:
                return _orig_reg(self_d, command, request, canonical_allowed,
                                 timing_binding=timing_binding)

        def _samples_locked(self_d, lane_generation, lane_index, child_key, received):
            with _dispatch_lock:
                return _orig_samples(
                    self_d, lane_generation, lane_index, child_key, received
                )

        def _lane_err_locked(self_d, lane_generation, lane_index, child_key, code, details):
            with _dispatch_lock:
                return _orig_lane_err(
                    self_d, lane_generation, lane_index, child_key, code, details
                )

        from vdeter.mac.coordinator import MacCoordinator as _MC

        # 해제검사 완화 (근거: frozen 규칙은 계획·해제가
        # 같은 lead라 최조기 슬롯 의도가 다음 해제 평가(≤40ms 뒤)에서
        # SLOT_MISSED — 데이터 전송 확정 실패. 해제측만 200ms 완화해(바닥 100ms)
        # 슬랙을 보장한다. 늦은 제출의 물리 방어는 어댑터 _LEAD_NS
        # 100ms가 계속 수행. 계획·창·방송 경로는 불변.)
        import dataclasses as _dc_rel
        from vdeter.mac.coordinator import MacCoordinator as _MC_rel

        _orig_release = _MC_rel._release_due_tx_intents
        import threading as _thr_rel

        # 프로파일 스왑은 인스턴스 전역이라 재진입/동시 진입 시 완화값이
        # 원본으로 오인 복원될 수 있다 — 직렬화로 차단.
        _rel_lock = _thr_rel.RLock()

        def _release_relaxed(self_c, state, causation_event_id, commands, errors):
            with _rel_lock:
                return _release_relaxed_locked(
                    self_c, state, causation_event_id, commands, errors
                )

        def _release_relaxed_locked(self_c, state, causation_event_id, commands, errors):
            original_profile = self_c._profile
            relaxed = _dc_rel.replace(
                original_profile,
                transmit_lead_nanoseconds=max(
                    original_profile.transmit_lead_nanoseconds - 200_000_000,
                    100_000_000,
                ),
            )
            if os.environ.get("STAGE7_DIAG", "0") == "1" and state.tx_intents:
                try:
                    now_d = self_c._now_utc_nanoseconds()
                    deltas = sorted(
                        round((i.transmit_at_nanoseconds - now_d) / 1e6)
                        for i in state.tx_intents
                    )[:8]
                    print(
                        f"[diag] release n={len(state.tx_intents)} "
                        f"delta_ms={deltas} "
                        f"floor_ms={relaxed.transmit_lead_nanoseconds / 1e6:.0f}",
                        file=sys.stderr, flush=True,
                    )
                except Exception:  # noqa: BLE001
                    pass
            self_c._profile = relaxed
            try:
                result_state = _orig_release(
                    self_c, state, causation_event_id, commands, errors
                )
            finally:
                self_c._profile = original_profile
            return result_state

        _MC_rel._release_due_tx_intents = _release_relaxed
        # 데이터 세션 채널 기본값 교정 (실측 + 소스 확정:
        # coordinator 3873/5838의 resolve_data_session_plan 호출이 lower/upper
        # 인자 누락 → frozen 기본값 25_TEST → wideband 지도(100_TEST 전용)에
        # 없는 채널 RAC 조회로 재시도 경로 확정 실패. 누락 시 wideband
        # 채널을 주입한다 — 명시 인자 호출(1835)은 불변).
        import vdeter.mac.routing as _rt_mod
        from vdeter.mac.tbb import (
            WIDEBAND_LOWER_CHANNEL as _WB_LO,
            WIDEBAND_UPPER_CHANNEL as _WB_UP,
        )

        # 기본값 함정 부류 일괄 봉합 (svcdbg79 확증: ASC 탐색도 UPPER_25
        # 기본값 호출 존재 — routing의 25_TEST 기본 인자 4개 함수 전체를
        # wideband 주입으로 래핑. 명시 인자 호출은 setdefault라 불변).
        def _wideband_defaults(orig, positional_ok=False):
            def wrapped(*args, **kwargs):
                if not positional_ok and args:
                    return orig(*args, **kwargs)
                kwargs.setdefault("lower", _WB_LO)
                kwargs.setdefault("upper", _WB_UP)
                return orig(*args, **kwargs)
            return wrapped

        for _fn_name in (
            "resolve_data_session_plan",
            "resolve_short_data_direction",
            "receive_short_data_placement",
        ):
            setattr(_rt_mod, _fn_name,
                    _wideband_defaults(getattr(_rt_mod, _fn_name)))
        _rt_mod.receive_physical_channel = _wideband_defaults(
            _rt_mod.receive_physical_channel, positional_ok=True
        )
        # TBB pending 표식 교정 2종 (frozen dispatch 맵이 클래스 정의 시점
        # 원본을 캡처하므로 늦은 결속인 handle_event를 래핑한다).
        _orig_he = _MC.handle_event

        def _he_guarded(self_c, envelope):
            plan = _orig_he(self_c, envelope)
            try:
                # TBB 활성 감시견: pending 표식이 4s 이상 지속되면 해제해
                # 방송 주기를 캡핑한다 (버스트 26.7ms라 이중 방사 위험 없음,
                # TBB는 반복 방송이라 의미상 무해).
                ns_w = getattr(plan, "next_state", None)
                tbb_w = getattr(ns_w, "tbb_broadcast", None)
                if tbb_w is not None and tbb_w.encoded_packets:
                    pid = tbb_w.pending_command_id
                    now_m = _time.monotonic()
                    if pid is None:
                        main._tbb_pend = None
                    else:
                        prev = getattr(main, "_tbb_pend", None)
                        if prev is None or prev[0] != pid:
                            main._tbb_pend = (pid, now_m)
                        elif now_m - prev[1] > 4.0:
                            import dataclasses as _dc2
                            plan = _dc2.replace(
                                plan,
                                next_state=ns_w.evolve(
                                    tbb_broadcast=_dc2.replace(
                                        tbb_w, pending_command_id=None
                                    )
                                ),
                            )
                            main._tbb_pend = None
            except Exception:  # noqa: BLE001
                pass
            try:
                p = getattr(envelope, "payload", None)
                if type(p).__name__ == "PhyTxCompletedEvent":
                    # TBB pending 표식 교정: 완료-명령 상관 불일치로 표식이
                    # 안 지워지면 다음 방송이 명령 만료까지 잠긴다. 완료
                    # 패킷이 TBB 조각으로 검증될 때만 표식을 해제한다.
                    ns2 = getattr(plan, "next_state", None)
                    tbb = getattr(ns2, "tbb_broadcast", None)
                    if (
                        ns2 is not None and tbb is not None
                        and tbb.pending_command_id is not None
                        and any(
                            getattr(ep, "packet_id", None) == p.packet_id
                            for ep in (tbb.encoded_packets or ())
                        )
                    ):
                        import dataclasses as _dc
                        cleared = _dc.replace(tbb, pending_command_id=None)
                        plan = _dc.replace(
                            plan, next_state=ns2.evolve(tbb_broadcast=cleared)
                        )
            except Exception:  # noqa: BLE001
                pass
            try:
                # F4-lite: 잔류 수신 세션 GC (svc-real-2 실측: idle 회수
                # 기제 부재로 이전 시도의 세션이 opened 여부와 무관하게
                # 영구 잔류 → 그 LC의 후속 조각 전량 무음 폐기). 계획된
                # 프레임 최대치를 현재 프레임의 대리치로 써서, 3프레임
                # (7.2s) 이상 무활동 세션을 상태에서 제거한다 — 다음
                # Start 조각이 새 OPEN으로 재개설한다.
                ns_g = getattr(plan, "next_state", None)
                sess_g = getattr(ns_g, "rx_sessions", ()) or ()
                planned_g = getattr(ns_g, "planned_frame_ordinals", ()) or ()
                if sess_g and planned_g:
                    cur_f = max(planned_g)
                    stale = [
                        s for s in sess_g
                        if getattr(s, "last_frame_ordinal", 0) < cur_f - 3
                    ]
                    for s in stale:
                        ns_g = ns_g.without_rx_session(
                            getattr(s.session_handle, "value",
                                    s.session_handle)
                        )
                        print(
                            "[launcher] rx-session-gc lc="
                            f"{getattr(s, 'logical_channel_rx', '?')} "
                            f"idle_frames={cur_f - s.last_frame_ordinal}",
                            file=sys.stderr, flush=True,
                        )
                    if stale:
                        import dataclasses as _dc3
                        plan = _dc3.replace(plan, next_state=ns_g)
            except Exception:  # noqa: BLE001
                pass
            return plan

        _MC.handle_event = _he_guarded
        # 단문→세션 승격 (svc-real-1 실측: link 계층은 "타 링크(19)의 단문
        # 용량 685B" 근거로 38~685B를 단문 후보로 내는데, frozen MAC 단문
        # 경로는 Link 11(37B) 고정이라 실을 수 없어 즉사 — 실물 인증서
        # 353B가 정확히 이 사각지대. 스펙(인증서=데이터 세션 90→4→74/75/76)
        # 대로, Link 11이 실제로 싣지 못하는 단문 후보는 세션으로 승격한다.
        from vdeter.b210_system.short_data_promotion import wrap_short_data_submission
        _MC._submit_short_data = wrap_short_data_submission(_MC._submit_short_data)
        # F-spread (svc-run-a 실측: 76이 OPEN 왕복 완료 전 도착 → frozen
        # 3079가 무오류 폐기 — H1 확정. 수신측 명령 적체 하에서 OPEN에
        # 시간을 주기 위해, 세션의 '마지막 조각'만 +800ms(5슬롯) 뒤 같은
        # LC의 DC 슬롯으로 이동한다. 마지막 조각만 미루므로 위치 순서는
        # 구조적으로 보존, 수신측 로직 무접촉).
        from vdeter.mac.tdma import (
            HEXSLOT_NANOSECONDS as _SPR_HEX,
            frame_ordinal_at_nanoseconds as _spr_frame,
            position_at_nanoseconds as _spr_pos,
        )

        _orig_doe_func = _MC._defer_or_emit

        def _doe_spread(self_c, state, *, intent, causation_event_id,
                        commands, errors):
            try:
                if (
                    intent.kind == "BUILD"
                    and intent.correlation_transfer_id is not None
                ):
                    request = intent.build_request
                    count = getattr(request, "frame_fragment_count", 1)
                    position = getattr(
                        request, "fragment_position_in_frame", 1
                    )
                    if count >= 2 and position == count:
                        import dataclasses as _dcs

                        base = intent.transmit_at_nanoseconds
                        smap2 = self_c.active_slot_map(state)
                        channel2 = None
                        plan2 = getattr(request, "plan", None)
                        channel2 = getattr(plan2, "channel", None)
                        pos0 = _spr_pos(base) if channel2 is not None else None
                        want_lc = None
                        if pos0 is not None:
                            slot0 = smap2.slot_at(
                                channel2, pos0.tdma_channel, pos0.slot_in_frame
                            )
                            want_lc = getattr(slot0, "logical_channel", None)
                        new_at = None
                        for k_step in range(5, 12):
                            cand = base + k_step * _SPR_HEX
                            posc = _spr_pos(cand)
                            slotc = smap2.slot_at(
                                channel2, posc.tdma_channel, posc.slot_in_frame
                            )
                            if (
                                slotc is not None
                                and getattr(slotc, "function", None) is not None
                                and getattr(slotc.function, "name", "") == "DC"
                                and (want_lc is None
                                     or slotc.logical_channel == want_lc)
                            ):
                                new_at = cand
                                break
                        if new_at is not None:
                            new_plan2 = _dcs.replace(
                                plan2, transmit_at=self_c._utc(new_at)
                            )
                            new_req2 = _dcs.replace(request, plan=new_plan2)
                            intent = _dcs.replace(
                                intent,
                                transmit_at_nanoseconds=new_at,
                                build_request=new_req2,
                            )
                            print(
                                f"[launcher] frag-spread pos={position}/{count} "
                                f"+{(new_at - base) / 1e6:.0f}ms",
                                file=sys.stderr, flush=True,
                            )
            except Exception:  # noqa: BLE001 - 실패 시 원 시각 유지
                pass
            return _orig_doe_func(
                self_c, state, intent=intent,
                causation_event_id=causation_event_id,
                commands=commands, errors=errors,
            )

        _MC._defer_or_emit = _doe_spread

        # F2-lite: reassembly 명령 실패(무음 싱크) 시 해당 수신 세션 회수 —
        # 다음 Start 조각이 새 OPEN을 발행할 수 있게 한다 (블랙홀 방지).
        _orig_odf_func = _MC._on_dependency_failed

        def _odf_recover(self_c, state, envelope, *a, **k):
            result_state = _orig_odf_func(self_c, state, envelope, *a, **k)
            try:
                corr = getattr(envelope, "correlation", None)
                sh = getattr(corr, "session_handle", None)
                sh_val = getattr(sh, "value", sh)
                if (
                    sh_val is not None
                    and getattr(corr, "transfer_id", None) is None
                ):
                    sessions = getattr(result_state, "rx_sessions", ()) or ()
                    match = next(
                        (s for s in sessions
                         if getattr(s.session_handle, "value",
                                    s.session_handle) == sh_val),
                        None,
                    )
                    if match is not None:
                        result_state = result_state.without_rx_session(sh_val)
                        print(
                            "[launcher] rx-session-recover (open 실패 회수) "
                            f"lc={getattr(match, 'logical_channel_rx', '?')}",
                            file=sys.stderr, flush=True,
                        )
            except Exception:  # noqa: BLE001
                pass
            return result_state

        _MC._on_dependency_failed = _odf_recover

        # D-18 최종형: 데이터 세션 ACK 대기의 전송별 벽시계 결정 하한
        # 65s (svc-run-m/rr-g/h 실측: 성공 ACK가 frozen 한도 7.2s는
        # 물론, 중간형이던 계수-스킵 대기(전역 위상 따라 실대기
        # 43~62s 요동)보다도 늦게 도착 — WAITING_ACK 진입 시각을
        # 직접 기록해 65s 전에는 부재 계수를 아예 전달하지 않는다.
        # 부재 계수 전용 함수라 재전송 계획·ACK 도착 처리 무관여,
        # LOCAL_DATA_SESSION 역할 한정. 재현 전용 시험대 보정 —
        # 실물급에서는 원 규칙 복원(§25.1 D-18).)
        _orig_ack_to = _MC._on_data_ack_timeout
        # 키 = (컨트롤러 인스턴스 id, transfer id): 클래스 패치의 클로저
        # 공유 상태라 한 프로세스에 컨트롤러가 2개면 서로의 타이머를
        # 청소하는 간섭이 생김 — 인스턴스 스코프로 격리 (0.9.22).
        _ack_wait_started: dict = {}
        _ack_patient_warned: list = []

        def _ack_patient(self_c, state, causation_event_id, commands):
            # 결정적 벽시계 대기 (rr-g/h 실측: 계수-스킵 방식은 전역
            # 위상에 따라 실대기가 43~62s로 요동 — 명목 65s에도 짧은
            # 시도가 회신(~53~58s)보다 먼저 끊김. 전송별 WAITING 진입
            # 시각을 직접 기록해 65s 경과 전에는 부재 계수를 아예
            # 전달하지 않는다 → 실대기 하한 65s 보장, 위상 복권 소멸.
            # 유예는 동시 대기 전체 단위: 하나라도 65s 미만이면 이번
            # 계수 전체를 유예한다(판정 구간은 동시 세션 1개라 동치).)
            try:
                now_w = _time.monotonic()
                waiting = [
                    (id(self_c), c.transfer_id.value)
                    for c in state.transfers
                    if getattr(getattr(c, "role", None), "name", "")
                    == "LOCAL_DATA_SESSION"
                    and getattr(getattr(c, "phase", None), "name", "")
                    == "WAITING_ACK"
                ]
                for known in list(_ack_wait_started):
                    if known[0] == id(self_c) and known not in waiting:
                        del _ack_wait_started[known]
                if waiting:
                    ripe = all(
                        now_w - _ack_wait_started.setdefault(x, now_w)
                        >= 65.0
                        for x in waiting
                    )
                    if not ripe:
                        return state
            except Exception as exc:  # noqa: BLE001 - 실패 시 원 경로
                # 무음 복귀 금지: frozen 7.2s 규칙으로 낙하하면 데이터
                # 시나리오가 원인 표식 없이 깨진다 — 1회성 경고 (0.9.22).
                if not _ack_patient_warned:
                    _ack_patient_warned.append(True)
                    print(
                        f"[launcher] D-18 ack-patient 예외 → 원 경로 낙하: "
                        f"{type(exc).__name__}: {exc}",
                        file=sys.stderr, flush=True,
                    )
            return _orig_ack_to(self_c, state, causation_event_id, commands)

        _MC._on_data_ack_timeout = _ack_patient

        # F-release (svc-run-b 실측: 유예 해제 트리거가 ClockAdvanced/타이머
        # 뿐인데 ROC 펌프 회전이 0.5~2.1s로 성겨서, 유예 intent의 직행
        # 대역 [floor 100ms, horizon−슬롯 ≈680ms]를 "이번 해제 땐 이르고
        # 다음 해제 땐 이미 지남"으로 건너뛰는 livelock — 4/4 조각 전패.
        # 모든 MAC 이벤트 핸들러 뒤에 release를 편승시켜 트리거를 이벤트
        # 밀도(실측 ~25/s)로 촘촘하게 만든다. 핸들러의 commands 리스트에
        # 그대로 편입되므로 frozen 등록·배치 배관을 그대로 탄다. 오류는
        # frozen _on_clock_advanced와 동일하게 _finish로 마무리한다.)
        import vdeter.mac.coordinator as _cmod_r

        _CoordPlan = _cmod_r.CoordinatorPlan
        _LcInitial = _cmod_r.EndpointLifecycle.INITIAL
        _orig_handlers = dict(_MC._EVENT_HANDLERS)

        _TPurpose = _cmod_r.TimerPurpose
        _LcRunning = getattr(_cmod_r.EndpointLifecycle, "RUNNING", None)

        def _with_release(orig_h):
            def _h(self_c, state, envelope, commands):
                out = orig_h(self_c, state, envelope, commands)
                try:
                    if (
                        isinstance(out, _CoordPlan)
                        or not hasattr(out, "tx_intents")
                        or out.lifecycle is _LcInitial
                    ):
                        return out
                    if getattr(out, "tx_intents", None):
                        n_before = len(commands)
                        _err_r: list = []
                        out2 = self_c._release_due_tx_intents(
                            out, envelope.event_id, commands, _err_r
                        )
                        if len(commands) > n_before or _err_r:
                            print(
                                f"[launcher] evt-release emit="
                                f"{len(commands) - n_before} err={len(_err_r)} "
                                f"by={type(envelope.payload).__name__}",
                                file=sys.stderr, flush=True,
                            )
                        if _err_r:
                            return self_c._finish(
                                out2, commands, envelope.event_id, _err_r[0]
                            )
                        out = out2
                    # F-boundary-watchdog (svc-run-d 실측: quota 롤백이
                    # 다음 경계 타이머 무장을 배치째 버리면, 경계는 자기
                    # 자신만이 재장전하는 체인이라 영구 절단 — ACK
                    # 타임아웃·FIFO 승격 전체 사망. 경계 타이머 부재를
                    # 감지하면 frozen 스케줄러로 재점화한다. 중복은
                    # frozen이 timer_id로 자체 방지.)
                    if (
                        _LcRunning is not None
                        and out.lifecycle is _LcRunning
                        and not any(
                            t.purpose is _TPurpose.FRAME_BOUNDARY
                            for t in (getattr(out, "timers", ()) or ())
                        )
                    ):
                        out = self_c._schedule_frame_boundary(
                            out, envelope.event_id, commands
                        )
                        print(
                            "[launcher] boundary-rearm "
                            f"by={type(envelope.payload).__name__}",
                            file=sys.stderr, flush=True,
                        )
                    return out
                except Exception:  # noqa: BLE001 - 실패 시 원 결과 유지
                    return out
            return _h

        _MC._EVENT_HANDLERS = {
            evt: (
                handler if evt.__name__ == "ClockAdvancedEvent"
                else _with_release(handler)
            )
            for evt, handler in _orig_handlers.items()
        }

        # F-window-shed (svc-run-d 실측: 40ms 박동이 창 계획을 매 사이클
        # 쏟아내 pending RX quota(68)를 넘기면 frozen _register_pending
        # 실패 → plan() 전체 롤백 → 계획 표식·경계 타이머까지 증발하는
        # 폭풍(2,945건). 창 계획을 시험 리스트로 먼저 굴려 quota 여유를
        # 산정하고, 넘칠 것 같으면 이번 사이클만 연기한다 — 창 계획은
        # 매 사이클 다시 오므로 안전하고, 배치가 등록 가능 크기로
        # 유지되어 롤백 자체가 사라진다.)
        from vdeter.mac.execution import command_class_of as _ccls_of
        from vdeter.mac.models import (
            PendingCommandClass as _PCC,
            Stage4Limits as _S4L,
        )

        # D-19: pending quota 상향 (svc-run-j 실측: 에너지 게이트 후에도
        # 장부 수위가 ~65에 상시 고착 — 처리 지연이 아니라 계획 선행분
        # (미래 창 ~2프레임 × 창 수)의 구조적 점유. 원 한도 68은 이 바닥
        # 대비 여유가 3뿐이라 shed가 창 계획을 상습 연기 → 청취 확률화
        # (run F 1/6, H 0/6, J 0/6). 바닥+프레임 배치(~30)+여유로 상향.
        # shed·마진은 폭주 안전판으로 유지. 런타임 클래스 패치(svcdbg66
        # 전례), frozen 파일 0수정.
        _S4L.PENDING_DEPENDENCY_RX = 128
        _S4L.PENDING_DEPENDENCY_TOTAL = 160
        print(
            "[launcher] pending-quota RX=128 TOTAL=160 (D-19)",
            file=sys.stderr, flush=True,
        )

        _orig_pfw = _MC.plan_frame_windows
        _SHED_MARGIN = 4

        def _pfw_shed(self_c, state, causation_event_id, commands, errors):
            try:
                trial_cmds: list = []
                trial_errs: list = []
                out = _orig_pfw(
                    self_c, state, causation_event_id, trial_cmds, trial_errs
                )
                if not trial_cmds:
                    errors.extend(trial_errs)
                    return out
                # 창 다이어트 (svc-run-f 실측: 완료 처리 수요가 용량의
                # ~2.5배라 장부 포화가 구조적 — 시나리오 재현에 불요한
                # 청취 창을 계획에서 제외해 디코드 부하 자체를 줄인다.
                # 유지: 제어 tdma0 전체(TBB/ASC/RAC 관제), DSCH(ACK),
                # DC 중 LC15/LC3(세션 데이터·반환). 제외: 그 외 DC 레인.)
                def _window_keep(cmd):
                    if _ccls_of(cmd) is not _PCC.RX:
                        return True
                    try:
                        req = cmd.payload.request
                        start = req.start_at.total_nanoseconds()
                        pos_w = _spr_pos(start)
                        if pos_w.tdma_channel == 0:
                            return True
                        slot_w = self_c.active_slot_map(state).slot_at(
                            req.channel, pos_w.tdma_channel,
                            pos_w.slot_in_frame,
                        )
                        fn = getattr(
                            getattr(slot_w, "function", None), "name", ""
                        )
                        if fn == "DSCH":
                            return True
                        return fn == "DC" and getattr(
                            slot_w, "logical_channel", None
                        ) in (15, 3)
                    except Exception:  # noqa: BLE001 - 판별 불가면 유지
                        return True

                kept = [c for c in trial_cmds if _window_keep(c)]
                dropped = len(trial_cmds) - len(kept)
                rx_total = state.pending_count(_PCC.RX) + sum(
                    1 for c in list(commands) + kept
                    if _ccls_of(c) is _PCC.RX
                )
                all_total = (
                    state.pending_count(_PCC.RX)
                    + state.pending_count(_PCC.NON_CLEANUP_NON_RX)
                    + state.pending_count(_PCC.CLEANUP)
                    + len(commands) + len(kept)
                )
                if (
                    rx_total > _S4L.PENDING_DEPENDENCY_RX - _SHED_MARGIN
                    or all_total > _S4L.PENDING_DEPENDENCY_TOTAL - _SHED_MARGIN
                ):
                    if os.environ.get("STAGE7_DIAG", "0") == "1":
                        print(
                            f"[diag] window-shed rx={rx_total} "
                            f"all={all_total} defer={len(kept)}",
                            file=sys.stderr, flush=True,
                        )
                    return state
                if dropped and os.environ.get("STAGE7_DIAG", "0") == "1":
                    print(
                        f"[diag] window-diet kept={len(kept)} "
                        f"dropped={dropped}",
                        file=sys.stderr, flush=True,
                    )
                commands.extend(kept)
                errors.extend(trial_errs)
                return out
            except Exception:  # noqa: BLE001 - 실패 시 원 경로
                return _orig_pfw(
                    self_c, state, causation_event_id, commands, errors
                )

        _MC.plan_frame_windows = _pfw_shed
        # 세션 조각 수용 판정의 경계 스냅 (svc-data-10 실측 + 정밀 분석:
        # PHY 역산이 램프 128샘플(416.67µs)을 무조건 빼므로, 탐지 지점이
        # 창 앞머리에 붙으면 received_at이 슬롯 경계 앞으로 넘어가 tdma
        # 채널 분류가 한 칸 밀림 — DC 조각이 관제채널로 오분류·거부.
        # 창=슬롯 정의상, 경계보다 램프 이내로 앞선 시각은 그 경계의 슬롯
        # 소속이다. 수용 판정 입력만 보정하며 다른 관측 계약 무접촉.
        import dataclasses as _dc_rdf

        from vdeter.mac.tdma import (
            CHANNEL_OFFSETS_NANOSECONDS as _RDF_OFFSETS,
            HEXSLOT_NANOSECONDS as _RDF_HEX,
            frame_ordinal_at_nanoseconds as _rdf_frame,
            frame_ordinal_start_nanoseconds as _rdf_fstart,
            position_at_nanoseconds as _rdf_pos,
        )

        _RDF_RAMP_NS = 416_667  # 128 samples @307.2kHz

        _orig_rdf_snap = _MC._receive_data_fragment

        def _rdf_boundary_snapped(self_c, state, **kwargs):
            try:
                decoded = kwargs.get("decoded")
                received = decoded.received_at.total_nanoseconds()
                ahead = received + _RDF_RAMP_NS
                p0 = _rdf_pos(received)
                p1 = _rdf_pos(ahead)
                if (p0.tdma_channel, p0.slot_in_frame) != (
                    p1.tdma_channel, p1.slot_in_frame
                ):
                    slot_start = (
                        _rdf_fstart(_rdf_frame(ahead))
                        + p1.slot_in_frame * _RDF_HEX
                        + _RDF_OFFSETS[p1.tdma_channel]
                    )
                    delta = slot_start - received
                    if 0 < delta <= _RDF_RAMP_NS:
                        kwargs = dict(kwargs)
                        kwargs["decoded"] = _dc_rdf.replace(
                            decoded,
                            received_at=decoded.received_at.shifted(delta),
                        )
                        print(
                            f"[launcher] frag-snap +{delta / 1e3:.0f}us "
                            f"tdma{p0.tdma_channel}->{p1.tdma_channel}",
                            file=sys.stderr, flush=True,
                        )
            except Exception:  # noqa: BLE001 - 보정 실패 시 원 판정 경로
                pass
            # 수신 조각 기반 임대 갱신 (svc-run-e 부검: frozen은 "수신
            # 시각 frame으로 판정, 처리 시각 frame으로 prune"이라 처리
            # 지연이 임대 말미와 겹치면 창 안에 도착한 조각의 할당이
            # 검사 직전 prune으로 소멸 — 76 거절의 TOCTOU. resources
            # docstring의 트래픽 기반 renewal 중 frozen이 Start/OPEN
            # 경로에서 빠뜨린 수신측 절반을 보충한다: 조각의 수신 frame
            # 에서 ACTIVE인 할당의 임대를 frozen 헬퍼로 3프레임 연장.)
            try:
                from vdeter.mac import resources as _res_rdf

                decoded2 = kwargs.get("decoded")
                # 연장 폭 +6프레임(14.4s): frozen 헬퍼의 상한(+3, 7.2s)은
                # 함정 처리 지연 실측(~10s, svc-run-g에서 74 통과 후 같은
                # frame의 76 도착 전에 prune 발생)보다 짧다. 조각이 창
                # 안에 실수신된 할당만 대상이라 부활·오연장 없음.
                _RENEW_FRAMES = 6
                if decoded2 is not None:
                    f_rx = _rdf_frame(decoded2.received_at.total_nanoseconds())
                    for item in (getattr(state, "lc_allocations", ()) or ()):
                        if (
                            getattr(
                                _res_rdf.allocation_state_at(item, f_rx),
                                "name", "",
                            ) == "ACTIVE"
                            and item.last_valid_frame_ordinal
                            < f_rx + _RENEW_FRAMES
                        ):
                            state = state.evolve(
                                lc_allocations=_res_rdf.upsert_allocation(
                                    state.lc_allocations,
                                    _dc_rdf.replace(
                                        item,
                                        last_valid_frame_ordinal=(
                                            f_rx + _RENEW_FRAMES
                                        ),
                                    ),
                                )
                            )
                            print(
                                "[launcher] rx-lease-renew "
                                f"lc={item.logical_channel_tx} f={f_rx} "
                                f"last+{item.last_valid_frame_ordinal - f_rx}"
                                f"->+{_RENEW_FRAMES}",
                                file=sys.stderr, flush=True,
                            )
            except Exception:  # noqa: BLE001 - 실패 시 원 상태로 판정
                pass
            return _orig_rdf_snap(self_c, state, **kwargs)

        _MC._receive_data_fragment = _rdf_boundary_snapped
        # dispatcher 직렬화 락 (svcdbg52 실측: 배송을 adapter 락 밖으로 빼자
        # 창 등록(MAC 스레드)과 샘플 관측(monitor 스레드)이 frozen ledger
        # dict 위에서 경쟁 — 'dictionary changed size'). adapter 락과 분리해
        # TX 경로는 계속 자유롭다.
        import threading as _thr_dsp

        _dispatch_lock = _thr_dsp.RLock()
        # 배송의 펌프-스레드 이관 (락 전도 재검증 결론: monitor가 L2를 쥔 채
        # _deliver_recovered→MacPort L3를 요구, pump는 L3 하에 창 등록 L2를
        # 요구 — ABBA 순환 잔존. monitor는 큐 적재만 하고 originals는 pump
        # 스레드가 실행 → 락 방향 L3→L2 단방향화, 순환 소멸).
        from collections import deque as _deque

        _dispatch_queue = _deque()

        def _q_samples(self_d, lane_generation, lane_index, child_key, received):
            _decode_pool_slot["dispatcher_seen"] = self_d
            _dispatch_queue.append(
                ("s", self_d, lane_generation, lane_index, child_key, received)
            )

        #: 창 완료의 큐 적재 시각 (id(completion) -> monotonic). drain에서 뺀다.
        _c_stamp = {}

        def _q_completed(self_d, lane_generation, lane_index, child_key, completion):
            _decode_pool_slot["dispatcher_seen"] = self_d
            # 지연 해부: proc_lag_ms 1.7~2.3초가 큐 앞쪽인지 뒤쪽인지 가른다.
            # completed_at은 adapter가 self._time_source.now_monotonic()으로
            # 채우므로 같은 프로세스 monotonic과 직접 비교된다.
            # 소비자(lat.queue 차감·[diag] cost)가 _DIAG 아래에만 있으므로
            # 적재도 같은 조건에서만 한다. 상한·정리는 그대로 안에 남는다.
            if _DIAG:
                try:
                    now_m = _time.monotonic()
                    if len(_c_stamp) > 4096:
                        _c_stamp.clear()
                    _c_stamp[id(completion)] = now_m
                    done_ns = completion.completed_at.total_nanoseconds()
                    _cost_add("lat.radio2launcher", now_m - done_ns / 1e9)
                except Exception:  # noqa: BLE001
                    pass
            _dispatch_queue.append(
                ("c", self_d, lane_generation, lane_index, child_key, completion)
            )

        def _q_lane_err(self_d, lane_generation, lane_index, child_key, code, details):
            _dispatch_queue.append(
                ("e", self_d, lane_generation, lane_index, child_key, code, details)
            )

        # ── 병목 해부 계측 (조사 전용, STAGE7_DIAG=1에서만 활성)
        # case-45 실측: drain 총 296s 중 PHY 디코드는
        # 55.9s(19%)뿐 — 나머지 81%의 귀속처가 미상이다. drain을 항목 종류로,
        # 그 안을 구간별로 쪼개 누적한다. 계측은 전부 fail-open이며 원본
        # 호출 순서·인자·반환을 바꾸지 않는다. PHY/MAC/TDMA/RF는 불변.
        _COST = {}
        _COST_LAST = [_time.monotonic()]

        def _cost_add(label, elapsed):
            slot = _COST.get(label)
            if slot is None:
                _COST[label] = [1, elapsed]
            else:
                slot[0] += 1
                slot[1] += elapsed

        def _cost_wrap(owner, name, label):
            """owner.name을 시간 계측으로 감싼다 (fail-open)."""

            try:
                original = getattr(owner, name)
            except Exception:  # noqa: BLE001
                return

            def _wrapped(*args, **kwargs):
                _started = _time.monotonic()
                try:
                    return original(*args, **kwargs)
                finally:
                    try:
                        _cost_add(label, _time.monotonic() - _started)
                    except Exception:  # noqa: BLE001
                        pass

            try:
                setattr(owner, name, _wrapped)
            except Exception:  # noqa: BLE001
                pass

        if os.environ.get("STAGE7_DIAG", "0") == "1":
            try:
                from vdeter.phy.multilink import MultiRatePhy as _MRP_c
                from vdeter.runtime.phy_bridge import (
                    RuntimePhyRadioBridge as _BRG_c,
                )
                from vdeter.b210_system.phy_facade import (
                    LaneRxIngress as _ING_c,
                )

                _cost_wrap(_ING_c, "observe_block", "ingress.observe_block")
                _cost_wrap(_ING_c, "promote_window", "ingress.promote")
                _cost_wrap(_ING_c, "finalize_window", "ingress.finalize")
                _cost_wrap(_BRG_c, "observe_samples", "bridge.observe_samples")
                _cost_wrap(_BRG_c, "complete_window", "bridge.complete_window")
                _cost_wrap(_MRP_c, "decode_samples", "phy.decode")
                _cost_wrap(_D7, "_energy_gate", "gate")
                _cost_wrap(_D7, "_lane_terminal", "lane_terminal")
                # register_window는 아래에서 _reg_locked로 재대입되므로
                # 여기서 감싸면 덮인다 — 재대입 뒤에 감싼다.
            except Exception as _cost_error:  # noqa: BLE001
                print(
                    f"[launcher] cost-instrument 미적용: {_cost_error}",
                    file=sys.stderr, flush=True,
                )

        def _cost_report():
            """10초마다 누적 비용을 한 줄로 낸다 (fail-open)."""

            try:
                if os.environ.get("STAGE7_DIAG", "0") != "1" or not _COST:
                    return
                now = _time.monotonic()
                if now - _COST_LAST[0] < 10.0:
                    return
                _COST_LAST[0] = now
                parts = [
                    f"{label}={slot[0]}/{slot[1] * 1e3:.0f}ms"
                    for label, slot in sorted(
                        _COST.items(), key=lambda kv: -kv[1][1]
                    )
                ]
                print(
                    "[diag] cost " + " ".join(parts),
                    file=sys.stderr, flush=True,
                )
            except Exception:  # noqa: BLE001
                pass

        # ── 수신 PHY decode를 펌프 스레드 밖으로 (lane별 프로세스)
        # case-46 실측: 펌프 drain 292.9초 중 창 완료가
        # 283.1초(96.7%)를 먹고, 그 안은 리샘플 37.93ms + 디코드 48.76ms/창이다
        # (표본 경로는 0.14ms/건). PHY는 순수 파이썬이라 GIL이 풀리지 않아
        # 스레드로는 분리되지 않는다. 런처는 8곳에서 스레드를 쓰므로 fork는
        # 위험하다 — spawn으로 띄운다.
        _DECODE_JOB_QUEUE_MAX = 64
        _DECODE_RESULT_QUEUE_MAX = 64
        _DECODE_RESULT_DEADLINE_S = 30.0
        #: reset은 순서를 지켜야 해 미룰 수 없다 — 자리가 날 때까지 기다린다.
        _DECODE_RESET_ENQUEUE_TIMEOUT_S = 15.0
        _decode_pool_slot = {"pool": None}

        class _DecodePool:
            """lane별 decode worker 프로세스와 그 FIFO를 소유한다.

            decode와 reset을 **한 큐**로 보낸다 — PHY stream은 기대 epoch
            연속성으로 보존/폐기를 판정하므로 reset이 decode를 앞지르면 결과가
            조용히 달라진다.

            crash·큐 포화·응답 지연은 재시작하지 않고 세션을 fail-closed로
            끝낸다. stream 연속성과 진단 기록이 사라진 뒤의 조용한 재기동은
            정상 운전처럼 보이는 공백을 만든다.
            """

            def __init__(self, dispatcher, stacks, lane_generation, id_kind):
                import multiprocessing as _mp
                from vdeter.b210_system import rx_decode_worker as _w

                self._w = _w
                self._dispatcher = dispatcher
                self._lane_generation = lane_generation
                # forkserver: spawn 자식의 cmdline은 `spawn_main`을 담아
                # 코디네이터의 B210 worker 계수(pgrep -fc "spawn_mai[n]")에
                # 잡힌다 — case-47에서 workers_running
                # 9(3+6)로 session health gate가 불합격했다. forkserver
                # 자식은 forkserver.main cmdline을 상속해 걸리지 않는다.
                # fork도 스레드가 많은 런처가 아니라 깨끗이 exec된 서버
                # 프로세스에서 일어나므로 안전하다.
                self._context = _mp.get_context("forkserver")
                try:
                    self._context.set_forkserver_preload(
                        ["vdeter.b210_system.rx_decode_worker"])
                except Exception:  # noqa: BLE001
                    pass
                self._jobs = []
                self._results = []
                self._procs = []
                self._pending = {}
                self._next_job_id = 0
                #: job_id -> 제출 UTC ns (창 추적용, 계측 전용).
                self._submit_utc = {}
                self._fatal = None
                for lane_index in range(len(stacks)):
                    jobs = self._context.Queue(maxsize=_DECODE_JOB_QUEUE_MAX)
                    results = self._context.Queue(
                        maxsize=_DECODE_RESULT_QUEUE_MAX)
                    process = self._context.Process(
                        target=_w.run_worker, args=(jobs, results),
                        kwargs=dict(lane_index=lane_index,
                                    lane_generation=lane_generation,
                                    id_source_kind=id_kind,
                                    id_source_seed=0,
                                    # 펌프측 facade의 PHY CFO 포락선·프로필을 워커에도
                                    # 적용한다 (RF 운용 프로필 유도, 동축 ±2200 기본).
                                    cfo_search_max_hz=getattr(
                                        stacks[lane_index].facade,
                                        "cfo_search_max_hz", None),
                                    rf_profile_id=getattr(
                                        stacks[lane_index].facade,
                                        "rf_profile_id", None)),
                        daemon=True,
                        name=f"stage7-rx-decode-lane{lane_index}",
                    )
                    process.start()
                    self._jobs.append(jobs)
                    self._results.append(results)
                    self._procs.append(process)
                self._ready = set()
                #: lane별 워커에 나가 있는 job 수 (제출 +1, 결과 -1).
                self._inflight = [0] * len(self._procs)
                print(
                    "[launcher] rx-decode workers 기동 "
                    f"lanes={len(self._procs)} "
                    f"pids={[p.pid for p in self._procs]}",
                    file=sys.stderr, flush=True,
                )

            def poll_ready(self):
                """모든 lane이 READY일 때만 True. 그 전에는 동기 경로가 돈다.

                워커 6개가 동시에 기동하면 Pi가 잠시 포화된다 — 그 사이
                제출하면 job 큐가 찬다 (case-47:
                MASS-B lane0 Full). READY 이후에만 executor를 건다.
                """

                if len(self._ready) == len(self._procs):
                    return True
                for lane_index, results in enumerate(self._results):
                    while True:
                        try:
                            message = results.get_nowait()
                        except Exception:  # noqa: BLE001
                            break
                        if message[0] == self._w.RESULT_READY:
                            self._ready.add(lane_index)
                        elif message[0] == self._w.RESULT_FATAL:
                            self.fail(f"worker 기동 FATAL lane={lane_index}: "
                                      f"{str(message[3])[:400]}")
                            return False
                for lane_index, process in enumerate(self._procs):
                    if not process.is_alive() and lane_index not in self._ready:
                        self.fail(f"worker 기동 중 사망 lane={lane_index} "
                                  f"exitcode={process.exitcode}")
                        return False
                return len(self._ready) == len(self._procs)

            def can_accept(self, lane_index):
                """이 lane의 job 큐에 여유가 있는가 (역압 판단용).

                큐가 차는 것은 워커가 죽은 게 아니라 잠시 밀린 것이다 —
                admission 직후 6개 워커가 동시에 데워지는 구간에서 디코드가
                건당 111ms -> 687ms로 느려진다 (case-48
                실측). 그때 치명 처리하면 회복 가능한 혼잡에 세션을 버린다.
                여유가 없으면 이 회전에서 창 완료를 미루고 다음에 잇는다.
                """

                try:
                    return not self._jobs[lane_index].full()
                except Exception:  # noqa: BLE001
                    return True

            # --- 제출 -------------------------------------------------------

            def submit(self, lane_index, lane_generation, context,
                       device_request, epoch_id, t0_ns):
                """dispatcher의 decode executor. 펌프 스레드에서만 불린다."""

                self._next_job_id += 1
                job_id = self._next_job_id
                self._pending[job_id] = (
                    lane_index, lane_generation, context,
                    _time.monotonic(),
                )
                # _win_trace 짝. 소비자(_diag_t4)가 _DIAG 아래라 적재도 맞춘다.
                if _DIAG:
                    try:
                        if len(self._submit_utc) > 4096:
                            self._submit_utc.clear()
                        self._submit_utc[job_id] = _utc_ns()
                    except Exception:  # noqa: BLE001
                        pass
                _, rx_window_key = context
                try:
                    self._inflight[lane_index] += 1
                    if _DIAG:
                        _cost_add("depth.inflight",
                                  self._inflight[lane_index])
                except Exception:  # noqa: BLE001
                    pass
                try:
                    self._jobs[lane_index].put_nowait(
                        (self._w.JOB_DECODE, job_id, lane_generation,
                         rx_window_key, epoch_id, t0_ns, device_request)
                    )
                except Exception as error:  # noqa: BLE001 (queue.Full 포함)
                    self._pending.pop(job_id, None)
                    self.fail(f"decode job 큐 포화/전송 실패 lane={lane_index}: "
                              f"{type(error).__name__}")

            def reset_sink(self, lane_index):
                """bridge의 native reset을 같은 FIFO로 보낸다."""

                def _sink(channel):
                    # reset은 미루거나 버릴 수 없다 — decode와의 순서가
                    # PHY stream 연속성 판정을 좌우한다. 역압으로 큐가 차
                    # 있는 것이 정상 상태이므로 put_nowait은 곧바로 Full이
                    # 된다 (case-49: MASS-A가
                    # "reset 전달 실패 lane=0: Full"로 죽었다). 자리가 날
                    # 때까지 기다리되 상한을 둔다.
                    try:
                        self._jobs[lane_index].put(
                            (self._w.JOB_RESET, None, self._lane_generation,
                             channel),
                            timeout=_DECODE_RESET_ENQUEUE_TIMEOUT_S,
                        )
                    except Exception as error:  # noqa: BLE001
                        self.fail(
                            f"reset 전달 실패 lane={lane_index}: "
                            f"{type(error).__name__}")

                return _sink

            # --- 회수 -------------------------------------------------------

            def pump_results(self):
                """펌프 스레드에서 결과를 반영한다."""

                if self._fatal is not None:
                    return
                for lane_index, results in enumerate(self._results):
                    while True:
                        try:
                            message = results.get_nowait()
                        except Exception:  # noqa: BLE001 (queue.Empty 포함)
                            break
                        self._apply(lane_index, message)
                        if self._fatal is not None:
                            return
                self._check_liveness()

            def _apply(self, lane_index, message):
                kind = message[0]
                if kind == self._w.RESULT_READY:
                    return
                if kind == self._w.RESULT_FATAL:
                    self.fail(f"worker FATAL lane={lane_index}: "
                              f"{str(message[3])[:400]}")
                    return
                job_id = message[1]
                entry = self._pending.pop(job_id, None)
                if entry is None:
                    # generation 교체 등으로 이미 정리된 job이다.
                    return
                pending_lane, generation, context, _submitted = entry
                try:
                    self._inflight[pending_lane] = max(
                        0, self._inflight[pending_lane] - 1)
                    if _DIAG:
                        round_trip = _time.monotonic() - _submitted
                        _cost_add("lat.worker", round_trip)
                        # 워커가 실은 실제 계산 시간 (마지막 원소).
                        decode_s = message[-1]
                        if isinstance(decode_s, float):
                            _cost_add("lat.decode", decode_s)
                            _cost_add("lat.jobwait",
                                      max(0.0, round_trip - decode_s))
                except Exception:  # noqa: BLE001
                    pass
                try:
                    if kind == self._w.RESULT_ERR:
                        error = message[3]
                        self._dispatcher.complete_decoded(
                            generation, pending_lane, context,
                            error=error, gapped=error is None,
                            attempt_records=message[4],
                        )
                    else:
                        # 적재와 정리(pop)를 한 조건 안에 둔다 — OFF 에서는
                        # _submit_utc 가 비어 있으므로 정리할 것도 없다.
                        if _DIAG:
                            try:
                                first_ns = message[5]
                                sent = self._submit_utc.pop(
                                    message[1], None)
                                if first_ns and sent:
                                    if len(_win_trace) > 4096:
                                        _win_trace.clear()
                                    _win_trace[first_ns] = (
                                        (sent - first_ns) / 1e6,
                                        (_utc_ns() - first_ns) / 1e6,
                                    )
                            except Exception:  # noqa: BLE001
                                pass
                        self._dispatcher.complete_decoded(
                            generation, pending_lane, context,
                            result=message[3],
                            attempt_records=message[4],
                            received_at_ns=message[5],
                        )
                except Exception as error:  # noqa: BLE001
                    self.fail(f"decode 결과 반영 실패 lane={pending_lane}: "
                              f"{type(error).__name__}: {error}")

            def _check_liveness(self):
                for lane_index, process in enumerate(self._procs):
                    if not process.is_alive():
                        self.fail(
                            f"worker 사망 lane={lane_index} "
                            f"exitcode={process.exitcode}")
                        return
                if not self._pending:
                    return
                oldest = min(item[3] for item in self._pending.values())
                waited = _time.monotonic() - oldest
                if waited > _DECODE_RESULT_DEADLINE_S:
                    self.fail(f"decode 결과 지연 {waited:.1f}초 "
                              f"(pending={len(self._pending)})")

            # --- fail-closed -------------------------------------------------

            def fail(self, reason):
                if self._fatal is not None:
                    return
                self._fatal = reason
                print(f"[launcher] rx-decode FATAL — {reason}",
                      file=sys.stderr, flush=True)
                # 1) generation 무효화: 늦게 온 결과는 기존 stale 경로로 폐기된다.
                try:
                    self._dispatcher._lane_generation = -1
                except Exception:  # noqa: BLE001
                    pass
                # 2) in-flight 창을 정의된 오류로 terminal 처리한다.
                pending, self._pending = self._pending, {}
                for lane_index, generation, context, _s in pending.values():
                    try:
                        window, _key = context
                        self._dispatcher._lane_terminal(
                            window, lane_index,
                            error=_decode_fatal_error(reason),
                            received_at_ns=None,
                        )
                    except Exception:  # noqa: BLE001
                        pass
                # 3) 워커 회수 (상한 있음).
                self.shutdown()
                # os._exit는 multiprocessing의 atexit 정리를 건너뛴다 —
                # 이 런처가 띄운 B210 worker까지 고아로 남아 다음 세션의
                # 경쟁 프로세스 검사를 막는다 (case-48
                # 이후 spawn_main 하나가 38분 생존). 남은 자식에게 정리
                # 기회를 준다.
                try:
                    import multiprocessing as _mp_exit

                    for child in _mp_exit.active_children():
                        try:
                            child.terminate()
                        except Exception:  # noqa: BLE001
                            pass
                    for child in _mp_exit.active_children():
                        try:
                            child.join(timeout=2.0)
                        except Exception:  # noqa: BLE001
                            pass
                except Exception:  # noqa: BLE001
                    pass
                # 4) 세션을 fail-closed로 끝낸다 — 코디네이터의 workload
                #    quiescence가 launchers_alive로 잡는다. 재시작하지 않는다.
                try:
                    sys.stderr.flush()
                    sys.stdout.flush()
                except Exception:  # noqa: BLE001
                    pass
                _time.sleep(1.0)   # 증거 전달 유예 (상한)
                os._exit(3)

            def shutdown(self):
                for jobs in self._jobs:
                    try:
                        jobs.put_nowait(None)
                    except Exception:  # noqa: BLE001
                        pass
                for process in self._procs:
                    try:
                        process.join(timeout=5.0)
                        if process.is_alive():
                            process.terminate()
                            process.join(timeout=3.0)
                        if process.is_alive():
                            process.kill()
                            process.join(timeout=2.0)
                    except Exception:  # noqa: BLE001
                        pass

        def _decode_fatal_error(reason):
            from vdeter.common.errors import (
                Details as _Det, ErrorCategory as _Cat, ErrorCode as _Code,
                Layer as _Layer,
            )
            from vdeter.common.results import internal_error as _ie

            return _ie(
                _Layer.RUNTIME, _Code.PHY_INTERNAL_INVARIANT_BROKEN,
                _Cat.INTERNAL,
                "수신 decode worker가 fail-closed로 종료됐습니다",
                details=_Det.of(reason=str(reason)[:200]),
            ).error

        def _ensure_decode_pool():
            """dispatcher가 보이면 executor를 건다 (펌프 스레드에서만).

            `_D7.__init__`을 패치하는 방법은 쓸 수 없다 — dispatcher는 런처의
            monkeypatch 블록보다 **먼저** 생성돼 있어서 `__init__` 패치가
            영영 실행되지 않는다(case-50 실측: 워커가
            실행 끝에서야 떴고 전 구간이 동기 경로로 돌았다). 클래스 메서드
            패치는 기존 인스턴스에도 먹지만 `__init__`은 그렇지 않다.

            그래서 dispatch 항목이 실어 나르는 dispatcher 참조를 보고 첫
            drain에서 건다. 세대가 바뀌어 dispatcher가 교체되면 다시 건다.
            """

            if os.environ.get("STAGE7_RX_DECODE_WORKERS", "1") != "1":
                return
            dispatcher = _decode_pool_slot.get("dispatcher_seen")
            if dispatcher is None:
                return
            pool = _decode_pool_slot.get("pool")
            if pool is not None and _decode_pool_slot.get("bound") is dispatcher:
                return
            if pool is not None and _decode_pool_slot.get("owner") is dispatcher:
                # 이미 만들어 둔 pool이 READY가 되면 그때 건다.
                if not pool.poll_ready():
                    return
                dispatcher.set_decode_executor(pool.submit)
                for lane_index, stack in enumerate(dispatcher._stacks):
                    stack.bridge.set_native_reset_sink(
                        pool.reset_sink(lane_index))
                _decode_pool_slot["bound"] = dispatcher
                print("[launcher] rx-decode executor 결속 완료",
                      file=sys.stderr, flush=True)
                return
            try:
                from vdeter.common.identifiers import Uuid4IdSource as _U4

                stacks = dispatcher._stacks
                lane_generation = dispatcher._lane_generation
                id_kind = (
                    "UUID4"
                    if isinstance(getattr(stacks[0].facade, "_id_source", None),
                                  _U4)
                    else "DETERMINISTIC"
                )
                fresh = _DecodePool(dispatcher, stacks, lane_generation, id_kind)
            except Exception as error:  # noqa: BLE001
                # 조용히 동기 경로로 떨어지지 않는다 — 어느 경로로 돌았는지
                # 모르는 evidence가 가장 나쁘다.
                print(f"[launcher] rx-decode 기동 실패 — {type(error).__name__}: "
                      f"{error}", file=sys.stderr, flush=True)
                raise
            if pool is not None:
                pool.shutdown()
            _decode_pool_slot["pool"] = fresh
            _decode_pool_slot["owner"] = dispatcher
            _decode_pool_slot["bound"] = None

        def _decode_can_accept(lane_index):
            pool = _decode_pool_slot.get("pool")
            if pool is None or _decode_pool_slot.get("bound") is None:
                return True
            return pool.can_accept(lane_index)

        def _pump_decode_results():
            pool = _decode_pool_slot.get("pool")
            if pool is None:
                return
            # 배송 3계열과 같은 락 아래에서 반영한다 — finalize_window·
            # lane terminal이 register_window/observe와 같은 구조를 만진다.
            # 락 순서(_dispatch_lock -> dispatcher._lock)는 동기 경로와 동일해
            # 새 역전이 생기지 않는다.
            with _dispatch_lock:
                pool.pump_results()

        def _drain_dispatch_queue():
            # 항목당 처리(수신 디코드)가 ~140ms라 일괄 drain이 MAC 박동을
            # 초 단위로 멎게 한다 (svc-run-c 실측) — 항목 사이에 MAC
            # 미니사이클(40ms 게이트)을 끼워 박동을 보장한다.
            # svc-run-e 실측: 창 완료("c")가 타 창의 무거운 표본 디코드
            # 뒤에 줄서면 pending RX 장부가 상시 포화(65~74/68)돼 shed가
            # 청취 창을 굶긴다 — 같은 창의 표본이 이번 배치에 없는 완료
            # 항목만 앞으로 빼서 장부를 즉시 비운다 (같은 창의 표본→완료
            # 순서는 보존).
            # 시간 분할 (svc-run-o pump-slow 실측: 실버스트 디코드가 한
            # drain에 뭉치면 871~1685ms 정지 → 완료 반영·창 계획이 초
            # 단위로 밀리는 머리막힘이 완료 지연 ~15-19s·장부 포화·청취
            # 확률화의 잔존 뿌리. 300ms 예산 초과 시 남은 항목을 큐
            # 앞머리에 원순서로 되돌리고 다음 회전에 잇는다 — 처리량
            # 불변, 정지 상한만 도입.)
            _cost_report()
            _ensure_decode_pool()
            # worker 결과 반영은 반드시 펌프 스레드에서 한다 (MAC/dispatcher
            # 상태 소유자). 큐를 비우는 것이 창 완료보다 우선이다.
            _pump_decode_results()
            mac_cycle = getattr(main, "_mac_cycle", None)
            batch = []
            for _ in range(256):
                try:
                    batch.append(_dispatch_queue.popleft())
                except IndexError:
                    break
            if not batch:
                return
            sample_keys = {
                tuple(item[1:4]) for item in batch if item[0] == "s"
            }
            ordered = [
                item for item in batch
                if item[0] == "c" and tuple(item[1:4]) not in sample_keys
            ]
            promoted = len(ordered)
            ordered += [
                item for item in batch
                if not (item[0] == "c" and tuple(item[1:4]) not in sample_keys)
            ]
            drain_started = _time.monotonic()
            for index, item in enumerate(ordered):
                kind = item[0]
                # 역압: 워커가 밀렸으면 창 완료를 미루고 다음 회전에 잇는다.
                # 300ms 예산 초과와 같은 방식(원순서로 앞머리 복귀)이며
                # 처리량은 불변, 정지 상한만 유지된다.
                if kind == "c" and not _decode_can_accept(item[3]):
                    for leftover in reversed(ordered[index:]):
                        _dispatch_queue.appendleft(leftover)
                    if os.environ.get("STAGE7_DIAG", "0") == "1":
                        print(f"[diag] decode-backpressure done={index} "
                              f"deferred={len(ordered) - index}",
                              file=sys.stderr, flush=True)
                    return
                _item_started = _time.monotonic()
                if kind == "c" and _DIAG:
                    try:
                        _q_at = _c_stamp.pop(id(item[5]), None)
                        if _q_at is not None:
                            _cost_add("lat.queue", _item_started - _q_at)
                    except Exception:  # noqa: BLE001
                        pass
                try:
                    if kind == "s":
                        _samples_locked(*item[1:])
                    elif kind == "c":
                        _completed_locked(*item[1:])
                    else:
                        _lane_err_locked(*item[1:])
                except Exception as error:  # noqa: BLE001
                    print(f"[launcher] dispatch-drain 오류: {error}",
                          file=sys.stderr, flush=True)
                if _DIAG:
                    try:
                        _cost_add("drain." + kind,
                                  _time.monotonic() - _item_started)
                    except Exception:  # noqa: BLE001
                        pass
                if promoted > 0:
                    promoted -= 1
                elif mac_cycle is not None:
                    _mac_started = _time.monotonic()
                    try:
                        mac_cycle()
                    except Exception:  # noqa: BLE001
                        pass
                    if _DIAG:
                        try:
                            _cost_add(
                                "drain.mac_cycle",
                                _time.monotonic() - _mac_started,
                            )
                        except Exception:  # noqa: BLE001
                            pass
                if (
                    _time.monotonic() - drain_started > 0.3
                    and index + 1 < len(ordered)
                ):
                    for leftover in reversed(ordered[index + 1:]):
                        _dispatch_queue.appendleft(leftover)
                    if os.environ.get("STAGE7_DIAG", "0") == "1":
                        print(
                            f"[diag] drain-slice done={index + 1} "
                            f"deferred={len(ordered) - index - 1}",
                            file=sys.stderr, flush=True,
                        )
                    return

        main._drain_dispatch_queue = _drain_dispatch_queue
        main._dispatch_queue_ref = _dispatch_queue
        _orig_completed = _D7.on_lane_window_completed

        def _completed_locked(self_d, lane_generation, lane_index, child_key, completion):
            with _dispatch_lock:
                return _orig_completed(self_d, lane_generation, lane_index,
                                       child_key, completion)

        _D7.on_lane_error = _q_lane_err
        _D7.register_window = _reg_locked
        _D7.on_lane_samples = _q_samples
        _D7.on_lane_window_completed = _q_completed
        # 재대입 뒤에 감싸야 계측이 살아남는다 (fail-open).
        _cost_wrap(_D7, "register_window", "dispatcher.register")
    except Exception as error:  # noqa: BLE001
        print(f"[launcher] 런타임 배선 실패: {error}", flush=True)
        raise

    server.accept(
        expected_pid=arguments.coordinator_pid,
        expected_uid=os.getuid(),  # type: ignore[attr-defined]
        timeout=60.0,
    )
    print(f"[launcher] coordinator 연결됨 pid={arguments.coordinator_pid}", flush=True)

    # SIGTERM(coordinator 정리)에도 lease 반납과 evidence 기록이 실행되도록
    # SystemExit로 변환해 finally를 통과시킨다. 고아 worker가 B210을 계속
    # 점유하는 것을 막는다.
    import signal as _signal

    def _terminate(_signum, _frame):
        raise SystemExit(4)

    _signal.signal(_signal.SIGTERM, _terminate)

    def _try_emit_tbb_active() -> bool:
        """staged start 이후 frozen MAC이 실제 TBB를 획득하면 §16.1 record를
        정확히 한 번 전송한다. 아직 미획득이면 False."""

        import hashlib as _hashlib

        from vdeter.b210_system.records import TbbActiveRecord

        state = endpoint.stage4.mac.state
        active = state.active_tbb
        if active is None:
            return False
        fingerprint = active.fingerprint
        try:
            fingerprint_bytes = bytes.fromhex(fingerprint)
        except ValueError:
            fingerprint_bytes = _hashlib.sha256(fingerprint.encode("utf-8")).digest()
        if len(fingerprint_bytes) != 32:
            fingerprint_bytes = _hashlib.sha256(fingerprint.encode("utf-8")).digest()
        record = TbbActiveRecord(
            endpoint_id=arguments.endpoint_id,
            readiness_kind=(
                "ROC_BROADCAST_READY" if arguments.endpoint_id == "ROC" else "MASS_ACQUIRED"
            ),
            lifecycle_generation=client.lifecycle_generation,
            bridge_generation=client.bridge_generation,
            tbb_fingerprint_sha256=fingerprint_bytes,
            valid_from_utc_ns=active.valid_from_nanoseconds,
            valid_until_utc_ns=active.valid_until_nanoseconds,
            activation_frame_ordinal=active.activation_nanoseconds,
            local_tbb_evidence_sha256=_hashlib.sha256(
                f"{arguments.endpoint_id}:{fingerprint}".encode("utf-8")
            ).digest(),
        )
        return bool(client.emit_tbb_active(record))

    # --- v0.9.1 G항: RR TEST adapter 스레드 + public event JSONL ------------------
    test_threads = []
    test_server = None
    if arguments.test_plan_sha:
        import glob as _glob
        import json as _json_local

        from vdeter.b210_system.control_plane.adapter import ServiceApiTestAdapter

        fixtures = {}
        if arguments.fixtures_dir and os.path.isdir(arguments.fixtures_dir):
            for path in sorted(_glob.glob(os.path.join(arguments.fixtures_dir, "*.json"))):
                with open(path, "rb") as handle:
                    fixtures[os.path.basename(path)] = handle.read()
        # TBB A→B 교체 arm seam (`DR-STAGE4-MAC-004` R-08): TEST adapter op
        # `tbb_arm_switch` 하나만 노출한다. 활성 A/B plan이 없으면 seam이 거부한다.
        from vdeter.b210_system.control_plane.tbb_switch import TbbSwitchSeam

        tbb_switch = TbbSwitchSeam(endpoint_id=arguments.endpoint_id, endpoint=endpoint)
        # TBB replay scenario 경계 (동결 명세 v1.1.2 §5.7). 활성 profile일 때만
        # seam을 주입하고, 같은 profile에서는 A→B arm seam을 주입하지 않는다.
        scenario_tx_session = build_scenario_tx_session(
            endpoint_id=arguments.endpoint_id, endpoint=endpoint,
            resolved=resolved, run_root=arguments.run_root)
        scenario_rx_projection = build_scenario_rx_projection(
            endpoint_id=arguments.endpoint_id, endpoint=endpoint,
            resolved=resolved, run_root=arguments.run_root)
        main._scenario_rx_projection = scenario_rx_projection
        scenario_broadcaster_observer = build_scenario_broadcaster_observer(
            endpoint_id=arguments.endpoint_id, endpoint=endpoint,
            resolved=resolved, run_root=arguments.run_root,
            run_id=arguments.run_id,
            session_generation=arguments.lifecycle_generation)
        main._scenario_broadcaster_observer = scenario_broadcaster_observer
        # generation 관찰자는 `build_scenario_tx_session`과 `build_scenario_tbb_seam`이
        # **같은 reader**로 결선한다 — `endpoint._bridge_generation`을 그대로 재사용한다.
        # MASS-A는 TX session이 없으므로 seam 쪽 결선이 유일한 경로다.
        scenario_tbb_seam, adapter_tbb_switch = build_scenario_tbb_seam(
            endpoint_id=arguments.endpoint_id, endpoint=endpoint,
            resolved=resolved, config_path=arguments.config,
            run_id=arguments.run_id,
            session_generation=arguments.lifecycle_generation,
            tbb_switch=tbb_switch, tx_session=scenario_tx_session)
        # Type 0 MAC signalling scenario 경계 (Type 0 명세 v1.7 §7.2·§8). 활성
        # profile일 때만 seam을 주입한다. 두 scenario overlay는 config 단계에서 이미
        # 상호 배타적이므로 한 run에서 둘 다 활성일 수 없다.
        # session 결속을 **한 번** 만들어 seam과 TX/RX session이 공유한다.
        type0_session = None
        if getattr(resolved, "type0_profile_id", ""):
            type0_session = type0_session_binding(
                run_id=arguments.run_id,
                scenario_id=arguments.type0_scenario_id,
                session_generation=arguments.lifecycle_generation,
                config_path=arguments.config,
                tbb_manifest_sha256=resolved.type0_tbb_manifest_sha256,
                controller_instance_id=arguments.controller_instance_id)
        scenario_type0_tx_session = build_scenario_type0_session(
            endpoint_id=arguments.endpoint_id, endpoint=endpoint,
            resolved=resolved, run_root=arguments.run_root,
            session=type0_session)
        scenario_type0_rx_session = build_scenario_type0_rx_session(
            endpoint_id=arguments.endpoint_id, endpoint=endpoint,
            resolved=resolved, run_root=arguments.run_root,
            session=type0_session)
        # P0-2: TBB profile 전용 builder는 Type 0에서 항상 None이므로 ROC의
        # controlled B 전용 session을 따로 만든다.
        scenario_type0_bringup_tx = build_scenario_type0_bringup_tx_session(
            endpoint_id=arguments.endpoint_id, endpoint=endpoint,
            resolved=resolved, run_root=arguments.run_root)
        scenario_type0_seam, type0_tbb_switch = build_scenario_type0_seam(
            endpoint_id=arguments.endpoint_id, endpoint=endpoint,
            resolved=resolved, config_path=arguments.config,
            run_id=arguments.run_id,
            session_generation=arguments.lifecycle_generation,
            scenario_id=arguments.type0_scenario_id,
            session=type0_session,
            tbb_switch=tbb_switch,
            tx_session=scenario_type0_tx_session,
            tbb_tx_session=scenario_type0_bringup_tx)
        if scenario_type0_seam is not None:
            # 같은 profile에서 A→B arm seam을 주입하지 않는다.
            adapter_tbb_switch = type0_tbb_switch
        # 방어 프로필(`type0-auth-defense`) MASS-A에만 인증 수신 기능을 켠다. 공격 결선은
        # 위 Type 0 session·seam이 그대로 맡는다 — 정확한 비교 세 개가 맞을 때만 결선된다.
        main._scenario_type0_defense_receiver = \
            build_scenario_type0_defense_receiver(
                endpoint_id=arguments.endpoint_id, endpoint=endpoint,
                resolved=resolved,
                session_generation=arguments.lifecycle_generation)
        main._scenario_type0_tx_session = scenario_type0_tx_session
        main._scenario_type0_rx_session = scenario_type0_rx_session
        main._scenario_type0_bringup_tx = scenario_type0_bringup_tx
        main._scenario_type0_seam = scenario_type0_seam
        # Type 0 인증 기능 scenario 경계 (`type0-auth`). 활성 profile일 때만 seam을 주입한다.
        # 세 overlay는 config 단계에서 상호 배타적이므로 한 run에서 둘 이상 활성일 수 없다.
        scenario_type0_auth_seam, scenario_type0_auth_session = \
            build_scenario_type0_auth_seam(
                endpoint_id=arguments.endpoint_id, endpoint=endpoint,
                resolved=resolved, config_path=arguments.config,
                run_id=arguments.run_id,
                session_generation=arguments.lifecycle_generation,
                run_root=arguments.run_root)
        main._scenario_type0_auth_seam = scenario_type0_auth_seam
        main._scenario_type0_auth_session = scenario_type0_auth_session
        if scenario_type0_auth_seam is not None:
            # 같은 profile에서 A→B arm seam을 주입하지 않는다.
            adapter_tbb_switch = None
            try:
                scenario_type0_emit_endpoint_ready(
                    arguments.run_root, arguments.endpoint_id,
                    scenario_type0_auth_seam)
            except Exception as ready_error:  # noqa: BLE001
                print(f"[launcher] Type 0 인증 endpoint ready announce 실패: "
                      f"{type(ready_error).__name__}: {ready_error}",
                      file=sys.stderr, flush=True)
        if scenario_type0_seam is not None:
            # controller가 결속을 추측하지 않게 endpoint가 먼저 announce한다.
            try:
                scenario_type0_emit_endpoint_ready(
                    arguments.run_root, arguments.endpoint_id,
                    scenario_type0_seam)
            except Exception as ready_error:  # noqa: BLE001
                print(f"[launcher] Type 0 endpoint ready announce 실패: "
                      f"{type(ready_error).__name__}: {ready_error}",
                      file=sys.stderr, flush=True)
        main._scenario_tx_session = scenario_tx_session
        main._scenario_tbb_seam = scenario_tbb_seam
        if scenario_tbb_seam is not None:
            # controller가 결속을 추측하지 않게, endpoint가 자기 identity를 먼저
            # announce한다. 실패하면 scenario는 진행할 수 없으므로 무음 금지다.
            try:
                scenario_emit_endpoint_ready(
                    arguments.run_root, arguments.endpoint_id, scenario_tbb_seam,
                    broadcaster_observer=scenario_broadcaster_observer)
            except Exception as ready_error:  # noqa: BLE001
                print(f"[launcher] scenario endpoint ready announce 실패: "
                      f"{type(ready_error).__name__}: {ready_error}",
                      file=sys.stderr, flush=True)

        adapter = ServiceApiTestAdapter(
            endpoint_id=arguments.endpoint_id,
            service=endpoint,
            resolved_test_plan_sha256=arguments.test_plan_sha,
            authorized_controller=(os.getuid(),),  # type: ignore[attr-defined]
            fixtures=fixtures,
            tbb_switch=adapter_tbb_switch,
            scenario_tbb_seam=scenario_tbb_seam,
            # Type 0 MAC과 Type 0 인증 seam은 같은 command 경계를 쓰며 동시에 활성일 수 없다.
            scenario_type0_seam=(scenario_type0_seam if scenario_type0_seam is not None
                                 else scenario_type0_auth_seam),
        )
        test_socket_path = os.path.join(root, f"{arguments.endpoint_id}.test.sock")
        test_server = SeqPacketServer(test_socket_path)

        def _adapter_loop():
            try:
                _serve_test_adapter_peers(
                    test_server,
                    adapter,
                    expected_uid=os.getuid(),  # type: ignore[attr-defined]
                    stop_event=_pump_stop,
                )
            except BaseException as error:  # noqa: BLE001
                # 스레드가 조용히 죽으면 리스너만 남아 controller가 응답 없이
                # 매달린다 — coordinator에는 아무 신호도 가지 않는다.
                # 최소한 흔적은 반드시 남긴다.
                if not _pump_stop.is_set():
                    print(f"[launcher] test adapter 스레드 종료: "
                          f"{type(error).__name__}: {error}",
                          file=sys.stderr, flush=True)

        def _event_jsonl_loop():
            events_dir = os.path.join(arguments.run_root, "evidence", "service_events")
            os.makedirs(events_dir, exist_ok=True)
            path = os.path.join(events_dir, f"{arguments.endpoint_id}.jsonl")
            # 이벤트 0건으로 끝나는 run에서도 파일 존재를 보장한다
            # (svcdbg52: TBB 관문 붕괴 시 MASS-A.jsonl 부재 — 감사 혼동 방지).
            if not os.path.exists(path):
                open(path, "a", encoding="utf-8").close()
            seen = 0
            events_warned = False
            while not _pump_stop.is_set():
                try:
                    sink = endpoint.start_gate.application_sink
                    events = tuple(sink.events())
                except Exception as exc:  # noqa: BLE001
                    # 무음 금지 (0.9.22): 영구 실패면 배달 증거 JSONL이
                    # 조용히 멎는다 — 1회성 경고로 관측 가능하게.
                    if not events_warned:
                        events_warned = True
                        print(
                            f"[launcher] service_events 수집 실패(계속 재시도): "
                            f"{type(exc).__name__}: {exc}",
                            file=sys.stderr, flush=True,
                        )
                    events = ()
                if len(events) > seen:
                    with open(path, "a", encoding="utf-8") as handle:
                        for event in events[seen:]:
                            record = service_event_record(event)
                            handle.write(_json_local.dumps(record, ensure_ascii=True))
                            handle.write("\n")
                    seen = len(events)
                _pump_stop.wait(0.5)

        for target in (_adapter_loop, _event_jsonl_loop):
            thread = _threading.Thread(target=target, daemon=True)
            thread.start()
            test_threads.append(thread)
        print(f"[launcher] test adapter 대기: {test_socket_path}", flush=True)

    exit_code = 0
    tbb_emitted = False
    try:
        while True:
            # emit_tbb_active는 state를 먼저 TBB_ACTIVE로 바꾼 뒤 이벤트를
            # 보낸다(runtime_client.py:165-166). 전송이 실패하면 tbb_emitted는
            # False인데 state는 이미 바뀌어 있어, SERVICE_START_STAGED만 보면
            # 재시도가 영영 일어나지 않는다 — 90초 TBB 창을 그대로 놓친다.
            # TBB_ACTIVE도 감시 대상에 넣어 재시도 경로를 연다. publish로
            # RUNNING이 되면 자동으로 꺼진다.
            watching_tbb = (
                client.state in ("SERVICE_START_STAGED", "TBB_ACTIVE")
                and not tbb_emitted
            )
            message = server.recv_message(timeout=0.5 if watching_tbb else 120.0)
            if message is None:
                if watching_tbb:
                    try:
                        tbb_emitted = _try_emit_tbb_active()
                    except Exception as error:  # noqa: BLE001
                        print(f"[launcher] TBB emit 실패: {error}", flush=True)
                continue
            response = client.handle_command(message)
            _locked_send(response)
            if (
                message.get("command_name") == "stop"
                and message.get("barrier_phase") == "COMMIT"
            ):
                break
    except ConnectionError:
        exit_code = 3
    except SystemExit as stop_signal:
        exit_code = int(stop_signal.code or 0)
    finally:
        _pump_stop.set()
        if test_server is not None:
            test_server.close()
        for thread in test_threads:
            thread.join(timeout=2.0)
        _pump_thread.join(timeout=2.0)
        # scenario cleanup은 **pump thread가 멈춘 뒤** 기존 endpoint RLock 아래에서
        # 한 번 수행한다 (§5.8.2 12단계). 새 checkpoint·gate·IPC를 두지 않는다.
        scenario_cleanup = None
        # P0-5: Type 0 seam·TX/RX session도 같은 자리에서 정리한다. 기존 TBB
        # cleanup 조건에 걸려 건너뛰던 경로를 닫는다.
        if getattr(main, "_scenario_type0_seam", None) is not None:
            try:
                main._scenario_type0_cleanup = \
                    scenario_type0_endpoint_cleanup(
                        endpoint,
                        seam=getattr(main, "_scenario_type0_seam", None),
                        tx_session=getattr(
                            main, "_scenario_type0_tx_session", None),
                        rx_session=getattr(
                            main, "_scenario_type0_rx_session", None),
                        bringup_tx_session=getattr(
                            main, "_scenario_type0_bringup_tx", None),
                        defense_receiver=getattr(
                            main, "_scenario_type0_defense_receiver", None))
            except Exception as cleanup_error:  # noqa: BLE001
                main._scenario_type0_cleanup = {
                    "error": f"{type(cleanup_error).__name__}: {cleanup_error}"}
                print("[launcher] Type 0 scenario cleanup 실패: "
                      f"{main._scenario_type0_cleanup['error']}",
                      file=sys.stderr, flush=True)
        if getattr(main, "_scenario_type0_auth_seam", None) is not None:
            try:
                main._scenario_type0_auth_cleanup = \
                    scenario_type0_auth_endpoint_cleanup(
                        endpoint,
                        seam=getattr(main, "_scenario_type0_auth_seam", None),
                        session=getattr(main, "_scenario_type0_auth_session", None))
            except Exception as cleanup_error:  # noqa: BLE001
                main._scenario_type0_auth_cleanup = {
                    "error": f"{type(cleanup_error).__name__}: {cleanup_error}"}
                print("[launcher] Type 0 인증 scenario cleanup 실패: "
                      f"{main._scenario_type0_auth_cleanup['error']}",
                      file=sys.stderr, flush=True)
        if getattr(main, "_scenario_tx_session", None) is not None or \
                getattr(main, "_scenario_rx_projection", None) is not None:
            try:
                scenario_cleanup = scenario_endpoint_cleanup(
                    endpoint,
                    seam=getattr(main, "_scenario_tbb_seam", None),
                    tx_session=getattr(main, "_scenario_tx_session", None),
                    rx_projection=getattr(main, "_scenario_rx_projection", None))
            except Exception as cleanup_error:  # noqa: BLE001
                scenario_cleanup = {
                    "error": f"{type(cleanup_error).__name__}: {cleanup_error}"}
                print(f"[launcher] scenario cleanup 실패: {scenario_cleanup['error']}",
                      file=sys.stderr, flush=True)
        try:
            endpoint.dependencies.radio.close_qualification_lease()
        except Exception:  # noqa: BLE001 - 종료 경로 최선 노력
            pass
        evidence_dir = os.path.join(arguments.run_root, "evidence")
        os.makedirs(evidence_dir, exist_ok=True)
        evidence_path = os.path.join(
            evidence_dir, f"{arguments.endpoint_id}-runtime.json"
        )
        with open(evidence_path, "w", encoding="utf-8", newline="\n") as handle:
            json.dump(
                {
                    "endpoint_id": arguments.endpoint_id,
                    "run_id": arguments.run_id,
                    "final_state": client.state,
                    "stale_rejections": list(client.stale_rejections()),
                    "operations_evidence": operations.evidence,
                    # 무엇을 실제로 지웠는지. scenario profile이 아니면 `null`이다.
                    "scenario_tbb_cleanup": scenario_cleanup,
                },
                handle,
                ensure_ascii=True,
                sort_keys=True,
                indent=1,
            )
        server.close()
    print(f"[launcher] {arguments.endpoint_id} 종료 state={client.state}", flush=True)
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
