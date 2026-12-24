"""Stage 7 Pi runtime operations (`stage7` §9, §13, §16.1).

runtime client의 `operations` 실제 구현. 모든 hardware 동작은 endpoint의
`LaneB210RadioAdapter` lease worker를 통해서만 수행한다. plan 파일은 run
디렉터리에 배포된 immutable JSON이며 command body의 SHA-256과 exact 일치해야
실행한다.
"""

from __future__ import annotations

import hashlib
import json
import os

from .canonical_json import encode_canonical_json, sha256_hex
from .hw_operations import (
    CfoProbePlanEntry,
    acquire_host_time_fit,
    collect_utc_anchor,
    gain_step_acceptable,
    host_affine_fit_summary,
    link11_calibration_burst_device_bytes,
    measure_cfo_path_rx,
    measure_gain_step_metrics,
    probe_vector_sha256,
    transmit_cfo_probe,
)
from .rf_profiles import OTA_PROFILE, rf_profile_for_lane_map
from .rf_time import PATH_ENDPOINTS

#: CFO 실패 IQ 파일 상한 (endpoint process당). 경로마다 첫 실패 burst 하나만 남기며
#: 파일 하나는 `hw_operations.CFO_FAILED_IQ_MAX_SAMPLES`(1초, 2,457,600 B) 이하다.
CFO_FAILED_IQ_MAX_FILES = 3

#: 무선(OTA) CFO 진단 IQ 제한 보존 정책 (진단 전용 — 판정·추정식·합격 기준 불변).
#: 경로별로 첫 버스트 1 + 시간순 최초 이상 버스트 ≤3 + 최종 fit 근거(r_max) 버스트 1, 중복 제외
#: → 경로당 ≤5, endpoint process당 ≤15(세 경로). 각 파일은 정상 수신된 1초 원본(≤307,200 sample)
#: 그대로다. ③~⑤의 숫자는 저장 트리거일 뿐 CFO를 거부/통과시키지 않는다.
CFO_DIAG_POLICY_ID = "OTA_CFO_DIAG_IQ_V1"
CFO_DIAG_IQ_MAX_PER_PATH = 5
CFO_DIAG_IQ_MAX_PER_RUN = 15
CFO_DIAG_ANOMALY_MAX_PER_PATH = 3
CFO_DIAG_ABS_FK_HZ = 3000.0
CFO_DIAG_UK_HZ = 1000.0
CFO_DIAG_STEP_HZ = 500.0
CFO_DIAG_FFT_MISMATCH_HZ = 500.0
CFO_DIAG_IQ_DIR = os.path.join("evidence", "cfo-diag-iq")
CFO_DIAG_BLOCKS_DIR = os.path.join("evidence", "cfo-diag")
CFO_DIAG_IQ_ARTIFACT_TYPE = "VDETER_CFO_DIAG_BURST_IQ_V1"
CFO_DIAG_BLOCKS_ARTIFACT_TYPE = "VDETER_CFO_BLOCK_DIAGNOSTICS_V1"


def _write_bytes_atomic(path: str, data: bytes) -> None:
    """`.part`에 쓰고 fsync·크기 확인 뒤 교체한다 — 부분 파일이 정상 저장으로 남지 않는다.
    실패는 OSError로 올린다(호출자가 정책 결정)."""

    part = path + ".part"
    with open(part, "wb") as handle:
        handle.write(data)
        handle.flush()
        os.fsync(handle.fileno())
    if os.path.getsize(part) != len(data):
        os.remove(part)
        raise OSError(f"partial write: {os.path.basename(path)}")
    os.replace(part, path)


#: 참고(rr-p1 run g/h 실측): 판정 슬롯 시작 정렬 고립 과도(~3-5ms, ROC RX)를
#: TX lead 패드(무음/burst 내용 cyclic prefix)로 격리하려던 시도는 둘 다
#: 효과가 없었고, 내용 패드는 §13.3 rf_time 타이밍 추정에 주기성 모호를
#: 유발해 C3 slot_guard FAIL(-7.7µs)을 만들었다 — 패드는 제거했고 과도는
#: v0.9.2 관용 판정(evaluate_reval_window)이 흡수한다.
#: OTA 공통 gain 재검증에서 RMS 탈락 slot IQ를 보존하는 경로별 상한(저장 시도 기준).
RMS_FAIL_IQ_LIMIT_PER_PATH = 3


def _phy_cfo_envelope_of(stack):
    """lane stack facade의 수신 CFO 탐색 포락선 ±Hz — **정수**(canonical JSON은 float 금지).
    facade가 없는 시험 seam이면 None."""
    facade = getattr(stack, "facade", None)
    value = getattr(facade, "cfo_search_max_hz", None)
    return None if value is None else int(round(float(value)))


def build_rf_time_raw_artifact(*, run_id, path_id, phase, d_values, window_start_offsets,
                               window_rms_dbfs, raw_hashes, decode_count, stack) -> dict:
    """`STAGE7_RF_TIME_RAW_V1` artifact — canonical JSON으로 봉인되므로 float을 두지 않는다
    (RMS는 종전처럼 문자열, PHY 포락선은 정수 Hz, 프로필 ID는 문자열 또는 None)."""
    return {
        "artifact_type": "STAGE7_RF_TIME_RAW_V1",
        "run_id": run_id,
        "path_id": path_id,
        "validation_phase": phase,
        "d_values_ns": list(d_values),
        "window_start_offsets_ns": list(window_start_offsets),
        "window_rms_dbfs": list(window_rms_dbfs),
        # 이 창을 복조한 수신기의 RF 프로필과 PHY CFO 탐색 포락선 ±Hz (추정값과 구분).
        "rf_profile_id": getattr(getattr(stack, "facade", None), "rf_profile_id", None),
        "phy_cfo_search_max_hz": _phy_cfo_envelope_of(stack),
        "raw_window_sha256": list(raw_hashes),
        "decode_count": int(decode_count),
    }


def evaluate_reval_window(fail_ordinals, wrong_byte_count: int, tolerance: int):
    """§9.2 재검증 창 판정 (v0.9.2).

    tolerance == 0 이면 무결점(100/100) 요구. tolerance > 0 이면 고립
    no-decode를 tolerance개까지 허용하되: ① wrong-bytes(오염 수신)는
    항상 0, ② 인접 슬롯 연속 실패 불허 — 고립 단발 과도(무해, rr-p1
    run e/f/g 실측)와 링크 열화(유해)를 구분하는 선이다."""

    fails = sorted(int(v) for v in fail_ordinals)
    if wrong_byte_count != 0:
        return False
    if len(fails) > max(0, int(tolerance)):
        return False
    for before, after in zip(fails, fails[1:]):
        if after - before == 1:
            return False
    return True


def _load_plan(run_root: str, name: str, expected_sha256: str):
    path = os.path.join(run_root, "plans", name)
    with open(path, "rb") as handle:
        data = handle.read()
    if hashlib.sha256(data).hexdigest() != expected_sha256:
        raise ValueError(f"plan digest 불일치: {name}")
    return json.loads(data.decode("utf-8"))


def _other_active_lanes(rf_profile, lane) -> tuple:
    """TX lane 이외의 활성 lane — retune 동안 mute할 대상이다. OTA는 비어 있다."""

    return tuple(other for other in rf_profile.active_lanes if other != lane)


def _plan_rf_profile_error(plan, rf_profile, path_keys=("paths",)):
    """OTA plan이 현재 resolved profile과 맞는지 확인한다 (무선운용 명세 §5.3).

    동축 plan에는 신규 필드를 요구하지 않는다 (`None`). OTA에서는 최상위 profile
    메타데이터, 경로별 TX/RX lane(활성 lane만), 경로 ID와 TX/RX 노드의 대응을 검사하고
    첫 불일치 사유를 돌려준다. 이 검사는 측정 함수를 다시 쓰지 않고 진입점에서 오염을 막는다.
    """

    if rf_profile is not OTA_PROFILE:
        return None
    expected = {"rf_profile_id": rf_profile.lane_map_profile, "medium": rf_profile.medium,
                "path_semantics": rf_profile.path_semantics}
    for key, value in expected.items():
        if plan.get(key) != value:
            return f"plan {key}={plan.get(key)!r} (기대 {value!r})"
    for group in path_keys:
        for entry in plan.get(group) or ():
            path_id = entry.get("path_id")
            nodes = (entry.get("tx_endpoint_id"), entry.get("rx_endpoint_id"))
            if PATH_ENDPOINTS.get(path_id) != nodes:
                return f"{group} {path_id!r}의 노드 {nodes}가 경로와 맞지 않습니다"
            for lane_key in ("tx_lane_index", "rx_lane_index"):
                lane = entry.get(lane_key)
                if type(lane) is not int or lane not in rf_profile.active_lanes:
                    return f"{group} {path_id} {lane_key}={lane!r}는 활성 lane이 아닙니다"
    return None


class PiOperations:
    """Pi에서 실행되는 runtime client operations."""

    def __init__(
        self,
        *,
        endpoint,
        resolved,
        run_root: str,
        endpoint_id: str,
        progress_notifier=None,
    ) -> None:
        self.endpoint = endpoint
        self.resolved = resolved
        self.run_root = run_root
        self.endpoint_id = endpoint_id
        self.radio = endpoint.dependencies.radio
        #: §13.1 세션 공통 UTC anchor. coordinator가 `configure`로 배포한 값만 설치한다 —
        #: endpoint는 자기 anchor를 수집해 쓰지 않는다.
        self.anchor = None
        self.anchor_id = None
        self.host_clock_identity_sha256 = None
        self.provisional_fit = None
        self.acquisition_attempt = 0
        self.active_correction = None
        self.installed_bridge_generation = None
        self.sealed_rx_gains = {}
        self.evidence = []
        #: OTA 공통 gain 재검증에서 RMS 기준으로 탈락한 판정 slot IQ의 제한 보존(진단 전용).
        #: 실행·논리 경로별 예산(저장 시도 ≤ RMS_FAIL_IQ_LIMIT_PER_PATH)이며 step마다 초기화하지
        #: 않는다. 판정·복조·gain 선택에는 영향이 없다. 시험 seam: False면 비활성.
        self.rms_fail_iq_capture = True
        self._rms_fail_iq_budgets = {}
        #: 무선 CFO 진단 IQ·블록 표의 제한 보존(진단 전용, `CFO_DIAG_POLICY_ID`). 선택은 경로가 끝난
        #: 직후 메모리에서 하고, 파일 쓰기는 이 endpoint의 CFO 경로 루프가 모두 끝난 뒤
        #: (`_flush_cfo_diag`) 한 번에 한다 — 수신·송신 타이밍 경로에 파일 I/O를 두지 않는다.
        #: 판정·f_k·u_k·fit에는 영향이 없다. 시험 seam: False면 비활성(종전 출력과 동일).
        self.cfo_diag_capture = True
        self._cfo_diag_pending = []
        self._cfo_diag_saved = 0
        #: v0.9.1 E항: 장시간 COMMIT 중 coordinator에 progress event를 보내는
        #: 선택적 callable(str). 없으면 무동작.
        self.progress_notifier = progress_notifier
        self._last_progress_mono = 0.0

    def _progress(self, note: str) -> None:
        """진행 신호를 30초 throttle로 방출한다 (barrier-내부 stall 감시용)."""

        if self.progress_notifier is None:
            return
        import time as _t

        now = _t.monotonic()
        if now - self._last_progress_mono < 30.0:
            return
        self._last_progress_mono = now
        try:
            self.progress_notifier(note)
        except Exception:  # noqa: BLE001 - 진행 신호 실패가 측정을 깨면 안 된다
            pass

    def _rf_profile(self):
        """현재 resolved 설정의 RF 운용 프로필 (loader가 두 표준 이름만 허용한다)."""

        return rf_profile_for_lane_map(self.resolved.lane_map_profile)

    # --- barrier handlers ------------------------------------------------------

    def check_prepare(self, body) -> bool:
        expected = self.resolved
        if body["endpoint_plan_sha256"] != expected.resolved_sha256:
            return False
        if body["deployment_sha256"] != expected.deployment_manifest_sha256:
            return False
        if body["environment_manifest_sha256"] != expected.host_execution.environment_manifest_sha256:
            return False
        return True

    def check_configure(self, body) -> bool:
        if body["expected_serial"] != self.resolved.b210_serial:
            return False
        if body["usb_physical_path"] != self.resolved.host_execution.usb_physical_path:
            return False
        # live sysfs 검증.
        base = f"/sys/bus/usb/devices/{body['usb_physical_path']}"
        try:
            with open(f"{base}/serial", "r", encoding="ascii") as handle:
                serial = handle.read().strip()
        except OSError:
            return False
        if serial != self.resolved.b210_serial:
            return False
        return self._common_anchor_acceptable(body)

    # --- 세션 공통 UTC anchor (§13.1) ---------------------------------------------

    def _common_anchor_acceptable(self, body) -> bool:
        """coordinator가 배포한 공통 anchor를 이 endpoint가 설치해도 되는지 판정한다 (fail-closed).

        - host clock identity가 이 process의 값과 같아야 한다(같은 host·같은 부팅).
        - anchor id는 값·host·이 세션의 run에서 다시 계산한 것과 같아야 한다. 값이 바뀌었거나
          다른 세션이 만든 anchor는 id가 다르다.
        - 이미 설치한 anchor를 다른 anchor로 바꾸지 않는다."""

        from .hw_operations import host_clock_identity, utc_anchor_id
        from .time_bridge import UTC_ANCHOR_MAX_BRACKET_NS

        identity = host_clock_identity()
        local_digest = identity.get("digest")
        offered_id = body["utc_anchor_id"]
        reason = None
        if not local_digest or local_digest != body["host_clock_identity_sha256"]:
            reason = "host_clock_identity_mismatch"
        elif body["utc_anchor_bracket_ns"] > UTC_ANCHOR_MAX_BRACKET_NS:
            reason = "bracket_out_of_range"
        elif offered_id != utc_anchor_id(
            run_id=self.resolved.run_id,
            host_raw_anchor_ns=body["utc_anchor_raw_ns"],
            host_utc_anchor_ns=body["utc_anchor_utc_ns"],
            bracket_width_ns=body["utc_anchor_bracket_ns"],
            host_clock_identity_sha256=body["host_clock_identity_sha256"],
        ):
            reason = "anchor_id_mismatch"
        elif self.anchor_id is not None and self.anchor_id != offered_id:
            reason = "anchor_replacement_refused"
        if reason is None:
            return True
        self.evidence.append(
            {"kind": "host_time_anchor_rejected", "reason": reason,
             "offered_anchor_id": offered_id, "installed_anchor_id": self.anchor_id,
             "offered_host_clock_identity_sha256": body["host_clock_identity_sha256"],
             "local_host_clock_identity_sha256": local_digest}
        )
        return False

    def _install_common_anchor(self, body) -> None:
        """받은 정수를 그대로 설치한다. 전달 지연으로 다시 보정하지 않는다."""

        from .time_bridge import HostUtcAnchor

        self.anchor = HostUtcAnchor(
            host_raw_anchor_ns=int(body["utc_anchor_raw_ns"]),
            host_utc_anchor_ns=int(body["utc_anchor_utc_ns"]),
            bracket_width_ns=int(body["utc_anchor_bracket_ns"]),
        )
        self.anchor_id = body["utc_anchor_id"]
        self.host_clock_identity_sha256 = body["host_clock_identity_sha256"]
        # 참고 기록: 이 순간 이 endpoint가 host 시계를 직접 읽었다면 나왔을 값과의 차이.
        # 판정에도 변환에도 쓰지 않는다.
        try:
            local = collect_utc_anchor()
            reference = {
                "host_raw_ns": local.host_raw_anchor_ns,
                "host_utc_ns": local.host_utc_anchor_ns,
                "bracket_ns": local.bracket_width_ns,
                "label_offset_delta_ns": (
                    (local.host_utc_anchor_ns - local.host_raw_anchor_ns)
                    - (self.anchor.host_utc_anchor_ns - self.anchor.host_raw_anchor_ns)),
            }
        except Exception as error:  # noqa: BLE001 - 참고 기록 실패는 설치에 영향을 주지 않는다
            reference = {"error": str(error)}
        self.evidence.append(
            {"kind": "host_time_anchor",
             "profile": "STAGE7_SINGLE_HOST_COMMON_UTC_ANCHOR_V1",
             "anchor_id": self.anchor_id,
             "host_raw_anchor_ns": self.anchor.host_raw_anchor_ns,
             "host_utc_anchor_ns": self.anchor.host_utc_anchor_ns,
             "bracket_width_ns": self.anchor.bracket_width_ns,
             "host_clock_identity_sha256": self.host_clock_identity_sha256,
             "consumer_endpoint_id": self.endpoint_id,
             "local_clock_reference": reference}
        )

    def active_bridge_anchor_summary(self):
        """active bridge에 실제로 설치된 UTC anchor (`commit_active_bridge` 응답 result)."""

        installed = self.radio.bridge.anchor
        if installed is None or self.anchor_id is None:
            return None
        return {
            "summary_type": "STAGE7_ACTIVE_BRIDGE_UTC_ANCHOR_V1",
            "endpoint_id": self.endpoint_id,
            "utc_anchor_id": self.anchor_id,
            "utc_anchor_raw_ns": installed.host_raw_anchor_ns,
            "utc_anchor_utc_ns": installed.host_utc_anchor_ns,
            "utc_anchor_bracket_ns": installed.bracket_width_ns,
            "host_clock_identity_sha256": self.host_clock_identity_sha256,
        }

    def do_configure(self, body) -> bool:
        # COMMIT 직전 재검사: 받아들일 수 없는 anchor면 장치를 열기 전에 거부한다.
        if not self._common_anchor_acceptable(body):
            return False
        gain = (
            0
            if self.resolved.run_mode != "OPERATIONAL"
            else self.resolved.endpoint_common_rx_gain_db
        )
        opened = self.radio.open_qualification_lease(
            lease_id=body["endpoint_config_sha256"][:32], rx_gain_db=(gain, gain)
        )
        if opened.is_err:
            self.evidence.append({"kind": "configure_failed", "error": str(opened.error)})
            return False
        self._install_common_anchor(body)
        self.evidence.append(
            {
                "kind": "lease_open",
                "readback_sha256": sha256_hex(
                    encode_canonical_json(
                        json.loads(json.dumps(opened.value, default=str, sort_keys=True))
                    )
                ),
                "utc_anchor": {
                    "raw_ns": self.anchor.host_raw_anchor_ns,
                    "utc_ns": self.anchor.host_utc_anchor_ns,
                    "bracket_ns": self.anchor.bracket_width_ns,
                    "anchor_id": self.anchor_id,
                },
            }
        )
        return True

    # --- CFO (§9.3) -------------------------------------------------------------

    def run_cfo(self, body):
        try:
            plan = _load_plan(self.run_root, "cfo_plan.json", body["cfo_plan_sha256"])
        except Exception as error:  # noqa: BLE001
            self.evidence.append({"kind": "cfo_plan_error", "error": str(error)})
            return None
        rf_profile = self._rf_profile()
        mismatch = _plan_rf_profile_error(plan, rf_profile)
        if mismatch is not None:
            self.evidence.append({"kind": "cfo_plan_rf_profile_mismatch", "error": mismatch})
            return None
        if plan.get("probe_vector_sha256") != probe_vector_sha256():
            self.evidence.append({"kind": "cfo_probe_digest_mismatch"})
            return None
        # 최종 합격 상한은 현재 RF 운용 프로필에서 받아 판정까지 그대로 전달한다
        # (동축 1800, 무선 3000). 추정·fit·블록 검사는 상한과 무관하다.
        cfo_accept_bound_hz = float(rf_profile.cfo_accept_bound_hz)
        worker = self.radio.lease.worker
        # §9.3 개정: probe TX/RX gain은 plan이 결속한
        # 값(40dB)을 사용하고, probe 구간 종료 후 lease gain으로 복원한다.
        probe_tx_gain = plan.get("probe_tx_gain_db", 0)
        probe_rx_gain = plan.get("probe_rx_gain_db", 0)
        # 무선 전용 진단 보존(블록별 f_block·원본 burst 제한 저장). 동축은 종전 경로 그대로다.
        ota = rf_profile is OTA_PROFILE
        block_detail = bool(self.cfo_diag_capture) and ota
        try:
            # 무선이면 추정기도 RF 프로필로 명시 선택한다(`cfo_ota`, 최소 80 블록). 동축은 종전 추정기.
            return self._run_cfo_paths(plan, rf_profile, worker, probe_tx_gain, probe_rx_gain,
                                       cfo_accept_bound_hz, block_detail, ota_estimator=ota)
        finally:
            # 모든 경로의 수신·송신이 끝난 뒤에만 파일을 쓴다 (실패로 빠져나와도 보류분을 기록).
            if block_detail:
                self._flush_cfo_diag()

    def _run_cfo_paths(self, plan, rf_profile, worker, probe_tx_gain, probe_rx_gain,
                       cfo_accept_bound_hz, block_detail, ota_estimator=False):
        results = []
        all_pass = True
        for entry_value in plan["paths"]:
            entry = CfoProbePlanEntry(
                path_id=entry_value["path_id"],
                tx_endpoint_id=entry_value["tx_endpoint_id"],
                rx_endpoint_id=entry_value["rx_endpoint_id"],
                tx_lane_index=entry_value["tx_lane_index"],
                rx_lane_index=entry_value["rx_lane_index"],
                tx_hardware_times_ns=self._plan_times_to_hardware(worker, entry_value),
            )
            if entry.tx_endpoint_id == self.endpoint_id:
                from .hw_operations import read_monotonic_raw_ns

                # 반대 lane mute는 활성 lane에만 한다 — OTA에는 대상이 없다.
                other_lanes = _other_active_lanes(rf_profile, entry.tx_lane_index)
                retune_target = (
                    None if "ROC" in (entry.tx_endpoint_id, entry.rx_endpoint_id)
                    else self.resolved.upper_rf_tune_hz)
                restore_lo = self._tx_upper_retune(
                    worker, entry.tx_endpoint_id, entry.rx_endpoint_id
                )
                tx_record = {
                    "kind": "cfo_tx", "path_id": entry.path_id,
                    "tx_endpoint_id": entry.tx_endpoint_id,
                    "rx_endpoint_id": entry.rx_endpoint_id,
                    "tx_lane_index": entry.tx_lane_index,
                    "requested": {"probe_tx_gain_db": probe_tx_gain,
                                  "tx_lo_retune_hz": retune_target},
                    "readback": {
                        "lo_after_retune": self._lo_readback(worker),
                        "configure_lane": self._configure_lane_readback(
                            entry.tx_lane_index),
                    },
                    "bursts": [], "count": 0, "outcome": "FAILED",
                }
                try:
                    applied_tx = worker.set_tx_gain(entry.tx_lane_index, probe_tx_gain)
                    tx_record["probe_tx_gain_db"] = applied_tx
                    for other_lane in other_lanes:
                        worker.set_tx_mute(other_lane, True)
                    try:
                        for index, tx_time in enumerate(entry.tx_hardware_times_ns):
                            self._wait_until_hardware(worker, tx_time - 500_000_000)
                            submit_host = read_monotonic_raw_ns()
                            transmit_cfo_probe(worker, entry.tx_lane_index, tx_time)
                            tx_record["bursts"].append(
                                {"burst_index": index, "scheduled_tx_hardware_ns": tx_time,
                                 "submit_host_raw_ns": submit_host})
                            tx_record["count"] = index + 1
                            self._progress("cfo-tx")
                        # 마지막 burst 방사 종료까지 gain을 유지한다.
                        self._wait_until_hardware(
                            worker, entry.tx_hardware_times_ns[-1] + 1_200_000_000
                        )
                    finally:
                        # probe 뒤에는 장치의 평상시 TX gain(RF 프로필 값)으로 되돌린다.
                        worker.set_tx_gain(entry.tx_lane_index, rf_profile.data_tx_gain_db)
                        for other_lane in other_lanes:
                            worker.set_tx_mute(other_lane, False)
                        restore_lo()
                    tx_record["outcome"] = "SUBMITTED"
                except Exception as error:
                    tx_record["error"] = f"{type(error).__name__}: {error}"[:300]
                    raise
                finally:
                    self.evidence.append(tx_record)
            elif entry.rx_endpoint_id == self.endpoint_id:
                applied_rx = worker.set_rx_gain(entry.rx_lane_index, probe_rx_gain)
                rx_info = {
                    "tx_endpoint_id": entry.tx_endpoint_id,
                    "rx_endpoint_id": entry.rx_endpoint_id,
                    "rx_lane_index": entry.rx_lane_index,
                    "rf_profile_id": rf_profile.lane_map_profile,
                    "cfo_accept_bound_hz": cfo_accept_bound_hz,
                    "requested": {"probe_rx_gain_db": probe_rx_gain},
                    "readback": {
                        "probe_rx_gain_db": applied_rx,
                        "lo": self._lo_readback(worker),
                        "configure_lane": self._configure_lane_readback(
                            entry.rx_lane_index),
                    },
                }
                try:
                    measurement = measure_cfo_path_rx(
                        worker, entry, on_burst=lambda: self._progress("cfo-rx"),
                        accept_bound_hz=cfo_accept_bound_hz,
                        **({"block_detail": True} if block_detail else {}),
                        **({"ota_estimator": True} if ota_estimator else {}),
                    )
                except Exception as error:  # noqa: BLE001
                    failure = {"kind": "cfo_rx_failed", "path_id": entry.path_id,
                               "error": str(error), "probe_rx_gain_db": applied_rx,
                               "stage": getattr(error, "cfo_stage", "OTHER"),
                               "error_type": type(error).__name__,
                               **rx_info,
                               "bursts": getattr(error, "cfo_diagnostics", None)}
                    if ota_estimator:
                        # 무선 판정 구분: 예외는 모두 측정 실패(톤·추정 오차를 신뢰할 수 없음)다.
                        failure["algorithm"] = getattr(error, "cfo_algorithm", None)
                        failure["verdict"] = getattr(error, "cfo_verdict", "MEASUREMENT_FAILED")
                        failure["ota_reason"] = getattr(error, "ota_reason", None)
                        failure["ota_reason_counts"] = getattr(error, "ota_reason_counts", None)
                        failure["trend_check"] = getattr(error, "ota_trend", None)
                        failure["fit"] = getattr(error, "ota_fit", None)
                    # 수신 루프가 끝난 뒤에 기록한다 (시간 민감 구간 밖).
                    failure["failed_iq"] = self._save_cfo_failed_iq(
                        entry, getattr(error, "cfo_failed_burst", None), failure)
                    if block_detail:
                        # 선택만 메모리에서 한다. 파일 쓰기는 경로 루프가 끝난 뒤다.
                        captured = getattr(error, "cfo_failed_burst", None) or {}
                        failure["diag"] = self._select_cfo_diag(
                            entry, failure, getattr(error, "cfo_raw_bursts", None),
                            failed_iq=failure["failed_iq"],
                            failed_burst_index=captured.get("burst_index"))
                        error.cfo_raw_bursts = None  # 미선택 원본 해제
                    self.evidence.append(failure)
                    all_pass = False
                    continue
                finally:
                    lease_gain = (self.radio.lease.gain_db or (0, 0))[entry.rx_lane_index]
                    worker.set_rx_gain(entry.rx_lane_index, lease_gain)
                if block_detail:
                    measurement = dict(measurement)
                    raw_bursts = measurement.pop("raw_bursts", None)
                    measurement["diag"] = self._select_cfo_diag(
                        entry, {**rx_info, **measurement}, raw_bursts)
                    raw_bursts = None  # 미선택 원본 해제
                results.append(measurement)
                all_pass = all_pass and measurement["passed"]
                self.evidence.append(
                    {"kind": "cfo_rx", "probe_rx_gain_db": applied_rx, **rx_info,
                     **measurement}
                )
        return all_pass

    # --- CFO 진단 증거 (판정에 쓰지 않는다) ---------------------------------------------

    @staticmethod
    def _lo_readback(worker) -> dict:
        """worker의 현재 TX/RX LO 실제 readback. 얻지 못하면 값을 만들지 않고 이유를 남긴다."""

        try:
            return {"value": dict(worker.lo_readback()), "basis": "UHD_GET_CENTER_FREQ"}
        except Exception as error:  # noqa: BLE001
            return {"unavailable": f"{type(error).__name__}: {error}"[:200]}

    def _configure_lane_readback(self, lane: int) -> dict:
        """lease open(configure) 때 검증한 lane readback. CFO 시점 값이 아니다."""

        readback = getattr(self.radio.lease, "readback", None)
        lane_readback = ((readback or {}).get("lanes") or {}).get(str(lane))
        if not lane_readback:
            return {"unavailable": "lease configure readback 없음"}
        keys = ("tx_center_frequency_hz", "rx_center_frequency_hz", "tx_gain_db",
                "rx_gain_db", "tx_antenna", "rx_antenna", "tx_sample_rate_hz",
                "rx_sample_rate_hz")
        return {"basis": "CONFIGURE_TIME_READBACK_AT_LEASE_OPEN", "lane": lane,
                **{key: lane_readback.get(key) for key in keys}}

    def _save_cfo_failed_iq(self, entry, captured, failure) -> dict:
        """경로별 첫 실패 burst IQ를 run 증거 디렉터리에 한 번만 남긴다 (상한 있음)."""

        if not captured:
            return {"not_saved": "실패 burst 표본 없음 (수신 실패 또는 판정 전 실패)"}
        saved = getattr(self, "_cfo_failed_iq_saved", 0)
        if saved >= CFO_FAILED_IQ_MAX_FILES:
            return {"not_saved": f"run 상한 {CFO_FAILED_IQ_MAX_FILES}개 도달"}
        data = bytes(captured["data"])
        base = (f"{self.endpoint_id}-{entry.path_id}-burst"
                f"{int(captured['burst_index']):02d}")
        relative_dir = os.path.join("evidence", "cfo-failed-iq")
        directory = os.path.join(self.run_root, relative_dir)
        try:
            os.makedirs(directory, exist_ok=True)
            iq_sha = hashlib.sha256(data).hexdigest()
            lo_value = (failure["readback"]["lo"].get("value") or {})
            metadata = {
                "artifact_type": "VDETER_CFO_FAILED_BURST_IQ_V1",
                "dtype": "cf32le (little-endian interleaved float32 I/Q)",
                "sample_rate_hz": 307_200,
                "sample_count": len(data) // 8,
                "truncated": bool(captured.get("truncated")),
                "path_id": entry.path_id,
                "tx_endpoint_id": entry.tx_endpoint_id,
                "rx_endpoint_id": entry.rx_endpoint_id,
                "rx_lane_index": entry.rx_lane_index,
                "burst_index": captured["burst_index"],
                "requested_probe_rx_gain_db": failure["requested"]["probe_rx_gain_db"],
                "readback_probe_rx_gain_db": failure["readback"]["probe_rx_gain_db"],
                "rx_lo_readback_hz": lo_value.get("rx_lo_hz"),
                "rx_lo_readback_basis": failure["readback"]["lo"].get(
                    "basis", failure["readback"]["lo"].get("unavailable")),
                "scheduled_tx_hardware_ns": captured["scheduled_tx_hardware_ns"],
                "requested_rx_hardware_ns": captured["requested_rx_hardware_ns"],
                "rx_metadata_hardware_ns": captured["rx_metadata_hardware_ns"],
                "host_raw_ns_read_done": captured.get("host_raw_ns_read_done"),
                "failure_stage": failure["stage"],
                "failure_reason": captured["reason"],
                "reason_counts": captured.get("reason_counts"),
                "iq_sha256": iq_sha,
            }
            with open(os.path.join(directory, base + ".cf32le"), "wb") as handle:
                handle.write(data)
            meta_bytes = json.dumps(metadata, ensure_ascii=False, sort_keys=True,
                                    indent=1).encode("utf-8")
            with open(os.path.join(directory, base + ".json"), "wb") as handle:
                handle.write(meta_bytes)
        except OSError as error:
            return {"not_saved": f"{type(error).__name__}: {error}"[:200]}
        self._cfo_failed_iq_saved = saved + 1
        return {"iq_file": os.path.join(relative_dir, base + ".cf32le"),
                "metadata_file": os.path.join(relative_dir, base + ".json"),
                "iq_sha256": iq_sha,
                "metadata_sha256": hashlib.sha256(meta_bytes).hexdigest(),
                "bytes": len(data)}

    # --- 무선 CFO 진단 IQ·블록 표 제한 보존 (진단 전용, 판정에 쓰지 않는다) --------------------

    @staticmethod
    def _repr_or_none(value):
        return None if value is None else repr(float(value))

    def _select_cfo_diag(self, entry, record, raw_bursts, *, failed_iq=None,
                         failed_burst_index=None) -> dict:
        """경로 하나의 burst 기록과 원본 bytes에서 보존할 burst를 고르고 메타데이터를 만든다.

        정책 `CFO_DIAG_POLICY_ID`: 첫 버스트(index 0) 1 + 시간순 최초 이상 버스트(①~⑤)
        ≤3 + 최종 fit 근거(r_max) 버스트 1, 중복 제외, 경로당 ≤5, process당 ≤15. 블록 표는
        burst 기록에서 떼어 사이드카 payload로 옮긴다. **파일은 쓰지 않는다** —
        `_flush_cfo_diag`가 이 endpoint의 모든 CFO 경로가 끝난 뒤 쓴다. 선택되지 않은
        원본은 여기서 참조를 끊는다. 판정·f_k·u_k·fit은 읽기만 한다.
        """

        bursts = list(record.get("bursts") or [])
        raw = list(raw_bursts or [])
        # 블록 표: runtime 증거에서 분리해 사이드카로 보낸다 (10 burst × 100 block 상한).
        blocks_payload = []
        for burst in bursts:
            blocks = burst.pop("blocks", None)
            blocks_payload.append({
                "burst_index": burst.get("burst_index"),
                "outcome": burst.get("outcome"),
                "f_k_hz": self._repr_or_none(burst.get("f_k_hz")),
                "u_k_hz": self._repr_or_none(burst.get("u_k_hz")),
                "valid_blocks": burst.get("valid_blocks"),
                "reason_counts": burst.get("reason_counts"),
                "fft_diag": burst.get("fft_diag"),
                "blocks": blocks,
            })
        # 이상 조건 ①~⑤ (저장 트리거일 뿐 CFO를 거부/통과시키지 않는다).
        evaluations = []
        previous_fk = None
        for burst in bursts:
            fk = burst.get("f_k_hz")
            uk = burst.get("u_k_hz")
            block_count = burst.get("block_count")
            valid = burst.get("valid_blocks")
            invalid = None if block_count is None or valid is None else block_count - valid
            fft = (burst.get("fft_diag") or {}).get("f_block_minus_fft_abs_median_hz")
            step = None if fk is None or previous_fk is None else abs(fk - previous_fk)
            conditions = {
                "c1_invalid_blocks": bool(invalid),
                "c2_abs_fk_gt_bound": fk is not None and abs(fk) > CFO_DIAG_ABS_FK_HZ,
                "c3_uk_gt_bound": uk is not None and uk > CFO_DIAG_UK_HZ,
                "c4_step_gt_bound": step is not None and step > CFO_DIAG_STEP_HZ,
                "c5_fft_mismatch_gt_bound": fft is not None and fft > CFO_DIAG_FFT_MISMATCH_HZ,
            }
            evaluations.append({
                "burst_index": burst.get("burst_index"),
                "received": burst.get("sample_count") is not None,
                "invalid_blocks": invalid,
                "f_k_hz": self._repr_or_none(fk),
                "u_k_hz": self._repr_or_none(uk),
                "step_from_previous_hz": self._repr_or_none(step),
                "fft_mismatch_median_hz": fft,
                "conditions": conditions,
                "anomalous": any(conditions.values()),
            })
            if fk is not None:
                previous_fk = fk

        reasons = {}

        def pick(index, reason):
            reasons.setdefault(index, []).append(reason)

        # A. 첫 버스트 — 수신 실패면 파일을 만들지 않고 사유만 남긴다.
        if bursts and bursts[0].get("sample_count") is not None and raw:
            pick(0, "FIRST_BURST")
            first = {"burst_index": 0, "selected": True}
        else:
            first = {"burst_index": 0, "selected": False,
                     "reason": "RECEIVE_FAILED_NO_IQ" if bursts else "NO_BURST_RECEIVED"}
        # B. 시간순 최초 이상 버스트 ≤3 (burst 0도 이상이면 셋에 든다).
        not_saved = []
        anomalies = 0
        for evaluation in evaluations:
            if not evaluation["anomalous"]:
                continue
            index = evaluation["burst_index"]
            active = [key for key, value in evaluation["conditions"].items() if value]
            if index is None or index >= len(raw):
                not_saved.append({"burst_index": index, "conditions": active,
                                  "reason": "NO_IQ_RECEIVE_FAILED"})
                continue
            if anomalies < CFO_DIAG_ANOMALY_MAX_PER_PATH:
                anomalies += 1
                pick(index, "ANOMALY:" + ",".join(active))
            else:
                not_saved.append({"burst_index": index, "conditions": active,
                                  "reason": f"ANOMALY_LIMIT_PER_PATH_{CFO_DIAG_ANOMALY_MAX_PER_PATH}"})
        # C. 최종 fit 근거 버스트 (r_max 결정, 동률이면 먼저 수신한 것). fit이 없으면 사유.
        fit_diag = record.get("fit_diag") or {}
        r_max_index = fit_diag.get("r_max_burst_index")
        if r_max_index is not None and r_max_index < len(raw):
            pick(r_max_index, "FINAL_FIT_EVIDENCE_R_MAX")
            residuals = fit_diag.get("residual_plus_u_hz") or []
            final = {"burst_index": r_max_index, "selected": True,
                     "residual_plus_u_hz": (residuals[r_max_index]
                                            if r_max_index < len(residuals) else None)}
        else:
            final = {"selected": False,
                     "reason": f"FIT_NOT_AVAILABLE:{record.get('stage', 'NO_FIT')}"}

        # D. process 상한과 보류 항목 구성 (파일은 아직 쓰지 않는다).
        readback = record.get("readback") or {}
        requested = record.get("requested") or {}
        lo = readback.get("lo") or {}
        rf_profile = self._rf_profile()
        common = {
            "artifact_type": CFO_DIAG_IQ_ARTIFACT_TYPE,
            "policy": CFO_DIAG_POLICY_ID,
            "run_id": getattr(self.resolved, "run_id", None),
            "path_id": entry.path_id,
            "tx_endpoint_id": entry.tx_endpoint_id,
            "rx_endpoint_id": entry.rx_endpoint_id,
            "rx_lane_index": entry.rx_lane_index,
            "rx_b210_serial": getattr(self.resolved, "b210_serial", None),
            "deployment_manifest_sha256": getattr(self.resolved, "deployment_manifest_sha256", None),
            "endpoint_plan_sha256": getattr(self.resolved, "resolved_sha256", None),
            "installation_binding": "see run root readiness/resolved-configs (not visible to the endpoint process)",
            "rf_profile_id": rf_profile.lane_map_profile,
            "medium": rf_profile.medium,
            "dtype": "cf32le (little-endian interleaved float32 I/Q)",
            "sample_rate_hz": 307_200,
            "requested_probe_rx_gain_db": requested.get("probe_rx_gain_db"),
            "readback_probe_rx_gain_db": readback.get("probe_rx_gain_db"),
            "readback_probe_rx_gain_basis": "SET_RX_GAIN_RETURN_AT_CFO_PATH_START (before burst 0; not re-read per burst)",
            "rx_lo_readback": lo,
            "rx_lo_readback_basis": "UHD_GET_CENTER_FREQ_AT_CFO_PATH_START (before burst 0; not re-read per burst)",
            "configure_time_lane_readback": readback.get("configure_lane"),
            "not_measured": ["device_temperature", "lo_lock_state", "per_burst_gain_readback"],
            "cfo_stage": record.get("stage", "COMPLETED"),
            # 블록·burst 값을 만든 추정기 (동축 종전 경로면 None → `cfo.estimate_block` 전대역 lag-1).
            "algorithm": record.get("algorithm"),
            "verdict": record.get("verdict"),
            "blocks_file": os.path.join(
                CFO_DIAG_BLOCKS_DIR, f"{self.endpoint_id}-{entry.path_id}-blocks.json"),
        }
        pending = []
        for index in sorted(reasons):
            reserved = self._cfo_diag_saved + sum(
                1 for item in self._cfo_diag_pending if item["kind"] == "iq") + len(pending)
            if reserved >= CFO_DIAG_IQ_MAX_PER_RUN:
                not_saved.append({"burst_index": index, "reason": f"RUN_LIMIT_{CFO_DIAG_IQ_MAX_PER_RUN}",
                                  "selection_reasons": reasons[index]})
                continue
            burst = bursts[index]
            data = raw[index]
            sha = burst.get("raw_iq_sha256") or hashlib.sha256(data).hexdigest()
            shared = None
            if (failed_iq and failed_iq.get("iq_file") and failed_burst_index == index
                    and failed_iq.get("iq_sha256") == sha):
                shared = failed_iq["iq_file"]
            base = f"{self.endpoint_id}-{entry.path_id}-burst{int(index):02d}"
            receive = burst.get("receive") or {}
            metadata = dict(common, **{
                "burst_index": index,
                "selection_reasons": reasons[index],
                "anomaly": evaluations[index] if index < len(evaluations) else None,
                "sample_count": len(data) // 8,
                "bytes": len(data),
                "iq_sha256": sha,
                "iq_file": shared if shared else os.path.join(CFO_DIAG_IQ_DIR, base + ".cf32le"),
                "shared_with_cfo_failed_iq": shared is not None,
                "scheduled_tx_hardware_ns": burst.get("scheduled_tx_hardware_ns"),
                "requested_rx_hardware_ns": burst.get("requested_rx_hardware_ns"),
                "rx_metadata_hardware_ns": burst.get("rx_metadata_hardware_ns"),
                "host_raw_ns_window_end_reached": receive.get("host_raw_ns_window_end_reached"),
                "host_raw_ns_read_done": receive.get("host_raw_ns_read_done"),
                "outcome": burst.get("outcome"),
                "f_k_hz": self._repr_or_none(burst.get("f_k_hz")),
                "u_k_hz": self._repr_or_none(burst.get("u_k_hz")),
                "valid_blocks": burst.get("valid_blocks"),
                "reason_counts": burst.get("reason_counts"),
                "fft_diag": burst.get("fft_diag"),
                "fit": record.get("fit"),
                "fit_diag": fit_diag or None,
            })
            pending.append({"kind": "iq", "base": base, "data": None if shared else data,
                            "metadata": metadata, "burst_index": index, "shared": shared})
        diag = {
            "policy": CFO_DIAG_POLICY_ID,
            "limits": {"per_path": CFO_DIAG_IQ_MAX_PER_PATH, "per_run": CFO_DIAG_IQ_MAX_PER_RUN,
                       "anomalies_per_path": CFO_DIAG_ANOMALY_MAX_PER_PATH},
            "triggers_hz": {"c2_abs_fk": CFO_DIAG_ABS_FK_HZ, "c3_uk": CFO_DIAG_UK_HZ,
                            "c4_step": CFO_DIAG_STEP_HZ, "c5_fft_mismatch": CFO_DIAG_FFT_MISMATCH_HZ},
            "bursts": evaluations,
            "first_burst": first,
            "final_evidence_burst": final,
            "selected": [{"burst_index": index, "reasons": reasons[index]} for index in sorted(reasons)],
            "not_saved": not_saved,
            "write_timing": "DEFERRED_UNTIL_ALL_CFO_PATHS_OF_THIS_ENDPOINT_COMPLETE",
            "files": [],
            "blocks_file": None,
            "counts": {"selected": len(reasons), "pending": len(pending), "saved": 0, "failed": 0,
                       "shared_with_cfo_failed_iq": sum(1 for p in pending if p["shared"]),
                       "not_saved": len(not_saved)},
            "evidence_complete": None,
        }
        for item in pending:
            item["diag"] = diag
        if bursts:
            self._cfo_diag_pending.append({
                "kind": "blocks", "diag": diag,
                "name": f"{self.endpoint_id}-{entry.path_id}-blocks.json",
                "payload": {
                    "artifact_type": CFO_DIAG_BLOCKS_ARTIFACT_TYPE,
                    "policy": CFO_DIAG_POLICY_ID,
                    "run_id": common["run_id"], "path_id": entry.path_id,
                    "tx_endpoint_id": entry.tx_endpoint_id,
                    "rx_endpoint_id": entry.rx_endpoint_id,
                    "rx_lane_index": entry.rx_lane_index,
                    "rf_profile_id": rf_profile.lane_map_profile,
                    "algorithm": record.get("algorithm"),
                    "f_block_basis": (
                        "OPERATIONAL cfo_ota.estimate_block_ota OtaBlockEstimate.f_b_hz (band-isolated lag-1) verbatim "
                        "(repr+hex); null when the block was invalid; f_lag1_hz = legacy full-band lag-1 for comparison"
                        if record.get("algorithm") else
                        "OPERATIONAL estimate_block BlockEstimate.f_b_hz verbatim (repr+hex); null when the block was invalid"),
                    "diagnostic_basis": "other per-block values: NUMPY_FLOAT64 recompute for diagnostics (see fft_diag.basis)",
                    "burst_count": len(blocks_payload),
                    "bursts": blocks_payload,
                }})
        self._cfo_diag_pending.extend(pending)
        return diag

    def _flush_cfo_diag(self) -> None:
        """보류된 진단 IQ·블록 표를 run 트리에 쓴다 (경로 루프가 끝난 뒤, 수신 스레드 밖).
        저장 실패는 판정을 바꾸지 않고 `evidence_complete=false`와 사유로 남긴다."""

        pending, self._cfo_diag_pending = self._cfo_diag_pending, []
        if not pending:
            return
        summary = {"kind": "cfo_diag_flush", "policy": CFO_DIAG_POLICY_ID,
                   "iq_saved": 0, "iq_shared": 0, "iq_failed": 0,
                   "blocks_saved": 0, "blocks_failed": 0, "evidence_complete": True}
        touched = {}
        for item in pending:
            diag = item["diag"]
            touched.setdefault(id(diag), diag)
            try:
                if item["kind"] == "blocks":
                    directory = os.path.join(self.run_root, CFO_DIAG_BLOCKS_DIR)
                    os.makedirs(directory, exist_ok=True)
                    payload = json.dumps(item["payload"], ensure_ascii=False, sort_keys=True,
                                         indent=1).encode("utf-8")
                    _write_bytes_atomic(os.path.join(directory, item["name"]), payload)
                    diag["blocks_file"] = {
                        "file": os.path.join(CFO_DIAG_BLOCKS_DIR, item["name"]),
                        "bytes": len(payload), "sha256": hashlib.sha256(payload).hexdigest()}
                    summary["blocks_saved"] += 1
                    continue
                directory = os.path.join(self.run_root, CFO_DIAG_IQ_DIR)
                os.makedirs(directory, exist_ok=True)
                if item["shared"] is None:
                    _write_bytes_atomic(os.path.join(directory, item["base"] + ".cf32le"),
                                        item["data"])
                meta_bytes = json.dumps(item["metadata"], ensure_ascii=False, sort_keys=True,
                                        indent=1).encode("utf-8")
                _write_bytes_atomic(os.path.join(directory, item["base"] + ".json"), meta_bytes)
                diag["files"].append({
                    "burst_index": item["burst_index"],
                    "iq_file": item["metadata"]["iq_file"],
                    "shared_with_cfo_failed_iq": item["shared"] is not None,
                    "metadata_file": os.path.join(CFO_DIAG_IQ_DIR, item["base"] + ".json"),
                    "bytes": item["metadata"]["bytes"],
                    "iq_sha256": item["metadata"]["iq_sha256"],
                    "metadata_sha256": hashlib.sha256(meta_bytes).hexdigest()})
                diag["counts"]["saved"] += 1
                self._cfo_diag_saved += 1
                summary["iq_shared" if item["shared"] else "iq_saved"] += 1
            except OSError as error:
                reason = f"{type(error).__name__}: {error}"[:200]
                if item["kind"] == "blocks":
                    diag["blocks_file"] = {"error": reason}
                    summary["blocks_failed"] += 1
                else:
                    diag["files"].append({"burst_index": item["burst_index"], "error": reason})
                    diag["counts"]["failed"] += 1
                    summary["iq_failed"] += 1
                diag["evidence_complete"] = False
                summary["evidence_complete"] = False
            finally:
                item.pop("data", None)  # 원본 버퍼 해제
                item.pop("payload", None)
        for diag in touched.values():
            if diag["evidence_complete"] is None:
                diag["evidence_complete"] = True
        self.evidence.append(summary)

    @staticmethod
    def _wait_until_hardware(worker, hardware_ns: int) -> None:
        import time as _t

        while int(worker.hardware_time_ns()) < hardware_ns:
            _t.sleep(0.02)

    def _wait_host_until(self, host_raw_ns: int, stop_event=None) -> None:
        """host raw 시계로 대기. 순간 offset 변환(`_plan_times_to_hardware`)을
        스케줄 직전에 수행하기 위한 지연 — 일찍 변환하면 host↔hardware 드리프트
        (~6.5ppm)가 그대로 시각 오차가 된다 (gaincal7 실측: 25분 조기 변환
        ≈ 10ms 밀림 → 전 슬롯 동기 실패). 대기 중에도 progress 신호를 내
        barrier-내부 stall 감시가 오탐하지 않게 한다."""

        import time as _t

        from .hw_operations import read_monotonic_raw_ns

        while read_monotonic_raw_ns() < host_raw_ns:
            if stop_event is not None and stop_event.is_set():
                return
            self._progress("waiting-schedule")
            _t.sleep(0.05)

    def _tx_upper_retune(self, worker, tx_endpoint_id, rx_endpoint_id):
        """§10.1: MASS↔MASS direct path(C5/C6)의 TX shared LO를 upper로
        재조정하고 복원 callable을 반환한다. ROC 관여 path는 no-op.

        MASS RX LO는 항상 upper 고정이므로 RX 측 재조정은 없다.
        """

        if tx_endpoint_id == "ROC" or rx_endpoint_id == "ROC":
            return lambda: None
        upper = self.resolved.upper_rf_tune_hz
        lower = self.resolved.lower_rf_tune_hz
        worker.retune_tx_lo(upper, None)
        self.evidence.append(
            {"kind": "tx_lo_retune", "target_hz": upper,
             "path": f"{tx_endpoint_id}->{rx_endpoint_id}"}
        )
        def _restore():
            worker.retune_tx_lo(lower, None)

        return _restore

    def _plan_times_to_hardware(
        self, worker, entry_value, phase: str = "PRE_CORRECTION"
    ) -> tuple:
        """plan 항목의 시각들을 이 endpoint의 hardware 시각으로 변환한다.

        `scheduled_host_raw_ns`(공통 host monotonic raw — 세 endpoint가 같은 Pi
        host를 공유)는 순간 offset으로 변환하고, `tx_hardware_times_ns`는 그대로
        사용한다(software harness 하위호환). bridge 이전 단계(CFO)에서는 순간
        offset 변환만 가능하며 §9.3 gate는 주파수 기반이므로 timing 정밀도
        요구가 없다.

        `phase`는 `_host_raw_to_hardware`에 그대로 전달돼 correction 적용 여부를
        정한다. 기본 PRE_CORRECTION은 correction을 적용하지 않는다(bridge 이전
        CFO·gain·rf-time PRE). RAW_PHY는 active bridge 뒤에 실행되므로 TX 방사와
        RX 캡처가 같은 phase·같은 변환 함수로 endpoint correction을 적용해야
        서로 정렬된다 — 임의 상수 가산 없이 rf-time POST와 동일한 시각 기준을
        재사용한다.
        """

        if "scheduled_host_raw_ns" in entry_value:
            # §13.2 fit이 있으면 fit 기반 정밀 변환을 쓴다. 순간 offset
            # 페어링(hardware_now RPC + host_now)은 worker가 직전 대용량
            # 창 읽기 응답을 마저 내보내는 중이면 응답 지연 D(~10ms 실측,
            # rr-p1 run c IQ 상관: 전 경로 burst +9.8~14.9ms 동일 부호
            # 편이)만큼 변환이 일찍 계산되어 TX/RX 격자가 어긋난다 —
            # run a에서 decode가 성공한 창이 전부 "직전 창 소실(worker
            # 유휴)" 뒤였던 것이 이 기전의 방증. CFO 단계(fit 이전)만
            # 순간 변환을 유지한다(§9.3은 주파수 기반이라 무해).
            if self.provisional_fit is not None:
                return tuple(
                    self._host_raw_to_hardware(int(value), phase)
                    for value in entry_value["scheduled_host_raw_ns"]
                )
            from .hw_operations import read_monotonic_raw_ns

            hardware_now = int(worker.hardware_time_ns())
            host_now = int(read_monotonic_raw_ns())
            return tuple(
                hardware_now + (int(value) - host_now)
                for value in entry_value["scheduled_host_raw_ns"]
            )
        times = entry_value["tx_hardware_times_ns"]
        if isinstance(times, dict):
            return tuple(int(value) for value in times[self.endpoint_id])
        return tuple(int(value) for value in times)

    # --- host affine time (§13.2) ------------------------------------------------

    def acquire_host_time(self, body):
        from .hw_operations import HostTimeSelectionShadow, read_monotonic_raw_ns as _raw_ns

        self.acquisition_attempt = body["acquisition_attempt"]
        worker = self.radio.lease.worker
        restart_log = []
        # OPT-01 shadow: 후보 선택 규칙을 같은 bracket 스트림에서 병행 평가한다. active 경로(baseline)
        # 판정에는 관여하지 않으며 evidence로만 남는다 (활성화는 별도 승인 대상).
        shadow = HostTimeSelectionShadow()
        shadow_started = int(_raw_ns())
        try:
            fit, observations = acquire_host_time_fit(
                worker, restart_log=restart_log,
                on_observation=lambda: self._progress("host-time"),
                shadow=shadow,
            )
        except Exception as error:  # noqa: BLE001
            self.evidence.append(
                {"kind": "host_time_failed", "error": str(error),
                 "restarts": restart_log}
            )
            self.evidence.append(shadow.summary(
                baseline_first_pass_index=None,
                baseline_elapsed_ns=int(_raw_ns()) - shadow_started,
                baseline_restarts=restart_log))
            return None
        self.evidence.append(shadow.summary(
            baseline_first_pass_index=shadow.observed - 1,
            baseline_elapsed_ns=int(_raw_ns()) - shadow_started,
            baseline_restarts=restart_log))
        if restart_log:
            self.evidence.append(
                {"kind": "host_time_restarts", "restarts": restart_log}
            )
        self.provisional_fit = fit
        clock_id = (
            f"stage7-pi-host-affine-provisional-v1:{self.resolved.run_id}:"
            f"{self.acquisition_attempt}"
        )
        summary, artifact = host_affine_fit_summary(
            fit,
            observations,
            run_id=self.resolved.run_id,
            endpoint_id=self.endpoint_id,
            b210_serial=self.resolved.b210_serial,
            radio_generation=self.radio.lease.radio_generation,
            lane_generation=self.endpoint.b210_graph["lane_generation"],
            acquisition_attempt=self.acquisition_attempt,
            provisional_clock_id=clock_id,
        )
        self.evidence.append({"kind": "host_time_fit", "summary": summary, "artifact": artifact})
        return summary

    # --- gain (§9.2) --------------------------------------------------------------

    def check_calibrate(self, body) -> bool:
        mode = body["calibration_mode"]
        if mode == "APPLY_AND_REVERIFY":
            return (
                body["operational_config_sha256"] == self.resolved.resolved_sha256
                and body["source_gain_artifact_sha256"]
                == self.resolved.source_gain_artifact_sha256
            )
        return self.resolved.run_mode == "GAIN_CALIBRATION"

    def run_calibrate(self, body):
        """§9.2 gain calibration.

        SEARCH_AND_SEAL: TX `0 dB` 고정, RX gain을 plan의 오름차순 3 dB step으로
        탐색해 최소 합격 gain을 채택하고, plan에 revalidation_paths가 있으면
        endpoint 공통 gain(max)으로 각 lane 100 burst 재검증까지 수행한다.
        APPLY_AND_REVERIFY: 탐색 없이 operational config의 고정 공통 gain으로
        revalidation_paths만 재검증한다.

        step 합격: 100 burst 전부 peak `≤-3 dBFS`, RMS 창, clipping 0,
        byte-exact decode. overload는 즉시 calibration FAIL이며 gain을 더
        올리지 않는다. 반환: {"passed", "endpoint_common_rx_gain_db",
        "lane_candidates"}.
        """

        from .hw_operations import (
            link11_calibration_packet_sha256,
        )

        try:
            plan = _load_plan(self.run_root, "gain_plan.json", body["gain_plan_sha256"])
        except Exception as error:  # noqa: BLE001
            self.evidence.append({"kind": "gain_plan_error", "error": str(error)})
            return {"passed": False, "endpoint_common_rx_gain_db": None,
                    "lane_candidates": {}}
        rf_profile = self._rf_profile()
        mismatch = _plan_rf_profile_error(
            plan, rf_profile, ("paths", "revalidation_paths"))
        if mismatch is not None:
            self.evidence.append({"kind": "gain_plan_rf_profile_mismatch", "error": mismatch})
            return {"passed": False, "endpoint_common_rx_gain_db": None,
                    "lane_candidates": {}}
        ota = rf_profile is OTA_PROFILE
        worker = self.radio.lease.worker
        burst = link11_calibration_burst_device_bytes()
        expected_digest = link11_calibration_packet_sha256()
        graph = self.endpoint.b210_graph
        mode = body["calibration_mode"]
        adaptive = mode == "ADAPTIVE_SEARCH_AND_SEAL"
        lane_candidates = {}
        #: OTA: 이번 탐색의 경로별 후보. 같은 lane의 다른 송신 경로가 덮어쓰지 않는다.
        path_candidates = {}
        all_pass = True
        for path in plan["paths"]:
            if path["tx_endpoint_id"] == self.endpoint_id:
                lane = path["tx_lane_index"]
                other_lanes = _other_active_lanes(rf_profile, lane)
                restore_lo = self._tx_upper_retune(
                    worker, path["tx_endpoint_id"], path["rx_endpoint_id"]
                )
                for other_lane in other_lanes:
                    worker.set_tx_mute(other_lane, True)
                last_tx_time = None
                skipped_past = 0
                if adaptive:
                    # adaptive plan: path가 gain_steps 대신 연속 train을 갖는다.
                    tx_steps = ({"scheduled_host_raw_ns": path["scheduled_host_raw_ns"]},)
                else:
                    tx_steps = path["gain_steps"]
                try:
                    for gain_step in tx_steps:
                        # 스케줄 5s 전까지 host 시계로 대기한 뒤 변환한다
                        # (조기 변환의 드리프트 오차 방지).
                        sched = gain_step.get("scheduled_host_raw_ns")
                        if sched:
                            self._wait_host_until(int(sched[0]) - 5_000_000_000)
                        for tx_time in self._plan_times_to_hardware(worker, gain_step):
                            # 이미 기한이 지난 burst는 제출하지 않는다 — UHD가
                            # 전부 늦음('L')으로 버리며 홍수만 만든다.
                            if int(worker.hardware_time_ns()) > tx_time - 50_000_000:
                                skipped_past += 1
                                continue
                            # 1.5s 선등록: 방사 시각은 tx_time 태그가 보장하고,
                            # 공급 지연 ~1s급이 burst 앞부분을 자르지 못한다.
                            self._wait_until_hardware(worker, tx_time - 1_500_000_000)
                            worker.submit_tx_group(((lane, burst, tx_time),))
                            last_tx_time = tx_time
                            self._progress("gain-tx")
                finally:
                    # 선등록된 잔여 burst(~1.5s)가 전부 방사된 뒤에만 LO를
                    # 복원한다 — 조기 retune은 tail burst를 다른 주파수로
                    # 방사시킨다 (gaincal3 실측: C2 75dB tail 7슬롯).
                    if last_tx_time is not None:
                        self._wait_until_hardware(worker, last_tx_time + 100_000_000)
                    for other_lane in other_lanes:
                        worker.set_tx_mute(other_lane, False)
                    restore_lo()
                outcome_counts = {}
                for event in worker.poll_async():
                    key = str(event.get("outcome"))
                    outcome_counts[key] = outcome_counts.get(key, 0) + 1
                self.evidence.append(
                    {"kind": "gain_tx", "path_id": path["path_id"],
                     "steps": 1 if adaptive else len(path["gain_steps"]),
                     "skipped_past_due": skipped_past,
                     "async_outcomes": outcome_counts}
                )
            elif path["rx_endpoint_id"] == self.endpoint_id:
                lane = path["rx_lane_index"]
                stack = graph["rf_a_stack"] if lane == 0 else graph["rf_b_stack"]
                if adaptive:
                    candidate, overload, step_summaries = self._gain_rx_adaptive(
                        worker, stack, lane, path, mode, expected_digest,
                    )
                else:
                    candidate, overload, step_summaries = self._gain_rx_run(
                        worker, stack, lane, path, path["gain_steps"],
                        mode, expected_digest,
                        judge_from=int(path.get("warmup_count", 0)),
                    )
                passed = candidate is not None and not overload
                if passed:
                    self.sealed_rx_gains[(path["path_id"], lane)] = candidate
                    if ota:
                        path_candidates[(path["path_id"], lane)] = candidate
                    else:
                        lane_candidates[lane] = candidate
                    # 채택 gain을 유지한다 (§9.2: run 중 자동 변경 금지).
                    worker.set_rx_gain(lane, candidate)
                all_pass = all_pass and passed
                self.evidence.append(
                    {
                        "kind": "gain_search",
                        "path_id": path["path_id"],
                        "lane_index": lane,
                        "candidate_db": candidate,
                        "overload": overload,
                        "passed": passed,
                        "steps": step_summaries,
                    }
                )
        if ota:
            # OTA(무선운용 명세 §5.2): 이 endpoint가 받는 모든 경로에 이번 탐색 후보가 있어야
            # 탐색 성공이다 (이전 실행의 봉인값으로 채우지 않는다). lane 후보는 그 lane으로 받은
            # 경로 후보의 최댓값이며, 경로가 하나라도 빠진 lane에는 후보를 두지 않는다.
            required = {(p["path_id"], p["rx_lane_index"]) for p in plan["paths"]
                        if p["rx_endpoint_id"] == self.endpoint_id}
            if not required <= set(path_candidates):
                all_pass = False
            for lane in rf_profile.active_lanes:
                on_lane = [key for key in required if key[1] == lane]
                if on_lane and all(key in path_candidates for key in on_lane):
                    lane_candidates[lane] = max(path_candidates[key] for key in on_lane)
        common_db = self._gain_revalidate(
            plan, body, worker, graph, burst, expected_digest,
            lane_candidates, all_pass,
        )
        if common_db is None and plan.get("revalidation_paths"):
            all_pass = False
        return {
            "passed": bool(all_pass and (common_db is not None or not plan.get("revalidation_paths"))),
            "endpoint_common_rx_gain_db": common_db,
            "lane_candidates": {str(k): v for k, v in sorted(lane_candidates.items())},
        }

    def _gain_rx_adaptive(
        self, worker, stack, lane, path, mode, expected_digest
    ):
        """§9.2.1 RESEARCH_READY_MINIMAL adaptive RX 탐색.

        TX는 plan의 연속 train을 그대로 송신하고, RX는 plan이 고정한
        coarse 창 스케줄을 한 번의 캡처 파이프라인(_gain_rx_run 다단계,
        첫 통과에서 조기 중단)으로 걷는다. 창 사이 여유가 없으면 창당 IQ
        읽기+RPC가 다음 창 시작을 침범해 창이 교대로 소실되므로(rr-p1
        run a 실측: 6 lane 전부 window=False 교대) 여유는 plan 스케줄에
        내장된다. 통과 후보가 나오면 fine(−3 dB) 창 하나로 하향 확인한다.
        75 dB는 B210 허용범위 내 terminal saturation candidate (v0.9.1
        C항). plan-결속 deadline을 로컬로 강제하며 같은 run에서 재시도
        하지 않는다. 반환 (g_lane|None, overload, step_summaries).
        """

        from .hw_operations import read_monotonic_raw_ns

        warm = int(path.get("warmup_count", 3))
        bursts = int(path.get("candidate_bursts", 10))
        fine_step = int(path.get("fine_step_db", 3))
        deadline = int(path.get("deadline_host_raw_ns", 0)) or None

        def deadline_passed() -> bool:
            return deadline is not None and read_monotonic_raw_ns() >= deadline

        coarse_steps = tuple(
            {"gain_db": int(w["gain_db"]),
             "scheduled_host_raw_ns": [int(v) for v in w["scheduled_host_raw_ns"]]}
            for w in path["coarse_windows"]
        )
        candidate, overload, summaries = self._gain_rx_run(
            worker, stack, lane, path, coarse_steps, mode, expected_digest,
            judge_from=warm, deadline_host_raw_ns=deadline,
        )
        if overload:
            return None, True, summaries
        if candidate is None:
            if deadline_passed():
                self.evidence.append(
                    {"kind": "gain_adaptive_deadline",
                     "path_id": path["path_id"], "stage": "coarse"}
                )
            return None, False, summaries
        # coarse에서 이미 판정 실패한 gain(예: terminal 75 채택 시의 72)은
        # fine에서 재측정하지 않는다 — 결정적이며 창 낭비가 없다.
        failed_coarse = {
            int(s["gain_db"]) for s in summaries
            if s.get("window") and int(s.get("accepted", 0)) < bursts
        }
        g_lane = candidate
        low = candidate - fine_step
        if low >= 0 and low not in failed_coarse and not deadline_passed():
            fine = {"gain_db": low,
                    "scheduled_host_raw_ns": [
                        int(v) for v in
                        path["fine_window"]["scheduled_host_raw_ns"]
                    ]}
            fine_cand, fine_ovl, fine_summaries = self._gain_rx_run(
                worker, stack, lane, path, (fine,), mode, expected_digest,
                judge_from=warm, deadline_host_raw_ns=deadline,
            )
            summaries.extend(fine_summaries)
            if fine_ovl:
                return None, True, summaries
            if fine_cand == low:
                g_lane = low
        self.evidence.append(
            {"kind": "gain_adaptive", "path_id": path["path_id"],
             "lane_index": lane, "coarse_candidate_db": candidate,
             "g_lane_db": g_lane,
             "windows_used": sum(1 for s in summaries if s.get("window"))}
        )
        return g_lane, False, summaries

    def _gain_rx_run(
        self, worker, stack, lane, path, gain_steps, phase_label, expected_digest,
        judge_from: int = 0, judge_all: bool = False,
        deadline_host_raw_ns=None, time_phase: str = "PRE_CORRECTION",
        rms_fail_iq=None,
    ):
        """§9.2 RX 측정 기계: gain_steps를 캡처 스레드+소비자 파이프라인으로
        판정한다. `judge_from` 앞의 slot들은 warm-up으로 캡처만 하고 판정에서
        제외한다(evidence에는 별도 기록). `judge_all`이면 raw PHY 집계용으로
        metric 실패가 있어도 decode를 수행하고 첫 decode 실패에서 중단하지
        않는다. `deadline_host_raw_ns`가 주어지면 각 step 캡처 시작 전에
        plan-결속 deadline을 확인하고 지났으면 잔여 step을 버린다 (§17A.5:
        같은 run 내 재시도·연장 없음). `time_phase`는 캡처 슬롯 격자 변환에
        쓰는 시각 phase다 — 기본 PRE_CORRECTION(bridge 이전 gain search).
        RAW_PHY는 active bridge 뒤라 correction을 적용해 TX 격자와 정렬한다.
        반환 (candidate, overload, step_summaries)."""

        import queue as _queue
        import threading as _threading

        from .hw_operations import (
            DEVICE_RATE,
            SLOT_SAMPLES,
            capture_step_window,
            measure_gain_step_metrics_fast,
            read_monotonic_raw_ns,
        )

        candidate = None
        overload = False
        step_summaries = []

        # RMS 허용 범위는 현재 RF 운용 프로필에서 받는다 — 개별 gain 탐색·공통 gain
        # 재검증·RAW_PHY 실측이 모두 이 함수를 지나므로 한 run 안에서 같은 기준이다.
        # 프로필을 못 얻으면(알 수 없는 lane-map) 여기서 예외로 멈춘다 — OTA로
        # 간주하거나 동축 기본값으로 조용히 떨어지지 않는다.
        rf_profile = self._rf_profile()
        rms_window_dbfs = tuple(
            float(value) for value in rf_profile.gain_step_rms_window_dbfs
        )

        # 캡처는 일정 전담 스레드가 수행한다: gain 설정→창 제출→읽기만
        # 하고 판정(느린 decode)은 소비자가 큐 뒤에서 수행한다. 판정
        # 지연이 창 일정을 침범하지 않는다 (11차 결함의 구조적 해결).
        step_queue = _queue.Queue(maxsize=4)
        stop_event = _threading.Event()

        # 창 시작 20ms 패드: finite stream 시작 과도가 slot 0의 preamble을
        # 오염시켜 metric은 통과하되 동기만 실패하는 사례를 차단한다
        # (gaincal4 reval C1/C5 slot-0 실측). 읽은 뒤 즉시 잘라내 하류 슬롯
        # 산술은 불변이다.
        pad_samples = 6_144
        pad_ns = pad_samples * 1_000_000_000 // DEVICE_RATE

        def _capture_loop():
            try:
                for gain_step in gain_steps:
                    if stop_event.is_set():
                        break
                    if (
                        deadline_host_raw_ns is not None
                        and read_monotonic_raw_ns() >= deadline_host_raw_ns
                    ):
                        break
                    # 스케줄 5s 전까지 host 시계로 대기 후 변환 — 조기 변환의
                    # 드리프트가 창 위치를 밀지 않게 한다 (gaincal7 실측).
                    sched = gain_step.get("scheduled_host_raw_ns")
                    if sched:
                        self._wait_host_until(
                            int(sched[0]) - 5_000_000_000, stop_event
                        )
                    if stop_event.is_set():
                        break
                    gain_db = int(gain_step["gain_db"])
                    applied = worker.set_rx_gain(lane, gain_db)
                    hw_times = self._plan_times_to_hardware(
                        worker, gain_step, time_phase
                    )
                    spacing_ns = hw_times[1] - hw_times[0]
                    spacing_samples = (
                        spacing_ns * DEVICE_RATE // 1_000_000_000
                    )
                    # 꼬리에도 pad를 둔다: 절대 offset 추출은 실제 캡처 시작
                    # 시각 기준이라, 시작 지연(~1 sample)+fit 기울기 반올림이
                    # 마지막 slot 끝을 버퍼 밖으로 1~2 sample 밀 수 있다
                    # (rr-p1 run d 실측: 전 창 captured 9/10 — ordinal 12 절단).
                    total = (
                        spacing_samples * (len(hw_times) - 1)
                        + SLOT_SAMPLES + 2 * pad_samples
                    )
                    raw, first_ns = capture_step_window(
                        worker, lane, hw_times[0] - pad_ns, total
                    )
                    # pad를 고정 절단하지 않는다: slot 추출은 소비자가 캡처의
                    # 실제 시작 시각(first_ns) 기준 절대 offset으로 수행한다.
                    # 요청 시각과 실제 시작이 어긋나면(스트림 재시작 지연 등)
                    # 고정 절단은 전 슬롯을 δ만큼 밀어 decode를 전멸시킨다
                    # (rr-p1 run b 실측: 6 lane decode 0 — 창 소실 없는 연속
                    # 재제출 구조에서 표면화).
                    step_queue.put(
                        (gain_db, applied, raw,
                         None if first_ns is None else int(first_ns),
                         spacing_samples, hw_times)
                    )
            finally:
                step_queue.put(None)

        capture_thread = _threading.Thread(target=_capture_loop, daemon=True)
        capture_thread.start()

        # 계측(rr-p1 run b 전 lane decode 0 실측 추적): metric 통과·decode
        # 실패 슬롯의 IQ 원파형을 access-controlled run 트리에만 덤프한다
        # (§17A/§16 원칙: raw IQ는 시험 artifact 외부로 내보내지 않는다).
        iq_dump_dir = os.path.join(self.run_root, "evidence", "iq_debug")
        iq_dump_budget = 12
        iq_reference_dumped = False
        window_dump_done = False

        def _dump_window(gain_db, raw, first_ns, hw_times):
            nonlocal window_dump_done
            if window_dump_done:
                return
            window_dump_done = True
            try:
                os.makedirs(iq_dump_dir, exist_ok=True)
                name = (
                    f"{phase_label.replace(':', '_')}_{path['path_id']}"
                    f"_g{gain_db}_window"
                )
                with open(os.path.join(iq_dump_dir, name + ".cf32"), "wb") as fh:
                    fh.write(raw)
                meta = {
                    "path_id": path["path_id"], "gain_db": gain_db,
                    "buffer_first_hardware_ns": int(first_ns),
                    "slot_hardware_ns": [int(v) for v in hw_times],
                    "device_rate": DEVICE_RATE, "slot_samples": SLOT_SAMPLES,
                    "pad_ns": pad_ns,
                }
                with open(os.path.join(iq_dump_dir, name + ".json"), "wb") as fh:
                    fh.write(json.dumps(meta, sort_keys=True).encode())
            except OSError:
                pass

        def _write_iq_files(name, slot, meta):
            """slot IQ(cf32le 원본 그대로)와 메타데이터를 run 트리의 iq_debug에 쓴다.
            `.part`에 쓰고 크기를 확인한 뒤 교체하므로 부분 파일이 정상 저장으로 남지 않는다.
            반환: {"cf32", "json", "bytes", "sha256"}. 실패는 예외로 올린다(호출자가 정책 결정)."""
            os.makedirs(iq_dump_dir, exist_ok=True)
            cf32_path = os.path.join(iq_dump_dir, name + ".cf32")
            part = cf32_path + ".part"
            with open(part, "wb") as fh:
                fh.write(slot)
                fh.flush()
                os.fsync(fh.fileno())
            if os.path.getsize(part) != len(slot):
                os.remove(part)
                raise OSError(f"partial IQ write: {name}")
            os.replace(part, cf32_path)
            json_path = os.path.join(iq_dump_dir, name + ".json")
            with open(json_path, "wb") as fh:
                fh.write(json.dumps(meta, sort_keys=True).encode())
            return {"cf32": name + ".cf32", "json": name + ".json",
                    "bytes": len(slot), "sha256": hashlib.sha256(slot).hexdigest()}

        def _dump_iq(tag, gain_db, ordinal, slot, slot_first_ns):
            nonlocal iq_dump_budget, iq_reference_dumped
            if tag == "ok":
                if iq_reference_dumped:
                    return
                iq_reference_dumped = True
            elif iq_dump_budget <= 0:
                return
            else:
                iq_dump_budget -= 1
            try:
                name = (
                    f"{phase_label.replace(':', '_')}_{path['path_id']}"
                    f"_g{gain_db}_o{ordinal}_{tag}"
                )
                meta = {
                    "path_id": path["path_id"], "gain_db": gain_db,
                    "ordinal": ordinal, "tag": tag,
                    "slot_first_hardware_ns": int(slot_first_ns),
                    "device_rate": DEVICE_RATE, "slot_samples": SLOT_SAMPLES,
                }
                _write_iq_files(name, slot, meta)
            except OSError:
                pass

        def _record_rms_fail_iq(gain_db, applied, ordinal, slot, slot_time_ns,
                                first_ns, metrics):
            """OTA 공통 gain 재검증(호출자가 `rms_fail_iq` 예산을 줄 때만)에서 RMS 창을 벗어난
            판정 slot의 원본 IQ를 경로별 최대 RMS_FAIL_IQ_LIMIT_PER_PATH개 보존한다. 판정에는
            관여하지 않으며 복조도 하지 않는다. 기존 `_dump_iq` 예산과 독립이다."""
            budget = rms_fail_iq
            # 소비자 루프는 한 step의 각 판정 slot을 정확히 한 번 지나므로 같은 slot이 두 번
            # 오지 않는다. 경로 예산은 run 동안 유지되고 step·호출마다 초기화하지 않는다.
            if budget["attempts"] >= RMS_FAIL_IQ_LIMIT_PER_PATH:
                budget["not_saved_over_limit"] += 1
                return
            budget["attempts"] += 1
            rms = float(metrics["rms_dbfs"])
            if rms < rms_window_dbfs[0]:
                reason = "RMS_BELOW_MIN"
            elif rms > rms_window_dbfs[1]:
                reason = "RMS_ABOVE_MAX"
            else:
                reason = "RMS_WINDOW_UNKNOWN"
            other = []
            if metrics["peak_dbfs"] > -3.0:
                other.append("PEAK_ABOVE_MAX")
            if metrics["clipping_samples"] > 0:
                other.append("CLIPPING")
            delta_ns = int(slot_time_ns) - int(first_ns)
            offset_samples = int(
                (delta_ns * DEVICE_RATE + 500_000_000) // 1_000_000_000
            )
            name = (
                f"{phase_label.replace(':', '_')}_{path['path_id']}"
                f"_g{gain_db}_o{ordinal}_rmsfail"
            )
            try:
                meta = {
                    "artifact_type": "OTA_REVAL_RMS_FAIL_SLOT_IQ_V1",
                    "format_version": 1,
                    "run_id": getattr(self.resolved, "run_id", None),
                    "run_reference": {
                        "resolved_source_sha256": getattr(self.resolved, "source_sha256", None),
                        "installation_record": "resolved-configs/installation-state.json",
                        "code_reference": "run root 설치의 deploy-package-manifest.json source_head",
                    },
                    "rf_profile_id": rf_profile.lane_map_profile,
                    "phase_label": phase_label,
                    "path_id": path["path_id"],
                    "tx_endpoint_id": path.get("tx_endpoint_id"),
                    "rx_endpoint_id": path.get("rx_endpoint_id", self.endpoint_id),
                    "tx_lane_index": path.get("tx_lane_index"),
                    "rx_lane_index": lane,
                    "ordinal": int(ordinal), "is_warmup": False, "judge_from": int(judge_from),
                    "sample_format": "cf32le", "sample_rate_hz": DEVICE_RATE,
                    "sample_count": len(slot) // 8,
                    "rms_dbfs": rms, "peak_dbfs": float(metrics["peak_dbfs"]),
                    "clipping_samples": int(metrics["clipping_samples"]),
                    "rms_window_dbfs": list(rms_window_dbfs),
                    "rms_fail_reason": reason, "other_violations": other,
                    "rx_gain": {
                        "requested_db": gain_db,
                        "readback_db": None if applied is None else applied,
                        "readback_status": ("ok" if applied is not None
                                            else "미확인: set_rx_gain readback 없음"),
                    },
                    "tx_gain": {
                        "requested_db": None, "readback_db": None,
                        "profile_data_tx_gain_db": rf_profile.data_tx_gain_db,
                        "status": ("미확인: 송신 endpoint의 gain_revalidate_tx·gain_tx 기록과 "
                                   "슬롯 단위로 결속되지 않음 (profile 선언값만 참고)"),
                    },
                    "scheduled_slot": {
                        "hardware_time_ns": int(slot_time_ns),
                        "clock_domain": "B210_HARDWARE_TIME_NS",
                        "source": f"plan scheduled_host_raw_ns -> _plan_times_to_hardware({time_phase})",
                        "note": "예정 슬롯 시각이며 실제 버스트 도착 시각이 아니다",
                    },
                    "capture": {
                        "first_sample_hardware_ns": int(first_ns),
                        "clock_domain": "B210_HARDWARE_TIME_NS",
                        "extraction_offset_samples": offset_samples,
                        "extraction_offset_ns": delta_ns,
                    },
                    "iq_file": name + ".cf32", "iq_bytes": len(slot),
                    "iq_sha256": hashlib.sha256(slot).hexdigest(),
                }
                written = _write_iq_files(name, slot, meta)
                budget["saved"].append({
                    "gain_db": gain_db, "ordinal": int(ordinal), "reason": reason,
                    "file": written["cf32"], "meta_file": written["json"],
                    "bytes": written["bytes"], "sha256": written["sha256"],
                })
            except Exception as error:  # noqa: BLE001 - 진단 저장 실패는 기록만, 판정 불변
                budget["failed"].append({
                    "gain_db": gain_db, "ordinal": int(ordinal), "reason": reason,
                    "error": type(error).__name__, "detail": str(error)[:160],
                })

        while True:
            item = step_queue.get()
            if item is None:
                break
            (gain_db, applied, raw, first_ns, spacing_samples,
             step_hw_times) = item
            burst_count = len(step_hw_times)
            accepted = 0
            captured = 0
            metrics_fail = 0
            decode_fail = 0
            decode_fail_ordinals = []
            step_overload = False
            if raw is not None:
                slots = []
                warm_metrics = []
                for ordinal in range(burst_count):
                    # slot 위치는 실제 캡처 시작 시각 기준 절대 offset:
                    # 캡처가 늦게 시작해도 slot 격자가 밀리지 않는다.
                    slot_time_ns = int(step_hw_times[ordinal])
                    delta_ns = slot_time_ns - int(first_ns)
                    if delta_ns < 0:
                        continue
                    offset = (
                        (delta_ns * DEVICE_RATE + 500_000_000)
                        // 1_000_000_000
                    ) * 8
                    slot = raw[offset : offset + SLOT_SAMPLES * 8]
                    if len(slot) != SLOT_SAMPLES * 8:
                        continue
                    if ordinal < judge_from:
                        # warm-up slot: 판정 제외, 진단용 metric만 남긴다.
                        # + 창의 첫 decode 호출이 cold라 records 0이 되는 문제
                        # (gaincal9 확정)를 흡수하기 위해 warm-up 슬롯에서도
                        # decode를 실제 호출하고 결과는 버린다.
                        metrics = measure_gain_step_metrics_fast(slot)
                        warm_metrics.append(
                            {"ordinal": ordinal,
                             "rms_dbfs": f"{metrics['rms_dbfs']:.1f}",
                             "peak_dbfs": f"{metrics['peak_dbfs']:.1f}"}
                        )
                        if metrics["clipping_samples"] == 0 and metrics["peak_dbfs"] <= -3.0:
                            warm_first_ns = slot_time_ns
                            try:
                                warm_record = self._decode_calibration_slot(
                                    stack, slot, warm_first_ns,
                                    {"path_id": path["path_id"],
                                     "channel": path["channel"]},
                                    ("warm", gain_db, ordinal), expected_digest,
                                    phase_label,
                                )
                            except Exception:  # noqa: BLE001 - warm decode는 폐기
                                warm_record = None
                            if warm_record is None and metrics["rms_dbfs"] >= -50.0:
                                _dump_iq("warmfail", gain_db, ordinal, slot,
                                         warm_first_ns)
                            elif warm_record is not None:
                                _dump_iq("ok", gain_db, ordinal, slot,
                                         warm_first_ns)
                        continue
                    slots.append((ordinal, slot, slot_time_ns))
                captured = len(slots)
                metric_ok = []
                fail_detail = []
                judged_rms = []
                judged_peak = []
                judged_clipping = 0
                for ordinal, slot, slot_time_ns in slots:
                    metrics = measure_gain_step_metrics_fast(slot)
                    # 판정 slot 전체의 RMS·peak·clipping 요약 — 통과 slot의 수치는
                    # 종전 증거에 남지 않아(실패 detail·warm-up만) 공통 gain 여유를
                    # 뒤에서 계산할 수 없었다. 판정식은 바꾸지 않는다.
                    judged_rms.append(float(metrics["rms_dbfs"]))
                    judged_peak.append(float(metrics["peak_dbfs"]))
                    judged_clipping += int(metrics["clipping_samples"])
                    if (
                        metrics["clipping_samples"] > 0
                        or metrics["peak_dbfs"] > -3.0
                    ):
                        step_overload = True
                        break
                    if gain_step_acceptable(metrics, rms_window_dbfs):
                        metric_ok.append((ordinal, slot, slot_time_ns))
                    else:
                        metrics_fail += 1
                        if len(fail_detail) < 8:
                            fail_detail.append(
                                {"ordinal": ordinal,
                                 "rms_dbfs": f"{metrics['rms_dbfs']:.1f}",
                                 "peak_dbfs": f"{metrics['peak_dbfs']:.1f}"}
                            )
                        if rms_fail_iq is not None:
                            _record_rms_fail_iq(
                                gain_db, applied, ordinal, slot, slot_time_ns,
                                first_ns, metrics,
                            )
                decode_allowed = judge_all or (
                    not step_overload and metrics_fail == 0
                    and captured == burst_count - judge_from
                )
                if decode_allowed and not step_overload:
                    # 통상: 전 슬롯 metric 통과 시에만 decode, 첫 실패 중단.
                    # judge_all(raw PHY/관용 재검증): 전 metric-통과 슬롯을
                    # 끝까지 decode하고 실패 ordinal을 남긴다.
                    for ordinal, slot, slot_first_ns in metric_ok:
                        record = self._decode_calibration_slot(
                            stack, slot, slot_first_ns,
                            {"path_id": path["path_id"],
                             "channel": path["channel"]},
                            (gain_db, ordinal), expected_digest,
                            phase_label,
                        )
                        if record is None:
                            decode_fail += 1
                            decode_fail_ordinals.append(int(ordinal))
                            _dump_iq("judgefail", gain_db, ordinal, slot,
                                     slot_first_ns)
                            if not judge_all:
                                break
                            continue
                        _dump_iq("ok", gain_db, ordinal, slot, slot_first_ns)
                        accepted += 1
            summary = {
                "gain_db": gain_db, "applied_db": applied,
                "captured": captured, "accepted": accepted,
                "metrics_fail": metrics_fail, "decode_fail": decode_fail,
                "overload": step_overload, "window": raw is not None,
                # 이 step을 판정한 프로필과 RMS 범위 — 증거만 보고 어떤 기준으로
                # 통과·실패했는지 알 수 있게 남긴다.
                "rf_profile_id": rf_profile.lane_map_profile,
                "rms_window_dbfs": list(rms_window_dbfs),
                # 이 step의 복조에 쓰인 수신기 CFO 탐색 포락선 ±Hz (프로필과 구분해 기록).
                "phy_cfo_search_max_hz": _phy_cfo_envelope_of(stack),
            }
            if judge_all:
                summary["decode_fail_ordinals"] = decode_fail_ordinals
            if raw is not None:
                summary["start_delta_ns"] = (
                    int(first_ns) - (int(step_hw_times[0]) - pad_ns)
                )
                if decode_fail and not step_overload:
                    _dump_window(gain_db, raw, first_ns, step_hw_times)
            if raw is not None and fail_detail:
                summary["metrics_fail_detail"] = fail_detail
            if raw is not None and judged_rms:
                ordered = sorted(judged_rms)
                mid = len(ordered) // 2
                median = (ordered[mid] if len(ordered) % 2
                          else 0.5 * (ordered[mid - 1] + ordered[mid]))
                summary["judged_slot_metrics"] = {
                    "count": len(judged_rms),
                    "rms_dbfs_min": round(min(judged_rms), 2),
                    "rms_dbfs_median": round(median, 2),
                    "rms_dbfs_max": round(max(judged_rms), 2),
                    "peak_dbfs_max": round(max(judged_peak), 2),
                    "clipping_samples_total": judged_clipping,
                }
            if raw is not None and judge_from and warm_metrics:
                summary["warmup_metrics"] = warm_metrics
            step_summaries.append(summary)
            self._progress(f"gain-step {gain_db}dB")
            if step_overload:
                overload = True
                stop_event.set()
                break
            if accepted >= burst_count - judge_from:
                candidate = gain_db
                stop_event.set()
                break
        # 잔여 캡처 항목을 비워 스레드를 종료시킨다.
        stop_event.set()
        while True:
            try:
                leftover = step_queue.get_nowait()
            except _queue.Empty:
                break
            if leftover is None:
                break
        capture_thread.join(timeout=60.0)
        return candidate, overload, step_summaries

    def _gain_revalidate(
        self, plan, body, worker, graph, burst, expected_digest,
        lane_candidates, search_pass,
    ):
        """§9.2 공통 gain 재검증: endpoint 공통 gain(max)으로 각 RX lane을
        100 burst 재검증한다. APPLY_AND_REVERIFY에서는 operational config의
        고정 gain만 사용한다. 성공 시 공통 gain(dB)을, 실패/불요 시 None을
        반환한다 (재검증 path가 없는 plan이면 None이 정상)."""

        reval_paths = plan.get("revalidation_paths") or ()
        if not reval_paths:
            return None
        mode = body["calibration_mode"]
        my_rx_lanes = sorted(
            {p["rx_lane_index"] for p in reval_paths
             if p["rx_endpoint_id"] == self.endpoint_id}
        )
        if mode in ("SEARCH_AND_SEAL", "ADAPTIVE_SEARCH_AND_SEAL"):
            if my_rx_lanes and any(l not in lane_candidates for l in my_rx_lanes):
                common_db = None
            else:
                common_db = max(
                    (lane_candidates[l] for l in my_rx_lanes), default=None
                )
        else:
            common_db = self.resolved.endpoint_common_rx_gain_db
        phase_label = f"{mode}:REVALIDATE"
        # 자기 탐색이 실패했어도 TX 의무는 수행한다 — 스킵하면 다른
        # endpoint의 재검증 evidence가 무신호로 오염되어 진단을 가린다
        # (판정은 어차피 이 endpoint의 실패로 닫힌다).
        all_ok = bool(search_pass)
        for entry in reval_paths:
            entry_deadline = int(entry.get("deadline_host_raw_ns", 0)) or None
            if entry_deadline is not None:
                from .hw_operations import read_monotonic_raw_ns

                if read_monotonic_raw_ns() >= entry_deadline:
                    self.evidence.append(
                        {"kind": "gain_revalidate_deadline",
                         "path_id": entry["path_id"]}
                    )
                    all_ok = False
                    break
            times = [int(v) for v in entry["scheduled_host_raw_ns"]]
            if entry["tx_endpoint_id"] == self.endpoint_id:
                lane = entry["tx_lane_index"]
                other_lanes = _other_active_lanes(self._rf_profile(), lane)
                restore_lo = self._tx_upper_retune(
                    worker, entry["tx_endpoint_id"], entry["rx_endpoint_id"]
                )
                for other_lane in other_lanes:
                    worker.set_tx_mute(other_lane, True)
                last_tx_time = None
                skipped_past = 0
                try:
                    # 스케줄 5s 전까지 host 시계로 대기 후 변환 (드리프트 방지).
                    sched = entry.get("scheduled_host_raw_ns")
                    if sched:
                        self._wait_host_until(int(sched[0]) - 5_000_000_000)
                    for hardware_time in self._plan_times_to_hardware(worker, entry):
                        if int(worker.hardware_time_ns()) > hardware_time - 50_000_000:
                            skipped_past += 1
                            continue
                        self._wait_until_hardware(worker, hardware_time - 1_500_000_000)
                        worker.submit_tx_group(((lane, burst, hardware_time),))
                        last_tx_time = hardware_time
                        self._progress("reval-tx")
                finally:
                    # 잔여 선등록 burst 방사 종료 후에만 LO 복원 (gaincal3
                    # 실측: C5/C6 reval tail 13/7슬롯이 조기 retune으로 소실).
                    if last_tx_time is not None:
                        self._wait_until_hardware(worker, last_tx_time + 100_000_000)
                    for other_lane in other_lanes:
                        worker.set_tx_mute(other_lane, False)
                    restore_lo()
                outcome_counts = {}
                for event in worker.poll_async():
                    key = str(event.get("outcome"))
                    outcome_counts[key] = outcome_counts.get(key, 0) + 1
                self.evidence.append(
                    {"kind": "gain_revalidate_tx", "path_id": entry["path_id"],
                     "count": len(times), "skipped_past_due": skipped_past,
                     "async_outcomes": outcome_counts}
                )
            elif entry["rx_endpoint_id"] == self.endpoint_id:
                if common_db is None:
                    # 자기 탐색 실패: 판정할 공통 gain이 없다. TX 의무는
                    # 계속 수행해야 하므로 loop는 이어간다.
                    all_ok = False
                    continue
                lane = entry["rx_lane_index"]
                stack = graph["rf_a_stack"] if lane == 0 else graph["rf_b_stack"]
                step = {"gain_db": common_db,
                        "scheduled_host_raw_ns": entry["scheduled_host_raw_ns"]}
                # v0.9.2: plan이 고립 no-decode
                # 허용치를 주면 judge_all로 끝까지 세고 evaluate_reval_window
                # 로 판정한다. 허용치 0이면 종전 무결점 판정 그대로다.
                tolerance = int(entry.get("reval_max_no_decode", 0))
                evidence_mark = len(self.evidence)
                # 무선 프로필의 공통 gain 재검증에서만 RMS 탈락 slot IQ를 제한 보존한다
                # (동축·개별 탐색·CFO·RF-time·RAW_PHY·시나리오 RX에는 적용하지 않는다).
                rms_fail_iq = None
                if self.rms_fail_iq_capture and self._rf_profile().medium == "OTA":
                    rms_fail_iq = self._rms_fail_iq_budgets.setdefault(
                        entry["path_id"],
                        {"attempts": 0, "saved": [], "failed": [],
                         "not_saved_over_limit": 0},
                    )
                candidate, overload, steps = self._gain_rx_run(
                    worker, stack, lane, entry, (step,), phase_label,
                    expected_digest,
                    judge_from=int(entry.get("warmup_count", 0)),
                    judge_all=tolerance > 0,
                    **({"rms_fail_iq": rms_fail_iq} if rms_fail_iq is not None else {}),
                )
                if rms_fail_iq is not None and (
                    rms_fail_iq["attempts"] or rms_fail_iq["not_saved_over_limit"]
                ):
                    self.evidence.append({
                        "kind": "gain_revalidate_rms_fail_iq", "format_version": 1,
                        "path_id": entry["path_id"], "lane_index": lane,
                        "common_db": common_db,
                        "rf_profile_id": self._rf_profile().lane_map_profile,
                        "limit_per_path": RMS_FAIL_IQ_LIMIT_PER_PATH,
                        "attempts": rms_fail_iq["attempts"],
                        "saved": list(rms_fail_iq["saved"]),
                        "failed": list(rms_fail_iq["failed"]),
                        "not_saved_over_limit": rms_fail_iq["not_saved_over_limit"],
                        "rms_fail_total": (int(steps[0].get("metrics_fail", 0))
                                           if steps else None),
                    })
                applied = steps[0]["applied_db"] if steps else None
                readback_ok = (
                    applied is not None and abs(float(applied) - common_db) <= 0.5
                )
                if tolerance > 0:
                    summary_step = steps[0] if steps else {}
                    # v0.9.3: digest 게이트가 거부한 FEC 오복원은 '수용된
                    # 오염'이 아니라 결손 슬롯이다 — 해당 슬롯은 이미
                    # decode_fail_ordinals에 계수돼 있으므로 별도 거부권을
                    # 주지 않고 evidence로만 남긴다. 수용된 오염은 구조적
                    # 으로 0(digest 불일치 payload는 수용 경로가 없다).
                    rejected_mis_recovered = 0
                    for item in self.evidence[evidence_mark:]:
                        if item.get("kind") != "decode_fail_detail":
                            continue
                        if str(item.get("ordinal", "")).startswith("('warm'"):
                            continue
                        for attempt in item.get("attempts") or ():
                            if attempt.get("has_digest") and not attempt.get("digest_match"):
                                rejected_mis_recovered += 1
                    expected_judged = len(step["scheduled_host_raw_ns"]) - int(
                        entry.get("warmup_count", 0)
                    )
                    # v0.9.12: 고립 광대역 과도가 decode를 깨지 않고 metrics만
                    # 위반하는 슬롯은 no-decode와 같은 고립 규칙(개수 상한·
                    # 인접 불허)으로 허용한다 — 같은 물리 현상에 decode 결손
                    # (≤tolerance)보다 엄격한 잣대를 대던 비일관 해소.
                    # overload(clipping)·수용 오염 0·readback 요건은 불변.
                    metrics_tolerance = int(
                        entry.get("reval_max_metrics_transient", 0)
                    )
                    metrics_ordinals = [
                        int(d["ordinal"])
                        for d in summary_step.get("metrics_fail_detail") or ()
                        if "ordinal" in d
                    ]
                    passed = (
                        not overload and readback_ok
                        and int(summary_step.get("captured", 0)) == expected_judged
                        and evaluate_reval_window(
                            metrics_ordinals, 0, metrics_tolerance,
                        )
                        and evaluate_reval_window(
                            summary_step.get("decode_fail_ordinals") or (),
                            0, tolerance,
                        )
                    )
                    self.evidence.append(
                        {"kind": "gain_revalidate_loss_accounting",
                         "path_id": entry["path_id"],
                         "fail_ordinals": summary_step.get("decode_fail_ordinals") or [],
                         "rejected_mis_recovered": rejected_mis_recovered,
                         "accepted_wrong_bytes": 0}
                    )
                else:
                    passed = candidate == common_db and not overload and readback_ok
                self.evidence.append(
                    {"kind": "gain_revalidate", "path_id": entry["path_id"],
                     "lane_index": lane, "common_db": common_db,
                     "applied_db": applied, "readback_ok": readback_ok,
                     "overload": overload, "passed": passed, "steps": steps}
                )
                if passed:
                    self.sealed_rx_gains[(entry["path_id"], lane)] = common_db
                    worker.set_rx_gain(lane, common_db)
                all_ok = all_ok and passed
        if not all_ok:
            return None
        if my_rx_lanes:
            self.evidence.append(
                {"kind": "gain_common", "common_db": common_db,
                 "lane_candidates": {str(k): v for k, v in sorted(lane_candidates.items())}}
            )
            return common_db
        # RX lane이 없는 endpoint(현 topology에는 없음)는 재검증 대상이 없다.
        return common_db

    # --- RF timestamp (§13.3) ------------------------------------------------------

    #: active bridge 설치 뒤 실행되는 phase — TX 방사와 RX 캡처 슬롯 격자가
    #:모두 endpoint별 RF correction으로 변환돼야 두 endpoint의 RF 시각이
    #: 정렬된다. rf-time POST_CORRECTION(후측정)과 RAW_PHY(§9.1 D항 100-burst
    #: 실측)가 여기 해당한다. rf-time PRE_CORRECTION과 bridge 이전 phase
    #: (CFO·gain search)는 active_correction이 없어 (0,1)로 남는다. TX와 RX가
    #: 같은 변환 함수(`_host_raw_to_hardware`)·같은 phase를 쓰므로 correction은
    #: 정확히 한 번만 적용된다(이중 적용 없음).
    _CORRECTED_TIME_PHASES = ("POST_CORRECTION", "RAW_PHY")

    def _rf_time_correction(self, phase: str) -> tuple[int, int]:
        if phase in self._CORRECTED_TIME_PHASES and self.active_correction is not None:
            return self.active_correction
        return (0, 1)

    def _host_raw_to_hardware(self, host_raw_ns: int, phase: str):
        if self.provisional_fit is None:
            return None
        coefficients = self.provisional_fit.coefficients
        return coefficients.inverse_corrected(
            int(host_raw_ns), *self._rf_time_correction(phase)
        )

    def _hardware_to_host_raw(self, hardware_ns: int, phase: str):
        coefficients = self.provisional_fit.coefficients
        return coefficients.forward_corrected(
            int(hardware_ns), *self._rf_time_correction(phase)
        )

    def validate_rf_time(self, body):
        from .hw_operations import link11_calibration_packet_sha256

        try:
            plan = _load_plan(self.run_root, "rf_time_plan.json", body["rf_time_plan_sha256"])
        except Exception as error:  # noqa: BLE001
            self.evidence.append({"kind": "rf_time_plan_error", "error": str(error)})
            return None
        mismatch = _plan_rf_profile_error(plan, self._rf_profile())
        if mismatch is not None:
            self.evidence.append({"kind": "rf_time_plan_rf_profile_mismatch", "error": mismatch})
            return None
        phase = body["validation_phase"]
        if self.provisional_fit is None:
            self.evidence.append({"kind": "rf_time_no_fit", "phase": phase})
            return None
        worker = self.radio.lease.worker
        burst = link11_calibration_burst_device_bytes()
        expected_digest = link11_calibration_packet_sha256()
        summaries = []
        for entry in plan["paths"]:
            times = [int(value) for value in entry["scheduled_host_raw_ns"]]
            if entry["tx_endpoint_id"] == self.endpoint_id:
                lane = entry["tx_lane_index"]
                margins_ms = []
                outcomes = []
                skipped_past = 0
                # 직전 경로(이 endpoint가 RX였던 창의 decode 꼬리 등)에서
                # 남은 async event를 이 경로 판정에 섞지 않는다 (run l 실측:
                # C2 TX flood의 TIME_ERROR가 C5 poll에 계상됨).
                stale_drained = len(list(worker.poll_async()))
                restore_lo = self._tx_upper_retune(
                    worker, entry["tx_endpoint_id"], entry["rx_endpoint_id"]
                )
                try:
                    for host_time in times:
                        hardware_time = self._host_raw_to_hardware(host_time, phase)
                        # 이미 기한이 지난 burst는 제출하지 않는다 — UHD가
                        # 전부 TIME_ERROR로 버리며 flood만 만든다 (§9.2 TX
                        # 루프와 동일 위생; run l RAW_PHY 실측).
                        if int(worker.hardware_time_ns()) > hardware_time - 50_000_000:
                            skipped_past += 1
                            continue
                        self._wait_until_hardware(worker, hardware_time - 1_500_000_000)
                        margins_ms.append(
                            round((hardware_time - int(worker.hardware_time_ns())) / 1e6, 1)
                        )
                        worker.submit_tx_group(((lane, burst, hardware_time),))
                        self._progress("rf-time-tx")
                    # 마지막 burst 종료까지 대기 후 async 판정을 수집한다.
                    self._wait_until_hardware(
                        worker,
                        self._host_raw_to_hardware(times[-1], phase) + 1_000_000_000,
                    )
                finally:
                    restore_lo()
                for event in worker.poll_async():
                    outcomes.append(event.get("outcome"))
                self.evidence.append(
                    {"kind": "rf_time_tx", "path_id": entry["path_id"],
                     "phase": phase, "count": len(times),
                     "skipped_past_due": skipped_past,
                     "stale_async_drained": stale_drained,
                     "submit_margins_ms": margins_ms,
                     "async_outcomes": outcomes[-24:]}
                )
                if phase == "RAW_PHY":
                    outcome_counts = {}
                    for value in outcomes:
                        key = str(value)
                        outcome_counts[key] = outcome_counts.get(key, 0) + 1
                    tx_summary = {
                        "summary_type": "STAGE7_RAW_PHY_TX_SUMMARY_V1",
                        "path_id": entry["path_id"], "role": "tx",
                        "tx_submitted": len(times) - skipped_past,
                        "skipped_past_due": skipped_past,
                        "async_outcome_counts": outcome_counts,
                        "outcome": "PASS" if not any(
                            k in outcome_counts for k in
                            ("TIME_ERROR", "UNDERFLOW", "OVERFLOW", "STREAM_ERROR")
                        ) else "FAIL",
                    }
                    summaries.append(tx_summary)
                    self.evidence.append(
                        {"kind": "rf_time_summary", **tx_summary}
                    )
            elif entry["rx_endpoint_id"] == self.endpoint_id:
                if phase == "RAW_PHY":
                    summary = self._measure_raw_phy_path(entry, expected_digest)
                else:
                    summary = self._measure_rf_time_path(
                        entry, times, phase, expected_digest, body
                    )
                summaries.append(summary)
                # 경로별 즉시 기록: 뒤 경로에서 예외가 나도 앞 evidence가
                # 소실되지 않는다 (rr-p2-17 run c 실측).
                self.evidence.append({"kind": "rf_time_summary", **summary})
        return summaries

    def _measure_raw_phy_path(self, entry, expected_digest):
        """v0.9.1 D항: 한 directed path의 raw PHY 100 burst 실측.

        sealed 공통 gain에서 step-창을 캡처해 warm-up 제외 판정 슬롯 전부를
        decode하고 decoded/no-decode/wrong-byte를 센다 (첫 실패 중단 없음)."""

        graph = self.endpoint.b210_graph
        lane = entry["rx_lane_index"]
        stack = graph["rf_a_stack"] if lane == 0 else graph["rf_b_stack"]
        worker = self.radio.lease.worker
        sealed = self.sealed_rx_gains.get((entry["path_id"], lane))
        if sealed is None:
            # calibrate 재검증이 이 run에서 seal하지 않은 lane — 측정 불가.
            return {
                "summary_type": "STAGE7_RAW_PHY_SUMMARY_V1",
                "path_id": entry["path_id"], "outcome": "FAIL",
                "reason": "no_sealed_gain", "tx_planned": len(entry["scheduled_host_raw_ns"]),
                "decoded_ok": 0, "wrong_bytes": 0, "no_decode": 0, "captured": 0,
            }
        warm = int(entry.get("warmup_count", 3))
        step = {"gain_db": int(sealed),
                "scheduled_host_raw_ns": entry["scheduled_host_raw_ns"]}
        evidence_mark = len(self.evidence)
        candidate, overload, steps = self._gain_rx_run(
            worker, stack, lane, entry, (step,), "RAW_PHY", expected_digest,
            judge_from=warm, judge_all=True, time_phase="RAW_PHY",
        )
        summary_step = steps[-1] if steps else {}
        # v0.9.3: digest 게이트가 거부한 FEC 오복원은 결손(no_decode)으로
        # 계수한다 — '수용된' 오염 payload는 구조적으로 0이다 (§17A.3
        # "accepted wrong bytes"의 해석 명문화).
        rejected_mis_recovered = 0
        for item in self.evidence[evidence_mark:]:
            if item.get("kind") != "decode_fail_detail":
                continue
            for attempt in item.get("attempts") or ():
                if attempt.get("has_digest") and not attempt.get("digest_match"):
                    rejected_mis_recovered += 1
        decoded_ok = int(summary_step.get("accepted", 0))
        judged = int(summary_step.get("captured", 0))
        no_decode = max(0, judged - decoded_ok)
        outcome = "PASS" if (
            not overload and judged == 100 and decoded_ok >= 90
        ) else "FAIL"
        return {
            "summary_type": "STAGE7_RAW_PHY_SUMMARY_V1",
            "path_id": entry["path_id"],
            "outcome": outcome,
            "gain_db": int(sealed),
            "captured": judged,
            "decoded_ok": decoded_ok,
            "no_decode": no_decode,
            "wrong_bytes": 0,
            "rejected_mis_recovered": rejected_mis_recovered,
            "overload": bool(overload),
            "metrics_fail": int(summary_step.get("metrics_fail", 0)),
        }

    def _measure_rf_time_path(self, entry, times, phase, expected_digest, body):
        from .hw_operations import capture_slot_window
        from .rf_time import build_rf_time_measurement_summary

        graph = self.endpoint.b210_graph
        lane = entry["rx_lane_index"]
        stack = graph["rf_a_stack"] if lane == 0 else graph["rf_b_stack"]
        worker = self.radio.lease.worker
        from .hw_operations import (
            SLOT_SAMPLES,
            DEVICE_RATE,
            measure_gain_step_metrics_fast as measure_gain_step_metrics_fast_local,
        )

        slot_duration_ns = (SLOT_SAMPLES * 1_000_000_000 + DEVICE_RATE - 1) // DEVICE_RATE
        d_values = []
        raw_hashes = []
        window_start_offsets = []
        window_rms_dbfs = []
        decode_count = 0
        continuity_ok = True
        for ordinal, host_time in enumerate(times):
            # 슬롯 처리 전체(변환/캡처/metric/decode)를 예외 격리한다 —
            # 예외는 해당 슬롯 결손으로 계수하고 traceback을 evidence에
            # 남긴다 (§13.3 결손 예산이 판정; 반복되면 decode_count 미달로
            # 정당히 FAIL). rr-p2-17 run c/e 실측: 슬롯 처리 예외가 barrier
            # 까지 전파되어 summary가 소실되고 원인이 은폐됐다.
            try:
                hardware_expected = self._host_raw_to_hardware(host_time, phase)
                data, actual_first_ns = capture_slot_window(
                    worker, lane, hardware_expected
                )
                self._progress("rf-time-rx")
                if data is None:
                    continuity_ok = False
                    continue
                window_start_offsets.append(
                    int(actual_first_ns) - int(hardware_expected)
                )
                raw_hashes.append(hashlib.sha256(data).hexdigest())
                # canonical JSON은 float를 금지한다 — 십진 문자열 (§16).
                window_rms_dbfs.append(
                    f"{measure_gain_step_metrics_fast_local(data)['rms_dbfs']:.1f}"
                )
                record = self._decode_calibration_slot(
                    stack, data, int(actual_first_ns), entry, ordinal,
                    expected_digest, phase,
                )
                if record is None:
                    continue
                m_rx = self._hardware_to_host_raw(
                    record.rx_sample0_hardware_ns, phase
                )
            except Exception:  # noqa: BLE001 - 예외는 결손 슬롯로 계수
                import traceback as _tb

                self.evidence.append(
                    {"kind": "rf_time_slot_exception",
                     "path_id": entry["path_id"], "phase": phase,
                     "ordinal": ordinal,
                     "traceback": _tb.format_exc()[-1500:]}
                )
                continue
            decode_count += 1
            d_values.append(int(m_rx) - int(host_time))
        # §13.3 "모든 실제 RX window가 frozen slot/guard 안": burst 포함성은
        # decode가 구조적으로 증명하고, 여기서는 복원된 sample-0 지연 d_k가
        # 양의 chain 지연으로서 한 slot 길이 안인지 확인한다 (140 µs 급의
        # 정상 TX+RX 체인 지연은 P_ij로 다뤄지는 §13.3 설계 대상이다).
        # §13.3 원문: "모든 실제 RX window가 frozen slot/guard 안" — 판정
        # 대상은 캡처 창 배치이며, 개별 d_k(D_ij)는 endpoint 시계 편향
        # O_ij를 포함해 부호를 가질 수 있다 (§13.3의 O/P 수학이 signed D를
        # 전제; 양수 요구는 pair 평균 P_ij에만 있다). 종전 `0 <= d` 하한은
        # 오구현으로 fit 오프셋 오차(±수백 µs)에 의해 부호가 무작위인 D를
        # 동전던지기 판정으로 만들었다 (rr-p1 run k 실측: −50/−126 µs FAIL,
        # +99..+836 µs PASS — 전부 동일 오차 범위).
        slot_ok = (
            bool(d_values)
            and all(
                -slot_duration_ns < value < slot_duration_ns
                for value in d_values
            )
            and all(
                abs(int(offset)) <= 2_000_000
                for offset in window_start_offsets
            )
        )
        artifact = build_rf_time_raw_artifact(
            run_id=self.resolved.run_id, path_id=entry["path_id"], phase=phase,
            d_values=d_values, window_start_offsets=window_start_offsets,
            window_rms_dbfs=window_rms_dbfs, raw_hashes=raw_hashes,
            decode_count=decode_count, stack=stack,
        )
        artifact_bytes = encode_canonical_json(artifact)
        artifact_dir = os.path.join(self.run_root, "evidence")
        os.makedirs(artifact_dir, exist_ok=True)
        artifact_path = os.path.join(
            artifact_dir, f"rf-time-{entry['path_id']}-{phase}.json"
        )
        with open(artifact_path, "wb") as handle:
            handle.write(artifact_bytes)
        return build_rf_time_measurement_summary(
            run_id=self.resolved.run_id,
            validation_phase=phase,
            path_id=entry["path_id"],
            radio_generation=self.radio.lease.radio_generation,
            lane_generation=graph["lane_generation"],
            bridge_generation=None if phase == "PRE_CORRECTION" else self.installed_bridge_generation,
            clock_id=body["clock_id"],
            d_values_ns=d_values,
            scheduled_first_ns=times[0],
            scheduled_last_ns=times[-1],
            phy_sample_rate_hz=76_800,
            decode_count=decode_count,
            timestamps_continuous=continuity_ok,
            windows_in_slot=slot_ok,
            raw_artifact_sha256=hashlib.sha256(artifact_bytes).hexdigest(),
        )

    def _decode_calibration_slot(
        self, stack, raw_cf32le, first_hardware_ns, entry, ordinal, expected_digest,
        phase,
    ):
        from ..common.contracts.phy import PhyDecodeRequest
        from ..common.contracts.radio import (
            SAMPLE_FORMAT_CF32LE,
            SampleBlock,
            SampleContinuity,
        )
        from ..common.identifiers import LinkId, PhysicalChannel
        from ..common.time import ClockDomain, TimePoint
        from ..phy import resampling

        raw_host = self._hardware_to_host_raw(first_hardware_ns, "PRE_CORRECTION")
        utc_ns = self.anchor.utc_label(raw_host) if self.anchor is not None else raw_host
        first_sample_at = TimePoint(
            utc_ns // 1_000_000_000,
            utc_ns % 1_000_000_000,
            ClockDomain.UTC,
            "stage7-rf-time-provisional",
        )
        device_request = PhyDecodeRequest(
            channel=PhysicalChannel(entry["channel"]),
            samples=SampleBlock(
                sample_format=SAMPLE_FORMAT_CF32LE,
                sample_rate_hz=resampling.DEVICE_SAMPLE_RATE_HZ,
                sample_count=resampling.DEVICE_SLOT_SAMPLES,
                data=raw_cf32le,
                first_sample_at=first_sample_at,
                continuity=SampleContinuity.CONTIGUOUS,
            ),
            allowed_link_ids=(LinkId(11),),
        )
        def fail_detail(stage, **extra):
            self.evidence.append(
                {"kind": "decode_fail_detail", "stage": stage, "phase": phase,
                 "path_id": entry["path_id"], "ordinal": repr(ordinal), **extra}
            )
            return None

        native = stack.bridge.to_native_decode_request(device_request)
        if native.is_err:
            return fail_detail("bridge", error=str(native.error))
        if native.value is None:
            return fail_detail("bridge_incomplete_window")
        # sink 기록은 run 동안 누적되므로 PRE/POST가 같은 key를 쓰면 POST의
        # 유일성 검사(len==1)가 PRE 기록에 걸려 전 창이 탈락한다 — phase 포함.
        window_key = ("stage7-rf-time", phase, entry["path_id"], ordinal)
        sink = stack.facade.diagnostic_sink
        sink.begin_window(window_key, ordinal, first_hardware_ns)
        try:
            decoded = stack.facade.decode_samples(native.value)
        finally:
            sink.end_window()
        if decoded.is_err:
            return fail_detail("decode", error=str(decoded.error))
        window_records = sink.records_for_window(window_key)
        records = [
            record
            for record in window_records
            if record.packet_digest == expected_digest
        ]
        if len(records) != 1:
            return fail_detail(
                "records",
                match_count=len(records),
                first_hardware_ns=int(first_hardware_ns),
                raw_host_ns=int(raw_host),
                utc_ns=int(utc_ns),
                anchor_present=self.anchor is not None,
                attempts=[
                    {"status": record.estimator_status,
                     "digest_match": record.packet_digest == expected_digest,
                     "has_digest": record.packet_digest is not None,
                     "cfo_hz": f"{record.cfo_hz:.1f}"}
                    for record in window_records
                ],
            )
        return records[0]

    # --- active bridge -------------------------------------------------------------

    def check_active_candidate(self, body) -> bool:
        return self.provisional_fit is not None

    def install_active_bridge(self, body) -> bool:
        # anchor는 `configure`로 받은 세션 공통 anchor뿐이다. 없으면 설치하지 않는다.
        if self.provisional_fit is None or self.anchor is None or self.anchor_id is None:
            return False
        coefficients = self.provisional_fit.coefficients
        self.radio.bridge.install(
            state="ACTIVE",
            anchor=self.anchor,
            coefficients=coefficients,
            correction=(body["correction_num"], body["correction_den"]),
            clock_id=body["active_clock_id"],
            generation=body["bridge_generation"],
        )
        if self.radio.bridge.anchor != self.anchor:
            self.radio.bridge.invalidate()
            return False
        self.active_correction = (body["correction_num"], body["correction_den"])
        self.installed_bridge_generation = body["bridge_generation"]
        self.evidence.append(
            {"kind": "active_bridge_installed", "generation": body["bridge_generation"],
             "utc_anchor_id": self.anchor_id}
        )
        return True

    def abort_active_bridge(self, body) -> None:
        self.radio.bridge.invalidate()

    # --- stop/inhibit ---------------------------------------------------------------

    def do_stop(self, body) -> None:
        self.evidence.append({"kind": "stop", "frame": body.get("stop_at_frame_ordinal")})
        try:
            self.radio.close_qualification_lease()
        except Exception:  # noqa: BLE001
            pass

    def do_inhibit(self, body) -> None:
        """비상 송신 억제. worker의 `inhibit_tx`가 활성 lane 전체를 처리한다.

        결과를 증거에 남기고, 실패는 숨기지 않고 그대로 올린다 — runtime client가
        REJECTED로 응답한다. worker가 없으면(lease 미개방·종료 뒤) 막을 송신 경로가 없으므로
        `NO_WORKER`로 기록한다. 보장 범위는 worker source 단계까지다(`inhibit_tx` 참고).
        """

        record = {"kind": "inhibit", "private_code": body.get("private_code")}
        worker = self.radio.lease.worker
        if worker is None:
            record["outcome"] = "NO_WORKER"
            self.evidence.append(record)
            return
        try:
            record["worker"] = worker.inhibit_tx()
        except Exception as error:
            record["outcome"] = "FAILED"
            record["error"] = f"{type(error).__name__}: {error}"[:200]
            self.evidence.append(record)
            raise
        record["outcome"] = "INHIBITED"
        record["active_lanes"] = list(self._rf_profile().active_lanes)
        self.evidence.append(record)


__all__ = ("PiOperations",)
