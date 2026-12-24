"""RF 운용 프로필 — 동축(C1..C6)과 무선(OTA 단일 TX/RX) 두 가지만 정의한다.

`hardware.toml`의 `wiring.profile`과 endpoint `stage7.lane_map_profile`이 같은 profile을
가리킨다. 주파수·MAC 채널·시나리오 권한 표는 이 모듈로 옮기지 않는다 (기존 정의 유지).

의존 방향은 단방향이다 — configuration·routing·apps가 이 모듈을 읽고, 이 모듈은
그쪽을 import하지 않는다 (순환 import 방지).
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class RfOperatingProfile:
    """한 RF 운용 방식의 불변 식별값."""

    wiring_profile: str
    lane_map_profile: str
    active_lanes: tuple[int, ...]
    medium: str
    path_semantics: str
    #: cold 보정 CFO probe의 (TX, RX) gain dB (§9.3). 동축은 승인값 40/40이다.
    cfo_probe_gain_db: tuple[int, int]
    #: CFO probe 밖의 모든 송신(gain 탐색·재검증·RF-time·데이터)에 쓰는 장치 TX gain dB.
    #: 동축은 감쇠기 결선을 전제로 한 0이다. endpoint 설정의 `tx_gain_db = 0` 고정값은
    #: 그대로 두고 장치 값만 이 프로필 값으로 정한다.
    data_tx_gain_db: int
    #: gain 보정(개별 RX gain 탐색·endpoint 공통 gain 재검증, §9.2)의 step 판정에 쓰는
    #: 수신 RMS 허용 범위 (하한, 상한) dBFS. CFO probe gain(`cfo_probe_gain_db`)이나
    #: CFO 판정 한계와는 무관하다. peak ≤ -3 dBFS·clipping 0·복조·payload digest 검사는
    #: 프로필과 무관하게 동일하다 (`hw_operations.gain_step_acceptable`).
    gain_step_rms_window_dbfs: tuple[float, float]
    #: cold 보정 CFO(§9.3)의 **최종 합격 상한** `b_cfo ≤ 상한` [Hz]. `b_cfo`는 10 burst의
    #: 선형 fit `f(t)=a+b·t`에서 `max(|a|,|a+b·horizon|)+r_max`로 구한 추세·잔차·불확실성
    #: 합이다(`cfo.fit_path`). 추정식·u_k·fit·r_max·120 s horizon·probe 파형·블록 검사
    #: (RMS -36~-6 dBFS·tone·clipping)·PHY 탐색/추적 범위·수신 검증 범위는 이 값과 무관하다.
    cfo_accept_bound_hz: float
    #: PHY 수신기의 CFO **탐색·추정 포락선** ±[Hz] (`phy.burst.synchronization`의 coarse·fine
    #: 격자, 알려진 prefix·FEC 보조 잔여 CFO 격자, 포락선 밖 거부 판정이 모두 이 값을 쓴다).
    #: `cfo_accept_bound_hz`(보정 CFO의 합격 상한)와 다른 양이다 — 보정이 b_cfo ≤ 3000을 허용해도
    #: 수신기가 ±3000 Hz를 복조할 수 있는지는 이 값과 그 검증이 말한다. Link 11·17·19 수신 공통.
    phy_cfo_search_max_hz: float

    def map_measurement_paths(self, paths):
        """`(path_id, tx_endpoint, rx_endpoint, tx_lane, rx_lane)` 목록의 lane을 변환한다.

        동축은 그대로 돌려준다. 무선은 경로 ID·노드·순서를 유지하고 두 lane만 0으로 둔다.
        """

        mapped = []
        for path in paths:
            path_id, tx_endpoint, rx_endpoint, tx_lane, rx_lane = path
            if self.active_lanes == (0,):
                tx_lane, rx_lane = 0, 0
            mapped.append((path_id, tx_endpoint, rx_endpoint, tx_lane, rx_lane))
        return tuple(mapped)


COAX_PROFILE = RfOperatingProfile(
    wiring_profile="C1-C6-STANDARD",
    lane_map_profile="STAGE7_C1_C6_TRIANGLE_V1",
    active_lanes=(0, 1),
    medium="CONDUCTED",
    path_semantics="PHYSICAL_CABLE",
    cfo_probe_gain_db=(40, 40),
    data_tx_gain_db=0,
    # 동축 §9.2 v0.8.20 범위 그대로 — 이 값과 판정식은 바뀌지 않는다.
    gain_step_rms_window_dbfs=(-32.0, -12.0),
    # 동축 §9.3 상한 그대로 (`cfo.CFO_ACCEPT_BOUND_HZ`와 같다).
    cfo_accept_bound_hz=1_800.0,
    # 종전 PHY 포락선 ±2200 그대로 (`synchronization.DEFAULT_CFO_SEARCH_MAX_HZ`).
    phy_cfo_search_max_hz=2_200.0,
)
OTA_PROFILE = RfOperatingProfile(
    wiring_profile="OTA-SINGLE-TX-RX-V1",
    lane_map_profile="OTA_SINGLE_TX_RX_V1",
    active_lanes=(0,),
    medium="OTA",
    path_semantics="LOGICAL_DIRECTED_LINK",
    # 시험용 프로필이며 운용 자격을 보증하지 않는다.
    cfo_probe_gain_db=(40, 60),
    data_tx_gain_db=40,
    gain_step_rms_window_dbfs=(-42.0, -12.0),
    cfo_accept_bound_hz=3_000.0,
    phy_cfo_search_max_hz=3_000.0,
)

#: OTA CFO gain 시험 후보 (TX, RX) dB — 시험용 임시 설정. `--cfo-only` 시험에서만
#: 선택하며 결과로 OTA 기본값을 확정하면 제거한다. 다른 값·자동 탐색은 받지 않는다.
OTA_CFO_TRIAL_CANDIDATES = {"A": (40, 60), "B": (50, 50)}

_PROFILES = (COAX_PROFILE, OTA_PROFILE)

#: 운영자 확정 RX gain preset의 출처 표시. host profile seed(`PROFILE_SEED`)와 다른 정책이다 —
#: 측정 artifact도, host 토폴로지 seed도 아니고 운영자 결정값이다.
OPERATOR_RX_GAIN_PRESET_POLICY = "OPERATOR_PRESET"
OPERATOR_RX_GAIN_PRESET_DOCUMENT_TYPE = "VDETER_RF_PROFILE_RX_GAIN_OPERATOR_PRESET_V1"
OPERATOR_RX_GAIN_PRESET_SCHEMA_VERSION = 1

#: 운영자가 지정한 시험용 프리셋. 출처 표시는 익명화한 참조명이다.
#: 각 warm 시도에서 기존 재검증 절차를 거쳐야 한다.
OTA_WARM_RX_GAIN_PRESET = {
    "preset_id": "OTA_WARM_RX_GAIN_45_45_41_20261009",
    "decided_utc": "2026-10-09",
    "endpoint_rx_gain_db": {"MASS-A": 45, "MASS-B": 41, "ROC": 45},
    "provenance": {
        "requested_db": {"MASS-A": "45.0", "MASS-B": "40.5", "ROC": "45.0"},
        "method": "per-endpoint dB arithmetic mean of two runs; operator decision 2026-10-09",
        "basis_runs": {
            "reference-a": {"MASS-A": 45, "MASS-B": 45, "ROC": 45},
            "reference-b": {"MASS-A": 45, "MASS-B": 36, "ROC": 45},
        },
        "quantization": ("B210 RX gain step 1 dB (MASS-B: request 40.5 -> readback 40.0); "
                         "MASS-B 40.5 rounded half up to 41 by operator decision; "
                         "integer gain contract kept"),
        "not_a_ranked_top_two": "reference-a lacks judged_slot_metrics; same-criterion ranking not claimed",
    },
}

#: RF 운용 프로필 → 운영자 RX gain preset. 동축은 None(host profile seed·cold 탐색 그대로).
_OPERATOR_RX_GAIN_PRESETS = {OTA_PROFILE.lane_map_profile: OTA_WARM_RX_GAIN_PRESET}


def rx_gain_operator_preset_document(profile: RfOperatingProfile) -> dict | None:
    """프로필의 운영자 RX gain preset을 선언 문서로 돌려준다. preset이 없으면 None.

    `measured`는 항상 False다 — 운영자 결정값을 프로필 이름·schema에 결속할 뿐 측정이 아니다.
    문서 SHA-256(`rx_gain_operator_preset_document_sha256`)이 preset으로 뜬 OPERATIONAL config의
    gain 출처(`source_gain_artifact_sha256`)가 된다. 값은 정수 dB다(소수는 받지 않는다)."""

    preset = _OPERATOR_RX_GAIN_PRESETS.get(profile.lane_map_profile)
    if preset is None:
        return None
    gains = {}
    for role in ("MASS-A", "MASS-B", "ROC"):
        value = preset["endpoint_rx_gain_db"][role]
        if isinstance(value, bool) or not isinstance(value, int):
            raise ValueError(f"operator RX gain preset {role}: 정수 dB가 아닙니다 ({value!r})")
        gains[role] = value
    return {
        "artifact_type": OPERATOR_RX_GAIN_PRESET_DOCUMENT_TYPE,
        "schema_version": OPERATOR_RX_GAIN_PRESET_SCHEMA_VERSION,
        "policy": OPERATOR_RX_GAIN_PRESET_POLICY,
        "rf_profile_id": profile.lane_map_profile,
        "preset_id": preset["preset_id"],
        "decided_utc": preset["decided_utc"],
        "measured": False,
        "endpoint_rx_gain_db": gains,
        "provenance": json.loads(json.dumps(preset["provenance"])),
    }


def rx_gain_operator_preset_document_bytes(profile: RfOperatingProfile) -> bytes | None:
    """preset 문서의 canonical UTF-8 bytes (sorted keys, no spaces, LF)."""

    document = rx_gain_operator_preset_document(profile)
    if document is None:
        return None
    return (json.dumps(document, ensure_ascii=True, sort_keys=True,
                       separators=(",", ":")) + "\n").encode("utf-8")


def rx_gain_operator_preset_document_sha256(profile: RfOperatingProfile) -> str | None:
    data = rx_gain_operator_preset_document_bytes(profile)
    return None if data is None else hashlib.sha256(data).hexdigest()


def declared_rx_gains(document: dict | None) -> dict:
    """seed/preset 선언 문서의 endpoint별 gain (host profile seed는 `endpoint_rx_gain_seed_db`,
    운영자 preset은 `endpoint_rx_gain_db`). 없으면 빈 dict."""

    if not isinstance(document, dict):
        return {}
    gains = document.get("endpoint_rx_gain_db")
    if gains is None:
        gains = document.get("endpoint_rx_gain_seed_db")
    return dict(gains or {})



def rf_profile_for_wiring(name) -> RfOperatingProfile:
    """`wiring.profile` 이름으로 조회한다. 정확히 일치하는 두 표준 이름만 허용한다."""

    for profile in _PROFILES:
        if isinstance(name, str) and name == profile.wiring_profile:
            return profile
    raise ValueError(f"알 수 없는 wiring profile입니다: {name!r}")


def rf_profile_for_lane_map(name) -> RfOperatingProfile:
    """`stage7.lane_map_profile` 이름으로 조회한다. 두 표준 이름만 허용한다."""

    for profile in _PROFILES:
        if isinstance(name, str) and name == profile.lane_map_profile:
            return profile
    raise ValueError(f"알 수 없는 lane-map profile입니다: {name!r}")


__all__ = (
    "COAX_PROFILE",
    "OPERATOR_RX_GAIN_PRESET_DOCUMENT_TYPE",
    "OPERATOR_RX_GAIN_PRESET_POLICY",
    "OPERATOR_RX_GAIN_PRESET_SCHEMA_VERSION",
    "OTA_CFO_TRIAL_CANDIDATES",
    "OTA_PROFILE",
    "OTA_WARM_RX_GAIN_PRESET",
    "RfOperatingProfile",
    "declared_rx_gains",
    "rf_profile_for_lane_map",
    "rf_profile_for_wiring",
    "rx_gain_operator_preset_document",
    "rx_gain_operator_preset_document_bytes",
    "rx_gain_operator_preset_document_sha256",
)
