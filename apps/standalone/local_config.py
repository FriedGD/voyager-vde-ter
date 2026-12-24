"""로컬 resolved config 생성기 — run·qualify 공통 (Phase I W3 → clone-bootstrap v2).

standalone 실행을 위한 로컬 config 생성기다. 같은
template·같은 loader·같은 fixture 규칙을 쓰되, 출처를 바꾼다:

    host git commit / Markdown 재해시  →  installation manifest digest (v2)
    SSH 환경 probe                     →  로컬 실측
    scp 배포                           →  로컬 디렉터리 기록

git_state.json은 **파일명·스키마를 유지**한다 (coordinator
`_load_run_metadata`/`validate_rr_binding` 무수정 호환). v2에서 git 필드
(`git_commit`·`git_branch`·`git_dirty`)는 **항상 null**이다 — 실행 환경에서
Git을 실행하지도 `.git`을 읽지도 않으며, coordinator는 이 필드를 대조하지
않는다.
결속값은 **installation digest**로 대체하고, 같은 값을 additive
`installation-state.json`(v2)에도 기록한다. `deployment_manifest_sha256`
config 필드에는 installation digest를 넣는다(위장이 아니라 그 필드의 의미가
"설치 결속 digest"다).

이 모듈은 정책을 정하지 않는다 — rr_phase·run_mode·gain 입력은 호출자
(run_cmd/qualify_cmd)가 결정해 넘긴다.
"""

from __future__ import annotations

import base64
import hashlib
import json
import platform
import re
import sys
from pathlib import Path

try:
    import tomllib
except ImportError:  # Python < 3.11
    import tomli as tomllib

from apps.standalone import hardware_profiles
from apps.standalone.state import write_json_atomic
from vdeter.b210_system import rf_profiles  # hardware_profiles가 VDETER 경로를 얹은 뒤다

ENDPOINTS = ("mass-a", "mass-b", "roc")

#: coordinator `RR_PHASE_DEADLINE_S` 정본과 일치해야 하는 결속값 (판정 phase)
#: + 비판정 기록용 (rr-p1-gain·soak). host prepare 도구와 동일 값.
PHASE_DEADLINES_S = {
    "rr-p0": 900, "rr-p1": 3600, "rr-p1-gain": 1200,
    "rr-p2-17": 4200, "rr-p2-19": 4200, "rr-p3-fault": 2400,
    "rr-p3-soak-17": 600, "rr-p3-soak-19": 600,
}

#: fixture가 필요한 결속 phase (host prepare와 동일 목록).
_PHASES_NEEDING_FIXTURES = (
    "rr-p2-17", "rr-p2-19", "rr-p3-soak-17", "rr-p3-soak-19", "rr-p3-fault",
)

RESEARCH_READY_PROFILE = "RESEARCH_READY_MINIMAL"

#: qualification-critical 대조 대상 라이브러리 4종 (README §8, W1 수정 1).
CRITICAL_LIBRARIES = ("gnuradio", "uhd", "numpy", "cryptography")


class ConfigGenerationError(RuntimeError):
    """config 생성 거부 — 항상 RF 접근 전. 메시지는 조치 가능해야 한다."""


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _is_sha256(value) -> bool:
    return (isinstance(value, str) and len(value) == 64
            and all(c in "0123456789abcdef" for c in value))


# ------------------------------------------------------------ binding·선언

def parse_hardware_declaration(path: Path | str) -> dict:
    """hardware.toml(사용자 선언)을 읽고 스키마·승인 상태를 검증한다."""
    path = Path(path)
    if not path.is_file():
        raise ConfigGenerationError(
            f"hardware.toml missing: {path} — edit and approve the draft written by `vdeter setup` "
            "(see templates/hardware.toml.example)")
    with open(path, "rb") as handle:
        declaration = tomllib.load(handle)
    errors = []
    schema_version = declaration.get("schema_version")
    if schema_version not in hardware_profiles.SCHEMA_VERSIONS:
        errors.append("schema_version must be 1 (legacy Pi profile) or 2 "
                      "(Pi powered-USB3-hub profile)")
    if declaration.get("platform_profile") not in ("pi", "generic-pc"):
        errors.append("platform_profile must be 'pi' or 'generic-pc'")
    endpoints = declaration.get("endpoints") or {}
    unfilled = []
    for role in ("MASS-A", "MASS-B", "ROC"):
        serial = (endpoints.get(role) or {}).get("serial")
        if not serial or not isinstance(serial, str):
            errors.append(f"endpoints.{role}.serial is missing")
        elif serial == "REQUIRED_FILL":
            unfilled.append(role)
    if unfilled:
        # setup 초안 그대로 — 중복 오류 대신 기입 안내를 낸다 (Pi 실측 UX).
        errors.append(f"endpoints.{'/'.join(unfilled)}.serial is still the draft value"
                      " (REQUIRED_FILL) — fill in the B210 serial for each role "
                      "(see the detected list in the draft comments)")
    # host profile (additive): schema 1 = legacy Pi profile with the
    # MASS-B external DC asset requirement below (unchanged; powered-hub keys
    # are contradictory there); schema 2 = Pi powered-USB3-hub profile whose
    # contract lives in hardware_profiles (single definition).
    if schema_version == hardware_profiles.SCHEMA_PI_POWERED_HUB:
        errors.extend(
            hardware_profiles.validate_pi_powered_hub_declaration(declaration))
    else:
        errors.extend(hardware_profiles.validate_legacy_declaration(declaration))
        asset = (endpoints.get("MASS-B") or {}).get("external_power_asset")
        if not asset or asset == "REQUIRED_FILL":
            errors.append("endpoints.MASS-B.external_power_asset is missing "
                          "(a physical asset ID only the operator can provide)")
    serials = [
        (endpoints.get(role) or {}).get("serial")
        for role in ("MASS-A", "MASS-B", "ROC")
    ]
    filled = [s for s in serials if s and s != "REQUIRED_FILL"]
    if len(set(filled)) != len(filled):
        errors.append("the same serial is assigned to more than one role")
    wiring = declaration.get("wiring") or {}
    if not wiring.get("profile"):
        errors.append("wiring.profile is missing")
    else:
        # 두 표준 이름만 허용한다 — trim·대소문자 교정·동축 fallback 없음 (명세 §2.1).
        try:
            rf_profiles.rf_profile_for_wiring(wiring.get("profile"))
        except ValueError:
            errors.append(
                f"wiring.profile {wiring.get('profile')!r} is not a standard wiring "
                f"profile — use exactly {rf_profiles.COAX_PROFILE.wiring_profile!r} "
                f"(coax) or {rf_profiles.OTA_PROFILE.wiring_profile!r} (over-the-air)")
    if wiring.get("approved") is not True:
        errors.append("wiring.approved is not true — verify the wiring, then "
                      "approve it yourself before running")
    if errors:
        raise ConfigGenerationError(
            "hardware.toml validation failed:\n  - " + "\n  - ".join(errors))
    return declaration


# ------------------------------------------------------------ 환경 manifest

def _cli_version(runner, argv):
    """`<tool> --version` 첫 줄 (없거나 실패면 None)."""
    try:
        done = runner(argv, capture_output=True, text=True, timeout=20)
    except (OSError, ValueError, Exception):  # noqa: BLE001
        return None
    if getattr(done, "returncode", 1) != 0:
        return None
    for line in (done.stdout or "").splitlines():
        line = line.strip()
        if line:
            return line
    return None


def _probe_versions(runner=None) -> dict:
    """critical 라이브러리 4종 실측 (로컬).

    UHD는 runtime이 python `uhd` 모듈을 쓰지 않는다(gr-uhd 경유) — Pi에서도 `import uhd`가 실패하므로 Phase F 환경 probe와 같이
    `uhd_config_info --version`으로 fallback한다. gnuradio도 CLI fallback을
    둔다. 부재는 None으로 정직 기록한다 (qualify는 None을 거부한다)."""
    import subprocess as _subprocess
    runner = runner or _subprocess.run
    versions = {}
    for name, module, attr in (
        ("numpy", "numpy", "__version__"),
        ("cryptography", "cryptography", "__version__"),
    ):
        try:
            imported = __import__(module)
            versions[name] = str(getattr(imported, attr))
        except Exception:  # noqa: BLE001 - 부재는 null로 정직 기록
            versions[name] = None
    try:
        import uhd  # type: ignore
        versions["uhd"] = str(uhd.get_version_string())
    except Exception:  # noqa: BLE001
        versions["uhd"] = _cli_version(runner, ["uhd_config_info", "--version"])
    try:
        from gnuradio import gr  # type: ignore
        versions["gnuradio"] = str(gr.version())
    except Exception:  # noqa: BLE001
        versions["gnuradio"] = _cli_version(
            runner, ["gnuradio-config-info", "--version"])
    return versions


def _probe_usb_devices(sysfs_root: str = "/sys/bus/usb/devices") -> str:
    """host probe와 같은 한 줄 포맷: '<경로>/serial <값>' 나열."""
    lines = []
    root = Path(sysfs_root)
    if root.is_dir():
        for serial_file in sorted(root.glob("*/serial")):
            try:
                value = serial_file.read_text(encoding="ascii",
                                              errors="replace").strip()
            except OSError:
                continue
            lines.append(f"{serial_file} {value}")
    return "\n".join(lines)


def environment_manifest_digest(manifest: dict) -> str:
    """환경 manifest 의 결속 digest — 생성된 config 에 심기는 값과 같다.

    직렬화 형식을 두 곳에서 따로 적으면 조용히 어긋난다(qualify 의 묶음
    재사용 판정이 같은 값을 봐야 한다). 여기 하나만 쓴다.
    """
    return _sha256_bytes(json.dumps(
        manifest, ensure_ascii=True, sort_keys=True,
        indent=1).encode("utf-8"))


def build_environment_manifest(*, prober=None) -> dict:
    """로컬 환경 manifest (host ENVIRONMENT_PROBE의 로컬판).

    `prober`가 주어지면 그 dict 값으로 전부 대체한다 (시험용)."""
    if prober is not None:
        manifest = dict(prober)
        manifest.setdefault("manifest_type", "STAGE7_ENVIRONMENT_MANIFEST_V1")
        return manifest
    versions = _probe_versions()
    manifest = {
        "manifest_type": "STAGE7_ENVIRONMENT_MANIFEST_V1",
        "uname": " ".join(platform.uname()),
        "machine": platform.machine(),
        "python": sys.version,
        "runtime_python": sys.executable,
        "numpy_version": versions["numpy"],
        "cryptography_version": versions["cryptography"],
        "uhd_version": versions["uhd"],
        "gnuradio_version": versions["gnuradio"],
        "usb_devices": _probe_usb_devices(),
    }
    return manifest


# ------------------------------------------------------------ fixtures

def _payload_bytes(length: int, seed: int) -> bytes:
    return bytes((i * 7 + seed) % 256 for i in range(length))


#: host prepare 도구와 동일한 station/역할/제출 표 (v0.9.11 확정 시나리오).
_STATION = {"mass-a": 111111111, "mass-b": 333333333, "roc": 222222222}
_ROLE = {"mass-a": "SHIP", "mass-b": "SHIP", "roc": "CONTROL"}
_SUBMITS = {
    "short-roc-to-a": (_STATION["mass-a"], 29, 1, True),
    "data-roc-to-a": (_STATION["mass-a"], 353, 7, True),
    "short-b-to-roc-noack": (_STATION["roc"], 30, 5, False),
    "timeout-unknown-dest": (999999999, 29, 6, True),
}


def build_fixtures() -> dict:
    """START/submit/STOP fixture — host prepare와 byte 동일 (canonical JSON)."""
    fixtures = {}
    for endpoint in ENDPOINTS:
        fixtures[f"start-{endpoint}.json"] = {
            "local_station_id": _STATION[endpoint],
            "role": _ROLE[endpoint],
            "config_ref": "",
        }
    for name, (destination, length, seed, ack) in _SUBMITS.items():
        fixtures[f"submit-{name}.json"] = {
            "destination": destination,
            "payload_format": "test.stage0.opaque",
            "payload_base64": base64.b64encode(
                _payload_bytes(length, seed)).decode("ascii"),
            "ack_required": ack,
        }
    fixtures["stop.json"] = {"reason": "rr scenario complete"}
    return fixtures


# ------------------------------------------------------------ 생성기 본체

def _ensure_vdeter_importable(repo_root: Path) -> None:
    for entry in (repo_root / "VDETER", repo_root / "VDETER" / "src"):
        text = str(entry)
        if text not in sys.path:
            sys.path.insert(0, text)


#: TOML table header (`[name]`·`[[name]]`) — 변환 대상 section 추적용.
_TOML_TABLE_HEADER = re.compile(r"^\s*\[\[?\s*([^\[\]]+?)\s*\]\]?\s*(?:#.*)?$")
_LANE_MAP_KEY = re.compile(r"^\s*lane_map_profile\s*=")


def _rf_profile_for_wiring(wiring_profile):
    try:
        return rf_profiles.rf_profile_for_wiring(wiring_profile)
    except ValueError as exc:
        raise ConfigGenerationError(
            f"wiring.profile {wiring_profile!r} is not a standard wiring profile — no "
            "config is generated") from exc


def apply_rf_profile_to_endpoint_text(text: str, wiring_profile) -> str:
    """host endpoint template 본문에 RF 운용 프로필을 적용한다 (명세 §2.3).

    동축이면 입력 문자열을 그대로 돌려준다. 무선이면 TOML로 기존 lane-map 값을 먼저
    확인하고 `[stage7]`의 `lane_map_profile` 한 항목만 교체한다 — 전체 재직렬화나 전역
    치환을 하지 않으므로 나머지 bytes(줄바꿈 포함)는 그대로다. 일치 항목이 없거나
    중복이면 `ConfigGenerationError`다.
    """

    profile = _rf_profile_for_wiring(wiring_profile)
    coax_lane_map = rf_profiles.COAX_PROFILE.lane_map_profile
    if profile.lane_map_profile == coax_lane_map:
        return text
    try:
        original = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise ConfigGenerationError(
            f"endpoint template is not valid TOML: {exc}") from exc
    existing = (original.get("stage7") or {}).get("lane_map_profile")
    if existing != coax_lane_map:
        raise ConfigGenerationError(
            f"endpoint template stage7.lane_map_profile is {existing!r}, expected "
            f"{coax_lane_map!r} before the RF profile transform")
    lines = text.splitlines(keepends=True)
    section = None
    matches = []
    for index, line in enumerate(lines):
        header = _TOML_TABLE_HEADER.match(line.rstrip("\r\n"))
        if header is not None:
            section = header.group(1)
        elif section == "stage7" and _LANE_MAP_KEY.match(line):
            matches.append(index)
    if len(matches) != 1:
        raise ConfigGenerationError(
            f"expected exactly one [stage7] lane_map_profile entry, found {len(matches)}")
    index = matches[0]
    replaced, count = re.subn(
        r'^(\s*lane_map_profile\s*=\s*)"%s"' % re.escape(coax_lane_map),
        lambda match: '%s"%s"' % (match.group(1), profile.lane_map_profile),
        lines[index], count=1)
    if count != 1:
        raise ConfigGenerationError(
            "the [stage7] lane_map_profile entry is not in the expected "
            "`lane_map_profile = \"...\"` form")
    lines[index] = replaced
    result = "".join(lines)
    # 교체 결과는 lane-map 값 하나만 달라야 한다.
    transformed = tomllib.loads(result)
    transformed["stage7"]["lane_map_profile"] = coax_lane_map
    if transformed != original:
        raise ConfigGenerationError("RF profile transform changed more than the lane map")
    return result


INSTALLATION_MANIFEST_RELPATH = "var/installation/installation-manifest.json"


def legacy_hardware(path):
    """Load the operator's approved mixed-USB declaration for Stage 7 tools."""
    declaration = parse_hardware_declaration(path)
    if declaration["schema_version"] != 1:
        raise ConfigGenerationError("legacy Stage 7 tools require schema_version = 1")
    return declaration["endpoints"]


def _validate_machine_id(machine_id):
    if not isinstance(machine_id, str) or not re.fullmatch(r"[0-9a-f]{32}", machine_id) or machine_id == "0" * 32:
        raise ConfigGenerationError("cannot read a valid /etc/machine-id for host_machine_id")


def bind_endpoint_identity(text: str, serial: str, machine_id: str) -> str:
    """Fill only the identity fields of a local endpoint configuration."""
    from vdeter.b210_system.configuration import is_exact_serial

    if not is_exact_serial(serial) or serial in ("REQUIRED_FILL", "REQUIRED_UNSET"):
        raise ConfigGenerationError("missing or invalid B210 serial")
    _validate_machine_id(machine_id)
    for key, prefix, value in (("device_selector", "serial=", serial),
                               ("host_machine_id", "", machine_id)):
        marker = f'{key} = "{prefix}REQUIRED_UNSET"'
        if text.count(marker) != 1:
            raise ConfigGenerationError(f"missing or duplicate {key} placeholder")
        text = text.replace(marker, f"{key} = {json.dumps(prefix + value)}")
    return text


def read_host_machine_id(path: str = "/etc/machine-id"):
    """`/etc/machine-id` (endpoint template의 host_machine_id provisioning
    값). 읽을 수 없으면 None — 호출자가 fail-closed로 거부한다."""
    try:
        value = Path(path).read_text(encoding="ascii", errors="replace").strip()
    except OSError:
        return None
    return value or None


def _identity_public(identity_root) -> dict:
    """identity root의 공개 결속 값 (fingerprint·certificate SHA-256·trust store SHA-256).

    launcher(`endpoint_launcher._load_trust`)와 **같은 자료·같은 규칙**
    (`vdeter.b210_system.identity_binding`)으로 읽는다. 배포 tree의 trust 디렉터리나 다른
    root로 fallback하지 않는다 — identity root가 없으면 결속도 없다."""

    from vdeter.b210_system import identity_binding

    try:
        return identity_binding.read_public_identity(identity_root)
    except identity_binding.IdentityBindingError as exc:
        raise ConfigGenerationError(
            "%s: identity를 결속할 수 없습니다 — %s" % (exc.reason_code, exc)) from exc


def generate_run_configs(*, repo_root: Path | str, run_root: Path | str,
                         run_id: str, rr_phase: str,
                         hardware: dict, installation: dict,
                         installation_verified: bool,
                         provenance: dict | None = None,
                         run_mode: str | None = None,
                         gain_input: dict | None = None,
                         environment_manifest: dict | None = None,
                         usb_paths: dict | None = None,
                         host_machine_id: str | None = None,
                         tbb_plan: dict | None = None,
                         scenario_profile_id: str | None = None,
                         runtime_corpus_dir=None,
                         identity_root: Path | str | None = None) -> dict:
    """run별 resolved config 일습을 생성·검증한다 (README §6 표 구현, v2).

    두 프로필 모두 승인된 장비 선언에서 serial을 읽고 현재 호스트에서
    machine ID를 읽는다. 허브는 실측 USB 경로, legacy는 MASS-B 전원 자산을 사용한다.

    `installation`은 installation_manifest.measure/load 결과(record) 또는 그
    digest 부분집합(`installation_sha256` + `domains`)이다.
    `installation_verified`는 호출자가 현재 파일 재측정으로 확인한 결과다 —
    True가 아니면 결속 근거가 없어 생성을 거부한다.

    `identity_root`가 주어지면 그 root identity의 공개 결속을
    `resolved-configs/identity-binding.json`에 쓴다 — launcher는 B210을 열기 전에 자기
    trust store를 이것과 exact 대조한다. production(run·qualify)은 `StatePaths.identity_dir`만
    넘긴다. 공격 overlay의 runtime corpus가 다른 identity로 서명됐으면 여기서 거부한다.

    반환: {"configs_dir", "git_state", "installation_state",
           "resolved_sha256": {endpoint: sha},
           "environment_manifest_sha256", "fixtures": [이름...], "identity_binding"}.
    실패는 전부 `ConfigGenerationError` — RF 접근 전이다.
    """
    repo_root = Path(repo_root)
    run_root = Path(run_root)

    if installation_verified is not True:
        raise ConfigGenerationError(
            "installation integrity check (installation manifest re-measurement) did not pass "
            "— no binding basis, so no config is generated")
    if rr_phase not in PHASE_DEADLINES_S:
        raise ConfigGenerationError(f"unknown rr_phase: {rr_phase!r}")
    installation_sha256 = (installation or {}).get("installation_sha256")
    if not _is_sha256(installation_sha256):
        raise ConfigGenerationError("installation_sha256 is not a sha256")
    domain_digests = {}
    for domain in ("rf", "operation", "tooling"):
        value = ((installation.get("domains") or {}).get(domain) or {}).get(
            "sha256")
        if not _is_sha256(value):
            raise ConfigGenerationError(
                f"installation {domain} digest is not a sha256")
        domain_digests[domain] = value
    deployment_manifest_relpath = INSTALLATION_MANIFEST_RELPATH
    deployment_manifest_sha256 = installation_sha256
    provenance = provenance or {}
    # RF 운용 프로필 — 파일을 쓰기 전에 이름부터 확인한다 (알 수 없는 이름은 fail-closed).
    wiring_profile = (hardware.get("wiring") or {}).get("profile")
    _rf_profile_for_wiring(wiring_profile)

    _ensure_vdeter_importable(repo_root)
    from vdeter.b210_system.canonical_json import encode_canonical_json
    from vdeter.b210_system.configuration import (
        ConfigurationLoader,
        OperationalGainInput,
    )

    template_dir = repo_root / "VDETER" / "configs" / "b210_system"
    try:
        host_definition = hardware_profiles.definition_of(hardware)
    except ValueError as exc:
        raise ConfigGenerationError(str(exc)) from exc
    endpoint_template_dir = template_dir / host_definition.endpoint_template_subdir
    powered_hub = host_definition.shared_powered_hub
    # An injected environment snapshot may carry the host identity (offline tests).
    machine_id = host_machine_id
    if machine_id is None:
        machine_id = (environment_manifest or {}).get("machine_id")
    if machine_id is None:
        machine_id = read_host_machine_id()
    _validate_machine_id(machine_id)
    if powered_hub:
        missing_paths = [role for role in hardware_profiles.ROLES
                         if not (usb_paths or {}).get(role)]
        if missing_paths:
            raise ConfigGenerationError(
                f"observed USB topology path unknown for {missing_paths} — the "
                "powered-hub profile fills host_execution.usb_physical_path from "
                "the preflight observation; no config is generated")
    out_dir = run_root / "resolved-configs"
    (out_dir / "endpoints").mkdir(parents=True, exist_ok=True)
    (out_dir / "profiles").mkdir(parents=True, exist_ok=True)

    # --- 환경 manifest (로컬 실측 또는 주입) -----------------------------
    manifest = environment_manifest or build_environment_manifest()
    manifest_bytes = json.dumps(
        manifest, ensure_ascii=True, sort_keys=True, indent=1).encode("utf-8")
    manifest_path = out_dir / "environment_manifest.json"
    manifest_path.write_bytes(manifest_bytes)
    manifest_sha = environment_manifest_digest(manifest)

    data_profile_text = (template_dir / "profiles"
                         / "data-profile.toml").read_text(encoding="utf-8")
    (out_dir / "profiles" / "data-profile.toml").write_text(
        data_profile_text, encoding="utf-8", newline="\n")

    endpoints_decl = hardware.get("endpoints") or {}
    identity_public = (None if identity_root is None
                       else _identity_public(identity_root))

    # --- TBB A/B plan (선택적) ---------------------------------------------------
    # plan을 넘기면 그것이 **A/B mode 요청**이다. 검증에 실패하면 여기서 멈춘다 —
    # 이 지점은 B210을 열기 전이므로 fail-closed가 실효적이다. 조용히 단일 fixture로
    # 되돌아가지 않는다. 계약은 production module `vdeter.b210_system.tbb_plan`이
    # 소유하며, 배포되지 않는 `tools`를 런타임에 import 하지 않는다.
    tbb_section = {}
    if tbb_plan is not None:
        from vdeter.b210_system.tbb_plan import (
            TbbPlanError,
            render_section,
            validate_plan,
            verify_against_deployment,
        )

        if identity_public is None:
            raise ConfigGenerationError(
                "TBB A/B plan은 identity root 없이 검증할 수 없습니다 — fingerprint 결속이 없다")
        try:
            validated = validate_plan(tbb_plan)
            verify_against_deployment(
                validated,
                expected_fingerprint=bytes.fromhex(identity_public["fingerprint"]),
            )
        except TbbPlanError as exc:
            raise ConfigGenerationError(str(exc)) from exc
        for endpoint in ENDPOINTS:
            # A→B 교체는 ROC만 수행한다. MASS에는 전환 계획을 싣지 않는다.
            tbb_section[endpoint] = render_section(
                validated, include_switch=(endpoint == "roc")
            )

    # --- scenario overlay (plan 없는 독립 fail-closed source, 동결 명세 §5.6.1) ------
    # `--tbb-plan`과 완전히 독립이다. profile ID만 입력으로 받고 임의 plan 파일·임의
    # `[tbb]` 문자열·controller가 보낸 설정값은 받지 않는다. 고정 overlay 내용은
    # production module `vdeter.b210_system.scenarios.tbb_replay_profile`이 소유한다.
    scenario_manifest_sha256 = None
    scenario_config_set_sha256 = None
    #: Type 0 overlay에서만 채워지는 trusted expected packet digest (v1.6 §7.3).
    type0_expected_packet_sha256 = None
    if scenario_profile_id is not None:
        from vdeter.b210_system.scenarios import tbb_replay_profile as scenario_profile
        from vdeter.b210_system.scenarios import type0_auth_profile as auth_profile
        from vdeter.b210_system.scenarios import type0_mac_profile as type0_profile

        if tbb_plan is not None:
            # 두 source를 동시에 쓰면 어느 `[tbb]`가 이기는지 암묵 우선순위가 생긴다.
            raise ConfigGenerationError(
                "SCENARIO_CONFIG_CONFLICT: scenario profile과 --tbb-plan을 동시에 "
                "사용할 수 없습니다")
        # 세 scenario는 같은 runtime TBB corpus를 bring-up source-of-truth로 쓰지만
        # overlay 섹션과 결속 규칙이 다르다. profile ID가 그 분기를 정한다.
        # 방어 프로필은 공격 overlay(`type0-mac`)를 그대로 만들고 방어 섹션만 더한다.
        is_type0_defense = scenario_profile_id == type0_profile.DEFENSE_PROFILE_ID
        is_type0 = (scenario_profile_id == type0_profile.PROFILE_ID
                    or is_type0_defense)
        is_type0_auth = scenario_profile_id == auth_profile.PROFILE_ID
        if (not is_type0 and not is_type0_auth
                and scenario_profile_id not in scenario_profile.PROFILE_IDS):
            raise ConfigGenerationError(
                f"알 수 없는 scenario profile ID입니다: {scenario_profile_id!r}")
        # TBB 분기에서만 실행 프로필 행의 정책을 넘긴다. Type 0(공격·인증)은 공유
        # corpus를 기본 정책(`received_at`)으로 검증·렌더한다 (공통 명세 5.2).
        tbb_policy = ({} if (is_type0 or is_type0_auth) else {
            "selection_policy":
                scenario_profile.profile_by_id(scenario_profile_id).selection_policy})

        # 두 공격 overlay 모두 이 run(또는 formal bundle)에서 만든 runtime corpus를
        # 쓴다. 체크인 corpus는 과거 evidence 재검증용 archive이며 runtime 입력이 아니다.
        if runtime_corpus_dir is None:
            raise ConfigGenerationError(
                "RUNTIME_CORPUS_REQUIRED: 공격 scenario overlay는 runtime corpus "
                "디렉터리 없이 생성할 수 없습니다")
        corpus_base = Path(runtime_corpus_dir)
        manifest_path = corpus_base / "manifest.json"
        try:
            manifest_bytes = manifest_path.read_bytes()
        except OSError as exc:
            raise ConfigGenerationError(
                "scenario corpus manifest를 읽을 수 없습니다 "
                f"({manifest_path})") from exc
        try:
            corpus_manifest = json.loads(manifest_bytes)
        except ValueError as exc:
            raise ConfigGenerationError(
                "scenario corpus manifest가 JSON이 아닙니다") from exc
        try:
            scenario_profile.validate_corpus_manifest(corpus_manifest, **tbb_policy)
        except scenario_profile.ScenarioProfileError as exc:
            raise ConfigGenerationError(f"corpus manifest 계약 위반: {exc}") from exc

        # manifest digest는 **배포된 실제 bytes**에서 계산한다. 별도 선언값을 믿지 않는다.
        scenario_manifest_sha256 = hashlib.sha256(manifest_bytes).hexdigest()

        # corpus는 **이 root의** identity로 서명됐어야 한다. 다른 root의 corpus는 여기서 닫는다.
        if identity_public is not None:
            for key, field in (("fingerprint", "provisioned_fingerprint"),
                               ("certificate_sha256", "signer_certificate_sha256")):
                if corpus_manifest.get(field) != identity_public[key]:
                    raise ConfigGenerationError(
                        "IDENTITY_CORPUS_MISMATCH: runtime corpus %s %r가 이 root identity "
                        "%r와 다릅니다" % (field, corpus_manifest.get(field),
                                           identity_public[key]))

        # 모든 fragment 파일이 실제로 있고 manifest digest와 일치하는지 확인한다.
        for entry in corpus_manifest["corpora"]:
            for fragment in entry["fragments"]:
                fragment_path = corpus_base / fragment["relpath"]
                try:
                    data = fragment_path.read_bytes()
                except OSError as exc:
                    raise ConfigGenerationError(
                        f"corpus fragment가 없습니다: {fragment['relpath']}") from exc
                if hashlib.sha256(data).hexdigest() != fragment["sha256"]:
                    raise ConfigGenerationError(
                        "CORPUS_DEPLOYMENT_MISMATCH: fragment digest가 manifest와 "
                        f"다릅니다 ({fragment['relpath']})")

        tbb_overlay = scenario_profile.render_tbb_section(corpus_manifest, **tbb_policy)
        if is_type0:
            # §7.3 — 네 공격 variant를 production Link registry/Link 11 encoder로
            # **한 번 생성**해 54-byte 길이·parser round-trip·SHA-256을 검증하고 그
            # digest를 세 resolved TOML에 동일하게 기록한다. endpoint 응답에서
            # 기대값을 유도하지 않는다(동어반복 금지).
            try:
                type0_expected_packet_sha256 = \
                    type0_profile.generate_expected_packet_digests()
            except type0_profile.ScenarioProfileError as exc:
                raise ConfigGenerationError(
                    f"Type 0 expected packet 생성/검증 실패: {exc}") from exc
            for endpoint in ENDPOINTS:
                try:
                    overlay = type0_profile.render_scenario_section(
                        endpoint=endpoint,
                        manifest_sha256=scenario_manifest_sha256,
                        expected_packet_sha256=type0_expected_packet_sha256,
                    )
                except type0_profile.ScenarioProfileError as exc:
                    raise ConfigGenerationError(
                        f"type0-mac overlay 생성 실패 ({endpoint}): {exc}") from exc
                if is_type0_defense:
                    try:
                        overlay += type0_profile.render_defense_section(
                            endpoint=endpoint)
                    except type0_profile.ScenarioProfileError as exc:
                        raise ConfigGenerationError(
                            f"type0-auth-defense overlay 생성 실패 ({endpoint}): "
                            f"{exc}") from exc
                tbb_section[endpoint] = tbb_overlay + overlay
        elif is_type0_auth:
            # 인증 Packet bytes·signature·timestamp·slot은 overlay에 넣지 않는다 — 실행 중
            # production builder·scheduler가 만든다. overlay는 bring-up corpus 결속과 고정
            # vector·역할 결속만 담으며 legacy `type0_override`를 만들지 않는다.
            for endpoint in ENDPOINTS:
                try:
                    overlay = auth_profile.render_scenario_section(
                        endpoint=endpoint,
                        manifest_sha256=scenario_manifest_sha256,
                    )
                except auth_profile.ScenarioProfileError as exc:
                    raise ConfigGenerationError(
                        f"type0-auth overlay 생성 실패 ({endpoint}): {exc}") from exc
                tbb_section[endpoint] = tbb_overlay + overlay
        else:
            for endpoint in ENDPOINTS:
                tbb_section[endpoint] = tbb_overlay + scenario_profile.render_scenario_section(
                    corpus_manifest,
                    endpoint=endpoint,
                    manifest_sha256=scenario_manifest_sha256,
                    profile_id=scenario_profile_id,
                )

    loader = ConfigurationLoader()
    resolved_sha = {}
    #: endpoint가 보고하는 것과 같은 정의(raw file bytes)의 digest.
    raw_sha = {}
    for endpoint in ENDPOINTS:
        text = (endpoint_template_dir
                / f"{endpoint}.toml").read_text(encoding="utf-8")
        text = text.replace(
            'environment_manifest_path = "REQUIRED_UNSET"',
            f'environment_manifest_path = "{manifest_path.as_posix()}"',
        ).replace(
            'environment_manifest_sha256 = "REQUIRED_UNSET"',
            f'environment_manifest_sha256 = "{manifest_sha}"',
        ).replace(
            'deployment_manifest_relpath = "REQUIRED_UNSET"',
            f'deployment_manifest_relpath = "{deployment_manifest_relpath}"',
        ).replace(
            'deployment_manifest_sha256 = "REQUIRED_UNSET"',
            f'deployment_manifest_sha256 = "{deployment_manifest_sha256}"',
        )
        if run_mode is not None:
            text = re.sub(r'run_mode = "[A-Z_]+"',
                          f'run_mode = "{run_mode}"', text)
        role = endpoint.upper()
        text = bind_endpoint_identity(text, (endpoints_decl.get(role) or {}).get("serial"), machine_id)
        if powered_hub:
            text = text.replace(
                'usb_physical_path = "REQUIRED_UNSET"',
                'usb_physical_path = "%s"' % usb_paths[role],
            )
        elif endpoint == "mass-b":
            asset = (endpoints_decl.get("MASS-B") or {}).get(
                "external_power_asset")
            text = text.replace(
                'external_power_asset = "REQUIRED_UNSET"',
                f'external_power_asset = "{asset}"',
            )
        operational_gain = None
        if gain_input is not None:
            common = gain_input["endpoint_common_rx_gain_db"]
            key = endpoint.upper()
            value = common[key] if isinstance(common, dict) else common
            # 정수 dB만 결속한다 — 소수 gain(예: 40.5)을 int()로 조용히 절삭하지 않는다.
            if isinstance(value, bool) or not isinstance(value, int):
                raise ConfigGenerationError(
                    "gain input %s endpoint_common_rx_gain_db=%r: 정수 dB가 아닙니다 "
                    "(소수 gain은 받지 않는다)" % (key, value))
            operational_gain = OperationalGainInput(
                endpoint_common_rx_gain_db=value,
                source_gain_artifact_sha256=gain_input[
                    "source_gain_artifact_sha256"],
            )
        # `[tbb]`는 **loader 호출 전에** 본문에 들어간다 — resolved SHA-256이 이 섹션을
        # 포함해야 하고, 생성 뒤 덮어쓰는 방식은 쓰지 않는다.
        if endpoint in tbb_section:
            # 기본 TOML이 같은 섹션을 이미 선언했다면 암묵 우선순위를 적용하지 않고
            # 거부한다 (동결 명세 §5.6.1 `SCENARIO_CONFIG_CONFLICT`).
            for section_name in ("[tbb]", "[scenario_tbb_replay]",
                                 "[scenario_type0_mac]",
                                 "[scenario_type0_auth_defense]"):
                if section_name in tbb_section[endpoint] and any(
                    line.strip() == section_name for line in text.splitlines()
                ):
                    raise ConfigGenerationError(
                        "SCENARIO_CONFIG_CONFLICT: 기본 TOML과 overlay가 같은 섹션을 "
                        f"선언합니다 ({endpoint} {section_name})")
            text = text.rstrip("\n") + "\n" + tbb_section[endpoint]
        # RF 프로필 변환은 provisioning·overlay 뒤, **loader 호출 전**이다 — raw/resolved/
        # config-set digest가 모두 최종 변환된 TOML에서 나온다. 동축은 입력 그대로다.
        text = apply_rf_profile_to_endpoint_text(text, wiring_profile)
        loaded = loader.load_endpoint_configuration(
            text, data_profile_text, run_id=run_id,
            operational_gain=operational_gain,
            source_path=f"resolved-configs/endpoints/{endpoint}.toml",
        )
        if loaded.is_err:
            raise ConfigGenerationError(
                f"{endpoint} config validation failed: {loaded.error}")
        out_path = out_dir / "endpoints" / f"{endpoint}.toml"
        out_path.write_text(text, encoding="utf-8", newline="\n")
        resolved_sha[endpoint] = loaded.value.resolved_sha256
        # scenario config-set은 **파일 bytes** digest로 만든다. endpoint가 보고할 수
        # 있는 값이 그것이기 때문이다(launcher가 자기 config 파일을 해시한다). semantic
        # `resolved_sha256`(canonical JSON digest)과 섞지 않는다 — 정의가 다르다.
        raw_sha[endpoint] = hashlib.sha256(out_path.read_bytes()).hexdigest()

    # --- scenario config-set digest (동결 명세 §5.6.1) ----------------------------
    # 세 endpoint의 개별 digest는 역할이 달라 서로 다르다. 공통으로 보고해야 하는 값은
    # 이 config-set digest와 corpus manifest digest다.
    if scenario_profile_id is not None:
        from vdeter.b210_system.scenarios import tbb_replay_profile as scenario_profile
        from vdeter.b210_system.scenarios import type0_auth_profile as auth_profile
        from vdeter.b210_system.scenarios import type0_mac_profile as type0_profile

        # trusted expected — **preparation이 쓴 파일 bytes**에서 만든다. endpoint
        # 관찰값으로 기대값을 만들지 않는다(그러면 비교가 동어반복이다).
        # 방어 프로필은 공격 overlay와 같은 config-set digest 함수를 쓴다 — endpoint가
        # 보고하는 raw file bytes digest에 방어 섹션이 이미 들어 있다.
        owner = {type0_profile.PROFILE_ID: type0_profile,
                 type0_profile.DEFENSE_PROFILE_ID: type0_profile,
                 auth_profile.PROFILE_ID: auth_profile}.get(
                     scenario_profile_id, scenario_profile)
        # 실행 프로필 ID는 TBB digest에만 들어간다. Type 0·인증 digest 함수는 그대로다.
        owner_profile = ({"profile_id": scenario_profile_id}
                         if owner is scenario_profile else {})
        try:
            scenario_config_set_sha256 = owner.resolved_config_set_sha256(
                resolved_config_sha256=raw_sha,
                manifest_sha256=scenario_manifest_sha256,
                **owner_profile,
            )
        except owner.ScenarioProfileError as exc:
            raise ConfigGenerationError(f"config-set digest 계산 실패: {exc}") from exc

    (out_dir / "system.toml").write_bytes(
        (template_dir / "system.toml").read_bytes())

    # --- git_state.json — 호환 스키마, 출처는 installation/로컬 (README §6 표)
    usb_devices = manifest.get("usb_devices")
    data_link_id = (int(rr_phase[-2:])
                    if rr_phase.endswith(("17", "19")) else None)
    git_state = {
        # Git 정보는 실행 환경에서 관측하지 않는다 — 항상 null (coordinator는
        # 이 필드를 대조하지 않는다). installation digest로 위장하지 않는다.
        "git_commit": None,
        "git_branch": None,
        "git_dirty": None,
        "provenance_note": ("git is neither executed nor observed on the "
                            "target machine; the binding is the installation "
                            "digest below"),
        # v2 결속 (additive 필드 — 기존 소비자는 무시한다).
        "provenance_schema": 2,
        "installation_sha256": installation_sha256,
        "rf_manifest_sha256": domain_digests["rf"],
        "operation_manifest_sha256": domain_digests["operation"],
        "tooling_manifest_sha256": domain_digests["tooling"],
        "installation_verified": True,
        "environment_manifest_sha256": manifest_sha,
        "hardware": {"usb_devices": usb_devices,
                     "host_profile": host_definition.name},
        "qualification_profile": RESEARCH_READY_PROFILE,
        "rr_phase": rr_phase,
        "run_id": run_id,
        "data_link_id": data_link_id,
        "implicit_retry": 0,
        "phase_deadlines_s": dict(PHASE_DEADLINES_S),
    }
    write_json_atomic(out_dir / "git_state.json", git_state)
    # additive v2 installation-state (신규 소비자용 — 기존 host/v1 경로 불변).
    installation_state = {
        "artifact_type": "STAGE7_STANDALONE_INSTALLATION_STATE_V2",
        "run_id": run_id,
        "rr_phase": rr_phase,
        "installation_manifest_relpath": INSTALLATION_MANIFEST_RELPATH,
        "installation_sha256": installation_sha256,
        "domains": dict(domain_digests),
        "installation_verified": True,
        "environment_manifest_sha256": manifest_sha,
        "host_profile": host_definition.name,
        "endpoint_template_dir": endpoint_template_dir.relative_to(
            repo_root).as_posix(),
        "provenance": provenance,
    }
    write_json_atomic(out_dir / "installation-state.json", installation_state)
    if identity_public is not None:
        from vdeter.b210_system import identity_binding

        identity_binding.write_binding(out_dir, identity_public)

    # --- fixtures (host와 동일 canonical JSON) ---------------------------
    fixture_names = []
    if rr_phase in _PHASES_NEEDING_FIXTURES:
        fixtures_dir = out_dir / "fixtures"
        fixtures_dir.mkdir(exist_ok=True)
        for name, value in build_fixtures().items():
            (fixtures_dir / name).write_bytes(encode_canonical_json(value))
            fixture_names.append(name)

    return {
        "configs_dir": out_dir,
        "git_state": git_state,
        "installation_state": installation_state,
        "resolved_sha256": resolved_sha,
        # endpoint가 보고하는 것과 **같은 정의**의 digest. trusted expected config-set의
        # 입력이며 semantic `resolved_sha256`과 구분한다.
        "resolved_config_raw_sha256": raw_sha,
        "environment_manifest_sha256": manifest_sha,
        "fixtures": sorted(fixture_names),
        # scenario overlay를 쓰지 않았으면 두 값은 None이다.
        "scenario_profile_id": scenario_profile_id,
        "scenario_corpus_manifest_sha256": scenario_manifest_sha256,
        "resolved_config_set_sha256": scenario_config_set_sha256,
        # Type 0 overlay에서만 채워진다. controller가 TX 전 trusted expected
        # digest로 쓰는 값이며 endpoint 응답에서 유도하지 않는다 (v1.6 §7.3).
        "type0_expected_packet_sha256": type0_expected_packet_sha256,
        # 이 config set이 가리키는 identity (공개 값만). identity root가 없으면 None.
        "identity_binding": identity_public,
    }
