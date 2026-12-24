"""Pi powered-USB3-hub 시험 공용 재료.

`test_standalone_pi_powered_hub`와 `test_standalone_tbb_plan_wiring`이 같은 hub 선언·
config 생성 helper를 쓴다. 저장소 root의 `tests/`는 package가 아니므로 이 module은
`standalone_v2_fixtures`처럼 형제 module 이름으로 import한다. 이름이 `VDETER/tests`
package와 겹치지 않아 두 시험 tree를 함께 수집해도 충돌하지 않는다.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

_REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _REPO not in sys.path:
    sys.path.insert(0, _REPO)
for _entry in (os.path.join(_REPO, "VDETER"), os.path.join(_REPO, "VDETER", "src")):
    if _entry not in sys.path:
        sys.path.insert(0, _entry)

from apps.standalone import installation_manifest, local_config  # noqa: E402
from vdeter.b210_system import host_profiles  # noqa: E402

REPO = Path(_REPO)
HUB = host_profiles.PI_POWERED_HUB_PROFILE
MACHINE_ID = "11112222333344445555666677778888"

HUB_HARDWARE = {
    "schema_version": 2,
    "platform_profile": "pi",
    "hardware_profile": HUB,
    "usb_hub": {
        "asset_id": "TEST-HUB-01",
        "vid_pid": "2109:0817",
        "self_powered": True,
        "self_powered_source": "operator_attested",
        "individual_b210_dc": False,
        "individual_b210_dc_source": "operator_attested",
    },
    "endpoints": {
        "MASS-A": {"serial": "FA00001"},
        "MASS-B": {"serial": "FA00002"},
        "ROC": {"serial": "FA00003"},
    },
    "wiring": {"profile": "C1-C6-STANDARD", "approved": True},
}

ENV_MANIFEST = {
    "manifest_type": "STAGE7_ENVIRONMENT_MANIFEST_V1",
    "uname": "unit-test",
    "usb_devices": "/sys/bus/usb/devices/5-1.2/serial FA00001",
    "numpy_version": "1.26.4",
    "cryptography_version": "50.0.1",
    "uhd_version": "UHD 4.6.0.0",
    "gnuradio_version": "3.10.9.2",
}


def hub_usb_paths():
    return {"MASS-A": "5-1.2", "MASS-B": "5-1.1", "ROC": "5-1.4"}


def generate(tmp, hardware, *, usb_paths=None, machine_id=MACHINE_ID, phase="rr-p0",
             run_mode="RF_OFF_QUALIFICATION", tbb_plan=None, identity_root=None):
    record = installation_manifest.measure(REPO)
    return local_config.generate_run_configs(
        repo_root=REPO, run_root=Path(tmp) / "run", run_id="pi-hub-test",
        rr_phase=phase, hardware=hardware, installation=record,
        installation_verified=True, run_mode=run_mode,
        environment_manifest=dict(ENV_MANIFEST), usb_paths=usb_paths,
        host_machine_id=machine_id,
        tbb_plan=tbb_plan, identity_root=identity_root)


# ---------------------------------------------------------------- run-level helpers

HUB_USB_PATHS = {"MASS-A": "5-1.2", "MASS-B": "5-1.1", "ROC": "5-1.4"}


def _toml_value(value) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    return '"%s"' % value


def write_hub_hardware_toml(path, declaration=None) -> Path:
    """powered-hub hardware.toml (top-level scalars, then tables)."""
    declaration = HUB_HARDWARE if declaration is None else declaration
    lines = ["%s = %s" % (key, _toml_value(value))
             for key, value in declaration.items() if not isinstance(value, dict)]
    for key, value in declaration.items():
        if key == "endpoints":
            for role, body in value.items():
                lines.append('[endpoints."%s"]' % role)
                lines.extend("%s = %s" % (k, _toml_value(v)) for k, v in body.items())
        elif isinstance(value, dict):
            lines.append("[%s]" % key)
            lines.extend("%s = %s" % (k, _toml_value(v)) for k, v in value.items())
    path = Path(path)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def hub_observed(serials=None) -> dict:
    serials = serials or {role: body["serial"] for role, body in HUB_HARDWARE["endpoints"].items()}
    return {role: {"serial": serials[role], "usb_path": HUB_USB_PATHS[role],
                   "speed_mbps": 5000, "speed_class": "super"}
            for role in ("MASS-A", "MASS-B", "ROC")}


def hub_fake_preflight(serials=None):
    """RF 없는 preflight 결과 — 세 B210이 같은 self-powered hub 아래 5000M."""
    observed = hub_observed(serials)

    def preflight():
        return {"pass": True, "failures": [],
                "checks": {"b210": {"pass": True,
                                    "observed_by_role": {k: dict(v) for k, v in observed.items()}}}}
    return preflight


def hub_usb_all(serials=None) -> dict:
    return {info["serial"]: {"usb_path": info["usb_path"], "speed_mbps": info["speed_mbps"]}
            for info in hub_observed(serials).values()}


def hub_topology(serials=None) -> dict:
    """`host_profiles.probe_usb_topology()` 모양의 관측 — 세 B210이 self-powered VIA hub 아래 5000M."""
    devices = {"5-1": {"vid_pid": "2109:0817", "speed_mbps": 5000, "serial": None,
                       "device_class": "09", "product": "USB3.0 Hub", "manufacturer": "test",
                       "maxchild": 4, "devnum": 2, "busnum": 5, "bm_attributes": "e0",
                       "descriptor_self_powered": True, "parent": "usb5", "port": 1}}
    for number, (role, info) in enumerate(sorted(hub_observed(serials).items()), 3):
        devices[info["usb_path"]] = {
            "vid_pid": "2500:0020", "speed_mbps": 5000, "serial": info["serial"],
            "device_class": "ff", "product": "USRP B200", "manufacturer": "test",
            "maxchild": 0, "devnum": number, "busnum": 5, "bm_attributes": "80",
            "descriptor_self_powered": False, "parent": "5-1",
            "port": int(info["usb_path"].rsplit(".", 1)[-1])}
    return {"devices": devices, "roots": {"usb5": {"speed_mbps": 5000, "busnum": 5}},
            "sysfs_root": "fake"}
