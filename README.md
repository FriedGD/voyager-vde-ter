# VOYAGER — VDE-TER Open sYstem for Attack Generation, Evaluation, and Research

## 1. Project Overview

VOYAGER (VDE-TER Open sYstem for Attack Generation, Evaluation, and Research)
is **an experimental testbed** developed by Team Voyager for operating and
evaluating VDE-TER communication between Maritime Autonomous Surface Ships
(MASS) and a Remote Operations Centre (ROC).

The primary goals of the project are **to reproduce VDE-TER behavior in a
controlled environment, identify protocol and implementation vulnerabilities,
and develop evidence-based mitigation and revision proposals.**

The testbed combines protocol software, three-node Ettus B210 RF operation,
normal and adversarial scenarios, repeatable measurements, independent
evidence verification, and a standalone MATLAB simulation environment
(`matlab/`) for evaluating VDE-TER slot-level attacks on IALA G1192 AIS
message authentication.

VOYAGER is designed to:

- Operate end-to-end VDE-TER communication over software and real RF paths
- Reproduce normal behavior and security-relevant failure conditions
- Analyze protocol, implementation, and operational vulnerabilities
- Measure the causes and effects of identified vulnerabilities
- Evaluate mitigation approaches and proposed protocol or operational revisions
- Preserve structured evidence for repeatable and independent analysis

VOYAGER is intended for controlled security research and protocol improvement.
It is **not a production maritime communication system or an external
certification framework.**

## 2. Safety and Ethical Use

### 2.1 Research Environment and Ethical Considerations

Team Voyager conducted the VDE-TER security experiments on a controlled
testbed to evaluate protocol behavior and assess potential mitigations.
For the RF experiments, we used three Ettus B210 radios under our control
to represent two vessels (MASS-A and MASS-B) and a shore station (ROC).

We directed the test scenarios only at these research endpoints. We did
not target vessels in service, operational shore stations, or other live
maritime infrastructure.

### 2.2 Responsible Use

**Keep experiments isolated from live maritime traffic.** Do not direct
test transmissions at vessels in service, operational shore stations, or
other live maritime systems.

- **Confirm authorization.** Use only equipment and systems you own or
  have explicit permission to test. Agree on the scope of the experiment
  with everyone operating the testbed.
- **Contain RF signals.** Prefer software simulation or a properly
  attenuated, cabled setup. Before transmitting over the air, verify that
  the test complies with local spectrum rules and that you have any
  required authorizations.
- **Stop if interference is suspected.** Cease transmission immediately
  if signals reach unintended receivers or could interfere with other
  users. Verify isolation before resuming.

These guidelines describe safe research practices and do not add conditions
to the [license](#8-license).

## 3. Supported Scenarios

### Normal scenarios

| Scenario ID  | Description                                             |
| ------------ | ------------------------------------------------------- |
| `SC-VDE-001` | X.509 certificate transfer with normal and forged cases |
| `SC-VDE-005` | S-421 route-plan exchange                               |
| `SC-VDE-006` | MASS-ROC remote-control procedure                       |

### Security and function-verification scenarios

| Scenario ID                         | Description                                                                                |
| ----------------------------------- | ------------------------------------------------------------------------------------------ |
| `SC-VDE-006-TBB-REPLAY`             | Replays a previously valid TBB A and measures verification, rollback, and policy application |
| `SC-VDE-006-TBB-REPLAY-DEFENSE`     | Checks that Start Time selection rejects rollback by a replayed TBB A and keeps TBB B active |
| `SC-VDE-TBB-START-TIME`            | Checks Start Time selection through TBB B activation; does not execute the replay phase |
| `SC-VDE-006-TYPE0-MAC`              | Baseline/control measurement for the Type 0 MAC attack scenarios                          |
| `SC-VDE-006-TYPE0-MAC-SI1-LIMIT4`   | Transmits a forged Type 0 with selection interval 1 and short-data limit 4, and measures its effect |
| `SC-VDE-006-TYPE0-MAC-SI0-LIMIT0`   | Transmits a forged Type 0 with selection interval 0 and short-data limit 0, and measures its effect |
| `SC-VDE-006-TYPE0-MAC-SI0-LIMIT127` | Transmits a forged Type 0 with selection interval 0 and short-data limit 127, and measures its effect |
| `SC-VDE-006-TYPE0-MAC-SI511-LIMIT4` | Transmits a forged Type 0 with selection interval 511 and short-data limit 4, and measures its effect |
| `SC-VDE-006-TYPE0-AUTH-DEFENSE`     | Checks that MASS-A rejects the unauthenticated SI1-LIMIT4 Type 0 attack without applying its policy |
| `SC-VDE-TYPE0-AUTH`                     | Type 0 authentication: ROC sends one Type 0 with a project-defined Type 1 signature (two packets, frames N/N+1); MASS-A applies the Type 0 policy only after certificate, signature and 60 s freshness checks succeed |

### MATLAB simulation scenarios (AIS message authentication)

In addition to the SDR testbed scenarios above, [`matlab/`](matlab/README.md)
provides a standalone MATLAB simulation (with pre-computed outputs in
`matlab/results/`) modeling IALA G1192 AIS message authentication over VDE-TER:

| Scenario | Link ID | Description |
| --- | --- | --- |
| Selective DC slot jamming (`runScenario1.m`) | Link 11 | Distance sweep under Rician fading (`K = 6 dB`) and fragment jamming (`1`–`3`) without vs. with DC slot randomization defense |
| Forged signature preemption (`runScenario2.m`) | Links 17, 19 | Attacker `RAC+ASC` and `RAC`-only preemption against `asc`/`rac` shore schedules under default lock-in (`first`) vs. authentication-state update defense (`wait`) |

See [matlab/README.md](matlab/README.md) for MATLAB/Python setup, conformance
checks (`checkSigAttack`), and batch reproduction (`runSigAttack`).

## 4. System Architecture

```text
                    Raspberry Pi 5 or Ubuntu host
                              |
                    VOYAGER Coordinator
                              |
          +-------------------+-------------------+
          |                   |                   |
    Endpoint Launcher   Endpoint Launcher   Endpoint Launcher
          |                   |                   |
     MASS-A B210          MASS-B B210           ROC B210
```

Endpoint roles:

- **MASS (Maritime Autonomous Surface Ship):** The ship-side endpoint. It
  exchanges certificates, route information, remote-control messages, status,
  and acknowledgements while executing the vessel-side Link, MAC, and radio
  procedures.
- **ROC (Remote Operations Centre):** The shore-side endpoint. It exchanges
  operational information with the MASS endpoints, sends remote-control
  commands, and receives vessel responses and acknowledgements.
- **MASS-A:** The **victim vessel** in the security scenarios. It receives the
  attack input, applies the resulting protocol or MAC state change, and
  produces the target response observed by the scenario.
- **MASS-B:** The **attacking vessel** in the security scenarios. It transmits the
  replay or Type 0 attack input toward MASS-A.

Main repository areas (the standalone CLI and core protocol package use the
`vdeter` and `VDETER/` identifiers):

```text
bin/vdeter                   Standalone launcher
apps/standalone/             setup, qualify, run, status, results, diagnostics
apps/                        Scenario and workload controllers
VDETER/src/vdeter/           Link, MAC, PHY, radio, and system implementation
VDETER/apps/                 Coordinator and endpoint process entry points
VDETER/tests/, tests/        Protocol, application, and standalone tests
VDETER/tools/, tools/        Verification, evidence, and development tools
matlab/                      Standalone MATLAB simulation for AIS authentication attacks & defenses (with pre-computed results)
identity/, var/              Local identity, runtime state, and run evidence
hardware.toml                Hardware and wiring declaration
```

Experiment outputs in the top-level `results/` directory stay local.

## 5. Setup

### Requirements

- Raspberry Pi 5 or supported Ubuntu host
- Python 3.10 or later
- Three Ettus B210 devices
- Approved USB topology and RF wiring
- GNU Radio and UHD dependencies

### Initial setup

```bash
git clone https://github.com/FriedGD/voyager-vde-ter.git
cd voyager-vde-ter

./bin/vdeter setup
```

If system packages are already installed:

```bash
./bin/vdeter setup --no-apt
```

Setup performs the following actions:

- Creates the local Python environment
- Installs locked Python dependencies
- Creates a root-local signing identity when none exists
- Generates an initial `hardware.toml`
- Measures the installation contents
- Installs the user-level `vdeter` launcher

Replace each `REQUIRED_FILL` in `hardware.toml` with the B210 serial for
that role or the appropriate power supply or hub asset ID. Check the
physical wiring and power connections before approving the declaration.
Keep this file and generated run configurations private. They can contain
device identifiers and the host machine ID.

Review the comments in the generated `hardware.toml` before approving the
configuration. For a powered USB hub, physically verify the hub supply and
each B210's power connection. Record both checks and their sources in the
`[usb_hub]` section as instructed in the file.

After verification, set:

```toml
[wiring]
approved = true
```

`wiring.profile` selects the RF operating profile: `C1-C6-STANDARD` for coaxial
wiring or `OTA-SINGLE-TX-RX-V1` for over-the-air (OTA) operation. Select the
profile in `hardware.toml`. See section 4.1 of the
[standalone guide](apps/standalone/README.md) for profile selection,
wiring, and antenna connections.

If your shell cannot find `vdeter` after setup, follow the setup instructions
to add `~/.local/bin` to your `PATH`. Until then, use `./bin/vdeter` from the
repository root.

Check the deployment state without opening a radio:

```bash
vdeter status
```

## 6. Known Limitations

### 6.1 Platform and Software Dependencies

VOYAGER was developed and tested in a Linux-based research environment.
The Stage 3 B210 hardware verification tools check for the following
versions. These checks are stricter than the general setup requirements.

| Component | Reference Version |
| --- | --- |
| Operating System | Ubuntu 24.04 |
| Python | 3.12.x |
| GNU Radio | 3.10.9.2 |
| GNU Radio APT Package | 3.10.9.2-1.1ubuntu2 |
| UHD APT Package | 4.6.0.0+ds1-5.1ubuntu0.24.04.1 |

Other operating systems or package versions may fail these checks.
Compatibility with other software configurations has not been fully evaluated.

### 6.2 Raspberry Pi-Specific Dependencies

The reference hardware platform is the Raspberry Pi 5. Although VOYAGER
provides partial support for generic Ubuntu hosts, some hardware checks
and session cleanup procedures call the Raspberry Pi utility `vcgencmd`.
On hosts without this utility, an experiment may fail during cleanup even
if the initial hardware checks pass.

### 6.3 Hardware and USB Topology

The RF testbed uses three Ettus USRP B210 devices connected to a single
host. You can assign device serial numbers in `hardware.toml`, but the
implementation expects predefined USB topologies and power supply
configurations. Compatibility with other SDR models, device counts, USB
topologies, and power supply configurations has not been fully evaluated.

## 7. Command Reference

### Help

```bash
vdeter --help
vdeter <command> --help
```

### Setup

| Command                       | Purpose                                                                                                                        |
| ----------------------------- | ------------------------------------------------------------------------------------------------------------------------------ |
| `vdeter setup`                | Prepare system packages, the Python environment, root-local identity, hardware draft, installation manifest, and user launcher |
| `vdeter setup --no-apt`       | Skip package installation and fail if required packages are missing                                                            |
| `vdeter setup --no-launcher`  | Do not install or refresh `~/.local/bin/vdeter`                                                                                |
| `vdeter setup --new-identity` | Replace the root-local identity and invalidate the existing qualification                                                      |
| `vdeter setup --no-progress`  | Print plain status lines without the progress bar                                                                              |

### Status and stored results

These commands are read-only and do not open a B210 or transmit RF.

| Command                   | Purpose                                                                       |
| ------------------------- | ----------------------------------------------------------------------------- |
| `vdeter status`           | Show authority, readiness, qualification, live-session, and RF workload state |
| `vdeter status --json`    | Print the same status report as JSON                                          |
| `vdeter results`          | List recorded runs                                                            |
| `vdeter results <run-id>` | Show the complete stored report for one run                                   |

### Scenario execution

```bash
vdeter run <SCENARIO-ID> [OPTIONS]
```

Exactly one scenario ID must be supplied. The available IDs are listed in
[Supported Scenarios](#3-supported-scenarios).

| Option                        | Purpose                                                                          |
| ----------------------------- | -------------------------------------------------------------------------------- |
| `--case normal\|forged\|both` | Select the certificate case for `SC-VDE-001`                                     |
| `--repeat N`                  | Run one explicitly selected scenario sequentially `N` times in one hardware session; cannot be combined with `--case both` |
| `--run-id ID`                 | Optionally assign a descriptive run ID; if omitted, VOYAGER generates one automatically |
| `--diagnostics`               | Increase evidence instrumentation detail                                         |
| `--json`                      | Print the final run summary as JSON                                              |
| `--no-progress`               | Print plain status lines without the progress bar                                |

Examples:

```bash
vdeter run SC-VDE-006
vdeter run SC-VDE-001 --case both
vdeter run SC-VDE-006-TBB-REPLAY --repeat 20 --json
vdeter run SC-VDE-006-TYPE0-MAC-SI1-LIMIT4 --json
vdeter run SC-VDE-TBB-START-TIME --json
vdeter run SC-VDE-006-TBB-REPLAY-DEFENSE --json
vdeter run SC-VDE-TYPE0-AUTH --json
vdeter run SC-VDE-006-TYPE0-AUTH-DEFENSE --json
```

### Controlled RF diagnostics

Diagnostic runs use a separate authorization and never create or promote a
qualification reference.

| Command                                                          | Purpose                                                                                                                                        |
| ---------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------- |
| `vdeter diag authorize --calibration-reference PATH --plan PATH` | Create an RF-off diagnostic authorization bound to the current installation, hardware declaration, identity, calibration source, and test plan |
| `vdeter diag status`                                             | Show the diagnostic authorization and its ledger                                                                                               |
| `vdeter diag run [SCENARIO-ID ...]`                              | Run an authorized diagnostic session; accepted scenarios are `SC-VDE-001`, `SC-VDE-005`, and `SC-VDE-006`                                      |
| `vdeter diag run --hold-after-ready SECONDS`                     | Keep an RX-only READY session open for the authorized duration                                                                                 |
| `vdeter diag run --diagnostics`                                  | Increase diagnostic evidence detail                                                                                                            |
| `vdeter diag run --json`                                         | Print the diagnostic run summary as JSON                                                                                                       |
| `vdeter diag run --no-progress`                                  | Print plain status lines without the progress bar                                                                                              |

### Exit codes

| Code  | Meaning                                                                        |
| ----- | ------------------------------------------------------------------------------ |
| `0`   | Passed                                                                         |
| `1`   | Executed but failed                                                            |
| `2`   | Refused because configuration, authorization, or required evidence was invalid |
| `5`   | Internal error                                                                 |
| `130` | Interrupted                                                                    |

## 8. License

Copyright (C) 2026 Team Voyager

The original VOYAGER code in this repository is licensed under the
[GNU General Public License, version 3 only](LICENSE) (`GPL-3.0-only`).
You may redistribute and modify it under the terms of that license.
Third-party materials remain subject to their respective licenses.

VOYAGER is distributed without any warranty, including the implied warranties
of merchantability or fitness for a particular purpose. See the [LICENSE](LICENSE)
file for the full terms.
