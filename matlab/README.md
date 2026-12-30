# VOYAGER MATLAB Simulation — AIS Message Authentication Attacks

This directory contains the standalone MATLAB simulation environment used in
VOYAGER to evaluate how VDE-TER slot-based resource allocation and wireless
reception conditions affect upper-layer Automatic Identification System (AIS)
message authentication specified in **IALA G1192 Ed. 1.0** and
**ITU-R M.2092-2**.

## 1. Simulated Scenarios and Countermeasures

All conditions are evaluated over synchronized 1-minute TDMA frames
(2,250 slots/min, 26.67 ms/slot, 90 slots per VDE-TER TDMA frame) with
real ECDSA P-256 / SHA-256 signatures (IEEE P1363 64-byte `r || s`,
deterministic RFC 6979 nonces) computed via Python `cryptography`.

| Group | Scenario | Link ID | Description |
| --- | --- | --- | --- |
| `s1_dist` | Scenario 1: Selective DC Slot Jamming (distance sweep) | Link 11 | Shore sends AIS Type 21 (272 bits) followed by a 3-fragment G1192 Signature Message (624 bits) over a Data Session (`Type 90` → `Type 4` → TDMA 1 DC slots). Sweeps attacker–victim distance (`0.5`–`10.0 km`) under Rician fading (`K = 6 dB`). |
| `s1_def` | Scenario 1: Fragment Jamming & Slot Randomization Defense | Link 11 | Compares jamming fragment 1, 2, or 3 without defense against **DC slot randomization** (placing the 3 fragments randomly across 14 TDMA 1 DC slots). |
| `s2` | Scenario 2: Forged Signature Preemption & State-Update Defense | Links 17, 19 | Shore transmits the Signature Message in a single Type 93 slot (`asc` or random `rac`). Compares attacker `RAC+ASC` (`mix`) and `RAC`-only (`rac`) preemption under default first-signature lock-in (`policy = "first"`) vs. the **authentication-state update** defense (`policy = "wait"`). |

## 2. Requirements

- **MATLAB** (tested with **MATLAB R2026a**; base MATLAB is sufficient, no extra toolboxes required)
- **Python** compatible with your MATLAB release (tested with **Python 3.12**)
- **`cryptography`** Python package (tested with **`cryptography` 50.0.1**)

## 3. Setup

Create a Python environment with `cryptography`:

```bash
python3.12 -m venv ~/voyager-matlab-py
~/voyager-matlab-py/bin/pip install cryptography
```

On Windows PowerShell:

```powershell
py -3.12 -m venv $HOME\voyager-matlab-py
& "$HOME\voyager-matlab-py\Scripts\pip.exe" install cryptography
```

Point MATLAB to that Python interpreter (persisted across MATLAB restarts):

```matlab
% Linux / macOS
pyenv('Version', fullfile(getenv('HOME'), 'voyager-matlab-py', 'bin', 'python'))

% Windows
pyenv('Version', fullfile(getenv('USERPROFILE'), 'voyager-matlab-py', 'Scripts', 'python.exe'))
```

If Python was already loaded in the current MATLAB session or if you edit
`sig_ecdsa.py`, restart MATLAB for the change to take effect.

## 4. Usage

Change into the `matlab/` directory in MATLAB:

```matlab
cd matlab
```

### 4.1 Verify conformance and unit checks

```matlab
checkSigAttack
```

Runs 12 verification checks without overwriting `results/`, checking:

- ITU-R M.2092-2 Fig. 26 upper-leg slot map and 1-minute wraparound
- Free-space link budget and IALA G1192 Table 6 `C/(N0 + I0)` decoding thresholds
- Deterministic ECDSA P-256 against the RFC 6979 A.2.5 test vector
- AIS Type 21 (272 bits) and G1192 Table 15 Signature Message (624 bits) framing
- Receiver state machine (`Unverified` / `Authenticated` / `Authentication failed`, 60 s freshness window)
- Scenario 1 and Scenario 2 hand-calculated slot timelines, attack variants, and defenses

All 12 lines should print `[OK]`.

### 4.2 Run the full experiment sweep

```matlab
[S, T] = runSigAttack();
```

Executes all 23 conditions (`cfg.nRuns = 100` trials per condition, fixed seed
`cfg.seed = 20260930`), displays the summary table, and writes outputs into
`results/`:

- `results/sigattack_summary.csv` — per-condition success rates, Wilson 95% CIs, collision rates, and attack-free baseline checks
- `results/sigattack_runs.csv` — per-trial records across all conditions
- `results/fig_s1_distance.png` — Scenario 1 distance sweep plot
- `results/fig_s1_defense.png` — Scenario 1 DC slot randomization defense plot
- `results/fig_s2.png` — Scenario 2 preemption and state-update defense plot

### 4.3 Plot single-trial slot timelines

```matlab
plotScenarioFlow
```

Generates the slot-level timeline figures in `results/`:

- `results/fig_flow_s1.png` — Scenario 1 (Link 11, AIS slot 40)
- `results/fig_flow_s2.png` — Scenario 2 (Link 17, `asc` slots 40 & 46 and `rac` slot 40)

## 5. Pre-computed Results

Pre-computed outputs from the reference run (`seed = 20260930`, `nRuns = 100`)
are included in `results/` for direct inspection without running MATLAB:

- `results/sigattack_summary.csv`
- `results/sigattack_runs.csv`
- `results/fig_s1_distance.png`
- `results/fig_s1_defense.png`
- `results/fig_s2.png`
- `results/fig_flow_s1.png`
- `results/fig_flow_s2.png`

## 6. File Overview

| File | Role |
| --- | --- |
| `attackConfig.m` | Central simulation parameters (RF link budget, thresholds, TDMA layout, seeds, attack/defense toggles) |
| `attackContext.m` | Initializes shore/attacker ECDSA P-256 key pairs and vessel certificate store |
| `aisType21.m` | Builds the 272-bit AIS Type 21 (Virtual AtoN) bitstring |
| `sigMessage.m` | Encodes IALA G1192 Table 15 Signature Messages and calls `sig_ecdsa.py` for signing/verification |
| `sig_ecdsa.py` | Python wrapper for deterministic ECDSA P-256 / SHA-256 (`r \|\| s`, 64 bytes) via `cryptography` |
| `slotMap.m` | ITU-R M.2092-2 upper-leg slot map (`BBSC`, `RAC`, `ASC`, `DC`, `DSCH`) |
| `nextSlot.m` | Finds the nearest eligible slot of requested channel type(s) |
| `linkBudget.m` | Free-space path loss link budget for shore and attacker transmissions |
| `ricianFade.m` | Per-packet Rician fading gain model |
| `decodeSlot.m` | Multi-signal slot decoding against G1192 Table 6 `C/(N0 + I0)` thresholds |
| `shipReceiver.m` | Vessel-side AIS authentication state machine and 60 s cache/freshness logic (`first` vs. `wait`) |
| `runScenario1.m` | Single-trial execution of Scenario 1 (Link 11 Data Session selective DC slot jamming) |
| `runScenario2.m` | Single-trial execution of Scenario 2 (Links 17/19 Type 93 forged signature preemption) |
| `runSigAttack.m` | Batch runner for all 23 conditions, CSV export, and summary plots |
| `plotScenarioFlow.m` | Single-trial slot timeline plotter (`fig_flow_s1.png`, `fig_flow_s2.png`) |
| `checkSigAttack.m` | Conformance and unit verification suite |
| `results/` | Pre-computed reference CSV summaries and plots |
