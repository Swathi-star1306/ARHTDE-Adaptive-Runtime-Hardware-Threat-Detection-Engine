# ARHTDE — Adaptive Runtime Hardware Threat Detection Engine

**A synthesizable, silicon-proven hardware security IP that watches a processor's fetch, memory, and branch activity in real time and autonomously escalates from monitoring to lockdown when it sees an attack signature.**

[![RTL](https://img.shields.io/badge/RTL-Verilog--2012-blue)]()
[![Flow](https://img.shields.io/badge/Flow-RTL--to--GDSII-success)]()
[![Node](https://img.shields.io/badge/Technology-180nm-orange)]()
[![Tools](https://img.shields.io/badge/Tools-Cadence%20Genus%20%7C%20Innovus-informational)]()
[![Sim](https://img.shields.io/badge/Simulation-Icarus%20Verilog-lightgrey)]()
[![License](https://img.shields.io/badge/License-MIT-yellow)]()

---

## Overview

ARHTDE is a **non-intrusive hardware security monitor** designed to sit alongside an embedded CPU (RISC-V/ARM class) in an Industrial IoT SoC. It taps read-only signals already present on the processor — instruction fetch, memory access, and branch/jump — and independently classifies them against programmable security policies, entirely in hardware, with zero modification to the processor RTL.

When it detects suspicious behavior (illegal opcodes, privilege escalation, out-of-bounds memory access, illegal control-flow redirection, or glitch/fault-injection signatures), it accumulates a decaying **threat score**, escalates through a security FSM, raises an NMI-style interrupt, and can force the system into a sticky **LOCKDOWN** state that only software can explicitly acknowledge and clear.

The project was carried through the **complete RTL-to-GDSII ASIC flow**: RTL design → self-checking simulation → Genus synthesis → Innovus floorplan / place / CTS / route → full physical signoff (DRC, LVS-style connectivity, antenna, geometry).

---

## Key Features

- **Real-time, cycle-accurate monitoring** of instruction fetch, memory access, and branch/jump activity
- **Decay-based adaptive threat scoring** — the score ages out over time instead of only accumulating monotonically
- **4-state security FSM**: `NORMAL → WARNING → SECURE → LOCKDOWN`, with a **sticky LOCKDOWN** that cannot be silently exited by waiting out the decay — it requires an explicit software acknowledgment (`sm_ack`)
- **Repeated-jump / glitch signature detection** in the control-flow checker, aimed at fault-injection attacks
- **NMI-style lockdown interrupt** that bypasses the standard IRQ mask register
- **16-entry circular attack log** (timestamp, score, event type, PC, data) for forensic readout
- **Fully programmable policy** via a single APB-like CSR interface — opcode whitelist, memory regions, event weights, and escalation thresholds are all reconfigurable **without resynthesis**
- **Fully synthesizable, standalone IP** — verified end-to-end through physical signoff on a 180 nm standard-cell library

---

## Architecture

```
                     ┌─────────────────────────────────────────────┐
   instr, pc,        │                 arhtde_top                  │
   priv_mode   ─────▶│  ┌─────────────────────┐                    │
   opcode_field       │  │ instruction_monitor │──┐                 │
                     │  └─────────────────────┘  │                 │
   mem_req/we/       │  ┌─────────────────────┐  │                 │
   addr/wdata  ─────▶│  │  memory_firewall    │──┤                 │
                     │  └─────────────────────┘  ├──▶ threat_score_engine ──▶ secure_mode_controller ──▶ secure_mode_o
   branch_taken,      │  ┌─────────────────────┐  │        │                        │              └─▶ lockdown_req_o
   branch_target ────▶│  │ control_flow_checker│──┘        ▼                        ▼
                     │  └─────────────────────┘     attack_logger        interrupt_controller ──▶ irq_o
                     │                                     │                        ▲
   psel/penable/     │  ┌─────────────────────┐            ▼                        │
   pwrite/paddr ─────▶│  │ security_registers  │◀── CSR (APB-like) ──▶ log_rd_data/  sm_ack
   pwdata/prdata      │  └─────────────────────┘                        log_empty/overflow
                     └─────────────────────────────────────────────┘
```

---

## Final Layout

<p align="center">
  <img src="https://github.com/user-attachments/assets/2dce2bd4-1ba5-4b3b-9fc7-56f38e207ab0" alt="Fully routed layout" width="800"><br>
  <img src="https://github.com/user-attachments/assets/442da143-c345-43e5-9441-a84010e6279a" alt="Routed layout, net detail view" width="800">
</p>
<p align="center"><i>Fully placed and routed die (Innovus) — all metal layers, standard-cell rows, and net routing.</i></p>

---

## Physical Design Progression

| Floorplan | End-cap / Well-tap Rings |
|:---:|:---:|
| <img src="https://github.com/user-attachments/assets/54b0c599-45b4-4016-bdb0-9a3c53dc56cc" alt="Specified floorplan" width="380"> | <img src="https://github.com/user-attachments/assets/df1f38bf-e33a-4fd2-88f1-58ae6a38dd74" alt="End-cap and well-tap rings" width="380"> |
| Core/die boundary, aspect ratio 1.0, 70% target utilization | Boundary cells inserted for latch-up prevention |

| Power Ring (Metal 5/6) | Power Stripes |
|:---:|:---:|
| <img src="https://github.com/user-attachments/assets/b4bc4dde-a45f-4ed9-8f8f-ae4b3a0fea65" alt="Power ring, metal 5 and 6" width="380"> | <img src="https://github.com/user-attachments/assets/9c958039-4a3e-4e2c-8d8a-3bf755ffa632" alt="Power stripes" width="380"> |
| VDD/VSS ring around the core | Vertical VDD/VSS stripes for IR-drop control |

---

## Repository Structure

```
arhtde_rtl/
├── rtl/                         Synthesizable RTL (9 modules + shared header)
│   ├── arhtde_defines.vh        Global widths, event codes, FSM states
│   ├── instruction_monitor.v    Illegal opcode + privilege-violation detection
│   ├── memory_firewall.v        Region-based bounds/permission checking
│   ├── control_flow_checker.v   Illegal jump + repeated-jump (glitch) detection
│   ├── threat_score_engine.v    Arbitration, weighting, saturating decay-accumulate
│   ├── attack_logger.v          16-entry circular attack log
│   ├── security_registers.v     APB-like CSR block (config + status)
│   ├── secure_mode_controller.v NORMAL→WARNING→SECURE→LOCKDOWN FSM
│   ├── interrupt_controller.v   IRQ latch/priority, lockdown = NMI
│   └── arhtde_top.v             Top-level integration
├── tb/
│   └── tb_arhtde.v              Self-checking testbench
├── scripts/
│   ├── genus_synth.tcl          Genus synthesis script (180 nm)
│   ├── innovus_pnr.tcl          Innovus floorplan → place → CTS → route → signoff
│   └── arhtde_constraints.sdc   Timing constraints (100 MHz monitor clock)
├── outputs/                     Netlist, DEF, GDSII (generated)
└── reports/                     Area, timing, power, DRC, CTS reports (generated)
```

---

## Register Map (`security_registers`, byte addressing)

| Addr    | Name           | Description                                                    |
|---------|----------------|-----------------------------------------------------------------|
| 0x000   | CTRL           | `[0]` global_enable, `[1]` score_clear (self-clearing)          |
| 0x004   | THR_WARNING    | Warning threshold                                                |
| 0x008   | THR_SECURE     | Secure-mode threshold                                            |
| 0x00C   | THR_LOCKDOWN   | Lockdown threshold                                               |
| 0x010   | WEIGHT_LO      | Event weights 0–3 (8b each)                                     |
| 0x014   | WEIGHT_HI      | Event weights 4–7 (8b each)                                     |
| 0x018   | CODE_BASE      | Valid code-region lower bound                                   |
| 0x01C   | CODE_LIMIT     | Valid code-region upper bound                                   |
| 0x020   | STATUS (RO)    | `{overflow, empty, secure_state[1:0], threat_score}`             |
| 0x024   | LOG_COUNT (RO) | Current log occupancy                                            |
| 0x100+  | REGION[i]      | 0x10-spaced: `+0x0` base, `+0x4` limit, `+0x8 {wr_allow,priv_only,valid}` |
| 0x200+  | OPCODE[i]      | 4-byte spaced legal-opcode whitelist entries (7b each)           |

---

## Build & Simulate (Icarus Verilog)

```bash
iverilog -g2012 -I rtl -o sim.out \
    tb/tb_arhtde.v rtl/instruction_monitor.v rtl/memory_firewall.v \
    rtl/control_flow_checker.v rtl/threat_score_engine.v rtl/attack_logger.v \
    rtl/security_registers.v rtl/secure_mode_controller.v \
    rtl/interrupt_controller.v rtl/arhtde_top.v
vvp sim.out
```

Expected output (illegal instruction → memory OOB → illegal jump → escalation to LOCKDOWN → software-acknowledged recovery):

```
After illegal instr: threat_score=64  secure_mode=0
After mem OOB:        threat_score=128 secure_mode=1
After ctrl-flow attack: threat_score=192 secure_mode=1 lockdown=1
log_empty=1 log_overflow=0
threat_score=320 secure_mode=1 lockdown_req=1 irq=1
After SW ack/clear: threat_score=0 secure_mode=0 lockdown_req=0
```

---

## ASIC Implementation Flow (Cadence Genus + Innovus, 180 nm)

```bash
genus   -files scripts/genus_synth.tcl     # RTL -> gate-level netlist
innovus -files scripts/innovus_pnr.tcl     # floorplan -> place -> CTS -> route -> GDSII
```

**Flow stages:**

| Stage             | Tool             | Notes                                                        |
|-------------------|------------------|---------------------------------------------------------------|
| RTL → Netlist     | Genus            | High-effort generic/map/opt, 100 MHz constraint                |
| Floorplanning     | Innovus          | Core-based, 1.0 aspect ratio, 70% utilization                  |
| Power Planning    | Innovus          | VDD/VSS ring (Metal5/Metal6) + stripes                         |
| Placement         | Innovus          | Standard-cell placement with fixed IO                           |
| Clock Tree Synthesis | Innovus       | BUFX2/BUFX4/BUFX8 buffer list                                   |
| Routing           | Innovus (NanoRoute) | Timing-driven routing                                        |
| Physical Signoff  | Innovus          | Connectivity, geometry, DRC, antenna, power-via verification     |
| GDSII Streamout   | Innovus          | Merged with standard-cell GDS library                           |

### Physical Verification Signoff

| Check                  | Result                                  |
|------------------------|------------------------------------------|
| `verifyConnectivity`   | 0 violations, 0 warnings (5000 nets checked) |
| `verifyGeometry`       | 0 violations (cells, same-net, wiring, antenna) |
| `verify_drc`           | 0 violations across all sub-areas          |
| Antenna check          | 0 violations (5000 nets processed)         |
| Power-via verification | 0 violations, 0 warnings on VDD/VSS         |
| Placement              | 69.4% cell density, 0 unplaced instances    |

> You will need to supply your own 180 nm PDK's `.lib` / `.lef` / `.gds` paths and an `arhtde_mmmc.tcl` (multi-mode/multi-corner setup) before running `innovus_pnr.tcl` — these are PDK-specific and intentionally left as placeholders in the script.

### Signoff Evidence

| Placement Check | Connectivity Check |
|:---:|:---:|
| <img src="https://github.com/user-attachments/assets/2f321e4f-3fcf-4eac-935f-5f0ade2d4282" alt="checkPlace log" width="380"> | <img src="https://github.com/user-attachments/assets/375be7b4-5259-44f7-83f0-246a1f13b51f" alt="verifyConnectivity log" width="380"> |

| DRC | Geometry |
|:---:|:---:|
| <img src="https://github.com/user-attachments/assets/c741dd8f-5804-4b4c-9bda-cb52c4de3dc9" alt="DRC log" width="380"> | <img src="https://github.com/user-attachments/assets/b8d1deae-2d12-4499-8a25-82e90cd4695c" alt="verifyGeometry log" width="380"> |

| Antenna | Power Via |
|:---:|:---:|
| <img src="https://github.com/user-attachments/assets/968c10de-b676-4897-a1ae-d60c838cd852" alt="Antenna check log" width="380"> | <img src="https://github.com/user-attachments/assets/98a75275-ef24-4026-b5d8-1bd3fd46dbf4" alt="Power via check log" width="380"> |

---

## Integration Note

ARHTDE is designed as a **non-intrusive observer**: it taps into existing fetch/PC, memory-access, and branch signals already present on most embedded cores (RISC-V/ARM) and drives only an interrupt plus a `secure_mode`/`lockdown` signal back to the system. **No processor RTL modification is required.**

---

## Roadmap

- [ ] Reserved `EVT_TROJAN_SUSP` event class hook for a future lightweight ML/anomaly-detection front end
- [ ] Multi-core / multi-tap arbitration for SoCs with more than one monitored core
- [ ] Formal property verification (SVA) of the secure-mode FSM and lockdown latch

---

## Author

**Swathi** — VLSI Design | RTL-to-GDSII ASIC Flow | Physical Design
