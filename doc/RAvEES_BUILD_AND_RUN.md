<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# RAvEES: build and run

Building and running is ordinary OAI, plus one config field that selects the scheduler.
The RAvEES files are part of the existing `NR_MAC_gNB` build target, so no extra build
flags are needed.

## 1. Get the code

```bash
git clone https://github.com/wineslab/RAvEES.git
cd RAvEES
git checkout v1.0-infocom2027          # the paper's version
```

## 2. Build

Use the standard OAI build (see OAI's [build documentation](BUILD.md) for dependencies).
DPDK and the O-RAN 7.2 fronthaul library are only needed for a split-7.2 RU; the RF
simulator and USRP targets build without them.

```bash
cd cmake_targets
./build_oai -w <SIMU|USRP> --gNB --ninja
```

## 3. Select the scheduler

In the gNB `.conf`, add the selector to the `MACRLCs` block:

```
MACRLCs = ( {
  # ... your existing MACRLC fields ...
  ee_scheduler_mode = "ee";     # pf | ee
} );
```

Optionally set the planning horizon (TDD patterns, 1 to 4) without recompiling:

```bash
echo 2 > /tmp/ee_h_patterns     # H = 2 patterns; absent => compiled default
```

## 4. Run

Launch `nr-softmodem` with your gNB config as usual:

```bash
cd cmake_targets/ran_build/build
sudo ./nr-softmodem -O <your_gnb>.conf [RF/fronthaul flags for your target]
```

At startup the log confirms the installed scheduler, e.g.
`MACRLC 0: installed EE scheduler (live, DL+UL)`.

## 5. Collect results

The scheduler writes per-slot CSV traces to `/tmp/` (paths are `#define`s at the top of
each file):

- `dl_sched_metrics.csv`, `ul_sched_metrics.csv`: one row per candidate per slot, with the
  decision and the optimization inputs (bits/PRB, demand, delay budget, HoL delay, ...).
- `ee_timing.csv`: per-slot solve time of the RAvEES allocation.
- `ul_ee_live_decision.csv`: the UL deferral decision per candidate.
- `z0_schedule.csv`: which slots were pre-activated by control channels (SSB, SIB, CSI-RS, RA), per TDD pattern.
