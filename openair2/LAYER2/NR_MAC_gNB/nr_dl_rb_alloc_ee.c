/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 *
 * RU-aware Energy-Efficient (EE) DL rb_alloc policy.
 *
 * Installed as the per-cell dl_rb_alloc function pointer (in place of the
 * default proportional-fair policy) when the MACRLC config field
 * "ee_scheduler_mode" = "ee" (see gnb_config.c). The entry point
 * nr_dl_ee_scheduler has the standard nr_dl_rb_alloc_fn signature.
 *
 * Objective: minimise RU energy  beta1 * N_PRB + beta2 * N_DL  over a planning
 * horizon of H TDD patterns, subject to every UE meeting its deadline. In
 * brief the policy:
 *   - consolidates demand into as few active DL slots as possible (fewer
 *     N_DL => less beta2 energy);
 *   - defers a UE only while it still meets its deadline, using the head-of-
 *     line headroom  s* = (PDB - HoL) / Tslot  (the hol_delay_us candidate
 *     field);
 *   - pins slots already forced active by config (SSB/SIB1/CSI-RS) so EE never
 *     pays to re-activate them, and lets other UEs free-ride there;
 *   - enumerates the activation set with earliest-n outer pruning (polynomial
 *     in H) so the per-slot solve stays within the slot budget;
 *   - lets a current-slot HARQ retransmission pin its slot active, with new-tx
 *     demand riding it.
 *
 * See the paper (system model and formulation sections) for the full
 * derivation. Per-slot decision traces are written to /tmp (see the CSV path
 * #defines below) for offline validation.
 */

#include "LAYER2/NR_MAC_gNB/mac_proto.h"
#include "LAYER2/NR_MAC_gNB/gNB_scheduler_dlsch_default_policies.h"
#include "LAYER2/NR_MAC_gNB/nr_dl_rb_alloc_ee.h"

#include "common/utils/LOG/log.h"
#include "common/utils/nr/nr_common.h"
#include "common/utils/time_stat.h"
#include "common/openairinterface5g_limits.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>

const char *nr_dl_active_scheduler_name = "pf";

/* 5QI -> priority lookup (TS 23.501 Table 5.7.4-1, "Default priority level").
 * Lower numeric priority = higher urgency. The paper's w_k weights are
 * derived (paper, system model, Eq. weight) as:
 *   w_k = w_base * (pi_max - pi(q_k) + 1) / (pi_max - pi_min + 1)
 * with pi_max=90, pi_min=1. We store pi(q_k) here and compute the
 * normalised weight inline below. */
static const int ee_fiveqi_priority_table[256] = {
  [1]=20, [2]=40, [3]=30, [4]=50,
  [5]=10, [6]=60, [7]=70, [8]=80, [9]=90,
  [65]=7,  [66]=20, [67]=15, [69]=5,  [70]=55,
  [79]=65, [80]=68,
  [82]=19, [83]=22, [84]=24, [85]=21,
};

static inline int ee_priority_from_fiveqi(uint64_t fiveQI)
{
  if (fiveQI < 256 && ee_fiveqi_priority_table[fiveQI] > 0)
    return ee_fiveqi_priority_table[fiveQI];
  return 90; /* default to lowest urgency for unknown 5QI */
}

/* w_k on a unit scale 1..1000: highest urgency (priority level pi=1) maps to
 * ~1000, lowest (pi=90) maps to ~11. (Variables named rho in this file and the
 * CSV column priority_rho hold the paper's 5QI priority level pi(q).) The absolute scale doesn't matter for
 * the greedy ordering — only the relative order does. */
static inline int ee_weight_from_priority(int rho)
{
  return ((90 - rho + 1) * 1000) / 90;
}

/* Per-PRB bit yield at the candidate's current MCS/layers/TDA.
 * Same formula as the bits/PRB column computed in gNB_scheduler_dlsch.c. */
static inline int ee_bits_per_prb(const nr_dl_candidate_t *c)
{
  if (c->alloc_tda_info.nrOfSymbols <= 0 || c->alloc_nrOfLayers <= 0)
    return 0;
  uint8_t  Qm        = nr_get_Qm_dl(c->alloc_mcs, c->mcs_table);
  uint32_t R_x10240  = nr_get_code_rate_dl(c->alloc_mcs, c->mcs_table);
  int re_per_prb     = 12 * c->alloc_tda_info.nrOfSymbols - 12; /* 1 DMRS sym */
  if (re_per_prb <= 0) return 0;
  return (int)((int64_t)re_per_prb * Qm * c->alloc_nrOfLayers * R_x10240 / 10240);
}

/* PRBs needed in one slot to drain this UE's buffer, capped at BWP. */
static inline int ee_n_req(const nr_dl_candidate_t *c, int bits_per_prb)
{
  if (c->pending_bytes == 0) return 0;
  if (bits_per_prb <= 0) {
    /* Unpriced demand — typical during attach before MCS/layers ramp.
     * Return a conservative full-slot worth so the EE algorithm cannot
     * misclassify this UE as "no demand" and defer-forever, which would
     * stall RRC setup, security mode, and PDU establishment messages. */
    int cap = (c->bwp_size > 0) ? c->bwp_size : 106;
    return cap > 106 ? 106 : cap;
  }
  int64_t raw = ((int64_t)c->pending_bytes * 8 + bits_per_prb - 1) / bits_per_prb;
  int cap = (c->bwp_size > 0) ? c->bwp_size : 273;
  return (raw > cap) ? cap : (int)raw;
}

/* 5QI -> Packet Delay Budget (µs).  TS 23.501 Table 5.7.4-1.
 * Kept in sync with the same PDB table in gNB_scheduler_dlsch.c. */
static const int ee_fiveqi_pdb_us_table[256] = {
  [1]=100000, [2]=150000, [3]=50000, [4]=300000,
  [5]=100000, [6]=300000, [7]=10000, [8]=300000, [9]=300000, /* 5QI7 remapped 100ms->10ms: URLLC test surrogate (OAI can't carry GBR 5QI82) */
  [65]=75000, [66]=100000, [67]=100000, [69]=60000, [70]=200000,
  [79]=50000, [80]=10000,
  [82]=10000, [83]=20000, [84]=30000, [85]=5000,
};

static inline int ee_pdb_us_from_fiveqi(uint64_t fiveQI)
{
  if (fiveQI < 256 && ee_fiveqi_pdb_us_table[fiveQI] > 0)
    return ee_fiveqi_pdb_us_table[fiveQI];
  return 300000; /* default eMBB-like for unknown 5QI */
}

/* Deadline slot offset s_k* (paper, system model): how many DL-slot positions from now until
 * the UE's PDB expires. eval_z indexes z by DL slot (only EE_DL_SLOTS_PER_PATTERN of
 * every 10 slots are DL in 7D1S2U), so the deadline must be expressed in DL-slot
 * units, NOT absolute 0.5 ms slots: within wall-time W µs there are
 * W/pattern_us * EE_DL_SLOTS_PER_PATTERN DL slots (pattern = 10 slots * 500 µs =
 * 5000 µs). Using absolute slots (W/500) over-counts by 10/7 ≈ 1.43x, which let EE
 * defer e.g. a 10 ms URLLC flow to ~14 ms. Returns 0 if the deadline is already
 * missed (HoL >= PDB). */
static inline int ee_s_star_slots(const nr_dl_candidate_t *c)
{
  int pdb_us = ee_pdb_us_from_fiveqi(c->fiveQI);
  int hol_us = (int)c->hol_delay_us;
  if (hol_us >= pdb_us) return 1;   /* late -> must serve in the immediate DL slot,
                                       rather than treat as unschedulable */
  /* DL slots within (pdb-hol) µs: (W/5000 µs per pattern) * 7 DL slots/pattern.
   * Literal 7 (= EE_DL_SLOTS_PER_PATTERN, which is #defined later in this file). */
  return (int)(((int64_t)(pdb_us - hol_us) * 7) / 5000);
}

/* ── Per-call workspace for the live algorithm ─────────────────────────
 * Each row holds the scheduler inputs derived for one candidate, plus the
 * index back into the candidates[] array.  We sort THIS workspace by
 * w_k descending — the candidates[] array stays in its original order so
 * sched_indices[] returned to the caller still references the same
 * positions downstream stages expect.
 *
 * Step (b)'s H≥2 outer enumeration will build z over this workspace; the
 * cand_idx field is the only stable identifier needed across patterns. */
typedef struct {
  int cand_idx;          /* position in candidates[] */
  int w_k;               /* EE priority weight (5QI → 1..1000) */
  int s_star_slots;      /* deadline horizon s_k* */
  int bits_per_prb;      /* PHY config -> per-PRB bit yield */
  int n_req;             /* PRBs needed in one slot, capped at BWP */
} ee_input_t;

static int ee_input_cmp_by_w(const void *a, const void *b)
{
  const ee_input_t *ra = (const ee_input_t *)a;
  const ee_input_t *rb = (const ee_input_t *)b;
  if (rb->w_k != ra->w_k) return rb->w_k - ra->w_k;
  return ra->cand_idx - rb->cand_idx;
}

/* Populate the workspace from the candidates[] array.  Returns the
 * actual number of rows filled (capped at MAX_MOBILES_PER_GNB). */
static int compute_ee_inputs(const nr_dl_candidate_t *candidates,
                             int n_candidates,
                             ee_input_t *inputs)
{
  if (n_candidates > MAX_MOBILES_PER_GNB) n_candidates = MAX_MOBILES_PER_GNB;
  for (int i = 0; i < n_candidates; i++) {
    const nr_dl_candidate_t *c = &candidates[i];
    inputs[i].cand_idx     = i;
    inputs[i].bits_per_prb = ee_bits_per_prb(c);
    inputs[i].n_req        = ee_n_req(c, inputs[i].bits_per_prb);
    inputs[i].s_star_slots = ee_s_star_slots(c);
    inputs[i].w_k          = ee_weight_from_priority(ee_priority_from_fiveqi(c->fiveQI));
  }
  return n_candidates;
}

/* ── Per-slot timing log ───────────────────────────────────────────────
 * One row per dl_rb_alloc invocation written to /tmp/ee_timing.csv.
 * Used to measure the per-slot solve time against the slot budget.
 * Flushed in batches of 100 to keep the I/O overhead negligible. */
#define EE_TIMING_CSV_PATH "/tmp/ee_timing.csv"
static FILE *ee_timing_fp = NULL;
static int ee_timing_count = 0;

static inline void ee_timing_log(uint64_t now_us, int frame, int slot,
                                 int n_cands, uint64_t compute_us,
                                 int enum_us, uint32_t z_star,
                                 uint32_t z_pinned, int retx_rbs, int ul_dci)
{
  if (ee_timing_fp == NULL) {
    ee_timing_fp = fopen(EE_TIMING_CSV_PATH, "a");
    if (ee_timing_fp)
      fprintf(ee_timing_fp,
              "timestamp_us,frame,slot,n_candidates,total_us,enum_us,"
              "z_star_hex,z_pinned_hex,retx_rbs,ul_dci\n");
  }
  if (!ee_timing_fp) return;
  fprintf(ee_timing_fp, "%"PRIu64",%d,%d,%d,%"PRIu64",%d,0x%x,0x%x,%d,%d\n",
          now_us, frame, slot, n_cands, compute_us, enum_us,
          z_star, z_pinned, retx_rbs, ul_dci);
  if (++ee_timing_count % 100 == 0) fflush(ee_timing_fp);
}

/* ── Step (b): outer z-enumeration for H≥2 ────────────────────────────
 *
 * Algorithm 1 in the paper: pin Z₀, evaluate the earliest-n candidates
 * z^(n) = Z₀ + {earliest n free DL slots} for n = 0, 1, ..., and keep the
 * cost-minimising n. The residual for each z is the paper's closed-form
 * priority greedy; the cost is β₁·PRBs + β₂·n.
 *
 * Model:
 *   - H_PATTERNS = 2  (configurable via #define / /tmp/ee_h_patterns)
 *   - |D|_DL = 7      (our 7D1S2U deployment)
 *   - z is a horizon-bit mask, bit 0 = "current slot", bit 1 = "next DL slot", ...
 *   - Z₀ cells (SSB/SIB1/CSI-RS) are pinned free; the earliest-n search
 *     (see outer_enumerate_z_with_slot0_cap) runs only over the remaining free bits
 *   - Per-slot capacity: N_PRB_max (full BWP); vrb_map exclusions for FUTURE
 *     slots are not modelled (we can only see the current slot's vrb_map)
 *   - Deadline: a UE's demand can only be served in slots before s_star_slots
 *   - Cost = β₁·total_PRBs_used + β₂·|z|
 *
 * Output: z*[0] tells us whether to fire Phase 3 in THIS slot. */

#define EE_H_PATTERNS              2     /* DEFAULT horizon in patterns */
#define EE_H_PATTERNS_MAX          4     /* z-mask is uint32_t: 4*7=28 bits <= 32 */
#define EE_DL_SLOTS_PER_PATTERN    7
#define EE_HORIZON_SLOTS           (EE_H_PATTERNS * EE_DL_SLOTS_PER_PATTERN)
#define EE_HORIZON_SLOTS_MAX       (EE_H_PATTERNS_MAX * EE_DL_SLOTS_PER_PATTERN)
/* RU power-model coefficients used to cost a candidate activation. These are
 * from an earlier fit of the paper's primary RU (β₁ ≈ 6.2 mW/PRB, β₂ = 135 mW/slot;
 * the paper's table reports the clean-regime fit 7.07 / 151). They do not affect
 * scheduling decisions: deadlines are hard and β₂ is uniform, so the search keeps
 * the minimal feasible n whatever the values (cf. the paper's weight calibration
 * w_k >= β₁ + β₂, under which the optimum serves all deadline-feasible demand).
 * The computed cost is only reported for analysis. */
#define EE_BETA1_INT               6     /* mW/PRB (β₁ ≈ 6.2; truncated) */
#define EE_BETA2_INT               135   /* mW/slot */
#define EE_PRB_PER_SLOT_DEFAULT    106   /* 40 MHz BWP at µ=1 */

/* Runtime planning horizon (in DL slots). Defaults to EE_HORIZON_SLOTS but can be
 * set at startup from /tmp/ee_h_patterns via ee_set_horizon_patterns() so H can be
 * swept (H=2..4) WITHOUT recompiling. All horizon walks/loops below use this; arrays
 * are sized to EE_HORIZON_SLOTS_MAX so a larger H needs no reallocation. Shared by
 * the UL scheduler via ee_dl_plan_slot_active (one consistent horizon both ways). */
static int g_ee_horizon_slots = EE_HORIZON_SLOTS;

void ee_set_horizon_patterns(int patterns)
{
  if (patterns < 1) patterns = 1;
  if (patterns > EE_H_PATTERNS_MAX) patterns = EE_H_PATTERNS_MAX;
  g_ee_horizon_slots = patterns * EE_DL_SLOTS_PER_PATTERN;
}
int ee_get_horizon_slots(void) { return g_ee_horizon_slots; }

/* Z₀ steady-state model: SSB 20ms,
 * SIB1 co-located, CSI-RS 80ms — all in slot 0 of the relevant pattern.
 * In our µ=1 7D1S2U deployment a TDD pattern is 5 ms, so 20 ms = 4
 * patterns.  The pattern is Z₀-active iff (pattern_idx % 4) == 0; CSI-RS
 * (every 16th pattern) is a strict subset, so the SSB cadence covers it. */
#define EE_SSB_PERIOD_PATTERNS     4

static inline int ee_is_z0_slot(int pattern_idx, int sip)
{
  return (sip == 0) && ((pattern_idx % EE_SSB_PERIOD_PATTERNS) == 0);
}

/* Walk the next EE_HORIZON_SLOTS DL slots starting from (frame, slot)
 * and mark which horizon cells are Z₀-pinned (already paid for by SSB
 * /SIB1/CSI-RS). */
static uint32_t build_horizon_z0_mask(int frame, int slot)
{
  /* µ=1: 20 slots per frame = 2 patterns of 10 slots each. */
  int cur_pattern_idx = frame * 2 + (slot / 10);
  int cur_sip         = slot % 10;

  uint32_t pinned = 0;
  int i = 0;
  int p = cur_pattern_idx;
  int s = cur_sip;
  while (i < g_ee_horizon_slots) {
    if (s <= 6) {                          /* DL slot in 7D1S2U */
      if (ee_is_z0_slot(p, s)) pinned |= (1u << i);
      i++;
    }
    s++;
    if (s >= 10) { s = 0; p++; }
  }
  return pinned;
}

/* Plan-cache query (UL-rides-DL): per the DL EE plan cached at
 * (ee_plan_frame, ee_plan_slot) with horizon mask ee_plan_zstar, will slot
 * (qf,qs) be DL-active? Returns 1 (active), 0 (inactive), or -1 if no valid
 * plan, the slot is outside the cached horizon, or it is not a DL slot.
 * Wrap-safe (20 slots/frame at mu=1). Mirrors build_horizon_z0_mask's
 * slot->bit walk so the bit indexing matches z_star exactly. */
int ee_dl_plan_slot_active(const gNB_MAC_INST *mac, frame_t qf, slot_t qs)
{
  if (!mac->ee_plan_valid) return -1;
  int f = (int)mac->ee_plan_frame, s = (int)mac->ee_plan_slot, i = 0;
  while (i < g_ee_horizon_slots) {
    int is_dl = (s % 10) <= 6;
    if (f == (int)qf && s == (int)qs)
      return is_dl ? (int)((mac->ee_plan_zstar >> i) & 1u) : -1;
    if (is_dl) i++;
    s++;
    if (s >= 20) { s = 0; f = (f + 1) % 1024; }
  }
  return -1;
}

/* Inner residual evaluator for a fixed z (the paper's Φ(z) without the β₂|z|
 * term): DL priority-greedy fill (paper, closed-form residual).
 *
 * Returns the LP objective β₁·total_PRBs and writes feasible=1 iff z
 * satisfies all UE deadlines.  Deadline-infeasibility is treated as a
 * HARD constraint (Algorithm 1 prunes such z's before LP eval).
 * We implement that here: if any UE has unsatisfied demand within its
 * s_star, mark infeasible and the caller MUST reject this z — do NOT
 * fold it into the cost as a soft slack penalty, or low-w_k UEs get
 * dropped because dropping is cheaper than activating a slot for them. */
static inline int eval_z(uint32_t z, const ee_input_t *inputs, int n_inputs,
                         int prb_per_slot, int prb_cap_slot0,
                         int *feasible_out)
{
  int total_prbs = 0;
  int feasible   = 1;
  int slot_used[EE_HORIZON_SLOTS_MAX] = {0};

  for (int r = 0; r < n_inputs; r++) {
    int rem = inputs[r].n_req;
    if (rem == 0) continue;
    int horizon = inputs[r].s_star_slots;
    if (horizon > g_ee_horizon_slots) horizon = g_ee_horizon_slots;
    for (int s = 0; s < horizon && rem > 0; s++) {
      if (!(z & (1u << s))) continue;
      int cap = (s == 0) ? prb_cap_slot0 : prb_per_slot;
      int avail = cap - slot_used[s];
      if (avail <= 0) continue;
      int alloc = (rem <= avail) ? rem : avail;
      slot_used[s] += alloc;
      rem -= alloc;
      total_prbs += alloc;
    }
    if (rem > 0) feasible = 0;
  }
  *feasible_out = feasible;
  return EE_BETA1_INT * total_prbs;
}

/* Outer z-enumeration with Z₀ pinning + dominance pruning (paper: earliest-n lemma + free-slot marginal-cost property).
 *
 * z_pinned_mask: bits of horizon cells already activated by SSB/SIB1/CSI-RS.
 *                Those bits are FREE — β₂ is already paid by the control
 *                channel.  We never enumerate over them; we just OR them
 *                into every candidate.
 *
 * Strategy (earliest-n pruning, the paper's "Earliest-n suffices" lemma;
 * the loop variable k below is the paper's activation count n):
 *  1. First evaluate "pinned-only" (no extra activations).  If feasible,
 *     that's optimal — any superset would add β₂ for nothing.  This is
 *     the free-riding case (paper's free-slot marginal-cost property).
 *  2. Otherwise, for k = 1,2,...,n_free add the EARLIEST k free slots
 *     (lowest bit positions) and test ONLY that one candidate per level —
 *     NOT all C(n_free,k) subsets.  Return at the first feasible k.
 *
 * Why one candidate per level is exact: β₂ is uniform, so every feasible z
 * at cardinality k has identical cost (β₁·total_demand + β₂·k); minimising
 * cost ⇒ minimising k.  And under nested pattern-prefix deadlines, with the
 * residual solved by the w_k-priority earliest-fill greedy, the earliest-n
 * slots are Hall-DOMINANT: they are feasible iff ANY k-subset is feasible
 * (earlier slots serve every deadline a later slot does, and the free bits
 * have uniform capacity — slot 0's cap is reduced only when it is pinned,
 * hence not a free bit).  So the first feasible earliest-n is the global
 * optimum. (With hard deadlines this is the paper's stopping rule: the
 * marginal value v_n drops below β₂ once all demand is served.)  This makes the outer search O(n_free) evals ⇒ C_solve polynomial
 * in the horizon (the "raising H won't break compute" guarantee), replacing
 * the previous brute Gosper enumeration of all C(n_free,k) per level.
 *
 * fire_phase3 reads z* & 1u: if the current slot (bit 0) is not pinned and
 * pinned-only is infeasible, it is the earliest free bit ⇒ picked first
 * ("fire now"); if bit 0 is pinned and pinned-only feasible, it is already set.
 *
 * Returns z* = z_active = z_extra | z_pinned_mask.
 * best_cost = β₁·PRBs + β₂·k_extra. */
static uint32_t outer_enumerate_z_with_slot0_cap(const ee_input_t *inputs, int n_inputs,
                                                  int prb_per_slot,
                                                  int prb_cap_slot0,
                                                  uint32_t z_pinned_mask,
                                                  int *best_cost_out, int *enum_count_out)
{
  /* Fallback: if no feasible z is found (demand exceeds horizon capacity),
   * fire this slot — PF-like behaviour rather than starve. */
  uint32_t best_z = z_pinned_mask | 1u;
  int best_cost   = INT_MAX;
  int count       = 0;
  int found_any_feasible = 0;

  /* Build the list of free bit positions (those NOT in z_pinned_mask). */
  int free_bits[EE_HORIZON_SLOTS_MAX];
  int n_free = 0;
  for (int b = 0; b < g_ee_horizon_slots; b++) {
    if (!(z_pinned_mask & (1u << b))) free_bits[n_free++] = b;
  }

  /* k_extra = 0: pinned-only candidate (free-riding only). */
  {
    int feasible;
    int phi = eval_z(z_pinned_mask, inputs, n_inputs, prb_per_slot,
                     prb_cap_slot0, &feasible);
    count++;
    if (feasible) {
      /* Free-riding: pinned slots alone serve all demand → optimal cost is
       * just β₁·served (zero β₂ since pinned bits are free). */
      *best_cost_out  = phi;
      *enum_count_out = count;
      return z_pinned_mask;
    }
  }

  /* k_extra = 1, 2, ..., n_free: add the EARLIEST k free slots and test ONLY
   * that one candidate per level (earliest-n pruning; see the header comment).
   * free_bits[] is ascending, so free_bits[0..k-1] are the earliest k free
   * slots; build z_extra incrementally. Return at the first feasible k — that
   * is the minimal cardinality ⇒ minimal β₂ ⇒ global optimum. */
  uint32_t z_extra = 0;
  for (int k = 1; k <= n_free; k++) {
    z_extra |= (1u << free_bits[k - 1]);         /* add k-th earliest free slot */
    uint32_t z_active = z_extra | z_pinned_mask;

    count++;
    int feasible;
    int phi = eval_z(z_active, inputs, n_inputs, prb_per_slot,
                     prb_cap_slot0, &feasible);
    if (feasible) {
      best_cost          = phi + EE_BETA2_INT * k; /* β₂ only on extra bits */
      best_z             = z_active;
      found_any_feasible = 1;
      break;                                       /* minimal feasible k = optimal */
    }
  }

  (void)found_any_feasible;
  *best_cost_out  = best_cost;
  *enum_count_out = count;
  return best_z;
}

/* ── Full EE decision ──────────────────────────────────────────────────
 * Computes the EE z* activation decision for the current slot WITHOUT
 * mutating any MAC state: derives per-candidate inputs (sorted by w_k),
 * pins Z₀ + current-slot retx + UL-DCI free-ride slots, runs the H≥2 outer
 * enumeration, and applies the unpriced-demand safety override.
 *
 * nr_dl_ee_scheduler executes the allocation gated by .fire_phase3. */
typedef struct {
  ee_input_t inputs[MAX_MOBILES_PER_GNB];  /* sorted by w_k desc */
  int n;                  /* number of input rows */
  uint32_t z_star;        /* chosen activation mask over the horizon */
  uint32_t z_pinned_mask; /* slots forced active (Z₀ ∪ retx ∪ UL-DCI) */
  int prb_cap_slot0;      /* slot-0 PRB capacity after retx debit */
  int retx_rbs_this_slot; /* Σ retx PRBs booked in slot 0 */
  int ul_dci_this_slot;   /* current slot carries a UL grant DCI */
  int fire_phase3;        /* z*[0]: fire new-tx in THIS slot */
  int enum_us;            /* outer-enumeration compute time */
  int newtx_demand_prb;   /* Σ n_req over non-retx pending candidates */
} ee_decision_t;

static void ee_compute_decision(const nr_dl_sched_params_t *params,
                                const nr_dl_candidate_t *candidates,
                                int n_candidates, ee_decision_t *d)
{
  d->n = compute_ee_inputs(candidates, n_candidates, d->inputs);
  qsort(d->inputs, d->n, sizeof(*d->inputs), ee_input_cmp_by_w);

  uint64_t enum_t0 = time_average_now();
  uint32_t z_pinned_mask = build_horizon_z0_mask(params->frame, params->slot);

  int retx_rbs_this_slot = 0, has_retx_this_slot = 0;
  for (int i = 0; i < n_candidates; i++) {
    if (candidates[i].skipped || !candidates[i].is_retx) continue;
    has_retx_this_slot = 1;
    retx_rbs_this_slot += candidates[i].retx_rbSize;
  }
  if (has_retx_this_slot) z_pinned_mask |= 1u;

  /* Free-ride on UL-activated slots (UL scheduler runs before DL). */
  int ul_dci_this_slot = (params->mac->ee_ul_dci_slot == (int)params->slot
                          && params->mac->ee_ul_dci_frame == params->frame);
  if (ul_dci_this_slot) z_pinned_mask |= 1u;

  int prb_cap_slot0 = EE_PRB_PER_SLOT_DEFAULT - retx_rbs_this_slot;
  if (prb_cap_slot0 < 0) prb_cap_slot0 = 0;

  uint32_t z_star = z_pinned_mask | 1u;
  int enum_cost = 0, enum_count = 0, has_phase3_demand = 0, newtx_demand = 0;
  for (int r = 0; r < d->n; r++) {
    int i = d->inputs[r].cand_idx;
    if (!candidates[i].skipped && !candidates[i].is_retx
        && candidates[i].pending_bytes > 0) {
      has_phase3_demand = 1;
      newtx_demand += d->inputs[r].n_req;
    }
  }
  if (has_phase3_demand) {
    z_star = outer_enumerate_z_with_slot0_cap(d->inputs, d->n, EE_PRB_PER_SLOT_DEFAULT,
                                              prb_cap_slot0, z_pinned_mask,
                                              &enum_cost, &enum_count);
  }
  (void)enum_count; (void)enum_cost;

  int has_unpriced_demand = 0;
  for (int r = 0; r < d->n; r++) {
    int i = d->inputs[r].cand_idx;
    if (candidates[i].skipped || candidates[i].is_retx
        || candidates[i].pending_bytes == 0) continue;
    if (ee_bits_per_prb(&candidates[i]) <= 0) { has_unpriced_demand = 1; break; }
  }
  if (has_unpriced_demand) z_star |= 1u;

  /* Deadline safety valve: the outer enumeration can defer a tight-deadline UE up to its
   * s_star, and eval_z only serves an already-late UE via the PF-fallback; under BSR/HoL
   * reporting lag + the 7D1S2U non-DL gap this can let a tight (e.g. 10 ms) UE overshoot its
   * deadline while a co-scheduled relaxed UE rides its own retx. Force the current slot
   * whenever any pending non-retx UE is within 3 DL slots (~2 ms, covers the 7D1S2U non-DL
   * gap) of its deadline; Phase 3 is w_k-ordered so the highest-priority late UE is served
   * first. The 3-DL-slot threshold leaves margin: a tighter 1-slot threshold fires only
   * after the non-DL gap has already pushed the UE late, leaving a residual violation tail. */
  for (int r = 0; r < d->n; r++) {
    int i = d->inputs[r].cand_idx;
    if (candidates[i].skipped || candidates[i].is_retx || candidates[i].pending_bytes == 0)
      continue;
    if (d->inputs[r].s_star_slots <= 3) { z_star |= 1u; break; }
  }

  d->z_star            = z_star;
  d->z_pinned_mask     = z_pinned_mask;
  d->prb_cap_slot0     = prb_cap_slot0;
  d->retx_rbs_this_slot = retx_rbs_this_slot;
  d->ul_dci_this_slot  = ul_dci_this_slot;
  d->fire_phase3       = (z_star & 1u) != 0;
  d->enum_us           = (int)(time_average_now() - enum_t0);
  d->newtx_demand_prb  = newtx_demand;

  /* Plan cache: publish the forward H-horizon activation plan so the
   * UL scheduler can read it next slot to decide UL-rides-DL. z_star is the
   * activation mask over the next EE_HORIZON_SLOTS DL slots from (frame,slot). */
  params->mac->ee_plan_frame = params->frame;
  params->mac->ee_plan_slot  = params->slot;
  params->mac->ee_plan_zstar = z_star;
  params->mac->ee_plan_valid = 1;
}

/* ── Entry points ─────────────────────────────────────────────────── */

/* Live EE scheduler entry point.
 *
 * candidates[] is not sorted in-place; instead a workspace of
 * (cand_idx, w_k, s_star_slots, bits_per_prb, n_req) is sorted by w_k, and the
 * Phase 1/2/3 allocation loops walk the candidates array via inputs[r].cand_idx.
 * The workspace gives the H≥2 outer z-enumeration (step (b)) stable indices into
 * the candidates[] array across all z candidates.
 *
 * Also logs per-call compute time to /tmp/ee_timing.csv for empirical
 * measurement of the per-slot solve time. */
int nr_dl_ee_scheduler(const nr_dl_sched_params_t *params,
                       nr_dl_candidate_t *candidates,
                       int *sched_indices,
                       int n_candidates)
{
  uint64_t t0_us = time_average_now();
  const int min_rbSize = 5;
  int n_scheduled = 0;

  /* Compute the full EE z* decision (Z₀ + retx + UL-DCI pins, H≥2 enumeration,
   * unpriced-demand override) in ee_compute_decision.  candidates[] is not
   * mutated; the allocation loops below walk the sorted inputs[] workspace
   * via inputs[r].cand_idx, gated by fire_phase3 (= z*[0]). */
  ee_decision_t d;
  ee_compute_decision(params, candidates, n_candidates, &d);
  ee_input_t *inputs = d.inputs;
  int n = d.n;
  int fire_phase3 = d.fire_phase3;

  BEAM_iterator(params, b) {
    uint16_t *vrb_map = params->vrb_map[b];

    /* Phase 1: HARQ retx — highest priority, exact PRB count.
     * Always runs, regardless of z*[0]: retx is mandatory. */
    for (int r = 0; r < n; r++) {
      int i = inputs[r].cand_idx;
      if (candidates[i].skipped || candidates[i].alloc_beam_idx != b || !candidates[i].is_retx)
        continue;
      int needed_rbs = candidates[i].retx_rbSize;
      int rbStart, rbSize;
      if (!get_rb_alloc(needed_rbs,
                        candidates[i].bwp_size,
                        candidates[i].bwp_start,
                        candidates[i].bwp_size,
                        vrb_map,
                        candidates[i].alloc_slbitmap,
                        &rbStart,
                        &rbSize))
        continue;
      COMMIT_ALLOC(params, i, &candidates[i], rbStart, needed_rbs, candidates[i].alloc_mcs, sched_indices, n_scheduled);
    }

    /* Phase 2: No-data UEs (TA / beam-switch MAC CE only). Kept identical
     * to PF for live safety. */
    for (int r = 0; r < n; r++) {
      int i = inputs[r].cand_idx;
      if (candidates[i].skipped || candidates[i].alloc_beam_idx != b)
        continue;
      if (candidates[i].is_retx || candidates[i].pending_bytes > 0)
        continue;
      int rbStart, rbSize;
      if (!get_rb_alloc(min_rbSize,
                        candidates[i].bwp_size,
                        candidates[i].bwp_start,
                        candidates[i].bwp_size,
                        vrb_map,
                        candidates[i].alloc_slbitmap,
                        &rbStart,
                        &rbSize))
        continue;
      COMMIT_ALLOC(params, i, &candidates[i], rbStart, min_rbSize, candidates[i].alloc_mcs, sched_indices, n_scheduled);
    }

    /* Phase 3: New data UEs in EE-priority order — TBS-aware sizing
     * via nr_find_nb_rb on the candidate's BWP slice.
     * Gated by z*[0]: H≥2 enumeration decided whether to fire this slot
     * for new-tx work, or defer to a later slot in the horizon. */
    if (!fire_phase3) continue;
    for (int r = 0; r < n; r++) {
      int i = inputs[r].cand_idx;
      if (candidates[i].skipped || candidates[i].alloc_beam_idx != b)
        continue;
      if (candidates[i].is_retx || candidates[i].pending_bytes == 0)
        continue;

      int rbStart;
      int max_rbSize = find_largest_free_block(vrb_map,
                                               candidates[i].alloc_slbitmap,
                                               candidates[i].bwp_start,
                                               candidates[i].bwp_size,
                                               &rbStart);
      if (max_rbSize < min_rbSize)
        continue;

      int mcs = candidates[i].alloc_mcs;
      uint8_t Qm = nr_get_Qm_dl(mcs, candidates[i].mcs_table);
      uint16_t R = nr_get_code_rate_dl(mcs, candidates[i].mcs_table);
      NR_pdsch_dmrs_t dmrs = get_dl_dmrs_params(params->mac->common_channels->ServingCellConfigCommon,
                                                &candidates[i].UE->current_DL_BWP,
                                                &candidates[i].alloc_tda_info,
                                                candidates[i].alloc_nrOfLayers);
      const int oh = 3 * 4 + (candidates[i].UE->UE_sched_ctrl.ta_apply ? 2 : 0);
      uint32_t tbs;
      uint16_t rbSize;
      nr_find_nb_rb(Qm,
                    R,
                    1,
                    candidates[i].alloc_nrOfLayers,
                    candidates[i].alloc_tda_info.nrOfSymbols,
                    dmrs.N_PRB_DMRS * dmrs.N_DMRS_SLOT,
                    candidates[i].pending_bytes + oh,
                    min_rbSize,
                    max_rbSize,
                    &tbs,
                    &rbSize);

      COMMIT_ALLOC(params, i, &candidates[i], rbStart, rbSize, mcs, sched_indices, n_scheduled);
    }
  }

  /* Step (a) timing: log per-call compute µs.  Used in step (b) to
   * measure how H_compute scales with the outer z-enumeration. */
  uint64_t t1_us = time_average_now();
  ee_timing_log(t0_us, params->frame, params->slot, n_candidates,
                t1_us - t0_us, d.enum_us, d.z_star, d.z_pinned_mask,
                d.retx_rbs_this_slot, d.ul_dci_this_slot);

  return n_scheduled;
}
