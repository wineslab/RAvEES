/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 *
 * RU-aware Energy-Efficient (EE) UL rb_alloc policy.
 *
 * The uplink counterpart of nr_dl_rb_alloc_ee.c, selected by the same MACRLC
 * "ee_scheduler_mode" field. The entry point nr_ul_ee_scheduler has the
 * nr_ul_rb_alloc_fn signature and drives the MAC with EE decisions:
 * deadline-gated self-consolidation of UL grants.
 *
 * Key mechanism - "UL rides DL": a UL grant's DCI is transmitted in the DCI
 * slot (= PUSCH_slot - K2). If that slot is already DL-active, the grant is
 * free (no extra beta2 cost); otherwise it activates the slot for its PDCCH.
 * The policy reads the DL EE plan (ee_dl_plan_slot_active) to prefer riding
 * DL-active slots, and defers a UL grant only while its deadline headroom
 * allows. The UL EE inputs (PRB demand, delay budget) mirror the DL policy.
 *
 * See the paper (DL/UL coupling and the free-slot marginal-cost property)
 * for the derivation.
 */

#include "LAYER2/NR_MAC_gNB/mac_proto.h"
#include "LAYER2/NR_MAC_gNB/gNB_scheduler_ulsch_default_policies.h"
#include "LAYER2/NR_MAC_gNB/nr_ul_rb_alloc_ee.h"
#include "LAYER2/NR_MAC_gNB/nr_dl_rb_alloc_ee.h"  /* ee_dl_plan_slot_active (UL-rides-DL) */

#include "common/utils/LOG/log.h"
#include "common/utils/nr/nr_common.h"
#include "common/utils/time_stat.h"
#include "common/openairinterface5g_limits.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>

const char *nr_ul_active_scheduler_name = "pf";

/* 5QI -> Packet Delay Budget (µs). TS 23.501 Table 5.7.4-1. Kept in sync
 * with the DL file's ee_fiveqi_pdb_us_table (DL file is source of truth). */
static const int ee_ul_fiveqi_pdb_us_table[256] = {
  [1]=100000, [2]=150000, [3]=50000, [4]=300000,
  [5]=100000, [6]=300000, [7]=10000, [8]=300000, [9]=300000, /* 5QI7 remapped 100ms->10ms: URLLC test surrogate (OAI can't carry GBR 5QI82) */
  [65]=75000, [66]=100000, [67]=100000, [69]=60000, [70]=200000,
  [79]=50000, [80]=10000,
  [82]=10000, [83]=20000, [84]=30000, [85]=5000,
};

static inline int ee_ul_pdb_us_from_fiveqi(uint64_t fiveQI)
{
  if (fiveQI < 256 && ee_ul_fiveqi_pdb_us_table[fiveQI] > 0)
    return ee_ul_fiveqi_pdb_us_table[fiveQI];
  return 300000; /* default eMBB-like for unknown 5QI */
}

/* UL HoL proxy h_k^UL (µs) = now - bsr_arrival_us (the paper's proxy with
 * Delta_safety = 0; deferral is separately capped, see DEFER_MAX_US), read from the gNB-stamped
 * BSR arrival timestamp on the UE's sched_ctrl (set in nr_process_mac_pdu;
 * see nr_mac_gNB.h bsr_arrival_us). Returns -1 when no BSR has been seen yet
 * (bsr_arrival_us == 0) so callers can distinguish "fresh/unknown" from 0. */
static inline int64_t ee_ul_hol_us(const nr_ul_candidate_t *c, uint64_t now_us)
{
  uint64_t bsr_ts = c->UE->UE_sched_ctrl.bsr_arrival_us;
  if (bsr_ts == 0 || bsr_ts > now_us) return -1;
  return (int64_t)(now_us - bsr_ts);
}

/* Per-PRB bit yield at the candidate's current UL MCS/layers/TDA.
 * Mirrors ee_bits_per_prb() in nr_dl_rb_alloc_ee.c but resolves Qm/R via
 * the UL helper update_ul_ue_R_Qm (UL transform-precoding / pusch_Config
 * aware).  Approximates the DMRS overhead as one symbol, matching the DL
 * estimate — this is a relative figure for the deferral decision, not the
 * byte-exact TBS PF computes. */
static inline int ee_ul_bits_per_prb(const nr_ul_candidate_t *c)
{
  if (c->alloc_tda_info.nrOfSymbols <= 0 || c->alloc_nrOfLayers <= 0)
    return 0;
  const NR_UE_UL_BWP_t *bwp = &c->UE->current_UL_BWP;
  uint16_t R_x10240 = 0;
  uint8_t  Qm       = 0;
  update_ul_ue_R_Qm(c->alloc_mcs, bwp->mcs_table, bwp->pusch_Config, &R_x10240, &Qm);
  int re_per_prb = 12 * c->alloc_tda_info.nrOfSymbols - 12; /* ~1 DMRS symbol */
  if (re_per_prb <= 0 || Qm == 0)
    return 0;
  return (int)((int64_t)re_per_prb * Qm * c->alloc_nrOfLayers * R_x10240 / 10240);
}

/* PRBs needed in one slot to drain this UE's UL buffer, capped at BWP. */
static inline int ee_ul_m_req(const nr_ul_candidate_t *c, int bits_per_prb)
{
  if (c->pending_bytes == 0) return 0;
  if (bits_per_prb <= 0) {
    /* Unpriced demand — typical during attach before MCS/rank ramp.
     * Return a conservative full-slot worth so the EE algorithm cannot
     * misclassify this UE as "no demand". */
    int cap = (c->bwp_size > 0) ? c->bwp_size : 106;
    return cap > 106 ? 106 : cap;
  }
  int64_t raw = ((int64_t)c->pending_bytes * 8 + bits_per_prb - 1) / bits_per_prb;
  int cap = (c->bwp_size > 0) ? c->bwp_size : 273;
  return (raw > cap) ? cap : (int)raw;
}

/* ── UL self-consolidation deferral decision ───────────────────────────
 * Defer (skip granting this UL slot for) a NEW-TX UE so its small trickle UL
 * demand consolidates into fewer, fuller grants — reducing distinct UL-DCI slot
 * activations (the β₂ lever). Bounded and URLLC-safe by construction:
 *   - only deferrable eMBB (PDB ≥ 100 ms; URLLC 5QIs 79/80/82-85 are excluded);
 *   - only sub-slot demand (m_req < half BWP) — large demand needs a slot anyway;
 *   - only while the BSR is recent (bsr_age < DEFER_MAX_US). Deferring withholds
 *     PUSCH, so no fresh BSR arrives and bsr_age GROWS each pattern → after
 *     ~DEFER_MAX_US the UE is granted. This SELF-LIMITS the added UL latency to
 *     ~15 ms regardless of PDB (no per-UE counter needed), keeping DL-TCP ACKs
 *     that ride UL grants from stalling.
 * Retx and no-data (TA/SR) UEs are handled by Phase 1/2 and never reach here. */
#define EE_UL_DEFER_PDB_MIN_US   100000  /* only PDB ≥ 100 ms (eMBB) is deferrable */
#define EE_UL_DEFER_MREQ_MAX     53      /* only consolidate sub-half-slot demand */
#define EE_UL_DEFER_AGE_MAX_US   15000   /* defer only while BSR < 15 ms old (latency cap) */

static inline int ee_ul_should_defer(int m_req, int64_t bsr_age_us, int pdb_us)
{
  if (m_req <= 0) return 0;                         /* nothing pending */
  if (pdb_us < EE_UL_DEFER_PDB_MIN_US) return 0;    /* URLLC / tight — grant now */
  if (m_req >= EE_UL_DEFER_MREQ_MAX) return 0;      /* big demand — needs a slot regardless */
  if (bsr_age_us < 0) return 0;                     /* no/unpriced BSR — grant (safe) */
  if (bsr_age_us >= EE_UL_DEFER_AGE_MAX_US) return 0; /* waited long enough — grant now */
  return 1;                                         /* small, deferrable, recent → defer */
}

/* ── Joint UL-rides-DL deferral decision ───────────────────────────
 * A UL grant's DCI is transmitted in its DCI slot (= PUSCH_slot - K2). The DL
 * EE plan (cached forward by nr_dl_ee_scheduler, queried via
 * ee_dl_plan_slot_active) tells us whether that DCI slot will be DL-active:
 *
 *   dl_plan_active == 1 : DCI slot is already DL-active → the UL PDCCH rides it
 *       for FREE (no extra β₂). Never defer — granting now costs nothing and
 *       adds zero latency; deferring would only risk landing on a costly slot.
 *   dl_plan_active == 0 : granting here would ACTIVATE the slot just for this
 *       UL PDCCH (β₂ cost). Defer the small, deferrable eMBB grant: on a later
 *       UL slot it free-rides a DL-active DCI slot, or its BSR ages past the
 *       15 ms cap and we grant anyway (bounded latency).
 *   dl_plan_active == -1: no plan / out of horizon → reactive fallback to the
 *       self-consolidation gate.
 *
 * This is the live realisation of the paper's free-slot marginal-cost property for UL.
 * The free-ride override
 * only changes the decision for grants the self-consolidation gate would have
 * deferred; large/URLLC/aged grants are granted regardless. */
static inline int ee_ul_should_defer_joint(int m_req, int64_t bsr_age_us,
                                           int pdb_us, int dl_plan_active)
{
  if (dl_plan_active == 1) return 0; /* free ride — grant now, never defer */
  return ee_ul_should_defer(m_req, bsr_age_us, pdb_us);
}

/* ── Live decision log ──────────────────────────────────────────────
 * One row per new-tx data UE evaluated by the live EE UL scheduler, recording
 * the cached DL-plan verdict for this DCI slot and the resulting defer decision.
 * It lets us check decision correctness in ee mode (plan==1 ⇒ grant;
 * plan==0/-1 ⇒ self-consolidation gate). Written only in ee mode; cheap (few rows per UL slot). */
#define UL_EE_LIVE_CSV_PATH "/tmp/ul_ee_live_decision.csv"
static FILE *ul_ee_live_fp = NULL;

static void ul_ee_live_open_if_needed(void)
{
  if (ul_ee_live_fp != NULL) return;
  ul_ee_live_fp = fopen(UL_EE_LIVE_CSV_PATH, "a");
  if (ul_ee_live_fp)
    fprintf(ul_ee_live_fp,
            "timestamp_us,dci_frame,dci_slot,rnti,fiveQI,m_req,bsr_age_us,pdb_us,"
            "dl_plan_active,deferred,n_candidates\n");
}

/* ── Entry points ─────────────────────────────────────────────────────── */

/* Live UL EE scheduler (joint UL-rides-DL).
 *
 * Mark deferrable new-tx UEs as skipped so the PF allocator leaves them for a
 * later UL slot — small UL trickle then consolidates into fewer, fuller grants,
 * cutting distinct UL-DCI slot activations (the β₂ lever). The defer decision is
 * PLAN-AWARE: we query the cached DL EE plan for this call's DCI slot via
 * ee_dl_plan_slot_active and pass it to ee_ul_should_defer_joint:
 *   - if the DCI slot is already DL-active the grant rides for free → never
 *     defer (grant now, zero β₂, zero added latency);
 *   - otherwise fall back to the bounded self-consolidation gate, so the
 *     grant is withheld until it free-rides a DL-active slot or ages out (15 ms).
 * The deferral is bounded/URLLC-safe by construction (see ee_ul_should_defer).
 *
 * We reuse nr_ul_proportional_fair for the actual allocation (PHR/TBS/COMMIT) on
 * the survivors rather than re-implement it — lowest risk. At our 1-2 UE,
 * non-contended UL the PF order matches the paper's UL priority greedy (each UE
 * gets its own slot), so we keep PF's order and add only the plan-aware defer
 * gate; an explicit w_k-priority reorder matters only under UL contention
 * (>2 UEs / shared slot). */
int nr_ul_ee_scheduler(const nr_ul_sched_params_t *params,
                       nr_ul_candidate_t *candidates,
                       int *sched_indices,
                       int n_candidates)
{
  const uint64_t now_us = time_average_now();
  /* Is this call's DCI slot DL-active per the cached DL plan?
   * 1 = free ride, 0 = would activate the slot, -1 = no plan / out of horizon.
   * One DCI slot per call, so query once for all candidates. */
  const int dl_plan_active =
      ee_dl_plan_slot_active(params->mac, params->dci_frame, params->dci_slot);

  ul_ee_live_open_if_needed();
  for (int i = 0; i < n_candidates; i++) {
    nr_ul_candidate_t *c = &candidates[i];
    if (c->skipped || c->is_retx || c->sched_inactive) continue; /* new-tx data UEs only */
    int bpp     = ee_ul_bits_per_prb(c);
    int m_req   = ee_ul_m_req(c, bpp);
    int64_t age = ee_ul_hol_us(c, now_us);
    int pdb     = ee_ul_pdb_us_from_fiveqi(c->fiveQI);
    int defer   = ee_ul_should_defer_joint(m_req, age, pdb, dl_plan_active);
    if (defer)
      c->skipped = true; /* defer: not granted this slot; BSR persists -> reconsidered next UL slot */
    if (ul_ee_live_fp)
      fprintf(ul_ee_live_fp, "%"PRIu64",%u,%u,%u,%"PRIu64",%d,%"PRId64",%d,%d,%d,%d\n",
              now_us, params->dci_frame, params->dci_slot, c->rnti, c->fiveQI,
              m_req, age, pdb, dl_plan_active, defer, n_candidates);
  }
  if (ul_ee_live_fp) fflush(ul_ee_live_fp);
  return nr_ul_proportional_fair(params, candidates, sched_indices, n_candidates);
}
