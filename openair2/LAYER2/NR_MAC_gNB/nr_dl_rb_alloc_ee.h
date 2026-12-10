/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 *
 * RU-aware Energy-Efficient (EE) DL rb_alloc policy.
 *
 * nr_dl_ee_scheduler has the standard nr_dl_rb_alloc_fn signature, so it
 * can be installed as the per-cell dl_rb_alloc function pointer in place of
 * the default nr_dl_proportional_fair.
 *
 * Selection is made at startup from the MACRLC config field
 * "ee_scheduler_mode" with valid values:
 *   "pf" (default) — keep nr_dl_proportional_fair, unchanged
 *   "ee"           — install nr_dl_ee_scheduler
 */
#ifndef NR_DL_RB_ALLOC_EE_H
#define NR_DL_RB_ALLOC_EE_H

#include "LAYER2/NR_MAC_gNB/nr_mac_gNB.h"

int nr_dl_ee_scheduler(const nr_dl_sched_params_t *params,
                       nr_dl_candidate_t *candidates,
                       int *sched_indices,
                       int n_candidates);

/* The currently-installed scheduler's human-readable name. Set by
 * gnb_config.c at startup; read by dl_metrics_log() if it wants to
 * tag CSV rows with the active policy. Default: "pf". */
extern const char *nr_dl_active_scheduler_name;

/* Plan-cache query (UL-rides-DL): returns 1/0 if slot (qf,qs) is
 * predicted DL-active under the DL EE plan cached on mac, or -1 if no valid
 * plan / out of horizon / not a DL slot. Defined in nr_dl_rb_alloc_ee.c;
 * called by the UL EE scheduler so a grant can decide to ride a DL-active slot. */
int ee_dl_plan_slot_active(const gNB_MAC_INST *mac, frame_t qf, slot_t qs);

/* Planning-horizon knob (H sweep). ee_set_horizon_patterns(p) sets the EE
 * planning horizon to p TDD patterns (clamped 1..4; 7 DL slots each). Called at
 * startup from gnb_config.c (value read from /tmp/ee_h_patterns) so H can be
 * swept without recompiling. ee_get_horizon_slots() returns the current horizon
 * in DL slots (for logging). */
void ee_set_horizon_patterns(int patterns);
int  ee_get_horizon_slots(void);

#endif /* NR_DL_RB_ALLOC_EE_H */
