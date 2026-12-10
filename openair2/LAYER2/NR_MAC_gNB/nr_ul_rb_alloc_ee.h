/*
 * SPDX-License-Identifier: LicenseRef-CSSL-1.0
 *
 * RU-aware Energy-Efficient (EE) UL rb_alloc policy.
 *
 * UL counterpart to nr_dl_rb_alloc_ee.{c,h}.  nr_ul_ee_scheduler has the
 * standard nr_ul_rb_alloc_fn signature, so it can be installed as the
 * per-cell ul_rb_alloc function pointer in place of the default
 * nr_ul_proportional_fair.
 *
 * Selection reuses the DL MACRLC config field "ee_scheduler_mode":
 *   "pf" (default) — keep nr_ul_proportional_fair, unchanged
 *   "ee"           — install nr_ul_ee_scheduler
 *
 * In ee mode, nr_ul_ee_scheduler defers small, delay-tolerant UL grants so
 * their DCI rides DL-active slots (the paper's DL/UL coupling), and leaves the
 * PRB allocation of granted UEs to nr_ul_proportional_fair.
 */
#ifndef NR_UL_RB_ALLOC_EE_H
#define NR_UL_RB_ALLOC_EE_H

#include "LAYER2/NR_MAC_gNB/nr_mac_gNB.h"

int nr_ul_ee_scheduler(const nr_ul_sched_params_t *params,
                       nr_ul_candidate_t *candidates,
                       int *sched_indices,
                       int n_candidates);

/* The currently-installed UL scheduler's human-readable name. Set by
 * gnb_config.c at startup; mirrors nr_dl_active_scheduler_name. Default: "pf". */
extern const char *nr_ul_active_scheduler_name;

#endif /* NR_UL_RB_ALLOC_EE_H */
