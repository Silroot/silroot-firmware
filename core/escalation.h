/* Bounded pending-escalation store (SECURITY INVARIANT #4).
 *
 * Holds at most SR_MAX_PENDING escalations, keyed by request_hash. When full,
 * sr_esc_add returns SR_ERR_FULL and the caller emits a BUSY response instead
 * of holding a new one — this protects module RAM against host flooding.
 * Fixed storage, no allocation.
 */
#ifndef SILROOT_ESCALATION_H
#define SILROOT_ESCALATION_H

#include "messages.h"

typedef struct {
    bool         occupied;
    char         request_hash[SR_HASH_HEX_LEN + 1];
    sr_request_t request;          /* enough to re-derive the signing payload */
    const char  *reason;           /* static verdict reason text */
} sr_held_t;

typedef struct {
    sr_held_t entries[SR_MAX_PENDING];
    size_t    count;
} sr_esc_store_t;

void sr_esc_init(sr_esc_store_t *s);

/* Hold a new escalation. Returns SR_ERR_FULL when at SR_MAX_PENDING. A repeated
 * hash refreshes the existing slot rather than consuming a new one. */
sr_status_t sr_esc_add(sr_esc_store_t *s, const char *request_hash,
                       const sr_request_t *req, const char *reason);

/* Find a held escalation by hash, or NULL. */
sr_held_t *sr_esc_find(sr_esc_store_t *s, const char *request_hash);

/* Remove a held escalation (no-op if absent). */
void sr_esc_remove(sr_esc_store_t *s, const char *request_hash);

static inline size_t sr_esc_count(const sr_esc_store_t *s) { return s->count; }

#endif /* SILROOT_ESCALATION_H */
