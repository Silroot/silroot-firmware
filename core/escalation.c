#include "escalation.h"

#include <string.h>

void sr_esc_init(sr_esc_store_t *s) {
    memset(s, 0, sizeof(*s));
}

sr_held_t *sr_esc_find(sr_esc_store_t *s, const char *request_hash) {
    for (size_t i = 0; i < SR_MAX_PENDING; i++) {
        if (s->entries[i].occupied &&
            memcmp(s->entries[i].request_hash, request_hash, SR_HASH_HEX_LEN) == 0) {
            return &s->entries[i];
        }
    }
    return NULL;
}

sr_status_t sr_esc_add(sr_esc_store_t *s, const char *request_hash,
                       const sr_request_t *req, const char *reason) {
    /* A repeated hash refreshes the existing hold (no extra slot consumed). */
    sr_held_t *existing = sr_esc_find(s, request_hash);
    if (existing) {
        existing->request = *req;
        existing->reason = reason;
        return SR_OK;
    }
    if (s->count >= SR_MAX_PENDING) return SR_ERR_FULL;

    for (size_t i = 0; i < SR_MAX_PENDING; i++) {
        if (!s->entries[i].occupied) {
            s->entries[i].occupied = true;
            memcpy(s->entries[i].request_hash, request_hash, SR_HASH_HEX_LEN);
            s->entries[i].request_hash[SR_HASH_HEX_LEN] = '\0';
            s->entries[i].request = *req;
            s->entries[i].reason = reason;
            s->count++;
            return SR_OK;
        }
    }
    return SR_ERR_FULL; /* unreachable while count is consistent */
}

void sr_esc_remove(sr_esc_store_t *s, const char *request_hash) {
    sr_held_t *e = sr_esc_find(s, request_hash);
    if (e) {
        memset(e, 0, sizeof(*e));
        s->count--;
    }
}
