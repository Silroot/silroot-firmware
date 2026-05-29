/* Minimal JSON DOM parser — TEST ONLY, for reading ../silroot-spec vector
 * files. Uses malloc and is deliberately separate from the strict, no-alloc
 * wire parser in core/messages.c (which is the host-facing attack surface).
 */
#ifndef SILROOT_VECJSON_H
#define SILROOT_VECJSON_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef enum { VJ_NULL, VJ_BOOL, VJ_NUM, VJ_STR, VJ_ARR, VJ_OBJ } vj_type;

typedef struct vj_value vj_value;
struct vj_value {
    vj_type type;
    bool    b;          /* VJ_BOOL */
    char   *str;        /* VJ_STR: decoded NUL-terminated; VJ_NUM: raw token */
    size_t  str_len;    /* VJ_STR decoded length */
    int64_t i64;        /* VJ_NUM parsed integer value */
    vj_value **items;   /* VJ_ARR */
    size_t    count;    /* VJ_ARR length */
    char    **keys;     /* VJ_OBJ keys */
    vj_value **vals;    /* VJ_OBJ values */
    size_t    n;        /* VJ_OBJ pair count */
};

/* Parse `len` bytes of JSON; returns NULL on malformed input. Free with vj_free. */
vj_value *vj_parse(const char *text, size_t len);
void      vj_free(vj_value *v);

/* Accessors (return NULL / 0 / false when absent or wrong type). */
vj_value   *vj_get(const vj_value *obj, const char *key);
vj_value   *vj_at(const vj_value *arr, size_t i);
const char *vj_str(const vj_value *v);
int64_t     vj_i64(const vj_value *v);
bool        vj_bool(const vj_value *v);
bool        vj_is(const vj_value *v, vj_type t);

/* Read an entire file into a malloc'd buffer; *len gets the size. NULL on error. */
char *vj_read_file(const char *path, size_t *len);

#endif /* SILROOT_VECJSON_H */
