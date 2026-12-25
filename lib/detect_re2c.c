#include <detect/detect_re2c.h>
#include <assert.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <stdint.h>

/* Non-NULL sentinel for empty chunks so NULL + 0 and memcpy(dst, NULL, 0) never happen. */
static const unsigned char detect_re2c_empty_chunk[1] = {0};

int
detect_re2c_add_data(struct detect_re2c *ctx, const void *data, size_t siz, bool fin)
{
    assert(ctx->data == NULL || ctx->pos == ctx->data + ctx->siz);

    if (data == NULL) {
        if (siz != 0)
            return (EINVAL);
        data = detect_re2c_empty_chunk;
    }

    if (!ctx->tmp_data_in_use) {
        ctx->pos = data;
        ctx->start = data;
        ctx->marker = NULL;
        ctx->ctxmarker = NULL;
    }
    ctx->data = data;
    ctx->siz = siz;
    ctx->data_copied = 0;
    ctx->fin = fin;

    return (0);
}

/*
 * tmp_data_siz (and data/siz outside tmp mode) only counts real input bytes.
 * When fin is set, yyfill() may append NUL sentinel bytes past tmp_data_siz to
 * let re2c rules match EOF; the lexer can consume some of those sentinels and
 * advance pos/start past tmp_data_siz.  Any pointer beyond real_end points into
 * sentinel padding, not input data, and must be rewound to real_end before
 * computing lengths or pointer offsets.
 */
static inline const unsigned char *
detect_re2c_bound_ptr(const unsigned char *p, const unsigned char *lo, const unsigned char *hi)
{
    if (p == NULL)
        return (NULL);
    if (p < lo)
        return (lo);
    if (p > hi)
        return (hi);
    return (p);
}

static void
detect_re2c_clamp_positions(
    struct detect_re2c *ctx, const unsigned char *buf_start, const unsigned char **end)
{
    const unsigned char *real_end = *end;

    ctx->pos = detect_re2c_bound_ptr(ctx->pos, buf_start, real_end);
    ctx->start = detect_re2c_bound_ptr(ctx->start, buf_start, ctx->pos);
    ctx->marker = detect_re2c_bound_ptr(ctx->marker, buf_start, real_end);
    ctx->ctxmarker = detect_re2c_bound_ptr(ctx->ctxmarker, buf_start, real_end);
}

static bool
detect_re2c_chk_switch_to_data(struct detect_re2c *ctx, const unsigned char **end)
{
    size_t data_since_start;
    const unsigned char *tmp_data_end = *end;
    const unsigned char *data_copied_ptr;

    data_since_start = tmp_data_end - ctx->start;
    if (!ctx->data || ((size_t)ctx->data_copied < data_since_start))
        return (false);

    data_copied_ptr = ctx->data + ctx->data_copied;

    detect_re2c_clamp_positions(ctx, ctx->tmp_data, &tmp_data_end);
    ctx->pos = data_copied_ptr - (tmp_data_end - ctx->pos);
    ctx->start = data_copied_ptr - (tmp_data_end - ctx->start);
    if (ctx->marker != NULL)
        ctx->marker = data_copied_ptr - (tmp_data_end - ctx->marker);
    if (ctx->ctxmarker != NULL)
        ctx->ctxmarker = data_copied_ptr - (tmp_data_end - ctx->ctxmarker);
    ctx->tmp_data_in_use = false;
    ctx->data_copied = 0;
    ctx->tmp_data_siz = 0;
    *end = ctx->data + ctx->siz;

    return (true);
}

int
detect_re2c_prepare_input(struct detect_re2c *ctx, const unsigned char **end, unsigned maxfill)
{
    if (!ctx->tmp_data_in_use) {
        if (ctx->data == NULL) {
            ctx->data = detect_re2c_empty_chunk;
            ctx->pos = ctx->start = ctx->data;
        }
        *end = ctx->data + ctx->siz;
        goto fill;
    }

    *end = ctx->tmp_data + ctx->tmp_data_siz;
    detect_re2c_clamp_positions(ctx, ctx->tmp_data, end);
    detect_re2c_chk_switch_to_data(ctx, end);

fill:
    if (!ctx->yyfill_need && *end == ctx->pos && ctx->fin) {
        /*
         * A special case: we have to finalize the data
         * but have no more characters in the buffer.
         * Require at least one character.
         */
        ctx->yyfill_need = 1;
    }
    if (ctx->yyfill_need && (size_t)(*end - ctx->pos) < (size_t)ctx->yyfill_need)
        return (detect_re2c_yyfill(ctx, end, ctx->yyfill_need, maxfill));
    return (0);
}

static int
detect_re2c_grow_tmp_data(struct detect_re2c *ctx, size_t siz)
{
    size_t new_alloc;
    unsigned char *new_tmp_data;
    size_t pos_off, start_off, marker_off = 0, ctxmarker_off = 0;
    bool has_marker = (ctx->marker != NULL), has_ctxmarker = (ctx->ctxmarker != NULL);

    if (siz <= (size_t)ctx->tmp_data_alloc)
        return (0);
    if (siz > UINT32_MAX)
        return (ENOMEM);

    new_alloc = ctx->tmp_data_alloc > 64 ? ctx->tmp_data_alloc : 64;
    while (siz > new_alloc) {
        if (new_alloc > UINT32_MAX / 2) {
            new_alloc = siz;
            break;
        }
        new_alloc *= 2;
    }

    pos_off = ctx->pos - ctx->tmp_data;
    start_off = ctx->start - ctx->tmp_data;
    if (has_marker)
        marker_off = ctx->marker - ctx->tmp_data;
    if (has_ctxmarker)
        ctxmarker_off = ctx->ctxmarker - ctx->tmp_data;

    if ((new_tmp_data = realloc(ctx->tmp_data, new_alloc)) == NULL)
        return (ENOMEM);

    ctx->tmp_data = new_tmp_data;
    ctx->tmp_data_alloc = (unsigned)new_alloc;
    ctx->pos = new_tmp_data + pos_off;
    ctx->start = new_tmp_data + start_off;
    ctx->marker = has_marker ? (const unsigned char *)(new_tmp_data + marker_off) : NULL;
    ctx->ctxmarker =
        has_ctxmarker ? (const unsigned char *)(new_tmp_data + ctxmarker_off) : NULL;

    return (0);
}

static int
detect_re2c_switch_to_tmp_data(
    struct detect_re2c *ctx, const unsigned char **end, unsigned need, unsigned maxfill)
{
    size_t start_pos_offset, marker_off = 0, ctxmarker_off = 0;
    bool has_marker = (ctx->marker != NULL), has_ctxmarker = (ctx->ctxmarker != NULL);
    const unsigned char *old_start = ctx->start;
    size_t copy_siz, alloc_siz;

    (void)need;
    if (ctx->pos < ctx->start || *end < ctx->pos)
        return (EINVAL);

    start_pos_offset = ctx->pos - ctx->start;
    copy_siz = *end - ctx->start;
    alloc_siz = start_pos_offset + (size_t)maxfill;
    if (alloc_siz < copy_siz)
        alloc_siz = copy_siz;
    if (alloc_siz > UINT32_MAX)
        return (ENOMEM);

    if (has_marker)
        marker_off = ctx->marker - old_start;
    if (has_ctxmarker)
        ctxmarker_off = ctx->ctxmarker - old_start;

    if (ctx->tmp_data == NULL) {
        if ((ctx->tmp_data = malloc(alloc_siz ? alloc_siz : 1)) == NULL)
            return (ENOMEM);
        ctx->tmp_data_alloc = (unsigned)alloc_siz;
    } else {
        if (detect_re2c_grow_tmp_data(ctx, alloc_siz) != 0)
            return (ENOMEM);
    }

    ctx->tmp_data_siz = (unsigned)copy_siz;
    if (copy_siz)
        memcpy(ctx->tmp_data, old_start, copy_siz);
    ctx->start = ctx->tmp_data;
    ctx->pos = ctx->tmp_data + start_pos_offset;
    ctx->marker = has_marker ? (const unsigned char *)(ctx->tmp_data + marker_off) : NULL;
    ctx->ctxmarker =
        has_ctxmarker ? (const unsigned char *)(ctx->tmp_data + ctxmarker_off) : NULL;
    ctx->tmp_data_in_use = true;
    ctx->data = NULL;
    ctx->siz = 0;
    ctx->data_copied = 0;
    *end = ctx->tmp_data + ctx->tmp_data_siz;

    return (EAGAIN);
}

static int
detect_re2c_update_tmp_data(
    struct detect_re2c *ctx, const unsigned char **end, unsigned need, unsigned maxfill)
{
    size_t tmp_data_size, siz;
    size_t shift;

    /* Discard any zero-fill sentinel bytes that yyfill() appended past real data. */
    *end = ctx->tmp_data + ctx->tmp_data_siz;
    detect_re2c_clamp_positions(ctx, ctx->tmp_data, end);

    /* first of all, shift the data to the beginning of the tmp buffer */
    tmp_data_size = *end - ctx->start;
    shift = ctx->start - ctx->tmp_data;
    if (shift) {
        if (tmp_data_size)
            memmove(ctx->tmp_data, ctx->start, tmp_data_size);
        ctx->start = ctx->tmp_data;
        ctx->tmp_data_siz -= (unsigned)shift;
        ctx->pos -= shift;
        if (ctx->marker != NULL)
            ctx->marker -= shift;
        if (ctx->ctxmarker != NULL)
            ctx->ctxmarker -= shift;
        (*end) -= shift;
    }

    /*
     * Make sure that the temporary buffer is of enough size
     * to fill maxfill bytes.
     */
    siz = (size_t)(ctx->pos - ctx->tmp_data) + maxfill;
    if (siz < tmp_data_size)
        siz = tmp_data_size;
    if (detect_re2c_grow_tmp_data(ctx, siz) != 0)
        return (ENOMEM);
    *end = ctx->tmp_data + ctx->tmp_data_siz;

    /*
     * Now, try to copy available bytes from the original buffer into
     * the tmp one.
     */
    if (ctx->data != NULL) {
        size_t avail = ctx->siz - ctx->data_copied;
        size_t have = (size_t)(*end - ctx->pos);

        /*
         * It is possible to (avail == 0) here,
         * when ctx->siz == 0 && ctx->data_copied == 0.
         */
        if (need > have) {
            size_t to_copy = need - have;
            if (avail > to_copy)
                avail = to_copy;
        } else {
            avail = 0;
        }
        if (avail) {
            memcpy((void *)*end, ctx->data + ctx->data_copied, avail);
            (*end) += avail;
            ctx->data_copied += (unsigned)avail;
            ctx->tmp_data_siz += (unsigned)avail;
        }
        if (ctx->data_copied == ctx->siz) {
            ctx->data = NULL;
            ctx->siz = 0;
            ctx->data_copied = 0;
        } else
            detect_re2c_chk_switch_to_data(ctx, end);
    }
    if ((size_t)(*end - ctx->pos) < (size_t)need)
        return (EAGAIN);
    return (0);
}

int
detect_re2c_yyfill(
    struct detect_re2c *ctx, const unsigned char **end, unsigned need, unsigned maxfill)
{
    int rv;

    assert(need <= maxfill);

    if (!ctx->tmp_data_in_use)
        rv = detect_re2c_switch_to_tmp_data(ctx, end, need, maxfill);
    else
        rv = detect_re2c_update_tmp_data(ctx, end, need, maxfill);

    if (rv != EAGAIN) {
        ctx->yyfill_need = 0;
        return (rv);
    }

    if (!ctx->fin) {
        ctx->yyfill_need = need;
        return (EAGAIN);
    } else {
        size_t avail = (size_t)(*end - ctx->pos);
        size_t zero_fill_size = (need > avail) ? need - avail : 0;

        /* zero-fill the requested part of tmp_data buffer */
        if (zero_fill_size)
            memset((void *)*end, 0, zero_fill_size);
        (*end) += zero_fill_size;
        return (0);
    }
}

int
detect_re2c_init(struct detect_re2c *ctx)
{
    memset(ctx, 0, sizeof(*ctx));
    return (0);
}

int
detect_re2c_deinit(struct detect_re2c *ctx)
{
    free(ctx->tmp_data);
    memset(ctx, 0, sizeof(*ctx));
    return (0);
}
