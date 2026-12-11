/* SPDX-License-Identifier: GPL-2.0-only */

#include "suricata-common.h"
#include "app-layer-parser.h"
#include "app-layer-ssl.h"
#include "flow.h"
#include "ja4-raw-output.h"

#ifdef HAVE_JA4
/* signatures must match rust/gen/rust-bindings.h (cbindgen output) */
extern bool SCJA4GetRawComponents(
        const struct HandshakeParams *hs, char **ja4_b_raw, char **ja4_c_raw);
extern uint8_t SCQuicTxGetJa4RawComponents(
        const struct QuicTransaction *tx, char **ja4_b_raw, char **ja4_c_raw);
extern void SCJA4FreeRawComponent(char *ptr);
extern void SCJA4RawOutputEnable(void);
#endif

#define JA4_QUIC_TX_SCAN_LIMIT 4096ULL

bool Ja4RawOutputVisitQuicTxs(const Flow *f, Ja4QuicTxVisitor visitor, void *user_data)
{
    if (f == NULL || f->alstate == NULL || f->alproto != ALPROTO_QUIC || visitor == NULL)
        return false;

    AppLayerGetTxIteratorFunc iter_func = AppLayerGetTxIterator(f->proto, f->alproto);
    if (iter_func == NULL)
        return false;

    const uint64_t total_txs = AppLayerParserGetTxCnt(f, f->alstate);
    if (total_txs == 0)
        return false;

    AppLayerGetTxIterState state = { 0 };
    uint64_t tx_id = 0;
    const uint64_t max_steps = MIN(total_txs, (uint64_t)JA4_QUIC_TX_SCAN_LIMIT);
    for (uint64_t step = 0; step < max_steps; step++) {
        AppLayerGetTxIterTuple ires =
                iter_func(f->proto, f->alproto, f->alstate, tx_id, total_txs, &state);
        if (ires.tx_ptr == NULL)
            break;
        if (visitor(ires.tx_ptr, user_data))
            return true;
        if (!ires.has_next || ires.tx_id < tx_id || ires.tx_id == UINT64_MAX)
            break;
        tx_id = ires.tx_id + 1;
    }
    return false;
}

#ifdef HAVE_JA4
typedef struct Ja4RawQuicCtx_ {
    char **ja4_b_raw;
    char **ja4_c_raw;
} Ja4RawQuicCtx;

static bool Ja4RawOutputQuicVisitor(void *tx_ptr, void *user_data)
{
    Ja4RawQuicCtx *ctx = (Ja4RawQuicCtx *)user_data;
    return SCQuicTxGetJa4RawComponents(tx_ptr, ctx->ja4_b_raw, ctx->ja4_c_raw) == 1;
}
#endif

bool Ja4RawOutputGetComponents(const Flow *f, char **ja4_b_raw, char **ja4_c_raw)
{
    if (ja4_b_raw == NULL || ja4_c_raw == NULL)
        return false;
    *ja4_b_raw = NULL;
    *ja4_c_raw = NULL;

#ifdef HAVE_JA4
    if (f == NULL || f->alstate == NULL)
        return false;

    if (f->alproto == ALPROTO_TLS) {
        const SSLState *ssl_state = (const SSLState *)f->alstate;
        return ssl_state->client_connp.hs != NULL &&
               SCJA4GetRawComponents(ssl_state->client_connp.hs, ja4_b_raw, ja4_c_raw);
    }

    if (f->alproto == ALPROTO_QUIC) {
        Ja4RawQuicCtx ctx = { .ja4_b_raw = ja4_b_raw, .ja4_c_raw = ja4_c_raw };
        return Ja4RawOutputVisitQuicTxs(f, Ja4RawOutputQuicVisitor, &ctx);
    }
#else
    (void)f;
#endif
    return false;
}

void Ja4RawOutputFreeComponent(char *ptr)
{
    if (ptr == NULL)
        return;
#ifdef HAVE_JA4
    SCJA4FreeRawComponent(ptr);
#else
    SCFree(ptr);
#endif
}

void Ja4RawOutputEnable(void)
{
#ifdef HAVE_JA4
    SCJA4RawOutputEnable();
#endif
}
