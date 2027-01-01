#include "vnc_update_adapter.h"
#include <stdatomic.h>
#include <stdlib.h>

enum { SLOT_FREE, SLOT_READING, SLOT_REAPING, SLOT_PENDING };
struct UpdateSlot {
    atomic_uint state;
    MacWSVNCUpdateLease receipt;
};
struct MacWSVNCUpdateAdapter {
    MacWSVNCFrameStore *store;
    struct UpdateSlot slots[MACWS_VNC_MAX_UPDATE_LEASES];
};

MacWSVNCStatus macws_vnc_adapter_create(MacWSVNCGeometry geometry,
    uint64_t run_token, MacWSVNCUpdateAdapter **output) {
    MacWSVNCUpdateAdapter *adapter;
    MacWSVNCStatus status;
    unsigned i;
    if (!output || *output) return MACWS_VNC_INVALID;
    adapter = calloc(1, sizeof(*adapter));
    if (!adapter) return MACWS_VNC_NOMEM;
    for (i = 0; i < MACWS_VNC_MAX_UPDATE_LEASES; ++i)
        atomic_init(&adapter->slots[i].state, SLOT_FREE);
    status = macws_vnc_store_create(geometry, run_token, &adapter->store);
    if (status != MACWS_VNC_OK) { free(adapter); return status; }
    *output = adapter;
    return MACWS_VNC_OK;
}

MacWSVNCStatus macws_vnc_adapter_drain(MacWSVNCUpdateAdapter *adapter) {
    MacWSVNCStatus overall = MACWS_VNC_OK;
    unsigned i;
    if (!adapter) return MACWS_VNC_INVALID;
    for (i = 0; i < MACWS_VNC_MAX_UPDATE_LEASES; ++i) {
        struct UpdateSlot *slot = &adapter->slots[i];
        unsigned state = atomic_load_explicit(&slot->state, memory_order_acquire);
        if (state == SLOT_PENDING) {
            unsigned expected = SLOT_PENDING;
            if (atomic_compare_exchange_strong_explicit(&slot->state, &expected,
                    SLOT_REAPING, memory_order_acq_rel, memory_order_acquire)) {
                MacWSVNCStatus status = macws_vnc_update_end(adapter->store, &slot->receipt);
                atomic_store_explicit(&slot->state,
                    status == MACWS_VNC_OK ? SLOT_FREE : SLOT_PENDING, memory_order_release);
                if (status == MACWS_VNC_OK) continue;
                if (status != MACWS_VNC_BUSY) overall = MACWS_VNC_INVALID;
            }
            state = atomic_load_explicit(&slot->state, memory_order_acquire);
        }
        if (state != SLOT_FREE && overall == MACWS_VNC_OK) overall = MACWS_VNC_BUSY;
    }
    return overall;
}

MacWSVNCStatus macws_vnc_adapter_publish(MacWSVNCUpdateAdapter *adapter,
    uint64_t run_token, MacWSVNCGeometry geometry, uint64_t sequence,
    const unsigned char *pixels, size_t pixel_bytes) {
    if (!adapter) return MACWS_VNC_INVALID;
    if (macws_vnc_adapter_drain(adapter) == MACWS_VNC_INVALID) return MACWS_VNC_INVALID;
    return macws_vnc_store_publish(adapter->store, run_token, geometry, sequence,
        pixels, pixel_bytes);
}

MacWSVNCStatus macws_vnc_adapter_run(MacWSVNCUpdateAdapter *adapter,
    MacWSVNCSendUpdate send, void *context, int *body_success) {
    unsigned i;
    if (!body_success) return MACWS_VNC_INVALID;
    *body_success = 0;
    if (!adapter || !send) return MACWS_VNC_INVALID;
    if (macws_vnc_adapter_drain(adapter) == MACWS_VNC_INVALID) return MACWS_VNC_INVALID;
    for (i = 0; i < MACWS_VNC_MAX_UPDATE_LEASES; ++i) {
        struct UpdateSlot *slot = &adapter->slots[i];
        unsigned expected = SLOT_FREE;
        MacWSVNCStatus status;
        int sent;
        if (!atomic_compare_exchange_strong_explicit(&slot->state, &expected,
                SLOT_READING, memory_order_acq_rel, memory_order_acquire)) continue;
        status = macws_vnc_update_begin(adapter->store, &slot->receipt);
        if (status != MACWS_VNC_OK) {
            atomic_store_explicit(&slot->state, SLOT_FREE, memory_order_release);
            return status;
        }
        sent = send(context, &slot->receipt);
        status = macws_vnc_update_end(adapter->store, &slot->receipt);
        atomic_store_explicit(&slot->state,
            status == MACWS_VNC_OK ? SLOT_FREE : SLOT_PENDING, memory_order_release);
        *body_success = sent == 1;
        if ((status != MACWS_VNC_OK && status != MACWS_VNC_BUSY) ||
            (sent != 0 && sent != 1)) return MACWS_VNC_INVALID;
        return MACWS_VNC_OK;
    }
    return MACWS_VNC_BUSY;
}

MacWSVNCStatus macws_vnc_adapter_destroy(MacWSVNCUpdateAdapter **owner) {
    MacWSVNCUpdateAdapter *adapter;
    MacWSVNCStatus status;
    if (!owner || !*owner) return MACWS_VNC_INVALID;
    adapter = *owner;
    status = macws_vnc_adapter_drain(adapter);
    if (status != MACWS_VNC_OK) return status;
    status = macws_vnc_store_destroy(&adapter->store);
    if (status != MACWS_VNC_OK) return status;
    free(adapter);
    *owner = NULL;
    return MACWS_VNC_OK;
}
