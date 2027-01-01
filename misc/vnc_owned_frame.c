#include "vnc_owned_frame.h"
#include <errno.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>

struct MacWSVNCFrameStore {
    pthread_mutex_t mutex;
    MacWSVNCGeometry geometry;
    uint64_t run_token, sequence, next_token;
    size_t pixel_bytes;
    unsigned char *pixels;
    uint64_t leases[MACWS_VNC_MAX_UPDATE_LEASES];
    MacWSVNCUpdateLease *receipts[MACWS_VNC_MAX_UPDATE_LEASES];
    unsigned active;
};

static int geometry_bytes(MacWSVNCGeometry g, size_t *bytes) {
    if (!g.width || g.width > 8192 || !g.height || g.height > 8192 ||
        g.format != MACWS_VNC_FORMAT_BGRX8888 ||
        g.stride < (uint64_t)g.width * 4 || g.stride > 1024u * 1024u ||
        g.stride % 4 || (uint64_t)g.stride * g.height > MACWS_VNC_MAX_FRAME_BYTES)
        return 0;
    *bytes = (size_t)g.stride * g.height;
    return 1;
}

static int same_geometry(MacWSVNCGeometry a, MacWSVNCGeometry b) {
    return a.width == b.width && a.height == b.height &&
        a.stride == b.stride && a.format == b.format;
}

static MacWSVNCStatus lock_store(MacWSVNCFrameStore *store) {
    int status;
    if (!store) return MACWS_VNC_INVALID;
    status = pthread_mutex_trylock(&store->mutex);
    return status == 0 ? MACWS_VNC_OK :
        status == EBUSY ? MACWS_VNC_BUSY : MACWS_VNC_INVALID;
}

MacWSVNCStatus macws_vnc_store_create(MacWSVNCGeometry geometry,
    uint64_t run_token, MacWSVNCFrameStore **output) {
    size_t bytes;
    MacWSVNCFrameStore *store;
    if (!output || *output || !run_token || !geometry_bytes(geometry, &bytes))
        return MACWS_VNC_INVALID;
    store = calloc(1, sizeof(*store));
    if (!store) return MACWS_VNC_NOMEM;
    if (pthread_mutex_init(&store->mutex, NULL)) {
        free(store);
        return MACWS_VNC_INVALID;
    }
    store->geometry = geometry;
    store->pixel_bytes = bytes;
    store->run_token = run_token;
    *output = store;
    return MACWS_VNC_OK;
}

MacWSVNCStatus macws_vnc_store_publish(MacWSVNCFrameStore *store,
    uint64_t run_token, MacWSVNCGeometry geometry, uint64_t sequence,
    const unsigned char *pixels, size_t pixel_bytes) {
    unsigned char *copy;
    MacWSVNCStatus status = lock_store(store);
    if (status != MACWS_VNC_OK) return status;
    if (store->active) { status = MACWS_VNC_BUSY; goto done; }
    if (!pixels || run_token != store->run_token ||
        !same_geometry(geometry, store->geometry) || pixel_bytes != store->pixel_bytes) {
        status = MACWS_VNC_INVALID; goto done;
    }
    if (!sequence || sequence % 2 || sequence <= store->sequence) {
        status = MACWS_VNC_STALE; goto done;
    }
    copy = malloc(pixel_bytes);
    if (!copy) { status = MACWS_VNC_NOMEM; goto done; }
    memcpy(copy, pixels, pixel_bytes);
    free(store->pixels);
    store->pixels = copy;
    store->sequence = sequence;
done:
    pthread_mutex_unlock(&store->mutex);
    return status;
}

MacWSVNCStatus macws_vnc_update_begin(MacWSVNCFrameStore *store,
    MacWSVNCUpdateLease *output) {
    unsigned slot;
    MacWSVNCStatus status;
    if (!output || output->owner || output->token || output->pixels)
        return MACWS_VNC_INVALID;
    status = lock_store(store);
    if (status != MACWS_VNC_OK) return status;
    if (!store->pixels) { status = MACWS_VNC_EMPTY; goto done; }
    if (store->active == MACWS_VNC_MAX_UPDATE_LEASES) {
        status = MACWS_VNC_BUSY; goto done;
    }
    if (store->next_token == UINT64_MAX) { status = MACWS_VNC_EXHAUSTED; goto done; }
    for (slot = 0; slot < MACWS_VNC_MAX_UPDATE_LEASES; ++slot)
        if (!store->leases[slot]) break;
    store->leases[slot] = ++store->next_token;
    store->receipts[slot] = output;
    ++store->active;
    *output = (MacWSVNCUpdateLease){
        .pixels = store->pixels, .pixel_bytes = store->pixel_bytes,
        .geometry = store->geometry, .run_token = store->run_token,
        .publication_sequence = store->sequence, .owner = store,
        .token = store->leases[slot], .slot = slot
    };
done:
    pthread_mutex_unlock(&store->mutex);
    return status;
}

MacWSVNCStatus macws_vnc_update_end(MacWSVNCFrameStore *store,
    MacWSVNCUpdateLease *lease) {
    MacWSVNCStatus status;
    if (!store || !lease || lease->owner != store || !lease->token ||
        lease->slot >= MACWS_VNC_MAX_UPDATE_LEASES) return MACWS_VNC_INVALID;
    status = lock_store(store);
    if (status != MACWS_VNC_OK) return status;
    if (store->leases[lease->slot] != lease->token ||
        store->receipts[lease->slot] != lease) {
        status = MACWS_VNC_INVALID; goto done;
    }
    store->leases[lease->slot] = 0;
    store->receipts[lease->slot] = NULL;
    --store->active;
    memset(lease, 0, sizeof(*lease));
done:
    pthread_mutex_unlock(&store->mutex);
    return status;
}

MacWSVNCStatus macws_vnc_store_destroy(MacWSVNCFrameStore **owner) {
    MacWSVNCFrameStore *store;
    MacWSVNCStatus status;
    if (!owner || !*owner) return MACWS_VNC_INVALID;
    store = *owner;
    status = lock_store(store);
    if (status != MACWS_VNC_OK) return status;
    if (store->active) {
        pthread_mutex_unlock(&store->mutex);
        return MACWS_VNC_BUSY;
    }
    pthread_mutex_unlock(&store->mutex);
    /* External quiescence is required; there can be no racing lock attempt. */
    if (pthread_mutex_destroy(&store->mutex)) return MACWS_VNC_BUSY;
    free(store->pixels);
    free(store);
    *owner = NULL;
    return MACWS_VNC_OK;
}
