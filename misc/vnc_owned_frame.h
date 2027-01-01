/* Host-tested ownership primitive; not installed or linked into OSXvnc.
 * Caller must establish producer identity and pixel format separately. No file,
 * graphics API, server, hook, format inference or runtime admission is provided.
 */
#ifndef MACWS_VNC_OWNED_FRAME_H
#define MACWS_VNC_OWNED_FRAME_H
#include <stddef.h>
#include <stdint.h>

#define MACWS_VNC_MAX_FRAME_BYTES (64u * 1024u * 1024u)
#define MACWS_VNC_MAX_UPDATE_LEASES 16u

typedef enum {
    MACWS_VNC_OK = 0, MACWS_VNC_INVALID, MACWS_VNC_BUSY,
    MACWS_VNC_EMPTY, MACWS_VNC_STALE, MACWS_VNC_NOMEM,
    MACWS_VNC_EXHAUSTED
} MacWSVNCStatus;
typedef enum {
    MACWS_VNC_FORMAT_UNKNOWN = 0,
    /* Bytes B, G, R, ignored X; declaration by the caller, not attestation. */
    MACWS_VNC_FORMAT_BGRX8888 = 1
} MacWSVNCPixelFormat;
typedef struct {
    uint32_t width, height, stride;
    MacWSVNCPixelFormat format;
} MacWSVNCGeometry;
typedef struct MacWSVNCFrameStore MacWSVNCFrameStore;
typedef struct {
    const unsigned char *pixels;
    size_t pixel_bytes;
    MacWSVNCGeometry geometry;
    uint64_t run_token, publication_sequence;
    /* Opaque release receipt. Do not edit, copy or move an active lease. */
    const MacWSVNCFrameStore *owner;
    uint64_t token;
    unsigned slot;
} MacWSVNCUpdateLease;

/* Fixed geometry per store. Nonzero run_token is supplied metadata, NOT a
 * verified producer identity. The caller must bind a fresh run independently.
 * Output must point to a NULL owner. No pixels exist until first publication.
 */
MacWSVNCStatus macws_vnc_store_create(MacWSVNCGeometry geometry,
    uint64_t run_token, MacWSVNCFrameStore **output);
/* Caller owns stable input bytes throughout this call. Exact geometry/extent,
 * matching run and a positive, even, strictly increasing sequence are required.
 * Active leases refuse BEFORE allocation or reading pixels. Failed publication
 * preserves the prior frame. At most two bounded pixel allocations coexist
 * during replacement. All store locks are nonblocking trylocks, no retries.
 */
MacWSVNCStatus macws_vnc_store_publish(MacWSVNCFrameStore *store,
    uint64_t run_token, MacWSVNCGeometry geometry, uint64_t sequence,
    const unsigned char *pixels, size_t pixel_bytes);
/* Output must be a zero-initialized, inactive receipt. One immutable view for
 * the WHOLE client update: release only after all rectangles/encoders finish.
 * Maximum 16 active receipts; no per-client pixel allocation. Busy publication
 * can drop a newer input; callers must not spin/retry inside the encoder.
 * This primitive has no network deadline or fairness guarantee: integration
 * must bound each client update and finish all reads before releasing it.
 * Each caller-owned receipt must remain at its issued address and must not be
 * accessed concurrently by callers. Copies do not own an additional lease.
 */
MacWSVNCStatus macws_vnc_update_begin(MacWSVNCFrameStore *store,
    MacWSVNCUpdateLease *output);
/* Failure leaves the receipt unchanged. BUSY leaves it live. Retain it for
 * deferred cleanup; never discard it or destroy the store before a successful
 * release. Do not spin here.
 */
MacWSVNCStatus macws_vnc_update_end(MacWSVNCFrameStore *store,
    MacWSVNCUpdateLease *lease);
/* Caller must externally quiesce ALL API calls, not merely pixel readers,
 * before destruction. Active receipts refuse. Success clears the owner.
 * Never access a store or copied receipt after successful destruction.
 */
MacWSVNCStatus macws_vnc_store_destroy(MacWSVNCFrameStore **store);
#endif
