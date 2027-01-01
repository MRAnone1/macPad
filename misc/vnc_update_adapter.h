/* Standalone transaction owner for a separately compiled VNC source prototype.
 * No provider discovery, file input, socket, graphics or admission is supplied.
 */
#ifndef MACWS_VNC_UPDATE_ADAPTER_H
#define MACWS_VNC_UPDATE_ADAPTER_H
#include "vnc_owned_frame.h"

typedef struct MacWSVNCUpdateAdapter MacWSVNCUpdateAdapter;
/* Callback must finish ALL pixel reads and detach ALL client pixel aliases
 * before returning 0 (send failure) or 1 (send success). It must not retain the
 * frame/receipt or longjmp/cancel/exit across the runner. Bound socket operations
 * and cancellation at the caller; this component provides no network deadline.
 */
typedef int (*MacWSVNCSendUpdate)(void *context, const MacWSVNCUpdateLease *frame);

MacWSVNCStatus macws_vnc_adapter_create(MacWSVNCGeometry geometry,
    uint64_t run_token, MacWSVNCUpdateAdapter **output);
MacWSVNCStatus macws_vnc_adapter_publish(MacWSVNCUpdateAdapter *adapter,
    uint64_t run_token, MacWSVNCGeometry geometry, uint64_t sequence,
    const unsigned char *pixels, size_t pixel_bytes);
/* Each call attempts at most 16 deferred releases, then one acquisition.
 * Callback is never invoked on acquire failure. body_success is set to zero
 * before work, then reports exactly the callback result. OK means the callback
 * returned normally and release either completed or remains owned by a bounded
 * persistent slot. A BUSY deferred release never points into client/stack data.
 * The owner must eventually drain; pending slots are never reassigned.
 */
MacWSVNCStatus macws_vnc_adapter_run(MacWSVNCUpdateAdapter *adapter,
    MacWSVNCSendUpdate send, void *context, int *body_success);
/* One finite pass, no retry. BUSY if any call/cleanup remains active. */
MacWSVNCStatus macws_vnc_adapter_drain(MacWSVNCUpdateAdapter *adapter);
/* Externally quiesce ALL callers/callbacks before destruction. Failure preserves
 * the owner, store and receipts. Caller must retain them for later cleanup.
 */
MacWSVNCStatus macws_vnc_adapter_destroy(MacWSVNCUpdateAdapter **owner);
#endif
