/* Host-only transaction tests. Private inclusion permits deterministic store
 * contention and invalid-release fault injection without production switches. */
#define _POSIX_C_SOURCE 200809L
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "vnc_owned_frame.c"
#include "vnc_update_adapter.c"

#define CHECK(condition) do { if (!(condition)) { \
    fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #condition); abort(); \
} } while (0)
#define STATUS(expression, expected) CHECK((expression) == (expected))

static const MacWSVNCGeometry geometry = {3, 2, 16, MACWS_VNC_FORMAT_BGRX8888};
static const uint64_t run = UINT64_C(0x52554e01);
static unsigned scenarios;

static void done(const char *name) {
    ++scenarios;
    printf("PASS %s\n", name);
}

static void pixels_for(unsigned char pixels[32], uint64_t sequence) {
    size_t i;
    for (i = 0; i < 32; ++i) pixels[i] = (unsigned char)(sequence / 2 + i * 19);
}

static MacWSVNCUpdateAdapter *create(void) {
    MacWSVNCUpdateAdapter *adapter = NULL;
    STATUS(macws_vnc_adapter_create(geometry, run, &adapter), MACWS_VNC_OK);
    CHECK(adapter != NULL);
    return adapter;
}

static void publish(MacWSVNCUpdateAdapter *adapter, uint64_t sequence) {
    unsigned char pixels[32];
    pixels_for(pixels, sequence);
    STATUS(macws_vnc_adapter_publish(adapter, run, geometry, sequence, pixels, 32), MACWS_VNC_OK);
    memset(pixels, 0xee, sizeof(pixels));
}

static void check_frame(const MacWSVNCUpdateLease *frame, uint64_t sequence) {
    unsigned char pixels[32];
    pixels_for(pixels, sequence);
    CHECK(frame->pixel_bytes == 32 && frame->pixels != NULL);
    CHECK(frame->publication_sequence == sequence && frame->run_token == run);
    CHECK(frame->geometry.width == 3 && frame->geometry.height == 2);
    CHECK(frame->geometry.stride == 16 && frame->geometry.format == MACWS_VNC_FORMAT_BGRX8888);
    CHECK(memcmp(frame->pixels, pixels, sizeof(pixels)) == 0);
}

struct FakeClient { const unsigned char *screen, *scaling; };
struct SendContext {
    MacWSVNCUpdateAdapter *adapter;
    struct FakeClient *client;
    uint64_t sequence;
    int result, lock_after, free_client;
    unsigned calls;
};

static int send_update(void *argument, const MacWSVNCUpdateLease *frame) {
    struct SendContext *context = argument;
    unsigned char next[32];
    ++context->calls;
    context->client->screen = context->client->scaling = frame->pixels;
    check_frame(frame, context->sequence);
    /* A producer cannot change pixels while any encoder reads this lease. */
    pixels_for(next, context->sequence + 2);
    STATUS(macws_vnc_adapter_publish(context->adapter, run, geometry,
        context->sequence + 2, next, sizeof(next)), MACWS_VNC_BUSY);
    check_frame(frame, context->sequence);
    context->client->screen = context->client->scaling = NULL;
    if (context->free_client) {
        free(context->client);
        context->client = NULL;
    }
    if (context->lock_after) CHECK(pthread_mutex_lock(&context->adapter->store->mutex) == 0);
    return context->result;
}

static unsigned slots_in(MacWSVNCUpdateAdapter *adapter, unsigned state) {
    unsigned i, count = 0;
    for (i = 0; i < MACWS_VNC_MAX_UPDATE_LEASES; ++i)
        count += atomic_load(&adapter->slots[i].state) == state;
    return count;
}

static void test_empty_and_busy_no_callback(void) {
    MacWSVNCUpdateAdapter *adapter = create();
    struct FakeClient client = {0};
    struct SendContext context = {adapter, &client, 2, 1, 0, 0, 0};
    int sent = 99;
    STATUS(macws_vnc_adapter_run(adapter, send_update, &context, &sent), MACWS_VNC_EMPTY);
    CHECK(sent == 0 && context.calls == 0 && client.screen == NULL && client.scaling == NULL);
    CHECK(slots_in(adapter, SLOT_FREE) == MACWS_VNC_MAX_UPDATE_LEASES);
    publish(adapter, 2);
    CHECK(pthread_mutex_lock(&adapter->store->mutex) == 0);
    sent = 99;
    STATUS(macws_vnc_adapter_run(adapter, send_update, &context, &sent), MACWS_VNC_BUSY);
    CHECK(sent == 0 && context.calls == 0 && client.screen == NULL && client.scaling == NULL);
    CHECK(slots_in(adapter, SLOT_FREE) == MACWS_VNC_MAX_UPDATE_LEASES);
    CHECK(pthread_mutex_unlock(&adapter->store->mutex) == 0);
    STATUS(macws_vnc_adapter_destroy(&adapter), MACWS_VNC_OK);
    done("empty and busy acquisition never invoke callback or attach client aliases");
}

static void test_success_and_failure(void) {
    MacWSVNCUpdateAdapter *adapter = create();
    struct FakeClient client = {0};
    struct SendContext context = {adapter, &client, 2, 1, 0, 0, 0};
    int sent = 99;
    publish(adapter, 2);
    STATUS(macws_vnc_adapter_run(adapter, send_update, &context, &sent), MACWS_VNC_OK);
    CHECK(sent == 1 && context.calls == 1 && !client.screen && !client.scaling);
    CHECK(adapter->store->active == 0 && slots_in(adapter, SLOT_FREE) == 16);
    publish(adapter, 4); context.sequence = 4; context.result = 0;
    STATUS(macws_vnc_adapter_run(adapter, send_update, &context, &sent), MACWS_VNC_OK);
    CHECK(sent == 0 && context.calls == 2 && !client.screen && !client.scaling);
    CHECK(adapter->store->active == 0 && slots_in(adapter, SLOT_FREE) == 16);
    STATUS(macws_vnc_adapter_destroy(&adapter), MACWS_VNC_OK);
    CHECK(adapter == NULL);
    done("success and send failure both detach aliases and release the owned frame");
}

static void test_invalid_callback_result(void) {
    MacWSVNCUpdateAdapter *adapter = create();
    struct FakeClient client = {0};
    struct SendContext context = {adapter, &client, 2, 2, 0, 0, 0};
    int sent = 99;
    publish(adapter, 2);
    STATUS(macws_vnc_adapter_run(adapter, send_update, &context, &sent), MACWS_VNC_INVALID);
    CHECK(sent == 0 && context.calls == 1 && !client.screen && !client.scaling);
    CHECK(adapter->store->active == 0 && slots_in(adapter, SLOT_FREE) == 16);
    context.result = -1; sent = 99;
    STATUS(macws_vnc_adapter_run(adapter, send_update, &context, &sent), MACWS_VNC_INVALID);
    CHECK(sent == 0 && context.calls == 2 && adapter->store->active == 0);
    STATUS(macws_vnc_adapter_destroy(&adapter), MACWS_VNC_OK);
    done("invalid callback results refuse while still completing frame cleanup");
}

static void test_pending_outlives_client(void) {
    MacWSVNCUpdateAdapter *adapter = create(), *same;
    struct SendContext context = {adapter, NULL, 2, 1, 1, 1, 0};
    unsigned i, pending_slot = 16;
    int sent = 99;
    context.client = calloc(1, sizeof(*context.client));
    CHECK(context.client != NULL);
    publish(adapter, 2);
    STATUS(macws_vnc_adapter_run(adapter, send_update, &context, &sent), MACWS_VNC_OK);
    CHECK(sent == 1 && context.client == NULL && context.calls == 1);
    CHECK(adapter->store->active == 1 && slots_in(adapter, SLOT_PENDING) == 1);
    for (i = 0; i < 16; ++i)
        if (atomic_load(&adapter->slots[i].state) == SLOT_PENDING) pending_slot = i;
    CHECK(pending_slot < 16);
    check_frame(&adapter->slots[pending_slot].receipt, 2);
    STATUS(macws_vnc_adapter_drain(adapter), MACWS_VNC_BUSY);
    same = adapter;
    STATUS(macws_vnc_adapter_destroy(&adapter), MACWS_VNC_BUSY);
    CHECK(adapter == same && adapter->store->active == 1);
    CHECK(atomic_load(&adapter->slots[pending_slot].state) == SLOT_PENDING);
    CHECK(pthread_mutex_unlock(&adapter->store->mutex) == 0);
    /* Client memory is already gone. Cleanup uses only the backend receipt. */
    STATUS(macws_vnc_adapter_drain(adapter), MACWS_VNC_OK);
    CHECK(adapter->store->active == 0 && slots_in(adapter, SLOT_FREE) == 16);
    CHECK(adapter->slots[pending_slot].receipt.owner == NULL);
    publish(adapter, 4);
    STATUS(macws_vnc_adapter_destroy(&adapter), MACWS_VNC_OK);
    done("deferred busy release survives freed client and later finite owner cleanup");
}

static void test_pending_pool_bound(void) {
    MacWSVNCUpdateAdapter *adapter = create();
    struct FakeClient client = {0};
    struct SendContext context = {adapter, &client, 2, 1, 0, 0, 0};
    unsigned i;
    int sent = 99;
    publish(adapter, 2);
    /* Private fault injection seeds sixteen persistent receipts; normal run
     * opportunistically drains pending receipts before choosing a free slot. */
    for (i = 0; i < 16; ++i) {
        STATUS(macws_vnc_update_begin(adapter->store, &adapter->slots[i].receipt), MACWS_VNC_OK);
        atomic_store(&adapter->slots[i].state, SLOT_PENDING);
    }
    CHECK(pthread_mutex_lock(&adapter->store->mutex) == 0);
    STATUS(macws_vnc_adapter_run(adapter, send_update, &context, &sent), MACWS_VNC_BUSY);
    CHECK(sent == 0 && context.calls == 0);
    CHECK(slots_in(adapter, SLOT_PENDING) == 16 && adapter->store->active == 16);
    STATUS(macws_vnc_adapter_drain(adapter), MACWS_VNC_BUSY);
    CHECK(slots_in(adapter, SLOT_PENDING) == 16);
    CHECK(pthread_mutex_unlock(&adapter->store->mutex) == 0);
    STATUS(macws_vnc_adapter_drain(adapter), MACWS_VNC_OK);
    CHECK(adapter->store->active == 0 && slots_in(adapter, SLOT_FREE) == 16);
    STATUS(macws_vnc_adapter_run(adapter, send_update, &context, &sent), MACWS_VNC_OK);
    CHECK(sent == 1 && context.calls == 1);
    STATUS(macws_vnc_adapter_destroy(&adapter), MACWS_VNC_OK);
    done("sixteen pending backend slots refuse work until finite cleanup succeeds");
}

static void test_failed_release_preserves_owner(void) {
    MacWSVNCUpdateAdapter *adapter = create(), *same;
    struct UpdateSlot *slot = &adapter->slots[0];
    struct FakeClient client = {0};
    struct SendContext context = {adapter, &client, 2, 1, 0, 0, 0};
    uint64_t token;
    int sent = 99;
    publish(adapter, 2);
    STATUS(macws_vnc_update_begin(adapter->store, &slot->receipt), MACWS_VNC_OK);
    atomic_store(&slot->state, SLOT_PENDING);
    token = slot->receipt.token;
    slot->receipt.token = token + 1; /* An impossible runtime fault, not a feature. */
    STATUS(macws_vnc_adapter_drain(adapter), MACWS_VNC_INVALID);
    CHECK(atomic_load(&slot->state) == SLOT_PENDING && adapter->store->active == 1);
    STATUS(macws_vnc_adapter_run(adapter, send_update, &context, &sent), MACWS_VNC_INVALID);
    CHECK(sent == 0 && context.calls == 0);
    same = adapter;
    STATUS(macws_vnc_adapter_destroy(&adapter), MACWS_VNC_INVALID);
    CHECK(adapter == same && adapter->store->active == 1);
    slot->receipt.token = token;
    STATUS(macws_vnc_adapter_drain(adapter), MACWS_VNC_OK);
    CHECK(adapter->store->active == 0 && slot->receipt.owner == NULL);
    STATUS(macws_vnc_adapter_destroy(&adapter), MACWS_VNC_OK);
    done("failed deferred release preserves receipt store and owner for recovery");
}

struct CallbackGate {
    pthread_mutex_t mutex;
    pthread_cond_t cond;
    unsigned entered;
    int leave;
};
struct Worker {
    MacWSVNCUpdateAdapter *adapter;
    struct CallbackGate *gate;
    MacWSVNCStatus status;
    int sent;
};

static void wait_condition(pthread_cond_t *cond, pthread_mutex_t *mutex) {
    struct timespec deadline;
    CHECK(clock_gettime(CLOCK_REALTIME, &deadline) == 0);
    deadline.tv_sec += 10;
    CHECK(pthread_cond_timedwait(cond, mutex, &deadline) == 0);
}

static int held_callback(void *argument, const MacWSVNCUpdateLease *frame) {
    struct Worker *worker = argument;
    struct FakeClient client = {frame->pixels, frame->pixels};
    check_frame(frame, 2);
    CHECK(pthread_mutex_lock(&worker->gate->mutex) == 0);
    ++worker->gate->entered;
    CHECK(pthread_cond_broadcast(&worker->gate->cond) == 0);
    while (!worker->gate->leave) wait_condition(&worker->gate->cond, &worker->gate->mutex);
    CHECK(pthread_mutex_unlock(&worker->gate->mutex) == 0);
    check_frame(frame, 2);
    client.screen = client.scaling = NULL;
    CHECK(!client.screen && !client.scaling);
    return 1;
}

static void *run_worker(void *argument) {
    struct Worker *worker = argument;
    worker->status = macws_vnc_adapter_run(worker->adapter, held_callback, worker, &worker->sent);
    return NULL;
}

static void test_sixteen_concurrent_callbacks(void) {
    MacWSVNCUpdateAdapter *adapter = create(), *same;
    struct CallbackGate gate = {PTHREAD_MUTEX_INITIALIZER, PTHREAD_COND_INITIALIZER, 0, 0};
    struct Worker workers[16] = {{0}};
    pthread_t threads[16];
    struct FakeClient client = {0};
    struct SendContext context = {adapter, &client, 2, 1, 0, 0, 0};
    unsigned char pixels[32];
    unsigned i;
    int sent = 99;
    publish(adapter, 2); pixels_for(pixels, 4);
    /* Start each reader only after the preceding one has acquired. This
     * deterministically fills all slots without retrying a BUSY encoder call. */
    for (i = 0; i < 16; ++i) {
        workers[i].adapter = adapter; workers[i].gate = &gate;
        CHECK(pthread_create(&threads[i], NULL, run_worker, &workers[i]) == 0);
        CHECK(pthread_mutex_lock(&gate.mutex) == 0);
        while (gate.entered < i + 1) wait_condition(&gate.cond, &gate.mutex);
        CHECK(pthread_mutex_unlock(&gate.mutex) == 0);
    }
    CHECK(slots_in(adapter, SLOT_READING) == 16 && adapter->store->active == 16);
    STATUS(macws_vnc_adapter_run(adapter, send_update, &context, &sent), MACWS_VNC_BUSY);
    CHECK(sent == 0 && context.calls == 0);
    STATUS(macws_vnc_adapter_publish(adapter, run, geometry, 4, pixels, 32), MACWS_VNC_BUSY);
    STATUS(macws_vnc_adapter_drain(adapter), MACWS_VNC_BUSY);
    same = adapter;
    /* A deliberate refusal check; actual destruction requires quiescence. */
    STATUS(macws_vnc_adapter_destroy(&adapter), MACWS_VNC_BUSY);
    CHECK(adapter == same);
    CHECK(pthread_mutex_lock(&gate.mutex) == 0);
    gate.leave = 1;
    CHECK(pthread_cond_broadcast(&gate.cond) == 0);
    CHECK(pthread_mutex_unlock(&gate.mutex) == 0);
    for (i = 0; i < 16; ++i) {
        CHECK(pthread_join(threads[i], NULL) == 0);
        CHECK(workers[i].status == MACWS_VNC_OK && workers[i].sent == 1);
    }
    STATUS(macws_vnc_adapter_drain(adapter), MACWS_VNC_OK);
    CHECK(adapter->store->active == 0 && slots_in(adapter, SLOT_FREE) == 16);
    publish(adapter, 4);
    STATUS(macws_vnc_adapter_destroy(&adapter), MACWS_VNC_OK);
    CHECK(pthread_cond_destroy(&gate.cond) == 0);
    CHECK(pthread_mutex_destroy(&gate.mutex) == 0);
    done("sixteen concurrent callbacks retain one immutable frame and bound capacity");
}

static void test_invalid_api(void) {
    MacWSVNCUpdateAdapter *adapter = NULL, *same;
    struct FakeClient client = {0};
    struct SendContext context = {NULL, &client, 2, 1, 0, 0, 0};
    MacWSVNCGeometry bad = geometry;
    int sent = 99;
    bad.format = MACWS_VNC_FORMAT_UNKNOWN;
    STATUS(macws_vnc_adapter_create(bad, run, &adapter), MACWS_VNC_INVALID);
    CHECK(adapter == NULL);
    STATUS(macws_vnc_adapter_create(geometry, run, NULL), MACWS_VNC_INVALID);
    STATUS(macws_vnc_adapter_create(geometry, 0, &adapter), MACWS_VNC_INVALID);
    adapter = create(); same = adapter;
    STATUS(macws_vnc_adapter_create(geometry, run, &adapter), MACWS_VNC_INVALID);
    CHECK(adapter == same);
    STATUS(macws_vnc_adapter_run(NULL, send_update, &context, &sent), MACWS_VNC_INVALID);
    CHECK(sent == 0 && context.calls == 0);
    sent = 99;
    STATUS(macws_vnc_adapter_run(adapter, NULL, &context, &sent), MACWS_VNC_INVALID);
    CHECK(sent == 0 && context.calls == 0);
    STATUS(macws_vnc_adapter_run(adapter, send_update, &context, NULL), MACWS_VNC_INVALID);
    STATUS(macws_vnc_adapter_publish(NULL, run, geometry, 2, NULL, 0), MACWS_VNC_INVALID);
    STATUS(macws_vnc_adapter_drain(NULL), MACWS_VNC_INVALID);
    STATUS(macws_vnc_adapter_destroy(NULL), MACWS_VNC_INVALID);
    STATUS(macws_vnc_adapter_destroy(&adapter), MACWS_VNC_OK);
    STATUS(macws_vnc_adapter_destroy(&adapter), MACWS_VNC_INVALID);
    done("invalid owner format run callback and output parameters refuse");
}

int main(void) {
    test_empty_and_busy_no_callback();
    test_success_and_failure();
    test_invalid_callback_result();
    test_pending_outlives_client();
    test_pending_pool_bound();
    test_failed_release_preserves_owner();
    test_sixteen_concurrent_callbacks();
    test_invalid_api();
    printf("PASS %u named C adapter scenarios (synthetic host data only)\n", scenarios);
    return 0;
}
