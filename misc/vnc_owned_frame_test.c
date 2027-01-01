/* Synthetic host regression scenarios. No graphics, files, VNC or device API.
 * Include the implementation privately to exercise unreachable resource/error
 * states without adding production test knobs. */
#define _DEFAULT_SOURCE 1
#define _DARWIN_C_SOURCE 1
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <pthread.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

static unsigned allocation_calls;
static int fail_malloc, fail_calloc;
static void *test_malloc(size_t size) {
    ++allocation_calls;
    if (fail_malloc) { fail_malloc = 0; return NULL; }
    return malloc(size);
}
static void *test_calloc(size_t count, size_t size) {
    ++allocation_calls;
    if (fail_calloc) { fail_calloc = 0; return NULL; }
    return calloc(count, size);
}
#define malloc test_malloc
#define calloc test_calloc
#include "vnc_owned_frame.c"
#undef malloc
#undef calloc

#define CHECK(condition) do { if (!(condition)) { \
    fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #condition); abort(); \
} } while (0)
#define STATUS(expression, expected) CHECK((expression) == (expected))

static const MacWSVNCGeometry geometry = {3, 2, 16, MACWS_VNC_FORMAT_BGRX8888};
static const uint64_t run = UINT64_C(0x123456789abcdef0);
static unsigned scenarios;

static void frame(unsigned char pixels[32], uint64_t sequence) {
    size_t i;
    for (i = 0; i < 32; ++i)
        pixels[i] = (unsigned char)(sequence / 2 + i * 13);
}

static MacWSVNCFrameStore *create(void) {
    MacWSVNCFrameStore *store = NULL;
    STATUS(macws_vnc_store_create(geometry, run, &store), MACWS_VNC_OK);
    CHECK(store != NULL);
    return store;
}

static void publish(MacWSVNCFrameStore *store, uint64_t sequence) {
    unsigned char pixels[32];
    frame(pixels, sequence);
    STATUS(macws_vnc_store_publish(store, run, geometry, sequence, pixels, sizeof(pixels)),
           MACWS_VNC_OK);
}

static void check_lease(const MacWSVNCUpdateLease *lease, uint64_t sequence) {
    unsigned char expected[32];
    frame(expected, sequence);
    CHECK(lease->pixels != NULL && lease->pixel_bytes == sizeof(expected));
    CHECK(lease->geometry.width == 3 && lease->geometry.height == 2);
    CHECK(lease->geometry.stride == 16);
    CHECK(lease->geometry.format == MACWS_VNC_FORMAT_BGRX8888);
    CHECK(lease->run_token == run && lease->publication_sequence == sequence);
    CHECK(memcmp(lease->pixels, expected, sizeof(expected)) == 0);
}

static void check_current(MacWSVNCFrameStore *store, uint64_t sequence) {
    MacWSVNCUpdateLease lease = {0};
    STATUS(macws_vnc_update_begin(store, &lease), MACWS_VNC_OK);
    check_lease(&lease, sequence);
    STATUS(macws_vnc_update_end(store, &lease), MACWS_VNC_OK);
}

static void done(const char *name) {
    ++scenarios;
    printf("PASS %s\n", name);
}

static void test_create_geometry(void) {
    const MacWSVNCGeometry invalid[] = {
        {0, 2, 16, MACWS_VNC_FORMAT_BGRX8888},
        {3, 0, 16, MACWS_VNC_FORMAT_BGRX8888},
        {8193, 2, 32772, MACWS_VNC_FORMAT_BGRX8888},
        {3, 8193, 16, MACWS_VNC_FORMAT_BGRX8888},
        {3, 2, 8, MACWS_VNC_FORMAT_BGRX8888},
        {3, 2, 14, MACWS_VNC_FORMAT_BGRX8888},
        {3, 2, 1048580, MACWS_VNC_FORMAT_BGRX8888},
        {3, 8192, 1048576, MACWS_VNC_FORMAT_BGRX8888},
        {UINT32_MAX, UINT32_MAX, UINT32_MAX, MACWS_VNC_FORMAT_BGRX8888},
        {3, 2, 16, MACWS_VNC_FORMAT_UNKNOWN},
        {3, 2, 16, (MacWSVNCPixelFormat)99}
    };
    MacWSVNCFrameStore *store = NULL, *same;
    MacWSVNCGeometry limit = {8192, 2048, 32768, MACWS_VNC_FORMAT_BGRX8888};
    unsigned before = allocation_calls;
    size_t i;
    for (i = 0; i < sizeof(invalid)/sizeof(invalid[0]); ++i) {
        STATUS(macws_vnc_store_create(invalid[i], run, &store), MACWS_VNC_INVALID);
        CHECK(store == NULL);
    }
    STATUS(macws_vnc_store_create(geometry, 0, &store), MACWS_VNC_INVALID);
    STATUS(macws_vnc_store_create(geometry, run, NULL), MACWS_VNC_INVALID);
    CHECK(allocation_calls == before);
    STATUS(macws_vnc_store_create(limit, run, &store), MACWS_VNC_OK);
    CHECK(store->pixel_bytes == MACWS_VNC_MAX_FRAME_BYTES && store->pixels == NULL);
    same = store;
    STATUS(macws_vnc_store_create(geometry, run, &store), MACWS_VNC_INVALID);
    CHECK(store == same);
    STATUS(macws_vnc_store_destroy(&store), MACWS_VNC_OK);
    CHECK(store == NULL);
    done("geometry and creation bounds");
}

static void test_owned_frames(void) {
    MacWSVNCFrameStore *store = create();
    MacWSVNCUpdateLease first = {0}, second = {0};
    unsigned char pixels[32];
    frame(pixels, 2);
    STATUS(macws_vnc_update_begin(store, &first), MACWS_VNC_EMPTY);
    CHECK(first.pixels == NULL && first.owner == NULL && first.token == 0);
    STATUS(macws_vnc_store_publish(store, run, geometry, 2, pixels, sizeof(pixels)), MACWS_VNC_OK);
    memset(pixels, 0xee, sizeof(pixels));
    STATUS(macws_vnc_update_begin(store, &first), MACWS_VNC_OK);
    STATUS(macws_vnc_update_begin(store, &second), MACWS_VNC_OK);
    CHECK(first.pixels == second.pixels && first.token != second.token);
    check_lease(&first, 2); check_lease(&second, 2);
    frame(pixels, 4);
    STATUS(macws_vnc_store_publish(store, run, geometry, 4, pixels, sizeof(pixels)), MACWS_VNC_BUSY);
    check_lease(&first, 2); check_lease(&second, 2);
    STATUS(macws_vnc_update_end(store, &first), MACWS_VNC_OK);
    STATUS(macws_vnc_store_publish(store, run, geometry, 4, pixels, sizeof(pixels)), MACWS_VNC_BUSY);
    check_lease(&second, 2);
    STATUS(macws_vnc_update_end(store, &second), MACWS_VNC_OK);
    STATUS(macws_vnc_store_publish(store, run, geometry, 4, pixels, sizeof(pixels)), MACWS_VNC_OK);
    memset(pixels, 0, sizeof(pixels));
    check_current(store, 4);
    STATUS(macws_vnc_store_destroy(&store), MACWS_VNC_OK);
    done("two distinct owned frames and concurrent immutable client leases");
}

static void test_busy_protected_input(void) {
    MacWSVNCFrameStore *store = create();
    MacWSVNCUpdateLease lease = {0};
    long page = sysconf(_SC_PAGESIZE);
    void *unreadable;
    unsigned before;
    CHECK(page > 0);
#ifdef MAP_ANONYMOUS
    unreadable = mmap(NULL, (size_t)page, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
#else
    unreadable = mmap(NULL, (size_t)page, PROT_NONE, MAP_PRIVATE | MAP_ANON, -1, 0);
#endif
    CHECK(unreadable != MAP_FAILED);
    publish(store, 2);
    STATUS(macws_vnc_update_begin(store, &lease), MACWS_VNC_OK);
    before = allocation_calls;
    STATUS(macws_vnc_store_publish(store, run, geometry, 4, unreadable, 32), MACWS_VNC_BUSY);
    STATUS(macws_vnc_store_publish(store, 0, geometry, 0, NULL, 0), MACWS_VNC_BUSY);
    CHECK(allocation_calls == before);
    check_lease(&lease, 2);
    STATUS(macws_vnc_update_end(store, &lease), MACWS_VNC_OK);
    CHECK(munmap(unreadable, (size_t)page) == 0);
    STATUS(macws_vnc_store_destroy(&store), MACWS_VNC_OK);
    done("busy publication refuses before allocating or touching protected input");
}

static void test_invalid_publications_preserve(void) {
    MacWSVNCFrameStore *store = create();
    unsigned char pixels[32];
    const uint64_t bad_sequences[] = {0, 1, 2, 3, 4, UINT64_MAX};
    MacWSVNCGeometry changed = geometry;
    size_t i;
    publish(store, 4); frame(pixels, 6);
    STATUS(macws_vnc_store_publish(store, run, geometry, 6, pixels, 31), MACWS_VNC_INVALID);
    check_current(store, 4);
    STATUS(macws_vnc_store_publish(store, run, geometry, 6, pixels, 33), MACWS_VNC_INVALID);
    check_current(store, 4);
    STATUS(macws_vnc_store_publish(store, run + 1, geometry, 6, pixels, 32), MACWS_VNC_INVALID);
    check_current(store, 4);
    STATUS(macws_vnc_store_publish(store, run, geometry, 6, NULL, 32), MACWS_VNC_INVALID);
    check_current(store, 4);
    changed.width = 2;
    STATUS(macws_vnc_store_publish(store, run, changed, 6, pixels, 32), MACWS_VNC_INVALID);
    check_current(store, 4);
    changed = geometry; changed.height = 1;
    STATUS(macws_vnc_store_publish(store, run, changed, 6, pixels, 32), MACWS_VNC_INVALID);
    check_current(store, 4);
    changed = geometry; changed.stride = 12;
    STATUS(macws_vnc_store_publish(store, run, changed, 6, pixels, 32), MACWS_VNC_INVALID);
    check_current(store, 4);
    changed = geometry; changed.format = MACWS_VNC_FORMAT_UNKNOWN;
    STATUS(macws_vnc_store_publish(store, run, changed, 6, pixels, 32), MACWS_VNC_INVALID);
    check_current(store, 4);
    for (i = 0; i < sizeof(bad_sequences)/sizeof(bad_sequences[0]); ++i) {
        STATUS(macws_vnc_store_publish(store, run, geometry, bad_sequences[i], pixels, 32), MACWS_VNC_STALE);
        check_current(store, 4);
    }
    publish(store, 6); check_current(store, 6);
    STATUS(macws_vnc_store_destroy(&store), MACWS_VNC_OK);
    done("exact extent run geometry format and sequence refusals preserve current");
}

static void test_receipt_identity(void) {
    MacWSVNCFrameStore *a = create(), *b = create();
    MacWSVNCUpdateLease lease = {0}, copied, wrong = {0}, stale;
    publish(a, 2); publish(b, 2);
    STATUS(macws_vnc_update_begin(a, &lease), MACWS_VNC_OK);
    copied = lease;
    STATUS(macws_vnc_update_end(a, &copied), MACWS_VNC_INVALID);
    CHECK(a->active == 1); check_lease(&lease, 2);
    STATUS(macws_vnc_update_end(b, &lease), MACWS_VNC_INVALID);
    CHECK(a->active == 1 && b->active == 0);
    wrong = lease; wrong.owner = b;
    STATUS(macws_vnc_update_end(a, &wrong), MACWS_VNC_INVALID);
    wrong = lease; wrong.slot = MACWS_VNC_MAX_UPDATE_LEASES;
    STATUS(macws_vnc_update_end(a, &wrong), MACWS_VNC_INVALID);
    wrong = lease; wrong.token = 0;
    STATUS(macws_vnc_update_end(a, &wrong), MACWS_VNC_INVALID);
    stale = lease;
    STATUS(macws_vnc_update_end(a, &lease), MACWS_VNC_OK);
    CHECK(lease.owner == NULL && lease.pixels == NULL && lease.token == 0);
    STATUS(macws_vnc_update_end(a, &lease), MACWS_VNC_INVALID);
    STATUS(macws_vnc_update_end(a, &stale), MACWS_VNC_INVALID);
    STATUS(macws_vnc_update_begin(a, &lease), MACWS_VNC_OK);
    STATUS(macws_vnc_update_end(a, &stale), MACWS_VNC_INVALID);
    CHECK(a->active == 1); check_lease(&lease, 2);
    STATUS(macws_vnc_update_end(a, &lease), MACWS_VNC_OK);
    STATUS(macws_vnc_store_destroy(&a), MACWS_VNC_OK);
    STATUS(macws_vnc_store_destroy(&b), MACWS_VNC_OK);
    done("copied duplicate stale tampered and cross-store receipts refuse");
}

static void test_lease_capacity(void) {
    MacWSVNCFrameStore *store = create();
    MacWSVNCUpdateLease leases[MACWS_VNC_MAX_UPDATE_LEASES] = {{0}}, extra = {0};
    unsigned i, j;
    publish(store, 2);
    for (i = 0; i < MACWS_VNC_MAX_UPDATE_LEASES; ++i) {
        STATUS(macws_vnc_update_begin(store, &leases[i]), MACWS_VNC_OK);
        check_lease(&leases[i], 2);
        for (j = 0; j < i; ++j) CHECK(leases[i].token != leases[j].token);
    }
    STATUS(macws_vnc_update_begin(store, &extra), MACWS_VNC_BUSY);
    CHECK(extra.owner == NULL && extra.pixels == NULL);
    STATUS(macws_vnc_store_destroy(&store), MACWS_VNC_BUSY);
    CHECK(store != NULL);
    STATUS(macws_vnc_update_end(store, &leases[7]), MACWS_VNC_OK);
    STATUS(macws_vnc_update_begin(store, &extra), MACWS_VNC_OK);
    CHECK(extra.slot == 7);
    for (i = 0; i < MACWS_VNC_MAX_UPDATE_LEASES; ++i)
        if (i != 7) STATUS(macws_vnc_update_end(store, &leases[i]), MACWS_VNC_OK);
    STATUS(macws_vnc_update_end(store, &extra), MACWS_VNC_OK);
    STATUS(macws_vnc_store_destroy(&store), MACWS_VNC_OK);
    done("sixteen lease bound and active destruction refusal");
}

static void test_allocation_failures(void) {
    MacWSVNCFrameStore *store = NULL;
    unsigned char pixels[32];
    MacWSVNCUpdateLease lease = {0};
    fail_calloc = 1;
    STATUS(macws_vnc_store_create(geometry, run, &store), MACWS_VNC_NOMEM);
    CHECK(store == NULL);
    store = create(); frame(pixels, 2); fail_malloc = 1;
    STATUS(macws_vnc_store_publish(store, run, geometry, 2, pixels, 32), MACWS_VNC_NOMEM);
    STATUS(macws_vnc_update_begin(store, &lease), MACWS_VNC_EMPTY);
    publish(store, 2); frame(pixels, 4); fail_malloc = 1;
    STATUS(macws_vnc_store_publish(store, run, geometry, 4, pixels, 32), MACWS_VNC_NOMEM);
    check_current(store, 2);
    publish(store, 4); check_current(store, 4);
    STATUS(macws_vnc_store_destroy(&store), MACWS_VNC_OK);
    done("deterministic allocation failures preserve empty or committed state");
}

static void test_token_exhaustion(void) {
    MacWSVNCFrameStore *store = create();
    MacWSVNCUpdateLease last = {0}, empty = {0};
    publish(store, 2); store->next_token = UINT64_MAX - 1;
    STATUS(macws_vnc_update_begin(store, &last), MACWS_VNC_OK);
    CHECK(last.token == UINT64_MAX);
    STATUS(macws_vnc_update_end(store, &last), MACWS_VNC_OK);
    STATUS(macws_vnc_update_begin(store, &empty), MACWS_VNC_EXHAUSTED);
    CHECK(empty.owner == NULL && empty.token == 0 && store->active == 0);
    STATUS(macws_vnc_store_destroy(&store), MACWS_VNC_OK);
    done("receipt token exhaustion refuses without wraparound");
}

static void test_trylock(void) {
    MacWSVNCFrameStore *store = create(), *same;
    MacWSVNCUpdateLease lease = {0}, waiting = {0};
    unsigned char pixels[32];
    publish(store, 2); frame(pixels, 4);
    STATUS(macws_vnc_update_begin(store, &lease), MACWS_VNC_OK);
    CHECK(pthread_mutex_lock(&store->mutex) == 0);
    STATUS(macws_vnc_update_begin(store, &waiting), MACWS_VNC_BUSY);
    STATUS(macws_vnc_update_end(store, &lease), MACWS_VNC_BUSY);
    CHECK(lease.owner == store && lease.token != 0);
    STATUS(macws_vnc_store_publish(store, run, geometry, 4, pixels, 32), MACWS_VNC_BUSY);
    same = store;
    STATUS(macws_vnc_store_destroy(&store), MACWS_VNC_BUSY);
    CHECK(store == same && waiting.owner == NULL);
    CHECK(pthread_mutex_unlock(&store->mutex) == 0);
    check_lease(&lease, 2);
    STATUS(macws_vnc_update_end(store, &lease), MACWS_VNC_OK);
    publish(store, 4); check_current(store, 4);
    STATUS(macws_vnc_store_destroy(&store), MACWS_VNC_OK);
    done("held mutex returns busy without consuming receipts or ownership");
}

static void test_invalid_api(void) {
    MacWSVNCFrameStore *store = create();
    MacWSVNCUpdateLease lease = {0};
    unsigned char pixels[32] = {0};
    STATUS(macws_vnc_store_publish(NULL, run, geometry, 2, pixels, 32), MACWS_VNC_INVALID);
    STATUS(macws_vnc_update_begin(NULL, &lease), MACWS_VNC_INVALID);
    STATUS(macws_vnc_update_begin(store, NULL), MACWS_VNC_INVALID);
    STATUS(macws_vnc_update_end(store, NULL), MACWS_VNC_INVALID);
    STATUS(macws_vnc_update_end(NULL, &lease), MACWS_VNC_INVALID);
    STATUS(macws_vnc_store_destroy(NULL), MACWS_VNC_INVALID);
    lease.owner = store;
    STATUS(macws_vnc_update_begin(store, &lease), MACWS_VNC_INVALID);
    memset(&lease, 0, sizeof(lease)); lease.token = 1;
    STATUS(macws_vnc_update_begin(store, &lease), MACWS_VNC_INVALID);
    memset(&lease, 0, sizeof(lease)); lease.pixels = pixels;
    STATUS(macws_vnc_update_begin(store, &lease), MACWS_VNC_INVALID);
    STATUS(macws_vnc_store_destroy(&store), MACWS_VNC_OK);
    STATUS(macws_vnc_store_destroy(&store), MACWS_VNC_INVALID);
    done("null and already active output receipts refuse");
}

struct StartGate { pthread_mutex_t mutex; pthread_cond_t cond; int started; };
struct Worker {
    MacWSVNCFrameStore *store;
    struct StartGate *gate;
    MacWSVNCUpdateLease pending;
    unsigned acquired, busy, published;
};

static void await_start(struct StartGate *gate) {
    CHECK(pthread_mutex_lock(&gate->mutex) == 0);
    while (!gate->started) CHECK(pthread_cond_wait(&gate->cond, &gate->mutex) == 0);
    CHECK(pthread_mutex_unlock(&gate->mutex) == 0);
}

static void *reader(void *arg) {
    struct Worker *worker = arg;
    unsigned i;
    await_start(worker->gate);
    for (i = 0; i < 1000; ++i) {
        MacWSVNCStatus status = macws_vnc_update_begin(worker->store, &worker->pending);
        if (status == MACWS_VNC_BUSY) { ++worker->busy; continue; }
        CHECK(status == MACWS_VNC_OK);
        ++worker->acquired;
        check_lease(&worker->pending, worker->pending.publication_sequence);
        sched_yield();
        check_lease(&worker->pending, worker->pending.publication_sequence);
        status = macws_vnc_update_end(worker->store, &worker->pending);
        if (status == MACWS_VNC_BUSY) {
            /* Retain the exact receipt for owner cleanup after quiescence.
             * Never spin or assume a failed release consumed this lease. */
            ++worker->busy;
            break;
        }
        CHECK(status == MACWS_VNC_OK);
    }
    return NULL;
}

static void *publisher(void *arg) {
    struct Worker *worker = arg;
    uint64_t sequence;
    unsigned char pixels[32];
    await_start(worker->gate);
    for (sequence = 4; sequence <= 2002; sequence += 2) {
        MacWSVNCStatus status;
        frame(pixels, sequence);
        status = macws_vnc_store_publish(worker->store, run, geometry, sequence, pixels, 32);
        if (status == MACWS_VNC_BUSY) ++worker->busy;
        else { CHECK(status == MACWS_VNC_OK); ++worker->published; }
        sched_yield();
    }
    return NULL;
}

static void test_concurrent(void) {
    MacWSVNCFrameStore *store = create();
    struct StartGate gate = {PTHREAD_MUTEX_INITIALIZER, PTHREAD_COND_INITIALIZER, 0};
    struct Worker workers[5] = {{0}};
    pthread_t threads[5];
    unsigned i, reads = 0;
    publish(store, 2);
    for (i = 0; i < 5; ++i) {
        workers[i].store = store; workers[i].gate = &gate;
        CHECK(pthread_create(&threads[i], NULL, i == 4 ? publisher : reader, &workers[i]) == 0);
    }
    CHECK(pthread_mutex_lock(&gate.mutex) == 0);
    gate.started = 1;
    CHECK(pthread_cond_broadcast(&gate.cond) == 0);
    CHECK(pthread_mutex_unlock(&gate.mutex) == 0);
    for (i = 0; i < 5; ++i) CHECK(pthread_join(threads[i], NULL) == 0);
    for (i = 0; i < 4; ++i) {
        reads += workers[i].acquired;
        if (workers[i].pending.owner) {
            check_lease(&workers[i].pending, workers[i].pending.publication_sequence);
            STATUS(macws_vnc_update_end(store, &workers[i].pending), MACWS_VNC_OK);
        }
    }
    CHECK(reads > 0);
    CHECK(workers[4].published + workers[4].busy == 1000);
    CHECK(store->active == 0);
    publish(store, 2004); check_current(store, 2004);
    STATUS(macws_vnc_store_destroy(&store), MACWS_VNC_OK);
    CHECK(pthread_cond_destroy(&gate.cond) == 0);
    CHECK(pthread_mutex_destroy(&gate.mutex) == 0);
    done("bounded concurrent readers and publisher preserve full-frame leases");
}

int main(void) {
    test_create_geometry();
    test_owned_frames();
    test_busy_protected_input();
    test_invalid_publications_preserve();
    test_receipt_identity();
    test_lease_capacity();
    test_allocation_failures();
    test_token_exhaustion();
    test_trylock();
    test_invalid_api();
    test_concurrent();
    printf("PASS %u named C ownership scenarios (synthetic host data only)\n", scenarios);
    return 0;
}
