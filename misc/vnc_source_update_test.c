/* Host transaction tests of the ACTUAL generated upstream update body.
 * Transport/encoders are fake callbacks. No VNC executable or socket is run.
 */
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "vnc_owned_frame.c"
#include "vnc_update_adapter.c"
typedef int Bool;
#define TRUE 1
#define FALSE 0
enum { rfbEncodingRaw, rfbEncodingCoRRE, rfbEncodingZlib, rfbEncodingTight,
    rfbEncodingRRE, rfbEncodingHextile, rfbEncodingZlibHex, rfbEncodingZRLE,
    rfbFramebufferUpdate };
#define ZLIB_MAX_SIZE(w) (65536u)
#define sz_rfbFramebufferUpdateMsg 4
#define sz_rfbFramebufferUpdateRectHeader 12
#define Swap16IfLE(v) (v)
typedef struct { int x1, y1, x2, y2; } Rect;
typedef Rect BoxRec;
typedef struct { int count; Rect rect[2]; } RegionRec;
#define REGION_NUM_RECTS(r) ((r)->count)
#define REGION_RECTS(r) ((r)->rect)
typedef struct {
    int bitsPerPixel, depth, bigEndian, trueColour;
    int redMax, greenMax, blueMax, redShift, greenShift, blueShift;
} rfbPixelFormat;
static rfbPixelFormat rfbServerFormat = {32,24,0,1,255,255,255,16,8,0};
static struct { int width, height, paddedWidthInBytes, bitsPerPixel, depth; }
    rfbScreen = {2,2,8,32,24};
typedef struct { unsigned char type; uint16_t nRects; } rfbFramebufferUpdateMsg;
typedef struct {
    unsigned char updateBuf[64];
    int preferredEncoding, correMaxWidth, correMaxHeight, sock;
    int rfbFramebufferUpdateMessagesSent, rfbRawBytesEquivalent, ublen;
    int scalingFactor, scalingPaddedWidthInBytes;
    int enableLastRectEncoding, enableXCursorShapeUpdates, useRichCursorEncoding;
    int enableCursorPosUpdates, desktopSizeUpdate, needNewScreenSize;
    rfbPixelFormat format;
    char *screenBuffer, *scalingFrameBuffer;
} Client, *rfbClientPtr;
static int close_calls, raw_calls, flush_calls, fail_raw, fail_flush, defer_release;
static unsigned char expected_pixels[16];
static MacWSVNCUpdateAdapter *test_adapter;
static void rfbCloseClient(rfbClientPtr cl) { ++close_calls; cl->sock = -1; }
static void rfbLog(const char *text, ...) { (void)text; }
static Bool rfbShouldSendNewCursor(rfbClientPtr cl) { (void)cl; return FALSE; }
static Bool rfbShouldSendNewPosition(rfbClientPtr cl) { (void)cl; return FALSE; }
static int rfbNumCodedRectsTight(rfbClientPtr cl, int x, int y, int w, int h) {
    (void)cl; (void)x; (void)y; (void)w; (void)h; return 1;
}
static Bool rfbSendRichCursorUpdate(rfbClientPtr cl) { (void)cl; return FALSE; }
static Bool rfbSendCursorPos(rfbClientPtr cl) { (void)cl; return FALSE; }
static Bool rfbSendScreenUpdateEncoding(rfbClientPtr cl) { (void)cl; return FALSE; }
static Bool rfbSendLastRectMarker(rfbClientPtr cl) { (void)cl; return FALSE; }
static void CopyScalingRect(rfbClientPtr cl, uint32_t *x, uint32_t *y,
    uint32_t *w, uint32_t *h, int scale) {
    (void)cl;(void)x;(void)y;(void)w;(void)h;(void)scale; abort();
}
static Bool rfbSendRectEncodingRaw(rfbClientPtr cl, int x, int y, int w, int h) {
    (void)x;(void)y;(void)w;(void)h;
    ++raw_calls;
    assert(cl->screenBuffer && cl->screenBuffer == cl->scalingFrameBuffer);
    assert(!memcmp(cl->screenBuffer, expected_pixels, sizeof(expected_pixels)));
    return !fail_raw;
}
#define OTHER_ENCODER(name) static Bool name(rfbClientPtr cl,int x,int y,int w,int h) { \
    (void)cl;(void)x;(void)y;(void)w;(void)h; abort(); }
OTHER_ENCODER(rfbSendRectEncodingRRE)
OTHER_ENCODER(rfbSendRectEncodingCoRRE)
OTHER_ENCODER(rfbSendRectEncodingHextile)
OTHER_ENCODER(rfbSendRectEncodingZlib)
OTHER_ENCODER(rfbSendRectEncodingTight)
OTHER_ENCODER(rfbSendRectEncodingZlibHex)
OTHER_ENCODER(rfbSendRectEncodingZRLE)
static Bool rfbSendUpdateBuf(rfbClientPtr cl) {
    (void)cl; ++flush_calls;
    if (defer_release) assert(!pthread_mutex_lock(&test_adapter->store->mutex));
    return !fail_flush;
}
#include "macws_vnc_owned_profile.h"
#include "macws_vnc_owned_update.inc"

static Client client(void) {
    Client cl = {0};
    cl.sock = 7; cl.format = rfbServerFormat; cl.scalingFactor = 1;
    cl.scalingPaddedWidthInBytes = 8; cl.preferredEncoding = rfbEncodingRaw;
    return cl;
}
static void publish(uint64_t seq) {
    MacWSVNCGeometry g = {2,2,8,MACWS_VNC_FORMAT_BGRX8888};
    unsigned i;
    for (i=0;i<16;++i) expected_pixels[i]=(unsigned char)(seq+i);
    assert(macws_vnc_adapter_publish(test_adapter,1,g,seq,expected_pixels,16)==MACWS_VNC_OK);
}
static void detached(const Client *cl) { assert(!cl->screenBuffer && !cl->scalingFrameBuffer); }
int main(void) {
    MacWSVNCGeometry g = {2,2,8,MACWS_VNC_FORMAT_BGRX8888};
    RegionRec r = {2,{{0,0,1,2},{1,0,2,2}}};
    Client cl = client();
    int prior;
    assert(!rfbSendFramebufferUpdate(&cl,r)); detached(&cl);
    assert(close_calls==1 && raw_calls==0 && flush_calls==0);
    assert(macws_vnc_adapter_create(g,1,&test_adapter)==MACWS_VNC_OK);
    assert(macws_vnc_source_configure(test_adapter)==MACWS_VNC_OK);
    cl=client(); assert(!rfbSendFramebufferUpdate(&cl,r)); detached(&cl);
    assert(raw_calls==0 && flush_calls==0);
    publish(2); cl=client(); assert(rfbSendFramebufferUpdate(&cl,r)); detached(&cl);
    assert(raw_calls==2 && flush_calls==1 && cl.sock==7);
    publish(4); cl=client(); assert(rfbSendFramebufferUpdate(&cl,r)); detached(&cl);
    assert(raw_calls==4 && flush_calls==2);
    puts("PASS source callback sends two distinct immutable multi-rectangle frames");
    fail_raw=1; cl=client(); prior=close_calls;
    assert(!rfbSendFramebufferUpdate(&cl,r)); detached(&cl);
    assert(close_calls==prior+1 && cl.sock==-1); fail_raw=0;
    fail_flush=1; cl=client(); prior=close_calls;
    assert(!rfbSendFramebufferUpdate(&cl,r)); detached(&cl);
    assert(close_calls==prior+1 && cl.sock==-1); fail_flush=0;
    puts("PASS encoder and final-flush failures detach aliases and explicitly close");
    prior=raw_calls; cl=client(); cl.format.bigEndian=1;
    assert(!rfbSendFramebufferUpdate(&cl,r)); detached(&cl);
    cl=client(); cl.scalingFactor=2;
    assert(!rfbSendFramebufferUpdate(&cl,r)); detached(&cl);
    cl=client(); cl.preferredEncoding=rfbEncodingTight;
    assert(!rfbSendFramebufferUpdate(&cl,r)); detached(&cl);
    cl=client(); cl.needNewScreenSize=1;
    assert(!rfbSendFramebufferUpdate(&cl,r)); detached(&cl);
    cl=client(); cl.enableCursorPosUpdates=1;
    assert(!rfbSendFramebufferUpdate(&cl,r)); detached(&cl);
    rfbScreen.width=3; cl=client();
    assert(!rfbSendFramebufferUpdate(&cl,r)); detached(&cl); rfbScreen.width=2;
    assert(raw_calls==prior);
    puts("PASS unsupported format geometry scaling encoding and extensions refuse before output");
    {
        const RegionRec invalid[] = {
            {0,{{0,0,1,1}}}, {-1,{{0,0,1,1}}}, {4097,{{0,0,1,1}}},
            {1,{{-1,0,1,1}}}, {1,{{0,-1,1,1}}}, {1,{{0,0,0,1}}},
            {1,{{0,0,1,0}}}, {1,{{0,0,3,1}}}, {1,{{0,0,1,3}}},
            {2,{{0,0,2,2},{0,0,1,1}}}
        };
        size_t i;
        prior=raw_calls;
        for (i=0;i<sizeof(invalid)/sizeof(invalid[0]);++i) {
            cl=client();
            assert(!rfbSendFramebufferUpdate(&cl,invalid[i])); detached(&cl);
            assert(cl.rfbFramebufferUpdateMessagesSent==0 && cl.sock==-1);
        }
        assert(raw_calls==prior);
    }
    puts("PASS invalid rectangles and excessive total area refuse before output");
    {
        Client *gone=malloc(sizeof(*gone)); assert(gone); *gone=client();
        defer_release=1;
        assert(rfbSendFramebufferUpdate(gone,r)); detached(gone);
        free(gone); /* Core receipt is not embedded in this freed client. */
        assert(!pthread_mutex_unlock(&test_adapter->store->mutex));
        defer_release=0;
        assert(macws_vnc_adapter_drain(test_adapter)==MACWS_VNC_OK);
        publish(6);
    }
    puts("PASS pending receipt survives client destruction and later releases");
    assert(macws_vnc_source_unconfigure(test_adapter)==MACWS_VNC_OK);
    assert(macws_vnc_adapter_destroy(&test_adapter)==MACWS_VNC_OK);
    puts("PASS 5 generated-source transaction scenarios (fake output only)");
    return 0;
}
