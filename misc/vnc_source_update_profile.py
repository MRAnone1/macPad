#!/usr/bin/env python3
"""Prepare a pinned, update-only OSXvnc source prototype. Never build or run it.

Startup capture, actual provider/run admission, geometry transitions and network
deadlines remain outside this prototype. It is not a launch-authorizing profile.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import sys

UPSTREAM_COMMIT = 'df60d781812b2f36f21fc4037bad66638df3a7c1'
RFB_SHA256 = '44f7beabdfa826d66e256b9bae5e7b37e18e86840167112ef11bb2c1abb120f9'
MACRO = 'MACWS_VNC_OWNED_UPDATE_PROTOTYPE'


class Refused(ValueError):
    pass


def once(text, old, new):
    if text.count(old) != 1:
        raise Refused('source_anchor_not_unique')
    return text.replace(old, new, 1)


PROFILE_HEADER = '''/* Generated update-only prototype; configure before creating any clients.
 * Provider is borrowed. Externally quiesce all clients/API calls before destroy.
 * No provider is discovered or configured by the upstream startup path.
 */
#include "vnc_update_adapter.h"
static MacWSVNCUpdateAdapter *macws_vnc_source_adapter;
MacWSVNCStatus macws_vnc_source_configure(MacWSVNCUpdateAdapter *adapter) {
    if (!adapter || macws_vnc_source_adapter) return MACWS_VNC_INVALID;
    macws_vnc_source_adapter = adapter;
    return MACWS_VNC_OK;
}
MacWSVNCStatus macws_vnc_source_unconfigure(MacWSVNCUpdateAdapter *adapter) {
    if (!adapter || macws_vnc_source_adapter != adapter) return MACWS_VNC_INVALID;
    macws_vnc_source_adapter = NULL;
    return MACWS_VNC_OK;
}
static Bool macws_vnc_native_format(const rfbPixelFormat *f) {
    return f->bitsPerPixel == 32 && f->depth == 24 && !f->bigEndian &&
        f->trueColour == 1 && f->redMax == 255 && f->greenMax == 255 &&
        f->blueMax == 255 && f->redShift == 16 && f->greenShift == 8 &&
        f->blueShift == 0;
}
static Bool macws_vnc_frame_matches(rfbClientPtr cl,
        const MacWSVNCUpdateLease *frame) {
    return frame && frame->pixels &&
        frame->geometry.format == MACWS_VNC_FORMAT_BGRX8888 &&
        rfbScreen.width > 0 && rfbScreen.height > 0 &&
        frame->geometry.width == (uint32_t)rfbScreen.width &&
        frame->geometry.height == (uint32_t)rfbScreen.height &&
        frame->geometry.stride == (uint32_t)rfbScreen.paddedWidthInBytes &&
        rfbScreen.bitsPerPixel == 32 && rfbScreen.depth == 24 &&
        cl->scalingFactor == 1 &&
        cl->scalingPaddedWidthInBytes == rfbScreen.paddedWidthInBytes &&
        cl->preferredEncoding == rfbEncodingRaw &&
        !cl->enableLastRectEncoding && !cl->enableXCursorShapeUpdates &&
        !cl->useRichCursorEncoding && !cl->enableCursorPosUpdates &&
        !cl->desktopSizeUpdate && !cl->needNewScreenSize &&
        macws_vnc_native_format(&rfbServerFormat) &&
        macws_vnc_native_format(&cl->format);
}
'''

WRAPPER = '''
struct MacWSSourceSend { rfbClientPtr client; RegionRec region; };
static int macws_vnc_source_send(void *opaque, const MacWSVNCUpdateLease *frame) {
    struct MacWSSourceSend *send = opaque;
    Bool result = macws_vnc_owned_send_body(send->client, send->region, frame);
    /* Detach before the runner can release/reuse the backend-owned receipt. */
    send->client->screenBuffer = NULL;
    send->client->scalingFrameBuffer = NULL;
    return result ? 1 : 0;
}
Bool rfbSendFramebufferUpdate(rfbClientPtr cl, RegionRec region) {
    struct MacWSSourceSend send = {cl, region};
    int sent = 0;
    MacWSVNCStatus status = macws_vnc_adapter_run(macws_vnc_source_adapter,
        macws_vnc_source_send, &send, &sent);
    /* Also detach on acquisition refusal, when the callback never ran. */
    cl->screenBuffer = NULL;
    cl->scalingFrameBuffer = NULL;
    /* Upstream clientOutput ignores FALSE after consuming the request. Close
     * explicitly instead of pretending that a retry has been scheduled. */
    if (status != MACWS_VNC_OK || !sent) {
        if (cl->sock >= 0) rfbCloseClient(cl);
        return FALSE;
    }
    return TRUE;
}
'''

OWNED_ENCODINGS = '''        case rfbSetEncodings: {
            CARD32 encoding;
            if (ReadExact(cl, ((char *)&msg) + 1, sz_rfbSetEncodingsMsg - 1) <= 0 ||
                Swap16IfLE(msg.se.nEncodings) != 1 ||
                ReadExact(cl, (char *)&encoding, sizeof(encoding)) <= 0 ||
                Swap32IfLE(encoding) != rfbEncodingRaw) {
                rfbCloseClient(cl);
            }
            /* Fixed Raw-only profile; no mutable encoder/extension state. */
            return;
        }
'''

OWNED_FORMAT = '''        case rfbSetPixelFormat: {
            rfbPixelFormat requested;
            if (ReadExact(cl, ((char *)&msg) + 1, sz_rfbSetPixelFormatMsg - 1) <= 0) {
                rfbCloseClient(cl);
                return;
            }
            requested = msg.spf.format;
            requested.redMax = Swap16IfLE(requested.redMax);
            requested.greenMax = Swap16IfLE(requested.greenMax);
            requested.blueMax = Swap16IfLE(requested.blueMax);
            if (!macws_vnc_native_format(&requested)) rfbCloseClient(cl);
            /* Native-only declaration: no translator mutation during send. */
            return;
        }
'''

REGION_GUARD = '''    int rectangle_count = REGION_NUM_RECTS(&updateRegion);
    const BoxRec *rectangles;
    uint64_t area = 0;
    /* Fixed Raw-only profile: bound geometry AND total work before output. */
    if (rectangle_count <= 0 || rectangle_count > 4096) return FALSE;
    rectangles = REGION_RECTS(&updateRegion);
    if (!rectangles) return FALSE;
    for (int rectangle = 0; rectangle < rectangle_count; ++rectangle) {
        const BoxRec *r = &rectangles[rectangle];
        if (r->x1 < 0 || r->y1 < 0 || r->x2 <= r->x1 || r->y2 <= r->y1 ||
            (uint32_t)r->x2 > frame->geometry.width ||
            (uint32_t)r->y2 > frame->geometry.height) return FALSE;
        area += (uint64_t)(r->x2 - r->x1) * (uint64_t)(r->y2 - r->y1);
        if (area > (uint64_t)frame->geometry.width * frame->geometry.height)
            return FALSE;
    }
'''


def prepare(raw):
    if type(raw) is not bytes or hashlib.sha256(raw).hexdigest() != RFB_SHA256:
        raise Refused('unreviewed_source_identity')
    source = raw.decode('utf-8')
    start = source.index('Bool rfbSendFramebufferUpdate(rfbClientPtr cl, RegionRec updateRegion) {')
    end = source.index('\nBool rfbSendScreenUpdateEncoding(', start)
    body = source[start:end]
    owned = once(body, 'Bool rfbSendFramebufferUpdate(rfbClientPtr cl, RegionRec updateRegion) {',
        'static Bool macws_vnc_owned_send_body(rfbClientPtr cl, RegionRec updateRegion,\n'
        '        const MacWSVNCUpdateLease *frame) {\n'
        '    if (!macws_vnc_frame_matches(cl, frame)) return FALSE;\n' + REGION_GUARD)
    owned = once(owned, '    cl->screenBuffer = rfbGetFramebuffer();',
        '    cl->screenBuffer = (char *)frame->pixels;')
    owned = once(owned, '        rfbGetFramebufferUpdateInRect(x,y,w,h);',
        '        /* One immutable whole-update view; no rectangle-time mutation. */')
    license_end = source.index('#include <Cocoa/Cocoa.h>')
    fragment = source[:license_end] + owned + WRAPPER
    source = source[:start] + '#ifdef ' + MACRO + '\n#include "macws_vnc_owned_update.inc"\n#else\n' + body + '#endif\n' + source[end:]
    source = once(source, '#include "rfb.h"', '#include "rfb.h"\n#ifdef ' + MACRO +
        '\n#include "macws_vnc_owned_profile.h"\n#endif')
    source = once(source, '    cl->scalingFactor = 1;\n    cl->screenBuffer = rfbGetFramebuffer();',
        '    cl->scalingFactor = 1;\n#ifdef ' + MACRO + '\n    cl->screenBuffer = NULL;\n#else\n'
        '    cl->screenBuffer = rfbGetFramebuffer();\n#endif')
    scale = '        case rfbSetScaleFactorULTRA:\n        case rfbSetScaleFactor:\n        {'
    source = once(source, scale, scale + '\n#ifdef ' + MACRO + '\n'
        '            /* Reject scaling before division, free or alias mutation. */\n'
        '            rfbCloseClient(cl);\n            return;\n#endif')
    for first, following, replacement in [
        ('        case rfbSetEncodings: {', '        case rfbFramebufferUpdateRequest:', OWNED_ENCODINGS),
        ('        case rfbSetPixelFormat:', '        case rfbFixColourMapEntries:', OWNED_FORMAT)]:
        begin = source.index(first); stop = source.index(following, begin)
        original = source[begin:stop]
        source = source[:begin] + '#ifdef ' + MACRO + '\n' + replacement + '#else\n' + original + '#endif\n\n' + source[stop:]
    return {'rfbserver.c': source.encode(), 'macws_vnc_owned_profile.h': PROFILE_HEADER.encode(),
            'macws_vnc_owned_update.inc': fragment.encode()}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source_file')
    parser.add_argument('new_output_directory')
    args = parser.parse_args(argv)
    fd = os.open(args.source_file, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > 256 * 1024:
            raise Refused('source_type_or_size')
        raw = os.read(fd, 256 * 1024 + 1)
    finally:
        os.close(fd)
    result = prepare(raw)
    output = Path(args.new_output_directory)
    output.mkdir()  # No overwrite, force, execution or in-place source mutation.
    for name, value in result.items():
        (output/name).write_bytes(value)
    print(json.dumps({'schema': 'macws.vnc-source-update-prototype.v1',
        'source_commit': UPSTREAM_COMMIT, 'source_sha256': RFB_SHA256,
        'generated_sha256': {k: hashlib.sha256(v).hexdigest() for k, v in result.items()},
        'scope': 'update-only-source-prototype', 'launch_allowed': False,
        'startup_capture_adapted': False, 'provider_configured': False,
        'device_acceptance': False, 'original_freeze_fixed': False}, indent=2, sort_keys=True))


if __name__ == '__main__':
    try:
        main()
    except (OSError, Refused) as error:
        print(json.dumps({'schema': 'macws.vnc-source-update-prototype.v1',
            'launch_allowed': False, 'device_acceptance': False,
            'reason': str(error) if isinstance(error, Refused) else 'input_output_error'}))
        sys.exit(2)
