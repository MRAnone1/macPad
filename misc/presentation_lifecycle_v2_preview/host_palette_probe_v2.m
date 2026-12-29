// Explicit macOS-only diagnostic: one offscreen command, never a drawable.
#import <Foundation/Foundation.h>
#import <Metal/Metal.h>
#import <CommonCrypto/CommonDigest.h>
#include <signal.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static void deadline(int value) {
    (void)value;
    // No logging here: even async-signal-safe writes can block on a full sink.
    _Exit(124);
}

static void phase(const char *name) {
    fprintf(stderr, "HOST_PALETTE_V2_PHASE %s\n", name);
    fflush(stderr);
}

static NSString *fingerprint(NSData *raw) {
    unsigned char digest[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256(raw.bytes, (CC_LONG)raw.length, digest);
    NSMutableString *hex = [NSMutableString string];
    for (NSUInteger index = 0; index < sizeof(digest); index++)
        [hex appendFormat:@"%02x", digest[index]];
    return hex;
}

static int finish(NSMutableDictionary *report, NSString *outcome, int status) {
    report[@"outcome"] = outcome;
    NSError *error = nil;
    NSData *data = [NSJSONSerialization dataWithJSONObject:report
        options:NSJSONWritingPrettyPrinted | NSJSONWritingSortedKeys error:&error];
    if (!data || data.length > 16384) return 2;
    fwrite(data.bytes, 1, data.length, stdout);
    fputc('\n', stdout);
    return status;
}

int main(int argc, const char *argv[]) {
    @autoreleasepool {
        if (argc != 3) {
            fprintf(stderr, "usage: host_palette_probe_v2 SHADER.metal frame1|frame2|wrong-frame2|clear-only|invalid-source\n");
            return 2;
        }
        NSString *mode = [NSString stringWithUTF8String:argv[2]];
        if (!mode || ![@[@"frame1", @"frame2", @"wrong-frame2", @"clear-only", @"invalid-source"] containsObject:mode]) return 2;
        struct sigaction action = {0};
        action.sa_handler = deadline;
        sigemptyset(&action.sa_mask);
        if (sigaction(SIGALRM, &action, NULL) != 0) return 2;
        alarm(15);
        BOOL invalidSource = [mode isEqualToString:@"invalid-source"];
        BOOL clearOnly = [mode isEqualToString:@"clear-only"];
        BOOL wrongFrame = [mode isEqualToString:@"wrong-frame2"];
        uint32_t encodedFrame = invalidSource ? 0 : ([mode isEqualToString:@"frame1"] || wrongFrame ? 1 : 2);
        uint32_t expectedFrame = invalidSource ? 0 : ([mode isEqualToString:@"frame1"] ? 1 : 2);
        NSMutableDictionary *report = [@{
            @"schema": @"macws.host-palette-probe.v2", @"scope": @"macos-offscreen-v2-shader",
            @"mode": mode, @"host_os": NSProcessInfo.processInfo.operatingSystemVersionString,
            @"encoded_frame": @(encodedFrame), @"expected_frame": @(expectedFrame),
            @"draw_encoded": @NO, @"gpu_executed": @NO,
            @"device_acceptance": @NO, @"original_freeze_fixed": @NO,
            @"ui_lifecycle_observed": @NO, @"presentation_observed": @NO,
            @"gpu_command_buffers_submitted": @0,
            @"in_main_deadline_seconds": @15, @"gpu_wait_seconds": @8
        } mutableCopy];
        phase("read_pinned_shader");
        NSString *path = [NSString stringWithUTF8String:argv[1]];
        if (!path.length) return finish(report, @"shader_path_refused", 2);
        NSError *error = nil;
        NSFileHandle *file = [NSFileHandle fileHandleForReadingFromURL:
                             [NSURL fileURLWithPath:path] error:&error];
        NSData *raw = [file readDataUpToLength:65537 error:&error];
        [file closeFile];
        if (!raw || raw.length != 517) return finish(report, @"shader_input_refused", 2);
        NSString *hex = fingerprint(raw);
        report[@"shader_sha256"] = hex;
        report[@"shader_bytes"] = @(raw.length);
        if (![hex isEqualToString:@"5948c264ddbb03ee2591c0fd57581511e2f48138794f4092c21abf4b7e6a375f"])
            return finish(report, @"shader_identity_refused", 2);
        NSString *source = [[NSString alloc] initWithData:raw encoding:NSUTF8StringEncoding];
        if (!source) return finish(report, @"shader_encoding_refused", 2);
        if (invalidSource)
            source = [source stringByAppendingString:@"\nthis is deliberately invalid metal syntax !\n"];
        NSData *compilerInput = [source dataUsingEncoding:NSUTF8StringEncoding];
        if (!compilerInput) return finish(report, @"compiler_input_encoding_refused", 2);
        report[@"compiler_input_sha256"] = fingerprint(compilerInput);
        report[@"compiler_input_bytes"] = @(compilerInput.length);

        phase("create_metal_device");
        id<MTLDevice> device = MTLCreateSystemDefaultDevice();
        report[@"metal_device_present"] = device ? @YES : @NO;
        if (!device) return finish(report, @"metal_device_unavailable", 2);
        report[@"metal_device_name"] = device.name;
        phase("compile_source");
        id<MTLLibrary> library = [device newLibraryWithSource:source options:nil error:&error];
        report[@"compiler_succeeded"] = library ? @YES : @NO;
        report[@"compiler_message"] = error.localizedDescription ?: @"";
        report[@"compiler_error_domain"] = error.domain ?: @"";
        report[@"compiler_error_code"] = @(error.code);
        if (invalidSource) {
            BOOL expected = !library && [error.domain isEqualToString:MTLLibraryErrorDomain] &&
                            error.code == MTLLibraryErrorCompileFailure;
            return finish(report, expected ? @"expected_compiler_rejection" : @"compiler_control_failed",
                          expected ? 0 : 2);
        }
        if (!library) return finish(report, @"shader_compile_failed", 2);

        phase("create_pipeline_and_resources");
        MTLRenderPipelineDescriptor *pipelineDescriptor = [MTLRenderPipelineDescriptor new];
        pipelineDescriptor.vertexFunction = [library newFunctionWithName:@"palette_vertex"];
        pipelineDescriptor.fragmentFunction = [library newFunctionWithName:@"palette_fragment"];
        pipelineDescriptor.colorAttachments[0].pixelFormat = MTLPixelFormatBGRA8Unorm;
        if (!pipelineDescriptor.vertexFunction || !pipelineDescriptor.fragmentFunction)
            return finish(report, @"shader_entry_missing", 2);
        id<MTLRenderPipelineState> pipeline = [device newRenderPipelineStateWithDescriptor:
                                             pipelineDescriptor error:&error];
        if (!pipeline) {
            report[@"pipeline_error"] = error.localizedDescription ?: @"";
            return finish(report, @"pipeline_creation_failed", 2);
        }
        MTLTextureDescriptor *textureDescriptor = [MTLTextureDescriptor texture2DDescriptorWithPixelFormat:
            MTLPixelFormatBGRA8Unorm width:64 height:64 mipmapped:NO];
        textureDescriptor.storageMode = MTLStorageModePrivate;
        textureDescriptor.usage = MTLTextureUsageRenderTarget;
        id<MTLTexture> texture = [device newTextureWithDescriptor:textureDescriptor];
        id<MTLBuffer> samples = [device newBufferWithLength:1024 options:MTLResourceStorageModeShared];
        id<MTLCommandQueue> queue = [device newCommandQueue];
        id<MTLCommandBuffer> command = [queue commandBuffer];
        if (!texture || !samples || !command) return finish(report, @"resources_unavailable", 2);
        memset(samples.contents, 0x5a, 1024);
        MTLRenderPassDescriptor *pass = [MTLRenderPassDescriptor renderPassDescriptor];
        pass.colorAttachments[0].texture = texture;
        pass.colorAttachments[0].loadAction = MTLLoadActionClear;
        pass.colorAttachments[0].storeAction = MTLStoreActionStore;
        pass.colorAttachments[0].clearColor = MTLClearColorMake(0, 0, 0, 1);
        id<MTLRenderCommandEncoder> render = [command renderCommandEncoderWithDescriptor:pass];
        if (!render) return finish(report, @"render_encoder_unavailable", 2);
        [render setRenderPipelineState:pipeline];
        [render setViewport:(MTLViewport){0, 0, 64, 64, 0, 1}];
        [render setCullMode:MTLCullModeNone];
        float size[2] = {64, 64};
        [render setFragmentBytes:size length:sizeof(size) atIndex:0];
        [render setFragmentBytes:&encodedFrame length:sizeof(encodedFrame) atIndex:1];
        if (!clearOnly) {
            [render drawPrimitives:MTLPrimitiveTypeTriangle vertexStart:0 vertexCount:3];
            report[@"draw_encoded"] = @YES;
        }
        [render endEncoding];
        id<MTLBlitCommandEncoder> blit = [command blitCommandEncoder];
        if (!blit) return finish(report, @"blit_encoder_unavailable", 2);
        for (NSUInteger index = 0; index < 4; index++) {
            NSUInteger x = index % 2 ? 48 : 16;
            NSUInteger y = index / 2 ? 48 : 16;
            [blit copyFromTexture:texture sourceSlice:0 sourceLevel:0
                sourceOrigin:MTLOriginMake(x, y, 0) sourceSize:MTLSizeMake(1, 1, 1)
                toBuffer:samples destinationOffset:index * 256
                destinationBytesPerRow:256 destinationBytesPerImage:256];
        }
        [blit endEncoding];
        dispatch_semaphore_t done = dispatch_semaphore_create(0);
        __block MTLCommandBufferStatus status = MTLCommandBufferStatusNotEnqueued;
        __block NSString *gpuError = nil;
        [command addCompletedHandler:^(id<MTLCommandBuffer> completed) {
            status = completed.status;
            gpuError = [completed.error.localizedDescription copy];
            dispatch_semaphore_signal(done);
        }];
        phase("commit_one_offscreen_command");
        report[@"gpu_command_buffers_submitted"] = @1;
        [command commit];
        if (dispatch_semaphore_wait(done, dispatch_time(DISPATCH_TIME_NOW, 8 * NSEC_PER_SEC)) != 0)
            return finish(report, @"gpu_wait_timeout", 2);
        report[@"command_status"] = @(status);
        report[@"gpu_error"] = gpuError ?: @"";
        if (status != MTLCommandBufferStatusCompleted || gpuError)
            return finish(report, @"gpu_command_failed", 2);
        report[@"gpu_executed"] = @YES;
        phase("check_four_pixels");
        const uint8_t frame1[4][4] = {{0,0,255,255}, {0,255,0,255},
                                    {255,0,0,255}, {0,255,255,255}};
        BOOL firstMatch = YES;
        BOOL secondMatch = YES;
        BOOL black = YES;
        NSMutableArray *pixels = [NSMutableArray array];
        for (NSUInteger index = 0; index < 4; index++) {
            const uint8_t *pixel = (const uint8_t *)samples.contents + index * 256;
            [pixels addObject:@[@(pixel[0]), @(pixel[1]), @(pixel[2]), @(pixel[3])]];
            firstMatch = firstMatch && memcmp(pixel, frame1[index], 4) == 0;
            secondMatch = secondMatch && memcmp(pixel, frame1[(index + 2) % 4], 4) == 0;
            const uint8_t clear[4] = {0, 0, 0, 255};
            black = black && memcmp(pixel, clear, 4) == 0;
        }
        BOOL match = expectedFrame == 1 ? firstMatch : secondMatch;
        report[@"sample_bgra"] = pixels;
        report[@"four_samples_match"] = @(match);
        report[@"matches_frame1"] = @(firstMatch);
        report[@"matches_frame2"] = @(secondMatch);
        report[@"matches_clear_black"] = @(black);
        if (wrongFrame)
            return finish(report, firstMatch && !match ? @"expected_wrong_frame_rejection" : @"wrong_frame_control_failed",
                          firstMatch && !match ? 0 : 2);
        if (clearOnly)
            return finish(report, black && !match ? @"expected_clear_only_rejection" : @"clear_only_control_failed",
                          black && !match ? 0 : 2);
        return finish(report, match ? @"palette_readback_match" : @"palette_readback_failed", match ? 0 : 2);
    }
}
