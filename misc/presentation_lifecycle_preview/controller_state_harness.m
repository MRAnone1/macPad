// Synthetic Foundation shims. No UIKit, Metal device, GPU or display is used.
#import <Foundation/Foundation.h>
#import <Metal/Metal.h>
#import <QuartzCore/CAMetalLayer.h>
#import <os/log.h>
#include <math.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#ifndef HOST_SIMULATOR_BRANCH
#error HOST_SIMULATOR_BRANCH must be explicit
#endif
#undef TARGET_OS_SIMULATOR
#define TARGET_OS_SIMULATOR HOST_SIMULATOR_BRANCH

static void Require(BOOL condition, NSString *message) {
    if (!condition) @throw [NSException exceptionWithName:@"HostAssertion" reason:message userInfo:nil];
}
static void Deadline(int value) { (void)value; _Exit(124); }
static void Pump(void) {
    [NSRunLoop.currentRunLoop runUntilDate:[NSDate dateWithTimeIntervalSinceNow:0.005]];
}

typedef NS_ENUM(NSInteger, UIApplicationState) {
    UIApplicationStateActive, UIApplicationStateInactive, UIApplicationStateBackground
};
static NSString *const UIApplicationWillResignActiveNotification = @"UIApplicationWillResignActiveNotification";
static NSString *const UIApplicationDidEnterBackgroundNotification = @"UIApplicationDidEnterBackgroundNotification";
static NSString *const UIApplicationWillEnterForegroundNotification = @"UIApplicationWillEnterForegroundNotification";
static NSString *const UIApplicationDidBecomeActiveNotification = @"UIApplicationDidBecomeActiveNotification";
@interface UIApplication : NSObject
@property(nonatomic) UIApplicationState applicationState;
+ (instancetype)sharedApplication;
@end
@implementation UIApplication
+ (instancetype)sharedApplication {
    static UIApplication *app; static dispatch_once_t once;
    dispatch_once(&once, ^{ app = [UIApplication new]; }); return app;
}
@end
@interface UIView : NSObject
@property(nonatomic) BOOL hidden;
- (void)layoutIfNeeded;
@end
@implementation UIView
- (void)layoutIfNeeded {}
@end
@interface UISegmentedControl : NSObject
@property(nonatomic) NSInteger selectedSegmentIndex;
@property(nonatomic) BOOL enabled;
@end
@implementation UISegmentedControl
@end
@interface UIButton : NSObject
@property(nonatomic) BOOL enabled;
@end
@implementation UIButton
@end
@interface UILabel : NSObject
@property(nonatomic, copy) NSString *text;
@end
@implementation UILabel
@end
@interface PaletteView : UIView
@property(nonatomic) NSUInteger requests;
- (void)setNeedsDisplay;
@end
@implementation PaletteView
- (void)setNeedsDisplay { self.requests += 1; }
@end

// Exact producer Event function and FrameObservation declarations follow.
#include "controller_frame.inc"

@interface FakeBuffer : NSObject
@property(nonatomic, strong) NSMutableData *storage;
- (void *)contents;
@end
@implementation FakeBuffer
- (void *)contents { return self.storage.mutableBytes; }
@end
@interface FakeTexture : NSObject
@property(nonatomic) NSUInteger width;
@property(nonatomic) NSUInteger height;
@property(nonatomic) BOOL badPixels;
@end
@implementation FakeTexture
@end
@interface FakeDrawable : NSObject
@property(nonatomic, strong) FakeTexture *texture;
@property(nonatomic) double time;
@property(nonatomic) NSUInteger number;
@property(nonatomic) BOOL insideCallback;
@property(nonatomic) NSUInteger outsideReads;
@property(nonatomic, copy) MTLDrawablePresentedHandler handler;
- (void)addPresentedHandler:(MTLDrawablePresentedHandler)handler;
- (double)presentedTime;
- (NSUInteger)drawableID;
- (void)deliver;
@end
@implementation FakeDrawable
- (void)addPresentedHandler:(MTLDrawablePresentedHandler)handler { self.handler = handler; }
- (BOOL)checkLifetime {
    if (!self.insideCallback) {
        self.outsideReads += 1;
        return NO;
    }
    return YES;
}
- (double)presentedTime { return [self checkLifetime] ? self.time : 0; }
- (NSUInteger)drawableID { return [self checkLifetime] ? self.number : 0; }
- (void)deliver {
    self.insideCallback = YES;
    @try { if (self.handler) self.handler((id<MTLDrawable>)(id)self); }
    @finally { self.insideCallback = NO; }
}
@end
@interface FakeRender : NSObject
- (void)setRenderPipelineState:(id<MTLRenderPipelineState>)state;
- (void)setFragmentBytes:(const void *)bytes length:(NSUInteger)length atIndex:(NSUInteger)index;
- (void)drawPrimitives:(MTLPrimitiveType)kind vertexStart:(NSUInteger)start vertexCount:(NSUInteger)count;
- (void)endEncoding;
@end
@implementation FakeRender
- (void)setRenderPipelineState:(id<MTLRenderPipelineState>)state { Require(state != nil, @"pipeline argument"); }
- (void)setFragmentBytes:(const void *)bytes length:(NSUInteger)length atIndex:(NSUInteger)index {
    Require(bytes && length == 8 && index == 0, @"fragment size binding");
    const float *size = bytes; Require(size[0] == 64 && size[1] == 64, @"synthetic extent");
}
- (void)drawPrimitives:(MTLPrimitiveType)kind vertexStart:(NSUInteger)start vertexCount:(NSUInteger)count {
    Require(kind == MTLPrimitiveTypeTriangle && start == 0 && count == 3, @"triangle arguments");
}
- (void)endEncoding {}
@end
@interface FakeBlit : NSObject
- (void)copyFromTexture:(id<MTLTexture>)texture sourceSlice:(NSUInteger)slice sourceLevel:(NSUInteger)level
          sourceOrigin:(MTLOrigin)origin sourceSize:(MTLSize)size toBuffer:(id<MTLBuffer>)buffer
     destinationOffset:(NSUInteger)offset destinationBytesPerRow:(NSUInteger)row
 destinationBytesPerImage:(NSUInteger)image;
- (void)endEncoding;
@end
@implementation FakeBlit
- (void)copyFromTexture:(id<MTLTexture>)value sourceSlice:(NSUInteger)slice sourceLevel:(NSUInteger)level
          sourceOrigin:(MTLOrigin)origin sourceSize:(MTLSize)size toBuffer:(id<MTLBuffer>)target
     destinationOffset:(NSUInteger)offset destinationBytesPerRow:(NSUInteger)row
 destinationBytesPerImage:(NSUInteger)image {
    FakeTexture *texture = (id)value; FakeBuffer *buffer = (id)target;
    Require(slice == 0 && level == 0 && origin.z == 0 && size.width == 1 &&
            size.height == 1 && size.depth == 1 && row == 256 && image == 256 &&
            offset % 256 == 0 && offset + 4 <= buffer.storage.length, @"synthetic blit bounds");
    Require((origin.x == 16 || origin.x == 48) && (origin.y == 16 || origin.y == 48), @"sample coordinates");
    const uint8_t expected[4][4] = {{0,0,255,255},{0,255,0,255},{255,0,0,255},{0,255,255,255}};
    NSUInteger quadrant = (origin.y >= texture.height / 2 ? 2 : 0) + (origin.x >= texture.width / 2 ? 1 : 0);
    memcpy((uint8_t *)buffer.contents + offset, expected[quadrant], 4);
    if (texture.badPixels) ((uint8_t *)buffer.contents)[offset] ^= 0x7f;
}
- (void)endEncoding {}
@end
@interface FakeCommand : NSObject
@property(nonatomic) MTLCommandBufferStatus status;
@property(nonatomic, strong) NSError *error;
@property(nonatomic, copy) MTLCommandBufferHandler completion;
@property(nonatomic, strong) FakeDrawable *drawable;
@property(nonatomic) NSUInteger commits;
@property(nonatomic) BOOL omitEncoder;
- (id<MTLRenderCommandEncoder>)renderCommandEncoderWithDescriptor:(MTLRenderPassDescriptor *)pass;
- (id<MTLBlitCommandEncoder>)blitCommandEncoder;
- (void)addCompletedHandler:(MTLCommandBufferHandler)handler;
- (void)presentDrawable:(id<MTLDrawable>)drawable;
- (void)commit;
- (void)complete:(BOOL)success;
@end
@implementation FakeCommand
- (id<MTLRenderCommandEncoder>)renderCommandEncoderWithDescriptor:(MTLRenderPassDescriptor *)pass {
    Require(pass != nil, @"render pass argument");
    return self.omitEncoder ? nil : (id<MTLRenderCommandEncoder>)(id)[FakeRender new];
}
- (id<MTLBlitCommandEncoder>)blitCommandEncoder { return (id<MTLBlitCommandEncoder>)(id)[FakeBlit new]; }
- (void)addCompletedHandler:(MTLCommandBufferHandler)handler { self.completion = handler; }
- (void)presentDrawable:(id<MTLDrawable>)drawable { self.drawable = (id)drawable; }
- (void)commit { self.commits += 1; Require(self.commits == 1, @"duplicate commit"); }
- (void)complete:(BOOL)success {
    Require(self.commits == 1 && self.completion != nil, @"completion without commit");
    self.status = success ? MTLCommandBufferStatusCompleted : MTLCommandBufferStatusError;
    self.error = success ? nil : [NSError errorWithDomain:@"synthetic-command-error" code:1 userInfo:nil];
    self.completion((id<MTLCommandBuffer>)(id)self);
}
@end
@interface FakeQueue : NSObject
@property(nonatomic, strong) NSMutableArray<FakeCommand *> *commands;
@property(nonatomic) BOOL omitEncoder;
- (id<MTLCommandBuffer>)commandBuffer;
@end
@implementation FakeQueue
- (instancetype)init { if ((self = [super init])) self.commands = [NSMutableArray array]; return self; }
- (id<MTLCommandBuffer>)commandBuffer {
    FakeCommand *command = [FakeCommand new]; command.omitEncoder = self.omitEncoder;
    [self.commands addObject:command]; return (id<MTLCommandBuffer>)(id)command;
}
@end
@interface FakeDevice : NSObject
@property(nonatomic) BOOL badPixels;
@property(nonatomic) BOOL omitDrawable;
- (id<MTLBuffer>)newBufferWithLength:(NSUInteger)length options:(MTLResourceOptions)options;
@end
@implementation FakeDevice
- (id<MTLBuffer>)newBufferWithLength:(NSUInteger)length options:(MTLResourceOptions)options {
    Require(length == 1024 && options == MTLResourceStorageModeShared, @"buffer arguments");
    FakeBuffer *buffer = [FakeBuffer new]; buffer.storage = [NSMutableData dataWithLength:length];
    return (id<MTLBuffer>)(id)buffer;
}
@end
@class MTKView;
@protocol HostDrawing <NSObject>
- (void)drawInMTKView:(MTKView *)view;
@end
@interface MTKView : UIView
@property(nonatomic, strong) id<MTLDevice> device;
@property(nonatomic, strong) id<CAMetalDrawable> currentDrawable;
@property(nonatomic, strong) MTLRenderPassDescriptor *currentRenderPassDescriptor;
@property(nonatomic, weak) id<HostDrawing> owner;
@property(nonatomic) NSUInteger drawCalls;
- (void)draw;
@end
@implementation MTKView
- (void)draw {
    self.drawCalls += 1;
    FakeDevice *device = (id)self.device;
    FakeTexture *texture = [FakeTexture new]; texture.width = texture.height = 64;
    texture.badPixels = device.badPixels;
    FakeDrawable *drawable = [FakeDrawable new]; drawable.texture = texture;
    drawable.number = self.drawCalls; drawable.time = 100 + self.drawCalls;
    self.currentDrawable = device.omitDrawable ? nil : (id<CAMetalDrawable>)(id)drawable;
    self.currentRenderPassDescriptor = (MTLRenderPassDescriptor *)(id)[NSObject new];
    [self.owner drawInMTKView:self];
}
@end

@interface PreviewController : NSObject <HostDrawing>
@property(nonatomic, strong) UISegmentedControl *mode;
@property(nonatomic, strong) UILabel *statusLabel;
@property(nonatomic, strong) UIButton *startButton;
@property(nonatomic, strong) UIButton *visibleButton;
@property(nonatomic, strong) UIView *stage;
@property(nonatomic, strong) PaletteView *palette;
@property(nonatomic, strong) MTKView *metalView;
@property(nonatomic, strong) id<MTLCommandQueue> queue;
@property(nonatomic, strong) id<MTLRenderPipelineState> pipeline;
@property(nonatomic, copy) NSString *metalError;
@property(nonatomic, strong) NSMutableArray<NSDictionary *> *events;
@property(nonatomic, copy) NSString *run;
@property(nonatomic, strong) FrameObservation *frame;
@property(nonatomic) BOOL started;
@property(nonatomic) BOOL finished;
@property(nonatomic) BOOL backgroundSeen;
@property(nonatomic) BOOL drawRequested;
@property(nonatomic) NSUInteger droppedEvents;
@property(nonatomic, copy) NSString *outcome;
@property(nonatomic) NSUInteger prepareCalls;
@property(nonatomic) BOOL hostBadPixels;
@property(nonatomic) BOOL hostOmitDrawable;
@property(nonatomic) BOOL hostOmitEncoder;
- (void)prepareMetal;
- (void)record:(NSDictionary *)event;
- (void)modeChanged;
- (void)startRun;
- (void)requestFrame:(NSUInteger)number;
- (void)paletteDrawn;
- (void)frameObserved:(FrameObservation *)frame;
- (void)confirmVisible;
- (void)lifecycle:(NSNotification *)notification;
- (void)fail:(NSString *)message;
- (void)stopRun;
- (void)mtkView:(MTKView *)view drawableSizeWillChange:(CGSize)size;
@end
@implementation PreviewController
#include "controller_methods.inc"
- (void)prepareMetal {
    self.prepareCalls += 1;
    FakeDevice *device = [FakeDevice new]; device.badPixels = self.hostBadPixels;
    device.omitDrawable = self.hostOmitDrawable;
    self.metalView = [MTKView new]; self.metalView.device = (id<MTLDevice>)(id)device;
    self.metalView.owner = self;
    FakeQueue *queue = [FakeQueue new]; queue.omitEncoder = self.hostOmitEncoder;
    self.queue = (id<MTLCommandQueue>)(id)queue;
    self.pipeline = (id<MTLRenderPipelineState>)(id)[NSObject new];
}
@end

static PreviewController *Controller(BOOL metal) {
    UIApplication.sharedApplication.applicationState = UIApplicationStateActive;
    PreviewController *c = [PreviewController new];
    c.mode = [UISegmentedControl new]; c.mode.enabled = YES; c.mode.selectedSegmentIndex = metal ? 1 : 0;
    c.startButton = [UIButton new]; c.startButton.enabled = YES;
    c.visibleButton = [UIButton new]; c.statusLabel = [UILabel new];
    c.palette = [PaletteView new]; c.stage = [UIView new]; c.events = [NSMutableArray array];
    return c;
}
static FakeQueue *Queue(PreviewController *c) { return (id)c.queue; }
static FakeCommand *Last(PreviewController *c) { return Queue(c).commands.lastObject; }
static NSUInteger Commits(PreviewController *c) {
    NSUInteger result = 0; for (FakeCommand *command in Queue(c).commands) result += command.commits;
    return result;
}
static void Notify(PreviewController *c, NSString *name, UIApplicationState state) {
    UIApplication.sharedApplication.applicationState = state;
    [c lifecycle:[NSNotification notificationWithName:name object:nil]];
}
static void HomeReturn(PreviewController *c) {
    Notify(c, UIApplicationWillResignActiveNotification, UIApplicationStateInactive);
    Notify(c, UIApplicationDidEnterBackgroundNotification, UIApplicationStateBackground);
    Notify(c, UIApplicationWillEnterForegroundNotification, UIApplicationStateInactive);
    Notify(c, UIApplicationDidBecomeActiveNotification, UIApplicationStateActive);
}
static void Both(FakeCommand *command, BOOL presentFirst) {
    if (presentFirst) [command.drawable deliver];
    [command complete:YES];
    if (!presentFirst) [command.drawable deliver];
    Pump();
}
static void CompleteRun(PreviewController *c) {
    Require(c.frame.observed && c.visibleButton.enabled, @"frame not ready for synthetic confirmation");
    [c confirmVisible]; HomeReturn(c);
    if (c.mode.selectedSegmentIndex == 0) [c paletteDrawn]; else Both(Last(c), NO);
    Require(c.frame.number == 2 && c.frame.observed, @"second observation missing");
    [c confirmVisible];
    Require(c.finished && [c.outcome isEqualToString:@"two_frames_observed_and_confirmed"], @"completed outcome");
}
static void RunCase(NSMutableArray *cases, NSString *name, void (^body)(void)) {
    @autoreleasepool { body(); [cases addObject:@{@"name": name, @"passed": @YES}]; }
}

static NSMutableDictionary *Tests(void) {
    NSMutableArray *cases = [NSMutableArray array];
    RunCase(cases, @"UIKit active guard and one run", ^{
        PreviewController *c = Controller(NO);
        UIApplication.sharedApplication.applicationState = UIApplicationStateInactive;
        [c startRun]; Require(!c.started && c.palette.requests == 0, @"inactive start");
        UIApplication.sharedApplication.applicationState = UIApplicationStateActive;
        [c startRun]; NSString *run = c.run; [c startRun];
        Require(c.started && c.palette.requests == 1 && c.prepareCalls == 0 && [c.run isEqual:run], @"one UIKit run");
        Require(!c.frame.observed && !c.visibleButton.enabled, @"draw not yet delivered");
        [c paletteDrawn]; CompleteRun(c);
        NSUInteger requests = c.palette.requests; HomeReturn(c); [c startRun];
        Require(requests == 2 && c.palette.requests == 2, @"post-finish resubmission");
    });
    RunCase(cases, @"Inactive interruption is not background return", ^{
        PreviewController *c = Controller(NO); [c startRun]; [c paletteDrawn];
        Notify(c, UIApplicationWillResignActiveNotification, UIApplicationStateInactive);
        Notify(c, UIApplicationDidBecomeActiveNotification, UIApplicationStateActive);
        Require(!c.finished && c.frame.number == 1 && c.palette.requests == 1, @"inactive advanced frame");
        CompleteRun(c);
    });
    RunCase(cases, @"Early inactivity refuses pending observation", ^{
        PreviewController *c = Controller(NO); [c startRun]; FrameObservation *frame = c.frame;
        Notify(c, UIApplicationWillResignActiveNotification, UIApplicationStateInactive);
        [c paletteDrawn]; [c frameObserved:frame]; HomeReturn(c);
        Require(c.finished && !frame.observed && !c.visibleButton.enabled && c.palette.requests == 1, @"late stopped draw");
    });
    RunCase(cases, @"Background requires first confirmation", ^{
        PreviewController *c = Controller(NO); [c startRun]; [c paletteDrawn]; HomeReturn(c);
        Require(c.finished && !c.visibleButton.enabled && c.palette.requests == 1, @"unconfirmed background");
    });
    RunCase(cases, @"Stop invalidates pending UIKit observation", ^{
        PreviewController *c = Controller(NO); [c startRun]; FrameObservation *frame = c.frame;
        [c stopRun]; [c frameObserved:frame]; [c paletteDrawn];
        Require(c.finished && !frame.observed && !c.visibleButton.enabled, @"stop observation guard");
    });
    RunCase(cases, @"Second frame needs its own confirmation before background", ^{
        PreviewController *c = Controller(NO); [c startRun]; [c paletteDrawn];
        [c confirmVisible]; HomeReturn(c); [c paletteDrawn];
        Require(c.frame.number == 2 && !c.frame.humanConfirmed, @"confirmation leaked from first frame");
        HomeReturn(c);
        Require(c.finished && [c.outcome isEqualToString:@"failed_or_stopped"] &&
                c.palette.requests == 2, @"second unconfirmed background accepted");
    });
    for (NSUInteger order = 0; order < 2; order++) {
        RunCase(cases, [NSString stringWithFormat:@"Metal callback order %lu", (unsigned long)order], ^{
            PreviewController *c = Controller(YES); [c startRun];
            FakeCommand *first = Last(c); FrameObservation *frame = c.frame;
            Require(c.prepareCalls == 1 && Commits(c) == 1 && !frame.observed, @"first synthetic commit");
#if HOST_SIMULATOR_BRANCH
            Require(first.drawable.handler == nil, @"simulator registered presentation handler");
            [first complete:YES]; Pump();
#else
            if (order) [first.drawable deliver]; else [first complete:YES];
            Pump(); Require(!frame.observed && !c.visibleButton.enabled, @"one callback accepted");
            if (order) [first complete:YES]; else [first.drawable deliver]; Pump();
#endif
            Require(frame.observed && c.visibleButton.enabled && first.drawable.outsideReads == 0, @"callback observation");
            [c confirmVisible]; HomeReturn(c);
            Require(c.frame != frame && c.frame.number == 2 && !c.frame.observed, @"second frame creation");
            FrameObservation *second = c.frame; NSUInteger before = c.events.count;
            Both(first, YES);
            Require(c.frame == second && !second.observed && !second.gpuCompleted &&
                    !c.visibleButton.enabled && c.events.count > before, @"stale callback changed new frame");
            Both(Last(c), !order); Require(second.observed, @"second callback observation");
            [c confirmVisible]; Require(c.finished && Commits(c) == 2, @"two finite commits");
            Both(first, NO); HomeReturn(c); [c.metalView draw];
            Require(c.finished && c.frame == second && Commits(c) == 2, @"post-finish callbacks submitted");
        });
    }
    RunCase(cases, @"Stopped Metal callbacks cannot enable confirmation", ^{
        PreviewController *c = Controller(YES); [c startRun]; FrameObservation *frame = c.frame;
        FakeCommand *command = Last(c); [c stopRun]; Both(command, YES);
        Require(c.finished && !frame.observed && !frame.gpuCompleted && !c.visibleButton.enabled && Commits(c) == 1,
                @"late callbacks enabled stopped frame");
    });
    RunCase(cases, @"GPU error refuses observation", ^{
        PreviewController *c = Controller(YES); [c startRun]; FakeCommand *command = Last(c);
        [command complete:NO]; [command.drawable deliver]; Pump();
        Require(c.finished && !c.frame.observed && !c.visibleButton.enabled, @"error accepted");
    });
    RunCase(cases, @"Mismatched prescribed pixels refuse observation", ^{
        PreviewController *c = Controller(YES); c.hostBadPixels = YES; [c startRun]; Both(Last(c), NO);
        Require(c.finished && !c.frame.observed && !c.visibleButton.enabled, @"bad pixels accepted");
    });
    for (NSUInteger missing = 0; missing < 2; missing++) {
        RunCase(cases, missing ? @"Missing encoder refuses commit" : @"Missing drawable refuses commit", ^{
            PreviewController *c = Controller(YES); c.hostOmitDrawable = missing == 0; c.hostOmitEncoder = missing == 1;
            [c startRun]; Require(c.finished && !c.frame.observed && Commits(c) == 0, @"missing resource committed");
        });
    }
#if !HOST_SIMULATOR_BRANCH
    for (NSUInteger invalid = 0; invalid < 2; invalid++) {
        RunCase(cases, invalid ? @"Nonfinite presentation refuses observation" : @"Zero presentation refuses observation", ^{
            PreviewController *c = Controller(YES); [c startRun]; FakeCommand *command = Last(c);
            command.drawable.time = invalid ? NAN : 0; [command complete:YES]; [command.drawable deliver]; Pump();
            Require(c.finished && !c.frame.observed && !c.visibleButton.enabled, @"invalid presentation accepted");
        });
    }
#endif
    RunCase(cases, @"Getter sentinel detects receiver outside callback", ^{
        FakeDrawable *drawable = [FakeDrawable new]; drawable.time = 42; drawable.number = 7;
        Require(drawable.presentedTime == 0 && drawable.outsideReads == 1, @"getter sentinel missed outside read");
        __block double time = 0; __block NSUInteger number = 0;
        drawable.handler = ^(id<MTLDrawable> value) { time = value.presentedTime; number = value.drawableID; };
        [drawable deliver];
        Require(time == 42 && number == 7 && drawable.outsideReads == 1, @"getter sentinel rejected callback read");
    });
    RunCase(cases, @"Original record cap and drop count", ^{
        PreviewController *c = Controller(NO);
        for (NSUInteger index = 0; index < 300; index++) [c record:Event(@"synthetic-cap-input", nil, 0, @{})];
        Require(c.events.count == 256 && c.droppedEvents == 44, @"record cap");
    });
    return [@{@"schema": @"macws.controller-state-native-summary.v1",
              @"scope": @"host-copied-controller-synthetic",
              @"variant": HOST_SIMULATOR_BRANCH ? @"simulator-api-branch" : @"device-api-branch",
              @"passed": @YES, @"case_count": @(cases.count), @"cases": cases,
              @"synthetic_inputs": @YES, @"ui_lifecycle_observed": @NO,
              @"gpu_executed": @NO, @"device_acceptance": @NO,
              @"presentation_observed": @NO, @"original_freeze_fixed": @NO,
              @"in_main_deadline_seconds": @10} mutableCopy];
}

int main(void) {
    @autoreleasepool {
        struct sigaction action = {0}; action.sa_handler = Deadline; sigemptyset(&action.sa_mask);
        if (sigaction(SIGALRM, &action, NULL) != 0) return 2;
        alarm(10);
        NSMutableDictionary *report; int status = 0;
        @try { report = Tests(); }
        @catch (NSException *exception) {
            report = [@{@"scope": @"host-copied-controller-synthetic", @"passed": @NO,
                        @"reason": exception.reason ?: @"native exception", @"synthetic_inputs": @YES,
                        @"ui_lifecycle_observed": @NO, @"gpu_executed": @NO,
                        @"device_acceptance": @NO, @"presentation_observed": @NO,
                        @"original_freeze_fixed": @NO} mutableCopy]; status = 1;
        }
        NSData *data = [NSJSONSerialization dataWithJSONObject:report options:NSJSONWritingPrettyPrinted error:nil];
        if (!data || data.length > 65536) return 2;
        fwrite(data.bytes, 1, data.length, stdout); fputc('\n', stdout);
        return status;
    }
}
