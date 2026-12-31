// Synthetic Foundation shims for v3. No UIKit, Metal device, GPU or display is used.
// snapshotAt:lifecycle: is a metadata stand-in; real getters/layout are excluded.
#import <Foundation/Foundation.h>
#import <Metal/Metal.h>
#import <QuartzCore/CAMetalLayer.h>
#import <os/log.h>
#include <math.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "provider_metadata.h"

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
@property(nonatomic, strong) NSObject *window;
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
static const NSUInteger UIControlStateNormal = 0;
@interface UIButton : NSObject
@property(nonatomic) BOOL enabled;
@property(nonatomic, copy) NSString *title;
- (void)setTitle:(NSString *)title forState:(NSUInteger)state;
@end
@implementation UIButton
- (void)setTitle:(NSString *)title forState:(NSUInteger)state {
    Require(state == UIControlStateNormal, @"button state"); self.title = title;
}
@end
@interface UILabel : NSObject
@property(nonatomic, copy) NSString *text;
@end
@implementation UILabel
@end
@interface PaletteView : UIView
@property(nonatomic) NSUInteger requests;
@property(nonatomic) NSUInteger frameNumber;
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
@property(nonatomic) BOOL forceFirstPalette;
@end
@implementation FakeTexture
@end
@interface FakeDrawable : NSObject
@property(nonatomic, strong) FakeTexture *texture;
@property(nonatomic) double time;
@property(nonatomic) NSUInteger number;
@property(nonatomic) BOOL insideCallback;
@property(nonatomic) NSUInteger outsideReads;
@property(nonatomic, strong) NSMutableArray<NSString *> *getterOrder;
@property(nonatomic, copy) MTLDrawablePresentedHandler handler;
- (void)addPresentedHandler:(MTLDrawablePresentedHandler)handler;
- (double)presentedTime;
- (NSUInteger)drawableID;
- (void)deliver;
@end
@implementation FakeDrawable
- (instancetype)init {
    if ((self = [super init])) self.getterOrder = [NSMutableArray array];
    return self;
}
- (void)addPresentedHandler:(MTLDrawablePresentedHandler)handler { self.handler = handler; }
- (BOOL)checkLifetime {
    if (!self.insideCallback) {
        self.outsideReads += 1;
        return NO;
    }
    return YES;
}
- (double)presentedTime {
    [self.getterOrder addObject:@"presentedTime"];
    return [self checkLifetime] ? self.time : 0;
}
- (NSUInteger)drawableID {
    [self.getterOrder addObject:@"drawableID"];
    return self.number;
}
- (void)deliver {
    self.insideCallback = YES;
    @try { if (self.handler) self.handler((id<MTLDrawable>)(id)self); }
    @finally { self.insideCallback = NO; }
}
@end
@interface FakeRender : NSObject
@property(nonatomic) uint32_t frameNumber;
@property(nonatomic) BOOL sizeBound;
- (void)setRenderPipelineState:(id<MTLRenderPipelineState>)state;
- (void)setFragmentBytes:(const void *)bytes length:(NSUInteger)length atIndex:(NSUInteger)index;
- (void)drawPrimitives:(MTLPrimitiveType)kind vertexStart:(NSUInteger)start vertexCount:(NSUInteger)count;
- (void)endEncoding;
@end
@implementation FakeRender
- (void)setRenderPipelineState:(id<MTLRenderPipelineState>)state { Require(state != nil, @"pipeline argument"); }
- (void)setFragmentBytes:(const void *)bytes length:(NSUInteger)length atIndex:(NSUInteger)index {
    Require(bytes != NULL, @"binding bytes");
    if (index == 0) {
        Require(length == 8, @"fragment size binding");
        const float *size = bytes; Require(size[0] == 64 && size[1] == 64, @"synthetic extent");
        self.sizeBound = YES;
    } else {
        Require(index == 1 && length == sizeof(uint32_t), @"fragment frame binding");
        self.frameNumber = *(const uint32_t *)bytes;
        Require(self.frameNumber == 1 || self.frameNumber == 2, @"fragment frame number");
    }
}
- (void)drawPrimitives:(MTLPrimitiveType)kind vertexStart:(NSUInteger)start vertexCount:(NSUInteger)count {
    Require(kind == MTLPrimitiveTypeTriangle && start == 0 && count == 3, @"triangle arguments");
    Require(self.sizeBound && self.frameNumber >= 1 && self.frameNumber <= 2, @"frame bindings absent");
}
- (void)endEncoding {}
@end
@interface FakeBlit : NSObject
@property(nonatomic, strong) FakeRender *renderer;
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
    NSUInteger expectedIndex = self.renderer.frameNumber == 2 && !texture.forceFirstPalette ? (quadrant + 2) % 4 : quadrant;
    memcpy((uint8_t *)buffer.contents + offset, expected[expectedIndex], 4);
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
@property(nonatomic, strong) FakeRender *renderer;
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
    self.renderer = [FakeRender new];
    return self.omitEncoder ? nil : (id<MTLRenderCommandEncoder>)(id)self.renderer;
}
- (id<MTLBlitCommandEncoder>)blitCommandEncoder {
    FakeBlit *blit = [FakeBlit new]; blit.renderer = self.renderer;
    return (id<MTLBlitCommandEncoder>)(id)blit;
}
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
@property(nonatomic) BOOL forceFirstPalette;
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
    texture.badPixels = device.badPixels; texture.forceFirstPalette = device.forceFirstPalette;
    FakeDrawable *drawable = [FakeDrawable new]; drawable.texture = texture;
    drawable.number = self.drawCalls; drawable.time = 100 + self.drawCalls;
    self.currentDrawable = device.omitDrawable ? nil : (id<CAMetalDrawable>)(id)drawable;
    self.currentRenderPassDescriptor = (MTLRenderPassDescriptor *)(id)[NSObject new];
    [self.owner drawInMTKView:self];
}
@end

@interface PreviewController : NSObject <HostDrawing>
@property(nonatomic, strong) UISegmentedControl *mode;
@property(nonatomic, strong) UISegmentedControl *trigger;
@property(nonatomic, strong) UIButton *secondButton;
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
@property(nonatomic) BOOL returnSeen;
@property(nonatomic) BOOL manualSecondArmed;
@property(nonatomic) NSUInteger snapshotCalls;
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
- (void)paletteDrawnNumber:(NSUInteger)number;
- (void)drawSecondFrame;
- (NSString *)triggerName;
- (void)snapshotAt:(NSString *)point lifecycle:(NSString *)name;
- (void)frameObserved:(FrameObservation *)frame;
- (void)confirmVisible;
- (void)lifecycle:(NSNotification *)notification;
- (void)fail:(NSString *)message;
- (void)stopRun;
- (void)mtkView:(MTKView *)view drawableSizeWillChange:(CGSize)size;
@end
@implementation PreviewController
#include "controller_methods.inc"
- (void)snapshotAt:(NSString *)point lifecycle:(NSString *)name {
    (void)point; (void)name; self.snapshotCalls += 1;
    // Explicit stand-in: no real UIView/layer/window/scene getter is executed.
}
- (void)prepareMetal {
    self.prepareCalls += 1;
    FakeDevice *device = [FakeDevice new]; device.badPixels = self.hostBadPixels;
    device.omitDrawable = self.hostOmitDrawable;
    self.metalView = [MTKView new]; self.metalView.device = (id<MTLDevice>)(id)device;
    self.metalView.owner = self; self.metalView.window = [NSObject new];
    FakeQueue *queue = [FakeQueue new]; queue.omitEncoder = self.hostOmitEncoder;
    self.queue = (id<MTLCommandQueue>)(id)queue;
    self.pipeline = (id<MTLRenderPipelineState>)(id)[NSObject new];
}
@end

static PreviewController *Controller(BOOL metal) {
    UIApplication.sharedApplication.applicationState = UIApplicationStateActive;
    PreviewController *c = [PreviewController new];
    c.mode = [UISegmentedControl new]; c.mode.enabled = YES; c.mode.selectedSegmentIndex = metal ? 1 : 0;
    c.trigger = [UISegmentedControl new]; c.trigger.enabled = YES; c.trigger.selectedSegmentIndex = 0;
    c.secondButton = [UIButton new];
    c.startButton = [UIButton new]; c.startButton.enabled = YES;
    c.visibleButton = [UIButton new]; c.statusLabel = [UILabel new];
    c.palette = [PaletteView new]; c.palette.window = [NSObject new];
    c.stage = [UIView new]; c.events = [NSMutableArray array];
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
    if (c.mode.selectedSegmentIndex == 0) [c paletteDrawnNumber:c.frame.number]; else Both(Last(c), NO);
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
        [c paletteDrawnNumber:c.frame.number]; CompleteRun(c);
        NSUInteger requests = c.palette.requests; HomeReturn(c); [c startRun];
        Require(requests == 2 && c.palette.requests == 2, @"post-finish resubmission");
    });
    RunCase(cases, @"Inactive interruption is not background return", ^{
        PreviewController *c = Controller(NO); [c startRun]; [c paletteDrawnNumber:c.frame.number];
        Notify(c, UIApplicationWillResignActiveNotification, UIApplicationStateInactive);
        Notify(c, UIApplicationDidBecomeActiveNotification, UIApplicationStateActive);
        Require(!c.finished && c.frame.number == 1 && c.palette.requests == 1, @"inactive advanced frame");
        CompleteRun(c);
    });
    RunCase(cases, @"Early inactivity refuses pending observation", ^{
        PreviewController *c = Controller(NO); [c startRun]; FrameObservation *frame = c.frame;
        Notify(c, UIApplicationWillResignActiveNotification, UIApplicationStateInactive);
        [c paletteDrawnNumber:c.frame.number]; [c frameObserved:frame]; HomeReturn(c);
        Require(c.finished && !frame.observed && !c.visibleButton.enabled && c.palette.requests == 1, @"late stopped draw");
    });
    RunCase(cases, @"Background requires first confirmation", ^{
        PreviewController *c = Controller(NO); [c startRun]; [c paletteDrawnNumber:c.frame.number]; HomeReturn(c);
        Require(c.finished && !c.visibleButton.enabled && c.palette.requests == 1, @"unconfirmed background");
    });
    RunCase(cases, @"Stop invalidates pending UIKit observation", ^{
        PreviewController *c = Controller(NO); [c startRun]; FrameObservation *frame = c.frame;
        [c stopRun]; [c frameObserved:frame]; [c paletteDrawnNumber:c.frame.number];
        Require(c.finished && !frame.observed && !c.visibleButton.enabled, @"stop observation guard");
    });
    RunCase(cases, @"Second frame needs its own confirmation before background", ^{
        PreviewController *c = Controller(NO); [c startRun]; [c paletteDrawnNumber:c.frame.number];
        [c confirmVisible]; HomeReturn(c); [c paletteDrawnNumber:c.frame.number];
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
    RunCase(cases, @"Manual UIKit early and duplicate taps stay bounded", ^{
        PreviewController *c = Controller(NO); c.trigger.selectedSegmentIndex = 1;
        [c drawSecondFrame]; Require(!c.started && c.palette.requests == 0, @"prestart tap");
        [c startRun]; [c drawSecondFrame];
        Require(c.frame.number == 1 && c.palette.requests == 1, @"early pending tap advanced");
        [c paletteDrawnNumber:1]; [c confirmVisible]; [c drawSecondFrame];
        Require(c.palette.requests == 1 && !c.manualSecondArmed, @"prebackground tap advanced");
        HomeReturn(c);
        Require(c.manualSecondArmed && c.secondButton.enabled && c.frame.number == 1 && c.palette.requests == 1,
                @"manual return submitted automatically");
        [c drawSecondFrame]; [c drawSecondFrame]; [c requestFrame:2];
        Require(c.frame.number == 2 && !c.manualSecondArmed && !c.secondButton.enabled && c.palette.requests == 2,
                @"duplicate manual request");
        Require(c.palette.frameNumber == 2, @"UIKit fixture frame missing");
        [c paletteDrawnNumber:1]; Require(!c.frame.observed, @"stale UIKit frame accepted");
        [c paletteDrawnNumber:2];
        Require([c.visibleButton.title containsString:@"Blue/yellow"], @"wrong confirmation label");
        [c confirmVisible];
        Require(c.finished && [c.outcome isEqualToString:@"two_frames_observed_and_confirmed"], @"manual outcome");
        [c drawSecondFrame]; [c startRun]; Require(c.palette.requests == 2, @"manual finished resubmission");
    });
    RunCase(cases, @"Manual inactive interruption after return fails closed", ^{
        PreviewController *c = Controller(NO); c.trigger.selectedSegmentIndex = 1;
        [c startRun]; [c paletteDrawnNumber:1]; [c confirmVisible]; HomeReturn(c);
        Notify(c, UIApplicationWillResignActiveNotification, UIApplicationStateInactive);
        Notify(c, UIApplicationDidBecomeActiveNotification, UIApplicationStateActive); [c drawSecondFrame];
        Require(c.finished && !c.manualSecondArmed && !c.secondButton.enabled && c.palette.requests == 1,
                @"inactive manual return rearmed");
    });
    RunCase(cases, @"Manual additional background fails without another draw", ^{
        PreviewController *c = Controller(NO); c.trigger.selectedSegmentIndex = 1;
        [c startRun]; [c paletteDrawnNumber:1]; [c confirmVisible]; HomeReturn(c);
        Notify(c, UIApplicationDidEnterBackgroundNotification, UIApplicationStateBackground);
        Notify(c, UIApplicationDidBecomeActiveNotification, UIApplicationStateActive); [c drawSecondFrame];
        Require(c.finished && c.palette.requests == 1, @"repeated background manual draw");
    });
    RunCase(cases, @"Manual Stop before tap prevents second submission", ^{
        PreviewController *c = Controller(YES); c.trigger.selectedSegmentIndex = 1;
        [c startRun]; FakeCommand *first = Last(c); Both(first, NO); [c confirmVisible]; HomeReturn(c);
        [c stopRun]; [c drawSecondFrame]; Both(first, YES);
        Require(c.finished && !c.secondButton.enabled && Commits(c) == 1 && c.frame.number == 1,
                @"stopped manual draw");
    });
    RunCase(cases, @"Detached manual window refuses second submission", ^{
        PreviewController *c = Controller(NO); c.trigger.selectedSegmentIndex = 1;
        [c startRun]; [c paletteDrawnNumber:1]; [c confirmVisible]; HomeReturn(c);
        c.palette.window = nil; [c drawSecondFrame];
        Require(c.finished && c.palette.requests == 1, @"detached manual draw");
    });
    RunCase(cases, @"Wrong frame numbers and early second request have no effect", ^{
        PreviewController *c = Controller(NO); [c startRun];
        [c requestFrame:0]; [c requestFrame:3]; [c requestFrame:1]; [c requestFrame:2];
        Require(c.palette.requests == 1 && c.frame.number == 1, @"request sequence bypass");
    });
    for (NSUInteger order = 0; order < 2; order++) {
        RunCase(cases, [NSString stringWithFormat:@"Manual Metal frame-specific callback order %lu", (unsigned long)order], ^{
            PreviewController *c = Controller(YES); c.trigger.selectedSegmentIndex = 1;
            [c startRun]; Both(Last(c), order); [c confirmVisible]; HomeReturn(c);
            Require(Commits(c) == 1 && c.manualSecondArmed, @"manual Metal return submitted");
            [c drawSecondFrame]; [c drawSecondFrame]; Both(Last(c), !order);
            Require(c.frame.number == 2 && c.frame.observed && Commits(c) == 2, @"manual second Metal observation");
            [c confirmVisible]; Require(c.finished, @"manual Metal outcome");
        });
    }
    RunCase(cases, @"First-frame samples cannot satisfy second-frame fixture", ^{
        PreviewController *c = Controller(YES); [c startRun]; Both(Last(c), NO); [c confirmVisible];
        ((FakeDevice *)(id)c.metalView.device).forceFirstPalette = YES;
        HomeReturn(c); Both(Last(c), YES);
        Require(c.finished && !c.frame.observed && !c.visibleButton.enabled && Commits(c) == 2,
                @"old palette accepted for second frame");
    });
#if !HOST_SIMULATOR_BRANCH
    RunCase(cases, @"Manual second zero timestamp refuses observation", ^{
        PreviewController *c = Controller(YES); c.trigger.selectedSegmentIndex = 1;
        [c startRun]; Both(Last(c), NO); [c confirmVisible]; HomeReturn(c); [c drawSecondFrame];
        Last(c).drawable.time = 0; Both(Last(c), YES);
        Require(c.finished && !c.frame.observed && !c.visibleButton.enabled && Commits(c) == 2,
                @"manual zero second presentation accepted");
    });
#endif
    RunCase(cases, @"Provider metadata is bounded to acquisitions and callbacks", ^{
        PreviewController *c = Controller(YES); [c startRun]; FakeCommand *command = Last(c);
        NSArray *acquired = [c.events filteredArrayUsingPredicate:
            [NSPredicate predicateWithFormat:@"event == 'drawable_acquired'"]];
        Require(acquired.count == 1, @"acquisition event count");
        NSDictionary *provider = acquired[0][@"provider"];
        Require([provider[@"class_name"] isEqualToString:@"FakeDrawable"], @"actual acquired class");
        Require([provider[@"lookup_status"] isEqualToString:@"resolved"], @"host method image UUID");
#if !HOST_SIMULATOR_BRANCH
        Require([command.drawable.getterOrder isEqual:@[@"drawableID"]], @"metadata called a getter");
#else
        Require(command.drawable.getterOrder.count == 0 && acquired[0][@"drawable_id"] == NSNull.null,
                @"simulator acquisition API unavailable");
#endif
        Both(command, NO);
#if !HOST_SIMULATOR_BRANCH
        Require([command.drawable.getterOrder isEqual:@[@"drawableID", @"presentedTime", @"drawableID"]],
                @"callback getter order changed");
        NSArray *callbacks = [c.events filteredArrayUsingPredicate:
            [NSPredicate predicateWithFormat:@"event == 'drawable_presented'"]];
        Require(callbacks.count == 1 && [callbacks[0][@"same_object_as_acquisition"] boolValue],
                @"callback object equality");
        Require([callbacks[0][@"provider"][@"class_name"] isEqualToString:@"FakeDrawable"],
                @"actual callback class");
#else
        Require(command.drawable.getterOrder.count == 0, @"simulator callback getter");
#endif
        Require(Commits(c) == 1 && c.frame.observed, @"metadata changed finite submission");
    });
#if !HOST_SIMULATOR_BRANCH
    RunCase(cases, @"Different callback object is reported without exporting addresses", ^{
        PreviewController *c = Controller(YES); [c startRun]; FakeCommand *command = Last(c);
        FakeDrawable *other = [FakeDrawable new]; other.time = 123; other.number = 999;
        other.handler = command.drawable.handler;
        [command complete:YES]; [other deliver]; Pump();
        NSArray *callbacks = [c.events filteredArrayUsingPredicate:
            [NSPredicate predicateWithFormat:@"event == 'drawable_presented'"]];
        Require(callbacks.count == 1 && ![callbacks[0][@"same_object_as_acquisition"] boolValue],
                @"different callback object hidden");
        Require([callbacks[0][@"drawable_id"] unsignedIntegerValue] == 999,
                @"callback ID replaced with acquisition ID");
        Require(c.frame.observed && Commits(c) == 1, @"callback state guard altered");
    });
    RunCase(cases, @"Presentation handler does not retain its acquired drawable", ^{
        PreviewController *c = Controller(YES); [c startRun]; FakeCommand *command = Last(c);
        __weak FakeDrawable *weakDrawable = command.drawable;
        c.metalView.currentDrawable = nil;
        command.drawable = nil;
        Require(weakDrawable == nil, @"drawable retained by its own handler");
    });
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
    return [@{@"schema": @"macws.controller-state-native-summary.v3",
              @"scope": @"host-copied-controller-v3-synthetic",
              @"variant": HOST_SIMULATOR_BRANCH ? @"simulator-api-branch" : @"device-api-branch",
              @"passed": @YES, @"case_count": @(cases.count), @"cases": cases,
              @"synthetic_inputs": @YES, @"ui_metadata_getters_executed": @NO, @"ui_lifecycle_observed": @NO,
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
            report = [@{@"scope": @"host-copied-controller-v3-synthetic", @"passed": @NO,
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
