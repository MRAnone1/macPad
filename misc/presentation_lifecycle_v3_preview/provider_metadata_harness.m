#import <Foundation/Foundation.h>
#include <signal.h>
#include <unistd.h>
#include "provider_metadata.h"

static NSUInteger getterCalls = 0, resolverCalls = 0;

@interface MWP3HostBase : NSObject
- (double)presentedTime;
@end
@implementation MWP3HostBase
- (double)presentedTime {
    getterCalls++;
    @throw [NSException exceptionWithName:@"GetterMustNotRun" reason:@"metadata only" userInfo:nil];
}
@end
@interface MWP3HostChild : MWP3HostBase
@end
@implementation MWP3HostChild
@end

@interface MWP3HostCategoryDuplicate : MWP3HostBase
- (double)presentedTime;
@end
@implementation MWP3HostCategoryDuplicate
- (double)presentedTime { getterCalls++; return 1; }
@end
@interface MWP3HostCategoryDuplicate (DuplicateSelectorFixture)
- (double)presentedTime;
@end
// This deliberate test category creates ambiguous enumeration metadata.
// It must never be treated as a supported duplicate-dispatch policy.
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wobjc-protocol-method-implementation"
@implementation MWP3HostCategoryDuplicate (DuplicateSelectorFixture)
- (double)presentedTime { getterCalls++; return 2; }
@end
#pragma clang diagnostic pop

@interface MWP3HostMissing : NSObject
@end
@implementation MWP3HostMissing
+ (BOOL)resolveInstanceMethod:(SEL)selector {
    resolverCalls++;
    return [super resolveInstanceMethod:selector];
}
@end

@interface MWP3HostWrongABI : NSObject
- (id)presentedTime;
@end
@implementation MWP3HostWrongABI
- (id)presentedTime { getterCalls++; return nil; }
@end

static void MWP3Deadline(int signalNumber) {
    (void)signalNumber;
    _exit(124);
}

static void MWP3Require(BOOL condition, NSString *name, NSMutableArray *cases) {
    if (!condition) {
        fprintf(stderr, "metadata harness failed: %s\n", name.UTF8String);
        exit(2);
    }
    [cases addObject:name];
}

static NSMutableData *MWP3UUIDFixture(void) {
    struct mach_header_64 header = {0};
    header.magic = MH_MAGIC_64;
    header.ncmds = 1;
    header.sizeofcmds = sizeof(struct uuid_command);
    struct uuid_command uuid = {0};
    uuid.cmd = LC_UUID;
    uuid.cmdsize = sizeof(uuid);
    const uint8_t value[16] = {0x12,0x34,0x56,0x78,0x9a,0xbc,0x4d,0xef,0x8a,0xbc,0xde,0xf0,0x12,0x34,0x56,0x78};
    memcpy(uuid.uuid, value, sizeof(value));
    NSMutableData *data = [NSMutableData dataWithBytes:&header length:sizeof(header)];
    [data appendBytes:&uuid length:sizeof(uuid)];
    return data;
}

int main(void) {
    struct sigaction action = {0};
    action.sa_handler = MWP3Deadline;
    sigemptyset(&action.sa_mask);
    if (sigaction(SIGALRM, &action, NULL) != 0) return 2;
    alarm(10);
    @autoreleasepool {
        NSMutableArray *cases = [NSMutableArray array];
        NSDictionary *base = MWP3ProviderMetadata([MWP3HostBase new]);
        NSDictionary *child = MWP3ProviderMetadata([MWP3HostChild new]);
        NSDictionary *missing = MWP3ProviderMetadata([MWP3HostMissing new]);
        NSDictionary *wrong = MWP3ProviderMetadata([MWP3HostWrongABI new]);
        NSDictionary *absent = MWP3ProviderMetadata(nil);
        NSDictionary *duplicate = MWP3ProviderMetadata([MWP3HostCategoryDuplicate new]);
        MWP3Require([base[@"lookup_status"] isEqual:@"resolved"], @"own-image-provider-resolved", cases);
        MWP3Require([base[@"method_return_type"] isEqual:@"d"] &&
                    [base[@"method_argument_count"] isEqual:@2], @"double-getter-abi-recorded", cases);
        MWP3Require([child[@"class_name"] isEqual:@"MWP3HostChild"] &&
                    [child[@"lookup_status"] isEqual:@"resolved"] &&
                    [child[@"implementation_image_uuid"] isEqual:base[@"implementation_image_uuid"]],
                    @"inherited-method-concrete-class-retained", cases);
        MWP3Require([missing[@"lookup_status"] isEqual:@"method_unavailable"] && resolverCalls == 0,
                    @"missing-method-does-not-resolve", cases);
        MWP3Require([wrong[@"method_return_type"] isEqual:@"@"] &&
                    [wrong[@"lookup_status"] isEqual:@"resolved"], @"wrong-abi-recorded-not-invoked", cases);
        unsigned int duplicateCount = 0, duplicateMatches = 0;
        Method *duplicateMethods = class_copyMethodList(MWP3HostCategoryDuplicate.class, &duplicateCount);
        for (unsigned int index = 0; index < duplicateCount; index++) {
            if (sel_isEqual(method_getName(duplicateMethods[index]), @selector(presentedTime))) duplicateMatches++;
        }
        free(duplicateMethods);
        MWP3Require(duplicateMatches >= 2 &&
                    [duplicate[@"lookup_status"] isEqual:@"method_unavailable"] &&
                    duplicate[@"method_encoding"] == NSNull.null &&
                    duplicate[@"method_return_type"] == NSNull.null &&
                    duplicate[@"method_argument_count"] == NSNull.null &&
                    duplicate[@"implementation_image"] == NSNull.null &&
                    duplicate[@"implementation_image_uuid"] == NSNull.null,
                    @"duplicate-selector-refused-without-superclass-fallback", cases);
        MWP3Require(getterCalls == 0, @"throwing-and-wrong-getters-never-invoked", cases);
        MWP3Require([absent[@"lookup_status"] isEqual:@"object_unavailable"] &&
                    absent[@"class_name"] == NSNull.null, @"missing-object-explicit-unknown", cases);
        MWP3Require([base[@"implementation_image"] rangeOfString:@"/"].location == NSNotFound,
                    @"image-name-has-no-path", cases);
        MWP3Require([base[@"observation_began_uptime_seconds"] doubleValue] <=
                    [base[@"observation_ended_uptime_seconds"] doubleValue], @"own-observation-span", cases);

        NSMutableData *fixture = MWP3UUIDFixture();
        MWP3Require([MWP3ImageUUID(fixture.bytes, fixture.length) isEqual:@"12345678-9ABC-4DEF-8ABC-DEF012345678"],
                    @"known-uuid", cases);
        BOOL truncatedRefused = YES;
        for (size_t length = 0; length < fixture.length; length++) {
            if (MWP3ImageUUID(fixture.bytes, length)) truncatedRefused = NO;
        }
        MWP3Require(truncatedRefused, @"all-truncated-prefixes-refused", cases);
        MWP3Require(MWP3ImageUUID(NULL, fixture.length) == nil, @"null-buffer-refused", cases);
        NSMutableData *bad = [fixture mutableCopy];
        ((struct mach_header_64 *)bad.mutableBytes)->magic = MH_CIGAM_64;
        MWP3Require(MWP3ImageUUID(bad.bytes, bad.length) == nil, @"unsupported-magic-refused", cases);
        bad = [fixture mutableCopy];
        ((struct mach_header_64 *)bad.mutableBytes)->ncmds = MWP3MaxLoadCommands + 1;
        MWP3Require(MWP3ImageUUID(bad.bytes, bad.length) == nil, @"command-count-bound", cases);
        bad = [fixture mutableCopy];
        ((struct mach_header_64 *)bad.mutableBytes)->sizeofcmds = MWP3MaxCommandBytes + 1;
        MWP3Require(MWP3ImageUUID(bad.bytes, bad.length) == nil, @"command-byte-bound", cases);
        bad = [fixture mutableCopy];
        struct uuid_command *uuid = (struct uuid_command *)((uint8_t *)bad.mutableBytes + sizeof(struct mach_header_64));
        uuid->cmdsize = 0;
        MWP3Require(MWP3ImageUUID(bad.bytes, bad.length) == nil, @"zero-command-size-refused", cases);
        uuid->cmdsize = sizeof(*uuid) - 1;
        MWP3Require(MWP3ImageUUID(bad.bytes, bad.length) == nil, @"unaligned-command-size-refused", cases);
        uuid->cmdsize = sizeof(*uuid) + 8;
        MWP3Require(MWP3ImageUUID(bad.bytes, bad.length) == nil, @"command-past-extent-refused", cases);
        bad = [fixture mutableCopy];
        uuid = (struct uuid_command *)((uint8_t *)bad.mutableBytes + sizeof(struct mach_header_64));
        uuid->cmd = LC_SEGMENT_64;
        MWP3Require(MWP3ImageUUID(bad.bytes, bad.length) == nil, @"missing-uuid-refused", cases);
        bad = [fixture mutableCopy];
        uuid = (struct uuid_command *)((uint8_t *)bad.mutableBytes + sizeof(struct mach_header_64));
        memset(uuid->uuid, 0, sizeof(uuid->uuid));
        MWP3Require(MWP3ImageUUID(bad.bytes, bad.length) == nil, @"zero-uuid-refused", cases);
        bad = [fixture mutableCopy];
        [bad appendBytes:(const uint8_t *)fixture.bytes + sizeof(struct mach_header_64) length:sizeof(struct uuid_command)];
        ((struct mach_header_64 *)bad.mutableBytes)->ncmds = 2;
        ((struct mach_header_64 *)bad.mutableBytes)->sizeofcmds = 2 * sizeof(struct uuid_command);
        MWP3Require(MWP3ImageUUID(bad.bytes, bad.length) == nil, @"duplicate-uuid-refused", cases);
        bad = [fixture mutableCopy];
        ((struct mach_header_64 *)bad.mutableBytes)->ncmds = 0;
        MWP3Require(MWP3ImageUUID(bad.bytes, bad.length) == nil, @"declared-tail-not-ignored", cases);

        NSDictionary *output = @{
            @"scope": @"host-provider-metadata-only", @"cases": cases,
            @"case_count": @(cases.count), @"getter_calls": @(getterCalls), @"resolver_calls": @(resolverCalls),
            @"device_acceptance": @NO, @"presentation_verified": @NO, @"original_freeze_fixed": @NO,
            @"gpu_requested": @NO, @"ui_requested": @NO,
            @"observations": @[base, child, missing, wrong, absent, duplicate] };
        NSData *data = [NSJSONSerialization dataWithJSONObject:output options:NSJSONWritingSortedKeys error:nil];
        if (!data) return 2;
        fwrite(data.bytes, 1, data.length, stdout);
        fputc('\n', stdout);
    }
    alarm(0);
    return 0;
}
