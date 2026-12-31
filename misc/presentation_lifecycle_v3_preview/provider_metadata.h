#ifndef MACWS_PRESENTATION_V3_PROVIDER_METADATA_H
#define MACWS_PRESENTATION_V3_PROVIDER_METADATA_H

#import <Foundation/Foundation.h>
#include <objc/runtime.h>
#include <dlfcn.h>
#include <mach-o/loader.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* Diagnostic metadata only. Never invoke a getter or modify runtime metadata.
 * These limits bound our traversal/copying. class_copyMethodList itself
 * allocates the class's actual list before its returned count can be checked.
 */
enum { MWP3MaxClassDepth = 32, MWP3MaxMethods = 4096,
       MWP3MaxLoadCommands = 4096, MWP3MaxCommandBytes = 1024 * 1024 };

static NSString *MWP3BoundedString(const char *text, size_t limit) {
    if (!text) return nil;
    size_t length = strnlen(text, limit);
    if (length == 0 || length == limit) return nil;
    return [[NSString alloc] initWithBytes:text length:length encoding:NSUTF8StringEncoding];
}

/* Parse only the supplied native 64-bit Mach-O header/load-command bytes.
 * A matching UUID is returned only after every declared command is checked.
 * This helper is safe for bounded synthetic buffers; it does not dereference
 * image-relative offsets, walk sections or inspect implementation code.
 */
static NSString *MWP3ImageUUID(const void *bytes, size_t length) {
    if (!bytes || length < sizeof(struct mach_header_64)) return nil;
    struct mach_header_64 header;
    memcpy(&header, bytes, sizeof(header));
    if (header.magic != MH_MAGIC_64 || header.ncmds > MWP3MaxLoadCommands ||
        header.sizeofcmds > MWP3MaxCommandBytes ||
        header.sizeofcmds > length - sizeof(header) ||
        header.ncmds > header.sizeofcmds / sizeof(struct load_command)) return nil;
    size_t cursor = sizeof(header), end = sizeof(header) + header.sizeofcmds;
    BOOL found = NO;
    uint8_t uuidBytes[16] = {0};
    for (uint32_t index = 0; index < header.ncmds; index++) {
        if (end - cursor < sizeof(struct load_command)) return nil;
        struct load_command command;
        memcpy(&command, (const uint8_t *)bytes + cursor, sizeof(command));
        if (command.cmdsize < sizeof(command) || command.cmdsize % 8 != 0 ||
            command.cmdsize > end - cursor) return nil;
        if (command.cmd == LC_UUID) {
            if (found || command.cmdsize != sizeof(struct uuid_command)) return nil;
            struct uuid_command uuid;
            memcpy(&uuid, (const uint8_t *)bytes + cursor, sizeof(uuid));
            memcpy(uuidBytes, uuid.uuid, sizeof(uuidBytes));
            found = YES;
        }
        cursor += command.cmdsize;
    }
    if (!found || cursor != end) return nil;
    uint8_t any = 0;
    for (size_t index = 0; index < sizeof(uuidBytes); index++) any |= uuidBytes[index];
    if (!any) return nil;
    return [[[NSUUID alloc] initWithUUIDBytes:uuidBytes] UUIDString];
}

/* imageBase must be the load address returned by dladdr for this process's
 * mapped implementation. We trust dyld's mapped header extent, bounded above;
 * this is not a general arbitrary-address memory validator or a file hash.
 */
static NSString *MWP3LoadedImageUUID(const void *imageBase) {
    if (!imageBase) return nil;
    struct mach_header_64 header;
    memcpy(&header, imageBase, sizeof(header));
    if (header.magic != MH_MAGIC_64 || header.sizeofcmds > MWP3MaxCommandBytes ||
        header.ncmds > MWP3MaxLoadCommands) return nil;
    return MWP3ImageUUID(imageBase, sizeof(header) + header.sizeofcmds);
}

static NSDictionary *MWP3ProviderMetadata(id object) {
    double began = NSProcessInfo.processInfo.systemUptime;
    NSMutableDictionary *result = [@{
        @"lookup_status": @"object_unavailable", @"class_name": NSNull.null,
        @"selector": @"presentedTime", @"method_encoding": NSNull.null,
        @"method_return_type": NSNull.null, @"method_argument_count": NSNull.null,
        @"implementation_image": NSNull.null, @"implementation_image_uuid": NSNull.null,
        @"observation_began_uptime_seconds": @(began) } mutableCopy];
    if (object) {
        result[@"lookup_status"] = @"class_unavailable";
        Class concreteClass = object_getClass(object);
        NSString *className = concreteClass ? MWP3BoundedString(class_getName(concreteClass), 256) : nil;
        if (concreteClass && className) {
            result[@"class_name"] = className;
            result[@"lookup_status"] = @"method_unavailable";
            Method method = NULL;
            Class currentClass = concreteClass;
            // Avoid class_getInstanceMethod/class_getMethodImplementation:
            // method resolution may execute class code for missing selectors.
            for (NSUInteger depth = 0; currentClass && depth < MWP3MaxClassDepth; depth++) {
                unsigned int count = 0;
                Method *methods = class_copyMethodList(currentClass, &count);
                if (count > MWP3MaxMethods || (count && !methods)) {
                    free(methods);
                    break;
                }
                unsigned int matches = 0;
                for (unsigned int index = 0; index < count; index++) {
                    if (sel_isEqual(method_getName(methods[index]), @selector(presentedTime))) {
                        matches++;
                        method = methods[index];
                        if (matches > 1) {
                            // Enumeration order is not a dispatch-winner
                            // contract for duplicate category selectors.
                            method = NULL;
                            break;
                        }
                    }
                }
                free(methods);
                // Ambiguity in the nearest class must not fall through to a
                // superclass and misidentify that older implementation.
                if (matches) break;
                currentClass = class_getSuperclass(currentClass);
            }
            if (method) {
                NSString *encoding = MWP3BoundedString(method_getTypeEncoding(method), 512);
                char returnType[64] = {0};
                method_getReturnType(method, returnType, sizeof(returnType));
                NSString *returnName = MWP3BoundedString(returnType, sizeof(returnType));
                if (encoding && returnName) {
                    result[@"method_encoding"] = encoding;
                    result[@"method_return_type"] = returnName;
                    result[@"method_argument_count"] = @(method_getNumberOfArguments(method));
                    result[@"lookup_status"] = @"image_unavailable";
                    IMP implementation = method_getImplementation(method);
                    Dl_info info = {0};
                    // Normal pointer conversion only. No PAC stripping,
                    // masking, instruction reads or fallback inference.
                    if (implementation && dladdr((const void *)implementation, &info)) {
                        NSString *path = MWP3BoundedString(info.dli_fname, 4096);
                        NSString *image = path.lastPathComponent;
                        if (image.length) {
                            result[@"implementation_image"] = image;
                            result[@"lookup_status"] = @"uuid_unavailable";
                            NSString *uuid = MWP3LoadedImageUUID(info.dli_fbase);
                            if (uuid) {
                                result[@"implementation_image_uuid"] = uuid;
                                result[@"lookup_status"] = @"resolved";
                            }
                        }
                    }
                }
            }
        }
    }
    result[@"observation_ended_uptime_seconds"] = @(NSProcessInfo.processInfo.systemUptime);
    return [result copy];
}

#endif
