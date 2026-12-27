// macOS system-framework FFI bridge for bgcua (compiled with clang -O2 -fobjc-arc).
// Provides CoreGraphics, AppKit, ApplicationServices (AXUIElement), SkyLight,
// ScreenCaptureKit, ImageIO, and non-blocking POSIX pipe helpers to pure Blood.

#import <Foundation/Foundation.h>
#import <AppKit/AppKit.h>
#import <CoreGraphics/CoreGraphics.h>
#import <ApplicationServices/ApplicationServices.h>
#import <ScreenCaptureKit/ScreenCaptureKit.h>
#import <ImageIO/ImageIO.h>
#import <UniformTypeIdentifiers/UniformTypeIdentifiers.h>

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

// Private macOS Accessibility bridge for exact AXUIElement -> CGWindowID matching.
extern AXError _AXUIElementGetWindow(AXUIElementRef element, CGWindowID *windowID);

// ============================================================================
// 1. Opaque Handle-Based UTF-8 Result Buffers (Zero raw pointers in Blood)
// ============================================================================

typedef struct {
    uint64_t id;
    uint8_t *data;
    size_t len;
} BgBufSlot;

static pthread_mutex_t g_buf_mu = PTHREAD_MUTEX_INITIALIZER;
static BgBufSlot *g_bufs = NULL;
static size_t g_buf_count = 0;
static size_t g_buf_cap = 0;
static uint64_t g_buf_seq = 1;

static uint64_t buf_store_bytes(const uint8_t *src, size_t len) {
    uint8_t *copy = NULL;
    if (len > 0) {
        copy = (uint8_t *)malloc(len);
        if (!copy) return 0;
        memcpy(copy, src, len);
    }
    pthread_mutex_lock(&g_buf_mu);
    if (g_buf_count == g_buf_cap) {
        size_t next = g_buf_cap == 0 ? 32 : g_buf_cap * 2;
        BgBufSlot *grown = (BgBufSlot *)realloc(g_bufs, next * sizeof(BgBufSlot));
        if (!grown) {
            pthread_mutex_unlock(&g_buf_mu);
            free(copy);
            return 0;
        }
        g_bufs = grown;
        g_buf_cap = next;
    }
    uint64_t id = g_buf_seq++;
    g_bufs[g_buf_count++] = (BgBufSlot){ .id = id, .data = copy, .len = len };
    pthread_mutex_unlock(&g_buf_mu);
    return id;
}

static uint64_t buf_store_nsdata(NSData *data) {
    if (!data) return 0;
    return buf_store_bytes((const uint8_t *)data.bytes, (size_t)data.length);
}

static uint64_t buf_store_json(id obj) {
    if (!obj) return 0;
    NSError *err = nil;
    NSData *data = [NSJSONSerialization dataWithJSONObject:obj
                                                   options:NSJSONWritingWithoutEscapingSlashes
                                                     error:&err];
    if (!data) return 0;
    return buf_store_nsdata(data);
}

static NSString *nsstr_from_slice(const uint8_t *ptr, size_t len) {
    if (!ptr || len == 0) return @"";
    NSString *s = [[NSString alloc] initWithBytes:ptr length:len encoding:NSUTF8StringEncoding];
    return s ? s : @"";
}

uint64_t bgcua_sys_buf_len(uint64_t handle) {
    if (handle == 0) return 0;
    pthread_mutex_lock(&g_buf_mu);
    for (size_t i = 0; i < g_buf_count; i++) {
        if (g_bufs[i].id == handle) {
            uint64_t len = (uint64_t)g_bufs[i].len;
            pthread_mutex_unlock(&g_buf_mu);
            return len;
        }
    }
    pthread_mutex_unlock(&g_buf_mu);
    return 0;
}

void bgcua_sys_buf_copy(uint64_t handle, uint8_t *dst, size_t dst_len) {
    if (handle == 0 || !dst || dst_len == 0) return;
    pthread_mutex_lock(&g_buf_mu);
    for (size_t i = 0; i < g_buf_count; i++) {
        if (g_bufs[i].id == handle) {
            size_t n = g_bufs[i].len < dst_len ? g_bufs[i].len : dst_len;
            if (n > 0 && g_bufs[i].data) {
                memcpy(dst, g_bufs[i].data, n);
            }
            break;
        }
    }
    pthread_mutex_unlock(&g_buf_mu);
}

void bgcua_sys_buf_free(uint64_t handle) {
    if (handle == 0) return;
    pthread_mutex_lock(&g_buf_mu);
    for (size_t i = 0; i < g_buf_count; i++) {
        if (g_bufs[i].id == handle) {
            free(g_bufs[i].data);
            g_bufs[i] = g_bufs[g_buf_count - 1];
            g_buf_count--;
            break;
        }
    }
    pthread_mutex_unlock(&g_buf_mu);
}

// ============================================================================
// 2. Misc Helpers (Executable check, random token)
// ============================================================================

int32_t bgcua_sys_is_executable(const uint8_t *path_ptr, size_t path_len) {
    if (!path_ptr || path_len == 0) return 0;
    char *path = (char *)malloc(path_len + 1);
    if (!path) return 0;
    memcpy(path, path_ptr, path_len);
    path[path_len] = '\0';
    struct stat st;
    int32_t ok = (stat(path, &st) == 0 && S_ISREG(st.st_mode) && access(path, X_OK) == 0) ? 1 : 0;
    free(path);
    return ok;
}

uint64_t bgcua_sys_uuid8(void) {
    uint8_t raw[4];
    arc4random_buf(raw, sizeof(raw));
    char hex[9];
    snprintf(hex, sizeof(hex), "%02X%02X%02X%02X", raw[0], raw[1], raw[2], raw[3]);
    return buf_store_bytes((const uint8_t *)hex, 8);
}

// ============================================================================
// 3. Window Discovery & Front Process (CoreGraphics + AppKit + SkyLight)
// ============================================================================

uint64_t bgcua_sys_list_windows(void) {
    @autoreleasepool {
        CFArrayRef rawList = CGWindowListCopyWindowInfo(kCGWindowListExcludeDesktopElements, kCGNullWindowID);
        if (!rawList) {
            return buf_store_bytes((const uint8_t *)"[]", 2);
        }
        NSArray *entries = (__bridge_transfer NSArray *)rawList;

        NSMutableDictionary<NSNumber *, NSArray<NSString *> *> *appMeta = [NSMutableDictionary dictionary];
        for (NSRunningApplication *app in [NSWorkspace sharedWorkspace].runningApplications) {
            NSString *name = app.localizedName ?: @"";
            NSString *bundle = app.bundleIdentifier ?: @"";
            appMeta[@(app.processIdentifier)] = @[name, bundle];
        }

        NSMutableArray *results = [NSMutableArray arrayWithCapacity:entries.count];
        for (NSDictionary *entry in entries) {
            NSNumber *widNum = entry[(id)kCGWindowNumber];
            NSNumber *pidNum = entry[(id)kCGWindowOwnerPID];
            if (!widNum || !pidNum) continue;

            NSInteger layer = [entry[(id)kCGWindowLayer] integerValue];
            if (layer != 0) continue;

            NSDictionary *bounds = entry[(id)kCGWindowBounds];
            if (![bounds isKindOfClass:[NSDictionary class]]) continue;
            double x = [bounds[@"X"] doubleValue];
            double y = [bounds[@"Y"] doubleValue];
            double w = [bounds[@"Width"] doubleValue];
            double h = [bounds[@"Height"] doubleValue];
            if (w < 50.0 || h < 50.0) continue;

            NSArray<NSString *> *meta = appMeta[pidNum];
            NSString *ownerName = entry[(id)kCGWindowOwnerName] ?: (meta ? meta[0] : @"");
            NSString *bundleId = meta ? meta[1] : @"";
            NSString *title = entry[(id)kCGWindowName] ?: @"";
            BOOL onScreen = [entry[(id)kCGWindowIsOnscreen] boolValue];

            [results addObject:@{
                @"wid": @([widNum unsignedIntValue]),
                @"pid": @([pidNum intValue]),
                @"app": ownerName,
                @"bundleId": bundleId,
                @"title": title,
                @"x": @(x),
                @"y": @(y),
                @"w": @(w),
                @"h": @(h),
                @"onScreen": @(onScreen),
                @"layer": @(layer),
            }];
        }
        return buf_store_json(results);
    }
}

typedef CGError (*SLPSGetFrontProcessFn)(ProcessSerialNumber *psn);
typedef OSStatus (*GetProcessPIDFn)(const ProcessSerialNumber *psn, pid_t *pid);

int32_t bgcua_sys_front_window(int32_t *out_pid, uint32_t *out_wid) {
    @autoreleasepool {
        static SLPSGetFrontProcessFn s_getFront = NULL;
        static GetProcessPIDFn s_pidOf = NULL;
        static dispatch_once_t onceToken;
        dispatch_once(&onceToken, ^{
            void *sl = dlopen("/System/Library/PrivateFrameworks/SkyLight.framework/SkyLight", RTLD_LAZY);
            if (sl) s_getFront = (SLPSGetFrontProcessFn)dlsym(sl, "_SLPSGetFrontProcess");
            void *as = dlopen("/System/Library/Frameworks/ApplicationServices.framework/ApplicationServices", RTLD_LAZY);
            if (as) s_pidOf = (GetProcessPIDFn)dlsym(as, "GetProcessPID");
        });

        if (!s_getFront || !s_pidOf) return 0;
        ProcessSerialNumber psn = {0, 0};
        pid_t pid = 0;
        if (s_getFront(&psn) != kCGErrorSuccess) return 0;
        if (s_pidOf(&psn, &pid) != noErr) return 0;

        uint32_t wid = 0;
        CFArrayRef raw = CGWindowListCopyWindowInfo(
            kCGWindowListOptionOnScreenOnly | kCGWindowListExcludeDesktopElements,
            kCGNullWindowID
        );
        if (raw) {
            NSArray *list = (__bridge_transfer NSArray *)raw;
            for (NSDictionary *entry in list) {
                if ([entry[(id)kCGWindowOwnerPID] intValue] == pid &&
                    [entry[(id)kCGWindowLayer] integerValue] == 0) {
                    wid = [entry[(id)kCGWindowNumber] unsignedIntValue];
                    break;
                }
            }
        }
        if (out_pid) *out_pid = (int32_t)pid;
        if (out_wid) *out_wid = wid;
        return 1;
    }
}

// ============================================================================
// 4. Accessibility Engine (AXUIElement + 12-Snapshot Cache + Live Handles)
// ============================================================================

static NSMutableSet<NSNumber *> *g_enhanced_pids = nil;
static uint64_t g_snapshot_seq = 0;
static NSMutableArray<NSString *> *g_snapshot_order = nil;
// snapshotId -> @{ nodeId: @{ @"el": (__bridge id)AXUIElementRef, @"info": NSDictionary } }
static NSMutableDictionary<NSString *, NSMutableDictionary *> *g_snapshot_cache = nil;

typedef struct {
    uint64_t id;
    AXUIElementRef el;
} BgAxSlot;

static BgAxSlot *g_ax_handles = NULL;
static size_t g_ax_handle_count = 0;
static size_t g_ax_handle_cap = 0;
static uint64_t g_ax_handle_seq = 1;

static void ax_init_globals(void) {
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        g_enhanced_pids = [NSMutableSet set];
        g_snapshot_order = [NSMutableArray array];
        g_snapshot_cache = [NSMutableDictionary dictionary];
    });
}

static uint64_t ax_retain_handle(AXUIElementRef el) {
    if (!el) return 0;
    CFRetain(el);
    if (g_ax_handle_count == g_ax_handle_cap) {
        size_t next = g_ax_handle_cap == 0 ? 32 : g_ax_handle_cap * 2;
        BgAxSlot *grown = (BgAxSlot *)realloc(g_ax_handles, next * sizeof(BgAxSlot));
        if (!grown) {
            CFRelease(el);
            return 0;
        }
        g_ax_handles = grown;
        g_ax_handle_cap = next;
    }
    uint64_t id = g_ax_handle_seq++;
    g_ax_handles[g_ax_handle_count++] = (BgAxSlot){ .id = id, .el = el };
    return id;
}

static AXUIElementRef ax_get_handle(uint64_t handle) {
    if (handle == 0) return NULL;
    for (size_t i = 0; i < g_ax_handle_count; i++) {
        if (g_ax_handles[i].id == handle) return g_ax_handles[i].el;
    }
    return NULL;
}

void bgcua_sys_ax_release(uint64_t handle) {
    if (handle == 0) return;
    for (size_t i = 0; i < g_ax_handle_count; i++) {
        if (g_ax_handles[i].id == handle) {
            if (g_ax_handles[i].el) CFRelease(g_ax_handles[i].el);
            g_ax_handles[i] = g_ax_handles[g_ax_handle_count - 1];
            g_ax_handle_count--;
            return;
        }
    }
}

static void ax_ensure_enhanced(pid_t pid) {
    ax_init_globals();
    NSNumber *key = @(pid);
    if ([g_enhanced_pids containsObject:key]) return;
    AXUIElementRef appEl = AXUIElementCreateApplication(pid);
    if (appEl) {
        AXUIElementSetMessagingTimeout(appEl, 1.0f);
        AXUIElementSetAttributeValue(appEl, CFSTR("AXEnhancedUserInterface"), kCFBooleanTrue);
        AXUIElementSetAttributeValue(appEl, CFSTR("AXManualAccessibility"), kCFBooleanTrue);
        CFRelease(appEl);
    }
    [g_enhanced_pids addObject:key];
}

static NSString *ax_trim_str(NSString *s) {
    if (!s) return nil;
    NSString *trimmed = [s stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    if (trimmed.length == 0) return nil;
    if (trimmed.length > 260) {
        return [[trimmed substringToIndex:260] stringByAppendingString:@"..."];
    }
    return trimmed;
}

static NSString *ax_extract_value_string(id val) {
    if (!val || val == (id)kCFNull) return nil;
    if ([val isKindOfClass:[NSString class]]) return (NSString *)val;
    if ([val isKindOfClass:[NSNumber class]]) return [(NSNumber *)val stringValue];
    return nil;
}

static NSNumber *ax_extract_bool(id val) {
    if (!val || val == (id)kCFNull) return nil;
    if ([val isKindOfClass:[NSNumber class]]) return @([(NSNumber *)val boolValue]);
    return nil;
}

static NSDictionary *ax_extract_rect(id posRef, id sizeRef) {
    if (!posRef || !sizeRef) return nil;
    if (CFGetTypeID((__bridge CFTypeRef)posRef) != AXValueGetTypeID()) return nil;
    if (CFGetTypeID((__bridge CFTypeRef)sizeRef) != AXValueGetTypeID()) return nil;
    CGPoint pt = CGPointZero;
    CGSize sz = CGSizeZero;
    if (!AXValueGetValue((__bridge AXValueRef)posRef, kAXValueTypeCGPoint, &pt)) return nil;
    if (!AXValueGetValue((__bridge AXValueRef)sizeRef, kAXValueTypeCGSize, &sz)) return nil;
    if (sz.width <= 0 || sz.height <= 0) return nil;
    return @{
        @"x": @(round(pt.x)),
        @"y": @(round(pt.y)),
        @"w": @(round(sz.width)),
        @"h": @(round(sz.height)),
    };
}

static NSDictionary<NSString *, id> *ax_copy_multiple(AXUIElementRef el, NSArray<NSString *> *attrs) {
    CFArrayRef valuesRef = NULL;
    AXError err = AXUIElementCopyMultipleAttributeValues(el, (__bridge CFArrayRef)attrs, 0, &valuesRef);
    if (err != kAXErrorSuccess || !valuesRef) return @{};
    NSArray *arr = (__bridge_transfer NSArray *)valuesRef;
    if (arr.count != attrs.count) return @{};
    NSMutableDictionary *out = [NSMutableDictionary dictionaryWithCapacity:attrs.count];
    for (NSUInteger i = 0; i < arr.count; i++) {
        id v = arr[i];
        CFTypeRef cfv = (__bridge CFTypeRef)v;
        if (!cfv || CFGetTypeID(cfv) == CFNullGetTypeID()) continue;
        if (CFGetTypeID(cfv) == AXValueGetTypeID() && AXValueGetType((AXValueRef)cfv) == kAXValueTypeAXError) continue;
        out[attrs[i]] = v;
    }
    return out;
}

static NSString *ax_copy_string(AXUIElementRef el, CFStringRef attr) {
    CFTypeRef ref = NULL;
    if (AXUIElementCopyAttributeValue(el, attr, &ref) != kAXErrorSuccess || !ref) return nil;
    id obj = (__bridge_transfer id)ref;
    return [obj isKindOfClass:[NSString class]] ? (NSString *)obj : nil;
}

static NSNumber *ax_copy_bool(AXUIElementRef el, CFStringRef attr) {
    CFTypeRef ref = NULL;
    if (AXUIElementCopyAttributeValue(el, attr, &ref) != kAXErrorSuccess || !ref) return nil;
    id obj = (__bridge_transfer id)ref;
    return ax_extract_bool(obj);
}

static NSArray *ax_copy_children(AXUIElementRef el) {
    CFTypeRef ref = NULL;
    if (AXUIElementCopyAttributeValue(el, kAXChildrenAttribute, &ref) != kAXErrorSuccess || !ref) return @[];
    id obj = (__bridge_transfer id)ref;
    return [obj isKindOfClass:[NSArray class]] ? (NSArray *)obj : @[];
}

static NSArray<NSString *> *ax_copy_actions(AXUIElementRef el) {
    CFArrayRef names = NULL;
    if (AXUIElementCopyActionNames(el, &names) != kAXErrorSuccess || !names) return @[];
    id obj = (__bridge_transfer id)names;
    return [obj isKindOfClass:[NSArray class]] ? (NSArray<NSString *> *)obj : @[];
}

static AXUIElementRef ax_copy_element(AXUIElementRef el, CFStringRef attr) {
    CFTypeRef ref = NULL;
    if (AXUIElementCopyAttributeValue(el, attr, &ref) != kAXErrorSuccess || !ref) return NULL;
    if (CFGetTypeID(ref) != AXUIElementGetTypeID()) {
        CFRelease(ref);
        return NULL;
    }
    return (AXUIElementRef)ref; // caller owns (+1)
}

static NSDictionary *ax_copy_rect_dict(AXUIElementRef el) {
    CFTypeRef posRef = NULL;
    CFTypeRef sizeRef = NULL;
    if (AXUIElementCopyAttributeValue(el, kAXPositionAttribute, &posRef) != kAXErrorSuccess || !posRef) {
        return nil;
    }
    if (AXUIElementCopyAttributeValue(el, kAXSizeAttribute, &sizeRef) != kAXErrorSuccess || !sizeRef) {
        CFRelease(posRef);
        return nil;
    }
    id pObj = (__bridge_transfer id)posRef;
    id sObj = (__bridge_transfer id)sizeRef;
    return ax_extract_rect(pObj, sObj);
}

static AXUIElementRef ax_find_window(uint32_t wid, int32_t pid, NSString *winTitle) {
    ax_ensure_enhanced(pid);
    AXUIElementRef appEl = AXUIElementCreateApplication(pid);
    if (!appEl) return NULL;
    CFTypeRef windowsRef = NULL;
    AXError err = AXUIElementCopyAttributeValue(appEl, kAXWindowsAttribute, &windowsRef);
    CFRelease(appEl);
    if (err != kAXErrorSuccess || !windowsRef) return NULL;
    NSArray *axWindows = (__bridge_transfer NSArray *)windowsRef;
    if (![axWindows isKindOfClass:[NSArray class]] || axWindows.count == 0) return NULL;

    // 1. Exact CGWindowID match
    for (id wObj in axWindows) {
        AXUIElementRef w = (__bridge AXUIElementRef)wObj;
        CGWindowID wWid = 0;
        if (_AXUIElementGetWindow(w, &wWid) == kAXErrorSuccess && wWid == wid) {
            CFRetain(w);
            return w;
        }
    }
    // 2. Fallback: title substring match
    if (winTitle.length > 0) {
        for (id wObj in axWindows) {
            AXUIElementRef w = (__bridge AXUIElementRef)wObj;
            NSString *t = ax_copy_string(w, kAXTitleAttribute);
            if (t.length > 0 && ([t containsString:winTitle] || [winTitle containsString:t])) {
                CFRetain(w);
                return w;
            }
        }
    }
    // 3. Single-window fallback only
    if (axWindows.count == 1) {
        AXUIElementRef w = (__bridge AXUIElementRef)axWindows[0];
        CFRetain(w);
        return w;
    }
    return NULL;
}

static AXUIElementRef ax_find_web_area(AXUIElementRef window) {
    NSMutableArray *queue = [NSMutableArray arrayWithObject:@[(__bridge id)window, @0]];
    NSUInteger head = 0;
    int visited = 0;
    while (head < queue.count && visited < 500) {
        NSArray *pair = queue[head++];
        AXUIElementRef el = (__bridge AXUIElementRef)pair[0];
        int depth = [pair[1] intValue];
        visited++;
        NSString *role = ax_copy_string(el, kAXRoleAttribute) ?: @"";
        if ([role isEqualToString:@"AXWebArea"]) {
            CFRetain(el);
            return el;
        }
        if (depth < 18) {
            for (id childObj in ax_copy_children(el)) {
                AXUIElementRef child = (__bridge AXUIElementRef)childObj;
                NSString *cRole = ax_copy_string(child, kAXRoleAttribute) ?: @"";
                if ([cRole isEqualToString:@"AXToolbar"] || [cRole isEqualToString:@"AXTabGroup"]) continue;
                [queue addObject:@[childObj, @(depth + 1)]];
            }
        }
    }
    return NULL;
}

static AXUIElementRef ax_find_content_root(AXUIElementRef window) {
    NSMutableArray *queue = [NSMutableArray arrayWithObject:@[(__bridge id)window, @0]];
    NSUInteger head = 0;
    AXUIElementRef webArea = NULL;
    int visited = 0;
    while (head < queue.count && visited < 500) {
        NSArray *pair = queue[head++];
        AXUIElementRef el = (__bridge AXUIElementRef)pair[0];
        int depth = [pair[1] intValue];
        visited++;
        NSString *role = ax_copy_string(el, kAXRoleAttribute) ?: @"";
        if ([role isEqualToString:@"AXSheet"]) {
            CFRetain(el);
            return el;
        }
        if ([role isEqualToString:@"AXWebArea"]) {
            webArea = el;
            CFRetain(webArea);
            break;
        }
        if (depth < 18) {
            for (id childObj in ax_copy_children(el)) {
                AXUIElementRef child = (__bridge AXUIElementRef)childObj;
                NSString *cRole = ax_copy_string(child, kAXRoleAttribute) ?: @"";
                if ([cRole isEqualToString:@"AXToolbar"] || [cRole isEqualToString:@"AXTabGroup"]) continue;
                [queue addObject:@[childObj, @(depth + 1)]];
            }
        }
    }
    if (webArea) return webArea;
    CFRetain(window);
    return window;
}

int32_t bgcua_sys_dock_frame(double *out_x, double *out_y, double *out_w, double *out_h) {
    @autoreleasepool {
        NSRunningApplication *dock = [NSRunningApplication runningApplicationsWithBundleIdentifier:@"com.apple.dock"].firstObject;
        if (!dock) return 0;
        AXUIElementRef appEl = AXUIElementCreateApplication(dock.processIdentifier);
        if (!appEl) return 0;
        NSArray *children = ax_copy_children(appEl);
        CFRelease(appEl);
        for (id childObj in children) {
            AXUIElementRef child = (__bridge AXUIElementRef)childObj;
            NSString *role = ax_copy_string(child, kAXRoleAttribute);
            if ([role isEqualToString:@"AXList"]) {
                NSDictionary *r = ax_copy_rect_dict(child);
                if (r) {
                    if (out_x) *out_x = [r[@"x"] doubleValue];
                    if (out_y) *out_y = [r[@"y"] doubleValue];
                    if (out_w) *out_w = [r[@"w"] doubleValue];
                    if (out_h) *out_h = [r[@"h"] doubleValue];
                    return 1;
                }
            }
        }
        return 0;
    }
}

int32_t bgcua_sys_ax_web_area_populated(
    uint32_t wid, int32_t pid,
    const uint8_t *title_ptr, size_t title_len
) {
    @autoreleasepool {
        NSString *title = nsstr_from_slice(title_ptr, title_len);
        AXUIElementRef axWin = ax_find_window(wid, pid, title);
        if (!axWin) return 0;
        AXUIElementRef webArea = ax_find_web_area(axWin);
        CFRelease(axWin);
        if (!webArea) return 0;
        NSArray *children = ax_copy_children(webArea);
        CFRelease(webArea);
        return children.count > 0 ? 1 : 0;
    }
}

int32_t bgcua_sys_ax_web_area_rect(
    uint32_t wid, int32_t pid,
    const uint8_t *title_ptr, size_t title_len,
    double *out_x, double *out_y, double *out_w, double *out_h
) {
    @autoreleasepool {
        NSString *title = nsstr_from_slice(title_ptr, title_len);
        AXUIElementRef axWin = ax_find_window(wid, pid, title);
        if (!axWin) return 0;
        AXUIElementRef webArea = ax_find_web_area(axWin);
        CFRelease(axWin);
        if (!webArea) return 0;
        NSDictionary *r = ax_copy_rect_dict(webArea);
        CFRelease(webArea);
        if (!r) return 0;
        if (out_x) *out_x = [r[@"x"] doubleValue];
        if (out_y) *out_y = [r[@"y"] doubleValue];
        if (out_w) *out_w = [r[@"w"] doubleValue];
        if (out_h) *out_h = [r[@"h"] doubleValue];
        return 1;
    }
}

static NSDictionary *ax_build_node_info(
    NSString *nid,
    NSString *role,
    NSString *subrole,
    NSString *title,
    NSString *desc,
    NSString *val,
    BOOL enabled,
    BOOL focused,
    NSNumber *selected,
    NSArray<NSString *> *actions,
    NSDictionary *rect
) {
    NSMutableDictionary *d = [NSMutableDictionary dictionaryWithCapacity:11];
    d[@"id"] = nid;
    d[@"role"] = role ?: @"";
    if (subrole) d[@"subrole"] = subrole;
    if (title) d[@"title"] = title;
    if (desc) d[@"desc"] = desc;
    if (val) d[@"value"] = val;
    d[@"enabled"] = @(enabled);
    d[@"focused"] = @(focused);
    if (selected) d[@"selected"] = selected;
    d[@"actions"] = actions ?: @[];
    if (rect) d[@"rect"] = rect;
    return d;
}

uint64_t bgcua_sys_ax_tree(
    uint32_t wid, int32_t pid,
    const uint8_t *title_ptr, size_t title_len,
    const uint8_t *scope_ptr, size_t scope_len,
    int32_t interactive_only,
    const uint8_t *filter_ptr, size_t filter_len,
    int32_t max_depth, int32_t max_nodes
) {
    @autoreleasepool {
        ax_init_globals();
        CFAbsoluteTime t0 = CFAbsoluteTimeGetCurrent();
        NSString *winTitle = nsstr_from_slice(title_ptr, title_len);
        NSString *scope = nsstr_from_slice(scope_ptr, scope_len);
        if (scope.length == 0) scope = @"content";
        NSString *filter = nsstr_from_slice(filter_ptr, filter_len);

        AXUIElementRef axWin = ax_find_window(wid, pid, winTitle);
        if (!axWin) return 0;
        AXUIElementRef root = [scope isEqualToString:@"window"] ? (CFRetain(axWin), axWin) : ax_find_content_root(axWin);
        CFRelease(axWin);

        static NSSet<NSString *> *interactiveRoles = nil;
        static NSSet<NSString *> *skipSubtreeRoles = nil;
        static dispatch_once_t onceToken;
        dispatch_once(&onceToken, ^{
            interactiveRoles = [NSSet setWithArray:@[
                @"AXButton", @"AXLink", @"AXCheckBox", @"AXRadioButton", @"AXTextField",
                @"AXTextArea", @"AXComboBox", @"AXPopUpButton", @"AXMenuButton", @"AXMenuItem",
                @"AXTab", @"AXSwitch", @"AXSlider", @"AXDisclosureTriangle", @"AXIncrementor",
                @"AXSearchField", @"AXSecureTextField"
            ]];
            skipSubtreeRoles = [NSSet setWithArray:@[@"AXMenuBar"]];
        });

        g_snapshot_seq++;
        NSString *snapId = [NSString stringWithFormat:@"s%llu", (unsigned long long)g_snapshot_seq];
        NSMutableDictionary *cacheForSnap = [NSMutableDictionary dictionary];
        NSMutableArray *nodes = [NSMutableArray arrayWithCapacity:(NSUInteger)(max_nodes < 256 ? max_nodes : 256)];

        NSMutableArray<NSString *> *filterParts = [NSMutableArray array];
        if (filter.length > 0) {
            for (NSString *p in [[filter lowercaseString] componentsSeparatedByString:@"|"]) {
                if (p.length > 0) [filterParts addObject:p];
            }
        }

        NSArray<NSString *> *walkAttrs = @[
            (NSString *)kAXRoleAttribute,
            (NSString *)kAXSubroleAttribute,
            (NSString *)kAXTitleAttribute,
            (NSString *)kAXDescriptionAttribute,
            (NSString *)kAXValueAttribute,
            (NSString *)kAXChildrenAttribute
        ];
        NSArray<NSString *> *detailAttrs = @[
            (NSString *)kAXPositionAttribute,
            (NSString *)kAXSizeAttribute,
            (NSString *)kAXEnabledAttribute,
            (NSString *)kAXFocusedAttribute,
            (NSString *)kAXSelectedAttribute
        ];

        __block int walked = 0;
        __block int idCounter = 0;
        __block void (^walk)(AXUIElementRef, int);
        __weak __block void (^weakWalk)(AXUIElementRef, int);

        walk = ^(AXUIElementRef el, int depth) {
            if (depth > max_depth || (int)nodes.count >= max_nodes || walked > 6000) return;
            walked++;

            NSDictionary *attrs = ax_copy_multiple(el, walkAttrs);
            NSString *role = [attrs[(NSString *)kAXRoleAttribute] isKindOfClass:[NSString class]]
                ? attrs[(NSString *)kAXRoleAttribute]
                : (ax_copy_string(el, kAXRoleAttribute) ?: @"");
            if ([skipSubtreeRoles containsObject:role]) return;

            NSString *subrole = [attrs[(NSString *)kAXSubroleAttribute] isKindOfClass:[NSString class]]
                ? attrs[(NSString *)kAXSubroleAttribute] : nil;
            NSString *title = ax_trim_str([attrs[(NSString *)kAXTitleAttribute] isKindOfClass:[NSString class]]
                ? attrs[(NSString *)kAXTitleAttribute] : nil);
            NSString *desc = ax_trim_str([attrs[(NSString *)kAXDescriptionAttribute] isKindOfClass:[NSString class]]
                ? attrs[(NSString *)kAXDescriptionAttribute] : nil);
            NSString *val = ax_trim_str(ax_extract_value_string(attrs[(NSString *)kAXValueAttribute]));
            NSArray *children = [attrs[(NSString *)kAXChildrenAttribute] isKindOfClass:[NSArray class]]
                ? attrs[(NSString *)kAXChildrenAttribute] : @[];

            BOOL hasContent = (title != nil) || (desc != nil) || (val != nil);
            BOOL roleInteractive = [interactiveRoles containsObject:role];
            BOOL isRowRole = [role isEqualToString:@"AXRow"] || [role isEqualToString:@"AXOutlineRow"];

            BOOL filterPassed = YES;
            BOOL roleMatchedFilter = NO;
            if (filterParts.count > 0) {
                NSString *roleLow = [role lowercaseString];
                for (NSString *p in filterParts) {
                    if ([roleLow containsString:p]) { roleMatchedFilter = YES; break; }
                }
                if (!roleMatchedFilter) {
                    NSString *hay = [NSString stringWithFormat:@"%@ %@ %@ %@ %@",
                        roleLow,
                        subrole ? [subrole lowercaseString] : @"",
                        title ? [title lowercaseString] : @"",
                        desc ? [desc lowercaseString] : @"",
                        val ? [val lowercaseString] : @""];
                    filterPassed = NO;
                    for (NSString *p in filterParts) {
                        if ([hay containsString:p]) { filterPassed = YES; break; }
                    }
                }
            }

            if (filterPassed) {
                NSArray<NSString *> *actions = nil;
                BOOL isInteractive = roleInteractive;
                if (!isInteractive) {
                    if (interactive_only || (!hasContent && !isRowRole)) {
                        actions = ax_copy_actions(el);
                        isInteractive = [actions containsObject:(NSString *)kAXPressAction];
                    }
                }
                BOOL include = NO;
                if (interactive_only) {
                    include = isInteractive || (isRowRole && roleMatchedFilter);
                } else {
                    include = isInteractive || (hasContent && ![role isEqualToString:@"AXGenericElement"]) || (isRowRole && roleMatchedFilter);
                }
                if (include) {
                    idCounter++;
                    NSString *nid = [NSString stringWithFormat:@"e%d", idCounter];
                    NSArray<NSString *> *finalActions = actions ?: ax_copy_actions(el);
                    NSDictionary *details = ax_copy_multiple(el, detailAttrs);
                    NSDictionary *rect = ax_extract_rect(
                        details[(NSString *)kAXPositionAttribute],
                        details[(NSString *)kAXSizeAttribute]
                    );
                    NSNumber *enNum = ax_extract_bool(details[(NSString *)kAXEnabledAttribute]);
                    NSNumber *foNum = ax_extract_bool(details[(NSString *)kAXFocusedAttribute]);
                    NSNumber *selNum = ax_extract_bool(details[(NSString *)kAXSelectedAttribute]);
                    NSDictionary *info = ax_build_node_info(
                        nid, role, subrole, title, desc, val,
                        enNum ? [enNum boolValue] : YES,
                        foNum ? [foNum boolValue] : NO,
                        selNum, finalActions, rect
                    );
                    [nodes addObject:info];
                    cacheForSnap[nid] = @{ @"el": (__bridge id)el, @"info": info };
                }
            }

            if (depth < max_depth && (int)nodes.count < max_nodes) {
                void (^nextWalk)(AXUIElementRef, int) = weakWalk;
                for (id cObj in children) {
                    nextWalk((__bridge AXUIElementRef)cObj, depth + 1);
                    if ((int)nodes.count >= max_nodes) break;
                }
            }
        };
        weakWalk = walk;
        walk(root, 0);
        CFRelease(root);

        g_snapshot_cache[snapId] = cacheForSnap;
        [g_snapshot_order addObject:snapId];
        if (g_snapshot_order.count > 12) {
            NSString *old = g_snapshot_order[0];
            [g_snapshot_order removeObjectAtIndex:0];
            [g_snapshot_cache removeObjectForKey:old];
        }

        double elapsed = round((CFAbsoluteTimeGetCurrent() - t0) * 10000.0) / 10.0;
        NSDictionary *res = @{
            @"snapshotId": snapId,
            @"wid": @(wid),
            @"pid": @(pid),
            @"title": winTitle,
            @"scope": scope,
            @"elapsedMs": @(elapsed),
            @"totalWalked": @(walked),
            @"returned": @(nodes.count),
            @"nodes": nodes,
        };
        return buf_store_json(res);
    }
}

uint64_t bgcua_sys_ax_read_text(
    uint32_t wid, int32_t pid,
    const uint8_t *title_ptr, size_t title_len,
    const uint8_t *scope_ptr, size_t scope_len,
    int32_t max_chars
) {
    @autoreleasepool {
        NSString *winTitle = nsstr_from_slice(title_ptr, title_len);
        NSString *scope = nsstr_from_slice(scope_ptr, scope_len);
        if (scope.length == 0) scope = @"content";
        if (max_chars < 1) max_chars = 1;

        AXUIElementRef axWin = ax_find_window(wid, pid, winTitle);
        if (!axWin) return 0;
        AXUIElementRef root = [scope isEqualToString:@"window"] ? (CFRetain(axWin), axWin) : ax_find_content_root(axWin);
        CFRelease(axWin);

        NSSet<NSString *> *inlineRoles = [NSSet setWithArray:@[@"AXStaticText", @"AXLink", @"AXButton", @"AXImage"]];
        NSSet<NSString *> *leafLabelRoles = [NSSet setWithArray:@[@"AXButton", @"AXLink", @"AXMenuItem", @"AXCheckBox", @"AXRadioButton", @"AXHeading"]];
        NSSet<NSString *> *skipSubtreeRoles = [NSSet setWithArray:@[@"AXMenuBar"]];
        NSArray<NSString *> *attrs = @[
            (NSString *)kAXRoleAttribute,
            (NSString *)kAXValueAttribute,
            (NSString *)kAXTitleAttribute,
            (NSString *)kAXChildrenAttribute
        ];
        NSCharacterSet *ws = [NSCharacterSet whitespaceAndNewlineCharacterSet];

        NSMutableArray<NSString *> *lines = [NSMutableArray array];
        NSMutableString *line = [NSMutableString string];
        __block NSInteger count = 0;
        __block int walked = 0;
        __block BOOL truncated = NO;

        void (^flush)(void) = ^{
            if (line.length == 0) return;
            NSArray<NSString *> *parts = [line componentsSeparatedByCharactersInSet:ws];
            NSMutableArray<NSString *> *nonEmpty = [NSMutableArray arrayWithCapacity:parts.count];
            for (NSString *p in parts) {
                if (p.length > 0) [nonEmpty addObject:p];
            }
            [line setString:@""];
            if (nonEmpty.count == 0) return;
            NSString *joined = [nonEmpty componentsJoinedByString:@" "];
            [lines addObject:joined];
            count += (NSInteger)joined.length + 1;
        };

        __block void (^walk)(AXUIElementRef, int);
        __weak __block void (^weakWalk)(AXUIElementRef, int);
        walk = ^(AXUIElementRef el, int depth) {
            if (truncated || depth > 80) return;
            walked++;
            if (count >= max_chars || walked > 40000) { truncated = YES; return; }

            NSDictionary *a = ax_copy_multiple(el, attrs);
            NSString *role = [a[(NSString *)kAXRoleAttribute] isKindOfClass:[NSString class]]
                ? a[(NSString *)kAXRoleAttribute] : @"";
            if ([skipSubtreeRoles containsObject:role]) return;

            if ([role isEqualToString:@"AXStaticText"]) {
                NSString *s = ax_extract_value_string(a[(NSString *)kAXValueAttribute]);
                if (!s && [a[(NSString *)kAXTitleAttribute] isKindOfClass:[NSString class]]) {
                    s = a[(NSString *)kAXTitleAttribute];
                }
                if (s.length > 0) {
                    [line appendString:@" "];
                    [line appendString:s];
                }
                return;
            }
            BOOL block = ![inlineRoles containsObject:role];
            if (block) flush();
            NSUInteger beforeLines = lines.count;
            NSUInteger beforeLineLen = line.length;
            NSArray *children = [a[(NSString *)kAXChildrenAttribute] isKindOfClass:[NSArray class]]
                ? a[(NSString *)kAXChildrenAttribute] : @[];
            void (^nextWalk)(AXUIElementRef, int) = weakWalk;
            for (id cObj in children) {
                nextWalk((__bridge AXUIElementRef)cObj, depth + 1);
            }
            if (lines.count == beforeLines && line.length == beforeLineLen && [leafLabelRoles containsObject:role]) {
                NSString *t = ax_trim_str([a[(NSString *)kAXTitleAttribute] isKindOfClass:[NSString class]]
                    ? a[(NSString *)kAXTitleAttribute] : nil);
                if (t) {
                    [line appendString:@" "];
                    [line appendString:t];
                }
            }
            if (block) flush();
        };
        weakWalk = walk;
        walk(root, 0);
        flush();
        CFRelease(root);

        NSString *fullText = [lines componentsJoinedByString:@"\n"];
        BOOL wasTruncated = truncated || ((NSInteger)fullText.length > max_chars);
        NSString *outText = ((NSInteger)fullText.length > max_chars)
            ? [fullText substringToIndex:(NSUInteger)max_chars]
            : fullText;
        return buf_store_json(@{
            @"ok": @YES,
            @"text": outText,
            @"truncated": @(wasTruncated),
        });
    }
}

uint64_t bgcua_sys_ax_lookup(
    const uint8_t *snap_ptr, size_t snap_len,
    const uint8_t *node_ptr, size_t node_len
) {
    @autoreleasepool {
        ax_init_globals();
        NSString *snapId = nsstr_from_slice(snap_ptr, snap_len);
        NSString *nodeId = nsstr_from_slice(node_ptr, node_len);
        NSDictionary *item = nil;
        if (snapId.length > 0) {
            item = g_snapshot_cache[snapId][nodeId];
        }
        if (!item && g_snapshot_order.count > 0) {
            NSString *latest = g_snapshot_order.lastObject;
            item = g_snapshot_cache[latest][nodeId];
        }
        if (!item) {
            return buf_store_json(@{ @"found": @NO });
        }
        AXUIElementRef el = (__bridge AXUIElementRef)item[@"el"];
        uint64_t h = ax_retain_handle(el);
        return buf_store_json(@{
            @"found": @YES,
            @"handle": @(h),
            @"info": item[@"info"],
        });
    }
}

uint64_t bgcua_sys_ax_find_live(
    uint32_t wid, int32_t pid,
    const uint8_t *title_ptr, size_t title_len,
    const uint8_t *scope_ptr, size_t scope_len,
    const uint8_t *role_ptr, size_t role_len,
    const uint8_t *text_ptr, size_t text_len,
    const uint8_t *exact_ptr, size_t exact_len,
    int32_t nth
) {
    @autoreleasepool {
        NSString *winTitle = nsstr_from_slice(title_ptr, title_len);
        NSString *scope = nsstr_from_slice(scope_ptr, scope_len);
        if (scope.length == 0) scope = @"content";
        NSString *roleLow = [nsstr_from_slice(role_ptr, role_len) lowercaseString];
        NSString *textLow = [nsstr_from_slice(text_ptr, text_len) lowercaseString];
        NSString *exactLow = [nsstr_from_slice(exact_ptr, exact_len) lowercaseString];

        AXUIElementRef axWin = ax_find_window(wid, pid, winTitle);
        if (!axWin) return buf_store_json(@{ @"found": @NO });
        AXUIElementRef root = [scope isEqualToString:@"window"] ? (CFRetain(axWin), axWin) : ax_find_content_root(axWin);
        CFRelease(axWin);

        NSMutableArray<NSString *> *textParts = [NSMutableArray array];
        if (textLow.length > 0 && [textLow containsString:@"|"]) {
            for (NSString *p in [textLow componentsSeparatedByString:@"|"]) {
                if (p.length > 0) [textParts addObject:p];
            }
        }

        NSArray<NSString *> *walkAttrs = @[
            (NSString *)kAXRoleAttribute,
            (NSString *)kAXTitleAttribute,
            (NSString *)kAXDescriptionAttribute,
            (NSString *)kAXValueAttribute,
            (NSString *)kAXChildrenAttribute
        ];
        NSSet<NSString *> *skipSubtreeRoles = [NSSet setWithArray:@[@"AXMenuBar"]];

        __block int matchIndex = 0;
        __block int walked = 0;
        __block AXUIElementRef foundEl = NULL;
        __block NSDictionary *foundInfo = nil;

        __block void (^walk)(AXUIElementRef, int);
        __weak __block void (^weakWalk)(AXUIElementRef, int);
        walk = ^(AXUIElementRef el, int depth) {
            if (foundEl != NULL || depth > 28 || walked > 6000) return;
            walked++;
            NSDictionary *attrs = ax_copy_multiple(el, walkAttrs);
            NSString *r = [attrs[(NSString *)kAXRoleAttribute] isKindOfClass:[NSString class]]
                ? attrs[(NSString *)kAXRoleAttribute]
                : (ax_copy_string(el, kAXRoleAttribute) ?: @"");
            if ([skipSubtreeRoles containsObject:r]) return;

            NSString *t = ax_trim_str([attrs[(NSString *)kAXTitleAttribute] isKindOfClass:[NSString class]]
                ? attrs[(NSString *)kAXTitleAttribute] : nil);
            NSString *d = ax_trim_str([attrs[(NSString *)kAXDescriptionAttribute] isKindOfClass:[NSString class]]
                ? attrs[(NSString *)kAXDescriptionAttribute] : nil);
            NSString *v = ax_trim_str(ax_extract_value_string(attrs[(NSString *)kAXValueAttribute]));
            NSArray *children = [attrs[(NSString *)kAXChildrenAttribute] isKindOfClass:[NSArray class]]
                ? attrs[(NSString *)kAXChildrenAttribute] : @[];

            BOOL ok = YES;
            if (roleLow.length > 0 && ![[r lowercaseString] containsString:roleLow]) {
                ok = NO;
            }
            if (ok && exactLow.length > 0) {
                BOOL matchedExact = NO;
                if (t && [[t lowercaseString] isEqualToString:exactLow]) matchedExact = YES;
                if (d && [[d lowercaseString] isEqualToString:exactLow]) matchedExact = YES;
                if (v && [[v lowercaseString] isEqualToString:exactLow]) matchedExact = YES;
                if (!matchedExact) ok = NO;
            }
            if (ok && textLow.length > 0) {
                NSString *hay = [NSString stringWithFormat:@"%@ %@ %@",
                    t ? [t lowercaseString] : @"",
                    d ? [d lowercaseString] : @"",
                    v ? [v lowercaseString] : @""];
                if (![hay containsString:textLow]) {
                    BOOL anyPart = NO;
                    if (textParts.count > 1) {
                        for (NSString *p in textParts) {
                            if ([hay containsString:p]) { anyPart = YES; break; }
                        }
                    }
                    if (!anyPart) ok = NO;
                }
            }

            if (ok) {
                if (matchIndex == nth) {
                    CFRetain(el);
                    foundEl = el;
                    NSNumber *enNum = ax_copy_bool(el, kAXEnabledAttribute);
                    NSNumber *foNum = ax_copy_bool(el, kAXFocusedAttribute);
                    NSNumber *selNum = ax_copy_bool(el, kAXSelectedAttribute);
                    foundInfo = ax_build_node_info(
                        @"live",
                        r,
                        ax_copy_string(el, kAXSubroleAttribute),
                        t, d, v,
                        enNum ? [enNum boolValue] : YES,
                        foNum ? [foNum boolValue] : NO,
                        selNum,
                        ax_copy_actions(el),
                        ax_copy_rect_dict(el)
                    );
                    return;
                }
                matchIndex++;
            }

            void (^nextWalk)(AXUIElementRef, int) = weakWalk;
            for (id cObj in children) {
                nextWalk((__bridge AXUIElementRef)cObj, depth + 1);
                if (foundEl != NULL) return;
            }
        };
        weakWalk = walk;
        walk(root, 0);
        CFRelease(root);

        if (!foundEl) {
            return buf_store_json(@{ @"found": @NO });
        }
        uint64_t h = ax_retain_handle(foundEl);
        CFRelease(foundEl);
        return buf_store_json(@{
            @"found": @YES,
            @"handle": @(h),
            @"info": foundInfo,
        });
    }
}

uint64_t bgcua_sys_ax_press(uint64_t el_handle) {
    @autoreleasepool {
        AXUIElementRef el = ax_get_handle(el_handle);
        if (!el) return buf_store_json(@{ @"ok": @NO, @"error": @(-25200) });
        NSArray<NSString *> *actions = ax_copy_actions(el);
        NSArray<NSString *> *preferred = @[
            (NSString *)kAXPressAction,
            (NSString *)kAXConfirmAction,
            (NSString *)kAXPickAction,
            (NSString *)kAXShowMenuAction
        ];
        for (NSString *act in preferred) {
            if ([actions containsObject:act]) {
                AXError err = AXUIElementPerformAction(el, (__bridge CFStringRef)act);
                if (err == kAXErrorSuccess) {
                    return buf_store_json(@{ @"ok": @YES, @"actionUsed": act, @"error": @0 });
                }
            }
        }
        AXError err = AXUIElementPerformAction(el, kAXPressAction);
        if (err == kAXErrorSuccess) {
            return buf_store_json(@{ @"ok": @YES, @"actionUsed": (NSString *)kAXPressAction, @"error": @0 });
        }
        return buf_store_json(@{ @"ok": @NO, @"error": @((int)err) });
    }
}

uint64_t bgcua_sys_ax_select(uint64_t el_handle, int32_t selected) {
    @autoreleasepool {
        AXUIElementRef startEl = ax_get_handle(el_handle);
        if (!startEl) return buf_store_json(@{ @"ok": @NO, @"error": @(-25200) });

        AXUIElementRef cur = startEl;
        CFRetain(cur);
        AXError lastErr = kAXErrorAttributeUnsupported;

        for (int hop = 0; hop <= 6 && cur != NULL; hop++) {
            Boolean settable = false;
            AXError check = AXUIElementIsAttributeSettable(cur, kAXSelectedAttribute, &settable);
            if (check == kAXErrorSuccess && settable) {
                AXError err = AXUIElementSetAttributeValue(cur, kAXSelectedAttribute, selected ? kCFBooleanTrue : kCFBooleanFalse);
                if (err == kAXErrorSuccess) {
                    NSString *role = ax_copy_string(cur, kAXRoleAttribute) ?: @"AXElement";
                    CFRelease(cur);
                    NSString *method = [NSString stringWithFormat:@"ax:AXSelected(%@,hop=%d)", role, hop];
                    return buf_store_json(@{ @"ok": @YES, @"method": method, @"error": @0 });
                }
                lastErr = err;
            }

            NSString *role = ax_copy_string(cur, kAXRoleAttribute) ?: @"";
            if ([role isEqualToString:@"AXRow"] || [role isEqualToString:@"AXOutlineRow"]) {
                AXUIElementRef parent = ax_copy_element(cur, kAXParentAttribute);
                if (parent) {
                    Boolean rowsSettable = false;
                    if (AXUIElementIsAttributeSettable(parent, kAXSelectedRowsAttribute, &rowsSettable) == kAXErrorSuccess && rowsSettable) {
                        NSArray *newRows = selected ? @[(__bridge id)cur] : @[];
                        AXError err = AXUIElementSetAttributeValue(parent, kAXSelectedRowsAttribute, (__bridge CFArrayRef)newRows);
                        if (err == kAXErrorSuccess) {
                            CFRelease(parent);
                            CFRelease(cur);
                            NSString *method = [NSString stringWithFormat:@"ax:AXSelectedRows(%@,hop=%d)", role, hop];
                            return buf_store_json(@{ @"ok": @YES, @"method": method, @"error": @0 });
                        }
                        lastErr = err;
                    }
                    CFRelease(parent);
                }
            }

            AXUIElementRef nextParent = ax_copy_element(cur, kAXParentAttribute);
            CFRelease(cur);
            cur = nextParent;
        }
        if (cur) CFRelease(cur);
        return buf_store_json(@{ @"ok": @NO, @"error": @((int)lastErr) });
    }
}

int32_t bgcua_sys_ax_set_value(uint64_t el_handle, const uint8_t *val_ptr, size_t val_len) {
    @autoreleasepool {
        AXUIElementRef el = ax_get_handle(el_handle);
        if (!el) return -25200;
        Boolean settable = false;
        AXError check = AXUIElementIsAttributeSettable(el, kAXValueAttribute, &settable);
        if (check != kAXErrorSuccess || !settable) {
            return (check == kAXErrorSuccess) ? -25205 : (int32_t)check;
        }
        NSString *val = nsstr_from_slice(val_ptr, val_len);
        AXError err = AXUIElementSetAttributeValue(el, kAXValueAttribute, (__bridge CFStringRef)val);
        return (int32_t)err;
    }
}

int32_t bgcua_sys_ax_focus(uint64_t el_handle) {
    AXUIElementRef el = ax_get_handle(el_handle);
    if (!el) return 0;
    return AXUIElementSetAttributeValue(el, kAXFocusedAttribute, kCFBooleanTrue) == kAXErrorSuccess ? 1 : 0;
}

int32_t bgcua_sys_ax_element_pid(uint64_t el_handle) {
    AXUIElementRef el = ax_get_handle(el_handle);
    if (!el) return 0;
    pid_t pid = 0;
    if (AXUIElementGetPid(el, &pid) == kAXErrorSuccess && pid > 0) return (int32_t)pid;
    return 0;
}

int32_t bgcua_sys_ax_element_rect(uint64_t el_handle, double *out_x, double *out_y, double *out_w, double *out_h) {
    @autoreleasepool {
        AXUIElementRef el = ax_get_handle(el_handle);
        if (!el) return 0;
        NSDictionary *r = ax_copy_rect_dict(el);
        if (!r) return 0;
        if (out_x) *out_x = [r[@"x"] doubleValue];
        if (out_y) *out_y = [r[@"y"] doubleValue];
        if (out_w) *out_w = [r[@"w"] doubleValue];
        if (out_h) *out_h = [r[@"h"] doubleValue];
        return 1;
    }
}

int32_t bgcua_sys_ax_pid_at_point(int32_t win_pid, double x, double y) {
    @autoreleasepool {
        ax_ensure_enhanced(win_pid);
        AXUIElementRef appEl = AXUIElementCreateApplication(win_pid);
        if (!appEl) return win_pid;
        AXUIElementRef hitEl = NULL;
        int32_t result = win_pid;
        if (AXUIElementCopyElementAtPosition(appEl, (float)x, (float)y, &hitEl) == kAXErrorSuccess && hitEl) {
            pid_t elPid = 0;
            if (AXUIElementGetPid(hitEl, &elPid) == kAXErrorSuccess && elPid > 0) {
                result = (int32_t)elPid;
            }
            CFRelease(hitEl);
        }
        CFRelease(appEl);
        return result;
    }
}

// ============================================================================
// 5. Background Input (SkyLight SLEventPostToPid + CGEvent)
// ============================================================================

typedef CGError (*SLEventPostToPidFn)(int32_t pid, CGEventRef ev);
static int64_t g_event_seq = 100;

static void bg_post_event(CGEventRef ev, int32_t pid, uint32_t wid) {
    static SLEventPostToPidFn s_postToPid = NULL;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        void *h = dlopen("/System/Library/PrivateFrameworks/SkyLight.framework/SkyLight", RTLD_LAZY);
        if (h) s_postToPid = (SLEventPostToPidFn)dlsym(h, "SLEventPostToPid");
    });

    CGEventSetIntegerValueField(ev, (CGEventField)41, (int64_t)pid);
    CGEventSetIntegerValueField(ev, (CGEventField)91, (int64_t)wid);
    CGEventSetIntegerValueField(ev, (CGEventField)92, (int64_t)wid);
    if (s_postToPid) {
        (void)s_postToPid(pid, ev);
    } else {
        CGEventPostToPid(pid, ev);
    }
}

int32_t bgcua_sys_click_at(int32_t pid, uint32_t wid, double x, double y, int32_t right, int32_t double_click, int32_t primer) {
    CGEventSourceRef src = CGEventSourceCreate(kCGEventSourceStateHIDSystemState);
    CGPoint pt = CGPointMake(x, y);
    CGMouseButton btn = right ? kCGMouseButtonRight : kCGMouseButtonLeft;
    CGEventType downType = right ? kCGEventRightMouseDown : kCGEventLeftMouseDown;
    CGEventType upType = right ? kCGEventRightMouseUp : kCGEventLeftMouseUp;
    int clicks = double_click ? 2 : 1;

    if (primer) {
        CGPoint off = CGPointMake(-1, -1);
        CGEventRef pd = CGEventCreateMouseEvent(src, kCGEventLeftMouseDown, off, kCGMouseButtonLeft);
        CGEventRef pu = CGEventCreateMouseEvent(src, kCGEventLeftMouseUp, off, kCGMouseButtonLeft);
        if (pd && pu) {
            CGEventSetIntegerValueField(pd, kCGMouseEventNumber, ++g_event_seq);
            CGEventSetIntegerValueField(pu, kCGMouseEventNumber, ++g_event_seq);
            bg_post_event(pd, pid, wid);
            usleep(6000);
            bg_post_event(pu, pid, wid);
            usleep(6000);
        }
        if (pd) CFRelease(pd);
        if (pu) CFRelease(pu);
    }

    CGEventRef move = CGEventCreateMouseEvent(src, kCGEventMouseMoved, pt, btn);
    if (move) {
        bg_post_event(move, pid, wid);
        CFRelease(move);
        usleep(12000);
    }

    int32_t ok = 1;
    for (int c = 1; c <= clicks; c++) {
        int64_t num = ++g_event_seq;
        CGEventRef down = CGEventCreateMouseEvent(src, downType, pt, btn);
        CGEventRef up = CGEventCreateMouseEvent(src, upType, pt, btn);
        if (!down || !up) {
            if (down) CFRelease(down);
            if (up) CFRelease(up);
            ok = 0;
            break;
        }
        CGEventSetIntegerValueField(down, kCGMouseEventClickState, c);
        CGEventSetIntegerValueField(up, kCGMouseEventClickState, c);
        CGEventSetIntegerValueField(down, kCGMouseEventNumber, num);
        CGEventSetIntegerValueField(up, kCGMouseEventNumber, num);
        bg_post_event(down, pid, wid);
        usleep(20000);
        bg_post_event(up, pid, wid);
        CFRelease(down);
        CFRelease(up);
        if (c < clicks) usleep(35000);
    }
    if (src) CFRelease(src);
    return ok;
}

int32_t bgcua_sys_scroll_at(int32_t pid, uint32_t wid, double x, double y, int32_t delta_y, int32_t delta_x) {
    CGEventSourceRef src = CGEventSourceCreate(kCGEventSourceStateHIDSystemState);
    CGEventRef ev = CGEventCreateScrollWheelEvent2(src, kCGScrollEventUnitPixel, 2, delta_y, delta_x, 0);
    if (!ev) {
        if (src) CFRelease(src);
        return 0;
    }
    CGEventSetLocation(ev, CGPointMake(x, y));
    bg_post_event(ev, pid, wid);
    CFRelease(ev);
    if (src) CFRelease(src);
    return 1;
}

int32_t bgcua_sys_type_text(int32_t pid, uint32_t wid, const uint8_t *text_ptr, size_t text_len) {
    @autoreleasepool {
        NSString *text = nsstr_from_slice(text_ptr, text_len);
        CGEventSourceRef src = CGEventSourceCreate(kCGEventSourceStateHIDSystemState);
        int32_t ok = 1;
        NSUInteger len = text.length;
        for (NSUInteger i = 0; i < len; i++) {
            UniChar ch = [text characterAtIndex:i];
            CGEventRef down = CGEventCreateKeyboardEvent(src, 0, true);
            CGEventRef up = CGEventCreateKeyboardEvent(src, 0, false);
            if (!down || !up) {
                if (down) CFRelease(down);
                if (up) CFRelease(up);
                ok = 0;
                break;
            }
            CGEventKeyboardSetUnicodeString(down, 1, &ch);
            CGEventKeyboardSetUnicodeString(up, 1, &ch);
            bg_post_event(down, pid, wid);
            usleep(3000);
            bg_post_event(up, pid, wid);
            usleep(3000);
            CFRelease(down);
            CFRelease(up);
        }
        if (src) CFRelease(src);
        return ok;
    }
}

int32_t bgcua_sys_press_key(int32_t pid, uint32_t wid, uint16_t keycode, uint64_t flags_mask) {
    CGEventSourceRef src = CGEventSourceCreate(kCGEventSourceStateHIDSystemState);
    CGEventRef down = CGEventCreateKeyboardEvent(src, (CGKeyCode)keycode, true);
    CGEventRef up = CGEventCreateKeyboardEvent(src, (CGKeyCode)keycode, false);
    if (!down || !up) {
        if (down) CFRelease(down);
        if (up) CFRelease(up);
        if (src) CFRelease(src);
        return 0;
    }
    CGEventFlags flags = (CGEventFlags)flags_mask;
    CGEventSetFlags(down, flags);
    CGEventSetFlags(up, flags);
    bg_post_event(down, pid, wid);
    usleep(10000);
    bg_post_event(up, pid, wid);
    CFRelease(down);
    CFRelease(up);
    if (src) CFRelease(src);
    return 1;
}

// ============================================================================
// 6. Window Capture (ScreenCaptureKit + ImageIO)
// ============================================================================

// Pump the main RunLoop while awaiting ScreenCaptureKit callbacks on the main thread;
// blocking the main thread on dispatch_semaphore_wait prevents SCScreenshotManager from
// delivering its completion after NSApplication initializes CGS.
static BOOL sc_wait_async(volatile int32_t *done_flag, dispatch_semaphore_t sem, double timeout_sec) {
    if ([NSThread isMainThread]) {
        CFAbsoluteTime deadline = CFAbsoluteTimeGetCurrent() + timeout_sec;
        while (!__atomic_load_n(done_flag, __ATOMIC_ACQUIRE)) {
            double rem = deadline - CFAbsoluteTimeGetCurrent();
            if (rem <= 0.0) return NO;
            CFRunLoopRunInMode(kCFRunLoopDefaultMode, rem < 0.02 ? rem : 0.02, true);
        }
        return YES;
    }
    int64_t ns = (int64_t)(timeout_sec * (double)NSEC_PER_SEC);
    return dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, ns)) == 0;
}

static BOOL write_cgimage_to_path(CGImageRef cgImage, NSString *outPath, int32_t max_width, size_t *outW, size_t *outH, NSString **errOut) {
    CGImageRef imageToWrite = CGImageRetain(cgImage);
    size_t srcW = CGImageGetWidth(imageToWrite);
    size_t srcH = CGImageGetHeight(imageToWrite);
    if (max_width > 0 && (int32_t)srcW > max_width && srcW > 0 && srcH > 0) {
        size_t dstW = (size_t)max_width;
        size_t dstH = (size_t)MAX(1, (int)llround((double)srcH * ((double)max_width / (double)srcW)));
        CGColorSpaceRef cs = CGColorSpaceCreateDeviceRGB();
        CGContextRef ctx = CGBitmapContextCreate(NULL, dstW, dstH, 8, 0, cs, (uint32_t)kCGImageAlphaPremultipliedLast);
        CGColorSpaceRelease(cs);
        if (ctx) {
            CGContextSetInterpolationQuality(ctx, kCGInterpolationHigh);
            CGContextDrawImage(ctx, CGRectMake(0, 0, (CGFloat)dstW, (CGFloat)dstH), imageToWrite);
            CGImageRef scaled = CGBitmapContextCreateImage(ctx);
            CGContextRelease(ctx);
            if (scaled) {
                CGImageRelease(imageToWrite);
                imageToWrite = scaled;
            }
        }
    }

    NSURL *url = [NSURL fileURLWithPath:outPath];
    NSError *dirErr = nil;
    [[NSFileManager defaultManager] createDirectoryAtURL:[url URLByDeletingLastPathComponent]
                             withIntermediateDirectories:YES
                                              attributes:nil
                                                   error:&dirErr];
    if (dirErr) {
        CGImageRelease(imageToWrite);
        if (errOut) *errOut = dirErr.localizedDescription;
        return NO;
    }

    NSString *lower = [outPath lowercaseString];
    BOOL isJpg = [lower hasSuffix:@".jpg"] || [lower hasSuffix:@".jpeg"];
    CFStringRef uti = (__bridge CFStringRef)(isJpg ? UTTypeJPEG.identifier : UTTypePNG.identifier);
    CGImageDestinationRef dest = CGImageDestinationCreateWithURL((__bridge CFURLRef)url, uti, 1, NULL);
    if (!dest) {
        CGImageRelease(imageToWrite);
        if (errOut) *errOut = [NSString stringWithFormat:@"Failed to create image destination at %@", outPath];
        return NO;
    }
    if (isJpg) {
        NSDictionary *props = @{ (id)kCGImageDestinationLossyCompressionQuality: @(0.85) };
        CGImageDestinationAddImage(dest, imageToWrite, (__bridge CFDictionaryRef)props);
    } else {
        CGImageDestinationAddImage(dest, imageToWrite, NULL);
    }
    BOOL ok = CGImageDestinationFinalize(dest);
    if (outW) *outW = CGImageGetWidth(imageToWrite);
    if (outH) *outH = CGImageGetHeight(imageToWrite);
    CFRelease(dest);
    CGImageRelease(imageToWrite);
    if (!ok && errOut) {
        *errOut = [NSString stringWithFormat:@"Failed to write screenshot to %@", outPath];
    }
    return ok;
}

uint64_t bgcua_sys_write_base64_image(
    const uint8_t *b64_ptr, size_t b64_len,
    const uint8_t *out_ptr, size_t out_len,
    int32_t max_width
) {
    @autoreleasepool {
        CFAbsoluteTime t0 = CFAbsoluteTimeGetCurrent();
        NSString *b64 = nsstr_from_slice(b64_ptr, b64_len);
        NSString *outPath = nsstr_from_slice(out_ptr, out_len);
        NSData *raw = [[NSData alloc] initWithBase64EncodedString:b64 options:NSDataBase64DecodingIgnoreUnknownCharacters];
        if (!raw || raw.length == 0) {
            return buf_store_json(@{ @"ok": @NO, @"error": @"Invalid base64 screenshot payload" });
        }
        CGImageSourceRef src = CGImageSourceCreateWithData((__bridge CFDataRef)raw, NULL);
        if (!src) {
            return buf_store_json(@{ @"ok": @NO, @"error": @"Failed to decode screenshot image" });
        }
        CGImageRef img = CGImageSourceCreateImageAtIndex(src, 0, NULL);
        CFRelease(src);
        if (!img) {
            return buf_store_json(@{ @"ok": @NO, @"error": @"Failed to extract CGImage from screenshot" });
        }
        size_t imgW = 0, imgH = 0;
        NSString *errMsg = nil;
        BOOL ok = write_cgimage_to_path(img, outPath, max_width, &imgW, &imgH, &errMsg);
        CGImageRelease(img);
        if (!ok) {
            return buf_store_json(@{ @"ok": @NO, @"error": errMsg ?: @"Failed to write screenshot" });
        }
        double elapsed = round((CFAbsoluteTimeGetCurrent() - t0) * 10000.0) / 10.0;
        return buf_store_json(@{
            @"ok": @YES,
            @"path": outPath,
            @"width": @(imgW),
            @"height": @(imgH),
            @"elapsedMs": @(elapsed),
        });
    }
}

uint64_t bgcua_sys_capture(uint32_t wid, const uint8_t *out_ptr, size_t out_len, int32_t max_width) {
    @autoreleasepool {
        CFAbsoluteTime t0 = CFAbsoluteTimeGetCurrent();
        NSString *outPath = nsstr_from_slice(out_ptr, out_len);

        // ScreenCaptureKit's SCScreenshotManager requires CGS initialization via NSApplication;
        // use Prohibited activation policy so bgcua never appears in the Dock or steals focus.
        static dispatch_once_t appInitOnce;
        dispatch_once(&appInitOnce, ^{
            NSApplication *app = [NSApplication sharedApplication];
            [app setActivationPolicy:NSApplicationActivationPolicyProhibited];
        });

        dispatch_semaphore_t sem = dispatch_semaphore_create(0);
        __block volatile int32_t contentDone = 0;
        __block SCShareableContent *shareable = nil;
        __block NSError *contentErr = nil;

        [SCShareableContent getShareableContentExcludingDesktopWindows:NO
                                                   onScreenWindowsOnly:NO
                                                     completionHandler:^(SCShareableContent *content, NSError *error) {
            shareable = content;
            contentErr = error;
            __atomic_store_n(&contentDone, 1, __ATOMIC_RELEASE);
            dispatch_semaphore_signal(sem);
            CFRunLoopWakeUp(CFRunLoopGetMain());
        }];
        if (!sc_wait_async(&contentDone, sem, 10.0)) {
            return buf_store_json(@{ @"ok": @NO, @"error": @"ScreenCaptureKit timed out listing shareable windows" });
        }

        if (contentErr || !shareable) {
            NSString *msg = contentErr ? contentErr.localizedDescription : @"ScreenCaptureKit content unavailable";
            return buf_store_json(@{ @"ok": @NO, @"error": msg });
        }

        SCWindow *scWin = nil;
        for (SCWindow *w in shareable.windows) {
            if (w.windowID == wid) { scWin = w; break; }
        }
        if (!scWin) {
            NSString *msg = [NSString stringWithFormat:@"Window %u not found in ScreenCaptureKit", wid];
            return buf_store_json(@{ @"ok": @NO, @"error": msg });
        }

        SCContentFilter *filter = [[SCContentFilter alloc] initWithDesktopIndependentWindow:scWin];
        SCStreamConfiguration *cfg = [[SCStreamConfiguration alloc] init];
        int srcW = MAX(1, (int)scWin.frame.size.width);
        int srcH = MAX(1, (int)scWin.frame.size.height);
        if (max_width > 0 && srcW > max_width) {
            double scale = (double)max_width / (double)srcW;
            cfg.width = (size_t)max_width;
            cfg.height = (size_t)MAX(1, (int)llround((double)srcH * scale));
        } else {
            cfg.width = (size_t)srcW;
            cfg.height = (size_t)srcH;
        }
        cfg.showsCursor = NO;
        cfg.captureResolution = SCCaptureResolutionBest;

        dispatch_semaphore_t capSem = dispatch_semaphore_create(0);
        __block volatile int32_t capDone = 0;
        __block CGImageRef cgImage = NULL;
        __block NSError *capErr = nil;
        [SCScreenshotManager captureImageWithFilter:filter
                                      configuration:cfg
                                  completionHandler:^(CGImageRef image, NSError *error) {
            if (image) cgImage = CGImageRetain(image);
            capErr = error;
            __atomic_store_n(&capDone, 1, __ATOMIC_RELEASE);
            dispatch_semaphore_signal(capSem);
            CFRunLoopWakeUp(CFRunLoopGetMain());
        }];
        if (!sc_wait_async(&capDone, capSem, 10.0)) {
            return buf_store_json(@{ @"ok": @NO, @"error": @"SCScreenshotManager timed out capturing window" });
        }

        if (capErr || !cgImage) {
            NSString *msg = capErr ? capErr.localizedDescription : @"SCScreenshotManager capture failed";
            return buf_store_json(@{ @"ok": @NO, @"error": msg });
        }

        size_t imgW = 0, imgH = 0;
        NSString *errMsg = nil;
        BOOL ok = write_cgimage_to_path(cgImage, outPath, 0, &imgW, &imgH, &errMsg);
        CGImageRelease(cgImage);

        if (!ok) {
            return buf_store_json(@{ @"ok": @NO, @"error": errMsg ?: @"Failed to write screenshot" });
        }

        double elapsed = round((CFAbsoluteTimeGetCurrent() - t0) * 10000.0) / 10.0;
        return buf_store_json(@{
            @"ok": @YES,
            @"path": outPath,
            @"wid": @(wid),
            @"width": @(imgW),
            @"height": @(imgH),
            @"elapsedMs": @(elapsed),
        });
    }
}

// ============================================================================
// 7. Persistent Child Process Pipe (for BrowserMCP stdio JSON-RPC bridge)
// ============================================================================

typedef struct {
    uint64_t id;
    pid_t pid;
    int stdin_fd;
    int stdout_fd;
    uint8_t *rx_buf;
    size_t rx_len;
    size_t rx_cap;
    int exited;
} BgProc;

static BgProc *g_procs = NULL;
static size_t g_proc_count = 0;
static size_t g_proc_cap = 0;
static uint64_t g_proc_seq = 1;

static BgProc *proc_find(uint64_t handle) {
    if (handle == 0) return NULL;
    for (size_t i = 0; i < g_proc_count; i++) {
        if (g_procs[i].id == handle) return &g_procs[i];
    }
    return NULL;
}

uint64_t bgcua_sys_proc_start(
    const uint8_t *exe_ptr, size_t exe_len,
    const uint8_t *arg_ptr, size_t arg_len
) {
    if (!exe_ptr || exe_len == 0) return 0;
    char *exe = (char *)malloc(exe_len + 1);
    char *arg = (char *)malloc(arg_len + 1);
    if (!exe || !arg) {
        free(exe);
        free(arg);
        return 0;
    }
    memcpy(exe, exe_ptr, exe_len);
    exe[exe_len] = '\0';
    if (arg_len > 0 && arg_ptr) memcpy(arg, arg_ptr, arg_len);
    arg[arg_len] = '\0';

    int in_pipe[2] = {-1, -1};
    int out_pipe[2] = {-1, -1};
    if (pipe(in_pipe) != 0 || pipe(out_pipe) != 0) {
        if (in_pipe[0] >= 0) close(in_pipe[0]);
        if (in_pipe[1] >= 0) close(in_pipe[1]);
        if (out_pipe[0] >= 0) close(out_pipe[0]);
        if (out_pipe[1] >= 0) close(out_pipe[1]);
        free(exe);
        free(arg);
        return 0;
    }

    pid_t pid = fork();
    if (pid < 0) {
        close(in_pipe[0]); close(in_pipe[1]);
        close(out_pipe[0]); close(out_pipe[1]);
        free(exe); free(arg);
        return 0;
    }
    if (pid == 0) {
        dup2(in_pipe[0], STDIN_FILENO);
        dup2(out_pipe[1], STDOUT_FILENO);
        int devnull = open("/dev/null", O_WRONLY);
        if (devnull >= 0) {
            dup2(devnull, STDERR_FILENO);
            close(devnull);
        }
        close(in_pipe[0]); close(in_pipe[1]);
        close(out_pipe[0]); close(out_pipe[1]);
        char *argv[3];
        argv[0] = exe;
        argv[1] = arg_len > 0 ? arg : NULL;
        argv[2] = NULL;
        execv(exe, argv);
        _exit(127);
    }

    close(in_pipe[0]);
    close(out_pipe[1]);
    free(exe);
    free(arg);

    if (g_proc_count == g_proc_cap) {
        size_t next = g_proc_cap == 0 ? 4 : g_proc_cap * 2;
        BgProc *grown = (BgProc *)realloc(g_procs, next * sizeof(BgProc));
        if (!grown) {
            close(in_pipe[1]);
            close(out_pipe[0]);
            kill(pid, SIGTERM);
            waitpid(pid, NULL, 0);
            return 0;
        }
        g_procs = grown;
        g_proc_cap = next;
    }

    uint64_t id = g_proc_seq++;
    g_procs[g_proc_count++] = (BgProc){
        .id = id,
        .pid = pid,
        .stdin_fd = in_pipe[1],
        .stdout_fd = out_pipe[0],
        .rx_buf = NULL,
        .rx_len = 0,
        .rx_cap = 0,
        .exited = 0,
    };
    return id;
}

int32_t bgcua_sys_proc_running(uint64_t handle) {
    BgProc *p = proc_find(handle);
    if (!p || p->exited) return 0;
    int status = 0;
    pid_t r = waitpid(p->pid, &status, WNOHANG);
    if (r == 0) return 1;
    p->exited = 1;
    return 0;
}

int32_t bgcua_sys_proc_write(uint64_t handle, const uint8_t *data, size_t len) {
    BgProc *p = proc_find(handle);
    if (!p || p->exited || p->stdin_fd < 0) return 0;
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = write(p->stdin_fd, data + sent, len - sent);
        if (n > 0) {
            sent += (size_t)n;
        } else if (n < 0 && errno == EINTR) {
            continue;
        } else {
            return 0;
        }
    }
    return 1;
}

uint64_t bgcua_sys_proc_readline(uint64_t handle, int64_t timeout_ms) {
    BgProc *p = proc_find(handle);
    if (!p || p->stdout_fd < 0) return 0;

    CFAbsoluteTime deadline = CFAbsoluteTimeGetCurrent() + ((double)timeout_ms / 1000.0);

    for (;;) {
        // Check buffered data for newline first
        if (p->rx_len > 0) {
            uint8_t *nl = (uint8_t *)memchr(p->rx_buf, '\n', p->rx_len);
            if (nl) {
                size_t line_len = (size_t)(nl - p->rx_buf);
                uint64_t out = buf_store_bytes(p->rx_buf, line_len);
                size_t remain = p->rx_len - (line_len + 1);
                if (remain > 0) {
                    memmove(p->rx_buf, nl + 1, remain);
                }
                p->rx_len = remain;
                return out;
            }
        }

        double rem_sec = deadline - CFAbsoluteTimeGetCurrent();
        if (rem_sec <= 0.0) {
            if (!p->exited) {
                kill(p->pid, SIGTERM);
                waitpid(p->pid, NULL, WNOHANG);
                p->exited = 1;
            }
            return 0;
        }

        int poll_ms = (int)(rem_sec * 1000.0);
        if (poll_ms < 1) poll_ms = 1;
        struct pollfd pfd = { .fd = p->stdout_fd, .events = POLLIN, .revents = 0 };
        int pr = poll(&pfd, 1, poll_ms);
        if (pr < 0) {
            if (errno == EINTR) continue;
            return 0;
        }
        if (pr == 0) continue;

        uint8_t tmp[4096];
        ssize_t n = read(p->stdout_fd, tmp, sizeof(tmp));
        if (n > 0) {
            size_t need = p->rx_len + (size_t)n;
            if (need > p->rx_cap) {
                size_t next = p->rx_cap == 0 ? 8192 : p->rx_cap * 2;
                while (next < need) next *= 2;
                uint8_t *grown = (uint8_t *)realloc(p->rx_buf, next);
                if (!grown) return 0;
                p->rx_buf = grown;
                p->rx_cap = next;
            }
            memcpy(p->rx_buf + p->rx_len, tmp, (size_t)n);
            p->rx_len += (size_t)n;
        } else if (n == 0) {
            p->exited = 1;
            return 0;
        } else if (errno == EINTR) {
            continue;
        } else {
            return 0;
        }
    }
}

void bgcua_sys_proc_close(uint64_t handle) {
    for (size_t i = 0; i < g_proc_count; i++) {
        if (g_procs[i].id == handle) {
            BgProc *p = &g_procs[i];
            if (p->stdin_fd >= 0) close(p->stdin_fd);
            if (p->stdout_fd >= 0) close(p->stdout_fd);
            if (!p->exited) {
                kill(p->pid, SIGTERM);
                waitpid(p->pid, NULL, WNOHANG);
            }
            free(p->rx_buf);
            g_procs[i] = g_procs[g_proc_count - 1];
            g_proc_count--;
            return;
        }
    }
}
