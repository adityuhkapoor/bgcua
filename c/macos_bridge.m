// macOS system-framework FFI bridge for bgcua (compiled with clang -O2 -fobjc-arc).
// Provides CoreGraphics, AppKit, ApplicationServices (AXUIElement), SkyLight,
// ScreenCaptureKit, ImageIO, and non-blocking POSIX pipe helpers to pure Blood.

#import <Foundation/Foundation.h>
#import <AppKit/AppKit.h>
#import <CoreGraphics/CoreGraphics.h>
#import <ApplicationServices/ApplicationServices.h>
#import <Carbon/Carbon.h>
#import <ScreenCaptureKit/ScreenCaptureKit.h>
#import <ImageIO/ImageIO.h>
#import <UniformTypeIdentifiers/UniformTypeIdentifiers.h>
#import <LocalAuthentication/LocalAuthentication.h>
#import <Security/Security.h>

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <spawn.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;

// Private macOS Accessibility bridge for exact AXUIElement -> CGWindowID matching.
extern AXError _AXUIElementGetWindow(AXUIElementRef element, CGWindowID *windowID);

typedef struct {
    int32_t pid;
    uint32_t wid;
    ProcessSerialNumber psn;
    int valid;
    int hadFocusedWindow;
} BgFocusSnap;

typedef struct {
    uint32_t leftDown;
    uint32_t rightDown;
    uint32_t otherDown;
    uint32_t keyDown;
} BgHidSnap;

typedef struct {
    BgFocusSnap prev;
    _Atomic int32_t browserPid;
    _Atomic uint32_t avoidWid;
    _Atomic int32_t stopFlag;
    _Atomic int32_t interventions;
    _Atomic int32_t userYielded;
    BgHidSnap hidBase;
    double lastCmdSwitchTime;
    char bundleIdBuf[128];
    AXUIElementRef prevAx;
    AXUIElementRef prevAppAx;
    uint32_t *beforeWidsArr;
    size_t beforeWidsCount;
    pthread_t thread;
    int started;
} BgFocusGuard;

static _Atomic int32_t g_last_fg_guard_interventions = 0;
static _Atomic int32_t g_last_fg_guard_user_yielded = 0;
static BgHidSnap g_op_hid_base = {0, 0, 0, 0};
static BgFocusSnap g_op_before_focus = {0, 0, {0, 0}, 0, 0};

typedef enum {
    BG_KEY_UNKNOWN = -1,
    BG_KEY_NONE = 0,
    BG_KEY_FOCUSED = 1
} BgKeyFocusState;

static BgHidSnap bg_hid_snapshot(void);
static void bg_poll_cmd_switch(double *lastCmdSwitchTime);
static int bg_user_initiated_switch(
    const BgHidSnap *base,
    double lastCmdSwitchTime,
    pid_t frontPid,
    uint32_t frontWid,
    uint32_t avoidWid,
    const uint32_t *beforeWids,
    size_t beforeWidsCount
);
static void bg_guard_adopt_user_focus(BgFocusGuard *g, BgFocusSnap adopted);

static int32_t bg_front_pid_fast(ProcessSerialNumber *outPsn);
static BgKeyFocusState bg_query_focused_wid(int32_t pid, uint32_t *outWid, uint32_t *outMainWid);
static BgFocusSnap bg_focus_snapshot(void);
static void bg_focus_restore_fast(const BgFocusSnap *snap, AXUIElementRef prevAx, AXUIElementRef prevAppAx, int sameApp);
static int bg_window_lost_key_focus(const BgFocusSnap *prev);
static void bg_ensure_key_focus_restored(const BgFocusSnap *prev, int sameApp, int forceRestore);
static int32_t bg_press_key_raw(int32_t pid, uint32_t wid, uint16_t keycode, uint64_t flags_mask);
static void bg_inspect_window_order(
    pid_t bPid, uint32_t prevWid, uint32_t avoidWid,
    uint32_t *outTopBrowserWid, int *outAvoidAbovePrev
);
static void bg_focus_guard_start(
    BgFocusGuard *g,
    BgFocusSnap prev,
    pid_t browserPid,
    NSString *bundleId,
    NSSet<NSNumber *> *beforeWids,
    uint32_t avoidWid
);
static void bg_focus_guard_stop(BgFocusGuard *g);
static int bg_wid_in_array(uint32_t wid, const uint32_t *arr, size_t n);
static BOOL bg_is_browser_pid(int32_t pid, NSString **outBundleId);
static NSSet<NSNumber *> *bg_wids_for_pid(pid_t pid);
static void bg_demote_browser_wid(int32_t pid, uint32_t wid, uint32_t restore_prev_wid);

static NSDictionary<NSNumber *, NSString *> *bg_chromium_wid_profiles(NSDictionary<NSNumber *, NSArray<NSString *> *> *appMeta);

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
            if (g_bufs[i].data && g_bufs[i].len > 0) {
                volatile uint8_t *vp = g_bufs[i].data;
                for (size_t k = 0; k < g_bufs[i].len; k++) vp[k] = 0;
            }
            free(g_bufs[i].data);
            g_bufs[i] = g_bufs[g_buf_count - 1];
            g_buf_count--;
            break;
        }
    }
    pthread_mutex_unlock(&g_buf_mu);
}

// ============================================================================
// 2. Misc Helpers (Thread-local deadline, subprocess wait, executable check)
// ============================================================================

static _Thread_local CFAbsoluteTime t_op_deadline = 0.0;

static inline BOOL bg_deadline_expired(void) {
    return t_op_deadline > 0.0 && CFAbsoluteTimeGetCurrent() >= t_op_deadline;
}

static inline double bg_deadline_remaining_sec(double default_sec) {
    if (t_op_deadline <= 0.0) return default_sec;
    double rem = t_op_deadline - CFAbsoluteTimeGetCurrent();
    if (rem <= 0.0) return 0.0;
    return rem < default_sec ? rem : default_sec;
}

static inline float bg_ax_timeout_remaining(float default_sec) {
    if (t_op_deadline <= 0.0) return default_sec;
    double rem = t_op_deadline - CFAbsoluteTimeGetCurrent();
    if (rem <= 0.05) return 0.05f;
    return rem < (double)default_sec ? (float)rem : default_sec;
}

static inline void bg_apply_ax_timeout(AXUIElementRef el, float default_sec) {
    if (el) AXUIElementSetMessagingTimeout(el, bg_ax_timeout_remaining(default_sec));
}

// Wait for child PID up to deadline; terminates with SIGTERM then SIGKILL on timeout.
// Returns YES if child exited cleanly within deadline, NO if killed due to timeout.
static BOOL bg_waitpid_timeout(pid_t pid, int *out_status, CFAbsoluteTime deadline) {
    int st = 0;
    for (;;) {
        pid_t r = waitpid(pid, &st, WNOHANG);
        if (r == pid) {
            if (out_status) *out_status = st;
            return YES;
        }
        if (r < 0) {
            if (errno == EINTR) continue;
            if (out_status) *out_status = -1;
            return NO;
        }
        if (CFAbsoluteTimeGetCurrent() >= deadline) {
            kill(pid, SIGTERM);
            CFAbsoluteTime killAt = CFAbsoluteTimeGetCurrent() + 0.10;
            for (;;) {
                r = waitpid(pid, &st, WNOHANG);
                if (r == pid) break;
                if (r < 0 && errno != EINTR) break;
                if (CFAbsoluteTimeGetCurrent() >= killAt) {
                    kill(pid, SIGKILL);
                    while (waitpid(pid, &st, 0) < 0 && errno == EINTR) {}
                    break;
                }
                usleep(10000);
            }
            if (out_status) *out_status = st;
            return NO;
        }
        usleep(20000);
    }
}

void bgcua_sys_set_deadline(int64_t timeout_ms) {
    if (timeout_ms > 0) {
        t_op_deadline = CFAbsoluteTimeGetCurrent() + ((double)timeout_ms / 1000.0);
    } else {
        t_op_deadline = 0.0;
    }
}

int32_t bgcua_sys_deadline_expired(void) {
    return bg_deadline_expired() ? 1 : 0;
}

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

        NSDictionary<NSNumber *, NSString *> *widProfiles = bg_chromium_wid_profiles(appMeta);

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
            NSString *profile = widProfiles[widNum] ?: @"";

            [results addObject:@{
                @"wid": @([widNum unsignedIntValue]),
                @"pid": @([pidNum intValue]),
                @"app": ownerName,
                @"bundleId": bundleId,
                @"profile": profile,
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

int32_t bgcua_sys_is_occluded_by_same_pid(uint32_t wid, int32_t pid, double gx, double gy) {
    @autoreleasepool {
        CFArrayRef raw = CGWindowListCopyWindowInfo(
            kCGWindowListOptionOnScreenOnly | kCGWindowListExcludeDesktopElements,
            kCGNullWindowID
        );
        if (!raw) return 0;
        NSArray *list = (__bridge_transfer NSArray *)raw;
        for (NSDictionary *entry in list) {
            if ([entry[(id)kCGWindowLayer] integerValue] != 0) continue;
            uint32_t eWid = [entry[(id)kCGWindowNumber] unsignedIntValue];
            if (eWid == wid) return 0; // reached target window before any covering same-PID window
            if ([entry[(id)kCGWindowOwnerPID] intValue] != pid) continue;
            NSDictionary *b = entry[(id)kCGWindowBounds];
            if (![b isKindOfClass:[NSDictionary class]]) continue;
            double x = [b[@"X"] doubleValue];
            double y = [b[@"Y"] doubleValue];
            double w = [b[@"Width"] doubleValue];
            double h = [b[@"Height"] doubleValue];
            if (w < 50.0 || h < 50.0) continue;
            if (gx >= x && gx <= x + w && gy >= y && gy <= y + h) {
                return 1;
            }
        }
        return 0;
    }
}

typedef CGError (*SLPSGetFrontProcessFn)(ProcessSerialNumber *psn);
typedef OSStatus (*GetProcessPIDFn)(const ProcessSerialNumber *psn, pid_t *pid);

int32_t bgcua_sys_front_window(int32_t *out_pid, uint32_t *out_wid) {
    @autoreleasepool {
        BgFocusSnap snap = bg_focus_snapshot();
        if (!snap.valid || snap.pid <= 0) return 0;
        if (out_pid) *out_pid = snap.pid;
        if (out_wid) *out_wid = snap.wid;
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
        bg_apply_ax_timeout(appEl, 1.0f);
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
    if (bg_deadline_expired()) return @{};
    bg_apply_ax_timeout(el, 0.5f);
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
    if (bg_deadline_expired()) return nil;
    bg_apply_ax_timeout(el, 0.5f);
    CFTypeRef ref = NULL;
    if (AXUIElementCopyAttributeValue(el, attr, &ref) != kAXErrorSuccess || !ref) return nil;
    id obj = (__bridge_transfer id)ref;
    return [obj isKindOfClass:[NSString class]] ? (NSString *)obj : nil;
}

static NSNumber *ax_copy_bool(AXUIElementRef el, CFStringRef attr) {
    if (bg_deadline_expired()) return nil;
    bg_apply_ax_timeout(el, 0.5f);
    CFTypeRef ref = NULL;
    if (AXUIElementCopyAttributeValue(el, attr, &ref) != kAXErrorSuccess || !ref) return nil;
    id obj = (__bridge_transfer id)ref;
    return ax_extract_bool(obj);
}

static NSArray *ax_copy_children(AXUIElementRef el) {
    if (bg_deadline_expired()) return @[];
    bg_apply_ax_timeout(el, 0.5f);
    CFTypeRef ref = NULL;
    if (AXUIElementCopyAttributeValue(el, kAXChildrenAttribute, &ref) != kAXErrorSuccess || !ref) return @[];
    id obj = (__bridge_transfer id)ref;
    return [obj isKindOfClass:[NSArray class]] ? (NSArray *)obj : @[];
}

static NSArray<NSString *> *ax_copy_actions(AXUIElementRef el) {
    if (bg_deadline_expired()) return @[];
    bg_apply_ax_timeout(el, 0.5f);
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
    if (bg_deadline_expired()) return NULL;
    ax_ensure_enhanced(pid);
    AXUIElementRef appEl = AXUIElementCreateApplication(pid);
    if (!appEl) return NULL;
    bg_apply_ax_timeout(appEl, 1.0f);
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
    while (head < queue.count && visited < 120) {
        if (bg_deadline_expired()) break;
        NSArray *pair = queue[head++];
        AXUIElementRef el = (__bridge AXUIElementRef)pair[0];
        int depth = [pair[1] intValue];
        visited++;
        NSString *role = ax_copy_string(el, kAXRoleAttribute) ?: @"";
        if ([role isEqualToString:@"AXWebArea"]) {
            CFRetain(el);
            return el;
        }
        if (depth < 8) {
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
    while (head < queue.count && visited < 120) {
        if (bg_deadline_expired()) break;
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
        if (depth < 8) {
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
        if (!axWin) {
            if (bg_deadline_expired()) {
                double elMs = round((CFAbsoluteTimeGetCurrent() - t0) * 10000.0) / 10.0;
                return buf_store_json(@{ @"ok": @NO, @"error": @"timeout", @"elapsedMs": @(elMs) });
            }
            return 0;
        }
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
        __block BOOL timedOut = NO;
        __block void (^walk)(AXUIElementRef, int);
        __weak __block void (^weakWalk)(AXUIElementRef, int);

        walk = ^(AXUIElementRef el, int depth) {
            if (timedOut || depth > max_depth || (int)nodes.count >= max_nodes || walked > 6000) return;
            if (bg_deadline_expired()) { timedOut = YES; return; }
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

        if (timedOut || bg_deadline_expired()) {
            double elMs = round((CFAbsoluteTimeGetCurrent() - t0) * 10000.0) / 10.0;
            return buf_store_json(@{ @"ok": @NO, @"error": @"timeout", @"elapsedMs": @(elMs) });
        }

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
        CFAbsoluteTime t0 = CFAbsoluteTimeGetCurrent();
        NSString *winTitle = nsstr_from_slice(title_ptr, title_len);
        NSString *scope = nsstr_from_slice(scope_ptr, scope_len);
        if (scope.length == 0) scope = @"content";
        if (max_chars < 1) max_chars = 1;

        AXUIElementRef axWin = ax_find_window(wid, pid, winTitle);
        if (!axWin) {
            if (bg_deadline_expired()) {
                double elMs = round((CFAbsoluteTimeGetCurrent() - t0) * 10000.0) / 10.0;
                return buf_store_json(@{ @"ok": @NO, @"error": @"timeout", @"elapsedMs": @(elMs) });
            }
            return 0;
        }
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
        __block BOOL timedOut = NO;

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
            if (timedOut || truncated || depth > 80) return;
            if (bg_deadline_expired()) { timedOut = YES; return; }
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

        if (timedOut || bg_deadline_expired()) {
            double elMs = round((CFAbsoluteTimeGetCurrent() - t0) * 10000.0) / 10.0;
            return buf_store_json(@{ @"ok": @NO, @"error": @"timeout", @"elapsedMs": @(elMs) });
        }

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
        __block BOOL timedOut = NO;
        __block AXUIElementRef foundEl = NULL;
        __block NSDictionary *foundInfo = nil;

        __block void (^walk)(AXUIElementRef, int);
        __weak __block void (^weakWalk)(AXUIElementRef, int);
        walk = ^(AXUIElementRef el, int depth) {
            if (timedOut || foundEl != NULL || depth > 28 || walked > 6000) return;
            if (bg_deadline_expired()) { timedOut = YES; return; }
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
            if (timedOut || bg_deadline_expired()) {
                return buf_store_json(@{ @"found": @NO, @"timeout": @YES });
            }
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

typedef struct {
    BgFocusGuard guard;
    BgFocusSnap prev;
    int32_t targetPid;
    uint32_t targetWid;
    uint32_t prevTopBrowserWid;
    int guarding;
    int isBrowser;
} BgAxGuardScope;

static void bg_ax_element_target(AXUIElementRef el, int32_t *out_pid, uint32_t *out_wid) {
    pid_t p = 0;
    CGWindowID w = 0;
    if (el) {
        (void)AXUIElementGetPid(el, &p);
        if (_AXUIElementGetWindow(el, &w) != kAXErrorSuccess || w == 0) {
            AXUIElementRef winEl = ax_copy_element(el, kAXWindowAttribute);
            if (winEl) {
                (void)_AXUIElementGetWindow(winEl, &w);
                CFRelease(winEl);
            }
        }
        if (w == 0) {
            AXUIElementRef topEl = ax_copy_element(el, kAXTopLevelUIElementAttribute);
            if (topEl) {
                (void)_AXUIElementGetWindow(topEl, &w);
                CFRelease(topEl);
            }
        }
    }
    if (out_pid) *out_pid = (int32_t)p;
    if (out_wid) *out_wid = (uint32_t)w;
}

static void bg_ax_guard_begin_target(BgAxGuardScope *s, int32_t target_pid, uint32_t target_wid) {
    memset(s, 0, sizeof(*s));
    s->targetPid = target_pid;
    s->targetWid = target_wid;
    s->prev = bg_focus_snapshot();
    if (!s->prev.valid || target_pid <= 0) return;
    NSString *bundleId = nil;
    s->isBrowser = bg_is_browser_pid(target_pid, &bundleId) ? 1 : 0;
    int differentApp = (s->prev.pid != target_pid);
    int sameAppDiffWin = (s->prev.pid == target_pid && target_wid > 0 && s->prev.wid > 0 && s->prev.wid != target_wid);
    if (differentApp || sameAppDiffWin) {
        if (s->isBrowser && s->prev.wid == 0 && differentApp) {
            bg_inspect_window_order(target_pid, 0, 0, &s->prevTopBrowserWid, NULL);
        }
        NSSet<NSNumber *> *beforeWids = bg_wids_for_pid((pid_t)target_pid);
        bg_focus_guard_start(&s->guard, s->prev, target_pid, bundleId, beforeWids, target_wid);
        s->guarding = 1;
    }
}

static void bg_ax_guard_begin(BgAxGuardScope *s, AXUIElementRef el) {
    int32_t target_pid = 0;
    uint32_t target_wid = 0;
    bg_ax_element_target(el, &target_pid, &target_wid);
    bg_ax_guard_begin_target(s, target_pid, target_wid);
}

static uint32_t bg_ax_new_raised_wid(BgAxGuardScope *s, uint32_t topB) {
    if (!s || topB == 0 || s->prev.wid == 0 || topB == s->prev.wid) return 0;
    if (s->guard.beforeWidsCount == 0) return 0;
    if (bg_wid_in_array(topB, s->guard.beforeWidsArr, s->guard.beforeWidsCount)) return 0;
    int topAbove = 0;
    bg_inspect_window_order(s->targetPid, s->prev.wid, topB, NULL, &topAbove);
    return topAbove ? topB : 0;
}

static void bg_ax_guard_end_adaptive(BgAxGuardScope *s, useconds_t min_settle_us, useconds_t max_settle_us, useconds_t extend_us) {
    if (!s || !s->guarding) return;
    if (max_settle_us < min_settle_us) max_settle_us = min_settle_us;
    if (min_settle_us > 0) {
        CFAbsoluteTime start = CFAbsoluteTimeGetCurrent();
        CFAbsoluteTime deadline = start + ((double)min_settle_us / 1e6);
        CFAbsoluteTime maxDeadline = start + ((double)max_settle_us / 1e6);
        int32_t lastSeen = atomic_load_explicit(&s->guard.interventions, memory_order_relaxed);
        while (1) {
            CFAbsoluteTime now = CFAbsoluteTimeGetCurrent();
            if (now >= deadline) break;
            double remUs = (deadline - now) * 1e6;
            useconds_t chunk = (remUs > 15000.0) ? 15000 : (useconds_t)(remUs > 0.0 ? remUs : 0.0);
            if (chunk > 0) usleep(chunk);
            if (extend_us > 0) {
                int32_t curCount = atomic_load_explicit(&s->guard.interventions, memory_order_relaxed);
                if (curCount > lastSeen) {
                    lastSeen = curCount;
                    CFAbsoluteTime ext = CFAbsoluteTimeGetCurrent() + ((double)extend_us / 1e6);
                    if (ext > maxDeadline) ext = maxDeadline;
                    if (ext > deadline) deadline = ext;
                }
            }
        }
    }

    int32_t guardInterventions = atomic_load_explicit(&s->guard.interventions, memory_order_relaxed);
    BgFocusSnap cur = bg_focus_snapshot();
    int needRestore = 0;
    int sameApp = (s->prev.pid == s->targetPid);
    uint32_t topB = 0;
    int avoidAbove = 0;
    uint32_t newRaisedWid = 0;
    int zeroPrevWinRaised = 0;

    if (!sameApp && cur.valid && cur.pid == s->targetPid) {
        needRestore = 1;
    }
    if (s->targetWid > 0 || s->guard.beforeWidsCount > 0) {
        if (s->prev.wid > 0 && s->prev.wid != s->targetWid) {
            bg_inspect_window_order(s->targetPid, s->prev.wid, s->targetWid, &topB, &avoidAbove);
            newRaisedWid = bg_ax_new_raised_wid(s, topB);
            if (avoidAbove || newRaisedWid != 0 || (sameApp && topB != 0 && topB == s->targetWid) ||
                (cur.valid && cur.pid == s->targetPid && cur.wid == s->targetWid)) {
                needRestore = 1;
            }
        } else if (s->prev.wid == 0 && !sameApp && s->targetWid > 0) {
            bg_inspect_window_order(s->targetPid, 0, s->targetWid, &topB, NULL);
            if (topB != 0 && topB == s->targetWid && (s->targetWid != s->prevTopBrowserWid || guardInterventions > 0)) {
                zeroPrevWinRaised = 1;
            }
        }
    }

    int32_t selfPid = (int32_t)getpid();
    int userYielded = (atomic_load_explicit(&s->guard.userYielded, memory_order_relaxed) != 0);
    if (!userYielded && cur.valid &&
        bg_user_initiated_switch(&s->guard.hidBase, s->guard.lastCmdSwitchTime, cur.pid, cur.wid, s->targetWid, s->guard.beforeWidsArr, s->guard.beforeWidsCount)) {
        userYielded = 1;
        atomic_store_explicit(&s->guard.userYielded, 1, memory_order_relaxed);
        atomic_store_explicit(&g_last_fg_guard_user_yielded, 1, memory_order_relaxed);
    }
    int userSwitchedAway = userYielded || (cur.valid && cur.pid > 0 && cur.pid != s->prev.pid && cur.pid != s->targetPid && cur.pid != selfPid);
    int keyLost = !userSwitchedAway && bg_window_lost_key_focus(&s->prev);
    int shouldDemote = !userSwitchedAway && s->isBrowser && (
        avoidAbove ||
        newRaisedWid != 0 ||
        zeroPrevWinRaised ||
        (sameApp && topB != 0 && topB == s->targetWid) ||
        needRestore ||
        guardInterventions > 0
    );
    if (userSwitchedAway) {
        needRestore = 0;
        keyLost = 0;
    }

    int needKeyRestore = !userSwitchedAway && (needRestore || shouldDemote || keyLost || guardInterventions > 0);
    if (needKeyRestore) {
        if (needRestore || keyLost) {
            atomic_fetch_add_explicit(&s->guard.interventions, 1, memory_order_relaxed);
        }
        if (shouldDemote) {
            uint32_t restorePrev = (sameApp && s->prev.wid > 0) ? s->prev.wid : 0;
            if (newRaisedWid != 0) bg_demote_browser_wid(s->targetPid, newRaisedWid, restorePrev);
            if (s->targetWid > 0) bg_demote_browser_wid(s->targetPid, s->targetWid, restorePrev);
        }
        bg_ensure_key_focus_restored(&s->prev, sameApp, 1);
        if (min_settle_us < 40000 && atomic_load_explicit(&s->guard.userYielded, memory_order_relaxed) == 0) {
            usleep(40000);
            if (atomic_load_explicit(&s->guard.userYielded, memory_order_relaxed) == 0 &&
                (bg_front_pid_fast(NULL) == s->targetPid || bg_window_lost_key_focus(&s->prev))) {
                bg_ensure_key_focus_restored(&s->prev, sameApp, 1);
            }
        }
    }
    bg_focus_guard_stop(&s->guard);
    s->guarding = 0;
}

static void bg_ax_guard_end(BgAxGuardScope *s, useconds_t settle_us) {
    bg_ax_guard_end_adaptive(s, settle_us, settle_us, 0);
}

uint64_t bgcua_sys_ax_press(uint64_t el_handle) {
    @autoreleasepool {
        AXUIElementRef el = ax_get_handle(el_handle);
        if (!el) return buf_store_json(@{ @"ok": @NO, @"error": @(-25200) });
        BgAxGuardScope scope;
        bg_ax_guard_begin(&scope, el);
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
                    if (scope.isBrowser) {
                        bg_ax_guard_end_adaptive(&scope, 250000, 600000, 150000);
                    } else {
                        bg_ax_guard_end(&scope, 15000);
                    }
                    return buf_store_json(@{ @"ok": @YES, @"actionUsed": act, @"error": @0 });
                }
            }
        }
        AXError err = AXUIElementPerformAction(el, kAXPressAction);
        if (scope.isBrowser) {
            bg_ax_guard_end_adaptive(&scope, 250000, 600000, 150000);
        } else {
            bg_ax_guard_end(&scope, 15000);
        }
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

        BgAxGuardScope scope;
        bg_ax_guard_begin(&scope, startEl);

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
                    bg_ax_guard_end(&scope, 8000);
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
                            bg_ax_guard_end(&scope, 8000);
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
        bg_ax_guard_end(&scope, 8000);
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
        BgAxGuardScope scope;
        bg_ax_guard_begin(&scope, el);
        NSString *val = nsstr_from_slice(val_ptr, val_len);
        AXError err = AXUIElementSetAttributeValue(el, kAXValueAttribute, (__bridge CFStringRef)val);
        bg_ax_guard_end(&scope, 8000);
        return (int32_t)err;
    }
}

int32_t bgcua_sys_ax_focus(uint64_t el_handle) {
    @autoreleasepool {
        AXUIElementRef el = ax_get_handle(el_handle);
        if (!el) return 0;
        BgAxGuardScope scope;
        bg_ax_guard_begin(&scope, el);
        AXError err = AXUIElementSetAttributeValue(el, kAXFocusedAttribute, kCFBooleanTrue);
        bg_ax_guard_end(&scope, 8000);
        return err == kAXErrorSuccess ? 1 : 0;
    }
}

int32_t bgcua_sys_ax_focus_in_web(uint32_t wid, int32_t pid, const uint8_t *title_ptr, size_t title_len, uint64_t el_handle) {
    @autoreleasepool {
        AXUIElementRef el = ax_get_handle(el_handle);
        if (!el) return 0;
        BgAxGuardScope scope;
        bg_ax_guard_begin_target(&scope, pid, wid);
        NSString *title = nsstr_from_slice(title_ptr, title_len);
        AXUIElementRef axWin = ax_find_window(wid, pid, title);
        if (axWin) {
            AXUIElementRef web = ax_find_web_area(axWin);
            CFRelease(axWin);
            if (web) {
                AXUIElementSetAttributeValue(web, kAXFocusedAttribute, kCFBooleanTrue);
                CFRelease(web);
            }
        }
        AXError e1 = AXUIElementSetAttributeValue(el, kAXFocusedAttribute, kCFBooleanTrue);
        (void)AXUIElementPerformAction(el, kAXPressAction);
        bg_ax_guard_end(&scope, 12000);
        return (e1 == kAXErrorSuccess) ? 1 : 0;
    }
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

int32_t bgcua_sys_ax_close_window(uint32_t wid, int32_t pid, const uint8_t *title_ptr, size_t title_len) {
    @autoreleasepool {
        NSString *title = nsstr_from_slice(title_ptr, title_len);
        AXUIElementRef axWin = ax_find_window(wid, pid, title);
        if (!axWin) return 0;
        AXUIElementRef closeBtn = ax_copy_element(axWin, kAXCloseButtonAttribute);
        CFRelease(axWin);
        if (!closeBtn) return 0;
        BgAxGuardScope scope;
        bg_ax_guard_begin_target(&scope, pid, wid);
        AXError err = AXUIElementPerformAction(closeBtn, kAXPressAction);
        CFRelease(closeBtn);
        bg_ax_guard_end(&scope, 25000);
        return (err == kAXErrorSuccess) ? 1 : 0;
    }
}

uint64_t bgcua_sys_ax_web_status(uint32_t wid, int32_t pid, const uint8_t *title_ptr, size_t title_len) {
    @autoreleasepool {
        NSString *title = nsstr_from_slice(title_ptr, title_len);
        AXUIElementRef axWin = ax_find_window(wid, pid, title);
        if (!axWin) return buf_store_json(@{ @"found": @NO });
        AXUIElementRef web = ax_find_web_area(axWin);
        CFRelease(axWin);
        if (!web) return buf_store_json(@{ @"found": @NO });
        CFTypeRef urlRef = NULL;
        NSString *urlStr = @"";
        if (AXUIElementCopyAttributeValue(web, kAXURLAttribute, &urlRef) == kAXErrorSuccess && urlRef) {
            id uObj = (__bridge_transfer id)urlRef;
            if ([uObj isKindOfClass:[NSURL class]]) urlStr = [(NSURL *)uObj absoluteString] ?: @"";
            else if ([uObj isKindOfClass:[NSString class]]) urlStr = (NSString *)uObj;
        }
        NSNumber *loadedNum = ax_copy_bool(web, CFSTR("AXLoaded"));
        CFRelease(web);
        return buf_store_json(@{
            @"found": @YES,
            @"url": urlStr,
            @"loaded": @(loadedNum ? [loadedNum boolValue] : NO),
        });
    }
}

int32_t bgcua_sys_ax_scroll(
    uint32_t wid, int32_t pid,
    const uint8_t *title_ptr, size_t title_len,
    int32_t delta_y, int32_t delta_x
) {
    @autoreleasepool {
        NSString *title = nsstr_from_slice(title_ptr, title_len);
        AXUIElementRef axWin = ax_find_window(wid, pid, title);
        if (!axWin) return 0;
        AXUIElementRef web = ax_find_web_area(axWin);
        CFRelease(axWin);
        if (!web) return 0;
        NSDictionary *wr = ax_copy_rect_dict(web);
        if (!wr) { CFRelease(web); return 0; }
        double webTop = [wr[@"y"] doubleValue];
        double webH = [wr[@"h"] doubleValue];
        double webBot = webTop + webH;
        double webLeft = [wr[@"x"] doubleValue];
        double webW = [wr[@"w"] doubleValue];
        double webRight = webLeft + webW;

        BOOL scrollDown = (delta_y < 0);
        BOOL scrollUp = (delta_y > 0);
        BOOL scrollRight = (delta_y == 0 && delta_x < 0);
        BOOL scrollLeft = (delta_y == 0 && delta_x > 0);
        double mag = (double)(delta_y != 0 ? abs(delta_y) : abs(delta_x));
        if (mag < 80.0) mag = 240.0;
        if (mag > 1200.0) mag = 1200.0;

        double targetY = scrollDown ? (webBot + mag * 0.65) : (webTop - mag * 0.65);
        double targetX = scrollRight ? (webRight + mag * 0.65) : (webLeft - mag * 0.65);

        __block AXUIElementRef bestEl = NULL;
        __block double bestScore = 1e18;
        __block AXUIElementRef fallbackEl = NULL;
        __block double fallbackExtreme = scrollDown || scrollRight ? -1e18 : 1e18;
        __block int walked = 0;

        NSMutableArray *queue = [NSMutableArray arrayWithObject:(__bridge id)web];
        NSUInteger head = 0;
        NSArray<NSString *> *attrs = @[
            (NSString *)kAXPositionAttribute,
            (NSString *)kAXSizeAttribute,
            (NSString *)kAXChildrenAttribute
        ];
        while (head < queue.count && walked < 1200) {
            AXUIElementRef el = (__bridge AXUIElementRef)queue[head++];
            walked++;
            NSDictionary *a = ax_copy_multiple(el, attrs);
            if (el != web) {
                NSDictionary *r = ax_extract_rect(a[(NSString *)kAXPositionAttribute], a[(NSString *)kAXSizeAttribute]);
                if (r) {
                    double ey = [r[@"y"] doubleValue];
                    double eh = [r[@"h"] doubleValue];
                    double ex = [r[@"x"] doubleValue];
                    double ew = [r[@"w"] doubleValue];
                    double cy = ey + eh * 0.5;
                    double cx = ex + ew * 0.5;
                    if (scrollDown) {
                        if (ey >= webBot - 24.0) {
                            double score = fabs(cy - targetY);
                            if (score < bestScore) {
                                if (bestEl) CFRelease(bestEl);
                                bestEl = el; CFRetain(bestEl); bestScore = score;
                            }
                        } else if (cy > webTop + webH * 0.55 && cy > fallbackExtreme) {
                            if (fallbackEl) CFRelease(fallbackEl);
                            fallbackEl = el; CFRetain(fallbackEl); fallbackExtreme = cy;
                        }
                    } else if (scrollUp) {
                        if (ey + eh <= webTop + 24.0) {
                            double score = fabs(cy - targetY);
                            if (score < bestScore) {
                                if (bestEl) CFRelease(bestEl);
                                bestEl = el; CFRetain(bestEl); bestScore = score;
                            }
                        } else if (cy < webTop + webH * 0.45 && cy < fallbackExtreme) {
                            if (fallbackEl) CFRelease(fallbackEl);
                            fallbackEl = el; CFRetain(fallbackEl); fallbackExtreme = cy;
                        }
                    } else if (scrollRight && ex >= webRight - 24.0) {
                        double score = fabs(cx - targetX);
                        if (score < bestScore) {
                            if (bestEl) CFRelease(bestEl);
                            bestEl = el; CFRetain(bestEl); bestScore = score;
                        }
                    } else if (scrollLeft && ex + ew <= webLeft + 24.0) {
                        double score = fabs(cx - targetX);
                        if (score < bestScore) {
                            if (bestEl) CFRelease(bestEl);
                            bestEl = el; CFRetain(bestEl); bestScore = score;
                        }
                    }
                }
            }
            NSArray *kids = [a[(NSString *)kAXChildrenAttribute] isKindOfClass:[NSArray class]]
                ? a[(NSString *)kAXChildrenAttribute] : @[];
            for (id k in kids) {
                if (queue.count < 2400) [queue addObject:k];
            }
        }

        AXUIElementRef chosen = bestEl ? bestEl : fallbackEl;
        int32_t ok = 0;
        if (chosen) {
            BgAxGuardScope scope;
            bg_ax_guard_begin_target(&scope, pid, wid);
            AXError e = AXUIElementPerformAction(chosen, CFSTR("AXScrollToVisible"));
            bg_ax_guard_end(&scope, 8000);
            ok = (e == kAXErrorSuccess) ? 1 : 0;
        }
        if (bestEl) CFRelease(bestEl);
        if (fallbackEl) CFRelease(fallbackEl);
        CFRelease(web);
        return ok;
    }
}

uint64_t bgcua_sys_ax_click_at(
    uint32_t wid, int32_t pid,
    const uint8_t *title_ptr, size_t title_len,
    double gx, double gy
) {
    @autoreleasepool {
        NSString *title = nsstr_from_slice(title_ptr, title_len);
        AXUIElementRef axWin = ax_find_window(wid, pid, title);
        if (!axWin) return buf_store_json(@{ @"ok": @NO });
        AXUIElementRef root = ax_find_content_root(axWin);
        CFRelease(axWin);

        AXUIElementRef bestEl = NULL;
        double bestArea = 1e18;
        NSString *bestRole = @"";

        NSMutableArray *queue = [NSMutableArray arrayWithObject:(__bridge id)root];
        NSUInteger head = 0;
        int walked = 0;
        NSArray<NSString *> *attrs = @[
            (NSString *)kAXRoleAttribute,
            (NSString *)kAXPositionAttribute,
            (NSString *)kAXSizeAttribute,
            (NSString *)kAXChildrenAttribute
        ];
        while (head < queue.count && walked < 1800) {
            AXUIElementRef el = (__bridge AXUIElementRef)queue[head++];
            walked++;
            NSDictionary *a = ax_copy_multiple(el, attrs);
            NSString *role = [a[(NSString *)kAXRoleAttribute] isKindOfClass:[NSString class]]
                ? a[(NSString *)kAXRoleAttribute] : @"";
            if ([role isEqualToString:@"AXMenuBar"]) continue;

            NSDictionary *r = ax_extract_rect(a[(NSString *)kAXPositionAttribute], a[(NSString *)kAXSizeAttribute]);
            if (r) {
                double ex = [r[@"x"] doubleValue];
                double ey = [r[@"y"] doubleValue];
                double ew = [r[@"w"] doubleValue];
                double eh = [r[@"h"] doubleValue];
                if (gx >= ex && gx <= ex + ew && gy >= ey && gy <= ey + eh) {
                    double area = ew * eh;
                    if (area > 0 && area <= bestArea && ![role isEqualToString:@"AXWebArea"] && ![role isEqualToString:@"AXWindow"]) {
                        NSArray<NSString *> *acts = ax_copy_actions(el);
                        if ([acts containsObject:(NSString *)kAXPressAction] ||
                            [acts containsObject:(NSString *)kAXConfirmAction] ||
                            [acts containsObject:(NSString *)kAXPickAction]) {
                            if (bestEl) CFRelease(bestEl);
                            bestEl = el;
                            CFRetain(bestEl);
                            bestArea = area;
                            bestRole = role;
                        }
                    }
                }
            }
            NSArray *kids = [a[(NSString *)kAXChildrenAttribute] isKindOfClass:[NSArray class]]
                ? a[(NSString *)kAXChildrenAttribute] : @[];
            for (id k in kids) {
                if (queue.count < 3600) [queue addObject:k];
            }
        }
        CFRelease(root);

        if (!bestEl) {
            return buf_store_json(@{ @"ok": @NO });
        }
        BgAxGuardScope scope;
        bg_ax_guard_begin_target(&scope, pid, wid);
        AXError err = AXUIElementPerformAction(bestEl, kAXPressAction);
        if (err != kAXErrorSuccess) err = AXUIElementPerformAction(bestEl, kAXConfirmAction);
        if (scope.isBrowser) {
            bg_ax_guard_end_adaptive(&scope, 250000, 600000, 150000);
        } else {
            bg_ax_guard_end(&scope, 15000);
        }
        CFRelease(bestEl);
        return buf_store_json(@{
            @"ok": @(err == kAXErrorSuccess),
            @"role": bestRole,
            @"error": @((int)err),
        });
    }
}

// ============================================================================
// 5. Background Input (SkyLight SLEventPostToPid + CGEventField 51/58)
// ============================================================================

typedef CGError (*SLEventPostToPidFn)(int32_t pid, CGEventRef ev);
static int64_t g_event_seq = 100;

static void bg_post_event(CGEventRef ev, int32_t pid, uint32_t wid, bool is_pointer_event) {
    static SLEventPostToPidFn s_postToPid = NULL;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        void *h = dlopen("/System/Library/PrivateFrameworks/SkyLight.framework/SkyLight", RTLD_LAZY);
        if (h) s_postToPid = (SLEventPostToPidFn)dlsym(h, "SLEventPostToPid");
    });

    CGEventSetIntegerValueField(ev, (CGEventField)41, (int64_t)pid);
    // Field 51 sets NSEvent.windowNumber for mouse, scroll, and key events so AppKit routes
    // straight to the target window even when occluded behind other windows of the same PID.
    CGEventSetIntegerValueField(ev, (CGEventField)51, (int64_t)wid);
    // Field 58 enables window-local coordinate translation from global CG location on pointer/scroll events.
    // Must NOT be set on keyboard events.
    if (is_pointer_event) {
        CGEventSetIntegerValueField(ev, (CGEventField)58, 1);
    }
    CGEventSetIntegerValueField(ev, (CGEventField)91, (int64_t)wid);
    CGEventSetIntegerValueField(ev, (CGEventField)92, (int64_t)wid);
    if (s_postToPid) {
        (void)s_postToPid(pid, ev);
    } else {
        CGEventPostToPid(pid, ev);
    }
}

int32_t bgcua_sys_click_at(int32_t pid, uint32_t wid, double x, double y, int32_t right, int32_t double_click, int32_t primer) {
    @autoreleasepool {
        BgAxGuardScope scope;
        bg_ax_guard_begin_target(&scope, pid, wid);
        CGEventSourceRef src = CGEventSourceCreate(kCGEventSourceStatePrivate);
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
                bg_post_event(pd, pid, wid, true);
                usleep(6000);
                bg_post_event(pu, pid, wid, true);
                usleep(6000);
            }
            if (pd) CFRelease(pd);
            if (pu) CFRelease(pu);
        }

        CGEventRef move = CGEventCreateMouseEvent(src, kCGEventMouseMoved, pt, btn);
        if (move) {
            bg_post_event(move, pid, wid, true);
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
            bg_post_event(down, pid, wid, true);
            usleep(20000);
            bg_post_event(up, pid, wid, true);
            CFRelease(down);
            CFRelease(up);
            if (c < clicks) usleep(35000);
        }
        if (src) CFRelease(src);
        bg_ax_guard_end(&scope, 10000);
        return ok;
    }
}

int32_t bgcua_sys_scroll_at(int32_t pid, uint32_t wid, double x, double y, int32_t delta_y, int32_t delta_x) {
    @autoreleasepool {
        BgAxGuardScope scope;
        bg_ax_guard_begin_target(&scope, pid, wid);
        CGEventSourceRef src = CGEventSourceCreate(kCGEventSourceStatePrivate);
        CGEventRef ev = CGEventCreateScrollWheelEvent2(src, kCGScrollEventUnitPixel, 2, delta_y, delta_x, 0);
        if (!ev) {
            if (src) CFRelease(src);
            bg_ax_guard_end(&scope, 4000);
            return 0;
        }
        CGEventSetLocation(ev, CGPointMake(x, y));
        bg_post_event(ev, pid, wid, true);
        CFRelease(ev);
        if (src) CFRelease(src);
        bg_ax_guard_end(&scope, 8000);
        return 1;
    }
}

int32_t bgcua_sys_type_text(int32_t pid, uint32_t wid, const uint8_t *text_ptr, size_t text_len) {
    @autoreleasepool {
        BgAxGuardScope scope;
        bg_ax_guard_begin_target(&scope, pid, wid);
        NSString *text = nsstr_from_slice(text_ptr, text_len);
        CGEventSourceRef src = CGEventSourceCreate(kCGEventSourceStatePrivate);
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
            bg_post_event(down, pid, wid, false);
            usleep(3000);
            bg_post_event(up, pid, wid, false);
            usleep(3000);
            CFRelease(down);
            CFRelease(up);
        }
        if (src) CFRelease(src);
        bg_ax_guard_end(&scope, 8000);
        return ok;
    }
}

static int32_t bg_press_key_raw(int32_t pid, uint32_t wid, uint16_t keycode, uint64_t flags_mask) {
    CGEventSourceRef src = CGEventSourceCreate(kCGEventSourceStatePrivate);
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
    bg_post_event(down, pid, wid, false);
    usleep(15000);
    bg_post_event(up, pid, wid, false);
    CFRelease(down);
    CFRelease(up);
    if (src) CFRelease(src);
    return 1;
}

int32_t bgcua_sys_press_key(int32_t pid, uint32_t wid, uint16_t keycode, uint64_t flags_mask) {
    @autoreleasepool {
        BgAxGuardScope scope;
        bg_ax_guard_begin_target(&scope, pid, wid);
        int32_t ok = bg_press_key_raw(pid, wid, keycode, flags_mask);
        bg_ax_guard_end(&scope, 10000);
        return ok;
    }
}

// ============================================================================
// 6. Window Capture (ScreenCaptureKit + ImageIO)
// ============================================================================

// Forward declaration for Chrome Native Bridge extension capture (defined in Section 7)
static NSDictionary *bg_ext_bridge_call(NSDictionary *payload, int timeoutMs);

static long long bg_resolve_chrome_ext_win_id(uint32_t wid, int32_t *outPid, NSString **outBundleId) {
    if (outPid) *outPid = 0;
    if (outBundleId) *outBundleId = nil;
    CFArrayRef arr = CGWindowListCopyWindowInfo(kCGWindowListOptionIncludingWindow, wid);
    if (!arr || CFArrayGetCount(arr) == 0) {
        if (arr) CFRelease(arr);
        return 0;
    }
    NSDictionary *wdict = (__bridge NSDictionary *)CFArrayGetValueAtIndex(arr, 0);
    pid_t pid = (pid_t)[wdict[(id)kCGWindowOwnerPID] intValue];
    NSString *wTitle = [wdict[(id)kCGWindowName] isKindOfClass:[NSString class]] ? wdict[(id)kCGWindowName] : @"";
    NSDictionary *bounds = [wdict[(id)kCGWindowBounds] isKindOfClass:[NSDictionary class]] ? wdict[(id)kCGWindowBounds] : nil;
    CFRelease(arr);
    if (outPid) *outPid = pid;
    if (pid <= 0) return 0;
    NSRunningApplication *app = [NSRunningApplication runningApplicationWithProcessIdentifier:pid];
    NSString *bid = app.bundleIdentifier ?: @"";
    if (outBundleId) *outBundleId = bid;
    if (![bid isEqualToString:@"com.google.Chrome"]) return 0;

    // Fast path: bgcua-owned window cache already records the exact Chrome windowId (asWindowId).
    NSString *cachePath = [NSString stringWithFormat:@"%@/Library/Caches/bgcua/windows/%u.json", NSHomeDirectory(), wid];
    NSData *cacheData = [NSData dataWithContentsOfFile:cachePath];
    if (cacheData) {
        id parsed = [NSJSONSerialization JSONObjectWithData:cacheData options:0 error:nil];
        if ([parsed isKindOfClass:[NSDictionary class]]) {
            id asWin = parsed[@"asWindowId"];
            if ([asWin isKindOfClass:[NSString class]] && [asWin longLongValue] > 0) {
                return [asWin longLongValue];
            }
            if ([asWin isKindOfClass:[NSNumber class]] && [asWin longLongValue] > 0) {
                return [asWin longLongValue];
            }
        }
    }

    // Fallback for non-owned Chrome windows: match by CGWindow bounds + title via extension find_window.
    if (bounds) {
        NSDictionary *res = bg_ext_bridge_call(@{
            @"cmd": @"find_window",
            @"bx": bounds[@"X"] ?: @(0),
            @"by": bounds[@"Y"] ?: @(0),
            @"bw": bounds[@"Width"] ?: @(0),
            @"bh": bounds[@"Height"] ?: @(0),
            @"title": wTitle ?: @"",
        }, 1200);
        if (res && [res[@"ok"] boolValue] && [res[@"value"] isKindOfClass:[NSNumber class]]) {
            long long cwid = [res[@"value"] longLongValue];
            if (cwid > 0) return cwid;
        }
    }
    return 0;
}

static CGImageRef bg_resize_cgimage_if_needed(CGImageRef full, int32_t max_width) {
    if (!full) return NULL;
    size_t fw = CGImageGetWidth(full);
    size_t fh = CGImageGetHeight(full);
    if (max_width <= 0 || (int)fw <= max_width) return full;
    double scale = (double)max_width / (double)fw;
    size_t tw = (size_t)max_width;
    size_t th = (size_t)MAX(1, (int)llround((double)fh * scale));
    CGColorSpaceRef cs = CGColorSpaceCreateDeviceRGB();
    CGContextRef ctx = CGBitmapContextCreate(NULL, tw, th, 8, 0, cs, (CGBitmapInfo)kCGImageAlphaPremultipliedLast);
    CGColorSpaceRelease(cs);
    if (!ctx) return full;
    CGContextSetInterpolationQuality(ctx, kCGInterpolationHigh);
    CGContextDrawImage(ctx, CGRectMake(0, 0, tw, th), full);
    CGImageRef resized = CGBitmapContextCreateImage(ctx);
    CGContextRelease(ctx);
    if (resized) {
        CGImageRelease(full);
        return resized;
    }
    return full;
}

static CGImageRef bg_try_ext_capture_tab(uint32_t wid, int32_t max_width) {
    int32_t pid = 0;
    NSString *bid = nil;
    long long chromeWinId = bg_resolve_chrome_ext_win_id(wid, &pid, &bid);
    if (chromeWinId <= 0) return NULL;
    NSDictionary *res = bg_ext_bridge_call(@{
        @"cmd": @"capture_tab",
        @"windowId": @(chromeWinId),
    }, 3000);
    if (!res || ![res[@"ok"] boolValue] || ![res[@"value"] isKindOfClass:[NSDictionary class]]) {
        return NULL;
    }
    NSDictionary *val = res[@"value"];
    NSString *b64 = [val[@"data"] isKindOfClass:[NSString class]] ? val[@"data"] : @"";
    if (b64.length < 64) return NULL;
    NSData *pngData = [[NSData alloc] initWithBase64EncodedString:b64 options:NSDataBase64DecodingIgnoreUnknownCharacters];
    if (!pngData || pngData.length < 64) return NULL;
    CGImageSourceRef src = CGImageSourceCreateWithData((__bridge CFDataRef)pngData, NULL);
    if (!src) return NULL;
    CGImageRef img = CGImageSourceCreateImageAtIndex(src, 0, NULL);
    CFRelease(src);
    if (!img) return NULL;

    // Redact any sensitive rects reported by capture_tab (payment/password fields) before saving.
    NSArray *rects = [val[@"rects"] isKindOfClass:[NSArray class]] ? val[@"rects"] : nil;
    double vw = [val[@"vw"] respondsToSelector:@selector(doubleValue)] ? [val[@"vw"] doubleValue] : 0.0;
    double vh = [val[@"vh"] respondsToSelector:@selector(doubleValue)] ? [val[@"vh"] doubleValue] : 0.0;
    if (rects && rects.count > 0 && vw > 1.0 && vh > 1.0) {
        size_t iw = CGImageGetWidth(img);
        size_t ih = CGImageGetHeight(img);
        CGColorSpaceRef cs = CGColorSpaceCreateDeviceRGB();
        CGContextRef ctx = CGBitmapContextCreate(NULL, iw, ih, 8, 0, cs, (CGBitmapInfo)kCGImageAlphaPremultipliedLast);
        CGColorSpaceRelease(cs);
        if (ctx) {
            CGContextDrawImage(ctx, CGRectMake(0, 0, iw, ih), img);
            CGContextSetRGBFillColor(ctx, 0.0, 0.0, 0.0, 1.0);
            double sx = (double)iw / vw;
            double sy = (double)ih / vh;
            for (id item in rects) {
                if (![item isKindOfClass:[NSDictionary class]]) continue;
                double rx = [item[@"x"] doubleValue] * sx;
                double ry = [item[@"y"] doubleValue] * sy;
                double rw = [item[@"w"] doubleValue] * sx;
                double rh = [item[@"h"] doubleValue] * sy;
                // CoreGraphics origin is bottom-left; DOM rect origin is top-left.
                double cgY = (double)ih - (ry + rh);
                CGContextFillRect(ctx, CGRectMake(rx, cgY, rw, rh));
            }
            CGImageRef redacted = CGBitmapContextCreateImage(ctx);
            CGContextRelease(ctx);
            if (redacted) {
                CGImageRelease(img);
                img = redacted;
            }
        }
    }
    return bg_resize_cgimage_if_needed(img, max_width);
}

uint64_t bgcua_sys_capture(uint32_t wid, const uint8_t *out_ptr, size_t out_len, int32_t max_width) {
    @autoreleasepool {
        CFAbsoluteTime t0 = CFAbsoluteTimeGetCurrent();
        NSString *outPath = nsstr_from_slice(out_ptr, out_len);
        BgFocusSnap prevFocus = bg_focus_snapshot();
        BgHidSnap capHidBase = bg_hid_snapshot();

        // Fast & live-composited path for Chrome windows (including occluded ext_show_inactive windows,
        // where ScreenCaptureKit sees a frozen/black compositor buffer): use chrome.tabs.captureVisibleTab
        // via the first-party bgcua Native Bridge extension when connected.
        CGImageRef extImg = bg_try_ext_capture_tab(wid, max_width);
        if (extImg) {
            NSURL *url = [NSURL fileURLWithPath:outPath];
            NSError *dirErr = nil;
            [[NSFileManager defaultManager] createDirectoryAtURL:[url URLByDeletingLastPathComponent]
                                     withIntermediateDirectories:YES
                                                      attributes:nil
                                                           error:&dirErr];
            if (!dirErr) {
                NSString *lower = [outPath lowercaseString];
                BOOL isJpg = [lower hasSuffix:@".jpg"] || [lower hasSuffix:@".jpeg"];
                CFStringRef uti = (__bridge CFStringRef)(isJpg ? UTTypeJPEG.identifier : UTTypePNG.identifier);
                CGImageDestinationRef dest = CGImageDestinationCreateWithURL((__bridge CFURLRef)url, uti, 1, NULL);
                if (dest) {
                    if (isJpg) {
                        NSDictionary *props = @{ (id)kCGImageDestinationLossyCompressionQuality: @(0.85) };
                        CGImageDestinationAddImage(dest, extImg, (__bridge CFDictionaryRef)props);
                    } else {
                        CGImageDestinationAddImage(dest, extImg, NULL);
                    }
                    BOOL ok = CGImageDestinationFinalize(dest);
                    size_t imgW = CGImageGetWidth(extImg);
                    size_t imgH = CGImageGetHeight(extImg);
                    CFRelease(dest);
                    CGImageRelease(extImg);
                    if (ok) {
                        double elapsed = round((CFAbsoluteTimeGetCurrent() - t0) * 10000.0) / 10.0;
                        return buf_store_json(@{
                            @"ok": @YES,
                            @"path": outPath,
                            @"wid": @(wid),
                            @"width": @(imgW),
                            @"height": @(imgH),
                            @"elapsedMs": @(elapsed),
                            @"method": @"ext_capture_tab",
                        });
                    }
                    extImg = NULL;
                }
            }
            if (extImg) CGImageRelease(extImg);
        }

        // ScreenCaptureKit's SCScreenshotManager requires CGS initialization via NSApplication;
        // use Prohibited activation policy so bgcua never appears in the Dock or steals focus.
        static dispatch_once_t appInitOnce;
        dispatch_once(&appInitOnce, ^{
            NSApplication *app = [NSApplication sharedApplication];
            [app setActivationPolicy:NSApplicationActivationPolicyProhibited];
            if (prevFocus.valid && prevFocus.hadFocusedWindow && bg_window_lost_key_focus(&prevFocus)) {
                bg_ensure_key_focus_restored(&prevFocus, 0, 1);
            }
        });

        __block BOOL contentDone = NO;
        __block SCShareableContent *shareable = nil;
        __block NSError *contentErr = nil;

        [SCShareableContent getShareableContentExcludingDesktopWindows:NO
                                                   onScreenWindowsOnly:NO
                                                     completionHandler:^(SCShareableContent *content, NSError *error) {
            shareable = content;
            contentErr = error;
            contentDone = YES;
        }];
        CFAbsoluteTime contentDeadline = CFAbsoluteTimeGetCurrent() + bg_deadline_remaining_sec(10.0);
        while (!contentDone && CFAbsoluteTimeGetCurrent() < contentDeadline) {
            [[NSRunLoop currentRunLoop] runMode:NSDefaultRunLoopMode beforeDate:[NSDate dateWithTimeIntervalSinceNow:0.01]];
        }
        if (!contentDone) {
            double elMs = round((CFAbsoluteTimeGetCurrent() - t0) * 10000.0) / 10.0;
            return buf_store_json(@{ @"ok": @NO, @"error": @"timeout", @"message": @"ScreenCaptureKit timed out listing shareable windows", @"elapsedMs": @(elMs) });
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

        __block BOOL capDone = NO;
        __block CGImageRef cgImage = NULL;
        __block NSError *capErr = nil;
        [SCScreenshotManager captureImageWithFilter:filter
                                      configuration:cfg
                                  completionHandler:^(CGImageRef image, NSError *error) {
            if (image) cgImage = CGImageRetain(image);
            capErr = error;
            capDone = YES;
        }];
        CFAbsoluteTime capDeadline = CFAbsoluteTimeGetCurrent() + bg_deadline_remaining_sec(1.5);
        while (!capDone && CFAbsoluteTimeGetCurrent() < capDeadline) {
            [[NSRunLoop currentRunLoop] runMode:NSDefaultRunLoopMode beforeDate:[NSDate dateWithTimeIntervalSinceNow:0.01]];
        }

        // Fast fallback on macOS versions where SCScreenshotManager stalls in headless/CLI subshells:
        // `/usr/sbin/screencapture -l <wid> -o -x` captures the exact occluded window in ~50ms with zero focus change!
        BOOL scTimedOut = NO;
        if (!cgImage) {
            if (bg_deadline_expired()) {
                double elMs = round((CFAbsoluteTimeGetCurrent() - t0) * 10000.0) / 10.0;
                return buf_store_json(@{ @"ok": @NO, @"error": @"timeout", @"message": @"Window capture timed out", @"elapsedMs": @(elMs) });
            }
            NSString *tmpPath = [NSString stringWithFormat:@"/tmp/bgcua-sc-%u-%u.png", wid, arc4random()];
            NSString *widArg = [NSString stringWithFormat:@"%u", wid];
            char *argv[] = {
                (char *)"/usr/sbin/screencapture",
                (char *)"-l", (char *)[widArg UTF8String],
                (char *)"-o", (char *)"-x",
                (char *)[tmpPath UTF8String],
                NULL
            };
            posix_spawn_file_actions_t fa;
            posix_spawn_file_actions_init(&fa);
            posix_spawn_file_actions_addopen(&fa, STDOUT_FILENO, "/dev/null", O_WRONLY, 0);
            posix_spawn_file_actions_addopen(&fa, STDERR_FILENO, "/dev/null", O_WRONLY, 0);
            pid_t scPid = 0;
            if (posix_spawn(&scPid, "/usr/sbin/screencapture", &fa, NULL, argv, environ) == 0) {
                int st = 0;
                CFAbsoluteTime procDeadline = CFAbsoluteTimeGetCurrent() + bg_deadline_remaining_sec(8.0);
                if (!bg_waitpid_timeout(scPid, &st, procDeadline)) {
                    scTimedOut = YES;
                } else if (WIFEXITED(st) && WEXITSTATUS(st) == 0) {
                    NSURL *tmpUrl = [NSURL fileURLWithPath:tmpPath];
                    CGImageSourceRef srcImg = CGImageSourceCreateWithURL((__bridge CFURLRef)tmpUrl, NULL);
                    if (srcImg) {
                        CGImageRef full = CGImageSourceCreateImageAtIndex(srcImg, 0, NULL);
                        CFRelease(srcImg);
                        if (full) {
                            size_t fw = CGImageGetWidth(full);
                            size_t fh = CGImageGetHeight(full);
                            if (max_width > 0 && (int)fw > max_width) {
                                double scale = (double)max_width / (double)fw;
                                size_t tw = (size_t)max_width;
                                size_t th = (size_t)MAX(1, (int)llround((double)fh * scale));
                                CGColorSpaceRef cs = CGColorSpaceCreateDeviceRGB();
                                CGContextRef ctx = CGBitmapContextCreate(NULL, tw, th, 8, 0, cs, (CGBitmapInfo)kCGImageAlphaPremultipliedLast);
                                CGColorSpaceRelease(cs);
                                if (ctx) {
                                    CGContextSetInterpolationQuality(ctx, kCGInterpolationHigh);
                                    CGContextDrawImage(ctx, CGRectMake(0, 0, tw, th), full);
                                    cgImage = CGBitmapContextCreateImage(ctx);
                                    CGContextRelease(ctx);
                                }
                                CGImageRelease(full);
                            } else {
                                cgImage = full;
                            }
                            capErr = nil;
                        }
                    }
                }
            }
            posix_spawn_file_actions_destroy(&fa);
            [[NSFileManager defaultManager] removeItemAtPath:tmpPath error:nil];
        }

        if (scTimedOut) {
            double elMs = round((CFAbsoluteTimeGetCurrent() - t0) * 10000.0) / 10.0;
            return buf_store_json(@{ @"ok": @NO, @"error": @"timeout", @"message": @"screencapture subprocess timed out", @"elapsedMs": @(elMs) });
        }

        if (capErr || !cgImage) {
            NSString *msg = capErr ? capErr.localizedDescription : @"Window capture failed";
            return buf_store_json(@{ @"ok": @NO, @"error": msg });
        }

        NSURL *url = [NSURL fileURLWithPath:outPath];
        NSError *dirErr = nil;
        [[NSFileManager defaultManager] createDirectoryAtURL:[url URLByDeletingLastPathComponent]
                                 withIntermediateDirectories:YES
                                                  attributes:nil
                                                       error:&dirErr];
        if (dirErr) {
            CGImageRelease(cgImage);
            return buf_store_json(@{ @"ok": @NO, @"error": dirErr.localizedDescription });
        }

        NSString *lower = [outPath lowercaseString];
        BOOL isJpg = [lower hasSuffix:@".jpg"] || [lower hasSuffix:@".jpeg"];
        CFStringRef uti = (__bridge CFStringRef)(isJpg ? UTTypeJPEG.identifier : UTTypePNG.identifier);
        CGImageDestinationRef dest = CGImageDestinationCreateWithURL((__bridge CFURLRef)url, uti, 1, NULL);
        if (!dest) {
            CGImageRelease(cgImage);
            return buf_store_json(@{ @"ok": @NO, @"error": [NSString stringWithFormat:@"Failed to create image destination at %@", outPath] });
        }
        if (isJpg) {
            NSDictionary *props = @{ (id)kCGImageDestinationLossyCompressionQuality: @(0.85) };
            CGImageDestinationAddImage(dest, cgImage, (__bridge CFDictionaryRef)props);
        } else {
            CGImageDestinationAddImage(dest, cgImage, NULL);
        }
        BOOL ok = CGImageDestinationFinalize(dest);
        size_t imgW = CGImageGetWidth(cgImage);
        size_t imgH = CGImageGetHeight(cgImage);
        CFRelease(dest);
        CGImageRelease(cgImage);

        if (!ok) {
            return buf_store_json(@{ @"ok": @NO, @"error": [NSString stringWithFormat:@"Failed to write screenshot to %@", outPath] });
        }

        if (prevFocus.valid && prevFocus.hadFocusedWindow && bg_window_lost_key_focus(&prevFocus)) {
            if (!bg_user_initiated_switch(&capHidBase, 0.0, prevFocus.pid, prevFocus.wid, wid, NULL, 0)) {
                bg_ensure_key_focus_restored(&prevFocus, 0, 1);
            }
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
// 7. Native Multi-Browser, Multi-Profile & Alternative-Tab Engine
//    (Zero extensions, zero BrowserMCP, zero separate debugging Chrome!)
// ============================================================================

typedef OSStatus (*GetProcessForPIDFn)(pid_t pid, ProcessSerialNumber *psn);
typedef CGError (*SLPSSetFrontProcessWithOptionsFn)(const ProcessSerialNumber *psn, uint32_t wid, uint32_t mode);
typedef CGError (*SLPSPostEventRecordToFn)(const ProcessSerialNumber *psn, uint8_t *bytes);

static pthread_mutex_t g_as_mu = PTHREAD_MUTEX_INITIALIZER;

typedef struct {
    const char *name;
    const char *bundle_id;
    const char *app_path;
    const char *exe_rel;
    const char *user_data_rel; // relative to ~/Library/Application Support/, or NULL for Safari
    int is_chromium;
} BgBrowserSpec;

static const BgBrowserSpec g_browsers[] = {
    { "Google Chrome", "com.google.Chrome", "/Applications/Google Chrome.app", "Contents/MacOS/Google Chrome", "Google/Chrome", 1 },
    { "Google Chrome Canary", "com.google.Chrome.canary", "/Applications/Google Chrome Canary.app", "Contents/MacOS/Google Chrome Canary", "Google/Chrome Canary", 1 },
    { "Google Chrome Beta", "com.google.Chrome.beta", "/Applications/Google Chrome Beta.app", "Contents/MacOS/Google Chrome Beta", "Google/Chrome Beta", 1 },
    { "Brave Browser", "com.brave.Browser", "/Applications/Brave Browser.app", "Contents/MacOS/Brave Browser", "BraveSoftware/Brave-Browser", 1 },
    { "Microsoft Edge", "com.microsoft.edgemac", "/Applications/Microsoft Edge.app", "Contents/MacOS/Microsoft Edge", "Microsoft Edge", 1 },
    { "Arc", "company.thebrowser.Browser", "/Applications/Arc.app", "Contents/MacOS/Arc", "Arc/User Data", 1 },
    { "Vivaldi", "com.vivaldi.Vivaldi", "/Applications/Vivaldi.app", "Contents/MacOS/Vivaldi", "Vivaldi", 1 },
    { "Chromium", "org.chromium.Chromium", "/Applications/Chromium.app", "Contents/MacOS/Chromium", "Chromium", 1 },
    { "Safari", "com.apple.Safari", "/Applications/Safari.app", "Contents/MacOS/Safari", NULL, 0 },
    { "Safari Technology Preview", "com.apple.SafariTechnologyPreview", "/Applications/Safari Technology Preview.app", "Contents/MacOS/Safari Technology Preview", NULL, 0 },
};
static const size_t g_browser_count = sizeof(g_browsers) / sizeof(g_browsers[0]);

static const BgBrowserSpec *bg_spec_for_bundle(NSString *bundleId) {
    if (!bundleId || bundleId.length == 0) return NULL;
    NSString *low = [bundleId lowercaseString];
    for (size_t i = 0; i < g_browser_count; i++) {
        NSString *b = [[NSString stringWithUTF8String:g_browsers[i].bundle_id] lowercaseString];
        if ([low isEqualToString:b]) return &g_browsers[i];
    }
    return NULL;
}

static const BgBrowserSpec *bg_spec_for_query(NSString *query) {
    if (query && query.length > 0) {
        NSString *low = [query lowercaseString];
        for (size_t i = 0; i < g_browser_count; i++) {
            NSString *n = [[NSString stringWithUTF8String:g_browsers[i].name] lowercaseString];
            NSString *b = [[NSString stringWithUTF8String:g_browsers[i].bundle_id] lowercaseString];
            if ([n isEqualToString:low] || [b isEqualToString:low] || [n containsString:low] || [b containsString:low]) {
                return &g_browsers[i];
            }
        }
    }
    // Prefer already-running Chromium browser (Google Chrome first), then Safari, then first installed
    NSFileManager *fm = [NSFileManager defaultManager];
    for (size_t i = 0; i < g_browser_count; i++) {
        NSString *bid = [NSString stringWithUTF8String:g_browsers[i].bundle_id];
        if ([NSRunningApplication runningApplicationsWithBundleIdentifier:bid].count > 0) {
            return &g_browsers[i];
        }
    }
    for (size_t i = 0; i < g_browser_count; i++) {
        NSString *ap = [NSString stringWithUTF8String:g_browsers[i].app_path];
        if ([fm fileExistsAtPath:ap]) return &g_browsers[i];
    }
    return &g_browsers[0];
}

static NSString *bg_user_data_dir(const BgBrowserSpec *spec) {
    if (!spec || !spec->user_data_rel) return nil;
    NSString *home = NSHomeDirectory();
    return [home stringByAppendingPathComponent:
        [@"Library/Application Support" stringByAppendingPathComponent:[NSString stringWithUTF8String:spec->user_data_rel]]];
}

static NSDictionary *bg_read_json_file(NSString *path) {
    if (!path) return nil;
    NSData *data = [NSData dataWithContentsOfFile:path];
    if (!data) return nil;
    id obj = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
    return [obj isKindOfClass:[NSDictionary class]] ? (NSDictionary *)obj : nil;
}

static NSArray<NSDictionary *> *bg_read_chromium_profiles(const BgBrowserSpec *spec) {
    NSString *udd = bg_user_data_dir(spec);
    if (!udd) return @[];
    NSDictionary *ls = bg_read_json_file([udd stringByAppendingPathComponent:@"Local State"]);
    NSDictionary *profileDict = [ls[@"profile"] isKindOfClass:[NSDictionary class]] ? ls[@"profile"] : nil;
    NSDictionary *infoCache = [profileDict[@"info_cache"] isKindOfClass:[NSDictionary class]] ? profileDict[@"info_cache"] : nil;
    if (!infoCache) return @[];

    NSFileManager *fm = [NSFileManager defaultManager];
    BOOL cdpAvail = [fm fileExistsAtPath:[udd stringByAppendingPathComponent:@"DevToolsActivePort"]];

    NSMutableArray *out = [NSMutableArray array];
    NSArray<NSString *> *keys = [[infoCache allKeys] sortedArrayUsingComparator:^NSComparisonResult(NSString *a, NSString *b) {
        if ([a isEqualToString:@"Default"]) return NSOrderedAscending;
        if ([b isEqualToString:@"Default"]) return NSOrderedDescending;
        return [a localizedStandardCompare:b];
    }];
    for (NSString *dir in keys) {
        NSDictionary *meta = infoCache[dir];
        if (![meta isKindOfClass:[NSDictionary class]]) continue;
        NSString *name = [meta[@"name"] isKindOfClass:[NSString class]] ? meta[@"name"] : dir;
        NSString *gaia = [meta[@"gaia_name"] isKindOfClass:[NSString class]] ? meta[@"gaia_name"] : @"";
        NSString *email = [meta[@"user_name"] isKindOfClass:[NSString class]] ? meta[@"user_name"] : @"";

        BOOL jsAllowed = NO;
        NSString *prefPath = [[udd stringByAppendingPathComponent:dir] stringByAppendingPathComponent:@"Preferences"];
        NSDictionary *prefs = bg_read_json_file(prefPath);
        NSDictionary *br = [prefs[@"browser"] isKindOfClass:[NSDictionary class]] ? prefs[@"browser"] : nil;
        if ([br[@"allow_javascript_apple_events"] isKindOfClass:[NSNumber class]]) {
            jsAllowed = [br[@"allow_javascript_apple_events"] boolValue];
        }

        [out addObject:@{
            @"profileDir": dir,
            @"name": name,
            @"gaiaName": gaia,
            @"email": email,
            @"jsAppleEvents": @(jsAllowed),
            @"cdpAvailable": @(cdpAvail),
        }];
    }
    return out;
}

static NSDictionary<NSNumber *, NSString *> *bg_chromium_wid_profiles(NSDictionary<NSNumber *, NSArray<NSString *> *> *appMeta) {
    NSMutableDictionary<NSNumber *, NSString *> *out = [NSMutableDictionary dictionary];
    NSMutableSet<NSNumber *> *seenPids = [NSMutableSet set];
    for (NSNumber *pidNum in appMeta) {
        if (bg_deadline_expired()) break;
        NSArray<NSString *> *meta = appMeta[pidNum];
        if (meta.count < 2) continue;
        const BgBrowserSpec *spec = bg_spec_for_bundle(meta[1]);
        if (!spec || !spec->is_chromium) continue;
        if ([seenPids containsObject:pidNum]) continue;
        [seenPids addObject:pidNum];

        NSArray<NSDictionary *> *profiles = bg_read_chromium_profiles(spec);
        NSMutableSet<NSString *> *profileNames = [NSMutableSet set];
        for (NSDictionary *p in profiles) {
            NSString *n = p[@"name"];
            if (n.length > 0) [profileNames addObject:n];
        }
        NSString *browserMarker = [NSString stringWithFormat:@" - %s - ", spec->name];
        NSString *browserSuffix = [NSString stringWithFormat:@" - %s", spec->name];
        NSString *singleProfileName = (profiles.count == 1) ? profiles[0][@"name"] : @"";

        AXUIElementRef appEl = AXUIElementCreateApplication([pidNum intValue]);
        if (!appEl) continue;
        bg_apply_ax_timeout(appEl, 0.3f);
        CFTypeRef winsRef = NULL;
        if (AXUIElementCopyAttributeValue(appEl, kAXWindowsAttribute, &winsRef) == kAXErrorSuccess && winsRef) {
            for (id wObj in (__bridge_transfer NSArray *)winsRef) {
                AXUIElementRef wEl = (__bridge AXUIElementRef)wObj;
                CGWindowID wid = 0;
                if (_AXUIElementGetWindow(wEl, &wid) != kAXErrorSuccess || wid == 0) continue;
                NSString *axTitle = ax_copy_string(wEl, kAXTitleAttribute) ?: @"";
                NSRange r = [axTitle rangeOfString:browserMarker options:NSBackwardsSearch];
                if (r.location != NSNotFound) {
                    NSString *cand = [axTitle substringFromIndex:(r.location + r.length)];
                    if (cand.length > 0) {
                        out[@(wid)] = cand;
                        continue;
                    }
                }
                // Also support browsers whose title ends with " - <ProfileName>"
                for (NSString *pn in profileNames) {
                    NSString *suf = [NSString stringWithFormat:@" - %@", pn];
                    if ([axTitle hasSuffix:suf]) {
                        out[@(wid)] = pn;
                        break;
                    }
                }
                if (!out[@(wid)] && [axTitle hasSuffix:browserSuffix] && singleProfileName.length > 0) {
                    out[@(wid)] = singleProfileName;
                }
            }
        }
        CFRelease(appEl);
    }
    return out;
}

static NSString *bg_as_escape(NSString *s) {
    if (!s) return @"";
    NSMutableString *m = [NSMutableString stringWithCapacity:s.length + 16];
    for (NSUInteger i = 0; i < s.length; i++) {
        unichar c = [s characterAtIndex:i];
        if (c == '\\') [m appendString:@"\\\\"];
        else if (c == '"') [m appendString:@"\\\""];
        else if (c == '\n') [m appendString:@"\\n"];
        else if (c == '\r') [m appendString:@"\\r"];
        else [m appendFormat:@"%C", c];
    }
    return m;
}

static NSString *bg_js_literal(NSString *s) {
    NSData *d = [NSJSONSerialization dataWithJSONObject:@[s ?: @""]
                                                options:NSJSONWritingWithoutEscapingSlashes
                                                  error:nil];
    if (!d) return @"\"\"";
    NSString *arr = [[NSString alloc] initWithData:d encoding:NSUTF8StringEncoding];
    if (arr.length < 2) return @"\"\"";
    NSString *inner = [arr substringWithRange:NSMakeRange(1, arr.length - 2)];
    inner = [inner stringByReplacingOccurrencesOfString:@"\u2028" withString:@"\\u2028"];
    inner = [inner stringByReplacingOccurrencesOfString:@"\u2029" withString:@"\\u2029"];
    return inner;
}

static pid_t g_osa_target_pid = 0;
static ComponentInstance g_osa_ci = NULL;
static OSASendUPP g_osa_send_upp = NULL;

static SInt32 bg_clamped_ae_timeout_ticks(SInt32 requestedTicks) {
    if (t_op_deadline <= 0.0) return requestedTicks;
    double rem = t_op_deadline - CFAbsoluteTimeGetCurrent();
    if (rem <= 0.0) return 0;
    SInt32 remTicks = (SInt32)(rem * 60.0);
    if (remTicks < 15) remTicks = 15;
    if (requestedTicks > 0 && requestedTicks < remTicks) return requestedTicks;
    return remTicks;
}

static OSErr bg_osa_pid_send_proc(
    const AppleEvent *theAppleEvent,
    AppleEvent *reply,
    AESendMode sendMode,
    AESendPriority sendPriority,
    SInt32 timeOutInTicks,
    AEIdleUPP idleProc,
    AEFilterUPP filterProc,
    SRefCon refcon
) {
    (void)sendPriority; (void)idleProc; (void)filterProc; (void)refcon;
    SInt32 effTicks = bg_clamped_ae_timeout_ticks(timeOutInTicks);
    if (t_op_deadline > 0.0 && effTicks <= 0) {
        return errAETimeout;
    }
    if (g_osa_target_pid > 0) {
        // Leave local scripting-addition events (kCurrentProcess) untouched; redirect all external app events to g_osa_target_pid.
        BOOL isSelf = NO;
        AEDesc curAddr;
        if (AEGetAttributeDesc(theAppleEvent, keyAddressAttr, typeWildCard, &curAddr) == noErr) {
            if (curAddr.descriptorType == typeProcessSerialNumber) {
                ProcessSerialNumber psn = {0, 0};
                if (AEGetDescData(&curAddr, &psn, sizeof(psn)) == noErr &&
                    psn.highLongOfPSN == 0 && psn.lowLongOfPSN == kCurrentProcess) {
                    isSelf = YES;
                }
            }
            AEDisposeDesc(&curAddr);
        }
        if (!isSelf) {
            AppleEvent patched;
            if (AEDuplicateDesc(theAppleEvent, &patched) == noErr) {
                AEAddressDesc pidAddr;
                if (AECreateDesc(typeKernelProcessID, &g_osa_target_pid, sizeof(g_osa_target_pid), &pidAddr) == noErr) {
                    AEPutAttributeDesc(&patched, keyAddressAttr, &pidAddr);
                    AEDisposeDesc(&pidAddr);
                }
                OSErr err = AESendMessage(&patched, reply, sendMode, effTicks);
                AEDisposeDesc(&patched);
                return err;
            }
        }
    }
    return AESendMessage(theAppleEvent, reply, sendMode, effTicks);
}

static BOOL bg_lock_as_mu_bounded(void) {
    if (t_op_deadline <= 0.0) {
        pthread_mutex_lock(&g_as_mu);
        return YES;
    }
    while (pthread_mutex_trylock(&g_as_mu) != 0) {
        if (bg_deadline_expired()) return NO;
        usleep(10000);
    }
    return YES;
}

static NSAppleEventDescriptor *bg_run_applescript_for_pid(NSString *source, pid_t targetPid, NSString **outErr) {
    if (bg_deadline_expired()) {
        if (outErr) *outErr = @"timeout";
        return nil;
    }

    if (!bg_lock_as_mu_bounded()) {
        if (outErr) *outErr = @"timeout";
        return nil;
    }
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
    if (!g_osa_ci) {
        g_osa_ci = OpenDefaultComponent(kOSAComponentType, kAppleScriptSubtype);
        if (g_osa_ci) {
            g_osa_send_upp = NewOSASendUPP(bg_osa_pid_send_proc);
            OSASetSendProc(g_osa_ci, g_osa_send_upp, 0);
        }
    }
#pragma clang diagnostic pop
    if (!g_osa_ci) {
        if (targetPid <= 0) {
            NSAppleScript *script = [[NSAppleScript alloc] initWithSource:source];
            NSDictionary *errDict = nil;
            NSAppleEventDescriptor *res = [script executeAndReturnError:&errDict];
            pthread_mutex_unlock(&g_as_mu);
            if (errDict) {
                if (outErr) *outErr = errDict[NSAppleScriptErrorMessage] ?: [errDict description];
                return nil;
            }
            return res;
        }
        pthread_mutex_unlock(&g_as_mu);
        if (outErr) *outErr = @"OSA component unavailable";
        return nil;
    }

    g_osa_target_pid = targetPid > 0 ? targetPid : 0;
    NSData *utf8 = [source dataUsingEncoding:NSUTF8StringEncoding];
    AEDesc srcDesc;
    memset(&srcDesc, 0, sizeof(srcDesc));
    AECreateDesc(typeUTF8Text, utf8.bytes, utf8.length, &srcDesc);

    OSAID scriptId = kOSANullScript;
    OSAID resultId = kOSANullScript;
    OSAError err = OSACompile(g_osa_ci, &srcDesc, kOSAModeNull, &scriptId);
    AEDisposeDesc(&srcDesc);
    if (err == noErr) {
        err = OSAExecute(g_osa_ci, scriptId, kOSANullScript, kOSAModeNull, &resultId);
    }

    NSAppleEventDescriptor *outDesc = nil;
    NSString *errMsg = nil;
    if (err == noErr) {
        if (resultId != kOSANullScript) {
            AEDesc resDesc;
            memset(&resDesc, 0, sizeof(resDesc));
            if (OSACoerceToDesc(g_osa_ci, resultId, typeWildCard, kOSAModeNull, &resDesc) == noErr) {
                outDesc = [[NSAppleEventDescriptor alloc] initWithAEDescNoCopy:&resDesc];
            }
        }
    } else {
        AEDesc eDesc;
        memset(&eDesc, 0, sizeof(eDesc));
        if (OSAScriptError(g_osa_ci, kOSAErrorMessage, typeUTF8Text, &eDesc) == noErr) {
            Size sz = AEGetDescDataSize(&eDesc);
            if (sz > 0) {
                NSMutableData *buf = [NSMutableData dataWithLength:(NSUInteger)sz];
                if (AEGetDescData(&eDesc, buf.mutableBytes, sz) == noErr) {
                    errMsg = [[NSString alloc] initWithData:buf encoding:NSUTF8StringEncoding];
                }
            }
            AEDisposeDesc(&eDesc);
        }
        if (errMsg.length == 0) {
            errMsg = [NSString stringWithFormat:@"AppleScript error %d (pid=%d)", (int)err, (int)targetPid];
        }
    }

    if (resultId != kOSANullScript) OSADispose(g_osa_ci, resultId);
    if (scriptId != kOSANullScript) OSADispose(g_osa_ci, scriptId);
    g_osa_target_pid = 0;
    pthread_mutex_unlock(&g_as_mu);

    if (errMsg) {
        if (outErr) *outErr = errMsg;
        return nil;
    }
    return outDesc;
}

static BOOL bg_pid_has_custom_user_data_dir(pid_t pid) {
    if (pid <= 0) return NO;
    int mib[3] = { CTL_KERN, KERN_PROCARGS2, pid };
    size_t sz = 0;
    if (sysctl(mib, 3, NULL, &sz, NULL, 0) != 0 || sz < sizeof(int) || sz > (1024 * 1024)) {
        return NO;
    }
    char *buf = (char *)malloc(sz);
    if (!buf) return NO;
    BOOL custom = NO;
    if (sysctl(mib, 3, buf, &sz, NULL, 0) == 0 && sz >= sizeof(int)) {
        int argc = 0;
        memcpy(&argc, buf, sizeof(int));
        size_t pos = sizeof(int);
        // Skip exec_path and trailing NUL padding
        while (pos < sz && buf[pos] != '\0') pos++;
        while (pos < sz && buf[pos] == '\0') pos++;
        for (int i = 0; i < argc && pos < sz; i++) {
            const char *arg = buf + pos;
            if (strncmp(arg, "--user-data-dir=", 16) == 0 || strcmp(arg, "--user-data-dir") == 0) {
                custom = YES;
                break;
            }
            while (pos < sz && buf[pos] != '\0') pos++;
            pos++;
        }
    }
    free(buf);
    return custom;
}

// Pick the user's primary browser PID when multiple instances of the same bundle ID are running
// (e.g., regular Google Chrome alongside a Playwright/automated --user-data-dir Chrome).
static pid_t bg_primary_browser_pid(NSString *bundleId) {
    if (bundleId.length == 0) return 0;
    NSArray<NSRunningApplication *> *apps = [NSRunningApplication runningApplicationsWithBundleIdentifier:bundleId];
    if (apps.count == 0) return 0;
    if (apps.count == 1) return apps[0].processIdentifier;

    // Count on-screen and total standard layer-0 windows per candidate PID in a single CG query.
    NSMutableDictionary<NSNumber *, NSNumber *> *onScreenCounts = [NSMutableDictionary dictionary];
    NSMutableDictionary<NSNumber *, NSNumber *> *totalCounts = [NSMutableDictionary dictionary];
    CFArrayRef raw = CGWindowListCopyWindowInfo(kCGWindowListExcludeDesktopElements, kCGNullWindowID);
    if (raw) {
        for (NSDictionary *e in (__bridge_transfer NSArray *)raw) {
            if ([e[(id)kCGWindowLayer] integerValue] != 0) continue;
            NSDictionary *b = e[(id)kCGWindowBounds];
            if (![b isKindOfClass:[NSDictionary class]]) continue;
            if ([b[@"Width"] doubleValue] < 50.0 || [b[@"Height"] doubleValue] < 50.0) continue;
            NSNumber *pNum = e[(id)kCGWindowOwnerPID];
            totalCounts[pNum] = @([totalCounts[pNum] integerValue] + 1);
            if ([e[(id)kCGWindowIsOnscreen] boolValue]) {
                onScreenCounts[pNum] = @([onScreenCounts[pNum] integerValue] + 1);
            }
        }
    }

    pid_t bestPid = 0;
    long bestScore = LONG_MIN;
    for (NSRunningApplication *app in apps) {
        pid_t p = app.processIdentifier;
        if (p <= 0) continue;
        BOOL customDir = bg_pid_has_custom_user_data_dir(p);
        long onScr = [onScreenCounts[@(p)] longValue];
        long tot = [totalCounts[@(p)] longValue];
        long score = (customDir ? 0L : 100000L) + (onScr * 100L) + (tot * 10L);
        if (score > bestScore || (score == bestScore && (bestPid == 0 || p < bestPid))) {
            bestScore = score;
            bestPid = p;
        }
    }
    return bestPid > 0 ? bestPid : apps[0].processIdentifier;
}

static SLPSGetFrontProcessFn g_slps_get_front = NULL;
static GetProcessPIDFn g_as_pid_of = NULL;
static SLPSSetFrontProcessWithOptionsFn g_slps_set_front = NULL;
static SLPSPostEventRecordToFn g_slps_post_event = NULL;
static GetProcessForPIDFn g_as_psn_of = NULL;

static void bg_init_focus_syms(void) {
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        void *sl = dlopen("/System/Library/PrivateFrameworks/SkyLight.framework/SkyLight", RTLD_LAZY);
        if (sl) {
            g_slps_get_front = (SLPSGetFrontProcessFn)dlsym(sl, "_SLPSGetFrontProcess");
            g_slps_set_front = (SLPSSetFrontProcessWithOptionsFn)dlsym(sl, "_SLPSSetFrontProcessWithOptions");
            g_slps_post_event = (SLPSPostEventRecordToFn)dlsym(sl, "SLPSPostEventRecordTo");
        }
        void *as = dlopen("/System/Library/Frameworks/ApplicationServices.framework/ApplicationServices", RTLD_LAZY);
        if (as) {
            g_as_pid_of = (GetProcessPIDFn)dlsym(as, "GetProcessPID");
            g_as_psn_of = (GetProcessForPIDFn)dlsym(as, "GetProcessForPID");
        }
    });
}

static int32_t bg_front_pid_fast(ProcessSerialNumber *outPsn) {
    bg_init_focus_syms();
    if (!g_slps_get_front || !g_as_pid_of) return 0;
    ProcessSerialNumber psn = {0, 0};
    if (g_slps_get_front(&psn) != kCGErrorSuccess) return 0;
    pid_t pid = 0;
    if (g_as_pid_of(&psn, &pid) != noErr) return 0;
    if (outPsn) *outPsn = psn;
    return (int32_t)pid;
}

static BgKeyFocusState bg_query_focused_wid(int32_t pid, uint32_t *outWid, uint32_t *outMainWid) {
    if (outWid) *outWid = 0;
    if (outMainWid) *outMainWid = 0;
    if (pid <= 0) return BG_KEY_UNKNOWN;

    AXUIElementRef appEl = AXUIElementCreateApplication((pid_t)pid);
    if (!appEl) return BG_KEY_UNKNOWN;
    AXUIElementSetMessagingTimeout(appEl, 0.04f);

    CFTypeRef focusedRef = NULL;
    AXError err = AXUIElementCopyAttributeValue(appEl, kAXFocusedWindowAttribute, &focusedRef);
    BgKeyFocusState state = BG_KEY_UNKNOWN;
    if (err == kAXErrorSuccess && focusedRef != NULL) {
        if (CFGetTypeID(focusedRef) == AXUIElementGetTypeID()) {
            CGWindowID fwid = 0;
            if (_AXUIElementGetWindow((AXUIElementRef)focusedRef, &fwid) == kAXErrorSuccess && fwid > 0) {
                if (outWid) *outWid = (uint32_t)fwid;
                state = BG_KEY_FOCUSED;
            }
        }
        CFRelease(focusedRef);
    } else if (err == kAXErrorNoValue) {
        state = BG_KEY_NONE;
    }

    if (outMainWid && state != BG_KEY_FOCUSED) {
        CFTypeRef mainRef = NULL;
        if (AXUIElementCopyAttributeValue(appEl, kAXMainWindowAttribute, &mainRef) == kAXErrorSuccess && mainRef != NULL) {
            if (CFGetTypeID(mainRef) == AXUIElementGetTypeID()) {
                CGWindowID mwid = 0;
                if (_AXUIElementGetWindow((AXUIElementRef)mainRef, &mwid) == kAXErrorSuccess && mwid > 0) {
                    *outMainWid = (uint32_t)mwid;
                }
            }
            CFRelease(mainRef);
        }
    }

    CFRelease(appEl);
    return state;
}

static BgFocusSnap bg_focus_snapshot(void) {
    BgFocusSnap snap = { 0, 0, {0, 0}, 0, 0 };
    int32_t pid = bg_front_pid_fast(&snap.psn);
    if (pid <= 0) return snap;
    snap.pid = pid;
    snap.valid = 1;

    uint32_t focusedWid = 0;
    uint32_t mainWid = 0;
    BgKeyFocusState keyState = bg_query_focused_wid(pid, &focusedWid, &mainWid);
    if (keyState == BG_KEY_FOCUSED && focusedWid > 0) {
        snap.wid = focusedWid;
        snap.hadFocusedWindow = 1;
        return snap;
    }
    if (mainWid > 0) {
        snap.wid = mainWid;
        return snap;
    }

    CFArrayRef raw = CGWindowListCopyWindowInfo(
        kCGWindowListOptionOnScreenOnly | kCGWindowListExcludeDesktopElements,
        kCGNullWindowID
    );
    if (raw) {
        uint32_t fallbackWid = 0;
        for (NSDictionary *entry in (__bridge_transfer NSArray *)raw) {
            if ([entry[(id)kCGWindowOwnerPID] intValue] == pid &&
                [entry[(id)kCGWindowLayer] integerValue] == 0) {
                uint32_t cand = [entry[(id)kCGWindowNumber] unsignedIntValue];
                if (fallbackWid == 0) fallbackWid = cand;
                NSDictionary *b = entry[(id)kCGWindowBounds];
                if ([b isKindOfClass:[NSDictionary class]] &&
                    [b[@"Width"] doubleValue] >= 50.0 && [b[@"Height"] doubleValue] >= 50.0) {
                    snap.wid = cand;
                    break;
                }
            }
        }
        if (snap.wid == 0) snap.wid = fallbackWid;
    }
    return snap;
}

// Sends SkyLight's WindowServer key-window focus event pair (0x01 / 0x02) so AppKit/Electron
// actually promotes `wid` to key/main window rather than merely activating the process PSN.
static void bg_slps_make_key_window(const ProcessSerialNumber *psn, uint32_t wid) {
    if (!g_slps_post_event || !psn || wid == 0) return;
    uint8_t bytes1[0xf8];
    uint8_t bytes2[0xf8];
    memset(bytes1, 0, sizeof(bytes1));
    memset(bytes2, 0, sizeof(bytes2));
    bytes1[0x04] = 0xf8;
    bytes1[0x08] = 0x01;
    bytes1[0x3a] = 0x10;
    memcpy(bytes1 + 0x3c, &wid, sizeof(uint32_t));
    memset(bytes1 + 0x20, 0xff, 0x10);

    bytes2[0x04] = 0xf8;
    bytes2[0x08] = 0x02;
    bytes2[0x3a] = 0x10;
    memcpy(bytes2 + 0x3c, &wid, sizeof(uint32_t));
    memset(bytes2 + 0x20, 0xff, 0x10);

    (void)g_slps_post_event(psn, bytes1);
    (void)g_slps_post_event(psn, bytes2);
}

static void bg_focus_restore_fast(
    const BgFocusSnap *snap,
    AXUIElementRef prevAx,
    AXUIElementRef prevAppAx,
    int sameApp
) {
    if (!snap || !snap->valid || snap->pid <= 0) return;
    bg_init_focus_syms();
    if (g_slps_set_front && g_as_psn_of) {
        ProcessSerialNumber p = {0, 0};
        if (g_as_psn_of(snap->pid, &p) == noErr) {
            CGError ce = g_slps_set_front(&p, snap->wid, 0x200);
            if (ce != kCGErrorSuccess) ce = g_slps_set_front(&p, snap->wid, 0x100);
            if (ce != kCGErrorSuccess) (void)g_slps_set_front(&p, snap->wid, 0x0);
            if (snap->wid > 0) {
                bg_slps_make_key_window(&p, snap->wid);
            }
        }
    }
    if (prevAx) {
        (void)AXUIElementSetAttributeValue(prevAx, kAXMainAttribute, kCFBooleanTrue);
        if (prevAppAx) {
            (void)AXUIElementSetAttributeValue(prevAppAx, kAXFocusedWindowAttribute, prevAx);
        }
        (void)AXUIElementPerformAction(prevAx, kAXRaiseAction);
    }
    (void)sameApp;
}

// Returns 1 when `prev`'s app is still frontmost (nothing visibly foregrounded) yet its
// window resigned key focus (`kAXFocusedWindowAttribute` is now kAXErrorNoValue).
static int bg_window_lost_key_focus(const BgFocusSnap *prev) {
    if (!prev || !prev->valid || prev->pid <= 0 || prev->wid == 0 || !prev->hadFocusedWindow) {
        return 0;
    }
    int32_t curPid = bg_front_pid_fast(NULL);
    if (curPid != prev->pid) return 0;
    uint32_t curFocusedWid = 0;
    BgKeyFocusState st = bg_query_focused_wid(prev->pid, &curFocusedWid, NULL);
    return (st == BG_KEY_NONE) ? 1 : 0;
}

static void bg_ensure_key_focus_restored(const BgFocusSnap *prev, int sameApp, int forceRestore) {
    if (!prev || !prev->valid || prev->pid <= 0) return;
    if (!forceRestore && bg_front_pid_fast(NULL) == prev->pid && !bg_window_lost_key_focus(prev)) {
        return;
    }
    AXUIElementRef prevAx = (prev->wid > 0) ? ax_find_window(prev->wid, prev->pid, @"") : NULL;
    AXUIElementRef prevAppAx = AXUIElementCreateApplication((pid_t)prev->pid);
    if (prevAx) AXUIElementSetMessagingTimeout(prevAx, 0.04f);
    if (prevAppAx) AXUIElementSetMessagingTimeout(prevAppAx, 0.04f);

    bg_focus_restore_fast(prev, prevAx, prevAppAx, sameApp);
    for (int retry = 0; retry < 8; retry++) {
        int32_t curPid = bg_front_pid_fast(NULL);
        if (curPid == prev->pid && !bg_window_lost_key_focus(prev)) {
            break;
        }
        usleep(8000);
        bg_focus_restore_fast(prev, prevAx, prevAppAx, sameApp);
    }

    if (prevAppAx) CFRelease(prevAppAx);
    if (prevAx) CFRelease(prevAx);
}

static int bg_wid_in_array(uint32_t wid, const uint32_t *arr, size_t n) {
    for (size_t i = 0; i < n; i++) {
        if (arr[i] == wid) return 1;
    }
    return 0;
}

static void bg_inspect_window_order(
    pid_t bPid, uint32_t prevWid, uint32_t avoidWid,
    uint32_t *outTopBrowserWid, int *outAvoidAbovePrev
) {
    if (outTopBrowserWid) *outTopBrowserWid = 0;
    if (outAvoidAbovePrev) *outAvoidAbovePrev = 0;
    CFArrayRef raw = CGWindowListCopyWindowInfo(
        kCGWindowListOptionOnScreenOnly | kCGWindowListExcludeDesktopElements,
        kCGNullWindowID
    );
    if (!raw) return;
    int seenPrev = 0;
    int seenAvoid = 0;
    int avoidBeforePrev = 0;
    uint32_t topB = 0;
    for (NSDictionary *entry in (__bridge_transfer NSArray *)raw) {
        if ([entry[(id)kCGWindowLayer] integerValue] != 0) continue;
        uint32_t w = [entry[(id)kCGWindowNumber] unsignedIntValue];
        int32_t owner = [entry[(id)kCGWindowOwnerPID] intValue];
        if (topB == 0 && bPid > 0 && owner == (int32_t)bPid) {
            NSDictionary *b = entry[(id)kCGWindowBounds];
            if ([b isKindOfClass:[NSDictionary class]] &&
                [b[@"Width"] doubleValue] >= 50.0 && [b[@"Height"] doubleValue] >= 50.0) {
                topB = w;
            }
        }
        if (w == prevWid && prevWid > 0) seenPrev = 1;
        if (w == avoidWid && avoidWid > 0) {
            seenAvoid = 1;
            if (!seenPrev) avoidBeforePrev = 1;
        }
        if (topB != 0 && (prevWid == 0 || seenPrev) && (avoidWid == 0 || seenAvoid)) break;
    }
    if (outTopBrowserWid) *outTopBrowserWid = topB;
    if (outAvoidAbovePrev) *outAvoidAbovePrev = (seenPrev && avoidBeforePrev) ? 1 : 0;
}

static BgHidSnap bg_hid_snapshot(void) {
    BgHidSnap s;
    s.leftDown = CGEventSourceCounterForEventType(kCGEventSourceStateHIDSystemState, kCGEventLeftMouseDown);
    s.rightDown = CGEventSourceCounterForEventType(kCGEventSourceStateHIDSystemState, kCGEventRightMouseDown);
    s.otherDown = CGEventSourceCounterForEventType(kCGEventSourceStateHIDSystemState, kCGEventOtherMouseDown);
    s.keyDown = CGEventSourceCounterForEventType(kCGEventSourceStateHIDSystemState, kCGEventKeyDown);
    return s;
}

static void bg_poll_cmd_switch(double *lastCmdSwitchTime) {
    if (!lastCmdSwitchTime) return;
    CGEventFlags flags = CGEventSourceFlagsState(kCGEventSourceStateHIDSystemState);
    BOOL cmdHeld = (flags & kCGEventFlagMaskCommand) != 0;
    BOOL ctrlHeld = (flags & kCGEventFlagMaskControl) != 0;
    if (cmdHeld && (
            CGEventSourceKeyState(kCGEventSourceStateHIDSystemState, (CGKeyCode)kVK_Tab) ||
            CGEventSourceKeyState(kCGEventSourceStateHIDSystemState, (CGKeyCode)kVK_ANSI_Grave))) {
        *lastCmdSwitchTime = CFAbsoluteTimeGetCurrent();
        return;
    }
    if (ctrlHeld && (
            CGEventSourceKeyState(kCGEventSourceStateHIDSystemState, (CGKeyCode)kVK_UpArrow) ||
            CGEventSourceKeyState(kCGEventSourceStateHIDSystemState, (CGKeyCode)kVK_DownArrow))) {
        *lastCmdSwitchTime = CFAbsoluteTimeGetCurrent();
    }
}

static int bg_window_bounds_for_wid(uint32_t wid, CGRect *outRect) {
    if (wid == 0 || !outRect) return 0;
    CFArrayRef raw = CGWindowListCopyWindowInfo(kCGWindowListOptionIncludingWindow, wid);
    if (!raw) return 0;
    int ok = 0;
    for (NSDictionary *entry in (__bridge_transfer NSArray *)raw) {
        NSDictionary *b = entry[(id)kCGWindowBounds];
        if ([b isKindOfClass:[NSDictionary class]]) {
            *outRect = CGRectMake(
                [b[@"X"] doubleValue],
                [b[@"Y"] doubleValue],
                [b[@"Width"] doubleValue],
                [b[@"Height"] doubleValue]
            );
            ok = 1;
            break;
        }
    }
    return ok;
}

// Returns 1 only when real hardware HID input (mouse click on the window/Dock/Menu Bar,
// or keyboard app/window switcher Cmd+Tab / Cmd+` / Mission Control) caused the switch.
// Automated posix_spawn/AppleScript/AXPress/CGEventPostToPid raises and background typing
// in another app never trigger this.
static int bg_user_initiated_switch(
    const BgHidSnap *base,
    double lastCmdSwitchTime,
    pid_t frontPid,
    uint32_t frontWid,
    uint32_t avoidWid,
    const uint32_t *beforeWids,
    size_t beforeWidsCount
) {
    double now = CFAbsoluteTimeGetCurrent();
    if (lastCmdSwitchTime > 0.0 && (now - lastCmdSwitchTime) <= 0.65) {
        return 1;
    }
    // Check live keyboard switcher state too (for calls outside the 500us poll loop)
    double liveSwitch = 0.0;
    bg_poll_cmd_switch(&liveSwitch);
    if (liveSwitch > 0.0) {
        return 1;
    }

    BgHidSnap cur = bg_hid_snapshot();
    int mouseCountChanged = base && (
        cur.leftDown != base->leftDown ||
        cur.rightDown != base->rightDown ||
        cur.otherDown != base->otherDown
    );
    CFTimeInterval secLeft = CGEventSourceSecondsSinceLastEventType(kCGEventSourceStateHIDSystemState, kCGEventLeftMouseDown);
    CFTimeInterval secRight = CGEventSourceSecondsSinceLastEventType(kCGEventSourceStateHIDSystemState, kCGEventRightMouseDown);
    CFTimeInterval secOther = CGEventSourceSecondsSinceLastEventType(kCGEventSourceStateHIDSystemState, kCGEventOtherMouseDown);
    CFTimeInterval minMouseSec = secLeft;
    if (secRight < minMouseSec) minMouseSec = secRight;
    if (secOther < minMouseSec) minMouseSec = secOther;

    if (mouseCountChanged && minMouseSec < 0.45) {
        // Clicking into a pre-existing window that is not the avoid target is always user-initiated
        if (frontPid > 0 && frontWid > 0 && frontWid != avoidWid &&
            beforeWidsCount > 0 && bg_wid_in_array(frontWid, beforeWids, beforeWidsCount)) {
            return 1;
        }
        CGEventRef locEv = CGEventCreate(NULL);
        if (locEv) {
            CGPoint pt = CGEventGetLocation(locEv);
            CFRelease(locEv);
            // Menu bar click (Window menu / app switcher / status bar)
            if (pt.y <= 40.0) return 1;
            // Direct click on the macOS Dock (e.g., clicking Chrome icon in the Dock)
            double dx = 0, dy = 0, dw = 0, dh = 0;
            if (bgcua_sys_dock_frame(&dx, &dy, &dw, &dh) != 0) {
                CGRect dr = CGRectMake(dx, dy, dw, dh);
                if (CGRectContainsPoint(CGRectInset(dr, -16.0, -16.0), pt)) {
                    return 1;
                }
            }
            // NEVER treat a click inside an intruding target window (avoidWid) or newly-spawned window
            // as user-initiated: a background fullscreen window that just popped up under the user's cursor
            // after they clicked their own window underneath must never disable the focus guard.
            int isIntruderWid = (avoidWid > 0 && frontWid == avoidWid) ||
                (beforeWidsCount > 0 && frontWid > 0 && !bg_wid_in_array(frontWid, beforeWids, beforeWidsCount));
            if (!isIntruderWid) {
                CGRect wr = CGRectZero;
                if (frontWid > 0 && bg_window_bounds_for_wid(frontWid, &wr)) {
                    if (CGRectContainsPoint(CGRectInset(wr, -12.0, -12.0), pt)) {
                        return 1;
                    }
                }
                if (frontWid == 0) return 1;
            }
        }
    }
    return 0;
}

static void bg_guard_adopt_user_focus(BgFocusGuard *g, BgFocusSnap adopted) {
    if (!g) return;
    atomic_store_explicit(&g->userYielded, 1, memory_order_relaxed);
    atomic_store_explicit(&g_last_fg_guard_user_yielded, 1, memory_order_relaxed);
    g->hidBase = bg_hid_snapshot();
    if (adopted.valid && adopted.pid > 0) {
        if (g->prevAx) { CFRelease(g->prevAx); g->prevAx = NULL; }
        if (g->prevAppAx) { CFRelease(g->prevAppAx); g->prevAppAx = NULL; }
        g->prev = adopted;
        g->prevAppAx = AXUIElementCreateApplication((pid_t)adopted.pid);
        if (g->prevAppAx) AXUIElementSetMessagingTimeout(g->prevAppAx, 0.05f);
        if (adopted.wid > 0) {
            g->prevAx = ax_find_window(adopted.wid, adopted.pid, @"");
            if (g->prevAx) AXUIElementSetMessagingTimeout(g->prevAx, 0.05f);
        }
    }
}

static void *bg_focus_guard_thread(void *ctx) {
    BgFocusGuard *g = (BgFocusGuard *)ctx;
    pthread_set_qos_class_self_np(QOS_CLASS_USER_INTERACTIVE, 0);
    int32_t selfPid = (int32_t)getpid();
    int tick = 0;
    int otherAppTicks = 0;

    while (!atomic_load_explicit(&g->stopFlag, memory_order_relaxed)) {
        @autoreleasepool {
            bg_poll_cmd_switch(&g->lastCmdSwitchTime);
            // Once the user has intentionally taken focus (e.g. hopped into Chrome or another tab),
            // stop fighting human input for the rest of this operation.
            if (atomic_load_explicit(&g->userYielded, memory_order_relaxed) != 0) {
                tick++;
                usleep(2000);
                continue;
            }

            int32_t bPid = atomic_load_explicit(&g->browserPid, memory_order_relaxed);
            if (bPid <= 0 && g->bundleIdBuf[0] != '\0' && (tick % 10 == 0)) {
                NSString *bid = [NSString stringWithUTF8String:g->bundleIdBuf];
                pid_t candPid = bg_primary_browser_pid(bid);
                if (candPid > 0) {
                    bPid = (int32_t)candPid;
                    atomic_store_explicit(&g->browserPid, bPid, memory_order_relaxed);
                }
            }

            uint32_t avoid = atomic_load_explicit(&g->avoidWid, memory_order_relaxed);
            int32_t curPid = bg_front_pid_fast(NULL);

            if (g->prev.valid && g->prev.pid > 0) {
                if (g->prev.pid != bPid) {
                    // Cross-app guard: keep user's foreground app & window on top whenever browser tries to activate,
                    // UNLESS the user deliberately clicked/Cmd+Tabbed into Chrome themselves.
                    if (bPid > 0 && curPid == bPid) {
                        otherAppTicks = 0;
                        BgFocusSnap curSnap = bg_focus_snapshot();
                        if (bg_user_initiated_switch(&g->hidBase, g->lastCmdSwitchTime, curSnap.pid, curSnap.wid, avoid, g->beforeWidsArr, g->beforeWidsCount)) {
                            bg_guard_adopt_user_focus(g, curSnap);
                        } else {
                            bg_focus_restore_fast(&g->prev, g->prevAx, g->prevAppAx, 0);
                            atomic_fetch_add_explicit(&g->interventions, 1, memory_order_relaxed);
                        }
                    } else if (curPid > 0 && curPid != g->prev.pid && curPid != bPid && curPid != selfPid) {
                        // User deliberately switched to a third app; adopt it so we never fight human input
                        if (++otherAppTicks >= 6) {
                            BgFocusSnap adopted = bg_focus_snapshot();
                            if (adopted.valid && adopted.pid == curPid) {
                                if (g->prevAx) { CFRelease(g->prevAx); g->prevAx = NULL; }
                                if (g->prevAppAx) { CFRelease(g->prevAppAx); g->prevAppAx = NULL; }
                                g->prev = adopted;
                                g->prevAppAx = AXUIElementCreateApplication((pid_t)adopted.pid);
                                if (g->prevAppAx) AXUIElementSetMessagingTimeout(g->prevAppAx, 0.05f);
                                if (adopted.wid > 0) {
                                    g->prevAx = ax_find_window(adopted.wid, adopted.pid, @"");
                                    if (g->prevAx) AXUIElementSetMessagingTimeout(g->prevAx, 0.05f);
                                }
                            }
                            otherAppTicks = 0;
                        }
                    } else {
                        otherAppTicks = 0;
                        if (bPid > 0 && g->prev.wid > 0) {
                            uint32_t topB = 0;
                            int avoidAbove = 0;
                            bg_inspect_window_order(bPid, g->prev.wid, avoid, &topB, &avoidAbove);
                            int newWinRaised = 0;
                            if (topB != 0 && g->beforeWidsCount > 0 && !bg_wid_in_array(topB, g->beforeWidsArr, g->beforeWidsCount)) {
                                int topAbove = 0;
                                bg_inspect_window_order(bPid, g->prev.wid, topB, NULL, &topAbove);
                                newWinRaised = topAbove;
                            }
                            if (avoidAbove || newWinRaised) {
                                uint32_t raisedWid = avoidAbove ? avoid : topB;
                                if (bg_user_initiated_switch(&g->hidBase, g->lastCmdSwitchTime, bPid, raisedWid, avoid, g->beforeWidsArr, g->beforeWidsCount)) {
                                    bg_guard_adopt_user_focus(g, bg_focus_snapshot());
                                } else {
                                    bg_focus_restore_fast(&g->prev, g->prevAx, g->prevAppAx, 0);
                                    atomic_fetch_add_explicit(&g->interventions, 1, memory_order_relaxed);
                                }
                            } else if ((tick % 10 == 0) && curPid == g->prev.pid && g->prev.hadFocusedWindow &&
                                       bg_window_lost_key_focus(&g->prev)) {
                                if (!bg_user_initiated_switch(&g->hidBase, g->lastCmdSwitchTime, curPid, 0, avoid, g->beforeWidsArr, g->beforeWidsCount)) {
                                    bg_focus_restore_fast(&g->prev, g->prevAx, g->prevAppAx, 0);
                                    atomic_fetch_add_explicit(&g->interventions, 1, memory_order_relaxed);
                                }
                            }
                        } else if ((tick % 10 == 0) && curPid == g->prev.pid && g->prev.hadFocusedWindow &&
                                   bg_window_lost_key_focus(&g->prev)) {
                            if (!bg_user_initiated_switch(&g->hidBase, g->lastCmdSwitchTime, curPid, 0, avoid, g->beforeWidsArr, g->beforeWidsCount)) {
                                bg_focus_restore_fast(&g->prev, g->prevAx, g->prevAppAx, 0);
                                atomic_fetch_add_explicit(&g->interventions, 1, memory_order_relaxed);
                            }
                        }
                    }
                } else if (bPid > 0) {
                    // Same-browser guard: user is actively working in another window of this browser
                    if (curPid > 0 && curPid != bPid && curPid != selfPid) {
                        if (++otherAppTicks >= 6) {
                            BgFocusSnap adopted = bg_focus_snapshot();
                            if (adopted.valid && adopted.pid == curPid) {
                                if (g->prevAx) { CFRelease(g->prevAx); g->prevAx = NULL; }
                                if (g->prevAppAx) { CFRelease(g->prevAppAx); g->prevAppAx = NULL; }
                                g->prev = adopted;
                                g->prevAppAx = AXUIElementCreateApplication((pid_t)adopted.pid);
                                if (g->prevAppAx) AXUIElementSetMessagingTimeout(g->prevAppAx, 0.05f);
                                if (adopted.wid > 0) {
                                    g->prevAx = ax_find_window(adopted.wid, adopted.pid, @"");
                                    if (g->prevAx) AXUIElementSetMessagingTimeout(g->prevAx, 0.05f);
                                }
                            }
                            otherAppTicks = 0;
                        }
                    } else if (curPid == bPid) {
                        otherAppTicks = 0;
                        uint32_t topB = 0;
                        int avoidAbove = 0;
                        bg_inspect_window_order(bPid, g->prev.wid, avoid, &topB, &avoidAbove);
                        if (avoidAbove || (topB != 0 && topB != g->prev.wid)) {
                            int isTargetIntruder = avoidAbove ||
                                (avoid > 0 && topB == avoid) ||
                                (g->beforeWidsCount > 0 && !bg_wid_in_array(topB, g->beforeWidsArr, g->beforeWidsCount));
                            if (isTargetIntruder) {
                                uint32_t raisedWid = (topB != 0) ? topB : avoid;
                                if (bg_user_initiated_switch(&g->hidBase, g->lastCmdSwitchTime, bPid, raisedWid, avoid, g->beforeWidsArr, g->beforeWidsCount)) {
                                    bg_guard_adopt_user_focus(g, bg_focus_snapshot());
                                } else {
                                    bg_focus_restore_fast(&g->prev, g->prevAx, g->prevAppAx, 1);
                                    atomic_fetch_add_explicit(&g->interventions, 1, memory_order_relaxed);
                                }
                            }
                        } else if ((tick % 10 == 0) && g->prev.hadFocusedWindow && bg_window_lost_key_focus(&g->prev)) {
                            if (!bg_user_initiated_switch(&g->hidBase, g->lastCmdSwitchTime, bPid, 0, avoid, g->beforeWidsArr, g->beforeWidsCount)) {
                                bg_focus_restore_fast(&g->prev, g->prevAx, g->prevAppAx, 1);
                                atomic_fetch_add_explicit(&g->interventions, 1, memory_order_relaxed);
                            }
                        }
                    }
                }
            }
        }
        tick++;
        usleep(500);
    }
    return NULL;
}

static void bg_focus_guard_start(
    BgFocusGuard *g,
    BgFocusSnap prev,
    pid_t browserPid,
    NSString *bundleId,
    NSSet<NSNumber *> *beforeWids,
    uint32_t avoidWid
) {
    memset(g, 0, sizeof(*g));
    g->prev = prev;
    atomic_init(&g->browserPid, (int32_t)browserPid);
    atomic_init(&g->avoidWid, avoidWid);
    atomic_init(&g->stopFlag, 0);
    atomic_init(&g->interventions, 0);
    atomic_init(&g->userYielded, 0);
    g->hidBase = bg_hid_snapshot();
    g->lastCmdSwitchTime = 0.0;
    if (bundleId.length > 0) {
        strlcpy(g->bundleIdBuf, [bundleId UTF8String], sizeof(g->bundleIdBuf));
    }
    if (!prev.valid || prev.pid <= 0) return;

    g->prevAppAx = AXUIElementCreateApplication((pid_t)prev.pid);
    if (g->prevAppAx) AXUIElementSetMessagingTimeout(g->prevAppAx, 0.02f);
    if (prev.wid > 0) {
        g->prevAx = ax_find_window(prev.wid, prev.pid, @"");
        if (g->prevAx) AXUIElementSetMessagingTimeout(g->prevAx, 0.02f);
    }
    if (beforeWids.count > 0) {
        g->beforeWidsArr = (uint32_t *)calloc(beforeWids.count, sizeof(uint32_t));
        if (g->beforeWidsArr) {
            size_t idx = 0;
            for (NSNumber *n in beforeWids) {
                g->beforeWidsArr[idx++] = n.unsignedIntValue;
            }
            g->beforeWidsCount = idx;
        }
    }
    if (pthread_create(&g->thread, NULL, bg_focus_guard_thread, g) == 0) {
        g->started = 1;
    }
}

static void bg_focus_guard_set_browser_pid(BgFocusGuard *g, pid_t browserPid) {
    if (g && browserPid > 0) {
        atomic_store_explicit(&g->browserPid, (int32_t)browserPid, memory_order_relaxed);
    }
}

static void bg_focus_guard_set_avoid(BgFocusGuard *g, uint32_t avoidWid) {
    if (g && avoidWid > 0) {
        atomic_store_explicit(&g->avoidWid, avoidWid, memory_order_relaxed);
    }
}

static void bg_focus_guard_stop(BgFocusGuard *g) {
    if (!g) return;
    if (g->started) {
        atomic_store_explicit(&g->stopFlag, 1, memory_order_relaxed);
        pthread_join(g->thread, NULL);
        g->started = 0;
    }
    int32_t count = atomic_load_explicit(&g->interventions, memory_order_relaxed);
    if (count > 0) {
        atomic_fetch_add_explicit(&g_last_fg_guard_interventions, count, memory_order_relaxed);
    }
    if (g->prevAx) {
        CFRelease(g->prevAx);
        g->prevAx = NULL;
    }
    if (g->prevAppAx) {
        CFRelease(g->prevAppAx);
        g->prevAppAx = NULL;
    }
    if (g->beforeWidsArr) {
        free(g->beforeWidsArr);
        g->beforeWidsArr = NULL;
        g->beforeWidsCount = 0;
    }
}

void bgcua_sys_fg_guard_reset(void) {
    atomic_store_explicit(&g_last_fg_guard_interventions, 0, memory_order_relaxed);
    atomic_store_explicit(&g_last_fg_guard_user_yielded, 0, memory_order_relaxed);
    g_op_hid_base = bg_hid_snapshot();
    g_op_before_focus = bg_focus_snapshot();
}

int32_t bgcua_sys_fg_guard_interventions(void) {
    return atomic_load_explicit(&g_last_fg_guard_interventions, memory_order_relaxed);
}

int32_t bgcua_sys_fg_guard_user_yielded(void) {
    return atomic_load_explicit(&g_last_fg_guard_user_yielded, memory_order_relaxed);
}

// Deterministic post-op foreground / z-order / key-window leak detector.
// Returns bitmask: 1 = app_foregrounded, 2 = same_pid_window_raised,
// 4 = window_raised_above_front, 8 = key_window_lost.
int32_t bgcua_sys_fg_check(
    int32_t before_pid, uint32_t before_wid,
    int32_t target_pid, uint32_t target_wid,
    int32_t *out_after_pid, uint32_t *out_after_wid, int32_t *out_target_above
) {
    @autoreleasepool {
        BgFocusSnap after = bg_focus_snapshot();
        int32_t afterPid = after.valid ? after.pid : 0;
        uint32_t afterWid = after.valid ? after.wid : 0;
        uint32_t topTargetWid = 0;
        int targetAbove = 0;
        if (target_pid > 0 && target_wid > 0 && before_wid > 0 && before_wid != target_wid) {
            bg_inspect_window_order(target_pid, before_wid, target_wid, &topTargetWid, &targetAbove);
        }
        if (out_after_pid) *out_after_pid = afterPid;
        if (out_after_wid) *out_after_wid = afterWid;
        if (out_target_above) *out_target_above = targetAbove ? 1 : 0;

        int32_t mask = 0;
        if (before_pid > 0 && target_pid > 0 && before_pid != target_pid && afterPid == target_pid) {
            mask |= 1;
        }
        if (before_pid > 0 && before_pid == target_pid && before_wid > 0 && target_wid > 0 && before_wid != target_wid) {
            if ((afterPid == target_pid && afterWid == target_wid) || topTargetWid == target_wid || targetAbove) {
                mask |= 2;
            }
        }
        if (before_wid > 0 && target_wid > 0 && before_wid != target_wid && targetAbove) {
            mask |= 4;
        }
        if (before_pid > 0 && before_wid > 0 && afterPid == before_pid &&
            g_op_before_focus.valid && g_op_before_focus.pid == before_pid &&
            g_op_before_focus.wid == before_wid && g_op_before_focus.hadFocusedWindow) {
            if (bg_window_lost_key_focus(&g_op_before_focus)) {
                mask |= 8;
            }
        }
        if (mask != 0 && atomic_load_explicit(&g_last_fg_guard_user_yielded, memory_order_relaxed) == 0) {
            if (bg_user_initiated_switch(&g_op_hid_base, 0.0, afterPid, afterWid, target_wid, NULL, 0)) {
                atomic_store_explicit(&g_last_fg_guard_user_yielded, 1, memory_order_relaxed);
            }
        }
        return mask;
    }
}

int32_t bgcua_sys_fg_restore(int32_t before_pid, uint32_t before_wid, int32_t target_pid) {
    @autoreleasepool {
        if (before_pid <= 0) return 0;
        BgFocusSnap snap;
        memset(&snap, 0, sizeof(snap));
        snap.pid = before_pid;
        snap.wid = before_wid;
        snap.valid = 1;
        snap.hadFocusedWindow = (before_wid > 0) ? 1 : 0;
        bg_ensure_key_focus_restored(&snap, (before_pid == target_pid) ? 1 : 0, 1);
        return 1;
    }
}

static NSSet<NSNumber *> *bg_wids_for_pid(pid_t pid) {
    NSMutableSet *s = [NSMutableSet set];
    if (pid <= 0) return s;
    CFArrayRef raw = CGWindowListCopyWindowInfo(kCGWindowListExcludeDesktopElements, kCGNullWindowID);
    if (!raw) return s;
    for (NSDictionary *e in (__bridge_transfer NSArray *)raw) {
        if ([e[(id)kCGWindowOwnerPID] intValue] == pid && [e[(id)kCGWindowLayer] integerValue] == 0) {
            NSDictionary *b = e[(id)kCGWindowBounds];
            if ([b isKindOfClass:[NSDictionary class]] &&
                [b[@"Width"] doubleValue] >= 50.0 && [b[@"Height"] doubleValue] >= 50.0) {
                [s addObject:e[(id)kCGWindowNumber]];
            }
        }
    }
    return s;
}

static NSArray<NSDictionary *> *bg_cg_windows_for_pid(pid_t pid) {
    NSMutableArray *out = [NSMutableArray array];
    if (pid <= 0) return out;
    CFArrayRef raw = CGWindowListCopyWindowInfo(kCGWindowListExcludeDesktopElements, kCGNullWindowID);
    if (!raw) return out;
    for (NSDictionary *e in (__bridge_transfer NSArray *)raw) {
        if ([e[(id)kCGWindowOwnerPID] intValue] != pid || [e[(id)kCGWindowLayer] integerValue] != 0) continue;
        NSDictionary *b = e[(id)kCGWindowBounds];
        if (![b isKindOfClass:[NSDictionary class]]) continue;
        double w = [b[@"Width"] doubleValue], h = [b[@"Height"] doubleValue];
        if (w < 50.0 || h < 50.0) continue;
        [out addObject:@{
            @"wid": e[(id)kCGWindowNumber],
            @"title": e[(id)kCGWindowName] ?: @"",
            @"x": b[@"X"] ?: @0,
            @"y": b[@"Y"] ?: @0,
            @"w": @(w),
            @"h": @(h),
            @"onScreen": @([e[(id)kCGWindowIsOnscreen] boolValue]),
        }];
    }
    return out;
}

static BOOL bg_title_matches_cg(NSString *cgTitle, NSString *asTitle) {
    if (cgTitle.length == 0 || asTitle.length == 0) return NO;
    NSString *ct = [cgTitle lowercaseString];
    NSString *tl = [asTitle lowercaseString];
    if ([ct containsString:tl] || [tl containsString:ct]) return YES;
    // macOS WindowServer middle-truncates long window titles with U+2026 ("…"):
    // e.g. "every hero returning in sec…vel rivals skins - youtube".
    NSRange ell = [ct rangeOfString:@"\u2026"];
    if (ell.location != NSNotFound) {
        NSString *pre = [ct substringToIndex:ell.location];
        NSString *suf = [ct substringFromIndex:(ell.location + ell.length)];
        BOOL preOk = (pre.length < 4 || [tl hasPrefix:pre] || [tl containsString:pre]);
        BOOL sufOk = (suf.length < 4 || [tl hasSuffix:suf] || [tl containsString:suf]);
        if (preOk && sufOk && (pre.length >= 4 || suf.length >= 4)) return YES;
    }
    return NO;
}

static uint32_t bg_match_cg_wid(NSArray<NSDictionary *> *cgWins, double x, double y, double w, double h, NSString *winTitle) {
    NSMutableArray<NSDictionary *> *hits = [NSMutableArray array];
    for (NSDictionary *cw in cgWins) {
        double cx = [cw[@"x"] doubleValue], cy = [cw[@"y"] doubleValue];
        double cwW = [cw[@"w"] doubleValue], cwH = [cw[@"h"] doubleValue];
        if (fabs(cx - x) <= 12.0 && fabs(cy - y) <= 12.0 && fabs(cwW - w) <= 12.0 && fabs(cwH - h) <= 12.0) {
            [hits addObject:cw];
        }
    }
    if (hits.count == 1) return [hits[0][@"wid"] unsignedIntValue];
    if (hits.count > 1 && winTitle.length > 0) {
        for (NSDictionary *cw in hits) {
            if (bg_title_matches_cg(cw[@"title"] ?: @"", winTitle)) {
                return [cw[@"wid"] unsignedIntValue];
            }
        }
    }
    if (hits.count > 0) return [hits[0][@"wid"] unsignedIntValue];
    if (winTitle.length > 0) {
        for (NSDictionary *cw in cgWins) {
            if (bg_title_matches_cg(cw[@"title"] ?: @"", winTitle)) {
                return [cw[@"wid"] unsignedIntValue];
            }
        }
    }
    return 0;
}

// Fetch AppleScript window IDs & bounds for a Chromium or Safari browser (read-only, 0ms focus steal!)
static NSArray<NSDictionary *> *bg_as_list_browser_tabs(const BgBrowserSpec *spec, pid_t pid, NSDictionary<NSNumber *, NSString *> *widProfiles) {
    if (!spec || pid <= 0) return @[];
    NSString *appName = [NSString stringWithUTF8String:spec->name];
    NSString *bundleId = [NSString stringWithUTF8String:spec->bundle_id];
    NSString *script = nil;
    if (spec->is_chromium) {
        script = [NSString stringWithFormat:
            @"tell application \"%@\"\n"
            @"  set outLines to {}\n"
            @"  repeat with w in windows\n"
            @"    try\n"
            @"      set widStr to (id of w as text)\n"
            @"      set b to bounds of w\n"
            @"      set bStr to ((item 1 of b as text) & \",\" & (item 2 of b as text) & \",\" & ((item 3 of b) - (item 1 of b) as text) & \",\" & ((item 4 of b) - (item 2 of b) as text))\n"
            @"      set aIdx to active tab index of w\n"
            @"      set wName to name of w\n"
            @"      set tIdx to 0\n"
            @"      repeat with t in tabs of w\n"
            @"        set tIdx to tIdx + 1\n"
            @"        set tidStr to (id of t as text)\n"
            @"        set tTitle to title of t\n"
            @"        set tUrl to URL of t\n"
            @"        set tLoad to (loading of t as text)\n"
            @"        set isAct to \"0\"\n"
            @"        if tIdx is aIdx then set isAct to \"1\"\n"
            @"        set end of outLines to (widStr & \"\\t\" & bStr & \"\\t\" & tidStr & \"\\t\" & (tIdx as text) & \"\\t\" & isAct & \"\\t\" & tLoad & \"\\t\" & tUrl & \"\\t\" & tTitle & \"\\t\" & wName)\n"
            @"      end repeat\n"
            @"    end try\n"
            @"  end repeat\n"
            @"  set AppleScript's text item delimiters to linefeed\n"
            @"  return outLines as text\n"
            @"end tell",
            bg_as_escape(appName)];
    } else {
        // Safari / Safari Technology Preview
        script = [NSString stringWithFormat:
            @"tell application \"%@\"\n"
            @"  set outLines to {}\n"
            @"  repeat with w in windows\n"
            @"    try\n"
            @"      set widStr to (id of w as text)\n"
            @"      set b to bounds of w\n"
            @"      set bStr to ((item 1 of b as text) & \",\" & (item 2 of b as text) & \",\" & ((item 3 of b) - (item 1 of b) as text) & \",\" & ((item 4 of b) - (item 2 of b) as text))\n"
            @"      set curTab to current tab of w\n"
            @"      set curIdx to index of curTab\n"
            @"      set wName to name of w\n"
            @"      repeat with t in tabs of w\n"
            @"        set tIdx to index of t\n"
            @"        set tTitle to name of t\n"
            @"        set tUrl to URL of t\n"
            @"        set isAct to \"0\"\n"
            @"        if tIdx is curIdx then set isAct to \"1\"\n"
            @"        set end of outLines to (widStr & \"\\t\" & bStr & \"\\t\" & (tIdx as text) & \"\\t\" & (tIdx as text) & \"\\t\" & isAct & \"\\tfalse\\t\" & tUrl & \"\\t\" & tTitle & \"\\t\" & wName)\n"
            @"      end repeat\n"
            @"    end try\n"
            @"  end repeat\n"
            @"  set AppleScript's text item delimiters to linefeed\n"
            @"  return outLines as text\n"
            @"end tell",
            bg_as_escape(appName)];
    }

    NSString *err = nil;
    NSAppleEventDescriptor *desc = bg_run_applescript_for_pid(script, pid, &err);
    NSString *raw = desc.stringValue ?: @"";
    if (raw.length == 0) return @[];

    NSArray<NSDictionary *> *cgWins = bg_cg_windows_for_pid(pid);
    NSMutableArray *results = [NSMutableArray array];
    for (NSString *line in [raw componentsSeparatedByString:@"\n"]) {
        if (line.length == 0) continue;
        NSArray<NSString *> *cols = [line componentsSeparatedByString:@"\t"];
        if (cols.count < 8) continue;
        NSString *asWinId = cols[0];
        NSArray<NSString *> *bParts = [cols[1] componentsSeparatedByString:@","];
        double bx = bParts.count >= 4 ? [bParts[0] doubleValue] : 0.0;
        double by = bParts.count >= 4 ? [bParts[1] doubleValue] : 0.0;
        double bw = bParts.count >= 4 ? [bParts[2] doubleValue] : 0.0;
        double bh = bParts.count >= 4 ? [bParts[3] doubleValue] : 0.0;
        NSString *tabId = cols[2];
        int tabIdx = [cols[3] intValue];
        BOOL isAct = [cols[4] isEqualToString:@"1"];
        BOOL isLoading = [[cols[5] lowercaseString] isEqualToString:@"true"];
        NSString *url = cols[6];
        NSString *tTitle = cols[7];
        NSString *wName = cols.count >= 9 ? cols[8] : tTitle;

        uint32_t cgWid = bg_match_cg_wid(cgWins, bx, by, bw, bh, wName);
        NSString *prof = (cgWid > 0 && widProfiles[@(cgWid)]) ? widProfiles[@(cgWid)] : @"";

        [results addObject:@{
            @"wid": @(cgWid),
            @"pid": @(pid),
            @"browser": appName,
            @"bundleId": bundleId,
            @"profile": prof,
            @"windowId": asWinId,
            @"tabId": tabId,
            @"tabIndex": @(tabIdx),
            @"active": @(isAct),
            @"loading": @(isLoading),
            @"url": url,
            @"title": tTitle,
        }];
    }
    return results;
}

static NSString *bg_resolve_as_win_id_for_cg_wid(const BgBrowserSpec *spec, pid_t pid, uint32_t wid, NSString *title) {
    NSArray<NSDictionary *> *tabs = bg_as_list_browser_tabs(spec, pid, @{});
    for (NSDictionary *t in tabs) {
        if ([t[@"wid"] unsignedIntValue] == wid) {
            return t[@"windowId"];
        }
    }
    if (title.length > 0) {
        NSString *tl = [title lowercaseString];
        for (NSDictionary *t in tabs) {
            if ([t[@"active"] boolValue]) {
                NSString *tt = [(NSString *)t[@"title"] lowercaseString];
                if (tt.length > 0 && ([tt containsString:tl] || [tl containsString:tt])) {
                    return t[@"windowId"];
                }
            }
        }
    }
    return nil;
}

static BOOL bg_is_browser_pid(int32_t pid, NSString **outBundleId) {
    if (pid <= 0) return NO;
    NSRunningApplication *app = [NSRunningApplication runningApplicationWithProcessIdentifier:(pid_t)pid];
    if (!app || !app.bundleIdentifier) return NO;
    if (outBundleId) *outBundleId = app.bundleIdentifier;
    return bg_spec_for_bundle(app.bundleIdentifier) != NULL;
}

static void bg_demote_browser_wid(int32_t pid, uint32_t wid, uint32_t restore_prev_wid) {
    if (pid <= 0 || wid == 0) return;
    NSString *bundleId = nil;
    if (!bg_is_browser_pid(pid, &bundleId) || !bundleId) return;
    const BgBrowserSpec *spec = bg_spec_for_bundle(bundleId);
    // Chromium's WindowAppleScript::setOrderedIndex: explicitly calls
    // [NSApp.orderedWindows.firstObject makeKeyWindow], which activates and orders
    // Chrome to the global front even when Chrome is in the background!
    // Never invoke AppleScript `set index of window` on Chromium.
    if (!spec || spec->is_chromium) return;
    NSString *asWinId = bg_resolve_as_win_id_for_cg_wid(spec, (pid_t)pid, wid, @"");
    if (asWinId.length == 0) return;
    NSString *restoreLine = @"";
    if (restore_prev_wid > 0 && restore_prev_wid != wid) {
        NSString *prevAsWinId = bg_resolve_as_win_id_for_cg_wid(spec, (pid_t)pid, restore_prev_wid, @"");
        if (prevAsWinId.length > 0) {
            restoreLine = [NSString stringWithFormat:@"  try\n    set index of window id %@ to 1\n  end try\n", prevAsWinId];
        }
    }
    NSString *appName = [NSString stringWithUTF8String:spec->name];
    NSString *src = [NSString stringWithFormat:
        @"tell application \"%@\" to try\n"
        @"  set n to count of windows\n"
        @"  if n > 1 then set index of window id %@ to n\n"
        @"%@"
        @"end try",
        bg_as_escape(appName), asWinId, restoreLine];
    (void)bg_run_applescript_for_pid(src, (pid_t)pid, nil);
}

// Execute JS in a specific browser tab (active or non-active) via Apple Events (0ms focus steal!)
static NSDictionary *bg_exec_tab_js(const BgBrowserSpec *spec, pid_t pid, NSString *asWinId, NSString *tabId, NSString *jsCode) {
    if (!spec || asWinId.length == 0) {
        return @{ @"ok": @NO, @"jsDisabled": @NO, @"error": @"missing browser window id" };
    }
    NSString *appName = [NSString stringWithUTF8String:spec->name];
    NSString *script = nil;
    if (spec->is_chromium) {
        NSString *tabTarget = (tabId.length > 0)
            ? [NSString stringWithFormat:@"tab id %@ of window id %@", tabId, asWinId]
            : [NSString stringWithFormat:@"active tab of window id %@", asWinId];
        script = [NSString stringWithFormat:
            @"tell application \"%@\" to execute %@ javascript \"%@\"",
            bg_as_escape(appName), tabTarget, bg_as_escape(jsCode)];
    } else {
        NSString *tabTarget = (tabId.length > 0)
            ? [NSString stringWithFormat:@"tab %@ of window id %@", tabId, asWinId]
            : [NSString stringWithFormat:@"current tab of window id %@", asWinId];
        script = [NSString stringWithFormat:
            @"tell application \"%@\" to do JavaScript \"%@\" in %@",
            bg_as_escape(appName), bg_as_escape(jsCode), tabTarget];
    }
    NSString *err = nil;
    NSAppleEventDescriptor *res = bg_run_applescript_for_pid(script, pid, &err);
    if (err) {
        NSString *low = [err lowercaseString];
        BOOL disabled = [low containsString:@"javascript"] && ([low containsString:@"turned off"] || [low containsString:@"apple events"] || [low containsString:@"allow javascript"]);
        return @{ @"ok": @NO, @"jsDisabled": @(disabled), @"error": err };
    }
    return @{ @"ok": @YES, @"value": res.stringValue ?: @"" };
}

uint64_t bgcua_sys_list_profiles(const uint8_t *browser_ptr, size_t browser_len) {
    @autoreleasepool {
        NSString *filter = [nsstr_from_slice(browser_ptr, browser_len) lowercaseString];
        NSFileManager *fm = [NSFileManager defaultManager];

        NSMutableDictionary<NSNumber *, NSArray<NSString *> *> *appMeta = [NSMutableDictionary dictionary];
        for (NSRunningApplication *app in [NSWorkspace sharedWorkspace].runningApplications) {
            appMeta[@(app.processIdentifier)] = @[app.localizedName ?: @"", app.bundleIdentifier ?: @""];
        }
        NSDictionary<NSNumber *, NSString *> *widProfiles = bg_chromium_wid_profiles(appMeta);

        NSMutableArray *results = [NSMutableArray array];
        for (size_t i = 0; i < g_browser_count; i++) {
            const BgBrowserSpec *spec = &g_browsers[i];
            NSString *bName = [NSString stringWithUTF8String:spec->name];
            NSString *bId = [NSString stringWithUTF8String:spec->bundle_id];
            NSString *appPath = [NSString stringWithUTF8String:spec->app_path];
            if (filter.length > 0 && ![[bName lowercaseString] containsString:filter] && ![[bId lowercaseString] containsString:filter]) {
                continue;
            }
            pid_t pid = bg_primary_browser_pid(bId);
            if (pid <= 0 && ![fm fileExistsAtPath:appPath]) continue;
            BOOL isRunning = (pid > 0);

            if (spec->is_chromium) {
                NSArray<NSDictionary *> *profs = bg_read_chromium_profiles(spec);
                for (NSDictionary *p in profs) {
                    NSString *pName = p[@"name"];
                    NSMutableArray<NSNumber *> *openWids = [NSMutableArray array];
                    if (pid > 0) {
                        for (NSDictionary *cw in bg_cg_windows_for_pid(pid)) {
                            NSNumber *wn = cw[@"wid"];
                            NSString *wp = widProfiles[wn];
                            if (wp && [wp isEqualToString:pName]) [openWids addObject:wn];
                        }
                    }
                    [results addObject:@{
                        @"browser": bName,
                        @"bundleId": bId,
                        @"profileDir": p[@"profileDir"],
                        @"name": pName,
                        @"gaiaName": p[@"gaiaName"],
                        @"email": p[@"email"],
                        @"running": (isRunning ? @YES : @NO),
                        @"pid": @(pid),
                        @"openWindows": openWids,
                        @"jsAppleEvents": p[@"jsAppleEvents"],
                        @"cdpAvailable": p[@"cdpAvailable"],
                    }];
                }
            } else {
                NSMutableArray<NSNumber *> *openWids = [NSMutableArray array];
                if (pid > 0) {
                    for (NSDictionary *cw in bg_cg_windows_for_pid(pid)) {
                        [openWids addObject:cw[@"wid"]];
                    }
                }
                [results addObject:@{
                    @"browser": bName,
                    @"bundleId": bId,
                    @"profileDir": @"Default",
                    @"name": @"Default",
                    @"gaiaName": @"",
                    @"email": @"",
                    @"running": (isRunning ? @YES : @NO),
                    @"pid": @(pid),
                    @"openWindows": openWids,
                    @"jsAppleEvents": @NO,
                    @"cdpAvailable": @NO,
                }];
            }
        }
        return buf_store_json(results);
    }
}

uint64_t bgcua_sys_list_tabs(
    const uint8_t *browser_ptr, size_t browser_len,
    const uint8_t *profile_ptr, size_t profile_len,
    uint32_t wid_filter,
    const uint8_t *title_ptr, size_t title_len,
    const uint8_t *url_ptr, size_t url_len
) {
    @autoreleasepool {
        NSString *bFilt = [nsstr_from_slice(browser_ptr, browser_len) lowercaseString];
        NSString *pFilt = [nsstr_from_slice(profile_ptr, profile_len) lowercaseString];
        NSString *tFilt = [nsstr_from_slice(title_ptr, title_len) lowercaseString];
        NSString *uFilt = [nsstr_from_slice(url_ptr, url_len) lowercaseString];

        NSMutableDictionary<NSNumber *, NSArray<NSString *> *> *appMeta = [NSMutableDictionary dictionary];
        for (NSRunningApplication *app in [NSWorkspace sharedWorkspace].runningApplications) {
            appMeta[@(app.processIdentifier)] = @[app.localizedName ?: @"", app.bundleIdentifier ?: @""];
        }
        NSDictionary<NSNumber *, NSString *> *widProfiles = bg_chromium_wid_profiles(appMeta);

        NSMutableArray *allTabs = [NSMutableArray array];
        for (size_t i = 0; i < g_browser_count; i++) {
            const BgBrowserSpec *spec = &g_browsers[i];
            NSString *bName = [NSString stringWithUTF8String:spec->name];
            NSString *bId = [NSString stringWithUTF8String:spec->bundle_id];
            if (bFilt.length > 0 && ![[bName lowercaseString] containsString:bFilt] && ![[bId lowercaseString] containsString:bFilt]) {
                continue;
            }
            NSArray<NSRunningApplication *> *runningApps = [NSRunningApplication runningApplicationsWithBundleIdentifier:bId];
            for (NSRunningApplication *running in runningApps) {
                NSArray<NSDictionary *> *tabs = bg_as_list_browser_tabs(spec, running.processIdentifier, widProfiles);
                for (NSDictionary *tab in tabs) {
                    if (wid_filter > 0 && [tab[@"wid"] unsignedIntValue] != wid_filter) continue;
                    if (pFilt.length > 0 && ![[(NSString *)tab[@"profile"] lowercaseString] containsString:pFilt]) continue;
                    if (tFilt.length > 0 && ![[(NSString *)tab[@"title"] lowercaseString] containsString:tFilt]) continue;
                    if (uFilt.length > 0 && ![[(NSString *)tab[@"url"] lowercaseString] containsString:uFilt]) continue;
                    [allTabs addObject:tab];
                }
            }
        }
        return buf_store_json(allTabs);
    }
}

static NSDictionary *bg_resolve_profile_entry(const BgBrowserSpec *spec, NSString *profileQuery) {
    if (!spec || !spec->is_chromium || profileQuery.length == 0) return nil;
    NSString *q = [profileQuery lowercaseString];
    NSArray<NSDictionary *> *profs = bg_read_chromium_profiles(spec);
    // 1. Exact match on profileDir, email, or name
    for (NSDictionary *p in profs) {
        if ([[p[@"profileDir"] lowercaseString] isEqualToString:q] ||
            [[p[@"email"] lowercaseString] isEqualToString:q] ||
            [[p[@"name"] lowercaseString] isEqualToString:q]) {
            return p;
        }
    }
    // 2. Substring match on name, email, gaiaName, or profileDir
    for (NSDictionary *p in profs) {
        if ([[p[@"name"] lowercaseString] containsString:q] ||
            [[p[@"email"] lowercaseString] containsString:q] ||
            [[p[@"gaiaName"] lowercaseString] containsString:q] ||
            [[p[@"profileDir"] lowercaseString] containsString:q]) {
            return p;
        }
    }
    return nil;
}

static BOOL bg_wait_for_load_after_nav(
    const BgBrowserSpec *spec,
    pid_t pid,
    uint32_t wid,
    NSString *asWinId,
    NSString *tabId,
    NSString *prevUrl,
    int64_t timeoutMs
) {
    CFAbsoluteTime start = CFAbsoluteTimeGetCurrent();
    CFAbsoluteTime deadline = start + ((double)MAX(500, timeoutMs) / 1000.0);
    if (t_op_deadline > 0.0 && t_op_deadline < deadline) deadline = t_op_deadline;
    NSString *appName = [NSString stringWithUTF8String:spec->name];
    int consecutiveAsFails = 0;
    BOOL sawTransition = (prevUrl.length == 0);
    // Allow up to 1.5s for async window.location.assign() to flip loading=true or change URL;
    // after that grace window, accept !loading (handles same-URL / hash-only navigations).
    CFAbsoluteTime transitionGraceEnd = start + 1.5;
    BOOL settledOnce = NO;
    NSString *settledUrl = nil;
    while (CFAbsoluteTimeGetCurrent() < deadline) {
        usleep(50000);
        BOOL checkedViaAs = NO;
        if (spec->is_chromium && asWinId.length > 0 && consecutiveAsFails < 3) {
            NSString *tabTarget = (tabId.length > 0)
                ? [NSString stringWithFormat:@"tab id %@ of window id %@", tabId, asWinId]
                : [NSString stringWithFormat:@"active tab of window id %@", asWinId];
            NSString *s = [NSString stringWithFormat:
                @"tell application \"%@\" to get {loading, URL} of %@",
                bg_as_escape(appName), tabTarget];
            NSAppleEventDescriptor *d = bg_run_applescript_for_pid(s, pid, nil);
            if (d && d.numberOfItems >= 2) {
                checkedViaAs = YES;
                consecutiveAsFails = 0;
                BOOL loading = [[d descriptorAtIndex:1] booleanValue];
                NSString *curUrl = [[d descriptorAtIndex:2] stringValue] ?: @"";
                if (loading || (prevUrl.length > 0 && curUrl.length > 0 && ![curUrl isEqualToString:prevUrl])) {
                    sawTransition = YES;
                }
                if (loading) {
                    settledOnce = NO;
                    settledUrl = nil;
                    continue;
                }
                if (!sawTransition && CFAbsoluteTimeGetCurrent() < transitionGraceEnd) {
                    continue;
                }
                if (curUrl.length > 0 && ![curUrl isEqualToString:@"about:blank"]) {
                    // Brief 150ms settle re-check catches immediate client-side/SPA redirects
                    // that fire right after initial DOMContentLoaded.
                    if (!settledOnce || (settledUrl && ![settledUrl isEqualToString:curUrl])) {
                        settledOnce = YES;
                        settledUrl = curUrl;
                        usleep(150000);
                        continue;
                    }
                    return YES;
                }
            } else {
                consecutiveAsFails++;
            }
        }
        if (!checkedViaAs && wid > 0 && pid > 0) {
            AXUIElementRef axWin = ax_find_window(wid, pid, @"");
            if (axWin) {
                AXUIElementRef web = ax_find_web_area(axWin);
                CFRelease(axWin);
                if (web) {
                    NSNumber *loaded = ax_copy_bool(web, CFSTR("AXLoaded"));
                    CFRelease(web);
                    if (loaded && [loaded boolValue]) return YES;
                }
            }
        }
    }
    return NO;
}

static BOOL bg_wait_for_load(const BgBrowserSpec *spec, pid_t pid, uint32_t wid, NSString *asWinId, NSString *tabId, int64_t timeoutMs) {
    return bg_wait_for_load_after_nav(spec, pid, wid, asWinId, tabId, nil, timeoutMs);
}

// Shared post-operation z-order & focus verification before stopping BgFocusGuard.
static void bg_finalize_guarded_browser_op(
    BgFocusSnap prevFocus,
    pid_t browserPid,
    NSString *appName,
    uint32_t targetWid,
    NSString *targetAsWinId,
    NSString *prevAsWinId,
    BgFocusGuard *guard
) {
    if (!prevFocus.valid || browserPid <= 0) return;
    int32_t guardHits = guard ? atomic_load_explicit(&guard->interventions, memory_order_relaxed) : 0;
    BgFocusSnap cur = bg_focus_snapshot();
    int userYielded = (guard && atomic_load_explicit(&guard->userYielded, memory_order_relaxed) != 0);
    if (!userYielded && guard && cur.valid &&
        bg_user_initiated_switch(&guard->hidBase, guard->lastCmdSwitchTime, cur.pid, cur.wid, targetWid, guard->beforeWidsArr, guard->beforeWidsCount)) {
        userYielded = 1;
        atomic_store_explicit(&guard->userYielded, 1, memory_order_relaxed);
        atomic_store_explicit(&g_last_fg_guard_user_yielded, 1, memory_order_relaxed);
    }
    if (userYielded) return;
    uint32_t topB = 0;
    int avoidAbove = 0;
    if (prevFocus.wid != targetWid) {
        bg_inspect_window_order(browserPid, prevFocus.wid, targetWid, &topB, &avoidAbove);
    }
    int sameApp = (prevFocus.pid == browserPid);
    int32_t selfPid = (int32_t)getpid();
    int userSwitchedAway = (cur.valid && cur.pid > 0 && cur.pid != prevFocus.pid && cur.pid != browserPid && cur.pid != selfPid);
    int targetWinOnTop = (targetWid > 0 && topB != 0 && topB == targetWid);
    int leaked = !userSwitchedAway && ((!sameApp && cur.valid && cur.pid == browserPid) ||
        avoidAbove ||
        (sameApp && targetWinOnTop));
    int keyLost = !userSwitchedAway && bg_window_lost_key_focus(&prevFocus);
    // Never call Chromium AppleScript `set index of window` (it invokes
    // [NSApp.orderedWindows.firstObject makeKeyWindow], forcing Chrome to global front).
    NSString *targetBundleId = nil;
    const BgBrowserSpec *targetSpec = (bg_is_browser_pid((int32_t)browserPid, &targetBundleId) && targetBundleId)
        ? bg_spec_for_bundle(targetBundleId) : NULL;
    int needDemote = !userSwitchedAway && (!targetSpec || !targetSpec->is_chromium) &&
        (leaked || guardHits > 0 || (prevFocus.wid == 0 && targetWinOnTop));
    if (needDemote && targetAsWinId.length > 0 && appName.length > 0) {
        NSString *restorePrevLine = (prevAsWinId.length > 0 && sameApp)
            ? [NSString stringWithFormat:@"  try\n    set index of window id %@ to 1\n  end try\n", prevAsWinId]
            : @"";
        NSString *demoteSrc = [NSString stringWithFormat:
            @"tell application \"%@\" to try\n"
            @"  set n to count of windows\n"
            @"  if n > 1 then set index of window id %@ to n\n"
            @"%@"
            @"end try",
            bg_as_escape(appName), targetAsWinId, restorePrevLine];
        (void)bg_run_applescript_for_pid(demoteSrc, browserPid, nil);
    }
    if (!userSwitchedAway && (leaked || guardHits > 0 || keyLost)) {
        bg_ensure_key_focus_restored(&prevFocus, sameApp, 1);
        if (guardHits > 0) {
            usleep(60000);
            if ((!guard || atomic_load_explicit(&guard->userYielded, memory_order_relaxed) == 0) &&
                (bg_front_pid_fast(NULL) == browserPid || bg_window_lost_key_focus(&prevFocus))) {
                bg_ensure_key_focus_restored(&prevFocus, sameApp, 1);
            }
        }
    }
}

// ============================================================================
// Optional first-party Chrome Native Messaging Unix-socket bridge client
// (~/Library/Caches/bgcua/bridge.sock). When connected to the target Chrome
// profile, chrome.windows.create({ focused: false }) invokes Chromium's
// ScopedPinBrowserAtFront + ShowInactive() -> [NSWindow orderWindow:NSWindowBelow
// relativeTo:NSApp.mainWindow.windowNumber], guaranteeing mathematically ZERO
// WindowServer foreground raises or key-focus drops (0/2000Hz violations).
// ============================================================================

static _Atomic int32_t g_ext_req_id = 500;

static NSString *bg_ext_bridge_sock_path(void) {
    NSString *home = NSHomeDirectory();
    if (home.length == 0) return nil;
    return [home stringByAppendingPathComponent:@"Library/Caches/bgcua/bridge.sock"];
}

static NSDictionary *bg_ext_bridge_call(NSDictionary *payload, int timeoutMs) {
    if (!payload) return nil;
    if (bg_deadline_expired()) return nil;
    NSString *sockPath = bg_ext_bridge_sock_path();
    if (sockPath.length == 0) return nil;
    struct stat st;
    if (stat(sockPath.UTF8String, &st) != 0 || !S_ISSOCK(st.st_mode)) return nil;

    int effMs = timeoutMs > 0 ? timeoutMs : 3000;
    if (t_op_deadline > 0.0) {
        int remMs = (int)((t_op_deadline - CFAbsoluteTimeGetCurrent()) * 1000.0);
        if (remMs <= 50) return nil;
        if (remMs < effMs) effMs = remMs;
    }

    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return nil;

    struct timeval tv;
    tv.tv_sec = effMs / 1000;
    tv.tv_usec = (effMs % 1000) * 1000;
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    if (strlen(sockPath.UTF8String) >= sizeof(addr.sun_path)) {
        close(fd);
        return nil;
    }
    strlcpy(addr.sun_path, sockPath.UTF8String, sizeof(addr.sun_path));
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return nil;
    }

    NSMutableDictionary *msg = [payload mutableCopy];
    if (!msg[@"id"]) {
        msg[@"id"] = @(atomic_fetch_add_explicit(&g_ext_req_id, 1, memory_order_relaxed));
    }
    NSData *jsonData = [NSJSONSerialization dataWithJSONObject:msg options:0 error:nil];
    if (!jsonData) {
        close(fd);
        return nil;
    }
    NSMutableData *line = [NSMutableData dataWithData:jsonData];
    const char nl = '\n';
    [line appendBytes:&nl length:1];

    const uint8_t *ptr = (const uint8_t *)line.bytes;
    size_t rem = line.length;
    while (rem > 0) {
        ssize_t n = send(fd, ptr, rem, 0);
        if (n <= 0) {
            close(fd);
            return nil;
        }
        ptr += n;
        rem -= (size_t)n;
    }

    NSMutableData *resp = [NSMutableData data];
    uint8_t buf[4096];
    CFAbsoluteTime deadline = CFAbsoluteTimeGetCurrent() + ((double)effMs / 1000.0);
    while (CFAbsoluteTimeGetCurrent() < deadline) {
        struct pollfd pfd;
        pfd.fd = fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        int waitMs = (int)((deadline - CFAbsoluteTimeGetCurrent()) * 1000.0);
        if (waitMs < 1) waitMs = 1;
        int pr = poll(&pfd, 1, waitMs);
        if (pr <= 0) break;
        ssize_t n = recv(fd, buf, sizeof(buf), 0);
        if (n <= 0) break;
        [resp appendBytes:buf length:(NSUInteger)n];
        if (memchr(buf, '\n', (size_t)n) != NULL) break;
    }
    close(fd);

    if (resp.length == 0) return nil;
    NSData *trimmed = resp;
    const uint8_t *rb = (const uint8_t *)resp.bytes;
    void *nlPos = memchr(rb, '\n', resp.length);
    if (nlPos) {
        trimmed = [NSData dataWithBytesNoCopy:(void *)rb length:(NSUInteger)((const uint8_t *)nlPos - rb) freeWhenDone:NO];
    }
    id parsed = [NSJSONSerialization JSONObjectWithData:trimmed options:0 error:nil];
    return [parsed isKindOfClass:[NSDictionary class]] ? (NSDictionary *)parsed : nil;
}

static BOOL bg_ext_bridge_as_win_in_profile(NSString *asWinId) {
    if (asWinId.length == 0) return NO;
    long long widNum = [asWinId longLongValue];
    if (widNum <= 0) return NO;
    // Exact Chromium SessionID oracle via chrome.windows.getAll (zero script injection,
    // works even when the window's active tab is chrome:// or a restricted page).
    NSDictionary *r = bg_ext_bridge_call(@{
        @"cmd": @"has_window",
        @"windowId": @(widNum),
    }, 600);
    if (r && [r[@"ok"] boolValue]) {
        return [r[@"value"] boolValue];
    }
    // Back-compat with older extension builds without has_window: fall back to viewport oracle.
    NSDictionary *r2 = bg_ext_bridge_call(@{
        @"cmd": @"viewport",
        @"windowId": @(widNum),
    }, 600);
    return r2 && [r2[@"ok"] boolValue];
}

static BOOL bg_ext_bridge_matches_profile(
    const BgBrowserSpec *spec,
    NSString *bundleId,
    pid_t browserPid,
    uint32_t targetWid,
    NSString *profileDir,
    NSString *profileName
) {
    if (!spec || ![bundleId isEqualToString:@"com.google.Chrome"] || browserPid <= 0) return NO;
    NSDictionary *pong = bg_ext_bridge_call(@{ @"cmd": @"ping" }, 450);
    if (!pong || ![pong[@"ok"] boolValue]) return NO;

    if (targetWid > 0) {
        NSString *asWinId = bg_resolve_as_win_id_for_cg_wid(spec, browserPid, targetWid, @"");
        if (asWinId.length > 0 && bg_ext_bridge_as_win_in_profile(asWinId)) return YES;
        return NO;
    }

    if (profileName.length > 0 || profileDir.length > 0) {
        NSMutableDictionary<NSNumber *, NSArray<NSString *> *> *appMeta = [NSMutableDictionary dictionary];
        for (NSRunningApplication *app in [NSWorkspace sharedWorkspace].runningApplications) {
            appMeta[@(app.processIdentifier)] = @[app.localizedName ?: @"", app.bundleIdentifier ?: @""];
        }
        NSDictionary<NSNumber *, NSString *> *widProfiles = bg_chromium_wid_profiles(appMeta);
        NSArray<NSDictionary *> *tabs = bg_as_list_browser_tabs(spec, browserPid, widProfiles);
        NSMutableSet<NSString *> *checked = [NSMutableSet set];
        BOOL sawProfileWindow = NO;
        for (NSDictionary *t in tabs) {
            NSString *wp = t[@"profile"] ?: @"";
            NSString *asId = t[@"windowId"] ?: @"";
            if (asId.length == 0 || [checked containsObject:asId]) continue;
            if (wp.length > 0 && profileName.length > 0 && [[wp lowercaseString] isEqualToString:[profileName lowercaseString]]) {
                [checked addObject:asId];
                sawProfileWindow = YES;
                if (bg_ext_bridge_as_win_in_profile(asId)) return YES;
            }
        }
        if (sawProfileWindow) return NO;
        return profileDir.length > 0 && [[profileDir lowercaseString] isEqualToString:@"default"];
    }

    return YES;
}

uint64_t bgcua_sys_browser_open(
    const uint8_t *url_ptr, size_t url_len,
    const uint8_t *browser_ptr, size_t browser_len,
    const uint8_t *profile_ptr, size_t profile_len,
    const uint8_t *mode_ptr, size_t mode_len,
    uint32_t target_wid,
    double x, double y, double w, double h,
    int64_t timeout_ms
) {
    @autoreleasepool {
        NSString *url = nsstr_from_slice(url_ptr, url_len);
        NSString *browserQuery = nsstr_from_slice(browser_ptr, browser_len);
        NSString *profileQuery = nsstr_from_slice(profile_ptr, profile_len);
        NSString *mode = [nsstr_from_slice(mode_ptr, mode_len) lowercaseString];
        if (mode.length == 0) mode = @"window";

        const BgBrowserSpec *spec = bg_spec_for_query(browserQuery);
        if (!spec) {
            return buf_store_json(@{ @"ok": @NO, @"error": @"No supported browser found" });
        }
        NSString *appName = [NSString stringWithUTF8String:spec->name];
        NSString *bundleId = [NSString stringWithUTF8String:spec->bundle_id];

        NSString *profileDir = nil;
        NSString *profileName = @"";
        if (profileQuery.length > 0 && spec->is_chromium) {
            NSDictionary *pEntry = bg_resolve_profile_entry(spec, profileQuery);
            if (!pEntry) {
                return buf_store_json(@{
                    @"ok": @NO,
                    @"error": [NSString stringWithFormat:@"Profile '%@' not found in %@. Run bgcua_profiles to list available profiles.", profileQuery, appName],
                });
            }
            profileDir = pEntry[@"profileDir"];
            profileName = pEntry[@"name"] ?: profileDir;
        }

        pid_t browserPid = bg_primary_browser_pid(bundleId);

        // Snapshot exact foreground process + window before opening!
        BgFocusSnap prevFocus = bg_focus_snapshot();
        NSString *prevAsWinId = nil;
        if (browserPid > 0 && prevFocus.valid && prevFocus.pid == browserPid && prevFocus.wid > 0) {
            prevAsWinId = bg_resolve_as_win_id_for_cg_wid(spec, browserPid, prevFocus.wid, @"");
        }

        // Fast-path Tier 0 (mathematically zero-flashbang via first-party Chrome bridge):
        // 1) In mode="tab": calls chrome.tabs.create({ windowId, url, active: false }) ->
        //    Chromium OpenTabHelper sets kNewBackgroundTab + AddTabTypes::ADD_NONE + kNoAction:
        //    ZERO NSWindow creations, ZERO Show/ShowInactive, ZERO orderWindow, ZERO NSApp activate!
        // 2) In mode="window": calls chrome.windows.create({ url, focused: false }) under BgFocusGuard ->
        //    Chromium calls ScopedPinBrowserAtFront + ShowInactive().
        if (browserPid > 0 && bg_ext_bridge_matches_profile(spec, bundleId, browserPid, target_wid, profileDir, profileName)) {
            if ([mode isEqualToString:@"tab"]) {
                NSString *asWinId = (target_wid > 0) ? bg_resolve_as_win_id_for_cg_wid(spec, browserPid, target_wid, @"") : nil;
                NSMutableDictionary *tabReq = [@{ @"cmd": @"make_tab", @"url": url } mutableCopy];
                if (asWinId.length > 0 && [asWinId longLongValue] > 0) {
                    tabReq[@"windowId"] = @([asWinId longLongValue]);
                }
                NSDictionary *tabRes = bg_ext_bridge_call(tabReq, 4000);
                if (tabRes && [tabRes[@"ok"] boolValue] && [tabRes[@"value"] isKindOfClass:[NSArray class]]) {
                    NSArray *vals = tabRes[@"value"];
                    if (vals.count >= 2) {
                        NSString *extAsWinId = [NSString stringWithFormat:@"%lld", [vals[0] longLongValue]];
                        NSString *extTabId = [NSString stringWithFormat:@"%lld", [vals[1] longLongValue]];
                        uint32_t resolvedWid = target_wid;
                        if (resolvedWid == 0) {
                            for (NSDictionary *t in bg_as_list_browser_tabs(spec, browserPid, @{})) {
                                if ([t[@"windowId"] isEqualToString:extAsWinId]) {
                                    resolvedWid = [t[@"wid"] unsignedIntValue];
                                    break;
                                }
                            }
                        }
                        if (resolvedWid > 0) {
                            BOOL loaded = bg_wait_for_load(spec, browserPid, resolvedWid, extAsWinId, extTabId, timeout_ms);
                            return buf_store_json(@{
                                @"ok": @YES,
                                @"wid": @(resolvedWid),
                                @"pid": @(browserPid),
                                @"browser": appName,
                                @"bundleId": bundleId,
                                @"profile": profileName ?: @"",
                                @"asWindowId": extAsWinId,
                                @"tabId": extTabId,
                                @"loaded": @(loaded),
                                @"method": @"ext_bg_tab",
                            });
                        }
                    }
                }
            }

            CGRect disp = CGDisplayBounds(CGMainDisplayID());
            double dispW = disp.size.width > 400.0 ? disp.size.width : 1440.0;
            double dispH = disp.size.height > 400.0 ? disp.size.height : 900.0;
            double bw = fmin(fmax(w > 0.0 ? w : 1200.0, 400.0), dispW - 80.0);
            double bh = fmin(fmax(h > 0.0 ? h : 800.0, 300.0), dispH - 100.0);
            NSSet<NSNumber *> *beforeWidsExt = bg_wids_for_pid(browserPid);
            BgFocusGuard extGuard;
            bg_focus_guard_start(&extGuard, prevFocus, browserPid, bundleId, beforeWidsExt, 0);
            NSDictionary *extRes = bg_ext_bridge_call(@{
                @"cmd": @"make_window",
                @"url": url,
                @"left": @(40),
                @"top": @(60),
                @"width": @((long)llround(bw)),
                @"height": @((long)llround(bh)),
            }, 4000);
            if (extRes && [extRes[@"ok"] boolValue] && [extRes[@"value"] isKindOfClass:[NSArray class]]) {
                NSArray *vals = extRes[@"value"];
                if (vals.count >= 2) {
                    NSString *extAsWinId = [NSString stringWithFormat:@"%lld", [vals[0] longLongValue]];
                    NSString *extTabId = [NSString stringWithFormat:@"%lld", [vals[1] longLongValue]];
                    uint32_t newExtWid = 0;
                    CFAbsoluteTime findDeadline = CFAbsoluteTimeGetCurrent() + 2.0;
                    while (CFAbsoluteTimeGetCurrent() < findDeadline) {
                        NSSet<NSNumber *> *nowWids = bg_wids_for_pid(browserPid);
                        for (NSNumber *wn in nowWids) {
                            if (![beforeWidsExt containsObject:wn]) {
                                newExtWid = wn.unsignedIntValue;
                                break;
                            }
                        }
                        if (newExtWid != 0) break;
                        usleep(5000);
                    }
                    if (newExtWid == 0) {
                        for (NSDictionary *t in bg_as_list_browser_tabs(spec, browserPid, @{})) {
                            if ([t[@"windowId"] isEqualToString:extAsWinId]) {
                                newExtWid = [t[@"wid"] unsignedIntValue];
                                break;
                            }
                        }
                    }
                    if (newExtWid > 0) {
                        bg_focus_guard_set_avoid(&extGuard, newExtWid);
                        BOOL loaded = bg_wait_for_load(spec, browserPid, newExtWid, extAsWinId, extTabId, timeout_ms);
                        bg_finalize_guarded_browser_op(prevFocus, browserPid, appName, newExtWid, extAsWinId, prevAsWinId, &extGuard);
                        bg_focus_guard_stop(&extGuard);
                        return buf_store_json(@{
                            @"ok": @YES,
                            @"wid": @(newExtWid),
                            @"pid": @(browserPid),
                            @"browser": appName,
                            @"bundleId": bundleId,
                            @"profile": profileName ?: @"",
                            @"asWindowId": extAsWinId,
                            @"tabId": extTabId,
                            @"loaded": @(loaded),
                            @"method": @"ext_show_inactive",
                        });
                    }
                }
            }
            bg_focus_guard_stop(&extGuard);
        }

        // Mode: "tab" — open a background tab inside an existing window (preserving user's active tab and focus!)
        if ([mode isEqualToString:@"tab"]) {
            if (browserPid <= 0) {
                return buf_store_json(@{ @"ok": @NO, @"error": [NSString stringWithFormat:@"%@ is not running; use mode='window' to open a window first", appName] });
            }
            if (target_wid > 0) {
                // If caller passed a specific wid belonging to another instance of the same browser, follow its exact PID.
                CFArrayRef rawW = CGWindowListCopyWindowInfo(kCGWindowListOptionIncludingWindow, target_wid);
                if (rawW) {
                    NSArray *arrW = (__bridge_transfer NSArray *)rawW;
                    if (arrW.count > 0) {
                        pid_t ownerPid = (pid_t)[arrW[0][(id)kCGWindowOwnerPID] intValue];
                        if (ownerPid > 0) browserPid = ownerPid;
                    }
                }
            }
            NSString *asWinId = (target_wid > 0) ? bg_resolve_as_win_id_for_cg_wid(spec, browserPid, target_wid, @"") : nil;
            if (!asWinId) {
                // Pick the back-most window of this browser (or matching profile)
                NSArray<NSDictionary *> *tabs = bg_as_list_browser_tabs(spec, browserPid, @{});
                for (NSDictionary *t in [tabs reverseObjectEnumerator]) {
                    if (profileName.length == 0 || [[t[@"profile"] lowercaseString] isEqualToString:[profileName lowercaseString]]) {
                        asWinId = t[@"windowId"];
                        target_wid = [t[@"wid"] unsignedIntValue];
                        break;
                    }
                }
            }
            if (!asWinId) {
                return buf_store_json(@{ @"ok": @NO, @"error": @"No target browser window found for mode='tab'" });
            }
            BgFocusGuard guard;
            bg_focus_guard_start(&guard, prevFocus, browserPid, bundleId, nil, (prevFocus.wid != target_wid) ? target_wid : 0);

            NSString *err = nil;
            NSString *src = nil;
            if (spec->is_chromium) {
                // NEVER call `set index of w to origWinIdx` in Chromium: WindowAppleScript::setOrderedIndex:
                // calls [NSApp.orderedWindows.firstObject makeKeyWindow], forcing Chrome to global front.
                src = [NSString stringWithFormat:
                    @"tell application \"%@\"\n"
                    @"  set w to window id %@\n"
                    @"  set prevIdx to active tab index of w\n"
                    @"  set t to make new tab at end of tabs of w with properties {URL:\"%@\"}\n"
                    @"  set tid to (id of t as text)\n"
                    @"  set active tab index of w to prevIdx\n"
                    @"  return tid\n"
                    @"end tell",
                    bg_as_escape(appName), asWinId, bg_as_escape(url)];
            } else {
                src = [NSString stringWithFormat:
                    @"tell application \"%@\"\n"
                    @"  set w to window id %@\n"
                    @"  set prevTab to current tab of w\n"
                    @"  set t to make new tab at end of tabs of w with properties {URL:\"%@\"}\n"
                    @"  set tid to (index of t as text)\n"
                    @"  set current tab of w to prevTab\n"
                    @"  return tid\n"
                    @"end tell",
                    bg_as_escape(appName), asWinId, bg_as_escape(url)];
            }
            NSAppleEventDescriptor *res = bg_run_applescript_for_pid(src, browserPid, &err);
            if (!res || err) {
                bg_focus_guard_stop(&guard);
                return buf_store_json(@{ @"ok": @NO, @"error": err ?: @"Failed to create tab" });
            }
            NSString *newTabId = res.stringValue ?: @"";
            BOOL loaded = bg_wait_for_load(spec, browserPid, target_wid, asWinId, newTabId, timeout_ms);
            bg_finalize_guarded_browser_op(
                prevFocus, browserPid, appName,
                (prevFocus.wid != target_wid) ? target_wid : 0,
                asWinId, prevAsWinId, &guard
            );
            bg_focus_guard_stop(&guard);
            return buf_store_json(@{
                @"ok": @YES,
                @"wid": @(target_wid),
                @"pid": @(browserPid),
                @"browser": appName,
                @"bundleId": bundleId,
                @"profile": profileName,
                @"asWindowId": asWinId,
                @"tabId": newTabId,
                @"loaded": @(loaded),
                @"method": @"native_tab",
            });
        }

        // Mode: "window" — open a new window in ANY profile, immediately tuck behind Dock, push to back, and guard focus continuously!
        NSSet<NSNumber *> *beforeWids = bg_wids_for_pid(browserPid);
        NSMutableSet<NSString *> *beforeAsIds = [NSMutableSet set];
        if (browserPid > 0) {
            NSString *s = [NSString stringWithFormat:
                @"tell application \"%@\" to try\n"
                @"  set ids to id of every window\n"
                @"  set AppleScript's text item delimiters to \",\"\n"
                @"  return ids as text\n"
                @"on error\n  return \"\"\nend try",
                bg_as_escape(appName)];
            NSAppleEventDescriptor *d = bg_run_applescript_for_pid(s, browserPid, nil);
            NSString *csv = d.stringValue ?: @"";
            for (NSString *part in [csv componentsSeparatedByString:@","]) {
                NSString *tr = [part stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
                if (tr.length > 0) [beforeAsIds addObject:tr];
            }
        }

        // Start high-priority sub-ms SkyLight focus guard BEFORE spawning browser so Chrome cannot hold foreground!
        BgFocusGuard guard;
        bg_focus_guard_start(&guard, prevFocus, browserPid, bundleId, beforeWids, 0);

        NSString *createdAsWinId = nil;
        if (spec->is_chromium) {
            NSString *exePath = [[NSString stringWithUTF8String:spec->app_path]
                stringByAppendingPathComponent:[NSString stringWithUTF8String:spec->exe_rel]];
            if (![[NSFileManager defaultManager] isExecutableFileAtPath:exePath]) {
                bg_focus_guard_stop(&guard);
                return buf_store_json(@{ @"ok": @NO, @"error": [NSString stringWithFormat:@"Browser executable not found at %@", exePath] });
            }
            NSMutableArray<NSString *> *argObjs = [NSMutableArray arrayWithObject:exePath];
            if (profileDir.length > 0) {
                [argObjs addObject:[NSString stringWithFormat:@"--profile-directory=%@", profileDir]];
            }
            [argObjs addObject:@"--new-window"];
            [argObjs addObject:url];

            char **argv = (char **)calloc(argObjs.count + 1, sizeof(char *));
            for (NSUInteger i = 0; i < argObjs.count; i++) {
                argv[i] = strdup([argObjs[i] UTF8String]);
            }
            posix_spawn_file_actions_t fa;
            posix_spawn_file_actions_init(&fa);
            posix_spawn_file_actions_addopen(&fa, STDOUT_FILENO, "/dev/null", O_WRONLY, 0);
            posix_spawn_file_actions_addopen(&fa, STDERR_FILENO, "/dev/null", O_WRONLY, 0);
            pid_t childPid = 0;
            int spErr = posix_spawn(&childPid, [exePath UTF8String], &fa, NULL, argv, environ);
            posix_spawn_file_actions_destroy(&fa);
            for (NSUInteger i = 0; i < argObjs.count; i++) free(argv[i]);
            free(argv);
            if (spErr != 0) {
                bg_focus_guard_stop(&guard);
                return buf_store_json(@{ @"ok": @NO, @"error": [NSString stringWithFormat:@"Failed to spawn %@ (errno=%d)", appName, spErr] });
            }
        } else {
            // Safari / Safari Technology Preview
            NSString *err = nil;
            NSString *s = [NSString stringWithFormat:
                @"tell application \"%@\"\n"
                @"  make new document with properties {URL:\"%@\"}\n"
                @"  return (id of front window as text)\n"
                @"end tell",
                bg_as_escape(appName), bg_as_escape(url)];
            NSAppleEventDescriptor *res = bg_run_applescript_for_pid(s, browserPid, &err);
            if (!res || err) {
                bg_focus_guard_stop(&guard);
                return buf_store_json(@{ @"ok": @NO, @"error": err ?: @"Failed to open Safari window" });
            }
            createdAsWinId = res.stringValue ?: @"";
        }

        // Tight 2ms poll loop: detect new window, tuck behind Dock, push to back (guard thread keeps focus continuously!)
        uint32_t newWid = 0;
        NSString *detectedProfile = profileName;
        CFAbsoluteTime deadline = CFAbsoluteTimeGetCurrent() + 8.0;
        while (CFAbsoluteTimeGetCurrent() < deadline) {
            if (browserPid <= 0) {
                pid_t candPid = bg_primary_browser_pid(bundleId);
                if (candPid > 0) {
                    browserPid = candPid;
                    bg_focus_guard_set_browser_pid(&guard, browserPid);
                }
            }
            if (browserPid > 0) {
                NSSet<NSNumber *> *now = bg_wids_for_pid(browserPid);
                for (NSNumber *wn in now) {
                    if ([beforeWids containsObject:wn]) continue;
                    uint32_t cand = wn.unsignedIntValue;
                    AXUIElementRef axw = ax_find_window(cand, browserPid, @"");
                    if (!axw) continue;
                    NSString *sub = ax_copy_string(axw, kAXSubroleAttribute) ?: @"";
                    if ([sub isEqualToString:@"AXStandardWindow"]) {
                        newWid = cand;
                        bg_focus_guard_set_avoid(&guard, newWid);
                        CGSize sz = CGSizeMake(w, h);
                        CGPoint pt = CGPointMake(x, y);
                        AXValueRef szVal = AXValueCreate(kAXValueTypeCGSize, &sz);
                        AXValueRef ptVal = AXValueCreate(kAXValueTypeCGPoint, &pt);
                        if (szVal) { AXUIElementSetAttributeValue(axw, kAXSizeAttribute, szVal); CFRelease(szVal); }
                        if (ptVal) { AXUIElementSetAttributeValue(axw, kAXPositionAttribute, ptVal); CFRelease(ptVal); }
                        if (detectedProfile.length == 0 && spec->is_chromium) {
                            NSString *axT = ax_copy_string(axw, kAXTitleAttribute) ?: @"";
                            NSString *marker = [NSString stringWithFormat:@" - %s - ", spec->name];
                            NSRange r = [axT rangeOfString:marker options:NSBackwardsSearch];
                            if (r.location != NSNotFound) {
                                detectedProfile = [axT substringFromIndex:(r.location + r.length)];
                            }
                        }
                        CFRelease(axw);
                        break;
                    }
                    CFRelease(axw);
                }
            }
            if (newWid != 0) break;
            usleep(2000);
        }

        if (newWid == 0) {
            bg_focus_guard_stop(&guard);
            return buf_store_json(@{ @"ok": @NO, @"error": @"The new browser window never appeared" });
        }

        // Single combined AppleScript: resolve new window ID, set Dock-tucked bounds, push to VERY BACK, and restore prevAsWinId if same browser!
        NSString *newAsWinId = createdAsWinId;
        NSString *newTabId = @"";
        if (browserPid > 0) {
            long bx1 = llround(x), by1 = llround(y), bx2 = llround(x + w), by2 = llround(y + h);
            NSString *reorderLines = spec->is_chromium
                ? @""
                : [NSString stringWithFormat:
                    @"  set n to count of windows\n  set index of w to n\n%@",
                    (prevAsWinId.length > 0 && prevFocus.pid == browserPid)
                        ? [NSString stringWithFormat:@"  try\n    set index of window id %@ to 1\n  end try\n", prevAsWinId]
                        : @""];

            if (newAsWinId.length == 0) {
                NSMutableArray<NSString *> *quotedIds = [NSMutableArray array];
                for (NSString *bidStr in beforeAsIds) {
                    [quotedIds addObject:[NSString stringWithFormat:@"\"%@\"", bg_as_escape(bidStr)]];
                }
                NSString *beforeList = [quotedIds componentsJoinedByString:@", "];
                NSString *tabExpr = spec->is_chromium ? @"(id of active tab of w as text)" : @"(index of current tab of w as text)";
                NSString *combinedSrc = [NSString stringWithFormat:
                    @"tell application \"%@\" to try\n"
                    @"  set beforeIds to {%@}\n"
                    @"  set targetW to missing value\n"
                    @"  repeat with w in windows\n"
                    @"    set widStr to (id of w as text)\n"
                    @"    if beforeIds does not contain widStr then\n"
                    @"      set targetW to w\n"
                    @"      exit repeat\n"
                    @"    end if\n"
                    @"  end repeat\n"
                    @"  if targetW is missing value then return \"\"\n"
                    @"  set widNum to id of targetW\n"
                    @"  set w to window id widNum\n"
                    @"  set widOut to (widNum as text)\n"
                    @"  set tabOut to %@\n"
                    @"  set bounds of w to {%ld, %ld, %ld, %ld}\n"
                    @"%@"
                    @"  return widOut & \"|\" & tabOut\n"
                    @"on error\n  return \"\"\nend try",
                    bg_as_escape(appName), beforeList, tabExpr, bx1, by1, bx2, by2, reorderLines];
                NSAppleEventDescriptor *cDesc = bg_run_applescript_for_pid(combinedSrc, browserPid, nil);
                NSString *cRaw = cDesc.stringValue ?: @"";
                NSArray<NSString *> *parts = [cRaw componentsSeparatedByString:@"|"];
                if (parts.count >= 1 && parts[0].length > 0) newAsWinId = parts[0];
                if (parts.count >= 2) newTabId = parts[1];
            } else {
                NSString *tabExpr = spec->is_chromium ? @"(id of active tab of w as text)" : @"(index of current tab of w as text)";
                NSString *tuckSrc = [NSString stringWithFormat:
                    @"tell application \"%@\" to try\n"
                    @"  set w to window id %@\n"
                    @"  set tabOut to %@\n"
                    @"  set bounds of w to {%ld, %ld, %ld, %ld}\n"
                    @"%@"
                    @"  return tabOut\n"
                    @"on error\n  return \"\"\nend try",
                    bg_as_escape(appName), newAsWinId, tabExpr, bx1, by1, bx2, by2, reorderLines];
                NSAppleEventDescriptor *tDesc = bg_run_applescript_for_pid(tuckSrc, browserPid, nil);
                newTabId = tDesc.stringValue ?: @"";
            }
            if (newAsWinId.length == 0) {
                newAsWinId = bg_resolve_as_win_id_for_cg_wid(spec, browserPid, newWid, @"");
            }
        }

        // Enforce Dock-tucked AX position/size (in case browser clamped bounds to visibleFrame)
        AXUIElementRef axw2 = ax_find_window(newWid, browserPid, @"");
        if (axw2) {
            CGSize sz = CGSizeMake(w, h);
            CGPoint pt = CGPointMake(x, y);
            AXValueRef szVal = AXValueCreate(kAXValueTypeCGSize, &sz);
            AXValueRef ptVal = AXValueCreate(kAXValueTypeCGPoint, &pt);
            if (szVal) { AXUIElementSetAttributeValue(axw2, kAXSizeAttribute, szVal); CFRelease(szVal); }
            if (ptVal) { AXUIElementSetAttributeValue(axw2, kAXPositionAttribute, ptVal); CFRelease(ptVal); }
            CFRelease(axw2);
        }

        BOOL loaded = bg_wait_for_load(spec, browserPid, newWid, newAsWinId ?: @"", newTabId, timeout_ms);
        // Verify Dock-tucked position survived page load (Chrome sometimes adjusts frame on first paint),
        // unless the user intentionally hopped into the browser during load.
        if (atomic_load_explicit(&guard.userYielded, memory_order_relaxed) == 0) {
            AXUIElementRef axw3 = ax_find_window(newWid, browserPid, @"");
            if (axw3) {
                NSDictionary *curR = ax_copy_rect_dict(axw3);
                if (curR && fabs([curR[@"y"] doubleValue] - y) > 10.0) {
                    CGPoint pt = CGPointMake(x, y);
                    AXValueRef ptVal = AXValueCreate(kAXValueTypeCGPoint, &pt);
                    if (ptVal) { AXUIElementSetAttributeValue(axw3, kAXPositionAttribute, ptVal); CFRelease(ptVal); }
                }
                CFRelease(axw3);
            }
        }

        // Final z-order & focus verification before stopping the guard (closes paint-time raise/flash gap,
        // including when the frontmost app has wid == 0 such as Finder/loginwindow).
        bg_finalize_guarded_browser_op(prevFocus, browserPid, appName, newWid, newAsWinId, prevAsWinId, &guard);

        bg_focus_guard_stop(&guard);
        return buf_store_json(@{
            @"ok": @YES,
            @"wid": @(newWid),
            @"pid": @(browserPid),
            @"browser": appName,
            @"bundleId": bundleId,
            @"profile": detectedProfile ?: @"",
            @"asWindowId": newAsWinId ?: @"",
            @"tabId": newTabId ?: @"",
            @"loaded": @(loaded),
            @"method": @"native_window",
        });
    }
}

static AXUIElementRef bg_find_address_bar(AXUIElementRef axWin) {
    NSMutableArray *q = [NSMutableArray arrayWithObject:(__bridge id)axWin];
    NSUInteger head = 0;
    int visited = 0;
    while (head < q.count && visited < 400) {
        AXUIElementRef el = (__bridge AXUIElementRef)q[head++];
        visited++;
        NSString *r = ax_copy_string(el, kAXRoleAttribute) ?: @"";
        if ([r isEqualToString:@"AXWebArea"]) continue;
        if ([r isEqualToString:@"AXTextField"]) {
            NSString *t = [ax_copy_string(el, kAXTitleAttribute) ?: @"" lowercaseString];
            NSString *d = [ax_copy_string(el, kAXDescriptionAttribute) ?: @"" lowercaseString];
            if ([t containsString:@"address"] || [d containsString:@"address"] ||
                [t containsString:@"url"] || [d containsString:@"url"] ||
                [t containsString:@"location"] || [d containsString:@"location"]) {
                CFRetain(el);
                return el;
            }
        }
        for (id k in ax_copy_children(el)) [q addObject:k];
    }
    return NULL;
}

static AXUIElementRef bg_find_omnibox_first_match(AXUIElementRef axWin, NSString *urlHint, BOOL requireHint) {
    NSMutableArray *q = [NSMutableArray arrayWithObject:(__bridge id)axWin];
    NSUInteger head = 0;
    int visited = 0;
    AXUIElementRef anyFirst = NULL;
    NSString *hintLow = [urlHint lowercaseString];
    while (head < q.count && visited < 700) {
        AXUIElementRef el = (__bridge AXUIElementRef)q[head++];
        visited++;
        NSString *r = ax_copy_string(el, kAXRoleAttribute) ?: @"";
        if ([r isEqualToString:@"AXWebArea"]) continue;
        if ([r isEqualToString:@"AXStaticText"]) {
            CFTypeRef vr = NULL;
            NSString *v = @"";
            if (AXUIElementCopyAttributeValue(el, kAXValueAttribute, &vr) == kAXErrorSuccess && vr) {
                v = ax_extract_value_string((__bridge_transfer id)vr) ?: @"";
            }
            if ([v containsString:@"1 of "]) {
                if (hintLow.length > 0 && [[v lowercaseString] containsString:hintLow]) {
                    if (anyFirst) CFRelease(anyFirst);
                    CFRetain(el);
                    return el;
                }
                if (!requireHint && !anyFirst) { anyFirst = el; CFRetain(anyFirst); }
            }
        }
        for (id k in ax_copy_children(el)) [q addObject:k];
    }
    return anyFirst;
}

int32_t bgcua_sys_press_key_bg(
    int32_t pid, uint32_t wid,
    const uint8_t *title_ptr, size_t title_len,
    uint16_t keycode, uint64_t flags_mask
);

uint64_t bgcua_sys_browser_navigate(
    uint32_t wid, int32_t pid,
    const uint8_t *bundle_ptr, size_t bundle_len,
    const uint8_t *title_ptr, size_t title_len,
    const uint8_t *as_win_ptr, size_t as_win_len,
    const uint8_t *tab_id_ptr, size_t tab_id_len,
    const uint8_t *url_ptr, size_t url_len,
    int64_t timeout_ms
) {
    @autoreleasepool {
        NSString *bundleId = nsstr_from_slice(bundle_ptr, bundle_len);
        NSString *title = nsstr_from_slice(title_ptr, title_len);
        NSString *asWinId = nsstr_from_slice(as_win_ptr, as_win_len);
        NSString *tabId = nsstr_from_slice(tab_id_ptr, tab_id_len);
        NSString *url = nsstr_from_slice(url_ptr, url_len);

        const BgBrowserSpec *spec = bg_spec_for_bundle(bundleId);
        if (spec && asWinId.length == 0 && wid > 0 && pid > 0) {
            asWinId = bg_resolve_as_win_id_for_cg_wid(spec, pid, wid, title) ?: @"";
        }

        BgFocusSnap prev = bg_focus_snapshot();
        NSString *prevAsWinId = nil;
        if (spec && pid > 0 && prev.valid && prev.pid == pid && prev.wid > 0 && prev.wid != wid) {
            prevAsWinId = bg_resolve_as_win_id_for_cg_wid(spec, pid, prev.wid, @"");
        }
        NSString *appName = spec ? [NSString stringWithUTF8String:spec->name] : @"";
        BgFocusGuard guard;
        int guarding = (prev.valid && pid > 0 && prev.wid != wid);
        if (guarding) {
            bg_focus_guard_start(&guard, prev, pid, bundleId, nil, wid);
        }

        // Tier 1 (0ms focus steal, works on active AND non-active tabs!):
        // Browser-internal schemes (chrome://, brave://, edge://, vivaldi://, arc://, about:) cannot be navigated
        // via window.location.assign (SecurityError); use PID-targeted Apple Events URL property directly under BgFocusGuard!
        if (spec && asWinId.length > 0) {
            NSString *urlLow = [url lowercaseString];
            BOOL isInternalScheme = [urlLow hasPrefix:@"chrome://"] ||
                [urlLow hasPrefix:@"brave://"] ||
                [urlLow hasPrefix:@"edge://"] ||
                [urlLow hasPrefix:@"vivaldi://"] ||
                [urlLow hasPrefix:@"arc://"] ||
                [urlLow hasPrefix:@"about:"];
            if (isInternalScheme) {
                NSString *setSrc = nil;
                if (tabId.length > 0) {
                    setSrc = spec->is_chromium
                        ? [NSString stringWithFormat:@"tell application \"%@\" to set URL of tab id %@ of window id %@ to \"%@\"", bg_as_escape(appName), tabId, asWinId, bg_as_escape(url)]
                        : [NSString stringWithFormat:@"tell application \"%@\" to set URL of tab %@ of window id %@ to \"%@\"", bg_as_escape(appName), tabId, asWinId, bg_as_escape(url)];
                } else {
                    setSrc = spec->is_chromium
                        ? [NSString stringWithFormat:@"tell application \"%@\" to set URL of active tab of window id %@ to \"%@\"", bg_as_escape(appName), asWinId, bg_as_escape(url)]
                        : [NSString stringWithFormat:@"tell application \"%@\" to set URL of current tab of window id %@ to \"%@\"", bg_as_escape(appName), asWinId, bg_as_escape(url)];
                }
                NSString *setErr = nil;
                (void)bg_run_applescript_for_pid(setSrc, pid, &setErr);
                if (!setErr) {
                    BOOL loaded = bg_wait_for_load(spec, pid, wid, asWinId, tabId, timeout_ms);
                    if (guarding) {
                        bg_finalize_guarded_browser_op(prev, pid, appName, wid, asWinId, prevAsWinId, &guard);
                        bg_focus_guard_stop(&guard);
                    }
                    return buf_store_json(@{
                        @"ok": @YES,
                        @"loaded": @(loaded),
                        @"method": @"apple_events_internal_url",
                    });
                }
            }
            // Snapshot current URL before triggering async window.location.assign so bg_wait_for_load_after_nav
            // does not return YES on the stale previous page before Chrome flips loading=true.
            NSString *prevUrl = nil;
            if (spec->is_chromium) {
                NSString *tabTarget = (tabId.length > 0)
                    ? [NSString stringWithFormat:@"tab id %@ of window id %@", tabId, asWinId]
                    : [NSString stringWithFormat:@"active tab of window id %@", asWinId];
                NSString *getPrev = [NSString stringWithFormat:@"tell application \"%@\" to get URL of %@", bg_as_escape(appName), tabTarget];
                NSAppleEventDescriptor *pd = bg_run_applescript_for_pid(getPrev, pid, nil);
                if (pd && pd.stringValue.length > 0) prevUrl = pd.stringValue;
            }
            NSString *js = [NSString stringWithFormat:@"window.location.assign(%@); 'ok'", bg_js_literal(url)];
            NSDictionary *r = bg_exec_tab_js(spec, pid, asWinId, tabId, js);
            if ([r[@"ok"] boolValue]) {
                BOOL loaded = bg_wait_for_load_after_nav(spec, pid, wid, asWinId, tabId, prevUrl, timeout_ms);
                if (guarding) {
                    bg_finalize_guarded_browser_op(prev, pid, appName, wid, asWinId, prevAsWinId, &guard);
                    bg_focus_guard_stop(&guard);
                }
                return buf_store_json(@{
                    @"ok": @YES,
                    @"loaded": @(loaded),
                    @"method": @"apple_events_js",
                });
            }

            // Tier 1.5 (zero-raise chrome.tabs.update via first-party bridge when available — never calls Browser::OpenURLFromTab SHOW_WINDOW)
            if ([bundleId isEqualToString:@"com.google.Chrome"]) {
                int navMs = (int)MIN(MAX(timeout_ms, 2000), 20000);
                NSDictionary *extNav = nil;
                if (tabId.length > 0 && [tabId longLongValue] > 0) {
                    extNav = bg_ext_bridge_call(@{
                        @"cmd": @"load_tab",
                        @"tabId": @([tabId longLongValue]),
                        @"url": url,
                        @"timeoutMs": @(navMs),
                    }, navMs + 1000);
                } else if (asWinId.length > 0 && [asWinId longLongValue] > 0) {
                    extNav = bg_ext_bridge_call(@{
                        @"cmd": @"load",
                        @"windowId": @([asWinId longLongValue]),
                        @"url": url,
                        @"timeoutMs": @(navMs),
                    }, navMs + 1000);
                }
                if (extNav && [extNav[@"ok"] boolValue]) {
                    BOOL loaded = [extNav[@"value"] boolValue];
                    if (guarding) {
                        bg_finalize_guarded_browser_op(prev, pid, appName, wid, asWinId, prevAsWinId, &guard);
                        bg_focus_guard_stop(&guard);
                    }
                    return buf_store_json(@{
                        @"ok": @YES,
                        @"loaded": @(loaded),
                        @"method": @"ext_tabs_update",
                    });
                }
            }

            // Tier 2 (PID-targeted exact URL via Apple Events — works on ALL profiles even with JS-AE OFF,
            // works on active & non-active tabs, never mangles URLs via omnibox autocomplete, and avoids omnibox focus popups!).
            NSString *setSrc = nil;
            if (tabId.length > 0) {
                setSrc = spec->is_chromium
                    ? [NSString stringWithFormat:@"tell application \"%@\" to set URL of tab id %@ of window id %@ to \"%@\"", bg_as_escape(appName), tabId, asWinId, bg_as_escape(url)]
                    : [NSString stringWithFormat:@"tell application \"%@\" to set URL of tab %@ of window id %@ to \"%@\"", bg_as_escape(appName), tabId, asWinId, bg_as_escape(url)];
            } else {
                setSrc = spec->is_chromium
                    ? [NSString stringWithFormat:@"tell application \"%@\" to set URL of active tab of window id %@ to \"%@\"", bg_as_escape(appName), asWinId, bg_as_escape(url)]
                    : [NSString stringWithFormat:@"tell application \"%@\" to set URL of current tab of window id %@ to \"%@\"", bg_as_escape(appName), asWinId, bg_as_escape(url)];
            }
            NSString *setErr = nil;
            (void)bg_run_applescript_for_pid(setSrc, pid, &setErr);
            if (!setErr) {
                BOOL loaded = bg_wait_for_load(spec, pid, wid, asWinId, tabId, timeout_ms);
                if (guarding) {
                    bg_finalize_guarded_browser_op(prev, pid, appName, wid, asWinId, prevAsWinId, &guard);
                    bg_focus_guard_stop(&guard);
                }
                return buf_store_json(@{
                    @"ok": @YES,
                    @"loaded": @(loaded),
                    @"method": @"apple_events_url",
                });
            }
            // If explicitly targeting a non-active tab and Apple Events failed, do NOT steal the user's active tab!
            if (tabId.length > 0) {
                NSArray<NSDictionary *> *tabs = bg_as_list_browser_tabs(spec, pid, @{});
                for (NSDictionary *t in tabs) {
                    if ([t[@"windowId"] isEqualToString:asWinId] && [t[@"tabId"] isEqualToString:tabId] && ![t[@"active"] boolValue]) {
                        if (guarding) bg_focus_guard_stop(&guard);
                        return buf_store_json(@{ @"ok": @NO, @"error": setErr ?: @"Failed to navigate non-active tab" });
                    }
                }
            }
        }

        // Tier 3 (last-resort fallback when asWinId is unavailable): Pure AX Omnibox Navigation!
        if (wid > 0 && pid > 0) {
            AXUIElementRef axWin = ax_find_window(wid, pid, title);
            if (axWin) {
                AXUIElementRef addr = bg_find_address_bar(axWin);
                if (addr) {
                    NSURL *parsedUrl = [NSURL URLWithString:url];
                    NSString *hostPort = parsedUrl.host ?: url;
                    if (parsedUrl.port) hostPort = [NSString stringWithFormat:@"%@:%@", parsedUrl.host, parsedUrl.port];
                    NSString *pathPart = (parsedUrl.path.length > 1) ? parsedUrl.path : @"";
                    NSString *fullHint = [NSString stringWithFormat:@"%@%@", hostPort, pathPart];

                    AXUIElementSetAttributeValue(addr, kAXFocusedAttribute, kCFBooleanTrue);
                    usleep(40000);
                    AXError se = AXUIElementSetAttributeValue(addr, kAXValueAttribute, (__bridge CFStringRef)url);
                    if (se == kAXErrorSuccess) {
                        // Only click an autocomplete match if it strictly contains the target host+path;
                        // never blindly click an unrelated "1 of N" row (which can navigate to a wrong/404 page).
                        AXUIElementRef match = NULL;
                        for (int tries = 0; tries < 10; tries++) {
                            usleep(35000);
                            match = bg_find_omnibox_first_match(axWin, fullHint, YES);
                            if (match) break;
                        }
                        BOOL submitted = NO;
                        if (match) {
                            submitted = (AXUIElementPerformAction(match, kAXPressAction) == kAXErrorSuccess);
                            CFRelease(match);
                        }
                        if (!submitted) {
                            (void)bgcua_sys_press_key_bg(pid, wid, title_ptr, title_len, 36, 0);
                            submitted = YES;
                        }
                        CFRelease(addr);
                        CFRelease(axWin);

                        BOOL started = NO;
                        if (submitted) {
                            NSString *hintLow = [fullHint lowercaseString];
                            for (int c = 0; c < 12; c++) {
                                usleep(70000);
                                if (spec && spec->is_chromium && asWinId.length > 0) {
                                    NSString *uSrc = [NSString stringWithFormat:@"tell application \"%@\" to get URL of active tab of window id %@", bg_as_escape(appName), asWinId];
                                    NSAppleEventDescriptor *ud = bg_run_applescript_for_pid(uSrc, pid, nil);
                                    NSString *curU = [ud.stringValue ?: @"" lowercaseString];
                                    if ([curU containsString:hintLow]) { started = YES; break; }
                                } else {
                                    started = YES;
                                    break;
                                }
                            }
                        }
                        if (started) {
                            BOOL loaded = spec
                                ? bg_wait_for_load(spec, pid, wid, asWinId, tabId, timeout_ms)
                                : YES;
                            if (guarding) {
                                usleep(120000);
                                bg_finalize_guarded_browser_op(prev, pid, appName, wid, asWinId, prevAsWinId, &guard);
                                bg_focus_guard_stop(&guard);
                            }
                            return buf_store_json(@{
                                @"ok": @YES,
                                @"loaded": @(loaded),
                                @"method": @"ax_omnibox",
                            });
                        }
                    } else {
                        CFRelease(addr);
                        CFRelease(axWin);
                    }
                } else {
                    CFRelease(axWin);
                }
            }
        }

        if (guarding) {
            bg_finalize_guarded_browser_op(prev, pid, appName, wid, asWinId, prevAsWinId, &guard);
            bg_focus_guard_stop(&guard);
        }
        return buf_store_json(@{ @"ok": @NO, @"error": @"Unable to navigate target window" });
    }
}

uint64_t bgcua_sys_browser_close(
    uint32_t wid, int32_t pid,
    const uint8_t *bundle_ptr, size_t bundle_len,
    const uint8_t *title_ptr, size_t title_len,
    const uint8_t *as_win_ptr, size_t as_win_len,
    const uint8_t *tab_id_ptr, size_t tab_id_len
) {
    @autoreleasepool {
        NSString *bundleId = nsstr_from_slice(bundle_ptr, bundle_len);
        NSString *title = nsstr_from_slice(title_ptr, title_len);
        NSString *asWinId = nsstr_from_slice(as_win_ptr, as_win_len);
        NSString *tabId = nsstr_from_slice(tab_id_ptr, tab_id_len);
        const BgBrowserSpec *spec = bg_spec_for_bundle(bundleId);

        if (spec && asWinId.length == 0 && wid > 0 && pid > 0) {
            asWinId = bg_resolve_as_win_id_for_cg_wid(spec, pid, wid, title) ?: @"";
        }

        // Snapshot and guard foreground focus BEFORE closing — macOS/Chrome promotes its next window when a window closes
        // or raises the target window to show an in-page confirmation / beforeunload dialog.
        BgFocusSnap prev = bg_focus_snapshot();
        BgFocusGuard guard;
        int guarding = (prev.valid && pid > 0 && prev.wid != wid);
        if (guarding) {
            NSSet<NSNumber *> *beforeWids = (tabId.length == 0) ? bg_wids_for_pid(pid) : nil;
            uint32_t avoidTarget = (tabId.length == 0 && wid > 0) ? wid : 0;
            bg_focus_guard_start(&guard, prev, pid, bundleId, beforeWids, avoidTarget);
        }

        NSString *closedMethod = nil;
        NSString *closeErr = nil;

        // Close specific tab
        if (tabId.length > 0 && spec && asWinId.length > 0) {
            if ([bundleId isEqualToString:@"com.google.Chrome"] && [tabId longLongValue] > 0) {
                NSDictionary *extCloseTab = bg_ext_bridge_call(@{
                    @"cmd": @"close_tab",
                    @"tabId": @([tabId longLongValue]),
                }, 2500);
                if (extCloseTab && [extCloseTab[@"ok"] boolValue]) {
                    closedMethod = @"ext_close_tab";
                }
            }
            if (!closedMethod) {
                NSString *appName = [NSString stringWithUTF8String:spec->name];
                NSString *src = spec->is_chromium
                    ? [NSString stringWithFormat:@"tell application \"%@\" to close tab id %@ of window id %@", bg_as_escape(appName), tabId, asWinId]
                    : [NSString stringWithFormat:@"tell application \"%@\" to close tab %@ of window id %@", bg_as_escape(appName), tabId, asWinId];
                (void)bg_run_applescript_for_pid(src, pid, &closeErr);
                if (!closeErr) closedMethod = @"apple_events_close_tab";
            }
        } else {
            // Tier 0: Zero-raise chrome.windows.remove via first-party bridge when available
            if (spec && [bundleId isEqualToString:@"com.google.Chrome"] && asWinId.length > 0 && [asWinId longLongValue] > 0) {
                NSDictionary *extClose = bg_ext_bridge_call(@{
                    @"cmd": @"close_window",
                    @"windowId": @([asWinId longLongValue]),
                }, 2500);
                if (extClose && [extClose[@"ok"] boolValue]) {
                    closedMethod = @"ext_close_window";
                }
            }
            // Close window via AppleScript
            if (!closedMethod && spec && asWinId.length > 0) {
                NSString *appName = [NSString stringWithUTF8String:spec->name];
                NSString *src = [NSString stringWithFormat:@"tell application \"%@\" to close window id %@", bg_as_escape(appName), asWinId];
                (void)bg_run_applescript_for_pid(src, pid, &closeErr);
                if (!closeErr) closedMethod = @"apple_events_close_window";
            }
            // Fallback: Pure AXCloseButton
            if (!closedMethod && wid > 0 && pid > 0) {
                if (bgcua_sys_ax_close_window(wid, pid, title_ptr, title_len) != 0) {
                    closedMethod = @"ax_close_button";
                    closeErr = nil;
                }
            }
        }

        BOOL stillOpen = NO;
        if (guarding) {
            // Wait for asynchronous post-close window promotion or beforeunload/confirm raise so the guard catches it.
            if (closedMethod) {
                if (tabId.length == 0 && wid > 0) {
                    int waitedMs = 0;
                    while (waitedMs < 240) {
                        usleep(20000);
                        waitedMs += 20;
                        NSSet<NSNumber *> *nowWids = bg_wids_for_pid(pid);
                        BOOL present = [nowWids containsObject:@(wid)];
                        if (!present && waitedMs >= 120) break;
                        stillOpen = present;
                    }
                } else {
                    usleep(120000);
                }
                // Synchronous backstop before stopping guard: if target window or browser rose above prev, snap back
                // UNLESS the user intentionally took focus themselves.
                int closeUserYielded = (atomic_load_explicit(&guard.userYielded, memory_order_relaxed) != 0);
                BgFocusSnap curCloseSnap = bg_focus_snapshot();
                if (!closeUserYielded && curCloseSnap.valid &&
                    bg_user_initiated_switch(&guard.hidBase, guard.lastCmdSwitchTime, curCloseSnap.pid, curCloseSnap.wid, (tabId.length == 0 ? wid : 0), guard.beforeWidsArr, guard.beforeWidsCount)) {
                    closeUserYielded = 1;
                    atomic_store_explicit(&guard.userYielded, 1, memory_order_relaxed);
                    atomic_store_explicit(&g_last_fg_guard_user_yielded, 1, memory_order_relaxed);
                }
                if (!closeUserYielded) {
                    int32_t curPid = bg_front_pid_fast(NULL);
                    int32_t closeGuardHits = atomic_load_explicit(&guard.interventions, memory_order_relaxed);
                    uint32_t topB = 0;
                    int avoidAbove = 0;
                    bg_inspect_window_order(pid, prev.wid, (tabId.length == 0 ? wid : 0), &topB, &avoidAbove);
                    BOOL crossAppLeak = (prev.pid != pid && (curPid == pid || avoidAbove));
                    BOOL samePidLeak = (prev.pid == pid && wid > 0 && tabId.length == 0 && (avoidAbove || topB == wid));
                    BOOL keyLost = (bg_window_lost_key_focus(&prev) != 0);
                    if (crossAppLeak || samePidLeak || keyLost || closeGuardHits > 0) {
                        bg_ensure_key_focus_restored(&prev, (prev.pid == pid) ? 1 : 0, 1);
                    }
                }
            }
            bg_focus_guard_stop(&guard);
        } else if (closedMethod && tabId.length == 0 && wid > 0 && pid > 0) {
            usleep(60000);
            stillOpen = [bg_wids_for_pid(pid) containsObject:@(wid)];
        }

        if (closedMethod) {
            if (stillOpen) {
                return buf_store_json(@{ @"ok": @YES, @"method": closedMethod, @"stillOpen": @YES });
            }
            return buf_store_json(@{ @"ok": @YES, @"method": closedMethod });
        }
        return buf_store_json(@{ @"ok": @NO, @"error": closeErr ?: @"Failed to close target window" });
    }
}

static NSString *bg_build_tab_read_text_js(int32_t max_chars) {
    if (max_chars < 1) max_chars = 20000;
    return [NSString stringWithFormat:
        @"(() => {"
        @"  const maxC = %d;"
        @"  const body = document.body;"
        @"  let raw = (body ? body.innerText : '') || '';"
        @"  if (body) {"
        @"    const skipTags = {SCRIPT:1, STYLE:1, NOSCRIPT:1, TEMPLATE:1, SVG:1};"
        @"    const isHidden = (el) => {"
        @"      if (!el || el.nodeType !== 1) return false;"
        @"      if (skipTags[el.tagName]) return true;"
        @"      if (el.getAttribute && el.getAttribute('aria-hidden') === 'true') return true;"
        @"      try { const cs = getComputedStyle(el); if (cs.display === 'none' || cs.visibility === 'hidden') return true; } catch (_) {}"
        @"      return false;"
        @"    };"
        @"    const extractTreeText = (root) => {"
        @"      const chunks = [];"
        @"      const walkText = (node) => {"
        @"        if (!node) return;"
        @"        if (node.nodeType === 3) {"
        @"          const t = (node.nodeValue || '').replace(/\\s+/g, ' ').trim();"
        @"          if (t) chunks.push(t);"
        @"          return;"
        @"        }"
        @"        if (node.nodeType !== 1 && node.nodeType !== 11) return;"
        @"        if (node.nodeType === 1 && isHidden(node)) return;"
        @"        if (node.shadowRoot) walkText(node.shadowRoot);"
        @"        for (let ch = node.firstChild; ch; ch = ch.nextSibling) walkText(ch);"
        @"      };"
        @"      walkText(root);"
        @"      return chunks.join('\\n');"
        @"    };"
        @"    const extras = [];"
        @"    const seen = new Set();"
        @"    const addExtra = (txt) => {"
        @"      const t = (txt || '').trim();"
        @"      if (!t || seen.has(t) || raw.includes(t)) return;"
        @"      seen.add(t);"
        @"      extras.push(t);"
        @"    };"
        @"    const scan = (root) => {"
        @"      if (!root || !root.querySelectorAll) return;"
        @"      for (const el of root.querySelectorAll('*')) {"
        @"        if (el.shadowRoot) {"
        @"          addExtra(extractTreeText(el.shadowRoot));"
        @"          scan(el.shadowRoot);"
        @"        }"
        @"        if (isHidden(el)) continue;"
        @"        try {"
        @"          const cs = getComputedStyle(el);"
        @"          if (cs.contentVisibility === 'auto' && !(el.innerText || '').trim()) {"
        @"            addExtra(extractTreeText(el));"
        @"          }"
        @"        } catch (_) {}"
        @"      }"
        @"    };"
        @"    scan(body);"
        @"    if (extras.length > 0) raw = raw ? (raw + '\\n' + extras.join('\\n')) : extras.join('\\n');"
        @"  }"
        @"  const trunc = raw.length > maxC;"
        @"  return JSON.stringify({ok: true, text: trunc ? raw.slice(0, maxC) : raw, truncated: trunc, title: document.title || '', url: location.href});"
        @"})()", max_chars];
}

uint64_t bgcua_sys_tab_read_text_js(int32_t max_chars) {
    @autoreleasepool {
        NSString *js = bg_build_tab_read_text_js(max_chars);
        return buf_store_nsdata([js dataUsingEncoding:NSUTF8StringEncoding]);
    }
}

// Read plain text from ANY tab (including non-active / alternative tabs!) via Apple Events JS (0ms focus steal!)
uint64_t bgcua_sys_tab_read_text(
    uint32_t wid, int32_t pid,
    const uint8_t *bundle_ptr, size_t bundle_len,
    const uint8_t *title_ptr, size_t title_len,
    const uint8_t *as_win_ptr, size_t as_win_len,
    const uint8_t *tab_id_ptr, size_t tab_id_len,
    int32_t max_chars
) {
    @autoreleasepool {
        NSString *bundleId = nsstr_from_slice(bundle_ptr, bundle_len);
        NSString *title = nsstr_from_slice(title_ptr, title_len);
        NSString *asWinId = nsstr_from_slice(as_win_ptr, as_win_len);
        NSString *tabId = nsstr_from_slice(tab_id_ptr, tab_id_len);
        const BgBrowserSpec *spec = bg_spec_for_bundle(bundleId);
        if (!spec) return buf_store_json(@{ @"ok": @NO, @"error": @"Not a scriptable browser" });
        if (asWinId.length == 0 && wid > 0 && pid > 0) {
            asWinId = bg_resolve_as_win_id_for_cg_wid(spec, pid, wid, title) ?: @"";
        }
        NSString *js = bg_build_tab_read_text_js(max_chars);
        NSDictionary *res = bg_exec_tab_js(spec, pid, asWinId, tabId, js);
        if (![res[@"ok"] boolValue]) {
            return buf_store_json(res);
        }
        NSString *valStr = res[@"value"] ?: @"";
        NSData *d = [valStr dataUsingEncoding:NSUTF8StringEncoding];
        if (d) {
            id parsed = [NSJSONSerialization JSONObjectWithData:d options:0 error:nil];
            if ([parsed isKindOfClass:[NSDictionary class]]) {
                return buf_store_json(parsed);
            }
        }
        return buf_store_json(@{ @"ok": @YES, @"text": valStr, @"truncated": @NO });
    }
}

// Read text from mounted floating portals/popovers/dialogs when tab is occluded/hidden (Blink skips AX sync on hidden tabs).
uint64_t bgcua_sys_tab_read_portals(
    uint32_t wid, int32_t pid,
    const uint8_t *bundle_ptr, size_t bundle_len,
    const uint8_t *title_ptr, size_t title_len,
    const uint8_t *as_win_ptr, size_t as_win_len,
    const uint8_t *tab_id_ptr, size_t tab_id_len
) {
    @autoreleasepool {
        NSString *bundleId = nsstr_from_slice(bundle_ptr, bundle_len);
        NSString *title = nsstr_from_slice(title_ptr, title_len);
        NSString *asWinId = nsstr_from_slice(as_win_ptr, as_win_len);
        NSString *tabId = nsstr_from_slice(tab_id_ptr, tab_id_len);
        const BgBrowserSpec *spec = bg_spec_for_bundle(bundleId);
        if (!spec) return buf_store_json(@{ @"ok": @NO, @"error": @"Not a scriptable browser" });
        if (asWinId.length == 0 && wid > 0 && pid > 0) {
            asWinId = bg_resolve_as_win_id_for_cg_wid(spec, pid, wid, title) ?: @"";
        }
        NSString *js =
            @"(() => {"
            @"  if (!document.hidden) return JSON.stringify({ok: true, hidden: false, portals: []});"
            @"  const sels = '[data-floating-ui-portal], [data-radix-popper-content-wrapper], [role=\"menu\"], [role=\"listbox\"], [role=\"dialog\"], [role=\"alertdialog\"]';"
            @"  const out = [];"
            @"  const seen = new Set();"
            @"  const walk = (root) => {"
            @"    if (!root || !root.querySelectorAll) return;"
            @"    for (const el of root.querySelectorAll(sels)) {"
            @"      if (el.getAttribute && el.getAttribute('aria-hidden') === 'true') continue;"
            @"      const cs = getComputedStyle(el);"
            @"      if (cs.display === 'none' || cs.visibility === 'hidden') continue;"
            @"      const t = (el.innerText || '').trim();"
            @"      if (!t || seen.has(t)) continue;"
            @"      seen.add(t);"
            @"      out.push(t);"
            @"    }"
            @"    for (const el of root.querySelectorAll('*')) {"
            @"      if (el.shadowRoot) walk(el.shadowRoot);"
            @"    }"
            @"  };"
            @"  walk(document);"
            @"  return JSON.stringify({ok: true, hidden: true, portals: out});"
            @"})()";
        NSDictionary *res = bg_exec_tab_js(spec, pid, asWinId, tabId, js);
        if (![res[@"ok"] boolValue]) {
            return buf_store_json(res);
        }
        NSString *valStr = res[@"value"] ?: @"";
        NSData *d = [valStr dataUsingEncoding:NSUTF8StringEncoding];
        if (d) {
            id parsed = [NSJSONSerialization JSONObjectWithData:d options:0 error:nil];
            if ([parsed isKindOfClass:[NSDictionary class]]) {
                return buf_store_json(parsed);
            }
        }
        return buf_store_json(@{ @"ok": @NO, @"error": @"Invalid JSON from portal read" });
    }
}

static NSString *bg_mime_type_for_path(NSString *path) {
    NSString *ext = path.pathExtension.lowercaseString ?: @"";
    if (ext.length == 0) return @"application/octet-stream";

    static NSDictionary<NSString *, NSString *> *kExplicitMime = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        kExplicitMime = @{
            // Images
            @"jpg": @"image/jpeg",
            @"jpeg": @"image/jpeg",
            @"png": @"image/png",
            @"webp": @"image/webp",
            @"gif": @"image/gif",
            @"heic": @"image/heic",
            @"heif": @"image/heif",
            @"svg": @"image/svg+xml",
            // Video
            @"mp4": @"video/mp4",
            @"m4v": @"video/x-m4v",
            @"mov": @"video/quicktime",
            @"webm": @"video/webm",
            @"mkv": @"video/x-matroska",
            // Audio
            @"mp3": @"audio/mpeg",
            @"wav": @"audio/wav",
            @"m4a": @"audio/mp4",
            @"aac": @"audio/aac",
            @"ogg": @"audio/ogg",
            @"flac": @"audio/flac",
            // Documents, data, and archives
            @"pdf": @"application/pdf",
            @"txt": @"text/plain",
            @"csv": @"text/csv",
            @"json": @"application/json",
            @"zip": @"application/zip",
        };
    });

    NSString *hit = kExplicitMime[ext];
    if (hit) return hit;

    UTType *ut = [UTType typeWithFilenameExtension:ext];
    if (ut && ut.preferredMIMEType.length > 0) {
        return ut.preferredMIMEType;
    }
    return @"application/octet-stream";
}

uint64_t bgcua_sys_mime_type_for_path(const uint8_t *path_ptr, size_t path_len) {
    @autoreleasepool {
        NSString *p = nsstr_from_slice(path_ptr, path_len);
        NSString *mime = bg_mime_type_for_path(p);
        return buf_store_nsdata([mime dataUsingEncoding:NSUTF8StringEncoding]);
    }
}

static NSString *bg_build_tab_act_js(
    NSString *op,
    NSString *nodeId,
    NSString *role,
    NSString *text,
    NSString *exact,
    int32_t nth,
    NSString *val,
    double vx,
    double vy,
    int32_t delta_x,
    int32_t delta_y,
    NSString *keyName,
    NSString *uploadJson
) {
    return [NSString stringWithFormat:
            @"(() => { try {"
            @"  const op = %@, wantId = %@, wantRole = %@.toLowerCase(), wantText = %@.toLowerCase(), wantExact = %@.toLowerCase(), nth = %d, val = %@, vx = %f, vy = %f, dx = %d, dy = %d, keyName = %@, uploadFiles = %@;"
            @"  const roleOf = (el) => {"
            @"    const r = (el.getAttribute('role') || '').toLowerCase();"
            @"    if (r) return 'ax' + r;"
            @"    const tag = el.tagName.toLowerCase();"
            @"    if (tag === 'button') return 'axbutton';"
            @"    if (tag === 'a') return 'axlink';"
            @"    if (tag === 'textarea') return 'axtextarea';"
            @"    if (tag === 'input') { const t = (el.type || 'text').toLowerCase(); if (t === 'checkbox') return 'axcheckbox'; if (t === 'radio') return 'axradiobutton'; if (t === 'submit' || t === 'button') return 'axbutton'; return 'axtextfield'; }"
            @"    if (tag === 'select') return 'axpopupbutton';"
            @"    return 'ax' + tag;"
            @"  };"
            @"  const roleMatches = (el, want) => {"
            @"    if (!want) return true;"
            @"    const w = want.replace(/^ax/, '');"
            @"    const er = roleOf(el);"
            @"    if (er.includes(w)) return true;"
            @"    const tag = el.tagName.toLowerCase();"
            @"    const t = tag === 'input' ? (el.type || 'text').toLowerCase() : '';"
            @"    if (w === 'textbox' || w === 'textfield' || w === 'input') {"
            @"      if (tag === 'textarea' || el.isContentEditable) return true;"
            @"      if (tag === 'input' && t !== 'checkbox' && t !== 'radio' && t !== 'submit' && t !== 'button' && t !== 'hidden' && t !== 'file') return true;"
            @"    }"
            @"    if (w === 'date' && tag === 'input' && (t === 'date' || t === 'datetime-local' || t === 'month')) return true;"
            @"    if ((w === 'combobox' || w === 'select' || w === 'popupbutton') && (tag === 'select' || (el.getAttribute('role') || '').toLowerCase() === 'combobox')) return true;"
            @"    return false;"
            @"  };"
            @"  const editSel = 'input:not([type=\"hidden\"]):not([type=\"checkbox\"]):not([type=\"radio\"]):not([type=\"submit\"]):not([type=\"button\"]):not([type=\"file\"]), textarea, select, [contenteditable=\"true\"], [contenteditable=\"\"], [contenteditable=\"plaintext-only\"]';"
            @"  const resolveEditable = (rawEl) => {"
            @"    if (!rawEl) return null;"
            @"    if (rawEl.tagName === 'INPUT' || rawEl.tagName === 'TEXTAREA' || rawEl.tagName === 'SELECT') return rawEl;"
            @"    if (rawEl.closest) {"
            @"      const nearestCe = rawEl.closest('[contenteditable]');"
            @"      if (nearestCe) {"
            @"        const ceAttr = (nearestCe.getAttribute('contenteditable') || '').toLowerCase();"
            @"        if (ceAttr === '' || ceAttr === 'true' || ceAttr === 'plaintext-only') return nearestCe;"
            @"        if (ceAttr === 'false') return rawEl;"
            @"      }"
            @"      const ceHost = rawEl.closest('[contenteditable=\"true\"], [contenteditable=\"\"], [contenteditable=\"plaintext-only\"]');"
            @"      if (ceHost) return ceHost;"
            @"    }"
            @"    if (rawEl.isContentEditable) return rawEl;"
            @"    if (rawEl.tagName === 'LABEL') {"
            @"      if (rawEl.control) return rawEl.control;"
            @"      const hf = rawEl.getAttribute && rawEl.getAttribute('for');"
            @"      if (hf) { const linked = document.getElementById(hf); if (linked) return linked; }"
            @"      const inner = rawEl.querySelector && rawEl.querySelector(editSel);"
            @"      if (inner) return inner;"
            @"    }"
            @"    if (rawEl.querySelector) {"
            @"      const inside = rawEl.querySelectorAll(editSel);"
            @"      if (inside.length === 1) return inside[0];"
            @"    }"
            @"    let anc = rawEl.parentElement;"
            @"    for (let d = 0; d < 3 && anc; d++, anc = anc.parentElement) {"
            @"      if (anc === document.body || anc === document.documentElement || anc.tagName === 'FORM') break;"
            @"      const found = anc.querySelectorAll ? anc.querySelectorAll(editSel) : [];"
            @"      if (found.length === 1) return found[0];"
            @"      if (found.length > 1) break;"
            @"    }"
            @"    return rawEl;"
            @"  };"
            @"  const dispatchPress = (target, cx, cy) => {"
            @"    if (typeof cx !== 'number' || typeof cy !== 'number') {"
            @"      const r = target.getBoundingClientRect ? target.getBoundingClientRect() : null;"
            @"      cx = r ? (r.left + r.width / 2) || 0 : 0;"
            @"      cy = r ? (r.top + r.height / 2) || 0 : 0;"
            @"    }"
            @"    window.__bgcuaLastTarget = target;"
            @"    const wasExpanded = !!(target.getAttribute && target.getAttribute('aria-expanded') === 'true');"
            @"    const base = {bubbles: true, cancelable: true, composed: true, view: window, button: 0, buttons: 1, clientX: cx, clientY: cy};"
            @"    const ptrDown = Object.assign({}, base, {pointerId: 1, pointerType: 'mouse', isPrimary: true});"
            @"    const ptrUp = Object.assign({}, ptrDown, {buttons: 0});"
            @"    const mouseUp = Object.assign({}, base, {buttons: 0});"
            @"    if (typeof PointerEvent === 'function') target.dispatchEvent(new PointerEvent('pointerdown', ptrDown));"
            @"    target.dispatchEvent(new MouseEvent('mousedown', base));"
            @"    target.focus?.();"
            @"    if (typeof PointerEvent === 'function') target.dispatchEvent(new PointerEvent('pointerup', ptrUp));"
            @"    target.dispatchEvent(new MouseEvent('mouseup', mouseUp));"
            @"    const flippedClosed = wasExpanded && target.getAttribute && target.getAttribute('aria-expanded') === 'false';"
            @"    if (!flippedClosed) {"
            @"      const blankAnchor = (target.closest ? target.closest('a[href]') : null);"
            @"      const isBlankNav = !!(blankAnchor && (blankAnchor.getAttribute('target') || '').toLowerCase() === '_blank' && /^https?:/i.test(blankAnchor.href || ''));"
            @"      let prevTarget = '';"
            @"      if (isBlankNav) { prevTarget = blankAnchor.getAttribute('target') || ''; blankAnchor.removeAttribute('target'); }"
            @"      try {"
            @"        if (typeof target.click === 'function') {"
            @"          target.click();"
            @"        } else {"
            @"          target.dispatchEvent(new MouseEvent('click', {bubbles: true, cancelable: true, composed: true, view: window, button: 0, clientX: cx, clientY: cy}));"
            @"        }"
            @"      } finally {"
            @"        if (isBlankNav && prevTarget) blankAnchor.setAttribute('target', prevTarget);"
            @"      }"
            @"    }"
            @"  };"
            @"  const labelOf = (el) => {"
            @"    let extra = '';"
            @"    try {"
            @"      if (el.labels && el.labels.length) { for (const lb of el.labels) extra += ' ' + (lb.innerText || lb.textContent || ''); }"
            @"      const lby = el.getAttribute && el.getAttribute('aria-labelledby');"
            @"      if (lby) { for (const id of lby.split(/\\s+/)) { const n = document.getElementById(id); if (n) extra += ' ' + (n.innerText || n.textContent || ''); } }"
            @"    } catch (_) {}"
            @"    return ((el.getAttribute && el.getAttribute('aria-label') || '') + ' ' + (el.getAttribute && el.getAttribute('placeholder') || '') + ' ' + (el.getAttribute && el.getAttribute('title') || '') + extra + ' ' + (el.innerText || el.textContent || '') + ' ' + (el.value || '')).trim();"
            @"  };"
            @"  const interactiveSel = 'button, a, [role=\"button\"], [role=\"menuitem\"], [role=\"option\"], [role=\"tab\"], [role=\"combobox\"], [role=\"listbox\"], [tabindex], input, select, textarea, label';"
            @"  const queryAllDeep = (sel) => {"
            @"    const out = [];"
            @"    const walk = (root) => {"
            @"      if (!root || !root.querySelectorAll) return;"
            @"      for (const el of root.querySelectorAll(sel)) out.push(el);"
            @"      for (const el of root.querySelectorAll('*')) { if (el.shadowRoot) walk(el.shadowRoot); }"
            @"    };"
            @"    walk(document);"
            @"    return out;"
            @"  };"
            @"  const isClickableHost = (el) => {"
            @"    if (!el || !el.matches) return false;"
            @"    if (el.matches(interactiveSel)) return true;"
            @"    const r = (el.getAttribute && el.getAttribute('role')) || '';"
            @"    if (r) return true;"
            @"    try { return getComputedStyle(el).cursor === 'pointer'; } catch (_) { return false; }"
            @"  };"
            @"  const promoteClickable = (el) => {"
            @"    if (!el || isClickableHost(el)) return el;"
            @"    const wantLbl = labelOf(el).toLowerCase();"
            @"    let cur = el.parentElement;"
            @"    for (let depth = 0; depth < 4 && cur; depth++, cur = cur.parentElement) {"
            @"      if (cur === document.body || cur === document.documentElement) break;"
            @"      const curLbl = labelOf(cur).toLowerCase();"
            @"      if (curLbl !== wantLbl) break;"
            @"      if (isClickableHost(cur)) return cur;"
            @"    }"
            @"    return el;"
            @"  };"
            @"  const openDialogs = () => queryAllDeep('[role=\"dialog\"], [aria-modal=\"true\"], dialog[open]').filter((d) => {"
            @"    try { const st = getComputedStyle(d); if (st.display === 'none' || st.visibility === 'hidden') return false; const r = d.getBoundingClientRect(); return r.width > 0 && r.height > 0; } catch (_) { return false; }"
            @"  });"
            @"  let targetErr = '';"
            @"  const findTarget = () => {"
            @"    if (wantId) {"
            @"      const map = window.__bgcuaNodeMap;"
            @"      if (map && Object.prototype.hasOwnProperty.call(map, wantId)) {"
            @"        const mapped = map[wantId];"
            @"        if (mapped && mapped.isConnected) return mapped;"
            @"        targetErr = 'Element id \"' + wantId + '\" is detached from DOM (re-run tree)';"
            @"        return null;"
            @"      }"
            @"      if (!/^t\\d+$/.test(wantId)) {"
            @"        const byDomId = document.getElementById(wantId);"
            @"        if (byDomId) return byDomId;"
            @"      }"
            @"      targetErr = 'Element id \"' + wantId + '\" not found in tab (re-run tree)';"
            @"      return null;"
            @"    }"
            @"    if (!wantRole && !wantText && !wantExact) {"
            @"      targetErr = 'Selector required (id, role, text, or exactText)';"
            @"      return null;"
            @"    }"
            @"    const parts = wantText.includes('|') ? wantText.split('|').filter(Boolean) : [];"
            @"    const all = queryAllDeep('a,button,input,textarea,select,[role],[tabindex],h1,h2,h3,div,span,p,li,td,th,label');"
            @"    const rawMatches = [];"
            @"    for (const el of all) {"
            @"      if (wantRole && !roleMatches(el, wantRole)) continue;"
            @"      const lbl = labelOf(el).toLowerCase();"
            @"      if (wantExact && lbl !== wantExact && (el.getAttribute('aria-label')||'').toLowerCase() !== wantExact && (el.innerText||'').trim().toLowerCase() !== wantExact) continue;"
            @"      if (wantText) { const hit = lbl.includes(wantText) || (parts.length > 1 && parts.some(p => lbl.includes(p))); if (!hit) continue; }"
            @"      rawMatches.push(el);"
            @"    }"
            @"    if (rawMatches.length === 0) return null;"
            @"    const leafMatches = rawMatches.filter((el) => !rawMatches.some((other) => other !== el && el.contains(other)));"
            @"    const pool = [];"
            @"    const seen = new Set();"
            @"    for (const el of leafMatches) {"
            @"      const cand = wantRole ? el : promoteClickable(el);"
            @"      if (!seen.has(cand)) { seen.add(cand); pool.push(cand); }"
            @"    }"
            @"    const dlgs = openDialogs();"
            @"    if (dlgs.length > 0 && pool.length > 1) {"
            @"      const topDlg = dlgs[dlgs.length - 1];"
            @"      const inDlg = pool.filter((el) => topDlg.contains(el));"
            @"      if (inDlg.length > 0) return inDlg[nth] || null;"
            @"    }"
            @"    return pool[nth] || null;"
            @"  };"
            @"  if (op === 'tree') {"
            @"    const ioOnly = nth !== 0;"
            @"    const limit = dx > 0 ? dx : 400;"
            @"    const parts = wantText.includes('|') ? wantText.split('|').filter(Boolean) : [];"
            @"    const sel = ioOnly ? 'a,button,input,textarea,select,[role=\"button\"],[role=\"link\"],[role=\"textbox\"],[role=\"combobox\"],[role=\"listbox\"],[role=\"option\"],[role=\"checkbox\"],[role=\"radio\"],[role=\"switch\"],[role=\"tab\"],[role=\"menuitem\"],[role=\"gridcell\"],[contenteditable=\"true\"],[contenteditable=\"\"],[tabindex]' : 'a,button,input,textarea,select,[role],[contenteditable=\"true\"],[tabindex],h1,h2,h3,h4,label,p,dialog';"
            @"    const dlgs = openDialogs();"
            @"    const topDlg = dlgs.length > 0 ? dlgs[dlgs.length - 1] : null;"
            @"    const cands = queryAllDeep(sel);"
            @"    const inList = []; const outList = [];"
            @"    for (const el of cands) {"
            @"      try {"
            @"        const st = getComputedStyle(el);"
            @"        if (st.display === 'none' || st.visibility === 'hidden') continue;"
            @"        const r = el.getBoundingClientRect();"
            @"        if (r.width <= 0 || r.height <= 0) continue;"
            @"        const lbl = labelOf(el).slice(0, 140);"
            @"        if (wantText) { const ll = lbl.toLowerCase(); const hit = ll.includes(wantText) || (parts.length > 1 && parts.some(p => ll.includes(p))); if (!hit) continue; }"
            @"        const inD = !!(topDlg && topDlg.contains(el));"
            @"        const node = {role: roleOf(el), tag: el.tagName.toLowerCase(), type: (el.type || '').toLowerCase(), name: lbl, value: (typeof el.value === 'string' ? el.value.slice(0, 80) : ''), href: (el.tagName === 'A' && typeof el.href === 'string' && el.href) ? el.href.slice(0, 300) : undefined, placeholder: (el.getAttribute && el.getAttribute('placeholder') || ''), disabled: !!(el.disabled || (el.getAttribute && el.getAttribute('aria-disabled') === 'true')), checked: (typeof el.checked === 'boolean' ? el.checked : undefined), expanded: (el.getAttribute && el.getAttribute('aria-expanded')) || undefined, inDialog: inD, x: Math.round(r.left), y: Math.round(r.top), w: Math.round(r.width), h: Math.round(r.height)};"
            @"        if (inD) inList.push({el, node}); else outList.push({el, node});"
            @"      } catch (_) {}"
            @"    }"
            @"    const nodeMap = Object.create(null);"
            @"    const merged = inList.concat(outList).slice(0, limit).map((item, i) => {"
            @"      const id = 't' + i;"
            @"      nodeMap[id] = item.el;"
            @"      return Object.assign({id}, item.node);"
            @"    });"
            @"    window.__bgcuaNodeMap = nodeMap;"
            @"    return JSON.stringify({ok: true, method: 'tab_js', title: document.title || '', url: location.href || '', dialogOpen: !!topDlg, count: merged.length, nodes: merged});"
            @"  }"
            @"  const deepActive = () => {"
            @"    let cur = document.activeElement;"
            @"    while (cur && cur.shadowRoot && cur.shadowRoot.activeElement) cur = cur.shadowRoot.activeElement;"
            @"    return cur && cur !== document.body && cur !== document.documentElement ? cur : null;"
            @"  };"
            @"  const piercePoint = (el, x, y) => {"
            @"    let cur = el;"
            @"    while (cur && cur.shadowRoot && cur.shadowRoot.elementFromPoint) {"
            @"      const inner = cur.shadowRoot.elementFromPoint(x, y);"
            @"      if (!inner || inner === cur) break;"
            @"      cur = inner;"
            @"    }"
            @"    return cur;"
            @"  };"
            @"  const runWithPopupCapture = (fn) => {"
            @"    const origOpen = window.open;"
            @"    let popupUrl = '';"
            @"    window.open = function(u, target, feats) {"
            @"      let w = null;"
            @"      try { w = origOpen ? origOpen.apply(this, arguments) : null; } catch (_) { w = null; }"
            @"      if (!w && typeof u === 'string' && u.trim()) {"
            @"        try {"
            @"          const abs = new URL(u.trim(), location.href).href;"
            @"          if (/^https?:\\/\\//i.test(abs)) {"
            @"            popupUrl = abs;"
            @"            return {closed: false, focus(){}, blur(){}, close(){}, postMessage(){}, location: {href: abs}};"
            @"          }"
            @"        } catch (_) {}"
            @"      }"
            @"      return w;"
            @"    };"
            @"    try { fn(); } finally { window.open = origOpen; }"
            @"    return popupUrl;"
            @"  };"
            @"  if (op === 'scroll') { window.scrollBy(-dx, -dy); return JSON.stringify({ok: true, method: 'js_scroll', scrollY: Math.round(window.scrollY)}); }"
            @"  if (op === 'click_at') {"
            @"    const hit = document.elementFromPoint(vx, vy);"
            @"    if (!hit) return JSON.stringify({ok: false, error: 'no element at point'});"
            @"    const deep = piercePoint(hit, vx, vy);"
            @"    const target = deep !== hit"
            @"      ? ((deep.closest && deep.closest('button, a, [role=\"button\"], [role=\"menuitem\"], [role=\"option\"], [role=\"tab\"], [tabindex], input, select, textarea, label')) || deep)"
            @"      : ((hit.closest && hit.closest('button, a, [role=\"button\"], [role=\"menuitem\"], [role=\"option\"], [role=\"tab\"], [tabindex], input, select, textarea, label')) || hit);"
            @"    const popupUrl = runWithPopupCapture(() => { dispatchPress(target, vx, vy); });"
            @"    return JSON.stringify({ok: true, method: 'js_click_at', tag: target.tagName, popupUrl: popupUrl || undefined});"
            @"  }"
            @"  if (op === 'key') {"
            @"    const el = deepActive() || (window.__bgcuaLastTarget && window.__bgcuaLastTarget.isConnected ? window.__bgcuaLastTarget : null) || document.body;"
            @"    const kl = keyName.toLowerCase();"
            @"    const keyMap = {"
            @"      return: ['Enter', 'Enter', 13], enter: ['Enter', 'Enter', 13],"
            @"      escape: ['Escape', 'Escape', 27], esc: ['Escape', 'Escape', 27],"
            @"      tab: ['Tab', 'Tab', 9], space: [' ', 'Space', 32],"
            @"      backspace: ['Backspace', 'Backspace', 8], delete: ['Delete', 'Delete', 46],"
            @"      up: ['ArrowUp', 'ArrowUp', 38], arrowup: ['ArrowUp', 'ArrowUp', 38],"
            @"      down: ['ArrowDown', 'ArrowDown', 40], arrowdown: ['ArrowDown', 'ArrowDown', 40],"
            @"      left: ['ArrowLeft', 'ArrowLeft', 37], arrowleft: ['ArrowLeft', 'ArrowLeft', 37],"
            @"      right: ['ArrowRight', 'ArrowRight', 39], arrowright: ['ArrowRight', 'ArrowRight', 39]"
            @"    };"
            @"    const km = keyMap[kl];"
            @"    const k = km ? km[0] : keyName;"
            @"    const code = km ? km[1] : (k.length === 1 && /[a-zA-Z]/.test(k) ? 'Key' + k.toUpperCase() : k);"
            @"    const kc = km ? km[2] : (k.length === 1 ? k.toUpperCase().charCodeAt(0) : 0);"
            @"    const evInit = {key: k, code: code, keyCode: kc, which: kc, bubbles: true, cancelable: true, composed: true};"
            @"    const kd = new KeyboardEvent('keydown', evInit);"
            @"    const notCanceled = el.dispatchEvent(kd);"
            @"    if (k === 'Enter' && notCanceled) el.dispatchEvent(new KeyboardEvent('keypress', evInit));"
            @"    el.dispatchEvent(new KeyboardEvent('keyup', evInit));"
            @"    if (k === 'Enter' && notCanceled && el.form) { if (el.form.requestSubmit) el.form.requestSubmit(); else el.form.submit(); }"
            @"    return JSON.stringify({ok: true, method: 'js_key', targetTag: el.tagName || ''});"
            @"  }"
            @"  if (op === 'upload') {"
            @"    const inputs = Array.from(document.querySelectorAll('input[type=\"file\"]'));"
            @"    let target = null;"
            @"    if (wantText || wantExact) {"
            @"      const parts = wantText.includes('|') ? wantText.split('|').filter(Boolean) : [];"
            @"      let idx = 0;"
            @"      for (const inp of inputs) {"
            @"        const lbl = (labelOf(inp) + ' ' + (inp.id || '') + ' ' + (inp.name || '') + ' ' + (inp.accept || '')).toLowerCase();"
            @"        const hit = wantExact ? (lbl.includes(wantExact) || inp.id.toLowerCase() === wantExact) : (lbl.includes(wantText) || (parts.length > 1 && parts.some(p => lbl.includes(p))));"
            @"        if (!hit) continue;"
            @"        if (idx === nth) { target = inp; break; }"
            @"        idx++;"
            @"      }"
            @"    } else {"
            @"      target = inputs[nth] || inputs[0] || null;"
            @"    }"
            @"    if (!target) return JSON.stringify({ok: false, error: 'No matching <input type=file> found in tab'});"
            @"    const dt = new DataTransfer();"
            @"    for (const f of uploadFiles) {"
            @"      const bin = atob(f.b64);"
            @"      const bytes = new Uint8Array(bin.length);"
            @"      for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);"
            @"      dt.items.add(new File([bytes], f.name, {type: f.mime}));"
            @"    }"
            @"    target.files = dt.files;"
            @"    target.dispatchEvent(new Event('input', {bubbles: true, composed: true}));"
            @"    target.dispatchEvent(new Event('change', {bubbles: true, composed: true}));"
            @"    return JSON.stringify({ok: true, method: 'js_upload', files: dt.files.length, targetId: target.id || ''});"
            @"  }"
            @"  const selectOptionInEl = (sel, wantRaw) => {"
            @"    const opts = Array.from(sel.options || []);"
            @"    const wantTrim = String(wantRaw || '').trim();"
            @"    const wantLow = wantTrim.toLowerCase();"
            @"    const optText = (o) => String(o.textContent || o.label || '').trim();"
            @"    let match = opts.find((o) => o.value === wantRaw)"
            @"      || opts.find((o) => optText(o) === wantTrim)"
            @"      || opts.find((o) => o.value.toLowerCase() === wantLow || optText(o).toLowerCase() === wantLow)"
            @"      || (wantLow ? opts.find((o) => optText(o).toLowerCase().includes(wantLow) || o.value.toLowerCase().includes(wantLow)) : null);"
            @"    if (!match) return {ok: false, error: 'Option not found in <select>: ' + wantRaw};"
            @"    if (typeof sel.scrollIntoView === 'function') sel.scrollIntoView({block: 'center'});"
            @"    sel.focus?.({preventScroll: true});"
            @"    const idx = opts.indexOf(match);"
            @"    const setter = Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, 'value')?.set;"
            @"    if (setter) setter.call(sel, match.value); else sel.value = match.value;"
            @"    if (idx >= 0) sel.selectedIndex = idx;"
            @"    match.selected = true;"
            @"    sel.dispatchEvent(new Event('input', {bubbles: true, composed: true}));"
            @"    sel.dispatchEvent(new Event('change', {bubbles: true, composed: true}));"
            @"    return {ok: true, value: sel.value, label: optText(match)};"
            @"  };"
            @"  const el = findTarget();"
            @"  if (!el) return JSON.stringify({ok: false, found: false, error: targetErr || 'Element not found in tab'});"
            @"  if (op === 'find') return JSON.stringify({ok: true, found: true, role: roleOf(el), text: labelOf(el).slice(0, 120)});"
            @"  if (op === 'press' || op === 'select') {"
            @"    if (el.tagName === 'SELECT') {"
            @"      if (val !== '') {"
            @"        const sr = selectOptionInEl(el, val);"
            @"        if (!sr.ok) return JSON.stringify(sr);"
            @"        return JSON.stringify({ok: true, method: 'js_select', role: roleOf(el), value: sr.value, label: sr.label});"
            @"      }"
            @"      if (op === 'select') {"
            @"        return JSON.stringify({ok: false, error: 'value required to select an option in <select>'});"
            @"      }"
            @"    }"
            @"    if (typeof el.scrollIntoView === 'function') el.scrollIntoView({block: 'center'});"
            @"    const popupUrl = runWithPopupCapture(() => { dispatchPress(el); });"
            @"    return JSON.stringify({ok: true, method: 'js_click', role: roleOf(el), popupUrl: popupUrl || undefined});"
            @"  }"
            @"  if (op === 'fill') {"
            @"    const target = resolveEditable(el);"
            @"    if (!target) return JSON.stringify({ok: false, found: false, error: 'Editable element not found in tab'});"
            @"    window.__bgcuaLastTarget = target;"
            @"    target.scrollIntoView({block: 'center'}); target.focus?.({preventScroll: true});"
            @"    if (target.isContentEditable) {"
            @"      const sel = window.getSelection ? window.getSelection() : null;"
            @"      const selectAll = () => {"
            @"        if (!sel || !document.createRange) return;"
            @"        const range = document.createRange();"
            @"        range.selectNodeContents(target);"
            @"        sel.removeAllRanges();"
            @"        sel.addRange(range);"
            @"      };"
            @"      const norm = (s) => String(s || '').replace(/[\\u200b-\\u200d\\ufeff]/g, '').replace(/\\u00a0/g, ' ').replace(/\\s+/g, ' ').trim();"
            @"      const wantNorm = norm(val);"
            @"      const matchesVal = () => norm(target.innerText || target.textContent || '') === wantNorm;"
            @"      selectAll();"
            @"      let strategy = 'execCommand';"
            @"      let applied = false;"
            @"      try {"
            @"        if (val === '') {"
            @"          applied = !!(document.execCommand && document.execCommand('delete', false, null));"
            @"        } else {"
            @"          applied = !!(document.execCommand && document.execCommand('insertText', false, val));"
            @"        }"
            @"      } catch (_) { applied = false; }"
            @"      const appliedOk = (applied && matchesVal()) || (val === '' && matchesVal());"
            @"      if (!appliedOk) {"
            @"        selectAll();"
            @"        let pasteHandled = false;"
            @"        try {"
            @"          const dt = new DataTransfer();"
            @"          dt.setData('text/plain', val);"
            @"          const pasteEv = new ClipboardEvent('paste', {clipboardData: dt, bubbles: true, cancelable: true});"
            @"          const notCanceled = target.dispatchEvent(pasteEv);"
            @"          pasteHandled = !notCanceled || matchesVal();"
            @"        } catch (_) { pasteHandled = false; }"
            @"        if (pasteHandled) {"
            @"          strategy = 'paste';"
            @"        } else {"
            @"          target.textContent = val;"
            @"          target.dispatchEvent(new InputEvent('input', {inputType: 'insertText', data: val, bubbles: true, composed: true}));"
            @"          strategy = 'textContent';"
            @"        }"
            @"      }"
            @"      target.dispatchEvent(new Event('change', {bubbles: true, composed: true}));"
            @"      return JSON.stringify({ok: true, method: 'js_fill', strategy: strategy, role: roleOf(target)});"
            @"    }"
            @"    const tag = (target.tagName || '').toUpperCase();"
            @"    if (tag === 'SELECT') {"
            @"      const sr = selectOptionInEl(target, val);"
            @"      if (!sr.ok) return JSON.stringify(sr);"
            @"      return JSON.stringify({ok: true, method: 'js_select', role: roleOf(target), value: sr.value, label: sr.label});"
            @"    }"
            @"    if (tag === 'TEXTAREA' || tag === 'INPUT') {"
            @"      const inpType = tag === 'INPUT' ? (target.type || 'text').toLowerCase() : 'textarea';"
            @"      const canExec = tag === 'TEXTAREA' || inpType === '' || inpType === 'text' || inpType === 'search' || inpType === 'url' || inpType === 'tel' || inpType === 'password' || inpType === 'email';"
            @"      if (canExec && typeof document.execCommand === 'function') {"
            @"        let execOk = false;"
            @"        try {"
            @"          if (typeof target.setSelectionRange === 'function') target.setSelectionRange(0, String(target.value || '').length);"
            @"          else if (typeof target.select === 'function') target.select();"
            @"          if (val === '') {"
            @"            execOk = !!(document.execCommand('delete', false, null) && target.value === '');"
            @"          } else {"
            @"            execOk = !!(document.execCommand('insertText', false, val) && target.value === val);"
            @"          }"
            @"        } catch (_) { execOk = false; }"
            @"        if (execOk) {"
            @"          target.dispatchEvent(new Event('change', {bubbles: true, composed: true}));"
            @"          return JSON.stringify({ok: true, method: 'js_fill', strategy: 'execCommand', role: roleOf(target)});"
            @"        }"
            @"      }"
            @"      const proto = tag === 'TEXTAREA' ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;"
            @"      const setter = Object.getOwnPropertyDescriptor(proto, 'value')?.set;"
            @"      if (target._valueTracker && typeof target._valueTracker.setValue === 'function') {"
            @"        try { target._valueTracker.setValue(val ? '' : ' '); } catch (_) {}"
            @"      }"
            @"      try {"
            @"        target.dispatchEvent(new InputEvent('beforeinput', {inputType: val === '' ? 'deleteContentBackward' : 'insertReplacementText', data: val, bubbles: true, cancelable: true, composed: true}));"
            @"      } catch (_) {}"
            @"      if (setter) setter.call(target, val); else target.value = val;"
            @"      try {"
            @"        if (typeof target.setSelectionRange === 'function') target.setSelectionRange(val.length, val.length);"
            @"      } catch (_) {}"
            @"    } else if ('value' in target) {"
            @"      target.value = val;"
            @"    } else {"
            @"      return JSON.stringify({ok: false, error: 'Element is not editable: ' + tag});"
            @"    }"
            @"    try {"
            @"      target.dispatchEvent(new InputEvent('input', {inputType: val === '' ? 'deleteContentBackward' : 'insertText', data: val, bubbles: true, cancelable: true, composed: true}));"
            @"    } catch (_) {"
            @"      target.dispatchEvent(new Event('input', {bubbles: true, cancelable: true, composed: true}));"
            @"    }"
            @"    target.dispatchEvent(new Event('change', {bubbles: true, composed: true}));"
            @"    return JSON.stringify({ok: true, method: 'js_fill', strategy: 'value_setter', role: roleOf(target)});"
            @"  }"
            @"  return JSON.stringify({ok: false, error: 'unsupported tab op: ' + op});"
            @"} catch (e) { return JSON.stringify({ok: false, error: String(e)}); } })()",
            bg_js_literal(op), bg_js_literal(nodeId ?: @""), bg_js_literal(role), bg_js_literal(text), bg_js_literal(exact),
            nth, bg_js_literal(val), vx, vy, delta_x, delta_y, bg_js_literal(keyName), uploadJson ?: @"[]"];
}

uint64_t bgcua_sys_tab_act_js(
    const uint8_t *op_ptr, size_t op_len,
    const uint8_t *val_ptr, size_t val_len
) {
    @autoreleasepool {
        NSString *op = nsstr_from_slice(op_ptr, op_len);
        NSString *val = nsstr_from_slice(val_ptr, val_len);
        NSString *js = bg_build_tab_act_js(op, @"", @"", @"", @"", 0, val, 0.0, 0.0, 0, 0, @"", @"[]");
        return buf_store_nsdata([js dataUsingEncoding:NSUTF8StringEncoding]);
    }
}

uint64_t bgcua_sys_tab_act_js_for_id(
    const uint8_t *op_ptr, size_t op_len,
    const uint8_t *node_id_ptr, size_t node_id_len,
    const uint8_t *val_ptr, size_t val_len
) {
    @autoreleasepool {
        NSString *op = nsstr_from_slice(op_ptr, op_len);
        NSString *nodeId = nsstr_from_slice(node_id_ptr, node_id_len);
        NSString *val = nsstr_from_slice(val_ptr, val_len);
        NSString *js = bg_build_tab_act_js(op, nodeId, @"", @"", @"", 0, val, 0.0, 0.0, 0, 0, @"", @"[]");
        return buf_store_nsdata([js dataUsingEncoding:NSUTF8StringEncoding]);
    }
}

// Perform DOM action in ANY tab (including non-active / alternative tabs!) via Apple Events JS (0ms focus steal!)
uint64_t bgcua_sys_tab_act(
    uint32_t wid, int32_t pid,
    const uint8_t *bundle_ptr, size_t bundle_len,
    const uint8_t *title_ptr, size_t title_len,
    const uint8_t *as_win_ptr, size_t as_win_len,
    const uint8_t *tab_id_ptr, size_t tab_id_len,
    const uint8_t *op_ptr, size_t op_len,
    const uint8_t *role_ptr, size_t role_len,
    const uint8_t *text_ptr, size_t text_len,
    const uint8_t *exact_ptr, size_t exact_len,
    int32_t nth,
    const uint8_t *val_ptr, size_t val_len,
    double vx, double vy,
    int32_t delta_x, int32_t delta_y,
    const uint8_t *key_ptr, size_t key_len,
    const uint8_t *node_id_ptr, size_t node_id_len
) {
    @autoreleasepool {
        NSString *bundleId = nsstr_from_slice(bundle_ptr, bundle_len);
        NSString *title = nsstr_from_slice(title_ptr, title_len);
        NSString *asWinId = nsstr_from_slice(as_win_ptr, as_win_len);
        NSString *tabId = nsstr_from_slice(tab_id_ptr, tab_id_len);
        const BgBrowserSpec *spec = bg_spec_for_bundle(bundleId);
        if (!spec) return buf_store_json(@{ @"ok": @NO, @"error": @"Not a scriptable browser" });
        if (asWinId.length == 0 && wid > 0 && pid > 0) {
            asWinId = bg_resolve_as_win_id_for_cg_wid(spec, pid, wid, title) ?: @"";
        }
        NSString *op = nsstr_from_slice(op_ptr, op_len);
        NSString *role = nsstr_from_slice(role_ptr, role_len);
        NSString *text = nsstr_from_slice(text_ptr, text_len);
        NSString *exact = nsstr_from_slice(exact_ptr, exact_len);
        NSString *val = nsstr_from_slice(val_ptr, val_len);
        NSString *keyName = nsstr_from_slice(key_ptr, key_len);
        NSString *nodeId = nsstr_from_slice(node_id_ptr, node_id_len);

        // For op=upload, read local file paths on the host and pass base64 payloads into DataTransfer.
        NSString *uploadJson = @"[]";
        if ([op isEqualToString:@"upload"]) {
            NSArray<NSString *> *paths = [val componentsSeparatedByString:@"\n"];
            NSMutableArray *items = [NSMutableArray array];
            for (NSString *rawPath in paths) {
                NSString *p = [rawPath stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
                if (p.length == 0) continue;
                NSData *data = [NSData dataWithContentsOfFile:p];
                if (!data) {
                    return buf_store_json(@{ @"ok": @NO, @"error": [NSString stringWithFormat:@"Failed to read file: %@", p] });
                }
                NSString *mime = bg_mime_type_for_path(p);
                [items addObject:@{
                    @"name": p.lastPathComponent ?: @"upload.bin",
                    @"mime": mime,
                    @"b64": [data base64EncodedStringWithOptions:0],
                }];
            }
            if (items.count == 0) {
                return buf_store_json(@{ @"ok": @NO, @"error": @"No file paths provided for op=upload" });
            }
            NSData *jd = [NSJSONSerialization dataWithJSONObject:items options:0 error:nil];
            if (jd) uploadJson = [[NSString alloc] initWithData:jd encoding:NSUTF8StringEncoding] ?: @"[]";
        }

        NSString *js = bg_build_tab_act_js(
            op, nodeId, role, text, exact, nth, val, vx, vy, delta_x, delta_y, keyName, uploadJson);

        BOOL isMutatingTabOp = [op isEqualToString:@"press"] ||
            [op isEqualToString:@"select"] ||
            [op isEqualToString:@"fill"] ||
            [op isEqualToString:@"upload"] ||
            [op isEqualToString:@"click_at"] ||
            [op isEqualToString:@"key"];
        BgAxGuardScope scope;
        memset(&scope, 0, sizeof(scope));
        if (isMutatingTabOp) {
            bg_ax_guard_begin_target(&scope, pid, wid);
        }
        NSDictionary *res = bg_exec_tab_js(spec, pid, asWinId, tabId, js);
        if (isMutatingTabOp) {
            if ([res[@"ok"] boolValue]) {
                bg_ax_guard_end_adaptive(&scope, 200000, 500000, 150000);
            } else {
                bg_ax_guard_end(&scope, 10000);
            }
        }
        if (![res[@"ok"] boolValue]) return buf_store_json(res);
        NSString *valStr = res[@"value"] ?: @"";
        NSData *d = [valStr dataUsingEncoding:NSUTF8StringEncoding];
        if (d) {
            id parsed = [NSJSONSerialization JSONObjectWithData:d options:0 error:nil];
            if ([parsed isKindOfClass:[NSDictionary class]]) return buf_store_json(parsed);
        }
    return buf_store_json(@{ @"ok": @NO, @"error": @"Invalid JSON returned from tab action" });
    }
}

static NSString *bg_ax_menu_normalize_title(NSString *s) {
    if (!s) return @"";
    NSString *trimmed = [s stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    NSString *ellipsis = [trimmed stringByReplacingOccurrencesOfString:@"..." withString:@"\u2026"];
    return [ellipsis lowercaseString];
}

static int32_t bg_ax_menu_mods_from_cg_flags(uint64_t flags_mask) {
    int32_t m = 0;
    if (flags_mask & kCGEventFlagMaskShift) m |= (1 << 0);          // kMenuShiftModifier
    if (flags_mask & kCGEventFlagMaskAlternate) m |= (1 << 1);      // kMenuOptionModifier
    if (flags_mask & kCGEventFlagMaskControl) m |= (1 << 2);        // kMenuControlModifier
    if ((flags_mask & kCGEventFlagMaskCommand) == 0) m |= (1 << 3); // kMenuNoCommandModifier
    return m;
}

static int32_t bg_ax_menu_copy_int(AXUIElementRef el, CFStringRef attr, BOOL *outHasVal) {
    if (outHasVal) *outHasVal = NO;
    CFTypeRef val = NULL;
    if (AXUIElementCopyAttributeValue(el, attr, &val) != kAXErrorSuccess || !val) {
        return 0;
    }
    int32_t out = 0;
    if (CFGetTypeID(val) == CFNumberGetTypeID()) {
        if (CFNumberGetValue((CFNumberRef)val, kCFNumberSInt32Type, &out) && outHasVal) {
            *outHasVal = YES;
        }
    }
    CFRelease(val);
    return out;
}

static NSArray *bg_ax_menu_submenu_items(AXUIElementRef item) {
    NSArray *children = ax_copy_children(item);
    for (id obj in children) {
        if (CFGetTypeID((__bridge CFTypeRef)obj) != AXUIElementGetTypeID()) continue;
        AXUIElementRef c = (__bridge AXUIElementRef)obj;
        NSString *role = ax_copy_string(c, kAXRoleAttribute);
        if ([role isEqualToString:@"AXMenu"]) {
            return ax_copy_children(c);
        }
    }
    return @[];
}

static AXUIElementRef bg_ax_menu_match_child(NSArray *items, NSString *segment, NSString **outTitle) {
    NSString *want = bg_ax_menu_normalize_title(segment);
    if (want.length == 0) return NULL;
    AXUIElementRef prefixHit = NULL;
    NSString *prefixTitle = nil;
    for (id obj in items) {
        if (CFGetTypeID((__bridge CFTypeRef)obj) != AXUIElementGetTypeID()) continue;
        AXUIElementRef el = (__bridge AXUIElementRef)obj;
        NSString *title = ax_copy_string(el, kAXTitleAttribute);
        if (title.length == 0) continue;
        NSString *norm = bg_ax_menu_normalize_title(title);
        if ([norm isEqualToString:want]) {
            if (prefixHit) CFRelease(prefixHit);
            CFRetain(el);
            if (outTitle) *outTitle = title;
            return el;
        }
        if (!prefixHit && [norm hasPrefix:want]) {
            CFRetain(el);
            prefixHit = el;
            prefixTitle = title;
        }
    }
    if (prefixHit && outTitle) *outTitle = prefixTitle;
    return prefixHit;
}

static void bg_ax_menu_swap_main_begin(
    int32_t pid,
    uint32_t wid,
    NSString *title,
    BOOL guarding,
    AXUIElementRef *outTargetWin,
    AXUIElementRef *outPrevMainWin,
    BOOL *outSwappedMain
) {
    if (outTargetWin) *outTargetWin = NULL;
    if (outPrevMainWin) *outPrevMainWin = NULL;
    if (outSwappedMain) *outSwappedMain = NO;
    if (!guarding || wid == 0) return;
    AXUIElementRef targetWin = ax_find_window(wid, pid, title ?: @"");
    if (!targetWin) return;
    if (outTargetWin) *outTargetWin = targetWin;
    NSNumber *isMain = ax_copy_bool(targetWin, kAXMainAttribute);
    if (!isMain || ![isMain boolValue]) {
        AXUIElementRef appEl = AXUIElementCreateApplication(pid);
        if (appEl) {
            if (outPrevMainWin) *outPrevMainWin = ax_copy_element(appEl, kAXMainWindowAttribute);
            CFRelease(appEl);
        }
        if (AXUIElementSetAttributeValue(targetWin, kAXMainAttribute, kCFBooleanTrue) == kAXErrorSuccess) {
            if (outSwappedMain) *outSwappedMain = YES;
            usleep(15000);
        }
    }
}

static void bg_ax_menu_swap_main_end(
    AXUIElementRef targetWin,
    AXUIElementRef prevMainWin,
    BOOL swappedMain
) {
    if (swappedMain && prevMainWin) {
        (void)AXUIElementSetAttributeValue(prevMainWin, kAXMainAttribute, kCFBooleanTrue);
    }
    if (prevMainWin) CFRelease(prevMainWin);
    if (targetWin) CFRelease(targetWin);
}

typedef struct {
    AXUIElementRef enabledEl;
    AXUIElementRef disabledEl;
    __strong NSString *enabledPath;
    __strong NSString *disabledPath;
    int visited;
} BgAxMenuShortcutSearch;

static void bg_ax_menu_walk_shortcut(
    AXUIElementRef el,
    NSString *prefix,
    int depth,
    NSString *wantCharLow,
    int32_t wantKeycode,
    int32_t wantMods,
    BgAxMenuShortcutSearch *st
) {
    if (!st || st->enabledEl != NULL || depth > 5 || st->visited >= 1500) return;
    NSArray *children = ax_copy_children(el);
    for (id obj in children) {
        if (st->enabledEl != NULL || st->visited >= 1500) return;
        if (CFGetTypeID((__bridge CFTypeRef)obj) != AXUIElementGetTypeID()) continue;
        AXUIElementRef c = (__bridge AXUIElementRef)obj;
        st->visited++;
        NSString *role = ax_copy_string(c, kAXRoleAttribute) ?: @"";
        if ([role isEqualToString:@"AXMenu"]) {
            bg_ax_menu_walk_shortcut(c, prefix, depth + 1, wantCharLow, wantKeycode, wantMods, st);
            continue;
        }
        if (![role isEqualToString:@"AXMenuBarItem"] && ![role isEqualToString:@"AXMenuItem"]) {
            continue;
        }
        NSString *title = ax_copy_string(c, kAXTitleAttribute) ?: @"";
        if (depth == 0 && ([title isEqualToString:@"Apple"] || title.length == 0)) {
            continue;
        }
        NSString *path = title.length > 0
            ? (prefix.length > 0 ? [NSString stringWithFormat:@"%@ > %@", prefix, title] : title)
            : prefix;

        if ([role isEqualToString:@"AXMenuItem"]) {
            NSString *cmdChar = ax_copy_string(c, kAXMenuItemCmdCharAttribute);
            NSString *trimmedChar = cmdChar
                ? [[cmdChar stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]] lowercaseString]
                : @"";
            BOOL hasVk = NO;
            int32_t cmdVk = bg_ax_menu_copy_int(c, kAXMenuItemCmdVirtualKeyAttribute, &hasVk);
            BOOL keyMatches = NO;
            if (trimmedChar.length > 0 && wantCharLow.length > 0) {
                keyMatches = [trimmedChar isEqualToString:wantCharLow];
            } else if (trimmedChar.length == 0 && hasVk && wantKeycode >= 0) {
                keyMatches = (cmdVk == wantKeycode);
            }
            if (keyMatches) {
                BOOL hasMods = NO;
                int32_t itemMods = bg_ax_menu_copy_int(c, kAXMenuItemCmdModifiersAttribute, &hasMods);
                if (!hasMods) itemMods = 0;
                if (itemMods == wantMods) {
                    NSNumber *enNum = ax_copy_bool(c, kAXEnabledAttribute);
                    BOOL isEnabled = enNum ? [enNum boolValue] : YES;
                    if (isEnabled) {
                        CFRetain(c);
                        st->enabledEl = c;
                        st->enabledPath = path;
                        return;
                    }
                    if (!st->disabledEl) {
                        CFRetain(c);
                        st->disabledEl = c;
                        st->disabledPath = path;
                    }
                }
            }
        }
        bg_ax_menu_walk_shortcut(c, path, depth + 1, wantCharLow, wantKeycode, wantMods, st);
    }
}

uint64_t bgcua_sys_ax_menu_press(
    int32_t pid,
    uint32_t wid,
    const uint8_t *title_ptr,
    size_t title_len,
    const uint8_t *path_ptr,
    size_t path_len
) {
    @autoreleasepool {
        NSString *pathJson = nsstr_from_slice(path_ptr, path_len);
        NSData *data = [pathJson dataUsingEncoding:NSUTF8StringEncoding];
        id parsed = data ? [NSJSONSerialization JSONObjectWithData:data options:0 error:nil] : nil;
        if (![parsed isKindOfClass:[NSArray class]] || [(NSArray *)parsed count] == 0) {
            return buf_store_json(@{ @"ok": @NO, @"found": @NO, @"error": @"Menu path must be a non-empty array of item titles" });
        }
        NSMutableArray<NSString *> *segments = [NSMutableArray array];
        for (id item in (NSArray *)parsed) {
            if (![item isKindOfClass:[NSString class]]) continue;
            NSString *s = [(NSString *)item stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
            if (s.length > 0) [segments addObject:s];
        }
        if (segments.count == 0) {
            return buf_store_json(@{ @"ok": @NO, @"found": @NO, @"error": @"Menu path must contain at least one non-empty title" });
        }

        BgFocusSnap front = bg_focus_snapshot();
        if (wid > 0 && front.valid && front.pid == pid && front.wid != wid) {
            return buf_store_json(@{
                @"ok": @NO, @"found": @NO, @"refused": @YES,
                @"error": @"Refused menu press on background window while user is actively working in another window of the same app",
            });
        }

        BgAxGuardScope scope;
        bg_ax_guard_begin_target(&scope, pid, wid);
        BOOL guarding = scope.guarding && (front.valid && front.pid != pid);
        NSString *title = nsstr_from_slice(title_ptr, title_len);
        AXUIElementRef targetWin = NULL;
        AXUIElementRef prevMainWin = NULL;
        BOOL swappedMain = NO;
        bg_ax_menu_swap_main_begin(pid, wid, title, guarding, &targetWin, &prevMainWin, &swappedMain);

        AXUIElementRef appEl = AXUIElementCreateApplication(pid);
        if (!appEl) {
            bg_ax_menu_swap_main_end(targetWin, prevMainWin, swappedMain);
            bg_ax_guard_end(&scope, 12000);
            return buf_store_json(@{ @"ok": @NO, @"found": @NO, @"error": @"Failed to create AX application element" });
        }
        AXUIElementSetMessagingTimeout(appEl, 2.0f);

        CFTypeRef mbRef = NULL;
        AXError mbErr = AXUIElementCopyAttributeValue(appEl, kAXMenuBarAttribute, &mbRef);
        CFRelease(appEl);
        if (mbErr != kAXErrorSuccess || !mbRef || CFGetTypeID(mbRef) != AXUIElementGetTypeID()) {
            if (mbRef) CFRelease(mbRef);
            bg_ax_menu_swap_main_end(targetWin, prevMainWin, swappedMain);
            bg_ax_guard_end(&scope, 12000);
            return buf_store_json(@{
                @"ok": @NO, @"found": @NO, @"code": @((int)mbErr),
                @"error": [NSString stringWithFormat:@"Application has no accessible AX menu bar (code %d)", (int)mbErr],
            });
        }

        AXUIElementRef menuBar = (AXUIElementRef)mbRef;
        NSArray *candidates = ax_copy_children(menuBar);
        CFRelease(menuBar);
        NSMutableArray<NSString *> *matched = [NSMutableArray array];
        AXUIElementRef target = NULL;

        for (NSUInteger i = 0; i < segments.count; i++) {
            NSString *seg = segments[i];
            NSString *hitTitle = nil;
            AXUIElementRef hit = bg_ax_menu_match_child(candidates, seg, &hitTitle);
            if (!hit) {
                NSString *joined = [matched componentsJoinedByString:@" > "];
                NSString *err = joined.length > 0
                    ? [NSString stringWithFormat:@"Menu item '%@' not found under '%@'", seg, joined]
                    : [NSString stringWithFormat:@"Top-level menu '%@' not found", seg];
                bg_ax_menu_swap_main_end(targetWin, prevMainWin, swappedMain);
                bg_ax_guard_end(&scope, 12000);
                return buf_store_json(@{ @"ok": @NO, @"found": @NO, @"error": err, @"matched": matched });
            }
            [matched addObject:(hitTitle ?: seg)];
            if (i + 1 == segments.count) {
                target = hit;
            } else {
                candidates = bg_ax_menu_submenu_items(hit);
                CFRelease(hit);
                if (candidates.count == 0) {
                    NSString *joined = [matched componentsJoinedByString:@" > "];
                    bg_ax_menu_swap_main_end(targetWin, prevMainWin, swappedMain);
                    bg_ax_guard_end(&scope, 12000);
                    return buf_store_json(@{
                        @"ok": @NO, @"found": @NO, @"matched": matched,
                        @"error": [NSString stringWithFormat:@"Menu '%@' has no submenu items", joined],
                    });
                }
            }
        }

        NSString *joinedPath = [matched componentsJoinedByString:@" > "];
        if (!target) {
            bg_ax_menu_swap_main_end(targetWin, prevMainWin, swappedMain);
            bg_ax_guard_end(&scope, 12000);
            return buf_store_json(@{ @"ok": @NO, @"found": @NO, @"matched": matched, @"error": @"Menu target not found" });
        }

        NSNumber *enabled = ax_copy_bool(target, kAXEnabledAttribute);
        if (enabled && ![enabled boolValue]) {
            CFRelease(target);
            bg_ax_menu_swap_main_end(targetWin, prevMainWin, swappedMain);
            bg_ax_guard_end(&scope, 12000);
            return buf_store_json(@{
                @"ok": @NO, @"found": @YES, @"enabled": @NO, @"path": joinedPath, @"matched": matched,
                @"error": [NSString stringWithFormat:@"Menu item '%@' is disabled", joinedPath],
            });
        }

        AXError err = AXUIElementPerformAction(target, kAXPressAction);
        CFRelease(target);
        bg_ax_menu_swap_main_end(targetWin, prevMainWin, swappedMain);
        bg_ax_guard_end_adaptive(&scope, 250000, 750000, 200000);

        if (err != kAXErrorSuccess) {
            return buf_store_json(@{
                @"ok": @NO, @"found": @YES, @"enabled": @YES, @"code": @((int)err),
                @"path": joinedPath, @"matched": matched,
                @"error": [NSString stringWithFormat:@"AXPress failed for menu item '%@' (code %d)", joinedPath, (int)err],
            });
        }
        return buf_store_json(@{
            @"ok": @YES, @"found": @YES, @"enabled": @YES,
            @"actionUsed": @"AXPress", @"path": joinedPath, @"matched": matched,
        });
    }
}

uint64_t bgcua_sys_ax_menu_shortcut(
    int32_t pid,
    uint32_t wid,
    const uint8_t *title_ptr,
    size_t title_len,
    const uint8_t *key_ptr,
    size_t key_len,
    int32_t keycode,
    uint64_t flags_mask
) {
    @autoreleasepool {
        NSString *keyRaw = nsstr_from_slice(key_ptr, key_len);
        NSString *wantCharLow = [[keyRaw stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]] lowercaseString];
        if (wantCharLow.length != 1) {
            wantCharLow = @"";
        }
        if (wantCharLow.length == 0 && keycode < 0) {
            return buf_store_json(@{ @"ok": @NO, @"found": @NO, @"error": @"No key char or virtual keycode provided" });
        }

        BgFocusSnap front = bg_focus_snapshot();
        if (wid > 0 && front.valid && front.pid == pid && front.wid != wid) {
            return buf_store_json(@{
                @"ok": @NO, @"found": @NO, @"refused": @YES,
                @"error": @"Refused menu shortcut on background window while user is actively working in another window of the same app",
            });
        }

        BgAxGuardScope scope;
        bg_ax_guard_begin_target(&scope, pid, wid);
        BOOL guarding = scope.guarding && (front.valid && front.pid != pid);
        NSString *title = nsstr_from_slice(title_ptr, title_len);
        AXUIElementRef targetWin = NULL;
        AXUIElementRef prevMainWin = NULL;
        BOOL swappedMain = NO;
        bg_ax_menu_swap_main_begin(pid, wid, title, guarding, &targetWin, &prevMainWin, &swappedMain);

        AXUIElementRef appEl = AXUIElementCreateApplication(pid);
        if (!appEl) {
            bg_ax_menu_swap_main_end(targetWin, prevMainWin, swappedMain);
            bg_ax_guard_end(&scope, 12000);
            return buf_store_json(@{ @"ok": @NO, @"found": @NO, @"error": @"Failed to create AX application element" });
        }
        AXUIElementSetMessagingTimeout(appEl, 2.0f);

        CFTypeRef mbRef = NULL;
        AXError mbErr = AXUIElementCopyAttributeValue(appEl, kAXMenuBarAttribute, &mbRef);
        CFRelease(appEl);
        if (mbErr != kAXErrorSuccess || !mbRef || CFGetTypeID(mbRef) != AXUIElementGetTypeID()) {
            if (mbRef) CFRelease(mbRef);
            bg_ax_menu_swap_main_end(targetWin, prevMainWin, swappedMain);
            bg_ax_guard_end(&scope, 12000);
            return buf_store_json(@{
                @"ok": @NO, @"found": @NO, @"code": @((int)mbErr),
                @"error": [NSString stringWithFormat:@"Application has no accessible AX menu bar (code %d)", (int)mbErr],
            });
        }

        int32_t wantMods = bg_ax_menu_mods_from_cg_flags(flags_mask);
        BgAxMenuShortcutSearch st = { NULL, NULL, nil, nil, 0 };
        bg_ax_menu_walk_shortcut((AXUIElementRef)mbRef, @"", 0, wantCharLow, keycode, wantMods, &st);
        CFRelease(mbRef);

        if (!st.enabledEl) {
            if (st.disabledEl) {
                NSString *path = st.disabledPath ?: @"";
                CFRelease(st.disabledEl);
                bg_ax_menu_swap_main_end(targetWin, prevMainWin, swappedMain);
                bg_ax_guard_end(&scope, 12000);
                return buf_store_json(@{
                    @"ok": @NO, @"found": @YES, @"enabled": @NO, @"path": path,
                    @"error": [NSString stringWithFormat:@"Menu item '%@' is disabled", path],
                });
            }
            bg_ax_menu_swap_main_end(targetWin, prevMainWin, swappedMain);
            bg_ax_guard_end(&scope, 12000);
            return buf_store_json(@{ @"ok": @NO, @"found": @NO, @"error": @"No matching menu bar shortcut found" });
        }

        if (st.disabledEl) CFRelease(st.disabledEl);
        NSString *path = st.enabledPath ?: @"";
        AXError err = AXUIElementPerformAction(st.enabledEl, kAXPressAction);
        CFRelease(st.enabledEl);
        bg_ax_menu_swap_main_end(targetWin, prevMainWin, swappedMain);
        bg_ax_guard_end_adaptive(&scope, 250000, 750000, 200000);

        if (err != kAXErrorSuccess) {
            return buf_store_json(@{
                @"ok": @NO, @"found": @YES, @"enabled": @YES, @"code": @((int)err), @"path": path,
                @"error": [NSString stringWithFormat:@"AXPress failed for menu item '%@' (code %d)", path, (int)err],
            });
        }
        return buf_store_json(@{
            @"ok": @YES, @"found": @YES, @"enabled": @YES, @"actionUsed": @"AXPress", @"path": path,
        });
    }
}

// Background-safe key delivery to a specific window ID (even occluded behind other windows of the same PID!).
// Returns: 1 = delivered, -2 = refused because user is actively working in another window of the same PID, 0 = error.
int32_t bgcua_sys_press_key_bg(
    int32_t pid, uint32_t wid,
    const uint8_t *title_ptr, size_t title_len,
    uint16_t keycode, uint64_t flags_mask
) {
    @autoreleasepool {
        BgFocusSnap front = bg_focus_snapshot();
        // Never disrupt the user if they are actively typing in a DIFFERENT window of the same app/browser!
        if (front.valid && front.pid == pid && front.wid != wid) {
            return -2;
        }

        BgAxGuardScope scope;
        bg_ax_guard_begin_target(&scope, pid, wid);
        int guarding = scope.guarding && (front.valid && front.pid != pid);

        NSString *title = nsstr_from_slice(title_ptr, title_len);
        AXUIElementRef targetWin = NULL;
        AXUIElementRef prevMainWin = NULL;
        BOOL swappedMain = NO;

        if (guarding) {
            targetWin = ax_find_window(wid, pid, title);
            if (targetWin) {
                NSNumber *isMain = ax_copy_bool(targetWin, kAXMainAttribute);
                if (!isMain || ![isMain boolValue]) {
                    AXUIElementRef appEl = AXUIElementCreateApplication(pid);
                    if (appEl) {
                        prevMainWin = ax_copy_element(appEl, kAXMainWindowAttribute);
                        CFRelease(appEl);
                    }
                    if (AXUIElementSetAttributeValue(targetWin, kAXMainAttribute, kCFBooleanTrue) == kAXErrorSuccess) {
                        swappedMain = YES;
                        usleep(12000);
                    }
                }
            }
        }

        int32_t ok = bg_press_key_raw(pid, wid, keycode, flags_mask);

        if (swappedMain) {
            usleep(15000);
            if (prevMainWin) {
                (void)AXUIElementSetAttributeValue(prevMainWin, kAXMainAttribute, kCFBooleanTrue);
            }
        }
        BOOL isCommandChord = (flags_mask & kCGEventFlagMaskCommand) != 0;
        BOOL isActivationKey = (keycode == 36 || keycode == 76 || keycode == 49);
        if (isCommandChord) {
            // Keep the focus guard alive across asynchronous sheet/panel creation (e.g., Finder Cmd+Shift+G).
            bg_ax_guard_end_adaptive(&scope, 250000, 750000, 200000);
        } else if (isActivationKey) {
            bg_ax_guard_end_adaptive(&scope, scope.isBrowser ? 250000 : 120000, scope.isBrowser ? 600000 : 450000, 150000);
        } else {
            bg_ax_guard_end(&scope, scope.isBrowser ? 30000 : 12000);
        }
        if (prevMainWin) CFRelease(prevMainWin);
        if (targetWin) CFRelease(targetWin);
        return ok;
    }
}

// ============================================================================
// Native macOS Touch ID (LocalAuthentication) & Keychain (Security.framework)
// ============================================================================

static NSMutableDictionary *bgcua_keychain_base_query(NSString *service, NSString *account) {
    NSMutableDictionary *query = [NSMutableDictionary dictionary];
    query[(__bridge id)kSecClass] = (__bridge id)kSecClassGenericPassword;
    query[(__bridge id)kSecAttrService] = service;
    query[(__bridge id)kSecAttrAccount] = account;
    return query;
}

// Returns: 2 = Touch ID / biometrics available, 1 = device passcode/watch available, 0 = unavailable.
int32_t bgcua_sys_biometric_available(void) {
    @autoreleasepool {
        LAContext *ctx = [[LAContext alloc] init];
        NSError *err = nil;
        if ([ctx canEvaluatePolicy:LAPolicyDeviceOwnerAuthenticationWithBiometrics error:&err]) {
            return 2;
        }
        err = nil;
        if ([ctx canEvaluatePolicy:LAPolicyDeviceOwnerAuthentication error:&err]) {
            return 1;
        }
        return 0;
    }
}

// Prompts real macOS Touch ID (or device owner authentication fallback).
// Returns: 1 = approved, 0 = denied/cancelled, -1 = error/unavailable/timeout.
int32_t bgcua_sys_biometric_prompt(const uint8_t *reason_ptr, size_t reason_len) {
    @autoreleasepool {
        NSString *reason = nsstr_from_slice(reason_ptr, reason_len);
        if (reason.length == 0) {
            reason = @"Authenticate virtual card vault operation in bgcua";
        }

        LAContext *ctx = [[LAContext alloc] init];
        NSError *canErr = nil;
        LAPolicy policy = LAPolicyDeviceOwnerAuthenticationWithBiometrics;
        if (![ctx canEvaluatePolicy:policy error:&canErr]) {
            canErr = nil;
            policy = LAPolicyDeviceOwnerAuthentication;
            if (![ctx canEvaluatePolicy:policy error:&canErr]) {
                return -1;
            }
        }

        __block int32_t result = -1;
        dispatch_semaphore_t sem = dispatch_semaphore_create(0);

        [ctx evaluatePolicy:policy
            localizedReason:reason
                      reply:^(BOOL success, NSError * _Nullable error) {
            if (success) {
                result = 1;
            } else if (error != nil) {
                NSInteger code = error.code;
                if (code == LAErrorUserCancel ||
                    code == LAErrorUserFallback ||
                    code == LAErrorAppCancel ||
                    code == LAErrorSystemCancel ||
                    code == LAErrorAuthenticationFailed) {
                    result = 0;
                } else {
                    result = -1;
                }
            } else {
                result = 0;
            }
            dispatch_semaphore_signal(sem);
        }];

        dispatch_time_t timeout = dispatch_time(DISPATCH_TIME_NOW, (int64_t)(120 * NSEC_PER_SEC));
        if (dispatch_semaphore_wait(sem, timeout) != 0) {
            [ctx invalidate];
            return -1;
        }
        return result;
    }
}

// Stores or updates a generic password secret in macOS Keychain.
// Returns: 1 = success, -1 = invalid args, -2 = Keychain error.
int32_t bgcua_sys_keychain_set(
    const uint8_t *service_ptr, size_t service_len,
    const uint8_t *account_ptr, size_t account_len,
    const uint8_t *secret_ptr, size_t secret_len
) {
    @autoreleasepool {
        if (!service_ptr || service_len == 0 || !account_ptr || account_len == 0) {
            return -1;
        }
        if (secret_len > 0 && !secret_ptr) {
            return -1;
        }
        NSString *svcStr = nsstr_from_slice(service_ptr, service_len);
        NSString *acctStr = nsstr_from_slice(account_ptr, account_len);
        if (svcStr.length == 0 || acctStr.length == 0) {
            return -1;
        }

        NSData *secretData = (secret_len > 0)
            ? [NSData dataWithBytes:secret_ptr length:secret_len]
            : [NSData data];

        NSMutableDictionary *query = bgcua_keychain_base_query(svcStr, acctStr);
        NSDictionary *updateAttrs = @{
            (__bridge id)kSecValueData: secretData,
            (__bridge id)kSecAttrAccessible: (__bridge id)kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
        };

        OSStatus st = SecItemUpdate((__bridge CFDictionaryRef)query, (__bridge CFDictionaryRef)updateAttrs);
        if (st == errSecSuccess) {
            return 1;
        }
        if (st == errSecItemNotFound) {
            NSMutableDictionary *addAttrs = [query mutableCopy];
            addAttrs[(__bridge id)kSecValueData] = secretData;
            addAttrs[(__bridge id)kSecAttrAccessible] = (__bridge id)kSecAttrAccessibleWhenUnlockedThisDeviceOnly;
            st = SecItemAdd((__bridge CFDictionaryRef)addAttrs, NULL);
            if (st == errSecSuccess) {
                return 1;
            }
        }
        return -2;
    }
}

// Reads a generic password secret from macOS Keychain into an opaque buffer handle.
// Returns non-zero buffer handle on success, 0 if not found or error.
// Caller MUST release the handle with bgcua_sys_buf_free (which zeroes memory before free).
uint64_t bgcua_sys_keychain_get(
    const uint8_t *service_ptr, size_t service_len,
    const uint8_t *account_ptr, size_t account_len
) {
    @autoreleasepool {
        if (!service_ptr || service_len == 0 || !account_ptr || account_len == 0) {
            return 0;
        }
        NSString *svcStr = nsstr_from_slice(service_ptr, service_len);
        NSString *acctStr = nsstr_from_slice(account_ptr, account_len);
        if (svcStr.length == 0 || acctStr.length == 0) {
            return 0;
        }

        NSMutableDictionary *query = bgcua_keychain_base_query(svcStr, acctStr);
        query[(__bridge id)kSecReturnData] = @YES;
        query[(__bridge id)kSecMatchLimit] = (__bridge id)kSecMatchLimitOne;

        CFTypeRef resultRef = NULL;
        OSStatus st = SecItemCopyMatching((__bridge CFDictionaryRef)query, &resultRef);
        if (st != errSecSuccess || resultRef == NULL) {
            return 0;
        }

        NSData *data = (__bridge_transfer NSData *)resultRef;
        return buf_store_bytes((const uint8_t *)data.bytes, (size_t)data.length);
    }
}

// Deletes a generic password secret from macOS Keychain.
// Returns: 1 = deleted, 0 = not found, -1 = invalid args/error.
int32_t bgcua_sys_keychain_delete(
    const uint8_t *service_ptr, size_t service_len,
    const uint8_t *account_ptr, size_t account_len
) {
    @autoreleasepool {
        if (!service_ptr || service_len == 0 || !account_ptr || account_len == 0) {
            return -1;
        }
        NSString *svcStr = nsstr_from_slice(service_ptr, service_len);
        NSString *acctStr = nsstr_from_slice(account_ptr, account_len);
        if (svcStr.length == 0 || acctStr.length == 0) {
            return -1;
        }

        NSMutableDictionary *query = bgcua_keychain_base_query(svcStr, acctStr);
        OSStatus st = SecItemDelete((__bridge CFDictionaryRef)query);
        if (st == errSecSuccess) {
            return 1;
        }
        if (st == errSecItemNotFound) {
            return 0;
        }
        return -1;
    }
}

// ============================================================================
// Zero-Leak Tab Payment Field Read (for vcard_seal) & Fill (for vcard_fill)
// ============================================================================

uint64_t bgcua_sys_tab_vcard_read(
    uint32_t wid, int32_t pid,
    const uint8_t *bundle_ptr, size_t bundle_len,
    const uint8_t *title_ptr, size_t title_len,
    const uint8_t *as_win_ptr, size_t as_win_len,
    const uint8_t *tab_id_ptr, size_t tab_id_len,
    const uint8_t *pan_sel_ptr, size_t pan_sel_len,
    const uint8_t *cvv_sel_ptr, size_t cvv_sel_len,
    const uint8_t *exp_sel_ptr, size_t exp_sel_len,
    const uint8_t *name_sel_ptr, size_t name_sel_len
) {
    @autoreleasepool {
        NSString *bundleId = nsstr_from_slice(bundle_ptr, bundle_len);
        NSString *title = nsstr_from_slice(title_ptr, title_len);
        NSString *asWinId = nsstr_from_slice(as_win_ptr, as_win_len);
        NSString *tabId = nsstr_from_slice(tab_id_ptr, tab_id_len);
        const BgBrowserSpec *spec = bg_spec_for_bundle(bundleId);
        if (!spec) return buf_store_json(@{ @"ok": @NO, @"error": @"Not a scriptable browser" });
        if (asWinId.length == 0 && wid > 0 && pid > 0) {
            asWinId = bg_resolve_as_win_id_for_cg_wid(spec, pid, wid, title) ?: @"";
        }
        NSString *panSel = nsstr_from_slice(pan_sel_ptr, pan_sel_len);
        NSString *cvvSel = nsstr_from_slice(cvv_sel_ptr, cvv_sel_len);
        NSString *expSel = nsstr_from_slice(exp_sel_ptr, exp_sel_len);
        NSString *nameSel = nsstr_from_slice(name_sel_ptr, name_sel_len);

        NSString *js = [NSString stringWithFormat:
            @"(() => {"
            @"  const readVal = (sel, fallbacks) => {"
            @"    const list = sel ? [sel] : fallbacks;"
            @"    for (const q of list) {"
            @"      try {"
            @"        const el = document.querySelector(q);"
            @"        if (!el) continue;"
            @"        const v = (el.value !== undefined && el.value !== null && String(el.value).trim() !== '') ? String(el.value).trim() : (el.textContent || '').trim();"
            @"        if (v) return v;"
            @"      } catch (_) {}"
            @"    }"
            @"    return '';"
            @"  };"
            @"  const pan = readVal(%@, ['input[autocomplete=\"cc-number\"]','input[name=\"cc-number\"]','input[name*=\"cardnumber\" i]','#cc-number','[data-vcard-pan]']);"
            @"  const cvv = readVal(%@, ['input[autocomplete=\"cc-csc\"]','input[name=\"cc-csc\"]','input[name*=\"cvv\" i]','input[name*=\"cvc\" i]','#cc-csc','[data-vcard-cvv]']);"
            @"  const exp = readVal(%@, ['input[autocomplete=\"cc-exp\"]','input[name=\"cc-exp\"]','#cc-exp','[data-vcard-exp]']);"
            @"  const name = readVal(%@, ['input[autocomplete=\"cc-name\"]','input[name=\"cc-name\"]','#cc-name','[data-vcard-name]']);"
            @"  return JSON.stringify({ok: true, originHost: window.location.hostname || '', url: window.location.href || '', pan, cvv, exp, cardholderName: name});"
            @"})()",
            bg_js_literal(panSel), bg_js_literal(cvvSel), bg_js_literal(expSel), bg_js_literal(nameSel)];

        NSDictionary *res = bg_exec_tab_js(spec, pid, asWinId, tabId, js);
        if (![res[@"ok"] boolValue]) return buf_store_json(res);
        NSString *valStr = res[@"value"] ?: @"";
        NSData *d = [valStr dataUsingEncoding:NSUTF8StringEncoding];
        if (d) {
            id parsed = [NSJSONSerialization JSONObjectWithData:d options:0 error:nil];
            if ([parsed isKindOfClass:[NSDictionary class]]) return buf_store_json(parsed);
        }
        return buf_store_json(@{ @"ok": @NO, @"error": @"Invalid JSON returned from tab vcard read" });
    }
}

uint64_t bgcua_sys_tab_vcard_fill(
    uint32_t wid, int32_t pid,
    const uint8_t *bundle_ptr, size_t bundle_len,
    const uint8_t *title_ptr, size_t title_len,
    const uint8_t *as_win_ptr, size_t as_win_len,
    const uint8_t *tab_id_ptr, size_t tab_id_len,
    const uint8_t *pan_ptr, size_t pan_len,
    const uint8_t *exp_mm_ptr, size_t exp_mm_len,
    const uint8_t *exp_yyyy_ptr, size_t exp_yyyy_len,
    const uint8_t *cvv_ptr, size_t cvv_len,
    const uint8_t *name_ptr, size_t name_len
) {
    @autoreleasepool {
        NSString *bundleId = nsstr_from_slice(bundle_ptr, bundle_len);
        NSString *title = nsstr_from_slice(title_ptr, title_len);
        NSString *asWinId = nsstr_from_slice(as_win_ptr, as_win_len);
        NSString *tabId = nsstr_from_slice(tab_id_ptr, tab_id_len);
        const BgBrowserSpec *spec = bg_spec_for_bundle(bundleId);
        if (!spec) return buf_store_json(@{ @"ok": @NO, @"error": @"Not a scriptable browser" });
        if (asWinId.length == 0 && wid > 0 && pid > 0) {
            asWinId = bg_resolve_as_win_id_for_cg_wid(spec, pid, wid, title) ?: @"";
        }
        NSString *pan = nsstr_from_slice(pan_ptr, pan_len);
        NSString *expMm = nsstr_from_slice(exp_mm_ptr, exp_mm_len);
        NSString *expYyyy = nsstr_from_slice(exp_yyyy_ptr, exp_yyyy_len);
        NSString *cvv = nsstr_from_slice(cvv_ptr, cvv_len);
        NSString *holder = nsstr_from_slice(name_ptr, name_len);
        NSString *expYy = (expYyyy.length >= 2) ? [expYyyy substringFromIndex:(expYyyy.length - 2)] : expYyyy;
        NSString *expCombined = [NSString stringWithFormat:@"%@/%@", expMm, expYy];

        NSString *js = [NSString stringWithFormat:
            @"(() => {"
            @"  const setEl = (el, val) => {"
            @"    if (!el || !val) return false;"
            @"    el.scrollIntoView({block: 'center'});"
            @"    el.focus?.();"
            @"    if (el.tagName === 'SELECT') {"
            @"      for (const opt of Array.from(el.options || [])) {"
            @"        if (opt.value === val || opt.textContent.trim() === val || opt.value === String(parseInt(val, 10))) {"
            @"          el.value = opt.value; break;"
            @"        }"
            @"      }"
            @"    } else {"
            @"      const proto = el.tagName === 'TEXTAREA' ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;"
            @"      const setter = Object.getOwnPropertyDescriptor(proto, 'value')?.set;"
            @"      if (setter) setter.call(el, val); else el.value = val;"
            @"    }"
            @"    el.dispatchEvent(new Event('input', {bubbles: true}));"
            @"    el.dispatchEvent(new Event('change', {bubbles: true}));"
            @"    el.dispatchEvent(new Event('blur', {bubbles: true}));"
            @"    return true;"
            @"  };"
            @"  const findOne = (selectors) => {"
            @"    for (const q of selectors) {"
            @"      const el = document.querySelector(q);"
            @"      if (el) return el;"
            @"    }"
            @"    return null;"
            @"  };"
            @"  const filled = [];"
            @"  const panEl = findOne(['input[autocomplete=\"cc-number\"]','input[name=\"cc-number\"]','input[name*=\"cardnumber\" i]','input[name*=\"card_number\" i]','input[id*=\"cc-number\" i]','input[id*=\"cardNumber\" i]','input[aria-label*=\"card number\" i]','input[placeholder*=\"card number\" i]']);"
            @"  if (setEl(panEl, %@)) filled.push('cc-number');"
            @"  const expEl = findOne(['input[autocomplete=\"cc-exp\"]','input[name=\"cc-exp\"]','input[id*=\"cc-exp\" i]','input[aria-label*=\"expiration\" i]','input[placeholder*=\"MM/YY\" i]']);"
            @"  if (setEl(expEl, %@)) {"
            @"    filled.push('cc-exp');"
            @"  } else {"
            @"    const emEl = findOne(['input[autocomplete=\"cc-exp-month\"]','select[autocomplete=\"cc-exp-month\"]','input[name=\"cc-exp-month\"]','select[name=\"cc-exp-month\"]']);"
            @"    const eyEl = findOne(['input[autocomplete=\"cc-exp-year\"]','select[autocomplete=\"cc-exp-year\"]','input[name=\"cc-exp-year\"]','select[name=\"cc-exp-year\"]']);"
            @"    if (setEl(emEl, %@)) filled.push('cc-exp-month');"
            @"    if (setEl(eyEl, %@)) filled.push('cc-exp-year');"
            @"  }"
            @"  const cscEl = findOne(['input[autocomplete=\"cc-csc\"]','input[name=\"cc-csc\"]','input[name*=\"cvv\" i]','input[name*=\"cvc\" i]','input[id*=\"cc-csc\" i]','input[id*=\"cvv\" i]','input[aria-label*=\"security code\" i]','input[aria-label*=\"cvv\" i]','input[aria-label*=\"cvc\" i]']);"
            @"  if (setEl(cscEl, %@)) filled.push('cc-csc');"
            @"  const nameEl = findOne(['input[autocomplete=\"cc-name\"]','input[name=\"cc-name\"]','input[name*=\"cardholder\" i]','input[id*=\"cc-name\" i]','input[aria-label*=\"name on card\" i]','input[aria-label*=\"cardholder\" i]']);"
            @"  if (setEl(nameEl, %@)) filled.push('cc-name');"
            @"  return JSON.stringify({ok: filled.length > 0, method: 'tab_js_vcard_fill', originHost: window.location.hostname || '', filledFields: filled, error: filled.length > 0 ? '' : 'No checkout card fields found in tab'});"
            @"})()",
            bg_js_literal(pan), bg_js_literal(expCombined), bg_js_literal(expMm),
            bg_js_literal(expYyyy), bg_js_literal(cvv), bg_js_literal(holder)];

        BgAxGuardScope scope;
        bg_ax_guard_begin_target(&scope, pid, wid);
        NSDictionary *res = bg_exec_tab_js(spec, pid, asWinId, tabId, js);
        if ([res[@"ok"] boolValue]) {
            bg_ax_guard_end_adaptive(&scope, 100000, 300000, 100000);
        } else {
            bg_ax_guard_end(&scope, 10000);
        }
        if (![res[@"ok"] boolValue]) return buf_store_json(res);
        NSString *valStr = res[@"value"] ?: @"";
        NSData *d = [valStr dataUsingEncoding:NSUTF8StringEncoding];
        if (d) {
            id parsed = [NSJSONSerialization JSONObjectWithData:d options:0 error:nil];
            if ([parsed isKindOfClass:[NSDictionary class]]) return buf_store_json(parsed);
        }
        return buf_store_json(@{ @"ok": @NO, @"error": @"Invalid JSON returned from tab vcard fill" });
    }
}
