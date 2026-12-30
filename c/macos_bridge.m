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
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/types.h>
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
} BgFocusSnap;

typedef struct {
    BgFocusSnap prev;
    _Atomic int32_t browserPid;
    _Atomic uint32_t avoidWid;
    _Atomic int32_t stopFlag;
    _Atomic int32_t interventions;
    _Atomic int32_t strictAppGuard;
    char bundleIdBuf[128];
    AXUIElementRef prevAx;
    uint32_t *beforeWidsArr;
    size_t beforeWidsCount;
    pthread_t thread;
    int started;
} BgFocusGuard;

static _Thread_local int32_t t_last_fg_guard_interventions = 0;
static _Atomic uint64_t g_trailing_guard_gen = 0;
static pthread_mutex_t g_trailing_act_mu = PTHREAD_MUTEX_INITIALIZER;
static _Thread_local int32_t t_fg_before_pid = 0;
static _Thread_local uint32_t *t_fg_before_wids_arr = NULL;
static _Thread_local size_t t_fg_before_wids_count = 0;

static void bg_fg_store_before_wids(int32_t pid, const uint32_t *arr, size_t count);
static void bg_fg_store_before_wids_set(int32_t pid, NSSet<NSNumber *> *wids);
static int bg_is_preexisting_other_win(
    int32_t curPid,
    uint32_t curWid,
    int32_t targetPid,
    uint32_t targetWid,
    const uint32_t *beforeWidsArr,
    size_t beforeWidsCount,
    int targetAbovePrev,
    int hasNewRaisedWin
);

// ============================================================================
// 0. Fine-Grained Per-Resource Locking (In-Process Stripes + Cross-Process flock)
// ============================================================================

#define BG_LOCK_STRIPES 64

static pthread_mutex_t g_res_stripes[BG_LOCK_STRIPES] = {
    [0 ... BG_LOCK_STRIPES - 1] = PTHREAD_MUTEX_INITIALIZER
};

typedef struct {
    size_t stripe;
    int fd;
    int locked;
} BgResLock;

static uint64_t bg_fnv1a64(const char *s) {
    uint64_t h = 14695981039346656037ULL;
    if (!s) return h;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        h ^= (uint64_t)(*p);
        h *= 1099511628211ULL;
    }
    return h;
}

static BgResLock bg_res_lock_acquire(const char *key) {
    BgResLock lk = { .stripe = 0, .fd = -1, .locked = 0 };
    if (!key || key[0] == '\0') return lk;
    uint64_t hash = bg_fnv1a64(key);
    lk.stripe = (size_t)(hash % BG_LOCK_STRIPES);
    pthread_mutex_lock(&g_res_stripes[lk.stripe]);
    lk.locked = 1;

    @autoreleasepool {
        NSString *dir = [NSHomeDirectory() stringByAppendingPathComponent:@"Library/Caches/bgcua/locks"];
        [[NSFileManager defaultManager] createDirectoryAtPath:dir
                                  withIntermediateDirectories:YES
                                                   attributes:nil
                                                        error:nil];
        char fname[64];
        snprintf(fname, sizeof(fname), "r-%016llx.lock", (unsigned long long)hash);
        NSString *path = [dir stringByAppendingPathComponent:[NSString stringWithUTF8String:fname]];
        int fd = open([path fileSystemRepresentation], O_CREAT | O_RDWR, 0600);
        if (fd >= 0) {
            int rc;
            do {
                rc = flock(fd, LOCK_EX);
            } while (rc != 0 && errno == EINTR);
            if (rc == 0) {
                lk.fd = fd;
            } else {
                close(fd);
            }
        }
    }
    return lk;
}

static void bg_res_lock_release(BgResLock *lk) {
    if (!lk || !lk->locked) return;
    if (lk->fd >= 0) {
        (void)flock(lk->fd, LOCK_UN);
        close(lk->fd);
        lk->fd = -1;
    }
    pthread_mutex_unlock(&g_res_stripes[lk->stripe]);
    lk->locked = 0;
}

static BgFocusSnap bg_focus_snapshot(void);
static void bg_focus_restore_fast(const BgFocusSnap *snap, AXUIElementRef prevAx, int sameApp);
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
static int bg_trailing_should_stop(int32_t curPid, int32_t prevPid, int32_t targetPid, int32_t selfPid);
static void bg_trailing_guard_cancel(void);
static void bg_trailing_guard_start(
    BgFocusSnap prev,
    int32_t targetPid,
    uint32_t targetWid,
    uint32_t prevTopBrowserWid,
    int isBrowser,
    const uint32_t *beforeWidsArr,
    size_t beforeWidsCount,
    useconds_t durationUs
);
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

static pthread_mutex_t g_ax_state_mu = PTHREAD_MUTEX_INITIALIZER;
static NSMutableSet<NSNumber *> *g_enhanced_pids = nil;
static uint64_t g_snapshot_seq = 0;
static NSMutableArray<NSString *> *g_snapshot_order = nil;
// snapshotId -> @{ nodeId: @{ @"el": (__bridge id)AXUIElementRef, @"info": NSDictionary } }
static NSMutableDictionary<NSString *, NSMutableDictionary *> *g_snapshot_cache = nil;
static const NSUInteger kBgMaxSnapshots = 128;

typedef struct {
    uint64_t id;
    AXUIElementRef el;
} BgAxSlot;

static pthread_mutex_t g_ax_handle_mu = PTHREAD_MUTEX_INITIALIZER;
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
    pthread_mutex_lock(&g_ax_handle_mu);
    if (g_ax_handle_count == g_ax_handle_cap) {
        size_t next = g_ax_handle_cap == 0 ? 32 : g_ax_handle_cap * 2;
        BgAxSlot *grown = (BgAxSlot *)realloc(g_ax_handles, next * sizeof(BgAxSlot));
        if (!grown) {
            pthread_mutex_unlock(&g_ax_handle_mu);
            CFRelease(el);
            return 0;
        }
        g_ax_handles = grown;
        g_ax_handle_cap = next;
    }
    uint64_t id = g_ax_handle_seq++;
    g_ax_handles[g_ax_handle_count++] = (BgAxSlot){ .id = id, .el = el };
    pthread_mutex_unlock(&g_ax_handle_mu);
    return id;
}

// Returns a +1 retained AXUIElementRef (caller MUST CFRelease) so concurrent ax_release cannot cause UAF.
static AXUIElementRef ax_get_handle_retained(uint64_t handle) {
    if (handle == 0) return NULL;
    AXUIElementRef out = NULL;
    pthread_mutex_lock(&g_ax_handle_mu);
    for (size_t i = 0; i < g_ax_handle_count; i++) {
        if (g_ax_handles[i].id == handle) {
            out = g_ax_handles[i].el;
            if (out) CFRetain(out);
            break;
        }
    }
    pthread_mutex_unlock(&g_ax_handle_mu);
    return out;
}

void bgcua_sys_ax_release(uint64_t handle) {
    if (handle == 0) return;
    AXUIElementRef toRelease = NULL;
    pthread_mutex_lock(&g_ax_handle_mu);
    for (size_t i = 0; i < g_ax_handle_count; i++) {
        if (g_ax_handles[i].id == handle) {
            toRelease = g_ax_handles[i].el;
            g_ax_handles[i] = g_ax_handles[g_ax_handle_count - 1];
            g_ax_handle_count--;
            break;
        }
    }
    pthread_mutex_unlock(&g_ax_handle_mu);
    if (toRelease) CFRelease(toRelease);
}

static void ax_ensure_enhanced(pid_t pid) {
    ax_init_globals();
    NSNumber *key = @(pid);
    pthread_mutex_lock(&g_ax_state_mu);
    BOOL seen = [g_enhanced_pids containsObject:key];
    pthread_mutex_unlock(&g_ax_state_mu);
    if (seen) return;
    AXUIElementRef appEl = AXUIElementCreateApplication(pid);
    if (appEl) {
        AXUIElementSetMessagingTimeout(appEl, 1.0f);
        AXUIElementSetAttributeValue(appEl, CFSTR("AXEnhancedUserInterface"), kCFBooleanTrue);
        AXUIElementSetAttributeValue(appEl, CFSTR("AXManualAccessibility"), kCFBooleanTrue);
        CFRelease(appEl);
    }
    pthread_mutex_lock(&g_ax_state_mu);
    [g_enhanced_pids addObject:key];
    pthread_mutex_unlock(&g_ax_state_mu);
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
    while (head < queue.count && visited < 120) {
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

        pthread_mutex_lock(&g_ax_state_mu);
        uint64_t snapNum = ++g_snapshot_seq;
        pthread_mutex_unlock(&g_ax_state_mu);
        NSString *snapId = [NSString stringWithFormat:@"s%llu", (unsigned long long)snapNum];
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

        pthread_mutex_lock(&g_ax_state_mu);
        g_snapshot_cache[snapId] = cacheForSnap;
        [g_snapshot_order addObject:snapId];
        while (g_snapshot_order.count > kBgMaxSnapshots) {
            NSString *old = g_snapshot_order[0];
            [g_snapshot_order removeObjectAtIndex:0];
            [g_snapshot_cache removeObjectForKey:old];
        }
        pthread_mutex_unlock(&g_ax_state_mu);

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
        pthread_mutex_lock(&g_ax_state_mu);
        if (snapId.length > 0) {
            item = g_snapshot_cache[snapId][nodeId];
        }
        if (!item && g_snapshot_order.count > 0) {
            NSString *latest = g_snapshot_order.lastObject;
            item = g_snapshot_cache[latest][nodeId];
        }
        AXUIElementRef el = item ? (__bridge AXUIElementRef)item[@"el"] : NULL;
        NSDictionary *infoCopy = item ? item[@"info"] : nil;
        if (el) CFRetain(el);
        pthread_mutex_unlock(&g_ax_state_mu);
        if (!el || !infoCopy) {
            if (el) CFRelease(el);
            return buf_store_json(@{ @"found": @NO });
        }
        uint64_t h = ax_retain_handle(el);
        CFRelease(el);
        return buf_store_json(@{
            @"found": @YES,
            @"handle": @(h),
            @"info": infoCopy,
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
    bg_trailing_guard_cancel();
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
        NSSet<NSNumber *> *beforeWids = s->isBrowser ? bg_wids_for_pid((pid_t)target_pid) : nil;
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

static BOOL bg_label_indicates_new_window_link(NSString *role, NSString *title, NSString *desc) {
    if (!role || ![[role lowercaseString] isEqualToString:@"axlink"]) return NO;
    NSString *combined = [[NSString stringWithFormat:@"%@ %@", title ?: @"", desc ?: @""] lowercaseString];
    if (combined.length == 0) return NO;
    return [combined containsString:@"new window"] ||
           [combined containsString:@"new tab"] ||
           [combined containsString:@"opens in a new"] ||
           [combined containsString:@"pdf"];
}

static BOOL bg_ax_element_opens_new_window(AXUIElementRef el) {
    if (!el) return NO;
    NSString *role = ax_copy_string(el, kAXRoleAttribute);
    if (!role) return NO;
    if ([role isEqualToString:@"AXLink"]) {
        NSString *title = ax_copy_string(el, kAXTitleAttribute);
        NSString *desc = ax_copy_string(el, kAXDescriptionAttribute);
        return bg_label_indicates_new_window_link(role, title, desc);
    }
    if ([role isEqualToString:@"AXStaticText"]) {
        AXUIElementRef parent = ax_copy_element(el, kAXParentAttribute);
        if (parent) {
            NSString *pRole = ax_copy_string(parent, kAXRoleAttribute);
            BOOL hit = NO;
            if ([pRole isEqualToString:@"AXLink"]) {
                NSString *pTitle = ax_copy_string(parent, kAXTitleAttribute);
                NSString *pDesc = ax_copy_string(parent, kAXDescriptionAttribute);
                hit = bg_label_indicates_new_window_link(pRole, pTitle, pDesc);
            }
            CFRelease(parent);
            return hit;
        }
    }
    return NO;
}

int32_t bgcua_sys_ax_label_opens_new_window(
    const uint8_t *role_ptr, size_t role_len,
    const uint8_t *title_ptr, size_t title_len,
    const uint8_t *desc_ptr, size_t desc_len
) {
    @autoreleasepool {
        NSString *role = nsstr_from_slice(role_ptr, role_len);
        NSString *title = nsstr_from_slice(title_ptr, title_len);
        NSString *desc = nsstr_from_slice(desc_ptr, desc_len);
        return bg_label_indicates_new_window_link(role, title, desc) ? 1 : 0;
    }
}

static uint32_t bg_ax_new_raised_wid(BgAxGuardScope *s, uint32_t topB) {
    if (!s || topB == 0 || s->prev.wid == 0 || topB == s->prev.wid) return 0;
    if (s->guard.beforeWidsCount == 0) return 0;
    if (bg_wid_in_array(topB, s->guard.beforeWidsArr, s->guard.beforeWidsCount)) return 0;
    int topAbove = 0;
    bg_inspect_window_order(s->targetPid, s->prev.wid, topB, NULL, &topAbove);
    return topAbove ? topB : 0;
}

static void bg_ax_guard_end_adaptive_trailing(
    BgAxGuardScope *s,
    useconds_t min_settle_us,
    useconds_t max_settle_us,
    useconds_t extend_us,
    useconds_t trailing_us
) {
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
    int userSwitchedToOtherApp = (cur.valid && cur.pid > 0 && cur.pid != s->prev.pid && cur.pid != s->targetPid && cur.pid != selfPid);
    int targetRaisedForCoexist = avoidAbove || (s->targetWid > 0 && topB != 0 && topB == s->targetWid);
    int userSwitchedToOtherWin = bg_is_preexisting_other_win(
        cur.valid ? cur.pid : 0,
        cur.valid ? cur.wid : 0,
        s->targetPid,
        s->targetWid,
        s->guard.beforeWidsArr,
        s->guard.beforeWidsCount,
        targetRaisedForCoexist,
        newRaisedWid != 0
    );
    int userSwitchedAway = userSwitchedToOtherApp || userSwitchedToOtherWin;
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
    }

    if (needRestore || shouldDemote) {
        AXUIElementRef prevAx = (s->prev.wid > 0) ? ax_find_window(s->prev.wid, s->prev.pid, @"") : NULL;
        if (prevAx) AXUIElementSetMessagingTimeout(prevAx, 0.02f);
        if (needRestore) {
            bg_focus_restore_fast(&s->prev, prevAx, sameApp);
            atomic_fetch_add_explicit(&s->guard.interventions, 1, memory_order_relaxed);
        }
        if (shouldDemote) {
            uint32_t restorePrev = (sameApp && s->prev.wid > 0) ? s->prev.wid : 0;
            if (newRaisedWid != 0) bg_demote_browser_wid(s->targetPid, newRaisedWid, restorePrev);
            if (s->targetWid > 0) bg_demote_browser_wid(s->targetPid, s->targetWid, restorePrev);
            bg_focus_restore_fast(&s->prev, prevAx, sameApp);
        }
        if (prevAx) CFRelease(prevAx);
    }

    // Hand off seamlessly to a trailing async guard before stopping the synchronous guard
    // so late async fetch() -> window.open(..., '_blank') activations cannot leak foreground.
    if (trailing_us > 0 && s->isBrowser && !userSwitchedAway && s->prev.valid && s->prev.pid > 0 && s->targetPid > 0) {
        bg_trailing_guard_start(
            s->prev,
            s->targetPid,
            s->targetWid,
            s->prevTopBrowserWid,
            s->isBrowser,
            s->guard.beforeWidsArr,
            s->guard.beforeWidsCount,
            trailing_us
        );
    }
    bg_focus_guard_stop(&s->guard);
    s->guarding = 0;
}

static void bg_ax_guard_end_adaptive(BgAxGuardScope *s, useconds_t min_settle_us, useconds_t max_settle_us, useconds_t extend_us) {
    bg_ax_guard_end_adaptive_trailing(s, min_settle_us, max_settle_us, extend_us, 0);
}

static void bg_ax_guard_end(BgAxGuardScope *s, useconds_t settle_us) {
    bg_ax_guard_end_adaptive(s, settle_us, settle_us, 0);
}

static int32_t bg_should_block_ax_popup_menu(
    int32_t is_browser,
    int32_t is_background,
    NSString *role,
    NSString *action
) {
    if (!is_browser || !is_background) return 0;
    if (action.length > 0 && [action isEqualToString:(NSString *)kAXShowMenuAction]) return 1;
    if (role.length > 0 && [role isEqualToString:@"AXPopUpButton"]) return 1;
    return 0;
}

uint64_t bgcua_sys_ax_press(uint64_t el_handle) {
    @autoreleasepool {
        AXUIElementRef el = ax_get_handle_retained(el_handle);
        if (!el) return buf_store_json(@{ @"ok": @NO, @"error": @(-25200) });
        BgAxGuardScope scope;
        bg_ax_guard_begin(&scope, el);
        NSString *elRole = ax_copy_string(el, kAXRoleAttribute) ?: @"";
        BOOL isBackground = (scope.prev.valid && scope.prev.pid > 0 &&
            (scope.prev.pid != scope.targetPid || (scope.targetWid > 0 && scope.prev.wid != scope.targetWid)));
        if (bg_should_block_ax_popup_menu(scope.isBrowser ? 1 : 0, isBackground ? 1 : 0, elRole, (NSString *)kAXPressAction)) {
            CFRelease(el);
            bg_ax_guard_end(&scope, 0);
            return buf_store_json(@{
                @"ok": @NO,
                @"error": @(-25204),
                @"popupMenuBlocked": @YES,
                @"message": @"Refused AXPress on background browser AXPopUpButton (native AppKit popup menu forces foreground activation). Pass value=<option> with op=fill/select to select via DOM JS with zero focus steal.",
            });
        }
        BOOL mayOpenNewWin = scope.isBrowser ? bg_ax_element_opens_new_window(el) : NO;
        useconds_t minSettle = mayOpenNewWin ? 450000 : 250000;
        useconds_t maxSettle = mayOpenNewWin ? 1200000 : 600000;
        useconds_t extSettle = mayOpenNewWin ? 200000 : 150000;
        NSArray<NSString *> *actions = ax_copy_actions(el);
        NSArray<NSString *> *preferred = isBackground && scope.isBrowser
            ? @[(NSString *)kAXPressAction, (NSString *)kAXConfirmAction, (NSString *)kAXPickAction]
            : @[(NSString *)kAXPressAction, (NSString *)kAXConfirmAction, (NSString *)kAXPickAction, (NSString *)kAXShowMenuAction];
        for (NSString *act in preferred) {
            if (bg_should_block_ax_popup_menu(scope.isBrowser ? 1 : 0, isBackground ? 1 : 0, elRole, act)) continue;
            if ([actions containsObject:act]) {
                AXError err = AXUIElementPerformAction(el, (__bridge CFStringRef)act);
                if (err == kAXErrorSuccess) {
                    CFRelease(el);
                    if (scope.isBrowser) {
                        bg_ax_guard_end_adaptive_trailing(&scope, minSettle, maxSettle, extSettle, 2500000);
                    } else {
                        bg_ax_guard_end(&scope, 15000);
                    }
                    return buf_store_json(@{ @"ok": @YES, @"actionUsed": act, @"error": @0 });
                }
            }
        }
        AXError err = AXUIElementPerformAction(el, kAXPressAction);
        CFRelease(el);
        if (scope.isBrowser) {
            if (err == kAXErrorSuccess) {
                bg_ax_guard_end_adaptive_trailing(&scope, minSettle, maxSettle, extSettle, 2500000);
            } else {
                bg_ax_guard_end_adaptive(&scope, 250000, 600000, 150000);
            }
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
        AXUIElementRef startEl = ax_get_handle_retained(el_handle);
        if (!startEl) return buf_store_json(@{ @"ok": @NO, @"error": @(-25200) });

        BgAxGuardScope scope;
        bg_ax_guard_begin(&scope, startEl);

        AXUIElementRef cur = startEl; // already +1 retained by ax_get_handle_retained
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
        AXUIElementRef el = ax_get_handle_retained(el_handle);
        if (!el) return -25200;
        Boolean settable = false;
        AXError check = AXUIElementIsAttributeSettable(el, kAXValueAttribute, &settable);
        if (check != kAXErrorSuccess || !settable) {
            CFRelease(el);
            return (check == kAXErrorSuccess) ? -25205 : (int32_t)check;
        }
        BgAxGuardScope scope;
        bg_ax_guard_begin(&scope, el);
        NSString *val = nsstr_from_slice(val_ptr, val_len);
        AXError err = AXUIElementSetAttributeValue(el, kAXValueAttribute, (__bridge CFStringRef)val);
        CFRelease(el);
        bg_ax_guard_end(&scope, 8000);
        return (int32_t)err;
    }
}

int32_t bgcua_sys_ax_focus(uint64_t el_handle) {
    @autoreleasepool {
        AXUIElementRef el = ax_get_handle_retained(el_handle);
        if (!el) return 0;
        BgAxGuardScope scope;
        bg_ax_guard_begin(&scope, el);
        AXError err = AXUIElementSetAttributeValue(el, kAXFocusedAttribute, kCFBooleanTrue);
        CFRelease(el);
        bg_ax_guard_end(&scope, 8000);
        return err == kAXErrorSuccess ? 1 : 0;
    }
}

int32_t bgcua_sys_ax_focus_in_web(uint32_t wid, int32_t pid, const uint8_t *title_ptr, size_t title_len, uint64_t el_handle) {
    @autoreleasepool {
        AXUIElementRef el = ax_get_handle_retained(el_handle);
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
        CFRelease(el);
        bg_ax_guard_end(&scope, 12000);
        return (e1 == kAXErrorSuccess) ? 1 : 0;
    }
}

int32_t bgcua_sys_ax_element_pid(uint64_t el_handle) {
    AXUIElementRef el = ax_get_handle_retained(el_handle);
    if (!el) return 0;
    pid_t pid = 0;
    AXError err = AXUIElementGetPid(el, &pid);
    CFRelease(el);
    if (err == kAXErrorSuccess && pid > 0) return (int32_t)pid;
    return 0;
}

int32_t bgcua_sys_ax_element_rect(uint64_t el_handle, double *out_x, double *out_y, double *out_w, double *out_h) {
    @autoreleasepool {
        AXUIElementRef el = ax_get_handle_retained(el_handle);
        if (!el) return 0;
        NSDictionary *r = ax_copy_rect_dict(el);
        CFRelease(el);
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
        AXError err = AXUIElementPerformAction(closeBtn, kAXPressAction);
        CFRelease(closeBtn);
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
        BOOL mayOpenNewWin = scope.isBrowser ? bg_ax_element_opens_new_window(bestEl) : NO;
        useconds_t minSettle = mayOpenNewWin ? 450000 : 250000;
        useconds_t maxSettle = mayOpenNewWin ? 1200000 : 600000;
        useconds_t extSettle = mayOpenNewWin ? 200000 : 150000;
        AXError err = AXUIElementPerformAction(bestEl, kAXPressAction);
        if (err != kAXErrorSuccess) err = AXUIElementPerformAction(bestEl, kAXConfirmAction);
        if (scope.isBrowser) {
            if (err == kAXErrorSuccess) {
                bg_ax_guard_end_adaptive_trailing(&scope, minSettle, maxSettle, extSettle, 2500000);
            } else {
                bg_ax_guard_end_adaptive(&scope, 250000, 600000, 150000);
            }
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
static _Atomic int64_t g_event_seq = 100;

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
                CGEventSetIntegerValueField(pd, kCGMouseEventNumber, atomic_fetch_add_explicit(&g_event_seq, 1, memory_order_relaxed) + 1);
                CGEventSetIntegerValueField(pu, kCGMouseEventNumber, atomic_fetch_add_explicit(&g_event_seq, 1, memory_order_relaxed) + 1);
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
            int64_t num = atomic_fetch_add_explicit(&g_event_seq, 1, memory_order_relaxed) + 1;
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
    CGEventSourceRef src = CGEventSourceCreate(kCGEventSourceStateHIDSystemState);
    CGEventRef ev = CGEventCreateScrollWheelEvent2(src, kCGScrollEventUnitPixel, 2, delta_y, delta_x, 0);
    if (!ev) {
        if (src) CFRelease(src);
        return 0;
    }
    CGEventSetLocation(ev, CGPointMake(x, y));
    bg_post_event(ev, pid, wid, true);
    CFRelease(ev);
    if (src) CFRelease(src);
    return 1;
}

int32_t bgcua_sys_type_text(int32_t pid, uint32_t wid, const uint8_t *text_ptr, size_t text_len) {
    @autoreleasepool {
        BgAxGuardScope scope;
        bg_ax_guard_begin_target(&scope, pid, wid);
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
    bg_post_event(down, pid, wid, false);
    usleep(15000);
    bg_post_event(up, pid, wid, false);
    CFRelease(down);
    CFRelease(up);
    if (src) CFRelease(src);
    return 1;
}

// ============================================================================
// 6. Window Capture (ScreenCaptureKit + ImageIO)
// ============================================================================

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
        CFAbsoluteTime contentDeadline = CFAbsoluteTimeGetCurrent() + 10.0;
        while (!contentDone && CFAbsoluteTimeGetCurrent() < contentDeadline) {
            [[NSRunLoop currentRunLoop] runMode:NSDefaultRunLoopMode beforeDate:[NSDate dateWithTimeIntervalSinceNow:0.01]];
        }
        if (!contentDone) {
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
        CFAbsoluteTime capDeadline = CFAbsoluteTimeGetCurrent() + 1.5;
        while (!capDone && CFAbsoluteTimeGetCurrent() < capDeadline) {
            [[NSRunLoop currentRunLoop] runMode:NSDefaultRunLoopMode beforeDate:[NSDate dateWithTimeIntervalSinceNow:0.01]];
        }

        // Fast fallback on macOS versions where SCScreenshotManager stalls in headless/CLI subshells:
        // `/usr/sbin/screencapture -l <wid> -o -x` captures the exact occluded window in ~50ms with zero focus change!
        if (!cgImage) {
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
                waitpid(scPid, &st, 0);
                if (WIFEXITED(st) && WEXITSTATUS(st) == 0) {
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

static pthread_mutex_t g_osa_lifecycle_mu = PTHREAD_MUTEX_INITIALIZER;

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
        AXUIElementSetMessagingTimeout(appEl, 0.3f);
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

typedef struct {
    ComponentInstance ci;
    OSASendUPP send_upp;
} BgOsaThreadCtx;

static _Thread_local pid_t t_osa_target_pid = 0;
static pthread_key_t g_osa_tls_key;
static pthread_once_t g_osa_tls_once = PTHREAD_ONCE_INIT;

static void bg_osa_tls_destroy(void *ptr) {
    BgOsaThreadCtx *ctx = (BgOsaThreadCtx *)ptr;
    if (!ctx) return;
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
    pthread_mutex_lock(&g_osa_lifecycle_mu);
    if (ctx->ci) CloseComponent(ctx->ci);
    if (ctx->send_upp) DisposeOSASendUPP(ctx->send_upp);
    pthread_mutex_unlock(&g_osa_lifecycle_mu);
#pragma clang diagnostic pop
    free(ctx);
}

static void bg_osa_tls_init(void) {
    (void)pthread_key_create(&g_osa_tls_key, bg_osa_tls_destroy);
}

static int32_t bg_osa_pid_guard_decision(int32_t is_self, int32_t target_pid, int32_t patch_ok) {
    // Returns: 0 = send original event, 1 = send patched event to target_pid, -1 = fail closed (refuse wrong-PID leak).
    if (target_pid <= 0 || is_self) return 0;
    return patch_ok ? 1 : -1;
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
    pid_t targetPid = t_osa_target_pid;
    if (targetPid > 0) {
        // Leave local scripting-addition events (kCurrentProcess) untouched; redirect all external app events strictly to targetPid.
        BOOL isSelf = NO;
        BOOL alreadyTargetPid = NO;
        AEDesc curAddr;
        if (AEGetAttributeDesc(theAppleEvent, keyAddressAttr, typeWildCard, &curAddr) == noErr) {
            if (curAddr.descriptorType == typeProcessSerialNumber) {
                ProcessSerialNumber psn = {0, 0};
                if (AEGetDescData(&curAddr, &psn, sizeof(psn)) == noErr &&
                    psn.highLongOfPSN == 0 && psn.lowLongOfPSN == kCurrentProcess) {
                    isSelf = YES;
                }
            } else if (curAddr.descriptorType == typeKernelProcessID) {
                pid_t curPid = 0;
                if (AEGetDescData(&curAddr, &curPid, sizeof(curPid)) == noErr && curPid == targetPid) {
                    alreadyTargetPid = YES;
                }
            }
            AEDisposeDesc(&curAddr);
        }
        if (!isSelf && !alreadyTargetPid) {
            AppleEvent patched;
            memset(&patched, 0, sizeof(patched));
            BOOL patchOk = NO;
            if (AEDuplicateDesc(theAppleEvent, &patched) == noErr) {
                AEAddressDesc pidAddr;
                memset(&pidAddr, 0, sizeof(pidAddr));
                if (AECreateDesc(typeKernelProcessID, &targetPid, sizeof(targetPid), &pidAddr) == noErr) {
                    if (AEPutAttributeDesc(&patched, keyAddressAttr, &pidAddr) == noErr) {
                        patchOk = YES;
                    }
                    AEDisposeDesc(&pidAddr);
                }
                if (bg_osa_pid_guard_decision(0, (int32_t)targetPid, patchOk ? 1 : 0) == 1) {
                    OSErr err = AESendMessage(&patched, reply, sendMode, timeOutInTicks);
                    AEDisposeDesc(&patched);
                    return err;
                }
                AEDisposeDesc(&patched);
            }
            // Fail closed: NEVER send an unpatched event to an arbitrary Chrome instance when targetPid > 0!
            return errAEEventNotHandled;
        }
    }
    return AESendMessage(theAppleEvent, reply, sendMode, timeOutInTicks);
}

static BgOsaThreadCtx *bg_osa_thread_ctx(void) {
    pthread_once(&g_osa_tls_once, bg_osa_tls_init);
    BgOsaThreadCtx *ctx = (BgOsaThreadCtx *)pthread_getspecific(g_osa_tls_key);
    if (ctx) return ctx;
    ctx = (BgOsaThreadCtx *)calloc(1, sizeof(BgOsaThreadCtx));
    if (!ctx) return NULL;
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
    pthread_mutex_lock(&g_osa_lifecycle_mu);
    ctx->ci = OpenDefaultComponent(kOSAComponentType, kAppleScriptSubtype);
    if (ctx->ci) {
        ctx->send_upp = NewOSASendUPP(bg_osa_pid_send_proc);
        OSASetSendProc(ctx->ci, ctx->send_upp, 0);
    }
    pthread_mutex_unlock(&g_osa_lifecycle_mu);
#pragma clang diagnostic pop
    if (!ctx->ci) {
        free(ctx);
        return NULL;
    }
    pthread_setspecific(g_osa_tls_key, ctx);
    return ctx;
}

static NSAppleEventDescriptor *bg_run_applescript_for_pid(NSString *source, pid_t targetPid, NSString **outErr) {
    if (targetPid <= 0) {
        NSAppleScript *script = [[NSAppleScript alloc] initWithSource:source];
        NSDictionary *errDict = nil;
        NSAppleEventDescriptor *res = [script executeAndReturnError:&errDict];
        if (errDict) {
            if (outErr) {
                NSString *msg = errDict[NSAppleScriptErrorMessage] ?: [errDict description];
                *outErr = msg;
            }
            return nil;
        }
        return res;
    }

    BgOsaThreadCtx *ctx = bg_osa_thread_ctx();
    if (!ctx || !ctx->ci) {
        // Fail closed when targetPid > 0: NEVER fall back to untargeted NSAppleScript (would hit wrong Chrome PID).
        if (outErr) {
            *outErr = [NSString stringWithFormat:@"Failed to initialize PID-targeted OSA context for pid %d", (int)targetPid];
        }
        return nil;
    }

    t_osa_target_pid = targetPid;
    NSData *utf8 = [source dataUsingEncoding:NSUTF8StringEncoding];
    AEDesc srcDesc;
    memset(&srcDesc, 0, sizeof(srcDesc));
    AECreateDesc(typeUTF8Text, utf8.bytes, utf8.length, &srcDesc);

    OSAID scriptId = kOSANullScript;
    OSAID resultId = kOSANullScript;
    OSAError err = OSACompile(ctx->ci, &srcDesc, kOSAModeNull, &scriptId);
    AEDisposeDesc(&srcDesc);
    if (err == noErr) {
        err = OSAExecute(ctx->ci, scriptId, kOSANullScript, kOSAModeNull, &resultId);
    }

    NSAppleEventDescriptor *outDesc = nil;
    NSString *errMsg = nil;
    if (err == noErr) {
        if (resultId != kOSANullScript) {
            AEDesc resDesc;
            memset(&resDesc, 0, sizeof(resDesc));
            if (OSACoerceToDesc(ctx->ci, resultId, typeWildCard, kOSAModeNull, &resDesc) == noErr) {
                outDesc = [[NSAppleEventDescriptor alloc] initWithAEDescNoCopy:&resDesc];
            }
        }
    } else {
        AEDesc eDesc;
        memset(&eDesc, 0, sizeof(eDesc));
        if (OSAScriptError(ctx->ci, kOSAErrorMessage, typeUTF8Text, &eDesc) == noErr) {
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

    if (resultId != kOSANullScript) OSADispose(ctx->ci, resultId);
    if (scriptId != kOSANullScript) OSADispose(ctx->ci, scriptId);
    t_osa_target_pid = 0;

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
static GetProcessForPIDFn g_as_psn_of = NULL;

static void bg_init_focus_syms(void) {
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        void *sl = dlopen("/System/Library/PrivateFrameworks/SkyLight.framework/SkyLight", RTLD_LAZY);
        if (sl) {
            g_slps_get_front = (SLPSGetFrontProcessFn)dlsym(sl, "_SLPSGetFrontProcess");
            g_slps_set_front = (SLPSSetFrontProcessWithOptionsFn)dlsym(sl, "_SLPSSetFrontProcessWithOptions");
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

static BgFocusSnap bg_focus_snapshot(void) {
    BgFocusSnap snap = { 0, 0, {0, 0}, 0 };
    int32_t pid = bg_front_pid_fast(&snap.psn);
    if (pid <= 0) return snap;
    snap.pid = pid;
    snap.valid = 1;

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

static int32_t bg_should_guard_browser_open_tab(
    int32_t prev_valid,
    int32_t prev_pid,
    uint32_t prev_wid,
    int32_t browser_pid,
    uint32_t target_wid
) {
    if (!prev_valid || prev_pid <= 0 || browser_pid <= 0) return 0;
    // Cross-app (e.g. user is in T3 Code / Terminal, browser is Chrome): ALWAYS guard strictly!
    if (prev_pid != browser_pid) return 1;
    // Same-app different window (e.g. user is in Chrome wid A, opening background tab in wid B): ALWAYS guard!
    if (prev_wid == 0 || target_wid == 0 || prev_wid != target_wid) return 1;
    // Same exact Chrome window the user is actively viewing: never fight/demote their active window.
    return 0;
}

static void bg_focus_restore_fast(const BgFocusSnap *snap, AXUIElementRef prevAx, int sameApp) {
    if (!snap || !snap->valid || snap->pid <= 0) return;
    bg_init_focus_syms();
    if (g_slps_set_front && g_as_psn_of) {
        ProcessSerialNumber p = {0, 0};
        if (g_as_psn_of(snap->pid, &p) == noErr) {
            CGError ce = g_slps_set_front(&p, snap->wid, 0x200);
            if (ce != kCGErrorSuccess) ce = g_slps_set_front(&p, snap->wid, 0x100);
            if (ce != kCGErrorSuccess) (void)g_slps_set_front(&p, snap->wid, 0x0);
        }
    }
    if (!sameApp && bg_front_pid_fast(NULL) != snap->pid) {
        // Electron/Chromium foreground apps (e.g. T3 Code) may ignore SLPS alone on macOS 14+/15+;
        // force reactivation via NSRunningApplication when the previous app is still not frontmost.
        NSRunningApplication *prevApp = [NSRunningApplication runningApplicationWithProcessIdentifier:(pid_t)snap->pid];
        if (prevApp && !prevApp.terminated) {
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
            (void)[prevApp activateWithOptions:NSApplicationActivateIgnoringOtherApps];
#pragma clang diagnostic pop
        }
    }
    if (prevAx) {
        if (sameApp) {
            (void)AXUIElementSetAttributeValue(prevAx, kAXMainAttribute, kCFBooleanTrue);
        }
        (void)AXUIElementPerformAction(prevAx, kAXRaiseAction);
    }
}

static int bg_wid_in_array(uint32_t wid, const uint32_t *arr, size_t n) {
    for (size_t i = 0; i < n; i++) {
        if (arr[i] == wid) return 1;
    }
    return 0;
}

static int bg_is_preexisting_other_win(
    int32_t curPid,
    uint32_t curWid,
    int32_t targetPid,
    uint32_t targetWid,
    const uint32_t *beforeWidsArr,
    size_t beforeWidsCount,
    int targetAbovePrev,
    int hasNewRaisedWin
) {
    if (targetPid <= 0 || curPid != targetPid) return 0;
    if (curWid == 0 || targetWid == 0 || curWid == targetWid) return 0;
    if (targetAbovePrev || hasNewRaisedWin) return 0;
    if (!beforeWidsArr || beforeWidsCount == 0) return 0;
    return bg_wid_in_array(curWid, beforeWidsArr, beforeWidsCount);
}

static void bg_fg_store_before_wids(int32_t pid, const uint32_t *arr, size_t count) {
    if (t_fg_before_wids_arr) {
        free(t_fg_before_wids_arr);
        t_fg_before_wids_arr = NULL;
    }
    t_fg_before_wids_count = 0;
    t_fg_before_pid = (pid > 0) ? pid : 0;
    if (pid > 0 && arr && count > 0) {
        t_fg_before_wids_arr = (uint32_t *)malloc(count * sizeof(uint32_t));
        if (t_fg_before_wids_arr) {
            memcpy(t_fg_before_wids_arr, arr, count * sizeof(uint32_t));
            t_fg_before_wids_count = count;
        }
    }
}

static void bg_fg_store_before_wids_set(int32_t pid, NSSet<NSNumber *> *wids) {
    if (pid <= 0 || wids.count == 0) {
        bg_fg_store_before_wids(pid, NULL, 0);
        return;
    }
    size_t n = wids.count;
    uint32_t *tmp = (uint32_t *)calloc(n, sizeof(uint32_t));
    if (!tmp) return;
    size_t idx = 0;
    for (NSNumber *num in wids) {
        tmp[idx++] = num.unsignedIntValue;
    }
    bg_fg_store_before_wids(pid, tmp, idx);
    free(tmp);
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

static void *bg_focus_guard_thread(void *ctx) {
    BgFocusGuard *g = (BgFocusGuard *)ctx;
    pthread_set_qos_class_self_np(QOS_CLASS_USER_INTERACTIVE, 0);
    int32_t selfPid = (int32_t)getpid();
    int tick = 0;
    int otherAppTicks = 0;

    while (!atomic_load_explicit(&g->stopFlag, memory_order_relaxed)) {
        @autoreleasepool {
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
                    // Cross-app guard: keep user's foreground app & window on top whenever target app tries to activate,
                    // EXCEPT when the user deliberately switches to a DIFFERENT pre-existing window of the same browser PID.
                    if (bPid > 0 && curPid == bPid) {
                        BgFocusSnap curSnap = bg_focus_snapshot();
                        uint32_t curWid = (curSnap.valid && curSnap.pid == bPid) ? curSnap.wid : 0;
                        uint32_t topB = 0;
                        int avoidAbove = 0;
                        int newWinRaised = 0;
                        if (g->prev.wid > 0) {
                            bg_inspect_window_order(bPid, g->prev.wid, avoid, &topB, &avoidAbove);
                            if (topB != 0 && g->beforeWidsCount > 0 && !bg_wid_in_array(topB, g->beforeWidsArr, g->beforeWidsCount)) {
                                int topAbove = 0;
                                bg_inspect_window_order(bPid, g->prev.wid, topB, NULL, &topAbove);
                                newWinRaised = topAbove;
                            }
                        }
                        int strictApp = atomic_load_explicit(&g->strictAppGuard, memory_order_relaxed);
                        int targetRaised = avoidAbove || (avoid > 0 && topB == avoid);
                        int userSwitchedToOtherWin = strictApp ? 0 : bg_is_preexisting_other_win(
                            curSnap.valid ? curSnap.pid : 0,
                            curWid,
                            bPid,
                            avoid,
                            g->beforeWidsArr,
                            g->beforeWidsCount,
                            targetRaised,
                            newWinRaised
                        );
                        if (userSwitchedToOtherWin) {
                            // User deliberately clicked another pre-existing Chrome window; adopt it after 2 ticks and do NOT fight them.
                            if (++otherAppTicks >= 2) {
                                if (g->prevAx) { CFRelease(g->prevAx); g->prevAx = NULL; }
                                g->prev = curSnap;
                                if (curSnap.wid > 0) {
                                    g->prevAx = ax_find_window(curSnap.wid, curSnap.pid, @"");
                                    if (g->prevAx) AXUIElementSetMessagingTimeout(g->prevAx, 0.05f);
                                }
                                otherAppTicks = 0;
                            }
                        } else {
                            otherAppTicks = 0;
                            bg_focus_restore_fast(&g->prev, g->prevAx, 0);
                            atomic_fetch_add_explicit(&g->interventions, 1, memory_order_relaxed);
                        }
                    } else if (curPid > 0 && curPid != g->prev.pid && curPid != bPid && curPid != selfPid) {
                        // User deliberately switched to a third app; adopt it so we never fight human input
                        if (++otherAppTicks >= 6) {
                            BgFocusSnap adopted = bg_focus_snapshot();
                            if (adopted.valid && adopted.pid == curPid) {
                                if (g->prevAx) { CFRelease(g->prevAx); g->prevAx = NULL; }
                                g->prev = adopted;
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
                                bg_focus_restore_fast(&g->prev, g->prevAx, 0);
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
                                g->prev = adopted;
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
                                bg_focus_restore_fast(&g->prev, g->prevAx, 1);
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
    bg_trailing_guard_cancel();
    memset(g, 0, sizeof(*g));
    g->prev = prev;
    atomic_init(&g->browserPid, (int32_t)browserPid);
    atomic_init(&g->avoidWid, avoidWid);
    atomic_init(&g->stopFlag, 0);
    atomic_init(&g->interventions, 0);
    atomic_init(&g->strictAppGuard, 0);
    if (bundleId.length > 0) {
        strlcpy(g->bundleIdBuf, [bundleId UTF8String], sizeof(g->bundleIdBuf));
    }
    if (!prev.valid || prev.pid <= 0) return;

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
            if (browserPid > 0 && (t_fg_before_pid != (int32_t)browserPid || t_fg_before_wids_count == 0)) {
                bg_fg_store_before_wids((int32_t)browserPid, g->beforeWidsArr, g->beforeWidsCount);
            }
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
        t_last_fg_guard_interventions += count;
    }
    if (g->prevAx) {
        CFRelease(g->prevAx);
        g->prevAx = NULL;
    }
    if (g->beforeWidsArr) {
        free(g->beforeWidsArr);
        g->beforeWidsArr = NULL;
        g->beforeWidsCount = 0;
    }
}

static int bg_trailing_should_stop(int32_t curPid, int32_t prevPid, int32_t targetPid, int32_t selfPid) {
    if (curPid <= 0) return 0;
    if (curPid == prevPid || curPid == targetPid || curPid == selfPid) return 0;
    return 1;
}

static void bg_trailing_guard_cancel(void) {
    atomic_fetch_add_explicit(&g_trailing_guard_gen, 1, memory_order_acq_rel);
    pthread_mutex_lock(&g_trailing_act_mu);
    pthread_mutex_unlock(&g_trailing_act_mu);
}

typedef struct {
    uint64_t gen;
    BgFocusSnap prev;
    int32_t targetPid;
    uint32_t targetWid;
    uint32_t prevTopBrowserWid;
    int isBrowser;
    uint32_t *beforeWidsArr;
    size_t beforeWidsCount;
    useconds_t durationUs;
} BgTrailingGuardCtx;

static void *bg_trailing_guard_thread(void *raw) {
    BgTrailingGuardCtx *ctx = (BgTrailingGuardCtx *)raw;
    if (!ctx) return NULL;
    pthread_set_qos_class_self_np(QOS_CLASS_USER_INTERACTIVE, 0);

    AXUIElementRef prevAx = NULL;
    @autoreleasepool {
        if (ctx->prev.wid > 0 && ctx->prev.pid > 0) {
            prevAx = ax_find_window(ctx->prev.wid, ctx->prev.pid, @"");
            if (prevAx) AXUIElementSetMessagingTimeout(prevAx, 0.02f);
        }
    }

    int32_t selfPid = (int32_t)getpid();
    int sameApp = (ctx->prev.pid == ctx->targetPid);
    CFAbsoluteTime deadline = CFAbsoluteTimeGetCurrent() + ((double)ctx->durationUs / 1e6);
    CFAbsoluteTime lastDemoteTime = 0.0;
    int tick = 0;

    while (CFAbsoluteTimeGetCurrent() < deadline) {
        if (atomic_load_explicit(&g_trailing_guard_gen, memory_order_acquire) != ctx->gen) {
            break;
        }
        int shouldBreak = 0;
        @autoreleasepool {
            int32_t curPid = bg_front_pid_fast(NULL);
            if (bg_trailing_should_stop(curPid, ctx->prev.pid, ctx->targetPid, selfPid)) {
                shouldBreak = 1;
            } else {
                int needRestore = 0;
                uint32_t demoteWid = 0;
                uint32_t newRaisedWid = 0;
                uint32_t topB = 0;
                int avoidAbove = 0;

                if (!sameApp && curPid == ctx->targetPid) {
                    if (ctx->prev.wid > 0 && ctx->prev.wid != ctx->targetWid) {
                        bg_inspect_window_order(ctx->targetPid, ctx->prev.wid, ctx->targetWid, &topB, &avoidAbove);
                        if (topB != 0 && topB != ctx->prev.wid && ctx->beforeWidsCount > 0 &&
                            !bg_wid_in_array(topB, ctx->beforeWidsArr, ctx->beforeWidsCount)) {
                            int topAbove = 0;
                            bg_inspect_window_order(ctx->targetPid, ctx->prev.wid, topB, NULL, &topAbove);
                            if (topAbove) {
                                newRaisedWid = topB;
                            }
                        }
                        int targetRaised = avoidAbove || (ctx->targetWid > 0 && topB == ctx->targetWid);
                        if (bg_is_preexisting_other_win(
                                curPid, topB, ctx->targetPid, ctx->targetWid,
                                ctx->beforeWidsArr, ctx->beforeWidsCount,
                                targetRaised, newRaisedWid != 0)) {
                            shouldBreak = 1;
                        } else {
                            needRestore = 1;
                            if (avoidAbove) demoteWid = ctx->targetWid;
                        }
                    } else {
                        needRestore = 1;
                    }
                } else if (tick % 4 == 0) {
                    if (ctx->prev.wid > 0 && ctx->prev.wid != ctx->targetWid) {
                        bg_inspect_window_order(ctx->targetPid, ctx->prev.wid, ctx->targetWid, &topB, &avoidAbove);
                        if (topB != 0 && topB != ctx->prev.wid && ctx->beforeWidsCount > 0 &&
                            !bg_wid_in_array(topB, ctx->beforeWidsArr, ctx->beforeWidsCount)) {
                            int topAbove = 0;
                            bg_inspect_window_order(ctx->targetPid, ctx->prev.wid, topB, NULL, &topAbove);
                            if (topAbove) {
                                newRaisedWid = topB;
                                needRestore = 1;
                            }
                        }
                        if (avoidAbove) {
                            needRestore = 1;
                            demoteWid = ctx->targetWid;
                        }
                        if (sameApp && curPid == ctx->targetPid && topB != 0 && topB != ctx->prev.wid) {
                            int isTargetIntruder = avoidAbove ||
                                (ctx->targetWid > 0 && topB == ctx->targetWid) ||
                                (ctx->beforeWidsCount > 0 && !bg_wid_in_array(topB, ctx->beforeWidsArr, ctx->beforeWidsCount));
                            if (isTargetIntruder) {
                                needRestore = 1;
                                demoteWid = topB;
                            } else if (bg_is_preexisting_other_win(
                                    curPid, topB, ctx->targetPid, ctx->targetWid,
                                    ctx->beforeWidsArr, ctx->beforeWidsCount,
                                    avoidAbove || (ctx->targetWid > 0 && topB == ctx->targetWid),
                                    newRaisedWid != 0)) {
                                shouldBreak = 1;
                            }
                        }
                    } else if (ctx->prev.wid == 0 && !sameApp && ctx->targetWid > 0) {
                        bg_inspect_window_order(ctx->targetPid, 0, ctx->targetWid, &topB, NULL);
                        if (topB != 0 && topB == ctx->targetWid && (ctx->targetWid != ctx->prevTopBrowserWid || needRestore)) {
                            demoteWid = ctx->targetWid;
                        }
                    }
                }

                if (!shouldBreak && (needRestore || demoteWid != 0 || newRaisedWid != 0)) {
                    pthread_mutex_lock(&g_trailing_act_mu);
                    if (atomic_load_explicit(&g_trailing_guard_gen, memory_order_acquire) != ctx->gen) {
                        shouldBreak = 1;
                    } else {
                        int32_t recheckPid = bg_front_pid_fast(NULL);
                        if (bg_trailing_should_stop(recheckPid, ctx->prev.pid, ctx->targetPid, selfPid)) {
                            shouldBreak = 1;
                        } else {
                            if (needRestore) {
                                bg_focus_restore_fast(&ctx->prev, prevAx, sameApp);
                                t_last_fg_guard_interventions += 1;
                            }
                            if (ctx->isBrowser && (demoteWid != 0 || newRaisedWid != 0 || (needRestore && ctx->targetWid > 0))) {
                                CFAbsoluteTime now = CFAbsoluteTimeGetCurrent();
                                if (now - lastDemoteTime >= 0.12) {
                                    lastDemoteTime = now;
                                    uint32_t restorePrev = (sameApp && ctx->prev.wid > 0) ? ctx->prev.wid : 0;
                                    if (newRaisedWid != 0) {
                                        bg_demote_browser_wid(ctx->targetPid, newRaisedWid, restorePrev);
                                    }
                                    if (demoteWid != 0 && demoteWid != newRaisedWid) {
                                        bg_demote_browser_wid(ctx->targetPid, demoteWid, restorePrev);
                                    } else if (ctx->targetWid > 0 && ctx->targetWid != newRaisedWid) {
                                        bg_demote_browser_wid(ctx->targetPid, ctx->targetWid, restorePrev);
                                    }
                                    bg_focus_restore_fast(&ctx->prev, prevAx, sameApp);
                                }
                            }
                        }
                    }
                    pthread_mutex_unlock(&g_trailing_act_mu);
                }
            }
        }
        if (shouldBreak) break;
        tick++;
        usleep(3000);
    }

    if (prevAx) CFRelease(prevAx);
    if (ctx->beforeWidsArr) free(ctx->beforeWidsArr);
    free(ctx);
    return NULL;
}

static void bg_trailing_guard_start(
    BgFocusSnap prev,
    int32_t targetPid,
    uint32_t targetWid,
    uint32_t prevTopBrowserWid,
    int isBrowser,
    const uint32_t *beforeWidsArr,
    size_t beforeWidsCount,
    useconds_t durationUs
) {
    if (!prev.valid || prev.pid <= 0 || targetPid <= 0 || durationUs == 0) return;
    int differentApp = (prev.pid != targetPid);
    int sameAppDiffWin = (prev.pid == targetPid && targetWid > 0 && prev.wid > 0 && prev.wid != targetWid);
    if (!differentApp && !sameAppDiffWin) return;

    BgTrailingGuardCtx *ctx = (BgTrailingGuardCtx *)calloc(1, sizeof(BgTrailingGuardCtx));
    if (!ctx) return;
    ctx->prev = prev;
    ctx->targetPid = targetPid;
    ctx->targetWid = targetWid;
    ctx->prevTopBrowserWid = prevTopBrowserWid;
    ctx->isBrowser = isBrowser;
    ctx->durationUs = durationUs;
    if (beforeWidsArr && beforeWidsCount > 0) {
        ctx->beforeWidsArr = (uint32_t *)malloc(beforeWidsCount * sizeof(uint32_t));
        if (ctx->beforeWidsArr) {
            memcpy(ctx->beforeWidsArr, beforeWidsArr, beforeWidsCount * sizeof(uint32_t));
            ctx->beforeWidsCount = beforeWidsCount;
        }
    }

    ctx->gen = atomic_fetch_add_explicit(&g_trailing_guard_gen, 1, memory_order_acq_rel) + 1;

    pthread_attr_t attr;
    if (pthread_attr_init(&attr) != 0) {
        free(ctx->beforeWidsArr);
        free(ctx);
        return;
    }
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    pthread_t th;
    int rc = pthread_create(&th, &attr, bg_trailing_guard_thread, ctx);
    pthread_attr_destroy(&attr);
    if (rc != 0) {
        free(ctx->beforeWidsArr);
        free(ctx);
    }
}

void bgcua_sys_fg_guard_reset(void) {
    t_last_fg_guard_interventions = 0;
    bg_fg_store_before_wids(0, NULL, 0);
}

void bgcua_sys_fg_snapshot_wids(int32_t pid) {
    @autoreleasepool {
        if (pid <= 0) {
            bg_fg_store_before_wids(0, NULL, 0);
            return;
        }
        NSSet<NSNumber *> *wids = bg_wids_for_pid((pid_t)pid);
        bg_fg_store_before_wids_set(pid, wids);
    }
}

void bgcua_sys_fg_guard_cancel_trailing(void) {
    bg_trailing_guard_cancel();
}

uint64_t bgcua_sys_fg_guard_trailing_gen(void) {
    return atomic_load_explicit(&g_trailing_guard_gen, memory_order_acquire);
}

int32_t bgcua_sys_trailing_should_stop(int32_t cur_pid, int32_t prev_pid, int32_t target_pid, int32_t self_pid) {
    return bg_trailing_should_stop(cur_pid, prev_pid, target_pid, self_pid);
}

int32_t bgcua_sys_fg_guard_interventions(void) {
    return t_last_fg_guard_interventions;
}

// Deterministic post-op foreground / z-order leak detector.
// Returns bitmask: 1 = app_foregrounded, 2 = same_pid_window_raised, 4 = window_raised_above_front.
int32_t bgcua_sys_fg_check(
    int32_t before_pid, uint32_t before_wid,
    int32_t target_pid, uint32_t target_wid,
    int32_t *out_after_pid, uint32_t *out_after_wid,
    int32_t *out_target_above, int32_t *out_after_wid_is_new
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
        int afterWidIsNew = 0;
        if (target_pid > 0 && afterPid == target_pid && afterWid > 0 && afterWid != target_wid) {
            if (t_fg_before_pid == target_pid && t_fg_before_wids_count > 0 && t_fg_before_wids_arr) {
                afterWidIsNew = bg_wid_in_array(afterWid, t_fg_before_wids_arr, t_fg_before_wids_count) ? 0 : 1;
            } else {
                // No pre-op window snapshot for target_pid; stay conservative and treat unknown wid as new.
                afterWidIsNew = 1;
            }
        }
        if (out_after_pid) *out_after_pid = afterPid;
        if (out_after_wid) *out_after_wid = afterWid;
        if (out_target_above) *out_target_above = targetAbove ? 1 : 0;
        if (out_after_wid_is_new) *out_after_wid_is_new = afterWidIsNew ? 1 : 0;

        int32_t mask = 0;
        if (before_pid > 0 && target_pid > 0 && before_pid != target_pid && afterPid == target_pid) {
            int unrelatedPreexisting = (afterWid > 0 && target_wid > 0 && afterWid != target_wid &&
                !targetAbove && !afterWidIsNew);
            if (!unrelatedPreexisting) {
                mask |= 1;
            }
        }
        if (before_pid > 0 && before_pid == target_pid && before_wid > 0 && target_wid > 0 && before_wid != target_wid) {
            if ((afterPid == target_pid && afterWid == target_wid) || topTargetWid == target_wid || targetAbove) {
                mask |= 2;
            }
        }
        if (before_wid > 0 && target_wid > 0 && before_wid != target_wid && targetAbove) {
            mask |= 4;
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
        AXUIElementRef prevAx = (before_wid > 0) ? ax_find_window(before_wid, before_pid, @"") : NULL;
        if (prevAx) AXUIElementSetMessagingTimeout(prevAx, 0.1f);
        bg_focus_restore_fast(&snap, prevAx, (before_pid == target_pid) ? 1 : 0);
        if (prevAx) CFRelease(prevAx);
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

static pthread_mutex_t g_as_win_cache_mu = PTHREAD_MUTEX_INITIALIZER;
static NSMutableDictionary<NSString *, NSString *> *g_tab_as_win_cache = nil;
static NSMutableDictionary<NSString *, NSString *> *g_wid_as_win_cache = nil;

static NSString *bg_cache_key_str(pid_t pid, NSString *suffix) {
    return [NSString stringWithFormat:@"%d:%@", (int)pid, suffix ?: @""];
}

static void bg_as_win_cache_set_tab(pid_t pid, NSString *tabId, NSString *asWinId) {
    if (pid <= 0 || tabId.length == 0 || asWinId.length == 0) return;
    pthread_mutex_lock(&g_as_win_cache_mu);
    if (!g_tab_as_win_cache) g_tab_as_win_cache = [NSMutableDictionary dictionary];
    g_tab_as_win_cache[bg_cache_key_str(pid, tabId)] = asWinId;
    pthread_mutex_unlock(&g_as_win_cache_mu);
}

static NSString *bg_as_win_cache_get_tab(pid_t pid, NSString *tabId) {
    if (pid <= 0 || tabId.length == 0) return nil;
    pthread_mutex_lock(&g_as_win_cache_mu);
    NSString *val = g_tab_as_win_cache ? g_tab_as_win_cache[bg_cache_key_str(pid, tabId)] : nil;
    pthread_mutex_unlock(&g_as_win_cache_mu);
    return val;
}

static void bg_as_win_cache_invalidate_tab(pid_t pid, NSString *tabId) {
    if (pid <= 0 || tabId.length == 0) return;
    pthread_mutex_lock(&g_as_win_cache_mu);
    if (g_tab_as_win_cache) [g_tab_as_win_cache removeObjectForKey:bg_cache_key_str(pid, tabId)];
    pthread_mutex_unlock(&g_as_win_cache_mu);
}

static void bg_as_win_cache_set_wid(pid_t pid, uint32_t wid, NSString *asWinId) {
    if (pid <= 0 || wid == 0 || asWinId.length == 0) return;
    pthread_mutex_lock(&g_as_win_cache_mu);
    if (!g_wid_as_win_cache) g_wid_as_win_cache = [NSMutableDictionary dictionary];
    g_wid_as_win_cache[bg_cache_key_str(pid, [NSString stringWithFormat:@"%u", wid])] = asWinId;
    pthread_mutex_unlock(&g_as_win_cache_mu);
}

static NSString *bg_as_win_cache_get_wid(pid_t pid, uint32_t wid) {
    if (pid <= 0 || wid == 0) return nil;
    pthread_mutex_lock(&g_as_win_cache_mu);
    NSString *val = g_wid_as_win_cache ? g_wid_as_win_cache[bg_cache_key_str(pid, [NSString stringWithFormat:@"%u", wid])] : nil;
    pthread_mutex_unlock(&g_as_win_cache_mu);
    return val;
}

static void bg_as_win_cache_invalidate_wid(pid_t pid, uint32_t wid) {
    if (pid <= 0 || wid == 0) return;
    pthread_mutex_lock(&g_as_win_cache_mu);
    if (g_wid_as_win_cache) [g_wid_as_win_cache removeObjectForKey:bg_cache_key_str(pid, [NSString stringWithFormat:@"%u", wid])];
    pthread_mutex_unlock(&g_as_win_cache_mu);
}

static BOOL bg_is_digits_only(NSString *s) {
    if (s.length == 0) return NO;
    for (NSUInteger i = 0; i < s.length; i++) {
        unichar c = [s characterAtIndex:i];
        if (c < '0' || c > '9') return NO;
    }
    return YES;
}

static BOOL bg_as_error_is_missing_target(NSString *err) {
    if (err.length == 0) return NO;
    NSString *norm = [[err stringByReplacingOccurrencesOfString:@"\u2019" withString:@"'"] lowercaseString];
    return [norm containsString:@"missing browser window id"] ||
        [norm containsString:@"can't get tab"] ||
        [norm containsString:@"can't get window"] ||
        [norm containsString:@"invalid index"] ||
        [norm containsString:@"doesn't exist"] ||
        [norm containsString:@"-1728"];
}

static NSString *bg_build_tab_id_lookup_script(NSString *appName, NSString *tabId) {
    NSString *tid = [tabId stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    if (appName.length == 0 || tid.length == 0) return nil;
    NSString *escApp = bg_as_escape(appName);
    NSString *escTid = bg_as_escape(tid);
    if (bg_is_digits_only(tid)) {
        return [NSString stringWithFormat:
            @"tell application \"%@\"\n"
            @"  set targetStr to \"%@\"\n"
            @"  set targetNum to %@\n"
            @"  repeat with w in windows\n"
            @"    try\n"
            @"      set tids to id of every tab of w\n"
            @"      try\n"
            @"        if tids contains targetNum then return (id of w as text)\n"
            @"      end try\n"
            @"      repeat with t in tids\n"
            @"        if (t as text) is targetStr then return (id of w as text)\n"
            @"      end repeat\n"
            @"    end try\n"
            @"  end repeat\n"
            @"  return \"\"\n"
            @"end tell",
            escApp, escTid, tid];
    }
    return [NSString stringWithFormat:
        @"tell application \"%@\"\n"
        @"  set targetStr to \"%@\"\n"
        @"  repeat with w in windows\n"
        @"    try\n"
        @"      set tids to id of every tab of w\n"
        @"      repeat with t in tids\n"
        @"        if (t as text) is targetStr then return (id of w as text)\n"
        @"      end repeat\n"
        @"    end try\n"
        @"  end repeat\n"
        @"  return \"\"\n"
        @"end tell",
        escApp, escTid];
}

static BOOL bg_title_matches(NSString *candidate, NSString *query, BOOL exactOnly) {
    if (candidate.length == 0 || query.length == 0) return NO;
    NSString *cl = [candidate lowercaseString];
    NSString *ql = [query lowercaseString];
    if ([cl isEqualToString:ql]) return YES;
    if (exactOnly) return NO;
    if (cl.length >= 3 && ql.length >= 3) {
        return [cl containsString:ql] || [ql containsString:cl];
    }
    return NO;
}

static void bg_edge_diffs(double ax, double ay, double aw, double ah, double tx, double ty, double tw, double th, double *outMax, double *outSum) {
    double dl = fabs(ax - tx);
    double dt = fabs(ay - ty);
    double dr = fabs((ax + aw) - (tx + tw));
    double db = fabs((ay + ah) - (ty + th));
    if (outMax) *outMax = MAX(MAX(dl, dt), MAX(dr, db));
    if (outSum) *outSum = dl + dt + dr + db;
}

static NSString *bg_pick_best_title_hit(NSArray<NSDictionary *> *candidates, NSString *targetTitle) {
    if (candidates.count == 0) return nil;
    if (targetTitle.length > 0) {
        for (int pass = 0; pass < 2; pass++) {
            BOOL exact = (pass == 0);
            for (NSDictionary *aw in candidates) {
                NSString *wName = aw[@"name"] ?: @"";
                NSString *aTitle = aw[@"activeTitle"] ?: @"";
                if (bg_title_matches(wName, targetTitle, exact) || bg_title_matches(aTitle, targetTitle, exact)) {
                    return aw[@"windowId"];
                }
            }
        }
    }
    return nil;
}

static NSString *bg_match_as_win_id_from_lists(
    NSArray<NSDictionary *> *asWins,
    NSArray<NSDictionary *> *cgWins,
    NSDictionary *targetCg,
    NSString *targetTitle
) {
    if (asWins.count == 0) return nil;

    if (targetCg) {
        double tx = [targetCg[@"x"] doubleValue], ty = [targetCg[@"y"] doubleValue];
        double tw = [targetCg[@"w"] doubleValue], th = [targetCg[@"h"] doubleValue];

        // Pass 1: exact {x, y, x+w, y+h} bounds match (<= 2px per edge)
        // Pass 2: tolerant {x, y, x+w, y+h} bounds match (<= 16px per edge)
        const double tolerances[2] = { 2.0, 16.0 };
        for (int p = 0; p < 2; p++) {
            double tol = tolerances[p];
            NSMutableArray<NSDictionary *> *hits = [NSMutableArray array];
            NSString *bestWid = nil;
            double bestSum = 1e18;
            for (NSDictionary *aw in asWins) {
                double maxDiff = 0.0, sumDiff = 0.0;
                bg_edge_diffs(
                    [aw[@"x"] doubleValue], [aw[@"y"] doubleValue],
                    [aw[@"w"] doubleValue], [aw[@"h"] doubleValue],
                    tx, ty, tw, th, &maxDiff, &sumDiff
                );
                if (maxDiff <= tol) {
                    [hits addObject:aw];
                    if (sumDiff < bestSum) {
                        bestSum = sumDiff;
                        bestWid = aw[@"windowId"];
                    }
                }
            }
            if (hits.count == 1) return hits[0][@"windowId"];
            if (hits.count > 1) {
                NSString *byTitle = bg_pick_best_title_hit(hits, targetTitle);
                if (byTitle.length > 0) return byTitle;
                return bestWid ?: hits[0][@"windowId"];
            }
        }

        // Pass 3: single-window fast path (immune to empty/changed title and bounds drift!)
        if (asWins.count == 1 && cgWins.count <= 1) {
            return asWins[0][@"windowId"];
        }
    }

    // Pass 4: title fallback (window name / active tab title, then unique non-active tab title)
    if (targetTitle.length > 0) {
        NSString *activeHit = bg_pick_best_title_hit(asWins, targetTitle);
        if (activeHit.length > 0) return activeHit;

        NSString *uniqueTabWin = nil;
        int matchWinCount = 0;
        for (NSDictionary *aw in asWins) {
            NSArray<NSString *> *tabTitles = aw[@"tabTitles"];
            if (![tabTitles isKindOfClass:[NSArray class]]) continue;
            BOOL matched = NO;
            for (NSString *tt in tabTitles) {
                if (bg_title_matches(tt, targetTitle, NO)) {
                    matched = YES;
                    break;
                }
            }
            if (matched) {
                uniqueTabWin = aw[@"windowId"];
                matchWinCount++;
            }
        }
        if (matchWinCount == 1 && uniqueTabWin.length > 0) {
            return uniqueTabWin;
        }
    }

    return nil;
}

static uint32_t bg_match_cg_wid_ext(NSArray<NSDictionary *> *cgWins, double x, double y, double w, double h, NSString *winTitle, BOOL singleAsWindow) {
    if (cgWins.count == 0) return 0;
    const double tolerances[2] = { 2.0, 16.0 };
    for (int p = 0; p < 2; p++) {
        double tol = tolerances[p];
        NSMutableArray<NSDictionary *> *hits = [NSMutableArray array];
        uint32_t bestWid = 0;
        double bestSum = 1e18;
        for (NSDictionary *cw in cgWins) {
            double maxDiff = 0.0, sumDiff = 0.0;
            bg_edge_diffs(
                [cw[@"x"] doubleValue], [cw[@"y"] doubleValue],
                [cw[@"w"] doubleValue], [cw[@"h"] doubleValue],
                x, y, w, h, &maxDiff, &sumDiff
            );
            if (maxDiff <= tol) {
                [hits addObject:cw];
                if (sumDiff < bestSum) {
                    bestSum = sumDiff;
                    bestWid = [cw[@"wid"] unsignedIntValue];
                }
            }
        }
        if (hits.count == 1) return [hits[0][@"wid"] unsignedIntValue];
        if (hits.count > 1) {
            if (winTitle.length > 0) {
                for (int tp = 0; tp < 2; tp++) {
                    BOOL exact = (tp == 0);
                    for (NSDictionary *cw in hits) {
                        if (bg_title_matches(cw[@"title"] ?: @"", winTitle, exact)) {
                            return [cw[@"wid"] unsignedIntValue];
                        }
                    }
                }
            }
            return bestWid ?: [hits[0][@"wid"] unsignedIntValue];
        }
    }
    if (singleAsWindow && cgWins.count == 1) {
        return [cgWins[0][@"wid"] unsignedIntValue];
    }
    if (winTitle.length > 0) {
        for (int tp = 0; tp < 2; tp++) {
            BOOL exact = (tp == 0);
            for (NSDictionary *cw in cgWins) {
                if (bg_title_matches(cw[@"title"] ?: @"", winTitle, exact)) {
                    return [cw[@"wid"] unsignedIntValue];
                }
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
            @"      set wName to \"\"\n"
            @"      try\n"
            @"        set wName to (name of w as text)\n"
            @"      end try\n"
            @"      set tIdx to 0\n"
            @"      repeat with t in tabs of w\n"
            @"        set tIdx to tIdx + 1\n"
            @"        try\n"
            @"          set tidStr to (id of t as text)\n"
            @"          set tTitle to \"\"\n"
            @"          try\n"
            @"            set tTitle to (title of t as text)\n"
            @"          end try\n"
            @"          set tUrl to \"\"\n"
            @"          try\n"
            @"            set tUrl to (URL of t as text)\n"
            @"          end try\n"
            @"          set tLoad to \"false\"\n"
            @"          try\n"
            @"            set tLoad to (loading of t as text)\n"
            @"          end try\n"
            @"          set isAct to \"0\"\n"
            @"          if tIdx is aIdx then set isAct to \"1\"\n"
            @"          set end of outLines to (widStr & \"\\t\" & bStr & \"\\t\" & tidStr & \"\\t\" & (tIdx as text) & \"\\t\" & isAct & \"\\t\" & tLoad & \"\\t\" & tUrl & \"\\t\" & tTitle & \"\\t\" & wName)\n"
            @"        end try\n"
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
            @"      set wName to \"\"\n"
            @"      try\n"
            @"        set wName to (name of w as text)\n"
            @"      end try\n"
            @"      repeat with t in tabs of w\n"
            @"        try\n"
            @"          set tIdx to index of t\n"
            @"          set tTitle to \"\"\n"
            @"          try\n"
            @"            set tTitle to (name of t as text)\n"
            @"          end try\n"
            @"          set tUrl to \"\"\n"
            @"          try\n"
            @"            set tUrl to (URL of t as text)\n"
            @"          end try\n"
            @"          set isAct to \"0\"\n"
            @"          if tIdx is curIdx then set isAct to \"1\"\n"
            @"          set end of outLines to (widStr & \"\\t\" & bStr & \"\\t\" & (tIdx as text) & \"\\t\" & (tIdx as text) & \"\\t\" & isAct & \"\\tfalse\\t\" & tUrl & \"\\t\" & tTitle & \"\\t\" & wName)\n"
            @"        end try\n"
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
    NSArray<NSString *> *lines = [raw componentsSeparatedByString:@"\n"];
    NSMutableSet<NSString *> *uniqueAsWinIds = [NSMutableSet set];
    for (NSString *line in lines) {
        if (line.length == 0) continue;
        NSArray<NSString *> *cols = [line componentsSeparatedByString:@"\t"];
        if (cols.count >= 8 && cols[0].length > 0) [uniqueAsWinIds addObject:cols[0]];
    }
    BOOL singleAsWindow = (uniqueAsWinIds.count == 1);

    NSMutableArray *results = [NSMutableArray array];
    for (NSString *line in lines) {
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

        uint32_t cgWid = bg_match_cg_wid_ext(cgWins, bx, by, bw, bh, wName, singleAsWindow);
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

static NSArray<NSDictionary *> *bg_as_list_browser_windows(const BgBrowserSpec *spec, pid_t pid) {
    if (!spec || pid <= 0) return @[];
    NSString *appName = [NSString stringWithUTF8String:spec->name];
    NSString *activeTitleExpr = spec->is_chromium ? @"(title of active tab of w as text)" : @"(name of current tab of w as text)";
    NSString *script = [NSString stringWithFormat:
        @"tell application \"%@\"\n"
        @"  set outLines to {}\n"
        @"  repeat with w in windows\n"
        @"    try\n"
        @"      set widStr to (id of w as text)\n"
        @"      set b to bounds of w\n"
        @"      set x1 to (item 1 of b as integer)\n"
        @"      set y1 to (item 2 of b as integer)\n"
        @"      set x2 to (item 3 of b as integer)\n"
        @"      set y2 to (item 4 of b as integer)\n"
        @"      set bStr to ((x1 as text) & \",\" & (y1 as text) & \",\" & ((x2 - x1) as text) & \",\" & ((y2 - y1) as text))\n"
        @"      set wName to \"\"\n"
        @"      try\n"
        @"        set wName to (name of w as text)\n"
        @"      end try\n"
        @"      set aTitle to \"\"\n"
        @"      try\n"
        @"        set aTitle to %@\n"
        @"      end try\n"
        @"      set end of outLines to (widStr & \"\\t\" & bStr & \"\\t\" & wName & \"\\t\" & aTitle)\n"
        @"    end try\n"
        @"  end repeat\n"
        @"  set AppleScript's text item delimiters to linefeed\n"
        @"  return outLines as text\n"
        @"end tell",
        bg_as_escape(appName), activeTitleExpr];
    NSAppleEventDescriptor *desc = bg_run_applescript_for_pid(script, pid, nil);
    NSString *raw = desc.stringValue ?: @"";
    if (raw.length == 0) return @[];
    NSMutableArray<NSDictionary *> *out = [NSMutableArray array];
    for (NSString *line in [raw componentsSeparatedByString:@"\n"]) {
        if (line.length == 0) continue;
        NSArray<NSString *> *cols = [line componentsSeparatedByString:@"\t"];
        if (cols.count < 2 || cols[0].length == 0) continue;
        NSArray<NSString *> *bParts = [cols[1] componentsSeparatedByString:@","];
        double bx = bParts.count >= 4 ? [bParts[0] doubleValue] : 0.0;
        double by = bParts.count >= 4 ? [bParts[1] doubleValue] : 0.0;
        double bw = bParts.count >= 4 ? [bParts[2] doubleValue] : 0.0;
        double bh = bParts.count >= 4 ? [bParts[3] doubleValue] : 0.0;
        NSString *wName = cols.count >= 3 ? cols[2] : @"";
        NSString *aTitle = cols.count >= 4 ? cols[3] : @"";
        [out addObject:@{
            @"windowId": cols[0],
            @"x": @(bx),
            @"y": @(by),
            @"w": @(bw),
            @"h": @(bh),
            @"name": wName,
            @"activeTitle": aTitle,
        }];
    }
    return out;
}

static NSDictionary *bg_cg_window_info_for_wid(NSArray<NSDictionary *> *cgWins, pid_t pid, uint32_t wid) {
    if (wid == 0) return nil;
    for (NSDictionary *cw in cgWins) {
        if ([cw[@"wid"] unsignedIntValue] == wid) return cw;
    }
    CFArrayRef rawW = CGWindowListCopyWindowInfo(kCGWindowListOptionIncludingWindow, wid);
    if (!rawW) return nil;
    NSArray *arrW = (__bridge_transfer NSArray *)rawW;
    if (arrW.count == 0) return nil;
    NSDictionary *e = arrW[0];
    if (pid > 0 && [e[(id)kCGWindowOwnerPID] intValue] != pid) return nil;
    NSDictionary *b = e[(id)kCGWindowBounds];
    if (![b isKindOfClass:[NSDictionary class]]) return nil;
    double w = [b[@"Width"] doubleValue], h = [b[@"Height"] doubleValue];
    if (w < 50.0 || h < 50.0) return nil;
    return @{
        @"wid": @(wid),
        @"title": e[(id)kCGWindowName] ?: @"",
        @"x": b[@"X"] ?: @0,
        @"y": b[@"Y"] ?: @0,
        @"w": @(w),
        @"h": @(h),
    };
}

static NSString *bg_resolve_as_win_id_for_tab_id(const BgBrowserSpec *spec, pid_t pid, NSString *tabId, BOOL bypassCache) {
    if (!spec || !spec->is_chromium || pid <= 0 || tabId.length == 0) return nil;
    if (!bypassCache) {
        NSString *cached = bg_as_win_cache_get_tab(pid, tabId);
        if (cached.length > 0) return cached;
    }
    NSString *appName = [NSString stringWithUTF8String:spec->name];
    NSString *script = bg_build_tab_id_lookup_script(appName, tabId);
    if (script.length == 0) return nil;
    NSAppleEventDescriptor *desc = bg_run_applescript_for_pid(script, pid, nil);
    NSString *resolved = [desc.stringValue ?: @"" stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    if (resolved.length > 0) {
        bg_as_win_cache_set_tab(pid, tabId, resolved);
        return resolved;
    }
    if (bypassCache) {
        bg_as_win_cache_invalidate_tab(pid, tabId);
    }
    return nil;
}

static NSString *bg_resolve_as_win_id_for_cg_wid_ext(
    const BgBrowserSpec *spec,
    pid_t pid,
    uint32_t wid,
    NSString *title,
    NSString *tabId,
    BOOL bypassCache
) {
    if (!spec || pid <= 0) return nil;

    // Priority 1: For Chromium browsers, resolve owning window ID directly by tab id FIRST
    // (zero dependence on active tab title or window bounds).
    if (spec->is_chromium && tabId.length > 0) {
        NSString *byTab = bg_resolve_as_win_id_for_tab_id(spec, pid, tabId, bypassCache);
        if (byTab.length > 0) {
            if (wid > 0) bg_as_win_cache_set_wid(pid, wid, byTab);
            return byTab;
        }
    }

    if (wid == 0 && title.length == 0) return nil;

    // Priority 2: Cached wid -> asWinId lookup (invalidated automatically on missing-target error).
    if (wid > 0 && !bypassCache) {
        NSString *cached = bg_as_win_cache_get_wid(pid, wid);
        if (cached.length > 0) return cached;
    }

    // Priority 3: Match by exact/tolerant {x, y, x+w, y+h} bounds, single-window fast path, and active title.
    NSArray<NSDictionary *> *cgWins = bg_cg_windows_for_pid(pid);
    NSDictionary *targetCg = bg_cg_window_info_for_wid(cgWins, pid, wid);
    NSArray<NSDictionary *> *asWins = bg_as_list_browser_windows(spec, pid);
    NSString *hit = bg_match_as_win_id_from_lists(asWins, cgWins, targetCg, title);
    if (hit.length > 0) {
        if (wid > 0) bg_as_win_cache_set_wid(pid, wid, hit);
        if (spec->is_chromium && tabId.length > 0) bg_as_win_cache_set_tab(pid, tabId, hit);
        return hit;
    }

    // Priority 4: Last-resort fallback including non-active tab titles (handles user switching tabs
    // while bounds drifted > 16px).
    if (title.length > 0) {
        NSArray<NSDictionary *> *tabs = bg_as_list_browser_tabs(spec, pid, @{});
        NSMutableDictionary<NSString *, NSMutableDictionary *> *byWin = [NSMutableDictionary dictionary];
        NSMutableDictionary<NSString *, NSMutableArray<NSString *> *> *tabTitlesByWin = [NSMutableDictionary dictionary];
        for (NSDictionary *t in tabs) {
            NSString *awId = t[@"windowId"];
            if (awId.length == 0) continue;
            if (!byWin[awId]) {
                byWin[awId] = [@{ @"windowId": awId, @"x": @0, @"y": @0, @"w": @0, @"h": @0, @"name": @"", @"activeTitle": @"" } mutableCopy];
                tabTitlesByWin[awId] = [NSMutableArray array];
            }
            NSString *tt = t[@"title"] ?: @"";
            if (tt.length > 0) [tabTitlesByWin[awId] addObject:tt];
            if ([t[@"active"] boolValue]) byWin[awId][@"activeTitle"] = tt;
        }
        NSMutableArray<NSDictionary *> *tabWins = [NSMutableArray array];
        for (NSString *awId in byWin) {
            NSMutableDictionary *d = byWin[awId];
            d[@"tabTitles"] = tabTitlesByWin[awId] ?: @[];
            [tabWins addObject:d];
        }
        NSString *tabTitleHit = bg_match_as_win_id_from_lists(tabWins, cgWins, nil, title);
        if (tabTitleHit.length > 0) {
            if (wid > 0) bg_as_win_cache_set_wid(pid, wid, tabTitleHit);
            return tabTitleHit;
        }
    }

    if (bypassCache && wid > 0) {
        bg_as_win_cache_invalidate_wid(pid, wid);
    }
    return nil;
}

static NSString *bg_resolve_as_win_id_for_cg_wid(const BgBrowserSpec *spec, pid_t pid, uint32_t wid, NSString *title) {
    return bg_resolve_as_win_id_for_cg_wid_ext(spec, pid, wid, title, nil, NO);
}

// Directly locate the AppleScript window containing tabId using ONLY tab IDs
// (zero dependence on active-tab titles, emojis, newlines, or CGWindow bounds).
static NSDictionary *bg_find_tab_window_meta(const BgBrowserSpec *spec, pid_t pid, NSString *tabId) {
    if (!spec || !spec->is_chromium || pid <= 0 || tabId.length == 0) return nil;
    NSString *tid = [tabId stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    if (tid.length == 0) return nil;
    NSString *appName = [NSString stringWithUTF8String:spec->name];
    NSString *escApp = bg_as_escape(appName);
    NSString *escTid = bg_as_escape(tid);
    NSString *matchBlock = bg_is_digits_only(tid)
        ? [NSString stringWithFormat:
            @"      set targetNum to %@\n"
            @"      set matched to false\n"
            @"      try\n"
            @"        if tIds contains targetNum then set matched to true\n"
            @"      end try\n"
            @"      if not matched then\n"
            @"        repeat with tid in tIds\n"
            @"          if ((contents of tid) as text) is \"%@\" then\n"
            @"            set matched to true\n"
            @"            exit repeat\n"
            @"          end if\n"
            @"        end repeat\n"
            @"      end if\n",
            tid, escTid]
        : [NSString stringWithFormat:
            @"      set matched to false\n"
            @"      repeat with tid in tIds\n"
            @"        if ((contents of tid) as text) is \"%@\" then\n"
            @"          set matched to true\n"
            @"          exit repeat\n"
            @"        end if\n"
            @"      end repeat\n",
            escTid];
    NSString *script = [NSString stringWithFormat:
        @"tell application \"%@\"\n"
        @"  repeat with w in windows\n"
        @"    try\n"
        @"      set tIds to id of every tab of w\n"
        @"%@"
        @"      if matched then\n"
        @"        set wId to (id of w as text)\n"
        @"        set aId to \"\"\n"
        @"        try\n"
        @"          set aId to (id of active tab of w as text)\n"
        @"        end try\n"
        @"        set bStr to \"0,0,0,0\"\n"
        @"        try\n"
        @"          set b to bounds of w\n"
        @"          set bStr to ((item 1 of b as text) & \",\" & (item 2 of b as text) & \",\" & ((item 3 of b) - (item 1 of b) as text) & \",\" & ((item 4 of b) - (item 2 of b) as text))\n"
        @"        end try\n"
        @"        set wName to \"\"\n"
        @"        try\n"
        @"          set wName to (name of w as text)\n"
        @"        end try\n"
        @"        return wId & (ASCII character 9) & aId & (ASCII character 9) & bStr & (ASCII character 9) & wName\n"
        @"      end if\n"
        @"    end try\n"
        @"  end repeat\n"
        @"  return \"\"\n"
        @"end tell",
        escApp, matchBlock];
    NSString *err = nil;
    NSAppleEventDescriptor *desc = bg_run_applescript_for_pid(script, pid, &err);
    if (err || !desc) return nil;
    NSString *raw = [desc.stringValue stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    if (raw.length == 0) return nil;
    NSArray<NSString *> *cols = [raw componentsSeparatedByString:@"\t"];
    if (cols.count < 3 || cols[0].length == 0) return nil;
    NSArray<NSString *> *bParts = [cols[2] componentsSeparatedByString:@","];
    double bx = bParts.count >= 4 ? [bParts[0] doubleValue] : 0.0;
    double by = bParts.count >= 4 ? [bParts[1] doubleValue] : 0.0;
    double bw = bParts.count >= 4 ? [bParts[2] doubleValue] : 0.0;
    double bh = bParts.count >= 4 ? [bParts[3] doubleValue] : 0.0;
    bg_as_win_cache_set_tab(pid, tid, cols[0]);
    NSString *wName = cols.count >= 4 ? cols[3] : @"";
    return @{
        @"windowId": cols[0],
        @"activeTabId": cols[1],
        @"title": wName,
        @"bx": @(bx),
        @"by": @(by),
        @"bw": @(bw),
        @"bh": @(bh),
    };
}

// Fast read-only query of a browser window's active tab ID (0ms focus steal, immune to title changes).
static NSString *bg_active_tab_id_for_window(const BgBrowserSpec *spec, pid_t pid, NSString *asWinId) {
    if (!spec || pid <= 0 || asWinId.length == 0) return nil;
    NSString *appName = [NSString stringWithUTF8String:spec->name];
    NSString *script = spec->is_chromium
        ? [NSString stringWithFormat:@"tell application \"%@\" to return (id of active tab of window id %@ as text)", bg_as_escape(appName), asWinId]
        : [NSString stringWithFormat:@"tell application \"%@\" to return (index of current tab of window id %@ as text)", bg_as_escape(appName), asWinId];
    NSString *err = nil;
    NSAppleEventDescriptor *desc = bg_run_applescript_for_pid(script, pid, &err);
    if (err || !desc) return nil;
    NSString *val = [desc.stringValue stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    return val.length > 0 ? val : nil;
}

static uint32_t bg_find_spawned_wid(NSSet<NSNumber *> *beforeWids, pid_t pid) {
    if (!beforeWids || pid <= 0) return 0;
    NSSet<NSNumber *> *afterWids = bg_wids_for_pid(pid);
    for (NSNumber *wn in afterWids) {
        if (![beforeWids containsObject:wn]) {
            return wn.unsignedIntValue;
        }
    }
    return 0;
}

static NSString *bg_build_bg_tab_create_script(NSString *appName, NSString *asWinId, NSString *url, BOOL isChromium) {
    if (appName.length == 0 || asWinId.length == 0) return nil;
    if (isChromium) {
        return [NSString stringWithFormat:
            @"tell application \"%@\"\n"
            @"  set w to window id %@\n"
            @"  set origWinIdx to index of w\n"
            @"  set prevIdx to active tab index of w\n"
            @"  set prevTabId to \"\"\n"
            @"  try\n"
            @"    set prevTabId to (id of active tab of w as text)\n"
            @"  end try\n"
            @"  set t to make new tab at end of tabs of w with properties {URL:\"%@\"}\n"
            @"  set tid to (id of t as text)\n"
            @"  if prevTabId is not \"\" then\n"
            @"    set restored to false\n"
            @"    try\n"
            @"      if (id of tab prevIdx of w as text) is prevTabId then\n"
            @"        set active tab index of w to prevIdx\n"
            @"        set restored to true\n"
            @"      end if\n"
            @"    end try\n"
            @"    if not restored then\n"
            @"      set ti to 0\n"
            @"      repeat with cand in tabs of w\n"
            @"        set ti to ti + 1\n"
            @"        try\n"
            @"          if (id of cand as text) is prevTabId then\n"
            @"            set active tab index of w to ti\n"
            @"            set restored to true\n"
            @"            exit repeat\n"
            @"          end if\n"
            @"        end try\n"
            @"      end repeat\n"
            @"    end if\n"
            @"  else\n"
            @"    try\n      set active tab index of w to prevIdx\n    end try\n"
            @"  end if\n"
            @"  set afterTabId to \"\"\n"
            @"  try\n"
            @"    set afterTabId to (id of active tab of w as text)\n"
            @"  end try\n"
            @"  if origWinIdx > 1 then\n"
            @"    try\n"
            @"      if (index of w) < origWinIdx then set index of w to origWinIdx\n"
            @"    end try\n"
            @"  end if\n"
            @"  return tid & (ASCII character 9) & prevTabId & (ASCII character 9) & afterTabId\n"
            @"end tell",
            bg_as_escape(appName), asWinId, bg_as_escape(url)];
    }
    return [NSString stringWithFormat:
        @"tell application \"%@\"\n"
        @"  set w to window id %@\n"
        @"  set origWinIdx to index of w\n"
        @"  set prevTab to current tab of w\n"
        @"  set prevTabId to (index of prevTab as text)\n"
        @"  set t to make new tab at end of tabs of w with properties {URL:\"%@\"}\n"
        @"  set tid to (index of t as text)\n"
        @"  set current tab of w to prevTab\n"
        @"  set afterTabId to (index of current tab of w as text)\n"
        @"  if origWinIdx > 1 then\n"
        @"    try\n"
        @"      if (index of w) < origWinIdx then set index of w to origWinIdx\n"
        @"    end try\n"
        @"  end if\n"
        @"  return tid & (ASCII character 9) & prevTabId & (ASCII character 9) & afterTabId\n"
        @"end tell",
        bg_as_escape(appName), asWinId, bg_as_escape(url)];
}

uint64_t bgcua_sys_tab_active_id(
    uint32_t wid, int32_t pid,
    const uint8_t *bundle_ptr, size_t bundle_len,
    const uint8_t *title_ptr, size_t title_len,
    const uint8_t *as_win_ptr, size_t as_win_len
) {
    @autoreleasepool {
        NSString *bundleId = nsstr_from_slice(bundle_ptr, bundle_len);
        NSString *title = nsstr_from_slice(title_ptr, title_len);
        NSString *asWinId = nsstr_from_slice(as_win_ptr, as_win_len);
        const BgBrowserSpec *spec = bg_spec_for_bundle(bundleId);
        if (!spec || pid <= 0) return buf_store_bytes((const uint8_t *)"", 0);
        if (asWinId.length == 0 && wid > 0) {
            asWinId = bg_resolve_as_win_id_for_cg_wid(spec, pid, wid, title) ?: @"";
        }
        NSString *activeId = bg_active_tab_id_for_window(spec, pid, asWinId) ?: @"";
        const char *utf8 = [activeId UTF8String] ?: "";
        return buf_store_bytes((const uint8_t *)utf8, strlen(utf8));
    }
}

uint64_t bgcua_sys_resolve_tab_window(
    const uint8_t *tab_id_ptr, size_t tab_id_len,
    const uint8_t *browser_ptr, size_t browser_len,
    const uint8_t *profile_ptr, size_t profile_len,
    uint32_t hint_wid
) {
    @autoreleasepool {
        NSString *tabId = nsstr_from_slice(tab_id_ptr, tab_id_len);
        NSString *bFilt = [nsstr_from_slice(browser_ptr, browser_len) lowercaseString];
        NSString *pFilt = [nsstr_from_slice(profile_ptr, profile_len) lowercaseString];
        if (tabId.length == 0) {
            return buf_store_json(@{ @"found": @NO });
        }

        NSMutableDictionary<NSNumber *, NSArray<NSString *> *> *appMeta = [NSMutableDictionary dictionary];
        for (NSRunningApplication *app in [NSWorkspace sharedWorkspace].runningApplications) {
            appMeta[@(app.processIdentifier)] = @[app.localizedName ?: @"", app.bundleIdentifier ?: @""];
        }
        NSDictionary<NSNumber *, NSString *> *widProfiles = bg_chromium_wid_profiles(appMeta);

        for (size_t i = 0; i < g_browser_count; i++) {
            const BgBrowserSpec *spec = &g_browsers[i];
            if (!spec->is_chromium) continue;
            NSString *bName = [NSString stringWithUTF8String:spec->name];
            NSString *bId = [NSString stringWithUTF8String:spec->bundle_id];
            if (bFilt.length > 0 && ![[bName lowercaseString] containsString:bFilt] && ![[bId lowercaseString] containsString:bFilt]) {
                continue;
            }
            NSArray<NSRunningApplication *> *runningApps = [NSRunningApplication runningApplicationsWithBundleIdentifier:bId];
            for (NSRunningApplication *running in runningApps) {
                pid_t pid = running.processIdentifier;
                NSDictionary *meta = bg_find_tab_window_meta(spec, pid, tabId);
                if (!meta) continue;
                NSString *asWinId = meta[@"windowId"];
                NSString *activeTabId = meta[@"activeTabId"] ?: @"";
                NSString *metaTitle = meta[@"title"] ?: @"";
                double bx = [meta[@"bx"] doubleValue];
                double by = [meta[@"by"] doubleValue];
                double bw = [meta[@"bw"] doubleValue];
                double bh = [meta[@"bh"] doubleValue];

                NSArray<NSDictionary *> *cgWins = bg_cg_windows_for_pid(pid);
                uint32_t cgWid = 0;
                BOOL matchedUniquely = NO;
                // 1) Exact cached wid -> asWinId match (prefer hint_wid first)
                if (hint_wid > 0 && asWinId.length > 0) {
                    NSString *hintCached = bg_as_win_cache_get_wid(pid, hint_wid);
                    if (hintCached.length > 0 && [hintCached isEqualToString:asWinId]) {
                        for (NSDictionary *cw in cgWins) {
                            if ([cw[@"wid"] unsignedIntValue] == hint_wid) {
                                cgWid = hint_wid;
                                matchedUniquely = YES;
                                break;
                            }
                        }
                    }
                }
                if (cgWid == 0 && asWinId.length > 0) {
                    for (NSDictionary *cw in cgWins) {
                        uint32_t cwWid = [cw[@"wid"] unsignedIntValue];
                        NSString *cached = bg_as_win_cache_get_wid(pid, cwWid);
                        if (cached.length > 0 && [cached isEqualToString:asWinId]) {
                            cgWid = cwWid;
                            matchedUniquely = YES;
                            break;
                        }
                    }
                }
                // 2) Honor hint_wid when its bounds match this AppleScript window (critical when
                //    multiple Dock-tucked fanout windows share identical (x, y, w, h) bounds!).
                if (cgWid == 0 && hint_wid > 0) {
                    for (NSDictionary *cw in cgWins) {
                        if ([cw[@"wid"] unsignedIntValue] == hint_wid) {
                            double maxDiff = 0.0, sumDiff = 0.0;
                            bg_edge_diffs(
                                [cw[@"x"] doubleValue], [cw[@"y"] doubleValue],
                                [cw[@"w"] doubleValue], [cw[@"h"] doubleValue],
                                bx, by, bw, bh, &maxDiff, &sumDiff
                            );
                            if (maxDiff <= 16.0) {
                                cgWid = hint_wid;
                                matchedUniquely = YES;
                            }
                            break;
                        }
                    }
                }
                // 3) Fall back to bounds + window title match (never pass singleAsWindow=YES with multiple windows).
                if (cgWid == 0) {
                    cgWid = bg_match_cg_wid_ext(cgWins, bx, by, bw, bh, metaTitle, cgWins.count == 1);
                }
                // 4) Last-resort fallback to live hint_wid if bounds shifted during resize/animation.
                if (cgWid == 0 && hint_wid > 0) {
                    for (NSDictionary *cw in cgWins) {
                        if ([cw[@"wid"] unsignedIntValue] == hint_wid) {
                            cgWid = hint_wid;
                            break;
                        }
                    }
                }
                // Avoid poisoning wid->asWinId cache with ambiguous identical-bounds matches.
                if (cgWid > 0 && asWinId.length > 0) {
                    NSString *existingAs = bg_as_win_cache_get_wid(pid, cgWid);
                    if (matchedUniquely || existingAs.length == 0 || [existingAs isEqualToString:asWinId]) {
                        bg_as_win_cache_set_wid(pid, cgWid, asWinId);
                    }
                }
                NSDictionary *matchedCg = nil;
                if (cgWid > 0) {
                    for (NSDictionary *cw in cgWins) {
                        if ([cw[@"wid"] unsignedIntValue] == cgWid) {
                            matchedCg = cw;
                            break;
                        }
                    }
                }
                NSString *prof = (cgWid > 0 && widProfiles[@(cgWid)]) ? widProfiles[@(cgWid)] : @"";
                if (pFilt.length > 0 && prof.length > 0 && ![[prof lowercaseString] containsString:pFilt]) {
                    continue;
                }
                BOOL isActive = (activeTabId.length > 0 && [activeTabId isEqualToString:tabId]);
                return buf_store_json(@{
                    @"found": @YES,
                    @"wid": @(cgWid),
                    @"pid": @(pid),
                    @"app": bName,
                    @"bundleId": bId,
                    @"profile": prof,
                    @"title": matchedCg ? (matchedCg[@"title"] ?: @"") : @"",
                    @"windowId": asWinId,
                    @"tabId": tabId,
                    @"activeTabId": activeTabId,
                    @"active": @(isActive),
                    @"x": matchedCg ? (matchedCg[@"x"] ?: @(bx)) : @(bx),
                    @"y": matchedCg ? (matchedCg[@"y"] ?: @(by)) : @(by),
                    @"w": matchedCg ? (matchedCg[@"w"] ?: @(bw)) : @(bw),
                    @"h": matchedCg ? (matchedCg[@"h"] ?: @(bh)) : @(bh),
                    @"onScreen": matchedCg ? (matchedCg[@"onScreen"] ?: @NO) : @NO,
                    @"layer": @0,
                });
            }
        }
        return buf_store_json(@{ @"found": @NO });
    }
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
    if (!spec) return;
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
    if (!spec) {
        return @{ @"ok": @NO, @"jsDisabled": @NO, @"error": @"missing browser window id" };
    }
    if (asWinId.length == 0 && spec->is_chromium && tabId.length > 0 && pid > 0) {
        asWinId = bg_resolve_as_win_id_for_tab_id(spec, pid, tabId, NO) ?: @"";
    }
    if (asWinId.length == 0) {
        return @{ @"ok": @NO, @"jsDisabled": @NO, @"error": @"missing browser window id" };
    }
    NSString *appName = [NSString stringWithUTF8String:spec->name];
    NSString *err = nil;
    NSAppleEventDescriptor *res = nil;
    BOOL retried = NO;
    while (YES) {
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
        err = nil;
        res = bg_run_applescript_for_pid(script, pid, &err);
        if (!err) break;
        NSString *low = [err lowercaseString];
        BOOL disabled = [low containsString:@"javascript"] && ([low containsString:@"turned off"] || [low containsString:@"apple events"] || [low containsString:@"allow javascript"]);
        if (!disabled && !retried && spec->is_chromium && tabId.length > 0 && pid > 0 && bg_as_error_is_missing_target(err)) {
            bg_as_win_cache_invalidate_tab(pid, tabId);
            NSString *fresh = bg_resolve_as_win_id_for_tab_id(spec, pid, tabId, YES);
            if (fresh.length > 0 && ![fresh isEqualToString:asWinId]) {
                asWinId = fresh;
                retried = YES;
                continue;
            }
        }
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

static BOOL bg_wait_for_load(const BgBrowserSpec *spec, pid_t pid, uint32_t wid, NSString *asWinId, NSString *tabId, int64_t timeoutMs) {
    CFAbsoluteTime deadline = CFAbsoluteTimeGetCurrent() + ((double)MAX(500, timeoutMs) / 1000.0);
    NSString *appName = [NSString stringWithUTF8String:spec->name];
    int consecutiveAsFails = 0;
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
                if (!loading && curUrl.length > 0 && ![curUrl isEqualToString:@"about:blank"]) {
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
    uint32_t topB = 0;
    int avoidAbove = 0;
    if (prevFocus.wid != targetWid) {
        bg_inspect_window_order(browserPid, prevFocus.wid, targetWid, &topB, &avoidAbove);
    }
    int sameApp = (prevFocus.pid == browserPid);
    int32_t selfPid = (int32_t)getpid();
    int newWinRaised = 0;
    if (topB != 0 && guard && guard->beforeWidsCount > 0 && prevFocus.wid > 0 && topB != prevFocus.wid &&
        !bg_wid_in_array(topB, guard->beforeWidsArr, guard->beforeWidsCount)) {
        int topAbove = 0;
        bg_inspect_window_order(browserPid, prevFocus.wid, topB, NULL, &topAbove);
        newWinRaised = topAbove;
    }
    int targetWinOnTop = (targetWid > 0 && topB != 0 && topB == targetWid);
    int strictApp = (guard && atomic_load_explicit(&guard->strictAppGuard, memory_order_relaxed) != 0);
    int userSwitchedToOtherApp = (cur.valid && cur.pid > 0 && cur.pid != prevFocus.pid && cur.pid != browserPid && cur.pid != selfPid);
    int userSwitchedToOtherWin = strictApp ? 0 : bg_is_preexisting_other_win(
        cur.valid ? cur.pid : 0,
        cur.valid ? cur.wid : 0,
        browserPid,
        targetWid,
        guard ? guard->beforeWidsArr : NULL,
        guard ? guard->beforeWidsCount : 0,
        avoidAbove || targetWinOnTop,
        newWinRaised
    );
    int userSwitchedAway = userSwitchedToOtherApp || userSwitchedToOtherWin;
    int leaked = !userSwitchedAway && ((!sameApp && cur.valid && cur.pid == browserPid) ||
        avoidAbove ||
        newWinRaised ||
        (sameApp && targetWinOnTop));
    int needDemote = !userSwitchedAway && (leaked || guardHits > 0 || (prevFocus.wid == 0 && targetWinOnTop));
    if (needDemote) {
        if (targetAsWinId.length > 0 && appName.length > 0) {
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
        if (leaked) {
            AXUIElementRef prevAx = (prevFocus.wid > 0) ? ax_find_window(prevFocus.wid, prevFocus.pid, @"") : NULL;
            if (prevAx) AXUIElementSetMessagingTimeout(prevAx, 0.02f);
            bg_focus_restore_fast(&prevFocus, prevAx, sameApp);
            if (prevAx) CFRelease(prevAx);
        }
    }
}

static pid_t bg_resolve_pid_for_wid(uint32_t wid) {
    if (wid == 0) return 0;
    CFArrayRef rawW = CGWindowListCopyWindowInfo(kCGWindowListOptionIncludingWindow, wid);
    if (!rawW) return 0;
    NSArray *arrW = (__bridge_transfer NSArray *)rawW;
    if (arrW.count == 0) return 0;
    return (pid_t)[arrW[0][(id)kCGWindowOwnerPID] intValue];
}

// Resolve the exact running PID for a browser+profile across multiple instances (e.g. two Chrome PIDs).
static pid_t bg_browser_pid_for_profile(const BgBrowserSpec *spec, NSString *bundleId, NSString *profileName) {
    NSArray<NSRunningApplication *> *apps = [NSRunningApplication runningApplicationsWithBundleIdentifier:bundleId];
    if (apps.count == 0) return 0;
    if (apps.count == 1 || !spec || !spec->is_chromium || profileName.length == 0) {
        return bg_primary_browser_pid(bundleId);
    }
    NSString *wantLow = [profileName lowercaseString];
    NSMutableDictionary<NSNumber *, NSArray<NSString *> *> *appMeta = [NSMutableDictionary dictionary];
    for (NSRunningApplication *app in [NSWorkspace sharedWorkspace].runningApplications) {
        appMeta[@(app.processIdentifier)] = @[app.localizedName ?: @"", app.bundleIdentifier ?: @""];
    }
    NSDictionary<NSNumber *, NSString *> *widProfiles = bg_chromium_wid_profiles(appMeta);
    for (NSRunningApplication *running in apps) {
        pid_t pid = running.processIdentifier;
        NSArray<NSDictionary *> *cgWins = bg_cg_windows_for_pid(pid);
        for (NSDictionary *cw in cgWins) {
            NSNumber *wn = cw[@"wid"];
            NSString *wp = wn ? widProfiles[wn] : nil;
            if (wp.length > 0 && [[wp lowercaseString] isEqualToString:wantLow]) {
                return pid;
            }
        }
    }
    return bg_primary_browser_pid(bundleId);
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

        pid_t browserPid = (target_wid > 0) ? bg_resolve_pid_for_wid(target_wid) : 0;
        if (browserPid <= 0) {
            browserPid = bg_browser_pid_for_profile(spec, bundleId, profileName);
        }

        // Snapshot exact foreground process + window before opening!
        BgFocusSnap prevFocus = bg_focus_snapshot();
        NSString *prevAsWinId = nil;
        if (browserPid > 0 && prevFocus.valid && prevFocus.pid == browserPid && prevFocus.wid > 0) {
            prevAsWinId = bg_resolve_as_win_id_for_cg_wid(spec, browserPid, prevFocus.wid, @"");
        }

        // Mode: "tab" — open a background tab inside an existing window (preserving user's active tab, window order, and focus!)
        if ([mode isEqualToString:@"tab"]) {
            if (browserPid <= 0) {
                return buf_store_json(@{ @"ok": @NO, @"error": [NSString stringWithFormat:@"%@ is not running; use mode='window' to open a window first", appName] });
            }
            if (target_wid > 0) {
                pid_t ownerPid = bg_resolve_pid_for_wid(target_wid);
                if (ownerPid > 0 && ownerPid != browserPid) {
                    browserPid = ownerPid;
                    prevAsWinId = (prevFocus.valid && prevFocus.pid == browserPid && prevFocus.wid > 0)
                        ? bg_resolve_as_win_id_for_cg_wid(spec, browserPid, prevFocus.wid, @"")
                        : nil;
                }
            }
            NSString *asWinId = (target_wid > 0) ? bg_resolve_as_win_id_for_cg_wid(spec, browserPid, target_wid, @"") : nil;
            if (!asWinId) {
                // Prefer a back-most window of this browser (matching profile) that is NOT the user's frontmost window!
                NSArray<NSDictionary *> *tabs = bg_as_list_browser_tabs(spec, browserPid, @{});
                NSString *fallbackWinId = nil;
                uint32_t fallbackWid = 0;
                for (NSDictionary *t in [tabs reverseObjectEnumerator]) {
                    if (profileName.length == 0 || [[t[@"profile"] lowercaseString] isEqualToString:[profileName lowercaseString]]) {
                        uint32_t candWid = [t[@"wid"] unsignedIntValue];
                        NSString *candAsWinId = t[@"windowId"];
                        if (prevFocus.valid && prevFocus.pid == browserPid && prevFocus.wid > 0 && candWid == prevFocus.wid) {
                            if (!fallbackWinId) {
                                fallbackWinId = candAsWinId;
                                fallbackWid = candWid;
                            }
                            continue;
                        }
                        asWinId = candAsWinId;
                        target_wid = candWid;
                        break;
                    }
                }
                if (!asWinId && fallbackWinId) {
                    asWinId = fallbackWinId;
                    target_wid = fallbackWid;
                }
            }
            if (!asWinId) {
                return buf_store_json(@{ @"ok": @NO, @"error": @"No target browser window found for mode='tab'" });
            }
            char tabCreateKey[128];
            snprintf(tabCreateKey, sizeof(tabCreateKey), "tab_create:%d:%u", (int)browserPid, target_wid);
            BgResLock tabLock = bg_res_lock_acquire(tabCreateKey);
            BOOL sameAsFrontWin = (prevFocus.valid && prevFocus.pid == browserPid && prevFocus.wid > 0 && prevFocus.wid == target_wid);
            BgFocusGuard guard;
            int guardingTab = bg_should_guard_browser_open_tab(
                prevFocus.valid, prevFocus.pid, prevFocus.wid, (int32_t)browserPid, target_wid
            );
            NSSet<NSNumber *> *tabBeforeWids = bg_wids_for_pid(browserPid);
            if (guardingTab) {
                bg_focus_guard_start(&guard, prevFocus, browserPid, bundleId, tabBeforeWids, target_wid);
                if (prevFocus.pid != browserPid) {
                    atomic_store_explicit(&guard.strictAppGuard, 1, memory_order_relaxed);
                }
            }

            NSString *err = nil;
            NSAppleEventDescriptor *res = nil;
            BOOL retriedOpenTab = NO;
            while (YES) {
                NSString *src = bg_build_bg_tab_create_script(appName, asWinId, url, spec->is_chromium);
                err = nil;
                res = src.length > 0 ? bg_run_applescript_for_pid(src, browserPid, &err) : nil;
                if (res && !err) break;
                if (!retriedOpenTab && target_wid > 0 && bg_as_error_is_missing_target(err)) {
                    bg_as_win_cache_invalidate_wid(browserPid, target_wid);
                    NSString *fresh = bg_resolve_as_win_id_for_cg_wid_ext(spec, browserPid, target_wid, @"", nil, YES);
                    if (fresh.length > 0 && ![fresh isEqualToString:asWinId]) {
                        asWinId = fresh;
                        retriedOpenTab = YES;
                        continue;
                    }
                }
                break;
            }
            bg_res_lock_release(&tabLock);
            if (!res || err) {
                if (guardingTab) bg_focus_guard_stop(&guard);
                return buf_store_json(@{ @"ok": @NO, @"error": err ?: @"Failed to create tab" });
            }
            NSString *rawTab = [res.stringValue ?: @"" stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
            NSArray<NSString *> *tabParts = [rawTab componentsSeparatedByString:@"\t"];
            NSString *newTabId = tabParts.count >= 1 ? tabParts[0] : rawTab;
            NSString *prevActiveTabId = tabParts.count >= 2 ? tabParts[1] : @"";
            NSString *afterActiveTabId = tabParts.count >= 3 ? tabParts[2] : @"";
            BOOL activeTabRestored = (prevActiveTabId.length == 0 || afterActiveTabId.length == 0 || [prevActiveTabId isEqualToString:afterActiveTabId]);
            // Extra safety net: if active tab drifted during creation, re-restore by prevActiveTabId up to 2 times.
            if (!activeTabRestored && spec->is_chromium && prevActiveTabId.length > 0) {
                for (int rtry = 0; rtry < 2 && !activeTabRestored; rtry++) {
                    NSString *fixSrc = [NSString stringWithFormat:
                        @"tell application \"%@\" to try\n"
                        @"  set w to window id %@\n"
                        @"  set ti to 0\n"
                        @"  repeat with cand in tabs of w\n"
                        @"    set ti to ti + 1\n"
                        @"    if (id of cand as text) is \"%@\" then\n"
                        @"      set active tab index of w to ti\n"
                        @"      exit repeat\n"
                        @"    end if\n"
                        @"  end repeat\n"
                        @"  return (id of active tab of w as text)\n"
                        @"on error\n  return \"\"\nend try",
                        bg_as_escape(appName), asWinId, bg_as_escape(prevActiveTabId)];
                    NSAppleEventDescriptor *fixDesc = bg_run_applescript_for_pid(fixSrc, browserPid, nil);
                    NSString *curA = [fixDesc.stringValue ?: @"" stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
                    if (curA.length > 0) {
                        afterActiveTabId = curA;
                        activeTabRestored = [prevActiveTabId isEqualToString:afterActiveTabId];
                    }
                }
            }
            if (target_wid > 0 && asWinId.length > 0) bg_as_win_cache_set_wid(browserPid, target_wid, asWinId);
            if (spec->is_chromium && newTabId.length > 0 && asWinId.length > 0) bg_as_win_cache_set_tab(browserPid, newTabId, asWinId);
            // Immediately verify z-order right after tab creation so a non-front target window never stays raised during load!
            if (guardingTab) {
                bg_finalize_guarded_browser_op(prevFocus, browserPid, appName, target_wid, asWinId, prevAsWinId, &guard);
            }
            BOOL loaded = bg_wait_for_load(spec, browserPid, target_wid, asWinId, newTabId, timeout_ms);
            uint32_t spawnedWid = bg_find_spawned_wid(tabBeforeWids, browserPid);
            if (guardingTab) {
                bg_finalize_guarded_browser_op(prevFocus, browserPid, appName, target_wid, asWinId, prevAsWinId, &guard);
                if (prevFocus.pid != browserPid) {
                    // Hand off to a trailing async guard so late redirects/JS after open(mode='tab')
                    // cannot pop Chrome over the user's non-Chrome foreground app (e.g. T3 Code).
                    uint32_t prevTopB = 0;
                    bg_inspect_window_order(browserPid, prevFocus.wid, target_wid, &prevTopB, NULL);
                    bg_trailing_guard_start(
                        prevFocus,
                        (int32_t)browserPid,
                        target_wid,
                        prevTopB,
                        1,
                        guard.beforeWidsArr,
                        guard.beforeWidsCount,
                        2500000
                    );
                }
                bg_focus_guard_stop(&guard);
            }
            return buf_store_json(@{
                @"ok": @YES,
                @"wid": @(target_wid),
                @"pid": @(browserPid),
                @"browser": appName,
                @"bundleId": bundleId,
                @"profile": profileName,
                @"asWindowId": asWinId,
                @"tabId": newTabId,
                @"prevActiveTabId": prevActiveTabId,
                @"afterActiveTabId": afterActiveTabId,
                @"activeTabRestored": @(activeTabRestored),
                @"sameWindowActiveTab": @(sameAsFrontWin),
                @"spawnedWid": @(spawnedWid),
                @"loaded": @(loaded),
                @"method": @"native_tab",
            });
        }

        // Mode: "window" — open a new window in ANY profile, immediately tuck behind Dock, push to back, and guard focus continuously!
        // Fine-grained lock scoped per browser instance so concurrent window opens in the same PID don't collide on
        // beforeWids diffing, while different browsers and separate --user-data-dir instances open truly in parallel.
        // Lock is released BEFORE waiting for page load so multiple profile windows overlap their loads!
        char openLockKey[256];
        if (browserPid > 0) {
            snprintf(openLockKey, sizeof(openLockKey), "open:%s:%d", spec->bundle_id, (int)browserPid);
        } else {
            snprintf(openLockKey, sizeof(openLockKey), "open:%s:launch", spec->bundle_id);
        }
        BgResLock openLock = bg_res_lock_acquire(openLockKey);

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
        if (prevFocus.valid && browserPid > 0 && prevFocus.pid != browserPid) {
            atomic_store_explicit(&guard.strictAppGuard, 1, memory_order_relaxed);
        }

        NSString *createdAsWinId = nil;
        if (spec->is_chromium) {
            NSString *exePath = [[NSString stringWithUTF8String:spec->app_path]
                stringByAppendingPathComponent:[NSString stringWithUTF8String:spec->exe_rel]];
            if (![[NSFileManager defaultManager] isExecutableFileAtPath:exePath]) {
                bg_focus_guard_stop(&guard);
                bg_res_lock_release(&openLock);
                return buf_store_json(@{ @"ok": @NO, @"error": [NSString stringWithFormat:@"Browser executable not found at %@", exePath] });
            }
            NSMutableArray<NSString *> *argObjs = [NSMutableArray arrayWithObject:exePath];
            if (profileDir.length > 0) {
                [argObjs addObject:[NSString stringWithFormat:@"--profile-directory=%@", profileDir]];
            }
            [argObjs addObject:[NSString stringWithFormat:@"--window-position=%lld,%lld", llround(x), llround(y)]];
            [argObjs addObject:[NSString stringWithFormat:@"--window-size=%lld,%lld", llround(w), llround(h)]];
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
                bg_res_lock_release(&openLock);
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
                bg_res_lock_release(&openLock);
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
            usleep(1000);
        }

        if (newWid == 0) {
            bg_focus_guard_stop(&guard);
            bg_res_lock_release(&openLock);
            return buf_store_json(@{ @"ok": @NO, @"error": @"The new browser window never appeared" });
        }

        // Single combined AppleScript: resolve new window ID, set Dock-tucked bounds, push to VERY BACK, and restore prevAsWinId if same browser!
        NSString *newAsWinId = createdAsWinId;
        NSString *newTabId = @"";
        if (browserPid > 0) {
            long bx1 = llround(x), by1 = llround(y), bx2 = llround(x + w), by2 = llround(y + h);
            NSString *restorePrevLine = (prevAsWinId.length > 0 && prevFocus.pid == browserPid)
                ? [NSString stringWithFormat:@"  try\n    set index of window id %@ to 1\n  end try\n", prevAsWinId]
                : @"";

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
                    @"  set n to count of windows\n"
                    @"  set index of w to n\n"
                    @"%@"
                    @"  return widOut & \"|\" & tabOut\n"
                    @"on error\n  return \"\"\nend try",
                    bg_as_escape(appName), beforeList, tabExpr, bx1, by1, bx2, by2, restorePrevLine];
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
                    @"  set n to count of windows\n"
                    @"  set index of w to n\n"
                    @"%@"
                    @"  return tabOut\n"
                    @"on error\n  return \"\"\nend try",
                    bg_as_escape(appName), newAsWinId, tabExpr, bx1, by1, bx2, by2, restorePrevLine];
                NSAppleEventDescriptor *tDesc = bg_run_applescript_for_pid(tuckSrc, browserPid, nil);
                newTabId = tDesc.stringValue ?: @"";
            }
            if (newAsWinId.length == 0) {
                newAsWinId = bg_resolve_as_win_id_for_cg_wid_ext(spec, browserPid, newWid, @"", newTabId, YES);
            }
            if (newWid > 0 && newAsWinId.length > 0) bg_as_win_cache_set_wid(browserPid, newWid, newAsWinId);
            if (spec->is_chromium && newTabId.length > 0 && newAsWinId.length > 0) bg_as_win_cache_set_tab(browserPid, newTabId, newAsWinId);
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

        // Release per-browser open lock now that newWid/newAsWinId are resolved and tucked;
        // sibling profile opens can proceed immediately while this window finishes loading!
        bg_res_lock_release(&openLock);

        BOOL loaded = bg_wait_for_load(spec, browserPid, newWid, newAsWinId ?: @"", newTabId, timeout_ms);
        // Verify Dock-tucked position survived page load (Chrome sometimes adjusts frame on first paint)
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

        // Final z-order & focus verification before stopping the guard (closes paint-time raise/flash gap,
        // including when the frontmost app has wid == 0 such as Finder/loginwindow).
        bg_finalize_guarded_browser_op(prevFocus, browserPid, appName, newWid, newAsWinId, prevAsWinId, &guard);
        if (prevFocus.valid && browserPid > 0 && prevFocus.pid != browserPid) {
            uint32_t prevTopB = 0;
            bg_inspect_window_order(browserPid, prevFocus.wid, newWid, &prevTopB, NULL);
            bg_trailing_guard_start(
                prevFocus,
                (int32_t)browserPid,
                newWid,
                prevTopB,
                1,
                guard.beforeWidsArr,
                guard.beforeWidsCount,
                2500000
            );
        }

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
        if (spec && asWinId.length == 0 && pid > 0 && (wid > 0 || (spec->is_chromium && tabId.length > 0))) {
            asWinId = bg_resolve_as_win_id_for_cg_wid_ext(spec, pid, wid, title, tabId, NO) ?: @"";
        }

        // Per-(pid, tabId) lock striping so N different background tabs in the SAME Chrome window run concurrently
        // even when one caller omits wid (wid=0) and another passes wid=N.
        char navLockKey[256];
        if (tabId.length > 0) {
            snprintf(navLockKey, sizeof(navLockKey), "tab:%d:%s", (int)pid, [tabId UTF8String]);
        } else {
            snprintf(navLockKey, sizeof(navLockKey), "tab:%d:%u:active", (int)pid, wid);
        }
        BgResLock navLock = bg_res_lock_acquire(navLockKey);

        NSString *beforeActiveTabId = nil;
        BOOL targetIsNonActiveTab = NO;
        if (spec && tabId.length > 0 && asWinId.length > 0 && pid > 0) {
            beforeActiveTabId = bg_active_tab_id_for_window(spec, pid, asWinId);
            if (beforeActiveTabId.length > 0 && ![beforeActiveTabId isEqualToString:tabId]) {
                targetIsNonActiveTab = YES;
            }
        }
        NSSet<NSNumber *> *navBeforeWids = (pid > 0) ? bg_wids_for_pid((pid_t)pid) : nil;

        BgFocusSnap prev = bg_focus_snapshot();
        NSString *prevAsWinId = nil;
        if (!targetIsNonActiveTab && spec && pid > 0 && prev.valid && prev.pid == pid && prev.wid > 0 && prev.wid != wid) {
            prevAsWinId = bg_resolve_as_win_id_for_cg_wid(spec, pid, prev.wid, @"");
        }
        NSString *appName = spec ? [NSString stringWithUTF8String:spec->name] : @"";
        BgFocusGuard guard;
        int guarding = (prev.valid && pid > 0 && prev.wid != wid && !targetIsNonActiveTab);
        if (guarding) {
            bg_focus_guard_start(&guard, prev, pid, bundleId, navBeforeWids, wid);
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
                if (setErr && spec->is_chromium && tabId.length > 0 && bg_as_error_is_missing_target(setErr)) {
                    bg_as_win_cache_invalidate_tab(pid, tabId);
                    NSString *fresh = bg_resolve_as_win_id_for_tab_id(spec, pid, tabId, YES);
                    if (fresh.length > 0 && ![fresh isEqualToString:asWinId]) {
                        asWinId = fresh;
                        setSrc = [NSString stringWithFormat:@"tell application \"%@\" to set URL of tab id %@ of window id %@ to \"%@\"", bg_as_escape(appName), tabId, asWinId, bg_as_escape(url)];
                        setErr = nil;
                        (void)bg_run_applescript_for_pid(setSrc, pid, &setErr);
                    }
                }
                if (!setErr) {
                    bg_res_lock_release(&navLock);
                    BOOL loaded = bg_wait_for_load(spec, pid, wid, asWinId, tabId, timeout_ms);
                    if (guarding) {
                        bg_finalize_guarded_browser_op(prev, pid, appName, wid, asWinId, prevAsWinId, &guard);
                        bg_focus_guard_stop(&guard);
                    }
                    return buf_store_json(targetIsNonActiveTab ? @{
                        @"ok": @YES,
                        @"loaded": @(loaded),
                        @"method": @"apple_events_internal_url",
                        @"nonActiveTab": @YES,
                        @"afterActiveTabId": bg_active_tab_id_for_window(spec, pid, asWinId) ?: @"",
                        @"spawnedWid": @(bg_find_spawned_wid(navBeforeWids, pid)),
                    } : @{
                        @"ok": @YES,
                        @"loaded": @(loaded),
                        @"method": @"apple_events_internal_url",
                        @"nonActiveTab": @NO,
                    });
                }
            }
            NSString *js = [NSString stringWithFormat:@"window.location.assign(%@); 'ok'", bg_js_literal(url)];
            NSDictionary *r = bg_exec_tab_js(spec, pid, asWinId, tabId, js);
            if ([r[@"ok"] boolValue]) {
                bg_res_lock_release(&navLock);
                BOOL loaded = bg_wait_for_load(spec, pid, wid, asWinId, tabId, timeout_ms);
                if (guarding) {
                    bg_finalize_guarded_browser_op(prev, pid, appName, wid, asWinId, prevAsWinId, &guard);
                    bg_focus_guard_stop(&guard);
                }
                return buf_store_json(targetIsNonActiveTab ? @{
                    @"ok": @YES,
                    @"loaded": @(loaded),
                    @"method": @"apple_events_js",
                    @"nonActiveTab": @YES,
                    @"afterActiveTabId": bg_active_tab_id_for_window(spec, pid, asWinId) ?: @"",
                    @"spawnedWid": @(bg_find_spawned_wid(navBeforeWids, pid)),
                } : @{
                    @"ok": @YES,
                    @"loaded": @(loaded),
                    @"method": @"apple_events_js",
                    @"nonActiveTab": @NO,
                });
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
            if (setErr && spec->is_chromium && tabId.length > 0 && bg_as_error_is_missing_target(setErr)) {
                bg_as_win_cache_invalidate_tab(pid, tabId);
                NSString *fresh = bg_resolve_as_win_id_for_tab_id(spec, pid, tabId, YES);
                if (fresh.length > 0 && ![fresh isEqualToString:asWinId]) {
                    asWinId = fresh;
                    setSrc = [NSString stringWithFormat:@"tell application \"%@\" to set URL of tab id %@ of window id %@ to \"%@\"", bg_as_escape(appName), tabId, asWinId, bg_as_escape(url)];
                    setErr = nil;
                    (void)bg_run_applescript_for_pid(setSrc, pid, &setErr);
                }
            }
            if (!setErr) {
                if (!targetIsNonActiveTab) {
                    NSString *pushBack = [NSString stringWithFormat:
                        @"tell application \"%@\" to try\n  set n to count of windows\n  if n > 1 then set index of window id %@ to n\nend try",
                        bg_as_escape(appName), asWinId];
                    (void)bg_run_applescript_for_pid(pushBack, pid, nil);
                }
                bg_res_lock_release(&navLock);
                BOOL loaded = bg_wait_for_load(spec, pid, wid, asWinId, tabId, timeout_ms);
                if (guarding) {
                    bg_finalize_guarded_browser_op(prev, pid, appName, wid, asWinId, prevAsWinId, &guard);
                    bg_focus_guard_stop(&guard);
                }
                return buf_store_json(targetIsNonActiveTab ? @{
                    @"ok": @YES,
                    @"loaded": @(loaded),
                    @"method": @"apple_events_url",
                    @"nonActiveTab": @YES,
                    @"afterActiveTabId": bg_active_tab_id_for_window(spec, pid, asWinId) ?: @"",
                    @"spawnedWid": @(bg_find_spawned_wid(navBeforeWids, pid)),
                } : @{
                    @"ok": @YES,
                    @"loaded": @(loaded),
                    @"method": @"apple_events_url",
                    @"nonActiveTab": @NO,
                });
            }
            // If explicitly targeting a non-active tab and Apple Events failed, do NOT steal the user's active tab!
            if (targetIsNonActiveTab) {
                bg_res_lock_release(&navLock);
                return buf_store_json(@{ @"ok": @NO, @"error": setErr ?: @"Failed to navigate non-active tab" });
            }
            if (tabId.length > 0) {
                NSArray<NSDictionary *> *tabs = bg_as_list_browser_tabs(spec, pid, @{});
                for (NSDictionary *t in tabs) {
                    if ([t[@"windowId"] isEqualToString:asWinId] && [t[@"tabId"] isEqualToString:tabId] && ![t[@"active"] boolValue]) {
                        if (guarding) bg_focus_guard_stop(&guard);
                        bg_res_lock_release(&navLock);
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
                            if (spec && asWinId.length > 0) {
                                NSString *pushBack = [NSString stringWithFormat:
                                    @"tell application \"%@\" to try\n  set n to count of windows\n  if n > 1 then set index of window id %@ to n\nend try",
                                    bg_as_escape(appName), asWinId];
                                (void)bg_run_applescript_for_pid(pushBack, pid, nil);
                            }
                            bg_res_lock_release(&navLock);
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
        bg_res_lock_release(&navLock);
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

        if (spec && asWinId.length == 0 && pid > 0 && (wid > 0 || (spec->is_chromium && tabId.length > 0))) {
            asWinId = bg_resolve_as_win_id_for_cg_wid_ext(spec, pid, wid, title, tabId, NO) ?: @"";
        }

        // Per-(pid, tabId) lock striping for close so N different background tabs close concurrently
        // even when wid is omitted.
        char closeLockKey[256];
        if (tabId.length > 0) {
            snprintf(closeLockKey, sizeof(closeLockKey), "tab:%d:%s", (int)pid, [tabId UTF8String]);
        } else {
            snprintf(closeLockKey, sizeof(closeLockKey), "tab:%d:%u:active", (int)pid, wid);
        }
        BgResLock closeLock = bg_res_lock_acquire(closeLockKey);

        BOOL targetIsNonActiveTab = NO;
        if (spec && tabId.length > 0 && asWinId.length > 0 && pid > 0) {
            NSString *beforeActiveTabId = bg_active_tab_id_for_window(spec, pid, asWinId);
            if (beforeActiveTabId.length > 0 && ![beforeActiveTabId isEqualToString:tabId]) {
                targetIsNonActiveTab = YES;
            }
        }
        NSSet<NSNumber *> *closeBeforeWids = (pid > 0) ? bg_wids_for_pid((pid_t)pid) : nil;

        // Closing a non-active background tab does not raise its window or switch away from the user's active tab.
        BgFocusSnap prev = bg_focus_snapshot();
        BgFocusGuard guard;
        int guarding = (prev.valid && pid > 0 && prev.wid != wid && !targetIsNonActiveTab);
        if (guarding) {
            bg_focus_guard_start(&guard, prev, pid, bundleId, closeBeforeWids, 0);
        }

        NSString *closedMethod = nil;
        NSString *closeErr = nil;

        // Close specific tab
        if (tabId.length > 0 && spec && asWinId.length > 0) {
            NSString *appName = [NSString stringWithUTF8String:spec->name];
            NSString *src = spec->is_chromium
                ? [NSString stringWithFormat:@"tell application \"%@\" to close tab id %@ of window id %@", bg_as_escape(appName), tabId, asWinId]
                : [NSString stringWithFormat:@"tell application \"%@\" to close tab %@ of window id %@", bg_as_escape(appName), tabId, asWinId];
            (void)bg_run_applescript_for_pid(src, pid, &closeErr);
            if (closeErr && spec->is_chromium && bg_as_error_is_missing_target(closeErr)) {
                bg_as_win_cache_invalidate_tab(pid, tabId);
                NSString *fresh = bg_resolve_as_win_id_for_tab_id(spec, pid, tabId, YES);
                if (fresh.length > 0 && ![fresh isEqualToString:asWinId]) {
                    asWinId = fresh;
                    src = [NSString stringWithFormat:@"tell application \"%@\" to close tab id %@ of window id %@", bg_as_escape(appName), tabId, asWinId];
                    closeErr = nil;
                    (void)bg_run_applescript_for_pid(src, pid, &closeErr);
                }
            }
            if (!closeErr) {
                bg_as_win_cache_invalidate_tab(pid, tabId);
                closedMethod = @"apple_events_close_tab";
            }
        } else {
            // Close window via AppleScript
            if (spec && asWinId.length > 0) {
                NSString *appName = [NSString stringWithUTF8String:spec->name];
                NSString *src = [NSString stringWithFormat:@"tell application \"%@\" to close window id %@", bg_as_escape(appName), asWinId];
                (void)bg_run_applescript_for_pid(src, pid, &closeErr);
                if (!closeErr) {
                    if (wid > 0) bg_as_win_cache_invalidate_wid(pid, wid);
                    closedMethod = @"apple_events_close_window";
                }
            }
            // Fallback: Pure AXCloseButton
            if (!closedMethod && wid > 0 && pid > 0) {
                if (bgcua_sys_ax_close_window(wid, pid, title_ptr, title_len) != 0) {
                    closedMethod = @"ax_close_button";
                    closeErr = nil;
                }
            }
        }

        bg_res_lock_release(&closeLock);

        if (guarding) {
            // Wait briefly for asynchronous post-close window promotion so the guard catches and suppresses it
            if (closedMethod) usleep(120000);
            bg_focus_guard_stop(&guard);
        }

        if (closedMethod) {
            if (targetIsNonActiveTab) {
                return buf_store_json(@{
                    @"ok": @YES,
                    @"method": closedMethod,
                    @"nonActiveTab": @YES,
                    @"afterActiveTabId": bg_active_tab_id_for_window(spec, pid, asWinId) ?: @"",
                    @"spawnedWid": @(bg_find_spawned_wid(closeBeforeWids, pid)),
                });
            }
            return buf_store_json(@{ @"ok": @YES, @"method": closedMethod, @"nonActiveTab": @NO });
        }
        return buf_store_json(@{ @"ok": @NO, @"error": closeErr ?: @"Failed to close target window" });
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
        if (asWinId.length == 0 && pid > 0 && (wid > 0 || (spec->is_chromium && tabId.length > 0))) {
            asWinId = bg_resolve_as_win_id_for_cg_wid_ext(spec, pid, wid, title, tabId, NO) ?: @"";
        }
        if (max_chars < 1) max_chars = 20000;
        NSString *js = [NSString stringWithFormat:
            @"(() => {"
            @"  const SKIP = new Set(['SCRIPT','STYLE','NOSCRIPT','TEMPLATE','HEAD','META','LINK','TITLE']);"
            @"  const BLOCK = new Set(['ADDRESS','ARTICLE','ASIDE','BLOCKQUOTE','DD','DETAILS','DIALOG','DIV','DL','DT','FIELDSET','FIGCAPTION','FIGURE','FOOTER','FORM','H1','H2','H3','H4','H5','H6','HEADER','HGROUP','HR','LI','MAIN','NAV','OL','P','PRE','SECTION','TABLE','TBODY','TFOOT','THEAD','TR','UL']);"
            @"  const IGNORE_OVERLAY_ROLES = new Set(['banner','navigation','contentinfo','status','tooltip','menu','menubar']);"
            @"  const gcsFn = (typeof getComputedStyle === 'function') ? getComputedStyle : ((typeof window !== 'undefined' && window && typeof window.getComputedStyle === 'function') ? window.getComputedStyle : null);"
            @"  const styleOf = (el) => { try { return gcsFn ? gcsFn(el) : null; } catch (_) { return null; } };"
            @"  const isHidden = (el) => {"
            @"    if (el.hidden === true) return true;"
            @"    if ((el.tagName || '').toUpperCase() === 'DIALOG' && !(el.open === true || hasAttr(el, 'open'))) return true;"
            @"    const cs = styleOf(el);"
            @"    if (cs && (cs.display === 'none' || cs.visibility === 'hidden' || cs.visibility === 'collapse')) return true;"
            @"    return false;"
            @"  };"
            @"  const getAttr = (el, k) => (el && typeof el.getAttribute === 'function') ? (el.getAttribute(k) || '') : '';"
            @"  const hasAttr = (el, k) => (el && typeof el.hasAttribute === 'function') ? Boolean(el.hasAttribute(k)) : (el && el[k] === true);"
            @"  const isModalEl = (el) => {"
            @"    if (!el || el.nodeType !== 1 || isHidden(el)) return false;"
            @"    const tag = (el.tagName || '').toUpperCase();"
            @"    if (tag === 'DIALOG' && (el.open === true || hasAttr(el, 'open'))) return true;"
            @"    const role = getAttr(el, 'role').toLowerCase().trim();"
            @"    if (role === 'dialog' || role === 'alertdialog') return true;"
            @"    if (getAttr(el, 'aria-modal').toLowerCase().trim() === 'true') return true;"
            @"    if (tag === 'HEADER' || tag === 'NAV' || tag === 'FOOTER' || IGNORE_OVERLAY_ROLES.has(role)) return false;"
            @"    const cs = styleOf(el);"
            @"    const zNum = cs && cs.zIndex !== undefined && cs.zIndex !== 'auto' ? parseInt(String(cs.zIndex), 10) : NaN;"
            @"    if (cs && cs.position === 'fixed' && Number.isFinite(zNum) && zNum >= 100) {"
            @"      const hasFormCtrl = typeof el.querySelector === 'function' && Boolean(el.querySelector('input,button,form,select,textarea'));"
            @"      if (hasFormCtrl) return true;"
            @"    }"
            @"    return false;"
            @"  };"
            @"  const collectModals = (node, out, seenDocs, insideModal) => {"
            @"    if (!node || node.nodeType !== 1) return;"
            @"    const tag = (node.tagName || '').toUpperCase();"
            @"    if (SKIP.has(tag) || isHidden(node)) return;"
            @"    if (tag === 'IFRAME') return;"
            @"    if (!insideModal && isModalEl(node)) {"
            @"      out.push(node);"
            @"      return;"
            @"    }"
            @"    if (node.shadowRoot) {"
            @"      const sc = node.shadowRoot.childNodes || [];"
            @"      for (let i = 0; i < sc.length; i++) collectModals(sc[i], out, seenDocs, insideModal);"
            @"    } else {"
            @"      const ch = node.childNodes || [];"
            @"      for (let i = 0; i < ch.length; i++) collectModals(ch[i], out, seenDocs, insideModal);"
            @"    }"
            @"  };"
            @"  const maxC = %d;"
            @"  const limit = maxC + 512;"
            @"  let totalLen = 0;"
            @"  let shadowRootCount = 0;"
            @"  let iframeUsed = false;"
            @"  const seenDocs = new Set([document]);"
            @"  const modalSet = new Set();"
            @"  const makeWalkState = (budget) => ({ chunks: [], len: 0, budget });"
            @"  const nlInto = (st) => { if (st.chunks.length > 0 && st.chunks[st.chunks.length - 1] !== '\\n') { st.chunks.push('\\n'); st.len += 1; } };"
            @"  const formatChunks = (chunks) => chunks.join('').split('\\n').map(l => l.replace(/[ \\f\\r\\v]+/g, ' ').replace(/\\t+/g, '\\t').trim()).filter(Boolean).join('\\n');"
            @"  const walkInto = (node, inPre, st, skipModals) => {"
            @"    if (!node || st.len > st.budget) return;"
            @"    if (node.nodeType === 3) {"
            @"      const raw = node.nodeValue || '';"
            @"      if (!raw) return;"
            @"      if (inPre) { st.chunks.push(raw); st.len += raw.length; return; }"
            @"      const norm = raw.replace(/\\s+/g, ' ');"
            @"      if (norm.trim()) { st.chunks.push(norm); st.len += norm.length; }"
            @"      else if (st.chunks.length > 0 && st.chunks[st.chunks.length - 1] !== '\\n' && !/\\s$/.test(st.chunks[st.chunks.length - 1])) { st.chunks.push(' '); st.len += 1; }"
            @"      return;"
            @"    }"
            @"    if (node.nodeType === 11) {"
            @"      const fk = node.childNodes || [];"
            @"      for (let i = 0; i < fk.length && st.len <= st.budget; i++) walkInto(fk[i], inPre, st, skipModals);"
            @"      return;"
            @"    }"
            @"    if (node.nodeType !== 1) return;"
            @"    if (skipModals && modalSet.has(node)) return;"
            @"    const tag = (node.tagName || '').toUpperCase();"
            @"    if (SKIP.has(tag) || isHidden(node)) return;"
            @"    if (tag === 'BR') { nlInto(st); return; }"
            @"    if (tag === 'SLOT' && typeof node.assignedNodes === 'function') {"
            @"      const assigned = node.assignedNodes({flatten: true});"
            @"      const list = (assigned && assigned.length > 0) ? assigned : (node.childNodes || []);"
            @"      for (let i = 0; i < list.length && st.len <= st.budget; i++) walkInto(list[i], inPre, st, skipModals);"
            @"      return;"
            @"    }"
            @"    if (tag === 'IFRAME') {"
            @"      try {"
            @"        const idoc = node.contentDocument;"
            @"        if (idoc && !seenDocs.has(idoc) && idoc.body) {"
            @"          seenDocs.add(idoc);"
            @"          const beforeLen = st.chunks.length;"
            @"          nlInto(st);"
            @"          walkInto(idoc.body, false, st, false);"
            @"          nlInto(st);"
            @"          if (st.chunks.length > beforeLen + 2) iframeUsed = true;"
            @"        }"
            @"      } catch (_) {}"
            @"      return;"
            @"    }"
            @"    const isBlk = BLOCK.has(tag);"
            @"    const isCell = (tag === 'TD' || tag === 'TH');"
            @"    if (isBlk) nlInto(st);"
            @"    if (node.shadowRoot) {"
            @"      shadowRootCount++;"
            @"      const sc = node.shadowRoot.childNodes || [];"
            @"      for (let i = 0; i < sc.length && st.len <= st.budget; i++) walkInto(sc[i], inPre || tag === 'PRE', st, skipModals);"
            @"    } else {"
            @"      const ch = node.childNodes || [];"
            @"      for (let i = 0; i < ch.length && st.len <= st.budget; i++) walkInto(ch[i], inPre || tag === 'PRE', st, skipModals);"
            @"    }"
            @"    if (isCell) { st.chunks.push('\\t'); st.len += 1; }"
            @"    else if (isBlk) nlInto(st);"
            @"  };"
            @"  const root = document.body || document.documentElement;"
            @"  const modalEls = [];"
            @"  const modalBlocks = [];"
            @"  if (root) {"
            @"    collectModals(root, modalEls, seenDocs, false);"
            @"    for (let i = 0; i < modalEls.length; i++) {"
            @"      const mEl = modalEls[i];"
            @"      const mSt = makeWalkState(Math.max(512, limit));"
            @"      walkInto(mEl, false, mSt, false);"
            @"      const mText = formatChunks(mSt.chunks);"
            @"      if (mText) {"
            @"        modalSet.add(mEl);"
            @"        modalBlocks.push('[ACTIVE MODAL]\\n' + mText + '\\n[END ACTIVE MODAL]');"
            @"      }"
            @"    }"
            @"  }"
            @"  let raw = '';"
            @"  if (root) {"
            @"    const bodySt = makeWalkState(limit);"
            @"    walkInto(root, false, bodySt, true);"
            @"    totalLen = bodySt.len;"
            @"    if (shadowRootCount === 0 && !iframeUsed && modalBlocks.length === 0) {"
            @"      raw = (document.body ? document.body.innerText : '') || '';"
            @"    } else {"
            @"      const bodyText = formatChunks(bodySt.chunks);"
            @"      if (modalBlocks.length > 0) {"
            @"        raw = modalBlocks.join('\\n\\n') + (bodyText ? '\\n\\n' + bodyText : '');"
            @"      } else {"
            @"        raw = bodyText;"
            @"      }"
            @"    }"
            @"  }"
            @"  const trunc = raw.length > maxC;"
            @"  return JSON.stringify({ok: true, text: trunc ? raw.slice(0, maxC) : raw, truncated: trunc, hasShadowDom: shadowRootCount > 0, shadowRootCount, hasActiveModal: modalBlocks.length > 0, activeModalCount: modalBlocks.length, title: document.title || '', url: location.href});"
            @"})()", max_chars];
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
    const uint8_t *key_ptr, size_t key_len
) {
    @autoreleasepool {
        NSString *bundleId = nsstr_from_slice(bundle_ptr, bundle_len);
        NSString *title = nsstr_from_slice(title_ptr, title_len);
        NSString *asWinId = nsstr_from_slice(as_win_ptr, as_win_len);
        NSString *tabId = nsstr_from_slice(tab_id_ptr, tab_id_len);
        const BgBrowserSpec *spec = bg_spec_for_bundle(bundleId);
        if (!spec) return buf_store_json(@{ @"ok": @NO, @"error": @"Not a scriptable browser" });
        if (asWinId.length == 0 && pid > 0 && (wid > 0 || (spec->is_chromium && tabId.length > 0))) {
            asWinId = bg_resolve_as_win_id_for_cg_wid_ext(spec, pid, wid, title, tabId, NO) ?: @"";
        }
        NSString *op = nsstr_from_slice(op_ptr, op_len);
        NSString *role = nsstr_from_slice(role_ptr, role_len);
        NSString *text = nsstr_from_slice(text_ptr, text_len);
        NSString *exact = nsstr_from_slice(exact_ptr, exact_len);
        NSString *val = nsstr_from_slice(val_ptr, val_len);
        NSString *keyName = nsstr_from_slice(key_ptr, key_len);

        NSString *js = [NSString stringWithFormat:
            @"(() => {"
            @"  const norm = (s) => (s || '').replace(/\\s+/g, ' ').trim().toLowerCase();"
            @"  const op = %@, wantRole = %@.toLowerCase(), wantText = norm(%@), wantExact = norm(%@), nth = %d, val = %@, vx = %f, vy = %f, dx = %d, dy = %d, keyName = %@;"
            @"  const SKIP_TAGS = new Set(['SCRIPT', 'STYLE', 'NOSCRIPT', 'TEMPLATE']);"
            @"  const NON_EDITABLE = new Set(['hidden','button','submit','reset','image','checkbox','radio','file','color','range']);"
            @"  const INTERACTIVE_ROLES = new Set(['button', 'link', 'tab', 'menuitem', 'menuitemcheckbox', 'menuitemradio', 'option', 'checkbox', 'radio', 'switch', 'textbox', 'searchbox', 'combobox', 'treeitem']);"
            @"  const NON_INTERACTIVE_ROLES = new Set(['dialog', 'alertdialog', 'main', 'region', 'navigation', 'banner', 'contentinfo', 'complementary', 'document', 'presentation', 'none', 'group', 'list', 'listitem', 'row', 'grid', 'table']);"
            @"  const INTERACTIVE_TAGS = new Set(['a', 'button', 'input', 'textarea', 'select', 'summary', 'option']);"
            @"  const PROMOTE_ROLES = new Set(['button', 'link', 'tab', 'menuitem', 'menuitemcheckbox', 'menuitemradio', 'option', 'checkbox', 'radio', 'switch']);"
            @"  const PROMOTE_TAGS = new Set(['a', 'button', 'label', 'summary', 'option']);"
            @"  const roleOf = (el) => {"
            @"    const r = (el.getAttribute && (el.getAttribute('role') || '')).toLowerCase().trim();"
            @"    if (r) return 'ax' + r;"
            @"    const tag = (el.tagName || '').toLowerCase();"
            @"    if (tag === 'button') return 'axbutton';"
            @"    if (tag === 'a') return 'axlink';"
            @"    if (tag === 'textarea') return 'axtextarea';"
            @"    if (tag === 'input') {"
            @"      const t = ((el.getAttribute && el.getAttribute('type')) || el.type || 'text').toLowerCase();"
            @"      if (t === 'checkbox') return 'axcheckbox';"
            @"      if (t === 'radio') return 'axradiobutton';"
            @"      if (t === 'submit' || t === 'button' || t === 'reset' || t === 'image') return 'axbutton';"
            @"      return 'axtextfield';"
            @"    }"
            @"    if (tag === 'select') return 'axpopupbutton';"
            @"    return 'ax' + tag;"
            @"  };"
            @"  const isEl = (el) => Boolean(el && el.tagName && (el.nodeType === undefined || el.nodeType === 1));"
            @"  const parentDeep = (node) => {"
            @"    if (!node) return null;"
            @"    if (node.parentElement) return node.parentElement;"
            @"    const root = typeof node.getRootNode === 'function' ? node.getRootNode() : null;"
            @"    return (root && root.host) ? root.host : null;"
            @"  };"
            @"  const rootOf = (el) => (el && typeof el.getRootNode === 'function' ? el.getRootNode() : document) || document;"
            @"  const byIdIn = (root, id) => {"
            @"    if (!id) return null;"
            @"    if (root && root.getElementById) { const f = root.getElementById(id); if (f) return f; }"
            @"    if (root && root.querySelectorAll) {"
            @"      for (const n of root.querySelectorAll('[id]')) {"
            @"        if (n.id === id || (n.getAttribute && n.getAttribute('id') === id)) return n;"
            @"      }"
            @"    }"
            @"    if (root !== document && document.getElementById) return document.getElementById(id);"
            @"    return null;"
            @"  };"
            @"  const isVisible = (el) => {"
            @"    if (!isEl(el)) return false;"
            @"    if (el.tagName === 'OPTION') return true;"
            @"    const cs = window.getComputedStyle ? window.getComputedStyle(el) : null;"
            @"    if (cs && (cs.display === 'none' || cs.visibility === 'hidden' || cs.visibility === 'collapse')) return false;"
            @"    if (typeof el.getBoundingClientRect === 'function') {"
            @"      const r = el.getBoundingClientRect();"
            @"      if (!r || r.width <= 0 || r.height <= 0) return false;"
            @"    }"
            @"    return true;"
            @"  };"
            @"  const isContentEditableEl = (el) => {"
            @"    if (!el) return false;"
            @"    if (el.isContentEditable === true) return true;"
            @"    const ce = el.getAttribute ? el.getAttribute('contenteditable') : null;"
            @"    if (ce === null || ce === undefined) return false;"
            @"    const low = String(ce).toLowerCase();"
            @"    return low === '' || low === 'true' || low === 'plaintext-only';"
            @"  };"
            @"  const isEditable = (el) => {"
            @"    if (!isEl(el) || el.disabled) return false;"
            @"    const tag = (el.tagName || '').toLowerCase();"
            @"    if (tag === 'textarea') return true;"
            @"    if (tag === 'input') {"
            @"      const t = ((el.getAttribute && el.getAttribute('type')) || el.type || 'text').toLowerCase();"
            @"      return !NON_EDITABLE.has(t);"
            @"    }"
            @"    if (isContentEditableEl(el)) return true;"
            @"    const r = (el.getAttribute && (el.getAttribute('role') || '')).toLowerCase().trim();"
            @"    return r === 'textbox' || r === 'searchbox' || r === 'combobox';"
            @"  };"
            @"  const isInteractive = (el) => {"
            @"    if (!isEl(el)) return false;"
            @"    const tag = (el.tagName || '').toLowerCase();"
            @"    if (INTERACTIVE_TAGS.has(tag)) return true;"
            @"    const r = (el.getAttribute && (el.getAttribute('role') || '')).toLowerCase().trim();"
            @"    if (r && INTERACTIVE_ROLES.has(r)) return true;"
            @"    if (isContentEditableEl(el)) return true;"
            @"    if (typeof el.onclick === 'function' || (el.hasAttribute && el.hasAttribute('onclick'))) return true;"
            @"    if (!r || !NON_INTERACTIVE_ROLES.has(r)) {"
            @"      const ti = el.getAttribute && el.getAttribute('tabindex');"
            @"      if (ti !== null && ti !== '' && ti !== '-1') return true;"
            @"    }"
            @"    if (tag.includes('-')) {"
            @"      if (el.shadowRoot && el.shadowRoot.querySelector('button,a,input,textarea,select,[role=\"button\"],[role=\"link\"],[role=\"tab\"],[role=\"menuitem\"],[role=\"option\"],[role=\"checkbox\"],[role=\"radio\"],[role=\"switch\"]')) return true;"
            @"      const cs = window.getComputedStyle ? window.getComputedStyle(el) : null;"
            @"      if (cs && cs.cursor === 'pointer') return true;"
            @"    }"
            @"    return false;"
            @"  };"
            @"  const slotTextOf = (el) => {"
            @"    if (!el) return '';"
            @"    if (el.tagName === 'SLOT' && typeof el.assignedNodes === 'function') {"
            @"      return el.assignedNodes({flatten: true}).map(n => (n.textContent || '').trim()).filter(Boolean).join(' ');"
            @"    }"
            @"    const slots = el.querySelectorAll ? el.querySelectorAll('slot') : [];"
            @"    if (!slots || !slots.length) return '';"
            @"    const parts = [];"
            @"    for (let i = 0; i < slots.length; i++) {"
            @"      const s = slots[i];"
            @"      if (typeof s.assignedNodes === 'function') {"
            @"        const t = s.assignedNodes({flatten: true}).map(n => (n.textContent || '').trim()).filter(Boolean).join(' ');"
            @"        if (t) parts.push(t);"
            @"      }"
            @"    }"
            @"    return parts.join(' ');"
            @"  };"
            @"  const textOf = (el) => {"
            @"    if (!el) return '';"
            @"    if (typeof el.innerText === 'string' && el.innerText.trim().length > 0) {"
            @"      return el.innerText.replace(/\\s+/g, ' ').trim();"
            @"    }"
            @"    const tc = (el.textContent || '').replace(/\\s+/g, ' ').trim();"
            @"    const st = slotTextOf(el).replace(/\\s+/g, ' ').trim();"
            @"    if (tc && st && !tc.includes(st)) return (tc + ' ' + st).trim();"
            @"    return tc || st;"
            @"  };"
            @"  const labelOf = (el) => {"
            @"    const parts = [];"
            @"    const add = (s) => { if (typeof s === 'string') { const t = s.replace(/\\s+/g, ' ').trim(); if (t) parts.push(t); } };"
            @"    if (el.getAttribute) { add(el.getAttribute('aria-label')); add(el.getAttribute('placeholder')); add(el.getAttribute('title')); add(el.getAttribute('alt')); }"
            @"    add(textOf(el));"
            @"    if (el.tagName === 'INPUT' || el.tagName === 'TEXTAREA' || el.tagName === 'SELECT') { add(typeof el.value === 'string' ? el.value : ''); }"
            @"    return parts.join(' ').trim();"
            @"  };"
            @"  const collectAll = (root, out, seen) => {"
            @"    if (!root || seen.has(root)) return;"
            @"    seen.add(root);"
            @"    const hasKids = Boolean(root.children && root.children.length);"
            @"    const kids = hasKids ? root.children : (root.body ? [root.body] : (root.querySelectorAll ? root.querySelectorAll('*') : []));"
            @"    for (const el of kids) {"
            @"      if (!el || SKIP_TAGS.has(el.tagName)) continue;"
            @"      out.push(el);"
            @"      if (el.shadowRoot) collectAll(el.shadowRoot, out, seen);"
            @"      if (hasKids || root.body) collectAll(el, out, seen);"
            @"    }"
            @"  };"
            @"  const getAllElements = () => { const out = []; collectAll(document, out, new Set()); return out; };"
            @"  const isCandidate = (el) => {"
            @"    if (!el || !el.tagName) return false;"
            @"    if (el.shadowRoot) return true;"
            @"    const tag = el.tagName.toLowerCase();"
            @"    if (tag === 'a' || tag === 'button' || tag === 'input' || tag === 'textarea' || tag === 'select' || tag === 'h1' || tag === 'h2' || tag === 'h3' || tag === 'div' || tag === 'span' || tag === 'p' || tag === 'li' || tag === 'td' || tag === 'th' || tag === 'label') return true;"
            @"    return !!(el.getAttribute && (el.getAttribute('role') !== null || el.getAttribute('tabindex') !== null || el.getAttribute('contenteditable') !== null));"
            @"  };"
            @"  const countEditableInShadow = (sr) => {"
            @"    const sAll = []; collectAll(sr, sAll, new Set());"
            @"    let c = 0; for (const s of sAll) { if (isEditable(s)) c++; } return c;"
            @"  };"
            @"  const countEditableDesc = (el) => {"
            @"    let c = 0;"
            @"    const seen = new Set();"
            @"    const list = [];"
            @"    if (el.shadowRoot) collectAll(el.shadowRoot, list, seen);"
            @"    if (el.querySelectorAll) {"
            @"      for (const ch of el.querySelectorAll('*')) {"
            @"        list.push(ch);"
            @"        if (ch.shadowRoot) collectAll(ch.shadowRoot, list, seen);"
            @"      }"
            @"    }"
            @"    const counted = new Set();"
            @"    for (const d of list) { if (isEditable(d) && !counted.has(d)) { counted.add(d); c++; } }"
            @"    return c;"
            @"  };"
            @"  const singleHostOf = (el) => {"
            @"    const r = rootOf(el);"
            @"    return (r && r !== document && r.host && countEditableInShadow(r) === 1) ? r.host : null;"
            @"  };"
            @"  const associatedLabelTexts = (el) => {"
            @"    const parts = [];"
            @"    const push = (t) => { const s = (t || '').trim(); if (s) parts.push(s); };"
            @"    if (el.labels) { for (const l of el.labels) push(textOf(l)); }"
            @"    const eid = el.id || (el.getAttribute && el.getAttribute('id')) || '';"
            @"    if (eid) {"
            @"      const roots = [rootOf(el)];"
            @"      if (roots[0] !== document) roots.push(document);"
            @"      for (const r of roots) {"
            @"        if (!r || !r.querySelectorAll) continue;"
            @"        for (const l of r.querySelectorAll('label')) {"
            @"          const lf = (l.htmlFor || (l.getAttribute && l.getAttribute('for')) || '').trim();"
            @"          if (lf === eid) push(textOf(l));"
            @"        }"
            @"      }"
            @"    }"
            @"    if (el.closest) { const enc = el.closest('label'); if (enc) push(textOf(enc)); }"
            @"    else {"
            @"      let p = el.parentElement;"
            @"      while (p) { if ((p.tagName || '').toLowerCase() === 'label') { push(textOf(p)); break; } p = p.parentElement; }"
            @"    }"
            @"    const lby = (el.getAttribute && el.getAttribute('aria-labelledby')) || '';"
            @"    if (lby) {"
            @"      const r = rootOf(el);"
            @"      for (const id of lby.trim().split(/\\s+/)) { const ref = byIdIn(r, id); if (ref) push(textOf(ref)); }"
            @"    }"
            @"    return parts;"
            @"  };"
            @"  const ownAttrsOf = (el) => {"
            @"    const parts = [];"
            @"    const push = (t) => { const s = (t || '').trim(); if (s) parts.push(s); };"
            @"    if (el.getAttribute) {"
            @"      push(el.getAttribute('aria-label'));"
            @"      push(el.getAttribute('placeholder'));"
            @"      push(el.getAttribute('name'));"
            @"      push(el.getAttribute('id'));"
            @"      push(el.getAttribute('label'));"
            @"    }"
            @"    for (const t of associatedLabelTexts(el)) push(t);"
            @"    return parts;"
            @"  };"
            @"  const fillLabelOf = (el) => {"
            @"    const parts = ownAttrsOf(el);"
            @"    const host = singleHostOf(el);"
            @"    if (host) { for (const t of ownAttrsOf(host)) parts.push(t); }"
            @"    const txt = textOf(el);"
            @"    if (txt) parts.push(txt);"
            @"    if (el.value !== undefined && el.value !== null && String(el.value).trim()) parts.push(String(el.value).trim());"
            @"    return parts.join(' ').trim();"
            @"  };"
            @"  const matchesFillQuery = (el, roleFilter) => {"
            @"    if (roleFilter) {"
            @"      const er = roleOf(el);"
            @"      if (!er.includes(roleFilter.replace(/^ax/, ''))) return false;"
            @"    }"
            @"    const lbl = norm(fillLabelOf(el));"
            @"    if (wantExact) {"
            @"      const aria = norm((el.getAttribute && el.getAttribute('aria-label')) || '');"
            @"      const inner = norm(textOf(el));"
            @"      const assoc = associatedLabelTexts(el).map(t => norm(t));"
            @"      const host = singleHostOf(el);"
            @"      const hostAria = host ? norm((host.getAttribute && host.getAttribute('aria-label')) || '') : '';"
            @"      const hostLbl = host ? norm((host.getAttribute && host.getAttribute('label')) || '') : '';"
            @"      const hostAssoc = host ? associatedLabelTexts(host).map(t => norm(t)) : [];"
            @"      if (lbl !== wantExact && aria !== wantExact && inner !== wantExact && !assoc.includes(wantExact) && hostAria !== wantExact && hostLbl !== wantExact && !hostAssoc.includes(wantExact)) return false;"
            @"    }"
            @"    if (wantText) {"
            @"      const parts = wantText.includes('|') ? wantText.split('|').map(p => p.trim()).filter(Boolean) : [];"
            @"      const hit = lbl.includes(wantText) || (parts.length > 1 && parts.some(p => lbl.includes(p)));"
            @"      if (!hit) return false;"
            @"    }"
            @"    return true;"
            @"  };"
            @"  const resolveEditable = (el, seen) => {"
            @"    if (!el || !el.tagName) return null;"
            @"    if (!seen) seen = new Set();"
            @"    if (seen.has(el)) return null;"
            @"    seen.add(el);"
            @"    if (isEditable(el)) return el;"
            @"    const tag = el.tagName.toLowerCase();"
            @"    if (tag === 'label') {"
            @"      if (el.control) { const c = resolveEditable(el.control, seen); if (c) return c; }"
            @"      const forId = (el.htmlFor || (el.getAttribute && el.getAttribute('for')) || '').trim();"
            @"      if (forId) { const ref = byIdIn(rootOf(el), forId); if (ref) { const c = resolveEditable(ref, seen); if (c) return c; } }"
            @"    }"
            @"    if (el.shadowRoot) {"
            @"      const sAll = []; collectAll(el.shadowRoot, sAll, new Set());"
            @"      for (const s of sAll) { if (isEditable(s)) return s; }"
            @"    }"
            @"    if (el.querySelectorAll) {"
            @"      const desc = [];"
            @"      for (const child of el.querySelectorAll('*')) {"
            @"        desc.push(child);"
            @"        if (child.shadowRoot) collectAll(child.shadowRoot, desc, new Set());"
            @"      }"
            @"      for (const d of desc) { if (isEditable(d)) return d; }"
            @"    }"
            @"    return null;"
            @"  };"
            @"  const collectNodes = (root, depth, out) => {"
            @"    if (!root) return;"
            @"    const ch = root.children || [];"
            @"    for (let i = 0; i < ch.length; i++) {"
            @"      const el = ch[i];"
            @"      if (!el || SKIP_TAGS.has(el.tagName)) continue;"
            @"      const cs = window.getComputedStyle ? window.getComputedStyle(el) : null;"
            @"      if (cs && cs.display === 'none') continue;"
            @"      out.push({el, depth, order: out.length});"
            @"      if (el.shadowRoot) collectNodes(el.shadowRoot, depth + 1, out);"
            @"      collectNodes(el, depth + 1, out);"
            @"    }"
            @"  };"
            @"  const isPromotable = (el) => {"
            @"    if (!isEl(el)) return false;"
            @"    const tag = (el.tagName || '').toLowerCase();"
            @"    if (PROMOTE_TAGS.has(tag)) return true;"
            @"    const r = (el.getAttribute && (el.getAttribute('role') || '')).toLowerCase().trim();"
            @"    return Boolean(r && PROMOTE_ROLES.has(r));"
            @"  };"
            @"  const promoteToInteractive = (el) => {"
            @"    if (!el || isInteractive(el)) return el;"
            @"    let cur = parentDeep(el);"
            @"    let hops = 0;"
            @"    while (cur && hops < 8) {"
            @"      if (isPromotable(cur)) return cur;"
            @"      cur = parentDeep(cur);"
            @"      hops++;"
            @"    }"
            @"    return el;"
            @"  };"
            @"  const unwrapShadowInteractive = (el) => {"
            @"    let cur = el;"
            @"    for (let d = 0; d < 4 && cur && cur.shadowRoot; d++) {"
            @"      const tag = (cur.tagName || '').toLowerCase();"
            @"      if (!tag.includes('-')) break;"
            @"      const inner = Array.from(cur.shadowRoot.querySelectorAll('button,a,input,textarea,select,[role=\"button\"],[role=\"link\"],[role=\"tab\"],[role=\"menuitem\"],[role=\"option\"],[role=\"checkbox\"],[role=\"radio\"],[role=\"switch\"]')).filter(isVisible);"
            @"      if (inner.length === 1) cur = inner[0];"
            @"      else break;"
            @"    }"
            @"    return cur;"
            @"  };"
            @"  const deepElementFromPoint = (x, y) => {"
            @"    let el = document.elementFromPoint ? document.elementFromPoint(x, y) : null;"
            @"    const seen = new Set();"
            @"    while (el && el.shadowRoot && !seen.has(el)) {"
            @"      seen.add(el);"
            @"      const inner = typeof el.shadowRoot.elementFromPoint === 'function' ? el.shadowRoot.elementFromPoint(x, y) : null;"
            @"      if (!inner || inner === el) break;"
            @"      el = inner;"
            @"    }"
            @"    return el;"
            @"  };"
            @"  const fireClick = (el, px, py) => {"
            @"    const r = typeof el.getBoundingClientRect === 'function' ? el.getBoundingClientRect() : null;"
            @"    const cx = Number.isFinite(px) ? px : (r ? r.left + r.width / 2 : 0);"
            @"    const cy = Number.isFinite(py) ? py : (r ? r.top + r.height / 2 : 0);"
            @"    const common = {bubbles: true, cancelable: true, composed: true, view: window, clientX: cx, clientY: cy, button: 0, buttons: 1};"
            @"    if (typeof PointerEvent === 'function') {"
            @"      el.dispatchEvent(new PointerEvent('pointerdown', Object.assign({pointerId: 1, pointerType: 'mouse', isPrimary: true}, common)));"
            @"    }"
            @"    if (typeof MouseEvent === 'function') el.dispatchEvent(new MouseEvent('mousedown', common));"
            @"    if (typeof el.focus === 'function') { try { el.focus({preventScroll: true}); } catch (_) { el.focus(); } }"
            @"    const upCommon = Object.assign({}, common, {buttons: 0});"
            @"    if (typeof PointerEvent === 'function') {"
            @"      el.dispatchEvent(new PointerEvent('pointerup', Object.assign({pointerId: 1, pointerType: 'mouse', isPrimary: true}, upCommon)));"
            @"    }"
            @"    if (typeof MouseEvent === 'function') el.dispatchEvent(new MouseEvent('mouseup', upCommon));"
            @"    if (typeof el.click === 'function') el.click();"
            @"    else if (typeof MouseEvent === 'function') el.dispatchEvent(new MouseEvent('click', upCommon));"
            @"  };"
            @"  const findTarget = () => {"
            @"    const parts = wantText.includes('|') ? wantText.split('|').map(p => p.trim()).filter(Boolean) : [];"
            @"    const wantRoleNorm = wantRole.replace(/^ax/, '');"
            @"    const all = [];"
            @"    collectNodes(document.body || document.documentElement, 0, all);"
            @"    const cands = [];"
            @"    for (let i = 0; i < all.length; i++) {"
            @"      const item = all[i];"
            @"      const el = item.el;"
            @"      if (!isVisible(el)) continue;"
            @"      if (wantRoleNorm) { const er = roleOf(el); if (!er.includes(wantRoleNorm)) continue; }"
            @"      const txt = norm(textOf(el));"
            @"      const aria = norm(el.getAttribute ? el.getAttribute('aria-label') : '');"
            @"      const lbl = norm(labelOf(el));"
            @"      if (wantExact) { const valNorm = norm(typeof el.value === 'string' ? el.value : ''); if (lbl !== wantExact && aria !== wantExact && txt !== wantExact && valNorm !== wantExact) continue; }"
            @"      if (wantText) { const hit = lbl.includes(wantText) || (parts.length > 1 && parts.some(p => lbl.includes(p))); if (!hit) continue; }"
            @"      const interactive = isInteractive(el);"
            @"      const editable = isEditable(el);"
            @"      const exactHit = Boolean((wantExact && (txt === wantExact || aria === wantExact || lbl === wantExact)) || (wantText && (txt === wantText || aria === wantText || lbl === wantText)));"
            @"      cands.push({el, depth: item.depth, order: item.order, lbl, interactive, editable, exactHit});"
            @"    }"
            @"    if (cands.length === 0) return null;"
            @"    const matchSet = new Set(cands.map(c => c.el));"
            @"    const hasMatchDesc = new Set();"
            @"    const hasInterDesc = new Set();"
            @"    const hasEditDesc = new Set();"
            @"    for (let i = 0; i < cands.length; i++) {"
            @"      const c = cands[i];"
            @"      let p = parentDeep(c.el);"
            @"      while (p) {"
            @"        if (matchSet.has(p)) {"
            @"          hasMatchDesc.add(p);"
            @"          if (c.interactive) hasInterDesc.add(p);"
            @"          if (c.editable) hasEditDesc.add(p);"
            @"        }"
            @"        p = parentDeep(p);"
            @"      }"
            @"    }"
            @"    const tierOf = (c) => {"
            @"      if (c.interactive && !hasInterDesc.has(c.el)) return 0;"
            @"      if (!c.interactive && !hasMatchDesc.has(c.el)) return 1;"
            @"      if (c.interactive && hasInterDesc.has(c.el)) return 2;"
            @"      return 3;"
            @"    };"
            @"    const hasQuery = Boolean(wantText || wantExact);"
            @"    cands.sort((a, b) => {"
            @"      const ta = tierOf(a), tb = tierOf(b);"
            @"      if (ta !== tb) return ta - tb;"
            @"      if (hasQuery) {"
            @"        if (a.exactHit !== b.exactHit) return a.exactHit ? -1 : 1;"
            @"        if (a.lbl.length !== b.lbl.length) return a.lbl.length - b.lbl.length;"
            @"        if (a.depth !== b.depth) return b.depth - a.depth;"
            @"      }"
            @"      return a.order - b.order;"
            @"    });"
            @"    const idx = nth >= 0 ? nth : 0;"
            @"    return idx < cands.length ? cands[idx].el : null;"
            @"  };"
            @"  const findFillTarget = () => {"
            @"    const all = getAllElements().filter(isCandidate);"
            @"    const passes = ["
            @"      (el) => isEditable(el),"
            @"      (el) => el.tagName.toLowerCase() === 'label',"
            @"      (el) => !!el.shadowRoot && countEditableInShadow(el.shadowRoot) === 1,"
            @"      (el) => !!el.shadowRoot,"
            @"      (el) => countEditableDesc(el) === 1,"
            @"      () => true"
            @"    ];"
            @"    let anyMatched = false;"
            @"    for (const pred of passes) {"
            @"      const seen = new Set();"
            @"      const hits = [];"
            @"      for (const el of all) {"
            @"        if (!pred(el)) continue;"
            @"        if (wantRole) {"
            @"          const rw = wantRole.replace(/^ax/, '');"
            @"          const er = roleOf(el);"
            @"          const res = er.includes(rw) ? el : resolveEditable(el);"
            @"          if (!er.includes(rw) && !(res && roleOf(res).includes(rw))) continue;"
            @"        }"
            @"        if (!matchesFillQuery(el, '')) continue;"
            @"        anyMatched = true;"
            @"        const target = resolveEditable(el);"
            @"        if (!target || seen.has(target)) continue;"
            @"        seen.add(target);"
            @"        hits.push(target);"
            @"      }"
            @"      if (hits.length > 0) return { target: hits[nth >= 0 ? nth : 0] || null, anyMatched: true };"
            @"    }"
            @"    return { target: null, anyMatched };"
            @"  };"
            @"  const resolveNavigableUrl = (raw) => {"
            @"    if (typeof raw !== 'string') return null;"
            @"    const trimmed = raw.trim();"
            @"    if (!trimmed || trimmed === '#' || trimmed.startsWith('#')) return null;"
            @"    const low = trimmed.toLowerCase();"
            @"    if (low.startsWith('javascript:') || low.startsWith('data:') || low.startsWith('vbscript:') || low.startsWith('mailto:') || low.startsWith('tel:')) return null;"
            @"    try {"
            @"      const base = (typeof location !== 'undefined' && location && location.href) ? location.href : undefined;"
            @"      const u = base ? new URL(trimmed, base) : new URL(trimmed);"
            @"      if (u.protocol !== 'http:' && u.protocol !== 'https:') return null;"
            @"      return u.href;"
            @"    } catch (_) { return null; }"
            @"  };"
            @"  const findClosestAnchor = (node) => {"
            @"    let cur = node;"
            @"    while (cur) {"
            @"      if ((cur.tagName || '').toLowerCase() === 'a') return cur;"
            @"      if (cur.parentElement) cur = cur.parentElement;"
            @"      else if (cur.getRootNode && cur.getRootNode().host) cur = cur.getRootNode().host;"
            @"      else cur = null;"
            @"    }"
            @"    return null;"
            @"  };"
            @"  const clickWithPopupCapture = (el, shouldScroll, px, py) => {"
            @"    const anchor = findClosestAnchor(el);"
            @"    const baseEl = document.querySelector ? document.querySelector('base[target]') : null;"
            @"    const baseTarget = (baseEl && baseEl.getAttribute && baseEl.getAttribute('target')) || '';"
            @"    const anchorTarget = anchor ? (((anchor.getAttribute && anchor.getAttribute('target')) || anchor.target || baseTarget || '').toLowerCase()) : '';"
            @"    const rawHref = anchor ? ((anchor.getAttribute && anchor.getAttribute('href') !== null && anchor.getAttribute('href') !== undefined) ? anchor.getAttribute('href') : (!anchor.getAttribute ? (anchor.href || '') : '')) : '';"
            @"    const blankUrl = (anchor && anchorTarget === '_blank') ? resolveNavigableUrl(rawHref) : null;"
            @"    let openedPopupUrl = null;"
            @"    let customPrevented = false;"
            @"    const origOpen = window.open;"
            @"    let hookedOpen = false;"
            @"    const prevListener = (ev) => {"
            @"      if (ev && ev.defaultPrevented) customPrevented = true;"
            @"      if (ev && ev.preventDefault) ev.preventDefault();"
            @"    };"
            @"    try {"
            @"      try {"
            @"        window.open = function(u) {"
            @"          const rv = resolveNavigableUrl(u);"
            @"          if (rv && !openedPopupUrl) openedPopupUrl = rv;"
            @"          let locHref = rv || '';"
            @"          return {"
            @"            closed: false, opener: null, focus() {}, blur() {}, close() { this.closed = true; },"
            @"            location: { get href() { return locHref; }, set href(v) { locHref = v; const r2 = resolveNavigableUrl(v); if (r2 && !openedPopupUrl) openedPopupUrl = r2; } }"
            @"          };"
            @"        };"
            @"        hookedOpen = true;"
            @"      } catch (_) {}"
            @"      if (anchor && blankUrl && anchor.addEventListener) anchor.addEventListener('click', prevListener);"
            @"      if (shouldScroll && typeof el.scrollIntoView === 'function') el.scrollIntoView({block: 'center'});"
            @"      fireClick(el, px, py);"
            @"    } finally {"
            @"      if (anchor && blankUrl && anchor.removeEventListener) anchor.removeEventListener('click', prevListener);"
            @"      if (hookedOpen) { try { window.open = origOpen; } catch (_) {} }"
            @"    }"
            @"    const out = {};"
            @"    if (openedPopupUrl) out.openedPopupUrl = openedPopupUrl;"
            @"    else if (blankUrl && !customPrevented) out.openInBgTabUrl = blankUrl;"
            @"    return out;"
            @"  };"
            @"  if (op === 'scroll') { window.scrollBy(-dx, -dy); return JSON.stringify({ok: true, method: 'js_scroll', scrollY: Math.round(window.scrollY)}); }"
            @"  if (op === 'click_at') {"
            @"    const rawEl = deepElementFromPoint(vx, vy);"
            @"    if (!rawEl) return JSON.stringify({ok: false, error: 'no element at point'});"
            @"    const target = unwrapShadowInteractive(promoteToInteractive(rawEl));"
            @"    const popup = clickWithPopupCapture(target, false, vx, vy);"
            @"    return JSON.stringify(Object.assign({ok: true, method: 'js_click_at', role: roleOf(target), tag: target.tagName, text: labelOf(target).slice(0, 120)}, popup));"
            @"  }"
            @"  if (op === 'key') {"
            @"    const el = document.activeElement || document.body;"
            @"    const k = keyName.toLowerCase() === 'return' || keyName.toLowerCase() === 'enter' ? 'Enter' : keyName;"
            @"    el.dispatchEvent(new KeyboardEvent('keydown', {key: k, bubbles: true, cancelable: true, composed: true}));"
            @"    el.dispatchEvent(new KeyboardEvent('keyup', {key: k, bubbles: true, cancelable: true, composed: true}));"
            @"    if (k === 'Enter' && el.form) { if (el.form.requestSubmit) el.form.requestSubmit(); else el.form.submit(); }"
            @"    return JSON.stringify({ok: true, method: 'js_key'});"
            @"  }"
            @"  const selectOptionInEl = (sel, wantRaw) => {"
            @"    const want = String(wantRaw || '').trim().toLowerCase();"
            @"    const opts = Array.from(sel.options || sel.querySelectorAll('option') || []);"
            @"    if (!opts.length) return { ok: false, error: 'select has no options' };"
            @"    let match = opts.find(o => String(o.value || '').trim().toLowerCase() === want)"
            @"      || opts.find(o => String(o.textContent || o.label || '').trim().toLowerCase() === want)"
            @"      || opts.find(o => String(o.textContent || o.label || '').trim().toLowerCase().includes(want) || String(o.value || '').trim().toLowerCase().includes(want));"
            @"    if (!match) return { ok: false, error: 'option not found: ' + wantRaw };"
            @"    const idx = opts.indexOf(match);"
            @"    const proto = typeof HTMLSelectElement !== 'undefined' ? HTMLSelectElement.prototype : null;"
            @"    const setter = proto ? Object.getOwnPropertyDescriptor(proto, 'value')?.set : null;"
            @"    if (setter) setter.call(sel, match.value); else sel.value = match.value;"
            @"    if (idx >= 0) sel.selectedIndex = idx;"
            @"    sel.dispatchEvent(new Event('input', {bubbles: true, composed: true}));"
            @"    sel.dispatchEvent(new Event('change', {bubbles: true, composed: true}));"
            @"    return { ok: true, method: 'js_select_option', value: match.value, text: (match.textContent || '').trim().slice(0, 120) };"
            @"  };"
            @"  if (op === 'fill') {"
            @"    const found = findFillTarget();"
            @"    if (!found.target) {"
            @"      const selCand = findTarget();"
            @"      if (selCand && (selCand.tagName || '').toUpperCase() === 'SELECT') {"
            @"        const sr = selectOptionInEl(selCand, val);"
            @"        return JSON.stringify(Object.assign(sr, {role: 'axpopupbutton', tag: 'select'}));"
            @"      }"
            @"      return JSON.stringify({ok: false, found: found.anyMatched, error: found.anyMatched ? 'Matched element is not editable (no input, textarea, or contenteditable resolved)' : 'Element not found in tab'});"
            @"    }"
            @"    const target = found.target;"
            @"    if ((target.tagName || '').toUpperCase() === 'SELECT') {"
            @"      const sr = selectOptionInEl(target, val);"
            @"      return JSON.stringify(Object.assign(sr, {role: 'axpopupbutton', tag: 'select'}));"
            @"    }"
            @"    if (typeof target.scrollIntoView === 'function') target.scrollIntoView({block: 'center'});"
            @"    if (typeof target.focus === 'function') target.focus();"
            @"    target.dispatchEvent(new Event('beforeinput', {bubbles: true, cancelable: true, composed: true}));"
            @"    if (isContentEditableEl(target)) { target.textContent = val; }"
            @"    else {"
            @"      const tag = (target.tagName || '').toUpperCase();"
            @"      const proto = tag === 'TEXTAREA' ? (typeof HTMLTextAreaElement !== 'undefined' ? HTMLTextAreaElement.prototype : null) : (typeof HTMLInputElement !== 'undefined' ? HTMLInputElement.prototype : null);"
            @"      const setter = proto ? Object.getOwnPropertyDescriptor(proto, 'value')?.set : null;"
            @"      if (setter) setter.call(target, val); else target.value = val;"
            @"    }"
            @"    target.dispatchEvent(new Event('input', {bubbles: true, composed: true}));"
            @"    target.dispatchEvent(new Event('change', {bubbles: true, composed: true}));"
            @"    target.dispatchEvent(typeof FocusEvent === 'function' ? new FocusEvent('blur', {bubbles: true, composed: true}) : new Event('blur', {bubbles: true, composed: true}));"
            @"    return JSON.stringify({ok: true, method: 'js_fill', role: roleOf(target), tag: (target.tagName || '').toLowerCase(), text: fillLabelOf(target).slice(0, 120)});"
            @"  }"
            @"  const matched = findTarget();"
            @"  if (!matched) return JSON.stringify({ok: false, found: false, error: 'Element not found in tab'});"
            @"  if (op === 'find') return JSON.stringify({ok: true, found: true, role: roleOf(matched), tag: matched.tagName, text: labelOf(matched).slice(0, 120)});"
            @"  if (op === 'press') {"
            @"    const el = unwrapShadowInteractive(promoteToInteractive(matched));"
            @"    if ((el.tagName || '').toUpperCase() === 'SELECT') {"
            @"      if (val) {"
            @"        const sr = selectOptionInEl(el, val);"
            @"        return JSON.stringify(Object.assign(sr, {role: 'axpopupbutton', tag: 'select'}));"
            @"      }"
            @"      return JSON.stringify({ok: false, popupMenuBlocked: true, error: 'Refused click on <select> in background tab (native popup menu can steal focus). Pass value=<option> to select via DOM JS.'});"
            @"    }"
            @"    const popup = clickWithPopupCapture(el, true, NaN, NaN);"
            @"    return JSON.stringify(Object.assign({ok: true, method: 'js_click', role: roleOf(el), tag: el.tagName, text: labelOf(el).slice(0, 120)}, popup));"
            @"  }"
            @"  if (op === 'select') {"
            @"    const el = unwrapShadowInteractive(promoteToInteractive(matched));"
            @"    if ((el.tagName || '').toUpperCase() === 'SELECT') {"
            @"      if (val) {"
            @"        const sr = selectOptionInEl(el, val);"
            @"        return JSON.stringify(Object.assign(sr, {role: 'axpopupbutton', tag: 'select'}));"
            @"      }"
            @"      return JSON.stringify({ok: false, popupMenuBlocked: true, error: 'Refused click on <select> in background tab (native popup menu can steal focus). Pass value=<option> to select via DOM JS.'});"
            @"    }"
            @"    if (typeof el.scrollIntoView === 'function') el.scrollIntoView({block: 'center'});"
            @"    fireClick(el, NaN, NaN);"
            @"    return JSON.stringify({ok: true, method: 'js_click', role: roleOf(el), tag: el.tagName, text: labelOf(el).slice(0, 120)});"
            @"  }"
            @"  return JSON.stringify({ok: false, error: 'unsupported tab op: ' + op});"
            @"})()",
            bg_js_literal(op), bg_js_literal(role), bg_js_literal(text), bg_js_literal(exact),
            nth, bg_js_literal(val), vx, vy, delta_x, delta_y, bg_js_literal(keyName)];

        BOOL isReadOnlyTabOp = [op isEqualToString:@"find"];
        BgResLock tabLock = { 0, -1, 0 };
        if (!isReadOnlyTabOp) {
            char tabLockKey[256];
            if (tabId.length > 0) {
                snprintf(tabLockKey, sizeof(tabLockKey), "tab:%d:%s", (int)pid, [tabId UTF8String]);
            } else {
                snprintf(tabLockKey, sizeof(tabLockKey), "tab:%d:%u:active", (int)pid, wid);
            }
            tabLock = bg_res_lock_acquire(tabLockKey);
        }

        BOOL isClickTabOp = [op isEqualToString:@"press"] ||
            [op isEqualToString:@"select"] ||
            [op isEqualToString:@"click_at"];
        BOOL isMutatingTabOp = isClickTabOp || [op isEqualToString:@"key"] || [op isEqualToString:@"fill"];
        BOOL targetIsNonActiveTab = NO;
        if (tabId.length > 0 && asWinId.length > 0 && pid > 0) {
            NSString *beforeActiveTabId = bg_active_tab_id_for_window(spec, pid, asWinId);
            if (beforeActiveTabId.length > 0 && ![beforeActiveTabId isEqualToString:tabId]) {
                targetIsNonActiveTab = YES;
            }
        }
        BgAxGuardScope scope;
        memset(&scope, 0, sizeof(scope));
        NSSet<NSNumber *> *beforeWids = nil;
        if (isMutatingTabOp && !targetIsNonActiveTab) {
            bg_ax_guard_begin_target(&scope, pid, wid);
        } else if (isMutatingTabOp && targetIsNonActiveTab) {
            // Non-active background tab coexistence: never fight or demote the user's active tab window,
            // and never cancel another concurrent thread's trailing guard. Track window IDs to detect popup leaks.
            beforeWids = (pid > 0) ? bg_wids_for_pid((pid_t)pid) : nil;
        }
        NSDictionary *res = bg_exec_tab_js(spec, pid, asWinId, tabId, js);
        NSDictionary *parsedDict = nil;
        if ([res[@"ok"] boolValue]) {
            NSString *valStr = res[@"value"] ?: @"";
            NSData *d = [valStr dataUsingEncoding:NSUTF8StringEncoding];
            if (d) {
                id parsed = [NSJSONSerialization JSONObjectWithData:d options:0 error:nil];
                if ([parsed isKindOfClass:[NSDictionary class]]) {
                    parsedDict = (NSDictionary *)parsed;
                }
            }
        }
        NSString *afterActiveTabId = nil;
        uint32_t spawnedWid = 0;
        if (isMutatingTabOp && !targetIsNonActiveTab) {
            BOOL actionSucceeded = [res[@"ok"] boolValue] && (!parsedDict || [parsedDict[@"ok"] boolValue]);
            if (actionSucceeded) {
                bg_ax_guard_end_adaptive_trailing(&scope, 200000, 500000, 150000, 2500000);
            } else {
                bg_ax_guard_end(&scope, 10000);
            }
        } else if (isMutatingTabOp && targetIsNonActiveTab) {
            afterActiveTabId = bg_active_tab_id_for_window(spec, pid, asWinId);
            spawnedWid = bg_find_spawned_wid(beforeWids, pid);
        }
        bg_res_lock_release(&tabLock);
        if (![res[@"ok"] boolValue]) return buf_store_json(res);
        if (parsedDict) {
            if (targetIsNonActiveTab) {
                NSMutableDictionary *outDict = [parsedDict mutableCopy];
                outDict[@"nonActiveTab"] = @YES;
                if (isMutatingTabOp) {
                    outDict[@"afterActiveTabId"] = afterActiveTabId ?: @"";
                    outDict[@"spawnedWid"] = @(spawnedWid);
                }
                return buf_store_json(outDict);
            }
            return buf_store_json(parsedDict);
        }
        return buf_store_json(@{ @"ok": @NO, @"error": @"Invalid JSON returned from tab action" });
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

        int32_t ok = bgcua_sys_press_key(pid, wid, keycode, flags_mask);

        if (swappedMain) {
            usleep(15000);
            if (prevMainWin) {
                (void)AXUIElementSetAttributeValue(prevMainWin, kAXMainAttribute, kCFBooleanTrue);
            }
        }
        BOOL isActivationKey = (keycode == 36 || keycode == 76 || keycode == 49);
        if (scope.isBrowser && isActivationKey) {
            if (ok == 1) {
                bg_ax_guard_end_adaptive_trailing(&scope, 250000, 600000, 150000, 2500000);
            } else {
                bg_ax_guard_end_adaptive(&scope, 250000, 600000, 150000);
            }
        } else {
            bg_ax_guard_end(&scope, scope.isBrowser ? 30000 : 8000);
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
        if (asWinId.length == 0 && pid > 0 && (wid > 0 || (spec->is_chromium && tabId.length > 0))) {
            asWinId = bg_resolve_as_win_id_for_cg_wid_ext(spec, pid, wid, title, tabId, NO) ?: @"";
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
        if (asWinId.length == 0 && pid > 0 && (wid > 0 || (spec->is_chromium && tabId.length > 0))) {
            asWinId = bg_resolve_as_win_id_for_cg_wid_ext(spec, pid, wid, title, tabId, NO) ?: @"";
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

// Pure deterministic helpers exposed for unit tests (zero live browser interaction).
uint64_t bgcua_sys_build_bg_tab_create_script(
    const uint8_t *app_ptr, size_t app_len,
    const uint8_t *as_win_ptr, size_t as_win_len,
    const uint8_t *url_ptr, size_t url_len,
    int32_t is_chromium
) {
    @autoreleasepool {
        NSString *appName = nsstr_from_slice(app_ptr, app_len);
        NSString *asWinId = nsstr_from_slice(as_win_ptr, as_win_len);
        NSString *url = nsstr_from_slice(url_ptr, url_len);
        NSString *script = bg_build_bg_tab_create_script(appName, asWinId, url, is_chromium != 0) ?: @"";
        return buf_store_nsdata([script dataUsingEncoding:NSUTF8StringEncoding]);
    }
}

uint64_t bgcua_sys_build_tab_lookup_script(
    const uint8_t *app_ptr, size_t app_len,
    const uint8_t *tab_id_ptr, size_t tab_id_len
) {
    @autoreleasepool {
        NSString *appName = nsstr_from_slice(app_ptr, app_len);
        NSString *tabId = nsstr_from_slice(tab_id_ptr, tab_id_len);
        NSString *script = bg_build_tab_id_lookup_script(appName, tabId) ?: @"";
        return buf_store_nsdata([script dataUsingEncoding:NSUTF8StringEncoding]);
    }
}

uint64_t bgcua_sys_match_as_win_id_json(
    const uint8_t *as_wins_ptr, size_t as_wins_len,
    const uint8_t *cg_wins_ptr, size_t cg_wins_len,
    uint32_t target_wid,
    const uint8_t *title_ptr, size_t title_len
) {
    @autoreleasepool {
        NSString *asStr = nsstr_from_slice(as_wins_ptr, as_wins_len);
        NSString *cgStr = nsstr_from_slice(cg_wins_ptr, cg_wins_len);
        NSString *title = nsstr_from_slice(title_ptr, title_len);
        NSData *asData = [asStr dataUsingEncoding:NSUTF8StringEncoding];
        NSData *cgData = [cgStr dataUsingEncoding:NSUTF8StringEncoding];
        id asParsed = asData ? [NSJSONSerialization JSONObjectWithData:asData options:0 error:nil] : nil;
        id cgParsed = cgData ? [NSJSONSerialization JSONObjectWithData:cgData options:0 error:nil] : nil;
        NSArray<NSDictionary *> *asWins = [asParsed isKindOfClass:[NSArray class]] ? asParsed : @[];
        NSArray<NSDictionary *> *cgWins = [cgParsed isKindOfClass:[NSArray class]] ? cgParsed : @[];
        NSDictionary *targetCg = nil;
        for (NSDictionary *cw in cgWins) {
            if ([cw[@"wid"] unsignedIntValue] == target_wid) {
                targetCg = cw;
                break;
            }
        }
        NSString *hit = bg_match_as_win_id_from_lists(asWins, cgWins, targetCg, title) ?: @"";
        return buf_store_nsdata([hit dataUsingEncoding:NSUTF8StringEncoding]);
    }
}

int32_t bgcua_sys_owned_write_atomic(
    const uint8_t *path_ptr, size_t path_len,
    const uint8_t *data_ptr, size_t data_len
) {
    @autoreleasepool {
        NSString *path = nsstr_from_slice(path_ptr, path_len);
        if (path.length == 0) return 0;
        NSString *dir = [path stringByDeletingLastPathComponent];
        NSString *lockKey = [NSString stringWithFormat:@"owned:%@", path];
        BgResLock lk = bg_res_lock_acquire([lockKey UTF8String]);
        NSError *dirErr = nil;
        [[NSFileManager defaultManager] createDirectoryAtPath:dir
                                  withIntermediateDirectories:YES
                                                   attributes:nil
                                                        error:&dirErr];
        NSString *tmpPath = [NSString stringWithFormat:@"%@/.tmp.%d.%llu",
            dir, (int)getpid(), (unsigned long long)arc4random()];
        int fd = open([tmpPath fileSystemRepresentation], O_WRONLY | O_CREAT | O_TRUNC, 0600);
        int ok = 0;
        if (fd >= 0) {
            size_t off = 0;
            int wOk = 1;
            while (off < data_len) {
                ssize_t n = write(fd, data_ptr + off, data_len - off);
                if (n < 0) {
                    if (errno == EINTR) continue;
                    wOk = 0;
                    break;
                }
                off += (size_t)n;
            }
            if (wOk && fsync(fd) == 0) {
                if (close(fd) == 0) {
                    if (rename([tmpPath fileSystemRepresentation], [path fileSystemRepresentation]) == 0) {
                        ok = 1;
                    }
                }
            } else {
                close(fd);
            }
            if (!ok) unlink([tmpPath fileSystemRepresentation]);
        }
        bg_res_lock_release(&lk);
        return ok;
    }
}

uint64_t bgcua_sys_owned_read(const uint8_t *path_ptr, size_t path_len) {
    @autoreleasepool {
        NSString *path = nsstr_from_slice(path_ptr, path_len);
        if (path.length == 0) return 0;
        NSString *lockKey = [NSString stringWithFormat:@"owned:%@", path];
        BgResLock lk = bg_res_lock_acquire([lockKey UTF8String]);
        NSData *data = [NSData dataWithContentsOfFile:path];
        bg_res_lock_release(&lk);
        if (!data) return 0;
        return buf_store_nsdata(data);
    }
}

int32_t bgcua_sys_owned_remove(const uint8_t *path_ptr, size_t path_len) {
    @autoreleasepool {
        NSString *path = nsstr_from_slice(path_ptr, path_len);
        if (path.length == 0) return 0;
        NSString *lockKey = [NSString stringWithFormat:@"owned:%@", path];
        BgResLock lk = bg_res_lock_acquire([lockKey UTF8String]);
        int rc = unlink([path fileSystemRepresentation]);
        bg_res_lock_release(&lk);
        return (rc == 0) ? 1 : 0;
    }
}

int32_t bgcua_sys_should_block_ax_popup_menu(
    int32_t is_browser,
    int32_t is_background,
    const uint8_t *role_ptr, size_t role_len,
    const uint8_t *action_ptr, size_t action_len
) {
    @autoreleasepool {
        NSString *role = nsstr_from_slice(role_ptr, role_len);
        NSString *action = nsstr_from_slice(action_ptr, action_len);
        return bg_should_block_ax_popup_menu(is_browser, is_background, role, action);
    }
}

int32_t bgcua_sys_should_guard_browser_open_tab(
    int32_t prev_valid,
    int32_t prev_pid,
    uint32_t prev_wid,
    int32_t browser_pid,
    uint32_t target_wid
) {
    return bg_should_guard_browser_open_tab(prev_valid, prev_pid, prev_wid, browser_pid, target_wid);
}

int32_t bgcua_sys_osa_pid_guard_decision(int32_t is_self, int32_t target_pid, int32_t patch_ok) {
    return bg_osa_pid_guard_decision(is_self, target_pid, patch_ok);
}

int32_t bgcua_sys_as_error_is_missing_target(const uint8_t *err_ptr, size_t err_len) {
    @autoreleasepool {
        NSString *err = nsstr_from_slice(err_ptr, err_len);
        return bg_as_error_is_missing_target(err) ? 1 : 0;
    }
}
