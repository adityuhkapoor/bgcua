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
#import <Security/Security.h>
#import <LocalAuthentication/LocalAuthentication.h>
#include <spawn.h>

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <mach-o/dyld.h>
#include <math.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

// Private macOS Accessibility bridge for exact AXUIElement -> CGWindowID matching.
extern AXError _AXUIElementGetWindow(AXUIElementRef element, CGWindowID *windowID);

typedef CGError (*BgSLPSGetFrontProcessFn)(ProcessSerialNumber *);
typedef OSStatus (*BgGetProcessPIDFn)(const ProcessSerialNumber *, pid_t *);
typedef CGError (*BgSLPSSetFrontProcessWithOptionsFn)(const ProcessSerialNumber *, uint32_t, uint32_t);
typedef OSStatus (*BgGetProcessForPIDFn)(pid_t, ProcessSerialNumber *);

typedef struct {
    int32_t pid;
    uint32_t wid;
    ProcessSerialNumber psn;
    int valid;
} BgFocusSnap;

static BgSLPSGetFrontProcessFn g_slps_get_front = NULL;
static BgGetProcessPIDFn g_as_pid_of = NULL;
static BgSLPSSetFrontProcessWithOptionsFn g_slps_set_front = NULL;
static BgGetProcessForPIDFn g_as_psn_of = NULL;

static void bg_init_focus_syms(void) {
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        void *sl = dlopen("/System/Library/PrivateFrameworks/SkyLight.framework/SkyLight", RTLD_LAZY);
        if (sl) {
            g_slps_get_front = (BgSLPSGetFrontProcessFn)dlsym(sl, "_SLPSGetFrontProcess");
            g_slps_set_front = (BgSLPSSetFrontProcessWithOptionsFn)dlsym(sl, "_SLPSSetFrontProcessWithOptions");
        }
        void *as = dlopen("/System/Library/Frameworks/ApplicationServices.framework/ApplicationServices", RTLD_LAZY);
        if (as) {
            g_as_pid_of = (BgGetProcessPIDFn)dlsym(as, "GetProcessPID");
            g_as_psn_of = (BgGetProcessForPIDFn)dlsym(as, "GetProcessForPID");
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
    if (prevAx) {
        if (sameApp) {
            (void)AXUIElementSetAttributeValue(prevAx, kAXMainAttribute, kCFBooleanTrue);
        }
        (void)AXUIElementPerformAction(prevAx, kAXRaiseAction);
    }
}

static AXUIElementRef ax_find_window(uint32_t wid, int32_t pid, NSString *titleHint);

typedef struct {
    BgFocusSnap prev;
    _Atomic int32_t browserPid;
    _Atomic uint32_t avoidWid;
    _Atomic int32_t stopFlag;
    AXUIElementRef prevAx;
    uint32_t *beforeWidsArr;
    size_t beforeWidsCount;
    pthread_t thread;
    int started;
} BgFocusGuard;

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
            if (!seenPrev && outAvoidAbovePrev) *outAvoidAbovePrev = 1;
        }
        if (topB != 0 && (prevWid == 0 || seenPrev) && (avoidWid == 0 || seenAvoid)) break;
    }
    if (outTopBrowserWid) *outTopBrowserWid = topB;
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
            uint32_t avoid = atomic_load_explicit(&g->avoidWid, memory_order_relaxed);
            int32_t curPid = bg_front_pid_fast(NULL);

            if (g->prev.valid && g->prev.pid > 0) {
                if (g->prev.pid != bPid) {
                    if (bPid > 0 && curPid == bPid) {
                        otherAppTicks = 0;
                        bg_focus_restore_fast(&g->prev, g->prevAx, 0);
                    } else if (curPid > 0 && curPid != g->prev.pid && curPid != bPid && curPid != selfPid) {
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
                        if (avoid > 0 && g->prev.wid > 0 && (tick % 2 == 0)) {
                            int avoidAbove = 0;
                            bg_inspect_window_order(bPid, g->prev.wid, avoid, NULL, &avoidAbove);
                            if (avoidAbove) {
                                bg_focus_restore_fast(&g->prev, g->prevAx, 0);
                            }
                        }
                    }
                } else if (bPid > 0) {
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
                    } else if (curPid == bPid && (tick % 2 == 0)) {
                        otherAppTicks = 0;
                        uint32_t topB = 0;
                        bg_inspect_window_order(bPid, g->prev.wid, avoid, &topB, NULL);
                        if (topB != 0 && topB != g->prev.wid) {
                            int isTargetIntruder = (avoid > 0 && topB == avoid) ||
                                (g->beforeWidsCount > 0 && !bg_wid_in_array(topB, g->beforeWidsArr, g->beforeWidsCount));
                            if (isTargetIntruder) {
                                bg_focus_restore_fast(&g->prev, g->prevAx, 1);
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
    NSSet<NSNumber *> *beforeWids,
    uint32_t avoidWid
) {
    memset(g, 0, sizeof(*g));
    g->prev = prev;
    atomic_init(&g->browserPid, (int32_t)browserPid);
    atomic_init(&g->avoidWid, avoidWid);
    atomic_init(&g->stopFlag, 0);
    if (!prev.valid || prev.pid <= 0) return;
    if (prev.wid > 0) {
        g->prevAx = ax_find_window(prev.wid, prev.pid, @"");
        if (g->prevAx) AXUIElementSetMessagingTimeout(g->prevAx, 0.05f);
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

static void bg_focus_guard_stop(BgFocusGuard *g) {
    if (!g) return;
    if (g->started) {
        atomic_store_explicit(&g->stopFlag, 1, memory_order_relaxed);
        pthread_join(g->thread, NULL);
        g->started = 0;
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

static pid_t bg_find_running_chromium_pid(void) {
    static NSArray<NSString *> *bundles = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        bundles = @[
            @"com.google.Chrome",
            @"com.brave.Browser",
            @"org.chromium.Chromium",
            @"company.thebrowser.Browser",
            @"com.microsoft.edgemac"
        ];
    });
    for (NSString *bid in bundles) {
        NSRunningApplication *r = [NSRunningApplication runningApplicationsWithBundleIdentifier:bid].firstObject;
        if (r && r.processIdentifier > 0) return r.processIdentifier;
    }
    return 0;
}

static NSSet<NSNumber *> *bg_wids_for_pid(pid_t pid) {
    NSMutableSet *s = [NSMutableSet set];
    if (pid <= 0) return s;
    CFArrayRef raw = CGWindowListCopyWindowInfo(
        kCGWindowListOptionOnScreenOnly | kCGWindowListExcludeDesktopElements,
        kCGNullWindowID
    );
    if (!raw) return s;
    for (NSDictionary *entry in (__bridge_transfer NSArray *)raw) {
        if ([entry[(id)kCGWindowOwnerPID] intValue] == (int)pid &&
            [entry[(id)kCGWindowLayer] integerValue] == 0) {
            [s addObject:entry[(id)kCGWindowNumber]];
        }
    }
    return s;
}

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
// 1B. Secure Secret Vault, File Reader, Sensitive-Field Heuristics, & Redactor
// ============================================================================

#define BGCUA_MAX_SECRET_BYTES 65536u

typedef struct {
    char *text;
    size_t len;
} BgSecretEntry;

typedef struct {
    uint32_t wid;
    double x;
    double y;
    double w;
    double h;
} BgMaskedRect;

static pthread_mutex_t g_secret_mu = PTHREAD_MUTEX_INITIALIZER;
static BgSecretEntry *g_secrets = NULL;
static size_t g_secret_count = 0;
static size_t g_secret_cap = 0;
static BgMaskedRect *g_masked_rects = NULL;
static size_t g_masked_rect_count = 0;
static size_t g_masked_rect_cap = 0;
static bool g_secret_atexit_registered = false;

static void secret_secure_zero(void *ptr, size_t len) {
    if (!ptr || len == 0) return;
    (void)memset_s(ptr, len, 0, len);
}

static void secret_vault_wipe_all(void) {
    pthread_mutex_lock(&g_secret_mu);
    for (size_t i = 0; i < g_secret_count; i++) {
        if (g_secrets[i].text) {
            secret_secure_zero(g_secrets[i].text, g_secrets[i].len);
            free(g_secrets[i].text);
        }
    }
    free(g_secrets);
    g_secrets = NULL;
    g_secret_count = 0;
    g_secret_cap = 0;
    free(g_masked_rects);
    g_masked_rects = NULL;
    g_masked_rect_count = 0;
    g_masked_rect_cap = 0;
    pthread_mutex_unlock(&g_secret_mu);
}

static void secret_vault_add_locked(const char *s, size_t len) {
    if (!s || len == 0) return;
    for (size_t i = 0; i < g_secret_count; i++) {
        if (g_secrets[i].len == len && memcmp(g_secrets[i].text, s, len) == 0) return;
    }
    if (g_secret_count == g_secret_cap) {
        size_t next = g_secret_cap == 0 ? 16 : g_secret_cap * 2;
        BgSecretEntry *grown = (BgSecretEntry *)realloc(g_secrets, next * sizeof(BgSecretEntry));
        if (!grown) return;
        g_secrets = grown;
        g_secret_cap = next;
    }
    char *copy = (char *)malloc(len + 1);
    if (!copy) return;
    memcpy(copy, s, len);
    copy[len] = '\0';
    g_secrets[g_secret_count++] = (BgSecretEntry){ .text = copy, .len = len };
    // Keep sorted longest-first so longer formatted variants match before substrings
    for (size_t i = g_secret_count - 1; i > 0; i--) {
        if (g_secrets[i].len > g_secrets[i - 1].len) {
            BgSecretEntry tmp = g_secrets[i - 1];
            g_secrets[i - 1] = g_secrets[i];
            g_secrets[i] = tmp;
        } else {
            break;
        }
    }
}

static void secret_vault_register(const uint8_t *bytes, size_t len) {
    if (!bytes || len == 0) return;
    pthread_mutex_lock(&g_secret_mu);
    if (!g_secret_atexit_registered) {
        atexit(secret_vault_wipe_all);
        g_secret_atexit_registered = true;
    }
    secret_vault_add_locked((const char *)bytes, len);

    // Register base64 representation (guards against accidental transport/log echoes)
    @autoreleasepool {
        NSData *raw = [NSData dataWithBytes:bytes length:len];
        NSString *b64 = [raw base64EncodedStringWithOptions:0];
        if (b64.length >= 6) {
            const char *b64c = b64.UTF8String;
            if (b64c) secret_vault_add_locked(b64c, strlen(b64c));
        }
    }

    // Extract digits-only variant for auto-formatted SSNs, cards, phone/PIN codes
    char digits[64];
    size_t dlen = 0;
    bool all_digit_or_sep = true;
    for (size_t i = 0; i < len; i++) {
        uint8_t c = bytes[i];
        if (c >= '0' && c <= '9') {
            if (dlen < sizeof(digits) - 1) digits[dlen++] = (char)c;
        } else if (c == '-' || c == ' ' || c == '.' || c == '(' || c == ')') {
            // separator
        } else {
            all_digit_or_sep = false;
            break;
        }
    }
    if (all_digit_or_sep && dlen >= 6) {
        digits[dlen] = '\0';
        secret_vault_add_locked(digits, dlen);
        if (dlen == 9) {
            // SSN formats: XXX-XX-XXXX and XXX XX XXXX
            char dash[12], sp[12];
            snprintf(dash, sizeof(dash), "%.3s-%.2s-%.4s", digits, digits + 3, digits + 5);
            snprintf(sp, sizeof(sp), "%.3s %.2s %.4s", digits, digits + 3, digits + 5);
            secret_vault_add_locked(dash, 11);
            secret_vault_add_locked(sp, 11);
            secret_secure_zero(dash, sizeof(dash));
            secret_secure_zero(sp, sizeof(sp));
        } else if (dlen == 16) {
            // Card formats: XXXX-XXXX-XXXX-XXXX and XXXX XXXX XXXX XXXX
            char dash[20], sp[20];
            snprintf(dash, sizeof(dash), "%.4s-%.4s-%.4s-%.4s", digits, digits + 4, digits + 8, digits + 12);
            snprintf(sp, sizeof(sp), "%.4s %.4s %.4s %.4s", digits, digits + 4, digits + 8, digits + 12);
            secret_vault_add_locked(dash, 19);
            secret_vault_add_locked(sp, 19);
            secret_secure_zero(dash, sizeof(dash));
            secret_secure_zero(sp, sizeof(sp));
        } else if (dlen == 15) {
            // Amex 4-6-5 formats
            char dash[18], sp[18];
            snprintf(dash, sizeof(dash), "%.4s-%.6s-%.5s", digits, digits + 4, digits + 10);
            snprintf(sp, sizeof(sp), "%.4s %.6s %.5s", digits, digits + 4, digits + 10);
            secret_vault_add_locked(dash, 17);
            secret_vault_add_locked(sp, 17);
            secret_secure_zero(dash, sizeof(dash));
            secret_secure_zero(sp, sizeof(sp));
        }
    }
    secret_secure_zero(digits, sizeof(digits));
    pthread_mutex_unlock(&g_secret_mu);
}

static void secret_record_masked_rect(uint32_t wid, double x, double y, double w, double h) {
    if (wid == 0 || w <= 0.0 || h <= 0.0) return;
    pthread_mutex_lock(&g_secret_mu);
    for (size_t i = 0; i < g_masked_rect_count; i++) {
        BgMaskedRect *r = &g_masked_rects[i];
        if (r->wid == wid && fabs(r->x - x) < 2.0 && fabs(r->y - y) < 2.0 &&
            fabs(r->w - w) < 2.0 && fabs(r->h - h) < 2.0) {
            pthread_mutex_unlock(&g_secret_mu);
            return;
        }
    }
    if (g_masked_rect_count == g_masked_rect_cap) {
        size_t next = g_masked_rect_cap == 0 ? 16 : g_masked_rect_cap * 2;
        BgMaskedRect *grown = (BgMaskedRect *)realloc(g_masked_rects, next * sizeof(BgMaskedRect));
        if (!grown) {
            pthread_mutex_unlock(&g_secret_mu);
            return;
        }
        g_masked_rects = grown;
        g_masked_rect_cap = next;
    }
    g_masked_rects[g_masked_rect_count++] = (BgMaskedRect){ .wid = wid, .x = x, .y = y, .w = w, .h = h };
    pthread_mutex_unlock(&g_secret_mu);
}

static bool secret_read_file_bytes(
    const uint8_t *path_ptr, size_t path_len,
    int32_t trim_newline, int32_t delete_after,
    uint8_t **out_bytes, size_t *out_len,
    const char **err_out
) {
    if (out_bytes) *out_bytes = NULL;
    if (out_len) *out_len = 0;
    if (!path_ptr || path_len == 0) {
        if (err_out) *err_out = "valueFile path is empty";
        return false;
    }
    char *path = (char *)malloc(path_len + 1);
    if (!path) {
        if (err_out) *err_out = "out of memory";
        return false;
    }
    memcpy(path, path_ptr, path_len);
    path[path_len] = '\0';

    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) {
        free(path);
        if (err_out) {
            if (errno == ELOOP) *err_out = "valueFile must not be a symlink";
            else if (errno == ENOENT) *err_out = "valueFile does not exist";
            else if (errno == EACCES) *err_out = "valueFile permission denied";
            else *err_out = "failed to open valueFile";
        }
        return false;
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        free(path);
        if (err_out) *err_out = "valueFile must be a regular file";
        return false;
    }
    if (st.st_size < 0 || (uint64_t)st.st_size > BGCUA_MAX_SECRET_BYTES) {
        close(fd);
        free(path);
        if (err_out) *err_out = "valueFile exceeds 64 KiB limit";
        return false;
    }

    size_t cap = (size_t)st.st_size + 1;
    uint8_t *buf = (uint8_t *)malloc(cap);
    if (!buf) {
        close(fd);
        free(path);
        if (err_out) *err_out = "out of memory";
        return false;
    }
    size_t got = 0;
    while (got < (size_t)st.st_size) {
        ssize_t n = read(fd, buf + got, (size_t)st.st_size - got);
        if (n > 0) {
            got += (size_t)n;
        } else if (n == 0) {
            break;
        } else if (errno == EINTR) {
            continue;
        } else {
            secret_secure_zero(buf, cap);
            free(buf);
            close(fd);
            free(path);
            if (err_out) *err_out = "failed to read valueFile";
            return false;
        }
    }
    close(fd);

    if (trim_newline) {
        while (got > 0 && (buf[got - 1] == '\n' || buf[got - 1] == '\r')) {
            buf[got - 1] = 0;
            got--;
        }
    }
    buf[got] = 0;

    if (delete_after) {
        int wfd = open(path, O_WRONLY | O_NOFOLLOW);
        if (wfd >= 0) {
            uint8_t zeros[256];
            memset(zeros, 0, sizeof(zeros));
            size_t rem = (size_t)st.st_size;
            while (rem > 0) {
                size_t chunk = rem < sizeof(zeros) ? rem : sizeof(zeros);
                ssize_t wn = write(wfd, zeros, chunk);
                if (wn <= 0) break;
                rem -= (size_t)wn;
            }
            (void)fsync(wfd);
            close(wfd);
        }
        (void)unlink(path);
    }
    free(path);

    if (got > 0) {
        secret_vault_register(buf, got);
    }
    if (out_bytes) *out_bytes = buf;
    else { secret_secure_zero(buf, cap); free(buf); }
    if (out_len) *out_len = got;
    return true;
}

extern char **environ;

// Bounded non-interactive fallback via Apple's platform-signed /usr/bin/security for
// login.keychain-db items created by `security add-generic-password` whose ACL trusts
// /usr/bin/security rather than an ad-hoc-signed local bgcua binary. Secrets travel
// strictly over an anonymous kernel pipe directly into C RAM (zero disk, zero argv secrets).
static bool secret_read_keychain_via_security_cli(
    NSString *service,
    NSString *account,
    uint8_t **out_raw, size_t *out_len,
    const char **err_out
) {
    if (out_raw) *out_raw = NULL;
    if (out_len) *out_len = 0;
    const char *svc_c = [service UTF8String];
    const char *acct_c = [account UTF8String];
    if (!svc_c || !acct_c) {
        if (err_out) *err_out = "Invalid Keychain service/account";
        return false;
    }

    int pfd[2] = {-1, -1};
    if (pipe(pfd) != 0) {
        if (err_out) *err_out = "Failed to create pipe for Keychain lookup";
        return false;
    }
    int devnull = open("/dev/null", O_RDWR);

    posix_spawn_file_actions_t fa;
    posix_spawn_file_actions_init(&fa);
    posix_spawn_file_actions_addclose(&fa, pfd[0]);
    posix_spawn_file_actions_adddup2(&fa, pfd[1], STDOUT_FILENO);
    posix_spawn_file_actions_addclose(&fa, pfd[1]);
    if (devnull >= 0) {
        posix_spawn_file_actions_adddup2(&fa, devnull, STDIN_FILENO);
        posix_spawn_file_actions_adddup2(&fa, devnull, STDERR_FILENO);
        posix_spawn_file_actions_addclose(&fa, devnull);
    }

    char *argv[] = {
        (char *)"/usr/bin/security",
        (char *)"find-generic-password",
        (char *)"-s", (char *)svc_c,
        (char *)"-a", (char *)acct_c,
        (char *)"-w",
        NULL
    };
    pid_t pid = -1;
    int rc = posix_spawn(&pid, "/usr/bin/security", &fa, NULL, argv, environ);
    posix_spawn_file_actions_destroy(&fa);
    close(pfd[1]);
    if (devnull >= 0) close(devnull);
    if (rc != 0 || pid <= 0) {
        close(pfd[0]);
        if (err_out) *err_out = "Failed to launch /usr/bin/security";
        return false;
    }

    int fl = fcntl(pfd[0], F_GETFL, 0);
    if (fl >= 0) (void)fcntl(pfd[0], F_SETFL, fl | O_NONBLOCK);

    size_t cap = 4096;
    size_t got = 0;
    uint8_t *buf = (uint8_t *)malloc(cap);
    if (!buf) {
        close(pfd[0]);
        kill(pid, SIGKILL);
        waitpid(pid, NULL, 0);
        if (err_out) *err_out = "out of memory";
        return false;
    }

    CFAbsoluteTime deadline = CFAbsoluteTimeGetCurrent() + 2.5;
    bool timed_out = false;
    bool oversized = false;
    while (true) {
        double rem = deadline - CFAbsoluteTimeGetCurrent();
        if (rem <= 0.0) { timed_out = true; break; }
        struct pollfd p = { .fd = pfd[0], .events = POLLIN, .revents = 0 };
        int ms = (int)(rem * 1000.0);
        if (ms < 1) ms = 1;
        if (ms > 100) ms = 100;
        int pr = poll(&p, 1, ms);
        if (pr > 0) {
            if (p.revents & POLLIN) {
                uint8_t chunk[1024];
                ssize_t n = read(pfd[0], chunk, sizeof(chunk));
                if (n > 0) {
                    if (got + (size_t)n > BGCUA_MAX_SECRET_BYTES) {
                        secret_secure_zero(chunk, sizeof(chunk));
                        oversized = true;
                        break;
                    }
                    if (got + (size_t)n + 1 > cap) {
                        size_t next = cap * 2;
                        while (next < got + (size_t)n + 1) next *= 2;
                        uint8_t *grown = (uint8_t *)malloc(next);
                        if (!grown) {
                            secret_secure_zero(chunk, sizeof(chunk));
                            secret_secure_zero(buf, cap);
                            free(buf);
                            close(pfd[0]);
                            kill(pid, SIGKILL);
                            waitpid(pid, NULL, 0);
                            if (err_out) *err_out = "out of memory";
                            return false;
                        }
                        memcpy(grown, buf, got);
                        secret_secure_zero(buf, cap);
                        free(buf);
                        buf = grown;
                        cap = next;
                    }
                    memcpy(buf + got, chunk, (size_t)n);
                    got += (size_t)n;
                    secret_secure_zero(chunk, sizeof(chunk));
                } else if (n == 0) {
                    break;
                }
            } else if (p.revents & (POLLHUP | POLLERR | POLLNVAL)) {
                break;
            }
        }
    }
    close(pfd[0]);

    int status = 0;
    if (timed_out || oversized) {
        kill(pid, SIGKILL);
        waitpid(pid, &status, 0);
        secret_secure_zero(buf, cap);
        free(buf);
        if (err_out) *err_out = oversized ? "Keychain item exceeds 64 KiB limit" : "Keychain access timed out (Keychain may be locked or require authorization)";
        return false;
    }

    // Reap with short bound in case pipe closed just before exit
    for (int i = 0; i < 50; i++) {
        pid_t w = waitpid(pid, &status, WNOHANG);
        if (w == pid) break;
        usleep(10000);
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        secret_secure_zero(buf, cap);
        free(buf);
        if (err_out) *err_out = "Keychain item not accessible or requires authorization";
        return false;
    }

    // `security find-generic-password -w` appends a single trailing newline
    if (got > 0 && buf[got - 1] == '\n') {
        buf[got - 1] = 0;
        got--;
    }
    buf[got] = 0;
    if (out_raw) *out_raw = buf;
    else { secret_secure_zero(buf, cap); free(buf); }
    if (out_len) *out_len = got;
    return true;
}

static bool secret_read_keychain_bytes(
    NSString *service,
    NSString *account,
    NSString *jsonKey,
    int32_t trim_newline,
    uint8_t **out_bytes, size_t *out_len,
    const char **err_out
) {
    if (out_bytes) *out_bytes = NULL;
    if (out_len) *out_len = 0;
    if (!service || service.length == 0 || !account || account.length == 0) {
        if (err_out) *err_out = "keychainService and keychainAccount are required";
        return false;
    }

    // Fast in-process path via Security.framework with interaction strictly disabled so
    // background bgcua never pops a modal dialog or steals focus.
    NSMutableDictionary *query = [NSMutableDictionary dictionaryWithDictionary:@{
        (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecAttrService: service,
        (__bridge id)kSecAttrAccount: account,
        (__bridge id)kSecReturnData: @YES,
        (__bridge id)kSecMatchLimit: (__bridge id)kSecMatchLimitOne,
    }];
    LAContext *laCtx = [[LAContext alloc] init];
    laCtx.interactionNotAllowed = YES;
    query[(__bridge id)kSecUseAuthenticationContext] = laCtx;

    CFTypeRef item = NULL;
    OSStatus status = errSecSuccess;
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
    Boolean prevInteractive = true;
    (void)SecKeychainGetUserInteractionAllowed(&prevInteractive);
    (void)SecKeychainSetUserInteractionAllowed(false);
    status = SecItemCopyMatching((__bridge CFDictionaryRef)query, &item);
    (void)SecKeychainSetUserInteractionAllowed(prevInteractive);
#pragma clang diagnostic pop

    uint8_t *raw_buf = NULL;
    size_t raw_len = 0;

    if (status == errSecSuccess && item) {
        NSData *rawData = (__bridge_transfer NSData *)item;
        if (![rawData isKindOfClass:[NSData class]]) {
            if (err_out) *err_out = "Keychain item did not return data";
            return false;
        }
        if (rawData.length > BGCUA_MAX_SECRET_BYTES) {
            if (err_out) *err_out = "Keychain item exceeds 64 KiB limit";
            return false;
        }
        raw_len = (size_t)rawData.length;
        raw_buf = (uint8_t *)malloc(raw_len + 1);
        if (!raw_buf) {
            if (err_out) *err_out = "out of memory";
            return false;
        }
        if (raw_len > 0 && rawData.bytes) memcpy(raw_buf, rawData.bytes, raw_len);
        raw_buf[raw_len] = 0;
    } else {
        if (item) CFRelease(item);
        if (status == errSecItemNotFound) {
            if (err_out) *err_out = "Keychain item not found";
            return false;
        }
        // Fallback for login.keychain-db items created via `security add-generic-password`
        if (!secret_read_keychain_via_security_cli(service, account, &raw_buf, &raw_len, err_out)) {
            return false;
        }
    }

    uint8_t *buf = raw_buf;
    size_t got = raw_len;
    size_t cap = raw_len + 1;

    if (jsonKey && jsonKey.length > 0) {
        NSError *jerr = nil;
        NSData *parseData = [NSData dataWithBytesNoCopy:raw_buf length:raw_len freeWhenDone:NO];
        id obj = [NSJSONSerialization JSONObjectWithData:parseData options:0 error:&jerr];
        if (![obj isKindOfClass:[NSDictionary class]]) {
            secret_secure_zero(raw_buf, raw_len + 1);
            free(raw_buf);
            if (err_out) *err_out = "Keychain item is not a JSON object";
            return false;
        }
        id field = ((NSDictionary *)obj)[jsonKey];
        if (![field isKindOfClass:[NSString class]]) {
            secret_secure_zero(raw_buf, raw_len + 1);
            free(raw_buf);
            if (err_out) *err_out = "keychainJsonKey not found or not a string in Keychain JSON";
            return false;
        }
        NSData *fieldData = [(NSString *)field dataUsingEncoding:NSUTF8StringEncoding];
        size_t flen = fieldData ? (size_t)fieldData.length : 0;
        if (flen > BGCUA_MAX_SECRET_BYTES) {
            secret_secure_zero(raw_buf, raw_len + 1);
            free(raw_buf);
            if (err_out) *err_out = "Keychain field exceeds 64 KiB limit";
            return false;
        }
        uint8_t *fbuf = (uint8_t *)malloc(flen + 1);
        if (!fbuf) {
            secret_secure_zero(raw_buf, raw_len + 1);
            free(raw_buf);
            if (err_out) *err_out = "out of memory";
            return false;
        }
        if (flen > 0 && fieldData.bytes) memcpy(fbuf, fieldData.bytes, flen);
        fbuf[flen] = 0;
        secret_secure_zero(raw_buf, raw_len + 1);
        free(raw_buf);
        buf = fbuf;
        got = flen;
        cap = flen + 1;
    }

    if (trim_newline) {
        while (got > 0 && (buf[got - 1] == '\n' || buf[got - 1] == '\r')) {
            buf[got - 1] = 0;
            got--;
        }
    }
    buf[got] = 0;

    if (got > 0) {
        secret_vault_register(buf, got);
    }
    if (out_bytes) *out_bytes = buf;
    else { secret_secure_zero(buf, cap); free(buf); }
    if (out_len) *out_len = got;
    return true;
}

static bool secret_load_from_spec(
    const uint8_t *spec_ptr, size_t spec_len,
    int32_t fallback_trim_nl, int32_t fallback_delete_after,
    uint8_t **out_bytes, size_t *out_len,
    const char **err_out
) {
    if (!spec_ptr || spec_len == 0) {
        if (err_out) *err_out = "secret source is empty";
        return false;
    }
    if (spec_ptr[0] != '{') {
        return secret_read_file_bytes(spec_ptr, spec_len, fallback_trim_nl, fallback_delete_after, out_bytes, out_len, err_out);
    }
    NSData *data = [NSData dataWithBytes:spec_ptr length:spec_len];
    id obj = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
    if (![obj isKindOfClass:[NSDictionary class]]) {
        if (err_out) *err_out = "invalid secret source spec";
        return false;
    }
    NSDictionary *d = (NSDictionary *)obj;
    NSString *kind = [d[@"kind"] isKindOfClass:[NSString class]] ? d[@"kind"] : @"";
    int32_t trim_nl = [d[@"trimNewline"] isKindOfClass:[NSNumber class]]
        ? ([d[@"trimNewline"] boolValue] ? 1 : 0) : fallback_trim_nl;
    if ([kind isEqualToString:@"file"]) {
        NSString *path = [d[@"path"] isKindOfClass:[NSString class]] ? d[@"path"] : @"";
        int32_t del = [d[@"deleteAfterRead"] isKindOfClass:[NSNumber class]]
            ? ([d[@"deleteAfterRead"] boolValue] ? 1 : 0) : fallback_delete_after;
        NSData *pd = [path dataUsingEncoding:NSUTF8StringEncoding];
        return secret_read_file_bytes((const uint8_t *)pd.bytes, (size_t)pd.length, trim_nl, del, out_bytes, out_len, err_out);
    }
    if ([kind isEqualToString:@"keychain"]) {
        NSString *svc = [d[@"service"] isKindOfClass:[NSString class]] ? d[@"service"] : @"";
        NSString *acct = [d[@"account"] isKindOfClass:[NSString class]] ? d[@"account"] : @"";
        NSString *jkey = [d[@"jsonKey"] isKindOfClass:[NSString class]] ? d[@"jsonKey"] : nil;
        return secret_read_keychain_bytes(svc, acct, jkey, trim_nl, out_bytes, out_len, err_out);
    }
    if (err_out) *err_out = "unsupported secret source kind";
    return false;
}

static BOOL str_is_masked_bullets(NSString *s) {
    if (!s || s.length == 0) return YES;
    for (NSUInteger i = 0; i < s.length; i++) {
        unichar c = [s characterAtIndex:i];
        if (c != 0x2022 && c != '*' && c != 0x25CF && c != 0x2027) return NO;
    }
    return YES;
}

static BOOL str_is_digit_formattable(NSString *s) {
    if (!s || s.length == 0) return NO;
    BOOL hasDigit = NO;
    for (NSUInteger i = 0; i < s.length; i++) {
        unichar c = [s characterAtIndex:i];
        if (c >= '0' && c <= '9') { hasDigit = YES; continue; }
        if (c == '-' || c == ' ' || c == '(' || c == ')' || c == '.' || c == '+' || c == '/') continue;
        return NO;
    }
    return hasDigit;
}

static NSString *extract_ascii_digits(NSString *s) {
    if (!s) return @"";
    NSMutableString *out = [NSMutableString stringWithCapacity:s.length];
    for (NSUInteger i = 0; i < s.length; i++) {
        unichar c = [s characterAtIndex:i];
        if (c >= '0' && c <= '9') [out appendFormat:@"%c", (char)c];
    }
    return out;
}

static BOOL str_has_ascii_letters(NSString *s) {
    if (!s) return NO;
    for (NSUInteger i = 0; i < s.length; i++) {
        unichar c = [s characterAtIndex:i];
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) return YES;
    }
    return NO;
}

// Zero-leak readback comparison: returns only {verified, mode, expectedLen, actualLen}
// without ever emitting expected or actual bytes.
static NSDictionary *secret_compare_readback(
    NSString *expectedStr,
    NSString *actualStr,
    BOOL isSecureField,
    BOOL digitsOnly
) {
    NSUInteger expLen = expectedStr ? expectedStr.length : 0;
    NSUInteger actLen = actualStr ? actualStr.length : 0;
    if (!actualStr) {
        return @{
            @"verified": @NO,
            @"mode": isSecureField ? @"masked" : @"unavailable",
            @"expectedLen": @(expLen),
            @"actualLen": @(0),
        };
    }
    if (expectedStr && [actualStr isEqualToString:expectedStr]) {
        return @{
            @"verified": @YES,
            @"mode": @"exact",
            @"expectedLen": @(expLen),
            @"actualLen": @(actLen),
        };
    }
    if (isSecureField && str_is_masked_bullets(actualStr)) {
        return @{
            @"verified": @NO,
            @"mode": @"masked",
            @"expectedLen": @(expLen),
            @"actualLen": @(actLen),
        };
    }
    BOOL tryDigits = digitsOnly || (str_is_digit_formattable(expectedStr) && !str_has_ascii_letters(actualStr));
    if (tryDigits && expectedStr) {
        NSString *ed = extract_ascii_digits(expectedStr);
        NSString *ad = extract_ascii_digits(actualStr);
        if (ed.length > 0 && [ed isEqualToString:ad]) {
            return @{
                @"verified": @YES,
                @"mode": @"digits",
                @"expectedLen": @(expLen),
                @"actualLen": @(actLen),
            };
        }
    }
    return @{
        @"verified": @NO,
        @"mode": @"mismatch",
        @"expectedLen": @(expLen),
        @"actualLen": @(actLen),
    };
}

static bool has_word_token(NSString *hay, NSString *word) {
    NSUInteger hlen = hay.length;
    NSUInteger wlen = word.length;
    if (wlen == 0 || hlen < wlen) return false;
    NSRange search = NSMakeRange(0, hlen);
    while (search.location < hlen) {
        NSRange r = [hay rangeOfString:word options:0 range:search];
        if (r.location == NSNotFound) return false;
        bool leftOk = (r.location == 0);
        if (!leftOk) {
            unichar c = [hay characterAtIndex:r.location - 1];
            leftOk = !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9'));
        }
        NSUInteger end = r.location + r.length;
        bool rightOk = (end >= hlen);
        if (!rightOk) {
            unichar c = [hay characterAtIndex:end];
            rightOk = !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9'));
        }
        if (leftOk && rightOk) return true;
        search.location = r.location + 1;
        search.length = hlen - search.location;
    }
    return false;
}

static BOOL ax_is_sensitive_field(NSString *role, NSString *subrole, NSString *title, NSString *desc) {
    if ([role isEqualToString:@"AXSecureTextField"] || [subrole isEqualToString:@"AXSecureTextField"]) return YES;
    if (![role isEqualToString:@"AXTextField"] &&
        ![role isEqualToString:@"AXTextArea"] &&
        ![role isEqualToString:@"AXComboBox"] &&
        ![role isEqualToString:@"AXSearchField"]) {
        return NO;
    }
    NSString *hay = [[NSString stringWithFormat:@"%@ %@", title ?: @"", desc ?: @""] lowercaseString];
    if (hay.length <= 1) return NO;
    static NSArray<NSString *> *substrings = nil;
    static NSArray<NSString *> *words = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        substrings = @[
            @"password", @"passcode", @"passphrase", @"social security",
            @"security code", @"card number", @"credit card", @"debit card",
            @"routing number", @"account number", @"tax id", @"one-time",
            @"verification code", @"secret key", @"api key", @"private key"
        ];
        words = @[@"ssn", @"cvv", @"cvc", @"pin", @"otp", @"2fa", @"totp", @"ein", @"itin"];
    });
    for (NSString *sub in substrings) {
        if ([hay containsString:sub]) return YES;
    }
    for (NSString *w in words) {
        if (has_word_token(hay, w)) return YES;
    }
    return NO;
}

static NSString *secret_redact_nsstring(NSString *input, BOOL allow_short_exact) {
    if (!input || input.length == 0) return input;
    pthread_mutex_lock(&g_secret_mu);
    if (g_secret_count == 0) {
        pthread_mutex_unlock(&g_secret_mu);
        return input;
    }
    NSMutableString *mut = nil;
    for (size_t i = 0; i < g_secret_count; i++) {
        size_t slen = g_secrets[i].len;
        if (slen == 0) continue;
        NSString *needle = [[NSString alloc] initWithBytes:g_secrets[i].text
                                                    length:slen
                                                  encoding:NSUTF8StringEncoding];
        if (!needle || needle.length == 0) continue;
        NSString *cur = mut ? mut : input;
        if (needle.length < 4) {
            if (allow_short_exact && [[cur stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]] isEqualToString:needle]) {
                mut = [NSMutableString stringWithString:@"[REDACTED]"];
            }
            continue;
        }
        if ([cur containsString:needle]) {
            if (!mut) mut = [input mutableCopy];
            [mut replaceOccurrencesOfString:needle
                                 withString:@"[REDACTED]"
                                    options:0
                                      range:NSMakeRange(0, mut.length)];
        }
    }
    pthread_mutex_unlock(&g_secret_mu);
    return mut ? (NSString *)mut : input;
}

uint64_t bgcua_sys_secret_validate_file(const uint8_t *path_ptr, size_t path_len) {
    @autoreleasepool {
        if (!path_ptr || path_len == 0) {
            return buf_store_json(@{ @"ok": @NO, @"error": @"valueFile path is empty" });
        }
        char *path = (char *)malloc(path_len + 1);
        if (!path) return buf_store_json(@{ @"ok": @NO, @"error": @"out of memory" });
        memcpy(path, path_ptr, path_len);
        path[path_len] = '\0';
        int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
        free(path);
        if (fd < 0) {
            NSString *msg = @"failed to open valueFile";
            if (errno == ELOOP) msg = @"valueFile must not be a symlink";
            else if (errno == ENOENT) msg = @"valueFile does not exist";
            else if (errno == EACCES) msg = @"valueFile permission denied";
            return buf_store_json(@{ @"ok": @NO, @"error": msg });
        }
        struct stat st;
        if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
            close(fd);
            return buf_store_json(@{ @"ok": @NO, @"error": @"valueFile must be a regular file" });
        }
        close(fd);
        if (st.st_size < 0 || (uint64_t)st.st_size > BGCUA_MAX_SECRET_BYTES) {
            return buf_store_json(@{ @"ok": @NO, @"error": @"valueFile exceeds 64 KiB limit" });
        }
        return buf_store_json(@{ @"ok": @YES });
    }
}

uint64_t bgcua_sys_secret_validate_spec(const uint8_t *spec_ptr, size_t spec_len) {
    @autoreleasepool {
        if (!spec_ptr || spec_len == 0) {
            return buf_store_json(@{ @"ok": @NO, @"error": @"secret source spec is empty" });
        }
        if (spec_ptr[0] != '{') {
            return bgcua_sys_secret_validate_file(spec_ptr, spec_len);
        }
        NSData *data = [NSData dataWithBytes:spec_ptr length:spec_len];
        id obj = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
        if (![obj isKindOfClass:[NSDictionary class]]) {
            return buf_store_json(@{ @"ok": @NO, @"error": @"invalid secret source spec" });
        }
        NSDictionary *d = (NSDictionary *)obj;
        NSString *kind = [d[@"kind"] isKindOfClass:[NSString class]] ? d[@"kind"] : @"";
        if ([kind isEqualToString:@"file"]) {
            NSString *path = [d[@"path"] isKindOfClass:[NSString class]] ? d[@"path"] : @"";
            NSData *pd = [path dataUsingEncoding:NSUTF8StringEncoding];
            return bgcua_sys_secret_validate_file((const uint8_t *)pd.bytes, (size_t)pd.length);
        }
        if ([kind isEqualToString:@"keychain"]) {
            NSString *svc = [d[@"service"] isKindOfClass:[NSString class]] ? d[@"service"] : @"";
            NSString *acct = [d[@"account"] isKindOfClass:[NSString class]] ? d[@"account"] : @"";
            if (svc.length == 0 || acct.length == 0) {
                return buf_store_json(@{ @"ok": @NO, @"error": @"keychainService and keychainAccount are required" });
            }
            if (svc.length > 256 || acct.length > 256) {
                return buf_store_json(@{ @"ok": @NO, @"error": @"keychainService/keychainAccount exceeds 256 characters" });
            }
            // Metadata-only existence check (does not read secret payload)
            NSDictionary *query = @{
                (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
                (__bridge id)kSecAttrService: svc,
                (__bridge id)kSecAttrAccount: acct,
                (__bridge id)kSecReturnAttributes: @YES,
                (__bridge id)kSecMatchLimit: (__bridge id)kSecMatchLimitOne,
            };
            CFTypeRef item = NULL;
            OSStatus status = SecItemCopyMatching((__bridge CFDictionaryRef)query, &item);
            if (item) CFRelease(item);
            if (status == errSecSuccess) {
                return buf_store_json(@{ @"ok": @YES });
            }
            NSString *msg = @"Failed to access Keychain item";
            if (status == errSecItemNotFound) msg = @"Keychain item not found";
            else if (status == errSecInteractionNotAllowed) msg = @"Keychain is locked or requires user interaction";
            else if (status == errSecAuthFailed || status == errSecUserCanceled) msg = @"Keychain access denied";
            return buf_store_json(@{ @"ok": @NO, @"error": msg });
        }
        return buf_store_json(@{ @"ok": @NO, @"error": @"unsupported secret source kind" });
    }
}

uint64_t bgcua_sys_verify_compare_test(
    const uint8_t *exp_ptr, size_t exp_len,
    const uint8_t *act_ptr, size_t act_len,
    int32_t is_secure, int32_t digits_only
) {
    @autoreleasepool {
        NSString *expStr = nsstr_from_slice(exp_ptr, exp_len);
        NSString *actStr = act_ptr ? nsstr_from_slice(act_ptr, act_len) : nil;
        return buf_store_json(secret_compare_readback(expStr, actStr, is_secure != 0, digits_only != 0));
    }
}

void bgcua_sys_secret_register_test(const uint8_t *val_ptr, size_t val_len) {
    secret_vault_register(val_ptr, val_len);
}

void bgcua_sys_secret_clear_all(void) {
    secret_vault_wipe_all();
}

int32_t bgcua_sys_is_sensitive_field(
    const uint8_t *role_ptr, size_t role_len,
    const uint8_t *title_ptr, size_t title_len,
    const uint8_t *desc_ptr, size_t desc_len
) {
    @autoreleasepool {
        NSString *role = nsstr_from_slice(role_ptr, role_len);
        NSString *title = nsstr_from_slice(title_ptr, title_len);
        NSString *desc = nsstr_from_slice(desc_ptr, desc_len);
        return ax_is_sensitive_field(role, nil, title, desc) ? 1 : 0;
    }
}

// JSON-aware redactor: walks JSON syntax and scrubs registered secrets ONLY inside
// JSON string values (never JSON keys, numbers, wid/pid, or rects), guaranteeing valid JSON.
uint64_t bgcua_sys_redact_json(const uint8_t *json_ptr, size_t json_len) {
    @autoreleasepool {
        if (!json_ptr || json_len == 0) return buf_store_bytes((const uint8_t *)"", 0);
        pthread_mutex_lock(&g_secret_mu);
        size_t count = g_secret_count;
        pthread_mutex_unlock(&g_secret_mu);
        if (count == 0) {
            return buf_store_bytes(json_ptr, json_len);
        }

        NSMutableData *out = [NSMutableData dataWithCapacity:json_len];
        size_t i = 0;
        while (i < json_len) {
            if (json_ptr[i] != '"') {
                size_t start = i;
                while (i < json_len && json_ptr[i] != '"') i++;
                [out appendBytes:json_ptr + start length:i - start];
                continue;
            }
            // Found start of JSON string literal
            size_t strStart = i;
            i++;
            bool escaped = false;
            while (i < json_len) {
                uint8_t c = json_ptr[i++];
                if (escaped) {
                    escaped = false;
                } else if (c == '\\') {
                    escaped = true;
                } else if (c == '"') {
                    break;
                }
            }
            size_t strEnd = i;
            // Peek ahead past whitespace to see if this string is an object key (followed by ':')
            size_t peek = strEnd;
            while (peek < json_len && (json_ptr[peek] == ' ' || json_ptr[peek] == '\t' ||
                                       json_ptr[peek] == '\n' || json_ptr[peek] == '\r')) {
                peek++;
            }
            bool isKey = (peek < json_len && json_ptr[peek] == ':');
            if (isKey) {
                [out appendBytes:json_ptr + strStart length:strEnd - strStart];
                continue;
            }
            // Decode this JSON string value, redact secrets, and re-encode safely
            NSData *tokData = [NSData dataWithBytes:json_ptr + strStart length:strEnd - strStart];
            id decoded = [NSJSONSerialization JSONObjectWithData:tokData
                                                         options:NSJSONReadingFragmentsAllowed
                                                           error:nil];
            if ([decoded isKindOfClass:[NSString class]]) {
                NSString *orig = (NSString *)decoded;
                NSString *redacted = secret_redact_nsstring(orig, YES);
                if (redacted != orig) {
                    NSData *enc = [NSJSONSerialization dataWithJSONObject:redacted
                                                                  options:(NSJSONWritingFragmentsAllowed | NSJSONWritingWithoutEscapingSlashes)
                                                                    error:nil];
                    if (enc) {
                        [out appendData:enc];
                        continue;
                    }
                }
            }
            [out appendBytes:json_ptr + strStart length:strEnd - strStart];
        }
        return buf_store_nsdata(out);
    }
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

static AXUIElementRef ax_find_sheet(AXUIElementRef axWin) {
    if (!axWin) return NULL;
    NSArray *children = ax_copy_children(axWin);
    for (id obj in children) {
        AXUIElementRef c = (__bridge AXUIElementRef)obj;
        NSString *r = ax_copy_string(c, kAXRoleAttribute);
        if ([r isEqualToString:@"AXSheet"]) {
            CFRetain(c);
            return c;
        }
    }
    return NULL;
}

static AXUIElementRef ax_resolve_scope_root(AXUIElementRef axWin, NSString *scope) {
    if (!axWin) return NULL;
    if ([scope isEqualToString:@"sheet"]) {
        return ax_find_sheet(axWin);
    }
    if ([scope isEqualToString:@"window"]) {
        CFRetain(axWin);
        return axWin;
    }
    return ax_find_content_root(axWin);
}

// Fast child ordering for AX tree walks:
// 1. Inside AXOutline/AXTable/AXBrowser, walk kAXVisibleRowsAttribute (capped at 80) instead of
//    thousands of offscreen rows (turns 16s NSOpenPanel walks into <20ms).
// 2. Inside AXWindow, walk attached AXSheet children first.
// 3. Inside AXSheet/AXSplitGroup, visit leaf/action controls (OKButton/Cancel/Where/Search)
//    before descending into AXScrollArea/AXOutline/AXTable containers.
static NSArray *ax_ordered_children(AXUIElementRef el, NSString *role, NSArray *rawChildren) {
    if ([role isEqualToString:@"AXOutline"] ||
        [role isEqualToString:@"AXTable"] ||
        [role isEqualToString:@"AXBrowser"]) {
        CFTypeRef visRef = NULL;
        if (AXUIElementCopyAttributeValue(el, kAXVisibleRowsAttribute, &visRef) == kAXErrorSuccess && visRef) {
            NSArray *vis = (__bridge_transfer NSArray *)visRef;
            if ([vis isKindOfClass:[NSArray class]] && vis.count > 0) {
                return vis.count > 80 ? [vis subarrayWithRange:NSMakeRange(0, 80)] : vis;
            }
        }
        return rawChildren.count > 80 ? [rawChildren subarrayWithRange:NSMakeRange(0, 80)] : rawChildren;
    }
    if (rawChildren.count <= 1) return rawChildren;
    if ([role isEqualToString:@"AXWindow"]) {
        NSMutableArray *sheets = [NSMutableArray array];
        NSMutableArray *rest = [NSMutableArray arrayWithCapacity:rawChildren.count];
        for (id obj in rawChildren) {
            NSString *cr = ax_copy_string((__bridge AXUIElementRef)obj, kAXRoleAttribute);
            if ([cr isEqualToString:@"AXSheet"]) [sheets addObject:obj];
            else [rest addObject:obj];
        }
        if (sheets.count > 0) {
            [sheets addObjectsFromArray:rest];
            return sheets;
        }
        return rawChildren;
    }
    if (([role isEqualToString:@"AXSheet"] || [role isEqualToString:@"AXSplitGroup"]) && rawChildren.count <= 24) {
        NSMutableArray *controls = [NSMutableArray arrayWithCapacity:rawChildren.count];
        NSMutableArray *containers = [NSMutableArray arrayWithCapacity:rawChildren.count];
        for (id obj in rawChildren) {
            NSString *cr = ax_copy_string((__bridge AXUIElementRef)obj, kAXRoleAttribute);
            if ([cr isEqualToString:@"AXScrollArea"] ||
                [cr isEqualToString:@"AXOutline"] ||
                [cr isEqualToString:@"AXTable"] ||
                [cr isEqualToString:@"AXBrowser"] ||
                [cr isEqualToString:@"AXSplitGroup"]) {
                [containers addObject:obj];
            } else {
                [controls addObject:obj];
            }
        }
        if (controls.count > 0 && containers.count > 0) {
            [controls addObjectsFromArray:containers];
            return controls;
        }
    }
    return rawChildren;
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
        AXUIElementRef root = ax_resolve_scope_root(axWin, scope);
        CFRelease(axWin);
        if (!root) return 0;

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
            if (val != nil && ax_is_sensitive_field(role, subrole, title, desc)) {
                val = @"[REDACTED]";
            } else if (val != nil) {
                val = secret_redact_nsstring(val, YES);
            }
            if (title != nil) title = secret_redact_nsstring(title, NO);
            if (desc != nil) desc = secret_redact_nsstring(desc, NO);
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
                NSArray *ordered = ax_ordered_children(el, role, children);
                void (^nextWalk)(AXUIElementRef, int) = weakWalk;
                for (id cObj in ordered) {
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
        AXUIElementRef root = ax_resolve_scope_root(axWin, scope);
        CFRelease(axWin);
        if (!root) return 0;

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

        NSString *fullText = secret_redact_nsstring([lines componentsJoinedByString:@"\n"], NO);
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
            (NSString *)kAXSubroleAttribute,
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

            NSString *sub = [attrs[(NSString *)kAXSubroleAttribute] isKindOfClass:[NSString class]]
                ? attrs[(NSString *)kAXSubroleAttribute] : nil;
            NSString *t = ax_trim_str([attrs[(NSString *)kAXTitleAttribute] isKindOfClass:[NSString class]]
                ? attrs[(NSString *)kAXTitleAttribute] : nil);
            NSString *d = ax_trim_str([attrs[(NSString *)kAXDescriptionAttribute] isKindOfClass:[NSString class]]
                ? attrs[(NSString *)kAXDescriptionAttribute] : nil);
            NSString *v = ax_trim_str(ax_extract_value_string(attrs[(NSString *)kAXValueAttribute]));
            BOOL isSens = ax_is_sensitive_field(r, sub, t, d);
            NSString *safeV = (v != nil && isSens) ? @"[REDACTED]" : secret_redact_nsstring(v, YES);
            NSArray *children = [attrs[(NSString *)kAXChildrenAttribute] isKindOfClass:[NSArray class]]
                ? attrs[(NSString *)kAXChildrenAttribute] : @[];

            BOOL ok = YES;
            if (roleLow.length > 0) {
                BOOL roleHit = [[r lowercaseString] containsString:roleLow] ||
                               (sub != nil && [[sub lowercaseString] containsString:roleLow]);
                if (!roleHit) ok = NO;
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
                        secret_redact_nsstring(t, NO), secret_redact_nsstring(d, NO), safeV,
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

            NSArray *ordered = ax_ordered_children(el, r, children);
            void (^nextWalk)(AXUIElementRef, int) = weakWalk;
            for (id cObj in ordered) {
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

// ============================================================================
// Pure-AX background NSOpenPanel / NSSavePanel file_dialog driver (ZERO foregrounding)
// ============================================================================

static NSString *ax_copy_identifier(AXUIElementRef el) {
    return ax_copy_string(el, CFSTR("AXIdentifier"));
}

static NSString *ax_outline_row_label(AXUIElementRef row) {
    NSArray *cells = ax_copy_children(row);
    if (cells.count == 0) return @"";
    AXUIElementRef cell0 = (__bridge AXUIElementRef)cells[0];
    NSArray *subs = ax_copy_children(cell0);
    for (id obj in subs) {
        AXUIElementRef sub = (__bridge AXUIElementRef)obj;
        NSString *v = ax_copy_string(sub, kAXValueAttribute);
        if (v && v.length > 0) return v;
        NSString *t = ax_copy_string(sub, kAXTitleAttribute);
        if (t && t.length > 0) return t;
    }
    NSString *cv = ax_copy_string(cell0, kAXValueAttribute);
    if (cv && cv.length > 0) return cv;
    NSString *ct = ax_copy_string(cell0, kAXTitleAttribute);
    return ct ?: @"";
}

static NSInteger ax_row_disclosure_level(AXUIElementRef row) {
    CFTypeRef ref = NULL;
    if (AXUIElementCopyAttributeValue(row, kAXDisclosureLevelAttribute, &ref) == kAXErrorSuccess && ref) {
        NSNumber *n = (__bridge_transfer NSNumber *)ref;
        if ([n isKindOfClass:[NSNumber class]]) return [n integerValue];
    }
    return 0;
}

static NSArray *ax_copy_outline_rows(AXUIElementRef outline) {
    CFTypeRef ref = NULL;
    if (AXUIElementCopyAttributeValue(outline, kAXRowsAttribute, &ref) == kAXErrorSuccess && ref) {
        NSArray *rows = (__bridge_transfer NSArray *)ref;
        if ([rows isKindOfClass:[NSArray class]]) return rows;
    }
    return @[];
}

static AXUIElementRef ax_sheet_find_control(AXUIElementRef root, NSString *wantRole, NSString *wantId, NSString *wantDesc, NSString *wantTitle, int depth) {
    if (!root || depth > 7) return NULL;
    NSString *r = ax_copy_string(root, kAXRoleAttribute) ?: @"";
    BOOL roleOk = (wantRole.length == 0) || [r isEqualToString:wantRole];
    if (roleOk) {
        BOOL match = YES;
        if (wantId.length > 0) {
            NSString *ident = ax_copy_identifier(root);
            if (!ident || ![ident isEqualToString:wantId]) match = NO;
        }
        if (match && wantDesc.length > 0) {
            NSString *d = ax_copy_string(root, kAXDescriptionAttribute);
            if (!d || ![[d lowercaseString] isEqualToString:[wantDesc lowercaseString]]) match = NO;
        }
        if (match && wantTitle.length > 0) {
            NSString *t = ax_copy_string(root, kAXTitleAttribute);
            if (!t || ![[t lowercaseString] isEqualToString:[wantTitle lowercaseString]]) match = NO;
        }
        if (match) {
            CFRetain(root);
            return root;
        }
    }
    if ([r isEqualToString:@"AXOutline"] || [r isEqualToString:@"AXTable"] || [r isEqualToString:@"AXBrowser"]) {
        return NULL;
    }
    for (id obj in ax_copy_children(root)) {
        AXUIElementRef hit = ax_sheet_find_control((__bridge AXUIElementRef)obj, wantRole, wantId, wantDesc, wantTitle, depth + 1);
        if (hit) return hit;
    }
    return NULL;
}

static BOOL path_component_exists_on_disk(NSString *dirPath, NSString *name) {
    if (!dirPath || !name || name.length == 0) return NO;
    NSString *full = [dirPath stringByAppendingPathComponent:name];
    struct stat st;
    return lstat([full fileSystemRepresentation], &st) == 0;
}

static BOOL path_is_hidden_on_macos(NSString *dirPath, NSString *name) {
    if ([name hasPrefix:@"."]) return YES;
    NSString *full = [dirPath stringByAppendingPathComponent:name];
    struct stat st;
    if (lstat([full fileSystemRepresentation], &st) == 0) {
        if ((st.st_flags & UF_HIDDEN) != 0) return YES;
    }
    return NO;
}

// Drives an attached macOS NSOpenPanel / NSSavePanel AXSheet purely through AXUIElement calls
// with ZERO foregrounding, ZERO cursor movement, and ZERO focus stealing.
uint64_t bgcua_sys_ax_file_dialog(
    uint32_t wid, int32_t pid,
    const uint8_t *title_ptr, size_t title_len,
    const uint8_t *path_ptr, size_t path_len,
    int32_t confirm,
    const uint8_t *confirm_btn_ptr, size_t confirm_btn_len,
    int64_t timeout_ms
) {
    @autoreleasepool {
        CFAbsoluteTime t0 = CFAbsoluteTimeGetCurrent();
        NSString *winTitle = nsstr_from_slice(title_ptr, title_len);
        NSString *rawPath = nsstr_from_slice(path_ptr, path_len);
        NSString *wantBtn = nsstr_from_slice(confirm_btn_ptr, confirm_btn_len);
        if (timeout_ms <= 0) timeout_ms = 5000;

        if (rawPath.length == 0) {
            return buf_store_json(@{ @"ok": @NO, @"error": @"path is required for op=file_dialog" });
        }
        NSString *expanded = [rawPath stringByExpandingTildeInPath];
        while (expanded.length > 1 && [expanded hasSuffix:@"/"]) {
            expanded = [expanded substringToIndex:expanded.length - 1];
        }
        struct stat targetSt;
        if (stat([expanded fileSystemRepresentation], &targetSt) != 0) {
            return buf_store_json(@{
                @"ok": @NO,
                @"error": [NSString stringWithFormat:@"Target path does not exist: %@", expanded],
            });
        }

        AXUIElementRef axWin = ax_find_window(wid, pid, winTitle);
        if (!axWin) {
            return buf_store_json(@{ @"ok": @NO, @"error": @"Window not found for file_dialog" });
        }

        // Wait for attached AXSheet to appear
        CFAbsoluteTime deadline = CFAbsoluteTimeGetCurrent() + ((double)timeout_ms / 1000.0);
        AXUIElementRef sheet = NULL;
        while (CFAbsoluteTimeGetCurrent() < deadline) {
            sheet = ax_find_sheet(axWin);
            if (sheet) break;
            usleep(25000);
        }
        if (!sheet) {
            CFRelease(axWin);
            return buf_store_json(@{ @"ok": @NO, @"error": @"No open/save file dialog sheet attached to window" });
        }

        AXUIElementRef sidebar = ax_sheet_find_control(sheet, @"AXOutline", @"", @"sidebar", @"", 0);
        AXUIElementRef listView = ax_sheet_find_control(sheet, @"AXOutline", @"ListView", @"", @"", 0);
        if (!listView) {
            listView = ax_sheet_find_control(sheet, @"AXOutline", @"", @"list view", @"", 0);
        }
        AXUIElementRef wherePopup = ax_sheet_find_control(sheet, @"AXPopUpButton", @"where popup", @"", @"", 0);
        if (!sidebar || !listView) {
            if (sidebar) CFRelease(sidebar);
            if (listView) CFRelease(listView);
            if (wherePopup) CFRelease(wherePopup);
            CFRelease(sheet);
            CFRelease(axWin);
            return buf_store_json(@{ @"ok": @NO, @"error": @"Could not locate NSOpenPanel sidebar or ListView in AXSheet" });
        }

        // Choose deepest matching sidebar root
        NSString *home = NSHomeDirectory();
        NSString *userName = NSUserName();
        NSString *rootVol = [[NSFileManager defaultManager] displayNameAtPath:@"/"] ?: @"Macintosh HD";
        NSArray<NSDictionary<NSString *, NSString *> *> *roots = @[
            @{ @"dir": [home stringByAppendingPathComponent:@"Desktop"], @"label": @"Desktop" },
            @{ @"dir": [home stringByAppendingPathComponent:@"Documents"], @"label": @"Documents" },
            @{ @"dir": [home stringByAppendingPathComponent:@"Downloads"], @"label": @"Downloads" },
            @{ @"dir": @"/Applications", @"label": @"Applications" },
            @{ @"dir": home, @"label": userName },
            @{ @"dir": @"/", @"label": rootVol },
        ];

        NSString *chosenDir = nil;
        NSString *chosenLabel = nil;
        for (NSDictionary<NSString *, NSString *> *cand in roots) {
            NSString *dir = cand[@"dir"];
            BOOL matches = [expanded isEqualToString:dir] ||
                ([dir isEqualToString:@"/"] && [expanded hasPrefix:@"/"]) ||
                [expanded hasPrefix:[dir stringByAppendingString:@"/"]];
            if (!matches) continue;
            NSArray *sbRows = ax_copy_outline_rows(sidebar);
            for (id obj in sbRows) {
                AXUIElementRef r = (__bridge AXUIElementRef)obj;
                NSString *lbl = ax_outline_row_label(r);
                if ([lbl isEqualToString:cand[@"label"]]) {
                    (void)AXUIElementSetAttributeValue(r, kAXSelectedAttribute, kCFBooleanTrue);
                    chosenDir = dir;
                    chosenLabel = lbl;
                    break;
                }
            }
            if (chosenDir) break;
        }

        if (!chosenDir) {
            CFRelease(sidebar);
            CFRelease(listView);
            if (wherePopup) CFRelease(wherePopup);
            CFRelease(sheet);
            CFRelease(axWin);
            return buf_store_json(@{ @"ok": @NO, @"error": @"Could not match any sidebar root in NSOpenPanel" });
        }

        // Wait for Where: popup to settle on the chosen sidebar root
        CFAbsoluteTime rootDeadline = CFAbsoluteTimeGetCurrent() + 0.8;
        while (CFAbsoluteTimeGetCurrent() < rootDeadline) {
            if (wherePopup) {
                NSString *wv = ax_copy_string(wherePopup, kAXValueAttribute);
                if (wv && [wv isEqualToString:chosenLabel]) break;
            }
            usleep(25000);
        }
        usleep(80000);

        // Compute relative path components from chosenDir to expanded
        NSString *rel = @"";
        if ([expanded isEqualToString:chosenDir]) {
            rel = @"";
        } else if ([chosenDir isEqualToString:@"/"]) {
            rel = [expanded substringFromIndex:1];
        } else {
            rel = [expanded substringFromIndex:chosenDir.length + 1];
        }
        NSMutableArray<NSString *> *components = [NSMutableArray array];
        if (rel.length > 0) {
            for (NSString *c in [rel componentsSeparatedByString:@"/"]) {
                if (c.length > 0) [components addObject:c];
            }
        }

        NSString *curDiskDir = chosenDir;
        NSInteger parentIdx = -1;
        NSInteger parentLevel = -1;
        NSString *selectedLeaf = chosenLabel;

        for (NSUInteger ci = 0; ci < components.count; ci++) {
            NSString *comp = components[ci];
            BOOL isLast = (ci + 1 == components.count);
            NSInteger hitIdx = -1;
            NSInteger hitLevel = 0;
            AXUIElementRef hitRow = NULL;

            for (int pass = 0; pass < 2 && hitIdx < 0; pass++) {
                NSArray *rows = ax_copy_outline_rows(listView);
                NSInteger start = (parentIdx >= 0) ? (parentIdx + 1) : 0;
                NSMutableArray *groupHeadersToDisclose = [NSMutableArray array];

                for (NSInteger i = start; i < (NSInteger)rows.count; i++) {
                    AXUIElementRef row = (__bridge AXUIElementRef)rows[(NSUInteger)i];
                    NSInteger lvl = ax_row_disclosure_level(row);
                    if (parentIdx >= 0 && lvl <= parentLevel) break;
                    NSString *lbl = ax_outline_row_label(row);
                    if ([lbl isEqualToString:comp]) {
                        hitIdx = i;
                        hitLevel = lvl;
                        CFRetain(row);
                        hitRow = row;
                        break;
                    }
                    // Detect Finder group-by headers (e.g. "Previous 7 Days", "August"):
                    // not a real entry on disk in curDiskDir, and currently undisclosed.
                    if (pass == 0 && lvl == (parentLevel < 0 ? 0 : parentLevel + 1)) {
                        if (lbl.length > 0 && !path_component_exists_on_disk(curDiskDir, lbl)) {
                            NSNumber *disc = ax_copy_bool(row, kAXDisclosingAttribute);
                            if (disc != nil && ![disc boolValue]) {
                                [groupHeadersToDisclose addObject:(__bridge id)row];
                            }
                        }
                    }
                }
                if (hitIdx < 0 && pass == 0 && groupHeadersToDisclose.count > 0) {
                    for (id gObj in groupHeadersToDisclose) {
                        (void)AXUIElementSetAttributeValue((__bridge AXUIElementRef)gObj, kAXDisclosingAttribute, kCFBooleanTrue);
                    }
                    usleep(140000);
                } else {
                    break;
                }
            }

            if (hitIdx < 0 || !hitRow) {
                BOOL hidden = path_is_hidden_on_macos(curDiskDir, comp);
                NSString *errMsg = hidden
                    ? [NSString stringWithFormat:@"Path component '%@' is hidden in macOS NSOpenPanel (AppleShowAllFiles=false); background AX cannot traverse hidden folders without foregrounding. Use a visible path or enable AppleShowAllFiles.", comp]
                    : [NSString stringWithFormat:@"Path component '%@' not found in NSOpenPanel under '%@'", comp, curDiskDir];
                CFRelease(sidebar);
                CFRelease(listView);
                if (wherePopup) CFRelease(wherePopup);
                CFRelease(sheet);
                CFRelease(axWin);
                return buf_store_json(@{
                    @"ok": @NO,
                    @"hiddenComponent": @(hidden),
                    @"error": errMsg,
                });
            }

            if (isLast) {
                (void)AXUIElementSetAttributeValue(hitRow, kAXSelectedAttribute, kCFBooleanTrue);
                selectedLeaf = comp;
                CFRelease(hitRow);
            } else {
                NSArray *beforeRows = ax_copy_outline_rows(listView);
                NSUInteger beforeCount = beforeRows.count;
                NSNumber *alreadyDisc = ax_copy_bool(hitRow, kAXDisclosingAttribute);
                if (!alreadyDisc || ![alreadyDisc boolValue]) {
                    (void)AXUIElementSetAttributeValue(hitRow, kAXDisclosingAttribute, kCFBooleanTrue);
                    CFAbsoluteTime expDeadline = CFAbsoluteTimeGetCurrent() + 0.6;
                    while (CFAbsoluteTimeGetCurrent() < expDeadline) {
                        NSArray *curRows = ax_copy_outline_rows(listView);
                        if (curRows.count > beforeCount) break;
                        if (hitIdx + 1 < (NSInteger)curRows.count) {
                            NSInteger nextLvl = ax_row_disclosure_level((__bridge AXUIElementRef)curRows[(NSUInteger)(hitIdx + 1)]);
                            if (nextLvl > hitLevel) break;
                        }
                        usleep(20000);
                    }
                }
                CFRelease(hitRow);
                curDiskDir = [curDiskDir stringByAppendingPathComponent:comp];
                parentIdx = hitIdx;
                parentLevel = hitLevel;
            }
        }

        NSString *confirmedLabel = @"";
        if (confirm) {
            usleep(60000);
            AXUIElementRef okBtn = NULL;
            if (wantBtn.length > 0) {
                okBtn = ax_sheet_find_control(sheet, @"AXButton", @"", @"", wantBtn, 0);
            }
            if (!okBtn) {
                CFTypeRef defRef = NULL;
                if (AXUIElementCopyAttributeValue(sheet, kAXDefaultButtonAttribute, &defRef) == kAXErrorSuccess && defRef) {
                    okBtn = (AXUIElementRef)defRef;
                }
            }
            if (!okBtn) {
                okBtn = ax_sheet_find_control(sheet, @"AXButton", @"OKButton", @"", @"", 0);
            }
            if (!okBtn) {
                CFRelease(sidebar);
                CFRelease(listView);
                if (wherePopup) CFRelease(wherePopup);
                CFRelease(sheet);
                CFRelease(axWin);
                return buf_store_json(@{ @"ok": @NO, @"error": @"Selected target in NSOpenPanel, but could not find confirm/OKButton" });
            }
            confirmedLabel = ax_copy_string(okBtn, kAXTitleAttribute) ?: @"Select";
            AXError perr = AXUIElementPerformAction(okBtn, kAXPressAction);
            CFRelease(okBtn);
            if (perr != kAXErrorSuccess) {
                CFRelease(sidebar);
                CFRelease(listView);
                if (wherePopup) CFRelease(wherePopup);
                CFRelease(sheet);
                CFRelease(axWin);
                return buf_store_json(@{
                    @"ok": @NO,
                    @"error": [NSString stringWithFormat:@"AXPress on confirm button '%@' failed (code %d)", confirmedLabel, (int)perr],
                });
            }
            // Wait briefly for sheet to dismiss
            CFAbsoluteTime dismissDeadline = CFAbsoluteTimeGetCurrent() + 1.0;
            while (CFAbsoluteTimeGetCurrent() < dismissDeadline) {
                AXUIElementRef still = ax_find_sheet(axWin);
                if (!still) break;
                CFRelease(still);
                usleep(25000);
            }
        }

        CFRelease(sidebar);
        CFRelease(listView);
        if (wherePopup) CFRelease(wherePopup);
        CFRelease(sheet);
        CFRelease(axWin);

        double elapsed = round((CFAbsoluteTimeGetCurrent() - t0) * 10000.0) / 10.0;
        return buf_store_json(@{
            @"ok": @YES,
            @"method": @"ax:file_dialog",
            @"path": expanded,
            @"selected": selectedLeaf,
            @"confirmed": @(confirm != 0),
            @"confirmButton": confirmedLabel,
            @"elapsedMs": @(elapsed),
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

static BOOL ax_element_is_secure(AXUIElementRef el) {
    NSString *role = ax_copy_string(el, kAXRoleAttribute);
    NSString *sub = ax_copy_string(el, kAXSubroleAttribute);
    return ([role isEqualToString:@"AXSecureTextField"] || [sub isEqualToString:@"AXSecureTextField"]);
}

uint64_t bgcua_sys_ax_verify_value(
    uint64_t el_handle,
    const uint8_t *exp_ptr, size_t exp_len,
    int32_t digits_only
) {
    @autoreleasepool {
        AXUIElementRef el = ax_get_handle(el_handle);
        if (!el) {
            return buf_store_json(@{ @"verified": @NO, @"mode": @"unavailable", @"expectedLen": @(exp_len), @"actualLen": @(0) });
        }
        usleep(50000);
        NSString *expStr = nsstr_from_slice(exp_ptr, exp_len);
        NSString *actStr = ax_copy_string(el, kAXValueAttribute);
        return buf_store_json(secret_compare_readback(expStr, actStr, ax_element_is_secure(el), digits_only != 0));
    }
}

uint64_t bgcua_sys_ax_set_value_from_secret(
    uint64_t el_handle, uint32_t wid,
    const uint8_t *spec_ptr, size_t spec_len,
    int32_t verify, int32_t digits_only
) {
    @autoreleasepool {
        AXUIElementRef el = ax_get_handle(el_handle);
        if (!el) return buf_store_json(@{ @"ok": @NO, @"axError": @(-25200) });
        Boolean settable = false;
        AXError check = AXUIElementIsAttributeSettable(el, kAXValueAttribute, &settable);
        if (check != kAXErrorSuccess || !settable) {
            int32_t code = (check == kAXErrorSuccess) ? -25205 : (int32_t)check;
            return buf_store_json(@{ @"ok": @NO, @"axError": @(code) });
        }
        uint8_t *bytes = NULL;
        size_t len = 0;
        const char *errMsg = NULL;
        if (!secret_load_from_spec(spec_ptr, spec_len, 1, 0, &bytes, &len, &errMsg)) {
            return buf_store_json(@{ @"ok": @NO, @"axError": @(-25299), @"error": errMsg ? @(errMsg) : @"secret load failed" });
        }
        NSDictionary *r = ax_copy_rect_dict(el);
        if (r) {
            secret_record_masked_rect(wid, [r[@"x"] doubleValue], [r[@"y"] doubleValue],
                                      [r[@"w"] doubleValue], [r[@"h"] doubleValue]);
        }
        NSString *val = [[NSString alloc] initWithBytes:bytes length:len encoding:NSUTF8StringEncoding];
        secret_secure_zero(bytes, len + 1);
        free(bytes);
        if (!val) return buf_store_json(@{ @"ok": @NO, @"axError": @(-25298) });

        (void)AXUIElementSetAttributeValue(el, kAXFocusedAttribute, kCFBooleanTrue);
        AXError err = AXUIElementSetAttributeValue(el, kAXValueAttribute, (__bridge CFStringRef)val);
        NSMutableDictionary *out = [NSMutableDictionary dictionaryWithDictionary:@{
            @"ok": @(err == kAXErrorSuccess),
            @"axError": @((int32_t)err),
        }];
        if (err == kAXErrorSuccess && verify) {
            usleep(50000);
            NSString *actual = ax_copy_string(el, kAXValueAttribute);
            out[@"verification"] = secret_compare_readback(val, actual, ax_element_is_secure(el), digits_only != 0);
        }
        return buf_store_json(out);
    }
}

int32_t bgcua_sys_ax_set_value_from_file(
    uint64_t el_handle, uint32_t wid,
    const uint8_t *file_ptr, size_t file_len,
    int32_t trim_nl, int32_t delete_after
) {
    @autoreleasepool {
        AXUIElementRef el = ax_get_handle(el_handle);
        if (!el) return -25200;
        Boolean settable = false;
        AXError check = AXUIElementIsAttributeSettable(el, kAXValueAttribute, &settable);
        if (check != kAXErrorSuccess || !settable) {
            return (check == kAXErrorSuccess) ? -25205 : (int32_t)check;
        }
        uint8_t *bytes = NULL;
        size_t len = 0;
        const char *errMsg = NULL;
        if (!secret_read_file_bytes(file_ptr, file_len, trim_nl, delete_after, &bytes, &len, &errMsg)) {
            return -25299;
        }
        NSDictionary *r = ax_copy_rect_dict(el);
        if (r) {
            secret_record_masked_rect(wid, [r[@"x"] doubleValue], [r[@"y"] doubleValue],
                                      [r[@"w"] doubleValue], [r[@"h"] doubleValue]);
        }
        NSString *val = [[NSString alloc] initWithBytes:bytes length:len encoding:NSUTF8StringEncoding];
        secret_secure_zero(bytes, len + 1);
        free(bytes);
        if (!val) return -25298;
        AXError err = AXUIElementSetAttributeValue(el, kAXValueAttribute, (__bridge CFStringRef)val);
        return (int32_t)err;
    }
}

int32_t bgcua_sys_ax_focus(uint64_t el_handle) {
    @autoreleasepool {
        AXUIElementRef el = ax_get_handle(el_handle);
        if (!el) return 0;
        BgFocusSnap prev = bg_focus_snapshot();
        pid_t elPid = 0;
        (void)AXUIElementGetPid(el, &elPid);
        int32_t ok = AXUIElementSetAttributeValue(el, kAXFocusedAttribute, kCFBooleanTrue) == kAXErrorSuccess ? 1 : 0;
        if (prev.valid && elPid > 0 && prev.pid != (int32_t)elPid) {
            BgFocusSnap cur = bg_focus_snapshot();
            if (cur.valid && cur.pid == (int32_t)elPid) {
                AXUIElementRef prevAx = (prev.wid > 0) ? ax_find_window(prev.wid, prev.pid, @"") : NULL;
                bg_focus_restore_fast(&prev, prevAx, 0);
                if (prevAx) CFRelease(prevAx);
            }
        }
        return ok;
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
    @autoreleasepool {
        BgFocusSnap prev = bg_focus_snapshot();
        BgFocusGuard guard;
        BOOL guardActive = NO;
        if (prev.valid && pid > 0 && (prev.pid != pid || (wid > 0 && prev.wid != wid))) {
            bg_focus_guard_start(&guard, prev, (pid_t)pid, nil, (prev.wid != wid) ? wid : 0);
            guardActive = YES;
        }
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
        if (guardActive) {
            usleep(30000);
            bg_focus_guard_stop(&guard);
        }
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

uint64_t bgcua_sys_type_text_from_secret(
    int32_t pid, uint32_t wid, uint64_t el_handle,
    const uint8_t *spec_ptr, size_t spec_len,
    int32_t verify, int32_t digits_only
) {
    @autoreleasepool {
        uint8_t *bytes = NULL;
        size_t len = 0;
        const char *errMsg = NULL;
        if (!secret_load_from_spec(spec_ptr, spec_len, 1, 0, &bytes, &len, &errMsg)) {
            return buf_store_json(@{ @"ok": @NO, @"error": errMsg ? @(errMsg) : @"secret load failed" });
        }
        AXUIElementRef el = ax_get_handle(el_handle);
        if (el) {
            NSDictionary *r = ax_copy_rect_dict(el);
            if (r) {
                secret_record_masked_rect(wid, [r[@"x"] doubleValue], [r[@"y"] doubleValue],
                                          [r[@"w"] doubleValue], [r[@"h"] doubleValue]);
            }
        }
        NSString *text = [[NSString alloc] initWithBytes:bytes length:len encoding:NSUTF8StringEncoding];
        secret_secure_zero(bytes, len + 1);
        free(bytes);
        if (!text) return buf_store_json(@{ @"ok": @NO });

        CGEventSourceRef src = CGEventSourceCreate(kCGEventSourceStateHIDSystemState);
        int32_t ok = 1;
        NSUInteger ulen = text.length;
        for (NSUInteger i = 0; i < ulen; i++) {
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
        NSMutableDictionary *out = [NSMutableDictionary dictionaryWithDictionary:@{ @"ok": @(ok != 0) }];
        if (ok && verify && el) {
            usleep(50000);
            NSString *actual = ax_copy_string(el, kAXValueAttribute);
            out[@"verification"] = secret_compare_readback(text, actual, ax_element_is_secure(el), digits_only != 0);
        }
        return buf_store_json(out);
    }
}

int32_t bgcua_sys_type_text_from_file(
    int32_t pid, uint32_t wid, uint64_t el_handle,
    const uint8_t *file_ptr, size_t file_len,
    int32_t trim_nl, int32_t delete_after
) {
    @autoreleasepool {
        uint8_t *bytes = NULL;
        size_t len = 0;
        const char *errMsg = NULL;
        if (!secret_read_file_bytes(file_ptr, file_len, trim_nl, delete_after, &bytes, &len, &errMsg)) {
            return 0;
        }
        AXUIElementRef el = ax_get_handle(el_handle);
        if (el) {
            NSDictionary *r = ax_copy_rect_dict(el);
            if (r) {
                secret_record_masked_rect(wid, [r[@"x"] doubleValue], [r[@"y"] doubleValue],
                                          [r[@"w"] doubleValue], [r[@"h"] doubleValue]);
            }
        }
        NSString *text = [[NSString alloc] initWithBytes:bytes length:len encoding:NSUTF8StringEncoding];
        secret_secure_zero(bytes, len + 1);
        free(bytes);
        if (!text) return 0;

        CGEventSourceRef src = CGEventSourceCreate(kCGEventSourceStateHIDSystemState);
        int32_t ok = 1;
        NSUInteger ulen = text.length;
        for (NSUInteger i = 0; i < ulen; i++) {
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

void bgcua_sys_record_masked_rect(uint32_t wid, double x, double y, double w, double h) {
    secret_record_masked_rect(wid, x, y, w, h);
}

// Collect window-relative logical rects of visible AXSecureTextField / sensitive AXTextField
// controls + any previously valueFile-filled rects for this window so screenshots mask them.
static NSArray<NSValue *> *collect_ax_mask_rects(uint32_t wid, int32_t pid, double winX, double winY) {
    NSMutableArray<NSValue *> *out = [NSMutableArray array];
    pthread_mutex_lock(&g_secret_mu);
    for (size_t i = 0; i < g_masked_rect_count; i++) {
        BgMaskedRect r = g_masked_rects[i];
        if (r.wid == wid && r.w > 0.0 && r.h > 0.0) {
            [out addObject:[NSValue valueWithRect:NSMakeRect(r.x - winX, r.y - winY, r.w, r.h)]];
        }
    }
    pthread_mutex_unlock(&g_secret_mu);

    if (pid <= 0) return out;
    AXUIElementRef axWin = ax_find_window(wid, pid, @"");
    if (!axWin) return out;

    NSArray<NSString *> *walkAttrs = @[
        (NSString *)kAXRoleAttribute,
        (NSString *)kAXSubroleAttribute,
        (NSString *)kAXTitleAttribute,
        (NSString *)kAXDescriptionAttribute,
        (NSString *)kAXChildrenAttribute
    ];
    __block int walked = 0;
    __block void (^walk)(AXUIElementRef, int);
    __weak __block void (^weakWalk)(AXUIElementRef, int);
    walk = ^(AXUIElementRef el, int depth) {
        if (depth > 28 || walked > 3000) return;
        walked++;
        NSDictionary *attrs = ax_copy_multiple(el, walkAttrs);
        NSString *role = [attrs[(NSString *)kAXRoleAttribute] isKindOfClass:[NSString class]]
            ? attrs[(NSString *)kAXRoleAttribute] : @"";
        if ([role isEqualToString:@"AXMenuBar"]) return;
        NSString *sub = [attrs[(NSString *)kAXSubroleAttribute] isKindOfClass:[NSString class]]
            ? attrs[(NSString *)kAXSubroleAttribute] : nil;
        NSString *title = [attrs[(NSString *)kAXTitleAttribute] isKindOfClass:[NSString class]]
            ? attrs[(NSString *)kAXTitleAttribute] : nil;
        NSString *desc = [attrs[(NSString *)kAXDescriptionAttribute] isKindOfClass:[NSString class]]
            ? attrs[(NSString *)kAXDescriptionAttribute] : nil;
        if (ax_is_sensitive_field(role, sub, title, desc)) {
            NSDictionary *r = ax_copy_rect_dict(el);
            if (r) {
                double rx = [r[@"x"] doubleValue] - winX;
                double ry = [r[@"y"] doubleValue] - winY;
                double rw = [r[@"w"] doubleValue];
                double rh = [r[@"h"] doubleValue];
                if (rw > 0.0 && rh > 0.0) {
                    [out addObject:[NSValue valueWithRect:NSMakeRect(rx, ry, rw, rh)]];
                }
            }
        }
        NSArray *children = [attrs[(NSString *)kAXChildrenAttribute] isKindOfClass:[NSArray class]]
            ? attrs[(NSString *)kAXChildrenAttribute] : @[];
        void (^nextWalk)(AXUIElementRef, int) = weakWalk;
        for (id cObj in children) {
            nextWalk((__bridge AXUIElementRef)cObj, depth + 1);
        }
    };
    weakWalk = walk;
    walk(axWin, 0);
    CFRelease(axWin);
    return out;
}

static NSArray<NSValue *> *parse_mask_rects_json(const uint8_t *json_ptr, size_t json_len) {
    if (!json_ptr || json_len == 0) return @[];
    NSData *d = [NSData dataWithBytes:json_ptr length:json_len];
    id parsed = [NSJSONSerialization JSONObjectWithData:d options:0 error:nil];
    if (![parsed isKindOfClass:[NSArray class]]) return @[];
    NSMutableArray<NSValue *> *out = [NSMutableArray array];
    for (id item in (NSArray *)parsed) {
        if (![item isKindOfClass:[NSDictionary class]]) continue;
        NSDictionary *dict = (NSDictionary *)item;
        double x = [dict[@"x"] doubleValue];
        double y = [dict[@"y"] doubleValue];
        double w = [dict[@"w"] doubleValue];
        double h = [dict[@"h"] doubleValue];
        if (w > 0.0 && h > 0.0) {
            [out addObject:[NSValue valueWithRect:NSMakeRect(x, y, w, h)]];
        }
    }
    return out;
}

static BOOL write_cgimage_to_path_masked(
    CGImageRef cgImage, NSString *outPath, int32_t max_width,
    NSArray<NSValue *> *maskRects, double logicalW, double logicalH,
    size_t *outW, size_t *outH, NSString **errOut
) {
    CGImageRef imageToWrite = CGImageRetain(cgImage);
    size_t srcW = CGImageGetWidth(imageToWrite);
    size_t srcH = CGImageGetHeight(imageToWrite);
    size_t dstW = srcW;
    size_t dstH = srcH;
    BOOL needScale = (max_width > 0 && (int32_t)srcW > max_width && srcW > 0 && srcH > 0);
    if (needScale) {
        dstW = (size_t)max_width;
        dstH = (size_t)MAX(1, (int)llround((double)srcH * ((double)max_width / (double)srcW)));
    }
    BOOL needMask = (maskRects != nil && maskRects.count > 0 && dstW > 0 && dstH > 0);
    if (needScale || needMask) {
        CGColorSpaceRef cs = CGColorSpaceCreateDeviceRGB();
        CGContextRef ctx = CGBitmapContextCreate(NULL, dstW, dstH, 8, 0, cs, (uint32_t)kCGImageAlphaPremultipliedLast);
        CGColorSpaceRelease(cs);
        if (ctx) {
            CGContextSetInterpolationQuality(ctx, kCGInterpolationHigh);
            CGContextDrawImage(ctx, CGRectMake(0, 0, (CGFloat)dstW, (CGFloat)dstH), imageToWrite);
            if (needMask) {
                double refW = (logicalW > 0.0) ? logicalW : (double)srcW;
                double refH = (logicalH > 0.0) ? logicalH : (double)srcH;
                double sx = (double)dstW / refW;
                double sy = (double)dstH / refH;
                CGContextSetRGBFillColor(ctx, 0.0, 0.0, 0.0, 1.0);
                for (NSValue *v in maskRects) {
                    NSRect r = [v rectValue];
                    // Convert top-down logical rect to CoreGraphics bottom-up pixel rect (+2px safety pad)
                    double pad = 2.0;
                    double px = (r.origin.x - pad) * sx;
                    double pyTop = (r.origin.y - pad) * sy;
                    double pw = (r.size.width + 2.0 * pad) * sx;
                    double ph = (r.size.height + 2.0 * pad) * sy;
                    double cgY = (double)dstH - (pyTop + ph);
                    CGRect fillR = CGRectIntersection(
                        CGRectMake(px, cgY, pw, ph),
                        CGRectMake(0, 0, (CGFloat)dstW, (CGFloat)dstH)
                    );
                    if (!CGRectIsEmpty(fillR)) {
                        CGContextFillRect(ctx, fillR);
                    }
                }
            }
            CGImageRef rendered = CGBitmapContextCreateImage(ctx);
            CGContextRelease(ctx);
            if (rendered) {
                CGImageRelease(imageToWrite);
                imageToWrite = rendered;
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

uint64_t bgcua_sys_write_base64_image_masked(
    const uint8_t *b64_ptr, size_t b64_len,
    const uint8_t *out_ptr, size_t out_len,
    int32_t max_width,
    const uint8_t *rects_ptr, size_t rects_len,
    double logical_w, double logical_h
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
        NSArray<NSValue *> *maskRects = parse_mask_rects_json(rects_ptr, rects_len);
        size_t imgW = 0, imgH = 0;
        NSString *errMsg = nil;
        BOOL ok = write_cgimage_to_path_masked(img, outPath, max_width, maskRects, logical_w, logical_h, &imgW, &imgH, &errMsg);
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
            @"maskedCount": @(maskRects.count),
            @"elapsedMs": @(elapsed),
        });
    }
}

uint64_t bgcua_sys_write_base64_image(
    const uint8_t *b64_ptr, size_t b64_len,
    const uint8_t *out_ptr, size_t out_len,
    int32_t max_width
) {
    return bgcua_sys_write_base64_image_masked(b64_ptr, b64_len, out_ptr, out_len, max_width, NULL, 0, 0.0, 0.0);
}

uint64_t bgcua_sys_capture_masked(
    uint32_t wid, int32_t pid,
    const uint8_t *out_ptr, size_t out_len,
    int32_t max_width,
    const uint8_t *extra_rects_ptr, size_t extra_rects_len
) {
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

        NSMutableArray<NSValue *> *maskRects = [NSMutableArray array];
        [maskRects addObjectsFromArray:collect_ax_mask_rects(wid, pid, scWin.frame.origin.x, scWin.frame.origin.y)];
        [maskRects addObjectsFromArray:parse_mask_rects_json(extra_rects_ptr, extra_rects_len)];

        size_t imgW = 0, imgH = 0;
        NSString *errMsg = nil;
        BOOL ok = write_cgimage_to_path_masked(
            cgImage, outPath, 0, maskRects,
            scWin.frame.size.width, scWin.frame.size.height,
            &imgW, &imgH, &errMsg
        );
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
            @"maskedCount": @(maskRects.count),
            @"elapsedMs": @(elapsed),
        });
    }
}

uint64_t bgcua_sys_capture(uint32_t wid, const uint8_t *out_ptr, size_t out_len, int32_t max_width) {
    return bgcua_sys_capture_masked(wid, 0, out_ptr, out_len, max_width, NULL, 0);
}

// Helper for unit/integration tests: reads pixel RGB (0..255) at top-down (x, y) from a saved image.
int32_t bgcua_sys_image_pixel_luma(const uint8_t *path_ptr, size_t path_len, int32_t x, int32_t y) {
    @autoreleasepool {
        NSString *path = nsstr_from_slice(path_ptr, path_len);
        NSURL *url = [NSURL fileURLWithPath:path];
        CGImageSourceRef src = CGImageSourceCreateWithURL((__bridge CFURLRef)url, NULL);
        if (!src) return -1;
        CGImageRef img = CGImageSourceCreateImageAtIndex(src, 0, NULL);
        CFRelease(src);
        if (!img) return -1;
        size_t w = CGImageGetWidth(img);
        size_t h = CGImageGetHeight(img);
        if (x < 0 || y < 0 || (size_t)x >= w || (size_t)y >= h) {
            CGImageRelease(img);
            return -1;
        }
        uint8_t rgba[4] = {0, 0, 0, 0};
        CGColorSpaceRef cs = CGColorSpaceCreateDeviceRGB();
        CGContextRef ctx = CGBitmapContextCreate(rgba, 1, 1, 8, 4, cs, (uint32_t)kCGImageAlphaPremultipliedLast);
        CGColorSpaceRelease(cs);
        if (!ctx) {
            CGImageRelease(img);
            return -1;
        }
        // Shift image so top-down pixel (x, y) lands at (0, 0) of our 1x1 context
        CGFloat cgY = (CGFloat)h - 1.0 - (CGFloat)y;
        CGContextDrawImage(ctx, CGRectMake(-(CGFloat)x, -cgY, (CGFloat)w, (CGFloat)h), img);
        CGContextRelease(ctx);
        CGImageRelease(img);
        return (int32_t)((rgba[0] + rgba[1] + rgba[2]) / 3);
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

// Splices Base64(secret_file) into placeholder inside a JSON-RPC line and writes it directly
// to the child BrowserMCP pipe without the secret ever entering Blood memory. Wipes all
// transient buffers with memset_s immediately after write.
int32_t bgcua_sys_proc_write_secret(
    uint64_t handle,
    const uint8_t *tmpl_ptr, size_t tmpl_len,
    const uint8_t *ph_ptr, size_t ph_len,
    const uint8_t *file_ptr, size_t file_len,
    int32_t trim_nl, int32_t delete_after
) {
    @autoreleasepool {
        BgProc *p = proc_find(handle);
        if (!p || p->exited || p->stdin_fd < 0) return 0;
        if (!tmpl_ptr || !ph_ptr || ph_len == 0 || tmpl_len < ph_len) return 0;

        // Locate placeholder in template
        const uint8_t *match = NULL;
        for (size_t i = 0; i + ph_len <= tmpl_len; i++) {
            if (memcmp(tmpl_ptr + i, ph_ptr, ph_len) == 0) {
                match = tmpl_ptr + i;
                break;
            }
        }
        if (!match) return 0;

        uint8_t *sec_bytes = NULL;
        size_t sec_len = 0;
        const char *errMsg = NULL;
        if (!secret_load_from_spec(file_ptr, file_len, trim_nl, delete_after, &sec_bytes, &sec_len, &errMsg)) {
            return 0;
        }

        NSData *raw = [NSData dataWithBytesNoCopy:sec_bytes length:sec_len freeWhenDone:NO];
        NSData *b64Data = [raw base64EncodedDataWithOptions:0];
        const uint8_t *b64_bytes = (const uint8_t *)b64Data.bytes;
        size_t b64_len = (size_t)b64Data.length;

        size_t prefix_len = (size_t)(match - tmpl_ptr);
        size_t suffix_len = tmpl_len - prefix_len - ph_len;
        size_t total_len = prefix_len + b64_len + suffix_len;
        uint8_t *payload = (uint8_t *)malloc(total_len + 1);
        if (!payload) {
            secret_secure_zero(sec_bytes, sec_len + 1);
            free(sec_bytes);
            return 0;
        }
        memcpy(payload, tmpl_ptr, prefix_len);
        if (b64_len > 0 && b64_bytes) memcpy(payload + prefix_len, b64_bytes, b64_len);
        memcpy(payload + prefix_len + b64_len, match + ph_len, suffix_len);

        int32_t ok = bgcua_sys_proc_write(handle, payload, total_len);
        secret_secure_zero(payload, total_len);
        free(payload);
        secret_secure_zero(sec_bytes, sec_len + 1);
        free(sec_bytes);
        return ok;
    }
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

// ============================================================================
// 8. First-Party Chrome Native Messaging Host & Unix Domain Socket Bridge
// ============================================================================

#define BGCUA_NM_MAX_FRAME (32u * 1024u * 1024u)

int32_t bgcua_sys_chmod(const uint8_t *path_ptr, size_t path_len, int32_t mode) {
    if (!path_ptr || path_len == 0) return 0;
    char *path = (char *)malloc(path_len + 1);
    if (!path) return 0;
    memcpy(path, path_ptr, path_len);
    path[path_len] = '\0';
    int ok = (chmod(path, (mode_t)mode) == 0) ? 1 : 0;
    free(path);
    return ok;
}

uint64_t bgcua_sys_self_exe_path(void) {
    uint32_t sz = 0;
    (void)_NSGetExecutablePath(NULL, &sz);
    if (sz == 0) return 0;
    char *raw = (char *)malloc(sz + 1);
    if (!raw) return 0;
    if (_NSGetExecutablePath(raw, &sz) != 0) {
        free(raw);
        return 0;
    }
    char resolved[PATH_MAX];
    const char *out = realpath(raw, resolved) ? resolved : raw;
    uint64_t h = buf_store_bytes((const uint8_t *)out, strlen(out));
    free(raw);
    return h;
}

static int write_all_fd(int fd, const uint8_t *data, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = write(fd, data + sent, len - sent);
        if (n > 0) {
            sent += (size_t)n;
        } else if (n < 0 && errno == EINTR) {
            continue;
        } else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            struct pollfd pfd = { .fd = fd, .events = POLLOUT, .revents = 0 };
            if (poll(&pfd, 1, 2000) <= 0) return 0;
        } else {
            return 0;
        }
    }
    return 1;
}

static int read_exact_fd(int fd, uint8_t *dst, size_t len) {
    size_t got = 0;
    while (got < len) {
        ssize_t n = read(fd, dst + got, len - got);
        if (n > 0) {
            got += (size_t)n;
        } else if (n == 0) {
            return 0;
        } else if (errno == EINTR) {
            continue;
        } else {
            return 0;
        }
    }
    return 1;
}

static int nm_write_frame(int fd, const uint8_t *data, uint32_t len) {
    uint8_t hdr[4];
    hdr[0] = (uint8_t)(len & 0xFFu);
    hdr[1] = (uint8_t)((len >> 8) & 0xFFu);
    hdr[2] = (uint8_t)((len >> 16) & 0xFFu);
    hdr[3] = (uint8_t)((len >> 24) & 0xFFu);
    if (!write_all_fd(fd, hdr, 4)) return 0;
    return write_all_fd(fd, data, len);
}

static volatile sig_atomic_t g_nm_stop = 0;
static void nm_sig_handler(int sig) {
    (void)sig;
    g_nm_stop = 1;
}

typedef struct {
    int fd;
    uint8_t *rx;
    size_t rx_len;
    size_t rx_cap;
    int64_t pending_id;
    int waiting_reply;
} BgSockClient;

// Runs the Chrome Native Messaging host loop:
// - Binds a user-private Unix domain socket at sock_path (0600).
// - Relays newline-delimited JSON requests from local bgcua CLI/MCP clients to Chrome
//   over 4-byte LE native-messaging framing on stdout, and routes replies from stdin
//   back to the originating client socket.
int32_t bgcua_sys_native_host_run(const uint8_t *sock_ptr, size_t sock_len) {
    @autoreleasepool {
        if (!sock_ptr || sock_len == 0 || sock_len >= sizeof(((struct sockaddr_un *)0)->sun_path)) {
            return 1;
        }
        char sock_path[sizeof(((struct sockaddr_un *)0)->sun_path)];
        memcpy(sock_path, sock_ptr, sock_len);
        sock_path[sock_len] = '\0';

        NSString *nsPath = [NSString stringWithUTF8String:sock_path];
        if (nsPath) {
            NSString *dir = [nsPath stringByDeletingLastPathComponent];
            [[NSFileManager defaultManager] createDirectoryAtPath:dir
                                      withIntermediateDirectories:YES
                                                       attributes:nil
                                                            error:nil];
        }

        signal(SIGPIPE, SIG_IGN);
        g_nm_stop = 0;
        signal(SIGTERM, nm_sig_handler);
        signal(SIGINT, nm_sig_handler);

        (void)unlink(sock_path);
        int srv_fd = socket(AF_UNIX, SOCK_STREAM, 0);
        if (srv_fd < 0) return 1;

        struct sockaddr_un addr;
        memset(&addr, 0, sizeof(addr));
        addr.sun_family = AF_UNIX;
        memcpy(addr.sun_path, sock_path, sock_len + 1);
        if (bind(srv_fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
            close(srv_fd);
            return 1;
        }
        (void)chmod(sock_path, 0600);
        if (listen(srv_fd, 32) != 0) {
            close(srv_fd);
            (void)unlink(sock_path);
            return 1;
        }

        BgSockClient clients[32];
        memset(clients, 0, sizeof(clients));
        for (int i = 0; i < 32; i++) clients[i].fd = -1;
        int64_t next_id = 1;

        while (!g_nm_stop) {
            struct pollfd pfds[34];
            int p_map[34];
            int nfds = 0;

            pfds[nfds] = (struct pollfd){ .fd = STDIN_FILENO, .events = POLLIN, .revents = 0 };
            p_map[nfds++] = -1;
            pfds[nfds] = (struct pollfd){ .fd = srv_fd, .events = POLLIN, .revents = 0 };
            p_map[nfds++] = -2;

            for (int i = 0; i < 32; i++) {
                if (clients[i].fd >= 0 && !clients[i].waiting_reply) {
                    pfds[nfds] = (struct pollfd){ .fd = clients[i].fd, .events = POLLIN, .revents = 0 };
                    p_map[nfds++] = i;
                }
            }

            int pr = poll(pfds, (nfds_t)nfds, 500);
            if (pr < 0) {
                if (errno == EINTR) continue;
                break;
            }
            if (pr == 0) continue;

            // 1. Incoming reply frame from Chrome Native Messaging stdin
            if (pfds[0].revents & (POLLIN | POLLHUP | POLLERR)) {
                uint8_t hdr[4];
                if (!read_exact_fd(STDIN_FILENO, hdr, 4)) {
                    break; // Chrome closed native messaging pipe
                }
                uint32_t frame_len = (uint32_t)hdr[0]
                    | ((uint32_t)hdr[1] << 8)
                    | ((uint32_t)hdr[2] << 16)
                    | ((uint32_t)hdr[3] << 24);
                if (frame_len == 0 || frame_len > BGCUA_NM_MAX_FRAME) {
                    break;
                }
                uint8_t *payload = (uint8_t *)malloc(frame_len + 1);
                if (!payload) break;
                if (!read_exact_fd(STDIN_FILENO, payload, frame_len)) {
                    free(payload);
                    break;
                }
                payload[frame_len] = '\n';

                @autoreleasepool {
                    NSData *d = [NSData dataWithBytesNoCopy:payload length:frame_len freeWhenDone:NO];
                    id obj = [NSJSONSerialization JSONObjectWithData:d options:0 error:nil];
                    int64_t reply_id = -1;
                    if ([obj isKindOfClass:[NSDictionary class]]) {
                        NSNumber *idNum = ((NSDictionary *)obj)[@"id"];
                        if ([idNum isKindOfClass:[NSNumber class]]) reply_id = [idNum longLongValue];
                    }
                    for (int i = 0; i < 32; i++) {
                        if (clients[i].fd >= 0 && clients[i].waiting_reply && clients[i].pending_id == reply_id) {
                            (void)write_all_fd(clients[i].fd, payload, frame_len + 1);
                            close(clients[i].fd);
                            free(clients[i].rx);
                            clients[i].fd = -1;
                            clients[i].rx = NULL;
                            clients[i].rx_len = 0;
                            clients[i].rx_cap = 0;
                            clients[i].waiting_reply = 0;
                            clients[i].pending_id = 0;
                            break;
                        }
                    }
                }
                secret_secure_zero(payload, frame_len);
                free(payload);
            }

            // 2. Accept new local bgcua client connection
            if (pfds[1].revents & POLLIN) {
                int cfd = accept(srv_fd, NULL, NULL);
                if (cfd >= 0) {
                    int slot = -1;
                    for (int i = 0; i < 32; i++) {
                        if (clients[i].fd < 0) { slot = i; break; }
                    }
                    if (slot >= 0) {
                        clients[slot].fd = cfd;
                        clients[slot].rx = NULL;
                        clients[slot].rx_len = 0;
                        clients[slot].rx_cap = 0;
                        clients[slot].waiting_reply = 0;
                        clients[slot].pending_id = 0;
                    } else {
                        close(cfd);
                    }
                }
            }

            // 3. Read newline-delimited request from clients and forward to Chrome stdout
            for (int pi = 2; pi < nfds; pi++) {
                if (!(pfds[pi].revents & (POLLIN | POLLHUP | POLLERR))) continue;
                int slot = p_map[pi];
                BgSockClient *c = &clients[slot];
                if (c->fd < 0) continue;

                uint8_t tmp[4096];
                ssize_t n = read(c->fd, tmp, sizeof(tmp));
                if (n > 0) {
                    size_t need = c->rx_len + (size_t)n;
                    if (need > BGCUA_NM_MAX_FRAME) {
                        close(c->fd); free(c->rx); c->fd = -1; c->rx = NULL;
                        continue;
                    }
                    if (need > c->rx_cap) {
                        size_t next = c->rx_cap == 0 ? 4096 : c->rx_cap * 2;
                        while (next < need) next *= 2;
                        uint8_t *grown = (uint8_t *)realloc(c->rx, next);
                        if (!grown) { close(c->fd); free(c->rx); c->fd = -1; c->rx = NULL; continue; }
                        c->rx = grown;
                        c->rx_cap = next;
                    }
                    memcpy(c->rx + c->rx_len, tmp, (size_t)n);
                    c->rx_len += (size_t)n;

                    uint8_t *nl = (uint8_t *)memchr(c->rx, '\n', c->rx_len);
                    if (nl) {
                        size_t line_len = (size_t)(nl - c->rx);
                        @autoreleasepool {
                            NSData *lineData = [NSData dataWithBytesNoCopy:c->rx length:line_len freeWhenDone:NO];
                            id parsed = [NSJSONSerialization JSONObjectWithData:lineData
                                                                        options:NSJSONReadingMutableContainers
                                                                          error:nil];
                            if ([parsed isKindOfClass:[NSMutableDictionary class]]) {
                                int64_t rid = next_id++;
                                ((NSMutableDictionary *)parsed)[@"id"] = @(rid);
                                NSData *framed = [NSJSONSerialization dataWithJSONObject:parsed
                                                                                 options:NSJSONWritingWithoutEscapingSlashes
                                                                                   error:nil];
                                if (framed && framed.length <= BGCUA_NM_MAX_FRAME &&
                                    nm_write_frame(STDOUT_FILENO, (const uint8_t *)framed.bytes, (uint32_t)framed.length)) {
                                    c->pending_id = rid;
                                    c->waiting_reply = 1;
                                } else {
                                    close(c->fd); c->fd = -1;
                                }
                            } else {
                                const char *bad = "{\"ok\":false,\"error\":\"invalid request json\"}\n";
                                (void)write_all_fd(c->fd, (const uint8_t *)bad, strlen(bad));
                                close(c->fd); c->fd = -1;
                            }
                        }
                        secret_secure_zero(c->rx, c->rx_len);
                        free(c->rx);
                        c->rx = NULL;
                        c->rx_len = 0;
                        c->rx_cap = 0;
                    }
                } else {
                    close(c->fd);
                    secret_secure_zero(c->rx, c->rx_len);
                    free(c->rx);
                    c->fd = -1;
                    c->rx = NULL;
                    c->rx_len = 0;
                    c->rx_cap = 0;
                }
            }
        }

        for (int i = 0; i < 32; i++) {
            if (clients[i].fd >= 0) close(clients[i].fd);
            if (clients[i].rx) {
                secret_secure_zero(clients[i].rx, clients[i].rx_len);
                free(clients[i].rx);
            }
        }
        close(srv_fd);
        (void)unlink(sock_path);
        return 0;
    }
}

static uint64_t sock_roundtrip_connected(int fd, const uint8_t *payload, size_t payload_len, int64_t timeout_ms) {
    if (!write_all_fd(fd, payload, payload_len)) {
        close(fd);
        return 0;
    }

    CFAbsoluteTime deadline = CFAbsoluteTimeGetCurrent() + ((double)timeout_ms / 1000.0);
    uint8_t *rx = NULL;
    size_t rx_len = 0, rx_cap = 0;

    for (;;) {
        if (rx_len > 0) {
            uint8_t *nl = (uint8_t *)memchr(rx, '\n', rx_len);
            if (nl) {
                size_t line_len = (size_t)(nl - rx);
                uint64_t h = buf_store_bytes(rx, line_len);
                free(rx);
                close(fd);
                return h;
            }
        }
        double rem = deadline - CFAbsoluteTimeGetCurrent();
        if (rem <= 0.0) break;
        int poll_ms = (int)(rem * 1000.0);
        if (poll_ms < 1) poll_ms = 1;
        struct pollfd pfd = { .fd = fd, .events = POLLIN, .revents = 0 };
        int pr = poll(&pfd, 1, poll_ms);
        if (pr < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (pr == 0) continue;

        uint8_t tmp[4096];
        ssize_t n = read(fd, tmp, sizeof(tmp));
        if (n > 0) {
            size_t need = rx_len + (size_t)n;
            if (need > BGCUA_NM_MAX_FRAME) break;
            if (need > rx_cap) {
                size_t next = rx_cap == 0 ? 8192 : rx_cap * 2;
                while (next < need) next *= 2;
                uint8_t *grown = (uint8_t *)realloc(rx, next);
                if (!grown) break;
                rx = grown;
                rx_cap = next;
            }
            memcpy(rx + rx_len, tmp, (size_t)n);
            rx_len += (size_t)n;
        } else if (n == 0) {
            if (rx_len > 0) {
                uint64_t h = buf_store_bytes(rx, rx_len);
                free(rx);
                close(fd);
                return h;
            }
            break;
        } else if (errno == EINTR) {
            continue;
        } else {
            break;
        }
    }
    free(rx);
    close(fd);
    return 0;
}

static int sock_connect_unix(const char *sock_path) {
    if (!sock_path || strlen(sock_path) >= sizeof(((struct sockaddr_un *)0)->sun_path)) return -1;
    signal(SIGPIPE, SIG_IGN);
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    strncpy(addr.sun_path, sock_path, sizeof(addr.sun_path) - 1);
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static uint64_t sock_roundtrip(const char *sock_path, const uint8_t *payload, size_t payload_len, int64_t timeout_ms) {
    int fd = sock_connect_unix(sock_path);
    if (fd < 0) return 0;
    return sock_roundtrip_connected(fd, payload, payload_len, timeout_ms);
}

static BOOL sock_req_needs_focus_guard(const uint8_t *req_ptr, size_t req_len, BOOL *outIsWindowLifecycle) {
    if (outIsWindowLifecycle) *outIsWindowLifecycle = NO;
    if (!req_ptr || req_len == 0) return NO;
    NSString *s = nsstr_from_slice(req_ptr, req_len);
    if ([s containsString:@"\"cmd\":\"make_window\""] || [s containsString:@"\"cmd\":\"close_window\""]) {
        if (outIsWindowLifecycle) *outIsWindowLifecycle = YES;
        return YES;
    }
    return [s containsString:@"\"cmd\":\"load\""] ||
           [s containsString:@"\"cmd\":\"click_live\""] ||
           [s containsString:@"\"cmd\":\"fill_live\""] ||
           [s containsString:@"\"cmd\":\"click_at\""] ||
           [s containsString:@"\"cmd\":\"fill_at\""] ||
           [s containsString:@"\"cmd\":\"key\""];
}

uint64_t bgcua_sys_sock_call(
    const uint8_t *sock_ptr, size_t sock_len,
    const uint8_t *req_ptr, size_t req_len,
    int64_t timeout_ms
) {
    @autoreleasepool {
        if (!sock_ptr || sock_len == 0 || !req_ptr || req_len == 0) return 0;
        char *sock_path = (char *)malloc(sock_len + 1);
        uint8_t *payload = (uint8_t *)malloc(req_len + 1);
        if (!sock_path || !payload) {
            free(sock_path);
            free(payload);
            return 0;
        }
        memcpy(sock_path, sock_ptr, sock_len);
        sock_path[sock_len] = '\0';
        memcpy(payload, req_ptr, req_len);
        payload[req_len] = '\n';

        BOOL isLifecycle = NO;
        BOOL useGuard = sock_req_needs_focus_guard(req_ptr, req_len, &isLifecycle);
        BgFocusGuard guard;
        BOOL guardActive = NO;
        if (useGuard) {
            pid_t bPid = bg_find_running_chromium_pid();
            if (bPid > 0) {
                BgFocusSnap prev = bg_focus_snapshot();
                NSSet<NSNumber *> *beforeWids = isLifecycle ? bg_wids_for_pid(bPid) : nil;
                bg_focus_guard_start(&guard, prev, bPid, beforeWids, 0);
                guardActive = YES;
            }
        }

        uint64_t h = sock_roundtrip(sock_path, payload, req_len + 1, timeout_ms);
        if (guardActive) {
            if (isLifecycle) usleep(150000);
            bg_focus_guard_stop(&guard);
        }
        free(sock_path);
        free(payload);
        return h;
    }
}

// Splices Base64(secret_file) into placeholder inside req_tmpl, sends over the first-party
// native-host Unix socket, wipes all secret/payload buffers with memset_s, and returns the reply.
// Connects to the Unix socket BEFORE reading/deleting file_path so fallback paths stay intact
// when the native host is not running.
uint64_t bgcua_sys_sock_call_secret(
    const uint8_t *sock_ptr, size_t sock_len,
    const uint8_t *tmpl_ptr, size_t tmpl_len,
    const uint8_t *ph_ptr, size_t ph_len,
    const uint8_t *file_ptr, size_t file_len,
    int32_t trim_nl, int32_t delete_after,
    int64_t timeout_ms
) {
    @autoreleasepool {
        if (!sock_ptr || sock_len == 0 || !tmpl_ptr || !ph_ptr || ph_len == 0 || tmpl_len < ph_len) return 0;
        const uint8_t *match = NULL;
        for (size_t i = 0; i + ph_len <= tmpl_len; i++) {
            if (memcmp(tmpl_ptr + i, ph_ptr, ph_len) == 0) {
                match = tmpl_ptr + i;
                break;
            }
        }
        if (!match) return 0;

        char *sock_path = (char *)malloc(sock_len + 1);
        if (!sock_path) return 0;
        memcpy(sock_path, sock_ptr, sock_len);
        sock_path[sock_len] = '\0';
        int fd = sock_connect_unix(sock_path);
        free(sock_path);
        if (fd < 0) return 0;

        uint8_t *sec_bytes = NULL;
        size_t sec_len = 0;
        const char *errMsg = NULL;
        if (!secret_load_from_spec(file_ptr, file_len, trim_nl, delete_after, &sec_bytes, &sec_len, &errMsg)) {
            close(fd);
            return 0;
        }
        NSData *raw = [NSData dataWithBytesNoCopy:sec_bytes length:sec_len freeWhenDone:NO];
        NSData *b64Data = [raw base64EncodedDataWithOptions:0];
        const uint8_t *b64_bytes = (const uint8_t *)b64Data.bytes;
        size_t b64_len = (size_t)b64Data.length;

        size_t prefix_len = (size_t)(match - tmpl_ptr);
        size_t suffix_len = tmpl_len - prefix_len - ph_len;
        size_t total_len = prefix_len + b64_len + suffix_len + 1;
        uint8_t *payload = (uint8_t *)malloc(total_len);
        if (!payload) {
            close(fd);
            secret_secure_zero(sec_bytes, sec_len + 1);
            free(sec_bytes);
            return 0;
        }
        memcpy(payload, tmpl_ptr, prefix_len);
        if (b64_len > 0 && b64_bytes) memcpy(payload + prefix_len, b64_bytes, b64_len);
        memcpy(payload + prefix_len + b64_len, match + ph_len, suffix_len);
        payload[total_len - 1] = '\n';

        BgFocusGuard guard;
        BOOL guardActive = NO;
        pid_t bPid = bg_find_running_chromium_pid();
        if (bPid > 0) {
            bg_focus_guard_start(&guard, bg_focus_snapshot(), bPid, nil, 0);
            guardActive = YES;
        }

        uint64_t h = sock_roundtrip_connected(fd, payload, total_len, timeout_ms);
        if (guardActive) bg_focus_guard_stop(&guard);
        secret_secure_zero(payload, total_len);
        free(payload);
        secret_secure_zero(sec_bytes, sec_len + 1);
        free(sec_bytes);
        return h;
    }
}
