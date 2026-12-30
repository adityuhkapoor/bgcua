#include <winsock2.h>
#include <ws2tcpip.h>
#include "win_bridge_internal.h"

#include <objbase.h>
#include <oleauto.h>
#include <winhttp.h>
#include <uiautomation.h>

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <unordered_set>
#include <utility>
#include <vector>

#pragma comment(lib, "winhttp.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "oleaut32.lib")
#pragma comment(lib, "uiautomationcore.lib")

namespace {

// ============================================================================
// Browser specifications
// ============================================================================

struct BrowserSpec {
    const char *name;
    const char *bundle_id;
    const char *exe_name;
    const wchar_t *user_data_rel;
    const wchar_t *exe_rel_paths[2];
};

static const BrowserSpec kBrowsers[] = {
    {
        "Google Chrome",
        "com.google.Chrome",
        "chrome.exe",
        L"Google\\Chrome\\User Data",
        { L"Google\\Chrome\\Application\\chrome.exe", nullptr }
    },
    {
        "Microsoft Edge",
        "com.microsoft.Edge",
        "msedge.exe",
        L"Microsoft\\Edge\\User Data",
        { L"Microsoft\\Edge\\Application\\msedge.exe", nullptr }
    },
    {
        "Brave Browser",
        "com.brave.Browser",
        "brave.exe",
        L"BraveSoftware\\Brave-Browser\\User Data",
        { L"BraveSoftware\\Brave-Browser\\Application\\brave.exe", nullptr }
    },
    {
        "Vivaldi",
        "com.vivaldi.Vivaldi",
        "vivaldi.exe",
        L"Vivaldi\\User Data",
        { L"Vivaldi\\Application\\vivaldi.exe", nullptr }
    },
};

static constexpr size_t kBrowserCount = sizeof(kBrowsers) / sizeof(kBrowsers[0]);

// ============================================================================
// Small utilities
// ============================================================================

static std::string to_lower(const std::string &s) {
    return bgcua_to_lower_ascii(s);
}

static bool icontains(const std::string &hay, const std::string &needle) {
    if (needle.empty()) return true;
    return to_lower(hay).find(to_lower(needle)) != std::string::npos;
}

static bool iequals(const std::string &a, const std::string &b) {
    if (a.size() != b.size()) return false;
    return to_lower(a) == to_lower(b);
}

static std::wstring get_env_w(const wchar_t *name) {
    DWORD needed = GetEnvironmentVariableW(name, nullptr, 0);
    if (needed == 0) return L"";
    std::wstring buf(needed, L'\0');
    DWORD got = GetEnvironmentVariableW(name, &buf[0], needed);
    if (got == 0 || got >= needed) return L"";
    buf.resize(got);
    return buf;
}

static std::string read_file_utf8(const std::wstring &path) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return "";
    LARGE_INTEGER sz{};
    if (!GetFileSizeEx(h, &sz) || sz.QuadPart <= 0 || sz.QuadPart > 64 * 1024 * 1024) {
        CloseHandle(h);
        return "";
    }
    std::string out(static_cast<size_t>(sz.QuadPart), '\0');
    DWORD total = 0;
    while (total < static_cast<DWORD>(out.size())) {
        DWORD chunk = 0;
        if (!ReadFile(h, &out[total], static_cast<DWORD>(out.size()) - total, &chunk, nullptr) || chunk == 0) {
            break;
        }
        total += chunk;
    }
    CloseHandle(h);
    out.resize(total);
    return out;
}

static bool file_exists_w(const std::wstring &path) {
    DWORD attr = GetFileAttributesW(path.c_str());
    return attr != INVALID_FILE_ATTRIBUTES && !(attr & FILE_ATTRIBUTE_DIRECTORY);
}

static std::wstring join_path_w(const std::wstring &base, const std::wstring &rel) {
    if (base.empty()) return rel;
    if (base.back() == L'\\' || base.back() == L'/') return base + rel;
    return base + L"\\" + rel;
}

static std::wstring local_state_path_for(const BrowserSpec &spec) {
    std::wstring local = get_env_w(L"LOCALAPPDATA");
    if (local.empty()) return L"";
    return join_path_w(join_path_w(local, spec.user_data_rel), L"Local State");
}

static std::wstring devtools_active_port_path_for(const BrowserSpec &spec) {
    std::wstring local = get_env_w(L"LOCALAPPDATA");
    if (local.empty()) return L"";
    return join_path_w(join_path_w(local, spec.user_data_rel), L"DevToolsActivePort");
}

static std::wstring find_browser_exe(const BrowserSpec &spec) {
    const wchar_t *envRoots[] = { L"ProgramFiles", L"ProgramFiles(x86)", L"LOCALAPPDATA" };
    for (const wchar_t *env : envRoots) {
        std::wstring root = get_env_w(env);
        if (root.empty()) continue;
        for (const wchar_t *rel : spec.exe_rel_paths) {
            if (!rel) break;
            std::wstring candidate = join_path_w(root, rel);
            if (file_exists_w(candidate)) return candidate;
        }
    }
    return L"";
}

static const BrowserSpec *spec_for_exe(const std::string &exe_lower) {
    for (size_t i = 0; i < kBrowserCount; ++i) {
        if (exe_lower == kBrowsers[i].exe_name) {
            return &kBrowsers[i];
        }
    }
    return nullptr;
}

static const BrowserSpec *spec_for_query(const std::string &query) {
    if (!query.empty()) {
        std::string low = to_lower(query);
        // Exact matches first
        for (size_t i = 0; i < kBrowserCount; ++i) {
            if (low == to_lower(kBrowsers[i].name) ||
                low == to_lower(kBrowsers[i].bundle_id) ||
                low == kBrowsers[i].exe_name) {
                return &kBrowsers[i];
            }
        }
        // Substring matches
        for (size_t i = 0; i < kBrowserCount; ++i) {
            if (to_lower(kBrowsers[i].name).find(low) != std::string::npos ||
                to_lower(kBrowsers[i].bundle_id).find(low) != std::string::npos ||
                std::string(kBrowsers[i].exe_name).find(low) != std::string::npos) {
                return &kBrowsers[i];
            }
        }
        return nullptr;
    }
    // Prefer first installed browser (Chrome first)
    for (size_t i = 0; i < kBrowserCount; ++i) {
        if (!find_browser_exe(kBrowsers[i]).empty()) return &kBrowsers[i];
    }
    return &kBrowsers[0];
}

static std::string jstr_lit(const std::string &s) {
    return std::string("\"") + bgcua_json_escape(s) + "\"";
}

static std::string bstr_to_utf8(BSTR bs) {
    if (!bs) return "";
    UINT len = SysStringLen(bs);
    if (len == 0) return "";
    std::wstring ws(bs, len);
    return bgcua_wstr_to_utf8(ws);
}

static std::string json_err(const std::string &msg) {
    return std::string("{\"ok\":false,\"error\":") + jstr_lit(msg) + "}";
}

// Parse "uia:<wid>:<idx>" -> true if parsed
static bool parse_uia_tab_id(const std::string &tab_id, uint32_t *out_wid, int *out_idx) {
    if (tab_id.size() < 6 || tab_id.compare(0, 4, "uia:") != 0) return false;
    size_t p1 = 4;
    size_t p2 = tab_id.find(':', p1);
    if (p2 == std::string::npos || p2 == p1) return false;
    std::string wid_s = tab_id.substr(p1, p2 - p1);
    std::string idx_s = tab_id.substr(p2 + 1);
    char *end1 = nullptr;
    unsigned long wid_v = std::strtoul(wid_s.c_str(), &end1, 10);
    if (!end1 || *end1 != '\0' || wid_v == 0) return false;
    char *end2 = nullptr;
    long idx_v = std::strtol(idx_s.c_str(), &end2, 10);
    if (!end2 || *end2 != '\0' || idx_v < 0) return false;
    if (out_wid) *out_wid = static_cast<uint32_t>(wid_v);
    if (out_idx) *out_idx = static_cast<int>(idx_v);
    return true;
}

static uint32_t parse_u32_str(const std::string &s) {
    if (s.empty()) return 0;
    char *end = nullptr;
    unsigned long v = std::strtoul(s.c_str(), &end, 10);
    if (!end || *end != '\0') return 0;
    return static_cast<uint32_t>(v);
}

static uint32_t effective_wid(uint32_t wid, const std::string &as_win, const std::string &tab_id) {
    uint32_t tab_wid = 0;
    if (parse_uia_tab_id(tab_id, &tab_wid, nullptr) && tab_wid != 0) return tab_wid;
    if (wid != 0) return wid;
    return parse_u32_str(as_win);
}

static std::wstring escape_win_cmd_arg(const std::wstring &arg) {
    std::wstring out;
    out.push_back(L'"');
    size_t backslashes = 0;
    for (wchar_t c : arg) {
        if (c == L'\\') {
            backslashes++;
        } else if (c == L'"') {
            out.append(backslashes * 2 + 1, L'\\');
            out.push_back(L'"');
            backslashes = 0;
        } else {
            out.append(backslashes, L'\\');
            out.push_back(c);
            backslashes = 0;
        }
    }
    out.append(backslashes * 2, L'\\');
    out.push_back(L'"');
    return out;
}

static std::string json_raw_field_bool(const std::string &json, const std::string &key, bool def) {
    bool v = def;
    bgcua_json_get_bool(json, key, v);
    return v ? "true" : "false";
}

// ============================================================================
// Lightweight recursive-descent JSON parser (for Local State & CDP /json/list)
// ============================================================================

struct JsonVal {
    enum Type { Null, Bool, Num, Str, Arr, Obj } type = Null;
    bool b = false;
    double n = 0.0;
    std::string s;
    std::vector<JsonVal> arr;
    std::vector<std::pair<std::string, JsonVal>> obj;

    const JsonVal *get(const std::string &key) const {
        if (type != Obj) return nullptr;
        for (const auto &kv : obj) {
            if (kv.first == key) return &kv.second;
        }
        return nullptr;
    }

    std::string as_str(const std::string &def = "") const {
        return type == Str ? s : def;
    }
};

class JsonParser {
public:
    explicit JsonParser(const std::string &input) : src_(input) {}

    bool parse(JsonVal &out) {
        skip_ws();
        if (!parse_value(out, 0)) return false;
        skip_ws();
        return true;
    }

private:
    const std::string &src_;
    size_t pos_ = 0;

    static void append_utf8(std::string &dst, uint32_t cp) {
        if (cp <= 0x7F) {
            dst.push_back(static_cast<char>(cp));
        } else if (cp <= 0x7FF) {
            dst.push_back(static_cast<char>(0xC0 | ((cp >> 6) & 0x1F)));
            dst.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        } else if (cp <= 0xFFFF) {
            dst.push_back(static_cast<char>(0xE0 | ((cp >> 12) & 0x0F)));
            dst.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
            dst.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        } else if (cp <= 0x10FFFF) {
            dst.push_back(static_cast<char>(0xF0 | ((cp >> 18) & 0x07)));
            dst.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
            dst.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
            dst.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        }
    }

    void skip_ws() {
        while (pos_ < src_.size()) {
            unsigned char c = static_cast<unsigned char>(src_[pos_]);
            if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
                ++pos_;
            } else {
                break;
            }
        }
    }

    bool parse_hex4(uint32_t &out) {
        if (pos_ + 4 > src_.size()) return false;
        uint32_t val = 0;
        for (int i = 0; i < 4; ++i) {
            char c = src_[pos_++];
            val <<= 4;
            if (c >= '0' && c <= '9') val |= static_cast<uint32_t>(c - '0');
            else if (c >= 'a' && c <= 'f') val |= static_cast<uint32_t>(c - 'a' + 10);
            else if (c >= 'A' && c <= 'F') val |= static_cast<uint32_t>(c - 'A' + 10);
            else return false;
        }
        out = val;
        return true;
    }

    bool parse_string(std::string &out) {
        if (pos_ >= src_.size() || src_[pos_] != '"') return false;
        ++pos_;
        out.clear();
        while (pos_ < src_.size()) {
            char c = src_[pos_++];
            if (c == '"') return true;
            if (c == '\\') {
                if (pos_ >= src_.size()) return false;
                char e = src_[pos_++];
                switch (e) {
                    case '"': out.push_back('"'); break;
                    case '\\': out.push_back('\\'); break;
                    case '/': out.push_back('/'); break;
                    case 'b': out.push_back('\b'); break;
                    case 'f': out.push_back('\f'); break;
                    case 'n': out.push_back('\n'); break;
                    case 'r': out.push_back('\r'); break;
                    case 't': out.push_back('\t'); break;
                    case 'u': {
                        uint32_t cp = 0;
                        if (!parse_hex4(cp)) return false;
                        if (cp >= 0xD800 && cp <= 0xDBFF && pos_ + 6 <= src_.size() &&
                            src_[pos_] == '\\' && src_[pos_ + 1] == 'u') {
                            size_t saved = pos_;
                            pos_ += 2;
                            uint32_t low = 0;
                            if (parse_hex4(low) && low >= 0xDC00 && low <= 0xDFFF) {
                                cp = 0x10000 + (((cp - 0xD800) << 10) | (low - 0xDC00));
                            } else {
                                pos_ = saved;
                            }
                        }
                        append_utf8(out, cp);
                        break;
                    }
                    default: out.push_back(e); break;
                }
            } else {
                out.push_back(c);
            }
        }
        return false;
    }

    bool parse_number(double &out) {
        size_t start = pos_;
        if (pos_ < src_.size() && src_[pos_] == '-') ++pos_;
        if (pos_ >= src_.size()) return false;
        while (pos_ < src_.size() && std::isdigit(static_cast<unsigned char>(src_[pos_]))) ++pos_;
        if (pos_ < src_.size() && src_[pos_] == '.') {
            ++pos_;
            while (pos_ < src_.size() && std::isdigit(static_cast<unsigned char>(src_[pos_]))) ++pos_;
        }
        if (pos_ < src_.size() && (src_[pos_] == 'e' || src_[pos_] == 'E')) {
            ++pos_;
            if (pos_ < src_.size() && (src_[pos_] == '+' || src_[pos_] == '-')) ++pos_;
            while (pos_ < src_.size() && std::isdigit(static_cast<unsigned char>(src_[pos_]))) ++pos_;
        }
        if (pos_ == start) return false;
        std::string num = src_.substr(start, pos_ - start);
        char *end = nullptr;
        out = std::strtod(num.c_str(), &end);
        return end != num.c_str();
    }

    bool parse_value(JsonVal &out, int depth) {
        if (depth > 64) return false;
        skip_ws();
        if (pos_ >= src_.size()) return false;
        char c = src_[pos_];
        if (c == '"') {
            out.type = JsonVal::Str;
            return parse_string(out.s);
        }
        if (c == '{') {
            out.type = JsonVal::Obj;
            ++pos_;
            skip_ws();
            if (pos_ < src_.size() && src_[pos_] == '}') {
                ++pos_;
                return true;
            }
            while (pos_ < src_.size()) {
                skip_ws();
                std::string key;
                if (!parse_string(key)) return false;
                skip_ws();
                if (pos_ >= src_.size() || src_[pos_] != ':') return false;
                ++pos_;
                JsonVal val;
                if (!parse_value(val, depth + 1)) return false;
                out.obj.emplace_back(std::move(key), std::move(val));
                skip_ws();
                if (pos_ < src_.size() && src_[pos_] == ',') {
                    ++pos_;
                    continue;
                }
                if (pos_ < src_.size() && src_[pos_] == '}') {
                    ++pos_;
                    return true;
                }
                return false;
            }
            return false;
        }
        if (c == '[') {
            out.type = JsonVal::Arr;
            ++pos_;
            skip_ws();
            if (pos_ < src_.size() && src_[pos_] == ']') {
                ++pos_;
                return true;
            }
            while (pos_ < src_.size()) {
                JsonVal elem;
                if (!parse_value(elem, depth + 1)) return false;
                out.arr.push_back(std::move(elem));
                skip_ws();
                if (pos_ < src_.size() && src_[pos_] == ',') {
                    ++pos_;
                    continue;
                }
                if (pos_ < src_.size() && src_[pos_] == ']') {
                    ++pos_;
                    return true;
                }
                return false;
            }
            return false;
        }
        if (src_.compare(pos_, 4, "true") == 0) {
            pos_ += 4;
            out.type = JsonVal::Bool;
            out.b = true;
            return true;
        }
        if (src_.compare(pos_, 5, "false") == 0) {
            pos_ += 5;
            out.type = JsonVal::Bool;
            out.b = false;
            return true;
        }
        if (src_.compare(pos_, 4, "null") == 0) {
            pos_ += 4;
            out.type = JsonVal::Null;
            return true;
        }
        if (c == '-' || std::isdigit(static_cast<unsigned char>(c))) {
            out.type = JsonVal::Num;
            return parse_number(out.n);
        }
        return false;
    }
};

// ============================================================================
// COM / UIA RAII helpers
// ============================================================================

struct ComScope {
    HRESULT hr = E_FAIL;
    ComScope() {
        hr = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    }
    ~ComScope() {
        if (hr == S_OK || hr == S_FALSE) {
            CoUninitialize();
        }
    }
    bool usable() const {
        return SUCCEEDED(hr) || hr == RPC_E_CHANGED_MODE;
    }
};

template <typename T>
struct ComPtr {
    T *ptr = nullptr;
    ComPtr() = default;
    explicit ComPtr(T *p) : ptr(p) {}
    ~ComPtr() { reset(); }
    ComPtr(const ComPtr &) = delete;
    ComPtr &operator=(const ComPtr &) = delete;
    ComPtr(ComPtr &&o) noexcept : ptr(o.ptr) { o.ptr = nullptr; }
    ComPtr &operator=(ComPtr &&o) noexcept {
        if (this != &o) {
            reset();
            ptr = o.ptr;
            o.ptr = nullptr;
        }
        return *this;
    }
    void reset(T *p = nullptr) {
        if (ptr) ptr->Release();
        ptr = p;
    }
    T **put() {
        reset();
        return &ptr;
    }
    T *operator->() const { return ptr; }
    explicit operator bool() const { return ptr != nullptr; }
};

struct ProfileEntry {
    std::string browser;
    std::string bundle_id;
    std::string profile_dir;
    std::string name;
    std::string email;
};

static std::vector<ProfileEntry> read_browser_profiles(const BrowserSpec &spec) {
    std::vector<ProfileEntry> out;
    std::wstring path = local_state_path_for(spec);
    if (path.empty()) return out;
    std::string raw = read_file_utf8(path);
    if (raw.empty()) return out;

    JsonVal root;
    JsonParser parser(raw);
    if (!parser.parse(root)) return out;
    const JsonVal *profile = root.get("profile");
    if (!profile) return out;
    const JsonVal *info_cache = profile->get("info_cache");
    if (!info_cache || info_cache->type != JsonVal::Obj) return out;

    for (const auto &kv : info_cache->obj) {
        if (kv.second.type != JsonVal::Obj) continue;
        ProfileEntry e;
        e.browser = spec.name;
        e.bundle_id = spec.bundle_id;
        e.profile_dir = kv.first;
        if (const JsonVal *nm = kv.second.get("name")) e.name = nm->as_str();
        if (const JsonVal *un = kv.second.get("user_name")) e.email = un->as_str();
        if (e.email.empty()) {
            if (const JsonVal *gn = kv.second.get("gaia_name")) e.email = gn->as_str();
        }
        if (e.name.empty()) e.name = e.profile_dir;
        out.push_back(std::move(e));
    }
    return out;
}

static std::string resolve_profile_dir(const BrowserSpec &spec, const std::string &query, std::string &out_display) {
    auto profiles = read_browser_profiles(spec);
    if (query.empty()) {
        for (const auto &p : profiles) {
            if (iequals(p.profile_dir, "Default")) {
                out_display = p.name;
                return p.profile_dir;
            }
        }
        if (!profiles.empty()) {
            out_display = profiles[0].name;
            return profiles[0].profile_dir;
        }
        out_display = "Default";
        return "Default";
    }

    // 1. Exact dir / name / email match
    for (const auto &p : profiles) {
        if (iequals(p.profile_dir, query) || iequals(p.name, query) || iequals(p.email, query)) {
            out_display = p.name;
            return p.profile_dir;
        }
    }
    // 2. Substring match on name / email / dir
    for (const auto &p : profiles) {
        if (icontains(p.profile_dir, query) || icontains(p.name, query) || icontains(p.email, query)) {
            out_display = p.name;
            return p.profile_dir;
        }
    }
    // 3. Fallback: treat query as explicit directory name
    out_display = query;
    return query;
}

// ============================================================================
// WinHTTP CDP probing
// ============================================================================

struct CdpPortCandidate {
    int port = 0;
    std::string browser;
    std::string bundle_id;
};

static std::vector<CdpPortCandidate> collect_cdp_ports() {
    std::vector<CdpPortCandidate> out;
    std::set<int> seen;

    // 1. DevToolsActivePort files
    for (size_t i = 0; i < kBrowserCount; ++i) {
        std::wstring dp = devtools_active_port_path_for(kBrowsers[i]);
        if (dp.empty()) continue;
        std::string txt = read_file_utf8(dp);
        if (txt.empty()) continue;
        size_t nl = txt.find_first_of("\r\n");
        std::string line1 = (nl == std::string::npos) ? txt : txt.substr(0, nl);
        int port = std::atoi(line1.c_str());
        if (port > 0 && port <= 65535 && seen.insert(port).second) {
            out.push_back({ port, kBrowsers[i].name, kBrowsers[i].bundle_id });
        }
    }

    // 2. Common CDP ports
    const int kCommonPorts[] = { 9222, 9223, 9333, 9224, 9225 };
    for (int port : kCommonPorts) {
        if (seen.insert(port).second) {
            out.push_back({ port, "Google Chrome", "com.google.Chrome" });
        }
    }
    return out;
}

static bool is_localhost_port_open(int port) {
    if (port <= 0 || port > 65535) return false;
    static const bool wsa_ok = []() {
        WSADATA wd{};
        return WSAStartup(MAKEWORD(2, 2), &wd) == 0;
    }();
    if (!wsa_ok) return false;

    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) return false;
    u_long nonblock = 1;
    ioctlsocket(s, FIONBIO, &nonblock);

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(static_cast<u_short>(port));

    int rc = connect(s, reinterpret_cast<const sockaddr *>(&addr), sizeof(addr));
    bool open = false;
    if (rc == 0) {
        open = true;
    } else if (WSAGetLastError() == WSAEWOULDBLOCK) {
        fd_set wfds, efds;
        FD_ZERO(&wfds);
        FD_ZERO(&efds);
        FD_SET(s, &wfds);
        FD_SET(s, &efds);
        timeval tv{};
        tv.tv_sec = 0;
        tv.tv_usec = 35000; // 35ms max for loopback
        int sel = select(0, nullptr, &wfds, &efds, &tv);
        if (sel > 0 && FD_ISSET(s, &wfds) && !FD_ISSET(s, &efds)) {
            int err = 0;
            int elen = sizeof(err);
            if (getsockopt(s, SOL_SOCKET, SO_ERROR, reinterpret_cast<char *>(&err), &elen) == 0 && err == 0) {
                open = true;
            }
        }
    }
    closesocket(s);
    return open;
}

static std::string winhttp_get_localhost(HINTERNET hSession, int port, const wchar_t *path) {
    if (!hSession || !is_localhost_port_open(port)) return "";
    HINTERNET hConn = WinHttpConnect(hSession, L"127.0.0.1", static_cast<INTERNET_PORT>(port), 0);
    if (!hConn) return "";
    HINTERNET hReq = WinHttpOpenRequest(hConn, L"GET", path, nullptr, WINHTTP_NO_REFERER,
                                        WINHTTP_DEFAULT_ACCEPT_TYPES, 0);
    if (!hReq) {
        WinHttpCloseHandle(hConn);
        return "";
    }
    DWORD retries = 0;
    WinHttpSetOption(hReq, WINHTTP_OPTION_CONNECT_RETRIES, &retries, sizeof(retries));

    std::string body;
    if (WinHttpSendRequest(hReq, WINHTTP_NO_ADDITIONAL_HEADERS, 0, WINHTTP_NO_REQUEST_DATA, 0, 0, 0) &&
        WinHttpReceiveResponse(hReq, nullptr)) {
        DWORD status = 0;
        DWORD statusSize = sizeof(status);
        if (WinHttpQueryHeaders(hReq, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                                WINHTTP_HEADER_NAME_BY_INDEX, &status, &statusSize, WINHTTP_NO_HEADER_INDEX) &&
            status == 200) {
            constexpr size_t kMaxBody = 2 * 1024 * 1024;
            DWORD avail = 0;
            while (WinHttpQueryDataAvailable(hReq, &avail) && avail > 0 && body.size() < kMaxBody) {
                size_t toRead = std::min<size_t>(avail, kMaxBody - body.size());
                size_t offset = body.size();
                body.resize(offset + toRead);
                DWORD read = 0;
                if (!WinHttpReadData(hReq, &body[offset], static_cast<DWORD>(toRead), &read) || read == 0) {
                    body.resize(offset);
                    break;
                }
                body.resize(offset + read);
            }
        }
    }
    WinHttpCloseHandle(hReq);
    WinHttpCloseHandle(hConn);
    return body;
}

// ============================================================================
// Window enumeration helpers
// ============================================================================

struct BrowserWinInfo {
    HWND hwnd = nullptr;
    uint32_t wid = 0;
    DWORD pid = 0;
    const BrowserSpec *spec = nullptr;
    std::string title;
};

static BOOL CALLBACK enum_browser_windows_proc(HWND hwnd, LPARAM lparam) {
    auto *list = reinterpret_cast<std::vector<BrowserWinInfo> *>(lparam);
    if (!IsWindowVisible(hwnd)) return TRUE;

    RECT rc{};
    if (!GetWindowRect(hwnd, &rc)) return TRUE;
    if ((rc.right - rc.left) < 100 || (rc.bottom - rc.top) < 100) return TRUE;

    wchar_t cls[128] = {};
    if (GetClassNameW(hwnd, cls, 127) <= 0) return TRUE;
    if (wcscmp(cls, L"Chrome_WidgetWin_1") != 0) return TRUE;

    DWORD pid = 0;
    GetWindowThreadProcessId(hwnd, &pid);
    if (pid == 0) return TRUE;

    std::string exe = to_lower(win_process_name(pid));
    const BrowserSpec *spec = spec_for_exe(exe);
    if (!spec) return TRUE;

    int tlen = GetWindowTextLengthW(hwnd);
    std::string title;
    if (tlen > 0) {
        std::wstring wt(static_cast<size_t>(tlen) + 1, L'\0');
        int got = GetWindowTextW(hwnd, &wt[0], tlen + 1);
        if (got > 0) {
            wt.resize(static_cast<size_t>(got));
            title = bgcua_wstr_to_utf8(wt);
        }
    }

    BrowserWinInfo info;
    info.hwnd = hwnd;
    info.wid = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(hwnd));
    info.pid = pid;
    info.spec = spec;
    info.title = std::move(title);
    list->push_back(std::move(info));
    return TRUE;
}

static std::vector<BrowserWinInfo> list_browser_windows() {
    std::vector<BrowserWinInfo> list;
    EnumWindows(enum_browser_windows_proc, reinterpret_cast<LPARAM>(&list));
    return list;
}

// ============================================================================
// UIA helpers for address bar & tabs
// ============================================================================

static bool is_address_bar_name(const std::string &name) {
    std::string low = to_lower(name);
    return low.find("address and search bar") != std::string::npos ||
           low == "address" ||
           low.find("address bar") != std::string::npos ||
           low.find("search or enter web address") != std::string::npos;
}

static bool uia_get_value_pattern_str(IUIAutomationElement *el, std::string &out) {
    if (!el) return false;
    ComPtr<IUIAutomationValuePattern> vp;
    if (FAILED(el->GetCurrentPatternAs(UIA_ValuePatternId, IID_IUIAutomationValuePattern,
                                       reinterpret_cast<void **>(vp.put()))) || !vp) {
        return false;
    }
    BSTR val = nullptr;
    if (FAILED(vp->get_CurrentValue(&val))) return false;
    out = bstr_to_utf8(val);
    if (val) SysFreeString(val);
    return true;
}

static bool uia_is_tab_selected(IUIAutomationElement *el) {
    if (!el) return false;
    ComPtr<IUIAutomationSelectionItemPattern> sp;
    if (FAILED(el->GetCurrentPatternAs(UIA_SelectionItemPatternId, IID_IUIAutomationSelectionItemPattern,
                                       reinterpret_cast<void **>(sp.put()))) || !sp) {
        return false;
    }
    BOOL selected = FALSE;
    if (FAILED(sp->get_CurrentIsSelected(&selected))) return false;
    return selected != FALSE;
}

static std::string uia_get_name(IUIAutomationElement *el) {
    if (!el) return "";
    BSTR name = nullptr;
    if (FAILED(el->get_CurrentName(&name))) return "";
    std::string out = bstr_to_utf8(name);
    if (name) SysFreeString(name);
    return out;
}

static bool uia_element_inside_document(IUIAutomation *uia, IUIAutomationTreeWalker *walker,
                                        IUIAutomationElement *el, IUIAutomationElement *root) {
    if (!walker || !el) return false;
    ComPtr<IUIAutomationElement> cur;
    if (FAILED(walker->GetParentElement(el, cur.put())) || !cur) return false;
    for (int hop = 0; hop < 20 && cur; ++hop) {
        if (uia && root) {
            BOOL same = FALSE;
            if (SUCCEEDED(uia->CompareElements(cur.ptr, root, &same)) && same) return false;
        }
        CONTROLTYPEID ct = 0;
        if (SUCCEEDED(cur->get_CurrentControlType(&ct))) {
            if (ct == UIA_DocumentControlTypeId) return true;
            if (ct == UIA_WindowControlTypeId) return false;
        }
        ComPtr<IUIAutomationElement> parent;
        if (FAILED(walker->GetParentElement(cur.ptr, parent.put())) || !parent) break;
        cur = std::move(parent);
    }
    return false;
}

static std::string uia_find_omnibox_url(IUIAutomation *uia, IUIAutomationElement *winEl,
                                        IUIAutomationElement **outOmniboxEl) {
    if (outOmniboxEl) *outOmniboxEl = nullptr;
    if (!uia || !winEl) return "";

    VARIANT vtEdit;
    VariantInit(&vtEdit);
    vtEdit.vt = VT_I4;
    vtEdit.lVal = UIA_EditControlTypeId;
    ComPtr<IUIAutomationCondition> condEdit;
    if (FAILED(uia->CreatePropertyCondition(UIA_ControlTypePropertyId, vtEdit, condEdit.put())) || !condEdit) {
        return "";
    }

    ComPtr<IUIAutomationElementArray> edits;
    if (FAILED(winEl->FindAll(TreeScope_Descendants, condEdit.ptr, edits.put())) || !edits) {
        return "";
    }

    ComPtr<IUIAutomationTreeWalker> walker;
    uia->get_ControlViewWalker(walker.put());

    int count = 0;
    edits->get_Length(&count);
    for (int i = 0; i < count; ++i) {
        ComPtr<IUIAutomationElement> el;
        if (FAILED(edits->GetElement(i, el.put())) || !el) continue;
        std::string name = uia_get_name(el.ptr);
        if (!is_address_bar_name(name)) continue;
        if (walker && uia_element_inside_document(uia, walker.ptr, el.ptr, winEl)) continue;

        std::string url;
        uia_get_value_pattern_str(el.ptr, url);
        if (outOmniboxEl) {
            el.ptr->AddRef();
            *outOmniboxEl = el.ptr;
        }
        return url;
    }
    return "";
}

struct TabItemData {
    std::string title;
    bool active = false;
};

static std::vector<TabItemData> uia_collect_tabs(IUIAutomation *uia, IUIAutomationElement *winEl) {
    std::vector<TabItemData> tabs;
    if (!uia || !winEl) return tabs;

    VARIANT vtTab;
    VariantInit(&vtTab);
    vtTab.vt = VT_I4;
    vtTab.lVal = UIA_TabItemControlTypeId;
    ComPtr<IUIAutomationCondition> condTab;
    if (FAILED(uia->CreatePropertyCondition(UIA_ControlTypePropertyId, vtTab, condTab.put())) || !condTab) {
        return tabs;
    }

    ComPtr<IUIAutomationElementArray> arr;
    if (FAILED(winEl->FindAll(TreeScope_Descendants, condTab.ptr, arr.put())) || !arr) {
        return tabs;
    }

    ComPtr<IUIAutomationTreeWalker> walker;
    uia->get_ControlViewWalker(walker.put());

    int count = 0;
    arr->get_Length(&count);
    for (int i = 0; i < count; ++i) {
        ComPtr<IUIAutomationElement> el;
        if (FAILED(arr->GetElement(i, el.put())) || !el) continue;
        if (walker && uia_element_inside_document(uia, walker.ptr, el.ptr, winEl)) continue;
        TabItemData td;
        td.title = uia_get_name(el.ptr);
        td.active = uia_is_tab_selected(el.ptr);
        tabs.push_back(std::move(td));
    }
    return tabs;
}

static bool tab_matches_filters(
    uint32_t wid,
    const std::string &browser,
    const std::string &bundle_id,
    const std::string &profile,
    const std::string &title,
    const std::string &url,
    const std::string &bFilt,
    const std::string &pFilt,
    uint32_t wid_filter,
    const std::string &tFilt,
    const std::string &uFilt
) {
    if (wid_filter > 0 && wid != wid_filter) return false;
    if (!bFilt.empty() && !icontains(browser, bFilt) && !icontains(bundle_id, bFilt)) return false;
    if (!pFilt.empty() && !icontains(profile, pFilt)) return false;
    if (!tFilt.empty() && !icontains(title, tFilt)) return false;
    if (!uFilt.empty() && !icontains(url, uFilt)) return false;
    return true;
}

static void append_tab_json(
    std::string &out,
    bool &first,
    uint32_t wid,
    uint32_t pid,
    const std::string &browser,
    const std::string &bundle_id,
    const std::string &profile,
    const std::string &tab_id,
    const std::string &title,
    const std::string &url,
    bool active,
    const std::string &as_win_id
) {
    if (!first) out.push_back(',');
    first = false;
    char hdr[128];
    std::snprintf(hdr, sizeof(hdr), "{\"wid\":%u,\"pid\":%u,\"browser\":", wid, pid);
    out += hdr;
    out += jstr_lit(browser);
    out += ",\"bundleId\":";
    out += jstr_lit(bundle_id);
    out += ",\"profile\":";
    out += jstr_lit(profile);
    out += ",\"tabId\":";
    out += jstr_lit(tab_id);
    out += ",\"title\":";
    out += jstr_lit(title);
    out += ",\"url\":";
    out += jstr_lit(url);
    out += ",\"active\":";
    out += (active ? "true" : "false");
    out += ",\"asWindowId\":";
    out += jstr_lit(as_win_id);
    out.push_back('}');
}

// macOS Carbon keycodes (matching src/macos.blood key_code_for) for win_direct_press_key_bg
static uint16_t carbon_keycode_for_name(const std::string &name) {
    std::string low = to_lower(name);
    if (low == "enter" || low == "return") return 36;
    if (low == "tab") return 48;
    if (low == "space" || low == " ") return 49;
    if (low == "delete" || low == "backspace") return 51;
    if (low == "escape" || low == "esc") return 53;
    if (low == "left" || low == "arrowleft") return 123;
    if (low == "right" || low == "arrowright") return 124;
    if (low == "down" || low == "arrowdown") return 125;
    if (low == "up" || low == "arrowup") return 126;
    if (low == "home") return 115;
    if (low == "end") return 119;
    if (low == "pageup") return 116;
    if (low == "pagedown") return 121;
    if (low.size() == 1) {
        switch (low[0]) {
            case 'a': return 0;
            case 'b': return 11;
            case 'c': return 8;
            case 'd': return 2;
            case 'e': return 14;
            case 'f': return 3;
            case 'g': return 5;
            case 'h': return 4;
            case 'i': return 34;
            case 'j': return 38;
            case 'k': return 40;
            case 'l': return 37;
            case 'm': return 46;
            case 'n': return 45;
            case 'o': return 31;
            case 'p': return 35;
            case 'q': return 12;
            case 'r': return 15;
            case 's': return 1;
            case 't': return 17;
            case 'u': return 32;
            case 'v': return 9;
            case 'w': return 13;
            case 'x': return 7;
            case 'y': return 16;
            case 'z': return 6;
            default: break;
        }
    }
    return 0xFFFF;
}

static void restore_foreground_if_changed(HWND beforeFg) {
    if (!beforeFg || !IsWindow(beforeFg)) return;
    HWND cur = GetForegroundWindow();
    if (cur == beforeFg) return;

    DWORD curTid = GetCurrentThreadId();
    DWORD beforeTid = GetWindowThreadProcessId(beforeFg, nullptr);
    DWORD fgTid = cur ? GetWindowThreadProcessId(cur, nullptr) : 0;

    if (fgTid && fgTid != curTid) AttachThreadInput(curTid, fgTid, TRUE);
    if (beforeTid && beforeTid != curTid) AttachThreadInput(curTid, beforeTid, TRUE);
    SetForegroundWindow(beforeFg);
    BringWindowToTop(beforeFg);
    if (beforeTid && beforeTid != curTid) AttachThreadInput(curTid, beforeTid, FALSE);
    if (fgTid && fgTid != curTid) AttachThreadInput(curTid, fgTid, FALSE);
}

static bool extract_ax_handle(const std::string &find_json, uint64_t &out_handle) {
    bool found = false;
    bgcua_json_get_bool(find_json, "found", found);
    if (!found) return false;
    int64_t h = 0;
    if (!bgcua_json_get_i64(find_json, "handle", h) || h <= 0) return false;
    out_handle = static_cast<uint64_t>(h);
    return true;
}

static std::string make_rpc_obj_header(const char *first_key, const std::string &first_val) {
    return std::string("{\"") + first_key + "\":" + jstr_lit(first_val);
}

} // namespace

// ============================================================================
// Direct Windows implementations
// ============================================================================

std::string win_direct_list_profiles(const std::string &browser) {
    std::string out = "[";
    bool first = true;
    std::string filt = to_lower(browser);

    for (size_t i = 0; i < kBrowserCount; ++i) {
        const BrowserSpec &spec = kBrowsers[i];
        if (!filt.empty() && !icontains(spec.name, filt) && !icontains(spec.bundle_id, filt) &&
            !icontains(spec.exe_name, filt)) {
            continue;
        }
        auto profiles = read_browser_profiles(spec);
        for (const auto &p : profiles) {
            if (!first) out.push_back(',');
            first = false;
            out += "{\"browser\":";
            out += jstr_lit(p.browser);
            out += ",\"bundleId\":";
            out += jstr_lit(p.bundle_id);
            out += ",\"profileDir\":";
            out += jstr_lit(p.profile_dir);
            out += ",\"name\":";
            out += jstr_lit(p.name);
            out += ",\"email\":";
            out += jstr_lit(p.email);
            out.push_back('}');
        }
    }
    out.push_back(']');
    return out;
}

std::string win_direct_list_tabs(
    const std::string &browser,
    const std::string &profile,
    uint32_t wid_filter,
    const std::string &title_filter,
    const std::string &url_filter
) {
    std::string bFilt = to_lower(browser);
    std::string pFilt = to_lower(profile);
    std::string tFilt = to_lower(title_filter);
    std::string uFilt = to_lower(url_filter);

    std::string out = "[";
    bool first = true;

    // 1. Probe live CDP ports (DevToolsActivePort + common ports)
    {
        HINTERNET hSession = WinHttpOpen(L"bgcua/1.0", WINHTTP_ACCESS_TYPE_NO_PROXY,
                                         WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
        if (hSession) {
            WinHttpSetTimeouts(hSession, 300, 300, 300, 300);
            DWORD retries = 0;
            WinHttpSetOption(hSession, WINHTTP_OPTION_CONNECT_RETRIES, &retries, sizeof(retries));

            auto candidates = collect_cdp_ports();
            for (const auto &cand : candidates) {
                std::string body = winhttp_get_localhost(hSession, cand.port, L"/json/list");
                if (body.empty()) continue;
                JsonVal arr;
                JsonParser parser(body);
                if (!parser.parse(arr) || arr.type != JsonVal::Arr) continue;
                for (const auto &item : arr.arr) {
                    if (item.type != JsonVal::Obj) continue;
                    const JsonVal *t = item.get("type");
                    if (!t || t->as_str() != "page") continue;
                    std::string id = item.get("id") ? item.get("id")->as_str() : "";
                    std::string title = item.get("title") ? item.get("title")->as_str() : "";
                    std::string url = item.get("url") ? item.get("url")->as_str() : "";
                    if (id.empty()) continue;
                    if (!tab_matches_filters(0, cand.browser, cand.bundle_id, "", title, url,
                                             bFilt, pFilt, wid_filter, tFilt, uFilt)) {
                        continue;
                    }
                    std::string tab_id = "cdp:" + std::to_string(cand.port) + ":" + id;
                    append_tab_json(out, first, 0, 0, cand.browser, cand.bundle_id, "",
                                    tab_id, title, url, false, "");
                }
            }
            WinHttpCloseHandle(hSession);
        }
    }

    // 2. Enumerate visible browser windows via EnumWindows + IUIAutomation
    {
        auto wins = list_browser_windows();
        if (!wins.empty()) {
            ComScope com;
            ComPtr<IUIAutomation> uia;
            if (com.usable()) {
                CoCreateInstance(CLSID_CUIAutomation, nullptr, CLSCTX_INPROC_SERVER,
                                 IID_IUIAutomation, reinterpret_cast<void **>(uia.put()));
            }

            for (const auto &bw : wins) {
                if (wid_filter > 0 && bw.wid != wid_filter) continue;
                if (!bFilt.empty() && !icontains(bw.spec->name, bFilt) &&
                    !icontains(bw.spec->bundle_id, bFilt) && !icontains(bw.spec->exe_name, bFilt)) {
                    continue;
                }
                std::string prof = win_infer_chrome_profile(bw.hwnd, bw.pid, bw.title);
                std::string as_win = std::to_string(bw.wid);
                std::string active_url;
                std::vector<TabItemData> tabs;

                if (uia) {
                    ComPtr<IUIAutomationElement> winEl;
                    if (SUCCEEDED(uia->ElementFromHandle(bw.hwnd, winEl.put())) && winEl) {
                        active_url = uia_find_omnibox_url(uia.ptr, winEl.ptr, nullptr);
                        tabs = uia_collect_tabs(uia.ptr, winEl.ptr);
                    }
                }

                if (tabs.empty()) {
                    // Fallback: emit window title as single active tab
                    std::string title = bw.title;
                    if (tab_matches_filters(bw.wid, bw.spec->name, bw.spec->bundle_id, prof,
                                            title, active_url, bFilt, pFilt, wid_filter, tFilt, uFilt)) {
                        std::string tab_id = "uia:" + as_win + ":0";
                        append_tab_json(out, first, bw.wid, bw.pid, bw.spec->name,
                                        bw.spec->bundle_id, prof, tab_id, title, active_url, true, as_win);
                    }
                } else {
                    bool any_active = false;
                    for (const auto &t : tabs) {
                        if (t.active) { any_active = true; break; }
                    }
                    for (size_t i = 0; i < tabs.size(); ++i) {
                        bool is_active = tabs[i].active || (!any_active && tabs.size() == 1 && i == 0);
                        const std::string &tab_url = is_active ? active_url : std::string();
                        if (!tab_matches_filters(bw.wid, bw.spec->name, bw.spec->bundle_id, prof,
                                                tabs[i].title, tab_url, bFilt, pFilt, wid_filter, tFilt, uFilt)) {
                            continue;
                        }
                        std::string tab_id = "uia:" + as_win + ":" + std::to_string(i);
                        append_tab_json(out, first, bw.wid, bw.pid, bw.spec->name,
                                        bw.spec->bundle_id, prof, tab_id, tabs[i].title, tab_url,
                                        is_active, as_win);
                    }
                }
            }
        }
    }

    out.push_back(']');
    return out;
}

std::string win_direct_browser_open(
    const std::string &url,
    const std::string &browser,
    const std::string &profile,
    const std::string &mode,
    uint32_t target_wid,
    double x,
    double y,
    double w,
    double h,
    int64_t timeout_ms
) {
    (void)mode;
    (void)target_wid;

    HWND beforeFg = GetForegroundWindow();

    const BrowserSpec *spec = spec_for_query(browser);
    if (!spec) {
        return json_err("Unsupported browser: " + browser);
    }
    std::wstring exe = find_browser_exe(*spec);
    if (exe.empty()) {
        return json_err(std::string("Browser executable not found for ") + spec->name);
    }

    std::string profile_display;
    std::string profile_dir = resolve_profile_dir(*spec, profile, profile_display);

    // Snapshot existing browser HWNDs
    std::unordered_set<HWND> beforeHwnds;
    for (const auto &bw : list_browser_windows()) {
        beforeHwnds.insert(bw.hwnd);
    }

    // Build command line: "<exe>" --profile-directory="<dir>" --new-window "<url>"
    std::wstring cmd = escape_win_cmd_arg(exe);
    if (!profile_dir.empty()) {
        cmd += L" --profile-directory=";
        cmd += escape_win_cmd_arg(bgcua_utf8_to_wstr(profile_dir));
    }
    cmd += L" --new-window ";
    cmd += escape_win_cmd_arg(bgcua_utf8_to_wstr(url.empty() ? "about:blank" : url));

    std::vector<wchar_t> cmdBuf(cmd.begin(), cmd.end());
    cmdBuf.push_back(L'\0');

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_SHOWNOACTIVATE;

    PROCESS_INFORMATION pi{};
    BOOL launched = CreateProcessW(
        exe.c_str(),
        cmdBuf.data(),
        nullptr,
        nullptr,
        FALSE,
        0,
        nullptr,
        nullptr,
        &si,
        &pi
    );
    if (!launched) {
        return json_err(std::string("CreateProcessW failed for ") + spec->name +
                        " (err=" + std::to_string(GetLastError()) + ")");
    }
    DWORD launched_pid = pi.dwProcessId;
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);

    int64_t wait_ms = timeout_ms > 0 ? std::min<int64_t>(timeout_ms, 8000) : 8000;
    auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(wait_ms);

    HWND newHwnd = nullptr;
    DWORD newPid = launched_pid;
    while (std::chrono::steady_clock::now() < deadline) {
        auto current = list_browser_windows();
        for (const auto &bw : current) {
            if (beforeHwnds.find(bw.hwnd) == beforeHwnds.end() &&
                bw.spec && strcmp(bw.spec->exe_name, spec->exe_name) == 0) {
                newHwnd = bw.hwnd;
                newPid = bw.pid;
                break;
            }
        }
        if (newHwnd) break;
        restore_foreground_if_changed(beforeFg);
        Sleep(50);
    }

    if (!newHwnd) {
        restore_foreground_if_changed(beforeFg);
        return json_err("Timed out waiting for new browser window");
    }

    int ix = (w > 10.0) ? static_cast<int>(std::lround(x)) : 40;
    int iy = (h > 10.0) ? static_cast<int>(std::lround(y)) : 60;
    int iw = (w > 10.0) ? static_cast<int>(std::lround(w)) : 1200;
    int ih = (h > 10.0) ? static_cast<int>(std::lround(h)) : 800;

    SetWindowPos(newHwnd, HWND_BOTTOM, ix, iy, iw, ih, SWP_NOACTIVATE | SWP_SHOWWINDOW);
    restore_foreground_if_changed(beforeFg);
    Sleep(50);
    SetWindowPos(newHwnd, HWND_BOTTOM, ix, iy, iw, ih, SWP_NOACTIVATE | SWP_SHOWWINDOW);
    restore_foreground_if_changed(beforeFg);

    uint32_t newWid = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(newHwnd));
    std::string widStr = std::to_string(newWid);
    std::string tabId = "uia:" + widStr + ":0";

    std::string out;
    out += "{\"ok\":true,\"wid\":";
    out += widStr;
    out += ",\"pid\":";
    out += std::to_string(newPid);
    out += ",\"browser\":";
    out += jstr_lit(spec->name);
    out += ",\"bundleId\":";
    out += jstr_lit(spec->bundle_id);
    out += ",\"profile\":";
    out += jstr_lit(profile_display.empty() ? profile_dir : profile_display);
    out += ",\"asWindowId\":";
    out += jstr_lit(widStr);
    out += ",\"tabId\":";
    out += jstr_lit(tabId);
    out += ",\"loaded\":true,\"method\":\"win32_bg_window\"}";
    return out;
}

std::string win_direct_browser_navigate(
    uint32_t wid,
    int32_t pid,
    const std::string &bundle,
    const std::string &title,
    const std::string &as_win,
    const std::string &tab_id,
    const std::string &url,
    int64_t timeout_ms
) {
    (void)bundle;
    (void)timeout_ms;

    uint32_t eff_wid = effective_wid(wid, as_win, tab_id);
    HWND hwnd = win_find_hwnd(eff_wid, pid, title);
    if (!hwnd) {
        return json_err("Browser window not found");
    }

    HWND beforeFg = GetForegroundWindow();
    ComScope com;
    if (!com.usable()) {
        return json_err("COM initialization failed");
    }
    ComPtr<IUIAutomation> uia;
    if (FAILED(CoCreateInstance(CLSID_CUIAutomation, nullptr, CLSCTX_INPROC_SERVER,
                                IID_IUIAutomation, reinterpret_cast<void **>(uia.put()))) || !uia) {
        return json_err("Failed to create IUIAutomation instance");
    }
    ComPtr<IUIAutomationElement> winEl;
    if (FAILED(uia->ElementFromHandle(hwnd, winEl.put())) || !winEl) {
        return json_err("Failed to obtain UIA element for browser window");
    }

    ComPtr<IUIAutomationElement> omnibox;
    uia_find_omnibox_url(uia.ptr, winEl.ptr, omnibox.put());
    if (!omnibox) {
        return json_err("Address bar Edit control not found via UIA");
    }

    ComPtr<IUIAutomationValuePattern> vp;
    if (FAILED(omnibox->GetCurrentPatternAs(UIA_ValuePatternId, IID_IUIAutomationValuePattern,
                                            reinterpret_cast<void **>(vp.put()))) || !vp) {
        return json_err("Address bar does not support ValuePattern");
    }

    std::wstring wurl = bgcua_utf8_to_wstr(url);
    BSTR bstrUrl = SysAllocString(wurl.c_str());
    if (!bstrUrl) return json_err("Out of memory allocating URL BSTR");

    omnibox->SetFocus();
    HRESULT hrSet = vp->SetValue(bstrUrl);
    SysFreeString(bstrUrl);
    if (FAILED(hrSet)) {
        restore_foreground_if_changed(beforeFg);
        return json_err("ValuePattern::SetValue failed for address bar");
    }

    // Post Enter without stealing foreground focus
    PostMessageW(hwnd, WM_KEYDOWN, VK_RETURN, static_cast<LPARAM>(0x001C0001));
    PostMessageW(hwnd, WM_CHAR, static_cast<WPARAM>('\r'), static_cast<LPARAM>(0x001C0001));
    PostMessageW(hwnd, WM_KEYUP, VK_RETURN, static_cast<LPARAM>(0xC01C0001));

    restore_foreground_if_changed(beforeFg);
    return "{\"ok\":true,\"loaded\":true,\"method\":\"win32_uia_omnibox\"}";
}

std::string win_direct_browser_close(
    uint32_t wid,
    int32_t pid,
    const std::string &bundle,
    const std::string &title,
    const std::string &as_win,
    const std::string &tab_id
) {
    (void)bundle;
    uint32_t eff_wid = effective_wid(wid, as_win, tab_id);
    HWND hwnd = win_find_hwnd(eff_wid, pid, title);
    if (!hwnd) {
        return json_err("Browser window not found");
    }
    if (!PostMessageW(hwnd, WM_CLOSE, 0, 0)) {
        return json_err("PostMessageW(WM_CLOSE) failed");
    }
    return "{\"ok\":true,\"method\":\"win32_wm_close\"}";
}

std::string win_direct_tab_read_text(
    uint32_t wid,
    int32_t pid,
    const std::string &bundle,
    const std::string &title,
    const std::string &as_win,
    const std::string &tab_id,
    int32_t max_chars
) {
    (void)bundle;
    uint32_t eff_wid = effective_wid(wid, as_win, tab_id);
    int32_t eff_max = max_chars > 0 ? max_chars : 20000;
    std::string raw = win_direct_ax_read_text(eff_wid, pid, title, "content", eff_max);
    if (raw.empty()) {
        return json_err("Failed to read tab text via UIA");
    }
    bool ok = false;
    if (bgcua_json_get_bool(raw, "ok", ok) && ok) {
        std::string text;
        bgcua_json_get_str(raw, "text", text);
        std::string trunc = json_raw_field_bool(raw, "truncated", false);
        return std::string("{\"ok\":true,\"text\":") + jstr_lit(text) +
               ",\"truncated\":" + trunc + ",\"method\":\"win32_uia_tab\"}";
    }
    return raw;
}

std::string win_direct_tab_act(
    uint32_t wid,
    int32_t pid,
    const std::string &bundle,
    const std::string &title,
    const std::string &as_win,
    const std::string &tab_id,
    const std::string &op,
    const std::string &role,
    const std::string &text,
    const std::string &exact,
    int32_t nth,
    const std::string &val,
    double vx,
    double vy,
    int32_t delta_x,
    int32_t delta_y,
    const std::string &key
) {
    (void)bundle;
    uint32_t eff_wid = effective_wid(wid, as_win, tab_id);
    std::string op_low = to_lower(op);

    if (op_low == "find") {
        std::string find_json = win_direct_ax_find_live(eff_wid, pid, title, "content", role, text, exact, nth);
        uint64_t h = 0;
        if (extract_ax_handle(find_json, h)) {
            win_direct_ax_release(h);
            return "{\"ok\":true,\"method\":\"win32_uia_find\"}";
        }
        return json_err("Element not found via UIA");
    }

    if (op_low == "press") {
        std::string find_json = win_direct_ax_find_live(eff_wid, pid, title, "content", role, text, exact, nth);
        uint64_t h = 0;
        if (!extract_ax_handle(find_json, h)) {
            return json_err("Element not found for press");
        }
        std::string resp = win_direct_ax_press(h);
        win_direct_ax_release(h);
        bool ok = false;
        bgcua_json_get_bool(resp, "ok", ok);
        if (ok) {
            return "{\"ok\":true,\"method\":\"win32_uia_press\"}";
        }
        return resp.empty() ? json_err("Press failed") : resp;
    }

    if (op_low == "fill") {
        std::string find_json = win_direct_ax_find_live(eff_wid, pid, title, "content", role, text, exact, nth);
        uint64_t h = 0;
        if (!extract_ax_handle(find_json, h)) {
            return json_err("Element not found for fill");
        }
        int32_t ok = win_direct_ax_set_value(h, val);
        win_direct_ax_release(h);
        if (ok != 0) {
            return "{\"ok\":true,\"method\":\"win32_uia_fill\"}";
        }
        return json_err("Failed to set value on element");
    }

    if (op_low == "select") {
        std::string find_json = win_direct_ax_find_live(eff_wid, pid, title, "content", role, text, exact, nth);
        uint64_t h = 0;
        if (!extract_ax_handle(find_json, h)) {
            return json_err("Element not found for select");
        }
        int32_t selected = 1;
        std::string vl = to_lower(val);
        if (vl == "false" || vl == "0") selected = 0;
        std::string resp = win_direct_ax_select(h, selected);
        win_direct_ax_release(h);
        bool ok = false;
        bgcua_json_get_bool(resp, "ok", ok);
        if (ok) {
            return "{\"ok\":true,\"method\":\"win32_uia_select\"}";
        }
        return resp.empty() ? json_err("Select failed") : resp;
    }

    if (op_low == "scroll") {
        int32_t ok = win_direct_ax_scroll(eff_wid, pid, title, delta_y, delta_x);
        if (ok != 0) {
            return "{\"ok\":true,\"method\":\"win32_uia_scroll\"}";
        }
        return json_err("Scroll failed via UIA");
    }

    if (op_low == "click_at") {
        double gx = vx;
        double gy = vy;
        double wx = 0.0, wy = 0.0, ww = 0.0, wh = 0.0;
        if (win_direct_ax_web_area_rect(eff_wid, pid, title, &wx, &wy, &ww, &wh) != 0) {
            gx = wx + vx;
            gy = wy + vy;
        }
        std::string hit = win_direct_ax_click_at(eff_wid, pid, title, gx, gy);
        bool hit_ok = false;
        bgcua_json_get_bool(hit, "ok", hit_ok);
        if (hit_ok) {
            return "{\"ok\":true,\"method\":\"win32_uia_click_at\"}";
        }
        int32_t ok = win_direct_click_at(pid, eff_wid, gx, gy, 0, 0, 0);
        if (ok != 0) {
            return "{\"ok\":true,\"method\":\"win32_click_at\"}";
        }
        return json_err("click_at failed");
    }

    if (op_low == "key") {
        uint16_t kc = carbon_keycode_for_name(key);
        if (kc == 0xFFFF) {
            return json_err("Unsupported key name: " + key);
        }
        int32_t ok = win_direct_press_key_bg(pid, eff_wid, title, kc, 0);
        if (ok != 0) {
            return "{\"ok\":true,\"method\":\"win32_key_bg\"}";
        }
        return json_err("Failed to send key: " + key);
    }

    if (op_low == "type") {
        const std::string &payload = val.empty() ? text : val;
        int32_t ok = win_direct_type_text(pid, eff_wid, payload);
        if (ok != 0) {
            return "{\"ok\":true,\"method\":\"win32_type_text\"}";
        }
        return json_err("Failed to type text");
    }

    return json_err("Unsupported tab_act op: " + op);
}

std::string win_direct_tab_vcard_read(
    uint32_t wid,
    int32_t pid,
    const std::string &bundle,
    const std::string &title,
    const std::string &as_win,
    const std::string &tab_id,
    const std::string &pan_sel,
    const std::string &cvv_sel,
    const std::string &exp_sel,
    const std::string &name_sel
) {
    (void)wid; (void)pid; (void)bundle; (void)title; (void)as_win; (void)tab_id;
    (void)pan_sel; (void)cvv_sel; (void)exp_sel; (void)name_sel;
    return "{\"ok\":false,\"error\":\"vcard tab DOM requires CDP\"}";
}

std::string win_direct_tab_vcard_fill(
    uint32_t wid,
    int32_t pid,
    const std::string &bundle,
    const std::string &title,
    const std::string &as_win,
    const std::string &tab_id,
    const std::string &pan,
    const std::string &exp_mm,
    const std::string &exp_yyyy,
    const std::string &cvv,
    const std::string &name
) {
    (void)wid; (void)pid; (void)bundle; (void)title; (void)as_win; (void)tab_id;
    (void)pan; (void)exp_mm; (void)exp_yyyy; (void)cvv; (void)name;
    return "{\"ok\":false,\"error\":\"vcard tab DOM requires CDP\"}";
}

// ============================================================================
// Public C ABI entrypoints (with transparent Session-0 -> Session-1 RPC)
// ============================================================================

extern "C" {

uint64_t bgcua_sys_list_profiles(const uint8_t *browser_ptr, size_t browser_len) {
    std::string browser = bgcua_slice_to_str(browser_ptr, browser_len);
    if (bgcua_is_session0()) {
        std::string args = make_rpc_obj_header("browser", browser) + "}";
        std::string resp;
        if (bgcua_s1_rpc("list_profiles", args, resp)) return bgcua_alloc_str(resp);
        return bgcua_alloc_str("[]");
    }
    return bgcua_alloc_str(win_direct_list_profiles(browser));
}

uint64_t bgcua_sys_list_tabs(
    const uint8_t *browser_ptr, size_t browser_len,
    const uint8_t *profile_ptr, size_t profile_len,
    uint32_t wid_filter,
    const uint8_t *title_ptr, size_t title_len,
    const uint8_t *url_ptr, size_t url_len
) {
    std::string browser = bgcua_slice_to_str(browser_ptr, browser_len);
    std::string profile = bgcua_slice_to_str(profile_ptr, profile_len);
    std::string title_filter = bgcua_slice_to_str(title_ptr, title_len);
    std::string url_filter = bgcua_slice_to_str(url_ptr, url_len);
    if (bgcua_is_session0()) {
        std::string args = "{\"browser\":" + jstr_lit(browser) +
                           ",\"profile\":" + jstr_lit(profile) +
                           ",\"wid_filter\":" + std::to_string(wid_filter) +
                           ",\"title_filter\":" + jstr_lit(title_filter) +
                           ",\"url_filter\":" + jstr_lit(url_filter) + "}";
        std::string resp;
        if (bgcua_s1_rpc("list_tabs", args, resp)) return bgcua_alloc_str(resp);
        return bgcua_alloc_str("[]");
    }
    return bgcua_alloc_str(win_direct_list_tabs(browser, profile, wid_filter, title_filter, url_filter));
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
    std::string url = bgcua_slice_to_str(url_ptr, url_len);
    std::string browser = bgcua_slice_to_str(browser_ptr, browser_len);
    std::string profile = bgcua_slice_to_str(profile_ptr, profile_len);
    std::string mode = bgcua_slice_to_str(mode_ptr, mode_len);
    if (bgcua_is_session0()) {
        char nums[256];
        std::snprintf(nums, sizeof(nums),
                      ",\"target_wid\":%u,\"x\":%.2f,\"y\":%.2f,\"w\":%.2f,\"h\":%.2f,\"timeout_ms\":%lld}",
                      target_wid, x, y, w, h, static_cast<long long>(timeout_ms));
        std::string args = "{\"url\":" + jstr_lit(url) +
                           ",\"browser\":" + jstr_lit(browser) +
                           ",\"profile\":" + jstr_lit(profile) +
                           ",\"mode\":" + jstr_lit(mode) + nums;
        std::string resp;
        if (bgcua_s1_rpc("browser_open", args, resp)) return bgcua_alloc_str(resp);
        return bgcua_alloc_str(json_err("Session-1 RPC failed for browser_open"));
    }
    return bgcua_alloc_str(win_direct_browser_open(url, browser, profile, mode, target_wid, x, y, w, h, timeout_ms));
}

uint64_t bgcua_sys_browser_navigate(
    uint32_t wid, int32_t pid,
    const uint8_t *bundle_ptr, size_t bundle_len,
    const uint8_t *title_ptr, size_t title_len,
    const uint8_t *as_win_ptr, size_t as_win_len,
    const uint8_t *tab_id_ptr, size_t tab_id_len,
    const uint8_t *url_ptr, size_t url_len,
    int64_t timeout_ms
) {
    std::string bundle = bgcua_slice_to_str(bundle_ptr, bundle_len);
    std::string title = bgcua_slice_to_str(title_ptr, title_len);
    std::string as_win = bgcua_slice_to_str(as_win_ptr, as_win_len);
    std::string tab_id = bgcua_slice_to_str(tab_id_ptr, tab_id_len);
    std::string url = bgcua_slice_to_str(url_ptr, url_len);
    if (bgcua_is_session0()) {
        std::string args = "{\"wid\":" + std::to_string(wid) +
                           ",\"pid\":" + std::to_string(pid) +
                           ",\"bundle\":" + jstr_lit(bundle) +
                           ",\"title\":" + jstr_lit(title) +
                           ",\"as_win\":" + jstr_lit(as_win) +
                           ",\"tab_id\":" + jstr_lit(tab_id) +
                           ",\"url\":" + jstr_lit(url) +
                           ",\"timeout_ms\":" + std::to_string(timeout_ms) + "}";
        std::string resp;
        if (bgcua_s1_rpc("browser_navigate", args, resp)) return bgcua_alloc_str(resp);
        return bgcua_alloc_str(json_err("Session-1 RPC failed for browser_navigate"));
    }
    return bgcua_alloc_str(win_direct_browser_navigate(wid, pid, bundle, title, as_win, tab_id, url, timeout_ms));
}

uint64_t bgcua_sys_browser_close(
    uint32_t wid, int32_t pid,
    const uint8_t *bundle_ptr, size_t bundle_len,
    const uint8_t *title_ptr, size_t title_len,
    const uint8_t *as_win_ptr, size_t as_win_len,
    const uint8_t *tab_id_ptr, size_t tab_id_len
) {
    std::string bundle = bgcua_slice_to_str(bundle_ptr, bundle_len);
    std::string title = bgcua_slice_to_str(title_ptr, title_len);
    std::string as_win = bgcua_slice_to_str(as_win_ptr, as_win_len);
    std::string tab_id = bgcua_slice_to_str(tab_id_ptr, tab_id_len);
    if (bgcua_is_session0()) {
        std::string args = "{\"wid\":" + std::to_string(wid) +
                           ",\"pid\":" + std::to_string(pid) +
                           ",\"bundle\":" + jstr_lit(bundle) +
                           ",\"title\":" + jstr_lit(title) +
                           ",\"as_win\":" + jstr_lit(as_win) +
                           ",\"tab_id\":" + jstr_lit(tab_id) + "}";
        std::string resp;
        if (bgcua_s1_rpc("browser_close", args, resp)) return bgcua_alloc_str(resp);
        return bgcua_alloc_str(json_err("Session-1 RPC failed for browser_close"));
    }
    return bgcua_alloc_str(win_direct_browser_close(wid, pid, bundle, title, as_win, tab_id));
}

uint64_t bgcua_sys_tab_read_text(
    uint32_t wid, int32_t pid,
    const uint8_t *bundle_ptr, size_t bundle_len,
    const uint8_t *title_ptr, size_t title_len,
    const uint8_t *as_win_ptr, size_t as_win_len,
    const uint8_t *tab_id_ptr, size_t tab_id_len,
    int32_t max_chars
) {
    std::string bundle = bgcua_slice_to_str(bundle_ptr, bundle_len);
    std::string title = bgcua_slice_to_str(title_ptr, title_len);
    std::string as_win = bgcua_slice_to_str(as_win_ptr, as_win_len);
    std::string tab_id = bgcua_slice_to_str(tab_id_ptr, tab_id_len);
    if (bgcua_is_session0()) {
        std::string args = "{\"wid\":" + std::to_string(wid) +
                           ",\"pid\":" + std::to_string(pid) +
                           ",\"bundle\":" + jstr_lit(bundle) +
                           ",\"title\":" + jstr_lit(title) +
                           ",\"as_win\":" + jstr_lit(as_win) +
                           ",\"tab_id\":" + jstr_lit(tab_id) +
                           ",\"max_chars\":" + std::to_string(max_chars) + "}";
        std::string resp;
        if (bgcua_s1_rpc("tab_read_text", args, resp)) return bgcua_alloc_str(resp);
        return bgcua_alloc_str(json_err("Session-1 RPC failed for tab_read_text"));
    }
    return bgcua_alloc_str(win_direct_tab_read_text(wid, pid, bundle, title, as_win, tab_id, max_chars));
}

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
    std::string bundle = bgcua_slice_to_str(bundle_ptr, bundle_len);
    std::string title = bgcua_slice_to_str(title_ptr, title_len);
    std::string as_win = bgcua_slice_to_str(as_win_ptr, as_win_len);
    std::string tab_id = bgcua_slice_to_str(tab_id_ptr, tab_id_len);
    std::string op = bgcua_slice_to_str(op_ptr, op_len);
    std::string role = bgcua_slice_to_str(role_ptr, role_len);
    std::string text = bgcua_slice_to_str(text_ptr, text_len);
    std::string exact = bgcua_slice_to_str(exact_ptr, exact_len);
    std::string val = bgcua_slice_to_str(val_ptr, val_len);
    std::string key = bgcua_slice_to_str(key_ptr, key_len);
    if (bgcua_is_session0()) {
        char nums[192];
        std::snprintf(nums, sizeof(nums),
                      ",\"nth\":%d,\"vx\":%.2f,\"vy\":%.2f,\"delta_x\":%d,\"delta_y\":%d",
                      nth, vx, vy, delta_x, delta_y);
        std::string args = "{\"wid\":" + std::to_string(wid) +
                           ",\"pid\":" + std::to_string(pid) +
                           ",\"bundle\":" + jstr_lit(bundle) +
                           ",\"title\":" + jstr_lit(title) +
                           ",\"as_win\":" + jstr_lit(as_win) +
                           ",\"tab_id\":" + jstr_lit(tab_id) +
                           ",\"op\":" + jstr_lit(op) +
                           ",\"role\":" + jstr_lit(role) +
                           ",\"text\":" + jstr_lit(text) +
                           ",\"exact\":" + jstr_lit(exact) +
                           ",\"val\":" + jstr_lit(val) +
                           ",\"key\":" + jstr_lit(key) + nums + "}";
        std::string resp;
        if (bgcua_s1_rpc("tab_act", args, resp)) return bgcua_alloc_str(resp);
        return bgcua_alloc_str(json_err("Session-1 RPC failed for tab_act"));
    }
    return bgcua_alloc_str(win_direct_tab_act(wid, pid, bundle, title, as_win, tab_id,
                                              op, role, text, exact, nth, val, vx, vy, delta_x, delta_y, key));
}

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
    std::string bundle = bgcua_slice_to_str(bundle_ptr, bundle_len);
    std::string title = bgcua_slice_to_str(title_ptr, title_len);
    std::string as_win = bgcua_slice_to_str(as_win_ptr, as_win_len);
    std::string tab_id = bgcua_slice_to_str(tab_id_ptr, tab_id_len);
    std::string pan_sel = bgcua_slice_to_str(pan_sel_ptr, pan_sel_len);
    std::string cvv_sel = bgcua_slice_to_str(cvv_sel_ptr, cvv_sel_len);
    std::string exp_sel = bgcua_slice_to_str(exp_sel_ptr, exp_sel_len);
    std::string name_sel = bgcua_slice_to_str(name_sel_ptr, name_sel_len);
    if (bgcua_is_session0()) {
        std::string args = "{\"wid\":" + std::to_string(wid) +
                           ",\"pid\":" + std::to_string(pid) +
                           ",\"bundle\":" + jstr_lit(bundle) +
                           ",\"title\":" + jstr_lit(title) +
                           ",\"as_win\":" + jstr_lit(as_win) +
                           ",\"tab_id\":" + jstr_lit(tab_id) +
                           ",\"pan_sel\":" + jstr_lit(pan_sel) +
                           ",\"cvv_sel\":" + jstr_lit(cvv_sel) +
                           ",\"exp_sel\":" + jstr_lit(exp_sel) +
                           ",\"name_sel\":" + jstr_lit(name_sel) + "}";
        std::string resp;
        if (bgcua_s1_rpc("tab_vcard_read", args, resp)) return bgcua_alloc_str(resp);
        return bgcua_alloc_str(json_err("Session-1 RPC failed for tab_vcard_read"));
    }
    return bgcua_alloc_str(win_direct_tab_vcard_read(wid, pid, bundle, title, as_win, tab_id,
                                                     pan_sel, cvv_sel, exp_sel, name_sel));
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
    std::string bundle = bgcua_slice_to_str(bundle_ptr, bundle_len);
    std::string title = bgcua_slice_to_str(title_ptr, title_len);
    std::string as_win = bgcua_slice_to_str(as_win_ptr, as_win_len);
    std::string tab_id = bgcua_slice_to_str(tab_id_ptr, tab_id_len);
    std::string pan = bgcua_slice_to_str(pan_ptr, pan_len);
    std::string exp_mm = bgcua_slice_to_str(exp_mm_ptr, exp_mm_len);
    std::string exp_yyyy = bgcua_slice_to_str(exp_yyyy_ptr, exp_yyyy_len);
    std::string cvv = bgcua_slice_to_str(cvv_ptr, cvv_len);
    std::string name = bgcua_slice_to_str(name_ptr, name_len);
    if (bgcua_is_session0()) {
        std::string args = "{\"wid\":" + std::to_string(wid) +
                           ",\"pid\":" + std::to_string(pid) +
                           ",\"bundle\":" + jstr_lit(bundle) +
                           ",\"title\":" + jstr_lit(title) +
                           ",\"as_win\":" + jstr_lit(as_win) +
                           ",\"tab_id\":" + jstr_lit(tab_id) +
                           ",\"pan\":" + jstr_lit(pan) +
                           ",\"exp_mm\":" + jstr_lit(exp_mm) +
                           ",\"exp_yyyy\":" + jstr_lit(exp_yyyy) +
                           ",\"cvv\":" + jstr_lit(cvv) +
                           ",\"name\":" + jstr_lit(name) + "}";
        std::string resp;
        if (bgcua_s1_rpc("tab_vcard_fill", args, resp)) return bgcua_alloc_str(resp);
        return bgcua_alloc_str(json_err("Session-1 RPC failed for tab_vcard_fill"));
    }
    return bgcua_alloc_str(win_direct_tab_vcard_fill(wid, pid, bundle, title, as_win, tab_id,
                                                     pan, exp_mm, exp_yyyy, cvv, name));
}

} // extern "C"
