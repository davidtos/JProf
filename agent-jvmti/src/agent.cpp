// libjprof_agent.so — JVMTI agent implementing SPEC.md §4.1.
//
// Emits /tmp/jprof-<pid>.jitbin:
//   header:  "JPRF" + u32 version=1
//   records: u8 type, u8 reserved[3], u32 payload_len, payload
//     type 1 METHOD_DEF   (once per jmethodID)
//     type 2 METHOD_LOAD  (CompiledMethodLoad, with JVMTI_CMLR_INLINE_INFO)
//     type 3 METHOD_UNLOAD
//     type 4 METHOD_ENTER (optional Java-boundary breakpoint capture; extension)
//     type 5 METHOD_CODE  (compiled machine-code bytes; extension)
//
// Agent options:
//   break=Class.method[;Class.method...]  Java-boundary breakpoint capture
//   include=pkg[;pkg...]                  only dump code for these class/package
//                                         prefixes (default: non-JDK methods)
//   filter=pkg[;pkg...]                   only profile a JVM whose main class
//                                         (or -jar path) matches one of these;
//                                         wrapper JVMs disable the agent
//
// All integers are little-endian. Every record is serialized into a complete
// buffer and written under one mutex, because HotSpot invokes
// CompiledMethodLoad concurrently from several compiler threads. The
// compile_info pointer is consumed inside the callback and never retained.
//
// METHOD_ENTER is an additive extension to the version-1 file format. It is
// only emitted when `-agentpath:...=break=Class.method[;Class.method...]` names
// Java methods. Setting a breakpoint at bci 0 makes HotSpot post a Breakpoint
// event on the submitting Java thread just before the FFM downcall runs; the
// frame-pointer stack captured by the eBPF probe cannot see through the FFM
// stub, so this record lets the offline symbolizer recover the real Java stack.

#include <jni.h>
#include <jvmti.h>
#include <jvmticmlr.h>

#include <cctype>
#include <cerrno>
#include <cinttypes>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>

#include <fcntl.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <mutex>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace {

std::mutex g_mutex;
jvmtiEnv *g_jvmti = nullptr;
int g_fd = -1;
bool g_write_failed = false;
std::unordered_set<uintptr_t> g_methods;
std::unordered_map<uintptr_t, std::string> g_method_classes;

// Code dumping is enabled for application methods by default.  An explicit
// `include=` list narrows it to those class/package prefixes.  `filter=` is a
// wrapper-JVM skip list: when this JVM's main class (or -jar path) matches, the
// agent never opens /tmp/jprof-<pid>.jitbin at all.
std::vector<std::string> g_include_prefixes;
std::vector<std::string> g_filter_prefixes;
bool g_code_budget_exhausted = false;
size_t g_code_bytes_written = 0;
std::unordered_set<uintptr_t> g_code_dumped;

constexpr uint8_t kRecMethodDef = 1;
constexpr uint8_t kRecMethodLoad = 2;
constexpr uint8_t kRecMethodUnload = 3;
constexpr uint8_t kRecMethodEnter = 4;
constexpr uint8_t kRecMethodCode = 5;

// Machine-code dump bounds.  The default filter already excludes JDK classes;
// these caps keep a long-running JIT-heavy process from filling /tmp.
constexpr jint kMaxCodeBytesPerRegion = 256 * 1024;
constexpr size_t kMaxCodeBytesTotal = 16 * 1024 * 1024;
constexpr size_t kMaxCodeMethods = 4096;

// Maximum Java frames captured per breakpoint. GetStackTrace returns frames
// top-first; the symbolizer reverses them to the folded bottom->top order.
constexpr jint kMaxEnterFrames = 64;

struct BreakpointTarget {
    std::string class_name;
    std::string method_name;
};

// Read-only after Agent_OnLoad.
std::vector<BreakpointTarget> g_breakpoint_targets;
// Serializes SetBreakpoint attempts between VMInit and ClassPrepare.  Kept
// separate from g_mutex so JVMTI calls are never made while holding the
// jitbin writer lock.
std::mutex g_breakpoint_mutex;
std::unordered_set<uintptr_t> g_breakpoints;
std::unordered_set<uintptr_t> g_breakpoint_skips;
// Diagnostics: log at most a few failures instead of flooding on every event.
std::mutex g_diag_mutex;
unsigned g_enter_capture_failures = 0;
unsigned g_breakpoint_failures = 0;

uint64_t mono_now_ns() {
    struct timespec ts {};
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    return static_cast<uint64_t>(ts.tv_sec) * 1000000000ull +
           static_cast<uint64_t>(ts.tv_nsec);
}

void log_jvmti_error(const char *what, jvmtiError error) {
    char *name = nullptr;
    if (g_jvmti != nullptr &&
        g_jvmti->GetErrorName(error, &name) == JVMTI_ERROR_NONE && name != nullptr) {
        std::fprintf(stderr, "[jprof-agent] %s failed: %s (%d)\n", what, name,
                     static_cast<int>(error));
        g_jvmti->Deallocate(reinterpret_cast<unsigned char *>(name));
    } else {
        std::fprintf(stderr, "[jprof-agent] %s failed: error %d\n", what,
                     static_cast<int>(error));
    }
}

bool starts_with(const std::string &text, const std::string &prefix) {
    return text.size() >= prefix.size() &&
           text.compare(0, prefix.size(), prefix) == 0;
}

std::string trim_ascii(const std::string &value) {
    const size_t first = value.find_first_not_of(" \t\r\n");
    if (first == std::string::npos) {
        return std::string();
    }
    const size_t last = value.find_last_not_of(" \t\r\n");
    return value.substr(first, last - first + 1);
}

// True when the comma at `comma` begins another `key=` agent option rather
// than being part of a prefix list.
bool comma_starts_option(const std::string &text, size_t comma) {
    size_t pos = comma + 1;
    if (pos >= text.size()) {
        return false;
    }
    const unsigned char first = static_cast<unsigned char>(text[pos]);
    if (!std::isalpha(first) && first != '_') {
        return false;
    }
    while (pos < text.size()) {
        const unsigned char c = static_cast<unsigned char>(text[pos]);
        if (!std::isalnum(c) && c != '_' && c != '-') {
            break;
        }
        ++pos;
    }
    return pos < text.size() && text[pos] == '=';
}

void split_prefix_list(const std::string &value, std::vector<std::string> &out) {
    size_t start = 0;
    while (start <= value.size()) {
        size_t stop = value.find_first_of(";,", start);
        if (stop == std::string::npos) {
            stop = value.size();
        }
        std::string item = trim_ascii(value.substr(start, stop - start));
        for (char &c : item) {
            if (c == '/') {
                c = '.';
            }
        }
        if (!item.empty()) {
            bool duplicate = false;
            for (const auto &existing : out) {
                if (existing == item) {
                    duplicate = true;
                    break;
                }
            }
            if (!duplicate) {
                out.push_back(item);
            }
        }
        start = stop == std::string::npos ? value.size() + 1 : stop + 1;
    }
}

// Parse `include=` / `filter=` values.  Values may be separated by ';' or ',';
// a comma only ends the value when the following token is another `key=`.
void parse_prefix_option(const std::string &text, const char *key,
                         std::vector<std::string> &out) {
    const std::string needle(key);
    size_t pos = 0;
    while ((pos = text.find(needle, pos)) != std::string::npos) {
        pos += needle.size();
        size_t end = pos;
        while (end < text.size()) {
            if (text[end] == ',' && comma_starts_option(text, end)) {
                break;
            }
            ++end;
        }
        split_prefix_list(text.substr(pos, end - pos), out);
        pos = end;
    }
}

bool is_jdk_class(const std::string &class_name) {
    static const char *kExcluded[] = {
        "java.",          "javax.",       "jdk.",         "sun.",
        "com.sun.",       "oracle.",      "jdk.internal.", "java/lang/",
    };
    for (const char *prefix : kExcluded) {
        if (starts_with(class_name, prefix)) {
            return true;
        }
    }
    return false;
}

bool should_dump_code(const std::string &class_name) {
    if (class_name.empty() || class_name[0] == '[') {
        return false;
    }
    if (!g_include_prefixes.empty()) {
        for (const auto &prefix : g_include_prefixes) {
            if (starts_with(class_name, prefix)) {
                return true;
            }
        }
        return false;
    }
    return !is_jdk_class(class_name);
}

// Read NUL-separated /proc/self/cmdline and return the JVM's main class or
// -jar path.  JVM options (including -cp/-classpath values) are skipped.
std::string jvm_main_target() {
    FILE *file = std::fopen("/proc/self/cmdline", "rb");
    if (file == nullptr) {
        return std::string();
    }
    std::string data;
    char buffer[4096];
    size_t read = 0;
    while ((read = std::fread(buffer, 1, sizeof(buffer), file)) > 0) {
        data.append(buffer, read);
    }
    std::fclose(file);

    std::vector<std::string> args;
    size_t start = 0;
    while (start < data.size()) {
        size_t end = data.find('\0', start);
        if (end == std::string::npos) {
            end = data.size();
        }
        if (end > start) {
            args.push_back(data.substr(start, end - start));
        }
        start = end + 1;
    }
    if (args.size() <= 1) {
        return std::string();
    }
    for (size_t i = 1; i < args.size(); ++i) {
        const std::string &arg = args[i];
        if (arg == "-jar" || arg == "--jar") {
            if (i + 1 < args.size()) {
                return args[i + 1];
            }
            return std::string();
        }
        if (arg == "-cp" || arg == "-classpath" || arg == "--class-path") {
            ++i; // skip the classpath value
            continue;
        }
        if (!arg.empty() && arg[0] == '-') {
            continue;
        }
        // First non-option token after the launcher options is the main class.
        return arg;
    }
    return std::string();
}

// `filter=` is a positive main-class/package selector: when it is set, only a
// JVM whose main class (or -jar path) matches a prefix keeps the agent enabled.
// Wrapper JVMs (Gradle/Maven daemons) launched through JAVA_TOOL_OPTIONS fail
// the test and exit the agent before any jitbin is created.
bool jvm_allowed_by_filter() {
    if (g_filter_prefixes.empty()) {
        return true;
    }
    const std::string target = jvm_main_target();
    if (target.empty()) {
        std::fprintf(stderr,
                     "[jprof-agent] filter is set but the JVM main class could not "
                     "be determined from /proc/self/cmdline; agent disabled "
                     "(no jitbin written)\n");
        return false;
    }
    std::string basename = target;
    const size_t slash = basename.find_last_of('/');
    if (slash != std::string::npos) {
        basename = basename.substr(slash + 1);
    }
    // `filter=org.gradle` is a positive main-class selector; `filter=!org.gradle`
    // is an explicit exclusion.  Both forms are useful: a positive filter keeps
    // only the real target, an exclusion drops a known wrapper while profiling
    // everything else.
    bool has_positive = false;
    bool matched_positive = false;
    for (const auto &raw : g_filter_prefixes) {
        const bool exclude = !raw.empty() && raw[0] == '!';
        const std::string prefix = exclude ? raw.substr(1) : raw;
        if (prefix.empty()) {
            continue;
        }
        const bool matched =
            starts_with(target, prefix) || starts_with(basename, prefix);
        if (exclude) {
            if (matched) {
                std::fprintf(stderr,
                             "[jprof-agent] filter=!%s matched JVM main target %s; "
                             "wrapper JVM skipped (no jitbin written)\n",
                             prefix.c_str(), target.c_str());
                return false;
            }
            continue;
        }
        has_positive = true;
        if (matched) {
            matched_positive = true;
        }
    }
    if (has_positive && !matched_positive) {
        std::fprintf(stderr,
                     "[jprof-agent] filter did not match JVM main target %s; "
                     "wrapper JVM skipped (no jitbin written)\n",
                     target.c_str());
        return false;
    }
    if (matched_positive) {
        std::fprintf(stderr, "[jprof-agent] filter matched JVM main target %s; "
                             "agent enabled\n",
                     target.c_str());
    }
    return true;
}

// Parse `break=Class.method[;Class.method...]` out of the Agent_OnLoad options.
//
// The value may be separated by semicolons (the documented form) or commas;
// both are accepted so `-agentpath:...=break=A.b;C.d` and
// `-agentpath:...=break=A.b,C.d` work.  Only the `break=` option is consumed;
// an empty option string leaves compiled-method capture unchanged.
void parse_agent_options(const char *options) {
    if (options == nullptr || options[0] == '\0') {
        return;
    }
    const std::string text(options);
    parse_prefix_option(text, "include=", g_include_prefixes);
    parse_prefix_option(text, "filter=", g_filter_prefixes);
    const std::string key = "break=";
    size_t pos = 0;
    while ((pos = text.find(key, pos)) != std::string::npos) {
        pos += key.size();
        size_t end = pos;
        // Stop at an option separator that is not part of the method list.
        // Method names never contain '='; treat a following `key=` as the
        // start of the next agent option.
        while (end < text.size()) {
            if (text[end] == ';') {
                ++end;
                continue;
            }
            if (text[end] == ',') {
                const size_t next = text.find('=', end + 1);
                if (next != std::string::npos) {
                    break;
                }
                ++end;
                continue;
            }
            ++end;
        }
        std::string list = text.substr(pos, end - pos);
        size_t start = 0;
        while (start < list.size()) {
            size_t stop = list.find_first_of(";,", start);
            if (stop == std::string::npos) {
                stop = list.size();
            }
            std::string item = list.substr(start, stop - start);
            // Trim ASCII whitespace.
            const size_t first = item.find_first_not_of(" \t\r\n");
            const size_t last = item.find_last_not_of(" \t\r\n");
            if (first != std::string::npos) {
                item = item.substr(first, last - first + 1);
            } else {
                item.clear();
            }
            if (!item.empty()) {
                const size_t dot = item.rfind('.');
                if (dot != std::string::npos && dot > 0 && dot + 1 < item.size()) {
                    BreakpointTarget target;
                    target.class_name = item.substr(0, dot);
                    target.method_name = item.substr(dot + 1);
                    for (char &c : target.class_name) {
                        if (c == '/') {
                            c = '.';
                        }
                    }
                    bool duplicate = false;
                    for (const auto &existing : g_breakpoint_targets) {
                        if (existing.class_name == target.class_name &&
                            existing.method_name == target.method_name) {
                            duplicate = true;
                            break;
                        }
                    }
                    if (!duplicate) {
                        g_breakpoint_targets.push_back(std::move(target));
                    }
                } else {
                    std::fprintf(stderr,
                                 "[jprof-agent] ignoring malformed breakpoint target '%s' "
                                 "(expected Class.method)\n",
                                 item.c_str());
                }
            }
            start = stop == std::string::npos ? list.size() : stop + 1;
        }
        pos = end;
    }
    for (const auto &target : g_breakpoint_targets) {
        std::fprintf(stderr, "[jprof-agent] breakpoint target: %s.%s\n",
                     target.class_name.c_str(), target.method_name.c_str());
    }
    if (!g_include_prefixes.empty()) {
        for (const auto &prefix : g_include_prefixes) {
            std::fprintf(stderr, "[jprof-agent] code dump include: %s\n",
                         prefix.c_str());
        }
    }
    if (!g_filter_prefixes.empty()) {
        for (const auto &prefix : g_filter_prefixes) {
            std::fprintf(stderr, "[jprof-agent] main-class filter: %s\n",
                         prefix.c_str());
        }
    }
}

void put_u16(std::vector<uint8_t> &buf, uint16_t value) {
    buf.push_back(static_cast<uint8_t>(value & 0xff));
    buf.push_back(static_cast<uint8_t>((value >> 8) & 0xff));
}

void put_u32(std::vector<uint8_t> &buf, uint32_t value) {
    for (int i = 0; i < 4; ++i) {
        buf.push_back(static_cast<uint8_t>((value >> (8 * i)) & 0xff));
    }
}

void put_i32(std::vector<uint8_t> &buf, int32_t value) {
    put_u32(buf, static_cast<uint32_t>(value));
}

void put_u64(std::vector<uint8_t> &buf, uint64_t value) {
    for (int i = 0; i < 8; ++i) {
        buf.push_back(static_cast<uint8_t>((value >> (8 * i)) & 0xff));
    }
}

void put_bytes(std::vector<uint8_t> &buf, const char *data, size_t len) {
    buf.insert(buf.end(), data, data + len);
}

bool write_all(int fd, const uint8_t *data, size_t len) {
    while (len > 0) {
        ssize_t written = ::write(fd, data, len);
        if (written < 0) {
            if (errno == EINTR) {
                continue;
            }
            return false;
        }
        data += written;
        len -= static_cast<size_t>(written);
    }
    return true;
}

// Requires g_mutex to be held.
void emit_record_locked(uint8_t type, const std::vector<uint8_t> &payload) {
    if (g_fd < 0 || g_write_failed) {
        return;
    }
    if (payload.size() > 0xffffffffu) {
        std::fprintf(stderr, "[jprof-agent] record payload too large (%zu)\n",
                     payload.size());
        g_write_failed = true;
        return;
    }
    uint8_t header[8] = {0};
    header[0] = type;
    header[1] = 0;
    header[2] = 0;
    header[3] = 0;
    const uint32_t len = static_cast<uint32_t>(payload.size());
    header[4] = static_cast<uint8_t>(len & 0xff);
    header[5] = static_cast<uint8_t>((len >> 8) & 0xff);
    header[6] = static_cast<uint8_t>((len >> 16) & 0xff);
    header[7] = static_cast<uint8_t>((len >> 24) & 0xff);

    std::vector<uint8_t> record;
    record.reserve(sizeof(header) + payload.size());
    record.insert(record.end(), header, header + sizeof(header));
    record.insert(record.end(), payload.begin(), payload.end());

    if (!write_all(g_fd, record.data(), record.size())) {
        std::fprintf(stderr, "[jprof-agent] write to jitbin failed: %s\n",
                     std::strerror(errno));
        g_write_failed = true;
    }
}

// "Ljava/lang/String;" -> "java.lang.String"; "[I" -> "int[]";
// "Lpkg/Outer$Inner;" -> "pkg.Outer$Inner".
std::string format_class_name(const char *signature) {
    if (signature == nullptr || signature[0] == '\0') {
        return "<unknown>";
    }
    size_t dims = 0;
    while (signature[dims] == '[') {
        ++dims;
    }
    const char elem = signature[dims];
    std::string base;
    switch (elem) {
    case 'L': {
        const char *start = signature + dims + 1;
        const char *semi = std::strchr(start, ';');
        const size_t len = semi == nullptr ? std::strlen(start)
                                           : static_cast<size_t>(semi - start);
        base.assign(start, len);
        for (char &c : base) {
            if (c == '/') {
                c = '.';
            }
        }
        break;
    }
    case 'Z':
        base = "boolean";
        break;
    case 'B':
        base = "byte";
        break;
    case 'C':
        base = "char";
        break;
    case 'S':
        base = "short";
        break;
    case 'I':
        base = "int";
        break;
    case 'J':
        base = "long";
        break;
    case 'F':
        base = "float";
        break;
    case 'D':
        base = "double";
        break;
    case 'V':
        base = "void";
        break;
    default:
        base = signature;
        dims = 0;
        break;
    }
    for (size_t i = 0; i < dims; ++i) {
        base += "[]";
    }
    return base;
}

void deallocate_string(char *ptr) {
    if (ptr != nullptr && g_jvmti != nullptr) {
        g_jvmti->Deallocate(reinterpret_cast<unsigned char *>(ptr));
    }
}

bool class_matches_target(const std::string &class_name) {
    for (const auto &target : g_breakpoint_targets) {
        if (target.class_name == class_name) {
            return true;
        }
    }
    return false;
}

// Install breakpoints for every method of `klass` whose dotted Class.method
// matches a configured target.  Native and abstract methods have no Java code
// to break at and are skipped.  Every failure is reported with the exact
// class/method and JVMTI error name.
void resolve_class_breakpoints(jclass klass) {
    if (g_jvmti == nullptr || klass == nullptr || g_breakpoint_targets.empty()) {
        return;
    }
    char *signature = nullptr;
    if (g_jvmti->GetClassSignature(klass, &signature, nullptr) != JVMTI_ERROR_NONE ||
        signature == nullptr) {
        deallocate_string(signature);
        return;
    }
    const std::string class_name = format_class_name(signature);
    deallocate_string(signature);
    if (!class_matches_target(class_name)) {
        return;
    }

    jint method_count = 0;
    jmethodID *methods = nullptr;
    const jvmtiError methods_error = g_jvmti->GetClassMethods(klass, &method_count, &methods);
    if (methods_error != JVMTI_ERROR_NONE || methods == nullptr) {
        char what[512];
        std::snprintf(what, sizeof(what), "GetClassMethods(%s)", class_name.c_str());
        log_jvmti_error(what, methods_error);
        if (methods != nullptr) {
            g_jvmti->Deallocate(reinterpret_cast<unsigned char *>(methods));
        }
        return;
    }

    for (jint i = 0; i < method_count; ++i) {
        const jmethodID method = methods[i];
        char *name = nullptr;
        char *sig = nullptr;
        char *generic = nullptr;
        const jvmtiError name_error = g_jvmti->GetMethodName(method, &name, &sig, &generic);
        if (name_error != JVMTI_ERROR_NONE || name == nullptr) {
            // Method metadata can be unavailable for malformed/hidden methods;
            // do not guess a name and do not abort the remaining methods.
            deallocate_string(name);
            deallocate_string(sig);
            deallocate_string(generic);
            continue;
        }
        const std::string method_name = name;
        deallocate_string(name);
        deallocate_string(sig);
        deallocate_string(generic);

        bool matched = false;
        for (const auto &target : g_breakpoint_targets) {
            if (target.class_name == class_name && target.method_name == method_name) {
                matched = true;
                break;
            }
        }
        if (!matched) {
            continue;
        }

        jint modifiers = 0;
        const jvmtiError modifiers_error = g_jvmti->GetMethodModifiers(method, &modifiers);
        if (modifiers_error != JVMTI_ERROR_NONE) {
            char what[512];
            std::snprintf(what, sizeof(what), "GetMethodModifiers(%s.%s)",
                          class_name.c_str(), method_name.c_str());
            log_jvmti_error(what, modifiers_error);
            continue;
        }
        constexpr jint kAccNative = 0x0100;
        constexpr jint kAccAbstract = 0x0400;
        const bool is_native = (modifiers & kAccNative) != 0;
        const bool is_abstract = (modifiers & kAccAbstract) != 0;
        if (is_native || is_abstract) {
            std::lock_guard<std::mutex> lock(g_breakpoint_mutex);
            const uintptr_t raw = reinterpret_cast<uintptr_t>(method);
            if (g_breakpoint_skips.insert(raw).second) {
                std::fprintf(stderr,
                             "[jprof-agent] breakpoint skipped %s.%s: %s method\n",
                             class_name.c_str(), method_name.c_str(),
                             is_native ? "native" : "abstract");
            }
            continue;
        }

        const uintptr_t raw = reinterpret_cast<uintptr_t>(method);
        {
            std::lock_guard<std::mutex> lock(g_breakpoint_mutex);
            if (g_breakpoints.count(raw) != 0 || g_breakpoint_skips.count(raw) != 0) {
                continue;
            }
            // Reserve before calling SetBreakpoint: ClassPrepare and VMInit
            // can race for the same method, and a duplicate call would log a
            // duplicate "breakpoint set".
            g_breakpoints.insert(raw);
        }

        const jvmtiError set_error = g_jvmti->SetBreakpoint(method, 0);
        if (set_error != JVMTI_ERROR_NONE) {
            {
                std::lock_guard<std::mutex> lock(g_breakpoint_mutex);
                g_breakpoints.erase(raw);
            }
            char what[512];
            std::snprintf(what, sizeof(what), "SetBreakpoint(%s.%s, 0)", class_name.c_str(),
                          method_name.c_str());
            log_jvmti_error(what, set_error);
            std::lock_guard<std::mutex> lock(g_diag_mutex);
            ++g_breakpoint_failures;
            continue;
        }
        std::fprintf(stderr, "[jprof-agent] breakpoint set: %s.%s bci=0\n",
                     class_name.c_str(), method_name.c_str());
    }

    g_jvmti->Deallocate(reinterpret_cast<unsigned char *>(methods));
}

// Enumerate every class loaded so far.  VMInit covers classes that were
// already prepared before the agent started; ClassPrepare covers later ones.
void resolve_all_breakpoints() {
    if (g_jvmti == nullptr || g_breakpoint_targets.empty()) {
        return;
    }
    jint class_count = 0;
    jclass *classes = nullptr;
    const jvmtiError error = g_jvmti->GetLoadedClasses(&class_count, &classes);
    if (error != JVMTI_ERROR_NONE || classes == nullptr) {
        log_jvmti_error("GetLoadedClasses", error);
        if (classes != nullptr) {
            g_jvmti->Deallocate(reinterpret_cast<unsigned char *>(classes));
        }
        return;
    }
    for (jint i = 0; i < class_count; ++i) {
        resolve_class_breakpoints(classes[i]);
    }
    g_jvmti->Deallocate(reinterpret_cast<unsigned char *>(classes));
}

struct MethodInfo {
    std::string class_name;
    std::string method_name;
    std::string signature;
    std::string source_file;
    std::vector<std::pair<int32_t, int32_t>> lines;
};

// Query all metadata for `method`. Returns false only if even the method name
// could not be obtained (then no METHOD_DEF is emitted).
bool query_method_info(jmethodID method, MethodInfo &info) {
    jclass declaring_class = nullptr;
    if (g_jvmti->GetMethodDeclaringClass(method, &declaring_class) == JVMTI_ERROR_NONE &&
        declaring_class != nullptr) {
        char *class_signature = nullptr;
        if (g_jvmti->GetClassSignature(declaring_class, &class_signature, nullptr) ==
                JVMTI_ERROR_NONE &&
            class_signature != nullptr) {
            info.class_name = format_class_name(class_signature);
            deallocate_string(class_signature);
        }

        char *source_file = nullptr;
        if (g_jvmti->GetSourceFileName(declaring_class, &source_file) ==
                JVMTI_ERROR_NONE &&
            source_file != nullptr) {
            info.source_file = source_file;
            deallocate_string(source_file);
        }
    }

    char *name = nullptr;
    char *signature = nullptr;
    char *generic = nullptr;
    const jvmtiError name_error =
        g_jvmti->GetMethodName(method, &name, &signature, &generic);
    if (name_error != JVMTI_ERROR_NONE || name == nullptr) {
        deallocate_string(name);
        deallocate_string(signature);
        deallocate_string(generic);
        return false;
    }
    info.method_name = name;
    if (signature != nullptr) {
        info.signature = signature;
    }
    deallocate_string(name);
    deallocate_string(signature);
    deallocate_string(generic);

    jint line_count = 0;
    jvmtiLineNumberEntry *table = nullptr;
    if (g_jvmti->GetLineNumberTable(method, &line_count, &table) ==
            JVMTI_ERROR_NONE &&
        table != nullptr && line_count > 0) {
        info.lines.reserve(static_cast<size_t>(line_count));
        for (jint i = 0; i < line_count; ++i) {
            info.lines.emplace_back(static_cast<int32_t>(table[i].start_location),
                                    static_cast<int32_t>(table[i].line_number));
        }
    }
    if (table != nullptr) {
        g_jvmti->Deallocate(reinterpret_cast<unsigned char *>(table));
    }
    return true;
}

// Requires g_mutex to be held.
void ensure_method_def_locked(jmethodID method) {
    if (method == nullptr) {
        return;
    }
    const uintptr_t raw = reinterpret_cast<uintptr_t>(method);
    if (g_methods.find(raw) != g_methods.end()) {
        return;
    }

    MethodInfo info;
    if (!query_method_info(method, info)) {
        return;
    }

    std::vector<uint8_t> payload;
    payload.reserve(8 + 8 + 8 + info.class_name.size() + info.method_name.size() +
                    info.signature.size() + info.source_file.size() +
                    info.lines.size() * 8);
    put_u64(payload, static_cast<uint64_t>(raw));
    put_u16(payload, static_cast<uint16_t>(info.class_name.size()));
    put_u16(payload, static_cast<uint16_t>(info.method_name.size()));
    put_u16(payload, static_cast<uint16_t>(info.signature.size()));
    put_u16(payload, static_cast<uint16_t>(info.source_file.size()));
    put_u32(payload, static_cast<uint32_t>(info.lines.size()));
    put_bytes(payload, info.class_name.data(), info.class_name.size());
    put_bytes(payload, info.method_name.data(), info.method_name.size());
    put_bytes(payload, info.signature.data(), info.signature.size());
    put_bytes(payload, info.source_file.data(), info.source_file.size());
    for (const auto &line : info.lines) {
        put_i32(payload, line.first);
        put_i32(payload, line.second);
    }

    emit_record_locked(kRecMethodDef, payload);
    g_method_classes[raw] = info.class_name;
    g_methods.insert(raw);
}

void on_compiled_method_load(jvmtiEnv *jvmti_env, jmethodID method,
                             jint code_size, const void *code_addr,
                             jint map_length,
                             const jvmtiAddrLocationMap *map,
                             const void *compile_info) {
    (void)jvmti_env;
    (void)map_length;
    (void)map;

    std::lock_guard<std::mutex> lock(g_mutex);
    const uint64_t ts = mono_now_ns();

    ensure_method_def_locked(method);

    const auto *inline_record = static_cast<const jvmtiCompiledMethodLoadInlineRecord *>(nullptr);
    for (const auto *header =
             static_cast<const jvmtiCompiledMethodLoadRecordHeader *>(compile_info);
         header != nullptr; header = header->next) {
        if (header->kind == JVMTI_CMLR_INLINE_INFO) {
            inline_record =
                reinterpret_cast<const jvmtiCompiledMethodLoadInlineRecord *>(header);
            break;
        }
    }

    const jint raw_pc_count =
        inline_record == nullptr || inline_record->numpcs < 0
            ? 0
            : inline_record->numpcs;

    // Every jmethodID referenced by the inline record must have a METHOD_DEF
    // before the METHOD_LOAD that references it.
    for (jint i = 0; i < raw_pc_count; ++i) {
        const PCStackInfo &pc = inline_record->pcinfo[i];
        for (jint j = 0; j < pc.numstackframes; ++j) {
            ensure_method_def_locked(pc.methods[j]);
        }
    }

    // Serialize PC entries first so the declared pc_count always matches the
    // number of entries actually written (frames are u16 on the wire).
    std::vector<uint8_t> pc_payload;
    uint32_t written_pcs = 0;
    for (jint i = 0; i < raw_pc_count; ++i) {
        const PCStackInfo &pc = inline_record->pcinfo[i];
        // Verified on JDK 25 with InlineBench (scripts/inspect-jitbin.py):
        // pc.methods[0] is the innermost inlined callee and
        // pc.methods[numstackframes-1] is the outermost root caller. That is
        // exactly the wire order required by SPEC.md §4.1, so preserve it.
        const jint frames = pc.numstackframes;
        if (frames < 0 || frames > 0xffff) {
            continue;
        }
        put_u64(pc_payload,
                static_cast<uint64_t>(reinterpret_cast<uintptr_t>(pc.pc)));
        put_u16(pc_payload, static_cast<uint16_t>(frames));
        for (jint j = 0; j < frames; ++j) {
            put_u64(pc_payload,
                    static_cast<uint64_t>(reinterpret_cast<uintptr_t>(pc.methods[j])));
            put_i32(pc_payload, pc.bcis == nullptr ? -1 : pc.bcis[j]);
        }
        ++written_pcs;
    }

    std::vector<uint8_t> payload;
    put_u64(payload, ts);
    put_u64(payload, static_cast<uint64_t>(reinterpret_cast<uintptr_t>(code_addr)));
    put_u32(payload, static_cast<uint32_t>(code_size));
    put_u64(payload, static_cast<uint64_t>(reinterpret_cast<uintptr_t>(method)));
    put_u32(payload, written_pcs);
    payload.insert(payload.end(), pc_payload.begin(), pc_payload.end());

    emit_record_locked(kRecMethodLoad, payload);

    // Machine-code bytes are written as an additive METHOD_CODE record right
    // after the METHOD_LOAD that describes the region.  The default policy
    // keeps /tmp bounded: only application (non-JDK) methods, include= narrows
    // it further, and both per-region and total byte budgets apply.
    const uintptr_t method_raw = reinterpret_cast<uintptr_t>(method);
    const auto class_it = g_method_classes.find(method_raw);
    if (class_it == g_method_classes.end() || !should_dump_code(class_it->second)) {
        return;
    }
    const uintptr_t code_raw = reinterpret_cast<uintptr_t>(code_addr);
    const size_t bytes = code_size > 0 ? static_cast<size_t>(code_size) : 0;
    if (code_raw == 0 || bytes == 0) {
        return;
    }
    if (bytes > static_cast<size_t>(kMaxCodeBytesPerRegion)) {
        static bool logged_region_cap = false;
        if (!logged_region_cap) {
            logged_region_cap = true;
            std::fprintf(stderr,
                         "[jprof-agent] code dump skipped a %zu-byte region "
                         "(per-region cap %d); larger methods stay symbolized "
                         "but not disassembled\n",
                         bytes, static_cast<int>(kMaxCodeBytesPerRegion));
        }
        return;
    }
    if (g_code_dumped.count(code_raw) != 0) {
        return;
    }
    if (g_code_dumped.size() >= kMaxCodeMethods) {
        if (!g_code_budget_exhausted) {
            g_code_budget_exhausted = true;
            std::fprintf(stderr,
                         "[jprof-agent] code dump method cap reached (%zu); "
                         "further compiled methods get PC maps only\n",
                         kMaxCodeMethods);
        }
        return;
    }
    if (g_code_bytes_written + bytes > kMaxCodeBytesTotal) {
        if (!g_code_budget_exhausted) {
            g_code_budget_exhausted = true;
            std::fprintf(stderr,
                         "[jprof-agent] code dump byte budget reached (%zu bytes); "
                         "further compiled methods get PC maps only\n",
                         kMaxCodeBytesTotal);
        }
        return;
    }

    std::vector<uint8_t> code_payload;
    code_payload.reserve(12 + bytes);
    put_u64(code_payload, static_cast<uint64_t>(code_raw));
    put_u32(code_payload, static_cast<uint32_t>(bytes));
    const auto *start = reinterpret_cast<const uint8_t *>(code_addr);
    code_payload.insert(code_payload.end(), start, start + bytes);
    emit_record_locked(kRecMethodCode, code_payload);
    g_code_bytes_written += bytes;
    g_code_dumped.insert(code_raw);
}

void on_compiled_method_unload(jvmtiEnv *jvmti_env, jmethodID method,
                               const void *code_addr) {
    (void)jvmti_env;
    std::lock_guard<std::mutex> lock(g_mutex);

    // Allow a future compilation at the same (reused) code address to dump its
    // own bytes; the byte budget itself is intentionally monotonic.
    g_code_dumped.erase(reinterpret_cast<uintptr_t>(code_addr));

    std::vector<uint8_t> payload;
    put_u64(payload, mono_now_ns());
    put_u64(payload, static_cast<uint64_t>(reinterpret_cast<uintptr_t>(code_addr)));
    put_u64(payload, static_cast<uint64_t>(reinterpret_cast<uintptr_t>(method)));
    emit_record_locked(kRecMethodUnload, payload);
}

void on_class_prepare(jvmtiEnv *jvmti_env, JNIEnv *jni_env, jthread thread,
                      jclass klass) {
    (void)jvmti_env;
    (void)jni_env;
    (void)thread;
    resolve_class_breakpoints(klass);
}

// Runs on the Java thread that hit the breakpoint.  Capture the Java stack
// (top-first), make sure every method has a METHOD_DEF, and append one
// METHOD_ENTER record under the existing jitbin mutex.  The thread is not
// suspended by HotSpot for Breakpoint callbacks and no JVMTI allocation is
// retained past this function.
void on_breakpoint(jvmtiEnv *jvmti_env, JNIEnv *jni_env, jthread thread,
                   jmethodID method, jlocation location) {
    (void)jni_env;
    (void)method;
    (void)location;

    const uint64_t ts = mono_now_ns();
    const uint32_t tid = static_cast<uint32_t>(::syscall(SYS_gettid));

    jvmtiFrameInfo frames[kMaxEnterFrames] {};
    jint frame_count = 0;
    const jvmtiError stack_error = jvmti_env->GetStackTrace(
        thread, 0, kMaxEnterFrames, frames, &frame_count);
    if (stack_error != JVMTI_ERROR_NONE || frame_count < 0) {
        std::lock_guard<std::mutex> lock(g_diag_mutex);
        ++g_enter_capture_failures;
        if (g_enter_capture_failures <= 5) {
            char what[256];
            std::snprintf(what, sizeof(what),
                          "GetStackTrace(breakpoint tid=%u) [failure %u]",
                          tid, g_enter_capture_failures);
            log_jvmti_error(what, stack_error);
        }
        return;
    }
    if (frame_count > kMaxEnterFrames) {
        frame_count = kMaxEnterFrames;
    }

    std::lock_guard<std::mutex> lock(g_mutex);
    std::vector<uint8_t> payload;
    payload.reserve(16 + static_cast<size_t>(frame_count) * 12);
    put_u64(payload, ts);
    put_u32(payload, tid);
    put_u32(payload, static_cast<uint32_t>(frame_count));
    for (jint i = 0; i < frame_count; ++i) {
        ensure_method_def_locked(frames[i].method);
        put_u64(payload,
                static_cast<uint64_t>(reinterpret_cast<uintptr_t>(frames[i].method)));
        put_i32(payload, static_cast<int32_t>(frames[i].location));
    }
    emit_record_locked(kRecMethodEnter, payload);
}

void on_vm_init(jvmtiEnv *jvmti_env, JNIEnv *jni_env, jthread thread) {
    (void)jni_env;
    (void)thread;
    // Do NOT hold g_mutex here: GenerateEvents synchronously invokes
    // CompiledMethodLoad callbacks for already-compiled methods, and those
    // callbacks take g_mutex themselves.
    const jvmtiError error =
        jvmti_env->GenerateEvents(JVMTI_EVENT_COMPILED_METHOD_LOAD);
    if (error != JVMTI_ERROR_NONE) {
        std::fprintf(stderr,
                     "[jprof-agent] GenerateEvents(COMPILED_METHOD_LOAD) failed: %d\n",
                     static_cast<int>(error));
    }
    // Classes loaded before the agent reached VMInit will never send
    // ClassPrepare, so walk the loaded set once here.
    resolve_all_breakpoints();
}

bool check_jvmti(jvmtiError error, const char *what) {
    if (error == JVMTI_ERROR_NONE) {
        return true;
    }
    log_jvmti_error(what, error);
    return false;
}

} // namespace

extern "C" JNIEXPORT jint JNICALL Agent_OnLoad(JavaVM *vm, char *options,
                                               void *reserved) {
    (void)reserved;

    parse_agent_options(options);

    if (!jvm_allowed_by_filter()) {
        return JNI_OK;
    }

    if (vm->GetEnv(reinterpret_cast<void **>(&g_jvmti), JVMTI_VERSION_1_2) !=
            JNI_OK ||
        g_jvmti == nullptr) {
        std::fprintf(stderr, "[jprof-agent] GetEnv(JVMTI_VERSION_1_2) failed\n");
        return JNI_ERR;
    }

    jvmtiCapabilities capabilities {};
    capabilities.can_generate_compiled_method_load_events = 1;
    capabilities.can_get_line_numbers = 1;
    capabilities.can_get_source_file_name = 1;
    if (!g_breakpoint_targets.empty()) {
        capabilities.can_generate_breakpoint_events = 1;
    }
    if (!check_jvmti(g_jvmti->AddCapabilities(&capabilities),
                     "AddCapabilities")) {
        return JNI_ERR;
    }

    char path[128];
    std::snprintf(path, sizeof(path), "/tmp/jprof-%ld.jitbin",
                  static_cast<long>(getpid()));
    g_fd = ::open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (g_fd < 0) {
        std::fprintf(stderr, "[jprof-agent] cannot open %s: %s\n", path,
                     std::strerror(errno));
        return JNI_ERR;
    }

    const uint8_t header[8] = {'J', 'P', 'R', 'F', 1, 0, 0, 0};
    if (!write_all(g_fd, header, sizeof(header))) {
        std::fprintf(stderr, "[jprof-agent] cannot write header: %s\n",
                     std::strerror(errno));
        ::close(g_fd);
        g_fd = -1;
        return JNI_ERR;
    }

    jvmtiEventCallbacks callbacks {};
    callbacks.CompiledMethodLoad = &on_compiled_method_load;
    callbacks.CompiledMethodUnload = &on_compiled_method_unload;
    callbacks.VMInit = &on_vm_init;
    if (!g_breakpoint_targets.empty()) {
        callbacks.ClassPrepare = &on_class_prepare;
        callbacks.Breakpoint = &on_breakpoint;
    }
    if (!check_jvmti(g_jvmti->SetEventCallbacks(&callbacks, sizeof(callbacks)),
                     "SetEventCallbacks")) {
        return JNI_ERR;
    }

    std::vector<jvmtiEvent> events = {JVMTI_EVENT_COMPILED_METHOD_LOAD,
                                      JVMTI_EVENT_COMPILED_METHOD_UNLOAD,
                                      JVMTI_EVENT_VM_INIT};
    if (!g_breakpoint_targets.empty()) {
        events.push_back(JVMTI_EVENT_CLASS_PREPARE);
        events.push_back(JVMTI_EVENT_BREAKPOINT);
    }
    for (jvmtiEvent event : events) {
        if (!check_jvmti(
                g_jvmti->SetEventNotificationMode(JVMTI_ENABLE, event, nullptr),
                "SetEventNotificationMode")) {
            return JNI_ERR;
        }
    }

    std::fprintf(stderr,
                 "[jprof-agent] capturing compiled-method/inline events to %s",
                 path);
    if (!g_include_prefixes.empty()) {
        std::fprintf(stderr, " (code include=%zu prefix(es))",
                     g_include_prefixes.size());
    } else {
        std::fprintf(stderr, " (code: non-JDK application methods only)");
    }
    if (!g_breakpoint_targets.empty()) {
        std::fprintf(stderr, " (+%zu Java-boundary breakpoint target(s))",
                     g_breakpoint_targets.size());
    }
    std::fprintf(stderr, "\n");
    return JNI_OK;
}

extern "C" JNIEXPORT void JNICALL Agent_OnUnload(JavaVM *vm) {
    (void)vm;
    std::lock_guard<std::mutex> lock(g_mutex);
    if (g_fd >= 0) {
        ::close(g_fd);
        g_fd = -1;
    }
    g_methods.clear();
    unsigned capture_failures = 0;
    unsigned breakpoint_failures = 0;
    {
        std::lock_guard<std::mutex> diag_lock(g_diag_mutex);
        capture_failures = g_enter_capture_failures;
        breakpoint_failures = g_breakpoint_failures;
    }
    std::fprintf(stderr,
                 "[jprof-agent] jitbin closed (method-enter capture failures=%u, "
                 "breakpoint set failures=%u)\n",
                 capture_failures, breakpoint_failures);
}
