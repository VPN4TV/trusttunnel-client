#include "own_udp_source.h"

#ifndef _WIN32
#include <algorithm>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <optional>

#include <dirent.h>
#include <netinet/in.h>
#include <sys/resource.h>
#include <unistd.h>
#endif

namespace ag {

#ifdef _WIN32

bool own_udp_source_supported() {
    return false;
}

bool own_udp_source(const sockaddr *, int) {
    return false;
}

#else // _WIN32

namespace {

struct Endpoint {
    int family = AF_UNSPEC; // AF_INET or AF_INET6; an IPv4-mapped address is kept as AF_INET
    uint8_t addr[16] = {};
    uint16_t port = 0; // host byte order
};

bool to_endpoint(const sockaddr *sa, Endpoint *out) {
    if (sa->sa_family == AF_INET) {
        const auto *sin = (const sockaddr_in *) sa;
        out->family = AF_INET;
        memcpy(out->addr, &sin->sin_addr, 4);
        out->port = ntohs(sin->sin_port);
        return true;
    }
    if (sa->sa_family == AF_INET6) {
        const auto *sin6 = (const sockaddr_in6 *) sa;
        out->port = ntohs(sin6->sin6_port);
        if (IN6_IS_ADDR_V4MAPPED(&sin6->sin6_addr)) {
            out->family = AF_INET;
            memcpy(out->addr, &sin6->sin6_addr.s6_addr[12], 4);
        } else {
            out->family = AF_INET6;
            memcpy(out->addr, sin6->sin6_addr.s6_addr, 16);
        }
        return true;
    }
    return false;
}

bool flag_set(int fd, int level, int name) {
    int value = 0;
    socklen_t len = sizeof(value);
    return 0 == getsockopt(fd, level, name, &value, &len) && value != 0;
}

// Whether socket `fd` sends from `src`, and no socket of another program can share its binding.
bool sends_from(int fd, const Endpoint &src) {
    sockaddr_storage ss{};
    socklen_t len = sizeof(ss);
    if (0 != getsockname(fd, (sockaddr *) &ss, &len)) {
        return false; // not a socket, or not open any more
    }
    uint16_t port;
    if (ss.ss_family == AF_INET) {
        port = ntohs(((const sockaddr_in *) &ss)->sin_port);
    } else if (ss.ss_family == AF_INET6) {
        port = ntohs(((const sockaddr_in6 *) &ss)->sin6_port);
    } else {
        return false;
    }
    if (port != src.port) {
        return false;
    }

    int type = 0;
    socklen_t type_len = sizeof(type);
    if (0 != getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &type_len) || type != SOCK_DGRAM) {
        return false;
    }

    bool covers = false;
    if (ss.ss_family == AF_INET) {
        const in_addr &a = ((const sockaddr_in *) &ss)->sin_addr;
        covers = src.family == AF_INET && (a.s_addr == htonl(INADDR_ANY) || 0 == memcmp(&a, src.addr, 4));
    } else {
        const in6_addr &a = ((const sockaddr_in6 *) &ss)->sin6_addr;
        if (src.family == AF_INET) {
            if (IN6_IS_ADDR_V4MAPPED(&a)) {
                covers = 0 == memcmp(&a.s6_addr[12], src.addr, 4);
            } else if (IN6_IS_ADDR_UNSPECIFIED(&a)) {
                // [::] takes IPv4 only when it is dual-stack; an IPv6-only one leaves the IPv4 port to anybody
                covers = !flag_set(fd, IPPROTO_IPV6, IPV6_V6ONLY);
            }
        } else {
            covers = IN6_IS_ADDR_UNSPECIFIED(&a) || 0 == memcmp(a.s6_addr, src.addr, 16);
        }
    }
    if (!covers) {
        return false;
    }

    // With these, a socket of another program may hold the very same address and port.
    if (flag_set(fd, SOL_SOCKET, SO_REUSEADDR)) {
        return false;
    }
#ifdef SO_REUSEPORT
    if (flag_set(fd, SOL_SOCKET, SO_REUSEPORT)) {
        return false;
    }
#endif
    return true;
}

// Every descriptor number up to the limit: works wherever there is no /proc.
bool scan_descriptor_numbers(const Endpoint &src, int skip_fd) {
    constexpr long MAX_SCANNED = 1L << 16;
    long limit = 4096;
    rlimit rl{};
    if (0 == getrlimit(RLIMIT_NOFILE, &rl) && rl.rlim_cur != RLIM_INFINITY) {
        limit = (long) rl.rlim_cur;
    }
    limit = std::min(limit, MAX_SCANNED);
    for (long fd = 0; fd < limit; ++fd) {
        if (fd != skip_fd && sends_from((int) fd, src)) {
            return true;
        }
    }
    return false;
}

#ifdef __linux__
// /proc/self/fd lists just the open descriptors (Android included: a process may always read its own). On a
// descriptor that is no socket getsockname() fails at once, before any security hook.
std::optional<bool> scan_proc_self_fd(const Endpoint &src, int skip_fd) {
    DIR *dir = opendir("/proc/self/fd");
    if (dir == nullptr) {
        return std::nullopt;
    }
    int dir_fd = dirfd(dir);
    bool found = false;
    while (const dirent *entry = readdir(dir)) {
        char *end = nullptr;
        long fd = strtol(entry->d_name, &end, 10);
        if (end == entry->d_name || *end != '\0' || fd == dir_fd || fd == skip_fd) {
            continue;
        }
        if (sends_from((int) fd, src)) {
            found = true;
            break;
        }
    }
    closedir(dir);
    return found;
}
#endif // __linux__

} // namespace

bool own_udp_source_supported() {
    return true;
}

bool own_udp_source(const sockaddr *src, int skip_fd) {
    Endpoint endpoint;
    if (src == nullptr || !to_endpoint(src, &endpoint) || endpoint.port == 0) {
        return false;
    }
#ifdef __linux__
    if (std::optional<bool> found = scan_proc_self_fd(endpoint, skip_fd); found.has_value()) {
        return *found;
    }
#endif
    return scan_descriptor_numbers(endpoint, skip_fd);
}

#endif // _WIN32

} // namespace ag
