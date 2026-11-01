// UDP ASSOCIATE of the SOCKS5 listener: whom an association's relay takes datagrams from.
//
// A datagram carries no password, so whatever the TCP side checked, any program on the host could send
// through a relay that takes everybody. These tests drive a real listener over real loopback sockets.

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <functional>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include <gtest/gtest.h>

#ifndef _WIN32
#include <arpa/inet.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

#include "common/logger.h"
#include "common/socket_address.h"
#include "net/socket_manager.h"
#include "net/socks5_listener.h"
#include "own_udp_source.h"
#include "vpn/event_loop.h"

#ifndef _WIN32

using namespace ag;
using namespace std::chrono_literals;

namespace {

constexpr std::string_view USERNAME = "user";
constexpr std::string_view PASSWORD = "secret";
constexpr uint8_t DST_A[4] = {1, 2, 3, 4};
constexpr uint8_t DST_B[4] = {5, 6, 7, 8};
constexpr uint16_t DST_PORT = 53;
constexpr auto QUIET = 300ms; // how long a dropped datagram is given to show up anyway

struct ConnectRequest {
    uint64_t id;
    int proto;
    SocketAddress src;
    SocketAddress dst;
};

struct Read {
    uint64_t id;
    std::string data;
};

struct Fd {
    int fd = -1;
    Fd() = default;
    explicit Fd(int fd)
            : fd(fd) {
    }
    Fd(const Fd &) = delete;
    Fd &operator=(const Fd &) = delete;
    Fd(Fd &&other) noexcept
            : fd(std::exchange(other.fd, -1)) {
    }
    Fd &operator=(Fd &&other) noexcept {
        reset();
        fd = std::exchange(other.fd, -1);
        return *this;
    }
    ~Fd() {
        reset();
    }
    void reset() {
        if (fd >= 0) {
            close(fd);
        }
        fd = -1;
    }
};

void set_timeout(int fd, std::chrono::milliseconds timeout) {
    timeval tv{};
    tv.tv_sec = (long) (timeout.count() / 1000);
    tv.tv_usec = (int) ((timeout.count() % 1000) * 1000);
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
}

SocketAddress loopback4(uint16_t port) {
    uint32_t lo = htonl(INADDR_LOOPBACK);
    return SocketAddress({(const uint8_t *) &lo, sizeof(lo)}, port);
}

SocketAddress local_address(int fd) {
    sockaddr_storage ss{};
    socklen_t len = sizeof(ss);
    getsockname(fd, (sockaddr *) &ss, &len);
    return SocketAddress((const sockaddr *) &ss);
}

// A UDP socket bound to 127.0.0.1 on a random port
Fd udp_socket(std::function<void(int)> before_bind = nullptr) {
    Fd s(socket(AF_INET, SOCK_DGRAM, 0));
    if (before_bind) {
        before_bind(s.fd);
    }
    SocketAddress addr = loopback4(0);
    bind(s.fd, addr.c_sockaddr(), addr.c_socklen());
    set_timeout(s.fd, 2s);
    return s;
}

std::vector<uint8_t> socks_datagram(const uint8_t ip[4], uint16_t port, std::string_view payload, uint8_t frag = 0) {
    std::vector<uint8_t> d = {0, 0, frag, 0x01, ip[0], ip[1], ip[2], ip[3], uint8_t(port >> 8), uint8_t(port)};
    d.insert(d.end(), payload.begin(), payload.end());
    return d;
}

std::vector<uint8_t> socks_datagram_name(std::string_view name, uint16_t port, std::string_view payload) {
    std::vector<uint8_t> d = {0, 0, 0, 0x03, uint8_t(name.size())};
    d.insert(d.end(), name.begin(), name.end());
    d.push_back(uint8_t(port >> 8));
    d.push_back(uint8_t(port));
    d.insert(d.end(), payload.begin(), payload.end());
    return d;
}

void send_to(int fd, const SocketAddress &to, const std::vector<uint8_t> &d) {
    ASSERT_EQ((ssize_t) d.size(), sendto(fd, d.data(), d.size(), 0, to.c_sockaddr(), to.c_socklen()));
}

bool send_all(int fd, const std::vector<uint8_t> &d) {
    return (ssize_t) d.size() == send(fd, d.data(), d.size(), 0);
}

bool recv_exact(int fd, uint8_t *buf, size_t n) {
    size_t got = 0;
    while (got < n) {
        ssize_t r = recv(fd, buf + got, n - got, 0);
        if (r <= 0) {
            return false;
        }
        got += r;
    }
    return true;
}

// Requested DST.ADDR/DST.PORT of a UDP ASSOCIATE
struct Requested {
    uint8_t atyp;
    std::vector<uint8_t> addr;
    uint16_t port;

    static Requested v4(const SocketAddress &a) {
        Uint8View b = a.addr();
        return {0x01, {b.begin(), b.end()}, a.port()};
    }
    static Requested zeros() {
        return {0x01, {0, 0, 0, 0}, 0};
    }
    static Requested v6_loopback_port0() {
        std::vector<uint8_t> a(16, 0);
        a[15] = 1;
        return {0x04, a, 0};
    }
    static Requested v4_public_port0() {
        return {0x01, {1, 1, 1, 1}, 0};
    }
};

struct Association {
    Fd tcp;
    uint8_t rep = 0xff;
    SocketAddress relay;
};

class Socks5ListenerUdpTest : public testing::Test {
protected:
    DeclPtr<VpnEventLoop, &vpn_event_loop_destroy> m_loop{vpn_event_loop_create()};
    DeclPtr<SocketManager, &socket_manager_destroy> m_socket_manager{socket_manager_create()};
    std::thread m_loop_thread;
    Socks5Listener *m_listener = nullptr;
    SocketAddress m_listen_address;
    std::atomic<uint64_t> m_next_id{0};

    std::mutex m_mutex;
    std::condition_variable m_cv;
    std::vector<ConnectRequest> m_requests;
    std::vector<Read> m_reads;
    std::vector<uint64_t> m_closed;

    void SetUp() override {
        Logger::set_log_level(LOG_LEVEL_DEBUG);
        m_loop_thread = std::thread([this] {
            vpn_event_loop_run(m_loop.get());
        });
    }

    void TearDown() override {
        event_loop::dispatch_sync(m_loop.get(), [this] {
            if (m_listener != nullptr) {
                socks5_listener_stop(m_listener);
                socks5_listener_destroy(std::exchange(m_listener, nullptr));
            }
        });
        vpn_event_loop_stop(m_loop.get());
        if (m_loop_thread.joinable()) {
            m_loop_thread.join();
        }
    }

    void start_listener(Socks5UdpClientPolicy policy, SocketAddress listen_address = loopback4(0)) {
        event_loop::dispatch_sync(m_loop.get(), [&] {
            Socks5ListenerConfig config = {
                    .ev_loop = m_loop.get(),
                    .listen_address = listen_address,
                    .timeout = Millis{10000},
                    .socket_manager = m_socket_manager.get(),
                    .read_threshold = 0,
                    .username = USERNAME,
                    .password = PASSWORD,
                    .udp_client_policy = policy,
            };
            Socks5ListenerHandler handler = {&handle, this};
            m_listener = socks5_listener_create(&config, &handler);
            ASSERT_NE(m_listener, nullptr);
            ASSERT_EQ(SOCKS5L_START_SUCCESS, socks5_listener_start(m_listener));
            m_listen_address = *socks5_listener_listen_address(m_listener);
        });
    }

    static void handle(void *arg, Socks5ListenerEvent what, void *data) {
        auto *self = (Socks5ListenerUdpTest *) arg;
        switch (what) {
        case SOCKS5L_EVENT_GENERATE_CONN_ID:
            *(uint64_t *) data = ++self->m_next_id;
            break;
        case SOCKS5L_EVENT_CONNECT_REQUEST: {
            auto *event = (Socks5ConnectRequestEvent *) data;
            {
                std::scoped_lock l(self->m_mutex);
                self->m_requests.push_back({event->id, event->proto, *event->src,
                        event->dst->type == S5CAT_SOCKADDR ? event->dst->ip : SocketAddress{}});
            }
            self->m_cv.notify_all();
            uint64_t id = event->id;
            event_loop::submit(self->m_loop.get(), [self, id] {
                socks5_listener_complete_connect_request(self->m_listener, id, S5LCR_SUCCESS);
            }).release();
            break;
        }
        case SOCKS5L_EVENT_CONNECTION_ACCEPTED:
            socks5_listener_turn_read(self->m_listener, *(uint64_t *) data, true);
            break;
        case SOCKS5L_EVENT_READ: {
            auto *event = (Socks5ReadEvent *) data;
            {
                std::scoped_lock l(self->m_mutex);
                self->m_reads.push_back({event->id, std::string((const char *) event->data, event->length)});
            }
            self->m_cv.notify_all();
            event->result = 0;
            break;
        }
        case SOCKS5L_EVENT_CONNECTION_CLOSED: {
            auto *event = (Socks5ConnectionClosedEvent *) data;
            {
                std::scoped_lock l(self->m_mutex);
                self->m_closed.push_back(event->id);
            }
            self->m_cv.notify_all();
            break;
        }
        case SOCKS5L_EVENT_DATA_SENT:
        case SOCKS5L_EVENT_PROTECT_SOCKET:
            break;
        }
    }

    Association associate(const Requested &requested, const SocketAddress *connect_to = nullptr) {
        Association a;
        const SocketAddress &server = connect_to ? *connect_to : m_listen_address;
        a.tcp = Fd(socket(server.c_sockaddr()->sa_family, SOCK_STREAM, 0));
        set_timeout(a.tcp.fd, 3s);
        if (0 != connect(a.tcp.fd, server.c_sockaddr(), server.c_socklen())) {
            ADD_FAILURE() << "connect: " << strerror(errno);
            return a;
        }
        uint8_t buf[64];
        EXPECT_TRUE(send_all(a.tcp.fd, {0x05, 0x01, 0x02}));
        EXPECT_TRUE(recv_exact(a.tcp.fd, buf, 2));
        EXPECT_EQ(buf[1], 0x02);
        std::vector<uint8_t> auth = {0x01, uint8_t(USERNAME.size())};
        auth.insert(auth.end(), USERNAME.begin(), USERNAME.end());
        auth.push_back(uint8_t(PASSWORD.size()));
        auth.insert(auth.end(), PASSWORD.begin(), PASSWORD.end());
        EXPECT_TRUE(send_all(a.tcp.fd, auth));
        EXPECT_TRUE(recv_exact(a.tcp.fd, buf, 2));
        EXPECT_EQ(buf[1], 0x00);
        std::vector<uint8_t> request = {0x05, 0x03, 0x00, requested.atyp};
        request.insert(request.end(), requested.addr.begin(), requested.addr.end());
        request.push_back(uint8_t(requested.port >> 8));
        request.push_back(uint8_t(requested.port));
        EXPECT_TRUE(send_all(a.tcp.fd, request));
        if (!recv_exact(a.tcp.fd, buf, 4)) {
            ADD_FAILURE() << "no reply to UDP ASSOCIATE";
            return a;
        }
        a.rep = buf[1];
        size_t addr_len = (buf[3] == 0x04) ? 16 : 4;
        uint8_t bnd[18];
        EXPECT_TRUE(recv_exact(a.tcp.fd, bnd, addr_len + 2));
        a.relay = SocketAddress({bnd, addr_len}, uint16_t((bnd[addr_len] << 8) | bnd[addr_len + 1]));
        return a;
    }

    size_t request_count() {
        std::scoped_lock l(m_mutex);
        return m_requests.size();
    }

    size_t read_count() {
        std::scoped_lock l(m_mutex);
        return m_reads.size();
    }

    // Waits for the `n`-th read (1-based) and returns it
    std::optional<Read> wait_read(size_t n, std::chrono::milliseconds timeout = 2s) {
        std::unique_lock l(m_mutex);
        if (!m_cv.wait_for(l, timeout, [&] {
                return m_reads.size() >= n;
            })) {
            return std::nullopt;
        }
        return m_reads[n - 1];
    }

    ConnectRequest request(size_t n) {
        std::scoped_lock l(m_mutex);
        return m_requests.at(n - 1);
    }

    bool wait_closed(uint64_t id, std::chrono::milliseconds timeout = 2s) {
        std::unique_lock l(m_mutex);
        return m_cv.wait_for(l, timeout, [&] {
            return std::find(m_closed.begin(), m_closed.end(), id) != m_closed.end();
        });
    }

    // Asserts nothing new arrives in a while
    void expect_quiet(size_t reads_before, size_t requests_before) {
        std::this_thread::sleep_for(QUIET);
        EXPECT_EQ(read_count(), reads_before);
        EXPECT_EQ(request_count(), requests_before);
    }

    // Sends a datagram from a socket of a forked child, which this process never sees
    static void send_from_child(const SocketAddress &relay, const std::vector<uint8_t> &d) {
        pid_t pid = fork();
        if (pid == 0) {
            int s = socket(AF_INET, SOCK_DGRAM, 0);
            ssize_t r = sendto(s, d.data(), d.size(), 0, relay.c_sockaddr(), relay.c_socklen());
            _exit(r == (ssize_t) d.size() ? 0 : 1);
        }
        ASSERT_GT(pid, 0);
        int status = 0;
        ASSERT_EQ(pid, waitpid(pid, &status, 0));
        ASSERT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    }
};

} // namespace

TEST_F(Socks5ListenerUdpTest, RelayIsOnTheLoopbackAndTheFirstSourceOwnsIt) {
    start_listener(S5UCP_FIRST_SOURCE);
    Association a = associate(Requested::zeros());
    ASSERT_EQ(a.rep, 0x00);
    EXPECT_TRUE(a.relay.is_loopback()) << a.relay.str();
    EXPECT_NE(a.relay.port(), 0);

    Fd client = udp_socket();
    Fd stranger = udp_socket();

    send_to(client.fd, a.relay, socks_datagram(DST_A, DST_PORT, "c1"));
    auto first = wait_read(1);
    ASSERT_TRUE(first.has_value());
    EXPECT_EQ(first->data, "c1");
    ASSERT_EQ(request_count(), 1u);
    EXPECT_EQ(request(1).src.port(), local_address(client.fd).port());

    send_to(stranger.fd, a.relay, socks_datagram(DST_A, DST_PORT, "s1"));
    send_to(stranger.fd, a.relay, socks_datagram(DST_B, DST_PORT, "s2"));
    expect_quiet(1, 1);

    // The client opens another flow
    send_to(client.fd, a.relay, socks_datagram(DST_B, DST_PORT, "c2"));
    auto second = wait_read(2);
    ASSERT_TRUE(second.has_value());
    EXPECT_EQ(second->data, "c2");
    EXPECT_EQ(request_count(), 2u);
}

TEST_F(Socks5ListenerUdpTest, RepliesGoToTheClientOnly) {
    start_listener(S5UCP_FIRST_SOURCE);
    Association a = associate(Requested::zeros());
    ASSERT_EQ(a.rep, 0x00);
    Fd client = udp_socket();
    send_to(client.fd, a.relay, socks_datagram(DST_A, DST_PORT, "ping"));
    auto read = wait_read(1);
    ASSERT_TRUE(read.has_value());

    uint64_t id = read->id;
    int sent = -1;
    event_loop::dispatch_sync(m_loop.get(), [&] {
        sent = socks5_listener_send_data(m_listener, id, (const uint8_t *) "pong", 4);
    });
    EXPECT_EQ(sent, 0);

    uint8_t buf[64];
    sockaddr_storage from{};
    socklen_t from_len = sizeof(from);
    ssize_t r = recvfrom(client.fd, buf, sizeof(buf), 0, (sockaddr *) &from, &from_len);
    ASSERT_EQ(r, 10 + 4);
    EXPECT_EQ(0, memcmp(buf, std::vector<uint8_t>({0, 0, 0, 0x01, 1, 2, 3, 4, 0, 53}).data(), 10));
    EXPECT_EQ(0, memcmp(buf + 10, "pong", 4));
    EXPECT_EQ(SocketAddress((const sockaddr *) &from).port(), a.relay.port());
}

// sing-box puts the destination of its first datagram into UDP ASSOCIATE with the port zeroed - a loopback
// or unspecified address of either family - and sends from a socket of its own
TEST_F(Socks5ListenerUdpTest, SingBoxStyleRequestsDoNotLockTheClientOut) {
    start_listener(S5UCP_FIRST_SOURCE);
    size_t n = 0;
    for (const Requested &requested :
            {Requested::v6_loopback_port0(), Requested::v4(loopback4(0)), Requested::v4_public_port0()}) {
        Association a = associate(requested);
        ASSERT_EQ(a.rep, 0x00);
        Fd client = udp_socket();
        send_to(client.fd, a.relay, socks_datagram(DST_A, DST_PORT, "hello"));
        auto read = wait_read(++n);
        ASSERT_TRUE(read.has_value()) << "request " << n;
        EXPECT_EQ(read->data, "hello");
    }
}

TEST_F(Socks5ListenerUdpTest, NamedLoopbackSourceIsTheOnlyOne) {
    start_listener(S5UCP_FIRST_SOURCE);
    Fd client = udp_socket();
    Fd stranger = udp_socket();
    Association a = associate(Requested::v4(local_address(client.fd)));
    ASSERT_EQ(a.rep, 0x00);

    // Sending first does not help a stranger
    send_to(stranger.fd, a.relay, socks_datagram(DST_A, DST_PORT, "s1"));
    expect_quiet(0, 0);

    send_to(client.fd, a.relay, socks_datagram(DST_A, DST_PORT, "c1"));
    auto read = wait_read(1);
    ASSERT_TRUE(read.has_value());
    EXPECT_EQ(read->data, "c1");
}

TEST_F(Socks5ListenerUdpTest, NamedPortWithUnspecifiedAddress) {
    start_listener(S5UCP_FIRST_SOURCE);
    Fd client = udp_socket();
    Fd stranger = udp_socket();
    Requested requested = Requested::zeros();
    requested.port = local_address(client.fd).port();
    Association a = associate(requested);
    ASSERT_EQ(a.rep, 0x00);

    send_to(stranger.fd, a.relay, socks_datagram(DST_A, DST_PORT, "s1"));
    expect_quiet(0, 0);

    send_to(client.fd, a.relay, socks_datagram(DST_A, DST_PORT, "c1"));
    auto read = wait_read(1);
    ASSERT_TRUE(read.has_value());
    EXPECT_EQ(read->data, "c1");
}

TEST_F(Socks5ListenerUdpTest, MalformedDatagramsBindNobody) {
    start_listener(S5UCP_FIRST_SOURCE);
    Association a = associate(Requested::zeros());
    ASSERT_EQ(a.rep, 0x00);
    Fd first = udp_socket();
    Fd second = udp_socket();

    send_to(first.fd, a.relay, socks_datagram(DST_A, DST_PORT, "fragment", /*frag=*/1));
    send_to(first.fd, a.relay, socks_datagram_name("example.org", DST_PORT, "name"));
    send_to(first.fd, a.relay, {0, 0, 0});
    expect_quiet(0, 0);

    send_to(second.fd, a.relay, socks_datagram(DST_A, DST_PORT, "second"));
    auto read = wait_read(1);
    ASSERT_TRUE(read.has_value());
    EXPECT_EQ(read->data, "second");

    send_to(first.fd, a.relay, socks_datagram(DST_A, DST_PORT, "first"));
    expect_quiet(1, 1);
}

TEST_F(Socks5ListenerUdpTest, RelayClosesWithTheControlConnection) {
    start_listener(S5UCP_FIRST_SOURCE);
    Association a = associate(Requested::zeros());
    ASSERT_EQ(a.rep, 0x00);
    Fd client = udp_socket();
    send_to(client.fd, a.relay, socks_datagram(DST_A, DST_PORT, "c1"));
    auto read = wait_read(1);
    ASSERT_TRUE(read.has_value());

    a.tcp.reset();
    EXPECT_TRUE(wait_closed(read->id));

    // The relay's port is free again: nothing holds it any more
    bool freed = false;
    for (int i = 0; i < 50 && !freed; ++i) {
        Fd probe(socket(AF_INET, SOCK_DGRAM, 0));
        freed = 0 == bind(probe.fd, a.relay.c_sockaddr(), a.relay.c_socklen());
        if (!freed) {
            std::this_thread::sleep_for(20ms);
        }
    }
    EXPECT_TRUE(freed);
}

TEST_F(Socks5ListenerUdpTest, OwnProcessFirstSourceIgnoresOtherProcesses) {
    start_listener(S5UCP_FIRST_SOURCE_OWN_PROCESS);
    Association a = associate(Requested::zeros());
    ASSERT_EQ(a.rep, 0x00);

    // Another program sends first and does not take the association
    send_from_child(a.relay, socks_datagram(DST_A, DST_PORT, "child"));
    expect_quiet(0, 0);

    Fd client = udp_socket();
    send_to(client.fd, a.relay, socks_datagram(DST_A, DST_PORT, "c1"));
    auto read = wait_read(1);
    ASSERT_TRUE(read.has_value());
    EXPECT_EQ(read->data, "c1");

    // Nor does a second socket of ours, once there is a client
    Fd second = udp_socket();
    send_to(second.fd, a.relay, socks_datagram(DST_A, DST_PORT, "c2"));
    send_from_child(a.relay, socks_datagram(DST_A, DST_PORT, "child2"));
    expect_quiet(1, 1);
}

// The DNS proxy's way: a socket per query, and the listener's own address in the request
TEST_F(Socks5ListenerUdpTest, OwnProcessTakesEverySocketOfOursAndNobodyElse) {
    start_listener(S5UCP_OWN_PROCESS);
    Association a = associate(Requested::v4(m_listen_address));
    ASSERT_EQ(a.rep, 0x00);

    Fd q1 = udp_socket();
    Fd q2 = udp_socket();
    send_to(q1.fd, a.relay, socks_datagram(DST_A, DST_PORT, "q1"));
    ASSERT_TRUE(wait_read(1).has_value());
    send_to(q2.fd, a.relay, socks_datagram(DST_A, DST_PORT, "q2"));
    auto second = wait_read(2);
    ASSERT_TRUE(second.has_value());
    EXPECT_EQ(second->data, "q2");

    send_from_child(a.relay, socks_datagram(DST_A, DST_PORT, "child"));
    expect_quiet(2, 2);
}

TEST_F(Socks5ListenerUdpTest, SharedPortSocketsDoNotCountAsOurs) {
    start_listener(S5UCP_OWN_PROCESS);
    Association a = associate(Requested::zeros());
    ASSERT_EQ(a.rep, 0x00);
    // Another program could hold this very address and port alongside it
    Fd shared = udp_socket([](int fd) {
        int on = 1;
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));
#ifdef SO_REUSEPORT
        setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &on, sizeof(on));
#endif
    });
    send_to(shared.fd, a.relay, socks_datagram(DST_A, DST_PORT, "shared"));
    expect_quiet(0, 0);
}

TEST_F(Socks5ListenerUdpTest, AssociationOverOtherThanTheLoopbackIsRefused) {
    // A listener on every address, reached through an address of a real interface
    SocketAddress interface_address;
    ifaddrs *list = nullptr;
    if (0 == getifaddrs(&list)) {
        for (ifaddrs *i = list; i != nullptr; i = i->ifa_next) {
            if (i->ifa_addr != nullptr && i->ifa_addr->sa_family == AF_INET && (i->ifa_flags & IFF_UP)) {
                SocketAddress candidate(i->ifa_addr);
                if (!candidate.is_loopback()) {
                    interface_address = candidate;
                    break;
                }
            }
        }
        freeifaddrs(list);
    }
    if (!interface_address.valid()) {
        GTEST_SKIP() << "no IPv4 interface but the loopback";
    }
    uint32_t any = htonl(INADDR_ANY);
    start_listener(S5UCP_FIRST_SOURCE, SocketAddress({(const uint8_t *) &any, sizeof(any)}, 0));
    interface_address.set_port(m_listen_address.port());
    Association a = associate(Requested::zeros(), &interface_address);
    EXPECT_EQ(a.rep, 0x02); // connection not allowed by ruleset

    // Over the loopback the same listener serves it
    SocketAddress lo = loopback4(m_listen_address.port());
    Association b = associate(Requested::zeros(), &lo);
    EXPECT_EQ(b.rep, 0x00);
    EXPECT_TRUE(b.relay.is_loopback());
}

TEST(OwnUdpSource, TellsOurSocketsFromOthers) {
    ASSERT_TRUE(own_udp_source_supported());

    Fd ours = udp_socket();
    SocketAddress ours_address = local_address(ours.fd);
    EXPECT_TRUE(own_udp_source(ours_address.c_sockaddr(), -1));
    EXPECT_FALSE(own_udp_source(ours_address.c_sockaddr(), ours.fd)) << "the skipped descriptor counted";

    // The same port on another address is not ours
    SocketAddress other_address = ours_address;
    uint8_t other_ip[4] = {127, 0, 0, 2};
    other_address = SocketAddress({other_ip, 4}, ours_address.port());
    EXPECT_FALSE(own_udp_source(other_address.c_sockaddr(), -1));

    // A wildcard socket of ours covers every address at its port
    Fd wildcard(socket(AF_INET, SOCK_DGRAM, 0));
    uint32_t any = htonl(INADDR_ANY);
    SocketAddress any_address({(const uint8_t *) &any, sizeof(any)}, 0);
    ASSERT_EQ(0, bind(wildcard.fd, any_address.c_sockaddr(), any_address.c_socklen()));
    SocketAddress via_wildcard = loopback4(local_address(wildcard.fd).port());
    EXPECT_TRUE(own_udp_source(via_wildcard.c_sockaddr(), -1));

    // A TCP socket on the port is not a UDP source
    Fd tcp(socket(AF_INET, SOCK_STREAM, 0));
    SocketAddress lo0 = loopback4(0);
    ASSERT_EQ(0, bind(tcp.fd, lo0.c_sockaddr(), lo0.c_socklen()));
    SocketAddress tcp_address = local_address(tcp.fd);
    Fd probe = udp_socket();
    if (local_address(probe.fd).port() != tcp_address.port()) {
        EXPECT_FALSE(own_udp_source(tcp_address.c_sockaddr(), -1));
    }

    // An IPv4-mapped source is the same source
    sockaddr_in6 mapped{};
    mapped.sin6_family = AF_INET6;
#ifdef __APPLE__
    mapped.sin6_len = sizeof(mapped);
#endif
    mapped.sin6_port = htons(ours_address.port());
    mapped.sin6_addr.s6_addr[10] = 0xff;
    mapped.sin6_addr.s6_addr[11] = 0xff;
    mapped.sin6_addr.s6_addr[12] = 127;
    mapped.sin6_addr.s6_addr[15] = 1;
    EXPECT_TRUE(own_udp_source((const sockaddr *) &mapped, -1));
}

TEST(OwnUdpSource, DualStackAndIpv6OnlyWildcards) {
    for (int v6only : {0, 1}) {
        Fd s(socket(AF_INET6, SOCK_DGRAM, 0));
        ASSERT_GE(s.fd, 0);
        ASSERT_EQ(0, setsockopt(s.fd, IPPROTO_IPV6, IPV6_V6ONLY, &v6only, sizeof(v6only)));
        sockaddr_in6 any{};
        any.sin6_family = AF_INET6;
#ifdef __APPLE__
        any.sin6_len = sizeof(any);
#endif
        ASSERT_EQ(0, bind(s.fd, (const sockaddr *) &any, sizeof(any)));
        uint16_t port = local_address(s.fd).port();

        SocketAddress v4 = loopback4(port);
        EXPECT_EQ(own_udp_source(v4.c_sockaddr(), -1), v6only == 0) << "v6only=" << v6only;

        sockaddr_in6 v6 = any;
        v6.sin6_port = htons(port);
        v6.sin6_addr = in6addr_loopback;
        EXPECT_TRUE(own_udp_source((const sockaddr *) &v6, -1)) << "v6only=" << v6only;
    }
}

TEST(OwnUdpSource, SocketOfAnotherProcessIsNotOurs) {
    int pipe_fds[2];
    ASSERT_EQ(0, pipe(pipe_fds));
    int go[2];
    ASSERT_EQ(0, pipe(go));
    pid_t pid = fork();
    if (pid == 0) {
        close(pipe_fds[0]);
        close(go[1]);
        int s = socket(AF_INET, SOCK_DGRAM, 0);
        SocketAddress lo = loopback4(0);
        bind(s, lo.c_sockaddr(), lo.c_socklen());
        uint16_t port = local_address(s).port();
        write(pipe_fds[1], &port, sizeof(port));
        char c;
        read(go[0], &c, 1); // keep the socket until the parent has looked
        _exit(0);
    }
    ASSERT_GT(pid, 0);
    close(pipe_fds[1]);
    close(go[0]);
    uint16_t port = 0;
    ASSERT_EQ((ssize_t) sizeof(port), read(pipe_fds[0], &port, sizeof(port)));
    SocketAddress theirs = loopback4(port);
    EXPECT_FALSE(own_udp_source(theirs.c_sockaddr(), -1));
    write(go[1], "x", 1);
    int status = 0;
    waitpid(pid, &status, 0);
    close(pipe_fds[0]);
    close(go[1]);
}

#endif // _WIN32
