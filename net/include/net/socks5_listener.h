#pragma once

#include <cstdint>
#include <string>
#include <string_view>

#include "common/defs.h"
#include "common/logger.h"
#include "common/socket_address.h"
#include "net/socket_manager.h"
#include "net/tcp_socket.h"
#include "vpn/event_loop.h"
#include "vpn/platform.h"
#include "vpn/utils.h"

namespace ag {

enum Socks5ListenerStartResult {
    SOCKS5L_START_SUCCESS = 0,
    SOCKS5L_START_ADDR_IN_USE,
    SOCKS5L_START_FAILURE,
};

enum Socks5ListenerEvent {
    SOCKS5L_EVENT_GENERATE_CONN_ID, /**< Called before registering a new incoming connection (raised with a pointer to
                                       buffer to store the ID) */
    SOCKS5L_EVENT_CONNECT_REQUEST,  /** Called when new incoming connection is appeared (raised with
                                       `socks5l_connect_request_event_t`) */
    SOCKS5L_EVENT_CONNECTION_ACCEPTED, /** Called when passed connection is accepted (raised with connection id) */
    SOCKS5L_EVENT_READ, /**< Called when some data needs to be sent via connection (raised with `socks5l_read_event_t`)
                         */
    SOCKS5L_EVENT_DATA_SENT, /**< Called when some data was sent to client (raised with `socks5l_data_sent_event_t`) */
    SOCKS5L_EVENT_CONNECTION_CLOSED, /**< Called when connection is closed by client (raised with
                                        `socks5l_connection_closed_event_t`) */
    SOCKS5L_EVENT_PROTECT_SOCKET,    /**< Called when socket needs to be protected (raised with `SocketProtectEvent`)
                                      */
};

enum Socks5ConnectionAddressType {
    S5CAT_SOCKADDR,    /**< either ipv4 or ipv6 address + port */
    S5CAT_DOMAIN_NAME, /**< domain name + port */
};

struct Socks5ConnectionAddress {
    Socks5ConnectionAddressType type;
    SocketAddress ip;
    struct {
        std::string name;
        uint16_t port;
    } domain;
};

struct Socks5ConnectRequestEvent {
    uint64_t id;                        /**< connection identifier */
    int proto;                          /**< connection protocol */
    const SocketAddress *src;           /**< source address of connection */
    const Socks5ConnectionAddress *dst; /**< destination address */
    std::string_view app_name;          /**< name of application that initiated this request */
};

struct Socks5ReadEvent {
    uint64_t id;         /**< connection identifier */
    const uint8_t *data; /**< data buffer */
    size_t length;       /**< data length */
    int result;          /**< FILLED BY HANDLER: operation result (0 in case of success, non-zero otherwise) */
};

struct Socks5DataSentEvent {
    uint64_t id;   /**< connection identifier */
    size_t length; /**< sent bytes number */
};

struct Socks5ConnectionClosedEvent {
    uint64_t id;    /**< connection identifier */
    VpnError error; /**< error if connection closed unexpectedly */
};

struct Socks5Listener;

struct Socks5ListenerHandler {
    void (*func)(void *arg, Socks5ListenerEvent what, void *data);
    void *arg;
};

enum Socks5ConnectResult {
    S5LCR_SUCCESS,
    S5LCR_REJECT,
    S5LCR_TIMEOUT,
    S5LCR_UNREACHABLE,
};

/**
 * Whom the relay of a UDP association takes datagrams from.
 *
 * UDP carries no password, so whatever the TCP side checked, the relay itself has to tell its client from
 * any other program on the host. In every policy the relay lives on the loopback address the client reached
 * (an association asked for over any other address is refused) and only for as long as the control
 * connection; datagrams from sources off the loopback, or from anybody the policy does not admit, are
 * dropped without a word.
 */
enum Socks5UdpClientPolicy {
    /**
     * One source per association: the address the UDP ASSOCIATE request names, when it is a concrete
     * loopback address with a port (just the port, when the address is unspecified); otherwise the first
     * loopback source that sends a well-formed datagram. A loopback address with port 0 does not name a
     * source: sing-box writes the destination of its first datagram there, with the port zeroed.
     */
    S5UCP_FIRST_SOURCE = 0,
    /**
     * As `S5UCP_FIRST_SOURCE`, and that source must also be a UDP socket of this very process, so no other
     * program can take the association by sending first. For a listener whose clients all live in the same
     * process.
     */
    S5UCP_FIRST_SOURCE_OWN_PROCESS,
    /**
     * Any number of sources, each of which must be a UDP socket of this very process; the address in the
     * request is not looked at. For in-process clients that send from a socket per query and name something
     * else in the request (the DNS proxy names the address of the listener itself).
     */
    S5UCP_OWN_PROCESS,
};

struct Socks5ListenerConfig {
    /** Event loop */
    VpnEventLoop *ev_loop;
    /**
     * Address to listen on for SOCKS5 traffic (if not set, `127.0.0.1` will be used).
     * Recognized formats are:
     *    - [IPv6Address]:port
     *    - [IPv6Address]
     *    - IPv6Address
     *    - IPv4Address:port
     *    - IPv4Address
     * If port is 0 or not specified, it will be chosen automatically.
     */
    SocketAddress listen_address;
    /** IO operations timeout */
    Millis timeout;
    /** Socket manager */
    SocketManager *socket_manager;
    /** Reaching this read buffer size causes stop reads from network (if 0, takes no effect) */
    size_t read_threshold;
    /**
     * If set, require this username to connect.
     * Must be set if `listen_address` is not a loopback address or if `password` is set.
     */
    std::string_view username;
    /**
     * If set, require this password to connect.
     * Must be set if `username` is set.
     */
    std::string_view password;
    /**
     * Whom the relays of UDP associations take datagrams from (see `Socks5UdpClientPolicy`).
     * Where a process cannot list its own sockets (Windows), the policies that need it fall back to
     * `S5UCP_FIRST_SOURCE` and to any loopback source respectively.
     */
    Socks5UdpClientPolicy udp_client_policy;
};

/**
 * Create socks5 listener
 * @param config configuration
 * @param handler event handler
 * @return listener
 */
Socks5Listener *socks5_listener_create(const Socks5ListenerConfig *config, const Socks5ListenerHandler *handler);

/**
 * Start socks5 listener
 * @param listener listener instance
 */
Socks5ListenerStartResult socks5_listener_start(Socks5Listener *listener);

/**
 * Stop socks5 listener
 * @param listener listener instance
 */
void socks5_listener_stop(Socks5Listener *listener);

/**
 * Destroy socks5 listener
 * @param listener listener instance
 */
void socks5_listener_destroy(Socks5Listener *listener);

/**
 * Complete connect request raised with `SOCKS5L_EVENT_CONNECT_REQUEST`
 * @param listener listener
 * @param id connection id
 * @param result connect result
 */
void socks5_listener_complete_connect_request(Socks5Listener *listener, uint64_t id, Socks5ConnectResult result);

/**
 * Send data via connection
 * @param listener listener
 * @param id connection id
 * @param data data to send
 * @param length data length
 * @return 0 on success, non-zero value otherwise
 */
int socks5_listener_send_data(Socks5Listener *listener, uint64_t id, const uint8_t *data, size_t length);

/**
 * Close connection
 * @note: `SOCKS5L_EVENT_CONNECTION_CLOSED` event will be fired synchronously
 *
 * @param listener listener
 * @param id connection id
 * @param graceful whether connection should be closed gracefully
 */
void socks5_listener_close_connection(Socks5Listener *listener, uint64_t id, bool graceful);

/**
 * Get flow control for connection
 * @param listener listener
 * @param id connection id
 */
TcpFlowCtrlInfo socks5_listener_flow_ctrl_info(const Socks5Listener *listener, uint64_t id);

/**
 * Enable/disable read events on connection
 * @param listener listener
 * @param id connection id
 * @param on if true, enable
 */
void socks5_listener_turn_read(const Socks5Listener *listener, uint64_t id, bool on);

/**
 * Get the address is being listened for SOCKS requests
 */
const SocketAddress *socks5_listener_listen_address(const Socks5Listener *listener);

} // namespace ag
