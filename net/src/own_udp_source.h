#pragma once

#ifdef _WIN32
#include <winsock2.h>
#else
#include <sys/socket.h>
#endif

namespace ag {

/**
 * Whether `own_udp_source()` works on this platform (everywhere but Windows).
 */
bool own_udp_source_supported();

/**
 * Whether a datagram that came from `src` was sent by a UDP socket of this very process.
 *
 * A datagram carries no credentials, so a relay on the loopback cannot otherwise tell its client from any
 * other program on the device. An unprivileged program cannot forge the source address, and an address
 * with a port belongs to one socket only, unless sockets share it through SO_REUSEADDR or SO_REUSEPORT.
 * So the source is ours when one of our UDP sockets is bound to it (or to the wildcard address of its
 * family, at its port) and allows no such sharing.
 *
 * Costs a few system calls per open descriptor; meant to be asked once per new source.
 *
 * @param src     source of the datagram (AF_INET or AF_INET6; an IPv4-mapped address is fine)
 * @param skip_fd descriptor to leave out (the socket the datagram came in on), or -1
 */
bool own_udp_source(const sockaddr *src, int skip_fd);

} // namespace ag
