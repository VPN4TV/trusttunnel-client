// VPN4TV: a SOCKS-mode copy of AdGuard's platform/apple/VpnClient/VpnClient.mm. The
// socket protection and certificate check are the same; the client is started with
// connect(AutoSetup{}), which opens the [listener.socks] of its config, instead of
// taking the packet flow (UseProcessPackets). The build defines
// VPN4TV_IN_PROCESS_BRIDGE, which turns on what Android's in-process bridge has: the
// UDP relay serves sockets of this process only, a failed first connect goes on as
// a recovery, and the app's system DNS servers are not replaced at connect.

#import "VTTrustTunnelClient.h"

#import "common/logger.h"
#import "common/socket_address.h"
#import "net/network_manager.h"
#import "vpn/trusttunnel/auto_network_monitor.h"
#import "vpn/trusttunnel/client.h"

#import "toml++/toml.h"
#include "trusttunnel_deeplink.h"

#import <ifaddrs.h>
#import <net/if.h>
#import <netinet/in.h>

#include <mutex>

static ag::Logger g_logger("VPN4TV_TT");
static NSString *const kErrorDomain = @"com.vpn4tv.TrustTunnel";

static NSError *makeError(NSInteger code, NSString *message) {
    return [NSError errorWithDomain:kErrorDomain code:code userInfo:@{NSLocalizedDescriptionKey: message}];
}

#if TARGET_OS_IPHONE
static ag::SocketAddress get_interface_address(const char *if_name, int family) {
    struct ifaddrs *ifaddr, *ifa;
    if (getifaddrs(&ifaddr) == 0) {
        for (ifa = ifaddr; ifa != NULL; ifa = ifa->ifa_next) {
            if (0 != strcmp(ifa->ifa_name, if_name) || ifa->ifa_addr == NULL) {
                continue;
            }
            if (ifa->ifa_addr->sa_family == family) {
                ag::SocketAddress sa{ifa->ifa_addr};
                if (family == AF_INET6 && sa.addr()[0] == 0xfe && sa.addr()[1] == 0x80) {
                    continue;
                }
                freeifaddrs(ifaddr);
                return sa;
            }
        }
        freeifaddrs(ifaddr);
    }
    return {};
}
#endif

// The extension's own sockets never enter its tunnel, so this is not needed to
// avoid a loop; it pins the session to the physical interface the network monitor
// follows, as AdGuard's extension does. Without a known interface it lets the
// socket go (SOCKS mode: no tunnel of the library's own is active).
static bool protectSocket(ag::SocketProtectEvent *event) {
    char if_name[IF_NAMESIZE] = "not set";
    uint32_t idx = ag::vpn_network_manager_get_outbound_interface();
    if (idx != 0 && !if_indextoname(idx, if_name)) {
        dbglog(g_logger, "Failed to resolve outbound interface index {}: {}", idx, strerror(errno));
        return false;
    }
    if (idx == 0) {
        return !ag::vpn_network_manager_get_tunnel_active();
    }
    int family = event->peer->sa_family;
    if (family == AF_INET) {
        if (setsockopt(event->fd, IPPROTO_IP, IP_BOUND_IF, &idx, sizeof(idx)) != 0) {
            dbglog(g_logger, "Setsockopt BOUND_IF failed: {}", strerror(errno));
            return false;
        }
    } else if (family == AF_INET6) {
        if (setsockopt(event->fd, IPPROTO_IPV6, IPV6_BOUND_IF, &idx, sizeof(idx)) != 0) {
            dbglog(g_logger, "Setsockopt BOUND_IF failed: {}", strerror(errno));
            return false;
        }
    } else {
        return true;
    }
#if TARGET_OS_IPHONE
    if (auto sa = get_interface_address(if_name, family); sa.valid()) {
        if (bind(event->fd, sa.c_sockaddr(), sa.c_socklen()) != 0) {
            dbglog(g_logger, "Bind to {} failed: {}", sa, strerror(errno));
            return false;
        }
    } else {
        dbglog(g_logger, "No address to bind on {}", ag::safe_to_string_view(if_name));
        return false;
    }
#endif
    return true;
}

static _Nullable SecCertificateRef convertCertificate(X509 *cert) {
    unsigned char *buffer = NULL;
    int len = i2d_X509(cert, &buffer);
    if (len < 0) {
        return NULL;
    }
    NSData *data = [[NSData alloc] initWithBytesNoCopy:(void *)buffer
                                                length:len
                                           deallocator:^void(void *bytes, NSUInteger length) {
                                               OPENSSL_free(bytes);
                                           }];
    return SecCertificateCreateWithData(NULL, (__bridge CFDataRef)data);
}

static bool verifyCertificate(const ag::VpnVerifyCertificateEvent *event) {
    SecCertificateRef cert = convertCertificate(event->cert);
    if (!cert) {
        errlog(g_logger, "Failed to create certificate object");
        return false;
    }
    STACK_OF(X509) *chain = event->chain;
    int chainLength = chain ? sk_X509_num(chain) : 0;
    NSMutableArray *trustArray = [[NSMutableArray alloc] initWithCapacity:chainLength + 1];
    [trustArray addObject:(__bridge_transfer id)cert];
    for (int i = 0; i < chainLength; ++i) {
        SecCertificateRef chainedCert = convertCertificate(sk_X509_value(chain, i));
        if (!chainedCert) {
            errlog(g_logger, "Failed to create chained certificate object");
            return false;
        }
        [trustArray addObject:(__bridge_transfer id)chainedCert];
    }
    SecPolicyRef policy = SecPolicyCreateBasicX509();
    SecTrustRef trust = NULL;
    OSStatus status = SecTrustCreateWithCertificates((__bridge CFTypeRef)trustArray, policy, &trust);
    if (policy) {
        CFRelease(policy);
    }
    if (status != errSecSuccess || trust == NULL) {
        if (trust) {
            CFRelease(trust);
        }
        return false;
    }
    SecTrustSetAnchorCertificatesOnly(trust, false);
    bool ok = SecTrustEvaluateWithError(trust, NULL);
    CFRelease(trust);
    return ok;
}

namespace {
std::mutex g_log_guard;
void (^g_log_handler)(NSInteger, NSString *) = nil;

NSInteger toLevel(ag::LogLevel level) {
    switch (level) {
    case ag::LOG_LEVEL_ERROR: return 0;
    case ag::LOG_LEVEL_WARN: return 1;
    case ag::LOG_LEVEL_INFO: return 2;
    case ag::LOG_LEVEL_DEBUG: return 3;
    case ag::LOG_LEVEL_TRACE: return 4;
    }
    return 2;
}

ag::LogLevel fromLevel(NSInteger level) {
    switch (level) {
    case 0: return ag::LOG_LEVEL_ERROR;
    case 1: return ag::LOG_LEVEL_WARN;
    case 3: return ag::LOG_LEVEL_DEBUG;
    case 4: return ag::LOG_LEVEL_TRACE;
    default: return ag::LOG_LEVEL_INFO;
    }
}
} // namespace

@interface VTTrustTunnelClient () {
    std::unique_ptr<ag::TrustTunnelClient> _client;
    std::unique_ptr<ag::AutoNetworkMonitor> _monitor;
}
@end

@implementation VTTrustTunnelClient

+ (nullable NSString *)decodeDeepLink:(NSString *)uri error:(NSError **)error {
    DeepLinkError *cError = nullptr;
    char *result = trusttunnel_deeplink_decode(uri.UTF8String, &cError);
    if (result == NULL) {
        const char *message = cError ? trusttunnel_deeplink_error_message(cError) : nullptr;
        if (error) {
            *error = makeError(1, message ? [NSString stringWithUTF8String:message] : @"Unknown deep-link decode error");
        }
        trusttunnel_deeplink_error_free(cError);
        return nil;
    }
    NSString *toml = [NSString stringWithUTF8String:result];
    trusttunnel_deeplink_string_free(result);
    return toml;
}

+ (BOOL)setSystemDnsServers:(NSArray<NSString *> *)servers {
    ag::SystemDnsServers native;
    native.main.reserve(servers.count);
    for (NSString *server in servers) {
        native.main.emplace_back(ag::SystemDnsServer{.address = server.UTF8String});
    }
    return ag::vpn_network_manager_update_system_dns(std::move(native));
}

+ (void)setLogHandler:(nullable void (^)(NSInteger level, NSString *line))handler level:(NSInteger)level {
    {
        std::scoped_lock lock(g_log_guard);
        g_log_handler = [handler copy];
    }
    ag::Logger::set_log_level(fromLevel(level));
    if (handler == nil) {
        ag::Logger::set_callback(ag::Logger::LOG_TO_STDERR);
        return;
    }
    ag::Logger::set_callback([](ag::LogLevel level, std::string_view message) {
        void (^callback)(NSInteger, NSString *) = nil;
        {
            std::scoped_lock lock(g_log_guard);
            callback = g_log_handler;
        }
        if (callback == nil) {
            return;
        }
        @autoreleasepool {
            NSString *line = [[NSString alloc] initWithBytes:message.data()
                                                      length:message.size()
                                                    encoding:NSUTF8StringEncoding];
            callback(toLevel(level), line ?: @"");
        }
    });
}

- (nullable instancetype)initWithConfig:(NSString *)toml
                           stateHandler:(void (^)(NSInteger state))stateHandler
                                  error:(NSError **)error {
    self = [super init];
    if (!self) {
        return nil;
    }
    toml::parse_result parsed = toml::parse(toml.UTF8String);
    if (!parsed) {
        if (error) {
            *error = makeError(2, [NSString stringWithFormat:@"config does not parse: %s",
                                   std::string(parsed.error().description()).c_str()]);
        }
        return nil;
    }
    auto config = ag::TrustTunnelConfig::build_config(parsed);
    if (!config) {
        if (error) {
            *error = makeError(3, @"config is not a valid TrustTunnel configuration");
        }
        return nil;
    }
    ag::vpn_post_quantum_group_set_enabled(config->post_quantum_group_enabled);
    void (^handler)(NSInteger) = [stateHandler copy];
    ag::VpnCallbacks callbacks = {
        .protect_handler = [](ag::SocketProtectEvent *event) {
            event->result = protectSocket(event) ? 0 : -1;
        },
        .verify_handler = [](ag::VpnVerifyCertificateEvent *event) {
            event->result = verifyCertificate(event) ? 0 : -1;
        },
        .state_changed_handler = [handler](ag::VpnStateChangedEvent *event) {
            handler((NSInteger)event->state);
        },
        // SOCKS mode: the library writes no packets to the app.
        .client_output_handler = [](ag::VpnClientOutputEvent *) {},
        .connection_info_handler = [](ag::VpnConnectionInfoEvent *) {},
    };
    _client = std::make_unique<ag::TrustTunnelClient>(std::move(*config), std::move(callbacks));
    _monitor = std::make_unique<ag::AutoNetworkMonitor>(_client.get(), std::string{});
    if (!_monitor->start()) {
        if (error) {
            *error = makeError(4, @"network monitor did not start");
        }
        return nil;
    }
    return self;
}

- (void)dealloc {
    if (_monitor) {
        _monitor->stop();
        _monitor = nullptr;
    }
}

- (BOOL)start:(NSError **)error {
    auto failure = _client->connect(ag::TrustTunnelClient::AutoSetup{});
    if (failure) {
        if (error) {
            *error = makeError(5, [NSString stringWithUTF8String:failure->pretty_str().c_str()]);
        }
        return NO;
    }
    return YES;
}

- (void)stop {
    _client->disconnect();
}

- (void)notifySleep {
    _client->notify_sleep();
}

- (void)notifyWake {
    _client->notify_wake();
}

@end
