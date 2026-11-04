#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

/// VPN4TV: TrustTunnel as a bridge inside the app's packet-tunnel extension, as on
/// Android: a SOCKS5 listener on the loopback (the [listener.socks] of the config,
/// with its username and password) that sing-box reaches with a socks outbound.
/// Not the library's TUN mode: sing-box owns the packet flow.
@interface VTTrustTunnelClient : NSObject

/// The [endpoint] TOML a tt:// link decodes to, or nil with the reason in error.
+ (nullable NSString *)decodeDeepLink:(NSString *)uri error:(NSError **)error;

/// The system DNS servers the library's own DNS proxy forwards to. The app passes a
/// dead end (["127.0.0.1:9"]) so that unauthenticated listener answers nothing.
+ (BOOL)setSystemDnsServers:(NSArray<NSString *> *)servers;

/// Library log lines (level 0 error … 4 trace) to handler; nil restores the default sink.
+ (void)setLogHandler:(nullable void (^)(NSInteger level, NSString *line))handler level:(NSInteger)level;

/// A client for one config (TOML with [endpoint] and [listener.socks]); nil when it
/// does not parse or the network monitor cannot start.
- (nullable instancetype)initWithConfig:(NSString *)toml
                           stateHandler:(void (^)(NSInteger state))stateHandler
                                  error:(NSError **)error;
- (instancetype)init NS_UNAVAILABLE;

/// Opens the SOCKS listener and starts the session to the endpoint.
- (BOOL)start:(NSError **)error;
- (void)stop;
- (void)notifySleep;
- (void)notifyWake;

@end

NS_ASSUME_NONNULL_END
