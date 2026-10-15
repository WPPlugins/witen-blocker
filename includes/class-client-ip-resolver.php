<?php
/**
 * Resolve the client address with the SDK's trusted-proxy model.
 *
 * A thin adapter: WordPress keeps the trusted-proxy settings, their migration, and the
 * Cloudflare range refresh; resolution, CDN ranges, and enforceability are SDK-owned.
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

use Witen\Security\ClientIpResolver;
use Witen\Security\ClientIpResult;
use Witen\Security\NetworkAddress;
use Witen\Security\ProxyRangeCatalog;
use Witen\Security\ProxyRangeSnapshot;
use Witen\Security\TrustedProxyPolicy;

final class Witen_Client_Ip_Resolver {
    const MODE_OPTION = 'witen_trusted_proxy_mode';
    const NETWORKS_OPTION = 'witen_trusted_proxy_networks';
    const HEADER_OPTION = 'witen_trusted_proxy_header';
    /** The site's own Cloudflare Worker zones: their subrequests carry a real visitor in CF-Connecting-IP. */
    const WORKER_ZONES_OPTION = 'witen_trusted_proxy_worker_zones';
    /** Removed: trusted CF-Connecting-IP and X-Real-IP from any sender. Migrated, then deleted. */
    const LEGACY_OPTION = 'witen_trusted_proxy_headers';
    /** Set while a migrated X-Real-IP setup still needs the proxy's addresses. */
    const NOTICE_OPTION = 'witen_trusted_proxy_notice';
    const NOTICE_NEEDS_NETWORKS = 'x_real_ip_needs_networks';
    const CLOUDFLARE_RANGES = 'witen_cf_ranges';
    const MAX_HEADER_BYTES = 8192;

    /** @var array<string, TrustedProxyPolicy> */
    private static array $policies = [];

    private TrustedProxyPolicy $policy;

    public function __construct( ?TrustedProxyPolicy $policy = null ) {
        $this->policy = $policy ?? self::policy();
    }

    /**
     * Resolve a request map; pass self::request_server() for the current request.
     *
     * @param array<string,mixed> $server
     */
    public function resolve( array $server ): ClientIpResult {
        return ( new ClientIpResolver( $this->policy ) )->resolve( $server );
    }

    /**
     * The current request's peer and headers, unslashed, for the SDK resolver.
     *
     * @return array<string,string>
     */
    public static function request_server(): array {
        $server = [];
        foreach ( $_SERVER as $key => $value ) {
            if ( ! is_string( $key ) || ( $key !== 'REMOTE_ADDR' && strncmp( $key, 'HTTP_', 5 ) !== 0 ) ) {
                continue;
            }
            if ( is_string( $value ) && strlen( $value ) <= self::MAX_HEADER_BYTES * 4 ) {
                // WordPress slashes $_SERVER; quoted Forwarded values must reach the parser intact.
                // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- the SDK validates every address and label by format.
                $server[ $key ] = wp_unslash( $value );
            }
        }
        return $server;
    }

    /**
     * Validated trusted-proxy settings with safe defaults.
     *
     * @return array{mode: string, networks: list<string>, header: string, worker_zones: list<string>}
     */
    public static function settings(): array {
        $mode = get_option( self::MODE_OPTION, TrustedProxyPolicy::MODE_AUTO );
        $networks = get_option( self::NETWORKS_OPTION, [] );
        $header = get_option( self::HEADER_OPTION, TrustedProxyPolicy::OPERATOR_X_FORWARDED_FOR );
        $zones = get_option( self::WORKER_ZONES_OPTION, [] );
        $zones = is_array( $zones ) ? array_values( array_filter( $zones, static fn ( $zone ): bool => is_string( $zone ) && preg_match( TrustedProxyPolicy::HOSTNAME_PATTERN, $zone ) === 1 ) ) : [];
        return [
            'mode' => in_array( $mode, TrustedProxyPolicy::MODES, true ) ? $mode : TrustedProxyPolicy::MODE_AUTO,
            'networks' => is_array( $networks ) ? array_values( array_filter( $networks, 'is_string' ) ) : [],
            'header' => in_array( $header, TrustedProxyPolicy::OPERATOR_HEADERS, true ) ? $header : TrustedProxyPolicy::OPERATOR_X_FORWARDED_FOR,
            'worker_zones' => array_slice( $zones, 0, TrustedProxyPolicy::MAX_WORKER_ZONES ),
        ];
    }

    /** The policy for this site, built once per settings and range state. */
    public static function policy(): TrustedProxyPolicy {
        self::migrate_legacy_option();
        $settings = self::settings();
        $fresh = get_transient( self::CLOUDFLARE_RANGES );
        $fresh = is_array( $fresh ) ? array_values( array_filter( $fresh, 'is_string' ) ) : [];
        $key = hash( 'sha256', implode( "\n", [ $settings['mode'], $settings['header'], implode( ',', $settings['networks'] ), implode( ',', $settings['worker_zones'] ), implode( ',', $fresh ) ] ) );
        if ( ! isset( self::$policies[ $key ] ) ) {
            if ( count( self::$policies ) >= 8 ) {
                self::$policies = [];
            }
            self::$policies[ $key ] = TrustedProxyPolicy::create(
                $settings['mode'],
                $settings['networks'],
                self::snapshot( $fresh ),
                null,
                true,
                $settings['header'],
                $settings['worker_zones']
            );
        }
        return self::$policies[ $key ];
    }

    /**
     * The SDK's bundled ranges, with Cloudflare widened by the last background refresh.
     * A refresh can only add Cloudflare ranges: a damaged or shrunken list never removes trust.
     *
     * @param array<mixed> $fresh
     */
    public static function snapshot( array $fresh = [] ): ProxyRangeSnapshot {
        $bundled = ( new ProxyRangeCatalog() )->bundled();
        $cloudflare = $bundled->providers['cloudflare'] ?? null;
        if ( $cloudflare === null || $fresh === [] ) {
            return $bundled;
        }
        $added = [ 'ipv4' => [], 'ipv6' => [] ];
        foreach ( $fresh as $network ) {
            if ( ! is_string( $network ) ) {
                continue;
            }
            try {
                $family = str_contains( $network, ':' ) ? 'ipv6' : 'ipv4';
                $added[ $family ] = array_merge( $added[ $family ], ProxyRangeCatalog::validatePayload( [
                    'schema' => ProxyRangeCatalog::SCHEMA,
                    'providers' => [ [ 'id' => 'cloudflare', 'kind' => 'cdn_edge', 'ipv4' => $family === 'ipv4' ? [ $network ] : [], 'ipv6' => $family === 'ipv6' ? [ $network ] : [] ] ],
                ] )['cloudflare'][ $family ] );
            } catch ( \InvalidArgumentException $error ) {
                continue;
            }
        }
        $merged = $cloudflare;
        foreach ( [ 'ipv4', 'ipv6' ] as $family ) {
            $merged[ $family ] = array_values( array_unique( array_merge( $cloudflare[ $family ], $added[ $family ] ) ) );
        }
        if ( $merged === $cloudflare ) {
            return $bundled;
        }
        if ( isset( $merged['range_sets'] ) ) {
            foreach ( $merged['range_sets'] as $index => $set ) {
                if ( $set['class'] === 'cdn_edge' ) {
                    $merged['range_sets'][ $index ]['ipv4'] = $merged['ipv4'];
                    $merged['range_sets'][ $index ]['ipv6'] = $merged['ipv6'];
                }
            }
        }
        return new ProxyRangeSnapshot(
            [ 'cloudflare' => $merged ] + $bundled->providers,
            $bundled->status,
            $bundled->issuedAt,
            $bundled->expiresAt,
            $bundled->version,
            $bundled->spoofWatch,
            $bundled->genericHeaders,
            $bundled->schema
        );
    }

    /**
     * Replace the removed peer-agnostic header trust with peer-bound settings.
     *
     * cf_connecting_ip becomes the built-in Cloudflare provider trust (mode auto), which reads
     * CF-Connecting-IP only from Cloudflare's own ranges. x_real_ip becomes mode custom with the
     * X-Real-IP operator header and no trusted networks, so nothing is trusted until the administrator
     * enters the proxy's addresses; a persistent notice asks for them. x_forwarded_for was
     * never honored and is dropped.
     *
     * @return bool Whether a legacy option was migrated.
     */
    public static function migrate_legacy_option(): bool {
        $legacy = get_option( self::LEGACY_OPTION, null );
        if ( $legacy === null || $legacy === false ) {
            return false;
        }
        $values = is_array( $legacy ) ? $legacy : [ $legacy ];
        $real_ip = in_array( 'x_real_ip', $values, true );
        if ( get_option( self::MODE_OPTION, null ) === null ) {
            update_option( self::MODE_OPTION, $real_ip ? TrustedProxyPolicy::MODE_CUSTOM : TrustedProxyPolicy::MODE_AUTO, true );
        }
        if ( $real_ip ) {
            update_option( self::HEADER_OPTION, TrustedProxyPolicy::OPERATOR_X_REAL_IP, true );
            if ( self::settings()['networks'] === [] ) {
                update_option( self::NOTICE_OPTION, self::NOTICE_NEEDS_NETWORKS, true );
            }
        }
        delete_option( self::LEGACY_OPTION );
        self::$policies = [];
        return true;
    }

    /**
     * Validate and store trusted-proxy settings.
     *
     * @param array<string,mixed> $input mode, networks (newline- or comma-separated), header
     * @return array{0:string,1:string} notice type and message
     */
    public static function save_settings( array $input ): array {
        $mode = is_string( $input['mode'] ?? null ) ? $input['mode'] : '';
        $header = is_string( $input['header'] ?? null ) ? $input['header'] : TrustedProxyPolicy::OPERATOR_X_FORWARDED_FOR;
        $raw = is_string( $input['networks'] ?? null ) ? $input['networks'] : '';
        $raw_zones = is_string( $input['worker_zones'] ?? null ) ? $input['worker_zones'] : '';
        if ( ! in_array( $mode, TrustedProxyPolicy::MODES, true ) || ! in_array( $header, TrustedProxyPolicy::OPERATOR_HEADERS, true ) || strlen( $raw ) > 65536 || strlen( $raw_zones ) > 65536 ) {
            return [ 'error', 'Trusted proxy settings were not saved: choose a listed mode and header.' ];
        }
        $networks = array_values( array_filter( array_map( 'trim', preg_split( '/[\s,]+/', $raw ) ?: [] ), static fn ( string $value ): bool => $value !== '' ) );
        $zones = array_values( array_filter( array_map( 'trim', preg_split( '/[\s,]+/', $raw_zones ) ?: [] ), static fn ( string $value ): bool => $value !== '' ) );
        try {
            $policy = TrustedProxyPolicy::create( $mode, $networks, null, null, true, $header, $zones );
        } catch ( \InvalidArgumentException $error ) {
            return [ 'error', 'Trusted proxy settings were not saved: Worker zones must be up to ' . TrustedProxyPolicy::MAX_WORKER_ZONES . ' hostnames, such as shop.example.com.' ];
        }
        if ( $policy->rejectedNetworks() !== [] ) {
            $refused = array_map( static fn ( array $entry ): string => $entry['value'] . ' (' . $entry['reason'] . ')', array_slice( $policy->rejectedNetworks(), 0, 5 ) );
            return [ 'error', 'Trusted proxy settings were not saved. Fix these entries: ' . implode( ', ', $refused ) ];
        }
        update_option( self::MODE_OPTION, $mode, true );
        update_option( self::NETWORKS_OPTION, $policy->customNetworks(), true );
        update_option( self::HEADER_OPTION, $header, true );
        update_option( self::WORKER_ZONES_OPTION, $policy->ownWorkerZones(), true );
        if ( $policy->customNetworks() !== [] || $header !== TrustedProxyPolicy::OPERATOR_X_REAL_IP ) {
            delete_option( self::NOTICE_OPTION );
        }
        self::$policies = [];
        $broad = $policy->broadNetworks();
        return $broad === []
            ? [ 'success', 'Trusted proxy settings saved.' ]
            : [ 'warning', 'Trusted proxy settings saved. These ranges cover a large public block; trust only your own proxies: ' . implode( ', ', $broad ) ];
    }

    /** Whether the persistent migration notice applies. */
    public static function needs_networks_notice(): bool {
        return get_option( self::NOTICE_OPTION, '' ) === self::NOTICE_NEEDS_NETWORKS && self::settings()['networks'] === [];
    }

    /** Whether an address lies in Cloudflare's edge ranges, including the last refresh. */
    public static function is_cloudflare( string $address ): bool {
        return NetworkAddress::canonical( $address ) !== null && self::policy()->providerOf( $address ) === 'cloudflare';
    }
}
