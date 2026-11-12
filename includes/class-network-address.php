<?php
/**
 * Validated IPv4/IPv6 CIDR operations and range-list parsing.
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

final class Witen_Network_Address {
    /**
     * The one text form of an address: surrounding space trimmed, IPv6 compressed and lower
     * case, and IPv4-mapped IPv6 (::ffff:a.b.c.d) unwrapped to the IPv4 address it carries.
     * Null when $ip is not a single valid address.
     */
    public static function canonical( string $ip ): ?string {
        return \Witen\Security\NetworkAddress::canonical( trim( $ip ) );
    }

    /**
     * What failures and lockouts are counted against. An IPv4 address counts as itself. An
     * IPv6 address counts as its /64 network (for example 2001:db8:1:2::/64): one subscriber
     * holds a whole /64, so a client that changes address inside it for every request is
     * still one client. Null when $ip is not a single valid address.
     */
    public static function lockout_key( string $ip ): ?string {
        $canonical = self::canonical( $ip );
        if ( $canonical === null || ! str_contains( $canonical, ':' ) ) {
            return $canonical;
        }
        try {
            return \Witen\Security\NetworkAddress::normalize( $canonical . '/64' );
        } catch ( \InvalidArgumentException $error ) {
            return null;
        }
    }

    public function in_cidr( string $ip, string $cidr ): bool {
        return \Witen\Security\NetworkAddress::contains( $cidr, $ip );
    }

    /** @return string[] */
    public function parse_cidr_lines( string $body ): array {
        return \Witen\Security\NetworkAddress::parseLines( $body );
    }
}
