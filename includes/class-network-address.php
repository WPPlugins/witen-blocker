<?php
/**
 * Validated IPv4/IPv6 CIDR operations and range-list parsing.
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

final class Witen_Network_Address {
    public function in_cidr( string $ip, string $cidr ): bool {
        return \Witen\Security\NetworkAddress::contains( $cidr, $ip );
    }

    /** @return string[] */
    public function parse_cidr_lines( string $body ): array {
        return \Witen\Security\NetworkAddress::parseLines( $body );
    }
}
