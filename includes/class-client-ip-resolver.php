<?php
/**
 * Resolve the client address without trusting attacker-controlled proxy headers.
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

final class Witen_Client_Ip_Resolver {
    /**
     * @param array<string,mixed> $server
     * @param string[] $trusted_headers
     * @param callable(string):bool $is_cloudflare
     */
    public function resolve( array $server, array $trusted_headers, callable $is_cloudflare ): string {
        $remote = $this->valid_ip( $server['REMOTE_ADDR'] ?? null );
        $cloudflare_verified = $remote !== null
            && ! empty( $server['HTTP_CF_CONNECTING_IP'] )
            && ! empty( $server['HTTP_CF_RAY'] )
            && $is_cloudflare( $remote );

        if ( $cloudflare_verified || in_array( 'cf_connecting_ip', $trusted_headers, true ) ) {
            $ip = $this->first_header_ip( $server['HTTP_CF_CONNECTING_IP'] ?? null );
            if ( $ip !== null ) {
                return $ip;
            }
        }
        // X-Forwarded-For is deliberately never accepted.
        if ( in_array( 'x_real_ip', $trusted_headers, true ) ) {
            $ip = $this->first_header_ip( $server['HTTP_X_REAL_IP'] ?? null );
            if ( $ip !== null ) {
                return $ip;
            }
        }
        return $remote ?? '0.0.0.0';
    }

    /**
     * @param mixed $value
     */
    private function first_header_ip( $value ): ?string {
        if ( ! is_string( $value ) || $value === '' ) {
            return null;
        }
        return $this->valid_ip( trim( explode( ',', $value, 2 )[0] ) );
    }

    /**
     * @param mixed $value
     */
    private function valid_ip( $value ): ?string {
        if ( ! is_string( $value ) ) {
            return null;
        }
        $ip = filter_var( $value, FILTER_VALIDATE_IP );
        return $ip === false ? null : $ip;
    }
}
