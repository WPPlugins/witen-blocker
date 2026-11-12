<?php
/**
 * Pure collector blocklist parsing and local-state reconciliation.
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

final class Witen_Blocklist_State {
    /** @return array<string,true> */
    public function parse( string $body ): array {
        $incoming = [];
        foreach ( preg_split( '/\R/', $body ) ?: [] as $line ) {
            // Requests are compared in canonical form, so a feed entry written any other way
            // (upper case, uncompressed, IPv4-mapped) would never match one.
            $ip = \Witen\Security\NetworkAddress::canonical( trim( $line ) );
            if ( $ip !== null ) {
                $incoming[ $ip ] = true;
            }
        }
        return $incoming;
    }

    /**
     * @param array<string,mixed> $current
     * @param array<string,mixed> $allowlist
     * @param array<string,true> $incoming
     * @return array{blocklist:array<string,int>,added:string[],removed:string[]}
     */
    public function reconcile( array $current, array $allowlist, array $incoming, int $now, int $hot_size ): array {
        $next = [];
        $removed = [];
        $added = [];
        foreach ( $current as $ip => $timestamp ) {
            if ( ! is_string( $ip ) || ! filter_var( $ip, FILTER_VALIDATE_IP ) ) {
                continue;
            }
			if ( isset( $allowlist[ $ip ] ) ) {
				$removed[] = $ip;
				continue;
			}
            if ( ! isset( $incoming[ $ip ] ) ) {
                $removed[] = $ip;
                continue;
            }
            $next[ $ip ] = is_numeric( $timestamp ) ? (int) $timestamp : $now;
        }
        foreach ( $incoming as $ip => $_ ) {
            if ( ! is_string( $ip ) || ! filter_var( $ip, FILTER_VALIDATE_IP ) || isset( $allowlist[ $ip ] ) ) {
                continue;
            }
            if ( ! isset( $next[ $ip ] ) ) {
                $next[ $ip ] = $now;
                $added[] = $ip;
            }
        }
        $hot_size = max( 1, $hot_size );
        if ( count( $next ) > $hot_size * 2 ) {
            arsort( $next, SORT_NUMERIC );
            $next = array_slice( $next, 0, $hot_size, true );
        }
        return [ 'blocklist' => $next, 'added' => $added, 'removed' => $removed ];
    }
}
