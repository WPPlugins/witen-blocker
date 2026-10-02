<?php
/**
 * Pure sliding-window and temporary-ban state transitions.
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

final class Witen_Login_Defense {
    /**
     * @param array<string,mixed> $windows
     * @return array{0:array<string,mixed>,1:int}
     */
    public function record_failure( array $windows, string $ip, int $now, int $window_seconds ): array {
        $window_seconds = max( 1, $window_seconds );
        $cutoff = $now - $window_seconds;
        $existing = isset( $windows[ $ip ] ) && is_array( $windows[ $ip ] ) ? $windows[ $ip ] : [];
        $recent = array_values( array_filter( $existing, static function ( $timestamp ) use ( $cutoff, $now ): bool {
            return is_int( $timestamp ) && $timestamp > $cutoff && $timestamp <= $now;
        } ) );
        $recent[] = $now;
        $windows[ $ip ] = $recent;
        return [ $windows, count( $recent ) ];
    }

    /**
     * @param array<string,mixed> $bans
     * @return array<string,mixed>
     */
    public function apply_ban( array $bans, string $ip, int $now, int $duration_seconds ): array {
        $bans[ $ip ] = $now + max( 1, $duration_seconds );
        return $bans;
    }

    /**
     * @param array<string,mixed> $bans
     * @return array{0:array<string,mixed>,1:bool,2:bool}
     */
    public function check_ban( array $bans, string $ip, int $now ): array {
        if ( ! array_key_exists( $ip, $bans ) ) {
            return [ $bans, false, false ];
        }
        if ( is_int( $bans[ $ip ] ) && $bans[ $ip ] > $now ) {
            return [ $bans, true, false ];
        }
        unset( $bans[ $ip ] );
        return [ $bans, false, true ];
    }

    /**
     * @param array<string,mixed> $windows
     * @return array<string,mixed>
     */
    public function clear_failures( array $windows, string $ip ): array {
        unset( $windows[ $ip ] );
        return $windows;
    }
}
