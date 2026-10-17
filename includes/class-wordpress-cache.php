<?php
/** Adapt the SDK cache contract to private, per-site WordPress storage. */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

final class Witen_WordPress_Cache extends \Witen\Cache\FileCache {
    public const OPTION = 'witen_sdk_response_cache';

    public function __construct( private string $scope, private int $ttl = 300 ) {
        // No filesystem cache: WordPress options provide site isolation and
        // avoid placing service responses in a web-accessible upload directory.
    }

    public function getDefaultTtl(): int {
        return $this->ttl;
    }

    public function age( string $key ): ?int {
        $entry = $this->entry( $key );
        return $entry === null ? null : max( 0, time() - $entry['time'] );
    }

    /**
     * @return array{status:string,updated_at?:int,expires_at?:int,body?:string}
     */
    public function snapshot( string $key, int $maximumBytes = 8388608, ?int $now = null ): array {
        if ( $maximumBytes < 1 || $maximumBytes > 16777216 ) {
            throw new \InvalidArgumentException( 'Invalid cache snapshot size.' );
        }
        $entry = $this->entry( $key );
        if ( $entry === null ) {
            return [ 'status' => 'missing' ];
        }
        if ( strlen( $entry['value'] ) > $maximumBytes ) {
            return [ 'status' => 'unavailable' ];
        }
        return [
            'status' => ( $now ?? time() ) - $entry['time'] >= $this->ttl ? 'expired' : 'current',
            'updated_at' => $entry['time'],
            'expires_at' => $entry['time'] + $this->ttl,
            'body' => $entry['value'],
        ];
    }

    /** Refreshes run in background maintenance; contention never blocks a request. */
    public function withLock( string $key, callable $callback, bool $wait = true ): mixed {
        $lock = 'witen_cache_lock_' . hash( 'sha256', $this->scope . "\0" . $key );
        $token = bin2hex( random_bytes( 16 ) );
        $value = [ 'token' => $token, 'expires' => time() + 120 ];
        if ( ! add_option( $lock, $value, '', false ) ) {
            $held = get_option( $lock, [] );
            if ( ! is_array( $held ) || (int) ( $held['expires'] ?? PHP_INT_MAX ) >= time() || ! $this->remove_lock( $lock, $held ) || ! add_option( $lock, $value, '', false ) ) {
                return null;
            }
        }
        try {
            return $callback();
        } finally {
            $this->remove_lock( $lock, $value );
        }
    }

    /**
     * Delete only this lease; an expired worker must not remove its successor.
     * @param array<string,mixed> $value
     */
    private function remove_lock( string $name, array $value ): bool {
        global $wpdb;
        // Options have no compare-and-delete API. Including the serialized
        // value in the predicate preserves atomic ownership during recovery.
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Atomic lease release; invalidate the option cache after a successful deletion.
        $deleted = $wpdb->delete( $wpdb->options, [ 'option_name' => $name, 'option_value' => maybe_serialize( $value ) ], [ '%s', '%s' ] );
        if ( $deleted === 1 ) {
            wp_cache_delete( $name, 'options' );
            return true;
        }
        return false;
    }

    public function get( string $key ): ?string {
        return $this->getWithTtl( $key, $this->ttl );
    }

    public function getWithTtl( string $key, int $ttl ): ?string {
        $entry = $this->entry( $key );
        return $entry !== null && time() - $entry['time'] < $ttl ? $entry['value'] : null;
    }

    public function getStale( string $key ): ?string {
        return $this->entry( $key )['value'] ?? null;
    }

    public function set( string $key, string $value ): bool {
        return $this->withLock( 'response-inventory', fn (): bool => $this->set_entry( $key, $value ), false ) === true;
    }

    private function set_entry( string $key, string $value ): bool {
        $this->invalidate_inventory_cache();
        $cache = get_option( self::OPTION, [] );
        $cache = is_array( $cache ) && ( $cache['scope'] ?? '' ) === $this->scope ? $cache : [];
        $entries = isset( $cache['entries'] ) && is_array( $cache['entries'] ) ? $cache['entries'] : [];
        $id = hash( 'sha256', $key );
        unset( $entries[ $id ] );
        // Only the SDK's small fixed set of feed keys is expected. Bound the
        // inventory anyway, and discard earlier credentials' cached responses.
        $entries = array_slice( $entries, -15, null, true );
        $entries[ $id ] = [ 'time' => time(), 'value' => $value ];
        $next = [ 'scope' => $this->scope, 'entries' => $entries ];
        return update_option( self::OPTION, $next, false ) || get_option( self::OPTION ) === $next;
    }

    public function delete( string $key ): bool {
        return $this->withLock( 'response-inventory', fn (): bool => $this->delete_entry( $key ), false ) === true;
    }

    private function delete_entry( string $key ): bool {
        $this->invalidate_inventory_cache();
        $cache = get_option( self::OPTION, [] );
        $id = hash( 'sha256', $key );
        if ( ! is_array( $cache ) || ( $cache['scope'] ?? '' ) !== $this->scope || ! isset( $cache['entries'][ $id ] ) ) {
            return true;
        }
        unset( $cache['entries'][ $id ] );
        return update_option( self::OPTION, $cache, false ) || get_option( self::OPTION ) === $cache;
    }

    /** An earlier read in this request may predate the worker holding the previous lease. */
    private function invalidate_inventory_cache(): void {
        wp_cache_delete( self::OPTION, 'options' );
        wp_cache_delete( 'notoptions', 'options' );
    }

    /**
     * @return array{time:non-negative-int,value:string}|null
     */
    private function entry( string $key ): ?array {
        $cache = get_option( self::OPTION, [] );
        if ( ! is_array( $cache ) || ( $cache['scope'] ?? '' ) !== $this->scope ) {
            return null;
        }
        $entries = $cache['entries'] ?? null;
        $entry = is_array( $entries ) ? ( $entries[ hash( 'sha256', $key ) ] ?? null ) : null;
        return is_array( $entry ) && is_string( $entry['value'] ?? null ) && is_int( $entry['time'] ?? null )
            && $entry['time'] >= 0 && $entry['time'] <= time() ? $entry : null;
    }
}
