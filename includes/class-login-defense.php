<?php
/**
 * Pure sliding-window and temporary-ban state transitions.
 *
 * Windows and bans are keyed by Witen_Network_Address::lockout_key(): the address for IPv4,
 * the /64 network for IPv6. Every write prunes what has expired for every key and holds the
 * state to a fixed number of keys, so neither map can grow without bound.
 *
 * A failure entry is either a timestamp (legacy data, or no account named) or
 * [timestamp, account tag], where the tag is the SDK's one-way
 * LoginThrottle::accountTag() of the submitted username. A successful sign-in
 * clears only the failures tagged with its own account, so one valid password
 * cannot reset the count earned guessing another account.
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

final class Witen_Login_Defense {
    /** Most addresses and networks tracked at once in the failure window. */
    const MAX_WINDOW_KEYS = 2000;
    /** Fewest failures kept per key; callers raise it to their ban threshold. */
    const MAX_ENTRIES_PER_KEY = 50;
    /** Most lockouts held at once. */
    const MAX_BANS = 5000;

    /**
     * Record one failure for $ip and return the failures now in its window. Expired entries
     * are dropped for every key, each key keeps its newest $max_entries failures, and when
     * more than $max_keys keys remain the ones quiet for longest are dropped first. An
     * attacker spreading failures over many addresses can therefore only push out counts
     * that were about to expire, never the key being recorded.
     *
     * @param array<array-key,mixed> $windows
     * @return array{0:array<array-key,mixed>,1:int}
     */
    public function record_failure( array $windows, string $ip, int $now, int $window_seconds, ?string $account_tag = null, int $max_entries = self::MAX_ENTRIES_PER_KEY, int $max_keys = self::MAX_WINDOW_KEYS ): array {
        $windows = $this->prune_windows( $windows, $now, $window_seconds );
        $failures = is_array( $windows[ $ip ] ?? null ) ? $windows[ $ip ] : [];
        $failures[] = \Witen\Security\LoginThrottle::failureEntry( $now, $account_tag );
        /** @var list<int|array{0:int,1:string}> $failures */
        $failures = array_slice( $failures, -max( 1, $max_entries ) );
        $windows[ $ip ] = $failures;
        return [ $this->newest_keys( $windows, $ip, $max_keys ), count( $failures ) ];
    }

    /**
     * Drop every expired or malformed entry, and every key left with none.
     *
     * @param array<array-key,mixed> $windows
     * @return array<array-key,list<int|array{0:int,1:string}>>
     */
    public function prune_windows( array $windows, int $now, int $window_seconds ): array {
        $kept = [];
        foreach ( $windows as $key => $entries ) {
            $live = $this->recent( $entries, $now, $window_seconds );
            if ( $live !== [] ) {
                $kept[ $key ] = $live;
            }
        }
        return $kept;
    }

    /**
     * Keep the $max_keys keys with the most recent failure; $keep always stays.
     *
     * @param array<array-key,list<int|array{0:int,1:string}>> $windows
     * @return array<array-key,list<int|array{0:int,1:string}>>
     */
    private function newest_keys( array $windows, string $keep, int $max_keys ): array {
        $max_keys = max( 1, $max_keys );
        if ( count( $windows ) <= $max_keys ) {
            return $windows;
        }
        $newest = [];
        foreach ( $windows as $key => $entries ) {
            $latest = 0;
            foreach ( $entries as $entry ) {
                $latest = max( $latest, is_array( $entry ) ? $entry[0] : $entry );
            }
            $newest[ $key ] = (string) $key === $keep ? PHP_INT_MAX : $latest;
        }
        arsort( $newest, SORT_NUMERIC );
        return array_intersect_key( $windows, array_slice( $newest, 0, $max_keys, true ) );
    }

    /**
     * Clear the signing-in account's own failures for one address. Failures against other
     * accounts, and untagged (legacy) failures, stay in the window. A success naming no account
     * clears only untagged failures.
     *
     * @param array<string,mixed> $windows
     * @return array{0:array<string,mixed>,1:int} The windows and the failures left for $ip.
     */
    public function clear_account_failures( array $windows, string $ip, ?string $account_tag, int $now, int $window_seconds ): array {
        $windows = $this->prune_windows( $windows, $now, $window_seconds );
        if ( ! array_key_exists( $ip, $windows ) ) {
            return [ $windows, 0 ];
        }
        $remaining = \Witen\Security\LoginThrottle::afterSuccess( $this->recent( $windows[ $ip ], $now, $window_seconds ), $account_tag );
        if ( $remaining === [] ) {
            unset( $windows[ $ip ] );
        } else {
            $windows[ $ip ] = $remaining;
        }
        return [ $windows, count( $remaining ) ];
    }

    /**
     * Valid entries inside the window ($now - $window_seconds, $now]. Legacy integer entries are
     * kept as untagged failures, so stored counts survive the upgrade unchanged.
     *
     * @param mixed $entries
     * @return list<int|array{0:int,1:string}>
     */
    public function recent( $entries, int $now, int $window_seconds ): array {
        if ( ! is_array( $entries ) ) {
            return [];
        }
        $cutoff = $now - max( 1, $window_seconds );
        $recent = [];
        foreach ( $entries as $entry ) {
            if ( is_int( $entry ) ) {
                $timestamp = $entry;
                $tag = null;
            } elseif ( is_array( $entry ) && array_keys( $entry ) === [ 0, 1 ] && is_int( $entry[0] )
                && is_string( $entry[1] ) && preg_match( '/^[0-9a-f]{16}$/D', $entry[1] ) === 1 ) {
                $timestamp = $entry[0];
                $tag = $entry[1];
            } else {
                continue;
            }
            if ( $timestamp > $cutoff && $timestamp <= $now ) {
                $recent[] = $tag === null ? $timestamp : [ $timestamp, $tag ];
            }
        }
        return $recent;
    }

    /**
     * @param array<array-key,mixed> $bans
     * @return array<array-key,int>
     */
    public function apply_ban( array $bans, string $ip, int $now, int $duration_seconds, int $max_bans = self::MAX_BANS ): array {
        return $this->apply_ban_until( $bans, $ip, $now, $now + max( 1, $duration_seconds ), $max_bans );
    }

    /**
     * Ban $ip until $expires_at. Expired and malformed bans are dropped, a ban already
     * running for $ip is never shortened, and past $max_bans the bans closest to expiry go
     * first. An $expires_at that has already passed bans nothing.
     *
     * @param array<array-key,mixed> $bans
     * @return array<array-key,int>
     */
    public function apply_ban_until( array $bans, string $ip, int $now, int $expires_at, int $max_bans = self::MAX_BANS ): array {
        $bans = $this->prune_bans( $bans, $now );
        if ( $expires_at <= $now ) {
            return $bans;
        }
        $bans[ $ip ] = max( $expires_at, $bans[ $ip ] ?? 0 );
        $max_bans = max( 1, $max_bans );
        if ( count( $bans ) > $max_bans ) {
            $running = $bans[ $ip ];
            unset( $bans[ $ip ] );
            arsort( $bans, SORT_NUMERIC );
            $bans = array_slice( $bans, 0, $max_bans - 1, true );
            $bans[ $ip ] = $running;
        }
        return $bans;
    }

    /**
     * Only the bans still running at $now.
     *
     * @param array<array-key,mixed> $bans
     * @return array<array-key,int>
     */
    public function prune_bans( array $bans, int $now ): array {
        return array_filter( $bans, static fn ( $expires ): bool => is_int( $expires ) && $expires > $now );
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
}
