<?php
/**
 * Pure sliding-window and temporary-ban state transitions.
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
    /**
     * @param array<string,mixed> $windows
     * @return array{0:array<string,mixed>,1:int}
     */
    public function record_failure( array $windows, string $ip, int $now, int $window_seconds, ?string $account_tag = null ): array {
        $recent = $this->recent( $windows[ $ip ] ?? null, $now, $window_seconds );
        $recent[] = \Witen\Security\LoginThrottle::failureEntry( $now, $account_tag );
        $windows[ $ip ] = $recent;
        return [ $windows, count( $recent ) ];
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
}
