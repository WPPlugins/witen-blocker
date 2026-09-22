<?php
/**
 * Pure data preparation for the Security Scan admin view.
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

final class Witen_Admin_Scan_Data {
    /**
     * @param array<string,string> $baseline
     * @param array<string,string> $current
     * @return array<int,array{path:string,status:string,old_hash:string,new_hash:string}>
     */
    public function compare_hashes( array $baseline, array $current ): array {
        $changes = [];
        foreach ( $baseline as $path => $old_hash ) {
            if ( ! array_key_exists( $path, $current ) ) {
                $changes[] = [ 'path' => $path, 'status' => 'deleted', 'old_hash' => $old_hash, 'new_hash' => '' ];
            } elseif ( $current[ $path ] !== $old_hash ) {
                $changes[] = [ 'path' => $path, 'status' => 'modified', 'old_hash' => $old_hash, 'new_hash' => $current[ $path ] ];
            }
        }
        foreach ( $current as $path => $new_hash ) {
            if ( ! array_key_exists( $path, $baseline ) ) {
                $changes[] = [ 'path' => $path, 'status' => 'new', 'old_hash' => '', 'new_hash' => $new_hash ];
            }
        }
        return $changes;
    }

    /**
     * @param callable(array<string,mixed>):array<int,object> $find_users
     * @return array<int,array<string,mixed>>
     */
    public function find_risky_users( callable $find_users ): array {
        $risky = [];
        $targets = [ 'admin', 'administrator', 'root', 'test', 'user', 'demo', 'guest', 'webmaster', 'support', 'info', 'manager' ];
        $seen = [];
        foreach ( $targets as $target ) {
            foreach ( $find_users( [ 'search' => $target, 'search_columns' => [ 'user_login' ] ] ) as $user ) {
                $id = isset( $user->ID ) ? (int) $user->ID : 0;
                if ( isset( $seen[ $id ] ) ) {
                    continue;
                }
                $seen[ $id ] = true;
                $login = isset( $user->user_login ) ? (string) $user->user_login : '';
                $display = isset( $user->display_name ) ? (string) $user->display_name : '';
                $risky[] = [
                    'username'     => $login,
                    'email'        => isset( $user->user_email ) ? (string) $user->user_email : '',
                    'role'         => implode( ', ', isset( $user->roles ) && is_array( $user->roles ) ? $user->roles : [] ),
                    'display_name' => $display,
                    'risk'         => $login !== '' && ( strtolower( $login ) === $target || $display === $login ) ? 'high' : 'medium',
                    'user_id'      => $id,
                ];
            }
        }
        return $risky;
    }
}
