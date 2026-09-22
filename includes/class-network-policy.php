<?php
/** Permissions for files shared by all sites in a WordPress network. */
if ( ! defined( 'ABSPATH' ) ) { exit; }
final class Witen_Network_Policy {
    public static function is_shared_file_owner(): bool {
        return ! function_exists( 'is_multisite' ) || ! is_multisite() || is_main_site();
    }
    public static function can_manage_shared_files(): bool {
        return ! function_exists( 'is_multisite' ) || ! is_multisite() || ( is_main_site() && current_user_can( 'manage_network_options' ) );
    }
}
