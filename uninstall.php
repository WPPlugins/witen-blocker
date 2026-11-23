<?php
/**
 * Witen Blocker — Uninstall Cleanup
 *
 * Removes all options and transients when the plugin is uninstalled.
 * WordPress only runs this file when `WP_UNINSTALL_PLUGIN` is defined.
 *
 * @package Witen_Blocker
 */

if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) ) {
    exit;
}

require_once __DIR__ . '/includes/class-filesystem.php';
require_once __DIR__ . '/includes/class-paths.php';
require_once __DIR__ . '/includes/class-lifecycle.php';
Witen_Lifecycle::stop_bundled_async_dispatch();

// Uninstall files execute in global scope by WordPress design; these variables are not exposed by the active plugin runtime.
// phpcs:disable WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedVariableFound

$options = [
    'witen_asn_enabled',
    'witen_sdk_response_cache',
    'witen_lifecycle_version',
    'witen_blocks_total',
    'witen_events_reported',
    'witen_allowlist',
    'witen_allowlist_labels',
    'witen_managed_allowlist',
    'witen_blocklist',
    'witen_manual_blocks',
    'witen_blocks_by_date',
    'witen_node_id',
    'witen_collector_url_override',
    'witen_api_key_override',
    'witen_sensor_credential',
    'witen_enrollment_token',
    'witen_enrollment_lock',
    'witen_enrollment_last_failure',
    'witen_event_queue_dropped_total',
    'witen_event_delivery_retry',
    'witen_event_delivery_quarantine',
    'witen_event_delivery_quarantined_total',
    'witen_event_delivery_quarantine_evicted_total',
    'witen_receipt_delivery_retry',
    'witen_receipt_delivery_quarantine',
    'witen_receipt_delivery_quarantined_total',
    'witen_receipt_delivery_quarantine_evicted_total',
    'witen_event_delivery_last_failure',
    'witen_event_delivery_last_success',
    'witen_event_delivery_waiting_for_enrollment',
    'witen_socket_path_override',
    'witen_site_id_override',
    'witen_sync_interval_override',
    'witen_bot_allowed',
    'witen_crawler_robots',
    'witen_bot_blocked',
    'witen_bot_last_fetch',
    'witen_bot_socket_catalog_refresh',
    'witen_login_slug',
    'witen_htaccess_rules',
    'witen_htaccess_rules_seen',
    'witen_htaccess_site_check',
    'witen_trusted_proxy_headers',
    'witen_trusted_proxy_mode',
    'witen_trusted_proxy_networks',
    'witen_trusted_proxy_header',
    'witen_trusted_proxy_notice',
    'witen_trusted_proxy_worker_zones',
    'witen_file_baseline',
    'witen_file_last_scan',
    'witen_file_stats',
    'witen_file_changes',
    'witen_network_stats_cache',
    'witen_background_repair_attempt',
    'witen_blocklist_sync_status',
	'witen_blocklist_profile',
	'witen_blocklist_profile_status',
	'witen_htaccess_offsite_backups',
	'witen_htaccess_backup_checksum',
	'witen_htaccess_backup_status',
	'witen_htaccess_backup_hashes',
	'witen_htaccess_restore_refused',
	'witen_advanced_htaccess_editor',
    'witen_malware_last_scan',
    'witen_malware_findings',
    'witen_malware_stats',
    'witen_comment_spam_enabled',
    'witen_shared_spam_enabled',
    'witen_spam_blocked',
    'witen_spam_by_date',
    'witen_signup_spam_enabled',
    'witen_signup_admin_email_off',
    'witen_signup_username_rule',
    'witen_signup_quiet_suspicious',
    'witen_signup_form_max_age_days',
    'witen_signup_spam_blocked',
    'witen_signup_spam_by_date',
    'witen_features_cache',
    'witen_features_last_known',
    'witen_unblocked_here',
    'witen_login_window_sec_override',
    'witen_login_max_failures_override',
    'witen_login_ban_sec_override',
    'witen_audit_log_db_version',
    'witen_last_sync',
    'witen_sync_last_failure',
    'witen_login_window_lock',
    'witen_background_heartbeat',
    'witen_background_stalled',
    'witen_background_schedule_version',
    'witen_blocklist_strictness',
    'witen_tor_exit_policy',
    'witen_abilities_allow_changes',
    'witen_admin_sign_ins',
    'witen_tor_exit_ips',
    'witen_tor_exit_last_sync',
    'witen_htaccess_blocklist_active',
    'witen_blocklist_profile_updated_at',
    'witen_deny_missing_user_agent',
    'witen_collector_address_cache',
    'witen_bot_catalog',
    'witen_enrolled_sensor_id',
    'witen_malware_catalog_cache',
    'witen_malware_catalog_last_fetch',
    'witen_receipt_buffer',
    'witen_receipt_queue_dropped_total',
    'witen_receipt_delivery_last_failure',
    'witen_receipt_delivery_last_success',
    'witen_share_inventory',
    'witen_inventory_state',
    'witen_inventory_dirty',
    'witen_welcome_shown',
    'witen_hide_login_names',
    'witen_hide_author_pages',
    'witen_2fa_unreadable',
    'witen_audit_log_pruned',
];

$transients = [
    'witen_hot_blocklist',
    'witen_recent_blocks',
    'witen_recent_events',
    'witen_event_buffer',
    'witen_admin_notice',
    'witen_state',
    'witen_login_window',
    'witen_login_slow_window',
    'witen_background_health_check',
    'witen_local_bans',
    'witen_cf_ranges',
    'witen_version_reported_v2',
    'witen_features',
    'witen_features_refresh_lock',
    'witen_sync_lock',
    'witen_bot_catalog_sync_lock',
    'witen_baidu_dns',
    'witen_crawler_robots_check',
    'witen_crawler_seen_Grok',
    'witen_crawler_seen_DeepSeek',
    'witen_crawler_seen_Qwen',
    'witen_crawler_seen_Yuanbao',

    'witen_reporter_heartbeat',
    'witen_inventory_reported',
    'witen_inventory_retry',
    'witen_warden_login_limits',
    'witen_spam_refresh_attempt',
    'witen_local_ban_origins',
    'witen_warden_unban_sync',
    'witen_warden_unbans_unsupported',
];

// Options, transients, cron and audit tables all belong to individual sites.
$witen_cleanup_site = static function () use ( $options, $transients ): void {
    foreach ( $options as $option ) { delete_option( $option ); }
    foreach ( $transients as $transient ) { delete_transient( $transient ); }
    global $wpdb;
    // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.DirectDatabaseQuery.SchemaChange -- remove plugin table.
    $wpdb->query( $wpdb->prepare( 'DROP TABLE IF EXISTS %i', $wpdb->prefix . 'witen_audit_log' ) );
    // Unschedule scheduled actions (both Action Scheduler and WP-Cron backends).
    require_once __DIR__ . '/includes/class-scheduler.php';
    Witen_Scheduler::unschedule( 'witen_daily_file_integrity_scan' );
    Witen_Scheduler::unschedule( 'witen_daily_malware_scan' );
    Witen_Scheduler::unschedule( 'witen_background_maintenance', 'witen' );

    // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- remove plugin replay counters.
    $wpdb->query( $wpdb->prepare( 'DELETE FROM %i WHERE option_name LIKE %s', $wpdb->options, $wpdb->esc_like( 'witen_2fa_counter_' ) . '%' ) );

    // Remove loopback state (callback registry and per-token options).
    delete_option( 'witen_loopback_callbacks' );
    // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- uninstall must remove dynamically named plugin options.
    $wpdb->query( $wpdb->prepare( 'DELETE FROM %i WHERE option_name LIKE %s', $wpdb->options, $wpdb->esc_like( 'witen_loopback_token_' ) . '%' ) );

    // Remove cache refresh locks a crashed request left behind.
    // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- uninstall must remove dynamically named plugin options.
    $wpdb->query( $wpdb->prepare( 'DELETE FROM %i WHERE option_name LIKE %s', $wpdb->options, $wpdb->esc_like( 'witen_cache_lock_' ) . '%' ) );

    // Remove per-user welcome redirects that were queued and never shown.
    // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- uninstall must remove dynamically named plugin transients.
    $wpdb->query( $wpdb->prepare( 'DELETE FROM %i WHERE option_name LIKE %s', $wpdb->options, $wpdb->esc_like( '_transient_witen_welcome_' ) . '%' ) );
    // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- remove their timeout records.
    $wpdb->query( $wpdb->prepare( 'DELETE FROM %i WHERE option_name LIKE %s', $wpdb->options, $wpdb->esc_like( '_transient_timeout_witen_welcome_' ) . '%' ) );

    // Remove per-address probe windows and their timeout records.
    // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- uninstall must remove dynamically named plugin transients.
    $wpdb->query( $wpdb->prepare( 'DELETE FROM %i WHERE option_name LIKE %s', $wpdb->options, $wpdb->esc_like( '_transient_witen_probe_window_' ) . '%' ) );

    // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- remove expiring plugin-owned probe records.
    $wpdb->query( $wpdb->prepare( 'DELETE FROM %i WHERE option_name LIKE %s', $wpdb->options, $wpdb->esc_like( '_transient_timeout_witen_probe_window_' ) . '%' ) );

    // Remove the reason codes Witen kept with comments it sent to the Spam folder.
    // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- uninstall must remove plugin-owned comment metadata.
    $wpdb->query( $wpdb->prepare( 'DELETE FROM %i WHERE meta_key = %s', $wpdb->commentmeta, '_witen_spam_judgment' ) );

    // Remove per-address refused-signup windows and their timeout records.
    // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- uninstall must remove dynamically named plugin transients.
    $wpdb->query( $wpdb->prepare( 'DELETE FROM %i WHERE option_name LIKE %s', $wpdb->options, $wpdb->esc_like( '_transient_witen_signup_window_' ) . '%' ) );
    // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- remove expiring plugin-owned signup records.
    $wpdb->query( $wpdb->prepare( 'DELETE FROM %i WHERE option_name LIKE %s', $wpdb->options, $wpdb->esc_like( '_transient_timeout_witen_signup_window_' ) . '%' ) );
};
if ( function_exists( 'is_multisite' ) && is_multisite() ) {
    foreach ( get_sites( [ 'fields' => 'ids', 'number' => 0 ] ) as $site_id ) {
        switch_to_blog( (int) $site_id );
        try { $witen_cleanup_site(); }
        finally { restore_current_blog(); }
    }
} else {
    $witen_cleanup_site();
}
global $wpdb;

// Delete 2FA user metas.
// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- uninstall must remove plugin-owned user metadata.
$wpdb->query( $wpdb->prepare( 'DELETE FROM %i WHERE meta_key LIKE %s', $wpdb->usermeta, $wpdb->esc_like( 'witen_2fa_' ) . '%' ) );

// Remove .htaccess markers.
$htaccess = ABSPATH . '.htaccess';
if ( file_exists( $htaccess ) && Witen_Filesystem::is_writable( $htaccess ) ) {
    $content = file_get_contents( $htaccess );
    if ( is_string( $content ) ) {
        $content = preg_replace(
            [
                '/# BEGIN Witen Blocklist.*?# END Witen Blocklist\s*/s',
                '/# BEGIN Witen Hardening.*?# END Witen Hardening\s*/s',
            ],
            '',
            $content
        );
        if ( $content !== null ) {
            // phpcs:ignore PluginCheck.CodeAnalysis.WriteFile.ABSPATHDetected -- uninstall removes only this plugin's markers from WordPress's root .htaccess.
            file_put_contents( $htaccess, $content, LOCK_EX );
        }
    }
}

// Remove backup files.
$bak_files = [
    ABSPATH . '.htaccess.witen.bak',
    ABSPATH . '.htaccess.witen.hardening.bak',
	ABSPATH . '.htaccess.witen.editor.bak',
];
foreach ( $bak_files as $f ) {
    if ( file_exists( $f ) ) {
        Witen_Filesystem::delete( $f );
    }
}

// Remove the obsolete pre-0.6.39 cache only during uninstall. New versions
// keep cache data in per-site options; no shared file cache is read or written.
$cache_dir = WP_CONTENT_DIR . '/cache/witen';
Witen_Filesystem::purge_cache( $cache_dir );

// phpcs:enable WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedVariableFound
