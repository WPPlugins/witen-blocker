<?php
/** Per-site installation and upgrades, including network-activated plugins. */
if ( ! defined( 'ABSPATH' ) ) { exit; }

final class Witen_Lifecycle {
    const VERSION_OPTION = 'witen_lifecycle_version';

    /** @phpstan-impure */
    private static function installed_version(): mixed {
        return get_option( self::VERSION_OPTION, '' );
    }

    /** Run in the current site's normal request, after scheduler initialization. */
    public static function maybe_upgrade(): void {
        if ( self::installed_version() === Witen_Core::PLUGIN_VERSION ) { return; }
        global $wpdb;
        $lock = 'witen_lifecycle_' . substr( hash( 'sha256', ( defined( 'DB_NAME' ) ? DB_NAME : '' ) . ':' . $wpdb->prefix ), 0, 32 );
        // Connection-scoped lock: a crashed PHP worker releases it automatically.
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- serialize per-site schema and schedule migrations.
        if ( (string) $wpdb->get_var( $wpdb->prepare( 'SELECT GET_LOCK(%s, 0)', $lock ) ) !== '1' ) { return; }
        try {
            if ( self::installed_version() === Witen_Core::PLUGIN_VERSION ) { return; }
            self::upgrade_site();
        } finally {
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- release this connection's migration lock.
            $wpdb->get_var( $wpdb->prepare( 'SELECT RELEASE_LOCK(%s)', $lock ) );
        }
    }

    private static function upgrade_site(): void {
        if ( get_option( 'witen_audit_log_db_version', '' ) !== '1.0.0' ) {
            if ( ! Witen_Audit_Log::install() ) { return; }
        }
        // Replace the removed peer-agnostic header trust before any request relies on it.
        Witen_Client_Ip_Resolver::migrate_legacy_option();
        Witen_Core::get_instance()->ensure_background_schedule();
        // The first scheduled integrity scan builds the baseline. Do not scan
        // the filesystem synchronously on a visitor's first request.
        Witen_Scheduler::schedule_daily( Witen_File_Integrity::SCAN_HOOK, [ 'Witen_File_Integrity', 'run_scheduled_scan' ], '03:00:00', 'witen' );
        Witen_Malware_Scanner::schedule_daily_scans();
        foreach ( [ Witen_Core::BACKGROUND_HOOK, Witen_File_Integrity::SCAN_HOOK, Witen_Malware_Scanner::SCAN_HOOK ] as $hook ) {
            if ( Witen_Scheduler::get_next_scheduled_time( $hook, 'witen' ) === 0 ) { return; }
        }
        update_option( self::VERSION_OPTION, Witen_Core::PLUGIN_VERSION, false );
    }

    public static function deactivate( bool $network_wide = false ): void {
		self::stop_bundled_async_dispatch();
        if ( ! $network_wide || ! is_multisite() ) {
            self::deactivate_site();
            return;
        }
        // Bound each query; do not load every site object into memory.
        $offset = 0;
        do {
            $ids = get_sites( [ 'fields' => 'ids', 'number' => 100, 'offset' => $offset, 'orderby' => 'id', 'order' => 'ASC' ] );
            foreach ( $ids as $id ) {
                switch_to_blog( (int) $id );
                try { self::deactivate_site(); }
                finally { restore_current_blog(); }
            }
            $offset += count( $ids );
        } while ( count( $ids ) === 100 );
    }

	/** Stop this request's dispatcher before our bundled scheduler files can be deleted. */
	public static function stop_bundled_async_dispatch(): void {
		$class = 'ActionScheduler';
		if ( ! class_exists( $class, false ) ) { return; }
		$factory = [ $class, 'runner' ];
		if ( ! is_callable( $factory ) ) { return; }
		$runner = $factory();
		if ( ! is_object( $runner ) ) { return; }
		$file = ( new ReflectionClass( $runner ) )->getFileName();
		$root = realpath( Witen_Paths::plugin_directory() . '/vendor/woocommerce/action-scheduler' );
		if ( ! is_string( $file ) || ! is_string( $root ) || ! Witen_Paths::within( $file, $root ) ) { return; }
		$remove_dispatch = [ $runner, 'unhook_dispatch_async_request' ];
		if ( is_callable( $remove_dispatch ) ) { $remove_dispatch(); }
	}

    private static function deactivate_site(): void {
        Witen_File_Integrity::unschedule_scans();
        Witen_Malware_Scanner::unschedule_scans();
        Witen_Scheduler::unschedule( Witen_Core::BACKGROUND_HOOK, 'witen' );
        delete_option( self::VERSION_OPTION );
    }
}
