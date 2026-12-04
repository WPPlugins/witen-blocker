<?php
/**
 * Plugin Name: Witen Blocker – Security, Firewall, Login Protection & AI Crawler Blocking
 * Description: Choose which AI crawlers can read your site, lock out password guessers, add 2FA, stop comment spam, and scan for file changes. Free, no account needed.
 * Version:     0.6.60
 * Requires at least: 6.2
 * Requires PHP: 8.1
 * Author:      Witen Labs
 * Author URI:  https://witenlabs.com
 * License:     GPL-2.0-or-later
 * License URI: https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain: witen-blocker
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}
if ( ! defined( 'WITEN_PLUGIN_VERSION' ) ) {
    define( 'WITEN_PLUGIN_VERSION', '0.6.60' );
}

$witen_autoloader = __DIR__ . '/vendor/autoload.php';
if ( ! is_readable( $witen_autoloader ) ) {
    add_action( 'admin_notices', static function () {
        echo '<div class="notice notice-error"><p>'
            . esc_html__( 'Witen Blocker is incomplete: bundled dependencies are missing. Reinstall the official plugin package.', 'witen-blocker' )
            . '</p></div>';
    } );
    return;
}
require_once $witen_autoloader;

$witen_as_loader = __DIR__ . '/vendor/woocommerce/action-scheduler/action-scheduler.php';
if ( file_exists( $witen_as_loader ) ) {
    require_once $witen_as_loader;
}


require_once __DIR__ . '/includes/class-malware-catalog.php';
require_once __DIR__ . '/includes/class-event-categories.php';
require_once __DIR__ . '/includes/class-request-classifier.php';
require_once __DIR__ . '/includes/class-core.php';
require_once __DIR__ . '/includes/class-abilities.php';
require_once __DIR__ . '/includes/class-audit-log.php';
require_once __DIR__ . '/includes/class-sensor-enrollment.php';
require_once __DIR__ . '/includes/class-lifecycle.php';

add_action( 'init', [ 'Witen_Lifecycle', 'maybe_upgrade' ], 20 );

register_activation_hook( __FILE__, function () {
    Witen_Audit_Log::install();
    Witen_Audit_Log::log( 'plugin_activated', 'Witen Blocker plugin activated' );
	$core = Witen_Core::get_instance();
	$core->ensure_background_schedule();

    $slug = get_option( 'witen_login_slug', '' );
    if ( $slug !== '' && function_exists( 'flush_rewrite_rules' ) ) {
        $core->add_login_rewrite_rules();
        flush_rewrite_rules();
    }

    require_once __DIR__ . '/includes/class-scheduler.php';
    require_once __DIR__ . '/includes/class-file-integrity.php';
    Witen_File_Integrity::schedule_daily_scans();

    require_once __DIR__ . '/includes/class-malware-scanner.php';
    Witen_Malware_Scanner::schedule_daily_scans();
} );

register_deactivation_hook( __FILE__, [ 'Witen_Lifecycle', 'deactivate' ] );

add_action( 'plugins_loaded', function () {
    Witen_Core::get_instance();
} );
