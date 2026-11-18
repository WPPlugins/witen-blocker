<?php
/**
 * Witen Core — singleton, lifecycle, and hook wiring.
 *
 * This file is loaded by the main plugin entry point. It wires the blocker,
 * event reporting, and admin dashboard into WordPress.
 *
 * @package Witen
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

require_once __DIR__ . '/class-event-categories.php';
require_once __DIR__ . '/class-client-ip-resolver.php';
require_once __DIR__ . '/class-event-normalizer.php';
require_once __DIR__ . '/class-request-classifier.php';
require_once __DIR__ . '/class-login-defense.php';
require_once __DIR__ . '/class-blocklist-state.php';
require_once __DIR__ . '/class-network-address.php';
require_once __DIR__ . '/class-bots.php';
require_once __DIR__ . '/class-htaccess-backups.php';
require_once __DIR__ . '/class-malware-catalog.php';
require_once __DIR__ . '/class-filesystem.php';
require_once __DIR__ . '/class-privacy.php';
require_once __DIR__ . '/class-abilities.php';

require_once __DIR__ . '/class-network-policy.php';
require_once __DIR__ . '/class-wordpress-cache.php';

class Witen_Core {

    /** Read a scalar web-server value through WordPress input normalization. */
    private static function server_text( string $key, string $default = '' ): string {
        if ( ! isset( $_SERVER[ $key ] ) || ! is_scalar( $_SERVER[ $key ] ) ) {
            return $default;
        }
        return sanitize_text_field( wp_unslash( (string) $_SERVER[ $key ] ) );
    }

    public const DEFAULT_COLLECTOR_URL = 'https://collector.witenlabs.com';

    /** @var self|null */
    private static $instance = null;

    /** @var array<string, int> IP => first_seen_timestamp, O(1) isset() lookup */
    private $bad_ips = [];

    /** @var array<string, int> Administrator-created blocks, durable across syncs. */
    private $manual_blocks = [];

    /** @var array<string, int> Feed addresses the owner unblocked on this site => when. */
    private $unblocked_here = [];

    /** @var array<string,true> Collector-managed Tor exit-node snapshot. */
    private $tor_exit_ips = [];

    /** @var array<string, int> IP => timestamp of allowlist entry */
    private $allowlist = [];

	/** @var array<string, string> IP => operator-provided allowlist label */
	private $allowlist_labels = [];

	/** @var array<string,string> Collector-managed CIDR => customer-provided label. */
	private $managed_allowlist = [];

    /** @var array<array-key,array<string,mixed>> Recent blocked requests for the log */
    private $recent_blocks = [];

    /** @var mixed The pingback.ping handler that XML-RPC registered before Witen wrapped it. */
    private $pingback_handler = null;

    /** Pingbacks seen in this request; a multicall can carry many. */
    private int $pingbacks_this_request = 0;

    /** @var array<string, int> Blocks count indexed by Y-m-d date */
    private $blocks_by_date = [];

    /** @var array<array-key,array<string,mixed>> Recent events reported (for dashboard log) */
    private $recent_events = [];

    /** @var string */
    private $collector_url;
    /** @var string */
    private $api_key;
    /** @var string */
    private $site_id;
    /** @var string */
    private $socket_path;
    /** @var int */
    private $last_sync       = 0;
    /** @var int */
    private $sync_interval   = 300;
    /** @var int */
    private $configured_sync_interval = 300;
    /** @var bool */
    private $using_socket    = false;
    /** @var string */
    private $request_event_id = '';

    /** @var \Witen\Client|null */
    private $client = null;

    private ?\Witen\Security\SpamBlocklist $spam_blocklist = null;

    // License tier (fetched from collector /api/v1/features)
    /** @var string */
    private $license_tier    = '';
    /** @var array<string,mixed> */
    private $license_features = [];

    // Stats
    /** @var int */
    private $blocks_total    = 0;
    /** @var int */
    private $events_reported = 0;
    /** @var int */
    private $last_block_time = 0;

    // ASN / fake crawler
    /** @var bool */
    private $asn_enabled     = false;

    // Unique node identifier for this install
    /** @var string */
    private $node_id         = '';

    // Event batching
    /** @var array<array-key,array<string,mixed>> */
    private $event_buffer         = [];
	/** @var array<array-key,array<string,mixed>> */
	private $receipt_buffer       = [];
    /** @var bool */
    private $urgent_flush_pending = false;
    /** @var bool */
    private $login_success_recorded = false;
    /** @var bool */
    private $admin_sign_in_recorded = false;

    /** Addresses administrators recently signed in from: address => user ID => Unix time, newest first. */
    const ADMIN_SIGN_INS_OPTION = 'witen_admin_sign_ins';
    const ADMIN_SIGN_INS_MAX    = 20;
    /** Administrators remembered per address, so an office address stays bounded too. */
    const ADMIN_SIGN_IN_USERS_MAX = 10;
    const ADMIN_SIGN_IN_DAYS    = 30;

    /**
     * What each saved store held when this request last read or wrote it. A store is written
     * only when the copy in memory differs from this, and then only that difference is
     * applied to what is stored now. See save_state().
     *
     * @var array<string, mixed>
     */
    private $stored = [];

    const MAX_RECENT_BLOCKS  = 100;
    const HOT_BLOCKLIST_SIZE = 1000;
    const EVENT_BUFFER_MAX   = 500;  // bound persistent retry storage
	const RECEIPT_BUFFER_MAX = 500;
    const EVENT_MAX_AGE_SEC  = 604800;
    const DB_VERSION         = '1.0.0';
	const PLUGIN_VERSION     = '0.6.57';
    const OPTION_PREFIX      = 'witen_';
    const DEFAULT_SOCKET_PATH = '/run/witen/warden-ingest.sock';
    /** Longest lockout Warden accepts from a WordPress caller (see Witen_Event_Normalizer). */
    const WARDEN_MAX_BAN_SEC = 86400;
    const BACKGROUND_HOOK    = 'witen_background_maintenance';
    const BACKGROUND_SCHEDULE = 'witen_every_five_minutes';
    const BACKGROUND_INTERVAL = 5 * MINUTE_IN_SECONDS;
    const BACKGROUND_SCHEDULE_VERSION = 'five-minute-v1';
    const BACKGROUND_HEARTBEAT = 'witen_background_heartbeat';
    const INVENTORY_OPTION = 'witen_share_inventory';
    const INVENTORY_STATE_OPTION = 'witen_inventory_state';
    const INVENTORY_DIRTY_OPTION = 'witen_inventory_dirty';
    const INVENTORY_REPORTED_TRANSIENT = 'witen_inventory_reported';
    const INVENTORY_RETRY_TRANSIENT = 'witen_inventory_retry';
    const INVENTORY_DEBOUNCE_SEC = 60;
    const VERSION_REPORTED_TRANSIENT = 'witen_version_reported_v2';
    // WP-Cron is traffic driven. Shared-hosting sites can legitimately go
    // longer than two schedule intervals without a request, so do not report
    // a disconnection while the Collector still sees regular heartbeats.
    const BACKGROUND_STALE_SEC = 30 * MINUTE_IN_SECONDS;
    const BACKGROUND_REPAIR_GRACE_SEC = 120;
    const NETWORK_STATS_OPTION = 'witen_network_stats_cache';
    const HTACCESS_ENFORCEMENT_OPTION = 'witen_htaccess_blocklist_active';
    const BLOCKLIST_SYNC_STATUS_OPTION = 'witen_blocklist_sync_status';
    const BLOCKLIST_PROFILE_UPDATED_OPTION = 'witen_blocklist_profile_updated_at';
    const BOT_CATALOG_SYNC_INTERVAL = 6 * HOUR_IN_SECONDS;
    const TOR_CATALOG_SYNC_INTERVAL = 2 * HOUR_IN_SECONDS;
    const USER_AGENT_MISSING_OPTION = 'witen_deny_missing_user_agent';
	const COLLECTOR_ADDRESS_CACHE_OPTION = 'witen_collector_address_cache';

    // Local sliding-window enforcement (wordpress-side jailer).
    // Overridable via wp-config constants before plugin load.
    const LOGIN_WINDOW_SEC     = 300;  // sliding window for counting failures
    const LOGIN_MAX_FAILURES   = 5;    // failures in the window before banning
    const LOGIN_BAN_SEC        = 3600; // how long the IP stays banned (1 hour)
    const PROBE_WINDOW_SEC     = 60;
    const PROBE_MAX_FAILURES   = 3;
    const SIGNUP_MAX_REFUSALS  = 3;    // refused spam signups per LOGIN_WINDOW_SEC before a lockout

    // The second, long window. A guesser who paces themselves under the limit above (one try
    // every few minutes, for days) never trips it; this one counts the hour. It mirrors
    // Warden's own slow sign-in rule, which does not see WordPress sign-ins.
    const LOGIN_SLOW_WINDOW_SEC   = 3600;  // one hour
    const LOGIN_SLOW_MAX_FAILURES = 20;    // failures in that hour before a lockout; 0 turns the rule off
    const LOGIN_SLOW_BAN_SEC      = 86400; // a day: an hour would hand back 20 guesses every two hours
    /** Most addresses and networks tracked in the long window. */
    const LOGIN_SLOW_MAX_KEYS     = 500;
    const TRANSIENT_LOGIN_SLOW_WINDOW = 'witen_login_slow_window';
    /** Which rule locked an address out, in the activity log and the reported event. */
    const LOCKOUT_RULE_BURST     = 'burst';
    const LOCKOUT_RULE_SUSTAINED = 'sustained';

    /** The long window's length, held between five minutes and a day. */
    public function get_login_slow_window_sec(): int {
        return max( 5 * MINUTE_IN_SECONDS, min( DAY_IN_SECONDS, self::resolve_login_setting( 'LOGIN_SLOW_WINDOW_SEC', 'login_slow_window_sec', self::LOGIN_SLOW_WINDOW_SEC ) ) );
    }

    /**
     * Failures in the long window that lock an address out, or 0 when the rule is off. Set
     * WITEN_LOGIN_SLOW_MAX_FAILURES in wp-config.php, or filter witen_login_slow_max_failures
     * (return 0 to turn the rule off). Held to 1000 so the stored window stays bounded.
     */
    public function get_login_slow_max_failures(): int {
        $limit = self::resolve_login_setting( 'LOGIN_SLOW_MAX_FAILURES', 'login_slow_max_failures', self::LOGIN_SLOW_MAX_FAILURES );
        $filtered = apply_filters( 'witen_login_slow_max_failures', $limit );
        $limit = is_int( $filtered ) && $filtered >= 0 ? $filtered : $limit;
        if ( $limit === 0 ) {
            return 0;
        }
        // Never stricter than the short window: an owner who allows 80 failures in five
        // minutes has not asked to be locked out at 20 in an hour.
        return min( 1000, max( $limit, $this->get_login_max_failures() ) );
    }

    /** How long the long window's lockout lasts, at least as long as the short one's. */
    public function get_login_slow_ban_sec(): int {
        return max( $this->get_login_ban_sec(), self::resolve_login_setting( 'LOGIN_SLOW_BAN_SEC', 'login_slow_ban_sec', self::LOGIN_SLOW_BAN_SEC ) );
    }

    private function get_login_window_sec(): int {
        return self::resolve_login_setting( 'LOGIN_WINDOW_SEC', 'login_window_sec', self::LOGIN_WINDOW_SEC );
    }

    private function get_login_max_failures(): int {
        return self::resolve_login_setting( 'LOGIN_MAX_FAILURES', 'login_max_failures', self::LOGIN_MAX_FAILURES );
    }

    private function get_login_ban_sec(): int {
        return self::resolve_login_setting( 'LOGIN_BAN_SEC', 'login_ban_sec', self::LOGIN_BAN_SEC );
    }

    /**
     * How long a sign-in lockout actually lasts. Requests to Warden are capped at
     * WARDEN_MAX_BAN_SEC when the event is normalized, and Warden honours them up to
     * its own plugin ban cap, which it reports from 0.1.41.
     */
    public function get_effective_login_ban_sec(): int {
        $seconds = $this->get_login_ban_sec();
        if ( ! $this->using_socket ) {
            return $seconds;
        }
        $limits = $this->warden_login_limits();
        $cap = $limits['status'] === 'ok' ? $limits['limits']['max_ban_sec'] : self::WARDEN_MAX_BAN_SEC;
        return min( $seconds, $cap );
    }

    const WARDEN_LOGIN_LIMITS_TRANSIENT = 'witen_warden_login_limits';
    const WARDEN_LOGIN_LIMITS_TTL = 10 * MINUTE_IN_SECONDS;

    /**
     * How Warden on this server enforces sign-in lockouts, from its capabilities and cached
     * briefly. Status is 'ok' with the limits, 'outdated' for a Warden before 0.1.41 (which
     * cuts lockouts to its own ban_duration_sec and does not say so), 'unknown' when Warden
     * cannot be asked or answers out of contract, or 'local' without Warden.
     *
     * @return array{status: 'ok', limits: array{max_ban_sec: int, failures: int, window_sec: int, threshold_ban_sec: int, renewal_max_sec: int}}
     *     |array{status: 'outdated'|'unknown'|'local', limits: null}
     */
    public function warden_login_limits(): array {
        if ( ! $this->using_socket ) {
            return [ 'status' => 'local', 'limits' => null ];
        }
        $cached = get_transient( self::WARDEN_LOGIN_LIMITS_TRANSIENT );
        $cached_result = is_array( $cached ) ? self::parse_warden_login_limits( $cached ) : null;
        if ( $cached_result !== null ) {
            return $cached_result;
        }
        $transport = $this->client ? $this->client->getTransport() : null;
        if ( ! is_object( $transport ) || ! method_exists( $transport, 'capabilities' ) ) {
            return [ 'status' => 'unknown', 'limits' => null ];
        }
        $capabilities = $transport->capabilities();
        if ( ! is_array( $capabilities ) ) {
            // Not cached: the next page asks again once Warden is back.
            return [ 'status' => 'unknown', 'limits' => null ];
        }
        $result = self::parse_warden_login_limits( $capabilities );
        if ( $result === null ) {
            return [ 'status' => 'unknown', 'limits' => null ];
        }
        set_transient( self::WARDEN_LOGIN_LIMITS_TRANSIENT, $capabilities, self::WARDEN_LOGIN_LIMITS_TTL );
        return $result;
    }

    /**
     * Read wordpress_login_limits from a Warden capabilities document. Every field must be an
     * integer within the range Warden can produce; anything else is out of contract (null).
     *
     * @param array<mixed> $capabilities
     * @return array{status: 'ok', limits: array{max_ban_sec: int, failures: int, window_sec: int, threshold_ban_sec: int, renewal_max_sec: int}}|array{status: 'outdated', limits: null}|null
     */
    public static function parse_warden_login_limits( array $capabilities ): ?array {
        if ( ! array_key_exists( 'wordpress_login_limits', $capabilities ) ) {
            return [ 'status' => 'outdated', 'limits' => null ];
        }
        $raw = $capabilities['wordpress_login_limits'];
        if ( ! is_array( $raw ) ) {
            return null;
        }
        $ranges = [
            'max_ban_sec'       => [ 60, self::WARDEN_MAX_BAN_SEC ],
            'failures'          => [ 0, 1000000 ],
            'window_sec'        => [ 1, 30 * DAY_IN_SECONDS ],
            'threshold_ban_sec' => [ 60, 7 * DAY_IN_SECONDS ],
            'renewal_max_sec'   => [ 0, 365 * DAY_IN_SECONDS ],
        ];
        foreach ( $ranges as $key => [ $low, $high ] ) {
            $value = $raw[ $key ] ?? null;
            if ( ! is_int( $value ) || $value < $low || $value > $high ) {
                return null;
            }
        }
        return [ 'status' => 'ok', 'limits' => [
            'max_ban_sec'       => (int) $raw['max_ban_sec'],
            'failures'          => (int) $raw['failures'],
            'window_sec'        => (int) $raw['window_sec'],
            'threshold_ban_sec' => (int) $raw['threshold_ban_sec'],
            'renewal_max_sec'   => (int) $raw['renewal_max_sec'],
        ] ];
    }

    /** Resolve the same effective limits for enforcement and administration. */
    public static function resolve_login_setting( string $constant_name, string $option_suffix, int $default ): int {
        $constant = 'WITEN_' . $constant_name;
        $values = [ get_option( self::OPTION_PREFIX . $option_suffix . '_override', null ), defined( $constant ) ? constant( $constant ) : null ];
        foreach ( $values as $value ) {
            if ( is_int( $value ) || ( is_string( $value ) && preg_match( '/^-?[0-9]+$/D', $value ) ) ) {
                return max( 1, (int) $value );
            }
        }
        return $default;
    }

    /** Feed addresses the owner unblocked on this site; every blocklist sync leaves them out. */
    const UNBLOCKED_HERE_OPTION = 'witen_unblocked_here';
    /** Most unblocks remembered. Past it the oldest is forgotten, and the feed decides again. */
    const UNBLOCKED_HERE_MAX = 500;

    const TRANSIENT_LOGIN_WINDOW = 'witen_login_window';
    const TRANSIENT_LOCAL_BANS   = 'witen_local_bans';

    /**
     * @return self
     */
    public static function get_instance() {
        if ( self::$instance === null ) {
            self::$instance = new self();
        }
        return self::$instance;
    }

	private function __construct() {
		$this->load_stored_state();
		$this->get_node_id();
		$this->load_config();
		if ( $this->api_key === '' && ! $this->using_socket ) {
			// Do not carry a pre-consent delivery queue across a later
			// enrollment. The local recent-event history remains available.
			// Written only when there is a queue to discard: an install that is not
			// connected has none, and must not pay a database write on every request.
			if ( $this->event_buffer !== [] ) {
				$this->event_buffer = [];
				set_transient( self::OPTION_PREFIX . 'event_buffer', [], 7 * DAY_IN_SECONDS );
				$this->stored['event_buffer'] = [];
			}
			if ( $this->receipt_buffer !== [] ) {
				$this->receipt_buffer = [];
				update_option( self::OPTION_PREFIX . 'receipt_buffer', [], false );
				$this->stored['receipt_buffer'] = [];
			}
		}

		if ( self::server_text( 'REQUEST_METHOD' ) !== '' ) {
			$this->request_event_id = $this->generate_uuid_v7();
			add_action( 'send_headers', [ $this, 'emit_event_id_header' ], 1 );
		}
		$this->asn_enabled  = (bool) get_option( self::OPTION_PREFIX . 'asn_enabled', false );

		// Load audit log class for all requests.
		require_once __DIR__ . '/class-audit-log.php';

		// WordPress Abilities API (6.9+). The hooks never fire on older WordPress.
		// Also required at the top of this file; kept here so registration never
		// depends on what loaded first.
		require_once __DIR__ . '/class-abilities.php';
		Witen_Abilities::register_hooks();

		// Remember where administrators sign in from, with or without a connection:
		// blocking refuses those addresses so nobody locks an administrator out.
		add_action( 'wp_login', [ $this, 'remember_admin_sign_in' ], 10, 2 );
		add_action( 'set_logged_in_cookie', [ $this, 'remember_admin_cookie_sign_in' ], 10, 6 );

		// --- Admin loads regardless of transport — needed to configure collector. ---
		if ( is_admin() ) {
			require_once __DIR__ . '/class-admin.php';
			new Witen_Admin();
		}

		// --- WordPress-level audit hooks (broader coverage) ---
		add_action( 'activated_plugin', [ $this, 'on_plugin_activated' ], 10, 2 );
		add_action( 'deactivated_plugin', [ $this, 'on_plugin_deactivated' ], 10, 2 );
		add_action( 'switch_theme', [ $this, 'on_theme_switched' ], 10, 1 );
		add_action( 'upgrader_process_complete', [ $this, 'on_update_completed' ], 10, 2 );
		add_action( 'deleted_plugin', [ $this, 'on_inventory_changed' ], 10, 0 );
		add_action( 'deleted_theme', [ $this, 'on_inventory_changed' ], 10, 0 );

		// --- Spam prevention (honeypot + JS timestamp challenge) ---
		// Works regardless of transport. Honeypot/JS fields are injected
		// for all sites; comment spam events are sent when transport is available.
		// Site owners who use another spam filter can turn it off entirely.
		require_once __DIR__ . '/class-spam.php';
		Witen_Spam::register_if_enabled();

		// --- Signup spam protection (registration, multisite, WooCommerce) ---
		require_once __DIR__ . '/class-signup-spam.php';
		Witen_Signup_Spam::register_if_enabled();

		// --- Two-Factor Authentication (TOTP) ---
		// Works regardless of transport. Adds TOTP field to login form
		// and verifies codes after password authentication.
		require_once __DIR__ . '/class-two-factor.php';
		Witen_Two_Factor::register();

		// --- File and malware scan hooks (both Action Scheduler and loopback) ---
		require_once __DIR__ . '/class-scheduler.php';
		require_once __DIR__ . '/class-file-integrity.php';
		require_once __DIR__ . '/class-malware-scanner.php';

		// Network I/O is isolated to a cron/Action Scheduler request. Normal
		// visitor and admin rendering paths only read local durable state.
		add_filter( 'cron_schedules', [ $this, 'add_background_schedule' ] );
		add_action( self::BACKGROUND_HOOK, [ $this, 'run_background_maintenance' ] );

		// Register admin-ajax handler for loopback scan requests.
		add_action( 'wp_ajax_' . Witen_Scheduler::LOOPBACK_ACTION, [ 'Witen_Scheduler', 'handle_loopback' ] );
		add_action( 'wp_ajax_nopriv_' . Witen_Scheduler::LOOPBACK_ACTION, [ 'Witen_Scheduler', 'handle_loopback' ] );

		// Register the appropriate scan hook callback: direct when Action
		// Scheduler dispatches the hook, loopback when WP-Cron fires it.
		if ( Witen_Scheduler::has_action_scheduler() ) {
			add_action( Witen_File_Integrity::SCAN_HOOK, [ 'Witen_File_Integrity', 'run_scheduled_scan' ] );
			add_action( Witen_Malware_Scanner::SCAN_HOOK, [ 'Witen_Malware_Scanner', 'run_scheduled_scan' ] );
		} else {
			add_action( Witen_File_Integrity::SCAN_HOOK, function () {
				Witen_Scheduler::fire_loopback( Witen_File_Integrity::SCAN_HOOK );
			} );
			add_action( Witen_Malware_Scanner::SCAN_HOOK, function () {
				Witen_Scheduler::fire_loopback( Witen_Malware_Scanner::SCAN_HOOK );
			} );
		}

		// --- Login page rename hooks (work regardless of transport) ---
		add_action( 'init',            [ $this, 'add_login_rewrite_rules' ], 10 );
		add_action( 'init',            [ $this, 'maybe_block_login_access' ], 10 );
		add_action( 'init',            [ $this, 'report_header_spoof' ], 1 ); // early, before other init hooks
		add_action( 'admin_init',      [ $this, 'check_background_health' ], 20 );
		add_action( 'admin_init',      [ 'Witen_Privacy', 'register' ], 10 );
		add_action( 'template_redirect', [ $this, 'maybe_serve_login' ], 1 );
		// Inspect resolved GET, POST and rewrite query variables before templates
		// can be selected. This local protection does not require enrollment.
		add_action( 'parse_request', [ $this, 'maybe_block_template_traversal' ], 0 );
		add_action( 'template_redirect', [ $this, 'maybe_block_template_traversal' ], 0 );
		add_filter( 'preprocess_comment', [ $this, 'maybe_block_comment_avatar_injection' ], 0 );
		add_filter( 'rest_pre_insert_comment', [ $this, 'maybe_block_rest_comment_avatar_injection' ], 0 );
		// WordPress 7.1.5 fixes. Local protection: it does not require enrollment.
		add_filter( 'preprocess_comment', [ $this, 'maybe_block_comment_content_injection' ], 0 );
		add_filter( 'rest_pre_insert_comment', [ $this, 'maybe_block_rest_comment_content_injection' ], 0 );
		add_filter( 'wp_insert_post_data', [ $this, 'maybe_block_post_template_part_injection' ], 1000 );
		add_filter( 'xmlrpc_methods', [ $this, 'limit_pingbacks_per_request' ], PHP_INT_MAX );
		add_action( 'site_url',        [ $this, 'filter_login_url' ], 10, 4 );
		add_action( 'network_site_url', [ $this, 'filter_login_url' ], 10, 4 );
		add_action( 'wp_redirect',     [ $this, 'filter_login_redirect' ], 10, 2 );
		add_action( 'login_url',       [ $this, 'filter_wp_login_url' ], 10, 3 );
		// Login names stay private. Local protection: it does not require enrollment.
		add_action( 'parse_request', [ $this, 'hide_author_number_queries' ], 1 );
		add_filter( 'rest_pre_dispatch', [ $this, 'hide_rest_users' ], 10, 3 );
		add_filter( 'oembed_response_data', [ $this, 'hide_oembed_author' ], 20 );
		add_filter( 'authenticate', [ $this, 'uniform_login_error' ], 100 );
		add_action( 'lostpassword_post', [ $this, 'uniform_lost_password_answer' ], 100, 2 );
		add_action( 'template_redirect', [ $this, 'hide_author_archives' ], 0 );
		add_filter( 'wp_sitemaps_add_provider', [ $this, 'hide_user_sitemap' ], 10, 2 );
		add_filter( 'the_author', [ $this, 'hide_feed_author' ], 20 );

        // Transport must be available for blocking and event reporting.
        if ( $this->client === null ) {
            return;
        }

        // Warden owns the collector connection in local mode. Do not issue
        // collector-only feature calls against its deliberately small socket
        // API. A functioning local Warden enables the self-hosted feature set.
        if ( $this->using_socket ) {
            $this->license_tier = 'selfhost';
        } else {
            $this->load_cached_features();
        }

        // Free tier: enforce a minimum sync interval of 24 hours
        // to prevent excessive collector API calls from free installations.
        // Paid tiers: cap at 5 minutes minimum.
        $this->apply_tier_sync_interval();

        // Add ±10% jitter to avoid thundering herd on the collector.
        // Each sensor syncs at a slightly different time, spreading load
        // across the interval instead of all hitting at once.
        if ( $this->sync_interval >= 60 ) {
            $jitter_pct = 10;
            $max_jitter = (int) ( $this->sync_interval * $jitter_pct / 100 );
            if ( $max_jitter > 0 ) {
                $offset = wp_rand( -$max_jitter, $max_jitter );
                $this->sync_interval += $offset;
                if ( $this->sync_interval < 30 ) {
                    $this->sync_interval = 30;
                }
            }
        }

        // Blocking reads the last-known-good local state only.
        add_action( 'init', [ $this, 'maybe_block_request_attack' ], 2 );
        add_action( 'init', [ $this, 'block_bad_ips' ], 5 );

        // --- Event hooks ---
        add_action( 'wp_login',        [ $this, 'on_login_success' ], 10, 2 );
        // Some host-managed magic-login implementations set the authenticated
        // cookie directly and never emit wp_login. Observe the cookie boundary
        // as a fallback; record_login_success() deduplicates normal logins that
        // emit both hooks during the same request.
        add_action( 'set_logged_in_cookie', [ $this, 'on_logged_in_cookie' ], 10, 6 );
        add_action( 'shutdown',        [ $this, 'flush_urgent_events' ], PHP_INT_MAX );
        add_action( 'wp_login_failed',  [ $this, 'on_login_failed' ], 10, 2 );
        add_action( 'application_password_failed_authentication', [ $this, 'on_application_password_failed' ], 10, 1 );
        add_action( 'xmlrpc_call',     [ $this, 'on_xmlrpc_call' ], 10, 1 );
        add_action( 'comment_post',    [ $this, 'on_comment_post' ], 10, 3 );
        add_action( 'user_register',   [ $this, 'on_user_register' ], 10, 1 );
        add_action( 'template_redirect', [ $this, 'on_404_probe' ], 10 );

        // --- Fake crawler detection ---
        if ( $this->asn_enabled ) {
            add_action( 'init', [ $this, 'check_fake_crawler' ], 1 );
        }
    }

    // ----------------------------------------------------------------
    // Config & State
    // ----------------------------------------------------------------

    /**
     * @return void
     */
    private function load_config() {
        $dev_mode = defined( 'WITEN_DEV_MODE' ) && WITEN_DEV_MODE;
        $default_site_id = $this->default_site_id();
		$this->collector_url = defined( 'WITEN_COLLECTOR_URL' ) ? rtrim( (string) WITEN_COLLECTOR_URL, '/' ) : self::DEFAULT_COLLECTOR_URL;

        if ( $dev_mode ) {
            $this->site_id       = (string) $this->resolve_dev_config( 'site_id', 'WITEN_SITE_ID', $default_site_id );
            $this->socket_path   = (string) $this->resolve_dev_config( 'socket_path', 'WITEN_SOCKET_PATH', self::DEFAULT_SOCKET_PATH );
            $this->sync_interval = (int) $this->resolve_dev_config( 'sync_interval', 'WITEN_SYNC_INTERVAL', 300 );
        } else {
            $this->site_id       = defined( 'WITEN_SITE_ID' )       ? WITEN_SITE_ID      : $default_site_id;
            $this->socket_path   = defined( 'WITEN_SOCKET_PATH' )   ? WITEN_SOCKET_PATH  : self::DEFAULT_SOCKET_PATH;
            $this->sync_interval = defined( 'WITEN_SYNC_INTERVAL' ) ? (int) WITEN_SYNC_INTERVAL : 300;
        }
        $this->using_socket = $this->socket_mode_configured() && file_exists( $this->socket_path );
        if ( $this->using_socket ) {
            $this->api_key = defined( 'WITEN_SOCKET_API_KEY' )
                ? (string) WITEN_SOCKET_API_KEY
                : '';
        } else {
            $this->api_key = Witen_Sensor_Enrollment::resolve(
                $this->collector_url,
                $this->site_id
            );
        }

        if ( $this->sync_interval < 30 ) {
            $this->sync_interval = 30;
        }
        $this->configured_sync_interval = $this->sync_interval;

        $this->build_client();
    }

    /** Give every multisite blog an explicit collector identity. */
    private function default_site_id(): string {
        // The collector identity contract permits only alphanumeric, dot,
        // underscore, and hyphen characters. The persisted UUID is already
        // unique per multisite blog and avoids leaking host/path identifiers.
        return 'wordpress-' . $this->node_id;
    }

    /** A socket's presence alone is not consent to share this site's events. */
    private function socket_mode_configured(): bool {
        if ( defined( 'WITEN_SOCKET_PATH' ) ) {
            return is_string( WITEN_SOCKET_PATH ) && trim( WITEN_SOCKET_PATH ) !== '';
        }
        if ( ! defined( 'WITEN_DEV_MODE' ) || ! WITEN_DEV_MODE ) {
            return false;
        }
        $configured = get_option( 'witen_socket_path_override', '' );
        return is_string( $configured ) && trim( $configured ) !== '';
    }

    private function build_client(): void {
        try {
            $hmac_key = $this->api_key;
            if ( $this->using_socket ) {
                $transport = new \Witen\Transport\SocketTransport( $this->socket_path, '', $this->get_warden_credential_file() );
                // Local Warden responses do not carry the collector's HMAC.
                $hmac_key = '';
            } elseif ( ! empty( $this->collector_url ) ) {
                $transport = new \Witen\Transport\WordPressTransport( $this->collector_url, $this->api_key, 5 );
            } else {
                throw new \InvalidArgumentException( 'No Witen transport configured.' );
            }
            // WordPress owns the durable event/receipt outboxes. Only feed
            // responses are cached here, separately for each site and transport.
            $scope = hash( 'sha256', $this->site_id . ':' . $this->api_key . ':' . $this->collector_url . ':' . $this->socket_path . ':' . get_class( $transport ) );
            $cache = new Witen_WordPress_Cache( $scope );
            $this->client = new \Witen\Client(
                $transport,
                $cache,
                $this->site_id,
                (string) $this->node_id,
                $hmac_key,
                'open',
                $this->get_source_info()
            );
            $this->spam_blocklist = new \Witen\Security\SpamBlocklist( $cache, $transport, $hmac_key );
        } catch ( \InvalidArgumentException | \RuntimeException $e ) {
            $this->client = null;
            $this->spam_blocklist = null;
            if ( is_admin() ) {
                add_action( 'admin_notices', function () {
                    echo '<div class="notice notice-warning"><p>'
                        . esc_html__( 'Witen Blocker could not configure its connection. Check the Witen settings and, for local Warden, the credential file path.', 'witen-blocker' )
                        . '</p></div>';
                } );
            }
        }
    }

    public function get_client(): ?\Witen\Client {
        return $this->client;
    }

    /** Local comment checks must never perform collector I/O or install a site-wide ban. */
    public function is_shared_comment_spammer(): bool {
        return Witen_Spam::enabled() && $this->listed_shared_spammer();
    }

    /** Signup checks read the same local snapshot; a listed address cannot create an account. */
    public function is_shared_signup_spammer(): bool {
        return class_exists( 'Witen_Signup_Spam' ) && Witen_Signup_Spam::enabled() && $this->listed_shared_spammer();
    }

    private function listed_shared_spammer(): bool {
        if ( ! $this->shared_spam_enabled() || $this->spam_blocklist === null ) {
            return false;
        }
        $ip = $this->get_client_ip();
        return ! $this->is_localhost( $ip ) && $this->is_enforceable_target( $ip )
            && ! $this->is_allowlisted( $ip ) && $this->spam_blocklist->contains( $ip );
    }

    /** The shared list is fetched while comment or signup protection uses it. */
    private function shared_spam_enabled(): bool {
        $used = Witen_Spam::enabled() || ( class_exists( 'Witen_Signup_Spam' ) && Witen_Signup_Spam::enabled() );
        return ( $this->api_key !== '' || $this->using_socket ) && $used && (bool) get_option( 'witen_shared_spam_enabled', true );
    }

    /** @return array{status:string,count:int} */
    public function shared_spam_status(): array {
        if ( ! $this->shared_spam_enabled() ) {
            return [ 'status' => 'disabled', 'count' => 0 ];
        }
        $snapshot = $this->spam_blocklist?->snapshot();
        return [ 'status' => $snapshot['status'] ?? 'unavailable', 'count' => count( $snapshot['ips'] ?? [] ) ];
    }

    private function refresh_spam_blocklist(): void {
        if ( ! $this->shared_spam_enabled() || $this->spam_blocklist === null || get_transient( 'witen_spam_refresh_attempt' ) ) {
            return;
        }
        set_transient( 'witen_spam_refresh_attempt', time(), 5 * MINUTE_IN_SECONDS );
        try {
            $this->spam_blocklist->refresh();
        } catch ( \RuntimeException | \JsonException $error ) {
            // A failed refresh retains valid data until its published expiry.
        }
    }

    /**
     * @param string|int $default
     * @return string|int
     */
    private function resolve_dev_config( string $key, string $constant_name, $default ) {
        $override = get_option( self::OPTION_PREFIX . $key . '_override', null );
        if ( $override !== null && $override !== '' ) {
            return $override;
        }
        if ( defined( $constant_name ) ) {
            return constant( $constant_name );
        }
        return $default;
    }

    /**
     * @return void
     */
    private function load_stored_state() {
        $state = get_transient( self::OPTION_PREFIX . 'state' );
        if ( is_array( $state ) ) {
            $this->bad_ips        = $state['bad_ips'] ?? [];
            $this->allowlist      = $state['allowlist'] ?? [];
            $this->blocks_total   = $state['blocks_total'] ?? 0;
            $this->last_sync      = $state['last_sync'] ?? 0;
            $this->blocks_by_date = $state['blocks_by_date'] ?? [];
        }
        $durable_blocklist = get_option( self::OPTION_PREFIX . 'blocklist', null );
        if ( is_array( $durable_blocklist ) ) {
            $this->bad_ips = $durable_blocklist;
        }
        $durable_allowlist = get_option( self::OPTION_PREFIX . 'allowlist', null );
        if ( is_array( $durable_allowlist ) ) {
            $this->allowlist = $durable_allowlist;
        }
        // A list that came only from the day-long state transient is not stored durably yet:
        // against an empty baseline it counts as this request's change and is saved once.
        $transient_only = [ 'bad_ips' => ! is_array( $durable_blocklist ), 'allowlist' => ! is_array( $durable_allowlist ) ];
		$durable_allowlist_labels = get_option( self::OPTION_PREFIX . 'allowlist_labels', [] );
		$this->allowlist_labels = is_array( $durable_allowlist_labels ) ? $durable_allowlist_labels : [];
		$managed_allowlist = get_option( self::OPTION_PREFIX . 'managed_allowlist', [] );
		$this->managed_allowlist = is_array( $managed_allowlist ) ? $managed_allowlist : [];
        // Versions before 0.6.1 mixed labeled bot CIDRs (for example,
        // bot_17.0.0.0/8) into the user IP allowlist. They were not valid IP
        // entries and never matched requests. Bot policy is enforced separately
        // after collector-managed network and user-agent verification.
        $removed_legacy_bot_entries = false;
        foreach ( array_keys( $this->allowlist ) as $allowlist_entry ) {
            if ( is_string( $allowlist_entry ) && strpos( $allowlist_entry, 'bot_' ) === 0 ) {
                unset( $this->allowlist[ $allowlist_entry ] );
                $removed_legacy_bot_entries = true;
            }
        }
        if ( $removed_legacy_bot_entries ) {
            update_option( self::OPTION_PREFIX . 'allowlist', $this->allowlist, false );
        }
        $this->manual_blocks = get_option( self::OPTION_PREFIX . 'manual_blocks', [] );
        if ( ! is_array( $this->manual_blocks ) ) {
            $this->manual_blocks = [];
        }
        $this->unblocked_here = self::valid_unblocked_here( get_option( self::UNBLOCKED_HERE_OPTION, [] ) );
        // Entries saved before addresses were stored in one form (2001:DB8::1, ::ffff:1.2.3.4)
        // never matched a request. Rewrite them once; each option is saved only if it changed.
        foreach ( [ 'allowlist', 'allowlist_labels', 'manual_blocks' ] as $list ) {
            $canonical = self::canonical_address_keys( $this->{$list} );
            if ( $canonical !== $this->{$list} ) {
                $this->{$list} = $canonical;
                update_option( self::OPTION_PREFIX . $list, $canonical, false );
            }
        }
        $tor_exit_ips = get_option( self::OPTION_PREFIX . 'tor_exit_ips', [] );
        $this->tor_exit_ips = is_array( $tor_exit_ips ) ? array_fill_keys( array_filter( array_keys( $tor_exit_ips ), static function ( $ip ): bool {
            return is_string( $ip ) && filter_var( $ip, FILTER_VALIDATE_IP ) !== false;
        } ), true ) : [];
        $this->recent_blocks = get_transient( self::OPTION_PREFIX . 'recent_blocks' );
        if ( ! is_array( $this->recent_blocks ) ) {
            $this->recent_blocks = [];
        }
        $this->recent_events = get_transient( self::OPTION_PREFIX . 'recent_events' );
        if ( ! is_array( $this->recent_events ) ) {
            $this->recent_events = [];
        }
        $this->event_buffer = get_transient( self::OPTION_PREFIX . 'event_buffer' );
        if ( ! is_array( $this->event_buffer ) ) {
            $this->event_buffer = [];
        }
        if ( count( $this->event_buffer ) > self::EVENT_BUFFER_MAX ) {
            $this->event_buffer = array_slice( $this->event_buffer, -self::EVENT_BUFFER_MAX );
        }
		$this->receipt_buffer = get_option( self::OPTION_PREFIX . 'receipt_buffer', [] );
		if ( ! is_array( $this->receipt_buffer ) ) {
			$this->receipt_buffer = [];
		}
		$this->receipt_buffer = array_slice( array_values( $this->receipt_buffer ), -self::RECEIPT_BUFFER_MAX );
        $this->blocks_by_date = get_option( self::OPTION_PREFIX . 'blocks_by_date', [] );
        if ( ! is_array( $this->blocks_by_date ) ) {
            $this->blocks_by_date = [];
        }
        $this->blocks_total = (int) get_option( self::OPTION_PREFIX . 'blocks_total', 0 );
        $stored_events_reported = get_option( self::OPTION_PREFIX . 'events_reported', null );
        // Versions before 0.6.27 kept this counter only in memory. Preserve a
        // useful lower bound during upgrade from the bounded recent-event
        // history instead of showing zero until the next observed event.
        $this->events_reported = $stored_events_reported === null
            ? count( $this->recent_events )
            : max( 0, (int) $stored_events_reported );
        if ( $stored_events_reported === null ) {
            update_option( self::OPTION_PREFIX . 'events_reported', $this->events_reported, false );
        }
        $this->last_sync    = (int) get_option( self::OPTION_PREFIX . 'last_sync', $this->last_sync );
        $this->node_id = get_option( self::OPTION_PREFIX . 'node_id', '' );
        $this->remember_stored();
        foreach ( array_keys( array_filter( $transient_only ) ) as $list ) {
            $this->stored[ $list ] = [];
        }
    }

    /** The stores that are merged into what is saved: property => option name. */
    const MERGED_LISTS = [
        'allowlist'        => 'witen_allowlist',
        'allowlist_labels' => 'witen_allowlist_labels',
        'manual_blocks'    => 'witen_manual_blocks',
        'bad_ips'          => 'witen_blocklist',
        'unblocked_here'   => self::UNBLOCKED_HERE_OPTION,
    ];
    /** Counters and display logs, written whole when this request changed them. */
    const PLAIN_STORES = [ 'recent_blocks', 'recent_events', 'blocks_by_date', 'blocks_total', 'events_reported', 'last_sync' ];
    /** An administrator's change waits this long for another writer; a queued event waits less. */
    const LIST_LOCK_WAIT_SEC = 5;
    const QUEUE_LOCK_WAIT_SEC = 1;

    /** Take the copy in memory as what is stored, for every saved store. */
    private function remember_stored(): void {
        foreach ( array_merge( array_keys( self::MERGED_LISTS ), [ 'event_buffer', 'receipt_buffer' ], self::PLAIN_STORES ) as $store ) {
            $this->stored[ $store ] = $this->{$store};
        }
    }

    /**
     * Save what this request changed, and nothing else.
     *
     * Every request holds a copy of the allowlist, manual blocks, blocklist, and the event
     * and receipt queues, read when it started. Writing those copies back, as every save
     * used to, let any request undo what another had saved since: an administrator's new
     * allowlist entry was removed by a visitor request that began a moment earlier, and
     * events queued by two requests at once overwrote each other.
     *
     * Now a store is written only when this request's copy differs from what the request
     * last read or wrote. The difference (entries added, changed, or removed here) is then
     * applied to the store as it is saved now, read again past the request's own cache,
     * under a database named lock. A request that changed nothing writes nothing.
     *
     * Counters and the recent-activity logs are written whole when changed. Two requests
     * counting at once can still lose one count there; nothing is enforced from them.
     *
     * @return void
     */
    private function save_state() {
        $this->save_lists();
        $this->save_queues();
        foreach ( [ 'recent_blocks', 'recent_events' ] as $log ) {
            if ( $this->{$log} !== $this->stored[ $log ] ) {
                set_transient( self::OPTION_PREFIX . $log, $this->{$log}, DAY_IN_SECONDS );
                $this->stored[ $log ] = $this->{$log};
            }
        }
        foreach ( [ 'blocks_by_date', 'blocks_total', 'last_sync' ] as $counter ) {
            if ( $this->{$counter} !== $this->stored[ $counter ] ) {
                update_option( self::OPTION_PREFIX . $counter, $this->{$counter} );
                $this->stored[ $counter ] = $this->{$counter};
            }
        }
        if ( $this->events_reported !== $this->stored['events_reported'] ) {
            update_option( self::OPTION_PREFIX . 'events_reported', $this->events_reported, false );
            $this->stored['events_reported'] = $this->events_reported;
        }
    }

    /**
     * Save this request's changes to the allowlist, its labels, manual blocks, the blocklist,
     * and the addresses unblocked here. With $refresh, also take in what other requests saved
     * since this one started, even when this request changed nothing.
     */
    private function save_lists( bool $refresh = false ): void {
        $changed = $refresh;
        foreach ( array_keys( self::MERGED_LISTS ) as $list ) {
            $changed = $changed || $this->{$list} !== $this->stored[ $list ];
        }
        if ( ! $changed ) {
            return;
        }
        $this->with_state_lock( 'lists', self::LIST_LOCK_WAIT_SEC, function (): void {
            $fresh = [];
            $merged = [];
            foreach ( self::MERGED_LISTS as $list => $option ) {
                $value = self::fresh_option( $option, [] );
                $value = is_array( $value ) ? $value : [];
                // Read as load_stored_state() reads them, so an untouched list compares equal.
                if ( $list === 'unblocked_here' ) {
                    $value = self::valid_unblocked_here( $value );
                } elseif ( $list !== 'bad_ips' ) {
                    $value = self::canonical_address_keys( $value );
                }
                $fresh[ $list ] = $value;
                $merged[ $list ] = self::merge_changes( $value, $this->stored[ $list ], $this->{$list} );
            }
            // What this request did to an address holds against the lists as they are now:
            // a block made here ends that address's allowlist entry, and an allowlist entry
            // made here ends its blocks, whoever else wrote in between.
            $blocked_here = array_keys( array_diff_key( $this->manual_blocks, $this->stored['manual_blocks'] ) );
            $allowed_here = array_keys( array_diff_key( $this->allowlist, $this->stored['allowlist'] ) );
            foreach ( array_diff( $blocked_here, $allowed_here ) as $ip ) {
                unset( $merged['allowlist'][ $ip ], $merged['allowlist_labels'][ $ip ], $merged['unblocked_here'][ $ip ] );
            }
            foreach ( array_diff( $allowed_here, $blocked_here ) as $ip ) {
                unset( $merged['bad_ips'][ $ip ], $merged['manual_blocks'][ $ip ], $merged['unblocked_here'][ $ip ] );
            }
            // A feed entry added here (a blocklist sync) never overrides the owner: an address
            // allowlisted or unblocked on this site in the meantime stays out.
            foreach ( array_keys( array_diff_key( $this->bad_ips, $this->stored['bad_ips'] ) ) as $ip ) {
                if ( isset( $merged['allowlist'][ $ip ] ) || isset( $merged['unblocked_here'][ $ip ] ) ) {
                    unset( $merged['bad_ips'][ $ip ] );
                }
            }
            $merged['unblocked_here'] = self::valid_unblocked_here( $merged['unblocked_here'] );
            $wrote = false;
            foreach ( self::MERGED_LISTS as $list => $option ) {
                if ( $merged[ $list ] !== $fresh[ $list ] ) {
                    update_option( $option, $merged[ $list ], false );
                    $wrote = true;
                }
                $this->{$list} = $merged[ $list ];
                $this->stored[ $list ] = $merged[ $list ];
            }
            if ( $wrote ) {
                // A day-long copy for versions that read it; the options above are what counts.
                set_transient( self::OPTION_PREFIX . 'state', [
                    'bad_ips'        => $this->bad_ips,
                    'allowlist'      => $this->allowlist,
                    'blocks_total'   => $this->blocks_total,
                    'blocks_by_date' => $this->blocks_by_date,
                    'last_sync'      => $this->last_sync,
                ], DAY_IN_SECONDS );
            }
        } );
    }

    /**
     * Save this request's changes to the event and receipt queues: what it queued is added to
     * the queue as stored now, and what it delivered or pruned is removed from it. Events
     * queued by other requests in the meantime are kept, and events another request already
     * delivered are not put back. With $refresh, also take in the stored queues when this
     * request changed nothing.
     */
    private function save_queues( bool $refresh = false ): void {
        $events = $refresh || $this->event_buffer !== $this->stored['event_buffer'];
        $receipts = $refresh || $this->receipt_buffer !== $this->stored['receipt_buffer'];
        if ( ! $events && ! $receipts ) {
            return;
        }
        $this->with_state_lock( 'queue', self::QUEUE_LOCK_WAIT_SEC, function () use ( $events, $receipts ): void {
            if ( $events ) {
                $fresh = self::fresh_transient( self::OPTION_PREFIX . 'event_buffer' );
                $fresh = is_array( $fresh ) ? array_values( $fresh ) : [];
                $merged = array_values( self::merge_queue( $fresh, $this->stored['event_buffer'], $this->event_buffer ) );
                if ( count( $merged ) > self::EVENT_BUFFER_MAX ) {
                    $this->record_dropped_events( count( $merged ) - self::EVENT_BUFFER_MAX );
                    $merged = array_slice( $merged, -self::EVENT_BUFFER_MAX );
                }
                if ( $merged !== $fresh ) {
                    set_transient( self::OPTION_PREFIX . 'event_buffer', $merged, 7 * DAY_IN_SECONDS );
                }
                $this->event_buffer = $merged;
                $this->stored['event_buffer'] = $merged;
            }
            if ( $receipts ) {
                $fresh = self::fresh_option( self::OPTION_PREFIX . 'receipt_buffer', [] );
                $fresh = is_array( $fresh ) ? $fresh : [];
                $merged = self::merge_queue( $fresh, $this->stored['receipt_buffer'], $this->receipt_buffer );
                if ( count( $merged ) > self::RECEIPT_BUFFER_MAX ) {
                    $dropped = count( $merged ) - self::RECEIPT_BUFFER_MAX;
                    update_option( self::OPTION_PREFIX . 'receipt_queue_dropped_total', (int) get_option( self::OPTION_PREFIX . 'receipt_queue_dropped_total', 0 ) + $dropped, false );
                    $merged = array_slice( $merged, -self::RECEIPT_BUFFER_MAX, null, true );
                }
                if ( $merged !== $fresh ) {
                    update_option( self::OPTION_PREFIX . 'receipt_buffer', $merged, false );
                }
                $this->receipt_buffer = $merged;
                $this->stored['receipt_buffer'] = $merged;
            }
        } );
    }

    /**
     * Apply this request's changes to a keyed list as it is stored now. $baseline is what the
     * request last read, $mine what it holds: keys it removed are removed from $fresh, keys
     * it added or changed are set, and every other key keeps the stored value.
     *
     * @param array<array-key,mixed> $fresh
     * @param array<array-key,mixed> $baseline
     * @param array<array-key,mixed> $mine
     * @return array<array-key,mixed>
     */
    private static function merge_changes( array $fresh, array $baseline, array $mine ): array {
        if ( $fresh === $baseline ) {
            return $mine;
        }
        foreach ( $baseline as $key => $value ) {
            if ( ! array_key_exists( $key, $mine ) ) {
                unset( $fresh[ $key ] );
            }
        }
        foreach ( $mine as $key => $value ) {
            if ( ! array_key_exists( $key, $baseline ) || $baseline[ $key ] !== $value ) {
                $fresh[ $key ] = $value;
            }
        }
        return $fresh;
    }

    /**
     * Apply this request's changes to a queue as it is stored now. Records are told apart by
     * content, and a record held twice counts twice: what the request no longer holds is
     * removed from $fresh once for each copy, and what it added is appended in order.
     *
     * @param array<array-key,mixed> $fresh
     * @param array<array-key,mixed> $baseline
     * @param array<array-key,mixed> $mine
     * @return array<array-key,mixed>
     */
    private static function merge_queue( array $fresh, array $baseline, array $mine ): array {
        if ( $fresh === $baseline ) {
            return $mine;
        }
        $identity = static fn ( $record ): string => hash( 'sha256', serialize( $record ) );
        $added = [];
        foreach ( $mine as $record ) {
            $id = $identity( $record );
            $added[ $id ] = ( $added[ $id ] ?? 0 ) + 1;
        }
        $removed = [];
        foreach ( $baseline as $record ) {
            $id = $identity( $record );
            if ( ( $added[ $id ] ?? 0 ) > 0 ) {
                --$added[ $id ];
            } else {
                $removed[ $id ] = ( $removed[ $id ] ?? 0 ) + 1;
            }
        }
        foreach ( $fresh as $key => $record ) {
            $id = $identity( $record );
            if ( ( $removed[ $id ] ?? 0 ) > 0 ) {
                unset( $fresh[ $key ] );
                --$removed[ $id ];
            }
        }
        foreach ( $mine as $key => $record ) {
            $id = $identity( $record );
            if ( ( $added[ $id ] ?? 0 ) > 0 ) {
                --$added[ $id ];
                if ( is_string( $key ) && ! array_key_exists( $key, $fresh ) ) {
                    $fresh[ $key ] = $record;
                } else {
                    $fresh[] = $record;
                }
            }
        }
        return $fresh;
    }

    /**
     * An option as it is in the database now. WordPress keeps each option it has read for
     * the rest of the request, so a plain get_option() here would return this request's own
     * earlier read, which is the copy being merged.
     *
     * @param mixed $default
     * @return mixed
     */
    private static function fresh_option( string $name, $default ) {
        wp_cache_delete( $name, 'options' );
        wp_cache_delete( 'notoptions', 'options' );
        return get_option( $name, $default );
    }

    /**
     * A transient as it is stored now; see fresh_option().
     *
     * @return mixed
     */
    private static function fresh_transient( string $name ) {
        if ( function_exists( 'wp_using_ext_object_cache' ) && wp_using_ext_object_cache() ) {
            // The object cache holds transients; ask it past its per-request copy.
            return wp_cache_get( $name, 'transient', true );
        }
        wp_cache_delete( '_transient_' . $name, 'options' );
        wp_cache_delete( '_transient_timeout_' . $name, 'options' );
        wp_cache_delete( 'notoptions', 'options' );
        return get_transient( $name );
    }

    /**
     * Run $change while holding a database named lock, so two requests merging into the same
     * store take turns. This is the lock the sign-in failure window uses (see
     * with_login_window_lock()): GET_LOCK is atomic and the database releases it when the
     * connection ends.
     *
     * $change always runs. If another request still holds the lock after $wait_sec, or the
     * database has no named locks, it runs without one: it still merges into a fresh read, so
     * what can be lost shrinks from everything saved during the request to a write landing
     * between that read and the write that follows it.
     *
     * @param callable():void $change
     */
    private function with_state_lock( string $purpose, int $wait_sec, callable $change ): void {
        global $wpdb;
        $held = null;
        $lock = '';
        $prefix = isset( $wpdb->prefix ) && is_string( $wpdb->prefix ) ? $wpdb->prefix : '';
        if ( is_object( $wpdb ) && method_exists( $wpdb, 'get_var' ) && method_exists( $wpdb, 'prepare' ) ) {
            $lock = 'witen_' . $purpose . '_' . substr( hash( 'sha256', ( defined( 'DB_NAME' ) ? DB_NAME : '' ) . ':' . $prefix ), 0, 32 );
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- connection-scoped mutex for merging saved state.
            $held = $wpdb->get_var( $wpdb->prepare( 'SELECT GET_LOCK(%s, %d)', $lock, $wait_sec ) );
        }
        try {
            $change();
        } finally {
            if ( $held !== null && (string) $held === '1' ) {
                // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- release this connection's state lock.
                $wpdb->get_var( $wpdb->prepare( 'SELECT RELEASE_LOCK(%s)', $lock ) );
            }
        }
    }

    // ----------------------------------------------------------------
    // Node Identity
    // ----------------------------------------------------------------

    public function get_node_id(): string {
        if ( $this->node_id !== '' ) {
            return $this->node_id;
        }
        $this->node_id = $this->generate_uuid_v7();
        update_option( self::OPTION_PREFIX . 'node_id', $this->node_id );
        return $this->node_id;
    }

    private function generate_uuid_v7(): string {
        $ts_millis = intval( microtime( true ) * 1000 );
        $ts_hex = str_pad( dechex( $ts_millis ), 12, '0', STR_PAD_LEFT );

        $data = random_bytes( 10 );
        $uuid = sprintf(
            '%s-%s-%s-%s-%s',
            substr( $ts_hex, 0, 8 ),
            substr( $ts_hex, 8, 4 ),
            '7' . substr( bin2hex( $data ), 0, 3 ),
            dechex( 0x8000 | ( ord( $data[0] ) & 0x3f ) << 8 | ord( $data[1] ) ),
            bin2hex( substr( $data, 2, 6 ) )
        );
        return $uuid;
    }

	/** Expose the canonical request identity for structured web-server logs. */
	public function emit_event_id_header(): void {
		if ( $this->request_event_id !== '' && ! headers_sent() ) {
			header( 'X-Witen-Event-ID: ' . $this->request_event_id );
		}
	}

    /**
     * @return array{type:string,wordpress:array<string,string|int|bool>}
     */
    public function get_source_info(): array {
        $blog_id = function_exists( 'get_current_blog_id' ) ? (int) get_current_blog_id() : 0;
        return [
            'type' => 'wordpress',
            'wordpress' => [
                'id'             => $this->get_reporting_sensor_id(),
                'site_url'       => home_url(),
                'site_name'      => get_bloginfo( 'name' ),
                'wp_version'     => get_bloginfo( 'version' ),
                'php_version'    => PHP_VERSION,
                'plugin_version' => self::PLUGIN_VERSION,
                'blog_id'        => $blog_id,
                'multisite'      => function_exists( 'is_multisite' ) && is_multisite(),
            ],
        ];
    }

    /**
     * Reports WordPress, PHP, and Witen plugin versions to the collector
     * once per day (via transient) for CVE exposure tracking.
     */
    public function maybe_report_versions(): void {
        if ( ! $this->client ) {
            return;
        }

        // GDPR / opt-out: skip version telemetry when user tracking is disabled.
        if ( defined( 'WITEN_NO_TELEMETRY' ) && WITEN_NO_TELEMETRY ) {
            return;
        }

        $transient_key = self::VERSION_REPORTED_TRANSIENT;
        if ( get_transient( $transient_key ) ) {
            return;
        }
        // Through Warden, version reports are package listing like the
        // plugin and theme lists: both this site's sharing setting and the
        // server's [inventory] switch must be on.
        if ( $this->using_socket && ( ! $this->inventory_sharing_enabled() || $this->warden_inventory_forwarding() !== 'on' ) ) {
            set_transient( $transient_key, time(), DAY_IN_SECONDS );
            return;
        }

        $plugins = [
            [
                'plugin_type'    => 'wordpress',
                'plugin_name'    => 'wordpress',
                'plugin_version' => get_bloginfo( 'version' ),
            ],
            [
                'plugin_type'    => 'php',
                'plugin_name'    => 'php',
                'plugin_version' => PHP_VERSION,
            ],
        ];

        $this->client->reportPlugins( $plugins, $this->get_reporting_sensor_id() );

        // Re-report every 24 hours to pick up version changes.
        set_transient( $transient_key, time(), DAY_IN_SECONDS );
    }

    public function inventory_sharing_enabled(): bool {
        return (bool) get_option( self::INVENTORY_OPTION, false );
    }

    /**
     * Records the operator's choice. Network I/O stays in background
     * maintenance: enabling asks for a report on the next run, disabling
     * leaves the pending clear to the same run.
     */
    public function set_inventory_sharing( bool $enabled ): void {
        update_option( self::INVENTORY_OPTION, $enabled, false );
        delete_transient( self::INVENTORY_RETRY_TRANSIENT );
        delete_transient( self::INVENTORY_REPORTED_TRANSIENT );
        delete_transient( self::VERSION_REPORTED_TRANSIENT );
        if ( $enabled ) {
            update_option( self::INVENTORY_DIRTY_OPTION, 0, false );
        } else {
            delete_option( self::INVENTORY_DIRTY_OPTION );
        }
    }

    /**
     * Plugin and theme changes ask for a fresh report. The background run
     * waits INVENTORY_DEBOUNCE_SEC after the last change so bulk updates
     * produce one report.
     *
     * @param mixed ...$unused Hook arguments.
     */
    public function on_inventory_changed( ...$unused ): void {
        if ( $this->inventory_sharing_enabled() ) {
            update_option( self::INVENTORY_DIRTY_OPTION, time(), false );
        }
    }

    /**
     * @return array{shared: bool, status: string, reported_at: int, plugins: int, themes: int, skipped: int}
     */
    public function inventory_status(): array {
        $state = get_option( self::INVENTORY_STATE_OPTION, [] );
        $state = is_array( $state ) ? $state : [];
        return [
            'shared'      => ( $state['shared'] ?? false ) === true,
            'status'      => is_string( $state['status'] ?? null ) ? $state['status'] : 'never',
            'reported_at' => is_int( $state['reported_at'] ?? null ) ? $state['reported_at'] : 0,
            'plugins'     => is_int( $state['plugins'] ?? null ) ? $state['plugins'] : 0,
            'themes'      => is_int( $state['themes'] ?? null ) ? $state['themes'] : 0,
            'skipped'     => is_int( $state['skipped'] ?? null ) ? $state['skipped'] : 0,
        ];
    }

    /**
     * @param array<string, bool|int|string> $changes
     */
    private function update_inventory_status( array $changes ): void {
        update_option( self::INVENTORY_STATE_OPTION, array_merge( $this->inventory_status(), $changes ), false );
    }

    /**
     * Shares installed plugin and theme slugs and versions when the operator
     * opted in, and sends empty lists once after an opt-out so Witen drops
     * the stored copy. Each report is the complete set; the collector
     * replaces what it held for this site.
     */
    public function maybe_report_inventory(): void {
        if ( ! $this->client || ( defined( 'WITEN_NO_TELEMETRY' ) && WITEN_NO_TELEMETRY ) ) {
            return;
        }
        $enabled = $this->inventory_sharing_enabled();
        $status  = $this->inventory_status();
        if ( ! $this->using_socket && $this->api_key === '' ) {
            if ( $enabled && $status['status'] !== 'unavailable' ) {
                $this->update_inventory_status( [ 'status' => 'unavailable' ] );
            }
            return;
        }
        if ( get_transient( self::INVENTORY_RETRY_TRANSIENT ) ) {
            return;
        }
        // Through Warden the server operator opts in too: Warden forwards the
        // lists only with [inventory] enabled = true. A clear after opt-out
        // needs the same route, so it waits for forwarding as well.
        if ( $this->using_socket && ( $enabled || $status['shared'] ) ) {
            $forwarding = $this->warden_inventory_forwarding();
            if ( $forwarding === 'unknown' ) {
                set_transient( self::INVENTORY_RETRY_TRANSIENT, time(), HOUR_IN_SECONDS );
                $this->update_inventory_status( [ 'status' => 'failed' ] );
                return;
            }
            if ( $forwarding !== 'on' ) {
                $this->note_warden_gate( $forwarding );
                return;
            }
        }

        if ( ! $enabled ) {
            if ( ! $status['shared'] ) {
                return;
            }
            if ( $this->send_inventory( [], [] ) ) {
                $this->update_inventory_status( [ 'shared' => false, 'status' => 'cleared', 'reported_at' => time(), 'plugins' => 0, 'themes' => 0, 'skipped' => 0 ] );
            }
            return;
        }

        $dirty = get_option( self::INVENTORY_DIRTY_OPTION, false );
        $changed = is_int( $dirty ) && time() - $dirty >= self::INVENTORY_DEBOUNCE_SEC;
        if ( ! $changed && get_transient( self::INVENTORY_REPORTED_TRANSIENT ) ) {
            return;
        }
        if ( is_int( $dirty ) && ! $changed ) {
            return;
        }

        [ $plugins, $plugins_skipped ] = $this->collect_plugin_inventory();
        [ $themes, $themes_skipped ]   = $this->collect_theme_inventory();
        // Recorded before sending: a report whose response is lost may still
        // have been stored, so a later opt-out must still clear it.
        $this->update_inventory_status( [ 'shared' => true ] );
        if ( ! $this->send_inventory( $plugins, $themes ) ) {
            return;
        }
        set_transient( self::INVENTORY_REPORTED_TRANSIENT, time(), DAY_IN_SECONDS );
        if ( get_option( self::INVENTORY_DIRTY_OPTION, false ) === $dirty ) {
            delete_option( self::INVENTORY_DIRTY_OPTION );
        }
        $this->update_inventory_status( [
            'status'      => 'ok',
            'reported_at' => time(),
            'plugins'     => count( $plugins ),
            'themes'      => count( $themes ),
            'skipped'     => $plugins_skipped + $themes_skipped,
        ] );
    }

    /**
     * @param list<array{name: string, version: string, active: bool}> $plugins
     * @param list<array{name: string, version: string, active: bool}> $themes
     */
    private function send_inventory( array $plugins, array $themes ): bool {
        if ( ! $this->client ) {
            return false;
        }
        $sensor_id = $this->get_reporting_sensor_id();
        $sent = $this->client->reportInventory( 'wordpress-plugin', $plugins, $sensor_id )
            && $this->client->reportInventory( 'wordpress-theme', $themes, $sensor_id );
        if ( $sent ) {
            return true;
        }
        $transport = $this->client->getTransport();
        $code = method_exists( $transport, 'getLastStatusCode' ) ? $transport->getLastStatusCode() : null;
        if ( $code === 403 && $this->using_socket ) {
            // Warden refuses while package listing is off on the server.
            $this->note_warden_gate( 'off' );
            return false;
        }
        if ( $code === 404 ) {
            // An older collector: try again tomorrow and note it once.
            set_transient( self::INVENTORY_RETRY_TRANSIENT, time(), DAY_IN_SECONDS );
            if ( $this->inventory_status()['status'] !== 'unsupported' && class_exists( 'Witen_Audit_Log' ) ) {
                Witen_Audit_Log::log( 'inventory_unsupported', 'The collector does not accept plugin and theme versions yet; retrying daily.' );
            }
            $this->update_inventory_status( [ 'status' => 'unsupported' ] );
            return false;
        }
        set_transient( self::INVENTORY_RETRY_TRANSIENT, time(), HOUR_IN_SECONDS );
        $this->update_inventory_status( [ 'status' => 'failed' ] );
        return false;
    }

    /**
     * Whether this server's Warden forwards package lists: 'on', 'off'
     * ([inventory] enabled = false), 'outdated' (before 0.1.35, which has no
     * forwarding routes), or 'unknown' when Warden cannot be asked.
     */
    private function warden_inventory_forwarding(): string {
        $transport = $this->client ? $this->client->getTransport() : null;
        if ( ! is_object( $transport ) || ! method_exists( $transport, 'capabilities' ) ) {
            return 'unknown';
        }
        $capabilities = $transport->capabilities();
        if ( ! is_array( $capabilities ) ) {
            return 'unknown';
        }
        if ( ! array_key_exists( 'inventory_forwarding', $capabilities ) ) {
            return 'outdated';
        }
        return $capabilities['inventory_forwarding'] === true ? 'on' : 'off';
    }

    /**
     * Records that Warden will not forward the lists and asks again
     * tomorrow. The audit log notes each change of reason once.
     */
    private function note_warden_gate( string $forwarding ): void {
        set_transient( self::INVENTORY_RETRY_TRANSIENT, time(), DAY_IN_SECONDS );
        $status = $forwarding === 'outdated' ? 'warden_outdated' : 'warden_off';
        if ( $this->inventory_status()['status'] !== $status && class_exists( 'Witen_Audit_Log' ) ) {
            Witen_Audit_Log::log( 'inventory_' . $status, $status === 'warden_outdated'
                ? 'Warden on this server is older than 0.1.35 and cannot forward plugin and theme versions; retrying daily.'
                : 'Package listing is turned off in Warden on this server; retrying daily.' );
        }
        $this->update_inventory_status( [ 'status' => $status ] );
    }

    /**
     * Installed plugins as slug, header version, and activation state.
     * Entries the collector would refuse (hostile or oversized headers) are
     * skipped and counted rather than sent or allowed to fail the report.
     *
     * @return array{0: list<array{name: string, version: string, active: bool}>, 1: int}
     */
    public function collect_plugin_inventory(): array {
        if ( ! function_exists( 'get_plugins' ) && defined( 'ABSPATH' ) && is_readable( ABSPATH . 'wp-admin/includes/plugin.php' ) ) {
            require_once ABSPATH . 'wp-admin/includes/plugin.php';
        }
        if ( ! function_exists( 'get_plugins' ) ) {
            return [ [], 0 ];
        }
        $installed = get_plugins();
        ksort( $installed, SORT_STRING );
        $items = [];
        foreach ( $installed as $file => $headers ) {
            $file = (string) $file;
            $slug = strpos( $file, '/' ) !== false ? dirname( $file ) : (string) preg_replace( '/\.php$/D', '', basename( $file ) );
            $version = is_array( $headers ) && is_string( $headers['Version'] ?? null ) ? trim( $headers['Version'] ) : '';
            $active = function_exists( 'is_plugin_active' ) && is_plugin_active( $file );
            $items[] = [ 'name' => $slug, 'version' => $version, 'active' => $active ];
        }
        return $this->bounded_inventory( $items );
    }

    /**
     * Installed themes as stylesheet slug, header version, and whether the
     * site uses it (the current theme and its parent).
     *
     * @return array{0: list<array{name: string, version: string, active: bool}>, 1: int}
     */
    public function collect_theme_inventory(): array {
        if ( ! function_exists( 'wp_get_themes' ) ) {
            return [ [], 0 ];
        }
        $current = function_exists( 'get_stylesheet' ) ? (string) get_stylesheet() : '';
        $parent  = function_exists( 'get_template' ) ? (string) get_template() : '';
        $installed = wp_get_themes();
        ksort( $installed, SORT_STRING );
        $items = [];
        foreach ( $installed as $slug => $theme ) {
            $slug = (string) $slug;
            $version = is_object( $theme ) && method_exists( $theme, 'get' ) ? $theme->get( 'Version' ) : '';
            $items[] = [
                'name'    => $slug,
                'version' => is_string( $version ) ? trim( $version ) : '',
                'active'  => $slug !== '' && ( $slug === $current || $slug === $parent ),
            ];
        }
        return $this->bounded_inventory( $items );
    }

    /**
     * Keeps entries the SDK accepts, the first of any duplicate slug (an
     * active entry wins), and at most the SDK's per-kind limit.
     *
     * @param list<array{name: string, version: string, active: bool}> $items
     * @return array{0: list<array{name: string, version: string, active: bool}>, 1: int}
     */
    private function bounded_inventory( array $items ): array {
        $kept = [];
        $skipped = 0;
        foreach ( $items as $item ) {
            if ( \Witen\Client::inventoryBody( 'wordpress-plugin', [ $item ], null, null ) === null ) {
                $skipped++;
                continue;
            }
            if ( isset( $kept[ $item['name'] ] ) ) {
                if ( $item['active'] && ! $kept[ $item['name'] ]['active'] ) {
                    $kept[ $item['name'] ] = $item;
                }
                $skipped++;
                continue;
            }
            $kept[ $item['name'] ] = $item;
        }
        $limit = \Witen\Client::INVENTORY_LIMITS['wordpress-plugin'];
        $kept = array_values( $kept );
        if ( count( $kept ) > $limit ) {
            $skipped += count( $kept ) - $limit;
            $kept = array_slice( $kept, 0, $limit );
        }
        // Keep the report under the collector's body cap: drop the tail
        // rather than fail every attempt on a site with huge headers.
        $sensor_id = $this->get_reporting_sensor_id();
        while ( $kept !== [] && \Witen\Client::inventoryBody( 'wordpress-plugin', $kept, $sensor_id, null ) === null ) {
            $drop = max( 1, intdiv( count( $kept ), 10 ) );
            $skipped += $drop;
            $kept = array_slice( $kept, 0, count( $kept ) - $drop );
        }
        return [ $kept, $skipped ];
    }

    // ----------------------------------------------------------------
    // IP Resolution
    // ----------------------------------------------------------------

    /**
     * Fetch Cloudflare IP ranges from the official endpoint.
     *
     * @return array<int, string> Fresh CIDRs, or the built-in fallback.
     */
    private function fetch_cloudflare_ranges( bool $refresh = false ) {
        // Hardcoded fallback — used on first run or when the API is unreachable.
        $fallback = [
            '173.245.48.0/20',  '103.21.244.0/22',  '103.22.200.0/22',
            '103.31.4.0/22',    '141.101.64.0/18',  '108.162.192.0/18',
            '190.93.240.0/20',  '188.114.96.0/20',  '197.234.240.0/22',
            '198.41.128.0/17',  '162.158.0.0/15',   '104.16.0.0/13',
            '104.24.0.0/14',    '172.64.0.0/13',    '131.0.72.0/22',
            '2400:cb00::/32',  '2606:4700::/32',  '2803:f800::/32',
            '2405:b500::/32',  '2405:8100::/32',  '2a06:98c0::/29',
            '2c0f:f248::/32',
        ];

        if ( ! $refresh || ! function_exists( 'wp_remote_get' ) ) {
            return $fallback;
        }

        // phpcs:ignore PluginCheck.CodeAnalysis.Offloading.OffloadedContent -- Documented security-service CIDR data, not executable or presentation content.
        $v4 = wp_remote_get( 'https://www.cloudflare.com/ips-v4/', [
            'timeout' => 5,
            'headers' => [ 'Accept' => 'text/plain' ],
        ] );

        // phpcs:ignore PluginCheck.CodeAnalysis.Offloading.OffloadedContent -- Documented security-service CIDR data, not executable or presentation content.
        $v6 = wp_remote_get( 'https://www.cloudflare.com/ips-v6/', [
            'timeout' => 5,
            'headers' => [ 'Accept' => 'text/plain' ],
        ] );

        $v4_ranges = [];
        $v6_ranges = [];
        if ( ! is_wp_error( $v4 ) && wp_remote_retrieve_response_code( $v4 ) === 200 ) {
            $v4_ranges = ( new Witen_Network_Address() )->parse_cidr_lines( wp_remote_retrieve_body( $v4 ) );
        }
        if ( ! is_wp_error( $v6 ) && wp_remote_retrieve_response_code( $v6 ) === 200 ) {
            $v6_ranges = ( new Witen_Network_Address() )->parse_cidr_lines( wp_remote_retrieve_body( $v6 ) );
        }
        // A partial endpoint outage must not remove trust for the other IP
        // family and cause proxy addresses to be treated as visitor addresses.
        return array_merge(
            $v4_ranges ?: array_values( array_filter( $fallback, static fn ( $cidr ) => strpos( $cidr, ':' ) === false ) ),
            $v6_ranges ?: array_values( array_filter( $fallback, static fn ( $cidr ) => strpos( $cidr, ':' ) !== false ) )
        );
    }

    /**
     * Whether an address may be banned, receipted, or sent in an enforcement request. The current
     * request's address follows the resolver; any other address (an admin action, a replayed
     * event) only needs to lie outside every CDN edge range and trusted proxy.
     */
    private function is_enforceable_target( string $ip ): bool {
        $result = $this->client_ip_result();
        if ( $ip === $result->ip ) {
            return $result->isEnforceable();
        }
        $policy = Witen_Client_Ip_Resolver::policy();
        return \Witen\Security\NetworkAddress::canonical( $ip ) !== null && $policy->providerOf( $ip ) === null && ! $policy->trusts( $ip );
    }

    /**
     * @param mixed $ip
     * @return bool
     */
    private function is_localhost( $ip ) {
        return is_string( $ip ) && \Witen\Security\NetworkAddress::isLocalMachine( $ip );
    }

    /**
     * The address this request is attributed to. It may be a CDN edge when no visitor could be
     * resolved; check client_ip_enforceable() before any ban, lockout, or enforcement request.
     *
     * @return string
     */
    public function get_client_ip() {
        return $this->client_ip_result()->ip ?? '0.0.0.0';
    }

    /** Resolve the current request with the SDK trusted-proxy model. Never trusts headers from arbitrary senders. */
    public function client_ip_result(): \Witen\Security\ClientIpResult {
        return ( new Witen_Client_Ip_Resolver() )->resolve( Witen_Client_Ip_Resolver::request_server() );
    }

    /**
     * Whether bans, lockouts, decision receipts, and Warden enforcement requests may target this
     * request's address. False for CDN edges (including edge-compute egress), trusted proxies,
     * unresolved chains, and visitor-settable headers. The request itself may still be denied.
     */
    public function client_ip_enforceable(): bool {
        return $this->client_ip_result()->isEnforceable();
    }

    /**
     * Report provider client-IP and spoof-watch headers sent by a peer that is not a proxy.
     *
     * Called once per request from the init hook. The event names the headers only; their
     * values are attacker-controlled and are never sent.
     */
    public function report_header_spoof(): void {
        $result = $this->client_ip_result();
        if ( $result->headerSpoof === [] || $result->ip === null ) {
            return;
        }
        $this->buffer_event( [
            'ip'       => $result->ip,
            'category' => 'header_spoof',
            'source'   => 'wordpress-plugin',
            'header_spoof' => $result->headerSpoof,
        ] );
    }

    // ----------------------------------------------------------------
    // Blocklist Sync
    // ----------------------------------------------------------------

    /**
     * @param array<string,array{interval:int,display:string}> $schedules
     * @return array<string,array{interval:int,display:string}>
     */
    public function add_background_schedule( array $schedules ): array {
        $schedules[ self::BACKGROUND_SCHEDULE ] = [
            'interval' => self::BACKGROUND_INTERVAL,
            'display'  => 'Every five minutes (Witen)',
        ];
        return $schedules;
    }

    public function ensure_background_schedule(): void {
        $schedule_version = (string) get_option( 'witen_background_schedule_version', '' );
        if ( $schedule_version !== self::BACKGROUND_SCHEDULE_VERSION ) {
            Witen_Scheduler::unschedule( self::BACKGROUND_HOOK, 'witen' );
            update_option( 'witen_background_schedule_version', self::BACKGROUND_SCHEDULE_VERSION, false );
        }
        if ( Witen_Scheduler::has_action_scheduler() ) {
            if ( ! as_has_scheduled_action( self::BACKGROUND_HOOK ) ) {
                as_schedule_recurring_action(
                    time() + self::BACKGROUND_INTERVAL,
                    self::BACKGROUND_INTERVAL,
                    self::BACKGROUND_HOOK,
                    [],
                    'witen'
                );
            }
            return;
        }
        if ( ! function_exists( 'wp_next_scheduled' ) || ! function_exists( 'wp_schedule_event' ) ) {
            return;
        }
        if ( ! wp_next_scheduled( self::BACKGROUND_HOOK ) ) {
            wp_schedule_event(
                time() + self::BACKGROUND_INTERVAL,
                self::BACKGROUND_SCHEDULE,
                self::BACKGROUND_HOOK
            );
        }
    }

    public function run_background_maintenance(): void {
        update_option( self::BACKGROUND_HEARTBEAT, time(), false );
        delete_option( 'witen_background_stalled' );
        delete_option( 'witen_background_repair_attempt' );
        $notice = get_transient( 'witen_admin_notice' );
        if ( is_array( $notice ) && strpos( (string) ( $notice[1] ?? '' ), 'Witen background maintenance is delayed.' ) === 0 ) {
            delete_transient( 'witen_admin_notice' );
        }
        if ( class_exists( 'Witen_Audit_Log' ) ) {
            Witen_Audit_Log::prune();
        }
        $this->exchange_pending_enrollment();
        // Keeps the .htaccess blocklist block in its current form and place: a block written
        // by an earlier version is replaced here, without waiting for the next blocklist sync.
        $this->refresh_htaccess_enforcement();
        // Offline installations must not contact the hosted service before
        // the administrator supplies a credential or configures local Warden.
        if ( $this->api_key === '' && ! $this->using_socket ) { return; }
        // The only place the Collector's hostname is resolved; requests read the saved answer.
        $this->refresh_collector_addresses();
        $this->sync_warden_unbans();
        if ( get_transient( 'witen_cf_ranges' ) === false ) {
            set_transient( 'witen_cf_ranges', $this->fetch_cloudflare_ranges( true ), DAY_IN_SECONDS );
        }
        $this->refresh_features_if_due();
        $this->refresh_network_stats();
        $this->maybe_report_versions();
        $this->maybe_report_inventory();
        $this->maybe_report_heartbeat();
        $this->maybe_sync_bot_catalog();
		$this->maybe_sync_tor_exit_nodes();
		$this->maybe_sync_malware_catalog();
		$this->maybe_sync_profile_selection();
		$this->maybe_sync_managed_allowlist();
        $this->maybe_sync_blocklist();
        $this->refresh_spam_blocklist();
		if ( $this->can_use_htaccess_backups() && ! $this->using_socket ) {
			( new Witen_Htaccess_Backups( $this->collector_url, $this->api_key ) )->run();
		}
        $this->flush_events();
		$this->flush_decision_receipts();
    }

    private function maybe_report_heartbeat(): void {
        if ( ! $this->client || $this->using_socket || $this->collector_url === '' || $this->api_key === '' || get_transient( 'witen_reporter_heartbeat' ) ) {
            return;
        }
        $body = wp_json_encode( [ 'source' => $this->get_source_info(), 'events' => [] ] );
        if ( $body === false ) {
            return;
        }
        $response = wp_remote_post(
            rtrim( $this->collector_url, '/' ) . '/api/v1/events',
            [
                'timeout'     => 5,
                'redirection' => 0,
                'headers'     => [
                    'Authorization' => 'Bearer ' . $this->api_key,
                    'Content-Type'  => 'application/json',
                ],
                'body'        => $body,
            ]
        );
        if ( ! is_wp_error( $response )
            && (int) wp_remote_retrieve_response_code( $response ) >= 200
            && (int) wp_remote_retrieve_response_code( $response ) < 300
        ) {
            set_transient( 'witen_reporter_heartbeat', time(), 15 * MINUTE_IN_SECONDS );
        }
    }

    private function get_reporting_sensor_id(): string {
        $enrolled = trim( (string) get_option( Witen_Sensor_Enrollment::SENSOR_ID_OPTION, '' ) );
        if ( $enrolled !== '' ) {
            return $enrolled;
        }
        if ( $this->api_key !== '' && strpos( $this->api_key, 'wts-' ) === 0 ) {
            $enrolled = $this->default_site_id();
            update_option( Witen_Sensor_Enrollment::SENSOR_ID_OPTION, $enrolled, false );
            return $enrolled;
        }
        return $this->site_id;
    }

    private function exchange_pending_enrollment(): void {
        if ( $this->using_socket || $this->collector_url === '' || $this->api_key !== '' ) {
            return;
        }
        try {
            $credential = Witen_Sensor_Enrollment::exchange_pending(
                $this->collector_url,
                $this->site_id
            );
            if ( $credential !== '' ) {
                $this->api_key = $credential;
                $this->build_client();
            }
        } catch ( Throwable $error ) {
            update_option( 'witen_enrollment_last_failure', time(), false );
            set_transient( 'witen_admin_notice', [
                'error',
                'Witen enrollment could not be completed by background maintenance. Verify the collector URL and enrollment token.',
            ], 5 * MINUTE_IN_SECONDS );
            if ( class_exists( 'Witen_Audit_Log' ) ) {
                Witen_Audit_Log::log( 'sensor_enrollment_failed', 'Background sensor enrollment failed' );
            }
        }
    }

    /** Repair a missing/stalled schedule without doing collector I/O inline. */
    public function check_background_health(): void {
        $now = time();
        $last_check = (int) get_transient( 'witen_background_health_check' );
        if ( $last_check > 0 && ( $now - $last_check ) < MINUTE_IN_SECONDS ) {
            return;
        }
        set_transient( 'witen_background_health_check', $now, 2 * MINUTE_IN_SECONDS );
        $this->ensure_background_schedule();

        $heartbeat = (int) get_option( self::BACKGROUND_HEARTBEAT, 0 );
        if ( $heartbeat === 0 ) {
            // Allow a newly installed schedule enough time for its first run.
            update_option( self::BACKGROUND_HEARTBEAT, $now, false );
            return;
        }
        if ( ( $now - $heartbeat ) <= self::BACKGROUND_STALE_SEC ) {
            delete_option( 'witen_background_stalled' );
            delete_option( 'witen_background_repair_attempt' );
            return;
        }

        $attempt = get_option( 'witen_background_repair_attempt', [] );
        $attempted_at = is_array( $attempt ) ? (int) ( $attempt['at'] ?? 0 ) : 0;
        $attempted_heartbeat = is_array( $attempt ) ? (int) ( $attempt['heartbeat'] ?? 0 ) : 0;

        if ( $attempted_at === 0 || $attempted_heartbeat !== $heartbeat ) {
            update_option( 'witen_background_repair_attempt', [
                'at'        => $now,
                'heartbeat' => $heartbeat,
            ], false );
            if ( function_exists( 'spawn_cron' ) ) {
                spawn_cron( $now );
            }
            return;
        }

        if ( ( $now - $attempted_at ) < self::BACKGROUND_REPAIR_GRACE_SEC ) {
            return;
        }

        update_option( 'witen_background_stalled', $now, false );
        $responsibility = $this->using_socket
            ? 'Event delivery and decision receipts through the Warden socket are delayed. WordPress-layer policy remains active and controlled in this dashboard.'
            : 'Event delivery, decision receipts, and threat-intelligence refresh are delayed.';
        set_transient( 'witen_admin_notice', [
            'error',
            'Witen background maintenance is delayed. ' . $responsibility . ' The schedule was repaired and WordPress cron was prompted; verify WP-Cron or Action Scheduler if this notice returns.',
        ], 5 * MINUTE_IN_SECONDS );
    }

    /** Refresh authoritative Tor exit-node context without treating Tor as hostile reputation. */
    public function maybe_sync_tor_exit_nodes(): bool {
        if ( $this->using_socket || $this->collector_url === '' || $this->api_key === '' ) {
            return false;
        }
        $last_sync = (int) get_option( self::OPTION_PREFIX . 'tor_exit_last_sync', 0 );
        if ( $last_sync > 0 && time() - $last_sync < self::TOR_CATALOG_SYNC_INTERVAL ) {
            return false;
        }
        $response = wp_remote_get( rtrim( $this->collector_url, '/' ) . '/api/v1/bad-ips/outbound?category=tor&limit=10000', [
            'timeout' => 15,
            'redirection' => 0,
            'headers' => [ 'Authorization' => 'Bearer ' . $this->api_key, 'Accept' => 'application/json' ],
        ] );
        if ( is_wp_error( $response ) || (int) wp_remote_retrieve_response_code( $response ) !== 200 ) {
            return false;
        }
        $payload = json_decode( (string) wp_remote_retrieve_body( $response ), true );
        if ( ! is_array( $payload ) || ! is_array( $payload['ips'] ?? null ) ) {
            return false;
        }
        $next = [];
        foreach ( $payload['ips'] as $ip ) {
            if ( is_string( $ip ) && filter_var( $ip, FILTER_VALIDATE_IP ) ) {
                $next[ $ip ] = true;
            }
        }
        if ( empty( $next ) ) {
            return false;
        }
        $this->tor_exit_ips = $next;
        update_option( self::OPTION_PREFIX . 'tor_exit_ips', $next, false );
        update_option( self::OPTION_PREFIX . 'tor_exit_last_sync', time(), false );
        return true;
    }

    /**
     * @return void
     */
    public function maybe_sync_blocklist() {
        $now = time();
        if ( $now - $this->last_sync < $this->sync_interval ) {
            return;
        }
        $last_failure = (int) get_option( 'witen_sync_last_failure', 0 );
        if ( $last_failure > 0 && ( $now - $last_failure ) < 5 * MINUTE_IN_SECONDS ) {
            return;
        }

        $lock_key = self::OPTION_PREFIX . 'sync_lock';
        if ( get_transient( $lock_key ) ) {
            return;
        }
        set_transient( $lock_key, 1, 30 );

        $body = $this->fetch_blocklist();
        if ( $body === false || $body === '' ) {
            $error = $this->client !== null ? (string) ( $this->client->getLastError() ?? '' ) : '';
            update_option( self::BLOCKLIST_SYNC_STATUS_OPTION, [
                'status'       => 'failed',
                'attempted_at' => $now,
                'error'        => sanitize_text_field( $error !== '' ? $error : 'Empty blocklist response' ),
            ], false );
            $this->log_sync_failure();
            return;
        }

        $state = new Witen_Blocklist_State();
        $incoming = $state->parse( $body );
        if ( empty( $incoming ) ) {
            update_option( self::BLOCKLIST_SYNC_STATUS_OPTION, [
                'status'       => 'failed',
                'attempted_at' => $now,
                'error'        => 'Collector response contained no valid IP entries',
            ], false );
            $this->log_sync_failure();
            return;
        }
		// The feed was fetched over the network; take in what administrators saved meanwhile.
		$this->save_lists( true );
		$effective_allowlist = $this->allowlist_for_ips( array_keys( $incoming ) );
		// An address the owner unblocked here stays out, however often the feed lists it.
		$result = $state->reconcile(
            $this->bad_ips,
			$effective_allowlist + $this->unblocked_here,
            $incoming,
            $now,
            self::HOT_BLOCKLIST_SIZE
        );
        $this->bad_ips = $result['blocklist'];
        if ( ! empty( $this->logger ) ) {
            foreach ( $result['removed'] as $ip ) {
                $this->logger->info( 'IP removed from blocklist (delisted by collector)', [ 'ip' => $ip ] );
            }
        }

        $this->last_sync = $now;
        update_option( self::BLOCKLIST_SYNC_STATUS_OPTION, [
            'status'              => 'success',
            'attempted_at'        => $now,
            'received'            => count( $incoming ),
            'installed'           => count( $this->bad_ips ),
			'allowlist_exclusions' => count( array_intersect_key( $incoming, $effective_allowlist ) ),
			'unblocked_here'       => count( array_intersect_key( $incoming, $this->unblocked_here ) ),
        ], false );
        delete_option( 'witen_sync_last_failure' );
        $this->save_state();

		if ( ! $this->using_socket ) {
			$this->write_htaccess_rules();
		}
    }

    public function maybe_sync_bot_catalog(): bool {
        if ( $this->using_socket || $this->collector_url === '' || ! function_exists( 'wp_remote_get' ) ) {
            return false;
        }
        $last_fetch = (int) get_option( Witen_Bots::OPTION_LAST_FETCH, 0 );
        if ( $last_fetch > 0 && ( time() - $last_fetch ) < self::BOT_CATALOG_SYNC_INTERVAL ) {
            return true;
        }
        $lock = self::OPTION_PREFIX . 'bot_catalog_sync_lock';
        if ( get_transient( $lock ) ) {
            return false;
        }
        set_transient( $lock, 1, 60 );
        $metadata = Witen_Bots::get_catalog_metadata();
        $headers = [ 'Accept' => 'application/json' ];
        if ( $this->api_key !== '' ) {
            $headers['Authorization'] = 'Bearer ' . $this->api_key;
        }
        if ( ! empty( $metadata['dataset_version'] ) ) {
            $headers['If-None-Match'] = '"' . $metadata['dataset_version'] . '"';
        }
        $response = wp_remote_get( $this->collector_url . '/api/v1/bot-data', [
            'timeout'             => 15,
            'redirection'         => 0,
            'limit_response_size' => 10 * 1024 * 1024,
            'headers'             => $headers,
        ] );
        delete_transient( $lock );
        if ( is_wp_error( $response ) ) {
            return false;
        }
        $status = (int) wp_remote_retrieve_response_code( $response );
        if ( $status === 304 ) {
            update_option( Witen_Bots::OPTION_LAST_FETCH, time(), false );
            return true;
        }
        if ( $status !== 200 ) {
            return false;
        }
        $body = wp_remote_retrieve_body( $response );
        if ( ! is_string( $body ) || $body === '' || strlen( $body ) >= 10 * 1024 * 1024 ) {
            return false;
        }
        $payload = json_decode( $body, true, 32 );
        return is_array( $payload ) && Witen_Bots::install_catalog( $payload );
    }

    public function maybe_sync_malware_catalog(): bool {
        if ( $this->using_socket || $this->collector_url === '' || $this->api_key === '' ) {
            return false;
        }
        $last_fetch = (int) get_option( Witen_Malware_Catalog::LAST_FETCH_OPTION, 0 );
        $interval = $this->is_pro() ? HOUR_IN_SECONDS : DAY_IN_SECONDS;
        if ( $last_fetch > 0 && ( time() - $last_fetch ) < $interval ) {
            return true;
        }
        return Witen_Malware_Catalog::sync(
            $this->collector_url,
            $this->api_key,
            __DIR__ . '/malware-catalog-public-key.txt'
        );
    }

    /**
     * @return string|false
     */
    private function fetch_blocklist() {
        if ( $this->client === null || $this->collector_url === '' ) {
            return false;
        }

		if ( $this->using_socket ) {
			return $this->client->fetchBlocklist();
		}

		$profile = (string) get_option( self::OPTION_PREFIX . 'blocklist_profile', 'wordpress' );
		$allowed = [ 'wordpress', 'ssh', 'global', 'correlated' ];
		if ( ! in_array( $profile, $allowed, true ) || ! $this->can_use_blocklist_profile( $profile ) ) { $profile = 'wordpress'; }
		$strictness = (string) get_option( self::OPTION_PREFIX . 'blocklist_strictness', 'balanced' );
		if ( ! in_array( $strictness, [ 'conservative', 'balanced', 'broad', 'aggressive' ], true ) ) { $strictness = 'balanced'; }
		$response = wp_remote_get( $this->collector_url . '/api/v1/blocklist-profiles/' . rawurlencode( $profile ) . '?limit=' . self::HOT_BLOCKLIST_SIZE . '&strictness=' . rawurlencode( $strictness ), [
			'timeout'=>15, 'redirection'=>0, 'limit_response_size'=>2*1024*1024,
			'headers'=>[ 'Authorization'=>'Bearer '.$this->api_key, 'Accept'=>'application/json' ],
		] );
		if ( is_wp_error( $response ) || (int) wp_remote_retrieve_response_code( $response ) !== 200 ) { return false; }
		$data=json_decode((string)wp_remote_retrieve_body($response),true,32);
		if(!is_array($data)||($data['schema']??'')!=='witen.blocklist-profile/v1'||!is_array($data['ips']??null)){return false;}
		update_option(self::OPTION_PREFIX.'blocklist_profile_status',[ 'profile'=>$profile,'strictness'=>$strictness,'min_score'=>(float)($data['strictness']['min_score']??0),'version'=>sanitize_text_field((string)($data['version']??'')),'generated_at'=>sanitize_text_field((string)($data['generated_at']??'')),'count'=>count($data['ips']) ],false);
		return implode("\n",array_map('strval',$data['ips']));
    }

	public function maybe_sync_profile_selection(): bool {
		if($this->using_socket||$this->collector_url===''||$this->api_key===''){return false;}
		$sensor_id=$this->get_reporting_sensor_id();
		$response=wp_remote_get($this->collector_url.'/api/v1/blocklist-profile-selections/'.rawurlencode($sensor_id),[ 'timeout'=>10,'redirection'=>0,'headers'=>[ 'Authorization'=>'Bearer '.$this->api_key,'Accept'=>'application/json' ] ]);
		if(is_wp_error($response)||(int)wp_remote_retrieve_response_code($response)!==200){return false;}
		$data=json_decode((string)wp_remote_retrieve_body($response),true,16);
		$profile=is_array($data)?(string)($data['profile']??''):'';
		$updated_at=is_array($data)&&is_numeric($data['updated_at']??null)?(int)$data['updated_at']:-1;
		if(!is_array($data)||($data['schema']??'')!=='witen.blocklist-profile/v1'||$updated_at<0||!in_array($profile,[ 'wordpress','ssh','global','correlated' ],true)||!$this->can_use_blocklist_profile($profile)){return false;}
		$stored_profile=get_option(self::OPTION_PREFIX.'blocklist_profile',null);
		$local_updated_at=(int)get_option(self::BLOCKLIST_PROFILE_UPDATED_OPTION,0);
		// updated_at=0 means the collector has no explicit selection and is
		// returning its implicit default. It must never erase a local choice.
		if(($updated_at===0&&$stored_profile!==null)||$updated_at<=$local_updated_at){return true;}
		update_option(self::OPTION_PREFIX.'blocklist_profile',$profile,false);
		update_option(self::BLOCKLIST_PROFILE_UPDATED_OPTION,$updated_at,false);
		return true;
	}

	/** Synchronize the account-wide allowlist without modifying local entries. */
	public function maybe_sync_managed_allowlist(): bool {
		if ( $this->using_socket || $this->collector_url === '' || $this->api_key === '' || ! function_exists( 'wp_remote_get' ) ) {
			return false;
		}
		$response = wp_remote_get( $this->collector_url . '/api/v1/customer/allowlist', [
			'timeout' => 10,
			'redirection' => 0,
			'limit_response_size' => 128 * 1024,
			'headers' => [ 'Authorization' => 'Bearer ' . $this->api_key, 'Accept' => 'application/json' ],
		] );
		if ( is_wp_error( $response ) || (int) wp_remote_retrieve_response_code( $response ) !== 200 ) {
			return false;
		}
		$data = json_decode( (string) wp_remote_retrieve_body( $response ), true, 16 );
		if ( ! is_array( $data ) || ! is_array( $data['entries'] ?? null ) || count( $data['entries'] ) > 256 ) {
			return false;
		}
		$next = [];
		foreach ( $data['entries'] as $entry ) {
			if ( ! is_array( $entry ) ) {
				return false;
			}
			$cidr = trim( (string) ( $entry['cidr'] ?? '' ) );
			if ( ! self::valid_ip_or_cidr( $cidr ) || isset( $next[ $cidr ] ) ) {
				return false;
			}
			$next[ $cidr ] = substr( sanitize_text_field( (string) ( $entry['label'] ?? '' ) ), 0, 200 );
		}
		$this->managed_allowlist = $next;
		update_option( self::OPTION_PREFIX . 'managed_allowlist', $next, false );
		$this->save_lists( true );
		$this->bad_ips = array_diff_key( $this->bad_ips, $this->allowlist_for_ips( array_keys( $this->bad_ips ) ) );
		$this->save_state();
		$this->refresh_htaccess_enforcement();
		return true;
	}

	public function update_blocklist_profile_selection(string $profile): bool {
		if(!in_array($profile,[ 'wordpress','ssh','global','correlated' ],true)||!$this->can_use_blocklist_profile($profile)||$this->collector_url===''||$this->api_key===''){return false;}
		$body = wp_json_encode( [ 'profile' => $profile ] );
		if ( $body === false ) { return false; }
		$response=wp_remote_request($this->collector_url.'/api/v1/blocklist-profile-selections/'.rawurlencode($this->get_reporting_sensor_id()),[ 'method'=>'PUT','timeout'=>10,'redirection'=>0,'headers'=>[ 'Authorization'=>'Bearer '.$this->api_key,'Accept'=>'application/json','Content-Type'=>'application/json' ],'body'=>$body ]);
		if(is_wp_error($response)||(int)wp_remote_retrieve_response_code($response)!==200){return false;}
		$data=json_decode((string)wp_remote_retrieve_body($response),true,16);
		$updated_at=is_array($data)&&is_numeric($data['updated_at']??null)?max(1,(int)$data['updated_at']):time();
		$this->store_local_blocklist_profile_selection($profile,$updated_at);
		return true;
	}

	public function store_local_blocklist_profile_selection(string $profile, ?int $updated_at=null): bool {
		if(!in_array($profile,[ 'wordpress','ssh','global','correlated' ],true)||!$this->can_use_blocklist_profile($profile)){return false;}
		update_option(self::OPTION_PREFIX.'blocklist_profile',$profile,false);
		update_option(self::BLOCKLIST_PROFILE_UPDATED_OPTION,max(1,$updated_at??time()),false);
		return true;
	}

    private function log_sync_failure(): void {
        if ( class_exists( 'Witen_Audit_Log' ) ) {
            Witen_Audit_Log::log( 'blocklist_sync_failed', 'Blocklist sync failed — collector unreachable' );
        }
        $last_failure = (int) get_option( 'witen_sync_last_failure', 0 );
        $now = time();
        update_option( 'witen_sync_last_failure', $now, false );
        if ( $last_failure > 0 && ( $now - $last_failure ) > HOUR_IN_SECONDS ) {
            set_transient( 'witen_admin_notice', [
                'error',
                'Witen Blocker: Unable to sync blocklist for over an hour. Check your collector URL and sensor enrollment.',
            ], 60 );
        }
    }

    // ----------------------------------------------------------------
    // Blocking
    // ----------------------------------------------------------------

    /**
     * @return void
     */
    public function block_bad_ips() {
        $ip = $this->get_client_ip();
        if ( $this->is_localhost( $ip ) ) {
            return;
        }
		if ( $this->is_collector_ip_protected( $ip ) ) {
			return;
		}
        if ( $this->is_allowlisted( $ip ) ) {
            return;
        }

        if ( (bool) get_option( self::USER_AGENT_MISSING_OPTION, false ) && self::user_agent_is_missing() ) {
            $this->do_block( $ip, 'user_agent_missing' );
        }

        // Enforce bot policy only after both UA and collector-managed network
        // identity match. A spoofed bot UA cannot invoke an allow/block policy.
        $verified_bot = $this->get_verified_bot( $ip );
        if ( $verified_bot !== null ) {
            if ( Witen_Bots::is_bot_blocked( $verified_bot ) ) {
                $this->do_block( $ip, 'user_bot_block' );
            }
            if ( Witen_Bots::is_bot_allowed( $verified_bot ) ) {
                return;
            }
        }

        // Address lists never match a CDN edge, a trusted proxy, or an unresolved request:
        // an edge address in a ban list would deny every visitor routed through it.
        if ( ! $this->client_ip_enforceable() ) {
            return;
        }
        if ( isset( $this->tor_exit_ips[ $ip ] ) && get_option( self::OPTION_PREFIX . 'tor_exit_policy', 'allow' ) === 'block' ) {
            $this->do_block( $ip, 'tor_exit_policy' );
        }
        // Check local bans (wordpress-side jailer).
        // Before refusing, see whether the server's operator unbanned this address in Warden.
        // Only a request that is about to be refused pays for this, at most once per interval.
        if ( $this->is_locally_banned( $ip ) && ! ( $this->using_socket && $this->sync_warden_unbans() > 0 && ! $this->is_locally_banned( $ip ) ) ) {
            $this->do_block( $ip, 'local_ban' );
        }
        // Check global blocklist.
        if ( isset( $this->manual_blocks[ $ip ] ) ) {
            $this->do_block( $ip, 'manual_block' );
        }
        if ( isset( $this->bad_ips[ $ip ] ) ) {
            $this->do_block( $ip, 'blocklist_match' );
        }
    }

    /** Treat an absent, empty, whitespace-only, or conventional log placeholder UA as missing. */
    public static function user_agent_is_missing(): bool {
        $user_agent = trim( self::server_text( 'HTTP_USER_AGENT' ) );
        return $user_agent === '' || $user_agent === '-';
    }

    private function get_verified_bot( string $ip ): ?string {
        $ua       = self::server_text( 'HTTP_USER_AGENT' );
        $bot_name = Witen_Bots::identify_bot_from_ua( $ua );
        if ( $bot_name === null ) {
            return null;
        }
        $bots = Witen_Bots::get_all_bots();
        $info = $bots[ $bot_name ] ?? null;
        if ( $info === null ) {
            return null;
        }
        // Check IPv4 and IPv6 network ranges.
        $v4 = Witen_Bots::ip_in_cidr_list( $ip, $info['ipv4'] ?? [] );
        $v6 = Witen_Bots::ip_in_cidr_list( $ip, $info['ipv6'] ?? [] );
        return ( $v4 || $v6 ) ? $bot_name : null;
    }

    /**
     * @return void
     */
    private function do_block( string $ip, string $reason ) {
        if ( $this->is_localhost( $ip ) ) {
            return;
        }
		if ( $this->is_collector_ip_protected( $ip ) ) {
			return;
		}
        $this->deny_request( $ip, $reason );
    }

    /** Reject this request without installing an IP ban or resolving a host. */
    private function deny_request( string $ip, string $reason ): void {
        status_header( 403 );
        $this->log_block( $ip, $reason );
        wp_die( 'Access denied', 'Blocked', [ 'response' => 403 ] );
    }

    /**
     * Stop page-template traversal before WordPress can include a local file.
     * @param mixed $wp
     */
    public function maybe_block_template_traversal( $wp = null ): void {
        $page_name = is_object( $wp ) && isset( $wp->query_vars ) && is_array( $wp->query_vars )
            ? ( $wp->query_vars['pagename'] ?? '' )
            : get_query_var( 'pagename', '' );
        if ( Witen_Request_Classifier::is_template_traversal( $page_name ) ) {
            $ip = $this->get_client_ip();
            if ( ! $this->is_localhost( $ip ) ) {
                $this->deny_request( $ip, Witen_Request_Classifier::TEMPLATE_TRAVERSAL_REASON );
            }
        }
    }

    /**
     * Reject avatar URL injection before a comment can be stored or rendered.
     * @param array<string,mixed> $comment_data
     * @return array<string,mixed>
     */
    public function maybe_block_comment_avatar_injection( array $comment_data ): array {
        if ( Witen_Request_Classifier::is_comment_avatar_injection( $comment_data['comment_author'] ?? '' ) ) {
            $ip = $this->get_client_ip();
            if ( ! $this->is_localhost( $ip ) ) {
                $this->deny_request( $ip, Witen_Request_Classifier::COMMENT_AVATAR_INJECTION_REASON );
            }
        }
        return $comment_data;
    }

    /**
     * REST inserts comments directly and bypasses preprocess_comment.
     * @param array<string,mixed>|WP_Error $prepared_comment
     * @return array<string,mixed>|WP_Error
     */
    public function maybe_block_rest_comment_avatar_injection( $prepared_comment ) {
        if ( is_array( $prepared_comment )
            && Witen_Request_Classifier::is_comment_avatar_injection( $prepared_comment['comment_author'] ?? '' )
        ) {
            $ip = $this->get_client_ip();
            if ( ! $this->is_localhost( $ip ) ) {
                $this->log_block( $ip, Witen_Request_Classifier::COMMENT_AVATAR_INJECTION_REASON );
                return new WP_Error( 'witen_comment_avatar_injection', __( 'Access denied.', 'witen-blocker' ), [ 'status' => 403 ] );
            }
        }
        return $prepared_comment;
    }

    /**
     * Name the refused WordPress 7.1.5 attack a comment body carries, if any.
     * @param mixed $content
     */
    private function comment_content_injection_reason( $content, bool $slashed ): ?string {
        if ( ! is_string( $content ) ) {
            return null;
        }
        if ( $slashed ) {
            $content = wp_unslash( $content );
        }
        // Shortcode escapes are a content rule in Witen_Spam: those comments go
        // to Spam, where a real one can be restored. A Template Part block with
        // a steering key has no legitimate use and attacks whoever opens the
        // editor, so it is refused.
        if ( Witen_Request_Classifier::has_unsafe_template_part( $content ) ) {
            return Witen_Request_Classifier::TEMPLATE_PART_KEY_REASON;
        }
        return null;
    }

    /**
     * Refuse comment bodies that attack WordPress before 7.1.5. The comment
     * form and XML-RPC pass slashed data through preprocess_comment.
     * @param array<string,mixed> $comment_data
     * @return array<string,mixed>
     */
    public function maybe_block_comment_content_injection( array $comment_data ): array {
        $reason = $this->comment_content_injection_reason( $comment_data['comment_content'] ?? '', true );
        if ( $reason !== null ) {
            $ip = $this->get_client_ip();
            if ( ! $this->is_localhost( $ip ) ) {
                $this->deny_request( $ip, $reason );
            }
        }
        return $comment_data;
    }

    /**
     * REST passes unslashed data and bypasses preprocess_comment.
     * @param array<string,mixed>|WP_Error $prepared_comment
     * @return array<string,mixed>|WP_Error
     */
    public function maybe_block_rest_comment_content_injection( $prepared_comment ) {
        if ( ! is_array( $prepared_comment ) ) {
            return $prepared_comment;
        }
        $reason = $this->comment_content_injection_reason( $prepared_comment['comment_content'] ?? '', false );
        if ( $reason !== null ) {
            $ip = $this->get_client_ip();
            if ( ! $this->is_localhost( $ip ) ) {
                $this->log_block( $ip, $reason );
                return new WP_Error( 'witen_comment_content_injection', __( 'Access denied.', 'witen-blocker' ), [ 'status' => 403 ] );
            }
        }
        return $prepared_comment;
    }

    /**
     * Refuse to save a post, page, template, or pattern whose Template Part
     * block would steer the block editor's requests. Every save path (editor,
     * REST, XML-RPC, import) passes slashed data through wp_insert_post_data.
     * @param mixed $data
     * @return mixed
     */
    public function maybe_block_post_template_part_injection( $data ) {
        if ( is_array( $data ) && isset( $data['post_content'] ) && is_string( $data['post_content'] )
            && Witen_Request_Classifier::has_unsafe_template_part( wp_unslash( $data['post_content'] ) )
        ) {
            $ip = $this->get_client_ip();
            if ( ! $this->is_localhost( $ip ) ) {
                $this->deny_request( $ip, Witen_Request_Classifier::TEMPLATE_PART_KEY_REASON );
            }
        }
        return $data;
    }

    /**
     * Process one pingback per XML-RPC request, as WordPress 7.1.5 does.
     * Earlier versions let one system.multicall request carry any number of
     * pingbacks, each one an outbound fetch and database work.
     * @param mixed $methods
     * @return mixed
     */
    public function limit_pingbacks_per_request( $methods ) {
        if ( ! is_array( $methods ) || ! isset( $methods['pingback.ping'] ) ) {
            return $methods;
        }
        $wrapper = [ $this, 'pingback_once_per_request' ];
        if ( $methods['pingback.ping'] !== $wrapper ) {
            $this->pingback_handler = $methods['pingback.ping'];
            $methods['pingback.ping'] = $wrapper;
        }
        return $methods;
    }

    /**
     * @param mixed $args
     * @return mixed
     */
    public function pingback_once_per_request( $args ) {
        $this->pingbacks_this_request++;
        if ( $this->pingbacks_this_request > 1 ) {
            if ( $this->pingbacks_this_request === 2 ) {
                $ip = $this->get_client_ip();
                if ( ! $this->is_localhost( $ip ) ) {
                    $this->record_pingback_limit( $ip );
                }
            }
            return new IXR_Error( 49, 'Only one pingback can be processed per request.' );
        }
        $handler = $this->pingback_handler;
        // IXR's own convention: "this:name" is a method on the XML-RPC server.
        if ( is_string( $handler ) && strpos( $handler, 'this:' ) === 0 ) {
            $server = $GLOBALS['wp_xmlrpc_server'] ?? null;
            $method = substr( $handler, 5 );
            if ( is_object( $server ) && is_callable( [ $server, $method ] ) ) {
                return $server->$method( $args );
            }
        } elseif ( is_callable( $handler ) ) {
            return call_user_func( $handler, $args );
        }
        return new IXR_Error( -32601, 'server error. requested method pingback.ping does not exist.' );
    }

    private function record_pingback_limit( string $ip ): void {
        Witen_Audit_Log::log( 'xmlrpc_pingback_limited', 'Additional pingbacks in one XML-RPC request were refused.', [
            'ip' => $ip,
        ] );
        $this->buffer_event( [
            'source' => 'wordpress-plugin',
            // An earlier XML-RPC method can already have used the request's event ID.
            'event_id' => $this->generate_uuid_v7(),
            'category' => 'http_xmlrpc',
            'ip' => $ip,
            'request_uri' => self::server_text( 'REQUEST_URI', '/xmlrpc.php' ),
            'classifier_hits' => self::request_classifier_hits( Witen_Request_Classifier::PINGBACK_MULTICALL_REASON ),
        ] );
    }

    /**
     * Evidence attached to a block event for a known WordPress exploit. The
     * WordPress 7.1.5 fixes had no CVE identifiers when they shipped, so those
     * name the fixed release instead.
     * @return list<array{classifier:string,confidence:float,attributes:array<string,string>}>
     */
    private static function request_classifier_hits( string $reason ): array {
        $evidence = [
            Witen_Request_Classifier::TEMPLATE_TRAVERSAL_REASON => [
                'wordpress_template_traversal', [ 'cve' => 'CVE-2026-87902', 'signal' => 'template_path_traversal_attempt' ],
            ],
            Witen_Request_Classifier::COMMENT_AVATAR_INJECTION_REASON => [
                'wordpress_comment_avatar_injection', [ 'cve' => 'CVE-2026-3844', 'signal' => 'comment_author_avatar_url_injection' ],
            ],
            Witen_Request_Classifier::TEMPLATE_PART_KEY_REASON => [
                'wordpress_template_part_key', [ 'fixed_in' => 'WordPress 7.1.5', 'signal' => 'template_part_entity_key_injection' ],
            ],
            Witen_Request_Classifier::PINGBACK_MULTICALL_REASON => [
                'wordpress_pingback_multicall', [ 'fixed_in' => 'WordPress 7.1.5', 'signal' => 'batched_pingback_requests' ],
            ],
        ];
        if ( ! isset( $evidence[ $reason ] ) ) {
            return [];
        }
        return [ [
            'classifier' => $evidence[ $reason ][0],
            'confidence' => 1.0,
            'attributes' => $evidence[ $reason ][1],
        ] ];
    }

    /**
     * Block a narrow, known exploit route before WordPress dispatches REST.
     * @return void
     */
    public function maybe_block_request_attack() {
        if ( $this->is_localhost( $this->get_client_ip() ) ) {
            return;
        }
        $method = self::server_text( 'REQUEST_METHOD', 'GET' );
        $uri = self::server_text( 'REQUEST_URI', '/' );
        if ( Witen_Request_Classifier::is_batch_endpoint_exploit( $method, $uri, is_user_logged_in() ) ) {
            $this->do_block( $this->get_client_ip(), Witen_Request_Classifier::BATCH_EXPLOIT_REASON );
        }
        $mismatch = Witen_Request_Classifier::application_context_mismatch( $method, $uri, is_user_logged_in() );
        if ( $mismatch !== null ) {
            $this->buffer_event( [
                'source'         => 'wordpress-plugin',
                'category'       => Witen_Event_Categories::context_mismatch( $mismatch ),
                'ip'             => $this->get_client_ip(),
                'request_uri'    => $uri,
                'request_method' => $method,
                'user_agent'     => self::server_text( 'HTTP_USER_AGENT' ),
            ] );
        }
        $enumeration = Witen_Request_Classifier::identity_enumeration_kind( $method, $uri, is_user_logged_in() );
        if ( $enumeration !== null ) {
            $this->buffer_event( [
                'source'       => 'wordpress-plugin',
                'category'     => 'http_wordpress_identity_enumeration',
                'ip'           => $this->get_client_ip(),
                'request_uri'  => $uri,
                'request_method' => $method,
                'user_agent'   => self::server_text( 'HTTP_USER_AGENT' ),
            ] );
        }
    }

    /**
     * @return void
     */
    private function log_block( string $ip, string $reason ) {
        $now = time();
        $this->blocks_total++;
        $this->last_block_time = $now;

        $date_key = gmdate( 'Y-m-d', $now );
        if ( ! isset( $this->blocks_by_date[ $date_key ] ) ) {
            $this->blocks_by_date[ $date_key ] = 0;
        }
        $this->blocks_by_date[ $date_key ]++;
        // One key per day would otherwise be kept, and loaded on every request, forever.
        $this->blocks_by_date = self::newest_days( $this->blocks_by_date, self::DAILY_COUNT_DAYS );

        Witen_Audit_Log::log( 'ip_blocked', "IP {$ip} blocked: {$reason}", [
            'severity' => 'warning',
            'ip'       => $ip,
            'reason'   => $reason,
        ] );

        // Keep recent blocks log.
		array_unshift( $this->recent_blocks, [
			'ip'        => $ip,
			'timestamp' => $now,
			'reason'    => $reason,
			'source'    => self::block_source_label( $reason ),
			'method'    => isset( $_SERVER['REQUEST_METHOD'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) : 'GET',
			'uri'       => isset( $_SERVER['REQUEST_URI'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '/',
			'ua'        => isset( $_SERVER['HTTP_USER_AGENT'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) ) : '',
		] );
        if ( count( $this->recent_blocks ) > self::MAX_RECENT_BLOCKS ) {
            array_pop( $this->recent_blocks );
        }

        // Buffer a block event for telemetry.
        // $_SERVER fields passed here are telemetry data only; the collector
        // strips Authorization, Cookie, and other sensitive headers server-side
        // before persisting events.
        $this->buffer_event( [
            'source'     => 'wordpress-plugin',
            'category'   => 'http_blocked',
            'ip'         => $ip,
            'user_agent' => self::server_text( 'HTTP_USER_AGENT' ),
            'request_uri' => self::server_text( 'REQUEST_URI', '/' ),
            'block_reason' => $reason,
            'status_code' => 403,
            'outcome' => \Witen\ReportedOutcome::denied( 'wordpress' ),
            'classifier_hits' => self::request_classifier_hits( $reason ),
        ] );
		$this->queue_decision_receipt( $ip, $reason, $now );

        $this->save_state();
    }

    // ----------------------------------------------------------------
    // Local Jail (WordPress-side login failure rate limiting)
    // ----------------------------------------------------------------

    /**
     * What failures and lockouts for $ip are counted against: the address for IPv4, its /64
     * network for IPv6. See Witen_Network_Address::lockout_key().
     */
    private function lockout_key( string $ip ): string {
        return Witen_Network_Address::lockout_key( $ip ) ?? $ip;
    }

    /**
     * Whether a lockout covers $ip. An IPv6 lockout covers the whole /64, so this server's
     * own addresses are excluded here as well as by every caller: a neighbour in the same
     * /64 must never be able to lock the site out of itself. Allowlisted addresses are let
     * through before this is asked (see block_bad_ips()).
     *
     * Reads stored state, which a sync with Warden in the same request can change.
     *
     * @phpstan-impure
     */
    private function is_locally_banned( string $ip ): bool {
        if ( $this->is_localhost( $ip ) ) {
            return false;
        }
        $bans = get_transient( self::TRANSIENT_LOCAL_BANS );
        if ( ! is_array( $bans ) ) {
            return false;
        }
        $defense = new Witen_Login_Defense();
        $now = time();
        $is_banned = false;
        $changed = false;
        // The exact address is also checked: lockouts stored before IPv6 was counted by /64.
        foreach ( array_unique( [ $this->lockout_key( $ip ), $ip ] ) as $key ) {
            [ $bans, $key_banned, $key_changed ] = $defense->check_ban( $bans, $key, $now );
            $is_banned = $is_banned || $key_banned;
            $changed = $changed || $key_changed;
        }
        if ( $changed ) {
            $this->store_local_bans( $defense->prune_bans( $bans, $now ), $now );
        }
        return $is_banned;
    }

    /**
     * Sign-in lockouts that have not expired yet. An IPv4 lockout is keyed by the address, an
     * IPv6 lockout by its /64 network (for example 2001:db8:1:2::/64).
     *
     * @return array<string, int> Address or /64 network => Unix time the lockout ends.
     */
    public function get_local_bans(): array {
        $bans = get_transient( self::TRANSIENT_LOCAL_BANS );
        if ( ! is_array( $bans ) ) {
            return [];
        }
        $now = time();
        $active = [];
        foreach ( $bans as $ip => $until ) {
            if ( is_string( $ip ) && is_numeric( $until ) && (int) $until > $now ) {
                $active[ $ip ] = (int) $until;
            }
        }
        return $active;
    }

    /**
     * When the lockout covering one address ends, or null when it is not locked out. Looks
     * under the address's lockout key (its /64 for IPv6) and under the address itself, where
     * lockouts stored before IPv6 was counted by /64 are kept.
     */
    public function local_ban_until( string $ip ): ?int {
        $bans  = $this->get_local_bans();
        $until = null;
        foreach ( array_unique( [ $this->lockout_key( $ip ), $ip ] ) as $key ) {
            if ( isset( $bans[ $key ] ) ) {
                $until = max( $until ?? 0, $bans[ $key ] );
            }
        }
        return $until;
    }

    /**
     * End the sign-in lockout covering one address early. For IPv6 that is the lockout of its
     * whole /64, since that is what was locked out. Returns false when it had none.
     */
    public function lift_local_ban( string $ip ): bool {
        $bans = get_transient( self::TRANSIENT_LOCAL_BANS );
        if ( ! is_array( $bans ) ) {
            return false;
        }
        $lifted = false;
        foreach ( array_unique( [ $this->lockout_key( $ip ), $ip ] ) as $key ) {
            if ( array_key_exists( $key, $bans ) ) {
                unset( $bans[ $key ] );
                $lifted = true;
            }
        }
        if ( ! $lifted ) {
            return false;
        }
        $this->store_local_bans( $bans, time() );
        return true;
    }

    /**
     * The sign-in lockout policy in force: failures allowed within the window, and how long
     * a lockout lasts after Warden's cap.
     *
     * @return array{max_failures: int, window_seconds: int, ban_seconds: int}
     */
    public function login_lockout_policy(): array {
        return [
            'max_failures'   => $this->get_login_max_failures(),
            'window_seconds' => $this->get_login_window_sec(),
            'ban_seconds'    => $this->get_effective_login_ban_sec(),
        ];
    }

    /**
     * Lock $ip out, for the sign-in lockout length or until $expires_at. IPv6 is locked out
     * by /64.
     *
     * $origin says why the site holds this lockout: BAN_ORIGIN_SITE when the site is the only
     * one enforcing it, BAN_ORIGIN_FALLBACK when it stands in for a request Warden has not
     * received yet. See record_ban_origin().
     *
     * @return void
     */
    private function apply_local_ban( string $ip, ?int $expires_at = null, string $origin = self::BAN_ORIGIN_SITE ) {
        if ( $this->is_localhost( $ip ) || ! $this->is_enforceable_target( $ip ) ) {
            return;
        }
		if ( $this->is_collector_ip_protected( $ip ) ) {
			return;
		}
        $bans = get_transient( self::TRANSIENT_LOCAL_BANS );
        if ( ! is_array( $bans ) ) {
            $bans = [];
        }
        $now = time();
        $defense = new Witen_Login_Defense();
        $key = $this->lockout_key( $ip );
        $bans = $expires_at === null
            ? $defense->apply_ban( $bans, $key, $now, $this->get_login_ban_sec() )
            : $defense->apply_ban_until( $bans, $key, $now, $expires_at );
        if ( ! isset( $bans[ $key ] ) ) {
            return; // An end time already past bans nothing.
        }
        $this->store_local_bans( $bans, $now );
        $this->record_ban_origin( $key, $origin, $now, $bans );
    }

    /** The site alone enforces this lockout: no Warden, or one that cannot enforce it. */
    const BAN_ORIGIN_SITE     = 'site';
    /** Held only until Warden receives the lockout request; handed over on delivery. */
    const BAN_ORIGIN_FALLBACK = 'fallback';
    /** When each running lockout began and why the site holds it: key => [ 'at' => int, 'why' => string ]. */
    const TRANSIENT_LOCAL_BAN_ORIGINS = 'witen_local_ban_origins';
    /** How often a site that is refusing a locked-out address asks Warden what was unbanned. */
    const WARDEN_UNBAN_SYNC_SEC = 45;
    const WARDEN_UNBAN_SYNC_TRANSIENT = 'witen_warden_unban_sync';
    /** Set for an hour when the connected Warden does not report unbans (before 0.1.48). */
    const WARDEN_UNBAN_UNSUPPORTED_TRANSIENT = 'witen_warden_unbans_unsupported';
    /** Most notices read from one answer; Warden sends at most 200. */
    const WARDEN_UNBAN_MAX = 500;

    /**
     * Running lockouts' start times and origins. Anything malformed is dropped.
     *
     * @return array<string, array{at: int, why: string}>
     */
    private function ban_origins(): array {
        $stored = get_transient( self::TRANSIENT_LOCAL_BAN_ORIGINS );
        $origins = [];
        foreach ( is_array( $stored ) ? $stored : [] as $key => $entry ) {
            if ( is_string( $key ) && is_array( $entry ) && is_int( $entry['at'] ?? null )
                && in_array( $entry['why'] ?? null, [ self::BAN_ORIGIN_SITE, self::BAN_ORIGIN_FALLBACK ], true ) ) {
                $origins[ $key ] = [ 'at' => $entry['at'], 'why' => $entry['why'] ];
            }
        }
        return $origins;
    }

    /**
     * Note when the lockout for $key began and why. The time moves forward on every renewal,
     * so an unban is never applied to a lockout decided after it. A lockout the site holds in
     * its own right is never relabelled as a stand-in: only a stand-in is handed to Warden.
     *
     * @param array<array-key,int> $bans The lockouts as just stored.
     */
    private function record_ban_origin( string $key, string $origin, int $now, array $bans ): void {
        $origins = array_intersect_key( $this->ban_origins(), $bans );
        if ( $origin === self::BAN_ORIGIN_FALLBACK && ( $origins[ $key ]['why'] ?? '' ) === self::BAN_ORIGIN_SITE ) {
            $origin = self::BAN_ORIGIN_SITE;
        }
        $origins[ $key ] = [ 'at' => $now, 'why' => $origin ];
        $longest = $bans === [] ? 0 : max( $bans ) - $now;
        set_transient( self::TRANSIENT_LOCAL_BAN_ORIGINS, $origins, max( MINUTE_IN_SECONDS, $longest ) );
    }

    /**
     * Ask Warden which addresses its operator unbanned, and lift this site's own lockout for
     * each. Warden is the authority for lockouts on a server it protects, but this site holds
     * one itself for a visitor behind a CDN or proxy, and while a lockout request has not
     * reached Warden. `warden unban` must end those as well.
     *
     * A lockout is lifted only when it began at or before the unban: a new run of failures
     * after the unban is a new lockout and stays. A lockout with no recorded start (made by an
     * earlier version) is lifted. For IPv6 the lockout of the address's /64 is lifted, since
     * that is what was locked out.
     *
     * At most one socket call per WARDEN_UNBAN_SYNC_SEC for the whole site, and none at all
     * for an hour after a Warden that does not report unbans (before 0.1.48) says so. Callers
     * are the refusal of a locked-out request and background maintenance, never an ordinary
     * request.
     *
     * @return int Lockouts lifted.
     */
    public function sync_warden_unbans(): int {
        if ( ! $this->using_socket || get_transient( self::WARDEN_UNBAN_UNSUPPORTED_TRANSIENT ) || get_transient( self::WARDEN_UNBAN_SYNC_TRANSIENT ) ) {
            return 0;
        }
        // Set before asking, so requests arriving meanwhile do not all ask too.
        set_transient( self::WARDEN_UNBAN_SYNC_TRANSIENT, time(), self::WARDEN_UNBAN_SYNC_SEC );
        $transport = $this->client ? $this->client->getTransport() : null;
        if ( ! is_object( $transport ) || ! method_exists( $transport, 'capabilities' ) ) {
            return 0;
        }
        $capabilities = $transport->capabilities();
        if ( ! is_array( $capabilities ) ) {
            return 0; // Warden could not be asked; try again after the interval.
        }
        if ( ! array_key_exists( 'recent_unbans', $capabilities ) || ! is_array( $capabilities['recent_unbans'] ) ) {
            set_transient( self::WARDEN_UNBAN_UNSUPPORTED_TRANSIENT, time(), HOUR_IN_SECONDS );
            return 0;
        }
        return $this->apply_warden_unbans( $capabilities['recent_unbans'] );
    }

    /** False once the connected Warden has shown that it does not report unbans (before 0.1.48). */
    public function warden_reports_unbans(): bool {
        return $this->using_socket && ! get_transient( self::WARDEN_UNBAN_UNSUPPORTED_TRANSIENT );
    }

    /**
     * Lift the lockouts that Warden's unban notices cover. Each notice must be a canonical
     * address with a time that is not in the future; anything else is ignored, so a damaged
     * or hostile answer can lift nothing it does not name exactly.
     *
     * @param array<mixed> $notices
     */
    private function apply_warden_unbans( array $notices ): int {
        $bans = get_transient( self::TRANSIENT_LOCAL_BANS );
        if ( ! is_array( $bans ) || $bans === [] ) {
            return 0;
        }
        $now = time();
        $origins = $this->ban_origins();
        $lifted = 0;
        foreach ( array_slice( $notices, 0, self::WARDEN_UNBAN_MAX ) as $notice ) {
            $ip = is_array( $notice ) && is_string( $notice['ip'] ?? null ) && strlen( $notice['ip'] ) <= 45 ? $notice['ip'] : '';
            $at = is_array( $notice ) && is_int( $notice['at'] ?? null ) ? $notice['at'] : 0;
            // The clocks are the same machine's; a minute allows for a second boundary, no more.
            if ( $ip === '' || Witen_Network_Address::canonical( $ip ) !== $ip || $at <= 0 || $at > $now + MINUTE_IN_SECONDS ) {
                continue;
            }
            foreach ( array_unique( [ $this->lockout_key( $ip ), $ip ] ) as $key ) {
                if ( ! array_key_exists( $key, $bans ) || ( $origins[ $key ]['at'] ?? 0 ) > $at ) {
                    continue;
                }
                unset( $bans[ $key ], $origins[ $key ] );
                $lifted++;
            }
        }
        if ( $lifted > 0 ) {
            $this->store_local_bans( $bans, $now );
            set_transient( self::TRANSIENT_LOCAL_BAN_ORIGINS, $origins, DAY_IN_SECONDS );
            Witen_Audit_Log::log( 'lockout_lifted_by_warden', 'Lifted ' . $lifted . ' site lockout' . ( $lifted === 1 ? '' : 's' ) . ' because the server operator unbanned the address in Warden' );
        }
        return $lifted;
    }

    /**
     * Hand a stand-in lockout over to Warden once Warden has the request: from then on the
     * firewall holds it, and `warden unban` alone ends it. A lockout the site holds in its
     * own right (a visitor behind a CDN, or a Warden that does not enforce the reason) stays.
     */
    private function release_fallback_ban( string $ip ): void {
        $key = $this->lockout_key( $ip );
        $origins = $this->ban_origins();
        if ( ( $origins[ $key ]['why'] ?? '' ) !== self::BAN_ORIGIN_FALLBACK ) {
            return;
        }
        $bans = get_transient( self::TRANSIENT_LOCAL_BANS );
        if ( is_array( $bans ) && array_key_exists( $key, $bans ) ) {
            unset( $bans[ $key ] );
            $this->store_local_bans( $bans, time() );
        }
        unset( $origins[ $key ] );
        set_transient( self::TRANSIENT_LOCAL_BAN_ORIGINS, $origins, DAY_IN_SECONDS );
    }

    /**
     * Keep the lockouts for as long as the longest one runs, so a lockout longer than a day
     * is not forgotten early and an empty list does not linger.
     *
     * @param array<array-key,int> $bans
     */
    private function store_local_bans( array $bans, int $now ): void {
        $longest = $bans === [] ? 0 : max( $bans ) - $now;
        set_transient( self::TRANSIENT_LOCAL_BANS, $bans, max( MINUTE_IN_SECONDS, $longest ) );
    }

    // ----------------------------------------------------------------
    // Fake Crawler Detection
    // ----------------------------------------------------------------

    /**
     * @return void
     */
    public function check_fake_crawler() {
        if ( ! class_exists( 'Witen_Bots' ) ) {
            return;
        }
        $ip   = $this->get_client_ip();
        if ( $this->is_localhost( $ip ) ) {
            return;
        }
        $ua   = self::server_text( 'HTTP_USER_AGENT' );
        $name = Witen_Bots::identify_bot_from_ua( $ua );
        if ( $name === null ) {
            return;
        }
        // Score the IP against the claimed bot's network ranges.
        $score = Witen_Bots::score_ip_for_bot( $ip, $name, $ua );
        $threshold = Witen_Bots::is_bot_authoritative( $name ) ? 0.50 : 0.40;
        if ( $score >= $threshold ) {
            return; // Likely legitimate.
        }
        // Low score: the IP is NOT in the bot's known range. Fake crawler.
        $this->buffer_event( [
            'source'     => 'wordpress-plugin',
            'category'   => 'http_fake_crawler',
            'ip'         => $ip,
            'user_agent' => $ua,
            'request_uri' => self::server_text( 'REQUEST_URI', '/' ),
        ] );
		if ( ! $this->is_allowlisted( $ip ) ) {
            $this->do_block( $ip, 'fake_crawler' );
        }
    }

    // ----------------------------------------------------------------
    // Event Hooks
    // ----------------------------------------------------------------

    /**
     * @return void
     * @param string $user_login
     * @param WP_User $user
     */
    public function on_login_success( $user_login, $user ) {
        $this->record_login_success( is_scalar( $user_login ) ? (string) $user_login : '' );
    }

    /**
     * Remember the address an administrator signed in from.
     *
     * @param mixed $user_login
     * @param mixed $user
     */
    public function remember_admin_sign_in( $user_login, $user = null ): void {
        if ( ! $user instanceof WP_User || ! user_can( $user, 'manage_options' ) ) {
            return;
        }
        $this->record_admin_sign_in_address( (int) $user->ID );
    }

    /**
     * The same for host-managed and passwordless logins that bypass wp_login.
     *
     * @param mixed $cookie
     * @param mixed $expire
     * @param mixed $expiration
     * @param mixed $user_id
     * @param mixed $scheme
     * @param mixed $token
     */
    public function remember_admin_cookie_sign_in( $cookie, $expire, $expiration, $user_id, $scheme, $token ): void {
        if ( $this->admin_sign_in_recorded || ! is_int( $user_id ) || $user_id <= 0 ) {
            return;
        }
        $user = get_userdata( $user_id );
        if ( ! $user instanceof WP_User || ! user_can( $user, 'manage_options' ) ) {
            return;
        }
        $this->record_admin_sign_in_address( $user_id );
    }

    private function record_admin_sign_in_address( int $user_id ): void {
        if ( $this->admin_sign_in_recorded ) {
            return;
        }
        $ip = self::canonical_ip( (string) $this->get_client_ip() );
        if ( $ip === null || $ip === '0.0.0.0' || $ip === '::' || $this->is_localhost( $ip ) ) {
            return;
        }
        $this->admin_sign_in_recorded = true;
        $sign_ins = $this->get_admin_sign_ins();
        $users    = [ max( 0, $user_id ) => time() ] + array_diff_key( $sign_ins[ $ip ] ?? [], [ max( 0, $user_id ) => 0 ] );
        arsort( $users );
        // Newest first; the sort is stable, so this sign-in leads others in the same second.
        $sign_ins = [ $ip => array_slice( $users, 0, self::ADMIN_SIGN_IN_USERS_MAX, true ) ] + array_diff_key( $sign_ins, [ $ip => 0 ] );
        uasort( $sign_ins, static fn ( array $a, array $b ): int => self::newest_time( $b ) <=> self::newest_time( $a ) );
        update_option( self::ADMIN_SIGN_INS_OPTION, array_slice( $sign_ins, 0, self::ADMIN_SIGN_INS_MAX, true ), false );
    }

    /**
     * Who signed in from where in the last 30 days: at most 20 addresses, newest first, each
     * with the administrators who signed in from it. User 0 is "unknown": an entry stored
     * before user IDs were recorded (address => time), which is read as such and rewritten in
     * the new shape by the next administrator sign-in.
     *
     * @return array<string,array<int,int>> Canonical address => user ID => Unix time of that user's newest sign-in.
     */
    public function get_admin_sign_ins(): array {
        $stored = get_option( self::ADMIN_SIGN_INS_OPTION, [] );
        if ( ! is_array( $stored ) ) {
            return [];
        }
        $now    = time();
        $cutoff = $now - self::ADMIN_SIGN_IN_DAYS * DAY_IN_SECONDS;
        $recent = [];
        foreach ( $stored as $ip => $entry ) {
            $canonical = is_string( $ip ) ? self::canonical_ip( $ip ) : null;
            if ( $canonical === null ) {
                continue;
            }
            foreach ( is_array( $entry ) ? $entry : [ 0 => $entry ] as $user_id => $seen ) {
                if ( ! is_int( $user_id ) || $user_id < 0 || ! is_numeric( $seen ) || (int) $seen < $cutoff || (int) $seen > $now ) {
                    continue;
                }
                $recent[ $canonical ][ $user_id ] = max( (int) $seen, $recent[ $canonical ][ $user_id ] ?? 0 );
            }
        }
        foreach ( $recent as $ip => $users ) {
            arsort( $users );
            $recent[ $ip ] = array_slice( $users, 0, self::ADMIN_SIGN_IN_USERS_MAX, true );
        }
        uasort( $recent, static fn ( array $a, array $b ): int => self::newest_time( $b ) <=> self::newest_time( $a ) );
        return array_slice( $recent, 0, self::ADMIN_SIGN_INS_MAX, true );
    }

    /**
     * The newest of a list of Unix times, or 0 for an empty list.
     *
     * @param array<int,int> $times
     */
    private static function newest_time( array $times ): int {
        return $times === [] ? 0 : max( $times );
    }

    /**
     * Addresses any administrator signed in from in the last 30 days, newest first, at most 20.
     *
     * @return array<string,int> Canonical address => Unix time of the newest sign-in.
     */
    public function get_admin_sign_in_addresses(): array {
        return array_map( static fn ( array $users ): int => self::newest_time( $users ), $this->get_admin_sign_ins() );
    }

    /**
     * When an administrator other than $user_id last signed in from an address, or null. Counts
     * entries with no recorded user, since nobody can say they were $user_id's own.
     */
    public function other_admin_sign_in_time( string $ip, int $user_id ): ?int {
        $target = self::canonical_ip( $ip );
        $others = $target === null ? [] : array_diff_key( $this->get_admin_sign_ins()[ $target ] ?? [], $user_id > 0 ? [ $user_id => 0 ] : [] );
        return $others === [] ? null : max( $others );
    }

    /**
     * One address in canonical text form, with IPv4-mapped IPv6 (::ffff:a.b.c.d) unwrapped to
     * IPv4, the form the request resolver reports. Null when it is not one valid address.
     */
    public static function canonical_ip( string $ip ): ?string {
        return \Witen\Security\NetworkAddress::canonical( trim( $ip ) );
    }

    /**
     * Why blocking an address could lock an administrator out: 'connection' when this request
     * comes from it, 'admin_sign_in' when an administrator recently signed in from it, or null.
     *
     * Connected tools pass no user: a tool hosted elsewhere connects from its own address and
     * must never be what locks any administrator out, so every remembered sign-in counts,
     * including those with no recorded user. The admin screens pass the acting user: only that
     * user's own sign-ins count, so an administrator can still block an address a hijacked
     * administrator account signed in from.
     */
    public function lockout_risk( string $ip, ?int $acting_user_id = null ): ?string {
        $target = self::canonical_ip( $ip );
        if ( $target === null ) {
            return null;
        }
        if ( $target === self::canonical_ip( (string) $this->get_client_ip() ) ) {
            return 'connection';
        }
        $users = $this->get_admin_sign_ins()[ $target ] ?? [];
        if ( $acting_user_id === null ) {
            return $users !== [] ? 'admin_sign_in' : null;
        }
        return $acting_user_id > 0 && isset( $users[ $acting_user_id ] ) ? 'admin_sign_in' : null;
    }

    /**
     * Write a block, unblock, or allowlist change to the audit log with who made it and the
     * address it targets.
     *
     * @param array<string,mixed> $details
     */
    public function audit_address_change( string $type, string $message, string $ip, string $via, array $details = [] ): void {
        $details['target_ip'] = $ip;
        $details['via']       = $via;
        $login                = function_exists( 'wp_get_current_user' ) ? wp_get_current_user()->user_login : '';
        if ( is_string( $login ) && $login !== '' ) {
            $details['username'] = $login;
        }
        Witen_Audit_Log::log( $type, $message, $details );
    }

    /**
     * Capture host-managed and passwordless logins that bypass wp_login.
     * @param string $cookie
     * @param int $expire
     * @param int $expiration
     * @param int $user_id
     * @param string $scheme
     * @param string $token
     */
    public function on_logged_in_cookie( $cookie, $expire, $expiration, $user_id, $scheme, $token ): void {
        if ( $this->login_success_recorded || ! is_int( $user_id ) || $user_id <= 0 ) {
            return;
        }
        $user = get_userdata( (int) $user_id );
        if ( ! $user || ! isset( $user->user_login ) || ! is_scalar( $user->user_login ) ) {
            return;
        }
        $this->record_login_success( (string) $user->user_login );
    }

    private function record_login_success( string $user_login ): void {
        if ( $this->login_success_recorded ) {
            return;
        }
        $user_login = trim( $user_login );
        if ( $user_login === '' ) {
            return;
        }
        $this->login_success_recorded = true;
        $ip = $this->get_client_ip();
        if ( $this->is_localhost( $ip ) ) {
            return;
        }
        $this->clear_account_login_failures( $ip, \Witen\Security\LoginThrottle::accountTag( $user_login ) );
        $this->buffer_event( [
            'source'       => 'wordpress-plugin',
            'category'     => 'http_wordpress_login_success',
            'ip'           => $ip,
            'username'     => $user_login,
            'status_code'  => 200,
            'request_uri'  => self::server_text( 'REQUEST_URI', '/wp-login.php' ),
        ] );
		$this->urgent_flush_pending = true;

        Witen_Audit_Log::log( 'login_success', "User {$user_login} logged in successfully", [
            'username' => $user_login,
        ] );
    }

    /**
     * @return void
     * @param string $username
     * @param WP_Error|null $error WordPress authentication result, when supplied.
     */
    public function on_login_failed( $username, $error = null ) {
		// Already counted from the application-password hook for this same attempt.
		if ( $this->skip_next_login_failed ) {
			$this->skip_next_login_failed = false;
			return;
		}
		// A verified password awaiting a factor is an incomplete sign-in,
		// not a failure. Never exempt bad credentials or mixed error results.
		if ( $error instanceof WP_Error && $error->get_error_codes() === [ 'witen_2fa_required' ] ) {
			$this->record_login_factor_pending( is_scalar( $username ) ? (string) $username : '' );
			return;
		}
        $ip = $this->get_client_ip();
        if ( $this->is_localhost( $ip ) ) {
            return;
        }
		$submitted = is_scalar( $username ) ? (string) $username : '';
		$user_exists = function_exists( 'username_exists' ) && username_exists( $submitted ) !== false;
		// Failures are always counted and reported; only a resolved visitor can be banned. Each one
		// names the account it guessed, so another account's sign-in cannot clear it.
		$failure_count = $this->record_login_failure( $ip, \Witen\Security\LoginThrottle::accountTag( self::login_account_name( $submitted ) ) );
		$slow_count = $this->slow_failure_count;
		$slow_limit = $this->get_login_slow_max_failures();
		$enforceable = $this->is_enforceable_target( $ip );
		// Two rules, one lockout path. The long window wins when both fire: its lockout is longer.
		$rule = '';
		if ( $enforceable && $slow_limit > 0 && $slow_count >= $slow_limit ) {
			$rule = self::LOCKOUT_RULE_SUSTAINED;
		} elseif ( $enforceable && $failure_count >= $this->get_login_max_failures() ) {
			$rule = self::LOCKOUT_RULE_BURST;
		}
		$at_limit = $rule !== '';
		$ban_sec = $rule === self::LOCKOUT_RULE_SUSTAINED ? $this->get_login_slow_ban_sec() : $this->get_login_ban_sec();
		// An allowlisted address is never locked out, so never ask Warden to firewall it.
		$enforcement_request = $at_limit && $this->using_socket && ! $this->is_allowlisted( $ip ) ? [
			'action'       => 'block',
			'reason'       => 'wordpress_login_threshold',
			'duration_sec' => $ban_sec,
			'confidence'   => 1.0,
		] : null;
		$attributes = [ 'result' => 'failure', 'user_exists' => $user_exists ? 'true' : 'false' ];
		if ( $at_limit ) {
			$attributes['lockout_rule'] = $rule;
		}
        $this->buffer_event( [
            'source'       => 'wordpress-plugin',
            'category'     => 'http_wordpress_login_failed',
            'ip'           => $ip,
			'username'     => '',
            'status_code'  => 401,
            'request_uri'  => self::server_text( 'REQUEST_URI', '/wp-login.php' ),
			'classifier_hits' => [ [
				'classifier' => 'wordpress_authentication',
				'confidence' => 1.0,
				'attributes' => $attributes,
			] ],
			'enforcement_request' => $enforcement_request,
        ] );

        // The name is kept only when it is an account here. What people type into the
        // username field of a site they do not have an account on is often a password.
        Witen_Audit_Log::log( 'login_failed', $user_exists ? "Failed login attempt for {$submitted}" : 'Failed login attempt for a name that is not an account', [
            'username' => $user_exists ? $submitted : '',
        ] );

        // The site locks the address out itself unless Warden is known to do it. The request
        // above reaches Warden later, from the background flush, and its acknowledgement does
        // not say whether a firewall rule was made, so at this moment the only thing known is
        // what Warden's capabilities promise. When they promise nothing (no Warden, an older
        // one, one without a jailer, or one that cannot be asked) the site bans now. The cost
        // is an occasional double lockout, here and at the firewall; the alternative was no
        // lockout at all. A request Warden never receives is covered at flush time; see
        // enforce_undelivered_lockouts(). Behind a CDN or proxy the site bans as well, whatever
        // Warden promises; see request_came_through_proxy().
        if ( $at_limit && ( ! $this->warden_enforces_ban_reason( 'wordpress_login_threshold' ) || $this->request_came_through_proxy() ) ) {
            $this->apply_local_ban( $ip, $rule === self::LOCKOUT_RULE_SUSTAINED ? time() + $ban_sec : null );
        }
        // Said once, when the rule is first reached, with which rule it was.
        if ( $rule === self::LOCKOUT_RULE_SUSTAINED && $slow_count === $slow_limit ) {
            Witen_Audit_Log::log( 'login_lockout', sprintf( 'Locked out after %d failed sign-ins in %s: slow, repeated guessing', $slow_count, human_time_diff( 0, $this->get_login_slow_window_sec() ) ), [
                'severity' => 'warning', 'rule' => $rule, 'failures' => $slow_count, 'window_sec' => $this->get_login_slow_window_sec(), 'ban_sec' => $ban_sec,
            ] );
        } elseif ( $rule === self::LOCKOUT_RULE_BURST && $failure_count === $this->get_login_max_failures() ) {
            Witen_Audit_Log::log( 'login_lockout', sprintf( 'Locked out after %d failed sign-ins in %s', $failure_count, human_time_diff( 0, $this->get_login_window_sec() ) ), [
                'severity' => 'warning', 'rule' => $rule, 'failures' => $failure_count, 'window_sec' => $this->get_login_window_sec(), 'ban_sec' => $ban_sec,
            ] );
        }
    }

    /**
     * A failed application-password sign-in (REST and XML-RPC clients). WordPress reports
     * these on their own hook; when the same attempt also reaches wp_login_failed it is
     * counted here and skipped there, so each attempt counts once.
     *
     * @param mixed $error
     * @return void
     */
    public function on_application_password_failed( $error = null ) {
        $this->skip_next_login_failed = false;
        $name = self::server_text( 'PHP_AUTH_USER' );
        $this->on_login_failed( substr( $name, 0, 200 ), $error instanceof WP_Error ? $error : null );
        $this->skip_next_login_failed = true;
    }

    /** @var bool The attempt just counted from the application-password hook must not count again. */
    private $skip_next_login_failed = false;
    /** @var int Failures now in the long window for the address just recorded; 0 when nothing was recorded. */
    private $slow_failure_count = 0;

    /**
     * Audit a correct password still waiting for its second factor. It is neither a failure nor a
     * completed sign-in: it is never reported, never counted, and never clears the failure window
     * or a ban, so one valid password cannot reset the count between guesses.
     */
    private function record_login_factor_pending( string $username ): void {
        Witen_Audit_Log::log( \Witen\Security\LoginThrottle::FACTOR_PENDING, "Correct password for {$username}; waiting for the two-factor code", [
            'username' => $username,
        ] );
    }

    /**
     * The account a submitted login names: the canonical user_login when it matches an existing
     * user by login or email, so failures and the matching success carry the same account tag.
     * Unknown names are kept as submitted; they can only be cleared by a success with that name.
     */
    private static function login_account_name( string $submitted ): string {
        $name = trim( $submitted );
        // user_login is at most 60 characters and user_email 100; longer input cannot match.
        if ( $name === '' || strlen( $name ) > 255 || ! function_exists( 'get_user_by' ) ) {
            return $name;
        }
        $user = get_user_by( 'login', $name );
        if ( ! is_object( $user ) && str_contains( $name, '@' ) ) {
            $user = get_user_by( 'email', $name );
        }
        if ( is_object( $user ) && isset( $user->user_login ) && is_string( $user->user_login ) && trim( $user->user_login ) !== '' ) {
            return $user->user_login;
        }
        return $name;
    }

    /**
     * Count one failure against $ip, tagged with the guessed account, and return the failures
     * now in the window. When another request holds the window lock, nothing is recorded and
     * the count is 0: contention is not evidence against this visitor, so it can never ban.
     * A parallel attack costs at most a few uncounted guesses; the requests that do take the
     * lock still count, and still reach the limit.
     */
    private function record_login_failure( string $ip, ?string $account_tag ): int {
        $key = $this->lockout_key( $ip );
        $this->slow_failure_count = 0;
        $count = $this->with_login_window_lock( function () use ( $key, $account_tag ): int {
            $this->slow_failure_count = $this->record_slow_login_failure( $key, $account_tag );
            $failures = get_transient( self::TRANSIENT_LOGIN_WINDOW );
            if ( ! is_array( $failures ) ) {
                $failures = [];
            }
            $window = $this->get_login_window_sec();
            // Every write drops what has expired for every address and holds the window to
            // a fixed size. The limit itself is always countable.
            [ $failures, $count ] = ( new Witen_Login_Defense() )->record_failure(
                $failures,
                $key,
                time(),
                $window,
                $account_tag,
                max( $this->get_login_max_failures(), Witen_Login_Defense::MAX_ENTRIES_PER_KEY )
            );
            // Nothing in the window outlives it, so the stored row does not either.
            set_transient( self::TRANSIENT_LOGIN_WINDOW, $failures, max( MINUTE_IN_SECONDS, $window ) );
            return $count;
        } );
        return $count ?? 0;
    }

    /**
     * Count one failure in the long window and return the failures now in it for $key. Called
     * with the window lock held, so it shares the short window's rule: under contention nothing
     * is recorded. One stored row, written only when a sign-in fails; every write drops what
     * has expired and holds the row to LOGIN_SLOW_MAX_KEYS addresses of at most limit + 1 each.
     */
    private function record_slow_login_failure( string $key, ?string $account_tag ): int {
        $limit = $this->get_login_slow_max_failures();
        if ( $limit === 0 ) {
            return 0;
        }
        $window = $this->get_login_slow_window_sec();
        $failures = get_transient( self::TRANSIENT_LOGIN_SLOW_WINDOW );
        [ $failures, $count ] = ( new Witen_Login_Defense() )->record_failure(
            is_array( $failures ) ? $failures : [],
            $key,
            time(),
            $window,
            $account_tag,
            // One past the limit, so the count moves on from the limit and the lockout is
            // announced once, not on every failure after it.
            $limit + 1,
            self::LOGIN_SLOW_MAX_KEYS
        );
        set_transient( self::TRANSIENT_LOGIN_SLOW_WINDOW, $failures, $window );
        return $count;
    }

    /**
     * Clear only the signing-in account's failures for $ip. Failures against other accounts stay,
     * and a sign-in never lifts a local ban: bans expire on their own, which is stricter than the
     * SDK rule of lifting only when the remaining failures are below the limit. If the lock is
     * unavailable, nothing is cleared.
     */
    private function clear_account_login_failures( string $ip, ?string $account_tag ): void {
        // Most sign-ins follow no failure; skip the lock writes when there is nothing to clear.
        $key = $this->lockout_key( $ip );
        $held = static function ( string $store ) use ( $key ): bool {
            $stored = get_transient( $store );
            return is_array( $stored ) && array_key_exists( $key, $stored );
        };
        if ( ! $held( self::TRANSIENT_LOGIN_WINDOW ) && ! $held( self::TRANSIENT_LOGIN_SLOW_WINDOW ) ) {
            return;
        }
        // Both windows under one lock, by the same rule. A sign-in takes back only the failures
        // made against its own account: a person who mistyped and then got in stops counting
        // against a shared office address, and an attacker who holds one account cannot wipe
        // the guesses made against the others.
        $this->with_login_window_lock( function () use ( $key, $account_tag ): int {
            $remaining = 0;
            foreach ( [
                self::TRANSIENT_LOGIN_WINDOW      => max( MINUTE_IN_SECONDS, $this->get_login_window_sec() ),
                self::TRANSIENT_LOGIN_SLOW_WINDOW => $this->get_login_slow_window_sec(),
            ] as $store => $window ) {
                $failures = get_transient( $store );
                if ( ! is_array( $failures ) || ! array_key_exists( $key, $failures ) ) {
                    continue;
                }
                $length = $store === self::TRANSIENT_LOGIN_WINDOW ? $this->get_login_window_sec() : $window;
                [ $cleared, $left ] = ( new Witen_Login_Defense() )->clear_account_failures( $failures, $key, $account_tag, time(), $length );
                if ( $cleared !== $failures ) {
                    set_transient( $store, $cleared, $window );
                }
                $remaining += $left;
            }
            return $remaining;
        } );
    }

    /** How long a request waits for the failure-window lock before giving up, in seconds. */
    const LOGIN_WINDOW_LOCK_WAIT_SEC = 1;

    /**
     * Serialize the failure window's transient read-modify-write with a database named lock.
     * Returns null, without running $update, when another request still holds the lock.
     *
     * add_option() is not a mutex: after a cached miss WordPress runs INSERT ... ON DUPLICATE
     * KEY UPDATE, so two requests could both believe they held the old option lock. GET_LOCK
     * is atomic, and the database releases it when the connection ends, so a crashed worker
     * leaves nothing stale. A database without named locks answers NULL; the update then runs
     * unlocked, which can lose a concurrent count but never invents one.
     *
     * @param callable():int $update
     */
    private function with_login_window_lock( callable $update ): ?int {
        global $wpdb;
        $lock = 'witen_login_window_' . substr( hash( 'sha256', ( defined( 'DB_NAME' ) ? DB_NAME : '' ) . ':' . $wpdb->prefix ), 0, 32 );
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- connection-scoped mutex for the sign-in failure window.
        $held = $wpdb->get_var( $wpdb->prepare( 'SELECT GET_LOCK(%s, %d)', $lock, self::LOGIN_WINDOW_LOCK_WAIT_SEC ) );
        if ( $held !== null && (string) $held !== '1' ) {
            return null;
        }

        try {
            return $update();
        } finally {
            if ( $held !== null ) {
                // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- release this connection's failure-window lock.
                $wpdb->get_var( $wpdb->prepare( 'SELECT RELEASE_LOCK(%s)', $lock ) );
            }
        }
    }

    /**
     * @return void
     * @param string $method
     */
    public function on_xmlrpc_call( $method ) {
        $this->buffer_event( [
            'source'     => 'wordpress-plugin',
            'category'   => 'http_xmlrpc',
            'ip'         => $this->get_client_ip(),
            'request_uri' => self::server_text( 'REQUEST_URI', '/xmlrpc.php' ),
        ] );
        // Not written to the activity log: one row per call, and nothing an owner acts on.
    }

    /**
     * @return void
     * @param int $comment_id
     * @param int|string $approved
     * @param array<string,mixed> $commentdata
     */
    public function on_comment_post( $comment_id, $approved, $commentdata ) {
        // The spam hook records our own detections once, after insertion. A
        // judgment made only by a local content rule is not reported at all.
        if ( $approved === 'spam' && ( Witen_Spam::get_reasons() !== [] || Witen_Spam::is_judged( (int) $comment_id, $commentdata ) ) ) {
            return;
        }
        $category = ( $approved === 'spam' ) ? 'http_comment_spam' : 'http_comment';
        $this->buffer_event( [
            'source'   => 'wordpress-plugin',
            'category' => $category,
            'ip'       => $this->get_client_ip(),
            // The commenter's name is not reported: it identifies a person, not an attack.
            'username' => '',
        ] );
        // Not written to the activity log: WordPress keeps every comment, with its author.
    }

    /**
     * @return void
     * @param int $user_id
     */
    public function on_user_register( $user_id ) {
        $this->buffer_event( [
            'source'   => 'wordpress-plugin',
            'category' => 'http_user_registered',
            'ip'       => $this->get_client_ip(),
        ] );

        Witen_Audit_Log::log( 'user_registered', "New user registered (ID: {$user_id})", [
            'user_id' => $user_id,
        ] );
    }

    /**
     * @return void
     */
    public function on_404_probe() {
        if ( ! is_404() ) {
            return;
        }
        $uri = self::server_text( 'REQUEST_URI', '/' );
        $category = Witen_Request_Classifier::not_found_probe_category( $uri );
        if ( $category === null ) {
            return;
        }
        $ip = $this->get_client_ip();
        $immediate = in_array( $category, [ 'http_git_access', 'http_webshell_probe' ], true );
        // Signed-in users, browser subresource loads, this site's own page
        // scripts, and requests another site caused are reported below but
        // never counted and never banned.
        $may_lock_out = Witen_Request_Classifier::probe_may_count_toward_lockout(
            $uri,
            self::server_text( 'HTTP_SEC_FETCH_DEST' ),
            self::server_text( 'HTTP_SEC_FETCH_SITE' ),
            function_exists( 'is_user_logged_in' ) && is_user_logged_in()
        );
        $lockout = $may_lock_out && ! $this->is_localhost( $ip ) && ! $this->is_allowlisted( $ip )
            && ( $immediate || $this->record_probe_threshold( $ip ) );
        // As for sign-in lockouts, the site decides and Warden enforces: with a
        // Warden known to enforce the probe lockout, the event carries the request
        // and the site does not ban the address too. Without one, the site bans.
        // Behind a CDN or proxy both happen; see request_came_through_proxy().
        $warden_enforces = $lockout && $this->warden_enforces_ban_reason( 'wordpress_probe_threshold' );
        $this->buffer_event( [
            'source'              => 'wordpress-plugin',
            'category'            => $category,
            'ip'                  => $ip,
            'request_method'      => self::server_text( 'REQUEST_METHOD', 'GET' ),
            'request_uri'         => $uri,
            'status_code'         => 404,
            'enforcement_request' => $warden_enforces ? [
                'action'       => 'block',
                'reason'       => 'wordpress_probe_threshold',
                'duration_sec' => $this->get_login_ban_sec(),
                'confidence'   => 1.0,
            ] : null,
        ] );
        if ( ! $lockout ) {
            return;
        }
        if ( ! $warden_enforces || $this->request_came_through_proxy() ) {
            $this->apply_local_ban( $ip );
        }
        $this->do_block( $ip, $immediate ? 'high_confidence_probe' : 'recon_probe_threshold' );

        Witen_Audit_Log::log( '404_probe', "Probe detected: {$uri}", [
            'uri' => $uri,
        ] );
    }

    /** Record a bounded per-address probe window and report threshold crossing. */
    private function record_probe_threshold( string $ip ): bool {
        return $this->record_window_hit( 'probe_window_', $ip, self::PROBE_WINDOW_SEC, self::PROBE_MAX_FAILURES );
    }

    /**
     * Record one hit in a bounded per-address sliding window and report
     * whether it reached $max hits within $window seconds. Reaching it
     * resets the window, so each ban needs a fresh run of hits. IPv6 is
     * counted by /64, like sign-in failures. Each window holds at most $max
     * timestamps and expires with $window.
     */
    private function record_window_hit( string $name, string $ip, int $window, int $max ): bool {
        $now = time();
        $key = self::OPTION_PREFIX . $name . hash( 'sha256', $this->lockout_key( $ip ) );
        $stored = get_transient( $key );
        $timestamps = is_array( $stored ) ? $stored : [];
        $cutoff = $now - $window;
        $timestamps = array_values( array_filter( $timestamps, static function ( $timestamp ) use ( $cutoff, $now ): bool {
            return is_int( $timestamp ) && $timestamp > $cutoff && $timestamp <= $now;
        } ) );
        $timestamps[] = $now;
        $timestamps = array_slice( $timestamps, -$max );
        if ( count( $timestamps ) >= $max ) {
            delete_transient( $key );
            return true;
        }
        set_transient( $key, $timestamps, $window );
        return false;
    }

    /**
     * Count a refused spam signup against the visitor's address, through the
     * same lockout as failed sign-ins: SIGNUP_MAX_REFUSALS refusals within
     * the sign-in window lock the address out for the sign-in lockout length.
     * With a Warden known to enforce signup lockouts, the returned request
     * asks Warden to. Otherwise the site bans the address itself and returns
     * nothing: there is no Warden, or it is older (and would refuse the whole
     * batch that carries an unknown reason), has no jailer, or cannot be asked.
     *
     * @return array{action:string,reason:string,duration_sec:int,confidence:float}|null
     */
    public function signup_strike(): ?array {
        $ip = $this->get_client_ip();
        if ( $this->is_localhost( $ip ) || ! $this->is_enforceable_target( $ip ) || $this->is_allowlisted( $ip ) ) {
            return null;
        }
        if ( ! $this->record_window_hit( 'signup_window_', $ip, self::LOGIN_WINDOW_SEC, self::SIGNUP_MAX_REFUSALS ) ) {
            return null;
        }
        if ( ! $this->warden_enforces_ban_reason( 'wordpress_signup_threshold' ) ) {
            $this->apply_local_ban( $ip );
            return null;
        }
        // Behind a CDN or proxy Warden's firewall never sees this visitor, so the site
        // bans as well as asking; see request_came_through_proxy().
        if ( $this->request_came_through_proxy() ) {
            $this->apply_local_ban( $ip );
        }
        return [ 'action' => 'block', 'reason' => 'wordpress_signup_threshold', 'duration_sec' => $this->get_login_ban_sec(), 'confidence' => 1.0 ];
    }

    /**
     * Whether the local Warden lists $reason in plugin_ban_reasons. Reads the
     * capabilities cached for the sign-in limits; unknown means no.
     */
    public function warden_accepts_ban_reason( string $reason ): bool {
        if ( ! $this->using_socket ) {
            return false;
        }
        $this->warden_login_limits();
        $capabilities = get_transient( self::WARDEN_LOGIN_LIMITS_TRANSIENT );
        $reasons = is_array( $capabilities ) && isset( $capabilities['plugin_ban_reasons'] ) && is_array( $capabilities['plugin_ban_reasons'] ) ? $capabilities['plugin_ban_reasons'] : [];
        return in_array( $reason, $reasons, true );
    }

    /**
     * Whether the local Warden is known to enforce a lockout for $reason: its capabilities
     * were read, report sign-in limits (so it has a jailer to enforce with), and list the
     * reason. No Warden, an unreachable one, one too old to list its reasons, and one without
     * a jailer are all a no, and the site then enforces the lockout itself. A yes is about
     * Warden's firewall only: behind a CDN or proxy the site enforces as well, see
     * request_came_through_proxy().
     */
    public function warden_enforces_ban_reason( string $reason ): bool {
        return $this->using_socket
            && $this->warden_login_limits()['status'] === 'ok'
            && $this->warden_accepts_ban_reason( $reason );
    }

    /**
     * Whether this request reached the server through a CDN edge or a trusted proxy, as the
     * client-address resolver saw it.
     *
     * Warden bans at the server firewall, which sees the address the packets come from. For
     * such a request that is the edge or the proxy, never the visitor: a firewall ban on the
     * visitor's address matches nothing they send, and they keep signing in through the edge.
     * Only this site sees the visitor's address, so it must hold the lockout itself even when
     * Warden accepts the reason. Warden is still asked: its ban stops the same address
     * reaching the server directly, around the CDN.
     */
    private function request_came_through_proxy(): bool {
        $result = $this->client_ip_result();
        return $result->viaProxy() || in_array( $result->proxyClass, [
            \Witen\Security\ClientIpResult::CLASS_CDN_EDGE,
            \Witen\Security\ClientIpResult::CLASS_EDGE_COMPUTE_EGRESS,
            \Witen\Security\ClientIpResult::CLASS_OPERATOR_PROXY,
        ], true );
    }

    /**
     * Lock out locally every address whose lockout request did not reach Warden.
     *
     * A request rides on its event, and events are delivered in the background. When the
     * socket refuses the batch, Warden is down, or delivery is backing off, Warden never
     * saw the request, so the site holds the lockout until the time the request asked for.
     * It is applied again on each flush that still cannot deliver, and never extends past
     * the original request. Until the first flush after the decision (up to one background
     * interval) such an address is not locked out; that gap is the price of keeping socket
     * calls off the sign-in request.
     *
     * @param array<array-key,mixed> $snapshot The queue as it was offered for delivery.
     * @param array{delivered:list<array-key>}|null $result Null when delivery was not attempted.
     */
    private function enforce_undelivered_lockouts( array $snapshot, ?array $result ): void {
        $delivered = $result === null ? [] : array_fill_keys( $result['delivered'], true );
        $now = time();
        foreach ( $snapshot as $id => $event ) {
            $request = is_array( $event ) ? ( $event['enforcement_request'] ?? null ) : null;
            if ( ! is_array( $request ) || ( $request['action'] ?? '' ) !== 'block' ) {
                continue;
            }
            $ip = $event['ip'] ?? null;
            if ( isset( $delivered[ $id ] ) ) {
                // Warden has the request now. If it enforces the reason, the firewall holds
                // the lockout and the site's stand-in ends, so there is one owner, not two.
                if ( is_string( $ip ) && is_string( $request['reason'] ?? null ) && $this->warden_enforces_ban_reason( $request['reason'] ) ) {
                    $this->release_fallback_ban( $ip );
                }
                continue;
            }
            $expires_at = (int) ( $event['timestamp'] ?? 0 ) + min( self::WARDEN_MAX_BAN_SEC, (int) ( $request['duration_sec'] ?? 0 ) );
            if ( is_string( $ip ) && $expires_at > $now && ! $this->is_allowlisted( $ip ) ) {
                $this->apply_local_ban( $ip, $expires_at, self::BAN_ORIGIN_FALLBACK );
            }
        }
    }

    // ----------------------------------------------------------------
    // Event Batching & Flush
    // ----------------------------------------------------------------

    /**
     * Queue an event for the Collector, or for Warden in socket mode.
     *
     * Any category is accepted, including ones other code sends. Categories
     * missing from the Collector's contract (see Witen_Event_Categories) are
     * stored but never scored or published.
     *
     * @return void
     * @param array<string,mixed> $event
     */
    public function buffer_event( array $event ) {
        $event = $this->normalize_event( $event );
        if ( $event === null || $this->is_localhost( $event['ip'] ?? null ) ) {
            return;
        }
        if ( ! isset( $event['timestamp'] ) ) {
            $event['timestamp'] = time();
        }
        $event = $this->with_proxy_fields( $event );
        if ( ! isset( $event['event_id'] ) ) {
			$event['event_id'] = $this->request_event_id !== '' ? $this->request_event_id : $this->generate_uuid_v7();
        }
		$event['classifier_hits'] = array_values( array_merge( $event['classifier_hits'] ?? [], [ [
			'classifier' => 'wordpress_semantic',
			'confidence' => 1.0,
			'attributes' => [
				'category'      => (string) $event['category'],
				'application'   => 'wordpress',
				'authenticated' => function_exists( 'is_user_logged_in' ) && is_user_logged_in() ? 'true' : 'false',
			],
		] ] ) );
        if ( ! isset( $event['server_name'] ) ) {
            $event['server_name'] = $this->site_id;
        }
        // Standalone installations require explicit enrollment before sharing.
        // Explicit socket configuration permits sharing with the local Warden,
        // credentials, durable upload, and retry for this host.
        if ( $this->api_key !== '' || $this->using_socket ) {
            $this->prune_event_buffer( time() );
            // The queue is bounded where it is saved, against what every request has queued.
            $this->event_buffer[] = $event;
        }
        $this->events_reported++;

        // Track in recent_events immediately for dashboard / test visibility.
        array_unshift( $this->recent_events, $event );
        if ( count( $this->recent_events ) > self::MAX_RECENT_BLOCKS ) {
            $this->recent_events = array_slice( $this->recent_events, 0, self::MAX_RECENT_BLOCKS );
        }

        $this->save_state();
    }

    /**
     * Add the request's provider, proxy class, edge, labels, edge-compute tenant, and spoofed
     * header names to events attributed to this request. Validated by the SDK and bounded again
     * by the event normalizer.
     *
     * @param array<string,mixed> $event
     * @return array<string,mixed>
     */
    private function with_proxy_fields( array $event ): array {
        $result = $this->client_ip_result();
        if ( ( $event['ip'] ?? null ) !== $result->ip ) {
            return $event;
        }
        $fields = $result->eventFields();
        if ( ( $event['category'] ?? '' ) !== 'header_spoof' ) {
            unset( $fields['header_spoof'] );
        }
        return ( new Witen_Event_Normalizer() )->proxy_fields( $fields ) + $event;
    }

    private function prune_event_buffer( int $now ): void {
        $minimum = $now - self::EVENT_MAX_AGE_SEC;
        $before = count( $this->event_buffer );
        $this->event_buffer = array_values( array_filter(
            $this->event_buffer,
            static fn ( $event ): bool => is_array( $event )
                && (int) ( $event['timestamp'] ?? 0 ) >= $minimum
                && ( ! is_string( $event['ip'] ?? null ) || ! \Witen\Security\NetworkAddress::isLocalMachine( $event['ip'] ) )
        ) );
        $this->record_dropped_events( $before - count( $this->event_buffer ) );
    }

    private function record_dropped_events( int $count ): void {
        if ( $count <= 0 ) {
            return;
        }
        $current = (int) get_option( 'witen_event_queue_dropped_total', 0 );
        update_option( 'witen_event_queue_dropped_total', $current + $count, false );
    }

    /**
     * Normalize the collector wire shape, remove query strings that may carry
     * secrets, and bound attacker-controlled fields before durable queueing.
     * @param array<string,mixed> $event
     * @return array<string,mixed>|null
     */
    private function normalize_event( array $event ): ?array {
        return ( new Witen_Event_Normalizer() )->normalize( $event, [
            'REQUEST_URI' => self::server_text( 'REQUEST_URI', '/' ),
            'REQUEST_METHOD' => self::server_text( 'REQUEST_METHOD', 'GET' ),
            'HTTP_USER_AGENT' => self::server_text( 'HTTP_USER_AGENT' ),
        ] );
    }

    /**
     * @return void
     */
    public function flush_events() {
        ( new Witen_WordPress_Cache( $this->delivery_destination() ) )->withLock( 'event-delivery', fn () => $this->flush_events_locked(), false );
    }

    private function flush_events_locked(): void {
        // Deliver the queue as it is stored now: other requests queued events while this one ran.
        $this->save_queues( true );
        $this->prune_event_buffer( time() );
        if ( empty( $this->event_buffer ) ) {
            $this->save_state();
            return;
        }

        // Defense in depth for queues created by older plugin versions:
        // never attempt anonymous delivery without an installation credential.
        if ( $this->api_key === '' && ! $this->using_socket ) {
            update_option( 'witen_event_delivery_waiting_for_enrollment', time(), false );
            $this->save_state();
            return;
        }

        // Old queues can contain the legacy label. Preserve IDs and evidence;
        // unrelated sources must still fail Warden's authenticated caller check.
        foreach ( $this->event_buffer as $index => $event ) {
            if ( ( $event['source'] ?? null ) === 'wordpress' ) {
                $this->event_buffer[ $index ]['source'] = 'wordpress-plugin';
            }
        }

        $this->save_state();
        $snapshot = $this->event_buffer;
        $result = $this->deliver_reports( 'event', $snapshot,
            fn ( array $events ): bool => $this->client !== null && $this->client->submitEvents( $events ),
            fn (): array => $this->client instanceof \Witen\Client
                ? \Witen\DeliveryPolicy::failure( $this->client->getTransport() ) : [ 'kind' => 'unavailable' ]
        );
        $this->enforce_undelivered_lockouts( $snapshot, $result );
        if ( $result !== null ) {
            // Only what was handled leaves this request's copy. The save below removes exactly
            // those from the stored queue and keeps events other requests queued meanwhile.
            $this->event_buffer = array_values( $this->remove_delivered_records( $this->event_buffer, $snapshot, $result ) );
            delete_option( 'witen_event_delivery_waiting_for_enrollment' );
        }
        $this->save_state();
    }

	/** Queue proof of an HTTP denial without adding collector I/O to the request path. */
	private function queue_decision_receipt( string $ip, string $reason, int $now ): void {
		// A receipt says this address was blocked; never say that about a CDN edge or proxy.
		if ( $this->is_localhost( $ip ) || ! $this->is_enforceable_target( $ip ) ) {
			return;
		}
		if ( ( $this->api_key === '' && ! $this->using_socket ) || ! filter_var( $ip, FILTER_VALIDATE_IP ) ) {
			return;
		}
		$request_identity = $this->request_event_id !== '' ? $this->request_event_id : $ip . ':' . $reason . ':' . $now;
		$id = 'wordpress-' . substr( hash( 'sha256', $this->get_reporting_sensor_id() . "\0" . $request_identity ), 0, 32 );
		$this->receipt_buffer[ $id ] = [
			'schema_version' => 'witen.receipt/v1',
			'id'             => $id,
			'warden_id'      => $this->get_reporting_sensor_id(),
			'subject'        => 'ip:' . $ip,
			'action'         => 'block',
			'scope'          => 'wordpress:http_request',
			'explanation'    => 'WordPress denied request: ' . substr( sanitize_text_field( $reason ), 0, 256 ),
			'confidence'     => 1.0,
			'evidence_count' => 1,
			'actuator'       => 'wordpress',
			'state'          => 'applied',
			'starts_at'      => $now,
			'expires_at'     => $now + 1,
			'updated_at'     => $now,
		];
		// Added to the stored queue, never written over it, and bounded there: see save_queues().
		$this->save_queues();
	}

	/** Deliver durable enforcement receipts; stop on the first failure for ordered retry. */
    public function flush_decision_receipts(): void {
        ( new Witen_WordPress_Cache( $this->delivery_destination() ) )->withLock( 'receipt-delivery', fn () => $this->flush_decision_receipts_locked(), false );
    }

    private function flush_decision_receipts_locked(): void {
		if ( ( $this->api_key === '' && ! $this->using_socket ) || ( ! $this->using_socket && $this->collector_url === '' ) || empty( $this->receipt_buffer ) ) {
			return;
		}
        $transport = $this->using_socket && $this->client instanceof \Witen\Client
            ? $this->client->getTransport() : new \Witen\Transport\WordPressTransport( $this->collector_url, $this->api_key );
        // A missing local client must never turn socket mode into cloud delivery.
        if ( $this->using_socket && ! $this->client instanceof \Witen\Client ) { return; }
        // Deliver the queue as it is stored now, with anything this request holds added.
        $this->save_queues( true );
        $snapshot = $this->receipt_buffer;
        $result = $this->deliver_reports( 'receipt', $snapshot,
            function ( array $receipts ) use ( $transport ): bool {
                $body = wp_json_encode( $receipts[0] );
                if ( $body === false ) {
                    throw new \UnexpectedValueException( 'Could not encode a Witen receipt.' );
                }
                return $transport->request( 'POST', $this->using_socket ? '/v1/receipts' : '/api/v1/receipts', $body ) !== false;
            },
            fn (): array => \Witen\DeliveryPolicy::failure( $transport )
        );
        if ( $result !== null ) {
            $this->receipt_buffer = $this->remove_delivered_records( $this->receipt_buffer, $snapshot, $result );
        }
		// Removes what was handled from the stored queue and keeps receipts queued meanwhile.
		$this->save_queues();
	}

    /**
     * Preserve records added or updated by another request during transport I/O.
     * @param array<array-key,array<string,mixed>> $current
     * @param array<array-key,array<string,mixed>> $snapshot
     * @param array{delivered:list<array-key>,discarded:list<array-key>,quarantined:array<array-key,string>} $result
     * @return array<array-key,array<string,mixed>>
     */
    private function remove_delivered_records( array $current, array $snapshot, array $result ): array {
        $remove = [];
        foreach ( array_merge( $result['delivered'], $result['discarded'], array_keys( $result['quarantined'] ) ) as $id ) {
            $key = hash( 'sha256', serialize( $snapshot[ $id ] ) );
            $remove[ $key ] = ( $remove[ $key ] ?? 0 ) + 1;
        }
        foreach ( $current as $id => $record ) {
            $key = hash( 'sha256', serialize( $record ) );
            if ( ( $remove[ $key ] ?? 0 ) > 0 ) {
                unset( $current[ $id ] );
                --$remove[ $key ];
            }
        }
        return $current;
    }

    /**
     * @return array<string,mixed>
     */
    private function delivery_state( string $kind ): array {
        $state = get_option( 'witen_' . $kind . '_delivery_retry', [] );
        return is_array( $state ) && ( $state['destination'] ?? '' ) === $this->delivery_destination()
            ? $state : [];
    }

    private function delivery_destination(): string {
        return hash( 'sha256', $this->using_socket ? 'socket:' . $this->socket_path : $this->collector_url . ':' . $this->api_key );
    }

    /**
     * Apply the SDK policy while retaining WordPress's existing queue storage.
     * @param array<array-key,array<string,mixed>> $records
     * @param callable(list<array<string,mixed>>):bool $send
     * @param callable():?array<string,mixed> $failure
     * @return array{delivered:list<array-key>,discarded:list<array-key>,quarantined:array<array-key,string>,failure:?array<string,mixed>,calls:int}|null
     */
    private function deliver_reports( string $kind, array $records, callable $send, callable $failure ): ?array {
        $state = $this->delivery_state( $kind );
        if ( ! \Witen\DeliveryPolicy::ready( $state, time() ) ) { return null; }
        $result = \Witen\DeliveryBatch::run( $records, $send, $failure, $kind === 'receipt' );
        $prefix = 'witen_' . $kind . '_delivery_';
        if ( $result['quarantined'] !== [] ) {
            $quarantine = get_option( $prefix . 'quarantine', [] );
            $quarantine = is_array( $quarantine ) ? $quarantine : [];
            foreach ( $result['quarantined'] as $id => $reason ) {
                $key = hash( 'sha256', serialize( $records[ $id ] ) );
                $quarantine[ $key ] = [ 'record' => $records[ $id ], 'reason' => $reason, 'at' => time() ];
            }
            $evicted = 0;
            while ( count( $quarantine ) > 100 || strlen( serialize( $quarantine ) ) > 1048576 ) {
                array_shift( $quarantine );
                ++$evicted;
            }
            // Save evidence before removing a rejected record from its queue.
            if ( ! update_option( $prefix . 'quarantine', $quarantine, false ) && get_option( $prefix . 'quarantine' ) !== $quarantine ) {
                return null;
            }
            update_option( $prefix . 'quarantined_total', (int) get_option( $prefix . 'quarantined_total', 0 ) + count( $result['quarantined'] ), false );
            update_option( $prefix . 'quarantine_evicted_total', (int) get_option( $prefix . 'quarantine_evicted_total', 0 ) + $evicted, false );
        }
        if ( $result['failure'] !== null ) {
            $state = \Witen\DeliveryPolicy::failed( $state, $result['failure'], time() );
            $state['destination'] = $this->delivery_destination();
            update_option( $prefix . 'retry', $state, false );
            update_option( $prefix . 'last_failure', time(), false );
        } else {
            delete_option( $prefix . 'retry' );
            delete_option( $prefix . 'last_failure' );
        }
        if ( $result['delivered'] !== [] ) {
            update_option( $prefix . 'last_success', time(), false );
        }
        return $result;
    }

    /**
     * @return array{delivery:array<string,mixed>,delivery_message:string,quarantined:int,quarantined_total:int,quarantine_evicted_total:int}
     */
    private function delivery_health( string $kind ): array {
        $prefix = 'witen_' . $kind . '_delivery_';
        $state = $this->delivery_state( $kind );
        $quarantine = get_option( $prefix . 'quarantine', [] );
        return [ 'delivery' => $state, 'delivery_message' => \Witen\DeliveryPolicy::message( $state ),
            'quarantined' => is_array( $quarantine ) ? count( $quarantine ) : 0,
            'quarantined_total' => (int) get_option( $prefix . 'quarantined_total', 0 ),
            'quarantine_evicted_total' => (int) get_option( $prefix . 'quarantine_evicted_total', 0 ) ];
    }

	/** @return array{depth:int,dropped_total:int,last_failure:int,last_success:int,delivery:array<string,mixed>,delivery_message:string,quarantined:int,quarantined_total:int,quarantine_evicted_total:int} */
	public function get_receipt_queue_health(): array {
		return [
			'depth' => count( $this->receipt_buffer ),
			'dropped_total' => (int) get_option( self::OPTION_PREFIX . 'receipt_queue_dropped_total', 0 ),
			'last_failure' => (int) get_option( self::OPTION_PREFIX . 'receipt_delivery_last_failure', 0 ),
			'last_success' => (int) get_option( self::OPTION_PREFIX . 'receipt_delivery_last_success', 0 ),
		] + $this->delivery_health( 'receipt' );
	}

	/**
	 * Schedule authentication evidence without transport calls on the login request.
	 * The durable event buffer remains intact when delivery fails, so the
	 * regular background job can retry without losing the event.
	 */
	public function flush_urgent_events(): void {
		if ( ! $this->urgent_flush_pending ) {
			return;
		}
		$this->urgent_flush_pending = false;
        $this->ensure_background_schedule();
	}

    /** @return array{depth:int,oldest_age_sec:int,dropped_total:int,last_failure:int,last_success:int,delivery:array<string,mixed>,delivery_message:string,quarantined:int,quarantined_total:int,quarantine_evicted_total:int} */
    public function get_event_queue_health(): array {
        $oldest = 0;
        foreach ( $this->event_buffer as $event ) {
            if ( is_array( $event ) ) {
                $timestamp = (int) ( $event['timestamp'] ?? 0 );
                if ( $timestamp > 0 && ( $oldest === 0 || $timestamp < $oldest ) ) {
                    $oldest = $timestamp;
                }
            }
        }
        return [
            'depth'          => count( $this->event_buffer ),
            'oldest_age_sec' => $oldest > 0 ? max( 0, time() - $oldest ) : 0,
            'dropped_total'  => (int) get_option( 'witen_event_queue_dropped_total', 0 ),
            'last_failure'   => (int) get_option( 'witen_event_delivery_last_failure', 0 ),
            'last_success'   => (int) get_option( 'witen_event_delivery_last_success', 0 ),
        ] + $this->delivery_health( 'event' );
    }

    // ----------------------------------------------------------------
    // Admin Actions
    // ----------------------------------------------------------------

    /**
     * Rewrite the address keys of a stored list in canonical form. When two spellings of one
     * address meet, the first entry wins. Keys that are not single addresses are left as
     * they are, for the code that owns them to judge.
     *
     * @param array<array-key,mixed> $entries
     * @return array<array-key,mixed>
     */
    private static function canonical_address_keys( array $entries ): array {
        $canonical = [];
        foreach ( $entries as $key => $value ) {
            $address = is_string( $key ) ? Witen_Network_Address::canonical( $key ) : null;
            $key = $address ?? $key;
            if ( ! array_key_exists( $key, $canonical ) ) {
                $canonical[ $key ] = $value;
            }
        }
        return $canonical;
    }

    const BLOCK_REFUSED_INVALID     = 'invalid';
    const BLOCK_REFUSED_LOCAL       = 'local';
    const BLOCK_REFUSED_COLLECTOR   = 'collector';
    const BLOCK_REFUSED_SHARED_EDGE = 'shared_edge';

    /**
     * Why $ip cannot be blocked by hand, or null when it can. A CDN edge or trusted proxy is
     * refused: many visitors arrive from that one address, the request checks never match it,
     * and a .htaccess rule for it would deny every one of them.
     */
    public function block_ip_refusal( string $ip ): ?string {
        $ip = Witen_Network_Address::canonical( $ip );
        if ( $ip === null ) {
            return self::BLOCK_REFUSED_INVALID;
        }
        if ( $this->is_localhost( $ip ) ) {
            return self::BLOCK_REFUSED_LOCAL;
        }
        if ( $this->is_collector_ip_protected( $ip ) ) {
            return self::BLOCK_REFUSED_COLLECTOR;
        }
        return $this->is_enforceable_target( $ip ) ? null : self::BLOCK_REFUSED_SHARED_EDGE;
    }

    public function block_ip( string $ip ): bool {
        if ( $this->block_ip_refusal( $ip ) !== null ) {
            return false;
        }
        $ip = (string) Witen_Network_Address::canonical( $ip );
        unset( $this->allowlist[ $ip ] );
		unset( $this->allowlist_labels[ $ip ] );
        if ( ! isset( $this->manual_blocks[ $ip ] ) ) {
            $this->manual_blocks[ $ip ] = time();
        }
        $this->forget_unblocked_here( $ip );
        $this->save_state();

		if ( ! $this->using_socket ) {
			$this->buffer_event( [
				'source'       => 'wordpress-plugin',
				'category'     => 'policy_change',
				'ip'           => $ip,
                    'user_agent'   => self::server_text( 'HTTP_USER_AGENT' ),
                    'request_uri'  => self::server_text( 'REQUEST_URI', '/' ),
				'outcome'      => \Witen\ReportedOutcome::observed(),
			] );
			$this->write_htaccess_rules();
		}

        return true;
    }

    public function unblock_ip( string $ip ): bool {
        $ip = Witen_Network_Address::canonical( $ip ) ?? $ip;
        if ( ! isset( $this->bad_ips[ $ip ] ) && ! isset( $this->manual_blocks[ $ip ] ) ) {
            return false;
        }
        // Warden enforces the blocklist at the firewall and restores it on every sync.
        // Only a block WordPress placed itself can be lifted from WordPress.
        if ( $this->using_socket ) {
            if ( ! isset( $this->manual_blocks[ $ip ] ) ) {
                return false;
            }
            unset( $this->manual_blocks[ $ip ] );
            $this->save_state();
            return true;
        }
        // The feed would put its own entry back at the next sync. Remember that the owner
        // unblocked it, so "unblock" means unblocked until the owner blocks it again.
        if ( isset( $this->bad_ips[ $ip ] ) ) {
            $this->remember_unblocked_here( $ip );
        }
        unset( $this->bad_ips[ $ip ] );
        unset( $this->manual_blocks[ $ip ] );
        $this->save_state();
		$this->refresh_htaccess_enforcement();
        return true;
    }

    /**
     * Feed addresses the owner unblocked on this site, newest first.
     *
     * @return array<string,int> address => when it was unblocked
     */
    public function get_unblocked_here(): array {
        $unblocked = $this->unblocked_here;
        arsort( $unblocked, SORT_NUMERIC );
        return $unblocked;
    }

    /**
     * Only canonical single addresses with a timestamp, at most $max of them, newest kept.
     *
     * @param mixed $stored
     * @return array<string,int>
     */
    private static function valid_unblocked_here( $stored, int $max = self::UNBLOCKED_HERE_MAX ): array {
        $valid = [];
        foreach ( is_array( $stored ) ? $stored : [] as $ip => $when ) {
            if ( is_string( $ip ) && is_int( $when ) && Witen_Network_Address::canonical( $ip ) === $ip ) {
                $valid[ $ip ] = $when;
            }
        }
        if ( count( $valid ) > $max ) {
            arsort( $valid, SORT_NUMERIC );
            $valid = array_slice( $valid, 0, max( 0, $max ), true );
        }
        return $valid;
    }

    private function remember_unblocked_here( string $ip ): void {
        unset( $this->unblocked_here[ $ip ] );
        // Room is made first, so the address just unblocked is never the one forgotten.
        $this->unblocked_here = self::valid_unblocked_here( $this->unblocked_here, self::UNBLOCKED_HERE_MAX - 1 ) + [ $ip => time() ];
        // Saved with the other lists by the caller's save_state().
    }

    private function forget_unblocked_here( string $ip ): void {
        if ( isset( $this->unblocked_here[ $ip ] ) ) {
            unset( $this->unblocked_here[ $ip ] );
        }
    }

    public function allowlist_ip( string $ip, string $label = '' ): bool {
        $ip = Witen_Network_Address::canonical( $ip );
        if ( $ip === null ) {
            return false;
        }
        $this->allowlist[ $ip ] = time();
		$label = trim( sanitize_text_field( $label ) );
		$this->allowlist_labels[ $ip ] = substr( $label, 0, 200 );
        unset( $this->bad_ips[ $ip ] );
        unset( $this->manual_blocks[ $ip ] );
        // The allowlist now speaks for this address.
        $this->forget_unblocked_here( $ip );
        $this->save_state();
		$this->refresh_htaccess_enforcement();
        return true;
    }

    public function unallowlist_ip( string $ip ): bool {
        $ip = Witen_Network_Address::canonical( $ip ) ?? $ip;
        if ( ! isset( $this->allowlist[ $ip ] ) ) {
            return false;
        }
        unset( $this->allowlist[ $ip ] );
		unset( $this->allowlist_labels[ $ip ] );
        $this->save_state();
        return true;
    }

    /**
     * @return void
     */
    public function rebuild_bot_allowlist() {
        if ( ! class_exists( 'Witen_Bots' ) ) {
            return;
        }
        // Remove the invalid legacy representation. Allowed bot networks are
        // evaluated by get_verified_bot(); they are not user-created entries.
        foreach ( $this->allowlist as $key => $ts ) {
            if ( strpos( $key, 'bot_' ) === 0 ) {
                unset( $this->allowlist[ $key ] );
            }
        }
        $this->save_state();

        Witen_Audit_Log::log( 'bot_policy_rebuilt', 'Verified bot policy updated successfully' );
    }

    // ----------------------------------------------------------------
    // WordPress-Level Audit Hooks
    // ----------------------------------------------------------------

    /**
     * @return void
     * @param string $plugin
     * @param bool $network_wide
     */
    public function on_plugin_activated( $plugin, $network_wide ) {
        $plugin_name = is_string( $plugin ) ? $plugin : 'unknown';
        Witen_Audit_Log::log( 'plugin_activated', "Plugin activated: {$plugin_name}", [
            'plugin'       => $plugin_name,
            'network_wide' => (bool) $network_wide,
        ] );
        $this->on_inventory_changed();
    }

    /**
     * @return void
     * @param string $plugin
     * @param bool $network_wide
     */
    public function on_plugin_deactivated( $plugin, $network_wide ) {
        $plugin_name = is_string( $plugin ) ? $plugin : 'unknown';
        Witen_Audit_Log::log( 'plugin_deactivated', "Plugin deactivated: {$plugin_name}", [
            'plugin'       => $plugin_name,
            'network_wide' => (bool) $network_wide,
        ] );
        $this->on_inventory_changed();
    }

    /**
     * @return void
     * @param WP_Theme|string $new_theme
     */
    public function on_theme_switched( $new_theme ) {
        $theme_name = is_object( $new_theme ) && method_exists( $new_theme, 'get' )
            ? $new_theme->get( 'Name' )
            : ( is_string( $new_theme ) ? $new_theme : 'unknown' );
        Witen_Audit_Log::log( 'theme_switched', "Theme switched to: {$theme_name}", [
            'theme' => $theme_name,
        ] );
        $this->on_inventory_changed();
    }

    /**
     * @return void
     * @param WP_Upgrader $upgrader
     * @param array<string,mixed> $options
     */
    public function on_update_completed( $upgrader, $options ) {
        $type = isset( $options['type'] ) ? $options['type'] : 'unknown';
		$this->ensure_background_schedule();
		$this->on_inventory_changed();
		$plugins = isset( $options['plugins'] ) && is_array( $options['plugins'] ) ? $options['plugins'] : [];
		if ( $type === 'plugin' && in_array( 'witen-blocker/witen-blocker.php', $plugins, true ) ) {
			// The recurring worker may legitimately wait up to five minutes after
			// an upgrade. Give it a fresh health window instead of displaying a
			// stale pre-upgrade heartbeat as a new scheduling failure.
			update_option( self::BACKGROUND_HEARTBEAT, time(), false );
			delete_option( 'witen_background_stalled' );
			delete_option( 'witen_background_repair_attempt' );
		}
        $packages = $type === 'plugin'
            ? array_merge( $plugins, isset( $options['plugin'] ) ? [ $options['plugin'] ] : [] )
            : array_merge( isset( $options['themes'] ) && is_array( $options['themes'] ) ? $options['themes'] : [], isset( $options['theme'] ) ? [ $options['theme'] ] : [] );
        $integrity = Witen_File_Integrity::reconcile_completed_update( (string) $type, $packages );
        Witen_Audit_Log::log( 'update_completed', "Update completed ({$type})", [
            'update_type' => $type,
            'integrity_baseline_accepted' => $integrity['accepted'],
            'integrity_change_count' => $integrity['change_count'],
            'integrity_finding_count' => $integrity['finding_count'],
        ] );
    }

    // ----------------------------------------------------------------
    // .htaccess Blocking (shared-hosting fallback)
    // ----------------------------------------------------------------

	/**
	 * @return void
	 */
	public function write_htaccess_rules() {
        if ( ! Witen_Network_Policy::is_shared_file_owner() ) { return; }
		if ( $this->using_socket ) {
			update_option( self::HTACCESS_ENFORCEMENT_OPTION, false, false );
			return;
		}
		if ( ! defined( 'WPINC' ) ) {
			return;
		}

			// phpcs:ignore PluginCheck.CodeAnalysis.WriteFile.ABSPATHDetected -- Apache enforcement necessarily targets WordPress's root .htaccess.
			$htaccess = ABSPATH . '.htaccess';
		$dir      = dirname( $htaccess );

		if ( ! is_dir( $dir ) || ! Witen_Filesystem::is_writable( $dir ) ) {
			return;
		}


		$bad_ips = $this->get_bad_ips();
		$enforcement_allowlist = $this->allowlist_for_ips( array_keys( $bad_ips ) );
		$collector_ips = $this->collector_enforcement_addresses();
		if ( $collector_ips === null ) {
			$top_ips = [];
		} else {
			foreach ( $collector_ips as $collector_ip ) {
				$enforcement_allowlist[ $collector_ip ] = time();
			}
			$top_ips = self::blocklist_ips_for_enforcement( $bad_ips, $enforcement_allowlist, 500 );
		}

		$rules = self::build_blocklist_rules( $top_ips );
		if ( empty( $rules ) ) {
			update_option( self::HTACCESS_ENFORCEMENT_OPTION, false, false );
		}

        // The selection may be ranked by recency, but Apache rule order has no
        // meaning. Stable ordering avoids rewrites on each catalog refresh.
        sort( $top_ips, SORT_STRING );
        $rules = self::build_blocklist_rules( $top_ips );
        $existing = is_file( $htaccess ) ? file_get_contents( $htaccess ) : '';
        // Unchanged means byte for byte: the same rules, in one block, first in the file.
        if ( is_string( $existing ) && self::place_blocklist_block( $existing, $rules ) === $existing ) {
            update_option( self::HTACCESS_ENFORCEMENT_OPTION, ! empty( $rules ), false );
            return;
        }
		$valid = $this->write_blocklist_block( $htaccess, $rules );
		if ( $valid === null ) { return; }
		update_option( self::HTACCESS_ENFORCEMENT_OPTION, $valid && ! empty( $rules ), false );
	}

	/**
	 * Replace the Witen Blocklist block in $htaccess with $rules, through the same site check
	 * the hardening rules use (Witen_Htaccess_Hardening::write_with_site_check()).
	 *
	 * The write counts only when the file then reads back exactly as intended. If it does not,
	 * or the home page loaded before the write and answers 403 or 5xx after it, the previous
	 * file is put back. A site that cannot load its own home page, or that was already
	 * failing, cannot be judged; the rules then stay.
	 *
	 * @param string[] $rules
	 * @return bool|null True when the rules are in place, false when they stopped the site
	 *     loading and the previous file was put back, null when the write did not happen.
	 */
	private function write_blocklist_block( string $htaccess, array $rules ): ?bool {
		// phpcs:ignore PluginCheck.CodeAnalysis.WriteFile.ABSPATHDetected -- recoverable backup for the explicitly enabled Apache enforcement file.
		if ( is_file( $htaccess ) && ! @copy( $htaccess, $htaccess . '.witen.bak' ) ) {
			return null;
		}
		require_once __DIR__ . '/class-htaccess-hardening.php';
		$outcome = Witen_Htaccess_Hardening::write_with_site_check( $htaccess, static function () use ( $htaccess, $rules ): bool {
			$existed = is_file( $htaccess );
			$current = $existed ? @file_get_contents( $htaccess ) : '';
			$next = is_string( $current ) ? self::place_blocklist_block( $current, $rules ) : null;
			if ( $next === null ) {
				return false;
			}
			if ( $next === '' && ! $existed ) {
				return true;
			}
			// phpcs:ignore PluginCheck.CodeAnalysis.WriteFile.ABSPATHDetected -- Apache enforcement necessarily targets WordPress's root .htaccess.
			if ( @file_put_contents( $htaccess, $next, LOCK_EX ) !== strlen( $next ) ) {
				return false;
			}
			clearstatcache( true, $htaccess );
			return @file_get_contents( $htaccess ) === $next;
		} );
		if ( $outcome['written'] ) {
			return true;
		}
		if ( $outcome['error'] === 'unreadable' ) {
			return null;
		}
		if ( class_exists( 'Witen_Audit_Log' ) ) {
			$cause = $outcome['error'] === 'site_broke' ? 'The site stopped loading after the .htaccess blocklist was written' : 'The .htaccess blocklist could not be written correctly';
			Witen_Audit_Log::log(
				'htaccess_rollback',
				$cause . ( $outcome['rolled_back'] ? '; the previous .htaccess was put back.' : '; the previous .htaccess could not be put back.' ),
				[ 'severity' => 'error', 'cause' => $outcome['error'], 'rolled_back' => $outcome['rolled_back'] ]
			);
		}
		// A write that failed left the previous file, and whatever rules it held, in place.
		return $outcome['error'] === 'site_broke' ? false : null;
	}

	const BLOCKLIST_MARKER = 'Witen Blocklist';

	/**
	 * $contents with one Witen Blocklist block holding exactly $rules, placed first in the
	 * file, or with no such block when $rules is empty. Every other byte is kept. Null when
	 * the file holds a marker without its pair: Witen then changes nothing rather than guess
	 * where its block ends.
	 *
	 * The block goes first because its rules are mod_rewrite rules (see
	 * build_blocklist_rules()). WordPress's own block ends its rules with [L], and a request
	 * for a permalink is then handed to index.php and matched by WordPress's first rule, so a
	 * rule placed after WordPress's block is never reached for those requests.
	 *
	 * @param string[] $rules
	 */
	public static function place_blocklist_block( string $contents, array $rules ): ?string {
		$begin = '# BEGIN ' . self::BLOCKLIST_MARKER;
		$end = '# END ' . self::BLOCKLIST_MARKER;
		$stripped = preg_replace( '/^[ \t]*' . preg_quote( $begin, '/' ) . '[ \t]*\r?\n.*?^[ \t]*' . preg_quote( $end, '/' ) . '[ \t]*(?:\r?\n|\z)/ms', '', $contents );
		if ( ! is_string( $stripped ) || str_contains( $stripped, $begin ) || str_contains( $stripped, $end ) ) {
			return null;
		}
		if ( $rules === [] ) {
			return $stripped;
		}
		return $begin . "\n"
			. "# Written by Witen Blocker. These rules refuse the listed addresses and never grant access.\n"
			. implode( "\n", $rules ) . "\n"
			. $end . "\n"
			. $stripped;
	}

	/**
	 * Return the highest-priority blocklist IPs after applying the durable
	 * allowlist. This final filter protects .htaccess from stale local state.
	 *
	 * @param array<string,int> $bad_ips
	 * @param array<string,int> $allowlist
	 * @return string[]
	 */
	public static function blocklist_ips_for_enforcement( array $bad_ips, array $allowlist, int $limit = 500 ): array {
		$eligible = array_diff_key( $bad_ips, $allowlist );
		arsort( $eligible, SORT_NUMERIC );
		return array_slice( array_keys( $eligible ), 0, max( 0, $limit ) );
	}

	/** Days of per-day counts kept for the dashboard charts. */
	const DAILY_COUNT_DAYS = 90;

	/**
	 * The newest $days entries of a list of counts keyed by Y-m-d date. Keys that are not
	 * dates are dropped: they could only have come from a damaged option.
	 *
	 * @param array<mixed> $by_date
	 * @return array<string,int>
	 */
	public static function newest_days( array $by_date, int $days ): array {
		$kept = [];
		foreach ( $by_date as $date => $count ) {
			if ( is_string( $date ) && preg_match( '/\A\d{4}-\d{2}-\d{2}\z/', $date ) && is_numeric( $count ) ) {
				$kept[ $date ] = (int) $count;
			}
		}
		ksort( $kept, SORT_STRING );
		return array_slice( $kept, -max( 1, $days ), null, true );
	}

	/** A background run asks DNS again once its last answer is this old. */
	const COLLECTOR_ADDRESS_REFRESH_SEC = 15 * MINUTE_IN_SECONDS;
	/** An answer older than this is not used at all; enforcement then pauses, as with no answer. */
	const COLLECTOR_ADDRESS_MAX_AGE_SEC = 7 * DAY_IN_SECONDS;
	/** Most Collector addresses kept: the newest answer first, then earlier ones. */
	const COLLECTOR_ADDRESS_MAX = 32;

	/**
	 * Return the Collector's addresses as background maintenance last resolved them, or null
	 * when there is no usable answer. Null deliberately pauses enforcement so that a missing
	 * answer cannot turn the Collector into a ban target.
	 *
	 * This never asks DNS. It runs on every request of a connected site, and a slow resolver
	 * must not stall a visitor; refresh_collector_addresses() does the lookup from cron.
	 *
	 * @return string[]|null
	 */
	private function collector_enforcement_addresses(): ?array {
		if ( $this->api_key === '' || $this->collector_url === '' ) {
			return [];
		}
		$host = (string) wp_parse_url( $this->collector_url, PHP_URL_HOST );
		if ( $host === '' ) {
			return null;
		}
		if ( filter_var( $host, FILTER_VALIDATE_IP ) ) {
			return [ $host ];
		}
		$cached = self::cached_collector_addresses( $host, time() );
		return $cached === null ? null : $cached['ips'];
	}

	/**
	 * The saved answer for $host, or null when there is none, it is for another host, it
	 * holds no valid address, or it is older than COLLECTOR_ADDRESS_MAX_AGE_SEC.
	 *
	 * @return array{ips: list<string>, resolved_at: int}|null
	 */
	private static function cached_collector_addresses( string $host, int $now ): ?array {
		$cached = get_option( self::COLLECTOR_ADDRESS_CACHE_OPTION, [] );
		if ( ! is_array( $cached ) || ( $cached['host'] ?? '' ) !== $host || ! is_array( $cached['ips'] ?? null ) ) {
			return null;
		}
		$ips = self::valid_addresses( $cached['ips'] );
		$resolved_at = is_numeric( $cached['resolved_at'] ?? null ) ? (int) $cached['resolved_at'] : 0;
		if ( $ips === [] || $now - $resolved_at > self::COLLECTOR_ADDRESS_MAX_AGE_SEC ) {
			return null;
		}
		return [ 'ips' => $ips, 'resolved_at' => $resolved_at ];
	}

	/**
	 * Canonical, distinct addresses from a list of anything, at most COLLECTOR_ADDRESS_MAX.
	 *
	 * @param array<mixed> $values
	 * @return list<string>
	 */
	private static function valid_addresses( array $values ): array {
		$valid = [];
		foreach ( $values as $value ) {
			$address = is_string( $value ) ? Witen_Network_Address::canonical( $value ) : null;
			if ( $address !== null ) {
				$valid[ $address ] = true;
			}
		}
		return array_slice( array_map( 'strval', array_keys( $valid ) ), 0, self::COLLECTOR_ADDRESS_MAX );
	}

	/**
	 * Resolve the Collector's hostname and save the answer for requests to read. Called from
	 * background maintenance only, at most once per COLLECTOR_ADDRESS_REFRESH_SEC.
	 *
	 * A lookup that returns nothing changes nothing: the last answer stays in use until it
	 * ages out. Addresses from the last answer are kept behind the new ones, so a Collector
	 * that moves stays protected at both addresses while resolvers still disagree.
	 */
	public function refresh_collector_addresses(): void {
		if ( $this->api_key === '' || $this->collector_url === '' ) {
			return;
		}
		$host = (string) wp_parse_url( $this->collector_url, PHP_URL_HOST );
		if ( $host === '' || filter_var( $host, FILTER_VALIDATE_IP ) ) {
			return;
		}
		$now = time();
		$cached = self::cached_collector_addresses( $host, $now );
		// A time in the future is not an answer to wait on.
		if ( $cached !== null && $cached['resolved_at'] <= $now && $now - $cached['resolved_at'] < self::COLLECTOR_ADDRESS_REFRESH_SEC ) {
			return;
		}
		/**
		 * Supply the Collector's addresses without a DNS lookup, for hosts where PHP cannot
		 * resolve names. Return a list of addresses, or null to resolve normally.
		 */
		$addresses = apply_filters( 'witen_pre_resolve_collector_addresses', null, $host );
		if ( ! is_array( $addresses ) ) {
			$addresses = [];
			if ( function_exists( 'gethostbynamel' ) ) {
				$ipv4 = gethostbynamel( $host );
				if ( is_array( $ipv4 ) ) {
					$addresses = array_merge( $addresses, $ipv4 );
				}
			}
			if ( function_exists( 'dns_get_record' ) && defined( 'DNS_AAAA' ) ) {
				$ipv6 = dns_get_record( $host, DNS_AAAA );
				if ( is_array( $ipv6 ) ) {
					foreach ( $ipv6 as $record ) {
						if ( isset( $record['ipv6'] ) ) {
							$addresses[] = $record['ipv6'];
						}
					}
				}
			}
		}
		$addresses = apply_filters( 'witen_collector_enforcement_addresses', $addresses, $host );
		$addresses = self::valid_addresses( is_array( $addresses ) ? $addresses : [] );
		if ( $addresses === [] ) {
			return;
		}
		update_option( self::COLLECTOR_ADDRESS_CACHE_OPTION, [
			'host'        => $host,
			'ips'         => self::valid_addresses( array_merge( $addresses, $cached['ips'] ?? [] ) ),
			'resolved_at' => $now,
		], false );
	}

	private function is_collector_ip_protected( string $ip ): bool {
		$addresses = $this->collector_enforcement_addresses();
		return $addresses === null || in_array( $ip, $addresses, true );
	}

	private static function valid_ip_or_cidr( string $value ): bool {
		$parts = explode( '/', $value );
		if ( count( $parts ) > 2 || filter_var( $parts[0], FILTER_VALIDATE_IP ) === false ) {
			return false;
		}
		if ( count( $parts ) === 1 ) {
			return true;
		}
		if ( $parts[1] === '' || ! ctype_digit( $parts[1] ) ) {
			return false;
		}
		$maximum = strpos( $parts[0], ':' ) === false ? 32 : 128;
		return (int) $parts[1] <= $maximum;
	}

	private static function ip_in_cidr( string $ip, string $cidr ): bool {
		$parts = explode( '/', $cidr, 2 );
		$network = $parts[0];
		$ip_binary = @inet_pton( $ip );
		$network_binary = @inet_pton( $network );
		if ( $ip_binary === false || $network_binary === false || strlen( $ip_binary ) !== strlen( $network_binary ) ) {
			return false;
		}
		$bits = isset( $parts[1] ) ? (int) $parts[1] : strlen( $ip_binary ) * 8;
		$bytes = intdiv( $bits, 8 );
		$remaining = $bits % 8;
		if ( $bytes > 0 && substr( $ip_binary, 0, $bytes ) !== substr( $network_binary, 0, $bytes ) ) {
			return false;
		}
		if ( $remaining === 0 ) {
			return true;
		}
		$mask = ( 0xff << ( 8 - $remaining ) ) & 0xff;
		return ( ord( $ip_binary[ $bytes ] ) & $mask ) === ( ord( $network_binary[ $bytes ] ) & $mask );
	}

	/** Whether an address is allowlisted here or by a Witen-managed range. */
	public function is_allowlisted_address( string $ip ): bool {
		return $this->is_allowlisted( $ip );
	}

	private function is_allowlisted( string $ip ): bool {
		if ( isset( $this->allowlist[ $ip ] ) ) {
			return true;
		}
		// Stored entries are canonical; compare every other spelling of the address as that form.
		$canonical = Witen_Network_Address::canonical( $ip );
		if ( $canonical === null ) {
			return false;
		}
		if ( $canonical !== $ip ) {
			if ( isset( $this->allowlist[ $canonical ] ) ) {
				return true;
			}
			$ip = $canonical;
		}
		foreach ( array_keys( $this->managed_allowlist ) as $cidr ) {
			if ( self::ip_in_cidr( $ip, $cidr ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * @param string[] $ips
	 * @return array<string,int>
	 */
	private function allowlist_for_ips( array $ips ): array {
		$effective = $this->allowlist;
		foreach ( $ips as $ip ) {
			if ( is_string( $ip ) && $this->is_allowlisted( $ip ) ) {
				$effective[ $ip ] = $effective[ $ip ] ?? time();
			}
		}
		return $effective;
	}

	private function refresh_htaccess_enforcement(): void {
        if ( ! Witen_Network_Policy::is_shared_file_owner() ) { return; }
		if ( (bool) get_option( self::HTACCESS_ENFORCEMENT_OPTION, false ) ) {
			$this->write_htaccess_rules();
		}
	}

	/** Addresses matched by one RewriteCond line. Keeps every line far below Apache 2.2's 8190-byte limit. */
	const BLOCKLIST_ADDRESSES_PER_LINE = 40;

	/**
	 * Build the .htaccess directive lines that refuse a list of addresses.
	 *
	 * The rules can only deny. They are mod_rewrite conditions on the client address and one
	 * rule that answers 403:
	 *
	 *     RewriteCond %{REMOTE_ADDR} ^(203\.0\.113\.7|2001:db8::1)$ [NC,OR]
	 *     RewriteCond %{REMOTE_ADDR} ^(198\.51\.100\.2)$ [NC]
	 *     RewriteRule ^ - [F]
	 *
	 * Before, the block was "<RequireAll> Require all granted, Require not ip ..." (Apache 2.4)
	 * or "Order allow,deny / Allow from all / Deny from ..." (2.2). Both grant: in a .htaccess
	 * file they replace or join the access rules set for the same folder, so every unlisted
	 * visitor got past a password prompt or an address restriction there.
	 *
	 * No authorization directive is safe in a file Witen does not own. mod_rewrite takes no
	 * part in authorization: [F] refuses a request, and a request it does not match is decided
	 * exactly as it was without these lines. One form serves Apache 2.2, 2.4, and LiteSpeed.
	 *
	 * Limits, which fail open here while the PHP check still refuses the address: no
	 * mod_rewrite, a folder with its own rewrite rules, and IPv6 matched as compressed text.
	 *
	 * @param string[] $ips List of IP addresses to block.
	 * @return string[] .htaccess directive lines, or none when no address is valid.
	 */
	public static function build_blocklist_rules( array $ips ): array {
		$patterns = [];
		foreach ( $ips as $ip ) {
			$address = is_string( $ip ) ? Witen_Network_Address::canonical( $ip ) : null;
			// Only digits, hex letters, colons, and dots ever reach the file.
			if ( $address !== null && preg_match( '/^[0-9a-f:.]{2,45}$/D', $address ) === 1 ) {
				$patterns[ $address ] = str_replace( '.', '\.', $address );
			}
		}
		if ( $patterns === [] ) {
			return [];
		}

		$rules = [ '<IfModule mod_rewrite.c>', '    RewriteEngine On' ];
		$lines = array_chunk( array_values( $patterns ), self::BLOCKLIST_ADDRESSES_PER_LINE );
		foreach ( $lines as $index => $line ) {
			$rules[] = '    RewriteCond %{REMOTE_ADDR} ^(' . implode( '|', $line ) . ')$ ' . ( $index === count( $lines ) - 1 ? '[NC]' : '[NC,OR]' );
		}
		$rules[] = '    RewriteRule ^ - [F]';
		$rules[] = '</IfModule>';
		return $rules;
	}

    // ----------------------------------------------------------------
    // Login names stay private
    // ----------------------------------------------------------------

    /** On unless the owner turned it off: nothing here changes a page a real site shows. */
    const HIDE_LOGIN_NAMES_OPTION = 'witen_hide_login_names';
    /** Off unless the owner turns it on: author pages are real public pages on many sites. */
    const HIDE_AUTHOR_PAGES_OPTION = 'witen_hide_author_pages';

    public static function hides_login_names(): bool {
        return (bool) get_option( self::HIDE_LOGIN_NAMES_OPTION, true );
    }

    public static function hides_author_pages(): bool {
        return (bool) get_option( self::HIDE_AUTHOR_PAGES_OPTION, false );
    }

    /**
     * Whether this request may see who the site's users are. Anyone who can list users may,
     * and so may anyone who can edit posts: the editor asks for the author list.
     */
    private static function visitor_may_see_users(): bool {
        return is_user_logged_in() && ( current_user_can( 'list_users' ) || current_user_can( 'edit_posts' ) );
    }

    /**
     * Answer a front-end request that asks for a user by number (?author=1, on any path, in
     * any spelling) with the theme's "not found" page. WordPress would show that user's
     * archive, or redirect to /author/<name>/, and by default that name is the login name.
     * With pretty permalinks nothing on a site links to an author by number, so nothing
     * legitimate changes. With plain permalinks see below.
     *
     * @param object $wp The WordPress request object (WP).
     * @return void
     */
    public function hide_author_number_queries( $wp ) {
        if ( ! self::hides_login_names() || is_admin() || self::visitor_may_see_users() || ! is_object( $wp ) || ! isset( $wp->query_vars ) || ! is_array( $wp->query_vars ) ) {
            return;
        }
        // A REST request filters posts by author number without naming anyone; the users
        // routes themselves are answered by hide_rest_users().
        if ( ! empty( $wp->query_vars['rest_route'] ) ) {
            return;
        }
        // Both what WordPress parsed and what was sent: a list (author[]=1) is not a public
        // query variable's usual shape, and must not slip through by being dropped here and
        // read from the request somewhere else.
        // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read-only check of a public query variable
        $sent = isset( $_GET['author'] ) ? map_deep( wp_unslash( $_GET['author'] ), 'sanitize_text_field' ) : null;
        if ( ! Witen_Request_Classifier::author_query_names_a_number( $wp->query_vars['author'] ?? null )
            && ! Witen_Request_Classifier::author_query_names_a_number( $sent ) ) {
            return;
        }
        // With plain permalinks ?author=N is the author page itself, and every byline links
        // to it. An account with published posts keeps its page (unless the owner hides author
        // pages); an account that never published has no byline and no reason to be found.
        if ( ! self::hides_author_pages() && get_option( 'permalink_structure', '' ) === '' ) {
            $only = is_scalar( $sent ) ? trim( (string) $sent ) : '';
            if ( ctype_digit( $only ) && strlen( $only ) <= 10 && (int) $only > 0
                && function_exists( 'count_user_posts' ) && (int) count_user_posts( (int) $only, 'post', true ) > 0 ) {
                return;
            }
        }
        // The same thing WordPress does for an address that matches nothing.
        $wp->query_vars = [ 'error' => '404' ];
    }

    /**
     * Answer the REST users routes as if they did not exist, for visitors who may not see
     * users. Covers the list, one user, and searches, however the route was reached,
     * including the author embedded in a post (?_embed).
     *
     * @param mixed $result
     * @param mixed $server
     * @param mixed $request
     * @return mixed
     */
    public function hide_rest_users( $result, $server = null, $request = null ) {
        if ( $result !== null || ! self::hides_login_names() || self::visitor_may_see_users()
            || ! is_object( $request ) || ! method_exists( $request, 'get_route' ) ) {
            return $result;
        }
        $route = $request->get_route();
        if ( ! is_string( $route ) || ! Witen_Request_Classifier::rest_route_lists_users( $route ) ) {
            return $result;
        }
        // The words and code WordPress uses for a route that does not exist.
        return new WP_Error( 'rest_no_route', __( 'No route was found matching the URL and request method.', 'witen-blocker' ), [ 'status' => 404 ] );
    }

    /**
     * Leave the author out of the oEmbed card other sites fetch: its address ends in the
     * author's name.
     *
     * @param mixed $data
     * @return mixed
     */
    public function hide_oembed_author( $data ) {
        if ( is_array( $data ) && self::hides_login_names() ) {
            unset( $data['author_name'], $data['author_url'] );
        }
        return $data;
    }

    /** Sign-in errors that say whether the account exists. */
    const LOGIN_ERRORS_THAT_NAME_ACCOUNTS = [ 'invalid_username', 'invalid_email', 'incorrect_password', 'invalidcombo' ];

    /**
     * Give one answer for an unknown name and for a wrong password, on the login screen and
     * for application passwords alike. WordPress says "the username X is not registered" for
     * one and "the password for X is incorrect" for the other, which tells a guesser which
     * names are accounts. XML-RPC already gives one answer. Two-factor, lockout, and empty
     * field messages are left as they are.
     *
     * @param mixed $user
     * @return mixed
     */
    public function uniform_login_error( $user ) {
        if ( ! $user instanceof WP_Error || ! self::hides_login_names() ) {
            return $user;
        }
        $codes = $user->get_error_codes();
        if ( $codes === [] || array_diff( $codes, self::LOGIN_ERRORS_THAT_NAME_ACCOUNTS ) !== [] ) {
            return $user;
        }
        // The code stays one WordPress and other plugins already know how to treat.
        return new WP_Error( 'incorrect_password', __( '<strong>Error:</strong> The username or password is incorrect.', 'witen-blocker' ) );
    }

    /**
     * Answer a password-reset request for a name that is not an account the way WordPress
     * answers one that is: "check your email". Otherwise "there is no account with that
     * username" turns the reset form into a list of who has an account.
     *
     * @param mixed $errors
     * @param mixed $user_data
     * @return void
     */
    public function uniform_lost_password_answer( $errors, $user_data = null ) {
        if ( ! self::hides_login_names() || is_user_logged_in() || $user_data instanceof WP_User
            || ( defined( 'REST_REQUEST' ) && REST_REQUEST ) || ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST ) || wp_doing_ajax() ) {
            return;
        }
        // An empty field, or another plugin's refusal, is still shown.
        if ( $errors instanceof WP_Error && array_diff( $errors->get_error_codes(), self::LOGIN_ERRORS_THAT_NAME_ACCOUNTS ) !== [] ) {
            return;
        }
        // phpcs:ignore WordPress.Security.NonceVerification.Missing -- core's reset form has no nonce; nothing is changed here
        $submitted = isset( $_POST['user_login'] ) && is_string( $_POST['user_login'] ) ? trim( sanitize_text_field( wp_unslash( $_POST['user_login'] ) ) ) : '';
        if ( $submitted === '' ) {
            return;
        }
        wp_safe_redirect( wp_login_url() . ( strpos( wp_login_url(), '?' ) === false ? '?' : '&' ) . 'checkemail=confirm' );
        exit;
    }

    /**
     * Optional: answer author pages (/author/<name>/) with "not found" for visitors.
     *
     * @return void
     */
    public function hide_author_archives() {
        if ( ! self::hides_author_pages() || self::visitor_may_see_users() || ! function_exists( 'is_author' ) || ! is_author() ) {
            return;
        }
        global $wp_query;
        if ( is_object( $wp_query ) && method_exists( $wp_query, 'set_404' ) ) {
            $wp_query->set_404();
        }
        status_header( 404 );
        nocache_headers();
    }

    /**
     * Optional: leave users out of the sitemap, which lists every author page.
     *
     * @param mixed $provider
     * @param mixed $name
     * @return mixed
     */
    public function hide_user_sitemap( $provider, $name = '' ) {
        return $name === 'users' && self::hides_author_pages() ? false : $provider;
    }

    /**
     * Optional: leave the author's name out of feeds. Pages are untouched: only feeds.
     *
     * @param mixed $name
     * @return mixed
     */
    public function hide_feed_author( $name ) {
        return self::hides_author_pages() && function_exists( 'is_feed' ) && is_feed() ? '' : $name;
    }

    /**
     * Accounts that can publish and whose public author address is their login name, which
     * is how WordPress creates every account. For the settings page's advice.
     *
     * @return int
     */
    public static function authors_whose_address_is_their_login(): int {
        if ( ! function_exists( 'get_users' ) ) {
            return 0;
        }
        $count = 0;
        foreach ( get_users( [ 'capability' => 'edit_posts', 'number' => 200, 'fields' => [ 'user_login', 'user_nicename' ] ] ) as $user ) {
            if ( is_object( $user ) && isset( $user->user_login, $user->user_nicename )
                && sanitize_title( (string) $user->user_login ) === (string) $user->user_nicename ) {
                $count++;
            }
        }
        return $count;
    }

    // ----------------------------------------------------------------
    // Login Page Rename
    // ----------------------------------------------------------------

	/** wp-admin entry points that visitors who are not signed in may call. */
	const LOGIN_RENAME_OPEN_ADMIN_SCRIPTS = [ 'admin-ajax.php', 'admin-post.php' ];

	/**
	 * Names a renamed login may not take: WordPress's own paths, and the names WordPress
	 * itself redirects to the login page, which are the first ones anyone tries.
	 */
	const LOGIN_RENAME_RESERVED = [
		'wp-admin', 'wp-login', 'wp-content', 'wp-includes', 'wp-json', 'wp-cron', 'wp-signup', 'wp-activate',
		'xmlrpc', 'index', 'admin', 'login', 'dashboard', 'feed', 'rss', 'rss2', 'rdf', 'atom', 'comments',
		'embed', 'page', 'search', 'author', 'category', 'tag', 'robots', 'favicon', 'sitemap',
	];

	/**
	 * Whether this site's addresses can carry a renamed login. A plain or index.php permalink
	 * structure never routes /name to WordPress, so the renamed page would not exist.
	 */
	public static function permalinks_support_login_rename(): bool {
		$structure = get_option( 'permalink_structure', '' );
		return is_string( $structure ) && $structure !== '' && stripos( $structure, '/index.php' ) !== 0;
	}

	/**
	 * Why $slug cannot be the login's name, or null when it can.
	 */
	public static function login_slug_refusal( string $slug ): ?string {
		if ( ! preg_match( '/\A[a-zA-Z0-9_-]{1,64}\z/', $slug ) ) {
			return 'Login slug can only contain letters, numbers, hyphens, and underscores, and at most 64 of them.';
		}
		if ( ! self::permalinks_support_login_rename() ) {
			return 'The login page can only be renamed on a site that uses pretty permalinks. Choose a permalink structure other than Plain under Settings, Permalinks, then try again.';
		}
		if ( in_array( strtolower( $slug ), self::LOGIN_RENAME_RESERVED, true ) ) {
			return 'That name is one WordPress uses itself or is the first one an attacker would try. Choose another.';
		}
		if ( function_exists( 'get_page_by_path' ) && get_page_by_path( $slug, 'OBJECT', [ 'page', 'post' ] ) !== null ) {
			return 'A page or post already uses that address. Choose another name.';
		}
		return null;
	}

	/**
	 * The login's new name while the rename is in force, or '' when it is not. A saved name
	 * stops applying the moment the site's permalinks can no longer route it, so that turning
	 * permalinks off cannot leave a site with no reachable login page.
	 */
	private function active_login_slug(): string {
		$slug = get_option( self::OPTION_PREFIX . 'login_slug', '' );
		if ( ! is_string( $slug ) || ! preg_match( '/\A[a-zA-Z0-9_-]{1,64}\z/', $slug ) || ! self::permalinks_support_login_rename() ) {
			return '';
		}
		return $slug;
	}

	/** The path of this request as the visitor sent it, without the query. */
	private static function request_path(): string {
		$path = wp_parse_url( self::server_text( 'REQUEST_URI' ), PHP_URL_PATH );
		return is_string( $path ) ? $path : '';
	}

	/**
	 * Whether this request is for the renamed login: its path is the site's home path followed
	 * by the name, exactly. Nothing a visitor adds to the query can make another path the login.
	 */
	private function request_is_renamed_login( string $slug ): bool {
		$home = wp_parse_url( home_url( '/' ), PHP_URL_PATH );
		$home = is_string( $home ) ? trim( $home, '/' ) : '';
		$expected = ( $home === '' ? '' : '/' . $home ) . '/' . $slug;
		$path = self::request_path();
		return $path === $expected || $path === $expected . '/';
	}

	/**
	 * @return void
	 */
	public function add_login_rewrite_rules() {
		$slug = $this->active_login_slug();
		if ( $slug === '' ) {
			return;
		}
		// WordPress would otherwise send /login, /admin, and /dashboard to the login page,
		// which tells anyone who asks where the renamed page is.
		remove_action( 'template_redirect', 'wp_redirect_admin_locations', 1000 );
		if ( ! function_exists( 'add_rewrite_rule' ) ) {
			return;
		}
		// The rule only keeps WordPress from answering the renamed page with a 404 status.
		// witen_login is not a registered query variable, so WordPress drops it, and
		// /?witen_login=1 opens nothing: maybe_serve_login() decides by the request path.
		add_rewrite_rule( '^' . preg_quote( $slug, '/' ) . '/?$', 'index.php?witen_login=1', 'top' );
	}

	/**
	 * @return void
	 */
	public function maybe_serve_login() {
		$slug = $this->active_login_slug();
		if ( $slug === '' || ! $this->request_is_renamed_login( $slug ) ) {
			return;
		}
		if ( function_exists( 'status_header' ) ) {
			status_header( 200 );
		}
		$this->serve_login_page();
	}

	/** @var (callable(): void)|null Stands in for including wp-login.php, for tests. */
	private static $login_page_runner = null;

	/** @param (callable(): void)|null $runner */
	public static function set_login_page_runner( ?callable $runner ): void {
		self::$login_page_runner = $runner;
	}

	/** Run WordPress's own login page for this request. */
	private function serve_login_page(): void {
		if ( self::$login_page_runner !== null ) {
			( self::$login_page_runner )();
			return;
		}
		// wp-login.php reads and sets these in the global scope, as when it is requested directly.
		global $error, $interim_login, $action, $user_login;
		require_once ABSPATH . 'wp-login.php';
		exit;
	}

	/**
	 * While the login is renamed, answer the two requests that would give the new name away
	 * or bypass it: wp-login.php itself, and wp-admin for a visitor who is not signed in,
	 * which WordPress would otherwise redirect to the login page.
	 *
	 * @return void
	 */
	public function maybe_block_login_access() {
		$slug = $this->active_login_slug();
		if ( $slug === '' ) {
			return;
		}
		$path = self::request_path();
		if ( stripos( $path, '/wp-login.php' ) !== false ) {
			if ( function_exists( 'wp_safe_redirect' ) ) {
				wp_safe_redirect( home_url(), 302 );
				exit;
			}
		}
		if ( ! is_admin() || is_user_logged_in() ) {
			return;
		}
		if ( in_array( strtolower( basename( $path ) ), self::LOGIN_RENAME_OPEN_ADMIN_SCRIPTS, true ) ) {
			return;
		}
		status_header( 404 );
		nocache_headers();
		wp_die( 'Not found.', 'Not found', [ 'response' => 404 ] );
	}

	/**
	 * @param string $url
	 * @param string $path
	 * @param string|null $scheme
	 * @param int|null $blog_id
	 * @return string
	 */
	public function filter_login_url( $url, $path = '', $scheme = null, $blog_id = null ) {
		$slug = $this->active_login_slug();
		if ( $slug === '' ) {
			return $url;
		}
		if ( strpos( $url, 'wp-login.php' ) === false ) {
			return $url;
		}
		return $this->rewrite_login_url( $url, $slug );
	}

	/**
	 * @param string $location
	 * @param int $status
	 * @return string
	 */
	public function filter_login_redirect( $location, $status = 302 ) {
		$slug = $this->active_login_slug();
		if ( $slug === '' ) {
			return $location;
		}
		if ( strpos( $location, 'wp-login.php' ) === false ) {
			return $location;
		}
		return $this->rewrite_login_url( $location, $slug );
	}

	/**
	 * @param string $login_url
	 * @param string $redirect
	 * @param bool $force_reauth
	 * @return string
	 */
	public function filter_wp_login_url( $login_url, $redirect = '', $force_reauth = false ) {
		$slug = $this->active_login_slug();
		if ( $slug === '' ) {
			return $login_url;
		}
		return $this->rewrite_login_url( $login_url, $slug );
	}

	/**
	 * Rewrite a wp-login.php URL to the custom login slug, preserving the
	 * original query string and fragment (e.g. action=lostpassword, #login).
	 */
	private function rewrite_login_url( string $url, string $slug ): string {
		$parsed = wp_parse_url( $url );
		if ( ! is_array( $parsed ) ) {
			return home_url( '/' . $slug );
		}

		$new = home_url( '/' . $slug );

		if ( ! empty( $parsed['query'] ) ) {
			if ( function_exists( 'add_query_arg' ) ) {
				$new = add_query_arg( $parsed['query'], $new );
			} else {
				$new .= ( strpos( $new, '?' ) === false ? '?' : '&' ) . $parsed['query'];
			}
		}

		if ( ! empty( $parsed['fragment'] ) ) {
			$new .= '#' . $parsed['fragment'];
		}

		return $new;
	}

    // ----------------------------------------------------------------
    // Network Stats (collector endpoint for dashboard widgets)
    // ----------------------------------------------------------------

    /**
     * Fetch aggregate network statistics from the collector.
     * Optionally includes per-sensor contribution data.
     *
     * @return array<string,mixed>|null Decoded JSON response on success, null on failure.
     */
    public function fetch_network_stats(): ?array {
        if ( $this->is_using_socket() ) {
            return null;
        }
        $cached = get_option( self::NETWORK_STATS_OPTION, [] );
        return is_array( $cached ) && ! empty( $cached ) ? $cached : null;
    }

    /** Refresh the dashboard cache from background maintenance only. */
    private function refresh_network_stats(): void {
        if ( $this->is_using_socket() ) {
            delete_option( self::NETWORK_STATS_OPTION );
            return;
        }
        if ( $this->client === null ) {
            return;
        }

        // Enrollment registers the WordPress site ID as the collector sensor
        // identity. The local node UUID is report metadata and is not owned by
        // the sensor credential, so using it here causes a 403 response.
        $stats = $this->client->fetchNetworkStats( $this->site_id );
        if ( is_array( $stats ) && ! empty( $stats ) ) {
            update_option( self::NETWORK_STATS_OPTION, $stats, false );
        }
    }

    // ----------------------------------------------------------------
    // Getters (used by admin and tests)
    // ----------------------------------------------------------------

    /**
     * @return array<string,int>
     */
    public function get_bad_ips(): array {
        return $this->manual_blocks + $this->bad_ips;
    }

    /** Whether Warden blocks this address at the firewall, where WordPress cannot lift it. */
    public function is_firewall_enforced( string $ip ): bool {
        $ip = Witen_Network_Address::canonical( $ip ) ?? $ip;
        return $this->using_socket && isset( $this->bad_ips[ $ip ] );
    }

    public function is_manual_block( string $ip ): bool {
        return isset( $this->manual_blocks[ Witen_Network_Address::canonical( $ip ) ?? $ip ] );
    }

    /**
     * Return installed IP blocks with provenance without changing the compact
     * timestamp maps used on the request hot path.
     *
     * @return array<string,array{timestamp:int,sources:string[]}>
     */
    public function get_blocked_ip_entries(): array {
        $entries = [];
        foreach ( $this->bad_ips as $ip => $timestamp ) {
            if ( is_string( $ip ) && filter_var( $ip, FILTER_VALIDATE_IP ) ) {
                $entries[ $ip ] = [
                    'timestamp' => is_numeric( $timestamp ) ? (int) $timestamp : 0,
                    'sources'   => [ $this->using_socket ? self::WARDEN_FEED_LABEL : 'Witen feed' ],
                ];
            }
        }
        foreach ( $this->manual_blocks as $ip => $timestamp ) {
            if ( ! is_string( $ip ) || ! filter_var( $ip, FILTER_VALIDATE_IP ) ) {
                continue;
            }
            $seen = is_numeric( $timestamp ) ? (int) $timestamp : 0;
            if ( ! isset( $entries[ $ip ] ) ) {
                $entries[ $ip ] = [ 'timestamp' => $seen, 'sources' => [] ];
            } elseif ( $seen > 0 && ( $entries[ $ip ]['timestamp'] === 0 || $seen < $entries[ $ip ]['timestamp'] ) ) {
                $entries[ $ip ]['timestamp'] = $seen;
            }
            array_unshift( $entries[ $ip ]['sources'], 'Local / manual' );
            $entries[ $ip ]['sources'] = array_values( array_unique( $entries[ $ip ]['sources'] ) );
        }
        return $entries;
    }

    const WARDEN_FEED_LABEL = 'Witen feed via Warden firewall';

    /** Map enforcement reasons to stable, user-facing provenance labels. */
    public static function block_source_label( string $reason ): string {
        $labels = [
            'manual_block' => 'Local / manual',
            'local_ban' => 'Local login defense',
            'blocklist_match' => 'Witen feed',
            'user_bot_block' => 'Disallowed bot policy',
            'user_agent_missing' => 'Missing User-Agent policy',
            'fake_crawler' => 'Fake crawler defense',
            'tor_exit_policy' => 'Tor exit-node policy',
            Witen_Request_Classifier::BATCH_EXPLOIT_REASON => 'Local request defense',
        ];
        return $labels[ $reason ] ?? 'Local request defense';
    }

    /**
     * @return array<string,int>
     */
    public function get_allowlist(): array {
        return $this->allowlist;
    }

	/** @return array<string,string> */
	public function get_allowlist_labels(): array {
		return $this->allowlist_labels;
	}

    /**
     * @return array<array-key,array<string,mixed>>
     */
    public function get_recent_blocks(): array {
        return $this->recent_blocks;
    }

    /**
     * @return array<array-key,array<string,mixed>>
     */
    public function get_recent_events(): array {
        return $this->recent_events;
    }

    public function get_blocks_total(): int {
        return $this->blocks_total;
    }

    public function get_events_reported(): int {
        return $this->events_reported;
    }

    /**
     * @return array<string,int>
     */
    public function get_blocks_by_date(): array {
        return $this->blocks_by_date;
    }

    /** Host-provisioned credentials are separate from the hosted service key. */
    public function get_warden_credential_file(): string {
        if ( defined( 'WITEN_WARDEN_CREDENTIAL_FILES' ) && is_array( WITEN_WARDEN_CREDENTIAL_FILES ) ) {
            $path = WITEN_WARDEN_CREDENTIAL_FILES[ get_current_blog_id() ] ?? '';
        } else {
            $path = defined( 'WITEN_WARDEN_CREDENTIAL_FILE' ) ? WITEN_WARDEN_CREDENTIAL_FILE : getenv( 'WITEN_WARDEN_CREDENTIAL_FILE' );
        }
        if ( ! is_string( $path ) || $path === '' ) {
            return '';
        }
        $resolved = realpath( $path );
        $root = realpath( ABSPATH );
        if ( $resolved !== false && $root !== false && str_starts_with( $resolved, $root . DIRECTORY_SEPARATOR ) ) {
            throw new \RuntimeException( 'Keep the Warden credential outside the WordPress web root.' );
        }
        return $path;
    }

	public function get_socket_path(): string {
		return $this->socket_path;
	}

	public function get_collector_url(): string {
		return $this->collector_url;
	}

	public function get_api_key(): string {
		return $this->api_key;
	}

	public function get_site_id(): string {
		return $this->site_id;
	}

	public function get_last_sync(): int {
		return $this->last_sync;
	}

	public function get_last_block_time(): int {
		return $this->last_block_time;
	}

    public function is_using_socket(): bool {
        return $this->using_socket;
    }

    public function is_htaccess_enforcement_active(): bool {
        return ! $this->using_socket && (bool) get_option( self::HTACCESS_ENFORCEMENT_OPTION, false );
    }

    public function get_license_tier(): string {
        return $this->license_tier !== '' ? $this->license_tier : 'free';
    }

    public function is_pro(): bool {
        return $this->license_tier === 'pro' || $this->license_tier === 'selfhost' || $this->license_tier === 'admin';
    }

    /**
     * Mirrors the collector's entitlement: the WordPress profile is on every
     * plan, SSH and global come with any paid plan (Growth maps to the
     * starter tier), and correlated is Pro and above.
     */
    public function can_use_blocklist_profile( string $profile ): bool {
        switch ( $profile ) {
            case 'wordpress':
                return true;
            case 'ssh':
            case 'global':
                return $this->is_pro() || $this->license_tier === 'starter';
            case 'correlated':
                return $this->is_pro();
            default:
                return false;
        }
    }

    public function has_feature( string $feature ): bool {
        return isset( $this->license_features[ $feature ] ) && $this->license_features[ $feature ];
    }

    /** Availability of hosted backup storage, not the local editor or backups. */
    public function can_use_htaccess_backups(): bool {
        return $this->has_feature( 'htaccess_backups' ) || $this->is_pro();
    }

    /**
     * Fetch feature flags and license tier from the collector.
     * Called on plugin init to populate license state.
     *
     * @return bool True if features were fetched successfully.
     */
    public function fetch_features(): bool {
        if ( $this->client === null ) {
            return false;
        }

        $data = $this->client->fetchFeatures();
        // Only an answer that names a plan changes the plan. A failed call, an error page,
        // or a document with no tier leaves the last known plan in place.
        $tier = is_array( $data ) ? ( $data['tier'] ?? null ) : null;
        if ( ! is_string( $tier ) || preg_match( '/^[A-Za-z0-9_-]{1,32}$/D', $tier ) !== 1 ) {
            return false;
        }

        $this->license_tier     = $tier;
        $this->license_features = is_array( $data['features'] ?? null ) ? $data['features'] : [];
        return true;
    }

    /** The last plan the Collector confirmed, with when it did. */
    const FEATURES_LAST_KNOWN_OPTION = 'witen_features_last_known';
    /** How long the last confirmed plan stands while the Collector cannot be asked. */
    const FEATURES_LAST_KNOWN_MAX_AGE = DAY_IN_SECONDS;
    /** How soon a failed plan check is tried again. */
    const FEATURES_RETRY_SEC = 5 * MINUTE_IN_SECONDS;

    /**
     * Refresh collector entitlements at most hourly. Request handling uses the
     * last known value when the collector is slow or unavailable: the hourly
     * cache while it is fresh, then the last confirmed plan for up to
     * FEATURES_LAST_KNOWN_MAX_AGE since the Collector last answered. After that
     * the site falls back to free until the Collector answers again.
     */
    private function load_cached_features(): void {
        $cached = get_transient( self::OPTION_PREFIX . 'features' );
        if ( ! is_array( $cached ) ) {
            $cached = $this->last_known_features( time() );
        }
        if ( is_array( $cached ) ) {
            $this->license_tier     = (string) ( $cached['tier'] ?? 'free' );
            $this->license_features = is_array( $cached['features'] ?? null ) ? $cached['features'] : [];
        }
    }

    /**
     * The last confirmed plan, while it is recent enough to stand in for an answer.
     *
     * @return array{tier:string,features:array<string,mixed>}|null
     */
    private function last_known_features( int $now ): ?array {
        $known = get_option( self::FEATURES_LAST_KNOWN_OPTION, null );
        if ( ! is_array( $known ) || ! is_string( $known['tier'] ?? null ) || ! is_int( $known['confirmed_at'] ?? null ) ) {
            return null;
        }
        $age = $now - $known['confirmed_at'];
        // A time in the future is a clock fault or a tampered row, never a longer lease.
        if ( $age < 0 || $age > self::FEATURES_LAST_KNOWN_MAX_AGE ) {
            return null;
        }
        return [ 'tier' => $known['tier'], 'features' => is_array( $known['features'] ?? null ) ? $known['features'] : [] ];
    }

    private function refresh_features_if_due(): void {
        if ( $this->using_socket || get_transient( self::OPTION_PREFIX . 'features_refresh_lock' ) ) {
            return;
        }
        set_transient( self::OPTION_PREFIX . 'features_refresh_lock', 1, HOUR_IN_SECONDS );
        if ( $this->fetch_features() ) {
            $this->apply_tier_sync_interval();
            $confirmed = [
                'tier'     => $this->license_tier,
                'features' => $this->license_features,
            ];
            set_transient( self::OPTION_PREFIX . 'features', $confirmed, HOUR_IN_SECONDS );
            update_option( self::FEATURES_LAST_KNOWN_OPTION, $confirmed + [ 'confirmed_at' => time() ], false );
            return;
        }
        // No answer: the plan loaded for this request stands, and later requests keep the
        // last confirmed plan (see load_cached_features()). Ask again soon rather than in an
        // hour. One failed call used to drop a paid site to free until then.
        set_transient( self::OPTION_PREFIX . 'features_refresh_lock', 1, self::FEATURES_RETRY_SEC );
    }

    private function apply_tier_sync_interval(): void {
        $this->sync_interval = $this->is_pro()
            ? max( 300, $this->configured_sync_interval )
            : max( DAY_IN_SECONDS, $this->configured_sync_interval );
    }
}
