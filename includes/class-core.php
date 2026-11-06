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

    const MAX_RECENT_BLOCKS  = 100;
    const HOT_BLOCKLIST_SIZE = 1000;
    const EVENT_BUFFER_MAX   = 500;  // bound persistent retry storage
	const RECEIPT_BUFFER_MAX = 500;
    const EVENT_MAX_AGE_SEC  = 604800;
    const DB_VERSION         = '1.0.0';
	const PLUGIN_VERSION     = '0.6.55';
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
			$this->event_buffer = [];
			$this->receipt_buffer = [];
			set_transient( self::OPTION_PREFIX . 'event_buffer', [], 7 * DAY_IN_SECONDS );
			update_option( self::OPTION_PREFIX . 'receipt_buffer', [], false );
		}

		if ( self::server_text( 'REQUEST_METHOD' ) !== '' ) {
			$this->request_event_id = $this->generate_uuid_v7();
			add_action( 'send_headers', [ $this, 'emit_event_id_header' ], 1 );
		}
		$this->asn_enabled  = (bool) get_option( self::OPTION_PREFIX . 'asn_enabled', false );

		// Load audit log class for all requests.
		require_once __DIR__ . '/class-audit-log.php';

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
		add_action( 'query_vars',      [ $this, 'add_login_query_vars' ] );
		add_action( 'template_redirect', [ $this, 'maybe_serve_login' ], 1 );
		// Inspect resolved GET, POST and rewrite query variables before templates
		// can be selected. This local protection does not require enrollment.
		add_action( 'parse_request', [ $this, 'maybe_block_template_traversal' ], 0 );
		add_action( 'template_redirect', [ $this, 'maybe_block_template_traversal' ], 0 );
		add_filter( 'preprocess_comment', [ $this, 'maybe_block_comment_avatar_injection' ], 0 );
		add_filter( 'rest_pre_insert_comment', [ $this, 'maybe_block_rest_comment_avatar_injection' ], 0 );
		add_action( 'site_url',        [ $this, 'filter_login_url' ], 10, 4 );
		add_action( 'network_site_url', [ $this, 'filter_login_url' ], 10, 4 );
		add_action( 'wp_redirect',     [ $this, 'filter_login_redirect' ], 10, 2 );
		add_action( 'login_url',       [ $this, 'filter_wp_login_url' ], 10, 3 );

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
        if ( ! $this->shared_spam_enabled() || $this->spam_blocklist === null ) {
            return false;
        }
        $ip = $this->get_client_ip();
        return ! $this->is_localhost( $ip ) && $this->is_enforceable_target( $ip )
            && ! $this->is_allowlisted( $ip ) && $this->spam_blocklist->contains( $ip );
    }

    private function shared_spam_enabled(): bool {
        return ( $this->api_key !== '' || $this->using_socket ) && Witen_Spam::enabled() && (bool) get_option( 'witen_shared_spam_enabled', true );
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
    }

    /**
     * @return void
     */
    private function save_state() {
        set_transient( self::OPTION_PREFIX . 'state', [
            'bad_ips'        => $this->bad_ips,
            'allowlist'      => $this->allowlist,
            'blocks_total'   => $this->blocks_total,
            'blocks_by_date' => $this->blocks_by_date,
            'last_sync'      => $this->last_sync,
        ], DAY_IN_SECONDS );
        set_transient( self::OPTION_PREFIX . 'recent_blocks', $this->recent_blocks, DAY_IN_SECONDS );
        set_transient( self::OPTION_PREFIX . 'recent_events', $this->recent_events, DAY_IN_SECONDS );
        set_transient( self::OPTION_PREFIX . 'event_buffer', $this->event_buffer, 7 * DAY_IN_SECONDS );
        update_option( self::OPTION_PREFIX . 'blocks_by_date', $this->blocks_by_date );
        update_option( self::OPTION_PREFIX . 'blocks_total', $this->blocks_total );
        update_option( self::OPTION_PREFIX . 'events_reported', $this->events_reported, false );
        update_option( self::OPTION_PREFIX . 'last_sync', $this->last_sync );
        update_option( self::OPTION_PREFIX . 'blocklist', $this->bad_ips, false );
        update_option( self::OPTION_PREFIX . 'allowlist', $this->allowlist, false );
		update_option( self::OPTION_PREFIX . 'allowlist_labels', $this->allowlist_labels, false );
        update_option( self::OPTION_PREFIX . 'manual_blocks', $this->manual_blocks, false );
		update_option( self::OPTION_PREFIX . 'receipt_buffer', $this->receipt_buffer, false );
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
        $this->exchange_pending_enrollment();
        // Offline installations must not contact the hosted service before
        // the administrator supplies a credential or configures local Warden.
        if ( $this->api_key === '' && ! $this->using_socket ) { return; }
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
		$effective_allowlist = $this->allowlist_for_ips( array_keys( $incoming ) );
		$result = $state->reconcile(
            $this->bad_ips,
			$effective_allowlist,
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
        if ( $this->is_locally_banned( $ip ) ) {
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
            'classifier_hits' => $reason === Witen_Request_Classifier::TEMPLATE_TRAVERSAL_REASON ? [ [
                'classifier' => 'wordpress_template_traversal',
                'confidence' => 1.0,
                'attributes' => [
                    'cve' => 'CVE-2026-87902',
                    'signal' => 'template_path_traversal_attempt',
                ],
            ] ] : ( $reason === Witen_Request_Classifier::COMMENT_AVATAR_INJECTION_REASON ? [ [
                'classifier' => 'wordpress_comment_avatar_injection',
                'confidence' => 1.0,
                'attributes' => [
                    'cve' => 'CVE-2026-3844',
                    'signal' => 'comment_author_avatar_url_injection',
                ],
            ] ] : [] ),
        ] );
		$this->queue_decision_receipt( $ip, $reason, $now );

        $this->save_state();
    }

    // ----------------------------------------------------------------
    // Local Jail (WordPress-side login failure rate limiting)
    // ----------------------------------------------------------------

    private function is_locally_banned( string $ip ): bool {
        $bans = get_transient( self::TRANSIENT_LOCAL_BANS );
        if ( ! is_array( $bans ) ) {
            return false;
        }
        [ $bans, $is_banned, $changed ] = ( new Witen_Login_Defense() )->check_ban( $bans, $ip, time() );
        if ( $changed ) {
            set_transient( self::TRANSIENT_LOCAL_BANS, $bans, DAY_IN_SECONDS );
        }
        return $is_banned;
    }

    /**
     * @return void
     */
    private function apply_local_ban( string $ip ) {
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
        $bans = ( new Witen_Login_Defense() )->apply_ban( $bans, $ip, time(), $this->get_login_ban_sec() );
        set_transient( self::TRANSIENT_LOCAL_BANS, $bans, DAY_IN_SECONDS );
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
		$enforceable = $this->is_enforceable_target( $ip );
		// An allowlisted address is never locked out, so never ask Warden to firewall it.
		$enforcement_request = $enforceable && $this->using_socket && ! $this->is_allowlisted( $ip ) && $failure_count >= $this->get_login_max_failures() ? [
			'action'       => 'block',
			'reason'       => 'wordpress_login_threshold',
			'duration_sec' => $this->get_login_ban_sec(),
			'confidence'   => 1.0,
		] : null;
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
				'attributes' => [ 'result' => 'failure', 'user_exists' => $user_exists ? 'true' : 'false' ],
			] ],
			'enforcement_request' => $enforcement_request,
        ] );

        Witen_Audit_Log::log( 'login_failed', "Failed login attempt for {$submitted}", [
            'username' => $submitted,
        ] );

        if ( $enforceable && ! $this->using_socket && $failure_count >= $this->get_login_max_failures() ) {
            $this->apply_local_ban( $ip );
        }
    }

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
     * Count one failure against $ip, tagged with the guessed account. If lock contention
     * persists, fail secure by returning the ban threshold.
     */
    private function record_login_failure( string $ip, ?string $account_tag ): int {
        $count = $this->with_login_window_lock( function () use ( $ip, $account_tag ): int {
            $failures = get_transient( self::TRANSIENT_LOGIN_WINDOW );
            if ( ! is_array( $failures ) ) {
                $failures = [];
            }
            [ $failures, $count ] = ( new Witen_Login_Defense() )->record_failure(
                $failures,
                $ip,
                time(),
                $this->get_login_window_sec(),
                $account_tag
            );
            set_transient( self::TRANSIENT_LOGIN_WINDOW, $failures, DAY_IN_SECONDS );
            return $count;
        } );
        return $count ?? $this->get_login_max_failures();
    }

    /**
     * Clear only the signing-in account's failures for $ip. Failures against other accounts stay,
     * and a sign-in never lifts a local ban: bans expire on their own, which is stricter than the
     * SDK rule of lifting only when the remaining failures are below the limit. If the lock is
     * unavailable, nothing is cleared.
     */
    private function clear_account_login_failures( string $ip, ?string $account_tag ): void {
        // Most sign-ins follow no failure; skip the lock writes when there is nothing to clear.
        $stored = get_transient( self::TRANSIENT_LOGIN_WINDOW );
        if ( ! is_array( $stored ) || ! array_key_exists( $ip, $stored ) ) {
            return;
        }
        $this->with_login_window_lock( function () use ( $ip, $account_tag ): int {
            $failures = get_transient( self::TRANSIENT_LOGIN_WINDOW );
            if ( ! is_array( $failures ) || ! array_key_exists( $ip, $failures ) ) {
                return 0;
            }
            [ $cleared, $remaining ] = ( new Witen_Login_Defense() )->clear_account_failures(
                $failures,
                $ip,
                $account_tag,
                time(),
                $this->get_login_window_sec()
            );
            if ( $cleared !== $failures ) {
                set_transient( self::TRANSIENT_LOGIN_WINDOW, $cleared, DAY_IN_SECONDS );
            }
            return $remaining;
        } );
    }

    /**
     * Serialize the failure window's transient read-modify-write with an atomic option insert.
     * Returns null, without running $update, when the lock stays contended.
     *
     * @param callable():int $update
     */
    private function with_login_window_lock( callable $update ): ?int {
        $lock = self::OPTION_PREFIX . 'login_window_lock';
        $token = bin2hex( random_bytes( 16 ) );
        $acquired = false;
        for ( $attempt = 0; $attempt < 4; $attempt++ ) {
            if ( add_option( $lock, [ 'token' => $token, 'expires' => time() + 5 ], '', false ) ) {
                $acquired = true;
                break;
            }
            $held = get_option( $lock, [] );
            if ( is_array( $held ) && (int) ( $held['expires'] ?? 0 ) < time() ) {
                delete_option( $lock );
                continue;
            }
            usleep( 10000 );
        }
        if ( ! $acquired ) {
            return null;
        }

        try {
            return $update();
        } finally {
            $held = get_option( $lock, [] );
            if ( is_array( $held ) && hash_equals( $token, (string) ( $held['token'] ?? '' ) ) ) {
                delete_option( $lock );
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

        Witen_Audit_Log::log( 'xmlrpc_call', "XML-RPC call: {$method}", [
            'method' => $method,
        ] );
    }

    /**
     * @return void
     * @param int $comment_id
     * @param int|string $approved
     * @param array<string,mixed> $commentdata
     */
    public function on_comment_post( $comment_id, $approved, $commentdata ) {
        // The spam hook records our own detections once, after insertion.
        if ( $approved === 'spam' && Witen_Spam::get_reasons() !== [] ) {
            return;
        }
        $category = ( $approved === 'spam' ) ? 'http_comment_spam' : 'http_comment';
        $this->buffer_event( [
            'source'   => 'wordpress-plugin',
            'category' => $category,
            'ip'       => $this->get_client_ip(),
            'username' => $commentdata['comment_author'] ?? '',
        ] );

        $author = $commentdata['comment_author'] ?? 'unknown';
        Witen_Audit_Log::log( 'comment_posted', "Comment posted by {$author}", [
            'username'         => $author,
            'comment_id'       => $comment_id,
            'comment_approved' => $approved,
        ] );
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
        $this->buffer_event( [
            'source'         => 'wordpress-plugin',
            'category'       => $category,
            'ip'             => $this->get_client_ip(),
            'request_method' => self::server_text( 'REQUEST_METHOD', 'GET' ),
            'request_uri'    => $uri,
            'status_code'    => 404,
        ] );

        $ip = $this->get_client_ip();
        if ( $this->is_localhost( $ip ) || $this->is_allowlisted( $ip ) ) {
            return;
        }
        $immediate = in_array( $category, [ 'http_git_access', 'http_webshell_probe' ], true );
        if ( ! $immediate && ! $this->record_probe_threshold( $ip ) ) {
            return;
        }
        $this->apply_local_ban( $ip );
        $this->do_block( $ip, $immediate ? 'high_confidence_probe' : 'recon_probe_threshold' );

        Witen_Audit_Log::log( '404_probe', "Probe detected: {$uri}", [
            'uri' => $uri,
        ] );
    }

    /** Record a bounded per-address probe window and report threshold crossing. */
    private function record_probe_threshold( string $ip ): bool {
        $now = time();
        $key = self::OPTION_PREFIX . 'probe_window_' . hash( 'sha256', $ip );
        $stored = get_transient( $key );
        $timestamps = is_array( $stored ) ? $stored : [];
        $cutoff = $now - self::PROBE_WINDOW_SEC;
        $timestamps = array_values( array_filter( $timestamps, static function ( $timestamp ) use ( $cutoff, $now ): bool {
            return is_int( $timestamp ) && $timestamp > $cutoff && $timestamp <= $now;
        } ) );
        $timestamps[] = $now;
        $timestamps = array_slice( $timestamps, -self::PROBE_MAX_FAILURES );
        if ( count( $timestamps ) >= self::PROBE_MAX_FAILURES ) {
            delete_transient( $key );
            return true;
        }
        set_transient( $key, $timestamps, self::PROBE_WINDOW_SEC );
        return false;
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
            $this->event_buffer[] = $event;
            if ( count( $this->event_buffer ) > self::EVENT_BUFFER_MAX ) {
                $dropped = count( $this->event_buffer ) - self::EVENT_BUFFER_MAX;
                $this->event_buffer = array_slice( $this->event_buffer, -self::EVENT_BUFFER_MAX );
                $this->record_dropped_events( $dropped );
            }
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
        if ( $result !== null ) {
            $persisted = get_transient( self::OPTION_PREFIX . 'event_buffer' );
            $this->event_buffer = array_values( $this->remove_delivered_records( is_array( $persisted ) ? $persisted : $snapshot, $snapshot, $result ) );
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
		if ( count( $this->receipt_buffer ) > self::RECEIPT_BUFFER_MAX ) {
			$dropped = count( $this->receipt_buffer ) - self::RECEIPT_BUFFER_MAX;
			update_option( self::OPTION_PREFIX . 'receipt_queue_dropped_total', (int) get_option( self::OPTION_PREFIX . 'receipt_queue_dropped_total', 0 ) + $dropped, false );
			$this->receipt_buffer = array_slice( $this->receipt_buffer, -self::RECEIPT_BUFFER_MAX, null, true );
		}
		update_option( self::OPTION_PREFIX . 'receipt_buffer', $this->receipt_buffer, false );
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
        update_option( self::OPTION_PREFIX . 'receipt_buffer', $this->receipt_buffer, false );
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
            $persisted = get_option( self::OPTION_PREFIX . 'receipt_buffer', [] );
            $this->receipt_buffer = $this->remove_delivered_records( is_array( $persisted ) ? $persisted : $snapshot, $snapshot, $result );
        }
		update_option( self::OPTION_PREFIX . 'receipt_buffer', $this->receipt_buffer, false );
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

    public function block_ip( string $ip ): bool {
        $ip = trim( $ip );
        if ( ! filter_var( $ip, FILTER_VALIDATE_IP ) || $this->is_localhost( $ip ) ) {
            return false;
        }
		if ( $this->is_collector_ip_protected( $ip ) ) {
			return false;
		}
        unset( $this->allowlist[ $ip ] );
		unset( $this->allowlist_labels[ $ip ] );
        if ( ! isset( $this->manual_blocks[ $ip ] ) ) {
            $this->manual_blocks[ $ip ] = time();
        }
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
        unset( $this->bad_ips[ $ip ] );
        unset( $this->manual_blocks[ $ip ] );
        $this->save_state();
		$this->refresh_htaccess_enforcement();
        return true;
    }

    public function allowlist_ip( string $ip, string $label = '' ): bool {
        $ip = trim( $ip );
        if ( ! filter_var( $ip, FILTER_VALIDATE_IP ) ) {
            return false;
        }
        $this->allowlist[ $ip ] = time();
		$label = trim( sanitize_text_field( $label ) );
		$this->allowlist_labels[ $ip ] = substr( $label, 0, 200 );
        unset( $this->bad_ips[ $ip ] );
        unset( $this->manual_blocks[ $ip ] );
        $this->save_state();
		$this->refresh_htaccess_enforcement();
        return true;
    }

    public function unallowlist_ip( string $ip ): bool {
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

		if ( ! function_exists( 'insert_with_markers' ) ) {
			require_once ABSPATH . 'wp-admin/includes/misc.php';
		}
        // The selection may be ranked by recency, but Apache rule order has no
        // meaning. Stable ordering avoids rewrites on each catalog refresh.
        sort( $top_ips, SORT_STRING );
        $rules = self::build_blocklist_rules( $top_ips );
        $existing = is_file( $htaccess ) ? file_get_contents( $htaccess ) : '';
        if ( is_string( $existing ) && self::htaccess_rules_match( $existing, $rules ) ) {
            update_option( self::HTACCESS_ENFORCEMENT_OPTION, ! empty( $rules ), false );
            return;
        }
        $backup = $htaccess . '.witen.bak';
        $had_prior = is_file( $htaccess );
        // phpcs:ignore PluginCheck.CodeAnalysis.WriteFile.ABSPATHDetected -- recoverable backup for the explicitly enabled Apache enforcement file.
        if ( $had_prior && ! copy( $htaccess, $backup ) ) { return; }
        if ( ! insert_with_markers( $htaccess, 'Witen Blocklist', $rules ) ) { return; }

		$valid = $this->verify_htaccess_or_restore( $htaccess, $backup, $had_prior );
		update_option( self::HTACCESS_ENFORCEMENT_OPTION, $valid && ! empty( $rules ), false );
	}

    /**
     * @param array<int,string> $rules
     */
    private static function htaccess_rules_match( string $contents, array $rules ): bool {
        if ( substr_count( $contents, '# BEGIN Witen Blocklist' ) !== 1 || substr_count( $contents, '# END Witen Blocklist' ) !== 1 ) { return false; }
        if ( ! preg_match( '/^# BEGIN Witen Blocklist\r?\n(.*?)^# END Witen Blocklist\r?$/ms', $contents, $match ) ) { return false; }
        $current = array_values( array_filter( array_map( 'trim', explode( "\n", $match[1] ) ), static fn ( $line ) => $line !== '' && ! str_starts_with( $line, '#' ) ) );
        return $current === array_map( 'trim', $rules );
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

	/**
	 * Return Collector A/AAAA addresses, or null when an enrolled Collector
	 * cannot be resolved. Null deliberately pauses enforcement so a temporary
	 * DNS failure cannot turn the Collector into a ban target.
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

		$cached = get_option( self::COLLECTOR_ADDRESS_CACHE_OPTION, [] );
		$last_known = is_array( $cached ) && ( $cached['host'] ?? '' ) === $host && is_array( $cached['ips'] ?? null )
			? array_values( array_filter( $cached['ips'], static function ( $ip ) { return is_string( $ip ) && filter_var( $ip, FILTER_VALIDATE_IP ); } ) )
			: [];
		if ( ! empty( $last_known ) && (int) ( $cached['resolved_at'] ?? 0 ) >= time() - MINUTE_IN_SECONDS ) {
			return $last_known;
		}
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
		$addresses = apply_filters( 'witen_collector_enforcement_addresses', $addresses, $host );
		$addresses = array_values( array_unique( array_filter( is_array( $addresses ) ? $addresses : [], static function ( $ip ) {
			return is_string( $ip ) && filter_var( $ip, FILTER_VALIDATE_IP );
		} ) ) );
		if ( ! empty( $addresses ) ) {
			update_option( self::COLLECTOR_ADDRESS_CACHE_OPTION, [ 'host' => $host, 'ips' => array_values( array_unique( array_merge( $last_known, $addresses ) ) ), 'resolved_at' => time() ], false );
			return array_values( array_unique( array_merge( $last_known, $addresses ) ) );
		}
		return ! empty( $last_known ) ? $last_known : null;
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

	private function is_allowlisted( string $ip ): bool {
		if ( isset( $this->allowlist[ $ip ] ) ) {
			return true;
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

	/**
	 * Build the .htaccess directive lines that block a list of IPs.
	 *
	 * Emits both Apache 2.4 (mod_authz_core) `Require not ip` directives and
	 * Apache 2.2 (mod_access_compat) `Deny from` directives with an explicit
	 * `Order allow,deny` / `Allow from all`, so the rules work on 2.4 without
	 * mod_access_compat as well as on legacy 2.2 stacks.
	 *
	 * @param string[] $ips List of IP addresses to block.
	 * @return string[] .htaccess directive lines.
	 */
	public static function build_blocklist_rules( array $ips ): array {
		$ips = array_values( array_filter( $ips, static fn( $ip ) => is_string( $ip ) && filter_var( $ip, FILTER_VALIDATE_IP ) ) );
		if ( empty( $ips ) ) {
			return [];
		}

		$rules = [];
		$rules[] = '<IfModule mod_authz_core.c>';
		$rules[] = '    <RequireAll>';
		$rules[] = '        Require all granted';
		foreach ( $ips as $ip ) {
			$rules[] = "        Require not ip {$ip}";
		}
		$rules[] = '    </RequireAll>';
		$rules[] = '</IfModule>';
		$rules[] = '<IfModule mod_access_compat.c>';
		$rules[] = '    Order allow,deny';
		$rules[] = '    Allow from all';
		foreach ( $ips as $ip ) {
			$rules[] = "    Deny from {$ip}";
		}
		$rules[] = '</IfModule>';
		return $rules;
	}

	/**
	 * Smoke-test the site after writing .htaccess rules. If the home URL
	 * returns a 500, restore the previous .htaccess from the Witen backup
	 * so a bad directive set cannot take the whole site offline.
	 *
	 * Limitation: this triggers on *any* HTTP 500, not specifically one
	 * caused by the newly written .htaccess rules. An unrelated 500 (e.g.
	 * a plugin fatal error coincident with the smoke test) will cause a
	 * false rollback. In practice the window is narrow enough to be
	 * acceptable, but downstream deployments should consider adding
	 * an .htaccess-read-specific check or a retry window.
	 */
	private function verify_htaccess_or_restore( string $htaccess, string $backup, bool $had_prior ): bool {
		if ( ! function_exists( 'wp_remote_get' ) || ! function_exists( 'home_url' ) ) {
			return true;
		}

		$response = wp_remote_get( home_url(), [
            'user-agent' => 'Witen-WordPress/' . self::PLUGIN_VERSION . ' (configuration check)',
			'timeout'    => 10,
			'redirection' => 0,
		] );

		if ( is_wp_error( $response ) ) {
			// Loopback blocked or transient failure — cannot verify, leave rules
			// in place (do not rollback on connectivity errors).
			return true;
		}

		$code = wp_remote_retrieve_response_code( $response );
		if ( $code !== 500 ) {
			return true;
		}

		$restored = false;
		if ( $had_prior && file_exists( $backup ) ) {
			$restored = ( @copy( $backup, $htaccess ) === true );
		} elseif ( file_exists( $htaccess ) ) {
			// No prior backup existed before Witen touched the file; the best we
			// can do is drop the marker block we just wrote.
			if ( function_exists( 'insert_with_markers' ) ) {
				insert_with_markers( $htaccess, 'Witen Blocklist', '' );
				$restored = true;
			}
		}

		if ( class_exists( 'Witen_Audit_Log' ) ) {
			Witen_Audit_Log::log(
				'htaccess_rollback',
				$restored
					? 'Site returned HTTP 500 after writing .htaccess blocklist; restored previous .htaccess from backup.'
					: 'Site returned HTTP 500 after writing .htaccess blocklist; unable to restore backup.',
				[ 'severity' => 'error', 'http_code' => $code ]
			);
		}
		return false;
	}

    // ----------------------------------------------------------------
    // Login Page Rename
    // ----------------------------------------------------------------

	/**
	 * @return void
	 */
	public function add_login_rewrite_rules() {
		$slug = get_option( self::OPTION_PREFIX . 'login_slug', '' );
		if ( empty( $slug ) ) {
			return;
		}
		if ( ! function_exists( 'add_rewrite_rule' ) || ! function_exists( 'add_rewrite_tag' ) ) {
			return;
		}
		add_rewrite_rule( '^' . preg_quote( $slug, '/' ) . '/?$', 'index.php?witen_login=1', 'top' );
		add_rewrite_tag( '%witen_login%', '1' );
	}

	/**
	 * @param list<string> $vars
	 * @return list<string>
	 */
	public function add_login_query_vars( $vars ) {
		$vars[] = 'witen_login';
		return $vars;
	}

	/**
	 * @return void
	 */
	public function maybe_serve_login() {
		$slug = get_option( self::OPTION_PREFIX . 'login_slug', '' );
		if ( empty( $slug ) ) {
			return;
		}
		if ( ! function_exists( 'get_query_var' ) ) {
			return;
		}
		if ( get_query_var( 'witen_login' ) === '1' ) {
			require_once ABSPATH . 'wp-login.php';
			exit;
		}
	}

	/**
	 * @return void
	 */
	public function maybe_block_login_access() {
		$slug = get_option( self::OPTION_PREFIX . 'login_slug', '' );
		if ( empty( $slug ) ) {
			return;
		}
            $request_uri = self::server_text( 'REQUEST_URI' );
		$parsed      = wp_parse_url( $request_uri );
		$path        = $parsed['path'] ?? '';
		if ( stripos( $path, '/wp-login.php' ) !== false ) {
			if ( function_exists( 'wp_safe_redirect' ) ) {
				wp_safe_redirect( home_url(), 302 );
				exit;
			}
		}
	}

	/**
	 * @param string $url
	 * @param string $path
	 * @param string|null $scheme
	 * @param int|null $blog_id
	 * @return string
	 */
	public function filter_login_url( $url, $path = '', $scheme = null, $blog_id = null ) {
		$slug = get_option( self::OPTION_PREFIX . 'login_slug', '' );
		if ( empty( $slug ) ) {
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
		$slug = get_option( self::OPTION_PREFIX . 'login_slug', '' );
		if ( empty( $slug ) ) {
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
		$slug = get_option( self::OPTION_PREFIX . 'login_slug', '' );
		if ( empty( $slug ) ) {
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
        return $this->using_socket && isset( $this->bad_ips[ $ip ] );
    }

    public function is_manual_block( string $ip ): bool {
        return isset( $this->manual_blocks[ $ip ] );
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
        if ( $data === null ) {
            return false;
        }

        $this->license_tier     = $data['tier'] ?? 'free';
        $this->license_features = $data['features'] ?? [];
        return true;
    }

    /**
     * Refresh collector entitlements at most hourly. Request handling uses the
     * last known value when the collector is slow or unavailable.
     */
    private function load_cached_features(): void {
        $cached = get_transient( self::OPTION_PREFIX . 'features' );
        if ( is_array( $cached ) ) {
            $this->license_tier     = (string) ( $cached['tier'] ?? 'free' );
            $this->license_features = is_array( $cached['features'] ?? null ) ? $cached['features'] : [];
        }
    }

    private function refresh_features_if_due(): void {
        if ( $this->using_socket || get_transient( self::OPTION_PREFIX . 'features_refresh_lock' ) ) {
            return;
        }
        set_transient( self::OPTION_PREFIX . 'features_refresh_lock', 1, HOUR_IN_SECONDS );
        if ( $this->fetch_features() ) {
            $this->apply_tier_sync_interval();
            set_transient( self::OPTION_PREFIX . 'features', [
                'tier'     => $this->license_tier,
                'features' => $this->license_features,
            ], HOUR_IN_SECONDS );
        }
    }

    private function apply_tier_sync_interval(): void {
        $this->sync_interval = $this->is_pro()
            ? max( 300, $this->configured_sync_interval )
            : max( DAY_IN_SECONDS, $this->configured_sync_interval );
    }
}
