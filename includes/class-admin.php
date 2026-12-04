<?php
/**
 * Witen Admin — dashboard, IP management, and settings pages.
 *
 * @package Witen
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

require_once __DIR__ . '/class-admin-actions.php';
require_once __DIR__ . '/class-abilities.php';
require_once __DIR__ . '/class-admin-scan-data.php';
require_once __DIR__ . '/class-media-site-health.php';

require_once __DIR__ . '/class-network-policy.php';

require_once __DIR__ . '/class-paths.php';

class Witen_Admin {

    const MENU_SLUG    = 'witen';
    const CAPABILITY   = 'manage_options';

    public function __construct() {
        add_action( 'admin_menu', [ $this, 'register_menu' ] );
        add_action( 'activated_plugin', [ $this, 'queue_welcome' ], 10, 2 );
        add_action( 'admin_init', [ $this, 'maybe_show_welcome' ] );
        add_action( 'admin_enqueue_scripts', [ $this, 'enqueue_assets' ] );
        add_action( 'admin_post_witen_block_ip', [ $this, 'handle_block_ip' ] );
        add_action( 'admin_post_witen_unblock_ip', [ $this, 'handle_unblock_ip' ] );
        add_action( 'admin_post_witen_allowlist_ip', [ $this, 'handle_allowlist_ip' ] );
        add_action( 'admin_post_witen_unallowlist_ip', [ $this, 'handle_unallowlist_ip' ] );
        add_action( 'admin_post_witen_bulk_action', [ $this, 'handle_bulk_action' ] );
        add_action( 'admin_post_witen_save_settings', [ $this, 'handle_save_settings' ] );
        add_action( 'admin_post_witen_save_spam_settings', [ $this, 'handle_save_spam_settings' ] );
        add_action( 'admin_post_witen_save_signup_settings', [ $this, 'handle_save_signup_settings' ] );
        add_action( 'admin_post_witen_save_inventory_settings', [ $this, 'handle_save_inventory_settings' ] );
        add_action( 'admin_post_witen_save_login_limits', [ $this, 'handle_save_login_limits' ] );
        add_filter( 'plugin_action_links', [ $this, 'plugin_action_links' ], 10, 2 );
        add_filter( 'plugin_row_meta', [ $this, 'plugin_row_meta' ], 10, 2 );
        add_action( 'admin_post_witen_crawler_robots', [ $this, 'handle_crawler_robots' ] );
		add_filter( 'site_status_tests', [ Witen_Media_Site_Health::class, 'add_tests' ] );
		add_filter( 'site_status_tests', [ Witen_Media_Site_Health::class, 'activitypub_test' ] );
        add_action( 'admin_post_witen_save_bots', [ $this, 'handle_save_bots' ] );
		add_action( 'admin_post_witen_integrity_action', [ $this, 'handle_integrity_action' ] );
		add_action( 'admin_post_witen_save_login_slug', [ $this, 'handle_save_login_slug' ] );
		add_action( 'admin_post_witen_clear_activity_log', [ $this, 'handle_clear_activity_log' ] );
		add_action( 'admin_post_witen_htaccess_toggle', [ $this, 'handle_htaccess_toggle' ] );
		add_action( 'admin_post_witen_hardening_notice', [ $this, 'handle_hardening_notice' ] );
		add_action( 'admin_post_witen_save_advanced', [ $this, 'handle_save_advanced' ] );
		add_action( 'admin_post_witen_save_htaccess', [ $this, 'handle_save_htaccess' ] );
		add_action( 'admin_post_witen_save_trusted_proxies', [ $this, 'handle_save_trusted_proxies' ] );
		add_action( 'admin_notices', [ $this, 'render_trusted_proxy_notice' ] );
    }

    // ----------------------------------------------------------------
    // Menu
    // ----------------------------------------------------------------

    /**
     * @return void
     */
    public function register_menu() {
        add_menu_page(
            'Witen',
            'Witen',
            self::CAPABILITY,
            self::MENU_SLUG,
            [ $this, 'render_dashboard' ],
            'dashicons-shield',
            80
        );

        add_submenu_page(
            self::MENU_SLUG,
            'Witen — Dashboard',
            'Dashboard',
            self::CAPABILITY,
            self::MENU_SLUG,
            [ $this, 'render_dashboard' ]
        );

        add_submenu_page(
            self::MENU_SLUG,
            __( 'Witen — Firewall', 'witen-blocker' ),
            __( 'Firewall', 'witen-blocker' ),
            self::CAPABILITY,
            self::MENU_SLUG . '-blocked',
            [ $this, 'render_blocked_ips' ]
        );

        add_submenu_page(
            '',
            'Witen — Allowlist',
            'Allowlist',
            self::CAPABILITY,
            self::MENU_SLUG . '-allowlist',
            [ $this, 'render_allowlist' ]
        );

        add_submenu_page(
            self::MENU_SLUG,
            __( 'Witen — Login', 'witen-blocker' ),
            __( 'Login', 'witen-blocker' ),
            self::CAPABILITY,
            self::MENU_SLUG . '-login',
            [ $this, 'render_login' ]
        );

        add_submenu_page(
            '',
            'Witen — Bots',
            'Known Bots',
            self::CAPABILITY,
            self::MENU_SLUG . '-bots',
            [ $this, 'render_bots' ]
        );

        add_submenu_page(
            self::MENU_SLUG,
            __( 'Witen — Scan', 'witen-blocker' ),
            __( 'Scan', 'witen-blocker' ),
            self::CAPABILITY,
            self::MENU_SLUG . '-scan',
            [ $this, 'render_security_scan' ]
        );

        add_submenu_page(
            '',
            'Witen — .htaccess',
            '.htaccess',
            self::CAPABILITY,
            self::MENU_SLUG . '-htaccess',
            [ $this, 'render_htaccess_management' ]
        );
        add_submenu_page(
            '',
            __( 'Witen — Activity log', 'witen-blocker' ),
            __( 'Activity log', 'witen-blocker' ),
            self::CAPABILITY,
            self::MENU_SLUG . '-activity',
            [ $this, 'render_activity_log' ]
        );
        add_submenu_page( self::MENU_SLUG, __( 'Witen — Settings', 'witen-blocker' ), __( 'Settings', 'witen-blocker' ), self::CAPABILITY, self::MENU_SLUG . '-settings', [ $this, 'render_settings' ] );
        // Empty-parent pages remain registered under their native admin hooks.
        // Removing a submenu after registration loses WordPress's parent lookup
        // and makes the old hook fail user_can_access_admin_page().
    }

    /** Only a first, interactive single-site activation gets a welcome redirect. */
    public function queue_welcome( string $plugin, bool $network_wide ): void {
        if ( $plugin !== plugin_basename( dirname( __DIR__ ) . '/witen-blocker.php' ) || $network_wide || get_option( 'witen_welcome_shown', false ) || ( defined( 'WP_CLI' ) && WP_CLI ) ) { return; }
        // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- suppress redirects during core-managed bulk activation; no settings mutation.
        if ( isset( $_REQUEST['activate-multi'] ) ) { return; }
        set_transient( 'witen_welcome_' . get_current_user_id(), true, 600 );
    }

    public function maybe_show_welcome(): void {
        if ( ! current_user_can( self::CAPABILITY ) || wp_doing_ajax() || ( defined( 'WP_CLI' ) && WP_CLI ) ) { return; }
        $key = 'witen_welcome_' . get_current_user_id();
        if ( ! get_transient( $key ) ) { return; }
        delete_transient( $key );
        update_option( 'witen_welcome_shown', true, false );
        wp_safe_redirect( admin_url( 'admin.php?page=' . self::MENU_SLUG . '#witen-welcome' ) );
        exit;
    }

    /**
     * Empty the activity log. The log then holds one entry: that it was emptied, and by whom.
     *
     * @return void
     */
    public function handle_clear_activity_log() {
        if ( ! current_user_can( self::CAPABILITY ) ) {
            wp_die( 'Unauthorized.' );
        }
        check_admin_referer( 'witen_clear_activity_log', '_witen_nonce' );
        Witen_Audit_Log::clear_all();
        $login = function_exists( 'wp_get_current_user' ) ? wp_get_current_user()->user_login : '';
        Witen_Audit_Log::log( 'activity_log_cleared', 'The activity log was emptied from the admin screen', [ 'severity' => 'warning', 'username' => is_string( $login ) ? $login : '' ] );
        set_transient( 'witen_admin_notice', [ 'success', 'Activity log emptied.' ], 30 );
        wp_safe_redirect( admin_url( 'admin.php?page=' . self::MENU_SLUG . '-activity' ) );
        exit;
    }

    /**
     * The activity log this site keeps in its own database: what Witen did and saw, newest
     * first. Every value comes from a request or a setting, so every value is escaped.
     *
     * @return void
     */
    public function render_activity_log() {
        if ( ! current_user_can( self::CAPABILITY ) ) {
            wp_die( 'Unauthorized.' );
        }
        // phpcs:disable WordPress.Security.NonceVerification.Recommended -- read-only filter and page number
        $type = isset( $_GET['event_type'] ) && is_string( $_GET['event_type'] ) ? sanitize_key( wp_unslash( $_GET['event_type'] ) ) : '';
        $paged = isset( $_GET['paged'] ) && is_string( $_GET['paged'] ) ? sanitize_key( wp_unslash( $_GET['paged'] ) ) : '';
        $page = preg_match( '/\A[0-9]{1,6}\z/', $paged ) ? max( 1, (int) $paged ) : 1;
        // phpcs:enable WordPress.Security.NonceVerification.Recommended
        $types = Witen_Audit_Log::get_types();
        if ( $type !== '' && ! in_array( $type, $types, true ) ) {
            $type = '';
        }
        $total = Witen_Audit_Log::get_count( $type );
        $pages = max( 1, (int) ceil( $total / Witen_Audit_Log::PAGE_SIZE ) );
        $page  = min( $page, $pages );
        $rows  = Witen_Audit_Log::get_events( Witen_Audit_Log::PAGE_SIZE, $type, ( $page - 1 ) * Witen_Audit_Log::PAGE_SIZE );
        $base  = admin_url( 'admin.php?page=' . self::MENU_SLUG . '-activity' . ( $type !== '' ? '&event_type=' . rawurlencode( $type ) : '' ) );
        ?>
        <div class="wrap witen-wrap">
            <h1><?php esc_html_e( 'Activity log', 'witen-blocker' ); ?></h1>
            <?php $this->render_notice(); ?>
            <div class="witen-card">
                <p class="description"><?php
                    /* translators: 1: number of days, 2: number of entries. */
                    echo esc_html( sprintf( __( 'What Witen did and saw on this site: blocks, sign-ins, scans, and setting changes. It is kept in this site\'s database and is not sent to Witen. Entries are deleted after %1$d days, and only the newest %2$s are kept.', 'witen-blocker' ), Witen_Audit_Log::RETENTION_DAYS, number_format_i18n( Witen_Audit_Log::MAX_ROWS ) ) );
                ?></p>
                <form method="get" action="<?php echo esc_url( admin_url( 'admin.php' ) ); ?>" style="margin: 12px 0;">
                    <input type="hidden" name="page" value="<?php echo esc_attr( self::MENU_SLUG . '-activity' ); ?>">
                    <label for="witen_event_type"><?php esc_html_e( 'Show', 'witen-blocker' ); ?></label>
                    <select id="witen_event_type" name="event_type">
                        <option value=""><?php esc_html_e( 'Everything', 'witen-blocker' ); ?></option>
                        <?php foreach ( $types as $known ) : ?>
                            <option value="<?php echo esc_attr( $known ); ?>" <?php selected( $known, $type ); ?>><?php echo esc_html( $known ); ?></option>
                        <?php endforeach; ?>
                    </select>
                    <button type="submit" class="button"><?php esc_html_e( 'Filter', 'witen-blocker' ); ?></button>
                </form>
                <form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="margin: 12px 0;" onsubmit="return confirm( '<?php echo esc_js( __( 'Empty the activity log? This cannot be undone.', 'witen-blocker' ) ); ?>' );">
                    <?php wp_nonce_field( 'witen_clear_activity_log', '_witen_nonce' ); ?>
                    <input type="hidden" name="action" value="witen_clear_activity_log">
                    <button type="submit" class="button"><?php esc_html_e( 'Empty the log', 'witen-blocker' ); ?></button>
                    <span class="description"><?php esc_html_e( 'Deletes every entry now. The log then records that it was emptied, and by whom.', 'witen-blocker' ); ?></span>
                </form>
                <?php if ( $rows === [] ) : ?>
                    <p style="color: #646970;"><?php esc_html_e( 'Nothing recorded yet.', 'witen-blocker' ); ?></p>
                <?php else : ?>
                    <table class="witen-table" style="font-size: 13px;"><thead><tr><th><?php esc_html_e( 'Time (UTC)', 'witen-blocker' ); ?></th><th><?php esc_html_e( 'Type', 'witen-blocker' ); ?></th><th><?php esc_html_e( 'IP', 'witen-blocker' ); ?></th><th><?php esc_html_e( 'Account', 'witen-blocker' ); ?></th><th><?php esc_html_e( 'What happened', 'witen-blocker' ); ?></th></tr></thead><tbody>
                    <?php foreach ( $rows as $row ) : ?>
                        <tr><td><?php echo esc_html( is_scalar( $row['created_at'] ?? null ) ? (string) $row['created_at'] : '' ); ?></td><td><span class="witen-tag"><?php echo esc_html( is_scalar( $row['event_type'] ?? null ) ? (string) $row['event_type'] : '' ); ?></span></td><td class="ip"><?php echo esc_html( is_scalar( $row['ip'] ?? null ) ? (string) $row['ip'] : '' ); ?></td><td><?php echo esc_html( is_scalar( $row['username'] ?? null ) ? (string) $row['username'] : '' ); ?></td><td style="max-width: 520px; overflow-wrap: anywhere;"><?php echo esc_html( is_scalar( $row['message'] ?? null ) ? (string) $row['message'] : '' ); ?><?php $witen_comment_id = self::activity_comment_id( $row ); if ( $witen_comment_id > 0 ) : ?> <a href="<?php echo esc_url( admin_url( 'comment.php?action=editcomment&c=' . $witen_comment_id ) ); ?>"><?php esc_html_e( 'Open the comment', 'witen-blocker' ); ?></a><?php endif; ?></td></tr>
                    <?php endforeach; ?>
                    </tbody></table>
                    <p style="margin-top: 10px;">
                        <?php if ( $page > 1 ) : ?><a class="button" href="<?php echo esc_url( $base . '&paged=' . ( $page - 1 ) ); ?>"><?php esc_html_e( 'Newer', 'witen-blocker' ); ?></a> <?php endif; ?>
                        <?php
                        /* translators: 1: current page number, 2: number of pages. */
                        echo esc_html( sprintf( __( 'Page %1$d of %2$d', 'witen-blocker' ), $page, $pages ) );
                        ?>
                        <?php if ( $page < $pages ) : ?> <a class="button" href="<?php echo esc_url( $base . '&paged=' . ( $page + 1 ) ); ?>"><?php esc_html_e( 'Older', 'witen-blocker' ); ?></a><?php endif; ?>
                    </p>
                <?php endif; ?>
            </div>
        </div>
        <?php
    }

    /**
     * The comment a comment-spam activity entry is about, or 0. Only these entry
     * types link to WordPress's own moderation screen for the comment.
     * @param array<mixed> $row
     */
    public static function activity_comment_id( array $row ): int {
        if ( ! in_array( $row['event_type'] ?? null, [ 'comment_spam_blocked', 'comment_spam_restored' ], true ) || ! is_string( $row['details'] ?? null ) || strlen( $row['details'] ) > 8192 ) {
            return 0;
        }
        $details = json_decode( $row['details'], true );
        $id = is_array( $details ) ? ( $details['comment_id'] ?? null ) : null;
        return is_int( $id ) && $id > 0 ? $id : 0;
    }

    private function render_firewall_navigation(): void {
        echo '<nav class="nav-tab-wrapper" aria-label="' . esc_attr__( 'Firewall sections', 'witen-blocker' ) . '">';
        foreach ( [ '-blocked' => __( 'IP Blocklist', 'witen-blocker' ), '-allowlist' => __( 'Never-block list', 'witen-blocker' ), '-bots' => __( 'Bots and AI crawlers', 'witen-blocker' ), '-htaccess' => __( 'Server rules', 'witen-blocker' ) ] as $suffix => $label ) {
            echo '<a class="nav-tab" href="' . esc_url( admin_url( 'admin.php?page=' . self::MENU_SLUG . $suffix ) ) . '">' . esc_html( $label ) . '</a>';
        }
        echo '</nav>';
    }

    /**
     * @return void
     * @param string $hook
     */
    public function enqueue_assets( $hook ) {
        if ( $hook !== 'toplevel_page_witen' && ! in_array( $hook, [ 'witen_page_witen-blocked', 'witen_page_witen-allowlist', 'admin_page_witen-allowlist', 'witen_page_witen-settings', 'witen_page_witen-bots', 'admin_page_witen-bots', 'witen_page_witen-scan', 'witen_page_witen-htaccess', 'admin_page_witen-htaccess', 'witen_page_witen-login', 'witen_page_witen-activity', 'admin_page_witen-activity' ], true ) ) {
            return;
        }
        wp_enqueue_style( 'witen-admin', plugins_url( 'assets/admin.css', dirname( __DIR__ ) . '/witen-blocker.php' ), [], Witen_Core::PLUGIN_VERSION );
        wp_enqueue_script( 'witen-admin', plugins_url( 'assets/admin.js', dirname( __DIR__ ) . '/witen-blocker.php' ), [], Witen_Core::PLUGIN_VERSION, true );
    }

    // ----------------------------------------------------------------
    // Dashboard
    // ----------------------------------------------------------------

    /**
     * @return void
     */
    public function render_dashboard() {
        $core = Witen_Core::get_instance();
        $now  = time();
        $net  = $core->fetch_network_stats();
        $connected = $core->is_using_socket() || $core->get_api_key() !== '';
        ?>
        <div class="wrap witen-wrap">
            <h1><?php esc_html_e( 'Witen', 'witen-blocker' ); ?> <span class="witen-badge" style="vertical-align: middle;">Version <?php echo esc_html( Witen_Core::PLUGIN_VERSION ); ?></span></h1>

            <div class="witen-card" id="witen-welcome">
                <h2><?php esc_html_e( 'Protection active', 'witen-blocker' ); ?></h2>
                <ul>
                    <li><?php esc_html_e( 'Login lockout limits repeated password guessing.', 'witen-blocker' ); ?></li>
                    <?php if ( Witen_Spam::enabled() ) : ?><li><?php esc_html_e( 'Comment spam checks run on this site.', 'witen-blocker' ); ?></li><?php endif; ?>
                    <?php if ( Witen_Signup_Spam::enabled() ) : ?><li><?php
                    $signups_refused = Witen_Signup_Spam::get_total_blocked();
                    if ( $signups_refused > 0 ) {
                        /* translators: %s: Number of spam signups refused. */
                        printf( esc_html( _n( 'Signup spam checks run on this site: %s spam signup refused.', 'Signup spam checks run on this site: %s spam signups refused.', $signups_refused, 'witen-blocker' ) ), esc_html( number_format_i18n( $signups_refused ) ) );
                    } else {
                        esc_html_e( 'Signup spam checks run on this site.', 'witen-blocker' );
                    } ?></li><?php endif; ?>
                    <li><?php esc_html_e( 'Known template traversal and comment exploit requests are blocked.', 'witen-blocker' ); ?></li>
                    <li><?php esc_html_e( 'Daily file scans check changes and suspicious patterns.', 'witen-blocker' ); ?></li>
                </ul>
                <?php if ( $this->current_allowlist_candidate( $core ) !== null ) : ?>
                    <p><strong><?php esc_html_e( 'Review your current IP before testing protection.', 'witen-blocker' ); ?></strong>
                        <a href="<?php echo esc_url( admin_url( 'admin.php?page=' . self::MENU_SLUG . '-allowlist&current=1#witen-add-allowlist' ) ); ?>"><?php esc_html_e( 'Review this connection for the allowlist', 'witen-blocker' ); ?></a>
                    </p>
                <?php endif; ?>
                <p><a href="<?php echo esc_url( admin_url( 'profile.php#witen-2fa' ) ); ?>"><?php esc_html_e( 'Set up two-factor authentication', 'witen-blocker' ); ?></a>
                    · <a href="<?php echo esc_url( admin_url( 'admin.php?page=' . self::MENU_SLUG . '-bots' ) ); ?>"><?php esc_html_e( 'Choose which AI crawlers can visit', 'witen-blocker' ); ?></a>
                    · <a href="<?php echo esc_url( admin_url( 'admin.php?page=' . self::MENU_SLUG . '-settings' ) ); ?>"><?php esc_html_e( 'Connect a Witen account (optional)', 'witen-blocker' ); ?></a>
                    · <a href="https://www.witenlabs.com/docs/lockout"><?php esc_html_e( 'Lockout recovery', 'witen-blocker' ); ?></a></p>
            </div>

            <div class="witen-status">
                <div class="witen-stat <?php echo $core->is_using_socket() ? 'good' : ''; ?>">
                    <div class="witen-stat-value">
                        <?php echo $core->is_using_socket() ? 'Warden Socket' : ( $connected ? 'Collector API' : esc_html__( 'Local protection', 'witen-blocker' ) ); ?>
                    </div>
                    <div class="witen-stat-label">Connection Mode</div>
                </div>
                <a href="<?php echo esc_url( admin_url( 'admin.php?page=' . self::MENU_SLUG . '-blocked' ) ); ?>" class="witen-stat witen-stat-link">
                    <div class="witen-stat-value"><?php echo esc_html( number_format_i18n( count( $core->get_bad_ips() ) ) ); ?></div>
                    <div class="witen-stat-label">IPs on Blocklist</div>
                </a>
                <a href="#witen-blocks-chart" class="witen-stat witen-stat-link">
                    <div class="witen-stat-value"><?php echo esc_html( number_format_i18n( $core->get_blocks_total() ) ); ?></div>
                    <div class="witen-stat-label">WordPress-Layer Blocks</div>
                </a>
				<p class="description" style="flex-basis: 100%; margin: -12px 0 4px;">
					WordPress-layer blocks are requests stopped by this plugin inside WordPress/PHP. They remain controlled by the settings in this WordPress dashboard when connected through Warden and are separate from Warden firewall blocks.
				</p>
                <?php if ( $core->is_htaccess_enforcement_active() ) : ?>
                <p class="description" style="flex-basis: 100%; margin: -12px 0 4px;">
                    .htaccess blocks are recorded in your hosting provider's web server access logs and are not included in this WordPress-layer count.
                </p>
                <?php endif; ?>
                <a href="#witen-recent-events" class="witen-stat witen-stat-link">
                    <div class="witen-stat-value"><?php echo esc_html( number_format_i18n( $core->get_events_reported() ) ); ?></div>
                    <div class="witen-stat-label">Events Recorded</div>
                </a>
                <?php
                $spam_count = current_user_can( 'moderate_comments' ) ? (int) wp_count_comments()->spam : 0;
                if ( $spam_count > 0 ) : ?>
                <a href="<?php echo esc_url( admin_url( 'edit-comments.php?comment_status=spam' ) ); ?>" class="witen-stat witen-stat-link">
                    <div class="witen-stat-value"><?php echo esc_html( number_format_i18n( $spam_count ) ); ?></div>
                    <div class="witen-stat-label"><?php esc_html_e( 'Review spam folder', 'witen-blocker' ); ?></div>
                </a>
                <?php endif; ?>
                <?php if ( $net ) : ?>
                <div class="witen-stat witen-network-stat">
                    <div class="witen-stat-value"><?php echo esc_html( number_format_i18n( $net['total_ips'] ?? 0 ) ); ?></div>
                    <div class="witen-stat-label">Network-Wide IPs</div>
                </div>
                <?php endif; ?>
                <?php if ( $connected ) : ?>
                <a href="<?php echo esc_url( admin_url( 'admin.php?page=' . self::MENU_SLUG . '-settings' ) ); ?>" class="witen-stat witen-stat-link">
                    <div class="witen-stat-value">
                        <?php echo esc_html( $core->is_using_socket() ? 'Via Warden' : ( $core->get_last_sync() ? human_time_diff( $core->get_last_sync(), $now ) . ' ago' : 'Never' ) ); ?>
                    </div>
                    <div class="witen-stat-label"><?php echo $core->is_using_socket() ? 'Intelligence Transport' : 'Last Sync'; ?></div>
                </a>
                <?php endif; ?>
            </div>

            <div class="witen-card">
                <h2><?php esc_html_e( 'Connection Status', 'witen-blocker' ); ?></h2>
                <?php if ( $core->is_using_socket() ) : ?>
                    <p><span class="witen-badge witen-badge-safe"><?php esc_html_e( 'Socket Configured', 'witen-blocker' ); ?></span>
                    <?php echo esc_html( $core->get_socket_path() ); ?></p>
                <?php elseif ( $connected ) : ?>
                    <p><span class="witen-badge"><?php esc_html_e( 'Collector Configured', 'witen-blocker' ); ?></span>
                    <?php echo esc_html( $core->get_collector_url() ); ?></p>
                <?php else : ?>
                    <h3><?php esc_html_e( 'Connect your Witen account', 'witen-blocker' ); ?></h3>
                    <p><?php esc_html_e( 'Local protection works without an account. Connect to receive shared threat intelligence and send security reports to Witen.', 'witen-blocker' ); ?></p>
                    <p><a class="button" href="<?php echo esc_url( admin_url( 'admin.php?page=' . self::MENU_SLUG . '-settings' ) ); ?>"><?php esc_html_e( 'Optional account connection', 'witen-blocker' ); ?></a></p>
                <?php endif; ?>
                <?php if ( $connected ) : ?>
                    <p><a href="<?php echo esc_url( admin_url( 'admin.php?page=' . self::MENU_SLUG . '-settings#witen-delivery' ) ); ?>"><?php esc_html_e( 'View event delivery status', 'witen-blocker' ); ?></a></p>
                <?php endif; ?>
                <p style="color: #646970; font-size: 13px;">
                    Site ID: <code><?php echo esc_html( $core->get_site_id() ); ?></code>
                </p>
            </div>

            <?php if ( $net ) : ?>
            <div class="witen-card witen-network-stat">
                <h2><?php esc_html_e( 'Network Intelligence', 'witen-blocker' ); ?></h2>

                <div class="witen-status" style="margin-bottom: 16px;">
                    <div class="witen-stat">
                        <div class="witen-stat-value"><?php echo esc_html( number_format_i18n( $net['ips_blocked_24h'] ?? 0 ) ); ?></div>
                        <div class="witen-stat-label">IPs Observed (24h)</div>
                    </div>
                    <?php if ( isset( $net['sensor_contribution'] ) ) : ?>
                    <div class="witen-stat good">
                        <div class="witen-stat-value"><?php echo esc_html( number_format_i18n( $net['sensor_contribution']['ips_contributed'] ?? 0 ) ); ?></div>
                        <div class="witen-stat-label">Unique IPs Reported by This Site</div>
                    </div>
                    <?php endif; ?>
                </div>

                <?php if ( isset( $net['sensor_contribution'] ) ) : $sc = $net['sensor_contribution']; ?>
                    <p style="color: #646970; font-size: 13px;">
                        The collector retains <strong><?php echo esc_html( number_format_i18n( $sc['events_reported'] ?? 0 ) ); ?></strong> events
                        with <strong><?php echo esc_html( number_format_i18n( $sc['ips_contributed'] ?? 0 ) ); ?></strong> unique IPs reported by this site.
                    </p>
                <?php endif; ?>
                <p style="color: #646970; font-size: 12px; margin-top: 12px;">
                    Network intelligence is refreshed during background maintenance.
                    These cached counts reflect the last successful refresh. Only IPs Observed (24h) uses a 24-hour window; site contribution counts cover events retained by the collector.
                    Observed IPs are not necessarily malicious or blocked.
                </p>
            </div>
            <?php elseif ( $connected ) : ?>
            <div class="witen-card witen-network-stat">
                <h2><?php esc_html_e( 'Network Intelligence', 'witen-blocker' ); ?></h2>
                <p style="color: #646970;">
                    <?php if ( $core->get_collector_url() || $core->is_using_socket() ) : ?>
                        Network-wide stats are awaiting the next successful background refresh.
                    <?php else : ?>
                        Configure a collector URL in Settings to see network-wide threat intelligence.
                    <?php endif; ?>
                </p>
            </div>
            <?php endif; ?>

            <div class="witen-card" id="witen-blocks-chart">
                <h2><?php esc_html_e( 'WordPress-Layer Blocks Over Time', 'witen-blocker' ); ?></h2>
                <?php $bydate = $core->get_blocks_by_date(); ?>
                <?php if ( empty( $bydate ) ) : ?>
                    <p style="color: #646970;"><?php esc_html_e( 'No blocks recorded yet. Blocks will appear here as they happen.', 'witen-blocker' ); ?></p>
                <?php else : ?>
                    <?php ksort( $bydate ); $dates = array_keys( $bydate ); $max = max( $bydate ) ?: 1; $last = end( $dates ); ?>
                    <div class="witen-bars" style="display: flex; align-items: flex-end; gap: 4px; height: 180px; padding: 10px 0;">
                        <?php foreach ( $bydate as $date => $count ) : $height = round( ( $count / $max ) * 160 ); $label = ( $date === $last || $count === $max ) ? '<small>' . number_format_i18n( $count ) . '</small>' : ''; $active = $date === $last ? ' witen-bar-active' : ''; ?>
                            <div style="flex: 1; display: flex; flex-direction: column; align-items: center; justify-content: flex-end; min-width: 0;" title="<?php echo esc_attr( "$date: " . number_format_i18n( $count ) . ' blocks' ); ?>">
                                <div style="margin-bottom: 2px; font-size: 10px; color: #646970;"><?php echo wp_kses_post( $label ); ?></div>
                                <div class="witen-bar<?php echo esc_attr( $active ); ?>" style="height: <?php echo esc_attr( (string) max( $height, 4 ) ); ?>px; width: 100%; max-width: 40px; border-radius: 3px 3px 0 0; transition: height 0.3s;"></div>
                                <div style="margin-top: 4px; font-size: 9px; color: #aaa; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; max-width: 100%;"><?php echo esc_html( substr( $date, 5 ) ); ?></div>
                            </div>
                        <?php endforeach; ?>
                    </div>
                <?php endif; ?>
            </div>

            <div class="witen-card" id="witen-recent-blocks">
                <h2><?php esc_html_e( 'Recent WordPress-Layer Blocks', 'witen-blocker' ); ?></h2>
                <?php $recent = array_slice( $core->get_recent_blocks(), 0, 20 ); ?>
                <?php if ( empty( $recent ) ) : ?>
                    <p style="color: #646970;"><?php esc_html_e( 'No blocks served yet.', 'witen-blocker' ); ?></p>
                <?php else : ?>
                    <p class="description"><?php esc_html_e( 'An active IP lockout applies across WordPress. The request shown is the one WordPress denied during the lockout.', 'witen-blocker' ); ?></p>
                    <table class="witen-table" style="font-size: 13px;"><thead><tr><th><?php esc_html_e( 'Time', 'witen-blocker' ); ?></th><th><?php esc_html_e( 'IP', 'witen-blocker' ); ?></th><th><?php esc_html_e( 'Source', 'witen-blocker' ); ?></th><th><?php esc_html_e( 'Reason', 'witen-blocker' ); ?></th><th><?php esc_html_e( 'Request denied', 'witen-blocker' ); ?></th></tr></thead><tbody>
                    <?php foreach ( $recent as $entry ) : ?>
                        <tr><td><?php echo esc_html( human_time_diff( $entry['timestamp'], $now ) ); ?> ago</td><td class="ip"><?php echo esc_html( $entry['ip'] ); ?></td><td><?php echo esc_html( Witen_Core::block_source_label( (string) ( $entry['reason'] ?? '' ) ) ); ?></td><td><?php echo esc_html( $entry['reason'] ); ?></td><td style="max-width: 300px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap;"><?php echo esc_html( ( $entry['method'] ?? 'GET' ) . ' ' . ( $entry['uri'] ?? $entry['url'] ?? '/' ) ); ?></td></tr>
                    <?php endforeach; ?>
                    </tbody></table>
                <?php endif; ?>
            </div>

            <div class="witen-card" id="witen-recent-events">
                <h2><?php esc_html_e( 'Recent Events Recorded', 'witen-blocker' ); ?></h2>
                <p class="description" style="margin-bottom: 10px;"><?php esc_html_e( 'The latest detections recorded on this site.', 'witen-blocker' ); ?></p>
                <?php $events = array_slice( $core->get_recent_events(), 0, 20 ); ?>
                <?php if ( empty( $events ) ) : ?>
                    <p style="color: #646970;"><?php esc_html_e( 'No events recorded yet.', 'witen-blocker' ); ?></p>
                <?php else : ?>
                    <table class="witen-table" style="font-size: 13px;"><thead><tr><th><?php esc_html_e( 'Time', 'witen-blocker' ); ?></th><th><?php esc_html_e( 'Category', 'witen-blocker' ); ?></th><th><?php esc_html_e( 'IP', 'witen-blocker' ); ?></th><th><?php esc_html_e( 'Request', 'witen-blocker' ); ?></th><th><?php esc_html_e( 'Username', 'witen-blocker' ); ?></th></tr></thead><tbody>
                    <?php foreach ( $events as $entry ) : ?>
                        <?php
                        $request = trim( ( $entry['request_method'] ?? '' ) . ' ' . ( $entry['request_uri'] ?? '' ) );
                        if ( $request !== '' && (int) ( $entry['status_code'] ?? 0 ) > 0 ) {
                            $request .= ' → ' . (int) $entry['status_code'];
                        }
                        ?>
                        <tr><td><?php echo esc_html( human_time_diff( $entry['timestamp'], $now ) ); ?> ago</td><td><span class="witen-tag"><?php echo esc_html( $entry['category'] ); ?></span></td><td class="ip"><?php echo esc_html( $entry['ip'] ); ?></td><td style="max-width: 420px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap;" title="<?php echo esc_attr( $request ); ?>"><?php echo $request !== '' ? esc_html( $request ) : '&mdash;'; ?></td><td><?php echo esc_html( $entry['username'] ?? '-' ); ?></td></tr>
                    <?php endforeach; ?>
                    </tbody></table>
                <?php endif; ?>
                <p style="margin-top: 10px;"><a href="<?php echo esc_url( admin_url( 'admin.php?page=' . self::MENU_SLUG . '-activity' ) ); ?>"><?php esc_html_e( 'Open the activity log', 'witen-blocker' ); ?></a> <span class="description"><?php esc_html_e( 'for blocks, sign-ins, scans, and setting changes kept on this site.', 'witen-blocker' ); ?></span></p>
            </div>

            <div class="witen-card">
                <h2><?php esc_html_e( 'IP Reputation Lookup', 'witen-blocker' ); ?></h2>
                <p class="description"><?php esc_html_e( 'On an enrolled site, this sends the entered IP address to Witen for network information. Local blocklist status is also shown.', 'witen-blocker' ); ?></p>
                <?php // phpcs:disable WordPress.Security.NonceVerification.Recommended -- read-only lookup does not mutate state. ?>
                <form method="get" action="<?php echo esc_url( admin_url( 'admin.php' ) ); ?>" style="display: flex; gap: 10px; align-items: flex-end; margin-top: 10px;">
                    <?php wp_nonce_field( 'witen_lookup_ip', '_witen_lookup_nonce', false ); ?>
                    <input type="hidden" name="page" value="<?php echo esc_attr( self::MENU_SLUG ); ?>">
                    <div><input type="text" name="witen_lookup_ip" value="<?php echo esc_attr( isset( $_GET['witen_lookup_ip'] ) ? sanitize_text_field( wp_unslash( $_GET['witen_lookup_ip'] ) ) : '' ); ?>" placeholder="IP address to look up" pattern="[0-9a-fA-F:.\/]+" style="width: 300px;"></div>
                    <button type="submit" class="button button-primary"><?php esc_html_e( 'Look Up IP', 'witen-blocker' ); ?></button>
                </form>
                <?php $lookup_ip = isset( $_GET['witen_lookup_ip'] ) ? sanitize_text_field( wp_unslash( $_GET['witen_lookup_ip'] ) ) : ''; if ( $lookup_ip !== '' && filter_var( $lookup_ip, FILTER_VALIDATE_IP ) ) : $asn_data = $this->fetch_asn_data( $core, $lookup_ip ); ?>
                <?php // phpcs:enable WordPress.Security.NonceVerification.Recommended ?>
                <div style="margin-top: 16px; padding: 12px; background: #f9fafb; border-radius: 4px;">
                    <h3 style="margin-top: 0;">Results for <code><?php echo esc_html( $lookup_ip ); ?></code></h3>
                    <?php if ( $asn_data ) : ?>
                        <table class="witen-table" style="font-size: 13px;"><tbody>
                            <?php if ( isset( $asn_data['asn'] ) ) : ?><tr><td style="width: 120px;"><strong><?php esc_html_e( 'ASN', 'witen-blocker' ); ?></strong></td><td><?php echo esc_html( $asn_data['asn'] ); ?></td></tr><?php endif; ?>
                            <?php if ( isset( $asn_data['asn_org'] ) ) : ?><tr><td><strong><?php esc_html_e( 'Organization', 'witen-blocker' ); ?></strong></td><td><?php echo esc_html( $asn_data['asn_org'] ); ?></td></tr><?php endif; ?>
                            <?php if ( isset( $asn_data['country'] ) ) : ?><tr><td><strong><?php esc_html_e( 'Country', 'witen-blocker' ); ?></strong></td><td><?php echo esc_html( $asn_data['country'] ); ?></td></tr><?php endif; ?>
                            <tr><td><strong><?php esc_html_e( 'On Blocklist', 'witen-blocker' ); ?></strong></td><td><?php echo isset( $core->get_bad_ips()[ $lookup_ip ] ) ? '<span class="witen-badge">Yes — listed</span>' : '<span class="witen-badge">No</span>'; ?></td></tr>
                            <tr><td><strong><?php esc_html_e( 'Allowlisted', 'witen-blocker' ); ?></strong></td><td><?php echo isset( $core->get_allowlist()[ $lookup_ip ] ) ? '<span class="witen-badge witen-badge-safe">Yes</span>' : '<span class="witen-badge">No</span>'; ?></td></tr>
                        </tbody></table>
                    <?php else : ?><p style="color: #646970;"><?php esc_html_e( 'No ASN data available for this IP.', 'witen-blocker' ); ?></p><?php endif; ?>
                </div>
                <?php elseif ( $lookup_ip !== '' && ! filter_var( $lookup_ip, FILTER_VALIDATE_IP ) ) : ?><p style="color: #d63638; margin-top: 10px;"><?php esc_html_e( 'Invalid IP address.', 'witen-blocker' ); ?></p><?php endif; ?>
            </div>
        </div>
        <?php
    }

    // ----------------------------------------------------------------
    // Form handlers
    // ----------------------------------------------------------------
    // Form handlers
    // ----------------------------------------------------------------

    /**
     * @return void
     */
    public function handle_block_ip() {
        if ( ! current_user_can( self::CAPABILITY ) ) {
            wp_die( 'Unauthorized.' );
        }
        check_admin_referer( 'witen_block_ip', '_witen_nonce' );

		$ip   = isset( $_POST['ip'] ) ? sanitize_text_field( wp_unslash( $_POST['ip'] ) ) : '';
		$core = Witen_Core::get_instance();
        set_transient( 'witen_admin_notice', ( new Witen_Admin_Actions() )->block_ip( $core, $ip ), 30 );

        wp_safe_redirect( wp_get_referer() ?: admin_url( 'admin.php?page=' . self::MENU_SLUG . '-blocked' ) );
        exit;
    }

    /**
     * @return void
     */
    public function handle_unblock_ip() {
        if ( ! current_user_can( self::CAPABILITY ) ) {
            wp_die( 'Unauthorized.' );
        }
        $ip = isset( $_GET['ip'] ) ? sanitize_text_field( wp_unslash( $_GET['ip'] ) ) : '';
        check_admin_referer( 'witen_unblock_ip_' . $ip, '_witen_nonce' );

        set_transient( 'witen_admin_notice', ( new Witen_Admin_Actions() )->unblock_ip( Witen_Core::get_instance(), $ip ), 30 );

        $redirect = self::validate_redirect_url( isset( $_GET['redirect'] ) ? sanitize_text_field( wp_unslash( $_GET['redirect'] ) ) : '', admin_url( 'admin.php?page=' . self::MENU_SLUG . '-blocked' ) );
        wp_safe_redirect( $redirect );
        exit;
    }

    /**
     * @return void
     */
    public function handle_allowlist_ip() {
        // Handle both GET (from blocked IPs page link) and POST (from form)
        $request_method = isset( $_SERVER['REQUEST_METHOD'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) : 'GET';
        if ( $request_method === 'POST' ) {
            if ( ! current_user_can( self::CAPABILITY ) ) {
                wp_die( 'Unauthorized.' );
            }

            $ip = isset( $_POST['ip'] ) ? sanitize_text_field( wp_unslash( $_POST['ip'] ) ) : '';
			$label = isset( $_POST['label'] ) ? sanitize_text_field( wp_unslash( $_POST['label'] ) ) : '';

            // Static nonce for the "Add to Allowlist" form where the IP
            // comes from user input (not known at form-generation time).
            check_admin_referer( 'witen_allowlist_ip', '_witen_nonce' );
        } else {
            if ( ! current_user_can( self::CAPABILITY ) ) {
                wp_die( 'Unauthorized.' );
            }
            $ip = isset( $_GET['ip'] ) ? sanitize_text_field( wp_unslash( $_GET['ip'] ) ) : '';
			$label = 'Blocklist exception';
            check_admin_referer( 'witen_allowlist_ip_' . $ip, '_witen_nonce' );
        }

        set_transient( 'witen_admin_notice', ( new Witen_Admin_Actions() )->allowlist_ip( Witen_Core::get_instance(), $ip, $label ), 30 );

        $redirect = self::validate_redirect_url( isset( $_GET['redirect'] ) ? sanitize_text_field( wp_unslash( $_GET['redirect'] ) ) : '', admin_url( 'admin.php?page=' . self::MENU_SLUG . '-allowlist' ) );
        wp_safe_redirect( $redirect );
        exit;
    }

    /**
     * @return void
     */
    public function handle_unallowlist_ip() {
        if ( ! current_user_can( self::CAPABILITY ) ) {
            wp_die( 'Unauthorized.' );
        }
        $ip = isset( $_GET['ip'] ) ? sanitize_text_field( wp_unslash( $_GET['ip'] ) ) : '';
        check_admin_referer( 'witen_unallowlist_ip_' . $ip, '_witen_nonce' );

        set_transient( 'witen_admin_notice', ( new Witen_Admin_Actions() )->unallowlist_ip( Witen_Core::get_instance(), $ip ), 30 );

        $redirect = self::validate_redirect_url( isset( $_GET['redirect'] ) ? sanitize_text_field( wp_unslash( $_GET['redirect'] ) ) : '', admin_url( 'admin.php?page=' . self::MENU_SLUG . '-allowlist' ) );
        wp_safe_redirect( $redirect );
        exit;
    }

    /**
     * @return void
     */
    public function handle_bulk_action() {
        if ( ! current_user_can( self::CAPABILITY ) ) {
            wp_die( 'Unauthorized.' );
        }
        check_admin_referer( 'witen_bulk_action', '_witen_nonce' );

        $action  = isset( $_POST['bulk_action'] ) ? sanitize_text_field( wp_unslash( $_POST['bulk_action'] ) ) : '';
        $context = isset( $_POST['context'] ) ? sanitize_text_field( wp_unslash( $_POST['context'] ) ) : 'blocked';
        // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- normalized here and each element is sanitized immediately below.
        $ips_raw = isset( $_POST['ips'] ) && is_array( $_POST['ips'] ) ? wp_unslash( $_POST['ips'] ) : [];
        $ips     = array_map( 'sanitize_text_field', $ips_raw );
        $core    = Witen_Core::get_instance();

        set_transient( 'witen_admin_notice', ( new Witen_Admin_Actions() )->bulk( $core, $action, $context, $ips ), 30 );

        wp_safe_redirect( wp_get_referer() ?: admin_url( 'admin.php?page=' . self::MENU_SLUG ) );
        exit;
    }

    /**
     * @return void
     */
    public function handle_save_settings() {
        if ( ! current_user_can( self::CAPABILITY ) ) {
            wp_die( 'Unauthorized.' );
        }
        check_admin_referer( 'witen_save_settings', '_witen_nonce' );

        $is_dev = defined( 'WITEN_DEV_MODE' ) && WITEN_DEV_MODE;

        // Enrollment remains available when connection overrides are disabled.
        if ( ! $is_dev ) {
            $token = isset( $_POST['enrollment_token'] ) && is_string( $_POST['enrollment_token'] )
                ? wp_unslash( $_POST['enrollment_token'] ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Strict token validation follows.
            $notice = $token !== ''
                ? ( new Witen_Admin_Actions() )->save_enrollment_token( $token )
                : [ 'error', 'Connection settings cannot be changed in production mode.' ];
            set_transient( 'witen_admin_notice', $notice, 30 );
            wp_safe_redirect( admin_url( 'admin.php?page=' . self::MENU_SLUG . '-settings' ) );
            exit;
        }
        $input = [];
        foreach ( [ 'enrollment_token', 'api_key', 'socket_path', 'site_id', 'sync_interval', 'login_window_sec', 'login_max_failures', 'login_ban_sec', 'asn_enabled' ] as $field ) {
            if ( ! isset( $_POST[ $field ] ) ) {
                continue;
            }
            if ( ! is_string( $_POST[ $field ] ) ) {
                set_transient( 'witen_admin_notice', [ 'error', 'Settings must contain single text values.' ], 30 );
                wp_safe_redirect( admin_url( 'admin.php?page=' . self::MENU_SLUG . '-settings' ) );
                exit;
            }
            // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Allowlisted fields are validated below before any mutation.
            $input[ $field ] = wp_unslash( $_POST[ $field ] );
        }
        $notice = ( new Witen_Admin_Actions() )->save_settings(
            $input,
            fn ( string $collector, string $key ) => $this->validate_api_key( $collector, $key )
        );
        if ( $notice !== null ) {
            set_transient( 'witen_admin_notice', $notice, 30 );
        }

        wp_safe_redirect( admin_url( 'admin.php?page=' . self::MENU_SLUG . '-settings' ) );
        exit;
    }

    /** Save trusted proxy mode, networks, and operator header after SDK validation. */
    public function handle_save_trusted_proxies(): void {
        if ( ! current_user_can( self::CAPABILITY ) ) {
            wp_die( 'Unauthorized.' );
        }
        check_admin_referer( 'witen_save_trusted_proxies', '_witen_nonce' );
        $input = [];
        foreach ( [ 'mode', 'networks', 'header', 'worker_zones' ] as $field ) {
            $key = 'trusted_proxy_' . $field;
            if ( isset( $_POST[ $key ] ) && is_string( $_POST[ $key ] ) ) {
                // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- validated by TrustedProxyPolicy before storage; networks are multi-line.
                $input[ $field ] = wp_unslash( $_POST[ $key ] );
            }
        }
        set_transient( 'witen_admin_notice', Witen_Client_Ip_Resolver::save_settings( $input ), 30 );
        wp_safe_redirect( admin_url( 'admin.php?page=' . self::MENU_SLUG . '-settings' ) );
        exit;
    }

    /** Persistent notice after migrating a removed X-Real-IP trust setting that lacked proxy addresses. */
    public function render_trusted_proxy_notice(): void {
        if ( ! current_user_can( self::CAPABILITY ) || ! Witen_Client_Ip_Resolver::needs_networks_notice() ) {
            return;
        }
        echo '<div class="notice notice-warning"><p><strong>' . esc_html__( 'Witen needs your reverse proxy addresses.', 'witen-blocker' ) . '</strong> '
            . esc_html__( 'Witen no longer trusts X-Real-IP from every sender, because any visitor could set it to dodge a ban or get someone else banned. Until you enter the addresses of your own proxy, visitors are recorded at the proxy address. A proxy on a private network is never banned. A proxy on a public address can be, and that locks out everyone behind it.', 'witen-blocker' )
            . ' <a href="' . esc_url( admin_url( 'admin.php?page=' . self::MENU_SLUG . '-settings#witen-trusted-proxies' ) ) . '">' . esc_html__( 'Add proxy addresses', 'witen-blocker' ) . '</a></p></div>';
    }

    /** Save local login policy in production without enabling connection overrides. */
    public function handle_save_login_limits(): void {
        if ( ! current_user_can( self::CAPABILITY ) ) {
            wp_die( 'Unauthorized.' );
        }
        check_admin_referer( 'witen_save_login_limits', '_witen_nonce' );
        $input = [];
        foreach ( [ 'login_window_sec', 'login_max_failures', 'login_ban_sec' ] as $field ) {
            if ( array_key_exists( $field, $_POST ) ) {
                // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- exact scalar/numeric validation before mutation.
                $input[ $field ] = is_string( $_POST[ $field ] ) ? wp_unslash( $_POST[ $field ] ) : null;
            }
        }
        set_transient( 'witen_admin_notice', ( new Witen_Admin_Actions() )->save_login_limits( $input ), 30 );
        wp_safe_redirect( admin_url( 'admin.php?page=' . self::MENU_SLUG . '-settings' ) );
        exit;
    }

    /**
     * @param string $collector_url
     * @param string $api_key
     * @return array<string,mixed>|null
     */
    private function validate_api_key( $collector_url, $api_key ) {
        $url = rtrim( $collector_url, '/' ) . '/api/v1/features';
        $response = wp_remote_get( $url, [
            'timeout' => 10,
            'headers' => [
                'Authorization' => 'Bearer ' . $api_key,
                'Accept'        => 'application/json',
            ],
        ] );

        if ( is_wp_error( $response ) || wp_remote_retrieve_response_code( $response ) !== 200 ) {
            return null;
        }

        $body = wp_remote_retrieve_body( $response );
        $data = json_decode( $body, true );
        return is_array( $data ) ? $data : null;
    }

    // ----------------------------------------------------------------
    // Notice helper
    // ----------------------------------------------------------------

    /**
     * @return void
     */
    private function render_notice() {
        $this->render_hardening_notice();
        $notice = get_transient( 'witen_admin_notice' );
        if ( ! $notice ) {
            return;
        }
        delete_transient( 'witen_admin_notice' );

        $type    = in_array( $notice[0], [ 'success', 'warning' ], true ) ? $notice[0] : 'error';
        $message = wp_kses( $notice[1] ?? '', [ 'strong' => [] ] );
        echo '<div class="notice notice-' . esc_attr( $type ) . ' is-dismissible"><p>' . wp_kses( $message, [ 'strong' => [] ] ) . '</p></div>';
    }

    /**
     * Tell the owner once about recommended server rules that are off, on Witen's
     * own pages only, so a new rule is announced instead of lowering a score.
     */
    private function render_hardening_notice(): void {
        if ( ! current_user_can( self::CAPABILITY ) ) {
            return;
        }
        require_once __DIR__ . '/class-htaccess-hardening.php';
        $ids = Witen_Htaccess_Hardening::unannounced_rules();
        if ( $ids === [] ) {
            return;
        }
        $rules = Witen_Htaccess_Hardening::get_rules();
        $labels = array_map( static fn ( string $id ): string => $rules[ $id ]['label'], $ids );
        $intro = __( 'These recommended server rules are off:', 'witen-blocker' );
        if ( in_array( 'upgrade_folder_block', $ids, true ) ) {
            // The rule is new because of WordPress 7.1.4; say why before listing it.
            $intro = __( 'WordPress 7.1.4 fixed an attack on the upgrade folder, and Witen Blocker can now block that folder. These recommended server rules are off:', 'witen-blocker' );
        }
        echo '<div class="notice notice-info" id="witen-hardening-notice"><p><strong>' . esc_html__( 'Recommended server rules', 'witen-blocker' ) . '</strong></p>';
        echo '<p>' . esc_html( $intro ) . ' ' . esc_html( implode( ', ', $labels ) ) . '. ' . esc_html__( 'None of them changes how your site works for visitors.', 'witen-blocker' ) . '</p><p>';
        foreach ( [ 'enable' => [ __( 'Turn them on', 'witen-blocker' ), 'button button-primary' ], 'dismiss' => [ __( 'Not now', 'witen-blocker' ), 'button' ] ] as $choice => [ $label, $class ] ) {
            echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" style="display:inline;margin-right:8px;">';
            wp_nonce_field( 'witen_hardening_notice', '_witen_nonce' );
            echo '<input type="hidden" name="action" value="witen_hardening_notice"><input type="hidden" name="choice" value="' . esc_attr( $choice ) . '">';
            echo '<button type="submit" class="' . esc_attr( $class ) . '">' . esc_html( $label ) . '</button></form>';
        }
        echo '</p></div>';
    }

    /**
     * Validate a user-supplied redirect URL. Only allows same-site admin paths.
     *
     * @param string $redirect Raw redirect value from $_GET.
     * @param string $default  Fallback URL if redirect is empty or invalid.
     * @return string Sanitized redirect URL.
     */
    private static function validate_redirect_url( string $redirect, string $default ): string {
        $redirect = sanitize_text_field( $redirect );
        if ( $redirect === '' ) {
            return $default;
        }
        if ( function_exists( 'wp_validate_redirect' ) ) {
            $valid = wp_validate_redirect( $redirect );
            if ( $valid !== '' ) {
                return $valid;
            }
        }
        return $default;
    }

    /**
     * Resolve a login window config value: admin option override takes
     * precedence over wp-config constant, which takes precedence over default.
     * @param string $constant_name
     * @param string $option_suffix
     * @param int $default
     * @return int
     */
    private function get_login_window_option( $constant_name, $option_suffix, $default ) {
        return Witen_Core::resolve_login_setting( $constant_name, $option_suffix, $default );
    }

    /**
     * Fetch ASN data for an IP from the collector.
     *
     * @param Witen_Core $core
     * @param string     $ip
     * @return array<string,mixed>|null
     */
    private function fetch_asn_data( $core, string $ip ): ?array {
        $collector_url = $core->get_collector_url();
        $nonce = isset( $_GET['_witen_lookup_nonce'] ) && is_string( $_GET['_witen_lookup_nonce'] )
            ? sanitize_text_field( wp_unslash( $_GET['_witen_lookup_nonce'] ) ) : '';
        if ( empty( $collector_url ) || $core->get_api_key() === '' || $core->is_using_socket()
            || ! current_user_can( self::CAPABILITY ) || $nonce === ''
            || ! wp_verify_nonce( $nonce, 'witen_lookup_ip' )
            || filter_var( $ip, FILTER_VALIDATE_IP ) === false ) {
            return null;
        }

        $url = $collector_url . '/api/v1/asn/' . urlencode( $ip );
        $resp = wp_remote_get( $url, [
            'timeout' => 5,
            'redirection' => 0,
            'headers' => [
                'Authorization' => 'Bearer ' . $core->get_api_key(),
            ],
            'limit_response_size' => 65536,
        ] );

        if ( is_wp_error( $resp ) || wp_remote_retrieve_response_code( $resp ) !== 200 ) {
            return null;
        }

        $body = wp_remote_retrieve_body( $resp );
        if ( $body === '' ) {
            return null;
        }

        $decoded = json_decode( $body, true );
        return is_array( $decoded ) ? $decoded : null;
    }

    // ----------------------------------------------------------------
    // Bots page
    // ----------------------------------------------------------------

    /**
     * @return void
     */
    public function render_bots() {
        if ( ! class_exists( 'Witen_Bots' ) ) {
            echo '<div class="wrap"><p>Bot management requires Witen Core to be active.</p></div>';
            return;
        }

        $categories = Witen_Bots::get_categories();
        $allowed    = Witen_Bots::get_allowed_bots();
        $blocked    = Witen_Bots::get_blocked_bots();
        $catalog    = Witen_Bots::get_catalog_metadata();
        $core       = Witen_Core::get_instance();
        ?>
        <div class="wrap witen-wrap">
            <h1><?php esc_html_e( 'Known Bots', 'witen-blocker' ); ?></h1>
            <?php $this->render_firewall_navigation(); ?>
            <p class="description">Choose which crawlers may visit this WordPress site. Bytespider is matched by its self-reported user agent.
                <?php echo $core->is_using_socket() ? 'The Warden socket carries events and host intelligence; your choices on this page control WordPress-layer bot enforcement.' : 'Bundled bot identities work locally. Connected sites can also receive updated ranges from Witen.'; ?>
                Bot ranges are system policy and do not appear in your user-managed IP allowlist.
                Toggle a bot to override its default behavior. Changes take effect immediately.</p>
            <?php if ( empty( $catalog['dataset_version'] ) ) : ?>
                <div class="notice notice-info inline"><p><?php esc_html_e( 'Using the crawler identities included with this plugin. Every allow or block choice below is controlled here and takes effect in WordPress immediately.', 'witen-blocker' ); ?></p></div>
            <?php else : ?>
                <p><strong><?php esc_html_e( 'Catalog:', 'witen-blocker' ); ?></strong> <code><?php echo esc_html( substr( $catalog['dataset_version'], 0, 12 ) ); ?></code>
                    · <?php echo count( Witen_Bots::get_all_bots() ); ?> identities
                    <?php if ( $catalog['last_fetch'] > 0 ) : ?>
                        · <?php
                        /* translators: %s: Time since the last successful crawler catalog check. */
                        echo esc_html( sprintf( __( 'Last successful check: %s ago', 'witen-blocker' ), human_time_diff( $catalog['last_fetch'], time() ) ) ); ?>
                    <?php endif; ?></p>
            <?php endif; ?>
            <?php foreach ( Witen_Crawler_Policy::catalog()['identities'] as $name => $rule ) : ?>
                <?php if ( $rule['proof'] === 'observe' && get_transient( 'witen_crawler_seen_' . $name ) ) : ?>
                    <p><?php echo esc_html( sprintf( 'A request claimed %s in the past 24 hours. Operator identity is unverified.', $name ) ); ?></p>
                <?php endif; ?>
            <?php endforeach; ?>
            <?php $this->render_notice(); ?>

            <form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
                <?php wp_nonce_field( 'witen_save_bots', '_witen_nonce' ); ?>
                <input type="hidden" name="action" value="witen_save_bots">
                <?php if ( $core->is_using_socket() ) : ?>
                    <input type="hidden" name="witen_catalog_preference_present" value="1">
                    <p><label><input type="checkbox" name="witen_catalog_refresh" value="1" <?php checked( (bool) get_option( Witen_Bots::OPTION_SOCKET_REFRESH, false ) ); ?>>
                        <?php esc_html_e( 'Check the Collector for updated crawler ranges every six hours', 'witen-blocker' ); ?></label>
                        <br><?php esc_html_e( 'WordPress fetches the public catalog directly. Event reports still go through Warden.', 'witen-blocker' ); ?></p>
                    <?php if ( ! get_option( Witen_Bots::OPTION_SOCKET_REFRESH, false ) && ! empty( $catalog['dataset_version'] ) ) : ?>
                        <p><?php esc_html_e( 'Automatic catalog updates are off. Your crawler rules use the saved catalog.', 'witen-blocker' ); ?></p>
                    <?php endif; ?>
                <?php endif; ?>

                <?php foreach ( $categories as $cat_key => $cat ) : ?>
                <div class="witen-card">
                    <h2><?php echo esc_html( $cat['label'] ); ?></h2>
                    <p class="description"><?php echo esc_html( $cat['description'] ); ?></p>

                    <div style="text-align: right; margin-bottom: 10px;">
                        <button type="button" class="button button-small witen-cat-toggle"
                                data-cat="<?php echo esc_attr( $cat_key ); ?>"
                                data-state="allowed">Allow All</button>
                        <button type="button" class="button button-small witen-cat-toggle"
                                data-cat="<?php echo esc_attr( $cat_key ); ?>"
                                data-state="blocked">Block All</button>
                    </div>

                    <table class="witen-table">
                        <thead>
                            <tr>
                                <th><?php esc_html_e( 'Bot', 'witen-blocker' ); ?></th>
                                <th style="width: 100px;"><?php esc_html_e( 'Status', 'witen-blocker' ); ?></th>
                                <th><?php esc_html_e( 'Description', 'witen-blocker' ); ?></th>
                                <th style="width: 80px;"><?php esc_html_e( 'IP Auth', 'witen-blocker' ); ?></th>
                            </tr>
                        </thead>
                        <tbody>
                        <?php foreach ( $cat['bots'] as $bot_name ) : ?>
                            <?php
                            $all_bots = Witen_Bots::get_all_bots();
                            $info     = $all_bots[ $bot_name ] ?? null;
                            if ( ! $info ) continue;

							$current = 'allowed';
							if ( in_array( $bot_name, $blocked, true ) ) {
                                $current = 'blocked';
                            }

                            $auth_label = $bot_name === 'Baiduspider' ? 'Forward-confirmed DNS' : ( $bot_name === 'Bytespider' ? 'User agent only' : ( $info['authoritative'] ? 'Yes' : 'Prefilter' ) );
                            $auth_class = $info['authoritative'] ? 'witen-badge witen-badge-safe' : 'witen-badge';
                            ?>
                            <tr class="bot-row" data-cat="<?php echo esc_attr( $cat_key ); ?>">
                                <td>
                                    <strong><?php echo esc_html( $bot_name ); ?></strong>
                                    <?php if ( ! empty( $info['website'] ) ) : ?>
                                        <br><small><a href="<?php echo esc_url( $info['website'] ); ?>" target="_blank" rel="noopener"><?php echo esc_html( wp_parse_url( $info['website'], PHP_URL_HOST ) ?? '' ); ?></a></small>
                                    <?php endif; ?>
                                </td>
                                <td>
                                    <select name="bot_state[<?php echo esc_attr( $bot_name ); ?>]"
                                            class="bot-state-select" data-cat="<?php echo esc_attr( $cat_key ); ?>">
                                        <option value="allowed" <?php selected( $current, 'allowed' ); ?>>Allowed</option>
                                        <option value="blocked" <?php selected( $current, 'blocked' ); ?>>Blocked</option>
                                    </select>
                                </td>
                                <td style="font-size: 13px; color: #555;">
                                    <?php echo esc_html( $info['description'] ); ?>
                                    <br><small>IPv4: <?php echo esc_html( (string) count( $info['ipv4'] ) ); ?> blocks,
                                    IPv6: <?php echo esc_html( (string) count( $info['ipv6'] ) ); ?> blocks</small>
                                </td>
                                <td><span class="<?php echo esc_attr( $auth_class ); ?>"><?php echo esc_html( $auth_label ); ?></span></td>
                            </tr>
                        <?php endforeach; ?>
                        </tbody>
                    </table>
                </div>
                <?php endforeach; ?>

                <p class="submit">
                    <button type="submit" class="button button-primary"><?php esc_html_e( 'Save Bot Settings', 'witen-blocker' ); ?></button>
                </p>
            </form>
            <h2>AI content use in robots.txt</h2>
            <p>Choose which content uses to decline in the robots.txt generated by WordPress. Clear a box to use your existing rules. A static file or CDN can serve a different response.</p>
            <form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
                <?php wp_nonce_field( 'witen_crawler_robots' ); ?>
                <input type="hidden" name="action" value="witen_crawler_robots">
                <?php foreach ( [ 'Google-Extended' => 'Decline Gemini training and grounding', 'Applebot-Extended' => 'Decline Apple foundation-model training' ] as $token => $label ) : ?>
                    <p><label><input type="checkbox" name="robots_tokens[<?php echo esc_attr( $token ); ?>]" value="1" <?php checked( in_array( $token, Witen_Crawler_Robots::selected(), true ) ); ?>> <?php echo esc_html( $label . ' (' . $token . ')' ); ?></label></p>
                <?php endforeach; ?>
                <button class="button button-primary" name="operation" value="save">Save content-use preferences</button>
                <button class="button" name="operation" value="check">Check public robots.txt</button>
            </form>
            <?php $check = get_transient( Witen_Crawler_Robots::CHECK ); ?>
            <?php if ( is_array( $check ) && $check['url'] === Witen_Crawler_Robots::public_url() ) : ?>
                <p>Public check: <?php echo esc_html( $check['url'] . ' · ' . gmdate( 'Y-m-d H:i', $check['time'] ) . ' UTC' ); ?></p>
                <?php if ( isset( $check['error'] ) ) : ?><p><?php echo esc_html( $check['error'] ); ?></p><?php endif; ?>
                <?php foreach ( $check['status'] as $token => $status ) : ?><p><?php echo esc_html( $token . ' — ' . $status ); ?></p><?php endforeach; ?>
            <?php endif; ?>

        </div>
        <?php
    }

    // ----------------------------------------------------------------
    // Settings
    // ----------------------------------------------------------------

    /**
     * @return void
     */
    public function render_settings() {
        $dev_mode      = defined( 'WITEN_DEV_MODE' ) && WITEN_DEV_MODE;
        $core          = Witen_Core::get_instance();
        $collector_url = defined( 'WITEN_COLLECTOR_URL' ) ? WITEN_COLLECTOR_URL : Witen_Core::DEFAULT_COLLECTOR_URL;
        $enrollment_token = defined( 'WITEN_ENROLLMENT_TOKEN' ) ? WITEN_ENROLLMENT_TOKEN : '';
        $sensor_credential = defined( 'WITEN_SENSOR_CREDENTIAL' ) ? WITEN_SENSOR_CREDENTIAL : '';
        $stored_sensor_credential = (string) get_option( Witen_Sensor_Enrollment::CREDENTIAL_OPTION, '' );
        $socket_path   = defined( 'WITEN_SOCKET_PATH' ) ? WITEN_SOCKET_PATH : Witen_Core::DEFAULT_SOCKET_PATH;
        $site_id       = $core->get_site_id();
        $sync_interval = defined( 'WITEN_SYNC_INTERVAL' ) ? (int) WITEN_SYNC_INTERVAL : 300;
        $asn_enabled   = (bool) get_option( 'witen_asn_enabled', false );
        $login_window_sec   = $this->get_login_window_option( 'LOGIN_WINDOW_SEC', 'login_window_sec', 300 );
        $login_max_failures = $this->get_login_window_option( 'LOGIN_MAX_FAILURES', 'login_max_failures', 5 );
        $login_ban_sec      = $this->get_login_window_option( 'LOGIN_BAN_SEC', 'login_ban_sec', 3600 );
        $features_cache     = get_transient( Witen_Core::OPTION_PREFIX . 'features' );
        if ( ! is_array( $features_cache ) ) {
            $features_cache = get_option( 'witen_features_cache', null );
        }
        $queue_health       = $core->get_event_queue_health();
		$receipt_queue_health = $core->get_receipt_queue_health();
        ?>
        <div class="wrap witen-wrap">
            <h1>Witen Settings <span class="witen-badge" style="vertical-align: middle;">Version <?php echo esc_html( Witen_Core::PLUGIN_VERSION ); ?></span></h1>
            <?php $this->render_notice(); ?>

            <div class="witen-card">
                <h2>Connection<?php if ( $dev_mode ) : ?> <span class="witen-badge witen-badge-danger" style="margin-left:8px;"><?php esc_html_e( 'DEV MODE', 'witen-blocker' ); ?></span><?php endif; ?></h2>
                <form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
                    <?php wp_nonce_field( 'witen_save_settings', '_witen_nonce' ); ?>
                    <input type="hidden" name="action" value="witen_save_settings">
                    <table class="form-table">
                        <tr><th scope="row"><?php esc_html_e( 'Collector URL', 'witen-blocker' ); ?></th><td><code><?php echo esc_html( $collector_url ); ?></code><p class="description">Fixed by Witen. Managed deployments may override it only with <code>WITEN_COLLECTOR_URL</code> in <code>wp-config.php</code>.</p></td></tr>
                        <tr><th scope="row"><label for="witen_enrollment_token"><?php esc_html_e( 'Enrollment Token', 'witen-blocker' ); ?></label></th><td><?php $is_enrolled = $sensor_credential !== '' || get_option( Witen_Sensor_Enrollment::CREDENTIAL_OPTION, '' ) !== ''; $is_connecting = ! $is_enrolled && trim( (string) get_option( Witen_Sensor_Enrollment::TOKEN_OPTION, '' ) ) !== ''; ?><input type="password" id="witen_enrollment_token" name="enrollment_token" value="" placeholder="<?php echo esc_attr( $core->is_using_socket() ? 'Provided by Warden socket' : ( $is_enrolled ? 'Installation enrolled' : ( $is_connecting ? 'Connection in progress' : 'wte-...' ) ) ); ?>" style="width: 400px;" <?php disabled( $is_enrolled || $is_connecting || $core->is_using_socket() ); ?>><p class="description"><?php echo $core->is_using_socket() ? 'Warden connects this site to Witen. All WordPress security options remain controlled in this dashboard.' : ( $is_enrolled ? 'This site is connected. You can replace its access from the Witen dashboard if needed.' : ( $is_connecting ? 'Connection in progress. Witen will finish connecting this site in the background.' : 'Create a one-time setup token on the Witen dashboard and paste it here. Connecting enables security-event sharing, including IP addresses, request metadata, and login outcomes.' ) ); ?></p></td></tr>
                    <tr><th scope="row"><?php esc_html_e( 'Local Warden connection', 'witen-blocker' ); ?></th><td><p class="description"><?php esc_html_e( 'To use Warden on this server, explicitly set WITEN_SOCKET_PATH in wp-config.php. This permits sharing security events, including IP addresses, request metadata, and login outcomes, with Warden. Its configuration controls onward delivery to Witen. A detected socket alone does not enable sharing.', 'witen-blocker' ); ?></p></td></tr>
                    <tr><th scope="row"><?php esc_html_e( 'Service information', 'witen-blocker' ); ?></th><td><p class="description">Before connecting, read the <a href="https://witenlabs.com/terms" target="_blank" rel="noopener noreferrer"><?php esc_html_e( 'Terms of service', 'witen-blocker' ); ?></a> and <a href="https://witenlabs.com/privacy" target="_blank" rel="noopener noreferrer"><?php esc_html_e( 'Privacy policy', 'witen-blocker' ); ?></a>. Local controls remain available without an account.</p></td></tr>
                    </table>

                    <?php if ( $features_cache ) : ?>
                    <div class="witen-card" style="margin: 12px 0; background: #f0f6fc; border-color: #72aee6;">
                        <p style="margin: 0;"><strong><?php esc_html_e( 'Tier:', 'witen-blocker' ); ?></strong> <?php echo esc_html( $features_cache['tier'] ?? 'unknown' ); ?></p>
                        <?php if ( isset( $features_cache['features'] ) ) : ?>
                        <div style="display: grid; grid-template-columns: repeat(auto-fill, minmax(200px, 1fr)); gap: 4px 16px; margin-top: 8px;">
                        <?php foreach ( $features_cache['features'] as $feat => $enabled ) : ?>
                            <span style="font-size: 13px;"><?php echo esc_html( $enabled ? __( 'Enabled:', 'witen-blocker' ) : __( 'Unavailable:', 'witen-blocker' ) ); ?> <?php echo esc_html( ucwords( str_replace( '_', ' ', $feat ) ) ); ?></span>
                        <?php endforeach; ?>
                        </div>
                        <?php endif; ?>
                    </div>
                    <?php endif; ?>

                    <p class="submit"><button type="submit" class="button button-primary"><?php esc_html_e( 'Save & Validate', 'witen-blocker' ); ?></button></p>
                </form>
                <details id="witen-delivery" class="description"><summary><?php esc_html_e( 'Connection diagnostics', 'witen-blocker' ); ?></summary>
                    Installed plugin version: <strong><?php echo esc_html( Witen_Core::PLUGIN_VERSION ); ?></strong>.
                    Event queue: <?php echo (int) $queue_health['depth']; ?> pending,
                    oldest <?php echo (int) $queue_health['oldest_age_sec']; ?>s,
                    <?php echo (int) $queue_health['dropped_total']; ?> dropped.
					Decision receipt queue: <?php echo (int) $receipt_queue_health['depth']; ?> pending,
					<?php echo (int) $receipt_queue_health['dropped_total']; ?> dropped.
                    <?php foreach ( [ $queue_health, $receipt_queue_health ] as $delivery_health ) : ?>
                        <?php if ( $delivery_health['delivery_message'] !== '' ) : ?>
                            <p role="alert"><?php echo esc_html( $delivery_health['delivery_message'] ); ?>
                            <?php
                            /* translators: %d: Minimum seconds until a delivery retry. */
                            printf( esc_html__( 'Next attempt in at least %d seconds, when background maintenance runs.', 'witen-blocker' ), (int) max( 0, ( $delivery_health['delivery']['next_attempt_at'] ?? 0 ) - time() ) ); ?></p>
                        <?php endif; ?>
                        <?php if ( $delivery_health['quarantined'] > 0 ) : ?>
                            <p role="alert"><?php
                            /* translators: 1: Rejected records retained, 2: Older records removed at the storage limit. */
                            printf( esc_html__( '%1$d rejected records retained for diagnosis; %2$d older quarantined records removed at the storage limit.', 'witen-blocker' ), (int) $delivery_health['quarantined'], (int) $delivery_health['quarantine_evicted_total'] ); ?></p>
                        <?php endif; ?>
                    <?php endforeach; ?>
                    Background heartbeat: <?php $heartbeat = (int) get_option( Witen_Core::BACKGROUND_HEARTBEAT, 0 ); echo $heartbeat > 0 ? esc_html( gmdate( 'Y-m-d H:i:s', $heartbeat ) . ' UTC' ) : 'not yet recorded'; ?>.
                </details>
            </div>

            <div class="witen-card" id="witen-comment-protection">
                <h2><?php esc_html_e( 'Comment spam protection', 'witen-blocker' ); ?></h2>
                <p><?php esc_html_e( 'Open Comments > Spam to review flagged comments. Select Not Spam to restore a comment.', 'witen-blocker' ); ?></p>
                <form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
                    <?php wp_nonce_field( 'witen_save_spam_settings', '_witen_nonce' ); ?>
                    <input type="hidden" name="action" value="witen_save_spam_settings">
                    <label><input type="checkbox" name="comment_spam_enabled" value="1" <?php checked( Witen_Spam::enabled() ); ?>> <?php esc_html_e( 'Protect comments from spam', 'witen-blocker' ); ?></label>
                    <p class="description"><?php esc_html_e( 'Hidden-field and timing checks catch automated comments, and a comment that is nothing but one link between two colons goes to the Spam folder (comments from moderators and administrators are not affected). Turn this off if another plugin, such as Akismet, already filters your comments.', 'witen-blocker' ); ?></p>
                    <label><input type="checkbox" name="shared_spam_enabled" value="1" <?php checked( (bool) get_option( 'witen_shared_spam_enabled', true ) ); ?> <?php disabled( ! Witen_Spam::enabled() ); ?>> <?php esc_html_e( 'Also use the shared spammer list (connected sites)', 'witen-blocker' ); ?></label>
                    <p class="description"><?php esc_html_e( 'This list marks comments as spam and, with signup protection on, refuses signups. It does not add login, firewall, or site-wide blocks. The list refreshes in the background; unavailable or expired data does not reject comments or signups.', 'witen-blocker' ); ?></p>
                    <?php $spam_status = $core->shared_spam_status(); ?>
                    <p><?php if ( $spam_status['status'] === 'current' ) {
                        /* translators: %d: Addresses in the current shared spammer list. */
                        printf( esc_html__( 'Current shared list: %d addresses.', 'witen-blocker' ), (int) $spam_status['count'] );
                    } elseif ( $spam_status['status'] === 'disabled' ) {
                        esc_html_e( 'Shared protection is off or this site is not connected.', 'witen-blocker' );
                    } else {
                        esc_html_e( 'Awaiting a current shared list. Local checks remain active.', 'witen-blocker' );
                    } ?></p>
                    <button type="submit" class="button"><?php esc_html_e( 'Save comment protection', 'witen-blocker' ); ?></button>
                </form>
            </div>

            <div class="witen-card" id="witen-signup-protection">
                <h2><?php esc_html_e( 'Signup spam protection', 'witen-blocker' ); ?></h2>
                <p><?php esc_html_e( 'Witen refuses spam signups before an account exists, on the WordPress registration screen, multisite signup, and the WooCommerce account form. Refused signups never reach your inbox or the Users list.', 'witen-blocker' ); ?></p>
                <form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
                    <?php wp_nonce_field( 'witen_save_signup_settings', '_witen_nonce' ); ?>
                    <input type="hidden" name="action" value="witen_save_signup_settings">
                    <label><input type="checkbox" name="signup_spam_enabled" value="1" <?php checked( Witen_Signup_Spam::enabled() ); ?>> <?php esc_html_e( 'Protect signups from spam', 'witen-blocker' ); ?></label>
                    <p class="description"><?php esc_html_e( 'Refuses usernames that are messages, forms submitted without loading them, hidden-field bots, and addresses on the shared spammer list (connected sites). An address that keeps trying is locked out like repeated failed sign-ins.', 'witen-blocker' ); ?></p>
                    <fieldset>
                        <legend><?php esc_html_e( 'How strict usernames are', 'witen-blocker' ); ?></legend>
                        <?php $witen_username_rule = Witen_Signup_Spam::username_rule(); ?>
                        <label><input type="radio" name="signup_username_rule" value="relaxed" <?php checked( $witen_username_rule, 'relaxed' ); ?>> <?php esc_html_e( 'Relaxed: no links, at most three words (allows "John Smith")', 'witen-blocker' ); ?></label><br>
                        <label><input type="radio" name="signup_username_rule" value="standard" <?php checked( $witen_username_rule, 'standard' ); ?>> <?php esc_html_e( 'Standard (recommended): letters, numbers, and . _ - @, no spaces or links', 'witen-blocker' ); ?></label><br>
                        <label><input type="radio" name="signup_username_rule" value="strict" <?php checked( $witen_username_rule, 'strict' ); ?>> <?php esc_html_e( 'Strict: English letters, numbers, and . _ - only, 3 to 30 characters', 'witen-blocker' ); ?></label>
                    </fieldset>
                    <label><input type="checkbox" name="signup_quiet_suspicious" value="1" <?php checked( Witen_Signup_Spam::quiet_suspicious_email() ); ?>> <?php esc_html_e( 'Don\'t email me about signups whose username looks like a message', 'witen-blocker' ); ?></label>
                    <p class="description"><?php esc_html_e( 'Signup spammers write their ad in the username because WordPress emails it to you. With relaxed usernames, or for accounts created outside these forms, this keeps such names out of your inbox. Other new-user emails are unchanged.', 'witen-blocker' ); ?></p>
                    <details>
                        <summary><?php esc_html_e( 'Advanced', 'witen-blocker' ); ?></summary>
                        <fieldset>
                            <legend><?php esc_html_e( 'How long a signup page stays valid', 'witen-blocker' ); ?></legend>
                            <?php $witen_form_days = Witen_Signup_Spam::form_max_age_days(); ?>
                            <label><input type="radio" name="signup_form_max_age_days" value="1" <?php checked( $witen_form_days, 1 ); ?>> <?php esc_html_e( '1 day', 'witen-blocker' ); ?></label>
                            <label><input type="radio" name="signup_form_max_age_days" value="7" <?php checked( $witen_form_days, 7 ); ?>> <?php esc_html_e( '7 days (recommended)', 'witen-blocker' ); ?></label>
                            <label><input type="radio" name="signup_form_max_age_days" value="30" <?php checked( $witen_form_days, 30 ); ?>> <?php esc_html_e( '30 days', 'witen-blocker' ); ?></label>
                        </fieldset>
                        <p class="description"><?php esc_html_e( 'Each signup form carries a timestamp. A visitor whose page is older than this is asked to reload it, and is never locked out. Choose 30 days if a cache keeps your signup or account page longer than a week.', 'witen-blocker' ); ?></p>
                        <label><input type="checkbox" name="signup_admin_email_off" value="1" <?php checked( Witen_Signup_Spam::admin_email_off() ); ?>> <?php esc_html_e( 'Stop all new-user emails to me', 'witen-blocker' ); ?></label>
                        <p class="description"><?php esc_html_e( 'WordPress will no longer tell you when anyone registers, including real people. New users still get their own welcome email. Check Users for new accounts instead.', 'witen-blocker' ); ?></p>
                    </details>
                    <?php $signups_by_date = Witen_Signup_Spam::get_blocks_by_date(); $signups_today = (int) ( $signups_by_date[ gmdate( 'Y-m-d' ) ] ?? 0 ); ?>
                    <p><?php
                    /* translators: 1: Spam signups refused today, 2: Spam signups refused in total. */
                    printf( esc_html__( 'Refused today: %1$s. Total: %2$s.', 'witen-blocker' ), esc_html( number_format_i18n( $signups_today ) ), esc_html( number_format_i18n( Witen_Signup_Spam::get_total_blocked() ) ) ); ?></p>
                    <button type="submit" class="button"><?php esc_html_e( 'Save signup protection', 'witen-blocker' ); ?></button>
                </form>
                <?php if ( defined( 'WC_VERSION' ) ) { require __DIR__ . '/../templates/woocommerce-signup-review.php'; } ?>
            </div>

            <div class="witen-card" id="witen-vulnerability-alerts">
                <h2><?php esc_html_e( 'Vulnerability alerts', 'witen-blocker' ); ?></h2>
                <form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
                    <?php wp_nonce_field( 'witen_save_inventory_settings', '_witen_nonce' ); ?>
                    <input type="hidden" name="action" value="witen_save_inventory_settings">
                    <label><input type="checkbox" name="share_inventory" value="1" <?php checked( $core->inventory_sharing_enabled() ); ?>> <?php esc_html_e( 'Share installed plugin and theme versions so Witen can warn you about vulnerable ones.', 'witen-blocker' ); ?></label>
                    <p class="description"><?php esc_html_e( 'Witen receives each installed plugin and theme folder name, its version, and whether it is active. No file contents, settings, or user data are sent. Witen matches the list against known vulnerabilities and shows affected ones on the Vulnerabilities page of your Witen dashboard. If this site connects through Warden, Warden sends the list, along with the WordPress and PHP versions, only when package listing is turned on for the server too. Turning this off deletes the list Witen holds for this site.', 'witen-blocker' ); ?></p>
                    <?php $inventory = $core->inventory_status(); ?>
                    <p><?php if ( defined( 'WITEN_NO_TELEMETRY' ) && WITEN_NO_TELEMETRY ) {
                        esc_html_e( 'Off: WITEN_NO_TELEMETRY is set for this site.', 'witen-blocker' );
                    } elseif ( $inventory['status'] === 'unavailable' && $core->inventory_sharing_enabled() ) {
                        esc_html_e( 'Waiting for a Witen connection. Connect this site to Witen first.', 'witen-blocker' );
                    } elseif ( $inventory['status'] === 'warden_off' && ( $core->inventory_sharing_enabled() || $inventory['shared'] ) ) {
                        esc_html_e( 'Package listing is turned off in Warden on this server. Ask the server operator to set [inventory] enabled = true in warden.toml and restart Warden. Witen Blocker checks again daily.', 'witen-blocker' );
                    } elseif ( $inventory['status'] === 'warden_outdated' && ( $core->inventory_sharing_enabled() || $inventory['shared'] ) ) {
                        esc_html_e( 'Warden on this server cannot forward this list. It needs Warden 0.1.35 or later. Witen Blocker checks again daily.', 'witen-blocker' );
                    } elseif ( $inventory['status'] === 'ok' ) {
                        /* translators: 1: Plugins shared, 2: Themes shared, 3: Date and time of the last report. */
                        printf( esc_html__( 'Last shared %3$s: %1$d plugins and %2$d themes.', 'witen-blocker' ), (int) $inventory['plugins'], (int) $inventory['themes'], esc_html( wp_date( 'Y-m-d H:i', $inventory['reported_at'] ) ?: 'recently' ) );
                    } elseif ( $inventory['status'] === 'unsupported' ) {
                        esc_html_e( 'The Witen collector does not accept this list yet. Witen Blocker tries again daily.', 'witen-blocker' );
                    } elseif ( $inventory['status'] === 'failed' ) {
                        esc_html_e( 'The last attempt failed. Witen Blocker tries again within an hour.', 'witen-blocker' );
                    } elseif ( $core->inventory_sharing_enabled() ) {
                        esc_html_e( 'The first list is sent during the next background run.', 'witen-blocker' );
                    } elseif ( $inventory['shared'] ) {
                        esc_html_e( 'Deleting the shared list during the next background run.', 'witen-blocker' );
                    } else {
                        esc_html_e( 'Off. Nothing is shared.', 'witen-blocker' );
                    } ?></p>
                    <button type="submit" class="button"><?php esc_html_e( 'Save vulnerability alerts', 'witen-blocker' ); ?></button>
                </form>
            </div>

            <div class="witen-card" id="witen-advanced-settings">
                <h2><?php esc_html_e( 'Advanced Settings', 'witen-blocker' ); ?></h2>
                <p class="description"><?php esc_html_e( 'Advanced tools can make the site unavailable when used incorrectly.', 'witen-blocker' ); ?></p>
                <form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
                    <?php wp_nonce_field( 'witen_save_advanced', '_witen_nonce' ); ?>
                    <input type="hidden" name="action" value="witen_save_advanced">
                    <label>
                        <input type="checkbox" name="htaccess_editor_enabled" value="1" <?php checked( (bool) get_option( 'witen_advanced_htaccess_editor', false ) ); ?>>
                        Enable the advanced <code>.htaccess</code> viewer/editor
                    </label>
                    <p class="description"><?php esc_html_e( 'The editor is restricted to administrators, creates a local backup before every save, and detects concurrent changes.', 'witen-blocker' ); ?></p>
					<?php $advanced_pro = $core->can_use_htaccess_backups(); ?>
					<details><summary><?php esc_html_e( 'Shared threat-feed settings (connected sites)', 'witen-blocker' ); ?></summary>
					<p><label for="witen_blocklist_profile"><strong><?php esc_html_e( 'Distributed blocklist profile', 'witen-blocker' ); ?></strong></label><br>
					<select id="witen_blocklist_profile" name="blocklist_profile">
					<?php $selected_profile=(string)get_option('witen_blocklist_profile','wordpress'); foreach ([ 'wordpress'=>'WordPress threats', 'ssh'=>'SSH threats (paid plans)', 'global'=>'Global intelligence (paid plans)', 'correlated'=>'Correlated top offenders (Pro)' ] as $profile_id=>$profile_label): ?>
						<option value="<?php echo esc_attr($profile_id); ?>" <?php selected($selected_profile,$profile_id); ?> <?php disabled(!$core->can_use_blocklist_profile($profile_id)); ?>><?php echo esc_html($profile_label); ?></option>
					<?php endforeach; ?>
					</select></p>
					<p class="description"><?php esc_html_e( 'WordPress focuses on attacks observed against WordPress and XML-RPC. Global and correlated profiles broaden enforcement; informational network catalogs are never treated as hostile addresses.', 'witen-blocker' ); ?></p>
					<p><label for="witen_blocklist_strictness"><strong><?php esc_html_e( 'Enforcement strictness', 'witen-blocker' ); ?></strong></label><br>
					<select id="witen_blocklist_strictness" name="blocklist_strictness">
					<?php $selected_strictness=(string)get_option('witen_blocklist_strictness','balanced'); foreach ([ 'conservative'=>'Conservative — score 100+', 'balanced'=>'Balanced — score 10+', 'broad'=>'Broad — score 2+', 'aggressive'=>'Aggressive — any positive score' ] as $strictness_id=>$strictness_label): ?>
						<option value="<?php echo esc_attr($strictness_id); ?>" <?php selected($selected_strictness,$strictness_id); ?>><?php echo esc_html($strictness_label); ?></option>
					<?php endforeach; ?>
					</select></p>
					<p class="description"><strong><?php esc_html_e( 'Score means aggregate Witen hostile-reputation evidence.', 'witen-blocker' ); ?></strong> Conservative installs fewer, strongest-evidence addresses. Balanced is recommended. Broad increases coverage with some additional false-positive risk. Aggressive installs every address with positive hostile evidence and has the highest false-positive risk. Correlated top offenders are already high-signal and are not widened by this setting.</p>
					<?php $profile_status=get_option('witen_blocklist_profile_status',[]); if(is_array($profile_status)&&!empty($profile_status['version'])): ?>
					<p class="description">Installed profile: <code><?php echo esc_html((string)$profile_status['profile']); ?></code>, strictness <code><?php echo esc_html((string)($profile_status['strictness']??'unknown')); ?></code>, version <code><?php echo esc_html(substr((string)$profile_status['version'],0,16)); ?></code>, <?php echo (int)$profile_status['count']; ?> addresses.</p>
					<?php endif; ?>
					</details>
					<p><label for="witen_tor_exit_policy"><strong><?php esc_html_e( 'Tor exit nodes', 'witen-blocker' ); ?></strong></label><br>
					<select id="witen_tor_exit_policy" name="tor_exit_policy">
					<?php $tor_policy=(string)get_option('witen_tor_exit_policy','allow'); foreach ([ 'allow'=>'Allow Tor exit nodes', 'block'=>'Block Tor exit nodes' ] as $policy_id=>$policy_label): ?>
						<option value="<?php echo esc_attr($policy_id); ?>" <?php selected($tor_policy,$policy_id); ?>><?php echo esc_html($policy_label); ?></option>
					<?php endforeach; ?>
					</select></p>
					<p class="description"><?php esc_html_e( 'Uses the collector-managed Tor exit-node catalog. Allowing Tor does not override hostile-reputation, login-defense, or exploit blocks.', 'witen-blocker' ); ?></p>
					<label><input type="checkbox" name="deny_missing_user_agent" value="1" <?php checked((bool)get_option(Witen_Core::USER_AGENT_MISSING_OPTION,false)); ?>> Deny requests with a missing or <code>-</code> User-Agent</label>
					<p class="description">Optional local policy. The resulting <code>user_agent_missing</code> event is retained for audit but does not contribute hostile IP reputation.</p>
					<label><input type="checkbox" name="htaccess_offsite_backups" value="1" <?php checked((bool)get_option(Witen_Htaccess_Backups::OPTION_ENABLED,false)); ?> <?php disabled(!$advanced_pro); ?>> Upload encrypted off-site <code>.htaccess</code> backups (Pro)</label>
					<p class="description"><?php esc_html_e( 'Enabling this service permits encrypted uploads and dashboard-requested restores of .htaccess. Witen can decrypt stored backups to return requested restores and retains the newest 10 versions. Your site writes a restore only when it matches one of the last 10 backups it uploaded, and puts the previous file back if your site stops loading. Disable this setting to stop uploads and remote restores. Local editing and local backups do not require a subscription.', 'witen-blocker' ); ?></p>
					<?php $restore_refusal = Witen_Htaccess_Backups::last_refused_restore(); if ( $restore_refusal !== null && $restore_refusal['at'] >= time() - 30 * DAY_IN_SECONDS ) : ?>
					<div class="notice notice-error inline" id="witen-htaccess-restore-refused"><p><?php
						echo esc_html( Witen_Htaccess_Backups::refused_restore_message() . ' ' );
						/* translators: %s: date and time of the refusal. */
						echo esc_html( sprintf( __( 'Refused on %s.', 'witen-blocker' ), wp_date( 'Y-m-d H:i', $restore_refusal['at'] ) ?: 'an unknown date' ) );
					?></p></div>
					<?php endif; ?>
					<?php if(!$advanced_pro): ?><p class="description"><?php esc_html_e( 'A Pro entitlement is required; this setting remains off.', 'witen-blocker' ); ?></p><?php endif; ?>
					<h3><?php esc_html_e( 'Login names', 'witen-blocker' ); ?></h3>
					<label><input type="checkbox" name="hide_login_names" value="1" <?php checked( Witen_Core::hides_login_names() ); ?>> <?php esc_html_e( 'Keep login names from visitors', 'witen-blocker' ); ?></label>
					<p class="description"><?php esc_html_e( 'On by default. Attackers ask a site who its users are before guessing passwords. With this on, visitors who are not signed in get "not found" when they ask for a user by number (?author=1) or through the REST API, the sign-in and password-reset screens give the same answer whether or not an account exists, and the preview card other sites fetch for your posts leaves the author out. Your pages, bylines, and feeds do not change. On a site with plain permalinks, an author who has published keeps their author page.', 'witen-blocker' ); ?></p>
					<label><input type="checkbox" name="hide_author_pages" value="1" <?php checked( Witen_Core::hides_author_pages() ); ?>> <?php esc_html_e( 'Also hide author pages, the user sitemap, and author names in feeds', 'witen-blocker' ); ?></label>
					<p class="description"><?php
						esc_html_e( 'Off by default, because these are real pages on many blogs. WordPress builds each author\'s page address from their login name (yoursite/author/login-name/), so an author page tells a visitor that login name. Turn this on if your site does not need author pages: they answer "not found", users leave the sitemap, and feeds stop naming the author.', 'witen-blocker' );
						$witen_exposed_authors = Witen_Core::authors_whose_address_is_their_login();
						if ( $witen_exposed_authors > 0 ) {
							echo ' <strong>';
							/* translators: %d: number of user accounts. */
							echo esc_html( sprintf( _n( '%d account that can publish has an author address that is its login name.', '%d accounts that can publish have an author address that is their login name.', $witen_exposed_authors, 'witen-blocker' ), $witen_exposed_authors ) );
							echo '</strong> ';
							esc_html_e( 'If you keep author pages, give those accounts two-factor sign-in, and set "Display name publicly as" on each profile to something other than the login name.', 'witen-blocker' );
						}
					?></p>
					<label><input type="checkbox" name="abilities_allow_changes" value="1" <?php checked( Witen_Abilities::changes_allowed() ); ?>> <?php esc_html_e( 'Let connected tools change blocking', 'witen-blocker' ); ?></label>
					<p class="description"><?php esc_html_e( 'On WordPress 6.9 and later, tools you connect as an administrator, such as an AI assistant, can read Witen Blocker\'s status, blocks, activity, and scan results. Turn this on to also let them block, unblock, and allowlist addresses. They cannot block the address they connect from, or an address an administrator signed in from in the last 30 days. Every change is recorded in the audit log. What they read includes request paths and file names chosen by attackers, which can be written to mislead an assistant, so turn this on only for tools you trust to treat that text as data.', 'witen-blocker' ); ?></p>
                    <p class="submit"><button type="submit" class="button"><?php esc_html_e( 'Save Advanced Settings', 'witen-blocker' ); ?></button></p>
                </form>
            </div>

            <?php $this->render_login_limits(); ?>

            <?php $this->render_trusted_proxies( $core ); ?>

            <?php if ( $dev_mode ) : ?>
            <div class="witen-card" style="margin-top: 16px;">
                <h2>Advanced <span class="witen-badge witen-badge-danger" style="margin-left:8px;"><?php esc_html_e( 'DEV MODE', 'witen-blocker' ); ?></span></h2>
                <p class="description">Dev mode is active. Settings saved here take precedence over <code>wp-config.php</code> constants.</p>
                <form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
                    <?php wp_nonce_field( 'witen_save_settings', '_witen_nonce' ); ?>
                    <input type="hidden" name="action" value="witen_save_settings">
                    <table class="form-table">
                        <tr><th scope="row"><label for="witen_socket_path"><?php esc_html_e( 'Socket Path', 'witen-blocker' ); ?></label></th><td><input type="text" id="witen_socket_path" name="socket_path" value="<?php echo esc_attr( get_option( 'witen_socket_path_override', $socket_path ) ); ?>" placeholder="<?php echo esc_attr( $socket_path ); ?>" style="width: 400px;"><p class="description">Default: <code><?php echo esc_html( Witen_Core::DEFAULT_SOCKET_PATH ); ?></code>.</p></td></tr>
                        <tr><th scope="row"><label for="witen_site_id"><?php esc_html_e( 'Site ID', 'witen-blocker' ); ?></label></th><td><input type="text" id="witen_site_id" name="site_id" value="<?php echo esc_attr( get_option( 'witen_site_id_override', $site_id ) ); ?>" placeholder="<?php echo esc_attr( $site_id ); ?>" style="width: 400px;"><p class="description"><?php esc_html_e( 'Defaults to hostname.', 'witen-blocker' ); ?></p></td></tr>
                        <tr><th scope="row"><label for="witen_sync_interval"><?php esc_html_e( 'Sync Interval (s)', 'witen-blocker' ); ?></label></th><td><input type="number" id="witen_sync_interval" name="sync_interval" value="<?php echo esc_attr( get_option( 'witen_sync_interval_override', $sync_interval ) ); ?>" placeholder="<?php echo esc_attr( (string) $sync_interval ); ?>" min="30" style="width: 120px;"></td></tr>
                        <tr><th scope="row"><label for="witen_asn_enabled"><?php esc_html_e( 'Fake Crawler Detection', 'witen-blocker' ); ?></label></th><td><label><input type="checkbox" name="asn_enabled" value="1" <?php checked( $asn_enabled ); ?>> Enable ASN-based fake crawler detection.</label></td></tr>
                    </table>
                    <p class="submit"><button type="submit" class="button button-primary"><?php esc_html_e( 'Save Settings', 'witen-blocker' ); ?></button></p>
                </form>
            </div>
            <?php endif; ?>

            <details class="witen-card"><summary><?php esc_html_e( 'Runtime configuration', 'witen-blocker' ); ?></summary>
                <h2><?php esc_html_e( 'Runtime Configuration', 'witen-blocker' ); ?></h2>
                <p><?php esc_html_e( 'Effective values and their sources. Constants are optional overrides for managed environments such as WP Engine and Pantheon.', 'witen-blocker' ); ?></p>
                <table class="witen-table" style="margin-top: 10px;"><thead><tr><th><?php esc_html_e( 'Setting', 'witen-blocker' ); ?></th><th><?php esc_html_e( 'Effective Value', 'witen-blocker' ); ?></th><th><?php esc_html_e( 'Source', 'witen-blocker' ); ?></th><th><?php esc_html_e( 'Description', 'witen-blocker' ); ?></th></tr></thead><tbody>
                    <tr><td><code>WITEN_COLLECTOR_URL</code></td><td><?php echo $collector_url ? esc_html( $collector_url ) : '<em>not configured</em>'; ?></td><td><?php echo defined( 'WITEN_COLLECTOR_URL' ) ? 'wp-config.php' : 'secure default'; ?></td><td><?php esc_html_e( 'Collector API URL', 'witen-blocker' ); ?></td></tr>
                    <tr><td><code>WITEN_ENROLLMENT_TOKEN</code></td><td><?php echo $enrollment_token ? '<em>present</em>' : '<em>consumed or absent</em>'; ?></td><td><?php echo defined( 'WITEN_ENROLLMENT_TOKEN' ) ? 'wp-config.php' : 'WordPress'; ?></td><td><?php esc_html_e( 'One-time installation enrollment token', 'witen-blocker' ); ?></td></tr>
                    <tr><td><code>WITEN_SENSOR_CREDENTIAL</code></td><td><?php echo ( $sensor_credential !== '' || $stored_sensor_credential !== '' ) ? '<span class="witen-badge witen-badge-safe">enrolled</span>' : '<em>not enrolled</em>'; ?></td><td><?php echo $sensor_credential !== '' ? 'wp-config.php' : ( $stored_sensor_credential !== '' ? 'protected WordPress option' : '-' ); ?></td><td><?php esc_html_e( 'Per-installation credential; secret value is never displayed', 'witen-blocker' ); ?></td></tr>
                    <tr><td><code>WITEN_SOCKET_PATH</code></td><td><?php echo esc_html( $socket_path ); ?></td><td><?php echo defined( 'WITEN_SOCKET_PATH' ) ? 'wp-config.php' : 'default'; ?></td><td><?php esc_html_e( 'Warden socket path', 'witen-blocker' ); ?></td></tr>
                    <tr><td><code>WITEN_SITE_ID</code></td><td><?php echo esc_html( $site_id ); ?></td><td><?php echo defined( 'WITEN_SITE_ID' ) ? 'wp-config.php' : 'generated installation identity'; ?></td><td><?php esc_html_e( 'Collector asset identity', 'witen-blocker' ); ?></td></tr>
                    <tr><td><code>WITEN_SYNC_INTERVAL</code></td><td><?php echo (int) $sync_interval; ?>s</td><td><?php esc_html_e( 'Blocklist sync interval', 'witen-blocker' ); ?></td></tr>
                    <tr><td><code>WITEN_LOGIN_WINDOW_SEC</code></td><td><?php echo esc_html( (string) $login_window_sec ); ?>s</td><td><?php esc_html_e( 'Login failure window', 'witen-blocker' ); ?></td></tr>
                    <tr><td><code>WITEN_LOGIN_MAX_FAILURES</code></td><td><?php echo esc_html( (string) $login_max_failures ); ?></td><td><?php esc_html_e( 'Failures before ban', 'witen-blocker' ); ?></td></tr>
                    <tr><td><code>WITEN_LOGIN_BAN_SEC</code></td><td><?php echo esc_html( (string) $login_ban_sec ); ?>s</td><td><?php esc_html_e( 'Ban duration', 'witen-blocker' ); ?></td></tr>
                    <tr><td><code>WITEN_SEND_MALWARE_SAMPLES</code></td><td><?php echo ( defined( 'WITEN_SEND_MALWARE_SAMPLES' ) && WITEN_SEND_MALWARE_SAMPLES === true ) ? '<span class="witen-badge witen-badge-safe">enabled</span>' : '<em>not set</em>'; ?></td><td><?php esc_html_e( 'Explicitly permit uploads of up to 32 KiB from high-confidence files', 'witen-blocker' ); ?></td></tr>
                    <tr><td><code>WITEN_DEV_MODE</code></td><td><?php echo $dev_mode ? '<span class="witen-badge witen-badge-danger">active</span>' : '<em>not set</em>'; ?></td><td><?php esc_html_e( 'Enable dev mode overrides', 'witen-blocker' ); ?></td></tr>
                </tbody></table>
            </details>
        </div>
        <?php
    }

    // ----------------------------------------------------------------
    // Blocked IPs
    // ----------------------------------------------------------------

    /**
     * @return void
     */
    public function render_blocked_ips() {
        $core = Witen_Core::get_instance();
        $ips  = $core->get_blocked_ip_entries();
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- search is read-only.
		$search = isset( $_GET['s'] ) ? substr( sanitize_text_field( wp_unslash( $_GET['s'] ) ), 0, 64 ) : '';
		if ( $search !== '' ) {
			$ips = array_filter( $ips, static function ( array $entry, string $ip ) use ( $search ): bool {
				return stripos( $ip, $search ) !== false || stripos( implode( ' ', $entry['sources'] ), $search ) !== false;
			}, ARRAY_FILTER_USE_BOTH );
		}
        uasort( $ips, static function ( array $left, array $right ): int {
            return $right['timestamp'] <=> $left['timestamp'];
        } );
        // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- pagination is read-only.
        $page     = isset( $_GET['paged'] ) ? max( 1, (int) sanitize_text_field( wp_unslash( $_GET['paged'] ) ) ) : 1;
        $per_page = 50;
        $total    = count( $ips );
        $offset   = ( $page - 1 ) * $per_page;
        $items    = array_slice( $ips, $offset, $per_page, true );
        $pages    = ceil( $total / $per_page );
        $sync_status = get_option( Witen_Core::BLOCKLIST_SYNC_STATUS_OPTION, [] );
        $warden = $core->is_using_socket();
        $actionable = false;
        ?>
        <div class="wrap witen-wrap"><h1><?php esc_html_e( 'IP Blocklist', 'witen-blocker' ); ?></h1><?php $this->render_firewall_navigation(); $this->render_notice(); ?>
            <?php if ( $warden ) { $this->render_warden_firewall_note( $core ); } ?>
            <div class="witen-card"><h2><?php esc_html_e( 'Manual Block', 'witen-blocker' ); ?></h2>
                <?php if ( $warden ) : ?><p class="description"><?php esc_html_e( 'Blocks you add here stop requests inside WordPress, and you can lift them here. To block at the firewall instead, run this on the server:', 'witen-blocker' ); ?> <code>sudo warden ban 203.0.113.7</code></p><?php endif; ?>
                <form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="display: flex; gap: 10px; align-items: flex-end;">
                    <?php wp_nonce_field( 'witen_block_ip', '_witen_nonce' ); ?><input type="hidden" name="action" value="witen_block_ip">
                    <div><input type="text" name="ip" placeholder="IP address" required pattern="[0-9a-fA-F:.\/]+" style="width: 250px;"></div>
                    <div><input type="text" name="reason" placeholder="Reason (optional)" style="width: 250px;"></div>
                    <button type="submit" class="button button-primary"><?php esc_html_e( 'Block IP', 'witen-blocker' ); ?></button>
                </form></div>
            <div class="witen-card">
				<form method="get" action="" style="display:flex;gap:10px;margin-bottom:12px;">
					<input type="hidden" name="page" value="<?php echo esc_attr( self::MENU_SLUG . '-blocked' ); ?>">
					<label class="screen-reader-text" for="witen-blocklist-search"><?php esc_html_e( 'Search blocklist', 'witen-blocker' ); ?></label>
					<input id="witen-blocklist-search" type="search" name="s" value="<?php echo esc_attr( $search ); ?>" placeholder="Search IP or source" maxlength="64">
					<button type="submit" class="button"><?php esc_html_e( 'Search blocklist', 'witen-blocker' ); ?></button>
					<?php if ( $search !== '' ) : ?><a class="button" href="?page=<?php echo esc_attr( self::MENU_SLUG . '-blocked' ); ?>">Clear</a><?php endif; ?>
				</form>
                <form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
                    <?php wp_nonce_field( 'witen_bulk_action', '_witen_nonce' ); ?><input type="hidden" name="action" value="witen_bulk_action"><input type="hidden" name="context" value="blocked">
                    <p style="margin-bottom: 6px;"><strong><?php echo esc_html( number_format_i18n( $total ) ); ?></strong> IPs currently installed for blocking.</p>
                    <p class="description"><?php esc_html_e( 'Blocklist entries are policy data, not a count of requests stopped. Allowlist exceptions and other request checks can affect enforcement.', 'witen-blocker' ); ?></p>
                    <?php if ( is_array( $sync_status ) && ( $sync_status['status'] ?? '' ) === 'success' ) : ?>
                        <p class="description" style="margin-bottom: 10px;">Last collector sync received <?php echo esc_html( number_format_i18n( (int) ( $sync_status['received'] ?? 0 ) ) ); ?> entries; installed <?php echo esc_html( number_format_i18n( (int) ( $sync_status['installed'] ?? 0 ) ) ); ?> after <?php echo esc_html( number_format_i18n( (int) ( $sync_status['allowlist_exclusions'] ?? 0 ) ) ); ?> allowlist exclusions.</p>
                    <?php elseif ( is_array( $sync_status ) && ( $sync_status['status'] ?? '' ) === 'failed' ) : ?>
                        <p role="alert" class="description" style="color:#b32d2e; margin-bottom: 10px;">Last collector sync failed: <?php echo esc_html( (string) ( $sync_status['error'] ?? 'unknown error' ) ); ?></p>
                    <?php else : ?>
                        <p class="description" style="margin-bottom: 10px;"><?php esc_html_e( 'No completed collector blocklist sync has been recorded yet.', 'witen-blocker' ); ?></p>
                    <?php endif; ?>
                    <table class="witen-table"><thead><tr><th style="width: 30px;"><input type="checkbox" id="witen-select-all"></th><th><?php esc_html_e( 'IP', 'witen-blocker' ); ?></th><th><?php esc_html_e( 'Source', 'witen-blocker' ); ?></th><th><?php esc_html_e( 'First Seen', 'witen-blocker' ); ?></th><th><?php esc_html_e( 'Actions', 'witen-blocker' ); ?></th></tr></thead><tbody>
                    <?php if ( empty( $items ) ) : ?><tr><td colspan="5" style="color: #646970;"><?php esc_html_e( 'No matching blocklist entries.', 'witen-blocker' ); ?></td></tr>
                    <?php else : $current_request_uri = isset( $_SERVER['REQUEST_URI'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : ''; foreach ( $items as $ip => $entry ) : $ip = (string) $ip; $firewall = $core->is_firewall_enforced( $ip ); $actionable = $actionable || ! $firewall; ?>
                        <tr><td><?php if ( ! $firewall ) : ?><input type="checkbox" name="ips[]" value="<?php echo esc_attr( $ip ); ?>"><?php endif; ?></td><td class="ip"><?php echo esc_html( $ip ); ?></td><td><?php echo esc_html( implode( ', ', $entry['sources'] ) ); ?></td><td><?php echo esc_html( $entry['timestamp'] > 0 ? ( wp_date( 'Y-m-d H:i:s', $entry['timestamp'] ) ?: 'Unknown' ) : 'Unknown' ); ?></td><td class="actions"><?php if ( $firewall ) : ?><span class="witen-firewall-held"><?php esc_html_e( 'Held by Warden', 'witen-blocker' ); ?></span><?php else : ?><a href="<?php echo esc_url( wp_nonce_url( admin_url( 'admin-post.php?action=witen_unblock_ip&ip=' . urlencode( $ip ) . '&redirect=' . urlencode( $current_request_uri ) ), 'witen_unblock_ip_' . $ip, '_witen_nonce' ) ); ?>" style="color: #d63638;">Unblock</a> | <a href="<?php echo esc_url( wp_nonce_url( admin_url( 'admin-post.php?action=witen_allowlist_ip&ip=' . urlencode( $ip ) . '&redirect=' . urlencode( $current_request_uri ) ), 'witen_allowlist_ip_' . $ip, '_witen_nonce' ) ); ?>" style="color: #00a32a;">Allowlist</a><?php endif; ?></td></tr>
                    <?php endforeach; endif; ?></tbody></table>
                    <?php if ( $actionable ) : ?><div style="margin-top: 10px; display: flex; gap: 10px;"><select name="bulk_action" style="width: 200px;"><option value="">Bulk Actions</option><option value="unblock">Remove Selected</option><?php if ( ! $warden ) : ?><option value="allowlist">Allowlist Selected</option><?php endif; ?></select><button type="submit" class="button"><?php esc_html_e( 'Apply', 'witen-blocker' ); ?></button></div><?php endif; ?>
                </form>
                <?php if ( $pages > 1 ) : ?><div style="margin-top: 16px;"><?php for ( $i = 1; $i <= $pages; $i++ ) : ?><a class="button <?php echo esc_attr( $i === $page ? 'button-primary' : '' ); ?>" href="?page=<?php echo esc_attr( self::MENU_SLUG . '-blocked' ); ?>&paged=<?php echo (int) $i; ?><?php echo $search !== '' ? '&s=' . rawurlencode( $search ) : ''; ?>"><?php echo (int) $i; ?></a><?php endfor; ?></div><?php endif; ?>
            </div><?php if ( ! $warden ) { $this->render_unblocked_here( $core ); } ?></div>
        <?php
    }

    /**
     * List the feed addresses the owner unblocked on this site. The feed still lists them;
     * this site leaves them out at every sync until the owner blocks one again.
     */
    private function render_unblocked_here( Witen_Core $core ): void {
        $unblocked = $core->get_unblocked_here();
        if ( $unblocked === [] ) {
            return;
        }
        ?>
            <div class="witen-card" id="witen-unblocked-here"><h2><?php esc_html_e( 'Unblocked here', 'witen-blocker' ); ?></h2>
                <p class="description"><?php esc_html_e( 'You unblocked these addresses on this site. They stay on the Witen feed, and this site keeps letting them through. Block one again to stop it here.', 'witen-blocker' ); ?></p>
                <table class="witen-table"><thead><tr><th><?php esc_html_e( 'IP', 'witen-blocker' ); ?></th><th><?php esc_html_e( 'Status', 'witen-blocker' ); ?></th><th><?php esc_html_e( 'Unblocked', 'witen-blocker' ); ?></th><th><?php esc_html_e( 'Actions', 'witen-blocker' ); ?></th></tr></thead><tbody>
                <?php foreach ( $unblocked as $ip => $when ) : $ip = (string) $ip; ?>
                    <tr><td class="ip"><?php echo esc_html( $ip ); ?></td><td><span class="witen-unblocked-here"><?php esc_html_e( 'Unblocked here', 'witen-blocker' ); ?></span></td><td><?php echo esc_html( wp_date( 'Y-m-d H:i:s', (int) $when ) ?: 'Unknown' ); ?></td><td class="actions"><form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="display:inline;"><?php wp_nonce_field( 'witen_block_ip', '_witen_nonce' ); ?><input type="hidden" name="action" value="witen_block_ip"><input type="hidden" name="ip" value="<?php echo esc_attr( $ip ); ?>"><button type="submit" class="button-link" style="color: #d63638;"><?php esc_html_e( 'Block again', 'witen-blocker' ); ?></button></form></td></tr>
                <?php endforeach; ?></tbody></table>
            </div>
        <?php
    }

    /**
     * Explain where blocks live when Warden enforces them, and how to lift each kind on the
     * server. WordPress reports to Warden but can never lift a firewall block.
     */
    private function render_warden_firewall_note( Witen_Core $core ): void {
        $state = $core->warden_login_limits();
        $longest = $core->get_effective_login_ban_sec();
        $renewal = 0;
        if ( $state['status'] === 'ok' ) {
            // Warden's own failed sign-in threshold locks out for its own length.
            $longest = max( $longest, $state['limits']['threshold_ban_sec'] );
            $renewal = $state['limits']['renewal_max_sec'];
        }
        $lockout = human_time_diff( 0, $longest );
        ?>
        <div class="witen-card witen-warden-note" id="witen-warden-note">
            <h2><?php esc_html_e( 'Warden firewall blocks', 'witen-blocker' ); ?></h2>
            <p><?php esc_html_e( 'WordPress locks an address out as soon as it reaches a limit on this site. It also asks Warden to block the address at the server firewall.', 'witen-blocker' ); ?></p>
            <p><?php esc_html_e( 'Manage firewall blocks on the server. The Unblock button here lifts blocks placed by WordPress.', 'witen-blocker' ); ?></p>
            <h3><?php esc_html_e( 'To let an address back in', 'witen-blocker' ); ?></h3>
            <ul class="witen-warden-steps">
                <li><strong><?php esc_html_e( 'Locked out after failed sign-ins:', 'witen-blocker' ); ?></strong> <code>sudo warden unban 203.0.113.7</code><br><?php
                    if ( $state['status'] !== 'ok' ) {
                        esc_html_e( 'Warden has not confirmed firewall enforcement for sign-in lockouts.', 'witen-blocker' );
                    } elseif ( $renewal > $longest ) {
                        /* translators: 1: longest lockout length, such as "1 hour". 2: longest renewed lockout, such as "7 days". */
                        echo esc_html( sprintf( __( 'Firewall blocks expire within %1$s. Continued traffic can renew a firewall block for up to %2$s.', 'witen-blocker' ), $lockout, human_time_diff( 0, $renewal ) ) );
                    } else {
                        /* translators: %s: longest lockout length, such as "1 hour". */
                        echo esc_html( sprintf( __( 'Firewall blocks expire within %s.', 'witen-blocker' ), $lockout ) );
                    } ?></li>
                <li><strong><?php esc_html_e( 'On the Witen blocklist:', 'witen-blocker' ); ?></strong> <?php esc_html_e( 'add the address to never_block in /etc/witen/warden.toml, then run', 'witen-blocker' ); ?> <code>sudo warden reload</code><br><?php esc_html_e( 'Warden lets it through at the next blocklist refresh, within five minutes by default. Unbanning a blocklist address does not stick, because the next refresh restores it.', 'witen-blocker' ); ?></li>
                <li><strong><?php esc_html_e( 'Blocked by hand on this page:', 'witen-blocker' ); ?></strong> <?php esc_html_e( 'use Unblock in the list below. WordPress placed that block, so WordPress can lift it.', 'witen-blocker' ); ?></li>
            </ul>
            <p class="description"><?php esc_html_e( 'To see the addresses Warden currently blocks at the firewall, run', 'witen-blocker' ); ?> <code>sudo warden blocked</code></p>
            <p class="description"><?php
                $held = count( $core->get_local_bans() );
                esc_html_e( 'Behind a CDN or proxy, WordPress enforces the lockout on the visitor address.', 'witen-blocker' );
                echo ' ';
                if ( $core->warden_reports_unbans() ) {
                    esc_html_e( 'With Warden 0.1.48 or later, "sudo warden unban" lifts it here too, within about a minute.', 'witen-blocker' );
                } else {
                    esc_html_e( 'This server\'s Warden does not tell WordPress about unbans (that needs Warden 0.1.48 or later), so "sudo warden unban" does not end it. Use Lift below instead, or wait for it to expire.', 'witen-blocker' );
                }
                echo ' ';
                /* translators: %d: number of addresses or networks. */
                echo esc_html( sprintf( _n( 'This site is holding %d such lockout now.', 'This site is holding %d such lockouts now.', $held, 'witen-blocker' ), $held ) );
            ?></p>
            <?php if ( $held > 0 ) : $site_lockouts = $core->get_local_bans(); asort( $site_lockouts ); ?>
                <table class="witen-table witen-site-lockouts" style="font-size: 13px;"><thead><tr><th><?php esc_html_e( 'Locked out by this site', 'witen-blocker' ); ?></th><th><?php esc_html_e( 'Until (UTC)', 'witen-blocker' ); ?></th><th></th></tr></thead><tbody>
                <?php foreach ( array_slice( $site_lockouts, 0, 50, true ) as $locked => $until ) : ?>
                    <tr><td class="ip"><?php echo esc_html( (string) $locked ); ?></td><td><?php echo esc_html( gmdate( 'Y-m-d H:i', $until ) ); ?></td><td><a href="<?php echo esc_url( wp_nonce_url( admin_url( 'admin-post.php?action=witen_unblock_ip&ip=' . urlencode( (string) $locked ) ), 'witen_unblock_ip_' . $locked, '_witen_nonce' ) ); ?>"><?php esc_html_e( 'Lift', 'witen-blocker' ); ?></a></td></tr>
                <?php endforeach; ?>
                </tbody></table>
            <?php endif; ?>
        </div>
        <?php
    }

    // ----------------------------------------------------------------
    // Allowlist
    // ----------------------------------------------------------------

    private function current_allowlist_candidate( Witen_Core $core ): ?string {
        if ( ! current_user_can( self::CAPABILITY ) ) {
            return null;
        }
        $client = $core->client_ip_result();
        $ip = $client->clientIp;
        if ( ! $client->isEnforceable() || $ip === null || \Witen\Security\NetworkAddress::isLocalMachine( $ip ) || $core->is_allowlisted_address( $ip ) ) {
            return null;
        }
        return $ip;
    }

    /**
     * @return void
     */
    public function render_allowlist() {
        $core = Witen_Core::get_instance();
        $list = $core->get_allowlist();
		$labels = $core->get_allowlist_labels();
        // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only prefill. The save form has its own nonce.
        $current = isset( $_GET['current'] ) && is_string( $_GET['current'] ) ? filter_var( wp_unslash( $_GET['current'] ), FILTER_VALIDATE_REGEXP, [ 'options' => [ 'regexp' => '/\A1\z/' ] ] ) : false;
        $suggested_ip = $current === '1' ? $this->current_allowlist_candidate( $core ) : null;
        arsort( $list, SORT_NUMERIC );
        ?>
        <div class="wrap witen-wrap"><h1><?php esc_html_e( 'Allowlist', 'witen-blocker' ); ?></h1><?php $this->render_firewall_navigation(); $this->render_notice(); ?>
            <div class="witen-card" id="witen-add-allowlist"><h2><?php esc_html_e( 'Add to Allowlist', 'witen-blocker' ); ?></h2><p class="description"><?php esc_html_e( 'Only IPs you add appear here. These user-managed IPs bypass all blocking checks; collector-managed known-bot policy is configured separately.', 'witen-blocker' ); ?></p>
                <?php if ( $suggested_ip !== null ) : ?><p class="description"><?php esc_html_e( 'This is the address WordPress sees for this connection. Confirm it is a connection you control, add a label, and save. If your ISP changes the address, review the entry again.', 'witen-blocker' ); ?></p><?php endif; ?>
                <?php if ( $core->is_using_socket() ) : ?><p class="description witen-warden-allowlist"><?php esc_html_e( 'Addresses on this list are never locked out for failed sign-ins to WordPress. For SSH and firewall protection on a server you manage directly, add your trusted management address to never_block in /etc/witen/warden.toml under [jail], then run', 'witen-blocker' ); ?> <code>sudo warden reload</code>. <?php esc_html_e( 'Managed servers can receive the account allowlist when they sync their Warden configuration. Keep a working SSH session while you confirm the exception.', 'witen-blocker' ); ?></p><?php endif; ?>
                <form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="display: flex; gap: 10px; align-items: flex-end;">
                    <?php wp_nonce_field( 'witen_allowlist_ip', '_witen_nonce' ); ?><input type="hidden" name="action" value="witen_allowlist_ip">
                    <div><input type="text" name="ip" value="<?php echo esc_attr( $suggested_ip ?? '' ); ?>" placeholder="IP address" required pattern="[0-9a-fA-F:.\/]+" style="width: 250px;"></div>
					<div><input type="text" name="label" placeholder="Label, e.g. office VPN" maxlength="200" required style="width: 250px;"></div>
                    <button type="submit" class="button button-primary"><?php esc_html_e( 'Allowlist IP', 'witen-blocker' ); ?></button></form></div>
            <div class="witen-card">
                <form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
                    <?php wp_nonce_field( 'witen_bulk_action', '_witen_nonce' ); ?><input type="hidden" name="action" value="witen_bulk_action"><input type="hidden" name="context" value="allowlist">
                    <table class="witen-table"><thead><tr><th style="width: 30px;"><input type="checkbox" id="witen-select-all-wl"></th><th><?php esc_html_e( 'IP', 'witen-blocker' ); ?></th><th><?php esc_html_e( 'Label', 'witen-blocker' ); ?></th><th><?php esc_html_e( 'Added', 'witen-blocker' ); ?></th><th><?php esc_html_e( 'Actions', 'witen-blocker' ); ?></th></tr></thead><tbody>
                    <?php if ( empty( $list ) ) : ?><tr><td colspan="5" style="color: #646970;"><?php esc_html_e( 'No allowed IPs.', 'witen-blocker' ); ?></td></tr>
                    <?php else : $current_request_uri = isset( $_SERVER['REQUEST_URI'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : ''; foreach ( $list as $ip => $ts ) : ?>
                        <tr><td><input type="checkbox" name="ips[]" value="<?php echo esc_attr( $ip ); ?>"></td><td class="ip"><?php echo esc_html( $ip ); ?></td><td><?php echo esc_html( $labels[ $ip ] ?? 'Unlabeled legacy entry' ); ?></td><td><?php echo esc_html( wp_date( 'Y-m-d H:i:s', $ts ) ?: 'Unknown' ); ?></td><td class="actions"><a href="<?php echo esc_url( wp_nonce_url( admin_url( 'admin-post.php?action=witen_unallowlist_ip&ip=' . urlencode( $ip ) . '&redirect=' . urlencode( $current_request_uri ) ), 'witen_unallowlist_ip_' . $ip, '_witen_nonce' ) ); ?>" style="color: #d63638;">Remove</a></td></tr>
                    <?php endforeach; endif; ?></tbody></table>
                    <div style="margin-top: 10px;"><button type="submit" name="bulk_action" value="unallowlist" class="button"><?php esc_html_e( 'Remove Selected', 'witen-blocker' ); ?></button></div>
                </form></div></div>
        <?php
    }

    /**
     * @return void
     */
    public function render_htaccess_management() {
        if ( ! Witen_Network_Policy::can_manage_shared_files() ) {
            echo '<div class="wrap"><h1>.htaccess Management</h1><p>' . esc_html__( 'The .htaccess file is shared by the network. A network administrator can manage it from the main site.', 'witen-blocker' ) . '</p></div>';
            return;
        }
        $enabled = (bool) get_option( 'witen_advanced_htaccess_editor', false );
        ?>
        <div class="wrap witen-wrap"><h1><?php esc_html_e( '.htaccess Management', 'witen-blocker' ); ?></h1><?php $this->render_firewall_navigation(); $this->render_notice(); ?>
            <div class="witen-card">
                <h2><?php esc_html_e( 'Advanced .htaccess Viewer and Editor', 'witen-blocker' ); ?></h2>
                <?php if ( $enabled ) : ?>
                    <p><?php esc_html_e( 'The advanced viewer/editor is enabled. Witen validates writes, saves a local backup, and replaces the file atomically.', 'witen-blocker' ); ?></p>
                    <p><a class="button button-primary" href="<?php echo esc_url( admin_url( 'admin.php?page=' . self::MENU_SLUG . '-scan#witen-htaccess-editor' ) ); ?>">Open .htaccess Editor</a></p>
                <?php else : ?>
                    <p><?php esc_html_e( 'The viewer/editor is disabled. This is an advanced feature because an invalid Apache directive can make the site unavailable.', 'witen-blocker' ); ?></p>
                    <p><a class="button button-primary" href="<?php echo esc_url( admin_url( 'admin.php?page=' . self::MENU_SLUG . '-settings#witen-advanced-settings' ) ); ?>">Enable in Advanced Settings</a></p>
                <?php endif; ?>
            </div>
            <div class="witen-card" id="witen-htaccess-hardening">
                <h2><?php esc_html_e( '.htaccess Hardening', 'witen-blocker' ); ?></h2>
                <p><?php esc_html_e( 'Witen\'s managed hardening rules and their current state are available on the Security Scan page.', 'witen-blocker' ); ?></p>
                <p><a class="button" href="<?php echo esc_url( admin_url( 'admin.php?page=' . self::MENU_SLUG . '-scan#witen-htaccess-hardening' ) ); ?>">View Hardening Rules</a></p>
            </div>
        </div>
        <?php
    }

    // ----------------------------------------------------------------
    // Security Scan
    // ----------------------------------------------------------------

    /**
     * @return void
     */
    public function render_security_scan() {
        require_once __DIR__ . '/class-file-integrity.php';

        $now = time();

        // Fetch stats and scan results
        $stats  = Witen_File_Integrity::get_stats();
        $next_scan = Witen_File_Integrity::get_next_scheduled_time();
        $baseline_json = get_option( 'witen_file_baseline', '' );
        $has_baseline  = $baseline_json !== '';

        // Fetch last scan changes
        $scan_changes = $has_baseline ? Witen_File_Integrity::get_changes() : [];
        $integrity_findings = class_exists( 'Witen_Malware_Scanner' ) ? Witen_Malware_Scanner::get_findings() : [];

        // Suspicious PHP files
        $suspicious = Witen_File_Integrity::detect_new_php();

        // Admin user detection
        $risky_users = [];
        if ( function_exists( 'get_users' ) ) {
            $risky_users = ( new Witen_Admin_Scan_Data() )->find_risky_users( 'get_users' );
        }
        ?>
        <div class="wrap witen-wrap">
            <h1><?php esc_html_e( 'Security Scan', 'witen-blocker' ); ?></h1>
            <?php $this->render_notice(); ?>

            <!-- File Integrity -->
            <div class="witen-card">
                <h2><?php esc_html_e( 'File Integrity Monitor', 'witen-blocker' ); ?></h2>
                <p class="description"><?php esc_html_e( 'Compares PHP files under wp-content with a stored baseline to detect changes, additions, or deletions. Changes may be legitimate and require review.', 'witen-blocker' ); ?></p>

                <div class="witen-status" style="margin-top: 16px;">
                    <div class="witen-stat">
                        <div class="witen-stat-value"><?php echo esc_html( number_format_i18n( $stats['total_php'] ) ); ?></div>
                        <div class="witen-stat-label">PHP Files Tracked</div>
                    </div>
                    <div class="witen-stat<?php echo $has_baseline ? ( $stats['changed'] > 0 ? ' bad' : ' good' ) : ''; ?>">
                        <div class="witen-stat-value"><?php echo $has_baseline ? esc_html( number_format_i18n( $stats['changed'] ) ) : esc_html__( 'Not scanned', 'witen-blocker' ); ?></div>
                        <div class="witen-stat-label">Changes Detected</div>
                    </div>
                    <div class="witen-stat<?php echo $has_baseline ? ( $stats['new'] > 0 ? ' bad' : ' good' ) : ''; ?>">
                        <div class="witen-stat-value"><?php echo $has_baseline ? esc_html( number_format_i18n( $stats['new'] ) ) : esc_html__( 'Not scanned', 'witen-blocker' ); ?></div>
                        <div class="witen-stat-label">New Files</div>
                    </div>
                    <div class="witen-stat">
                        <div class="witen-stat-value">
                            <?php echo esc_html( $stats['last_scan'] ? human_time_diff( $stats['last_scan'], $now ) . ' ago' : 'Never' ); ?>
                        </div>
                        <div class="witen-stat-label">Last Scan</div>
                    </div>
                    <?php
                    if ( $next_scan > 0 ) :
                    ?>
                    <div class="witen-stat good">
                        <div class="witen-stat-value">
                            <?php echo esc_html( human_time_diff( $next_scan, $now ) ); ?>
                        </div>
                        <div class="witen-stat-label">Next Auto-Scan</div>
                    </div>
                    <?php endif; ?>
                </div>

                <?php if ( $next_scan > 0 ) : ?>
                    <p style="color: #00a32a; margin-top: 6px;">
                        <span class="witen-badge witen-badge-safe"><?php esc_html_e( 'Auto-Scan Enabled', 'witen-blocker' ); ?></span>
                        File integrity scans run daily at 3 AM via the background job system.
                        Next scan in <?php echo esc_html( human_time_diff( $next_scan, $now ) ); ?>.
                    </p>
                <?php elseif ( Witen_Scheduler::has_action_scheduler() ) : ?>
                    <p style="color: #d63638; margin-top: 6px;">
                        <span class="witen-badge witen-badge-danger"><?php esc_html_e( 'Not Scheduled', 'witen-blocker' ); ?></span>
                        Automatic scans are not active. Re-activate the plugin to schedule them,
                        or run a manual scan above.
                    </p>
                <?php else : ?>
                    <p style="color: #646970; margin-top: 6px;">
                        <span class="witen-badge witen-badge-neutral"><?php esc_html_e( 'Not Scheduled', 'witen-blocker' ); ?></span>
                        Automatic scans have not been scheduled. Re-activate the plugin to
                        schedule them. Scans use a non-blocking loopback and run in a separate
                        request to avoid delaying normal page loads.
                    </p>
                <?php endif; ?>

                <div style="display: flex; gap: 10px; margin-top: 10px;">
                    <?php if ( ! $has_baseline ) : ?>
                        <a href="<?php echo esc_url( wp_nonce_url(
                            admin_url( 'admin-post.php?action=witen_integrity_action&scan_action=build_baseline' ),
                            'witen_scan',
                            '_witen_nonce'
                        ) ); ?>" class="button button-primary">Build Baseline</a>
                    <?php else : ?>
                        <a href="<?php echo esc_url( wp_nonce_url(
                            admin_url( 'admin-post.php?action=witen_integrity_action&scan_action=run_scan' ),
                            'witen_scan',
                            '_witen_nonce'
                        ) ); ?>" class="button button-primary">Run Scan</a>
                        <a href="<?php echo esc_url( wp_nonce_url(
                            admin_url( 'admin-post.php?action=witen_integrity_action&scan_action=build_baseline' ),
                            'witen_scan',
                            '_witen_nonce'
                        ) ); ?>" class="button">Rebuild Baseline</a>
                    <?php endif; ?>
                </div>

                <?php if ( $has_baseline && ! empty( $scan_changes ) ) : ?>
                    <h3 style="margin-top: 20px;"><?php esc_html_e( 'Detected Changes', 'witen-blocker' ); ?></h3>
                    <table class="witen-table">
                        <thead>
                            <tr>
                                <th><?php esc_html_e( 'File', 'witen-blocker' ); ?></th>
                                <th><?php esc_html_e( 'Status', 'witen-blocker' ); ?></th>
                                <th><?php esc_html_e( 'Old Hash', 'witen-blocker' ); ?></th>
                                <th><?php esc_html_e( 'New Hash', 'witen-blocker' ); ?></th>
                                <th><?php esc_html_e( 'File Details', 'witen-blocker' ); ?></th>
                                <th><?php esc_html_e( 'Malware Analysis', 'witen-blocker' ); ?></th>
                            </tr>
                        </thead>
                        <tbody>
                        <?php foreach ( $scan_changes as $change ) : ?>
                            <?php
                            $full_path = Witen_Paths::content_file( $change['path'] );
                            $file_size = $full_path !== null ? @filesize( $full_path ) : false;
                            $file_mtime = $full_path !== null ? @filemtime( $full_path ) : false;
                            $file_findings = array_values( array_filter( $integrity_findings, static function ( $finding ) use ( $change ): bool {
                                return is_array( $finding ) && ( $finding['file'] ?? '' ) === $change['path'];
                            } ) );
                            ?>
                            <tr>
                                <td style="font-family: monospace; font-size: 12px; word-break: break-all;"><?php echo esc_html( $change['path'] ); ?></td>
                                <td>
                                    <?php
                                    $badge_class = 'witen-badge';
                                    if ( $change['status'] === 'new' ) {
                                        $badge_class .= ' witen-badge-danger';
                                    } elseif ( $change['status'] === 'modified' ) {
                                        $badge_class .= ' witen-badge-danger';
                                    } elseif ( $change['status'] === 'deleted' ) {
                                        $badge_class .= ' witen-badge-safe';
                                    }
                                    ?>
                                    <span class="<?php echo esc_attr( $badge_class ); ?>"><?php echo esc_html( $change['status'] ); ?></span>
                                </td>
                                <td style="font-family: monospace; font-size: 11px;"><?php echo esc_html( $change['old_hash'] ?: '-' ); ?></td>
                                <td style="font-family: monospace; font-size: 11px;"><?php echo esc_html( $change['new_hash'] ?: '-' ); ?></td>
                                <td style="font-size: 12px;">
                                    <?php if ( $change['status'] === 'deleted' ) : ?>
                                        File no longer exists.
                                    <?php else : ?>
                                        <?php echo esc_html( $file_size === false ? 'Size unavailable' : number_format_i18n( $file_size ) . ' bytes' ); ?><br>
                                        <?php echo esc_html( $file_mtime === false ? 'Modified time unavailable' : 'Modified ' . wp_date( 'Y-m-d H:i:s', $file_mtime ) ); ?>
                                    <?php endif; ?>
                                </td>
                                <td style="font-size: 12px;">
                                    <?php if ( empty( $file_findings ) ) : ?>
                                        <span class="witen-badge witen-badge-safe"><?php esc_html_e( 'No pattern matched', 'witen-blocker' ); ?></span>
                                    <?php else : ?>
                                        <?php foreach ( $file_findings as $finding ) : ?>
                                            <span class="witen-badge witen-badge-danger"><?php echo esc_html( strtoupper( (string) ( $finding['confidence'] ?? 'unknown' ) ) ); ?></span>
                                            line <?php echo (int) ( $finding['line'] ?? 0 ); ?>:
                                            <?php echo esc_html( (string) ( $finding['description'] ?? 'Suspicious pattern detected' ) ); ?><br>
                                        <?php endforeach; ?>
                                    <?php endif; ?>
                                </td>
                            </tr>
                        <?php endforeach; ?>
                        </tbody>
                    </table>
                <?php elseif ( $has_baseline ) : ?>
                    <p style="margin-top: 16px; color: #00a32a;">
                        <span class="witen-badge"><?php esc_html_e( 'No changes detected', 'witen-blocker' ); ?></span>
                        No file changes detected since last scan.
                    </p>
                <?php endif; ?>
            </div>

            <!-- Malware Scanner -->
            <div class="witen-card">
                <h2><?php esc_html_e( 'Malware Scanner', 'witen-blocker' ); ?></h2>
                <p class="description"><?php esc_html_e( 'Heuristic malware detection scans PHP and JavaScript files for backdoors, webshells, obfuscation, crypto miners, and spam injections. Does not require a signature corpus.', 'witen-blocker' ); ?></p>

                <?php
                $mal_stats = class_exists( 'Witen_Malware_Scanner' ) ? Witen_Malware_Scanner::get_stats() : [];
                $mal_last  = $mal_stats['last_scan'] ?? 0;
                $mal_next  = class_exists( 'Witen_Malware_Scanner' ) ? Witen_Malware_Scanner::get_next_scheduled_time() : 0;
                ?>

                <div class="witen-status" style="margin-top: 16px;">
                    <div class="witen-stat<?php echo ( $mal_stats['high'] ?? 0 ) > 0 ? ' bad' : ' good'; ?>">
                        <div class="witen-stat-value"><?php echo esc_html( number_format_i18n( $mal_stats['high'] ?? 0 ) ); ?></div>
                        <div class="witen-stat-label">High Confidence</div>
                    </div>
                    <div class="witen-stat">
                        <div class="witen-stat-value"><?php echo esc_html( number_format_i18n( $mal_stats['medium'] ?? 0 ) ); ?></div>
                        <div class="witen-stat-label">Medium</div>
                    </div>
                    <div class="witen-stat">
                        <div class="witen-stat-value"><?php echo esc_html( number_format_i18n( $mal_stats['low'] ?? 0 ) ); ?></div>
                        <div class="witen-stat-label">Low</div>
                    </div>
                    <div class="witen-stat">
                        <div class="witen-stat-value">
                            <?php echo esc_html( $mal_last ? human_time_diff( $mal_last, $now ) . ' ago' : 'Never' ); ?>
                        </div>
                        <div class="witen-stat-label">Last Scan</div>
                    </div>
                    <?php if ( $mal_next > 0 ) : ?>
                    <div class="witen-stat good">
                        <div class="witen-stat-value">
                            <?php echo esc_html( human_time_diff( $mal_next, $now ) ); ?>
                        </div>
                        <div class="witen-stat-label">Next Auto-Scan</div>
                    </div>
                    <?php endif; ?>
                </div>

                <?php if ( $mal_next > 0 ) : ?>
                    <p style="color: #00a32a; margin-top: 6px;">
                        <span class="witen-badge witen-badge-safe"><?php esc_html_e( 'Auto-Scan Enabled', 'witen-blocker' ); ?></span>
                        Malware scans run daily at 4 AM via the background job system.
                        Next scan in <?php echo esc_html( human_time_diff( $mal_next, $now ) ); ?>.
                    </p>
                <?php elseif ( Witen_Scheduler::has_action_scheduler() ) : ?>
                    <p style="color: #d63638; margin-top: 6px;">
                        <span class="witen-badge witen-badge-danger"><?php esc_html_e( 'Not Scheduled', 'witen-blocker' ); ?></span>
                        Re-activate the plugin to schedule automatic malware scans.
                    </p>
                <?php endif; ?>

                <?php
                $mal_findings = class_exists( 'Witen_Malware_Scanner' ) ? Witen_Malware_Scanner::get_findings() : [];
                ?>
                <?php if ( array_filter( $mal_findings, static fn( array $finding ): bool => ( $finding['category'] ?? '' ) === 'scan_runtime' ) ) : ?>
                    <div class="notice notice-warning inline"><p><?php esc_html_e( 'Scan incomplete. Some paths could not be checked. Accessible files were scanned; review the scan warnings below before treating the site as clean.', 'witen-blocker' ); ?></p></div>
                <?php endif; ?>
                <?php if ( ! empty( $mal_findings ) ) : ?>
                    <h3 style="margin-top: 20px;"><?php esc_html_e( 'Latest Scan Findings', 'witen-blocker' ); ?></h3>
                    <table class="witen-table" style="font-size: 13px;">
                        <thead>
                            <tr>
                                <th><?php esc_html_e( 'File', 'witen-blocker' ); ?></th>
                                <th style="width: 70px;"><?php esc_html_e( 'Line', 'witen-blocker' ); ?></th>
                                <th style="width: 100px;"><?php esc_html_e( 'Confidence', 'witen-blocker' ); ?></th>
                                <th><?php esc_html_e( 'Description', 'witen-blocker' ); ?></th>
                            </tr>
                        </thead>
                        <tbody>
                        <?php foreach ( $mal_findings as $f ) : ?>
                            <tr>
                                <td style="font-family: monospace; font-size: 12px; word-break: break-all;">
                                    <?php echo esc_html( $f['file'] ?? '' ); ?>
                                </td>
                                <td><?php echo (int) ( $f['line'] ?? 0 ); ?></td>
                                <td>
                                    <?php
                                    $conf = $f['confidence'] ?? 'low';
                                    $badge = 'witen-badge';
                                    if ( $conf === 'high' ) {
                                        $badge .= ' witen-badge-danger';
                                    } elseif ( $conf === 'medium' ) {
                                        $badge .= '';
                                    }
                                    ?>
                                    <span class="<?php echo esc_attr( $badge ); ?>"><?php echo esc_html( ( $f['category'] ?? '' ) === 'scan_runtime' ? __( 'Scan warning', 'witen-blocker' ) : strtoupper( $conf ) ); ?></span>
                                </td>
                                <td style="font-size: 13px;"><?php echo esc_html( $f['description'] ?? '' ); ?></td>
                            </tr>
                        <?php endforeach; ?>
                        </tbody>
                    </table>
                <?php elseif ( $mal_last > 0 ) : ?>
                    <p style="margin-top: 16px; color: #00a32a;">
                        <span class="witen-badge"><?php esc_html_e( 'No patterns detected', 'witen-blocker' ); ?></span>
                        No known malware patterns detected in the last scan.
                    </p>
                <?php else : ?>
                    <p style="margin-top: 16px; color: #646970;">
                        No malware scan has run yet. Scans run automatically once daily via the background job system.
                        <br>To run one now, activate the plugin or wait for the next scheduled scan.
                    </p>
                <?php endif; ?>
            </div>

            <!-- Suspicious PHP Files -->
            <div class="witen-card">
                <h2><?php esc_html_e( 'Suspicious PHP Files', 'witen-blocker' ); ?></h2>
                <p class="description"><?php esc_html_e( 'PHP files found under media uploads, where executable server-side code is not normally expected. Plugin and theme PHP files are monitored by the file integrity baseline instead.', 'witen-blocker' ); ?></p>

                <?php if ( empty( $suspicious ) ) : ?>
                    <p style="color: #00a32a;">
                        <span class="witen-badge"><?php esc_html_e( 'No matching files', 'witen-blocker' ); ?></span>
                        No PHP files detected in the checked media uploads paths.
                    </p>
                <?php else : ?>
                    <?php foreach ( $suspicious as $context => $files ) : ?>
                        <h3 style="margin-top: 16px;"><?php echo esc_html( ucfirst( $context ) ); ?></h3>
                        <table class="witen-table">
                            <thead>
                                <tr><th><?php esc_html_e( 'File Path', 'witen-blocker' ); ?></th></tr>
                            </thead>
                            <tbody>
                            <?php foreach ( $files as $file ) : ?>
                                <tr>
                                    <td style="font-family: monospace; font-size: 12px; word-break: break-all;">
                                        <span class="witen-badge witen-badge-danger"><?php esc_html_e( 'PHP', 'witen-blocker' ); ?></span>
                                        <?php echo esc_html( $context . '/' . $file ); ?>
                                    </td>
                                </tr>
                            <?php endforeach; ?>
                            </tbody>
                        </table>
                    <?php endforeach; ?>
                <?php endif; ?>
            </div>

            <!-- Admin User Detection -->
            <div class="witen-card">
                <h2><?php esc_html_e( 'Risky User Accounts', 'witen-blocker' ); ?></h2>
                <p class="description"><?php esc_html_e( 'Scans for user accounts with easily-guessable usernames that are common brute-force attack targets.', 'witen-blocker' ); ?></p>

                <?php if ( empty( $risky_users ) ) : ?>
                    <p style="color: #00a32a;">
                        <span class="witen-badge"><?php esc_html_e( 'No matching usernames', 'witen-blocker' ); ?></span>
                        No accounts matched the checked common usernames.
                    </p>
                <?php else : ?>
                    <table class="witen-table">
                        <thead>
                            <tr>
                                <th><?php esc_html_e( 'Username', 'witen-blocker' ); ?></th>
                                <th><?php esc_html_e( 'Email', 'witen-blocker' ); ?></th>
                                <th><?php esc_html_e( 'Role', 'witen-blocker' ); ?></th>
                                <th><?php esc_html_e( 'Risk', 'witen-blocker' ); ?></th>
                                <th><?php esc_html_e( 'Note', 'witen-blocker' ); ?></th>
                            </tr>
                        </thead>
                        <tbody>
                        <?php foreach ( $risky_users as $user ) : ?>
                            <tr>
                                <td style="font-family: monospace; font-weight: 600;"><?php echo esc_html( $user['username'] ); ?></td>
                                <td><?php echo esc_html( $user['email'] ); ?></td>
                                <td><?php echo esc_html( $user['role'] ); ?></td>
                                <td>
                                    <span class="witen-badge <?php echo $user['risk'] === 'high' ? 'witen-badge-danger' : ''; ?>">
                                        <?php echo esc_html( strtoupper( $user['risk'] ) ); ?>
                                    </span>
                                </td>
                                <td style="font-size: 13px; color: #646970;">
                                    <?php if ( $user['display_name'] === $user['username'] ) : ?>
                                        Display name matches login — exposes username publicly.
                                    <?php else : ?>
                                        Common attack-target username.
                                    <?php endif; ?>
                                    <a href="<?php echo esc_url( admin_url( 'users.php?s=' . urlencode( $user['username'] ) ) ); ?>" class="button button-small" style="margin-left: 8px;">
                                        View User
                                    </a>
                                </td>
                            </tr>
                        <?php endforeach; ?>
                        </tbody>
                    </table>
                    <p style="margin-top: 12px; color: #646970; font-size: 13px;">
                        Consider renaming these users or changing their display names via the
                        <a href="<?php echo esc_url( admin_url( 'users.php' ) ); ?>">Users</a> page.
                    </p>
                <?php endif; ?>
            </div>

            <p><a href="<?php echo esc_url( admin_url( 'admin.php?page=' . self::MENU_SLUG . '-login' ) ); ?>"><?php esc_html_e( 'Manage login protection and your login URL', 'witen-blocker' ); ?></a></p>

            <!-- .htaccess Hardening -->
            <?php
            require_once __DIR__ . '/class-htaccess-hardening.php';
            $ht_rules    = Witen_Htaccess_Hardening::get_rules();
            $ht_enabled  = Witen_Htaccess_Hardening::get_enabled_rules();
            $ht_status   = Witen_Htaccess_Hardening::get_status();
            $ht_writable = Witen_Htaccess_Hardening::is_writable();
            $ht_groups   = [
                Witen_Htaccess_Hardening::GROUP_RECOMMENDED => array_filter( $ht_rules, static fn ( array $rule ): bool => $rule['group'] === Witen_Htaccess_Hardening::GROUP_RECOMMENDED ),
                Witen_Htaccess_Hardening::GROUP_OPTIONAL    => array_filter( $ht_rules, static fn ( array $rule ): bool => $rule['group'] === Witen_Htaccess_Hardening::GROUP_OPTIONAL ),
            ];
            $ht_all_on   = $ht_status['missing'] === [];
            ?>
            <div class="witen-card" id="witen-htaccess-hardening">
                <h2><?php esc_html_e( 'Server rules (.htaccess)', 'witen-blocker' ); ?></h2>
                <p class="description"><?php esc_html_e( 'Rules your Apache server applies before WordPress runs. Witen Blocker writes them between # BEGIN Witen Hardening markers in your .htaccess file. When your server lets WordPress load its own pages, Witen Blocker then checks, past any cache, that your site still loads, and puts the file back if it does not.', 'witen-blocker' ); ?></p>
                <?php $ht_check = Witen_Htaccess_Hardening::site_check(); ?>
                <?php if ( $ht_check !== null && $ht_check['checked'] === false ) : ?>
                    <div class="notice notice-warning inline" id="witen-htaccess-unchecked" style="margin-top: 16px;"><p>
                        <?php esc_html_e( 'The last change to these rules was not checked: your server would not let Witen Blocker load your site, or a cache answered instead of your server. If your site works, there is nothing to do. If it shows an error, remove the "# BEGIN Witen Hardening" block from .htaccess; the recovery guide at witenlabs.com/docs/lockout shows how.', 'witen-blocker' ); ?>
                    </p></div>
                <?php endif; ?>

                <?php if ( ! $ht_writable ) : ?>
                    <div class="notice notice-error inline" style="margin-top: 16px;"><p>
                        <?php esc_html_e( 'Cannot write to .htaccess. Your server may not support .htaccess files (common on nginx or Windows/IIS). These rules can still be applied manually.', 'witen-blocker' ); ?>
                        </p>
                    </div>
                <?php endif; ?>

                <div class="witen-status" style="margin-top: 16px;">
                    <div class="witen-stat<?php echo $ht_all_on ? ' good' : ''; ?>">
                        <div class="witen-stat-value"><?php echo (int) $ht_status['recommended_on']; ?> / <?php echo (int) $ht_status['recommended']; ?></div>
                        <div class="witen-stat-label"><?php esc_html_e( 'Recommended rules on', 'witen-blocker' ); ?></div>
                    </div>
                </div>
                <p class="description"><?php esc_html_e( 'This counts the rules turned on here. Your web server decides whether it applies them, and these rules are only one part of keeping a site safe.', 'witen-blocker' ); ?></p>

                <div style="display: flex; gap: 10px; margin: 10px 0 20px;">
                    <form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="display: inline;">
                        <?php wp_nonce_field( 'witen_htaccess', '_witen_nonce' ); ?>
                        <input type="hidden" name="action" value="witen_htaccess_toggle">
                        <input type="hidden" name="toggle" value="recommended_on">
                        <button type="submit" class="button button-primary" <?php disabled( ! $ht_writable || $ht_all_on ); ?>><?php esc_html_e( 'Turn on recommended rules', 'witen-blocker' ); ?></button>
                    </form>
                    <form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="display: inline;">
                        <?php wp_nonce_field( 'witen_htaccess', '_witen_nonce' ); ?>
                        <input type="hidden" name="action" value="witen_htaccess_toggle">
                        <input type="hidden" name="toggle" value="all_off">
                        <button type="submit" class="button" <?php disabled( ! $ht_writable ); ?>><?php esc_html_e( 'Turn off all rules', 'witen-blocker' ); ?></button>
                    </form>
                </div>

                <?php foreach ( $ht_groups as $ht_group => $ht_group_rules ) :
                    if ( $ht_group_rules === [] ) { continue; }
                    $ht_optional = $ht_group === Witen_Htaccess_Hardening::GROUP_OPTIONAL;
                    $ht_optional_open = $ht_optional && $ht_status['optional_on'] > 0;
                ?>
                <?php if ( $ht_optional ) : ?>
                <details id="witen-htaccess-optional" style="margin-top: 20px;"<?php echo $ht_optional_open ? ' open' : ''; ?>>
                    <summary><strong><?php esc_html_e( 'Optional rules', 'witen-blocker' ); ?></strong> &mdash; <?php esc_html_e( 'each one turns a feature off. Turn one on only if you know you do not use that feature.', 'witen-blocker' ); ?></summary>
                <?php else : ?>
                <h3><?php esc_html_e( 'Recommended', 'witen-blocker' ); ?></h3>
                <?php endif; ?>
                <table class="witen-table">
                    <thead>
                        <tr>
                            <th style="width: 30px;"><?php esc_html_e( 'Active', 'witen-blocker' ); ?></th>
                            <th><?php esc_html_e( 'Rule', 'witen-blocker' ); ?></th>
                            <th><?php esc_html_e( 'What it does', 'witen-blocker' ); ?></th>
                            <th style="width: 90px;"><?php esc_html_e( 'Action', 'witen-blocker' ); ?></th>
                        </tr>
                    </thead>
                    <tbody>
                    <?php foreach ( $ht_group_rules as $id => $rule ) :
                        $is_active = ! empty( $ht_enabled[ $id ] );
                    ?>
                        <tr>
                            <td style="text-align: center;">
                                <?php if ( $is_active ) : ?>
                                    <span class="witen-badge witen-badge-safe"><?php esc_html_e( 'ON', 'witen-blocker' ); ?></span>
                                <?php else : ?>
                                    <span class="witen-badge"><?php esc_html_e( 'OFF', 'witen-blocker' ); ?></span>
                                <?php endif; ?>
                            </td>
                            <td><strong><?php echo esc_html( $rule['label'] ); ?></strong></td>
                            <td style="font-size: 13px; color: #555;"><?php echo esc_html( $rule['description'] ); ?></td>
                            <td>
                                <form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="display: inline;">
                                    <?php wp_nonce_field( 'witen_htaccess', '_witen_nonce' ); ?>
                                    <input type="hidden" name="action" value="witen_htaccess_toggle">
                                    <input type="hidden" name="toggle" value="rule">
                                    <input type="hidden" name="rule_id" value="<?php echo esc_attr( $id ); ?>">
                                    <input type="hidden" name="enable" value="<?php echo $is_active ? '0' : '1'; ?>">
                                    <button type="submit" class="button button-small" <?php disabled( ! $ht_writable ); ?>>
                                        <?php echo $is_active ? esc_html__( 'Turn off', 'witen-blocker' ) : esc_html__( 'Turn on', 'witen-blocker' ); ?>
                                    </button>
                                </form>
                            </td>
                        </tr>
                    <?php endforeach; ?>
                    </tbody>
                </table>
                <?php if ( $ht_optional ) : ?>
                </details>
                <?php endif; ?>
                <?php endforeach; ?>
            </div>

            <?php if ( (bool) get_option( 'witen_advanced_htaccess_editor', false ) ) :
                require_once __DIR__ . '/class-htaccess-editor.php';
                $ht_editor_state = ( new Witen_Htaccess_Editor() )->inspect();
            ?>
            <div class="witen-card" id="witen-htaccess-editor">
                <h2><?php esc_html_e( 'Advanced .htaccess Editor', 'witen-blocker' ); ?></h2>
                <p class="description"><strong><?php esc_html_e( 'Warning:', 'witen-blocker' ); ?></strong> Invalid Apache directives can take the site offline. Witen saves atomically, keeps a local backup, and refuses to overwrite a file changed since this page loaded.</p>
                <?php if ( $ht_editor_state['error'] !== '' ) : ?>
                    <div class="notice notice-error inline"><p><?php echo esc_html( $ht_editor_state['error'] ); ?></p></div>
                <?php else : ?>
                    <form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
                        <?php wp_nonce_field( 'witen_save_htaccess', '_witen_nonce' ); ?>
                        <input type="hidden" name="action" value="witen_save_htaccess">
                        <input type="hidden" name="checksum" value="<?php echo esc_attr( $ht_editor_state['checksum'] ); ?>">
                        <textarea name="htaccess_content" rows="24" spellcheck="false" style="width:100%;font-family:monospace;white-space:pre;" <?php disabled( ! $ht_editor_state['writable'] ); ?>><?php echo esc_textarea( $ht_editor_state['content'] ); ?></textarea>
                        <p><?php echo (int) $ht_editor_state['size']; ?> bytes. File: <code><?php echo esc_html( ABSPATH . '.htaccess' ); ?></code></p>
                        <p class="submit"><button type="submit" class="button button-primary" <?php disabled( ! $ht_editor_state['writable'] ); ?>>Save .htaccess</button></p>
                    </form>
                <?php endif; ?>
            </div>
            <?php endif; ?>
        </div>
        <?php
    }

    /**
     * @return void
     */
    public function handle_crawler_robots(): void {
        if ( ! current_user_can( self::CAPABILITY ) ) {
            wp_die( 'Unauthorized.' );
        }
        check_admin_referer( 'witen_crawler_robots' );
        $operation = isset( $_POST['operation'] ) ? sanitize_key( wp_unslash( $_POST['operation'] ) ) : '';
        if ( $operation === 'save' ) {
            $tokens = [];
            foreach ( Witen_Crawler_Robots::TOKENS as $token ) {
                if ( isset( $_POST['robots_tokens'][ $token ] ) && is_string( $_POST['robots_tokens'][ $token ] )
                    && '1' === sanitize_text_field( wp_unslash( $_POST['robots_tokens'][ $token ] ) ) ) {
                    $tokens[] = $token;
                }
            }
            update_option( Witen_Crawler_Robots::OPTION, $tokens, false );
            delete_transient( Witen_Crawler_Robots::CHECK );
        } elseif ( $operation === 'check' ) {
            Witen_Crawler_Robots::check();
        }
        wp_safe_redirect( admin_url( 'admin.php?page=' . self::MENU_SLUG . '-bots' ) );
        exit;
    }

    public function handle_save_bots(): void {
        if ( ! current_user_can( self::CAPABILITY ) ) {
            wp_die( 'Unauthorized.' );
        }
        check_admin_referer( 'witen_save_bots', '_witen_nonce' );

        // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- normalized here and each state is sanitized immediately below.
        $bot_states = isset( $_POST['bot_state'] ) && is_array( $_POST['bot_state'] ) ? wp_unslash( $_POST['bot_state'] ) : [];
        $bot_states = array_map( 'sanitize_text_field', $bot_states );

        if ( Witen_Core::get_instance()->is_using_socket() && isset( $_POST['witen_catalog_preference_present'] ) ) {
            update_option( Witen_Bots::OPTION_SOCKET_REFRESH, isset( $_POST['witen_catalog_refresh'] ) && $_POST['witen_catalog_refresh'] === '1', false );
        }
        set_transient( 'witen_admin_notice', ( new Witen_Admin_Actions() )->save_bots( $bot_states ), 30 );

        wp_safe_redirect( admin_url( 'admin.php?page=' . self::MENU_SLUG . '-bots' ) );
        exit;
    }

    /**
     * @return void
     */
    public function handle_integrity_action() {
        if ( ! current_user_can( self::CAPABILITY ) ) {
            wp_die( 'Unauthorized.' );
        }
        check_admin_referer( 'witen_scan', '_witen_nonce' );
        $action = isset( $_GET['scan_action'] ) ? sanitize_text_field( wp_unslash( $_GET['scan_action'] ) ) : '';
        $notice = ( new Witen_Admin_Actions() )->run_integrity_action( $action );
        set_transient( 'witen_admin_notice', $notice, 30 );
        wp_safe_redirect( admin_url( 'admin.php?page=' . self::MENU_SLUG . '-scan' ) );
        exit;
    }

    /**
     * @return void
     */
    public function handle_save_login_slug() {
        if ( ! current_user_can( self::CAPABILITY ) ) {
            wp_die( 'Unauthorized.' );
        }
        check_admin_referer( 'witen_login_slug', '_witen_nonce' );

        $slug = isset( $_POST['witen_login_slug'] )
            ? sanitize_text_field( wp_unslash( $_POST['witen_login_slug'] ) )
            : '';

        $notice = ( new Witen_Admin_Actions() )->save_login_slug( $slug );
        if ( $notice[0] === 'error' ) {
            set_transient( 'witen_admin_notice', $notice, 30 );
            wp_safe_redirect( admin_url( 'admin.php?page=' . self::MENU_SLUG . '-scan' ) );
            exit;
        }

        if ( function_exists( 'flush_rewrite_rules' ) ) {
            flush_rewrite_rules();
        }

        set_transient( 'witen_admin_notice', $notice, 30 );

        wp_safe_redirect( admin_url( 'admin.php?page=' . self::MENU_SLUG . '-scan' ) );
        exit;
    }

    /**
     * @return void
     */
    public function handle_htaccess_toggle() {
        if ( ! Witen_Network_Policy::can_manage_shared_files() ) { wp_die( 'Only a network administrator on the main site can manage shared server settings.' ); }
        if ( ! current_user_can( self::CAPABILITY ) ) {
            wp_die( 'Unauthorized.' );
        }
        check_admin_referer( 'witen_htaccess', '_witen_nonce' );

        require_once __DIR__ . '/class-htaccess-hardening.php';

        $toggle = isset( $_POST['toggle'] ) ? sanitize_text_field( wp_unslash( $_POST['toggle'] ) ) : '';

        $rule_id = isset( $_POST['rule_id'] ) ? sanitize_text_field( wp_unslash( $_POST['rule_id'] ) ) : '';
        $enable  = isset( $_POST['enable'] ) && sanitize_text_field( wp_unslash( $_POST['enable'] ) ) === '1';
        $notice = ( new Witen_Admin_Actions() )->update_hardening(
            $toggle,
            $rule_id,
            $enable,
            array_keys( Witen_Htaccess_Hardening::get_rules() ),
            static fn ( bool $state ) => Witen_Htaccess_Hardening::toggle_all( $state ),
            static fn ( string $rule ) => Witen_Htaccess_Hardening::enable_rule( $rule ),
            static fn ( string $rule ) => Witen_Htaccess_Hardening::disable_rule( $rule ),
            static fn () => Witen_Htaccess_Hardening::last_error(),
            static fn () => Witen_Htaccess_Hardening::last_refused_labels(),
            static fn () => Witen_Htaccess_Hardening::last_unchecked()
        );
        set_transient( 'witen_admin_notice', $notice, 30 );

        wp_safe_redirect( admin_url( 'admin.php?page=' . self::MENU_SLUG . '-scan#witen-htaccess-hardening' ) );
        exit;
    }

    /** Answer the one-time notice about recommended server rules the owner has not seen yet. */
    public function handle_hardening_notice(): void {
        if ( ! Witen_Network_Policy::can_manage_shared_files() ) { wp_die( 'Only a network administrator on the main site can manage shared server settings.' ); }
        if ( ! current_user_can( self::CAPABILITY ) ) {
            wp_die( 'Unauthorized.' );
        }
        check_admin_referer( 'witen_hardening_notice', '_witen_nonce' );
        require_once __DIR__ . '/class-htaccess-hardening.php';
        $choice = isset( $_POST['choice'] ) ? sanitize_text_field( wp_unslash( $_POST['choice'] ) ) : '';
        // Act on what the notice showed as of now, never on rule ids sent by the browser.
        $notice = ( new Witen_Admin_Actions() )->answer_hardening_notice(
            $choice,
            Witen_Htaccess_Hardening::unannounced_rules(),
            static fn ( array $rules ) => Witen_Htaccess_Hardening::enable_rules( $rules ),
            static fn ( array $rules ) => Witen_Htaccess_Hardening::acknowledge( $rules ),
            static fn () => Witen_Htaccess_Hardening::last_error(),
            static fn () => Witen_Htaccess_Hardening::last_refused_labels(),
            static fn () => Witen_Htaccess_Hardening::last_unchecked()
        );
        set_transient( 'witen_admin_notice', $notice, 30 );
        wp_safe_redirect( admin_url( 'admin.php?page=' . self::MENU_SLUG . '-scan#witen-htaccess-hardening' ) );
        exit;
    }

    /**
     * @return void
     */
    public function handle_save_spam_settings(): void {
        if ( ! current_user_can( self::CAPABILITY ) ) {
            wp_die( 'Unauthorized.' );
        }
        check_admin_referer( 'witen_save_spam_settings', '_witen_nonce' );
        // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- exact string comparison; no text is persisted.
        $protection = isset( $_POST['comment_spam_enabled'] ) && is_string( $_POST['comment_spam_enabled'] ) && wp_unslash( $_POST['comment_spam_enabled'] ) === '1';
        update_option( Witen_Spam::OPTION_ENABLED, $protection, false );
        // A disabled checkbox is not submitted: keep the shared-list choice
        // while protection is off, so turning protection back on restores it.
        if ( $protection ) {
            // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- exact string comparison; no text is persisted.
            $enabled = isset( $_POST['shared_spam_enabled'] ) && is_string( $_POST['shared_spam_enabled'] ) && wp_unslash( $_POST['shared_spam_enabled'] ) === '1';
            update_option( 'witen_shared_spam_enabled', $enabled, false );
        }
        delete_transient( 'witen_spam_refresh_attempt' );
        set_transient( 'witen_admin_notice', [ 'success', $protection ? 'Comment protection saved.' : 'Comment spam protection off. Witen no longer checks comments.' ], 30 );
        wp_safe_redirect( admin_url( 'admin.php?page=' . self::MENU_SLUG . '-settings#witen-comment-protection' ) );
        exit;
    }

    /**
     * @return void
     */
    public function handle_save_signup_settings(): void {
        if ( ! current_user_can( self::CAPABILITY ) ) {
            wp_die( 'Unauthorized.' );
        }
        check_admin_referer( 'witen_save_signup_settings', '_witen_nonce' );
        // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- exact string comparison; no text is persisted.
        $protection = isset( $_POST['signup_spam_enabled'] ) && is_string( $_POST['signup_spam_enabled'] ) && wp_unslash( $_POST['signup_spam_enabled'] ) === '1';
        // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- exact string comparison; no text is persisted.
        $no_admin_email = isset( $_POST['signup_admin_email_off'] ) && is_string( $_POST['signup_admin_email_off'] ) && wp_unslash( $_POST['signup_admin_email_off'] ) === '1';
        // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- exact string comparison; no text is persisted.
        $quiet = isset( $_POST['signup_quiet_suspicious'] ) && is_string( $_POST['signup_quiet_suspicious'] ) && wp_unslash( $_POST['signup_quiet_suspicious'] ) === '1';
        $rule = isset( $_POST['signup_username_rule'] ) && is_string( $_POST['signup_username_rule'] ) ? sanitize_key( wp_unslash( $_POST['signup_username_rule'] ) ) : '';
        update_option( Witen_Signup_Spam::OPTION_ENABLED, $protection, false );
        if ( in_array( $rule, Witen_Signup_Spam::RULES, true ) ) {
            update_option( Witen_Signup_Spam::OPTION_USERNAME_RULE, $rule, false );
        }
        $form_days = isset( $_POST['signup_form_max_age_days'] ) && is_string( $_POST['signup_form_max_age_days'] ) ? (int) $_POST['signup_form_max_age_days'] : 0;
        if ( in_array( $form_days, Witen_Signup_Spam::FORM_MAX_AGE_DAYS, true ) ) {
            update_option( Witen_Signup_Spam::OPTION_FORM_MAX_AGE_DAYS, $form_days, false );
        }
        update_option( Witen_Signup_Spam::OPTION_QUIET_SUSPICIOUS_EMAIL, $quiet, false );
        update_option( Witen_Signup_Spam::OPTION_NO_ADMIN_EMAIL, $no_admin_email, false );
        delete_transient( 'witen_spam_refresh_attempt' );
        set_transient( 'witen_admin_notice', [ 'success', $protection ? 'Signup protection saved.' : 'Signup spam protection off. Witen no longer checks signups.' ], 30 );
        wp_safe_redirect( admin_url( 'admin.php?page=' . self::MENU_SLUG . '-settings#witen-signup-protection' ) );
        exit;
    }

    /**
     * @return void
     */
    public function handle_save_inventory_settings(): void {
        if ( ! current_user_can( self::CAPABILITY ) ) {
            wp_die( 'Unauthorized.' );
        }
        check_admin_referer( 'witen_save_inventory_settings', '_witen_nonce' );
        // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- exact string comparison; no text is persisted.
        $enabled = isset( $_POST['share_inventory'] ) && is_string( $_POST['share_inventory'] ) && wp_unslash( $_POST['share_inventory'] ) === '1';
        Witen_Core::get_instance()->set_inventory_sharing( $enabled );
        set_transient( 'witen_admin_notice', [ 'success', $enabled ? 'Vulnerability alerts on. Plugin and theme versions are shared during the next background run.' : 'Vulnerability alerts off. Witen deletes the shared list during the next background run.' ], 30 );
        wp_safe_redirect( admin_url( 'admin.php?page=' . self::MENU_SLUG . '-settings#witen-vulnerability-alerts' ) );
        exit;
    }

    public function handle_save_advanced(): void {
        if ( ! Witen_Network_Policy::can_manage_shared_files() ) { wp_die( 'Only a network administrator on the main site can manage shared server settings.' ); }
        if ( ! current_user_can( self::CAPABILITY ) ) {
            wp_die( 'Unauthorized.' );
        }
        check_admin_referer( 'witen_save_advanced', '_witen_nonce' );
        update_option( 'witen_advanced_htaccess_editor', ! empty( $_POST['htaccess_editor_enabled'] ), false );
		$core=Witen_Core::get_instance();
		$is_pro=$core->can_use_htaccess_backups();
			$profile=isset($_POST['blocklist_profile'])?sanitize_text_field(wp_unslash($_POST['blocklist_profile'])):'wordpress';
		if(!in_array($profile,[ 'wordpress','ssh','global','correlated' ],true)||!$core->can_use_blocklist_profile($profile)){$profile='wordpress';}
			$strictness=isset($_POST['blocklist_strictness'])?sanitize_text_field(wp_unslash($_POST['blocklist_strictness'])):'balanced';
		if(!in_array($strictness,[ 'conservative','balanced','broad','aggressive' ],true)){$strictness='balanced';}
		update_option('witen_blocklist_strictness',$strictness,false);
		$tor_policy=isset($_POST['tor_exit_policy'])?sanitize_text_field(wp_unslash($_POST['tor_exit_policy'])):'allow';
		update_option('witen_tor_exit_policy',in_array($tor_policy,[ 'allow','block' ],true)?$tor_policy:'allow',false);
		update_option(Witen_Core::USER_AGENT_MISSING_OPTION,!empty($_POST['deny_missing_user_agent']),false);
		if(!$core->update_blocklist_profile_selection($profile)){$core->store_local_blocklist_profile_selection($profile);}
		update_option(Witen_Htaccess_Backups::OPTION_ENABLED,$is_pro&&!empty($_POST['htaccess_offsite_backups']),false);
		update_option(Witen_Core::HIDE_LOGIN_NAMES_OPTION,!empty($_POST['hide_login_names']),false);
		update_option(Witen_Core::HIDE_AUTHOR_PAGES_OPTION,!empty($_POST['hide_author_pages']),false);
		$allow_changes=!empty($_POST['abilities_allow_changes']);
		if($allow_changes!==Witen_Abilities::changes_allowed()){
			update_option(Witen_Abilities::OPTION_ALLOW_CHANGES,$allow_changes,false);
			Witen_Audit_Log::log('abilities_changes_'.($allow_changes?'enabled':'disabled'),$allow_changes?'Connected tools may now change blocking':'Connected tools may no longer change blocking',[]);
		}
        set_transient( 'witen_admin_notice', [ 'success', 'Advanced settings saved.' ], 30 );
        wp_safe_redirect( admin_url( 'admin.php?page=' . self::MENU_SLUG . '-settings' ) );
        exit;
    }

    /**
     * @return void
     */
    public function handle_save_htaccess() {
        if ( ! Witen_Network_Policy::can_manage_shared_files() ) { wp_die( 'Only a network administrator on the main site can manage shared server settings.' ); }
        if ( ! current_user_can( self::CAPABILITY ) ) {
            wp_die( 'Unauthorized.' );
        }
        check_admin_referer( 'witen_save_htaccess', '_witen_nonce' );
        if ( ! (bool) get_option( 'witen_advanced_htaccess_editor', false ) ) {
            $notice = [ 'error', 'The advanced .htaccess editor is disabled.' ];
        } elseif ( ! isset( $_POST['htaccess_content'], $_POST['checksum'] )
            || ! is_string( $_POST['htaccess_content'] ) || ! is_string( $_POST['checksum'] )
        ) {
            $notice = [ 'error', 'File content and checksum must be single text values.' ];
        } else {
            require_once __DIR__ . '/class-htaccess-editor.php';
            // Raw directives are required here; nonce, capability, checksum, and editor validation protect the write boundary.
            // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
            $content  = isset( $_POST['htaccess_content'] ) && is_string( $_POST['htaccess_content'] ) ? wp_unslash( $_POST['htaccess_content'] ) : '';
            $checksum = isset( $_POST['checksum'] ) ? sanitize_text_field( wp_unslash( $_POST['checksum'] ) ) : '';
            $notice = ( new Witen_Htaccess_Editor() )->save( $content, $checksum );
			if ( $notice[0] === 'success' && class_exists( 'Witen_Audit_Log' ) ) {
				Witen_Audit_Log::log( 'htaccess_edited', '.htaccess updated through the advanced editor', [
					'checksum' => hash( 'sha256', $content === '' || substr( $content, -1 ) === "\n" ? $content : $content . "\n" ),
				] );
			}
        }
        set_transient( 'witen_admin_notice', $notice, 30 );
        wp_safe_redirect( admin_url( 'admin.php?page=' . self::MENU_SLUG . '-scan' ) );
        exit;
    }
    /**
     * @param string[] $links
     * @return string[]
     */
    public function plugin_action_links( array $links, string $file ): array {
        if ( $file !== plugin_basename( dirname( __DIR__ ) . '/witen-blocker.php' ) || ! current_user_can( self::CAPABILITY ) ) {
            return $links;
        }
        array_unshift( $links, '<a href="' . esc_url( admin_url( 'admin.php?page=' . self::MENU_SLUG . '-settings' ) ) . '">' . esc_html__( 'Settings', 'witen-blocker' ) . '</a>' );
        return $links;
    }

    /**
     * @param string[] $links
     * @return string[]
     */
    public function plugin_row_meta( array $links, string $file ): array {
        if ( $file !== plugin_basename( dirname( __DIR__ ) . '/witen-blocker.php' ) || ! current_user_can( self::CAPABILITY ) ) {
            return $links;
        }
        $links[] = esc_html__( 'Deactivation leaves existing .htaccess and Warden firewall rules in place.', 'witen-blocker' )
            . ' <a href="https://www.witenlabs.com/docs/lockout">' . esc_html__( 'Recovery instructions', 'witen-blocker' ) . '</a>';
        return $links;
    }

    public function render_login(): void {
        ?>
        <div class="wrap witen-wrap">
            <h1><?php esc_html_e( 'Witen — Login', 'witen-blocker' ); ?></h1>
            <?php $this->render_notice(); ?>
            <div class="witen-card">
                <h2><?php esc_html_e( 'Two-factor authentication', 'witen-blocker' ); ?></h2>
                <p><?php esc_html_e( 'Add an authenticator app to your account. Each user sets up their own two-factor authentication and saves their recovery codes.', 'witen-blocker' ); ?></p>
                <a class="button" href="<?php echo esc_url( admin_url( 'profile.php#witen-2fa' ) ); ?>"><?php esc_html_e( 'Set up your authenticator', 'witen-blocker' ); ?></a>
                <a href="https://www.witenlabs.com/docs/lockout"><?php esc_html_e( 'Recover login access', 'witen-blocker' ); ?></a>
            </div>
            <?php $this->render_login_limits(); $this->render_login_slug(); ?>
        </div>
        <?php
    }

    /** Trusted proxy settings, with a warning driven by how this very request resolved. */
    private function render_trusted_proxies( Witen_Core $core ): void {
        $settings = Witen_Client_Ip_Resolver::settings();
        $result = $core->client_ip_result();
        $modes = [
            'auto'   => __( 'Recognize CDNs and my proxies (recommended)', 'witen-blocker' ),
            'custom' => __( 'Only my proxies', 'witen-blocker' ),
            'off'    => __( 'Trust no proxy', 'witen-blocker' ),
        ];
        $headers = [
            'x-forwarded-for' => 'X-Forwarded-For',
            'forwarded'       => 'Forwarded (RFC 7239)',
            'x-real-ip'       => 'X-Real-IP',
        ];
        $signals = array_intersect( $result->signals, [ 'forwarded_from_untrusted', 'cdn_peer_untrusted', 'trusted_without_client' ] );
        ?>
            <div class="witen-card" id="witen-trusted-proxies">
                <h2><?php esc_html_e( 'Trusted proxies', 'witen-blocker' ); ?></h2>
                <p><?php esc_html_e( 'Witen bans the visitor, never the proxy in front of them. It reads a CDN\'s visitor header only from that CDN\'s published addresses (Cloudflare, Fastly, CloudFront, Akamai, and Bunny), and a forwarding header only from the proxies you list here. Every other visitor is recorded at its connection address, and spoofed client-IP headers are reported as evidence.', 'witen-blocker' ); ?></p>
                <form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
                    <?php wp_nonce_field( 'witen_save_trusted_proxies', '_witen_nonce' ); ?>
                    <input type="hidden" name="action" value="witen_save_trusted_proxies">
                    <table class="form-table">
                        <tr><th scope="row"><label for="witen_trusted_proxy_mode"><?php esc_html_e( 'Mode', 'witen-blocker' ); ?></label></th><td><select id="witen_trusted_proxy_mode" name="trusted_proxy_mode">
                        <?php foreach ( $modes as $mode_id => $mode_label ) : ?>
                            <option value="<?php echo esc_attr( $mode_id ); ?>" <?php selected( $settings['mode'], $mode_id ); ?>><?php echo esc_html( $mode_label ); ?></option>
                        <?php endforeach; ?>
                        </select></td></tr>
                        <tr><th scope="row"><label for="witen_trusted_proxy_networks"><?php esc_html_e( 'Your proxy addresses', 'witen-blocker' ); ?></label></th><td><textarea id="witen_trusted_proxy_networks" name="trusted_proxy_networks" rows="4" cols="40" placeholder="127.0.0.1&#10;10.0.0.0/24"><?php echo esc_textarea( implode( "\n", $settings['networks'] ) ); ?></textarea>
                        <p class="description"><?php esc_html_e( 'One address or CIDR per line: your own reverse proxy or load balancer, such as 127.0.0.1 for nginx on this server. Leave empty when no proxy sits in front of WordPress. Ranges broader than /8 (IPv4) or /16 (IPv6) are refused.', 'witen-blocker' ); ?></p></td></tr>
                        <tr><th scope="row"><label for="witen_trusted_proxy_header"><?php esc_html_e( 'Header your proxy sets', 'witen-blocker' ); ?></label></th><td><select id="witen_trusted_proxy_header" name="trusted_proxy_header">
                        <?php foreach ( $headers as $header_id => $header_label ) : ?>
                            <option value="<?php echo esc_attr( $header_id ); ?>" <?php selected( $settings['header'], $header_id ); ?>><?php echo esc_html( $header_label ); ?></option>
                        <?php endforeach; ?>
                        </select><p class="description"><?php esc_html_e( 'Read only from the addresses above, right to left past your own proxies.', 'witen-blocker' ); ?></p></td></tr>
                        <tr><th scope="row"><label for="witen_trusted_proxy_worker_zones"><?php esc_html_e( 'Your Cloudflare Worker zones', 'witen-blocker' ); ?></label></th><td><textarea id="witen_trusted_proxy_worker_zones" name="trusted_proxy_worker_zones" rows="2" cols="40" placeholder="shop.example.com"><?php echo esc_textarea( implode( "\n", $settings['worker_zones'] ) ); ?></textarea>
                        <p class="description"><?php esc_html_e( 'Only if your own Cloudflare Worker fetches this site: one hostname per line, exactly as Cloudflare sends it in CF-Worker. Requests from these Workers use the visitor address Cloudflare provides. Requests from anyone else\'s Worker are recorded with the Worker\'s name and never banned by address.', 'witen-blocker' ); ?></p></td></tr>
                    </table>
                    <p class="submit"><button type="submit" class="button button-primary"><?php esc_html_e( 'Save Trusted Proxies', 'witen-blocker' ); ?></button></p>
                </form>
                <?php if ( $signals !== [] && $result->ip !== null ) : ?>
                <div class="notice notice-warning inline">
                    <p><strong><?php esc_html_e( 'Check your reverse proxy configuration', 'witen-blocker' ); ?></strong></p>
                    <p><?php esc_html_e( 'Forwarded headers are present, but no trusted client address was verified. Witen is using the connection address:', 'witen-blocker' ); ?> <code><?php echo esc_html( $result->ip ); ?></code>.</p>
                    <?php if ( $result->isEnforceable() ) : ?>
                    <p><?php esc_html_e( 'This is a public address, so Witen treats it as a visitor and bans it after repeated failed logins. If it is your proxy, add it above now, or one visitor can lock out everyone behind it. Do not trust headers from arbitrary visitors.', 'witen-blocker' ); ?></p>
                    <?php else : ?>
                    <p><?php esc_html_e( 'If this is your proxy address, add it above. Until then, failed logins through it are recorded but never banned, so one visitor cannot lock out everyone behind the proxy. Do not trust headers from arbitrary visitors.', 'witen-blocker' ); ?></p>
                    <?php endif; ?>
                </div>
                <?php endif; ?>
            </div>
        <?php
    }

    private function render_login_limits(): void {
        $login_window_sec = Witen_Core::resolve_login_setting( 'LOGIN_WINDOW_SEC', 'login_window_sec', 300 );
        $login_max_failures = Witen_Core::resolve_login_setting( 'LOGIN_MAX_FAILURES', 'login_max_failures', 5 );
        $login_ban_sec = Witen_Core::resolve_login_setting( 'LOGIN_BAN_SEC', 'login_ban_sec', 3600 );
        ?>
            <div class="witen-card">
                <h2><?php esc_html_e( 'Login lockout', 'witen-blocker' ); ?></h2>
                <p><?php esc_html_e( 'Choose how many failed logins trigger a temporary IP ban. Saved settings take precedence over wp-config.php constants; leave a field blank to restore its configured default.', 'witen-blocker' ); ?>
                    <a href="https://www.witenlabs.com/docs/lockout"><?php esc_html_e( 'Keep the recovery instructions handy.', 'witen-blocker' ); ?></a></p>
                <form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
                    <?php wp_nonce_field( 'witen_save_login_limits', '_witen_nonce' ); ?>
                    <input type="hidden" name="action" value="witen_save_login_limits">
                    <table class="form-table">
                        <tr><th scope="row"><label for="witen_login_window_sec"><?php esc_html_e( 'Window Duration (s)', 'witen-blocker' ); ?></label></th><td><input type="number" id="witen_login_window_sec" name="login_window_sec" value="<?php echo esc_attr( (string) $login_window_sec ); ?>" min="1" max="86400" style="width: 120px;"></td></tr>
                        <tr><th scope="row"><label for="witen_login_max_failures"><?php esc_html_e( 'Max Failures', 'witen-blocker' ); ?></label></th><td><input type="number" id="witen_login_max_failures" name="login_max_failures" value="<?php echo esc_attr( (string) $login_max_failures ); ?>" min="1" max="100" style="width: 80px;"></td></tr>
                        <tr><th scope="row"><label for="witen_login_ban_sec"><?php esc_html_e( 'Ban Duration (s)', 'witen-blocker' ); ?></label></th><td><input type="number" id="witen_login_ban_sec" name="login_ban_sec" value="<?php echo esc_attr( (string) $login_ban_sec ); ?>" min="1" max="864000" style="width: 120px;"></td></tr>
                    </table>
                    <?php $witen_slow = Witen_Core::get_instance(); if ( $witen_slow->get_login_slow_max_failures() > 0 ) : ?>
                    <p class="description" id="witen-slow-lockout"><?php
                        /* translators: 1: number of failed sign-ins, 2: length of time such as "1 hour", 3: length of time such as "1 day". */
                        echo esc_html( sprintf( __( 'Slow guessing is stopped too. Whatever you set above, %1$d failed sign-ins from one address within %2$s lock it out for %3$s. That catches a guesser who tries once every few minutes to stay under the limit. A person who mistypes and then signs in stops counting. To change it, set WITEN_LOGIN_SLOW_MAX_FAILURES in wp-config.php (0 turns it off).', 'witen-blocker' ), $witen_slow->get_login_slow_max_failures(), human_time_diff( 0, $witen_slow->get_login_slow_window_sec() ), human_time_diff( 0, $witen_slow->get_login_slow_ban_sec() ) ) );
                    ?></p>
                    <?php endif; ?>
                    <?php $this->render_warden_lockout_notes( $login_max_failures, $login_ban_sec ); ?>
                    <p class="submit"><button type="submit" class="button button-primary"><?php esc_html_e( 'Save Login Limits', 'witen-blocker' ); ?></button></p>
                </form>
            </div>
        <?php
    }

    /**
     * With Warden, say what it really enforces: a lockout length it shortens, its own failed
     * sign-in threshold when that is reached before this one, and an older Warden that cuts
     * lockouts without saying so.
     */
    private function render_warden_lockout_notes( int $max_failures, int $ban_sec ): void {
        $core = Witen_Core::get_instance();
        $state = $core->warden_login_limits();
        if ( $state['status'] === 'local' ) {
            return;
        }
        $effective = $core->get_effective_login_ban_sec();
        ?>
        <div class="witen-warden-lockout" id="witen-warden-lockout">
            <p class="description"><?php esc_html_e( 'WordPress enforces the site lockout immediately and requests a firewall block from Warden.', 'witen-blocker' ); ?></p>
            <?php if ( ! $core->warden_enforces_ban_reason( 'wordpress_login_threshold' ) ) : ?>
                <p class="description witen-warden-lockout-local"><?php esc_html_e( 'Firewall enforcement for sign-in lockouts is unconfirmed on this server.', 'witen-blocker' ); ?></p>
            <?php endif; ?>
            <?php if ( $effective < $ban_sec ) : ?>
                <p class="description witen-warden-lockout-cap"><?php
                    /* translators: 1: longest lockout Warden allows, such as "1 day". 2: the ban duration set here. */
                    echo esc_html( sprintf( __( 'Warden limits the firewall block to %1$s. WordPress keeps the site lockout for %2$s.', 'witen-blocker' ), human_time_diff( 0, $effective ), human_time_diff( 0, $ban_sec ) ) );
                    if ( $state['status'] === 'ok' && $effective < Witen_Core::WARDEN_MAX_BAN_SEC ) {
                        echo ' ';
                        esc_html_e( 'To allow longer, raise max_duration_sec under [jail.plugin_bans] in /etc/witen/warden.toml, up to one day, then run sudo warden reload.', 'witen-blocker' );
                    }
                ?></p>
            <?php endif; ?>
            <?php if ( $state['status'] === 'ok' && $state['limits']['failures'] > 0 && $max_failures > $state['limits']['failures'] ) : ?>
                <p class="description witen-warden-lockout-threshold"><?php
                    /* translators: 1: failed sign-ins, 2: window such as "5 mins", 3: lockout length such as "1 hour", 4: the Max Failures set here. */
                    echo esc_html( sprintf( __( 'Warden also counts failed sign-ins itself, across every site on this server. It locks an address out after %1$d within %2$s, for %3$s, before your limit of %4$d is reached.', 'witen-blocker' ), $state['limits']['failures'], human_time_diff( 0, $state['limits']['window_sec'] ), human_time_diff( 0, $state['limits']['threshold_ban_sec'] ), $max_failures ) );
                ?></p>
            <?php endif; ?>
            <?php if ( $state['status'] === 'outdated' && $ban_sec > HOUR_IN_SECONDS ) : ?>
                <p class="description witen-warden-lockout-outdated"><?php esc_html_e( 'Warden on this server is older than 0.1.41 and shortens lockouts to its own ban_duration_sec, one hour by default. Update Warden to have the ban duration set here honoured.', 'witen-blocker' ); ?></p>
            <?php endif; ?>
        </div>
        <?php
    }

    private function render_login_slug(): void {
        ?>
            <div class="witen-card">
                <h2><?php esc_html_e( 'Rename Login Page', 'witen-blocker' ); ?></h2>
                <p class="description">Change the WordPress login URL from <code>/wp-login.php</code> to a custom slug. While it is renamed, <code>/wp-login.php</code> goes to your home page, and <code>/wp-admin/</code> answers "not found" to anyone who is not signed in, so neither tells a visitor where the login is. Bookmark the new address: you will need it to sign in. Anyone who knows the address can still attempt to log in.</p>
                <?php if ( ! Witen_Core::permalinks_support_login_rename() ) : ?>
                    <p class="description"><strong>This site uses plain permalinks, so the login page cannot be renamed and <code>/wp-login.php</code> stays in use.</strong> Choose another permalink structure under Settings, Permalinks first.</p>
                <?php endif; ?>

                <?php $login_slug = get_option( 'witen_login_slug', '' ); ?>

                <form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="margin-top: 16px;">
                    <?php wp_nonce_field( 'witen_login_slug', '_witen_nonce' ); ?>
                    <input type="hidden" name="action" value="witen_save_login_slug">

                    <table class="form-table">
                        <tr>
                            <th scope="row"><label for="witen_login_slug"><?php esc_html_e( 'Login Slug', 'witen-blocker' ); ?></label></th>
                            <td>
                                <input type="text" id="witen_login_slug" name="witen_login_slug"
                                       value="<?php echo esc_attr( $login_slug ); ?>"
                                       placeholder="e.g. mylogin"
                                       pattern="[a-zA-Z0-9_-]*"
                                       style="width: 300px;">
                                <p class="description">
                                    Only letters, numbers, hyphens, and underscores are allowed, and not a name WordPress or one of your pages already uses.
                                    <?php if ( $login_slug !== '' && Witen_Core::permalinks_support_login_rename() ) : ?>
                                        <br>Current login URL: <code><?php echo esc_html( home_url( '/' . $login_slug ) ); ?></code>
                                    <?php endif; ?>
                                    Leave empty to disable (default: <code>/wp-login.php</code>).
                                </p>
                            </td>
                        </tr>
                    </table>

                    <p class="submit">
                        <button type="submit" class="button button-primary"><?php esc_html_e( 'Save Login Slug', 'witen-blocker' ); ?></button>
                    </p>
                </form>
            </div>

        <?php
    }
}
