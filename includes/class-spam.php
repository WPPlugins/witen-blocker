<?php
/**
 * Witen Spam Prevention — honeypot field, JavaScript timestamp challenge,
 * and IP reputation event reporting.
 *
 * Catches automated comment spam without external API dependencies
 * (no Akismet, no reCAPTCHA). Triggered bots are reported to the
 * collector for network-wide IP reputation scoring.
 *
 * @package Witen
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

class Witen_Spam {

    // Option keys.
    const OPTION_ENABLED      = 'witen_comment_spam_enabled';
    const OPTION_SPAM_BLOCKED = 'witen_spam_blocked';
    const OPTION_SPAM_BY_DATE = 'witen_spam_by_date';

    // Hidden field names (innocuous to avoid plugin detection by bots).
    const HONEYPOT_FIELD = 'website_verify';
    const TIMESTAMP_FIELD = 'witen_ts';

    // Timestamp window (seconds).
    const MIN_FORM_TIME = 2;    // reject submissions faster than 2 seconds
    const MAX_FORM_TIME = 86400; // reject if timestamp is more than 1 day old

    // ----------------------------------------------------------------
    // Hook registration
    // ----------------------------------------------------------------

    /**
     * Whether Witen filters comments for spam. On unless the site owner turns
     * it off, for example to rely on Akismet or another spam filter.
     */
    public static function enabled(): bool {
        return (bool) get_option( self::OPTION_ENABLED, true );
    }

    /**
     * Register the comment hooks unless the site owner turned protection
     * off. Returns whether they were registered. Called from Core.
     */
    public static function register_if_enabled(): bool {
        if ( ! self::enabled() ) {
            return false;
        }
        self::register();
        return true;
    }

    /**
     * Register spam prevention hooks.
     */
    public static function register(): void {
        // Inject honeypot and JS into comment form.
        add_action( 'comment_form_after_fields', [ __CLASS__, 'inject_honeypot' ], 10 );
        add_action( 'comment_form_logged_in_after', [ __CLASS__, 'inject_honeypot' ], 10 );
        add_action( 'wp_enqueue_scripts', [ __CLASS__, 'enqueue_assets' ] );
        add_action( 'comment_form', [ __CLASS__, 'inject_timestamp_field' ], 10 );

        // Check submissions for spam.
        add_filter( 'pre_comment_approved', [ __CLASS__, 'check_approval' ], 10, 2 );
        add_action( 'comment_post', [ __CLASS__, 'on_comment_post' ], 10, 3 );
    }

    // ----------------------------------------------------------------
    // Field injection
    // ----------------------------------------------------------------

    /**
     * Inject a hidden honeypot field into the comment form. Bots that
     * auto-fill all fields will populate this. Humans never see it.
     */
    public static function inject_honeypot(): void {
        echo '<div style="position:absolute;left:-9999px;top:-9999px;" aria-hidden="true">';
        echo '<label for="' . esc_attr( self::HONEYPOT_FIELD ) . '">Leave this empty</label>';
        echo '<input type="text" name="' . esc_attr( self::HONEYPOT_FIELD ) . '" id="' . esc_attr( self::HONEYPOT_FIELD ) . '" tabindex="-1" autocomplete="off" value="">';
        echo '</div>';
    }

    /**
     * Inject a hidden timestamp field populated by JavaScript.
     */
    public static function inject_timestamp_field(): void {
        echo '<input type="hidden" name="' . esc_attr( self::TIMESTAMP_FIELD ) . '" id="' . esc_attr( self::TIMESTAMP_FIELD ) . '" value="">';
    }

    /**
     * Enqueue the local timestamp script in the footer, after comment forms.
     */
    public static function enqueue_assets(): void {
        if ( is_single() || is_page() ) {
            wp_enqueue_script( 'witen-comment', plugins_url( 'assets/comment.js', dirname( __DIR__ ) . '/witen-blocker.php' ), [], Witen_Core::PLUGIN_VERSION, true );
        }
    }

    // ----------------------------------------------------------------
    // Spam detection
    // ----------------------------------------------------------------

    /**
     * Check a comment submission for spam signals.
     *
     * Pure helper retained for callers inspecting a comment before submission.
     * WordPress recomputes approval after preprocess_comment, so enforcement
     * uses pre_comment_approved and reporting waits for successful insertion.
     *
     * @param array<string,mixed> $comment_data The comment data array.
     * @return array<string,mixed> Modified comment data.
     */
    public static function check_comment( array $comment_data ): array {
        if ( self::get_reasons() !== [] ) {
            $comment_data['comment_approved'] = 'spam';
        }
        return $comment_data;
    }

    /**
     * Return form checks and the locally cached shared-list decision.
     * @return list<string>
     */
    public static function get_reasons(): array {
        $reasons = [];
        if ( self::is_honeypot_filled() ) {
            $reasons[] = 'honeypot';
        }
        if ( ! self::has_valid_timestamp() ) {
            $reasons[] = 'js_timestamp';
        }
        if ( self::get_core()?->is_shared_comment_spammer() ) {
            $reasons[] = 'shared_list';
        }
        return $reasons;
    }

    /**
     * Keep WordPress errors and existing spam/trash decisions intact.
     * @param int|string|WP_Error $approved
     * @param array<string,mixed> $comment_data
     * @return int|string|WP_Error
     */
    public static function check_approval( $approved, array $comment_data ) {
        if ( is_wp_error( $approved ) || in_array( $approved, [ 'spam', 'trash' ], true ) ) {
            return $approved;
        }
        return self::get_reasons() !== [] ? 'spam' : $approved;
    }

    /**
     * Record confirmed spam only after WordPress has stored the comment.
     * @param int $comment_id
     * @param int|string $approved
     * @param array<string,mixed> $comment_data
     */
    public static function on_comment_post( $comment_id, $approved, array $comment_data ): void {
        $reasons = self::get_reasons();
        if ( $approved !== 'spam' || $reasons === [] ) {
            return;
        }

        // Report to collector.
        $core = self::get_core();
        if ( $core !== null ) {
            $ip = $core->get_client_ip();
            $ua = isset( $_SERVER['HTTP_USER_AGENT'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) ) : '';
            $core->buffer_event( [
                'source'       => 'wordpress-plugin',
                'category'     => 'http_comment_spam',
                'ip'           => $ip,
                'user_agent'   => $ua,
                'request_uri'  => isset( $_SERVER['REQUEST_URI'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '/',
                'classifier_hits' => [ [
                    'classifier' => 'wordpress_comment_spam',
                    'confidence' => 1.0,
                    'attributes' => [
                        'schema'       => 'witen.comment-spam/v1',
                        'decision'     => 'spam',
                        'honeypot'     => in_array( 'honeypot', $reasons, true ) ? 'true' : 'false',
                        'js_timestamp' => in_array( 'js_timestamp', $reasons, true ) ? 'true' : 'false',
                        'shared_list'  => in_array( 'shared_list', $reasons, true ) ? 'true' : 'false',
                    ],
                ] ],
            ] );
        }

        self::increment_spam_stats();

        if ( class_exists( 'Witen_Audit_Log' ) ) {
            Witen_Audit_Log::log(
                'comment_spam_blocked',
                'Spam comment blocked: ' . implode( ', ', $reasons ),
                [
                    'severity' => 'info',
                    'reasons'  => $reasons,
                    'comment_id' => $comment_id,
                    'ip'       => $comment_data['comment_author_IP'] ?? '',
                ]
            );
        }
    }

    // ----------------------------------------------------------------
    // Detection helpers
    // ----------------------------------------------------------------

    /**
     * Check if the honeypot field was filled in.
     *
     * @return bool True if the hidden field is non-empty (bot detected).
     */
    public static function is_honeypot_filled(): bool {
        // The public WordPress comment form has no reliable user-session nonce; this field is detection-only and does not mutate state.
        // phpcs:disable WordPress.Security.NonceVerification.Missing
        $value = isset( $_POST[ self::HONEYPOT_FIELD ] ) ? sanitize_text_field( wp_unslash( $_POST[ self::HONEYPOT_FIELD ] ) ) : '';
        // phpcs:enable WordPress.Security.NonceVerification.Missing
        return trim( (string) $value ) !== '';
    }

    /**
     * Check if the JavaScript timestamp is valid.
     * Returns true if the form was filled between MIN_FORM_TIME and MAX_FORM_TIME
     * seconds after page load.
     *
     * @return bool
     */
    public static function has_valid_timestamp(): bool {
        // phpcs:ignore WordPress.Security.NonceVerification.Missing
        $raw = isset( $_POST[ self::TIMESTAMP_FIELD ] ) ? sanitize_text_field( wp_unslash( $_POST[ self::TIMESTAMP_FIELD ] ) ) : '';
        if ( $raw === '' ) {
            // JavaScript may be disabled or unavailable for a real visitor.
            return true;
        }

        $js_ms = (int) $raw;
        if ( $js_ms <= 0 ) {
            return true; // Invalid but not clearly spam — let honeypot catch it.
        }

        $js_sec = (int) ( $js_ms / 1000 );
        $server_sec = time();
        $elapsed = $server_sec - $js_sec;

        return $elapsed >= self::MIN_FORM_TIME && $elapsed <= self::MAX_FORM_TIME;
    }

    // ----------------------------------------------------------------
    // Spam stats
    // ----------------------------------------------------------------

    /**
     * Increment the spam block counter and per-date stats.
     */
    private static function increment_spam_stats(): void {
        $total = (int) get_option( self::OPTION_SPAM_BLOCKED, 0 );
        update_option( self::OPTION_SPAM_BLOCKED, $total + 1, false );

        $date_key = gmdate( 'Y-m-d' );
        $by_date = get_option( self::OPTION_SPAM_BY_DATE, [] );
        if ( ! is_array( $by_date ) ) {
            $by_date = [];
        }
        if ( ! isset( $by_date[ $date_key ] ) ) {
            $by_date[ $date_key ] = 0;
        }
        $by_date[ $date_key ]++;
        $by_date = Witen_Core::newest_days( $by_date, Witen_Core::DAILY_COUNT_DAYS );
        update_option( self::OPTION_SPAM_BY_DATE, $by_date, false );
    }

    /**
     * Get total spam comments blocked.
     *
     * @return int
     */
    public static function get_total_blocked(): int {
        return (int) get_option( self::OPTION_SPAM_BLOCKED, 0 );
    }

    /**
     * Get per-date spam block counts.
     *
     * @return array<string,int> Date => count.
     */
    public static function get_blocks_by_date(): array {
        $data = get_option( self::OPTION_SPAM_BY_DATE, [] );
        return is_array( $data ) ? $data : [];
    }

    /**
     * Get the Core singleton, or null if not yet loaded.
     *
     * @return Witen_Core|null
     */
    private static function get_core() {
        if ( ! class_exists( 'Witen_Core' ) ) {
            return null;
        }
        return Witen_Core::get_instance();
    }
}
