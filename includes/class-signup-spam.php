<?php
/**
 * Witen signup spam protection: refuses spam account registrations on the
 * WordPress registration screen, multisite signup and the WooCommerce account
 * form, before any account exists.
 *
 * The attack it was built for puts an advertisement in the username, because
 * WordPress emails every new username to the site's admin (and the "set your
 * password" mail to whatever address was entered, often a real Gmail inbox).
 * Captchas and email verification do not stop that: the mail is sent at
 * registration. So the checks run on the submission itself:
 *
 * - the raw username must look like a username at the site's chosen
 *   strictness, not a sentence or a link;
 * - a signed, timed token rendered into the form proves the form was loaded
 *   (a direct POST has none) and not submitted instantly or replayed;
 * - a hidden honeypot field catches bots that fill every field;
 * - addresses on the shared spammer list (connected sites) are refused.
 *
 * Each refusal counts toward the same per-address lockout as failed sign-ins.
 * Refusals are reported to Witen without the username or email.
 *
 * @package Witen
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

class Witen_Signup_Spam {

    const OPTION_ENABLED                = 'witen_signup_spam_enabled';
    const OPTION_USERNAME_RULE          = 'witen_signup_username_rule';
    const OPTION_FORM_MAX_AGE_DAYS      = 'witen_signup_form_max_age_days';
    const OPTION_QUIET_SUSPICIOUS_EMAIL = 'witen_signup_quiet_suspicious';
    const OPTION_NO_ADMIN_EMAIL         = 'witen_signup_admin_email_off';
    const OPTION_BLOCKED                = 'witen_signup_spam_blocked';
    const OPTION_BY_DATE                = 'witen_signup_spam_by_date';

    // Username strictness levels.
    const RULE_RELAXED  = 'relaxed';
    const RULE_STANDARD = 'standard';
    const RULE_STRICT   = 'strict';
    const RULES         = [ self::RULE_RELAXED, self::RULE_STANDARD, self::RULE_STRICT ];

    // Field names that read as ordinary form fields to a bot.
    const HONEYPOT_FIELD = 'website_url';
    const TOKEN_FIELD    = 'signup_ref';

    // A person needs a few seconds to fill a signup form. A genuine token
    // older than the site's maximum age is a page kept by a cache (or left
    // open) for that long: the visitor is asked to reload, never locked out.
    const MIN_FORM_SECONDS        = 3;
    const FORM_MAX_AGE_DAYS       = [ 1, 7, 30 ];
    const DEFAULT_FORM_MAX_AGE_DAYS = 7;

    const USERNAME_MAX = 60;

    /** Every check, in the order the report lists them (witen.registration-spam/v1). */
    const CHECKS = [ 'honeypot', 'username_message', 'form_token', 'shared_list' ];

    // ----------------------------------------------------------------
    // Settings and hook registration
    // ----------------------------------------------------------------

    /** Whether Witen checks signups. On unless the site owner turns it off. */
    public static function enabled(): bool {
        return (bool) get_option( self::OPTION_ENABLED, true );
    }

    /** The site's username strictness: relaxed, standard (default) or strict. */
    public static function username_rule(): string {
        $rule = get_option( self::OPTION_USERNAME_RULE, self::RULE_STANDARD );
        return is_string( $rule ) && in_array( $rule, self::RULES, true ) ? $rule : self::RULE_STANDARD;
    }

    /**
     * Whether WordPress skips the admin's new-user email for a signup that was
     * allowed but whose username a standard rule would refuse. On by default:
     * it removes the spammer's payoff without silencing real signups.
     */
    public static function quiet_suspicious_email(): bool {
        return (bool) get_option( self::OPTION_QUIET_SUSPICIOUS_EMAIL, true );
    }

    /** Whether the site owner turned off every new-user email to the admin (Advanced). */
    public static function admin_email_off(): bool {
        return (bool) get_option( self::OPTION_NO_ADMIN_EMAIL, false );
    }

    /**
     * Register the signup hooks unless protection is off. The admin-email
     * filter is registered on its own: it applies to accounts created however
     * they were created. Returns whether the checks were registered.
     */
    public static function register_if_enabled(): bool {
        add_filter( 'wp_send_new_user_notification_to_admin', [ __CLASS__, 'filter_admin_notification' ], 10, 2 );
        if ( ! self::enabled() ) {
            return false;
        }
        self::register();
        return true;
    }

    public static function register(): void {
        // WordPress registration screen (wp-login.php?action=register).
        add_action( 'register_form', [ __CLASS__, 'render_fields' ] );
        add_filter( 'registration_errors', [ __CLASS__, 'check_core_registration' ], 10, 3 );
        // Multisite signup (wp-signup.php), first stage only.
        add_action( 'signup_extra_fields', [ __CLASS__, 'render_fields' ] );
        add_filter( 'wpmu_validate_user_signup', [ __CLASS__, 'check_multisite_signup' ] );
        // WooCommerce My Account registration. Checkout account creation has
        // its own form and is not checked here.
        add_action( 'woocommerce_register_form', [ __CLASS__, 'render_fields' ] );
        add_filter( 'woocommerce_process_registration_errors', [ __CLASS__, 'check_woocommerce_registration' ], 10, 4 );
    }

    /**
     * Decide whether WordPress emails the admin about a new user: never with
     * the Advanced switch on; otherwise not for a suspicious username when
     * the default quieting is on.
     *
     * @param bool          $send
     * @param WP_User|mixed $user
     */
    public static function filter_admin_notification( $send, $user = null ): bool {
        if ( ! $send || self::admin_email_off() ) {
            return false;
        }
        if ( self::quiet_suspicious_email() && is_object( $user ) && isset( $user->user_login ) && is_string( $user->user_login )
            && self::username_is_message( $user->user_login, self::RULE_STANDARD ) ) {
            return false;
        }
        return true;
    }

    // ----------------------------------------------------------------
    // Form fields
    // ----------------------------------------------------------------

    /** Render the honeypot and the signed, timed token into a signup form. */
    public static function render_fields(): void {
        echo '<div style="position:absolute;left:-9999px;top:-9999px;" aria-hidden="true">';
        echo '<label for="' . esc_attr( self::HONEYPOT_FIELD ) . '">Leave this empty</label>';
        echo '<input type="text" name="' . esc_attr( self::HONEYPOT_FIELD ) . '" id="' . esc_attr( self::HONEYPOT_FIELD ) . '" tabindex="-1" autocomplete="off" value="">';
        echo '</div>';
        echo '<input type="hidden" name="' . esc_attr( self::TOKEN_FIELD ) . '" value="' . esc_attr( self::issue_token() ) . '">';
    }

    /** A token naming when the form was rendered, signed with this site's salt. */
    public static function issue_token( ?int $now = null ): string {
        $issued = $now ?? time();
        return $issued . '.' . self::sign( $issued );
    }

    private static function sign( int $issued ): string {
        return substr( hash_hmac( 'sha256', 'witen-signup|' . $issued, wp_salt( 'nonce' ) ), 0, 32 );
    }

    /** How many days a rendered signup form stays valid: 1, 7 (default) or 30. */
    public static function form_max_age_days(): int {
        $days = (int) get_option( self::OPTION_FORM_MAX_AGE_DAYS, self::DEFAULT_FORM_MAX_AGE_DAYS );
        return in_array( $days, self::FORM_MAX_AGE_DAYS, true ) ? $days : self::DEFAULT_FORM_MAX_AGE_DAYS;
    }

    /**
     * Judge a submitted token: 'valid' (genuine, rendered between 3 seconds
     * and the maximum age ago), 'expired' (genuine but older: a cached or
     * long-open page) or 'bad' (missing, forged, from the future, or
     * submitted faster than a person can fill the form).
     */
    public static function token_state( string $token, ?int $now = null ): string {
        if ( preg_match( '/^([0-9]{1,12})\.([0-9a-f]{32})$/', $token, $parts ) !== 1 ) {
            return 'bad';
        }
        $issued  = (int) $parts[1];
        $elapsed = ( $now ?? time() ) - $issued;
        if ( ! hash_equals( self::sign( $issued ), $parts[2] ) || $elapsed < self::MIN_FORM_SECONDS ) {
            return 'bad';
        }
        return $elapsed > self::form_max_age_days() * DAY_IN_SECONDS ? 'expired' : 'valid';
    }

    /** Whether a submitted token is genuine and within the site's age window. */
    public static function valid_token( string $token, ?int $now = null ): bool {
        return self::token_state( $token, $now ) === 'valid';
    }

    /** The submitted form token, or '' when none was sent. */
    private static function posted_token(): string {
        // phpcs:ignore WordPress.Security.NonceVerification.Missing -- read only to judge the submission.
        return isset( $_POST[ self::TOKEN_FIELD ] ) && is_string( $_POST[ self::TOKEN_FIELD ] ) ? sanitize_text_field( wp_unslash( $_POST[ self::TOKEN_FIELD ] ) ) : '';
    }

    /**
     * Judge a submission: the spam reasons that refuse, count toward the
     * lockout and are reported; whether the username only breaks the site's
     * chosen style (refused with guidance, never counted or reported: a
     * person picking "John Smith" is not a bot); and whether the form is
     * merely out of date (refused with a reload message, never counted).
     *
     * @return array{reasons: list<string>, style: bool, expired: bool}
     */
    public static function judge( string $raw_username, bool $form_checks ): array {
        $reasons = self::reasons( $raw_username, $form_checks );
        $style   = $reasons === [] && self::username_is_message( $raw_username );
        $expired = $reasons === [] && ! $style && $form_checks && self::token_state( self::posted_token() ) === 'expired';
        return [ 'reasons' => $reasons, 'style' => $style, 'expired' => $expired ];
    }

    /**
     * Add the visitor-facing error for a judged submission, refusing spam.
     *
     * @param array{reasons: list<string>, style: bool, expired: bool} $judgement
     * @param callable(string, string): void                           $add
     */
    private static function respond( array $judgement, string $form, callable $add ): void {
        if ( $judgement['reasons'] !== [] ) {
            self::refuse( $judgement['reasons'], $form );
            $add( 'witen_signup_spam', self::message( $judgement['reasons'] ) );
        } elseif ( $judgement['style'] ) {
            $add( 'witen_signup_username', self::message( [ 'username_message' ] ) );
        } elseif ( $judgement['expired'] ) {
            $add( 'witen_signup_expired', self::expired_message() );
        }
    }

    // ----------------------------------------------------------------
    // Checks
    // ----------------------------------------------------------------

    /**
     * Whether a raw username, as typed and before WordPress sanitizes it, is a
     * message rather than a username at the given strictness. WordPress
     * strips ":" and "/" when sanitizing, so a URL would survive as text.
     *
     * - relaxed: refuses links, four or more words, and over 60 characters;
     *   "John Smith" is allowed.
     * - standard: letters (any script), digits and . _ - @ + only, up to 60,
     *   and no links.
     * - strict: ASCII letters, digits and . _ - only, 3 to 30 characters.
     */
    public static function username_is_message( string $raw, ?string $rule = null ): bool {
        $rule = $rule ?? self::username_rule();
        $raw  = trim( $raw );
        if ( $raw === '' ) {
            return false;
        }
        if ( ! mb_check_encoding( $raw, 'UTF-8' ) || preg_match( '/[\p{C}]/u', $raw ) === 1 || self::contains_link( $raw ) ) {
            return true;
        }
        if ( $rule === self::RULE_STRICT ) {
            return preg_match( '/^[A-Za-z0-9._\-]{3,30}$/', $raw ) !== 1;
        }
        if ( mb_strlen( $raw, 'UTF-8' ) > self::USERNAME_MAX ) {
            return true;
        }
        if ( $rule === self::RULE_RELAXED ) {
            return count( preg_split( '/\s+/u', $raw ) ?: [] ) >= 4;
        }
        return preg_match( '/^[\p{L}\p{M}\p{N}._@+\-]+$/u', $raw ) !== 1;
    }

    /** Whether text carries a link: a scheme, www., a t.me handle, or a domain with a path. */
    private static function contains_link( string $text ): bool {
        return preg_match( '~(?:^|[^\p{L}\p{N}])(?:www\.|https?\b|t\.me\b)|://|\.[a-z]{2,24}/~iu', $text ) === 1;
    }

    /**
     * Every check that fails for this submission, in CHECKS order. Form fields
     * are checked only where Witen rendered them ($form_checks), so a theme or
     * plugin registration form without them is judged on the rest.
     *
     * @return list<string>
     */
    public static function reasons( string $raw_username, bool $form_checks ): array {
        // The public signup forms carry no user session to verify a nonce
        // against; these fields are read only to refuse the submission.
        // phpcs:disable WordPress.Security.NonceVerification.Missing
        $honeypot = isset( $_POST[ self::HONEYPOT_FIELD ] ) && is_string( $_POST[ self::HONEYPOT_FIELD ] ) ? trim( sanitize_text_field( wp_unslash( $_POST[ self::HONEYPOT_FIELD ] ) ) ) : '';
        // phpcs:enable WordPress.Security.NonceVerification.Missing
        $failed = [
            'honeypot'         => $form_checks && $honeypot !== '',
            // Only a username that is a message at any strictness (a link,
            // four or more words, over 60 characters, hidden characters) is
            // spam evidence; breaking a stricter site rule is a style mistake.
            'username_message' => self::username_is_message( $raw_username, self::RULE_RELAXED ),
            'form_token'       => $form_checks && self::token_state( self::posted_token() ) === 'bad',
            'shared_list'      => (bool) self::core()?->is_shared_signup_spammer(),
        ];
        return array_keys( array_filter( $failed ) );
    }

    /**
     * What the person filling the form is told.
     *
     * @param list<string> $reasons
     */
    public static function message( array $reasons ): string {
        if ( in_array( 'username_message', $reasons, true ) ) {
            switch ( self::username_rule() ) {
                case self::RULE_STRICT:
                    return __( 'Usernames can use English letters, numbers, and . _ - only, 3 to 30 characters.', 'witen-blocker' );
                case self::RULE_RELAXED:
                    return __( 'Usernames cannot contain links or be longer than three words or 60 characters.', 'witen-blocker' );
                default:
                    return __( 'Usernames can use letters, numbers, and . _ - @ only, with no spaces or links, up to 60 characters.', 'witen-blocker' );
            }
        }
        return __( 'Your signup could not be completed. Please reload the page and try again.', 'witen-blocker' );
    }

    /** What a visitor with an out-of-date (cached or long-open) signup page is told. */
    public static function expired_message(): string {
        return __( 'This page is out of date. Please reload it and try again.', 'witen-blocker' );
    }

    // ----------------------------------------------------------------
    // Form handlers
    // ----------------------------------------------------------------

    /**
     * WordPress registration screen. Form checks apply only on wp-login.php,
     * whose form always renders them; other callers of register_new_user()
     * are judged on the username and the shared list.
     *
     * @param WP_Error $errors
     * @param string   $sanitized_user_login
     * @param string   $user_email
     * @return WP_Error
     */
    public static function check_core_registration( $errors, $sanitized_user_login = '', $user_email = '' ) {
        if ( ! is_wp_error( $errors ) || self::staff_request() ) {
            return $errors;
        }
        // phpcs:ignore WordPress.Security.NonceVerification.Missing,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- the raw value is only inspected, never stored or output.
        $raw = isset( $_POST['user_login'] ) && is_string( $_POST['user_login'] ) ? (string) wp_unslash( $_POST['user_login'] ) : (string) $sanitized_user_login;
        $judgement = self::judge( $raw, ( $GLOBALS['pagenow'] ?? '' ) === 'wp-login.php' );
        self::respond( $judgement, 'core', static function ( string $code, string $message ) use ( $errors ): void {
            $errors->add( $code, $message );
        } );
        return $errors;
    }

    /**
     * Multisite signup. Only the first stage of wp-signup.php renders the
     * fields; later stages and network admins creating users are not checked.
     *
     * @param array<string,mixed> $result
     * @return array<string,mixed>
     */
    public static function check_multisite_signup( $result ) {
        if ( ! is_array( $result ) || ! ( ( $result['errors'] ?? null ) instanceof WP_Error ) || self::staff_request() ) {
            return $result;
        }
        // phpcs:ignore WordPress.Security.NonceVerification.Missing -- read only to tell the signup stage apart.
        $stage = isset( $_POST['stage'] ) && is_string( $_POST['stage'] ) ? sanitize_key( wp_unslash( $_POST['stage'] ) ) : '';
        if ( $stage !== 'validate-user-signup' ) {
            return $result;
        }
        $raw = (string) ( $result['orig_username'] ?? $result['user_name'] ?? '' );
        $judgement = self::judge( $raw, true );
        $errors    = $result['errors'];
        self::respond( $judgement, 'multisite', static function ( string $code, string $message ) use ( $errors ): void {
            $errors->add( 'user_name', $message );
        } );
        return $result;
    }

    /**
     * WooCommerce My Account registration. With "generate username" on, the
     * username is empty here and WooCommerce derives one from the email.
     *
     * @param WP_Error $validation_error
     * @param string   $username
     * @param string   $password
     * @param string   $email
     * @return WP_Error
     */
    public static function check_woocommerce_registration( $validation_error, $username = '', $password = '', $email = '' ) {
        if ( ! is_wp_error( $validation_error ) || self::staff_request() ) {
            return $validation_error;
        }
        // phpcs:ignore WordPress.Security.NonceVerification.Missing,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- WooCommerce verified its nonce; the raw value is only inspected.
        $raw = isset( $_POST['username'] ) && is_string( $_POST['username'] ) ? (string) wp_unslash( $_POST['username'] ) : (string) $username;
        $judgement = self::judge( $raw, true );
        self::respond( $judgement, 'woocommerce', static function ( string $code, string $message ) use ( $validation_error ): void {
            $validation_error->add( $code, $message );
        } );
        return $validation_error;
    }

    /** Administrators adding users from the dashboard are never checked. */
    private static function staff_request(): bool {
        return is_admin() && ! wp_doing_ajax() && current_user_can( 'create_users' );
    }

    // ----------------------------------------------------------------
    // Reporting
    // ----------------------------------------------------------------

    /**
     * Refuse a signup: count it toward the address's lockout, report it to
     * Witen as http_registration_spam carrying only which checks failed
     * (never the username, email or form content), and record it locally.
     *
     * @param list<string> $reasons
     */
    private static function refuse( array $reasons, string $form ): void {
        $core = self::core();
        if ( $core !== null ) {
            $enforcement = $core->signup_strike();
            $attributes  = [ 'schema' => 'witen.registration-spam/v1', 'decision' => 'spam' ];
            foreach ( self::CHECKS as $check ) {
                $attributes[ $check ] = in_array( $check, $reasons, true ) ? 'true' : 'false';
            }
            $core->buffer_event( [
                'source'              => 'wordpress-plugin',
                'category'            => Witen_Event_Categories::HTTP_REGISTRATION_SPAM,
                'ip'                  => $core->get_client_ip(),
                'user_agent'          => isset( $_SERVER['HTTP_USER_AGENT'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) ) : '',
                'request_uri'         => self::request_path(),
                'classifier_hits'     => [ [
                    'classifier' => 'wordpress_registration_spam',
                    'confidence' => 1.0,
                    'attributes' => $attributes,
                ] ],
                'enforcement_request' => $enforcement,
            ] );
        }
        self::increment_stats();
        if ( class_exists( 'Witen_Audit_Log' ) ) {
            Witen_Audit_Log::log( 'signup_spam_blocked', 'Spam signup refused: ' . implode( ', ', $reasons ), [
                'severity' => 'info',
                'reasons'  => $reasons,
                'form'     => $form,
                'ip'       => $core !== null ? $core->get_client_ip() : '',
            ] );
        }
    }

    /** The request path without its query, which could carry form values. */
    private static function request_path(): string {
        $uri  = isset( $_SERVER['REQUEST_URI'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '/';
        $path = wp_parse_url( $uri, PHP_URL_PATH );
        return is_string( $path ) && $path !== '' ? $path : '/';
    }

    private static function increment_stats(): void {
        update_option( self::OPTION_BLOCKED, self::get_total_blocked() + 1, false );
        $by_date = get_option( self::OPTION_BY_DATE, [] );
        $by_date = is_array( $by_date ) ? $by_date : [];
        $today   = gmdate( 'Y-m-d' );
        $by_date[ $today ] = (int) ( $by_date[ $today ] ?? 0 ) + 1;
        // Keep a month of daily counts.
        ksort( $by_date );
        $by_date = array_slice( $by_date, -31, null, true );
        update_option( self::OPTION_BY_DATE, $by_date, false );
    }

    public static function get_total_blocked(): int {
        return (int) get_option( self::OPTION_BLOCKED, 0 );
    }

    /** @return array<string,int> */
    public static function get_blocks_by_date(): array {
        $data = get_option( self::OPTION_BY_DATE, [] );
        return is_array( $data ) ? array_map( 'intval', $data ) : [];
    }

    /** @return Witen_Core|null */
    private static function core() {
        return class_exists( 'Witen_Core' ) ? Witen_Core::get_instance() : null;
    }
}
