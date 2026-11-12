<?php
/**
 * Witen Two-Factor Authentication — TOTP (RFC 6238) implementation.
 *
 * Adds time-based one-time password verification to the WordPress login flow.
 * Users enable 2FA from their profile page. Administrators can reset 2FA
 * for any user.
 *
 * Uses PHP's hash_hmac() for TOTP and a bundled local QR encoder for setup.
 *
 * @package Witen
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

class Witen_Two_Factor {

    const META_SECRET        = 'witen_2fa_secret';
    const META_ENABLED       = 'witen_2fa_enabled';
    const META_BACKUP_CODES  = 'witen_2fa_backup_codes';
    const META_LAST_COUNTER  = 'witen_2fa_last_counter';
    const META_SECRET_V2     = 'witen_2fa_secret_enc'; // encrypted secret
    const META_FAIL_COUNT    = 'witen_2fa_failures';   // failed attempt count
    const META_FAIL_LOCKOUT  = 'witen_2fa_lockout';    // lockout expiry timestamp

    const META_REVEAL_PENDING = 'witen_2fa_reveal_pending'; // show secret once after enabling
    const META_REVEAL_GRANTED = 'witen_2fa_reveal_granted'; // one-time reveal after re-auth
    const META_REVEAL_ERROR   = 'witen_2fa_reveal_error';    // last reveal error message
    const REVEAL_NONCE_ACTION = 'witen_2fa_reveal';
	const META_SETUP = 'witen_2fa_setup';
	const META_BACKUP_REVEAL = 'witen_2fa_backup_reveal';
	const SETUP_TTL = 900;
	private const PROFILE_ACTIONS = [ 'enable', 'confirm', 'cancel', 'disable', 'reset', 'reveal_submit', 'regenerate' ];

    const MAX_2FA_FAILURES   = 5;     // max failures before lockout

    const LOCKOUT_BASE_SEC   = 60;    // base lockout (1 min), doubles each time

    const TOTP_TIME_STEP     = 30;
    const TOTP_DIGITS        = 6;
    const TOTP_ALGO          = 'sha1';
    const TOTP_SECRET_BYTES  = 20;
    const BACKUP_CODE_COUNT  = 8;

    /**
     * Register hooks.
     */
    public static function register(): void {
        add_action( 'login_form', [ __CLASS__, 'add_totp_field' ] );
        add_filter( 'authenticate', [ __CLASS__, 'check_totp_on_login' ], 50, 3 );
        add_action( 'show_user_profile', [ __CLASS__, 'render_profile_fields' ] );
        add_action( 'edit_user_profile', [ __CLASS__, 'render_profile_fields' ] );
        add_action( 'personal_options_update', [ __CLASS__, 'save_profile_fields' ] );
        add_action( 'edit_user_profile_update', [ __CLASS__, 'save_profile_fields' ] );
        add_action( 'send_headers', [ __CLASS__, 'send_no_store_on_profile' ] );
		add_action( 'admin_init', [ __CLASS__, 'send_no_store_on_profile' ] );
		add_action( 'admin_enqueue_scripts', [ __CLASS__, 'enqueue_profile_assets' ] );
		add_filter( 'wp_redirect', [ __CLASS__, 'profile_redirect' ] );
        add_action( 'admin_notices', [ __CLASS__, 'render_unreadable_notice' ] );
    }

    // ----------------------------------------------------------------
    // TOTP algorithm (RFC 6238)
    // ----------------------------------------------------------------

    /**
     * Generate a cryptographically secure random TOTP secret.
     *
     * @return string Base32-encoded secret.
     */
    public static function generate_secret(): string {
        $bytes = random_bytes( self::TOTP_SECRET_BYTES );
        return self::base32_encode( $bytes );
    }

    /**
     * Get the current TOTP counter value.
     *
     * @return int
     */
    public static function get_counter(): int {
        return (int) floor( time() / self::TOTP_TIME_STEP );
    }

    /**
     * Compute the TOTP code for a given secret and counter.
     *
     * @param string $secret  Base32-encoded secret.
     * @param int    $counter Time-based counter.
     * @return string 6-digit code.
     */
    public static function compute_totp( string $secret, int $counter ): string {
        $key = self::base32_decode( $secret );
        if ( $key === '' ) {
            return '';
        }

        $time_bytes = pack( 'J', $counter );
        $hmac = hash_hmac( self::TOTP_ALGO, $time_bytes, $key, true );

        $offset = ord( $hmac[ strlen( $hmac ) - 1 ] ) & 0x0f;
        $binary = (
            ( ( ord( $hmac[ $offset ] ) & 0x7f ) << 24 ) |
            ( ( ord( $hmac[ $offset + 1 ] ) & 0xff ) << 16 ) |
            ( ( ord( $hmac[ $offset + 2 ] ) & 0xff ) << 8 ) |
            ( ord( $hmac[ $offset + 3 ] ) & 0xff )
        );

        $code = $binary % ( 10 ** self::TOTP_DIGITS );
        return str_pad( (string) $code, self::TOTP_DIGITS, '0', STR_PAD_LEFT );
    }

    /**
     * Verify a TOTP code against the current and adjacent time windows.
     *
     * Accepts a 1-step drift (previous, current, next window) to
     * tolerate reasonable clock skew.
     *
     * @param string $secret Base32-encoded secret.
     * @param string $code   6-digit code to verify.
     * @return int|false The matched counter value, or false if no match.
     *                   Returns the specific counter that matched
     *                   so callers can store it for replay protection.
     */
    public static function verify_totp( string $secret, string $code ): int|false {
        if ( strlen( $code ) !== self::TOTP_DIGITS || ! ctype_digit( $code ) ) {
            return false;
        }

        $counter = self::get_counter();

        for ( $offset = -1; $offset <= 1; $offset++ ) {
            $test_counter = $counter + $offset;
            if ( hash_equals( self::compute_totp( $secret, $test_counter ), $code ) ) {
                return $test_counter;
            }
        }

        return false;
    }

    /**
     * Build the otpauth:// URI for QR code generation.
     *
     * @param string $account_label Account name (typically email).
     * @param string $secret        Base32-encoded secret.
     * @param string $issuer        Issuer label.
     * @return string
     */
    public static function get_otpauth_uri( string $account_label, string $secret, string $issuer = '' ): string {
        if ( $issuer === '' ) {
            $issuer = wp_parse_url( home_url(), PHP_URL_HOST ) ?: 'WordPress';
        }

        $params = [
            'secret'    => $secret,
            'issuer'    => $issuer,
            'algorithm' => 'SHA1',
            'digits'    => self::TOTP_DIGITS,
            'period'    => self::TOTP_TIME_STEP,
        ];

        $label = rawurlencode( $issuer . ':' . $account_label );

        return 'otpauth://totp/' . $label . '?' . http_build_query( $params, '', '&', PHP_QUERY_RFC3986 );
    }

    // ----------------------------------------------------------------
    // User secret management
    // ----------------------------------------------------------------

    /**
     * Derive the encryption key from wp-config.php constants.
     *
     * Uses AUTH_KEY (or LOGGED_IN_KEY as fallback) as the master key.
     * Returns null if no key is available (encryption disabled).
     *
     * @return string|null
     */
    private static function get_encryption_key(): ?string {
        if ( defined( 'AUTH_KEY' ) && AUTH_KEY !== '' && AUTH_KEY !== 'put your unique phrase here' ) {
            return AUTH_KEY;
        }
        if ( defined( 'LOGGED_IN_KEY' ) && LOGGED_IN_KEY !== '' && LOGGED_IN_KEY !== 'put your unique phrase here' ) {
            return LOGGED_IN_KEY;
        }
        return null;
    }

    /**
     * Encrypt a TOTP secret using AES-256-GCM.
     *
     * Returns a base64-encoded blob: [nonce(12 bytes)][ciphertext+tag].
     * If openssl is unavailable or no key is configured, falls back to
     * plaintext storage (logged as a warning).
     *
     * @param string $plaintext The base32-encoded TOTP secret.
     * @return string The encrypted blob (base64) or plaintext fallback.
     */
    private static function encrypt_secret( string $plaintext ): string {
        $key = self::get_encryption_key();
        if ( $key === null || ! function_exists( 'openssl_encrypt' ) ) {
            return $plaintext;
        }

        $key_material = hash( 'sha256', $key, true ); // 32 bytes for AES-256
        $nonce = random_bytes( 12 ); // 96-bit nonce for GCM

        $ciphertext = openssl_encrypt(
            $plaintext,
            'aes-256-gcm',
            $key_material,
            OPENSSL_RAW_DATA,
            $nonce,
            $tag
        );

        if ( $ciphertext === false ) {
            return $plaintext; // fallback to plaintext on failure
        }

        // Pack: nonce(12) + tag(16) + ciphertext
        return base64_encode( $nonce . $tag . $ciphertext );
    }

    /**
     * Decrypt a TOTP secret.
     *
     * Handles both encrypted blobs (base64-encoded) and legacy plaintext
     * secrets (backward compatibility).
     *
     * The key is derived from AUTH_KEY, so changing AUTH_KEY in wp-config.php makes every
     * stored secret unreadable. Recovery codes do not depend on it and keep working.
     *
     * @param string $data The stored value (encrypted blob or plaintext).
     * @return string The decrypted/base32 secret, or empty string on failure.
     */
    private static function decrypt_secret( string $data ): string {
        if ( $data === '' ) {
            return '';
        }

        // Try to decode as encrypted blob.
        $decoded = base64_decode( $data, true );
        if ( $decoded === false || strlen( $decoded ) < 29 ) {
            // Not a valid encrypted blob — treat as legacy plaintext.
            return $data;
        }

        // A secret stored before encryption was available is base32 text, which is also
        // valid base64. It is the secret itself, never a blob to decrypt.
        if ( preg_match( '/\A[A-Z2-7]+\z/', $data ) ) {
            return $data;
        }

        $key = self::get_encryption_key();
        if ( $key === null || ! function_exists( 'openssl_decrypt' ) ) {
            // An encrypted blob that cannot be decrypted is not a secret. Returning it
            // would hand the ciphertext to callers as if it were one.
            return '';
        }

        $key_material = hash( 'sha256', $key, true );
        $nonce = substr( $decoded, 0, 12 );
        $tag = substr( $decoded, 12, 16 );
        $ciphertext = substr( $decoded, 28 );

        $plaintext = openssl_decrypt(
            $ciphertext,
            'aes-256-gcm',
            $key_material,
            OPENSSL_RAW_DATA,
            $nonce,
            $tag
        );

        if ( $plaintext === false ) {
            // The key changed (AUTH_KEY was rotated in wp-config.php) or the blob is damaged.
            // There is no secret to return; see secret_is_unreadable().
            return '';
        }

        return $plaintext;
    }

    /**
     * Set the TOTP secret for a user and enable 2FA.
     *
     * Secrets are encrypted at rest using AES-256-GCM keyed by
     * AUTH_KEY. Falls back to plaintext if encryption is unavailable.
     * Also migrates legacy plaintext secrets to encrypted form on access.
     *
     * @param int    $user_id
     * @param string $secret
     */
    public static function set_user_secret( int $user_id, string $secret ): void {
        $encrypted = self::encrypt_secret( $secret );
        update_user_meta( $user_id, self::META_SECRET_V2, $encrypted );
        update_user_meta( $user_id, self::META_ENABLED, true );
        // Clear legacy plaintext secret if it exists.
        delete_user_meta( $user_id, self::META_SECRET );
    }

    /**
     * Get the TOTP secret for a user.
     *
     * Decrypts the stored secret. Also migrates legacy plaintext
     * secrets to encrypted form on first access.
     *
     * @param int $user_id
     * @return string Empty string if not set.
     */
    public static function get_user_secret( int $user_id ): string {
        // Try encrypted storage first.
        $encrypted = get_user_meta( $user_id, self::META_SECRET_V2, true );
        if ( is_string( $encrypted ) && $encrypted !== '' ) {
            return self::decrypt_secret( $encrypted );
        }

        // Fall back to legacy plaintext storage and migrate.
        $legacy = get_user_meta( $user_id, self::META_SECRET, true );
        if ( is_string( $legacy ) && $legacy !== '' ) {
            // Migrate to encrypted storage.
            self::set_user_secret( $user_id, $legacy );
            return $legacy;
        }

        return '';
    }

    /**
     * Check whether 2FA is enabled for a user.
     *
     * @param int $user_id
     * @return bool
     */
    public static function is_enabled( int $user_id ): bool {
        return (bool) get_user_meta( $user_id, self::META_ENABLED, true );
    }

    /** Accounts whose authenticator secret could not be read at sign-in, for the administrators' notice. */
    const UNREADABLE_OPTION = 'witen_2fa_unreadable';
    const UNREADABLE_MAX    = 100;

    /**
     * Whether this account has two-factor on but no authenticator secret Witen can read:
     * the site's keys changed since it was stored, or the stored value is damaged. No
     * authenticator code can match; a recovery code still signs the account in.
     */
    public static function secret_is_unreadable( int $user_id ): bool {
        if ( ! self::is_enabled( $user_id ) ) {
            return false;
        }
        $stored = get_user_meta( $user_id, self::META_SECRET_V2, true );
        if ( ! is_string( $stored ) || $stored === '' ) {
            $stored = get_user_meta( $user_id, self::META_SECRET, true );
        }
        if ( ! is_string( $stored ) || $stored === '' ) {
            return true;
        }
        return ! preg_match( '/\A[A-Z2-7]{16,}\z/', self::decrypt_secret( $stored ) );
    }

    /** @return list<int> */
    public static function unreadable_accounts(): array {
        $stored = get_option( self::UNREADABLE_OPTION, [] );
        $ids = [];
        foreach ( is_array( $stored ) ? $stored : [] as $id ) {
            if ( is_int( $id ) && $id > 0 && ! in_array( $id, $ids, true ) ) {
                $ids[] = $id;
            }
        }
        return array_slice( $ids, 0, self::UNREADABLE_MAX );
    }

    private static function note_unreadable( int $user_id ): void {
        $ids = self::unreadable_accounts();
        if ( in_array( $user_id, $ids, true ) || count( $ids ) >= self::UNREADABLE_MAX ) {
            return;
        }
        $ids[] = $user_id;
        update_option( self::UNREADABLE_OPTION, $ids, false );
    }

    private static function clear_unreadable( int $user_id ): void {
        $ids = self::unreadable_accounts();
        if ( ! in_array( $user_id, $ids, true ) ) {
            return;
        }
        $ids = array_values( array_diff( $ids, [ $user_id ] ) );
        if ( $ids === [] ) {
            delete_option( self::UNREADABLE_OPTION );
        } else {
            update_option( self::UNREADABLE_OPTION, $ids, false );
        }
    }

    /**
     * Tell administrators that authenticator codes stopped working for some accounts, and
     * what puts it right. Shown until each account is set up again, reset, or removed.
     */
    public static function render_unreadable_notice(): void {
        if ( ! current_user_can( 'manage_options' ) ) {
            return;
        }
        $ids = array_values( array_filter( self::unreadable_accounts(), [ __CLASS__, 'secret_is_unreadable' ] ) );
        if ( $ids === [] ) {
            return;
        }
        echo '<div class="notice notice-error"><p><strong>' . esc_html__( 'Witen: two-factor needs setting up again.', 'witen-blocker' ) . '</strong> '
            . esc_html( sprintf(
                /* translators: %d: number of user accounts. */
                _n(
                    'Authenticator codes no longer work for %d account, because this site\'s security keys in wp-config.php changed after two-factor was set up.',
                    'Authenticator codes no longer work for %d accounts, because this site\'s security keys in wp-config.php changed after two-factor was set up.',
                    count( $ids ),
                    'witen-blocker'
                ),
                count( $ids )
            ) )
            . ' ' . esc_html__( 'Each person can sign in with a recovery code, then turn two-factor off and set it up again on their profile. An administrator can also reset it for them from the Users screen.', 'witen-blocker' )
            . '</p></div>';
    }

    /**
     * Disable 2FA for a user and remove their secret and backup codes.
     *
     * @param int $user_id
     */
    public static function disable( int $user_id ): void {
        delete_user_meta( $user_id, self::META_SECRET );
        delete_user_meta( $user_id, self::META_SECRET_V2 );
        delete_user_meta( $user_id, self::META_ENABLED );
        delete_user_meta( $user_id, self::META_BACKUP_CODES );
        delete_user_meta( $user_id, self::META_LAST_COUNTER );
        delete_user_meta( $user_id, self::META_FAIL_COUNT );
        delete_user_meta( $user_id, self::META_FAIL_LOCKOUT );
        delete_user_meta( $user_id, self::META_REVEAL_PENDING );
        delete_user_meta( $user_id, self::META_REVEAL_GRANTED );
        delete_user_meta( $user_id, self::META_REVEAL_ERROR );
		delete_user_meta( $user_id, self::META_SETUP );
		delete_user_meta( $user_id, self::META_BACKUP_REVEAL );
		self::clear_totp_counter( $user_id );
        self::clear_unreadable( $user_id );
    }

    // ----------------------------------------------------------------
    // Secret reveal (shown once at setup, re-auth to view again)
    // ----------------------------------------------------------------

    /**
     * Mark the secret to be shown exactly once on the next profile
     * render. Used immediately after enabling 2FA at setup so the user sees
     * the QR/secret to scan, but it is never rendered on later visits.
     *
     * @param int $user_id
     */
    public static function mark_reveal_pending( int $user_id ): void {
        update_user_meta( $user_id, self::META_REVEAL_PENDING, self::session_grant() );
    }

    /**
     * Decide whether the plaintext secret + QR may be displayed on
     * this profile render. Consumes the one-time flags so the secret is not
     * shown again on a subsequent load without an explicit re-auth'd reveal.
     *
     * @param int $user_id
     * @return bool
     */
    public static function should_reveal_secret( int $user_id ): bool {
        foreach ( [ self::META_REVEAL_PENDING, self::META_REVEAL_GRANTED ] as $key ) {
			$grant = get_user_meta( $user_id, $key, true );
			if ( self::valid_session_grant( $grant ) && delete_user_meta( $user_id, $key, $grant ) ) { return true; }
		}
        return false;
    }

    /**
     * Process a "Reveal secret" request. Verifies the user's current
     * password (re-authentication) and, on success, grants a one-time reveal.
     *
     * @param int    $user_id
     * @param string $password Plaintext password for re-authentication.
     * @return bool|string True on success, or an error message string.
     */
    public static function process_reveal_request( int $user_id, string $password ) {
        $user = get_userdata( $user_id );
        if ( ! $user instanceof WP_User ) {
            return __( 'Invalid user.', 'witen-blocker' );
        }
        if ( $password === '' || ! wp_check_password( $password, $user->user_pass ) ) {
            return __( 'Incorrect password. Unable to reveal the secret.', 'witen-blocker' );
        }
        update_user_meta( $user_id, self::META_REVEAL_GRANTED, self::session_grant() );
        return true;
    }

    /**
     * Send `Cache-Control: no-store` on the profile / user-edit
     * screens so the briefly-displayed TOTP secret + QR are never cached by
     * the browser or an intermediary proxy.
     */
    public static function send_no_store_on_profile(): void {
        // phpcs:ignore WordPress.Security.NonceVerification.Recommended
        $pagenow = $GLOBALS['pagenow'] ?? '';
        if ( $pagenow !== 'profile.php' && $pagenow !== 'user-edit.php' ) {
            return;
        }
        if ( headers_sent() ) {
            return;
        }
        header( 'Cache-Control: no-store' );
    }

    // ----------------------------------------------------------------
    // Backup codes
    // ----------------------------------------------------------------

    /**
     * Generate backup recovery codes and store them as hashed values.
     *
     * @param int $user_id
     * @return list<string> Plaintext codes (returned once).
     */
    public static function generate_backup_codes( int $user_id ): array {
        $codes = self::new_backup_codes();

        $hashed = array_map( function ( $code ) {
            return wp_hash_password( $code );
        }, $codes );

        if ( ! update_user_meta( $user_id, self::META_BACKUP_CODES, $hashed ) ) { return []; }

        return $codes;
    }

    /**
     * Verify a backup code. If valid, the code is consumed (cannot be reused).
     *
     * @param int    $user_id
     * @param string $code
     * @return bool
     */
    public static function verify_backup_code( int $user_id, string $code ): bool {
        $hashed_codes = get_user_meta( $user_id, self::META_BACKUP_CODES, true );
        if ( ! is_array( $hashed_codes ) || empty( $hashed_codes ) ) {
            return false;
        }

        foreach ( $hashed_codes as $index => $hash ) {
            if ( wp_check_password( $code, $hash ) ) {
                $remaining = $hashed_codes;
                unset( $remaining[ $index ] );
                // Compare with the exact list verified above. A concurrent login
                // or database failure must not reuse a consumed recovery code.
                return (bool) update_user_meta( $user_id, self::META_BACKUP_CODES, array_values( $remaining ), $hashed_codes );
            }
        }

        return false;
    }

    /**
     * Get the remaining backup code count.
     *
     * @param int $user_id
     * @return int
     */
    public static function remaining_backup_codes( int $user_id ): int {
        $codes = get_user_meta( $user_id, self::META_BACKUP_CODES, true );
        return is_array( $codes ) ? count( $codes ) : 0;
    }

    /** Atomically advance one counter per user, including the first login. */
    private static function consume_totp_counter( int $user_id, int $counter ): bool {
        // User metadata is shared across a multisite network. Use the main
        // network's main site so concurrent subsite logins share one counter.
        $switched = false;
        if ( is_multisite() ) {
            switch_to_blog( get_main_site_id( get_main_network_id() ) );
            $switched = true;
        }
        try {
            $key = 'witen_2fa_counter_' . $user_id;
            // option_name has a unique index; usermeta does not. This makes
            // competing first logins atomic as well as later updates.
            if ( add_option( $key, (string) $counter, '', false ) ) { return true; }
            $previous = get_option( $key, '' );
            if ( ! is_scalar( $previous ) || ! ctype_digit( (string) $previous ) || (int) $previous >= $counter ) { return false; }
            global $wpdb;
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- atomic replay protection; invalidate the option cache below.
            $updated = $wpdb->query( $wpdb->prepare(
                'UPDATE %i SET option_value = %s WHERE option_name = %s AND option_value = %s',
                $wpdb->options, (string) $counter, $key, (string) $previous
            ) );
            if ( function_exists( 'wp_cache_delete' ) ) { wp_cache_delete( $key, 'options' ); }
            return $updated === 1;
        } finally {
            if ( $switched ) { restore_current_blog(); }
        }
    }

    // ----------------------------------------------------------------
    // Login flow
    // ----------------------------------------------------------------

    /**
     * Add a TOTP input field to the WordPress login form.
     */
    public static function add_totp_field(): void {
        ?>
        <p>
            <label for="witen_totp_code">
                <?php esc_html_e( 'Two-Factor Authentication Code (if enabled)', 'witen-blocker' ); ?>
                <br>
                <input type="text" name="witen_totp_code" id="witen_totp_code"
                       class="input" value="" size="20" autocomplete="one-time-code"
                       inputmode="text" pattern="[0-9]{6}|[A-Fa-f0-9]{10}" maxlength="10" />
            </label>
        </p>
        <p class="description" style="margin-bottom: 16px;">
            <?php esc_html_e( 'If you enabled two-factor authentication, enter a six-digit authenticator code or a ten-character recovery code with your password. Otherwise leave this blank.', 'witen-blocker' ); ?>
        </p>
        <?php
    }

    /**
     * Check TOTP code after successful password authentication.
     *
     * Hooked to 'authenticate' at priority 50 (after wp_authenticate_username_password
     * at 20 and wp_authenticate_email_password at 30).
     *
     * @param WP_User|WP_Error|null $user
     * @param string                $username
     * @param string                $password
     * @return WP_User|WP_Error|null
     */
    public static function check_totp_on_login( $user, string $username, string $password ) {
        if ( ! $user instanceof WP_User ) {
            return $user;
        }

        if ( ! self::is_enabled( $user->ID ) ) {
            return $user;
        }

        // Check exponential backoff lockout.
        $lockout = (int) get_user_meta( $user->ID, self::META_FAIL_LOCKOUT, true );
        if ( $lockout > 0 && time() < $lockout ) {
            $remaining = $lockout - time();
            $mins = max( 1, (int) ceil( $remaining / 60 ) );
            return new WP_Error(
                'witen_2fa_locked',
                sprintf(
                    /* translators: %d: number of minutes until another two-factor attempt is allowed. */
                    _n(
                        'Too many 2FA failures. Please try again in %d minute.',
                        'Too many 2FA failures. Please try again in %d minutes.',
                        $mins,
                        'witen-blocker'
                    ),
                    $mins
                )
            );
        }

        // phpcs:ignore WordPress.Security.NonceVerification.Missing -- the core login form has no nonce
        $code = isset( $_POST['witen_totp_code'] ) && is_string( $_POST['witen_totp_code'] ) ? strtoupper( trim( sanitize_text_field( wp_unslash( $_POST['witen_totp_code'] ) ) ) ) : '';

        if ( $code === '' ) {
            return new WP_Error(
                'witen_2fa_required',
                __( 'Two-factor authentication is required for this account. Please enter your authenticator code.', 'witen-blocker' )
            );
        }

        $secret = self::get_user_secret( $user->ID );
        // Missing or damaged key material must not bypass enabled 2FA.
        // Recovery codes remain available below when a secret is unavailable.
        $matched_counter = self::verify_totp( $secret, $code );
        if ( $matched_counter !== false ) {
            // Replay protection (RFC 6238 §5.2) — store the matched
            // counter, not the current counter. This prevents replay of a
            // code from the +1 (future) drift window after the clock advances.
            $last_counter = (int) get_user_meta( $user->ID, self::META_LAST_COUNTER, true );
            if ( $matched_counter <= $last_counter || ! self::consume_totp_counter( $user->ID, $matched_counter ) ) {
                if ( class_exists( 'Witen_Audit_Log' ) ) {
                    Witen_Audit_Log::log(
                        '2fa_replay',
                        "2FA replay attempt for user: {$username}",
                        [ 'severity' => 'warning', 'username' => $username ]
                    );
                }
                self::report_security_event( 'http_wordpress_2fa_replay', $username );
                return new WP_Error(
                    'witen_2fa_replay',
                    __( 'That code has already been used. Please wait for a new code and try again.', 'witen-blocker' )
                );
            }
            update_user_meta( $user->ID, self::META_LAST_COUNTER, $matched_counter );

            // Reset failure counter on success.
            delete_user_meta( $user->ID, self::META_FAIL_COUNT );
            delete_user_meta( $user->ID, self::META_FAIL_LOCKOUT );

            if ( class_exists( 'Witen_Audit_Log' ) ) {
                Witen_Audit_Log::log(
                    '2fa_success',
                    "2FA TOTP verified for user: {$username}",
                    [ 'severity' => 'info', 'username' => $username ]
                );
            }
            return $user;
        }

        // Try backup code as fallback.
        if ( self::verify_backup_code( $user->ID, $code ) ) {
            // Reset failure counter on backup code success.
            delete_user_meta( $user->ID, self::META_FAIL_COUNT );
            delete_user_meta( $user->ID, self::META_FAIL_LOCKOUT );

            if ( class_exists( 'Witen_Audit_Log' ) ) {
                Witen_Audit_Log::log(
                    '2fa_backup_used',
                    "Backup code used for user: {$username}",
                    [ 'severity' => 'warning', 'username' => $username ]
                );
            }
            return $user;
        }

        if ( class_exists( 'Witen_Audit_Log' ) ) {
            Witen_Audit_Log::log(
                '2fa_failed',
                "Invalid 2FA code for user: {$username}",
                [ 'severity' => 'warning', 'username' => $username ]
            );
        }

        // Increment failure count and apply exponential backoff.
        $fail_count = (int) get_user_meta( $user->ID, self::META_FAIL_COUNT, true ) + 1;
        update_user_meta( $user->ID, self::META_FAIL_COUNT, $fail_count );
        self::report_security_event(
            'http_wordpress_2fa_failed',
            $username,
            $fail_count >= self::MAX_2FA_FAILURES ? 'lockout' : 'invalid_code'
        );

        if ( $fail_count >= self::MAX_2FA_FAILURES ) {
            $lockout_mult = pow( 2, $fail_count - self::MAX_2FA_FAILURES );
            $lockout_sec = self::LOCKOUT_BASE_SEC * (int) $lockout_mult;
            $lockout_until = time() + $lockout_sec;
            update_user_meta( $user->ID, self::META_FAIL_LOCKOUT, $lockout_until );

            if ( class_exists( 'Witen_Audit_Log' ) ) {
                Witen_Audit_Log::log(
                    '2fa_lockout',
                    "2FA lockout triggered for user: {$username} (failures={$fail_count}, lockout={$lockout_sec}s)",
                    [ 'severity' => 'critical', 'username' => $username ]
                );
            }

            return new WP_Error(
                'witen_2fa_locked',
                sprintf(
                    /* translators: %d: number of seconds until another two-factor attempt is allowed. */
                    __( 'Too many 2FA failures. Account locked for %d seconds. Please try again later.', 'witen-blocker' ),
                    $lockout_sec
                )
            );
        }

        if ( self::secret_is_unreadable( $user->ID ) ) {
            // Say what will work. The generic message sends the owner back to an
            // authenticator app that can never produce a matching code.
            self::note_unreadable( $user->ID );
            return new WP_Error(
                'witen_2fa_unreadable',
                __( 'Authenticator codes no longer work for this account because this site\'s security keys changed. Sign in with one of your recovery codes, then set up two-factor again, or ask an administrator to reset it.', 'witen-blocker' )
            );
        }

        return new WP_Error(
            'witen_2fa_invalid',
            __( 'Invalid authentication code. Please try again.', 'witen-blocker' )
        );
    }

    // ----------------------------------------------------------------
    // User profile fields
    // ----------------------------------------------------------------

	/** @return array{session:string, expires:int} */
	private static function session_grant(): array {
		return [ 'session' => hash( 'sha256', wp_get_session_token() ), 'expires' => time() + self::SETUP_TTL ];
	}

	/** @param mixed $grant */
	private static function valid_session_grant( $grant ): bool {
		return is_array( $grant ) && is_string( $grant['session'] ?? null )
			&& is_int( $grant['expires'] ?? null ) && $grant['expires'] > time()
			&& hash_equals( $grant['session'], hash( 'sha256', wp_get_session_token() ) );
	}

	/** @return array{secret:string, codes:list<string>}|array{} */
	private static function pending_setup( int $user_id ): array {
		$setup = get_user_meta( $user_id, self::META_SETUP, true );
		if ( ! self::valid_session_grant( $setup ) || ! is_array( $setup )
			|| ! is_string( $setup['secret'] ?? null ) || ! is_string( $setup['codes'] ?? null ) ) { return []; }
		$secret = self::decrypt_secret( $setup['secret'] );
		$codes = json_decode( self::decrypt_secret( $setup['codes'] ), true );
		if ( ! preg_match( '/^[A-Z2-7]{32}$/D', $secret ) || ! is_array( $codes ) || count( $codes ) !== self::BACKUP_CODE_COUNT ) { return []; }
		foreach ( $codes as $code ) {
			if ( ! is_string( $code ) || ! preg_match( '/^[A-F0-9]{10}$/D', $code ) ) { return []; }
		}
		return [ 'secret' => $secret, 'codes' => array_values( $codes ) ];
	}

	/** @return list<string> */
	private static function new_backup_codes(): array {
		$codes = [];
		for ( $i = 0; $i < self::BACKUP_CODE_COUNT; $i++ ) { $codes[] = strtoupper( bin2hex( random_bytes( 5 ) ) ); }
		return $codes;
	}

	/** @param list<string> $codes */
	private static function grant_backup_reveal( int $user_id, array $codes ): void {
		update_user_meta( $user_id, self::META_BACKUP_REVEAL,
			self::session_grant() + [ 'codes' => self::encrypt_secret( (string) wp_json_encode( $codes ) ) ] );
	}

	/** @return list<string> */
	private static function take_backup_reveal( int $user_id ): array {
		$grant = get_user_meta( $user_id, self::META_BACKUP_REVEAL, true );
		if ( ! self::valid_session_grant( $grant ) || ! is_array( $grant ) || ! is_string( $grant['codes'] ?? null ) ) { return []; }
		if ( ! delete_user_meta( $user_id, self::META_BACKUP_REVEAL, $grant ) ) { return []; }
		$codes = json_decode( self::decrypt_secret( $grant['codes'] ), true );
		if ( ! is_array( $codes ) ) { return []; }
		return array_values( array_filter( $codes, static fn ( $code ): bool => is_string( $code ) && preg_match( '/^[A-F0-9]{10}$/D', $code ) === 1 ) );
	}

	private static function clear_totp_counter( int $user_id ): void {
		$switched = is_multisite();
		if ( $switched ) { switch_to_blog( get_main_site_id( get_main_network_id() ) ); }
		try { delete_option( 'witen_2fa_counter_' . $user_id ); }
		finally { if ( $switched ) { restore_current_blog(); } }
	}

	private static function profile_nonce_action( int $user_id ): string {
		return 'witen_2fa_profile_' . get_current_user_id() . '_' . $user_id;
	}

	private static function posted( string $key ): string {
		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- profile action nonce is verified before use.
		return isset( $_POST[ $key ] ) && is_string( $_POST[ $key ] ) ? sanitize_text_field( wp_unslash( $_POST[ $key ] ) ) : '';
	}

	/** Verify the acting user's password and their second factor, when enabled. */
	private static function reauthenticate(): bool {
		$user = get_userdata( get_current_user_id() );
		if ( ! $user instanceof WP_User ) { return false; }
		if ( (int) get_user_meta( $user->ID, self::META_FAIL_LOCKOUT, true ) > time() ) { return false; }
		// Passwords must retain their exact characters. Validate the string and hash below;
		// never persist, log, or render the submitted password. The profile nonce is checked by the caller.
		// phpcs:ignore WordPress.Security.NonceVerification.Missing,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Hash-verified below; preserve password bytes.
		$password = isset( $_POST['witen_2fa_password'] ) && is_string( $_POST['witen_2fa_password'] ) ? wp_unslash( $_POST['witen_2fa_password'] ) : '';
		if ( $password === '' || ! wp_check_password( $password, $user->user_pass, $user->ID ) ) {
			$failures = (int) get_user_meta( $user->ID, self::META_FAIL_COUNT, true ) + 1;
			update_user_meta( $user->ID, self::META_FAIL_COUNT, $failures );
			if ( $failures >= self::MAX_2FA_FAILURES ) {
				update_user_meta( $user->ID, self::META_FAIL_LOCKOUT, time() + self::LOCKOUT_BASE_SEC * ( 2 ** min( 10, $failures - self::MAX_2FA_FAILURES ) ) );
			}
			return false;
		}
		if ( self::is_enabled( $user->ID ) ) {
			$result = self::check_totp_on_login( $user, $user->user_login, $password );
			return $result instanceof WP_User;
		}
		delete_user_meta( $user->ID, self::META_FAIL_COUNT );
		return true;
	}

	/** @param string $hook */
	public static function enqueue_profile_assets( $hook ): void {
		if ( ! in_array( $hook, [ 'profile.php', 'user-edit.php' ], true ) ) { return; }
		wp_enqueue_script( 'witen-qrcode', plugins_url( 'assets/qrcodegen.js', dirname( __DIR__ ) . '/witen-blocker.php' ), [], Witen_Core::PLUGIN_VERSION, true );
		wp_enqueue_script( 'witen-two-factor', plugins_url( 'assets/two-factor.js', dirname( __DIR__ ) . '/witen-blocker.php' ), [ 'witen-qrcode' ], Witen_Core::PLUGIN_VERSION, true );
	}

	public static function profile_redirect( string $location ): string {
		$actions = array_filter( self::PROFILE_ACTIONS, static fn ( string $action ): bool => self::posted( 'witen_2fa_' . $action ) === '1' );
		if ( $actions !== [] && self::posted( 'witen_2fa_nonce' ) !== '' && wp_verify_nonce( self::posted( 'witen_2fa_nonce' ), self::profile_nonce_action( get_current_user_id() ) ) ) {
			$path = wp_parse_url( $location, PHP_URL_PATH );
			if ( is_string( $path ) && str_ends_with( $path, '/profile.php' ) ) { return explode( '#', $location )[0] . '#witen-2fa'; }
		}
		return $location;
	}

	/** @param list<string> $codes */
	private static function render_backup_codes( array $codes ): void {
		if ( $codes === [] ) { return; }
		echo '<h3>' . esc_html__( 'Save your recovery codes', 'witen-blocker' ) . '</h3>';
		echo '<p>' . esc_html__( 'Keep these codes somewhere safe. Each code can be used once in place of an authenticator code. They will not be shown again after setup.', 'witen-blocker' ) . '</p><ul class="witen-recovery-codes">';
		foreach ( $codes as $code ) { echo '<li><code>' . esc_html( $code ) . '</code></li>'; }
		echo '</ul>';
	}

	private static function render_secret( WP_User $user, string $secret ): void {
		$uri = self::get_otpauth_uri( $user->user_email, $secret, get_bloginfo( 'name' ) );
		echo '<div class="witen-2fa-qr" data-witen-otpauth="' . esc_attr( $uri ) . '"></div>';
		echo '<p><strong>' . esc_html__( 'Secret:', 'witen-blocker' ) . '</strong> <code style="word-break:break-all;">' . esc_html( $secret ) . '</code></p>';
		echo '<p>' . esc_html__( 'Scan the QR code, or enter this secret key in your authenticator app. Choose a time-based code with six digits and a 30-second interval.', 'witen-blocker' ) . '</p>';
	}

	private static function render_reauthentication( bool $needs_factor ): void {
		echo '<p><label>' . esc_html__( 'Current password', 'witen-blocker' ) . '<br><input type="password" name="witen_2fa_password" autocomplete="current-password"></label></p>';
		if ( $needs_factor ) {
			echo '<p><label>' . esc_html__( 'Authenticator or recovery code', 'witen-blocker' ) . '<br><input type="text" name="witen_totp_code" autocomplete="one-time-code" maxlength="10"></label></p>';
		}
	}

	/** @param WP_User $profile_user */
	public static function render_profile_fields( $profile_user ): void {
		if ( ! $profile_user instanceof WP_User || ! current_user_can( 'edit_user', $profile_user->ID ) ) { return; }
		$actor = get_current_user_id();
		$own_profile = $actor === $profile_user->ID;
		$enabled = self::is_enabled( $profile_user->ID );
		echo '<h2 id="witen-2fa">' . esc_html__( 'Witen — Two-Factor Authentication', 'witen-blocker' ) . '</h2><table class="form-table"><tr><th scope="row">' . esc_html__( 'Two-Factor Status', 'witen-blocker' ) . '</th><td>';
		wp_nonce_field( self::profile_nonce_action( $profile_user->ID ), 'witen_2fa_nonce' );
		$error = get_user_meta( $actor, self::META_REVEAL_ERROR, true );
		if ( is_string( $error ) && $error !== '' ) {
			delete_user_meta( $actor, self::META_REVEAL_ERROR );
			echo '<p role="alert">' . esc_html( $error ) . '</p>';
		}
		if ( ! $own_profile ) {
			echo '<p>' . esc_html( $enabled ? __( 'Enabled', 'witen-blocker' ) : __( 'Not set up', 'witen-blocker' ) ) . '</p>';
			if ( current_user_can( 'manage_options' ) && $enabled ) {
				echo '<p>' . esc_html__( 'To reset this user’s two-factor authentication, verify your own identity.', 'witen-blocker' ) . '</p>';
				self::render_reauthentication( self::is_enabled( $actor ) );
				echo '<button type="submit" name="witen_2fa_reset" value="1" class="button">' . esc_html__( 'Reset 2FA for this user', 'witen-blocker' ) . '</button>';
			}
		} elseif ( $enabled ) {
			echo '<p><strong>' . esc_html__( 'Enabled', 'witen-blocker' ) . '</strong></p>';
			if ( self::secret_is_unreadable( $actor ) ) {
				echo '<div class="notice notice-error inline"><p>' . esc_html__( 'Your authenticator codes no longer work, because this site\'s security keys changed after you set up two-factor. Use a recovery code below to turn two-factor off, then set it up again.', 'witen-blocker' ) . '</p></div>';
			}
			self::render_backup_codes( self::take_backup_reveal( $actor ) );
			if ( self::should_reveal_secret( $actor ) && ! self::secret_is_unreadable( $actor ) ) { self::render_secret( $profile_user, self::get_user_secret( $actor ) ); }
			echo '<p>' . esc_html__( 'Backup codes remaining:', 'witen-blocker' ) . ' <strong>' . (int) self::remaining_backup_codes( $actor ) . '</strong></p>';
			if ( self::remaining_backup_codes( $actor ) === 0 ) { echo '<p>' . esc_html__( 'No backup codes left. Generate a new set below.', 'witen-blocker' ) . '</p>'; }
			echo '<p>' . esc_html__( 'Enter your current password and an authenticator or recovery code to change two-factor authentication.', 'witen-blocker' ) . '</p>';
			self::render_reauthentication( true );
			echo '<button type="submit" name="witen_2fa_reveal_submit" value="1" class="button">' . esc_html__( 'Reveal secret', 'witen-blocker' ) . '</button> ';
			echo '<button type="submit" name="witen_2fa_regenerate" value="1" class="button">' . esc_html__( 'Generate new recovery codes', 'witen-blocker' ) . '</button> ';
			echo '<button type="submit" name="witen_2fa_disable" value="1" class="button">' . esc_html__( 'Disable two-factor authentication', 'witen-blocker' ) . '</button>';
		} else {
			$setup = self::pending_setup( $actor );
			if ( $setup !== [] ) {
				echo '<p><strong>' . esc_html__( 'Setup in progress — 2FA is not active yet', 'witen-blocker' ) . '</strong></p>';
				self::render_secret( $profile_user, $setup['secret'] );
				self::render_backup_codes( $setup['codes'] );
				echo '<p><label><input type="checkbox" name="witen_2fa_codes_saved" value="1"> ' . esc_html__( 'I have saved my recovery codes', 'witen-blocker' ) . '</label></p>';
				echo '<p><label>' . esc_html__( 'Enter a six-digit code from your authenticator app', 'witen-blocker' ) . '<br><input type="text" name="witen_totp_code" inputmode="numeric" autocomplete="one-time-code" maxlength="6"></label></p>';
				echo '<button type="submit" name="witen_2fa_confirm" value="1" class="button button-primary">' . esc_html__( 'Confirm and enable 2FA', 'witen-blocker' ) . '</button> ';
				echo '<button type="submit" name="witen_2fa_cancel" value="1" class="button">' . esc_html__( 'Cancel setup', 'witen-blocker' ) . '</button>';
			} else {
				echo '<p>' . esc_html__( 'Two-factor authentication is not set up. Verify your password to start setup.', 'witen-blocker' ) . '</p>';
				self::render_reauthentication( false );
				echo '<button type="submit" name="witen_2fa_enable" value="1" class="button button-primary">' . esc_html__( 'Start 2FA setup', 'witen-blocker' ) . '</button>';
			}
		}
		echo '</td></tr></table>';
	}

	/** Save only one explicit, nonce-scoped two-factor action per request. */
	public static function save_profile_fields( int $user_id ): void {
		if ( ! current_user_can( 'edit_user', $user_id ) ) { return; }
		$actor = get_current_user_id();
		$actions = array_values( array_filter( self::PROFILE_ACTIONS,
			static fn ( string $action ): bool => self::posted( 'witen_2fa_' . $action ) === '1' ) );
		if ( $actions === [] ) { return; }
		$error = __( 'Invalid two-factor request.', 'witen-blocker' );
		if ( count( $actions ) !== 1 || self::posted( 'witen_2fa_nonce' ) === '' || ! wp_verify_nonce( self::posted( 'witen_2fa_nonce' ), self::profile_nonce_action( $user_id ) ) ) {
			update_user_meta( $actor, self::META_REVEAL_ERROR, $error ); return;
		}
		$action = $actions[0];
		if ( $actor !== $user_id && ( $action !== 'reset' || ! current_user_can( 'manage_options' ) ) ) { return; }
		if ( $actor === $user_id && $action === 'reset' ) { return; }
		if ( $action === 'cancel' ) {
			if ( ! self::is_enabled( $user_id ) && self::pending_setup( $user_id ) !== [] ) { delete_user_meta( $user_id, self::META_SETUP ); }
			return;
		}
		if ( $action === 'confirm' ) {
			$setup = self::pending_setup( $user_id );
			$record = get_user_meta( $user_id, self::META_SETUP, true );
			$counter = $setup !== [] ? self::verify_totp( $setup['secret'], trim( self::posted( 'witen_totp_code' ) ) ) : false;
			if ( self::is_enabled( $user_id ) || $counter === false || self::posted( 'witen_2fa_codes_saved' ) !== '1' ) {
				update_user_meta( $actor, self::META_REVEAL_ERROR, __( 'Save your recovery codes and enter a valid authenticator code. If setup has expired, start it again.', 'witen-blocker' ) ); return;
			}
			// Consume this setup before activating so competing confirmation requests cannot both use it.
			if ( ! delete_user_meta( $user_id, self::META_SETUP, $record ) ) { return; }
			$hashes = array_map( 'wp_hash_password', $setup['codes'] );
			self::clear_totp_counter( $user_id );
			if ( ! update_user_meta( $user_id, self::META_SECRET_V2, self::encrypt_secret( $setup['secret'] ) )
				|| ! update_user_meta( $user_id, self::META_BACKUP_CODES, $hashes )
				|| ! self::consume_totp_counter( $user_id, $counter )
				|| ! update_user_meta( $user_id, self::META_LAST_COUNTER, $counter )
				|| ! update_user_meta( $user_id, self::META_ENABLED, true ) ) {
				self::disable( $user_id );
				update_user_meta( $user_id, self::META_SETUP, $record );
				update_user_meta( $actor, self::META_REVEAL_ERROR, __( 'Unable to save two-factor setup. Please try again.', 'witen-blocker' ) ); return;
			}
			delete_user_meta( $user_id, self::META_SECRET );
			delete_user_meta( $user_id, self::META_FAIL_COUNT );
			delete_user_meta( $user_id, self::META_FAIL_LOCKOUT );
			self::grant_backup_reveal( $user_id, $setup['codes'] );
		} else {
			if ( ! self::reauthenticate() ) {
				update_user_meta( $actor, self::META_REVEAL_ERROR, __( 'Verify your current password and, when 2FA is enabled, an unused authenticator or recovery code. Too many failures temporarily lock further attempts.', 'witen-blocker' ) ); return;
			}
			if ( $action === 'enable' ) {
				if ( self::is_enabled( $user_id ) ) { return; }
				$secret = self::generate_secret();
				$codes = self::new_backup_codes();
				$encoded = (string) wp_json_encode( $codes );
				$encrypted_secret = self::encrypt_secret( $secret );
				$encrypted_codes = self::encrypt_secret( $encoded );
				if ( $encrypted_secret === $secret || $encrypted_codes === $encoded ) {
					update_user_meta( $actor, self::META_REVEAL_ERROR, __( 'Secure setup storage is unavailable. Check your WordPress authentication keys and PHP encryption support.', 'witen-blocker' ) ); return;
				}
				if ( ! update_user_meta( $user_id, self::META_SETUP, self::session_grant() + [ 'secret' => $encrypted_secret, 'codes' => $encrypted_codes ] ) ) {
					update_user_meta( $actor, self::META_REVEAL_ERROR, __( 'Unable to start two-factor setup. Please try again.', 'witen-blocker' ) );
				}
				return;
			}
			if ( ! self::is_enabled( $user_id ) ) { return; }
			if ( $action === 'disable' || $action === 'reset' ) {
				self::disable( $user_id );
			} elseif ( $action === 'regenerate' ) {
				$codes = self::generate_backup_codes( $user_id );
				if ( $codes === [] ) { update_user_meta( $actor, self::META_REVEAL_ERROR, __( 'Unable to save recovery codes. Please try again.', 'witen-blocker' ) ); return; }
				self::grant_backup_reveal( $user_id, $codes );
			} elseif ( $action === 'reveal_submit' ) {
				update_user_meta( $user_id, self::META_REVEAL_GRANTED, self::session_grant() );
			}
		}
		if ( class_exists( 'Witen_Audit_Log' ) ) {
			Witen_Audit_Log::log( '2fa_' . $action, sprintf( 'Two-factor action %s completed for user ID %d', $action, $user_id ), [ 'user_id' => $user_id, 'severity' => 'info' ] );
		}
	}

    // ----------------------------------------------------------------
    // Base32 encoding
    // ----------------------------------------------------------------

    const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

    /**
     * Encode binary data to base32 (RFC 4648, no padding).
     *
     * @param string $data
     * @return string
     */
    public static function base32_encode( string $data ): string {
        if ( $data === '' ) {
            return '';
        }

        $result  = '';
        $buffer  = 0;
        $bits    = 0;

        for ( $i = 0; $i < strlen( $data ); $i++ ) {
            $buffer = ( $buffer << 8 ) | ord( $data[ $i ] );
            $bits  += 8;

            while ( $bits >= 5 ) {
                $bits   -= 5;
                $result .= self::BASE32_ALPHABET[ ( $buffer >> $bits ) & 0x1f ];
            }
        }

        if ( $bits > 0 ) {
            $result .= self::BASE32_ALPHABET[ ( $buffer << ( 5 - $bits ) ) & 0x1f ];
        }

        return $result;
    }

    /**
     * Decode a base32 string to binary.
     *
     * @param string $input
     * @return string
     */
    public static function base32_decode( string $input ): string {
        $input = strtoupper( trim( $input ) );
        if ( $input === '' ) {
            return '';
        }

        $result = '';
        $buffer = 0;
        $bits   = 0;

        for ( $i = 0; $i < strlen( $input ); $i++ ) {
            $pos = strpos( self::BASE32_ALPHABET, $input[ $i ] );
            if ( $pos === false ) {
                continue;
            }

            $buffer = ( $buffer << 5 ) | $pos;
            $bits  += 5;

            if ( $bits >= 8 ) {
                $bits   -= 8;
                $result .= chr( ( $buffer >> $bits ) & 0xff );
            }
        }

        return $result;
    }

    private static function report_security_event( string $category, string $username, string $reason = '' ): void {
        if ( ! class_exists( 'Witen_Core' ) ) {
            return;
        }
        $core = Witen_Core::get_instance();
        $event = [
            'source'      => 'wordpress',
            'category'    => $category,
            'ip'          => $core->get_client_ip(),
            'username'    => $username,
            'status_code' => 401,
            'outcome'     => \Witen\ReportedOutcome::denied( 'wordpress' ),
            'request_uri' => isset( $_SERVER['REQUEST_URI'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '/wp-login.php',
        ];
        if ( $reason !== '' ) {
            $event['block_reason'] = $reason;
        }
        $core->buffer_event( $event );
    }


}
