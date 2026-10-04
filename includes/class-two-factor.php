<?php
/**
 * Witen Two-Factor Authentication — TOTP (RFC 6238) implementation.
 *
 * Adds time-based one-time password verification to the WordPress login flow.
 * Users enable 2FA from their profile page. Administrators can reset 2FA
 * for any user.
 *
 * No external library dependency — uses PHP's hash_hmac() for TOTP computation.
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

    const MAX_2FA_FAILURES   = 5;     // max failures before lockout

    /** Request-local only: never reveal enrollment before password verification. */
    private static bool $show_login_challenge = false;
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

    /**
     * Generate a QR code as an inline SVG data URI.
     *
     * Uses a simple pure-PHP QR encoder — no external HTTP requests.
     * The secret never leaves the server.
     *
     * @param string $data The data to encode (typically an otpauth:// URI).
     * @param int    $size Pixel size of the output image.
     * @return string Inline SVG data URI.
     */
    private static function generate_qr_svg( string $data, int $size = 200 ): string {
        try {
            $matrix = self::qr_encode( $data );
        } catch ( \InvalidArgumentException $exception ) {
            // The secret remains available for manual entry. Never let a
            // long site name or email address break the profile screen.
            return '';
        }
        $module_count = count( $matrix );
        $module_size = $size / $module_count;
        $svg = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ' . $size . ' ' . $size . '" shape-rendering="crispEdges">';
        $svg .= '<rect width="' . $size . '" height="' . $size . '" fill="#fff"/>';
        for ( $row = 0; $row < $module_count; $row++ ) {
            for ( $col = 0; $col < $module_count; $col++ ) {
                if ( $matrix[ $row ][ $col ] ) {
                    $x = $col * $module_size;
                    $y = $row * $module_size;
                    $svg .= '<rect x="' . $x . '" y="' . $y . '" width="' . $module_size . '" height="' . $module_size . '" fill="#000"/>';
                }
            }
        }
        $svg .= '</svg>';
        return 'data:image/svg+xml;base64,' . base64_encode( $svg );
    }

    /**
     * Minimal QR code encoder (byte mode, version 2, error correction M).
     *
     * Based on the QR code specification (ISO/IEC 18004). Encodes arbitrary
     * byte data into a 25x25 module matrix using error correction level M.
     *
     * @param string $data
     * @return array<int, array<int, bool>>
     */
    private static function qr_encode( string $data ): array {
        // Version 2-M byte mode has 28 data codewords. The implementation
        // below reserves four mode bits and an eight-bit length field,
        // leaving at most 34 payload bytes before the terminator.
        if ( strlen( $data ) > 34 ) {
            throw new \InvalidArgumentException( 'QR payload exceeds version 2-M capacity' );
        }
        $bits = '';

        // Mode indicator: 0100 (byte mode)
        $bits .= '0100';

        // Character count indicator (8 bits for version 2)
        $len = strlen( $data );
        $bits .= str_pad( decbin( $len ), 8, '0', STR_PAD_LEFT );

        // Encode each byte as 8 bits
        for ( $i = 0; $i < $len; $i++ ) {
            $bits .= str_pad( decbin( ord( $data[ $i ] ) ), 8, '0', STR_PAD_LEFT );
        }

        // Terminator (at most 4 zero bits)
        $total_capacity = 288; // version 2, M
        $terminator = min( 4, $total_capacity - strlen( $bits ) );
        $bits .= str_repeat( '0', $terminator );

        // Pad to multiple of 8 with zero bits
        while ( strlen( $bits ) % 8 !== 0 ) {
            $bits .= '0';
        }

        // Pad bytes: 11101100 and 00010001 alternating
        $pad_bytes = [ '11101100', '00010001' ];
        $pi = 0;
        while ( strlen( $bits ) < $total_capacity ) {
            $bits .= $pad_bytes[ $pi % 2 ];
            $pi++;
        }

        // Convert bit string to byte array
        $bytes = [];
        for ( $i = 0; $i < strlen( $bits ); $i += 8 ) {
            $bytes[] = (int) bindec( substr( $bits, $i, 8 ) );
        }

        // Add error correction codewords (Reed-Solomon)
        $ec_codewords = self::qr_rs_encode( $bytes, 16 );
        $full_data = array_merge( $bytes, $ec_codewords );

        // Build 25x25 module matrix (version 2)
        $size = 25;
        $matrix = array_fill( 0, $size, array_fill( 0, $size, false ) );

        // Finder patterns (7x7 at three corners)
        self::qr_place_finder( $matrix, 0, 0 );
        self::qr_place_finder( $matrix, $size - 7, 0 );
        self::qr_place_finder( $matrix, 0, $size - 7 );

        // Timing patterns
        for ( $i = 8; $i < $size - 8; $i++ ) {
            $matrix[6][$i] = ( $i % 2 === 0 );
            $matrix[$i][6] = ( $i % 2 === 0 );
        }

        // Format information (mask pattern 0, ECL M = 00)
        $format_bits = '101010000010010';
        $positions = [
            [0,8],[1,8],[2,8],[3,8],[4,8],[5,8],[7,8],[8,8],
            [8,7],[8,5],[8,4],[8,3],[8,2],[8,1],[8,0],
        ];
        for ( $i = 0; $i < 15; $i++ ) {
            $r = $positions[$i][1];
            $c = $positions[$i][0];
            $matrix[$r][$c] = ( $format_bits[$i] === '1' );
        }
        // Dark module
        $matrix[ $size - 8 ][8] = true;

        // Place data modules (zigzag pattern, mask 0)
        $data_bits = '';
        foreach ( $full_data as $byte ) {
            $data_bits .= str_pad( decbin( $byte ), 8, '0', STR_PAD_LEFT );
        }

        $dir = -1;
        $row = $size - 1;
        $col = $size - 1;
        $bit_idx = 0;

        while ( $col > 0 ) {
            if ( $col === 6 ) {
                $col--;
            }
            while ( $row >= 0 && $row < $size ) {
                for ( $c = $col; $c > $col - 2; $c-- ) {
                    if ( ! isset( $matrix[$row][$c] ) || $matrix[$row][$c] !== false ) {
                        continue;
                    }
                    // Check if position is reserved (function patterns)
                    if ( self::qr_is_reserved( $size, $row, $c ) ) {
                        continue;
                    }
                    if ( $bit_idx < strlen( $data_bits ) ) {
                        $bit = ( $data_bits[$bit_idx] === '1' );
                        // Apply mask 0: (row + col) % 2 === 0
                        if ( ( $row + $c ) % 2 === 0 ) {
                            $bit = ! $bit;
                        }
                        $matrix[$row][$c] = $bit;
                        $bit_idx++;
                    }
                }
                $row += $dir;
            }
            $dir = -$dir;
            $row += $dir;
            $col -= 2;
        }

        return $matrix;
    }

    private static function qr_is_reserved( int $size, int $row, int $col ): bool {
        // Finder patterns
        if ( $row < 8 && $col < 8 ) { return true; }
        if ( $row < 8 && $col >= $size - 8 ) { return true; }
        if ( $row >= $size - 8 && $col < 8 ) { return true; }
        // Timing patterns
        if ( $row === 6 || $col === 6 ) { return true; }
        // Format info area
        if ( ( $row < 9 && $col < 9 && ( $row < 6 || $col < 6 ) ) || ( $row === 7 && $col === 7 ) ) { return true; }
        return false;
    }

    /**
     * @param array<int,array<int,bool>> $matrix
     */
    private static function qr_place_finder( array &$matrix, int $start_row, int $start_col ): void {
        $f = [1,1,1,1,1,1,1,0];
        for ( $r = 0; $r < 7; $r++ ) {
            for ( $c = 0; $c < 7; $c++ ) {
                $v = ( $r === 0 || $r === 6 || $c === 0 || $c === 6 || ( $r >= 2 && $r <= 4 && $c >= 2 && $c <= 4 ) );
                $matrix[$start_row + $r][$start_col + $c] = $v;
            }
        }
    }

    /**
     * @param list<int> $data
     * @return list<int>
     */
    private static function qr_rs_encode( array $data, int $ec_count ): array {
        // Reed-Solomon encoder over GF(256) for QR code error correction.
        // Generator polynomial for (n,k)=(44,28) with 16 EC codewords at M level.
        $gen = [1];
        for ( $i = 0; $i < $ec_count; $i++ ) {
            $gen = self::qr_gf_poly_mul( $gen, [1, self::qr_gf_pow2( $i )] );
        }

        $msg = $data;
        for ( $i = 0; $i < $ec_count; $i++ ) {
            $msg[] = 0;
        }

        for ( $i = 0; $i < count( $data ); $i++ ) {
            $coef = $msg[$i];
            if ( $coef !== 0 ) {
                for ( $j = 0; $j < count( $gen ); $j++ ) {
                    $msg[$i + $j] ^= self::qr_gf_mul( $gen[$j], $coef );
                }
            }
        }

        return array_slice( $msg, count( $data ), $ec_count );
    }

    private static function qr_gf_mul( int $a, int $b ): int {
        if ( $a < 0 || $a > 255 || $b < 0 || $b > 255 ) {
            throw new \InvalidArgumentException( 'QR field operands must be bytes.' );
        }
        if ( $a === 0 || $b === 0 ) { return 0; }
        return self::QR_GF_EXP[(self::QR_GF_LOG[$a] + self::QR_GF_LOG[$b]) % 255];
    }

    /**
     * @param list<int> $p1
     * @param list<int> $p2
     * @return list<int>
     */
    private static function qr_gf_poly_mul( array $p1, array $p2 ): array {
        $result = array_fill( 0, count( $p1 ) + count( $p2 ) - 1, 0 );
        for ( $i = 0; $i < count( $p1 ); $i++ ) {
            for ( $j = 0; $j < count( $p2 ); $j++ ) {
                $result[$i + $j] ^= self::qr_gf_mul( $p1[$i], $p2[$j] );
            }
        }
        return array_values( $result );
    }

    private static function qr_gf_pow2( int $n ): int {
        return self::QR_GF_EXP[$n % 255];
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

        $key = self::get_encryption_key();
        if ( $key === null || ! function_exists( 'openssl_decrypt' ) ) {
            // No key or openssl — if it looks like base64 encrypted data,
            // we can't decrypt. Treat as plaintext.
            return $data;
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
            // Decryption failed — could be wrong key (key rotation).
            // Fall back to treating the original data as plaintext.
            return $data;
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
        update_user_meta( $user_id, self::META_REVEAL_PENDING, 1 );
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
        if ( (int) get_user_meta( $user_id, self::META_REVEAL_PENDING, true ) === 1 ) {
            delete_user_meta( $user_id, self::META_REVEAL_PENDING );
            return true;
        }
        if ( (int) get_user_meta( $user_id, self::META_REVEAL_GRANTED, true ) === 1 ) {
            delete_user_meta( $user_id, self::META_REVEAL_GRANTED );
            return true;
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
        update_user_meta( $user_id, self::META_REVEAL_GRANTED, 1 );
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
     * @return string[] Plaintext codes (returned once).
     */
    public static function generate_backup_codes( int $user_id ): array {
        $codes = [];
        for ( $i = 0; $i < self::BACKUP_CODE_COUNT; $i++ ) {
            $code = strtoupper( substr( bin2hex( random_bytes( 5 ) ), 0, 10 ) );
            $codes[] = $code;
        }

        $hashed = array_map( function ( $code ) {
            return wp_hash_password( $code );
        }, $codes );

        update_user_meta( $user_id, self::META_BACKUP_CODES, $hashed );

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
        if ( ! self::$show_login_challenge ) { return; }
        ?>
        <p>
            <label for="witen_totp_code">
                <?php esc_html_e( 'Two-Factor Authentication Code', 'witen-blocker' ); ?>
                <br>
                <input type="text" name="witen_totp_code" id="witen_totp_code"
                       class="input" value="" size="20" autocomplete="one-time-code"
                       inputmode="text" pattern="[0-9]{6}|[A-Fa-f0-9]{10}" maxlength="10" />
            </label>
        </p>
        <p class="description" style="margin-bottom: 16px;">
            <?php esc_html_e( 'Enter your password again and a six-digit authenticator code or a ten-character recovery code to finish signing in.', 'witen-blocker' ); ?>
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
        self::$show_login_challenge = false;
        if ( ! $user instanceof WP_User ) {
            return $user;
        }

        if ( ! self::is_enabled( $user->ID ) ) {
            return $user;
        }

        self::$show_login_challenge = true;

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

        return new WP_Error(
            'witen_2fa_invalid',
            __( 'Invalid authentication code. Please try again.', 'witen-blocker' )
        );
    }

    // ----------------------------------------------------------------
    // User profile fields
    // ----------------------------------------------------------------

    /**
     * Render 2FA setup fields on the user profile page.
     *
     * @param WP_User $profile_user
     */
    public static function render_profile_fields( $profile_user ): void {
        if ( ! $profile_user instanceof WP_User ) {
            return;
        }

        $enabled = self::is_enabled( $profile_user->ID );
        $secret  = self::get_user_secret( $profile_user->ID );

        ?>
        <h2 id="witen-2fa"><?php esc_html_e( 'Witen — Two-Factor Authentication', 'witen-blocker' ); ?></h2>
        <table class="form-table">
            <tr>
                <th scope="row"><?php esc_html_e( 'Two-Factor Status', 'witen-blocker' ); ?></th>
                <td>
                    <?php if ( $enabled && $secret !== '' ) : ?>
                        <p class="witen-badge witen-badge-safe" style="display:inline-block;">
                            <?php esc_html_e( 'Enabled', 'witen-blocker' ); ?>
                        </p>
                        <p class="description">
                            <?php esc_html_e( '2FA is active. Use your authenticator app to generate login codes.', 'witen-blocker' ); ?>
                        </p>

                        <?php if ( self::should_reveal_secret( $profile_user->ID ) ) : ?>
                            <p>
                                <strong><?php esc_html_e( 'Secret:', 'witen-blocker' ); ?></strong>
                                <code style="word-break: break-all;"><?php echo esc_html( $secret ); ?></code>
                            </p>
                            <p>
                                <?php
                                $uri    = self::get_otpauth_uri( $profile_user->user_email, $secret, get_bloginfo( 'name' ) );
                                $qr_src = self::generate_qr_svg( $uri );
                                ?>
                                <?php if ( $qr_src !== '' ) : ?>
                                <img src="<?php echo esc_attr( $qr_src ); ?>"
                                     alt="QR Code" width="200" height="200"
                                     style="border:1px solid #ccc; padding:4px; background:#fff;">
                                <?php endif; ?>
                            </p>
                            <p class="description">
                                <?php if ( $qr_src !== '' ) {
                                    esc_html_e( 'Scan the QR code with your authenticator app, or enter the secret key manually.', 'witen-blocker' );
                                } else {
                                    esc_html_e( 'Add this account to your authenticator app by entering the secret key manually. Choose a time-based code with six digits and a 30-second interval.', 'witen-blocker' );
                                } ?>
                            </p>
                        <?php else : ?>
                            <?php
                            $reveal_error = get_user_meta( $profile_user->ID, self::META_REVEAL_ERROR, true );
                            if ( $reveal_error ) {
                                delete_user_meta( $profile_user->ID, self::META_REVEAL_ERROR );
                                echo '<p class="witen-badge witen-badge-danger" style="display:inline-block;">' . esc_html( $reveal_error ) . '</p>';
                            }
                            ?>
                            <p class="description">
                                <?php esc_html_e( 'For security, the secret and QR code are only shown at setup. Enter your password to reveal them again.', 'witen-blocker' ); ?>
                            </p>
                            <p>
                                <label>
                                    <?php esc_html_e( 'Password', 'witen-blocker' ); ?><br>
                                    <input type="password" name="witen_2fa_reveal_pw" autocomplete="current-password" size="20">
                                </label>
                            </p>
                            <p>
                                <?php wp_nonce_field( self::REVEAL_NONCE_ACTION, 'witen_2fa_reveal_nonce' ); ?>
                                <button type="submit" name="witen_2fa_reveal_submit" value="1" class="button">
                                    <?php esc_html_e( 'Reveal secret', 'witen-blocker' ); ?>
                                </button>
                            </p>
                        <?php endif; ?>

                        <p>
                            <?php
                            $remaining = self::remaining_backup_codes( $profile_user->ID );
                            ?>
                            <?php esc_html_e( 'Backup codes remaining:', 'witen-blocker' ); ?>
                            <strong><?php echo (int) $remaining; ?></strong>
                            <?php if ( $remaining === 0 ) : ?>
                                <br><span style="color:#d63638;"><?php esc_html_e( 'No backup codes left. Generate new ones if you disable and re-enable 2FA.', 'witen-blocker' ); ?></span>
                            <?php endif; ?>
                        </p>
                        <p>
                            <label>
                                <input type="checkbox" name="witen_2fa_disable" value="1">
                                <?php esc_html_e( 'Disable two-factor authentication', 'witen-blocker' ); ?>
                            </label>
                        </p>
                    <?php else : ?>
                        <p style="color:#646970;">
                            <?php esc_html_e( 'Two-factor authentication is not set up. Click the button below to enable it.', 'witen-blocker' ); ?>
                        </p>
                        <p>
                            <label>
                                <input type="checkbox" name="witen_2fa_enable" value="1">
                                <?php esc_html_e( 'Enable two-factor authentication', 'witen-blocker' ); ?>
                            </label>
                        </p>
                        <p class="description">
                            <?php esc_html_e( 'After saving, add the displayed secret key to your authenticator app and keep your recovery codes in a safe place.', 'witen-blocker' ); ?>
                        </p>
                    <?php endif; ?>

                    <?php if ( current_user_can( 'manage_options' ) && get_current_user_id() !== $profile_user->ID ) : ?>
                        <hr style="margin:16px 0;">
                        <p>
                            <label>
                                <input type="checkbox" name="witen_2fa_reset" value="1">
                                <?php esc_html_e( 'Reset 2FA for this user (removes secret and backup codes)', 'witen-blocker' ); ?>
                            </label>
                        </p>
                    <?php endif; ?>
                </td>
            </tr>
        </table>
        <?php
    }

    /**
     * Save 2FA profile fields.
     *
     * @param int $user_id
     */
    public static function save_profile_fields( int $user_id ): void {
        if ( ! current_user_can( 'edit_user', $user_id ) ) {
            return;
        }

        // Admin reset for another user.
        if ( isset( $_POST['witen_2fa_reset'] ) && $_POST['witen_2fa_reset'] === '1' ) {
            if ( current_user_can( 'manage_options' ) ) {
                self::disable( $user_id );
                if ( class_exists( 'Witen_Audit_Log' ) ) {
                    Witen_Audit_Log::log(
                        '2fa_reset_by_admin',
                        sprintf( '2FA reset for user ID %d by admin', $user_id ),
                        [ 'severity' => 'warning', 'user_id' => $user_id ]
                    );
                }
            }
            return;
        }

        // Disable 2FA.
        if ( isset( $_POST['witen_2fa_disable'] ) && $_POST['witen_2fa_disable'] === '1' ) {
            self::disable( $user_id );
            if ( class_exists( 'Witen_Audit_Log' ) ) {
                Witen_Audit_Log::log(
                    '2fa_disabled',
                    sprintf( '2FA disabled for user ID %d', $user_id ),
                    [ 'severity' => 'warning', 'user_id' => $user_id ]
                );
            }
            return;
        }

        // Reveal secret (requires re-auth). Process before the
        // enable/disable branches so a reveal click re-displays the secret
        // for this render without changing 2FA state.
        if ( isset( $_POST['witen_2fa_reveal_submit'] ) && $_POST['witen_2fa_reveal_submit'] === '1' ) {
            // phpcs:ignore WordPress.Security.NonceVerification.Missing -- verified below
            $nonce = isset( $_POST['witen_2fa_reveal_nonce'] ) ? sanitize_text_field( wp_unslash( $_POST['witen_2fa_reveal_nonce'] ) ) : '';
            if ( ! wp_verify_nonce( $nonce, self::REVEAL_NONCE_ACTION ) ) {
                update_user_meta( $user_id, self::META_REVEAL_ERROR, __( 'Invalid request.', 'witen-blocker' ) );
                return;
            }
            // phpcs:ignore WordPress.Security.NonceVerification.Missing -- field is form-scoped
            $pw     = isset( $_POST['witen_2fa_reveal_pw'] ) ? sanitize_text_field( wp_unslash( $_POST['witen_2fa_reveal_pw'] ) ) : '';
            $result = self::process_reveal_request( $user_id, $pw );
            if ( $result !== true ) {
                update_user_meta( $user_id, self::META_REVEAL_ERROR, $result );
            }
            return;
        }

        // Enable 2FA.
        if ( isset( $_POST['witen_2fa_enable'] ) && $_POST['witen_2fa_enable'] === '1' ) {
            $secret = self::generate_secret();
            self::set_user_secret( $user_id, $secret );
            self::generate_backup_codes( $user_id );
            self::mark_reveal_pending( $user_id );
            if ( class_exists( 'Witen_Audit_Log' ) ) {
                Witen_Audit_Log::log(
                    '2fa_enabled',
                    sprintf( '2FA enabled for user ID %d', $user_id ),
                    [ 'severity' => 'info', 'user_id' => $user_id ]
                );
            }
            return;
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

    // Galois Field lookup tables for Reed-Solomon error correction in QR encoding.
    // GF(256) with primitive polynomial x^8 + x^4 + x^3 + x^2 + 1 (0x11D).
    const QR_GF_EXP = [
          1,   2,   4,   8,  16,  32,  64, 128,  29,  58, 116, 232, 205, 135,  19,  38,
         76, 152,  45,  90, 180, 117, 234, 201, 143,   3,   6,  12,  24,  48,  96, 192,
        157,  39,  78, 156,  37,  74, 148,  53, 106, 212, 181, 119, 238, 193, 159,  35,
         70, 140,   5,  10,  20,  40,  80, 160,  93, 186, 105, 210, 185, 111, 222, 161,
         95, 190,  97, 194, 153,  47,  94, 188, 101, 202, 137,  15,  30,  60, 120, 240,
        253, 231, 211, 187, 107, 214, 177, 127, 254, 225, 223, 163,  91, 182, 113, 226,
        217, 175,  67, 134,  17,  34,  68, 136,  13,  26,  52, 104, 208, 189, 103, 206,
        129,  31,  62, 124, 248, 237, 199, 147,  59, 118, 236, 197, 151,  51, 102, 204,
        133,  23,  46,  92, 184, 109, 218, 169,  79, 158,  33,  66, 132,  21,  42,  84,
        168,  77, 154,  41,  82, 164,  85, 170,  73, 146,  57, 114, 228, 213, 183, 115,
        230, 209, 191,  99, 198, 145,  63, 126, 252, 229, 215, 179, 123, 246, 241, 255,
        227, 219, 171,  75, 150,  49,  98, 196, 149,  55, 110, 220, 165,  87, 174,  65,
        130,  25,  50, 100, 200, 141,   7,  14,  28,  56, 112, 224, 221, 167,  83, 166,
         81, 162,  89, 178, 121, 242, 249, 239, 195, 155,  43,  86, 172,  69, 138,   9,
         18,  36,  72, 144,  61, 122, 244, 245, 247, 243, 251, 235, 203, 139,  11,  22,
         44,  88, 176, 125, 250, 233, 207, 131,  27,  54, 108, 216, 173,  71, 142,   1,
    ];

    const QR_GF_LOG = [
          0,   0,   1,  25,   2,  50,  26, 198,   3, 223,  51, 238,  27, 104, 199,  75,
          4, 100, 224,  14,  52, 141, 239, 129,  28, 193, 105, 248, 200,   8,  76, 113,
          5, 138, 101,  47, 225,  36,  15,  33,  53, 147, 142, 218, 240,  18, 130,  69,
         29, 181, 194, 125, 106,  39, 249, 185, 201, 154,   9, 120,  77, 228, 114, 166,
          6, 191, 139,  98, 102, 221,  48, 253, 226, 152,  37, 179,  16, 145,  34, 136,
         54, 208, 148, 206, 143, 150, 219, 189, 241, 210,  19,  92, 131,  56,  70,  64,
         30,  66, 182, 163, 195,  72, 126, 110, 107,  58,  40,  84, 250, 133, 186,  61,
        202,  94, 155, 159,  10,  21, 121,  43,  78, 212, 229, 172, 115, 243, 167,  87,
          7, 112, 192, 247, 140, 128,  99,  13, 103,  74, 222, 237,  49, 197, 254,  24,
        227, 165, 153, 119,  38, 184, 180, 124,  17,  68, 146, 217,  35,  32, 137,  46,
         55,  63, 209,  91, 149, 188, 207, 205, 144, 135, 151, 178, 220, 252, 190,  97,
        242,  86, 211, 171,  20,  42,  93, 158, 132,  60,  57,  83,  71, 109,  65, 162,
         31,  45,  67, 216, 183, 123, 164, 118, 196,  23,  73, 236, 127,  12, 111, 246,
        108, 161,  59,  82,  41, 157,  85, 170, 251,  96, 134, 177, 187, 204,  62,  90,
        203,  89,  95, 176, 156, 169, 160,  81,  11, 245,  22, 235, 122, 117,  44, 215,
         79, 174, 213, 233, 230, 231, 173, 232, 116, 214, 244, 234, 168,  80,  88, 175,
    ];
}
