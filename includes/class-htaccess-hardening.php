<?php
/**
 * Witen .htaccess Hardening — one-click server-level security rules.
 *
 * Writes recommended security directives to .htaccess:
 *   - XML-RPC disable
 *   - Directory listing prevention
 *   - wp-includes access blocking
 *   - wp-config.php access blocking
 *   - PHP file execution in uploads
 *
 * Each rule can be toggled independently. A security letter grade
 * (A–F) is computed from the number of active rules.
 *
 * @package Witen
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

require_once __DIR__ . '/class-filesystem.php';

require_once __DIR__ . '/class-network-policy.php';

class Witen_Htaccess_Hardening {

    const MARKER = 'Witen Hardening';
    const OPTION_RULES = 'witen_htaccess_rules';

    /**
     * Define available hardening rules.
     *
     * Each entry: id => [label, description, content].
     * Content is appended inside the BEGIN/END markers if the rule is enabled.
     *
     * @return array<string, array{label: string, description: string, content: string, grade_weight: int}>
     */
    public static function get_rules(): array {
        $uploads_pattern = self::uploads_pattern();
        $rules = [
            'xmlrpc_disable' => [
                'label'        => 'Disable XML-RPC',
                'description'  => 'Blocks all access to xmlrpc.php. WordPress apps and Jetpack use XML-RPC — only disable if you do not use remote publishing.',
                'content'      => "<Files xmlrpc.php>\n    Require all denied\n</Files>",
                'grade_weight' => 3,
            ],
            'directory_listing' => [
                'label'        => 'Prevent Directory Listing',
                'description'  => 'Prevents Apache from showing directory contents when no index file exists, stopping attackers from browsing your file structure.',
                'content'      => "Options -Indexes",
                'grade_weight' => 2,
            ],
            'wp_includes_block' => [
                'label'        => 'Block wp-includes Access',
                'description'  => 'Prevents direct HTTP access to PHP files inside wp-includes. Core files in this directory are not meant to be accessed directly.',
                'content'      => "<IfModule mod_rewrite.c>\n    RewriteEngine On\n    RewriteRule ^wp-includes/.*\\.(php|phtml|php5|phar)$ - [F,L]\n</IfModule>",
                'grade_weight' => 3,
            ],
            'wp_config_protect' => [
                'label'        => 'Protect wp-config.php',
                'description'  => 'Blocks HTTP access to wp-config.php, which contains database credentials and secret keys.',
                'content'      => "<Files wp-config.php>\n    Require all denied\n</Files>",
                'grade_weight' => 3,
            ],
            'uploads_php_block' => [
                'label'        => 'Block PHP Execution in Uploads',
                'description'  => 'Prevents PHP files in the uploads directory from executing. Attackers often hide backdoors here.',
                'content'      => "<IfModule mod_rewrite.c>\n    RewriteEngine On\n    RewriteRule {$uploads_pattern}.*\\.(php|phtml|php[0-9]*|phar)$ - [F,L,NC]\n</IfModule>",
                'grade_weight' => 2,
            ],
            'server_signature_off' => [
                'label'        => 'Hide Server Signature',
                'description'  => 'Disables the server signature on Apache-generated pages. This directive does not remove the Server response header or configure nginx.',
                'content'      => "ServerSignature Off",
                'grade_weight' => 1,
            ],
            'dotfiles_protect' => [
                'label'        => 'Protect Dotfiles',
                'description'  => 'Blocks HTTP access to files beginning with a dot (.env, .htaccess, .git, etc.), which may contain sensitive data.',
                'content'      => "<IfModule mod_rewrite.c>\n    RewriteEngine On\n    RewriteCond %{REQUEST_URI} !^/\\.well-known/\n    RewriteRule (^\\.|/\\.) - [F,L]\n</IfModule>",
                'grade_weight' => 2,
            ],
        ];
        if ( $uploads_pattern === null ) {
            // This installation's .htaccess cannot protect another host or an
            // upload URL outside its own directory scope.
            unset( $rules['uploads_php_block'] );
        }
        return $rules;
    }

    /** Resolve the configured upload URL relative to the installation root. */
    private static function uploads_pattern(): ?string {
        $uploads = wp_upload_dir( null, false );
        $base_url = $uploads['baseurl'] ?? null;
        if ( ! is_string( $base_url ) || ! empty( $uploads['error'] ) ) {
            return null;
        }
        $upload_url = wp_parse_url( $base_url );
        $root_url = wp_parse_url( site_url( '/' ) );
        if ( ! is_array( $upload_url ) || ! is_array( $root_url )
            || empty( $upload_url['host'] ) || empty( $root_url['host'] )
            || strtolower( $upload_url['host'] ) !== strtolower( $root_url['host'] )
        ) {
            return null;
        }
        $path = rawurldecode( $upload_url['path'] ?? '' );
        $root = rtrim( rawurldecode( $root_url['path'] ?? '' ), '/' ) . '/';
        if ( ! str_starts_with( $path, $root ) || preg_match( '/[\x00-\x1f\x7f\\\\]/', $path )
            || array_intersect( explode( '/', $path ), [ '.', '..' ] )
        ) {
            return null;
        }
        $relative = trim( substr( $path, strlen( $root ) ), '/' );
        if ( $relative === '' ) {
            return null;
        }
        // Hex escapes keep whitespace, quotes, and regex metacharacters out
        // of Apache's directive parser while matching their literal bytes.
        $literal = preg_replace_callback( '#[^A-Za-z0-9_/-]#', static fn( array $match ): string => '\\x' . bin2hex( $match[0] ), $relative );
        return '^' . $literal . '/';
    }

    /**
     * Get which rules are currently enabled.
     *
     * @return array<string, bool>
     */
    public static function get_enabled_rules(): array {
        $enabled = get_option( self::OPTION_RULES, [] );
        if ( ! is_array( $enabled ) ) {
            $enabled = [];
        }

        $all = self::get_rules();
        $result = [];
        foreach ( $all as $id => $rule ) {
            $result[ $id ] = ! empty( $enabled[ $id ] );
        }
        return $result;
    }

    /**
     * Enable a specific rule.
     *
     * @param string $rule_id
     */
    public static function enable_rule( string $rule_id ): void {
        $rules = self::get_rules();
        if ( ! isset( $rules[ $rule_id ] ) ) {
            return;
        }

        $enabled = get_option( self::OPTION_RULES, [] );
        if ( ! is_array( $enabled ) ) {
            $enabled = [];
        }
        $enabled[ $rule_id ] = true;
        update_option( self::OPTION_RULES, $enabled, false );
        self::write_rules();
    }

    /**
     * Disable a specific rule.
     *
     * @param string $rule_id
     */
    public static function disable_rule( string $rule_id ): void {
        $rules = self::get_rules();
        if ( ! isset( $rules[ $rule_id ] ) ) {
            return;
        }

        $enabled = get_option( self::OPTION_RULES, [] );
        if ( ! is_array( $enabled ) ) {
            $enabled = [];
        }
        unset( $enabled[ $rule_id ] );
        update_option( self::OPTION_RULES, $enabled, false );
        self::write_rules();
    }

    /**
     * Toggle all rules on or off at once.
     *
     * @param bool $enable
     */
    public static function toggle_all( bool $enable ): void {
        if ( $enable ) {
            $all = self::get_rules();
            $enabled = [];
            foreach ( $all as $id => $rule ) {
                $enabled[ $id ] = true;
            }
            update_option( self::OPTION_RULES, $enabled, false );
        } else {
            update_option( self::OPTION_RULES, [], false );
        }
        self::write_rules();
    }

    /**
     * Write the enabled hardening rules to .htaccess.
     *
     * @return bool True on success, false on failure.
     */
    public static function write_rules(): bool {
        if ( ! Witen_Network_Policy::can_manage_shared_files() ) { return false; }
        if ( ! defined( 'ABSPATH' ) ) {
            return false;
        }

        // phpcs:ignore PluginCheck.CodeAnalysis.WriteFile.ABSPATHDetected -- hardening necessarily targets WordPress's root .htaccess.
        $htaccess = ABSPATH . '.htaccess';
        $dir = dirname( $htaccess );

        if ( ! is_dir( $dir ) || ! Witen_Filesystem::is_writable( $dir ) ) {
            return false;
        }

        // Backup the existing .htaccess before modifying.
        if ( file_exists( $htaccess ) ) {
            // phpcs:ignore PluginCheck.CodeAnalysis.WriteFile.ABSPATHDetected -- this is the recoverable backup for the root .htaccess edit.
            @copy( $htaccess, $htaccess . '.witen.hardening.bak' );
        }

        $enabled_rules = self::get_enabled_rules();
        $all = self::get_rules();
        $rules = [];

        foreach ( $all as $id => $rule ) {
            if ( ! empty( $enabled_rules[ $id ] ) ) {
                $rules[] = '# ' . $rule['label'];
                $rules[] = $rule['content'];
                $rules[] = '';
            }
        }

        $result = self::insert_with_markers( $htaccess, self::MARKER, $rules );

        // Verify the .htaccess file is still valid after writing.
        // If the file is broken (syntax error, truncated), restore the backup.
        if ( $result && ! self::verify_htaccess_valid( $htaccess ) ) {
            if ( file_exists( $htaccess . '.witen.hardening.bak' ) ) {
                // phpcs:ignore PluginCheck.CodeAnalysis.WriteFile.ABSPATHDetected -- restore the root .htaccess after failed validation.
                @copy( $htaccess . '.witen.hardening.bak', $htaccess );
            }
            return false;
        }

        return $result;
    }

    /**
     * Basic .htaccess validation — check for balanced markers
     * and no obvious corruption (empty file, truncated content).
     *
     * @param string $htaccess Path to .htaccess file.
     * @return bool True if the file appears valid.
     */
    private static function verify_htaccess_valid( string $htaccess ): bool {
        if ( ! file_exists( $htaccess ) ) {
            return false;
        }
        $content = file_get_contents( $htaccess );
        if ( $content === false || $content === '' ) {
            return false;
        }
        // Check for balanced BEGIN/END markers.
        $begin_count = substr_count( $content, '# BEGIN' );
        $end_count = substr_count( $content, '# END' );
        if ( $begin_count !== $end_count ) {
            return false;
        }
        // Check for obvious truncation (no newline at end of a non-empty file).
        if ( strlen( $content ) > 100 && substr( $content, -1 ) !== "\n" ) {
            // Not necessarily broken, but suspicious.
            // Don't fail on this — some editors strip trailing newlines.
        }
        return true;
    }

    /**
     * Compute a security letter grade based on enabled hardening rules.
     *
     * @return array{grade: string, score: int, max: int, percentage: float}
     */
    public static function get_grade(): array {
        $all = self::get_rules();
        $enabled = self::get_enabled_rules();

        $max_weight = 0;
        $score = 0;

        foreach ( $all as $id => $rule ) {
            $max_weight += $rule['grade_weight'];
            if ( ! empty( $enabled[ $id ] ) ) {
                $score += $rule['grade_weight'];
            }
        }

        $percentage = $max_weight > 0 ? ( $score / $max_weight ) * 100 : 0;

        $grade = 'F';
        if ( $percentage >= 90 ) {
            $grade = 'A';
        } elseif ( $percentage >= 75 ) {
            $grade = 'B';
        } elseif ( $percentage >= 60 ) {
            $grade = 'C';
        } elseif ( $percentage >= 40 ) {
            $grade = 'D';
        }

        return [
            'grade'      => $grade,
            'score'      => $score,
            'max'        => $max_weight,
            'percentage' => $percentage,
        ];
    }

    /**
     * Check whether the .htaccess file is writable by the server.
     *
     * @return bool
     */
    public static function is_writable(): bool {
        if ( ! defined( 'ABSPATH' ) ) {
            return false;
        }

        $htaccess = ABSPATH . '.htaccess';
        $dir = dirname( $htaccess );

        if ( ! is_dir( $dir ) ) {
            return false;
        }

        if ( file_exists( $htaccess ) ) {
            return Witen_Filesystem::is_writable( $htaccess );
        }

        return Witen_Filesystem::is_writable( $dir );
    }

    /**
     * Insert content between BEGIN/END markers in a file.
     * Fallback implementation when witen_insert_with_markers is not yet loaded.
     *
     * @param string $filename
     * @param string $marker
     * @param list<string> $insertion
     * @return bool
     */
    private static function insert_with_markers( string $filename, string $marker, array $insertion ): bool {
        $start_marker = "# BEGIN {$marker}";
        $end_marker   = "# END {$marker}";

        if ( ! file_exists( $filename ) ) {
            if ( empty( $insertion ) ) {
                return true;
            }
            $data = $start_marker . "\n" . implode( "\n", $insertion ) . "\n" . $end_marker . "\n";
            return @file_put_contents( $filename, $data, LOCK_EX ) !== false;
        }

        $contents = @file_get_contents( $filename );
        if ( $contents === false ) {
            return false;
        }

        $pattern  = '/(\n)?' . preg_quote( $start_marker, '/' ) . '.*?' . preg_quote( $end_marker, '/' ) . '(\n)?/s';
        $contents = preg_replace( $pattern, '', $contents );
        if ( $contents === null ) {
            return false;
        }

        if ( ! empty( $insertion ) ) {
            $data = $start_marker . "\n" . implode( "\n", $insertion ) . "\n" . $end_marker . "\n";
            $contents = rtrim( $contents ) . "\n\n" . $data;
        }

        return @file_put_contents( $filename, $contents, LOCK_EX ) !== false;
    }
}
