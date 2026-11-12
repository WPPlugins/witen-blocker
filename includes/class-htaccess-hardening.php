<?php
/**
 * Witen .htaccess Hardening — one-click server-level security rules.
 *
 * Writes server rules to .htaccess. Recommended rules have no real downside on a
 * normal site; optional rules trade a feature away and are never counted or
 * turned on in bulk. Every write checks that the site still loads and puts the
 * previous .htaccess back if it does not.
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
    /** Recommended rules the owner has been told about, so a new one is announced once. */
    const OPTION_SEEN = 'witen_htaccess_rules_seen';
    const GROUP_RECOMMENDED = 'recommended';
    const GROUP_OPTIONAL = 'optional';

    /** Why the last write failed: '', 'not_writable', or 'site_broke'. */
    private static string $last_error = '';

    /** @var list<string> Rules the last enable_rules() call left off because the site stopped loading. */
    private static array $last_refused = [];

    /** Whether the last change that wrote rules could not be checked: the site was unreachable from itself, or already failing. */
    private static bool $last_unchecked = false;

    /** The result of the site check for the rules now in .htaccess: [checked => bool, at => unix time]. */
    const OPTION_SITE_CHECK = 'witen_htaccess_site_check';

    /** @var (callable(): ?int)|null Replaces the home-page check in tests. */
    private static $site_probe = null;

    /**
     * Define available hardening rules.
     *
     * Each entry: id => [label, description, content, group]. Content is
     * appended inside the BEGIN/END markers if the rule is enabled.
     *
     * @return array<string, array{label: string, description: string, content: string, group: string}>
     */
    public static function get_rules(): array {
        $uploads_pattern = self::uploads_pattern();
        $upgrade_pattern = self::upgrade_pattern();
        $rules = [
            'wp_config_protect' => [
                'label'       => 'Protect wp-config.php',
                'description' => 'Refuses web requests for wp-config.php, which holds your database password and secret keys.',
                'content'     => "<Files wp-config.php>\n    Require all denied\n</Files>",
                'group'       => self::GROUP_RECOMMENDED,
            ],
            'dotfiles_protect' => [
                'label'       => 'Protect hidden files',
                'description' => 'Refuses files whose names start with a dot, such as .env, .git, and .htaccess, which can hold passwords and keys. Certificate checks under .well-known keep working.',
                'content'     => "<IfModule mod_rewrite.c>\n    RewriteEngine On\n    RewriteCond %{REQUEST_URI} !^/\\.well-known/\n    RewriteRule (^\\.|/\\.) - [F,L]\n</IfModule>",
                'group'       => self::GROUP_RECOMMENDED,
            ],
            'wp_includes_block' => [
                'label'       => 'Block PHP in wp-includes',
                'description' => 'Refuses direct requests for PHP files in wp-includes. WordPress loads them itself; a visitor never needs to.',
                'content'     => "<IfModule mod_rewrite.c>\n    RewriteEngine On\n    RewriteRule ^wp-includes/.*\\.(php|phtml|php5|phar)$ - [F,L]\n</IfModule>",
                'group'       => self::GROUP_RECOMMENDED,
            ],
            'uploads_php_block' => [
                'label'       => 'Block PHP in uploads',
                'description' => 'Refuses to run PHP files from the uploads folder, where attackers hide backdoors. Images and documents load as before.',
                'content'     => "<IfModule mod_rewrite.c>\n    RewriteEngine On\n    RewriteRule {$uploads_pattern}.*\\.(php|phtml|php[0-9]*|phar)$ - [F,L,NC]\n</IfModule>",
                'group'       => self::GROUP_RECOMMENDED,
            ],
            'upgrade_folder_block' => [
                'label'       => 'Block the upgrade folder',
                'description' => 'Refuses every web request into wp-content/upgrade, where WordPress unpacks updates. Before WordPress 7.1.4, an attacker could reach the unpacked installer there during an update and take the site over. The updater works on files, so visitors never need this folder.',
                'content'     => "<IfModule mod_rewrite.c>\n    RewriteEngine On\n    RewriteRule {$upgrade_pattern} - [F,L,NC]\n</IfModule>",
                'group'       => self::GROUP_RECOMMENDED,
            ],
            'directory_listing' => [
                'label'       => 'Hide folder listings',
                'description' => 'Stops Apache from listing the files in a folder that has no index page, so nobody can browse your file structure.',
                'content'     => "Options -Indexes",
                'group'       => self::GROUP_RECOMMENDED,
            ],
            'xmlrpc_disable' => [
                'label'       => 'Block XML-RPC',
                'description' => 'Refuses every request to xmlrpc.php. Jetpack, the WordPress mobile apps, and remote publishing tools stop working. Most sites do not need this: Witen Blocker\'s login lockout already covers XML-RPC, and WordPress checks only one password per XML-RPC request.',
                'content'     => "<Files xmlrpc.php>\n    Require all denied\n</Files>",
                'group'       => self::GROUP_OPTIONAL,
            ],
            'server_signature_off' => [
                'label'       => 'Hide server signature',
                'description' => 'Removes the Apache version from Apache\'s own error pages. It does not remove the Server response header or configure nginx, and hiding a version number does little against real attacks.',
                'content'     => "ServerSignature Off",
                'group'       => self::GROUP_OPTIONAL,
            ],
        ];
        if ( $uploads_pattern === null ) {
            // This installation's .htaccess cannot protect another host or an
            // upload URL outside its own directory scope.
            unset( $rules['uploads_php_block'] );
        }
        if ( $upgrade_pattern === null ) {
            unset( $rules['upgrade_folder_block'] );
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
        $relative = self::relative_pattern( $base_url );
        return $relative === null ? null : $relative . '/';
    }

    /**
     * Resolve the upgrade folder, which WordPress keeps in the content
     * directory, relative to the installation root. The folder itself and
     * everything below it match; a sibling such as upgrade-temp-backup does not.
     */
    private static function upgrade_pattern(): ?string {
        $relative = self::relative_pattern( content_url( 'upgrade' ) );
        return $relative === null ? null : $relative . '(/|$)';
    }

    /**
     * Turn a URL on this site into an anchored, literal mod_rewrite pattern
     * relative to the installation root, or null when this installation's
     * .htaccess cannot cover it (another host, outside the root, the root
     * itself, or a path with control characters or dot segments).
     */
    private static function relative_pattern( string $url ): ?string {
        $upload_url = wp_parse_url( $url );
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
        return '^' . $literal;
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
    public static function enable_rule( string $rule_id ): bool {
        return self::enable_rules( [ $rule_id ] );
    }

    /**
     * Enable several rules in one write. Unknown ids are ignored. On failure the
     * stored choice and the .htaccess file are both left as they were.
     *
     * @param list<string> $rule_ids
     */
    public static function enable_rules( array $rule_ids ): bool {
        self::$last_refused = [];
        $unchecked = false;
        $rules = self::get_rules();
        $enabled = self::stored_choices();
        $wanted = [];
        foreach ( $rule_ids as $rule_id ) {
            if ( isset( $rules[ $rule_id ] ) && empty( $enabled[ $rule_id ] ) && ! in_array( $rule_id, $wanted, true ) ) {
                $wanted[] = $rule_id;
                if ( $rules[ $rule_id ]['group'] === self::GROUP_RECOMMENDED ) {
                    self::acknowledge( [ $rule_id ] );
                }
            }
        }
        if ( $wanted === [] ) {
            return self::apply_choices( $enabled );
        }
        if ( self::apply_choices( $enabled + array_fill_keys( $wanted, true ) ) ) {
            return true;
        }
        // A write the site check refused was checked; any unchecked write below is recorded.
        if ( self::$last_error !== 'site_broke' || count( $wanted ) === 1 ) {
            self::$last_refused = self::$last_error === 'site_broke' ? $wanted : [];
            return false;
        }
        // One rule this server does not allow (Options on a host that forbids it) must
        // not cost the others: try each alone and keep every one the site survives.
        $refused = [];
        foreach ( $wanted as $rule_id ) {
            if ( self::apply_choices( self::stored_choices() + [ $rule_id => true ] ) ) {
                $unchecked = $unchecked || self::last_unchecked();
                continue;
            }
            // Read through the accessor: apply_choices() rewrote the reason just now.
            if ( self::last_error() !== 'site_broke' ) {
                return false;
            }
            $refused[] = $rule_id;
        }
        self::$last_refused = $refused;
        if ( count( $refused ) === count( $wanted ) ) {
            self::$last_error = 'site_broke';
            return false;
        }
        self::$last_error = '';
        self::$last_unchecked = $unchecked;
        return true;
    }

    /**
     * True when the last change wrote rules that could not be checked, because the
     * server would not let the site load its own home page or the page already failed.
     * The owner must then look at the site themselves.
     */
    public static function last_unchecked(): bool {
        return self::$last_unchecked;
    }

    /** @return array{checked: bool, at: int}|null The site check for the rules now in .htaccess. */
    public static function site_check(): ?array {
        $check = get_option( self::OPTION_SITE_CHECK, null );
        if ( ! is_array( $check ) || ! is_bool( $check['checked'] ?? null ) || ! is_int( $check['at'] ?? null ) ) {
            return null;
        }
        return [ 'checked' => $check['checked'], 'at' => $check['at'] ];
    }

    /** @return list<string> Rules the last enable_rules() call left off because the site stopped loading. */
    public static function last_refused(): array {
        return self::$last_refused;
    }

    /** @return list<string> Labels of the rules the last enable_rules() call left off. */
    public static function last_refused_labels(): array {
        $rules = self::get_rules();
        return array_values( array_map( static fn ( string $id ): string => $rules[ $id ]['label'], array_filter( self::$last_refused, static fn ( string $id ): bool => isset( $rules[ $id ] ) ) ) );
    }

    /** Turn on every recommended rule. Optional rules keep whatever the owner chose. */
    public static function enable_recommended(): bool {
        return self::enable_rules( self::recommended_ids() );
    }

    /**
     * Disable a specific rule.
     *
     * @param string $rule_id
     */
    public static function disable_rule( string $rule_id ): bool {
        $rules = self::get_rules();
        if ( ! isset( $rules[ $rule_id ] ) ) {
            return true;
        }
        $enabled = self::stored_choices();
        unset( $enabled[ $rule_id ] );
        return self::apply_choices( $enabled );
    }

    /**
     * Toggle all rules on or off at once.
     *
     * @param bool $enable
     */
    public static function toggle_all( bool $enable ): bool {
        // There is no "everything on": optional rules break features and are chosen one by one.
        return $enable ? self::enable_recommended() : self::apply_choices( [] );
    }

    /** @return array<string, bool> */
    private static function stored_choices(): array {
        $enabled = get_option( self::OPTION_RULES, [] );
        return is_array( $enabled ) ? $enabled : [];
    }

    /**
     * Store the choices and write them; if the write fails, keep the previous
     * choices so settings never claim a rule the file does not hold.
     *
     * @param array<string, bool> $enabled
     */
    private static function apply_choices( array $enabled ): bool {
        $previous = self::stored_choices();
        update_option( self::OPTION_RULES, $enabled, false );
        if ( self::write_rules() ) {
            return true;
        }
        update_option( self::OPTION_RULES, $previous, false );
        return false;
    }

    /** Why the last write failed: '', 'not_writable', or 'site_broke'. */
    public static function last_error(): string {
        return self::$last_error;
    }

    /**
     * @internal Tests replace the home-page check with a function returning an HTTP status or null.
     * @param (callable(): ?int)|null $probe
     */
    public static function set_site_probe( ?callable $probe ): void {
        self::$site_probe = $probe;
    }

    /** The home page's HTTP status as this server sees it, or null when the site cannot reach itself. */
    public static function site_status(): ?int {
        if ( self::$site_probe !== null ) {
            return ( self::$site_probe )();
        }
        if ( ! function_exists( 'wp_remote_get' ) || ! function_exists( 'home_url' ) ) {
            return null;
        }
        $response = wp_remote_get( self::site_check_url(), [ 'timeout' => 10, 'redirection' => 0, 'sslverify' => false, 'headers' => [ 'Cache-Control' => 'no-cache, no-store', 'Pragma' => 'no-cache' ] ] );
        if ( is_wp_error( $response ) ) {
            return null;
        }
        $headers = [];
        foreach ( self::CACHE_HEADERS as $name ) {
            $value = wp_remote_retrieve_header( $response, $name );
            $headers[ $name ] = is_array( $value ) ? implode( ', ', $value ) : (string) $value;
        }
        // A page a cache answered says nothing about what Apache does with the new rules.
        if ( self::served_from_cache( $headers ) ) {
            return null;
        }
        $code = (int) wp_remote_retrieve_response_code( $response );
        return $code > 0 ? $code : null;
    }

    /** Response headers that say a cache, not the web server, answered. */
    const CACHE_HEADERS = [ 'age', 'cf-cache-status', 'x-cache', 'x-proxy-cache', 'x-litespeed-cache', 'x-sucuri-cache', 'x-varnish-cache', 'x-cache-status' ];

    /**
     * The home page with a value no cache has seen, so a CDN or page cache passes the
     * request to Apache instead of answering from a saved copy.
     */
    public static function site_check_url(): string {
        $url = home_url( '/' );
        return $url . ( str_contains( $url, '?' ) ? '&' : '?' ) . 'witen-site-check=' . bin2hex( random_bytes( 8 ) );
    }

    /**
     * Whether a response came from a cache: a cache-status header reporting a hit, or a
     * non-zero Age. Such a response cannot show whether the site still loads.
     *
     * @param array<string, string> $headers Lowercase header names.
     */
    public static function served_from_cache( array $headers ): bool {
        $age = trim( $headers['age'] ?? '' );
        if ( $age !== '' && ( ! ctype_digit( $age ) || (int) $age > 0 ) ) {
            return true;
        }
        if ( in_array( strtoupper( trim( $headers['cf-cache-status'] ?? '' ) ), [ 'HIT', 'STALE', 'UPDATING' ], true ) ) {
            return true;
        }
        foreach ( [ 'x-cache', 'x-proxy-cache', 'x-litespeed-cache', 'x-sucuri-cache', 'x-varnish-cache', 'x-cache-status' ] as $name ) {
            $value = strtolower( $headers[ $name ] ?? '' );
            if ( preg_match( '/\b(hit|stale)\b/', $value ) === 1 ) {
                return true;
            }
        }
        return false;
    }

    /**
     * A page that loaded before the write and now answers 403 or 5xx was broken by
     * the write: hosts that forbid Options in .htaccess answer 500, and mod_rewrite
     * without FollowSymLinks refuses every request with 403. A site that already
     * failed, or that cannot reach itself, cannot be judged and is not.
     */
    public static function broke_site( ?int $before, ?int $after ): bool {
        if ( $before === null || $before >= 400 || $after === null ) {
            return false;
        }
        return $after === 403 || $after >= 500;
    }

    /**
     * Make one change to a .htaccess file between two checks of the home page, and put the
     * previous file back when the change failed or stopped the site loading.
     *
     * The off-site restore, the editor, and the blocklist rules all write through here, so
     * each gets the check the hardening rules have: a page that loaded before the write and
     * answers 403 or 5xx after it was broken by the write. The previous bytes are held in
     * memory, so the rollback does not depend on a backup file surviving.
     *
     * @param callable(): bool $write Makes the change and returns whether the file now holds it.
     * @return array{written: bool, checked: bool, rolled_back: bool, error: string}
     *     written: the change is in place. checked: the site was seen loading before and after.
     *     rolled_back: the previous file is in place after a failure. error: '', 'unreadable'
     *     (nothing was attempted), 'write_failed', or 'site_broke'.
     */
    public static function write_with_site_check( string $htaccess, callable $write ): array {
        $result = [ 'written' => false, 'checked' => false, 'rolled_back' => false, 'error' => '' ];
        clearstatcache( true, $htaccess );
        $existed = file_exists( $htaccess );
        $previous = $existed ? @file_get_contents( $htaccess ) : '';
        if ( is_link( $htaccess ) || ! is_string( $previous ) ) {
            $result['error'] = 'unreadable';
            return $result;
        }
        $before = self::site_status();
        $ok = (bool) $write();
        clearstatcache( true, $htaccess );
        $after = $ok ? self::site_status() : null;
        if ( $ok && ! self::broke_site( $before, $after ) ) {
            $result['written'] = true;
            $result['checked'] = $before !== null && $before < 400 && $after !== null;
            return $result;
        }
        $result['error'] = $ok ? 'site_broke' : 'write_failed';
        $result['rolled_back'] = self::put_back( $htaccess, $existed, $previous );
        return $result;
    }

    /** Leave $htaccess as it was before a write: the previous bytes, or no file at all. */
    private static function put_back( string $htaccess, bool $existed, string $previous ): bool {
        if ( ! $existed ) {
            if ( file_exists( $htaccess ) ) {
                wp_delete_file( $htaccess );
                clearstatcache( true, $htaccess );
            }
            return ! file_exists( $htaccess );
        }
        if ( @file_get_contents( $htaccess ) === $previous ) {
            return true;
        }
        // phpcs:ignore PluginCheck.CodeAnalysis.WriteFile.ABSPATHDetected -- puts the previous .htaccess back after a failed check.
        return @file_put_contents( $htaccess, $previous, LOCK_EX ) === strlen( $previous );
    }

    /**
     * Write the enabled hardening rules to .htaccess.
     *
     * @return bool True on success, false on failure.
     */
    public static function write_rules(): bool {
        self::$last_error = 'not_writable';
        self::$last_unchecked = false;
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

        // Backup the existing .htaccess before modifying. Remember whether there was one,
        // so a failed write can also remove a file this write created.
        $existed = file_exists( $htaccess );
        if ( $existed ) {
            // phpcs:ignore PluginCheck.CodeAnalysis.WriteFile.ABSPATHDetected -- this is the recoverable backup for the root .htaccess edit.
            @copy( $htaccess, $htaccess . '.witen.hardening.bak' );
        }
        $before = self::site_status();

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
        if ( ! $result ) {
            return false;
        }

        // Restore the backup if the file is malformed, or if the site stopped loading.
        // Removing every rule may leave no file, or an empty one; both are valid.
        $malformed = file_exists( $htaccess ) ? ! self::verify_htaccess_valid( $htaccess ) : $rules !== [];
        $after = $malformed ? null : self::site_status();
        if ( $malformed || self::broke_site( $before, $after ) ) {
            if ( $existed && file_exists( $htaccess . '.witen.hardening.bak' ) ) {
                // phpcs:ignore PluginCheck.CodeAnalysis.WriteFile.ABSPATHDetected -- restore the root .htaccess after a failed check.
                @copy( $htaccess . '.witen.hardening.bak', $htaccess );
            } elseif ( ! $existed ) {
                wp_delete_file( $htaccess );
            }
            self::$last_error = $malformed ? 'not_writable' : 'site_broke';
            return false;
        }

        self::$last_error = '';
        // Record whether these rules were checked, so neither the result message nor the
        // page ever claims a check that could not run. No rules left means nothing to check.
        if ( $rules === [] ) {
            delete_option( self::OPTION_SITE_CHECK );
        } else {
            $checked = $before !== null && $before < 400 && $after !== null;
            self::$last_unchecked = ! $checked;
            update_option( self::OPTION_SITE_CHECK, [ 'checked' => $checked, 'at' => time() ], false );
        }
        return true;
    }

    /**
     * Basic .htaccess validation: the file is readable and its BEGIN/END markers
     * balance. An empty file is valid; it is what removing Witen's only block leaves.
     *
     * @param string $htaccess Path to .htaccess file.
     * @return bool True if the file appears valid.
     */
    private static function verify_htaccess_valid( string $htaccess ): bool {
        if ( ! file_exists( $htaccess ) ) {
            return false;
        }
        $content = file_get_contents( $htaccess );
        if ( $content === false ) {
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

    /** @return list<string> */
    public static function recommended_ids(): array {
        return array_keys( array_filter( self::get_rules(), static fn( array $rule ): bool => $rule['group'] === self::GROUP_RECOMMENDED ) );
    }

    /**
     * Which recommended rules are on, plain counts with no weighting.
     *
     * @return array{recommended: int, recommended_on: int, missing: list<string>, optional_on: int}
     */
    public static function get_status(): array {
        $rules = self::get_rules();
        $enabled = self::get_enabled_rules();
        $missing = [];
        $optional_on = 0;
        foreach ( $rules as $id => $rule ) {
            if ( $rule['group'] === self::GROUP_RECOMMENDED && empty( $enabled[ $id ] ) ) {
                $missing[] = $id;
            } elseif ( $rule['group'] === self::GROUP_OPTIONAL && ! empty( $enabled[ $id ] ) ) {
                $optional_on++;
            }
        }
        $recommended = count( self::recommended_ids() );
        return [ 'recommended' => $recommended, 'recommended_on' => $recommended - count( $missing ), 'missing' => $missing, 'optional_on' => $optional_on ];
    }

    /**
     * Recommended rules that are off and that the owner has not been told about,
     * for the one-time notice. Empty when this site cannot write its .htaccess.
     *
     * @return list<string>
     */
    public static function unannounced_rules(): array {
        if ( ! Witen_Network_Policy::can_manage_shared_files() || ! self::is_writable() ) {
            return [];
        }
        $seen = get_option( self::OPTION_SEEN, [] );
        $seen = is_array( $seen ) ? $seen : [];
        return array_values( array_filter( self::get_status()['missing'], static fn( string $id ): bool => ! in_array( $id, $seen, true ) ) );
    }

    /**
     * Record that the owner has seen these recommended rules, whatever they chose.
     *
     * @param list<string> $rule_ids
     */
    public static function acknowledge( array $rule_ids ): void {
        $seen = get_option( self::OPTION_SEEN, [] );
        $seen = is_array( $seen ) ? array_values( array_filter( $seen, 'is_string' ) ) : [];
        $known = self::recommended_ids();
        foreach ( $rule_ids as $id ) {
            if ( in_array( $id, $known, true ) && ! in_array( $id, $seen, true ) ) {
                $seen[] = $id;
            }
        }
        update_option( self::OPTION_SEEN, $seen, false );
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
