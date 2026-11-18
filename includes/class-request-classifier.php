<?php
/**
 * Cheap request-shape classifiers that are safe to run on WordPress' hot path.
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

require_once __DIR__ . '/class-event-categories.php';

final class Witen_Request_Classifier {
    public const BATCH_EXPLOIT_REASON = 'wordpress_batch_endpoint_exploit';
    public const TEMPLATE_TRAVERSAL_REASON = 'wordpress_template_path_traversal';
    public const COMMENT_AVATAR_INJECTION_REASON = 'wordpress_comment_avatar_injection';
    public const TEMPLATE_PART_KEY_REASON = 'wordpress_template_part_key_injection';
    public const PINGBACK_MULTICALL_REASON = 'wordpress_pingback_multicall';

    /**
     * Inspect only the comment author's name, not the comment body or URL.
     * @param mixed $author
     */
    public static function is_comment_avatar_injection( $author ): bool {
        return \Witen\Security\RequestClassifier::isWordPressCommentAvatarInjection(
            is_string( $author ) ? wp_unslash( $author ) : $author
        );
    }

    /**
     * Inspect a resolved WordPress query variable before template selection.
     * @param mixed $page_name
     */
    public static function is_template_traversal( $page_name ): bool {
        return \Witen\Security\RequestClassifier::isWordPressTemplateTraversal( $page_name );
    }

    /** Return the wire category for a suspicious 404 request, if any. */
    public static function not_found_probe_category( string $uri ): ?string {
        $portable = ( new \Witen\Security\RequestClassifier( [ 'wordpress' ] ) )->probeCategory( $uri );
        if ( $portable === 'git_access' ) {
            return Witen_Event_Categories::HTTP_GIT_ACCESS;
        }
        if ( $portable === 'webshell_probe' ) {
            return Witen_Event_Categories::HTTP_WEBSHELL_PROBE;
        }
        if ( $portable === 'sensitive_file_probe' ) {
            return Witen_Event_Categories::HTTP_404_PROBE;
        }
        $path = self::normalized_path( $uri );
        foreach ( [
            '/wp-admin/', '/wp-content/', '/wp-includes/', '/wp-json/',
            '/xmlrpc.php', '/.env', '/admin/', '/phpmyadmin/',
            '/wp-login.php', '/.aws/', '/.docker/', '/.continue/',
            '/.pypirc', '/.dev.vars', '/secrets.json', '/wp-config.php',
            '/config/', '/backup/',
        ] as $needle ) {
            if ( preg_match( '#(?:^|/)' . preg_quote( $needle, '#' ) . '#i', $path ) ) {
                return Witen_Event_Categories::HTTP_404_PROBE;
            }
        }
        return null;
    }

    /**
     * Sec-Fetch-Dest values a browser sends for a page's subresources. Navigations
     * (document, iframe), scripted fetches (empty), and workers are not here.
     */
    private const SUBRESOURCE_FETCH_DESTINATIONS = [
        'image', 'style', 'script', 'font', 'audio', 'video', 'track', 'object', 'embed', 'manifest',
    ];

    /** Sec-Fetch-Site values a browser sends for a request started by a page of this site. */
    private const OWN_SITE_FETCH_SITES = [ 'same-origin', 'same-site' ];

    /** File extensions a web server hands out as-is and never executes. */
    private const STATIC_ASSET_EXTENSIONS = [
        'jpg', 'jpeg', 'png', 'gif', 'webp', 'avif', 'svg', 'ico', 'bmp',
        'css', 'js', 'mjs', 'map',
        'woff', 'woff2', 'ttf', 'otf', 'eot',
        'mp4', 'webm', 'mp3', 'ogg', 'wav', 'pdf',
    ];

    /**
     * Extensions that mark code, secrets, dumps, or archives. One of these anywhere
     * in a path ("dump.sql.png", "run.cgi/x.jpg") rules out the static-asset
     * exemption. The PHP family (".php", ".php7", ".phtml", ".phar") is matched
     * as a prefix by probe_path_is_static_asset().
     */
    private const RISKY_EXTENSIONS = [
        'cgi', 'pl', 'py', 'rb', 'sh', 'asp', 'aspx', 'jsp', 'exe',
        'env', 'ini', 'yml', 'yaml', 'sql', 'sqlite', 'pem', 'key',
        'bak', 'old', 'orig', 'save', 'swp',
        'zip', 'tar', 'gz', 'tgz', 'bz2', 'xz', '7z', 'rar',
        'git', 'svn',
    ];

    private const FETCH_HEADER_MAX_BYTES = 64;

    /**
     * Decide whether a suspicious 404 may count toward a probe lockout or
     * trigger an immediate probe ban. The event is reported either way; this
     * only answers "may this request get its sender banned?".
     *
     * It may not when any of these holds:
     *  - the user is signed in;
     *  - the browser says another site caused the request (Sec-Fetch-Site: cross-site);
     *  - the browser says it is loading a subresource (Sec-Fetch-Dest: image, style, ...);
     *  - the browser says a script on one of this site's own pages made the
     *    request (Sec-Fetch-Dest: empty with Sec-Fetch-Site: same-origin or
     *    same-site), for example a theme script calling a removed /wp-json/ route;
     *  - the path names a static asset (see probe_path_is_static_asset()).
     *
     * A typed or bookmarked address (Sec-Fetch-Site: none) and a navigation
     * (Sec-Fetch-Dest: document, iframe) from this site still count.
     *
     * Trade-off: a scanner can send these headers, or ask for "x.jpg", and never
     * be banned by this rule; its request is still a 404 and still reported. The
     * other failure is worse: three broken images would ban every visitor to a page.
     *
     * Header values are compared whole and case-insensitively after trimming
     * whitespace. A missing, empty, overlong, or unknown value is "no browser
     * hint" and exempts nothing.
     */
    public static function probe_may_count_toward_lockout( string $uri, string $fetch_dest, string $fetch_site, bool $logged_in ): bool {
        if ( $logged_in ) {
            return false;
        }
        $site = self::fetch_header_token( $fetch_site );
        $dest = self::fetch_header_token( $fetch_dest );
        if ( $site === 'cross-site' ) {
            return false;
        }
        if ( in_array( $dest, self::SUBRESOURCE_FETCH_DESTINATIONS, true ) ) {
            return false;
        }
        if ( $dest === 'empty' && in_array( $site, self::OWN_SITE_FETCH_SITES, true ) ) {
            return false;
        }
        return ! self::probe_path_is_static_asset( $uri );
    }

    /**
     * True when the request path names a static asset. The final path segment's
     * extension decides ("/x.jpg/shell.php" is a PHP request), the query string
     * is ignored, and matching is case-insensitive on the decoded path.
     *
     * Deliberately strict, because this is the one exemption that needs no
     * browser header:
     *  - a risky extension anywhere in the path is never static: "shell.php.jpg",
     *    "shell.php/x.jpg" (servers can run that as shell.php with PATH_INFO),
     *    "dump.sql.png";
     *  - a hidden file or folder anywhere in the path is never static:
     *    "/.git/logo.png", "/.env.png";
     *  - control characters or a URI too long to read whole are never static.
     */
    public static function probe_path_is_static_asset( string $uri ): bool {
        if ( strlen( $uri ) > 4096 ) {
            return false;
        }
        $path = self::normalized_path( $uri );
        if ( preg_match( '/[\x00-\x1f\x7f]/', $path ) === 1 || str_contains( $path, '/.' ) ) {
            return false;
        }
        // Prefix match: ".php" also covers ".php7" and a ".php" glued to what follows.
        if ( str_contains( $path, '.php' ) || str_contains( $path, '.pht' ) || str_contains( $path, '.phar' ) ) {
            return false;
        }
        if ( preg_match( '#\.(?:' . implode( '|', self::RISKY_EXTENSIONS ) . ')(?![a-z0-9])#', $path ) === 1 ) {
            return false;
        }
        $slash   = strrpos( $path, '/' );
        $segment = $slash === false ? $path : substr( $path, $slash + 1 );
        $dot     = strrpos( $segment, '.' );
        if ( $dot === false || $dot === 0 ) {
            return false;
        }
        return in_array( substr( $segment, $dot + 1 ), self::STATIC_ASSET_EXTENSIONS, true );
    }

    /** Lower-case header value without surrounding whitespace; empty when missing or overlong. */
    private static function fetch_header_token( string $value ): string {
        if ( strlen( $value ) > self::FETCH_HEADER_MAX_BYTES ) {
            return '';
        }
        return strtolower( trim( $value, " \t\r\n" ) );
    }

    /**
     * Identify request shapes belonging to an application stack that cannot
     * be served by this WordPress property. Returns the probed stack name.
     */
    public static function application_context_mismatch( string $method, string $uri, bool $authenticated ): ?string {
        $portable = ( new \Witen\Security\RequestClassifier( [ 'wordpress' ] ) )->contextMismatch( $method, $uri, $authenticated );
        if ( $portable !== null ) {
            return $portable;
        }
        if ( $authenticated ) return null;
        $path = self::normalized_path( $uri );
        if ( self::matches_path( $path, [
            '/app/config/parameters.yml', '/bundles/frameworkbundle/', '/_profiler/', '/_wdt/', '/symfony/',
        ] ) ) {
            return 'symfony';
        }
        if ( self::matches_path( $path, [
            '/web.config', '/trace.axd', '/elmah.axd', '/bin/webapp.dll', '/aspnet_client/',
        ] ) || str_ends_with( $path, '.aspx' ) ) {
            return 'aspnet';
        }
        if ( self::matches_path( $path, [
            '/web-inf/', '/meta-inf/', '/actuator/env', '/actuator/heapdump', '/jolokia/', '/struts/',
        ] ) || str_ends_with( $path, '.jsp' ) ) {
            return 'java';
        }
        return null;
    }

    /** @param list<string> $needles */
    private static function matches_path( string $path, array $needles ): bool {
        foreach ( $needles as $needle ) {
            if ( str_contains( $path, $needle ) ) {
                return true;
            }
        }
        return false;
    }

    /** Return true only for unauthenticated POSTs to the vulnerable batch route. */
    public static function is_batch_endpoint_exploit( string $method, string $uri, bool $authenticated ): bool {
        if ( $authenticated || strtoupper( trim( $method ) ) !== 'POST' ) {
            return false;
        }

        $path = self::normalized_path( $uri );
        if ( rtrim( strtolower( $path ), '/' ) === '/wp-json/batch/v1' ) {
            return true;
        }

        $query = self::query_string( $uri );
        if ( $query === '' ) {
            return false;
        }
        parse_str( $query, $params );
        $route = isset( $params['rest_route'] ) && is_scalar( $params['rest_route'] )
            ? rawurldecode( (string) $params['rest_route'] )
            : '';
        return rtrim( strtolower( '/' . ltrim( $route, '/' ) ), '/' ) === '/batch/v1';
    }

    /** Label unauthenticated WordPress identity-enumeration request shapes. */
    public static function identity_enumeration_kind( string $method, string $uri, bool $authenticated ): ?string {
        if ( $authenticated || strtoupper( trim( $method ) ) !== 'GET' ) {
            return null;
        }
        $path = self::normalized_path( $uri );
        $params = [];
        // Bounded twice: PHP warns past max_input_vars (1000 by default), and a visitor chooses the query.
        $query = substr( self::query_string( $uri ), 0, 4096 );
        parse_str( substr_count( $query, '&' ) < 500 ? $query : '', $params );
        // The REST users collection or one user, under any site path, with pretty or plain
        // permalinks (/wp-json/..., /index.php/wp-json/..., ?rest_route=...). /users/me is the
        // signed-in visitor asking about themselves and names nobody.
        $route = is_string( $params['rest_route'] ?? null ) ? self::normalized_path( $params['rest_route'] ) : '';
        if ( $route === '' && preg_match( '#/wp-json(/wp/v2/users(?:/.*)?)$#', $path, $match ) === 1 ) {
            $route = $match[1];
        }
        if ( self::rest_route_lists_users( $route ) ) {
            return 'rest_users';
        }
        // The user sitemap lists every author's address.
        if ( preg_match( '#/wp-sitemap-users-\d+\.xml$#', $path ) === 1 || ( $params['sitemap'] ?? null ) === 'users' ) {
            return 'user_sitemap';
        }
        // A user's number in the author query, on any front-end path. WordPress answers with
        // that user's archive, or a redirect to it, and both carry the user's name.
        if ( self::author_query_names_a_number( $params['author'] ?? null ) && ! str_contains( $path, '/wp-admin/' ) && ! str_contains( $path, '/wp-json/' ) && $route === '' ) {
            return 'author_query';
        }
        return null;
    }

    /** Whether a REST route (as WordPress names it, such as "/wp/v2/users/3") reads the users list or one user. */
    public static function rest_route_lists_users( string $route ): bool {
        $route = rtrim( strtolower( $route ), '/' );
        return preg_match( '#^/wp/v2/users(?:/.*)?$#', $route ) === 1 && preg_match( '#^/wp/v2/users/me(?:/.*)?$#', $route ) !== 1;
    }

    /**
     * Whether an author query value asks for users by number: "1", "002", "1,2", "-1", or a
     * list of those (author[]=1). A name ("alice") is not a number and is not this.
     *
     * @param mixed $author
     */
    public static function author_query_names_a_number( $author ): bool {
        $values = is_array( $author ) ? $author : [ $author ];
        if ( count( $values ) > 50 ) {
            return true; // Nobody lists fifty authors by hand.
        }
        foreach ( $values as $value ) {
            if ( is_array( $value ) ) {
                return true; // author[][]=1 is not a name either.
            }
            if ( is_scalar( $value ) && preg_match( '/\A\s*-?\d+(?:\s*,\s*-?\d+)*\s*\z/', (string) $value ) === 1 ) {
                return true;
            }
        }
        return false;
    }

    private static function normalized_path( string $uri ): string {
        $path = explode( '?', trim( substr( $uri, 0, 4096 ) ), 2 )[0];
        if ( $path === '' || $path[0] !== '/' ) {
            return '/';
        }
        $path = '/' . ltrim( rawurldecode( $path ), '/' );
        return preg_replace( '#/+#', '/', strtolower( $path ) ) ?? $path;
    }

    private static function query_string( string $uri ): string {
        $parts = explode( '?', $uri, 2 );
        return isset( $parts[1] ) ? $parts[1] : '';
    }

    /**
     * Detect high-confidence discovery requests for planted PHP webshells.
     * This is a labeling predicate, not sufficient by itself to block.
     */
    public static function is_webshell_probe( string $uri ): bool {
        return ( new \Witen\Security\RequestClassifier( [ 'wordpress' ] ) )->isWebshellProbe( $uri );
    }

    /**
     * WordPress's block grammar, copied from WP_Block_Parser::next_token(). The
     * block editor's JavaScript parser uses the same expression, so this finds
     * exactly the blocks the editor will load.
     */
    private const BLOCK_DELIMITER = '/<!--\s+(?P<closer>\/)?wp:(?P<namespace>[a-z][a-z0-9_-]*\/)?(?P<name>[a-z][a-z0-9_-]*)\s+(?P<attrs>{(?:(?:[^}]+|}+(?=})|(?!}\s+\/?-->).)*+)?}\s+)?(?P<void>\/)?-->/s';

    /**
     * True when content holds a Template Part block whose theme or slug would
     * steer the block editor's REST request to another endpoint. WordPress
     * 7.1.5 added the same check to the editor (isSafeEntityKey in core-data).
     * Ordinary template parts, including percent-encoded non-Latin slugs, pass.
     * @param mixed $content
     */
    public static function has_unsafe_template_part( $content ): bool {
        if ( ! is_string( $content ) || stripos( $content, 'template-part' ) === false ) {
            return false;
        }
        $found = preg_match_all( self::BLOCK_DELIMITER, $content, $matches, PREG_SET_ORDER );
        if ( $found === false ) {
            // The parser gave up (backtracking limit). Refuse rather than store
            // a Template Part block that could not be checked.
            return preg_match( '/wp:(?:core\/)?template-part\b/', $content ) === 1;
        }
        foreach ( $matches as $match ) {
            if ( $match['closer'] !== '' || $match['name'] !== 'template-part' ) {
                continue;
            }
            $namespace = $match['namespace'];
            if ( $namespace !== '' && $namespace !== 'core/' ) {
                continue;
            }
            $json = trim( $match['attrs'] ?? '' );
            if ( $json === '' ) {
                continue;
            }
            // The editor's JSON.parse fails on the same input, leaving no attributes.
            $attributes = json_decode( $json, true );
            if ( ! is_array( $attributes ) ) {
                continue;
            }
            foreach ( [ 'theme', 'slug' ] as $field ) {
                if ( array_key_exists( $field, $attributes ) && ! self::is_safe_entity_key( $attributes[ $field ] ) ) {
                    return true;
                }
            }
        }
        return false;
    }

    /**
     * Port of isSafeEntityKey() from WordPress 7.1.5's core-data package, plus
     * one stricter rule: an encoded dot left after one decoding pass is unsafe,
     * because browsers treat "%2e%2e" in a path as "..".
     * @param mixed $key
     */
    public static function is_safe_entity_key( $key ): bool {
        if ( $key === null || is_int( $key ) || is_float( $key ) ) {
            return true;
        }
        if ( ! is_string( $key ) ) {
            return false;
        }
        if ( stripos( $key, '%2f' ) !== false ) {
            return false;
        }
        $decoded = preg_replace_callback(
            '/%([0-7][0-9a-f])/i',
            static fn( array $hex ): string => chr( (int) hexdec( $hex[1] ) ),
            $key
        );
        if ( ! is_string( $decoded ) ) {
            return false;
        }
        if ( preg_match( '/[?#&\\\\\x00-\x1f\x7f]/', $decoded ) === 1 || stripos( $decoded, '%2e' ) !== false ) {
            return false;
        }
        foreach ( explode( '/', $decoded ) as $segment ) {
            if ( $segment === '.' || $segment === '..' ) {
                return false;
            }
        }
        return true;
    }

    /**
     * True when a shortcode's attributes hold a hex or octal escape that
     * WordPress before 7.1.5 decodes into <, >, " or ' after the comment has
     * been filtered. Tokenizes exactly as the 7.1.5 fix does, so an escaped
     * backslash ("\\x3c") is not a match.
     * @param mixed $content
     */
    public static function has_shortcode_escape_injection( $content ): bool {
        if ( ! is_string( $content ) || strpos( $content, '\\' ) === false || strpos( $content, '[' ) === false ) {
            return false;
        }
        // A shortcode name as WordPress allows it, then attributes up to "]".
        if ( preg_match_all( '/\[\[?[^<>&\/\[\]\x00-\x20=]+([^\[\]]*)\]/', $content, $shortcodes ) === false ) {
            return true;
        }
        foreach ( $shortcodes[1] as $attributes ) {
            if ( strpos( $attributes, '\\' ) === false ) {
                continue;
            }
            if ( preg_match_all( '/\\\\(?:x[0-9A-Fa-f]{1,2}|[0-7]{1,3}|.)/s', $attributes, $escapes ) === false ) {
                return true;
            }
            foreach ( $escapes[0] as $escape ) {
                // A two-byte escape cannot produce a character the raw text lacks.
                if ( strlen( $escape ) > 2 && in_array( stripcslashes( $escape ), [ '<', '>', '"', "'" ], true ) ) {
                    return true;
                }
            }
        }
        return false;
    }
}
