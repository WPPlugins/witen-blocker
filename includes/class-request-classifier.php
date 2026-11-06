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
        if ( rtrim( $path, '/' ) === '/wp-json/wp/v2/users' ) {
            return 'rest_users';
        }
        if ( $path !== '/' ) {
            return null;
        }
        $query = self::query_string( $uri );
        if ( $query === '' ) {
            return null;
        }
        parse_str( $query, $params );
        if ( ! isset( $params['author'] ) || ! is_scalar( $params['author'] ) ) {
            return null;
        }
        $author = trim( (string) $params['author'] );
        return $author !== '' && ctype_digit( $author ) ? 'author_query' : null;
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
}
