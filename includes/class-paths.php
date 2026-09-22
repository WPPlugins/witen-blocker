<?php
/** Filesystem boundaries for local security scans. */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

final class Witen_Paths {
    public static function plugin_directory(): string {
        return rtrim( plugin_dir_path( dirname( __DIR__ ) . '/witen-blocker.php' ), '/\\' );
    }

    /** Compare complete path components, not similarly named siblings. */
    public static function within( string $path, string $directory ): bool {
        $directory = rtrim( str_replace( '\\', '/', $directory ), '/' );
        $path = rtrim( str_replace( '\\', '/', $path ), '/' );
        return $directory !== '' && ( $path === $directory || str_starts_with( $path, $directory . '/' ) );
    }

    /** Resolve an existing content-relative file without following symlinks. */
    public static function content_file( string $relative ): ?string {
        if ( $relative === '' || strpos( $relative, "\0" ) !== false || ! defined( 'WP_CONTENT_DIR' ) ) {
            return null;
        }
        $relative = str_replace( '\\', '/', $relative );
        $parts = explode( '/', $relative );
        if ( preg_match( '#^(?:/|[A-Za-z]:)#', $relative ) || array_intersect( $parts, [ '', '.', '..' ] ) ) {
            return null;
        }
        // WP_CONTENT_DIR is the configured scan target, not a plugin data directory.
        $base = realpath( WP_CONTENT_DIR );
        if ( $base === false ) {
            return null;
        }
        $candidate = $base;
        foreach ( $parts as $part ) {
            $candidate .= DIRECTORY_SEPARATOR . $part;
            if ( is_link( $candidate ) ) {
                return null;
            }
        }
        $resolved = realpath( $candidate );
        return $resolved !== false && self::within( $resolved, $base ) && is_file( $resolved ) ? $resolved : null;
    }
}
