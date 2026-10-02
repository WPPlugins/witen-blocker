<?php
/**
 * Narrow WordPress Filesystem adapter used for protected configuration files.
 *
 * @package Witen
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

final class Witen_Filesystem {
    /** Temporary catalog validation also runs from cron, outside wp-admin. */
    public static function temporary_file( string $name ): string {
        if ( ! function_exists( 'wp_tempnam' ) ) {
            // This fixed path loads WordPress's own filesystem API, not plugin storage.
            require_once ABSPATH . 'wp-admin/includes/file.php';
        }
        $path = wp_tempnam( $name );
        return is_string( $path ) ? $path : '';
    }

    /**
     * @return WP_Filesystem_Base|null
     */
    private static function instance() {
        global $wp_filesystem;
        if ( ! function_exists( 'WP_Filesystem' ) ) {
            $filesystem_api = ABSPATH . 'wp-admin/includes/file.php';
            if ( ! is_file( $filesystem_api ) ) {
                return null;
            }
            require_once $filesystem_api;
        }
        if ( ! $wp_filesystem && ! WP_Filesystem() ) {
            return null;
        }
        return $wp_filesystem;
    }

    public static function is_writable( string $path ): bool {
        $filesystem = self::instance();
        return $filesystem !== null && $filesystem->is_writable( $path );
    }

    public static function chmod( string $path, int $mode ): bool {
        $filesystem = self::instance();
        return $filesystem !== null && $filesystem->chmod( $path, $mode );
    }

    public static function delete( string $path ): bool {
        $filesystem = self::instance();
        return $filesystem !== null && $filesystem->delete( $path, false, 'f' );
    }

    public static function move( string $source, string $destination, bool $overwrite = false ): bool {
        $filesystem = self::instance();
        return $filesystem !== null && $filesystem->move( $source, $destination, $overwrite );
    }

    public static function rmdir( string $path ): bool {
        $filesystem = self::instance();
        return $filesystem !== null && $filesystem->rmdir( $path, false );
    }
    /** Remove the plugin cache without following links to unrelated files. */
    public static function purge_cache( string $cache_dir ): void {
        if ( is_link( $cache_dir ) ) {
            self::delete( $cache_dir );
            return;
        }
        if ( ! is_dir( $cache_dir ) ) { return; }
        $iterator = new RecursiveIteratorIterator(
            new RecursiveDirectoryIterator( $cache_dir, RecursiveDirectoryIterator::SKIP_DOTS ),
            RecursiveIteratorIterator::CHILD_FIRST
        );
        foreach ( $iterator as $file ) {
            // getRealPath() would resolve a link and delete its target.
            if ( $file->isLink() || ! $file->isDir() ) {
                self::delete( $file->getPathname() );
            } else {
                self::rmdir( $file->getPathname() );
            }
        }
        self::rmdir( $cache_dir );
    }

}
