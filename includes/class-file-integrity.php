<?php
/**
 * Witen File Integrity Monitor — baseline hashing and change detection
 * for PHP files under wp-content.
 *
 * @package Witen
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

require_once __DIR__ . '/class-paths.php';

class Witen_File_Integrity {

    const OPTION_BASELINE   = 'witen_file_baseline';
    const OPTION_LAST_SCAN  = 'witen_file_last_scan';
    const OPTION_STATS      = 'witen_file_stats';
    const OPTION_CHANGES    = 'witen_file_changes';

    // Action Scheduler hook name for the recurring file integrity scan.
    const SCAN_HOOK = 'witen_daily_file_integrity_scan';

    /**
     * Directories to skip entirely during baseline/scans.
     * @return list<string>
     */
    private static function get_excluded_dirs(): array {
        return [
            'cache',
            'w3tc',
            'litespeed',
            'backupwordpress',
            'updraft',
            'backup',
            'ai1wm-backups',
            'backwpup',
            'wp-content/cache',
        ];
    }

    /**
     * Directory name prefixes to exclude.
     * @return list<string>
     */
    private static function get_excluded_prefixes(): array {
        return [ 'backup' ];
    }

    /**
     * Check if a directory should be excluded.
     */
    private static function is_excluded_dir( string $dir_name, string $full_path, string $plugin_dir ): bool {
        if ( Witen_Paths::within( $full_path, $plugin_dir ) ) {
            return true;
        }

        $excluded = self::get_excluded_dirs();
        if ( in_array( strtolower( $dir_name ), $excluded, true ) ) {
            return true;
        }

        foreach ( self::get_excluded_prefixes() as $prefix ) {
            if ( stripos( $dir_name, $prefix ) === 0 ) {
                return true;
            }
        }

        return false;
    }

    /**
     * Recursively walk a directory, hashing all .php files.
     *
     * @param string $dir        Directory to scan.
     * @param string $base       Base directory for relative paths.
     * @param string $plugin_dir Plugin directory to exclude.
     * @return array<string,string|false>  Map of relative_path => md5_hash.
     */
    private static function walk_and_hash( string $dir, string $base, string $plugin_dir ): array {
        $hashes = [];
        $items  = @scandir( $dir );
        if ( ! is_array( $items ) ) {
            return $hashes;
        }

        foreach ( $items as $item ) {
            if ( $item === '.' || $item === '..' ) {
                continue;
            }

            $full_path = $dir . '/' . $item;

            if ( is_link( $full_path ) ) {
                self::log_skipped_symlink( $full_path );
                continue;
            }

            if ( is_dir( $full_path ) ) {
                if ( self::is_excluded_dir( $item, $full_path, $plugin_dir ) ) {
                    continue;
                }
                $hashes = array_merge( $hashes, self::walk_and_hash( $full_path, $base, $plugin_dir ) );
            } elseif ( strtolower( substr( $item, -4 ) ) === '.php' ) {
                $rel_path = substr( $full_path, strlen( $base ) + 1 );
                $hashes[ $rel_path ] = md5_file( $full_path );
            }
        }

        return $hashes;
    }

    /**
     * Generate baseline hashes of all PHP files in wp-content.
     * Stores the result as JSON in the witen_file_baseline option.
     *
     * @return array<string,string|false> Map of relative_path => md5_hash.
     */
    public static function build_baseline(): array {
        if ( ! defined( 'WP_CONTENT_DIR' ) ) {
            return [];
        }

        $base       = WP_CONTENT_DIR;
        $plugin_dir = Witen_Paths::plugin_directory();

        $hashes = self::walk_and_hash( $base, $base, $plugin_dir );

        update_option( self::OPTION_BASELINE, wp_json_encode( $hashes ), false );
        update_option( self::OPTION_LAST_SCAN, time(), false );
        update_option( self::OPTION_CHANGES, '[]', false );

        self::update_stats( count( $hashes ), 0, 0 );

        return $hashes;
    }

    /**
     * Compare current file state against the stored baseline.
     *
     * @return list<array{path:string,status:string,old_hash:mixed,new_hash:string|false}> List of changes: {path, status, old_hash, new_hash}
     */
    public static function scan(): array {
        if ( ! defined( 'WP_CONTENT_DIR' ) ) {
            return [];
        }

        $baseline_json = get_option( self::OPTION_BASELINE, '' );
        $baseline      = [];
        if ( is_string( $baseline_json ) && $baseline_json !== '' ) {
            $decoded = json_decode( $baseline_json, true );
            if ( is_array( $decoded ) ) {
                $baseline = $decoded;
            }
        }

        $base       = WP_CONTENT_DIR;
        $plugin_dir = Witen_Paths::plugin_directory();

        $current = self::walk_and_hash( $base, $base, $plugin_dir );
        $changes = [];

        // Detect modified and deleted files.
        foreach ( $baseline as $path => $old_hash ) {
            if ( ! isset( $current[ $path ] ) ) {
                $changes[] = [
                    'path'     => $path,
                    'status'   => 'deleted',
                    'old_hash' => $old_hash,
                    'new_hash' => '',
                ];
                if ( class_exists( 'Witen_Audit_Log' ) ) {
                    Witen_Audit_Log::log(
                        'file_deleted',
                        "PHP file deleted: {$path}",
                        [ 'severity' => 'warning', 'path' => $path, 'old_hash' => $old_hash ]
                    );
                }
            } elseif ( $current[ $path ] !== $old_hash ) {
                $changes[] = [
                    'path'     => $path,
                    'status'   => 'modified',
                    'old_hash' => $old_hash,
                    'new_hash' => $current[ $path ],
                ];
                if ( class_exists( 'Witen_Audit_Log' ) ) {
                    Witen_Audit_Log::log(
                        'file_modified',
                        "PHP file modified: {$path}",
                        [
                            'severity' => 'warning',
                            'path'     => $path,
                            'old_hash' => $old_hash,
                            'new_hash' => $current[ $path ],
                        ]
                    );
                }
            }
        }

        // Detect new files.
        foreach ( $current as $path => $new_hash ) {
            if ( ! isset( $baseline[ $path ] ) ) {
                $changes[] = [
                    'path'     => $path,
                    'status'   => 'new',
                    'old_hash' => '',
                    'new_hash' => $new_hash,
                ];
                if ( class_exists( 'Witen_Audit_Log' ) ) {
                    Witen_Audit_Log::log(
                        'file_added',
                        "New PHP file detected: {$path}",
                        [ 'severity' => 'warning', 'path' => $path, 'new_hash' => $new_hash ]
                    );
                }
            }
        }

        update_option( self::OPTION_LAST_SCAN, time(), false );
        update_option( self::OPTION_CHANGES, wp_json_encode( $changes ), false );

        $modified_count = 0;
        $new_count      = 0;
        $deleted_count  = 0;

        foreach ( $changes as $change ) {
            if ( $change['status'] === 'modified' ) {
                $modified_count++;
            } elseif ( $change['status'] === 'new' ) {
                $new_count++;
            } elseif ( $change['status'] === 'deleted' ) {
                $deleted_count++;
            }
        }

        self::update_stats( count( $current ), $modified_count + $new_count + $deleted_count, $new_count );

        return $changes;
    }

    /**
     * Return the exact findings saved by the last completed integrity scan.
     *
     * @return array<int,array{path:string,status:string,old_hash:string,new_hash:string}>
     */
    public static function get_changes(): array {
        $decoded = json_decode( (string) get_option( self::OPTION_CHANGES, '[]' ), true );
        if ( ! is_array( $decoded ) ) {
            return [];
        }

        return array_values( array_filter( $decoded, static function ( $change ): bool {
            return is_array( $change )
                && isset( $change['path'], $change['status'], $change['old_hash'], $change['new_hash'] )
                && is_string( $change['path'] )
                && in_array( $change['status'], [ 'new', 'modified', 'deleted' ], true )
                && is_string( $change['old_hash'] )
                && is_string( $change['new_hash'] );
        } ) );
    }

    /**
     * Accept clean files installed by a completed WordPress plugin/theme update
     * without hiding unrelated filesystem drift.
     *
     * @return array{accepted:bool,change_count:int,finding_count:int}
     * @param array<array-key,mixed> $packages
     */
    public static function reconcile_completed_update( string $type, array $packages ): array {
        if ( ! defined( 'WP_CONTENT_DIR' ) || ! in_array( $type, [ 'plugin', 'theme' ], true ) ) {
            return [ 'accepted' => false, 'change_count' => 0, 'finding_count' => 0 ];
        }

        $prefixes = [];
        foreach ( $packages as $package ) {
            if ( ! is_string( $package ) || $package === '' || strlen( $package ) > 512 ) {
                continue;
            }
            $slug = $type === 'plugin' ? dirname( $package ) : $package;
            if ( $slug === '.' && $type === 'plugin' ) {
                $slug = pathinfo( $package, PATHINFO_FILENAME );
            }
            if ( ! preg_match( '/^[a-zA-Z0-9._-]+$/', $slug ) ) {
                continue;
            }
            $root = $type === 'plugin' ? WP_PLUGIN_DIR : get_theme_root( $slug );
            $content = realpath( WP_CONTENT_DIR );
            $root = realpath( $root );
            if ( $content === false || $root === false || ! Witen_Paths::within( $root, $content ) ) {
                // This monitor's baseline covers the configured content tree.
                // Never rewrite entries for an update outside that boundary.
                continue;
            }
            $relative_root = ltrim( substr( $root, strlen( $content ) ), '/\\' );
            $single_file = $type === 'plugin' && dirname( $package ) === '.';
            $prefixes[] = ( $relative_root !== '' ? $relative_root . '/' : '' )
                . ( $single_file ? $package : $slug . '/' );
        }
        $prefixes = array_values( array_unique( $prefixes ) );
        if ( $prefixes === [] ) {
            return [ 'accepted' => false, 'change_count' => 0, 'finding_count' => 0 ];
        }

        $baseline = json_decode( (string) get_option( self::OPTION_BASELINE, '' ), true );
        if ( ! is_array( $baseline ) || $baseline === [] ) {
            return [ 'accepted' => false, 'change_count' => 0, 'finding_count' => 0 ];
        }
        $plugin_dir = Witen_Paths::plugin_directory();
        $current = self::walk_and_hash( WP_CONTENT_DIR, WP_CONTENT_DIR, $plugin_dir );
        $changes = [];
        $scoped_current = [];
        foreach ( $current as $path => $hash ) {
            if ( self::path_has_prefix( $path, $prefixes ) ) {
                $scoped_current[ $path ] = $hash;
                if ( ! isset( $baseline[ $path ] ) || $baseline[ $path ] !== $hash ) {
                    $changes[] = [
                        'path' => $path,
                        'status' => isset( $baseline[ $path ] ) ? 'modified' : 'new',
                        'old_hash' => (string) ( $baseline[ $path ] ?? '' ),
                        'new_hash' => $hash,
                    ];
                }
            }
        }
        foreach ( $baseline as $path => $hash ) {
            if ( self::path_has_prefix( (string) $path, $prefixes ) && ! isset( $current[ $path ] ) ) {
                $changes[] = [ 'path' => $path, 'status' => 'deleted', 'old_hash' => (string) $hash, 'new_hash' => '' ];
            }
        }
        if ( $changes === [] ) {
            return [ 'accepted' => true, 'change_count' => 0, 'finding_count' => 0 ];
        }

        require_once __DIR__ . '/class-malware-scanner.php';
        $findings = Witen_Malware_Scanner::scan_integrity_changes( $changes );
        if ( $findings !== [] ) {
            return [ 'accepted' => false, 'change_count' => count( $changes ), 'finding_count' => count( $findings ) ];
        }

        foreach ( array_keys( $baseline ) as $path ) {
            if ( self::path_has_prefix( (string) $path, $prefixes ) ) {
                unset( $baseline[ $path ] );
            }
        }
        foreach ( $scoped_current as $path => $hash ) {
            $baseline[ $path ] = $hash;
        }
        ksort( $baseline );
        $remaining = array_values( array_filter( self::get_changes(), static function ( array $change ) use ( $prefixes ): bool {
            return ! self::path_has_prefix( $change['path'], $prefixes );
        } ) );
        update_option( self::OPTION_BASELINE, wp_json_encode( $baseline ), false );
        update_option( self::OPTION_CHANGES, wp_json_encode( $remaining ), false );
        update_option( self::OPTION_LAST_SCAN, time(), false );
        self::update_stats( count( $baseline ), count( $remaining ), count( array_filter( $remaining, static fn( array $change ): bool => $change['status'] === 'new' ) ) );

        return [ 'accepted' => true, 'change_count' => count( $changes ), 'finding_count' => 0 ];
    }

    /**
     * @param list<string> $prefixes
     */
    private static function path_has_prefix( string $path, array $prefixes ): bool {
        foreach ( $prefixes as $prefix ) {
            if ( str_ends_with( $prefix, '/' ) ? str_starts_with( $path, $prefix ) : $path === $prefix ) {
                return true;
            }
        }
        return false;
    }

    /**
     * Detect PHP files in the uploads directory, where executable server-side
     * code is not part of a normal WordPress media workflow.
     *
     * @return array<string,list<string>> List of suspicious paths.
     */
    public static function detect_new_php(): array {
        if ( ! defined( 'WP_CONTENT_DIR' ) ) {
            return [];
        }

        $suspicious = [];
        $uploads = wp_upload_dir( null, false );
        $uploads_dir = $uploads['basedir'] ?? '';
        if ( ! empty( $uploads['error'] ) || ! is_string( $uploads_dir ) || $uploads_dir === '' || ! is_dir( $uploads_dir ) ) {
            return [];
        }

        $plugin_dir = Witen_Paths::plugin_directory();

        $hashes = self::walk_and_hash_unrestricted( $uploads_dir, $uploads_dir, $plugin_dir );
        ksort( $hashes );
        $suspicious['uploads'] = array_keys( $hashes );

        return array_filter( $suspicious, function ( $files ) {
            return ! empty( $files );
        } );
    }

    /**
     * Walk directory and hash all .php files without the full exclusion logic,
     * but still skip the plugin's own directory.
     * @return array<string,string|false>
     */
    private static function walk_and_hash_unrestricted( string $dir, string $base, string $plugin_dir ): array {
        $hashes = [];
        $items  = @scandir( $dir );
        if ( ! is_array( $items ) ) {
            return $hashes;
        }

        foreach ( $items as $item ) {
            if ( $item === '.' || $item === '..' ) {
                continue;
            }

            $full_path = $dir . '/' . $item;

            if ( is_link( $full_path ) ) {
                self::log_skipped_symlink( $full_path );
                continue;
            }

            if ( is_dir( $full_path ) ) {
                if ( Witen_Paths::within( $full_path, $plugin_dir ) ) {
                    continue;
                }
                $hashes = array_merge(
                    $hashes,
                    self::walk_and_hash_unrestricted( $full_path, $base, $plugin_dir )
                );
            } elseif ( strtolower( substr( $item, -4 ) ) === '.php' ) {
                $rel_path = substr( $full_path, strlen( $base ) + 1 );
                $hashes[ $rel_path ] = md5_file( $full_path );
            }
        }

        return $hashes;
    }

    /**
     * Get scan statistics for display.
     *
     * @return array{total_php:int,changed:int,new:int,last_scan:int,has_baseline:bool} {total_php, changed, new, last_scan, has_baseline}
     */
    public static function get_stats(): array {
        $stats = get_option( self::OPTION_STATS, [] );
        if ( ! is_array( $stats ) ) {
            $stats = [];
        }

        return [
            'total_php'    => (int) ( $stats['total_php'] ?? 0 ),
            'changed'      => (int) ( $stats['changed'] ?? 0 ),
            'new'          => (int) ( $stats['new'] ?? 0 ),
            'last_scan'    => (int) get_option( self::OPTION_LAST_SCAN, 0 ),
            'has_baseline' => get_option( self::OPTION_BASELINE, '' ) !== '',
        ];
    }

    /**
     * Update stats in the options table.
     */
    private static function update_stats( int $total_php, int $changed, int $new ): void {
        update_option( self::OPTION_STATS, [
            'total_php' => $total_php,
            'changed'   => $changed,
            'new'       => $new,
        ], false );
    }

    // ----------------------------------------------------------------
    // Automated scanning (Action Scheduler or loopback fallback)
    // ----------------------------------------------------------------

    /**
     * Schedule a recurring daily file integrity scan.
     * Safe to call multiple times — duplicates are prevented.
     */
    public static function schedule_daily_scans(): void {
        // Build baseline if one doesn't exist yet.
        if ( get_option( self::OPTION_BASELINE, '' ) === '' ) {
            self::build_baseline();
        }

        Witen_Scheduler::schedule_daily(
            self::SCAN_HOOK,
            [ __CLASS__, 'run_scheduled_scan' ],
            '03:00:00',
            'witen'
        );
    }

    /**
     * Handler for the scheduled scan action. Compares current file state
     * against the baseline and logs any changes.
     */
    public static function run_scheduled_scan(): void {
        if ( get_option( self::OPTION_BASELINE, '' ) === '' ) {
            self::build_baseline();
            return;
        }

        $changes = self::scan();

        if ( ! empty( $changes ) ) {
            require_once __DIR__ . '/class-malware-scanner.php';
            Witen_Malware_Scanner::scan_integrity_changes( $changes );
        }

        if ( ! empty( $changes ) && class_exists( 'Witen_Audit_Log' ) ) {
            Witen_Audit_Log::log(
                'scan_completed',
                sprintf( 'Scheduled file integrity scan found %d changes', count( $changes ) ),
                [ 'severity' => 'warning', 'change_count' => count( $changes ) ]
            );
        }
    }

    /**
     * Remove all scheduled file integrity scans.
     */
    public static function unschedule_scans(): void {
        Witen_Scheduler::unschedule( self::SCAN_HOOK, 'witen' );
    }

    /**
     * Get the Unix timestamp of the next scheduled scan, or 0 if none.
     *
     * @return int
     */
    public static function get_next_scheduled_time(): int {
        return Witen_Scheduler::get_next_scheduled_time( self::SCAN_HOOK, 'witen' );
    }

    /**
     * Record a skipped symlink so admins can see out-of-tree links the
     * integrity scanner refused to follow. Silent when the audit log is
     * unavailable.
     */
    private static function log_skipped_symlink( string $full_path ): void {
        if ( ! class_exists( 'Witen_Audit_Log' ) ) {
            return;
        }
        Witen_Audit_Log::log(
            'symlink_skipped',
            'File integrity scanner skipped symlink during directory walk.',
            [ 'severity' => 'info', 'path' => $full_path ]
        );
    }
}
