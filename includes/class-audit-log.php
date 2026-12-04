<?php
/**
 * Witen Audit Log — persistent event logging to a custom database table.
 *
 * @package Witen
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

class Witen_Audit_Log {

    const TABLE_NAME = 'witen_audit_log';

    /** Rows older than this are deleted by background maintenance. */
    const RETENTION_DAYS = 90;
    /** Most rows kept, whatever their age. An attack can write thousands a day. */
    const MAX_ROWS = 50000;
    /** Rows deleted per statement, so one prune never holds the table for long. */
    const PRUNE_BATCH = 5000;
    /** Statements per prune. What is left waits for the next maintenance run. */
    const PRUNE_MAX_BATCHES = 10;
    /** A finished prune is not repeated for this long. */
    const PRUNE_INTERVAL_SEC = DAY_IN_SECONDS;
    const PRUNE_OPTION = 'witen_audit_log_pruned';
    /** Rows shown per page of the activity log. */
    const PAGE_SIZE = 50;

    private static function get_table_name(): string {
        global $wpdb;
        if ( ! isset( $wpdb ) ) {
            return 'witen_audit_log';
        }
        return $wpdb->prefix . self::TABLE_NAME;
    }

    private static function has_db(): bool {
        global $wpdb;
        return isset( $wpdb ) && method_exists( $wpdb, 'insert' );
    }

    /**
     * Create the audit log table. Call on plugin activation.
     */
    public static function install(): bool {
        if ( ! self::has_db() ) {
            return false;
        }
        global $wpdb;

        $table_name      = self::get_table_name();
        $charset_collate = $wpdb->get_charset_collate();

        $sql = "CREATE TABLE {$table_name} (
            id BIGINT(20) UNSIGNED NOT NULL AUTO_INCREMENT,
            event_type VARCHAR(50) NOT NULL,
            severity VARCHAR(20) DEFAULT 'info',
            ip VARCHAR(45) DEFAULT '',
            username VARCHAR(100) DEFAULT '',
            message TEXT NOT NULL,
            details TEXT DEFAULT '',
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
            PRIMARY KEY  (id),
            KEY idx_type (event_type),
            KEY idx_created (created_at),
            KEY idx_ip (ip)
        ) {$charset_collate};";

        if ( ! function_exists( 'dbDelta' ) ) {
            require_once ABSPATH . 'wp-admin/includes/upgrade.php';
        }

        dbDelta( $sql );
        // A failed schema creation must remain retryable on the next request.
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- verify installation before recording schema version.
        if ( $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $wpdb->esc_like( $table_name ) ) ) !== $table_name ) { return false; }

        $option_key = 'witen_audit_log_db_version';
        if ( get_option( $option_key ) !== '1.0.0' ) {
            update_option( $option_key, '1.0.0', false );
        }
        return true;
    }

    /**
     * Log an event to the audit table.
     *
     * @param string $event_type Event category (login_success, ip_blocked, etc.)
     * @param string $message    Human-readable message.
     * @param array<string,mixed> $context    Optional metadata: username, severity, custom keys.
     */
    public static function log( string $event_type, string $message, array $context = [] ): void {
        if ( ! self::has_db() ) {
            return;
        }
        global $wpdb;

        $ip       = self::extract_ip();
        // A caller that says nothing about who acted gets the signed-in user, so a settings change
        // names the administrator who made it. A caller that passes a username, even an empty one
        // (a failed sign-in for a name that is not an account), is taken at its word.
        $username = array_key_exists( 'username', $context ) ? (string) $context['username'] : self::signed_in_login();
        $severity = $context['severity'] ?? 'info';

        unset( $context['username'], $context['severity'] );

        $details = ! empty( $context ) ? wp_json_encode( $context ) : '';

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery -- append-only plugin audit table has no applicable WordPress API.
        $wpdb->insert(
            self::get_table_name(),
            [
                'event_type' => $event_type,
                'severity'   => $severity,
                'ip'         => $ip,
                'username'   => $username,
                'message'    => $message,
                'details'    => $details,
            ],
            [ '%s', '%s', '%s', '%s', '%s', '%s' ]
        );
    }

    /** The signed-in user's login name, or '' for a visitor, a cron run, or WP-CLI without a user. */
    private static function signed_in_login(): string {
        if ( ! function_exists( 'wp_get_current_user' ) ) {
            return '';
        }
        $user = wp_get_current_user();
        return $user instanceof \WP_User && $user->ID > 0 ? (string) $user->user_login : '';
    }

    /**
     * Get paginated events ordered by newest first.
     *
     * @param int    $limit
     * @param string $type  Filter by event_type (empty = all).
     * @param int    $offset
     * @return list<array<string,mixed>>
     */
    public static function get_events( int $limit = 100, string $type = '', int $offset = 0 ): array {
        if ( ! self::has_db() ) {
            return [];
        }
        global $wpdb;
        $limit  = max( 1, min( 500, $limit ) );
        $offset = max( 0, $offset );

        if ( $type !== '' ) {
            $query = $wpdb->prepare(
                'SELECT * FROM %i WHERE event_type = %s ORDER BY id DESC LIMIT %d OFFSET %d',
                self::get_table_name(),
                $type,
                $limit,
                $offset
            );
        } else {
            $query = $wpdb->prepare(
                'SELECT * FROM %i ORDER BY id DESC LIMIT %d OFFSET %d',
                self::get_table_name(),
                $limit,
                $offset
            );
        }
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.NotPrepared -- query is prepared in both branches above
        $results = $wpdb->get_results( $query, ARRAY_A );
        return is_array( $results ) ? array_values( array_filter( $results, 'is_array' ) ) : [];
    }

    /**
     * Review recent My Account refusals using the form marker stored with each audit record.
     * The extra row distinguishes a full sample from a truncated one.
     *
     * @return array{total:int, truncated:bool, repeat_addresses:int, recent:list<array{at:string,ip:string,reasons:list<string>}>}|null
     */
    public static function woocommerce_signup_review(): ?array {
        if ( ! self::has_db() ) {
            return null;
        }
        global $wpdb;
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- bounded administrator report on the plugin's audit table.
        $rows = $wpdb->get_results( $wpdb->prepare(
            'SELECT created_at, ip, details FROM %i WHERE event_type = %s AND created_at >= DATE_SUB(NOW(), INTERVAL 7 DAY) AND details LIKE %s ORDER BY id DESC LIMIT 101',
            self::get_table_name(), 'signup_spam_blocked', '%"form":"woocommerce"%'
        ), ARRAY_A );
        if ( ! is_array( $rows ) || ! empty( $wpdb->last_error ) ) {
            return null;
        }

        $addresses = [];
        $recent    = [];
        $total     = 0;
        foreach ( $rows as $row ) {
            $details = json_decode( (string) ( $row['details'] ?? '' ), true );
            if ( ! is_array( $details ) || ( $details['form'] ?? '' ) !== 'woocommerce' ) {
                continue;
            }
            if ( ++$total > 100 ) {
                break;
            }
            $ip = (string) ( $row['ip'] ?? '' );
            if ( filter_var( $ip, FILTER_VALIDATE_IP ) !== false ) {
                $addresses[ $ip ] = ( $addresses[ $ip ] ?? 0 ) + 1;
            }
            if ( count( $recent ) < 5 ) {
                $reasons  = is_array( $details['reasons'] ?? null ) ? $details['reasons'] : [];
                $recent[] = [
                    'at'      => (string) ( $row['created_at'] ?? '' ),
                    'ip'      => $ip,
                    'reasons' => array_values( array_filter( Witen_Signup_Spam::CHECKS, static fn( $check ) => in_array( $check, $reasons, true ) ) ),
                ];
            }
        }
        return [
            'total'            => min( $total, 100 ),
            'truncated'        => $total > 100,
            'repeat_addresses' => count( array_filter( $addresses, static fn( $count ) => $count > 1 ) ),
            'recent'           => $recent,
        ];
    }

    /**
     * Count audit events, optionally filtered by type.
     *
     * @param string $type
     * @return int
     */
    public static function get_count( string $type = '' ): int {
        if ( ! self::has_db() ) {
            return 0;
        }
        global $wpdb;

        if ( $type !== '' ) {
            $query = $wpdb->prepare(
                'SELECT COUNT(*) FROM %i WHERE event_type = %s',
                self::get_table_name(),
                $type
            );
        } else {
            $query = $wpdb->prepare( 'SELECT COUNT(*) FROM %i', self::get_table_name() );
        }

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.NotPrepared -- query is prepared in both branches above
        return (int) $wpdb->get_var( $query );
    }

    /**
     * Delete events older than N days.
     *
     * @param int $days
     */
    public static function clear_old( int $days = 90 ): void {
        if ( ! self::has_db() ) {
            return;
        }
        global $wpdb;

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- explicit retention operation
        $wpdb->query( $wpdb->prepare(
            'DELETE FROM %i WHERE created_at < DATE_SUB(NOW(), INTERVAL %d DAY)',
            self::get_table_name(),
            $days
        ) );
    }

    /**
     * The event types that have rows, for the activity log's filter.
     *
     * @return list<string>
     */
    public static function get_types(): array {
        if ( ! self::has_db() ) {
            return [];
        }
        global $wpdb;
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- administrator screen, indexed column
        $rows = $wpdb->get_results( $wpdb->prepare( 'SELECT DISTINCT event_type FROM %i ORDER BY event_type LIMIT 200', self::get_table_name() ), ARRAY_A );
        $types = [];
        foreach ( is_array( $rows ) ? $rows : [] as $row ) {
            if ( is_array( $row ) && is_string( $row['event_type'] ?? null ) && $row['event_type'] !== '' ) {
                $types[] = $row['event_type'];
            }
        }
        return $types;
    }

    /**
     * Keep the log to RETENTION_DAYS and MAX_ROWS. Called from background maintenance; does
     * nothing if it finished within PRUNE_INTERVAL_SEC. Deletes in batches and stops after
     * PRUNE_MAX_BATCHES, leaving the rest for the next run, so the first prune of a table that
     * grew for years cannot stall the site.
     *
     * @return int Rows deleted.
     */
    public static function prune(): int {
        if ( ! self::has_db() ) {
            return 0;
        }
        $now  = time();
        $last = get_option( self::PRUNE_OPTION, 0 );
        $last = is_numeric( $last ) ? (int) $last : 0;
        // A time in the future is not a reason to wait.
        if ( $last <= $now && $now - $last < self::PRUNE_INTERVAL_SEC ) {
            return 0;
        }
        global $wpdb;
        $table   = self::get_table_name();
        $deleted = 0;
        $batches = 0;
        $done    = false;

        while ( $batches < self::PRUNE_MAX_BATCHES ) {
            $batches++;
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- retention of the plugin's own table
            $count = $wpdb->query( $wpdb->prepare(
                'DELETE FROM %i WHERE created_at < DATE_SUB(NOW(), INTERVAL %d DAY) ORDER BY id LIMIT %d',
                $table,
                self::RETENTION_DAYS,
                self::PRUNE_BATCH
            ) );
            if ( ! is_int( $count ) ) {
                return $deleted; // The table is missing or the query failed; try again next run.
            }
            $deleted += $count;
            if ( $count < self::PRUNE_BATCH ) {
                $done = true;
                break;
            }
        }

        while ( $done && $batches < self::PRUNE_MAX_BATCHES ) {
            $batches++;
            // The newest row that is one too many: it and everything before it goes.
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- retention of the plugin's own table
            $cutoff = $wpdb->get_var( $wpdb->prepare( 'SELECT id FROM %i ORDER BY id DESC LIMIT 1 OFFSET %d', $table, self::MAX_ROWS ) );
            if ( ! is_numeric( $cutoff ) || (int) $cutoff <= 0 ) {
                break;
            }
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- retention of the plugin's own table
            $count = $wpdb->query( $wpdb->prepare( 'DELETE FROM %i WHERE id <= %d ORDER BY id LIMIT %d', $table, (int) $cutoff, self::PRUNE_BATCH ) );
            if ( ! is_int( $count ) ) {
                return $deleted;
            }
            $deleted += $count;
            if ( $count < self::PRUNE_BATCH ) {
                break;
            }
            if ( $batches >= self::PRUNE_MAX_BATCHES ) {
                $done = false; // More to delete than one run allows.
            }
        }

        if ( $done ) {
            update_option( self::PRUNE_OPTION, $now, false );
        }
        return $deleted;
    }

    /**
     * Truncate the entire audit log table.
     */
    public static function clear_all(): void {
        if ( ! self::has_db() ) {
            return;
        }
        global $wpdb;

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- explicit administrator purge
        $wpdb->query( $wpdb->prepare( 'DELETE FROM %i', self::get_table_name() ) );
    }

    /**
     * Extract the client IP from server headers.
     *
     * @return string
     */
    private static function extract_ip(): string {
        if ( ! class_exists( 'Witen_Core' ) ) {
            return '';
        }
        $ip = Witen_Core::get_instance()->get_client_ip();
        if ( $ip === '0.0.0.0' ) {
            return '';
        }
        return $ip;
    }
}
