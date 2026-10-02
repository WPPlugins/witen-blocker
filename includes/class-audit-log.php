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
        $username = $context['username'] ?? '';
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

        if ( $type !== '' ) {
            $query = $wpdb->prepare(
                'SELECT * FROM %i WHERE event_type = %s ORDER BY created_at DESC LIMIT %d OFFSET %d',
                self::get_table_name(),
                $type,
                $limit,
                $offset
            );
        } else {
            $query = $wpdb->prepare(
                'SELECT * FROM %i ORDER BY created_at DESC LIMIT %d OFFSET %d',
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
