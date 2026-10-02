<?php
/**
 * Witen Scheduler — unified scheduling that prefers Action Scheduler when
 * available, with a non-blocking loopback fallback.
 *
 * The loopback fallback avoids the WP-Cron page-load performance problem:
 * the cron event fires a lightweight, non-blocking HTTP request to
 * admin-ajax.php. The actual heavy scan runs in that separate request.
 *
 * @package Witen
 * @since   0.4.1
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

require_once __DIR__ . '/class-scheduler-policy.php';

class Witen_Scheduler {

    const LOOPBACK_ACTION = 'witen_loopback_scan';

    /**
     * Check whether Action Scheduler is available.
     */
    public static function has_action_scheduler(): bool {
        return function_exists( 'as_schedule_recurring_action' );
    }

    /**
     * Schedule a recurring daily action.
     *
     * @param string   $hook       Action hook name.
     * @param callable $callback   Callable to invoke when the action fires.
     * @param string   $hour_str   Time string like "03:00:00" for the first run.
     * @param string   $group      Action Scheduler group name.
     */
    public static function schedule_daily(
        string $hook,
        callable $callback,
        string $hour_str = '03:00:00',
        string $group = 'witen'
    ): void {
        if ( self::has_action_scheduler() ) {
            if ( as_has_scheduled_action( $hook ) ) {
                return;
            }

            $first = ( new Witen_Scheduler_Policy() )->next_daily_run( current_time( 'timestamp', true ), $hour_str );

            as_schedule_recurring_action( $first, DAY_IN_SECONDS, $hook, [], $group );

            if ( class_exists( 'Witen_Audit_Log' ) ) {
                Witen_Audit_Log::log(
                    'scan_scheduled',
                    "Scheduled {$hook} via Action Scheduler",
                    [ 'severity' => 'info', 'hook' => $hook, 'next_run' => $first ]
                );
            }
            return;
        }

        // Loopback fallback: schedule a lightweight WP-Cron event that will
        // fire a non-blocking HTTP request to admin-ajax.php.
        if ( ! wp_next_scheduled( $hook ) ) {
            $first = ( new Witen_Scheduler_Policy() )->next_daily_run( current_time( 'timestamp', true ), $hour_str );

            wp_schedule_event( $first, 'daily', $hook );

            // Record the hook in the whitelist so the loopback handler knows
            // it was scheduled by Witen. The actual callable is NEVER stored
            // in the DB — it is resolved from a hard-coded dispatch map in
            // handle_loopback() to eliminate an option-write RCE primitive.
            $scheduled = get_option( 'witen_loopback_callbacks', [] );
            if ( ! is_array( $scheduled ) ) {
                $scheduled = [];
            }
            $scheduled[ $hook ] = true;
            update_option( 'witen_loopback_callbacks', $scheduled, false );

            if ( class_exists( 'Witen_Audit_Log' ) ) {
                Witen_Audit_Log::log(
                    'scan_scheduled',
                    "Scheduled {$hook} via WP-Cron loopback",
                    [ 'severity' => 'info', 'hook' => $hook, 'next_run' => $first ]
                );
            }
        }
    }

    /**
     * Hard-coded dispatch map from scheduled hook name to its PHP handler.
     *
     * Storing callables in a DB option created an RCE primitive: any future
     * option-write bug (SQLi, options injection, etc.) would become direct
     * remote code execution. The hook name is the only thing read from the
     * DB; the callable is resolved here in code.
     * @return array<string,array{0:string,1:string}>
     */
    private static function loopback_handlers(): array {
        return ( new Witen_Scheduler_Policy() )->handlers();
    }

    /**
     * WP-Cron handler: fires a non-blocking loopback request to admin-ajax.php
     * so the actual scan runs in a separate request context.
     *
     * This is the add_action callback registered for each scheduled hook.
     * It must be public so WordPress can call it from the cron system.
     *
     * @param string $hook The scheduled hook name.
     */
    public static function fire_loopback( string $hook ): void {
        $scheduled = get_option( 'witen_loopback_callbacks', [] );
        if ( ! is_array( $scheduled ) || ! isset( $scheduled[ $hook ] ) ) {
            return;
        }
        // Only hooks with a hard-coded handler are eligible to fire.
        $handlers = self::loopback_handlers();
        if ( ! isset( $handlers[ $hook ] ) ) {
            return;
        }

        // Generate a one-time secret token to authenticate the loopback.
        $token = wp_generate_password( 32, false );
        update_option( 'witen_loopback_token_' . $hook, $token, false );

        $ajax_url = admin_url( 'admin-ajax.php' );
        $body = [
            'action' => self::LOOPBACK_ACTION,
            'hook'   => $hook,
            'token'  => $token,
        ];

        // Non-blocking: timeout of 0.01 means "send and forget".
        wp_remote_post( $ajax_url, [
            'timeout'   => 0.01,
            'blocking'  => false,
            // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- this is WordPress core's documented loopback SSL filter.
            'sslverify' => apply_filters( 'https_local_ssl_verify', false ),
            'body'      => $body,
            'headers'   => [ 'X-Witen-Loopback' => '1' ],
        ] );
    }

    /**
     * Admin-ajax handler for the loopback request. Validates the token,
     * invokes the stored callback, then cleans up.
     */
    public static function handle_loopback(): void {
        // This internal endpoint uses a single-use, timing-safe token instead of a user-session nonce.
        // phpcs:disable WordPress.Security.NonceVerification.Missing
        if ( ! isset( $_POST['hook'], $_POST['token'] ) || ! is_string( $_POST['hook'] ) || ! is_string( $_POST['token'] ) ) {
            wp_die( 'Forbidden', 403 );
        }

        $hook  = sanitize_text_field( wp_unslash( $_POST['hook'] ) );
        $token = sanitize_text_field( wp_unslash( $_POST['token'] ) );
        // phpcs:enable WordPress.Security.NonceVerification.Missing

        $scheduled = get_option( 'witen_loopback_callbacks', [] );
        $stored = get_option( 'witen_loopback_token_' . $hook, '' );
        $handlers = self::loopback_handlers();
        if ( ! ( new Witen_Scheduler_Policy() )->authorize( $scheduled, $hook, is_string( $stored ) ? $stored : '', $token ) ) {
            wp_die( 'Forbidden', 403 );
        }

        // Invalidate only after every authorization condition succeeds.
        if ( ! delete_option( 'witen_loopback_token_' . $hook ) ) {
            wp_die( 'Forbidden', 403 );
        }

        $callback = $handlers[ $hook ];
        if ( ! is_callable( $callback ) ) {
            if ( class_exists( 'Witen_Audit_Log' ) ) {
                Witen_Audit_Log::log(
                    'loopback_scan_failed',
                    "Loopback scan {$hook} handler is not callable.",
                    [ 'severity' => 'error', 'hook' => $hook ]
                );
            }
            wp_die( 'Forbidden', 403 );
        }

        // Give the scan a generous time budget.
        if ( function_exists( 'set_time_limit' ) && ! ini_get( 'safe_mode' ) ) {
            // phpcs:ignore Squiz.PHP.DiscouragedFunctions.Discouraged -- bounded background scans need time beyond the front-end request limit.
            @set_time_limit( 300 );
        }

        // Prevent the loopback request from triggering another cron spawn.
        if ( ! defined( 'DOING_CRON' ) ) {
            // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedConstantFound -- DOING_CRON is a WordPress core constant.
            define( 'DOING_CRON', true );
        }

        try {
            call_user_func( $callback );
        } catch ( \Throwable $e ) {
            if ( class_exists( 'Witen_Audit_Log' ) ) {
                Witen_Audit_Log::log(
                    'loopback_scan_failed',
                    "Loopback scan {$hook} failed: " . $e->getMessage(),
                    [ 'severity' => 'error' ]
                );
            }
        }

        wp_die( '1', 200 );
    }

    /**
     * Unschedule a recurring action from whichever scheduler is active.
     *
     * @param string $hook  Action hook name.
     * @param string $group Action Scheduler group name.
     */
    public static function unschedule( string $hook, string $group = 'witen' ): void {
        $use_action_scheduler = self::has_action_scheduler();
        if ( $use_action_scheduler && function_exists( 'is_multisite' ) && is_multisite() && ms_is_switched() ) {
            // A newly created, unvisited site has no Action Scheduler tables.
            // Do not initialize another plugin's schema just to deactivate.
            global $wpdb;
            $table = $wpdb->prefix . 'actionscheduler_actions';
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- check switched-site storage before calling the scheduler API.
            $use_action_scheduler = $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $wpdb->esc_like( $table ) ) ) === $table;
        }
        if ( $use_action_scheduler ) {
            if ( function_exists( 'as_unschedule_all_actions' ) ) {
                as_unschedule_all_actions( $hook, [], $group );
            }
        }

        // WP-Cron fallback.
        if ( function_exists( 'wp_clear_scheduled_hook' ) ) {
            wp_clear_scheduled_hook( $hook );
        } elseif ( function_exists( 'wp_next_scheduled' ) && function_exists( 'wp_unschedule_event' ) ) {
            $timestamp = wp_next_scheduled( $hook );
            if ( $timestamp ) {
                wp_unschedule_event( $timestamp, $hook );
            }
        }

        // Clean up loopback state.
        delete_option( 'witen_loopback_token_' . $hook );

        $callbacks = get_option( 'witen_loopback_callbacks', [] );
        if ( is_array( $callbacks ) ) {
            unset( $callbacks[ $hook ] );
            update_option( 'witen_loopback_callbacks', $callbacks, false );
        }
    }

    /**
     * Get the Unix timestamp of the next scheduled run, or 0 if none.
     *
     * @param string $hook  Action hook name.
     * @param string $group Action Scheduler group name.
     * @return int
     */
    public static function get_next_scheduled_time( string $hook, string $group = 'witen' ): int {
        if ( self::has_action_scheduler() ) {
            if ( function_exists( 'as_next_scheduled_action' ) ) {
                $next = as_next_scheduled_action( $hook, [], $group );
                return is_int( $next ) && $next > 0 ? $next : 0;
            }
            return 0;
        }

        $next = wp_next_scheduled( $hook );
        return $next ? (int) $next : 0;
    }
}
