<?php

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

final class Witen_Sensor_Enrollment {
    const CREDENTIAL_OPTION = 'witen_sensor_credential';
    const SENSOR_ID_OPTION  = 'witen_enrolled_sensor_id';
    const TOKEN_OPTION      = 'witen_enrollment_token';
    const LOCK_OPTION       = 'witen_enrollment_lock';
    const LOCK_TTL_SEC      = 30;

    public static function resolve( string $collector_url, string $sensor_id ): string {
        $configured = defined( 'WITEN_SENSOR_CREDENTIAL' )
            ? trim( (string) WITEN_SENSOR_CREDENTIAL )
            : trim( (string) get_option( self::CREDENTIAL_OPTION, '' ) );
        if ( $configured !== '' ) {
            self::assert_sensor_credential( $configured );
            return $configured;
        }

        $legacy = defined( 'WITEN_API_KEY' )
            ? trim( (string) WITEN_API_KEY )
            : trim( (string) get_option( 'witen_api_key_override', '' ) );
        if ( $legacy !== '' ) {
            if ( strpos( $legacy, 'wts-' ) !== 0 ) {
                throw new InvalidArgumentException(
                    'WITEN_API_KEY is no longer accepted for collector access. Configure a WITEN_ENROLLMENT_TOKEN.'
                );
            }
            update_option( self::CREDENTIAL_OPTION, $legacy, false );
            delete_option( 'witen_api_key_override' );
            return $legacy;
        }

        // Enrollment is network I/O and must never run while WordPress is
        // serving an ordinary visitor or administrator page. The background
        // maintenance worker calls exchange_pending() explicitly.
        return '';
    }

    public static function exchange_pending( string $collector_url, string $sensor_id ): string {
        $configured = self::resolve( $collector_url, $sensor_id );
        if ( $configured !== '' ) {
            return $configured;
        }

        $token = defined( 'WITEN_ENROLLMENT_TOKEN' )
            ? trim( (string) WITEN_ENROLLMENT_TOKEN )
            : trim( (string) get_option( self::TOKEN_OPTION, '' ) );
        if ( $token === '' ) {
            return '';
        }
        if ( strpos( $token, 'wte-' ) !== 0 || strlen( $token ) > 128 ) {
            throw new InvalidArgumentException( 'Invalid Witen enrollment token.' );
        }
        if ( $collector_url === '' || $sensor_id === '' ) {
            throw new InvalidArgumentException(
                'Collector URL and site ID are required for Witen enrollment.'
            );
        }
        if ( ! preg_match( '/^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/', $sensor_id ) ) {
            throw new InvalidArgumentException( 'Invalid Witen site ID for enrollment.' );
        }
        $scheme = strtolower( (string) wp_parse_url( $collector_url, PHP_URL_SCHEME ) );
        $host   = strtolower( (string) wp_parse_url( $collector_url, PHP_URL_HOST ) );
        if ( $scheme !== 'https' && ! in_array( $host, [ 'localhost', '127.0.0.1', '::1' ], true ) ) {
            throw new InvalidArgumentException( 'Witen enrollment requires HTTPS outside loopback.' );
        }

        $lock_token = self::acquire_lock();
        if ( $lock_token === null ) {
            return '';
        }

        try {
            // Another worker may have completed enrollment before this worker
            // acquired the lock. Re-read both values inside the critical
            // section so a one-time token is never exchanged concurrently.
            $configured = self::resolve( $collector_url, $sensor_id );
            if ( $configured !== '' ) {
                return $configured;
            }
            if ( ! defined( 'WITEN_ENROLLMENT_TOKEN' ) ) {
                $token = trim( (string) get_option( self::TOKEN_OPTION, '' ) );
                if ( $token === '' ) {
                    return '';
                }
            }

            $body = wp_json_encode( [ 'enrollment_token' => $token, 'sensor_id' => $sensor_id ] );
            if ( $body === false ) {
                throw new RuntimeException( 'Could not encode the Witen enrollment request.' );
            }
            $response = wp_remote_post(
                rtrim( $collector_url, '/' ) . '/api/v1/enrollments/exchange',
                [
                    'timeout'     => 15,
                    'redirection' => 0,
                    'headers'     => [ 'Content-Type' => 'application/json' ],
                    'body'        => $body,
                ]
            );
            if ( is_wp_error( $response ) ) {
                throw new RuntimeException( 'Witen enrollment request failed.' );
            }
            if ( (int) wp_remote_retrieve_response_code( $response ) !== 201 ) {
                throw new RuntimeException( 'Witen enrollment token was rejected.' );
            }
            $decoded = json_decode( (string) wp_remote_retrieve_body( $response ), true );
            $credential = is_array( $decoded ) && is_string( $decoded['sensor_credential'] ?? null )
                ? trim( $decoded['sensor_credential'] )
                : '';
            self::assert_sensor_credential( $credential );

            update_option( self::CREDENTIAL_OPTION, $credential, false );
            update_option( self::SENSOR_ID_OPTION, $sensor_id, false );
            delete_option( self::TOKEN_OPTION );
            return $credential;
        } finally {
            self::release_lock( $lock_token );
        }
    }

    private static function acquire_lock(): ?string {
        $lock_token = bin2hex( random_bytes( 16 ) );
        $value = [
            'token'   => $lock_token,
            'expires' => time() + self::LOCK_TTL_SEC,
        ];
        if ( self::try_add_lock( $value ) ) {
            return $lock_token;
        }

        $held = get_option( self::LOCK_OPTION, [] );
        if ( is_array( $held ) && (int) ( $held['expires'] ?? 0 ) < time() ) {
            delete_option( self::LOCK_OPTION );
            if ( self::try_add_lock( $value ) ) {
                return $lock_token;
            }
        }
        return null;
    }

    /**
     * WordPress option insertion is an atomic database mutation. Keep it
     * behind an explicitly impure boundary so static analysis does not cache
     * the first result across stale-lock deletion.
     *
     * @param array{token:string,expires:int} $value
     * @phpstan-impure
     */
    private static function try_add_lock( array $value ): bool {
        return add_option( self::LOCK_OPTION, $value, '', false );
    }

    private static function release_lock( string $lock_token ): void {
        $held = get_option( self::LOCK_OPTION, [] );
        if ( is_array( $held )
            && hash_equals( $lock_token, (string) ( $held['token'] ?? '' ) )
        ) {
            delete_option( self::LOCK_OPTION );
        }
    }

    private static function assert_sensor_credential( string $credential ): void {
        if ( strpos( $credential, 'wts-' ) !== 0
            || strlen( $credential ) > 128
            || preg_match( '/[\x00-\x20\x7f]/', $credential )
        ) {
            throw new UnexpectedValueException( 'Invalid Witen sensor credential.' );
        }
    }
}
