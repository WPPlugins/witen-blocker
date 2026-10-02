<?php
/**
 * Normalize and bound collector events before durable queueing.
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

final class Witen_Event_Normalizer {
    /**
     * @param array<string,mixed> $event
     * @param array<string,mixed> $server
     * @return array<string,mixed>|null
     */
    public function normalize( array $event, array $server ): ?array {
        $ip = $this->text( $event['ip'] ?? '' );
        $ip = trim( $ip ?? '' );
        if ( ! filter_var( $ip, FILTER_VALIDATE_IP ) ) {
            return null;
        }
        $source = $this->bounded_text( $event['source'] ?? 'wordpress-plugin', 64 );
        if ( $source === 'wordpress' ) {
            $source = 'wordpress-plugin';
        }
        $category = $this->bounded_text( $event['category'] ?? '', 128 );
        if ( $source === '' || $category === '' ) {
            return null;
        }

        $uri = $this->text( $event['request_uri'] ?? ( $server['REQUEST_URI'] ?? '/' ) ) ?? '/';
        $path = explode( '?', $uri, 2 )[0];
        $path = str_starts_with( $path, '/' ) ? preg_replace( '#/+#', '/', $path ) : '/';
        $event['ip'] = $ip;
        $event['source'] = $source;
        $event['category'] = $category;
        $event['outcome'] ??= \Witen\ReportedOutcome::observed();
        try {
            \Witen\ReportedOutcome::validateEvent( $event );
        } catch ( \InvalidArgumentException $error ) {
            return null;
        }
        $event['request_uri'] = substr( is_string( $path ) ? $path : '/', 0, 2048 );
        $event['request_method'] = $this->bounded_text( $event['request_method'] ?? ( $server['REQUEST_METHOD'] ?? 'GET' ), 16 );
        $event['user_agent'] = $this->bounded_text( $event['user_agent'] ?? ( $server['HTTP_USER_AGENT'] ?? '' ), 512 );

        foreach ( [ 'username' => 191, 'server_name' => 255, 'block_reason' => 128, 'raw_line' => 512 ] as $field => $limit ) {
            if ( array_key_exists( $field, $event ) ) {
                $event[ $field ] = $this->bounded_text( $event[ $field ], $limit );
            }
        }
        if ( isset( $event['event_id'] ) && ( ! is_string( $event['event_id'] ) || ! preg_match( '/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i', $event['event_id'] ) ) ) {
            unset( $event['event_id'] );
        }
        if ( isset( $event['status_code'] ) ) {
            $event['status_code'] = is_scalar( $event['status_code'] ) ? max( 0, min( 599, (int) $event['status_code'] ) ) : 0;
        }
		$event['classifier_hits'] = $this->semantic_evidence( $event['classifier_hits'] ?? [] );
		if ( isset( $event['enforcement_request'] ) ) {
			$request = is_array( $event['enforcement_request'] ) ? $event['enforcement_request'] : [];
			if ( ( $request['action'] ?? '' ) !== 'block' || ( $request['reason'] ?? '' ) !== 'wordpress_login_threshold' ) {
				unset( $event['enforcement_request'] );
			} else {
				$event['enforcement_request'] = [ 'action' => 'block', 'reason' => 'wordpress_login_threshold', 'duration_sec' => max( 1, min( 86400, (int) ( $request['duration_sec'] ?? 3600 ) ) ), 'confidence' => 1.0 ];
			}
		}
        return $event;
    }

	/**
	 * @return array<int,array{classifier:string,confidence:float,attributes:array<string,string>}>
	 * @param mixed $hits
	 */
	private function semantic_evidence( $hits ): array {
		if ( ! is_array( $hits ) ) { return []; }
		$normalized = [];
		foreach ( array_slice( $hits, 0, 32 ) as $hit ) {
			if ( ! is_array( $hit ) ) { continue; }
			$classifier = $this->bounded_text( $hit['classifier'] ?? '', 64 );
			if ( $classifier === '' ) { continue; }
			$attributes = [];
			if ( isset( $hit['attributes'] ) && is_array( $hit['attributes'] ) ) {
				foreach ( array_slice( $hit['attributes'], 0, 16, true ) as $key => $value ) {
					$key = $this->bounded_text( $key, 64 );
					if ( $key !== '' ) { $attributes[ $key ] = $this->bounded_text( $value, 256 ); }
				}
			}
			$normalized[] = [ 'classifier' => $classifier, 'confidence' => max( 0.0, min( 1.0, (float) ( $hit['confidence'] ?? 0 ) ) ), 'attributes' => $attributes ];
		}
		return $normalized;
	}

    /**
     * @param mixed $value
     */
    private function bounded_text( $value, int $limit ): string {
        return substr( sanitize_text_field( $this->text( $value ) ?? '' ), 0, $limit );
    }

    /**
     * @param mixed $value
     */
    private function text( $value ): ?string {
        return is_scalar( $value ) || $value === null ? (string) $value : null;
    }
}
