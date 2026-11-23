<?php
/** Crawler content-use preferences for the root robots.txt. */
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class Witen_Crawler_Robots {
	const TOKENS = [ 'Google-Extended', 'Applebot-Extended' ];
	const OPTION = 'witen_crawler_robots';
	const CHECK = 'witen_crawler_robots_check';

	/** @return list<string> */
	public static function selected(): array {
		$value = get_option( self::OPTION, [] );
		return is_array( $value ) ? array_values( array_intersect( self::TOKENS, $value ) ) : [];
	}

	public static function render( string $text ): string {
		foreach ( self::selected() as $token ) {
			$text = rtrim( $text ) . "\n\nUser-agent: " . $token . "\nDisallow: /\n";
		}
		return $text;
	}

	/** Find explicit whole-site exclusions; existing path exceptions matter. */
	public static function status( string $body, string $token ): string {
		$agents = [];
		$rules = false;
		$seen = false;
		$denied = false;
		$exception = false;
		foreach ( preg_split( '/\r\n|\r|\n/', ltrim( $body, "\xEF\xBB\xBF" ) ) ?: [] as $line ) {
			$line = trim( explode( '#', $line, 2 )[0] );
			$parts = explode( ':', $line, 2 );
			if ( count( $parts ) !== 2 ) {
				continue;
			}
			$field = strtolower( trim( $parts[0] ) );
			$value = trim( $parts[1] );
			if ( $field === 'user-agent' ) {
				if ( $rules ) {
					$agents = [];
					$rules = false;
				}
				$agents[] = strtolower( $value );
				continue;
			}
			if ( ! in_array( $field, [ 'allow', 'disallow' ], true ) ) {
				continue;
			}
			$rules = true;
			if ( ! in_array( strtolower( $token ), $agents, true ) ) {
				continue;
			}
			$seen = true;
			$denied = $denied || ( $field === 'disallow' && in_array( $value, [ '/', '/*' ], true ) );
			$exception = $exception || ( $field === 'allow' && $value !== '' );
		}
		if ( $denied ) {
			return $exception ? 'Site-wide directive with Allow rules' : 'Site-wide directive present';
		}
		return $seen ? 'Other explicit rules present' : 'No explicit directive';
	}

	public static function public_url(): string {
		$parts = wp_parse_url( home_url( '/' ) );
		if ( ! is_array( $parts ) || empty( $parts['host'] ) || ! in_array( $parts['scheme'] ?? '', [ 'http', 'https' ], true ) ) {
			return '';
		}
		return $parts['scheme'] . '://' . $parts['host'] . ( isset( $parts['port'] ) ? ':' . $parts['port'] : '' ) . '/robots.txt';
	}

	/** @return array<string,mixed> */
	public static function check(): array {
		$url = self::public_url();
		$result = [ 'url' => $url, 'time' => time(), 'status' => [] ];
		$response = $url === '' ? null : wp_safe_remote_get( $url, [ 'timeout' => 5, 'redirection' => 5, 'limit_response_size' => 512001 ] );
		$code = is_array( $response ) ? (int) wp_remote_retrieve_response_code( $response ) : 0;
		if ( $code !== 200 ) {
			$result['error'] = $code ? sprintf( 'Public robots.txt returned HTTP %d.', $code ) : 'Public robots.txt could not be reached.';
		} else {
			$body = (string) wp_remote_retrieve_body( $response );
			$header = wp_remote_retrieve_header( $response, 'content-type' );
			$type = strtolower( is_array( $header ) ? implode( ',', $header ) : $header );
			if ( strlen( $body ) > 512000 || str_contains( $type, 'html' ) || str_starts_with( ltrim( $body ), '<' ) ) {
				$result['error'] = 'The public response was HTML or exceeded 500 KiB.';
			} else {
				foreach ( self::TOKENS as $token ) {
					$result['status'][ $token ] = self::status( $body, $token );
				}
			}
		}
		set_transient( self::CHECK, $result, DAY_IN_SECONDS );
		return $result;
	}
}
