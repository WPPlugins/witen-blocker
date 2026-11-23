<?php
/**
 * Purpose-specific HTTP crawler policy.
 *
 * @package Witen
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class Witen_Crawler_Policy {
	/** @return array<string,mixed> */
	public static function catalog(): array {
		static $catalog = null;
		if ( $catalog === null ) {
			$data = wp_json_file_decode( __DIR__ . '/crawler-policy.json', [ 'associative' => true ] );
			$catalog = is_array( $data ) ? $data : [ 'identities' => [], 'networks' => [] ];
		}
		return $catalog;
	}

	/** @param array<string,mixed> $bots
	 * @return array<string,mixed>
	 */
	public static function expand( array $bots ): array {
		$catalog = self::catalog();
		if ( empty( $catalog['identities'] ) ) {
			return $bots;
		}
		$descriptions = [
			'web_search' => 'Indexes pages for ordinary web search.',
			'ads' => 'Reviews ChatGPT ad landing pages. Blocking can prevent ad approval.',
			'answer_fetch' => 'Retrieves sources for DuckDuckGo AI-assisted answers.',
			'training' => 'Collects content for AI training.',
			'search' => 'Indexes pages for AI search results.',
			'user_fetch' => 'Retrieves a page at a user’s request.',
			'link_preview' => 'Builds previews for links shared on Facebook and other Meta apps.',
			'crawling' => 'Identifies itself as the ByteDance crawler. Blocking matches the declared user agent.',
		];
		foreach ( $catalog['identities'] as $name => $rule ) {
			if ( ! isset( $descriptions[ $rule['purpose'] ] ) ) {
				continue;
			}
			$ranges = $bots[ $name ] ?? $bots[ $rule['network'] ] ?? null;
			if ( $ranges === null ) {
				$ranges = [ 'ipv4' => [], 'ipv6' => [] ];
				foreach ( $catalog['networks'][ $rule['network'] ] ?? [] as $prefix ) {
					$ranges[ strpos( $prefix, ':' ) === false ? 'ipv4' : 'ipv6' ][] = $prefix;
				}
			}
			$bots[ $name ] = [
				'name' => $name, 'key' => $name, 'website' => '',
				'description' => $descriptions[ $rule['purpose'] ] . ' User agent: ' . implode( ', ', $rule['tokens'] ) . '.',
				'category' => [ 'web_search' => 'search_engine', 'ads' => 'crawler', 'link_preview' => 'social' ][ $rule['purpose'] ] ?? 'ai_crawler',
				'authoritative' => false, 'default_allowed' => true, 'default_blocked' => false,
				'ua_patterns' => array_map( static fn( $token ) => '*' . $token . '*', $rule['tokens'] ),
				'rdns_patterns' => [],
				'ipv4' => $rule['proof'] === 'network' ? $ranges['ipv4'] : [],
				'ipv6' => $rule['proof'] === 'network' ? $ranges['ipv6'] : [],
			];
		}
		foreach ( $catalog['identities'] as $rule ) {
			if ( ! empty( $rule['parent'] ) ) {
				unset( $bots[ $rule['parent'] ] );
			}
		}
		unset( $bots['Meta-ExternalAgent'] );
		return $bots;
	}

	/** @param list<string> $names
	 * @return list<string>
	 */
	public static function expand_preferences( array $names ): array {
		$expanded = [];
		foreach ( self::catalog()['identities'] as $name => $rule ) {
			$parent = $rule['legacy_meta'] ? 'Meta-ExternalAgent' : ( $rule['parent'] ?? '' );
			if ( $parent !== '' && in_array( $parent, $names, true ) ) {
				$expanded[ $parent ][] = $name;
			}
		}
		foreach ( $expanded as $parent => $children ) {
			$names = array_merge( array_diff( $names, [ $parent ] ), $children );
		}
		return array_values( array_unique( $names ) );
	}

	/** Verify only candidates for an explicitly configured request denial. */
	public static function verified_baidu( string $ip ): bool {
		if ( ! function_exists( 'gethostbyaddr' ) || ! function_exists( 'dns_get_record' ) || ! filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE ) ) {
			return false;
		}
		$now = time();
		$cache = get_transient( 'witen_baidu_dns' );
		$cache = is_array( $cache ) ? $cache : [];
		if ( isset( $cache[ $ip ] ) && $cache[ $ip ][1] > $now ) {
			return $cache[ $ip ][0];
		}
		$cache = array_filter( $cache, static fn( $row ) => $row[1] > $now );
		if ( count( $cache ) >= 128 ) {
			return false;
		}
		$name = gethostbyaddr( $ip );
		$verified = false;
		if ( is_string( $name ) && self::baidu_host( $name ) ) {
			$records = dns_get_record( rtrim( $name, '.' ) . '.', strpos( $ip, ':' ) === false ? DNS_A : DNS_AAAA );
			$verified = self::baidu_forward_match( $ip, is_array( $records ) ? $records : [] );
		}
		$cache[ $ip ] = [ $verified, $now + ( $verified ? 900 : 60 ) ];
		set_transient( 'witen_baidu_dns', $cache, 900 );
		return $verified;
	}

	/** @param array<int,array<string,mixed>> $records */
	public static function baidu_forward_match( string $ip, array $records ): bool {
		$packed = inet_pton( $ip );
		foreach ( $records as $record ) {
			$address = $record['ip'] ?? $record['ipv6'] ?? '';
			if ( $packed !== false && is_string( $address ) && $address !== '' && inet_pton( $address ) === $packed ) {
				return true;
			}
		}
		return false;
	}

	public static function baidu_host( string $host ): bool {
		$host = strtolower( rtrim( $host, '.' ) );
		return str_ends_with( $host, '.baidu.com' ) || str_ends_with( $host, '.baidu.jp' );
	}

	public static function claim( string $ua ): ?string {
		if ( strlen( $ua ) > 2048 ) {
			return null;
		}
		static $tokens = null;
		if ( $tokens === null ) {
			$tokens = [];
			foreach ( self::catalog()['identities'] as $name => $rule ) {
				foreach ( $rule['tokens'] as $token ) {
					$tokens[ strtolower( $token ) ] = $name;
				}
			}
		}
		preg_match_all( '~(?:^|[ (;\t])([a-z0-9_-]+)(?=[/ ;)\t]|$)~i', $ua, $matches );
		foreach ( $matches[1] as $token ) {
			if ( isset( $tokens[ strtolower( $token ) ] ) ) {
				return $tokens[ strtolower( $token ) ];
			}
		}
		return null;
	}
}
