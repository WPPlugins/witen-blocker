<?php
/**
 * Witen Bot Management — per-bot allow/block toggles, auto-allowlist,
 * and fake crawler confidence scoring.
 *
 * @package Witen
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

require_once __DIR__ . '/data-bots.php';
require_once __DIR__ . '/class-crawler-policy.php';
require_once __DIR__ . '/class-filesystem.php';

class Witen_Bots {

    const OPTION_PREFIX = 'witen_bot_';
    const OPTION_ALLOWED = 'witen_bot_allowed';
    const OPTION_BLOCKED = 'witen_bot_blocked';
    const OPTION_SOCKET_REFRESH = 'witen_bot_socket_catalog_refresh';
    const OPTION_LAST_FETCH = 'witen_bot_last_fetch';
    const OPTION_CATALOG = 'witen_bot_catalog';
    const SCHEMA_VERSION = 'witen.bot-data/v1';

    /** @var array<string,array<string,mixed>>|null Cached bot definitions */
    private static $bots = null;

    /**
     * Get all known bot definitions.
     * @return array<string,array<string,mixed>>
     */
    public static function get_all_bots(): array {
        if ( self::$bots === null ) {
            $catalog = get_option( self::OPTION_CATALOG, [] );
            self::$bots = is_array( $catalog ) && isset( $catalog['bots'] ) && is_array( $catalog['bots'] )
                ? $catalog['bots']
                : witen_get_default_bots();
            self::$bots = Witen_Crawler_Policy::expand( self::$bots );
        }
        return self::$bots;
    }

    /**
     * Validate and atomically install a collector bot catalog.
     * @param array<string,mixed> $payload
     */
    public static function install_catalog( array $payload ): bool {
        $temporary = Witen_Filesystem::temporary_file( 'witen-bot-catalog' );
        if ( $temporary === '' ) {
            return false;
        }
        try {
            $catalog = new \Witen\Security\BotCatalog( $temporary );
            $catalog->install( $payload );
            $validated = $catalog->snapshot();
        } catch ( Throwable $error ) {
            return false;
        } finally {
            wp_delete_file( $temporary );
        }

        $current = get_option( self::OPTION_CATALOG, null );
        if ( $current !== $validated && ! update_option( self::OPTION_CATALOG, $validated, false ) ) {
            return false;
        }
        update_option( self::OPTION_LAST_FETCH, time(), false );
        self::$bots = Witen_Crawler_Policy::expand( $validated['bots'] );
        return true;
    }

    /**
     * @return array{}|array{dataset_version:string,generated_at:int,last_fetch:int}
     */
    public static function get_catalog_metadata(): array {
        $catalog = get_option( self::OPTION_CATALOG, [] );
        return is_array( $catalog ) ? [
            'dataset_version' => (string) ( $catalog['dataset_version'] ?? '' ),
            'generated_at'    => (int) ( $catalog['generated_at'] ?? 0 ),
            'last_fetch'      => (int) get_option( self::OPTION_LAST_FETCH, 0 ),
        ] : [];
    }

    private static function sdk_verifier(): \Witen\Security\BotIdentityVerifier {
        return new \Witen\Security\BotIdentityVerifier( [ 'bots' => self::get_all_bots() ] );
    }

    /**
     * Get bots the user has explicitly allowed.
     * @return list<string>
     */
    public static function get_allowed_bots(): array {
        $allowed = get_option( self::OPTION_ALLOWED, [] );
        if ( ! is_array( $allowed ) ) {
            $allowed = [];
        }
        return Witen_Crawler_Policy::expand_preferences( array_values( array_filter( $allowed, 'is_string' ) ) );
    }

    /**
     * Get bots the user has explicitly blocked.
     * @return list<string>
     */
    public static function get_blocked_bots(): array {
        $blocked = get_option( self::OPTION_BLOCKED, [] );
        if ( ! is_array( $blocked ) ) {
            $blocked = [];
        }
        return Witen_Crawler_Policy::expand_preferences( array_values( array_filter( $blocked, 'is_string' ) ) );
    }

    /**
     * Determine whether a bot is effectively allowed (default or explicit).
     * Returns true if the bot's IPs should be auto-allowlisted.
     */
    public static function is_bot_allowed( string $bot_name ): bool {
        $bots       = self::get_all_bots();
        $explicit_allowed = self::get_allowed_bots();
        $explicit_blocked = self::get_blocked_bots();

        // User explicitly blocked it — override default
        if ( in_array( $bot_name, $explicit_blocked, true ) ) {
            return false;
        }

        // User explicitly allowed it
        if ( in_array( $bot_name, $explicit_allowed, true ) ) {
            return true;
        }

		// Known bots are allowed unless the user explicitly blocks them. The
		// settings UI intentionally exposes only these two effective states.
		return isset( $bots[ $bot_name ] );
    }

    public static function is_bot_blocked( string $bot_name ): bool {
        if ( in_array( $bot_name, self::get_allowed_bots(), true ) ) {
            return false;
        }
        if ( in_array( $bot_name, self::get_blocked_bots(), true ) ) {
            return true;
        }
		return false;
    }

    /**
     * Is the bot's IP list authoritative? (IP match alone is reliable.)
     */
    public static function is_authoritative( string $bot_name ): bool {
        $bots = self::get_all_bots();
        return $bots[ $bot_name ]['authoritative'] ?? true;
    }

    /**
     * Get all IP prefixes that should be auto-allowlisted based on bot toggles.
     * Returns flat array of CIDR strings.
     * @return list<string>
     */
    public static function get_auto_allowlist_cidrs(): array {
        $bots    = self::get_all_bots();
        $allowed = self::get_allowed_bots();
        $blocked = self::get_blocked_bots();
        $cidrs   = [];

        foreach ( $bots as $bot_name => $info ) {
            if ( ! self::is_bot_allowed( $bot_name ) ) {
                continue;
            }
            foreach ( $info['ipv4'] as $cidr ) {
                $cidrs[] = $cidr;
            }
            foreach ( $info['ipv6'] as $cidr ) {
                $cidrs[] = $cidr;
            }
        }

        return $cidrs;
    }

    /**
     * Get all non-authoritative bot names (require UA + rDNS confirmation).
     * @return list<string>
     */
    public static function get_non_authoritative_bots(): array {
        $bots   = self::get_all_bots();
        $result = [];
        foreach ( $bots as $bot_name => $info ) {
            if ( empty( $info['authoritative'] ) ) {
                $result[] = $bot_name;
            }
        }
        return $result;
    }

    /**
     * Calculate a confidence score for whether an IP is a legitimate bot
     * belonging to the named crawler.
     *
     * Scoring dimensions (each 0.0–1.0):
     *   + IP in bot's authoritative range:     +0.50
     *   + IP in bot's range (non-authoritative): +0.20
     *   + UA matches bot's UA pattern:          +0.30
     *   + rDNS matches bot's rDNS pattern:      +0.20
     *
     * Thresholds:
     *   >= 0.70 — high confidence legit
     *   0.30–0.69 — uncertain (flag for review)
     *   < 0.30 — likely fake
     */
    public static function score_ip_for_bot( string $ip, string $bot_name, string $user_agent = '', string $rdns = '' ): float {
        return self::sdk_verifier()->scoreClaim( $ip, $bot_name, $user_agent, $rdns );
    }

    /**
     * Check whether a bot name has authoritative IP ranges.
     * Non-authoritative bots use advisory ranges and should be
     * evaluated with a more lenient threshold.
     */
    public static function is_bot_authoritative( string $bot_name ): bool {
        return self::sdk_verifier()->isAuthoritative( $bot_name );
    }

    /**
     * Identify which known bot a user-agent string claims to be, if any.
     * Returns the bot name or null.
     */
    public static function identify_bot_from_ua( string $ua ): ?string {
        $claim = Witen_Crawler_Policy::claim( $ua );
        if ( $claim !== null && isset( self::get_all_bots()[ $claim ] ) ) {
            return $claim;
        }
        $name = self::sdk_verifier()->claimedIdentity( $ua );
        if ( $name === null ) {
            return null;
        }
        if ( $name === 'Applebot' && ! preg_match( '~(?:^|[ (;\t])applebot(?=[/ ;)\t]|$)~i', $ua ) ) {
            return null;
        }
        // Curated products require a complete token, including on the SDK fallback.
        return isset( Witen_Crawler_Policy::catalog()['identities'][ $name ] ) ? null : $name;
    }

    /**
     * Check if an IP is inside any of the given CIDR prefixes.
     * @param list<string> $cidrs
     */
    public static function ip_in_cidr_list( string $ip, array $cidrs ): bool {
        foreach ( $cidrs as $cidr ) {
            if ( self::ip_in_cidr( $ip, $cidr ) ) {
                return true;
            }
        }
        return false;
    }

    /**
     * Check if an IP falls within a CIDR prefix (IPv4 or IPv6).
     */
    public static function ip_in_cidr( string $ip, string $cidr ): bool {
        return \Witen\Security\NetworkAddress::contains( $cidr, $ip );
    }

    /**
     * Simple glob pattern match. Supports * wildcard only.
     */
    public static function glob_match( string $pattern, string $subject ): bool {
        $regex = '/^' . str_replace(
            [ '\\*', '\\?' ],
            [ '.*', '.' ],
            preg_quote( $pattern, '/' )
        ) . '$/i';
        return (bool) preg_match( $regex, $subject );
    }

    /**
     * Save bot toggle state (allowed or blocked).
     */
    public static function set_bot_state( string $bot_name, string $state ): void {
        $bots     = self::get_all_bots();
        $allowed  = self::get_allowed_bots();
        $blocked  = self::get_blocked_bots();

		$names = array_values( array_intersect( Witen_Crawler_Policy::expand_preferences( [ $bot_name ] ), array_keys( $bots ) ) );
        if ( $names === [] || ! in_array( $state, [ 'allowed', 'blocked' ], true ) ) {
            return;
        }
        $allowed = array_values( array_diff( $allowed, $names ) );
        $blocked = array_values( array_diff( $blocked, $names ) );
        if ( $state === 'allowed' ) {
            $allowed = array_merge( $allowed, $names );
        } else {
            $blocked = array_merge( $blocked, $names );
        }
        update_option( self::OPTION_ALLOWED, $allowed, false );
        update_option( self::OPTION_BLOCKED, $blocked, false );

        // Rebuild core auto-allowlist
        $core = Witen_Core::get_instance();
        $core->rebuild_bot_allowlist();
    }

    /**
     * Get bot categories for UI grouping.
     * @return array<string,array{label:string,bots:list<string>,default:string,description:string}>
     */
    public static function get_categories(): array {
        $categories = [
            'search_engine' => [
                'label'      => 'Search Engines',
                'bots'       => [],
                'default'    => 'allowed',
                'description' => 'Major search engine crawlers. Blocking these hurts SEO.',
            ],
            'ai_crawler' => [
                'label'      => 'AI / LLM Crawlers',
                'bots'       => [],
				'default'    => 'allowed',
                'description' => 'Choose which crawlers may collect content for training, search, or user-requested answers.',
            ],
            'seo_tool' => [
                'label'      => 'SEO Tools',
                'bots'       => [],
				'default'    => 'allowed',
                'description' => 'SEO analysis and backlink crawlers. Most site owners don\'t want these scraping.',
            ],
            'social' => [
                'label'      => 'Social / Preview',
                'bots'       => [],
                'default'    => 'allowed',
                'description' => 'Social media preview fetchers (Facebook, Twitter, etc.).',
            ],
            'monitoring' => [
                'label'      => 'Uptime Monitoring',
                'bots'       => [],
                'default'    => 'allowed',
                'description' => 'Synthetic monitoring probes. Blocking these breaks your alerts.',
            ],
            'crawler' => [
				'label' => 'Other Crawlers', 'bots' => [], 'default' => 'allowed',
                'description' => 'Collector-known crawlers without a more specific policy category.',
            ],
        ];
        foreach ( self::get_all_bots() as $name => $bot ) {
            $category = (string) ( $bot['category'] ?? 'crawler' );
            if ( ! isset( $categories[ $category ] ) ) {
                $category = 'crawler';
            }
            $categories[ $category ]['bots'][] = $name;
        }
        foreach ( $categories as &$category ) {
            sort( $category['bots'], SORT_NATURAL | SORT_FLAG_CASE );
        }
        unset( $category );
        return $categories;
    }
}
