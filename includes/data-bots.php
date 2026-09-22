<?php
/**
 * Load bundled crawler identities. See bot-identities.txt for data provenance.
 *
 * @package Witen
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

/**
 * Read local identity data without fetching URLs or performing DNS lookups.
 *
 * @return array<string,array<string,mixed>>
 */
function witen_get_default_bots(): array {
    $bots = wp_json_file_decode( __DIR__ . '/bot-identities.json', [ 'associative' => true ] );
    if ( ! is_array( $bots ) ) {
        return [];
    }
    foreach ( $bots as $name => $definition ) {
        if ( ! is_string( $name ) || ! is_array( $definition ) ) {
            return [];
        }
    }
    return $bots;
}
