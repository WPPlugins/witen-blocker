<?php
/**
 * Local Site Health guidance for the WordPress Ghostscript upload advisory.
 *
 * @package Witen
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class Witen_Media_Site_Health {
	private const TEST_ID = 'witen_ghostscript_upload';
	private const ADVISORY = 'https://wordpress.org/news/2026/08/wordpress-7-0-4-release/';

	// First fixed releases for the WordPress branches supported by Witen.
	private const FIXED_PATCH = [
		'6.2' => 11,
		'6.3' => 10,
		'6.4' => 10,
		'6.5' => 10,
		'6.6' => 7,
		'6.7' => 7,
		'6.8' => 8,
		'6.9' => 7,
		'7.0' => 4,
	];

	/**
	 * Add a warning only for the published ranges and a loaded Imagick extension.
	 *
	 * @param array<string, array<string, mixed>> $tests WordPress Site Health tests.
	 * @return array<string, array<string, mixed>>
	 */
	public static function add_tests( array $tests, ?string $version = null, ?bool $imagick_loaded = null ): array {
		$imagick_loaded = $imagick_loaded ?? extension_loaded( 'imagick' );
		if ( ! $imagick_loaded ) {
			return $tests;
		}

		$version = $version ?? get_bloginfo( 'version' );
		if ( ! preg_match( '/\A(\d+\.\d+)(?:\.(\d+))?\z/', $version, $parts ) ) {
			return $tests;
		}

		$branch = $parts[1];
		$fixed_patch = self::FIXED_PATCH[ $branch ] ?? null;
		if ( $fixed_patch === null || (int) ( $parts[2] ?? 0 ) >= $fixed_patch ) {
			return $tests;
		}

		$fixed_version = $branch . '.' . $fixed_patch;
		$tests['direct'][ self::TEST_ID ] = [
			'label' => __( 'WordPress media rendering security', 'witen-blocker' ),
			'test'  => static fn(): array => self::warning( $fixed_version ),
		];
		return $tests;
	}

	/** @return array{label: string, status: string, badge: array{label: string, color: string}, description: string, actions: string, test: string} */
	private static function warning( string $fixed_version ): array {
		return [
			'label'       => __( 'Update WordPress and check Ghostscript', 'witen-blocker' ),
			'status'      => 'recommended',
			'badge'       => [
				'label' => __( 'Security', 'witen-blocker' ),
				'color' => 'blue',
			],
			'description' => '<p>' . sprintf(
				/* translators: %s: First fixed WordPress version on the installed branch. */
				esc_html__( 'Your WordPress version needs the media upload fix for CVE-2026-65640. PHP has Imagick loaded. Update WordPress to %s or a newer supported release. Ask your hosting provider to verify that any Ghostscript used for document rendering includes the fix for CVE-2026-125396.', 'witen-blocker' ),
				esc_html( $fixed_version )
			) . '</p>',
			'actions'     => '<p><a href="' . esc_url( self::ADVISORY ) . '">' . esc_html__( 'Read the WordPress security advisory', 'witen-blocker' ) . '</a></p>',
			'test'        => self::TEST_ID,
		];
	}
}
