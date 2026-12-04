<?php
/**
 * Local Site Health guidance for media security advisories.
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
	 * Register local guidance only when an affected ActivityPub is running.
	 *
	 * @param array<string, array<string, mixed>> $tests WordPress Site Health tests.
	 * @return array<string, array<string, mixed>>
	 */
	public static function activitypub_test( array $tests ): array {
		$version = defined( 'ACTIVITYPUB_PLUGIN_VERSION' ) ? constant( 'ACTIVITYPUB_PLUGIN_VERSION' ) : null;
		if ( $version === null && is_plugin_active( 'activitypub/activitypub.php' ) ) {
			$version = get_plugins()['activitypub/activitypub.php']['Version'] ?? null;
		}
		if ( is_string( $version ) && preg_match( '/^\d/', $version ) && version_compare( $version, '9.4.4', '<' ) ) {
			$tests['direct']['witen_activitypub_uploads'] = [
				'label' => __( 'ActivityPub media cache security', 'witen-blocker' ),
				'test'  => [ self::class, 'activitypub_warning' ],
			];
		}
		return $tests;
	}

	/** @return array<string, mixed> WordPress Site Health result. */
	public static function activitypub_warning(): array {
		require_once __DIR__ . '/class-htaccess-hardening.php';
		$rules = Witen_Htaccess_Hardening::get_enabled_rules();
		if ( ! array_key_exists( 'uploads_php_block', $rules ) ) {
			$status = __( 'Witen cannot configure an Apache rule for this uploads URL. Ask the host serving media to disable PHP execution there.', 'witen-blocker' );
		} elseif ( $rules['uploads_php_block'] ) {
			$status = __( 'Block PHP in uploads is enabled in Witen settings. Verify that your serving web server honors the Apache rule.', 'witen-blocker' );
		} else {
			$status = __( 'Block PHP in uploads is off in Witen settings. On Apache, review this rule in Witen’s Security Scan. On other servers, ask your host to disable PHP execution in uploads.', 'witen-blocker' );
		}
		return [
			'label'       => __( 'Update ActivityPub to 9.4.4 or later', 'witen-blocker' ),
			'status'      => 'critical',
			'badge'       => [ 'label' => __( 'Security', 'witen-blocker' ), 'color' => 'blue' ],
			'description' => '<p>' . esc_html__( 'CVE-2026-131965 allows remote comment media to place PHP files in uploads. Update ActivityPub even if the server already blocks execution, and review files already present.', 'witen-blocker' ) . '</p><p>' . esc_html( $status ) . '</p>',
			'actions'     => '<p><a href="' . esc_url( 'https://wordpress.org/plugins/activitypub/#developers' ) . '">' . esc_html__( 'ActivityPub release notes', 'witen-blocker' ) . '</a></p>',
			'test'        => 'witen_activitypub_uploads',
		];
	}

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
