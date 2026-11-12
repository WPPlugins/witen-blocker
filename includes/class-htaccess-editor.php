<?php
/**
 * Advanced, concurrency-safe editor for the site-root .htaccess file.
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

require_once __DIR__ . '/class-filesystem.php';

require_once __DIR__ . '/class-network-policy.php';

final class Witen_Htaccess_Editor {
    const OPTION_ENABLED = 'witen_advanced_htaccess_editor';
    const MAX_BYTES      = 262144;

    /** @var string */
    private $path;
    private bool $service_restore = false;

    public function __construct( ?string $path = null ) {
        $this->path = $path !== null ? $path : ABSPATH . '.htaccess';
    }

    /**
     * Internal service worker entry point; never selected by a browser input.
     * The worker authenticates the remote request. Stored opt-in and main-site
     * ownership are checked again before each file operation.
     */
    public static function for_service_restore( ?string $path = null ): self {
        $editor = new self( $path );
        $editor->service_restore = true;
        return $editor;
    }

    private function can_manage_file(): bool {
        if ( $this->service_restore ) {
            return Witen_Network_Policy::is_shared_file_owner()
                && (bool) get_option( 'witen_htaccess_offsite_backups', false );
        }
        return Witen_Network_Policy::can_manage_shared_files();
    }

    /** @return array{exists:bool,writable:bool,content:string,checksum:string,size:int,error:string} */
    public function inspect(): array {
        $result = [
            'exists'   => false,
            'writable' => false,
            'content'  => '',
            'checksum' => hash( 'sha256', '' ),
            'size'     => 0,
            'error'    => '',
        ];
        if ( ! $this->can_manage_file() ) {
            $result['error'] = 'Only a network administrator on the main site can manage the shared .htaccess file.';
            return $result;
        }
        if ( is_link( $this->path ) ) {
            $result['error'] = 'Refusing to edit a symbolic-link .htaccess file.';
            return $result;
        }
        if ( ! file_exists( $this->path ) ) {
            $dir = dirname( $this->path );
            $result['writable'] = is_dir( $dir ) && Witen_Filesystem::is_writable( $dir );
            return $result;
        }
        $result['exists'] = true;
        $size = @filesize( $this->path );
        if ( $size === false || $size > self::MAX_BYTES ) {
            $result['error'] = 'The .htaccess file is too large to edit safely in Witen.';
            return $result;
        }
        $content = @file_get_contents( $this->path );
        if ( $content === false ) {
            $result['error'] = 'The .htaccess file could not be read.';
            return $result;
        }
        $result['content']  = $content;
        $result['checksum'] = hash( 'sha256', $content );
        $result['size']     = strlen( $content );
        $result['writable'] = Witen_Filesystem::is_writable( $this->path ) && Witen_Filesystem::is_writable( dirname( $this->path ) );
        return $result;
    }

    /** @return array{0:string,1:string} */
    public function save( string $content, string $expected_checksum ): array {
        $snapshot = $this->inspect();
        if ( $snapshot['error'] !== '' ) {
            return [ 'error', $snapshot['error'] ];
        }
        if ( ! $snapshot['writable'] ) {
            return [ 'error', 'The site-root .htaccess file is not writable.' ];
        }
        if ( ! preg_match( '/^[a-f0-9]{64}$/', $expected_checksum )
            || ! hash_equals( $snapshot['checksum'], $expected_checksum )
        ) {
            return [ 'error', 'The .htaccess file changed after you opened it. Reload before saving.' ];
        }
        $validation_error = self::validate( $content );
        if ( $validation_error !== null ) {
            return [ 'error', $validation_error ];
        }

        $normalized = $content === '' || substr( $content, -1 ) === "\n" ? $content : $content . "\n";
        $dir = dirname( $this->path );
        $temporary = @tempnam( $dir, '.witen-htaccess-' );
        if ( $temporary === false ) {
            return [ 'error', 'Could not create an atomic .htaccess update.' ];
        }
        $mode = $snapshot['exists'] ? ( @fileperms( $this->path ) & 0777 ) : 0644;
        $written = @file_put_contents( $temporary, $normalized, LOCK_EX );
        if ( $written !== strlen( $normalized ) || ! Witen_Filesystem::chmod( $temporary, $mode ) ) {
            Witen_Filesystem::delete( $temporary );
            return [ 'error', 'Could not write the complete .htaccess update.' ];
        }

        $backup = $this->path . '.witen.editor.bak';
        if ( $snapshot['exists'] ) {
            if ( @copy( $this->path, $backup ) !== true || ! Witen_Filesystem::chmod( $backup, 0600 ) ) {
                Witen_Filesystem::delete( $temporary );
                return [ 'error', 'Could not create the local .htaccess backup; no changes were made.' ];
            }
        }
        // The replacement runs between two checks of the home page. A file that stops the
        // site loading is replaced with the previous one before this method returns, whether
        // an administrator typed it or the off-site backup service sent it.
        require_once __DIR__ . '/class-htaccess-hardening.php';
        $moved = false;
        $outcome = Witen_Htaccess_Hardening::write_with_site_check( $this->path, function () use ( $temporary, $normalized, &$moved ): bool {
            $moved = Witen_Filesystem::move( $temporary, $this->path, true );
            if ( ! $moved ) {
                return false;
            }
            clearstatcache( true, $this->path );
            return @file_get_contents( $this->path ) === $normalized;
        } );
        if ( ! $moved ) {
            Witen_Filesystem::delete( $temporary );
            return [ 'error', 'Could not atomically replace .htaccess; no changes were made.' ];
        }
        if ( $outcome['error'] === 'write_failed' ) {
            return [ 'error', 'The saved .htaccess failed verification and the previous version was restored.' ];
        }
        if ( $outcome['error'] === 'site_broke' ) {
            return [ 'error', $outcome['rolled_back']
                ? 'Your site stopped loading with the new .htaccess, so Witen put the previous file back. Nothing changed.'
                : 'Your site stopped loading with the new .htaccess, and Witen could not put the previous file back. Restore it now from the .htaccess.witen.editor.bak file beside it.' ];
        }
        return [ 'success', $outcome['checked']
            ? '.htaccess saved, and your site still loads. The previous version is in a local Witen backup.'
            : '.htaccess saved. Witen could not load your site from this server to check it, so open your site now. The previous version is in a local Witen backup.' ];
    }

    public static function validate( string $content ): ?string {
        if ( strlen( $content ) > self::MAX_BYTES ) {
            return '.htaccess content exceeds the 256 KiB editor limit.';
        }
        if ( strpos( $content, "\0" ) !== false || preg_match( '//u', $content ) !== 1 ) {
            return '.htaccess must contain valid text without null bytes.';
        }
        if ( preg_match( '/<\?(?:php|=)?/i', $content ) === 1 ) {
            return 'PHP code is not allowed in .htaccess.';
        }

        preg_match_all( '/^\s*#\s*(BEGIN|END)\s+(.+?)\s*$/mi', $content, $markers, PREG_SET_ORDER );
        $open = [];
        foreach ( $markers as $marker ) {
            $name = trim( $marker[2] );
            if ( $marker[1] === 'BEGIN' ) {
                if ( in_array( $name, $open, true ) ) {
                    return 'Duplicate or nested BEGIN marker for ' . $name . '.';
                }
                $open[] = $name;
            } elseif ( empty( $open ) || end( $open ) !== $name ) {
                return 'END marker without matching BEGIN for ' . $name . '.';
            } else {
                array_pop( $open );
            }
        }
        if ( ! empty( $open ) ) {
            return 'A BEGIN marker is missing its matching END marker.';
        }
        return null;
    }
}
