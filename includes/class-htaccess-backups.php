<?php
/** Client for the hosted encrypted .htaccess backup and restore service. */

if ( ! defined( 'ABSPATH' ) ) { exit; }

require_once __DIR__ . '/class-network-policy.php';

final class Witen_Htaccess_Backups {
    const OPTION_ENABLED       = 'witen_htaccess_offsite_backups';
    const OPTION_LAST_CHECKSUM = 'witen_htaccess_backup_checksum';
    const OPTION_STATUS        = 'witen_htaccess_backup_status';
    const MAX_BYTES            = 262144;

    /** @var string */
    private $collector_url;
    /** @var string */
    private $credential;
    /** @var string */
    private $path;

    public function __construct( string $collector_url, string $credential, ?string $path = null ) {
        $this->collector_url = rtrim( $collector_url, '/' );
        $this->credential = $credential;
        $this->path = $path !== null ? $path : ABSPATH . '.htaccess';
    }

    public function run(): void {
        if ( ! $this->can_run() ) { return; }
        $this->upload_if_changed();
        $this->apply_pending_restore();
    }

    public function upload_if_changed(): bool {
        if ( ! $this->can_run() ) { return false; }
        $content = $this->safe_read();
        if ( $content === null ) { return false; }
        $checksum = hash( 'sha256', $content );
        if ( hash_equals( (string) get_option( self::OPTION_LAST_CHECKSUM, '' ), $checksum ) ) { return true; }
        if ( ! function_exists( 'sodium_crypto_box_seal' ) ) { return $this->fail( 'PHP Sodium is required for encrypted off-site backups.' ); }
        $key = $this->request( 'GET', '/api/v1/htaccess-backups/public-key' );
        if ( ! is_array( $key ) || ( $key['algorithm'] ?? '' ) !== 'crypto_box_seal' ) { return $this->fail( 'Collector backup encryption key is unavailable.' ); }
        $public_key = base64_decode( (string) ( $key['public_key'] ?? '' ), true );
        if ( ! is_string( $public_key ) || strlen( $public_key ) !== SODIUM_CRYPTO_BOX_PUBLICKEYBYTES ) { return $this->fail( 'Collector returned an invalid backup encryption key.' ); }
        $ciphertext = sodium_crypto_box_seal( $content, $public_key );
        $response = $this->request( 'POST', '/api/v1/htaccess-backups', [
            'key_id' => (string) ( $key['key_id'] ?? '' ), 'ciphertext' => base64_encode( $ciphertext ),
            'sha256' => $checksum, 'bytes' => strlen( $content ),
        ] );
        if ( ! is_array( $response ) || empty( $response['backup']['id'] ) ) { return $this->fail( 'Encrypted .htaccess backup upload failed.' ); }
        update_option( self::OPTION_LAST_CHECKSUM, $checksum, false );
        update_option( self::OPTION_STATUS, [ 'status'=>'success','at'=>time(),'backup_id'=>(string)$response['backup']['id'],'checksum'=>$checksum ], false );
        Witen_Audit_Log::log( 'htaccess_backup_uploaded', 'Encrypted .htaccess backup uploaded', [ 'backup_id'=>(string)$response['backup']['id'], 'checksum'=>$checksum ] );
        return true;
    }

    public function apply_pending_restore(): bool {
        if ( ! $this->can_run() ) { return false; }
        $response = $this->request( 'GET', '/api/v1/htaccess-backups/pending-restore', null, true );
        if ( $response === null ) { return true; }
        if ( ! is_array( $response ) || ! is_array( $response['restore'] ?? null )
            || ! is_string( $response['restore']['id'] ?? null )
            || preg_match( '/^[A-Za-z0-9_-]{1,128}$/D', $response['restore']['id'] ) !== 1
            || ! is_string( $response['content'] ?? null ) ) { return false; }
        $restore_id = $response['restore']['id'];
        $content = $response['content'];
        require_once __DIR__ . '/class-htaccess-editor.php';
        $editor = Witen_Htaccess_Editor::for_service_restore( $this->path );
        $snapshot = $editor->inspect();
        $result = $snapshot['error'] === '' ? $editor->save( $content, $snapshot['checksum'] ) : [ 'error', $snapshot['error'] ];
        $succeeded = $result[0] === 'success';
        $completion = $succeeded ? 'succeeded' : substr( sanitize_text_field( $result[1] ), 0, 500 );
        $ack = $this->request( 'POST', '/api/v1/htaccess-backups/restores/' . rawurlencode( $restore_id ) . '/complete', [ 'result'=>$completion ], true );
        if ( $ack === false ) { return false; }
        if ( $succeeded ) {
            $normalized = $content === '' || substr( $content, -1 ) === "\n" ? $content : $content . "\n";
            update_option( self::OPTION_LAST_CHECKSUM, hash( 'sha256', $normalized ), false );
            Witen_Audit_Log::log( 'htaccess_backup_restored', '.htaccess restored from encrypted off-site backup', [ 'restore_id'=>$restore_id ] );
        }
        return $succeeded;
    }

    private function safe_read(): ?string {
        if ( is_link( $this->path ) || ! is_file( $this->path ) || ! is_readable( $this->path ) ) { $this->fail( 'The site-root .htaccess file is unavailable for backup.' ); return null; }
        $size = @filesize( $this->path ); if ( $size === false || $size > self::MAX_BYTES ) { $this->fail( '.htaccess exceeds the encrypted backup size limit.' ); return null; }
        $content = @file_get_contents( $this->path );
        if ( ! is_string( $content ) || strpos( $content, "\0" ) !== false || preg_match( '//u', $content ) !== 1 ) { $this->fail( '.htaccess is not valid text.' ); return null; }
        return $content;
    }

    private function can_run(): bool {
        return Witen_Network_Policy::is_shared_file_owner()
            && (bool) get_option( self::OPTION_ENABLED, false )
            && $this->collector_url !== '' && $this->credential !== '';
    }

    /**
     * @return array<string,mixed>|bool|null
     * @param array<string,mixed>|null $payload
     */
    private function request( string $method, string $path, ?array $payload = null, bool $allow_empty = false ) {
        $args = [ 'timeout'=>15, 'redirection'=>0, 'limit_response_size'=>600000, 'headers'=>[ 'Authorization'=>'Bearer '.$this->credential, 'Accept'=>'application/json' ] ];
        if ( $method === 'POST' ) {
            $body = wp_json_encode( $payload );
            if ( $body === false ) { return false; }
            $args['headers']['Content-Type'] = 'application/json';
            $args['body'] = $body;
            $response = wp_remote_post( $this->collector_url . $path, $args );
        }
        else { $response=wp_remote_get( $this->collector_url.$path, $args ); }
        if ( is_wp_error( $response ) ) { return false; }
        $code=(int)wp_remote_retrieve_response_code($response); if($allow_empty&&$code===204){return null;} if($allow_empty&&$code>=200&&$code<300&&wp_remote_retrieve_body($response)===''){return true;} if($code<200||$code>=300){return false;}
        $decoded=json_decode((string)wp_remote_retrieve_body($response),true,32);return is_array($decoded)?$decoded:false;
    }

    private function fail( string $message ): bool { update_option( self::OPTION_STATUS, [ 'status'=>'failed','at'=>time(),'error'=>$message ], false ); return false; }
}
