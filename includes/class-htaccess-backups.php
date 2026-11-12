<?php
/** Client for the hosted encrypted .htaccess backup and restore service. */

if ( ! defined( 'ABSPATH' ) ) { exit; }

require_once __DIR__ . '/class-network-policy.php';

final class Witen_Htaccess_Backups {
    const OPTION_ENABLED       = 'witen_htaccess_offsite_backups';
    const OPTION_LAST_CHECKSUM = 'witen_htaccess_backup_checksum';
    const OPTION_STATUS        = 'witen_htaccess_backup_status';
    const MAX_BYTES            = 262144;
    /**
     * SHA-256 of every .htaccess this site uploaded, oldest first, newest MAX_UPLOADED_HASHES
     * kept. A restore is written only when its content hashes to one of these.
     */
    const OPTION_UPLOADED_HASHES = 'witen_htaccess_backup_hashes';
    /** Matches the number of versions the backup service keeps. */
    const MAX_UPLOADED_HASHES    = 10;
    /** The last restore this site refused: [at, restore_id, sha256, reason]. */
    const OPTION_RESTORE_REFUSED = 'witen_htaccess_restore_refused';
    const REFUSED_UNKNOWN_CONTENT = 'The content matches no backup this site uploaded.';
    const REFUSED_OVERSIZED       = 'The content is larger than any backup this site uploads.';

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
        // An unchanged file is skipped only once its hash is on record, so a site that uploaded
        // before the record existed uploads once more and can then restore that version.
        if ( hash_equals( (string) get_option( self::OPTION_LAST_CHECKSUM, '' ), $checksum ) && self::is_uploaded_hash( $checksum ) ) { return true; }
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
        // Recorded only now: the service holds this exact content, so it may send it back.
        self::record_uploaded_hash( $checksum );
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
        // The response is not signed and the service can be made to send anything. The only
        // content this site writes is content it uploaded itself: the hash of what arrived
        // must equal the hash of a backup on this site's own record. Anything else, whether
        // tampered, truncated, oversized, or older than the record, is refused unwritten.
        $refusal = self::restore_refusal( $content );
        if ( $refusal !== null ) {
            $this->refuse_restore( $restore_id, $content, $refusal );
            // Tell the service, so the request stops being offered and the dashboard shows why.
            $this->request( 'POST', '/api/v1/htaccess-backups/restores/' . rawurlencode( $restore_id ) . '/complete', [ 'result'=>'refused by the site: ' . $refusal ], true );
            return false;
        }
        require_once __DIR__ . '/class-htaccess-editor.php';
        $editor = Witen_Htaccess_Editor::for_service_restore( $this->path );
        $snapshot = $editor->inspect();
        $result = $snapshot['error'] === '' ? $editor->save( $content, $snapshot['checksum'] ) : [ 'error', $snapshot['error'] ];
        $succeeded = $result[0] === 'success';
        $completion = $succeeded ? 'succeeded' : substr( sanitize_text_field( $result[1] ), 0, 500 );
        // The outcome is recorded here first: it is true whether or not the service hears it.
        if ( $succeeded ) {
            $normalized = $content === '' || substr( $content, -1 ) === "\n" ? $content : $content . "\n";
            update_option( self::OPTION_LAST_CHECKSUM, hash( 'sha256', $normalized ), false );
            update_option( self::OPTION_STATUS, [ 'status'=>'restored','at'=>time(),'restore_id'=>$restore_id,'checksum'=>hash( 'sha256', $content ) ], false );
            Witen_Audit_Log::log( 'htaccess_backup_restored', '.htaccess restored from encrypted off-site backup', [ 'restore_id'=>$restore_id, 'checksum'=>hash( 'sha256', $content ) ] );
        } else {
            // Includes a restore the site check undid: the previous file is back in place.
            $this->fail( 'Restore ' . $restore_id . ' was not applied: ' . $completion );
            Witen_Audit_Log::log( 'htaccess_restore_failed', '.htaccess restore was not applied: ' . $completion, [ 'severity'=>'error', 'restore_id'=>$restore_id ] );
        }
        $ack = $this->request( 'POST', '/api/v1/htaccess-backups/restores/' . rawurlencode( $restore_id ) . '/complete', [ 'result'=>$completion ], true );
        return $succeeded && $ack !== false;
    }

    /**
     * The hashes of the backups this site uploaded, oldest first. A stored value that is not
     * a list of SHA-256 hex strings contributes nothing, and the list never exceeds
     * MAX_UPLOADED_HASHES, whatever the option holds.
     *
     * @return list<string>
     */
    public static function uploaded_hashes(): array {
        $stored = get_option( self::OPTION_UPLOADED_HASHES, [] );
        $hashes = [];
        foreach ( is_array( $stored ) ? $stored : [] as $hash ) {
            if ( is_string( $hash ) && preg_match( '/^[a-f0-9]{64}$/D', $hash ) === 1 ) {
                // A repeated hash keeps its newest position.
                unset( $hashes[ $hash ] );
                $hashes[ $hash ] = true;
            }
        }
        return array_slice( array_map( 'strval', array_keys( $hashes ) ), -self::MAX_UPLOADED_HASHES );
    }

    private static function is_uploaded_hash( string $checksum ): bool {
        $known = false;
        // Every entry is compared, in constant time each.
        foreach ( self::uploaded_hashes() as $hash ) {
            $known = hash_equals( $hash, $checksum ) || $known;
        }
        return $known;
    }

    private static function record_uploaded_hash( string $checksum ): void {
        if ( preg_match( '/^[a-f0-9]{64}$/D', $checksum ) !== 1 ) { return; }
        $hashes = array_values( array_diff( self::uploaded_hashes(), [ $checksum ] ) );
        $hashes[] = $checksum;
        update_option( self::OPTION_UPLOADED_HASHES, array_slice( $hashes, -self::MAX_UPLOADED_HASHES ), false );
    }

    /** Why $content may not be written as a restore, or null when this site uploaded it. */
    public static function restore_refusal( string $content ): ?string {
        if ( strlen( $content ) > self::MAX_BYTES ) {
            return self::REFUSED_OVERSIZED;
        }
        return self::is_uploaded_hash( hash( 'sha256', $content ) ) ? null : self::REFUSED_UNKNOWN_CONTENT;
    }

    /**
     * The last restore this site refused, for the settings page, or null.
     *
     * @return array{at: int, restore_id: string, sha256: string, reason: string}|null
     */
    public static function last_refused_restore(): ?array {
        $stored = get_option( self::OPTION_RESTORE_REFUSED, null );
        if ( ! is_array( $stored ) || ! is_int( $stored['at'] ?? null ) || $stored['at'] <= 0
            || ! is_string( $stored['restore_id'] ?? null ) || preg_match( '/^[A-Za-z0-9_-]{1,128}$/D', $stored['restore_id'] ) !== 1
            || ! is_string( $stored['sha256'] ?? null ) || preg_match( '/^[a-f0-9]{64}$/D', $stored['sha256'] ) !== 1
            || ! in_array( $stored['reason'] ?? null, [ self::REFUSED_UNKNOWN_CONTENT, self::REFUSED_OVERSIZED ], true )
        ) {
            return null;
        }
        return [ 'at' => $stored['at'], 'restore_id' => $stored['restore_id'], 'sha256' => $stored['sha256'], 'reason' => $stored['reason'] ];
    }

    /**
     * Record a refused restore: the settings page shows it, the audit log keeps it, and the
     * next admin page announces it. Only the hash of the refused content is kept. The same
     * request offered again (the service repeats it until told it is complete) is recorded once.
     */
    private function refuse_restore( string $restore_id, string $content, string $reason ): void {
        $checksum = hash( 'sha256', $content );
        $last = self::last_refused_restore();
        if ( $last !== null && $last['restore_id'] === $restore_id && hash_equals( $last['sha256'], $checksum ) ) {
            return;
        }
        update_option( self::OPTION_RESTORE_REFUSED, [ 'at'=>time(), 'restore_id'=>$restore_id, 'sha256'=>$checksum, 'reason'=>$reason ], false );
        update_option( self::OPTION_STATUS, [ 'status'=>'restore_refused', 'at'=>time(), 'restore_id'=>$restore_id, 'error'=>$reason ], false );
        Witen_Audit_Log::log( 'htaccess_restore_refused', 'Refused a .htaccess restore from the off-site backup service. ' . $reason . ' Nothing was written.', [
            'severity'=>'critical', 'restore_id'=>$restore_id, 'sha256'=>$checksum, 'bytes'=>strlen( $content ),
        ] );
        set_transient( 'witen_admin_notice', [ 'error', self::refused_restore_message() ], DAY_IN_SECONDS );
    }

    /** What the owner is told about a refused restore. */
    public static function refused_restore_message(): string {
        return 'Witen refused a .htaccess restore. The file it was sent matches no backup this site uploaded, so nothing was written and your .htaccess is unchanged. If you did not request a restore, change your Witen account password now.';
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
