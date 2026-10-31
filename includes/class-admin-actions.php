<?php
/**
 * Testable state mutations used by the WordPress admin request handlers.
 *
 * Capability checks, nonces, redirects, and request termination remain at
 * the HTTP boundary in Witen_Admin. This class contains no global request
 * access and never redirects or exits.
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

final class Witen_Admin_Actions {
    /** @return array{0:string,1:string} */
    public function save_enrollment_token( string $input ): array {
        $token = trim( $input );
        if ( ! preg_match( '/^wte-[A-Za-z0-9_-]{1,124}$/', $token ) ) {
            return [ 'error', 'Enrollment token must be a valid wte- token.' ];
        }
        $configured = defined( 'WITEN_SENSOR_CREDENTIAL' )
            ? trim( (string) WITEN_SENSOR_CREDENTIAL )
            : trim( (string) get_option( Witen_Sensor_Enrollment::CREDENTIAL_OPTION, '' ) );
        if ( $configured !== '' ) {
            return [ 'error', 'This installation is already enrolled. Rotate its credential from the Witen dashboard and update WITEN_SENSOR_CREDENTIAL if replacement is required.' ];
        }
        update_option( Witen_Sensor_Enrollment::TOKEN_OPTION, $token, false );
        return [ 'success', 'Setup saved. Witen will finish connecting this site in the background.' ];
    }

    /** @return array{0:string,1:string} */
    public function run_integrity_action( string $action ): array {
        require_once __DIR__ . '/class-file-integrity.php';
        if ( $action === 'build_baseline' ) {
            Witen_File_Integrity::build_baseline();
            Witen_Audit_Log::log( 'file_baseline_built', 'File integrity baseline built' );
            return [ 'success', 'File integrity baseline built.' ];
        }
        if ( $action === 'run_scan' ) {
            $changes = Witen_File_Integrity::scan();
            if ( ! empty( $changes ) ) {
                require_once __DIR__ . '/class-malware-scanner.php';
                Witen_Malware_Scanner::scan_integrity_changes( $changes );
            }
            return [ 'success', 'File integrity scan completed.' ];
        }
        return [ 'error', 'Unsupported file integrity action.' ];
    }

    /**
     * Dispatch a hardening command through explicit collaborators.
     *
     * A collaborator returning false failed and changed nothing; $last_error says why.
     *
     * @param list<string> $allowed_rules
     * @param callable(bool):(bool|null) $toggle_all
     * @param callable(string):(bool|null) $enable_rule
     * @param callable(string):(bool|null) $disable_rule
     * @param (callable():string)|null $last_error
     * @param (callable():list<string>)|null $refused
     * @param (callable():bool)|null $unchecked
     * @return array{0:string,1:string}
     */
    public function update_hardening(
        string $command,
        string $rule_id,
        bool $enable,
        array $allowed_rules,
        callable $toggle_all,
        callable $enable_rule,
        callable $disable_rule,
        ?callable $last_error = null,
        ?callable $refused = null,
        ?callable $unchecked = null
    ): array {
        if ( $command === 'recommended_on' || $command === 'all_off' ) {
            $ok = $toggle_all( $command === 'recommended_on' );
            if ( $ok === false ) {
                return self::hardening_failure( $last_error );
            }
            return $command === 'recommended_on' ? self::recommended_result( $refused, $unchecked ) : [ 'success', 'All server rules are off.' ];
        }
        if ( $command !== 'rule' ) {
            return [ 'error', 'Unsupported .htaccess hardening action.' ];
        }
        if ( $rule_id === '' || ! in_array( $rule_id, $allowed_rules, true ) ) {
            return [ 'error', 'A hardening rule is required.' ];
        }
        $ok = $enable ? $enable_rule( $rule_id ) : $disable_rule( $rule_id );
        if ( $ok === false ) {
            return self::hardening_failure( $last_error );
        }
        if ( $enable && $unchecked !== null && $unchecked() === true ) {
            return [ 'warning', 'Rule turned on. ' . self::UNCHECKED_ADVICE ];
        }
        return [ 'success', 'Rule updated.' ];
    }

    /**
     * Answer the one-time notice about recommended rules: turn them on, or
     * record that the owner has seen them.
     *
     * @param list<string> $rules The rules the notice listed.
     * @param callable(list<string>):bool $enable_rules
     * @param callable(list<string>):void $acknowledge
     * @param (callable():string)|null $last_error
     * @param (callable():list<string>)|null $refused
     * @param (callable():bool)|null $unchecked
     * @return array{0:string,1:string}
     */
    public function answer_hardening_notice( string $choice, array $rules, callable $enable_rules, callable $acknowledge, ?callable $last_error = null, ?callable $refused = null, ?callable $unchecked = null ): array {
        if ( $rules === [] ) {
            return [ 'success', 'Your recommended server rules are up to date.' ];
        }
        if ( $choice === 'enable' ) {
            if ( $enable_rules( $rules ) === false ) {
                // Still announce them once; the hardening page shows they are off.
                $acknowledge( $rules );
                return self::hardening_failure( $last_error );
            }
            return self::recommended_result( $refused, $unchecked );
        }
        if ( $choice === 'dismiss' ) {
            $acknowledge( $rules );
            return [ 'success', 'Okay. You can turn these rules on any time under Security Scan.' ];
        }
        return [ 'error', 'Unsupported .htaccess hardening action.' ];
    }

    /**
     * @param (callable():list<string>)|null $refused Labels of rules the server would not take.
     * @param (callable():bool)|null $unchecked Whether the change could not be checked.
     * @return array{0:string,1:string}
     */
    private static function recommended_result( ?callable $refused, ?callable $unchecked = null ): array {
        $labels = $refused !== null ? (array) $refused() : [];
        $message = 'Recommended server rules are on.';
        if ( $labels !== [] ) {
            $list = implode( ', ', array_map( 'strval', $labels ) );
            $verb = count( $labels ) === 1 ? 'it' : 'them';
            $message = "Recommended server rules are on, except {$list}: your site stopped loading with {$verb}, so Witen Blocker left {$verb} off. Your server does not allow {$verb}.";
        }
        if ( $unchecked !== null && $unchecked() === true ) {
            return [ 'warning', $message . ' ' . self::UNCHECKED_ADVICE ];
        }
        return [ $labels === [] ? 'success' : 'warning', $message ];
    }

    /** What to do when a change could not be checked, so no message implies a check that did not run. */
    const UNCHECKED_ADVICE = 'Witen Blocker could not check your site: your server would not let it load your site, or a cache answered instead of your server. Open your site now. If it shows an error, remove the "# BEGIN Witen Hardening" block from .htaccess; the recovery guide at witenlabs.com/docs/lockout shows how.';

    /** @return array{0:string,1:string} */
    private static function hardening_failure( ?callable $last_error ): array {
        $reason = $last_error !== null ? (string) $last_error() : '';
        if ( $reason === 'site_broke' ) {
            return [ 'error', 'Your site stopped loading with that change, so Witen Blocker put your .htaccess back as it was. Your server does not allow this rule.' ];
        }
        return [ 'error', 'Witen Blocker could not write your .htaccess file, so nothing changed.' ];
    }

    /**
     * Save local login policy independently of connection and developer settings.
     * @param array<string,mixed> $input
     * @return array{0:string,1:string}
     */
    public function save_login_limits( array $input ): array {
        $options = [
            'login_window_sec' => 'witen_login_window_sec_override',
            'login_max_failures' => 'witen_login_max_failures_override',
            'login_ban_sec' => 'witen_login_ban_sec_override',
        ];
        $input = array_intersect_key( $input, $options );
        $error = $this->validate_settings_input( $input );
        if ( $error !== null ) {
            return [ 'error', $error ];
        }
        $this->save_integer_options( $input, array_intersect_key( $options, $input ) );
        return [ 'success', 'Login limits saved.' ];
    }

    /**
     * Persist developer settings and return the validation notice, if any.
     *
     * @param array<string,mixed> $input
     * @param callable(string,string):?array<string,mixed> $validate
     * @return null|array{0:string,1:string}
     */
    public function save_settings( array $input, callable $validate ): ?array {
        $validation_error = $this->validate_settings_input( $input );
        if ( $validation_error !== null ) {
            return [ 'error', $validation_error ];
        }
        if ( isset( $input['enrollment_token'] ) && $input['enrollment_token'] !== '' ) {
            return $this->save_enrollment_token( (string) $input['enrollment_token'] );
        }
        if ( isset( $input['api_key'] ) && $input['api_key'] !== '' ) {
            return [ 'error', 'Operational credentials cannot be submitted here. Use a one-time wte- enrollment token.' ];
        }

        $this->save_text_options( $input, [
            'socket_path'   => 'witen_socket_path_override',
            'site_id'       => 'witen_site_id_override',
            'sync_interval' => 'witen_sync_interval_override',
        ] );

        // Never accept operational credentials through an HTML form. Existing
        // legacy wts- options are migrated by Witen_Sensor_Enrollment, but new
        // installations must use a one-time enrollment token.
        $this->save_login_limits( $input );
        update_option( 'witen_asn_enabled', ! empty( $input['asn_enabled'] ) );

        $api_key = defined( 'WITEN_SENSOR_CREDENTIAL' )
            ? trim( (string) WITEN_SENSOR_CREDENTIAL )
            : trim( (string) get_option( Witen_Sensor_Enrollment::CREDENTIAL_OPTION, '' ) );
        $collector = defined( 'WITEN_COLLECTOR_URL' ) ? rtrim( (string) WITEN_COLLECTOR_URL, '/' ) : Witen_Core::DEFAULT_COLLECTOR_URL;

        if ( $api_key !== '' && $collector === '' ) {
            return [ 'error', 'Collector URL is required to validate the installation credential.' ];
        }
        if ( $api_key === '' || $collector === '' ) {
            return null;
        }

        $features = $validate( $collector, $api_key );
        if ( ! is_array( $features ) || $features === [] ) {
            return [ 'error', 'Could not validate the installation credential against collector at ' . esc_html( $collector ) . '.' ];
        }

        update_option( 'witen_features_cache', $features );
        $tier = isset( $features['tier'] ) ? (string) $features['tier'] : 'unknown';
        return [ 'success', 'Installation validated. Tier: <strong>' . esc_html( $tier ) . '</strong>. Features loaded.' ];
    }

    /**
     * @param array<string,mixed> $input
     */
    private function validate_settings_input( array $input ): ?string {
        foreach ( [ 'enrollment_token', 'api_key', 'socket_path', 'site_id', 'sync_interval', 'login_window_sec', 'login_max_failures', 'login_ban_sec', 'asn_enabled' ] as $field ) {
            if ( array_key_exists( $field, $input ) && ! is_string( $input[ $field ] ) ) {
                return 'Settings must contain single text values.';
            }
        }
        if ( isset( $input['socket_path'] ) && $input['socket_path'] !== ''
            && ( strlen( $input['socket_path'] ) > 107 || $input['socket_path'][0] !== '/' || preg_match( '/[\x00-\x1f\x7f<>]/', $input['socket_path'] ) )
        ) {
            return 'Socket path must be an absolute local path of at most 107 bytes.';
        }
        if ( isset( $input['asn_enabled'] ) && ! in_array( $input['asn_enabled'], [ '', '0', '1' ], true ) ) {
            return 'Invalid ASN setting.';
        }
        if ( isset( $input['site_id'] ) && $input['site_id'] !== ''
            && ! preg_match( '/^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/', (string) $input['site_id'] )
        ) {
            return 'Site ID must match the collector identity format.';
        }
        $bounds = [
            'sync_interval'     => [ 30, 86400 ],
            'login_window_sec'  => [ 1, 86400 ],
            'login_max_failures'=> [ 1, 100 ],
            'login_ban_sec'     => [ 1, 864000 ],
        ];
        foreach ( $bounds as $field => [ $minimum, $maximum ] ) {
            if ( ! isset( $input[ $field ] ) || $input[ $field ] === '' ) {
                continue;
            }
            $raw = (string) $input[ $field ];
            if ( ! ctype_digit( $raw ) ) {
                return 'Numeric settings must contain whole positive numbers.';
            }
            $value = (int) $raw;
            if ( $value < $minimum || $value > $maximum ) {
                return 'A numeric setting is outside its supported range.';
            }
        }
        return null;
    }

    /**
     * @param array<string,mixed> $states
     * @return array{0:string,1:string}
     */
    public function save_bots( array $states ): array {
        foreach ( $states as $bot_name => $state ) {
            if ( ! is_string( $bot_name ) || ! is_string( $state ) ) {
                return [ 'error', 'Bot settings must contain single text values.' ];
            }
        }
        foreach ( $states as $bot_name => $state ) {
            Witen_Bots::set_bot_state( sanitize_text_field( $bot_name ), sanitize_text_field( $state ) );
        }
        return [ 'success', 'Bot settings saved. Auto-allowlist updated.' ];
    }

    /** @return array{0:string,1:string} */
    public function save_login_slug( string $slug ): array {
        if ( $slug !== '' && ! preg_match( '/^[a-zA-Z0-9_-]+$/', $slug ) ) {
            return [ 'error', 'Login slug can only contain letters, numbers, hyphens, and underscores.' ];
        }
        if ( $slug === '' ) {
            delete_option( 'witen_login_slug' );
        } else {
            update_option( 'witen_login_slug', $slug );
        }
        return [ 'success', 'Login page settings saved.' ];
    }

    /** @return array{0:string,1:string} */
    public function block_ip( Witen_Core $core, string $ip ): array {
        if ( $core->block_ip( $ip ) ) {
            return [ 'success', "IP {$ip} blocked." ];
        }
        return [ 'error', "Invalid IP: {$ip}." ];
    }

    /** @return array{0:string,1:string} */
    public function unblock_ip( Witen_Core $core, string $ip ): array {
        if ( ! $core->is_using_socket() ) {
            $core->unblock_ip( $ip );
            return [ 'success', "IP {$ip} removed from blocklist." ];
        }
        $firewall = $core->is_firewall_enforced( $ip );
        if ( $core->unblock_ip( $ip ) ) {
            return $firewall
                ? [ 'warning', "Removed your WordPress block for {$ip}. It is also on the Witen blocklist, so Warden still blocks it at the firewall. " . self::warden_never_block_hint( $ip ) ]
                : [ 'success', "IP {$ip} removed from blocklist." ];
        }
        if ( $firewall ) {
            return [ 'error', "{$ip} is on the Witen blocklist, which Warden enforces at this server's firewall. WordPress cannot lift it. " . self::warden_never_block_hint( $ip ) ];
        }
        return [ 'error', "WordPress is not blocking {$ip}. If Warden locked it out, run: sudo warden unban {$ip}" ];
    }

    /** The one way to let a Witen blocklist address through Warden's firewall. */
    public static function warden_never_block_hint( string $ip ): string {
        return "To let it through, add \"{$ip}\" to never_block in /etc/witen/warden.toml on the server and run: sudo warden reload";
    }

    /** @return array{0:string,1:string} */
    public function allowlist_ip( Witen_Core $core, string $ip, string $label = '' ): array {
        if ( $core->allowlist_ip( $ip, $label ) ) {
            return [ 'success', "IP {$ip} added to allowlist." ];
        }
        return [ 'error', "Invalid IP: {$ip}." ];
    }

    /** @return array{0:string,1:string} */
    public function unallowlist_ip( Witen_Core $core, string $ip ): array {
        $core->unallowlist_ip( $ip );
        return [ 'success', "IP {$ip} removed from allowlist." ];
    }

    /**
     * @param string[] $ips
     * @return array{0:string,1:string}
     */
    public function bulk( Witen_Core $core, string $action, string $context, array $ips ): array {
        $ips = array_values( array_unique( array_filter(
            $ips,
            static fn ( $ip ): bool => is_string( $ip ) && filter_var( $ip, FILTER_VALIDATE_IP ) !== false
        ) ) );

        if ( $action === '' || $ips === [] ) {
            return [ 'error', 'No IPs selected.' ];
        }

        if ( $action === 'unblock' || $action === 'unallowlist' ) {
            $kept = 0;
            foreach ( $ips as $ip ) {
                if ( $context === 'allowlist' ) {
                    $core->unallowlist_ip( $ip );
                } elseif ( ! $core->unblock_ip( $ip ) && $core->is_firewall_enforced( $ip ) ) {
                    ++$kept;
                }
            }
            if ( $kept > 0 ) {
                $removed = count( $ips ) - $kept;
                return [ $removed > 0 ? 'warning' : 'error', ( $removed === 1 ? '1 IP' : "{$removed} IPs" ) . " removed. {$kept} " . ( $kept === 1 ? 'IP is' : 'IPs are' ) . " blocked by Warden at the firewall and cannot be lifted from WordPress; see the Warden note on this page." ];
            }
            return [ 'success', count( $ips ) . ' IPs removed.' ];
        }

        if ( $action === 'allowlist' && $context === 'blocked' && $core->is_using_socket() ) {
            return [ 'error', 'Allowlisting from the blocklist is off while Warden enforces it at the firewall. Use the Allowlist page for WordPress exceptions, and never_block in /etc/witen/warden.toml for the firewall.' ];
        }

        if ( $action === 'allowlist' ) {
            foreach ( $ips as $ip ) {
                $core->allowlist_ip( $ip, 'Bulk blocklist exception' );
            }
            return [ 'success', count( $ips ) . ' IPs added to allowlist.' ];
        }

        return [ 'error', 'Unsupported bulk action.' ];
    }

    /**
     * @param array<string,mixed> $input
     * @param array<string,string> $fields
     */
    private function save_text_options( array $input, array $fields ): void {
        foreach ( $fields as $field => $option ) {
            if ( isset( $input[ $field ] ) && $input[ $field ] !== '' ) {
                update_option( $option, sanitize_text_field( $input[ $field ] ) );
            } else {
                delete_option( $option );
            }
        }
    }

    /**
     * @param array<string,mixed> $input
     * @param array<string,string> $fields
     */
    private function save_integer_options( array $input, array $fields ): void {
        foreach ( $fields as $field => $option ) {
            if ( isset( $input[ $field ] ) && $input[ $field ] !== '' ) {
                update_option( $option, (int) $input[ $field ] );
            } else {
                delete_option( $option );
            }
        }
    }
}
