<?php
/**
 * Pure scheduling and loopback authorization policy.
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

final class Witen_Scheduler_Policy {
    /** @return array<string,array{0:string,1:string}> */
    public function handlers(): array {
        return [
            'witen_daily_file_integrity_scan' => [ 'Witen_File_Integrity', 'run_scheduled_scan' ],
            'witen_daily_malware_scan'        => [ 'Witen_Malware_Scanner', 'run_scheduled_scan' ],
        ];
    }

    public function next_daily_run( int $now, string $hour ): int {
        if ( ! preg_match( '/^(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d$/', $hour ) ) {
            $hour = '03:00:00';
        }
        $candidate = strtotime( 'tomorrow ' . $hour, $now );
        return is_int( $candidate ) && $candidate > $now ? $candidate : $now + DAY_IN_SECONDS;
    }

    /** @param mixed $scheduled */
    public function authorize( $scheduled, string $hook, string $stored_token, string $provided_token ): bool {
        return is_array( $scheduled )
            && isset( $scheduled[ $hook ] )
            && isset( $this->handlers()[ $hook ] )
            && $stored_token !== ''
            && hash_equals( $stored_token, $provided_token );
    }
}
