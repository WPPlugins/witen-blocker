<?php
/** WooCommerce My Account signup activity on the Witen settings page. */
if ( ! defined( 'ABSPATH' ) ) {
    exit;
}
$witen_review = Witen_Audit_Log::woocommerce_signup_review();
?>
<h3><?php esc_html_e( 'WooCommerce account signups', 'witen-blocker' ); ?></h3>
<?php if ( null === $witen_review ) : ?>
    <p><?php esc_html_e( 'The activity log is unavailable.', 'witen-blocker' ); ?></p>
<?php elseif ( 0 === $witen_review['total'] ) : ?>
    <p><?php esc_html_e( 'No refused My Account signups in the activity log for the past seven days.', 'witen-blocker' ); ?></p>
<?php else : ?>
    <p><?php
    if ( $witen_review['truncated'] ) {
        esc_html_e( 'Showing the latest 100 refused My Account signups from the past seven days.', 'witen-blocker' );
    } else {
        /* translators: %s: Number of refused registration attempts. */
        printf( esc_html__( 'Refused My Account signups in the past seven days: %s.', 'witen-blocker' ), esc_html( number_format_i18n( $witen_review['total'] ) ) );
    }
    echo ' ';
    /* translators: %s: Count of IP addresses with more than one refusal in the displayed sample. */
    printf( esc_html__( 'IP addresses with repeat attempts: %s.', 'witen-blocker' ), esc_html( number_format_i18n( $witen_review['repeat_addresses'] ) ) );
    ?></p>
    <details><summary><?php esc_html_e( 'Review the latest refusals', 'witen-blocker' ); ?></summary>
        <?php $witen_checks = [
            'honeypot'         => __( 'Hidden field filled', 'witen-blocker' ),
            'username_message' => __( 'Username matched a spam check', 'witen-blocker' ),
            'form_token'       => __( 'Form timing or token check failed', 'witen-blocker' ),
            'shared_list'      => __( 'Address on shared signup spam list', 'witen-blocker' ),
        ]; ?>
        <ul><?php foreach ( $witen_review['recent'] as $witen_row ) : ?>
            <li><?php echo esc_html( implode( ' · ', array_filter( [
                $witen_row['at'], $witen_row['ip'], implode( ', ', array_map( static fn( $key ) => $witen_checks[ $key ], $witen_row['reasons'] ) ),
            ] ) ) ); ?></li>
        <?php endforeach; ?></ul>
        <p><?php esc_html_e( 'Compare the time and failed check with customer support reports when investigating a mistaken refusal. A shared IP can represent several shoppers.', 'witen-blocker' ); ?></p>
    </details>
<?php endif; ?>
