<?php
$path = '/var/www/html/wp-content/plugins/woocommerce/includes/abstracts/abstract-wc-data.php';
$source = file_get_contents($path);
$points = [
    'public function update_meta_data( $key, $value, $meta_id = 0 ) {' => '[$key]',
    "public function set_props( \$props, \$context = 'set' ) {" => 'array_keys($props)',
];
foreach ($points as $signature => $keys) {
    if (substr_count($source, $signature) !== 1) {
        throw new RuntimeException('Unexpected WooCommerce setter signature');
    }
    $probe = 'if (!empty($GLOBALS["nw_meta_active"])) { nw_fixture_stage_meta($this, '
        . $keys . ', debug_backtrace(DEBUG_BACKTRACE_IGNORE_ARGS, 2)[1]); }';
    $source = str_replace($signature, $signature . "\n" . $probe, $source);
}
if (file_put_contents($path, $source) === false) {
    throw new RuntimeException('Failed to instrument disposable WooCommerce setters');
}
