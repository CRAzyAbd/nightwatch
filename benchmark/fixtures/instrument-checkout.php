<?php
// Fail closed if the pinned checkout implementation changes.
$path = '/var/www/html/wp-content/plugins/woocommerce/src/StoreApi/Routes/V1/Checkout.php';
$source = file_get_contents($path);
$call = '$this->order = $this->order_controller->create_order_from_cart();';
if (substr_count($source, $call) !== 1) {
    throw new RuntimeException('Unexpected WooCommerce checkout implementation');
}
$replacement = <<<'CODE'
if (!empty($GLOBALS['nw_fixture_profile_active'])) {
            $GLOBALS['nw_fixture_draft_start'] = nw_fixture_mark();
        }
        $this->order = $this->order_controller->create_order_from_cart();
        if (!empty($GLOBALS['nw_fixture_profile_active'])) {
            $GLOBALS['nw_fixture_draft_end'] = nw_fixture_mark();
        }
CODE;
if (file_put_contents($path, str_replace($call, $replacement, $source)) === false) {
    throw new RuntimeException('Could not instrument disposable checkout');
}
