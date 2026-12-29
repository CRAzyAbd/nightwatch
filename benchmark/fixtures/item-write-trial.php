<?php
// Run by WP-CLI in the disposable WooCommerce fixture.
use Automattic\WooCommerce\StoreApi\Utilities\OrderController;

function nw_expect($condition, $message) {
    if (!$condition) {
        throw new RuntimeException($message);
    }
}
function nw_cents($value) {
    return (int) round(100 * (float) $value);
}

function nw_verify_draft($id, $product_ids, $quantity) {
    global $wpdb;
    $order = wc_get_order($id);
    nw_expect($order && $order->get_status() === 'checkout-draft', 'Missing saved draft');
    $items = $order->get_items();
    nw_expect(count($items) === 2, 'Wrong line count');
    $snapshots = [];
    foreach ($items as $item) {
        $index = array_search($item->get_product_id(), $product_ids, true);
        nw_expect($index !== false, 'Unexpected product');
        $n = $index === 0 ? $quantity : 1;
        $before = ($index === 0 ? 1000 : 2000) * $n;
        nw_expect($item->get_quantity() === $n && nw_cents($item->get_subtotal()) === $before
            && nw_cents($item->get_total()) === (int) round(.9 * $before)
            && nw_cents($item->get_total_tax()) === (int) round(.09 * $before), 'Wrong saved line amounts');
        $rows = $wpdb->get_results($wpdb->prepare("SELECT meta_id,meta_key,meta_value FROM {$wpdb->prefix}woocommerce_order_itemmeta WHERE order_item_id=%d", $item->get_id()));
        $ids = [];
        foreach ($rows as $row) {
            nw_expect(!isset($ids[$row->meta_key]), 'Duplicated line metadata');
            $ids[$row->meta_key] = (int) $row->meta_id;
            nw_expect(get_metadata('order_item', $item->get_id(), $row->meta_key, true) === maybe_unserialize($row->meta_value), 'Cache and database disagree');
        }
        $keys = ['_qty','_product_id','_variation_id','_tax_class','_line_subtotal','_line_total','_line_subtotal_tax','_line_tax','_line_tax_data'];
        nw_expect(!array_diff($keys, array_keys($ids)), 'Missing required line metadata');
        ksort($ids);
        $snapshots[$item->get_id()] = $ids;
    }
    $subtotal = $quantity*1000 + 2000;
    nw_expect(count($order->get_shipping_methods()) === 1 && nw_cents($order->get_shipping_total()) === 500
        && nw_cents($order->get_shipping_tax()) === 50, 'Wrong shipping line or shipping tax');
    nw_expect($order->get_coupon_codes() === ['fixture-ten'] && nw_cents($order->get_discount_total()) === (int) round(.1*$subtotal), 'Wrong saved coupon');
    nw_expect(nw_cents($order->get_total()) === (int) round(.99*$subtotal) + 550, 'Wrong saved order total');
    return $snapshots;
}

update_option('woocommerce_calc_taxes', 'yes');
update_option('woocommerce_prices_include_tax', 'no');
update_option('woocommerce_tax_based_on', 'shipping');
update_option('woocommerce_enable_coupons', 'yes');
update_option('woocommerce_ship_to_countries', '');
update_option('woocommerce_shipping_cost_requires_address', 'no');
WC_Tax::_insert_tax_rate(['tax_rate_country'=>'US','tax_rate_state'=>'CA','tax_rate'=>'10.0000',
    'tax_rate_name'=>'Fixture tax','tax_rate_priority'=>1,'tax_rate_shipping'=>1,'tax_rate_class'=>'']);
$zone = new WC_Shipping_Zone(0);
$instance = $zone->add_shipping_method('flat_rate');
update_option("woocommerce_flat_rate_${instance}_settings", ['title'=>'Fixture delivery','cost'=>'5','tax_status'=>'taxable']);
$coupon = new WC_Coupon();
$coupon->set_code('fixture-ten');
$coupon->set_discount_type('percent');
$coupon->set_amount(10);
$coupon->save();
$product_ids = [];
foreach ([10,20] as $price) {
    $product = new WC_Product_Simple();
    $product->set_name("Fixture physical item $price");
    $product->set_regular_price((string) $price);
    $product->set_tax_status('taxable');
    $product->save();
    $product_ids[] = $product->get_id();
}

wc_load_cart();
foreach (['shipping','billing'] as $address) {
    foreach (['country'=>'US','state'=>'CA','city'=>'San Francisco','postcode'=>'94103','address_1'=>'123 Fixture St'] as $key=>$value) {
        WC()->customer->{"set_{$address}_{$key}"}($value);
    }
}
WC()->customer->set_calculated_shipping(true);
WC()->session->set('chosen_shipping_methods', ["flat_rate:$instance"]);
$controller = new OrderController();
$timings = [];
for ($trial=0; $trial<4; $trial++) {
    WC()->cart->empty_cart();
    $line = WC()->cart->add_to_cart($product_ids[0], 2);
    nw_expect($line && WC()->cart->add_to_cart($product_ids[1], 1), 'Cart setup failed');
    nw_expect(WC()->cart->apply_coupon('fixture-ten'), 'Coupon rejected');
    WC()->cart->calculate_totals();
    $start = hrtime(true);
    $order = $controller->create_order_from_cart();
    $timings[] = (hrtime(true) - $start)/1e6;
    $snapshot = nw_verify_draft($order->get_id(), $product_ids, 2);
    $controller->update_order_from_cart($order);
    nw_expect($snapshot === nw_verify_draft($order->get_id(), $product_ids, 2), 'No-op update replaced metadata IDs');
    WC()->cart->set_quantity($line, 3);
    $controller->update_order_from_cart($order);
    nw_verify_draft($order->get_id(), $product_ids, 3);
}
echo wp_json_encode(['drafts'=>count($timings), 'create_ms'=>$timings]);
