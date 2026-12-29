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
$edit_class = WC_Tax::create_tax_class('Fixture edit', 'fixture-edit');
nw_expect(!is_wp_error($edit_class), 'Could not register fixture tax class');
WC_Tax::_insert_tax_rate(['tax_rate_country'=>'US','tax_rate_state'=>'CA','tax_rate'=>'10.0000',
    'tax_rate_name'=>'Fixture tax','tax_rate_priority'=>1,'tax_rate_shipping'=>1,'tax_rate_class'=>'']);
$zone = new WC_Shipping_Zone(0);
$instance = $zone->add_shipping_method('flat_rate');
update_option("woocommerce_flat_rate_{$instance}_settings", ['title'=>'Fixture delivery','cost'=>'5','tax_status'=>'taxable']);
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
function nw_run_draft($controller, $product_ids) {
    global $wpdb;
    WC()->cart->empty_cart();
    $line = WC()->cart->add_to_cart($product_ids[0], 2);
    nw_expect($line && WC()->cart->add_to_cart($product_ids[1], 1), 'Cart setup failed');
    nw_expect(WC()->cart->apply_coupon('fixture-ten'), 'Coupon rejected');
    WC()->cart->calculate_totals();
    $GLOBALS['nw_item_hits'] = 0;
    $GLOBALS['nw_measure_create'] = true;
    $start_queries = $wpdb->num_queries;
    $start = hrtime(true);
    $order = $controller->create_order_from_cart();
    $create = ['ms'=>(hrtime(true)-$start)/1e6, 'queries'=>$wpdb->num_queries-$start_queries,
               'fast_adds'=>$GLOBALS['nw_item_hits']];
    $GLOBALS['nw_measure_create'] = false;
    $snapshot = nw_verify_draft($order->get_id(), $product_ids, 2);
    $start = hrtime(true);
    $controller->update_order_from_cart($order);
    $noop_ms = (hrtime(true)-$start)/1e6;
    nw_expect($snapshot === nw_verify_draft($order->get_id(), $product_ids, 2), 'No-op update replaced metadata IDs');
    // Modify an existing item in place and restore it before the changed-cart update.
    $item = array_values($order->get_items())[0];
    $item->set_tax_class('fixture-edit');
    $item->save();
    $id = $item->get_id();
    nw_expect(get_metadata('order_item', $id, '_tax_class', true) === 'fixture-edit', 'Stale updated tax class');
    nw_expect(get_metadata_by_mid('order_item', $snapshot[$id]['_tax_class'])->meta_value === 'fixture-edit',
              'Existing metadata ID changed on update');
    $item->set_tax_class('');
    $item->save();
    nw_expect($snapshot === nw_verify_draft($order->get_id(), $product_ids, 2), 'In-place edit replaced metadata');
    nw_expect($GLOBALS['nw_item_hits'] === $create['fast_adds'], 'Existing item entered new-item path');
    WC()->cart->set_quantity($line, 3);
    $start = hrtime(true);
    $controller->update_order_from_cart($order);
    $changed_ms = (hrtime(true)-$start)/1e6;
    nw_verify_draft($order->get_id(), $product_ids, 3);
    return ['create'=>$create, 'noop_ms'=>$noop_ms, 'changed_ms'=>$changed_ms,
            'changed_fast_adds'=>$GLOBALS['nw_item_hits']-$create['fast_adds']];
}

$windows = [];
foreach ([false,true,true,false,true,false,false,true] as $candidate) {
    $enabled = getenv('NW_CANDIDATE_FIRST') === '1' ? !$candidate : $candidate;
    $GLOBALS['nw_try_item_writes'] = $enabled;
    $samples = [];
    for ($trial=0; $trial<8; $trial++) {
        $samples[] = nw_run_draft($controller, $product_ids);
    }
    $windows[] = ['candidate'=>$enabled, 'samples'=>$samples];
}
// Keep hook observers outside the timed windows. Compare their normalized event
// sequences using the same real controller, draft updates and persisted-value checks.
function nw_check_observers($controller, $product_ids, $scenario, $enabled) {
    global $wpdb;
    $GLOBALS['nw_try_item_writes'] = $enabled;
    $events = [];
    $hooks = [];
    $seeded_ids = [];
    $checked_ids = [];
    $counts = ['id_lookups'=>0, 'cache_fills'=>0];
    $register = function ($hook, $callback, $args) use (&$hooks) {
        add_filter($hook, $callback, 10, $args);
        $hooks[] = [$hook, $callback];
    };
    $register('query', function ($sql) use (&$counts, $wpdb) {
        if (!empty($GLOBALS['nw_measure_create'])) {
            $table = $wpdb->prefix . 'woocommerce_order_itemmeta';
            if (str_starts_with($sql, "SELECT meta_id FROM $table WHERE meta_key = ")) {
                $counts['id_lookups']++;
            } elseif (str_starts_with($sql, "SELECT order_item_id, meta_key, meta_value FROM $table ")) {
                $counts['cache_fills']++;
            }
        }
        return $sql;
    }, 1);
    if ($scenario === 'read_filter' || $scenario === 'cache_filter') {
        $hook = $scenario === 'read_filter' ? 'get_order_item_metadata' : 'update_order_item_metadata_cache';
        $register($hook, function ($result) use (&$events, $hook) {
            $events[] = $hook;
            return $result;
        }, 1);
    }
    $register('update_order_item_metadata', function ($check, $id, $key, $value) use (
        &$events, &$seeded_ids, $scenario
    ) {
        $events[] = "before-update:$key";
        if ($key === '_qty' && !isset($seeded_ids[$id]) && in_array($scenario, ['seed','intercept'], true)) {
            $seeded_ids[$id] = add_metadata('order_item', $id, $key, $scenario === 'seed' ? 999 : $value);
            nw_expect($seeded_ids[$id] > 0, 'Could not prepopulate metadata');
            if ($scenario === 'intercept') {
                return true; // The extension supplied the requested quantity.
            }
        }
        return $check;
    }, 4);
    foreach (['add_order_item_meta','added_order_item_meta','update_order_item_meta','updated_order_item_meta'] as $hook) {
        $register($hook, function (...$args) use ($hook, $scenario, &$events, &$seeded_ids, &$checked_ids) {
            $after_add = $hook === 'added_order_item_meta';
            $key = $hook === 'add_order_item_meta' ? $args[1] : $args[2];
            $events[] = "$hook:$key";
            if ($hook === 'updated_order_item_meta' && $key === '_qty' && isset($seeded_ids[$args[1]])) {
                nw_expect((int)$args[0] === (int)$seeded_ids[$args[1]], 'Prepopulated metadata ID replaced');
                $checked_ids[$args[1]] = true;
            }
            if ($after_add && $scenario === 'read_after_add') {
                $visible = get_metadata('order_item', $args[1], $key, true);
                nw_expect(maybe_serialize($visible) === maybe_serialize($args[3]) ||
                          (is_scalar($visible) && is_scalar($args[3]) && (string)$visible === (string)$args[3]),
                          'Add hook observed stale metadata');
            }
        }, 4);
    }
    try {
        $result = nw_run_draft($controller, $product_ids);
        if ($scenario === 'seed') {
            nw_expect(count($checked_ids) >= 2 && count($checked_ids) === count($seeded_ids), 'Missing seeded update');
        } elseif ($scenario === 'intercept') {
            nw_expect(count($seeded_ids) >= 2 && !$checked_ids, 'Vetoed update executed');
        } elseif ($scenario === 'cache_filter' || $scenario === 'read_filter') {
            nw_expect($result['create']['fast_adds'] === 0 && $result['changed_fast_adds'] === 0, 'Hook fallback failed');
        }
        return ['events'=>count($events), 'sequence'=>hash('sha256', wp_json_encode($events)),
                'create_reads'=>$counts, 'fast_adds'=>$result['create']['fast_adds']];
    } finally {
        foreach ($hooks as [$hook, $callback]) {
            remove_filter($hook, $callback, 10);
        }
    }
}

$checks = [];
foreach (['ordinary','seed','intercept','read_after_add','read_filter','cache_filter'] as $scenario) {
    $stock = nw_check_observers($controller, $product_ids, $scenario, false);
    $candidate = nw_check_observers($controller, $product_ids, $scenario, true);
    nw_expect($stock['events'] > 0 && $stock['sequence'] === $candidate['sequence'], "Hook sequence mismatch: $scenario");
    if ($scenario === 'ordinary') {
        nw_expect($stock['create_reads']['id_lookups'] === $candidate['create_reads']['id_lookups'] &&
                  $candidate['fast_adds'] > 0 &&
                  $stock['create_reads']['cache_fills'] - $candidate['create_reads']['cache_fills'] === $candidate['fast_adds'],
                  'Expected one avoided cache refill per shortcut');
    }
    $checks[$scenario] = ['stock'=>$stock, 'candidate'=>$candidate];
}

echo wp_json_encode(['timed_drafts'=>64, 'compatibility_drafts'=>12, 'windows'=>$windows, 'checks'=>$checks]);
