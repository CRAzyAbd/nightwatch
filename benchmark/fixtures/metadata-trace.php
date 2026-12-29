<?php
// Only field names from the pinned fixture are eligible for export.
const NW_ITEM_FIELDS = [
    '_product_id' => 'product_id', '_variation_id' => 'variation_id', '_qty' => 'quantity',
    '_tax_class' => 'tax_class', '_line_subtotal' => 'subtotal', '_line_subtotal_tax' => 'subtotal_tax',
    '_line_total' => 'total', '_line_tax' => 'total_tax', '_line_tax_data' => 'taxes',
];
const NW_ORDER_FIELDS = ['_line_items_hash', '_shipping_hash', '_coupons_hash', '_fees_hash',
    '_taxes_hash', 'is_vat_exempt', '_billing_address_index', '_shipping_address_index'];

function nw_fixture_stage_meta($object, $keys, $caller) {
    $name = basename(str_replace('\\', '/', $caller['class'] ?? '')) . '::' . ($caller['function'] ?? '');
    if ($object instanceof WC_Order_Item_Product && $name === 'WC_Checkout::create_order_line_items') {
        $fields = array_keys(array_intersect(NW_ITEM_FIELDS, $keys));
    } elseif ($object instanceof WC_Order && in_array($name, [
        'OrderController::update_line_items_from_cart', 'OrderController::update_order_from_cart',
        'OrdersTableDataStore::update_address_index_meta',
    ], true)) {
        $fields = array_intersect($keys, NW_ORDER_FIELDS);
    } else {
        return;
    }
    foreach ($fields as $field) {
        $GLOBALS['nw_meta_origins'][spl_object_id($object)][$field] = $name;
    }
}

function nw_fixture_meta_query($custom, $sql, $seconds) {
    global $wpdb;
    $family = nw_fixture_query_group($sql, $wpdb->prefix);
    if ($family === 'select' && str_contains($sql, $wpdb->prefix . 'woocommerce_order_itemmeta')) {
        $field = null;
        $writer = false;
        $cache = false;
        foreach (debug_backtrace(0, 55) as $frame) {
            if ($frame['function'] === 'update_metadata' && ($frame['args'][0] ?? '') === 'order_item') {
                $field = $frame['args'][2];
            }
            if (($frame['class'] ?? '') === 'WC_Order_Item_Product_Data_Store' && $frame['function'] === 'save_item_data') {
                $writer = true;
            }
            $cache = $cache || $frame['function'] === 'update_meta_cache';
        }
        if ($writer && isset(NW_ITEM_FIELDS[$field])) {
            $kind = $cache ? 'cache_fill' : 'other';
            if (str_starts_with($sql, 'SELECT meta_id FROM ' . $wpdb->prefix . 'woocommerce_order_itemmeta WHERE meta_key = ')) {
                $kind = 'existing_ids';
            }
            $GLOBALS['nw_meta_reads'][] = [$field, $kind, $seconds * 1000];
        }
        return $custom;
    }
    if (!in_array($family, ['insert_item_meta', 'insert_order_meta'], true)) {
        return $custom;
    }
    $key = null;
    $object = null;
    $writer = null;
    foreach (debug_backtrace(0, 60) as $frame) {
        $class = basename(str_replace('\\', '/', $frame['class'] ?? ''));
        $method = $class . '::' . $frame['function'];
        if ($method === 'wpdb::insert') {
            $key = $frame['args'][1]['meta_key'] ?? null;
        } elseif (in_array($method, ['WC_Order_Item_Product_Data_Store::save_item_data',
                                      'CustomMetaDataStore::add_meta'], true)) {
            $object = $frame['args'][0];
            $writer = $method;
        }
    }
    $allowed = $family === 'insert_item_meta' ? array_keys(NW_ITEM_FIELDS) : NW_ORDER_FIELDS;
    $field = in_array($key, $allowed, true) ? $key : 'unmapped';
    $origin = $object ? ($GLOBALS['nw_meta_origins'][spl_object_id($object)][$field] ?? 'unmapped') : 'unmapped';
    $GLOBALS['nw_meta_writes'][] = [$family, $field, $origin, $writer ?? 'unmapped', $seconds * 1000];
    return $custom;
}
