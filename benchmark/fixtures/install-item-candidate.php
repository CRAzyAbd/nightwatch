<?php
// Only executed in the private disposable WordPress volume by --item-writes.
function nw_replace_once($file, $needle, $replacement) {
    $source = file_get_contents($file);
    if (substr_count($source, $needle) !== 1 ||
        file_put_contents($file, str_replace($needle, $replacement, $source)) === false) {
        throw new RuntimeException('Unexpected fixture source');
    }
}

$root = '/var/www/html';
$file = "$root/wp-content/plugins/woocommerce/includes/data-stores/abstract-wc-order-item-type-data-store.php";
$create = "\$item->set_id( \$wpdb->insert_id );\n\t\t\$this->save_item_data( \$item );";
nw_replace_once($file, $create, <<<'CODE'
$item->set_id( $wpdb->insert_id );
        if (!empty($GLOBALS['nw_try_item_writes']) && $item instanceof WC_Order_Item_Product) {
            $previous = $GLOBALS['nw_new_item_id'] ?? null;
            $GLOBALS['nw_new_item_id'] = $item->get_id();
            try {
                $this->save_item_data($item);
            } finally {
                $GLOBALS['nw_new_item_id'] = $previous;
            }
        } else {
            $this->save_item_data($item);
        }
CODE);

$file = "$root/wp-includes/meta.php";
$anchor = '// Compare existing value to new value if no prev value given and the key exists only once.';
nw_replace_once($file, $anchor, <<<'CODE'
if ($meta_type === 'order_item' && ($GLOBALS['nw_new_item_id'] ?? null) === $object_id
        && empty($prev_value) && !wp_using_ext_object_cache()
        && in_array($meta_key, ['_product_id', '_variation_id', '_qty', '_tax_class', '_line_subtotal',
                               '_line_subtotal_tax', '_line_total', '_line_tax', '_line_tax_data'], true)
        && !has_filter('all') && !has_filter('get_order_item_metadata')
        && !has_filter('update_order_item_metadata_cache')
        && false === wp_cache_get($object_id, 'order_item_meta')) {
    // The stock absence check still runs. An absent key needs no old-value cache fill.
    $ids = $wpdb->get_col($wpdb->prepare("SELECT $id_column FROM $table WHERE meta_key = %s AND $column = %d", $meta_key, $object_id));
    if (!$wpdb->last_error && !$ids) {
        ++$GLOBALS['nw_item_hits'];
        return add_metadata($meta_type, $object_id, $raw_meta_key, $passed_value);
    }
}
// Compare existing value to new value if no prev value given and the key exists only once.
CODE);
