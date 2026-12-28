<?php
// Loaded only by the private checkout fixture's SSL virtual host.
if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST'
    || ($_GET['rest_route'] ?? '') !== '/wc/store/v1/checkout'
    || ($_GET['step'] ?? '') !== 'checkout') {
    return;
}
define('SAVEQUERIES', true);

function nw_fixture_mark() {
    global $wpdb;
    $usage = getrusage();
    $cpu = ($usage['ru_utime.tv_sec'] + $usage['ru_stime.tv_sec']) * 1000000
        + $usage['ru_utime.tv_usec'] + $usage['ru_stime.tv_usec'];
    return [hrtime(true), $cpu, isset($wpdb->queries) ? count($wpdb->queries) : 0];
}

function nw_fixture_interval($start, $end) {
    global $wpdb;
    $sql_ms = 0.0;
    for ($i = $start[2]; $i < $end[2]; $i++) {
        $sql_ms += $wpdb->queries[$i][1] * 1000;
    }
    return ['wall_ms' => ($end[0] - $start[0]) / 1000000, 'cpu_ms' => ($end[1] - $start[1]) / 1000,
            'sql_ms' => $sql_ms, 'queries' => $end[2] - $start[2]];
}

// Classify only the leading operation and the target of a simple write.
// Export fixed labels. Statement text and identifiers stay in request memory.
function nw_fixture_query_group($sql, $prefix) {
    if (preg_match('/^\s*SELECT\b/i', $sql)) {
        return 'select';
    }
    if (preg_match('/^\s*(START TRANSACTION|COMMIT|ROLLBACK|BEGIN)\b/i', $sql)) {
        return 'transaction';
    }
    if (!preg_match('/^\s*(INSERT(?: IGNORE)? INTO|REPLACE INTO|UPDATE|DELETE FROM)\s+`?([a-z0-9_]+)`?\s*/i', $sql, $m)) {
        return 'other';
    }
    $verb = strtolower(explode(' ', $m[1])[0]);
    $families = [
        'wc_orders' => 'order', 'wc_order_addresses' => 'order', 'wc_order_operational_data' => 'order',
        'wc_orders_meta' => 'order_meta', 'woocommerce_order_items' => 'items',
        'woocommerce_order_itemmeta' => 'item_meta', 'posts' => 'posts', 'postmeta' => 'post_meta',
        'options' => 'options',
    ];
    $family = str_starts_with($m[2], $prefix) ? ($families[substr($m[2], strlen($prefix))] ?? 'other') : 'other';
    return $verb . '_' . $family;
}

function nw_fixture_draft_queries($start, $end) {
    global $wpdb;
    $groups = [];
    for ($i = $start[2]; $i < $end[2]; $i++) {
        $entry = $wpdb->queries[$i];
        $label = nw_fixture_query_group($entry[0], $wpdb->prefix);
        $groups[$label] ??= ['queries' => 0, 'sql_ms' => 0.0];
        $groups[$label]['queries']++;
        $groups[$label]['sql_ms'] += $entry[1] * 1000;
    }
    return $groups;
}

$GLOBALS['nw_fixture_profile_active'] = true;
$entry = nw_fixture_mark();
register_shutdown_function(function () use ($entry) {
    $end = nw_fixture_mark();
    if (!isset($GLOBALS['nw_fixture_draft_start'], $GLOBALS['nw_fixture_draft_end'])) {
        return; // The host requires one complete record per reconciled checkout.
    }
    $row = ['window' => (int)$_GET['window'], 'sample' => (int)$_GET['sample'],
            'php_request' => nw_fixture_interval($entry, $end),
            'create_order_from_cart' => nw_fixture_interval($GLOBALS['nw_fixture_draft_start'],
                                                          $GLOBALS['nw_fixture_draft_end'])];
    $row['draft_query_groups'] = nw_fixture_draft_queries($GLOBALS['nw_fixture_draft_start'],
                                                        $GLOBALS['nw_fixture_draft_end']);
    file_put_contents('/tmp/nw-order-profile.jsonl', json_encode($row, JSON_THROW_ON_ERROR) . "\n",
                      FILE_APPEND | LOCK_EX);
});
