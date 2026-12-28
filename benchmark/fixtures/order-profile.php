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
    file_put_contents('/tmp/nw-order-profile.jsonl', json_encode($row, JSON_THROW_ON_ERROR) . "\n",
                      FILE_APPEND | LOCK_EX);
});
