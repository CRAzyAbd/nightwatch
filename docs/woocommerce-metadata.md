# What WooCommerce writes when a cart becomes a draft order

Two fresh WooCommerce 11.4.1 installations on WordPress 7.2 reconciled 384 synthetic orders, 1,536 requests and **6,528 individual metadata inserts**. Each order contained one line for a virtual product and used offline payment. In each draft the eight order fields and nine line-item fields below appeared exactly once. The prior full checkout profile put the draft at 13.7–14.8 ms median, within a 78.6–80.1 ms median PHP checkout request. [Trace results](woocommerce-metadata.json) · [Checkout profile](woocommerce-order-profile.json)

## From field setter to database insert

All eight order fields passed through `WC_Data::update_meta_data` and were persisted through `CustomMetaDataStore::add_meta` into `wc_orders_meta`. The caller column names the method that supplied the field.

| Order metadata key | Caller | Use in the pinned implementation |
|---|---|---|
| `_line_items_hash` | `OrderController::update_line_items_from_cart` | Compare the cart's product lines with the draft's lines on later synchronization. |
| `_shipping_hash` | Same method | Decide whether shipping lines need rebuilding. |
| `_coupons_hash` | Same method | Decide whether coupon lines need rebuilding. |
| `_fees_hash` | Same method | Decide whether fee lines need rebuilding. |
| `_taxes_hash` | Same method | Decide whether tax lines need rebuilding. |
| `is_vat_exempt` | `OrderController::update_order_from_cart` | Copy the cart customer's VAT exemption state onto the order. |
| `_billing_address_index` | `OrdersTableDataStore::update_address_index_meta` | Store the concatenated billing address for search. |
| `_shipping_address_index` | Same method | Store the corresponding shipping-address search index. |

All nine item fields originated in `WC_Checkout::create_order_line_items` via `WC_Data::set_props`. Their writer was `WC_Order_Item_Product_Data_Store::save_item_data`, which calls WordPress `update_metadata` for each property. On these new items the call ultimately inserted a row in `woocommerce_order_itemmeta`.

| Item metadata key | WooCommerce property | Source in the cart-to-order mapping |
|---|---|---|
| `_product_id` | `product_id` | Product ID, or parent product for a variation |
| `_variation_id` | `variation_id` | Variation ID, with zero for a simple product |
| `_qty` | `quantity` | Quantity in the cart |
| `_tax_class` | `tax_class` | Product tax class |
| `_line_subtotal` | `subtotal` | Cart line subtotal before discounts |
| `_line_subtotal_tax` | `subtotal_tax` | Tax on the line subtotal |
| `_line_total` | `total` | Cart line total after discounts |
| `_line_tax` | `total_tax` | Tax on the line total |
| `_line_tax_data` | `taxes` | Per-rate tax breakdown |

## Optimization decision

**Keep the 17 fields.** The five hashes drive later synchronization. The other order fields carry tax or search semantics. Line-item rows represent the purchased product, quantity and financial record. A zero tax amount or variation ID in this fixture is insufficient evidence that omitting the row would preserve extension behavior. The 17 insert calls together averaged **3.83–4.15 ms of WordPress query time per draft** across the four installation/transport groups.

**The first candidate was the item writer's read-before-insert behavior for a newly created line.** The trace saw one metadata-ID lookup per field plus eight item-metadata cache refills during the nine update calls. The lookups averaged 0.48–0.55 ms per draft and the refills 0.43–0.47 ms. Together they account for 0.91–1.01 ms in this fixture. An end-to-end saving still requires a paired implementation test. WordPress invokes metadata filters, checks existing values and invalidates caches on this path. A new-item fast path would require equivalent hook behavior, correct cache contents, correct IDs and identical results on a subsequent update. Testing that belongs in an isolated WooCommerce experiment upstream of NIGHTWATCH.

Batching inserts has a larger theoretical query-time budget and would require additional compatibility testing. Individual metadata IDs, hooks, read-after-write visibility and partial failures matter. Before considering a store change, repeat the trace on multi-line, variant, taxed, discounted and shipped orders, and on an existing draft. Broader NIGHTWATCH release readiness still depends on application-specific shadow validation. [Product status and release criteria](product-status.md)

## Two-line draft comparison

The disposable fixture compared the stock write path with a change restricted to newly created product lines. On a cold metadata cache the candidate checks for the field’s ID first. An absent field goes through the normal WordPress add operation. An existing field falls through to the stock update path. The comparison used WordPress 7.2, WooCommerce 11.4.1, MariaDB and the Store API order controller invoked from WP-CLI.

Two independent installations each ran eight windows of eight drafts, with four windows per mode. The second installation reversed the sequence. An additional 12 drafts per installation exercised extension callbacks outside the timed windows. Each draft contained two physical products, a 10% coupon, 10% tax and $5 taxable flat-rate shipping. Both writers produced a $45.10 total. Increasing the first quantity from two to three on the same draft produced $55.00. An unchanged cart and an in-place tax-class edit preserved the line metadata IDs. The test checked the saved quantities, prices, coupon, shipping, tax, required keys and cached values against the database.

| Metric, stock → candidate | Stock-first installation | Candidate-first installation |
| --- | ---: | ---: |
| Median create queries | 147 → 131 | 147 → 131 |
| Median create time | 12.07 → 11.49 ms | 12.17 → 11.58 ms |
| 95th percentile create time | 17.08 → 14.29 ms | 13.45 → 14.74 ms |
| Median changed-cart update | 11.49 → 11.08 ms | 11.65 → 11.28 ms |
| 95th percentile changed-cart update | 12.24 → 14.06 ms | 12.57 → 13.58 ms |

The ordinary observer counted 31 metadata-ID queries in each mode and 37 → 21 item-cache fills during creation. All nine fields persisted on each line. Each cart quantity change created replacement lines and used the shortcut 16 times. Direct edits to an existing line and unchanged-cart updates used it zero times.

The observed hook sequences matched for ordinary writes, a plugin prepopulating the quantity, a plugin completing the write itself, immediate reads by an add callback, a metadata read filter and a cache filter. Prepopulating the quantity retained its metadata ID and raised the candidate’s ID lookup count from 31 to 33 because of the fallback. The add callback that read each new value saw the correct value and warmed the cache, removing the opportunity for the shortcut. [Counts and timings](woocommerce-item-writes.json)

**Keep the candidate in the benchmark.** It saved 16 queries and about 0.6 ms of median draft creation time on each installation. Changed-cart updates had a slower 95th percentile in both runs. These are sequential controller measurements with simple products. Concurrent edits, product variations, persistent object caches, representative store extensions and end-to-end checkout latency need separate evidence before recommending an upstream change.

To repeat both installations, run the following from the repository root with Docker available. Each invocation creates and removes a private store and prints its sample windows and compatibility results as JSON.

```sh
python3 scripts/check_wordpress.py --shop --item-writes
python3 scripts/check_wordpress.py --shop --item-writes --candidate-first
```

## Reproduce the trace

```sh
python3 scripts/check_wordpress.py --shop --https-checkout --profile-order --trace-metadata
python3 scripts/check_wordpress.py --shop --https-checkout --profile-order --trace-metadata --reuse-first
```

Use `--zip PATH` for the verified local WooCommerce archive. The harness instruments the pinned setters only inside the disposable store. It joins object identity and field name at staging time to the object and key at the database call. The trace accepts a fixed list of field and caller names. It reconciles the insert count and accumulated query time per table against the independent draft query profile. The JSON report records aggregate names, counts and timing. Each transport setting covers 96 orders per installation. Timings include the effects of instrumentation and the shared host. [Fixture tracer](../benchmark/fixtures/metadata-trace.php)
