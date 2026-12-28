"""Time synthetic guest orders against a disposable HTTPS WooCommerce installation."""
from concurrent.futures import ThreadPoolExecutor
from math import ceil
from time import perf_counter


def checkout_window(app, reuse, index, product):
    from api.proxy import _forward_request

    def shop(shopper):
        timings = {}
        token = {}
        quantity = shopper % 3 + 1
        email = f"buyer-{index}-{shopper}@example.invalid"

        def visit(action, route, expected=200, body=None):
            path = f"/?rest_route=/wc/store/v1/{route}&window={index}"
            with app.test_request_context(path, method="GET" if body is None else "POST",
                                          headers=token, json=body):
                start = perf_counter()
                response = _forward_request("127.0.0.1", "ALLOW")
                timings[action] = (perf_counter() - start) * 1000
            data = response.get_json(silent=True)
            if response.status_code != expected or not isinstance(data, dict):
                code = data.get("code", "") if isinstance(data, dict) else ""
                raise RuntimeError(f"Fixture {action} returned {response.status_code} {code}")
            return response, data

        response, cart = visit("open_cart", "cart")
        if cart["items_count"] != 0:
            raise RuntimeError("Expected a fresh cart")
        token["Cart-Token"] = response.headers["Cart-Token"]
        visit("add_item", "cart/add-item", 201, {"id": product, "quantity": quantity})
        _, cart = visit("read_cart", "cart")
        if (cart["items_count"] != quantity or len(cart["items"]) != 1
                or cart["items"][0]["id"] != product):
            raise RuntimeError("Unexpected synthetic cart contents")
        address = dict(first_name="Test", last_name="Shopper", address_1="123 Example St",
                       city="San Francisco", state="CA", postcode="94103", country="US",
                       email=email, phone="2025550100")
        _, order = visit("checkout", "checkout", body={"billing_address": address, "payment_method": "cod"})
        if order["payment_result"]["payment_status"] != "success" or order["billing_address"]["email"] != email:
            raise RuntimeError("Unexpected checkout result")
        return timings, [order["order_id"], email, quantity]

    with ThreadPoolExecutor(max_workers=4) as executor:
        shoppers = list(executor.map(shop, range(12)))
    stages = {}
    for action in shoppers[0][0]:
        values = sorted(t[action] for t, _ in shoppers)
        stages[action] = {f"p{p}_ms": round(values[ceil(p*len(values)/100)-1], 3) for p in (50, 95)}
    return dict(window=index, clients=4, reuse=reuse, requests=4*len(shoppers),
                stages=stages, receipts=[receipt for _, receipt in shoppers])
