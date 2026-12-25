# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""A solution of each longer job, in the form `scripted.py` explains. They
show that every job can be done from what the tools answer."""

HARD_SCRIPTS = {
    "overdue-terms": (
        [
            r"Take the invoices .* customer in (?P<one>\w+) or (?P<two>\w+) .* more than (?P<limit>\d+) euros",
            r"Shorten the payment terms of customers in (?P<one>\w+) and (?P<two>\w+) .* more than (?P<limit>\d+) euros",
        ],
        ["list_customers", "list_invoices", "list_payments", "list_tickets", "update_customer"],
        """names = [c["id"] for country in ($one, $two) for c in pages("crm:list_customers", {"country": country})]
invoices = [i for m in ("2026-08", "2026-09", "2026-10") for i in pages("books:list_invoices", {"month": m}) if i["customer_id"] in names]
paid = call_all([("books:list_payments", {"invoice_number": i["number"]}) for i in invoices])
owed = {}
for i, p in zip(invoices, paid):
    owed[i["customer_id"]] = owed.get(i["customer_id"], 0) + i["amount_eur"] - sum(x["amount_eur"] for x in p["items"])
billing = {t["customer_id"] for t in pages("help:list_tickets", {"queue": "billing", "status": "open"})}
late = [c for c in names if owed.get(c, 0) > $limit]
call_all([("crm:update_customer", {"customer_id": c, "terms_days": 5 if c in billing else 10}) for c in late])
return sum(owed[c] for c in late)
""",
    ),
    "budget-restock": (
        [
            r"In the (?P<warehouse>\w+) warehouse, go through .* a budget of (?P<budget>\d+) euros",
            r"Restock (?P<warehouse>\w+) with a budget of (?P<budget>\d+) euros",
        ],
        ["list_stock", "list_suppliers", "create_purchase_order"],
        """low = [s for s in pages("stock:list_stock", {"warehouse": $warehouse}) if s["on_hand"] < s["reorder_point"]]
low.sort(key=lambda s: s["product_id"])
offers = call_all([("stock:list_suppliers", {"product_id": s["product_id"]}) for s in low])
left, buys = $budget, []
for s, offer in zip(low, offers):
    best = min(offer["items"], key=lambda o: (o["lead_days"], o["unit_cost_eur"]))
    quantity = s["target_level"] - s["on_hand"]
    cost = round(quantity * best["unit_cost_eur"], 2)
    if cost <= left:
        left = round(left - cost, 2)
        buys.append({"supplier_id": best["supplier_id"], "product_id": s["product_id"], "warehouse": $warehouse, "quantity": quantity})
call_all([("stock:create_purchase_order", b) for b in buys])
return left
""",
    ),
    "people-hours": (
        [
            r"Take the time entries .* begin on (?P<a>[\d-]+), (?P<b>[\d-]+), (?P<c>[\d-]+) and (?P<d>[\d-]+)\. .* led by (?P<lead>.+?), billable .* more than (?P<limit>\d+) hours",
            r"Who worked more than (?P<limit>\d+) hours on projects led by (?P<lead>.+?) in the four weeks that begin on (?P<a>[\d-]+), (?P<b>[\d-]+), (?P<c>[\d-]+) and (?P<d>[\d-]+)\?",
        ],
        ["list_projects", "list_time_entries"],
        """mine = [p["id"] for p in call("hours:list_projects")["items"] if p["lead"] == $lead]
hours = {}
for week in ($a, $b, $c, $d):
    for e in pages("hours:list_time_entries", {"week": week}):
        if e["project_id"] in mine and e["note"] != "travel":
            hours[e["person"]] = hours.get(e["person"], 0) + e["hours"]
return ", ".join(f"{name}: {h}" for name, h in sorted(hours.items()) if h > $limit)
""",
    ),
    "commission": (
        [
            r"Work out the commission of account manager (?P<manager>.+?) for (?P<month>[\d-]+)\. .* more than (?P<days>\d+) days",
            r"What commission does (?P<manager>.+?) get for (?P<month>[\d-]+)\? .* more than (?P<days>\d+) days",
        ],
        ["list_customers", "list_orders", "get_shipment"],
        """from datetime import date
mine = [c["id"] for c in pages("crm:list_customers", {}) if c["account_manager"] == $manager]
orders = [o for c in mine for o in pages("shop:list_orders", {"customer_id": c, "month": $month}) if o["status"] != "cancelled"]
parcels = call_all([("post:get_shipment", {"order_id": o["id"]}) for o in orders])
total = 0
for o, p in zip(orders, parcels):
    late = p["delivered"] and (date.fromisoformat(p["delivered"]) - date.fromisoformat(p["promised"])).days > $days
    if not late:
        total += o["total_eur"]
return round((2 * min(total, 5000) + 3 * max(total - 5000, 0)) / 100, 2)
""",
    ),
    "merge-tickets": (
        [r"In the (?P<queue>\w+) queue, find the open tickets that", r"Clean up the (?P<queue>\w+) queue"],
        ["list_tickets", "merge_tickets"],
        """found = pages("help:list_tickets", {"queue": $queue, "status": "open"})
found.sort(key=lambda t: (t["opened"], t["id"]))
oldest, joins = {}, []
for t in found:
    key = (t["customer_id"], t["subject"])
    if key not in oldest:
        oldest[key] = t["id"]
    elif t["priority"] != "high":
        joins.append({"ticket_id": t["id"], "into": oldest[key]})
call_all([("help:merge_tickets", j) for j in joins])
return len(joins)
""",
    ),
}
