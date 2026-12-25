# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Longer practice jobs over the same records: lists joined across tools,
totals carried from row to row, exceptions to a rule. The wording says every
rule outright, and `scripted.py` has a solution of each. The right end state
is worked out here from the records, as in `jobs.py`.
"""

from __future__ import annotations

import datetime as dt
import random
from typing import TYPE_CHECKING

from world import QUEUES, WAREHOUSES, World

if TYPE_CHECKING:
    from jobs import Job

MONTHS = ("2026-08", "2026-09", "2026-10")


def made(family: str, words: list[str], wording: int, answer: str, writes: list[dict] | None = None) -> Job:
    from jobs import Job

    return Job(family, 0, words[wording], answer, writes or [])


def overdue_terms(w: World, r: random.Random, wording: int) -> Job | None:
    one, two = sorted(r.sample(sorted({c["country"] for c in w.customers}), 2))
    limit = r.choice([100, 200, 300])
    paid: dict[str, int] = {}
    for p in w.payments:
        paid[p["invoice_number"]] = paid.get(p["invoice_number"], 0) + p["amount_eur"]
    owed: dict[str, int] = {}
    for i in w.invoices:
        owed[i["customer_id"]] = owed.get(i["customer_id"], 0) + i["amount_eur"] - paid.get(i["number"], 0)
    billing = {t["customer_id"] for t in w.tickets if t["queue"] == "billing" and t["status"] == "open"}
    # No customer has 5 or 10 days yet, so each change is a real one.
    late = [c["id"] for c in w.customers if c["country"] in (one, two) and owed.get(c["id"], 0) > limit]
    writes = [{"kind": "customer", "customer_id": c, "terms_days": 5 if c in billing else 10} for c in late]
    if len(late) < 3 or len({x["terms_days"] for x in writes}) < 2:
        return None
    words = [
        f"Take the invoices issued in 2026-08, 2026-09 and 2026-10. For each customer in {one} or {two} (country codes), add up what is still unpaid on its invoices. If a customer owes more than {limit} euros in all, set its payment terms to 10 days, or to 5 days if it also has an open ticket in the billing queue. Change no other customer. Answer with the total that the changed customers owe, in euros.",
        f"Shorten the payment terms of customers in {one} and {two} (country codes) who owe us more than {limit} euros in all on invoices issued from 2026-08 to 2026-10. The new terms are 5 days for a customer with an open ticket in the billing queue and 10 days for the others. Change no other customer. Answer with the sum in euros that the changed customers owe.",
    ]
    return made("overdue-terms", words, wording, str(sum(owed[c] for c in late)), writes)


def budget_restock(w: World, r: random.Random, wording: int) -> Job | None:
    warehouse, budget = r.choice(WAREHOUSES), r.choice([15000, 20000, 25000])
    left, skipped, writes = budget * 100, 0, []
    for s in sorted((s for s in w.stock if s["warehouse"] == warehouse and s["on_hand"] < s["reorder_point"]), key=lambda s: s["product_id"]):
        offers = sorted(w.suppliers[s["product_id"]], key=lambda o: (o["lead_days"], o["unit_cost_eur"]))
        quantity = s["target_level"] - s["on_hand"]
        cost = round(offers[0]["unit_cost_eur"] * 100) * quantity
        if cost > left:
            skipped += 1
            continue
        left -= cost
        writes.append({"kind": "purchase", "supplier_id": offers[0]["supplier_id"], "product_id": s["product_id"], "warehouse": warehouse, "quantity": quantity})
    # Something must be skipped, and something must still fit after it.
    if not (skipped >= 2 and len(writes) >= 5):
        return None
    words = [
        f"In the {warehouse} warehouse, go through the products whose stock on hand is below the reorder point, in order of product id. For each, take the supplier with the shortest lead time (the cheaper one if two are equal) and the quantity that brings the stock up to the target level. Order it if its cost fits in what is left of a budget of {budget} euros. If it does not fit, skip that product and go on with the next. Answer with the euros left, with two decimals.",
        f"Restock {warehouse} with a budget of {budget} euros. Work in order of product id over the products below their reorder point, and fill each up to its target level from the supplier with the shortest lead time (the cheaper one if two are equal). A product that costs more than what is left of the budget is skipped, and you go on with the next. Answer with what is left of the budget in euros, with two decimals.",
    ]
    return made("budget-restock", words, wording, f"{left / 100:.2f}", writes)


def people_hours(w: World, r: random.Random, wording: int) -> Job | None:
    weeks = sorted({t["week"] for t in w.time_entries})
    start = r.randrange(len(weeks) - 3)
    weeks = weeks[start : start + 4]
    lead, limit = r.choice(sorted({p["lead"] for p in w.projects})), r.choice([10, 15, 20, 25, 30, 40, 50])
    mine = {p["id"] for p in w.projects if p["lead"] == lead}
    hours: dict[str, float] = {}
    for t in w.time_entries:
        if t["week"] in weeks and t["project_id"] in mine and t["note"] != "travel":
            hours[t["person"]] = hours.get(t["person"], 0) + t["hours"]
    over = {name: h for name, h in hours.items() if h > limit}
    if not 2 <= len(over) <= 6 or len(over) == len(hours):
        return None
    words = [
        f"Take the time entries of the four weeks that begin on {', '.join(weeks[:3])} and {weeks[3]}. Add up each person's hours on the projects led by {lead}, billable or not, but leave out entries with the note 'travel'. Answer with every person who has more than {limit} hours, as 'Name: hours', separated by commas.",
        f"Who worked more than {limit} hours on projects led by {lead} in the four weeks that begin on {', '.join(weeks[:3])} and {weeks[3]}? Count billable and other hours alike, without entries that have the note 'travel'. Answer with each of these people as 'Name: hours', separated by commas.",
    ]
    from jobs import number

    return made("people-hours", words, wording, ", ".join(f"{n}: {number(h)}" for n, h in sorted(over.items())))


def commission(w: World, r: random.Random, wording: int) -> Job | None:
    manager, month = r.choice(sorted({c["account_manager"] for c in w.customers})), r.choice(MONTHS[1:])
    days = r.choice([1, 3])
    mine = {c["id"] for c in w.customers if c["account_manager"] == manager}
    total = left_out = counted = 0
    for o in w.orders:
        if o["customer_id"] not in mine or not o["placed"].startswith(month):
            continue
        s = w.shipments[o["id"]]
        late = s["delivered"] and (dt.date.fromisoformat(s["delivered"]) - dt.date.fromisoformat(s["promised"])).days > days
        if o["status"] == "cancelled" or late:
            left_out += 1
            continue
        counted += 1
        total += o["total_eur"]
    if not (15 <= counted + left_out <= 40 and left_out >= 3 and total > 6000):
        return None
    cents = 2 * min(total, 5000) + 3 * max(total - 5000, 0)
    words = [
        f"Work out the commission of account manager {manager} for {month}. Take the orders that customers of {manager} placed in that month. Leave out cancelled orders and orders delivered more than {days} days after the promised day. An order that is not delivered yet counts. The commission is 2% of the first 5000 euros of the sum of the order totals, and 3% of the rest. Answer with the commission in euros.",
        f"What commission does {manager} get for {month}? It is 2% of the first 5000 euros and 3% of the rest of the total value of the orders placed in that month by the customers whose account manager is {manager}. Cancelled orders do not count, nor do orders delivered more than {days} days after the promised day. Orders not delivered yet do count. Answer with the commission in euros.",
    ]
    return made("commission", words, wording, f"{cents / 100:.2f}")


def merge_tickets(w: World, r: random.Random, wording: int) -> Job | None:
    queue = r.choice(QUEUES)
    groups: dict[tuple, list[dict]] = {}
    for t in sorted(w.tickets, key=lambda t: (t["opened"], t["id"])):
        if t["queue"] == queue and t["status"] == "open":
            groups.setdefault((t["customer_id"], t["subject"]), []).append(t)
    writes, kept_high = [], 0
    for first, *others in groups.values():
        for t in others:
            if t["priority"] == "high":
                kept_high += 1
            else:
                writes.append({"kind": "merge", "ticket_id": t["id"], "into": first["id"]})
    if len(writes) < 4 or not kept_high:
        return None
    words = [
        f"In the {queue} queue, find the open tickets that have the same customer and the same subject as an older open ticket in that queue. Join each of them into the oldest open ticket of that customer and subject in the queue (the lower id if two were opened on the same day). Do not join away a ticket whose priority is high. Answer with how many tickets you joined.",
        f"Clean up the {queue} queue: where one customer has several open tickets there with the same subject, join the newer ones into the oldest one (the lower id if two were opened on the same day). A newer ticket with priority high stays as it is. Answer with the number of tickets joined.",
    ]
    return made("merge-tickets", words, wording, str(len(writes)), writes)


HARD = {
    "overdue-terms": overdue_terms,
    "budget-restock": budget_restock,
    "people-hours": people_hours,
    "commission": commission,
    "merge-tickets": merge_tickets,
}
