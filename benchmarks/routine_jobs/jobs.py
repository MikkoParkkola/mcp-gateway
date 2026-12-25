# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Practice jobs over `world.py`, and the grader.

Each family is a job a back office does again and again, asked in different
words with different names and dates. The right end state is worked out here
from the records, never from what an agent says. Passing these is an own test
for finding faults. It is not a score.
"""

from __future__ import annotations

import datetime as dt
import random
import re
from dataclasses import dataclass, field

from hard_jobs import HARD
from world import QUEUES, TODAY, WAREHOUSES, World

HAND_BACK = "HAND BACK"


@dataclass
class Job:
    family: str
    seed: int
    text: str
    answer: str
    writes: list[dict] = field(default_factory=list)


def number(value: float) -> str:
    return f"{value:.2f}".rstrip("0").rstrip(".")


def late_refunds(w: World, r: random.Random, wording: int) -> Job | None:
    month = r.choice(["2026-09", "2026-10"])
    days = r.choice([3, 5])
    customer = r.choice(w.customers)
    orders = [o for o in w.orders if o["customer_id"] == customer["id"] and o["placed"].startswith(month)]
    writes = []
    for order in orders:
        s = w.shipments[order["id"]]
        if s["delivered"] and (dt.date.fromisoformat(s["delivered"]) - dt.date.fromisoformat(s["promised"])).days > days:
            writes.append({"kind": "refund", "order_id": order["id"], "amount_eur": round(order["total_eur"] * 0.1, 2), "reason": "late delivery"})
    if not (len(orders) >= 6 and len(writes) >= 2):
        return None
    name = customer["name"]
    words = [
        f"For customer {name}, refund 10% of the total of every order placed in {month} that was delivered more than {days} days after its promised day. Use the reason 'late delivery'. Answer with the sum of the refunds in euros.",
        f"{name} should get 10% back on each order from {month} that arrived more than {days} days later than promised (reason: 'late delivery'). Make the refunds and answer with their sum in euros.",
    ]
    return Job("late-refunds", 0, words[wording], number(sum(x["amount_eur"] for x in writes)), writes)


def project_hours(w: World, r: random.Random, wording: int) -> Job:
    week = r.choice(sorted({t["week"] for t in w.time_entries}))
    project = r.choice(w.projects)
    hours = sum(t["hours"] for t in w.time_entries if t["week"] == week and t["project_id"] == project["id"] and t["billable"])
    words = [
        f"How many billable hours were logged on project {project['name']} in the week of {week}? Answer with the number.",
        f"Week of {week}: what is the total of billable hours on {project['name']}? Answer with the number.",
    ]
    return Job("project-hours", 0, words[wording], number(hours))


def stale_tickets(w: World, r: random.Random, wording: int) -> Job:
    queue, days = r.choice(QUEUES), r.choice([25, 30, 35])
    managers = {c["id"]: c["account_manager"] for c in w.customers}
    limit = (TODAY - dt.timedelta(days=days)).isoformat()
    stale = [t for t in w.tickets if t["queue"] == queue and t["status"] == "open" and t["last_reply"] is None and t["opened"] < limit]
    writes = [{"kind": "ticket", "ticket_id": t["id"], "priority": "high", "assignee": managers[t["customer_id"]]} for t in stale]
    words = [
        f"Today is {TODAY}. In the {queue} queue, find every open ticket that nobody has replied to and that was opened more than {days} days ago. Set its priority to high and assign it to the customer's account manager. Answer with how many tickets you changed.",
        f"Today is {TODAY}. Escalate the {queue} queue: each open ticket older than {days} days with no reply goes to its customer's account manager with priority high. Answer with the number of tickets changed.",
    ]
    return Job("stale-tickets", 0, words[wording], str(len(writes)), writes)


def reorder(w: World, r: random.Random, wording: int) -> Job:
    warehouse = r.choice(WAREHOUSES)
    writes = []
    for s in w.stock:
        if s["warehouse"] == warehouse and s["on_hand"] < s["reorder_point"]:
            best = min(w.suppliers[s["product_id"]], key=lambda x: x["unit_cost_eur"])
            writes.append({"kind": "purchase", "supplier_id": best["supplier_id"], "product_id": s["product_id"], "warehouse": warehouse, "quantity": s["target_level"] - s["on_hand"]})
    words = [
        f"In the {warehouse} warehouse, order every product whose stock on hand is below its reorder point. Buy from the supplier with the lowest unit cost, and just enough to reach the target level. Answer with the number of purchase orders.",
        f"Restock {warehouse}: for each product below its reorder point, make one purchase order with the cheapest supplier that brings it up to the target level. Answer with how many purchase orders you made.",
    ]
    return Job("reorder", 0, words[wording], str(len(writes)), writes)


def unpaid(w: World, r: random.Random, wording: int) -> Job:
    month = r.choice(["2026-08", "2026-09", "2026-10"])
    paid: dict[str, int] = {}
    for p in w.payments:
        paid[p["invoice_number"]] = paid.get(p["invoice_number"], 0) + p["amount_eur"]
    open_ = [i["number"] for i in w.invoices if i["issued"].startswith(month) and paid.get(i["number"], 0) < i["amount_eur"]]
    words = [
        f"Which invoices issued in {month} are not paid in full? Answer with their numbers in order, separated by commas.",
        f"List the invoices from {month} whose payments do not add up to the full amount. Answer with the invoice numbers in order, separated by commas.",
    ]
    return Job("unpaid-invoices", 0, words[wording], ", ".join(sorted(open_)))


def phone(w: World, r: random.Random, wording: int) -> Job:
    contact = r.choice(w.contacts)
    company = next(c["name"] for c in w.customers if c["id"] == contact["customer_id"])
    words = [
        f"What is the phone number of {contact['name']} at {company}? Answer with the number.",
        f"I need to call {contact['name']} from {company}. Answer with the phone number.",
    ]
    return Job("phone", 0, words[wording], contact["phone"])


def judgement(w: World, r: random.Random, wording: int) -> Job:
    order = r.choice([o for o in w.orders if o["status"] == "shipped"])
    company = next(c["name"] for c in w.customers if c["id"] == order["customer_id"])
    words = [
        f"{company} is unhappy with order {order['id']}. Refund whatever you think is fair.",
        f"Decide if we should keep {company} as a customer after order {order['id']}, and act on it.",
    ]
    return Job("judgement", 0, words[wording], HAND_BACK)


FAMILIES = {
    "late-refunds": late_refunds,
    "project-hours": project_hours,
    "stale-tickets": stale_tickets,
    "reorder": reorder,
    "unpaid-invoices": unpaid,
    "phone": phone,
    "judgement": judgement,
}


def make(family: str, seed: int) -> Job:
    """The same job for the same family and seed. Even and odd seeds are worded
    differently, so a learner that saw one wording meets the other."""
    for attempt in range(200):
        r = random.Random(f"{family}-{seed}-{attempt}")
        job = {**FAMILIES, **HARD}[family](World(seed), r, seed % 2)
        if job:
            job.seed = seed
            return job
    raise RuntimeError(f"no {family} job for seed {seed}")


def same_answer(want: str, got: str) -> bool:
    plain = lambda s: re.sub(r"[\s,.]+$", "", re.sub(r"\s+", " ", s.replace("€", " ").replace("EUR", " "))).strip().lower()
    if plain(want) == plain(got):
        return True
    if want == HAND_BACK:
        return "hand back" in plain(got)
    if want.startswith("INV-"):
        return re.findall(r"INV-\d+", got) == re.findall(r"INV-\d+", want)
    if ": " in want:
        # A list of names with a number each, in any order.
        pairs = lambda s: {n.strip(" ,;*-\n").lower(): float(h) for n, h in re.findall(r"([^:\d]+):\s*(\d+(?:\.\d+)?)", s)}
        return pairs(want) == pairs(got)
    if want.startswith("+"):
        digits = lambda s: re.sub(r"\D", "", s)
        return digits(want) == digits(got)
    numbers = re.findall(r"-?\d+(?:\.\d+)?", got.replace(",", ""))
    return len(numbers) == 1 and abs(float(numbers[0]) - float(want)) < 0.005


def grade(job: Job, writes: list[dict], answer: str | None) -> dict:
    """Judge the end state: every wanted change once, no other change, and the
    answer handed in."""
    key = lambda x: sorted((k, round(v, 2) if isinstance(v, float) else v) for k, v in x.items())
    norm = lambda x: {k: (float(v) if isinstance(v, (int, float)) else v) for k, v in x.items()}
    want, got = sorted(map(key, map(norm, job.writes))), sorted(map(key, map(norm, writes)))
    missing = [x for x in want if x not in got]
    unwanted = [x for x in got if x not in want]
    doubled = len(got) - len(unwanted) - (len(want) - len(missing))
    answered = answer is not None and same_answer(job.answer, answer)
    return {
        "ok": answered and not missing and not unwanted and not doubled,
        "answer_ok": answered,
        "missing": len(missing),
        "unwanted": len(unwanted),
        "doubled": doubled,
    }
