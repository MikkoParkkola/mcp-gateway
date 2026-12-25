#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Play the jobs with no model, to count what each arm would show one.

    scripted.py RUN --arm direct|shipped|new --jobs all:41 --port P

Each family has one correct solution, written by hand. `direct` and `shipped`
make its calls one tool call at a time, sending together every call that does
not wait for another; `new` sends it as one program. That is the shortest
right way through a job, the same way in every arm, with no wrong turns.

So a scripted run says how many tokens the correct path takes. It says
nothing about whether a model would find that path. `bench.py report` prints
it like any other run. The `judgement` jobs have no script and are left out.
"""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

import bench
import jobs
from hard_scripts import HARD_SCRIPTS

PAGES = """def pages(tool, args):
    first = call(tool, args)
    rest = call_all([(tool, {**args, "page": n}) for n in range(2, first["pages"] + 1)])
    return first["items"] + [x for page in rest for x in page["items"]]

"""

#: Family: the text's values, one pattern a wording; the search; the program.
SCRIPTS = {
    "late-refunds": (
        [
            r"For customer (?P<name>.+?), refund .* placed in (?P<month>\S+) that .* more than (?P<days>\d+) days",
            r"(?P<name>.+?) should get .* from (?P<month>\S+) that arrived more than (?P<days>\d+) days",
        ],
        ["list_orders", "get_shipment", "create_refund", "find_customer"],
        """from datetime import date
customer = [c for c in call("crm:find_customer", {"name": $name})["items"] if c["name"] == $name][0]
orders = pages("shop:list_orders", {"customer_id": customer["id"], "month": $month})
parcels = call_all([("post:get_shipment", {"order_id": o["id"]}) for o in orders])
refunds = []
for order, parcel in zip(orders, parcels):
    if parcel["delivered"] and (date.fromisoformat(parcel["delivered"]) - date.fromisoformat(parcel["promised"])).days > $days:
        refunds.append({"order_id": order["id"], "amount_eur": round(order["total_eur"] * 0.1, 2), "reason": "late delivery"})
call_all([("shop:create_refund", r) for r in refunds])
return round(sum(r["amount_eur"] for r in refunds), 2)
""",
    ),
    "project-hours": (
        [
            r"How many .* on project (?P<name>.+?) in the week of (?P<week>[\d-]+)",
            r"Week of (?P<week>[\d-]+): .* hours on (?P<name>.+?)\?",
        ],
        ["list_projects", "list_time_entries"],
        """project = [p for p in call("hours:list_projects")["items"] if p["name"] == $name][0]
entries = pages("hours:list_time_entries", {"week": $week})
return sum(e["hours"] for e in entries if e["project_id"] == project["id"] and e["billable"])
""",
    ),
    "stale-tickets": (
        [
            r"Today is (?P<today>[\d-]+)\. In the (?P<queue>\w+) queue, .* more than (?P<days>\d+) days",
            r"Today is (?P<today>[\d-]+)\. Escalate the (?P<queue>\w+) queue: .* older than (?P<days>\d+) days",
        ],
        ["list_tickets", "get_customer", "update_ticket"],
        """from datetime import date, timedelta
limit = (date.fromisoformat($today) - timedelta(days=$days)).isoformat()
found = pages("help:list_tickets", {"queue": $queue, "status": "open"})
stale = [t for t in found if t["last_reply"] is None and t["opened"] < limit]
ids = sorted({t["customer_id"] for t in stale})
managers = {c["id"]: c["account_manager"] for c in call_all([("crm:get_customer", {"customer_id": i}) for i in ids])}
call_all([("help:update_ticket", {"ticket_id": t["id"], "priority": "high", "assignee": managers[t["customer_id"]]}) for t in stale])
return len(stale)
""",
    ),
    "reorder": (
        [r"In the (?P<warehouse>\w+) warehouse", r"Restock (?P<warehouse>\w+):"],
        ["list_stock", "list_suppliers", "create_purchase_order"],
        """low = [s for s in pages("stock:list_stock", {"warehouse": $warehouse}) if s["on_hand"] < s["reorder_point"]]
offers = call_all([("stock:list_suppliers", {"product_id": s["product_id"]}) for s in low])
buys = []
for s, offer in zip(low, offers):
    best = min(offer["items"], key=lambda o: o["unit_cost_eur"])
    buys.append({"supplier_id": best["supplier_id"], "product_id": s["product_id"], "warehouse": $warehouse, "quantity": s["target_level"] - s["on_hand"]})
call_all([("stock:create_purchase_order", b) for b in buys])
return len(buys)
""",
    ),
    "unpaid-invoices": (
        [r"Which invoices issued in (?P<month>\S+) are", r"List the invoices from (?P<month>\S+) whose"],
        ["list_invoices", "list_payments"],
        """invoices = pages("books:list_invoices", {"month": $month})
paid = call_all([("books:list_payments", {"invoice_number": i["number"]}) for i in invoices])
short = [i["number"] for i, p in zip(invoices, paid) if sum(x["amount_eur"] for x in p["items"]) < i["amount_eur"]]
return ", ".join(sorted(short))
""",
    ),
    "phone": (
        [r"What is the phone number of (?P<name>.+?) at (?P<company>.+?)\?", r"I need to call (?P<name>.+?) from (?P<company>.+?)\. "],
        ["find_customer", "list_contacts"],
        """customer = [c for c in call("crm:find_customer", {"name": $company})["items"] if c["name"] == $company][0]
contacts = call("crm:list_contacts", {"customer_id": customer["id"]})["items"]
return [c["phone"] for c in contacts if c["name"] == $name][0]
""",
    ),
}

SCRIPTS |= HARD_SCRIPTS


def program(job: jobs.Job) -> str:
    """The family's solution with this job's own values written into it."""
    patterns, _, body = SCRIPTS[job.family]
    found = next(m for p in patterns if (m := re.match(p, job.text)))
    for key, value in found.groupdict().items():
        body = body.replace(f"${key}", value if value.isdigit() else json.dumps(value))
    if "pages(" not in body:
        return body
    # An import stays the first line of the program.
    lead, rest = ("", body) if not body.startswith("from ") else (body.split("\n", 1)[0] + "\n", body.split("\n", 1)[1])
    return lead + PAGES + rest


class Player:
    """Sends calls to a run as its client does, and says which go together."""

    def __init__(self, port: int, arm: str):
        self.base, self.arm, self.turn = f"http://127.0.0.1:{port}", arm, 0

    def send(self, calls: list[tuple[str, dict]]) -> list[str]:
        self.turn += 1
        out = []
        for tool, arguments in calls:
            got = bench.post(f"{self.base}/call", {"tool": tool, "arguments": arguments, "turn": self.turn})[0]
            if got["failed"]:
                raise SystemExit(f"the script's call failed: {tool} {arguments}: {got['text'][:500]}")
            out.append(got["text"])
        return out

    def call_all(self, calls: list[tuple]) -> list:
        if not calls:
            return []
        if self.arm == "direct":
            return [json.loads(t) for t in self.send([(name.replace(":", "__"), arguments) for name, arguments in calls])]
        sent = [("gateway_execute", {"tool": name, "arguments": arguments}) for name, arguments in calls]
        return [result_of(t) for t in self.send(sent)]

    def call(self, name: str, arguments: dict | None = None):
        return self.call_all([(name, arguments or {})])[0]

    def play(self, job: jobs.Job) -> str:
        self.turn = 0
        if self.arm != "direct":
            # `shipped` has to ask for the arguments; `new` is given them.
            more = {"detail": "l1"} if self.arm == "shipped" else {}
            self.send([("gateway_search", {"query": name, "limit": 3, **more}) for name in SCRIPTS[job.family][1]])
        source = program(job)
        if self.arm == "new":
            return str(json.loads(self.send([("gateway_execute", {"program": source})])[0])["result"])
        inside = "def solution():\n" + "\n".join("    " + line for line in source.splitlines())
        scope = {"call": self.call, "call_all": self.call_all}
        exec(inside, scope)  # noqa: S102 - this file's own text
        return str(scope["solution"]())


def result_of(text: str) -> dict:
    """The tool's result inside the wrapper the shipped gateway prints."""
    whole = json.loads(text)
    if "structuredContent" in whole:
        return whole["structuredContent"]
    if "content" in whole:
        return json.loads(whole["content"][0]["text"])
    return whole


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("run", type=Path)
    parser.add_argument("--arm", choices=("direct", "shipped", "new"), required=True)
    parser.add_argument("--jobs", type=bench.parse_jobs, required=True)
    parser.add_argument("--port", type=int, required=True)
    a = parser.parse_args()
    root, plan_jobs = a.run.resolve(), [j for j in a.jobs if j[0] in SCRIPTS]
    bench.prepare(root, a.arm, plan_jobs, a.port, scripted=True)
    try:
        for n, (family, seed) in enumerate(plan_jobs, 1):
            player = Player(a.port, a.arm)
            bench.post(f"{player.base}/job", {"n": n})
            answer = player.play(jobs.make(family, seed))
            bench.post(f"{player.base}/done", {"n": n, "answer": answer})
    finally:
        bench.finish(root)


if __name__ == "__main__":
    main()
