# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Undo against a real Vikunja, with its state read back directly.

  vikunja.py <base url> <docs.json> <undo_stdio binary> <token> <each|mixed> [n] [seed]

Vikunja makes things with put, changes them with post, and empties what a
post leaves out. Nobody told the planner: its ways back come from Vikunja's
own API document. An own test: it finds bugs and is not a result.
"""
import collections
import json
import random
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

from rig import Planner

BASE, SPEC, BINARY, TOKEN, MODE = sys.argv[1:6]
COUNT = int(sys.argv[6]) if len(sys.argv) > 6 else 1
SEED = int(sys.argv[7]) if len(sys.argv) > 7 else 1

# No faults, nobody else, and only writes that were offered as undoable.
CLEAN = MODE == "clean"


def http(method, path, body=None):
    data = json.dumps(body).encode() if body is not None else None
    request = urllib.request.Request(f"{BASE}/api/v1{path}", data, {"Content-Type": "application/json", "Authorization": f"Bearer {TOKEN}"},
                                     method=method.upper())
    # A busy machine can stall for a minute; a read is simply asked again.
    for left in (2, 1, 0) if method == "get" else (0,):
        try:
            with urllib.request.urlopen(request, timeout=60) as answer:
                text = answer.read()
                return "ok", json.loads(text) if text.strip() else None
        except urllib.error.HTTPError as error:
            return "error", error.code, error.read().decode()[:300]
        except OSError:
            if not left:
                raise


def product(tool, arguments):
    method, path = tool.split(" ", 1)
    rest = dict(arguments)
    for part in path.split("/"):
        if part.startswith("{"):
            path = path.replace(part, urllib.parse.quote(str(rest.pop(part[1:-1])), safe=""), 1)
    if method == "get":
        return http(method, path + (f"?{urllib.parse.urlencode(rest)}" if rest else ""))
    return http(method, path, rest if rest or method != "delete" else None)


def need(got):
    if got[0] != "ok":
        raise RuntimeError(got)
    return got[1]


def seed():
    project = need(http("put", "/projects", {"title": f"p{time.time_ns()}", "description": "about", "hex_color": "00aabb"}))["id"]
    labels = [need(http("put", "/labels", {"title": t, "description": t + " things", "hex_color": "aa0000"}))["id"] for t in ("bug", "docs")]
    tasks = [need(http("put", f"/projects/{project}/tasks", {"title": f"task {i}", "description": f"body {i}", "priority": i,
                                                             "due_date": "2027-01-01T00:00:00Z" if i else None}))["id"] for i in range(3)]
    need(http("put", f"/tasks/{tasks[1]}/labels", {"label_id": labels[0]}))
    for task in tasks[:2]:
        need(http("put", f"/tasks/{task}/comments", {"comment": f"note on {task}"}))
    return project, labels, tasks


def pick(item, *names):
    return {n: item.get(n) for n in names}


def state(world):
    """What there is, by names, read from Vikunja itself."""
    project, labels, _ = world
    got = need(http("get", f"/projects/{project}"))
    out = {"project": pick(got, "title", "description", "hex_color", "is_archived", "is_favorite", "parent_project_id", "identifier")}
    views = got["views"]
    out["views"] = sorted((pick(v, "title", "view_kind") for v in views), key=str)
    tasks = need(http("get", f"/projects/{project}/views/{views[0]['id']}/tasks?per_page=50&filter_include_nulls=true")) or []
    out["tasks"] = []
    # The list view hides what is done, so every task is read by its own id.
    for index in range(1, 60):
        got = http("get", f"/projects/{project}/tasks/by-index/{index}")
        if got[0] != "ok":
            if index > len(tasks) + 25:
                break
            continue
        task = need(http("get", f"/tasks/{got[1]['id']}"))
        one = pick(task, "title", "description", "done", "due_date", "priority", "start_date", "end_date", "hex_color", "percent_done", "repeat_after")
        one["labels"] = sorted(x["title"] for x in task["labels"] or [])
        one["comments"] = sorted(c["comment"] for c in need(http("get", f"/tasks/{task['id']}/comments")) or [])
        out["tasks"].append(one)
    out["tasks"].sort(key=str)
    mine = need(http("get", "/labels?per_page=50")) or []
    out["labels"] = sorted((pick(i, "title", "description", "hex_color") for i in mine if i["id"] in labels or i["title"].startswith("agent")), key=str)
    return out


class Shuffle:
    def __init__(self, world, dice):
        (self.project, self.labels, self.tasks), self.dice, self.n = world, dice, 0

    def text(self, what):
        self.n += 1
        return f"agent {what} {self.n}"

    def some(self, choices):
        return {k: choices[k] for k in self.dice.sample(sorted(choices), self.dice.randint(1, len(choices)))}

    def alive(self):
        found = [t for t in self.tasks if http("get", f"/tasks/{t}")[0] == "ok"]
        return self.dice.choice(found) if found else 0

    def task_new(self):
        return "put /projects/{id}/tasks", {"id": self.project, "title": self.text("task"), "priority": 2}

    def task_edit(self):
        return "post /tasks/{id}", {"id": self.alive(), **self.some({"title": self.text("title"), "description": self.text("body"),
                                                                    "priority": self.dice.randint(0, 5), "done": True,
                                                                    "due_date": "2028-02-02T00:00:00Z"})}

    def task_delete(self):
        return "delete /tasks/{id}", {"id": self.alive()}

    def comment_new(self):
        return "put /tasks/{taskID}/comments", {"taskID": self.alive(), "comment": self.text("comment")}

    def label_new(self):
        return "put /labels", {"title": self.text("label"), "hex_color": "00ff00"}

    def label_edit(self):
        return "put /labels/{id}", {"id": self.dice.choice(self.labels), **self.some({"title": self.text("label"), "description": self.text("d")})}

    def label_delete(self):
        return "delete /labels/{id}", {"id": self.dice.choice(self.labels)}

    def label_put(self):
        return "put /tasks/{task}/labels", {"task": self.alive(), "label_id": self.labels[1]}

    def project_edit(self):
        return "post /projects/{id}", {"id": self.project, **self.some({"title": self.text("project"), "description": self.text("d"), "is_favorite": True})}

    def project_new(self):
        return "put /projects", {"title": self.text("project")}

    def view_new(self):
        return "put /projects/{project}/views", {"project": self.project, "title": self.text("view"), "view_kind": "list"}


KINDS = [k for k in vars(Shuffle) if not k.startswith("_") and k not in ("text", "some", "alive")]


def diff(a, b):
    return {k: (a[k], b[k]) for k in a if a[k] != b[k]}


def each(planner):
    dice = random.Random(SEED)
    for kind in KINDS:
        for _ in range(COUNT):
            world = seed()
            start = state(world)
            tool, arguments = getattr(Shuffle(world, dice), kind)()
            session = f"{kind}{time.time_ns()}"
            mark, after = planner.write(session, tool, arguments)
            report = planner.command(cmd="undo", session=session, try_unproven=True)
            step = report["steps"][0] if report["steps"] else {"outcome": "no record", "why": ""}
            back = diff(start, state(world))
            verdict = "ok"
            if step["outcome"] in ("restored", "nothing_to_undo") and back:
                verdict = "WRONG: said restored, is not"
            elif step["outcome"] == "failed":
                verdict = "FAILED LOUDLY"
            print(f"{kind:13} {mark['promise']}/{after.get('mark', mark)['promise']} -> {step['outcome']:16} {verdict}"
                  + ("" if step["outcome"] == "restored" else f" | {step['why'][:260]}")
                  + (f" | left {json.dumps(back)[:400]}" if back and step["outcome"] != "cannot_undo" else ""))


def mixed(planner):
    totals, dice, began = collections.Counter(), random.Random(SEED), time.time()
    for _ in range(COUNT):
        world = seed()
        start, shuffle, session, people = state(world), Shuffle(world, dice), f"m{time.time_ns()}", {}
        log = []
        for _ in range(dice.randint(1, 10)):
            tool, arguments = getattr(shuffle, dice.choice(KINDS))()
            fault = None if CLEAN else dice.choice([None, None, None, None, "lost_after", "lost_before", "error_after"])
            mark, after = planner.write(session, tool, arguments, fault, only_offered=CLEAN)
            if after["held"]:
                totals["held back"] += 1
                continue
            log.append((tool, json.dumps(arguments), fault, mark["promise"], after.get("mark", {}).get("promise")))
            totals["writes"] += 1
            if not CLEAN and dice.random() < 0.25:
                time.sleep(1.1)
                task = shuffle.alive()
                if task:
                    # As a person's screen does it: the whole task goes back.
                    whole = need(http("get", f"/tasks/{task}"))
                    field = dice.choice(["title", "description"])
                    whole[field] = f"PERSON {len(log)}"
                    if http("post", f"/tasks/{task}", whole)[0] == "ok":
                        people[(task, field)] = whole[field]
                        log.append(("person", task, field, whole[field]))

        def held():
            out = []
            for (task, field), text in people.items():
                got = http("get", f"/tasks/{task}")
                if got[0] == "ok" and got[1][field] == text:
                    out.append(text)
            return out

        theirs = held()
        planner.undo_faults = [] if CLEAN else [dice.choice([None, None, None, "lost_after", "error_after"]) for _ in range(12)]
        report = planner.command(cmd="undo", session=session, try_unproven=True, leave_rest=dice.random() < 0.5)
        planner.undo_faults = []
        left = diff(start, state(world))
        totals["sessions"] += 1
        totals["complete"] += report["complete"]
        totals["finished"] += report["finished"]
        totals["state is the original"] += not left
        for step in report["steps"]:
            totals["step " + step["outcome"]] += 1
            if step["outcome"] in ("failed", "restored", "restored_in_part"):
                totals[f"offered {step['promised']}: {'wrong' if step['outcome'] == 'failed' else 'kept'}"] += 1
            if step["outcome"] in ("failed", "refused"):
                print(step["outcome"], step["promised"], step["tool"], step["why"][:220])
        partly = any(s["outcome"] == "restored_in_part" for s in report["steps"])
        problem = None
        if [t for t in theirs if t not in held()]:
            problem = "PERSON'S WORK LOST"
        elif report["complete"] and not people and left and not partly:
            problem = "SAID COMPLETE, NOT BACK"
        if problem:
            totals[problem] += 1
            print(problem, json.dumps(left)[:900], *log, *[(s["id"], s["outcome"], s["why"][:200]) for s in report["steps"]], sep="\n  ")
    totals["seconds"] = int(time.time() - began)
    print(json.dumps(totals, indent=1))


planner = Planner(BINARY, product)
print(planner.command(cmd="spec", path=SPEC))
{"each": each, "mixed": mixed, "clean": mixed}[MODE](planner)
planner.close()
