# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Undo against a real Gitea, with its state read back directly.

  gitea.py <base url> <spec.json> <undo_stdio binary> <agent token> <person token> <mode> [n] [seed]

Modes: `each` makes one write per case and undoes it; `mixed` makes random
sessions of 1 to 12 writes, with lost answers and a person editing in
between. The spec is Gitea's own; the ways back are the ones derived from it.
An own test: it finds bugs and is not a result.
"""
import base64
import collections
import json
import random
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

from rig import Planner

BASE, SPEC, BINARY, AGENT, PERSON, MODE = sys.argv[1:7]
COUNT = int(sys.argv[7]) if len(sys.argv) > 7 else 1
SEED = int(sys.argv[8]) if len(sys.argv) > 8 else 1
paths = json.load(open(SPEC))["paths"]

# No faults, nobody else, and only writes that were offered as undoable.
CLEAN = MODE == "clean"


def http(method, path, body=None, token=AGENT, query=None):
    url = f"{BASE}/api/v1{path}" + (f"?{urllib.parse.urlencode(query)}" if query else "")
    data = json.dumps(body).encode() if body is not None else None
    request = urllib.request.Request(url, data, {"Content-Type": "application/json", "Authorization": f"token {token}"},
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
    """An imported tool: `method path`, path parameters and body from one map."""
    method, path = tool.split(" ", 1)
    rest = dict(arguments)
    for part in path.split("/"):
        if part.startswith("{"):
            path = path.replace(part, urllib.parse.quote(str(rest.pop(part[1:-1])), safe=""), 1)
    if method == "get":
        return http(method, path, query=rest or None)
    return http(method, path, rest if rest or method != "delete" else None)


def need(got):
    if got[0] != "ok":
        raise RuntimeError(got)
    return got[1]


def seed_repo(name):
    need(http("post", "/user/repos", {"name": name, "auto_init": True, "description": "a repo", "default_branch": "main"}))
    base = f"/repos/agent/{name}"
    http("put", f"{base}/collaborators/person", {"permission": "admin"})
    labels = [need(http("post", f"{base}/labels", {"name": n, "color": "#00aabb", "description": n + " things"}))["id"]
              for n in ("bug", "docs", "later")]
    miles = [need(http("post", f"{base}/milestones", {"title": t, "description": "about " + t}))["id"] for t in ("one", "two")]
    for i in range(3):
        issue = need(http("post", f"{base}/issues", {"title": f"issue {i}", "body": f"body {i}", "labels": labels[:i],
                                                     **({"milestone": miles[0], "assignees": ["person"]} if i == 1 else {})}))
        if i < 2:
            need(http("post", f"{base}/issues/{issue['number']}/comments", {"body": f"comment on {i}"}, PERSON))
            need(http("post", f"{base}/issues/{issue['number']}/comments", {"body": f"agent on {i}"}))
    need(http("post", f"{base}/contents/notes.txt", {"content": base64.b64encode(b"first\n").decode(), "message": "add"}))
    need(http("post", f"{base}/releases", {"tag_name": "v1", "name": "one", "body": "notes"}))
    need(http("put", f"{base}/topics", {"topics": ["alpha", "beta"]}))
    need(http("post", f"{base}/hooks", {"type": "gitea", "active": True, "events": ["push"],
                                        "config": {"url": "http://hook.invalid/x", "content_type": "json"}}))
    return base


def state(base, ids=False):
    """What the repository holds, by names. With `ids`, ids too."""
    def pick(item, *names):
        return {n: item.get(n) for n in names} | ({"id": item.get("id")} if ids else {})
    out = {}
    repo = need(http("get", base))
    out["repo"] = pick(repo, "name", "description", "website", "private", "archived", "default_branch", "has_wiki", "has_issues",
                       "has_projects", "allow_squash_merge", "default_merge_style")
    out["topics"] = sorted(need(http("get", f"{base}/topics"))["topics"] or [])
    out["labels"] = sorted((pick(i, "name", "color", "description", "exclusive") for i in need(http("get", f"{base}/labels"))), key=str)
    out["miles"] = sorted((pick(i, "title", "description", "state", "due_on") for i in
                           need(http("get", f"{base}/milestones", query={"state": "all"}))), key=str)
    issues = []
    for i in need(http("get", f"{base}/issues", query={"state": "all", "limit": 50})):
        got = pick(i, "title", "body", "state", "due_date", "is_locked", "pin_order", "ref")
        got["labels"] = sorted(x["name"] for x in i["labels"] or [])
        got["assignees"] = sorted(x["login"] for x in i["assignees"] or [])
        got["milestone"] = (i["milestone"] or {}).get("title")
        got["pull"] = bool(i.get("pull_request"))
        got["comments"] = [(c["user"]["login"], c["body"]) for c in need(http("get", f"{base}/issues/{i['number']}/comments"))]
        issues.append(got)
    out["issues"] = sorted(issues, key=str)
    out["files"] = {f["path"]: f["sha"] for f in need(http("get", f"{base}/contents")) or []}
    out["branches"] = sorted(b["name"] for b in need(http("get", f"{base}/branches")))
    out["releases"] = sorted((pick(r, "tag_name", "name", "body", "draft", "prerelease") for r in need(http("get", f"{base}/releases"))), key=str)
    out["hooks"] = sorted((pick(h, "active", "events", "config", "branch_filter") for h in need(http("get", f"{base}/hooks"))), key=str)
    return out


class Shuffle:
    """Random writes that fit what the repository holds now."""

    def __init__(self, base, dice):
        self.base, self.dice, self.n = base, dice, 0
        self.args = {"owner": "agent", "repo": base.rsplit("/", 1)[1]}

    def pick(self, path, key, query=None):
        got = http("get", self.base + path, query=query)
        found = [i[key] for i in (got[1] if got[0] == "ok" and got[1] else [])]
        return self.dice.choice(found) if found else None

    def next(self, only=None):
        for _ in range(40):
            self.n += 1
            name = only or self.dice.choice(KINDS)
            made = getattr(self, name)()
            if made and all(v is not None or k in ("milestone",) for k, v in made[1].items()):
                return name, "%s /repos/{owner}/{repo}%s" % (made[0].split(" ")[0], made[0].split(" ", 1)[1] if " " in made[0] else ""), {**self.args, **made[1]}
        return None

    def some(self, choices):
        keys = self.dice.sample(sorted(choices), self.dice.randint(1, len(choices)))
        return {k: choices[k] for k in keys}

    def text(self, what):
        return f"agent {what} {self.n}"

    def issue(self):
        return self.pick("/issues", "number", {"state": "all"})

    def issue_edit(self):
        return "patch /issues/{index}", {"index": self.issue(), **self.some({
            "title": self.text("title"), "body": self.text("body"), "state": self.dice.choice(["open", "closed"]),
            "assignees": self.dice.choice([[], ["agent"], ["person", "agent"]]),
            "milestone": self.pick("/milestones", "id") or 0, "due_date": "2027-03-04T00:00:00Z"})}

    def issue_new(self):
        labels = [self.pick("/labels", "id")]
        return "post /issues", {"title": self.text("issue"), "body": "b", **({"labels": labels} if labels[0] else {})}

    def issue_delete(self):
        return "delete /issues/{index}", {"index": self.issue()}

    def issue_labels_put(self):
        return "put /issues/{index}/labels", {"index": self.issue(), "labels": [self.pick("/labels", "id")]}

    def issue_label_add(self):
        return "post /issues/{index}/labels", {"index": self.issue(), "labels": [self.pick("/labels", "id")]}

    def issue_lock(self):
        return "put /issues/{index}/lock", {"index": self.issue()}

    def issue_unlock(self):
        return "delete /issues/{index}/lock", {"index": self.issue()}

    def comment_new(self):
        return "post /issues/{index}/comments", {"index": self.issue(), "body": self.text("comment")}

    def comment_edit(self):
        return "patch /issues/comments/{id}", {"id": self.pick("/issues/comments", "id"), "body": self.text("comment")}

    def comment_delete(self):
        return "delete /issues/comments/{id}", {"id": self.pick("/issues/comments", "id")}

    def label_new(self):
        return "post /labels", {"name": self.text("label"), "color": "#ff0000"}

    def label_edit(self):
        return "patch /labels/{id}", {"id": self.pick("/labels", "id"), **self.some(
            {"name": self.text("label"), "color": "#123456", "description": self.text("d"), "exclusive": True})}

    def label_delete(self):
        return "delete /labels/{id}", {"id": self.pick("/labels", "id")}

    def mile_new(self):
        return "post /milestones", {"title": self.text("mile"), "due_on": "2027-01-02T00:00:00Z"}

    def mile_edit(self):
        return "patch /milestones/{id}", {"id": self.pick("/milestones", "id", {"state": "all"}), **self.some(
            {"title": self.text("mile"), "description": self.text("d"), "state": self.dice.choice(["open", "closed"]),
             "due_on": "2027-05-06T00:00:00Z"})}

    def mile_delete(self):
        return "delete /milestones/{id}", {"id": self.pick("/milestones", "id", {"state": "all"})}

    def topics(self):
        return "put /topics", {"topics": self.dice.choice([[], ["alpha"], ["gamma", "delta"]])}

    def repo_edit(self):
        return "patch", self.some({"description": self.text("repo"), "website": "https://x.invalid", "has_wiki": False,
                                   "private": True, "default_merge_style": "squash"})

    def file_new(self):
        return "post /contents/{filepath}", {"filepath": f"f{self.n}.txt", "message": "m",
                                             "content": base64.b64encode(self.text("file").encode()).decode()}

    def file_edit(self):
        got = http("get", f"{self.base}/contents")
        files = [f for f in got[1] or [] if f["type"] == "file"] if got[0] == "ok" else []
        if not files:
            return None
        file = self.dice.choice(files)
        return "put /contents/{filepath}", {"filepath": file["path"], "sha": file["sha"], "message": "m",
                                            "content": base64.b64encode(self.text("file").encode()).decode()}

    def file_delete(self):
        made = self.file_edit()
        return made and ("delete /contents/{filepath}", {k: v for k, v in made[1].items() if k != "content"})

    def branch_new(self):
        return "post /branches", {"new_branch_name": f"b{self.n}"}

    def branch_delete(self):
        names = [b["name"] for b in need(http("get", f"{self.base}/branches")) if b["name"] != "main"]
        return "delete /branches/{branch}", {"branch": self.dice.choice(names) if names else None}

    def release_new(self):
        return "post /releases", {"tag_name": f"v{self.n}x", "name": self.text("release"), "body": "b"}

    def release_edit(self):
        return "patch /releases/{id}", {"id": self.pick("/releases", "id"), **self.some(
            {"name": self.text("release"), "body": self.text("b"), "prerelease": True, "draft": True})}

    def release_delete(self):
        return "delete /releases/{id}", {"id": self.pick("/releases", "id")}

    def hook_new(self):
        return "post /hooks", {"type": "gitea", "active": False, "events": ["push"],
                               "config": {"url": f"http://hook.invalid/{self.n}", "content_type": "json"}}

    def hook_edit(self):
        return "patch /hooks/{id}", {"id": self.pick("/hooks", "id"), **self.some(
            {"active": False, "events": ["push", "issues"], "branch_filter": "main"})}

    def hook_delete(self):
        return "delete /hooks/{id}", {"id": self.pick("/hooks", "id")}


KINDS = [k for k in vars(Shuffle) if not k.startswith("_") and k not in ("pick", "next", "some", "text", "issue")]


def diff(a, b):
    return {k: (a[k], b[k]) for k in a if a[k] != b[k]}


def short(value, n=700):
    return json.dumps(value, default=str)[:n]


def each(planner):
    """One write, one undo, every kind COUNT times."""
    table = collections.defaultdict(collections.Counter)
    wrong = []
    dice = random.Random(SEED)
    stamp = f"{int(time.time())}"
    for number, kind in enumerate(KINDS):
        for turn in range(COUNT):
            base = seed_repo(f"e{stamp}-{number}-{turn}")
            start, exact = state(base), state(base, True)
            made = Shuffle(base, dice).next(kind)
            if not made:
                table[kind]["no such item"] += 1
                continue
            _, tool, arguments = made
            session = base
            mark, after = planner.write(session, tool, arguments)
            if "error" in after["reply"]:
                table[kind]["product refused the write"] += 1
                continue
            moved = diff(start, state(base))
            report = planner.command(cmd="undo", session=session, try_unproven=True)
            back = diff(start, state(base))
            step = report["steps"][0]["outcome"] if report["steps"] else "no record"
            promise = after.get("mark", mark)["promise"]
            table[kind][f"{mark['promise']}/{promise} -> {step}"] += 1
            settled = step in ("restored", "restored_in_part", "nothing_to_undo")
            if settled and back:
                wrong.append((kind, "SAID DONE, NOT BACK", promise, step, short(back), report["steps"][0]["why"]))
            elif step == "restored" and diff(exact, state(base, True)):
                wrong.append((kind, "ids differ", promise, step, short(diff(exact, state(base, True)))))
            elif step == "failed":
                wrong.append((kind, "FAILED", promise, step, short(back), report["steps"][0]["why"]))
            elif not settled and mark["promise"] in ("yes", "partly", "unproven") and promise != "no":
                wrong.append((kind, "offered, refused", promise, step, report["steps"][0]["why"]))
            if not moved and step not in ("nothing_to_undo", "no record"):
                table[kind]["(write changed nothing)"] += 1
    for kind, counts in table.items():
        print(f"{kind:18} {dict(counts)}")
    print("---- problems", len(wrong))
    for line in wrong:
        print(*line, sep=" | ")


def mixed(planner):
    totals = collections.Counter()
    dice = random.Random(SEED)
    stamp = f"{int(time.time())}"
    began = time.time()
    for turn in range(COUNT):
        base = seed_repo(f"m{stamp}-{turn}")
        start = state(base)
        shuffle, session, log, people = Shuffle(base, dice), base, [], []
        for _ in range(dice.randint(1, 12)):
            made = shuffle.next()
            if not made:
                continue
            kind, tool, arguments = made
            fault = None if CLEAN else dice.choice([None, None, None, None, "lost_after", "lost_before", "error_after"])
            mark, after = planner.write(session, tool, arguments, fault, only_offered=CLEAN)
            if after["held"]:
                totals["held back"] += 1
                continue
            log.append((after.get("id"), tool, short(arguments, 200), fault, mark["promise"], after.get("mark", {}).get("promise")))
            totals["writes"] += 1
            if not CLEAN and dice.random() < 0.25:
                time.sleep(1.1)
                number = shuffle.issue()
                if number is not None:
                    field, text = dice.choice(["title", "body"]), f"PERSON {len(people)}"
                    if http("patch", f"{base}/issues/{number}", {field: text}, PERSON)[0] == "ok":
                        people = [p for p in people if p[:2] != (number, field)] + [(number, field, text)]
                        log.append(("person", number, field, text))
        # A person's words the agent has not written over since.
        def held():
            out = []
            for number, field, text in people:
                got = http("get", f"{base}/issues/{number}")
                if got[0] == "ok" and got[1][field] == text:
                    out.append(text)
            return out
        theirs = held()
        planner.undo_faults = [] if CLEAN else [dice.choice([None, None, None, "lost_after", "error_after"]) for _ in range(14)]
        rest = dice.random() < 0.5
        report = planner.command(cmd="undo", session=session, try_unproven=True, leave_rest=rest)
        planner.undo_faults = []
        end = state(base)
        totals["sessions"] += 1
        totals["complete"] += report["complete"]
        totals["finished"] += report["finished"]
        totals["changed"] += report["changed"]
        for step in report["steps"]:
            totals["step " + step["outcome"]] += 1
            if step["outcome"] in ("failed", "restored", "restored_in_part"):
                totals[f"offered {step['promised']}: {'wrong' if step['outcome'] == 'failed' else 'kept'}"] += 1
            if step["outcome"] in ("failed", "refused"):
                print(step["outcome"], step["promised"], base, step["tool"], step["why"][:220])
        lost = [t for t in theirs if t not in held()]
        words = json.dumps(end)
        left = diff(start, end)
        totals["state is the original"] += not left
        if lost:
            totals["PERSON'S WORK LOST"] += 1
            print("LOST", base, lost, *log, short(report, 6000), sep="\n  ")
        if report["complete"] and not people and left:
            totals["SAID COMPLETE, NOT BACK"] += 1
            print("NOT BACK", base, short(left, 1500), *log, *[(s["id"], s["outcome"], s["why"]) for s in report["steps"]], sep="\n  ")
        if report["complete"] and people and "agent " in words.replace("agent on", ""):
            totals["SAID COMPLETE, AGENT'S WORDS LEFT"] += 1
            print("LEFT", base, short(left, 1500), *log, *[(s["id"], s["outcome"], s["why"]) for s in report["steps"]], sep="\n  ")
        if not report["complete"] and not report["changed"] and any(s["outcome"] == "failed" for s in report["steps"]):
            totals["failed without a change"] += 1
    totals["seconds"] = int(time.time() - began)
    print(json.dumps(totals, indent=1))


planner = Planner(BINARY, product)
print(planner.command(cmd="spec", path=SPEC))
{"each": each, "mixed": mixed, "clean": mixed}[MODE](planner)
planner.close()
