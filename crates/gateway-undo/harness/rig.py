# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Drives the undo planner (examples/undo_stdio) against a product.

The planner asks for calls; `product(tool, arguments)` makes them and returns
("ok", value) or ("error", status, text). Faults are put between the two, so
the product's state and the planner's view of it can differ.
"""
import json
import subprocess
import time


class Planner:
    def __init__(self, binary, product):
        self.process = subprocess.Popen([binary], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        self.product = product
        self.undo_faults = []
        self.undo_calls = 0
        self.on_undo_call = None

    def _send(self, value):
        self.process.stdin.write(json.dumps(value) + "\n")
        self.process.stdin.flush()

    def command(self, **command):
        self._send(command)
        while True:
            heard = json.loads(self.process.stdout.readline())
            if "done" in heard:
                return heard["done"]
            if "wait" in heard:
                # The planner's own clock keeps real time.
                time.sleep(heard["wait"] / 1000)
                self._send({})
                continue
            call = heard["call"]
            fault = None
            if call["undo"]:
                self.undo_calls += 1
                if self.on_undo_call:
                    self.on_undo_call(call)
                fault = self.undo_faults.pop(0) if self.undo_faults else None
            self._send(self.make(call["tool"], call["arguments"], fault))

    def make(self, tool, arguments, fault=None):
        """One call, with a fault: lost_after, lost_before, or error_after."""
        if fault == "lost_before":
            return {"lost": "timed out"}
        try:
            got = self.product(tool, arguments)
        except OSError as error:
            return {"lost": str(error)}
        if fault == "lost_after":
            return {"lost": "timed out"}
        if fault == "error_after":
            return {"error": "502 Bad Gateway", "status": 502}
        if got[0] == "ok":
            return {"answer": {"content": [{"type": "text", "text": json.dumps(got[1])}]}}
        return {"error": f"API returned {got[1]}: {got[2]}", "status": got[1]}

    def write(self, session, tool, arguments, fault=None, right_after=None, only_offered=False):
        """A write as an agent makes it. Returns (mark before, record id).

        only_offered: a write marked "no" is held back, as the gateway does by
        default, and answers {}.
        """
        before = self.command(cmd="before", tool=tool, arguments=arguments, session=session)
        held = only_offered and before["mark"]["promise"] == "no"
        reply = {"not_sent": "held back"} if held else self.make(tool, arguments, fault)
        if right_after:
            right_after()
        after = self.command(cmd="after", n=before["n"], reply=reply)
        after["reply"] = reply
        after["held"] = held
        return before["mark"], after

    def close(self):
        self.process.stdin.close()
        self.process.wait(5)
