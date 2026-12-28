"""Proof 1: a paused machine's memory can be rewritten, and it carries on.

usage: rewrite.py fd|proc
"""
import sys
from lab import Lab, check, host, say

method = sys.argv[1]
lab = Lab()
machine = lab.source()
before = lab.ask(machine)
check("the program starts with the old key", lab.uses(before, lab.old))
found = host("scan", machine, lab.old)["seen"]
check("the scan finds the old key, as it is and in hexadecimal", found.get("raw", 0) > 0 and found.get("hex", 0) > 0, found)

done = lab.repair(machine, method)
check("bytes were rewritten while it was paused", sum(done["changed"].values()) > 0, done)
after = lab.ask(machine)
check("the program now uses the new key everywhere it kept it", lab.uses(after, lab.new))
check("it is the same process and never restarted",
      (after["pid"], after["nonce"], after["count"]) == (before["pid"], before["nonce"], before["count"] + 1),
      {"count before": before["count"], "after": after["count"]})
check("the host module sees no old key in its memory", not host("scan", machine, lab.old)["seen"])
check("the host module sees the new key there", bool(host("scan", machine, lab.new)["seen"]))

lab.rotate_store()
vx_point = lab.capture(machine, "repaired")
fork = lab.fork(vx_point, "fork")
answer = lab.ask(fork)
check("a fork of a snapshot taken afterwards has the new key", lab.uses(answer, lab.new) and answer["nonce"] == before["nonce"])
found = host("scan", fork, lab.old)["seen"]
check("and no old key in its memory", not found, found)
say("PROOF 1 HOLDS", {"method": method})
