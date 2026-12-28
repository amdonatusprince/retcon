"""The agent on a real worker: it must find what the proofs' own scanner finds."""
from retcon import *

agent()
lab = Lab()
source = lab.source()
point = lab.capture(source, "leaked")
fork = lab.fork(point, "fork")

# Paused, so that both read the same memory: a running program makes copies and drops them.
vx("machine", "pause", fork, "--wait")
theirs, ours = host("scan", fork, lab.old), ask(ask="scan", machine=fork, key=coded(lab.old))
vx("machine", "resume", fork, "--wait")
say("proofs", theirs), say("agent", ours)
check("it sees the key as it is and in hexadecimal", ours["seen"].get("plain") and ours["seen"].get("hex"))
check("as many copies as the proofs' scanner", all(ours["seen"].get(a, 0) >= theirs["seen"].get(b, 0) for a, b in [("plain", "raw"), ("hex", "hex")]))
check("the same layers", ours["layers"].keys() == theirs["layers"].keys())
check("and the same of them hold the key", all(bool(sum(ours["layers"][l].values())) == bool(n) for l, n in theirs["layers"].items()))
check("a key that is nowhere is not found", not ask(ask="scan", machine=fork, key=coded(new_key()))["seen"])

theirs, ours = host("trace", "/var/lib/virtax/pool.img", lab.old), ask(ask="trace", key=coded(lab.old))
say("proofs", theirs), say("agent", ours)
check("the same segments of the pool", {s["segment"] for s in theirs} <= {s["number"] for s in ours["segments"]})
tree = retcon("map").stdout.splitlines()
[at] = [n for n, line in enumerate(tree) if fork in line]
check("the map shows what the fork comes from", tree[at].startswith("  ") and any(source in line for line in tree[:at]), tree)
say("THE AGENT READS WHAT IS THERE")
