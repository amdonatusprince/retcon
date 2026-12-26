"""Points are repaired in machines of their own, which cannot reach anything."""
from retcon import *

agent()
lab = Lab()
source = lab.source()
clean = lab.capture(made("machine", "create", made("disk", "from-image", IMAGE, "--name", "other"), "--name", "other", "--memory", "256M", "--wait", "--", "sleep", "9999"), "other")
points = [lab.capture(source, f"leaked-{n}") for n in range(2)]
twin = lab.fork(points[0], "twin")
was = {m: lab.ask(m)["nonce"] for m in (source, twin)}
machines = lambda: {m["id"] for m in json.loads(vx("machine", "list", "--json"))}
before = machines()
bad = rotate(lab, "--check", "false", fails=True)
check("a point whose check fails is told of and kept", bad.returncode and all(p in bad.stderr for p in points), bad.stderr)
check("its copies are gone", machines() == before)
done = rotate(lab, "--check", PAY)
check("both points were repaired in a copy", all(f"point {p}: repaired in" in done.stdout for p in points))
check("the point of a machine without the key was not", f"point {clean}: repaired" not in done.stdout)
check("nothing made for it is left", machines() == before, list(machines() - before))
nets = [n["name"] for n in json.loads(vx("network", "list", "--json"))]
check("nor a network", sorted(nets) == ["lab", "twin"], nets)
now = json.loads(vx("point", "list", "--json"))
check("the old points are gone", not {p["id"] for p in now} & set(points))
check("new ones have their names, and no other is left", sorted(p["name"] for p in now) == ["leaked-0", "leaked-1", "other"])
for m in (source, twin):
    check("machines went on through it all", lab.uses(lab.ask(m), lab.new) and lab.ask(m)["nonce"] == was[m])
    state = ask(ask="scan", machine=m, key=coded(lab.old))
    check("no layer under them has the old key", not state["seen"] and not any(state["layers"].values()))
new = next(p["id"] for p in now if p["name"] == "leaked-1")
fork = lab.fork(new, "from-new")
check("a machine from a new point goes on where the old point was", lab.uses(lab.ask(fork), lab.new) and lab.ask(fork)["nonce"] == was[source])
state = ask(ask="scan", machine=fork, key=coded(lab.old))
check("and has the old key nowhere", not state["seen"] and not any(state["layers"].values()))
say("POINTS ARE REPLACED")
