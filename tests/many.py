"""Many machines started from one point: they share its layers."""
from retcon import *

COUNT = 8
agent()
lab = Lab()
source = lab.source()
point = lab.capture(source, "template")
fleet = [source] + [lab.fork(point, f"fork-{n}") for n in range(COUNT - 1)]
was = {m: lab.ask(m)["nonce"] for m in fleet}
rotate(lab, "--check", PAY, "--report", "report.json")
report = json.load(open("report.json"))
say("steps", {s["name"]: round(s["seconds"], 1) for s in report["steps"]})
check("all were repaired", sorted(report["machines"]) == sorted(fleet))
for m in fleet:
    check("it pays with the new key, and never restarted", pays(m) and lab.ask(m)["nonce"] == was[m])
pool = "/var/lib/virtax/pool.img"
check("no copy is left on the drive", not host("trace", pool, lab.old), host("trace", pool, lab.old))
check("no network of retcon's is left", len(listed("network")) == COUNT, [n["name"] for n in listed("network")])
say(f"{COUNT} MACHINES OF ONE POINT ARE REPAIRED")
