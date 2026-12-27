"""Everything at once: two machines, a sleeping one, two points. The report
must say what the proofs' own scanner says."""
from retcon import *

agent()
lab = Lab()
source = lab.source()
points = [lab.capture(source, f"leaked-{n}") for n in range(2)]
paused, sleeper = lab.fork(points[0], "paused"), lab.fork(points[1], "sleeper")
was = {m: lab.ask(m)["nonce"] for m in (source, paused, sleeper)}
vx("machine", "pause", paused, "--wait")
vx("machine", "hibernate", sleeper, "--wait")

done = rotate(lab, "--check", PAY, "--report", "report.json")
report = json.load(open("report.json"))
say("steps", {s["name"]: round(s["seconds"], 1) for s in report["steps"]})
pool = "/var/lib/virtax/pool.img"
check("it says that it is done", "DONE: the old key is nowhere" in done.stdout and "NOT DONE" not in done.stdout)
check("the proofs' scanner agrees", not host("trace", pool, lab.old) and not host("local_copies", pool, lab.old))
check("it has every machine and point", report["machines"].keys() == was.keys() and report["points"].keys() == set(points), report["points"])
check("and a clean scan after it", not report["after"]["pool"]["segments"] and not report["problems"])
check("with no key in it", "sk_live" not in json.dumps(report))
phase = lambda m: json.dumps(json.loads(vx("machine", "get", m, "--json"))["phase"]).lower()
check("the paused machine is paused, the sleeper sleeps", "paused" in phase(paused) and "hibernated" in phase(sleeper), [phase(paused), phase(sleeper)])
vx("machine", "resume", paused, "--wait"), vx("machine", "wake", sleeper, "--wait")
for m, nonce in was.items():
    check("the machine pays with the new key, and never restarted", pays(m) and lab.ask(m)["nonce"] == nonce)
again = retcon("scan", "--key", key_file(lab.new), fails=True)
check("the new key is where the old one was", again.returncode == 2)
say("A LEAKED KEY IS ROTATED OUT OF EVERYTHING")
