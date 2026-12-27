"""`retcon rotate` on machines that run, one of them paused."""
from retcon import *

agent()
lab = Lab()
first = lab.source()
point = lab.capture(first, "clean of nothing")
second = lab.fork(point, "second")
disk = made("disk", "from-image", IMAGE, "--name", "no net")
vx("disk", "wait", disk)
twins = []
for name in ("no net, key", "no net, no key"):
    copy = made("disk", "copy", disk, "--name", name)
    vx("disk", "wait", copy)
    env = ["--env-secret", f"API_KEY={lab.store}/API_KEY"] if name == "no net, key" else []
    twins.append(made("machine", "create", copy, "--name", name, "--memory", "256M", *env, "--wait", "--", "python3", "-c", proofs.APP if env else "import time; time.sleep(9999)"))
alone, other = twins
was = {m: lab.ask(m) for m in (first, second, alone)}
vx("machine", "pause", second, "--wait")
bad = retcon("rotate", "NO_SUCH", "--old", key_file(lab.old), "--new", key_file(lab.new), fails=True)
check("a secret that does not exist is refused", bad.returncode and "no secret store has NO_SUCH" in bad.stderr, bad.stderr)
bad = retcon("rotate", "API_KEY", "--old", key_file(lab.old), "--new", key_file(lab.new + "x"), fails=True)
check("so is a new key of another length", bad.returncode and "must be as long" in bad.stderr, bad.stderr)
check("and nothing changed", lab.uses(lab.ask(first), lab.old))

# The program says the hash of the key it uses.
rotate(lab, "--check", f"wget -qO- http://127.0.0.1:8080/ | grep -q {sha(lab.new)}")
phase = json.loads(vx("machine", "get", second, "--json"))["phase"]
check("the machine that was paused still is", "paused" in str(phase).lower(), phase)
vx("machine", "resume", second, "--wait")
for m in (first, second, alone):
    now = lab.ask(m)
    check("it uses the new key, and never restarted", lab.uses(now, lab.new) and now["nonce"] == was[m]["nonce"])
    check("no old key is in its memory", not ask(ask="scan", machine=m, key=coded(lab.old))["seen"])
check("the machine without a key runs on", "running" in str(json.loads(vx("machine", "get", other, "--json"))["phase"]).lower())
say("RETCON REPAIRS RUNNING MACHINES")
