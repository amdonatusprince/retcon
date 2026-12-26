"""A rotation that is killed midway: the next one puts the machines back as
they were, and finishes the work."""
import signal
from retcon import *

agent()
lab = Lab()
source = lab.source()
point = lab.capture(source, "leaked")
sleeper = lab.fork(point, "sleeper")
was = {m: lab.ask(m)["nonce"] for m in (source, sleeper)}
vx("machine", "hibernate", sleeper, "--wait")
get = lambda what, id: json.loads(vx(what, "get", id, "--json"))
names = lambda what: sorted(x.get("name", "") for x in listed(what))
before = get("machine", sleeper)
kept = {what: names(what) for what in ("network", "point", "machine")}
command = ["sudo", "--preserve-env=VIRTAX_API,VIRTAX_API_KEY", f"{BIN}/retcon", "rotate", "API_KEY",
           "--old", key_file(lab.old), "--new", key_file(lab.new), "--check", PAY]


def until(text, kill):
    """Runs a rotation until it says `text`, and then stops it."""
    running = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    said = ""
    for line in running.stdout:
        said += line
        print("   ", line, end="", flush=True)
        if text in line:
            time.sleep(1.5)
            subprocess.run(["sudo", "pkill", f"-{kill}", "-x", "retcon"], check=True)
            break
    rest = running.stdout.read()
    print(rest, flush=True)
    return running.wait(), said + rest


code, said = until("woken and repaired", "KILL")
check("it was killed while the sleeper was awake", code and "sleeps again" not in said)
journal = subprocess.run(["sudo", "cat", "/var/lib/retcon/journal.json"], text=True, capture_output=True).stdout
check("the journal says how the sleeper was", sleeper in journal and "hibernated" in journal, journal)
check("and has no key", "sk_live" not in journal)

code, said = until("woken and repaired", "INT")
check("the next one put the sleeper back first", f"machine {sleeper}: hibernated again" in said)
check("interrupted by hand, it puts everything back at once", code and "putting everything back" in said)
check("the sleeper sleeps, with the way out it had", get("machine", sleeper)["shape"] == before["shape"], get("machine", sleeper))
check("nothing of retcon's is left", {what: names(what) for what in kept} == kept, {what: names(what) for what in kept})

rotate(lab, "--check", PAY)
pool = "/var/lib/virtax/pool.img"
check("the third finishes the work: the drive is clean", not host("trace", pool, lab.old), host("trace", pool, lab.old))
check("the point was replaced once", names("point") == ["leaked"] and listed("point")[0]["id"] != point)
vx("machine", "wake", sleeper, "--wait")
for m in was:
    check("the machine works, and never restarted", pays(m) and lab.ask(m)["nonce"] == was[m])
say("AN INTERRUPTED ROTATION CAN BE FINISHED")
