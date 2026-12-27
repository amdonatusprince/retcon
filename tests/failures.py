"""What goes wrong must be said, and must leave everything as it was."""
from retcon import *

agent()
lab = Lab()
source = lab.source()
point = lab.capture(source, "leaked")
was = lab.ask(source)["nonce"]

right, lab.old = lab.old, new_key()
bad = rotate(lab, "--check", PAY, fails=True)
check("a wrong old key is refused", bad.returncode and "nowhere on this worker" in bad.stderr, bad.stderr)
lab.old = right
fork = lab.fork(point, "from the store")
check("and the store was not touched", lab.uses(lab.ask(fork), lab.old))
lab.remove(fork)

# The agent dies while a point is under repair.
command = ["sudo", "--preserve-env=VIRTAX_API,VIRTAX_API_KEY", f"{BIN}/retcon", "rotate", "API_KEY",
           "--old", key_file(lab.old), "--new", key_file(lab.new), "--check", PAY]
running = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
said = ""
for line in running.stdout:
    said += line
    if "repaired in" in line:
        subprocess.run(["sudo", "pkill", "-KILL", "-x", "retcon-agent"], check=True)
print(said, flush=True)
check("a rotation without its agent fails, and says so", running.wait() and "agent" in said.lower())
phases = {m["id"]: m["phase"] for m in listed("machine")}
check("the machine runs, and no copy is left", list(phases) == [source] and "running" in str(phases[source]).lower(), phases)
check("the point is still there", [p["id"] for p in listed("point")] == [point], listed("point"))

agent()
rotate(lab, "--check", PAY)
pool = "/var/lib/virtax/pool.img"
check("run again, it finishes the work", not host("trace", pool, lab.old) and pays(source) and lab.ask(source)["nonce"] == was)
check("nothing of retcon's is left", len(listed("machine")) == 1 and [p["name"] for p in listed("point")] == ["leaked"])
say("WHAT GOES WRONG IS SAID AND UNDONE")
