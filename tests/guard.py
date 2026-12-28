"""The guard flags a new point that has a key which was rotated out."""
from retcon import *

agent()
lab = Lab()
source = lab.source()
old = lab.old
rotate(lab, "--check", PAY)
marks = subprocess.run(["sudo", "cat", "/var/lib/retcon/revoked.json"], text=True, capture_output=True).stdout
check("the key is revoked, and not kept", "sha256" in marks and old not in marks and coded(old) not in marks)

watching = subprocess.Popen(["sudo", "--preserve-env=VIRTAX_API,VIRTAX_API_KEY", f"{BIN}/retcon", "guard", "--every", "1", "--metrics", "127.0.0.1:9469"],
                            stdout=open("guard.log", "w"), stderr=subprocess.STDOUT)
said = lambda: open("guard.log").read()
clean = lab.capture(source, "clean")
time.sleep(8)
check("a clean point is not flagged", clean not in said(), said())
# The key comes back: a program was given it by hand.
vx("machine", "exec", source, "--", "sh", "-c", f"K={old} nohup sleep 9999 >/dev/null 2>&1 &", tries=5)
back = lab.capture(source, "with the key")
for _ in range(40):
    if back in said():
        break
    time.sleep(0.5)
check("a point with the key is", f"point {back}" in said() and sha(old)[:12] in said(), said())
labels = json.loads(vx("point", "get", back, "--json"))["labels"]
check("and it has a label that says so", labels.get("retcon-revoked") == sha(old)[:12], labels)
fetch = lambda url: subprocess.run(["curl", "-sf", "--max-time", "5", url], text=True, capture_output=True).stdout
told = fetch("http://127.0.0.1:9469/metrics")
check("the metrics tell of it", "retcon_flagged_points_total 1" in told and 'retcon_drive_copies{when="after"} 0' in told, told)
told = fetch("http://10.64.255.200/metrics")
check("and the witness of the calls it accepted", 'result="accepted"} 0' not in told and 'result="accepted"}' in told, told)
kind = lambda url: subprocess.run(["curl", "-sf", "--max-time", "5", "-o", "/dev/null", "-w", "%{content_type}", url], text=True, capture_output=True).stdout
kinds = [kind("http://127.0.0.1:9469/metrics"), kind("http://10.64.255.200/metrics")]
check("Prometheus takes both: they name their format", all("version=0.0.4" in one for one in kinds), kinds)
subprocess.run(["sudo", "pkill", "-x", "retcon"])
once = retcon("guard", "--once", fails=True)
check("looking once exits with 2", once.returncode == 2 and back in once.stdout, once.stdout)
say("THE GUARD WATCHES")
