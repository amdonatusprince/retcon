"""The whole story, with a clock: a key leaks out of a running shop, and is
rotated out of everything while customers go on paying. Every command of Retcon
is in it. It is recorded into demo.cast, which `asciinema play` shows again, its
numbers into demo.json and each payment into payments.json."""
import threading
from cast import Cast
from retcon import *

SHOP, ASLEEP, ADDRESS = "shop.retcon.test", "asleep.retcon.test", os.environ["VIRTAX_API"]
POOL = "/var/lib/virtax/pool.img"
cast = Cast("demo.cast")
show, act, run = cast.show, cast.act, cast.run
HERE = os.path.dirname(os.path.abspath(__file__))


def tool(*args, shown=None, code=False):
    return run("sudo", "--preserve-env=VIRTAX_API,VIRTAX_API_KEY", f"{BIN}/retcon", *args, shown="retcon " + (shown or " ".join(args)), code=code)


def visit(name, path, more=""):
    """A request from outside, through Virtax's ingress."""
    call = " ".join(INGRESS) + f" curl -sk --max-time 100 --resolve {name}:443:{ADDRESS} https://{name}{path}{more}"
    return run("bash", "-c", call, shown=f"curl https://{name}{path}{more}")[1]


# Runs in the ingress node's namespace, so it goes the way of a call from outside.
PAYING = """
import http.client, socket, ssl, sys, time
address, shop = sys.argv[1:]
tls = ssl._create_unverified_context()
while True:
    at, status = time.monotonic(), 0
    try:
        link = http.client.HTTPSConnection(shop, timeout=20)
        link.sock = tls.wrap_socket(socket.create_connection((address, 443), 20), server_hostname=shop)
        link.request("GET", "/pay")
        status = link.getresponse().status
        link.close()
    except (OSError, http.client.HTTPException):
        pass
    print(at, time.monotonic(), status, flush=True)
    time.sleep(0.05)
"""


class Customers(threading.Thread):
    """One pays every 50 ms, from the outside, through Virtax's ingress."""
    def __init__(self):
        super().__init__(daemon=True)
        self.calls = []
        self.paying = subprocess.Popen([*INGRESS, sys.executable, "-c", PAYING, ADDRESS, SHOP], stdout=subprocess.PIPE, text=True)

    def run(self):
        for line in self.paying.stdout:
            at, until, status = line.split()
            self.calls.append((float(at), float(until), int(status)))

    def wait_for(self, status):
        for _ in range(60):
            if self.calls and self.calls[-1][2] == status:
                return
            time.sleep(1)
        raise SystemExit(f"the shop never answered {status}: {self.calls[-5:]}")


agent()
lab = Lab()
act("Retcon has six commands. Is everything there that it needs?")
tool("--help")
tool("doctor")

act("A shop runs on Virtax. Its payment key came from the secret store.")
shop = lab.source()
old, new = key_file(lab.old), key_file(lab.new)
tool("accept", "--key", old, shown="accept --key shop.key")
made("host", "create", SHOP, "--to", f"{shop}:8080")
customers = Customers()
customers.start()
customers.wait_for(200)
visit(SHOP, "/pay")
template = lab.capture(shop, "template")
fork, sleeper = lab.fork(template, "second"), lab.fork(template, "asleep")
made("host", "create", ASLEEP, "--to", f"{sleeper}:8080", "--wakes")
vx("machine", "hibernate", sleeper, "--wait")
tool("map")
was = {m: lab.ask(m) for m in (shop, fork)}
ONLY = " | jq -c '{pid, nonce, count}'"
visit(SHOP, "/", ONLY)

act("The key leaks. We do what everyone does: change it in the secret store.")
run("bash", "-c", f"vx secret set {lab.store}/API_KEY < {new}", shown=f"vx secret set {lab.store}/API_KEY < new.key")

act("Now look for the old one.")
code, said = tool("scan", "--key", old, shown="scan --key leaked.key", code=True)
check("the scan finds it", code == 2)

act("One command. From its first second, the old key is refused.")
KNOCK = "ip netns exec vx-ingress curl -skf --max-time 100 --resolve $HOST:443:$ADDRESS https://$HOST/pay"
open("visit.sh", "w").write(KNOCK + "\n")
start = time.monotonic()
code, said = tool("rotate", "API_KEY", "--old", old, "--new", new, "--check", PAY, "--knock", "sh visit.sh", "--report", "report.json",
                  shown=f"rotate API_KEY --old leaked.key --new new.key --check '{PAY}' --knock 'sh visit.sh' --report report.json", code=True)
end = time.monotonic()
check("the rotation is done", code == 0 and "DONE: the old key is nowhere" in said)
customers.wait_for(200)
calls = list(customers.calls)

act("Scan again.")
code, _ = tool("scan", "--key", old, shown="scan --key leaked.key", code=True)
check("the scan finds nothing", code == 0)

act("Not by Retcon's word alone: another program reads the raw drive and all memory.")
left = {"copies on the drive": len(host("trace", POOL, lab.old)), "beside it": len(host("local_copies", POOL, lab.old))}
show(json.dumps(left))
check("nothing is left", not any(left.values()), left)

act("Same shop, same process.")
visit(SHOP, "/", ONLY)
now = {m: lab.ask(m) for m in was}
check("no process restarted", all(now[m]["nonce"] == was[m]["nonce"] for m in was))
check("they use the new key", all(lab.uses(now[m], lab.new) for m in was))

act("A customer visits the machine that is asleep.")
phase = f"vx machine get {sleeper} --json | jq -c .phase"
run("bash", "-c", phase, shown=phase)
check("the one that slept pays with the new key", "accepted" in visit(ASLEEP, "/pay"))
run("bash", "-c", phase, shown=phase)

act("What an agent reads: a report, and an exit code.")
FIELDS = "{old, new, on_the_drive, machines: (.machines | length), points: (.points | length), problems}"
run("sudo", "jq", FIELDS, "report.json", shown=f"jq '{FIELDS}' report.json")
tool("scan", "--key", old, "--json", shown="scan --key leaked.key --json", code=True)

act("The guard watches. It keeps hashes, not the key.")
run("sudo", "cat", "/var/lib/retcon/revoked.json", shown="cat /var/lib/retcon/revoked.json")
show("")
show("$ retcon guard --every 1 --metrics 127.0.0.1:9469", "1")
watching = subprocess.Popen(["sudo", "--preserve-env=VIRTAX_API,VIRTAX_API_KEY", f"{BIN}/retcon", "guard", "--every", "1", "--metrics", "127.0.0.1:9469"],
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
heard = []
threading.Thread(target=lambda: [(heard.append(line), show(line.rstrip())) for line in watching.stdout], daemon=True).start()
time.sleep(8)
act("The old key comes back, on purpose: a program that has it calls again and again. Then a snapshot.")
again = f"K={lab.old}; while :; do wget -qO- --header \"Authorization: Bearer $K\" http://10.64.255.200/; sleep 0.2; done"
vx("machine", "exec", shop, "--", "sh", "-c", f"nohup sh -c '{again}' >/dev/null 2>&1 &", tries=5)
back = made("machine", "capture", shop, "--name", "after", tries=20)
for _ in range(60):
    if any(back in line for line in heard):
        break
    time.sleep(0.5)
check("the guard flags it", any(back in line for line in heard), heard)
label = f"vx point get {back} --json | jq -c .labels"
run("bash", "-c", label, shown=label)
code, _ = tool("guard", "--once", code=True)
check("looking once exits with 2", code == 2)
if os.environ.get("DASHBOARD"):
    time.sleep(45)
    subprocess.run([f"{HERE}/dashboard.sh", "picture", "dashboard.png"], check=True)

inside = [call for call in calls if call[1] >= start and call[0] <= end]
good = [call for call in inside if call[2] == 200]
marks = [start] + [call[1] for call in good]
gaps = sorted((b - a for a, b in zip(marks, marks[1:] + [end])), reverse=True)
report = json.load(open("report.json"))
numbers = {
    "seconds": round(end - start, 1),
    "steps": {step["name"]: round(step["seconds"], 1) for step in report["steps"]},
    "copies on the drive before": report["on_the_drive"],
    "payments during it": len(good),
    "refused or failed during it": len(inside) - len(good),
    "longest time without a payment": round(gaps[0], 2),
    "time without payments, in gaps over 1 s": round(sum(gap for gap in gaps if gap > 1), 1),
}
json.dump(numbers, open("demo.json", "w"), indent=2)
act("The numbers of this run")
for name, value in numbers.items():
    if name != "steps":
        show(f"{name:<42} {value}")
# On the recording's clock.
json.dump({"start": round(start - cast.began, 3), "end": round(end - cast.began, 3),
           "calls": [[round(at - cast.began, 3), round(until - cast.began, 3), status] for at, until, status in list(customers.calls)]}, open("payments.json", "w"))
subprocess.run(["sudo", "pkill", "-x", "retcon"])
subprocess.run(["sudo", "pkill", "-f", "[h]ttp.client, socket, ssl"])
recorded = open("demo.cast").read()
check("no key is in the recording", lab.old not in recorded and lab.new not in recorded)
say("NUMBERS", numbers)
