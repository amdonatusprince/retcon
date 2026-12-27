"""The whole story, with a clock: a key leaks out of a running shop, and is
rotated out of everything while customers go on paying. It is recorded into
demo.cast, which `asciinema play` shows again, and its numbers into demo.json."""
import threading
from retcon import *

SHOP, ADDRESS = "shop.retcon.test", os.environ["VIRTAX_API"]
POOL = "/var/lib/virtax/pool.img"
began = time.monotonic()
cast = open("demo.cast", "w")
cast.write(json.dumps({"version": 2, "width": 118, "height": 34, "title": "Retcon"}) + "\n")


def show(text="", color=""):
    line = f"\x1b[{color}m{text}\x1b[0m" if color else text
    cast.write(json.dumps([round(time.monotonic() - began, 3), "o", line + "\r\n"]) + "\n")
    cast.flush()
    print(text, flush=True)


def act(text):
    show()
    show("# " + text, "1;36")
    time.sleep(1.5)


def run(*command, shown=None):
    """Runs a command, and shows each line when it comes."""
    show("$ " + (shown or " ".join(command)), "1")
    running = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    said = []
    for line in running.stdout:
        said.append(line)
        show(line.rstrip())
    return running.wait(), "".join(said)


def tool(*args, shown):
    return run("sudo", "--preserve-env=VIRTAX_API,VIRTAX_API_KEY", f"{BIN}/retcon", *args, shown="retcon " + shown)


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
act("A shop runs on Virtax. Its payment key came from the secret store.")
shop = lab.source()
template = lab.capture(shop, "template")
fork, sleeper = lab.fork(template, "second"), lab.fork(template, "asleep")
vx("machine", "hibernate", sleeper, "--wait")
retcon("accept", "--key", key_file(lab.old))
made("host", "create", SHOP, "--to", f"{shop}:8080")
was = {m: lab.ask(m) for m in (shop, fork)}
tool("map", shown="map")
customers = Customers()
customers.start()
customers.wait_for(200)
show(f"Customers pay, one every 50 ms. The shop's process has been up since its start: {was[shop]['nonce']}")

act("The key leaks. It is in more places than the store:")
old, new = key_file(lab.old), key_file(lab.new)
tool("scan", "--key", old, shown="scan --key leaked.key")

act("One command. From its first second, the old key is refused.")
start = time.monotonic()
code, said = tool("rotate", "API_KEY", "--old", old, "--new", new, "--check", PAY, "--report", "report.json",
                  shown=f"rotate API_KEY --old leaked.key --new new.key --check '{PAY}'")
end = time.monotonic()
check("the rotation is done", code == 0 and "DONE: the old key is nowhere" in said)
customers.wait_for(200)
calls = list(customers.calls)

act("Not by Retcon's word alone: another program reads the raw drive and all memory.")
left = {"copies on the drive": len(host("trace", POOL, lab.old)), "beside it": len(host("local_copies", POOL, lab.old))}
show(json.dumps(left))
check("nothing is left", not any(left.values()), left)
now = {m: lab.ask(m) for m in was}
check("no process restarted", all(now[m]["nonce"] == was[m]["nonce"] for m in was))
vx("machine", "wake", sleeper, "--wait")
check("the one that slept pays with the new key", pays(sleeper))
show(f"The shop's process is the same one: {now[shop]['nonce']}. It has the new key: {lab.uses(now[shop], lab.new)}")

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
cast.close()
subprocess.run(["sudo", "pkill", "-f", "[h]ttp.client, socket, ssl"])
recorded = open("demo.cast").read()
check("no key is in the recording", lab.old not in recorded and lab.new not in recorded)
say("NUMBERS", numbers)
