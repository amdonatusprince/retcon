"""A real request through Virtax's ingress wakes a repaired machine."""
from retcon import *

agent()
lab = Lab()
source = lab.source()
host_id = made("host", "create", "app.retcon.test", "--to", f"{source}:8080", "--wakes")
was = lab.ask(source)["nonce"]
KNOCK = "curl -skf --max-time 100 --resolve $HOST:443:$ADDRESS https://$HOST/pay"
address = os.environ["VIRTAX_API"]
by_hand = lambda: subprocess.run(["sh", "-c", KNOCK], env={**os.environ, "HOST": "app.retcon.test", "ADDRESS": address}, text=True, capture_output=True)
for _ in range(40):
    if "refused" in subprocess.run(["sh", "-c", KNOCK.replace("-skf", "-sk")], env={**os.environ, "HOST": "app.retcon.test", "ADDRESS": address}, text=True, capture_output=True).stdout:
        break
    time.sleep(1)
check("the witness refuses the old key, asked from outside", by_hand().returncode != 0, by_hand().stderr)
vx("machine", "hibernate", source, "--wait")
rotate(lab, "--check", PAY, "--knock", KNOCK, "--report", "report.json")
report = json.load(open("report.json"))
check("a request woke the machine", list(report["woken"]) == [source], report["woken"])
check("and it sleeps again", "hibernated" in json.dumps(json.loads(vx("machine", "get", source, "--json"))["phase"]).lower())
answer = by_hand()
check("another one is answered with the new key too", answer.returncode == 0 and "accepted" in answer.stdout, answer.stdout + answer.stderr)
check("by the same program as before", lab.ask(source)["nonce"] == was)
say("A REAL REQUEST WAKES A REPAIRED MACHINE")
