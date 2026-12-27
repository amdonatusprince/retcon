"""A real request through Virtax's ingress wakes a repaired machine."""
from retcon import *

agent()
lab = Lab()
source = lab.source()
host_id = made("host", "create", "app.retcon.test", "--to", f"{source}:8080", "--wakes")
was = lab.ask(source)["nonce"]
KNOCK = "ip netns exec vx-ingress curl -skf --max-time 100 --resolve $HOST:443:$ADDRESS https://$HOST/pay"
ASK = [*INGRESS, "curl", "-sk", "--max-time", "100", "--resolve", f"app.retcon.test:443:{os.environ['VIRTAX_API']}", "https://app.retcon.test/pay"]
by_hand = lambda: subprocess.run(ASK, text=True, capture_output=True)
for _ in range(60):
    answer = by_hand()
    if "refused" in answer.stdout:
        break
    time.sleep(1)
check("asked from outside, the witness refuses the old key", "refused" in answer.stdout, answer.stdout + answer.stderr)
vx("machine", "hibernate", source, "--wait")
rotate(lab, "--check", PAY, "--knock", KNOCK, "--report", "report.json")
report = json.load(open("report.json"))
check("a request woke the machine", list(report["woken"]) == [source], report["woken"])
check("and it sleeps again", "hibernated" in json.dumps(json.loads(vx("machine", "get", source, "--json"))["phase"]).lower())
answer = by_hand()
check("another one is answered with the new key too", answer.returncode == 0 and "accepted" in answer.stdout, answer.stdout + answer.stderr)
check("by the same program as before", lab.ask(source)["nonce"] == was)
say("A REAL REQUEST WAKES A REPAIRED MACHINE")
