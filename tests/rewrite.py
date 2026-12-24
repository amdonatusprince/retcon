"""The agent rewrites a paused machine, whose program goes on with the new key."""
from retcon import *

agent()
lab = Lab()
source = lab.source()
was = lab.ask(source)
lab.rotate_store()
vx("machine", "pause", source, "--wait")
done = ask(ask="rewrite", machine=source, old=coded(lab.old), new=coded(lab.new))
seen = ask(ask="scan", machine=source, key=coded(lab.old))["seen"]
vx("machine", "resume", source, "--wait")
say("rewritten", done)
check("every copy was changed", done["changed"].get("plain") and done["changed"].get("hex") and not done["unresolved"])
check("the machine sees no old key", not seen, seen)
now = lab.ask(source)
check("the program uses the new key everywhere", lab.uses(now, lab.new))
check("and never restarted", (now["pid"], now["nonce"]) == (was["pid"], was["nonce"]) and now["count"] > was["count"])
try:
    ask(ask="rewrite", machine=source, old=coded(lab.new), new=coded(lab.new + "x"))
    check("a new key of another length is refused", False)
except RuntimeError as refused:
    check("a new key of another length is refused", lab.uses(lab.ask(source), lab.new), str(refused))
say("THE AGENT REWRITES A RUNNING PROGRAM'S KEY")
