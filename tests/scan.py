"""`retcon scan` says where a leaked key is, and changes nothing."""
from retcon import *

agent()
lab = Lab()
source = lab.source()
point = lab.capture(source, "leaked")
fork = lab.fork(point, "fork")
was = {m: lab.ask(m)["nonce"] for m in (source, fork)}

found = retcon("scan", "--key", key_file(lab.old), "--json", fails=True)
check("it exits with 2 when the key is there", found.returncode == 2, found.stderr)
found = json.loads(found.stdout)
check("both machines use the key", all(found["machines"][m]["seen"] for m in (source, fork)))
check("the point is named", found["points"] == [point])
check("and the drive", bool(found["pool"]["segments"]))
text = retcon("scan", "--key", key_file(lab.old), fails=True)
print(text.stdout)
check("the key itself is never printed", lab.old not in text.stdout + text.stderr + json.dumps(found))
check("the machines run on", all(lab.ask(m)["nonce"] == n and lab.uses(lab.ask(m), lab.old) for m, n in was.items()))
nowhere = retcon("scan", "--key", key_file(new_key()))
check("a key that is nowhere exits with 0", "nowhere on this worker" in nowhere.stdout)
say("RETCON SCAN TELLS WHERE THE KEY IS")
