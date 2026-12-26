"""The key is replaced in files too, by a guest service that is there only
for as long as that takes."""
from retcon import *

agent()
lab = Lab()
source = lab.source()
sh = lambda m, c: vx("machine", "exec", m, "--", "sh", "-c", c, tries=5)
services = lambda m: json.dumps((json.loads(vx("machine", "get", m, "--json")).get("inside") or {}).get("services", []))
sh(source, f"mkdir -p /srv; printf 'A=1\\nAPI_KEY={lab.old}\\n' > /srv/.env; chmod 600 /srv/.env; printf '\\000{lab.old}' > /srv/data.db; sync")
point = lab.capture(source, "leaked")
was = lab.ask(source)["nonce"]

done = rotate(lab, "--check", PAY, fails=True)
check("the binary file is told of", "/srv/data.db" in done.stderr, done.stderr)
check("the text file has the new key, its mode is as before", sh(source, "cat /srv/.env; stat -c %a /srv/.env") == f"A=1\nAPI_KEY={lab.new}\n600\n")
check("the binary file was left alone", lab.old in sh(source, "tail -c +2 /srv/data.db"))
check("the program never restarted", pays(source) and lab.ask(source)["nonce"] == was)
check("the machine no longer has the service", "retcon" not in services(source), services(source))
new = next(p["id"] for p in json.loads(vx("point", "list", "--json")) if p["name"] == "leaked")
check("the point was replaced", new != point)
fork = lab.fork(new, "from-new")
check("with a file that has the new key", sh(fork, "cat /srv/.env") == f"A=1\nAPI_KEY={lab.new}\n")
check("and without the service", "retcon" not in services(fork), services(fork))
say("FILES ARE REPAIRED")
