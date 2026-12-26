"""After a rotation the proofs' own scanner finds the old key nowhere on the
drive, and every disk reads back as it was written."""
from retcon import *

POOL = "/var/lib/virtax/pool.img"
NOTE = "sync; echo 3 > /proc/sys/vm/drop_caches; cat /note* | sha256sum"
note = lambda machine, make="": vx("machine", "exec", machine, "--", "sh", "-c", make + NOTE, tries=5).split()[0]

agent()
lab = Lab()
source = lab.source()
point = lab.capture(source, "leaked")
twin = lab.fork(point, "twin")
# The disks write between captures, so that new layers begin on segments that
# were let go with the old key in them.
for n in range(3):
    notes = {m: note(m, f"head -c 3000000 /dev/urandom > /note-{n}; ") for m in (source, twin)}
    vx("point", "remove", lab.capture(source, "passing"))
was = {m: lab.ask(m)["nonce"] for m in (source, twin)}
check("the drive has the old key", bool(host("trace", POOL, lab.old)))

began = time.monotonic()
rotate(lab, "--check", PAY)
say("rotated", {"seconds": round(time.monotonic() - began)})
left, beside = host("trace", POOL, lab.old), host("local_copies", POOL, lab.old)
check("no copy is left on the drive", not left, left)
check("nor in a file beside it", not beside, beside)
found = retcon("scan", "--key", key_file(lab.old))
print(found.stdout)
for m in (source, twin):
    check("the machine never restarted, and pays", pays(m) and lab.ask(m)["nonce"] == was[m])
    check("its disk reads back as it was written", note(m) == notes[m])
new = next(p["id"] for p in json.loads(vx("point", "list", "--json")) if p["name"] == "leaked")
fork = lab.fork(new, "from-new")
check("the new point works", pays(fork) and lab.ask(fork)["nonce"] == was[source])
check("nothing else is left", sorted(m["name"] for m in json.loads(vx("machine", "list", "--json"))) == ["from-new", "source", "twin"])
say("THE OLD KEY IS NOWHERE")
