"""A new point is what the old one was to the operator: its name, labels, tags
and pin. A pin's copies, beside the pool, must not keep the old key."""
from retcon import *

agent()
lab = Lab()
source = lab.source()
vx("machine", "update", source, "--label", "team=payments")
point = made("machine", "capture", source, "--name", "leaked", "--label", "tier=gold", "--tag", "nightly", tries=20)
vx("point", "wait", point)
vx("point", "pin", point)
get = lambda what, id: json.loads(vx(what, "get", id, "--json"))


def pinned(id):
    for _ in range(60):
        pin = get("point", id).get("pinned")
        if pin and pin.get("on"):
            return pin
        time.sleep(1)
    return pin


check("the old point is pinned here", bool(pinned(point)), get("point", point).get("pinned"))
was = get("point", point)
say("copies beside the pool", host("local_copies", "/var/lib/virtax/pool.img", lab.old))
done = rotate(lab, "--check", PAY, "--report", "report.json")
new = json.load(open("report.json"))["points"][point]
now, fingerprint = get("point", new), sha(lab.new)[:12]
check("the new point has the name and tags of the old", (now["name"], now["tags"]) == (was["name"], was["tags"]), now["tags"])
extra = {"retcon-replaces": point, "retcon-rotated": fingerprint}
check("and its labels, and two that say what it is", now["labels"] == {**was["labels"], **extra}, now["labels"])
check("it is pinned as the old one was", bool(pinned(new)), now.get("pinned"))
labels = get("machine", source)["labels"]
check("the machine says which key it has", labels == {"team": "payments", "retcon-rotated": fingerprint}, labels)
left = host("local_copies", "/var/lib/virtax/pool.img", lab.old)
check("no pinned copy of the old key is left", not left, left)
check("the map shows it", f"rotated to {fingerprint}" in retcon("map").stdout)
began = time.monotonic()
fork = lab.fork(new, "from-new")
say("started from the pinned point", {"seconds": round(time.monotonic() - began, 2)})
check("a machine made from it is no copy of retcon's", "retcon-point" not in get("machine", fork)["labels"], get("machine", fork)["labels"])
lab.old, lab.new = lab.new, new_key()
rotate(lab, "--check", PAY)
check("the next rotation repairs it as any other", pays(fork) and lab.uses(lab.ask(fork), lab.new))
now = listed("point")
check("its point is replaced again, and is pinned", len(now) == 1 and now[0]["name"] == "leaked" and bool(pinned(now[0]["id"])), now)
check("with labels of this rotation only", now[0]["labels"]["retcon-replaces"] == new and now[0]["labels"]["retcon-rotated"] == sha(lab.new)[:12], now[0]["labels"])
say("THE NEW POINT IS WHAT THE OLD ONE WAS")
