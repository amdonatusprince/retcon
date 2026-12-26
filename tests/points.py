"""Points are repaired in machines of their own, which cannot reach anything."""
from retcon import *

agent()
lab = Lab()
source = lab.source()
clean = lab.capture(made("machine", "create", made("disk", "from-image", IMAGE, "--name", "other"), "--name", "other", "--memory", "256M", "--wait", "--", "sleep", "9999"), "other")
points = [lab.capture(source, f"leaked-{n}") for n in range(2)]
was = {p: json.loads(vx("point", "get", p, "--json")) for p in points}
machines = lambda: {m["id"] for m in json.loads(vx("machine", "list", "--json"))}
before = machines()
done = rotate(lab, "--check", PAY)
check("both points were repaired in a copy", all(f"point {p}: repaired in" in done.stdout for p in points))
check("the point of a machine without the key was not", f"point {clean}: repaired" not in done.stdout)
check("nothing made for it is left", machines() == before, list(machines() - before))
nets = [n["name"] for n in json.loads(vx("network", "list", "--json"))]
check("nor a network", nets == ["lab"], nets)
bad = retcon("rotate", "API_KEY", "--old", key_file(lab.old), "--new", key_file(lab.new), "--check", "false", fails=True)
check("a point whose check fails is told of and kept", bad.returncode and all(p in bad.stderr for p in points), bad.stderr)
check("the points are still there", all(json.loads(vx("point", "get", p, "--json"))["id"] == p for p in points))
say("POINTS CAN BE REPAIRED")
