"""Proof 2: the old key can be removed from every memory layer still in use.

usage: layers.py one|two    how many machines share the layer with the old key
"""
import sys, time
from lab import Lab, check, host, say, vx
from wipe import POOL, wipe


# Read from the disk again, not from the guest's own cache.
NOTE = "sync; echo 3 > /proc/sys/vm/drop_caches; cat /note* | sha256sum"


def note(machine, make=""):
    return vx("machine", "exec", machine, "--", "sh", "-c", make + NOTE, tries=5).split()[0]


def busy(machine):
    """A program that writes to its disk between captures: each capture freezes
    a layer of the disk, and the next one may begin on a segment let go with
    the old key in it. Virtax never merges a disk's layers."""
    note(machine, "head -c 100000 /dev/urandom > /note-busy; ")


def chain(machine):
    return [len(region["under"]) for region in host("held", machine)]


def deepen_until_clean(lab, machine, most):
    """Captures and drops snapshots until Virtax merges the machine's layers."""
    began = time.monotonic()
    for turn in range(1, most + 1):
        vx("point", "remove", lab.capture(machine, f"turn-{turn}"))
        busy(machine)
        if turn % 4 == 0 or turn > most - 3:
            time.sleep(1)
            left = host("scan", machine, lab.old)["layers"]
            say("layers", {"turn": turn, "chain": chain(machine), "with the old key": sum(n > 0 for n in left.values())})
            if not any(left.values()):
                return {"turns": turn, "seconds": round(time.monotonic() - began, 1)}
    # The merge follows the captures: give it a little longer.
    for _ in range(20):
        time.sleep(2)
        if not any(host("scan", machine, lab.old)["layers"].values()):
            return {"turns": most, "seconds": round(time.monotonic() - began, 1)}
    return None


def deepen_past_points(lab, machine, most=40):
    """Keeps every snapshot, so that no layer is merged, until the chain has
    32 layers: from there Virtax merges layers that snapshots hold too."""
    began, points = time.monotonic(), []
    for turn in range(1, most + 1):
        points.append(lab.capture(machine, f"kept-{turn}"))
        busy(machine)
        if chain(machine)[0] < turn // 2:
            break
    say("chain", {"turn": turn, "layers": chain(machine)})
    done = None
    for _ in range(20):
        if not any(host("scan", machine, lab.old)["layers"].values()):
            done = {"turns": turn, "seconds": round(time.monotonic() - began, 1), "chain": chain(machine)}
            break
        time.sleep(2)
    for point in points:
        vx("point", "remove", point)
    return done


machines = {"one": 1, "two": 2}[sys.argv[1]]
lab = Lab()
source = lab.source()
nonce = lab.ask(source)["nonce"]
leaked = lab.capture(source, "leaked")
lab.rotate_store()
forks = [lab.fork(leaked, f"fork-{n}") for n in range(machines)]
for fork in forks:
    say("rewritten", lab.repair(fork))
    check("the fork uses the new key", lab.uses(lab.ask(fork), lab.new))
lab.remove(source)
vx("point", "remove", leaked)

state = host("scan", forks[0], lab.old)
say("after the rewrite", state)
check("the fork itself no longer sees the old key", not state["seen"])
check("but a layer under it still holds the old key (the problem)", any(state["layers"].values()))

if machines == 1:
    done = deepen_until_clean(lab, forks[0], 12)
    check("Virtax merged the old key out of every layer", done is not None, done)
else:
    # Virtax never merges a layer that another machine has. A sleeping machine
    # has its layers through a hidden snapshot instead, and snapshots stop
    # holding layers back once a chain has 32 of them.
    vx("machine", "hibernate", forks[1], "--wait")
    done = deepen_past_points(lab, forks[0])
    check("the first machine's layers are clean while the other sleeps", done is not None, done)
    vx("machine", "wake", forks[1], "--wait")
    lab.ask(forks[1])
    vx("machine", "hibernate", forks[0], "--wait")
    done = deepen_until_clean(lab, forks[1], 12)
    check("the second machine's layers are clean too", done is not None, done)
    vx("machine", "wake", forks[0], "--wait")
    state = host("scan", forks[0], lab.old)
    check("the first stayed clean through its sleep", not state["seen"] and not any(state["layers"].values()), state)

for fork in forks:
    answer = lab.ask(fork)
    check("it still runs, with the new key, never restarted", lab.uses(answer, lab.new) and answer["nonce"] == nonce)

notes = [note(fork, "head -c 1000000 /dev/urandom > /note; ") for fork in forks]

# Before any snapshot is kept: a segment that a snapshot has cannot be freed.
before = host("trace", POOL, lab.old)
check("raw copies of the old key are left in the pool (the second problem)", bool(before), sum(x["copies"] for x in before))
say("machines with copies behind a layer of their disk", len({m for x in before if x["kind"] == "disk log" for m in x["machines"]}))
began = time.monotonic()
left, beside = wipe(lab), host("local_copies", POOL, lab.old)
say("wiped", {"seconds": round(time.monotonic() - began, 1), "left in the pool": left, "in files beside it": beside})
check("no copy of the old key is left anywhere in the pool", not left)
check("nor in any file the worker keeps beside it", not beside)

# The wipe must not have harmed anything that was in use.
for fork, written in zip(forks, notes):
    answer = lab.ask(fork)
    check("it still runs, never restarted, after the wipe", lab.uses(answer, lab.new) and answer["nonce"] == nonce)
    check("and its disk reads back as it was written", note(fork) == written)
clean = lab.capture(forks[0], "clean")
copy = lab.fork(clean, "from-clean")
state = host("scan", copy, lab.old)
check("a machine from the new snapshot works", lab.uses(lab.ask(copy), lab.new))
check("with the same disk", note(copy) == notes[0])
check("and no layer under it holds the old key", not state["seen"] and not any(state["layers"].values()), state)
check("and the pool is still clean", not host("trace", POOL, lab.old))
say("PROOF 2 HOLDS", {"machines sharing the layer": machines})
