"""Overwrites the copies of a key that the pool keeps outside every layer.

In a pool that is a file or an NVMe volume, Virtax does not wipe a segment it
frees (only a bucket pool deletes it), and a layer saved into it later writes
only the bytes it needs. So old bytes are left in two places: in free
segments, and in the unwritten end of a segment that a clean layer has now.

- Free segments: Virtax gives out the lowest free one first, so a scratch
  machine that writes random data to its disk fills them from the bottom up.
  Two segments of every disk are for its checkpoints and stay nearly empty. So
  a first disk takes the low segments, a second gets its checkpoints above
  them, and the first is removed for the second to fill what it had. It writes
  in small pieces: one that does not fit leaves the end of a segment as it was.
- Segments of a machine's layers: capturing the machine, and removing the
  capture, makes Virtax merge those layers into a new one and free them. They
  are then filled like the others, before anything else is saved into them.

- Segments of a machine's disk: Virtax never merges disk layers, so these are
  not freed. A capture freezes the disk's layer, and what is past the end of a
  frozen layer is then zeroed in the pool (see hostmem.clear_ends). That is
  the only write made to the pool directly.

A memory segment that a kept snapshot has cannot be freed: wipe before keeping one.
wipe() returns what is left. The pool is clean only when that is empty.
"""
import time
from lab import IMAGE, host, made, say, vx

POOL = "/var/lib/virtax/pool.img"
SEGMENT_MIB = 64


# Past the page cache, so that each piece is a write of its own.
WRITER = """
import mmap, os, sys
path, mib, kib = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
piece = mmap.mmap(-1, kib << 10)
out = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_DIRECT)
for _ in range((mib << 10) // kib):
    piece[:] = os.urandom(kib << 10)
    assert os.write(out, piece) == kib << 10
os.fsync(out)
"""


def scratch(name):
    disk = made("disk", "from-image", IMAGE, "--name", name)
    vx("disk", "wait", disk)
    return made("machine", "create", disk, "--name", name, "--memory", "256M", "--wait", "--", "sleep", "3600")


def write(machine, path, mib, kib):
    vx("machine", "exec", machine, "--", "python3", "-c", WRITER, path, str(mib), str(kib), tries=3)


def drop(machine):
    # A stop makes the disk whole in the pool, so every byte is written.
    vx("machine", "stop", machine, "--wait")
    vx("machine", "remove", machine, "--disks", "boot", tries=20)


def with_checkpoints(name, kib):
    """A scratch machine whose disk has its two checkpoint segments already."""
    before = {tuple(c) for c in host("checkpoints", POOL)}
    machine = scratch(name)
    try:
        write(machine, "/first", 160, kib)
        for _ in range(30):
            if len({tuple(c) for c in host("checkpoints", POOL)} - before) >= 2:
                return machine
            time.sleep(1)
        raise RuntimeError("the scratch disk took no checkpoint segments")
    except BaseException:
        drop(machine)
        raise


def fill(name, mib, kib=64):
    low = with_checkpoints(f"{name}-low", kib)
    try:
        high = with_checkpoints(f"{name}-high", kib)
    finally:
        drop(low)
    try:
        time.sleep(3)  # for its segments to be free
        write(high, "/fill", mib, kib)
    finally:
        drop(high)


def layers_of(machine):
    return {layer for region in host("held", machine) for layer in region["under"]}


def let_go(lab, machine, layers, name, most=14, settle=2):
    """Makes Virtax merge `layers` away, and stops at once when it has: the
    next capture would be saved into the very segments they had."""
    for turn in range(most):
        vx("point", "remove", lab.capture(machine, f"{name}-{turn}"))
        time.sleep(settle)
        if not layers & layers_of(machine):
            return True
    return False


def clear_disk(lab, machine, layers, name):
    """Freezes the machine's disk and zeroes what is past the end of `layers`.
    The snapshot is kept until that is done: it holds their segments."""
    point, done = lab.capture(machine, name), {}
    try:
        for layer in sorted(layers):
            try:
                done[layer] = host("clear_ends", POOL, layer)
            except RuntimeError as refused:
                done[layer] = str(refused).strip().splitlines()[-1]
    finally:
        vx("point", "remove", point)
    return done


def stale(left, disks):
    """{machine: layers} of the segments with a copy that a machine here has."""
    found = {}
    for segment in left:
        for machine in segment["machines"]:
            if segment["kind"].startswith("disk") == disks:
                found.setdefault(machine, set()).add(segment["layer"])
    return found


def traced(key, when):
    left = host("trace", POOL, key)
    say("copies in the pool", {"when": when, "copies": sum(s["copies"] for s in left), "segments": left})
    return left


def wipe(lab, rounds=3, most_mib=6144):
    left = traced(lab.old, "before")
    for turn in range(rounds):
        if not left:
            break
        # Free segments first, so that what is saved next lands on clean ones.
        # Enough if every segment up to the last with a copy is free.
        mib = min((max(s["segment"] for s in left) + 2 + turn) * SEGMENT_MIB, most_mib)
        # Another size each round, so that no segment ends at the same place.
        kib = (64, 36, 20)[turn % 3]
        fill(f"wipe-{turn}-free", mib, kib)
        left = traced(lab.old, f"round {turn}, free segments filled")
        memory, moved = stale(left, disks=False), True
        if memory:
            gone = {machine: let_go(lab, machine, layers, f"let-go-{turn}-{number}")
                    for number, (machine, layers) in enumerate(memory.items())}
            say("layers let go", gone)
            moved = any(gone.values())
            if moved:
                fill(f"wipe-{turn}-let-go", mib, kib)
                left = traced(lab.old, f"round {turn}, segments let go filled")
        disks = stale(left, disks=True)
        for number, (machine, layers) in enumerate(disks.items()):
            say("disk ends zeroed", {machine: clear_disk(lab, machine, layers, f"disk-{turn}-{number}")})
        if disks:
            left = traced(lab.old, f"round {turn}, disk ends zeroed")
        if not moved:
            break  # a kept snapshot holds them: more turns only add layers
    return left
