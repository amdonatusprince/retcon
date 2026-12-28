"""Reads and rewrites the memory of Virtax machines from the worker. Run as root.

Reading goes through the host module (/dev/virtax-control). Rewriting goes
through the memory the machine's own process has taken, because the module's
write call refuses while that process is attached.
Struct layouts: worker/kernel/src/abi.rs in boxd-sh/virtax, ABI 2.
"""
import base64, ctypes as C, fcntl, glob, json, mmap, os, signal, sys, time

Name, PAGE, CHUNK = C.c_char * 64, 4096, 4 << 20
HELD = "/var/lib/virtax/worker/held.json"
u32, u64 = C.c_uint32, C.c_uint64


def struct(name, *fields):
    return type(name, (C.Structure,), {"_fields_": list(fields)})


Layer = struct("Layer", ("name", Name), ("is_", u32), ("reserved", u32))
Region = struct("Region", ("name", Name), ("size", u64), ("depth", u32), ("reserved", u32), ("chain", Layer * 64))
Create = struct("Create", ("size", u64), ("depth", u32), ("failure", u32), ("over", Name * 64), ("own", Name), ("missing", Name), ("region", Region))
Read = struct("Read", ("region", Name), ("from_", u64), ("size", u64), ("buffer", u64), ("zeros", u64), ("capacity", u64), ("count", u64), ("failure", u32), ("reserved", u32))
Named = struct("Named", ("name", Name), ("failure", u32), ("reserved", u32))
Run = struct("Run", ("from_", u64), ("size", u64))


def call(fd, number, arg):
    fcntl.ioctl(fd, (3 << 30) | (C.sizeof(arg) << 16) | (ord("x") << 8) | number, arg, True)
    return getattr(arg, "failure", 0)


def control():
    return os.open("/dev/virtax-control", os.O_RDWR)


def forms(key):
    """The encodings looked for: the key as it is, and in hexadecimal."""
    return {"raw": key.encode(), "hex": key.encode().hex().encode()}


def hits(data, key):
    found = {}
    for form, needle in forms(key).items():
        at = data.find(needle)
        while at >= 0:
            found.setdefault(form, []).append(at)
            at = data.find(needle, at + 1)
    return found


def read_region(fd, name, size):
    """The region as its machine sees it, whole."""
    out = bytearray(size)
    for at in range(0, size, CHUNK):
        length = min(CHUNK, size - at)
        buffer = (C.c_char * length)()  # zeroed: runs of zeros are only named
        zeros = (Run * (length // PAGE // 2 + 1))()
        arg = Read(region=name.encode(), from_=at, size=length, buffer=C.addressof(buffer),
                   zeros=C.addressof(zeros), capacity=len(zeros))
        failure = call(fd, 14, arg)
        if failure:
            raise RuntimeError(f"read of region {name}: failure {failure}")
        out[at:at + length] = buffer.raw
    return bytes(out)


def read_layer(fd, name, size):
    """One layer alone, through a scratch region that lies on it only."""
    own = f"retcon.{os.getpid()}.{time.monotonic_ns():x}"
    arg = Create(size=size, depth=1, own=own.encode())
    arg.over[0].value = name.encode()
    failure = call(fd, 2, arg)
    if failure:
        raise RuntimeError(f"layer {name} cannot be opened: failure {failure}")
    region = arg.region.name.decode()
    try:
        return read_region(fd, region, size)
    finally:
        call(fd, 9, Named(name=region.encode()))
        call(fd, 10, Named(name=own.encode()))


def record(machine):
    """What the worker keeps on disk about a machine it has."""
    with open(HELD) as file:
        return json.load(file)[machine]


def held(machine):
    """The machine's memory regions, each with the layers under it."""
    return record(machine)["regions"]


def scan(machine, key):
    """Copies of the key as the machine sees its memory, and in each layer alone."""
    fd, seen, layers = control(), {}, {}
    for region in held(machine):
        for form, at in hits(read_region(fd, region["name"], region["size"]), key).items():
            seen[form] = seen.get(form, 0) + len(at)
        for layer in region["under"]:
            found = hits(read_layer(fd, layer, region["size"]), key)
            layers[layer] = sum(map(len, found.values()))
    return {"seen": seen, "layers": layers}


def vmm_of(machine):
    """The process that runs the machine: the one that has its network device open.

    Its command line does not name the machine, as Virtax starts these
    processes ahead of time. Exactly one must match: writing into another
    machine's memory would be far worse than stopping here.
    """
    taps, found = set(record(machine)["taps"]), set()
    for path in glob.glob("/proc/[0-9]*/exe"):
        pid = path.split("/")[2]
        try:
            if "virtax-vmm" not in os.readlink(path):
                continue
            for info in glob.glob(f"/proc/{pid}/fdinfo/*"):
                with open(info) as file:
                    if any(line.startswith("iff:") and line.split()[1] in taps for line in file):
                        found.add(int(pid))
        except (OSError, IndexError):
            continue
    if len(found) != 1:
        raise RuntimeError(f"{len(found)} processes have the network devices {sorted(taps)} of {machine}")
    return found.pop()


def mappings(pid):
    """Where the process maps the machine's memory: (address, size, offset)."""
    found = {}
    with open(f"/proc/{pid}/maps") as file:
        for line in file:
            parts = line.split()
            if len(parts) > 5 and "virtax-memory" in parts[5]:
                start, end = (int(x, 16) for x in parts[0].split("-"))
                found[int(parts[2], 16)] = (start, end - start, int(parts[2], 16))
    return list(found.values())


def through_fd(pid):
    """A second mapping of the same memory, of the process's own descriptor."""
    libc = C.CDLL(None, use_errno=True)
    number = next(int(p.rsplit("/", 1)[1]) for p in glob.glob(f"/proc/{pid}/fd/*")
                  if "virtax-memory" in os.readlink(p))
    pidfd = os.pidfd_open(pid)
    fd = libc.syscall(438, pidfd, number, 0)  # pidfd_getfd
    if fd < 0:
        raise OSError(C.get_errno(), "pidfd_getfd")
    for _, size, offset in mappings(pid):
        yield mmap.mmap(fd, size, mmap.MAP_SHARED, mmap.PROT_READ | mmap.PROT_WRITE, offset=offset)


class ThroughProc:
    """The same memory through /proc/PID/mem."""

    def __init__(self, pid, start, size):
        self.fd, self.start, self.size = os.open(f"/proc/{pid}/mem", os.O_RDWR), start, size

    def __getitem__(self, span):
        out, at = bytearray(), span.start
        while at < span.stop:
            piece = os.pread(self.fd, min(CHUNK, span.stop - at), self.start + at)
            if not piece:
                raise RuntimeError("short read of /proc/PID/mem")
            out += piece
            at += len(piece)
        return bytes(out)

    def __setitem__(self, span, data):
        if os.pwrite(self.fd, data, self.start + span.start) != len(data):
            raise RuntimeError("short write to /proc/PID/mem")


def rewrite(machine, old, new, method):
    """Puts the new key in place of the old. The machine must be paused."""
    if len(old) != len(new):
        raise ValueError("the keys must have the same length")
    pid = vmm_of(machine)
    if method == "fd":
        views = [(view, len(view)) for view in through_fd(pid)]
    else:
        views = [(ThroughProc(pid, start, size), size) for start, size, _ in mappings(pid)]
    if not views:
        raise RuntimeError("the process maps no machine memory")
    began, changed = time.monotonic(), {}
    replacing = forms(new)
    for view, size in views:
        for form, places in hits(view[slice(0, size)], old).items():
            for at in places:
                view[slice(at, at + len(replacing[form]))] = replacing[form]
            changed[form] = changed.get(form, 0) + len(places)
    return {"changed": changed, "seconds": round(time.monotonic() - began, 3)}


def find_in_file(path, key):
    """Where the key is in a file's data, holes skipped: {place: form}."""
    found, needles = {}, forms(key)
    keep = max(map(len, needles.values())) - 1
    with open(path, "rb", buffering=0) as file:
        end, at = os.fstat(file.fileno()).st_size, 0
        while at < end:
            try:
                at = os.lseek(file.fileno(), at, os.SEEK_DATA)
            except OSError:
                break
            stop, tail = os.lseek(file.fileno(), at, os.SEEK_HOLE), b""
            while at < stop:
                data = os.pread(file.fileno(), min(16 << 20, stop - at), at)
                if not data:
                    break
                both, base = tail + data, at - len(tail)
                for form, needle in needles.items():
                    place = both.find(needle)
                    while place >= 0:
                        found[base + place] = form
                        place = both.find(needle, place + 1)
                at += len(data)
                tail = both[-keep:]
    return found


SEGMENT = 64 << 20
KINDS = {1: "disk log", 2: "disk map", 3: "memory", 4: "state", 5: "checkpoint"}


def owner(path, segment):
    """The layer a pool segment was last begun for, as its header says."""
    with open(path, "rb") as file:
        file.seek(segment * SEGMENT)
        block = file.read(4096)
    if block[:4] != b"VXSG":
        return "none", ""
    length = int.from_bytes(block[40:42], "little")
    return KINDS.get(block[6], "unknown"), block[48:48 + length].decode(errors="replace")


def checkpoints(path):
    """[segment, disk layer] of every checkpoint segment, those let go too."""
    found = []
    for segment in range(os.path.getsize(path) // SEGMENT):
        kind, layer = owner(path, segment)
        if kind == "checkpoint":
            found.append([segment, layer])
    return found


def trace(path, key):
    """Each pool segment with the key in it, the layer it was last begun for,
    and the machines here that have that layer now: a memory layer under them,
    or one that a disk of theirs began. With no machine, it may be free, or be
    a snapshot's: Virtax does not say which on the host."""
    with open(HELD) as file:
        machines, segments = json.load(file), {}
    for place in find_in_file(path, key):
        segments[place // SEGMENT] = segments.get(place // SEGMENT, 0) + 1
    answer = []
    for segment, copies in sorted(segments.items()):
        kind, layer = owner(path, segment)
        having = [name for name, about in machines.items()
                  if any(layer in region["under"] for region in about["regions"])
                  or kind.startswith("disk") and layer.split(".")[0] in about["volumes"]]
        answer.append({"segment": segment, "kind": kind, "layer": layer, "copies": copies, "machines": having})
    return answer


BLOCK = 4096
CRC32C = []
for _byte in range(256):
    for _ in range(8):
        _byte = _byte >> 1 ^ (0x82F63B78 if _byte & 1 else 0)
    CRC32C.append(_byte)


def crc32c(data):
    value = 0xFFFFFFFF
    for byte in data:
        value = CRC32C[(value ^ byte) & 255] ^ value >> 8
    return value ^ 0xFFFFFFFF


def number(block, at, size):
    return int.from_bytes(block[at:at + size], "little")


def sound(block, magic):
    """Whether the block is one Virtax wrote whole: magic, version, checksum."""
    return (len(block) == BLOCK and block[:4] == magic and number(block, 4, 2) == 1
            and crc32c(block[:-4]) == number(block, BLOCK - 4, 4))


def tag(name):
    value = 0xCBF29CE484222325
    for byte in name.encode():
        value = (value ^ byte) * 0x100000001B3 & (1 << 64) - 1
    return value


def segments_of(fd, layer):
    """{(kind, ordinal): place} of a disk layer's segments."""
    found, twice = {}, set()
    for place in range(0, os.fstat(fd).st_size - SEGMENT + 1, SEGMENT):
        block = os.pread(fd, BLOCK, place)
        length = number(block, 40, 2)
        if block[:4] != b"VXSG" or block[48:48 + length] != layer.encode():
            continue
        if not sound(block, b"VXSG") or number(block, 16, 8) != SEGMENT or number(block, 24, 8) != place:
            raise RuntimeError(f"the segment header at {place} does not add up")
        name = KINDS.get(block[6], "unknown"), number(block, 8, 4)
        twice |= {name} & found.keys()
        found[name] = place
    if twice:
        raise RuntimeError(f"two segments are its {sorted(twice)}")
    return found


def ends_of(fd, layer):
    """{place of a segment: where its data ends} of a frozen disk layer.

    Virtax writes a layer's map to the pool only once the layer is frozen for
    good and its log is whole there. The map says where the log ends. The log
    is also read here batch by batch, and must end at that very place.
    """
    found = segments_of(fd, layer)
    maps = {ordinal: place for (kind, ordinal), place in found.items() if kind == "disk map"}
    logs = {ordinal: place for (kind, ordinal), place in found.items() if kind == "disk log"}
    if set(maps) != {0}:
        raise RuntimeError(f"it has {len(maps)} map segments, not one: it may take writes still")
    head = os.pread(fd, BLOCK, maps[0] + BLOCK)
    if not sound(head, b"VXMP") or number(head, 8, 8) != tag(layer):
        raise RuntimeError("its map is not whole")
    log_end, next_seq, extents = (number(head, at, 8) for at in (16, 24, 32))
    body_end = 2 * BLOCK + -(-extents * 24 // BLOCK) * BLOCK
    if not extents or body_end > SEGMENT:
        raise RuntimeError("its map is empty, or longer than a segment")
    if crc32c(os.pread(fd, extents * 24, maps[0] + 2 * BLOCK)) != number(head, 40, 4):
        raise RuntimeError("its map is not whole")
    ends, seq = {maps[0]: body_end}, 0
    if set(logs) != set(range((log_end - 1) // SEGMENT + 1)):
        raise RuntimeError(f"its log has segments {sorted(logs)}, and ends at {log_end}")
    for ordinal in sorted(logs):
        at = BLOCK
        while at < SEGMENT:
            block = os.pread(fd, BLOCK, logs[ordinal] + at)
            size = BLOCK * (1 + number(block, 24, 4))
            if not (sound(block, b"VXLB") and number(block, 8, 8) == tag(layer)
                    and number(block, 16, 8) == seq and at + size <= SEGMENT):
                break
            at, seq = at + size, seq + 1
        ends[logs[ordinal]] = at
    if seq != next_seq or ordinal * SEGMENT + at != log_end:
        raise RuntimeError(f"its log reads to {ordinal * SEGMENT + at}, and its map says {log_end}")
    return ends


def clear_ends(path, layer):
    """Zeroes what is past the data in a frozen disk layer's segments.

    Virtax never merges disk layers, so a segment that one has is not freed
    while its machine lives, and nothing writes past a frozen layer's end. The
    caller keeps a snapshot that has the layer meanwhile, so that the segments
    cannot be given to another. Refuses unless everything adds up.
    """
    with open(HELD) as file:
        if not any(layer.split(".")[0] in about["volumes"] for about in json.load(file).values()):
            raise RuntimeError(f"no machine here has the disk of layer {layer}")
    fd, cleared = os.open(path, os.O_RDWR), {}
    try:
        for place, end in ends_of(fd, layer).items():
            for at in range(place + end, place + SEGMENT, CHUNK):
                piece = bytes(min(CHUNK, place + SEGMENT - at))
                if os.pwrite(fd, piece, at) != len(piece):
                    raise RuntimeError("short write to the pool")
            cleared[place // SEGMENT] = SEGMENT - end
        os.fsync(fd)
        ends_of(fd, layer)  # it still reads whole, to the same end
    finally:
        os.close(fd)
    return cleared


def local_copies(pool, key):
    """Files the worker keeps beside the pool that hold the key."""
    found = {}
    for root, _, files in os.walk("/var/lib/virtax"):
        for name in files:
            path = os.path.join(root, name)
            if path != pool and os.path.isfile(path) and not os.path.islink(path):
                try:
                    count = len(find_in_file(path, key))
                except FileNotFoundError:
                    continue  # let go while we looked
                if count:
                    found[path] = count
    return found


if __name__ == "__main__":
    signal.alarm(240)
    what, *args = sys.argv[1:]
    answer = {"scan": scan, "rewrite": rewrite, "held": held, "trace": trace, "checkpoints": checkpoints, "clear_ends": clear_ends, "local_copies": local_copies}[what](*args)
    print(json.dumps(answer))
