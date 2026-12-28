# Retcon

### Snapshots remember leaked keys. Retcon makes them forget.

Retcon swaps a leaked secret for a new one inside running machines, sleeping machines and old snapshots, without losing their state. Built on [Virtax](https://github.com/boxd-sh/virtax).

## The problem

A Virtax point is a snapshot of a running machine, memory included. If a program held an API key when the point was taken, the key is in the point and in every machine started from it.

When that key leaks, changing it in the secret store only helps from now on:

- old points still contain the leaked key;
- machines started from them wake up with a key that no longer works;
- a running program keeps the old key until it restarts;
- deleted copies stay on the drive until something overwrites them.

The usual answer is to delete the snapshots and lose the state they were kept for.

## What Retcon does

```bash
retcon rotate STRIPE_KEY --old leaked.key --new new.key --check 'wget -qO- http://127.0.0.1:8080/pay'
```

`--check` is any command that succeeds in a machine only if it works with the new key.

1. **Find** every copy of the old key: in machine memory, in the layers under it, in files and on the drive.
2. **Rewrite** it to the new key while the machine is paused. Its programs go on where they were.
3. **Check** each machine with your own command, against a service that refuses the old key.
4. **Replace** points only once their repaired copy is whole and clean.
5. **Wipe** what is left on the drive, and scan everything again as proof.

After that, `retcon guard` flags any new point that contains a revoked key. It keeps only hashes, never the key.

Retcon uses exact matching and repeatable checks. It does not use AI.

## What is new

Changing a key in a secret store only helps machines that start later. Retcon repairs the ones that already exist:

- It replaces a key in a running machine's memory without restarting the program.
- It repairs saved snapshots by fixing and testing a sealed copy, then replacing the original.
- It clears the old key from frozen memory layers and freed drive space, then scans again to prove it.

Virtax provides the snapshots, pausing, networks and storage. Retcon adds the search, the repair, the cleanup and the proof.

## Results

Measured by [tests/demo.py](tests/demo.py) on a GitHub-hosted runner with Virtax 0.1.24. A shop, a second machine, a sleeping machine and a snapshot all hold the leaked key, while a customer calls the shop about every 50 ms through Virtax's ingress.

| | |
|---|---|
| Whole rotation | 107 s |
| Successful payments during it | 1,463 |
| Refused or failed payments during it | 40 |
| Longest time without a successful payment | 2.7 s |
| Old copies on the drive | 19 before, 0 after |
| Processes restarted | 0 |

These are from one run, and times vary with the host. A rotation of eight machines started from one snapshot took 207 s.

## How it works

```mermaid
flowchart TB
    user["Operator"] --> cli["retcon"]

    subgraph control["Virtax control plane"]
        api["Control API"]
        secrets["Secret stores"]
    end

    subgraph worker["Virtax worker"]
        agent["retcon-agent, runs as root"]
        module["Virtax host module: machine memory"]
        witness["retcon-witness, a host service"]
        subgraph alone["A network of its own, no way out"]
            fork["Copy of a point, under repair"]
        end
        live["Running and sleeping machines"]
        guest["retcon-guest, a guest service"]
    end

    pool[("Storage pool: points, disks, memory layers")]
    metrics["Prometheus and Grafana"]

    cli -->|"fork, pause, capture, hibernate, wake"| api
    cli -->|"the new key"| secrets
    cli -->|"scan, rewrite, trace, clear"| agent
    agent -->|"reads layers"| module
    agent -->|"rewrites while paused"| fork
    agent -->|"rewrites while paused"| live
    agent -->|"finds copies, zeroes unused ends"| pool
    guest -->|"fixes files"| fork
    guest -->|"fixes files"| live
    fork -->|"a call with the new key"| witness
    live -->|"a call with the new key"| witness
    cli -->|"retcon guard"| metrics
```

| Part | Job |
|---|---|
| **retcon** | The command: `doctor`, `map`, `scan`, `rotate`, `guard`, `accept` |
| **retcon-agent** | Reads and rewrites machine memory, and finds copies on the drive. It needs root on the worker |
| **retcon-witness** | A Virtax host service that accepts only the new key. Machines reach it even with no way out |
| **retcon-guest** | A Virtax guest service that fixes files. Machines get it only for as long as that takes |

### A rotation, step by step

```mermaid
flowchart TD
    start["retcon rotate"] --> nowhere{"Is the old key anywhere?"}
    nowhere -->|"No"| refuse["Refuse, and change nothing"]
    nowhere -->|"Yes"| store["Put the new key in the store. The witness refuses the old one from now on"]
    store --> running["Running machines: fix files, pause, rewrite memory, resume, check"]
    running --> points["Points: start a copy with no way out, and repair it the same way"]
    points --> sleeping["Sleeping machines: close the way out, wake, repair, pause"]
    sleeping --> layers["Capture until Virtax merges the old layers away"]
    layers --> replace["Save each repaired copy in its point's place, then remove the old point"]
    replace --> drive["Overwrite free space, and zero the unused ends of segments"]
    drive --> back["Sleepers sleep again. Repair copies are removed"]
    back --> proof["Scan everything again, and report"]
```

Three things made this hard:

- **Memory of a machine in use.** The host module has a write call, but refuses it while the machine's process is attached. The agent takes that process's own memory descriptor with `pidfd_getfd` and writes through it while the machine is paused. It stops unless exactly one process matches.
- **Old layers.** A rewrite only changes the top layer. The old bytes stay in the frozen layers below. Virtax merges layers once a chain is deep enough and no other machine uses it, so Retcon takes short-lived points until it does. Machines that share the layers sleep meanwhile.
- **The drive.** Virtax does not wipe the space it frees. Scratch machines fill the free segments with random data, and the agent zeroes the unused end of each segment in use.

Stopped by hand or by an error, a rotation puts every machine back as it was. If it is killed, the next one does that first. Run the same command again to go on.

## Try it

You need a disposable x86-64 Linux host with KVM, kernel 6.17 or later and Docker. The script installs a single-node Virtax and changes the host's SSH, firewall and kernel settings.

```bash
rustup target add x86_64-unknown-linux-musl
cargo build --release -p retcon
cargo build --release --target x86_64-unknown-linux-musl -p retcon-agent -p retcon-witness -p retcon-guest
mkdir -p bin && cp target/release/retcon target/x86_64-unknown-linux-musl/release/retcon-{agent,witness,guest} bin/

SERVICES=$PWD/deploy/images.sh proofs/install.sh
export PATH=$HOME/.local/bin:$PATH
export VIRTAX_API=$(ip -4 -j route get 1.1.1.1 | jq -r '.[0].prefsrc')
export VIRTAX_API_KEY=$(cat /tmp/virtax-install/.virtax-state/api-key)
python3 tests/demo.py
```

The demo also writes `demo.cast`, which `asciinema play demo.cast` shows again.

On a cluster of your own, add what `deploy/images.sh` prints to `cluster.toml`, and run the agent and the command as root on the worker:

```bash
sudo bin/retcon-agent &
sudo --preserve-env=VIRTAX_API,VIRTAX_API_KEY bin/retcon doctor
```

`retcon guard --metrics 127.0.0.1:9469` serves metrics for the dashboard in [deploy/grafana.json](deploy/grafana.json).

## Virtax features used

| Feature | Its job in Retcon |
|---|---|
| Points and forks | The state being repaired, and safe copies to repair it in |
| Pause and resume | Hold memory still during a rewrite |
| Hibernate and wake | Repair sleeping machines, and let others release shared layers |
| Host module | Read memory, and tell which layer holds what |
| Secret stores | Hold the new key for every later start |
| Disks | Copies for repairs, and scratch disks that overwrite free space |
| Networks and egress rules | Keep copies under repair from sending anything |
| Host services | The witness |
| Guest services | Fix files inside machines |
| Hosts and ingress | Wake a repaired machine with a real request |
| Labels, tags and pins | A new point keeps those of the old, and says what it replaced |
| EFI machines | Repaired from the outside, with nothing installed in them |
| Rust SDK | Runs the whole process |

## Tests

Every push to `build` runs each file in [tests/](tests) on a Virtax of its own: a real cluster on a fresh host, not a mock. After a rotation, a second scanner, written separately in Python ([proofs/](proofs)), reads the raw drive and memory and must also find nothing.

There are 18 of them. Besides the features above, they cover a rotation killed midway, an agent that dies, a wrong old key, a second rotation after the first, and a Debian machine booted through UEFI. All 18 passed on the commit merged into `main`.

## Limits

- The old and the new key must have the same length, from 16 to 1024 bytes.
- Retcon finds the key as plain text, hexadecimal and base64, also when split between two pages. It misses a key that was encrypted, compressed or changed in another way.
- If the key was in a **file**, the disk's old blocks still have it after the file is fixed. Virtax never merges disk layers, so those copies go only with the disk. Retcon reports them, and says that the rotation is not done.
- Binary files with the key, such as databases, are reported and left alone.
- Files are not looked at in paused machines and in EFI machines. The report says so.
- One worker at a time. Machines on other workers are listed, not repaired.
- Machines that share memory layers sleep in turn while those are cleaned, so they do not answer for that time. The more machines share them, the longer it takes.
- A wipe writes at most 6 GiB in each of three rounds. On a large pool copies can remain, and Retcon says so.
- A machine without a network device is told by its memory. If two cannot be told apart, Retcon leaves it alone and reports it.
- Drives with wear levelling can keep old data where no software can reach it.
- Someone who copied the key still has it. Revoke it with whoever issued it too.

## Built during the hackathon

Everything here was made for the Virtax Holiday Hackathon. [PLAN.md](PLAN.md) lists the steps.
