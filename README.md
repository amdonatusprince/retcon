# Retcon

**Rotate a leaked secret inside machines that already exist: running, sleeping, or saved in a snapshot.**

Retcon is built on [Virtax](https://github.com/boxd-sh/virtax) for the Virtax Holiday Hackathon.

> **Status: design.** Nothing here is built yet. Steps that still need proof are marked **unproven** and listed under [What we must prove first](#what-we-must-prove-first).

## The problem

A Virtax point is a snapshot of a running machine, memory included. If a program held an API key when the point was taken, the key is in the point and in every machine started from it.

When that key leaks, changing it only helps from now on:

- old points still contain the leaked key;
- machines started from them wake up with a key that no longer works;
- a running program keeps the old environment variable until it restarts.

The usual answer is to delete the snapshots and lose the state they were kept for.

## What Retcon does

```text
retcon rotate STRIPE_KEY
```

1. **Find** every copy of the old key in memory and on disk.
2. **Rewrite** it to the new key.
3. **Prove** the result by scanning again and making a real call with the new key.
4. **Replace** the old state only if the proof passes.

After that, Retcon keeps watching and flags any new point that contains a revoked key.

Retcon uses exact matching and repeatable checks. It does not use AI.

## Architecture

```mermaid
flowchart TB
    user["Operator"] --> cli["retcon CLI"]
    cli --> ctl["Retcon controller"]

    subgraph control["Virtax control plane"]
        api["Control API"]
        secrets["Secret stores"]
        events["Event stream"]
    end

    subgraph worker["Each Virtax worker"]
        agent["Retcon agent (runs as root)"]
        module["Virtax host module: machine memory"]
        witness["Retcon witness (host service)"]
        subgraph quarantine["Quarantine network, no internet access"]
            fork["Fork under repair"]
            guest["Retcon guest service"]
        end
        live["Running and sleeping machines"]
    end

    pool[("Shared storage: points, disks, memory layers")]
    metrics["Metrics and Grafana"]

    ctl -->|"fork, pause, capture, wake"| api
    ctl -->|"store the new key"| secrets
    events -->|"new points"| ctl
    ctl -->|"scan and rewrite jobs"| agent
    agent -->|"read layers"| module
    agent -->|"rewrite while paused"| fork
    agent -->|"rewrite while paused"| live
    fork --- guest
    fork -->|"test call with the new key"| witness
    witness -->|"pass or fail"| ctl
    module <--> pool
    ctl --> metrics
```

| Part | Job |
|---|---|
| **CLI** | Starts a scan or a rotation and shows the report |
| **Controller** | Maps which points, forks and machines are related, runs each repair, and records progress so it can resume |
| **Agent** | Scans and rewrites memory on a worker. It needs root, so it is a separate program, not a Virtax host service |
| **Witness** | A Virtax host service that accepts only the new key. Machines can reach it even with internet access off |
| **Guest service** | Fixes files inside the machine and reports when a copy starts or wakes |

## How a rotation works

```mermaid
flowchart TD
    start["retcon rotate"] --> store["Put the new key in the secret store"]
    store --> map["Map related points, forks and machines"]
    map --> scan["Scan each shared memory layer once, then disks"]
    scan --> kind{"Where is the old key?"}

    kind -->|"Running machine"| r1["Pause"]
    r1 --> r2["Rewrite memory"]
    r2 --> r3["Resume and fix files"]

    kind -->|"Sleeping machine"| h1["Turn internet access off, then wake"]
    h1 --> h2["Pause and rewrite memory"]
    h2 --> h3["Resume, fix files and test"]

    kind -->|"Point"| p1["Fork into quarantine"]
    p1 --> p2["Pause and rewrite memory"]
    p2 --> p3["Resume, fix files and test"]

    r3 --> check{"Old key gone and new key works?"}
    h3 --> check
    p3 --> check

    check -->|"No"| keep["Keep the original and report why"]
    check -->|"Yes, running"| done["Leave it running"]
    check -->|"Yes, sleeping"| sleep["Restore access and hibernate again"]
    check -->|"Yes, point"| capture["Capture a new point and retire the old one"]

    done --> clean["Remove old layers once nothing uses them"]
    sleep --> clean
    capture --> clean
    clean --> report["Final scan and report"]
```

Running and sleeping machines keep their ID and address. Points cannot be edited, so Retcon replaces them with a repaired copy.

## Repairing one point

```mermaid
sequenceDiagram
    actor O as Operator
    participant C as Controller
    participant V as Virtax API
    participant A as Agent
    participant F as Fork
    participant W as Witness

    O->>C: rotate STRIPE_KEY
    C->>V: Start a fork on the quarantine network
    V->>F: Continue from the point's memory
    C->>V: Pause the fork
    C->>A: Rewrite the old key
    A->>F: Replace the bytes in memory
    A->>F: Scan memory again
    C->>V: Resume the fork
    C->>F: Fix files through the guest service
    F->>W: Call with the new key
    W-->>C: Accepted or refused
    alt Every check passes
        C->>V: Capture the repaired point
        C->>V: Retire the old point
        C-->>O: Repaired, with evidence
    else Any check fails
        C->>V: Remove the fork
        C-->>O: Original kept, with the reason
    end
```

## The guard

```mermaid
flowchart LR
    new["A new point is captured"] --> event["Virtax event stream"]
    event --> scan["Scan its new layers"]
    scan --> found{"Revoked key found?"}
    found -->|"No"| ok["Mark as clean"]
    found -->|"Yes"| alert["Flag it and offer a repair"]
```

## Virtax features used

| Feature | Its job in Retcon |
|---|---|
| Secret stores | Hold the new key and update secret files |
| Points and forks | The state being repaired, and safe copies to repair it in |
| Pause and resume | Hold memory still during a rewrite |
| Hibernate and wake | Repair sleeping machines |
| Host module | Read memory and list what each layer holds |
| Disks | Copy a point's disks and fix files in the copy |
| Networks and egress rules | Quarantine repairs |
| Host services | Run the witness |
| Guest services and hooks | Fix files and report when a copy starts or wakes |
| Event stream | Drive the guard |
| Ports and hosts | Wake a repaired machine with a real request |
| Pins | Keep repaired points fast to start |
| Labels and tags | Record what was repaired and what it replaced |
| Live migration | Show that a repair moves with the machine |
| EFI machines | Repair memory with nothing installed inside |
| Monitoring | Report scans, repairs and failures |
| Rust SDK and Control API | Run the whole process |

## What we must prove first

1. **Writing to a paused machine (unproven).** The host module has a write call, but it refuses while the machine's process is attached. We plan to write through that process's memory instead.
2. **Removing old layers (unproven).** A repaired point still sits on its parent's old memory layers, and they hold the leaked key. Virtax can merge layers, but not while another machine uses them. This may need a patch to Virtax.

Until the second is proven, Retcon can claim that a repaired machine uses the new key. It cannot claim that the old key is gone from the cluster.

## Build plan

Everything below is in scope.

1. **Proofs:** the two tests above.
2. **Core:** scanning, quarantine, rewriting, the witness and replacing points.
3. **Full coverage:** running and sleeping machines, the guard, guest hooks, wake on request, pins and labels.
4. **Reach:** live migration, EFI machines and Grafana.
5. **Submission:** a repeatable demo, measurements and a video of three minutes or less.

## Limits

- The old and new keys must be the same length.
- Retcon looks for the plain key and common encodings such as base64. It may miss a key that was hashed, encrypted or compressed.
- Someone who already copied the key still has it. You must also revoke it with the provider.
- Other systems must change too. A database password, for example, must also be changed in the database.
- Deleted data can remain on a physical drive until it is overwritten.
- A copy runs briefly with the old key before it is paused. Quarantine keeps it off the internet and away from other machines.
- A sleeping machine stays on its own network while it is repaired, so machines on that network can still reach it.

## Requirements

- A Linux server with KVM and kernel 6.17 or later
- Virtax, with root access to each worker
- Two workers for the live migration demo

## Built during the hackathon

Everything in this folder was made during the hackathon, which runs from 21 December 2026 to 2 January 2027.
