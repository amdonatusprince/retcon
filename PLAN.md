# Build plan

Each item is one commit. Live migration is left out: it needs two servers with
shared storage, and this project is tested on single-server installs.

## 1. Foundation

- [x] Add this plan
- [x] Set up the Rust workspace: `retcon`, agent, witness and guest service
- [x] Connect to Virtax and map how machines, points and disks are related
- [x] Agent: scan memory, disks and the drive for plain, hex and base64 copies

## 2. Core rotation

- [x] Agent: rewrite the key in a paused machine
- [x] `retcon scan`: show where the key is, and change nothing
- [x] Put the new key in the secret store
- [x] Repair running machines
- [x] Witness: a host service that accepts only the new key
- [x] Repair points in forks with no internet access
- [x] Remove the old key from memory layers
- [x] Wipe the drive once the repaired points are saved

## 3. Full coverage

- [x] Repair sleeping machines
- [x] Guest service: fix files, and say when a copy starts or wakes
- [x] Resume a rotation that was interrupted
- [x] `retcon rotate`: everything in one command, with a report as proof
- [x] `retcon guard`: flag new points that contain a revoked key

## 4. More Virtax features

- [x] Wake a repaired machine with a real request
- [x] Labels for what was repaired, and pins for fast starts
- [x] Metrics and a Grafana dashboard
- [ ] EFI machines, with nothing installed inside

## 5. Hardening

- [ ] Failure tests: wrong key, crash midway, many machines on one point
- [ ] A repeatable demo with measured timings

## 6. Submission

- [ ] README: what works, results and limits
