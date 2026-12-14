# Hardware validation — pre-execution plan (approval gate)

**Status: plan only. Nothing in this document has been executed.** No host was
provisioned, no privileged command was run, no namespace, veth, TAP, loop device
or module was created, no networking was changed, and no package was installed on
any device. Every run below is **NOT RUN** and every environment is
**BLOCKED** until the maintainer authorizes it (§9).

This is the pre-execution half of the maintainer's **"Phase 5 — Hardware
Validation"** brief (2026-12-14), against `main` `933864b`, latest published
release `v0.3.1`.

**Naming.** `docs/design/mvp-scope.md` §"Phase 5 — REST API + metrics" is a
different, already-complete phase ([`mvp-scope.md:113-124`](mvp-scope.md)).
This document uses the brief's own title ("hardware validation") and is not a
reopening of that phase. The brief's environment labels `H1`–`H5` are used
verbatim; note that `H3` already appears in the repository as the decision tag
for the 10-second offload-watcher cadence
([`phase4-f1-contract.md` §8](phase4-f1-contract.md), "(no additional periodic
subprocess (H3))"). In this document `H3` always means the brief's third
environment, the OpenWrt router with offloads.

**Scope.** Validation only. No production-code change, no optimization, no new
feature, no tag, no release, no Phase 6. The gates this phase is meant to close
are those already written down:

| Register entry | Where | Current state |
| --- | --- | --- |
| Dedicated-host performance validation | [`performance-phase3.md:22`](performance-phase3.md) | **deferred — hardware-dependent gate** |
| Physical NIC validation (topology T2) | [`performance-phase3.md:23`](performance-phase3.md) | **deferred — hardware-dependent gate** |
| S2 (6 h) / S3 (24 h) soak | [`phase4-reliability-investigation.md:412-413`](phase4-reliability-investigation.md), [`phase4-soak-v2.md:3`](phase4-soak-v2.md) | **not started** |
| R6 dedicated-host and physical-NIC validation | [`phase4-reliability-investigation.md:399`](phase4-reliability-investigation.md) | deferred, owner: maintainer |
| R3 flow-audit eviction cost "defer to soak (F4)" | [`phase4-reliability-investigation.md:396`](phase4-reliability-investigation.md) | measured; soak must confirm |
| Hardware/paravirt offload bypass observability (backlog #3) | [`docs/release/next-backlog.md:11`](../release/next-backlog.md) | needs a hardware-capable target for positive hits |
| arm64 hardware runtime (issue #7) | [`docs/release/next-backlog.md:12`](../release/next-backlog.md) | aarch64 APK built and verified; armsr runtime only in QEMU |
| R7 ownership in package lifecycle | [`phase4-f1-contract.md` §13.6](phase4-f1-contract.md) | contract approved; "real APK replacement and removal require separate package evidence" |

Out of scope by the brief, and left as they stand: gate 4 of
[`phase4-reliability-investigation.md:411`](phase4-reliability-investigation.md)
(F3's one-line clear-before-publish change, **not applied**), gate 5's S2/S3
second half (this phase's job), and the APK-signing blockers recorded in the
release checklist.

---

## 1. Hardware availability assessment

Probed read-only on this workstation on 2026-12-14. No plan of what *should*
exist: what *does*, with the check that shows it.

### 1.1 What is reachable today

| Environment | What it is | Evidence (observed now) | Usable for |
| --- | --- | --- | --- |
| Workstation `instabox-run-api` | KVM guest (`systemd-detect-virt` → `kvm`), AMD EPYC 4 vCPU / 7.8 GiB, kernel `6.18.60-instabox` | `lscpu`, `free -h` | unit tests, static analysis, nftables-only and netns/veth control runs, plan review |
| — kernel netfilter | `CONFIG_NF_TABLES=y`, `NF_CONNTRACK=y`, `NFT_CT=y`, `NFT_NAT=y`, `VETH=y`, `DUMMY=y`, `BRIDGE=y`, `NET_NS/USER_NS=y` | `/proc/config.gz` | nftables-only path, namespace topologies |
| — kernel gaps | `# CONFIG_NETFILTER_NETLINK_QUEUE is not set`, `NF_FLOW_TABLE` absent, `NFT_FLOW_OFFLOAD` absent, `NET_SCH_NETEM` absent, `NET_ACT_MIRRED` absent | `/proc/config.gz`; `/proc/net/netfilter/` holds only `nf_log` | **the daemon cannot bind a queue here at all** |
| — NICs | `eth0` is `virtio_net`, `operstate up`, `speed` unreadable (`-1`); plus `docker0` and one `vethdcea333` | `ip -br link`, `/sys/class/net/*/device/driver` | nothing that supports a physical-path claim |
| — tools | `nft 1.1.7`, `iperf3 3.18`, `tcpdump`, `qemu-system-x86_64`, `qemu-system-aarch64`, `sudo` (`sudo -n true` exits 0) | `command -v`, `sudo -n true`, `iperf3 -v` | lab/QEMU runs; **`ethtool`, `tc`, `conntrack` missing** |
| — latency measurement | `--trip-times` is **not available** in this `iperf3` build (`iperf3 --trip-times --version` → `unrecognized option`) | `iperf3 --trip-times --version` | RTT must come from a generator that supports it or from the repo probe (§5.2) |
| — storage/CPU headroom | `/` 16 GiB with 4.3 GiB free; `/tmp` tmpfs 2.0 GiB **80 % used**; `/dev/shm` 3.9 GiB free; loadavg near-idle, memory pressure `some avg300=0.01` | `df -h`, `/proc/pressure/memory` | not a dedicated host; see §2 |
| GitHub-hosted runner (`ubuntu-24.04`) | shared cloud VM, 4 vCPU, ~16 GiB, root, kernel `7.0.0-1020-azure`, `CONFIG_NETFILTER_NETLINK_QUEUE=y` | recorded in `evidence/perf-phase4/soak/runner-49066002694-60/manifest.txt`; privileged CI jobs green | **runner-grade** functional evidence only (design §6) |
| In-repo QEMU lab (T3) | OpenWrt 25.12.6 x86/64 (kernel 6.12.112) and armsr/armv8 under QEMU **TCG** | `docs/openwrt.md:11-16`; `scripts/lab.sh`, `scripts/openwrt-lab{,-v6}.sh` | correctness and saturation *shape*; **no offload bypass, no hardware claim** |

The workstation's kernel gap is not new: it is the recorded blocker in
[`performance-phase3-layer-d.md:162-175`](performance-phase3-layer-d.md)
("`# CONFIG_NETFILTER_NETLINK_QUEUE is not set`, no module, not loadable") and
the reason Layer D is NOT RUN locally. It is re-confirmed here, unchanged.

### 1.2 Brief environments: availability verdict

| Env | Requirement | Verdict | Why |
| --- | --- | --- | --- |
| H1 | Dedicated Linux host with NFQUEUE support | **NOT AVAILABLE** | The only NFQUEUE-capable environments reachable are a *shared, virtualised* CI runner (no dedicated-host claim permitted, and 180 min job caps) and QEMU TCG. The workstation has no NFQUEUE. |
| H2 | Physical NIC forwarding topology | **NOT AVAILABLE** | No physical NIC exists in any reachable environment (`eth0` is virtio with unreadable speed). Every executed Layer-D run to date is T1 (namespaces + veth). |
| H3 | OpenWrt router with software and hardware flow offloading | **NOT AVAILABLE** | No physical device. QEMU TCG offloads 0 packets, so a bypass is unobservable (`docs/design/offload-disable.md:137-142`). |
| H4 | ARM64 runtime validation | **NOT AVAILABLE** | No aarch64 hardware. What exists is cross-compilation, `qemu-aarch64-static` smoke, and an armsr/armv8 QEMU TCG lab (`docs/openwrt.md:13-16`) — emulation, explicitly not a hardware claim. |
| H5 | Extended S2/S3 soak | **NOT AVAILABLE** | Requires a host whose kernel provides `nfnetlink_queue` and 30 h of idleness. The workstation cannot bind a queue; the hosted workflow is capped at 130 min. |

No hardware is assumed anywhere below: §2 states what would have to be
provisioned, and §9 asks for a decision. Provisioning any of it is an
infrastructure change under `AGENTS.md` §"Authorization required" and is not
performed here.

### 1.3 What this phase can still finish without new hardware

- Re-reduction of every existing raw record (`scripts/bench-layer-d-reduce.py`,
  `scripts/soak-layer4-summarize.py`) — no privileged action.
- The non-root gates: `make check`, `go test ./...`, the `tests/package/`
  contracts, `tests/ci/*` fixtures, `gofmt`/`vet`, ARM64 cross-build and
  qemu-user smoke.
- The unprivileged halves of the e2e preflight (`E2E_PREFLIGHT_ONLY=1`,
  `--list-requirements`), which is how this plan's §4 command list was validated
  as *preflight-only* rather than as a run.
- The QEMU labs (T3) for correctness shape — privileged, therefore in §9's
  approval list; they close no hardware gate.

---

## 2. Hardware requirements matrix

Four environments cover all five brief items. "Mandatory" means a gate in §7
cannot pass without it.

| # | Environment | Covers | Mandatory? |
| --- | --- | --- | --- |
| E1 | Dedicated x86_64 Linux host, NFQUEUE, ≥ 2 NICs, idle | H1 + H5 (+ H2 if it has two NICs) | **mandatory** |
| E2 | Second host (or a third NIC + wire) for the T2 path | H2 | **mandatory** for headroom/NIC claims (may be E1 itself) |
| E3 | OpenWrt router with software + hardware flow offloading | H3 | **mandatory** |
| E4 | aarch64 OpenWrt device (or aarch64 Linux host) | H4 | **mandatory** |

Optional, and what each buys:

| Optional | Buys | Consequence of omitting |
| --- | --- | --- |
| Separate load-generator host (E5) | Break the ~206 Mbit/s (native) / ~174 Mbit/s (nft) 64-byte ceiling of the in-host iperf3 pair ([`performance-phase3-layer-d-results.md:50-53`](performance-phase3-layer-d-results.md)); independent generator CPU | the kernel-only paths stay bound by the generator; the report must say so |
| 10 GbE NICs | a link fast enough not to be the limiter | 1 GbE is enough to close the gates; the knee will sit at the wire rate |
| `perf` with `kernel.perf_event_paranoid ≤ 1` | separates netlink-receive cost from verdict-engine cost in the ≈8.7–9.3 µs/pkt figure | that attribution stays "coarse, unprofiled" (results §7.2) |
| Second identical E1 host | a BOM/AB repeat on the same revision (noise floor) | noise floor must be measured as a second pass on E1 |

### 2.1 E1 — dedicated host (H1, H5, and H2's forwarder)

| Attribute | Requirement | Why |
| --- | --- | --- |
| CPU | x86_64, ≥ 4 vCPU, ≥ 2.5 GHz; record the model | design §1 "≥ 4 vCPU … dedicated (idle)": generator + forwarder + receiver plus RSS/profiles need headroom |
| RAM | ≥ 8 GiB, ECC not required | design §1 |
| Kernel | stock distribution kernel (Debian 13 / Ubuntu 24.04) with `CONFIG_NETFILTER_NETLINK_QUEUE` (module or built-in), `nf_tables`, `nf_conntrack`, `nf_defrag_ipv4`; record `uname -r` and the config | design §1; the queue is the whole point |
| nftables | ≥ 1.0.6 (`nft` from the distro), record `nft --version` | ruleset + topology |
| NICs | ≥ 2 physical NICs of the same model, mainline in-tree driver; for T2 the forwarder needs one NIC toward the generator and one toward the receiver | design §2 T2 |
| Link speed | ≥ 1 GbE, record the negotiated rate per port | the knee cannot exceed the wire |
| Offload | nftables flow offload **off**, or recorded per point (`goshisen_flow_offload_state`) | an offloaded flow is a bypass, not a queue measurement (design §4) |
| Privileges | root or `CAP_NET_ADMIN` (hook, queue bind, namespaces); passwordless `sudo` for the harness | design §1 |
| Storage | ≥ 20 GiB free for builds, evidence and images; separate volume for raw trees preferred | 4.5 MiB of Layer-D evidence per matrix run currently; images/SDK dominate |
| Duration | ~12 h for T1 acceptance + ~9 h for T2 + 30 h soak (§6) | — |
| Isolation | see §3; the host must not carry production or shared traffic, and the soak host must be idle for the whole run | RSS drift attribution requires an idle host |
| Tools | `nft`, `ip`, `iperf3` 3.1x **built with `--trip-times`**, verified at preflight with `iperf3 --help \| grep -- --trip-times` (the runner-grade run recorded only histogram bucket edges because the harness never used the option; this workstation's 3.18 rejects it outright), plus `taskset`, `python3`, `go` 1.27.5, `sha256sum` | design §1, §3; the RTT row of §5.2 |

### 2.2 E2 — T2 path (H2)

| Attribute | Requirement |
| --- | --- |
| Hosts | 2 hosts (generator, receiver) or 2 VMs **on separate physical NICs**, plus the forwarder (E1) between them |
| NICs | 3 total, or 2 on the forwarder and one on each peer |
| Wiring | point-to-point cables or an isolated switch/VLAN with no other participants |
| Link speed | ≥ 1 GbE; the receiver must sustain line rate at the largest packet size |
| Consequence | the wire and NIC cost enters the numbers; T2 is the topology for headroom claims, T1 for attribution (design §2) |

### 2.3 E3 — OpenWrt router with offloads (H3)

| Attribute | Requirement | Why |
| --- | --- | --- |
| Device | OpenWrt 22.03+ (validated family: 25.12.6) with `firewall4`/`fw4` and npm `nft` ≥ 1.0.6; record `ubus call system board`, `uname -r`, `nft --version` | the daemon's `offload_policy=enforce` path deletes flow rules and flowtables across tables including `inet fw4`, excluding a conflicting target |
| Offload engine | **software** flow offloading for the SW case; a SoC/NIC with vendor flow offloading (e.g. MediaTek PPE on filogic, or the equivalent on this target) for the HW case | a device whose driver offloads nothing cannot produce a positive-hit bypass; absence of a flowtable is explicitly **not** evidence that hardware offload is off |
| Ports | ≥ 3: LAN (generator), WAN (receiver), and a management port reachable while enforcement is active | console during reload/drift tests |
| Privileges | root on the device; serial console (preferred) or SSH on the management port | QEMU console driving is done by `scripts/openwrt-console.py`; on hardware use the same discipline |
| Package | an APK built for the device's target/arch from the candidate commit; `packaging/apk-build/sdk-x86_64.config` is x86_64-only and `openwrt/Makefile` defaults `PKG_GOARCH ?= amd64` | installing the x86_64 APK on a router is not possible; a target-specific SDK config is a prerequisite for H3 |
| Storage | ≥ 8 MiB free flash for the package + policy/config, ≥ 32 MiB for logs/diagnostics | the package is small; the policy store writes one immutable file per published version |
| Duration | ~3–4 h for the offload and lifecycle matrix | §6 |
| Isolation | lab device or a device rebuilt for the test; never a router carrying production traffic | see §3 |

### 2.4 E4 — ARM64 runtime (H4)

Two distinct claims; state which one a run supports.

| Claim | Requirement |
| --- | --- |
| Static aarch64 userspace binary executes on real aarch64 hardware | an aarch64 Linux host (or an aarch64 OpenWrt device with the static binary staged); `goshisen-linux-arm64` from `make package ARCH=all` |
| Full OpenWrt package lifecycle on aarch64 | an aarch64 OpenWrt device **plus** an armsr/armv8 (or the device's own target) SDK config and APK built from the candidate commit. The armsr/armv8 APK was built and APK-verified in the v0.2.2 era and a live armsr QEMU lab was run (`docs/openwrt.md:13-24`); no artifact exists for `v0.3.1`, and none of it is hardware |
| Firmware/SoC note | record the device model, SoC, RAM, flash, and whether the vendor offload engine is active | H3 and H4 can share one device **only** if it is aarch64 OpenWrt with offload support |

**Do not claim** that any pre-R7 binary provides the R7 ownership guarantees
(brief §8; [`phase4-f1-contract.md` §13.5](phase4-f1-contract.md)): a downgrade
target is documented as having no ownership guarantee, and the migration path
must be exercised as such.

### 2.5 Which gates can share one environment

| Gate group | Shares | Rationale |
| --- | --- | --- |
| Layer D T1 matrix + overload validation | E1 | both are T1 and root-only; the overload phases are part of the same harness (`--points exhaust`) |
| T1 + T2 Layer D | E1 + E2 | T2 adds a NIC on the same forwarder; run T1 first (attribution), then T2 (headroom) |
| S2/S3 soak | E1, after the Layer-D runs | the host must be idle; the soak needs a queue-capable kernel, not a NIC |
| H3 offload + H4 aarch64 lifecycle | E3 = E4 when the router is aarch64 OpenWrt with offloads | the package-lifecycle gates are the same script family; the aarch64-ness is a property of the device |
| H4 static-binary execution | E4 | separate from the APK lifecycle claim |

Minimum viable set: **2 environments** — E1 (x86_64, two NICs, idle) and E3 = E4
(an aarch64 OpenWrt router with hardware flow offloading and enough flash). A
third environment is needed only if H4 must be shown on general-purpose aarch64
Linux rather than the router.

---

## 3. Proposed isolated network topology

Two physical topologies plus the namespace lab. Nothing here is built yet.

### 3.1 E1/E2 — physical forwarder (T2)

```
              management network (out of band, separate switch/VLAN)
                     |                    |                    |
   +-----------+   +----------------+   +-----------+
   | generator |   | E1 forwarder   |   | receiver  |
   | host      |   | (DUT)          |   | host      |
   +-----------+   +----------------+   +-----------+
     eth1 ---------- eth1 (in)  eth2 (out) ------ eth1
              point-to-point / isolated switch, no other hosts
     IPv4 10.99.0.1/24                     10.99.1.1/24
     IPv6 fd42:99:a::1/64                  fd42:99:b::1/64
```

- The forwarder runs the daemon with the hook in `table inet goshisen` only; the
  host firewall is never listed, flushed or edited
  (`docs/developer-guide.md:57`).
- T1 variant (attribution, no NIC): the same harness builds three namespaces
  (`gsh_gen`, `gsh_fw`, `gsh_sink`) and two veth pairs, exactly as
  `scripts/lab.sh` and `scripts/bench-layer-d.sh` already do. T1 and T2 must
  produce the same manifest fields, so the two are comparable.
- The management network exists because the DUT must stay reachable while
  enforcement is active and while the queue is saturated.

### 3.2 E3/E4 — router in the path (H3)

```
   generator (LAN side)        OpenWrt router (DUT)          receiver (WAN side)
   +-------------+  lan0 ---- lan (br-lan)  wan ---- wan0  +-------------+
   | E5 or E1 as |             queue 100/101 (fw4 forward)  | E2 receiver |
   | generator   |             offload: off->sw->hw         |             |
   +-------------+                                          +-------------+
        IPv4 10.99.0.1/24 / IPv6 fd42:99:a::1/64    10.99.1.1/24 / fd42:99:b::1/64
                        management port: serial console (preferred) or SSH
```

- The daemon's OpenWrt integration is post-`fw4` on the forward path; hook
  operations leave `inet fw4` alone, and only `offload_policy=enforce` removes
  flow rules and flowtables there (`docs/openwrt.md:1-6`).
- Ports come from the package's configuration; the QEMU labs use queues 100/101
  (`scripts/openwrt-e2e.sh` asserts `queue (to|num) 10[01]`), so hardware runs
  use the same numbers to keep the evidence comparable.
- The offload matrix runs **disabled → software → hardware → back**, plus a
  `fw4` reload and an induced hook disappearance, with the flowtable hit
  counters read at every step.

### 3.3 Isolation rules (both topologies)

1. Dedicated point-to-point links or an isolated VLAN/switch; no other
   participants, no lab DHCP/DNS server, no route to the production network.
2. Management access out of band; the DUT's own default route must not transit
   the measured path.
3. The measured interfaces carry test traffic only; no SSH/console traffic on
   them during a measurement point.
4. `Kernel rejection rolls back the batch` applies to the daemon's own writes;
   an operator-induced failure (pulling a cable, `fw4 reload`) is a deliberate
   input, timestamped in the run log.
5. All hosts record `ip -br addr`, `ip route`, `nft list ruleset` (read-only)
   before and after, and the diff is part of the evidence.
6. IPv4 and IPv6 are both measured; the lab's `gsh_`-prefixed names
   (`scripts/lab.sh`) are the namespace convention; no global object is renamed.

---

## 4. Preflight commands

Codes: **[R]** read-only, safe; **[A]** needs maintainer authorization
(privileged, namespace/TAP/loopback, module load, or network change).

### 4.1 Any host, before anything else — [R]

```bash
uname -r; nproc; free -h; df -h / /tmp /dev/shm; uptime
ip -br link; ip -br addr
ls /proc/net/netfilter/            # nfnetlink_queue present?
zcat /proc/config.gz 2>/dev/null | grep -E 'CONFIG_(NETFILTER_NETLINK_QUEUE|NF_TABLES|NF_CONNTRACK|NF_FLOW_TABLE|NFT_FLOW_OFFLOAD|NET_SCH_NETEM)'   # if /proc/config.gz exists
nft --version; iperf3 -v; go version; sha256sum --version | head -1
iperf3 --help | grep -- --trip-times || echo "no --trip-times: RTT must come from the probe (plan §5.2)"
for n in $(ls /sys/class/net | grep -v ^lo); do echo "-- $n"; cat /sys/class/net/$n/operstate; readlink -f /sys/class/net/$n/device/driver; cat /sys/class/net/$n/speed 2>/dev/null; done
bash scripts/e2e-env-manifest.sh --json
bash scripts/e2e-runner.sh --list-requirements
```

### 4.2 The decision command for E1 — [R] human/JSON, [A] authoritative

```bash
bash scripts/bench-layer-d-preflight.sh            # exit 0 = PASS (human readable)
bash scripts/bench-layer-d-preflight.sh --json     # machine readable
sudo bash scripts/bench-layer-d-preflight.sh       # authoritative: installs a throwaway netns rule  [A]
```

The functional check is the decision: it creates a throwaway namespace, installs
one `queue to 0` rule, and deletes it
([`performance-phase3-layer-d.md:31-39`](performance-phase3-layer-d.md)). Tools
and modules alone do not qualify a host — that is exactly how the workstation
fails it (`evidence/perf-phase3/layer-d/preflight-this-host.txt`).

### 4.3 e2e environment classification — [R] preflight-only, [A] real run

```bash
E2E_PREFLIGHT_ONLY=1 E2E_ARTIFACT_DIR=/tmp/e2e-preflight bash scripts/e2e-runner.sh --artifacts /tmp/e2e-preflight
#   READY: privileged e2e preflight passed   |   BLOCKED / MISSING_DEPENDENCY / CONFIG_ERROR / RESOURCE
```

Unprivileged sandboxes must report `BLOCKED` (exit 3), never a silent pass or a
fake skip (`docs/design/e2e-reproducibility.md:52-59`).

### 4.4 E2 (T2) — [R] inventory, [A] wiring

```bash
ethtool -i eth1; ethtool -k eth1 | grep -E 'hw-tc-offload|rx-vlan-offload'; ethtool -S eth1 | head -20; ethtool -T eth1
cat /sys/class/net/eth1/speed; ethtool --show-eee eth1
sudo ethtool -K eth1 gro off gso off tso off    # [A] only if the matrix declares "offloads off"
```

Record the negotiated speed, driver, firmware and offload state per port; a NIC
whose counters show offloads must be reported as part of the path cost.

### 4.5 E3 (H3) — [R] on the device

```bash
ubus call system board; uname -r; nft --version; apk --version
nft list tables; nft list ruleset | head -50
uci show firewall | grep -i offload; cat /etc/config/goshisen
ls -l /var/run/goshisen/ 2>/dev/null; pgrep -a goshisen
free; df -h /overlay /tmp; cat /proc/loadavg
/usr/bin/goshisen offload status        # reports disabled|enabled|failed|unknown
```

And on the workstation, before any image work (no root, no network — safe):

```bash
bash scripts/openwrt-image-prep.sh --print-config      # [R] pins image + kmods
```

### 4.6 Candidate identity, before any measurement — [R]

```bash
git rev-parse HEAD; git status --porcelain
go build -trimpath -o /tmp/goshisen-candidate ./cmd/goshisen
sha256sum /tmp/goshisen-candidate; go version -m /tmp/goshisen-candidate | head -3
```

Every evidence directory must start with this identity block. A run whose binary
hash does not appear in its manifest is discarded, not reinterpreted.

---

## 5. Experimental methodology

Reuse the existing harnesses. No new harness is proposed except the T2 mode in
§5.7, which is a tooling gap, not an optimization.

### 5.1 Layer D matrix (E1: T1 then T2)

Harness `scripts/bench-layer-d.sh`, reducer `scripts/bench-layer-d-reduce.py`.

```bash
sudo -E bash scripts/bench-layer-d.sh --path main --bin /tmp/goshisen-main \
  --out evidence/perf-phase3/layer-d/dedicated-main --reps 5 --points core,qlen,sat,ctl   [A]
sudo -E bash scripts/bench-layer-d.sh --path native --out evidence/perf-phase3/layer-d/dedicated-native --reps 5 --points core,qlen,sat,ctl  [A]
# nft (equivalent ruleset), v031 (worktree of tag v0.3.1), main (candidate)
python3 scripts/bench-layer-d-reduce.py evidence/perf-phase3/layer-d/dedicated-main
```

| Axis | Values (from design §4, unchanged) |
| --- | --- |
| Path | `native` · `nft` (equivalent ruleset) · `v031` · `main` |
| Family/protocol | IPv4 + IPv6 × TCP + UDP |
| Packet size | 64 B, 512 B, 1514 B (TCP) and the UDP `-l` equivalents |
| Offered load | pre-declared ladder 10/25/50/100 % of the measured knee, then refinement to bracket the knee within ±10 %, then 150 % and 200 % for saturation |
| Queue length | `queue_maxlen` 256 / 1024 / 4096 |
| Repetitions | **≥ 5** per point (brief), same binary, interleaved where two revisions are compared |
| Duration per point | ~30 min budget for a saturation point (design §3) |

Mandatory per-point controls, unchanged from
[`performance-phase3-layer-d.md:117-132`](performance-phase3-layer-d.md):
positive control (an allowed flow completes), negative control (a denied flow
never establishes **and** the daemon's counters attribute it — a timeout alone is
not enforcement), attribution (kernel `queue_dropped`/`queue_user_dropped` must
explain every datagram the generator sent that never arrived, else the loss is
outside the firewall and is reported as such), fail-closed under saturation
(checked on `goshisen_packets_dropped_total`/`VerdictsSent` deltas, not on
connection outcomes), and the offload state recorded per point.

### 5.2 Measurements to record (the brief's list, mapped to what exists)

| Brief item | Where it comes from |
| --- | --- |
| Received throughput and PPS | iperf3 JSON (`received`, never `sent`), `goshisen_packets_total{action="accept",protocol}` delta / window |
| RTT and latency percentiles | three sources, in order of preference: (a) `iperf3 --trip-times` when the generator supports it (preflight-verified); (b) otherwise the repo's own probe (`tests/integration/probe`) driving timestamped request/response on the same path inside the same point, which yields real trip times without the generator; (c) the minimum acceptable fallback — the daemon's verdict-latency histogram, reported explicitly as **bucket upper bounds, never as percentiles**, which is the limitation the runner-grade run carried and which must not be carried into the acceptance run when (a) or (b) is available |
| CPU utilization and CPU cost per packet | sampler window CPU jiffies → `cpu_us_per_accepted_packet`; align with `taskset` pinning |
| RSS, heap, allocations | `/proc/<pid>/status` VmRSS + the `goshisen_runtime_*` gauges; `heap_alloc_bytes`/`heap_inuse_bytes`/`heap_sys_bytes`; Go pprof `-alloc_space` for the per-allocation view (pprof is available even where `perf` is not) |
| Queue occupancy | `/proc/net/netfilter/nfnetlink_queue` field 3, summed over the bound queues |
| Kernel queue drops | field 6 (`queue_dropped`), summed |
| Netlink delivery drops | field 7 (`queue_user_dropped`) plus `goshisen_queue_overflow_total{cause="user_drop"}` |
| Backend errors | `goshisen_backend_errors_total{kind=receive|send|parse|panic}` — **not consumed by any Layer-D harness or reducer today**; the acceptance run must record the full per-kind series (`/metrics` scrape) as evidence, and the reducer's gap is a stated limitation |

Attribution rule and equivalence rule are unchanged: kernel drops must explain
the generator's loss; a revision comparison is `equivalent` only when the whole
95 % bootstrap CI lies inside the pre-declared ±3 % margin
(`scripts/bench-phase3-compare.py --ci --margin-pct 3`).

### 5.3 Evidence required per result

The brief's §9 list, made concrete. Every run directory must contain:

| Required | Where it comes from |
| --- | --- |
| Exact source commit and binary hash | `git rev-parse HEAD`, `git status --porcelain`, `sha256sum` of the binary and `go version -m` build info, recorded before the run (§4.6) |
| Environment manifest | the harness's `manifest.txt` (Layer D, soak) or `scripts/e2e-env-manifest.sh --json`: OS/kernel/arch, CPU model and count, RAM, tool versions, NFQUEUE support, sudo, per-interface driver and speed, offload state, image/kmod pins |
| Raw measurement data | Layer D `points.tsv` + `raw/<point>/repN/`; soak `timeseries.jsonl`/`windows.jsonl`; overload per-phase `phase.kv`, `q.before`/`q.after`, ruleset dumps |
| Workload and control logs | `controls.jsonl`, `workload.jsonl`, `iperf-server-f{4,6}.log.gz`, `daemon.log.gz`, the load-generator JSON |
| Reproduction commands | the exact harness invocation with `--out`/`--label`, the revision, the binary and its hash, written into the run's manifest and README |
| Statistical uncertainty | ≥ 5 repetitions per point with medians and dispersion; the 95 % bootstrap CI and the ±3 % equivalence call for revision comparisons; the same-revision noise floor |
| Acceptance-gate mapping | the §7 row each result satisfies, with PASS/FAIL/NOT RUN/BLOCKED and the reason for any BLOCKED |
| Remaining limitations | generator ceiling, link rate, unprofiled costs, unsampled series recorded as `-1`, TCG or shared-host provenance, and anything the run could not separate |

### 5.4 Offload validation (E3)

Sequence, each step with counters and a live packet control:

1. **Offloading disabled** — baseline: deny probe drops, allow probe passes,
   queue counters advance in lockstep (`nft` rule counter, kernel queue seq,
   daemon `VerdictsSent`).
2. **Software flow offloading enabled** — observe the daemon's state transition
   (`firewall.@defaults[0].flow_offloading=1`), then read `offload status` and
   `goshisen_flow_offload_state`. Established flows can bypass the queue; the
   contract is that the daemon must *say* which state it is in, not that it
   silently continues.
3. **Hardware flow offloading enabled** — only meaningful on a device whose
   driver offloads packets; the claim requires **positive hit counters**
   (flowtable `packets`/`bytes`). Zero hits on a hardware-capable platform is
   recorded as `unknown`, never as "disabled" (`docs/design/offload-observability.md:64-75`).
4. **Runtime transitions** — toggle offloading while traffic flows; record
   detection latency (10 s watcher cadence is a design parameter, **not** an
   upper bound on bypass) and recovery latency = detection + ownership re-check
   + install + verification read, unbounded while reconciliation keeps failing.
5. **`fw4` reload** — `fw4 reload` under traffic; the hook must be re-established
   or the run must show the fail-closed state.
6. **Hook disappearance** — remove the marked chain/rule by hand (or via `fw4`
   reload), then let the reconciler restore it; this is the F1 drift path, with
   the R7 ownership rules in force.

Distinguish at every step, as the brief requires: **detection** (log/gauge),
**readiness degradation** (`/readyz` 503), **actual packet blocking** (probe
outcome + attributable counters), **enforcement restoration** (probe + counters
back in lockstep), **unauthorized forwarding windows** (traffic that crossed
while the hook was absent — measured, not assumed).

Ownership rules are not to be relaxed for the test: the table is reserved for one
administrative writer per namespace, empty/mixed/unmarked/unsupported content
withholds authorization, and a verified replacement goes through
`delete table inet handle H` + exclusive recreate in one atomic
`nft -f /dev/stdin` batch
([`architecture.md` §2.2](architecture.md),
[`phase4-f1-contract.md` §13](phase4-f1-contract.md)).

### 5.5 Extended soak (E1, after the Layer-D runs)

```bash
# smoke first, against the exact candidate binary
sudo -E bash scripts/soak-layer4.sh --duration-minutes 15 --out /tmp/s0 --label "S0 smoke <sha8>" --bin /tmp/goshisen-candidate  [A]
python3 scripts/soak-layer4-summarize.py /tmp/s0
# only if the smoke passes its gates
sudo -E bash scripts/soak-layer4.sh --duration-minutes 360  --out /tmp/s2 --label "S2 dedicated <host>" --idle-tail-minutes 15 --bin /tmp/goshisen-candidate  [A]
sudo -E bash scripts/soak-layer4.sh --duration-minutes 1440 --out /tmp/s3 --label "S3 dedicated <host>" --idle-tail-minutes 15 --bin /tmp/goshisen-candidate  [A]
python3 scripts/soak-layer4-summarize.py /tmp/s2 ; python3 scripts/soak-layer4-summarize.py /tmp/s3
```

- S2 runs **only** after the S0 smoke passes; S3 **only** after S2 passes §7.
- The load profile is the harness's own round-robin: stable 15 s, saturated 15 s,
  churn 12 s, API + SIGHUP reload, 2 s pause — IPv4/IPv6 × TCP/UDP, so the
  brief's "stable and high-cardinality flows", "policy reloads" and
  "alternating normal and saturated load" are the profile that already exists.
- **Idle tail ≥ 15 min**, not the 5-minute default: at the observed ≈1 MiB/h the
  drift buys only ≈85 KiB in 5 minutes — below the sample noise — while 15 min
  gives ≈250 KiB and a clean slope estimate. The tail is the leak-vs-watermark
  discriminator (`docs/design/phase4-soak-v2.md:30-34`).
- Runtime series require a build with the merged `feat(metrics)` gauges; if a
  sample records `-1`, the run may not conclude anything about goroutines, heap
  or GC (the v2 design says so explicitly).
- Completeness gates stay as the harness defines them: ≥ 90 % of the expected
  sample count, every phase seen, no empty window, ≤ 1 daemon start
  (`scripts/soak-layer4.sh:625-629`).
- The RSS finding must be *investigated*, not presumed a leak: the run reports
  the tail behaviour and, if the tail is flat, classifies the drift as a heap
  watermark with the evidence, not as a leak.

### 5.6 ARM64 and OpenWrt lifecycle (E3/E4)

Reuse, in this order, and adapt only the target (a device, not QEMU):

| Step | Harness | Note |
| --- | --- | --- |
| image/package preparation | `scripts/openwrt-image-prep.sh --print-config`; APK build from the candidate commit | x86_64 SDK config exists; an aarch64 target config does not |
| install | `apk add` on the device (or the staged binary for the static claim) | production path is `apk`; never `--allow-untrusted` on a production path |
| enforcement | `bash scripts/openwrt-e2e.sh` (v4) and `openwrt-e2e-v6.sh` (v6, queues 101/100) | DROP blocks / ACCEPT passes with counters in lockstep |
| boot guard + atomic handoff | the S12 ordering test in the package contract tests + a device reboot | marked `goshisen:boot-v1` guard |
| restart / device reboot / kill -9 | lifecycle steps + `procd` respawn | queues rebound, fail-closed while down |
| upgrade | `bash scripts/openwrt-upgrade-e2e.sh --old-apk F --new-apk F --anchor F` | the running daemon must be replaced with no manual restart; pid/exe sha256 == new payload; queues stay bound; continuous deny probes never pass |
| rollback / downgrade | the downgrade-cleanup contract + device run | the older binary has **no** R7 ownership guarantee — state it in the verdict |
| ownership conflict | `nft` on the device: create an unmarked `inet goshisen`, start the daemon, expect refusal | refusal must not be reported as fail-closed forwarding |
| uninstall | `apk del` then inspect the table | `apk del` returned 0 while `pre-deinstall` returned 1 in the R7 package test; the operator must inspect the table afterwards |
| cleanup | `scripts/lab.sh down`, device config restore | §8 |

### 5.7 The one tooling gap: a T2 mode

`scripts/bench-layer-d.sh` builds topology T1 unconditionally (three namespaces,
two veth pairs). T2 needs the same measurement loop over two physical interfaces
of the forwarder. Two options, both requiring approval:

| Option | Work | Consequence |
| --- | --- | --- |
| A. Add `--topology t2 --if-in IFACE --if-out IFACE` to `bench-layer-d.sh` (skip namespace creation, use existing interfaces, keep sampler/controls/reduction identical) | ~1 day, `scripts/` only, no production code | comparable evidence, one harness |
| B. Run the daemon by hand on the physical host and script the matrix outside the harness | no repo change | not comparable to T1 evidence, no controls enforced by the harness |

Recommendation: A, in its own PR before the T2 runs, so the T2 evidence is
produced by the same reducer and carries the same controls. This is a **tooling
change inside `scripts/`** and is in the approval list (§9).

---

## 6. Estimated duration and resources

| Gate | Environment | Harness | Estimates |
| --- | --- | --- | --- |
| Preflight + identity | E1 | §4.1–4.3 | minutes |
| Layer D T1 acceptance, per path | E1 | `bench-layer-d.sh --points core,qlen,sat,ctl` | 2–3 h (the CI job for one path has a 180 min cap) |
| Layer D T1, four paths | E1 | ×4 | 8–12 h serial; 3–4 h if four worktrees on distinct cores are run in sequence-free order |
| Overload validation | E1 | `--points exhaust` | ≈25 min (CI uses `timeout 1500`) |
| T2 matrix | E1 + E2 | same harness, T2 mode | 6–9 h (4 paths, fewer points) |
| S0 smoke | E1 | `soak-layer4.sh --duration-minutes 15` | 15 min + reduction |
| S2 | E1 (idle) | `--duration-minutes 360 --idle-tail-minutes 15` | 6 h 15 min |
| S3 | E1 (idle) | `--duration-minutes 1440 --idle-tail-minutes 15` | 24 h 15 min |
| H3 offload matrix | E3 | device scripts + offload observe | 3–4 h |
| H4 lifecycle | E4 | e2e/upgrade/downgrade scripts | 3–4 h + APK build (758 s measured per build) + SDK provisioning |
| Re-reduction, manifests, write-up | any | reducers + docs | 4–6 h |

Machine time ≈ **50–60 h** across 2–3 environments; wall clock ≈ **1 week** at
one gate per working block, dominated by the 30 h of soak and the 12 h T1 run.

Storage: current evidence is small (`evidence/perf-phase3/layer-d` 4.5 MiB,
`evidence/perf-phase4/soak` 1.5 MiB). Budget **≥ 20 GiB free** per environment
for a Go toolchain, the OpenWrt SDK/image (≈1 GiB), an APK build workdir, the
binary set, and raw per-point trees. The soak series are cheap: the 60-minute
run's `timeseries.jsonl` is 108 KB (300 B per 10 s sample), so a 24 h run adds
≈2.6 MB plus logs. The workstation as it stands (4.3 GiB free on `/`, `/tmp`
80 % full) cannot host an SDK build or the soak raw trees.

Human resources: maintainer decisions at §9's gates; attendance at soak
start/stop and at each device step that can leave the router without a hook.

---

## 7. Acceptance criteria

Verdicts use **PASS / FAIL / NOT RUN / BLOCKED** exactly as written; a gate whose
environment is absent is **BLOCKED**, never PASS (brief §9). Thresholds in §7.3
are **pre-declared here, before execution** — that is the brief's requirement,
and they are proposals for approval, not results.

### 7.1 Gate → criterion

| Gate | PASS requires | FAIL if | BLOCKED if |
| --- | --- | --- | --- |
| D1 Layer D T1 matrix (E1) | ≥ 5 reps per point; every control green; attribution closes; no number cited outside §6 of the design | any point loses packets the counters do not explain, a negative control establishes, or a point's manifest lacks the binary hash | no queue-capable dedicated host |
| D2 Layer-D overload/recovery (E1) | all four causes produce their signal (`queue_dropped > 0` with a stopped listener; a fresh process recovers); both recoveries read back to the pre-fault state | a phase produces no signal, or a recovery is claimed without a post-recovery measurement | as D1 |
| D3 T2 physical NIC (E2) | the same matrix on the NIC path, with the wire/NIC cost attributed (driver counters) and RTT percentiles from one of the §5.2 sources (never bucket edges presented as percentiles) | a claim of headroom derived from T1, or a NIC whose rate bounds the point without being reported | no second host/NIC |
| D4 v0.3.1 vs candidate | `equivalent` only when the whole 95 % CI is inside ±3 %; otherwise the delta is reported with its CI | an equivalence call from a CI that crosses ±3 % | no dedicated host |
| S0/S2/S3 soak (E1) | completeness gates pass; all §7.3 thresholds hold; the RSS series is either flat in the tail (watermark, PASS) or explained (leak, FAIL with the slope) | any §7.3 threshold is violated, or the run is claimed complete with < 90 % of samples | host not queue-capable, or not idle |
| R3 confirmation | the 4096-entry audit bound holds under churn for the full S2/S3 duration, with the measured per-entry cost unchanged | the table exceeds the bound, or eviction cost grows monotonically | as soak |
| H3 offload states | each of disabled/enabled/failed/unknown is *observed* and attributable, with a live packet control at each step; a hardware bypass claim carries positive flowtable hits | a state is inferred from the absence of a flowtable, or enforcement continues silently in a bypass-possible state | no offload-capable device |
| H3 drift/reconcile | hook removal is detected and repaired with the timestamps recorded; the unauthorized-forwarding window is measured, not assumed | the window is reported as zero without a traffic measurement | as above |
| H4 aarch64 runtime | the *stated* claim runs on bare-metal aarch64: static binary executes; APK installs; boot guard hands off; reboot restores enforcement; policy recover; legacy migration; upgrade and rollback; ownership conflict refused; IPv4 and IPv6 enforce; uninstall leaves a clean table | any of these is inferred from QEMU TCG or from cross-compilation | no aarch64 hardware |
| R7 package lifecycle | §13.6 acceptance items executed with real APK replacement/removal on hardware, and the downgrade target documented as having no ownership guarantee | a pre-R7 binary is described as ownership-safe | no device |

### 7.2 Never claimed, in any of the above

- No number from a shared runner, a container with a shared kernel, or QEMU TCG
  is production throughput or latency (design §6).
- No saturating run is "enforcement verified" without the positive/negative
  controls and attributable counters.
- No hardware-offload *disabled* claim from the absence of a flowtable.
- No pre-R7 binary ownership guarantee.
- No optimization was applied to production code as part of this phase.

### 7.3 Pre-declared resource-growth thresholds (soak)

Decided before execution, per the brief. Series come from
`timeseries.jsonl`; the tail is the last 5 minutes of the idle tail, the
pre-load baseline is the first 5 minutes after readiness, and the load window is
everything between them.

| Series | PASS | FAIL | Why this bound |
| --- | --- | --- | --- |
| `rss_kib` in the idle tail | tail mean ≤ tail start + 2 MiB **and** the tail slope ≤ +0.25 MiB/h | tail slope ≥ +0.5 MiB/h, or the tail never falls from its peak | separates retained state from a working-set heap: the observed ≈1 MiB/h drift must collapse when the load stops. The ±2 MiB band covers the S1 run's own per-sample noise (median change 0 KiB, stdev 331 KiB, 125 of 359 deltas negative) and the ≈1.15 MiB warm-up still visible in the 5-minute medians (15,976 → 17,128 KiB) |
| `heap_inuse_bytes` / `heap_sys_bytes` | tail-end ≤ tail-start + 1 MiB, and no upward trend in the last 5 tail samples | monotonic growth through the tail | a Go heap watermark stabilizes; retention does not |
| `goroutines` | tail-end ≤ baseline + 5 and no positive regression slope in the tail | any monotonic growth over ≥ 3 samples, or tail-end > baseline + 10 | a leak RSS could hide (S0/S1 could not sample this at all) |
| `fds` | tail-end ≤ baseline + 2 | any sustained rise over the baseline | S0/S1 held 9→9 across 60 min; a regression is unambiguous |
| `gc_cycles_total` | cycles grow during load and stop growing in the tail (≤ 1 final cycle) | cycles continue at load rate while idle | "the runtime is actually collecting" |
| `gc_pause_millis_total` | tail delta ≤ 5 ms total, no single-sample delta > 10 ms | a pause of ≥ 50 ms, or pauses clustering in the tail | a pause in an idle tail is not explained by workload |
| `cpu_jiffies` in the tail | ≤ 0.01 cores average (≤ 1 jiffy/s at 100 Hz, scaled by `getconf CLK_TCK`) | ≥ 0.05 cores while idle | idle means idle |
| `stats_available` / `stats_read_errors_total` | `stats_available = 1` in 100 % of samples; read errors 0 in the tail | any `-1` sample with a Go-metrics build, or a read error in the tail | "no drops" must never be confused with "not measuring" |
| `queue_rows` | exactly 2 for every sample (IPv4 + IPv6 bound) | any sample ≠ 2 after readiness | two queue instances are the contract |
| `backend_errors` by kind | `parse` = 0 and `panic` = 0 for the whole run; `receive`/`send` = 0 in the tail | any `parse`/`panic` error, or a tail error | the pre-v2 S1 run reported 14,406 errors, all `receive` and all under load (it had no idle tail) — an error in the tail is new information |
| `store_bytes` | equals the sum of published version files (70 × 1,275 B after 70 publishes) and is constant in the tail | growth in the tail, or a temp file left behind | one immutable file per published version, operator-owned cleanup |
| audit table | ≤ 4096 entries at all times during churn (R3/F4 bound) | > 4096 entries, or eviction cost rising monotonically | the pre-existing bound |
| `ready` | 200/200 samples while up; 0 unexpected transitions across S2/S3 | a 503 with traffic flowing and the queue bound | readiness reflects enforcement truthfully |
| workload completeness | harness gates: ≥ 90 % of expected samples, all 4 phases seen, 0 empty windows, ≤ 1 daemon start; plus every positive and negative control green | any gate fails (the harness exits 1 and the evidence is archived, not softened) | "the soak completed" must be a statement about measurement |
| restart-to-ready after an injected restart | within the bound the lifecycle tests already assert (20 restart cycles) | exceeding it, or a leftover queue row/process | the existing lifecycle criteria |

A verdict of "flat tail, drift unexplained by the workload" is a **PASS with the
finding recorded**, not a FAIL: the brief asks to investigate the RSS drift, not
to assume a leak. A tail that keeps climbing at ≥ 0.5 MiB/h is a FAIL.

---

## 8. Rollback and cleanup

Every step is reversible without touching production state.

| Layer | Rollback / cleanup | Verification |
| --- | --- | --- |
| Namespaces / veth (T1, lab) | `sudo scripts/lab.sh down` | `ip netns list` shows no `gsh_*`; `ip link show` shows no lab veth; `scripts/lab.sh status` clean |
| Host firewall | nothing was changed: the daemon writes only `table inet goshisen` in its namespace; the lab's only global object is its own bridge FORWARD ACCEPT, removed by `lab.sh down` | `nft list ruleset` before/after diff (recorded) |
| Sysctls | record and restore `net.netfilter.nf_conntrack_max`, `kernel.perf_event_paranoid` (only if changed by §4.2's provisioning) | `sysctl -n` before/after |
| NIC offloads | restore any `ethtool -K` change; record the original flags | `ethtool -k` diff |
| QEMU labs (T3) | `scripts/openwrt-lab.sh down`, `scripts/openwrt-lab-v6.sh down`; loop devices released only for this image (`losetup -j "$IMAGE"`) | no `qemu` process, no loop device, no `gsh_owrt*` netns left |
| T2 wiring | unplug/restore cables; ports returned to their previous config | `ip -br addr`, `ip route` diff |
| E3/E4 device | back up `uci export`, `/etc/config/goshisen`, `/etc/goshisen/policy.yaml`, `nft list ruleset`; restore `flow_offloading` to its pre-test value; `apk del` to uninstall; reboot to confirm the boot guard state; keep the marked hook if the device stays in service | probe (deny/allow), `nft list tables`, `pgrep -a goshisen`, `/readyz` |
| Device without a working hook | the daemon must not be left stopped on a device that is expected to enforce; if it must be stopped, say so and leave the boot guard's policy-drop chain in place | post-condition check with a live probe |
| Soak | interrupt with `Ctrl-C`; the harness archives its evidence and exits non-zero when a gate fails, and a partial run is a failure, not a pass | evidence directory complete, lab down, host idle |
| Evidence | collected **before** cleanup; failure artifacts for e2e land in `$E2E_ARTIFACT_DIR/failure-diagnostics.txt` | manifest + hashes present |

**Abort criteria** (stop the run, keep the evidence, report NOT RUN/BLOCKED):
environment preflight fails; a process is unexpectedly killed without a
deliberate injection; control traffic stops matching the policy; the hook is
missing with traffic flowing and the reconciler not converging; the device
becomes unreachable over the management path.

---

## 9. Approval request

This plan is complete; execution is not. The following need explicit maintainer
authorization, per `AGENTS.md` §"Authorization required", and will not start
until given:

| # | Decision | Object | Consequence if withheld |
| --- | --- | --- | --- |
| 1 | Provision E1 (dedicated x86_64 host/VM, ≥ 4 vCPU, ≥ 8 GiB, ≥ 2 NICs, stock kernel with NFQUEUE) | infrastructure change | D1–D4, S0/S2/S3 stay BLOCKED |
| 2 | Provision E2 (second host/NIC pair) or accept T2 on E1's second NIC | infrastructure change | D3 stays BLOCKED |
| 3 | Provide E3 (OpenWrt router with software + hardware flow offloading) and whether it may be flashed/uninstalled | physical device | H3, and R7 package lifecycle, stay BLOCKED |
| 4 | Provide E4 (aarch64 device/host) and whether an aarch64 OpenWrt target APK may be built and installed | physical device + build | H4 stays BLOCKED |
| 5 | Authorize privileged commands on those hosts: `sudo`, namespace/veth/TAP/loop setup, `modprobe nfnetlink_queue`, `sysctl` writes, `ethtool -K` | privileged | every matrix/soak run stays NOT RUN |
| 6 | Approve the T2 harness mode (§5.7 option A) as a separate `scripts/` PR, or pick option B | repo tooling | T2 evidence would not carry the harness's controls |
| 7 | Approve the S2 (6 h) and S3 (24 h) runs, including leaving E1 idle for 30 h | extended soak (approval gate 5's second half) | S2/S3 stay NOT RUN |
| 8 | Confirm the §7.3 thresholds before the first soak, or amend them | acceptance criteria | the soak verdict would have no pre-declared basis |
| 9 | Decide whether F3's one-line clear-before-publish change (gate 4, **not applied**) stays out of this phase | production code | it remains a residual risk; this phase does not touch it |

Also stated, so that nothing is assumed: this plan creates no tag, publishes no
release, opens no privileged session, touches no secret or signing key, and does
not start Phase 6. If the maintainer approves only part of the list, the
unapproved gates are reported **BLOCKED** with the reason — never as passing, and
never as a silent skip.

Pending decisions, the only work that can proceed is the §1.3 list of read-only
and non-root checks.
