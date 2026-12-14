# Installing GoShiSen-Enforce

GoShiSen-Enforce is a fail-closed, stateful nftables/NFQUEUE firewall
daemon. This guide covers installing from official release binaries.
Hook operations target `inet goshisen` in the current network namespace.
Separately, `offload_policy: enforce` can remove offload rules and flowtables
across tables, including `inet fw4`.

**Upgrading from v0.3.1 or another unmarked release?** Read [Upgrade](#upgrade)
before running package scripts. The ownership checks below apply to builds
with the new marked hook and boot guard. The v0.3.1 download example predates them.

## Supported platforms

The following combinations are built and validated in CI:

| Architecture | Build | Runtime validation | Notes |
|---|---|---|---|
| `linux/amd64` | PASS | PASS (CI + local) | Primary target |
| `linux/arm64` | PASS | PASS (CI) | Build is statically linked; runtime validation on arm64 is limited by availability of arm64 runners — see Compatibility notes |

- Go 1.26+ is required to build from source: `go.mod` declares
  `go 1.26.0` and pins `toolchain go1.27.5` (the release binaries are
  pre-built and need no toolchain).
- The daemon is a static binary: no shared libraries are required.
- The `nft` binary must be present at runtime.

### Kernel requirements

The daemon verifies these at startup and refuses to run (fail loudly)
if missing:

- NFQUEUE support (`CONFIG_NETFILTER_NETLINK_QUEUE`, or the
  `nfnetlink_queue` module).
- nftables (`CONFIG_NF_TABLES`).
- conntrack (`CONFIG_NF_CONNTRACK`; the `nf_conntrack`,
  `nf_conntrack_netlink` modules).
- Network namespaces only needed for the integration lab, not the
  daemon itself.
- `/proc/net/netfilter/nfnetlink_queue` (queue-overflow telemetry).

### Required utilities

- The `nft` and kernel combination must support `nft -a list ruleset` with
  comments and table handles, exclusive creation and strict deletion by table
  handle in atomic batches. Check support in an isolated namespace before use.
- For `--interface` validation, the OS network interface list
  (no extra package).

## Verify a complete downloaded release

`scripts/verify-release-assets.sh` checks both CLI archives, `checksums.txt`,
and `sbom.spdx.json`, including their signatures and provenance. It rejects
missing required assets and multiple APKs rather than choosing one arbitrarily.
A CLI-only directory is supported only when `--apk-sha256` is omitted; passing
that option requires exactly one APK with the recorded digest.

APK verification requires both a successful `apk verify` exit status and its
trusted result. Every `--sha256 file=hash` passed to `scripts/apk-verify.sh` must
name a selected APK; a misspelled path is an error, not an unchecked package.
A missing apk-tools binary is an environment error (exit 2,
`ERROR: apk tool not found`), not a signature verdict; set `APK_TOOL` to an
executable apk-tools v3 binary.
These checks do not replace independent verification of the trusted public key.

## Install from release binaries

1. Download the archive for your architecture and the checksums file. Set `TAG`
   to the release you are installing (`v0.3.1` is the current one):

   ```bash
   cd /tmp
   TAG=v0.3.1
   curl -LO "https://github.com/88kbleirad/GoShiSen-Enforce/releases/download/$TAG/goshisen-linux-amd64.tar.gz"
   curl -LO "https://github.com/88kbleirad/GoShiSen-Enforce/releases/download/$TAG/checksums.txt"
   ```

2. Verify the SHA-256 checksum:

   ```bash
   grep goshisen-linux-amd64.tar.gz checksums.txt | sha256sum -c -
   ```

3. Verify the Ed25519 signature against the release public key:

   ```bash
   curl -LO "https://github.com/88kbleirad/GoShiSen-Enforce/releases/download/$TAG/public_key.pem"
   curl -LO "https://github.com/88kbleirad/GoShiSen-Enforce/releases/download/$TAG/goshisen-linux-amd64.tar.gz.sig"
   openssl pkeyutl -verify -rawin -pubin -inkey public_key.pem \
     -in goshisen-linux-amd64.tar.gz -sigfile goshisen-linux-amd64.tar.gz.sig
   ```

   The command must print `Signature Verified Successfully`, but that only says
   *a* key signed the file: `public_key.pem` ships with the release, so check
   its **identity** too. Fetch the key from the release you are installing, not
   from `main` (the anchor rotates), and compare its fingerprint against both
   places the pipeline publishes it — the release notes' `## Verification key`
   section (releases after v0.2.9) and the anchor committed at the tag you
   install:

   ```bash
   # a) fingerprint of the key you downloaded
   openssl pkey -pubin -in public_key.pem -outform DER | sha256sum
   # b) the anchor committed at that tag (git history, not the release asset)
   git show "$TAG":keys/goshisen-release.pub.pem | openssl pkey -pubin -outform DER | sha256sum
   ```

   What this proves, and what it does not: the notes block is generated from the
   same `keys/goshisen-release.pub.pem` that the release pipeline ships as
   `public_key.pem`, and (b) reads that same file from the tag's history, so the
   two values agree **by construction**. The check catches a substituted
   download, a stale key, or an archive published under the wrong key — but it
   is not an independent trust root: an attacker who can write to the repository
   before the release could change the key, the notes and the tag together. Tag
   signing (planned, not enabled yet) is what would provide that independent
   root.

   Both must equal
   `e9b4bf1194ce90d2377720102748460404eacbc7aba9aa8ad48532cd63294fb9`
   (key ID `bdda690b97a4f49e`; SHA-256 of the DER SubjectPublicKeyInfo) for
   releases after v0.2.9, and the pre-rotation
   `24215e016621925215dec0ad6ea14ac74253a4e97249a973e89d649a2217cca0`
   (key ID `f955ede984245d64`, key created 2026-11-13) for v0.2.1–v0.2.9 — at
   those tags the committed anchor *is* that key, and `main` keeps it archived
   as `keys/goshisen-release-2026-11-13.pub.pem`. v0.2.9 and earlier predate
   the notes section, so use (b) there. See
   [`release-key-rotation-2026-11-28.md`](release/release-key-rotation-2026-11-28.md).

   That anchor is the **CLI release** key only. OpenWrt packages are signed with
   a different key — the APK anchor `keys/goshisen-apk.pub.pem` (EC P-256,
   `542bb7ae9058fee9b4d37ed30b0af44f234ea7cb8866daa1ffc71a7bc37c839d`), which has
   never rotated and is the only key that belongs in `/etc/apk/keys/` — see
   [`openwrt.md`](openwrt.md) §Signing. Never place the CLI release anchor there.

4. Extract and install:

   ```bash
   tar xzf goshisen-linux-amd64.tar.gz
   sudo install -m 0755 goshisen-linux-amd64/goshisen /usr/local/bin/goshisen
   sudo install -d -m 0755 /etc/goshisen /var/lib/goshisen
   sudo install -m 0644 goshisen-linux-amd64/INSTALL.md /usr/share/doc/goshisen/
   ```

5. Verify the installed binary:

   ```bash
   goshisen --version     # must print the version in $TAG, without the "v": e.g. goshisen 0.3.1
   goshisen --help
   ```

## Configuration

A minimal policy file:

```yaml
version: 1
default_action: DROP
rules:
  - id: allow-ssh
    action: ACCEPT
    protocol: tcp
    dst_port: 22
    state: [NEW]
  - id: allow-estab
    action: ACCEPT
    state: [ESTABLISHED, RELATED]
```

Run:

```bash
sudo goshisen --config /etc/goshisen/goshisen.yaml
```

See `docs/user-guide.md` for the full configuration reference.

## Required Linux capabilities

The daemon needs:

- `CAP_NET_ADMIN` — nftables rule management and NFQUEUE binding.
- `CAP_NET_RAW` — raw packet sockets (NFQUEUE).

Run as root or grant exactly these capabilities:

```bash
sudo setcap cap_net_admin,cap_net_raw+ep /usr/local/bin/goshisen
```

Run as an unprivileged user with the binary granted the capabilities
above. Do not run with broader capabilities.

## Service startup (systemd)

A hardened unit file ships at `deployments/systemd/goshisen.service`.
Install it, create the policy file, and start:

```bash
sudo cp deployments/systemd/goshisen.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now goshisen
```

With `Restart=always`, every restart repeats the ownership checks. Stop the
service to interrupt repeated refusals while investigating.

### Hardening (F-02)

The shipped unit is sandboxed with the directives the daemon's own
behaviour justifies; check the current exposure with
`systemd-analyze security goshisen.service`.

- **Set**: `NoNewPrivileges=yes`; `CapabilityBoundingSet=CAP_NET_ADMIN
  CAP_NET_RAW` (`NET_ADMIN` for nftables and NFQUEUE, `NET_RAW` for the
  raw netlink socket); `RestrictAddressFamilies=AF_NETLINK AF_INET
  AF_INET6 AF_UNIX`; `ProtectSystem=strict`; `ProtectHome=yes`;
  `PrivateTmp=yes`; `ProtectKernelTunables=yes`,
  `ProtectKernelModules=yes`, `ProtectKernelLogs=yes`;
  `ProtectControlGroups=yes`; `ProtectClock=yes`; `ProtectHostname=yes`;
  `RestrictNamespaces=mnt net`; `RestrictSUIDSGID=yes`;
  `RestrictRealtime=yes`; `LockPersonality=yes`; `UMask=0077`.
- **Namespace join**: the unit sets `NetworkNamespacePath=/run/netns/gsh_fw`
  and runs the daemon directly, so systemd enters the namespace before
  exec and the service needs **no** `CAP_SYS_ADMIN` (runtime-verified
  2026-12-03: with the `ip netns exec` prefix and the capability removed,
  startup fails with `setting the network namespace "gsh_fw" failed:
  Operation not permitted`; with `NetworkNamespacePath=` and the same
  reduced bounding set the daemon binds NFQUEUE and enforces, `CapEff`
  `0x3000`). The namespace must exist **before** the service starts
  (`scripts/lab.sh up`, or `ip netns add gsh_fw`); when it is missing the
  unit fails to start instead of silently running in the host namespace.
  An `ExecStartPre=`/`Requires=` guard would fail earlier but is **not**
  set — it has not been runtime-verified.
- **Store path**: `ProtectSystem=strict` needs an explicitly writable
  store, so the unit uses `StateDirectory=goshisen` and
  `--policy-dir /var/lib/goshisen` — previously the relative default
  `policy_store` resolved to `/policy_store` under the service working
  directory. Move an existing store with a checked sequence (separate
  commands; `mv` must not swallow errors):

  ```bash
  sudo ls -l /policy_store/                   # source must exist and be readable
  sudo mv /policy_store/* /var/lib/goshisen/  # no 2>/dev/null: errors must surface
  sudo ls -l /var/lib/goshisen/               # expect 0600 files and active.json
  ```

  Upgrading **without** the migration is silent: the new store stays
  empty, the old `/policy_store` is ignored without a warning, the active
  policy still comes from `--policy-file`, and the stored version history
  and rollback versions are gone (runtime-verified 2026-12-03, T5b/T5c).
- **Capability drop-ins (runtime-verified 2026-12-03)**: systemd
  capability lists are additive across drop-ins — to *remove* a capability
  you must reset the list first (`CapabilityBoundingSet=` on its own line)
  and then set the wanted set, otherwise the original values stay.
- **`nft` lookup (runtime-verified 2026-12-03)**: the daemon execs `nft`
  from `PATH` and finds it through systemd's default service `PATH` (on
  Debian `/usr/sbin/nft`), which is wider than an operator's login `PATH`
  — no absolute path is needed in the unit.
- **Deliberately not set**: `SystemCallFilter=`,
  `MemoryDenyWriteExecute=`, `PrivateDevices=` (the hook pipes the
  ruleset to `nft -f /dev/stdin`), `ProcSubset=pid` (the daemon reads
  `/proc/net/netfilter/nfnetlink_queue`) and namespace restrictions
  beyond `mnt net`. Each one needs a runtime test inside a real network
  namespace before it can be enabled safely.
- **Verify**: `systemd-analyze verify deployments/systemd/goshisen.service`
  and `systemd-analyze security goshisen.service`, then
  `sudo systemctl start goshisen` and
  `sudo ip netns exec gsh_fw nft -a list ruleset`.

## Safe firewall activation

Reserve `inet goshisen` for one daemon per network namespace. Keep all
independent writers off the table. The namespace lock coordinates the daemon
and cleanup, but cannot stop an external edit. An in-place change between
inspection and deletion can keep the same handle and be lost. If exclusive
administration is impossible, keep the daemon stopped and protect forwarding
independently.

Validate the intended policy before starting. Keep traffic isolated or use an
independent firewall until you have verified enforcement. A surviving queue
rule without a listener drops matching traffic. Without the hook, remaining
rules govern forwarding. Startup refusal alone blocks no packets.

## Upgrade

1. Verify the new binary and keep the previous one. **Before any package
   action**, review outgoing and incoming scripts, especially automatic
   cleanup and restart. Older versions can overwrite or delete a table by
   name. Back up the configuration and durable store (`/var/lib/goshisen`).
2. Protect forwarding independently or isolate traffic. Pause supervisors,
   boot scripts and all other writers to the target. Stop the daemon
   (`sudo systemctl stop goshisen` for systemd) and wait for exit.
3. Work in the daemon's network namespace throughout. For the shipped unit
   prefix commands with `sudo ip netns exec gsh_fw`. Inspect `nft -a list
   ruleset`. A failed or incomplete listing cannot establish absence. If
   present, save `nft -a list table inet goshisen` securely. Check the
   namespace, nonzero **table** handle, full contents and provenance against
   your installation records, release and configuration.
4. Leave a verified supported marked table or guard for the daemon to refresh.
   **Legacy migration is manual and offline.** For a confirmed unmarked daemon
   table or old OpenWrt drop guard, explicitly authorize retirement of that
   single instance. Immediately repeat the inspection. Any change voids
   approval. Only if everything still matches, manually run
   `nft delete table inet handle H` with the verified table handle in place of
   `H`. Confirm absence with a fresh successful ruleset listing. Never delete
   by name, add markers, run blind cleanup or rely on a matching shape. If
   unsure, leave the table intact and contact its owner.
5. Install the verified binary. Start it once under maintenance control,
   against absence for a legacy migration. Verify the marked table, active
   policy, offload state, both queue listeners in
   `/proc/net/netfilter/nfnetlink_queue`, and allowed **and** denied IPv4 and
   IPv6 traffic. Check `/readyz` if enabled. Resume supervision and remove
   temporary protection only after these checks pass.

## Rollback

If verification fails, retain protection, stop the daemon and inspect again.
Restore the reviewed backup only under exclusive control after resolving any
collision. Never replay a whole ruleset over unrelated tables. Before running
older scripts or binaries, repeat the protected review above and confirm they
can safely operate on the target. Never use a downgrade to resolve a conflict.
Repeat the traffic and queue checks after rollback.

## Troubleshooting

- **`hook: nft binary not found`** — install `nftables` (`apt install
  nftables` / `dnf install nftables`).
- **`cannot bind queue: operation not permitted`** — the process lacks
  `CAP_NET_ADMIN`; grant capabilities or run as root.
- **`config: interface ... not found`** — the configured interface name
  is wrong or not up; use `--interface` with a real interface.
- **Queue overflow warnings** — the daemon logs rate-limited warnings
  when kernel queue drops occur; see `docs/user-guide.md` for settings.
- **`refusing to write table inet goshisen`** — enforcement is unconfirmed.
  Check the namespace, permissions and complete ruleset before retrying. Leave
  empty, foreign or mixed tables to their owner. See [Upgrade](#upgrade) for
  legacy tables and [Hook drift](user-guide.md#hook-drift) for runtime failures.

## Safe removal

Protect forwarding independently and save the configuration and policy store.
Stop supervision and wait for the daemon to exit. Shutdown leaves the hook
installed. With an ownership-aware binary and the shipped unit, run

```bash
sudo systemctl disable --now goshisen
sudo ip netns exec gsh_fw goshisen hook cleanup
sudo ip netns exec gsh_fw nft -a list ruleset
```

Cleanup fails immediately while the daemon holds the network namespace lock.
It accepts proven absence and deletes only a verified instance by handle.
On error, keep protection and investigate before proceeding. Confirm the
remaining rules and traffic before removing the binary, unit and temporary
protection. Retain backups for rollback.

## Reproducing a release apk

A release tag cannot contain its own hash, so `openwrt/Makefile` **at the tag**
still pins the *previous* release's source commit; only the post-tag pin commit
moves `PKG_SOURCE_VERSION` to the tag's commit. Building at the tag commit
therefore silently embeds the previous daemon, so a build must run at the pin
commit:

```bash
# v0.3.1: the tag commit is 13f930c2c035ef07528d22b753b52a52cf4c8302;
# the post-tag pin commit is b17ce4b97226c957094f4bbf3473dfb731da96d0.
scripts/check-apk-build-pin.sh --tag v0.3.1 \
  --commit b17ce4b97226c957094f4bbf3473dfb731da96d0
scripts/build-apk-release.sh --tag v0.3.1 \
  --commit b17ce4b97226c957094f4bbf3473dfb731da96d0 ...
```

`check-apk-build-pin.sh` refuses a commit whose `openwrt/Makefile` does not pin
`PKG_SOURCE_VERSION` to the tag's commit, and `build-apk-release.sh --tag` runs
that gate before building. Each release's notes name its pin commit (e.g.
`docs/release/v0.3.1-notes.md`); it is the commit whose `openwrt/Makefile`
carries `PKG_VERSION` equal to the tag version and `PKG_SOURCE_VERSION` equal to
the tag's own commit.

## Verifying release tags

Release-tag signing (SSH `allowed_signers` / GPG) is a **goal**, not
yet an active requirement: it becomes a requirement only once the
maintainer configures a signing key and commits the trust anchor (see
`docs/release/signed-tags-plan.md`). Until then, release tags are
annotated but unsigned. Verify what you can before building from a tag:

```bash
git fetch --tags origin
git tag -v vX.Y.Z        # meaningful once tag signing is configured
```

Once signing is configured, a signed tag prints
`Good "git" signature for <principal> ...`; an unsigned tag prints
`error: no signature found` — do not build a release from it. The
release-side gate in `scripts/release-pin-gate.sh` enforces the
signature only when explicitly enabled (`GATE_TAG_SIGN_CHECK=1`); it is
not an active requirement until the maintainer configures the signing
key. Procedure and key management: `docs/release/signed-tags-plan.md`.

## Compatibility notes

- **IPv6 (queue 101):** forwarded IPv6 TCP/UDP is queued on queue
  `101` (`inet` table) and fails closed under a DROP policy — a
  non-zero peer portid in `/proc/net/netfilter/nfnetlink_queue` means
  the AF_INET6 socket is bound. Stateful IPv6 ACCEPT requires the
  **canonical bidirectional rule pattern**: allow `NEW` per service in
  one direction plus a `state: [ESTABLISHED, RELATED]` ACCEPT rule with
  no src/dst (verified end-to-end on kernel 6.12.112; issue #5). A
  direction-specific established rule drops the client's
  original-direction ACK/data and the handshake stalls — that is policy
  semantics, not an IPv6 gap. Stateless IPv6 rules (src/dst/proto/port,
  no `state`) are supported and verified; see `docs/openwrt.md` for the
  daemon-side `inet` table layout.
- Binaries are built with `CGO_ENABLED=0`; no libc dependency for the
  daemon itself.
- The `nft` userspace binary must match the target kernel's nftables
  feature set; the daemon verifies the queue rule installs.
- arm64 runtime validation currently runs in CI where arm64 runners are
  available; if you use arm64 in production without CI validation,
  run `sudo make integration` on an arm64 host first.
- No other platforms are currently built or advertised.
