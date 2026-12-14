# GoShiSen-Enforce

**A fail-closed policy firewall for Linux routers, labs and edge gateways: a Go policy engine over NFQUEUE, kernel conntrack and nftables hooks.**

> **Status:** latest release and known limitations on [Releases](https://github.com/88kbleirad/GoShiSen-Enforce/releases) and in `docs/release/`. Release-tag signing (SSH `allowed_signers`) is a goal pending maintainer key configuration — see `docs/installation.md` → Verifying release tags.

## Features

- **Fail-closed by design**: the NFQUEUE backend never sets `NFQA_CFG_F_FAIL_OPEN`, so queue overflow or a missing listener never bypasses the firewall.
- **Flow-offload aware**: software/hardware flow offloading makes established flows skip the queue entirely; the daemon detects it, warns, exposes `goshisen_flow_offload_active`, and `offload_policy` can refuse to start or hold readiness while the gap exists. See [Residual gaps](SECURITY.md#residual-gaps) and [`docs/design/offload-observability.md`](docs/design/offload-observability.md).
- **Hook drift detected and repaired**: nothing in the kernel announces the loss of `table inet goshisen`, so the daemon re-reads it every 10 s (the same pass the offload check makes) and holds `/readyz` at 503 while it is absent, edited, or not provably the daemon's own (`goshisen_hook_present`); absent/modified tables are reinstalled atomically and verified, a table holding anything the daemon cannot prove is its own is reported and never overwritten. See [`docs/design/phase4-f1-contract.md`](docs/design/phase4-f1-contract.md).
- **Policy engine + stateful filtering** over NFQUEUE and kernel conntrack. Atomic, durable policy publishes (SIGHUP and REST API) and `policy dry-run` / `policy simulate` previews.
- **NAT** via nftables (DNAT and MASQUERADE under `nat:` in the config), applied as a single `nft -f` transaction that touches only `table inet goshisen`. The policy engine sees the post-DNAT destination and pre-MASQUERADE source (`docs/design/architecture.md` §8.2).
- **Queue overflow monitoring**: `goshisen_queue_overflow_total{cause}` metric plus rate-limited warnings. Tune depth with `queue_maxlen` (default 1024).
- **Allocation-free hot path** (0 allocs/packet). Benchmarks: `docs/design/performance.md`.
- **Reproducible packaging**: static `linux/amd64` and `linux/arm64` archives with `checksums.txt` and an SPDX SBOM (`make package`). The release workflow only creates draft releases. See `docs/installation.md`.

## OpenWrt

The `openwrt/` SDK-built `.apk` adds a fail-closed NFQUEUE enforcement layer after firewall4 on the forward path; it never replaces firewall4, never modifies fw4's tables, and never NATs. Install, UCI options, lifecycle, recovery and upgrade (incl. the upgrade-hook fix, issue #57): `docs/openwrt.md`. CLI binaries, upgrade and rollback: `docs/installation.md`.

## Quick start

```bash
make build                      # produces bin/goshisen

# Validate config and policy
./bin/goshisen -c configs/goshisen.yaml config check
./bin/goshisen policy validate --policy-file policies/examples/allow-lab.yaml

# Simulate a packet (no network changes)
./bin/goshisen policy simulate --policy-file policies/examples/allow-lab.yaml \
  --protocol tcp --state new --src 10.0.0.5 --dst 10.0.0.2 --dest-port 80
#   verdict: ACCEPT
#   matched rule: allow-http

# Run in the lab router namespace (root); the host firewall is untouched
sudo scripts/lab.sh up
sudo ip netns exec gsh_fw ./bin/goshisen \
  --interface gsh-fw1 --policy-file policies/examples/allow-lab.yaml
sudo scripts/lab.sh down
```

## Configuration

Precedence (lowest to highest): defaults, config file, environment, flags.

| Key | Flag | Environment | Default |
| --- | --- | --- | --- |
| `interface` | `--interface` | `GOSHISEN_INTERFACE` | auto (first up, non-loopback) |
| `policy_file` | `--policy-file` | `GOSHISEN_POLICY_FILE` | *(required)* |
| `queue_maxlen` | `--queue-maxlen` | `GOSHISEN_QUEUE_MAXLEN` | `1024` |
| `log_level` | `--log-level` | `GOSHISEN_LOG_LEVEL` | `info` |
| `log_json` | `--log-json` | `GOSHISEN_LOG_JSON` | `false` |

Booleans accept `true/false`, `1/0`, `yes/no`, `on/off`. Samples: `configs/goshisen.yaml`, `policies/`.

## Metrics

Prometheus text format 0.0.4: `GET /metrics` on the API server (`127.0.0.1:8080`) or a dedicated `--metrics-port` (default 9090, localhost only, no auth). Note: on releases ≤ v0.2.6 the `0` disable value is honoured only via `GOSHISEN_API_PORT=0` / `GOSHISEN_METRICS_PORT=0` (a file/flag `0` is ignored and falls back to the defaults); after v0.2.6 all layers honour an explicit `0`. Bounded-cardinality labels only. Metric inventory and Grafana setup: `docs/release/metrics-grafana-validation.md`.

## Testing

```bash
go test ./...            # unprivileged; integration suite is skipped without root
sudo make integration    # real netns scenarios, needs root (CAP_NET_ADMIN)
```

CI runs the full integration suite on GitHub-hosted runners.

## Verifying releases

Each release body carries a `## Verification key` block, and the same keys are
committed in `keys/`:

| Role | Fingerprint (SHA-256 of the DER SubjectPublicKeyInfo) | Key ID (first 16 hex of the raw key) |
| --- | --- | --- |
| CLI release key, v0.2.10 and later | `e9b4bf1194ce90d2377720102748460404eacbc7aba9aa8ad48532cd63294fb9` | `bdda690b97a4f49e` |
| CLI release key, v0.2.1–v0.2.9 (retired) | `24215e016621925215dec0ad6ea14ac74253a4e97249a973e89d649a2217cca0` | `f955ede984245d64` |
| OpenWrt apk anchor (never rotated) | `542bb7ae9058fee9b4d37ed30b0af44f234ea7cb8866daa1ffc71a7bc37c839d` | — |

Releases through v0.2.9 were signed with the retired CLI key, whose public half
is kept as `keys/goshisen-release-2026-11-13.pub.pem`; v0.2.10 and later use
`keys/goshisen-release.pub.pem`, which is also the `public_key.pem` shipped with
each release. OpenWrt packages are signed with the apk anchor — the CLI key
never belongs in `/etc/apk/keys/`.

What this proves, and what it does not: the fingerprint in the repository and
the one in the release body are generated from the same repository file by the
same pipeline, and the tag's committed anchor is that same file, so the values
agree **by construction**. The checks catch a substituted download, a stale key
or an archive signed with the wrong key; they are **not** an independent trust
root — someone who can alter the repository before a release could change the
key, the notes and the tag together. Tag signing is planned but not enabled.

Commands: [`docs/installation.md`](docs/installation.md) (install from release
binaries) and [`docs/openwrt.md`](docs/openwrt.md) (apk signing and install).

## Documentation

| Document | Contents |
| --- | --- |
| [Architecture](docs/design/architecture.md) | Packet flow, policy schema, failure modes, lab topology |
| [MVP Scope](docs/design/mvp-scope.md) | Components, scenarios, acceptance criteria, non-goals |
| [User Guide](docs/user-guide.md) | CLI, configuration, examples |
| [Developer Guide](docs/developer-guide.md) | Build, test, CI, repository layout |
| [Installation](docs/installation.md) | CLI binaries, upgrade, rollback |
| [OpenWrt](docs/openwrt.md) | Package install, UCI, procd, recovery |
| [IPv6](docs/ipv6.md) | Index: where IPv6 enforcement is implemented and documented |

## Documentation site (`docs-site/`)

A static, dependency-free site for browsing these docs, with Catppuccin
light/dark themes and an English/Vietnamese language switch.

```bash
python3 -m http.server 8901          # serve the repo root, then open:
# http://127.0.0.1:8901/docs-site/index.html
```

- No build step, no CDN: markdown rendering is vendored (`docs-site/vendor/md.js`);
  the site works from `file://` and any static host (including GitHub Pages).
- UI chrome is bilingual (`docs-site/i18n/{en,vi}.json`); doc content comes from
  the repo markdown, with Vietnamese translations mirrored under
  `docs-site/translations/vi/` (same relative path). Missing translations fall
  back to English with a notice.
- The sidebar manifest (`docs-site/manifest.json`) is generated from the repo;
  regenerate it after adding/renaming docs (see
  `docs-site/README.md` for the exact command).

## License

MIT, see [LICENSE](LICENSE). © 2026 Lê Thanh Phong.
