# GoShiSen-Enforce — User Guide

Status: **hardening/release.** This guide describes the daemon as built: CLI, configuration, lifecycle, policy engine, stateful filtering, REST API, metrics, NAT, and queue-overflow monitoring.

## Building

```bash
make build
```

Produces `bin/goshisen`. The binary's version comes from `git describe` (fallback `dev`); override with `make build VERSION=1.2.3`.

## Command line

```
goshisen [flags] [command]
```

| Flag | Description |
| --- | --- |
| `-h`, `--help` | print help and exit |
| `-v`, `--version` | print version and exit |
| `-c`, `--config <path>` | YAML configuration file |
| `-i`, `--interface <name>` | interface to use (overrides file/env) |
| `--policy-file <path>` | path to the YAML policy file (overrides file/env) |
| `--log-level <lvl>` | `debug` \| `info` \| `warn` \| `error` |
| `--log-json` | emit structured JSON logs |
| `--queue-maxlen <n>` | kernel NFQUEUE queue length in packets (default 1024; range 1–65535) |

Commands:

| Command | Behavior |
| --- | --- |
| `config show` | prints the resolved configuration, with the precedence source (`default`/`file`/`env`/`flag`) of each value |
| `config check` | validates configuration and host read-only: policy file readable, interface present and up. Makes no system changes; exit code 0 on success |
| `policy validate --policy-file <path>` | compiles the policy file, rejects invalid rules, prints a summary of the compiled rules. Makes no system changes |
| `policy simulate --policy-file <path> --src <ip> --dst <ip> [--protocol tcp\|udp\|any] [--state new\|established\|related\|invalid] [--source-port <n>] [--dest-port <n>]` | evaluates a synthetic packet against the policy and prints the verdict and matching rule ID (or `(default)`). Stateful rules require `--state`; otherwise the packet is stateless and stateful rules do not match. Makes no system changes |
| `policy dry-run --policy-file <path> --policy-dir <dir>` | validates the policy and previews the exact publish the daemon would perform against the durable policy store: the next version, the rules delta vs the active policy, and the default-action change. Reads the store, writes nothing; a missing store is an error (never created) |
| `hook status` | reports whether the application-owned nftables table (`inet goshisen`) is installed. Read-only; makes no changes |
| `hook cleanup` | deletes only the application-owned nftables table (`inet goshisen`). Requires root (CAP_NET_ADMIN); never touches any other nftables state. **Stop the daemon first**: a running daemon treats the missing table as drift and reinstalls it on its next observation (see "Hook drift") |
| *(none)* | run the daemon |

Flags must precede the command: `goshisen -c f.yaml config check`. Flags that belong to a subcommand go **after** the subcommand: `goshisen policy simulate --src 1.2.3.4 --dst 5.6.7.8`.

## Configuration

Sample: `configs/goshisen.yaml`.

```yaml
interface: eth0          # empty/omitted = auto (first up, non-loopback)
policy_file: policies/default/deny-all.yaml   # required
log_level: info          # debug | info | warn | error
log_json: false          # true = JSON logs, false = text
queue_maxlen: 1024       # kernel NFQUEUE queue length (1..65535)
offload_policy: warn     # warn | refuse | readiness | enforce (see below)
```

Unknown keys are rejected at load time, at every level including nested sections, so a typo
(for example `require_token_for_raeds`) fails startup instead of silently leaving the setting
at its default. `~` in `policy_file` is expanded to the user's home directory.

### Environment variables

All use the `GOSHISEN_` prefix; they override file values but not flags.

| Variable | Equivalent flag |
| --- | --- |
| `GOSHISEN_INTERFACE` | `--interface` |
| `GOSHISEN_POLICY_FILE` | `--policy-file` |
| `GOSHISEN_LOG_LEVEL` | `--log-level` |
| `GOSHISEN_LOG_JSON` | `--log-json` |
| `GOSHISEN_QUEUE_MAXLEN` | `--queue-maxlen` |
| `GOSHISEN_OFFLOAD_POLICY` | *(no flag; file or env only)* |

Boolean values accept `true/false`, `1/0`, `yes/no`, `on/off`. An invalid env value is a startup error.

### Precedence

```
built-in defaults < config file < environment < flags
```

`config show` is the authoritative way to see the effective configuration and where each value came from.

## Running the daemon

The daemon enforces traffic in the **current network namespace**. In normal use it runs inside the lab router namespace (`gsh_fw`), so all nftables changes stay isolated:

```bash
sudo scripts/lab.sh up
sudo ip netns exec gsh_fw ./bin/goshisen \
  --interface gsh-fw1 --policy-file policies/examples/allow-lab.yaml
sudo scripts/lab.sh down
```

- Startup order: resolve config → compile policy (invalid policy aborts before any change) → flow-offload pre-check (`offload_policy: refuse` aborts here, hook never installed; `enforce` aborts here when the disable cannot be verified or the state is unknown, likewise before the hook) → install the nftables hook (router namespace only) → bind NFQUEUE → enforce.
- Every queued packet receives a verdict. Parse failures, engine errors, and panics fail closed (DROP).
- `SIGINT`/`SIGTERM` stop the queue and exit gracefully (exit code 0). The hook stays in place — with no listener, the kernel drops (fail-closed) until the daemon returns.
- **Crash behavior:** if the daemon dies abruptly (`SIGKILL`), the hook remains in the kernel and the queue has no listener, so traffic is dropped (fail-closed). Restarting the daemon reinstalls the hook and re-binds the queue; policy is restored from the durable store / policy file.
- **Supervisor:** two options are provided. `deployments/systemd/goshisen.service` runs the daemon in the lab router namespace under systemd with `Restart=always` (auto-recovery on crash). `scripts/supervisor.sh` is a dependency-free restart loop for the lab: `sudo scripts/lab.sh up && sudo scripts/supervisor.sh`. Keep `--stop-timeout`/`TimeoutStopSec` at ≥ the graceful drain window (the daemon drains the queue on TERM).
- **Readiness:** `GET /readyz` returns 200 only when the enforcement path is fully up (nftables hook installed *and* NFQUEUE bound) and its hook is still intact; it returns 503 during startup, on hook/queue failure, from the moment shutdown begins, while `table inet goshisen` is absent, modified, not provably the daemon's own, or unreadable (see "Hook drift"), and during deny-first policy recovery. With `offload_policy: readiness` or `enforce`, the API stays 503 while flow offloading is active and a gap is not closed (see "Flow-offload awareness").
- **The host firewall is never touched.** The hook touches only `table inet goshisen` in the current namespace; teardown deletes the namespaces and everything inside them.

Integration tests exercise the same path with real traffic; they require root:

```bash
sudo make integration
```

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | clean exit (help/version/check ok/graceful shutdown) |
| 1 | configuration or host validation failure, or runtime error |
| 2 | CLI usage error (unknown flag/command) |

## NAT

Configured under `nat:` in the daemon config (kernel-side nftables; no address/checksum rewriting in Go):

```yaml
nat:
  enabled: true
  masquerade:
    enabled: true
    out_iface: eth1
  dnat:
    - name: web
      protocol: tcp
      pub_ip: 203.0.113.10
      pub_port: 80
      target_ip: 10.0.0.10
      target_port: 8080
```

- The whole ruleset (filter + NAT) is applied as one transaction; a failed apply changes nothing, and only the app-owned `table inet goshisen` is touched.
- **Policy evaluation sees post-DNAT destination** (prerouting runs before the filter hook) and **pre-MASQUERADE source** (postrouting runs after). Rules must match the internal target addresses.
- Return traffic is un-NATed by conntrack and handled by ESTABLISHED/RELATED rules.

## REST API

The daemon exposes a management API (default `127.0.0.1:8080`). See `api/openapi.yaml` for the full spec. The bind host is loopback-only: `api_host` must be `127.0.0.1`, any `127.x`, `::1`, or `localhost`; any other value makes the daemon refuse to start unless the operator opts in with `allow_non_loopback_api_host: true` (YAML/UCI), `GOSHISEN_ALLOW_NON_LOOPBACK_API_HOST=1` (env), or `--allow-non-loopback-api-host` (flag).

| Endpoint | Auth | Purpose |
| --- | --- | --- |
| `GET /v1/policy` | — | view the **live** policy; during recovery reports `version/policy: null` + `recovery: {failed, kind, detail, unusable_version}` |
| `GET /v1/policy/versions` | — | list stored versions + active |
| `POST /v1/policy/validate` | bearer | compile-check a policy without applying |
| `POST /v1/policy` | bearer | store + activate a new version (`base_version: ""` is the explicit-recovery publish when the store is unusable) |
| `POST /v1/policy/versions/{v}/activate` | bearer | activate a stored version (rollback) |
| `GET /healthz` | — | liveness |
| `GET /readyz` | — | readiness (firewall fully up) |
| `GET /metrics` | — | Prometheus metrics |

- **Auth:** set `api_token` (config) or `GOSHISEN_API_TOKEN`. It is never accepted as a CLI flag. With no token set, administrative operations are refused (401). The GET endpoints (`/v1/policy`, `/v1/policy/versions`, `/healthz`, `/readyz`, `/metrics`) are unauthenticated by default; `GET /v1/policy` and `GET /v1/policy/versions` disclose the full policy and its change history to anyone who can reach the listener. Failed bearer-token attempts are rate limited per source **when the listener is bound beyond loopback**: 5 failures within a minute start a lockout that answers `429` with `Retry-After` (30 s, doubling per consecutive lockout up to 30 min). A successful authentication on an **unlocked** source clears that source's failure history and lockout streak; a correct token from a **locked** source is still refused with `429` until the lockout expires — a guess cannot lift an active lockout, and each lockout is audited once as `throttled`, not once per throttled request. The key is the peer IP, never the port: clients behind one proxy or NAT share a budget, and `X-Forwarded-For` is not trusted. IPv6 sources are grouped by their `/64` prefix (a routed `/64` shares one budget), and an IPv4-mapped IPv6 address (`::ffff:a.b.c.d`) counts as the plain IPv4 address. The per-source table is capped at 1024 records; a flood of distinct sources evicts idle records first and then unlocked records, and never an active lockout while an unlocked record exists. A loopback-bound listener is not throttled: every local client shares `127.0.0.1`, so a lockout there would let one local process deny the API to the others.
- **Hardening opt-ins (D1, issue #99):** with a token configured, `require_token_for_reads: true` (env `GOSHISEN_REQUIRE_TOKEN_FOR_READS=1`, flag `--require-token-for-reads`) makes `GET /v1/policy` and `GET /v1/policy/versions` require the bearer token too; `metrics_token_required: true` (env `GOSHISEN_METRICS_TOKEN_REQUIRED=1`, flag `--metrics-token-required`) does the same for `GET /metrics`. `/healthz` and `/readyz` always stay open so probes and load balancers keep working. Both opt-ins are off by default (Prometheus scraping and local read tooling keep working unchanged), and setting either without `api_token` is a configuration error — the daemon refuses to start rather than claim protection it cannot provide.
  - **Compatibility:** enabling `require_token_for_reads` breaks clients that read `/v1/policy` without a token (dashboards, scripts). Add the `Authorization: Bearer ...` header first, then flip the option.
- **Loopback Host guard:** when the listener is bound to loopback (the default), a request whose `Host` header is not a loopback name (`127.0.0.0/8`, `::1`, `localhost`, including the `localhost.` trailing-dot and `[::1]` bracketed forms) is refused with `403 forbidden_host`. This stops a DNS-rebinding page from reading the unauthenticated GET endpoints. Two deployments must address the listener by a loopback name (documented, intentional): a reverse proxy or LuCI proxy that preserves the client's `Host` — rewrite it (e.g. `proxy_set_header Host 127.0.0.1`) — and an SSH tunnel addressed by hostname — use `http://localhost:8080` or `http://127.0.0.1:8080`. A non-loopback bind is exempt (the operator opted into network exposure).
- **Non-loopback bind (`allow_non_loopback_api_host`):** with the opt-in the listener answers on that interface, and the daemon logs **one warning at startup** naming the exposure. The GET endpoints above stay unauthenticated unless the D1 opt-ins are set. Failed bearer-token attempts are rate limited per source (see Auth), but use a long, random `api_token`, and keep the opt-in off unless the network path is trusted and firewalled.
- **Concurrency:** applying a policy requires `base_version` equal to the current active version; otherwise `409 version_conflict`. Concurrent writers therefore cannot silently overwrite each other.
- **Invalid policies:** rejected with `422 invalid_policy` before any state change; the active policy is preserved.
- **Recovery procedure (store unusable):** detect with `goshisen_policy_recovery_failures_total{kind=…} > 0` and `GET /v1/policy` (`recovery.failed`); copy the store aside for forensics (`cp -a /var/lib/goshisen …`); publish explicitly — `POST /v1/policy/validate` then `POST /v1/policy` with `"base_version": ""` (or write the policy file and send SIGHUP). The daemon archives the unusable pointer itself, so do **not** delete `active.json` to "reset": a missing pointer while version files exist is corruption like any other (deny-first, unchanged), and only an empty store makes the configured file policy decide.
- **Durability and recovery safety:** policies are stored as immutable versioned files with an atomically-updated active pointer, and the durable active policy is **authoritative** on restart; the configured `policy_file` decides only when the store is genuinely empty (first install). If the store is unusable — corrupt/symlinked pointer or version, a missing pointer while versions exist, invalid YAML, permission failure — the daemon enforces an in-memory **deny-all** policy (`default_action: DROP`, no rules) and never substitutes the configured file, never activates another stored version, and never guesses a "last known good". It logs one ERROR, increments `goshisen_policy_recovery_failures_total{kind="pointer"|` `"read"|"invalid"}` (alert on it), preserves the unusable pointer as `active.json.corrupt-<UTC>` before any replacement, and answers `/readyz` **503** while `/healthz` stays 200 — packets keep being decided by the deny-all policy, so the 503 is a signal to act, not a restart trigger. Recovery ends only on an explicit publish (below). `policy_dir` configures the store. `SIGHUP` reloads the configured policy file through the same durable pipeline as the API (every reload becomes a new store version).
- **Atomic publish:** a policy is only switched after it is fully validated and the store is durable; on any error (invalid YAML, compile failure, store write failure) the previous policy stays active in both the store and the live ruleset. `goshisen_policy_updates_total{outcome="success"|"failure"|"conflict"}` records each attempt.
- **Audit:** every admin action is logged (action, outcome, version); a lockout is logged once as `throttled`, and tokens are never logged.

Example (the sample config ships no token; set one via env for the example):

```bash
export GOSHISEN_API_TOKEN="set-a-real-token"
# Validate first:
curl -s -X POST -H "Authorization: Bearer $GOSHISEN_API_TOKEN" \
  -H 'Content-Type: application/json' \
  -d "{\"policy\": \"$(cat policies/examples/allow-lab.yaml | tr '\n' ' ')\"}" \
  http://127.0.0.1:8080/v1/policy/validate
# Apply (version 1):
curl -s -X POST -H "Authorization: Bearer $GOSHISEN_API_TOKEN" \
  -H 'Content-Type: application/json' \
  -d "{\"policy\": \"$(cat policies/examples/allow-lab.yaml | tr '\n' ' ')\", \"base_version\": \"\"}" \
  http://127.0.0.1:8080/v1/policy
```

## Metrics

Prometheus text metrics at `GET /metrics` (API) and on `metrics_port` (default 9090): packet verdicts by action/protocol/state, backend errors, verdict-latency histogram, active policy version, policy publish outcomes and durable-recovery failures. A listener that cannot bind is logged as unavailable and never stops packet enforcement (the API and metrics ports are best-effort). Labels are bounded enums — no IPs, ports, or flow IDs.

**Upgrade note (v0.2.7):** on releases ≤ v0.2.6 an explicit `metrics_port` value of `0` was ignored (the listener ran on 9090 loopback whenever the daemon ran). Starting with v0.2.7 a `metrics_port: 0` (the packaged OpenWrt default) **disables** the metrics listener, so a Prometheus scrape target on `127.0.0.1:9090/metrics` (and any Grafana dashboard fed by it — `goshisen_packets_total`, `goshisen_queue_overflow_total`, `goshisen_flow_offload_state`, …) stops receiving data after upgrading until the port is set explicitly:

```sh
uci set goshisen.main.metrics_port='9090'   # OpenWrt
# or in the daemon YAML: metrics_port: 9090
/etc/init.d/goshisen restart
```

Set it **before** upgrading to keep the scrape target alive. The API listener has the same semantics (`api_port`); `GET /metrics` on the API port is unaffected by `metrics_port`.

## Flow-offload awareness

nftables flow offloading (software or hardware) makes established flows skip the nftables ruleset entirely, so NFQUEUE never sees them — enforcement does not apply to those flows. The daemon detects this read-only (flowtables + `flow add @ft` / `flow offload` statements) every 10 s, logs a high-severity `WARN`, and exposes the `goshisen_flow_offload_active` gauge. Under the default `offload_policy: warn` it never modifies the user's firewall; the opt-in `enforce` mode deletes the detected flow-offload objects and nothing else.

`offload_policy` (file or `GOSHISEN_OFFLOAD_POLICY`; default `warn`) chooses how the daemon responds:

| Value | Behavior |
| --- | --- |
| `warn` (default) | log the WARN and expose the gauge; readiness unaffected |
| `refuse` | fail startup **before** installing the hook when offloading is detected (fail-closed by absence: the system is left untouched). Exit 1 with an actionable error |
| `readiness` | keep enforcing, but never become ready while offloading is active (`GET /readyz` returns 503); the 10 s watcher drops readiness if offloading appears later and restores it once the ruleset is clean again |
| `enforce` | actively delete the detected flow-offload state (`delete flowtable`, `delete rule … handle …`; no table, chain, or unrelated rule is touched). A verified delete → run + ready; a delete that does not take effect, or an offload state that cannot be proven safe (`unknown`), → **startup fails** (fail-closed). If a gap appears after startup the 10 s watcher re-attempts the delete and, while the state stays `enabled`, `failed`, or `unknown`, `/readyz` returns 503 while the queue keeps enforcing. `allow_bypass: true` downgrades this to `warn` for diagnosis only, so it leaves readiness untouched |

**Readiness is a report, not a packet-path action.** Under `readiness` or `enforce`, a degraded state makes `GET /readyz` answer 503; the queue keeps deciding every packet with the active policy, and only established flows inside an open flow-offload gap bypass it. The 503 is how a supervisor or alert learns the enforcement path cannot be proven intact — it never blocks traffic by itself. `warn` and `refuse` never change readiness, and `allow_bypass` restores that for `enforce`.

## Hook drift

The daemon owns exactly one nftables table, `table inet goshisen`, and installs it in one atomic transaction at startup. Nothing in the kernel reports that table being removed, so a ruleset-wide `nft flush ruleset`, an operator deleting it by name, or another tool editing it takes enforcement away while the daemon keeps running. Every 10 s — the read the flow-offload check already makes, one `nft -a list ruleset`, no extra process — the daemon classifies its own table and exposes `goshisen_hook_present`:

| State | `/readyz` | What the daemon does |
| --- | --- | --- |
| intact | 200 (with the other conditions) | nothing; `goshisen_hook_present 1` |
| absent (deleted, or a ruleset-wide flush) | 503 | reinstalls the table (one `nft -f` transaction), verifies it with a second read, then readiness returns |
| modified (a queue rule, the chain, its policy/priority or the conntrack rule changed) | 503 | same repair: the table is rewritten to the configured ruleset |
| ownership conflict (a chain, rule or set in the table without the daemon's marker comment, or a marker a different version wrote) | 503 | **nothing is written**: it logs an ERROR and waits for an operator — a foreign object in the application's table is a decision the daemon must not overwrite |
| unverifiable (`nft` missing, non-zero exit, timeout, unparsable output) | 503 | nothing is written; the daemon never acts on a state it could not read |

Readiness reflects the **last** evaluation and the daemon looks once per observation interval: between a drift and the next look, `/readyz` can still answer 200 from the previous, intact ruleset. Detection costs up to one interval plus the command, which is what makes the 503 a report rather than a guard.

Repairs are bounded: at most one attempt per observation interval, backing off to one attempt every 300 s, suspended after 20 consecutive failures (readiness stays 503 and an ERROR names the operator action), the `nft` command is killed after 5 s, and logs are rate-limited (one WARN when the hook is lost, one INFO when it is back, one ERROR per backoff ceiling while repair keeps failing). `goshisen_hook_reconcile_total{outcome="success"|"failed"}` counts the attempts; `success` means the verification read proved the repaired table intact and effective.

**What this does not do.** While `table inet goshisen` is gone, packets are not queued at all and whatever rules remain decide them — in `openwrt` scope the application chain's remaining policy is `accept`, so a removed queue rule is fail-open; in `forward-all` scope the forward chain's `policy drop` still drops what the (now missing) queue rules no longer deliver. Detection and repair cannot prevent that window; `/readyz` 503 is how a supervisor or alert learns about it, not a mitigation. The 10 s cadence is a design parameter, not a bound: detection costs an interval plus the `nft` command, and repair is unbounded while it keeps failing. The daemon only ever writes `table inet goshisen` — never firewall4's tables, never a table it cannot prove is its own — and `goshisen hook cleanup` while the daemon runs would be undone by the next repair, so stop the daemon first.

## Queue overflow monitoring

When the kernel's NFQUEUE queue fills up (or the daemon's netlink socket cannot drain it), the kernel drops the excess packets — **it never accepts them**: the daemon never sets the kernel's fail-open flag. Dropped packets therefore never bypass the firewall.

The daemon polls `/proc/net/netfilter/nfnetlink_queue` (the queue lives in the daemon's network namespace) once per second and:

- records `goshisen_queue_overflow_total{cause="kernel_drop"}` (queue-full drops) and `{cause="user_drop"}` (netlink unicast failures) for both queues it binds — `queue_num` (IPv4) and `queue_num+1` (IPv6) — each with its own baseline, so one family's overflow is never invisible or double-counted;
- exposes `goshisen_queue_stats_available` (1 while the statistics can be read) and `goshisen_queue_stats_read_errors_total{phase="initial"|"poll"}`, so "no drops" and "not measuring" are distinguishable; an unreadable statistics file is retried with a bounded backoff, never ends monitoring permanently, and never affects enforcement or readiness;
- logs a `WARN` line with the drop counters (rate-limited to one per 10 s).

Queue statistics are only available when the kernel exposes the proc file; otherwise monitoring is disabled quietly. `queue_maxlen` configures the queue depth (smaller spills sooner — useful for validation/testing).

## Policy files

The policy YAML schema and semantics are specified in `docs/design/architecture.md` §4–§5. Current matchers:

- `id` (required, unique), `action` (`ACCEPT`/`DROP`), `protocol` (`tcp`/`udp`/`any`), `src`/`dst` (IPv4 CIDR, bare address, or `any`), `src_port`/`dst_port` (single port or inclusive `lo:hi`, only with an explicit protocol), `state` (`NEW`, `ESTABLISHED`, `RELATED`, `INVALID`), `log`, `description`.
- Rules are ordered; the first match decides. If nothing matches, `default_action` applies (default `DROP`).
- **Stateful semantics:** the kernel's conntrack metadata decides a packet's state and direction. `NEW` packets are the acceptance event; `ESTABLISHED`/`RELATED` only match connections the policy already accepted (an accepted-tracking set records them). Reply/smuggling traffic for unaccepted connections is dropped even if the tuple matches.
- Unknown fields, duplicate IDs, malformed CIDRs/ports, invalid states, and port matchers without a protocol are compile errors. `in_iface`/`out_iface` remain reserved and rejected.
- **`log: true`:** emits one `INFO` line (`msg="policy match (log: true)" rule=… action=… src=… dst=… src_port=… dst_port=…`) per matched **flow** — the first packet of each 5-tuple, with both directions sharing one key. It is **best-effort under a flood of new flows**: the audit table holds at most 4096 flows per rule and expires entries after 5 minutes, so a source that keeps minting new 5-tuples can evict flows that were never audited (at most ~13.7 lines/s sustained per rule). Raise `log_level` above `info` to suppress these lines; nothing else is logged per packet.
- Check a policy without applying it: `goshisen policy validate --policy-file policies/examples/allow-lab.yaml`.
- Simulate with state: `goshisen policy simulate --state established ...` (default: stateless). `simulate` builds no accepted set, so an `ESTABLISHED`/`RELATED` rule cannot match there for any input: it requires a connection the daemon's own path accepted earlier. Use `--state new` to check the rules that accept a connection; the reply rule is reachable only in the running daemon.

## Examples

```bash
# Validate without running:
goshisen -c configs/goshisen.yaml config check

# Use flags alone (no config file), leaving log level at default:
goshisen --interface eth0 --policy-file policies/default/deny-all.yaml

# Environment + file mix:
GOSHISEN_LOG_LEVEL=debug GOSHISEN_LOG_JSON=true \
  goshisen -c configs/goshisen.yaml

# Inspect effective config and sources:
goshisen -c configs/goshisen.yaml config show

# Validate a policy and see the compiled rules:
goshisen policy validate --policy-file policies/examples/allow-lab.yaml

# Preview the publish the daemon would perform (reads the store, writes nothing):
goshisen policy dry-run --policy-file policies/examples/allow-lab.yaml \
  --policy-dir policy_store
#   policy .../allow-lab.yaml: valid, N rule(s), default action DROP
#   dry-run: would publish version 2 (active: 1)
#   rules: 1 -> 2 (+1)
#   default action: DROP -> DROP
#   target: .../policy_store/2.yaml (version 2) — nothing written

# Simulate a TCP packet to port 80 (NEW, so the allow-http rule matches):
goshisen policy simulate --policy-file policies/examples/allow-lab.yaml \
  --protocol tcp --state new --src 10.0.0.5 --dst 10.0.0.2 --dest-port 80
#   verdict: ACCEPT
#   matched rule: allow-http

# Simulate a packet no rule matches (default action):
goshisen policy simulate --policy-file policies/examples/allow-lab.yaml \
  --protocol udp --state new --src 10.0.0.5 --dst 10.0.0.2 --dest-port 9999
#   verdict: DROP
#   matched rule: (default)
```
