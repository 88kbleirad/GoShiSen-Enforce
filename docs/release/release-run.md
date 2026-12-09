# Release-run wrapper (`scripts/release-run.sh`, P3.11 / issue #142)

One script for a whole release run: pre-tag gate → tag → release workflow →
post-tag pin PR → apk build A/B → manifest + pin gates → unsigned VM smoke →
draft upload → production apk signing → signed smoke/attach → publish flip →
post-publish sweep.

**Status: both modes implemented.** `--dry-run` prints the plan and executes
nothing. `--execute` runs the steps whose owner is `agent`, then stops at the
first `maintainer` step (needs credentials/settings) or `manual` step (needs the
interactive lab) with the exact commands to run, and records one evidence file
per run.

## Usage

```sh
# plan only
scripts/release-run.sh --tag vX.Y.Z --dry-run

# run what needs no credential, then hand over the gated steps
scripts/release-run.sh --tag vX.Y.Z --execute \
  [--from-step N] [--repo DIR] [--go-root DIR] [--apk-tool PATH] [--out DIR] \
  [--assets-dir DIR] [--evidence-dir DIR] [--repo-slug OWNER/NAME]
```

| exit | meaning |
| --- | --- |
| 0 | dry-run printed, or every `agent` step completed |
| 1 | a step failed (fail-closed; later steps do not run) |
| 2 | usage (missing or conflicting arguments) |
| 4 | tag rejected by `scripts/validate-release-tag.sh` (S-003) |
| 5 | stopped at a `maintainer` step — run the printed commands, then re-run with `--from-step <next>` |
| 6 | stopped at the `manual` step (step 7, the lab smoke) |
| 7 | a step needs an input you did not pass (a `<placeholder>` would have been executed); nothing was run for that step |
| 8 | preflight failed: dirty tree, not on `main`, or `main` ≠ `origin/main` |

The tag name is validated **before** it is used anywhere: the printed commands
interpolate it, so a specially-named tag must not reach a shell.

## The plan

| # | step | owner | mutates |
| --- | --- | --- | --- |
| 1 | tag-name guard + F-01 pre-tag gate (`scripts/release-pretag-check.sh`) | agent (runs) | no |
| 2 | annotated tag + push | maintainer | yes |
| 3 | release workflow `validate`→`build`→`sign` (draft, `environment: signing` approval) | maintainer | yes |
| 4 | post-tag pin PR (`openwrt/Makefile` only) | maintainer | yes |
| 5 | `scripts/check-apk-build-pin.sh` (the build commit must pin the tag commit), then apk build A/B at the **post-tag pin commit** (`scripts/build-apk-release.sh --tag <T> --commit <pin>`), compared by `check-apk-build-manifest.sh --compare` | agent (runs) | yes |
| 6 | `check-apk-build-manifest.sh` + `release-pin-gate.sh --manifest` | agent (runs) | no |
| 7 | unsigned VM smoke (privileged QEMU lab) | **manual** | yes |
| 8 | upload the unsigned apk into the draft | maintainer | yes |
| 9 | `apk-sign.yml` production dispatch (run waits on a `signing` deployment approval) | maintainer | yes |
| 10 | signed VM smoke + attach the signed apk + notes | maintainer | yes |
| 11 | publish flip (`gh release edit --draft=false`) | maintainer | yes |
| 12 | post-publish sweep (`verify-release-assets.sh` + unauthenticated API check) | agent (runs) | no |

Steps 1, 5, 6 and 12 are run by `--execute`; every other step stops the run with
its exact command block (exit 5 or 6). Resume with `--from-step N`, which records
the skipped prefix as `skipped` in the evidence.

### Hard stops (never crossed automatically)

* step 1 fails — pre-tag gate red → **no tag**;
* step 5 produces non-identical A/B hashes → no gate, no upload, no signing;
* step 6 fails — manifest or pin/version gate red → no upload, no signing;
* any failing step stops the run; a later step never “carries on”.

## Evidence

`--execute` writes **one evidence file per run** at
`$HOME/release-evidence/<tag>-<UTC>/run.md` (override with `--evidence-dir`):
a table of `step | owner | status | exit | output sha256` plus, per step, the
tail of its output; the raw output of each run step is kept next to it as
`outputs/NN-step.log`. The default deliberately lives **outside** the worktree —
step 1's F-01 gate requires the tree to be exactly a commit, so evidence written
into the repo would block the tag it is meant to record.

## Where the plan comes from

Codified from the v0.2.9 run, not invented: `docs/release/v0.2.9-notes.md`
(“Reproduction”), `docs/release/v0.2.9-apk-build-recipe.md` §9,
`docs/release/release-pin-gate.md`, `docs/release-checklist.md`
§ *Release mechanics* / *Post-release verification*, and the dispatch inputs of
`.github/workflows/release.yml` + `apk-sign.yml`.

Two steps are honest about gaps instead of inventing commands:

* step 7 is `manual`: the v0.2.9 VM smoke was driven by `run-029-smoke.sh`, a
  handoff script that is **not** committed (v0.2.9 §9 says so), so the wrapper
  prints the committed lab surface (`scripts/openwrt-lab.sh`) and waits;
* the input flags (`--go-root`, `--apk-tool`, `--out`, `--assets-dir`) replace
  the `<placeholder>`s of a plan whose values are not known yet; `--execute`
  refuses to run a step whose block still holds one.

### `--apk-tool` (steps 6 and 12)

Step 6's gates read the payload back out of the built apk. An apk v3 package is
not a tar (`tar tf` fails), so the gates need an executable apk-tools v3 binary
and the host usually has no `apk`; without it they fail *after* the ~30 min A/B
build. Step 12 runs the full-release verifier, which makes the same apk check on
the published asset, so it needs the same binary; its block carries the same
guard/export as step 6. The pinned SDK image carries one — copy it out
(~144 MB):

```sh
digest="$(grep -m1 -oE 'image:[[:space:]]*openwrt/sdk@sha256:[0-9a-f]{64}' \
  .github/workflows/apk-sign.yml | grep -oE 'sha256:[0-9a-f]{64}')"
mkdir -p /data/apk-tool
docker run --rm -v /data/apk-tool:/dst --entrypoint sh \
  "openwrt/sdk@$digest" -c \
  'mkdir -p /dst/bin && cp /builder/staging_dir/host/bin/.apk.bin /dst/bin/ && cp -a /builder/staging_dir/host/lib /dst/lib'
printf '%s\n' '#!/bin/sh' 'D="$(cd "$(dirname "$0")" && pwd)"' \
  'exec "$D/lib/ld-linux-x86-64.so.2" --library-path "$D/lib" "$D/bin/.apk.bin" "$@"' \
  > /data/apk-tool/apk
chmod +x /data/apk-tool/apk
/data/apk-tool/apk --version       # apk-tools 3.0.5, compiled for x86_64
```

Do not copy `/builder/staging_dir/host/bin/apk` alone: it is a 224-byte wrapper
that execs the loader with `LD_PRELOAD=.../runas.so`.

### The notes placeholder gate (steps 10 and 11)

`docs/release/<tag>-notes.md` becomes the published body (step 10 writes it into
the draft, step 11 flips the draft). While it is still a pre-tag draft it carries
fill placeholders — the `<...>` marker and the named values `<tag commit>`,
`<tag object>`, `<pin commit>`, `<pin pr>`, `<pin merged>`, `<derived>`. Both
steps run `scripts/check-release-notes-placeholders.sh docs/release/<tag>-notes.md`
**before** they mutate anything (step 10 before the upload, step 11 before the
flip), so an unfilled body cannot become the immutable published body. The
definition is deliberately narrow: any other angle-bracket text — `<out>`,
`<dir>`, `<scratch-A>`, `<label>`, `<tag>` in examples, or
`` `0:0:<IPv4 destination>::/64` `` / `` `<apk> <sha256>` `` in inline code — and
anything inside an HTML comment is allowed.
`tests/ci/release-notes-placeholder-test.sh` pins both directions.

### The step-10 verdict file (step 11's gate)

Step 11 refuses to publish until the run's evidence dir holds a step-10 verdict
for the tag being published. **Nothing printed by this wrapper writes that
file**: the only writer is the lab harness
`scripts/openwrt-upgrade-e2e.sh`, at the end of a run in which every counted
check passed. Pasting the printed step-10 and step-11 blocks therefore cannot
open the gate.

```
<evidence-dir>/step10-verdict.txt
```

`key=value`, one field per line, all required by `check`:

```
verdict=PASS
tag=v0.2.10
apk=goshisen-0.2.10-r1.apk
apk_sha256=<64 lowercase hex — the signed apk file, i.e. what is published>
apk_created=<UTC ISO-8601>
checks_passed=48              # == checks_total, > 0
checks_total=48
probes_leaked=0               # must be 0
probes_total=60               # > 0
payload_crosscheck=done       # the run's payload-vs-apk cross-check actually ran (must be done)
harness_sha256=<sha256 of scripts/openwrt-upgrade-e2e.sh>
evidence_sums_sha256=<sha256 of the evidence dir's SHA256SUMS>
signature_mode=trusted-anchor # the apk was installed without --allow-untrusted
smoke_started=<UTC ISO-8601>
recorded_at=<UTC ISO-8601, later than apk_created>
```

Produce it by exporting both variables to the lab run; `RELEASE_VERDICT_SUMS`
defaults to the `SHA256SUMS` next to the verdict file, and a run with
`--allow-untrusted` refuses to write a verdict. `payload_crosscheck` records
whether the run's payload-vs-apk cross-check actually executed (it needs the
SDK's `apk` tool, so a host without it skips the check and never counts it);
`check` requires `done`, so such a run cannot open the gate:

```sh
RELEASE_VERDICT_FILE="$EVID/step10-verdict.txt" RELEASE_VERDICT_TAG=v0.2.10 \
  scripts/openwrt-upgrade-e2e.sh --old-apk ... --new-apk <SIGNED_APK> --anchor ...
```

Step 11 runs `scripts/release-verdict.sh check --file ... --tag ... --apk ...
--harness scripts/openwrt-upgrade-e2e.sh --evidence-sums "$EVID/SHA256SUMS"`
first, then compares the draft's apk digest with the recorded sha256, then the
draft's asset names with a one-name-per-line list (`jq --rawfile`), and only
then flips `draft=false`. A missing field, `verdict=FAIL`, another tag or
sha256, `checks_passed != checks_total`, any leaked probe,
`signature_mode != trusted-anchor`, a harness/evidence hash that does not match
the files, or a `recorded_at` that is not later than `apk_created` stops the
block before any `gh release edit`.

This is a guard against mistakes by the maintainer, **not a security control**:
the file lives on the host and anyone with access there can write one.

Upload blocks require the release to remain a draft. Step 3 approves the
selected tag's push run before waiting for completion. Step 9 requires an
explicit `SIGN_RUN_ID`, never the newest run. It checks workflow, event, branch,
head commit and the structured display title containing mode, tag, source
commit and unsigned APK hash. Old runs without this identity fail closed. The
dispatched run waits for a deployment approval in the `signing` environment
before the `sign` job starts, so step 9's `gh run watch` blocks — printing
nothing — until a maintainer approves it from the run page.
Keep the captured `SIGN_HEAD` when continuing after dispatch; if main moved,
review rather than weakening the comparison.

Timestamps must be real UTC dates with
`apk_created <= smoke_started <= recorded_at <= now`, with recording strictly
later than creation. The schema and positive-count rule are unchanged. The
harness additionally requires every planned probe row in order, without
duplicate sequence numbers, and binds served, guest and recorded APK bytes.

Historical verdicts remain bound to their archived harness. Check old evidence
against that exact archived script, not the changed checkout. The current
step-11 harness-hash comparison intentionally rejects a verdict for an older
script: never rewrite the verdict or imply that old smoke exercised new code.
The maintainer must explicitly decide how to handle that evidence before
publication. A write-token holder can bypass this wrapper entirely.

## Verification

```sh
bash tests/ci/release-run-test.sh     # RELEASE-RUN-TEST-PASS
```

The test pins both contracts — every step and its commands, the S-003 guard, the
dry-run writing nothing — and drives `--execute` against scratch git fixtures
(`--repo`): preflight refusals (dirty tree, wrong branch), the F-01 gate failing
without tagging anything, the run stopping at step 2 with the step-1 output
sha256 recorded, `--from-step` resume marking the prefix `skipped`, and a step
with missing inputs never running. It runs in CI as
`release-run (P3.11)`.
