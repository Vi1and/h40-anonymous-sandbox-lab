# H40 r2: Chrome/helper metadata only

The owner authorizes publication of r2 and ONE free manual metadata-only run on a new standard GitHub-hosted Ubuntu24.04 VM. Chromium must NOT run. The published r1 archive/run51944093041 remain historical and spent. Current readiness checks and all eight historical lab files stay unchanged.

`preflight.facts.fileMetadata.chrome` and `.helper` now include explicit observation/read status, lstat type, bounded numeric UID/GID, four-digit octal permission bits, expected metadata and finite mismatch reasons. Unknown/legacy/unreadable facts remain null/unknown. A symlink is identified without resolving its target. No path, owner name, target, raw error or arbitrary fields are published. The existing rootFile predicates and readiness checks do not use these diagnostic annotations: mode0777 still blocks. Diagnostics describe a predicate mismatch, not a proven OS denial or the actual metadata of the already completed r1 run.

The workflow verifies checksums, runs only pure `metadata-only.test.cjs`, prepares the protected service and starts it once. There is NO npm install, browser download, Playwright import, fixture, localhost web server or old runner in the executed graph. The service imports `metadata-once.cjs`, Node builtins and hash-verified `preflight.cjs` only. Preflight uses fixed read-only file/package/profile/systemd queries; no Chrome or bare unshare command. Historical runner/lab/package files are source references and are not installed into the metadata service.

Collection completion and complete file metadata are separate from `preflight.ready`. Fully observed0777 is diagnostic evidence despite readiness rejection. A known missing/access-denied observation can complete collection with incomplete metadata. `verified`, `barrierVerified`, `browserLaunchPermitted` and `browserAttempted` always remain false, including when preflight.ready is true. Exit0 means collection completed, never a browser-barrier or Commerce PASS. Original file permissions and readiness checks are not repaired or relaxed.

Active pure checks: `node --test metadata-only.test.cjs`. Existing pure metadata/regression tests remain local checks. The nonroot/NNP1/cap0/private-loopback/read-only/cgroup controls and public-standard/manual/attempt1/5min/no-cache/no-artifact workflow policy below are preserved. No new login, payment, r5 reuse, working-session change, second dispatch or marker reset is authorized.

## Historical full-barrier reference, not the r2 execution path

Prepared for one manual GitHub Actions run. Not published, not executed on Linux, and not a claim that sandbox compatibility is already proven.

## Why this runtime

The standard GitHub-hosted `ubuntu-24.04` runner is a fresh VM; the single-CPU/slim exception is not used. Standard compute in public repositories is free. Private repository usage depends on included quota and can be billed, so this workflow refuses private repositories before allocating a runner. No larger runners, artifact upload, cache, custom image, prebuild, schedule, matrix or automatic retry is configured. The finite report is stored only in the job log/summary, which do not count as artifact storage.

- https://docs.github.com/en/actions/concepts/runners/github-hosted-runners
- https://docs.github.com/en/billing/concepts/product-billing/github-actions
- https://github.com/actions/runner-images/blob/main/images/ubuntu/Ubuntu2404-Readme.md

The stock Google Chrome package is selected at `/opt/google/chrome/chrome`, with its existing Ubuntu AppArmor profile. The runner's separate Chromium snapshot is not the selected executable. No profile, sysctl, helper, permissions, seccomp, TLS or sandbox settings are relaxed. A bare `unshare` probe is not a gate here: it runs in a different AppArmor context from Chrome, so its refusal would not establish Chrome's failure.

- https://documentation.ubuntu.com/release-notes/24.04/#unprivileged-user-namespace-restrictions
- https://playwright.dev/docs/api/class-browsertype#browser-type-launch-option-chromium-sandbox

## Exact publication scope

Only this directory's reviewed manifest files belong in the dedicated repository. The archive excludes parent project files, Microsoft/Roblox integrations, provider SDK, account/profile/session material, cookies, credentials, ENV files, historical runs, payment/cart endpoints, and local node_modules. The test form uses an invented shape and two own localhost origins. No account login is possible through this test.

`lab/` derives from the earlier anonymous fixture. Its request guards, ACK/Origin/frame correlation, verdict and limits are retained; only fixed browser/helper paths and corresponding test expectations are adapted for the stock Ubuntu Chrome package. Historical source and VM packages remain unchanged. Exact hashes and provenance are recorded in the source manifests.

Publishing these source files is an explicit separate owner decision. Do not copy the repository's parent directory or reuse a working application's repository. No permission to publish the main project is implied.

## Run contract

After publication approval, use the already connected GitHub account to create a dedicated public repository containing exactly the manifest files, then manually dispatch `H40 anonymous localhost sandbox barrier` once. The existing GitHub connection does not authorize or require another account login. If the browser requests sign-in or reauthentication, stop and report it.

The workflow accepts only its first run attempt (`github.run_attempt == '1'`). Do not use Re-run, new dispatches or alternate executors to repeat a blocked test without a concrete new fact and review. Execution is capped at five minutes. The VM is ephemeral; this is a compatibility experiment, not persistent application hosting.

Dependencies are Playwright/core1.62.1 via a pinned npm lockfile, `npm ci --ignore-scripts --omit=optional`, strict TLS, and no browser download. Setup installs the reviewed source as root-owned data and copies the runner's stock Node>=20 binary for a fixed service executable. GitHub's image installer makes `/usr/local/bin` writable: this known stock input is admitted only at an explicit supported path with root ownership, then copied immediately into a root-owned0755 file under a protected directory; source-before/source-after/copy hashes must agree. The original runner permissions are not changed. This trusts the fresh hosted image; it is not an independent Node release-signature audit. It creates a new dedicated local system user; no existing browser or user session is used.

The service runs nonroot with NoNewPrivileges, no capabilities, read-only source/system files, private temporary storage, a private loopback-only network, and bounded cgroup resources. It claims one attempt before testing and launches at most one anonymous Chrome with `chromiumSandbox:true`. No outgoing provider traffic is permitted. Browser stderr and arbitrary fields are not published.

The host setup, AppArmor/package metadata and actual service context must pass their checks. Missing/unknown metadata is a blocked result, not a reason to modify host policies. After a namespace/service/launch failure, preserve finite diagnostics and stop. A Node exit0 alone is not acceptance. Missing result/OOM/timeout remains unverified with cleanup unknown; do not infer payment or authorization outcomes.

## Acceptance boundary

Require `local_abort_confirmed` with matching child frame, parent Origin, body-presence metadata and abort ACK; exactly two document GETs, one synthetic POST, zero POST/canary deliveries, both guards, no handler errors, and confirmed cleanup. A successful launch with the sandbox option does not independently audit every Chromium sandbox layer. The result only establishes this anonymous barrier on the observed runner image.

This package never signs into Microsoft/Roblox, replays a historical preview, opens a payment session, sends a cart PUT or purchases anything. A fresh Commerce authorization/quote experiment is a separate later milestone.
