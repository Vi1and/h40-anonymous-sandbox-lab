# H40 r7: prepared read-only machine metadata

This is a local review package. No push, publication or CI run has been performed. The owner must explicitly approve the exact source set and one future manual run before either action.

The collector, bounded hashing module and four synthetic test/support files are byte-for-byte copies of the reviewed R7 slice. The executed collector graph contains only the two runtime modules and Node builtins. Synthetic tests additionally use synthetic-io.cjs; those tests do not inspect the user's machine. No browser, helper, installer, historical preflight, preview bundle or provider implementation is included.

R7 permits up to 1024 registered trigger-handler records and 256 records for each other directory role, sharing the unchanged 1536 directory-record budget. Listing 16384, public JSON 512 KiB and reviewed per-file read bounds remain unchanged. Omitted records are never observed/opened and keep collection incomplete. The fixed dpkg coordination Lock receives stable lstat metadata only: no open/read, null content hash, contentReadAttempted=false, contentState=not_read and lockState=unknown. Missing, symlink, unavailable, malformed or changing Lock metadata keeps collection incomplete. Stable Lock metadata does not establish that the lock is free.

The future workflow targets a standard ubuntu-24.04 GitHub-hosted runner in the existing dedicated PUBLIC lab repository. It has no inputs or automatic triggers. Both run_number=1 and run_attempt=1 are required for this new workflow file, so a rerun or second dispatch does not allocate the metadata job. A failed or incomplete first run must be reviewed; do not reset markers or rename the workflow to obtain another attempt.

The reviewed checkout pin is unchanged from r2. The runner's existing Node is copied into a new root-owned 0755 file and its before/copy/after hashes must match. Root executes only this sealed copy with an empty environment for the Node 22 check and result reading. There is no setup-node, package/browser download or npm install. Setup creates only the dedicated account, service, source/runtime copy and service state. Existing stock permissions, package registries, AppArmor, sysctls, seccomp, TLS and CA remain unchanged.

The collector runs once as a new nonroot system service with NoNewPrivileges, no capabilities, private loopback-only network, read-only source, private temporary space and bounded resources/time. A noclobber spent marker is created before the collector starts; an existing marker cannot be reset. The result is a new mode-0600 service-owned file. Missing or unknown inventory stays diagnostic evidence, including unreadable or symlink targets; no chmod or repair fallback exists.

`collectionComplete` describes observations only. `installationAllowed`, `installationPerformed`, `browserLaunchPermitted`, `browserAttempted`, `commerceReady`, `quoteVerified`, `runtimeIdentityVerified` and `freshVmVerified` remain false. A file hash does not audit scripts or dependencies. The collector does not establish a safe installation plan, browser sandbox compatibility, Microsoft authentication or a fresh 80 Robux quote.

The future result is read from the job log and bounded job summary. No artifact/cache upload is configured. The collector caps stdout at 512 KiB; the report step accepts only bounded regular JSON with all permission flags false. Unknown collection may exit nonzero while still publishing safe diagnostic JSON. Missing/invalid output produces a fixed unavailable report. Raw stderr and system journals are never exported.

The workflow file uses JSON syntax, a strict subset of YAML, to permit local syntax validation with Node alone. Local verification uses the copied pure tests, package-safety.test.cjs, source checksums and `bash -n` parsing. No Linux service or collector CLI is run during local verification.

Only the 13 files listed in source-manifest.json plus its two integrity files belong in a future source push. Local validation output and the source ZIP are review artifacts, not extra workflow payload. Preserve frozen R6, the original R7 slice, every earlier package and all spent-run evidence.
