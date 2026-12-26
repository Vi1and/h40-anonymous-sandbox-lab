# Scope: independent anonymous GitHub Actions lab

Local preparation only until the owner explicitly approves publishing this isolated source set. Never publish the parent project or account data. A real run may use only standard `ubuntu-24.04` GitHub-hosted VM compute in a public dedicated test repository, manual workflow dispatch, run attempt1. No private/billable/larger runner, Docker job, schedule, automatic retry or existing application repo.

The eight derived lab files differ from the historical lab only in fixed Google Chrome executable/helper paths and matching path assertions. Preserve its guards, verdicts, network allowlist, timeouts and sandbox option. Historical lab/native-VM package/Cloud/r5/Desk remain untouched.

The sole browser executor is the dedicated system service on the NEW ephemeral runner: nonroot, NoNewPrivileges, no capabilities, private loopback-only network, read-only source, bounded cgroup and one exclusive marker. Use the runner's stock packaged Google Chrome and stock AppArmor profile unchanged. Do not repair helper ownership/mode, change sysctl/AppArmor/seccomp/TLS/CA, use disable-sandbox flags, fall back to another executor or launch root Chrome. Bare `unshare` is not a gate for the separately attached stock Chrome AppArmor profile.

No accounts, profiles, credentials, ENV dumps, Microsoft/Roblox operational endpoints, cart/Prepare/payment, MFA/CAPTCHA, r5 reuse, goals or production changes. Publish only finite evidence; raw browser stderr, headers, bodies, request IDs and unknown fields stay discarded. A launch option or wrapper exit0 alone proves nothing. Real Linux compatibility remains unknown until the full localhost verdict and cleanup are confirmed.
