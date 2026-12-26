#!/bin/sh
# Prepared for one NEW standard GitHub-hosted Ubuntu VM; does not launch Chrome.
set -eu
umask 077
die() { printf '%s\n' "$1" >&2; exit 1; }
[ "$#" -eq 1 ] || die 'trusted_node_path_required'
[ "$(id -u)" -eq 0 ] || die 'runner_administrator_required'
. /etc/os-release
[ "$ID" = ubuntu ] && [ "$VERSION_ID" = 24.04 ] || die 'requires_ubuntu2404'
[ "$(uname -m)" = x86_64 ] || die 'requires_x86_64'
[ "$(cat /proc/1/comm)" = systemd ] || die 'requires_systemd'
if systemd-detect-virt --container --quiet; then die 'container_not_supported'; fi
for controller in memory pids cpu; do grep -qw "$controller" /sys/fs/cgroup/cgroup.controllers || die 'cgroup_controller_unavailable'; done
for path in /opt/h40-anon /var/lib/h40-anon /etc/systemd/system/h40-anon.service; do [ ! -e "$path" ] || die 'dedicated_paths_in_use'; done
if getent passwd h40-anon >/dev/null; then die 'dedicated_user_in_use'; fi
h40_node=$(readlink -f -- "$1")
case "$h40_node" in /opt/hostedtoolcache/node/*/x64/bin/node|/usr/local/bin/node|/usr/bin/node) ;; *) die 'node_path_not_supported';; esac
[ "$(stat -c %u "$h40_node")" = 0 ] || die 'node_not_root_owned'
# The official runner image makes /usr/local/bin world-writable for npm tools.
# Admit that known stock input only here, then freeze a separate root-owned copy.
# No original runner permission is changed; the service never executes this path.
case "$(stat -c %a "$h40_node")" in 755|555|777) ;; *) die 'node_mode_not_supported';; esac
h40_node_sha=$(sha256sum -- "$h40_node")
h40_node_sha=${h40_node_sha%% *}
"$h40_node" -e 'if(Number(process.versions.node.split(".")[0])<20)process.exit(1)' || die 'node20_required'
cd "$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)"
sha256sum --strict --check SHA256SUMS >/dev/null || die 'source_checksum_mismatch'
"$h40_node" -e 'if(!require("./run-once.cjs").verifyInputs())process.exit(1)' || die 'source_or_dependency_mismatch'
useradd --system --user-group --create-home --home-dir /var/lib/h40-anon --shell /usr/sbin/nologin h40-anon
chmod 0700 /var/lib/h40-anon
install -d -m 0755 /opt/h40-anon /opt/h40-anon/lab /opt/h40-anon/node_modules
install -m 0755 "$h40_node" /opt/h40-anon/runtime-node
[ "$(stat -c %u /opt/h40-anon/runtime-node)" = 0 ] || die 'owned_node_uid_mismatch'
[ "$(stat -c %a /opt/h40-anon/runtime-node)" = 755 ] || die 'owned_node_mode_mismatch'
h40_copy_sha=$(sha256sum /opt/h40-anon/runtime-node)
h40_copy_sha=${h40_copy_sha%% *}
h40_after_sha=$(sha256sum -- "$h40_node")
h40_after_sha=${h40_after_sha%% *}
[ "$h40_node_sha" = "$h40_copy_sha" ] && [ "$h40_node_sha" = "$h40_after_sha" ] || die 'node_changed_during_copy'
for source in package.json package-lock.json lab-manifest.json preflight.cjs run-once.cjs h40-anon.service; do install -m 0644 "$source" "/opt/h40-anon/$source"; done
for source in fixture.cjs fixture.test.cjs launch-diagnostics.cjs launch-diagnostics.test.cjs request-evidence.cjs request-evidence.test.cjs verdict.cjs verdict.test.cjs; do install -m 0644 "lab/$source" "/opt/h40-anon/lab/$source"; done
# npm ci happened without scripts in the unprivileged workflow setup step.
# Copy its exact two locked modules with readable root-owned destination modes.
(umask 022; cp -R -- node_modules/playwright node_modules/playwright-core /opt/h40-anon/node_modules/)
/opt/h40-anon/runtime-node -e 'const fs=require("node:fs"),p=require("/opt/h40-anon/preflight.cjs");fs.writeFileSync("/opt/h40-anon/host-facts.json",JSON.stringify(p.collectHostFacts()),{flag:"wx",mode:0o644});'
chmod 0644 /opt/h40-anon/host-facts.json
systemd-analyze verify /opt/h40-anon/h40-anon.service
install -m 0644 /opt/h40-anon/h40-anon.service /etc/systemd/system/h40-anon.service
systemctl daemon-reload
printf '%s\n' 'prepared_not_started'
