#!/bin/sh
# Future NEW ephemeral VM only. No stock protection, browser or package changes.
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
for path in /opt/h40-metadata-r6 /var/lib/h40-metadata-r6 /etc/systemd/system/h40-metadata-r6.service; do
  [ ! -e "$path" ] && [ ! -L "$path" ] || die 'dedicated_paths_in_use'
done
if getent passwd h40-metadata-r6 >/dev/null; then die 'dedicated_user_in_use'; fi
h40_node=$(readlink -f -- "$1")
case "$h40_node" in /opt/hostedtoolcache/node/*/x64/bin/node|/usr/local/bin/node|/usr/bin/node) ;; *) die 'node_path_not_supported';; esac
[ "$(stat -c %u "$h40_node")" = 0 ] || die 'node_not_root_owned'
case "$(stat -c %a "$h40_node")" in 755|555|777) ;; *) die 'node_mode_not_supported';; esac
h40_node_sha=$(sha256sum -- "$h40_node"); h40_node_sha=${h40_node_sha%% *}
cd "$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)"
sha256sum --strict --check SHA256SUMS >/dev/null || die 'source_checksum_mismatch'
[ "$(sha256sum collect-machine.cjs | cut -d ' ' -f 1)" = 145db3e94b7891babc4d34c21a5e8b46369c65ce182bf30e764757b6eb739408 ] || die 'collector_identity_mismatch'
[ "$(sha256sum bounded-hash.cjs | cut -d ' ' -f 1)" = 5dc5b0ea2809036edfd4971ac6f27ceb2bcd6dcd66804ab4d7326585bccf656f ] || die 'hash_module_identity_mismatch'
useradd --system --user-group --no-create-home --home-dir /var/lib/h40-metadata-r6 --shell /usr/sbin/nologin h40-metadata-r6
install -d -m 0755 /opt/h40-metadata-r6
install -m 0755 "$h40_node" /opt/h40-metadata-r6/runtime-node
[ "$(stat -c %u /opt/h40-metadata-r6/runtime-node)" = 0 ] || die 'owned_node_uid_mismatch'
[ "$(stat -c %a /opt/h40-metadata-r6/runtime-node)" = 755 ] || die 'owned_node_mode_mismatch'
h40_copy_sha=$(sha256sum /opt/h40-metadata-r6/runtime-node); h40_copy_sha=${h40_copy_sha%% *}
h40_after_sha=$(sha256sum -- "$h40_node"); h40_after_sha=${h40_after_sha%% *}
[ "$h40_node_sha" = "$h40_copy_sha" ] && [ "$h40_node_sha" = "$h40_after_sha" ] || die 'node_changed_during_copy'
/usr/bin/env -i PATH=/usr/bin:/bin /opt/h40-metadata-r6/runtime-node -e 'if(Number(process.versions.node.split(".")[0])!==22)process.exit(1)' || die 'existing_node22_required'
for source in collect-machine.cjs bounded-hash.cjs h40-metadata-r6.service; do
  install -m 0644 "$source" "/opt/h40-metadata-r6/$source"
  h40_before=$(sha256sum "$source"); h40_before=${h40_before%% *}
  h40_after=$(sha256sum "/opt/h40-metadata-r6/$source"); h40_after=${h40_after%% *}
  [ "$h40_before" = "$h40_after" ] || die 'copied_source_mismatch'
done
systemd-analyze verify /opt/h40-metadata-r6/h40-metadata-r6.service
install -m 0644 /opt/h40-metadata-r6/h40-metadata-r6.service /etc/systemd/system/h40-metadata-r6.service
systemctl daemon-reload
printf '%s\n' 'prepared_not_started'
