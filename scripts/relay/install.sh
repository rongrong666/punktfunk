#!/usr/bin/env bash
set -euo pipefail

if [[ ${EUID} -ne 0 ]]; then
    echo "run as root: sudo $0 [path/to/pf-relay]" >&2
    exit 1
fi

binary=${1:-pf-relay}
if [[ ! -f ${binary} ]]; then
    echo "relay binary not found: ${binary}" >&2
    exit 1
fi

install_dir=/opt/punktfunk-relay
env_file=/etc/punktfunk-relay.env
service_file=/etc/systemd/system/punktfunk-relay.service

install -d -m 0755 "${install_dir}"
install -m 0755 "${binary}" "${install_dir}/pf-relay"

if [[ ! -f ${env_file} ]]; then
    if [[ -z ${PUNKTFUNK_HUB_TOKEN:-} ]]; then
        PUNKTFUNK_HUB_TOKEN=$(openssl rand -hex 32)
    fi
    if [[ -z ${PUNKTFUNK_ADMIN_TOKEN:-} ]]; then
        PUNKTFUNK_ADMIN_TOKEN=$(openssl rand -hex 32)
    fi
    install -m 0600 /dev/null "${env_file}"
    printf 'PUNKTFUNK_HUB_TOKEN=%s\nPUNKTFUNK_ADMIN_TOKEN=%s\n' \
        "${PUNKTFUNK_HUB_TOKEN}" "${PUNKTFUNK_ADMIN_TOKEN}" >"${env_file}"
fi

cat >"${service_file}" <<'UNIT'
[Unit]
Description=Punktfunk end-to-end encrypted remote-desktop relay
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
EnvironmentFile=/etc/punktfunk-relay.env
ExecStart=/opt/punktfunk-relay/pf-relay relay --hub 0.0.0.0:21999 --hub-rate 20 --hub-max-hosts 256 --directory 0.0.0.0:22000 --hub-admin 127.0.0.1:21998
Restart=on-failure
RestartSec=2s
DynamicUser=yes
NoNewPrivileges=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectHome=yes
ProtectSystem=strict
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes
RestrictAddressFamilies=AF_INET AF_INET6
CapabilityBoundingSet=
LockPersonality=yes
MemoryDenyWriteExecute=yes
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
UNIT
chmod 0644 "${service_file}"

systemctl daemon-reload
systemctl enable --now punktfunk-relay.service
systemctl restart punktfunk-relay.service

if command -v ufw >/dev/null 2>&1 && ufw status | grep -q '^Status: active'; then
    ufw allow 21999/udp comment 'Punktfunk remote desktop relay' >/dev/null
    ufw allow 22000/tcp comment 'Punktfunk peer ID directory' >/dev/null
fi

systemctl --no-pager --full status punktfunk-relay.service
printf '\nRelay listen: 0.0.0.0:21999/udp\nDirectory listen: 0.0.0.0:22000/tcp\nCredentials: %s (mode 0600)\n' "${env_file}"
