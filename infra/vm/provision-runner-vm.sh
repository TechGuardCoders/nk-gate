#!/usr/bin/env bash
# =============================================================================
# infra/vm/provision-runner-vm.sh — NK-GATE Hardened KVM Runner VM Provisioner
#
# Provisions an Ubuntu 24.04 KVM guest attached ONLY to the isolated virbr-ci
# NAT bridge (10.210.0.0/24) with static IP, public DNS, key-only SSH, guest
# nftables (leaving Docker's rules untouched), auditd, Docker + Compose v2,
# qemu-user-static, and qemu-guest-agent.
#
# Usage:
#   sudo ./provision-runner-vm.sh \
#     --name runner01 \
#     --vcpus 6 \
#     --ram-mb 12288 \
#     --disk-gb 160 \
#     --ip 10.210.0.10 \
#     --ssh-pubkey-file ~/.ssh/id_ed25519.pub
# =============================================================================
set -euo pipefail

VM_NAME="runner01"
VCPUS=4
RAM_MB=6144
DISK_GB=160
CPU_SHARES=25
CPU_QUOTA=250000
BLKIO_WEIGHT=200
VM_IP="10.210.0.10"
VM_MAC="52:54:00:68:02:10"
GATEWAY="10.210.0.1"
NETMASK="24"
DNS_LIST="[1.1.1.1, 9.9.9.9]"
NETWORK_NAME="virbr-ci"
VM_DIR="/var/lib/libvirt/images"
BASE_IMAGE=""
UBUNTU_CLOUD_URL="https://cloud-images.ubuntu.com/noble/current/noble-server-cloudimg-amd64.img"
SSH_PUBKEY_FILE=""

usage() {
    cat <<EOF
Usage: $(basename "$0") [OPTIONS]

Options:
  --name NAME              VM name (default: runner01)
  --vcpus N                vCPU count (default: 4)
  --ram-mb N               RAM in MiB (default: 6144)
  --disk-gb N              Disk size in GiB (default: 160)
  --cpu-shares N           Libvirt CPU shares weight (default: 25, low priority vs host VMs)
  --cpu-quota US           Libvirt global CPU quota per 100000us period (default: 250000 = 2.5 cores max)
  --blkio-weight N         Libvirt disk I/O weight 100-1000 (default: 200)
  --ip ADDRESS             Static IPv4 address (default: 10.210.0.10)
  --mac ADDRESS            Static MAC address (default: 52:54:00:68:02:10)
  --gateway ADDRESS        NAT bridge gateway IP (default: 10.210.0.1)
  --network NAME           Libvirt network name (default: virbr-ci)
  --vm-dir DIR             Directory for VM disk & seed ISO (default: /var/lib/libvirt/images)
  --base-image PATH        Existing Ubuntu 24.04 cloud image (downloaded if omitted)
  --ssh-pubkey-file FILE   Path to authorized SSH public key(s) (REQUIRED)
  -h, --help               Show this help
EOF
    exit 0
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --name)            VM_NAME="$2"; shift 2 ;;
        --vcpus)           VCPUS="$2"; shift 2 ;;
        --ram-mb)          RAM_MB="$2"; shift 2 ;;
        --disk-gb)         DISK_GB="$2"; shift 2 ;;
        --cpu-shares)      CPU_SHARES="$2"; shift 2 ;;
        --cpu-quota)       CPU_QUOTA="$2"; shift 2 ;;
        --blkio-weight)    BLKIO_WEIGHT="$2"; shift 2 ;;
        --ip)              VM_IP="$2"; shift 2 ;;
        --mac)             VM_MAC="$2"; shift 2 ;;
        --gateway)         GATEWAY="$2"; shift 2 ;;
        --network)         NETWORK_NAME="$2"; shift 2 ;;
        --vm-dir)          VM_DIR="$2"; shift 2 ;;
        --base-image)      BASE_IMAGE="$2"; shift 2 ;;
        --ssh-pubkey-file) SSH_PUBKEY_FILE="$2"; shift 2 ;;
        -h|--help)         usage ;;
        *) echo "ERROR: Unknown option: $1" >&2; exit 1 ;;
    esac
done

[[ -n "${SSH_PUBKEY_FILE}" && -f "${SSH_PUBKEY_FILE}" ]] || {
    echo "ERROR: --ssh-pubkey-file is required and must exist" >&2
    exit 1
}

for cmd in virsh virt-install cloud-localds qemu-img; do
    command -v "$cmd" >/dev/null 2>&1 || {
        echo "ERROR: Missing required tool: $cmd" >&2
        exit 1
    }
done

if virsh dominfo "${VM_NAME}" >/dev/null 2>&1; then
    echo "ERROR: Libvirt domain '${VM_NAME}' already exists." >&2
    exit 1
fi

virsh net-info "${NETWORK_NAME}" >/dev/null 2>&1 || {
    echo "ERROR: Libvirt network '${NETWORK_NAME}' is not defined. Define and start virbr-ci first." >&2
    exit 1
}

mkdir -p "${VM_DIR}" "${VM_DIR}/seed/${VM_NAME}"

if [[ -z "${BASE_IMAGE}" ]]; then
    BASE_IMAGE="${VM_DIR}/ubuntu-24.04-server-cloudimg-amd64.img"
    if [[ ! -f "${BASE_IMAGE}" ]]; then
        echo "[INFO] Downloading Ubuntu 24.04 cloud image to ${BASE_IMAGE}..."
        curl -fSL -o "${BASE_IMAGE}" "${UBUNTU_CLOUD_URL}"
    fi
fi

[[ -f "${BASE_IMAGE}" ]] || {
    echo "ERROR: Base image not found: ${BASE_IMAGE}" >&2
    exit 1
}

DISK_PATH="${VM_DIR}/${VM_NAME}.qcow2"
SEED_DIR="${VM_DIR}/seed/${VM_NAME}"
SEED_ISO="${VM_DIR}/${VM_NAME}-seed.iso"

if [[ -f "${DISK_PATH}" ]]; then
    echo "ERROR: Disk ${DISK_PATH} already exists; refusing to overwrite." >&2
    exit 1
fi

echo "[INFO] Cloning standalone thin qcow2 disk (${DISK_GB}G) -> ${DISK_PATH}"
qemu-img convert -f qcow2 -O qcow2 "${BASE_IMAGE}" "${DISK_PATH}"
qemu-img resize "${DISK_PATH}" "${DISK_GB}G"

# Format authorized keys YAML list (supports 1 or more keys in SSH_PUBKEY_FILE)
AUTH_KEYS_YAML=""
while IFS= read -r keyline; do
    [[ -z "${keyline}" || "${keyline}" == \#* ]] && continue
    AUTH_KEYS_YAML+="      - ${keyline}"$'\n'
done < "${SSH_PUBKEY_FILE}"

cat > "${SEED_DIR}/meta-data" <<EOF
instance-id: ${VM_NAME}-$(date -u +%Y%m%d%H%M%S)
local-hostname: ${VM_NAME}
EOF

cat > "${SEED_DIR}/network-config" <<EOF
version: 2
ethernets:
  nic0:
    match:
      macaddress: "${VM_MAC}"
    addresses:
      - ${VM_IP}/${NETMASK}
    routes:
      - to: default
        via: ${GATEWAY}
    nameservers:
      addresses: ${DNS_LIST}
EOF

cat > "${SEED_DIR}/user-data" <<EOF
#cloud-config
hostname: ${VM_NAME}
manage_etc_hosts: true

users:
  - name: ciadmin
    groups: [sudo, docker]
    shell: /bin/bash
    sudo: ALL=(ALL) NOPASSWD:ALL
    lock_passwd: true
    ssh_authorized_keys:
${AUTH_KEYS_YAML}
write_files:
  - path: /etc/ssh/sshd_config.d/99-nk-gate-hardening.conf
    permissions: '0600'
    content: |
      PermitRootLogin no
      PasswordAuthentication no
      KbdInteractiveAuthentication no
      PubkeyAuthentication yes
      X11Forwarding no
      MaxAuthTries 3
      ClientAliveInterval 300
      ClientAliveCountMax 2

  - path: /etc/nftables.d/runner-fw.nft
    permissions: '0644'
    content: |
      #!/usr/sbin/nft -f
      # Own table only — never flush Docker's nftables/iptables rules.
      table inet runner_fw
      delete table inet runner_fw
      table inet runner_fw {
          chain input {
              type filter hook input priority filter; policy drop;
              iifname "lo" accept
              ct state invalid drop
              ct state established,related accept
              ip saddr ${GATEWAY} tcp dport 22 accept
              ip saddr ${GATEWAY} icmp type echo-request accept
          }
      }

  - path: /etc/nftables.conf
    permissions: '0644'
    content: |
      #!/usr/sbin/nft -f
      # Do NOT flush ruleset (Docker manages its own tables).
      include "/etc/nftables.d/*.nft"

  - path: /etc/apt/apt.conf.d/20auto-upgrades
    permissions: '0644'
    content: |
      APT::Periodic::Update-Package-Lists "1";
      APT::Periodic::Unattended-Upgrade "1";
      APT::Periodic::AutocleanInterval "7";

  - path: /etc/sysctl.d/99-nk-gate-hardening.conf
    permissions: '0644'
    content: |
      net.ipv4.conf.all.rp_filter = 1
      net.ipv4.conf.default.rp_filter = 1
      net.ipv4.icmp_echo_ignore_broadcasts = 1
      net.ipv4.conf.all.accept_redirects = 0
      net.ipv4.conf.default.accept_redirects = 0
      net.ipv4.conf.all.send_redirects = 0
      net.ipv6.conf.all.accept_redirects = 0
      net.ipv4.tcp_syncookies = 1
      kernel.kptr_restrict = 2
      kernel.dmesg_restrict = 1
      kernel.unprivileged_bpf_disabled = 1
      net.core.bpf_jit_harden = 2
      fs.protected_hardlinks = 1
      fs.protected_symlinks = 1

package_update: true
package_upgrade: false
packages:
  - docker.io
  - docker-compose-v2
  - qemu-user-static
  - binfmt-support
  - nftables
  - auditd
  - unattended-upgrades
  - qemu-guest-agent
  - jq
  - curl
  - ca-certificates
  - gnupg
  - git

runcmd:
  - mkdir -p /opt/nk-gate /ci/cache/toolcache /ci/cache/pip /ci/cache/npm /ci/cache/pnpm
  - chown -R ciadmin:ciadmin /opt/nk-gate /ci
  - sysctl --system || true
  - systemctl enable --now qemu-guest-agent docker nftables auditd
  - nft -c -f /etc/nftables.d/runner-fw.nft && nft -f /etc/nftables.d/runner-fw.nft
  - sshd -t && systemctl reload ssh || systemctl restart ssh
EOF

echo "[INFO] Building cloud-init seed ISO -> ${SEED_ISO}"
cloud-localds --network-config="${SEED_DIR}/network-config" "${SEED_ISO}" "${SEED_DIR}/user-data" "${SEED_DIR}/meta-data"

echo "[INFO] Creating KVM guest '${VM_NAME}' (${VCPUS} vCPU, ${RAM_MB} MiB RAM, IP ${VM_IP} on ${NETWORK_NAME})..."
virt-install \
    --name "${VM_NAME}" \
    --memory "${RAM_MB}" \
    --vcpus "${VCPUS}" \
    --cpu host-passthrough \
    --os-variant ubuntu24.04 \
    --disk "path=${DISK_PATH},format=qcow2,bus=virtio,discard=unmap" \
    --disk "path=${SEED_ISO},device=cdrom" \
    --network "network=${NETWORK_NAME},model=virtio,mac=${VM_MAC}" \
    --graphics none \
    --console pty,target_type=serial \
    --import \
    --noautoconsole \
    --autostart

echo "[INFO] Applying hypervisor QoS caps (cpu_shares=${CPU_SHARES}, global_quota=${CPU_QUOTA}, blkio=${BLKIO_WEIGHT})..."
virsh schedinfo "${VM_NAME}" --set "cpu_shares=${CPU_SHARES}" --set "global_period=100000" --set "global_quota=${CPU_QUOTA}" --live --config >/dev/null || true
virsh blkiotune "${VM_NAME}" --weight "${BLKIO_WEIGHT}" --live --config >/dev/null 2>&1 || true

echo "[INFO] Waiting for ${VM_NAME} (${VM_IP}) to accept SSH..."
for _ in $(seq 1 60); do
    if timeout 3 bash -c "echo >/dev/tcp/${VM_IP}/22" 2>/dev/null; then
        echo "[OK] ${VM_NAME} is reachable at ${VM_IP}:22 (cloud-init may still be installing packages)."
        exit 0
    fi
    sleep 3
done

echo "[WARN] ${VM_NAME} started, but SSH at ${VM_IP}:22 not open yet. Check: virsh console ${VM_NAME}"
