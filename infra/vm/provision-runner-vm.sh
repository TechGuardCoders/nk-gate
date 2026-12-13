#!/usr/bin/env bash
# =============================================================================
# provision-runner-vm.sh
#
# Provisions an Ubuntu 24.04 KVM guest for GitHub Actions self-hosted runners.
# Uses cloud-init (via cloud-localds) for first-boot hardening and package
# installation. The VM is attached to the virbr-ci libvirt network with a
# static IP.
#
# Usage:
#   ./provision-runner-vm.sh \
#     --name ci-runner-01 \
#     --vcpus 6 \
#     --ram-mb 12288 \
#     --disk-gb 160 \
#     --ip 10.210.0.10 \
#     --ssh-pubkey-file ~/.ssh/ci_runner.pub
# =============================================================================
set -euo pipefail

# ---------------------------------------------------------------------------
# Defaults
# ---------------------------------------------------------------------------
VM_NAME="ci-runner-01"
VCPUS=6
RAM_MB=12288
DISK_GB=160
VM_IP="10.210.0.10"
SSH_PUBKEY_FILE=""
UBUNTU_CLOUD_IMAGE="noble-server-cloudimg-amd64.img"
UBUNTU_CLOUD_URL="https://cloud-images.ubuntu.com/noble/current/${UBUNTU_CLOUD_IMAGE}"
IMAGE_DIR="${HOME}/Images"
STORAGE_POOL="default"
BRIDGE_IF="virbr-ci"
GATEWAY="10.210.0.1"
NETMASK="24"
DNS_SERVERS="1.1.1.1,9.9.9.9"

# ---------------------------------------------------------------------------
# Argument parsing
# ---------------------------------------------------------------------------
usage() {
    cat <<EOF
Usage: $(basename "$0") [OPTIONS]

Options:
  --name NAME            VM name (default: ci-runner-01)
  --vcpus N              vCPU count (default: 6)
  --ram-mb N             RAM in MB (default: 12288)
  --disk-gb N            Disk size in GB (default: 160)
  --ip ADDRESS           Static IP for VM (default: 10.210.0.10)
  --ssh-pubkey-file FILE Path to SSH public key (REQUIRED)
  --image-dir DIR        Directory for cloud image (default: ~/Images)
  --storage-pool NAME    Libvirt storage pool (default: default)
  -h, --help             Show this help
EOF
    exit 0
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --name)           VM_NAME="$2"; shift 2 ;;
        --vcpus)          VCPUS="$2"; shift 2 ;;
        --ram-mb)         RAM_MB="$2"; shift 2 ;;
        --disk-gb)        DISK_GB="$2"; shift 2 ;;
        --ip)             VM_IP="$2"; shift 2 ;;
        --ssh-pubkey-file) SSH_PUBKEY_FILE="$2"; shift 2 ;;
        --image-dir)      IMAGE_DIR="$2"; shift 2 ;;
        --storage-pool)   STORAGE_POOL="$2"; shift 2 ;;
        -h|--help)        usage ;;
        *) echo "ERROR: Unknown option: $1" >&2; exit 1 ;;
    esac
done

if [[ -z "${SSH_PUBKEY_FILE}" ]]; then
    echo "ERROR: --ssh-pubkey-file is required" >&2
    exit 1
fi

if [[ ! -f "${SSH_PUBKEY_FILE}" ]]; then
    echo "ERROR: SSH public key file not found: ${SSH_PUBKEY_FILE}" >&2
    exit 1
fi

SSH_PUBKEY=$(cat "${SSH_PUBKEY_FILE}")

# ---------------------------------------------------------------------------
# Download Ubuntu 24.04 cloud image if not present
# ---------------------------------------------------------------------------
mkdir -p "${IMAGE_DIR}"
IMAGE_PATH="${IMAGE_DIR}/${UBUNTU_CLOUD_IMAGE}"

if [[ ! -f "${IMAGE_PATH}" ]]; then
    echo "[INFO] Downloading Ubuntu 24.04 cloud image..."
    curl -fSL -o "${IMAGE_PATH}" "${UBUNTU_CLOUD_URL}"
fi

# ---------------------------------------------------------------------------
# Create VM disk (qcow2 overlay from cloud image)
# ---------------------------------------------------------------------------
DISK_PATH="${IMAGE_DIR}/${VM_NAME}.qcow2"

if [[ -f "${DISK_PATH}" ]]; then
    echo "[WARN] Disk ${DISK_PATH} already exists. Removing and recreating."
    rm -f "${DISK_PATH}"
fi

echo "[INFO] Creating disk image: ${DISK_PATH} (${DISK_GB}G)"
qemu-img create -f qcow2 -b "${IMAGE_PATH}" -F qcow2 "${DISK_PATH}" "${DISK_GB}G"

# ---------------------------------------------------------------------------
# Generate cloud-init seed ISO
# ---------------------------------------------------------------------------
SEED_DIR=$(mktemp -d)
trap 'rm -rf "${SEED_DIR}"' EXIT

USER_DATA="${SEED_DIR}/user-data"
META_DATA="${SEED_DIR}/meta-data"
SEED_ISO="${SEED_DIR}/seed.img"

cat > "${USER_DATA}" <<'USERDATA_EOF'
#cloud-config
hostname: ci-runner
manage_etc_hosts: true

# Create non-root admin user
users:
  - name: ciadmin
    groups: [sudo, docker]
    shell: /bin/bash
    sudo: ALL=(ALL) NOPASSWD:ALL
    ssh_authorized_keys:
      - __SSH_PUBKEY__

# SSH hardening
write_files:
  - path: /etc/ssh/sshd_config.d/99-ci-hardening.conf
    permissions: '0600'
    content: |
      PermitRootLogin no
      PasswordAuthentication no
      PubkeyAuthentication yes
      ChallengeResponseAuthentication no
      X11Forwarding no
      MaxAuthTries 3
      AllowTcpForwarding no
      ClientAliveInterval 300
      ClientAliveCountMax 2

  # Guest-side nftables defense-in-depth: only allow SSH from hypervisor
  - path: /etc/nftables.conf
    permissions: '0644'
    content: |
      #!/usr/sbin/nft -f
      flush ruleset
      table inet filter {
          chain input {
              type filter hook input priority 0; policy drop;
              iifname "lo" accept
              ct state established,related accept
              # SSH only from hypervisor bridge IP
              ip saddr 10.210.0.1 tcp dport 22 accept
              # Allow DNS outbound
              ip daddr { 1.1.1.1, 9.9.9.9 } udp dport 53 accept
              ip daddr { 1.1.1.1, 9.9.9.9 } tcp dport 53 accept
              # Allow all outbound
              oifname "eth0" ct state new accept
          }
          chain forward {
              type filter hook forward priority 0; policy drop;
          }
          chain output {
              type filter hook output priority 0; policy accept;
          }
      }

  # Unattended upgrades configuration
  - path: /etc/apt/apt.conf.d/20auto-upgrades
    permissions: '0644'
    content: |
      APT::Periodic::Update-Package-Lists "1";
      APT::Periodic::Unattended-Upgrade "1";
      APT::Periodic::AutocleanInterval "7";

  # Kernel hardening sysctl
  - path: /etc/sysctl.d/99-ci-hardening.conf
    permissions: '0644'
    content: |
      # Network hardening
      net.ipv4.conf.all.rp_filter = 1
      net.ipv4.conf.default.rp_filter = 1
      net.ipv4.icmp_echo_ignore_broadcasts = 1
      net.ipv4.conf.all.accept_redirects = 0
      net.ipv4.conf.default.accept_redirects = 0
      net.ipv4.conf.all.send_redirects = 0
      net.ipv6.conf.all.accept_redirects = 0
      net.ipv4.tcp_syncookies = 1
      net.ipv4.conf.all.log_martians = 1
      # Kernel
      kernel.kptr_restrict = 2
      kernel.dmesg_restrict = 1
      kernel.unprivileged_bpf_disabled = 1
      net.core.bpf_jit_harden = 2
      fs.protected_hardlinks = 1
      fs.protected_symlinks = 1

# Network configuration (static)
network:
  version: 2
  ethernets:
    eth0:
      addresses:
        - __VM_IP__/__NETMASK__
      routes:
        - to: default
          via: __GATEWAY__
      nameservers:
        addresses:
          - 1.1.1.1
          - 9.9.9.9

# Package installation
package_update: true
package_upgrade: true
packages:
  - docker.io
  - docker-compose-v2
  - qemu-user-static
  - nftables
  - auditd
  - unattended-upgrades
  - apparmor-utils
  - jq
  - curl
  - ca-certificates
  - gnupg
  - git

# Runcmd: first-boot setup
runcmd:
  # Enable and start services
  - systemctl enable docker
  - systemctl start docker
  - systemctl enable nftables
  - systemctl start nftables
  - systemctl enable auditd
  - systemctl start auditd
  - systemctl restart sshd

  # Create CI directories
  - mkdir -p /opt/ci-runner
  - mkdir -p /ci/cache
  - chown ciadmin:ciadmin /opt/ci-runner
  - chown ciadmin:ciadmin /ci/cache
  - chmod 0750 /opt/ci-runner
  - chmod 0750 /ci/cache

  # Docker daemon hardening
  - |
    mkdir -p /etc/docker
    cat > /etc/docker/daemon.json <<'EOF'
    {
      "no-new-privileges": true,
      "userland-proxy": false,
      "iptables": true,
      "ipv6": false,
      "log-driver": "json-file",
      "log-opts": {
        "max-size": "10m",
        "max-file": "3"
      },
      "live-restore": true
    }
    EOF
    systemctl restart docker

  # Add ciadmin to docker group
  - usermod -aG docker ciadmin

  # Install gitleaks
  - |
    GITLEAKS_VERSION="8.24.0"
    curl -sSL "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz" \
      | tar -xz -C /usr/local/bin gitleaks
    chmod 0755 /usr/local/bin/gitleaks

  # Install shellcheck
  - |
    SHELLCHECK_VERSION="0.10.0"
    curl -sSL "https://github.com/koalaman/shellcheck/releases/download/v${SHELLCHECK_VERSION}/shellcheck-v${SHELLCHECK_VERSION}.linux.x86_64.tar.xz" \
      | tar -xJ --strip-components=1 -C /usr/local/bin "shellcheck-v${SHELLCHECK_VERSION}/shellcheck"
    chmod 0755 /usr/local/bin/shellcheck

  # Apply sysctl settings
  - sysctl --system
USERDATA_EOF

# Substitute placeholders
sed -i "s|__SSH_PUBKEY__|${SSH_PUBKEY}|g" "${USER_DATA}"
sed -i "s|__VM_IP__|${VM_IP}|g" "${USER_DATA}"
sed -i "s|__NETMASK__|${NETMASK}|g" "${USER_DATA}"
sed -i "s|__GATEWAY__|${GATEWAY}|g" "${USER_DATA}"

cat > "${META_DATA}" <<META_EOF
instance-id: ${VM_NAME}-$(date +%s)
local-hostname: ${VM_NAME}
META_EOF

# Generate seed ISO
echo "[INFO] Generating cloud-init seed ISO..."
cloud-localds "${SEED_ISO}" "${USER_DATA}" "${META_DATA}"

# ---------------------------------------------------------------------------
# Create and launch VM
# ---------------------------------------------------------------------------
echo "[INFO] Creating VM: ${VM_NAME}"
echo "  vCPUs:  ${VCPUS}"
echo "  RAM:    ${RAM_MB} MB"
echo "  Disk:   ${DISK_GB} GB"
echo "  IP:     ${VM_IP}/${NETMASK}"
echo "  Bridge: ${BRIDGE_IF}"

# Remove existing VM if present
if virsh dominfo "${VM_NAME}" &>/dev/null; then
    echo "[WARN] VM ${VM_NAME} already exists. Undefining..."
    virsh destroy "${VM_NAME}" 2>/dev/null || true
    virsh undefine "${VM_NAME}" --remove-all-storage 2>/dev/null || true
fi

virt-install \
    --name "${VM_NAME}" \
    --vcpus "${VCPUS}" \
    --memory "${RAM_MB}" \
    --os-variant ubuntu24.04 \
    --disk "path=${DISK_PATH},bus=virtio,format=qcow2" \
    --disk "path=${SEED_ISO},device=cdrom" \
    --network "bridge=${BRIDGE_IF},model=virtio" \
    --graphics none \
    --console pty,target_type=serial \
    --import \
    --noautoconsole \
    --quiet

echo ""
echo "=============================================="
echo " VM '${VM_NAME}' provisioned successfully."
echo "=============================================="
echo ""
echo " Wait ~2-3 minutes for cloud-init to complete."
echo " SSH access:  ssh ciadmin@${VM_IP}"
echo ""
echo " Next steps:"
echo "   1. SSH into the VM and verify isolation:"
echo "      scripts/verify-isolation.sh"
echo "   2. Configure GitHub runner registration:"
echo "      cd /opt/ci-runner && cp .env.example .env"
echo "      # Edit .env with your GitHub PAT or App credentials"
echo "   3. Start the runner stack:"
echo "      docker compose up -d"
echo ""
