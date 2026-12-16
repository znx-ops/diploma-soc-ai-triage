#!/usr/bin/env bash
# ./lab.sh start | stop | status | ssh <target|attacker|internal> [command]
# Three QEMU VMs without root. Links between them are sockets on 127.0.0.1.
# The management NIC has restrict=on: guests cannot reach this PC, the home network or the internet.
set -euo pipefail
cd "$(dirname "$0")"
VMS=(target attacker internal)
declare -A PORT=([target]=2221 [attacker]=2222 [internal]=2223) MEM=([target]=768 [attacker]=512 [internal]=512)
LINK_A=127.0.0.1:24001 LINK_I=127.0.0.1:24002
IMG=debian/debian-13-genericcloud-amd64.qcow2
IMG_URL=https://cloud.debian.org/images/cloud/trixie/latest/debian-13-genericcloud-amd64.qcow2
fetch_image() {
  [[ -f $IMG ]] && return
  echo "downloading Debian 13 cloud image (~340 MB)"
  mkdir -p debian vm
  curl -fSL -o "$IMG" "$IMG_URL"
  if [[ -f debian/SHA512SUMS ]]; then (cd debian && sha512sum -c SHA512SUMS) || { rm -f "$IMG"; echo "checksum failed"; exit 1; }; fi
}
alive() { [[ -f vm/$1.pid ]] && grep -qa "soc-lab-$1" "/proc/$(cat "vm/$1.pid")/cmdline" 2>/dev/null; }
sshto() { local v=$1; shift; ssh -q -i vm/key -p "${PORT[$v]}" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 -o ServerAliveInterval=15 debian@127.0.0.1 "$@"; }
netcfg() { # mgmt by DHCP, lab NICs static
  echo "version: 2"; echo "ethernets:"
  echo "  mgmt: {match: {macaddress: '52:54:00:aa:00:0$1'}, set-name: mgmt, dhcp4: true}"
  case $2 in
    target) echo "  wan: {match: {macaddress: '52:54:00:bb:00:01'}, set-name: wan, addresses: [100.64.0.10/24], routes: [{to: 100.64.1.0/24, via: 100.64.0.1}, {to: 100.64.2.0/24, via: 100.64.0.1}]}"
            echo "  lan: {match: {macaddress: '52:54:00:cc:00:01'}, set-name: lan, addresses: [10.10.0.10/24]}" ;;
    attacker) echo "  wan: {match: {macaddress: '52:54:00:bb:00:02'}, set-name: wan, addresses: [100.64.0.1/24]}" ;;
    internal) echo "  lan: {match: {macaddress: '52:54:00:cc:00:02'}, set-name: lan, addresses: [10.10.0.50/24]}" ;;
  esac; }
seed() {
  local d=vm/seed-$2; mkdir -p "$d"
  printf 'instance-id: soc-lab-%s\nlocal-hostname: %s\n' "$2" "$2" > "$d/meta-data"
  printf '#cloud-config\nssh_authorized_keys:\n  - %s\nssh_pwauth: true\npackage_update: false\n' "$(cat vm/key.pub)" > "$d/user-data"
  netcfg "$1" "$2" > "$d/network-config"
  (cd "$d" && bsdtar -cf "../seed-$2.iso" --format=iso9660 --options 'volume-id=cidata' meta-data user-data network-config); }
start() {
  fetch_image
  local i=0
  for v in "${VMS[@]}"; do i=$((i+1))
    alive $v && continue
    [[ -f vm/$v.qcow2 ]] || { cp --reflink=auto debian/debian-13-genericcloud-amd64.qcow2 vm/$v.qcow2; seed $i $v; }
    case $v in
      target) net=(-netdev stream,id=wan,server=on,addr.type=inet,addr.host=127.0.0.1,addr.port=${LINK_A#*:} -device virtio-net-pci,netdev=wan,mac=52:54:00:bb:00:01
                   -netdev stream,id=lan,server=on,addr.type=inet,addr.host=127.0.0.1,addr.port=${LINK_I#*:} -device virtio-net-pci,netdev=lan,mac=52:54:00:cc:00:01) ;;
      attacker) net=(-netdev stream,id=wan,server=off,addr.type=inet,addr.host=127.0.0.1,addr.port=${LINK_A#*:},reconnect-ms=2000 -device virtio-net-pci,netdev=wan,mac=52:54:00:bb:00:02) ;;
      internal) net=(-netdev stream,id=lan,server=off,addr.type=inet,addr.host=127.0.0.1,addr.port=${LINK_I#*:},reconnect-ms=2000 -device virtio-net-pci,netdev=lan,mac=52:54:00:cc:00:02) ;;
    esac
    qemu-system-x86_64 -name soc-lab-$v -enable-kvm -cpu host -smp 2 -m ${MEM[$v]} -display none -daemonize -pidfile vm/$v.pid \
      -serial file:vm/$v.console -drive file=vm/$v.qcow2,if=virtio,format=qcow2 -drive file=vm/seed-$v.iso,if=virtio,format=raw,readonly=on \
      -netdev user,id=mgmt,restrict=on,hostfwd=tcp:127.0.0.1:${PORT[$v]}-:22 -device virtio-net-pci,netdev=mgmt,mac=52:54:00:aa:00:0$i "${net[@]}"
  done
  for v in "${VMS[@]}"; do for _ in $(seq 60); do sshto $v true 2>/dev/null && { echo "$v ready"; continue 2; }; sleep 2; done; echo "$v did not answer"; exit 1; done; }
case "${1:-}" in
  start) start ;;
  fetch) fetch_image ;;
  stop) for v in "${VMS[@]}"; do if alive $v; then sshto $v sudo poweroff || true; fi; done ;;
  status) for v in "${VMS[@]}"; do alive $v && echo "$v running" || echo "$v stopped"; done ;;
  ssh) v=$2; shift 2; sshto "$v" "$@" ;;
  *) echo "usage: ./lab.sh start | fetch | stop | status | ssh <vm> [command]"; exit 1 ;;
esac
