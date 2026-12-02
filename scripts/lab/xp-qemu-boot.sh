#!/bin/sh
# This runs inside the standalone QEMU container.
set -eu
umask 077

test -f /guest/guest.qcow2
test ! -e /scratch/overlay.qcow2
qemu-img create -f qcow2 -F qcow2 -b /guest/guest.qcow2 /scratch/overlay.qcow2

set --
if [ -d /installer ] && [ -n "$(ls -A /installer)" ]; then
    genisoimage -quiet -J -V WTLS_PEERS -o /scratch/clients.iso /installer
    set -- -drive file=/scratch/clients.iso,if=ide,media=cdrom,readonly=on
fi

exec qemu-system-x86_64 \
    -name 'WTLS Windows XP lab' -machine pc,accel=tcg -cpu qemu64 -m 512 -smp 1 \
    -rtc base=localtime -vga qxl -usb -device usb-tablet -display none \
    -drive file=/scratch/overlay.qcow2,if=ide,format=qcow2 "$@" \
    -boot order=c -no-reboot \
    -netdev user,id=labnet,ipv6=off -device rtl8139,netdev=labnet,mac=F2:B3:59:EB:A2:D1 \
    -object filter-buffer,id=labbuffer,netdev=labnet,interval=10000 \
    -object filter-dump,id=labcapture,netdev=labnet,file=/scratch/guest.pcap \
    -qmp unix:/scratch/xp-qmp.sock,server=on,wait=off
