# KVM boot logs for javruben/CambiOS#1 and coherentforge/CambiOS#82

These are the 11 KVM boots reported on 2026-12-02 (comments 7352337863 and 7352790786), plus runs A and B on upstream main 248d7a9 from 2026-12-05, which Jason asked for in comment 7444349208.

**Host and settings**
- Host: AMD Ryzen 9 9950X3D (Zen 5), Linux 7.2.10 (CachyOS). QEMU 11.1.3 for the 11-30 and 12-02 boots and 11.1.4 for the 12-05 boots (Arch packages; the mirror had moved on).
- QEMU arguments: `-accel kvm -cpu <cpu> -smp <n> -m 4G -cdrom cambios.iso -serial mon:stdio -nic user,model=virtio-net-pci -drive file=cambios-disk.img,if=none,format=raw,id=cambios-disk0 -device virtio-blk-pci,drive=cambios-disk0 -device qemu-xhci,id=xhci0 -device usb-ccid,bus=xhci0.0 -vga virtio -display none -no-reboot`.
- Each boot ran in a fixed 120 s window and was not killed early on success. `rec.py` (included) recorded it. The 12-05 copy adds only a memory floor, which never triggered. The 12-05 directories also keep `rec.out`, and `2026-12-05/run.log` is the run's own log.

**Files in each boot directory**
- `serial.raw`: the full serial stream, byte for byte.
- `serial-ts.log`: the same lines, ANSI-stripped and prefixed with seconds since QEMU started.

## The boots

| Dir | Tree | ISO sha256 (12) | -smp / -cpu | First fault |
|---|---|---|---|---|
| 2026-11-30/probe-1 | main bc42efe + stall probe (8ac328b) | 749f9481fe17 | 2 / host | DOUBLE FAULT at 3.5 s |
| 2026-11-30/probe-2 | same | 749f9481fe17 | 2 / host | GP fault, 0xc720, at 4.3 s |
| 2026-11-30/probe-3 | same | 749f9481fe17 | 2 / host | GP fault, 0xc720, at 6.2 s |
| 2026-11-30/probe-4 | same | 749f9481fe17 | 2 / host | QEMU exit at 6.3 s, no fault line |
| 2026-11-30/probe-5 | same | 749f9481fe17 | 2 / host | PAGE FAULT, exec at CR2=0xe, at 5.6 s |
| 2026-11-30/base-1 | main bc42efe | 14d501dc38f6 | 2 / host | GP fault, 0xc720, at 3.3 s |
| 2026-12-02/prb-1 | kernel PR on main 65d7034 (fdc7a47) | 6e6c43125f29 | 2 / host | GP fault, 0xc710, at 5.4 s |
| 2026-12-02/prb-2 | same | 6e6c43125f29 | 2 / host | QEMU exit at 3.9 s, no fault line |
| 2026-12-02/base-1 | main bc42efe | 14d501dc38f6 | 2 / host | PAGE FAULT, 0x2, at 4.0 s |
| 2026-12-02/base-smp1 | main bc42efe | 14d501dc38f6 | 1 / host | banner at 9.4 s, then DOUBLE FAULT at 11.8 s |
| 2026-12-02/base-genoa | main bc42efe | 14d501dc38f6 | 2 / EPYC-Genoa | DOUBLE FAULT at 3.8 s |
| 2026-12-05/A-smp2 | upstream main 248d7a9 | b346aed15c46 | 2 / host | DOUBLE FAULT at 4.1 s (RIP=0xffffffff8003ad81, RSP=0xffff800000100000) |
| 2026-12-05/B-smp1 | upstream main 248d7a9 | b346aed15c46 | 1 / host | QEMU exit at 5.2 s, no fault line |

Every disk image was the blank 64 MiB from `make disk-img` (sha256 3b6a07d0d404).

## 2026-12-22: upstream main 211f9e3, carrying #85 (coherentforge/CambiOS#82)

Runs A and B as asked in javruben/CambiOS#1 (comment 7724006776), five boots each, on the same host. Host kernel is now Linux 7.2.10 (CachyOS), and QEMU is 11.2.0 (Arch packages). Network: `-netdev user,id=net0 -device virtio-net-pci,netdev=net0` in place of `-nic user,model=virtio-net-pci`. Everything else is as above (`-m 4G`, same disk, xHCI and display devices). Run C was not run: neither A nor B faulted. `2026-12-22/run.log` is the run's own log.

| Dir | Tree | ISO sha256 (12) | -smp / -cpu | APIC timer line | Boot wave settled | First fault |
|---|---|---|---|---|---|---|
| 2026-12-22/A1-smp2 | upstream main 211f9e3 | 870754e03bc7 | 2 / host | bus=62MHz, window=11938 | 15 ready, 0 spawn-failed, 0 dep-failed at 2.7 s | none (no `EXCEPTION:` line in 120 s) |
| 2026-12-22/A2-smp2 | upstream main 211f9e3 | 870754e03bc7 | 2 / host | bus=62MHz, window=11936 | 15 ready, 0 spawn-failed, 0 dep-failed at 3.8 s | none (no `EXCEPTION:` line in 120 s) |
| 2026-12-22/A3-smp2 | upstream main 211f9e3 | 870754e03bc7 | 2 / host | bus=62MHz, window=11934 | 15 ready, 0 spawn-failed, 0 dep-failed at 3.0 s | none (no `EXCEPTION:` line in 120 s) |
| 2026-12-22/A4-smp2 | upstream main 211f9e3 | 870754e03bc7 | 2 / host | bus=62MHz, window=11940 | 15 ready, 0 spawn-failed, 0 dep-failed at 3.2 s | none (no `EXCEPTION:` line in 120 s) |
| 2026-12-22/A5-smp2 | upstream main 211f9e3 | 870754e03bc7 | 2 / host | bus=62MHz, window=11934 | 15 ready, 0 spawn-failed, 0 dep-failed at 3.2 s | none (no `EXCEPTION:` line in 120 s) |
| 2026-12-22/B1-smp1 | upstream main 211f9e3 | 870754e03bc7 | 1 / host | bus=62MHz, window=11938 | 15 ready, 0 spawn-failed, 0 dep-failed at 3.3 s | none (no `EXCEPTION:` line in 120 s) |
| 2026-12-22/B2-smp1 | upstream main 211f9e3 | 870754e03bc7 | 1 / host | bus=62MHz, window=11937 | 15 ready, 0 spawn-failed, 0 dep-failed at 3.0 s | none (no `EXCEPTION:` line in 120 s) |
| 2026-12-22/B3-smp1 | upstream main 211f9e3 | 870754e03bc7 | 1 / host | bus=62MHz, window=11932 | 15 ready, 0 spawn-failed, 0 dep-failed at 3.7 s | none (no `EXCEPTION:` line in 120 s) |
| 2026-12-22/B4-smp1 | upstream main 211f9e3 | 870754e03bc7 | 1 / host | bus=62MHz, window=11941 | 15 ready, 0 spawn-failed, 0 dep-failed at 2.7 s | none (no `EXCEPTION:` line in 120 s) |
| 2026-12-22/B5-smp1 | upstream main 211f9e3 | 870754e03bc7 | 1 / host | bus=62MHz, window=11939 | 15 ready, 0 spawn-failed, 0 dep-failed at 2.6 s | none (no `EXCEPTION:` line in 120 s) |
