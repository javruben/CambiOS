#!/usr/bin/env python3
"""Fixed-window QEMU recorder for the CambiOS stall probe (netcore, not part of CambiOS).
Runs the QEMU command for exactly --window seconds (no early kill on success), keeps the FULL
serial stream (raw + elapsed-stamped), then judges with the same sentinel/require/failure
patterns as CambiOS tools/qemu-run-quiet.py at bc42efe. Prints one VERDICT line.
Usage: rec.py --window S --out DIR --require RE ... -- qemu ..."""
import argparse, os, re, subprocess, sys, threading, time

FAIL = [re.compile(r"MICROKERNEL PANIC:"), re.compile(r"EXCEPTION:"),
        re.compile(r"^\s*!!+ .*!!+\s*$"), re.compile(r"Limine base revision not supported")]
ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
BANNER = "CambiOS Shell v0.1"

def main():
    sep = sys.argv.index("--")
    ap = argparse.ArgumentParser()
    ap.add_argument("--window", type=int, required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--require", action="append", default=[])
    ap.add_argument("--mem-floor-gb", type=float, default=0)
    a = ap.parse_args(sys.argv[1:sep]); cmd = sys.argv[sep + 1:]
    reqs = [(r, re.compile(r)) for r in a.require]
    first = {}; fails = []; last_t = 0.0; n = 0
    raw = open(os.path.join(a.out, "serial.raw"), "wb")
    ts = open(os.path.join(a.out, "serial-ts.log"), "w", errors="replace")
    t0 = time.monotonic()
    p = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    threading.Timer(a.window, lambda: p.poll() is None and p.kill()).start()
    memstop = []
    def memwatch():
        while p.poll() is None and a.mem_floor_gb > 0:
            with open("/proc/meminfo") as m:
                kb = next(int(l.split()[1]) for l in m if l.startswith("MemAvailable:"))
            if kb / 1048576 < a.mem_floor_gb:
                memstop.append(kb // 1048576); p.kill(); return
            time.sleep(5)
    threading.Thread(target=memwatch, daemon=True).start()
    for b in iter(p.stdout.readline, b""):
        t = time.monotonic() - t0; raw.write(b); n += 1; last_t = t
        line = ANSI.sub("", b.decode("utf-8", "replace").rstrip("\r\n"))
        ts.write(f"{t:8.3f} {line}\n")
        if BANNER in line and "banner" not in first: first["banner"] = t
        for txt, rx in reqs:
            if txt not in first and rx.search(line): first[txt] = t
        if any(f.search(line) for f in FAIL) and len(fails) < 3: fails.append(f"{t:.1f}s {line[:100]}")
    p.wait(); end = time.monotonic() - t0; raw.close(); ts.close()
    missing = [txt for txt, _ in reqs if txt not in first]
    ok = "banner" in first and not missing and not fails
    full = end >= a.window - 1
    verdict = "MEM-STOP" if memstop else ("PASS" if ok and full else ("FAIL" if fails else ("STALL" if full else "EARLY-EXIT")))
    times = " ".join(f"{k[:12]}@{v:.1f}s" for k, v in first.items())
    print(f"VERDICT {verdict} window={a.window}s ran={end:.1f}s lines={n} last_line@{last_t:.1f}s "
          f"missing={len(missing)} fails={len(fails)} | {times}" + (f" | FAIL {fails[0]}" if fails else "")
          + (f" | MISSING {'; '.join(missing)}" if missing else ""))
    return 0 if verdict == "PASS" else 2

if __name__ == "__main__":
    sys.exit(main())
