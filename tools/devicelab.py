#!/usr/bin/env python3
"""Device-lab harness (P0.QA.3): battery and memory per test.

While a test runs, it samples the device's battery and the resident memory
(RSS) of the process under test, then writes the samples and a summary.

    python3 tools/devicelab.py run --backend android --process org.selfsovereigndating.love_app \\
        --test startup -- flutter test integration_test -d <id>
    python3 tools/devicelab.py run --backend linux --ssh pi@lovepi --process loved \\
        --test idle --duration 600
    python3 tools/devicelab.py sample --backend ios-sim --process Runner
    python3 tools/devicelab.py devices

Backends:
  android   adb: `dumpsys battery` and `ps -A` (pass --device for a serial)
  ios       a USB iPhone through pymobiledevice3 (battery always; memory
            needs developer mode and, on iOS 17+, `sudo pymobiledevice3
            remote tunneld` running)
  ios-sim   the iOS simulator: memory of the app's host process; no battery
  macos     this Mac: memory by process name; battery from `pmset`
  linux     this machine or --ssh user@host (the Raspberry Pi):
            /sys/class/power_supply and /proc

Output goes to target/devicelab/<device>/<test>/ (samples.csv, summary.json)
and one line per test in target/devicelab/results.csv. See docs/device-lab.md.
"""
import argparse
import csv
import datetime
import json
import os
import re
import shlex
import subprocess
import sys
import threading
import time
from pathlib import Path

FIELDS = ["t", "battery_pct", "charge_uah", "voltage_mv", "temp_c", "charging", "rss_kb"]


# ---- parsers (pure, unit-tested) ----

def parse_dumpsys_battery(text):
    """`adb shell dumpsys battery`."""
    def field(name):
        m = re.search(rf"^\s*{re.escape(name)}:\s*(\S+)", text, re.M)
        return m.group(1) if m else None

    def num(name):
        v = field(name)
        return int(v) if v is not None and re.fullmatch(r"-?\d+", v) else None

    powered = any(field(k) == "true" for k in ("AC powered", "USB powered", "Wireless powered", "Dock powered"))
    level, scale = num("level"), num("scale") or 100
    temp = num("temperature")
    return {
        "battery_pct": round(100 * level / scale, 1) if level is not None else None,
        "charge_uah": num("Charge counter"),
        "voltage_mv": num("voltage"),
        "temp_c": temp / 10 if temp is not None else None,
        "charging": powered,
    }


def parse_ps_rss(text, name):
    """RSS in kB of the process called `name`, from `ps` output with RSS (kB)
    first and the name or path, which may contain spaces, after it. Several
    matches are summed."""
    total, found = 0, False
    for line in text.splitlines():
        cols = line.strip().split(None, 1)
        if len(cols) == 2 and cols[0].isdigit() and Path(cols[1].strip()).name == name:
            total += int(cols[0])
            found = True
    return total if found else None


def parse_proc_status_rss(text):
    """VmRSS in kB from /proc/<pid>/status."""
    m = re.search(r"^VmRSS:\s+(\d+)\s+kB", text, re.M)
    return int(m.group(1)) if m else None


def parse_power_supply(text):
    """`grep . /sys/class/power_supply/*/uevent`-style KEY=VALUE lines."""
    kv = dict(line.split("=", 1) for line in text.splitlines() if "=" in line)

    def num(k):
        v = kv.get(k)
        return int(v) if v is not None and re.fullmatch(r"-?\d+", v) else None

    cap, charge, volt, temp = (num("POWER_SUPPLY_CAPACITY"), num("POWER_SUPPLY_CHARGE_NOW"),
                               num("POWER_SUPPLY_VOLTAGE_NOW"), num("POWER_SUPPLY_TEMP"))
    status = kv.get("POWER_SUPPLY_STATUS")
    return {
        "battery_pct": cap,
        "charge_uah": charge,
        "voltage_mv": volt // 1000 if volt is not None else None,
        "temp_c": temp / 10 if temp is not None else None,
        "charging": status in ("Charging", "Full") if status else None,
    }


def parse_pmset(text):
    """`pmset -g batt` on macOS."""
    m = re.search(r"(\d+)%;\s*([^;]+);", text)
    if not m:
        return empty_battery()
    return {**empty_battery(), "battery_pct": int(m.group(1)),
            "charging": m.group(2).strip() in ("charging", "charged", "AC attached", "finishing charge")}


def parse_ios_battery(text):
    """`pymobiledevice3 diagnostics battery single` (JSON)."""
    try:
        d = json.loads(text)
    except ValueError:
        return empty_battery()
    temp = d.get("Temperature")
    raw = d.get("AppleRawCurrentCapacity")
    return {
        "battery_pct": d.get("CurrentCapacity"),
        "charge_uah": raw * 1000 if isinstance(raw, int) else None,
        "voltage_mv": d.get("Voltage"),
        "temp_c": temp / 100 if isinstance(temp, (int, float)) else None,
        "charging": d.get("IsCharging"),
    }


def parse_ios_sysmon(text, name):
    """RSS in kB from `pymobiledevice3 developer dvt sysmon process single`
    output: one dict per process with `name` and `memResidentSize` (bytes)."""
    total, found = 0, False
    for m in re.finditer(r"\{[^{}]*\}", text):
        try:
            d = json.loads(m.group(0).replace("'", '"'))
        except ValueError:
            continue
        if d.get("name") == name and isinstance(d.get("memResidentSize"), int):
            total += d["memResidentSize"] // 1024
            found = True
    return total if found else None


def empty_battery():
    return {"battery_pct": None, "charge_uah": None, "voltage_mv": None, "temp_c": None, "charging": None}


def summarize(samples):
    """Summary of one test from its samples."""
    def first_last(key):
        vals = [s[key] for s in samples if s.get(key) is not None]
        return (vals[0], vals[-1]) if vals else (None, None)

    rss = [s["rss_kb"] for s in samples if s.get("rss_kb") is not None]
    pct0, pct1 = first_last("battery_pct")
    ch0, ch1 = first_last("charge_uah")
    temps = [s["temp_c"] for s in samples if s.get("temp_c") is not None]
    return {
        "samples": len(samples),
        "duration_s": round(samples[-1]["t"] - samples[0]["t"], 1) if samples else 0,
        "battery_drop_pct": round(pct0 - pct1, 1) if pct0 is not None else None,
        "charge_used_mah": round((ch0 - ch1) / 1000, 1) if ch0 is not None else None,
        "charging_seen": any(s.get("charging") for s in samples),
        "temp_max_c": max(temps) if temps else None,
        "rss_peak_kb": max(rss) if rss else None,
        "rss_mean_kb": round(sum(rss) / len(rss)) if rss else None,
        "rss_last_kb": rss[-1] if rss else None,
    }


# ---- backends ----

def sh(cmd, timeout=30):
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    return r.stdout if r.returncode == 0 else ""


class Android:
    def __init__(self, device, process):
        self.adb = ["adb"] + (["-s", device] if device else [])
        self.process = process

    def label(self):
        serial = sh(self.adb + ["get-serialno"]).strip() or "android"
        model = sh(self.adb + ["shell", "getprop", "ro.product.model"]).strip()
        return f"android-{model or 'device'}-{serial}".replace(" ", "_")

    def battery(self):
        return parse_dumpsys_battery(sh(self.adb + ["shell", "dumpsys", "battery"]))

    def rss_kb(self):
        return parse_ps_rss(sh(self.adb + ["shell", "ps", "-A", "-o", "RSS,NAME"]), self.process)


class Linux:
    def __init__(self, ssh, process):
        self.prefix = ["ssh", "-o", "BatchMode=yes", ssh] if ssh else []
        self.ssh = ssh
        self.process = process

    def run(self, script):
        return sh(self.prefix + ["sh", "-c", shlex.quote(script) if self.prefix else script])

    def label(self):
        return "linux-" + (self.run("hostname").strip() or "host")

    def battery(self):
        text = self.run("for f in /sys/class/power_supply/*/uevent; do "
                        "grep -q POWER_SUPPLY_TYPE=Battery \"$f\" && cat \"$f\" && break; done")
        return parse_power_supply(text) if text else empty_battery()

    def rss_kb(self):
        # Locally, leave out the harness itself (it may share the name, e.g. python3).
        skip = "" if self.ssh else f" | grep -vx {os.getpid()}"
        text = self.run(f"for p in $(pgrep -x {shlex.quote(self.process)}{skip}); do cat /proc/$p/status; done")
        vals = [int(v) for v in re.findall(r"^VmRSS:\s+(\d+)", text, re.M)]
        return sum(vals) if vals else None


class MacOS:
    def __init__(self, process):
        self.process = process

    def label(self):
        return "macos-" + (sh(["hostname", "-s"]).strip() or "host")

    def battery(self):
        return parse_pmset(sh(["pmset", "-g", "batt"]))

    def rss_kb(self):
        return parse_ps_rss(sh(["ps", "-axo", "rss=,comm="]), self.process)


class IOSSimulator(MacOS):
    """Simulator apps are host processes; the simulator has no battery."""

    def label(self):
        return "ios-sim"

    def battery(self):
        return empty_battery()


class IOS:
    def __init__(self, device, process):
        self.udid = ["--udid", device] if device else []
        self.process = process

    def label(self):
        info = sh(["pymobiledevice3", "lockdown", "info"] + self.udid)
        try:
            d = json.loads(info)
            return f"ios-{d.get('ProductType', 'iphone')}-{d.get('ProductVersion', '')}"
        except ValueError:
            return "ios"

    def battery(self):
        return parse_ios_battery(sh(["pymobiledevice3", "diagnostics", "battery", "single"] + self.udid))

    def rss_kb(self):
        out = sh(["pymobiledevice3", "developer", "dvt", "sysmon", "process", "single",
                  "-a", "name", "-a", "memResidentSize"] + self.udid, timeout=60)
        return parse_ios_sysmon(out, self.process)


def backend(args):
    if args.backend == "android":
        return Android(args.device, args.process)
    if args.backend == "linux":
        return Linux(args.ssh, args.process)
    if args.backend == "macos":
        return MacOS(args.process)
    if args.backend == "ios-sim":
        return IOSSimulator(args.process)
    return IOS(args.device, args.process)


# ---- sampling ----

def sample(dev, t0):
    s = {"t": round(time.monotonic() - t0, 2), **dev.battery(), "rss_kb": dev.rss_kb()}
    return {k: s.get(k) for k in FIELDS}


def run(args):
    dev = backend(args)
    label = args.label or dev.label()
    out = Path(args.out) / label / args.test
    out.mkdir(parents=True, exist_ok=True)
    samples, stop = [], threading.Event()
    t0 = time.monotonic()

    def loop():
        while True:
            samples.append(sample(dev, t0))
            if stop.wait(args.interval):
                break

    sampler = threading.Thread(target=loop, daemon=True)
    sampler.start()
    started = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")
    rc = 0
    if args.command:
        rc = subprocess.run(args.command).returncode
    else:
        time.sleep(args.duration)
    stop.set()
    sampler.join()
    samples.append(sample(dev, t0))

    with open(out / "samples.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=FIELDS)
        w.writeheader()
        w.writerows(samples)
    summary = {"device": label, "test": args.test, "started": started, "exit_code": rc,
               "process": args.process, **summarize(samples)}
    (out / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    results = Path(args.out) / "results.csv"
    new = not results.exists()
    with open(results, "a", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(summary))
        if new:
            w.writeheader()
        w.writerow(summary)
    print(json.dumps(summary, indent=2))
    if summary["charging_seen"] and args.backend in ("android", "ios"):
        print("note: the device was charging; battery numbers are not meaningful "
              "(see docs/device-lab.md)", file=sys.stderr)
    return rc


def devices():
    print("android:", " ".join(l.split()[0] for l in sh(["adb", "devices"]).splitlines()[1:] if l.strip()) or "-")
    booted = re.findall(r"\(([0-9A-F-]{36})\) \(Booted\)", sh(["xcrun", "simctl", "list", "devices"]))
    print("ios-sim:", " ".join(booted) or "-")
    ios = sh(["pymobiledevice3", "usbmux", "list"]) if sh(["which", "pymobiledevice3"]) else ""
    print("ios:", " ".join(re.findall(r'"UniqueDeviceID":\s*"([^"]+)"', ios)) or "-")
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0],
                                 formatter_class=argparse.RawDescriptionHelpFormatter, epilog=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("devices", help="list connected devices")
    for name in ("run", "sample"):
        p = sub.add_parser(name)
        p.add_argument("--backend", required=True, choices=["android", "ios", "ios-sim", "macos", "linux"])
        p.add_argument("--process", required=True, help="process name of the code under test")
        p.add_argument("--device", help="adb serial or iOS UDID")
        p.add_argument("--ssh", help="user@host for the linux backend")
        if name == "run":
            p.add_argument("--test", required=True)
            p.add_argument("--interval", type=float, default=5.0, help="seconds between samples")
            p.add_argument("--duration", type=float, default=60.0, help="seconds, when no command is given")
            p.add_argument("--label", help="device directory name (default: from the device)")
            p.add_argument("--out", default="target/devicelab")
            p.add_argument("command", nargs=argparse.REMAINDER, help="-- command that runs the test")
    args = ap.parse_args(argv)
    if args.cmd == "devices":
        return devices()
    if args.cmd == "sample":
        print(json.dumps(sample(backend(args), time.monotonic())))
        return 0
    if args.command and args.command[0] == "--":
        args.command = args.command[1:]
    return run(args)


if __name__ == "__main__":
    sys.exit(main())
