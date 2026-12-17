"""Tests for tools/devicelab.py. Run: python3 -m unittest discover -s tools/tests"""
import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import devicelab as dl

DUMPSYS_BATTERY = """Current Battery Service state:
  AC powered: false
  USB powered: false
  Wireless powered: false
  Dock powered: false
  Max charging current: 0
  Charge counter: 3104000
  status: 3
  health: 2
  present: true
  level: 81
  scale: 100
  voltage: 4012
  temperature: 287
  technology: Li-ion
"""

PS_ANDROID = """  RSS NAME
 1024 init
 182340 org.selfsovereigndating.love_app
 2048 org.selfsovereigndating.love_app:remote
"""

PS_MACOS = """ 34112 /System/Library/CoreServices/Finder.app/Contents/MacOS/Finder
 120 /Applications/Some App.app/Contents/MacOS/Some App
 512 /Users/x/Library/Developer/CoreSimulator/Devices/D/data/Containers/Bundle/Application/A/Runner.app/Runner
"""

UEVENT = """POWER_SUPPLY_NAME=BAT0
POWER_SUPPLY_TYPE=Battery
POWER_SUPPLY_STATUS=Discharging
POWER_SUPPLY_CAPACITY=64
POWER_SUPPLY_CHARGE_NOW=2650000
POWER_SUPPLY_VOLTAGE_NOW=11902000
POWER_SUPPLY_TEMP=301
"""


class ParserTest(unittest.TestCase):
    def test_dumpsys_battery(self):
        self.assertEqual(dl.parse_dumpsys_battery(DUMPSYS_BATTERY), {
            "battery_pct": 81.0, "charge_uah": 3104000, "voltage_mv": 4012,
            "temp_c": 28.7, "charging": False})

    def test_dumpsys_battery_charging_and_scale(self):
        text = DUMPSYS_BATTERY.replace("USB powered: false", "USB powered: true").replace(
            "scale: 100", "scale: 200")
        b = dl.parse_dumpsys_battery(text)
        self.assertTrue(b["charging"])
        self.assertEqual(b["battery_pct"], 40.5)

    def test_dumpsys_battery_missing_fields(self):
        self.assertEqual(dl.parse_dumpsys_battery(""), dl.empty_battery() | {"charging": False})

    def test_ps_rss_matches_exact_name(self):
        self.assertEqual(dl.parse_ps_rss(PS_ANDROID, "org.selfsovereigndating.love_app"), 182340)
        self.assertIsNone(dl.parse_ps_rss(PS_ANDROID, "loved"))

    def test_ps_rss_paths_with_spaces_and_sums(self):
        self.assertEqual(dl.parse_ps_rss(PS_MACOS, "Finder"), 34112)
        self.assertEqual(dl.parse_ps_rss(PS_MACOS, "Some App"), 120)
        self.assertEqual(dl.parse_ps_rss(PS_MACOS + " 8 /tmp/Runner\n", "Runner"), 520)

    def test_proc_status(self):
        self.assertEqual(dl.parse_proc_status_rss("Name:\tloved\nVmRSS:\t   41236 kB\n"), 41236)
        self.assertIsNone(dl.parse_proc_status_rss("Name:\tkthreadd\n"))

    def test_power_supply(self):
        self.assertEqual(dl.parse_power_supply(UEVENT), {
            "battery_pct": 64, "charge_uah": 2650000, "voltage_mv": 11902,
            "temp_c": 30.1, "charging": False})
        self.assertEqual(dl.parse_power_supply(""), dl.empty_battery())

    def test_pmset(self):
        text = "Now drawing from 'Battery Power'\n -InternalBattery-0 (id=1)\t72%; discharging; 4:10 remaining\n"
        self.assertEqual(dl.parse_pmset(text)["battery_pct"], 72)
        self.assertFalse(dl.parse_pmset(text)["charging"])
        self.assertTrue(dl.parse_pmset(text.replace("discharging", "charging"))["charging"])
        self.assertEqual(dl.parse_pmset("no battery"), dl.empty_battery())

    def test_ios_battery(self):
        text = json.dumps({"CurrentCapacity": 57, "AppleRawCurrentCapacity": 1810,
                           "Voltage": 3871, "Temperature": 3012, "IsCharging": False})
        self.assertEqual(dl.parse_ios_battery(text), {
            "battery_pct": 57, "charge_uah": 1810000, "voltage_mv": 3871,
            "temp_c": 30.12, "charging": False})
        self.assertEqual(dl.parse_ios_battery("not json"), dl.empty_battery())

    def test_ios_sysmon(self):
        text = ("{'name': 'Runner', 'memResidentSize': 104857600}\n"
                "{'name': 'SpringBoard', 'memResidentSize': 1024}\nnoise\n")
        self.assertEqual(dl.parse_ios_sysmon(text, "Runner"), 102400)
        self.assertIsNone(dl.parse_ios_sysmon(text, "loved"))


class SummaryTest(unittest.TestCase):
    def test_summary(self):
        samples = [
            {"t": 0.0, "battery_pct": 81.0, "charge_uah": 3104000, "temp_c": 28.0, "charging": False, "rss_kb": 100},
            {"t": 5.0, "battery_pct": 80.0, "charge_uah": 3090000, "temp_c": 31.5, "charging": False, "rss_kb": None},
            {"t": 10.0, "battery_pct": 80.0, "charge_uah": 3080000, "temp_c": 30.0, "charging": False, "rss_kb": 300},
        ]
        self.assertEqual(dl.summarize(samples), {
            "samples": 3, "duration_s": 10.0, "battery_drop_pct": 1.0, "charge_used_mah": 24.0,
            "charging_seen": False, "temp_max_c": 31.5,
            "rss_peak_kb": 300, "rss_mean_kb": 200, "rss_last_kb": 300})

    def test_summary_without_battery_or_process(self):
        s = dl.summarize([{"t": 0.0}, {"t": 1.0}])
        self.assertIsNone(s["battery_drop_pct"])
        self.assertIsNone(s["rss_peak_kb"])
        self.assertEqual(dl.summarize([])["samples"], 0)


class FakeDevice:
    def __init__(self):
        self.n = 0

    def label(self):
        return "fake"

    def battery(self):
        self.n += 1
        return dl.empty_battery() | {"battery_pct": 100 - self.n}

    def rss_kb(self):
        return 1000 * self.n


class RunTest(unittest.TestCase):
    def test_run_writes_samples_summary_and_results(self):
        with tempfile.TemporaryDirectory() as out:
            args = dl.argparse.Namespace(
                backend="macos", process="x", device=None, ssh=None, test="t1", interval=0.05,
                duration=0.2, label=None, out=out, command=[sys.executable, "-c", "pass"])
            orig = dl.backend
            dl.backend = lambda a: FakeDevice()
            try:
                with contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(dl.run(args), 0)
                    args.test, args.command = "t2", [sys.executable, "-c", "raise SystemExit(3)"]
                    self.assertEqual(dl.run(args), 3)
            finally:
                dl.backend = orig
            summary = json.loads((Path(out) / "fake" / "t1" / "summary.json").read_text())
            self.assertEqual(summary["exit_code"], 0)
            self.assertGreaterEqual(summary["samples"], 2)
            self.assertGreater(summary["battery_drop_pct"], 0)
            rows = (Path(out) / "results.csv").read_text().splitlines()
            self.assertEqual(len(rows), 3)
            self.assertTrue(rows[0].startswith("device,test,"))


if __name__ == "__main__":
    unittest.main()
