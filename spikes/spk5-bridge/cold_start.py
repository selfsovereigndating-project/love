"""Measure Android process-cold launches of the installed Love shell over adb."""
import argparse
import re
import statistics
import subprocess
import time

ACTIVITY = "org.selfsovereigndating.love_app/.MainActivity"


def launch_ms(output):
    fields = dict(re.findall(r"^(\w+):[ \t]*(\S+)", output, re.MULTILINE))
    if (fields.get("Status") != "ok" or fields.get("LaunchState") != "COLD"
            or fields.get("Activity", "").replace("/org.selfsovereigndating.love_app.", "/.") != ACTIVITY
            or not fields.get("TotalTime", "").isdigit()):
        raise ValueError(f"Expected a successful cold launch of {ACTIVITY}:\n{output}")
    return int(fields["TotalTime"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("serial", help="adb serial of a dedicated test phone")
    args = parser.parse_args()
    samples = []
    for _ in range(10):
        output = subprocess.check_output(
            ["adb", "-s", args.serial, "shell", "am", "start", "-S", "-W", "-n", ACTIVITY],
            text=True, timeout=30,
        )
        samples.append(launch_ms(output))
        time.sleep(1)
    print(f"TotalTime (ms): {samples}")
    print(f"Median {statistics.median(samples)} ms, max {max(samples)} ms")
    print(f"Below 1500 ms: {sum(t < 1500 for t in samples)}/{len(samples)}")


if __name__ == "__main__":
    main()
