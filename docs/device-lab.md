# Device lab

Real hardware for what emulators cannot show: battery drain, memory on small phones, NFC, keystores and push (PLAN §14, quality.md §2.3). This page covers the devices and the battery and memory harness, `tools/devicelab.py` (P0.QA.3).

## Devices

| Device | Why | Backend |
|---|---|---|
| Android phone around €150 | the slowest phone we promise to support: memory and battery budgets must hold here | `android` |
| Pixel 6a | a reference Android with current releases first, StrongBox and a known battery | `android` |
| iPhone about 4 years old | the oldest iPhone we support; iOS kills apps by memory footprint | `ios` |
| Raspberry Pi 4 | the home node (`loved`) | `linux` over SSH |

The lab is bought with project funds once donations can be received (P0.GOV.2). Until then, contributors' own devices can run the same harness; results say which device they came from.

## The harness

While a test runs, the harness samples the device's battery and the resident memory (RSS) of the process under test every few seconds. It writes:

- `target/devicelab/<device>/<test>/samples.csv`: time, battery %, charge counter (µAh), voltage, temperature, charging, RSS (kB).
- `target/devicelab/<device>/<test>/summary.json`: duration, battery drop, charge used (mAh), peak temperature, and peak, mean and last RSS.
- `target/devicelab/results.csv`: one line per test, for comparing runs and devices.

```bash
python3 tools/devicelab.py devices
```

```bash
python3 tools/devicelab.py run --backend android --process org.selfsovereigndating.love_app --test integration -- sh -c 'cd app && flutter test integration_test -d <serial>'
```

```bash
python3 tools/devicelab.py run --backend linux --ssh pi@<host> --process loved --test idle --duration 600
```

`sample` takes one reading, to check a setup. `--duration` samples for a fixed time when there is no command, for idle and soak tests. `just devicelab …` runs the same tool.

## Setting up each device

**Android.** Turn on developer options and USB debugging; `adb devices` must list the phone. For battery numbers the phone must not be charging, which it does over USB: connect once over USB, then switch to wireless debugging with `adb tcpip 5555` and `adb connect <phone-ip>:5555`, and unplug the cable. Pass `--device <ip>:5555`.

**iPhone.** Install pymobiledevice3 (`pipx install pymobiledevice3`) and trust the Mac on the phone. Battery readings work over USB at once. Memory readings need developer mode on the phone and, on iOS 17 and later, the tunnel daemon running in another terminal:

```bash
sudo pymobiledevice3 remote tunneld
```

An iPhone also charges over USB. Use a cable for setup, then measure over Wi-Fi with the phone paired for wireless connection in Xcode, or read battery numbers only from runs long enough that the charging state is clearly shown in `samples.csv`.

**Raspberry Pi.** Add your SSH key to the Pi; `ssh pi@<host> true` must work without a password prompt. The Pi has no battery: the harness logs memory only. Energy needs a USB power meter, which is planned with P3.QA.4.

## Measuring well

- Unplugged, screen brightness fixed (50 %), Wi-Fi on, mobile data and Bluetooth off, no other apps open, the phone at room temperature.
- Run each test 3 times and compare medians; a single run tells you little on a phone.
- The harness warns when the device was charging during a run; such battery numbers are not meaningful.
- Battery percentage moves in 1 % steps; the charge counter (Android, iPhone) is finer and is the number to compare for short tests.

## Limits

- **RSS is not what kills an app.** iOS terminates apps by memory footprint, Android by PSS and its low-memory killer. RSS is a portable first measure; P3.QA.4 adds the platform-specific ones.
- **Emulators and simulators** are for checking the harness, not for numbers. The Android emulator reports a simulated battery, and the iOS simulator has none.
- **Sampling costs a little.** Each sample runs `dumpsys`, `ps` or `pymobiledevice3` on the device; the default 5-second interval keeps that small, but it is not zero.
- **iPhone memory** has not been read on a real device yet: that path needs developer mode and the tunnel daemon, and will be checked when an iPhone first joins the lab.
