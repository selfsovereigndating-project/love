import unittest

from cold_start import ACTIVITY, launch_ms


class LaunchTest(unittest.TestCase):
    output = f"Status: ok\nLaunchState: COLD\nActivity: {ACTIVITY}\nTotalTime: 1234\nWaitTime: 1299\n"

    def test_total_time(self):
        self.assertEqual(launch_ms(self.output), 1234)
        full = self.output.replace("/.", "/org.selfsovereigndating.love_app.")
        self.assertEqual(launch_ms(full), 1234)

    def test_reject_invalid_measurements(self):
        for old, new in (("COLD", "WARM"), ("ok", "timeout"),
                         (ACTIVITY, "other/.Activity"), ("1234", "-1"), ("TotalTime", "Other")):
            with self.subTest(field=old), self.assertRaises(ValueError):
                launch_ms(self.output.replace(old, new))
