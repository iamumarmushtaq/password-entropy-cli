import math
import unittest

import password_entropy_cli


class KeypulseTests(unittest.TestCase):
    def test_pools(self):
        names, size = password_entropy_cli.char_pools("aB3!")
        self.assertEqual(names, ["lowercase", "uppercase", "digits", "symbols"])
        self.assertEqual(size, 95)

    def test_entropy(self):
        self.assertAlmostEqual(password_entropy_cli.entropy_bits("abcdefgh"), 8 * math.log2(26))
        self.assertEqual(password_entropy_cli.entropy_bits(""), 0.0)

    def test_common_password_is_weak(self):
        r = password_entropy_cli.analyse("password123")
        self.assertEqual(r["rating"], "weak")
        self.assertTrue(any("common" in w for w in r["warnings"]))

    def test_word_year_pattern_is_weak(self):
        r = password_entropy_cli.analyse("Summer2024!")
        self.assertEqual(r["rating"], "weak")
        self.assertIn("contains a year", r["warnings"])

    def test_sequence_detection(self):
        self.assertTrue(password_entropy_cli._has_sequence("xx1234yy"))
        self.assertTrue(password_entropy_cli._has_sequence("zzqwerzz"))
        self.assertFalse(password_entropy_cli._has_sequence("k9#Lp2"))

    def test_long_random_is_strong(self):
        r = password_entropy_cli.analyse("v7#Kq!2mZr@9Lp$Xw4")
        self.assertEqual(r["rating"], "strong")
        self.assertEqual(r["warnings"], [])

    def test_exit_code(self):
        self.assertEqual(password_entropy_cli.main(["hunter2"]), 1)
        self.assertEqual(password_entropy_cli.main(["v7#Kq!2mZr@9Lp$Xw4"]), 0)

    def test_human_time(self):
        self.assertEqual(password_entropy_cli.human_time(0.1), "instant")
        self.assertEqual(password_entropy_cli.human_time(7200), "2 hours")


if __name__ == "__main__":
    unittest.main()
