\
import unittest
from pathlib import Path

from src.password_strength_checker.checker import PasswordStrengthChecker


class TestPasswordStrengthChecker(unittest.TestCase):
    def setUp(self):
        wordlist_dir = Path(__file__).resolve().parents[1] / "wordlists"
        self.checker = PasswordStrengthChecker(common_passwords_path=wordlist_dir)

    def test_weak_common_password(self):
        report = self.checker.check("password123")
        self.assertIn(report.strength, ["Very Weak", "Weak"])
        self.assertTrue(report.has_common_password)

    def test_uploaded_jwt_secret_denylist(self):
        report = self.checker.check("myJwtSecret")
        self.assertTrue(report.has_common_password)
        self.assertLess(report.score, 70)

    def test_strong_password(self):
        report = self.checker.check("Cyber@2026#Secure")
        self.assertIn(report.strength, ["Strong", "Very Strong"])
        self.assertGreaterEqual(report.score, 70)

    def test_pattern_detection(self):
        report = self.checker.check("Qwerty1234!")
        self.assertTrue(report.has_keyboard_pattern)

    def test_repeated_characters(self):
        report = self.checker.check("Aaa111!!!secure")
        self.assertTrue(report.has_repeated_chars)

    def test_empty_password(self):
        report = self.checker.check("")
        self.assertEqual(report.score, 0)
        self.assertEqual(report.strength, "Very Weak")


if __name__ == "__main__":
    unittest.main()
