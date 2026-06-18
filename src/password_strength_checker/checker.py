\
import math
import re
from dataclasses import dataclass, asdict
from pathlib import Path


KEYBOARD_PATTERNS = [
    "qwerty",
    "asdf",
    "zxcv",
    "1234",
    "12345",
    "123456",
    "abcd",
    "abcdef",
    "1111",
    "0000",
    "9876",
]


@dataclass
class PasswordReport:
    strength: str
    score: int
    entropy_bits: float
    length: int
    has_uppercase: bool
    has_lowercase: bool
    has_digit: bool
    has_special: bool
    has_repeated_chars: bool
    has_keyboard_pattern: bool
    has_common_password: bool
    feedback: list

    def to_dict(self):
        return asdict(self)


class PasswordStrengthChecker:
    def __init__(self, common_passwords_path=None):
        self.common_passwords = set()

        if common_passwords_path:
            self.common_passwords = self._load_common_passwords(common_passwords_path)

    def _load_common_passwords(self, common_passwords_path):
        """
        Loads weak/common passwords from:
        1. A single wordlist file, or
        2. A directory containing .txt and .list wordlist files.

        Blank lines are ignored.
        Duplicate entries are automatically removed.
        """
        path = Path(common_passwords_path)
        passwords = set()

        if not path.exists():
            return passwords

        if path.is_file():
            files = [path]
        else:
            files = sorted(
                list(path.glob("*.txt")) +
                list(path.glob("*.list"))
            )

        for file_path in files:
            try:
                for line in file_path.read_text(encoding="utf-8", errors="ignore").splitlines():
                    value = line.strip()
                    if value:
                        passwords.add(value.lower())
            except OSError:
                continue

        return passwords

    def _estimate_charset_size(self, password):
        charset_size = 0

        if re.search(r"[a-z]", password):
            charset_size += 26

        if re.search(r"[A-Z]", password):
            charset_size += 26

        if re.search(r"\d", password):
            charset_size += 10

        if re.search(r"[^a-zA-Z0-9]", password):
            charset_size += 32

        return charset_size

    def estimate_entropy(self, password):
        charset_size = self._estimate_charset_size(password)

        if not password or charset_size == 0:
            return 0.0

        entropy = len(password) * math.log2(charset_size)
        return round(entropy, 2)

    def _has_repeated_chars(self, password):
        return bool(re.search(r"(.)\1\1", password))

    def _has_keyboard_pattern(self, password):
        lower = password.lower()
        return any(pattern in lower for pattern in KEYBOARD_PATTERNS)

    def _has_common_password(self, password):
        """
        Checks whether the password is directly present in the denylist.

        Exact matching is used intentionally. Large secret lists often contain
        generic words such as "secure" or "token". Substring matching would
        create false positives for otherwise strong passwords.
        """
        lower = password.lower()
        normalized = re.sub(r"[^a-z0-9]", "", lower)

        if lower in self.common_passwords:
            return True

        if normalized in self.common_passwords:
            return True

        return False

    def _calculate_score(self, password, entropy, checks):
        score = 0
        length = len(password)

        # Length scoring
        if length >= 16:
            score += 35
        elif length >= 12:
            score += 28
        elif length >= 8:
            score += 18
        elif length >= 6:
            score += 8

        # Character diversity
        if checks["has_uppercase"]:
            score += 10

        if checks["has_lowercase"]:
            score += 10

        if checks["has_digit"]:
            score += 10

        if checks["has_special"]:
            score += 15

        # Entropy bonus
        if entropy >= 100:
            score += 20
        elif entropy >= 80:
            score += 15
        elif entropy >= 60:
            score += 10
        elif entropy >= 40:
            score += 5

        # Penalties
        if checks["has_repeated_chars"]:
            score -= 10

        if checks["has_keyboard_pattern"]:
            score -= 20

        if checks["has_common_password"]:
            score -= 45

        if password.isalpha():
            score -= 10

        if password.isdigit():
            score -= 25

        return max(0, min(100, score))

    def _get_strength_label(self, score):
        if score < 30:
            return "Very Weak"
        if score < 50:
            return "Weak"
        if score < 70:
            return "Moderate"
        if score < 85:
            return "Strong"
        return "Very Strong"

    def _build_feedback(self, password, checks, entropy, score):
        feedback = []
        length = len(password)

        if length < 8:
            feedback.append("Use at least 8 characters. 12 to 16+ characters is better.")
        elif length < 12:
            feedback.append("Password length is acceptable, but 12+ characters is recommended.")
        elif length < 16:
            feedback.append("Good password length.")
        else:
            feedback.append("Excellent password length.")

        if checks["has_uppercase"]:
            feedback.append("Contains uppercase letters.")
        else:
            feedback.append("Add uppercase letters.")

        if checks["has_lowercase"]:
            feedback.append("Contains lowercase letters.")
        else:
            feedback.append("Add lowercase letters.")

        if checks["has_digit"]:
            feedback.append("Contains numbers.")
        else:
            feedback.append("Add numbers.")

        if checks["has_special"]:
            feedback.append("Contains special characters.")
        else:
            feedback.append("Add special characters such as @, #, $, %, or !.")

        if checks["has_repeated_chars"]:
            feedback.append("Avoid repeated characters like aaa, 111, or !!!.")

        if checks["has_keyboard_pattern"]:
            feedback.append("Avoid keyboard/common patterns like qwerty, abcd, or 1234.")

        if checks["has_common_password"]:
            feedback.append("This password appears in the common/secret denylist. Do not use it.")

        if entropy < 40:
            feedback.append("Entropy is low. Use a longer and more unpredictable password.")
        elif entropy < 60:
            feedback.append("Entropy is moderate. Increasing length will improve security.")
        else:
            feedback.append("Entropy level is good.")

        if score >= 85:
            feedback.append("This password is very strong for normal use.")

        return feedback

    def check(self, password):
        if password is None:
            password = ""

        entropy = self.estimate_entropy(password)

        checks = {
            "has_uppercase": bool(re.search(r"[A-Z]", password)),
            "has_lowercase": bool(re.search(r"[a-z]", password)),
            "has_digit": bool(re.search(r"\d", password)),
            "has_special": bool(re.search(r"[^a-zA-Z0-9]", password)),
            "has_repeated_chars": self._has_repeated_chars(password),
            "has_keyboard_pattern": self._has_keyboard_pattern(password),
            "has_common_password": self._has_common_password(password),
        }

        score = self._calculate_score(password, entropy, checks)
        strength = self._get_strength_label(score)
        feedback = self._build_feedback(password, checks, entropy, score)

        return PasswordReport(
            strength=strength,
            score=score,
            entropy_bits=entropy,
            length=len(password),
            has_uppercase=checks["has_uppercase"],
            has_lowercase=checks["has_lowercase"],
            has_digit=checks["has_digit"],
            has_special=checks["has_special"],
            has_repeated_chars=checks["has_repeated_chars"],
            has_keyboard_pattern=checks["has_keyboard_pattern"],
            has_common_password=checks["has_common_password"],
            feedback=feedback,
        )
