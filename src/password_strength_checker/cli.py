\
import argparse
import getpass
import json
from pathlib import Path

from .checker import PasswordStrengthChecker


def get_default_wordlist_path():
    current_file = Path(__file__).resolve()
    project_root = current_file.parents[2]
    return project_root / "wordlists"


def print_report(report):
    print("\nPassword Strength Report")
    print("-" * 40)
    print(f"Strength      : {report.strength}")
    print(f"Score         : {report.score}/100")
    print(f"Entropy       : {report.entropy_bits} bits")
    print(f"Length        : {report.length} characters")

    print("\nChecks")
    print("-" * 40)
    print(f"Uppercase     : {'Yes' if report.has_uppercase else 'No'}")
    print(f"Lowercase     : {'Yes' if report.has_lowercase else 'No'}")
    print(f"Numbers       : {'Yes' if report.has_digit else 'No'}")
    print(f"Special Chars : {'Yes' if report.has_special else 'No'}")
    print(f"Repeated      : {'Yes' if report.has_repeated_chars else 'No'}")
    print(f"Pattern Found : {'Yes' if report.has_keyboard_pattern else 'No'}")
    print(f"Denylist Hit  : {'Yes' if report.has_common_password else 'No'}")

    print("\nFeedback")
    print("-" * 40)
    for item in report.feedback:
        print(f"- {item}")


def main():
    parser = argparse.ArgumentParser(
        description="Local password strength checker for cybersecurity learning."
    )

    parser.add_argument(
        "-p",
        "--password",
        help="Password to check. Avoid this option on shared systems because terminal history may store it.",
    )

    parser.add_argument(
        "--json",
        action="store_true",
        help="Print result in JSON format.",
    )

    parser.add_argument(
        "--wordlist",
        help="Path to a custom wordlist file or a directory containing .txt/.list wordlists.",
    )

    args = parser.parse_args()

    if args.password:
        password = args.password
    else:
        password = getpass.getpass("Enter password to check: ")

    wordlist_path = args.wordlist if args.wordlist else get_default_wordlist_path()

    checker = PasswordStrengthChecker(common_passwords_path=wordlist_path)
    report = checker.check(password)

    if args.json:
        print(json.dumps(report.to_dict(), indent=4))
    else:
        print_report(report)


if __name__ == "__main__":
    main()
