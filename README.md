# Password Strength Checker

A local Python password strength checker built for cybersecurity learning and defensive password awareness.

This project checks password quality using multiple security factors:

- Password length
- Uppercase and lowercase characters
- Numbers
- Special characters
- Repeated characters
- Keyboard patterns
- Common weak passwords
- JWT/secret-style denylist values
- Simple entropy estimation
- Human-readable security feedback
- Optional JSON output

## Important Safety Note

This project does **not** save passwords.
It does **not** send passwords to any server.
It does **not** use networking.
It only analyzes the password locally while the script is running.

## Project Structure

```text
password_strength_checker_mature/
├── src/
│   └── password_strength_checker/
│       ├── __init__.py
│       ├── checker.py
│       └── cli.py
├── tests/
│   └── test_checker.py
├── wordlists/
│   ├── common_passwords.txt
│   └── jwt.secrets.list
├── requirements.txt
└── README.md
```

## Wordlists / Denylist

The checker loads all `.txt` and `.list` files from the `wordlists/` folder by default.

Included files:

- `common_passwords.txt` — basic weak/common passwords
- `jwt.secrets.list` — uploaded list of common JWT secrets and secret-like passwords

If a password appears in these files, the checker marks it as a denylist hit and reduces the score strongly.

## How to Run

From the project folder:

```bash
python -m src.password_strength_checker.cli
```

Check a password directly:

```bash
python -m src.password_strength_checker.cli --password "Cyber@2026#Secure"
```

For JSON output:

```bash
python -m src.password_strength_checker.cli --password "Cyber@2026#Secure" --json
```

Use a custom wordlist file or directory:

```bash
python -m src.password_strength_checker.cli --wordlist wordlists
```

## Run Tests

```bash
python -m unittest discover tests
```

## Example Output

```text
Password Strength Report
----------------------------------------
Strength      : Strong
Score         : 82/100
Entropy       : 104.87 bits
Length        : 17 characters

Checks
----------------------------------------
Uppercase     : Yes
Lowercase     : Yes
Numbers       : Yes
Special Chars : Yes
Repeated      : No
Pattern Found : No
Denylist Hit  : No
```

## Ethical Use

Use this project for learning, password awareness, cybersecurity education, and defensive security practice.

Do not collect, store, or test other people's passwords without clear permission.
