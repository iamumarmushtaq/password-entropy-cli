"""password-entropy-cli: measure password entropy, character pools and offline crack time."""
from __future__ import annotations

import argparse
import getpass
import json
import math
import re
import string
import sys

__version__ = "0.1.0"

POOLS = [
    ("lowercase", set(string.ascii_lowercase), 26),
    ("uppercase", set(string.ascii_uppercase), 26),
    ("digits", set(string.digits), 10),
    ("symbols", set(string.punctuation + " "), 33),
]
COMMON = {
    "password", "123456", "12345678", "qwerty", "letmein", "admin", "welcome",
    "iloveyou", "monkey", "dragon", "football", "abc123", "111111", "passw0rd",
}
KEYBOARD_ROWS = ["qwertyuiop", "asdfghjkl", "zxcvbnm", "1234567890"]
SEASONS_MONTHS = {
    "spring", "summer", "autumn", "winter", "january", "february", "march", "april", "june",
    "july", "august", "september", "october", "november", "december",
}
WORD_NUMBER = re.compile(r"^[A-Za-z]+[0-9]{1,4}[^A-Za-z0-9]{0,2}$")
YEAR = re.compile(r"(19|20)[0-9]{2}")
PATTERN_WARNINGS = ("common", "sequence", "word followed", "season or month")


def char_pools(pw: str) -> tuple[list[str], int]:
    names, size = [], 0
    for name, chars, n in POOLS:
        if any(c in chars for c in pw):
            names.append(name)
            size += n
    if any(ord(c) > 127 for c in pw):
        names.append("unicode")
        size += 100
    return names, size


def entropy_bits(pw: str) -> float:
    _, size = char_pools(pw)
    return 0.0 if not pw or size == 0 else len(pw) * math.log2(size)


def _has_sequence(pw: str, run: int = 4) -> bool:
    low = pw.lower()
    for i in range(len(low) - run + 1):
        chunk = low[i:i + run]
        codes = [ord(c) for c in chunk]
        diffs = {b - a for a, b in zip(codes, codes[1:])}
        if diffs in ({1}, {-1}):
            return True
        if any(chunk in row or chunk in row[::-1] for row in KEYBOARD_ROWS):
            return True
    return False


def warnings_for(pw: str) -> list[str]:
    out = []
    low = pw.lower()
    if len(pw) < 12:
        out.append("shorter than 12 characters")
    if low in COMMON or any(word in low for word in COMMON if len(word) >= 6):
        out.append("contains a very common password")
    if any(pw[i] == pw[i + 1] == pw[i + 2] for i in range(len(pw) - 2)):
        out.append("repeats the same character 3+ times in a row")
    if _has_sequence(pw):
        out.append("contains a sequence or keyboard run (abcd, 1234, qwer)")
    if any(word in low for word in SEASONS_MONTHS):
        out.append("uses a season or month name")
    if WORD_NUMBER.match(pw):
        out.append("word followed by digits and a symbol, the most guessed shape")
    if YEAR.search(pw):
        out.append("contains a year")
    if pw.isdigit():
        out.append("digits only")
    return out


def human_time(seconds: float) -> str:
    if seconds < 1:
        return "instant"
    for unit, size in (("centuries", 3.156e9), ("years", 3.156e7), ("days", 86400), ("hours", 3600), ("minutes", 60)):
        if seconds >= size:
            value = seconds / size
            return f"{value:,.0f} {unit}" if value < 1e6 else f"{value:.1e} {unit}"
    return f"{seconds:.0f} seconds"


def analyse(pw: str, guesses_per_sec: float = 1e10) -> dict:
    names, size = char_pools(pw)
    bits = entropy_bits(pw)
    warnings = warnings_for(pw)
    # Patterns make real-world cracking far faster than brute force; be honest about it.
    effective = bits / 2 if any(k in w for w in warnings for k in PATTERN_WARNINGS) else bits
    seconds = (2 ** effective) / 2 / guesses_per_sec
    if effective >= 80 and not warnings:
        rating = "strong"
    elif effective >= 60:
        rating = "fair"
    else:
        rating = "weak"
    return {
        "length": len(pw), "pools": names, "pool_size": size,
        "entropy_bits": round(bits, 1), "effective_bits": round(effective, 1),
        "crack_time": human_time(seconds), "guesses_per_sec": guesses_per_sec,
        "rating": rating, "warnings": warnings,
    }


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="password-entropy-cli", description=__doc__)
    p.add_argument("password", nargs="?", help="password to test (omit to be prompted, or use --stdin)")
    p.add_argument("--stdin", action="store_true", help="read one password per line from stdin")
    p.add_argument("--rate", type=float, default=1e10, help="attacker guesses per second (default 1e10, a GPU rig vs a fast hash)")
    p.add_argument("--min-bits", type=float, default=60, help="exit 1 if effective entropy is below this (default 60)")
    p.add_argument("--json", action="store_true")
    p.add_argument("--version", action="version", version=__version__)
    a = p.parse_args(argv)

    if a.stdin:
        passwords = [line.rstrip("\n") for line in sys.stdin if line.rstrip("\n")]
    elif a.password is not None:
        passwords = [a.password]
    else:
        passwords = [getpass.getpass("Password (not echoed): ")]
    results = [analyse(pw, a.rate) for pw in passwords]
    if a.json:
        print(json.dumps(results, indent=2))
    else:
        for r in results:
            print(f"length        {r['length']}")
            print(f"pools         {', '.join(r['pools']) or 'none'} ({r['pool_size']} symbols)")
            print(f"entropy       {r['entropy_bits']} bits (effective {r['effective_bits']})")
            print(f"crack time    {r['crack_time']} at {r['guesses_per_sec']:.0e} guesses/s")
            print(f"rating        {r['rating'].upper()}")
            for w in r["warnings"]:
                print(f"  ! {w}")
            print()
    return 0 if all(r["effective_bits"] >= a.min_bits for r in results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
