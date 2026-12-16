# password-entropy-cli

[![CI](https://github.com/iamumarmushtaq/password-entropy-cli/actions/workflows/ci.yml/badge.svg)](https://github.com/iamumarmushtaq/password-entropy-cli/actions/workflows/ci.yml) [![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/iamumarmushtaq/password-entropy-cli/badge)](https://scorecard.dev/viewer/?uri=github.com/iamumarmushtaq/password-entropy-cli) ![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white) ![Dependencies: none](https://img.shields.io/badge/dependencies-none-brightgreen) [![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

**Measure password entropy bits, character pools and offline crack time.**

An offline password strength meter for policy work and training. It reports the character pools used, brute-force entropy, an honest "effective" entropy that drops when it spots common words, sequences or keyboard runs, and how long an offline attack would take at a rate you choose. Nothing is sent anywhere, and the interactive prompt never echoes the password.

## Run

No install and no third-party packages. Python 3.10 or newer:

```bash
python3 password_entropy_cli.py 'Summer2024!'
```

More ways to use it:

```bash
python3 password_entropy_cli.py                          # prompt without echo
python3 password_entropy_cli.py 'correct horse battery'   # test one value
python3 password_entropy_cli.py --stdin --json < list.txt # batch mode
python3 password_entropy_cli.py --rate 1e6 --min-bits 70  # slow hash, stricter gate
```

Or install it as a command with `pip install git+https://github.com/iamumarmushtaq/password-entropy-cli` and run `password-entropy-cli`.

## Sample output

```console
$ python3 password_entropy_cli.py 'Summer2024!'
length        11
pools         lowercase, uppercase, digits, symbols (95 symbols)
entropy       72.3 bits (effective 36.1)
crack time    4 seconds at 1e+10 guesses/s
rating        WEAK
  ! shorter than 12 characters
  ! uses a season or month name
  ! word followed by digits and a symbol, the most guessed shape
  ! contains a year
```

```console
$ python3 password_entropy_cli.py 'v7#Kq!2mZr@9Lp$Xw4'
length        18
pools         lowercase, uppercase, digits, symbols (95 symbols)
entropy       118.3 bits (effective 118.3)
crack time    6.3e+15 centuries at 1e+10 guesses/s
rating        STRONG
```

## How it scores

- Entropy = length x log2(pool size), using lowercase (26), uppercase (26), digits (10), symbols (33) and non-ASCII (100)
- Effective entropy is halved when it finds a common password or a sequence, because real crackers try those first
- Crack time = half the keyspace divided by guesses per second (default 1e10)
- Rating: strong at 80+ effective bits with no warnings, fair at 60+, weak below

## Exit codes

| Code | Meaning |
| :--- | :--- |
| `0` | Every password meets `--min-bits` |
| `1` | At least one password is below `--min-bits` |
| `2` | Usage error |

## Scope

Entropy estimates are a guide, not a guarantee. Never paste real production passwords into shared terminals or logs.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

CI runs the tests on Python 3.10 to 3.13, and an OpenSSF Scorecard workflow checks the repo's supply-chain hygiene every week.

## License

[MIT](LICENSE) © 2026 Umar Mushtaq
