# bip329-label-check

Validate Bitcoin wallet label exports offline before importing or sharing them.

[![Checks](https://github.com/bde-labs/bip329-label-check/actions/workflows/checks.yml/badge.svg)](https://github.com/bde-labs/bip329-label-check/actions/workflows/checks.yml) ![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue) ![Zero Dependencies](https://img.shields.io/badge/dependencies-zero-brightgreen) ![MIT](https://img.shields.io/badge/license-MIT-blue)

## Quickstart

```sh
uvx --from git+https://github.com/bde-labs/bip329-label-check bip329-label-check samples/valid-bip329.jsonl
pipx install git+https://github.com/bde-labs/bip329-label-check
bip329-label-check samples/valid-bip329.jsonl
python3 -B -m bip329_label_check samples/valid-bip329.jsonl
```

From a checkout, the final command prints:

```text
VALID: 8 record(s), 0 error(s), 0 warning(s) [addr=1, input=1, output=1, pubkey=1, spscan=1, tx=2, xpub=1]
```

```sh
python3 -B -m bip329_label_check samples/invalid-issues.jsonl
```

```text
line 1 [error] invalid_checksum (ref): Bech32/Bech32m address checksum verification failed.
line 2 [error] invalid_spendable_type (spendable): Field 'spendable' must be a JSON boolean (true or false).
line 4 [warning] duplicate_record: Duplicate 'output' record key (first seen on line 3).
line 4 [error] conflicting_spendable (spendable): Conflicting 'spendable' flag for output record (conflicts with line 3).
line 4 [error] conflicting_label (label): Conflicting 'label' value for 'output' record (conflicts with line 3).
line 5 [error] spendable_not_allowed (spendable): Field 'spendable' is only permitted on 'output' records.
line 5 [error] origin_has_checksum (origin): Field 'origin' must not include a '#checksum' suffix.
INVALID: 5 record(s), 6 error(s), 1 warning(s) [addr=1, output=3, tx=1]
```

```sh
python3 -B -m bip329_label_check samples/invalid-key-leak.jsonl
```

```text
line 1 [error] private_key_leak (ref): Private key material (extended_private_key) detected in 'ref'.
line 2 [error] private_key_leak (ref): Private key material (silent_payment_spend_key) detected in 'ref'.
line 3 [error] private_key_leak (keypath): Private key material (wif_private_key) detected in 'keypath'.
INVALID: 3 record(s), 3 error(s), 0 warning(s) [addr=1, spscan=1, xpub=1]
```

Use `--json` for structured output, `--strict` to treat warnings as failures, and `-` to read standard input. Exit status is 0 for valid input, 1 for validation failure, and 2 for input or usage errors.

## What it checks

The validator checks JSON Lines structure, BIP-329 record fields, addresses and public keys, BIP-32 extended public keys, and BIP-392 scan expressions. It detects common private key formats, duplicate records, and conflicting labels or spendability. Accounting fields and abbreviated origins are checked by record type.

## Scope and non-goals

Validation is offline and does not establish wallet ownership, chain state, or whether a label is accurate. Descriptor keypaths receive structural checks, not descriptor checksum verification. The private-key guard covers the specified key formats and cannot guarantee that every possible sensitive value is detected.

## Contributing

Issues, synthetic fixtures, and pull requests are welcome. Run `bash check` before submitting changes.

Report bugs and request features at https://github.com/bde-labs/bip329-label-check/issues. Ask questions and share ideas at https://github.com/bde-labs/bip329-label-check/discussions.
