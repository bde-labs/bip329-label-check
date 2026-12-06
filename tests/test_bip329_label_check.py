from __future__ import annotations
import contextlib
import io
import json
import unittest
from pathlib import Path
from typing import Any, List, Sequence
from bip329_label_check import InputError, validate_bytes
from bip329_label_check.cli import format_text_report, main
from bip329_label_check.crypto import ALPHABET, CHARSET, b58decode_check, bech32_decode, convertbits, sha256d
from bip329_label_check.descriptors import validate_keypath, validate_origin

SAMPLES = Path(__file__).resolve().parent.parent / 'samples'
TX = 'a' * 64


def record(kind: str = 'tx', ref: str = TX, **fields: Any) -> bytes:
    return json.dumps(dict(type=kind, ref=ref, **fields)).encode()


def codes(raw: bytes, strict: bool = False) -> List[str]:
    return [f.code for f in validate_bytes(raw, strict).findings]


def base58check(payload: bytes) -> str:
    data = payload + sha256d(payload)[:4]
    number = int.from_bytes(data, 'big')
    result = ''
    while number:
        number, remainder = divmod(number, 58)
        result = ALPHABET[remainder] + result
    return '1' * (len(data) - len(data.lstrip(b'\0'))) + result


def bech32_encode(hrp: str, values: Sequence[int], encoding: int = 0x2bc830a3) -> str:
    chk = 1
    for value in [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp] + list(values) + [0] * 6:
        top = chk >> 25
        chk = ((chk & 0x1ffffff) << 5) ^ value
        for i, generator in enumerate((0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3)):
            if (top >> i) & 1:
                chk ^= generator
    chk ^= encoding
    return (
        hrp
        + '1'
        + ''.join(CHARSET[v] for v in values)
        + ''.join(CHARSET[(chk >> (5 * (5 - i))) & 31] for i in range(6))
    )


class ValidationTests(unittest.TestCase):
    def assertCode(self, raw: bytes, code: str, strict: bool = False) -> None:
        self.assertIn(code, codes(raw, strict))

    def test_official_eight_bip329_vectors_including_verbatim_vector_8(self) -> None:
        raw = (SAMPLES / 'valid-bip329.jsonl').read_bytes().replace(
            b'Account 1 Transaction',
            ('Account ' + chr(35) + '1 Transaction').encode(),
        )
        r = validate_bytes(raw)
        self.assertTrue(r.valid)
        self.assertEqual(r.records, 8)
        self.assertEqual(r.by_type, dict(tx=2, addr=1, pubkey=1, input=1, output=1, xpub=1, spscan=1))
        self.assertEqual((r.errors, r.warnings), (0, 0))

    def test_invalid_utf8_raises_input_error(self) -> None:
        with self.assertRaises(InputError):
            validate_bytes(b'\xff\xfe')

    def test_utf8_bom_and_bom_only_export(self) -> None:
        bom_only = validate_bytes(b'\xef\xbb\xbf')
        self.assertEqual([f.code for f in bom_only.findings], ['utf8_bom_not_allowed', 'empty_export'])
        self.assertEqual((bom_only.lines, bom_only.records), (0, 0))
        with_record = validate_bytes(b'\xef\xbb\xbf' + record())
        self.assertEqual([f.code for f in with_record.findings], ['utf8_bom_not_allowed'])
        self.assertEqual(with_record.records, 1)

    def test_empty_export_warning_and_strict_mode(self) -> None:
        default_report = validate_bytes(b'')
        self.assertTrue(default_report.valid)
        self.assertEqual((default_report.lines, default_report.records), (0, 0))
        self.assertEqual([f.code for f in default_report.findings], ['empty_export'])
        self.assertFalse(validate_bytes(b'', strict=True).valid)

    def test_crlf_warning_strict_and_bare_cr_error(self) -> None:
        valid = record()
        self.assertTrue(validate_bytes(valid + b'\r\n').valid)
        self.assertIn('crlf_line_ending', codes(valid + b'\r\n'))
        self.assertFalse(validate_bytes(valid + b'\r\n', strict=True).valid)
        self.assertCode(valid + b'\rX', 'bare_cr_in_line')

    def test_blank_lines_and_trailing_double_newline(self) -> None:
        valid = record()
        self.assertTrue(validate_bytes(valid + b'\n').valid)
        self.assertCode(valid + b'\n\n', 'blank_line')
        self.assertCode(valid + b'\n\n' + valid, 'blank_line')

    def test_multiline_json_array_wrapper_and_non_object(self) -> None:
        for raw, code in [
            (b'{\n}', 'invalid_json_line'),
            (b'[]', 'json_array_wrapper'),
            (b'"hello"', 'non_object_record'),
        ]:
            self.assertCode(raw, code)

    def test_duplicate_json_key_top_level_and_nested(self) -> None:
        for raw in (b'{"type":1,"type":2}', b'{"rate":{"USD":1,"USD":2}}'):
            self.assertCode(raw, 'duplicate_json_key')

    def test_json_bounds_depth_int_digits_decimal_constants_and_line_len(self) -> None:
        for raw, code in [
            (b'[' * 17 + b']' * 17, 'nesting_depth_exceeded'),
            (b'{"n":' + b'1' * 40 + b'}', 'integer_too_large'),
            (b'{"n":1e999}', 'decimal_out_of_bounds'),
            (b'{"n":NaN}', 'invalid_json_constant'),
            (b'{"n":Infinity}', 'invalid_json_constant'),
            (b' ' * 1048577 + b'{}', 'line_too_long'),
        ]:
            self.assertCode(raw, code)
        self.assertTrue(validate_bytes(record(label='{' * 30)).valid)

    def test_missing_non_string_and_empty_required_fields(self) -> None:
        for field in ('type', 'ref'):
            missing = {'type': 'tx', 'ref': TX}
            del missing[field]
            self.assertCode(json.dumps(missing).encode(), 'missing_required_field')
            for value, expected in ((1, 'invalid_field_type'), (None, 'invalid_field_type'), ('   ', 'empty_required_field')):
                obj: dict[str, Any] = {'type': 'tx', 'ref': TX}
                obj[field] = value
                self.assertCode(json.dumps(obj).encode(), expected)

    def test_unknown_record_type_warning_strict_and_safety_checks(self) -> None:
        leaked_xprv = json.loads((SAMPLES / 'invalid-key-leak.jsonl').read_text().splitlines()[0])['ref']
        unknown_ok = validate_bytes(record('vendor', 'abc'))
        self.assertTrue(unknown_ok.valid)
        self.assertIn('unknown_record_type', [f.code for f in unknown_ok.findings])
        self.assertFalse(validate_bytes(record('vendor', 'abc'), strict=True).valid)
        self.assertCode(record('vendor', 'abc', spendable=False), 'spendable_not_allowed')
        self.assertCode(record('vendor', leaked_xprv), 'private_key_leak')

    def test_tx_and_outpoint_ref_validation(self) -> None:
        for kind, ref in [('tx', TX), ('input', TX + ':0'), ('output', TX + ':4294967295')]:
            self.assertTrue(validate_bytes(record(kind, ref)).valid)
        self.assertCode(record('tx', TX.upper()), 'non_canonical_hex_case')
        self.assertCode(record('input', TX.upper() + ':0'), 'non_canonical_hex_case')
        for ref in ('z' * 64, TX[:-1]):
            self.assertCode(record('tx', ref), 'invalid_tx_ref')
        for ref in ('bad', TX, TX + ':01', TX + ':-1', TX + ':4294967296'):
            self.assertCode(record('output', ref), 'invalid_outpoint_ref')

    def test_pubkey_ref_xonly_compressed_uncompressed_and_off_curve(self) -> None:
        x = '79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798'
        y = '483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8'
        for ref in (x, '02' + x, '03' + x, '04' + x + y):
            self.assertTrue(validate_bytes(record('pubkey', ref)).valid)
        for ref in ('05' + x, '00', '00' * 33, '02' + '00' * 32, '04' + x + '00' * 32):
            self.assertCode(record('pubkey', ref), 'invalid_pubkey_ref')

    def test_addr_ref_base58_and_bech32_bech32m_validation(self) -> None:
        for version in (0x00, 0x05, 0x6F, 0xC4):
            self.assertTrue(validate_bytes(record('addr', base58check(bytes([version]) + bytes(20)))).valid)
        for ref in (
            '1BoatSLRHtKNngkdXEeobR76b53LETtpyT',
            'bc1q34aq5drpuwy3wgl9lhup9892qp6svr8ldzyy7c',
            'bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0',
        ):
            self.assertTrue(validate_bytes(record('addr', ref)).valid)
        for version, size, enc in ((0, 20, 1), (0, 32, 1), (1, 32, 0x2bc830a3)):
            addr = bech32_encode('bc', [version] + list(convertbits(bytes(size), 8, 5, True)), enc)
            self.assertTrue(validate_bytes(record('addr', addr)).valid)
            self.assertCode(record('addr', addr.upper()), 'non_canonical_bech32_case')
            wrong_enc = bech32_encode('bc', [version] + list(convertbits(bytes(size), 8, 5, True)), 1 if version else 0x2bc830a3)
            self.assertCode(record('addr', wrong_enc), 'invalid_checksum')
        self.assertCode(record('addr', 'bc1q34aq5drpuwy3wgl9lhup9892qp6svr8ldzyy7p'), 'invalid_checksum')
        b58_addr = base58check(bytes(21))
        self.assertCode(record('addr', b58_addr[:-1] + ('1' if b58_addr[-1] != '1' else '2')), 'invalid_checksum')
        for ref in (
            base58check(b'\x01' + bytes(20)),
            bech32_encode('bc', [0] + list(convertbits(bytes(19), 8, 5, True)), 1),
            'bC1q34aq5drpuwy3wgl9lhup9892qp6svr8ldzyy7c',
        ):
            self.assertCode(record('addr', ref), 'invalid_addr_ref')

    def test_xpub_ref_validation_and_bip32_invariants(self) -> None:
        xpub_line = (SAMPLES / 'valid-bip329.jsonl').read_text().splitlines()[5]
        xpub = json.loads(xpub_line)['ref']
        self.assertTrue(validate_bytes(xpub_line.encode()).valid)
        data = b58decode_check(xpub)
        for prefix in ('04b24746', '043587cf'):
            self.assertTrue(validate_bytes(record('xpub', base58check(bytes.fromhex(prefix) + data[4:]))).valid)
        self.assertCode(record('xpub', xpub[:-1] + ('1' if xpub[-1] != '1' else '2')), 'invalid_checksum')
        self.assertCode(record('xpub', 'bad!'), 'invalid_xpub_ref')
        for bad in (
            data[:-1],
            bytes(4) + data[4:],
            data[:5] + b'\x01' + data[6:],
            data[:9] + b'\x01' + data[10:],
            data[:45] + bytes(33),
        ):
            self.assertCode(record('xpub', base58check(bad)), 'invalid_xpub_ref')

    def test_spscan_ref_bip392_mainnet_testnet_and_failures(self) -> None:
        scan_line = (SAMPLES / 'valid-bip329.jsonl').read_text().splitlines()[6]
        scan = json.loads(scan_line)['ref']
        _, data, _ = bech32_decode(scan, 128)
        payload = convertbits(data[1:], 5, 8)

        def scan_ref(hrp: str, content: bytes, version: int = 0, encoding: int = 0x2bc830a3) -> str:
            return bech32_encode(hrp, [version] + list(convertbits(content, 8, 5, True)), encoding)

        testnet_scan = scan_ref('tspscan', payload)
        self.assertEqual((len(scan), len(testnet_scan)), (118, 119))
        for ref in (scan, testnet_scan):
            self.assertTrue(validate_bytes(record('spscan', ref)).valid)
        self.assertCode(record('spscan', scan.upper()), 'non_canonical_bech32_case')
        for ref in (
            scan[:-1] + ('q' if scan[-1] != 'q' else 'p'),
            scan_ref('spscan', payload, encoding=1),
        ):
            self.assertCode(record('spscan', ref), 'invalid_checksum')
        for ref in (
            'bad!',
            scan_ref('spscan', payload, version=1),
            scan_ref('spscan', payload[:-1]),
            scan_ref('spscan', bytes(32) + payload[32:]),
            scan_ref('spscan', payload[:32] + bytes(33)),
        ):
            self.assertCode(record('spscan', ref), 'invalid_spscan_ref')

    def test_private_key_leak_guard_all_categories_and_no_secret_echo(self) -> None:
        rows = [json.loads(line) for line in (SAMPLES / 'invalid-key-leak.jsonl').read_text().splitlines()]
        leaked_xprv, leaked_spspend, leaked_wif = rows[0]['ref'], rows[1]['ref'], rows[2]['keypath']
        leaked_uncompressed_wif = base58check(b'\x80' + bytes(31) + b'\x01')
        all_keys = [
            leaked_xprv,
            'zprv' + leaked_xprv[4:],
            leaked_spspend,
            't' + leaked_spspend,
            leaked_wif,
            leaked_uncompressed_wif,
        ]
        for value in all_keys:
            for field in ('ref', 'origin', 'keypath'):
                fields = {field: value}
                raw = (
                    record('addr', **fields)
                    if field == 'ref'
                    else record('addr', '1BoatSLRHtKNngkdXEeobR76b53LETtpyT', **fields)
                )
                report = validate_bytes(raw)
                self.assertTrue(any(f.code == 'private_key_leak' and f.field == field for f in report.findings))
                combined = format_text_report(report) + json.dumps(report.to_dict())
                self.assertNotIn(value, combined)

        # Parenthesized private key in ref repeated inside an alphanumeric unknown field name,
        # unknown type name, or duplicate key must never echo the leaked key in text or JSON output.
        for key in (leaked_xprv, leaked_spspend, leaked_wif):
            embedded_name = 'prefix' + key + 'suffix'
            raws = [
                record('tx', '(' + key + ')', **{embedded_name: 1}),
                record(embedded_name, '(' + key + ')'),
                ('{"type":"tx","ref":"(' + key + ')","' + embedded_name + '":1,"' + embedded_name + '":2}').encode(),
                record(key, key),
                record(**{key: 1}),
            ]
            for raw in raws:
                report = validate_bytes(raw)
                for output in (format_text_report(report), json.dumps(report.to_dict())):
                    self.assertNotIn(key, output)
                for args in (['-'], ['--json', '-']):
                    out = io.StringIO()
                    with contextlib.redirect_stdout(out):
                        main(args, stdin_bytes=raw)
                    self.assertNotIn(key, out.getvalue())

        # Raw ref/origin/keypath values must not leak via user-controlled field or type names.
        origin = 'wpkh([abcdefab])'
        path = '/0/123'
        for raw in (
            record(**{TX: 1}),
            record(TX, TX),
            record(origin=origin, **{origin: 1}),
            record('output', TX + ':0', keypath=path, **{path: 1}),
            ('{"type":"tx","ref":"' + TX + '","' + TX + '":1,"' + TX + '":2}').encode(),
            record('vendor', TX) + b'\n' + record(**{TX: 1}),
        ):
            for args in (['-'], ['--json', '-']):
                out = io.StringIO()
                with contextlib.redirect_stdout(out):
                    main(args, stdin_bytes=raw)
                for value in (TX, origin, path):
                    self.assertNotIn(value, out.getvalue())

        # Short ref on an unknown type must not redact static BIP-329 field or type names.
        mixed = validate_bytes(record('vendor', 'a') + b'\n' + record('addr', 'bc1q34aq5drpuwy3wgl9lhup9892qp6svr8ldzyy7c', label=1))
        self.assertIn('addr', mixed.by_type)
        self.assertTrue(any(f.code == 'invalid_field_type' and f.field == 'label' for f in mixed.findings))

    def test_label_type_and_255_char_length_warning(self) -> None:
        self.assertCode(record(label=1), 'invalid_field_type')
        self.assertTrue(validate_bytes(record(label='a' * 255)).valid)
        self.assertTrue(validate_bytes(record(label='a' * 256)).valid)
        self.assertCode(record(label='a' * 256), 'label_too_long')
        self.assertFalse(validate_bytes(record(label='a' * 256), strict=True).valid)

    def test_spendable_boolean_only_and_output_only(self) -> None:
        out = TX + ':0'
        for value in (True, False):
            self.assertTrue(validate_bytes(record('output', out, spendable=value)).valid)
        for value in ('true', 'false', 0, 1, None):
            self.assertCode(record('output', out, spendable=value), 'invalid_spendable_type')
        for kind, ref in (('tx', TX), ('addr', '1BoatSLRHtKNngkdXEeobR76b53LETtpyT'), ('input', out)):
            self.assertCode(record(kind, ref, spendable=False), 'spendable_not_allowed')

    def test_origin_valid_abbreviated_descriptors(self) -> None:
        for origin in (
            'pk([abcdefab])',
            'pkh([abcdefab])',
            "wpkh([abcdefab/84h/0'/1H])",
            'sh(wpkh([abcdefab]))',
            'tr([abcdefab])',
            'tr(musig([abcdefab],[12345678]))',
            'sp([abcdefab])',
            'multi(1,[abcdefab])',
            'sortedmulti(2,[abcdefab],[12345678])',
            'multi(2,[abcdefab],[12345678],[87654321])',
            'wsh(sortedmulti(2,[abcdefab],[12345678]))',
            'sh(wsh(multi(2,[abcdefab],[12345678])))',
        ):
            self.assertTrue(validate_origin(origin), origin)
            self.assertTrue(validate_bytes(record(origin=origin)).valid, origin)
        self.assertCode(record(origin='pk([ABCDefab])'), 'non_canonical_hex_case')

    def test_origin_rejects_checksum_keys_child_steps_nested_sp_and_bad_multi(self) -> None:
        self.assertCode(record(origin='pk([abcdefab])#abcd1234'), 'origin_has_checksum')
        for origin in (
            'pk([abcdefab]xpub)',
            'pk([abcdefab]02aa)',
            'wpkh([abcdefab]/0/*)',
            'sh(sp([abcdefab]))',
            'wsh(multi(3,[abcdefab],[12345678]))',
            'multi(2,[abcdefab])',
            'multi(1,[abcdefab],[12345678],[87654321],[deadbeef])',
            'pk( [abcdefab])',
            'pk([xxxxxxzz])',
        ):
            self.assertFalse(validate_origin(origin), origin)
            self.assertCode(record(origin=origin), 'invalid_origin')

    def test_additional_field_height_and_time_validation(self) -> None:
        out = TX + ':0'
        for kind, ref in (('tx', TX), ('input', out), ('output', out)):
            for height in (0, 800000):
                self.assertTrue(validate_bytes(record(kind, ref, height=height)).valid)
            for height in (True, 1.5):
                self.assertCode(record(kind, ref, height=height), 'invalid_field_type')
            self.assertCode(record(kind, ref, height=-1), 'invalid_field_value')
            for ts in ('2025-01-01T00:00:00Z', '2025-01-01T00:00:00+02:00'):
                self.assertTrue(validate_bytes(record(kind, ref, time=ts)).valid)
            self.assertCode(record(kind, ref, time='2025-01-01T00:00:00'), 'naive_iso_timestamp')
            for ts in ('2025-02-30T00:00:00Z', '2025-01-01T00:00:00+25:00'):
                self.assertCode(record(kind, ref, time=ts), 'invalid_iso_timestamp')

    def test_additional_field_fee_and_value_signed_vs_unsigned(self) -> None:
        out = TX + ':0'
        for fee in (0, 250):
            self.assertTrue(validate_bytes(record(fee=fee)).valid)
        self.assertCode(record(fee=-1), 'invalid_field_value')
        for fee in (True, 1.5):
            self.assertCode(record(fee=fee), 'invalid_field_type')
        for value in (-100, 0, 100):
            self.assertTrue(validate_bytes(record(value=value)).valid)
        for kind in ('input', 'output'):
            for value in (0, 100):
                self.assertTrue(validate_bytes(record(kind, out, value=value)).valid)
            self.assertCode(record(kind, out, value=-1), 'invalid_field_value')
            for value in (True, 1.5):
                self.assertCode(record(kind, out, value=value), 'invalid_field_type')
        for value in (True, 1.5):
            self.assertCode(record(value=value), 'invalid_field_type')

    def test_additional_field_rate_and_fmv_decimal_and_currency_codes(self) -> None:
        out = TX + ':0'
        for kind, ref, field in (('tx', TX, 'rate'), ('input', out, 'fmv'), ('output', out, 'fmv')):
            for amount in (1, 1.5):
                self.assertTrue(validate_bytes(record(kind, ref, **{field: {'USD': amount}})).valid)
            self.assertCode(record(kind, ref, **{field: {}}), 'empty_currency_map')
            for amount in ('1', True):
                self.assertCode(record(kind, ref, **{field: {'USD': amount}}), 'invalid_field_type')
            self.assertCode(record(kind, ref, **{field: {'USD': -1}}), 'invalid_field_value')
            self.assertCode(record(kind, ref, **{field: {'BTC1': 1}}), 'non_iso4217_currency_code')
            for currency in ('', 'US$'):
                self.assertCode(record(kind, ref, **{field: {currency: 1}}), 'invalid_currency_code')
        self.assertCode(record(rate={'USD': 0}), 'invalid_field_value')
        for kind in ('input', 'output'):
            self.assertTrue(validate_bytes(record(kind, out, fmv={'USD': 0})).valid)

    def test_additional_field_keypath_relative_and_full_descriptor(self) -> None:
        out = TX + ':0'
        for path in (
            '/0/12',
            "/84h/0'/0'/1/0",
            'wpkh(abc)#qpzry9x8',
            'multi(1,0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798)',
            'sortedmulti(1,0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798)',
        ):
            self.assertTrue(validate_keypath(path), path)
            self.assertTrue(validate_bytes(record('output', out, keypath=path)).valid, path)
        for path in ('/01', '/0/*', '/0/', 'bad(abc)', 'wpkh(abc', 'wpkh( abc)'):
            self.assertFalse(validate_keypath(path), path)
            self.assertCode(record('output', out, keypath=path), 'invalid_keypath')

    def test_additional_field_heights_on_addr(self) -> None:
        addr = '1BoatSLRHtKNngkdXEeobR76b53LETtpyT'
        for value in ([], [800000, 800001]):
            self.assertTrue(validate_bytes(record('addr', addr, heights=value)).valid)
        for value in ([0], [-1]):
            self.assertCode(record('addr', addr, heights=value), 'invalid_field_value')
        for value in ([True], ['800000'], 800000):
            self.assertCode(record('addr', addr, heights=value), 'invalid_field_type')

    def test_misplaced_additional_fields_and_unknown_extra_field(self) -> None:
        addr = '1BoatSLRHtKNngkdXEeobR76b53LETtpyT'
        for kind, ref, field, value in (
            ('addr', addr, 'fee', 1),
            ('addr', addr, 'rate', {'USD': 1}),
            ('tx', TX, 'heights', []),
            ('xpub', 'bad', 'fmv', {'USD': 1}),
            ('tx', TX, 'keypath', '/0'),
        ):
            self.assertCode(record(kind, ref, **{field: value}), 'field_not_allowed_for_type')
        extra = validate_bytes(record(vendor_note='x'))
        self.assertTrue(extra.valid)
        self.assertIn('unknown_field', [f.code for f in extra.findings])
        self.assertFalse(validate_bytes(record(vendor_note='x'), strict=True).valid)

    def test_cross_record_duplicates_and_three_record_conflicts(self) -> None:
        dup = record() + b'\n' + record()
        self.assertEqual(codes(dup), ['duplicate_record'])
        for field, first, second, code in (
            ('label', 'A', 'B', 'conflicting_label'),
            ('spendable', False, True, 'conflicting_spendable'),
        ):
            raw = b'\n'.join(record('output', TX + ':0', **v) for v in ({}, {field: first}, {field: second}))
            report = validate_bytes(raw)
            self.assertTrue(any(f.line == 3 and f.code == 'duplicate_record' for f in report.findings))
            self.assertTrue(any(f.line == 3 and f.code == code for f in report.findings))
        distinct_origins = record(origin='pk([abcdefab])') + b'\n' + record(origin='pk([12345678])')
        self.assertTrue(validate_bytes(distinct_origins).valid)
        self.assertEqual(codes(distinct_origins), [])

    def test_cli_missing_argument_and_unknown_flag_exit_2(self) -> None:
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(main([]), 2)
            self.assertEqual(main(['--unknown', 'x']), 2)

    def test_cli_unreadable_file_and_invalid_utf8_stdin_exit_2(self) -> None:
        for args, data in ((['missing-file'], None), (['-'], b'\xff')):
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                self.assertEqual(main(args, stdin_bytes=data), 2)
            self.assertTrue(err.getvalue().strip())

    def test_cli_stdin_json_and_strict_exit_codes(self) -> None:
        cases = (
            (record(), False, 0, True),
            (b'', False, 0, True),
            (b'', True, 1, False),
            (b'{}', False, 1, False),
        )
        for raw, strict, expected_rc, expected_valid in cases:
            out = io.StringIO()
            argv = (['--strict'] if strict else []) + ['--json', '-']
            with contextlib.redirect_stdout(out):
                rc = main(argv, stdin_bytes=raw)
            self.assertEqual(rc, expected_rc)
            parsed = json.loads(out.getvalue())
            self.assertEqual(parsed['valid'], expected_valid)

        surrogate_raw = b'{"type":"\\ud800","ref":"abc","\\ud801":1}'
        for args in (['-'], ['--json', '-']):
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = main(args, stdin_bytes=surrogate_raw)
            self.assertEqual(rc, 0)
            out.getvalue().encode('utf-8')
            if '--json' in args:
                self.assertTrue(json.loads(out.getvalue())['valid'])

    def test_bundled_samples_match_expected_verdicts(self) -> None:
        rows = [json.loads(line) for line in (SAMPLES / 'invalid-key-leak.jsonl').read_text().splitlines()]
        markers = [rows[0]['ref'], rows[1]['ref'], rows[2]['keypath']]
        expected_samples = [
            ('valid-bip329', 0, 0, 0),
            ('valid-accounting', 0, 0, 0),
            ('invalid-issues', 1, 6, 1),
            ('invalid-key-leak', 1, 3, 0),
        ]
        for name, expected_rc, errors, warnings in expected_samples:
            sample_path = str(SAMPLES / (name + '.jsonl'))
            for flags in ([], ['--json']):
                out, err = io.StringIO(), io.StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    self.assertEqual(main(flags + [sample_path]), expected_rc)
                combined = out.getvalue() + err.getvalue()
                for marker in markers:
                    self.assertNotIn(marker, combined)
                if flags:
                    parsed = json.loads(out.getvalue())
                    summary = parsed['summary']
                    self.assertEqual((summary['errors'], summary['warnings']), (errors, warnings))
                    self.assertEqual(len(parsed['findings']), errors + warnings)
