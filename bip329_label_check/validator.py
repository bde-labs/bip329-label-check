from __future__ import annotations
import datetime
import re
from decimal import Decimal
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple, Union
from .models import Finding, InputError, ValidationReport
from .crypto import b58decode_check, bech32_decode, convertbits, valid_point, valid_scalar, ChecksumError
from .json_io import parse_json_line, ParseError
from .leaks import contains_embedded_key_pattern, detect_private_key_leak, find_private_key_leaks
from .descriptors import validate_origin, validate_keypath

KNOWN = {'tx', 'addr', 'pubkey', 'input', 'output', 'xpub', 'spscan'}
PUBLIC = {
    bytes.fromhex(x)
    for x in (
        '0488b21e', '043587cf', '049d7cb2', '04b24746', '0295b43f',
        '02aa7ed3', '044a5262', '045f1cf6', '024289ef', '02575483',
    )
}
ADDITIONAL: Dict[str, Set[str]] = {
    'height': {'tx', 'input', 'output'},
    'time': {'tx', 'input', 'output'},
    'fee': {'tx'},
    'value': {'tx', 'input', 'output'},
    'rate': {'tx'},
    'fmv': {'input', 'output'},
    'keypath': {'addr', 'input', 'output'},
    'heights': {'addr'},
}
KNOWN_FIELDS = {'type', 'ref', 'label', 'spendable', 'origin', *ADDITIONAL.keys()}
HEX = r'[0-9a-fA-F]'


def check_ref(kind: str, ref: str) -> Optional[str]:
    try:
        if kind == 'tx':
            if not re.fullmatch(HEX + '{64}', ref):
                raise ValueError()
        elif kind in ('input', 'output'):
            m = re.fullmatch('(' + HEX + r'{64}):(0|[1-9][0-9]{0,9})', ref)
            if not m or int(m.group(2)) > 4294967295:
                raise ValueError()
        elif kind == 'pubkey':
            if not re.fullmatch(r'[0-9a-fA-F]+', ref) or len(ref) not in (64, 66, 130) or not valid_point(bytes.fromhex(ref)):
                raise ValueError()
        elif kind == 'addr':
            if ref.lower().startswith(('bc1', 'tb1', 'bcrt1')):
                hrp, data, enc = bech32_decode(ref, 90)
                if hrp not in ('bc', 'tb', 'bcrt') or not data or data[0] > 16:
                    raise ValueError()
                if enc != (1 if data[0] == 0 else 0x2bc830a3):
                    raise ChecksumError()
                program = convertbits(data[1:], 5, 8)
                if len(program) not in (20, 32) if data[0] == 0 else not 2 <= len(program) <= 40:
                    raise ValueError()
            else:
                data_bytes = b58decode_check(ref, 40)
                if len(data_bytes) != 21 or data_bytes[0] not in (0, 5, 111, 196):
                    raise ValueError()
        elif kind == 'xpub':
            data_bytes = b58decode_check(ref, 120)
            if (
                len(data_bytes) != 78
                or data_bytes[:4] not in PUBLIC
                or (data_bytes[4] == 0 and data_bytes[5:13] != bytes(8))
                or not valid_point(data_bytes[45:])
            ):
                raise ValueError()
        elif kind == 'spscan':
            hrp, data, enc = bech32_decode(ref, 128)
            if enc != 0x2bc830a3:
                raise ChecksumError()
            if hrp not in ('spscan', 'tspscan') or not data or data[0] != 0:
                raise ValueError()
            payload = convertbits(data[1:], 5, 8)
            if len(payload) != 65 or not valid_scalar(payload[:32]) or not valid_point(payload[32:]):
                raise ValueError()
    except ChecksumError:
        return 'invalid_checksum'
    except (ValueError, OverflowError):
        return 'invalid_' + ('outpoint' if kind in ('input', 'output') else kind) + '_ref'
    return None


def validate_file(path: Union[str, Path], strict: bool = False) -> ValidationReport:
    try:
        raw = Path(path).read_bytes()
    except OSError as exc:
        raise InputError('Could not read input file.') from exc
    return validate_bytes(raw, strict)


def validate_bytes(raw: bytes, strict: bool = False) -> ValidationReport:
    try:
        text = raw.decode('utf-8')
    except UnicodeDecodeError as exc:
        raise InputError('Input is not valid UTF-8.') from exc
    findings: List[Finding] = []
    counts: Dict[str, int] = {}
    seen: Dict[Tuple[str, str, str], List[Any]] = {}
    sensitive_values: Set[str] = set()
    leaked_tokens: Set[str] = set()
    records = 0

    def add(
        line: int,
        severity: str,
        code: str,
        field: Optional[str] = None,
        message: Optional[str] = None,
    ) -> None:
        findings.append(
            Finding(line, severity, code, field, message or code.replace('_', ' ').capitalize() + '.')
        )

    if text.startswith('\ufeff'):
        add(1, 'error', 'utf8_bom_not_allowed')
        text = text[1:]
    if not text:
        add(1, 'warning', 'empty_export')
        lines: List[str] = []
    else:
        lines = (text[:-1] if text.endswith('\n') else text).split('\n')

    for num, line in enumerate(lines, 1):
        if line.endswith('\r'):
            add(num, 'warning', 'crlf_line_ending')
            line = line[:-1]
        if '\r' in line:
            add(num, 'error', 'bare_cr_in_line')
            continue
        if not line.strip():
            add(num, 'error', 'blank_line')
            continue
        try:
            obj = parse_json_line(line, sensitive_values, leaked_tokens)
        except ParseError as exc:
            add(num, 'error', exc.code, exc.field)
            continue
        if isinstance(obj, list):
            add(num, 'error', 'json_array_wrapper')
            continue
        if not isinstance(obj, dict):
            add(num, 'error', 'non_object_record')
            continue
        records += 1
        for field in ('type', 'ref'):
            if field not in obj:
                add(num, 'error', 'missing_required_field', field)
            elif not isinstance(obj[field], str):
                add(num, 'error', 'invalid_field_type', field)
            elif not obj[field].strip():
                add(num, 'error', 'empty_required_field', field)
        kind, ref = obj.get('type'), obj.get('ref')
        good_kind = isinstance(kind, str) and bool(kind.strip())
        good_ref = isinstance(ref, str) and bool(ref.strip())
        if good_kind:
            counts[kind] = counts.get(kind, 0) + 1
            if kind not in KNOWN:
                add(num, 'warning', 'unknown_record_type', 'type')
        leaks: Set[str] = set()
        for field in ('ref', 'origin', 'keypath'):
            matches = find_private_key_leaks(obj.get(field))
            if matches:
                leaks.add(field)
                for _, token in matches:
                    leaked_tokens.add(token)
                category = matches[0][0]
                add(
                    num,
                    'error',
                    'private_key_leak',
                    field,
                    "Private key material (%s) detected in '%s'." % (category, field),
                )
        if good_kind and good_ref and kind in KNOWN and 'ref' not in leaks:
            code = check_ref(kind, ref)
            if code:
                msg = (
                    'Bech32/Bech32m address checksum verification failed.'
                    if code == 'invalid_checksum' and kind == 'addr' and ref.lower().startswith(('bc1', 'tb1', 'bcrt1'))
                    else None
                )
                add(num, 'error', code, 'ref', msg)
            elif kind in ('tx', 'input', 'output', 'pubkey') and re.search('[A-F]', ref.split(':')[0]):
                add(num, 'warning', 'non_canonical_hex_case', 'ref')
            elif (
                kind in ('addr', 'spscan')
                and ref.lower().startswith(('bc1', 'tb1', 'bcrt1', 'spscan1', 'tspscan1'))
                and ref == ref.upper()
            ):
                add(num, 'warning', 'non_canonical_bech32_case', 'ref')
        if 'label' in obj:
            if not isinstance(obj['label'], str):
                add(num, 'error', 'invalid_field_type', 'label')
            elif len(obj['label']) > 255:
                add(num, 'warning', 'label_too_long', 'label')
        if 'spendable' in obj:
            if kind != 'output':
                add(num, 'error', 'spendable_not_allowed', 'spendable', "Field 'spendable' is only permitted on 'output' records.")
            elif type(obj['spendable']) is not bool:
                add(num, 'error', 'invalid_spendable_type', 'spendable', "Field 'spendable' must be a JSON boolean (true or false).")
        if 'origin' in obj and 'origin' not in leaks:
            origin = obj['origin']
            if isinstance(origin, str) and '#' in origin:
                add(num, 'error', 'origin_has_checksum', 'origin', "Field 'origin' must not include a '#checksum' suffix.")
            elif not validate_origin(origin):
                add(num, 'error', 'invalid_origin', 'origin')
            elif any(re.search('[A-F]', x) for x in re.findall(r'\[([0-9a-fA-F]{8})', origin)):
                add(num, 'warning', 'non_canonical_hex_case', 'origin')
        if good_kind and kind in KNOWN:
            for field, value in obj.items():
                if field in ('type', 'ref', 'label', 'spendable', 'origin'):
                    continue
                if field not in ADDITIONAL:
                    add(num, 'warning', 'unknown_field', field)
                    continue
                if kind not in ADDITIONAL[field]:
                    add(num, 'error', 'field_not_allowed_for_type', field)
                    continue
                if field in ('height', 'fee', 'value'):
                    if type(value) is not int:
                        add(num, 'error', 'invalid_field_type', field)
                        continue
                    low = -2100000000000000 if field == 'value' and kind == 'tx' else 0
                    high = 10000000 if field == 'height' else 2100000000000000
                    if not low <= value <= high:
                        add(num, 'error', 'invalid_field_value', field)
                elif field == 'time':
                    m = (
                        re.fullmatch(
                            r'([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.[0-9]{1,9})?(Z|([+-])([0-9]{2}):([0-9]{2}))?',
                            value,
                        )
                        if isinstance(value, str)
                        else None
                    )
                    try:
                        if not m or int(m[1]) < 1970:
                            raise ValueError()
                        datetime.datetime(*map(int, m.group(1, 2, 3, 4, 5, 6)))
                        if m[8] and (int(m[9]) > 23 or int(m[10]) > 59):
                            raise ValueError()
                        if not m[7]:
                            add(num, 'warning', 'naive_iso_timestamp', field)
                    except ValueError:
                        add(num, 'error', 'invalid_iso_timestamp', field)
                elif field in ('rate', 'fmv'):
                    if not isinstance(value, dict):
                        add(num, 'error', 'invalid_field_type', field)
                        continue
                    if not value:
                        add(num, 'error', 'empty_currency_map', field)
                    for currency, amount in value.items():
                        if not re.fullmatch('[A-Z]{3}', currency):
                            is_non_iso = bool(re.fullmatch('[A-Za-z0-9]{2,10}', currency))
                            add(
                                num,
                                'warning' if is_non_iso else 'error',
                                'non_iso4217_currency_code' if is_non_iso else 'invalid_currency_code',
                                field,
                            )
                        if not (type(amount) is int or isinstance(amount, Decimal)):
                            add(num, 'error', 'invalid_field_type', field)
                        elif amount < 0 or (field == 'rate' and amount == 0):
                            add(num, 'error', 'invalid_field_value', field)
                elif field == 'keypath' and field not in leaks:
                    if not validate_keypath(value):
                        add(num, 'error', 'invalid_keypath', field)
                elif field == 'heights':
                    if not isinstance(value, list):
                        add(num, 'error', 'invalid_field_type', field)
                    else:
                        for h in value:
                            if type(h) is not int:
                                add(num, 'error', 'invalid_field_type', field)
                            elif not 1 <= h <= 10000000:
                                add(num, 'error', 'invalid_field_value', field)
        if good_kind and good_ref:
            key = (kind, ref, obj.get('origin') if isinstance(obj.get('origin'), str) else '')
            label = obj.get('label') if isinstance(obj.get('label'), str) else None
            spend = obj.get('spendable') if kind == 'output' and type(obj.get('spendable')) is bool else None
            if key not in seen:
                seen[key] = [num, label, num, spend, num]
            else:
                entry = seen[key]
                add(
                    num,
                    'warning',
                    'duplicate_record',
                    None,
                    "Duplicate '%s' record key (first seen on line %d)." % (kind, entry[0])
                    if kind in KNOWN
                    else 'Duplicate record key (first seen on line %d).' % entry[0],
                )
                if spend is not None:
                    if entry[3] is None:
                        entry[3:5] = [spend, num]
                    elif spend != entry[3]:
                        add(
                            num,
                            'error',
                            'conflicting_spendable',
                            'spendable',
                            "Conflicting 'spendable' flag for output record (conflicts with line %d)." % entry[4],
                        )
                if label is not None:
                    if entry[1] is None:
                        entry[1:3] = [label, num]
                    elif label != entry[1]:
                        add(
                            num,
                            'error',
                            'conflicting_label',
                            'label',
                            "Conflicting 'label' value for '%s' record (conflicts with line %d)." % (kind, entry[2])
                            if kind in KNOWN
                            else 'Conflicting label value (conflicts with line %d).' % entry[2],
                        )

    # User-controlled field names and unknown type names can echo raw sensitive
    # values or detected private-key substrings (even embedded inside an
    # alphanumeric identifier). Known schema fields and known record types are
    # fixed BIP-329 constants and are never redacted.
    leaked_lower = [tok.lower() for tok in leaked_tokens]

    def safe_name(name: str, allowed_constants: Set[str]) -> str:
        if name in allowed_constants:
            return name
        name_lower = name.lower()
        if (
            detect_private_key_leak(name)
            or contains_embedded_key_pattern(name)
            or any(value in name for value in sensitive_values)
            or any(tok in name_lower for tok in leaked_lower)
        ):
            return '[redacted]'
        return name

    for finding in findings:
        if finding.field is not None:
            finding.field = safe_name(finding.field, KNOWN_FIELDS)
    safe_counts: Dict[str, int] = {}
    for kind, count in counts.items():
        name = safe_name(kind, KNOWN)
        safe_counts[name] = safe_counts.get(name, 0) + count
    errors = sum(f.severity == 'error' for f in findings)
    warnings = sum(f.severity == 'warning' for f in findings)
    return ValidationReport(
        not errors and not (strict and warnings),
        strict,
        len(lines),
        records,
        errors,
        warnings,
        safe_counts,
        findings,
    )
