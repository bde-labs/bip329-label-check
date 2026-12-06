from __future__ import annotations
import argparse
import json
import sys
from typing import Optional, Sequence
from . import InputError, ValidationReport, validate_bytes, validate_file


def format_text_report(report: ValidationReport) -> str:
    lines = []
    for f in report.findings:
        field = ' (%s)' % f.field if f.field else ''
        lines.append('line %d [%s] %s%s: %s' % (f.line, f.severity, f.code, field, f.message))
    counts = ', '.join('%s=%d' % item for item in sorted(report.by_type.items()))
    lines.append(
        '%s: %d record(s), %d error(s), %d warning(s) [%s]'
        % ('VALID' if report.valid else 'INVALID', report.records, report.errors, report.warnings, counts)
    )
    return '\n'.join(lines).encode('utf-8', 'backslashreplace').decode('utf-8')


def main(argv: Optional[Sequence[str]] = None, stdin_bytes: Optional[bytes] = None) -> int:
    parser = argparse.ArgumentParser(prog='bip329-label-check')
    parser.add_argument('--strict', action='store_true')
    parser.add_argument('--json', action='store_true')
    parser.add_argument('file')
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return exc.code if isinstance(exc.code, int) else 2
    try:
        if args.file == '-':
            raw = stdin_bytes if stdin_bytes is not None else sys.stdin.buffer.read()
            report = validate_bytes(raw, args.strict)
        else:
            report = validate_file(args.file, args.strict)
    except (InputError, OSError) as exc:
        print(str(exc), file=sys.stderr)
        return 2
    print(json.dumps(report.to_dict(), indent=2, ensure_ascii=True) if args.json else format_text_report(report))
    return 0 if report.valid else 1


if __name__ == '__main__':
    sys.exit(main())
