from __future__ import annotations
import json
from decimal import Decimal, InvalidOperation
from typing import Any, Dict, List, Optional, Set, Tuple
from .leaks import find_private_key_leaks

MAX_LINE_BYTES = 1_048_576
MAX_DEPTH = 16
MAX_INT_DIGITS = 30
MAX_DECIMAL_CHARS = 64
MAX_DECIMAL_EXP = 50


class ParseError(Exception):
    def __init__(self, code: str, field: Optional[str] = None) -> None:
        super().__init__(code)
        self.code = code
        self.field = field


def check_nesting_depth(line: str) -> None:
    depth = 0
    inside = False
    escaped = False
    for c in line:
        if inside:
            if escaped:
                escaped = False
            elif c == '\\':
                escaped = True
            elif c == '"':
                inside = False
        elif c == '"':
            inside = True
        elif c in '[{':
            depth += 1
            if depth > MAX_DEPTH:
                raise ParseError('nesting_depth_exceeded')
        elif c in ']}':
            depth -= 1


def parse_json_line(
    line: str,
    sensitive_values: Optional[Set[str]] = None,
    leaked_tokens: Optional[Set[str]] = None,
) -> Any:
    if len(line.encode('utf-8')) > MAX_LINE_BYTES:
        raise ParseError('line_too_long')
    check_nesting_depth(line)
    duplicates: List[str] = []

    def pairs(items: List[Tuple[str, Any]]) -> Dict[str, Any]:
        d: Dict[str, Any] = {}
        for k, v in items:
            if sensitive_values is not None and k in ('ref', 'origin', 'keypath') and isinstance(v, str) and v:
                sensitive_values.add(v)
            if leaked_tokens is not None:
                if isinstance(k, str):
                    for _, tok in find_private_key_leaks(k):
                        leaked_tokens.add(tok)
                if isinstance(v, str):
                    for _, tok in find_private_key_leaks(v):
                        leaked_tokens.add(tok)
            if k in d:
                duplicates.append(k)
            d[k] = v
        return d

    def integer(s: str) -> int:
        digits = s[1:] if s.startswith('-') else s
        if len(digits) > MAX_INT_DIGITS:
            raise ParseError('integer_too_large')
        return int(s)

    def decimal(s: str) -> Decimal:
        try:
            if len(s) > MAX_DECIMAL_CHARS:
                raise ParseError('decimal_out_of_bounds')
            d = Decimal(s)
            if not d.is_finite():
                raise ParseError('invalid_json_constant')
            exponent = d.as_tuple().exponent
            if not isinstance(exponent, int) or abs(exponent) > MAX_DECIMAL_EXP or abs(d.adjusted()) > MAX_DECIMAL_EXP:
                raise ParseError('decimal_out_of_bounds')
            return d
        except InvalidOperation:
            raise ParseError('decimal_out_of_bounds')

    def constant(_s: str) -> Any:
        raise ParseError('invalid_json_constant')

    try:
        result = json.loads(
            line,
            object_pairs_hook=pairs,
            parse_int=integer,
            parse_float=decimal,
            parse_constant=constant,
        )
        if duplicates:
            raise ParseError('duplicate_json_key', duplicates[0])
        return result
    except RecursionError:
        raise ParseError('nesting_depth_exceeded')
    except ValueError:
        raise ParseError('invalid_json_line')
