from __future__ import annotations
import re


def steps(s: str) -> bool:
    parts = s.split('/')[1:]
    return len(parts) <= 16 and all(
        re.fullmatch(r"(?:0|[1-9][0-9]{0,9})['hH]?", p) and int(p.rstrip("'hH")) <= 2147483647
        for p in parts
    )


def validate_origin(origin: object) -> bool:
    if not isinstance(origin, str) or not origin or len(origin) > 512:
        return False
    key = r"\[[0-9a-fA-F]{8}(?:/(?:0|[1-9][0-9]{0,9})['hH]?){0,16}\]"
    for m in re.finditer(key, origin):
        if not steps(m.group()[1:-1]):
            return False
    multi = r'(?:multi|sortedmulti)\(([1-9][0-9]*),(' + key + r'(?:,' + key + r')*)\)'
    bare_multi = re.fullmatch(multi, origin)
    if bare_multi is not None:
        count = bare_multi.group(2).count('[')
        return 1 <= int(bare_multi.group(1)) <= count <= 3
    for m in re.finditer(multi, origin):
        count = m.group(2).count('[')
        if not 1 <= int(m.group(1)) <= count <= 20:
            return False
    simple = r'(?:pk|pkh|wpkh)\(' + key + r'\)'
    wsinner = r'(?:(?:pk|pkh)\(' + key + r'\)|' + multi + r')'
    wsh = r'wsh\(' + wsinner + r'\)'
    shinner = r'(?:' + simple + '|' + wsh + '|' + multi + ')'
    musig = r'musig\(' + key + r'(?:,' + key + r'){1,19}\)'
    expr = r'(?:' + simple + r'|sp\(' + key + r'\)|tr\((?:' + key + '|' + musig + r')\)|sh\(' + shinner + r'\)|' + wsh + ')'
    return re.fullmatch(expr, origin) is not None


def validate_keypath(value: object) -> bool:
    if not isinstance(value, str) or not value or len(value) > 512:
        return False
    if value.startswith('/'):
        return bool(re.fullmatch(r"(?:/(?:0|[1-9][0-9]{0,9})['hH]?){1,16}", value)) and steps(value)
    if not re.fullmatch(r"[A-Za-z0-9()\[\]/,'*{}#._:-]{1,512}", value):
        return False
    body, sep, checksum = value.partition('#')
    if sep and not re.fullmatch(r'[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{8}', checksum):
        return False
    if not re.match(r'^(?:pk|pkh|wpkh|sh|wsh|tr|sp|addr|raw|combo|multi|sortedmulti)\(', body):
        return False
    depth = 0
    for i, c in enumerate(body):
        if c == '(':
            depth += 1
        if c == ')':
            depth -= 1
            if depth < 0 or (depth == 0 and i != len(body) - 1):
                return False
    return depth == 0 and body.endswith(')')
