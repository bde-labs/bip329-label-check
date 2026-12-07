from __future__ import annotations
import re
from typing import List, Optional, Tuple
from .crypto import b58decode_check, valid_scalar

PRIVATE = {
    bytes.fromhex(x)
    for x in (
        '0488ade4', '04358394', '049d7878', '04b2430c', '0295b005',
        '02aa7a99', '044a4e28', '045f18bc', '024285b5', '02575048',
    )
}
_SPSPEND_TOKEN_RE = re.compile(r't?spspend1[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{10,140}', re.I)
_XPRV_TOKEN_RE = re.compile(
    r'(?:xprv|tprv|yprv|zprv|Yprv|Zprv|uprv|vprv|Uprv|Vprv)[1-9A-HJ-NP-Za-km-z]{20,120}'
)
_WIF_TOKEN_RE = re.compile(r'[5KL9c][1-9A-HJ-NP-Za-km-z]{50,51}')


def find_private_key_leaks(text: object) -> List[Tuple[str, str]]:
    if not isinstance(text, str):
        return []
    matches: List[Tuple[str, str]] = []
    for word in re.findall(r'[A-Za-z0-9]+', text):
        if _SPSPEND_TOKEN_RE.fullmatch(word):
            matches.append(('silent_payment_spend_key', word))
            continue
        if _XPRV_TOKEN_RE.fullmatch(word):
            matches.append(('extended_private_key', word))
            continue
        try:
            data = b58decode_check(word, 120)
        except ValueError:
            continue
        if len(data) == 78 and data[:4] in PRIVATE:
            matches.append(('extended_private_key', word))
            continue
        if (
            _WIF_TOKEN_RE.fullmatch(word)
            and len(data) in (33, 34)
            and data[0] in (0x80, 0xEF)
            and valid_scalar(data[1:33])
            and (len(data) == 33 or data[-1] == 1)
        ):
            matches.append(('wif_private_key', word))
    return matches


def detect_private_key_leak(text: object) -> Optional[str]:
    matches = find_private_key_leaks(text)
    return matches[0][0] if matches else None


def contains_embedded_key_pattern(text: str) -> bool:
    return bool(_SPSPEND_TOKEN_RE.search(text) or _XPRV_TOKEN_RE.search(text))
