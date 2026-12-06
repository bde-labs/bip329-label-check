from __future__ import annotations
import hashlib
from typing import Iterable, List, Tuple

P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'
CHARSET = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l'

class ChecksumError(ValueError):
    pass

def sha256d(data: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()

def valid_scalar(data: bytes) -> bool:
    return len(data) == 32 and 0 < int.from_bytes(data, 'big') < N

def valid_point(data: bytes) -> bool:
    if len(data) == 32:
        x = int.from_bytes(data, 'big')
    elif len(data) == 33 and data[0] in (2, 3):
        x = int.from_bytes(data[1:], 'big')
    elif len(data) == 65 and data[0] == 4:
        x, y = int.from_bytes(data[1:33], 'big'), int.from_bytes(data[33:], 'big')
        return 0 < x < P and 0 <= y < P and (y*y - x*x*x - 7) % P == 0
    else:
        return False
    return 0 < x < P and pow((x*x*x + 7) % P, (P-1)//2, P) == 1

def b58decode_raw(s: str, max_len: int = 120) -> bytes:
    if not s or len(s) > max_len:
        raise ValueError('invalid base58')
    n = 0
    for c in s:
        if c not in ALPHABET:
            raise ValueError('invalid base58')
        n = n * 58 + ALPHABET.index(c)
    return b'\0' * (len(s) - len(s.lstrip('1'))) + (n.to_bytes((n.bit_length()+7)//8, 'big') if n else b'')

def b58decode_check(s: str, max_len: int = 120) -> bytes:
    data = b58decode_raw(s, max_len)
    if len(data) < 4 or sha256d(data[:-4])[:4] != data[-4:]:
        raise ChecksumError('checksum')
    return data[:-4]

def bech32_decode(s: str, max_len: int = 90) -> Tuple[str, List[int], int]:
    if len(s) > max_len or len(s) < 8 or any(ord(c) < 33 or ord(c) > 126 for c in s) or (s.lower() != s and s.upper() != s):
        raise ValueError('invalid bech32')
    s = s.lower()
    pos = s.rfind('1')
    if pos < 1 or pos + 7 > len(s) or any(c not in CHARSET for c in s[pos+1:]):
        raise ValueError('invalid bech32')
    hrp = s[:pos]
    values = [CHARSET.index(c) for c in s[pos+1:]]
    chk = 1
    for v in [ord(c)>>5 for c in hrp] + [0] + [ord(c)&31 for c in hrp] + values:
        top = chk >> 25
        chk = ((chk & 0x1ffffff) << 5) ^ v
        for i, g in enumerate((0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3)):
            if (top >> i) & 1:
                chk ^= g
    if chk not in (1, 0x2bc830a3):
        raise ChecksumError('checksum')
    return hrp, values[:-6], chk

def convertbits(data: Iterable[int], frombits: int, tobits: int, pad: bool = False) -> bytes:
    acc = bits = 0
    result = []
    for v in data:
        if v < 0 or v >> frombits:
            raise ValueError('invalid data')
        acc = ((acc << frombits) | v) & ((1 << (frombits + tobits - 1)) - 1)
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            result.append((acc >> bits) & ((1 << tobits)-1))
    if pad:
        if bits:
            result.append((acc << (tobits-bits)) & ((1 << tobits)-1))
    elif bits >= frombits or ((acc << (tobits-bits)) & ((1 << tobits)-1)):
        raise ValueError('invalid padding')
    return bytes(result)
