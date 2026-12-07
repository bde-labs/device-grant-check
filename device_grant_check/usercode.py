import math
from typing import NamedTuple, Optional


class UserCode(NamedTuple):
    char_class: str
    length: int
    bits: Optional[str]
    budget: Optional[int]


def significant(code):
    return code.replace('-', '').replace(' ', '')


def classify(sig):
    s = ''.join(chr(ord(c) - 32) if 'a' <= c <= 'z' else c for c in sig)
    for name, chars in [('base20', 'BCDFGHJKLMNPQRSTVWXZ'), ('digits', '0123456789'),
                        ('letters', 'ABCDEFGHIJKLMNOPQRSTUVWXYZ'), ('alnum', 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789')]:
        if s and all(c in chars for c in s):
            return name
    return 'other'


def analyze(code):
    s = significant(code)
    kind = classify(s)
    size = {'base20': 20, 'digits': 10, 'letters': 26, 'alnum': 36}.get(kind)
    return UserCode(kind, len(s), format(len(s) * math.log2(size), '.3f') if size else None,
                    size ** len(s) // 2 ** 32 if size else None)


def has_confusable(code):
    return any(c in '0O1Il' for c in significant(code))


def has_lowercase(code):
    return any('a' <= c <= 'z' for c in code)
