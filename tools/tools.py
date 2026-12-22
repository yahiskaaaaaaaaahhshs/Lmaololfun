from __future__ import annotations
import random, re
from typing import Any, Dict

from gates.braintree import luhn_ok, luhn_complete, lookup_bin_full


def generate_cards(bin_str: str, amount: int = 10, mes: str | None = None, ano: str | None = None, cvv: str | None = None) -> list[str]:
    clean = bin_str.strip().replace(" ", "")
    if not re.fullmatch(r"[0-9xX]+", clean):
        return []
    prefix = clean.split("x")[0].split("X")[0] if ("x" in clean.lower()) else clean
    if not prefix or not prefix.isdigit():
        return []
    if len(prefix) > 16:
        prefix = prefix[:16]
    cards = []
    for _ in range(amount):
        pad = max(0, 16 - len(prefix) - 1)
        body = prefix + "".join(str(random.randint(0, 9)) for _ in range(pad))
        cc = luhn_complete(body)
        if mes and ano:
            mm = mes.zfill(2)
            yy = ano
        else:
            mm = f"{random.randint(1, 12):02d}"
            yy = str(random.randint(28, 34))
        c = cvv if cvv else (f"{random.randint(100, 999)}" if cc[0] != "3" else f"{random.randint(1000, 9999)}")
        cards.append(f"{cc}|{mm}|{yy}|{c}")
    return cards
