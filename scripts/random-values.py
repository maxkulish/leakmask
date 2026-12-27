#!/usr/bin/env python3
"""Writes the random values that the release checks use.

    random-values.py <directory>

Each form gets one file with 60,000 lines `SETTING=<value>`. The name of the form
is its seed, so a changed name changes the values. The script prints the SHA-256
of each file.
"""
import base64
import hashlib
import pathlib
import random
import re
import string
import sys

COUNT = 60_000
LETTERS = string.ascii_letters
ALNUM = LETTERS + string.digits
LOWER = string.ascii_lowercase + string.digits
CYRILLIC = "".join(map(chr, range(0x430, 0x450)))
PRINTABLE = "".join(map(chr, range(33, 127)))


def pick(alphabet, length):
    return "".join(random.choice(alphabet) for _ in range(length))


def password_6_6_6():
    chars = list("-".join(pick(string.ascii_lowercase, 6) for _ in range(3)))
    upper = random.choice([i for i, c in enumerate(chars) if c != "-"])
    chars[upper] = chars[upper].upper()
    digit = random.choice([5, 7, 12, 14, 19])
    chars[digit] = str(random.randrange(10))
    return "".join(chars)


def password_4_4_4_4():
    return "-".join(pick(string.ascii_lowercase, 4) for _ in range(4))


def groups(*lengths, before="", after=""):
    return lambda: before + "-".join(pick(string.ascii_lowercase, n) for n in lengths) + after


def code(*lengths, first=string.ascii_uppercase, second=string.digits):
    return lambda: "-".join(pick([first, second][i % 2], n) for i, n in enumerate(lengths))


def split(alphabet, sign):
    return sign.join(pick(alphabet, 6) for _ in range(3))


def fixed(alphabet, length, prefix=""):
    return lambda: prefix + pick(alphabet, length)


def link_query(size):
    return lambda: "https://q7.example/h?sig=" + base64.b64encode(random.randbytes(size)).decode()


LONG_LINK = "https://example.com/api/v1/integrations/webhooks/production"

FORMS = {
    **{f"alnum62+-_ (base64url) {n}": fixed(ALNUM + "-_", n) for n in (16, 20, 24, 32, 43)},
    **{f"base64 +/ {n}": fixed(ALNUM + "+/", n) for n in (16, 24, 32, 44)},
    **{f"base32-like lower36+-_ {n}": fixed(LOWER + "-_", n) for n in (16, 20, 24, 32)},
    **{f"letters lower+upper +sign {n}": fixed(LETTERS + "-_.!", n) for n in (16, 20, 24, 32)},
    **{f"printable {n}": fixed(PRINTABLE, n) for n in (16, 20, 24)},
    "Safari 6-6-6": password_6_6_6,
    "app password 4-4-4-4": password_4_4_4_4,
    "prefix_ + 24 alnum62": fixed(ALNUM, 24, "acme_"),
    "prefix_ + 24 lower36": fixed(LOWER, 24, "acme_live_"),
    "prefix-name + 16 lower36": fixed(LOWER, 16, "internal-service_"),
    **{f"letters lower {n}": fixed(string.ascii_lowercase, n) for n in (16, 20, 24, 32)},
    "letters upper 16": fixed(string.ascii_uppercase, 16),
    "letters Cyrillic 16": fixed(CYRILLIC, 16),
    **{f"app_ + {n} lower": fixed(string.ascii_lowercase, n, "app_") for n in (12, 16, 24)},
    "app_ + 16 Cyrillic": fixed(CYRILLIC, 16, "app_"),
    "8_8 lower": lambda: pick(string.ascii_lowercase, 8) + "_" + pick(string.ascii_lowercase, 8),
    **{f"link query base64 {n} bytes": link_query(n) for n in (20, 32)},
    "groups 4-4-5-4-4": groups(4, 4, 5, 4, 4),
    "groups 3-4-3-5-4": groups(3, 4, 3, 5, 4),
    "groups 6-7-6": groups(6, 7, 6),
    "customer_database_connection_ + 12 lower": groups(12, before="customer_database_connection_"),
    "12 lower + _production_service": groups(12, after="_production_service"),
    "APP_ + 12 upper": fixed(string.ascii_uppercase, 12, "APP_"),
    "app_ + 8 small 8 capital Cyrillic": lambda: "app_" + pick(CYRILLIC, 8) + pick(CYRILLIC, 8).upper(),
    "app_ + 16 Cyrillic of random case": fixed(CYRILLIC + CYRILLIC.upper(), 16, "app_"),
    "link part 12 lower": groups(12, before="https://q7.example/h/"),
    "code AAA-9999-AAA-9999": code(3, 4, 3, 4),
    "code AAAA-999-AAAA-999": code(4, 3, 4, 3),
    "code AAAA-99-AAAA-99-AAAA": code(4, 2, 4, 2, 4),
    "split link path 6.6.6": lambda: "https://q7.example/h/" + split(ALNUM, "."),
    "split link query 6!6!6": lambda: "https://q7.example/h?sig=" + split(ALNUM, "!"),
    "split link path 6.6.6 lower": lambda: "https://q7.example/h/" + split(string.ascii_lowercase, "."),
    "long link query base64url 22": fixed(ALNUM + "-_", 22, LONG_LINK + "?sig="),
    "long link query hex 32": fixed(string.hexdigits[:16], 32, LONG_LINK + "?sig="),
    "long link path base64url 22": fixed(ALNUM + "-_", 22, LONG_LINK + "/"),
    "long link path lower36 24": fixed(LOWER, 24, LONG_LINK + "/"),
    "long link query hex 40": fixed(string.hexdigits[:16], 40, LONG_LINK + "?sig="),
    "code 9999-AAA-9999-AAAA": code(4, 3, 4, 4, first=string.digits, second=string.ascii_uppercase),
    "code AAA-9999-9999-AAA": lambda: code(3, 4)() + "-" + code(4, 3, first=string.digits, second=string.ascii_uppercase)(),
    "code activation-AAA9999-AAA-9999": lambda: "activation-" + code(3)() + pick(string.digits, 4) + "-" + code(3, 4)(),
    "code AAA-9999-production-9999-AAA": lambda: code(3, 4)() + "-production-" + code(4, 3, first=string.digits, second=string.ascii_uppercase)(),
    "code in link AAA-9999/AAA-9999": lambda: "https://q7.example/" + code(3, 4)() + "/" + code(3, 4)(),
    "code in link query AAA!9999!AAA!9999": lambda: "https://q7.example/?sig=" + code(3, 4, 3, 4)().replace("-", "!"),
}


def main():
    directory = pathlib.Path(sys.argv[1])
    directory.mkdir(parents=True, exist_ok=True)
    for form, value in FORMS.items():
        random.seed(form)
        text = "".join(f"SETTING={value()}\n" for _ in range(COUNT)).encode()
        name = re.sub(r"[^a-z0-9]+", "-", form.lower()).strip("-") + ".txt"
        (directory / name).write_bytes(text)
        print(hashlib.sha256(text).hexdigest(), name)


if __name__ == "__main__":
    main()
