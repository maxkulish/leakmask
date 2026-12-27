#!/usr/bin/env python3
"""Writes the invented secrets that the checks of the token formats use.

    token-values.py <file>

Each line has five fields with a tab between them: the form of the secret, the
place where it stands, the text before the secret, the secret, and the text after
it. A line break inside a field is written as `\\n`, and a backslash as `\\\\`.

Each form has 200 values in every place, once as plain text and once as added
lines of a diff. The name of the form is its seed, so a changed name changes the
values. No value is a real secret: a key block holds random bytes and not a key.
The script prints the SHA-256 of the file.
"""
import base64
import hashlib
import json
import pathlib
import random
import string
import sys

COUNT = 200
DIGITS = string.digits
LOWER = string.ascii_lowercase
UPPER = string.ascii_uppercase
ALNUM = string.ascii_letters + DIGITS
HEX = "0123456789abcdef"
URL64 = ALNUM + "-_"


def pick(alphabet, length):
    return "".join(random.choice(alphabet) for _ in range(length))


def url64(data):
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def fixed(prefix, *parts):
    """A token: the prefix, then random parts and fixed text in turn."""
    return lambda: ("", prefix + "".join(p if isinstance(p, str) else pick(*p) for p in parts), "")


def jwt(alg, signature):
    def make():
        head = json.dumps({"alg": alg, "typ": "JWT"}, separators=(",", ":"))
        issued = random.randrange(1_700_000_000, 1_800_000_000)
        body = {"sub": pick(DIGITS, 10), "iat": issued, "exp": issued + 3600}
        body = json.dumps(body, separators=(",", ":"))
        sign = url64(random.randbytes(signature)) if signature else ""
        return "", f"{url64(head.encode())}.{url64(body.encode())}.{sign}", ""

    return make


def link(before, password, after="@db.example.com:5432/app"):
    return lambda: (before, password(), after)


def words():
    names = "amber basket cedar dragon ember falcon garnet harbor island jungle".split()
    return "-".join(random.sample(names, 3))


def escaped():
    signs = ["%40", "%2F", "%3A", "%23", "!", "$", "&", "*"]
    return "".join(random.choice(signs) if random.random() < 0.25 else pick(ALNUM, 1) for _ in range(14))


def block(kind, size, width=64, head="", check=False):
    def make():
        data = base64.b64encode(random.randbytes(size)).decode()
        lines = [data[i : i + width] for i in range(0, len(data), width)]
        if check:
            lines.append("=" + pick(ALNUM, 4))
        return f"-----BEGIN {kind}-----\n{head}", "\n".join(lines), f"\n-----END {kind}-----"

    return make


ENCRYPTED = "Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,0123456789ABCDEF0123456789ABCDEF\n\n"

KEYS = {
    "key: RSA": block("RSA PRIVATE KEY", 1190),
    "key: PKCS 8": block("PRIVATE KEY", 1218),
    "key: PKCS 8, elliptic curve": block("PRIVATE KEY", 138),
    "key: elliptic curve": block("EC PRIVATE KEY", 121),
    "key: OpenSSH": block("OPENSSH PRIVATE KEY", 299, 70),
    "key: PKCS 8 with a passphrase": block("ENCRYPTED PRIVATE KEY", 1298),
    "key: RSA with a passphrase": block("RSA PRIVATE KEY", 1190, head=ENCRYPTED),
    "key: PGP": block("PGP PRIVATE KEY BLOCK", 900, head="\n", check=True),
}

WEB_TOKENS = {
    "jwt: HS256": jwt("HS256", 32),
    "jwt: RS256": jwt("RS256", 256),
    "jwt: no signature": jwt("none", 0),
}

OPAQUE = {
    "opaque: 32 hexadecimal": fixed("", (HEX, 32)),
    "opaque: 40 hexadecimal": fixed("", (HEX, 40)),
    "opaque: 20 letters and digits": fixed("", (ALNUM, 20)),
    "opaque: 43 base64url": fixed("", (URL64, 43)),
    "opaque: UUID": fixed("", (HEX, 8), "-", (HEX, 4), "-4", (HEX, 3), "-a", (HEX, 3), "-", (HEX, 12)),
}

LINKS = {
    "link: 8 lowercase letters": link("postgres://app:", lambda: pick(LOWER, 8)),
    "link: 8 digits": link("postgres://app:", lambda: pick(DIGITS, 8)),
    "link: 12 letters and digits": link("postgres://app:", lambda: pick(ALNUM, 12)),
    "link: 16 letters and digits": link("postgres://app:", lambda: pick(ALNUM, 16)),
    "link: 32 letters and digits": link("postgres://app:", lambda: pick(ALNUM, 32)),
    "link: 32 hexadecimal": link("postgres://app:", lambda: pick(HEX, 32)),
    "link: three words": link("postgres://app:", words),
    "link: signs and escapes": link("postgres://app:", escaped),
    "link: redis without a user": link("redis://:", lambda: pick(ALNUM, 16), "@cache.example.com:6379/0"),
    "link: mongodb+srv": link("mongodb+srv://app:", lambda: pick(ALNUM, 16), "@c0.example.net/app?w=majority"),
    "link: https with a login": link("https://app:", lambda: pick(ALNUM, 16), "@api.example.com/v1/items"),
}

WEBHOOK = fixed("T", (UPPER + DIGITS, 8), "/B", (UPPER + DIGITS, 10), "/", (ALNUM, 24))

PROVIDERS = {
    "1Password service account": fixed("ops_eyJ", (ALNUM, 300)),
    "age": fixed("AGE-SECRET-KEY-1", ("QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L", 58)),
    "Airtable": fixed("pat", (ALNUM, 14), ".", (HEX, 64)),
    "Databricks": fixed("dapi", (HEX, 32)),
    "DigitalOcean": fixed("dop_v1_", (HEX, 64)),
    "Doppler": fixed("dp.pt.", (ALNUM, 43)),
    "Figma": fixed("figd_", (URL64, 40)),
    "Fly.io": fixed("fo1_", (URL64, 43)),
    "GitLab deploy token": fixed("gldt-", (URL64, 20)),
    "GitLab runner token": fixed("glrt-", (URL64, 20)),
    "Google OAuth access token": fixed("ya29.", (URL64, 180)),
    "Google OAuth client secret": fixed("GOCSPX-", (URL64, 28)),
    "Grafana Cloud": fixed("glc_", (ALNUM, 120)),
    "Grafana service account": fixed("glsa_", (ALNUM, 32), "_", (HEX, 8)),
    "Groq": fixed("gsk_", (ALNUM, 52)),
    "Heroku": fixed("HRKU-AA", (URL64, 58)),
    "Hugging Face": fixed("hf_", (string.ascii_letters, 34)),
    "Linear": fixed("lin_api_", (ALNUM, 40)),
    "Netlify": fixed("nfp_", (ALNUM, 40)),
    "Notion": fixed("ntn_", (DIGITS, 11), (ALNUM, 35)),
    "npm": fixed("npm_", (ALNUM, 36)),
    "Perplexity": fixed("pplx-", (ALNUM, 48)),
    "Postman": fixed("PMAK-", (HEX, 24), "-", (HEX, 34)),
    "Pulumi": fixed("pul-", (HEX, 40)),
    "PyPI": fixed("pypi-AgEIcHlwaS5vcmc", (URL64, 130)),
    "Replicate": fixed("r8_", (ALNUM, 37)),
    "Resend": fixed("re_", (ALNUM, 8), "_", (ALNUM, 24)),
    "RubyGems": fixed("rubygems_", (HEX, 48)),
    "SendGrid": fixed("SG.", (URL64, 22), ".", (URL64, 43)),
    "Sentry user token": fixed("sntryu_", (HEX, 64)),
    "Shopify": fixed("shpat_", (HEX, 32)),
    "Slack app token": fixed("xapp-1-", (UPPER + DIGITS, 11), "-", (DIGITS, 13), "-", (HEX, 64)),
    "Slack webhook": lambda: ("https://hooks.slack.com/services/", WEBHOOK()[1], ""),
    "Stripe test key": fixed("sk_test_", (ALNUM, 24)),
    "Supabase": fixed("sb_secret_", (URL64, 31)),
    "Tavily": fixed("tvly-", (ALNUM, 32)),
    "Telegram bot": fixed("", (DIGITS, 10), ":A", (URL64, 34)),
    "Vault": fixed("hvs.", (URL64, 95)),
    "Vercel": fixed("vcp_", (URL64, 50), (ALNUM, 6)),
}

LINE = {
    "alone": ("", ""),
    "sentence": ("use ", " for the test"),
    "NAME=": ("ENDPOINT=", ""),
    "export NAME=": ("export ENDPOINT=", ""),
    "YAML": ("  endpoint: ", ""),
    "JSON": ('  "endpoint": "', '",'),
    "call": ('client.open("', '");'),
    "Markdown": ("- Value: `", "`"),
    "API_TOKEN=": ("API_TOKEN=", ""),
    "JSON token": ('  "token": "', '",'),
}

HEADER = {
    "header": ("Authorization: Bearer ", ""),
    "curl": ('curl -H "Authorization: Bearer ', '" https://api.example.com'),
    "JSON header": ('  "Authorization": "Bearer ', '",'),
    "header call": ('.header("Authorization", "Bearer ', '")'),
}


def in_line(places):
    def place(value):
        for name, (before, after) in places.items():
            yield name, (before + value[0], value[1], value[2] + after)

    return place


def in_file(value):
    """The places of a key block, whole and without its first or last line."""

    def edit(before, change, after):
        return before + change(value[0]), change(value[1]), change(value[2]) + after

    def same(text):
        return text

    def escape(text):
        return text.replace("\n", "\\n")

    def join(text):
        return text.replace("\n", "\\n\\\n")

    yield "file", value
    yield "YAML block", edit("  signing: |\n    ", lambda text: text.replace("\n", "\n    "), "")
    yield "string over lines", edit('const PEM: &str = "', same, '";')
    yield "string with joined lines", edit('const PEM: &str = "', join, '\\n\\\n";')
    yield "JSON", edit('  "signing": "', escape, '\\n",')
    yield "JSON private_key", edit('  "private_key": "', escape, '\\n",')
    yield "NAME=", edit('SIGNING="', escape, '"')
    yield "PRIVATE_KEY=", edit('PRIVATE_KEY="', escape, '"')
    yield "PRIVATE_KEY= over lines", edit('PRIVATE_KEY="', same, '"')
    yield "no end line", (value[0], value[1], "")
    yield "no first line", ("", value[1], value[2])


def added(before, secret, after):
    """The same text as added lines of a diff."""
    head = "@@ -10,2 +10,9 @@ mod tests {\n fn first() {}\n+"
    before, secret, after = (text.replace("\n", "\n+") for text in (before, secret, after))
    return head + before, secret, after + "\n fn last() {}"


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    groups = [
        (KEYS, in_file),
        (WEB_TOKENS, in_line(LINE | HEADER)),
        (OPAQUE, in_line(HEADER)),
        (LINKS, in_line(LINE)),
        ({f"provider: {name}": make for name, make in PROVIDERS.items()}, in_line(LINE | HEADER)),
    ]
    lines = []
    for forms, place in groups:
        for form, make in forms.items():
            random.seed(form)
            for _ in range(COUNT):
                for name, parts in place(make()):
                    for where, fields in ((name, parts), (f"{name}, diff", added(*parts))):
                        fields = [text.replace("\\", "\\\\").replace("\n", "\\n") for text in fields]
                        lines.append("\t".join([form, where, *fields]))
    data = "".join(line + "\n" for line in lines).encode()
    pathlib.Path(sys.argv[1]).write_bytes(data)
    print(hashlib.sha256(data).hexdigest(), len(lines), "lines")


if __name__ == "__main__":
    main()
