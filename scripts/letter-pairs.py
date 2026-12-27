#!/usr/bin/env python3
"""Writes the table `COMMON_PAIRS` of `src/words.rs`.

    letter-pairs.py <file with one word per line>

Counts each pair of letters in the words and keeps the 210 most common ones. The
table in the source comes from `/usr/share/dict/words` of macOS, the word list of
Webster's Second International, whose copyright has lapsed.
"""
import collections
import hashlib
import pathlib
import string
import sys

COUNT = 210


def main():
    data = pathlib.Path(sys.argv[1]).read_bytes()
    pairs = collections.Counter()
    for word in data.decode().lower().split():
        if word.isascii() and word.isalpha():
            pairs.update(map("".join, zip(word, word[1:])))
    # Pairs with the same count are in the order of the alphabet.
    common = {pair for pair, _ in sorted(pairs.items(), key=lambda p: (-p[1], p[0]))[:COUNT]}
    print("SHA-256 of the words:", hashlib.sha256(data).hexdigest(), file=sys.stderr)
    for a in string.ascii_lowercase:
        print(f'    "{"".join(b for b in string.ascii_lowercase if a + b in common)}", // {a}')


if __name__ == "__main__":
    main()
