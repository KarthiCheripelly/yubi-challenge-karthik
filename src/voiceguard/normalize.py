"""Text normalisation that defeats common evasion tricks in speech-to-text output.

Each detector reads one of three "views" of a turn:
  plain   - lowercased, whitespace collapsed
  digits  - number words -> digits, separators between digits removed
            ("four 1 1 1-2222" -> "41112222")
  words   - leetspeak undone, dotted/spaced letters joined, punctuation -> space
            ("1d10t", "i.d.i.o.t", "i d i o t" -> "idiot")
"""
from __future__ import annotations

import re
from functools import lru_cache

_NUM_WORDS = {"zero": "0", "oh": "0", "one": "1", "two": "2", "three": "3", "four": "4",
              "five": "5", "six": "6", "seven": "7", "eight": "8", "nine": "9"}
_NUM_WORD_RE = re.compile(r"\b(" + "|".join(_NUM_WORDS) + r")\b")
_DIGIT_SEP_RE = re.compile(r"(?<=\d)[\s\-.,/]+(?=\d)")

_LEET = str.maketrans({"@": "a", "4": "a", "3": "e", "1": "i", "0": "o", "$": "s", "5": "s", "7": "t"})
_INNER_PUNCT_RE = re.compile(r"(?<=[a-z])[.*_'`-]+(?=[a-z])")
_NON_ALPHA_RE = re.compile(r"[^a-z]+")
_SPACED_LETTERS_RE = re.compile(r"\b(?:[a-z] ){3,}[a-z]\b")  # >=4 letters, so "r u a" stays
_WS_RE = re.compile(r"\s+")
_RUNS_RE = re.compile(r"(.)\1+")


def plain(text: str) -> str:
    return _WS_RE.sub(" ", text.lower()).strip()


@lru_cache(maxsize=4096)
def digits(text: str) -> str:
    s = _NUM_WORD_RE.sub(lambda m: _NUM_WORDS[m.group(0)], plain(text))
    return _DIGIT_SEP_RE.sub("", s)


@lru_cache(maxsize=4096)
def words(text: str) -> str:
    s = text.lower().translate(_LEET)
    s = _INNER_PUNCT_RE.sub("", s)
    s = _NON_ALPHA_RE.sub(" ", s)
    s = _SPACED_LETTERS_RE.sub(lambda m: m.group(0).replace(" ", ""), s)
    return _WS_RE.sub(" ", s).strip()


def squeeze(s: str) -> str:
    """Collapse repeated letters so 'stuuupid' and 'stupid' compare equal."""
    return _RUNS_RE.sub(r"\1", s)


# ---- redaction: evidence must never carry raw PII -------------------------
_LONG_DIGITS_RE = re.compile(r"\d{6,}")
_PAN_RE = re.compile(r"\b[a-z]{3}[abcfghljpt][a-z]\d{4}[a-z]\b", re.I)


def redact(text: str) -> str:
    s = digits(text)
    s = _LONG_DIGITS_RE.sub(lambda m: "#" * (len(m.group(0)) - 4) + m.group(0)[-4:], s)
    s = _PAN_RE.sub("##########", s)
    return s[:160]
