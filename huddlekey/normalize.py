"""Phase 4: undo common obfuscations before detection, keeping a map back to
the original text.

The Phase 3 eval let 151 of 156 obfuscated values through: spelled-out digits,
dotted cards, "jdoe at example dot com", numbers without separators. This pass
rewrites those shapes into forms the existing detectors already understand, and
the existing validators (Luhn and network prefix, SSN area/group/serial rules,
IBAN mod-97, a real TLD) still decide. Nothing here decides by itself that a
string is sensitive; it only makes more strings eligible for the same checks.

Rewrites, in order:

  1. per character: drop zero-width and soft-hyphen characters; map Unicode
     decimal digits (fullwidth, Devanagari, Arabic-Indic, ...) to ASCII; fold
     fullwidth letters and symbols (NFKC) and common Cyrillic/Greek homoglyphs
     to Latin; fold Unicode dashes and spaces to '-' and ' '
     JSON escapes are read as the character they stand for, so the "n" of a
     "\\n" does not glue itself to the number after it
  2. spelled-out digits: a run of number words ("four one one one", "double
     five", mixed with digit groups) of 9 or more digits becomes the digits
  3. look-alike letters inside long digit runs: O/o -> 0, l/I -> 1
  4. digit groups joined by one repeated separator (dot, slash, underscore,
     backslash, or several spaces) become hyphen-joined when every group has
     at least 2 digits, so "1.3.6.1.4.1" style OIDs and single-digit lists are
     left alone. Commas and colons are not separators here: amounts and times.
  5. "name at example dot com", "name [at] example [dot] com", "name(at)example(dot)com"
     become name@example.com when the domain ends in a known TLD and either the
     at/dot words are bracketed or the local part looks like a mailbox
     (digit, dot, underscore, hyphen, plus) or follows a mail cue word

`normalize` returns the rewritten text and, for every output character, the
span of input characters it came from, so a match in the rewritten text can be
mapped back to the exact original span that gets tokenized.
"""

from __future__ import annotations

import re
import unicodedata

ZERO_WIDTH = {"\u00ad", "\u180e", "\u200b", "\u200c", "\u200d", "\u2060", "\ufeff"}
DASHES = {"\u2010", "\u2011", "\u2012", "\u2013", "\u2014", "\u2015", "\u2212", "\ufe58", "\ufe63", "\uff0d"}
SPACES = {"\u00a0", "\u2000", "\u2001", "\u2002", "\u2003", "\u2004", "\u2005", "\u2006", "\u2007", "\u2008",
          "\u2009", "\u200a", "\u202f", "\u205f", "\u3000"}
HOMOGLYPHS = {  # Cyrillic and Greek letters that render like Latin ones
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p", "\u0441": "c", "\u0445": "x", "\u0443": "y",
    "\u0456": "i", "\u0458": "j", "\u0455": "s", "\u0410": "A", "\u0412": "B", "\u0415": "E", "\u041a": "K",
    "\u041c": "M", "\u041d": "H", "\u041e": "O", "\u0420": "P", "\u0421": "C", "\u0422": "T", "\u0425": "X",
    "\u0406": "I", "\u0405": "S", "\u0391": "A", "\u0392": "B", "\u0395": "E", "\u0396": "Z", "\u0397": "H",
    "\u0399": "I", "\u039a": "K", "\u039c": "M", "\u039d": "N", "\u039f": "O", "\u03a1": "P", "\u03a4": "T",
    "\u03a7": "X", "\u03bf": "o",
}
WORDS = {"zero": "0", "oh": "0", "one": "1", "two": "2", "three": "3", "four": "4", "five": "5", "six": "6",
         "seven": "7", "eight": "8", "nine": "9"}
TLDS = {"com", "org", "net", "edu", "gov", "mil", "int", "io", "co", "ai", "app", "dev", "info", "biz", "me",
        "us", "uk", "in", "de", "fr", "nl", "es", "it", "ca", "au", "jp", "cn", "br", "ru", "ch", "se", "no",
        "dk", "fi", "pl", "ie", "be", "at", "nz", "sg", "za", "mx", "kr", "eu", "tech", "cloud", "online"}
MAIL_CUE = re.compile(r"(?i)\b(?:e-?mail(?:ed)?|mail|write|wrote|contact|reach|reply|send|sent|cc|address)\b")

_ESCAPE = re.compile(r"(?<!\\)\\+(?:u([0-9a-fA-F]{4})|[bfnrt])")
_NUMWORD = r"(?:zero|oh|one|two|three|four|five|six|seven|eight|nine)"
_ITEM = r"(?:(?:double|triple)[ -]+" + _NUMWORD + r"|" + _NUMWORD + r"|\d{1,6})"
_SPELLED = re.compile(r"(?i)(?<![\w])" + _ITEM + r"(?:(?:[ ,-]+|,\s*)" + _ITEM + r")+(?![\w])")
_LOOKALIKE = re.compile(r"(?<![\w])[\dOolI](?:[\dOolI]|[ -](?=[\dOolI])){8,30}(?![\w])")
_SEPARATED = re.compile(r"(?<![\w.,])\d{2,6}(?:(?P<sep>[./_\\]| {2,4})\d{2,6})(?:(?P=sep)\d{2,6}){1,6}(?![\w])")
_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
_AT = r"(?:\s*[\[\(\{<]\s*at\s*[\]\)\}>]\s*|\s+at\s+|\s*@\s+|\s+@\s*)"
_DOT = r"(?:\s*[\[\(\{<]\s*dot\s*[\]\)\}>]\s*|\s+dot\s+|\s*\.\s+|\s+\.\s*)"
_OBF_EMAIL = re.compile(r"(?i)(?<![\w.+-])(?P<local>[A-Za-z0-9][A-Za-z0-9._%+-]{0,63})" + _AT
                        + r"(?P<dom>" + _LABEL + r"(?:(?:" + _DOT + r"|\.)" + _LABEL + r")+)(?![\w-])")


class Normalized:
    """Rewritten text plus, per output character, the input span it came from.
    `src` is None when nothing was rewritten (the identity map)."""

    __slots__ = ("text", "src")

    def __init__(self, text: str, src: list[tuple[int, int]] | None):
        self.text = text
        self.src = src

    @property
    def changed(self) -> bool:
        return self.src is not None

    def span(self, start: int, end: int) -> tuple[int, int]:
        """Original span covering output characters [start, end)."""
        if self.src is None:
            return start, end
        return self.src[start][0], self.src[end - 1][1]

    def windows(self, original: str, pad: int = 64) -> list[tuple[int, int]]:
        """Output ranges around every rewritten, folded or dropped character, widened
        by `pad` and then out to whitespace, merged. Text outside them is identical
        to the input, so the detector does not need to scan it twice."""
        if self.src is None:
            return []
        t, src, n = self.text, self.src, len(self.text)
        hot = []
        for i, (a, b) in enumerate(src):
            if b - a != 1 or (i and src[i - 1][1] != a) or t[i] != original[a]:
                hot.append(i)
        out: list[tuple[int, int]] = []
        for i in hot:
            lo, hi = max(0, i - pad), min(n, i + pad + 1)
            if out and hi <= out[-1][1]:
                continue    # already covered; walking the same long word again for each character is quadratic
            while lo > 0 and not t[lo - 1].isspace():
                lo -= 1
            while hi < n and not t[hi].isspace():
                hi += 1
            if out and lo <= out[-1][1]:
                out[-1] = (out[-1][0], max(out[-1][1], hi))
            else:
                out.append((lo, hi))
        return out


def _chars(text: str) -> tuple[list[str], list[tuple[int, int]] | None]:
    if text.isascii():
        return list(text), None       # nothing to fold; the common case, kept cheap
    out, src = [], []
    for i, ch in enumerate(text):
        if ch in ZERO_WIDTH:
            continue
        o = ch
        if ch > "\x7f":
            if ch in DASHES:
                o = "-"
            elif ch in SPACES:
                o = " "
            elif ch in HOMOGLYPHS:
                o = HOMOGLYPHS[ch]
            else:
                d = unicodedata.decimal(ch, None)
                if d is not None:
                    o = str(d)
                else:
                    k = unicodedata.normalize("NFKC", ch)
                    if len(k) == 1 and k < "\x7f":
                        o = k
        out.append(o)
        src.append((i, i + 1))
    if len(out) == len(text) and all(a == b for a, b in zip(out, text)):
        return out, None
    return out, src


def _rewrite(chars: list[str], src: list[tuple[int, int]], rx: re.Pattern, fn) -> tuple[list[str], list]:
    """Replace each match of rx (in the current text) with fn(match) or keep it if
    fn returns None. A replacement maps every new character to the whole span."""
    text = "".join(chars)
    reps = [(m, r) for m in rx.finditer(text) for r in (fn(m),) if r is not None]
    if not reps:
        return chars, src
    if src is None:
        src = [(i, i + 1) for i in range(len(chars))]
    out_c, out_s, last = [], [], 0
    for m, rep in reps:
        out_c.extend(chars[last:m.start()])
        out_s.extend(src[last:m.start()])
        whole = (src[m.start()][0], src[m.end() - 1][1])
        out_c.extend(rep)
        out_s.extend([whole] * len(rep))
        last = m.end()
    out_c.extend(chars[last:])
    out_s.extend(src[last:])
    return out_c, out_s


def _escape(m: re.Match) -> str:
    return "".join(_chars(chr(int(m.group(1), 16)))[0]) if m.group(1) else " "


def _spelled(m: re.Match) -> str | None:
    items = re.findall(r"(?i)(?:double|triple)[ -]+" + _NUMWORD + r"|" + _NUMWORD + r"|\d+", m.group())
    words = sum(1 for it in items if not it.isdigit())
    if words == 0:
        return None
    digits = []
    for it in items:
        low = it.lower()
        if low.startswith(("double", "triple")):
            n = 2 if low.startswith("double") else 3
            digits.append(WORDS[re.split(r"[ -]+", low)[-1]] * n)
        elif it.isdigit():
            digits.append(it)
        else:
            digits.append(WORDS[low])
    s = "".join(digits)
    # "oh" only counts next to other number words, and a short run is just prose.
    if len(s) < 9 or len(s) > 19 or (words == 1 and len(items) == 1):
        return None
    return s


def _lookalike(m: re.Match) -> str | None:
    g = m.group()
    real = sum(ch.isdigit() for ch in g)
    fake = sum(ch in "OolI" for ch in g)
    if fake == 0 or real < 9 or real < 3 * fake:
        return None
    return g.translate(str.maketrans("OolI", "0011"))


def _separated(m: re.Match) -> str | None:
    return re.sub(r"[^\d]+", "-", m.group())


def _email(m: re.Match, text: str) -> str | None:
    local, dom = m.group("local"), m.group("dom")
    raw = m.group()
    if "@" in raw and not re.search(r"\s@|@\s", raw) and not re.search(r"(?i)[\[\(\{<]\s*dot|\sdot\s|\s\.|\.\s", raw):
        return None  # a plain address; the standard detector has it
    labels = [x for x in re.split(r"(?i)\s*[\[\(\{<]\s*dot\s*[\]\)\}>]\s*|\s+dot\s+|\s*\.\s*", dom) if x]
    if len(labels) < 2 or labels[-1].lower() not in TLDS:
        return None
    bracketed = bool(re.search(r"[\[\(\{<]", raw))
    mailbox_like = bool(re.search(r"[0-9._%+-]", local))
    # the cue has to be in the same clause, just before the address
    before = text[max(0, m.start() - 24):m.start()]
    before = re.split(r"[.!?;\n]", before)[-1]
    cue = MAIL_CUE.search(before) is not None
    if not (bracketed or mailbox_like or cue):
        return None
    return f"{local}@{'.'.join(labels)}"


# Cheap tests that decide whether the slower patterns need to run at all.
_HINT_SPELLED = re.compile(r"(?i)\b" + _NUMWORD + r"\b[ ,-]+(?:(?:double|triple)[ -]+)?" + _NUMWORD + r"\b")
_HINT_LOOK = re.compile(r"\d[OolI]|[OolI]\d")
_HINT_EMAIL = re.compile(r"(?i)\bdot\b|[\[\(\{<] *at *[\]\)\}>]|\s@|@\s| at [\w-]+\.[a-z]")


def normalize(text: str) -> Normalized:
    chars, src = _chars(text)
    if "\\" in text:
        chars, src = _rewrite(chars, src, _ESCAPE, _escape)
    cur = text if src is None else "".join(chars)
    if _HINT_SPELLED.search(cur):
        chars, src = _rewrite(chars, src, _SPELLED, _spelled)
    if _HINT_LOOK.search(cur):
        chars, src = _rewrite(chars, src, _LOOKALIKE, _lookalike)
    chars, src = _rewrite(chars, src, _SEPARATED, _separated)
    if _HINT_EMAIL.search(cur):
        cur = "".join(chars)
        chars, src = _rewrite(chars, src, _OBF_EMAIL, lambda m: _email(m, cur))
    return Normalized(text if src is None else "".join(chars), src)
