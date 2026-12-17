"""Phase 3: find sensitive values in free text. Regex plus validators, no ML.

Built-in entity types (type -> policy class):

  PAN      pan     13-19 digits, optional single space/hyphen separators, Luhn,
                   network prefix 2221-2720 / 3 / 4 / 5 / 6
  SSN      ssn     ddd-dd-dddd or ddd dd dddd; bare 9 digits only after an SSN
                   keyword. Area 000, 666 and 900-999, group 00, serial 0000 rejected
  EMAIL    email   addr-spec subset, domain with a 2-24 letter TLD
  PHONE    phone   NANP (area and exchange start 2-9, separators required unless +1)
                   and international +CC with 8-15 digits
  IBAN     iban    country length table, ISO 7064 mod-97 check
  AWS_KEY  secret  AKIA/ASIA/ABIA/ACCA + 16 upper-case alphanumerics
  SECRET   secret  known prefixes (sk-, gh*_, github_pat_, xox*-, AIza), PEM private
                   key blocks, and "keyword: value" where the value has enough
                   entropy (or, after a password keyword, is not a plain word)

Phase 4: with "normalize" on (the default), a second pass runs the same
detectors over a normalized copy of the text (normalize.py: spelled-out
digits, unusual separators, Unicode digits, homoglyphs, zero-width characters,
"name at example dot com") and maps any new match back to its original span.
The validators are unchanged, so a dotted 16-digit string still has to pass
Luhn and a network prefix. The same pass adds one context rule: 10 bare
NANP digits after a phone word (call, phone, tel, mobile, ...).

Config adds custom regex entities (MRN-style) and dictionary entities.
Overlaps go to the higher priority, then the longer match. The detector returns
spans only; tokenizing them is the firewall's job.
"""

from __future__ import annotations

import json
import math
import re
import unicodedata
from bisect import bisect_right
from collections import Counter
from dataclasses import dataclass

from . import strictjson
from .normalize import normalize

CONFIG_FILE = "firewall.json"
TYPE_RE = re.compile(r"^[A-Z][A-Z0-9]{1,15}(?:_[A-Z][A-Z0-9]{0,14})?$")
CLASS_RE = re.compile(r"^[a-z][a-z0-9_-]{0,31}$")

BUILTINS = {
    #          class    priority  default action
    "PAN":     ("pan",    80, "tokenize"),
    "IBAN":    ("iban",   75, "tokenize"),
    "SSN":     ("ssn",    70, "tokenize"),
    "EMAIL":   ("email",  60, "tokenize"),
    "PHONE":   ("phone",  50, "tokenize"),
    "AWS_KEY": ("secret", 90, "redact"),
    "SECRET":  ("secret", 88, "redact"),
}
FF1_TYPES = {"PAN", "SSN"}


class ConfigError(ValueError):
    pass


@dataclass(frozen=True)
class Match:
    type: str
    cls: str
    start: int
    end: int
    raw: str       # the text as it appeared
    norm: str      # what gets tokenized (digits only for PAN, upper-case IBAN, ...)
    priority: int


# --- validators ----------------------------------------------------------------
def luhn_ok(digits: str) -> bool:
    total, alt = 0, False
    for ch in reversed(digits):
        d = ord(ch) - 48
        if alt:
            d *= 2
            if d > 9:
                d -= 9
        total += d
        alt = not alt
    return total % 10 == 0


def pan_prefix_ok(d: str) -> bool:
    return d[0] in "3456" or (d[0] == "2" and 2221 <= int(d[:4]) <= 2720)


def ssn_ok(area: str, group: str, serial: str) -> bool:
    return not (area in ("000", "666") or area[0] == "9" or group == "00" or serial == "0000")


# ISO 13616 registry lengths for the countries I could check.
IBAN_LEN = {
    "AD": 24, "AE": 23, "AT": 20, "AZ": 28, "BA": 20, "BE": 16, "BG": 22, "BH": 22, "BR": 29, "CH": 21,
    "CR": 22, "CY": 28, "CZ": 24, "DE": 22, "DK": 18, "DO": 28, "EE": 20, "ES": 24, "FI": 18, "FO": 18,
    "FR": 27, "GB": 22, "GE": 22, "GI": 23, "GL": 18, "GR": 27, "GT": 28, "HR": 21, "HU": 28, "IE": 22,
    "IL": 23, "IS": 26, "IT": 27, "JO": 30, "KW": 30, "KZ": 20, "LB": 28, "LI": 21, "LT": 20, "LU": 20,
    "LV": 21, "MC": 27, "MD": 24, "ME": 22, "MK": 19, "MR": 27, "MT": 31, "MU": 30, "NL": 18, "NO": 15,
    "PK": 24, "PL": 28, "PS": 29, "PT": 25, "QA": 29, "RO": 24, "RS": 22, "SA": 24, "SE": 24, "SI": 19,
    "SK": 24, "SM": 27, "TN": 24, "TR": 26, "UA": 29, "VG": 24, "XK": 20,
}


def iban_ok(iban: str) -> bool:
    if IBAN_LEN.get(iban[:2]) != len(iban) or not iban[2:4].isdigit():
        return False
    s = iban[4:] + iban[:4]
    return int("".join(str(int(c, 36)) for c in s)) % 97 == 1


def iban_check_digits(country: str, bban: str) -> str:
    """Compute the two check digits (used to generate synthetic test IBANs)."""
    s = bban + country + "00"
    return f"{98 - int(''.join(str(int(c, 36)) for c in s)) % 97:02d}"


def entropy(s: str) -> float:
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in Counter(s).values()) if n else 0.0


# --- patterns --------------------------------------------------------------------
_PAN_RUN = re.compile(r"(?<![\w.])\d(?:[ -]?\d){12,}(?!\w)")
_SSN_SEP = re.compile(r"(?<![\w-])(\d{3})([- ])(\d{2})\2(\d{4})(?![\w-])")
_SSN_BARE = re.compile(r"(?<![\w-])(\d{3})(\d{2})(\d{4})(?![\w-])")
# also as a field name: customer_ssn, customerSsn, social_security_number, socialSecurityNumber
_SSN_CTX = re.compile(r"(?i)(?:(?<![a-z])ssn|(?-i:(?<=[a-z])S(?:sn|SN))|social[ _-]?security(?:[ _-]?(?:number|num|no))?"
                      r"|soc\.?[ _]?sec|(?<![a-z])ss[ _]no)(?![a-z])|(?i:ss#)")
_EMAIL = re.compile(r"(?<![\w.+%-])[A-Za-z0-9][A-Za-z0-9._%+-]{0,63}@"
                    r"(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,24}(?![\w-])")
_NANP = re.compile(r"(?<![\w+])(?:(?P<p>\+?1)[ .-]?)?(?:\((?P<a1>[2-9]\d{2})\) ?|(?P<a2>[2-9]\d{2})[ .-])"
                   r"(?P<e>[2-9]\d{2})[ .-](?P<l>\d{4})(?![\w-])"
                   r"|(?<![\w+])\+1(?P<a3>[2-9]\d{2})(?P<e3>[2-9]\d{2})(?P<l3>\d{4})(?![\w-])")
_INTL = re.compile(r"(?<![\w+])\+(?!1[ .(-]?[2-9])[2-9]\d{0,2}(?:[ .-]?\(0\))?(?:[ .-]?\d{1,5}){2,6}(?![\w-])")
_IBAN = re.compile(r"(?<![A-Za-z0-9])([A-Z]{2})(\d{2})((?: ?[A-Z0-9]){10,32})")
_AWS = re.compile(r"(?<![A-Za-z0-9])(?:AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16}(?![A-Za-z0-9])")
_PREFIXED = re.compile(r"(?<![\w-])(?:sk-(?:proj-|live_|test_)?[A-Za-z0-9_-]{20,}|gh[pousr]_[A-Za-z0-9]{36,}"
                       r"|github_pat_[A-Za-z0-9_]{40,}|xox[abprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{35})")
_PEM = re.compile(r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----[\s\S]{16,8000}?-----END (?:[A-Z0-9]+ )*PRIVATE KEY-----")
_PW_WORDS = r"password|passwd|passphrase|pwd"
_SECRET_CTX = re.compile(
    r"(?i)(?<![A-Za-z0-9])(?P<kw>" + _PW_WORDS + r"|(?:aws_)?secret(?:_access)?(?:_key)?|client[_-]?secret"
    r"|api[_-]?key|apikey|access[_-]?token|auth[_-]?token|refresh[_-]?token|token|private[_-]?key|bearer)"
    r"(?P<sep>[\"']?\s*(?:[:=]|=>|:=|\bis\b)\s*[\"']?|\s+)"
    r"(?P<val>[A-Za-z0-9/+_=.~!@#$%^&*-]{6,200})")
_PW_KW = re.compile(r"(?i)^(?:" + _PW_WORDS + r")$")
_PHONE_BARE = re.compile(r"(?<![\w+])(?:\+?1)?([2-9]\d{2})([2-9]\d{2})(\d{4})(?![\w-])")
_PHONE_CTX = re.compile(r"(?i)\b(?:phone|tel|telephone|call|called|mobile|cell|fax|whatsapp|sms|text|ph)\b\W{0,3}"
                        r"(?:\w+\W{1,3}){0,3}$")


class Detector:
    def __init__(self, config: dict | None = None):
        self.cfg = self.parse_config(json.dumps(config).encode() if config is not None else b"{}")
        self.types = self.cfg["types"]
        self.min_entropy = self.cfg["secret_min_entropy"]

    # --- config ----------------------------------------------------------------
    @staticmethod
    def parse_config(raw: bytes) -> dict:
        """Validate a firewall config. Unknown keys are errors, as in the policy
        parser, so a typo cannot quietly switch a detector off."""
        try:
            c = strictjson.loads(raw or b"{}")
        except ValueError as exc:
            raise ConfigError(f"config is not valid JSON: {exc}") from None
        if not isinstance(c, dict):
            raise ConfigError("config must be a JSON object")
        if c and c.get("version", 1) != 1:
            raise ConfigError("config needs \"version\": 1")
        extra = set(c) - {"version", "description", "builtins", "custom", "dictionaries",
                          "secret_min_entropy", "reuse_tokens", "normalize"}
        if extra:
            raise ConfigError(f"unknown top-level keys: {sorted(extra)}")
        for key in ("custom", "dictionaries"):
            if not isinstance(c.get(key, []), list):
                raise ConfigError(f"{key} must be a list")
        types: dict[str, dict] = {}
        for name, (cls, prio, action) in BUILTINS.items():
            types[name] = {"kind": "builtin", "cls": cls, "priority": prio, "action": action,
                           "mode": "vault", "hint": "none", "enabled": True}
        b = c.get("builtins", {})
        if not isinstance(b, dict):
            raise ConfigError("builtins must be an object")
        for name, opts in b.items():
            if name not in BUILTINS:
                raise ConfigError(f"unknown builtin {name!r}; builtins are {sorted(BUILTINS)}")
            Detector._entity_opts(name, opts, types[name], {"enabled", "mode", "action", "hint"})
        for i, e in enumerate(c.get("custom", [])):
            t = Detector._new_type(e, types, i, "custom", {"type", "class", "regex", "group", "priority",
                                                          "mode", "action", "enabled", "description"})
            if not isinstance(e.get("regex"), str):
                raise ConfigError(f"custom {t}: regex must be a string")
            try:
                rx = re.compile(e["regex"])
            except re.error as exc:
                raise ConfigError(f"custom {t}: bad regex: {exc}") from None
            g = e.get("group", 0)
            if not isinstance(g, int) or not 0 <= g <= rx.groups:
                raise ConfigError(f"custom {t}: group {g!r} not in the regex")
            types[t].update(kind="regex", rx=rx, group=g)
        for i, e in enumerate(c.get("dictionaries", [])):
            t = Detector._new_type(e, types, i, "dictionary", {"type", "class", "terms", "priority", "mode",
                                                              "action", "enabled", "description"})
            terms = e.get("terms")
            if not (isinstance(terms, list) and terms and all(isinstance(x, str) and x.strip() for x in terms)):
                raise ConfigError(f"dictionary {t}: terms must be a non-empty list of strings")
            alt = "|".join(re.escape(x.strip()) for x in sorted(terms, key=len, reverse=True))
            types[t].update(kind="dict", rx=re.compile(r"(?i)(?<!\w)(?:" + alt + r")(?!\w)"), group=0)
        ent = c.get("secret_min_entropy", 3.0)
        if not isinstance(ent, (int, float)) or not 0 < ent <= 6:
            raise ConfigError("secret_min_entropy must be in (0, 6]")
        reuse = c.get("reuse_tokens", True)
        if not isinstance(reuse, bool):
            raise ConfigError("reuse_tokens must be true or false")
        norm = c.get("normalize", True)
        if not isinstance(norm, bool):
            raise ConfigError("normalize must be true or false")
        return {"types": types, "enabled": [t for t, v in types.items() if v["enabled"]],
                "secret_min_entropy": float(ent), "reuse_tokens": reuse, "normalize": norm}

    @staticmethod
    def _new_type(e, types, i, what, allowed) -> str:
        if not isinstance(e, dict):
            raise ConfigError(f"{what} entry {i} must be an object")
        t = e.get("type")
        if not isinstance(t, str) or not TYPE_RE.match(t) or t in types:
            raise ConfigError(f"{what} entry {i}: type {t!r} missing, malformed or already defined "
                              f"(use UPPER_CASE)")
        if set(e) - allowed:
            raise ConfigError(f"{what} {t}: unknown keys {sorted(set(e) - allowed)}")
        cls = e.get("class")
        if not isinstance(cls, str) or not CLASS_RE.match(cls):
            raise ConfigError(f"{what} {t}: class must be lower-case, like \"mrn\"")
        prio = e.get("priority", 100 if what == "custom" else 95)
        if not isinstance(prio, int):
            raise ConfigError(f"{what} {t}: priority must be an int")
        types[t] = {"kind": what, "cls": cls, "priority": prio, "action": "tokenize", "mode": "vault",
                    "hint": "none", "enabled": True}
        Detector._entity_opts(t, {k: v for k, v in e.items() if k in ("mode", "action", "enabled")},
                              types[t], {"enabled", "mode", "action"}, custom=True)
        return t

    @staticmethod
    def _entity_opts(name, opts, slot, allowed, custom=False) -> None:
        if not isinstance(opts, dict) or set(opts) - allowed:
            raise ConfigError(f"{name}: options must be an object with keys from {sorted(allowed)}")
        if "enabled" in opts:
            if not isinstance(opts["enabled"], bool):
                raise ConfigError(f"{name}: enabled must be true or false")
            slot["enabled"] = opts["enabled"]
        if "action" in opts:
            if opts["action"] not in ("tokenize", "redact"):
                raise ConfigError(f"{name}: action must be tokenize or redact")
            slot["action"] = opts["action"]
        if "mode" in opts:
            if opts["mode"] not in ("vault", "ff1"):
                raise ConfigError(f"{name}: mode must be vault or ff1")
            if opts["mode"] == "ff1" and not (custom or name in FF1_TYPES):
                raise ConfigError(f"{name}: ff1 is only for digit types ({sorted(FF1_TYPES)} or custom)")
            slot["mode"] = opts["mode"]
        if "hint" in opts:
            if opts["hint"] not in ("none", "last4") or (opts["hint"] == "last4" and name != "PAN"):
                raise ConfigError(f"{name}: hint must be none, or last4 for PAN")
            slot["hint"] = opts["hint"]

    # --- scanning --------------------------------------------------------------
    def scan(self, text: str, normalize_pass: bool | None = None) -> list[Match]:
        """Non-overlapping matches, in text order. The normalized pass (Phase 4)
        only adds matches that do not overlap one found in the text as written."""
        taken = self._scan(text)
        if normalize_pass is None:
            normalize_pass = self.cfg["normalize"]
        if not normalize_pass:
            return taken
        extra = self._scan_normalized(text, taken)
        return sorted(taken + extra, key=lambda m: m.start) if extra else taken

    def _scan_normalized(self, text: str, taken: list[Match]) -> list[Match]:
        nt = normalize(text)
        cands = []
        for lo, hi in nt.windows(text):
            cands += [Match(m.type, m.cls, m.start + lo, m.end + lo, m.raw, m.norm, m.priority)
                      for m in self._scan(nt.text[lo:hi])]
        if self.types["PHONE"]["enabled"]:
            spec = self.types["PHONE"]
            for m in _PHONE_BARE.finditer(nt.text):
                if _PHONE_CTX.search(nt.text, max(0, m.start() - 40), m.start()):
                    cands.append(self._mk("PHONE", spec, m.start(), m.end(), m.group(), "+1" + "".join(m.groups())))
        out: list[Match] = []
        for m in sorted(cands, key=lambda m: (-m.priority, -(m.end - m.start), m.start)):
            s, e = nt.span(m.start, m.end)
            if any(s < o.end and o.start < e for o in taken + out):
                continue
            out.append(Match(m.type, m.cls, s, e, text[s:e], m.norm, m.priority))
        return out

    def _scan(self, text: str) -> list[Match]:
        cands: list[Match] = []
        on = self.types
        for t, spec in on.items():
            if not spec["enabled"]:
                continue
            if spec["kind"] == "builtin":
                cands.extend(getattr(self, "_" + t.lower())(text, spec))
            else:
                g = spec["group"]
                for m in spec["rx"].finditer(text):
                    s, e = m.span(g)
                    if s < 0 or e <= s:
                        continue
                    v = text[s:e]
                    norm = v.lower() if spec["kind"] == "dict" else v
                    cands.append(Match(t, spec["cls"], s, e, v, norm, spec["priority"]))
        cands.sort(key=lambda m: (-m.priority, -(m.end - m.start), m.start))
        taken: list[Match] = []
        used = bytearray(len(text))    # one mark per character, so thousands of matches stay linear
        for m in cands:
            if not any(used[m.start:m.end]):
                used[m.start:m.end] = b"\1" * (m.end - m.start)
                taken.append(m)
        taken.sort(key=lambda m: m.start)
        return taken

    def _mk(self, t, spec, s, e, raw, norm, prio=None) -> Match:
        if not norm.isascii():
            # Python's \d also matches Devanagari, Arabic-Indic and fullwidth digits.
            # Keep the tokenized value canonical so the same SSN gets the same token.
            norm = "".join(str(unicodedata.decimal(ch)) if unicodedata.decimal(ch, None) is not None else ch
                           for ch in norm)
        return Match(t, spec["cls"], s, e, raw, norm, spec["priority"] if prio is None else prio)

    def _pan(self, text, spec):
        out = []
        for m in _PAN_RUN.finditer(text):
            run = m.group()
            # digit index -> text offset, and the digit indexes where a group starts
            pos = [m.start() + i for i, ch in enumerate(run) if ch.isdigit()]
            digits = "".join(ch for ch in run if ch.isdigit())
            starts = [0] + [k for k in range(1, len(digits)) if pos[k] != pos[k - 1] + 1]
            ends = set(starts[1:]) | {len(digits)}
            i = 0
            while i < len(digits):
                found = None
                for ln in range(min(19, len(digits) - i), 12, -1):
                    j = i + ln
                    if (j in ends or j == len(digits)) and pan_prefix_ok(digits[i:j]) and luhn_ok(digits[i:j]):
                        found = j
                        break
                if found:
                    s, e = pos[i], pos[found - 1] + 1
                    out.append(self._mk("PAN", spec, s, e, text[s:e], digits[i:found]))
                    i = found
                else:
                    k = bisect_right(starts, i)    # a search, not a list: long digit runs made this quadratic
                    if k == len(starts):
                        break
                    i = starts[k]
        return out

    def _ssn(self, text, spec):
        out = []
        for m in _SSN_SEP.finditer(text):
            a, _, g, s = m.groups()
            if ssn_ok(a, g, s):
                out.append(self._mk("SSN", spec, m.start(), m.end(), m.group(), f"{a}-{g}-{s}"))
        for m in _SSN_BARE.finditer(text):
            a, g, s = m.groups()
            if ssn_ok(a, g, s) and _SSN_CTX.search(text, max(0, m.start() - 40), m.start()):
                out.append(self._mk("SSN", spec, m.start(), m.end(), m.group(), f"{a}-{g}-{s}"))
        return out

    def _email(self, text, spec):
        out = []
        for m in _EMAIL.finditer(text):
            local, _, dom = m.group().rpartition("@")
            if ".." in local or local.endswith("."):
                continue
            out.append(self._mk("EMAIL", spec, m.start(), m.end(), m.group(), f"{local}@{dom.lower()}"))
        return out

    def _phone(self, text, spec):
        out = []
        for m in _NANP.finditer(text):
            if m.group("a3"):
                d = m.group("a3") + m.group("e3") + m.group("l3")
            else:
                d = (m.group("a1") or m.group("a2")) + m.group("e") + m.group("l")
            out.append(self._mk("PHONE", spec, m.start(), m.end(), m.group(), "+1" + d))
        for m in _INTL.finditer(text):
            d = re.sub(r"\(0\)", "", m.group())
            d = "".join(ch for ch in d if ch.isdigit())
            if 8 <= len(d) <= 15:
                out.append(self._mk("PHONE", spec, m.start(), m.end(), m.group(), "+" + d))
        return out

    def _iban(self, text, spec):
        out = []
        for m in _IBAN.finditer(text):
            cc = m.group(1)
            need = IBAN_LEN.get(cc)
            if need is None:
                continue
            body, end, n = [], m.start(3), 0
            for k, ch in enumerate(m.group(3)):
                if ch != " ":
                    body.append(ch)
                    n += 1
                    if n == need - 4:
                        end = m.start(3) + k + 1
                        break
            if n != need - 4 or (end < len(text) and text[end].isalnum()):
                continue
            iban = cc + m.group(2) + "".join(body)
            if iban_ok(iban):
                out.append(self._mk("IBAN", spec, m.start(), end, text[m.start():end], iban))
        return out

    def _aws_key(self, text, spec):
        return [self._mk("AWS_KEY", spec, m.start(), m.end(), m.group(), m.group()) for m in _AWS.finditer(text)]

    def _secret(self, text, spec):
        out = [self._mk("SECRET", spec, m.start(), m.end(), m.group(), m.group())
               for rx in (_PREFIXED, _PEM) for m in rx.finditer(text)]
        for m in _SECRET_CTX.finditer(text):
            val = m.group("val").rstrip(".,;:)\"'")
            if not val:
                continue
            s = m.start("val")
            classes = sum(any(f(ch) for ch in val) for f in (str.islower, str.isupper, str.isdigit))
            symbols = any(not ch.isalnum() for ch in val)
            if _PW_KW.match(m.group("kw")):
                # A password after "password:" is short and low entropy; a plain word is
                # far more often prose ("the password is required").
                ok = len(val) >= 6 and (classes + symbols >= 2)
            else:
                ok = len(val) >= 16 and classes >= 2 and entropy(val) >= self.min_entropy
            if ok:
                out.append(self._mk("SECRET", spec, s, s + len(val), val, val, prio=40))
        return out
