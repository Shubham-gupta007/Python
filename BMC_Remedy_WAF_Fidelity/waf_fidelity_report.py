#!/usr/bin/env python3
"""
waf_fidelity_report.py
======================

Pull every WAF-related incident from BMC Remedy (AR System REST API) together
with all of its work-log comments, count how many times the comments mention
blocking an IOC (and the other analyst actions), and write an Excel workbook:

  * "WAF Incidents"   - one row per WAF incident: ticket fields, all comments,
                        mention counts per action, primary action.
  * "Fidelity Rate"   - live Excel formulas: fidelity rate, breakdown by
                        action, monthly trend. Flip "Counts toward fidelity?"
                        between Yes/No and every rate recalculates.
  * "Comments Detail" - one row per comment with the exact phrases that were
                        counted, so the numbers can be audited.

Uses ONLY the Python standard library (Python 3.8+) - nothing to pip install.
HTTP is done with urllib, and the .xlsx file is written directly with zipfile.

Quick start
-----------
    # Live run (password is prompted for, or read from REMEDY_PASSWORD)
    python waf_fidelity_report.py --url https://remedy.mycorp.com:8443 \
        --user my.user --from 2026-01-01 --to 2026-12-31

    # Preview the report without Remedy access (built-in sample data)
    python waf_fidelity_report.py --demo

Adjust the CONFIGURATION section below to match your Remedy forms / field
names and the wording your SOC uses in work notes.
"""

from __future__ import annotations

import argparse
import getpass
import http.client
import json
import logging
import os
import random
import re
import ssl
import sys
import time
import urllib.error
import urllib.request
import zipfile
from collections import Counter, defaultdict
from dataclasses import dataclass, field, replace
from datetime import date, datetime, timedelta, timezone
from urllib.parse import quote, urlencode

try:
    from zoneinfo import ZoneInfo
except ImportError:  # Python 3.8
    ZoneInfo = None

log = logging.getLogger("waf_fidelity")


# =============================================================================
# CONFIGURATION - edit to match your environment
# =============================================================================

# --- Remedy server -----------------------------------------------------------
REMEDY_BASE_URL = os.environ.get("REMEDY_BASE_URL", "https://remedy.example.com:8443")
VERIFY_SSL = True            # True, False, or path to your corporate CA bundle (.pem)
AUTH_STRING = ""             # optional "authString" sent at login (rarely needed)
REQUEST_TIMEOUT = 120        # seconds per HTTP request
PAGE_SIZE = 500              # entries per REST page (keep <= server "Max Entries Returned")
WORKLOG_BATCH_SIZE = 40      # incident numbers per work-log query
MAX_RETRIES = 3              # retries for network errors / 429 / 502 / 503 / 504

# --- Forms ---------------------------------------------------------------------
INCIDENT_FORM = "HPD:Help Desk"     # or "HPD:IncidentInterface"
WORKLOG_FORM = "HPD:WorkLog"

# --- Which incidents are "WAF" incidents ------------------------------------------
WAF_KEYWORDS = ["WAF", "Web Application Firewall"]
WAF_SEARCH_FIELDS = [               # incident fields searched with LIKE "%keyword%"
    "Description",                  # = Summary
    "Detailed Decription",          # (sic) BMC's real field name is misspelled
    "Categorization Tier 1",
    "Categorization Tier 2",
    "Categorization Tier 3",
    "Product Categorization Tier 3",
    "Product Name",
]
LIKE_CASE_VARIANTS = True    # also search "waf"/"Waf" (needed on case-sensitive DBs, e.g. Oracle)
STRICT_WORD_MATCH = True     # drop hits where the keyword is only part of a word (e.g. "wafer")
EXTRA_QUALIFICATION = ""     # ANDed with the search, e.g. """'Assigned Group' = "SOC L1" """
CUSTOM_QUALIFICATION = ""    # if set, REPLACES the keyword search entirely
DATE_FIELD = "Submit Date"   # field used by --from / --to
DATE_QUAL_FORMAT = "epoch"   # "epoch" (seconds) or a strftime format, e.g. "%m/%d/%Y %H:%M:%S"
TIMEZONE = "UTC"             # "UTC", an offset like "+05:30", or a zone name like "Asia/Kolkata"

# --- Incident columns written to Excel ---------------------------------------------
INCIDENT_ID_FIELD = "Incident Number"
INCIDENT_COLUMNS = [
    # (Remedy field name,              Excel header,              width)
    ("Incident Number",                 "Incident Number",          17),
    ("Submit Date",                     "Submit Date",              17),
    ("Status",                          "Status",                   12),
    ("Status_Reason",                   "Status Reason",            16),
    ("Priority",                        "Priority",                 10),
    ("Description",                     "Summary",                  45),
    ("Assigned Group",                  "Assigned Group",           20),
    ("Assignee",                        "Assignee",                 18),
    ("Categorization Tier 1",           "Op. Category Tier 1",      18),
    ("Categorization Tier 2",           "Op. Category Tier 2",      18),
    ("Categorization Tier 3",           "Op. Category Tier 3",      18),
    ("Product Categorization Tier 3",   "Product Category Tier 3",  20),
    ("Product Name",                    "Product Name",             20),
    ("Last Resolved Date",              "Last Resolved Date",       17),
]
INCIDENT_TEXT_COLUMNS = [            # long text, written after the analysis columns
    ("Resolution",                      "Resolution",               50),
    ("Detailed Decription",             "Detailed Description",     50),
]
# Incident fields that are analysed as if they were comments (closing notes often
# say "IOCs blocked"). They show up in "Comments Detail" with type "Incident field".
ANALYZE_INCIDENT_FIELDS = ["Resolution"]

# --- Work-log fields (logical name -> field name on WORKLOG_FORM) --------------------
WORKLOG_FIELDS = {
    "incident":    "Incident Number",
    "id":          "Work Log ID",
    "type":        "Work Log Type",
    "summary":     "Description",
    "notes":       "Detailed Description",
    "date":        "Submit Date",
    "submitter":   "Submitter",
    "view_access": "View Access",
}

# --- Comment analysis ----------------------------------------------------------------
# All patterns are case-insensitive Python regexes. Each match is one "mention".
BLOCK_IOC_LABEL = "Block IOC"
NO_ACTION_LABEL = "No Action Documented"

_W = r"[\s\-–:,]+"                                      # separator between words
_BLOCK_VERB = (r"(?:block[\s-]?list(?:ed|ing)?|black[\s-]?list(?:ed|ing)?|"
               r"deny[\s-]?list(?:ed|ing)?|block(?:ed|ing|s)?)")
_BLOCK_DONE = r"(?:block[\s-]?listed|black[\s-]?listed|deny[\s-]?listed|blocked|blocking|block)"
_MOD = (r"(?:(?:the|these|those|this|that|all|below|above|following|mentioned|listed|identified|"
        r"reported|shared|attached|provided|given|related|associated|malicious|suspicious|"
        r"attacker['’]?s?|offending|source|remaining|new|same|respective|external|public|"
        r"bad|known|said|\d+)\s+)*")
_TARGET_IOC = (r"(?:ioc(?:['’]?s)?|indicators?(?:\s+of\s+compromise)?|"
               r"ip(?:['’]?s|\s*address(?:es)?)?|urls?|domains?|hash(?:es)?)")
_TARGET = rf"(?:{_TARGET_IOC}|attackers?)"
# An IOC value (192.0.2.1, evil[.]com, /login, a hash) or a short "(...)" aside. The value is
# matched atomically via (?=(?P<x>...))(?P=x) to avoid catastrophic backtracking on long IP
# lists, so this group name may appear only once per category.
_IOC_VALUE = (r"(?:\([^)\n]{0,80}\)|(?=[\w\-\[\]/]*[\d./:\[\]])"
              r"(?=(?P<_iocv>[\w\[/][\w\-./:\[\]]*))(?P=_iocv))")
_FILLER = (r"(?:has|have|had|was|were|is|are|been|being|be|got|get|gets|now|also|already|"
           r"successfully|all|both|to|will|would|need|needs|should|must|listed|mentioned|above|"
           r"below|shared|identified|attached|provided|given|reported|in|on|at|the|waf|firewall|"
           r"proxy|edge|perimeter|level|immediately|not|never|yet|\w+n['’]t)")

BLOCK_IOC_PATTERNS = [
    # "block the IOCs", "please block below IPs", "blocked 3 malicious domains", "blacklisted the hash"
    rf"\b{_BLOCK_VERB}\s+{_MOD}{_TARGET}\b",
    # "please block the following:", "block below"
    r"\bblock\s+(?:the\s+)?(?:following|below|above|mentioned|listed)\b",
    # "IOCs have been blocked", "IP 192.0.2.10 blocked on firewall", "IOC blocking done"
    rf"\b{_TARGET_IOC}\b(?:{_W}{_IOC_VALUE}){{0,10}}?(?:{_W}{_FILLER}\b){{0,6}}?{_W}{_BLOCK_DONE}\b",
    # "added 192.0.2.10 to the block list / deny list / blacklist"
    r"\badd(?:ed|ing)?\s+(?:\S+\s+){0,6}?to\s+(?:the\s+)?(?:\w+\s+)?(?:block|black|deny)[\s-]?list\b",
    # "block request raised for the IOCs"
    rf"\bblock(?:ing)?\s+request\s+(?:\w+\s+){{0,3}}?(?:for\s+)?{_MOD}{_TARGET}\b",
]

_DEVICE = (r"(?:waf|web\s+application\s+firewall|firewall|akamai|cloudflare|imperva|incapsula|"
           r"f5(?:\s+asm)?|cloud\s*armor|fortiweb|barracuda|modsecurity|policy|rule|signature|"
           r"(?-i:IPS|IDS|NGFW))")
AUTO_BLOCK_PATTERNS = [
    rf"\b(?:blocked|denied|dropped|mitigated|prevented|rejected)\s+(?:automatically\s+)?by\s+"
    rf"(?:the\s+)?(?:\w+\s+)?{_DEVICE}\b",
    rf"\b{_DEVICE}\s+(?:(?:has|have|had|was|already|automatically|successfully|itself)\s+)*"
    rf"(?:blocked|denied|dropped|mitigated|prevented|rejected)\b",
    r"\bauto(?:matically)?[\s-]?blocked\b",
    r"\bblocked\s+automatically\b",
    r"\b(?:action|disposition|response)\s*[:=]\s*(?:blocked|block|deny|denied|drop(?:ped)?)\b",
]

# Action categories (first one must be BLOCK_IOC_LABEL). Add your team's phrases.
ACTION_CATEGORIES = {
    BLOCK_IOC_LABEL: BLOCK_IOC_PATTERNS,
    "Confirmed Malicious": [
        r"\btrue[\s-]?positives?\b",
        r"\b(?:confirmed|verified|found)\s+(?:as\s+|to\s+be\s+)?malicious\b",
        r"\bmalicious\s+(?:activity|traffic|requests?)\s+(?:(?:is|was|were|has\s+been)\s+)?confirmed\b",
    ],
    "WAF Rule/Policy Tuning": [
        r"\b(?:rules?|polic(?:y|ies)|signatures?)\s+(?:\d+\s+)?(?:(?:has|have)\s+been\s+|was\s+|were\s+|is\s+|are\s+)?"
        r"(?:tuned|fine[\s-]?tuned|modified|updated|changed|disabled|adjusted)\b",
        r"\b(?:tun(?:e|ed|ing)|fine[\s-]?tun(?:e|ed|ing))\s+(?:the\s+)?(?:waf\s+)?(?:rules?|polic(?:y|ies)|signatures?)\b",
        r"\bvirtual\s+patch(?:ing|ed)?\b",
        r"\b(?:custom|new)\s+(?:waf\s+)?rule\s+(?:(?:has\s+been|was)\s+)?(?:created|added|deployed|implemented)\b",
    ],
    "Whitelisted / Exception": [
        r"\b(?:white|allow)[\s-]?list(?:ed|ing)?\b",
        r"\bexception\s+(?:(?:has\s+been|was)\s+)?(?:added|created|raised|requested|configured|approved)\b",
        r"\bexclusion\s+(?:(?:has\s+been|was)\s+)?(?:added|created|configured)\b",
    ],
    "False Positive": [
        r"\bfalse[\s-]?positives?\b",
        r"\bFP\b",
        r"\bbenign\b",
        r"\bnot\s+(?:a\s+)?malicious\b",
        r"\blegitimate\s+(?:application\s+)?(?:traffic|requests?|activity|users?|scan(?:ning)?|behaviou?r)\b",
        r"\bexpected\s+(?:behaviou?r|activity|traffic)\b",
        r"\bauthori[sz]ed\s+(?:scan(?:ning)?|activity|testing|pen[\s-]?test(?:ing)?|vapt)\b",
    ],
    "WAF Auto-Blocked": AUTO_BLOCK_PATTERNS,
    "No Action / Monitoring": [
        r"\bno\s+(?:further\s+)?action\s+(?:is\s+|was\s+)?(?:required|needed|necessary|taken)\b",
        r"\b(?:continue\s+to\s+|keep\s+|will\s+)?monitor(?:ed|ing)?\s+(?:the\s+)?"
        r"(?:activity|traffic|ip|source|further|closely|for)\b",
        r"\bunder\s+(?:observation|monitoring)\b",
        r"\binformational\b",
    ],
    "Escalated": [
        r"\bescalat(?:e|ed|ing|ion)\b",
    ],
}

# Primary action of an incident = first category in this list with >= 1 mention.
ACTION_PRIORITY = [
    BLOCK_IOC_LABEL,
    "Confirmed Malicious",
    "WAF Rule/Policy Tuning",
    "Whitelisted / Exception",
    "False Positive",
    "WAF Auto-Blocked",
    "No Action / Monitoring",
    "Escalated",
]
# Actions pre-set to "Yes" in the "Counts toward fidelity?" column (editable in Excel).
TRUE_POSITIVE_ACTIONS = {BLOCK_IOC_LABEL}

# A mention is ignored (but listed as "excluded") when it is negated ...
NEGATION_PATTERN = (r"\b(?:not|no|never|none|nothing|without|cannot|unable|neither|nor|"
                    r"\w+n['’]?t)\b")
NEGATION_SUFFIX_PATTERN = (r"^\s*(?:[:=]\s*(?:no|none|nil|n/?a|not\s+\w+)\b|[-–]?\s*"
                           r"(?:(?:is|was|are|were)\s+)?(?:n/?a|not\s+(?:required|needed|necessary|"
                           r"applicable|done|possible|performed))\b)")
# ... or (Block IOC only) when it describes the WAF blocking by itself, not an analyst action.
EXCLUDE_AUTO_BLOCK_FROM_BLOCK_IOC = True

EXCEL_CELL_LIMIT = 32000     # Excel hard limit is 32,767 characters per cell


# =============================================================================
# Comment analysis
# =============================================================================

_CLAUSE_BREAK_RE = re.compile(r"[.!?;:,](?=\s|$)|[\r\n]+")
_FIRST_WORD_RE = re.compile(r"^\W*\w+(?:['’]\w+)?")
_SPACES_RE = re.compile(r"\s+")


def _clause_prefix(text: str, start: int, max_chars: int = 40) -> str:
    """Text of the same clause just before position `start`."""
    return _CLAUSE_BREAK_RE.split(text[max(0, start - max_chars):start])[-1]


def _clause_suffix(text: str, end: int, max_chars: int = 40) -> str:
    """Text of the same clause just after position `end`."""
    return _CLAUSE_BREAK_RE.split(text[end:end + max_chars])[0]


@dataclass
class Hit:
    category: str
    phrase: str
    excluded: str = ""      # "" (counted), "negated" or "WAF auto-block"


class ActionAnalyzer:
    """Finds action mentions (Block IOC, False Positive, ...) in free text."""

    def __init__(self, categories=None, priority=None, block_label=BLOCK_IOC_LABEL,
                 negation=NEGATION_PATTERN, negation_suffix=NEGATION_SUFFIX_PATTERN,
                 auto_block_patterns=None, exclude_auto_block=EXCLUDE_AUTO_BLOCK_FROM_BLOCK_IOC):
        categories = ACTION_CATEGORIES if categories is None else categories
        priority = ACTION_PRIORITY if priority is None else priority
        auto_block_patterns = AUTO_BLOCK_PATTERNS if auto_block_patterns is None else auto_block_patterns

        self.block_label = block_label
        self._regex = {
            cat: re.compile("|".join(f"(?:{p})" for p in pats), re.IGNORECASE)
            for cat, pats in categories.items() if pats
        }
        # categories in priority order, then any category missing from the priority list
        self.categories = [c for c in priority if c in self._regex]
        self.categories += [c for c in self._regex if c not in self.categories]
        self._neg = re.compile(negation, re.IGNORECASE)
        self._neg_suffix = re.compile(negation_suffix, re.IGNORECASE)
        self._auto = (re.compile("|".join(f"(?:{p})" for p in auto_block_patterns), re.IGNORECASE)
                      if exclude_auto_block and auto_block_patterns else None)

    def analyze(self, text: str) -> list[Hit]:
        hits: list[Hit] = []
        if not text:
            return hits
        for cat, rx in self._regex.items():
            for m in rx.finditer(text):
                hits.append(Hit(cat, _SPACES_RE.sub(" ", m.group(0)).strip(), self._exclusion(cat, text, m)))
        return hits

    def _exclusion(self, cat: str, text: str, m: re.Match) -> str:
        prefix = _clause_prefix(text, m.start())
        rest_of_match = _FIRST_WORD_RE.sub("", m.group(0), count=1)
        if (self._neg.search(prefix) or self._neg.search(rest_of_match)
                or self._neg_suffix.match(text[m.end():m.end() + 40])):
            return "negated"
        if cat == self.block_label and self._auto is not None:
            window = prefix + m.group(0) + _clause_suffix(text, m.end())
            if self._auto.search(window):
                return "WAF auto-block"
        return ""

    def primary_action(self, counts: Counter) -> str:
        for cat in self.categories:
            if counts.get(cat, 0) > 0:
                return cat
        return NO_ACTION_LABEL


# =============================================================================
# BMC Remedy AR System REST client (urllib)
# =============================================================================

class RemedyError(RuntimeError):
    pass


_NETWORK_ERRORS = (OSError, http.client.HTTPException)   # URLError, SSL errors, timeouts, resets


def _ar_error_text(text: str) -> str:
    """Readable message from an AR System REST error response body."""
    try:
        body = json.loads(text)
        items = body if isinstance(body, list) else [body]
        msgs = []
        for it in items:
            if isinstance(it, dict):
                msg = " ".join(str(it.get(k) or "") for k in ("messageText", "messageAppendedText")).strip()
                num = it.get("messageNumber")
                msgs.append(f"[{num}] {msg}" if num is not None else msg)
        if msgs:
            return "; ".join(msgs)
    except ValueError:
        pass
    return (text or "").strip()[:500]


def _network_hint(exc: Exception) -> str:
    if "CERTIFICATE_VERIFY_FAILED" in str(exc):
        return " (TLS certificate not trusted - use --ca-bundle <your-corp-ca.pem>)"
    return ""


def ar_string(value: str) -> str:
    """Quote a string literal for an AR qualification."""
    return '"' + str(value).replace('"', '""') + '"'


def ar_field(name: str) -> str:
    return f"'{name}'"


class RemedyClient:
    def __init__(self, base_url: str, username: str, password: str, verify=True,
                 timeout: int = REQUEST_TIMEOUT, auth_string: str = AUTH_STRING):
        self.base_url = base_url.rstrip("/")
        self._username = username
        self._password = password
        self._auth_string = auth_string
        self.timeout = timeout
        if verify is False:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        elif isinstance(verify, str):
            ctx = ssl.create_default_context(cafile=verify)
        else:
            ctx = ssl.create_default_context()
        # build_opener keeps the default ProxyHandler, so HTTPS_PROXY / NO_PROXY are honoured
        self._opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx))
        self._token = None

    def _send(self, method: str, path: str, body: bytes | None = None,
              content_type: str | None = None) -> tuple[int, str]:
        """HTTP request -> (status, body text). Network failures raise OSError/HTTPException."""
        headers = {"Accept": "application/json"}
        if self._token:
            headers["Authorization"] = f"AR-JWT {self._token}"
        if content_type:
            headers["Content-Type"] = content_type
        req = urllib.request.Request(self.base_url + path, data=body, headers=headers, method=method)
        try:
            with self._opener.open(req, timeout=self.timeout) as resp:
                return resp.status, resp.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as err:          # non-2xx response: return it, don't raise
            try:
                text = err.read().decode("utf-8", "replace")
            except Exception:
                text = ""
            return err.code, text

    # -- session ------------------------------------------------------------------
    def login(self) -> None:
        data = {"username": self._username, "password": self._password}
        if self._auth_string:
            data["authString"] = self._auth_string
        self._token = None
        try:
            status, text = self._send("POST", "/api/jwt/login", urlencode(data).encode("utf-8"),
                                      "application/x-www-form-urlencoded")
        except _NETWORK_ERRORS as exc:
            raise RemedyError(f"Cannot reach Remedy at {self.base_url}: {exc}{_network_hint(exc)}") from exc
        if status != 200 or not text.strip():
            raise RemedyError(f"Login failed (HTTP {status}): {_ar_error_text(text)}")
        self._token = text.strip()
        log.info("Logged in to Remedy as %s", self._username)

    def logout(self) -> None:
        if not self._token:
            return
        try:
            self._send("POST", "/api/jwt/logout", b"")
        except _NETWORK_ERRORS:
            pass
        finally:
            self._token = None

    def __enter__(self):
        self.login()
        return self

    def __exit__(self, *exc):
        self.logout()

    # -- queries ------------------------------------------------------------------
    def _get_json(self, path: str, params: dict) -> dict:
        url = f"{path}?{urlencode(params, quote_via=quote, safe='')}"
        relogged = False
        attempt = 0
        while True:
            try:
                status, text = self._send("GET", url)
            except _NETWORK_ERRORS as exc:
                if attempt >= MAX_RETRIES:
                    raise RemedyError(f"Request failed after {attempt + 1} attempts: {exc}"
                                      f"{_network_hint(exc)}") from exc
                attempt += 1
                time.sleep(2 ** attempt)
                continue
            if status == 401 and not relogged:        # JWT expired on a long export
                log.info("Remedy session expired - logging in again")
                self.login()
                relogged = True
                continue
            if status in (429, 502, 503, 504) and attempt < MAX_RETRIES:
                attempt += 1
                time.sleep(2 ** attempt)
                continue
            if status != 200:
                raise RemedyError(f"GET {path} failed (HTTP {status}): {_ar_error_text(text)}")
            try:
                return json.loads(text)
            except ValueError as exc:
                raise RemedyError(f"GET {path} did not return JSON: {text[:200]!r}") from exc

    def iter_entries(self, form: str, qualification: str, fields: list[str],
                     sort: str | None = None, page_size: int | None = None):
        """Yield the 'values' dict of every entry on `form` matching `qualification`."""
        page_size = page_size or PAGE_SIZE
        path = f"/api/arsys/v1/entry/{quote(form, safe=':')}"
        offset = 0
        while True:
            params = {"q": qualification, "limit": page_size, "offset": offset}
            if fields:
                params["fields"] = "values(" + ",".join(fields) + ")"
            if sort:
                params["sort"] = sort
            data = self._get_json(path, params)
            entries = data.get("entries") or []
            for entry in entries:
                yield entry.get("values", {})
            if not entries:
                break
            offset += len(entries)
            has_next = bool((data.get("_links") or {}).get("next"))
            if not has_next and len(entries) < page_size:
                break


def _keyword_variants(keywords: list[str]) -> list[str]:
    out: list[str] = []
    for kw in keywords:
        forms = [kw, kw.upper(), kw.lower(), kw.title()] if LIKE_CASE_VARIANTS else [kw]
        for f in forms:
            if f not in out:
                out.append(f)
    return out


def _date_literal(d: date, tz) -> str:
    dt = datetime(d.year, d.month, d.day, tzinfo=tz)
    if DATE_QUAL_FORMAT.lower() == "epoch":
        return str(int(dt.timestamp()))
    return ar_string(dt.strftime(DATE_QUAL_FORMAT))


def build_qualification(keywords: list[str], date_from: date | None, date_to: date | None, tz) -> str:
    if CUSTOM_QUALIFICATION.strip():
        base = f"({CUSTOM_QUALIFICATION.strip()})"
    else:
        terms = [f"{ar_field(f)} LIKE {ar_string('%' + kw + '%')}"
                 for f in WAF_SEARCH_FIELDS for kw in _keyword_variants(keywords)]
        base = "(" + " OR ".join(terms) + ")"
    parts = [base]
    if date_from:
        parts.append(f"{ar_field(DATE_FIELD)} >= {_date_literal(date_from, tz)}")
    if date_to:  # inclusive end date
        parts.append(f"{ar_field(DATE_FIELD)} < {_date_literal(date_to + timedelta(days=1), tz)}")
    if EXTRA_QUALIFICATION.strip():
        parts.append(f"({EXTRA_QUALIFICATION.strip()})")
    return " AND ".join(parts)


def _unique(items):
    seen, out = set(), []
    for it in items:
        if it not in seen:
            seen.add(it)
            out.append(it)
    return out


def fetch_from_remedy(client: RemedyClient, qualification: str) -> dict:
    inc_fields = _unique([INCIDENT_ID_FIELD, DATE_FIELD]
                         + [f for f, _, _ in INCIDENT_COLUMNS + INCIDENT_TEXT_COLUMNS]
                         + WAF_SEARCH_FIELDS + ANALYZE_INCIDENT_FIELDS)
    log.info("Searching %s ...", INCIDENT_FORM)
    log.debug("Qualification: %s", qualification)
    incidents = []
    for values in client.iter_entries(INCIDENT_FORM, qualification, inc_fields,
                                      sort=f"{DATE_FIELD}.asc"):
        incidents.append(values)
        if len(incidents) % 1000 == 0:
            log.info("  ... %d incidents so far", len(incidents))
    log.info("Found %d matching incidents", len(incidents))

    numbers = _unique([i.get(INCIDENT_ID_FIELD) for i in incidents if i.get(INCIDENT_ID_FIELD)])
    wl_inc_field = WORKLOG_FIELDS["incident"]
    wl_fields = _unique(WORKLOG_FIELDS.values())
    worklogs = []
    batches = [numbers[i:i + WORKLOG_BATCH_SIZE] for i in range(0, len(numbers), WORKLOG_BATCH_SIZE)]
    for n, batch in enumerate(batches, 1):
        q = " OR ".join(f"{ar_field(wl_inc_field)} = {ar_string(num)}" for num in batch)
        worklogs.extend(client.iter_entries(WORKLOG_FORM, q, wl_fields, sort=f"{WORKLOG_FIELDS['date']}.asc"))
        log.info("Work logs: batch %d/%d done (%d comments so far)", n, len(batches), len(worklogs))

    return {
        "source": f"BMC Remedy {client.base_url} ({INCIDENT_FORM} / {WORKLOG_FORM})",
        "qualification": qualification,
        "fetched_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "incidents": incidents,
        "worklogs": worklogs,
    }


# =============================================================================
# Building the incident records
# =============================================================================

_ISO_DT_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}")


def to_local_dt(value, tz) -> datetime | None:
    """AR REST date value (ISO 8601 string or epoch) -> naive datetime in `tz`."""
    if value in (None, ""):
        return None
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        dt = datetime.fromtimestamp(value, timezone.utc)
    elif isinstance(value, str) and _ISO_DT_RE.match(value.strip()):
        s = value.strip()
        if s.endswith("Z"):
            s = s[:-1] + "+00:00"
        s = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", s)          # +0000 -> +00:00
        try:
            dt = datetime.fromisoformat(s)
        except ValueError:
            return None
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
    else:
        return None
    return dt.astimezone(tz).replace(tzinfo=None)


def clean_value(value, tz):
    dt = to_local_dt(value, tz) if isinstance(value, str) else None
    if dt is not None:
        return dt
    if value is None:
        return ""
    if isinstance(value, (dict, list)):
        return json.dumps(value, ensure_ascii=False)
    return value


def comment_text(summary: str, notes: str) -> str:
    """Summary + notes without double counting (Remedy often copies notes into the summary)."""
    s, n = (summary or "").strip(), (notes or "").strip()
    if not s:
        return n
    if not n:
        return s
    stem = s.rstrip(".… ")
    if n.startswith(stem) or s in n:
        return n
    return f"{s}\n{n}"


@dataclass
class Comment:
    incident: str
    when: datetime | None
    submitter: str
    log_type: str
    view_access: str
    text: str
    hits: list = field(default_factory=list)

    @property
    def counted(self) -> Counter:
        return Counter(h.category for h in self.hits if not h.excluded)


@dataclass
class IncidentRecord:
    number: str
    values: dict
    submit_date: datetime | None
    comments: list
    counts: Counter
    excluded: Counter
    primary_action: str

    @property
    def month(self) -> str:
        return self.submit_date.strftime("%Y-%m") if self.submit_date else ""


def build_records(raw: dict, analyzer: ActionAnalyzer, tz, keywords: list[str],
                  date_from: date | None = None, date_to: date | None = None) -> list[IncidentRecord]:
    strict = STRICT_WORD_MATCH and not CUSTOM_QUALIFICATION.strip()
    kw_re = re.compile(r"\b(?:" + "|".join(re.escape(k) for k in keywords) + r")\b", re.IGNORECASE)

    wl_by_inc = defaultdict(list)
    for wl in raw.get("worklogs", []):
        wl_by_inc[str(wl.get(WORKLOG_FIELDS["incident"], ""))].append(wl)

    records: dict[str, IncidentRecord] = {}
    dropped = 0
    for inc in raw.get("incidents", []):
        number = str(inc.get(INCIDENT_ID_FIELD, "") or "")
        if not number or number in records:
            continue
        if strict and not kw_re.search(" ".join(str(inc.get(f) or "") for f in WAF_SEARCH_FIELDS)):
            dropped += 1
            continue
        values = {k: clean_value(v, tz) for k, v in inc.items()}
        submit = values.get(DATE_FIELD) if isinstance(values.get(DATE_FIELD), datetime) else None
        if submit and ((date_from and submit.date() < date_from) or (date_to and submit.date() > date_to)):
            continue

        comments = []
        for wl in wl_by_inc.get(number, []):
            g = lambda k: wl.get(WORKLOG_FIELDS[k]) or ""  # noqa: E731
            comments.append(Comment(
                incident=number,
                when=to_local_dt(wl.get(WORKLOG_FIELDS["date"]), tz),
                submitter=str(g("submitter")),
                log_type=str(g("type")),
                view_access=str(g("view_access")),
                text=comment_text(str(g("summary")), str(g("notes"))),
            ))
        comments.sort(key=lambda c: c.when or datetime.min)
        for fname in ANALYZE_INCIDENT_FIELDS:
            text = str(inc.get(fname) or "").strip()
            if text:
                when = values.get("Last Resolved Date")
                comments.append(Comment(number, when if isinstance(when, datetime) else None,
                                        "", f"Incident field: {fname}", "", text))

        counts, excluded = Counter(), Counter()
        for c in comments:
            c.hits = analyzer.analyze(c.text)
            for h in c.hits:
                (excluded if h.excluded else counts)[h.category] += 1

        records[number] = IncidentRecord(number, values, submit, comments, counts, excluded,
                                         analyzer.primary_action(counts))
    if dropped:
        log.info("Dropped %d incidents where the keyword was only part of another word", dropped)
    return sorted(records.values(), key=lambda r: (r.submit_date or datetime.min, r.number))


# =============================================================================
# Minimal .xlsx writer (standard library only: zipfile + SpreadsheetML XML)
# =============================================================================

class Formula(str):
    """A cell formula, e.g. Formula("=SUM(A1:A9)"). Plain str values are always written as text."""


@dataclass(frozen=True)
class Style:
    bold: bool = False
    italic: bool = False
    size: int = 11
    color: str = ""          # font colour  "RRGGBB"
    fill: str = ""           # background   "RRGGBB"
    border: bool = False     # thin grey border on all sides
    halign: str = ""         # "left" / "center" / "right"
    valign: str = ""         # "top" / "center" / "bottom"
    wrap: bool = False
    indent: int = 0
    num_fmt: str = ""        # e.g. "0.0%", "#,##0", "yyyy-mm-dd hh:mm"


_NS_MAIN = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
_NS_REL = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
_NS_PKG_REL = "http://schemas.openxmlformats.org/package/2006/relationships"
_XML_DECL = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
_XML_ILLEGAL_RE = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\ud800-\udfff￾￿]")
_EXCEL_EPOCH = datetime(1899, 12, 30)
DATE_FMT = "yyyy-mm-dd hh:mm"


def _xml(value) -> str:
    """Escape text for XML and drop characters XML cannot contain."""
    s = _XML_ILLEGAL_RE.sub("", str(value))
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")


def col_letter(n: int) -> str:
    """1 -> A, 27 -> AA."""
    s = ""
    while n:
        n, r = divmod(n - 1, 26)
        s = chr(65 + r) + s
    return s


def excel_serial(value) -> float:
    """datetime/date -> Excel serial day number."""
    if isinstance(value, datetime):
        return (value.replace(tzinfo=None) - _EXCEL_EPOCH).total_seconds() / 86400
    return float((value - _EXCEL_EPOCH.date()).days)


class XlsxSheet:
    def __init__(self, name: str):
        self.name = re.sub(r"[\[\]:*?/\\]", "_", name)[:31]
        self.cells: dict = {}            # (row, col) -> (value, Style | None)
        self.col_widths: dict = {}       # col -> width
        self.row_heights: dict = {}      # row -> height in points
        self.freeze = ""                 # top-left cell of the scrolling area, e.g. "B2"
        self.autofilter = ""             # e.g. "A1:K50"
        self.validations: list = []      # (sqref, "Yes,No") drop-down lists
        self.highlights: list = []       # (sqref, value, fill) conditional fill when cell == value

    def set(self, row: int, col: int, value=None, style: Style | None = None):
        self.cells[(row, col)] = (value, style)


class _StyleTable:
    _BUILTIN_FMT = {"General": 0, "0": 1, "0.00": 2, "#,##0": 3, "#,##0.00": 4, "0%": 9, "0.00%": 10}

    def __init__(self):
        self.fonts = [(False, False, 11, "")]
        self.fills = ["none", "gray125"]           # the two fills Excel requires first
        self.borders = [False, True]
        self.num_fmts: dict = {}
        self.xfs: list = [None]
        self._xf_index: dict = {None: 0}
        self.dxfs: list = []

    def xf(self, style: Style | None) -> int:
        if style not in self._xf_index:
            font = (style.bold, style.italic, style.size, style.color)
            if font not in self.fonts:
                self.fonts.append(font)
            if style.fill and style.fill not in self.fills:
                self.fills.append(style.fill)
            if style.num_fmt and style.num_fmt not in self._BUILTIN_FMT and style.num_fmt not in self.num_fmts:
                self.num_fmts[style.num_fmt] = 164 + len(self.num_fmts)
            self.xfs.append(style)
            self._xf_index[style] = len(self.xfs) - 1
        return self._xf_index[style]

    def dxf(self, fill: str) -> int:
        self.dxfs.append(fill)
        return len(self.dxfs) - 1

    def _fmt_id(self, code: str) -> int:
        return self._BUILTIN_FMT.get(code, self.num_fmts.get(code, 0)) if code else 0

    def xml(self) -> str:
        out = [_XML_DECL, f'<styleSheet xmlns="{_NS_MAIN}">']
        if self.num_fmts:
            out.append(f'<numFmts count="{len(self.num_fmts)}">')
            out += [f'<numFmt numFmtId="{i}" formatCode="{_xml(code)}"/>' for code, i in self.num_fmts.items()]
            out.append("</numFmts>")
        out.append(f'<fonts count="{len(self.fonts)}">')
        for bold, italic, size, color in self.fonts:
            out.append("<font>" + ("<b/>" if bold else "") + ("<i/>" if italic else "")
                       + f'<sz val="{size}"/>' + (f'<color rgb="FF{color}"/>' if color else "")
                       + '<name val="Calibri"/><family val="2"/></font>')
        out.append("</fonts>")
        out.append(f'<fills count="{len(self.fills)}">'
                   '<fill><patternFill patternType="none"/></fill>'
                   '<fill><patternFill patternType="gray125"/></fill>')
        out += [f'<fill><patternFill patternType="solid"><fgColor rgb="FF{rgb}"/><bgColor indexed="64"/>'
                f'</patternFill></fill>' for rgb in self.fills[2:]]
        out.append("</fills>")
        thin = "".join(f'<{side} style="thin"><color rgb="FFBFBFBF"/></{side}>'
                       for side in ("left", "right", "top", "bottom"))
        out.append('<borders count="2"><border><left/><right/><top/><bottom/><diagonal/></border>'
                   f"<border>{thin}<diagonal/></border></borders>")
        out.append('<cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>')
        out.append(f'<cellXfs count="{len(self.xfs)}">')
        for st in self.xfs:
            if st is None:
                out.append('<xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/>')
                continue
            font = self.fonts.index((st.bold, st.italic, st.size, st.color))
            fill = self.fills.index(st.fill) if st.fill else 0
            border = 1 if st.border else 0
            align = "".join([f' horizontal="{st.halign}"' if st.halign else "",
                             f' vertical="{st.valign}"' if st.valign else "",
                             ' wrapText="1"' if st.wrap else "",
                             f' indent="{st.indent}"' if st.indent else ""])
            out.append(f'<xf numFmtId="{self._fmt_id(st.num_fmt)}" fontId="{font}" fillId="{fill}" '
                       f'borderId="{border}" xfId="0" applyNumberFormat="1" applyFont="1" applyFill="1" '
                       f'applyBorder="1"' + (f' applyAlignment="1"><alignment{align}/></xf>' if align else "/>"))
        out.append("</cellXfs>")
        out.append('<cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles>')
        out.append(f'<dxfs count="{len(self.dxfs)}">')
        out += [f'<dxf><fill><patternFill><bgColor rgb="FF{rgb}"/></patternFill></fill></dxf>' for rgb in self.dxfs]
        out.append("</dxfs></styleSheet>")
        return "".join(out)


class XlsxWorkbook:
    def __init__(self):
        self.sheets: list[XlsxSheet] = []

    def add_sheet(self, name: str) -> XlsxSheet:
        sheet = XlsxSheet(name)
        self.sheets.append(sheet)
        return sheet

    @staticmethod
    def _cell_xml(ref: str, value, style: Style | None, styles: _StyleTable) -> str:
        if isinstance(value, (datetime, date)) and not (style and style.num_fmt):
            style = replace(style or Style(), num_fmt=DATE_FMT if isinstance(value, datetime) else "yyyy-mm-dd")
        s = styles.xf(style)
        attr = f' r="{ref}"' + (f' s="{s}"' if s else "")
        if value is None or (isinstance(value, str) and value == ""):
            return f"<c{attr}/>"
        if isinstance(value, Formula):
            return f"<c{attr}><f>{_xml(value.lstrip('='))}</f></c>"
        if isinstance(value, bool):
            return f'<c{attr} t="b"><v>{int(value)}</v></c>'
        if isinstance(value, (int, float)) and value == value and abs(value) != float("inf"):
            return f"<c{attr}><v>{value!r}</v></c>"
        if isinstance(value, (datetime, date)):
            return f"<c{attr}><v>{excel_serial(value)!r}</v></c>"
        return f'<c{attr} t="inlineStr"><is><t xml:space="preserve">{_xml(value)}</t></is></c>'

    def _sheet_xml(self, index: int, sh: XlsxSheet, styles: _StyleTable) -> str:
        max_row = max((r for r, _ in sh.cells), default=1)
        max_col = max((c for _, c in sh.cells), default=1)
        out = [_XML_DECL, f'<worksheet xmlns="{_NS_MAIN}" xmlns:r="{_NS_REL}">',
               f'<dimension ref="A1:{col_letter(max_col)}{max_row}"/>']
        selected = ' tabSelected="1"' if index == 0 else ""
        out.append(f'<sheetViews><sheetView workbookViewId="0"{selected}>')
        if sh.freeze:
            m = re.match(r"([A-Z]+)(\d+)$", sh.freeze)
            xs = sum((ord(ch) - 64) * 26 ** i for i, ch in enumerate(reversed(m.group(1)))) - 1
            ys = int(m.group(2)) - 1
            pane = "bottomRight" if xs and ys else ("bottomLeft" if ys else "topRight")
            split = (f' xSplit="{xs}"' if xs else "") + (f' ySplit="{ys}"' if ys else "")
            out.append(f'<pane{split} topLeftCell="{sh.freeze}" activePane="{pane}" state="frozen"/>'
                       f'<selection pane="{pane}" activeCell="{sh.freeze}" sqref="{sh.freeze}"/>')
        out.append("</sheetView></sheetViews>")
        if sh.col_widths:
            out.append("<cols>" + "".join(f'<col min="{c}" max="{c}" width="{w}" customWidth="1"/>'
                                          for c, w in sorted(sh.col_widths.items())) + "</cols>")
        rows = defaultdict(list)
        for (r, c), cell in sh.cells.items():
            rows[r].append((c, cell))
        out.append("<sheetData>")
        for r in sorted(set(rows) | set(sh.row_heights)):
            ht = sh.row_heights.get(r)
            out.append(f'<row r="{r}"' + (f' ht="{ht}" customHeight="1"' if ht else "") + ">")
            for c, (value, style) in sorted(rows.get(r, []), key=lambda x: x[0]):
                out.append(self._cell_xml(f"{col_letter(c)}{r}", value, style, styles))
            out.append("</row>")
        out.append("</sheetData>")
        if sh.autofilter:
            out.append(f'<autoFilter ref="{sh.autofilter}"/>')
        for priority, (sqref, value, fill) in enumerate(sh.highlights, 1):
            out.append(f'<conditionalFormatting sqref="{sqref}"><cfRule type="cellIs" '
                       f'dxfId="{styles.dxf(fill)}" priority="{priority}" operator="equal">'
                       f'<formula>{_xml(chr(34) + value + chr(34))}</formula></cfRule></conditionalFormatting>')
        if sh.validations:
            out.append(f'<dataValidations count="{len(sh.validations)}">')
            out += [f'<dataValidation type="list" allowBlank="1" showErrorMessage="1" sqref="{sqref}">'
                    f'<formula1>{_xml(chr(34) + choices + chr(34))}</formula1></dataValidation>'
                    for sqref, choices in sh.validations]
            out.append("</dataValidations>")
        out.append('<pageMargins left="0.7" right="0.7" top="0.75" bottom="0.75" header="0.3" footer="0.3"/>')
        out.append("</worksheet>")
        return "".join(out)

    def save(self, path: str) -> None:
        styles = _StyleTable()
        sheet_xml = [self._sheet_xml(i, sh, styles) for i, sh in enumerate(self.sheets)]  # registers styles
        n = len(self.sheets)
        content_types = (
            _XML_DECL + '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
            '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
            '<Default Extension="xml" ContentType="application/xml"/>'
            '<Override PartName="/xl/workbook.xml" '
            'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
            + "".join(f'<Override PartName="/xl/worksheets/sheet{i}.xml" '
                      'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
                      for i in range(1, n + 1))
            + '<Override PartName="/xl/styles.xml" '
            'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/></Types>')
        root_rels = (_XML_DECL + f'<Relationships xmlns="{_NS_PKG_REL}"><Relationship Id="rId1" '
                     f'Type="{_NS_REL}/officeDocument" Target="xl/workbook.xml"/></Relationships>')
        filters = ""
        for i, sh in enumerate(self.sheets):
            if sh.autofilter:
                sheet_ref = "'" + sh.name.replace("'", "''") + "'"
                cell_range = re.sub(r"([A-Z]+)(\d+)", r"$\1$\2", sh.autofilter)
                filters += (f'<definedName name="_xlnm._FilterDatabase" localSheetId="{i}" hidden="1">'
                            f"{_xml(sheet_ref)}!{cell_range}</definedName>")
        workbook = (
            _XML_DECL + f'<workbook xmlns="{_NS_MAIN}" xmlns:r="{_NS_REL}">'
            '<bookViews><workbookView activeTab="0"/></bookViews><sheets>'
            + "".join(f'<sheet name="{_xml(sh.name)}" sheetId="{i}" r:id="rId{i}"/>'
                      for i, sh in enumerate(self.sheets, 1))
            + "</sheets>" + (f"<definedNames>{filters}</definedNames>" if filters else "")
            + '<calcPr calcId="191029" fullCalcOnLoad="1"/></workbook>')
        workbook_rels = (
            _XML_DECL + f'<Relationships xmlns="{_NS_PKG_REL}">'
            + "".join(f'<Relationship Id="rId{i}" Type="{_NS_REL}/worksheet" Target="worksheets/sheet{i}.xml"/>'
                      for i in range(1, n + 1))
            + f'<Relationship Id="rId{n + 1}" Type="{_NS_REL}/styles" Target="styles.xml"/></Relationships>')

        with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr("[Content_Types].xml", content_types)
            z.writestr("_rels/.rels", root_rels)
            z.writestr("xl/workbook.xml", workbook)
            z.writestr("xl/_rels/workbook.xml.rels", workbook_rels)
            z.writestr("xl/styles.xml", styles.xml())
            for i, xml in enumerate(sheet_xml, 1):
                z.writestr(f"xl/worksheets/sheet{i}.xml", xml)


# =============================================================================
# Excel report
# =============================================================================

SHEET_INCIDENTS = "WAF Incidents"
SHEET_FIDELITY = "Fidelity Rate"
SHEET_COMMENTS = "Comments Detail"

ST_HEADER = Style(bold=True, color="FFFFFF", fill="1F3864", border=True, halign="center", valign="center", wrap=True)
ST_HEADER_CALC = replace(ST_HEADER, fill="375623")
ST_CELL = Style(border=True, valign="top")
ST_CELL_WRAP = replace(ST_CELL, wrap=True)
ST_BORDER = Style(border=True)
ST_SECTION = Style(bold=True, size=12, color="1F3864", fill="D9E1F2")
ST_SECTION_FILL = Style(fill="D9E1F2")


def _safe(value):
    """Keep cell text within Excel's per-cell limit."""
    if isinstance(value, str) and not isinstance(value, Formula) and len(value) > EXCEL_CELL_LIMIT:
        return value[:EXCEL_CELL_LIMIT] + f"\n... [truncated - see '{SHEET_COMMENTS}' sheet]"
    return value


def _header(ws: XlsxSheet, row: int, headers, styles=None):
    for col, text in enumerate(headers, 1):
        ws.set(row, col, text, styles[col - 1] if styles else ST_HEADER)


def _format_comments(comments: list[Comment]) -> str:
    blocks = []
    for c in comments:
        when = c.when.strftime("%Y-%m-%d %H:%M") if c.when else "no date"
        meta = " | ".join(x for x in (when, c.log_type, c.submitter) if x)
        blocks.append(f"[{meta}]\n{c.text}")
    return "\n\n".join(blocks)


def _write_incidents_sheet(ws: XlsxSheet, records: list[IncidentRecord],
                           analyzer: ActionAnalyzer) -> tuple[dict, int]:
    cols = []   # (key, header, width, kind)
    cols += [(f"field:{f}", h, w, "field") for f, h, w in INCIDENT_COLUMNS]
    cols += [("month", "Month", 10, "calc"),
             ("primary", "Primary Action", 24, "calc"),
             ("blocked", "IOC Blocked? (Y/N)", 11, "calc"),
             ("n_comments", "# Comments", 10, "calc")]
    for cat in analyzer.categories:
        cols.append((f"cnt:{cat}", f"{cat} Mentions", 13, "calc"))
        if cat == analyzer.block_label:
            cols.append(("excluded", f"{cat} Mentions Excluded (negated / WAF auto-block)", 16, "calc"))
    cols += [(f"field:{f}", h, w, "text") for f, h, w in INCIDENT_TEXT_COLUMNS]
    cols.append(("comments", "All Comments (Work Notes)", 90, "text"))

    letters = {key: col_letter(i) for i, (key, _, _, _) in enumerate(cols, 1)}
    letters["id"] = letters.get(f"field:{INCIDENT_ID_FIELD}", "A")

    _header(ws, 1, [h for _, h, _, _ in cols], [ST_HEADER_CALC if k == "calc" else ST_HEADER for *_, k in cols])
    ws.row_heights[1] = 45
    for i, (_, _, width, _) in enumerate(cols, 1):
        ws.col_widths[i] = width

    for r, rec in enumerate(records, 2):
        for i, (key, _, _, kind) in enumerate(cols, 1):
            if key.startswith("field:"):
                value = rec.values.get(key[6:], "")
            elif key == "month":
                value = rec.month
            elif key == "primary":
                value = rec.primary_action
            elif key == "blocked":
                value = "Yes" if rec.counts.get(analyzer.block_label, 0) > 0 else "No"
            elif key == "n_comments":
                value = sum(1 for c in rec.comments if not c.log_type.startswith("Incident field"))
            elif key.startswith("cnt:"):
                value = rec.counts.get(key[4:], 0)
            elif key == "excluded":
                value = rec.excluded.get(analyzer.block_label, 0)
            else:  # comments
                value = _format_comments(rec.comments)
            wrap = kind == "text" or key == "field:Description"
            ws.set(r, i, _safe(value), ST_CELL_WRAP if wrap else ST_CELL)
        ws.row_heights[r] = 60

    last_row = max(len(records) + 1, 2)
    ws.freeze = "B2"
    ws.autofilter = f"A1:{col_letter(len(cols))}{last_row}"
    ws.highlights.append((f"{letters['blocked']}2:{letters['blocked']}{last_row}", "Yes", "C6EFCE"))
    return letters, last_row


def _write_comments_sheet(ws: XlsxSheet, records: list[IncidentRecord], analyzer: ActionAnalyzer):
    headers = ["Incident Number", "Comment Date", "Submitter", "Type", "View Access", "Comment",
               f"{analyzer.block_label} Mentions", f"{analyzer.block_label} Excluded",
               "Other Actions Found", "Matched Phrases"]
    widths = [17, 17, 16, 20, 12, 80, 11, 11, 30, 60]
    _header(ws, 1, headers)
    ws.row_heights[1] = 32
    for i, w in enumerate(widths, 1):
        ws.col_widths[i] = w
    r = 1
    for rec in records:
        for c in rec.comments:
            r += 1
            counted = c.counted
            excl_block = sum(1 for h in c.hits if h.excluded and h.category == analyzer.block_label)
            others = ", ".join(f"{cat} x{n}" for cat, n in counted.items() if cat != analyzer.block_label)
            phrases = "\n".join(
                f"[{h.category}{' - excluded: ' + h.excluded if h.excluded else ''}] {h.phrase}" for h in c.hits)
            row = [rec.number, c.when, c.submitter, c.log_type, c.view_access, c.text,
                   counted.get(analyzer.block_label, 0), excl_block, others, phrases]
            for i, v in enumerate(row, 1):
                ws.set(r, i, _safe(v if v is not None else ""), ST_CELL_WRAP if i in (6, 9, 10) else ST_CELL)
    ws.freeze = "B2"
    ws.autofilter = f"A1:{col_letter(len(headers))}{max(r, 2)}"


def _write_fidelity_sheet(ws: XlsxSheet, letters: dict, last_row: int, records: list[IncidentRecord],
                          analyzer: ActionAnalyzer, meta: dict):
    ref = lambda key: f"'{SHEET_INCIDENTS}'!${letters[key]}$2:${letters[key]}${last_row}"  # noqa: E731
    ID, MONTH, PRIMARY = ref("id"), ref("month"), ref("primary")
    BLOCK = ref(f"cnt:{analyzer.block_label}")

    actions = analyzer.categories + [NO_ACTION_LABEL]
    months = sorted({r.month for r in records if r.month})

    # --- layout --------------------------------------------------------------------
    R_TOTAL, R_BLOCKED, R_MENTIONS, R_AVG, R_NOACT, R_FID, R_FID_EX, R_BLOCKRATE = range(6, 14)
    R_ACT_TITLE = 15
    R_ACT_HDR = R_ACT_TITLE + 1
    R_ACT_FIRST = R_ACT_HDR + 1
    R_ACT_LAST = R_ACT_FIRST + len(actions) - 1
    R_ACT_SUM = R_ACT_LAST + 1
    R_MON_TITLE = R_ACT_SUM + 2
    R_MON_HDR = R_MON_TITLE + 1
    R_MON_FIRST = R_MON_HDR + 1
    R_NOTES = R_MON_FIRST + max(len(months), 1) + 1

    ACT_A = f"$A${R_ACT_FIRST}:$A${R_ACT_LAST}"
    ACT_B = f"$B${R_ACT_FIRST}:$B${R_ACT_LAST}"
    ACT_D = f"$D${R_ACT_FIRST}:$D${R_ACT_LAST}"

    for col, w in enumerate((46, 16, 16, 18, 18, 18), 1):
        ws.col_widths[col] = w

    subtle = Style(italic=True, color="595959")
    ws.set(1, 1, "WAF Incident Fidelity Rate", Style(bold=True, size=16, color="1F3864"))
    ws.set(2, 1, f"Source: {meta['source']}", subtle)
    ws.set(3, 1, f"Period: {meta['period']}   |   Keywords: {', '.join(meta['keywords'])}   |   "
                 f"Generated: {meta['generated']}   |   Times: {meta['timezone']}", subtle)

    def section(row, title, span=6):
        for col in range(2, span + 1):
            ws.set(row, col, None, ST_SECTION_FILL)
        ws.set(row, 1, title, ST_SECTION)

    # --- key metrics --------------------------------------------------------------------
    section(5, "KEY METRICS")
    sum_tp = f"SUMIF({ACT_D},\"Yes\",{ACT_B})"
    metrics = [
        (R_TOTAL, "Total WAF incidents", f"=COUNTA({ID})", "#,##0",
         "All WAF-related incidents in the period"),
        (R_BLOCKED, f"Incidents with a '{analyzer.block_label}' action", f"=COUNTIF({BLOCK},\">0\")", "#,##0",
         "Incidents whose comments mention blocking an IOC at least once"),
        (R_MENTIONS, f"Total '{analyzer.block_label}' mentions in comments", f"=SUM({BLOCK})", "#,##0",
         "How many times the comments mention blocking an IOC"),
        (R_AVG, "Avg. block mentions per blocked incident", f"=IFERROR(B{R_MENTIONS}/B{R_BLOCKED},0)", "0.00", ""),
        (R_NOACT, "Incidents with no action documented", f"=COUNTIF({PRIMARY},\"{NO_ACTION_LABEL}\")", "#,##0",
         "No recognised action phrase in any comment - review these"),
        (R_FID, "FIDELITY RATE", f"=IFERROR({sum_tp}/B{R_TOTAL},0)", "0.0%",
         "Incidents whose primary action is marked 'Yes' below / total WAF incidents"),
        (R_FID_EX, "Fidelity rate (excl. no-action-documented)",
         f"=IFERROR({sum_tp}/(B{R_TOTAL}-B{R_NOACT}),0)", "0.0%",
         "Same, ignoring incidents with no documented action"),
        (R_BLOCKRATE, f"'{analyzer.block_label}' rate", f"=IFERROR(B{R_BLOCKED}/B{R_TOTAL},0)", "0.0%",
         "Incidents with a block action / total WAF incidents"),
    ]
    note_style = Style(italic=True, color="7F7F7F", halign="left", indent=1)
    for row, label, formula, fmt, note in metrics:
        label_style, value_style = ST_BORDER, Style(border=True, halign="right", num_fmt=fmt)
        if row in (R_FID, R_FID_EX):
            kpi = dict(bold=True, size=12 if row == R_FID else 11, fill="E2EFDA")
            label_style, value_style = replace(label_style, **kpi), replace(value_style, **kpi)
        ws.set(row, 1, label, label_style)
        ws.set(row, 2, Formula(formula), value_style)
        if note:
            ws.set(row, 3, note, note_style)

    # --- breakdown by action -------------------------------------------------------------
    section(R_ACT_TITLE, "FIDELITY BY ACTION (primary action per incident)")
    _header(ws, R_ACT_HDR, ["Action", "Incidents", "% of Total", "Counts toward fidelity? (Yes/No)",
                            "Mentions in Comments", "Incidents Mentioning It"])
    ws.row_heights[R_ACT_HDR] = 32
    st_num = Style(border=True, halign="right", num_fmt="#,##0")
    st_pct = Style(border=True, num_fmt="0.0%")
    st_input = Style(border=True, fill="FFF2CC", halign="center")
    for i, action in enumerate(actions):
        r = R_ACT_FIRST + i
        has_col = f"cnt:{action}" in letters
        ws.set(r, 1, action, ST_BORDER)
        ws.set(r, 2, Formula(f"=COUNTIF({PRIMARY},A{r})"), st_num)
        ws.set(r, 3, Formula(f"=IFERROR(B{r}/$B${R_TOTAL},0)"), st_pct)
        ws.set(r, 4, "Yes" if action in TRUE_POSITIVE_ACTIONS else "No", st_input)
        ws.set(r, 5, Formula(f"=SUM({ref('cnt:' + action)})") if has_col else "-", st_num)
        ws.set(r, 6, Formula(f"=COUNTIF({ref('cnt:' + action)},\">0\")") if has_col else "-", st_num)
    ws.validations.append((f"D{R_ACT_FIRST}:D{R_ACT_LAST}", "Yes,No"))
    st_total = Style(bold=True, border=True, num_fmt="#,##0")
    ws.set(R_ACT_SUM, 1, "Total", st_total)
    ws.set(R_ACT_SUM, 2, Formula(f"=SUM(B{R_ACT_FIRST}:B{R_ACT_LAST})"), st_total)
    ws.set(R_ACT_SUM, 3, Formula(f"=SUM(C{R_ACT_FIRST}:C{R_ACT_LAST})"), replace(st_total, num_fmt="0.0%"))
    for col in (4, 5, 6):
        ws.set(R_ACT_SUM, col, None, st_total)

    # --- monthly trend ----------------------------------------------------------------------
    section(R_MON_TITLE, "MONTHLY TREND")
    _header(ws, R_MON_HDR, ["Month", "WAF Incidents", f"'{analyzer.block_label}' Incidents",
                            "True-Positive Incidents", "Fidelity Rate", f"'{analyzer.block_label}' Mentions"])
    ws.row_heights[R_MON_HDR] = 32
    for i, month in enumerate(months):
        r = R_MON_FIRST + i
        ws.set(r, 1, month, ST_BORDER)
        ws.set(r, 2, Formula(f"=COUNTIF({MONTH},A{r})"), st_num)
        ws.set(r, 3, Formula(f"=COUNTIFS({MONTH},A{r},{BLOCK},\">0\")"), st_num)
        ws.set(r, 4, Formula(f"=SUMPRODUCT(COUNTIFS({MONTH},A{r},{PRIMARY},{ACT_A})*({ACT_D}=\"Yes\"))"), st_num)
        ws.set(r, 5, Formula(f"=IFERROR(D{r}/B{r},0)"), st_pct)
        ws.set(r, 6, Formula(f"=SUMIFS({BLOCK},{MONTH},A{r})"), st_num)
    if not months:
        ws.set(R_MON_FIRST, 1, "(no incidents in period)", Style(italic=True))

    # --- notes ------------------------------------------------------------------------------
    notes = [
        "HOW IT IS CALCULATED",
        f"- Every work-log comment (plus the incident's {', '.join(ANALYZE_INCIDENT_FIELDS) or 'n/a'} field) "
        f"is scanned for action phrases; each match is one mention.",
        f"- '{analyzer.block_label}' = phrases such as 'block the IOCs', 'IOCs have been blocked', "
        f"'IP x.x.x.x blocked on firewall', 'added to block list'.",
        "- Negated phrases ('IOC not blocked', 'no need to block the IP', 'IOC blocking: not required') "
        "and the WAF blocking on its own ('blocked by WAF') are NOT counted as an IOC block.",
        f"- Primary action = first action with >= 1 mention, in this order: {' > '.join(analyzer.categories)}.",
        "- Fidelity rate = incidents whose primary action is marked 'Yes' in the table above / all WAF incidents. "
        "Change Yes/No to redefine a true positive; every rate updates.",
        f"- Check the phrases that were matched in the '{SHEET_COMMENTS}' sheet.",
    ]
    for i, line in enumerate(notes):
        ws.set(R_NOTES + i, 1, line, Style(bold=True, color="1F3864") if i == 0 else Style(color="595959"))


def write_workbook(records: list[IncidentRecord], analyzer: ActionAnalyzer, path: str, meta: dict) -> None:
    wb = XlsxWorkbook()
    ws_inc = wb.add_sheet(SHEET_INCIDENTS)
    ws_fid = wb.add_sheet(SHEET_FIDELITY)
    ws_com = wb.add_sheet(SHEET_COMMENTS)
    letters, last_row = _write_incidents_sheet(ws_inc, records, analyzer)
    _write_fidelity_sheet(ws_fid, letters, last_row, records, analyzer, meta)
    _write_comments_sheet(ws_com, records, analyzer)
    wb.save(path)       # formulas are calculated by Excel when the file is opened


# =============================================================================
# Demo data (lets you preview the report without Remedy access)
# =============================================================================

_DEMO_SCENARIOS = [
    # (weight, summary, [comments], resolution)
    (5, "WAF alert: SQL injection attempts on {app}",
     ["Analysed WAF logs: repeated SQLi payloads from {ip1}. Source has bad reputation on threat intel.",
      "Please block the below IOCs on perimeter firewall:\n{ip1}\n{ip2}",
      "IOCs have been blocked on firewall and WAF. Will continue to monitor the activity."],
     "Blocked IOCs at perimeter."),
    (3, "WAF alert: XSS probing on {app}",
     ["Reviewed events - confirmed malicious XSS probing from {ip1}.",
      "Blocked the malicious IP {ip1} on WAF custom deny rule."],
     "IP blocked."),
    (3, "Web Application Firewall alert - path traversal on {app}",
     ["Escalated to L2 for analysis of payloads from {ip1}.",
      "L2: confirmed malicious. IOC {ip1} has been blocklisted on firewall. "
      "Also added {domain} to the DNS block list."],
     "IOCs blocked by SOC L2."),
    (4, "WAF alert: scanner activity against {app}",
     ["Traffic originates from internal VAPT team - authorized scanning.",
      "Marked as false positive. No further action required."],
     "False positive - authorized VAPT."),
    (3, "WAF alert: protocol violation on {app}",
     ["Requests were blocked by WAF automatically. No need to block the IP {ip1}, it is a shared CDN address.",
      "No further action required."],
     "Auto-blocked by WAF."),
    (2, "WAF rule 942100 firing on {app} upload API",
     ["Legitimate application traffic triggering SQLi rule on /api/upload.",
      "WAF rule 942100 has been tuned with an exclusion for the upload parameter."],
     "Rule tuned."),
    (2, "WAF alert - bot traffic on {app}",
     ["Requests from partner IP {ip1}. IOC not blocked as this is a known partner.",
      "Exception added for partner IP range on WAF."],
     "Partner IP whitelisted."),
    (2, "WAF alert - credential stuffing on {app} login",
     ["Credential stuffing pattern from {ip1}, {ip2}.",
      "Escalated to application team for review.",
      "IOC Blocking: Not Required - rate limiting in place. Will monitor the traffic for 48 hours."],
     ""),
    (1, "WAF alert - large request body on {app}",
     ["Checked with application owner, awaiting response."],
     ""),
]


def build_demo_raw(n: int = 48, seed: int = 7) -> dict:
    rnd = random.Random(seed)
    apps = ["Customer Portal", "Payments API", "Mobile Banking", "HR Portal", "Partner Gateway"]
    groups = ["SOC L1", "SOC L2", "Network Security"]
    weights = [s[0] for s in _DEMO_SCENARIOS]
    start = datetime(2026, 9, 1, tzinfo=timezone.utc)
    fmt = lambda dt: dt.strftime("%Y-%m-%dT%H:%M:%S.000+0000")  # noqa: E731  (AR REST format)
    incidents, worklogs = [], []
    for i in range(n):
        _, summary, comments, resolution = rnd.choices(_DEMO_SCENARIOS, weights)[0]
        ctx = {"app": rnd.choice(apps),
               "ip1": f"203.0.113.{rnd.randint(2, 250)}", "ip2": f"198.51.100.{rnd.randint(2, 250)}",
               "domain": f"malicious-{rnd.randint(10, 99)}.example"}
        submitted = start + timedelta(days=rnd.randint(0, 105), minutes=rnd.randint(0, 1439))
        number = f"INC{1000000000 + 4200 + i:012d}"
        status = "Closed" if submitted < datetime(2026, 12, 1, tzinfo=timezone.utc) else rnd.choice(
            ["Resolved", "In Progress", "Assigned"])
        resolved = submitted + timedelta(hours=rnd.randint(2, 72)) if status in ("Closed", "Resolved") else None
        incidents.append({
            "Incident Number": number, "Submit Date": fmt(submitted), "Status": status,
            "Status_Reason": "No Further Action Required" if status == "Closed" else None,
            "Priority": rnd.choice(["Low", "Medium", "Medium", "High", "Critical"]),
            "Description": summary.format(**ctx), "Assigned Group": rnd.choice(groups),
            "Assignee": f"Analyst {chr(65 + rnd.randint(0, 5))}",
            "Categorization Tier 1": "Security", "Categorization Tier 2": "Alert",
            "Categorization Tier 3": "WAF", "Product Categorization Tier 3": "Web Application Firewall",
            "Product Name": "WAF", "Last Resolved Date": fmt(resolved) if resolved else None,
            "Resolution": resolution if resolved else None,
            "Detailed Decription": f"Auto-generated WAF alert. {summary.format(**ctx)}. Source IP {ctx['ip1']}.",
        })
        when = submitted
        for j, text in enumerate(comments):
            when += timedelta(minutes=rnd.randint(10, 600))
            body = text.format(**ctx)
            worklogs.append({
                "Incident Number": number, "Work Log ID": f"WLG{number[3:]}{j:02d}",
                "Work Log Type": "General Information", "Description": body[:100],
                "Detailed Description": body, "Submit Date": fmt(when),
                "Submitter": f"soc.analyst{rnd.randint(1, 6)}", "View Access": "Internal",
            })
    return {"source": "DEMO DATA (not from Remedy)", "qualification": "", "incidents": incidents,
            "worklogs": worklogs}


# =============================================================================
# Command line
# =============================================================================

_TZ_OFFSET_RE = re.compile(r"^(?:UTC|GMT)?\s*([+-])(\d{1,2})(?::?(\d{2}))?$", re.IGNORECASE)


def _parse_date(s: str) -> date:
    try:
        return datetime.strptime(s, "%Y-%m-%d").date()
    except ValueError:
        raise argparse.ArgumentTypeError(f"invalid date '{s}', use YYYY-MM-DD")


def get_tz(name: str):
    """'UTC', an offset such as '+05:30' / 'UTC+5:30', or an IANA name such as 'Asia/Kolkata'."""
    name = (name or "UTC").strip()
    if name.upper() in ("UTC", "GMT", "Z"):
        return timezone.utc
    m = _TZ_OFFSET_RE.match(name)
    if m:
        sign = 1 if m.group(1) == "+" else -1
        return timezone(sign * timedelta(hours=int(m.group(2)), minutes=int(m.group(3) or 0)), name)
    if ZoneInfo is not None:
        try:
            return ZoneInfo(name)
        except Exception:  # unknown name, or no time-zone database (common on Windows)
            pass
    log.warning("Time zone '%s' not available - using UTC. Use an offset instead, e.g. --timezone +05:30", name)
    return timezone.utc


def parse_args(argv=None):
    p = argparse.ArgumentParser(description="Export WAF incidents + comments from BMC Remedy and "
                                            "calculate the IOC-block fidelity rate in Excel.")
    p.add_argument("--url", default=REMEDY_BASE_URL, help="Remedy REST base URL, e.g. https://host:8443")
    p.add_argument("--user", default=os.environ.get("REMEDY_USER"),
                   help="Remedy login (default: $REMEDY_USER, else prompt). Password: $REMEDY_PASSWORD or prompt.")
    p.add_argument("--from", dest="date_from", type=_parse_date, help="first submit date, YYYY-MM-DD")
    p.add_argument("--to", dest="date_to", type=_parse_date, help="last submit date (inclusive), YYYY-MM-DD")
    p.add_argument("--keywords", help=f"comma-separated keywords (default: {','.join(WAF_KEYWORDS)})")
    p.add_argument("--output", "-o", help="output .xlsx (default: WAF_Fidelity_Report_<timestamp>.xlsx)")
    p.add_argument("--timezone", default=TIMEZONE,
                   help=f"time zone for dates: UTC, +05:30 or Asia/Kolkata (default: {TIMEZONE})")
    p.add_argument("--ca-bundle", help="path to a CA bundle (.pem) for the Remedy TLS certificate")
    p.add_argument("--insecure", action="store_true", help="do NOT verify the TLS certificate (not recommended)")
    p.add_argument("--save-raw", metavar="FILE", help="also save the raw Remedy data as JSON")
    p.add_argument("--from-raw", metavar="FILE", help="build the report from a JSON saved with --save-raw")
    p.add_argument("--demo", action="store_true", help="use built-in sample data (no Remedy needed)")
    p.add_argument("--verbose", "-v", action="store_true")
    return p.parse_args(argv)


def main(argv=None) -> int:
    args = parse_args(argv)
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(asctime)s %(levelname)s %(message)s", datefmt="%H:%M:%S")
    tz = get_tz(args.timezone)
    keywords = [k.strip() for k in (args.keywords.split(",") if args.keywords else WAF_KEYWORDS) if k.strip()]
    if args.date_from and args.date_to and args.date_from > args.date_to:
        log.error("--from is after --to")
        return 2

    if args.demo:
        raw = build_demo_raw()
    elif args.from_raw:
        with open(args.from_raw, encoding="utf-8") as fh:
            raw = json.load(fh)
    else:
        if "example.com" in args.url:
            log.error("Set your Remedy URL with --url, the REMEDY_BASE_URL environment variable, "
                      "or REMEDY_BASE_URL in the script")
            return 2
        user = args.user or input("Remedy username: ").strip()
        password = os.environ.get("REMEDY_PASSWORD") or getpass.getpass(f"Remedy password for {user}: ")
        verify = args.ca_bundle or VERIFY_SSL
        if args.insecure:
            verify = False
            log.warning("TLS certificate verification is DISABLED")
        qualification = build_qualification(keywords, args.date_from, args.date_to, tz)
        try:
            with RemedyClient(args.url, user, password, verify=verify) as client:
                raw = fetch_from_remedy(client, qualification)
        except RemedyError as exc:
            log.error("%s", exc)
            return 1
        if args.save_raw:
            with open(args.save_raw, "w", encoding="utf-8") as fh:
                json.dump(raw, fh, indent=1, ensure_ascii=False)
            log.info("Raw data saved to %s", args.save_raw)

    analyzer = ActionAnalyzer()
    records = build_records(raw, analyzer, tz, keywords, args.date_from, args.date_to)

    period = (f"{args.date_from or 'start'} to {args.date_to or 'today'}"
              if (args.date_from or args.date_to) else "all dates")
    meta = {"source": raw.get("source", "BMC Remedy"), "period": period, "keywords": keywords,
            "generated": datetime.now(tz).strftime("%Y-%m-%d %H:%M"), "timezone": args.timezone}
    output = args.output or f"WAF_Fidelity_Report_{datetime.now():%Y%m%d_%H%M}.xlsx"
    try:
        write_workbook(records, analyzer, output, meta)
    except PermissionError:
        log.error("Cannot write %s - is it open in Excel?", output)
        return 1

    # console summary (same numbers the Excel formulas produce with the default Yes/No flags)
    total = len(records)
    by_action = Counter(r.primary_action for r in records)
    blocked = sum(1 for r in records if r.counts.get(analyzer.block_label, 0) > 0)
    mentions = sum(r.counts.get(analyzer.block_label, 0) for r in records)
    tp = sum(n for a, n in by_action.items() if a in TRUE_POSITIVE_ACTIONS)
    print(f"\nWAF incidents             : {total}")
    print(f"Comments analysed         : {sum(len(r.comments) for r in records)}")
    print(f"Incidents with IOC block  : {blocked}")
    print(f"'Block IOC' mentions      : {mentions}")
    print(f"Fidelity rate             : {tp / total:.1%}" if total else "Fidelity rate             : n/a")
    print("Primary action breakdown  :")
    for action in analyzer.categories + [NO_ACTION_LABEL]:
        if by_action.get(action):
            print(f"   {action:<26} {by_action[action]:>5}")
    print(f"\nReport written to {os.path.abspath(output)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
