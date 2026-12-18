#!/usr/bin/env python3

"""
BMC Remedy (Helix ITSM) - WAF Use Case Fidelity Report

Pulls every Remedy incident raised for the WAF use cases listed in
USE_CASES below, reads the analyst comments (work log notes and the
Resolution field) on each one, and writes an Excel report:

    Sheet "All Incidents"  - one row per incident, with its use case,
                             status, comments and verdict
    Sheet "Fidelity"       - per use case: total, true positives,
                             false positives and fidelity rate


Verdict:

    True Positive  - a comment says the IOC was blocked, e.g.
                     "Blocked the IOC on WAF", "IOCs blocked",
                     "IOC 1.2.3.4 has been blocked"
    False Positive - everything else

    A negated mention does NOT count, e.g. "IOC not blocked",
    "no need to block IOC", "did not block the IOCs".

    The "Evidence" column shows the comment line that made a ticket
    a True Positive, so the verdict can be checked. Adjust the
    TRUE_POSITIVE_PATTERNS / NEGATION_PATTERN below if your
    analysts word it differently.

    Fidelity Rate = True Positive / Total incidents of that use case

    The Fidelity sheet uses Excel formulas over the "Verdict" column,
    so if you correct a verdict in "All Incidents", the fidelity rate
    updates by itself.


How tickets are matched to a use case:

    An incident belongs to a use case when its Summary (the
    "Description" field of HPD:Help Desk) contains the use case name.
    Matching in the report is case-insensitive; the Remedy-side LIKE
    search follows your database's case rules.


Login:

    Same JWT login as bmc_remedy_ticket_status.py (that file must be
    in the same folder): POST /api/jwt/login, then
    "Authorization: AR-JWT <token>" on every call, re-login on
    expiry, logout at the end.


Requirements:
    Python 3.6+ standard library only - no pip installs, works in
    an air-gapped network.


Environment:

    export REMEDY_URL="https://remedy.example.com:8443"
    export REMEDY_USERNAME="api_user"
    export REMEDY_PASSWORD="********"      # prompted for if not set
    export REMEDY_VERIFY_TLS="true"        # "false" for self-signed certs
    export REMEDY_CA_BUNDLE="/path/ca.pem" # optional internal CA
    export REMEDY_TIMEOUT="180"            # seconds per request
    export REMEDY_PROXY="http://proxy:8080" # optional, see PROXY_URL in
                                            # bmc_remedy_ticket_status.py
    export REMEDY_PROXY_USER="DOMAIN\\user"  # if the proxy needs a login;
                                           # its password is prompted for


Run:

    python3 bmc_remedy_waf_fidelity.py
        -> last DEFAULT_LOOKBACK_DAYS days

    python3 bmc_remedy_waf_fidelity.py --from 2026-11-01 --to 2026-11-30
    python3 bmc_remedy_waf_fidelity.py --from 2026-11-01 -o waf_nov.xlsx
"""


import argparse
import calendar
import getpass
import re
import sys
import zipfile
from datetime import date, datetime, timedelta
from xml.sax.saxutils import escape as xml_escape

import bmc_remedy_ticket_status as remedy


# ============================================================
# USE CASES - put your WAF use case names here
# ============================================================

# Each name is searched for in the incident Summary. Use the exact
# text your SIEM / SOAR puts in the ticket title.
USE_CASES = [
    "WAF - SQL Injection Attempt",
    "WAF - Cross Site Scripting Attempt",
    "WAF - Remote Code Execution Attempt",
    "WAF - Path Traversal Attempt",
    "WAF - Malicious Bot Activity",
]


# ============================================================
# CONFIGURATION
# ============================================================

INCIDENT_FORM = "HPD:Help Desk"
WORKLOG_FORM = "HPD:WorkLog"

INCIDENT_FIELDS = [
    "Incident Number",
    "Description",
    "Status",
    "Priority",
    "Submit Date",
    "Assigned Group",
    "Assignee",
    "Resolution",
    "Last Resolved Date",
]

WORKLOG_FIELDS = [
    "Incident Number",
    "Description",
    "Detailed Description",
    "Submit Date",
    "Submitter",
]

# Used when --from is not given.
DEFAULT_LOOKBACK_DAYS = 30

# Incident numbers per work log query (OR'ed qualification). Long OR
# lists can make Remedy scan the whole work log table, so keep this
# small; a batch that times out is split in half and retried.
WORKLOG_BATCH_SIZE = 5

TRUE_POSITIVE = "True Positive"
FALSE_POSITIVE = "False Positive"

# A comment line is a True Positive when it mentions blocking and an
# IOC, in either order: "blocked the IOC", "IOCs have been blocked".
TRUE_POSITIVE_PATTERNS = [
    re.compile(r"\bblock(?:ed|ing|s)?\b.*?\biocs?\b", re.IGNORECASE),
    re.compile(r"\biocs?\b.*?\bblock(?:ed|ing|s)?\b", re.IGNORECASE),
]

# ...unless "block" is negated just before it: "not blocked",
# "no need to block", "did not block the", "IOC wasn't blocked".
NEGATION_PATTERN = re.compile(
    r"(?:\b(?:not|no|never|without|unable|cannot)\b|n't\b)"
    r"(?:\W+\w+){0,3}?\W+block",
    re.IGNORECASE,
)

# Excel refuses cell text longer than this.
EXCEL_CELL_LIMIT = 32767


# ============================================================
# REMEDY QUERIES
# ============================================================

def quote(value):
    """AR qualification string literal: "..." with " doubled."""

    return '"{}"'.format(value.replace('"', '""'))


def to_epoch(day):
    return calendar.timegm(day.timetuple())


def fetch_incidents(client, use_cases, start_day, end_day):
    """
    Incidents whose Summary contains any use case name, submitted
    between start_day 00:00 and end_day 23:59:59 (UTC).
    """

    use_case_filter = " OR ".join(
        "'Description' LIKE {}".format(quote("%" + name + "%"))
        for name in use_cases
    )

    qualification = (
        "({}) AND 'Submit Date' >= {} AND 'Submit Date' < {}".format(
            use_case_filter,
            to_epoch(start_day),
            to_epoch(end_day + timedelta(days=1)),
        )
    )

    return client.query_entries(
        INCIDENT_FORM, qualification, INCIDENT_FIELDS
    )


def fetch_worklogs(client, incident_numbers):
    """
    Returns ({incident_number: [worklog values, ...]} oldest first,
             set of incident numbers whose work logs could not be read).

    A batch that times out is split in half and retried, down to one
    incident per query; an incident that still times out on its own
    is skipped (and reported) instead of failing the whole report.
    """

    worklogs = {number: [] for number in incident_numbers}
    failed = set()
    done = [0]

    def fetch(batch):
        qualification = " OR ".join(
            "'Incident Number'={}".format(quote(n)) for n in batch
        )
        try:
            entries = client.query_entries(
                WORKLOG_FORM, qualification, WORKLOG_FIELDS
            )
        except remedy.RemedyTimeoutError:
            if len(batch) > 1:
                middle = len(batch) // 2
                fetch(batch[:middle])
                fetch(batch[middle:])
                return
            print("\n  WARNING: work logs of {} timed out, skipped".format(
                batch[0]), file=sys.stderr)
            failed.add(batch[0])
        else:
            for values in entries:
                number = values.get("Incident Number")
                if number in worklogs:
                    worklogs[number].append(values)

        done[0] += len(batch)
        print("\r  Reading comments: {}/{}".format(
            done[0], len(incident_numbers)), end="", flush=True)

    for start in range(0, len(incident_numbers), WORKLOG_BATCH_SIZE):
        fetch(incident_numbers[start:start + WORKLOG_BATCH_SIZE])
    if incident_numbers:
        print()

    for entries in worklogs.values():
        entries.sort(key=lambda v: v.get("Submit Date") or "")

    return worklogs, failed


# ============================================================
# CLASSIFICATION
# ============================================================

def match_use_case(summary, use_cases):
    """Longest use case name found in the summary, so a specific
    name wins over a shorter one it contains."""

    summary = (summary or "").lower()
    found = [name for name in use_cases if name.lower() in summary]
    return max(found, key=len) if found else "Unmapped"


def comment_lines(text):
    # Split on line breaks, ! ? and ". " - but not the dots inside an
    # IP address or domain, and not ";" which often separates IOCs.
    for line in re.split(r"[\r\n!?]+|\.(?=\s|$)", text or ""):
        line = line.strip()
        if line:
            yield line


def classify(comments):
    """
    comments: list of (source, text).
    Returns (verdict, evidence) where evidence is the first line that
    reports a blocked IOC, prefixed with where it came from.
    """

    for source, text in comments:
        for line in comment_lines(text):
            if NEGATION_PATTERN.search(line):
                continue
            if any(p.search(line) for p in TRUE_POSITIVE_PATTERNS):
                return TRUE_POSITIVE, "[{}] {}".format(source, line)

    return FALSE_POSITIVE, ""


def build_rows(incidents, worklogs, use_cases, unread=()):
    rows = []

    for values in incidents:
        number = values.get("Incident Number")

        comments = []
        history = []
        for log in worklogs.get(number, []):
            text = "\n".join(
                t for t in (log.get("Description"),
                            log.get("Detailed Description")) if t
            )
            comments.append(("Work Log", text))
            history.append("{} {}:\n{}".format(
                log.get("Submit Date") or "", log.get("Submitter") or "", text
            ).strip())
        if values.get("Resolution"):
            comments.append(("Resolution", values["Resolution"]))

        verdict, evidence = classify(comments)
        if number in unread:
            evidence = (evidence + "\n" if evidence else "") + (
                "[Work logs could not be read - Remedy timed out. Verdict "
                "is based on the Resolution field only.]"
            )

        rows.append({
            "Incident Number": number,
            "Use Case": match_use_case(values.get("Description"), use_cases),
            "Summary": values.get("Description"),
            "Status": values.get("Status"),
            "Priority": values.get("Priority"),
            "Submit Date": values.get("Submit Date"),
            "Assigned Group": values.get("Assigned Group"),
            "Assignee": values.get("Assignee"),
            "Resolution": values.get("Resolution"),
            "Verdict": verdict,
            "Evidence": evidence,
            "Comments": "\n\n".join(history),
        })

    rows.sort(key=lambda r: (r["Use Case"], r["Submit Date"] or ""))
    return rows


# ============================================================
# EXCEL REPORT
# ============================================================

INCIDENT_COLUMNS = [
    ("Incident Number", 18),
    ("Use Case", 34),
    ("Summary", 45),
    ("Status", 13),
    ("Priority", 11),
    ("Submit Date", 22),
    ("Assigned Group", 20),
    ("Assignee", 18),
    ("Resolution", 45),
    ("Verdict", 15),
    ("Evidence", 50),
    ("Comments", 70),
]

# ------------------------------------------------------------
# Minimal .xlsx writer (standard library only)
#
# An .xlsx file is a zip of XML parts. Only what this report needs is
# written: inline strings, formulas, a few cell styles, column widths,
# a frozen header and an auto-filter.
# ------------------------------------------------------------

# Cell style ids - index into <cellXfs> in STYLES_XML.
S_DEFAULT, S_HEADER, S_WRAP, S_TP, S_FP = 0, 1, 2, 3, 4
S_TITLE, S_BOLD, S_PERCENT, S_BOLD_PERCENT, S_NOTE = 5, 6, 7, 8, 9

STYLES_XML = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
<fonts count="5">
<font><sz val="11"/><name val="Calibri"/></font>
<font><b/><sz val="11"/><color rgb="FFFFFFFF"/><name val="Calibri"/></font>
<font><b/><sz val="11"/><name val="Calibri"/></font>
<font><b/><sz val="14"/><name val="Calibri"/></font>
<font><i/><sz val="11"/><color rgb="FF595959"/><name val="Calibri"/></font>
</fonts>
<fills count="5">
<fill><patternFill patternType="none"/></fill>
<fill><patternFill patternType="gray125"/></fill>
<fill><patternFill patternType="solid"><fgColor rgb="FF1F4E78"/></patternFill></fill>
<fill><patternFill patternType="solid"><fgColor rgb="FFE2EFDA"/></patternFill></fill>
<fill><patternFill patternType="solid"><fgColor rgb="FFFCE4D6"/></patternFill></fill>
</fills>
<borders count="1"><border><left/><right/><top/><bottom/><diagonal/></border></borders>
<cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>
<cellXfs count="10">
<xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/>
<xf numFmtId="0" fontId="1" fillId="2" borderId="0" xfId="0" applyFont="1" applyFill="1" applyAlignment="1"><alignment vertical="center" wrapText="1"/></xf>
<xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0" applyAlignment="1"><alignment vertical="top" wrapText="1"/></xf>
<xf numFmtId="0" fontId="0" fillId="3" borderId="0" xfId="0" applyFill="1" applyAlignment="1"><alignment vertical="top" wrapText="1"/></xf>
<xf numFmtId="0" fontId="0" fillId="4" borderId="0" xfId="0" applyFill="1" applyAlignment="1"><alignment vertical="top" wrapText="1"/></xf>
<xf numFmtId="0" fontId="3" fillId="0" borderId="0" xfId="0" applyFont="1"/>
<xf numFmtId="0" fontId="2" fillId="0" borderId="0" xfId="0" applyFont="1"/>
<xf numFmtId="10" fontId="0" fillId="0" borderId="0" xfId="0" applyNumberFormat="1"/>
<xf numFmtId="10" fontId="2" fillId="0" borderId="0" xfId="0" applyFont="1" applyNumberFormat="1"/>
<xf numFmtId="0" fontId="4" fillId="0" borderId="0" xfId="0" applyFont="1"/>
</cellXfs>
<cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles>
</styleSheet>"""

MAIN_NS = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
REL_NS = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
PKG_REL_NS = "http://schemas.openxmlformats.org/package/2006/relationships"

# Characters XML 1.0 does not allow; Remedy text can contain them.
XML_ILLEGAL = re.compile("[\\x00-\\x08\\x0b\\x0c\\x0e-\\x1f]")


class Formula(str):
    """A cell value written as an Excel formula (without the '=')."""


class Sheet:
    def __init__(self, name):
        self.name = name
        self.cells = {}            # (row, col) -> (value, style)
        self.widths = {}           # col -> width
        self.freeze = None         # e.g. "B2"
        self.auto_filter = False

    def set(self, row, col, value, style=S_DEFAULT):
        self.cells[(row, col)] = (value, style)

    @property
    def max_row(self):
        return max((r for r, _ in self.cells), default=1)

    @property
    def max_col(self):
        return max((c for _, c in self.cells), default=1)


def column_letter(col):
    letters = ""
    while col:
        col, rem = divmod(col - 1, 26)
        letters = chr(65 + rem) + letters
    return letters


def xml_text(value):
    return xml_escape(XML_ILLEGAL.sub("", str(value)))


def cell_xml(ref, value, style):
    s = ' s="{}"'.format(style) if style else ""
    if isinstance(value, Formula):
        return '<c r="{}"{}><f>{}</f></c>'.format(ref, s, xml_text(value))
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return '<c r="{}"{}><v>{}</v></c>'.format(ref, s, value)
    return '<c r="{}"{} t="inlineStr"><is><t xml:space="preserve">{}</t></is></c>'.format(
        ref, s, xml_text(value))


def sheet_xml(sheet):
    last_ref = "{}{}".format(column_letter(sheet.max_col), sheet.max_row)
    parts = [
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>',
        '<worksheet xmlns="{}">'.format(MAIN_NS),
        '<dimension ref="A1:{}"/>'.format(last_ref),
        '<sheetViews><sheetView workbookViewId="0">',
    ]

    if sheet.freeze:
        col = ord(sheet.freeze[0]) - 64
        row = int(sheet.freeze[1:])
        parts.append(
            '<pane xSplit="{}" ySplit="{}" topLeftCell="{}" '
            'activePane="bottomRight" state="frozen"/>'
            '<selection pane="bottomRight"/>'.format(
                col - 1, row - 1, sheet.freeze)
        )
    parts.append('</sheetView></sheetViews>')
    parts.append('<sheetFormatPr defaultRowHeight="15"/>')

    if sheet.widths:
        parts.append("<cols>")
        for col in sorted(sheet.widths):
            parts.append('<col min="{0}" max="{0}" width="{1}" '
                         'customWidth="1"/>'.format(col, sheet.widths[col]))
        parts.append("</cols>")

    parts.append("<sheetData>")
    rows = {}
    for (row, col), cell in sheet.cells.items():
        rows.setdefault(row, []).append((col, cell))
    for row in sorted(rows):
        parts.append('<row r="{}">'.format(row))
        for col, (value, style) in sorted(rows[row], key=lambda c: c[0]):
            if value is None or value == "":
                if style:
                    parts.append('<c r="{}{}" s="{}"/>'.format(
                        column_letter(col), row, style))
                continue
            parts.append(cell_xml(
                "{}{}".format(column_letter(col), row), value, style))
        parts.append("</row>")
    parts.append("</sheetData>")

    if sheet.auto_filter:
        parts.append('<autoFilter ref="A1:{}"/>'.format(last_ref))

    parts.append("</worksheet>")
    return "".join(parts)


def write_xlsx(path, sheets):
    count = len(sheets)

    content_types = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/>'
        '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
        '<Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>'
        + "".join(
            '<Override PartName="/xl/worksheets/sheet{}.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'.format(i)
            for i in range(1, count + 1))
        + '</Types>'
    )

    root_rels = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="{}">'
        '<Relationship Id="rId1" Type="{}/officeDocument" Target="xl/workbook.xml"/>'
        '</Relationships>'.format(PKG_REL_NS, REL_NS)
    )

    defined_names = "".join(
        '<definedName name="_xlnm._FilterDatabase" localSheetId="{}" '
        'hidden="1">\'{}\'!$A$1:${}${}</definedName>'.format(
            index, xml_text(sheet.name), column_letter(sheet.max_col),
            sheet.max_row)
        for index, sheet in enumerate(sheets) if sheet.auto_filter
    )

    workbook = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<workbook xmlns="{}" xmlns:r="{}"><sheets>'.format(MAIN_NS, REL_NS)
        + "".join(
            '<sheet name="{}" sheetId="{}" r:id="rId{}"/>'.format(
                xml_text(sheet.name), i, i)
            for i, sheet in enumerate(sheets, start=1))
        + "</sheets>"
        + ("<definedNames>{}</definedNames>".format(defined_names)
           if defined_names else "")
        # Formulas are stored without results; make Excel compute them.
        + '<calcPr calcId="0" fullCalcOnLoad="1"/></workbook>'
    )

    workbook_rels = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="{}">'.format(PKG_REL_NS)
        + "".join(
            '<Relationship Id="rId{0}" Type="{1}/worksheet" '
            'Target="worksheets/sheet{0}.xml"/>'.format(i, REL_NS)
            for i in range(1, count + 1))
        + '<Relationship Id="rId{}" Type="{}/styles" Target="styles.xml"/>'
          '</Relationships>'.format(count + 1, REL_NS)
    )

    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("[Content_Types].xml", content_types)
        archive.writestr("_rels/.rels", root_rels)
        archive.writestr("xl/workbook.xml", workbook)
        archive.writestr("xl/_rels/workbook.xml.rels", workbook_rels)
        archive.writestr("xl/styles.xml", STYLES_XML)
        for i, sheet in enumerate(sheets, start=1):
            archive.writestr(
                "xl/worksheets/sheet{}.xml".format(i), sheet_xml(sheet))


# ------------------------------------------------------------
# Report sheets
# ------------------------------------------------------------

def excel_text(value):
    if value is None:
        return ""
    value = str(value)
    if len(value) > EXCEL_CELL_LIMIT:
        value = value[:EXCEL_CELL_LIMIT - 20] + "\n...[truncated]"
    return value


def build_incidents_sheet(rows):
    sheet = Sheet("All Incidents")
    names = [name for name, _ in INCIDENT_COLUMNS]

    for col, (name, width) in enumerate(INCIDENT_COLUMNS, start=1):
        sheet.set(1, col, name, S_HEADER)
        sheet.widths[col] = width

    for r, row in enumerate(rows, start=2):
        for col, name in enumerate(names, start=1):
            style = S_WRAP
            if name == "Verdict":
                style = S_TP if row["Verdict"] == TRUE_POSITIVE else S_FP
            sheet.set(r, col, excel_text(row[name]), style)

    sheet.freeze = "B2"
    sheet.auto_filter = True
    return sheet


def build_fidelity_sheet(rows, use_cases, start_day, end_day):
    """
    Counts are formulas over the All Incidents sheet so that a
    verdict corrected by hand flows into the fidelity rate.
    """

    sheet = Sheet("Fidelity")
    names = [name for name, _ in INCIDENT_COLUMNS]
    last = max(len(rows) + 1, 2)
    use_case_range = "'All Incidents'!${0}$2:${0}${1}".format(
        column_letter(names.index("Use Case") + 1), last
    )
    verdict_range = "'All Incidents'!${0}$2:${0}${1}".format(
        column_letter(names.index("Verdict") + 1), last
    )

    sheet.set(1, 1, "WAF Use Case Fidelity Report", S_TITLE)
    sheet.set(2, 1, "Period: {} to {}".format(start_day, end_day))
    sheet.set(3, 1, "Generated: {}".format(
        datetime.now().strftime("%Y-%m-%d %H:%M")))

    header_row = 5
    headers = ["Use Case", "Total Incidents", TRUE_POSITIVE,
               FALSE_POSITIVE, "Fidelity Rate"]
    for col, name in enumerate(headers, start=1):
        sheet.set(header_row, col, name, S_HEADER)

    report_use_cases = list(use_cases)
    if any(r["Use Case"] == "Unmapped" for r in rows):
        report_use_cases.append("Unmapped")

    first = header_row + 1
    for offset, name in enumerate(report_use_cases):
        r = first + offset
        sheet.set(r, 1, name)
        sheet.set(r, 2, Formula(
            "SUMPRODUCT(--({}=$A{}))".format(use_case_range, r)))
        sheet.set(r, 3, Formula(
            'SUMPRODUCT(({}=$A{})*({}="{}"))'.format(
                use_case_range, r, verdict_range, TRUE_POSITIVE)))
        sheet.set(r, 4, Formula("B{0}-C{0}".format(r)))
        sheet.set(r, 5, Formula('IF(B{0}=0,"N/A",C{0}/B{0})'.format(r)),
                  S_PERCENT)

    total = first + len(report_use_cases)
    sheet.set(total, 1, "Overall", S_BOLD)
    for col in (2, 3, 4):
        letter = column_letter(col)
        sheet.set(total, col, Formula("SUM({0}{1}:{0}{2})".format(
            letter, first, total - 1)), S_BOLD)
    sheet.set(total, 5, Formula('IF(B{0}=0,"N/A",C{0}/B{0})'.format(total)),
              S_BOLD_PERCENT)

    sheet.set(total + 2, 1, (
        "True Positive = analyst comment says the IOC was blocked. "
        "Fidelity Rate = True Positive / Total Incidents."
    ), S_NOTE)

    for col, width in enumerate((40, 16, 15, 15, 14), start=1):
        sheet.widths[col] = width
    return sheet


def save_report(rows, use_cases, start_day, end_day, path):
    write_xlsx(path, [
        build_incidents_sheet(rows),
        build_fidelity_sheet(rows, use_cases, start_day, end_day),
    ])


def print_summary(rows, use_cases):
    names = list(use_cases)
    if any(r["Use Case"] == "Unmapped" for r in rows):
        names.append("Unmapped")

    width = max(len("Use Case"), *(len(n) for n in names))
    print("{}  {:>5}  {:>5}  {:>5}  {:>8}".format(
        "Use Case".ljust(width), "Total", "TP", "FP", "Fidelity"))

    for name in names + ["Overall"]:
        matched = [r for r in rows if name == "Overall" or r["Use Case"] == name]
        tp = sum(1 for r in matched if r["Verdict"] == TRUE_POSITIVE)
        rate = "{:.2%}".format(tp / len(matched)) if matched else "N/A"
        print("{}  {:>5}  {:>5}  {:>5}  {:>8}".format(
            name.ljust(width), len(matched), tp, len(matched) - tp, rate))


# ============================================================
# MAIN
# ============================================================

def parse_day(text):
    try:
        return datetime.strptime(text, "%Y-%m-%d").date()
    except ValueError:
        raise argparse.ArgumentTypeError(
            "'{}' is not a date in YYYY-MM-DD format".format(text)
        )


def parse_args():
    parser = argparse.ArgumentParser(
        description="WAF use case fidelity report from BMC Remedy incidents."
    )
    parser.add_argument(
        "--from", dest="start", type=parse_day,
        help="First submit date, YYYY-MM-DD (default: {} days ago)".format(
            DEFAULT_LOOKBACK_DAYS),
    )
    parser.add_argument(
        "--to", dest="end", type=parse_day,
        help="Last submit date, YYYY-MM-DD, inclusive (default: today)",
    )
    parser.add_argument(
        "-o", "--output",
        help="Excel file to write (default: "
             "WAF_Fidelity_Report_<from>_to_<to>.xlsx)",
    )
    return parser.parse_args()


def main():
    args = parse_args()

    end_day = args.end or date.today()
    start_day = args.start or end_day - timedelta(days=DEFAULT_LOOKBACK_DAYS)
    if start_day > end_day:
        print("ERROR: --from is after --to", file=sys.stderr)
        return 2

    use_cases = [name.strip() for name in USE_CASES if name.strip()]
    if not use_cases:
        print("ERROR: add your WAF use case names to USE_CASES",
              file=sys.stderr)
        return 2

    output = args.output or "WAF_Fidelity_Report_{}_to_{}.xlsx".format(
        start_day, end_day)

    missing = [
        name for name, value in (
            ("REMEDY_URL", remedy.REMEDY_URL),
            ("REMEDY_USERNAME", remedy.REMEDY_USERNAME),
        ) if not value
    ]
    if missing:
        print("Missing environment variable(s): " + ", ".join(missing),
              file=sys.stderr)
        return 2

    password = remedy.REMEDY_PASSWORD or getpass.getpass(
        "Remedy password for {}: ".format(remedy.REMEDY_USERNAME)
    )

    print("Searching {} WAF use case(s), {} to {} ...".format(
        len(use_cases), start_day, end_day))

    try:
        with remedy.RemedyClient(
            remedy.REMEDY_URL, remedy.REMEDY_USERNAME, password,
            remedy.VERIFY_TLS, remedy.CA_BUNDLE, remedy.proxy_url_with_login(),
        ) as client:
            incidents = fetch_incidents(client, use_cases, start_day, end_day)
            print("Found {} incident(s). Reading comments ...".format(
                len(incidents)))
            worklogs, unread = fetch_worklogs(
                client, [v.get("Incident Number") for v in incidents]
            )
    except remedy.RemedyError as exc:
        print("ERROR: {}".format(exc), file=sys.stderr)
        return 1

    rows = build_rows(incidents, worklogs, use_cases, unread)
    save_report(rows, use_cases, start_day, end_day, output)

    print()
    print_summary(rows, use_cases)
    print("\nReport saved to {}".format(output))
    if unread:
        print("WARNING: work logs of {} incident(s) could not be read "
              "(timed out): {}. Their verdict uses the Resolution field "
              "only - see the Evidence column. Try a larger "
              "REMEDY_TIMEOUT.".format(len(unread), ", ".join(sorted(unread))),
              file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
