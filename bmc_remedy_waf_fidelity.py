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
    Python 3
    requests
    openpyxl

Install:
    pip install requests openpyxl


Environment:

    export REMEDY_URL="https://remedy.example.com:8443"
    export REMEDY_USERNAME="api_user"
    export REMEDY_PASSWORD="********"      # prompted for if not set
    export REMEDY_VERIFY_TLS="true"        # "false" for self-signed certs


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
from datetime import date, datetime, timedelta

import requests
from openpyxl import Workbook
from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.utils import get_column_letter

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

# Incident numbers per work log query (OR'ed qualification).
WORKLOG_BATCH_SIZE = 25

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
    """Returns {incident_number: [worklog values, ...]} oldest first."""

    worklogs = {number: [] for number in incident_numbers}

    for start in range(0, len(incident_numbers), WORKLOG_BATCH_SIZE):
        batch = incident_numbers[start:start + WORKLOG_BATCH_SIZE]
        qualification = " OR ".join(
            "'Incident Number'={}".format(quote(n)) for n in batch
        )

        for values in client.query_entries(
            WORKLOG_FORM, qualification, WORKLOG_FIELDS
        ):
            number = values.get("Incident Number")
            if number in worklogs:
                worklogs[number].append(values)

    for entries in worklogs.values():
        entries.sort(key=lambda v: v.get("Submit Date") or "")

    return worklogs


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


def build_rows(incidents, worklogs, use_cases):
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

HEADER_FONT = Font(bold=True, color="FFFFFF")
HEADER_FILL = PatternFill("solid", fgColor="1F4E78")
TP_FILL = PatternFill("solid", fgColor="E2EFDA")
FP_FILL = PatternFill("solid", fgColor="FCE4D6")
WRAP_TOP = Alignment(wrap_text=True, vertical="top")


def excel_text(value):
    if value is None:
        return ""
    value = str(value)
    if len(value) > EXCEL_CELL_LIMIT:
        value = value[:EXCEL_CELL_LIMIT - 20] + "\n...[truncated]"
    return value


def style_header(sheet, row, count):
    for col in range(1, count + 1):
        cell = sheet.cell(row=row, column=col)
        cell.font = HEADER_FONT
        cell.fill = HEADER_FILL
        cell.alignment = Alignment(vertical="center", wrap_text=True)


def write_incidents_sheet(sheet, rows):
    sheet.title = "All Incidents"
    names = [name for name, _ in INCIDENT_COLUMNS]
    verdict_col = names.index("Verdict") + 1

    sheet.append(names)
    style_header(sheet, 1, len(names))

    for row in rows:
        sheet.append([excel_text(row[name]) for name in names])
        fill = TP_FILL if row["Verdict"] == TRUE_POSITIVE else FP_FILL
        sheet.cell(row=sheet.max_row, column=verdict_col).fill = fill

    for index, (_, width) in enumerate(INCIDENT_COLUMNS, start=1):
        sheet.column_dimensions[get_column_letter(index)].width = width
    for cells in sheet.iter_rows(min_row=2):
        for cell in cells:
            cell.alignment = WRAP_TOP

    sheet.freeze_panes = "B2"
    sheet.auto_filter.ref = sheet.dimensions


def write_fidelity_sheet(sheet, rows, use_cases, start_day, end_day):
    """
    Counts are formulas over the All Incidents sheet so that a
    verdict corrected by hand flows into the fidelity rate.
    """

    names = [name for name, _ in INCIDENT_COLUMNS]
    last = max(len(rows) + 1, 2)
    use_case_range = "'All Incidents'!${0}$2:${0}${1}".format(
        get_column_letter(names.index("Use Case") + 1), last
    )
    verdict_range = "'All Incidents'!${0}$2:${0}${1}".format(
        get_column_letter(names.index("Verdict") + 1), last
    )

    sheet["A1"] = "WAF Use Case Fidelity Report"
    sheet["A1"].font = Font(bold=True, size=14)
    sheet["A2"] = "Period: {} to {}".format(start_day, end_day)
    sheet["A3"] = "Generated: {}".format(
        datetime.now().strftime("%Y-%m-%d %H:%M")
    )

    header_row = 5
    headers = ["Use Case", "Total Incidents", TRUE_POSITIVE,
               FALSE_POSITIVE, "Fidelity Rate"]
    for col, name in enumerate(headers, start=1):
        sheet.cell(row=header_row, column=col, value=name)
    style_header(sheet, header_row, len(headers))

    report_use_cases = list(use_cases)
    if any(r["Use Case"] == "Unmapped" for r in rows):
        report_use_cases.append("Unmapped")

    first = header_row + 1
    for offset, name in enumerate(report_use_cases):
        r = first + offset
        sheet.cell(row=r, column=1, value=name)
        sheet.cell(row=r, column=2, value=(
            "=SUMPRODUCT(--({}=$A{}))".format(use_case_range, r)
        ))
        sheet.cell(row=r, column=3, value=(
            '=SUMPRODUCT(({}=$A{})*({}="{}"))'.format(
                use_case_range, r, verdict_range, TRUE_POSITIVE)
        ))
        sheet.cell(row=r, column=4, value="=B{0}-C{0}".format(r))
        sheet.cell(row=r, column=5, value='=IF(B{0}=0,"N/A",C{0}/B{0})'.format(r))

    total = first + len(report_use_cases)
    sheet.cell(row=total, column=1, value="Overall")
    for col in (2, 3, 4):
        letter = get_column_letter(col)
        sheet.cell(row=total, column=col, value="=SUM({0}{1}:{0}{2})".format(
            letter, first, total - 1))
    sheet.cell(row=total, column=5,
               value='=IF(B{0}=0,"N/A",C{0}/B{0})'.format(total))
    for col in range(1, 6):
        sheet.cell(row=total, column=col).font = Font(bold=True)

    for r in range(first, total + 1):
        sheet.cell(row=r, column=5).number_format = "0.00%"

    note = total + 2
    sheet.cell(row=note, column=1, value=(
        "True Positive = analyst comment says the IOC was blocked. "
        "Fidelity Rate = True Positive / Total Incidents."
    )).font = Font(italic=True, color="595959")

    for col, width in zip("ABCDE", (40, 16, 15, 15, 14)):
        sheet.column_dimensions[col].width = width


def save_report(rows, use_cases, start_day, end_day, path):
    workbook = Workbook()
    write_incidents_sheet(workbook.active, rows)
    write_fidelity_sheet(
        workbook.create_sheet("Fidelity"), rows, use_cases, start_day, end_day
    )
    workbook.save(path)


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

    if not remedy.VERIFY_TLS:
        requests.packages.urllib3.disable_warnings()

    print("Searching {} WAF use case(s), {} to {} ...".format(
        len(use_cases), start_day, end_day))

    try:
        with remedy.RemedyClient(
            remedy.REMEDY_URL, remedy.REMEDY_USERNAME, password,
            remedy.VERIFY_TLS,
        ) as client:
            incidents = fetch_incidents(client, use_cases, start_day, end_day)
            print("Found {} incident(s). Reading comments ...".format(
                len(incidents)))
            worklogs = fetch_worklogs(
                client, [v.get("Incident Number") for v in incidents]
            )
    except remedy.RemedyError as exc:
        print("ERROR: {}".format(exc), file=sys.stderr)
        return 1

    rows = build_rows(incidents, worklogs, use_cases)
    save_report(rows, use_cases, start_day, end_day, output)

    print()
    print_summary(rows, use_cases)
    print("\nReport saved to {}".format(output))
    return 0


if __name__ == "__main__":
    sys.exit(main())
