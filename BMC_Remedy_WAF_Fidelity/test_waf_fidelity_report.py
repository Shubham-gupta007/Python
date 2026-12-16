"""Tests for waf_fidelity_report.py (standard library only)  -  run with:  python -m unittest -v"""

import json
import os
import re
import tempfile
import threading
import time
import unittest
import urllib.request
import xml.etree.ElementTree as ET
import zipfile
from collections import Counter
from datetime import date, datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlparse

import waf_fidelity_report as w

NS = {"m": "http://schemas.openxmlformats.org/spreadsheetml/2006/main"}


def read_xlsx(path):
    """Return ({sheet name: {cell ref: (kind, value)}}, sheet names); kind is 'f', 's' or 'n'."""
    with zipfile.ZipFile(path) as z:
        names = [s.get("name") for s in ET.fromstring(z.read("xl/workbook.xml")).find("m:sheets", NS)]
        ET.fromstring(z.read("xl/styles.xml"))                       # must be well-formed
        sheets = {}
        for i, name in enumerate(names, 1):
            cells = {}
            for c in ET.fromstring(z.read(f"xl/worksheets/sheet{i}.xml")).iter(f"{{{NS['m']}}}c"):
                f, t, v = c.find("m:f", NS), c.find("m:is/m:t", NS), c.find("m:v", NS)
                if f is not None:
                    cells[c.get("r")] = ("f", f.text)
                elif t is not None:
                    cells[c.get("r")] = ("s", t.text)
                elif v is not None:
                    cells[c.get("r")] = ("n", v.text)
            sheets[name] = cells
    return sheets, names


class BlockIocMentionTests(unittest.TestCase):
    def setUp(self):
        self.analyzer = w.ActionAnalyzer()

    def counted(self, text, category=w.BLOCK_IOC_LABEL):
        return sum(1 for h in self.analyzer.analyze(text) if h.category == category and not h.excluded)

    def excluded(self, text, category=w.BLOCK_IOC_LABEL):
        return [h.excluded for h in self.analyzer.analyze(text) if h.category == category and h.excluded]

    def test_block_phrases_are_counted(self):
        for text in [
            "Please block the below IOCs on perimeter firewall: 203.0.113.5",
            "IOCs have been blocked on firewall and WAF.",
            "Blocked the malicious IP 203.0.113.5 on WAF custom deny rule.",
            "IOC 203.0.113.5 has been blocklisted on firewall.",
            "Added evil.example to the DNS block list.",
            "Blocked 3 IOCs.",
            "Please block the following: 192.0.2.1",
            "IP 192.0.2.1 blocked on firewall",
            "IOC blocking done",
            "Block request raised for the IOCs",
            "Blacklisted the domain evil.example",
        ]:
            with self.subTest(text=text):
                self.assertEqual(self.counted(text), 1)

    def test_each_mention_is_counted(self):
        text = "Please block the IOCs.\nIOCs have been blocked on WAF.\nAlso blocked the IP 192.0.2.9 on firewall."
        self.assertEqual(self.counted(text), 3)

    def test_negated_mentions_are_excluded(self):
        for text in [
            "IOC not blocked as this is a known partner.",
            "No need to block the IP, it is a shared CDN address.",
            "IOC Blocking: Not Required - rate limiting in place.",
            "IOC has not been blocked yet",
            "We decided not to block the IOC",
        ]:
            with self.subTest(text=text):
                self.assertEqual(self.counted(text), 0)
                self.assertEqual(self.excluded(text), ["negated"])

    def test_waf_auto_block_is_not_an_ioc_block(self):
        for text in ["WAF has already blocked the attacker IP 192.0.2.1",
                     "The source IP was blocked by the WAF"]:
            with self.subTest(text=text):
                self.assertEqual(self.counted(text), 0)
                self.assertEqual(self.excluded(text), ["WAF auto-block"])
                self.assertEqual(self.counted(text, "WAF Auto-Blocked"), 1)

    def test_unrelated_text_is_not_counted(self):
        for text in ["Unblocked the IP after confirmation",
                     "Source IP 192.0.2.1 tried SQLi and requests were blocked",
                     "IP address list reviewed, nothing found"]:
            with self.subTest(text=text):
                self.assertEqual(self.counted(text), 0)

    def test_negation_in_previous_clause_does_not_leak(self):
        self.assertEqual(self.counted("Not a false positive, blocked the IOC"), 1)
        self.assertEqual(self.counted("Blocked the IOCs - no further action required"), 1)

    def test_other_actions(self):
        self.assertEqual(self.counted("Marked as false positive.", "False Positive"), 1)
        self.assertEqual(self.counted("Exception added for partner IP range.", "Whitelisted / Exception"), 1)
        self.assertEqual(self.counted("WAF rule 942100 has been tuned.", "WAF Rule/Policy Tuning"), 1)
        self.assertEqual(self.counted("Escalated to L2.", "Escalated"), 1)
        self.assertEqual(self.counted("Escalation: No", "Escalated"), 0)

    def test_long_ip_list_is_fast(self):
        text = ("IP address list: " + "10.0.0.1, " * 50 + "checked. ") * 300
        start = time.time()
        self.analyzer.analyze(text)
        self.assertLess(time.time() - start, 2.0)

    def test_primary_action_priority(self):
        a = self.analyzer
        self.assertEqual(a.primary_action(Counter({"False Positive": 3, w.BLOCK_IOC_LABEL: 1})), w.BLOCK_IOC_LABEL)
        self.assertEqual(a.primary_action(Counter({"Escalated": 2, "False Positive": 1})), "False Positive")
        self.assertEqual(a.primary_action(Counter()), w.NO_ACTION_LABEL)


class HelperTests(unittest.TestCase):
    def test_summary_copied_from_notes_is_not_double_counted(self):
        notes = "Please block the below IOCs on perimeter firewall: 203.0.113.5"
        self.assertEqual(w.comment_text(notes[:40], notes), notes)
        self.assertEqual(w.comment_text("Update", notes), "Update\n" + notes)

    def test_qualification(self):
        q = w.build_qualification(["WAF"], date(2026, 1, 1), date(2026, 1, 31), timezone.utc)
        self.assertIn("'Description' LIKE \"%WAF%\"", q)
        self.assertIn("'Description' LIKE \"%waf%\"", q)
        self.assertIn("'Submit Date' >= 1767225600", q)      # 2026-01-01 00:00 UTC
        self.assertIn("'Submit Date' < 1769904000", q)       # 2026-02-01 00:00 UTC (end date inclusive)

    def test_ar_string_escapes_quotes(self):
        self.assertEqual(w.ar_string('say "hi"'), '"say ""hi"""')

    def test_remedy_dates(self):
        self.assertEqual(str(w.to_local_dt("2026-03-01T10:00:00.000+0000", timezone.utc)), "2026-03-01 10:00:00")
        self.assertIsNone(w.to_local_dt("not a date", timezone.utc))

    def test_timezones(self):
        self.assertEqual(w.get_tz("+05:30").utcoffset(None), timedelta(hours=5, minutes=30))
        self.assertEqual(w.get_tz("UTC-4").utcoffset(None), timedelta(hours=-4))
        self.assertEqual(w.get_tz("UTC"), timezone.utc)

    def test_excel_helpers(self):
        self.assertEqual([w.col_letter(n) for n in (1, 26, 27, 52, 703)], ["A", "Z", "AA", "AZ", "AAA"])
        self.assertEqual(w.excel_serial(datetime(2024, 1, 1)), 45292)
        self.assertEqual(w.excel_serial(datetime(2024, 1, 1, 12)), 45292.5)
        self.assertEqual(w._xml('a<b & "c"\x01'), "a&lt;b &amp; &quot;c&quot;")


class WorkbookTests(unittest.TestCase):
    def test_demo_workbook(self):
        raw = w.build_demo_raw()
        raw["worklogs"][0].update({"Description": "", "Detailed Description": "=HYPERLINK(\"http://x\") must stay text"})
        analyzer = w.ActionAnalyzer()
        records = w.build_records(raw, analyzer, timezone.utc, w.WAF_KEYWORDS)
        meta = {"source": "test", "period": "all", "keywords": w.WAF_KEYWORDS, "generated": "now", "timezone": "UTC"}
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "out.xlsx")
            w.write_workbook(records, analyzer, path, meta)
            sheets, names = read_xlsx(path)

        self.assertEqual(names, [w.SHEET_INCIDENTS, w.SHEET_FIDELITY, w.SHEET_COMMENTS])
        incidents = sheets[w.SHEET_INCIDENTS]
        self.assertEqual(sum(1 for ref in incidents if re.fullmatch(r"A\d+", ref)), len(records) + 1)
        fid = sheets[w.SHEET_FIDELITY]
        self.assertEqual(fid["B6"][0], "f")
        self.assertTrue(fid["B6"][1].startswith("COUNTA('WAF Incidents'!"))
        self.assertTrue(fid["B11"][1].startswith("IFERROR(SUMIF("))
        comments = sheets[w.SHEET_COMMENTS]
        self.assertNotIn("f", {kind for kind, _ in comments.values()})          # no formula injection
        self.assertIn(("s", "=HYPERLINK(\"http://x\") must stay text"), comments.values())


class _MockRemedy(BaseHTTPRequestHandler):
    """Tiny stand-in for the AR System REST API."""
    incidents, worklogs, gets = [], [], []
    expire_on_get = 2

    def log_message(self, *args):
        pass

    def _reply(self, code, body, ctype="application/json"):
        data = (body if isinstance(body, str) else json.dumps(body)).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        body = parse_qs(self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode())
        if self.path == "/api/jwt/login":
            if body.get("password") != ["secret"]:
                return self._reply(401, [{"messageNumber": 623, "messageText": "Authentication failed"}])
            return self._reply(200, "token-%d" % len(_MockRemedy.gets), "text/plain")
        self._reply(204, "")

    def do_GET(self):
        _MockRemedy.gets.append(self.path)
        if len(_MockRemedy.gets) == _MockRemedy.expire_on_get:           # simulate an expired session
            return self._reply(401, [{"messageNumber": 623, "messageText": "Authentication failed"}])
        url = urlparse(self.path)
        qs = parse_qs(url.query)
        form = unquote(url.path.split("/entry/")[1])
        limit, offset = int(qs["limit"][0]), int(qs["offset"][0])
        if form == w.INCIDENT_FORM:
            rows = _MockRemedy.incidents
        else:
            wanted = set(re.findall(r'"(INC\d+)"', qs["q"][0]))
            rows = [r for r in _MockRemedy.worklogs if r["Incident Number"] in wanted]
        links = {"next": [{"href": "more"}]} if offset + limit < len(rows) else {}
        self._reply(200, {"entries": [{"values": r} for r in rows[offset:offset + limit]], "_links": links})


class RemedyClientTests(unittest.TestCase):
    def setUp(self):
        raw = w.build_demo_raw(n=12)
        _MockRemedy.incidents, _MockRemedy.worklogs, _MockRemedy.gets = raw["incidents"], raw["worklogs"], []
        self.server = HTTPServer(("127.0.0.1", 0), _MockRemedy)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = "http://127.0.0.1:%d" % self.server.server_address[1]

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()

    def client(self, password="secret"):
        c = w.RemedyClient(self.url, "tester", password)
        c._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))   # ignore any proxy env vars
        return c

    def test_fetch_with_paging_and_relogin(self):
        old = w.PAGE_SIZE, w.WORKLOG_BATCH_SIZE
        w.PAGE_SIZE, w.WORKLOG_BATCH_SIZE = 5, 4
        try:
            with self.client() as c:
                raw = w.fetch_from_remedy(c, "'Description' LIKE \"%WAF%\"")
        finally:
            w.PAGE_SIZE, w.WORKLOG_BATCH_SIZE = old
        self.assertEqual(len(raw["incidents"]), 12)
        self.assertEqual(len(raw["worklogs"]), len(_MockRemedy.worklogs))
        self.assertTrue(any("offset=10" in p for p in _MockRemedy.gets))          # paged through results

    def test_bad_password(self):
        with self.assertRaises(w.RemedyError) as ctx:
            self.client(password="wrong").login()
        self.assertIn("Authentication failed", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
