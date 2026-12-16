"""Tests for waf_fidelity_report.py  -  run with:  python -m unittest -v"""

import os
import tempfile
import time
import unittest
from collections import Counter
from datetime import date, timezone

from openpyxl import load_workbook

import waf_fidelity_report as w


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


class WorkbookTests(unittest.TestCase):
    def test_demo_workbook(self):
        raw = w.build_demo_raw()
        raw["worklogs"][0]["Detailed Description"] = "=HYPERLINK(\"http://x\") should stay text"
        analyzer = w.ActionAnalyzer()
        records = w.build_records(raw, analyzer, timezone.utc, w.WAF_KEYWORDS)
        meta = {"source": "test", "period": "all", "keywords": w.WAF_KEYWORDS, "generated": "now", "timezone": "UTC"}
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "out.xlsx")
            w.write_workbook(records, analyzer, path, meta)
            wb = load_workbook(path)
            self.assertEqual(wb.sheetnames, [w.SHEET_INCIDENTS, w.SHEET_FIDELITY, w.SHEET_COMMENTS])
            self.assertEqual(wb[w.SHEET_INCIDENTS].max_row, len(records) + 1)
            fid = wb[w.SHEET_FIDELITY]
            self.assertTrue(str(fid["B6"].value).startswith("=COUNTA("))
            self.assertTrue(str(fid["B11"].value).startswith("=IFERROR(SUMIF("))
            for row in wb[w.SHEET_COMMENTS].iter_rows(min_row=2):
                for cell in row:
                    self.assertNotEqual(cell.data_type, "f")


if __name__ == "__main__":
    unittest.main()
