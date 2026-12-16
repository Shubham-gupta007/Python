# BMC Remedy - WAF Incidents & IOC-Block Fidelity Rate

`waf_fidelity_report.py` pulls every **WAF-related incident** from BMC Remedy
(AR System REST API) together with **all its work-log comments**. It counts how
many times the comments mention **blocking an IOC** (and other analyst
actions), then writes an Excel workbook:

| Sheet | Contents |
|---|---|
| **WAF Incidents** | One row per incident: ticket fields, *Primary Action*, *IOC Blocked? (Y/N)*, mention counts per action, and **all comments** (timestamped, submitter, type) |
| **Fidelity Rate** | Live Excel formulas: total incidents, IOC-block incidents and mentions, **fidelity rate**, breakdown by action, monthly trend |
| **Comments Detail** | One row per comment, with the exact phrases that were counted, so you can check them |

## Setup

**Nothing to install.** The script uses only the Python standard library and works with Python 3.8 or newer
on Windows, macOS and Linux. It uses `urllib` for the REST calls and writes the `.xlsx` file itself with `zipfile`.

You need a Remedy account with read access to `HPD:Help Desk` and `HPD:WorkLog`,
and the AR REST API enabled. The REST API is usually served on the Jetty port, e.g. `https://remedy-host:8443`.

## Run

```bash
# Preview with built-in sample data (no Remedy needed)
python waf_fidelity_report.py --demo

# Live: the password is prompted for, or taken from REMEDY_PASSWORD
python waf_fidelity_report.py --url https://remedy.mycorp.com:8443 --user my.user \
    --from 2026-01-01 --to 2026-12-31 -o WAF_Fidelity_2026.xlsx

# Save the raw Remedy data, then re-run the analysis offline after tuning the phrases
python waf_fidelity_report.py --url ... --user ... --save-raw waf_raw.json
python waf_fidelity_report.py --from-raw waf_raw.json
```

Other options: `--keywords "WAF,Web Application Firewall,Imperva"`,
`--timezone +05:30` (or a zone name such as `Asia/Kolkata` where the OS has time-zone data),
`--ca-bundle corp-ca.pem`, `--insecure`, `-v`. The script uses the `HTTPS_PROXY` / `NO_PROXY`
environment variables if your network needs a proxy.
See `--help` for the full list.

## How the numbers are produced

1. **WAF incidents**: The script searches `Description`, `Detailed Decription`,
   the operational categories, `Product Categorization Tier 3` and `Product Name`
   with `LIKE "%WAF%"` / `"%Web Application Firewall%"`, plus the optional date range.
   It then drops hits where "WAF" is only part of a longer word (e.g. *wafer*).
2. **Comments**: The script reads every `HPD:WorkLog` entry of those incidents. The incident's
   `Resolution` text is also analysed as a comment (set `ANALYZE_INCIDENT_FIELDS`).
3. **Block IOC mentions**: Each phrase like *"block the IOCs"*, *"IOCs have been
   blocked"*, *"IP 192.0.2.1 blocked on firewall"*, *"added to block list"* or
   *"blacklisted the domain"* counts as one mention. These are **not** counted:
   - negated phrases: *"IOC not blocked"*, *"no need to block the IP"*, *"IOC blocking: not required"*
   - the WAF blocking on its own: *"blocked by WAF"*, *"WAF has blocked the IP"*. This is
     counted under *WAF Auto-Blocked* instead.

   Excluded mentions are still listed in the *Comments Detail* sheet.
4. **Other actions**: Confirmed Malicious, WAF Rule/Policy Tuning, Whitelisted /
   Exception, False Positive, WAF Auto-Blocked, No Action / Monitoring, Escalated.
5. **Primary action** of an incident is the first action, in `ACTION_PRIORITY`
   order, that has at least one mention. Block IOC comes first. An incident with no
   recognised phrase is *No Action Documented*.
6. **Fidelity rate** = incidents whose primary action is marked **Yes** in the
   *Counts toward fidelity?* column ÷ total WAF incidents. By default only
   *Block IOC* is Yes. Change any action to Yes or No in Excel and every rate,
   including the monthly trend, recalculates.

## Adapting to your environment

Everything is in the **CONFIGURATION** section at the top of the script:

- `INCIDENT_FORM` / `WORKLOG_FORM` / `INCIDENT_COLUMNS` / `WORKLOG_FIELDS`: form and
  field names. Note that BMC's real field name is `Detailed Decription` (misspelled) on `HPD:Help Desk`.
- `WAF_SEARCH_FIELDS`, `EXTRA_QUALIFICATION` (e.g. `'Assigned Group' = "SOC L1"`),
  or `CUSTOM_QUALIFICATION` to replace the keyword search completely.
- `BLOCK_IOC_PATTERNS` and `ACTION_CATEGORIES`: add the exact wording your analysts use.
  Then re-run with `--from-raw` to see the effect without querying Remedy again.
- `TRUE_POSITIVE_ACTIONS`: which actions default to "Yes" in the fidelity table.

## Troubleshooting

| Symptom | Fix |
|---|---|
| `Field ... does not exist` | Remove or rename that field in `INCIDENT_COLUMNS` / `WAF_SEARCH_FIELDS` / `WORKLOG_FIELDS` |
| Date filter error or no results with `--from/--to` | Set `DATE_QUAL_FORMAT` to your server's date format, e.g. `"%m/%d/%Y %H:%M:%S"` |
| Query is slow or times out | Use a date range, or remove `Detailed Decription` (a long-text field) from `WAF_SEARCH_FIELDS` |
| Fewer results than expected | Lower `PAGE_SIZE` to your server's *Max Entries Returned by GetList* |
| SSL certificate error | `--ca-bundle your-corp-ca.pem` (or `--insecure` as a last resort) |
| Time zone warning on Windows | Use an offset instead of a zone name, e.g. `--timezone +05:30` |

## Tests

```bash
python -m unittest -v
```
