#!/usr/bin/env python3
"""
Splunk SOAR Custom Function: Check IP(s) against VirusTotal, split
into a UAE list and a block-ready list

Takes a batch of IPs (same input handling as
step3b1_block_fortigate_dr_ip.py: accepts a single IP string or a
list, unwraps SOAR's single-item-list wrapping, and parses a
stringified-Python-list or comma/newline-joined string back into real
items) and looks each one up via VirusTotal's IP address report:

    GET https://www.virustotal.com/api/v3/ip_addresses/{ip}

- An IP that geolocates to the UAE ("AE") goes to uae_ip_list -
  these are never blocked, per policy (same rule as GEOIP_METHOD=
  "virustotal" in ioc_blocker.py).
- Everything else - including an IP VirusTotal couldn't resolve a
  country for - goes to blocking_ip_list, ready to feed straight into
  block_fortigate_dc_ip/block_fortigate_dr_ip's "value" input (which
  already accepts a whole list in one call). A lookup failure is
  still recorded in lookup_errors_json so it's never silent, but
  fails OPEN (still blocked) rather than closed, matching this
  project's default GEOIP_LOOKUP_FAILURE_ACTION="block" behavior.

Duplicate IPs in the input are looked up only once (VirusTotal's
free tier is rate-limited to 4 requests/minute - unlike the FortiGate
block functions, where a duplicate address-object POST is cheap and
idempotent, a duplicate VT call here just burns quota for no reason).

No external libraries - urllib/ssl/json/ast are all standard library.

How to use in SOAR:

    1. Playbook editor -> Custom Function -> New Custom Function,
       name it "check_ip_virustotal_uae".
    2. Input parameters: value (string - accepts a list too, same as
       block_fortigate_dc_ip/block_fortigate_dr_ip)
    3. Output parameters: uae_ip_list, blocking_ip_list,
       lookup_errors_json (all string - JSON arrays), uae_count,
       blocking_count, error_count, total_count (all numeric), detail
       (string)
    4. Paste everything from "import ast" below into the editor.
    5. Downstream: a Format/code block does json.loads(blocking_ip_list)
       to get a real Python list, then wires it straight into
       block_fortigate_dc_ip's/block_fortigate_dr_ip's "value" input.
       Keep uae_ip_list around for visibility/reporting only - nothing
       in this pipeline blocks a UAE IP.

Credentials: reads VT_API_KEY / VT_REQUEST_DELAY_SECONDS / VT_VERIFY_TLS
from environment variables - same names as ioc_blocker.py's
GEOIP_METHOD="virustotal" settings. VT_REQUEST_DELAY_SECONDS (default
0) is a sleep before every VirusTotal call - set e.g. 15 on the free
4-requests/minute tier if you're checking many IPs in one run.

VT_TIMEOUT_SECONDS (default 30) is the per-request socket timeout.

Bulk-timeout circuit breaker: if VT_CONSECUTIVE_FAILURE_LIMIT (default
3) network-level lookups in a row fail (connection error/timeout -
NOT a successful HTTP response like 429 or a 200 with no country,
which prove the network path itself works), every remaining IP in
this batch is fail-opened straight into blocking_ip_list/
lookup_errors_json WITHOUT another VirusTotal call. This exists
because a real-world failure mode is every single lookup hanging for
the full VT_TIMEOUT_SECONDS with zero successes - the signature of
outbound HTTPS to www.virustotal.com being silently dropped by a
firewall/proxy on the SOAR host's network path, not VirusTotal being
slow. Without the breaker, a batch of 40 IPs in that state burns
40 * VT_TIMEOUT_SECONDS serially (here it was already ~30s per IP
across four consecutive timeouts) and can exceed the playbook's own
run timeout. If you see this breaker trip, VirusTotal connectivity
needs fixing on the SOAR host (proxy config, firewall egress rule) -
it is not a bug in this function's logic.
"""


def check_ip_virustotal_uae(value=None, **kwargs):
    """
    Args:
        value (CEF type: ip) -- one IPv4 address, or a list of them

    Returns a JSON-serializable object that implements the configured data paths:
        uae_ip_list (CEF type: string) -- JSON array of IPs that geolocate to UAE - do NOT block these
        blocking_ip_list (CEF type: string) -- JSON array of IPs safe to block
        lookup_errors_json (CEF type: string) -- JSON array of {value, error} for IPs
            VirusTotal couldn't resolve a country for (still included in blocking_ip_list)
        uae_count / blocking_count / error_count / total_count (CEF type: numeric)
        detail (CEF type: string) -- one-line summary
    """
    ########################## Custom Code Goes Below This Line ##########################
    import ast
    import json
    import os
    import re
    import ssl
    import time
    import urllib.error
    import urllib.parse
    import urllib.request

    import phantom.rules as phantom

    TAG = "[VT-UAE]"

    phantom.debug_print(f"{TAG} called with raw value={value!r}")

    VT_API_KEY = os.environ.get("VT_API_KEY", "")
    VT_REQUEST_DELAY_SECONDS = float(os.environ.get("VT_REQUEST_DELAY_SECONDS", "0") or 0)
    VT_VERIFY_TLS = os.environ.get("VT_VERIFY_TLS", "true").lower() == "true"
    VT_TIMEOUT_SECONDS = float(os.environ.get("VT_TIMEOUT_SECONDS", "30") or 30)
    VT_CONSECUTIVE_FAILURE_LIMIT = int(os.environ.get("VT_CONSECUTIVE_FAILURE_LIMIT", "3") or 3)
    VT_API_URL = "https://www.virustotal.com/api/v3/ip_addresses/"
    UAE_COUNTRY_CODES = {"AE"}

    outputs = {
        "uae_ip_list": "[]",
        "blocking_ip_list": "[]",
        "lookup_errors_json": "[]",
        "uae_count": 0,
        "blocking_count": 0,
        "error_count": 0,
        "total_count": 0,
        "detail": "",
    }

    def _item_scalar(v):
        # SOAR sometimes wraps each item of a multi-item list in its
        # own one-item list (e.g. value=[['1.2.3.4'], ['5.6.7.8']]).
        # Unwrap any level of that nesting down to a plain scalar.
        while isinstance(v, list):
            v = v[0] if v else None
        return v

    def _to_list(v):
        if v is None:
            return []
        if isinstance(v, list):
            return v
        return [v]

    def _split_multi(v):
        # A single SOAR data path sometimes resolves to one string
        # instead of a true list. Two shapes show up in practice:
        #   1. a stringified Python list, e.g.
        #      "['1.2.3.4', '5.6.7.8']" (a static/"Format" field
        #      stringified an actual list) - ast.literal_eval parses
        #      that back into real items.
        #   2. a plain comma/newline-joined string, e.g.
        #      "1.2.3.4, 5.6.7.8".
        # Either way, split it apart so each IP still gets checked
        # individually.
        if not isinstance(v, str):
            return [v]

        stripped = v.strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            try:
                parsed = ast.literal_eval(stripped)
                if isinstance(parsed, (list, tuple)):
                    return [str(p).strip() for p in parsed if str(p).strip()]
            except (ValueError, SyntaxError):
                pass

        if "," in v or "\n" in v:
            parts = [p.strip().strip("[]'\" ") for p in v.replace("\n", ",").split(",")]
            return [p for p in parts if p]

        if re.search(r"\s", v):
            return [token for token in v.split() if token]

        return [v]

    values = []
    for raw in _to_list(value):
        for item in _split_multi(_item_scalar(raw)):
            if item and item not in values:
                values.append(item)

    phantom.debug_print(f"{TAG} parsed {len(values)} unique IP(s) from input: {values}")

    if not values:
        phantom.debug_print(f"{TAG} no values parsed - returning early")
        outputs["detail"] = f"{TAG} No 'value' (IP address) provided."
        assert json.dumps(outputs)
        return outputs

    if not VT_API_KEY:
        phantom.debug_print(f"{TAG} VT_API_KEY is not set - returning early")
        outputs["detail"] = f"{TAG} Not configured: VT_API_KEY is empty."
        assert json.dumps(outputs)
        return outputs

    def vt_lookup_country(ip_value):
        if VT_REQUEST_DELAY_SECONDS > 0:
            phantom.debug_print(f"{TAG} sleeping {VT_REQUEST_DELAY_SECONDS}s before querying {ip_value}")
            time.sleep(VT_REQUEST_DELAY_SECONDS)

        url = VT_API_URL + urllib.parse.quote(ip_value, safe="")
        phantom.debug_print(f"{TAG} GET {url}")
        request = urllib.request.Request(url, headers={"x-apikey": VT_API_KEY}, method="GET")

        context = ssl.create_default_context()
        if not VT_VERIFY_TLS:
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE

        try:
            with urllib.request.urlopen(request, timeout=VT_TIMEOUT_SECONDS, context=context) as response:
                status_code = response.status
                body_text = response.read().decode("utf-8", errors="replace")
        except urllib.error.HTTPError as error:
            status_code = error.code
            body_text = error.read().decode("utf-8", errors="replace")
        except urllib.error.URLError as error:
            # Connection-level failure (timeout, DNS, refused, dropped
            # by a firewall) - the network path itself didn't work,
            # as opposed to VirusTotal responding with something
            # unhelpful. Flagged network_error=True so the circuit
            # breaker above can tell "VT said no" apart from "we never
            # got an answer at all".
            phantom.debug_print(f"{TAG} {ip_value}: URLError - {error.reason}")
            return None, f"VirusTotal lookup failed: {error.reason}", True

        phantom.debug_print(f"{TAG} {ip_value}: HTTP {status_code}")

        if status_code == 429:
            return None, "VirusTotal rate limit hit (HTTP 429) - see VT_REQUEST_DELAY_SECONDS", False

        if status_code != 200:
            return None, f"VirusTotal returned HTTP {status_code}", False

        try:
            data = json.loads(body_text)
        except ValueError:
            return None, "VirusTotal returned a non-JSON response", False

        country = ((data.get("data") or {}).get("attributes") or {}).get("country")

        if not country:
            return None, "VirusTotal response did not include a country", False

        return country.upper(), None, False

    uae_list = []
    blocking_list = []
    lookup_errors = []

    consecutive_network_failures = 0
    breaker_tripped = False

    for ip_value in values:
        if breaker_tripped:
            # Already proven (by VT_CONSECUTIVE_FAILURE_LIMIT prior
            # IPs in a row) that VirusTotal is unreachable from here -
            # skip the call entirely instead of burning another
            # VT_TIMEOUT_SECONDS finding that out again. Same fail-open
            # handling as a real lookup error: recorded, still blocked.
            error = (
                f"Skipped VirusTotal lookup - {VT_CONSECUTIVE_FAILURE_LIMIT} consecutive "
                "connection failures already seen in this batch (network/proxy issue to "
                "virustotal.com, not a per-IP problem). See VT_CONSECUTIVE_FAILURE_LIMIT."
            )
            phantom.debug_print(f"{TAG} {ip_value}: {error}")
            lookup_errors.append({"value": ip_value, "error": error})
            blocking_list.append(ip_value)
            continue

        try:
            country, error, is_network_error = vt_lookup_country(ip_value)
        except Exception as lookup_error:
            country, error, is_network_error = None, f"Exception ({type(lookup_error).__name__}): {lookup_error}", True
            phantom.debug_print(f"{TAG} {ip_value}: unhandled exception during lookup - {error}")

        phantom.debug_print(f"{TAG} {ip_value}: country={country!r} error={error!r}")

        if is_network_error:
            consecutive_network_failures += 1
            if consecutive_network_failures >= VT_CONSECUTIVE_FAILURE_LIMIT:
                breaker_tripped = True
                phantom.debug_print(
                    f"{TAG} {consecutive_network_failures} consecutive connection failures - "
                    "tripping circuit breaker, remaining IPs in this batch will be fail-opened "
                    "without another VirusTotal call"
                )
        else:
            consecutive_network_failures = 0

        if country in UAE_COUNTRY_CODES:
            phantom.debug_print(f"{TAG} {ip_value}: classified UAE - added to uae_ip_list")
            uae_list.append(ip_value)
            continue

        if error:
            lookup_errors.append({"value": ip_value, "error": error})

        # Fail open: an IP whose country couldn't be determined is
        # still treated as safe to block (matching this project's
        # default GEOIP_LOOKUP_FAILURE_ACTION="block") - the failure
        # is recorded in lookup_errors_json either way, so it's never
        # silent even though it doesn't hold up the block.
        phantom.debug_print(f"{TAG} {ip_value}: classified non-UAE - added to blocking_ip_list")
        blocking_list.append(ip_value)

    phantom.debug_print(
        f"{TAG} done - uae={len(uae_list)} blocking={len(blocking_list)} errors={len(lookup_errors)}"
    )

    outputs["uae_ip_list"] = json.dumps(uae_list)
    outputs["blocking_ip_list"] = json.dumps(blocking_list)
    outputs["lookup_errors_json"] = json.dumps(lookup_errors)
    outputs["uae_count"] = len(uae_list)
    outputs["blocking_count"] = len(blocking_list)
    outputs["error_count"] = len(lookup_errors)
    outputs["total_count"] = len(values)
    outputs["detail"] = (
        f"{TAG} {len(values)} IP(s) checked - {len(uae_list)} UAE (not blocked), "
        f"{len(blocking_list)} to block"
        + (f", {len(lookup_errors)} lookup error(s) (still included in blocking list)" if lookup_errors else "")
        + (
            f" - WARNING: {VT_CONSECUTIVE_FAILURE_LIMIT} consecutive VirusTotal connection "
            "failures tripped the circuit breaker; remaining IPs were fail-opened without a "
            "lookup. Check VirusTotal network egress/proxy from the SOAR host."
            if breaker_tripped
            else ""
        )
    )

    # Return a JSON-serializable object
    assert json.dumps(outputs)  # Will raise an exception if the :outputs: object is not JSON-serializable
    return outputs
