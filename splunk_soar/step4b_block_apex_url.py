#!/usr/bin/env python3
"""
Splunk SOAR Custom Function - Step 4b: Block URL(s) on Trend Micro
Apex Central

URL-only counterpart to step4a_block_apex_hash.py - same UDSO
blocking, same APEX_CENTRAL_URL/APEX_APPLICATION_ID/APEX_API_KEY
credentials, but with no "ioc_type" input to wire, since this
function only ever blocks URLs. Built specifically so
step_split_iocs_by_type.py's url_list output - a JSON array string,
or whatever shape SOAR hands it across (see "How to use in SOAR"
below) - can be wired straight into this function's "value" input
with nothing in between.

Accepts EITHER a single URL string OR a list of URLs in "value" - a
single value is just treated as a batch of one, same input handling
as step4a_block_apex_hash.py: unwraps SOAR's single-item-list
wrapping and parses a stringified-Python-list string (what
split_iocs_by_type's url_list looks like before it's json.loads()'d)
back into real items. Unlike the hash function, a comma/newline in a
plain string is NEVER split apart here - a URL's own query string can
legitimately contain a comma, so splitting on it would corrupt the
URL. Only an unambiguous whitespace-joined blob (several
space/tab/newline-separated URLs pasted into one field - a literal
whitespace character never appears inside one real URL) is split.

Each value is defanged/re-fixed and re-validated here (hxxp://,
[.], etc. fixed; must parse down to a real http(s):// URL with a
hostname) even though split_iocs_by_type already defangs and
validates its own output - defense in depth in case this is ever
wired to something else, or called with raw/unvalidated input
directly.

Every URL needs its own signed JWT (the checksum covers that exact
request body) and its own PUT call - Apex Central's UDSO API has no
bulk endpoint, so a batch here is still N independent calls, just
issued from one custom function invocation instead of N playbook
blocks.

No external libraries - base64/hashlib/hmac/time/json/ast/re build
the JWT and parse/validate input, and urllib/ssl make the HTTPS call,
all standard library.

How to use in SOAR:

    1. Playbook editor -> Custom Function -> New Custom Function,
       name it "block_apex_url".
    2. Input parameters: value (string - accepts a list too), note
       (string - accepts a list too)
    3. Output parameters: success (boolean), detail (string),
       results_json (string), success_count (numeric),
       failed_count (numeric)
    4. Paste everything from "import ast" below into the editor.
    5. Downstream of step_split_iocs_by_type.py: a Format/code block
       does json.loads(url_list) to get a real Python list, then
       wires that straight into this function's "value" input - no
       Loop block needed, the whole list is blocked in one call.

Credentials: reads APEX_CENTRAL_URL / APEX_APPLICATION_ID /
APEX_API_KEY from environment variables - same names as
step4_block_apex.py / step4a_block_apex_hash.py. In SOAR, prefer
pulling these from a configured Asset - see the commented block near
the bottom of the function.
"""


def block_apex_url(value=None, note=None, **kwargs):
    """
    Args:
        value (CEF type: url) -- one URL, or a list of them
        note (CEF type: string) -- one note applied to every URL, or
            a list of per-URL notes matching value's length

    Returns a JSON-serializable object that implements the configured data paths:
        success (CEF type: boolean) -- True only if every URL in this call succeeded
        detail (CEF type: string) -- one-line summary
        results_json (CEF type: string) -- JSON array of {value, success, detail}
        success_count (CEF type: numeric)
        failed_count (CEF type: numeric)
    """
    ########################## Custom Code Goes Below This Line ##########################
    import ast
    import base64
    import hashlib
    import hmac
    import json
    import os
    import re
    import ssl
    import time
    import urllib.error
    import urllib.request
    from urllib.parse import urlparse

    TAG = "[APEX-URL]"

    APEX_CENTRAL_URL = os.environ.get("APEX_CENTRAL_URL", "")
    APEX_APPLICATION_ID = os.environ.get("APEX_APPLICATION_ID", "")
    APEX_API_KEY = os.environ.get("APEX_API_KEY", "")
    APEX_VERIFY_TLS = os.environ.get("APEX_VERIFY_TLS", "false").lower() == "true"

    # ---- SOAR-asset version of the credentials ----
    # asset_config = phantom.get_asset_config("apex_central")
    # APEX_CENTRAL_URL = asset_config["url"]
    # APEX_APPLICATION_ID = asset_config["application_id"]
    # APEX_API_KEY = asset_config["api_key"]

    APEX_API_PATH = "/WebApp/api/SuspiciousObjects/UserDefinedSO/"
    APEX_CONTENT_TYPE = "url"
    SCAN_ACTION = "block"

    outputs = {
        "success": False,
        "detail": "",
        "results_json": "[]",
        "success_count": 0,
        "failed_count": 0,
    }

    def _item_scalar(v):
        # SOAR sometimes wraps each item of a multi-item list in its
        # own one-item list. Unwrap any level of that nesting down to
        # a plain scalar.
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
        #      "['http://a.example', 'http://b.example']" (exactly
        #      what split_iocs_by_type's url_list looks like before
        #      json.loads()) - ast.literal_eval parses that back into
        #      real items.
        #   2. a plain whitespace-joined blob, e.g.
        #      "http://a.example http://b.example" - a literal
        #      whitespace character never appears inside one real
        #      URL, so splitting on it is safe.
        # Deliberately NOT splitting on comma/newline-as-comma here -
        # unlike a hash, a URL's own query string can legitimately
        # contain a comma, and splitting on it would corrupt the URL.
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

        if any(ch.isspace() for ch in v):
            return [token for token in v.split() if token]

        return [v]

    def defang_fix(raw):
        value = raw.strip().strip("\"'<>").strip()
        value = re.sub(r"hxxps://", "https://", value, flags=re.IGNORECASE)
        value = re.sub(r"hxxp://", "http://", value, flags=re.IGNORECASE)
        for pattern in ("[.]", "(.)", "{.}", "[dot]", "(dot)"):
            value = re.sub(re.escape(pattern), ".", value, flags=re.IGNORECASE)
        for pattern in ("[:]", "(:)"):
            value = value.replace(pattern, ":")
        return value.strip()

    def fix_url(raw):
        value = defang_fix(raw)
        if not re.match(r"^https?://", value, flags=re.IGNORECASE):
            value = "http://" + value
        return value

    def validate_url(value):
        if not (value.startswith("http://") or value.startswith("https://")):
            raise ValueError(f"'{value}' must start with http:// or https://")
        if len(value) > 2047:
            raise ValueError(f"'{value}' exceeds 2047 characters.")
        if not urlparse(value).netloc:
            raise ValueError(f"'{value}' does not contain a valid hostname.")
        return value

    raw_values = []
    for raw in _to_list(value):
        for item in _split_multi(_item_scalar(raw)):
            if item:
                raw_values.append(item)

    notes = [_item_scalar(n) for n in _to_list(note)]

    def note_for(index):
        if not notes:
            return ""
        if len(notes) == len(raw_values):
            return notes[index] or ""
        return notes[0] or ""

    if not APEX_CENTRAL_URL or not APEX_APPLICATION_ID or not APEX_API_KEY:
        outputs["detail"] = (
            f"{TAG} Not configured: APEX_CENTRAL_URL / APEX_APPLICATION_ID / "
            "APEX_API_KEY must all be set."
        )
        assert json.dumps(outputs)
        return outputs

    if not raw_values:
        outputs["detail"] = f"{TAG} No 'value' (URL) provided."
        assert json.dumps(outputs)
        return outputs

    def compact_json(data):
        return json.dumps(data, separators=(",", ":"), ensure_ascii=False)

    def base64url_encode(data):
        return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")

    def apex_create_checksum(http_method, raw_url, canonical_headers, request_body):
        checksum_input = (
            http_method.upper() + "|" + raw_url.lower() + "|" + canonical_headers + "|" + request_body
        )
        digest = hashlib.sha256(checksum_input.encode("utf-8")).digest()
        return base64.b64encode(digest).decode("ascii")

    def apex_create_jwt(http_method, raw_url, request_body):
        header = {"alg": "HS256", "typ": "JWT"}
        canonical_headers = ""

        checksum = apex_create_checksum(http_method, raw_url, canonical_headers, request_body)

        payload = {
            "appid": APEX_APPLICATION_ID,
            "iat": time.time(),
            "version": "V1",
            "checksum": checksum,
        }

        encoded_header = base64url_encode(compact_json(header).encode("utf-8"))
        encoded_payload = base64url_encode(compact_json(payload).encode("utf-8"))
        signing_input = encoded_header + "." + encoded_payload

        signature = hmac.new(
            APEX_API_KEY.encode("utf-8"), signing_input.encode("ascii"), hashlib.sha256
        ).digest()

        return signing_input + "." + base64url_encode(signature)

    def build_apex_payload(url_value, item_note):
        return {
            "param": {
                "type": APEX_CONTENT_TYPE,
                "content": url_value,
                "notes": item_note,
                "scan_action": SCAN_ACTION,
            }
        }

    def http_put(url, headers, body_text, verify_tls, timeout=30):
        request = urllib.request.Request(url, data=body_text.encode("utf-8"), headers=headers, method="PUT")

        context = None
        if url.startswith("https://"):
            context = ssl.create_default_context()
            if not verify_tls:
                context.check_hostname = False
                context.verify_mode = ssl.CERT_NONE

        try:
            with urllib.request.urlopen(request, timeout=timeout, context=context) as response:
                return response.status, response.read().decode("utf-8", errors="replace")
        except urllib.error.HTTPError as error:
            return error.code, error.read().decode("utf-8", errors="replace")
        except urllib.error.URLError as error:
            return 0, str(error.reason)

    def block_one(url_value, item_note):
        payload = build_apex_payload(url_value, item_note or "Blocked via SOAR playbook")
        request_body = compact_json(payload)

        token = apex_create_jwt("PUT", APEX_API_PATH, request_body)

        headers = {
            "Authorization": "Bearer " + token,
            "Content-Type": "application/json;charset=utf-8",
        }

        request_url = APEX_CENTRAL_URL + APEX_API_PATH

        status_code, response_text = http_put(request_url, headers, request_body, APEX_VERIFY_TLS)

        try:
            response_json = json.loads(response_text)
        except ValueError:
            return False, f"HTTP {status_code} - non-JSON response from Apex Central"

        meta = response_json.get("Meta", {})
        result = str(meta.get("Result", ""))
        error_code = meta.get("ErrorCode")
        error_message = meta.get("ErrorMsg")

        if status_code == 200 and result == "1":
            return True, f"HTTP {status_code} - added to Apex Central UDSO (block)"

        return False, f"HTTP {status_code} - ErrorCode={error_code} ErrorMsg={error_message}"

    item_results = []

    for index, raw_value in enumerate(raw_values):
        try:
            url_value = validate_url(fix_url(raw_value))
        except ValueError as error:
            item_results.append({
                "value": raw_value,
                "success": False,
                "detail": f"{TAG} {error}",
            })
            continue

        try:
            success, detail = block_one(url_value, note_for(index))
            item_results.append({"value": url_value, "success": success, "detail": f"{TAG} {detail}"})
        except Exception as item_error:
            item_results.append({
                "value": url_value,
                "success": False,
                "detail": f"{TAG} Exception ({type(item_error).__name__}): {item_error}",
            })

    success_count = sum(1 for r in item_results if r["success"])
    failed_count = len(item_results) - success_count

    outputs["results_json"] = json.dumps(item_results)
    outputs["success_count"] = success_count
    outputs["failed_count"] = failed_count
    outputs["success"] = failed_count == 0 and success_count > 0
    outputs["detail"] = (
        f"{TAG} {success_count}/{len(item_results)} URL value(s) blocked on Apex Central"
        + ("" if failed_count == 0 else f", {failed_count} failed (see results_json)")
    )

    # Return a JSON-serializable object
    assert json.dumps(outputs)  # Will raise an exception if the :outputs: object is not JSON-serializable
    return outputs
