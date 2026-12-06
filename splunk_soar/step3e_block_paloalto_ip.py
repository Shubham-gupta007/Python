#!/usr/bin/env python3
"""
Splunk SOAR Custom Function - Step 3e: Block IP(s) on Palo Alto

Bulk-capable counterpart to Splunk's official "Palo Alto Networks
Firewall" SOAR connector's block_ip action
(splunk-soar-connectors/paloaltonetworksfirewall,
_block_ip/_add_address), which only ever blocks one IP per call.
Accepts EITHER a single IP string OR a list of IPs in "value" - a
single value is just treated as a batch of one, same input handling
as step3a1_block_fortigate_dc_ip.py/step3b1_block_fortigate_dr_ip.py.

Authenticates with PALOALTO_USERNAME/PALOALTO_PASSWORD, not a
pre-generated API key - exchanges them for a session key via PAN-OS's
type=keygen endpoint once per call (not once per IP) and reuses it
for every subsequent request this call makes.

Every IP still needs its own address object (PAN-OS has no bulk
address create), but the address-group membership update is one
single "set" call covering every IP that got an address object this
call, instead of one call per IP - PAN-OS's "set" action MERGES a
<static><member>...</member></static> fragment into whatever members
already exist under that xpath rather than replacing the whole list,
so every new member can be listed in that one fragment together. This
targets the group's own xpath (not its /static child) - the same
technique the official connector uses (ADDR_GRP_XPATH/ADDR_GRP_ELEM),
and the fix for the "set failed, may need to override template
object first" error that the old GET-then-replace-/static approach
could hit.

The commit (required for a staged change to take effect) happens once
per call, after every IP has been processed - never once per IP,
which would be far too slow for a bulk run. A commit failure does NOT
retroactively mark any IP's own result as failed (the address/group
changes are still correctly staged, just not yet live) - it's
reported in the top-level "detail" and folded into "success" instead.

No external libraries - urllib/ssl/xml.etree/ast/json are all
standard library.

How to use in SOAR:

    1. Playbook editor -> Custom Function -> New Custom Function,
       name it "block_paloalto_ip".
    2. Input parameters: value (string - accepts a list too),
       comment (string - accepts a list too)
    3. Output parameters: success (boolean), detail (string),
       results_json (string), success_count (numeric),
       failed_count (numeric)
    4. Paste everything from "import ast" below into the editor.

Credentials: reads PALOALTO_HOST / PALOALTO_USERNAME /
PALOALTO_PASSWORD / PALOALTO_VSYS / PALOALTO_IP_GROUP /
PALOALTO_VERIFY_TLS from environment variables - same names as
ioc_blocker.py's Palo Alto settings.
"""


def block_paloalto_ip(value=None, comment=None, **kwargs):
    """
    Args:
        value (CEF type: ip) -- one IPv4 address, or a list of them
        comment (CEF type: string) -- one comment applied to every IP,
            or a list of per-IP comments matching value's length

    Returns a JSON-serializable object that implements the configured data paths:
        success (CEF type: boolean) -- True only if every IP succeeded AND the final commit succeeded
        detail (CEF type: string) -- one-line summary, including commit status
        results_json (CEF type: string) -- JSON array of {value, success, detail} - reflects staging, not the commit
        success_count (CEF type: numeric)
        failed_count (CEF type: numeric)
    """
    ########################## Custom Code Goes Below This Line ##########################
    import ast
    import json
    import os
    import ssl
    import urllib.error
    import urllib.parse
    import urllib.request
    import xml.etree.ElementTree as ET
    from xml.sax.saxutils import escape as xml_escape

    TAG = "[PA-IP]"

    PALOALTO_HOST = os.environ.get("PALOALTO_HOST", "")
    PALOALTO_USERNAME = os.environ.get("PALOALTO_USERNAME", "")
    PALOALTO_PASSWORD = os.environ.get("PALOALTO_PASSWORD", "")
    PALOALTO_VSYS = os.environ.get("PALOALTO_VSYS", "vsys1")
    PALOALTO_IP_GROUP = os.environ.get("PALOALTO_IP_GROUP", "Blocked-IPs")
    PALOALTO_VERIFY_TLS = os.environ.get("PALOALTO_VERIFY_TLS", "false").lower() == "true"

    PALOALTO_API_PATH = "/api/"
    PALOALTO_BASE_XPATH = f"/config/devices/entry/vsys/entry[@name='{PALOALTO_VSYS}']"
    PALOALTO_ADDRESS_XPATH = PALOALTO_BASE_XPATH + "/address/entry[@name='{name}']"
    # Points at the address-group ENTRY itself, not its /static child -
    # see the module docstring for why that distinction matters.
    PALOALTO_GROUP_XPATH = PALOALTO_BASE_XPATH + "/address-group/entry[@name='{group}']"

    outputs = {
        "success": False,
        "detail": "",
        "results_json": "[]",
        "success_count": 0,
        "failed_count": 0,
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
        # Either way, split it apart so each IP still gets its own
        # address object instead of one failed lookup for the whole
        # joined/bracketed string.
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

        if any(ch.isspace() for ch in v):
            return [token for token in v.split() if token]

        return [v]

    values = []
    for raw in _to_list(value):
        for item in _split_multi(_item_scalar(raw)):
            if item:
                values.append(item)

    comments = [_item_scalar(c) for c in _to_list(comment)]

    def comment_for(index):
        if not comments:
            return ""
        if len(comments) == len(values):
            return comments[index] or ""
        return comments[0] or ""

    if not PALOALTO_HOST or not PALOALTO_USERNAME or not PALOALTO_PASSWORD:
        outputs["detail"] = (
            f"{TAG} Not configured: PALOALTO_HOST / PALOALTO_USERNAME / "
            "PALOALTO_PASSWORD must all be set."
        )
        assert json.dumps(outputs)
        return outputs

    if not values:
        outputs["detail"] = f"{TAG} No 'value' (IP address) provided."
        assert json.dumps(outputs)
        return outputs

    def paloalto_request(params, timeout=30):
        url = f"{PALOALTO_HOST}{PALOALTO_API_PATH}?" + urllib.parse.urlencode(params)
        request = urllib.request.Request(url, method="GET")

        context = None
        if url.startswith("https://"):
            context = ssl.create_default_context()
            if not PALOALTO_VERIFY_TLS:
                context.check_hostname = False
                context.verify_mode = ssl.CERT_NONE

        try:
            with urllib.request.urlopen(request, timeout=timeout, context=context) as response:
                return response.status, response.read().decode("utf-8", errors="replace")
        except urllib.error.HTTPError as error:
            return error.code, error.read().decode("utf-8", errors="replace")
        except urllib.error.URLError as error:
            return 0, str(error.reason)

    def paloalto_parse_status(status_code, text):
        try:
            root = ET.fromstring(text)
        except ET.ParseError:
            return False, f"HTTP {status_code} - non-XML response from Palo Alto"

        if root.get("status") == "success":
            return True, None

        message = root.findtext(".//msg") or root.findtext(".//line") or text[:200]
        return False, f"HTTP {status_code} - {message}"

    def paloalto_keygen():
        status_code, text = paloalto_request(
            {"type": "keygen", "user": PALOALTO_USERNAME, "password": PALOALTO_PASSWORD}
        )

        try:
            root = ET.fromstring(text)
        except ET.ParseError:
            return None, f"HTTP {status_code} - non-XML response during keygen"

        if root.get("status") != "success":
            message = root.findtext(".//msg") or root.findtext(".//line") or text[:200]
            return None, f"HTTP {status_code} - keygen failed: {message}"

        key = root.findtext(".//key")
        if not key:
            return None, f"HTTP {status_code} - keygen succeeded but no <key> in response"

        return key, None

    api_key, keygen_error = paloalto_keygen()

    if api_key is None:
        outputs["detail"] = f"{TAG} {PALOALTO_HOST}: Authentication failed: {keygen_error}"
        assert json.dumps(outputs)
        return outputs

    def build_address_element(ip_value, item_comment):
        element = f"<ip-netmask>{ip_value}/32</ip-netmask>"
        if item_comment:
            element += f"<description>{xml_escape(item_comment)}</description>"
        return element

    def paloalto_set_address_object(ip_value, item_comment):
        status_code, text = paloalto_request({
            "type": "config",
            "action": "set",
            "key": api_key,
            "xpath": PALOALTO_ADDRESS_XPATH.format(name=ip_value),
            "element": build_address_element(ip_value, item_comment),
        })
        success, error = paloalto_parse_status(status_code, text)
        return success, error

    def paloalto_add_group_members(ip_values):
        # One "set" call covering every new member together - PAN-OS
        # merges a <static><member>...</member>...</static> fragment
        # into the group's existing members rather than replacing the
        # list, so listing several <member> entries in one fragment
        # adds them all without needing a prior GET or one call per IP.
        element = "<static>" + "".join(f"<member>{xml_escape(v)}</member>" for v in ip_values) + "</static>"
        status_code, text = paloalto_request({
            "type": "config",
            "action": "set",
            "key": api_key,
            "xpath": PALOALTO_GROUP_XPATH.format(group=PALOALTO_IP_GROUP),
            "element": element,
        })
        return paloalto_parse_status(status_code, text)

    def paloalto_commit():
        status_code, text = paloalto_request({"type": "commit", "cmd": "<commit></commit>", "key": api_key})
        success, error = paloalto_parse_status(status_code, text)

        if not success:
            return False, error, None

        job_id = None
        try:
            job_id = ET.fromstring(text).findtext(".//job")
        except ET.ParseError:
            pass

        return True, None, job_id

    item_results = []

    try:
        address_ok = {}

        # Step 1: create/update an address object for every IP. Each
        # IP's own failure is caught here so one bad value doesn't
        # abort the rest of the batch.
        for index, ip_value in enumerate(values):
            try:
                success, error = paloalto_set_address_object(ip_value, comment_for(index))

                address_ok[ip_value] = success
                if success:
                    item_results.append({
                        "value": ip_value,
                        "success": None,  # finalized after the group step below
                        "detail": "address object created/updated",
                    })
                else:
                    item_results.append({
                        "value": ip_value,
                        "success": False,
                        "detail": f"address object failed: {error}",
                    })

            except Exception as item_error:
                address_ok[ip_value] = False
                item_results.append({
                    "value": ip_value,
                    "success": False,
                    "detail": f"Exception ({type(item_error).__name__}): {item_error}",
                })

        # Step 2: one shared group-membership update covering every IP
        # whose address object succeeded above.
        to_add = [v for v in values if address_ok.get(v)]
        pending_commit = False

        if to_add:
            group_success, group_error = paloalto_add_group_members(to_add)

            for result in item_results:
                if not address_ok.get(result["value"]):
                    continue
                if group_success:
                    result["success"] = True
                    result["detail"] += f", added to group '{PALOALTO_IP_GROUP}' (staged)"
                else:
                    result["success"] = False
                    result["detail"] += f", group update failed: {group_error}"

            pending_commit = group_success

    except Exception as error:
        outputs["detail"] = f"{TAG} {PALOALTO_HOST}: Exception ({type(error).__name__}): {error}"
        assert json.dumps(outputs)
        return outputs

    # Step 3: commit once for the whole batch - never once per IP.
    commit_detail = ""
    commit_ok = True

    if pending_commit:
        commit_success, commit_error, job_id = paloalto_commit()
        if commit_success:
            commit_detail = f", commit job enqueued{f' (job id {job_id})' if job_id else ''}"
        else:
            commit_ok = False
            commit_detail = (
                f", COMMIT FAILED: {commit_error} - changes staged but NOT committed, "
                "review/commit manually via the Palo Alto UI/CLI"
            )

    for result in item_results:
        result["detail"] = f"{TAG} {PALOALTO_HOST}: {result['detail']}"

    success_count = sum(1 for r in item_results if r["success"])
    failed_count = len(item_results) - success_count

    outputs["results_json"] = json.dumps(item_results)
    outputs["success_count"] = success_count
    outputs["failed_count"] = failed_count
    outputs["success"] = failed_count == 0 and success_count > 0 and commit_ok
    outputs["detail"] = (
        f"{TAG} {PALOALTO_HOST}: {success_count}/{len(item_results)} IP(s) blocked"
        + ("" if failed_count == 0 else f", {failed_count} failed (see results_json)")
        + commit_detail
    )

    # Return a JSON-serializable object
    assert json.dumps(outputs)  # Will raise an exception if the :outputs: object is not JSON-serializable
    return outputs
