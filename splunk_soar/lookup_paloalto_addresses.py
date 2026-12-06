#!/usr/bin/env python3
"""
Splunk SOAR Custom Function: Get Palo Alto address object information

Read-only lookup - never creates, changes or deletes anything.
Fetches every address object in the configured vsys with ONE
type=config&action=get call (PAN-OS has no "get these N names"
filter, so asking for several specific names still costs only one
API call - this fetches the whole address book and filters the
result in Python, rather than one call per name), then optionally
narrows the result down to the name(s) given in "name".

Leave "name" empty to list every address object. Give one name, or a
list of names, to fetch just those (any name not found is reported
in "detail", not silently dropped).

Each returned address includes:
    name         - the address object's own name
    type         - "ip-netmask", "ip-range", "fqdn" or "ip-wildcard"
                   (whichever this object actually uses)
    value        - that type's value, e.g. "1.2.3.4/32" or
                   "evil.example.com"
    description  - the object's description/comment, if any
    tags         - list of tag names attached to the object, if any

Authenticates with PALOALTO_USERNAME/PALOALTO_PASSWORD (not a
pre-generated API key) via PAN-OS's type=keygen endpoint - same
credentials and same auth flow as step3e_block_paloalto_ip.py.

No external libraries - urllib/ssl/xml.etree/ast/json are all
standard library.

How to use in SOAR:

    1. Playbook editor -> Custom Function -> New Custom Function,
       name it "lookup_paloalto_addresses".
    2. Input parameters: name (string - accepts a list too; optional)
    3. Output parameters: addresses_json (string), address_count
       (numeric), success (boolean), detail (string)
    4. Paste everything from "import ast" below into the editor.

Credentials: reads PALOALTO_HOST / PALOALTO_USERNAME /
PALOALTO_PASSWORD / PALOALTO_VSYS / PALOALTO_VERIFY_TLS from
environment variables - same names as step3e_block_paloalto_ip.py.
"""


def lookup_paloalto_addresses(name=None, **kwargs):
    """
    Args:
        name (CEF type: string) -- optional; one address object name,
            or a list of them, to filter down to. Leave empty to list
            every address object in the vsys.

    Returns a JSON-serializable object that implements the configured data paths:
        addresses_json (CEF type: string) -- JSON array of
            {"name", "type", "value", "description", "tags"}
        address_count (CEF type: numeric) -- number of addresses returned
        success (CEF type: boolean)
        detail (CEF type: string) -- one-line summary, including any
            requested name(s) that weren't found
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

    TAG = "[PA-ADDR]"

    PALOALTO_HOST = os.environ.get("PALOALTO_HOST", "")
    PALOALTO_USERNAME = os.environ.get("PALOALTO_USERNAME", "")
    PALOALTO_PASSWORD = os.environ.get("PALOALTO_PASSWORD", "")
    PALOALTO_VSYS = os.environ.get("PALOALTO_VSYS", "vsys1")
    PALOALTO_VERIFY_TLS = os.environ.get("PALOALTO_VERIFY_TLS", "false").lower() == "true"

    PALOALTO_API_PATH = "/api/"
    PALOALTO_ADDRESS_LIST_XPATH = f"/config/devices/entry/vsys/entry[@name='{PALOALTO_VSYS}']/address"
    ADDRESS_VALUE_TAGS = ("ip-netmask", "ip-range", "fqdn", "ip-wildcard")

    outputs = {
        "addresses_json": "[]",
        "address_count": 0,
        "success": False,
        "detail": "",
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
        # instead of a true list - a stringified Python list (e.g.
        # "['name1', 'name2']", ast.literal_eval parses that back
        # into real items) or a plain comma/newline/whitespace-joined
        # string. PAN-OS object names don't contain any of those
        # separators, so splitting on them is always safe here.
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

    name_filters = []
    for raw in _to_list(name):
        for item in _split_multi(_item_scalar(raw)):
            if item and item not in name_filters:
                name_filters.append(item)

    if not PALOALTO_HOST or not PALOALTO_USERNAME or not PALOALTO_PASSWORD:
        outputs["detail"] = (
            f"{TAG} Not configured: PALOALTO_HOST / PALOALTO_USERNAME / "
            "PALOALTO_PASSWORD must all be set."
        )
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

    def parse_address_entry(entry_elem):
        addr_type = ""
        addr_value = ""
        for tag in ADDRESS_VALUE_TAGS:
            child = entry_elem.find(tag)
            if child is not None and child.text:
                addr_type = tag
                addr_value = child.text
                break

        description_elem = entry_elem.find("description")
        description = description_elem.text if description_elem is not None and description_elem.text else ""

        tags = [member.text for member in entry_elem.findall("tag/member") if member.text]

        return {
            "name": entry_elem.get("name", ""),
            "type": addr_type,
            "value": addr_value,
            "description": description,
            "tags": tags,
        }

    try:
        status_code, text = paloalto_request({
            "type": "config",
            "action": "get",
            "key": api_key,
            "xpath": PALOALTO_ADDRESS_LIST_XPATH,
        })

        try:
            root = ET.fromstring(text)
        except ET.ParseError:
            outputs["detail"] = f"{TAG} {PALOALTO_HOST}: HTTP {status_code} - non-XML response"
            assert json.dumps(outputs)
            return outputs

        if root.get("status") != "success":
            message = root.findtext(".//msg") or root.findtext(".//line") or text[:200]
            outputs["detail"] = f"{TAG} {PALOALTO_HOST}: HTTP {status_code} - {message}"
            assert json.dumps(outputs)
            return outputs

        result = root.find(".//result")
        entries = result.findall(".//entry") if result is not None else []
        addresses = [parse_address_entry(entry) for entry in entries]

    except Exception as error:
        outputs["detail"] = f"{TAG} {PALOALTO_HOST}: Exception ({type(error).__name__}): {error}"
        assert json.dumps(outputs)
        return outputs

    if name_filters:
        found_names = {a["name"] for a in addresses}
        addresses = [a for a in addresses if a["name"] in name_filters]
        missing = [n for n in name_filters if n not in found_names]
    else:
        missing = []

    outputs["addresses_json"] = json.dumps(addresses)
    outputs["address_count"] = len(addresses)
    outputs["success"] = True
    outputs["detail"] = (
        f"{TAG} {PALOALTO_HOST}: "
        + (
            f"{len(addresses)}/{len(name_filters)} requested address object(s) found"
            if name_filters
            else f"{len(addresses)} address object(s) listed"
        )
        + (f" - not found: {', '.join(missing)}" if missing else "")
    )

    # Return a JSON-serializable object
    assert json.dumps(outputs)  # Will raise an exception if the :outputs: object is not JSON-serializable
    return outputs
