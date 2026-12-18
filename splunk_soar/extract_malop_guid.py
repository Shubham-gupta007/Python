# Splunk SOAR custom function: extract_malop_guid
#
# Pulls the Cybereason MalOp GUID out of the container's "Source ID" custom field, e.g.
#   "CT02 - FTA | MalOp GUID : 11.1019129506496994101"  ->  "11.1019129506496994101"
#
# SOAR editor settings (left panel):
#   Name           : extract_malop_guid
#   Python Version : 3.13
#   Input 1        : source_id     (Item, data type *)  - optional, the Source ID text itself
#   Input 2        : container_id  (Item, data type *)  - optional, map to  container:id
#   Output (Item)  : malop_guid    (data type *)
#
# SOAR writes the locked header (def line + docstring) from those settings.
# Paste only the part under "Custom Code Goes Below This Line".


def extract_malop_guid(source_id=None, container_id=None, **kwargs):
    """
    Extracts the MalOp GUID from the "Source ID" custom field.

    Args:
        source_id: Value of the "Source ID" custom field (optional if container_id is given)
        container_id: Container ID, used to read the "Source ID" custom field when source_id is empty

    Returns a JSON-serializable object that implements the configured data paths:
        malop_guid
    """
    ############################ Custom Code Goes Below This Line #################################
    import json
    import html
    import re
    import unicodedata
    import phantom.rules as phantom

    outputs = {}

    SOURCE_ID_FIELD = "Source ID"  # name of the custom field on the container

    def _first(value):
        # The VPE can pass a list; use the first non-empty entry
        if isinstance(value, (list, tuple)):
            for item in value:
                item = _first(item)
                if item not in (None, ""):
                    return item
            return None
        return value

    def _sanitize(text):
        # Clean the text before parsing (same idea as sanitize_description)
        if text is None:
            return ""
        text = html.unescape(str(text))
        text = unicodedata.normalize("NFKC", text)               # full-width ":" -> ":", NBSP -> space
        text = re.sub(r"[\u200b-\u200f\u2060\ufeff]", "", text)  # zero-width characters
        text = re.sub(r"<[^>]+>", " ", text)                     # stray HTML tags
        text = "".join(ch if ch.isprintable() else " " for ch in text)
        return re.sub(r"\s+", " ", text).strip()

    # 1. Get the Source ID text: from the input, or from the container's custom field
    raw_source_id = _first(source_id)

    if not raw_source_id and container_id not in (None, ""):
        cid = _first(container_id)
        try:
            cid = int(cid)
        except (TypeError, ValueError):
            pass
        container = phantom.get_container(cid) or {}
        custom_fields = container.get("custom_fields") or {}
        raw_source_id = custom_fields.get(SOURCE_ID_FIELD)

        if raw_source_id is None:
            # Accept "Source ID", "source_id", "SourceID", "Source Id" ...
            wanted = re.sub(r"[\s_]", "", SOURCE_ID_FIELD).lower()
            for key, value in custom_fields.items():
                if re.sub(r"[\s_]", "", str(key)).lower() == wanted:
                    raw_source_id = value
                    break

    text = _sanitize(raw_source_id)

    # 2. Extract the GUID
    malop_guid = None

    # "... | MalOp GUID : 11.1019129506496994101"  (also "Malop_GUID=", "malop guid:" ...)
    match = re.search(
        r"mal\s*op[\s_-]*guid\s*[:=#-]?\s*([A-Za-z0-9][\w.-]*)",
        text,
        re.IGNORECASE,
    )
    if match:
        malop_guid = match.group(1)
    else:
        # No label: look for a bare GUID like 11.1019129506496994101 or 11.-6236127207710541535
        match = re.search(r"(?<![\w.])(\d+\.-?\d{6,})(?![\w.])", text)
        if match:
            malop_guid = match.group(1)

    if malop_guid:
        malop_guid = malop_guid.rstrip(".-_")

    if malop_guid:
        phantom.debug("extract_malop_guid: MalOp GUID = {}".format(malop_guid))
    else:
        phantom.debug("extract_malop_guid: no MalOp GUID found in Source ID: {!r}".format(text))

    outputs["malop_guid"] = malop_guid or None

    # Return a JSON-serializable object
    assert json.dumps(outputs)  # Will raise an exception if the :outputs: object is not JSON-serializable
    return outputs
