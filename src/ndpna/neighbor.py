"""Neighbor advertisement vetting for one /64 access segment."""

from __future__ import annotations

ERROR = "invalid ndp guard request"
STAGES = ("document", "message", "anchor", "binding", "probe", "emit")
KINDS = ("solicited", "unsolicited")
UNSPEC = "::"
MAX_BINDINGS = 8
MIN_BINDINGS = 2
MAX_ANCHORS = 4
MAX_GUARD = 4
HEX = frozenset("0123456789abcdef")


def _fail():
    raise ValueError(ERROR)


def _count(value, low, high):
    if not isinstance(value, int) or isinstance(value, bool):
        _fail()
    if not low <= value <= high:
        _fail()
    return value


def _text(value, low, high):
    if not isinstance(value, str) or not value.isascii():
        _fail()
    if not low <= len(value) <= high:
        _fail()
    return value


def _group(value):
    text = _text(value, 1, 4)
    if any(char not in HEX for char in text):
        _fail()
    if len(text) > 1 and text[0] == "0":
        _fail()
    return text


def _address(value):
    text = _text(value, 7, 19)
    groups = text.split(":")
    if len(groups) != 4:
        _fail()
    for group in groups:
        _group(group)
    return text


def _port(value):
    text = _text(value, 5, 8)
    if not text.startswith("gi0/"):
        _fail()
    tail = text[4:]
    if not tail.isdigit() or not 1 <= len(tail) <= 2:
        _fail()
    if not 0 <= int(tail) <= 48:
        _fail()
    return text


def _mac(value):
    text = _text(value, 17, 17)
    parts = text.split(":")
    if len(parts) != 6:
        _fail()
    for part in parts:
        if len(part) != 2:
            _fail()
        if any(char not in HEX for char in part):
            _fail()
    if int(parts[0], 16) & 1:
        _fail()
    if text == "00:00:00:00:00:00":
        _fail()
    return text


def _groups(document):
    segment = document["segment"]
    if not isinstance(segment, dict) or set(segment) != {"groups", "router"}:
        _fail()
    groups = segment["groups"]
    if not isinstance(groups, list) or len(groups) != 3:
        _fail()
    frozen = []
    for item in groups:
        frozen.append(_group(item))
    router = ":".join(frozen) + ":" + _group(segment["router"])
    return frozen, router


def _in_segment(state, value):
    groups = value.split(":")
    return groups[:3] == state["groups"]


def profile():
    """Report the vocabulary, the stage order and the table budgets."""
    return {
        "stages": list(STAGES),
        "kinds": list(KINDS),
        "max_bindings": MAX_BINDINGS,
        "min_bindings": MIN_BINDINGS,
        "max_anchors": MAX_ANCHORS,
        "max_guard": MAX_GUARD,
        "unspec": UNSPEC,
    }


def parse_segment(document):
    """Validate one neighbour guard document and freeze its tables."""
    if not isinstance(document, dict):
        _fail()
    if set(document) != {"segment", "limits", "anchors", "bindings", "tentative"}:
        _fail()
    groups, router = _groups(document)
    limits = document["limits"]
    if not isinstance(limits, dict) or set(limits) != {"max_bindings"}:
        _fail()
    cap = _count(limits["max_bindings"], MIN_BINDINGS, MAX_BINDINGS)
    anchors = document["anchors"]
    if not isinstance(anchors, list) or not 1 <= len(anchors) <= MAX_ANCHORS:
        _fail()
    frozen_anchors = []
    addresses = set()
    macs = set()
    ports = set()
    for entry in anchors:
        if not isinstance(entry, dict) or set(entry) != {"address", "mac", "port"}:
            _fail()
        address = _address(entry["address"])
        mac = _mac(entry["mac"])
        port = _port(entry["port"])
        if not _in_segment({"groups": groups}, address):
            _fail()
        if address in addresses or mac in macs or port in ports:
            _fail()
        addresses.add(address)
        macs.add(mac)
        ports.add(port)
        frozen_anchors.append({"address": address, "mac": mac, "port": port})
    if router not in addresses:
        _fail()

    bindings = document["bindings"]
    if not isinstance(bindings, list) or len(bindings) > cap:
        _fail()
    frozen_bindings = []
    bound = set()
    for entry in bindings:
        if not isinstance(entry, dict) or set(entry) != {"address", "mac", "port"}:
            _fail()
        address = _address(entry["address"])
        mac = _mac(entry["mac"])
        port = _port(entry["port"])
        if not _in_segment({"groups": groups}, address):
            _fail()
        if address in bound:
            _fail()
        bound.add(address)
        frozen_bindings.append({"address": address, "mac": mac, "port": port})
    tentative = document["tentative"]
    if not isinstance(tentative, list) or len(tentative) > MAX_GUARD:
        _fail()
    guard = []
    for item in tentative:
        address = _address(item)
        if not _in_segment({"groups": groups}, address):
            _fail()
        if address in guard:
            _fail()
        guard.append(address)
    return {
        "groups": groups,
        "router": router,
        "cap": cap,
        "anchors": frozen_anchors,
        "bindings": frozen_bindings,
        "tentative": guard,
    }


def read_message(message):
    """Validate one neighbour advertisement and freeze its fields."""
    if not isinstance(message, dict):
        _fail()
    keys = {
        "kind",
        "target",
        "target_mac",
        "source",
        "hop_limit",
        "override",
        "router_flag",
        "port",
    }
    if set(message) != keys:
        _fail()
    kind = message["kind"]
    if kind not in KINDS:
        _fail()
    target = _address(message["target"])
    target_mac = _mac(message["target_mac"])
    source = message["source"]
    if source == UNSPEC:
        source = UNSPEC
    else:
        source = _address(source)
    hop_limit = _count(message["hop_limit"], 0, 255)
    if not isinstance(message["override"], bool):
        _fail()
    if not isinstance(message["router_flag"], bool):
        _fail()
    port = _port(message["port"])
    return {
        "kind": kind,
        "target": target,
        "target_mac": target_mac,
        "source": source,
        "hop_limit": hop_limit,
        "override": message["override"],
        "router_flag": message["router_flag"],
        "port": port,
    }


def anchor_for(state, address):
    """Return the anchored binding of one address together with a copy."""
    if not isinstance(address, str):
        _fail()
    for entry in state["anchors"]:
        if entry["address"] == address:
            return {"address": entry["address"], "mac": entry["mac"], "port": entry["port"]}
    _fail()


def is_tentative(state, address):
    """Report whether one address is still under duplicate detection."""
    if not isinstance(address, str):
        _fail()
    return address in state["tentative"]


def _anchor_ports(state):
    return {entry["port"] for entry in state["anchors"]}


def effective_action(state, address, mac):
    """Report whether one claim installs or refreshes a cache entry."""
    for entry in state["bindings"]:
        if entry["address"] != address:
            continue
        if entry["mac"] == mac:
            return "refreshed"
    return "installed"


def _message_reason(state, fields):
    if fields["hop_limit"] != 255:
        return "bad_hop_limit"
    if fields["source"] == UNSPEC:
        if fields["kind"] != "unsolicited" or not fields["override"]:
            return "bad_source"
    elif not _in_segment(state, fields["source"]):
        return "bad_source"
    if not _in_segment(state, fields["target"]):
        return "bad_message"
    if fields["target"].split(":")[3] == "0":
        return "bad_message"
    return ""


def _anchor_reason(state, fields):
    for entry in state["anchors"]:
        if entry["address"] != fields["target"]:
            continue
        if entry["mac"] != fields["target_mac"] or entry["port"] != fields["port"]:
            return "anchor_spoof"
        return ""
    if fields["router_flag"] and fields["target"] != state["router"]:
        return "router_spoof"
    return ""


def _binding_reason(state, fields):
    for entry in state["bindings"]:
        if entry["address"] != fields["target"]:
            continue
        if entry["mac"] == fields["target_mac"]:
            return ""
        if not fields["override"]:
            return "binding_conflict"
        if fields["port"] not in _anchor_ports(state):
            return "override_denied"
        return ""
    return ""


def _probe_reason(state, fields):
    if fields["target"] in state["tentative"]:
        return "tentative_conflict"
    return ""


def _reject(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "address": "",
        "mac": "",
        "port": "",
        "action": "",
        "bindings": 0,
        "hop_limit": 0,
        "kind": "",
        "router": False,
        "segment": "",
    }


def run_message(document, message):
    """Walk document, message, anchor, binding, probe and emit for one claim."""
    try:
        state = parse_segment(document)
    except (ValueError, TypeError):
        return _reject("document", "bad_document")
    try:
        fields = read_message(message)
    except (ValueError, TypeError):
        return _reject("message", "bad_message")
    reason = _message_reason(state, fields)
    if reason:
        return _reject("message", reason)
    reason = _anchor_reason(state, fields)
    if reason:
        return _reject("anchor", reason)
    reason = _binding_reason(state, fields)
    if reason:
        return _reject("binding", reason)
    reason = _probe_reason(state, fields)
    if reason:
        return _reject("probe", reason)
    known = False
    for entry in state["bindings"]:
        if entry["address"] == fields["target"]:
            known = True
    if not known and len(state["bindings"]) >= state["cap"]:
        return _reject("emit", "table_full")
    return {
        "state": "installed",
        "stage": "emit",
        "reason": "",
        "stages": list(STAGES),
        "address": fields["target"],
        "mac": fields["target_mac"],
        "port": fields["port"],
        "action": effective_action(state, fields["target"], fields["target_mac"]),
        "bindings": len(state["bindings"]) if known else len(state["bindings"]) + 1,
        "hop_limit": fields["hop_limit"],
        "kind": fields["kind"],
        "router": fields["router_flag"],
        "segment": ":".join(state["groups"]),
    }
