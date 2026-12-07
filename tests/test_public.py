"""Public smoke tests for the NDP neighbour guard."""

from __future__ import annotations

import pytest

from ndpna import (
    KINDS,
    STAGES,
    UNSPEC,
    anchor_for,
    effective_action,
    is_tentative,
    parse_segment,
    profile,
    read_message,
    run_message,
)

PREFIX = ("2001", "db8", "aa")


def anchor(address="2001:db8:aa:1", mac="02:00:5e:aa:00:01", port="gi0/1"):
    return {"address": address, "mac": mac, "port": port}


def binding(address="2001:db8:aa:20", mac="02:00:5e:aa:00:20", port="gi0/3"):
    return {"address": address, "mac": mac, "port": port}


def doc(router="1", cap=5, anchors=None, bindings=None, tentative=()):
    return {
        "segment": {"groups": list(PREFIX), "router": router},
        "limits": {"max_bindings": cap},
        "anchors": list([anchor()] if anchors is None else anchors),
        "bindings": list([binding()] if bindings is None else bindings),
        "tentative": list(tentative),
    }


def message(kind="solicited", target="2001:db8:aa:21", target_mac="02:00:5e:aa:00:21",
            source="2001:db8:aa:21", hop_limit=255, override=False, router_flag=False,
            port="gi0/4"):
    return {
        "kind": kind,
        "target": target,
        "target_mac": target_mac,
        "source": source,
        "hop_limit": hop_limit,
        "override": override,
        "router_flag": router_flag,
        "port": port,
    }


def test_segment_document_bounds():
    prof = profile()
    assert prof["stages"] == list(STAGES)
    assert prof["kinds"] == list(KINDS)
    assert prof["max_bindings"] == 8 and prof["max_anchors"] == 4
    assert prof["unspec"] == UNSPEC
    state = parse_segment(doc())
    assert state["router"] == "2001:db8:aa:1"
    assert state["groups"] == list(PREFIX) and state["cap"] == 5
    assert state["anchors"][0] == anchor()
    assert state["bindings"][0]["address"] == "2001:db8:aa:20"
    assert parse_segment(doc(cap=2))["cap"] == 2
    for broken in (
        doc(router="2"),
        doc(anchors=[]),
        doc(anchors=[anchor(), anchor("2001:db8:aa:2", "02:00:5e:aa:00:01", "gi0/2")]),
        doc(anchors=[anchor("2001:db8:ab:1")]),
        doc(anchors=[anchor(mac="03:00:5e:aa:00:01")]),
        doc(anchors=[anchor(address="2001:db8:aa:01")]),
        doc(cap=1),
        doc(bindings=[binding(), binding()]),
        doc(bindings=[binding("2001:db8:ab:20")]),
        doc(tentative=("2001:db8:aa:30", "2001:db8:aa:30")),
        doc(tentative=("2001:db8:ab:30",)),
        dict(doc(), spare="x"),
    ):
        with pytest.raises(ValueError):
            parse_segment(broken)


def test_message_shape_and_hop_limit():
    fields = read_message(message())
    assert fields["hop_limit"] == 255 and fields["kind"] == "solicited"
    assert read_message(message(source=UNSPEC, kind="unsolicited", override=True))["source"] == UNSPEC
    for broken in (
        message(hop_limit=256),
        message(kind="granted"),
        message(target="2001:db8:aa"),
        message(target_mac="02:00:5e:aa:00:2"),
        message(target_mac="03:00:5e:aa:00:21"),
        message(port="gi9/4"),
        message(override=1),
        dict(message(), spare=1),
    ):
        with pytest.raises(ValueError):
            read_message(broken)
    for hop in (254, 200, 0):
        low = run_message(doc(), message(hop_limit=hop))
        assert low["state"] == "rejected" and low["stage"] == "message"
        assert low["reason"] == "bad_hop_limit"
    unspec = run_message(doc(), message(source=UNSPEC))
    assert unspec["reason"] == "bad_source"
    zero = run_message(doc(), message(target="2001:db8:aa:0", source="2001:db8:aa:1"))
    assert zero["state"] == "rejected" and zero["reason"] == "bad_message"
    allowed = run_message(doc(), message(source=UNSPEC, kind="unsolicited", override=True,
                                         port="gi0/1"))
    assert allowed["state"] == "installed"


def test_anchor_and_router_claims():
    state = parse_segment(doc())
    assert anchor_for(state, "2001:db8:aa:1")["mac"] == "02:00:5e:aa:00:01"
    assert is_tentative(state, "2001:db8:aa:30") is False
    with pytest.raises(ValueError):
        anchor_for(state, "2001:db8:aa:20")
    spoof = run_message(doc(), message(target="2001:db8:aa:1", target_mac="02:00:5e:aa:00:66",
                                       source="2001:db8:aa:66", port="gi0/1"))
    assert spoof["state"] == "rejected" and spoof["stage"] == "anchor"
    assert spoof["reason"] == "anchor_spoof"
    wrong_port = run_message(doc(), message(target="2001:db8:aa:1",
                                            target_mac="02:00:5e:aa:00:01", port="gi0/9"))
    assert wrong_port["reason"] == "anchor_spoof"
    router = run_message(doc(), message(target="2001:db8:aa:22", target_mac="02:00:5e:aa:00:22",
                                        source="2001:db8:aa:22", router_flag=True, port="gi0/4"))
    assert router["reason"] == "router_spoof"
    real = run_message(doc(), message(target="2001:db8:aa:1", target_mac="02:00:5e:aa:00:01",
                                      source="2001:db8:aa:1", router_flag=True, port="gi0/1"))
    assert real["state"] == "installed" and real["router"] is True


def test_binding_override_policy():
    state = parse_segment(doc())
    assert effective_action(state, "2001:db8:aa:20", "02:00:5e:aa:00:20") == "refreshed"
    assert effective_action(state, "2001:db8:aa:21", "02:00:5e:aa:00:21") == "installed"
    refresh = run_message(doc(), message(target="2001:db8:aa:20", target_mac="02:00:5e:aa:00:20",
                                        source="2001:db8:aa:20", port="gi0/3"))
    assert refresh["state"] == "installed" and refresh["action"] == "refreshed"
    assert refresh["bindings"] == 1
    conflict = run_message(doc(), message(target="2001:db8:aa:20",
                                          target_mac="02:00:5e:aa:00:66", source="2001:db8:aa:66",
                                          port="gi0/4"))
    assert conflict["reason"] == "binding_conflict" and conflict["stage"] == "binding"
    denied = run_message(doc(), message(target="2001:db8:aa:20", target_mac="02:00:5e:aa:00:66",
                                        source="2001:db8:aa:66", override=True, port="gi0/4"))
    assert denied["reason"] == "override_denied"
    allowed = run_message(doc(), message(target="2001:db8:aa:20", target_mac="02:00:5e:aa:00:66",
                                         source="2001:db8:aa:66", override=True, port="gi0/1"))
    assert allowed["state"] == "installed" and allowed["mac"] == "02:00:5e:aa:00:66"


def test_probe_capacity_and_rollback():
    guard = doc(tentative=("2001:db8:aa:30",))
    claim = run_message(guard, message(target="2001:db8:aa:30",
                                       target_mac="02:00:5e:aa:00:66", source="2001:db8:aa:66",
                                       port="gi0/4"))
    assert claim["state"] == "rejected" and claim["stage"] == "probe"
    assert claim["reason"] == "tentative_conflict"
    assert claim["stages"] == list(STAGES[:5])
    assert is_tentative(parse_segment(guard), "2001:db8:aa:30") is True
    packed = doc(cap=2, bindings=[binding("2001:db8:aa:20", "02:00:5e:aa:00:20", "gi0/3"),
                                 binding("2001:db8:aa:21", "02:00:5e:aa:00:21", "gi0/4")])
    full = run_message(packed, message(target="2001:db8:aa:27",
                                       target_mac="02:00:5e:aa:00:27", source="2001:db8:aa:27",
                                       port="gi0/5"))
    assert full["state"] == "rejected" and full["stage"] == "emit"
    assert full["reason"] == "table_full" and full["stages"] == list(STAGES)
    out = run_message(doc(), message())
    assert out["state"] == "installed" and out["stages"] == list(STAGES)
    assert out["address"] == "2001:db8:aa:21" and out["bindings"] == 2
    assert out["hop_limit"] == 255 and out["segment"] == "2001:db8:aa"
    assert out["action"] == "installed" and out["kind"] == "solicited"
    for key in ("address", "mac", "port", "action", "kind", "segment"):
        assert full[key] == ""
    assert full["bindings"] == 0 and full["hop_limit"] == 0 and full["router"] is False
