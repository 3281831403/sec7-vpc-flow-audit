"""Public smoke tests for VPC flow-log auditing."""

from __future__ import annotations

from flowaudit import (
    aggregate,
    canonical_tuple,
    evaluate_rules,
    parse_flow,
)


def _line(src="10.1.2.3", dst="10.2.3.4", sport="1234", dport="443", protocol="6", packets="10", start="1700000000"):
    return " ".join(["2", "123456789012", "eni-1", src, dst, sport, dport, protocol, packets, "1000", start, "1700000060", "ACCEPT", "OK"])


def test_public_unknown_protocol_is_rejected() -> None:
    assert parse_flow(_line(protocol="99")) is None


def test_public_port_above_the_range_is_rejected() -> None:
    assert parse_flow(_line(sport="65536")) is None


def test_public_canonical_tuple_uses_protocol_names() -> None:
    flow = parse_flow(_line())
    assert canonical_tuple(flow) == "tcp|10.1.2.3|1234|10.2.3.4|443"


def test_public_aggregate_sums_packets_per_bucket() -> None:
    flows = [parse_flow(_line(start="1700000010")), parse_flow(_line(start="1700000020", packets="5"))]
    totals = aggregate(flows, 60)
    key = canonical_tuple(flows[0]) + "@" + str(1700000010 // 60)
    assert totals[key]["packets"] == 15
    assert totals[key]["count"] == 2


def test_public_rules_match_cidr_and_exclusive_upper_port() -> None:
    flow = parse_flow(_line(dport="442"))
    rules = [{"id": "web", "cidr": "10.1.0.0/16", "protocol": 6, "from_port": 1, "to_port": 443, "action": "allow"}]
    assert evaluate_rules(rules, flow)["allowed"] is True
    boundary = parse_flow(_line(dport="443"))
    assert evaluate_rules(rules, boundary)["allowed"] is False