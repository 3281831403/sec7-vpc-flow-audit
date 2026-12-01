"""VPC flow-log parsing, aggregation, gap detection and rule audit."""

from __future__ import annotations

import copy
import ipaddress

STAGES = ("idle", "parsed", "aggregated", "evaluated", "sealed")
_PROTOCOLS = {1: "icmp", 6: "tcp", 17: "udp"}
_AUDIT_FIELDS = ("flows", "totals", "decisions", "summary")


def _port(text):
    if not isinstance(text, str) or not text.isdigit():
        return None
    value = int(text)
    if not 0 <= value <= 65535:
        return None
    return value


def parse_flow(line):
    """Parse one space-separated VPC flow log record."""
    if isinstance(line, str):
        parts = line.split()
    elif isinstance(line, (list, tuple)):
        parts = [str(item) for item in line]
    else:
        return None
    if len(parts) != 14:
        return None
    version, account, eni, src, dst, srcport, dstport, protocol, packets, nbytes, start, end, action, status = parts
    if version != "2" or not account or not eni:
        return None
    try:
        source = str(ipaddress.ip_address(src))
        target = str(ipaddress.ip_address(dst))
    except ValueError:
        return None
    left = _port(srcport)
    right = _port(dstport)
    if left is None or right is None:
        return None
    if not protocol.isdigit() or int(protocol) not in _PROTOCOLS:
        return None
    if not packets.isdigit() or not nbytes.isdigit():
        return None
    if not start.isdigit() or not end.isdigit():
        return None
    begin = int(start)
    finish = int(end)
    if begin > finish:
        return None
    if action not in ("ACCEPT", "REJECT") or status != "OK":
        return None
    return {
        "version": 2,
        "account": account,
        "eni": eni,
        "src": source,
        "dst": target,
        "srcport": left,
        "dstport": right,
        "protocol": int(protocol),
        "packets": int(packets),
        "bytes": int(nbytes),
        "start": begin,
        "end": finish,
        "action": action,
    }


def canonical_tuple(flow):
    """Return the canonical protocol/src/port/dst/port tuple string."""
    if not isinstance(flow, dict):
        return None
    try:
        source = str(ipaddress.ip_address(flow["src"]))
        target = str(ipaddress.ip_address(flow["dst"]))
        protocol = flow["protocol"]
        srcport = flow["srcport"]
        dstport = flow["dstport"]
    except (KeyError, ValueError):
        return None
    if protocol not in _PROTOCOLS:
        return None
    return "{}|{}|{}|{}|{}".format(_PROTOCOLS[protocol], source, srcport, target, dstport)


def aggregate(flows, window):
    """Aggregate flow volume per 5-tuple and fixed time bucket."""
    if not isinstance(flows, list) or not isinstance(window, int) or isinstance(window, bool):
        return None
    if window <= 0:
        return None
    totals = {}
    for flow in flows:
        key_tuple = canonical_tuple(flow)
        if key_tuple is None:
            return None
        bucket = flow["start"] // window
        key = key_tuple + "@" + str(bucket)
        entry = totals.get(key)
        if entry is None:
            entry = {"packets": 0, "bytes": 0, "count": 0, "action": flow["action"]}
            totals[key] = entry
        entry["packets"] += flow["packets"]
        entry["bytes"] += flow["bytes"]
        entry["count"] += 1
        entry["action"] = flow["action"]
    return {key: totals[key] for key in sorted(totals)}


def detect_gaps(flows, window):
    """List tuple/bucket pairs missing between each tuple's first and last bucket."""
    if not isinstance(flows, list) or not isinstance(window, int) or isinstance(window, bool):
        return None
    if window <= 0:
        return None
    by_tuple = {}
    for flow in flows:
        key_tuple = canonical_tuple(flow)
        if key_tuple is None:
            return None
        by_tuple.setdefault(key_tuple, []).append(flow["start"] // window)
    gaps = []
    for key_tuple, values in by_tuple.items():
        present = set(values)
        low = min(values)
        high = max(values)
        for bucket in range(low + 1, high):
            if bucket not in present:
                gaps.append(key_tuple + "@" + str(bucket))
    return sorted(gaps)


def _match_cidr(source, cidr):
    if not isinstance(cidr, str) or "/" not in cidr:
        return False
    try:
        network = ipaddress.ip_network(cidr, strict=False)
    except ValueError:
        return False
    return source in network


def evaluate_rules(rules, flow):
    """Match a flow against ordered security rules, denying by default."""
    if not isinstance(rules, list) or not isinstance(flow, dict):
        return {"allowed": False, "reason": "invalid-policy", "rule": None}
    try:
        source = ipaddress.ip_address(flow["src"])
    except (KeyError, ValueError):
        return {"allowed": False, "reason": "invalid-flow", "rule": None}
    protocol = flow.get("protocol")
    port = flow.get("dstport")
    if port is None:
        return {"allowed": False, "reason": "invalid-flow", "rule": None}
    for rule in rules:
        if not isinstance(rule, dict):
            return {"allowed": False, "reason": "invalid-policy", "rule": None}
        cidr = rule.get("cidr")
        if not isinstance(cidr, str) or "/" not in cidr:
            return {"allowed": False, "reason": "invalid-policy", "rule": rule.get("id")}
        try:
            network = ipaddress.ip_network(cidr, strict=False)
        except ValueError:
            return {"allowed": False, "reason": "invalid-policy", "rule": rule.get("id")}
        if source not in network:
            continue
        if rule.get("protocol") != protocol:
            continue
        low = rule.get("from_port")
        high = rule.get("to_port")
        if not isinstance(low, int) or not isinstance(high, int):
            return {"allowed": False, "reason": "invalid-policy", "rule": rule.get("id")}
        if not (low <= port < high):
            continue
        action = rule.get("action")
        if action not in ("allow", "deny"):
            return {"allowed": False, "reason": "invalid action", "rule": rule.get("id")}
        return {"allowed": action == "allow", "reason": rule.get("reason") or rule.get("id") or action, "rule": rule.get("id")}
    return {"allowed": False, "reason": "no matching rule", "rule": None}


def new_audit():
    """Create a fresh audit context at the idle stage."""
    return {
        "stage": "idle",
        "flows": None,
        "totals": None,
        "decisions": None,
        "summary": None,
        "audit": [],
        "checkpoint": {},
    }


def _snapshot(ctx):
    return {
        "stage": ctx["stage"],
        "flows": copy.deepcopy(ctx["flows"]),
        "totals": copy.deepcopy(ctx["totals"]),
        "decisions": copy.deepcopy(ctx["decisions"]),
        "summary": copy.deepcopy(ctx["summary"]),
    }


def advance(ctx, stage, payload=None):
    """Move exactly one stage forward along the audit pipeline."""
    if not isinstance(ctx, dict) or stage not in STAGES:
        return False
    current = STAGES.index(ctx.get("stage", "idle"))
    if STAGES.index(stage) != current + 1:
        ctx["audit"].append("out-of-order:" + stage)
        return False
    if stage == "parsed":
        if not isinstance(payload, list):
            return False
    elif stage == "aggregated":
        if not isinstance(payload, dict):
            return False
    elif stage == "evaluated":
        if not isinstance(payload, list):
            return False
    elif stage == "sealed":
        if not isinstance(payload, dict):
            return False
    ctx["checkpoint"] = _snapshot(ctx)
    if stage == "parsed":
        ctx["flows"] = copy.deepcopy(payload)
    elif stage == "aggregated":
        ctx["totals"] = copy.deepcopy(payload)
    elif stage == "evaluated":
        ctx["decisions"] = copy.deepcopy(payload)
    elif stage == "sealed":
        ctx["summary"] = copy.deepcopy(payload)
    ctx["stage"] = stage
    ctx["audit"].append("stage:" + stage)
    return True


def abort(ctx, reason="abort"):
    """Restore the checkpoint recorded before the last audit stage."""
    if not isinstance(ctx, dict):
        return None
    checkpoint = ctx.get("checkpoint") or {}
    ctx["stage"] = checkpoint.get("stage", "idle")
    for field in _AUDIT_FIELDS:
        ctx[field] = copy.deepcopy(checkpoint.get(field))
    ctx["audit"].append("abort:" + str(reason))
    return ctx


def run_audit(lines, rules, window):
    """Parse, aggregate, evaluate and seal a batch of flow log lines."""
    ctx = new_audit()
    flows = []
    for line in lines:
        flow = parse_flow(line)
        if flow is None:
            ctx["audit"].append("parse-failed")
            return {"stage": ctx["stage"], "reason": "invalid-flow", "totals": {}, "gaps": [], "decisions": [], "audit": list(ctx["audit"])}
        flows.append(flow)
    advance(ctx, "parsed", flows)
    totals = aggregate(flows, window)
    if totals is None:
        ctx["audit"].append("aggregate-failed")
        return {"stage": ctx["stage"], "reason": "invalid-window", "totals": {}, "gaps": [], "decisions": [], "audit": list(ctx["audit"])}
    advance(ctx, "aggregated", totals)
    gaps = detect_gaps(flows, window)
    decisions = [evaluate_rules(rules, flow) for flow in flows]
    advance(ctx, "evaluated", decisions)
    summary = {
        "flows": len(flows),
        "tuples": len(totals),
        "gaps": gaps,
        "allowed": sum(1 for item in decisions if item["allowed"]),
        "denied": sum(1 for item in decisions if not item["allowed"]),
    }
    advance(ctx, "sealed", summary)
    return {
        "stage": ctx["stage"],
        "reason": "ok",
        "totals": totals,
        "gaps": gaps,
        "decisions": decisions,
        "summary": summary,
        "audit": list(ctx["audit"]),
    }