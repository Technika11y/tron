"""Tron — the Grid guardian.

Given a policy of sanctioned flows (same shape as kitchen-microsegmenter), classify observed
connections against it. Where the micro-segmenter writes the rules at design time, Tron watches
whether reality obeys them at run time. Pure functions — unit-testable, no I/O.

"I fight for the Users."
"""

# Trust tiers: higher = more sensitive. A lower tier reaching a higher one is a climb.
TIERS = {"iot": 1, "boh": 2, "pos": 3, "admin": 4}


# Protocol is part of a sanction, exactly as in the nftables rules kitchen-microsegmenter emits
# ("... tcp dport 443 accept"). A missing proto means tcp on BOTH sides — the microsegmenter's
# default — so tron's view of "sanctioned" always matches what the firewall actually accepts.
DEFAULT_PROTO = "tcp"


def _proto(value):
    """OBSERVED traffic: capture tools disagree on case ("TCP"/"tcp") and may omit the field, so
    normalise — a missing or null proto means tcp."""
    return str(value or DEFAULT_PROTO).lower()


def _policy_proto(flow):
    """POLICY side: exactly what kitchen-microsegmenter accepts — "tcp", "udp", or the key left
    out. Anything else ("TCP", null, "icmp") makes it refuse the policy, so the firewall never gets
    that rule and tron must not count it as sanctioned. Returns None for such a flow."""
    if "proto" not in flow:
        return DEFAULT_PROTO
    return flow["proto"] if flow["proto"] in ("tcp", "udp") else None


def _tier(policy, zone):
    return TIERS.get(policy.get("zones", {}).get(zone))


def sanctioned_set(policy):
    """Flows the firewall will actually accept. An up-tier flow that is NOT an audited exception is
    a policy error — kitchen-microsegmenter refuses to generate rules for it — so tron does not
    count it as sanctioned either. The two tools agree on what is allowed."""
    out = set()
    for f in policy.get("flows", []):
        st, dt = _tier(policy, f["src_zone"]), _tier(policy, f["dst_zone"])
        if st is not None and dt is not None and st < dt and f.get("audited_exception") is not True:
            continue
        proto = _policy_proto(f)
        if proto is None:
            continue
        out.add((f["src_zone"], f["dst_zone"], f["port"], proto))
    return out


def classify(policy, conn, sanctioned=None):
    """Classify one observed connection: sanctioned / intrusion / unsanctioned."""
    sanctioned = sanctioned_set(policy) if sanctioned is None else sanctioned

    # A zone the policy never declared can't be reasoned about — say so rather than quietly
    # filing it under "unsanctioned". Unknown is not the same as disallowed.
    zones = policy.get("zones", {})
    undeclared = [z for z in (conn.get("src_zone"), conn.get("dst_zone")) if z not in zones]
    if undeclared:
        return {"verdict": "unknown-zone",
                "reason": f'references undeclared zone(s) {", ".join(map(str, undeclared))} — '
                          f'trust cannot be evaluated; declare them in the policy'}

    key = (conn.get("src_zone"), conn.get("dst_zone"), conn.get("port"), _proto(conn.get("proto")))

    if key in sanctioned:
        return {"verdict": "sanctioned", "reason": "on the sanctioned list"}

    st, dt = _tier(policy, conn.get("src_zone")), _tier(policy, conn.get("dst_zone"))
    if st is not None and dt is not None and st < dt:
        return {"verdict": "intrusion",
                "reason": f'{conn.get("src_zone")}->{conn.get("dst_zone")} climbs trust tiers and '
                          f'is not sanctioned — derezzed'}

    return {"verdict": "unsanctioned", "reason": "not on the sanctioned list"}


def patrol(policy, connections):
    s = sanctioned_set(policy)
    return [dict(c, **classify(policy, c, s)) for c in connections]


def has_intrusions(results):
    return any(r["verdict"] == "intrusion" for r in results)


def has_unknown_zones(results):
    """Blind spots: traffic the policy can't classify at all."""
    return any(r["verdict"] == "unknown-zone" for r in results)
