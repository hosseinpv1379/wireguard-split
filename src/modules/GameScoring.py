"""Explainable, deterministic scoring of destination evidence."""

from ipaddress import ip_address, ip_network

WEIGHTS = {"domain": 60, "cidr": 35, "port": 10, "asn": 15}


def matches(kind, value, address, protocol, port, domains, asn=None):
    if kind == "asn":
        return asn == value
    if kind == "domain":
        return any(
            name.endswith(value[1:]) if value.startswith("*.") else name == value
            for name in domains
        )
    if kind == "cidr":
        return address in ip_network(value)
    transport, bounds = value.split("/")
    low, _, high = bounds.partition("-")
    return protocol == transport and int(low) <= port <= int(high or low)


def classify(games, ip, protocol, port, domains, asn=None):
    address = ip_address(ip)
    candidates = []
    for game in games:
        if not game["enabled"]:
            continue
        hits = [
            item
            for item in game["evidence"]
            if matches(
                item["type"], item["value"], address, protocol, port, domains, asn
            )
        ]
        if not hits:
            continue
        strongest = {}
        for item in hits:
            kind = item["type"]
            strongest[kind] = max(strongest.get(kind, 0), item["weight"])
        score = min(
            100, round(sum(strongest.values()) * (1 + 0.25 * (len(strongest) - 1)))
        )
        candidates.append(
            {
                "game": game["name"],
                "score": score,
                "weights": strongest,
                "multiplier": 1 + 0.25 * (len(strongest) - 1),
                "evidence": hits,
            }
        )
    candidates.sort(key=lambda item: (-item["score"], item["game"]))
    # Last two labels are a conservative heuristic, not a public suffix database.
    shared = len({".".join(name.split(".")[-2:]) for name in domains}) >= 3
    best = candidates[0] if candidates else None
    score = best["score"] if best else 0
    confidence = "unknown"
    if shared:
        confidence = "ambiguous"
    if best:
        confidence = "high" if score >= 75 else "medium" if score >= 35 else "low"
        if shared or len(candidates) > 1:
            confidence = "ambiguous"
            score = min(34, score)
    return {
        "game": best["game"] if best and confidence != "ambiguous" else None,
        "confidence": confidence,
        "score": score,
        "candidates": candidates,
        "sharedDomains": shared,
        "observed": {
            "ip": ip,
            "protocol": protocol,
            "port": port,
            "domains": sorted(domains),
            "asn": asn,
        },
    }
