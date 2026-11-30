"""tron patrol <policy.json> <observed.jsonl> — watch the Grid for rogue programs.

Exit 1 if any intrusion is seen (or, with --fail-on-blind, any traffic from an undeclared zone);
exit 2 if the policy or the observations can't be read."""
import argparse
import json
import sys

from .grid import patrol, has_intrusions, has_unknown_zones


def _load_jsonl(path):
    rows = []
    with open(path) as fh:
        for line in fh:
            line = line.strip()
            if line:
                rows.append(json.loads(line))
    return rows


def main(argv=None):
    argv = argv if argv is not None else sys.argv[1:]
    parser = argparse.ArgumentParser(prog="tron")
    parser.add_argument("command", choices=["patrol"])
    parser.add_argument("policy", help="sanctioned-flow policy JSON")
    parser.add_argument("observed", help="observed connections, one JSON object per line")
    parser.add_argument("--fail-on-blind", action="store_true",
                        help="also exit 1 when traffic references a zone the policy never declared")
    args = parser.parse_args(argv)

    try:
        with open(args.policy) as fh:
            policy = json.load(fh)
        if (not isinstance(policy, dict) or not isinstance(policy.get("zones", {}), dict)
                or not isinstance(policy.get("flows", []), list)
                or not all(isinstance(f, dict) for f in policy.get("flows", []))):
            raise ValueError("policy must be a JSON object with a zones object and a flows list of objects")
        observed = _load_jsonl(args.observed)
        if not all(isinstance(c, dict) for c in observed):
            raise ValueError("each observed line must be a JSON object")
        results = patrol(policy, observed)
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as e:
        print(f"tron: cannot patrol: {e}", file=sys.stderr)
        return 2

    glyph = {"sanctioned": "  ok  ", "unsanctioned": " warn ", "intrusion": "▲ ROGUE",
             "unknown-zone": "? BLIND"}
    for r in results:
        print(f"{glyph.get(r['verdict'], '  ?  ')}  "
              f"{r.get('src_zone')}->{r.get('dst_zone')}:{r.get('port')}/{str(r.get('proto') or 'tcp').lower()}  {r['reason']}",
              file=sys.stderr)

    intrusions = sum(1 for r in results if r["verdict"] == "intrusion")
    offlist = sum(1 for r in results if r["verdict"] != "sanctioned")
    print(f"patrol complete — {len(results)} connections, {offlist} off-list, {intrusions} intrusions",
          file=sys.stderr)
    if has_intrusions(results):
        return 1
    return 1 if (args.fail_on_blind and has_unknown_zones(results)) else 0


if __name__ == "__main__":
    raise SystemExit(main())
