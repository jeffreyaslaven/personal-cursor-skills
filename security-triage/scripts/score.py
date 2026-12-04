#!/usr/bin/env python3
"""Score findings with the OWASP Risk Rating rubric used by /security-triage.

Usage: python3 -I score.py "<ID> <opportunity> <ease> <impact>" ...
  One quoted group per finding. Use OWASP's own option values:
    opportunity: 9 no access, 7 some access (any account), 4 special access (a role,
                 a secret not in the repo), 0 full access (admin, the server)
    ease:        9 automated tools, 5 easy (one crafted request), 3 difficult (a victim
                 acts, a race, a chain of steps), 1 theoretical
    impact:      the worst of confidentiality, integrity, availability:
                 9, 7, 6, 5, 3, 2 or 1 (see the skill's How to score)
Example: python3 -I score.py "1 7 5 9" "2 9 5 7"

Pure arithmetic: reads no files, runs nothing, makes no network calls.
"""

import sys

OPPORTUNITY = {0, 4, 7, 9}
EASE = {1, 3, 5, 9}
IMPACT = {1, 2, 3, 5, 6, 7, 9}
MATRIX = {  # (impact level, likelihood level) -> risk, from OWASP's overall severity table
    ("HIGH", "LOW"): "Medium", ("HIGH", "MEDIUM"): "High", ("HIGH", "HIGH"): "Critical",
    ("MEDIUM", "LOW"): "Low", ("MEDIUM", "MEDIUM"): "Medium", ("MEDIUM", "HIGH"): "High",
    ("LOW", "LOW"): "Note", ("LOW", "MEDIUM"): "Low", ("LOW", "HIGH"): "Medium",
}


def level(value: float) -> str:
    return "LOW" if value < 3 else "MEDIUM" if value < 6 else "HIGH"


def score(opportunity: int, ease: int, impact: int) -> tuple[float, str, str, str]:
    likelihood = (opportunity + ease) / 2
    return likelihood, level(likelihood), level(impact), MATRIX[(level(impact), level(likelihood))]


def main() -> int:
    groups = sys.argv[1:]
    if not groups:
        print(__doc__.strip())
        return 2
    status = 0
    for group in groups:
        parts = group.replace(",", " ").split()
        try:
            ident, opp, ease, imp = parts[0], int(parts[1]), int(parts[2]), int(parts[3])
        except (IndexError, ValueError):
            print(f"{group!r}: need '<ID> <opportunity> <ease> <impact>', for example '1 7 5 9'")
            status = 1
            continue
        bad = [name for name, value, allowed in (("opportunity", opp, OPPORTUNITY), ("ease", ease, EASE),
                                                 ("impact", imp, IMPACT)) if value not in allowed]
        if bad:
            print(f"#{ident}: {', '.join(bad)} is not an OWASP option value; see the usage above")
            status = 1
            continue
        lk, l_level, i_level, risk = score(opp, ease, imp)
        print(f"#{ident} {risk} = L {l_level} {lk:g} (Opportunity {opp}, Ease {ease}) x I {i_level} {imp}")
    return status


if __name__ == "__main__":
    sys.exit(main())
