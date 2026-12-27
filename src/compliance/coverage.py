"""
What a scan says about each compliance control.

failing      A finding maps to the control.
passing      At least one check for it passed, and none was left unfinished.
not_tested   Its checks did not apply, failed, or lacked a login or leave to call tools.
not_covered  The scanner has no check for it.
"""

import sys
from pathlib import Path
from typing import Any, Dict, Iterable, Optional

sys.path.insert(0, str(Path(__file__).parent.parent))
from compliance.frameworks import (
    ISO27001_CONTROLS,
    MITRE_ATTCK_TECHNIQUES,
    NIST_800_53_CONTROLS,
    NIST_CSF_CONTROLS,
    PCI_DSS_CONTROLS,
    SOC2_CONTROLS,
)
from compliance.mapper import ComplianceMapper

FRAMEWORK_CONTROLS: Dict[str, dict] = {
    "ISO27001": ISO27001_CONTROLS,
    "NIST_CSF": NIST_CSF_CONTROLS,
    "NIST_800_53": NIST_800_53_CONTROLS,
    "MITRE_ATTCK": MITRE_ATTCK_TECHNIQUES,
    "PCI_DSS": PCI_DSS_CONTROLS,
    "SOC2": SOC2_CONTROLS,
}

FRAMEWORK_NAMES = {
    "ISO27001": "ISO/IEC 27001:2022",
    "NIST_CSF": "NIST Cybersecurity Framework 2.0",
    "NIST_800_53": "NIST SP 800-53 Rev. 5",
    "MITRE_ATTCK": "MITRE ATT&CK",
    "PCI_DSS": "PCI DSS 4.0.1",
    "SOC2": "SOC 2 Type II",
}


def framework_coverage(
    results: Iterable[Any],
    mapper: Optional[ComplianceMapper] = None,
    frameworks: Iterable[str] = (),
) -> Dict[str, dict]:
    """
    Sort every control of each framework into failing, passing, not_tested or
    not_covered, given the CheckResults of a scan.

    ``score`` is the share of passing controls among those with a verdict, or
    None when no control has one.
    """
    mapper = mapper or ComplianceMapper()
    results = list(results)
    findings = [v for r in results for v in r.findings]

    # (framework, control id) → the checks and the finding IDs that speak to it
    checks: Dict[tuple, list] = {}
    triggers: Dict[tuple, set] = {}
    for result in results:
        for vuln_id in result.ids:
            for framework, controls in mapper.mappings.get(vuln_id, {}).items():
                for control in controls:
                    key = (framework.value, control.id)
                    checks.setdefault(key, []).append(result)
                    triggers.setdefault(key, set()).add(vuln_id)

    report = {}
    for name in frameworks or FRAMEWORK_CONTROLS:
        groups: Dict[str, list] = {
            "passing": [], "failing": [], "not_tested": [], "not_covered": []
        }
        for control in FRAMEWORK_CONTROLS[name].values():
            key = (name, control.id)
            entry = {
                "id": control.id,
                "name": control.name,
                "category": control.category,
                "description": control.description,
            }
            relevant = checks.get(key, [])
            hits = [v.title for v in findings if v.id in triggers.get(key, ())]
            if not relevant:
                groups["not_covered"].append(entry)
            elif hits:
                groups["failing"].append({**entry, "triggered_by": hits})
            elif any(r.status == "passed" for r in relevant) and not any(
                r.incomplete for r in relevant
            ):
                groups["passing"].append(entry)
            else:
                reasons = sorted({f"{r.title}: {r.reason}" for r in relevant if r.reason})
                groups["not_tested"].append({**entry, "reasons": reasons})

        judged = len(groups["passing"]) + len(groups["failing"])
        report[name] = {
            "name": FRAMEWORK_NAMES[name],
            "score": round(len(groups["passing"]) / judged * 100) if judged else None,
            "total": len(FRAMEWORK_CONTROLS[name]),
            "controls": groups,
            **{group: len(entries) for group, entries in groups.items()},
        }
    return report
