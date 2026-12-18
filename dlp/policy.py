"""Decide what happens to a transmission: allow, log, warn or block."""
import json
from collections import Counter
from pathlib import Path

RANK = {"allow": 0, "log": 1, "warn": 2, "block": 3}
TRUST = ["internal", "partner", "external", "blocked"]

class Policy:
    def __init__(self, path=None):
        self.cfg = json.loads(Path(path or Path(__file__).with_name("policy.json")).read_text())

    def classify(self, address):
        domain = address.rsplit("@", 1)[-1].lower().rstrip(".") if "@" in address else ""
        for kind in ("blocked", "internal", "partner"):   # exact match: no look-alike subdomains
            if domain in self.cfg[f"{kind}_domains"]:
                return kind
        return "external"

    def decide(self, findings, unreadable, recipients):
        # the least trusted recipient sets the rules for the whole message
        dest = max((self.classify(a) for a in recipients), key=TRUST.index, default="external")
        action, reasons, severity = "allow", [], 0
        if dest == "blocked":
            return "block", dest, ["destination domain is blocked"], 0
        for label, count in sorted(Counter(f.label for f in findings).items()):
            rule = self.cfg["labels"][label]
            bulk = count >= self.cfg["bulk_threshold"]
            chosen, level = rule[dest], rule["severity"]
            if bulk:
                level = max(level, rule.get("bulk_severity", level))
                if dest != "internal":
                    chosen = max(chosen, rule.get("bulk", chosen), key=RANK.get)
            severity = max(severity, level)
            action = max(action, chosen, key=RANK.get)
            reasons.append(f"{count} x {label}{' (bulk)' if bulk else ''}: {chosen}")
        for problem in unreadable:
            if self.cfg["block_unreadable"][dest]:
                action = "block"
            else:
                action = max(action, "warn", key=RANK.get)
            severity = max(severity, self.cfg["encrypt_min_severity"])
            reasons.append(f"not inspected - {problem}")
        return action, dest, reasons, severity
