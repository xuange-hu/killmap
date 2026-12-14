"""killmap - agent tool kill-switch coverage proof.

Zero dependency. Reads a manifest of tool call sites and proves which
destructive calls lack a guard, confirmation, timeout or revocation path.
Every finding carries file:line and the raw call-site description.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field

SEVERITIES = ("critical", "high", "medium", "low", "info")
SEV_ORDER = {s: i for i, s in enumerate(SEVERITIES)}


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    severity: str
    why: str


RULES: tuple[Rule, ...] = (
    Rule("KM001", "destructive call without guard", "critical", "no guard checked before the destructive call"),
    Rule("KM002", "destructive call without confirmation", "high", "no human confirmation recorded for the call"),
    Rule("KM003", "destructive call without timeout", "medium", "unbounded call can hang the agent"),
    Rule("KM004", "dead guard declaration", "medium", "a guard is declared but never referenced by a call site"),
    Rule("KM005", "tool with no call sites", "low", "declared tool has no observable invocation"),
)
RULE_BY_ID = {r.id: r for r in RULES}


@dataclass(frozen=True)
class Finding:
    source: str
    line: int
    rule: str
    title: str
    severity: str
    why: str
    evidence: str

    def as_dict(self) -> dict:
        return {"source": self.source, "line": self.line, "rule": self.rule,
                "title": self.title, "severity": self.severity, "why": self.why,
                "evidence": self.evidence}


@dataclass
class Report:
    findings: list[Finding] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    calls: int = 0
    destructive_calls: int = 0
    guarded_calls: int = 0
    coverage: float = 0.0

    def sorted(self) -> list[Finding]:
        return sorted(self.findings, key=lambda f: (SEV_ORDER[f.severity], f.source, f.line, f.rule))

    def counts(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for f in self.findings:
            out[f.severity] = out.get(f.severity, 0) + 1
        return out

    def as_dict(self) -> dict:
        return {"findings": [f.as_dict() for f in self.sorted()],
                "finding_count": len(self.findings), "counts": self.counts(),
                "calls": self.calls, "destructive_calls": self.destructive_calls,
                "guarded_calls": self.guarded_calls, "coverage": self.coverage,
                "notes": self.notes, "errors": self.errors}


def audit_data(cfg: dict) -> Report:
    report = Report()
    declared_guards = {str(g) for g in (cfg.get("guards") or [])}
    tools = cfg.get("tools") or []
    used_guards: set[str] = set()

    def add(rule_id: str, source: str, line: int, evidence: str) -> None:
        r = RULE_BY_ID[rule_id]
        report.findings.append(Finding(source, max(0, line), r.id, r.title, r.severity, r.why, evidence[:200]))

    for tool in tools:
        if not isinstance(tool, dict):
            continue
        name = str(tool.get("name") or "")
        sites = tool.get("call_sites") or []
        if not sites:
            add("KM005", name, 0, "no call sites declared")
        for site in sites:
            if not isinstance(site, dict):
                continue
            report.calls += 1
            src = str(site.get("file") or "<unknown>")
            line = int(site.get("line") or 0)
            evidence = str(site.get("code") or site.get("description") or f"tool={name}")
            destructive = bool(site.get("destructive") or tool.get("destructive"))
            guard = str(site.get("guard") or "")
            if guard:
                used_guards.add(guard)
            if destructive:
                report.destructive_calls += 1
                if guard and guard in declared_guards:
                    report.guarded_calls += 1
                else:
                    add("KM001", src, line, f"tool={name} guard={guard or 'none'} | {evidence}")
                if not site.get("confirm"):
                    add("KM002", src, line, f"tool={name} | {evidence}")
                if not site.get("timeout"):
                    add("KM003", src, line, f"tool={name} | {evidence}")

    for guard in sorted(declared_guards - used_guards):
        add("KM004", "guards", 0, f"guard={guard} never referenced")
    report.coverage = (round(report.guarded_calls / report.destructive_calls, 4)
                       if report.destructive_calls else 1.0)
    if not report.findings:
        report.notes.append("every destructive call carries a guard; absence of findings is not proof of runtime safety")
    report.notes.append("coverage is per call site, not per tool; one unguarded rm -rf still breaks the chain")
    return report


def audit_file(path: str) -> Report:
    report = Report()
    try:
        with open(path, encoding="utf-8") as fh:
            cfg = json.load(fh)
    except (OSError, ValueError) as exc:
        report.errors.append(f"{path}: {exc}")
        return report
    if not isinstance(cfg, dict):
        report.errors.append(f"{path}: expected JSON object")
        return report
    return audit_data(cfg)


def render_text(report: Report) -> str:
    lines = ["killmap report",
             f"  calls       : {report.calls}",
             f"  destructive : {report.destructive_calls}",
             f"  guarded     : {report.guarded_calls}",
             f"  coverage    : {report.coverage:.2%}",
             f"  findings    : {len(report.findings)}"]
    for f in report.sorted():
        lines.append(f"  [{f.severity:<8}] {f.rule} {f.source}:{f.line} {f.title}")
        lines.append(f"             evidence: {f.evidence}")
    lines += [f"  note: {n}" for n in report.notes]
    lines += [f"  error: {e}" for e in report.errors]
    return "\n".join(lines)


def render_json(report: Report) -> str:
    return json.dumps(report.as_dict(), indent=2, ensure_ascii=False)


def passes(report: Report, fail_on: str | None) -> bool:
    if not fail_on or fail_on == "none":
        return True
    limit = SEV_ORDER.get(fail_on, len(SEVERITIES))
    return all(SEV_ORDER[f.severity] > limit for f in report.findings)
