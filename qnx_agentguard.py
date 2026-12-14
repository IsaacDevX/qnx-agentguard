#!/usr/bin/env python3
"""
QNX AgentGuard - Security Posture Analyzer for QNX 8.0 AI Agent Workloads
Host-based tool: parses QNX 8.0 mkifs buildfiles and secpol.txt,
scores the image, and maps findings to QNX controls and OWASP LLM06.
"""
from __future__ import annotations
import argparse
import json
import re
import sys
from dataclasses import dataclass, asdict, field
from pathlib import Path
from typing import List, Optional

DEDUCTIONS = {"CRITICAL": 25, "HIGH": 15, "MEDIUM": 8, "LOW": 3, "INFO": 0}

@dataclass
class Finding:
    id: str
    title: str
    severity: str
    file: str
    line: int
    evidence: str
    remediation: str
    qnx_control: str
    owasp: str
    mitre: str
    deduction: int

@dataclass
class Report:
    tool: str = "QNX AgentGuard"
    version: str = "1.0.0"
    qnx_version: str = "8.0"
    target: str = "Host-based analyzer for QNX 8.0 x86_64 QEMU reference images"
    score: int = 100
    grade: str = "A"
    findings: List[Finding] = field(default_factory=list)
    scanned_files: List[str] = field(default_factory=list)
    summary: str = ""

    def add(self, finding: Finding) -> None:
        self.findings.append(finding)

    def finalize(self) -> None:
        total = sum(f.deduction for f in self.findings)
        self.score = max(0, 100 - total)
        if self.score >= 90:
            self.grade = "A"
        elif self.score >= 80:
            self.grade = "B"
        elif self.score >= 70:
            self.grade = "C"
        elif self.score >= 60:
            self.grade = "D"
        else:
            self.grade = "F"
        self.summary = f"{len(self.findings)} findings, score {self.score}/100 ({self.grade})"


def make_finding(
    id_: str, title: str, severity: str, path: Path, line: int,
    evidence: str, remediation: str, qnx_control: str, owasp: str, mitre: str
) -> Finding:
    return Finding(
        id=id_, title=title, severity=severity, file=str(path), line=int(line),
        evidence=evidence.strip()[:300], remediation=remediation,
        qnx_control=qnx_control, owasp=owasp, mitre=mitre,
        deduction=DEDUCTIONS[severity],
    )


def scan_buildfile(path: Path, report: Report) -> None:
    report.scanned_files.append(str(path))
    if not path.exists():
        report.add(make_finding(
            "QNX-000", "QNX buildfile missing", "CRITICAL", path, 0,
            "File not found", "Provide a QNX 8.0 mkifs buildfile.",
            "mkifs buildfile", "LLM06 Excessive Agency", "AML.T0016"
        ))
        return

    lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
    for i, line in enumerate(lines, 1):
        low = line.lower()

        if re.search(r"\b(uid=0|gid=0)\b", low):
            report.add(make_finding(
                "QNX-001", "Service runs as root", "HIGH", path, i, line,
                "Use a non-root uid/gid and a least-privilege secpol type; call secpol_transition_type() after startup.",
                "mkifs [uid]/[gid], secpol_transition_type()",
                "LLM06 Excessive Agency", "AML.T0051"
            ))

        if "setuid" in low or "setgid" in low:
            report.add(make_finding(
                "QNX-002", "setuid/setgid privilege in buildfile", "HIGH", path, i, line,
                "Remove setuid/setgid; grant only required abilities in secpol.",
                "mkifs attributes, secpol ability",
                "LLM06 Excessive Agency", "AML.T0051"
            ))

        if re.search(r"\bmount\s+-uw\b", low):
            report.add(make_finding(
                "QNX-003", "Writable root filesystem", "HIGH", path, i, line,
                "Mount root read-only; use a writable data partition scoped to the agent.",
                "mkifs startup script, mount -r",
                "LLM06 Excessive Agency", "AML.T0016"
            ))

        if "ld_preload" in low or "ld_library_path" in low:
            report.add(make_finding(
                "QNX-004", "Dynamic linker injection risk", "HIGH", path, i, line,
                "Remove LD_PRELOAD/LD_LIBRARY_PATH from startup; use signed, fixed libraries.",
                "mkifs startup script, QNX dynamic linker",
                "LLM01 Prompt Injection", "AML.T0016"
            ))

        if re.search(r"\b(inetd|telnetd|sshd)\b", low):
            report.add(make_finding(
                "QNX-005", "Network daemon included", "MEDIUM", path, i, line,
                "Remove unused network daemons; expose only the agent's required channel.",
                "mkifs image content, io-sock",
                "LLM06 Excessive Agency", "AML.T0016"
            ))

        if re.search(r"\b(gdb|strace|debug)\b", low):
            report.add(make_finding(
                "QNX-006", "Debug tooling in production image", "MEDIUM", path, i, line,
                "Ship a production image without debug tools; use a separate debug build.",
                "mkifs image content",
                "LLM06 Excessive Agency", "AML.T0016"
            ))

        if "chmod 777" in low or "permissions=0777" in low:
            report.add(make_finding(
                "QNX-007", "World-writable permissions", "MEDIUM", path, i, line,
                "Use least-privilege permissions (e.g. 0750) and a dedicated service account.",
                "mkifs [permissions]",
                "LLM06 Excessive Agency", "AML.T0016"
            ))


def scan_secpol(path: Optional[Path], report: Report) -> None:
    if not path or not path.exists():
        report.add(make_finding(
            "SEC-000", "No QNX secpol supplied", "CRITICAL",
            Path(path) if path else Path("<none>"), 0,
            "secpol.txt not found",
            "Supply a QNX 8.0 secpol.txt compiled with secpolcompile and boot with --secpol=secure.",
            "secpol.txt, secpolcompile, --secpol=secure",
            "LLM06 Excessive Agency", "AML.T0016"
        ))
        return

    report.scanned_files.append(str(path))
    lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()

    for i, line in enumerate(lines, 1):
        low = line.lower()

        if re.match(r"^\s*allow\s+(\*|all)\b", low):
            report.add(make_finding(
                "SEC-001", "Wildcard allow rule", "CRITICAL", path, i, line,
                "Replace wildcard allow with explicit type-to-type and ability rules.",
                "secpol allow rule",
                "LLM06 Excessive Agency", "AML.T0051"
            ))
        elif re.search(r"\ballow\s+\S+\s+\*", low):
            report.add(make_finding(
                "SEC-002", "Wildcard target in allow rule", "CRITICAL", path, i, line,
                "Name only the required target types; never grant * target access.",
                "secpol allow rule",
                "LLM06 Excessive Agency", "AML.T0051"
            ))

        if "setuid" in low or "setgid" in low:
            report.add(make_finding(
                "SEC-003", "setuid/setgid ability granted", "HIGH", path, i, line,
                "Remove setuid/setgid abilities; use type transitions instead.",
                "secpol ability",
                "LLM06 Excessive Agency", "AML.T0051"
            ))

        if re.search(r"\bspawn\b", low):
            report.add(make_finding(
                "SEC-004", "spawn ability granted", "HIGH", path, i, line,
                "Remove spawn ability unless the agent must create processes; prefer a controlled launcher.",
                "secpol ability",
                "LLM06 Excessive Agency", "AML.T0051"
            ))

        if "network/connect" in low or "network/bind" in low:
            report.add(make_finding(
                "SEC-005", "Broad network ability", "MEDIUM", path, i, line,
                "Scope network abilities to specific endpoints or use a broker.",
                "secpol network ability",
                "LLM06 Excessive Agency", "AML.T0016"
            ))


def render_md(report: Report) -> str:
    out = [
        f"# {report.tool} v{report.version}",
        "",
        f"**QNX version:** {report.qnx_version}  ",
        f"**Target:** {report.target}  ",
        f"**Score:** {report.score}/100 ({report.grade})  ",
        f"**Summary:** {report.summary}",
        "",
        "## Findings",
        "",
        "| Severity | ID | Title | File:Line | Evidence | Remediation | QNX control | OWASP | MITRE |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    for f in report.findings:
        ev = f.evidence.replace("|", "\\|")[:120]
        out.append(
            f"| {f.severity} | {f.id} | {f.title} | `{f.file}:{f.line}` | `{ev}` | "
            f"{f.remediation} | {f.qnx_control} | {f.owasp} | {f.mitre} |"
        )
    if not report.findings:
        out.append("| - | - | No findings | - | - | - | - | - | - |")
    out += ["", "## Scanned files", ""]
    out += [f"- `{s}`" for s in report.scanned_files]
    return "\n".join(out) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description="QNX AgentGuard security posture analyzer")
    parser.add_argument("--buildfile", type=Path, default=Path("examples/insecure_buildfile"))
    parser.add_argument("--secpol", type=Path, default=Path("examples/insecure_secpol.txt"))
    parser.add_argument("--json", type=Path)
    parser.add_argument("--md", type=Path)
    parser.add_argument("--strict", action="store_true", help="exit 1 if score < 80")
    args = parser.parse_args()

    report = Report()
    scan_buildfile(args.buildfile, report)
    scan_secpol(args.secpol, report)
    report.finalize()

    print(f"{report.tool} v{report.version} | QNX {report.qnx_version} | {report.summary}")
    for f in report.findings:
        print(f"  [{f.severity}] {f.id} {f.title} ({f.file}:{f.line})")

    if args.json:
        args.json.parent.mkdir(parents=True, exist_ok=True)
        args.json.write_text(json.dumps(asdict(report), indent=2), encoding="utf-8")

    if args.md:
        args.md.parent.mkdir(parents=True, exist_ok=True)
        args.md.write_text(render_md(report), encoding="utf-8")

    return 1 if args.strict and report.score < 80 else 0


if __name__ == "__main__":
    raise SystemExit(main())