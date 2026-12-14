# QNX AgentGuard

**Host-based security posture analyzer for QNX 8.0 AI-agent workloads.**

QNX runs in 275 million vehicles and safety-critical systems. As AI agents are deployed on QNX, their images and security policies must be least-privilege. QNX AgentGuard parses a QNX 8.0 `mkifs` buildfile and `secpol.txt`, scores the image, and maps each finding to a QNX control and OWASP LLM06 (Excessive Agency).

## QNX connection

- **QNX version:** 8.0
- **Target:** QNX 8.0 x86_64 QEMU reference image (host-based analysis)
- **Toolchain:** Python 3.10+ for the analyzer; optional QNX SDP 8.0 host tools for cross-validation.
- **QNX-specific artifacts parsed:** `mkifs` buildfiles, `secpol.txt`, `procnto`, `io-sock`, `devc-ser8250`, `secpolcompile`, `--secpol=secure`, `secpol_transition_type()`.
- **Why host-based is eligible:** the hackathon’s Developer Tooling & Host Tools category explicitly allows host-based tools that build, test, analyze, or otherwise support software targeting QNX 8.0.

## Quick start

```bash
python qnx_agentguard.py --buildfile examples/insecure_buildfile --secpol examples/insecure_secpol.txt --md reports/insecure.md --json reports/insecure.json