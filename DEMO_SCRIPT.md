# Demo Script (3 minutes)

1. Show README.md. State: QNX runs in 275 million vehicles; AI agents on QNX need least-privilege configuration. QNX AgentGuard is a host-based analyzer for QNX 8.0 mkifs buildfiles and secpol.txt.
2. Run the insecure example. Show score 0/100 (F) and 13 findings.
3. Open reports/insecure.md. Point to QNX controls: mkifs [uid]/[gid], secpol_transition_type(), secpol allow rule, mount -r, io-sock, secpol abilities.
4. Run the hardened example. Show score 100/100 (A), 0 findings.
5. Show qnx_agentguard.py and examples/. Note: zero third-party dependencies, runs on Windows/Linux, CI-ready with --strict.
6. Close with repo link and QNX 8.0 host-tool eligibility.