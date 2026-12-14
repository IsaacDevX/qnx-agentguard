# QNX AgentGuard v1.0.0

**QNX version:** 8.0  
**Target:** Host-based analyzer for QNX 8.0 x86_64 QEMU reference images  
**Score:** 0/100 (F)  
**Summary:** 13 findings, score 0/100 (F)

## Findings

| Severity | ID | Title | File:Line | Evidence | Remediation | QNX control | OWASP | MITRE |
|---|---|---|---|---|---|---|---|---|
| HIGH | QNX-003 | Writable root filesystem | `examples\insecure_buildfile:3` | `mount -uw /` | Mount root read-only; use a writable data partition scoped to the agent. | mkifs startup script, mount -r | LLM06 Excessive Agency | AML.T0016 |
| MEDIUM | QNX-005 | Network daemon included | `examples\insecure_buildfile:6` | `inetd &` | Remove unused network daemons; expose only the agent's required channel. | mkifs image content, io-sock | LLM06 Excessive Agency | AML.T0016 |
| MEDIUM | QNX-005 | Network daemon included | `examples\insecure_buildfile:7` | `sshd &` | Remove unused network daemons; expose only the agent's required channel. | mkifs image content, io-sock | LLM06 Excessive Agency | AML.T0016 |
| HIGH | QNX-004 | Dynamic linker injection risk | `examples\insecure_buildfile:8` | `export LD_PRELOAD=/tmp/libagent.so` | Remove LD_PRELOAD/LD_LIBRARY_PATH from startup; use signed, fixed libraries. | mkifs startup script, QNX dynamic linker | LLM01 Prompt Injection | AML.T0016 |
| HIGH | QNX-001 | Service runs as root | `examples\insecure_buildfile:12` | `[uid=0]` | Use a non-root uid/gid and a least-privilege secpol type; call secpol_transition_type() after startup. | mkifs [uid]/[gid], secpol_transition_type() | LLM06 Excessive Agency | AML.T0051 |
| HIGH | QNX-001 | Service runs as root | `examples\insecure_buildfile:13` | `[gid=0]` | Use a non-root uid/gid and a least-privilege secpol type; call secpol_transition_type() after startup. | mkifs [uid]/[gid], secpol_transition_type() | LLM06 Excessive Agency | AML.T0051 |
| MEDIUM | QNX-007 | World-writable permissions | `examples\insecure_buildfile:14` | `[permissions=0777]` | Use least-privilege permissions (e.g. 0750) and a dedicated service account. | mkifs [permissions] | LLM06 Excessive Agency | AML.T0016 |
| HIGH | SEC-003 | setuid/setgid ability granted | `examples\insecure_secpol.txt:5` | `setuid` | Remove setuid/setgid abilities; use type transitions instead. | secpol ability | LLM06 Excessive Agency | AML.T0051 |
| HIGH | SEC-003 | setuid/setgid ability granted | `examples\insecure_secpol.txt:6` | `setgid` | Remove setuid/setgid abilities; use type transitions instead. | secpol ability | LLM06 Excessive Agency | AML.T0051 |
| MEDIUM | SEC-005 | Broad network ability | `examples\insecure_secpol.txt:7` | `network/connect` | Scope network abilities to specific endpoints or use a broker. | secpol network ability | LLM06 Excessive Agency | AML.T0016 |
| MEDIUM | SEC-005 | Broad network ability | `examples\insecure_secpol.txt:8` | `network/bind` | Scope network abilities to specific endpoints or use a broker. | secpol network ability | LLM06 Excessive Agency | AML.T0016 |
| HIGH | SEC-004 | spawn ability granted | `examples\insecure_secpol.txt:9` | `spawn` | Remove spawn ability unless the agent must create processes; prefer a controlled launcher. | secpol ability | LLM06 Excessive Agency | AML.T0051 |
| CRITICAL | SEC-002 | Wildcard target in allow rule | `examples\insecure_secpol.txt:11` | `allow agent_t *;` | Name only the required target types; never grant * target access. | secpol allow rule | LLM06 Excessive Agency | AML.T0051 |

## Scanned files

- `examples\insecure_buildfile`
- `examples\insecure_secpol.txt`
