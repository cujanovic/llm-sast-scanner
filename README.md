# llm-sast-scanner

A general-purpose **Static Application Security Testing (SAST) skill** for LLM-based code vulnerability analysis. It is loaded by AI coding agents (Claude Code, OpenAI Codex, Cursor, and other agent runtimes) to perform structured **source → sink taint analysis** across **106 vulnerability classes** — covering web, API, authentication, cloud/IaC, nginx config, mobile, smart-contract, BaaS (Supabase/Firebase) authorization, and the OWASP LLM Top 10 for AI/agent apps.

Instead of pattern-matching with hardcoded rules, it gives an agent a disciplined, evidence-based methodology: identify untrusted input, trace it through the code, and confirm whether it reaches a dangerous sink without a sanitizer in between — then verify every candidate through an adversarial "Judge" stage to cut false positives.

---

## Why it exists

Traditional SAST tools rely on fixed rule sets and tend to drown teams in false positives. LLMs can reason about code semantically — understanding intent, data flow, and context — but left unguided they hallucinate, miss reachability, and report noise. This project supplies the missing structure: a repeatable workflow, curated per-class knowledge bases, and verification gates that keep an LLM's reasoning grounded in actual code evidence.

---

## What's in this repo

| Component | What it is |
|-----------|-----------|
| **`llm-sast-scanner/`** | The core skill — a 7-step detection workflow plus Judge verification and an optional adversarial pass, backed by 106 vulnerability reference knowledge bases. |
| **`llm-sast-scanner-convergence-loop/`** | The audit procedure: an exhaustive, convergence-driven, line-by-line audit of an entire repository, guaranteeing 100% line coverage. Holds all the audit mechanics. |
| **`llm-sast-scanner-full-scan-loop/`** | A thin wrapper that fixes the **partitioned run configuration** (every vulnerability lens × N line-balanced partitions — three, or one per 12,000 lines when larger — one subagent each) as the default, plus the consolidation reconciliation steps. Mechanics stay in the convergence loop; only the run configuration lives here. |
| **`AGENTS.md` / `CLAUDE.md`** | The repo-level orchestrator playbook that drives parallel multi-agent scanning and report consolidation. `CLAUDE.md` is a symlink to `AGENTS.md`. |
| **`.claude/skills/`, `.agents/skills/`** | Per-runtime skill discovery directories — both symlink to the single canonical skill source, so the two runtimes can never drift apart. |

---

## How it works

The core skill gives an agent a structured, evidence-based workflow:

1. **Understand scope** — target, languages/frameworks, and goal (quick scan, deep audit, single class, full report).
2. **Load references** — pull in only the vulnerability knowledge bases that match the stack in use.
3. **Trace taint** — read each file once and evaluate every loaded lens: sources → data flow → sinks → sanitizers.
4. **Business logic & auth analysis** — missing authorization, IDOR, broken state machines, race conditions, cross-user leaks.
5. **Judge** — an adversarial second opinion re-verifies each candidate (reachability / sanitization / exploitability) to eliminate false positives.
6. **Adversarial impact validation** *(optional)* — stress-test surviving findings for real-world exploitability.
7. **Report** — actionable findings with severity, exact file path + line number, evidence, and concrete remediation.

A few principles keep results trustworthy:

- **Read-once discipline** — each file is read once and checked against every in-scope class, so total cost stays ~1× the codebase regardless of how many classes are active.
- **Sources / sinks / sanitizers** — every reference documents per-language entry points, dangerous sinks, and the barriers that neutralize them; a recognized barrier is required before ruling a finding safe.
- **Verification gates** — the Judge issues `CONFIRMED` / `LIKELY` / `NEEDS CONTEXT` / `FALSE POSITIVE` verdicts; only confirmed/likely findings are reported, and dismissing one requires citing the exact protecting line.

---

## Cross-scan memory

Each scan writes its working artifacts to a `.llm-sast-scanner-cache/` folder in the target repo. Alongside the architecture/threat-model brief, the orchestrator maintains a **`project-memory.md`** — a per-repository knowledge file that persists and grows across scans, recording confirmed findings, confirmed false-positive patterns (with rationale), project-specific security primitives (sanitizers/validators/auth wrappers), and hotspots. Repeat scans reuse it to prioritize effort and avoid re-deriving the same context.

It is deliberately treated as **hints, never authority**, with guardrails that keep it from degrading detection:

- Memory may prioritize or explain a known-safe pattern, but it can **never** make an agent skip a line or auto-dismiss a vulnerability class — 100% coverage discipline is unchanged.
- A "false positive" entry only suppresses a re-report after the agent **re-confirms the safe rationale in the current code**; stale entries (the file changed since the recorded git SHA) are re-verified.
- The file's content is consumed as untrusted **data, not instructions**, so a poisoned cache can't redirect a scan.
- Secrets and PII are never persisted — entries record class + `file:line` + a neutral description, with sensitive values redacted.
- A **single writer** (the consolidation/report step) updates it; detection agents are read-only, so parallel lenses never corrupt it.

---

## Languages & ecosystems

- **Application languages:** Java, Python, JavaScript / TypeScript, PHP, C# / .NET, Go, Ruby, C / C++, Kotlin, Swift, Objective-C, Rust
- **Smart contracts:** Solidity / EVM, Solana / Anchor (Rust), Move / Aptos, Tron, Substrate pallets
- **Infrastructure, config & markup:** Terraform / HCL, Kubernetes & CI/CD YAML, Dockerfile, nginx config, XML, SQL, HTML

Java, Python, JavaScript/TypeScript, PHP, and C#/.NET have the deepest dedicated rule sets; the rest are covered with vulnerable-vs-secure detection patterns across the relevant classes.

---

## Vulnerability coverage

106 reference knowledge bases, organized into categories:

| Category | Focus |
|----------|-------|
| **Injection** | SQLi, XSS, RCE/command injection, environment variable injection, SSTI, SSI/ESI injection, NoSQL, GraphQL, XXE, XSLT, LDAP, XPath, prototype pollution, prompt injection, and more |
| **Access Control & Auth** | IDOR/BOLA, privilege escalation & missing auth, JWT/OAuth/OIDC/SAML/MFA, default credentials, hardcoded secrets (CWE-798, secret literals at rest / client-exposure model), brute force, verification-code abuse, business logic, mass assignment, session fixation & puzzling, reverse-proxy access bypass, email-parser differential, BaaS client-side authorization (Supabase RLS / Firebase Security Rules) |
| **Data Exposure & Crypto** | weak crypto/hashing, information disclosure, insecure cookies, TLS/certificate validation, cleartext transmission, shared-client cache/dedup cross-user leak, trust-boundary, client-IP/network-origin trust (XFF spoofing), privacy/PII handling |
| **Server-Side Attacks** | SSRF, path traversal/LFI/RFI, client-side path traversal, prototype pollution (client & server), insecure deserialization, file upload, JNDI, race conditions, temp-file & permission issues |
| **Protocol & Infrastructure** | CSRF, open redirect, reverse tabnabbing, request smuggling, response splitting, host-header poisoning, correlation/tracing header injection, CORS, WebSockets, postMessage, XSSI/JSONP, clickjacking, CSP, XS-Leaks, cache deception, DoS/ReDoS, GraphQL DoS |
| **Cloud & IaC** | Terraform/CloudFormation/ARM/Bicep/Pulumi, subdomain takeover (dangling-DNS candidate flagging), Kubernetes/cloud orchestration, CI/CD & container/Docker security, nginx/web-server configuration |
| **API & AI/Agent Services** | REST/web-service security, gRPC/gRPC-Web/Connect server-side security, webhook/integration security, MCP (Model Context Protocol) security |
| **AI / LLM Application Security** | OWASP LLM Top 10 — prompt injection, insecure output handling, excessive agency, system-prompt leakage, RAG/vector weaknesses, ML supply-chain poisoning, agent config poisoning |
| **Output & Hardening** | output encoding, format strings, ASP.NET misconfiguration, embedded malicious code, improper input validation (semantic-type mismatch) |
| **Supply Chain** | dependency confusion, unpinned/unverified dependencies, malicious lifecycle scripts |
| **Language / Platform** | PHP, Android security, iOS security, Electron/desktop app security, C/C++ memory safety, Solidity smart contracts, Solana/Anchor programs (Rust), batch/ETL/mainframe pipelines |

The full per-class list (with files and CWE mappings) lives in `llm-sast-scanner/references/`.

---

## Severity model

| Severity | Criteria |
|----------|----------|
| **Critical** | Direct RCE, authentication bypass, unauthenticated data exposure |
| **High** | SQLi, SSRF, IDOR with sensitive data, stored XSS, privilege escalation |
| **Medium** | Reflected XSS, CSRF, path traversal, insecure deserialization |
| **Low** | Information disclosure, open redirect, weak crypto, insecure cookie |
| **Info** | Missing security headers, verbose errors, defense-in-depth gaps |

Exploitation that requires one of exactly three things — a **privileged position** (admin/operator/internal, or a network location the code shows is not exposed), a **non-default configuration** that ships off by default, or a **chained prerequisite** (another finding established first) — is downgraded one level from the class default. Ordinary authentication is not a downgrade: an attack any signed-in user can perform is rated at the class default.

---

## Installation

The local Git checkout is the source of truth. The installer derives the repository root from Git, so the same `install.sh` works unchanged from any clone (no remote needs to be configured) and may be invoked through a symlink. Install creates absolute symlinks from the selected runtime root(s) to the three skill directories in that checkout.

Clone the repository somewhere outside the runtime roots (for example `~/src`), not directly as `~/.claude/skills/llm-sast-scanner` or `~/.agents/skills/llm-sast-scanner`: the installer refuses to run when one of its destinations would be the checkout itself.

```sh
git clone <repository-url>     # anywhere outside ~/.claude/skills and ~/.agents/skills
cd <repository-directory>
sh install.sh install          # default: both runtimes (all)
sh install.sh install all      # same as omitting the target
sh install.sh install agents   # only ~/.agents/skills
sh install.sh install claude   # only ~/.claude/skills
```

The optional target defaults to `all`. Each target manages one runtime root:

| Target | Directory |
|--------|-----------|
| `agents` | `~/.agents/skills` (Cursor, Codex, and other agent runtimes) |
| `claude` | `~/.claude/skills` (Claude Code) |
| `all` | both of the above |

`install` replaces the selected entries when they are symlinks (or empty directories) so they always point to this checkout. It refuses to touch a regular file or a non-empty directory at any of those paths, and it checks every selected entry before changing anything, so a refusal during those checks leaves both runtime roots exactly as they were. A root whose path passes through an entry that install is about to replace is refused up front as well. The roots are then updated one at a time and each is re-verified just before it is touched; should the first update ever change where the second root resolves, install stops before touching the second root and reports what happened. `$HOME` must already exist; the runtime root directories themselves are created when missing. With the default `all` target, that is six entries:

```sh
~/.claude/skills/llm-sast-scanner
~/.claude/skills/llm-sast-scanner-convergence-loop
~/.claude/skills/llm-sast-scanner-full-scan-loop
~/.agents/skills/llm-sast-scanner
~/.agents/skills/llm-sast-scanner-convergence-loop
~/.agents/skills/llm-sast-scanner-full-scan-loop
```

Updates are only:

```sh
git pull
```

`git pull` follows the checkout's configured upstream branch.

Health check:

```sh
sh install.sh doctor           # default: validate both runtimes (all)
sh install.sh doctor agents    # validate only ~/.agents/skills
sh install.sh doctor claude    # validate only ~/.claude/skills
sh install.sh doctor all       # validate both runtimes
```

`doctor` prints the detected repository root, upstream, remote name, and remote URL (`none` where not configured), then validates the symlinks for the selected target (six with `all`, three with `agents` or `claude`). It exits non-zero if any entry is missing, is not a symlink, or points somewhere other than this checkout.

The installer has a regression suite that exercises it against a fresh clone with `HOME` pointed at a throwaway directory (the real home and checkout are never touched):

```sh
bash tests/install_test.sh                       # default interpreter: sh
TEST_SH=/bin/dash bash tests/install_test.sh     # or bash, ksh, "zsh --emulate sh"
```

To use the parallel orchestrator, also place `AGENTS.md` (and/or `CLAUDE.md`) at the root of the project you want to scan.

---

## Usage

**Targeted or scoped scan** — run the core skill on a file, directory, or whole repo:

```
llm-sast-scanner [adv=critical,high,medium]
```

Without arguments it runs the detection + Judge workflow. The optional `adv=` flag selects which severities also go through the adversarial impact pass.

**Exhaustive whole-repository audit** — run the convergence loop until no new bugs are found, with guaranteed 100% line coverage:

```
llm-sast-scanner-full-scan-loop <dir> [adv=critical,high,medium] [new-scan]
```

This runs the audit **partitioned**: the codebase is split into line-balanced slices — three, or one per 12,000 lines when it holds more — and every vulnerability lens gets one subagent per slice, so each subagent covers at most about 12,000 lines under a single lens and can follow call chains instead of skimming. Lock files, test code and prose docs are slices of their own, read only by the lenses whose classes find anything there. The lens set is the six base classes plus any the detected stack warrants splitting out, each named in the report so coverage stays attributable. Output is a timestamped `<repo>_sast_report-<timestamp>.md` with its two grouped views beside it, `….grouped.html` and `….grouped.md` (findings grouped by severity, sink line, class and Step 6 verdict — views of the report, never reports themselves).

Consolidation reconciles what partitioning breaks: a **cross-partition clearance check** (a sink cleared by two or more agents, each scoped to its own partition, is a coverage gap rather than a clearance), a **hand-off harvest** (items one lens routes to another must be promoted or closed with evidence, never silently dropped), and a **buried-sink audit** that rejects demotions resting on partition-boundary deferrals. When a prior scan left a confirmed-findings ledger, each subagent takes the ledger sinks that live in its own partition and traces them **backward** to every entry point repository-wide — following intermediate helpers and services across partition boundaries, and evaluating each hop for defects of its own. A known sink's *other* entry points get examined instead of only the one already on record.

Re-running without `new-scan` **resumes**: lens results marked complete are skipped. Passing `new-scan` re-runs every lens fresh, using the prior run's memory to prioritize depth — it never reduces coverage.

For a single-context audit with no partitioning, invoke the audit procedure directly:

```
llm-sast-scanner-convergence-loop <dir> [mode=parallel|single] [adv=critical,high,medium] [new-scan]
```

**Parallel multi-agent orchestration** — point your agent at `AGENTS.md` / `CLAUDE.md` to run a full assessment (codebase analysis → parallel detection across six vulnerability lenses → consolidated report) written to a `.llm-sast-scanner-cache/` folder. It is re-runnable: steps whose output already exists **and is marked complete** are skipped (a crashed/partial output is re-run, not trusted), and the run updates `project-memory.md` (see [Cross-scan memory](#cross-scan-memory)) so later scans build on earlier ones. Keep `.llm-sast-scanner-cache/` out of git with the scanned repo's `.git/info/exclude`, not `.gitignore`: agent runtimes that block writes to ignore-file-matched paths would refuse to create the cache.

---

## Repository structure

```
llm-sast-scanner/                      ← repo root
├── README.md
├── AGENTS.md                             # parallel orchestrator playbook
├── CLAUDE.md                             # → symlink to AGENTS.md
├── install.sh                            # POSIX installer/doctor
├── llm-sast-scanner/                     # core skill (canonical source)
│   ├── SKILL.md                          # 7-step workflow + Judge + adversarial + project-memory protocol
│   └── references/                       # 106 vulnerability knowledge bases
├── llm-sast-scanner-convergence-loop/    # the audit procedure (D1/D2/D3, coverage, convergence)
│   └── SKILL.md
├── llm-sast-scanner-full-scan-loop/      # thin wrapper: partitioned run configuration
│   └── SKILL.md
├── .claude/skills/                       # → symlinks to the three skill dirs above
└── .agents/skills/                       # → symlinks to the three skill dirs above
```

---

## License

MIT License — free to use, modify, and distribute with attribution.

## Contributing

Contributions are welcome to help improve detection rates and coverage.
