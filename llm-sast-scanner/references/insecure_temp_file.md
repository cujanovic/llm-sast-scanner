---
name: insecure_temp_file
version: "0.3"
description: Insecure temporary file creation — predictable names, race windows, world-readable paths (CWE-377)
---

# Insecure Temporary File (CWE-377)

Temporary files created with predictable names, split create/open steps, or permissive modes in shared directories (`/tmp`, `os.tmpdir()`) let attackers pre-create or swap files between name generation and use. On web servers this can expose uploaded content, poison config snippets written to temp paths, or — in worst cases — enable local code execution when another process executes a replaced file.

## Source → Sink Pattern

**Sources**:
- Python: calls to `tempfile.mktemp`, `os.tmpnam`, `os.tempnam` (name-only APIs)
- JavaScript: `os.tmpdir()` return value; string literals matching `/tmp/%`
- C/C++: `tmpnam`, `tmpnam_s`, `tmpnam_r` without nearby `mkstemp`/`mktemp`/`mkdtemp`

**Sinks**:
- Python: any use site of deprecated name-only temp functions (the call itself is the finding)
- JavaScript: `fs.open`/`openSync`/`writeFile`/`writeFileSync`/`outputFile*` paths under the OS temp dir **without** a secure `mode` (no mode or mode with low six bits set — not `0o600`-class)
- C/C++: `fopen("/tmp/name.tmp", "w")` after predictable name; `tmpnam` then separate `fopen`

## Vulnerable Conditions

- **Name-then-open race**: `filename = mktemp(); open(filename, "w")` — attacker creates symlink/file between calls
- **SSRF fetch into a predictable temp**: a URL-download helper that writes the response to a guessable `0666` temp without `O_EXCL`/`O_NOFOLLOW` lets a local attacker pre-plant a symlink the fetch then follows — the write is driven by a server-side fetch (see the disk-spill section in `ssrf.md`)
- **Predictable paths**: `path.join(os.tmpdir(), "test-" + Date.now() + ".txt")` — guessable, no exclusive create
- **World-accessible temp dir defaults**: files in `/tmp` readable/writable by other users unless mode restricted
- **Missing secure mode on Node `fs` calls**: no `mode: 0o600` (or equivalent) when writing under tmpdir
- **C `tmpnam` without atomic create**: name returned but file not opened exclusively (`mkstemp`/`mkdtemp` not paired)

## Safe Patterns

- Python: `tempfile.NamedTemporaryFile`, `TemporaryFile`, or `mkstemp` — open atomically with restrictive permissions
- JavaScript: `tmp.fileSync()` from the `tmp` npm package — private file, exclusive creation
- Node `fs`: if writing under tmpdir manually, pass `mode: 0o600` (secure mode — lowest six bits all zero)
- C/C++: `mkstemp` on `"/tmp/name.XXXXXX"` template, then `fdopen`; avoid `tmpnam` + separate `fopen`
- Prefer private app-specific directories with strict ownership over world-writable `/tmp` for secrets

## Sanitizers / Barriers

Commonly affected languages: Python, JavaScript, C/C++. Java, Go, C#, Ruby, and Rust require manual review for `File.createTempFile`, `Files.createTempFile`, and similar APIs.

**JavaScript (insecure temporary file)**
- **Source**: `os.tmpdir()`; `/tmp/...` string literals
- **Sink**: file-open calls (`open`, `writeFile`, `outputJson`, etc.) on paths tainted from tmpdir without secure mode
- **Sanitizer**: non-first leaf in string concatenation (`NonFirstStringConcatLeaf`); `path.join` arguments after index 0
- **Secure mode**: integer mode where lowest six bits are all zero (e.g. `0o600`)

**Python (insecure temporary file)**
- Direct detection of deprecated APIs — no taint flow; replacement with `NamedTemporaryFile`/`TemporaryFile` is the fix

**C/C++ (insecure filename generation)**
- **SAFE pairing**: `tmpnam` in same control-flow region as `mktemp`, `mkstemp`, `mkstemps`, or `mkdtemp`

## Language Patterns

### Python

**VULN**:
```python
filename = mktemp()
with open(filename, "w+") as f:
    f.write(results)
```

**SAFE**:
```python
with NamedTemporaryFile(mode="w+", delete=False) as f:
    f.write(results)
```

### JavaScript / Node

**VULN**:
```javascript
const file = path.join(os.tmpdir(), "test-" + Date.now() + ".txt");
fs.writeFileSync(file, "content");
```

**SAFE**:
```javascript
const file = tmp.fileSync().name;
fs.writeFileSync(file, "content");
```

### C/C++ (insecure filename generation)

**VULN**: `fp = fopen("/tmp/name.tmp", "w");` — fixed name in shared dir.
**VULN**: `char *name = tmpnam(NULL); fp = fopen(name, "w");` — TOCTOU window.
**SAFE**: `strcat(filename, "/tmp/name.XXXXXX"); fd = mkstemp(filename); fp = fdopen(fd, "w");`

### Java (manual review)

**NOTE**: `File.createTempFile(...)` creates a randomly named file atomically, but **not a private one**: on POSIX systems its permissions come from the process umask (`rw-r--r--` under the common `022`), and the default temporary directory is typically `/tmp` or `/var/tmp` (a per-user directory on some platforms), where other local users can read it. The NIO `Files.createTempFile` / `Files.createTempDirectory` create owner-only files and directories (`rw-------` / `rwx------`) on POSIX even with no attribute argument. A temporary *directory* made by `File.createTempFile` + `delete()` + `mkdir()` gets umask permissions (`rwxr-xr-x`) and a window between the two calls in which another user can claim the path. Also flag predictable names, `tmpnam`/`mktemp`, and name-then-open races.
**VULN**: `File.createTempFile(...)`, or the `delete()` + `mkdir()` directory idiom, holding sensitive content — exports, credentials, decrypted or uploaded documents — in a temporary directory other local users can reach. Low when the content is non-sensitive scratch data.
**SAFE**: `Files.createTempFile(...)` / `Files.createTempDirectory(...)` (owner-only on POSIX by default; an explicit `PosixFilePermissions.asFileAttribute(OWNER_READ, OWNER_WRITE)` is the same), used promptly and deleted in `finally` or try-with-resources; or a directory private to the service.

## Common False Alarms

- JavaScript paths under tmpdir where `mode: 0o600` (or `384`) is explicitly passed to `open`/`writeFile`
- String concat where user/content segment is not the first leaf (sanitizer applies)
- C/C++ `tmpnam` immediately followed by `mkstemp` on same path in analyzed control flow
- Temp files holding only ephemeral, non-sensitive, recomputable data (lower risk but pattern still discouraged)

## Business Risk

- **Information disclosure**: world-readable temp files leak PII, tokens, or report output to other OS users
- **Integrity / TOCTOU**: attacker replaces temp config or payload before the application reads it
- **RCE escalation**: when another service executes or includes attacker-controlled temp content
- **Compliance**: processing user data in insecure temp paths fails least-privilege expectations on shared infrastructure

## Core Principle

Never use name-only temporary file APIs (`mktemp`, `tmpnam`, predictable `tmpdir` paths). Create temp files atomically in one step with exclusive access and owner-only permissions (`0600`), using library helpers (`NamedTemporaryFile`, `tmp.fileSync`, `mkstemp`) rather than hand-rolled names in shared directories.
