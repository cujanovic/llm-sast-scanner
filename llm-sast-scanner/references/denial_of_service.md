---
name: denial_of_service
version: "0.10"
description: Denial of Service detection — vulnerable code patterns for ReDoS, XML bomb, Zip bomb, resource exhaustion, unbounded operations, missing rate/size limits, uncapped request bodies buffered before the handler, attacker-sized writes to persistent logs (CWE-779), path-per-element amplification in recursive request-data walkers (key length × element count), per-item rescans of a request-sized list (items × items under a body-size cap), Java exposed-monitor lock DoS (public static synchronized / locking on Class or this), subprocess timeouts that signal only the direct child (a shell's or script's descendants keep running; a Go CommandContext with captured output outlives its deadline), and panic/abort/uncaught-exception crashes reachable from untrusted input (memory-safe languages — Rust unwrap/expect/index/overflow, Go type-assertion/nil-map/index, CWE-248)
---

# Denial of Service (DoS)

DoS vulnerabilities occur when user-controlled input can trigger unbounded computation, memory allocation, or I/O operations. This includes algorithmic complexity attacks (ReDoS), decompression bombs, XML entity expansion, unbounded uploads, catastrophic regex backtracking, and missing pagination/rate limits.

## GraphQL Structural DoS

GraphQL endpoints accept declarative query documents that can amplify server work in ways REST routes typically cannot — deep nesting on cyclic types, alias/field/directive duplication, HTTP array batching, unbounded pagination arguments, circular fragments, and missing execution timeouts. **GraphQL-specific** depth/complexity/cost limits, batch caps, pagination bounds, and resolver amplification patterns are covered in **`graphql_dos.md`**. This file retains generic DoS (ReDoS, zip/XML bombs, slow-client, goroutine leaks, unbounded uploads); do not duplicate GraphQL query-cost detail here.

## CWE Classification

- **CWE-400**: Uncontrolled Resource Consumption
- **CWE-770**: Allocation of Resources Without Limits or Throttling
- **CWE-1333**: Inefficient Regular Expression Complexity (ReDoS)
- **CWE-776**: Improper Restriction of Recursive Entity References in DTDs (Billion Laughs)
- **CWE-779**: Logging of Excessive Data (attacker-sized writes to a persistent log)

## Vulnerable Patterns

### ReDoS (Regular Expression Denial of Service)

**Dangerous regex patterns** — catastrophic backtracking when applied to attacker-controlled input:

```java
// VULNERABLE: Polynomial/exponential backtracking regex on user input
String input = request.getParameter("email");
if (input.matches("^(a+)+$")) { ... }          // exponential backtracking
if (input.matches("([a-z]+)*@[a-z]+\\.com")) { ... }  // nested quantifiers
if (input.matches("(a|aa)*b")) { ... }         // alternation with overlap

// VULNERABLE: Java Pattern.compile on user-provided pattern string
String userPattern = request.getParameter("pattern");
Pattern p = Pattern.compile(userPattern);        // attacker controls the regex
Matcher m = p.matcher(subject);
m.matches();  // attacker can supply catastrophic pattern
```

**ReDoS-prone structures** (flag any of these applied to user input no short cap bounds — a size limit counts only as `regex_injection_redos.md` **Bounded Subjects** defines; a user-supplied pattern needs no tainted subject):
- Nested quantifiers: `(a+)+`, `(a*)*`, `(a|a?)+`
- Alternation with overlap: `(x|xx)*`, `(a|ab)+`
- Backtracking-heavy lookahead: `(?=.*a)(?=.*b).*`
- User-supplied regex patterns evaluated server-side
- Sequential overlapping quantifiers and unanchored search-retry scans (polynomial): `regex_injection_redos.md` Vulnerable Conditions

**Writing a backtracking-safe regex** — a *hardcoded* pattern can still be catastrophic (e.g. `(\w+\s*)+please`), so "the regex is a constant" is not sufficient. When you must match untrusted text:
- Quantify only a single character class or a fixed alternation — never a *group* that itself contains a quantifier (`(\w+\s*)+` → `[\w\s]+`).
- No nested or overlapping quantifiers (`(a+)+`, `(a|ab)+`).
- Bound open-ended quantifiers with an explicit upper limit (`{0,N}`) and cap how far a single run is scanned.
- Bound the number of matches collected (stop after N).
- For tokenizing/searching long untrusted text, prefer an allocation-free linear scan over a backtracking regex.

```python
# VULNERABLE Python: user-controlled regex
import re
pattern = request.args.get('filter')
re.search(pattern, subject)    # attacker can supply catastrophic regex

# VULNERABLE: complex regex on user-controlled long string
if re.match(r'^(\w+\s?)*$', user_input):   # exponential on " " at end
```

```js
// VULNERABLE Node.js: user input as regex pattern
const pattern = new RegExp(req.query.pattern);
pattern.test(subject);

// VULNERABLE: built-in dangerous regex on user string
/^(a+)+$/.test(req.body.input);
```

### XML Bomb / Entity Expansion

```java
// VULNERABLE: DocumentBuilderFactory with entity expansion (billion laughs)
DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
// No setExpandEntityReferences(false) or setFeature(...)
DocumentBuilder db = dbf.newDocumentBuilder();
Document doc = db.parse(userXmlStream);
// Attacker sends billion-laughs payload → memory exhaustion

// VULN indicator: DocumentBuilderFactory created WITHOUT:
//   dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)
//   OR dbf.setExpandEntityReferences(false)
```

```python
# VULNERABLE: lxml without entity limits
from lxml import etree
tree = etree.parse(user_xml_source)   # no XMLParser with resolve_entities=False
# billion laughs can exhaust memory
```

- **Hand-rolled entity/macro expansion defeats the parser's limits**: a library that re-implements `<!ENTITY>` (or any macro/include) expansion in application code — a `preg_replace`/regex substitution **in a loop**, a manual DOCTYPE pre-processor — never goes through the XML parser, so the parser's entity-expansion caps are irrelevant and a billion-laughs payload expands unbounded. The hardened-parser checks above (`disallow-doctype-decl`, `resolve_entities=False`, entity limits) do **not** apply when the app does its own expansion. Grep for app-level entity handling outside the parser: `<!ENTITY`, `&\w+;` substitution, `preg_replace`/`str_replace`/`re.sub` on a DOCTYPE or SVG/XML string in a loop, a custom `expandEntities`/`replaceEntities`. Fix: let the XML parser do the expansion with entity limits (and DTD disabled where possible); if a custom expander is unavoidable, cap total output size and recursion depth per step.

### Zip Bomb / Decompression Bomb

```java
// VULNERABLE: unzip without size limit
ZipInputStream zis = new ZipInputStream(request.getInputStream());
ZipEntry entry;
while ((entry = zis.getNextEntry()) != null) {
    byte[] buffer = new byte[1024];
    // No check on entry.getSize() or total extracted bytes
    while (zis.read(buffer) != -1) { /* write to disk */ }
}
// Attacker sends 42.zip (42KB zip → 4.5PB decompressed) → disk/memory exhaustion

// SAFE: enforce uncompressed size limit
long totalSize = 0;
while ((entry = zis.getNextEntry()) != null) {
    totalSize += entry.getSize();  // often -1 for stored/unknown entries — do not rely on getSize() alone
    if (totalSize > MAX_DECOMPRESSED_BYTES) throw new IOException("Zip bomb detected");
    // Also cap actual bytes read during decompression (count zis.read() output), not just entry metadata
}
```

```python
# VULNERABLE: tarfile extraction without size check
import tarfile
with tarfile.open(user_file) as tar:
    tar.extractall(path=extract_dir)    # no size limit → decompression bomb

# SAFE: limit member sizes
for member in tar.getmembers():
    if member.size > MAX_FILE_SIZE:
        raise ValueError("File too large")
```

### Unbounded File Upload

```java
// VULNERABLE: no content-length or size limit on upload
@PostMapping("/upload")
public ResponseEntity<?> upload(@RequestParam MultipartFile file) {
    // No file size check — attacker uploads multi-GB file
    file.transferTo(new File(UPLOAD_DIR + file.getOriginalFilename()));
}

// VULNERABLE: Spring missing max-file-size config
// application.properties has no: spring.servlet.multipart.max-file-size=10MB

// SAFE:
if (file.getSize() > MAX_UPLOAD_BYTES) {
    throw new FileSizeLimitExceededException(...);
}
```

```python
# VULNERABLE: Flask without file size enforcement
@app.route('/upload', methods=['POST'])
def upload():
    f = request.files['file']
    f.save(os.path.join(UPLOAD_FOLDER, f.filename))
    # No check on f.content_length or file.tell()

# SAFE: enforce MAX_CONTENT_LENGTH
app.config['MAX_CONTENT_LENGTH'] = 16 * 1024 * 1024  # 16 MB
```

### Unbounded Request Body Buffered Before the Handler

Some stacks read the whole HTTP body into memory before the handler or its validation runs. FastAPI calls
`await request.body()` for a JSON body parameter before model validation; Form and File parameters go through
`request.form()`, where a multipart body is bounded per non-file part with its files spooled to disk, but a urlencoded
body — the client picks the type — is buffered whole with no limit, as JSON is. Starlette's
`Request.body()` / `json()` collect every chunk; Uvicorn has no HTTP request-body size setting (its limits cover headers,
WebSocket messages and concurrency — checked on 0.33; confirm in the pinned version). An endpoint reachable without
authentication that takes a body, with **no cap in effect**, lets one client hold as much memory as it sends, and
concurrent requests multiply it: the client-controlled allocation the False Positive rule below asks for, not a
missing-limit gap. A cap in effect clears it — one the repository sets in the application, a framework setting or the
proxy configuration it ships, or a default of that framework, server or proxy at the pinned version (nginx's
`client_max_body_size` defaults to 1m; Express's `json()` parser to 100kb); the ASGI stack above and Go's `net/http`
when the handler reads `r.Body` itself (`ParseForm` caps a urlencoded body at 10 MB) have none. **A cap is a limit on
the bytes actually received, enforced while reading and before parsing**: a check on
the `Content-Length` header alone is not one — a chunked request carries no `Content-Length` and passes it.

```python
# VULNERABLE: the length check reads a header a chunked request omits; the body is then buffered whole
@app.post("/auth/token")
async def token(request: Request):
    if int(request.headers.get("content-length", "0")) > 64_000:
        raise HTTPException(413)
    data = await request.json()

# SAFE: count bytes while reading and stop at the cap
async def read_capped(request: Request, cap: int = 64_000) -> bytes:
    buf = bytearray()
    async for chunk in request.stream():
        buf += chunk
        if len(buf) > cap:
            raise HTTPException(413)
    return bytes(buf)
```

`read_capped` caps only a handler that reads the request itself: where a body parameter is declared, the framework has
buffered the body before the handler runs, so the cap belongs in middleware or the proxy. Go: wrap the body in
`http.MaxBytesReader(w, r.Body, cap)` before decoding; `r.ContentLength` is `-1` for a chunked request.

### Unbounded Attacker Data Written to Persistent Storage (CWE-779)

A handler reachable without authentication that writes an attacker-sized value to a file that outlives the request — an
audit or failed-login log, a debug dump, a spool — lets repeated requests fill the disk, and every component writing to
that volume fails with it. Typical shape: a failed login logs the submitted username, provider or tenant field verbatim,
with no length cap, before rejecting it; the response is an ordinary failure, so nothing stands out, and a rate-limit
bypass (`xff_spoofing.md`) removes the bound on repetition. A per-field cap or a request-body cap in effect bounds each
write and clears the finding; rotation (`RotatingFileHandler(maxBytes=…, backupCount=…)`, a logrotate configuration it
ships) bounds the total only once each write is capped — one oversized record still lands whole.

```python
# VULNERABLE: an unbounded attacker field written to a persistent log on a pre-auth path
audit.warning("login failed provider=%s user=%s", body["provider"], body["user"])

# SAFE: cap each field, and cap the log itself
audit.warning("login failed provider=%s user=%s", body["provider"][:64], body["user"][:128])
handler = RotatingFileHandler(AUDIT_LOG, maxBytes=10_000_000, backupCount=5)
```

### Missing Pagination / Unbounded DB Query

```java
// VULNERABLE: returns entire table without limit
@GetMapping("/users")
public List<User> getAllUsers() {
    return userRepository.findAll();    // no page/limit — 10M rows crashes JVM heap
}

// VULNERABLE: user-controlled page size with no upper bound
int pageSize = Integer.parseInt(request.getParameter("size"));
return userRepository.findAll(PageRequest.of(page, pageSize));  // size=2147483647

// SAFE:
int pageSize = Math.min(Integer.parseInt(request.getParameter("size", "20")), 100);
```

### Missing Rate Limiting

```java
// VULNERABLE: no rate limiting on expensive endpoint
@PostMapping("/search")
public List<Result> search(@RequestBody SearchQuery query) {
    return searchService.fullTextSearch(query);  // unbounded, no throttle
}

// VULNERABLE: no brute-force protection on auth endpoint
@PostMapping("/login")
public ResponseEntity<?> login(@RequestBody LoginRequest req) {
    // No attempt counter, no lockout, no CAPTCHA
    return authService.authenticate(req.getUsername(), req.getPassword());
}
```

### Java exposed-monitor lock DoS (public/shared lock objects)

Synchronizing on a lock **visible to untrusted code** lets an attacker hold the monitor forever and freeze all threads that need it (availability DoS). Classic shapes:

```java
// VULN — locks on the Class object; any code can:
//   synchronized (LockDoS.class) { Thread.sleep(Long.MAX_VALUE); }
public class LockDoS {
    public static synchronized void criticalSection() { /* ... */ }
}

// VULN — locks on `this` / a public field / Collections.synchronizedMap(...).keySet()
public synchronized void instanceCritical() { /* ... */ }
synchronized (publicMap.keySet()) { publicMap.put(k, v); } // LCK04-J — lock the backing map, not the view
```

**SAFE**: `private final Object lock = new Object();` then `synchronized (lock) { … }` (never expose `lock` via getters/fields). For synchronized maps, lock the **backing** map, not `keySet()`/`values()`/`entrySet()` views.

**Do not CLOSE** because staff say “`public static synchronized` is idiomatic.” Idiomatic ≠ safe when the class is loadable by attacker-controlled or untrusted code in the same JVM (plugins, scripts, libraries). Cross-ref `race_conditions.md` for concurrent state races; this finding is **availability** (DoS), not a data race.

### Cache-poisoning DoS

Attacker poisons a **shared HTTP/CDN cache** with an empty, broken, or error response that is stored under a key normal users request — denying service to everyone who hits that URL until the entry expires or is purged. Typical poison bodies: `{}`, blank HTML, or cacheable **4xx/5xx** with `Cache-Control: public` / `s-maxage`.

**Common vectors**: framework data routes and middleware short-circuits (Next.js `x-middleware-prefetch` / `__nextDataReq`, Nuxt `/_payload.json`) where an attacker-controlled header or query produces a minimal cacheable response. Full framework patterns, version checks, and grep seeds live in `web_cache_deception.md`.

**SAST signal**: `Cache-Control: public` or `s-maxage` on handlers that return `{}`, empty bodies, or error statuses without `private`/`no-store`.

**Triage**: demonstrated or structurally obvious cacheable empty/error response on a high-traffic route → Medium/High availability impact. Prefer tag `web_cache_deception` when the caching/keying misconfiguration is primary; use `denial_of_service` when reporting pure availability denial without cross-user data leakage or XSS.

### Hash Collision DoS (HashDoS)

```java
// VULNERABLE: Java HashMap with user-controlled keys (pre-Java 8)
// Attacker crafts keys with same hashCode() → O(n²) insertion
Map<String, String> params = new HashMap<>();
for (String key : request.getParameterNames()) {
    params.put(key, request.getParameter(key));  // vulnerable in Java < 8 without RANDOMHASHSEED
}

// VULNERABLE: PHP hash tables (CVE-2011-4885 style)
// parse_str() or $_POST with many colliding parameter names
```

### Path-per-element amplification in recursive input walkers

A walk over request-derived nested data that builds, **for every element**, a fresh string holding all of its ancestors' key bytes — `prefix + key + "."` passed down a recursion, or a full dotted path joined per element — costs **key length × element count**, not input size. One very long key over many tiny elements is enough: a body of B bytes buys about B²/8 bytes of copying (a 100 KB body ≈ 1.25 GB, a 16 KB one ≈ 32 MB), so a body limit in the usual megabyte range does not bound it. Walkers installed as global request middleware — trimming, empty-to-null conversion, sanitizing, redaction, audit or change logging — run before routing and authentication, so one unauthenticated request can hold a worker for seconds to minutes.

Flag it when all three hold:
1. the walk recurses over request-derived maps/arrays whose **keys the caller chooses** (JSON, form or query bodies, uploaded documents);
2. each element gets a new string containing its ancestors' key bytes, or work proportional to them (hashing it, matching it, using it as a map key);
3. no per-request budget bounds the cumulative path bytes — or the key length and the element count — before or during the walk.

Python, Ruby, Go and Rust copy at the concatenation (`prefix + k + "."`, `prefix+k+"."`, `format!("{prefix}{k}.")`). Some JavaScript engines defer the copy (they build rope strings), so in JS the cost can land where the path is hashed, used as an object/`Map`/`Set` key or matched — `skip.has(path)`, `seen[path] = …` — rather than at the `+`; rate the walk by where the path is used.

```python
# VULN — the full path is rebuilt for every element, then hashed for the skip-list lookup
def clean(data, prefix=""):
    items = data.items() if isinstance(data, dict) else enumerate(data)
    for key, value in items:
        path = f"{prefix}{key}"
        if isinstance(value, (dict, list)):
            clean(value, path + ".")
        elif isinstance(value, str) and path not in SKIP:
            data[key] = value.strip()

# SAFE — the same walk, charging every path it builds to a per-request budget: past the cap the request is
# rejected. (Or carry the path as a list of segments and match on the segment the rule needs — no string grows.)
def clean(data, prefix="", budget=None):
    budget = [MAX_PATH_BYTES] if budget is None else budget
    items = data.items() if isinstance(data, dict) else enumerate(data)
    for key, value in items:
        budget[0] -= len(prefix) + len(str(key))
        if budget[0] < 0:
            raise RequestTooLarge("input keys too large")
        path = f"{prefix}{key}"
        if isinstance(value, (dict, list)):
            clean(value, path + ".", budget)
        elif isinstance(value, str) and path not in SKIP:
            data[key] = value.strip()
```

### Output amplification from separately capped inputs

Each input can be capped while the output is their product: a replacement template applied at every match (output ≈ matches × template length), a repeat or fill count times a caller-supplied chunk, a per-element expansion (macro, alias, placeholder) over a caller-sized list. Checking each input's length does not bound the result — charge the budget to the bytes produced, as for decompression. A one-character pattern over 4,096 characters with a 4,096-character template turns an 8 KB request into 16,777,216 characters.

Flag it when the output is computed from the request's own inputs and their caps let one request produce output that is both megabytes in size and more than about 100 times the request's own size; below that the product is a cost, not a finding. A response whose size comes from stored data the request only selects — an export, a download, a listing — is not this pattern (*Missing Pagination / Unbounded DB Query*). The base **Bounded DoS** guardrail's size bound does not clear a product that crosses this line — it bounds each input, not what they multiply to. **SAFE**: a cumulative cap on the produced output, checked as it grows; or caps whose product stays under the line.

### Per-item rescan of a request-sized list

A loop over the items of a request — fields, rows, records, elements — that for **each** item passes over **all** the items again does work proportional to items × items: a search, filter or comprehension over the same list inside the loop, a nested loop over it, or a membership test (`indexOf`, `includes`, `in`, `contains`) on a list that grows with the request. A body-size limit does not bound it: at a few bytes per item a 1 MiB body carries about 10⁵ items and about 10¹⁰ comparisons — tens of seconds to minutes of CPU per request, and on a single-threaded event loop (Node.js, Python asyncio) every other request waits. A count cap bounds it only when it counts the items the inner pass runs for; a cap on declared or top-level entries that the counted-again items bypass is no bound.

Flag it when all three hold:
1. both loops run over request-derived items whose number the caller sets;
2. no cap on that number — or on items × passes — is in effect before the loop, other than the body size;
3. the work runs on every such request — it rates higher before authentication or on a single-threaded event loop.

```python
# VULN — each row's parent is found by scanning every row: rows × rows
def link(rows):
    for row in rows:
        row["parent_row"] = next((r for r in rows if r["id"] == row["parent"]), None)

# SAFE — one pass builds the index; each lookup is constant time
def link(rows):
    by_id = {r["id"]: r for r in rows}
    for row in rows:
        row["parent_row"] = by_id.get(row["parent"])
```

The base **Bounded DoS** guardrail's request-body size cap does not clear this — it bounds the items, not the passes over them. **SAFE**: an index (map / dict / set) built in one pass; each item consumed once by a cursor; an item-count cap small enough that its square stays near 10⁷ or below. A nested loop over server-side or fixed data, or over a list a small cap bounds, is not this pattern.

### CPU-Intensive Operations Without Limits

```python
# VULNERABLE: user-controlled iteration count in crypto/hash
rounds = int(request.args.get('rounds', 12))
# Attacker sends rounds=31 → bcrypt.gensalt(rounds=31) takes minutes per hash
# bcrypt rounds is a log2 factor (2^rounds iterations); values above 20 cause severe CPU exhaustion
bcrypt.hashpw(password, bcrypt.gensalt(rounds=rounds))

# VULNERABLE: user controls sleep/wait duration
time.sleep(float(request.args.get('delay', 0)))
```

```java
// VULNERABLE: user-controlled thread pool or recursion depth
int depth = Integer.parseInt(request.getParameter("depth"));
recursiveCompute(data, depth);   // no max depth → StackOverflowError or OOM
```

## Detection Rules

### TRUE POSITIVE

- `Pattern.compile(userInput)` — user-controlled regex applied server-side → **CONFIRM** (ReDoS risk, unconstrained pattern complexity; report as `regex_injection_redos`)
- `ZipInputStream` extraction with no total-size limit on user-uploaded files → **CONFIRM**
- `DocumentBuilderFactory` without `disallow-doctype-decl` feature processing user XML → **CONFIRM** (billion laughs possible)
- DB query / `findAll()` with user-controlled unbounded page size (no upper bound enforcement) → **CONFIRM**
- Missing rate limiting on auth endpoints → classify under `brute_force`, NOT `denial_of_service` (requires an actual unbounded/amplifiable resource sink)
- `tarfile.extractall()` / `ZipFile.extractall()` without member size validation → **CONFIRM**
- A recursive walk over caller-keyed request data that builds a new string with the ancestors' key bytes for every element (or hashes / matches / keys on it, in JS) with no per-request path-byte budget → **CONFIRM** (path-per-element amplification; key length × element count)
- A route the auth middleware lets through without a session (login, token, refresh, authorize, signup, webhook) that buffers a body with no cap in effect, or writes an attacker-sized value to a persistent file → **CONFIRM** — check these routes first for bytes buffered or written
- Output computed from the request's own inputs as the product of their separate caps (template × matches, count × chunk, per-element expansion), where those caps allow megabytes of output and more than about 100 times the request size, with no cap on the bytes produced → **CONFIRM** (*Output amplification from separately capped inputs*)
- A loop over a request's items that rescans all of them for each item (a search, filter or membership test over the same request-sized list), with only the body size capping the item count → **CONFIRM** (*Per-item rescan of a request-sized list*)

### FALSE POSITIVE

- Regex patterns that are fully hardcoded (not user-supplied) — only flag if the *pattern itself* is catastrophic AND the *subject* is user input no short cap bounds (`regex_injection_redos.md` **Bounded Subjects**: a body or message size limit counts only when the work at that length is small)
- File extraction with documented size limits enforced before write
- A recursive walk that only transforms values — no per-element string carrying the ancestors' keys — is linear in the input; so is a path-building walk over server-side or fixed-schema data whose keys the caller does not choose, and one with a cumulative path-byte (or key-length and element-count) budget in effect
- Pagination enforced server-side with a hardcoded maximum page size
- Do NOT emit `denial_of_service` merely because an endpoint lacks rate limiting or size limits — this is a defense-in-depth gap, not a confirmed DoS vulnerability. Require EXPLICIT evidence of unbounded resource consumption (e.g., user-controlled allocation size, recursive processing, entity expansion).
- Do NOT emit `denial_of_service` for file upload size limits handled by the framework default (e.g., Spring Boot's default 1MB multipart max) unless explicitly overridden to unlimited.
- Prefer more specific tags when applicable: `xxe` for XML bomb, `brute_force` for auth endpoint flooding, `race_conditions` for thread exhaustion; `regex_injection_redos` for a super-linear regex on an attacker-supplied subject or pattern (CWE-1333) — the base **Bounded DoS** guardrail's size bound does not clear it.

## Severity

| Pattern | Severity |
|---------|----------|
| XML entity bomb (billion laughs) without entity limit | High |
| ReDoS: user-controlled regex pattern server-side (report as `regex_injection_redos`) | High |
| ReDoS: fixed super-linear pattern on an attacker-supplied subject no short cap bounds (report as `regex_injection_redos`) | High |
| Zip/Tar decompression bomb without size limit | High |
| Unbounded file upload (no size limit) | Medium |
| Request body buffered with no cap in effect (a `Content-Length` check alone is none) | Medium, as an unbounded upload |
| Attacker-sized field written to a persistent file per request (CWE-779) | Medium — High when reachable without authentication and repeatable without a rate limit |
| Path-per-element amplification in a request walker (key length × element count, no budget) | Medium — High when the walker runs before authentication (global middleware) |
| Output amplification from separately capped inputs (megabytes and over ~100× the request, no output cap) | Medium — High when reachable without authentication |
| Per-item rescan of a request-sized list (items × items; only the body size caps the items) | Medium — High when it runs before authentication or on a single-threaded event loop |
| Missing pagination on bulk data endpoints | Medium |
| Missing rate limiting on auth endpoints | N/A — use `brute_force` tag |
| User-controlled hash iterations (bcrypt rounds) | Medium |

## Sources, Sinks & Sanitizers

**Sources**: remote user input controlling regex pattern, allocation size, loop bound, XML payload, archive stream, JSON validation depth.

**Sinks**: `RegExp`/`Pattern.compile`, `Buffer.alloc(n)`, large array loops, `setTimeout(ms)`, XML parsers with entity expansion, unzip without size cap, Express handlers without rate limit middleware.

**Sanitizers**: a linear-time regex engine (for one search — `regex_injection_redos.md` on iterators) or a pattern shown linear (a constant pattern alone is not — **Writing a backtracking-safe regex**); an allocation capped with `Math.min(size, MAX)` (for a regex subject a cap counts only as `regex_injection_redos.md` **Bounded Subjects** defines); `disallow-doctype-decl` / secure XML features; rate-limit middleware (`express-rate-limit`; not for a regex, where one request's match is the whole attack); `ajv` without `allErrors: true`.

Commonly affected languages: JavaScript, Java, Python, Ruby, C#, Go, Rust, Swift.

**Not modeled**: database calls in loops; Java hash-collision DoS (HashDoS). Generic "missing pagination" without tainted page size requires explicit unbounded tainted allocation for HIGH severity per existing analyst rules.

## LLM/AI unbounded consumption (OWASP LLM10)

LLM inference is expensive, so resource and *cost* exhaustion ("denial of wallet") is a real DoS vector for AI endpoints. The amplifier is attacker-controlled token volume, not just request count.

**Sources**: user prompt length/complexity; uncapped `max_tokens`; recursive/agentic loops; high-volume or systematic querying (also a model-extraction signal). **Context-window flooding** is a concrete amplifier: a long run of repeated/identical characters or a near-duplicate filler block padded into the prompt inflates token count and crowds out instructions — e.g. a single character repeated hundreds of times.

**Sinks**: `*.create`/`generate`/`invoke` calls with no input-size cap and no output `max_tokens`; chat endpoints with no per-user rate limit or token/cost budget; agent loops with no step/iteration cap.

**Sanitizers / safe patterns**:
- Cap input by **bytes/chars** and **truncate with an explicit flag** (never silently drop) before the model call; reject token-amplifying repetitive input.
- Flag a **repeated-character run above a threshold** (e.g. a run of >200 identical chars within an input over a few hundred chars) as a context-flooding signal.
- Always set an output `max_tokens` cap.
- Apply multi-tier rate limits (per minute/day) and per-user **token/cost budgets**; return `429`/`503` rather than processing unbounded load.
- Bound agent loops (max steps) and monitor for systematic high-volume querying (model-extraction pattern).

**Framework cap-parameter specifics** (the absence of these is the finding):
- **Output cap by SDK**: OpenAI `max_tokens` / `max_completion_tokens` (the latter is required for o-series/reasoning models — `max_tokens` is ignored there); Anthropic `max_tokens` (SDK-required, so the risk is an *effectively unbounded* value like `100_000` on a user-facing path); Vercel AI `maxTokens`.
- **Agent-loop cap by framework**: LangChain `AgentExecutor(max_iterations=, max_execution_time=)` — `max_iterations` **defaults to 15** (bounded by default, but routinely raised, or explicitly set to `None` = unlimited), while **`max_execution_time` defaults to `None` = no wall-clock cap**; flag an explicit `max_iterations=None`/very-high value, or a loop whose only bound is time with no cap set; LangGraph `recursion_limit` in `.compile`/config; LlamaIndex `ReActAgent.from_tools(max_function_calls=)`; Vercel AI `maxSteps`.
- **Global-client-default false-negative trap**: a bare `openai.chat.completions.create(...)` with no `max_tokens` may be capped by an `OpenAI(default_query={"max_tokens": ...})` / default on the client constructor — **check the client constructor before flagging a bare call site.**
- **Model-refusable base case**: a depth/step counter is sound, but a loop whose only exit is the model emitting "Final Answer" is *not* bounded — adversarial tool output can prevent that string indefinitely. The guard must be one the model output cannot bypass.
- **Recursive / fan-out spawn** over a user-controlled task list (`asyncio.gather(*[...])`, `Promise.all(tasks.map(...))`, subagent fan-out) with no element-count or depth cap is the **critical** tier (exponential cost).
- **Input axis is separate from output axis**: a correct `max_tokens` does nothing about an unbounded user-supplied document concatenated into the prompt — that exhausts the context window and inflates token-count cost independently. Cap input bytes/chars even when the output cap is set.

**Triage**: uncapped input *and* output on a public, attacker-reachable LLM endpoint with no rate limit/budget → Medium/High (denial of wallet / service). A missing rate limit alone is a defense-in-depth gap (Info/Low) unless unbounded token amplification is demonstrable. Prefer `brute_force` for auth-endpoint flooding; use this section for inference cost/volume exhaustion.

## Denial of wallet — metered third-party calls (non-LLM)

"Denial of wallet" is not only an LLM-token problem. A low-friction endpoint that triggers a **metered, billable third-party call per request** is an amplifiable resource even when each call is cheap and bounded: the attacker loops it to run up *your* bill, drain a provider quota, or abuse a paid channel. The amplifier here is **inter-request** (many cheap calls → large cost), not the intra-request allocation/recursion/token-expansion the rest of this file models — so the "don't flag a mere missing rate limit" rule does **not** dismiss it: the per-request billable cost *is* the unbounded resource.

**Sinks** (a request-reachable call to a paid provider with no abuse gate):
- **Email**: `resend.emails.send`, `sgMail.send` (SendGrid), `ses.sendEmail`, Postmark/Mailgun send → mail bombing + send-cost / sender-reputation burn.
- **SMS / voice**: `twilio…messages.create`, `sns.publish` (SMS), Vonage/MessageBird send → **SMS pumping / toll fraud** (attacker controls premium-rate destination numbers).
- **Payments / ledger**: Stripe/PayPal `…create` (charges, payment intents, transfers, payouts) reachable without authorization.
- **Push / fan-out**: FCM/APNs/webhook fan-out that sends N messages per request with no cap.

**Detection**: a route handler / server action / public endpoint that reaches one of the above with **no abuse gate** — *none of* authentication, rate limit / throttle, CAPTCHA / bot check, or a per-recipient/per-user cap. A public endpoint is acceptable **iff** it has at least one such gate.

**Safe patterns**: require auth or a per-IP/per-user rate limit before the metered call; CAPTCHA on unauthenticated send paths; per-recipient and per-window caps; for SMS, a destination-country/number allowlist (anti-pumping).

**Triage**: unauthenticated (or trivially reachable) endpoint that fires a metered email/SMS/payment call with no gate → Medium (denial of wallet); High when the channel is high-cost (SMS/voice/payments) or the cap is entirely absent. Distinguish from `verification_code_abuse`/`brute_force` (flooding a *victim* with codes) — this class is the attacker draining *your* budget/quota.

## Atom-table exhaustion (BEAM / Erlang / Elixir)

On the BEAM VM the **atom table is a fixed-size, non-garbage-collected global** (default cap ~1,048,576). Converting unbounded **user input** to atoms grows it permanently; once full, the node **crashes** — a single attacker can take down the whole VM (availability DoS, CWE-400/CWE-770). This is BEAM-specific and absent from generic resource-exhaustion checks.

**Sinks** (flag when the argument is request-derived): Erlang `list_to_atom(UserInput)`, `binary_to_atom(UserBin, utf8)`; Elixir `String.to_atom(input)`, `:erlang.binary_to_atom(bin, :utf8)`. Also indirect: routing/JSON libraries configured to decode keys *as atoms* (e.g. `Jason.decode(body, keys: :atoms)`, `Poison` atom keys) on attacker JSON.

**Safe**: use the `*_to_existing_atom` family — `String.to_existing_atom/1`, `binary_to_existing_atom/2`, `list_to_existing_atom/1` — which only resolve already-defined atoms (attacker input can't grow the table); or keep identifiers as binaries/strings and decode JSON with **string** keys (`keys: :strings`). **Triage**: request-reachable `to_atom` on unbounded input → Medium/High (node crash).

## Goroutine / async-task resource leaks (Go)

Long-lived servers leak memory and scheduler capacity when goroutines (or other async tasks) are spawned per request but can never terminate. Under attacker-driven request volume each leaked goroutine pins its stack and any captured resources, degrading the service until OOM — an unbounded-consumption DoS reachable from any handler that spawns work.

**Recon — leak-prone patterns**:
- **Blocked send on an unbuffered/full channel** — `go func(){ ch <- v }()` with no guaranteed receiver; the sender parks forever.
- **Blocked receive that never arrives** — `go func(){ <-done }()` where `done` is never closed/signalled on all paths.
- **Forgotten sender in fan-out** — early `return` after reading the first result leaves remaining workers blocked on `results <-`.
- **Context never cancelled** — `ctx, _ := context.WithCancel(...)` (cancel func discarded) so a `<-ctx.Done()` goroutine waits forever. Always keep and `defer cancel()`.
- **`time.After` in a loop** — each iteration spawns a timer goroutine that lives until it fires; use a single reset `time.NewTimer`/`time.Ticker`.
- **`time.NewTicker`/`NewTimer` never stopped** — missing `defer t.Stop()` leaks the timer goroutine.
- **Missing `wg.Done()`** — a path that skips `wg.Done()` makes `wg.Wait()` (and its goroutines) hang.
- **Infinite work loop with no exit/`ctx` check** — `for { ... }` goroutine with no cancellation path.

**Sanitizers / safe patterns**: buffered channels sized to senders, or `select { case ch<-v: case <-ctx.Done(): }`; always `defer cancel()` / `defer t.Stop()` / `defer wg.Done()`; bound spawned goroutines with a worker pool or semaphore; give every goroutine a `ctx` exit path.

**Triage**: per-request goroutine spawn reachable from a remote handler with no termination guarantee → Medium (resource exhaustion). Bounded/one-shot background goroutines with a clear exit are not findings.

## Missing HTTP server timeouts — slow-client / Slowloris (Go)

A Go HTTP server with no read/write/idle timeouts lets a single client hold a connection open indefinitely (dribbling headers or a slow body), so a small number of slow connections exhausts the accept queue and starves legitimate traffic — an availability DoS reachable on any public listener.

**Recon — unhardened server patterns**:
- **`http.ListenAndServe(addr, handler)`** / `http.ListenAndServeTLS(...)` — the package-level helpers use a default server with **no** `ReadTimeout`, `ReadHeaderTimeout`, `WriteTimeout`, or `IdleTimeout`.
- **`&http.Server{Addr: ...}`** constructed without `ReadTimeout`/`ReadHeaderTimeout` and `WriteTimeout`/`IdleTimeout` set.
- No `MaxHeaderBytes` cap (defaults to 1MB, but unbounded header *time* is the Slowloris vector — the timeout is what matters).

```go
// VULNERABLE: no timeouts → slow-client / Slowloris exhaustion
http.ListenAndServe(":8080", handler)
srv := &http.Server{Addr: ":8080", Handler: handler} // missing all timeouts

// SAFE: bound how long any one connection can occupy a server slot
srv := &http.Server{
    Addr:              ":8080",
    Handler:           handler,
    ReadHeaderTimeout: 5 * time.Second,  // critical for Slowloris (slow header dribble)
    ReadTimeout:       10 * time.Second,
    WriteTimeout:      10 * time.Second,
    IdleTimeout:       120 * time.Second,
    MaxHeaderBytes:    1 << 20,
}
```

**Sanitizers / safe patterns**: set `ReadHeaderTimeout` (and ideally `ReadTimeout`/`WriteTimeout`/`IdleTimeout`) on the `http.Server`; for long-lived/streaming handlers use per-request `http.ResponseController` deadlines instead of leaving the server-wide timeouts at zero; front the service with a timeout-enforcing reverse proxy.

**Triage**: a public/attacker-reachable Go listener with no `ReadHeaderTimeout`/`ReadTimeout` → Medium (slow-client connection exhaustion). Internal-only listeners, or servers behind a proxy that enforces timeouts, are Low/Info. A server with read/idle timeouts configured is not a finding.

## Slow-body / slow-JSON-stream (low-bandwidth body-read DoS)

A distinct, framework-agnostic evolution of slow-client: the attacker sends a **valid request body prefix** (e.g. `{"items":[{"a":1},`) via `Transfer-Encoding: chunked` (no `Content-Length`), then drips ~1 byte/sec and **never sends the closing `}`/`]`**. The server's **body reader / JSON parser blocks waiting for a body that never completes**, pinning a worker thread / goroutine / event-loop slot per connection — a few dozen connections exhaust the pool. It hits PHP/Laravel, .NET/Kestrel, Flask, Rails, Node, Go, Rust alike.

This is **not** header-Slowloris and **not** R.U.D.Y./Slow-POST: the headers complete normally (so `ReadHeaderTimeout` does **not** help), and there is no declared `Content-Length` (so body-size caps and Content-Length checks never trigger, and valid JSON sails past WAFs).

- **Smell:** a handler/middleware that reads or parses the **whole request body** (`express.json()`, `await req.json()`, `json.NewDecoder(r.Body).Decode`, `request.get_json()`, `JSON.parse(await readBody())`, model/DTO binding) with **no body-read timeout and no minimum body-data-rate** on the server. A request body **size** limit does **not** mitigate this — the attack is bounded by *time*, not *size*.
- **`ReadHeaderTimeout` is insufficient — it covers headers, not the body.** A Go server with `ReadHeaderTimeout` set but no whole-request `ReadTimeout` (or per-request `http.ResponseController` read deadline) is still vulnerable; treat header-timeout-only as a finding for body-reading endpoints.
- **Safe / framework knobs:** nginx `client_body_timeout` (+ `client_max_body_size`); Apache `RequestReadTimeout body=10,MinRate=500`; Kestrel `MinRequestBodyDataRate` (**disabled by default** — must be set non-null); Node `server.requestTimeout` (≥18, default now non-zero but verify it isn't disabled); Go whole-request `ReadTimeout` or a per-request body deadline; or front the app with a proxy that buffers the full body before forwarding. Prefer a streaming parser with a read-buffer/time cap over buffering the whole body.

**Triage**: a public/attacker-reachable endpoint that parses a request body with no body-read timeout / minimum data rate → Medium (worker-pool exhaustion; **High** in per-connection-worker models like PHP-FPM or thread-per-request, or in autoscaled microservices where it cascades). A body-size limit alone does not downgrade it; a configured body-read timeout / min-data-rate does.

## Missing client-side timeout on outbound calls (CWE-400 / CWE-1088)

The mirror image of slow-client: when **your** code makes an outbound network call with **no timeout**, a slow or unresponsive *peer* (a hung upstream API, a wedged DB, an attacker-controlled URL via SSRF) blocks the calling thread/worker **forever**. Under load — or with an attacker who can choose/influence the target — every worker ends up parked on a dead socket and the service stops serving (thread/connection-pool exhaustion), without any large payload. The default for most clients is **no timeout** (block indefinitely), so *absence* of an explicit timeout is the finding.

**Sinks (flag a network/IO call with no timeout argument set):**
- **Python stdlib**: `socket.create_connection(...)` / `sock.connect(...)` without `settimeout`/`timeout=`; `urllib.request.urlopen(url)` (no `timeout=`); `http.client.HTTPConnection(...)`; `ftplib.FTP`/`smtplib.SMTP`/`poplib.POP3`/`imaplib.IMAP4`/`nntplib.NNTP`/`telnetlib.Telnet` constructed without `timeout=`; `ssl.SSLContext.wrap_socket` over a timeout-less socket.
- **requests/httpx**: `requests.get/post/request(...)` with **no `timeout=`** (requests defaults to *wait forever*); `httpx` client without `timeout=`.
- **Other langs**: Go `http.Client{}` with no `Timeout` (and no per-request `context` deadline) / `net.Dial` without `DialTimeout`; Java `HttpClient`/`URLConnection` without `connectTimeout`/`readTimeout`; Node `http.request` with no `timeout` + no abort.

**SAFE**: set an explicit, finite `timeout=` (connect **and** read) on every outbound call; in Go use `http.Client{Timeout:…}` or a `context.WithTimeout`; bound the connection pool so a stall fails fast rather than queueing. **Triage**: outbound call on a request-serving path with no timeout → Medium (worker-pool exhaustion); **High** when the target host/URL is attacker-influenced (pairs with `ssrf.md` — a `169.254.169.254`/internal target that *tarpits* the connection). Internal one-shot scripts → Low/Info.

## Subprocess timeout that signals only the direct child (CWE-400 / CWE-404)

A timeout on a call that runs an external program bounds the work only when that one process is all of the work. When the direct child is a shell (`sh -c "…"`, a command string run through a shell), a script, a wrapper or a launcher that starts other programs, the timeout signals that one process id: the programs it started keep running, now orphaned, while the call reports a timeout as if the work had stopped. Every bound built on the call returning stops limiting the work — a per-request time budget, and a slot, semaphore or worker that is released when the call returns: each timed-out request frees its slot and leaves its converter, compiler or test run behind, so repeated requests on input the attacker chooses (a document that is slow to process, a build that never ends) pile up running processes past every cap.

**A finite timeout on the subprocess call is not the bound.** Before clearing such a call on its timeout (or on a concurrency cap around it), read what the direct child is: a shell string, a script or a launcher that starts other programs → the timeout does not reach them. The SAFE rule for outbound calls above covers network calls, not process trees.

**Shapes:**
- **Python**: `subprocess.run(…, timeout=)`, `check_output(…, timeout=)`, `Popen.communicate(timeout=)` followed by `p.kill()` — each signals the one pid. `start_new_session=True` (or `process_group=0`) alone does not change that: the timeout still signals the one pid, not the group.
- **Node**: the `timeout` option of `execFile`, `exec`, `spawnSync` and `execSync` signals the one child pid, also with `detached: true`.
- **Go**: `exec.CommandContext` cancellation kills the one process, with two separate effects: (1) the descendants keep running; (2) when output is captured (`Output()`, `CombinedOutput()`, a `bytes.Buffer` or other non-file `Stdout`) and `cmd.WaitDelay` is unset, the call does not return until every descendant holding the pipe has exited — the handler, and any slot it holds, outlives its deadline. `WaitDelay` alone bounds the return (2), not the work (1); `SysProcAttr{Setpgid: true}` with the default cancel still signals the one pid.
- **Rust**: `Child::kill()` signals the one pid, also when the child was spawned with `process_group(0)`.
- **Ruby**: `Timeout.timeout { system(…) }` kills nothing — the child and its descendants keep running; around `Open3.capture2`/`capture3` the block does not return until the child exits. `Process.kill(sig, pid)` on a `spawn(…, pgroup: true)` child signals the one pid.
- **Any language**: a kill-on-timeout that names one process id while the child is a shell, script or launcher.

**SAFE**: the child is started in its own process group or session AND the timeout signals the whole group (POSIX `kill(-pgid, sig)` / `killpg`): Python `Popen(…, start_new_session=True)` (or `process_group=0`) with `os.killpg(p.pid, sig)` on `TimeoutExpired`; Node `spawn(…, { detached: true })` with `process.kill(-child.pid, sig)` from the timer; Go `SysProcAttr{Setpgid: true}` with `cmd.Cancel` killing `-cmd.Process.Pid` and a `cmd.WaitDelay` (both effects bounded); Rust `process_group(0)` with a group kill of `-pid`; Ruby `spawn(…, pgroup: true)` with `Process.kill(sig, -pid)`. Also not a finding: the child is one program run directly (no shell, no script) that starts no others — its timeout's kill reaches all of the work.

**Triage**: an attacker-reachable route that runs a shell, script or launcher on attacker-influenced input under a timeout (or slot) that signals only the direct child → Medium (the per-request bound and any concurrency cap stop limiting running processes: CPU, memory and process-table exhaustion); name both Go effects when both apply. Low when the attacker cannot make the descendants run long and cannot drive the route's volume. A one-shot CLI or operator job → Info at most.

## Unreleased resource leaks (CWE-404 / CWE-772)

Handles acquired per request but not released on **every** path (especially exception paths) accumulate until the process exhausts file descriptors, connection-pool slots, threads, or native memory — an availability DoS reachable from any handler that opens a resource under attacker-driven volume. This is the managed-language analogue of the Go leak above (Java/Kotlin, C#, Python, JS/Node, Go `io.Closer`).

**Recon — leak-prone patterns**:
- **`Closeable`/`AutoCloseable` opened without try-with-resources** — Java `new FileInputStream(...)`, `Socket`, `Connection`/`Statement`/`ResultSet` (JDBC), `InputStream`/`Reader` assigned to a local and closed only on the happy path (a throw before `close()` leaks).
- **`close()` inside `try` instead of `finally`** — any exception between open and `close()` skips release; pre-Java-7 idiom without `finally`, or `finally` that closes only the outer resource and leaks inner ones.
- **JDBC chains partially closed** — closing `Connection` but not `Statement`/`ResultSet`, or returning a pooled `Connection` only on success so errors drain the pool.
- **C# `IDisposable` without `using`** — `new SqlConnection(...)`/`FileStream` not wrapped in `using`/`await using` and not disposed in `finally`.
- **Python file/socket/cursor without `with`** — `open(...)`, `socket.socket()`, DB `cursor()` held in a variable and closed only on success; generators that `yield` an open handle never finalized.
- **Node.js streams/handles** — `fs.open`/`createReadStream`/DB clients without `finally`-close or pipeline error handling; listeners added per request via `.on(...)` never removed.
- **Native / pooled handles** — thread pools, `ExecutorService` never `shutdown()`, memory-mapped buffers, temp files opened but never deleted (cross-ref `insecure_temp_file.md`).

**Sanitizers / safe patterns**: language-native scoped release — Java try-with-resources `try (var in = ...) { }`, C# `using`, Python `with`, Go `defer x.Close()`; close inner-then-outer resources in `finally`; return pooled connections in `finally`; bound pool sizes and set acquisition timeouts so a leak fails fast rather than hanging.

**Triage**: a resource opened on a remote-reachable path with a release that is missing or skippable on exception → Low/Medium (resource exhaustion; raises to Medium when attacker-controlled request volume can drive exhaustion of a bounded pool/FD limit). A resource closed on all paths (try-with-resources/`using`/`with`/`defer`) is not a finding. Pure single-run scripts/CLIs where leak has no availability impact are Info at most.

## Panic / abort / uncaught-exception as DoS — memory-safe languages (CWE-248)

In a **memory-safe** language (Rust, Go, and to a lesser degree Python/Java/C#/Swift/Kotlin) the crown-jewel availability bug is usually **not** unbounded allocation — the compiler/runtime prevents memory corruption — but a **panic / abort / uncaught runtime exception reachable from untrusted input** that terminates the worker, poisons shared state, or (worst case) kills the whole process. One crafted request crashes the request (or the server), so this is a *concrete crashing sink*, **not** a "missing rate limit" hardening gap — the "don't flag a mere missing limit" rule does **not** dismiss it. This is an **enumerable class**: census EVERY panic-reachable site and report or clear each — a single bundled "the handlers panic on bad input" note that lumps N sites into one Low finding is the #1 recall miss here.

- **CWE-248** uncaught exception · **CWE-617** reachable assertion / `panic!` · trigger CWEs **CWE-369** (divide-by-zero), **CWE-190/191** (integer overflow/underflow panic), **CWE-476** (nil/None deref), out-of-bounds index/slice (the safe-language form of CWE-125/787 — it panics instead of corrupting).

**Reachability is the whole finding**: the crashing operand/index/operator must trace to untrusted input (path/query/header/body/decoded-JSON/config-from-untrusted-source) with no validating guard in between. A panic on a value the code has *already* bounds/type/`is_some`-checked, or one only reachable from trusted build-time/config input, is not a remote DoS.

### Rust sinks (flag when the value/index/operand is request-derived and unchecked)

```rust
// VULN — parse/lookup .unwrap()/.expect() on untrusted input → panic on the error case
let n: usize = q.size.parse().unwrap();                 // non-numeric → panic
let ids: Vec<String> = serde_json::from_str(&body).expect("json"); // malformed body → panic
let name = std::str::from_utf8(&bytes).unwrap();         // invalid UTF-8 → panic

// VULN — indexing / slicing with an attacker index or range → panic on out-of-range
let item = &store.items[&id];      // HashMap/BTreeMap `Index` panics on a MISSING key
let win  = &orders[start..end];    // slice out of range / start>end → panic
let first = &ids[0];               // empty Vec → panic
let c = s[i];                      // (byte) index; str slice on a non-char boundary also panics

// VULN — arithmetic panics
let per = total / ways;            // ways == 0 → panic (div/rem by zero panics in ALL profiles)
let left = stock - want;           // usize underflow; `a + b`/`a * b` overflow → panic ONLY in
                                   // debug / `overflow-checks=true` (RELEASE wraps unless checked_*)

// VULN — explicit / lock
panic!(...) / unreachable!() / todo!() / unimplemented!() / assert!(cond_from_input);
let g = shared.lock().unwrap();    // a POISONED lock (prior panic while held) makes EVERY later
                                   // .lock().unwrap() panic → one-off panic becomes a total outage
```
Safe forms: `?` / `match` / `if let` / `.get(i)` / `.get(&k)` returning `Option`, `.unwrap_or(..)`, `checked_*`/`saturating_*` arithmetic, an explicit length/`is_some` guard before indexing, `.lock()` with poisoning handled.

### Go sinks

```go
// VULN — type assertion WITHOUT the comma-ok form on untrusted/interface{} data → panic
sub := m["subtotal"].(float64)    // missing key or wrong type ({} / {"subtotal":"x"}) → panic
// safe: v, ok := m["subtotal"].(float64); if !ok { ... }

// VULN — nil-map write; index / slice with an attacker bound
tags[cart] = append(tags[cart], label) // writing a nil map → panic
ch := code[i]                          // string/slice index out of range → panic
sel := items[:take]                    // slice bound > len → panic
per := total / n                       // integer n==0 → panic
panic(...) / log.Fatal(...) / os.Exit(...) on an untrusted branch
```
**Go recovery nuance (drives severity):** `net/http` **recovers** a panic in the **handler goroutine** and returns 500 — so a handler-goroutine panic (including a nil-map write, a bad type assertion, or an out-of-range index) is an *error DoS* (cheap repeatable 500s / wasted work), Medium. It escalates to **High → whole-process crash (all connections)** in two cases `recover()` cannot save you from: (a) the same panic in a **goroutine you spawned** (`go func(){ … }()`) — an unrecovered goroutine panic takes down the process; and (b) a **runtime-*fatal* error** that is not a normal panic and is never recoverable — the classic one reachable from load is **concurrent map read+write** (`fatal error: concurrent map read and map write`) on a shared map written from multiple request goroutines without a lock (also stack exhaustion from unbounded recursion). Note the distinction: a **nil-map write** is a normal *recoverable* panic (Medium in a handler), whereas **concurrent** map access is *fatal* (High).

### Other languages (brief)
Unhandled `KeyError`/`IndexError`/`ValueError`/`int(x)`/`d[k]` (Python), `Integer.parseInt`/`list.get(i)`/NPE (Java), equivalent in C#/Kotlin/Swift on request data are typically caught by the WSGI/servlet/ASP.NET request boundary → a repeatable-500 *error DoS* (Low–Medium). They escalate to **High** when the crash escapes per-request recovery: a background thread/worker, a native-extension segfault, `sys.exit`/`os._exit`, or a process-fatal error.

### Severity / triage
- **Per-request panic that the runtime recovers** (axum/hyper drops the connection; Go `net/http` handler `recover`; WSGI/servlet 500) → **Low–Medium** error DoS. Still report it, still census every site — one request = one guaranteed 500, and it burns CPU on unwinding.
- **Panic/abort that kills the process or poisons shared state** → **High**: Rust `panic = "abort"` profile; a panic **while holding** a `Mutex`/`RwLock` (poisons it → every later locker panics); a panic in a spawned Rust task/thread or Go goroutine outside the handler; Go **concurrent** map read+write (`fatal error`, not recoverable) / stack exhaustion / other runtime-fatal; unwinding across an FFI/`extern "C"` boundary (abort/UB). (A Go nil-map write or bad type assertion in the *handler* goroutine is recovered → Medium, not here.)

### FALSE POSITIVE carve-outs
- `.unwrap()`/`.expect()`/index/slice on a **provably infallible** value at that point: a regex/`from_str` on a **string literal or a constant**, `.unwrap()` immediately after an explicit `is_some()`/length/`ok` check, indexing a slice whose length was just validated, `parse()` of an already-bounded value → not a finding.
- Panics reachable only from **trusted** input (build-time constants, a CLI arg on a local dev/CI tool, test code, config the operator writes) → not a remote DoS.
- `a + b` / `a - b` / `a * b` overflow panics require **debug / `overflow-checks=true`**; a default `--release` build **wraps** (a correctness/logic bug — see integer-handling — not a panic-DoS). State the `affected_build_config`. `/ 0` and `% 0` panic in **every** profile.
