#!/usr/bin/env python3
"""Render a llm-sast-scanner report (`<repo>_sast_report-*.md` or `sast_report-*.md`) into its two grouped views:
`<report>.grouped.html`, a self-contained triage page, and `<report>.grouped.md`, the same groups in markdown. A group
is the report's findings of one severity, sink line, class and Step 6 verdict: one finding shows its whole record; a
group of several shows its first record whole and a table of every member — finding, entry point, Adversarial line.
The report stays the checked record: the views count groups, the report's histogram counts findings. A summary counted
FROM the records, Pygments-highlighted Evidence in both themes, and the report's other text (summary, tables,
appendix) rendered from its markdown. Escapes all report text (Evidence quotes scanned code). No JS, no external
requests. The grouped markdown holds no `[SEVERITY] VULN-` record heading and no completion sentinel: read as a report,
it fails. Both views open with one legend read once from the report: findings against groups with the report's own
largest group as the example, what each verdict word its records carry means, and its Unverifiable entries — cards in
the html view, the same text in the markdown view. A group card's Step 6 chip is coloured by its verdict word.

Usage: report-to-triage-html.py REPORT.md [-o OUT.grouped.html] [--md-out OUT.grouped.md]
With no -o/--md-out, writes both beside the report: its name with `.md` replaced by `.grouped.html` and
`.grouped.md`. The report is never modified: an html output ending in .md, a markdown output not ending in
`.grouped.md`, an output naming the report itself, and a `.grouped.md` given as the report are refused. The views
belong beside the report, under names scope enumeration and report listing exclude. Exit 2 if the report cannot be
read; a non-zero exit is never a reason to fail a scan."""
import sys, os, re, html, argparse

# Record-heading / any-heading / fence recognition. Kept byte-identical to the shipped recheck's
# REC_HEAD_RX / ANY_HEAD_RX / FENCE_RX so a card is a record exactly where the gate reads one; this
# renderer needs no import and runs wherever python3 does.
VULN_ID = r"VULN-[A-Za-z0-9]+(?:-[A-Za-z0-9]+)*"
REC_HEAD = re.compile(r"^(?:#+ )?\**\[(CRITICAL|HIGH|MEDIUM|LOW|INFO[A-Z]*)\]\**\s+\**(" + VULN_ID + r")", re.I)
ANY_HEAD = re.compile(r"^(?:#+ )?\**\[(CRITICAL|HIGH|MEDIUM|LOW|INFO[A-Z]*|CONFIRMED|LIKELY)\]", re.I)
FENCE = re.compile(r"^\s*(?:```|~~~)")

try:
    import pygments  # noqa: F401  — only to report which mode the Evidence blocks rendered in
    PYGMENTS = True
except Exception:
    PYGMENTS = False

SEV_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4, "INFORMATIONAL": 4}
FIELD = re.compile(r"^\**(CWE|Files?|Entry points?|Worker record|Description|Impact|Flow|Judge|Adversarial|"
                   r"Remediation|Fix|Reference|Also at|Context|Blocked by)\**\s*:\s*\**\s*(.*)$", re.I)
EXT_LEXER = {"ts": "typescript", "tsx": "tsx", "js": "javascript", "jsx": "jsx", "mjs": "javascript",
             "py": "python", "rb": "ruby", "go": "go", "java": "java", "cs": "csharp", "php": "php",
             "rs": "rust", "c": "c", "cc": "cpp", "cpp": "cpp", "h": "c", "sh": "bash", "bash": "bash",
             "yaml": "yaml", "yml": "yaml", "json": "json", "sql": "sql", "hcl": "terraform", "tf": "terraform",
             "html": "html", "xml": "xml", "css": "css", "graphql": "graphql", "gql": "graphql", "toml": "toml",
             "dockerfile": "docker", "docker": "docker", "md": "markdown", "markdown": "markdown"}

def fenced_lines(lines):
    out, f = set(), False
    for i, l in enumerate(lines):
        if FENCE.match(l):
            f = not f
            out.add(i)  # the fence marker line itself is "in" a fence region for our purposes
        elif f:
            out.add(i)
    return out

def parse(text):
    """Ordered blocks: {'type':'prose','lines':[...]} or {'type':'rec','lines':[...], 'sev','id','cls','verdict'}."""
    lines = text.split("\n")
    fset = fenced_lines(lines)
    blocks = []
    cur = {"type": "prose", "lines": []}
    def flush():
        if cur.get("lines"):
            blocks.append(cur)
    for i, l in enumerate(lines):
        if i not in fset:
            m = REC_HEAD.match(l)
            if m:  # start a finding card
                flush()
                sev = m.group(1).upper(); sev = "INFO" if sev.startswith("INFO") else sev
                rest = re.sub(r"^(?:#+ )?\**\[[^\]]+\]\**\s*\**" + VULN_ID + r"\**", "", l)
                cls = re.sub(r"\[[^\]]*\]", "", rest.lstrip(" —-")).strip() or "finding"
                vm = re.search(r"\[(CONFIRMED|LIKELY|UNVERIFIABLE)\]", l, re.I)
                cur = {"type": "rec", "lines": [l], "sev": sev, "id": m.group(2), "cls": cls,
                       "verdict": (vm.group(1).upper() if vm else "")}
                continue
            # a section heading / sentinel / other head closes a card -> back to prose
            if (re.match(r"^#{1,3} ", l) or l.startswith("<!-- LLM-SAST-COMPLETE") or ANY_HEAD.match(l)) and cur["type"] == "rec":
                flush()
                cur = {"type": "prose", "lines": [l]}
                continue
        cur["lines"].append(l)
    flush()
    return blocks

def rec_fields(rec):
    """label -> value (first occurrence) + evidence {lang, code}. Body kept for the preservation check."""
    f, ev_lang, ev_code, i, L = {}, None, None, 1, rec["lines"]
    while i < len(L):
        m = FIELD.match(L[i])
        if m:
            lab = m.group(1).lower().rstrip("s"); val = m.group(2).strip()
            key = {"file": "File", "files": "File", "entry point": "Entry point", "entry points": "Entry point",
                   "worker record": "Worker record",
                   "cwe": "CWE", "description": "Description", "impact": "Impact", "flow": "Flow",
                   "judge": "Judge", "adversarial": "Adversarial", "remediation": "Remediation",
                   "fix": "Remediation", "reference": "Reference", "also at": "Also at", "context": "Context",
                   "blocked by": "Blocked by"}.get(m.group(1).lower(), m.group(1))
            # a field value may continue on following non-field, non-fence lines
            j = i + 1
            while j < len(L) and not FIELD.match(L[j]) and not FENCE.match(L[j]) and L[j].strip() and not L[j].lstrip().startswith("**Evidence"):
                val += " " + L[j].strip(); j += 1
            f.setdefault(key, val); i = j; continue
        if re.match(r"^\**Evidence\**\s*:", L[i]):
            j = i + 1
            while j < len(L) and not FENCE.match(L[j]):
                j += 1
            if j < len(L):
                fm = re.match(r"^\s*(?:```|~~~)([A-Za-z0-9_+.#-]*)", L[j]); ev_lang = (fm.group(1) if fm else "") or ""
                k = j + 1
                while k < len(L) and not FENCE.match(L[k]):
                    k += 1
                ev_code = "\n".join(L[j + 1:k]); i = k + 1; continue
            i = j; continue
        i += 1
    return f, ev_lang, ev_code

def source_path(filepath):
    """The first cited path of a `File:` value, without its `:line`/`:a-b` suffix, backticks or trailing note:
    `src/report.py:10` -> `src/report.py` (a lexer guess on `report.py:10` reads `.py:10` as the extension)."""
    s = re.sub(r"[`*]", "", filepath or "").strip()
    m = re.match(r"(.+?\.[A-Za-z0-9]+)(?=:\d|[,;\s(]|$)", s)
    return m.group(1) if m else re.sub(r":\d[\d:,-]*$", "", s)  # `Dockerfile:2`, a name without an extension

def highlight_code(code, lang, filepath):
    try:
        from pygments import highlight
        from pygments.lexers import get_lexer_by_name, guess_lexer_for_filename
        from pygments.formatters import HtmlFormatter
        lx = None
        path = source_path(filepath)
        ext = path.rsplit(".", 1)[-1].lower() if "." in os.path.basename(path) else ""
        name = EXT_LEXER.get((lang or "").lower()) or EXT_LEXER.get(ext)
        if not name and re.match(r"(?i)^(?:docker|container)file(?:[._-].*)?$", os.path.basename(path)):
            name = "docker"  # `Dockerfile`, `Dockerfile.dev`: the name, not an extension, says what it is
        if name:
            lx = get_lexer_by_name(name, stripnl=False, ensurenl=False)
        elif path:
            try: lx = guess_lexer_for_filename(path, code, stripnl=False, ensurenl=False)
            except Exception: lx = None
        if lx is None:
            raise ValueError("no lexer")
        out = highlight(code, lx, HtmlFormatter(nowrap=True))  # escapes code; emits class spans
        # the formatter ends the last line with a newline the code may not have: the block shows the code as cited
        return out[:-1] if out.endswith("\n") and not code.endswith("\n") else out
    except Exception:
        return html.escape(code)  # plain fallback — nothing dropped

# Evidence token colours, one palette per theme, keyed by Pygments' token hierarchy, which every Pygments version
# shares. A style's own CSS is never used: it sets a background and colours for one theme only, and its global `pre`
# rule reaches every block. A token no group names keeps the block's text colour. Every colour reads at 4.5:1 or more
# on its theme's `--code` background. (token path, dark, light)
TOKEN_GROUPS = (("Comment", "#8b949e", "#57606a"), ("Keyword", "#ff7b72", "#cf222e"), ("Operator.Word", "#ff7b72", "#cf222e"),
                ("Literal.String", "#a5d6ff", "#0a3069"), ("Literal.Number", "#79c0ff", "#0550ae"),
                ("Name.Builtin", "#79c0ff", "#0550ae"), ("Name.Constant", "#79c0ff", "#0550ae"),
                ("Name.Attribute", "#79c0ff", "#0550ae"), ("Name.Function", "#d2a8ff", "#8250df"),
                ("Name.Decorator", "#d2a8ff", "#8250df"), ("Name.Class", "#ffa657", "#953800"),
                ("Name.Tag", "#7ee787", "#116329"), ("Generic.Deleted", "#ffa198", "#82071e"),
                ("Generic.Inserted", "#7ee787", "#116329"))

def pyg_css():
    try:
        from pygments.token import STANDARD_TYPES, string_to_tokentype
    except Exception:
        return ""  # no Pygments: Evidence renders plain, in the block's text colour
    groups = [(string_to_tokentype(p), p, dk, lt) for p, dk, lt in TOKEN_GROUPS]
    by = {}
    for ttype, cls in STANDARD_TYPES.items():
        hits = [g for g in groups if cls and ttype in g[0]]
        if hits:
            _, path, dk, lt = max(hits, key=lambda g: len(g[1]))  # the most specific group
            by.setdefault((dk, lt, path == "Comment"), []).append(cls)
    dark, light = [], []
    for (dk, lt, ital), cls in sorted(by.items()):
        sel = ",".join(".evcode ." + c for c in sorted(cls))
        dark.append(sel + "{color:" + dk + (";font-style:italic" if ital else "") + "}")
        light.append(",".join(":root:not([data-theme=dark]) .evcode ." + c for c in sorted(cls)) + "{color:" + lt + "}")
    return "\n".join(dark) + "\n@media(prefers-color-scheme:light){" + "\n".join(light) + "}"

def colour_classes():
    """The token classes `pyg_css` gives a colour, the same reading of TOKEN_GROUPS: an empty set without Pygments."""
    try:
        from pygments.token import STANDARD_TYPES, string_to_tokentype
    except Exception:
        return set()
    groups = [string_to_tokentype(p) for p, _, _ in TOKEN_GROUPS]
    return {cls for ttype, cls in STANDARD_TYPES.items() if cls and any(ttype in g for g in groups)}

def md_inline(s):  # minimal, safe: escape then re-enable only `code` spans and **bold**
    s = html.escape(s)
    s = re.sub(r"`([^`]+)`", r"<code>\1</code>", s)
    s = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", s)
    return s

WARN_RX = re.compile(r"NOT CONVERGED|INCOMPLETE")
LIST_RX = re.compile(r"^(\s*)([-*+]|\d{1,9}[.)])\s+(.*)$")
SEP_CELL = re.compile(r"^:?-+:?$")

def md_cells(row):
    """A table row's cells: split on a `|` not written `\\|`, its outer pipes dropped, `\\|` read as `|`."""
    s = row.strip()
    s = s[1:] if s.startswith("|") else s
    s = s[:-1] if s.endswith("|") and not s.endswith("\\|") else s
    return [c.strip().replace("\\|", "|") for c in re.split(r"(?<!\\)\|", s)]

def md_table(rows):
    head, aligns = None, []
    if len(rows) > 1 and any(rows[1]) and all(SEP_CELL.match(c) for c in rows[1] if c):
        head, aligns, rows = rows[0], ["r" if c.endswith(":") and not c.startswith(":") else "" for c in rows[1]], rows[2:]
    def cells(tag, row):
        return "".join("<%s%s>%s</%s>" % (tag, ' class="r"' if k < len(aligns) and aligns[k] else "", md_inline(c), tag)
                       for k, c in enumerate(row))
    thead = "<thead><tr>" + cells("th", head) + "</tr></thead>" if head else ""
    return '<div class="tbl"><table>' + thead + "<tbody>" + "".join("<tr>" + cells("td", r) + "</tr>" for r in rows) + "</tbody></table></div>"

def md_block(lines):
    """Report text outside the finding cards as HTML: headings, paragraphs (each line kept on its own), lists, tables,
    rules, quotes and fenced code. Every character is escaped first and nothing inside a fence is read as markdown. A
    paragraph, item or quote naming NOT CONVERGED or INCOMPLETE is shown as a warning. A whole-line HTML comment (the
    report's completion sentinel) is not shown."""
    out, para, i, n = [], [], 0, len(lines)
    def flush():
        if para:
            out.append('<p%s>' % (' class="warn"' if WARN_RX.search(" ".join(para)) else "") + "<br>".join(md_inline(x) for x in para) + "</p>")
            del para[:]
    while i < n:
        l = lines[i]; s = l.strip()
        if FENCE.match(l):
            flush(); j = i + 1
            while j < n and not FENCE.match(lines[j]):
                j += 1
            out.append('<pre class="pcode">' + html.escape("\n".join(lines[i + 1:j])) + "</pre>"); i = j + 1; continue
        if not s or re.match(r"^<!--.*-->$", s):
            flush(); i += 1; continue
        m = re.match(r"^(#{1,6})\s+(.*?)\s*#*$", s)
        if m:
            flush(); lv = {1: 2, 2: 2, 3: 3}.get(len(m.group(1)), 4)
            out.append("<h%d>%s</h%d>" % (lv, md_inline(m.group(2)), lv)); i += 1; continue
        if re.match(r"^(?:-{3,}|\*{3,}|_{3,})$", s):
            flush(); out.append("<hr>"); i += 1; continue
        if s.startswith("|"):
            flush(); j = i
            while j < n and lines[j].strip().startswith("|"):
                j += 1
            out.append(md_table([md_cells(x) for x in lines[i:j]])); i = j; continue
        if s.startswith(">"):
            flush(); j = i; q = []
            while j < n and lines[j].strip().startswith(">"):
                q.append(re.sub(r"^\s*>\s?", "", lines[j])); j += 1
            out.append('<div class="callout%s">' % (" warn" if WARN_RX.search(" ".join(q)) else "") + "<br>".join(md_inline(x) for x in q) + "</div>")
            i = j; continue
        lm = LIST_RX.match(l)
        if lm:
            flush(); ordered = lm.group(2)[0].isdigit(); items = []; j = i
            while j < n:
                mm = LIST_RX.match(lines[j])
                if mm and mm.group(2)[0].isdigit() == ordered:
                    items.append([mm.group(2), mm.group(3)]); j += 1; continue
                if not mm and lines[j][:1] in (" ", "\t") and lines[j].strip() and not FENCE.match(lines[j]):
                    items[-1][1] += " " + lines[j].strip(); j += 1; continue  # an item's continuation line
                break
            tag = "ol" if ordered else "ul"
            out.append('<%s class="md">' % tag + "".join(
                '<li%s>' % (' class="warn"' if WARN_RX.search(tx) else "")
                + ('<span class="num">%s</span> ' % html.escape(mk) if ordered else "") + md_inline(tx) + "</li>"
                for mk, tx in items) + "</%s>" % tag)
            i = j; continue
        para.append(s); i += 1
    flush()
    return "".join(out)

CSS = """
:root{--bg:#0f1115;--panel:#161922;--panel2:#1b1f2a;--ink:#e7e9ee;--muted:#9aa3b2;--line:#2a2f3a;--code:#12141a;--chip:#232838;
--crit:#e5484d;--high:#f5a524;--med:#e8c468;--low:#4c8dff;--info:#8b93a7;--ok:#3fb27f;--okbg:#10231a;--warn:#f5a524;--warnbg:#241a08;--note:#8b93a7;--notebg:#171a22;
--mono:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;--sans:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Arial,sans-serif;}
@media(prefers-color-scheme:light){:root:not([data-theme=dark]){--bg:#f6f7f9;--panel:#fff;--panel2:#fbfbfd;--ink:#1a1d24;--muted:#5a6475;--line:#e3e6ec;--code:#f3f4f7;--chip:#eef1f6;--notebg:#f3f4f7;--okbg:#eafaf1;--warnbg:#fdf4e3;}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.6 var(--sans)}
.wrap{max-width:1080px;margin:0 auto;padding:26px 20px 90px}
h1{font-size:21px;margin:0 0 2px}.sub{color:var(--muted);margin:0 0 20px;font-size:13px}
.doc{margin:14px 0;font-size:14px}.doc h2{font-size:18px;margin:26px 0 8px}.doc h3{font-size:16px;margin:20px 0 6px}.doc h4{font-size:14.5px;margin:16px 0 6px}
.doc p{margin:6px 0}.doc .warn{border:1px solid var(--warn);background:var(--warnbg);border-radius:8px;padding:10px 12px;font-weight:600;list-style:none}
.doc ul.md{margin:6px 0;padding-left:22px}.doc ol.md{margin:6px 0;padding-left:6px;list-style:none}.doc .num{color:var(--muted);font-family:var(--mono);font-size:12.5px}
.tbl{overflow-x:auto;margin:10px 0}.doc table{border-collapse:collapse;font-size:13px}.doc th,.doc td{border:1px solid var(--line);padding:5px 9px;text-align:left;vertical-align:top}
.doc th{background:var(--panel2);font-weight:600}.doc th.r,.doc td.r{text-align:right}.doc hr{border:0;border-top:1px solid var(--line);margin:18px 0}
code{font-family:var(--mono);font-size:.92em;background:var(--chip);padding:1px 5px;border-radius:4px}
pre.pcode{margin:10px 0;padding:10px 12px;overflow:auto;background:var(--code);border:1px solid var(--line);border-radius:8px;font:12.5px/1.5 var(--mono);color:var(--ink)}
.dash{display:flex;gap:10px;flex-wrap:wrap;margin:6px 0 18px}
.stat{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:10px 15px;min-width:86px}
.stat .n{font-size:22px;font-weight:700}.stat .l{font-size:12px;font-weight:600;color:var(--ink);text-transform:uppercase;letter-spacing:.05em}
.stat .g{font-size:11px;font-weight:400;color:var(--muted);text-transform:none;letter-spacing:0;margin-top:2px}
.stat.CRITICAL .n{color:var(--crit)}.stat.HIGH .n{color:var(--high)}.stat.MEDIUM .n{color:var(--med)}.stat.LOW .n{color:var(--low)}
.chip{display:inline-flex;align-items:center;font:600 11px/1 var(--sans);letter-spacing:.04em;padding:5px 9px;border-radius:999px;background:var(--chip);text-transform:uppercase}
.chip.CRITICAL{background:var(--crit);color:#fff}.chip.HIGH{background:var(--high);color:#241a08}.chip.MEDIUM{background:var(--med);color:#241a08}.chip.LOW{background:var(--low);color:#fff}.chip.INFO{background:var(--chip);color:var(--ink)}
.chip.v{background:transparent;border:1px solid var(--ok);color:var(--ok)}.chip.v.LIKELY{border-color:var(--warn);color:var(--warn)}
details.tri{background:var(--panel);border:1px solid var(--line);border-left:4px solid var(--line);border-radius:10px;margin:9px 0;overflow:hidden}
details.tri.CRITICAL{border-left-color:var(--crit)}details.tri.HIGH{border-left-color:var(--high)}details.tri.MEDIUM{border-left-color:var(--med)}details.tri.LOW{border-left-color:var(--low)}
details.tri>summary{list-style:none;cursor:pointer;padding:12px 15px;display:flex;align-items:center;gap:10px;flex-wrap:wrap}
details.tri>summary::-webkit-details-marker{display:none}
.tri .id{color:var(--muted);font-weight:500;font-size:13px}.tri .oneline{color:var(--muted);font-size:13px;flex:1 1 240px}
details.tri[open]>summary{border-bottom:1px solid var(--line)}.tri .body{padding:13px 16px}
.field{margin:8px 0}.field .lab{font-weight:600}.meta{display:flex;flex-wrap:wrap;gap:5px 16px;color:var(--muted);font-size:13px;margin:4px 0 8px}.meta b{color:var(--ink)}
.ev{margin:12px 0;border:1px solid var(--line);border-radius:8px;overflow:hidden;background:var(--code)}
.ev .bar{font:600 12px var(--mono);color:var(--muted);padding:7px 12px;border-bottom:1px solid var(--line);background:var(--panel2)}
pre.evcode{margin:0;padding:12px 14px;overflow:auto;font-family:var(--mono);font-size:12.5px;line-height:1.55;color:var(--ink)}
.callout{border-left:3px solid var(--note);background:var(--notebg);padding:9px 13px;border-radius:0 6px 6px 0;margin:9px 0}
.callout .lab{font-weight:700;font-size:11px;letter-spacing:.03em;text-transform:uppercase;color:var(--muted);margin-bottom:3px}
.callout.rem{border-color:var(--ok);background:var(--okbg)}.callout.rem .lab{color:var(--ok)}
.callout.adv{border-color:var(--warn);background:var(--warnbg)}.callout.adv .lab{color:var(--warn)}
.flow{margin:6px 0;padding-left:20px}.flow li{font-family:var(--mono);font-size:12px;color:var(--muted);margin:2px 0}
.field.ref{color:var(--muted);font-size:13px;margin-top:12px}
.chip.v.DOWNGRADED,.chip.v.DISPUTED{border-color:var(--warn);color:var(--warn)}.chip.v.WITHDRAWN,.chip.v.NOVERDICT{border-color:var(--line);color:var(--muted)}
.lg{margin:0 0 20px}.lg h2{font-size:15px;margin:0 0 10px}.lg p{font-size:13.5px;line-height:1.5;margin:4px 0}.lg code{overflow-wrap:anywhere}
.lg .grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:10px}
.lg .card{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:12px 14px}
.lg .card h3{margin:0 0 8px;font-size:12px;text-transform:uppercase;letter-spacing:.06em;color:var(--muted)}
.lg .big{display:flex;flex-wrap:wrap;align-items:baseline;gap:8px;margin:2px 0 6px}.lg .big .n{font-size:24px;font-weight:700}.lg .big .u{color:var(--muted);font-size:12.5px}.lg .big .arr{color:var(--muted);font-size:18px}
.lg .row{display:flex;gap:9px;align-items:flex-start;margin:7px 0;font-size:13.5px;line-height:1.45}.lg .row .chip{flex:0 0 auto;margin-top:1px}
.lg .m{color:var(--muted);font-size:12.5px;margin-top:8px}
.lg .ex{margin-top:9px;padding:8px 10px;border-radius:8px;background:var(--panel2);border:1px dashed var(--line);font-size:13px;line-height:1.5}
.lg .unv{margin-top:10px;display:flex;gap:10px;align-items:center;background:var(--notebg);border:1px solid var(--line);border-left:3px solid var(--note);border-radius:8px;padding:9px 12px;font-size:13.5px}.lg .unv .n{font-size:18px;font-weight:700}
"""

def card_body(b):
    """One record's card body (its fields, Flow, Evidence, callouts) and summary line, as the triage view shows it."""
    f, ev_lang, ev_code = rec_fields(b)
    impact = f.get("Impact", f.get("Description", ""))
    oneline = html.escape((impact[:150] + "…") if len(impact) > 150 else impact)
    vchip = f'<span class="chip v {b["verdict"]}">{html.escape(b["verdict"].title())}</span>' if b["verdict"] else ""
    meta_parts = [f'<span><b>{k}</b> {md_inline(f[k])}</span>' for k in ("CWE", "File", "Entry point", "Worker record") if f.get(k)]
    body = [f'<div class="meta">{"".join(meta_parts)}</div>']
    for lab in ("Description", "Impact"):
        if f.get(lab):
            body.append(f'<div class="field"><span class="lab">{lab}.</span> {md_inline(f[lab])}</div>')
    if f.get("Flow"):
        steps = [s.strip() for s in re.split(r"[→→]", f["Flow"]) if s.strip()]
        body.append('<div class="field"><span class="lab">Flow</span><ol class="flow">' +
                    "".join(f"<li>{md_inline(s)}</li>" for s in steps) + "</ol></div>")
    for lab in ("Also at", "Context"):
        if f.get(lab):
            body.append(f'<div class="field"><span class="lab">{lab}.</span> {md_inline(f[lab])}</div>')
    if ev_code is not None:
        bar = html.escape(f.get("File", ev_lang or "evidence"))
        body.append(f'<div class="ev"><div class="bar">{bar}</div><pre class="evcode">{highlight_code(ev_code, ev_lang, f.get("File"))}</pre></div>')
    for lab, cls in (("Judge", ""), ("Adversarial", "adv"), ("Remediation", "rem")):
        if f.get(lab):
            body.append(f'<div class="callout {cls}"><div class="lab">{lab}</div>{md_inline(f[lab])}</div>')
    if f.get("Blocked by"):
        body.append(f'<div class="callout adv"><div class="lab">Blocked by</div>{md_inline(f["Blocked by"])}</div>')
    if f.get("Reference"):  # last: what the finding was judged against, read after its remediation
        body.append(f'<div class="field ref"><span class="lab">Reference.</span> {md_inline(f["Reference"])}</div>')
    summ = (f'<span class="chip {b["sev"]}">{b["sev"].title()}</span> '
            f'<strong>{html.escape(b["id"])} — {html.escape(b["cls"])}</strong> {vchip} '
            f'<span class="oneline">{("— " + oneline) if oneline else ""}</span>')
    return summ, "".join(body), f

VERDICT_WORDS = ("STANDING", "DOWNGRADED", "DISPUTED", "WITHDRAWN")

def sink_line(file_value):
    """A `File:` value's first `path:line` (a range by its first line), else the value as written."""
    s = re.sub(r"[`*]", "", file_value or "").strip()
    m = re.search(r"([^\s,;()]+?):(\d+)", s)
    return f"{m.group(1)}:{m.group(2)}" if m else (s or "(no file)")

def step6_word(adv):
    """The Step 6 verdict a record's `Adversarial:` line opens with, else what stands there (a record Step 6 did not judge)."""
    m = re.match(r"\s*\**\s*([A-Za-z]+)", adv or "")
    if m and m.group(1).upper() in VERDICT_WORDS:
        return m.group(1).upper()
    return "no Step 6 verdict" if not (adv or "").strip() else re.split(r"\s[—–-]\s|[.;(]", adv.strip())[0][:40]

def class_of(r):
    """A record's class as the recheck reads it: the stem of the first reference file its `Reference:` line names
    (`references/<stem>.md`), else the words of its heading — so one class spelled two ways (a title, a display name,
    the stem) at one sink is one group."""
    for l in r["lines"]:
        m = re.search(r"references/([a-z0-9_]+)\.md", l)
        if m and re.match(r"^\**Reference:", l.strip()):
            return m.group(1)
    return r["cls"]


def groups_of(blocks):
    """The blocks in report order, each run of records (one severity section) grouped by (severity, sink line, class,
    Step 6 verdict) in first-appearance order: [('prose', block) | ('group', key, [records])]."""
    out, run = [], []
    def flush():
        g = {}
        for r in run:
            f, _, _ = rec_fields(r)
            g.setdefault((r["sev"], sink_line(f.get("File", "")), class_of(r), step6_word(f.get("Adversarial", ""))), []).append(r)
        out.extend(("group", k, v) for k, v in g.items())
        run.clear()
    for b in blocks:
        if b["type"] == "rec":
            run.append(b)
        else:
            flush()
            k = next((i for i, l in enumerate(b["lines"]) if re.match(r"^#{1,2}\s+Appendix\b", l, re.I)), None)
            if k is None:
                out.append(("prose", b)); continue
            if any(l.strip() for l in b["lines"][:k]):  # the text before the heading is kept; the views end where the appendix begins
                out.append(("prose", {"type": "prose", "lines": b["lines"][:k]}))
            out.append(("appendix", {"type": "prose", "lines": b["lines"][k:]})); run.clear(); return out
    flush()
    return out



GROUP_IDS = 6  # a group's title names its first members by id, then counts the rest


def group_ids(members):
    """A group's ids for its title, as a single card's title leads with its id: `VULN-062, VULN-1204`, or the first
    GROUP_IDS and `+<n> more` — every card, single or grouped, opens with the VULN ids it holds."""
    ids = [m["id"] for m in members]
    return ", ".join(ids[:GROUP_IDS]) + (f" +{len(ids) - GROUP_IDS} more" if len(ids) > GROUP_IDS else "")


def group_counts(seq):
    """Groups per severity, as the view lays them out (a group never spans two severities)."""
    out = {}
    for x in seq:
        if x[0] == "group":
            out[x[1][0]] = out.get(x[1][0], 0) + 1
    return out


def group_word(n):
    return f"{n} group" + ("" if n == 1 else "s")


# The legend's verdict words — (word, label, meaning) in the order shown; a word is listed only where a record carries it.
VERDICT_HELP = (
    ("CONFIRMED", "Confirmed", "Every check passed: reachable, nothing on the way makes the input safe, the attack works."),
    ("LIKELY", "Likely", "Most checks passed; one uncertainty remains."))
STEP6_HELP = (
    ("STANDING", "Standing", "A second, adversarial review could not disprove it. Severity kept."),
    ("DOWNGRADED", "Downgraded", "Real, but needs something extra — a privileged position, a non-default setting, or "
                                 "another finding first. Severity shown is already lowered."),
    ("DISPUTED", "Disputed", "Reasonable doubt it can be exploited in practice, on a point the code does not settle. "
                             "Severity shown is already lowered."),
    ("WITHDRAWN", "Withdrawn", "No believable attack despite the bug; normally dropped from the report."))
NO_WORD = "No verdict word: the review did not judge it (for example, its severity was not sent to review)."
FINDING_TXT = "A **finding** is one entry point reaching vulnerable code — the size of the exposure."
GROUP_TXT = "A **group** is findings on the same line, type, severity and verdict — roughly one fix."
SAME_TXT = "Every group here holds one finding, so the two numbers are equal."


def step6_chip(word):
    """A group card's chip class for its Step 6 word: the verdict itself, else NOVERDICT — never the report's text."""
    return word if word in VERDICT_WORDS else "NOVERDICT"


def legend_example(seq):
    """This report's own example: the first largest group of the highest severity whose findings outnumber its groups,
    at a sink with a line — (severity, its findings, its groups, first id, members, sink, distinct entry points) — or None."""
    nf, ng = {}, group_counts(seq)
    for x in seq:
        if x[0] == "group":
            nf[x[1][0]] = nf.get(x[1][0], 0) + len(x[2])
    for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
        if nf.get(s, 0) <= ng.get(s, 0):
            continue
        cands = [x for x in seq if x[0] == "group" and x[1][0] == s and len(x[2]) > 1 and re.search(r":\d+$", x[1][1])]
        if not cands:
            continue
        (_, sink, _, _), members = max(cands, key=lambda x: len(x[2]))[1:]  # the first of the largest
        eps = [" ".join(rec_fields(m)[0].get("Entry point", "").split()) for m in members]
        return s, nf[s], ng[s], members[0]["id"], len(members), sink, all(eps) and len(set(eps)) == len(members)
    return None


def example_text(ex, path):
    """The example after its severity, with `path` standing for the sink: (before the path, after it)."""
    s, nf, ng, first, n, sink, distinct = ex
    before = f"{nf} findings in {group_word(ng)}. {first} and {n - 1} more " + ("reach" if distinct else "sit at")
    after = (f"from {n} entry points — " if distinct else "— ") + f"one fix covers {'both' if n == 2 else f'all {n}'}."
    return before, after


# The report's Unverifiable section and its entries: an entry's line opens with its id, after any `#` marks and its
# `[UNVERIFIABLE]` tag, then ` — ` and its title; a `needs context:` line, or a summary bullet naming an entry, is none.
UNV_SECTION = re.compile(r"^#{1,3}\s+\**(Unverifiable(?:\s+Findings)?)\**\s*$", re.I)
UNV_ENTRY = re.compile(r"^(?:#+ )?\**(?:\[UNVERIFIABLE\]\**\s*)?\**((?:UNV|VULN)-[A-Za-z0-9]+(?:-[A-Za-z0-9]+)*)\**\s+[—–-]\s")
UNV_TAG = re.compile(r"^(?:#+ )?\**\[UNVERIFIABLE\]", re.I)


def unverifiable_entries(seq):
    """(entry ids, the section's heading) from the report's text before its appendix: the entries under an
    `Unverifiable` / `Unverifiable Findings` heading up to the next `#`/`##` heading that is no entry, and any line
    tagged `[UNVERIFIABLE]` with an id."""
    ids, title = [], ""
    for x in seq:
        if x[0] != "prose":
            continue
        L = x[1]["lines"]; fl = fenced_lines(L); inside = False
        for k, l in enumerate(L):
            if k in fl:
                continue
            h = UNV_SECTION.match(l)
            if h:
                inside, title = True, title or h.group(1)
                continue
            m = UNV_ENTRY.match(l)
            if inside and re.match(r"^#{1,2}\s", l) and not m:
                inside = False
            if m and (inside or UNV_TAG.match(l)):
                ids.append(m.group(1))
    return ids, title


def unverifiable_text(n, title):
    where = f"listed under {title.title()}" if title else "marked `[UNVERIFIABLE]` in the report"
    return ((f"A question the code alone can't settle, {where}. Its" if n == 1 else
             f"Questions the code alone can't settle, {where}. Each") + " `Blocked by:` line says what is missing. Not in the totals.")


def legend_parts(seq):
    """What the legend shows, read once for both views: None when the report has no record and no Unverifiable entry."""
    recs = [m for x in seq if x[0] == "group" for m in x[2]]
    uids, utitle = unverifiable_entries(seq)
    if not recs and not uids:
        return None
    have = {r["verdict"] for r in recs}
    words = {step6_word(rec_fields(r)[0].get("Adversarial", "")) for r in recs}
    rev = [h for h in STEP6_HELP if h[0] in words]
    return {"n": len(recs), "g": sum(1 for x in seq if x[0] == "group"), "ex": legend_example(seq) if recs else None,
            "conf": [h for h in VERDICT_HELP if h[0] in have], "rev": rev,  # a scan run without the review: no review block
            "noword": bool(rev) and bool(words - set(VERDICT_WORDS)),
            "unv": (len(uids), utitle) if uids else None}


def count_line(n, g):
    return f"{n} finding{'' if n == 1 else 's'} → {group_word(g)}"


def legend_lines(seq):
    """The legend as the markdown view shows it, between the counts and the report's text: one line per paragraph and
    per item — findings against groups with this report's example, the verdict words its records carry, its
    Unverifiable entries."""
    P = legend_parts(seq)
    if not P:
        return []
    o = ["## How to read this report", ""]
    if P["n"]:
        o += [f"**Findings vs groups** — {count_line(P['n'], P['g'])}.", "", "- " + FINDING_TXT, "- " + GROUP_TXT]
        if P["ex"]:
            b, a = example_text(P["ex"], P["ex"][5])
            o.append(f"- Example: **{P['ex'][0].title()}** — {b} `{P['ex'][5]}` {a}")
        elif P["n"] == P["g"]:
            o.append("- " + SAME_TXT)
        o.append("")
    if P["conf"]:
        o += ["**How sure the scanner is**", ""] + [f"- **{lab}**: {t}" for _, lab, t in P["conf"]] + [""]
    if P["rev"]:
        o += ["**Adversarial review** — the word that opens each finding's `Adversarial:` line", ""]
        o += [f"- **{lab}**: {t}" for _, lab, t in P["rev"]] + (["- " + NO_WORD] if P["noword"] else []) + [""]
    if P["unv"]:
        o += [f"**Unverifiable · {P['unv'][0]}** — {unverifiable_text(*P['unv'])}", ""]
    return o[:-1] if o[-1] == "" else o


def short_path(p):
    """A sink path as the html legend's card shows it: whole when short, else `…/` and its last two parts."""
    return p if len(p) <= 44 else "…/" + "/".join(p.split("/")[-2:])


def legend_html(seq):
    """The legend as the html view shows it: a card per block in one grid, the Unverifiable entries in a bar below; the
    same parts as the markdown view, every value escaped."""
    P = legend_parts(seq)
    if not P:
        return ""
    E = html.escape
    row = lambda tok, lab, t: f'<div class="row"><span class="chip v {tok}">{E(lab)}</span><span>{md_inline(t)}</span></div>'
    cards = []
    if P["n"]:
        n, g = P["n"], P["g"]
        c = (f'<div class="card"><h3>Findings vs groups</h3><div class="big"><span class="n">{n}</span>'
             f'<span class="u">finding{"" if n == 1 else "s"}</span><span class="arr">→</span><span class="n">{g}</span>'
             f'<span class="u">group{"" if g == 1 else "s"}</span></div><p>{md_inline(FINDING_TXT)}</p><p>{md_inline(GROUP_TXT)}</p>')
        if P["ex"]:
            s, sink = P["ex"][0], P["ex"][5]
            b, a = example_text(P["ex"], sink)
            c += (f'<div class="ex"><span class="chip {s}">{s.title()}</span> {E(b)} '
                  f'<code title="{E(sink)}">{E(short_path(sink))}</code> {E(a)}</div>')
        elif n == g:
            c += f'<div class="ex">{md_inline(SAME_TXT)}</div>'
        cards.append(c + "</div>")
    if P["conf"]:
        cards.append('<div class="card"><h3>How sure the scanner is</h3>' + "".join(row(w, lab, t) for w, lab, t in P["conf"]) + "</div>")
    if P["rev"]:
        cards.append('<div class="card"><h3>Adversarial review</h3>' + "".join(row(w, lab, t) for w, lab, t in P["rev"])
                     + (f'<p class="m">{md_inline(NO_WORD)}</p>' if P["noword"] else "") + "</div>")
    out = '<section class="lg"><h2>How to read this report</h2>' + (f'<div class="grid">{"".join(cards)}</div>' if cards else "")
    if P["unv"]:
        out += (f'<div class="unv"><span class="n">{P["unv"][0]}</span><span><strong>Unverifiable.</strong> '
                f'{md_inline(unverifiable_text(*P["unv"]))}</span></div>')
    return out + "</section>"


def render_grouped(blocks, title):
    recs = [b for b in blocks if b["type"] == "rec"]
    counts = {}
    for r in recs:
        counts[r["sev"]] = counts.get(r["sev"], 0) + 1
    seq = groups_of(blocks)
    ngroups = sum(1 for x in seq if x[0] == "group")
    gcount = group_counts(seq)  # the tiles count findings, as the report's histogram does; a quiet line says how many groups
    tiles = "".join(f'<div class="stat {s}"><div class="n">{counts.get(s,0)}</div><div class="l">{s.title()}</div>'
                    f'<div class="g">{group_word(gcount.get(s, 0))}</div></div>'
                    for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO") if counts.get(s))
    out = ['<!doctype html><html lang="en"><head><meta charset="utf-8">',
           '<meta name="viewport" content="width=device-width,initial-scale=1">',
           '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'; img-src data:">',
           f'<title>{html.escape(title)}</title><style>{CSS}\n{pyg_css()}</style></head><body><div class="wrap">',
           f'<h1>{html.escape(title)}</h1><div class="sub">Grouped triage view · {len(recs)} findings in {ngroups} groups · '
           f'generated from the report (counts from records)</div>',
           f'<div class="dash">{tiles}</div>']
    leg = legend_html(seq)  # between the tiles and the report's own text, open, as the markdown view shows it
    if leg:
        out.append(leg)
    for x in seq:
        if x[0] == "appendix":
            out.append(f'<section class="doc"><h2>Appendix</h2><p>The scan&#x27;s audit trail — disposition table, ledger, coverage, '
                       f'pass logs — is in the report, {html.escape(title)}, and not repeated here.</p></section>')
            continue
        if x[0] == "prose":
            doc = md_block(x[1]["lines"])
            if doc:
                out.append(f'<section class="doc">{doc}</section>')
            continue
        (sev, sink, cls, word), members = x[1], x[2]
        summ, body, _ = card_body(members[0])
        if len(members) == 1:
            out.append(f'<details class="tri {sev}"><summary>{summ}</summary><div class="body">{body}</div></details>')
            continue
        rows = "".join(f'<tr><td>{html.escape(m["id"])}</td><td>{md_inline(rec_fields(m)[0].get("Entry point", ""))}</td>'
                       f'<td>{md_inline(rec_fields(m)[0].get("Adversarial", ""))}</td></tr>' for m in members)
        gsumm = (f'<span class="chip {sev}">{sev.title()}</span> <strong>{html.escape(group_ids(members))} — {html.escape(cls)} at {html.escape(sink)}</strong> '
                 f'<span class="chip v {step6_chip(word)}">{html.escape(word)}</span> <span class="oneline">— {len(members)} findings</span>')
        out.append(f'<details class="tri {sev}"><summary>{gsumm}</summary><div class="body">'
                   f'<div class="field"><span class="lab">Representative.</span> {html.escape(members[0]["id"])} — the record below; '
                   f'every member is in the table after it, its full record in the report.</div>{body}'
                   f'<table><thead><tr><th>Finding</th><th>Entry point</th><th>Adversarial</th></tr></thead><tbody>{rows}</tbody></table>'
                   f'</div></details>')
    out.append("</div></body></html>")
    return "\n".join(out), recs, counts, seq

def md_cell(s):
    """A value as one markdown table cell: no pipe, line break or tag survives to change the table or the page."""
    return " ".join((s or "").split()).replace("\\", "\\\\").replace("|", "\\|").replace("<", "&lt;").replace(">", "&gt;")

def grouped_md(seq, report_name, n_recs):
    """The grouped view in markdown: the report's other text as written, each group under a heading of its own form
    (`### <SEVERITY> · …`, never a `[SEVERITY] VULN-` record heading), no completion sentinel."""
    ng = sum(1 for x in seq if x[0] == "group")
    o = [f"# Grouped view — {report_name}", "",
         f"{n_recs} findings in {ng} groups. A group of several shows its first record and a table of every member. "
         f"`{report_name}` is the checked record — its histogram counts findings, this view counts groups.", ""]
    # findings and groups per severity, as the html view's tiles show them: a plain line, never a heading
    nf, ngs = {}, group_counts(seq)
    for x in seq:
        if x[0] == "group":
            nf[x[1][0]] = nf.get(x[1][0], 0) + len(x[2])
    sevs = [s_ for s_ in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO") if nf.get(s_)]
    if sevs:
        o += ["Findings (groups) by severity: " + " · ".join(f"{s_.title()} {nf[s_]} ({group_word(ngs.get(s_, 0))})" for s_ in sevs) + ".", ""]
    leg = legend_lines(seq)  # the html view's legend, the same lines
    if leg:
        o += leg + [""]
    for x in seq:
        if x[0] == "appendix":
            o += ["## Appendix", "", f"The scan's audit trail — disposition table, ledger, coverage, pass logs — is in `{report_name}`, not repeated here.", ""]
            continue
        if x[0] == "prose":
            o.extend(l for l in x[1]["lines"] if not l.startswith("<!-- LLM-SAST-COMPLETE") and not REC_HEAD.match(l))
            continue
        (sev, sink, cls, word), members = x[1], x[2]
        first = members[0]
        head = re.sub(r"^(?:#+ )?\**\[[^\]]+\]\**\s*", "", first["lines"][0])
        if len(members) == 1:
            o.append(f"### {sev} · {head}")
            o.extend(first["lines"][1:])
            continue
        o.append(f"### {sev} · {group_ids(members)} — {cls} at {sink} · {word} · {len(members)} findings")
        o.append("")
        o.append(f"Representative {first['id']} — {head}")
        o.extend(first["lines"][1:])
        o.append("")
        o.append("| Finding | Entry point | Adversarial |")
        o.append("|---|---|---|")
        for m in members:
            f_m, _, _ = rec_fields(m)
            o.append(f"| {md_cell(m['id'])} | {md_cell(f_m.get('Entry point', ''))} | {md_cell(f_m.get('Adversarial', ''))} |")
        o.append("")
    o.append(f"_Generated from `{report_name}` by report-to-triage-html.py: {n_recs} findings in {ng} groups._")
    return "\n".join(o) + "\n"

# --- self-check oracle (advisor): cards==headings, content preserved, tag allowlist, tiles-from-records ---
ALLOWED = {"html", "head", "meta", "title", "style", "body", "div", "h1", "h2", "h3", "p", "span",
           "details", "summary", "pre", "code", "ol", "ul", "li", "strong", "em", "b", "br", "section",
           "h4", "hr", "table", "thead", "tbody", "tr", "th", "td"}

def selfcheck(text, htmlout, mdout, blocks, recs, seq):
    warns = []
    lines_ = text.split("\n"); fl = fenced_lines(lines_)
    n_head = sum(1 for i, ln in enumerate(lines_) if i not in fl and REC_HEAD.match(ln))  # fenced-aware, matches parse()
    members = [m for x in seq if x[0] == "group" for m in x[2]]
    if len(members) != len(recs) or len(recs) != n_head:
        warns.append(f"group members({len(members)}) / parsed records({len(recs)}) / report record-headings({n_head}) differ")
    if len({id(m) for m in members}) != len(members):
        warns.append("a record stands in two groups")
    n_cards = len(re.findall(r"<details class=\"tri", htmlout))
    if n_cards != sum(1 for x in seq if x[0] == "group"):
        warns.append(f"cards({n_cards}) != groups({sum(1 for x in seq if x[0] == 'group')})")
    tags = set(t.lower() for t in re.findall(r"<([a-zA-Z][a-zA-Z0-9]*)", htmlout))
    foreign = tags - ALLOWED
    if foreign:
        warns.append(f"non-allowlisted tags emitted: {sorted(foreign)}")
    # the legend names ids and a sink of its own: the content checks below read each view without it
    leg_h, leg_m = legend_html(seq), "\n".join(legend_lines(seq))
    if leg_h and (htmlout.count(leg_h) != 1 or mdout.count(leg_m) != 1):
        warns.append("the legend is not in each view exactly once")
    htmlout, mdout = htmlout.replace(leg_h, "", 1), mdout.replace(leg_m, "", 1)
    nrm = lambda s: re.sub(r"[^a-z0-9]", "", s.lower())
    hay = nrm(html.unescape(re.sub(r"<[^>]+>", " ", htmlout)))  # computed ONCE
    missing = 0
    for x in seq:
        if x[0] != "group":
            continue
        f, _lang, ev = rec_fields(x[2][0])  # the representative: whole
        for v in f.values():
            nv = nrm(v)
            if nv and nv not in hay:
                missing += 1
        if ev and nrm(ev)[:80] not in hay:
            missing += 1
        for m in x[2]:  # every member: its id, entry point and Adversarial line
            fm = rec_fields(m)[0]
            for v in (m["id"], fm.get("Entry point", ""), fm.get("Adversarial", "")):
                if nrm(v) and nrm(v) not in hay:
                    missing += 1
    if missing:
        warns.append(f"{missing} field/evidence values not found in the html (possible dropped content)")
    def shown(lines):
        fl = fenced_lines(lines)
        return "\n".join(l for k, l in enumerate(lines) if not FENCE.match(l) and (k in fl or not re.match(r"^\s*<!--.*-->\s*$", l)))
    kept = [x[1] for x in seq if x[0] == "prose"]
    lost = sum(1 for b in kept if nrm(shown(b["lines"])) not in hay)
    if lost:
        warns.append(f"{lost} prose block(s) not found whole in the html (possible dropped content)")
    md_lines = mdout.split("\n"); md_fl = fenced_lines(md_lines)
    sentinel_line = lambda l: re.match(r"^\s*<!--\s*LLM-SAST-COMPLETE(?:\s[^>]*)?\s*-->\s*$", l) is not None  # a line that IS one
    last_ = next((l for l in reversed(md_lines) if l.strip()), "")
    if any(REC_HEAD.match(l) or sentinel_line(l) for k, l in enumerate(md_lines) if k not in md_fl) or sentinel_line(last_):
        warns.append("the grouped markdown holds a record heading or a completion sentinel (it would read as a report)")
    ids_md = set(re.findall(VULN_ID, mdout))
    lost_ids = [r["id"] for r in recs if r["id"] not in ids_md]
    if lost_ids:
        warns.append(f"{len(lost_ids)} finding id(s) missing from the grouped markdown")
    return warns

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("report"); ap.add_argument("-o", "--out", default=None, help="the grouped html (default: <report>.grouped.html)")
    ap.add_argument("--md-out", default=None, help="the grouped markdown (default: <report>.grouped.md)")
    ap.add_argument("--check", action="store_true")
    a = ap.parse_args()
    if a.report.endswith(".grouped.md"):
        sys.exit("refusing: a .grouped.md is a view, not a report")
    stem = a.report[:-3] if a.report.endswith(".md") else a.report
    out = a.out or (stem + ".grouped.html"); mdo = a.md_out or (stem + ".grouped.md")
    same = lambda x: os.path.realpath(x) == os.path.realpath(a.report)
    if out.lower().endswith(".md") or same(out):
        sys.exit("refusing: the html output must not be a .md file or the report itself (a .md would be read back as a report)")
    if not mdo.endswith(".grouped.md") or same(mdo):
        sys.exit("refusing: the markdown output must end in .grouped.md and not be the report itself")
    try:
        text = open(a.report, encoding="utf-8", errors="replace").read()
    except OSError as e:
        sys.stderr.write(f"skip (cannot read): {a.report}: {e}\n"); sys.exit(2)
    blocks = parse(text)
    htmlout, recs, counts, seq = render_grouped(blocks, os.path.basename(a.report))
    mdout = grouped_md(seq, os.path.basename(a.report), len(recs))
    open(out, "w", encoding="utf-8").write(htmlout)
    open(mdo, "w", encoding="utf-8").write(mdout)
    w = selfcheck(text, htmlout, mdout, blocks, recs, seq)
    # Evidence blocks that came out colored, of all rendered: the selfcheck cannot see a block left plain
    pres = re.findall(r'<pre class="evcode">(.*?)</pre>', htmlout, re.S)
    # a block counts when a token in it is one the palette colours: whitespace, names and punctuation get spans too
    colored = sum(1 for x in pres if set(re.findall(r'<span class="([^"]+)"', x)) & colour_classes())
    ng = sum(1 for x in seq if x[0] == "group")
    print(f"{os.path.basename(a.report)}: {len(recs)} findings in {ng} groups {dict(sorted(counts.items(), key=lambda kv: SEV_ORDER.get(kv[0],9)))}"
          f" highlight={'pygments' if PYGMENTS else 'plain'} colored {colored}/{len(pres)} evidence blocks -> {out} + {mdo}"
          + (f"  WARN: {'; '.join(w)}" if w else "  ok"))
    if a.check and w:
        sys.exit(1)

if __name__ == "__main__":
    main()
