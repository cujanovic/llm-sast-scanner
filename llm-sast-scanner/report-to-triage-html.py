#!/usr/bin/env python3
"""Render a llm-sast-scanner report (`<repo>_sast_report-*.md` or `sast_report-*.md`) into a
self-contained triage HTML view. Collapsed finding cards (severity + one-line impact; expand for all
fields), a summary counted FROM the records, Pygments-highlighted Evidence in both themes, and the
report's other text (summary, tables, appendix) rendered from its markdown. Escapes all report text
(Evidence quotes scanned code). No JS, no external requests.

Usage: report-to-triage-html.py REPORT.md [-o OUT.html]
With no -o, writes REPORT with its .md replaced by .html, beside it. The .md is never modified: an
output ending in .md, or naming the report itself, is refused (a .md would be read back as a report).
The view belongs beside the report, which scope enumeration excludes. Exit 2 if the report cannot be
read; a non-zero exit is never a reason to fail a scan."""
import sys, os, re, html, argparse

# Record-heading / any-heading / fence recognition. Kept byte-identical to the shipped recheck's
# REC_HEAD_RX / ANY_HEAD_RX / FENCE_RX so a card is a record exactly where the gate reads one; this
# renderer needs no import and runs wherever python3 does.
REC_HEAD = re.compile(r"^(?:#+ )?\**\[(CRITICAL|HIGH|MEDIUM|LOW|INFO[A-Z]*)\]\**\s+\**(VULN-[A-Za-z0-9-]*\d)", re.I)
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
                rest = re.sub(r"^(?:#+ )?\**\[[^\]]+\]\**\s*\**VULN-[A-Za-z0-9-]*\d\**", "", l)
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
.stat .n{font-size:22px;font-weight:700}.stat .l{font-size:11px;color:var(--muted);text-transform:uppercase;letter-spacing:.05em}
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
"""

def render(blocks, title):
    recs = [b for b in blocks if b["type"] == "rec"]
    counts = {}
    for r in recs:
        counts[r["sev"]] = counts.get(r["sev"], 0) + 1
    tiles = "".join(f'<div class="stat {s}"><div class="n">{counts.get(s,0)}</div><div class="l">{s.title()}</div></div>'
                    for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO") if counts.get(s))
    out = ['<!doctype html><html lang="en"><head><meta charset="utf-8">',
           '<meta name="viewport" content="width=device-width,initial-scale=1">',
           '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'; img-src data:">',
           f'<title>{html.escape(title)}</title><style>{CSS}\n{pyg_css()}</style></head><body><div class="wrap">',
           f'<h1>{html.escape(title)}</h1><div class="sub">Triage view · {len(recs)} findings · generated from the report (counts from records)</div>',
           f'<div class="dash">{tiles}</div>']
    for b in blocks:
        if b["type"] == "prose":
            doc = md_block(b["lines"])
            if doc:
                out.append(f'<section class="doc">{doc}</section>')
            continue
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
        out.append(f'<details class="tri {b["sev"]}"><summary>{summ}</summary><div class="body">{"".join(body)}</div></details>')
    out.append("</div></body></html>")
    return "\n".join(out), recs, counts

# --- self-check oracle (advisor): cards==headings, content preserved, tag allowlist, tiles-from-records ---
ALLOWED = {"html", "head", "meta", "title", "style", "body", "div", "h1", "h2", "h3", "p", "span",
           "details", "summary", "pre", "code", "ol", "ul", "li", "strong", "em", "b", "br", "section",
           "h4", "hr", "table", "thead", "tbody", "tr", "th", "td"}

def selfcheck(text, htmlout, blocks, recs):
    warns = []
    lines_ = text.split("\n"); fl = fenced_lines(lines_)
    n_head = sum(1 for i, ln in enumerate(lines_) if i not in fl and REC_HEAD.match(ln))  # fenced-aware, matches parse()
    n_open = len(re.findall(r"<details class=\"tri", htmlout))
    if n_open != len([b for b in blocks if b["type"] == "rec"]):
        warns.append(f"cards({n_open}) != parsed records({len(recs)})")
    if n_open != n_head:
        warns.append(f"cards({n_open}) != report record-headings({n_head})")
    tags = set(t.lower() for t in re.findall(r"<([a-zA-Z][a-zA-Z0-9]*)", htmlout))
    foreign = tags - ALLOWED
    if foreign:
        warns.append(f"non-allowlisted tags emitted: {sorted(foreign)}")
    nrm = lambda s: re.sub(r"[^a-z0-9]", "", s.lower())
    hay = nrm(html.unescape(re.sub(r"<[^>]+>", " ", htmlout)))  # computed ONCE
    missing = 0
    for b in recs:
        f, _lang, ev = rec_fields(b)
        for v in f.values():
            nv = nrm(v)
            if nv and nv not in hay:
                missing += 1
        if ev:
            ne = nrm(ev)
            if ne and ne[:80] not in hay:
                missing += 1
    if missing:
        warns.append(f"{missing} field/evidence values not found in output (possible dropped content)")
    # the report's other text survives its markdown rendering whole: fence markers and, outside a fence, comment lines aside
    def shown(lines):
        fl = fenced_lines(lines)
        return "\n".join(l for k, l in enumerate(lines) if not FENCE.match(l) and (k in fl or not re.match(r"^\s*<!--.*-->\s*$", l)))
    lost = sum(1 for b in blocks if b["type"] == "prose" and nrm(shown(b["lines"])) not in hay)
    if lost:
        warns.append(f"{lost} prose block(s) not found whole in output (possible dropped content)")
    return warns

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("report"); ap.add_argument("-o", "--out", default=None)
    ap.add_argument("--check", action="store_true")
    a = ap.parse_args()
    out = a.out or ((a.report[:-3] if a.report.endswith(".md") else a.report) + ".html")
    if out.lower().endswith(".md") or os.path.realpath(out) == os.path.realpath(a.report):
        sys.exit("refusing: the output must not be a .md file or the report itself (a .md would be read back as a report)")
    try:
        text = open(a.report, encoding="utf-8", errors="replace").read()
    except OSError as e:
        sys.stderr.write(f"skip (cannot read): {a.report}: {e}\n"); sys.exit(2)
    blocks = parse(text)
    htmlout, recs, counts = render(blocks, os.path.basename(a.report))
    open(out, "w", encoding="utf-8").write(htmlout)
    w = selfcheck(text, htmlout, blocks, recs)
    # Evidence blocks that came out colored, of all rendered: the selfcheck cannot see a block left plain
    pres = re.findall(r'<pre class="evcode">(.*?)</pre>', htmlout, re.S)
    colored = sum(1 for x in pres if "<span class=" in x)
    print(f"{os.path.basename(a.report)}: {len(recs)} findings {dict(sorted(counts.items(), key=lambda kv: SEV_ORDER.get(kv[0],9)))}"
          f" highlight={'pygments' if PYGMENTS else 'plain'} colored {colored}/{len(pres)} evidence blocks -> {out}"
          + (f"  WARN: {'; '.join(w)}" if w else "  ok"))
    if a.check and w:
        sys.exit(1)

if __name__ == "__main__":
    main()
