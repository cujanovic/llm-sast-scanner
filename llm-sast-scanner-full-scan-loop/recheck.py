#!/usr/bin/env python3
"""llm-sast-scanner-full-scan-loop — shipped recheck.

Recomputes every STEP 3 recheck item of the wrapper skill from the run's artifacts
and prints one `recheck:` line per item, then a `recheck: mismatches` summary.
It is copied unchanged from the skill directory into `.llm-sast-scanner-cache/` and
run from the target directory. A run reads the artifacts and writes nothing:

    python3 .llm-sast-scanner-cache/recheck.py

The session records a set — after the writer returns, after a repair — with
`--record`, which appends the set to the scan plan itself and prints one
`recorded:` line; a run without it whose output is redirected into the plan
writes nothing there:

    python3 .llm-sast-scanner-cache/recheck.py --record

Exit status 1 when any item mismatches, 0 otherwise. Every number printed is
computed here; nothing on a line is copied from the report except the value it
is compared against, which appears after `vs reported`.
"""
from __future__ import annotations

import argparse
import hashlib
import os
import re
import sys
import time
from collections import Counter
from pathlib import Path

CMD = "python3 .llm-sast-scanner-cache/recheck.py"
# a file reader cuts a line longer than this many UTF-8 bytes: a line past it is read only up to it (one fresh run wrote
# every worker prompt as one line far over it, and workers had to be re-run). The limit is bytes, not
# characters: one agent runtime's reader keeps exactly 2,000 bytes of a longer line — fewer characters on lines with em
# dashes, three bytes each — and another runtime's 2,000-character limit is never the tighter of the two
LINE_LIMIT = 2000
FENCE_RX = re.compile(r"^\s*(?:```|~~~)")  # a fence line as `unfenced()` reads one, at any indentation

# A report's name: `sast_report-<date +%Y-%m-%d_%H-%M-%S>.md`, opened by the repository's name and `_` when STEP 3
# names it (`<repo>_sast_report-…`). Both forms are reports — an earlier run's report keeps the name it was written
# under — so every read of a report name, a row's or a file's, goes through these, and reports are ordered by the
# timestamp after `sast_report-`, never by the whole name: a prefix sorts a newer report before an older one.
REPORT_TOKEN = r"(?:[A-Za-z0-9._-]+_)?sast_report-\S+(?<!\.grouped)\.md"  # a `<report>.grouped.md` view is never a report
# a dispatch copy taken the moment `workers dispatched:` is written lands within seconds of wave 1's `started` time;
# a copy rebuilt later from the plan lands minutes after it
DISPATCH_COPY_SLACK = 60
REPORT_FILE_RX = re.compile(r"^(?!.*\.grouped\.md$)(?:sast_report-.*|[A-Za-z0-9._-]+_sast_report-\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2})\.md$")  # a prefixed name only with its timestamp
REPORT_STAMP_RX = re.compile(r"sast_report-(\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2})")


def report_key(name: str) -> tuple[str, str]:
    """A report name's place oldest to newest: its timestamp, then the name."""
    m = REPORT_STAMP_RX.search(name or "")
    return (m.group(1) if m else "", name or "")


def report_files(target: Path) -> list[Path]:
    """The target's reports, either name form, oldest to newest."""
    return sorted((q for q in target.glob("*sast_report-*.md") if REPORT_FILE_RX.match(q.name)), key=lambda q: report_key(q.name))


def second_reports(target: Path, plan: str, report_name: str | None) -> tuple[str, bool, str | None] | None:
    """Item (30)'s `second report` line: the reports, either name form, this run wrote in the target root beside the one
    its plan's last `report:` row names — a file whose name timestamp is at or after the `started:` row (its latest
    stated time), that the `earlier-reports:` row does not list and that was created after that time. A second report of
    one run is a STEP 3 error and is deleted before the run ends; an earlier run's report is the user's and is never
    counted. None when the run's own report cannot be read: no `report:` row, its file absent, no `started:` time, or a
    row's file that is no report of this run by the same reading — item (30) names that row, and nothing here may name a
    file to delete beside it. Returns (recomputed, ok, fix)."""
    import datetime
    if not report_name or not (target / report_name).is_file():
        return None
    m_ = re.search(r"^started:[ \t]*(.*)$", plan, re.M)  # its own line: an empty row never reads the next row's times
    sts = re.findall(r"\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2}", m_.group(1)) if m_ else []
    if not sts:
        return None
    st = max(sts)
    st_epoch = datetime.datetime.strptime(st, "%Y-%m-%d_%H-%M-%S").timestamp()
    m_ = re.search(r"^earlier-reports:[ \t]*(.*)$", plan, re.M)
    listed = {n for n, _ in re.findall(r"(" + REPORT_TOKEN + r")\s+(\d+)", m_.group(1) if m_ else "")}
    def this_run(q: Path) -> bool:
        ts = report_key(q.name)[0]
        if not ts or ts < st or q.name in listed:
            return False
        s_ = q.stat()
        return (getattr(s_, "st_birthtime", None) or s_.st_mtime) >= st_epoch  # created before the start: the user's file
    if not this_run(target / report_name):
        return None
    mine = [q.name for q in report_files(target) if this_run(q)]
    extras = [n for n in mine if n != report_name]
    row_ts = report_key(report_name)[0]
    older = [n for n in extras if report_key(n)[0] <= row_ts]
    newer = [n for n in extras if report_key(n)[0] > row_ts]
    views = "and each one's two grouped views (`<report>.grouped.html`, `<report>.grouped.md`)"
    fix = "; ".join(x for x in (
        (f"delete {', '.join(older)} {views}: a report this run wrote before the one the last `report:` row names is a second "
         f"report, a STEP 3 error — the run's report is {report_name}, rewritten in place, and an earlier run's report is never touched") if older else "",
        (f"{', '.join(newer)} was written after the report the last `report:` row names and no later `report:` row names it: if it "
         "is this run's result, append its name to `.llm-sast-scanner-cache/scan-plan.md` as a new `report:` row and delete the "
         f"other report of this run {views}; if it is not, delete it {views} — one report of this run remains, the one the last "
         "`report:` row names") if newer else "") if x) or None
    return (f"{len(extras)}" + (f" — {', '.join(extras)}" if extras else "") + f" | this run's report {report_name} | started {st}",
            not extras, fix)


def plan_repo(plan: str) -> str | None:
    """The repository name STEP 1 recorded as the plan's `repo:` row (its last ` → corrected` value), or None for a
    plan without the row — a run of an earlier version, whose report keeps the name form it was written with."""
    # read on its own line: `row()`'s `\s*` crosses a newline, so an empty row would read the next row's text
    m = re.search(r"^repo:[ \t]*(.*)$", plan, re.M)
    if m is None:
        return None
    fixes = re.findall(r"→ corrected (.+?)(?:\s+at\s+\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2})?\s*(?=→|$)", m.group(1))
    return (fixes[-1] if fixes else m.group(1)).replace("`", "").strip()


# a `repo:` value as the STEP 1 command prints one: never empty, never a note beside the name
REPO_VALUE_RX = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._-]*$")
REPO_FIX = ("append ` → corrected <the line the STEP 1 command prints>` to the plan's `repo:` row — the command's "
            "output alone, the repository's name in letters, digits, `.`, `_` and `-`")


def long_lines(text: str) -> list[tuple[int, int]]:
    """The lines of a prompt longer than LINE_LIMIT bytes (UTF-8), as (line number, bytes)."""
    return [(i + 1, len(l.encode("utf-8"))) for i, l in enumerate(text.split("\n")) if len(l.encode("utf-8")) > LINE_LIMIT]


def long_text_lines(text: str) -> list[tuple[int, int]]:
    """The lines of a worker file or report longer than LINE_LIMIT bytes outside a fenced code block, as (line number,
    bytes): a fenced line is a verbatim copy of source, which a wrap would make no copy, and every other line can be
    shortened or broken. Fences are read as `unfenced()` reads them — a ``` or ~~~ line at any indentation opens or
    closes one — except that a fence still open at the end of the text is none."""
    lines = text.split("\n")
    marks = [i for i, l in enumerate(lines) if FENCE_RX.match(l)]
    if len(marks) % 2:
        marks = marks[:-1]  # a fence never closed is no fence: one left open would exempt every line after it
    fenced = set()
    for a, b in zip(marks[::2], marks[1::2]):
        fenced.update(range(a, b + 1))
    return [(i + 1, len(l.encode("utf-8"))) for i, l in enumerate(lines)
            if i not in fenced and len(l.encode("utf-8")) > LINE_LIMIT]
VERDICT_RX = re.compile(r"(DOWNGRADED|DISPUTED) — [^—]*(`[^`]+`|[A-Za-z0-9_./-]+:[0-9]+)")
VOIDED_RX = re.compile(r"STANDING — previous downgrade voided: [^—]*(`[^`]+`|[A-Za-z0-9_./-]+:[0-9]+)")
LEDGER_RX = re.compile(r"^([a-z][a-z0-9_]*) \| ([^|]+:[0-9]+(?:-[0-9]+)?) \|(.*)$")
ENTRY_LINE_RX = re.compile(r"^\|?\s*`?[^|`\s]+:\d+`?\s*\|")  # an entry line opens with its file:line, table pipe allowed
# a record id as its heading states it, read to its end: letters and digits in hyphen-joined parts (`VULN-001`,
# `VULN-P87-AA-005`, `VULN-p3-upload-size`) — an id that does not end in a digit is never cut back to one that does
VULN_ID = r"VULN-[A-Za-z0-9]+(?:-[A-Za-z0-9]+)*"
RECORD_RX = re.compile(r"^(?:#+ )?\[(CRITICAL|HIGH|MEDIUM|LOW|INFO[A-Z]*)\] (" + VULN_ID + r")", re.I)
CL_SEV_RX = re.compile(r"\[(CRITICAL|HIGH|MEDIUM|LOW|INFO[A-Za-z]*)\]", re.I)
# a convergence-loop lens id: hyphen-joined parts, a digit among them (`INJ-001`, `SSRF-1`, `VULN-p3-upload-size`) — a
# hyphenated word with no digit (`Cross-Site`) is a class name, never an id
CL_ID_RX = re.compile(r"`?\b(?!(?:CWE|CVE|GHSA)-)(?=[A-Za-z0-9-]*\d)([A-Z][A-Za-z0-9]*(?:-[A-Za-z0-9]+)+)\b`?")


def cl_records(text: str) -> list:
    """A convergence-loop lens file's Judge-passed records as (severity, id, block). Its lenses head a record in more
    than one form — `[HIGH] VULN-001 — <class> [CONFIRMED]`, `### INJ-001 — <class> [CONFIRMED]`, `### [High] <class> —
    `SSRF-1` [CONFIRMED]` — so a record starts at a markdown heading, or a line opening with a bracketed severity, that
    ends in `[CONFIRMED]` or `[LIKELY]` and holds an id (a CWE, CVE or GHSA id is none); its severity is the heading's
    bracket, else its `Severity:` line; it runs to the next such line or the next `#`/`##` section. Fenced code is skipped."""
    out, cur, fence = [], None, False
    for l in text.splitlines():
        if l.lstrip().startswith("```"):
            fence = not fence
        s = l.strip()
        head = (not fence and (re.match(r"^#{1,6}\s", s) or CL_SEV_RX.match(s)) and re.search(r"\[(?:CONFIRMED|LIKELY)\]\s*$", s, re.I)
                and CL_ID_RX.search(re.sub(r"\[(?:CONFIRMED|LIKELY)\]\s*$", "", s)))
        if head:
            if cur:
                out.append(cur)
            sv = CL_SEV_RX.search(s)
            cur = [sv.group(1) if sv else None, CL_ID_RX.search(re.sub(r"\[(?:CONFIRMED|LIKELY)\]\s*$", "", s)).group(1), [l]]
            continue
        if cur and not fence and re.match(r"^#{1,2}\s", s):
            out.append(cur); cur = None
            continue
        if cur:
            cur[2].append(l)
    if cur:
        out.append(cur)
    res = []
    for sv, id_, ls in out:
        b = "\n".join(ls)
        if not sv:
            m = re.search(r"(?mi)^\**\s*Severity\s*:\**\s*\**\s*(critical|high|medium|low|info\w*)", b)
            sv = m.group(1) if m else None
        res.append((sv, id_, b))
    return res
ANY_RECORD_RX = re.compile(r"^(?:#+ )?\[(CRITICAL|HIGH|MEDIUM|LOW|INFO[A-Z]*|CONFIRMED|LIKELY)\] (" + VULN_ID + r")", re.I)
CONFIG_PHRASES = re.compile(
    r"disabled by default|enabled by default|default configuration|environment-gated|"
    r"non-production|only when the flag|unless configured", re.I)
CLEARANCE_MARK = re.compile(r"\bSAFE\b|clearance|cleared|not exploitable|not a finding|no finding|dismiss", re.I)
FILE_LINE_RX = re.compile(r"[A-Za-z0-9_./-]+\.[A-Za-z0-9]+:[0-9]+")
REQUIRED_PREFIXES = [
    "Maturity:", "checks:", "contracts checked:", "stale worker files moved:", "dispatch lines late:",
    "earlier reports:", "entry points dispositioned", "config clearances rewritten:", "class clearances",
    "ledger rows before", "ledger:", "verdicts carried", "close-out:", "maturity:",
]
SKILLS = ["llm-sast-scanner-full-scan-loop", "llm-sast-scanner-convergence-loop", "llm-sast-scanner"]

LINES: list[str] = []
MISMATCHES: list[str] = []
PLAN_CUT: dict[str, str] = {}  # a printed line whose hint carries it past LINE_LIMIT -> the line as the plan records it


# one definition of a recorded gate line and of its verdict, shared by item 29 and by --prompt's precondition
GATE_LINE_RX = re.compile(r"^gate: ([a-z-]+/p\d+) — header (ok|fail) \| pinned (ok|fail) \| phrase (ok|fail) \| sentinel (absent|files ([\d,]+)/([\d,]+) lines ([\d,]+)/([\d,]+) passes (\d+)) \| paths (\d+)/(\d+) resolve \| headings (\d+)/(\d+) \| absolute (\d+) \| references (\d+)/(\d+)(?: \| entry pipes (\d+))?(?: \| copied (?:(\d+)%(?: from \S+)?|n/a))?(?: \| digest ([0-9a-f]{12}|unreadable))?(?: \| long lines (\d+))?(?: \| groups (\d+)/(\d+))?", re.M)
COPY_CAP = 80  # a worker file whose prose is this share of an earlier run's file of its pair is that file, not this run's


def gate_line_passes(line: str) -> bool | None:
    """A recorded `gate:` line's verdict by the gate rule (None when the line does not parse): every field `ok`, the sentinel
    at full coverage with passes, paths all resolving (`0/0` failing on a file with records), headings and references full,
    and, on a line that carries them, a `copied` share below COPY_CAP, `long lines 0` and `groups` at its full count."""
    g = GATE_LINE_RX.match(line.strip())
    if not g:
        return None
    n_ = lambda s: int(s.replace(",", ""))
    if "fail" in (g.group(2), g.group(3), g.group(4)) or g.group(5) == "absent":
        return False
    if n_(g.group(6)) < n_(g.group(7)) or n_(g.group(8)) < n_(g.group(9)) or int(g.group(10)) == 0:
        return False
    k, km, s, sm, r, rm_ = (int(g.group(i)) for i in (11, 12, 13, 14, 16, 17))
    # the later fields: a line written before them has none, and its verdict reads as it did; `entry pipes` is a count, not a fail
    if g.group(19) and int(g.group(19)) >= COPY_CAP:
        return False
    if g.group(21) and int(g.group(21)) > 0:
        return False  # a line over the reader's limit: the writer reads only its start
    if g.group(22) and int(g.group(22)) < int(g.group(23)):
        return False  # a group's `Also at:` line naming another record's own sink at its class and entry point
    return not ((km > 0 and k < km) or (km == 0 and s > 0) or s < sm or r < rm_)

def gate_line_diff(recorded: str, now: str) -> list[str]:
    """What a recorded `gate:` line read in its worker file that the file's gate line now does not — the file changed after
    it was gated. Read: the file's digest (its bytes' SHA-256), then the counts its text decides, which say what changed —
    its sentinel, records (`m`), headings, absolute paths, references, entry pipes and long lines. Not read: the header, pinning and
    phrase, which follow the skills and the plan, the resolving paths, which follow the checkout, `copied`, which
    follows the earlier runs' directories, and `groups`, which follows the plan's entry list and the skills' references —
    within one run these do not move, and a later reading under other skills or another checkout would name a change the
    file never had; the digest names any change of the text. A line written before a field existed is read by the
    fields it has."""
    a, b = GATE_LINE_RX.match(recorded.strip()), GATE_LINE_RX.match(now.strip())
    if not a or not b:
        return []  # a line the gate rule does not parse is read by its verdict elsewhere
    out = []
    if a.group(20) and b.group(20) and a.group(20) != b.group(20):
        out.append(f"its text (digest {a.group(20)} now {b.group(20)})")
    if a.group(5) != b.group(5):
        out.append(f"sentinel {a.group(5)} now {b.group(5)}".replace("sentinel sentinel ", "sentinel "))
    if a.group(12) != b.group(12):
        out.append(f"records {a.group(12)} now {b.group(12)}")
    if (a.group(13), a.group(14)) != (b.group(13), b.group(14)):
        out.append(f"headings {a.group(13)}/{a.group(14)} now {b.group(13)}/{b.group(14)}")
    if a.group(15) != b.group(15):
        out.append(f"absolute {a.group(15)} now {b.group(15)}")
    if (a.group(16), a.group(17)) != (b.group(16), b.group(17)):
        out.append(f"references {a.group(16)}/{a.group(17)} now {b.group(16)}/{b.group(17)}")
    if a.group(18) is not None and b.group(18) is not None and a.group(18) != b.group(18):
        out.append(f"entry pipes {a.group(18)} now {b.group(18)}")
    if a.group(21) is not None and b.group(21) is not None and a.group(21) != b.group(21):
        out.append(f"long lines {a.group(21)} now {b.group(21)}")
    return out


def gate_line_as(recorded: str, now: str) -> str:
    """The file's gate line now, read by the fields the recorded line has: a line written before `long lines` or
    `groups` existed is judged without it, as every later field is."""
    a = GATE_LINE_RX.match(recorded.strip())
    if not a:
        return now
    now_ = now.strip()
    if a.group(22) is None:
        now_ = re.sub(r" \| groups \d+/\d+\s*$", "", now_)
    if a.group(21) is None:
        now_ = re.sub(r" \| long lines \d+\s*$", "", now_)
    return now_ if now_ != now.strip() else now


def pathlib_name(name) -> str:
    """A worker file named as a hint shows it: its base name, whatever form the key held."""
    return Path(str(name)).name

RECORD = {"on": False, "plan": None}  # set by main: --record, and the scan plan the set is recorded in


def count_sets(text: str) -> tuple[int, list[int]]:
    """Every `recheck: mismatches` line closes a set; a lone one — no other `recheck:` line before it — is a subagent's own
    run, never a set. Returns (mismatches lines, the lone lines' numbers), lines numbered as `grep -n` numbers them."""
    lone, sets, prev = [], 0, ""
    for i, l in enumerate(text.split("\n"), 1):
        if l.startswith("recheck: mismatches"):
            sets += 1
            if not (prev.startswith("recheck: ") and not prev.startswith("recheck: mismatches")):
                lone.append(i)
        if l.strip():
            prev = l
    return sets, lone


def put_set(lines: list[str]) -> None:
    """Print a set, and record it when the session asked: a run with `--record` appends its lines to the scan plan itself;
    a run without it whose output is redirected into the plan (a writer's `>> scan-plan.md`) writes nothing there, so a
    self-check can never become a recorded set."""
    text = "\n".join(lines)
    plan_p = RECORD["plan"]
    into_plan = False
    try:
        into_plan = bool(plan_p) and plan_p.exists() and os.path.samestat(os.fstat(sys.stdout.fileno()), os.stat(plan_p))
    except (OSError, ValueError, AttributeError):
        into_plan = False
    if RECORD["on"] and plan_p and plan_p.exists():
        try:
            raw = plan_p.read_bytes()
            partial = bool(raw) and not raw.endswith(b"\n")  # a plan without its last newline gets one first
            first = raw.count(b"\n") + (1 if partial else 0) + 1
            with open(plan_p, "ab") as fh:
                fh.write((b"\n" if partial else b"") + ("\n".join(PLAN_CUT.get(l, l) for l in lines) + "\n").encode("utf-8"))
            sets, lone = count_sets(plan_p.read_bytes().decode("utf-8", "replace"))
        except OSError as exc:
            sys.stderr.write(f"recorded: nothing — the set could not be appended to .llm-sast-scanner-cache/scan-plan.md ({type(exc).__name__}: {exc}); its lines follow, unrecorded\n")
            print(text)
            return
        # the set is in the plan; what is printed is never a set, so a redirect or a tee of it records nothing twice
        summary = (f"recorded: set {sets - len(lone)} appended to .llm-sast-scanner-cache/scan-plan.md, lines {first}-{first + len(lines) - 1} — "
                   + lines[-1].split(" — python3", 1)[0][len("recheck: "):]
                   + (" | repair none: every mismatch reads a STEP 1 or STEP 2 line" if any(l.startswith("recheck: repair none") for l in lines) else ""))
        if into_plan:
            sys.stderr.write(summary + "\n")
        else:
            print(summary)
        return
    if RECORD["on"]:
        sys.stderr.write(f"recorded: nothing — no scan plan at {plan_p}; the set below was not recorded\n")
    if into_plan:
        # the note is no `recheck:` line, so written into the plan by a `2>&1` it reads as no set
        sys.stderr.write("recorded: nothing — this run's output was redirected into .llm-sast-scanner-cache/scan-plan.md and dropped; "
                         "a run without --record reads the report (run it with nothing after it to see its lines), and a set is recorded only by the session's `recheck.py --record`\n")
        return
    print(text)


def emit(item: str, recomputed: str, reported: str | None, ok: bool, fix: str | None = None) -> None:
    rep = f" vs reported {reported}" if reported is not None else ""
    hint = f" | fix: {fix}" if fix and not ok else ""
    head, tail = f"recheck: {item} {recomputed}{rep}", f" — {CMD}"
    LINES.append(head + hint + tail)
    # a recorded set is read with a file reader, which cuts a line at LINE_LIMIT bytes: the plan's copy of a line whose
    # hint carries it past the limit has the hint cut, at a character, with `…` — what was recomputed, what was reported
    # and the command are never cut, and a line whose other parts leave no room for ` | fix: …` is recorded whole. The
    # printed line keeps its whole hint: the writer and a repair read the printed lines
    room = LINE_LIMIT - len((head + tail).encode("utf-8", "replace"))
    if len(hint.encode("utf-8", "replace")) > room >= len(" | fix: …".encode("utf-8")):
        PLAN_CUT[head + hint + tail] = head + hint.encode("utf-8", "replace")[:room - len("…".encode("utf-8"))].decode("utf-8", "ignore") + "…" + tail
    if not ok:
        MISMATCHES.append(item)


def read(p: Path) -> str:
    try:
        return p.read_text(errors="replace") if p.exists() else ""
    except OSError:
        return ""  # an unreadable file reads as empty: the item that needs it says so, and no item is lost to a script error


def read_raw(p: Path) -> str:
    """A file's text with its newlines as written — no universal-newline translation — so line numbers are `grep -n`'s."""
    return p.read_bytes().decode("utf-8", "replace") if p.exists() else ""


def row(text: str, name: str) -> str | None:
    m = re.search(r"^" + re.escape(name) + r"\s*(.*)$", text, re.M)
    return m.group(1).strip() if m else None


def ints(pattern: str, text: str) -> list[int] | None:
    m = re.search(pattern, text, re.M)
    return [int(g) for g in m.groups()] if m else None


def closeout_of(text: str) -> list[int] | None:
    """A report's close-out line as [table rows, file records, body rows, promoted, body blocks, linked blocks, invalid cells,
    carried] — `carried` 0 when the line predates the field (2.17.x reports)."""
    m = re.search(r"^close-out: table rows (\d+) \| file records (\d+) \| body rows (\d+) \| promoted (\d+) (?:\| carried (\d+) )?\| body blocks (\d+) \| linked blocks (\d+) \| invalid cells (\d+)", text, re.M)
    if not m:
        return None
    return [int(m.group(i)) for i in (1, 2, 3, 4, 6, 7, 8)] + [int(m.group(5)) if m.group(5) is not None else 0]


def corrected_str(text: str, name: str) -> str:
    """A scan-plan row's value as the run last stated it: the last ` → corrected <value>` append, else the row itself."""
    r_ = row(text, name) or ""
    fixes = re.findall(r"→ corrected (.+?)(?:\s+at\s+\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2})?\s*(?=→|$)", r_)
    return (fixes[-1] if fixes else r_).replace("`", "").strip()


# a worker's refutation of a ledger finding (STEP 2a): `ledger refuted: <class> | <sink file:line> — <the guard>`, read
# wherever a line holds it — its own line, a list item, a table cell, a per-sink bullet — in bold or backticks, any
# letter case, a range sink, a `:column` after the line, an em or en dash or a spaced hyphen for the dash
REFUTE_AT = re.compile(r"(?i)ledger refuted[`*_]*:[`*_]*")
REFUTE_BODY = re.compile(r"^[ \t]*[`*_]*([A-Za-z][A-Za-z0-9_]*)[`*_]*[ \t]*\|[ \t]*`?([^|`\s]+?)`?:(\d+(?:[-\u2013]\d+)?)(?::\d+)?`?(?:[ \t]*[\u2014\u2013][ \t]*|[ \t]+-{1,2}[ \t]+)(.*\S)")
# what may stand before a claim, back to the line's start or the last `|`, `;` or dash: markup only — a word there
# quotes, negates or supposes it (`considered … but rejected`, `not …`, `e.g. … would apply`), and it is no claim
REFUTE_LEAD = re.compile(r"^[\s>*_`+\-\d.)#]*$")


def refute_lines(text: str) -> tuple[list[tuple[str, str, str]], list[str]]:
    """A worker file's `ledger refuted:` claims outside fenced code: (class, sink, guard) of each that parses, and the
    lines holding one that looks like a claim (a `|` or a `:line` after the colon) and does not parse. A mention with a
    word before it, or followed by a placeholder (`<class>`), by `none`, `n/a` or `0`, or by prose, is no claim; so is a
    claim whose guard is `none`, `n/a`, `nothing` or a dash."""
    ok_, bad_ = [], []
    for l in unfenced(text).splitlines():
        hits = list(REFUTE_AT.finditer(l))
        unread = False
        for i, h in enumerate(hits):
            lead = re.split(r"[|;\u2014\u2013]", l[:h.start()])[-1]
            if not REFUTE_LEAD.match(lead):
                continue
            seg = l[h.end():hits[i + 1].start() if i + 1 < len(hits) else len(l)]
            body = seg.strip()
            if not body or body.startswith(("<", "`<")) or re.match(r"(?i)[`*_ ]*(?:none|n/a|0)(?![\w/])", body):
                continue
            m = REFUTE_BODY.match(seg)
            guard = m.group(4).strip(" `*|;,") if m else ""
            if m and guard and not re.fullmatch(r"(?i)(?:none|n/a|nothing|[-\u2014\u2013]+)\.?", guard):
                ok_.append((m.group(1).lower(), f"{m.group(2)}:{m.group(3).replace(chr(0x2013), '-')}", guard))
            elif not m and ("|" in body or re.search(r":\d", body)):
                unread = True
        if unread:
            bad_.append(l.strip()[:160])
    return ok_, bad_


def plan_base_sha(plan: str) -> str | None:
    """The scan-plan's base-sha as the run last stated it — its last `→ corrected` value, else the row — the sha alone: a
    full sha, else the first run of seven or more hex digits, else `unknown`; a `(HEAD)`, a word such as `to`, a note or
    a comma around it, and backticks, are not the sha."""
    v = corrected_str(plan, "base-sha:")
    for rx in (r"(?<![0-9A-Za-z])([0-9a-fA-F]{40}|[0-9a-fA-F]{64})(?![0-9A-Za-z])", r"(?<![0-9A-Za-z])([0-9a-fA-F]{7,64})(?![0-9A-Za-z])",
               r"(?<![0-9A-Za-z])(unknown)(?![0-9A-Za-z])"):
        m = re.search(rx, v, re.I)
        if m:
            return m.group(1)
    return None


def unfenced(text: str) -> str:
    """The text with every line inside a fenced code block blanked, line numbers kept: a `## ` line in a quoted Makefile
    is the snippet's, never the report's heading."""
    out, fence = [], False
    for l in text.split("\n"):
        if re.match(r"^\s*(?:```|~~~)", l):
            fence = not fence
            out.append("")
        else:
            out.append("" if fence else l)
    return "\n".join(out)


PLAN_ONLY: set = set()  # items whose failing part this run is a STEP 1 or STEP 2 line only


def corrected(text: str, name: str) -> int | None:
    """The value of a scan-plan row, taking the last ` → corrected <value>` append when the row carries one."""
    m = re.search(r"^" + re.escape(name) + r"\s*(\d+)(.*)$", text, re.M)
    if not m:
        return None
    fixes = re.findall(r"→ corrected (\d+)", m.group(2))
    return int(fixes[-1]) if fixes else int(m.group(1))


TARGET_PREFIX = ""


def rel(path: str) -> str:
    """A path under the target written absolute is compared as the target-relative path the ledger uses."""
    return path[len(TARGET_PREFIX):] if TARGET_PREFIX and path.startswith(TARGET_PREFIX) else path


def strip_cell(s: str) -> str:
    return rel(s.strip().strip("*").strip().strip("`").strip())


def canon(sink: str) -> str:
    """A sink's line is its first line: `Dockerfile:45-55` is the sink `Dockerfile:45`, whichever side of a comparison it is on."""
    return re.sub(r"(-\d+)+$", "", sink.strip())


def table_cells(s: str) -> list:
    """A disposition-table row's cells, its outer pipes aside, split at ` | ` — an empty cell (`| |`) read as an empty cell,
    never joined to the cell after it: a row whose verdict cell is still empty is a row of seven cells. `||` with nothing
    between is left as written: a cell may quote code (`a || b`)."""
    return re.sub(r"\|[ \t]+(?=\|)", "|  ", s.strip()).strip("|").split(" | ")


def key_of(cls: str, sink: str) -> str:
    return f"{cls}|{canon(rel(sink))}"


def file_of(block: str) -> str | None:
    m = re.search(r"^\**File:\**\s*`?([^`\s|]+:\d+(?:-\d+)?)", block, re.M)
    return canon(rel(m.group(1))) if m else None


def adversarial(block: str) -> str | None:
    m = re.search(r"^\**Adversarial:\**\s*(.*)$", block, re.M)
    return m.group(1).strip() if m else None


CITE_SPLIT_RX = re.compile(r"\s+|->|=>|<-|\u2192|\u2190")
CITE_TOK_RX = re.compile(r"^(?P<pre>[(\[`'\"*]*)(?P<path>\S+?):(?P<spec>\d{1,9}(?:[-\u2013\u2014]\d{1,9})?(?:,\d{1,9}(?:[-\u2013\u2014]\d{1,9})?)*)(?::\d+)?(?:\([^)\s]*\))?[)\]`'\",;.*]*$")


ALSO_RX = re.compile(r"^\s*(?:[-*+]\s+)?\**\s*Also at\s*\**\s*:\**\s*(.*)$", re.I)


def also_sinks(text: str, file_path: str | None = None) -> list[tuple[str, int, int]]:
    """The sinks an `Also at:` line names — one missing check's other sink lines (base skill, Deduplication & Sink
    Location) — as (path, first line, last line): `path:30`, `path:30,32` and `path:30, 32`, `path:30:12` (a column),
    `path:L30` and `path#L30`, a bare `:32` reading in the path before it and a bare `32` only as the next item of a
    comma-separated list, `./` dropped, a bare file name that is the `File:` path's own read as that path, a path holding
    `(…)` or `[…]` segments kept. A range comes back as (path, first, last), first < last, which the line may not hold
    (item (40) flags it, and it holds its first line alone). `text` is the line after its label."""
    out_, last_, cont_ = [], None, False
    norm_ = lambda x_: re.sub(r"^(?:\./)+", "", x_.strip())
    s_ = re.sub(r"[`*​‌‍﻿]", "", text or "").replace("−", "-")
    raws_ = re.split(r"[\s;]+", s_)
    cite_rx = re.compile(r"^[(\[]*([^\s:#]*?)(?::L?|#L)(\d{1,9}(?:[-–]\d{1,9})?(?:,\d{1,9}(?:[-–]\d{1,9})?)*)(?::\d{1,9})?[)\],.]*$")
    num_rx = re.compile(r"^(\d{1,9})(?:[-–](\d{1,9}))?$")
    for i_, raw_ in enumerate(raws_):
        tok_ = raw_.strip(",").rstrip(".")  # a leading `.` is a path's (`./src`, `.gitlab-ci.yml`), a trailing one the sentence's
        if not tok_:
            cont_ = cont_ or raw_.endswith(",")
            continue
        if tok_.lower() in ("and", "&"):
            continue  # `30, 32 and 40`: the list goes on
        m_ = cite_rx.match(tok_)
        if m_:
            path_ = norm_(m_.group(1)) if m_.group(1) else last_
            if path_ and file_path and "/" not in path_ and file_path.endswith("/" + path_):
                path_ = file_path  # a bare file name that is the sink's file
            if not path_:
                cont_ = False
                continue
            last_ = path_
            for sp_ in m_.group(2).split(","):
                a_, _, b_ = sp_.replace("–", "-").partition("-")
                out_.append((path_, int(a_), int(b_ or a_)))
            cont_ = raw_.endswith(",")
            continue
        n_ = num_rx.match(tok_)
        nxt_ = next((r_ for r_ in raws_[i_ + 1:] if r_.strip(",")), "")
        nxt_t = nxt_.strip(",").rstrip(".")
        prev_ = raws_[i_ - 1].lower() if i_ else ""
        # a bare number is a line only as the next item of a list: after a comma (or `and`), and before a comma, a cite,
        # `and` or the line's end — `30, 3 of them` names one line
        if n_ and last_ and (cont_ or prev_ in ("and", "&")) and (raw_.endswith(",") or not nxt_ or nxt_t.lower() in ("and", "&", "\u2014", "\u2013", "-", "--")
                                                                   or cite_rx.match(nxt_t) or num_rx.match(nxt_t)):
            out_.append((last_, int(n_.group(1)), int(n_.group(2) or n_.group(1))))
            cont_ = raw_.endswith(",")
            continue
        cont_ = False
    return out_



# one missing check's group and a line that is its own finding: STEP 2 reads, in each worker file (the gate's `groups`
# field) and across them (`--overlaps`), every record whose `Also at:` line names a sink that another record holds as its
# own `File:` sink at one class and entry point — one defect counted twice, or a line that needs a fix of its own on a
# group's line (base skill, Deduplication & Sink Location). In some runs, workers put decoder-depth sinks on a schema
# group's `Also at:` line and stopped at STEP 3 on it; another run merged such a finding into the group and read clean.
EP_IDENT = r"[A-Za-z_$][\w$]*"
REC_HEAD_RX = re.compile(r"^(?:#+ )?\**\[(CRITICAL|HIGH|MEDIUM|LOW|INFO[A-Z]*)\]\**\s+\**(" + VULN_ID + r")", re.I)
ANY_HEAD_RX = re.compile(r"^(?:#+ )?\**\[(CRITICAL|HIGH|MEDIUM|LOW|INFO[A-Z]*|CONFIRMED|LIKELY)\]", re.I)


HTTP_RX = re.compile(r"(?i)\b(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(/[^\s()`,;]*)")


def route_path(p_: str) -> str:
    """A path ends at the sentence around it: a trailing `.`, `:`, `!` or quote is prose, never the route's. A `?` is
    left as written — a route's own optional marker (`/:id?`, `/abc?`) looks the same as a question's — as are `*`,
    `]` and `>` (`/files/*`, `/[id]`, `/<int:id>`) and an ellipsis (`/api/...`), whatever follows it."""
    if not re.search(r"\.\.[.:!?'\"]*$", p_):
        p_ = p_.rstrip(".:!'\"")
    return p_.rstrip("/") or "/"


def routes_of(t_: str | None) -> set:
    """Every `METHOD /path` a text names, its path ended as `route_path` ends it."""
    return {f"{m_.group(1).upper()} {route_path(m_.group(2))}" for m_ in HTTP_RX.finditer(t_ or "")}


def entry_name(e, name_at: int) -> str:
    """A list entry's name field as its identity reads it: backticks dropped, whitespace collapsed."""
    return " ".join(((e[name_at] if len(e) > name_at else "") or "").replace("`", "").split())


_SHARED_MEMO: dict = {}


HTTP_MULTI_RX = re.compile(r"(?i)\b((?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)(?:\s*[/,|]\s*(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS))*)\s+(/[^\s()`,;]*)")


def routes_all(t_: str | None) -> set:
    """As `routes_of`, every method of a `GET/POST /graphql` or `PATCH, DELETE /:id` citation a route of its own — read
    where a cell must name one of a line's entries alone."""
    out = set()
    for m_ in HTTP_MULTI_RX.finditer(t_ or ""):
        for meth_ in re.split(r"\s*[/,|]\s*", m_.group(1)):
            out.add(f"{meth_.upper()} {route_path(m_.group(2))}")
    return out


def shared_lines(entries, name_at: int = 3) -> set:
    """The `(path, line)` pairs list entries of two or more different names are registered on — one handler serving
    `GET /graphql` and `POST /graphql`, listed as two entries at one line. A row listed twice is one entry."""
    hit = _SHARED_MEMO.get((id(entries), name_at))
    if hit is not None and hit[0] is entries and hit[1] == len(entries):
        return hit[2]
    names: dict = {}
    for e in entries:
        names.setdefault((e[0], e[1]), set()).add(entry_name(e, name_at))
    out = {k for k, v in names.items() if len(v) > 1}
    _SHARED_MEMO[(id(entries), name_at)] = (entries, len(entries), out)
    return out


def line_ident(path: str, line: int, name: str | None, shared: set) -> tuple:
    """A list entry's identity: its `(path, line)`, and its name field as well when another entry is registered on that
    line — two list entries are two entry points wherever they sit."""
    return (path, line, " ".join((name or "").replace("`", "").split())) if (path, line) in shared else (path, line)


def pick_on_line(cell: str, group: list, name_at: int):
    """Of the list entries registered on one line, the one a text names: every `METHOD /path` the text names that entry's
    own, or, the text naming no route, the entry's whole name field in the text. None when none or several are."""
    c = " ".join((cell or "").replace("`", "").split())
    rc = routes_all(c)
    if rc:
        hit = [e for e in group if rc <= routes_all(e[name_at])]
    else:
        hit = [e for e in group if entry_name(e, name_at) and re.search(
            r"(?<![\w$])" + re.escape(entry_name(e, name_at)) + r"(?![\w$])", c)]
    one = {entry_name(e, name_at): e for e in hit}  # one entry listed twice is one entry
    return next(iter(one.values())) if len(one) == 1 else None


def entry_list(plan: str) -> list:
    """The scan-plan's `## Entry points` list, as item (4) reads it: (path, line, the name field's last identifier, the
    name field's words, a pattern finding those words whole — compiled once: long lists outrun `re`'s cache)."""
    sec = entry_section(plan)
    out = []
    for l in sec.splitlines():
        f = l.split(" | ")
        m = re.match(r"^(.+):(\d+)", f[0].strip().lstrip("|").strip().strip("`")) if len(f) >= 3 and not l.startswith("#") else None
        if m:
            ids = re.findall(EP_IDENT, f[2])
            nm = " ".join(f[2].replace("`", "").split())
            out.append((m.group(1), int(m.group(2)), ids[-1] if ids else None, nm, re.compile(r"(?<![\w$])" + re.escape(nm) + r"(?![\w$])") if nm else None))
    return out


def entry_at(cell: str, entries: list, dl: str):
    """The list entry a record's `Entry point:` names, as (path, line) — item (4)'s reading: a cited `file:line` as the
    entry at it or up to three lines below it in that file, else a name only one entry's last identifier is — and, where
    that name is several entries', the one of them whose whole name field the text holds (`QueueA Events`, whose last
    word `QueueB Events` shares). Two entries registered on one line are told apart by the routes or the whole name
    field the text names (`pick_on_line`), the entry then read as `(path, line, name)`. The text itself when it names
    none, or one line's entries without telling them apart."""
    c = re.sub(r"\s+", " ", cell.replace("`", "")).strip()
    shared = shared_lines(entries)
    for m in re.finditer(r"([\w./" + dl + r"-]+\.\w+):(\d+)", c):  # dl: dollar_cls of the run's plan
        cited, ln = m.group(1).lstrip("./"), int(m.group(2))
        paths = {e[0] for e in entries if e[0] == cited or e[0].endswith("/" + cited)}
        if len(paths) != 1:
            continue
        near = [e for e in entries if e[0] in paths and e[1] <= ln + 3]
        if near:
            e = next((x for x in near if x[1] == ln), None) or max(near, key=lambda e: e[1])
            if (e[0], e[1]) in shared:
                p = pick_on_line(c, [x for x in entries if (x[0], x[1]) == (e[0], e[1])], 3)
                return line_ident(p[0], p[1], p[3], shared) if p else c
            return (e[0], e[1])
    words = set(re.findall(EP_IDENT, re.sub(r"\S+:\d+(?:-\d+)?", " ", c)))
    named = {line_ident(e[0], e[1], e[3], shared) for e in entries if e[2] in words}
    if len(named) == 1:
        return next(iter(named))
    whole = {line_ident(e[0], e[1], e[3], shared) for e in entries
             if line_ident(e[0], e[1], e[3], shared) in named and e[4] is not None and e[4].search(c)}
    return next(iter(whole)) if len(whole) == 1 else c


def worker_records(text: str, stems: set, roots: tuple = ()) -> list:
    """Each finding record of a worker file, read as `record_also` reads one — from its severity heading to the next
    record heading, a `#` to `###` heading or the sentinel, outside fenced code — as a dict: `id`, `line` (its heading's
    line number), `sink` (its `File:` line's first `path:line`, first line, `./` and a target root dropped) or None,
    `entry` (its `Entry point:` text) or None, `cls` (the first base-skill reference its `Reference:` line names, the
    first name when it names none) or None, and `also` (the sinks its `Also at:` lines name, each by its first line)."""
    def norm(p_: str) -> str:
        p_ = re.sub(r"^(?:\./)+", "", rel(p_.strip()))
        return next((p_[len(r_) + 1:] for r_ in roots if r_ and p_.startswith(r_ + "/")), p_)
    lines_ = text.splitlines()
    heads_ = [i for i, l in enumerate(lines_) if ANY_HEAD_RX.match(l)]
    head_set = set(heads_)
    fenced_ = set()
    for a_, b_ in zip([0] + heads_, heads_ + [len(lines_)]):
        marks_ = [i for i in range(a_, b_) if FENCE_RX.match(lines_[i])]
        if len(marks_) % 2:
            marks_ = marks_[:-1]
        for x_, y_ in zip(marks_[::2], marks_[1::2]):
            fenced_.update(range(x_, y_ + 1))
    out, cur = [], None
    for i, l in enumerate(lines_):
        if i in head_set:
            h_ = REC_HEAD_RX.match(l)
            cur = {"id": h_.group(2), "line": i + 1, "sink": None, "file": None, "entry": None, "cls": None, "also": []} if h_ else None
            if cur:
                out.append(cur)
            continue
        if i in fenced_ or cur is None:
            continue
        if re.match(r"^#{1,3} |^<!-- LLM-SAST-COMPLETE", l):
            cur = None
            continue
        f_l = re.match(r"^\**Files?:\**\s*(.+)$", l)
        if f_l and cur["sink"] is None:
            # the path as `record_also` reads it, so `app/(auth)/page.tsx:20` keeps its route-group directory; the
            # first `path:line` anywhere on the line only when the line does not open with one
            s_ = (re.match(r"`?([^\s`|:,;]+):(\d+)", re.sub(r"\*", "", f_l.group(1)).strip())
                  or re.search(r"([^\s|:,;()]+):(\d+)", re.sub(r"[`*]", "", f_l.group(1))))
            if s_:
                cur["file"] = norm(s_.group(1))
                cur["sink"] = f"{cur['file']}:{s_.group(2)}"
        e_ = re.match(r"^\s*(?:[-*+]\s+)?\**Entry points?\**\s*:\**\s*(.+)$", l, re.I)
        if e_ and cur["entry"] is None:
            cur["entry"] = e_.group(1).strip()
        r_ = re.match(r"^\**Reference:\**\s*(.+)$", l)
        if r_ and cur["cls"] is None:
            names_ = re.findall(r"(?:^|[/\s,(])([a-z0-9_]+)\.md\b", re.sub(r"[`*]", "", r_.group(1)))
            named_ = [n_ for n_ in names_ if n_ in stems] or names_
            cur["cls"] = named_[0] if named_ else None
        a_ = ALSO_RX.match(l)
        if a_:
            cur["also"] += [f"{norm(p_)}:{n_}" for p_, n_, _ in also_sinks(a_.group(1), cur["file"])]
    return out


def entry_key(rec: dict, entries: list, dl: str):
    """A record's entry point: the list entry it names, else its words; None when it names none (`unavailable`)."""
    e = rec.get("entry")
    if not e:
        return None
    k = entry_at(e, entries, dl)
    if isinstance(k, tuple):
        return k
    w = " ".join(re.sub(r"[`*]", "", e).lower().split()).strip(" .")
    return None if w in ("", "unavailable", "n/a", "none", "unknown", "-", "—") else w


def overlap_files(cache: Path, plan: str) -> list:
    """The worker files `--overlaps` reads: the wave rosters' pairs' files, as the gate reads them — every
    `deep-<lens>-p<n>-results.md` of the cache when the plan holds no roster — so a stray file is no worker's."""
    pairs = [pr for _, body in re.findall(r"^wave roster (\d+):\s*(.*)$", plan, re.M) for pr in re.findall(r"[a-z-]+/p\d+", body)]
    if pairs:
        return [q for q in (cache / "deep-{}-{}-results.md".format(*pr.split("/", 1)) for pr in dict.fromkeys(pairs)) if q.is_file()]
    return sorted(q for q in cache.glob("deep-*-results.md") if re.match(r"^deep-(.+)-(p\d+)-results\.md$", q.name))


def own_sink_aliases(recs_by_file: dict, entries: list, cross: bool, dl: str) -> list:
    """(file A, record A, file B, record B, sink): record B's own `File:` sink stands on record A's `Also at:` line at one
    class and entry point — within one file (`cross` False) or in two (`cross` True). A record naming no class or no
    entry point is read by neither side."""
    if not any(r_["also"] for recs_ in recs_by_file.values() for r_ in recs_):
        return []  # no group: nothing to read, and a long entry list is not resolved for nothing
    at_ = {}
    for f_, recs_ in recs_by_file.items():
        for r_ in recs_:
            k_ = entry_key(r_, entries, dl)
            if r_["sink"] and r_["cls"] and k_ is not None:
                at_.setdefault((r_["cls"], k_, r_["sink"]), []).append((f_, r_))
    out = []
    for f_, recs_ in recs_by_file.items():
        for r_ in recs_:
            k_ = entry_key(r_, entries, dl)
            if not r_["cls"] or k_ is None:
                continue
            for s_ in dict.fromkeys(r_["also"]):
                for fo_, o_ in at_.get((r_["cls"], k_, s_), []):
                    if o_ is not r_ and (fo_ != f_) == cross:
                        out.append((f_, r_, fo_, o_, s_))
    return out

def cited_locations(block: str) -> list[tuple[list[str], int, int, str, str]]:
    """Every `path:line`, `path:line-line`, `path:line,line` and `path:line:col` a block's `File:` and `Flow:` lines cite, as
    (the path read without and with the bracket or parenthesis its token opens with — `(auth)/page.tsx` is a name,
    `(apps/x.ts:12)` an aside — first line, the last line it reaches, where, the lines as cited). `where` is `sink` for the
    sink as item (37) reads it — the first `path:line` of the first `File:` line — `file` for another citation on a
    `File:` line, `flow` for a `Flow:` hop. The block is read as item (40) reads it: to its first `#`, `##` or `###`
    heading after its own, outside fenced code, a field line starting at the margin, so a section after the last block, a
    snippet quoting `File:` and indented code are not its citations. Tokens split on whitespace and arrows, so a name
    holding `$`, brackets or parentheses stays one path; a line number of ten digits or more is no line."""
    lines = unfenced(block).split("\n")
    body = lines[:1]
    for line in lines[1:]:
        if re.match(r"^#{1,3} ", line):
            break
        body.append(line)
    text = "\n".join(body)
    f_l = re.search(r"^\**Files?:\**\s*(.+)$", text, re.M)
    f_s = re.search(r"([^\s|:,;()]+):(\d+)", re.sub(r"[`*]", "", f_l.group(1))) if f_l else None
    norm = lambda x: re.sub(r"^(?:\./)+", "", rel(x.strip()))
    sink37 = (norm(f_s.group(1)), int(f_s.group(2))) if f_s else None
    # a record written absolute is met by its tail, and item (37)'s regex, which stops at a parenthesis, reads
    # `app/(auth)/page.tsx` as `/page.tsx`: the cited path that ends with that is the one it read
    same = lambda x, y: x == y or (y.startswith("/") and (y.endswith("/" + x) or x.endswith(y))) or (x.startswith("/") and x.endswith("/" + y))
    out, sink_taken = [], False
    for line in body[1:]:
        a_l = ALSO_RX.match(line)
        if a_l:  # an `Also at:` line's sinks are cited as `File:`'s are, read as items (24) and (26) read them
            for p_, n1_, n2_ in also_sinks(a_l.group(1), sink37[0] if sink37 else None):
                out.append(([p_], n1_, n2_, "file", f"{n1_}" if n1_ == n2_ else f"{n1_}-{n2_}"))
            continue
        m = re.match(r"^(?:[-*+]\s+)?\**(Files?|Flow)\**:\**\s*(.*)$", line)
        if not m:
            continue
        kind = "flow" if m.group(1) == "Flow" else "file"
        for tok in CITE_SPLIT_RX.split(m.group(2)):
            t = CITE_TOK_RX.match(tok)
            if not t:
                continue
            nums = [int(x) for x in re.findall(r"\d+", t.group("spec"))]
            pre = t.group("pre").lstrip("`'\"*")
            paths = [t.group("path")] + ([pre + t.group("path")] if pre else [])
            where = kind
            if kind == "file" and not sink_taken and sink37 and nums[0] == sink37[1] and any(same(norm(x), sink37[0]) for x in paths):
                where, sink_taken = "sink", True
            out.append((paths, nums[0], max(nums), where, t.group("spec").replace("\u2013", "-").replace("\u2014", "-")))
    return out


# a NEEDS CONTEXT judgement in a worker's prose: the base skill reports one under Unverifiable, and a worker writes it in
# its clearances, where no table row carries it
NC_RX = re.compile(r"(?i)\bneeds[\s-]context\b|\bunverifiable candidate\b|\[unverifiable\]|(?-i:\bUNVERIFIABLE\b)")
NC_REC_HEAD = re.compile(r"^(?:#+ )?\[(CRITICAL|HIGH|MEDIUM|LOW|INFO[A-Z]*)\] VULN-", re.I)
# a worker's own NEEDS CONTEXT record, one candidate: its `[UNVERIFIABLE]` tag first (a severity tag may stand before
# it), or a `#` heading naming its id before the tag — a section heading `## Candidates [UNVERIFIABLE]` names none
NC_UNV_HEAD = re.compile(r"^\s*(?:#+\s*|[-*+]\s+|\d+[.)]\s+)?[*_]*(?:\[(?:CRITICAL|HIGH|MEDIUM|LOW|INFO[A-Z]*)\]\s*)?\[UNVERIFIABLE\]", re.I)
NC_UNV_TAIL = re.compile(r"^#{1,6} .*\b[A-Z][A-Z0-9]*-[A-Z0-9-]*\d\b.*\[UNVERIFIABLE\]")
NC_ANS_RX = re.compile(r"^[-*+>\s]*(?:\d+[.)]\s*)?[*_`]*needs[\s-]+context[*_`]*\s*:[*_`]*\s*`?([a-z][a-z0-9-]*(?:/p\d+)?):(\d{1,9})`?[*_`]*"
                       r"\s*(?:—|–|--|-)\s*(.*\S)\s*$", re.I)
NC_FENCE = re.compile(r"^\s{0,3}(`{3,}|~{3,})([^`]*)$")  # a fence line: a one-line ```code``` span opens nothing
NC_END = re.compile(r"^#{1,6} |^\s*(?:-{3,}|\*{3,}|_{3,})\s*$|^\*{0,2}(?:Clearances?|Coverage|Pass log|Convergence|Hardening|Positive|Hits)\b[^*:]{0,60}\*{0,2}:?\*{0,2}\s*$", re.I)
NC_FIELD = re.compile(r"^\s*(?:[-*+]\s+)?\**(?:File|Location|Sink|Blocked|Missing|Judge|Verdict|Status|Reason|CWE|Class|Severity|"
                      r"Confidence|Description|Impact|Evidence|Flow|Entry|Source|Remediation|Fix|Recommendation|Reference|Worker|"
                      r"Note|Why|Context|Precondition|Attack|Exploit|Platform|Proof|Test|Adversarial|Base|Overlap|Variant|Ledger|"
                      r"Route|Reachability|Sanitization|Authorization|Business)[A-Za-z0-9 /&()\u2192-]{0,40}\**\s*:", re.I)  # a record's field line


def nc_pair(p: Path) -> str:
    """`deep-<lens>-p<n>-results.md` -> `<lens>/p<n>`; an unpartitioned `deep-<lens>-results.md` -> `<lens>`."""
    m = re.match(r"deep-(.+?)(?:-p(\d+))?-results\.md$", p.name)
    return (m.group(1) + (f"/p{m.group(2)}" if m.group(2) else "")) if m else p.name


def nc_lines(worker_files: list) -> list:
    """Every line of a worker file outside its finding records that names a NEEDS CONTEXT judgement — `(<lens>/p<n>,
    <line>, <text>)`, numbered as `grep -n` numbers it, the file split at its newlines alone. A record runs from its
    `[SEVERITY] VULN-` line to the next record, a `#` heading, a rule or a section label line; its row carries it. A
    worker's own `[UNVERIFIABLE]` record is one candidate, listed by its heading line alone: it runs over the field lines
    under its heading — `File:`, `- **Blocked by:**`, blank lines and fenced evidence — and ends at the first other line."""
    out = []
    for p in worker_files:
        try:
            raw = read_raw(p)
        except OSError:
            continue
        inside = unv = False
        fence = None  # the open fence's marker: only a bare fence of its character, as long or longer, closes it
        for n_, l in enumerate(raw.split("\n"), 1):
            head_ = False
            fm_ = NC_FENCE.match(l)
            if fence is None and fm_:
                fence = fm_.group(1)
            elif fence is not None:
                if fm_ and fm_.group(1)[0] == fence[0] and len(fm_.group(1)) >= len(fence) and not fm_.group(2).strip():
                    fence = None
            elif NC_REC_HEAD.match(l):
                inside, unv = True, False
            elif NC_UNV_HEAD.match(l) or NC_UNV_TAIL.match(l):
                inside, unv, head_ = False, True, True
            elif NC_END.match(l):
                inside = unv = False
            elif unv and l.strip() and not NC_FIELD.match(l):
                unv = False
            if head_ or (not inside and not unv and NC_RX.search(l)):
                out.append((nc_pair(p), n_, l.strip()))
    return out


def nc_section(report: str) -> str:
    """The report's Unverifiable section, its `## Unverifiable` heading to the next `##` heading."""
    m = re.search(r"^## Unverifiable\b.*$", report, re.M | re.I)
    return report[m.end():].split("\n## ", 1)[0] if m else ""


def nc_answers(section: str) -> dict:
    """`needs context: <lens>/p<n>:<line> — <answer>` lines of the Unverifiable section, by key."""
    out: dict = {}
    for l_ in section.splitlines():
        m_ = NC_ANS_RX.match(l_)
        if m_:
            out.setdefault((m_.group(1).lower(), int(m_.group(2))), []).append(m_.group(3).strip(" `*"))
    return out


def find_skills(explicit: str | None, shipped: str | None) -> Path | None:
    cands = []
    if explicit:
        cands.append(Path(explicit).expanduser())
    if shipped:
        cands.append(Path(shipped).expanduser().resolve().parent.parent)
    cands.append(Path(__file__).resolve().parent.parent)  # run from the skill's own directory: its parent is the skills root
    cands += [Path.home() / ".claude" / "skills", Path.home() / ".agents" / "skills"]
    for c in cands:
        if (c / "llm-sast-scanner" / "references").is_dir():
            return c
    return None


def residual_parse(text: str | None):
    """A `previous run residual:` value — `<n>` and its items (after ` — `), or None; a trailing parenthetical or note after
    the count is ignored, and so is the recheck line's own trailing command (` — python3 .llm-sast-scanner-cache/recheck.py`),
    which a row copied from the line carries and which names no item."""
    text = re.sub(r"\s+—\s+python3?\s+\S*recheck\.py\b.*$", "", (text or "").strip())
    m = re.match(r"^(\d+)\b(.*)$", text)
    if not m:
        return None
    tail = m.group(2)
    return int(m.group(1)), (tail.split(" — ", 1)[1] if " — " in tail else "")


def residual_items(text: str) -> set:
    """The items of a residual value: `0 — none` and `0` say the same thing, no items."""
    return {s.strip() for s in (text or "").split(",") if s.strip() and s.strip().lower() != "none"}


def residual_of_copy(prev_plan: str, read_row) -> tuple | None:
    """What a plan's `previous run residual:` row must read, from the earlier plan's copy, where that is certain: (n, items)
    from the copy's last `recheck: mismatches` line, or — the copy holding no such line — from the copy's own residual row
    (the earlier run ended before its recheck set and resolved nothing). None when neither is readable."""
    last_ = [m for m in (re.match(r"^recheck: mismatches (\d+)(?: — (.*))?$", l.split(" — python3", 1)[0].rstrip())
                         for l in prev_plan.splitlines() if l.startswith("recheck: mismatches ")) if m]
    if last_:
        return int(last_[-1].group(1)), {s.strip() for s in (last_[-1].group(2) or "").split(",") if s.strip()}
    if any(l.startswith("recheck: mismatches ") for l in prev_plan.splitlines()):
        return None
    inh_ = residual_parse(read_row(prev_plan, "previous run residual:"))
    return (inh_[0], residual_items(inh_[1])) if inh_ else None


def earlier_run_marks(cache: Path, started: str | None, st_ts: float | None) -> tuple:
    """What an earlier run left in the cache (item (16)'s reading, and STEP 1's command): (the stamps of earlier runs that
    dispatched — their at-dispatch copies and previous-run directories holding workers or a dispatched plan — and that
    run's working files still older than this run's start: worker files, prompts and tables)."""
    STAMP_ = r"\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2}"
    older_ = set()  # the stamps of earlier runs that dispatched: their at-dispatch copies, their previous-run directories
    try:
        cache_items = list(cache.iterdir()) if cache.is_dir() else []
    except OSError:
        cache_items = []
    for q_ in cache_items:
        m_ = re.match(r"^(scan-plan\.md\.at-dispatch-|previous-run-)(" + STAMP_ + r")$", q_.name)
        if not (m_ and started and m_.group(2) < started):
            continue
        try:
            if m_.group(1).startswith("scan-plan") and q_.is_file():
                older_.add(m_.group(2))
            elif m_.group(1) == "previous-run-" and q_.is_dir() and (any(q_.glob("deep-*-results.md")) or "workers dispatched:" in read(q_ / "scan-plan.md")):
                older_.add(m_.group(2))  # a directory holding an earlier run's workers or dispatched plan — a plan alone is a STEP 1 begun again
        except OSError:
            continue
    # an earlier run's working files still older than this run's start: its worker files, prompts and tables
    old_files = []
    try:
        cands_ = list(cache.glob("deep-*-results.md")) + list((cache / "prompts").glob("*.md")) + [cache / n_ for n_ in ("disposition-table.md", "handoff-table.md", "writer-prompt.md", "repair-prompt.md")]
    except OSError:
        cands_ = []
    for q_ in cands_:
        try:
            mt_ = q_.stat().st_mtime
        except OSError:
            mt_ = None  # a dangling link or an unreadable file dates nothing
        if mt_ is not None and st_ts is not None and mt_ < st_ts:
            old_files.append(q_)
    return older_, old_files


def earlier_in_copy_dir(prd: Path) -> bool:
    """This run's previous-run-<started>/ holds an earlier run's worker files: the files STEP 1 moved there are counted on
    the plan's `stale worker files moved:` row even when nothing else of that run is left in the cache."""
    try:
        return prd.is_dir() and any(prd.glob("deep-*-results.md"))
    except OSError:
        return False


def frontmatter_version(skill_dir: Path) -> str | None:
    m = re.search(r'^\s*version:\s*"?([0-9][0-9.]*)"?', read(skill_dir / "SKILL.md"), re.M)
    return m.group(1) if m else None


def partition_checks(plan: str, cache: Path) -> tuple[bool, list[str], list[str]]:
    """STEP 1's partition checks, the one computation both `--checks` and recheck item (19) run: every partition's share of
    the `## Entry points` list at most 40%, and of the manifests' lines within 15% of one third. An entry belongs to the
    partition whose manifest holds its file — the list's `p<n>` column (a bare `<n>` reads the same) must agree with it.
    Returns (all pass, one share part per partition, one failure per defect). A plan carrying the `partition count:` row is
    read by partition_checks_n, at its N partitions."""
    if partition_row(plan) is not None:
        return partition_checks_n(plan, cache)
    req = partition_row_required(plan, cache)
    if req:
        return False, [], [f"no `partition count:` row ({req}) — run `--partitions` and copy its first line into this run's "
                           "scan-plan.md, at a line's start, above `workers dispatched:`"]
    ep_sec = entry_section(plan)
    ep_lines = [l for l in ep_sec.splitlines() if ENTRY_LINE_RX.match(l)]
    man_text, man_lines = {}, {}
    for mp in sorted(cache.glob("partition-p*-manifest.txt")):
        pn = re.search(r"partition-(p\d+)-", mp.name).group(1)
        mt = read(mp)
        man_text[pn] = mt
        hl = re.search(r"^#?\s*lines:\s*(\d+)\s*$", mt, re.M)  # a `lines:` or `# lines:` total, else the sum of the rows
        man_lines[pn] = int(hl.group(1)) if hl else sum(int(a or b) for a, b in re.findall(r"^(\d+)\t|^[^|#\n]+\|\s*(\d+)\s*\|", mt, re.M))
    def holder(path: str) -> str | None:
        """The one manifest whose rows name this path (rows read `path: n`, `path | n | class` or `n<TAB>path`)."""
        rx = re.compile(r"(?:^|[\s|])" + re.escape(path) + r"(?=[\s|:]|$)", re.M)
        found = [pn for pn, mt in man_text.items() if rx.search(mt)]
        return found[0] if len(found) == 1 else None
    ep_per = Counter()
    ep_file = Counter()  # entries per (partition, file): one file's entries cannot be split across partitions
    unassigned, misplaced = [], []
    for l in ep_lines:
        loc = l.split(" | ", 1)[0].strip().lstrip("|").strip().strip("`")
        path = re.sub(r":\d+(?:-\d+)?$", "", loc)
        col_m = re.search(r"\|\s*p?(\d+)\s*\|?\s*$", l)
        col = f"p{col_m.group(1)}" if col_m else None
        home = holder(path)
        if col and home and col != home:
            misplaced.append(f"{loc} ({col}, file in {home})")
        part = home or col
        if not part:
            unassigned.append(loc)
            continue
        if not col:
            unassigned.append(loc)  # a line must name its partition: workers are assigned entries by that column
        ep_per[part] += 1
        ep_file[(part, path)] += 1
    tot_ep = sum(ep_per.values()) or 1
    tot_lines = sum(man_lines.values()) or 1
    file_rows = [(int(n_), f_.strip(), pn_) for pn_, mt_ in man_text.items() for f_, n_ in re.findall(r"^([^|#\n]+?)\s*\|\s*(\d+)\s*\|", mt_, re.M)]
    file_rows += [(int(n_), f_.strip(), pn_) for pn_, mt_ in man_text.items() for n_, f_ in re.findall(r"^(\d+)\t(.+)$", mt_, re.M)]
    big_file = max(file_rows, default=(0, None, None))  # the one file with the most lines, and the partition holding it
    parts, failures = [], []
    if unassigned:
        failures.append(f"{len(unassigned)} entry points name no partition ({', '.join(unassigned[:3])}{', …' if len(unassigned) > 3 else ''})")
    if misplaced:
        failures.append(f"{len(misplaced)} entry points name a partition other than their file's ({', '.join(misplaced[:3])}{', …' if len(misplaced) > 3 else ''})")
    for pn in sorted(set(ep_per) | set(man_lines)):
        eps = 100.0 * ep_per.get(pn, 0) / tot_ep
        ls = 100.0 * man_lines.get(pn, 0) / tot_lines
        if eps > 40.0:
            # a partition over the cap because one file alone is: no split or reassignment can bring it under, so the
            # failure is the skill's recorded outcome, not an unfinished cut
            big = max(((n_, f_) for (pp, f_), n_ in ep_file.items() if pp == pn), default=(0, None))
            one = f" (one file: {big[1]} holds {big[0]} of {sum(ep_per.values())} entry points)" if big[1] and 100.0 * big[0] / tot_ep > 40.0 else ""
            failures.append(f"{pn} holds {eps:.2f}% of entry points (cap 40%){one}")
        if not (100 / 3 * 0.85 <= ls <= 100 / 3 * 1.15):
            # one file above the cap by itself leaves no cut of whole files inside the band: the failure is the outcome
            # only the partition holding the file: the others can still be cut inside the band around it
            one_l = f" (one file: {big_file[1]} holds {big_file[0]} of {tot_lines} lines)" if big_file[1] and big_file[2] == pn and 100.0 * big_file[0] / tot_lines > 100 / 3 * 1.15 else ""
            failures.append(f"{pn} holds {ls:.2f}% of lines (outside 15% of one third){one_l}")
        parts.append(f"{pn} entry points {eps:.2f}% lines {ls:.2f}%")
    return (bool(parts) and not failures), parts, failures


# STEP 1 at N partitions (a plan carrying the `partition count:` row): no worker reads more than about PART_CAP lines. The
# measured knee: workers' first attempts sealed nearly every partition under 15,000 lines and far fewer above it; three
# fixed partitions gave a large repository's workers several times that many lines each.
PART_CAP = 12000
# lock files by exact name: read in full by the lenses that own supply chain, dependency confusion and AI editor / agent
# config poisoning (hardening-platform) and hardcoded secrets — a registry credential in a resolved URL — (access-auth),
# on partitions of their own; every other lens looks a version up with `rg`
LOCK_NAMES = frozenset({
    "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock", "deno.lock", "uv.lock",
    "poetry.lock", "Pipfile.lock", "pdm.lock", "go.sum", "Gopkg.lock", "Cargo.lock", "Gemfile.lock", "composer.lock",
    "packages.lock.json", "paket.lock", "gradle.lockfile", "Podfile.lock", "Package.resolved", "pubspec.lock", "mix.lock",
    "flake.lock", "MODULE.bazel.lock", "conda-lock.yml", "pixi.lock", ".terraform.lock.hcl"})
LOCK_LENSES = ("hardening-platform", "access-auth")
# the header line `--partitions p<k>` writes into a lock-file manifest, which its worker reads in full: what each of the
# two lenses reads every line of a lock file for
LOCK_READ_NOTE = ("# read every line by hardening-platform — supply chain, dependency confusion, AI editor / agent config poisoning: "
                  "registries, sources, integrity, scopes, lifecycle entries — and by access-auth — hardcoded secrets: a credential "
                  "in a resolved, tarball or source URL (`scheme://user:token@host`, an `_authToken`, a `token=`, `auth=` or `key=` "
                  "query value) — a finding cited at this file's own line")
# the added-lens families, in the derivation table's order (the wrapper's list)
ADDED_FAMILIES = ("ai-agent", "realtime-rpc", "cloud-infra", "graphql-api", "browser", "data-pipeline", "mobile-desktop", "language-runtime")
# a plan started from this moment with a wrapper of 2.26.13 or later carries the row: its absence is no cut of three
PART_ROW_FROM = "2026-10-10_00-00-00"
N_ROW_RX = re.compile(r"^(\d+)\t(.+)$")
HDR_RX = re.compile(r"^#?\s*(?:files|lines):\s*\d+\s*$")
# the row at a line's start, list, quote or emphasis markup before it allowed: no plan written before it carried the words
PART_ROW_RX = re.compile(r"^[ \t>*_+-]*partition count[*_]*:[*_]*[ \t]*(.*)$", re.M | re.I)
SCOPE_ROW_RX = re.compile(r"^\s*(\d+)(?:\t| +)(.*\S)\s*$")  # `<lines><TAB><path>`, or `wc -l`'s own `   <lines> <path>`
ENTRY_N_RX = re.compile(r"^\|?\s*`?[^|`\s]+:\d+(?:-\d+)?`?\s*\|")  # an entry line, a `file:a-b` one included


def is_lock(path: str) -> bool:
    return path.rsplit("/", 1)[-1] in LOCK_NAMES


def npath(p: str) -> str:
    """A path as the cut compares it: leading `./` dropped, trailing whitespace dropped."""
    p = p.rstrip()
    while p.startswith("./"):
        p = p[2:]
    return p


def line_ranges(n: int, cap: int = PART_CAP) -> list[tuple[int, int]]:
    """A file over the cap as ceil(n / cap) ranges of near-equal size, in order: range i is lines
    floor((i-1)n/r)+1 to floor(in/r) — the same cut every time."""
    r = -(-n // cap)
    return [((i - 1) * n // r + 1, i * n // r) for i in range(1, r + 1)]


def partition_row(plan: str) -> str | None:
    """The `partition count:` row's value as the run last stated it (a ` → corrected <value>` append read), or None."""
    m = PART_ROW_RX.search(plan)
    if not m:
        return None
    v = m.group(1)
    fixes = re.findall(r"→ corrected (.+?)(?:\s+at\s+\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2})?\s*(?=→|$)", v)
    return re.sub(r"\s+", " ", (fixes[-1] if fixes else v).replace("`", "")).strip(" *_")


def partition_row_required(plan: str, cache: Path) -> str | None:
    """Why a plan without the row is no cut of three: a manifest beyond p3, or a wrapper of 2.26.13 on started from
    PART_ROW_FROM; None when it is one (a plan written before this version, as every test fixture is)."""
    if partition_row(plan) is not None:
        return None
    beyond = sorted(int(m.group(1)) for mp in cache.glob("partition-p*-manifest.txt")
                    for m in [re.fullmatch(r"partition-p0*(\d+)-manifest\.txt", mp.name)] if m and int(m.group(1)) > 3)
    if beyond:
        return f"a manifest beyond p3 (p{beyond[0]})"
    wv = re.search(r"v?(\d+)\.(\d+)\.(\d+)", plan_row_value(plan, "wrapper") or "")
    st = re.search(r"(\d{4}-\d{2}-\d{2})[_T ](\d{2})[-:](\d{2})[-:](\d{2})", plan_row_value(plan, "started") or "")
    stamp = f"{st.group(1)}_{st.group(2)}-{st.group(3)}-{st.group(4)}" if st else None
    if wv and tuple(int(x) for x in wv.groups()) >= (2, 26, 13) and stamp and stamp >= PART_ROW_FROM:
        return f"a plan of wrapper v{'.'.join(wv.groups())} started {stamp}"
    return None


def wrapper_version(plan: str) -> tuple[int, int, int] | None:
    """The full-scan-loop version a plan's `wrapper:` row names as first written, before any ` → corrected` append —
    the cut was made under it; None for a plan naming none."""
    m = re.search(r"^[ \t>*_+-]*wrapper[*_]*:[*_]*[ \t]*(.*)$", plan, re.M | re.I)
    wr = m.group(1).split("→", 1)[0] if m else ""
    wv = re.search(r"full-scan-loop\s+v?(\d+)\.(\d+)\.(\d+)", wr) or re.search(r"v?(\d+)\.(\d+)\.(\d+)", wr)
    return tuple(int(x) for x in wv.groups()) if wv else None


def dollar_cls(plan: str) -> str:
    """What a cited path's character class adds for a plan's run: `$` from DOLLAR_FROM on for a full-scan-loop run, from
    DOLLAR_FROM_CL on for a convergence-loop one (its `wrapper:` row as first written names that skill alone), nothing before."""
    m = re.search(r"^[ \t>*_+-]*wrapper[*_]*:[*_]*[ \t]*(.*)$", plan, re.M | re.I)
    wr = m.group(1).split("→", 1)[0] if m else ""
    cl = None if re.search(r"full-scan-loop\s+v?\d+\.\d+\.\d+", wr) else re.search(r"convergence-loop\s+v?(\d+)\.(\d+)\.(\d+)", wr)
    if cl:
        return "$" if tuple(int(x) for x in cl.groups()) >= DOLLAR_FROM_CL else ""
    return "$" if (wrapper_version(plan) or (0, 0, 0)) >= DOLLAR_FROM else ""


def cut_version(plan: str) -> int:
    """The row form a plan's cut is read at: 1 — 2.26.13's, no test, docs or browser partitions — for a plan whose
    `wrapper:` row, as first written, names a full-scan-loop version earlier than 2.26.14 (every 2.26.13 plan writes
    that row), 2 for any other plan, whatever its `partition count:` row reads."""
    wv = wrapper_version(plan)
    return 1 if wv and wv < (2, 26, 14) else 2


def plan_row_value(plan: str, name: str) -> str | None:
    """A plan row's value read as the partition-count gate reads its own: list, quote or emphasis markup before the name
    allowed, the last ` → corrected <value>` append taken."""
    m = re.search(r"^[ \t>*_+-]*" + re.escape(name) + r"[*_]*:[*_]*[ \t]*(.*)$", plan, re.M | re.I)
    if not m:
        return None
    fixes = re.findall(r"→ corrected (.+?)(?:\s+at\s+\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2})?\s*(?=→|$)", m.group(1))
    return (fixes[-1] if fixes else m.group(1)).replace("`", "").strip(" *_")


def scope_rows(cache: Path) -> list[tuple[int, str]] | None:
    """`scope-manifest.txt`'s rows — `<lines><TAB><path>`, or the `wc -l` form D1's command writes — its `#` headers and
    its `total` row aside, paths as npath() reads them; None when it holds none."""
    rows = [(int(m.group(1)), npath(m.group(2))) for l in read(cache / "scope-manifest.txt").splitlines()
            for m in [SCOPE_ROW_RX.match(l)] if m and not l.lstrip().startswith("#") and m.group(2) != "total"]
    return rows or None


def scope_error(cache: Path) -> str:
    """What a scope manifest the cut cannot read holds, for the message that says so."""
    t = read(cache / "scope-manifest.txt")
    first = next((l.strip() for l in t.splitlines() if l.strip() and not l.lstrip().startswith("#")), None)
    if not t:
        return "no `scope-manifest.txt`: write it first, as D1's command does"
    if first is None:
        return "`scope-manifest.txt` holds no rows: write them, as D1's command does"
    return (f"`scope-manifest.txt` holds no `<lines><TAB><path>` rows (its first row reads `{first[:80]}`): rewrite it in that "
            "form, as D1's command writes it")


def partition_plan(scope: list[tuple[int, str]]) -> dict:
    """The cut's fixed part, from the scope manifest alone (a path listed twice counted once): N source partitions (at
    least three, else one per PART_CAP lines outside lock files), the ranges of every file outside the lock files over
    the cap, and the lock-file partitions — every lock file over the cap cut into its ranges, then each lock file or
    range, largest first (a range by its file's largest range, so a file's ranges keep their order; ties by path, then
    by first line), into the lowest-numbered lock-file partition it fits in under the cap, else a new one, numbered
    after the source partitions."""
    uniq = list({p: (n, p) for n, p in reversed(scope)}.values())[::-1]  # the first row of each path, in scope order
    src = [(n, p) for n, p in uniq if not is_lock(p)]
    lock = [(n, p) for n, p in uniq if is_lock(p)]
    L, M = sum(n for n, _ in src), sum(n for n, _ in lock)
    N = max(3, -(-L // PART_CAP))
    ranges = {p: line_ranges(n) for n, p in src if n > PART_CAP}
    items = []  # (lines, sort size — a range sorts by its file's largest range, so a file's ranges keep their order —, path, first line, row)
    for n, p in lock:
        rs = line_ranges(n) if n > PART_CAP else [(1, n)]
        top = max(b - a + 1 for a, b in rs)
        items += [(b - a + 1, top, p, a, f"{p}:{a}-{b}" if n > PART_CAP else p) for a, b in rs]
    lparts: list[list] = []
    for n, _, p, a, name in sorted(items, key=lambda x: (-x[1], x[2], x[3])):
        for lp in lparts:
            if lp[0] + n <= PART_CAP:
                lp[0] += n
                lp[1].append((n, name))
                break
        else:
            lparts.append([n, [(n, name)]])
    K = len(lparts)
    return {"v": 1, "N": N, "K": K, "L": L, "M": M, "ranges": ranges, "lock": [lp[1] for lp in lparts],
            "mech": [("lockfile", lp[1]) for lp in lparts], "kind": {p: ("lockfile" if is_lock(p) else "source") for _, p in uniq},
            "row": f"{N} source + {K} lockfile — {L} lines outside lockfiles, {M} lockfile lines / cap {PART_CAP}"}


def plan_partitions(plan: str, cache: Path) -> dict | None:
    """N and K of a plan that carries the `partition count:` row — from its scope manifest, else as the row states them;
    None for a plan without the row (a cut of three partitions, read as before)."""
    if partition_row(plan) is None:
        return None
    scope = scope_rows(cache)
    v = cut_version(plan)
    if scope:
        return partition_plan(scope) if v == 1 else partition_plan_v2(scope, plan, cache.parent)
    if v == 2:
        # no scope manifest (a failure `--checks` names): the counts as the row states them, in its own form or none
        m2 = re.match(r"(\d+) source \+ (\d+) lockfile \+ (\d+) test \+ (\d+) docs \+ (\d+) browser\b", partition_row(plan) or "")
        c2 = dict(zip(("lockfile", "test", "docs", "browser"), (int(x) for x in m2.groups()[1:]))) if m2 else dict.fromkeys(("lockfile", "test", "docs", "browser"), 0)
        return {"v": 2, "N": int(m2.group(1)) if m2 else 0, "K": c2["lockfile"], "row": None, "counts": c2,
                "mech": [(k_, []) for k_ in ("lockfile", "test", "docs", "browser") for _ in range(c2[k_])]}
    m = re.match(r"(\d+) source \+ (\d+) lockfile", partition_row(plan) or "")
    return {"N": int(m.group(1)), "K": int(m.group(2)), "row": None} if m else {"N": 0, "K": 0, "row": None}


def manifest_rows_n(text: str) -> tuple[list[tuple[int, str]], list[str], int | None, int | None]:
    """A partition manifest at N partitions: its `<lines><TAB><path>` rows (a final `<n><TAB>total` aside, paths as
    npath() reads them), the lines that are neither a row nor a header (`#` lines, `files:` and `lines:`), and its
    `files:` and `lines:` headers (None when absent)."""
    rows, bad = [], []
    for l in text.splitlines():
        if not l.strip() or l.lstrip().startswith("#") or HDR_RX.match(l):
            continue
        m = N_ROW_RX.match(l)
        if m and m.group(2).strip() == "total":
            continue
        if m:
            rows.append((int(m.group(1)), npath(m.group(2))))
        else:
            bad.append(l)
    hf = re.search(r"^#?\s*files:\s*(\d+)\s*$", text, re.M)
    hl = re.search(r"^#?\s*lines:\s*(\d+)\s*$", text, re.M)
    return rows, bad, (int(hf.group(1)) if hf else None), (int(hl.group(1)) if hl else None)


def _pct(x: float) -> str:
    """A cap as the skill writes it: 40, 8, 17.14 — two decimals at most, no trailing zeros."""
    return f"{x:.2f}".rstrip("0").rstrip(".")


def _few(xs: list[str], k: int = 3) -> str:
    return ", ".join(xs[:k]) + (", …" if len(xs) > k else "")


def partition_checks_n(plan: str, cache: Path) -> tuple[bool, list[str], list[str]]:
    """STEP 1's partition checks at N partitions — the plan's `partition count:` row against the scope manifest; every
    manifest named `partition-p<k>-manifest.txt`, p1 to p<N+K> and no other, its rows `<lines><TAB><path>` with its
    `files:` and `lines:` headers equal to them; every scope path listed once, every file outside the lock files in
    exactly one source partition, one over the cap as its ranges, each in one; lock files only in the lock-file
    partitions, exactly as `--partitions` cuts them; every entry in the source partition whose rows hold its line, an
    entry no source partition holds a failure; each source partition's share of the entry points at most 120/N% and of
    p1-p<N>'s lines at most 15% above 1/N — a ceiling; the words, at N = 3, a cut of three's — a share no move can mend
    tagged `(one file: …)`. At row v2 (cut_version) the test and docs files leave the source partitions like the lock
    files, the partitions after p<N> are every kind `--partitions` prints, each manifest's header lines exactly as it
    prints them, and an entry in a test, docs or lock file a failure. Returns (all pass, share parts, failures)."""
    scope = scope_rows(cache)
    if not scope:
        return False, [], [scope_error(cache)]
    # a plan of a wrapper before 2.26.14 is read as a v1 cut, one of 2.26.14 on as this version's (cut_version)
    pp = partition_plan(scope) if cut_version(plan) == 1 else partition_plan_v2(scope, plan, cache.parent)
    N, K = pp["N"], len(pp["mech"])  # K: every partition after the source ones (v1: the lock-file partitions)
    fails: list[str] = []
    stated = partition_row(plan) or ""
    if stated != pp["row"]:
        st_ = stated if len(stated) <= 120 else stated[:120] + "…"
        v1_ = pp.get("v") == 2 and ROW_V1_RX.match(stated)
        fails.append(f"the `partition count:` row reads `{st_}`" + (", the form of a wrapper before 2.26.14;" if v1_ else ",")
                     + f" the scope manifest gives `{pp['row']}` (`--partitions` prints it)")
    seen_p, dups = set(), []
    for _, p in scope:
        if p in seen_p:
            dups.append(p)
        seen_p.add(p)
    if dups:
        fails.append(f"`scope-manifest.txt` lists {len(dups)} paths more than once ({_few(sorted(set(dups)))})")
    # the scope's line counts are the files' own: N, the ranges and every share rest on them, and a count written short
    # puts a worker on more lines than its partition says — `wc -l`'s count, or one more for a last line without a newline
    tgt_n = cache.parent
    gone, miscount = [], []
    for n, p in dict((p_, (n_, p_)) for n_, p_ in scope).values():
        f_ = tgt_n / p
        nl_, last_, ok_ = 0, b"", False
        try:
            if f_.is_file():
                with open(f_, "rb") as fh_:  # in chunks: a large file is never held whole
                    for chunk_ in iter(lambda: fh_.read(1 << 20), b""):
                        nl_ += chunk_.count(b"\n")
                        last_ = chunk_[-1:]
                ok_ = True
        except (OSError, ValueError):
            ok_ = False
        if not ok_:
            gone.append(p)
            continue
        full_ = nl_ + (1 if last_ and last_ != b"\n" else 0)
        if n not in (nl_, full_):
            miscount.append(f"{p} ({n}, the file {full_})")
    if gone:
        fails.append(f"{len(gone)} scope rows name no file under the target ({_few(gone)})")
    if miscount:
        fails.append(f"{len(miscount)} scope rows whose line count is not the file's ({_few(miscount)}) — rewrite the scope manifest as D1's command does")
    mans: dict[int, str] = {}
    misnamed = []
    for mp in sorted(cache.glob("partition-p*-manifest.txt")):
        m = re.fullmatch(r"partition-p([1-9]\d*)-manifest\.txt", mp.name)
        if m:
            mans[int(m.group(1))] = read(mp)
        else:
            misnamed.append(mp.name)
    if misnamed:
        fails.append(f"{len(misnamed)} manifests not named `partition-p<k>-manifest.txt` ({_few(misnamed)}) — the gate and the prompts open that name")
    want = set(range(1, N + K + 1))
    if set(mans) != want:
        miss, extra = sorted(want - set(mans)), sorted(set(mans) - want)
        kinds_txt = ", ".join(f"{c_} {k_}" for k_, c_ in Counter(kk for kk, _ in pp["mech"]).items()) if pp.get("v") == 2 else f"{K} lockfile"
        fails.append(f"partition manifests p1–p{N + K} expected ({N} source" + (f", {kinds_txt})" if pp.get("v") != 2 or K else ")")
                     + (f"; absent: {_few([f'p{k}' for k in miss], 6)}" if miss else "") + (f"; not in the cut: {_few([f'p{k}' for k in extra], 6)}" if extra else ""))
    scope_n = {p: n for n, p in scope}
    rows_by: dict[int, list[tuple[int, str]]] = {}
    for k in sorted(mans):
        rows, bad, hf, hl = manifest_rows_n(mans[k])
        rows_by[k] = rows
        if bad:
            fails.append(f"p{k}: {len(bad)} lines neither a header nor a `<lines><TAB><path>` row (first: {bad[0].strip()[:80]})")
        if hf is None or hl is None:
            fails.append(f"p{k}: no `# files:` or `# lines:` header")
        elif hf != len(rows) or hl != sum(n for n, _ in rows):
            fails.append(f"p{k}: headers read {hf} files / {hl} lines, its rows {len(rows)} / {sum(n for n, _ in rows)}")
    # what the source partitions must hold between them: a file at most the cap whole, a file over it as its ranges
    expect = {}
    for n, p in scope:
        if pp["kind"].get(p, "source") != "source" or p in expect:
            continue
        if p in pp["ranges"]:
            for a, b in pp["ranges"][p]:
                expect[f"{p}:{a}-{b}"] = (b - a + 1, p, a, b)
        else:
            expect[p] = (n, p, None, None)
    seen: dict[str, list[int]] = {}
    unknown, lock_in_src = [], []
    other_in_src: dict[str, list[str]] = {}  # v2: test and docs rows in a source partition
    for k in range(1, N + 1):
        for n, name in rows_by.get(k, []):
            base_ = name if name in scope_n else re.sub(r":\d+-\d+$", "", name)
            kind_ = pp["kind"].get(base_) or (scope_kind(base_, pp.get("fit", False)) if pp.get("v") == 2 else ("lockfile" if is_lock(base_) else "source"))
            if kind_ == "lockfile":
                lock_in_src.append(f"{name} (p{k})")
            elif kind_ != "source":
                other_in_src.setdefault(kind_, []).append(f"{name} (p{k})")
            elif name in expect and expect[name][0] == n:
                seen.setdefault(name, []).append(k)
            else:
                unknown.append(f"{name} ({n}, p{k})")
    absent = [nm for nm in expect if nm not in seen]
    twice = [(f"{nm} ({len(ks)} times in p{ks[0]})" if len(set(ks)) == 1 else f"{nm} ({', '.join(f'p{k}' for k in ks)})")
             for nm, ks in seen.items() if len(ks) > 1]
    if absent:
        fails.append(f"{len(absent)} scope files or ranges in no source partition ({_few(absent)})")
    if twice:
        fails.append(f"{len(twice)} rows listed more than once ({_few(twice)})")
    if unknown:
        fails.append(f"{len(unknown)} source rows that are no scope file at its line count, nor one of the ranges of a file over {PART_CAP} lines ({_few(unknown)})")
    if lock_in_src:
        fails.append(f"{len(lock_in_src)} lock files in source partitions ({_few(lock_in_src)})")
    for kind_, xs_ in other_in_src.items():
        fails.append(f"{len(xs_)} {kind_} files in source partitions ({_few(xs_)}) — `--partitions` puts them in partitions of their own")
    wrong_k: dict[str, list[str]] = {}
    for i, (kind_, lp) in enumerate(pp["mech"]):
        k_ = N + i + 1
        ls_k = mans.get(k_, "").splitlines()
        note_k = KIND_NOTE[kind_] if pp.get("v") == 2 else LOCK_READ_NOTE
        notes_k = long_notes(pp, lp) if pp.get("v") == 2 else []
        # v2: the header lines exactly as printed — its own partition and kind, its readers' line, its long-line lines and
        # no other `#` line
        hdr_ok = pp.get("v") != 2 or k_ not in mans or (
            f"# partition: p{k_} ({kind_})" in ls_k and all(n_ in ls_k for n_ in notes_k)
            and all(l in (f"# partition: p{k_} ({kind_})", note_k, *notes_k) or HDR_RX.match(l) for l in ls_k if l.lstrip().startswith("#")))
        if sorted(rows_by.get(k_, [])) != sorted(lp) or note_k not in ls_k or not hdr_ok:
            wrong_k.setdefault(kind_, []).append(f"p{k_}")
    for kind_, ws_ in wrong_k.items():
        fails.append(f"{kind_} partitions {_few(ws_, 6)} differ from the manifests `--partitions p<k>` prints (rows and readers' line"
                     + (", header lines" if pp.get("v") == 2 else "") + ")")
    # from LONG_FROM on: `long-lines.txt` lists every line over LINE_LIMIT bytes of every scope file and nothing else, and no
    # scope file holds a line over LONG_CAP — the manifests' long-line header lines come from it, and a reader that cuts a
    # line at LINE_LIMIT reads a listed line whole only through them
    if pp.get("long_on"):
        meas_, skip_ = long_measure(cache.parent, scope)
        lst_ = pp.get("long") or {}
        miss_ = [f"{p_}:{n_} ({w_} bytes)" for p_, ls_ in meas_.items() for n_, w_ in ls_ if (n_, w_) not in set(lst_.get(p_, []))]
        extra_ = [f"{p_}:{n_}" for p_, ls_ in lst_.items() for n_, w_ in ls_
                  if p_ not in scope_n or (p_ not in skip_ and (n_, w_) not in set(meas_.get(p_, [])))]
        over_ = [f"{p_} ({max(w_ for _, w_ in ls_)} bytes)" for p_, ls_ in meas_.items() if max(w_ for _, w_ in ls_) > LONG_CAP]
        if miss_:
            fails.append(f"{len(miss_)} lines over {LINE_LIMIT} bytes in scope files that `long-lines.txt` does not list ({_few(miss_)}) — D1's "
                         "command writes one `<path><TAB><line><TAB><bytes>` row for each: run it as written, then `--partitions` again")
        if extra_:
            fails.append(f"{len(extra_)} `long-lines.txt` rows that name no line over {LINE_LIMIT} bytes of a scope file at that byte length ({_few(extra_)})"
                         " — D1's command writes the rows: run it as written")
        if over_:
            fails.append(f"{len(over_)} scope files with a line over {LONG_CAP} bytes ({_few(over_)}) — D1's command excludes each to "
                         "`scope-excluded.txt` with its longest line: run it as written")
    # from 2.27.0 on the command cuts p1 to p<N> itself: each source manifest is the one it prints, byte for byte
    owned_ok = False
    if pp.get("src_cut") is not None:
        src_wrong = [f"p{k}" for k in range(1, N + 1) if mans.get(k) != source_manifest(pp, k)]
        if src_wrong:
            fails.append(f"source partitions {_few(src_wrong, 6)} differ from the manifests `--partitions p<k>` prints — this version's "
                         "command cuts them: write each one as it prints it")
        owned_ok = not src_wrong
    # entry points: the source partition whose rows hold the entry's file — for a file cut into ranges, its line
    cover: dict[str, list[tuple[int, int | None, int | None]]] = {}
    for nm, ks in seen.items():
        _, p, a, b = expect[nm]
        for k in ks:
            cover.setdefault(p, []).append((k, a, b))
    ep_sec = entry_section(plan)
    ep_per, ep_file = Counter(), Counter()
    unassigned, misplaced, not_src, homeless, nonsrc = [], [], [], [], []
    for l in (l for l in ep_sec.splitlines() if ENTRY_N_RX.match(l)):
        loc = l.split(" | ", 1)[0].strip().lstrip("|").strip().strip("`")
        lm = re.search(r":(\d+)(?:-\d+)?$", loc)
        path, ln = npath(re.sub(r":\d+(?:-\d+)?$", "", loc)), (int(lm.group(1)) if lm else None)
        col_m = re.search(r"\|\s*p?(\d+)\s*\|?\s*$", l)
        col = int(col_m.group(1)) if col_m else None
        hits = [(k, a, b) for k, a, b in cover.get(path, []) if a is None or (ln is not None and a <= ln <= b)]
        homes = {k for k, _, _ in hits}
        # the row that holds the entry: a range of a file cut across partitions is a unit of its own, so its entries are
        # that range's, never its file's
        row_of = {k: (path if a is None else f"{path}:{a}-{b}") for k, a, b in hits}
        # a row listed in two partitions (failed above) leaves the entry its column, when that is one of them
        home = next(iter(homes)) if len(homes) == 1 else (col if col in homes else None)
        if col is not None and not 1 <= col <= N:
            not_src.append(f"{loc} (p{col})")
        if home is None and not homes:
            if pp.get("v") == 2 and pp["kind"].get(path, "source") != "source":
                nonsrc.append(loc)  # a test, docs or lock file registers nothing a caller reaches
            else:
                homeless.append(loc)  # a lock file's, a file in no source partition, a line past its file's ranges
            continue
        if home is None:
            if col is None:
                unassigned.append(loc)
            else:
                misplaced.append(f"{loc} (p{col}, its line in {', '.join(f'p{k}' for k in sorted(homes))})")
            continue
        if col is None:
            unassigned.append(loc)
        elif col != home:
            misplaced.append(f"{loc} (p{col}, its line in p{home})")
        ep_per[home] += 1
        ep_file[(home, row_of.get(home, path))] += 1
    if unassigned:
        fails.append(f"{len(unassigned)} entry points name no partition ({_few(unassigned)})")
    if misplaced:
        fails.append(f"{len(misplaced)} entry points name a partition other than their line's ({_few(misplaced)})")
    if not_src:
        fails.append(f"{len(not_src)} entry points name a partition outside p1–p{N} ({_few(not_src)})")
    if homeless:
        fails.append(f"{len(homeless)} entry points whose line no source partition holds ({_few(homeless)})")
    if nonsrc:
        fails.append(f"{len(nonsrc)} entry points in test, docs or lock files ({_few(nonsrc)}) — drop those list lines: such a file "
                     "registers nothing a caller reaches")
    tot_ep = sum(ep_per.values()) or 1
    src_lines = {k: sum(n for n, _ in rows_by.get(k, [])) for k in range(1, N + 1)}
    tot_lines = sum(src_lines.values()) or 1
    cap_e, lo, hi = 120.0 / N, 100.0 / N * 0.85, 100.0 / N * 1.15
    band = "one third" if N == 3 else f"1/{N}"
    eps_s = {k: 100.0 * ep_per.get(k, 0) / tot_ep for k in range(1, N + 1)}
    ls_s = {k: 100.0 * src_lines[k] / tot_lines for k in range(1, N + 1)}
    big_r = {k: max(rows_by.get(k, []), default=(0, None)) for k in range(1, N + 1)}
    # at N partitions the line check is a ceiling: N is fixed by the lines, so a partition under its share pushes others
    # toward the ceiling, and only a partition over it overloads its worker. One over it is held there by one row only
    # when that row alone passes the ceiling and the partition holds nothing else: a row beside it may fit elsewhere once
    # the others are rebalanced, so it is never a reason, and a tagged worker reads that one row (at most PART_CAP lines)
    # in integers, so a share exactly at a cap or the ceiling never reads over it by a float's error
    over_l = lambda lines_: lines_ * N * 100 > 115 * tot_lines
    over_e = lambda eps_: eps_ * N * 100 > 120 * tot_ep
    ceil_l = 115 * tot_lines // (N * 100)  # the most lines a partition holds without passing the ceiling
    def held_by_one(k: int) -> bool:
        if not (over_l(src_lines[k]) and big_r[k][1] and over_l(big_r[k][0])):
            return False
        return len(rows_by.get(k, [])) == 1
    one_k = {k for k in range(1, N + 1) if held_by_one(k)}
    # rows that must end alone in a partition — one over the line ceiling by itself, or one whose own entry points pass
    # the cap — each take a partition, so the other entry points spread over the partitions left: no cut holds fewer than
    # ceil(the rest / those partitions) in the fullest of them. A partition holding no such row is held to the larger of
    # 120/N% and that bound — read so from the first move, before the rows stand alone — never to less than 120/N%
    pinned = {}
    for k in range(1, N + 1):
        for n_, nm_ in rows_by.get(k, []):
            e_ = ep_file.get((k, nm_), 0)
            if over_l(n_) or over_e(e_):
                pinned[(k, nm_)] = e_
    pin_k = {k for k, _ in pinned}
    free_n = N - len(pinned)
    free_e = tot_ep - sum(pinned.values()) if sum(ep_per.values()) else 0
    bound = -(-free_e // free_n) if free_n > 0 and free_e > 0 else 0
    over_e_k = lambda k, eps_: over_e(eps_) and (k in pin_k or eps_ > bound)
    cap_k = lambda k: cap_e if k in pin_k or not sum(ep_per.values()) else max(cap_e, 100.0 * bound / tot_ep)
    # from 2.26.16 on a line share no move can mend, at most NO_MOVE_LINES lines, is tagged `(no move: …)` (a plan of an
    # earlier version, or naming none, is read as its version read it)
    wv_ = wrapper_version(plan)
    no_move_on = wv_ is not None and wv_ >= NO_MOVE_FROM and pp.get("src_cut") is None
    parts = []
    for k in range(1, N + 1):
        pn, eps, ls = f"p{k}", eps_s[k], ls_s[k]
        if over_e_k(k, ep_per.get(k, 0)):
            big = max(((n_, f_) for (pp_, f_), n_ in ep_file.items() if pp_ == k), default=(0, None))
            # one row's entries over the cap by themselves, and no other row of the partition holding any: another
            # entry-bearing row is a unit a move can take out
            one = (f" (one file: {big[1]} holds {big[0]} of {sum(ep_per.values())} entry points)"
                   if big[1] and over_e_k(k, big[0]) and big[0] == ep_per.get(k, 0) else "")
            if not one and owned_ok:
                one = " (the command's cut: no move, exchange or split it makes brings it under)"
            fails.append(f"{pn} holds {eps:.2f}% of entry points (cap {_pct(cap_k(k))}%){one}")
        if over_l(src_lines[k]):
            tag = f" (one file: {big_r[k][1]} holds {big_r[k][0]} of {tot_lines} lines)" if k in one_k else ""
            if not tag and no_move_on and src_lines[k] <= NO_MOVE_LINES:
                # no move the cut's rule allows — one unit from one partition to another, never an exchange — can bring it
                # under: the rows another partition could take under its line ceiling hold fewer lines than it is over. A move
                # carries less than the giver-receiver difference, so no partition's room ever exceeds the largest room now
                # and a row that fits nowhere now fits nowhere later; entry
                # room is not read, since a partition that gives an entry-bearing unit away gains it, so a row counts as
                # movable whatever its entry points
                fit = lambda n_: any(q != k and src_lines[q] + n_ <= ceil_l for q in range(1, N + 1))
                movable = sum(n_ for n_, _ in rows_by.get(k, []) if fit(n_))
                excess = src_lines[k] - ceil_l
                if movable < excess:
                    tag = f" (no move: {excess} lines over the ceiling, {movable} in rows another partition can take)"
            if not tag and owned_ok and src_lines[k] <= NO_MOVE_LINES:
                tag = (f" (the command's cut: {src_lines[k] - ceil_l} lines over the ceiling, no move, exchange or split it makes "
                       "brings it under)")
            fails.append(f"{pn} holds {ls:.2f}% of lines (outside 15% of {band}){tag}")
        if N <= 12:
            parts.append(f"{pn} entry points {eps:.2f}% lines {ls:.2f}%")
    if N > 12:
        parts.append(f"{N} partitions: entry points {min(eps_s.values()):.2f}–{max(eps_s.values()):.2f}% (cap {_pct(cap_e)}%), "
                     f"lines {min(ls_s.values()):.2f}–{max(ls_s.values()):.2f}% (ceiling {hi:.2f}%)")
    for kind_ in ("lockfile", "test", "docs", "browser"):
        ks_ = [N + i + 1 for i, (kk, _) in enumerate(pp["mech"]) if kk == kind_ and (pp.get("v") != 2 or N + i + 1 in mans)]
        if ks_:
            ll = sorted(sum(n for n, _ in rows_by.get(k, [])) for k in ks_)
            parts.append(f"{len(ks_)} {kind_} partition{'s' if len(ks_) > 1 else ''}: {ll[0]}{'' if ll[0] == ll[-1] else f'–{ll[-1]}'} lines (cap {PART_CAP})")
    if pp.get("v") == 2 and pp.get("bad_manifests"):
        fails.append(f"the browser derivation row names {len(pp['bad_manifests'])} manifests that are no scope row ({_few(pp['bad_manifests'])}) "
                     "— correct its `dependency signals` cell, then run `--partitions` again")
    return (not fails), parts, fails


IRREDUCIBLE_RX = re.compile(r"\((?:one file|no move|the command's cut): ")
# the largest partition a `(no move: …)` tag stands for: what workers seal on their first attempt (the wrapper's
# measured knee), and the version the tag starts at
NO_MOVE_LINES = 15000
NO_MOVE_FROM = (2, 26, 16)
# from 2.27.0 on the command cuts p1 to p<N> itself (source_cut) and the session writes the manifests it prints
OWNED_FROM = (2, 27, 0)
# from 2.27.1 on a cut still over the caps is set against the fullest-fit packing too, and `*_test.dart` is test code
FIT_FROM = (2, 27, 1)
# from 2.28.0 on a report carries the risk-stable signal: a `risk:` appendix line and a `Risk:` header line, severity-gated
# on new Critical/High keys only (a separate convergence-of-serious-findings measure, apart from the all-severity maturity streak)
RISK_STABLE_FROM = (2, 28, 0)


def checks_line(ok: bool, parts: list[str], fails: list[str]) -> str:
    """The `checks:` line at N partitions, under the reader's limit: the failures as many as fit, then how many more;
    one failure too long by itself is cut, with `…`."""
    if ok:
        return f"checks: pass — {'; '.join(parts)}"
    limit = LINE_LIMIT - 100
    shown = list(fails)
    while True:
        more = len(fails) - len(shown)
        tail = (f"; … and {more} more (each on a `failure:` line of `--checks`)" if more else "") + " | " + "; ".join(parts)
        s = "checks: failed — " + "; ".join(shown) + tail
        if len(s.encode("utf-8")) <= limit:
            return s
        if len(shown) <= 1:
            room = limit - len(("checks: failed — " + tail).encode("utf-8")) - 3
            return "checks: failed — " + shown[0].encode("utf-8")[:max(room, 40)].decode("utf-8", "ignore") + "…" + tail
        shown.pop()


def lens_names(value: str | None, allowed: tuple[str, ...]) -> list[str] | None:
    """The lens names a lens row's leading list holds, among the allowed ones: a leading count (`3 — a, b`, `2 (a, b)`)
    and parenthesised notes after a name dropped, the list read up to the first item that is no allowed name; [] for
    `none` or `0`; None when the row names nothing (prose, a bare count, a pointer elsewhere) or names a lens it does not
    list (`a and b`, `a; b`, a lens after the list's end), so the plan's other records are read instead."""
    if value is None:
        return None
    v = value.lower().replace("`", "").replace("*", "").strip()
    v = re.sub(r"^\d+\s*(?:[—–:-]\s*)?", "", v).strip()
    if v.startswith("("):
        v = v[1:v.find(")")] if ")" in v else v[1:]
    if not v or re.match(r"(?:none|0)\b", v):
        return [] if re.match(r"(?:none|0)\b", v) or not v and re.match(r"^\s*0\s*$", value) else None
    names = []
    toks = re.sub(r"\([^)]*\)", " ", v).split(",")
    word = lambda s_: [x for x in re.findall(r"[a-z][a-z-]*[a-z]", s_) if x in allowed]
    for i, tok in enumerate(toks):
        m = re.match(r"\s*([a-z][a-z-]*[a-z])", tok)
        if not m or m.group(1) not in allowed:
            # the list ends here: a lens named later (`…, see notes, browser`) leaves the row unreadable, not shorter
            return None if any(word(x) for x in toks[i:]) else (list(dict.fromkeys(names)) or None)
        if word(tok[m.end():]):
            return None  # one item naming two lenses (`a and b`, `a; b`, `a — b rejected`): read elsewhere, never cut short
        names.append(m.group(1))
    return list(dict.fromkeys(names)) or None


def lens_set(plan: str) -> tuple[list[str], str]:
    """The plan's lens set and where it was read: the six base lenses always (a `base lenses:` row's order kept), then the
    added lenses its `added lenses:` row's list names — `none` naming none — else the derivation table's families
    chosen `yes` (outer pipes or none), else the families on the `## Lenses` line, else none."""
    named = lens_names(plan_row_value(plan, "base lenses"), tuple(BASE_LENSES)) or []
    base = named + [x for x in BASE_LENSES if x not in named]
    row_v = plan_row_value(plan, "added lenses")
    added = lens_names(row_v, ADDED_FAMILIES)
    src = "the `added lenses:` row"
    if added is None:
        added = derivation_yes(plan)
        src = "the derivation table's `yes` rows"
        if not added and "## Lenses" in plan:
            line_ = next((l for l in plan.split("## Lenses", 1)[1].split("\n## ", 1)[0].splitlines() if l.strip()), "")
            added = [x for x in (lens_names(line_, tuple(BASE_LENSES) + ADDED_FAMILIES) or []) if x in ADDED_FAMILIES]
            src = "the `## Lenses` line"
        if not added:
            src = NO_ADDED if row_v is None else f"an `added lenses:` row read as no list of lens names (`{row_v[:80]}`), and {NO_ADDED.replace('no `added lenses:` row, ', 'no ')}"
    elif not added:
        src = NO_ADDED_ROW  # `none`: the added lens is required, so a row naming none is no lens set either
    return base + [x for x in dict.fromkeys(added) if x not in base], src


NO_ADDED = "no `added lenses:` row, derivation table or `## Lenses` line naming a family"
NO_ADDED_ROW = "an `added lenses:` row naming none — no added lens"


def derivation_yes(plan: str) -> list[str]:
    """The families the added-lens derivation table marks chosen: its header (outer pipes or none) gives the `chosen`
    column — the last cell when no header is read — and a row whose first cell is a family and whose `chosen` cell
    opens with `yes` names one."""
    cells = lambda l: [c.strip().strip("*`") for c in l.strip().strip("|").split("|")]
    headed = any((lambda c: c and c[0].lower() == "family" and "chosen" in [x.lower() for x in c])(cells(l)) for l in plan.splitlines() if "|" in l)
    out, col = [], None
    for l in plan.splitlines():
        if "|" not in l:
            col = None if not l.strip() else col
            continue
        c = cells(row_as_corrected(l))
        if c and c[0].lower() == "family" and any(x.lower() == "chosen" for x in c):
            col = [x.lower() for x in c].index("chosen")
            continue
        cell = c[col] if col is not None and len(c) > col else (c[-1] if col is None and not headed and len(c) > 2 else "")
        if c and c[0].lower() in ADDED_FAMILIES and re.match(r"(?i)yes\b", cell):
            out.append(c[0].lower())  # with no header read, the last cell is the `chosen` one
    return list(dict.fromkeys(out))


def expected_pairs(plan: str, cache: Path) -> tuple[set[str] | None, str]:
    """The pairs a plan carrying the `partition count:` row dispatches: every lens of the plan's lens set on every source
    partition, and hardening-platform and access-auth alone on every lock-file partition; at row v2 also access-auth on
    every test partition, hardening-platform and access-auth on every docs partition, and browser on its own partitions
    alone when it has any (KIND_LENSES). (None, "") for a plan without the row."""
    pp = plan_partitions(plan, cache)
    if pp is None:
        return None, ""
    lenses, src = lens_set(plan)
    N, K = pp["N"], pp["K"]
    if pp.get("v") != 2:
        pairs = {f"{l}/p{k}" for l in lenses for k in range(1, N + 1)} | {f"{l}/p{k}" for l in LOCK_LENSES for k in range(N + 1, N + K + 1)}
        return pairs, f"{len(lenses)} lenses × {N} source partitions + {' and '.join(LOCK_LENSES)} × {K} lockfile; lens set from {src}"
    # v2: a family lens with partitions of its own reads those alone; one whose rule found no file stays on the source ones
    narrowed = {f for f in ("browser",) if pp["counts"].get(f)}
    pairs = {f"{l}/p{k}" for l in lenses if l not in narrowed for k in range(1, N + 1)}
    for i, (kind_, _) in enumerate(pp["mech"]):
        pairs |= {f"{l}/p{N + i + 1}" for l in KIND_LENSES[kind_]}
    c = pp["counts"]
    return pairs, (f"{len(lenses) - len(narrowed)} lenses × {N} source partitions + {' and '.join(LOCK_LENSES)} × {c['lockfile']} lockfile"
                   f" + access-auth × {c['test']} test + {' and '.join(DOCS_LENSES)} × {c['docs']} docs + browser × {c['browser']}"
                   f"; lens set from {src}")



# STEP 1 at N partitions, row v2 (2.26.14 on): test code, prose docs and a copy of the browser family get partitions of
# their own, each read by the lenses whose classes need it there; every other lens reads the source partitions alone. A
# plan of an earlier wrapper (2.26.13 runs) is read as before, by partition_plan (cut_version).
ROW_V1_RX = re.compile(r"^\d+ source \+ \d+ lockfile — \d+ lines outside lockfiles, \d+ lockfile lines / cap \d+$")
# never test code or prose, wherever it sits: CI, container, IaC, build and package configuration, and agent / editor config
BUILD_RX = re.compile(r"(^|/)(\.gitlab-ci\.ya?ml|Dockerfile[^/]*|[^/]*\.dockerfile|docker-compose[^/]*\.ya?ml|compose[^/]*\.ya?ml|"
                      r"Jenkinsfile|Makefile|[^/]*\.mk|[^/]*\.tf|[^/]*\.tfvars|[^/]*\.hcl|Chart\.yaml|values[^/]*\.ya?ml|"
                      r"kustomization\.ya?ml|package\.json|requirements[^/]*\.txt|pyproject\.toml|setup\.(py|cfg)|go\.mod|"
                      r"Cargo\.toml|Gemfile|pom\.xml|build\.gradle(\.kts)?|settings\.gradle(\.kts)?|[^/]*\.csproj|"
                      r"tsconfig[^/]*\.json|vite\.config\.[a-z]+|webpack\.config\.[a-z]+|playwright\.config\.[a-z]+|"
                      r"cypress\.config\.[a-z]+|jest\.config\.[a-z]+|vitest\.config\.[a-z]+|k6[^/]*\.[a-z]+)$|"
                      r"(^|/)(\.github|\.gitlab|\.circleci|helm|charts|k8s|kubernetes|deploy|deployment|infra|terraform)/", re.I)
AGENT_RX = re.compile(r"(^|/)\.(agents|claude|cursor|windsurf|codex|continue|roo|kiro|aider[^/]*)/|(^|/)(AGENTS|CLAUDE|GEMINI)\.md$|"
                      r"(^|/)SKILL\.md$|copilot-instructions\.md$|(^|/)\.(clinerules|cursorrules)$|(^|/)[^/]*\.mcp\.json$|"
                      r"(^|/)(prompts?|templates?|skills?|agents?)/", re.I)
# a test file by its own name, anywhere: `*.test.*` and `*.spec.*` in a code extension (an `openapi.spec.yaml`, a
# `nginx.test.conf` or a `deploy.test.sh` is no test), Go's `*_test.go`, ExUnit's `*_test.exs`, RSpec's `*_spec.rb`, snapshots
TEST_RX = re.compile(r"\.(test|spec)\.(ts|tsx|js|jsx|mjs|cjs|mts|cts|py|rb|go|java|kt|kts|cs|scala|php|ex|exs|swift|dart|rs|vue|svelte)$|"
                     r"_test\.(go|exs)$|_spec\.rb$|\.snap$|(^|/)(__tests__|__mocks__|__fixtures__|__snapshots__)/")
# names a production module can carry too (`test_data.py` a management command, `ABTest.java` a class, `ab_test.py`): a
# test only under a test directory — a `test` or `tests` segment, or one named like a test project (`Foo.Tests`,
# `unit_tests`, `IntegrationTests`)
TEST_IN_DIR_RX = re.compile(r"(^|/)test_[^/]+\.py$|_test\.(py|rb|ex)$|Tests?\.(java|kt|cs|scala)$")
TEST_DIR_RX = re.compile(r"(^|/)((?i:tests?)|[^/]*[._-](?i:tests?)|[^/]*[a-z0-9]Tests?)/")
# from 2.27.1 on, Dart's `*_test.dart` — the name its test runner finds, a production module's too (`lib/env/
# cloud_env_test.dart`, `bin/speed_test.dart`): a test only under a `test`, `tests`, `integration_test` or `test_…`
# directory (`test_driver/`, `test_goldens/`) — never a package or feature folder named `<x>_test/` — and never under a
# `lib/` no plain `test` or `tests` directory holds, a package's library; a mirror of `lib/` inside `test/` stays test
DART_TEST_RX = re.compile(r"_test\.dart$")
DART_TEST_SEG_RX = re.compile(r"(?i:tests?|integration_tests?|test_[^/]+)")
DART_PLAIN_TEST_RX = re.compile(r"(?i:tests?)")


def dart_test_dir(dir_: str) -> bool:
    """Whether a `*_test.dart` file in directory `dir_` (`a/b/`, or empty at the root) is test code from 2.27.1 on: a
    `test`, `tests`, `integration_test(s)` or `test_…` segment holds it, and the first `lib` segment, if any, has a plain
    `test` or `tests` segment before it."""
    segs = dir_.split("/")
    if not any(DART_TEST_SEG_RX.fullmatch(x) for x in segs):
        return False
    return "lib" not in segs or any(DART_PLAIN_TEST_RX.fullmatch(x) for x in segs[:segs.index("lib")])
# prose: `.md`, `.rst`, `.adoc` (never `.mdx`, which compiles to a page) under a docs tree or under a prose name, never
# inside a tree an application serves or renders (`app/`, `pages/`, `src/`, `content/`, `views/`)
DOC_LOC_RX = re.compile(r"(^|/)(docs?|adrs?)/(.+/)?[^/]+\.(md|rst|adoc|excalidraw|drawio)$", re.I)
DOC_NAME_RX = re.compile(r"(^|/)(README|CHANGELOG|CONTRIBUTING|DESIGN[^/]*|HISTORY|NOTICE|CODE_OF_CONDUCT|SECURITY)\.(md|rst|adoc)$|"
                         r"(^|/)(README|CHANGELOG|NOTICE)\.txt$", re.I)
SHIPPED_TREE_RX = re.compile(r"(^|/)(app|pages|src|content|views)/")
# markup a browser renders, a server template's included (`.ejs`, `.hbs`, `.erb`, `.cshtml`, `.jinja`, …)
BROWSER_EXT_RX = re.compile(r"\.(tsx|jsx|vue|svelte|html?|xhtml|shtml|svg|mdx|ejs|hbs|handlebars|mustache|erb|cshtml|vbhtml|razor|astro|"
                            r"njk|liquid|twig|jinja2?|j2|pug|jade|eta|marko|haml|slim|php|phtml|jsp|jspf|jspx|tag|gsp|cfm|cfc|heex|eex|"
                            r"leex|gohtml|templ|tmpl|ftl|ftlh|vm|vtl|mako|soy|aspx|ascx|master|asp)$", re.I)
# the code and styles of the web: every such file is in the browser family, whatever package holds it — each rule that
# read a package's manifest to leave a server's code out missed, in review, a package that ships to a browser (CRA and
# Angular SSR behind express, an Nx root, a Bun build, a hoisted bundler), and on the real scopes it left out an API package
BROWSER_PKG_RX = re.compile(r"\.(ts|tsx|mts|cts|js|jsx|mjs|cjs|coffee|elm|cljs|dart|vue|svelte|html?|css|scss|sass|less|styl|pcss)$", re.I)
# the names a dependency manifest goes by: a path in the browser row's cell is read only when its file name is one
MANIFEST_NAME_RX = re.compile(r"^(package\.json|pyproject\.toml|requirements[^/]*\.txt|Pipfile|setup\.(py|cfg)|Gemfile|composer\.json|"
                              r"pom\.xml|build\.gradle(\.kts)?|go\.mod|Cargo\.toml|pubspec\.yaml|[^/]*\.csproj|mix\.exs|deno\.json)$")
TEST_LENSES = ("access-auth",)
DOCS_LENSES = ("hardening-platform", "access-auth")
TEST_READ_NOTE = ("# read every line by access-auth — hardcoded secrets and default credentials in test code, fixtures and "
                  "snapshots; its other classes are not applied here and get no Clearance Record; this partition holds no entry "
                  "point of its own")
DOCS_READ_NOTE = ("# read every line by access-auth — hardcoded secrets and credentials in prose — and by hardening-platform — "
                  "supply-chain instructions (install commands, registries, piped scripts) and AI editor / agent config "
                  "poisoning addressed to agents; the two lenses' other classes are not applied here and get no Clearance Record; "
                  "this partition holds no entry point of its own")
BROWSER_READ_NOTE = ("# read every line by browser — its family's own files (markup and server templates, the web's code and "
                     "style files whatever package holds them, the files the entry list registers browser handlers in), read "
                     "also in their source partitions by the base lenses; their entry "
                     "points are counted in the source partitions, and the `## Entry points` lines whose file this manifest "
                     "holds are yours to name too")
# cloud-infra is no family: many of its records outside CI / IaC / config files were found by no base lens (most of them
# denial of service in code), so it reads every source partition; browser's records no base lens also found stood
# outside its family only a few times, each in a server-side handler in no web file (browser_family)
# at row v2 the lock-file note names, as the test and docs notes do, the classes its readers do not apply; a v1 cut's
# lock-file manifests keep 2.26.13's note (LOCK_READ_NOTE)
LOCK_READ_NOTE_V2 = LOCK_READ_NOTE + "; the two lenses' other classes are not applied here and get no Clearance Record"
KIND_NOTE = {"lockfile": LOCK_READ_NOTE_V2, "test": TEST_READ_NOTE, "docs": DOCS_READ_NOTE, "browser": BROWSER_READ_NOTE}
KIND_LENSES = {"lockfile": LOCK_LENSES, "test": TEST_LENSES, "docs": DOCS_LENSES, "browser": ("browser",)}


def scope_kind(path: str, dart: bool = False) -> str:
    """A scope row's kind at row v2: `lockfile` by exact name; `source` for build, CI, container, IaC, package and agent /
    editor configuration wherever it sits (BUILD_RX, AGENT_RX); `test` by a test file's own name (or a `__tests__/`-style
    directory), a name a production module can carry too only under a test directory — with `dart` (a 2.27.1 plan or
    later) `*_test.dart` too, under a test or `test_…` directory outside a package's `lib/` (dart_test_dir); `docs` for
    prose under a docs tree or under a prose name,
    outside the trees an application serves; `source` for everything else."""
    if is_lock(path):
        return "lockfile"
    if BUILD_RX.search(path) or AGENT_RX.search(path):
        return "source"
    dir_ = path.rsplit("/", 1)[0] + "/" if "/" in path else ""
    if TEST_RX.search(path) or (TEST_IN_DIR_RX.search(path) and TEST_DIR_RX.search(dir_)) \
            or (dart and DART_TEST_RX.search(path) and dart_test_dir(dir_)):
        return "test"
    if (DOC_LOC_RX.search(path) or DOC_NAME_RX.search(path)) and not SHIPPED_TREE_RX.search(dir_):
        return "docs"
    return "source"


def row_as_corrected(l: str) -> str:
    """A derivation-table line as its last statement reads: a whole row corrected (`browser | … → corrected browser | …
    at <time>`, a family's name after the append) is the corrected row, its time dropped; any other line as written."""
    fix = [m_ for m_ in re.finditer(r"→ corrected\s+\|?\s*[*_`]*([A-Za-z-]+)[*_`]*\s*\|", l) if m_.group(1).lower() in ADDED_FAMILIES]
    if not fix:
        return l
    return re.sub(r"\s+at\s+\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2}\s*\|?\s*$", "", l[fix[-1].start() + len("→ corrected"):])


def derivation_cell(plan: str, family: str, column: str) -> str | None:
    """A family's cell in the added-lens derivation table, the column found by its header (outer pipes or none)."""
    cells = lambda l: [c.strip().strip("*`") for c in l.strip().strip("|").split("|")]
    col = None
    for l in plan.splitlines():
        if "|" not in l:
            continue
        l = row_as_corrected(l)
        c = cells(l)
        if c and c[0].lower() == "family" and column in [x.lower() for x in c]:
            col = [x.lower() for x in c].index(column)
            continue
        if col is not None and c and c[0].lower() == family and len(c) > col:
            fixes = re.findall(r"→ corrected (.+?)(?:\s+at\s+\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2})?\s*(?=→|$)", c[col])
            return fixes[-1].strip() if fixes else c[col]
    return None


def cell_manifests(plan: str, paths: set[str] | None = None) -> list[str]:
    """The manifest paths the `browser` derivation row's `dependency signals` cell names in parentheses: each
    parenthesis split at commas and semicolons, a part that is a scope row taken whole (a path with a space), any other
    split at spaces; a `:<line>` dropped, `\\` read as `/`, a token kept only when its file name is a dependency manifest's
    (`react-dom (apps/web/package.json)` → `apps/web/package.json`)."""
    cell = derivation_cell(plan, "browser", "dependency signals") or ""
    clean = lambda s: npath(re.sub(r":\d+$", "", s.strip().strip("`'\"").replace("\\", "/")))
    out = []
    for m in re.finditer(r"\(([^()]*)\)", cell):
        for part in re.split(r"[,;]", m.group(1)):
            toks = [clean(part)] if paths is not None and clean(part) in paths else [clean(x) for x in part.split()]
            for tok in toks:
                if tok and MANIFEST_NAME_RX.match(tok.rsplit("/", 1)[-1]) and tok not in out:
                    out.append(tok)
    return out


def browser_family(plan: str, uniq: list[tuple[int, str]], kind: dict[str, str]) -> tuple[list[tuple[int, str]], list[str], int]:
    """The browser family, a second copy of source rows: every file of a browser markup or template extension
    (BROWSER_EXT_RX), every code or style file of the web (BROWSER_PKG_RX), whatever package holds it, and the files
    holding an entry whose kind names `browser`, `postMessage`, `frontend`, `client-side`, `service worker` or `window`.
    The browser row's cell is read for its manifest paths only to test them: one that is no scope row fails
    `--partitions`. Returns (rows in scope order, the cell's paths that are no scope row, the entry files added)."""
    paths = {p for _, p in uniq}
    bad = [p for p in cell_manifests(plan, paths) if p not in paths]
    ep_sec = entry_section(plan)
    ep_files = set()
    for l in ep_sec.splitlines():
        if not ENTRY_N_RX.match(l):
            continue
        cells = [c.strip() for c in l.strip().strip("|").split("|")]
        if len(cells) > 1 and re.search(r"browser|postmessage|frontend|client.?side|service.?worker|(?<![-\w])window\b", cells[1], re.I):
            ep_files.add(npath(re.sub(r":\d+(?:-\d+)?$", "", cells[0].strip("`"))))
    rows, added = [], 0
    for n, p in uniq:
        if kind[p] != "source":
            continue
        by_rule = BROWSER_EXT_RX.search(p) or BROWSER_PKG_RX.search(p)
        if by_rule or p in ep_files:
            rows.append((n, p))
            added += 0 if by_rule else 1
    return rows, bad, added


def pack(items: list[tuple[int, str]]) -> list[list[tuple[int, str]]]:
    """Rows into partitions of at most PART_CAP lines: a row over the cap cut into its ranges, then each row or range,
    largest first (a range by its file's largest range, so a file's ranges keep their order; ties by path, then by first
    line), into the lowest-numbered partition it fits in, else a new one."""
    cut = []
    for n, p in items:
        rs = line_ranges(n) if n > PART_CAP else [(1, n)]
        top = max(b - a + 1 for a, b in rs)
        cut += [(b - a + 1, top, p, a, f"{p}:{a}-{b}" if n > PART_CAP else p) for a, b in rs]
    parts: list[list] = []
    for n, _, p, a, name in sorted(cut, key=lambda x: (-x[1], x[2], x[3])):
        for lp in parts:
            if lp[0] + n <= PART_CAP:
                lp[0] += n
                lp[1].append((n, name))
                break
        else:
            parts.append([n, [(n, name)]])
    return [lp[1] for lp in parts]


ENTRY_SEC_RX = re.compile(r"(?m)^## Entry points[^\n]*$")


def entry_section(plan: str) -> str:
    """The `## Entry points` section's lines after its heading line, to the next `## ` heading — the heading read at a
    line's start, so a `### Entry points by family` heading above it, or the words in a sentence, is no section."""
    m = ENTRY_SEC_RX.search(plan)
    return plan[m.end():].split("\n## ", 1)[0] if m else ""


def cut_fit(plan: str) -> bool:
    """Whether a plan is read as 2.27.1 reads it — a cut still over the caps set against the fullest-fit searches too,
    `*_test.dart` under a test directory test code: a plan whose `wrapper:` row, as first written, names 2.27.1 or later.
    An earlier plan is cut, and its rows' kinds read, as its version did."""
    wv = wrapper_version(plan)
    return wv is not None and wv >= FIT_FROM


def cut_owned(plan: str) -> bool:
    """Whether the command cuts the source partitions itself: a plan whose `wrapper:` row, as first written, names 2.27.0
    or later. An earlier plan's source cut is its session's, read as its version read it."""
    wv = wrapper_version(plan)
    return wv is not None and wv >= OWNED_FROM


def entry_rows(plan: str, rows: list[tuple[int, str, str, int | None, int | None]]) -> Counter:
    """The `## Entry points` list counted by the source row holding each entry's line — the file's row, or the range of a
    file cut into ranges that holds the line, read as the checks read an entry line; an entry no source row holds
    counts nowhere."""
    by_path: dict[str, list] = {}
    for r in rows:
        by_path.setdefault(r[2], []).append(r)
    ec: Counter = Counter()
    sec = entry_section(plan)
    for l in sec.splitlines():
        if not ENTRY_N_RX.match(l):
            continue
        loc = l.split(" | ", 1)[0].strip().lstrip("|").strip().strip("`")
        lm = re.search(r":(\d+)(?:-\d+)?$", loc)
        path, ln = npath(re.sub(r":\d+(?:-\d+)?$", "", loc)), (int(lm.group(1)) if lm else None)
        for r in by_path.get(path, []):
            if r[3] is None or (ln is not None and r[3] <= ln <= r[4]):
                ec[r[1]] += 1
                break
    return ec


def source_cut(rows: list[tuple[int, str, str, int | None, int | None]], ec: Counter, N: int, flat: bool = False,
               fit: bool = False, second: bool = False, runs: dict | None = None) -> tuple[list[list[tuple[int, str]]], Counter]:
    """p1 to p<N> as the command cuts them, the same every time for the same scope and entry list. Units are directories:
    each at the shallowest depth holding at most 1/N of the source cut's lines and of its entry points, a directory over
    either split into its subdirectories and its own files (one unit while they fit, else a unit each); a row is a file,
    or a range of a file over PART_CAP lines. A pinned row — over the line ceiling, or over the entry cap, by itself — is a
    unit of its own and takes a partition first; the other units go largest first to the partition with the fewest
    lines, ties the fewest entry points then the lowest number, that their entry points leave within its allowance. Then
    steps that each strictly lower the total excess — lines over the ceiling plus entry points over a partition's
    allowance, as partition_checks_n counts them — run until none does: one unit moved, then one unit exchanged for
    smaller units of another partition, and, while a partition stays over, its largest unit split into its rows. A cut
    that still ends over is set against the same search on single-row units (`flat`), and the one with less over
    the caps is kept, the directory cut on a tie. With `second` (a 2.27.1 plan or later) a cut still over is set too
    against both searches packed by fullest fit (`fit`): each unit, in the same order, to the partition with the most
    lines it leaves at most 1/N of the lines, else at most the ceiling, within its entry allowance — else as before —
    and the first of the four cuts with the least over the caps is kept. Largest first to the fewest lines balances,
    and fullest fit pairs big rows the other leaves over: ten rows of 4,166 to 11,730 lines at N = 8 pass by fit and
    end 169 lines over by fewest lines. Returns (the partitions' rows, each sorted by path and first line; the moves,
    exchanges and splits made, `flat` and `fit` for the search kept)."""
    runs = {} if runs is None else runs  # each search's own cut, by (flat, fit): shared by the calls for one scope and N

    def one(fl: bool, ft: bool) -> tuple[list[list[tuple[int, str]]], Counter]:
        if (fl, ft) not in runs:
            runs[(fl, ft)] = _cut_search(rows, ec, N, fl, ft)
        o_, s_ = runs[(fl, ft)]
        return [list(p_) for p_ in o_], Counter(s_)
    out, stats = one(flat, fit)
    if not stats["left"] or flat or fit:
        return out, stats
    # the cuts are compared by what they leave over: from 2.27.1 on (`second`) first as --checks reads the cut
    # (cut_checks_cost) — a partition holding a row that must end alone is held to the cap once another entry-bearing
    # row joins it, where `excess` charges only the row that joined — then by `excess`, the first on a tie
    score = (lambda o_, s_: (cut_checks_cost(o_, ec, N), s_["left"])) if second else (lambda o_, s_: (0, s_["left"]))
    best, best_s = (out, stats), score(out, stats)
    for fl, ft in [(True, False)] + ([(False, True), (True, True)] if second else []):
        out_2, stats_2 = one(fl, ft)
        s_2 = score(out_2, stats_2)
        if s_2 < best_s:
            stats_2.update({k_: 1 for k_, on_ in (("flat", fl), ("fit", ft)) if on_})
            best, best_s = (out_2, stats_2), s_2
        if best_s == (0, 0):
            break
    return best


def _cut_search(rows: list[tuple[int, str, str, int | None, int | None]], ec: Counter, N: int, flat: bool,
                fit: bool) -> tuple[list[list[tuple[int, str]]], Counter]:
    """One search of source_cut: units — directories, or single rows with `flat` — packed largest first to the fewest
    lines, or with `fit` to the fullest fit, then the moves, exchanges, swaps and splits. Returns (its partitions' rows,
    its moves, exchanges, splits and `left`, the lines and entry points it leaves over the caps)."""
    L, E = sum(r[0] for r in rows), sum(ec.values())
    ceil_l = 115 * L // (N * 100)
    cap_e = 120 * E // (N * 100) if E else 0
    pinned = {r[1] for r in rows if r[0] * N * 100 > 115 * L or (E and ec[r[1]] * N * 100 > 120 * E)}
    free_n, free_e = N - len(pinned), E - sum(ec[nm] for nm in pinned)
    allow_free = max(cap_e, -(-free_e // free_n) if free_n > 0 and free_e > 0 else 0) if E else 10 ** 12
    lim_l, lim_e = L / N, E / N
    tree: dict[str, dict] = {}

    def node(d: str) -> dict:
        return tree.setdefault(d, {"dirs": set(), "rows": []})
    for r in rows:
        parts_ = r[2].split("/")
        for i in range(len(parts_) - 1):
            node("/".join(parts_[:i]))["dirs"].add("/".join(parts_[: i + 1]))
        node("/".join(parts_[:-1]))["rows"].append(r)

    def subtree(d: str) -> list:
        out = list(node(d)["rows"])
        for c in sorted(node(d)["dirs"]):
            out += subtree(c)
        return out
    # a unit: [name, rows, lines, entry points, pinned]
    mk = lambda nm, rs: [nm, rs, sum(r[0] for r in rs), sum(ec[r[1]] for r in rs), len(rs) == 1 and rs[0][1] in pinned]

    def build(d: str) -> list:
        st = subtree(d)
        # a subtree within both limits is one unit, unless it holds a pinned row beside others: that row stands alone
        if sum(r[0] for r in st) <= lim_l and sum(ec[r[1]] for r in st) <= lim_e and (len(st) == 1 or not any(r[1] in pinned for r in st)):
            return [mk(st[0][1] if len(st) == 1 else (d or "<root>"), st)]
        out = []
        for c in sorted(node(d)["dirs"]):
            out += build(c)
        direct = node(d)["rows"]
        if direct:
            if len(direct) > 1 and sum(r[0] for r in direct) <= lim_l and sum(ec[r[1]] for r in direct) <= lim_e \
                    and not any(r[1] in pinned for r in direct):
                out.append(mk((d or "<root>") + "/*", direct))
            else:
                out += [mk(r[1], [r]) for r in direct]
        return out
    units = ([mk(r[1], [r]) for r in rows] if flat else build("")) if rows else []
    parts: list[list] = [[] for _ in range(N)]
    pl, pe, pin_e, pin_n = [0] * N, [0] * N, [0] * N, [0] * N
    allow = lambda k: pin_e[k] if pin_n[k] else allow_free
    excess = lambda k: max(0, pl[k] - ceil_l) + max(0, pe[k] - allow(k))

    def put(u: list, q: int) -> None:
        parts[q].append(u)
        pl[q] += u[2]
        pe[q] += u[3]
        if u[4]:
            pin_n[q] += 1
            pin_e[q] += u[3]

    def take(u: list, k: int) -> None:
        parts[k].remove(u)
        pl[k] -= u[2]
        pe[k] -= u[3]
        if u[4]:
            pin_n[k] -= 1
            pin_e[k] -= u[3]
    for u in sorted(units, key=lambda u: (not u[4], -u[2], u[0])):
        order = sorted(range(N), key=lambda q: (bool(pin_n[q]) if u[4] else False, pl[q], pe[q], q))
        if u[4]:
            q = order[0]
        else:
            ok = [q for q in order if not u[3] or pe[q] + u[3] <= allow(q)]
            # fullest fit: the partition with the most lines the unit leaves within 1/N of the lines, else the ceiling
            fits = ([q for q in ok if pl[q] + u[2] <= lim_l] or [q for q in ok if pl[q] + u[2] <= ceil_l]) if fit else []
            q = max(fits, key=lambda q: (pl[q], -pe[q], -q)) if fits else (ok[0] if ok else order[0])
        put(u, q)
    stats: Counter = Counter()
    by_l = lambda: sorted(range(N), key=lambda q: (pl[q], pe[q], q))
    for _ in range(20000):
        if not any(excess(k) for k in range(N)):
            break
        acted = False
        for k in sorted((k for k in range(N) if excess(k)), key=lambda k: (-excess(k), k)):
            best = None
            for u in sorted((u for u in parts[k] if not u[4]), key=lambda u: (u[2], u[0])):
                for q in by_l():
                    if q == k:
                        continue
                    before = excess(k) + excess(q)
                    take(u, k); put(u, q)
                    gain = before - excess(k) - excess(q)
                    take(u, q); put(u, k)
                    if gain > 0:
                        if best is None or gain > best[0]:
                            best = (gain, u, q)
                        break
            if best:
                take(best[1], k); put(best[1], best[2])
                stats["moves"] += 1
                acted = True
                break
            for u in sorted((u for u in parts[k] if not u[4]), key=lambda u: (-u[2], u[0])):
                for q in by_l():
                    if q == k:
                        continue
                    before = excess(k) + excess(q)
                    hi, lo = ceil_l - pl[k] + u[2], pl[q] + u[2] - ceil_l
                    S, s = [], 0
                    for v in sorted((v for v in parts[q] if not v[4]), key=lambda v: (-v[2], v[0])):
                        if v[2] < u[2] and s + v[2] <= hi:
                            S.append(v)
                            s += v[2]
                        if s >= max(lo, 1):
                            break
                    if not S:
                        continue
                    take(u, k); put(u, q)
                    for v in S:
                        take(v, q); put(v, k)
                    if excess(k) + excess(q) < before:
                        stats["exchanges"] += 1
                        acted = True
                        break
                    for v in S:
                        take(v, k); put(v, q)
                    take(u, q); put(u, k)
                if acted:
                    break
            if acted:
                break
            # one unit of k swapped for one unit of another partition, the swap lowering the pair's excess — what an
            # entry-point overflow needs when every receiver is at its allowance
            for u in sorted((u for u in parts[k] if not u[4]), key=lambda u: (-u[3], -u[2], u[0])):
                for q in by_l():
                    if q == k:
                        continue
                    before = excess(k) + excess(q)
                    for v in sorted((v for v in parts[q] if not v[4]), key=lambda v: (v[3], v[2], v[0])):
                        take(u, k); put(u, q); take(v, q); put(v, k)
                        if excess(k) + excess(q) < before:
                            stats["exchanges"] += 1
                            acted = True
                            break
                        take(v, k); put(v, q); take(u, q); put(u, k)
                    if acted:
                        break
                if acted:
                    break
            if acted:
                break
            # split the unit holding what k is over: its largest by lines while k is over the ceiling, else the one
            # holding the most entry points
            over_lines = pl[k] > ceil_l
            multi = sorted((u for u in parts[k] if len(u[1]) > 1 and (over_lines or u[3])),
                           key=lambda u: ((-u[2], u[0]) if over_lines else (-u[3], -u[2], u[0])))
            if multi:
                u = multi[0]
                take(u, k)
                for r in u[1]:
                    put(mk(r[1], [r]), k)
                stats["splits"] += 1
                acted = True
                break
        if not acted and any(pe[k] > allow(k) for k in range(N)):
            # entry points still over with no step left: split the unit holding the most entry points anywhere, so a
            # partner partition's rows can take part in the swaps, then search again
            multi = sorted(((u, q) for q in range(N) for u in parts[q] if len(u[1]) > 1 and u[3]), key=lambda x: (-x[0][3], -x[0][2], x[0][0]))
            if multi:
                u, q = multi[0]
                take(u, q)
                for r in u[1]:
                    put(mk(r[1], [r]), q)
                stats["splits"] += 1
                acted = True
        if not acted:
            break
    out = [sorted(((r[0], r[1]) for u in us for r in u[1]), key=lambda x: (re.sub(r":\d+-\d+$", "", x[1]), int(m_.group(1)) if (m_ := re.search(r":(\d+)-\d+$", x[1])) else 0))
           for us in parts]
    stats["left"] = sum(excess(k) for k in range(N))
    return out, stats


def cut_checks_cost(cut: list[list[tuple[int, str]]], ec: Counter, N: int) -> int:
    """What a source cut leaves over its caps as partition_checks_n reads it: per partition the lines over the ceiling,
    unless one row alone holds it, and the entry points over the cap — 120/N%, or for a partition holding no row that must
    end alone the larger bound the rest of the entry points give — unless one row holds them all and passes the cap
    itself. 0 for a cut whose every failure --checks tags `(one file: …)`."""
    L = sum(n for p_ in cut for n, _ in p_) or 1
    E = sum(ec[nm] for p_ in cut for _, nm in p_)
    over_l = lambda x: x * N * 100 > 115 * L
    over_e = lambda e: bool(E) and e * N * 100 > 120 * E
    ceil_l, cap_n = 115 * L // (N * 100), 120 * E // (N * 100)
    pinned = {nm for p_ in cut for n, nm in p_ if over_l(n) or over_e(ec[nm])}
    free_n, free_e = N - len(pinned), E - sum(ec[nm] for nm in pinned)
    bound = -(-free_e // free_n) if free_n > 0 and free_e > 0 else 0
    cost = 0
    for p_ in cut:
        pl_, pe_ = sum(n for n, _ in p_), sum(ec[nm] for _, nm in p_)
        if over_l(pl_) and not (len(p_) == 1 and over_l(p_[0][0])):
            cost += pl_ - ceil_l
        pin_ = any(nm in pinned for _, nm in p_)
        over_k = lambda e: over_e(e) and (pin_ or e > bound)
        if over_k(pe_):
            big = max((ec[nm] for _, nm in p_), default=0)
            if not (big == pe_ and over_k(big)):
                cost += pe_ - (cap_n if pin_ else max(cap_n, bound))
    return cost


_CUT_MEMO: dict = {}
_CUT_RUNS: dict = {}  # each search's cut per scope, entry list and N: the 2.27.1 comparison reuses the fewest-lines ones


def _cut_memo(key: tuple, rows: list, ec: Counter, N: int, second: bool = False) -> tuple[list[list[tuple[int, str]]], Counter]:
    """source_cut, computed once per scope, entry list, N and version in a process: --checks, --roster and the recheck
    items each read the plan's partitions, and a scope whose N rises would cut again for every one of them."""
    k_ = (key, N, second)
    if k_ not in _CUT_MEMO:
        _CUT_MEMO[k_] = source_cut(rows, ec, N, second=second, runs=_CUT_RUNS.setdefault((key, N), {}))
    out, st = _CUT_MEMO[k_]
    return [list(p) for p in out], Counter(st)


LONG_FROM = (2, 30, 15)  # the full-scan-loop version whose D1 command keeps a file with lines over LINE_LIMIT bytes, up to LONG_CAP
LONG_CAP = 10000  # the longest line D1's command keeps: a longer one leaves the file in scope-excluded.txt
LONG_PIECE = 1900  # the bytes of one piece a long line is read in, under a file reader's LINE_LIMIT


def long_rows(cache: Path) -> dict[str, list[tuple[int, int]]]:
    """`long-lines.txt` as D1's command writes it, one `<path><TAB><line><TAB><bytes>` row per line over LINE_LIMIT bytes:
    path -> [(line, bytes)] in row order; any other line is no row."""
    out: dict[str, list[tuple[int, int]]] = {}
    for l in read(cache / "long-lines.txt").splitlines():
        f = l.split("\t")
        if len(f) == 3 and f[1].strip().isdigit() and f[2].strip().isdigit():
            out.setdefault(npath(f[0]), []).append((int(f[1]), int(f[2])))
    return out


def long_note(path: str, n: int, b: int) -> str:
    """The header line a manifest carries for one listed long line: the command that prints it whole, in pieces."""
    q = "'" + path.replace("'", "'\\''") + "'"
    return f"# long line: {path}:{n} is {b} bytes — read it whole, in pieces: LC_ALL=C sed -n '{n}p' {q} | fold -b -w {LONG_PIECE}"


def long_notes(pp: dict, rows_p: list[tuple[int, str]]) -> list[str]:
    """The long-line header lines of a manifest holding these rows — a file's listed lines, a range's those inside it."""
    lg, out = pp.get("long") or {}, []
    for _, nm in rows_p:
        m = re.fullmatch(r"(.+):(\d+)-(\d+)", nm)
        p_, a_, b_ = (m.group(1), int(m.group(2)), int(m.group(3))) if m and m.group(1) in pp.get("ranges", {}) else (nm, 1, None)
        out += [long_note(p_, n_, w_) for n_, w_ in lg.get(p_, []) if n_ >= a_ and (b_ is None or n_ <= b_)]
    return out


def long_measure(root: Path, scope: list[tuple[int, str]]) -> tuple[dict[str, list[tuple[int, int]]], set[str]]:
    """Every scope file's lines over LINE_LIMIT bytes, measured as D1's command measures them (bytes, newline aside) —
    path -> [(line, bytes)], a file with none absent — and the paths not judged: unreadable, or whose newline count is no
    longer the scope manifest's (changed since D1)."""
    out, skipped = {}, set()
    for n, p in {p: (n, p) for n, p in scope}.values():
        try:
            data = (root / p).read_bytes()
        except OSError:
            skipped.add(p)
            continue
        if data.count(b"\n") != n:
            skipped.add(p)
            continue
        segs = data.split(b"\n")
        if segs and segs[-1] == b"":
            segs.pop()
        lg = [(i + 1, len(x)) for i, x in enumerate(segs) if len(x) > LINE_LIMIT]
        if lg:
            out[p] = lg
    return out, skipped


def source_manifest(pp: dict, k: int) -> str:
    """Source partition p<k>'s manifest as `--partitions p<k>` prints it, for a plan the command cuts (cut_owned) — from
    LONG_FROM on with a `# long line:` header line for each line over LINE_LIMIT bytes its rows hold."""
    rows_p = pp["src_cut"][k - 1]
    return (f"# partition: p{k} (source)\n# files: {len(rows_p)}\n# lines: {sum(n for n, _ in rows_p)}\n"
            + "".join(f"{l}\n" for l in long_notes(pp, rows_p))
            + "".join(f"{n}\t{nm}\n" for n, nm in rows_p))


def n_floor_rows(lines: list[int], cap: int) -> int:
    """The fewest partitions holding rows of these line counts with none over `cap` lines can need by count alone: for
    each j, the rows over cap / (j + 1) lines — no j + 1 of them fit one partition — divided by j, rounded up; the
    largest over every j (0 for no rows)."""
    desc = sorted(lines, reverse=True)
    best, i, j = 0, 0, 1
    # no j's bound passes ceil(all rows / j), so the search stops once that is no more than the best found
    while desc and -(-len(desc) // j) > best:
        while i < len(desc) and desc[i] * (j + 1) > cap:
            i += 1
        best = max(best, -(-i // j))
        j += 1
    return best


def partition_plan_v2(scope: list[tuple[int, str]], plan: str, root: Path | None = None) -> dict:
    """The cut's fixed part at row v2: N source partitions over the source-kind rows (at least three, else one per
    PART_CAP lines — for a plan the command cuts, raised while its cut would leave a partition over NO_MOVE_LINES), the ranges of every source file over the cap, then the lock-file, test, docs and browser partitions,
    packed by pack() and numbered in that order after p<N>; the browser partitions only when its lens is chosen, its
    rule finds files (their rows are source rows, also in the source partitions) and they pack into fewer partitions
    than the N source ones — at N or more the lens reads the source partitions instead, as many workers or fewer, every
    family file among them. The family is read from the scope rows alone; `root` is read only for its cache's
    `long-lines.txt`, from LONG_FROM on, whose lines each manifest names in its header."""
    uniq = list({p: (n, p) for n, p in reversed(scope)}.values())[::-1]
    fit_ = cut_fit(plan)
    kind = {p: scope_kind(p, fit_) for _, p in uniq}
    src = [(n, p) for n, p in uniq if kind[p] == "source"]
    L = sum(n for n, _ in src)
    N = max(3, -(-L // PART_CAP))
    # from 2.27.0 on the command cuts p1 to p<N> (source_cut) — and N rises past the line floor, one at a time, while its
    # cut would leave a partition over NO_MOVE_LINES: whole rows over half the ceiling can outnumber the partitions, and a
    # partition that size is one workers stop in
    src_cut, src_stats, src_ec, n_raised_from = None, Counter(), Counter(), None
    if cut_owned(plan):
        rows_s = [(b - a + 1, f"{p}:{a}-{b}", p, a, b) for n, p in src if n > PART_CAP for a, b in line_ranges(n)] \
            + [(n, p, p, None, None) for n, p in src if n <= PART_CAP]
        src_ec = entry_rows(plan, rows_s)
        n0 = N
        # j + 1 rows each over NO_MOVE_LINES / (j + 1) never share a partition under it, so no N below
        # ceil(their count / j) can pass, for any j: the search starts at the largest such bound, and the N it ends at is
        # the one counting up from the floor would reach
        N = max(N, min(len(rows_s), n_floor_rows([r[0] for r in rows_s], NO_MOVE_LINES)))
        key_ = (tuple(rows_s), tuple(sorted(src_ec.items())))
        src_cut, src_stats = _cut_memo(key_, rows_s, src_ec, N)
        while src_cut and max(sum(n for n, _ in r) for r in src_cut) > NO_MOVE_LINES and N < len(rows_s):
            N += 1
            src_cut, src_stats = _cut_memo(key_, rows_s, src_ec, N)
        n_raised_from = n0 if N != n0 else None
        # from 2.27.1 on the fullest-fit searches run at the N the fewest-lines cut ends at, never moving it — a fit cut
        # just under NO_MOVE_LINES would stop the rise a partition early, over the ceiling where the next N passes — and
        # their cut is kept only when it leaves no partition over NO_MOVE_LINES that the fewest-lines cut kept under
        if fit_ and src_stats["left"]:
            cut_f, stats_f = _cut_memo(key_, rows_s, src_ec, N, True)
            top_ = lambda c_: max(sum(n for n, _ in r) for r in c_)
            if top_(cut_f) <= max(NO_MOVE_LINES, top_(src_cut)):
                src_cut, src_stats = cut_f, stats_f
    lenses, lsrc = lens_set(plan)
    fam = {"browser": []}
    bad, ep_added = [], 0
    if "browser" in lenses:
        fam["browser"], bad, ep_added = browser_family(plan, uniq, kind)
    fam_n = {"browser": (len(fam["browser"]), sum(n for n, _ in fam["browser"]))}
    mech, lines_k, wide = [], {}, {}
    for k_ in ("lockfile", "test", "docs", "browser"):
        rows_k = [(n, p) for n, p in uniq if kind[p] == k_] if k_ in ("lockfile", "test", "docs") else fam[k_]
        packed = pack(rows_k)
        if k_ == "browser" and len(packed) >= N:
            wide[k_] = len(packed)  # as many partitions as the source cut or more: the lens reads the source ones
            packed, rows_k = [], []
        lines_k[k_] = sum(n for n, _ in rows_k)
        mech += [(k_, pr) for pr in packed]
    cnt = {k_: sum(1 for kk, _ in mech if kk == k_) for k_ in KIND_NOTE}
    row = (f"{N} source + {cnt['lockfile']} lockfile + {cnt['test']} test + {cnt['docs']} docs + {cnt['browser']} browser — "
           f"{L} source lines, {lines_k['lockfile']} lockfile, {lines_k['test']} test, {lines_k['docs']} docs, "
           f"{lines_k['browser']} browser / cap {PART_CAP}")
    families = [f for f in ("browser",) if f in lenses]
    wv_ = wrapper_version(plan)
    long_ = long_rows(root / ".llm-sast-scanner-cache") if root is not None and wv_ and wv_ >= LONG_FROM else {}
    return {"v": 2, "long": long_, "long_on": bool(wv_ and wv_ >= LONG_FROM), "fit": fit_, "N": N, "K": cnt["lockfile"], "L": L, "ranges": {p: line_ranges(n) for n, p in src if n > PART_CAP},
            "src_cut": src_cut, "src_stats": src_stats, "src_ec": src_ec, "n_raised_from": n_raised_from,
            "lock": [pr for kk, pr in mech if kk == "lockfile"], "mech": mech, "kind": kind, "row": row, "families": families,
            "lens_src": lsrc, "bad_manifests": bad, "browser_entry_files": ep_added, "counts": cnt, "family": fam_n, "wide": wide}


COPY_FLOOR = 100  # a file with fewer eight-word phrases of composed prose than this is too short to tell a copy from a re-verification
COPY_FIELD = re.compile(r"^\**(?:CWE|Files?|Entry points?|References?|Worker record|Evidence|coverage|passes|convergence|unread ranges|new entry points|procedure)\**\s*:", re.I)
COPY_PRESCRIBED = re.compile(r"SAFE in p\d+ — no .*? in this partition|no in-repository production caller|ledger empty", re.I)


def composed_words(text: str) -> list[str]:
    """A worker file's composed prose, as its words: what a re-verifying worker writes afresh even at an unchanged commit,
    where the code it quotes, the paths it cites and the forms the template prescribes are the same. Left out: code fences,
    lines indented two spaces or a tab that are not list items (quoted code), the first line, headings, comments,
    label-only lines, the lines that open with `CWE:`, `File:`, `Entry point:`, `Reference:`, `Worker record:`,
    `Evidence:`, `coverage:`, `passes:`, `convergence:`, `unread ranges:`, `new entry points:` or `procedure:`, and the
    template's prescribed phrases."""
    out, fence = [], False
    for i, l in enumerate(text.splitlines()):
        s_ = l.strip()
        if s_.startswith("```") or s_.startswith("~~~"):
            fence = not fence
            continue
        if fence or not s_:
            continue
        if (l[:2] == "  " or l[:1] == "\t") and not re.match(r"^(?:[-*+]|\d+[.)])\s", s_):
            continue
        t = re.sub(r"^(?:[-*+>]\s+|\d+[.)]\s+)+", "", s_).replace("**", "").replace("__", "")
        if i == 0 or t.startswith("#") or t.startswith("<!--") or re.match(r"^[^:]{1,40}:\s*$", t) or COPY_FIELD.match(t):
            continue
        out.append(COPY_PRESCRIBED.sub(" ", t))
    return re.findall(r"\w+", " ".join(out).lower())


# item 37's entry-point reading: the words that name nothing in particular — every entry point is an operation, a handler,
# a route or an HTTP endpoint — and a cell holding only such words names its record's entry point only by its words
EP_GENERIC = set("""entry point points worker graphql gql query queries mutation mutations subscription resolver resolvers field
fields type types handler handlers http https route routes request requests input inputs src modules module common services
service utils util helpers helper data sources source datasource datasources index the and for with from into via used uses
none this that when calls call called method methods function functions class file files line lines through path api rest get
post put delete patch public private yaml yml json apollo server express endpoint endpoints operation operations root level
top any all its their other same new not""".split())


def ep_norm(s_: str) -> str:
    return re.sub(r"\s+", " ", re.sub(r"[`*]", "", s_.lower())).strip()


def ep_words(s_: str) -> set:
    """The words of an entry point that name it: four letters or more, none of EP_GENERIC, a plural's `s` dropped."""
    out = set()
    for w in re.findall(r"[A-Za-z_][A-Za-z0-9_]*", re.sub(r"[`*]", "", s_)):
        w = w.lower()
        if len(w) >= 4 and w not in EP_GENERIC:
            out.add(w[:-1] if len(w) > 4 and w.endswith("s") else w)
    return out


EP_META = {"vuln", "see", "record", "records", "impact", "flow", "flows", "reference", "description", "judge", "remediation",
           "evidence", "adversarial", "severity", "status", "finding", "findings", "cwe", "confirmed", "likely", "standing",
           "downgraded", "disputed", "unknown", "unavailable", "entry", "point", "points", "worker", "sink", "sinks"}  # the report's own words


EP_FLAT, EP_HEAD = True, True  # the two readings below; a test may turn one off to see what each one changes


def ep_meets(cell: str, ep: str, flow: str, id_lines: str, sink: tuple | None, dl: str) -> bool:
    """A table row's entry point cell names its worker record's entry point. The writer names it as the scan-plan's
    `## Entry points` list does, the record in its own words, so the cell is met by what the worker wrote about the entry
    point — the record's `Entry point:` line first, then its `Flow:` line and the lines of its file that name its id (a
    record whose entry point is `the operations listed below`) — never by the rest of its block, whose id, labels and sink
    name every row's record. Paths are read by their file name, so a directory (`src`, `services`) names nothing. The
    cell meets the entry point when either holds the other whole; when a naming word of the cell — four letters or more,
    none of EP_GENERIC or the report's words — is in the `Entry point:` line, or its `file:line` is; when such a word or
    `file:line` that is not the sink's own is in the `Flow:` line or the id's lines (where the sink always stands); when a
    naming word of the `Entry point:` line is in the cell; or when the two share a name of twelve letters or more. A cell
    of generic words meets it only when the `Entry point:` line holds at least half of them; a cell with no word, never. An
    entry point that names several (`;`, `every`, two `file:line`s) is met by any cell that names something of its own."""
    idx = lambda s_: re.sub(r"(?:\b[a-z][a-z-]*/p\d+/)?" + VULN_ID, " ", s_)  # an id, with its `<lens>/p<n>/`
    base = lambda s_: re.sub(r"(?:[\w.~" + dl + r"-]+/)+([\w" + dl + r"-][\w." + dl + r"-]*\.[A-Za-z]{1,5})\b", r"\1", re.sub(r"[`*]", "", s_))  # a file path by its name
    c_, e_ = ep_norm(idx(cell)), ep_norm(ep)
    if c_ and c_ == e_:
        return True  # the record's entry point copied as it stands — a route `/` has no word to name it by
    if not re.search(r"[a-z0-9]{3}", c_):
        return False
    if e_ and (c_ in e_ or e_ in c_):
        return True
    # a record whose entry point is a named route or handler followed by a plain-words qualifier (`Orders /:id — upload
    # dialog`, `lint_job (dependency install)`) is met by a cell that holds that name whole — the form the plan's
    # list gives it; a qualifier that names something of its own (a `file:line`, an identifier) still has to be met
    hq_ = re.match(r"^(.*?)\s+(?:—|\()\s*(.*)$", re.sub(r"[`*]", "", ep).strip()) if EP_HEAD else None
    if hq_ and not re.search(r"\w\.\w|_|[a-z][A-Z]|:\d|\d", hq_.group(2)):
        hd_ = ep_norm(hq_.group(1))
        if len(re.findall(r"[a-z0-9]", hd_)) >= 3 and re.search(r"(?:^|\s)" + re.escape(hd_) + r"(?:\s|$)", c_):
            return True
    cb_, eb_, rest_ = base(idx(cell)), base(ep), base(idx(flow + "\n" + id_lines))
    s_file, s_line = ((Path(sink[0]).name.lower(), str(sink[1])) if sink else ("", ""))
    for f_, l_ in re.findall(r"([A-Za-z0-9_." + dl + r"-]+\.[A-Za-z]{1,5}):(\d+)", cb_):  # dl: dollar_cls of the run's plan
        pat_ = r"(?:^|[\s`(])" + re.escape(f_) + r":" + l_ + r"(?!\d)"
        if re.search(pat_, eb_) or ((f_.lower(), l_) != (s_file, s_line) and re.search(pat_, rest_)):
            return True
    naming = ep_words(cb_) - EP_META
    # a record naming several entry points gives the cell nothing single to copy (item (4) reads it so): its cell need only
    # name something — a word or a `file:line` of its own, never the report's words alone
    several = ";" in eb_ or re.search(r"\b(?:every|all|each|any)\b", eb_, re.I) or len(re.findall(r"[\w-]+\.[A-Za-z]{1,5}:\d+", eb_)) >= 2
    if several and (naming or re.search(r"[\w-]+\.[A-Za-z]{1,5}:\d+", cb_)):
        return True
    if not naming:
        words_ = [w for w in re.findall(r"[a-z0-9_]+", c_) if len(w) >= 3 and w not in EP_META]
        ew_ = set(re.findall(r"[a-z0-9_]+", e_))
        return bool(words_) and 2 * sum(1 for w in words_ if w in ew_) >= len(words_)
    # the sides below are flattened to letters and digits, so a word is too: `lint_job` is read as `lintjob`,
    # never kept whole with its underscores against a side that has none; a word too short once flattened is dropped
    flat_w = (lambda ws: {f_ for f_ in (re.sub(r"[^a-z0-9]", "", w_) for w_ in ws) if len(f_) >= 4}) if EP_FLAT else (lambda ws: set(ws))
    flat_e = re.sub(r"[^a-z0-9]", "", eb_.lower())
    if any(t in flat_e for t in flat_w(naming)):
        return True
    sink_w = ep_words(Path(sink[0]).name) if sink else set()
    flat_r = re.sub(r"[^a-z0-9]", "", rest_.lower())
    if any(t in flat_r for t in flat_w(naming - sink_w)):
        return True
    flat_c = re.sub(r"[^a-z0-9]", "", cb_.lower())
    if any(t in flat_c for t in flat_w(ep_words(eb_) - EP_META)):
        return True
    import difflib
    a_ = "".join(w for w in re.findall(r"[a-z0-9]+", cb_.lower()) if w not in EP_GENERIC)
    b_ = "".join(w for w in re.findall(r"[a-z0-9]+", eb_.lower()) if w not in EP_GENERIC)
    return bool(a_ and b_) and difflib.SequenceMatcher(None, a_, b_, autojunk=False).find_longest_match(0, len(a_), 0, len(b_)).size >= 12


def entry_same(a: str, b: str) -> bool:
    """Two runs' names for one entry point — stricter than `ep_meets`, which reads a cell against its own record: across
    runs a shared file name (`main.py`) or a shared plain word (`build`, `review`) says nothing. One entry point when the
    two are equal; when one is held whole in the other at identifier boundaries, or one's name before a plain-words
    qualifier (` — upload dialog`, ` (dependency install)`) is; else, when both name code identifiers (dotted,
    underscored or camel-case, file names aside), when they share one; else, when both name a `METHOD /path` route, when
    one pair is equal; else, for plain-word labels, when the shorter's content words — two or more — are all in the other."""
    na, nb = ep_norm(a).rstrip("."), ep_norm(b).rstrip(".")
    if not na or not nb:
        return False
    if na == nb:
        return True
    held = lambda s_, l_: len(re.findall(r"[a-z0-9]", s_)) >= 3 and re.search(r"(?<![\w.])" + re.escape(s_) + r"(?!\w)", l_) is not None
    sh_, lo_ = sorted((na, nb), key=len)
    if held(sh_, lo_):
        return True
    for x_, y_ in ((a, nb), (b, na)):
        hq_ = re.match(r"^(.*?)\s+(?:—|\()\s*(.*)$", re.sub(r"[`*]", "", x_).strip())
        if hq_ and not re.search(r"\w\.\w|_|[a-z][A-Z]|:\d|\d", hq_.group(2)) and held(ep_norm(hq_.group(1)), y_):
            return True
    # a file is a path (a `/` in it), a `name:line`, or a name with a source or config extension — never `Query.searchX`
    nofile = lambda s_: re.sub(r"\S*/\S*|\S+:\d+(?:-\d+)?|\b[\w.-]+\.(?:py|pyi|ts|tsx|js|jsx|mjs|cjs|go|rb|java|kt|kts|cs|php|rs|c|cc|cpp|h|hpp|m|mm|swift|scala|dart|ex|exs|erl|lua|pl|sh|bash|ps1|yml|yaml|json|toml|ini|cfg|conf|tf|hcl|md|html|xml|sql|gradle|vue|svelte|proto|graphql|gql)\b", " ", re.sub(r"[`*]", "", s_))
    def idents(s_):
        out_ = set()
        for t_ in re.findall(r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*", nofile(s_)):
            if len(t_) >= 6 and ("_" in t_ or "." in t_ or re.search(r"[a-z][A-Z]", t_)):
                out_.add(re.sub(r"^(?:query|mutation|subscription)\.", "", t_.lower()))
        return out_
    ia_, ib_ = idents(a), idents(b)
    if ia_ and ib_:
        return bool(ia_ & ib_)
    route = lambda s_: {(m_.group(1).lower(), m_.group(2).rstrip(".,;").lower()) for m_ in re.finditer(r"\b(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|WebSocket)\s+(/\S*)", s_, re.I)}
    ra_, rb_ = route(a), route(b)
    if ra_ and rb_:
        return bool(ra_ & rb_)
    words = lambda s_: {w_ for w_ in re.findall(r"[a-z]+", re.sub(r"[A-Za-z0-9_]*_[A-Za-z0-9_]*", " ", nofile(s_)).lower()) if len(w_) >= 4 and w_ not in EP_GENERIC and w_ not in EP_META}
    wa_, wb_ = words(a), words(b)
    sw_, lw_ = sorted((wa_, wb_), key=len)
    return len(sw_) >= 2 and sw_ <= lw_


def step2a_lines(target: Path) -> tuple[int, list[str]]:
    """The ledger sink caller enumeration's entry points, classified as the appendix writes them. For each ledger row of
    the pre-write copy the plan's `started:` row names (class and sink), every `body` or `merged` table row at that class
    and sink is `previously reported` when its entry point cell and an entry point a record of the newest earlier report
    at that class and sink names are one entry point by `entry_same` — a run that writes `ci.yml:12 lint_job` where
    the earlier run wrote `lint_job` names one entry point; a shared file name or plain word does not — else
    `newly traced`; an earlier record's entry point no row meets is `prior report only`. Text is never compared as it
    stands: two runs name one entry point in different forms (a plan list's `file:line`, a job's bare name)."""
    cache = target / ".llm-sast-scanner-cache"
    plan = read(cache / "scan-plan.md")
    st_ = corrected_str(plan, "started:") or ""
    mem = read(cache / f"project-memory.md.pre-write-{st_}") if st_ else ""
    if not plan or not mem:
        return 2, ["step 2a: error — no scan plan or no pre-write copy of the memory; nothing classified"]
    led = []
    for l_ in mem.splitlines():
        c_ = [x.strip() for x in l_.split(" | ")]
        if len(c_) >= 5 and re.fullmatch(r"[a-z_]+", c_[0]) and re.search(r":\d+", c_[1]):
            k_ = key_of(c_[0], c_[1])
            if k_ not in [x[0] for x in led]:
                led.append((k_, c_[0], canon(rel(c_[1]))))
    if not led:
        return 0, ["ledger empty"]
    names = [n for n, _ in re.findall(r"(" + REPORT_TOKEN + r")\s+(\d+)", row(plan, "earlier-reports:") or "")]
    prev = read(target / max(names, key=report_key)) if names else ""
    earlier: dict[str, list[str]] = {}
    for b_ in re.split(r"\n(?=(?:#+ )?\[(?i:CRITICAL|HIGH|MEDIUM|LOW|INFO[A-Z]*)\] VULN-)", prev.split("\n## Appendix", 1)[0]):
        if not RECORD_RX.match(b_):
            continue
        h_ = re.search(r"—\s*([a-z_]+)", b_.splitlines()[0]); f_ = file_of(b_)
        e_ = re.search(r"^\**Entry point:\**\s*(.+)$", b_, re.M)
        if h_ and f_ and e_:
            earlier.setdefault(key_of(h_.group(1), f_), []).append(e_.group(1).strip())
    rows: dict[str, list[tuple[str, str]]] = {}
    for l_ in read(cache / "disposition-table.md").splitlines():
        if not l_.startswith("| ") or "---" in l_[:6]:
            continue
        c_ = [strip_cell(x) for x in table_cells(l_)]
        if len(c_) >= 7 and c_[4] in ("body", "merged") and re.search(r":\d+", c_[2]):
            rows.setdefault(key_of(c_[3], c_[2]), []).append((c_[0], c_[1]))
    out, new_n = [], 0
    for k_, cls_, snk_ in led:
        sk_ = (snk_.rsplit(":", 1)[0], int(snk_.rsplit(":", 1)[1])) if re.search(r":\d+$", snk_) else None
        ev_ = earlier.get(k_, [])
        met_ = set()
        lines_ = []
        seen_ = set()
        for rid_, ep_ in rows.get(k_, []):
            if ep_ in seen_:
                continue
            seen_.add(ep_)
            hit_ = [i for i, e in enumerate(ev_) if entry_same(ep_, e)]
            met_.update(hit_)
            lines_.append(f"  {'previously reported' if hit_ else 'newly traced'} — {ep_} — {rid_}")
            new_n += 0 if hit_ else 1
        for i, e in enumerate(ev_):
            if i not in met_:
                lines_.append(f"  prior report only — {e}")
        out.append(f"step 2a: {cls_} | {snk_} — previously reported {sum(1 for x in lines_ if x.startswith('  previously'))} | "
                   f"newly traced {sum(1 for x in lines_ if x.startswith('  newly'))} | prior report only {sum(1 for x in lines_ if x.startswith('  prior'))}")
        out += lines_
    out.append(f"new entry points: {new_n}")
    return 0, out


# the references each base lens owns: its classes' files first, the ones a stack gate may drop (the convergence-loop
# skill's REFERENCE LOADING list, and the chain-specific smart-contract references beside it) second; every reference
# file is in exactly one row. STEP 2a's ledger slice reads a base lens's classes from its row (SLICE_FROM on).
LENS_REFERENCES = {
    "injection": ("sql_injection xss ssti rce environment_variable_injection csv_injection log_injection",
                  "client_side_prototype_pollution ssi_injection esi_injection nosql_injection graphql_injection xxe "
                  "expression_language_injection ldap_injection xpath_injection prompt_injection insecure_output_handling dom_clobbering"),
    "access-auth": ("idor privilege_escalation authentication_jwt oauth_oidc_misconfiguration default_credentials hardcoded_secrets "
                    "brute_force business_logic http_method_tamper verification_code_abuse session_fixation session_puzzling "
                    "reverse_proxy_access_bypass email_parser_differential mass_assignment api_security webhook_integration_security",
                    "baas_security excessive_agency rag_vector_security mcp_security grpc_security"),
    "crypto-data": ("weak_crypto_hash information_disclosure insecure_cookie trust_boundary xff_spoofing shared_client_cache_leak "
                    "cleartext_transmission certificate_validation privacy_data_protection",
                    "system_prompt_leakage"),
    "server-side": ("ssrf path_traversal_lfi_rfi insecure_deserialization arbitrary_file_upload race_conditions insecure_temp_file file_permissions",
                    "client_side_path_traversal server_side_prototype_pollution jndi_injection batch_etl_pipeline_security"),
    "protocol-infra": ("csrf open_redirect smuggling_desync http_response_splitting host_header_poisoning correlation_header_injection "
                       "cors_misconfiguration xssi_jsonp web_cache_deception denial_of_service regex_injection_redos cve_patterns",
                       "reverse_tabnabbing websocket_security postmessage_security clickjacking graphql_dos content_security_policy xs_leaks"),
    "hardening-platform": ("output_encoding input_validation hardcoded_code_backdoor dependency_confusion supply_chain_security",
                           "format_string_injection aspnet_security_misconfig ml_supply_chain_poisoning ai_editor_config_poisoning php_security "
                           "typo3_security android_security ios_security electron_desktop_security memory_safety_c_cpp smart_contract_security "
                           "solana_smart_contract_security move_aptos_security substrate_pallet_security tron_smart_contract_security "
                           "iac_security subdomain_takeover kubernetes_cloud_security cicd_container_security nginx_security"),
}
SLICE_FROM = (2, 30, 30)  # the full-scan-loop version whose ledger slice takes a base lens's classes from LENS_REFERENCES
# and an added lens's from its `lens-references.json` row: a STEP 1 that wrote no file, or one in another form, left every
# lens loading nothing, and the slice gave each ledger sink to the least-loaded lens whatever its class


def ledger_slice(target: Path) -> tuple[int, list[str], dict, dict]:
    """STEP 2a's ownership: every ledger sink a partition manifest lists goes to ONE lens of that partition. In a fixed order
    (sink file, line, class) each goes to the lens, among the run's lenses that load `<class>.md`, that holds the fewest
    of that partition's sinks so far, ties in `lens-references.json` order; a class no lens of the run loads goes to the
    least-loaded lens of all. A lens loads the files its `lens-references.json` row names; from SLICE_FROM a base lens
    loads its LENS_REFERENCES row instead, whatever the file says. The same files give the same slices. Returns (rc, error
    lines, {(lens, p<n>): [(class, sink)]}, {key: [entry points the newest earlier report's records at that class and sink
    name]}); the ledger is the pre-write copy the plan's `started:` row names, else `project-memory.md` itself."""
    import json
    cache = target / ".llm-sast-scanner-cache"
    plan = read(cache / "scan-plan.md")
    if not plan:
        return 2, ["ledger slice: error — no scan plan"], {}, {}
    st_ = corrected_str(plan, "started:") or ""
    mem = (read(cache / f"project-memory.md.pre-write-{st_}") if st_ else "") or read(cache / "project-memory.md")
    led, seen_k = [], set()
    for l_ in mem.split("\n## Confirmed false-positive", 1)[0].splitlines():
        c_ = [x.strip() for x in l_.split(" | ")]
        if len(c_) >= 5 and re.fullmatch(r"[a-z_]+", c_[0]) and re.search(r":\d+", c_[1]):
            k_ = key_of(c_[0], c_[1])
            if k_ not in seen_k:
                seen_k.add(k_)
                led.append((k_, c_[0], canon(rel(c_[1]))))
    if not led:
        return 0, ["ledger empty"], {}, {}
    try:
        refs = json.loads(read(cache / "lens-references.json") or "{}")
    except ValueError:
        refs = {}
    lens_row = lambda name: [m.group(0) for x in (row(plan, name) or "").split(",") for m in [re.match(r"[a-z][a-z-]*", x.strip())] if m and m.group(0) != "none"]
    plan_l = list(dict.fromkeys((lens_row("base lenses:") or BASE_LENSES) + lens_row("added lenses:")))
    if (wrapper_version(plan) or (0, 0, 0)) >= SLICE_FROM:
        # a base lens loads its LENS_REFERENCES row, whatever the file says; an added lens its file row when that is a
        # list of names, else nothing — a missing file, one in another form, or a row with another lens's classes no
        # longer sends a ledger sink to a lens that does not load its class
        rows_ = {k: v for k, v in refs.items() if isinstance(v, list)} if isinstance(refs, dict) else {}
        lenses = [x for x in rows_ if x in plan_l] + [x for x in plan_l if x not in rows_]
        if not lenses:
            return 2, ["ledger slice: error — no lens list in the scan plan"], {}, {}
        loads = {x: set(" ".join(LENS_REFERENCES[x]).split()) if x in LENS_REFERENCES
                 else {Path(r).stem for r in rows_.get(x, []) if isinstance(r, str)} for x in lenses}
    else:
        lenses = [x for x in refs if x in plan_l] + [x for x in plan_l if x not in refs]
        if not lenses:
            return 2, ["ledger slice: error — no lens list in the scan plan"], {}, {}
        loads = {x: {Path(r).stem for r in (refs.get(x) or [])} for x in lenses}
    # a file's partitions in partition order, each with the line range it holds there: a file over the cap is listed by
    # `<file>:<a>-<b>` ranges, so a sink maps to the partition whose range holds its line
    part_of: dict = {}
    for m_ in sorted(cache.glob("partition-p*-manifest.txt"), key=lambda q: int(re.search(r"p(\d+)", q.name).group(1))):
        p_ = re.search(r"(p\d+)", m_.name).group(1)
        for l_ in read(m_).splitlines():
            if l_.startswith("#") or "\t" not in l_:
                continue
            f_ = l_.split("\t", 1)[1].strip()
            r_ = re.fullmatch(r"(.+):(\d+)-(\d+)", f_)
            part_of.setdefault(r_.group(1) if r_ else f_, []).append((int(r_.group(2)), int(r_.group(3))) + (p_,) if r_ else (1, 0, p_))
    home = lambda f_, n_: next((p_ for a_, b_, p_ in part_of.get(f_, []) if not b_ or not n_ or a_ <= n_ <= b_), None)
    # owners are the lens x partition pairs the plan dispatches: a lens narrowed to partitions of its own (browser) and a
    # lens absent from a lock-file, test or docs partition own nothing there
    pairs_, _ = expected_pairs(plan, cache)
    sl_n = lambda s_: (s_.rsplit(":", 1)[0], int(s_.rsplit(":", 1)[1]) if re.search(r":\d+$", s_) else 0)
    held: dict = {}
    count: Counter = Counter()
    for k_, cls_, snk_ in sorted(led, key=lambda r_: (sl_n(r_[2]), r_[1])):
        p_ = home(*sl_n(snk_))
        if not p_:
            continue
        here_ = [x for x in lenses if pairs_ is None or f"{x}/{p_}" in pairs_] or lenses
        own_ = [x for x in here_ if cls_ in loads[x]] or here_
        pick = min(own_, key=lambda x: (count[(x, p_)], lenses.index(x)))
        count[(pick, p_)] += 1
        held.setdefault((pick, p_), []).append((cls_, snk_))
    names = [n for n, _ in re.findall(r"(" + REPORT_TOKEN + r")\s+(\d+)", row(plan, "earlier-reports:") or "")]
    prev = read(target / max(names, key=report_key)) if names else ""
    earlier: dict = {}
    for b_ in re.split(r"\n(?=(?:#+ )?\[(?i:CRITICAL|HIGH|MEDIUM|LOW|INFO[A-Z]*)\] VULN-)", prev.split("\n## Appendix", 1)[0]):
        if not RECORD_RX.match(b_):
            continue
        h_ = re.search(r"—\s*([a-z_]+)", b_.splitlines()[0]); f_ = file_of(b_)
        e_ = re.search(r"^\**Entry point:\**\s*(.+)$", b_, re.M)
        if h_ and f_ and e_:
            ep_ = e_.group(1).strip()
            lst_ = earlier.setdefault(key_of(h_.group(1), f_), [])
            if ep_ not in lst_:
                lst_.append(ep_)
    return 0, [], held, earlier


def ledger_slice_lines(target: Path, spec: list[str]) -> tuple[int, list[str]]:
    """`--ledger-slice <lens> p<n>` (or `<lens>/p<n>`): the ledger sinks that worker owns, one `sink:` line each with the
    entry points the newest earlier report already names there; `--ledger-slice all`: every worker's count."""
    rc_, err_, held, earlier = ledger_slice(target)
    if rc_ or err_:
        return rc_, err_
    tot_ = sum(len(v) for v in held.values())
    if spec == ["all"]:
        out = [f"ledger slice: {tot_} ledger sinks in partitions, {len(held)} workers own any, max "
               f"{max((len(v) for v in held.values()), default=0)}"]
        for (x_, p_), v_ in sorted(held.items(), key=lambda kv: (int(kv[0][1][1:]), kv[0][0])):
            out.append(f"  {x_}/{p_}: {len(v_)}")
        return 0, out
    m_ = re.fullmatch(r"([a-z][a-z-]*)(?:/|\s+)(p\d+)", " ".join(spec).strip())
    if not m_:
        return 2, ["ledger slice: error — give `<lens> p<n>`, `<lens>/p<n>` or `all`"]
    x_, p_ = m_.group(1), m_.group(2)
    if not any(a_ == x_ for a_, _ in held) and not (target / ".llm-sast-scanner-cache" / f"{x_}-agent-procedure.md").exists():
        return 2, [f"ledger slice: error — `{x_}` is no lens of this run"]
    mine = held.get((x_, p_), [])
    in_p = sum(len(v) for (a_, b_), v in held.items() if b_ == p_)
    out = [f"ledger slice: {x_}/{p_} owns {len(mine)} of the {in_p} ledger sinks in {p_} — each is one lens's; trace these"]
    for cls_, snk_ in mine:
        ev_ = earlier.get(key_of(cls_, snk_), [])
        out.append(f"sink: {cls_} | {snk_} — already reported: " + ("; ".join(ev_) if ev_ else "none"))
    return 0, out


def copied_share(text: str, cache: Path, name: str) -> tuple[int | None, str]:
    """The share, in whole percent rounded down, of a worker file's eight-word phrases of composed prose that the file of the
    same name under a `previous-run-*` directory also holds — in any order and across line breaks, so a moved section or a
    re-wrapped line is the same phrase — the highest over those directories, with that directory's name. None when the file
    holds fewer than COPY_FLOOR phrases; 0 and "" when no directory holds a file of that name."""
    w = composed_words(text)
    b = {tuple(w[i:i + 8]) for i in range(len(w) - 7)}
    if len(b) < COPY_FLOOR:
        return None, ""
    best, where = 0, ""
    for d in sorted(cache.glob("previous-run-*")):
        try:
            if not (d / name).is_file():
                continue
        except OSError:
            continue
        wa = composed_words(read(d / name))
        a = {tuple(wa[i:i + 8]) for i in range(len(wa) - 7)}
        pct = 100 * len(a & b) // len(b)
        if pct > best:
            best, where = pct, d.name
    return best, where


def gate_lines(target: Path, cache: Path, plan: str, skills: Path | None, only: str | None = None, with_copied: bool = True) -> tuple[bool, list[str]]:
    """The artifact gate, one `gate:` line per worker file exactly as the gate rule defines each field — the one computation
    STEP 2's gate writes and a worker may run on its own file before its sentinel. Returns (every line passes, lines)."""
    def fm(skill: str, key: str) -> str | None:
        m = re.search(r"^\s*" + key + r":\s*\"?([^\"\n]+?)\"?\s*$", read(skills / skill / "SKILL.md"), re.M) if skills else None
        return m.group(1).strip() if m else None
    want = {(fm(s, "name"), fm(s, "version")) for s in ("llm-sast-scanner-convergence-loop", "llm-sast-scanner")}
    stems = {q.stem for q in (skills / "llm-sast-scanner" / "references").glob("*.md")} if skills else set()
    plan_target = corrected_str(plan, "target:")  # as the run last stated it, like the base-sha beside it
    plan_sha = plan_base_sha(plan) or ""
    start = corrected(plan, "ledger rows at start:")
    ep_list_g = entry_list(plan)
    pairs = [pr for _, body in re.findall(r"^wave roster (\d+):\s*(.*)$", plan, re.M) for pr in re.findall(r"[a-z-]+/p\d+", body)]
    if not pairs:
        pairs = sorted(f"{m_.group(1)}/{m_.group(2)}" for m_ in (re.match(r"^deep-(.+)-(p\d+)-results\.md$", q.name) for q in cache.glob("deep-*-results.md")) if m_)
    out, all_ok = [], True
    for pair in pairs:
        if only and only not in ("all", pair):
            continue
        lens, part = pair.split("/", 1)
        f = cache / f"deep-{lens}-{part}-results.md"
        if not f.exists():
            continue  # a pair with no worker file has no gate line
        text = read(f)
        lines_ = text.splitlines()
        first = lines_[0].strip() if lines_ else ""
        fields = {}
        parsed = True
        for chunk in first.split(" | "):
            m = re.match(r"^([a-z-]+):\s*(.+)$", chunk.strip())
            if not m:
                parsed = False
                break
            fields[m.group(1)] = m.group(2).strip()
        proc = [tuple(x.strip().rsplit(" v", 1)) for x in fields.get("procedure", "").split(" / ")] if fields.get("procedure") else []
        header_ok = parsed and len(proc) == 2 and all(len(x) == 2 for x in proc) and set(proc) == want
        pinned_ok = parsed and fields.get("target") == plan_target and fields.get("base-sha") == plan_sha
        if start and start > 0:
            phrase_ok = re.search(r"new entry points:\s*\d+", text, re.I) is not None
        else:
            phrase_ok = re.search(r"ledger empty", text, re.I) is not None
        man = read(cache / f"partition-{part}-manifest.txt")
        mf = re.search(r"^#?\s*files:\s*(\d+)\s*$", man, re.M)
        ml = re.search(r"^#?\s*lines:\s*(\d+)\s*$", man, re.M)
        mf_n, ml_n = (int(mf.group(1)) if mf else None), (int(ml.group(1)) if ml else None)
        tail = [l for l in lines_ if l.strip()]
        sm = re.match(r"^<!-- LLM-SAST-COMPLETE lens=([a-z-]+) partition=(p\d+) files=([\d,]+)/([\d,]+) lines=([\d,]+)/([\d,]+) passes=(\d+)[^\n]*-->\s*$", tail[-1].strip()) if tail else None
        if sm and sm.group(1) == lens and sm.group(2) == part:
            fv, lv, pv = int(sm.group(3).replace(",", "")), int(sm.group(5).replace(",", "")), int(sm.group(7))
            mfv = mf_n if mf_n is not None else int(sm.group(4).replace(",", ""))
            mlv = ml_n if ml_n is not None else int(sm.group(6).replace(",", ""))
            sent = f"sentinel files {fv}/{mfv} lines {lv}/{mlv} passes {pv}"
            sent_ok = fv >= mfv and lv >= mlv and pv > 0 and int(sm.group(4).replace(",", "")) == mfv and int(sm.group(6).replace(",", "")) == mlv
        else:
            sent, sent_ok = "sentinel absent", False
        # one record per `File:` line (a plural `Files:` line listing several paths is one record, resolving when all do)
        roots = {r_ for r_ in (plan_target.rstrip("/"), str(target)) if r_}  # the run's target row, and where this runs
        def under(pth: str) -> str | None:
            """An absolute path under the target, as the path relative to it; None for one outside."""
            return next((pth[len(r_) + 1:] for r_ in roots if pth.startswith(r_ + "/")), None)
        def exists(pth: str) -> bool:
            rel_ = under(pth) if pth.startswith("/") else pth
            return rel_ is not None and (target / rel_).is_file()
        records_paths = []
        def _clean_fp(s: str) -> str:
            return re.sub(r":\d+(?:-\d+)?$", "", s)
        def best_fp(tok: str, backtick: bool) -> str:
            # a `File:` token → the cited path. Backticks delimit the path, so one with spaces inside them is kept whole;
            # a bare token is bounded at the first space, but the full remainder is tried when that first token does not
            # resolve, so an unquoted spaced path still matches. Strictly widening: only ever turns a miss into a hit,
            # so a path that resolved before resolves to the same string now (the gate stays monotonic).
            c = tok.strip().strip("*").rstrip(",;.)")
            parts = c.split()
            first = _clean_fp(parts[0]) if parts else ""
            full = _clean_fp(c)
            if backtick:
                return full if exists(full) else first
            return full if (not exists(first) and exists(full)) else first
        for m in re.finditer(r"^\**Files?:\**\s*(.+)$", text, re.M):
            bt = re.findall(r"`([^`]+)`", m.group(1))
            toks = [(t, True) for t in bt] if bt else [(m.group(1), False)]
            records_paths.append([best_fp(t, b) for (t, b) in toks if t.strip()])
        m_ = len(records_paths)
        k = sum(1 for ps in records_paths if ps and all(exists(pth) for pth in ps))
        a = sum(1 for ps in records_paths if any(pth.startswith("/") and under(pth) is not None for pth in ps))
        s = sum(1 for l in lines_ if re.match(r"^(?:#+ )?\[(CRITICAL|HIGH|MEDIUM|LOW|INFO[A-Z]*)\] VULN-", l, re.I))
        # `r` counts RECORDS carrying a Reference line, never Reference lines: a Clearance Record section names reference files
        # too, and counting its lines once showed more references than records. A record's block runs from the heading above its File:
        # line to the next heading.
        def names_stem(l: str) -> bool:
            return re.match(r"^\**Reference:\**", l) is not None and any(re.search(r"(?:^|[/`\s])" + re.escape(st) + r"\.md\b", l) for st in stems)
        # a record's block ends at the next record heading (one naming a VULN- id) or a section heading (`#` or `##`), never at
        # a sub-heading inside the record, such as `#### Evidence`
        heads_at = [i for i, l in enumerate(lines_) if re.match(r"^(?:#+\s|\[|\*\*\[).*VULN-", l) or re.match(r"^#{1,2}\s", l)]
        r = 0
        for i, l in enumerate(lines_):
            if not re.match(r"^\**Files?:\**\s*\S", l):
                continue
            blk_from = max([h for h in heads_at if h <= i], default=0)  # never `start`: that name holds `ledger rows at start`
            blk_to = min([h for h in heads_at if h > i], default=len(lines_))
            r += any(names_stem(x) for x in lines_[blk_from:blk_to])
        records_seen = s or sum(1 for l in lines_ if re.match(r"^(?:#+ )?\[[A-Za-z]+\] VULN-", l))
        # a record written behind a list marker, a blockquote `>` or indentation is still a record, one no count downstream
        # reads: the file's record count takes it, so its heading shows missing and the worker is re-run, never passed
        disguised = sum(1 for l in lines_ if re.match(r"^\s*(?:>\s*)*(?:[-*+]\s+)?(?:#+\s*)?\**\[(?:CRITICAL|HIGH|MEDIUM|LOW|INFO[A-Z]*|CONFIRMED|LIKELY)\]\** VULN-", l, re.I)
                        and not re.match(r"^(?:#+ )?\[[A-Za-z]+\] VULN-", l))
        m_ = m_ + disguised if disguised else m_
        if m_ == 0 and records_seen > 0:
            # records and not one File: line — `0/0` would read as a pass to everything that reads the line, so the count is
            # the records' headings and the line shows the paths, headings and references those records lack
            m_ = records_seen
        paths_ok = k == m_
        # a `|` in an `Entry point:` line is counted, never a fail: the plan's entry-point list writes ` | ` between its fields, and a
        # worker naming an entry point as the list does carries them; the writer builds the table cell without them
        e = sum(1 for l in lines_ if re.match(r"^\**Entry point:\**", l.strip()) and "|" in l.split(":", 1)[1])
        c, c_from = copied_share(text, cache, f.name) if with_copied else (None, "")
        try:
            dg = hashlib.sha256(f.read_bytes()).hexdigest()[:12]  # the file as gated: any later write changes it
        except OSError:
            dg = "unreadable"
        # a line over the reader's limit outside a fenced code block: the writer reads only its start
        ll = len(long_text_lines(text))
        # the records whose `Also at:` line names a sink and those of them naming no other record's own `File:` sink in
        # this file at their class and entry point — such a line is one finding filed twice or a line of its own on a group
        recs_g = worker_records(text, stems, tuple(sorted(roots, key=len, reverse=True)))
        grp_ = [r_ for r_ in recs_g if r_["also"]]
        bad_g = {id(a_) for _, a_, _, _, _ in own_sink_aliases({f.name: recs_g}, ep_list_g, False, dollar_cls(plan))}
        gk, gg = sum(1 for r_ in grp_ if id(r_) not in bad_g), len(grp_)
        ok = header_ok and pinned_ok and phrase_ok and sent_ok and paths_ok and s >= m_ and r >= m_ and (c is None or c < COPY_CAP) and ll == 0 and gk == gg
        all_ok = all_ok and ok
        out.append(f"gate: {pair} — header {'ok' if header_ok else 'fail'} | pinned {'ok' if pinned_ok else 'fail'} | phrase {'ok' if phrase_ok else 'fail'} | {sent} | paths {k}/{m_} resolve | headings {s}/{m_} | absolute {a} | references {r}/{m_} | entry pipes {e} | copied " + ("n/a" if c is None else f"{c}%" + (f" from {c_from}" if c else "")) + f" | digest {dg} | long lines {ll} | groups {gk}/{gg}")
    return all_ok, out


BASE_LENSES = ["injection", "access-auth", "crypto-data", "server-side", "protocol-infra", "hardening-platform"]


def _flat(s: str) -> str:
    """Text as a subagent reads it: blockquote markers, backticks and bold dropped, whitespace collapsed."""
    s = re.sub(r"(?m)^\s*>\s?", "", s)
    s = s.replace("`", "").replace("**", "")
    # typography is not wording: curly quotes and dash variants read as their plain forms on both sides of a comparison
    s = s.translate({0x2018: "'", 0x2019: "'", 0x201C: '"', 0x201D: '"', 0x2013: "\u2014", 0x2212: "-"})
    s = re.sub(r"\s+--?\s+", " \u2014 ", s)
    return re.sub(r"\s+", " ", s).strip()


def _span_rx(span: str, skills: Path | None = None) -> re.Pattern:
    """A template span as a pattern: `<skills root>` stands for any path — the skills directory itself too, spaces and all —
    `<lens>` for the placeholder or a lens name."""
    rx = re.escape(_flat(span))
    root = r"\S+?" if not skills else "(?:" + "|".join(re.escape(_flat(str(q))) for q in dict.fromkeys((skills, skills.resolve()))) + r"|\S+?)"
    rx = rx.replace(re.escape("<skills root>"), root).replace(re.escape("<lens>"), r"(?:<lens>|[a-z][a-z-]*)")
    return re.compile(rx)


def template_spans(skills: Path) -> dict[str, str]:
    """The checked spans, taken from this skill's own SKILL.md so the check follows the text."""
    sk = read(skills / "llm-sast-scanner-full-scan-loop" / "SKILL.md")
    # the worker template is the blockquote; the contract-check paragraph above it quotes the same opening words, so the
    # spans are searched in the template's own lines only, joined as a subagent reads them
    flat_tpl = _flat("\n".join(l for l in sk.splitlines() if l.startswith(">")))
    spans = {}
    a = flat_tpl.find("for every ledger sink whose file is in your partition")
    b = flat_tpl.find("new entry points: <count>", a)
    if a >= 0 and b > a:
        spans["caller enumeration"] = flat_tpl[a:b + len("new entry points: <count>")]
    a = flat_tpl.find("You are the <lens> worker for partition p<n>")
    b = flat_tpl.find("If you stop early, omit the sentinel.", a)
    if a >= 0 and b > a:
        spans["worker template"] = flat_tpl[a:b + len("If you stop early, omit the sentinel.")]
    a = flat_tpl.find("Before the final line, check your own file")
    b = flat_tpl.find("before you write it.", a)
    if a >= 0 and b > a:
        spans["self-gate"] = flat_tpl[a:b + len("before you write it.")]
    a = sk.find("**Writer self-check.**")
    b = sk.find("\n\n", a)
    if a >= 0 and b > a:
        spans["writer self-check"] = sk[a:b]
    a = sk.find("**Same-commit carry.**")
    b = sk.find("\n\n", a)
    if a >= 0 and b > a:
        spans["same-commit carry"] = sk[a:b]
    a = sk.find("**Review fan-out.**")
    b = sk.find("\n\n", a)
    if a >= 0 and b > a:
        spans["review fan-out"] = sk[a:b]
    a = sk.find("**Review dispatch.**")
    b = sk.find("\n\n", a)
    if a >= 0 and b > a:
        spans["review dispatch"] = sk[a:b]
    return spans


def contract_lines(cache: Path, plan: str, skills: Path) -> tuple[bool, list[str]]:
    """STEP 1's contract check over every lens contract: the first-line form and the sentinel form with their placeholders
    intact, the caller enumeration and the self-gate copied from the template. Returns (all pass, lines)."""
    spans = template_spans(skills)
    # the lens set: the rosters' pairs when STEP 1 has written them (the definitive list), else the plan's lens rows, each item
    # read as its leading lens name so a note after a name is ignored
    def lens_row(name: str) -> list[str]:
        return [m.group(0) for x in (row(plan, name) or "").split(",") for m in [re.match(r"[a-z][a-z-]*", x.strip())] if m and m.group(0) != "none"]
    ros = [pr.split("/")[0] for _, body in re.findall(r"^wave roster (\d+):\s*(.*)$", plan, re.M) for pr in re.findall(r"[a-z-]+/p\d+", body)]
    if ros:
        lenses = list(dict.fromkeys(ros))
    else:
        base = lens_row("base lenses:") or BASE_LENSES
        lenses = base + [x for x in lens_row("added lenses:") if x not in base]
    # introduced by `Its first line is`, a few words of the orchestrator's own allowed before the form ("exactly", a colon)
    first_rx = re.compile(re.escape("Its first line is") + r"[^<]{0,80}?" + re.escape(_flat("procedure: <convergence-loop skill name> v<its version> / <base skill name> v<its version> | target: <pwd output> | base-sha: <git output>")))
    sent_rx = re.compile(r"The final line.{0,120}?<!-- LLM-SAST-COMPLETE lens=\S+ partition=p<n> files=<f>/<mf> lines=<l>/<ml> passes=<p> convergence=")
    out, good = [], 0
    for lens in lenses:
        c = cache / f"{lens}-agent-procedure.md"
        if not c.exists():
            out.append(f"contract {lens}: absent")
            continue
        flat = _flat(read(c))
        missing = [name for name, ok_ in [
            ("first-line form", first_rx.search(flat) is not None),
            ("sentinel form", sent_rx.search(flat) is not None),
            ("caller enumeration", "caller enumeration" in spans and _span_rx(spans["caller enumeration"], skills).search(flat) is not None),
            ("self-gate", "self-gate" in spans and _span_rx(spans["self-gate"], skills).search(flat) is not None),
            ("skills root filled", "<skills root>" not in flat),
        ] if not ok_]
        if missing:
            out.append(f"contract {lens}: missing {', '.join(missing)}")
        else:
            good += 1
    return good == len(lenses), [f"contracts checked: {good}/{len(lenses)}"] + out


def roster_lines(plan: str, k: int, cache: Path | None = None) -> tuple[bool, list[str]]:
    """Wave k's pairs from its `wave roster <k>:` line — the batch STEP 2 sends — the first attempts recorded so far, and,
    once every pair's file ends with its sentinel or the pair is recorded `worker not run:`, the wave's `complete` time."""
    ros = dict((int(a), re.findall(r"[a-z-]+/p\d+", b)) for a, b in re.findall(r"^wave roster (\d+):\s*(.*)$", plan, re.M))
    if k not in ros:
        return False, [f"wave {k}: no `wave roster {k}:` line"]
    pairs = ros[k]
    lines = [f"wave {k}: {len(pairs)} workers — start exactly these {len(pairs)} subagents and no other"] + pairs
    wrong_r = None
    if cache is not None:
        exp_r, desc_r = expected_pairs(plan, cache)
        all_r = {pr for v in ros.values() for pr in v}
        pp_r = plan_partitions(plan, cache) if exp_r is not None else None
        if pp_r is not None and pp_r.get("v") == 2 and pp_r.get("row") and (partition_row(plan) or "") != pp_r["row"]:
            # the pairs follow the cut: rosters written from a row the scope does not give are rosters of another cut
            wrong_r = ("rosters: wrong — the `partition count:` row differs from the cut the scope manifest gives: run `--partitions`, "
                       "write its first line, the manifests after p<N> it names, and run `--checks` again, then the rosters")
        elif exp_r is not None and desc_r.endswith((NO_ADDED, NO_ADDED_ROW, NO_ADDED.replace('no `added lenses:` row, ', 'no '))):
            wrong_r = (f"rosters: wrong — the plan names no added lens ({desc_r.split('lens set from ', 1)[-1]}): STEP 1 chooses one at "
                       "least and writes it on the `added lenses:` row before the rosters")
        elif exp_r is not None and all_r != exp_r:
            miss_r, extra_r = sorted(exp_r - all_r), sorted(all_r - exp_r)
            wrong_r = (f"rosters: wrong — {len(all_r)} pairs, the cut {len(exp_r)} ({desc_r})" + (f"; not on a roster: {_few(miss_r)}" if miss_r else "")
                       + (f"; no pair of the cut: {_few(extra_r)}" if extra_r else "") + " — rewrite the `wave roster` lines before any wave is sent, or "
                       "correct the `added lenses:` row when the pairs it calls extra are a chosen lens the row omits")
        elif exp_r is None:
            req_r = partition_row_required(plan, cache)
            if req_r:
                wrong_r = (f"rosters: wrong — no `partition count:` row ({req_r}): run `--partitions`, copy its first line into this "
                           "run's scan-plan.md and write the rosters from that cut before any wave is sent")
    firsts = {}
    for pair, when, _ in re.findall(r"^([a-z-]+/p\d+): \S+ (\S+) paths \d+/\d+(.*)$", plan, re.M):
        firsts[pair] = min(firsts.get(pair, when), when)
    # each wave's start by its own number, whatever the line says between the count and `started` (an error form included)
    starts = {int(a): b for a, b in re.findall(r"^wave (\d+): .*?\| started (\d[\d:_-]+)", plan, re.M)}  # dated or time-only stamps
    if firsts and k in starts:
        lo = starts[k]
        later = sorted(w for n_, w in starts.items() if n_ > k)
        hi = later[0] if later else None
        in_wave = sorted(p_ for p_, w in firsts.items() if w >= lo and (hi is None or w < hi))
        extra = sorted(set(in_wave) - set(pairs))
        missing = sorted(set(pairs) - set(in_wave))
        if cache is not None:
            not_run = set(re.findall(r"^worker not run: ([a-z-]+/p\d+)", plan, re.M))
            done, newest = 0, None
            for pr in pairs:
                f_ = cache / f"deep-{pr.split('/')[0]}-{pr.split('/')[1]}-results.md"
                sealed = f_.exists() and "LLM-SAST-COMPLETE" in ([l for l in read(f_).splitlines() if l.strip()] or [""])[-1]
                if sealed:
                    newest = max(newest or 0, f_.stat().st_mtime)
                done += sealed or pr in not_run
            # the completion is read from the files, rounded up to the second, so no file is sealed after it
            lines.append(f"wave {k} files ended {done}/{len(pairs)}" + (f" — complete {time.strftime('%Y-%m-%d_%H-%M-%S', time.localtime(int(newest) + (0 if newest == int(newest) else 1)))}" if done == len(pairs) and newest else ""))
        lines.append(f"recorded first attempts in wave {k}: {len(in_wave)}" + (f" | not on this roster: {', '.join(extra)}" if extra else "") + (f" | roster pairs not yet started: {', '.join(missing)}" if missing else ""))
        if wrong_r:
            return False, lines + [wrong_r]
        return not extra, lines
    if wrong_r:
        return False, lines + [wrong_r]
    return True, lines


def paths_lines(path: Path, target: Path, pair: str | None, skills: Path | None = None) -> tuple[bool, list[str]]:
    """A worker prompt file before it is sent: every filesystem path it names exists — absolute paths anywhere (after `=` or
    `:` too), bare file names resolved in the target and then its cache — and the worker's output path, which cannot exist
    yet, equals `<target>/.llm-sast-scanner-cache/deep-<lens>-p<n>-results.md` for the prompt's own pair."""
    text = read(path)
    if not text:
        return False, [f"paths {path.name}: prompt file absent or empty"]
    long_p = long_lines(text)
    # a home-relative path is a path: `~/`, `$HOME/` and `${HOME}/` read as the home directory they stand for
    text = re.sub(r"(?<![\w.~:/-])(?:~|\$HOME|\$\{HOME\})(?=/)", lambda _: str(Path.home()), text)
    cache = target / ".llm-sast-scanner-cache"
    # a root the run itself names — the target, the home directory, the skills directory — may hold spaces: each is read as
    # one token while paths are collected, so a path under it stays one path; a misspelling below the root still fails
    roots = sorted({str(r) for r in (target, target.resolve(), Path.home(), skills, skills.resolve() if skills else None)
                    if r is not None and " " in str(r)}, key=len, reverse=True)
    alias = {f"/__sast_root{i}__": r for i, r in enumerate(roots)}
    scan = text
    for a, r in alias.items():
        scan = scan.replace(r, a)
    def unalias(tok: str) -> str:
        for a, r in alias.items():
            if tok.startswith(a):
                return r + tok[len(a):]
        return tok
    trail = ".,;:)]}'\"`\u2019\u201d"
    found, missing, wrong_out = [], [], []
    expected_out = (cache / f"deep-{pair.split('/')[0]}-{pair.split('/')[1]}-results.md") if pair else None
    # a URL is not a path: `https://host/x` holds `//host/x`, so a double slash never opens one; `key:/path` does
    for m in re.finditer(r"(?<![\w.~/-])(/(?!/)[^\s`'\"<>|,;()\u2018\u2019\u201c\u201d\u2013\u2014\u2026]+)", scan):
        # a cited `:line`, `:line-line`, `:line:col` or `#anchor` names a place in the file, not another file; stars after an
        # extension are emphasis (`**…/scan-plan.md**`), not a glob
        tok_ = re.sub(r"(?::\d+(?:[-:]\d+)*|#[\w-]+)$", "", m.group(1).rstrip(trail)).rstrip(trail)
        tok_ = re.sub(r"(\.(?:md|txt|json|py|ya?ml))\*+$", r"\1", tok_)
        # a route (`POST /graphql`, `/api/items/:id`) is not a path: a filesystem path starts at a directory the root holds
        tok_ = unalias(tok_)
        if tok_.strip("/") and not Path("/" + tok_.strip("/").split("/")[0]).exists():
            continue
        found.append(tok_)
    # a glob inside a name too; a name never starts right after a glob star inside another name (`deep-*-results.md`),
    # while a name in italics (`*scan-plan.md*`) is still read
    for m in re.finditer(r"(?<![/\w.-])(?<![\w./-][*?])([\w.-][\w.*?-]*/)*[\w.-][\w.*?-]*\.(?:md|txt|json|py|ya?ml)\b", scan):
        tok = re.sub(r"(\.(?:md|txt|json|py|ya?ml))\*+$", r"\1", m.group(0).rstrip(trail))
        if not tok.startswith("/") and not any(f.endswith("/" + tok) for f in found):
            found.append(tok)
    seen, tested, ok_n = set(), 0, 0
    for tok in found:
        if tok in seen:
            continue
        seen.add(tok)
        if re.search(r"deep-[a-z-]+-p\d+-results\.md$", tok):
            full = Path(tok) if tok.startswith("/") else (target / tok if "/" in tok else cache / tok)
            tested += 1
            if expected_out is not None and full.resolve() != expected_out.resolve():
                wrong_out.append(tok)
            elif not full.parent.is_dir():
                wrong_out.append(tok)
            else:
                ok_n += 1
            continue
        if re.search(r"[*?\[]", tok):
            # a glob names a pattern, not a file (no worker file exists yet at a first dispatch): its directory must exist
            head = Path(re.split(r"[*?\[]", tok, maxsplit=1)[0] + "x").parent
            tested += 1
            if (head if tok.startswith("/") else target / head).is_dir():
                ok_n += 1
            else:
                missing.append(tok)
            continue
        cands = [Path(tok)] if tok.startswith("/") else [target / tok, cache / tok] + (
            ([r / tok for q in skills.iterdir() if q.is_dir() for r in (q, q / "references")] if "/" not in tok  # a bare skill or reference file name
             else [skills / tok] + [q / tok for q in skills.iterdir() if q.is_dir()]) if skills else [])  # or a path inside a skill
        tested += 1
        if any(c.exists() for c in cands):
            ok_n += 1
        else:
            missing.append(tok)
    # the first-line form and the sentinel form keep their placeholders by rule: they are not read for unfilled ones
    bare = re.sub(r"<!-- LLM-SAST-COMPLETE[^\n]*?-->", " ", text)
    bare = re.sub(r"procedure: <convergence-loop skill name>[^\n`]*<git output>", " ", bare)
    unfilled = sorted(set(re.findall(r"<(?:skills root|lens|target)>", bare)) | ({"p<n>"} if "p<n>" in bare else set()))
    if pair and expected_out is not None and not any(re.search(r"deep-[a-z-]+-p\d+-results\.md$", tok) for tok in found):
        wrong_out.append("(none named — the prompt must name its output file)")
    others, first_bad, form_missing, stale, misplaced = [], None, False, None, None
    if pair:
        lens_p, part_p = pair.split("/")
        home_ = (cache / "prompts" / f"{lens_p}-{part_p}.md").resolve()
        if str(path.resolve()).startswith(str(target.resolve()) + "/") and path.resolve() != home_:
            misplaced = str(home_)
        # a prompt names its own partition's manifest and its own lens's contract, never another pair's
        others = sorted(set(f"partition-{x}-manifest.txt" for x in re.findall(r"partition-(p\d+)-manifest\.txt", text) if x != part_p)
                        | set(f"{x}-agent-procedure.md" for x in re.findall(r"(?<![\w-])([a-z][a-z-]*)-agent-procedure\.md", text) if x != lens_p))
        # its first line names its own lens and partition, the line the worker checks before it follows the file
        first = _flat(next((l for l in text.splitlines() if l.strip()), ""))
        parts_named = re.findall(r"partition (p\d+)", first)
        if not (re.search(rf"(?<![\w-]){re.escape(lens_p)}(?![\w-])", first) and parts_named and set(parts_named) == {part_p}):
            first_bad = first[:120]
        # the first-line form survives the write with its placeholders (an unquoted heredoc runs its backticks)
        form_missing = re.search(re.escape("Its first line is") + r"[^<]{0,80}?" + re.escape(_flat("procedure: <convergence-loop skill name> v<its version> / <base skill name> v<its version> | target: <pwd output> | base-sha: <git output>")), _flat(text)) is None
    # the prompt is the WORKER DISPATCH text with its slots filled, the whole of it: a prompt whose template was dropped,
    # condensed or mangled passes every path test above, so the text itself is compared, sentence by sentence
    tpl_missing, one_char = None, 0
    lines_ = text.split("\n")
    one_char = sum(1 for l in lines_ if len(l.strip()) == 1)
    if pair and skills:
        tpl = template_spans(skills).get("worker template")
        if tpl:
            # dashes and arrows read alike (`1-5`, `1–5`; `->`, `→`), and the target as `pwd` prints it or resolved
            dnorm = lambda s: re.sub(r"[\u2013\u2014-]", "-", s).replace("\u2192", "->")
            flat_p = dnorm(_flat(text))
            logical = Path(os.environ.get("PWD", "")) if os.environ.get("PWD") else None
            tgt_forms = [q for q in (target, target.resolve(), logical) if q is not None and str(q) and q.resolve() == target.resolve()]
            tgts = "|".join(re.escape(dnorm(_flat(str(q)))) for q in dict.fromkeys(tgt_forms))
            roots = "|".join(re.escape(dnorm(_flat(str(q)))) for q in dict.fromkeys((skills, skills.resolve())))
            def slot_rx(s: str) -> str:
                rx = re.escape(dnorm(s))
                rx = rx.replace(re.escape("<skills root>"), f"(?:{roots}|\\S+?)").replace(re.escape("<target>"), f"(?:{tgts})")
                # a slot reads filled or, as the sentinel may keep it, as its placeholder — an unfilled one outside the
                # sentinel and first-line forms is caught by the placeholder scan above
                return rx.replace(re.escape("<lens>"), f"(?:{re.escape(lens_p)}|<lens>)").replace(re.escape("p<n>"), f"(?:{re.escape(part_p)}|p<n>)")
            sents = [s.strip() for s in re.split(r"(?<=[.;:])\s+(?=[A-Z`])", tpl) if s.strip()]
            for i_s, sent in enumerate(sents):
                if not re.search(slot_rx(sent), flat_p):
                    tpl_missing = sent[:90] + (" — a re-run reason goes on its own line after the prompt's first line" if i_s == 0 else "")
                    break
    # a prompt file older than this run's start is an earlier run's: a write that missed its path leaves it in place
    st_ = re.search(r"\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2}", row(read(cache / "scan-plan.md"), "started:") or "")
    if st_:
        import datetime
        if path.stat().st_mtime < datetime.datetime.strptime(st_.group(0), "%Y-%m-%d_%H-%M-%S").timestamp():
            stale = st_.group(0)
    lines = [f"paths {ok_n}/{tested}"]
    if missing:
        lines.append("missing: " + ", ".join(missing))
    if others:
        lines.append("another pair named: " + ", ".join(others))
    if first_bad is not None:
        lines.append(f"first line does not name {pair}: {first_bad!r}")
    if form_missing:
        lines.append("first-line form missing — the prompt ends with it, placeholders intact")
    if stale:
        lines.append(f"prompt file older than this run's start ({stale}) — write it again")
    if misplaced:
        lines.append(f"prompt file not at {misplaced}, where the send line's fallback reads it")
    if one_char > 50:
        lines.append(f"text written one character per line ({one_char} such lines) — the prompt was built by joining a string's characters")
    if tpl_missing is not None:
        lines.append(f"worker template not in the prompt with its slots filled; first sentence missing: {tpl_missing!r}")
    if long_p:
        lines.append(f"line {long_p[0][0]} is {long_p[0][1]} bytes" + (f" ({len(long_p)} lines over {LINE_LIMIT})" if len(long_p) > 1 else "")
                     + f" — a file reader cuts a line over {LINE_LIMIT} bytes (UTF-8, an em dash three) and the worker reads only its start: write the prompt with the template's line breaks")
    if wrong_out:
        lines.append(f"output path not {expected_out if expected_out else 'under the cache'}: " + ", ".join(wrong_out))
    if unfilled:
        lines.append("unfilled placeholders: " + ", ".join(unfilled))
    ok = ok_n == tested and not unfilled and not wrong_out and tested > 0 and not others and first_bad is None and not form_missing and not stale and not misplaced and one_char <= 50 and tpl_missing is None and not long_p
    if ok:
        # the worker is started with this one line, never with the prompt re-typed: a re-typed prompt is a copy this test never read
        lens_, part_ = pair.split("/")
        # a typo in the one path heals without a re-run: the fallback names the file without the cache directory's spelling
        # read, then check, then follow: with the check after "follow it", most test workers followed a file naming another partition
        lines.append(f"send: You are the {lens_} worker for partition {part_}. Your prompt is {path.resolve()}. Read it in full before anything else; if that path cannot be read, read prompts/{lens_}-{part_}.md in the directory of {target} whose name begins .llm-sast instead. Before you follow it, check its first line: it must name the {lens_} worker and partition {part_}. If neither path can be read, or the first line names another lens or partition, stop: write nothing and reply \"prompt file not found\". Otherwise follow the file; it is your whole task.")
    return ok, lines


def copy_commit(copy_text: str) -> tuple[str | None, str]:
    """The commit a pre-write copy was last written at: its header's `last-scanned-sha:` row, above the ledger heading as
    item (36) reads it — or, for a copy holding ledger rows under no such row (a write that dropped the memory's header),
    the sha of its newest `run <sha> <date>:` line under Coverage / depth notes, the one the run that wrote it added: the
    latest date, and of lines sharing it the last — writers append, though one put its line first. Returns the sha and
    how it was read: "" (the row), "run line", or "unreadable" (rows, no row, no run line that parses)."""
    text_ = copy_text or ""
    head_ = text_.split("## Confirmed findings ledger", 1)[0]
    m_ = re.search(r"^[ \t]*last-scanned-sha:[ \t]*(\S+)", head_, re.M)
    if m_:
        return m_.group(1), ""
    sec_ = text_.split("## Confirmed findings ledger", 1)[1].split("\n## ", 1)[0] if "## Confirmed findings ledger" in text_ else ""
    if any(LEDGER_RX.match(l.strip()) for l in sec_.splitlines()):
        cov_ = text_.split("## Coverage / depth notes", 1)[1].split("\n## ", 1)[0] if "## Coverage / depth notes" in text_ else ""
        runs_ = [l.strip() for l in cov_.splitlines() if l.strip().startswith("run ")]
        dated_ = [(m_.group(2), i_, m_.group(1)) for i_, m_ in enumerate(re.match(r"run (\S+) (\d{4}-\d{2}-\d{2})[^:\s]*:", r_) for r_ in runs_) if m_]
        return (max(dated_)[2], "run line") if dated_ else (None, "unreadable")
    return None, ""


def header_sha(report_text: str) -> str | None:
    """A report's `Base SHA:` value as its header states it — the first such line before its first `## ` heading."""
    m = re.search(r"^[^\w\n]*Base SHA:[^\w\n]*([0-9A-Za-z]+)", report_text.split("\n## ", 1)[0], re.M)
    return m.group(1) if m else None


def same_commit(copy_sha: str | None, base_sha: str | None) -> bool:
    """An unchanged commit: the copy's commit is this run's base-sha — never `unknown`, whose entries are all stale."""
    return bool(copy_sha) and bool(base_sha) and copy_sha == base_sha and base_sha.lower() != "unknown"


def prompt_lines(path: Path, skills: Path, cache: Path | None = None) -> tuple[bool, list[str]]:
    """A writer's or a repair's prompt file: the Writer self-check paragraph verbatim, `<skills root>` filled — and, at an
    unchanged commit whose pre-write copy holds ledger rows to carry, the Same-commit carry paragraph verbatim."""
    spans = template_spans(skills)
    text = read(path)
    if not text:
        return False, [f"prompt {path.name}: absent or empty"]
    flat = _flat(text)
    missing = []
    if "writer self-check" not in spans or not _span_rx(spans["writer self-check"], skills).search(flat):
        # name the first sentence of the paragraph the prompt does not hold, so the file is corrected where it differs
        first_off = None
        for sent in re.split(r"(?<=[.;:])\s+(?=[A-Z`(*])", _flat(spans.get("writer self-check", ""))):
            if len(sent) > 20 and not _span_rx(sent, skills).search(flat):
                first_off = sent
                break
        where_ = ""
        if first_off:
            words_ = first_off.split()
            lo_, hi_ = 0, len(words_)  # the longest opening of that sentence the prompt holds, then the words after it
            while lo_ < hi_:
                mid_ = (lo_ + hi_ + 1) // 2
                if _span_rx(" ".join(words_[:mid_]), skills).search(flat):
                    lo_ = mid_
                else:
                    hi_ = mid_ - 1
            where_ = f" (it differs at '… {' '.join(words_[max(0, lo_ - 4):lo_])} >> {' '.join(words_[lo_:lo_ + 8])} …')"
        missing.append("the Writer self-check paragraph verbatim" + where_)
    else:
        # the paragraph sends the writer to this skill's STEP 3 by path: a path that does not open sends it nowhere
        want_v = frontmatter_version(skills / "llm-sast-scanner-full-scan-loop")
        rest = flat
        home_ = str(Path.home())
        spellings = []
        for r_ in dict.fromkeys((skills.absolute(), skills.resolve())):  # a root the run names, spaces and all, is read whole
            if (r_ / "llm-sast-scanner-full-scan-loop" / "SKILL.md").is_file():
                s_ = str(r_)
                spellings.append(s_)
                if s_.startswith(home_ + "/"):
                    spellings += [h_ + s_[len(home_):] for h_ in ("~", "$HOME", "${HOME}")]
        for s_ in dict.fromkeys(spellings):
            rest = re.sub(r"(?<![\w./~$:-])" + re.escape(_flat(s_) + "/llm-sast-scanner-full-scan-loop/SKILL.md"), " ", rest)
        # every other path to this skill's SKILL.md: from its `/`, `~` or `$HOME`, never the punctuation before it
        # every other absolute path to this skill's SKILL.md — from a `/`, `~` or `$HOME` that opens a token, never the punctuation
        # before it; a relative path or a URL names no file this check can open, and is left alone
        for r_ in dict.fromkeys((skills.absolute(), skills.resolve())):
            if (r_ / "llm-sast-scanner" / "SKILL.md").is_file():
                rest = re.sub(r"(?<![\w./~$-])" + re.escape(_flat(str(r_)) + "/llm-sast-scanner/SKILL.md"), " ", rest)
        for m_b in dict.fromkeys(re.findall(r"(?<![\w./~$:-])((?:~|\$\{HOME\}|\$HOME(?![A-Za-z0-9_])|/)[^\s()\[\]<>\"'`,;]*?/llm-sast-scanner/SKILL\.md)", rest)):
            if not Path(os.path.expanduser(re.sub(r"^(?:\$\{HOME\}|\$HOME)", "~", m_b))).is_file():
                missing.append(f"a base-skill path that opens — `{m_b}` does not")
        for m_sk in dict.fromkeys(re.findall(r"(?<![\w./~$:-])((?:~|\$\{HOME\}|\$HOME(?![A-Za-z0-9_])|/)[^\s()\[\]<>\"'`,;]*?/llm-sast-scanner-full-scan-loop/SKILL\.md)", rest)):
            p_sk = Path(os.path.expanduser(re.sub(r"^(?:\$\{HOME\}|\$HOME)", "~", m_sk)))
            if not p_sk.is_file():
                missing.append(f"a skill path that opens — `{m_sk}` does not; the Writer self-check paragraph's `<skills root>` is the directory that holds this skill's directory")
            elif want_v and frontmatter_version(p_sk.parent) != want_v:
                missing.append(f"this skill's version at `{m_sk}` — it holds v{frontmatter_version(p_sk.parent) or '?'}, the skill checked is v{want_v}")
    if cache is not None:
        plan_ = read(cache / "scan-plan.md")
        st = re.search(r"\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2}", row(plan_, "started:") or "")
        copy_ = read(cache / f"project-memory.md.pre-write-{st.group(0)}") if st else ""
        copy_sha, _ = copy_commit(copy_)
        base_ = plan_base_sha(plan_)
        sec_ = copy_.split("## Confirmed findings ledger", 1)[1].split("\n## ", 1)[0] if "## Confirmed findings ledger" in copy_ else ""
        has_rows = any(LEDGER_RX.match(l.strip()) for l in sec_.splitlines())
        if same_commit(copy_sha, base_) and has_rows:
            if "same-commit carry" not in spans or not _span_rx(spans["same-commit carry"], skills).search(flat):
                missing.append("the Same-commit carry paragraph verbatim (unchanged commit, ledger rows to carry)")
        # the report's name: a plan whose STEP 1 recorded the repository's name names the report with it, written out —
        # the writer writes the name its prompt gives, and a prompt built from an earlier run's gives the earlier form
        repo_ = plan_repo(plan_)
        if repo_ is not None and not REPO_VALUE_RX.match(repo_):
            missing.append(f"a `repo:` row holding the repository's name alone — it reads `{repo_}`: {REPO_FIX}")
        elif repo_ is not None and f"{repo_}_sast_report-" not in text and f"{repo_}_sast_report-" not in flat:
            missing.append(f"the report's name written out as `{repo_}_sast_report-<date +%Y-%m-%d_%H-%M-%S>.md` — the plan's `repo:` "
                           "row is its prefix; never a placeholder, and never the name form of an earlier run's prompt")
        # a plan the Review fan-out applies to: its writer runs Step 6 from the reviews, as that paragraph says
        if review_active(plan_) and ("review fan-out" not in spans or not _span_rx(spans["review fan-out"], skills).search(flat)):
            missing.append("the Review fan-out paragraph verbatim (the plan's Step 6 runs from its review workers)")
        if review_active(plan_) and "review dispatch" in spans and _flat(spans["review dispatch"])[:120] and _flat(spans["review dispatch"])[:120] in flat:
            missing.append("a prompt without the Review dispatch paragraph — the session's half, never the writer's")
    if "<skills root>" in flat:
        missing.append("<skills root> filled in")
    long_w = long_lines(text)
    if long_w:
        missing.append(f"lines a file reader keeps whole — line {long_w[0][0]} is {long_w[0][1]} bytes" + (f" ({len(long_w)} lines over {LINE_LIMIT})" if len(long_w) > 1 else "")
                       + f": a reader cuts a line over {LINE_LIMIT} bytes (UTF-8, an em dash three), so write the prompt with its paragraphs' line breaks")
    if cache is not None and skills is not None:
        plan_g = read(cache / "scan-plan.md")
        roster_g = {pr for body in re.findall(r"^wave roster \d+:\s*(.*)$", plan_g, re.M) for pr in re.findall(r"[a-z-]+/p\d+", body)}
        files_g = {q.name: (f"{m_.group(1)}/{m_.group(2)}" if m_ else None) for q in cache.glob("deep-*-results.md") for m_ in [re.match(r"^deep-(.+)-(p\d+)-results\.md$", q.name)]}
        strays_g = sorted(n_ for n_, pr in files_g.items() if pr is None or (roster_g and pr not in roster_g))
        if strays_g:
            missing.append("a cache holding only this run's worker files — move " + ", ".join(strays_g) + " (on no roster of this run) to .llm-sast-scanner-cache/previous-run-<started>/: the writer reads every `deep-*-results.md` in the cache as a worker's")
        pairs_g = sorted(pr for n_, pr in files_g.items() if pr is not None and (not roster_g or pr in roster_g))
        if pairs_g:
            head_rx = re.compile(r"^gate: ([a-z-]+/p\d+) — ")
            rec = {}
            for l in plan_g.splitlines():
                m_g = head_rx.match(l)
                if m_g:
                    rec[m_g.group(1)] = l.strip()
            _, now_g = gate_lines(cache.parent, cache, plan_g, skills, "all")
            now = {head_rx.match(l).group(1): l.strip() for l in now_g if head_rx.match(l)}
            counts_g = Counter(m_g.group(1) for m_g in (head_rx.match(l) for l in plan_g.splitlines()) if m_g)
            absent_g = [p_ for p_ in pairs_g if p_ not in rec]
            differ_g = [p_ for p_ in pairs_g if p_ in rec and p_ in now and gate_line_passes(rec[p_]) != gate_line_passes(gate_line_as(rec[p_], now[p_]))]
            nr_g = set(re.findall(r"^worker not run: ([a-z-]+/p\d+)", plan_g, re.M))
            stale_g = [(p_, gate_line_diff(rec[p_], now[p_])) for p_ in pairs_g if p_ in rec and p_ in now and p_ not in differ_g and p_ not in nr_g]
            stale_g = [(p_, d_) for p_, d_ in stale_g if d_]
            # a file changed after the writer's prompt was written is the writer's or a repair's write: its line is never
            # rewritten in place before a repair, which would leave item (29) nothing to name
            wp_g = (cache / "writer-prompt.md").stat().st_mtime if cache and (cache / "writer-prompt.md").is_file() and path.name != "writer-prompt.md" else None
            def _mg(p_: str) -> float:
                try:
                    return (cache / f"deep-{p_.split('/')[0]}-{p_.split('/')[1]}-results.md").stat().st_mtime
                except OSError:
                    return 0.0
            stale_g = [(p_, d_) for p_, d_ in stale_g if wp_g is None or _mg(p_) <= wp_g + 1]
            dup_g = sorted(p_ for p_, n_ in counts_g.items() if n_ > 1)
            all_gate = [l for l in plan_g.splitlines() if l.startswith("gate:")]
            extra_g = sorted(p_ for p_ in counts_g if p_ not in pairs_g)
            nf_g = sum(1 for l in all_gate if l.startswith("gate: no worker file for"))
            err_g = sum(1 for l in all_gate if not head_rx.match(l)) - nf_g
            not_run_g = set(re.findall(r"^worker not run: ([a-z-]+/p\d+)", plan_g, re.M))
            failing_g = [p_ for p_ in pairs_g if p_ in rec and p_ not in differ_g and gate_line_passes(rec[p_]) is False and p_ not in not_run_g]
            if absent_g:
                missing.append(f"a recorded gate line for {len(absent_g)} of {len(pairs_g)} worker files — " + (
                    "append the output of `python3 <this skill's directory>/recheck.py --gate all` to .llm-sast-scanner-cache/scan-plan.md" if len(absent_g) == len(pairs_g) and not counts_g
                    else "append to .llm-sast-scanner-cache/scan-plan.md the line `--gate <lens>/p<n>` prints for: " + ", ".join(absent_g)))
            if differ_g:
                missing.append("a recorded gate line reading the verdict the file reads now — rewrite in place in .llm-sast-scanner-cache/scan-plan.md, with the line `--gate <lens>/p<n>` prints, the line of: " + ", ".join(differ_g))
            if stale_g:
                missing.append("a recorded gate line reading every field the file reads now — the file changed after it was gated, after its sentinel: rewrite in place in .llm-sast-scanner-cache/scan-plan.md, with the line `--gate <lens>/p<n>` prints, the line of: "
                               + "; ".join(f"{p_} ({', '.join(d_)})" for p_, d_ in stale_g))
            if dup_g:
                missing.append("one `gate:` line per worker file — the writer stops on a count that differs; in .llm-sast-scanner-cache/scan-plan.md keep only the last line of: " + ", ".join(dup_g))
            if len(all_gate) != len(pairs_g) and (extra_g or err_g or nf_g):
                missing.append(f"as many `gate:` lines as worker files ({len(all_gate)} lines, {len(pairs_g)} files) — the writer stops on a count that differs; remove from .llm-sast-scanner-cache/scan-plan.md "
                               + "; ".join(x for x in (("the lines of pairs with no worker file: " + ", ".join(extra_g)) if extra_g else "",
                                                       f"{nf_g} `gate: no worker file for` line(s) — a pair with no worker file has no gate line" if nf_g else "",
                                                       f"{err_g} `gate: error` line(s), after running the gate again with `--skills <skills root>`" if err_g else "") if x))
            if failing_g:
                missing.append("a passed gate for " + ", ".join(failing_g) + " — STEP 3 does not start while a worker file fails its gate and its pair is not recorded `worker not run:`")
            # STEP 2's last reading of the worker files against each other, from the version that added it: its
            # `overlaps:` line, copied as printed, counts what `--overlaps` counts in the files now
            v_o = re.search(r"v(\d+)\.(\d+)\.(\d+)", corrected_str(plan_g, "wrapper:") or "")
            late_o = wp_g is not None and any(_mg(p_) > wp_g + 1 for p_ in pairs_g)  # a repair's prompt over files changed since the writer's: item (29)'s
            if v_o and tuple(int(x_) for x_ in v_o.groups()) >= (2, 26, 12) and not late_o:
                stems_o = {q.stem for q in (skills / "llm-sast-scanner" / "references").glob("*.md")}
                roots_o = tuple(sorted({r_ for r_ in ((corrected_str(plan_g, "target:") or "").rstrip("/"), str(cache.parent)) if r_}, key=len, reverse=True))
                recs_o = {q.name: worker_records(read(q), stems_o, roots_o) for q in overlap_files(cache, plan_g)}
                n_o = len(own_sink_aliases(recs_o, entry_list(plan_g), True, dollar_cls(plan_g)))
                got_o = re.findall(r"^overlaps: (\d+)\b", plan_g, re.M)
                if len(got_o) > 1:
                    missing.append(f"a single `overlaps:` line — the plan holds {len(got_o)}: keep one, rewritten in place with the last line `--overlaps` prints now")
                elif not got_o:
                    missing.append(f"STEP 2's `--overlaps` reading — run `python3 <this skill's directory>/recheck.py --overlaps` from the target, judge each pair it lists as STEP 2 says, then copy its last line as printed, on a line of its own, into .llm-sast-scanner-cache/scan-plan.md (it counts {n_o} now)")
                elif int(got_o[-1]) != n_o:
                    missing.append(f"an `overlaps:` line reading the worker files now — the plan's last reads {got_o[-1]}, `--overlaps` counts {n_o}: run it again and rewrite that line in place")
    if cache is not None:
        st2 = re.search(r"\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2}", row(read(cache / "scan-plan.md"), "started:") or "")
        if st2:
            import datetime
            if path.stat().st_mtime < datetime.datetime.strptime(st2.group(0), "%Y-%m-%d_%H-%M-%S").timestamp():
                missing.append(f"a file written by this run (it is older than started: {st2.group(0)})")
    out_ = [f"prompt {path.name}: " + ("ok" if not missing else "missing " + "; ".join(missing))]
    if not missing:
        # the writer or repair is started with this one line, as the workers are, never with its prompt re-typed
        tgt_ = cache.parent if cache is not None else path.resolve().parent.parent
        send_ = f"Your prompt is {path.resolve()}. Read it in full before anything else; if that path cannot be read, read {path.name} in the directory of {tgt_} whose name begins .llm-sast instead. If neither path can be read, stop: write nothing and reply \"prompt file not found\". Otherwise follow the file; it is your whole task."
        out_.append(f"send: {send_}")
        if cache is not None and review_active(read(cache / "scan-plan.md")):
            out_.append(f"send part A: {send_} This start is STEP 3 part A of the Review fan-out paragraph: write part A's outputs and return — no verdict cell, no block, no report, nothing under .llm-sast-scanner-cache/reviews/.")
            out_.append(f"send part B: {send_} This start is STEP 3 part B of the Review fan-out paragraph: the review files are written; take every batched row's verdict from its review, write the body and the report, and run the Writer self-check.")
    return not missing, out_



# ---------------------------------------------------------------------------------------------------------------------
# Step 6 review fan-out. STEP 3 part A cuts the rows Step 6 judges into batches; a review worker per batch reads each
# row's record and code and writes one review record; part B copies each review's verdict cell and rationale into the
# table and the block. Every function here reads the plan, the table and the worker files itself, so a mode that runs
# them (`--review-batches`, `--review-pending`, `--review-gate`, `--review-not-run`) and item (55) read them alike.
# A plan started before REVIEWS_FROM, or written by an earlier full-scan-loop, has no reviews: nothing here applies.
REVIEWS_FROM = "2026-11-18_00-00-00"
REVIEW_BATCH = 25
REVIEW_FIELDS = ("Why wrong", "Checked", "Real impact", "Preconditions", "Real-world", "Verdict cell", "Rationale")
REVIEW_SEV = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}
REVIEW_HEAD = "row id | worker record | entry point | sink | class | seen severity | starting cell"


def rv_sev(tok: str | None) -> str:
    t = (tok or "").upper()
    return "INFO" if t.startswith("INFO") else t


CL_REVIEWS_FROM = (1, 20, 0)  # the convergence-loop version whose parallel mode runs Step 6 as this fan-out


def review_mode(plan: str) -> str | None:
    """Which run the fan-out applies to, read off the plan's `wrapper:` row alone: `full` for full-scan-loop 2.30.0 or
    later, `cl` for convergence-loop's parallel mode at CL_REVIEWS_FROM or later — each started at or after REVIEWS_FROM;
    None for any other plan. Records, the template's skill and the check a finished run gets all follow it."""
    st = re.search(r"\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2}", row(plan, "started:") or "")
    if not st or st.group(0) < REVIEWS_FROM:
        return None
    wr = row(plan, "wrapper:") or ""
    w = re.search(r"llm-sast-scanner-full-scan-loop v(\d+)\.(\d+)\.(\d+)", wr)
    if w and tuple(int(x) for x in w.groups()) >= (2, 30, 0):
        return "full"
    w = re.search(r"llm-sast-scanner-convergence-loop v(\d+)\.(\d+)\.(\d+)", wr)
    if w and tuple(int(x) for x in w.groups()) >= CL_REVIEWS_FROM:
        return "cl"
    return None


def review_active(plan: str) -> bool:
    """A plan the fan-out applies to (review_mode)."""
    return review_mode(plan) is not None


def review_adv(plan: str) -> set:
    """`adv=` as item (38) reads it: the `adv:` row, else the invocation's, else the default."""
    inv = re.search(r"\badv=([A-Za-z,]+)", row(plan, "invocation:") or "")
    txt = re.sub(r"[`*]", "", row(plan, "adv:") or "").strip() or (inv.group(1) if inv else "critical,high,medium")
    words = re.findall(r"\b(critical|high|medium|low|info\w*)\b", txt, re.I)
    return set() if (re.match(r"^(none|off|skipped?)\b", txt, re.I) or not words) else {rv_sev(w) for w in words}


JOIN_FILE = "continuity-join.md"
JOIN_ID_RX = VULN_ID


def join_read(plan: str, cache: Path | None) -> dict:
    """The continuity join as the run settled on it, read one way for the cut, item (22) and item (38). The plan holds one
    `continuity join: <n> rows carry a previous verdict` line; its ids are either inline after ` — ` (an earlier form, a
    repair's ` → corrected <n> — <ids> at <time>` appended) or, where the line reads `— listed in continuity-join.md`, in
    that cache file: a `started: <the plan's started row>` line, then one body record id per line, then for each repair a
    `→ corrected <n> at <time>` line and the corrected list under it, one id per line, the line in the plan carrying the
    same ` → corrected <n> at <time>`. The last list holds. Returns count, ids, corrected, form, lines, problems."""
    out = {"count": None, "ids": [], "corrected": False, "form": None, "problems": [],
           "lines": len(re.findall(r"^continuity join: ", plan, re.M))}
    m = re.search(r"^continuity join: (\d+) rows carry a previous verdict(?: — (.*))?$", plan, re.M)
    if not m:
        return out
    out["count"], tail = int(m.group(1)), m.group(2) or ""
    if re.match(r"listed in `?" + re.escape(JOIN_FILE) + r"`?", tail):
        out["form"] = "file"
        heads_plan = re.findall(r"→ corrected (\d+) at (\S+)", tail)
        f = cache / JOIN_FILE if cache is not None else None
        if f is None or not f.is_file():
            out["problems"].append(f"the join line names `{JOIN_FILE}`, which is absent")
            return out
        lines = [l.strip() for l in read(f).splitlines() if l.strip()]
        st = (row(plan, "started:") or "").strip()
        if not lines or not lines[0].startswith("started:") or lines[0][len("started:"):].strip() != st:
            out["problems"].append(f"`{JOIN_FILE}` opens `started: {st}` — this plan's started row; a file that does not was another run's")
        blocks, heads = [[]], []
        for l in lines[1:]:
            h = re.match(r"^→ corrected (\d+) at (\S+)$", l)
            if h:
                heads.append((h.group(1), h.group(2))); blocks.append([])
            elif re.fullmatch(JOIN_ID_RX, l):
                blocks[-1].append(l)
            else:
                out["problems"].append(f"`{JOIN_FILE}` line `{l[:40]}` is neither one body record id nor a `→ corrected <n> at <time>` line")
        if heads != heads_plan:
            out["problems"].append(f"the join line's ` → corrected <n> at <time>` entries ({len(heads_plan)}) are not `{JOIN_FILE}`'s `→ corrected` lines ({len(heads)})")
        for (n_, at_), b_ in zip(heads, blocks[1:]):
            if int(n_) != len(b_):
                out["problems"].append(f"`{JOIN_FILE}`'s `→ corrected {n_} at {at_}` lists {len(b_)} ids")
        out["ids"], out["corrected"] = blocks[-1], bool(heads)
        if heads:
            out["count"] = int(heads[-1][0])
    else:
        fixes = re.findall(r"→ corrected (\d+) — (.*?)(?= at \S+|$)", tail)
        if fixes:  # a repair appended a correction: the corrected count and list are what the run settled on
            out["count"], out["corrected"] = int(fixes[-1][0]), True
        out["ids"] = re.findall(JOIN_ID_RX, (fixes[-1][1] if fixes else tail).split("→ corrected")[0])
        out["form"] = "inline" if out["ids"] or fixes else None
        if out["ids"] and review_active(plan):
            out["problems"].append(f"on this plan the joined ids are written one per line in `.llm-sast-scanner-cache/{JOIN_FILE}`, "
                                   f"the line reading `continuity join: <n> rows carry a previous verdict — listed in {JOIN_FILE}`")
    return out


def review_join_ids(plan: str, cache: Path | None = None) -> set:
    """The body record ids the continuity join carries a verdict for — the corrected list where a repair wrote one."""
    return {x.upper() for x in join_read(plan, cache)["ids"]}


def review_table(cache: Path) -> list:
    """The disposition table's rows, read as main() reads them: seven cells, a disposition among the known words."""
    out = []
    words = {"body", "merged", "withdrawn", "unverifiable", "promoted", "carried", "refuted"}
    for line in read(cache / "disposition-table.md").splitlines():
        s = line.strip()
        if "|" not in s or re.match(r"^\|?\s*(worker record|-{2,}|:?-+:?)\s*\|", s, re.I):
            continue
        raw = [c.strip() for c in table_cells(s)]
        cells = [strip_cell(c) for c in raw]
        if len(cells) == 7 and cells[4].lower() in words:
            cells[5] = raw[5]  # the verdict cell as written: a carried cell ends in a backticked identifier strip_cell would cut
            out.append(cells)
    return out


_RV_RECS: dict = {}


def review_records(cache: Path) -> dict:
    """`<lens>/p<n>/<id>` (upper) -> [(severity, first `File:` sink path, line, record text)] for every worker record,
    read once per set of worker files (their names and modification times)."""
    cl = review_mode(read(cache / "scan-plan.md")) == "cl"
    key = (str(cache), cl, tuple((p.name, p.stat().st_mtime_ns) for p in sorted(cache.glob("deep-*-results.md"))))
    if key in _RV_RECS:
        return _RV_RECS[key]
    out: dict = {}
    _RV_RECS.clear(); _RV_RECS[key] = out
    for p in sorted(cache.glob("deep-*-results.md")):
        # full-scan-loop: `deep-<lens>-p<n>-results.md`, records `<lens>/p<n>/<id>`; convergence-loop's parallel mode:
        # `deep-<lens>-results.md`, records `<lens>/<id>`, an id as its lens heads it (`VULN-001`, `PI-VULN-001`)
        m_f = re.match(r"deep-([a-z][a-z-]*?)-results\.md$", p.name) if cl else re.match(r"deep-([a-z][a-z-]*)-(p\d+)-results\.md$", p.name)
        if not m_f or (cl and re.search(r"-p\d+$", m_f.group(1))):
            continue
        found = cl_records(read(p)) if cl else [
            (h.group(1), h.group(2), b) for b in re.split(r"\n(?=(?:#+ )?\[(?i:CRITICAL|HIGH|MEDIUM|LOW|INFO[A-Z]*|CONFIRMED|LIKELY)\] VULN-)", read(p))
            for h in [RECORD_RX.match(b)] if h]
        for sev_, id_, b in found:
            f = re.search(r"(?m)^\**Files?:\**\s*`?([^\s`|,;]+?):(\d+)", b)
            k_ = f"{m_f.group(1)}/{id_}" if cl else f"{m_f.group(1)}/{m_f.group(2)}/{id_}"
            out.setdefault(k_.upper(), []).append(
                (rv_sev(sev_) if sev_ else None, canon(rel(f.group(1))) if f else None, int(f.group(2)) if f else None, b))
    return out


def review_sink(cell: str) -> tuple:
    m = re.search(r"([^\s|:,;()`]+):(\d+)", re.sub(r"[`*]", "", cell or ""))
    return (canon(rel(m.group(1))), int(m.group(2))) if m else (None, None)


def review_record_of(c: list, recs: dict):
    """The worker record a row stands for: under a repeated id, the one at the row's own sink; for a promoted row
    (`promoted/<lens>/p<n>`), the record of that lens and partition whose `File:` sink is the row's — none for a
    promotion from a clearance, which no record holds."""
    w_ = re.sub(r"[`*]", "", c[0]).strip().upper()
    m_p = re.match(r"^PROMOTED/([A-Z-]+)(?:/(P\d+))?$", w_)  # `promoted/<lens>/p<n>`, or `promoted/<lens>` in convergence-loop
    if m_p:
        p_, n_ = review_sink(c[2])
        pre = f"{m_p.group(1)}/{m_p.group(2)}/" if m_p.group(2) else f"{m_p.group(1)}/"
        at = [r for k_, rs_ in recs.items() if k_.startswith(pre) and (m_p.group(2) or k_.count("/") == 1) for r in rs_ if r[1] == p_ and r[2] == n_]
        return max(at, key=lambda r: REVIEW_SEV.get(r[0], -1)) if at else None
    rs = recs.get(w_) or []
    if len(rs) > 1:
        p_, n_ = review_sink(c[2])
        at = [r for r in rs if r[1] == p_ and r[2] == n_]
        rs = at or rs
    return rs[0] if rs else None


def review_scope(plan: str, rows: list, recs: dict, cache: Path | None = None) -> list:
    """The rows Step 6 judges, in table order, as (row, seen severity): a `body` row whose record severity — raised to
    the highest record of its class merged into its block — is in adv=, and a `body` row the continuity join carries a
    verdict for, whatever adv= covers; a `promoted` row a worker record holds is judged as a `body` row is. Carried and
    refuted rows are not reviewed."""
    adv, join = review_adv(plan), review_join_ids(plan, cache)
    out = []
    for c in rows:
        if c[4].lower() not in ("body", "promoted"):
            continue
        r = review_record_of(c, recs)
        sev = r[0] if r else None
        for m_ in rows:
            if m_[4].lower() == "merged" and m_[6].upper() == c[6].upper() and m_[3] == c[3]:
                rm = review_record_of(m_, recs)
                if rm and REVIEW_SEV.get(rm[0], -1) > REVIEW_SEV.get(sev or "", -1):
                    sev = rm[0]
        if sev and (sev in adv or c[6].upper() in join):
            out.append((c, sev))
    return out


def review_identity(worker: str, sink: str, cls: str, sev: str, entry: str = "") -> tuple:
    p_, n_ = review_sink(sink)
    w_ = re.sub(r"[`*]", "", worker).strip().upper()
    # a promoted row — one record's finding at another entry point — is told apart by that entry point
    e_ = " ".join(re.sub(r"[`*]", "", entry).split()) if w_.startswith("PROMOTED/") else ""
    return (w_, p_, n_, cls.strip(), rv_sev(sev), e_)


def review_started(plan: str) -> str:
    st = re.search(r"\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2}", row(plan, "started:") or "")
    return st.group(0) if st else ""


def review_batches_read(cache: Path, plan: str) -> tuple:
    """batches.md -> (batch ids in order, {batch id: [line cells]}) where a line is the seven cells of REVIEW_HEAD; a
    file another run's plan cut (its `started:` line not this plan's) holds no batch of this run."""
    order, by = [], {}
    text = read(cache / "reviews" / "batches.md")
    if (row(text, "started:") or "").strip() != review_started(plan):
        return order, by
    for l in text.splitlines():
        m = re.match(r"^([rs]\d+)\.(\d+) \| ", l)
        if not m:
            continue
        cells = [x.strip() for x in l.split(" | ")]
        if len(cells) != 7:
            continue
        if m.group(1) not in by:
            order.append(m.group(1)); by[m.group(1)] = []
        by[m.group(1)].append(cells)
    return order, by


def review_template(skills: Path) -> str:
    """The REVIEW DISPATCH template: the blockquote under its label in full-scan-loop's SKILL.md, `> ` removed."""
    t = read(skills / "llm-sast-scanner-full-scan-loop" / "SKILL.md")
    i = t.find("**REVIEW DISPATCH.**")
    if i < 0:
        return ""
    lines, started = [], False
    for l in t[i:].splitlines()[1:]:
        if l.startswith(">"):
            started = True; lines.append(l[2:] if l.startswith("> ") else l[1:])
        elif started:
            break
    return "\n".join(lines).rstrip() + "\n"


def review_prompt_text(tpl: str, target: Path, skills: Path, bid: str, lines: list, skill: str = "llm-sast-scanner-full-scan-loop") -> str:
    rows_txt = "\n".join(" | ".join(c) for c in lines)
    return (tpl.replace("<target>", str(target)).replace("<skills root>", str(skills)).replace("<batch>", bid).replace("<skill>", skill)
               .replace("<row count>", str(len(lines))).replace("<rows>", rows_txt))


def review_standing(target: Path, plan: str) -> dict:
    """(sink, class) -> `DOWNGRADED` | `DISPUTED`: the earlier verdicts that stand, read from the reports the plan's
    `earlier-reports:` row lists as item (14) reads them — a sink's verdict stands from the report that gave it until a
    later report's block at that sink and class opens `STANDING — previous downgrade voided:`."""
    names = {n for n, _ in re.findall(r"(" + REPORT_TOKEN + r")\s+(\d+)", row(plan, "earlier-reports:") or "")}
    out: dict = {}
    for q in sorted((q for q in report_files(target) if q.name in names), key=lambda q: report_key(q.name)):
        down, voids = {}, set()
        for sb in re.split(r"\n(?=(?:#+ )?\[(?i:CRITICAL|HIGH|MEDIUM|LOW|INFO[A-Z]*)\] VULN-)", read(q).split("\n## Appendix", 1)[0]):
            f_ = file_of(sb) if RECORD_RX.match(sb) else None
            if not f_:
                continue
            m_ = re.search(r"references/([a-z0-9_]+)\.md", sb); k_ = (f_, m_.group(1) if m_ else ""); a_ = adversarial(sb) or ""
            if a_.startswith(("DOWNGRADED", "DISPUTED")):
                down[k_] = a_.split(" ", 1)[0]
            elif a_.startswith("STANDING — previous downgrade voided:"):
                voids.add(k_)
        for k_ in voids - set(down):
            out.pop(k_, None)
        out.update(down)
    return out


def review_missed_carries(target: Path, cache: Path, plan: str, rows: list) -> list:
    """The `body` and `promoted` rows among `rows` at a sink and class whose earlier verdict stands, whose cell does not start with a
    carried `DOWNGRADED` or `DISPUTED` verdict. A review run on such a row judges it as new, and once reviewed its line is
    never edited: the carried verdict goes into its starting cell, and its id into the continuity join (the cut shows a
    row's cell as its starting cell only for a joined row), before the cut, or nothing can carry it."""
    sd = review_standing(target, plan)
    join = review_join_ids(plan, cache) if sd else set()
    out = []
    for c in rows if sd else []:
        k_ = (canon(rel(re.sub(r"[`*]", "", c[2]).strip())), re.sub(r"[`*]", "", c[3]).strip())
        cell = " ".join(re.sub(r"[`*]", "", c[5]).split())
        if c[4].lower() not in ("body", "promoted") or k_ not in sd:  # the join covers both
            continue
        if not cell.startswith(("DOWNGRADED", "DISPUTED")):
            out.append(f"`{re.sub(r'[`*]', '', c[0]).strip()}` at {k_[0]} ({k_[1]}) starts `{cell[:24]}` where an earlier report's {sd[k_]} stands")
        elif c[6].upper() not in join:
            out.append(f"`{re.sub(r'[`*]', '', c[0]).strip()}` ({c[6]}) carries its {sd[k_]} but the continuity join does not list it")
    return out


MERGE_CUT_FROM = (2, 30, 2)  # the full-scan-loop version whose cut refuses, once a run, the merges no later line can allow
LEDGER_CUT_FROM = (2, 30, 5)  # the full-scan-loop version whose cut also refuses a ledger key of the pre-write copy merged away
POOL_FROM = (2, 30, 6)  # the full-scan-loop version whose item (25) reads a declared worker pool in place of waves
HEADCLASS_FROM = (2, 30, 11)  # the full-scan-loop version whose block layout reads a body block's heading class as its row's class cell
STALE_FROM = (2, 30, 10)  # the full-scan-loop version whose STEP 1 command reads the earlier run's worker files moved aside and their count
RESIDUAL_FROM = (2, 30, 9)  # the full-scan-loop version whose STEP 1 command reads the plan's `previous run residual:` row and
# whose item (28) reads that row, here and in the next run's copy, as corrected by a ` → corrected <value>` append
EXCLUDE_FROM = (2, 30, 8)  # the full-scan-loop version whose STEP 1 command reads the cache listed in .git/info/exclude
PARTNER_FROM = (2, 30, 7)  # the full-scan-loop version whose item (4) lets a row join the block its pair partner is merged into,
# and whose cut names each refused row's `--duplicates` pairs for part A to judge
LEVEL_FROM = (2, 30, 15)  # the full-scan-loop version whose item (38) also counts the levels a downgrade lowers its block
DOLLAR_FROM = (2, 30, 16)  # the full-scan-loop version whose cited paths keep a `$` (a route file named for its parameter):
# an earlier run is read as the checks of its own version read it, the path cut at the `$`
DOLLAR_FROM_CL = (1, 20, 3)  # the same for a convergence-loop parallel run: the version whose review checks keep a `$`
WD_KEY_FROM = (2, 30, 17)  # the full-scan-loop version whose memory write moves a key whose every record Step 6 withdrew as a
# refuted key's (item 24) and gives each row it writes for a body key the write's date as its `last-verified` (item 6)
FIXED_FROM = (2, 30, 18)  # the full-scan-loop version whose item (24) reads, at a changed commit, a row the write archived
# `fixed` by the memory write's `fixed` test: git lists its sink's file changed between the copy's commit and base-sha
TEXT_FROM = (2, 30, 20)  # the full-scan-loop version whose item (40) reads a body block's Description against its
# own worker record's: one word for word another record's, at another sink and never merged into the block, is borrowed
NAMES_FROM = (2, 30, 31)  # the full-scan-loop version whose item (40) reads a body block's Description against the names its own
# record's Description gives: a block keeping none of two or more of them no longer describes its record's finding
RAISED_FROM = (2, 30, 31)  # the full-scan-loop version whose `risk:` line counts, besides the new Critical/High keys, the keys raised
# to Critical/High (a key of the pre-write copy whose body record is rendered Critical or High where the newest earlier
# report holding the key rendered it lower) and whose set carries a `severity changes` line
DISPUTED_FROM = (2, 30, 32)  # the full-scan-loop version whose item (38) also counts the level a `DISPUTED` verdict lowers its
# block: one, from its record's severity, `Low` to `Informational` (base skill's Step 6 table)
EVFENCE_FROM = (2, 30, 32)  # the full-scan-loop version whose item (40) reads a body block's Evidence against its record's
# fence and the files it cites: a fence quoting no line of either is a placeholder, a summary or a lone name
EVSOFT_FROM = (2, 30, 32)  # the full-scan-loop version whose item (40) reads a body block's Evidence against its record's
# fence: a fence holding none of that fence's lines, nor the `File:` sink's line, shows other code than its record does
EVMASK_FROM = (2, 30, 32)  # the full-scan-loop version whose item (40) reads a body block's Evidence against the masks of its
# record's fence: a line written out where the record masks a literal (`[REDACTED]`, `****`) shows what the record hid
INFO_CARRY_FROM = (2, 30, 32)  # the full-scan-loop version whose item (26) reads a carried block's `[INFORMATIONAL]` severity
# tag as `[INFO]`: the two name one severity, and a writer that spells it the other way copied the block
EV_FIELD_RX = re.compile(r"^\**(?:Worker record|Entry point|CWE|File|Description|Impact|Flow|Judge|Adversarial|Remediation|References?|Also at|Carried)s?\**\s*:")
EV_ELIDE_RX = re.compile(r"^(?:\.{3}|…|(?://|#|--|;)\s*(?:\.{3}|…).*|/\*\s*(?:\.{3}|…).*\*/|<!--\s*(?:\.{3}|…)\s*-->|\[\s*(?:\.{3}|…)\s*\])$")
EV_LABEL_RX = re.compile(r"^(?:(?://|#|--|;|/\*|<!--)\s*(?:[A-Za-z][A-Za-z ]{0,20}:\s*)?`?[\w./+-]+\.[A-Za-z]\w*(?::\d+(?:[-–]\d+)?(?:,\s*\d+(?:[-–]\d+)?)*)?`?"
                         r":?(?:\s+—\s+[\w ,.-]{0,40})?\s*(?:\*/|-->)?|`?[\w./+-]+\.[A-Za-z]\w*:\d+(?:[-–]\d+)?`?:?|`?[\w.-]+/[\w./+-]+\.[A-Za-z]\w*:`?)$")
EV_MASK_RX = re.compile(r"\[REDACTED[^\]]*\]|\*{3,}|<redacted>|X{6,}|/\*[^*]*\b(?:redact\w*|masked|elided)\b[^*]*\*/|<[^<>]*\bredact\w*[^<>]*>", re.I)
EV_MASK_TOK_RX = re.compile(f"({EV_MASK_RX.pattern})|\\[\\s*(?:\\.{{3}}|…)\\s*\\]|…|\\.{{3}}", re.I)  # a mask, or an elision inside a line
EV_NUM_RX = re.compile(r"^\s*(?:L|line\s*)?\d+\s*(?:[:|]|\s{2,}|\t)\s?", re.I)
EV_BARE_RX = re.compile(r"[\w$.:@#-]+")


def ev_lines(text: str) -> tuple[list[str], list[str]] | None:
    """A record's or block's Evidence field: every line of it (fence markers dropped) and its fenced lines, each with a
    line-number prefix dropped and its whitespace collapsed — None without an `Evidence:` field. The field runs to the
    next field label outside a fence, or a bolded one anywhere (a writer that wraps a record's several fences in one
    leaves the fences unbalanced), or a heading outside a fence."""
    ls_ = text.splitlines()
    i_ = next((k_ for k_, l_ in enumerate(ls_) if re.match(r"^\**Evidence:?\**:?", l_)), None)
    if i_ is None:
        return None
    all_, fen_, in_ = [], [], False
    for l_ in ls_[i_ + 1:]:
        if l_.strip().startswith(("```", "~~~")):
            in_ = not in_
            continue
        if (not in_ and (EV_FIELD_RX.match(l_) or re.match(r"^#{1,3} ", l_))) or re.match(r"^\*\*[A-Z][A-Za-z ]{0,30}:\*\*", l_):
            break
        x_ = " ".join(EV_NUM_RX.sub("", l_, count=1).split())
        if x_:
            all_.append(x_)
            if in_:
                fen_.append(x_)
    return all_, fen_


def ev_skip(line: str) -> bool:
    """An Evidence line that quotes no code: blank, an elision (`...`, `// …`) or a citation label (`// a/b.c:12`)."""
    return not line or EV_ELIDE_RX.match(line) is not None or EV_LABEL_RX.match(line) is not None


def ev_same(line: str, src: str, quoted_mask: bool = True) -> bool:
    """An Evidence line is a source line: equal to it, a part of it that is more than a lone name, holding it whole, or it
    with a secret literal masked in place (`[REDACTED]`, `****`) — the code around the mask kept; a line that is a quoted
    mask and nothing else (`'[REDACTED]',`) is met only where quoted_mask allows (a record line, never any line of a file)."""
    if not line or not src:
        return False
    if line == src or (len(src) >= 8 and src in line):
        return True
    if len(line) >= 4 and re.search(r"\w", line) and not EV_BARE_RX.fullmatch(line) and line in src:
        return True
    if not EV_MASK_RX.search(line):
        return False
    rest_ = EV_MASK_RX.sub("", line)
    if not rest_.strip(" ,;=:{}[]()\"'") and not (quoted_mask and re.search(r"['\"`]", rest_)):
        return False
    return re.match("^" + ".*?".join(re.escape(x_).replace(r"\ ", r"\s*") for x_ in EV_MASK_RX.split(line)) + "$", src) is not None


def ev_unmask(line: str, rec: str) -> bool:
    """An Evidence line writes out what a record line masks: the record line holds a mask (`[REDACTED]`, `****`) with code
    around it, and the Evidence line is that line with text, not a mask, in the mask's place — an elision in the record
    line (`…`, `[…]`) read as any text. A line equal to the record's is the record's."""
    if line == rec or len(rec) > 2000 or len(line) > 4000 or not EV_MASK_RX.search(rec):
        return False
    if len(EV_MASK_TOK_RX.sub("", rec).strip(" ,;=:{}[]()\"'`")) < 6:
        return False  # a line that is a mask and little else fits too many lines
    parts_, pos_, n_ = [], 0, 0
    for m_ in EV_MASK_TOK_RX.finditer(rec):
        parts_.append(re.escape(rec[pos_:m_.start()]).replace(r"\ ", r"\s*"))
        parts_.append(f"(?P<m{n_}>.+?)" if m_.group(1) else ".*?")
        n_ += 1 if m_.group(1) else 0
        pos_ = m_.end()
    parts_.append(re.escape(rec[pos_:]).replace(r"\ ", r"\s*"))
    mm_ = re.match("^" + "".join(parts_) + "$", line)
    return mm_ is not None and any(re.search(r"[A-Za-z0-9]", g_) and not EV_MASK_RX.fullmatch(g_.strip(" '\"`,;"))
                                   for g_ in (mm_.group(f"m{k_}") for k_ in range(n_)))


NAME_RX = re.compile(r"`[^`\n]{2,80}`|\b0x[0-9A-Fa-f]{2,}\b|\b[\w./-]+\.[A-Za-z]{1,5}:\d+\b|\b[A-Za-z][A-Za-z0-9]*_[A-Za-z0-9_]+\b"
                     r"|\b[a-z]+[A-Z][A-Za-z0-9]+\b|\b[A-Z][a-z0-9]+[A-Z][A-Za-z0-9]+\b")


def names_of(text: str) -> set:
    """The names a Description gives — backticked spans, hex constants, `file:line`s, snake_case and camelCase words — as
    item (40) compares a block's Description with its record's."""
    return {x_.strip("`").strip() for x_ in NAME_RX.findall(text or "")} - {""}


WDPROM_FROM = (2, 30, 19)  # the full-scan-loop version whose items (31) and (32) read a promoted row Step 6 withdrew: a
# `withdrawn` row under its `promoted/<lens>/p<n>` id, one appendix line per such row, never a worker record's own row
PROMOTED_ID = re.compile(r"(?i)^promoted/[a-z][a-z-]*(?:/p\d+)?$")
REVIEW21_FROM = (2, 30, 21)  # the full-scan-loop version whose review gate reads the row's record's `Judge:` trigger (a bare
# STANDING on a downgrade it names is no verdict), whose item (38) reads a void of that downgrade, and whose plain
# `--review-pending` names rows that wait for the supplementary cut (`review: uncut <n>`)
REVIEW21_MARK = "STANDING — downgrade voided: <thing> is never a trigger (<which>)"  # a cell form REVIEW DISPATCH lists from then on: a convergence-loop run's prompts hold it
# a Step 6 void of a downgrade, in the three forms the base skill's Downgrade validity check gives
VOID_FORM_RX = re.compile(r"^STANDING — downgrade voided: \S.*? (?:is hop \d+ of the Flow|is never a trigger \((?=\S)(?:[^()]|\([^()]*\))+\)"
                          r"|does not hold \((?:[^()]|\([^()]*\))*?[A-Za-z0-9_./$-]+:\d+(?:-\d+)?(?:[^()]|\([^()]*\))*\))$")  # one nested (…): a route-group path
LEVEL_TRIG = r"(privileged position|non-default configuration|chained prerequisite)"
# the class references that set a floor a downgrade does not pass (base skill's Downgrade floor): their records are not counted
LEVEL_FLOOR_REFS = {"server_side_prototype_pollution.md", "client_side_prototype_pollution.md", "privilege_escalation.md"}
PARTNER_DIRECT_FROM = (2, 30, 12)  # the full-scan-loop version whose item (4) reads that partner's own merge by item (4)'s own
# verdict on it — any route item (4) allows, never through a partner of its own — and whose cut names only such a partner's block
POOL_RX = re.compile(r"^dispatch: pool of at most (\d+)\s*$", re.M)


def plan_pool(plan: str):
    """The pool a plan's dispatch declares — `dispatch: pool of at most <P>`, written under `workers dispatched:` by a
    session that starts its workers through a bounded pool instead of waves — or None (waves, or a plan before POOL_FROM)."""
    w = re.search(r"llm-sast-scanner-full-scan-loop v(\d+)\.(\d+)\.(\d+)", row(plan, "wrapper:") or "")
    m = POOL_RX.search(plan)
    return int(m.group(1)) if m and w and tuple(int(x) for x in w.groups()) >= POOL_FROM and int(m.group(1)) > 0 else None
MERGE_REFUSAL = "merge-refusal.md"
MERGE_PASS_TIMEOUT = 1800


def review_merge_gated(plan: str) -> bool:
    """A plan whose first cut reads its merges: full-scan-loop at MERGE_CUT_FROM or later (review_mode `full`)."""
    w = re.search(r"llm-sast-scanner-full-scan-loop v(\d+)\.(\d+)\.(\d+)", row(plan, "wrapper:") or "")
    return review_mode(plan) == "full" and bool(w) and tuple(int(x) for x in w.groups()) >= MERGE_CUT_FROM


def review_partner_gated(plan: str) -> bool:
    """A plan whose item (4) reads a merge into the block a pair partner is merged into, and whose cut names each refused
    row's listed pairs: full-scan-loop at PARTNER_FROM or later."""
    w = re.search(r"llm-sast-scanner-full-scan-loop v(\d+)\.(\d+)\.(\d+)", row(plan, "wrapper:") or "")
    return bool(w) and tuple(int(x) for x in w.groups()) >= PARTNER_FROM


def review_partner_direct_gated(plan: str) -> bool:
    """A plan whose item (4) lets a row join the block a pair partner is merged into whenever the partner's own merge stands
    on item (4)'s direct verdict, whatever route carries it: full-scan-loop at PARTNER_DIRECT_FROM or later."""
    w = re.search(r"llm-sast-scanner-full-scan-loop v(\d+)\.(\d+)\.(\d+)", row(plan, "wrapper:") or "")
    return bool(w) and tuple(int(x) for x in w.groups()) >= PARTNER_DIRECT_FROM


def review_ledger_gated(plan: str) -> bool:
    """A plan whose cut also refuses a merged row whose key is a ledger row of the pre-write copy: full-scan-loop at
    LEDGER_CUT_FROM or later — no line written later allows that merge (the row stays `body`, its pair `linked`)."""
    w = re.search(r"llm-sast-scanner-full-scan-loop v(\d+)\.(\d+)\.(\d+)", row(plan, "wrapper:") or "")
    return bool(w) and tuple(int(x) for x in w.groups()) >= LEDGER_CUT_FROM


REVIEW22_FROM = (2, 30, 22)  # the full-scan-loop version whose item (55) refuses a row Step 6 judges that sits in no batch
# while a supplementary cut remains, and whose last lines name that cut as the session's next step (`recheck: review uncut <n>`)
PROMID_FROM = (2, 30, 23)  # the full-scan-loop version whose item (31) reads a promoted row's cell: exactly
# `promoted/<lens>/p<n>` naming a worker file of this run, or a cell no record resolves fails — Step 6 finds a promoted
# row's record by that cell and its sink, so a row under any other cell drops out of the rows it judges unseen
PROMOTED_EXACT = re.compile(r"^promoted/([a-z][a-z-]*)/(p\d+)$")
WRITER_VERDICT_FROM = (2, 30, 23)  # the full-scan-loop version whose item (55) fails a `promoted` row no record holds,
# its cell exactly `promoted/<lens>/p<n>`, at a severity adv= covers, that carries no verdict of the writer's own: no
# batch judges such a row, the writer does, and a `not reviewed`, `n/a` or `—` there is a row Step 6 never judged
WRITER_VERDICT_FROM_CL = (1, 20, 4)  # the same for a convergence-loop parallel run, whose write-up judges such a row
# under any cell (its check renames none)
DUP_CELL_FROM = (2, 30, 24)  # the full-scan-loop version whose item (48) also pairs two `body` rows of one class and
# sink whose entry-point CELLS read alike (the `Entry point:` table cell itself, backticks/stars/spacing dropped, case
# folded) and NEITHER of which resolves to a route — one finding by the identity rule. One worker writing its entry as bare
# words, or a `## Entry points` list with the method in the kind column, leaves a side unresolved, so `ep_same` normalises
# the two to different strings and the pair goes unlisted though the cells are identical; the no-route guard keeps a
# whole-server record and a one-route record (which share a collapsed cell but resolve to different route sets) apart
ABSFILE_FROM = (2, 30, 24)  # the full-scan-loop version whose item (56) flags a finding block whose `File:` value is an
# absolute path (a stray `** ` opening the value dropped first): a `File:` sink must be target-relative, and an absolute
# path both misreads as a sink outside the target and leaks the scanner's own filesystem layout into the report
STRAYBOLD_FROM = (2, 30, 25)  # the full-scan-loop version whose item (57) flags a finding block's field line whose value
# opens with a stray bold marker (`**File:** ** app.py:12`): `** ` before a space never opens bold, so the view shows the
# asterisks, and the items reading a field's value from its first character (the ledger's `File:` sinks) skip that block
FOUND_LATE_FROM = (2, 30, 28)  # the full-scan-loop version whose item (21) counts the found-late files from the ledger and
# its pre-write copy, never from the maturity line alone: a writer read "swept clean before" as files an earlier run line
# named swept clean, found none, and wrote 0 although files held their first ledger key that run — none in Hotspots
CAP_FROM = (2, 30, 28)  # the full-scan-loop version whose attempt cap is five dispatch lines a pair, the earlier three
ATTEMPT_CAP, ATTEMPT_CAP_OLD = 5, 3
GROUP_CUT_FROM = (2, 30, 29)  # the full-scan-loop version whose supplementary cut also batches the `merged` rows of each
# body row it cuts: a writer re-merged a group a review withdrew under one row, each supplementary batch judged only that
# row, the next member came back with it withdrawn, and the last shipped `not reviewed` once both batches were spent


def group_cut_on(plan: str) -> bool:
    """The cut GROUP_CUT_FROM adds applies: a full-scan-loop plan at that version or later."""
    wv = wrapper_version(plan)
    return review_mode(plan) == "full" and bool(wv) and wv >= GROUP_CUT_FROM


def review_group_rows(target: Path, cache: Path, plan: str, new: list, held: set) -> list:
    """From GROUP_CUT_FROM: `new` (the supplementary cut's rows, as (row, seen severity)) with, after each, every `merged`
    row of its VULN id — at its own record's severity, when adv= covers it, no batch line holds it yet, no earlier verdict
    stands at its sink and class (returned to the body, such a row starts from that verdict, as any merge undone does), and
    it is no record of the row's class above the row's own record (such a record raises the row's seen severity: withdrawn
    by its review, it would take the row off its batch line) — so the rest of a group whose kept row a review withdraws
    comes back to the body already judged."""
    adv, recs, rows = review_adv(plan), review_records(cache), review_table(cache)
    sd = review_standing(target, plan)
    taken = set(held) | {review_identity(c[0], c[2], c[3], s, c[1]) for c, s in new}
    out = []
    for c, s in new:
        out.append((c, s))
        rc = review_record_of(c, recs)
        own = REVIEW_SEV.get(rc[0] if rc else "", -1)
        for m_ in rows:
            if m_[4].lower() != "merged" or m_[6].upper() != c[6].upper():
                continue
            r_ = review_record_of(m_, recs)
            if not r_ or r_[0] not in adv:
                continue
            if (canon(rel(re.sub(r"[`*]", "", m_[2]).strip())), re.sub(r"[`*]", "", m_[3]).strip()) in sd:
                continue
            if m_[3] == c[3] and REVIEW_SEV.get(r_[0], -1) > own:  # it raises the row's seen severity (review_scope)
                continue
            k_ = review_identity(m_[0], m_[2], m_[3], r_[0], m_[1])
            if k_ in taken:
                continue
            taken.add(k_)
            out.append((m_, r_[0]))
    return out


def attempt_cap(plan: str) -> int:
    """The dispatch lines a lens/partition pair may hold in a run: five from CAP_FROM on, three before."""
    wv = wrapper_version(plan)
    return ATTEMPT_CAP if wv and wv >= CAP_FROM else ATTEMPT_CAP_OLD


def finding_sinks(table: str) -> set:
    """The sinks of the disposition table's `body`, `promoted` and `merged` rows — the findings this run's report holds in
    its body; an `unverifiable`, `withdrawn` or `refuted` row is no finding the run confirmed."""
    out = set()
    for l_ in table.splitlines():
        s_ = l_.strip()
        if "|" not in s_ or re.match(r"^\|?\s*(worker record|-{2,}|:?-+:?)\s*\|", s_, re.I):
            continue
        c_ = [strip_cell(x_) for x_ in table_cells(s_)]
        if len(c_) == 7 and c_[4].lower() in ("body", "promoted", "merged"):
            out.add(canon(rel(c_[2])))
    return out


def found_late_files(memory: str, copy_text: str, stems: set, sinks: set | None = None) -> list[str]:
    """The found-late files: each file holding a ledger key this run added — at the sink of a finding the report's body
    holds (`sinks`, from finding_sinks) — and no row of the pre-write copy's ledger: a file an earlier run read without a
    finding. Empty on a first run (the copy holds no `run ` or `earlier runs:` line), whose every key is new."""
    if not re.search(r"^(?:run |earlier runs:)", copy_text, re.M):
        return []

    def rows_(t: str) -> list:
        s_ = t.split("## Confirmed findings ledger", 1)
        return [m for m in (LEDGER_RX.match(l.strip()) for l in (s_[1].split("\n## ", 1)[0] if len(s_) > 1 else "").splitlines()) if m]

    cr = rows_(copy_text)
    keys_c = {key_of(m.group(1), m.group(2)) for m in cr}
    nonstem_c = {canon(rel(m.group(2))) for m in cr if m.group(1) not in stems}  # as item (12) reads it: a class rekeyed to its stem is no new key
    files_c = {re.sub(r":\d+$", "", canon(rel(m.group(2)))) for m in cr}
    out = set()
    for m in rows_(memory):
        k_ = key_of(m.group(1), m.group(2))
        s_ = k_.split("|", 1)[1]
        if k_ in keys_c or s_ in nonstem_c or (sinks is not None and s_ not in sinks):
            continue
        f_ = re.sub(r":\d+$", "", s_)
        if f_ not in files_c:
            out.add(f_)
    return sorted(out)


def hotspot_cells(memory: str) -> list[str]:
    """The first cell of every `## Hotspots` row — a file or a directory."""
    s_ = memory.split("## Hotspots", 1)
    sec_ = s_[1].split("\n## ", 1)[0] if len(s_) > 1 else ""
    return [c_ for c_ in (l.split(" | ", 1)[0].strip().strip("*`").strip().rstrip("/") for l in sec_.splitlines()
                          if l.strip() and not l.strip().startswith("<!--")) if c_]


def in_hotspots(f_: str, cells: list[str]) -> bool:
    return any(f_ == c_ or f_.startswith(c_ + "/") for c_ in cells)


def run_line_found_late(memory: str) -> str | None:
    """The `found-late=` value of the memory's last `run ` line, up to its next ` | `."""
    runs_ = re.findall(r"^run .*$", memory, re.M)
    m_ = re.search(r"found-late=([^|]*)", runs_[-1]) if runs_ else None
    return m_.group(1).strip() if m_ else None


def found_late_value_ok(v: str | None, n: int) -> bool:
    """A run line's `found-late=` value read leniently: a leading count, `none`/`0`/empty for none, or the files listed."""
    if v is None:
        return False
    m_ = re.match(r"(\d+)\b", v)
    if m_:
        return int(m_.group(1)) == n
    if v.lower() in ("", "none", "empty", "-", "n/a"):
        return n == 0
    return len([x_ for x_ in re.split(r"[,;]\s*", v) if x_.strip()]) == n


def writer_verdict_on(plan: str) -> bool:
    """The check WRITER_VERDICT_FROM / WRITER_VERDICT_FROM_CL adds applies: a full-scan-loop or convergence-loop plan at
    its version or later, the version the plan's `wrapper:` row names for its own skill."""
    wv, md = wrapper_version(plan), review_mode(plan)
    return bool(wv) and ((md == "full" and wv >= WRITER_VERDICT_FROM) or (md == "cl" and wv >= WRITER_VERDICT_FROM_CL))


def review22_on(plan: str) -> bool:
    """The check REVIEW22_FROM adds applies: a full-scan-loop plan at that version or later."""
    wv = wrapper_version(plan)
    return review_mode(plan) == "full" and bool(wv) and wv >= REVIEW22_FROM


def review_uncut22(cache: Path, plan: str, rows_nob: int) -> int:
    """From REVIEW22_FROM: the rows Step 6 judges that sit in no batch while fewer than two supplementary batches are cut —
    rows the cut still owes a review (0 when none, when both supplementary batches are spent, or before the first cut,
    when no supplementary cut is owed: the session's own cut comes first, and a refused one wrote nothing)."""
    if not rows_nob or not review22_on(plan) or not review_cut(cache, plan):
        return 0
    return rows_nob if sum(1 for b in review_batches_read(cache, plan)[0] if b.startswith("s")) < 2 else 0


def review21_on(cache: Path, plan: str) -> bool:
    """The checks REVIEW21_FROM adds apply: a full-scan-loop plan at that version or later, or a convergence-loop parallel
    run whose review prompts hold the cell form REVIEW21_MARK names (those prompts come from this skill's text)."""
    mode = review_mode(plan)
    if mode == "full":
        wv = wrapper_version(plan)
        return bool(wv) and wv >= REVIEW21_FROM
    if mode == "cl":
        pd = cache / "reviews" / "prompts"
        return pd.is_dir() and any(REVIEW21_MARK in " ".join(read(q).split()) for q in sorted(pd.glob("review-*.md")))
    return False


def review_judge_lowers(rec_text: str, seen: str) -> list:
    """From REVIEW21_FROM: the triggers a worker record's `Judge:` line names as `<trigger>: …` that may have lowered the
    record Step 6 saw at `seen` — none when the line also names a `reference:` rating or an `UNCERTAIN cap:` (they set
    the level), or when the trigger may lower nothing: a record seen at INFO, or at LOW naming only the non-default
    configuration (it never takes a record below `Low`)."""
    jl = re.search(r"^\**Judge:\**\s*(.*)$", rec_text or "", re.M)
    jl = re.sub(r"[`*]", "", jl.group(1)) if jl else ""
    jt = sorted({t_.lower() for t_ in re.findall(LEVEL_TRIG + r"\s*:", jl, re.I)})
    s_ = rv_sev(seen)
    if not jt or re.search(r"\breference:|UNCERTAIN cap:", jl, re.I) or s_ == "INFO" or (s_ == "LOW" and jt == ["non-default configuration"]):
        return []
    return jt


def review_merge_pass(target: Path, cache: Path, plan: str, skills: Path) -> tuple:
    """What the cut reads before it cuts: (rows, note) — rows the `merged` rows `--merge-identity` names, as (row, kept VULN
    id, fix); the note when the pass did not run to its count line, and then no rows, so the cut goes ahead: a cut that
    cannot run leaves a run with no reviews and no report. A plan this applies to: full-scan-loop at MERGE_CUT_FROM."""
    if not review_merge_gated(plan):
        return [], ""
    import subprocess
    try:
        p = subprocess.run([sys.executable, str(Path(__file__).resolve()), "--target", str(target), "--skills", str(skills),
                            "--merge-identity"], cwd=target, capture_output=True, text=True, timeout=MERGE_PASS_TIMEOUT)
    except (OSError, subprocess.SubprocessError) as exc:
        return [], f"merge identity: not read ({type(exc).__name__}) — the cut went ahead"
    out = p.stdout.splitlines()
    last = next((l for l in reversed(out) if l.startswith("merge identities: ")), "")
    rows = [tuple(l[len("merge identity: "):].split(" | ", 2)) for l in out if l.startswith("merge identity: ")]
    rows = [r for r in rows if len(r) == 3]
    mal = next((int(l.split()[-1]) for l in out if re.fullmatch(r"merge table: malformed rows \d+", l)), 0)
    if mal:  # a row the table holds unparsed (an empty cell splits short): the reading would miss it — not this cut's
        return [], (f"merge identity: not read — {mal} table row(s) do not parse as seven cells (an empty cell reads as "
                    f"none: write `—`); a later cut reads the merges")
    if p.returncode != 0 or not re.fullmatch(r"merge identities: \d+", last) or int(last.split()[-1]) != len(rows):
        why = (p.stdout + p.stderr).strip().splitlines()
        return [], f"merge identity: not read (exit {p.returncode}{': ' + why[-1][:120] if why else ''}) — the cut went ahead"
    return rows, ""


def review_merge_refusal(target: Path, cache: Path, plan: str, rows: list) -> list:
    """Write `merge-refusal.md` — the run's `started:` row, `refused: <n>` and one line per row: row, kept VULN id, item
    (4)'s fix — once a run, at its first cut, whatever it finds: a later cut of the run refuses no merge. A row undone at a
    sink and class whose earlier verdict stands starts with that verdict, as any `body` row there must. Returns the lines."""
    sd = review_standing(target, plan)
    tab = {re.sub(r"[`*]", "", c[0]).strip(): c for c in review_table(cache)}
    lines = []
    for r_, v_, f_ in rows:
        c = tab.get(r_)
        k_ = (canon(rel(re.sub(r"[`*]", "", c[2]).strip())), re.sub(r"[`*]", "", c[3]).strip()) if c else None
        carry = (f" — its own `body` row starts with the earlier report's {sd[k_]} as its cell, and the continuity join lists it"
                 if k_ in sd and f_.startswith("undo") else "")
        lines.append((f"{r_} | {v_} | {f_}{carry}").encode("utf-8")[:1900].decode("utf-8", "ignore"))
    (cache / MERGE_REFUSAL).write_text(
        "# merged rows the cut refused, once, by recheck.py: one line per row — row, the body row it was merged into, item (4)'s fix\n"
        + f"started: {review_started(plan)}\nrefused: {len(rows)}\n" + "".join(l + "\n" for l in lines))
    return lines


def review_write_batches(target: Path, cache: Path, plan: str, skills: Path, extra: list | None = None) -> tuple:
    """Cut the in-scope rows into batches — by lens, in table order, REVIEW_BATCH a batch — and write batches.md and one
    prompt file per batch. With `extra`, append one supplementary batch `s<k>` of those rows instead. Returns (lines)."""
    rd = cache / "reviews"; pd = rd / "prompts"
    tpl = review_template(skills)
    miss = review_missed_carries(target, cache, plan, [c for c, _ in extra] if extra is not None else review_table(cache))
    # the run's first cut reads the merges no later line can allow; once `merge-refusal.md` holds this run's `started:` row,
    # a later cut refuses none, whatever it finds — a cut refused twice leaves a run with no report
    mrf = read(cache / MERGE_REFUSAL)
    m_once = bool(mrf) and (row(mrf, "started:") or "").strip() == review_started(plan)
    mrows, mnote = review_merge_pass(target, cache, plan, skills) if extra is None else ([], "")
    m_new = bool(mrows) and not m_once
    # the run's one merge reading, spent at this cut — refusing, clean or crashed — save on a table it could not parse
    # when this cut goes ahead: a cut refused for carries is followed by another, which must refuse no merge
    m_unread = mnote.startswith("merge identity: not read — ")
    if extra is None and not m_once and review_merge_gated(plan) and not (m_unread and not miss):
        review_merge_refusal(target, cache, plan, mrows)
    if miss or m_new:  # before anything is set aside or written: the session gives part A (or the repair) this line and cuts again
        parts = []
        if miss:
            parts.append(f"{len(miss)} body row(s) at a sink and class whose earlier verdict stands start "
                         f"without it; each starts with that carried verdict in its cell, and the continuity join lists it: "
                         + "; ".join(miss[:4]) + (" …" if len(miss) > 4 else ""))
        if m_new:
            parts.append(f"{len(mrows)} merged row(s) no merge rule allows — entry point, sink or class not the kept row's, "
                         f"and no `--duplicates` pair, hop merge or group overlap joining them, or a ledger key of the "
                         f"pre-write copy merged away; each is listed with its fix in "
                         f".llm-sast-scanner-cache/{MERGE_REFUSAL}: apply exactly those fixes to the disposition table — a row "
                         f"undone is a `body` row with a VULN id of its own"
                         + (", and the pairs a line names are judged as that line says" if review_partner_gated(plan) else "")
                         + f" — and change nothing else; the cut refuses merges "
                         f"once a run: " + "; ".join(f"`{r_}`" for r_, _, _ in mrows[:3]) + (" …" if len(mrows) > 3 else ""))
        return ["review batches: refused — " + " | ".join(parts) + " — nothing cut"], 2
    if extra is None and rd.is_dir():
        # the session cuts once, after part A returns: whatever reviews/ holds then — another run's batches, or review
        # files a writer wrote — is set aside, kept and never read
        old = (row(read(rd / "batches.md"), "started:") or "").strip()
        tag = old if old and old != review_started(plan) else "set-aside"
        dest, k = cache / f"reviews.prev-{tag}", 2
        while dest.exists():
            dest, k = cache / f"reviews.prev-{tag}-{k}", k + 1
        rd.rename(dest)
    if not tpl:
        return ["review batches: error — no REVIEW DISPATCH template in full-scan-loop's SKILL.md; nothing written"], 2
    order, by = ([], {}) if extra is None else review_batches_read(cache, plan)
    if extra is None:
        scope = review_scope(plan, review_table(cache), review_records(cache), cache)
        lens_order, groups = [], {}
        for c, sev in scope:
            parts = re.sub(r"[`*]", "", c[0]).split("/")
            lens = parts[1] if parts[0].lower() == "promoted" and len(parts) > 1 else parts[0]  # a promotion sits with its lens
            if lens not in groups:
                lens_order.append(lens); groups[lens] = []
            groups[lens].append((c, sev))
        cut = [g[i:i + REVIEW_BATCH] for lens in lens_order for g in [groups[lens]] for i in range(0, len(g), REVIEW_BATCH)]
        ids = [f"r{k}" for k in range(1, len(cut) + 1)]
    else:
        n_s = sum(1 for b in order if b.startswith("s")) + 1
        cut, ids = [extra], [f"s{n_s}"]
    pd.mkdir(parents=True, exist_ok=True)
    join = review_join_ids(plan, cache)
    new_lines = []
    import time as _t
    cut_at = f"{_t.time():.3f}"
    for bid, rows_ in zip(ids, cut):
        lines = []
        for i, (c, sev) in enumerate(rows_, 1):
            start = c[5] if c[6].upper() in join and c[4].lower() != "merged" else "—"  # a merged row's cell is `n/a`
            lines.append([f"{bid}.{i}", c[0], c[1], c[2], c[3], sev, start])
        by[bid] = lines; new_lines += lines
        (pd / f"review-{bid}.md").write_text(review_prompt_text(tpl, target, skills, bid, lines, review_skill(plan)))
    head = ("# Step 6 review batches, cut by recheck.py: one line per row Step 6 judges — " + REVIEW_HEAD + "\n"
            + f"started: {review_started(plan)}\n")
    body = read(rd / "batches.md") if extra is not None else head
    body = body + "".join(f"cut: {bid} {cut_at}\n" for bid in ids) + "".join(" | ".join(l) + "\n" for l in new_lines)
    (rd / "batches.md").write_text(body)
    n_rows = sum(len(v) for v in by.values())
    tail = ((f" | merges the cut refused once: {len(mrows)} still allowed by no rule — item (4) reads them" if mrows and m_once else "")
            + (f" | {mnote}" if mnote else ""))
    return [f"review batches: {len(by)} batches, {n_rows} rows | " + ", ".join(f"{b} {len(by[b])}" for b in by) + tail], 0


def review_results(cache: Path, bid: str) -> Path:
    return cache / "reviews" / f"review-{bid}-results.md"


def review_parse(text: str) -> tuple:
    """A review file -> (first line, [record dicts], sentinel line or None). A record starts at `Finding: `."""
    lines = text.splitlines()
    head = lines[0] if lines else ""
    sent = next((l for l in reversed(lines) if l.strip()), None)
    sent = sent if sent and sent.startswith("<!-- LLM-SAST-COMPLETE review=") else None
    recs, cur = [], None
    for l in lines[1:]:
        if l.startswith("Finding: "):
            cur = {"Finding": l[len("Finding: "):].strip()}; recs.append(cur); continue
        m = re.match(r"^(" + "|".join(re.escape(f) for f in REVIEW_FIELDS) + r"):\s*(.*)$", l)
        if cur is not None and m:
            cur.setdefault(m.group(1), m.group(2).strip())
    return head, recs, sent


def review_cited(rec_text: str, dl: str) -> set:
    """The (path, line) pairs a worker record's `File:`, `Flow:` and `Also at:` lines cite."""
    out = set()
    for l in rec_text.splitlines():
        if re.match(r"^\**(Files?|Flow|Also at)\**\s*:", l):
            for p_, n_ in re.findall(r"([A-Za-z0-9_./@()\[\]" + dl + r"-]+\.[A-Za-z0-9]+|[A-Za-z0-9_-]*file):(\d+)", re.sub(r"[`*]", "", l)):
                out.add((canon(rel(p_)), int(n_)))
    return out


def review_target_line(target: Path, spec: str) -> tuple | None:
    """`path:line` -> (path, line) when the target holds that file and that line, else None."""
    m = re.search(r"([^\s`'\"()|,;]+):(\d+)", spec or "")
    if not m:
        return None
    p_ = canon(rel(re.sub(r"^(?:\./)+", "", m.group(1))))
    f = target / p_
    if not p_ or os.path.isabs(p_) or p_.startswith("..") or not f.is_file():
        return None
    data = read(f)
    n = data.count("\n") + (1 if data and not data.endswith("\n") else 0)
    return (p_, int(m.group(2))) if 0 < int(m.group(2)) <= n else None


def review_gate(target: Path, cache: Path, plan: str, skills: Path, path: Path) -> tuple:
    """Every check a review file meets before its sentinel is written, and the ones its lines meet later in the report:
    -> (ok, [fail reasons])."""
    fails = []
    m_n = re.match(r"^review-([rs]\d+)-results\.md$", path.name)
    order, by = review_batches_read(cache, plan)
    if not m_n or m_n.group(1) not in by or path.resolve().parent != (cache / "reviews").resolve():
        return False, [f"`{path.name}` is no review file of a batch `reviews/batches.md` holds — write `.llm-sast-scanner-cache/reviews/review-<batch>-results.md`"]
    bid, lines = m_n.group(1), by[m_n.group(1)]
    text = read(path)
    cut_t = review_cut_times(cache, plan).get(bid)
    if cut_t is None:
        fails.append(f"`reviews/batches.md` holds no `cut: {bid} <time>` line — the session cuts with `--review-batches`")
    elif path.is_file() and path.stat().st_mtime < cut_t:
        fails.append(f"the file was written before batch `{bid}` was cut — a review is the review worker's, written after the session's cut")
    head, recs, sent = review_parse(text)
    base_v = (re.search(r'(?m)^\s*version:\s*"?([0-9.]+)', read(skills / "llm-sast-scanner" / "SKILL.md")) or [None, None])[1]
    hm = re.match(r"^review: (\S+) \| procedure: llm-sast-scanner v([0-9.]+) \| target: (.+?) \| base-sha: ([0-9a-f]{7,40})$", head)
    if not hm:
        fails.append("first line is not `review: <batch> | procedure: llm-sast-scanner v<version> | target: <pwd> | base-sha: <git rev-parse HEAD>`")
    else:
        if hm.group(1) != bid:
            fails.append(f"first line names batch `{hm.group(1)}`, the file is batch `{bid}`'s")
        if base_v and hm.group(2) != base_v:
            fails.append(f"first line names llm-sast-scanner v{hm.group(2)}, the installed skill is v{base_v}")
        if (row(plan, "target:") or "").strip() and hm.group(3).strip() != (row(plan, "target:") or "").strip():
            fails.append("first line's target differs from the plan's `target:` row")
        sha = (row(plan, "base-sha:") or "").strip()
        if sha and not (sha.startswith(hm.group(4)) or hm.group(4).startswith(sha)):
            fails.append("first line's base-sha differs from the plan's `base-sha:` row")
    recs_by = {}
    for r in recs:
        rid = r["Finding"].split(" | ")[0].strip()
        if rid in recs_by:
            fails.append(f"`{rid}` has two review records")
        recs_by[rid] = r
    want = {l[0]: l for l in lines}
    miss = [i for i in want if i not in recs_by]
    extra = [i for i in recs_by if i not in want]
    if miss:
        fails.append(f"no review record for {', '.join(miss[:5])}{' …' if len(miss) > 5 else ''}")
    if extra:
        fails.append(f"records for rows batch `{bid}` does not hold: {', '.join(extra[:5])}")
    recs_all = review_records(cache)
    r21 = review21_on(cache, plan)
    for rid, l in want.items():
        r = recs_by.get(rid)
        if not r:
            continue
        f_parts = [x.strip() for x in r["Finding"].split(" | ")]
        if len(f_parts) != 4 or review_identity(f_parts[1], f_parts[2], f_parts[3], l[5], l[2]) != review_identity(l[1], l[3], l[4], l[5], l[2]):
            fails.append(f"`{rid}`: `Finding:` line reads `{r['Finding'][:80]}`, its batch line names `{l[1]} | {l[3]} | {l[4]}`")
        absent = [f for f in REVIEW_FIELDS if not r.get(f)]
        if absent:
            fails.append(f"`{rid}`: no {', '.join(absent)} line"); continue
        cell, why = r["Verdict cell"], r["Rationale"]
        rec = review_record_of([l[1], l[2], l[3], l[4], "body", "", ""], recs_all)
        own = review_sink(l[3])
        ok_form = (cell == "STANDING"
                   or VOID_FORM_RX.match(cell) is not None
                   or (cell.startswith("STANDING — previous downgrade voided: ") and VOIDED_RX.search(cell) is not None)
                   or (re.match(r"^DOWNGRADED — (privileged position|non-default configuration|chained prerequisite): \S", cell) is not None and VERDICT_RX.search(cell) is not None)
                   or (re.match(r"^DISPUTED — \S", cell) is not None and VERDICT_RX.search(cell) is not None)
                   or cell.startswith("WITHDRAWN — "))
        if not ok_form:
            fails.append(f"`{rid}`: `Verdict cell:` `{cell[:60]}` is none of the forms (STANDING; STANDING — downgrade voided: <thing> is hop <n> of the Flow | is never a trigger (<which>) | does not hold (<file:line>); STANDING — previous downgrade voided: <clause naming a `identifier` or file:line>; DOWNGRADED — <trigger>: <thing>; DISPUTED — <thing>: <property>; WITHDRAWN — <guard file:line>: <reason>)")
        if re.match(r"^(DOWNGRADED|DISPUTED)\b", l[6]) and (cell == "STANDING" or cell.startswith("STANDING — downgrade voided:")):
            fails.append(f"`{rid}`: its starting cell `{l[6][:40]}` is a verdict an earlier run gave: a bare STANDING is no verdict here — keep it (restated), void it with `STANDING — previous downgrade voided: <clause>`, or withdraw the record")
        jt21 = review_judge_lowers(rec[3], l[5]) if r21 and rec and cell == "STANDING" and l[6].strip() in ("—", "-", "") else []
        if jt21:
            fails.append(f"`{rid}`: its record's `Judge:` line lowers it for `{jt21[0]}: …`, and a bare STANDING keeps that level with no "
                         f"verdict on it — keep it as `DOWNGRADED — <trigger>: <the named thing>` while it holds (it lowers the record "
                         f"no second time), or void it: `STANDING — downgrade voided: <named thing> is hop <n> of the Flow`, `… is never "
                         f"a trigger (<which>)` or `… does not hold (<file:line>)`")
        if "|" in cell or "|" in why:
            fails.append(f"`{rid}`: a `|` in its `Verdict cell:` or `Rationale:` would split the table row and the block line — write it without one")
        if cell.startswith("STANDING — previous downgrade voided:") and not re.match(r"^(DOWNGRADED|DISPUTED)\b", l[6]):
            fails.append(f"`{rid}`: a previous downgrade is voided only on a row the continuity join carries one for; its starting cell reads `{l[6][:40]}`")
        if cell.startswith("WITHDRAWN — "):
            g = review_target_line(target, cell[len("WITHDRAWN — "):].split(": ")[0])
            if not g or g == own:
                fails.append(f"`{rid}`: a withdrawal cites the `file:line` of the code it rests on — a line of a file the target holds, never the row's own sink — before `: <reason>`")
        if len(why.strip(" .;:,—-").split()) < 3:
            fails.append(f"`{rid}`: `Rationale:` is one sentence of three words or more")
        chk = r["Checked"].strip()
        if chk.lower().rstrip(".") != "none in scope":
            g = review_target_line(target, chk)
            cited = review_cited(rec[3], dollar_cls(plan)) if rec else set()
            if not g:
                fails.append(f"`{rid}`: `Checked:` names a `file:line` the target holds (the control examined), or reads `none in scope`")
            elif g == own or g in cited:
                fails.append(f"`{rid}`: `Checked:` `{chk[:60]}` is a line the record already cites (its File, Flow or Also at): name the control examined beyond it, or `none in scope`")
        if not re.match(r"^(VIABLE|MARGINAL|IMPRACTICAL)\b", r["Real-world"]):
            fails.append(f"`{rid}`: `Real-world:` opens with VIABLE, MARGINAL or IMPRACTICAL")
    longl = [i + 1 for i, l in enumerate(text.split("\n")) if len(l.encode("utf-8")) >= 2000]
    if longl:
        fails.append(f"lines over 2000 bytes: {', '.join(map(str, longl[:5]))}")
    if sent is not None and sent.strip() != f"<!-- LLM-SAST-COMPLETE review={bid} rows={len(lines)} -->":
        fails.append(f"last line reads `{sent[:60]}`, the sentinel is `<!-- LLM-SAST-COMPLETE review={bid} rows={len(lines)} -->`")
    return not fails, fails


def review_cut_times(cache: Path, plan: str) -> dict:
    """batch id -> the epoch time the session cut it, from batches.md's `cut: <batch> <time>` lines."""
    t = read(cache / "reviews" / "batches.md")
    if (row(t, "started:") or "").strip() != review_started(plan):
        return {}
    return {m.group(1): float(m.group(2)) for m in re.finditer(r"^cut: ([rs]\d+) ([0-9.]+)$", t, re.M)}


def review_cut(cache: Path, plan: str) -> bool:
    """Part A ran `--review-batches` for this plan: batches.md holds this plan's `started:` — a run with no row in scope
    cuts none, and its batches.md still says so."""
    t = read(cache / "reviews" / "batches.md")
    return bool(t) and (row(t, "started:") or "").strip() == review_started(plan)


def review_not_run(plan: str) -> dict:
    return {m.group(1): m.group(2) for m in re.finditer(r"^review not run: ([rs]\d+) — (.*)$", plan, re.M)}


def review_state(target: Path, cache: Path, plan: str, skills: Path, cut_supplementary: bool) -> tuple:
    """-> (state, [owed prompt paths], {batch id: why owed}). States: inactive, no batches, owed, complete."""
    if not review_active(plan):
        return "inactive", [], {}
    order, by = review_batches_read(cache, plan)
    if not review_cut(cache, plan):
        return "no batches", [], {}
    nr = review_not_run(plan)
    owed, why = [], {}
    for bid in order:
        if bid in nr:
            continue
        rp = review_results(cache, bid)
        if not rp.is_file():
            why[bid] = "no review file"
        else:
            _, _, sent = review_parse(read(rp))
            ok, fails = review_gate(target, cache, plan, skills, rp)
            if sent is None:
                why[bid] = "no sentinel"
            elif not ok:
                why[bid] = "gate: " + fails[0][:120]
        if bid in why:
            owed.append(cache / "reviews" / "prompts" / f"review-{bid}.md")
    def uncovered():
        covered = Counter(review_identity(l[1], l[3], l[4], l[5], l[2]) for b in order for l in by[b])
        new = []
        for c, s in review_scope(plan, review_table(cache), review_records(cache), cache):
            k = review_identity(c[0], c[2], c[3], s, c[1])
            if covered[k] > 0:
                covered[k] -= 1  # a repeated identity is covered once per batch line that holds it
            else:
                new.append((c, s))
        return new
    if not cut_supplementary and not owed and review21_on(cache, plan) and sum(1 for b in order if b.startswith("s")) < 2:
        new = uncovered()  # from REVIEW21_FROM: rows a writer added or changed wait for the cut, which a plain ask never makes
        if new:
            return "uncut", [], {"uncut": str(len(new))}
    if cut_supplementary and not owed:
        new = uncovered()
        if new and group_cut_on(plan):  # from GROUP_CUT_FROM: each cut row's merged rows with it, judged as one group
            new = review_group_rows(target, cache, plan, new, {review_identity(l[1], l[3], l[4], l[5], l[2]) for b in order for l in by[b]})
        if new and sum(1 for b in order if b.startswith("s")) < 2:  # one after part B, one after a repair
            lines_s, rc_s = review_write_batches(target, cache, plan, skills, extra=new)
            if rc_s:
                return "refused", [], {"refused": lines_s[0][len("review batches: refused — "):]}
            order2, _ = review_batches_read(cache, plan)
            bid = [b for b in order2 if b.startswith("s")][-1]
            why[bid] = f"supplementary: {len(new)} rows no batch held"
            owed.append(cache / "reviews" / "prompts" / f"review-{bid}.md")
    return ("owed" if owed else "complete"), owed, why


def review_item55(target: Path, cache: Path, plan: str, skills: Path | None, table_rows: list, block_id: dict,
                  wd_lines: list, body_text: str) -> tuple:
    """Item (55), for main and for `--review-check` alike: every row Step 6 judges takes its verdict cell and its block's
    `Adversarial:` line from its review record, word for word. Returns (recomputed, ok, fix)."""
    cell_id = lambda c: re.sub(r"[`*]", "", c[0]).strip()
    rv_order, rv_by = review_batches_read(cache, plan)
    rv_nr = review_not_run(plan)
    rv_lines: dict = {}
    for b_ in rv_order:
        for l_ in rv_by[b_]:
            rv_lines.setdefault(review_identity(l_[1], l_[3], l_[4], l_[5], l_[2]), []).append((b_, l_))
    rv_res, rv_owed = {}, []
    for b_ in rv_order:
        if b_ in rv_nr:
            continue
        rp_ = review_results(cache, b_)
        ok_r = rp_.is_file() and review_parse(read(rp_))[2] is not None and review_gate(target, cache, plan, skills, rp_)[0] if skills else False
        if not ok_r:
            rv_owed.append(b_)
            continue
        for r_ in review_parse(read(rp_))[1]:
            rv_res[(b_, r_["Finding"].split(" | ")[0].strip())] = r_
    rv_used: dict = {}
    n_rev = n_nr = n_nob = 0
    bad55 = []
    sd55 = join55 = None
    nsp = lambda s_: " ".join(re.sub(r"[`*]", "", s_ or "").split())
    for c_, sev_ in review_scope(plan, table_rows, review_records(cache), cache):
        ident_ = review_identity(c_[0], c_[2], c_[3], sev_, c_[1])
        k_ = rv_used.get(ident_, 0); rv_used[ident_] = k_ + 1
        hits_ = rv_lines.get(ident_) or []
        hit_ = hits_[k_] if k_ < len(hits_) else None
        adv_ = adversarial(block_id.get(c_[6].upper(), "")) or ""
        if hit_ is None:
            if sd55 is None:
                sd55 = review_standing(target, plan); join55 = review_join_ids(plan, cache) if sd55 else set()
            k55 = (canon(rel(re.sub(r"[`*]", "", c_[2]).strip())), re.sub(r"[`*]", "", c_[3]).strip())
            if k55 in sd55 and nsp(c_[5]).startswith(("DOWNGRADED", "DISPUTED")) and c_[6].upper() in join55:
                # a row a merge undone returned to the body at a sink and class whose earlier verdict stands starts with
                # that verdict, as the cut reads it, until the supplementary batch judges it; its block says so
                want_c, want_l = c_[5], f"{c_[5]} — not reviewed (no review batch holds this row)"
            else:
                want_c, want_l = "not reviewed", "not reviewed (no review batch holds this row)"
            n_nob += 1
        elif hit_[0] in rv_nr:
            want_c, want_l = "not reviewed", f"not reviewed (review {hit_[0]} did not complete)"; n_nr += 1
        elif hit_[0] in rv_owed:
            bad55.append(f"`{cell_id(c_)}`: review `{hit_[0]}` is owed — no sealed review file passing `--review-gate`")
            continue
        else:
            r_ = rv_res.get((hit_[0], hit_[1][0]))
            want_c = r_["Verdict cell"] if r_ else ""
            want_l = f"{want_c} — {r_['Rationale']}" if r_ else ""
            n_rev += 1
            if want_c.startswith("WITHDRAWN — "):
                bad55.append(f"`{cell_id(c_)}`: review `{hit_[1][0]}` withdrew it — its row reads `withdrawn`, its cell `n/a`")
                continue
        if nsp(c_[5]) != nsp(want_c):
            bad55.append(f"`{cell_id(c_)}`'s verdict cell reads `{c_[5][:50]}` where its review gives `{want_c[:50]}`")
        elif nsp(adv_) != nsp(want_l):
            bad55.append(f"`{c_[6]}`'s `Adversarial:` line reads `{adv_[:60]}` where its review gives `{want_l[:60]}`")
    n_wd = 0
    for (b_, rid_), r_ in rv_res.items():
        if not r_["Verdict cell"].startswith("WITHDRAWN — "):
            continue
        l_ = next((x_ for x_ in rv_by[b_] if x_[0] == rid_), None)
        if not l_:
            continue
        n_wd += 1
        ident_ = review_identity(l_[1], l_[3], l_[4], l_[5], l_[2])
        wrows_ = [c for c in table_rows if c[4].lower() == "withdrawn" and review_identity(c[0], c[2], c[3], l_[5], c[1]) == ident_]
        guard_ = nsp(r_["Verdict cell"][len("WITHDRAWN — "):].split(": ")[0])
        if not wrows_ or nsp(wrows_[0][5]).lower() not in ("n/a", "na"):
            bad55.append(f"`{l_[1]}`: its review `{rid_}` withdrew it — its row reads `withdrawn` and its cell `n/a`")
        elif not any(n_.upper() == re.sub(r"[`*]", "", l_[1]).strip().upper() and guard_ in nsp(why_) for n_, why_ in wd_lines):
            bad55.append(f"`{l_[1]}`: its appendix line reads `withdrawn: {l_[1]} — Step 6: {guard_}: …`, the guard its review cites")
    n_wj, fix_wj = 0, ""
    if writer_verdict_on(plan):
        # a `promoted` row no record holds is in no batch: the writer judges it (a full-scan-loop row under another cell is
        # item (31)'s to set right first), and at a severity adv= covers it carries the writer's verdict and its line
        recs_wj, adv_wj, cl_wj, wj55 = review_records(cache), review_adv(plan), review_mode(plan) == "cl", []
        for c_ in table_rows:
            if c_[4].lower() != "promoted" or review_record_of(c_, recs_wj) is not None:
                continue
            m_wj = None if cl_wj else PROMOTED_EXACT.match(cell_id(c_))
            if not cl_wj and not (m_wj and (cache / f"deep-{m_wj.group(1)}-{m_wj.group(2)}-results.md").is_file()):
                continue
            b_wj = block_id.get(c_[6].upper(), "")
            h_wj = RECORD_RX.match(b_wj) if b_wj else None
            if not h_wj or rv_sev(h_wj.group(1)) not in adv_wj:
                continue
            cell_wj, line_wj = nsp(c_[5]), nsp(adversarial(b_wj))
            if not (cell_wj.startswith(("STANDING", "DOWNGRADED", "DISPUTED")) and line_wj.startswith(cell_wj + " — ")):
                wj55.append(f"`{c_[6]}` ({cell_id(c_)}, {rv_sev(h_wj.group(1)).title()})")
        n_wj = len(wj55)
        if wj55:
            fix_wj = (f"{n_wj} promoted rows no record holds carry no verdict — " + ", ".join(wj55[:4])
                         + (" …" if n_wj > 4 else "") + ": no batch judges such a row, the writer does, as Step 6 directs — "
                         "its cell `STANDING`, `DOWNGRADED — <reason>` or `DISPUTED — <reason>` and its block's `Adversarial:` "
                         "line `<that cell> — <rationale>`, never `not reviewed`, `n/a` or `—`; a downgrade moves its block as "
                         "any does, and a row the writer withdraws is `withdrawn` as any promoted row Step 6 withdraws")
    nr_total = n_nr + n_nob
    u22 = review_uncut22(cache, plan, n_nob)
    if u22:
        # from REVIEW22_FROM: a row no batch holds is `not reviewed` only once both supplementary batches are spent; before
        # that the cut owes it a review, which the session runs — a writer or a repair never does
        bad55.insert(0, f"{u22} rows Step 6 judges sit in no batch while a supplementary cut remains — the session, never a "
                        "writer or a repair, runs `python3 .llm-sast-scanner-cache/recheck.py --review-pending cut`, starts each "
                        "prompt it names, then the writer with `send part B:`")
    summ_m55 = re.search(r"^## Executive Summary\s*$", body_text, re.M | re.I)
    summ55 = body_text[summ_m55.end():].split("\n## ", 1)[0] if summ_m55 else ""
    if nr_total and not re.search(rf"\b{nr_total}\b[^\n]*\bnot reviewed\b|\bnot reviewed\b[^\n]*\b{nr_total}\b", summ55, re.I):
        bad55.append(f"the Executive Summary names the {nr_total} findings not reviewed")
    if not review_cut(cache, plan):
        bad55.insert(0, "no review batches: STEP 3 part A runs `--review-batches` before any verdict")
    n_prom = sum(1 for c in table_rows if c[4].lower() == "promoted" and review_record_of(c, review_records(cache)) is None)
    fix55 = ("each row Step 6 judges takes its verdict cell and its block's `Adversarial:` line from its review record "
             "word for word — `<Verdict cell>` and `<Verdict cell> — <Rationale>` — a reviewed line is never edited, "
             "a row whose review fails is reviewed again (`--review-pending`): " + "; ".join(bad55[:3])
             + (" …" if len(bad55) > 3 else "")) if bad55 else None
    fix55 = "; ".join(x_ for x_ in (fix_wj, fix55) if x_) or None
    return (f"batches {len(rv_order)} | rows reviewed {n_rev} | not reviewed {nr_total} (batches not run "
     f"{n_nr}, rows no batch holds {n_nob}) | owed batches {len(rv_owed)} | withdrawn by review {n_wd} | "
     f"promoted rows judged by the writer {n_prom}" + (f" | promoted rows the writer left unjudged {n_wj}" if n_wj else "")
     + f" | off their review {len(bad55)}", not bad55 and not n_wj, fix55)


def review_skill(plan: str) -> str:
    """The skill a run's review prompts name: the one its plan's `wrapper:` row runs."""
    return "llm-sast-scanner-convergence-loop" if review_mode(plan) == "cl" else "llm-sast-scanner-full-scan-loop"


def review_check(target: Path, cache: Path, plan: str, skills: Path) -> tuple:
    """`--review-check`: the check a convergence-loop parallel run gets once part B has written its report — item (55)
    over the newest report the run wrote, and the coverage that keeps Step 6 with the dispatched reviews: every lens record
    has a table row, every `body` row names a record, every finding block in the report is a table row's. Returns
    (lines, ok)."""
    lines, bad = [], []
    st = review_started(plan)
    names = re.findall(r"^report:\s*(" + REPORT_TOKEN + r")", plan, re.M)
    if not names:  # no `report:` row: the newest report named for a time at or after this run's start
        cands = sorted((n.name for n in target.glob("*sast_report-*.md") if not n.name.endswith(".grouped.md")), key=report_key)
        names = [n for n in cands if (re.search(r"\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2}", n) or [""])[0] >= st] if st else []
        names = [n for n in names if re.search(r"\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2}", n) and re.search(r"\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2}", n).group(0) >= st]
    report = read(target / names[-1]) if names else ""
    if not report:
        lines.append("recheck: report absent — no report named in a `report:` row or for a time after this run's `started:`")
        return lines + ["recheck: mismatches 1 — report"], False
    body_text = report.split("\n## Appendix", 1)[0]
    appendix = report[len(body_text):]
    blocks = [b for b in re.split(r"\n(?=(?:#+ )?\[(?i:CRITICAL|HIGH|MEDIUM|LOW|INFO[A-Z]*)\] VULN-)", body_text) if RECORD_RX.match(b)]
    block_id = {RECORD_RX.match(b).group(2).upper(): b for b in blocks}
    table_rows = review_table(cache)
    wd_lines = [(re.sub(r"[`*]", "", n_).rstrip(":;,."), why) for n_, why in re.findall(
        r"(?im)^\s*`?(?:>\s*)*(?:[-*+]|\d+[.)])?\s*\**withdrawn\**:?\**\s*\**`?([a-z][a-z-]*/(?:p\d+/)?[^`*\s—–]+)`?\**\s*(?:—|–|--|-)?\s*(.*)$", appendix)]
    d55, ok55, fx55 = review_item55(target, cache, plan, skills, table_rows, block_id, wd_lines, body_text)
    lines.append(f"recheck: adversarial reviews {d55}" + (f" | fix: {fx55}" if fx55 and not ok55 else ""))
    if not ok55:
        bad.append("adversarial reviews")
    recs = review_records(cache)
    named = {re.sub(r"[`*]", "", c[0]).strip().upper() for c in table_rows}
    no_row = sorted(k for k in recs if k not in named)
    no_rec = [c for c in table_rows if c[4].lower() == "body" and review_record_of(c, recs) is None]
    row_ids = {c[6].upper() for c in table_rows if c[4].lower() in ("body", "promoted")}
    no_tbl = sorted(b for b in block_id if b not in row_ids)
    ok_c = not (no_row or no_rec or no_tbl)
    fix_c = "; ".join(x for x in (
        f"lens records with no table row: {', '.join(no_row[:4])}" if no_row else "",
        f"`body` rows naming no lens record: {', '.join(re.sub(r'[`*]', '', c[0]) for c in no_rec[:4])}" if no_rec else "",
        f"report blocks no `body` or `promoted` row names: {', '.join(no_tbl[:4])}" if no_tbl else "") if x)
    lines.append(f"recheck: review coverage records {len(recs)} | table rows {len(table_rows)} | records with no row {len(no_row)} | "
                 f"body rows naming no record {len(no_rec)} | report blocks with no row {len(no_tbl)}" + (f" | fix: {fix_c}" if fix_c else ""))
    if not ok_c:
        bad.append("review coverage")
    last = next((l.strip() for l in reversed(report.splitlines()) if l.strip()), "")
    sent_ok = last == "<!-- LLM-SAST-COMPLETE -->"
    lines.append("recheck: sentinel " + ("present" if sent_ok else f"ABSENT (last line: {last[:60]}) | fix: the report's last line is `<!-- LLM-SAST-COMPLETE -->`, appended once it is fully written"))
    if not sent_ok:
        bad.append("sentinel")
    lines.append(f"recheck: mismatches {len(bad)}" + (f" — {', '.join(bad)}" if bad else ""))
    return lines, not bad


def review_set_target(tgt: Path) -> None:
    global TARGET_PREFIX
    TARGET_PREFIX = str(tgt) + "/"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--target", default=".", help="target directory (default: cwd)")
    ap.add_argument("--report", help="report file name (default: the scan plan's last `report:` row)")
    ap.add_argument("--previous", help="newest earlier report (default: last file of `earlier-reports:`)")
    ap.add_argument("--skills", help="skills directory holding the three skills")
    ap.add_argument("--shipped", help="path of the skill's own recheck.py (default: <skills>/llm-sast-scanner-full-scan-loop/recheck.py)")
    ap.add_argument("--gate", nargs="?", const="all", help="STEP 2: print the `gate:` line of every worker file (or of one `<lens>/p<n>`) as the gate rule computes it, and exit (0 all pass, 1 any fails)")
    ap.add_argument("--contracts", action="store_true", help="STEP 1: print the `contracts checked: <k>/<n>` line over every lens contract, and exit (0 all pass, 1 any fails)")
    ap.add_argument("--roster", type=int, metavar="K", help="STEP 2: print wave K's pairs from its roster line — the batch to send — and the first attempts recorded in it")
    ap.add_argument("--prompt", metavar="FILE", help="STEP 3: check a writer's or a repair's prompt file for the Writer self-check paragraph, print `ok` and the `send:` line it is started with, and exit (0 ok, 1 not)")
    ap.add_argument("--paths", nargs="+", metavar=("FILE", "PAIR"), help="STEP 2: test every path a worker prompt file names (the output path against `<lens>/p<n>`), print `paths <k>/<m>` and, when all pass, the `send:` line the worker is started with, and exit (0 all exist, 1 not)")
    ap.add_argument("--record", action="store_true", help="STEP 3, the session only: append this set to the scan plan — the recorded set; a run without it reads and records nothing")
    ap.add_argument("--checks", action="store_true", help="STEP 1: print the `checks:` line the scan plan must carry, from its entry list and the partition manifests, and exit (0 pass, 1 failed)")
    ap.add_argument("--partitions", nargs="?", const="", metavar="P", help="STEP 1: print the `partition count:` row — N source partitions and the lockfile partitions, from scope-manifest.txt — each lockfile partition's rows and the ranges of every source file over the cap; with `p<k>` print lockfile partition k's manifest; exit (0, 1 not a lockfile partition, 2 no scope manifest)")
    ap.add_argument("--overlaps", action="store_true", help="STEP 2: print one `overlap:` line for each sink a record's `Also at:` line names that another worker file's record holds as its own `File:` sink at one class and entry point, then `overlaps: <n>` and the grouping workers, and exit (0 none, 1 any — a list to read, not a failure — 2 no worker files or no skills directory)")
    ap.add_argument("--duplicates", action="store_true", help="STEP 3: print every pair of table rows item (48) asks the writer to judge — kind, worker records, VULN ids, worker severities, classes, sinks, whether each key is a ledger row of the pre-write copy, entry points and the answer written — and exit")
    ap.add_argument("--ledger-slice", nargs="+", metavar="LENS P", help="STEP 2a: print the ledger sinks worker `<lens> p<n>` owns — each ledger sink of a partition is one lens's — with the entry points the newest earlier report already names at each; `all` prints every worker's count")
    ap.add_argument("--step2a", action="store_true", help="STEP 3: print the ledger sink caller enumeration's entry points — per ledger sink and class, each table row's entry point `previously reported` or `newly traced` against the newest earlier report's records at that sink and class, matched by entry_same (a shared file name or plain word never decides), and each earlier entry point no row names `prior report only` — then `new entry points: <n>`, and exit")
    ap.add_argument("--needs-context", action="store_true", help="STEP 3: print every worker-file line outside a finding record that names a NEEDS CONTEXT judgement — `<lens>/p<n>:<line>`, its text, and the report's `needs context:` answer if it has one — the lines item (49) asks the writer to answer, and exit 0 (2 with no worker files)")
    ap.add_argument("--found-late", action="store_true", help="STEP 3: print the found-late count — the files holding a ledger key this run added, at a body, promoted or merged row's sink, and no row of the pre-write copy's ledger — and each file, marked when `## Hotspots` holds no row for it (0 printed; 2 no copy)")
    ap.add_argument("--severity-changes", action="store_true", help="STEP 3: print the `risk:` line's two counts — the new Critical/High keys and the keys raised to Critical/High — then every body key whose final severity differs from the one the newest earlier report holding it gave, and exit (0; a report the plan names is read as it stands)")
    ap.add_argument("--ledger-start", action="store_true", help="STEP 1: print the `ledger rows at start:` row, counted in the pre-write copy the plan's `started:` row names, and exit (0 counted; 2 no copy, a plan past STEP 1, or a copy whose ledger rows differ in number from the memory's)")
    ap.add_argument("--review-batches", action="store_true", help="STEP 3 part A: cut the rows Step 6 judges into review batches — `reviews/batches.md` and one prompt per batch under `reviews/prompts/` — print `review batches: …`, and exit")
    ap.add_argument("--review-pending", nargs="?", const="", metavar="cut", help="STEP 3: print `review: inactive | no batches | owed <n> | uncut <n> | complete` and one `review pending: <prompt file> — <why>` line per batch still owed, and exit; `cut` also cuts the one supplementary batch of in-scope rows no batch holds")
    ap.add_argument("--merge-identity", action="store_true", help="STEP 3, run by --review-batches before it cuts: print one `merge identity: <row> | <kept VULN id> | <fix>` line per `merged` row no line written later can allow — item (4)'s reading with no report yet — then `merge identities: <n>`, and exit")
    ap.add_argument("--review-check", action="store_true", help="convergence-loop's parallel mode, after part B: item (55) and the review coverage of its report — print the lines and exit (0 ok, 1 not)")
    ap.add_argument("--review-gate", metavar="FILE", help="a review worker's check of its file before its last line: print `review gate: ok`, or each failure, and exit (0 ok, 1 not)")
    ap.add_argument("--review-not-run", nargs=2, metavar=("BATCH", "WHY"), help="STEP 3, the session: record a batch still owed after its third start as `review not run: <batch> — <why>` in the scan plan, and exit")
    args = ap.parse_args()
    other_mode = next((f"--{n}" for n in ("contracts", "prompt", "paths", "roster", "gate", "ledger-start", "checks", "partitions", "duplicates", "merge-identity", "needs-context", "step2a", "ledger-slice", "overlaps", "review-batches", "review-pending", "review-gate", "review-not-run", "review-check", "severity-changes")
                       if getattr(args, n.replace("-", "_"), None) is not None and getattr(args, n.replace("-", "_"), None) is not False), None)  # `--roster 0` is a mode too
    if args.record and other_mode:
        sys.stderr.write(f"recorded: nothing — --record records a plain recheck set, and this run is {other_mode}\n")
    RECORD["on"] = bool(args.record) and not other_mode
    if RECORD["on"] and os.environ.get("SAST_WRITER_START"):
        # a session that starts its writer with SAST_WRITER_START set records the set itself once the writer returns: a
        # writer's `--record` is read as the plain run the self-check asks for, and nothing enters the plan
        sys.stderr.write("recorded: nothing — this is a writer's start (SAST_WRITER_START is set): the session records the set "
                         "after the writer returns; the set below is a plain run\n")
        RECORD["on"] = False
    RECORD["plan"] = Path(args.target).resolve() / ".llm-sast-scanner-cache" / "scan-plan.md"
    if args.contracts or args.prompt:
        tgt = Path(args.target).resolve()
        skills_c = find_skills(args.skills, args.shipped)
        if not skills_c:
            print(f"{'contracts' if args.contracts else 'prompt'}: error — skills directory not found (pass --skills <dir>); nothing checked")
            return 2
        if args.contracts:
            ok_c, lines_c = contract_lines(tgt / ".llm-sast-scanner-cache", read(tgt / ".llm-sast-scanner-cache" / "scan-plan.md"), skills_c)
        else:
            pp = Path(args.prompt)
            ok_c, lines_c = prompt_lines(pp if pp.is_absolute() else tgt / pp, skills_c, tgt / ".llm-sast-scanner-cache")
        print("\n".join(lines_c))
        return 0 if ok_c else 1
    if args.review_batches or args.review_pending is not None or args.review_gate or args.review_not_run or args.review_check:
        tgt = Path(args.target).resolve(); review_set_target(tgt)
        cache_r = tgt / ".llm-sast-scanner-cache"; plan_r = read(cache_r / "scan-plan.md")
        skills_r = find_skills(args.skills, args.shipped)
        if not skills_r:
            print("review: error — skills directory not found (pass --skills <dir>); nothing done")
            return 2
        if args.review_gate:
            gp = Path(args.review_gate); gp = gp if gp.is_absolute() else tgt / gp
            ok_g, fails_g = review_gate(tgt, cache_r, plan_r, skills_r, gp)
            print("review gate: ok" if ok_g else f"review gate: {len(fails_g)} to correct")
            for f_ in fails_g:
                print(f"  - {f_}")
            return 0 if ok_g else 1
        if not review_active(plan_r):
            print("review: inactive — this plan predates the Review fan-out: Step 6 runs as before it")
            return 0
        if args.review_check:
            if review_mode(plan_r) != "cl":
                print("review check: error — `--review-check` is convergence-loop's; a full-scan-loop plan's check is the recheck itself")
                return 2
            lines_k, ok_k = review_check(tgt, cache_r, plan_r, skills_r)
            print("\n".join(lines_k))
            return 0 if ok_k else 1
        if args.review_batches:
            lines_b, rc_b = review_write_batches(tgt, cache_r, plan_r, skills_r)
            print("\n".join(lines_b))
            return rc_b
        if args.review_not_run:
            bid_, why_ = args.review_not_run
            order_, _ = review_batches_read(cache_r, plan_r)
            if bid_ not in order_:
                print(f"review not run: error — `{bid_}` is no batch of `reviews/batches.md`; nothing recorded")
                return 2
            with open(cache_r / "scan-plan.md", "a", encoding="utf-8") as fh_:
                fh_.write(f"review not run: {bid_} — {' '.join(why_.split())}\n")
            print(f"recorded: review not run: {bid_} — {' '.join(why_.split())}")
            return 0
        state_, owed_, why_ = review_state(tgt, cache_r, plan_r, skills_r, cut_supplementary=(args.review_pending == "cut"))
        print(f"review: {state_}" + (f" {len(owed_)}" if state_ == "owed" else "") + (f" — {why_['refused']}" if state_ == "refused" else "")
              + (f" {why_['uncut']}" if state_ == "uncut" else ""))
        if state_ == "uncut":
            nxt_ = "start the write-up once more" if review_mode(plan_r) == "cl" else "start the writer once more with `send part B:`"
            print(f"review uncut: {why_['uncut']} row(s) Step 6 judges that no batch holds — run `python3 .llm-sast-scanner-cache/recheck.py "
                  f"--review-pending cut`, start the batch it names, then {nxt_}")
        for pp_ in owed_:
            b_ = re.match(r"review-([rs]\d+)\.md$", pp_.name).group(1)
            print(f"review pending: {pp_} — {why_.get(b_, 'owed')}")
        return 0
    if args.found_late:
        # the writer's count for the maturity line, the run line and `## Hotspots`: computed, never read from a run line
        tgt_f = Path(args.target).resolve()
        review_set_target(tgt_f)
        cache_f = tgt_f / ".llm-sast-scanner-cache"
        row_f = row(read(cache_f / "scan-plan.md"), "started:")
        st_f = re.search(r"\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2}", row_f or "")
        st_f = st_f.group(0) if st_f else ((row_f or "").split() or [None])[0]
        cp_f = cache_f / f"project-memory.md.pre-write-{st_f}" if st_f else None
        if not cp_f or not cp_f.exists():
            print("found-late: error — no `project-memory.md.pre-write-<started>` for the plan's `started:` row; nothing counted")
            return 2
        sk_f = find_skills(args.skills, args.shipped)
        stems_f = {q.stem for q in (sk_f / "llm-sast-scanner" / "references").glob("*.md")} if sk_f else set()
        mem_f = read(cache_f / "project-memory.md")
        files_f = found_late_files(mem_f, read(cp_f), stems_f, finding_sinks(read(cache_f / "disposition-table.md")))
        cells_f = hotspot_cells(mem_f)
        print(f"found-late: {len(files_f)} — files holding a ledger key this run added at a body, promoted or merged row's sink, and no row of {cp_f.name}'s ledger"
              + ("" if re.search(r"^(?:run |earlier runs:)", read(cp_f), re.M) else " (a first run: the copy holds no run line)"))
        for f_ in files_f:
            print(f"found-late file: {f_}" + ("" if in_hotspots(f_, cells_f) else " — no `## Hotspots` row"))
        return 0
    if args.ledger_slice:
        rc_l, ll_ = ledger_slice_lines(Path(args.target).resolve(), args.ledger_slice)
        print("\n".join(ll_))
        return rc_l
    if args.step2a:
        rc_s, ls_ = step2a_lines(Path(args.target).resolve())
        print("\n".join(ls_))
        return rc_s
    if args.needs_context:
        # the writer's worklist for item (49): every NEEDS CONTEXT line of the worker files, with its answer so far
        tgt = Path(args.target).resolve()
        wf_ = sorted((tgt / ".llm-sast-scanner-cache").glob("deep-*-results.md"))
        if not wf_:
            print("needs-context: error — no worker files (`.llm-sast-scanner-cache/deep-*-results.md`) under the target; nothing listed")
            return 2
        rn_ = args.report or (re.findall(r"^report:\s*(" + REPORT_TOKEN + r")", read(tgt / ".llm-sast-scanner-cache" / "scan-plan.md"), re.M) or [None])[-1]
        try:
            rp_ = tgt / rn_ if rn_ else None
            ok_r = bool(rp_ and rp_.is_file() and os.access(rp_, os.R_OK))
        except (OSError, ValueError):
            ok_r = False
        ans_ = nc_answers(nc_section(read(rp_))) if ok_r else {}
        nl_ = nc_lines(wf_)
        for pair_, n_, l_ in nl_:
            got_ = ans_.get((pair_.lower(), n_), [])
            mk_ = NC_RX.search(l_)
            at_ = mk_.start() if mk_ else 0  # an `[UNVERIFIABLE]` heading may hold no marker words
            show_ = l_[:300] + (" …" if len(l_) > 300 else "") if at_ < 200 else f"{l_[:120]} … {l_[at_ - 120:at_ + 160]}{' …' if len(l_) > at_ + 160 else ''}"
            print(f"needs context line: {pair_}:{n_} — {show_} | answer: "
                  + (got_[0][:80] if len(got_) == 1 else ("none" if not got_ else f"{len(got_)} lines")))
        note_ = "" if ok_r else ((f" | report {rn_[:80]} absent or unreadable" if rn_ else " | no `report:` row in the plan") + ": every answer reads none")
        print(f"needs context lines: {len(nl_)} to answer{note_}")
        return 0
    if args.paths:
        tgt = Path(args.target).resolve()
        if len(args.paths) != 2 or not re.fullmatch(r"[a-z][a-z-]*/p\d+", args.paths[1]):  # the pair names the output file tested
            print(f"paths: error — call it as `--paths FILE <lens>/p<n>` (got {' '.join(args.paths[1:])!r}); nothing checked")
            return 2
        pf = Path(args.paths[0])
        ok_p, lines_p = paths_lines(pf if pf.is_absolute() else tgt / pf, tgt, args.paths[1] if len(args.paths) > 1 else None, find_skills(args.skills, args.shipped))
        print("\n".join(lines_p))
        return 0 if ok_p else 1
    if args.roster is not None:
        tgt = Path(args.target).resolve()
        ok_r, lines_r = roster_lines(read(tgt / ".llm-sast-scanner-cache" / "scan-plan.md"), args.roster, tgt / ".llm-sast-scanner-cache")
        print("\n".join(lines_r))
        return 0 if ok_r else 1
    if args.gate:
        tgt = Path(args.target).resolve()
        skills_g = find_skills(args.skills, args.shipped)
        if not skills_g:
            # without the frontmatters and the reference files every header and every reference would read as a fail
            print("gate: error — skills directory not found (pass --skills <dir>); no gate line computed")
            return 2
        ok_g, lines_g = gate_lines(tgt, tgt / ".llm-sast-scanner-cache", read(tgt / ".llm-sast-scanner-cache" / "scan-plan.md"), skills_g, args.gate)
        print("\n".join(lines_g) if lines_g else f"gate: no worker file for {args.gate}")
        # the lines `long lines <n>` counts, named on stderr so the line recorded from stdout stays the gate line: a
        # character count (`wc -L`) misses lines under 2,000 characters that em dashes take over the limit
        for l_g in lines_g:
            m_g = re.match(r"^gate: ([a-z-]+)/(p\d+) — .* \| long lines (\d+)(?: \| groups (\d+)/(\d+))?$", l_g)
            if m_g and int(m_g.group(3)) > 0:
                f_g = tgt / ".llm-sast-scanner-cache" / f"deep-{m_g.group(1)}-{m_g.group(2)}-results.md"
                ll_g = long_text_lines(read(f_g))
                print(f"long lines in {f_g.name}: " + ", ".join(f"line {n_} ({b_} bytes)" for n_, b_ in ll_g[:12])
                      + (f" … and {len(ll_g) - 12} more" if len(ll_g) > 12 else ""), file=sys.stderr)
            if m_g and m_g.group(4) is not None and int(m_g.group(4)) < int(m_g.group(5)):
                # the `Also at:` sinks `groups` counts, named on stderr as the long lines are
                f_g = tgt / ".llm-sast-scanner-cache" / f"deep-{m_g.group(1)}-{m_g.group(2)}-results.md"
                plan_g = read(tgt / ".llm-sast-scanner-cache" / "scan-plan.md")
                roots_g = tuple(sorted({r_ for r_ in ((corrected_str(plan_g, "target:") or "").rstrip("/"), str(tgt)) if r_}, key=len, reverse=True))
                stems_g = {q.stem for q in (skills_g / "llm-sast-scanner" / "references").glob("*.md")}
                recs_ = worker_records(read(f_g), stems_g, roots_g)
                al_ = own_sink_aliases({f_g.name: recs_}, entry_list(plan_g), False, dollar_cls(plan_g))
                by_a_: dict = {}
                for _, a_, _, o_, s_ in al_:
                    by_a_.setdefault((a_["id"], a_["line"]), []).append(f"{o_['id']}'s own sink {s_}")
                tail_g = (" — one class and entry point: the line is its own finding (a fix of its own: keep its record, take the line"
                          " off the group's `Also at:` line) or that group's (one missing check closes it: no record of its own)")
                # each grouping record once, its sinks after it, cut at a sink so the line stays under the reader's limit
                head_g, parts_g, shown_, total_ = f"groups in {f_g.name}: ", [], 0, sum(len(v_) for v_ in by_a_.values())
                fits_ = lambda ps_: len((head_g + "; ".join(ps_) + f" … and {total_} more" + tail_g).encode("utf-8")) <= LINE_LIMIT - 20
                for (aid_, aln_), own_ in by_a_.items():
                    lead_, took_ = f"{aid_} (line {aln_}) names on its `Also at:` line ", []
                    for x_ in own_:
                        if not fits_(parts_g + [lead_ + ", ".join(took_ + [x_])]):
                            break
                        took_.append(x_)
                    if took_:
                        parts_g.append(lead_ + ", ".join(took_))
                        shown_ += len(took_)
                    if len(took_) < len(own_):
                        break
                print(head_g + "; ".join(parts_g) + (f" … and {total_ - shown_} more" if total_ > shown_ else "") + tail_g, file=sys.stderr)
        return 0 if ok_g and lines_g else 1
    if args.overlaps:
        # STEP 2's last reading: a record whose `Also at:` line names another worker's record's own `File:` sink at one
        # class and entry point — the gate's `groups` field reads one file; this reads the files against each other
        tgt = Path(args.target).resolve()
        cache_o = tgt / ".llm-sast-scanner-cache"
        plan_o = read(cache_o / "scan-plan.md")
        wf_o = overlap_files(cache_o, plan_o)
        skills_o = find_skills(args.skills, args.shipped)
        if not wf_o or not skills_o:
            print("overlaps: error — " + ("no worker files (`.llm-sast-scanner-cache/deep-*-results.md`) under the target" if not wf_o else "skills directory not found (pass --skills <dir>)") + "; nothing listed")
            return 2
        roots_o = tuple(sorted({r_ for r_ in ((corrected_str(plan_o, "target:") or "").rstrip("/"), str(tgt)) if r_}, key=len, reverse=True))
        stems_o = {q.stem for q in (skills_o / "llm-sast-scanner" / "references").glob("*.md")}
        pair_o = lambda q_: re.sub(r"^deep-(.+)-(p\d+)-results\.md$", r"\1/\2", q_)
        recs_o = {q.name: worker_records(read(q), stems_o, roots_o) for q in wf_o}
        al_o = own_sink_aliases(recs_o, entry_list(plan_o), True, dollar_cls(plan_o))
        for fa_, a_, fb_, b_, s_ in al_o:
            print(f"overlap: {pair_o(fa_)}/{a_['id']} ({a_['sink']}) names {pair_o(fb_)}/{b_['id']}'s own sink {s_} on its `Also at:` line, at one class ({a_['cls']}) and entry point")
        grp_o = sorted({pair_o(fa_) for fa_, _, _, _, _ in al_o})
        print(f"overlaps: {len(al_o)}" + (f" | grouping workers {len(grp_o)} — {', '.join(grp_o)}" if al_o else ""))
        return 1 if al_o else 0
    if args.ledger_start:
        # the row STEP 1 copies: counted, never composed — one session counted the previous run's copy and wrote its count
        # over a larger ledger
        cache_l = Path(args.target).resolve() / ".llm-sast-scanner-cache"
        plan_l = read(cache_l / "scan-plan.md")
        row_l = row(plan_l, "started:")
        st_l = re.search(r"\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2}", row_l or "")
        st_l = st_l.group(0) if st_l else ((row_l or "").split() or [None])[0]  # the copy item (16) reads: the stamp, else the row's first word
        cp_l = cache_l / f"project-memory.md.pre-write-{st_l}" if st_l else None
        # a plan holding a `workers dispatched:` line is past STEP 1 — this run's at STEP 3, or the previous run's still in
        # place, whose copy is that run's ledger: counting it is the miscount this command exists to prevent
        if re.search(r"^workers dispatched:", plan_l, re.M):
            print("ledger-start: error — the plan holds a `workers dispatched:` line, so it is past STEP 1: this run's plan takes the count recheck item (16) names, appended to the row as ` → corrected <n> at <date +%Y-%m-%d_%H-%M-%S>`; the previous run's plan, still in place, is copied to `previous-run-<started>/` — write this run's scan-plan.md with its `started:` row, copy project-memory.md to `project-memory.md.pre-write-<started>`, then run this again")
            return 2
        if not cp_l or not cp_l.exists():  # as item (16) reads it: a copy that exists but cannot be read counts 0
            print("ledger-start: error — no `project-memory.md.pre-write-<started>` for the plan's `started:` row: write the plan's `started:` row, copy project-memory.md to that name (an empty file when it is absent), then run this again")
            return 2
        def ledger_n(text_: str) -> int:
            sec_ = text_.split("## Confirmed findings ledger", 1)
            return sum(1 for l_ in (sec_[1].split("\n## ", 1)[0] if len(sec_) > 1 else "").splitlines() if LEDGER_RX.match(l_.strip()))
        n_l = ledger_n(read(cp_l))
        # nothing before the dispatch adds a ledger row to project-memory.md (a first run's template holds none), so at
        # STEP 1 the copy holds the memory's ledger: one that does not is an earlier run's, its plan still in place, or was
        # made before a write it does not hold
        if ledger_n(read(cache_l / "project-memory.md")) != n_l:
            print("ledger-start: error — the copy the plan's `started:` row names holds a different number of ledger rows from project-memory.md now: the plan is an earlier run's, still in place, or the memory was written after the copy — write this run's scan-plan.md with its `started:` row, copy project-memory.md to `project-memory.md.pre-write-<started>`, then run this again")
            return 2
        # the plan's `wrapper:` row is the version every later reading gates on: a row copied from an earlier plan, or none,
        # runs this run under that version's rules (or the oldest), unseen until the end — read here, before any worker runs,
        # against this skill's own frontmatter (the file beside this script, else the skills root)
        own_v = frontmatter_version(Path(__file__).resolve().parent) if (Path(__file__).resolve().parent / "SKILL.md").is_file() else None
        if own_v is None:
            sk_l = find_skills(args.skills, args.shipped)
            own_v = frontmatter_version(sk_l / "llm-sast-scanner-full-scan-loop") if sk_l else None
        wr_l = re.search(r"llm-sast-scanner-full-scan-loop v(\d+\.\d+\.\d+)", row(plan_l, "wrapper:") or "")
        if own_v and (not wr_l or wr_l.group(1) != own_v):
            print(f"ledger-start: error — the plan's `wrapper:` row " + (f"reads v{wr_l.group(1)}" if wr_l else "is absent")
                  + f", and this skill is v{own_v}: write `wrapper: llm-sast-scanner-full-scan-loop v{own_v}` from this skill's "
                  "frontmatter — never a row copied from an earlier plan, since every later reading takes its rules from this "
                  "row — then run this again")
            return 2
        # the `previous run residual:` row is the earlier plan's last recheck line, read from its copy: one STEP 1 copied the
        # earlier plan's own `none` (a fresh run's) over the count. Read only where the copy makes the value certain — a
        # copy holding a recheck line, or one with none and a residual row of its own; a missing, legacy or later copy is
        # item (28)'s to read at the end
        if wr_l and tuple(int(x_) for x_ in wr_l.group(1).split(".")) >= RESIDUAL_FROM and st_l:
            cp_plan_l = read(cache_l / f"previous-run-{st_l}" / "scan-plan.md")
            ps_l = re.search(r"\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2}", row(cp_plan_l, "started:") or "")
            want_l = residual_of_copy(cp_plan_l, lambda t_, n_: (corrected_str(t_, n_) if row(t_, n_) is not None else None)) \
                if (cp_plan_l and ps_l and ps_l.group(0) < st_l) else None
            if want_l is not None:
                have_raw = row(plan_l, "previous run residual:")
                have_l = residual_parse(corrected_str(plan_l, "previous run residual:")) if have_raw is not None else None
                want_txt = f"{want_l[0]}" + (f" — {', '.join(sorted(want_l[1]))}" if want_l[1] else "")
                if not have_l or have_l[0] != want_l[0] or residual_items(have_l[1]) != want_l[1]:
                    print(f"ledger-start: error — the plan's `previous run residual:` row "
                          + (f"reads `{have_raw.strip()[:80]}`" if have_raw is not None else "is absent")
                          + f", and the earlier plan's last `recheck: mismatches` line (its copy in previous-run-{st_l}/) gives "
                          f"`previous run residual: {want_txt}`: replace the row with that line — never the earlier plan's own "
                          "row, whose `none` means it had no earlier plan — then run this again")
                    return 2
        # an earlier run's worker files go into previous-run-<started>/ with the plan's copy, before this plan is written, and
        # `stale worker files moved: <n>` counts them: one STEP 1 moved them and wrote no row. Read where item (16)'s reading
        # finds an earlier run in the cache — at STEP 1 every worker file there is the earlier run's
        if wr_l and tuple(int(x_) for x_ in wr_l.group(1).split(".")) >= STALE_FROM and st_l:
            import datetime
            try:
                st_ts_l = datetime.datetime.strptime(st_l, "%Y-%m-%d_%H-%M-%S").timestamp()
            except ValueError:
                st_ts_l = None
            older_l, old_l = earlier_run_marks(cache_l, st_l, st_ts_l)
            left_l = sorted(q_.name for q_ in cache_l.glob("deep-*-results.md"))
            prd_l = cache_l / f"previous-run-{st_l}"
            if older_l or old_l or left_l or earlier_in_copy_dir(prd_l):
                if left_l:
                    print(f"ledger-start: error — {len(left_l)} earlier worker file(s) are still in the cache (first `{left_l[0]}`): "
                          f"move every `deep-*-results.md` there into previous-run-{st_l}/ under its own name, write "
                          "`stale worker files moved: <n>` with the number that directory then holds, then run this again")
                    return 2
                n_st = len(list(prd_l.glob("deep-*-results.md"))) if prd_l.is_dir() else 0
                have_st = corrected(plan_l, "stale worker files moved:")
                if have_st != n_st:
                    print(f"ledger-start: error — the plan's `stale worker files moved:` row "
                          + (f"reads {have_st}" if have_st is not None else "is absent")
                          + f", and previous-run-{st_l}/ holds {n_st} earlier worker file(s): write the row "
                          f"`stale worker files moved: {n_st}` (a row written wrong is corrected by appending ` → corrected {n_st}` "
                          "to it), then run this again")
                    return 2
        # the cache is kept out of git through the repository's own .git/info/exclude (never .gitignore): in a checkout
        # where git would list it as untracked, this command writes that line itself — a runtime whose sandbox keeps the
        # model out of .git could never act on a request to write it — and names, on stderr, a file it cannot write; a
        # cache tracked on purpose, a target that is no git checkout, or a cache some other rule ignores is left as it is
        if wr_l and tuple(int(x_) for x_ in wr_l.group(1).split(".")) >= EXCLUDE_FROM:
            import subprocess
            tgt_l = Path(args.target).resolve()
            git_ = lambda *a_: subprocess.run(["git", "-C", str(tgt_l), *a_], capture_output=True, text=True)
            try:
                in_tree = git_("rev-parse", "--is-inside-work-tree").stdout.strip() == "true"
                tracked = bool(git_("ls-files", "--", ".llm-sast-scanner-cache").stdout.strip()) if in_tree else True
                ignored = git_("check-ignore", "-q", ".llm-sast-scanner-cache/scan-plan.md").returncode == 0 if in_tree else True
                gx_ = git_("rev-parse", "--git-path", "info/exclude").stdout.strip() if in_tree else ""
            except OSError:
                in_tree, tracked, ignored, gx_ = False, True, True, ""
            if in_tree and not tracked and not ignored and gx_:
                gp_ = Path(gx_) if Path(gx_).is_absolute() else tgt_l / gx_
                try:
                    gp_.parent.mkdir(parents=True, exist_ok=True)
                    old_ = gp_.read_text() if gp_.exists() else ""
                    with open(gp_, "a") as f_:
                        f_.write(("" if not old_ or old_.endswith("\n") else "\n") + ".llm-sast-scanner-cache/\n")
                except OSError as e_:
                    sys.stderr.write(f"ledger-start: note — git would list `.llm-sast-scanner-cache/` as untracked and `{gx_}` "
                                     f"could not be written here ({type(e_).__name__}): the session lists the line there "
                                     f"(never in `.gitignore`)\n")
        print(f"ledger rows at start: {n_l}")
        return 0
    if args.partitions is not None:
        tgt = Path(args.target).resolve()
        scope_p = scope_rows(tgt / ".llm-sast-scanner-cache")
        if not scope_p:
            # the row's own name: a session that copies this line gets a plan read at N partitions, which fails on it, never a
            # plan read as a cut of three
            print(f"partition count: error — {scope_error(tgt / '.llm-sast-scanner-cache')}")
            return 2
        plan_p = read(tgt / ".llm-sast-scanner-cache" / "scan-plan.md")
        if cut_version(plan_p) == 1:
            # a plan of a wrapper before 2.26.14: the cut that version prints, so a resumed or repaired run keeps its own
            pp = partition_plan(scope_p)
            n_p, k_p = pp["N"], pp["K"]
            if args.partitions:
                m_p = re.fullmatch(r"p(\d+)", args.partitions.strip())
                k_ = int(m_p.group(1)) if m_p else 0
                if not n_p < k_ <= n_p + k_p:
                    print(f"partitions: {args.partitions} is no lockfile partition — " + (f"the lockfile partitions are p{n_p + 1}–p{n_p + k_p}" if k_p > 1 else f"the lockfile partition is p{n_p + 1}" if k_p else "this scope holds no lock file")
                          + f"; p1–p{n_p} are the source partitions, which the cut writes")
                    return 1
                rows_p = pp["lock"][k_ - n_p - 1]
                print(f"# partition: p{k_} (lockfile)\n{LOCK_READ_NOTE}\n# files: {len(rows_p)}\n# lines: {sum(n_ for n_, _ in rows_p)}")
                for n_, name_ in rows_p:
                    print(f"{n_}\t{name_}")
                return 0
            print(f"partition count: {pp['row']}")
            for i_, rows_p in enumerate(pp["lock"]):
                for n_, name_ in rows_p:
                    print(f"lockfile p{n_p + i_ + 1}: {n_}\t{name_}")
            for path_, rs_ in sorted(pp["ranges"].items()):
                for a_, b_ in rs_:
                    print(f"range: {b_ - a_ + 1}\t{path_}:{a_}-{b_}")
            return 0
        _, lsrc_p = lens_set(plan_p)
        if lsrc_p in (NO_ADDED, NO_ADDED_ROW) or lsrc_p.startswith("an `added lenses:` row read as no list"):
            # the browser partitions follow the lens set: a cut printed before it is chosen is a cut without them
            print(f"partition count: error — this run's scan-plan.md names no added lens ({lsrc_p}): write the derivation table and "
                  "the `base lenses:` and `added lenses:` rows first, then run `--partitions`")
            return 2
        pp = partition_plan_v2(scope_p, plan_p, tgt)
        n_p, mech_p = pp["N"], pp["mech"]
        if pp["bad_manifests"]:
            bad_p = [b_ if len(b_) <= 120 else b_[:120] + "…" for b_ in pp["bad_manifests"]]
            print(f"partition count: error — the browser derivation row names {_few(bad_p)}, no scope row: "
                  "correct its `dependency signals` cell to the manifests the scope holds, then run `--partitions` again")
            return 2
        owned_p = pp.get("src_cut") is not None
        if args.partitions and args.partitions.strip() == "entries" and owned_p:
            # the entry list with each line's partition column the command's cut gives it — the file's partition, or the
            # range's that holds the line; a line no source partition holds keeps its column, for --checks to name
            home_ = {nm_: k_i for k_i, rows_k in enumerate(pp["src_cut"], start=1) for _, nm_ in rows_k}
            ranges_ = {}
            for nm_, k_i in home_.items():
                mr_ = re.fullmatch(r"(.+):(\d+)-(\d+)", nm_)
                if mr_ and mr_.group(1) in pp["ranges"]:
                    ranges_.setdefault(mr_.group(1), []).append((int(mr_.group(2)), int(mr_.group(3)), k_i))
            # the section as the plan holds it: its heading line, then its lines to the next `## ` heading, trailing blank
            # lines aside — so writing the output back and running the command again prints the same section
            m_h = re.search(r"(?m)^## Entry points[^\n]*$", plan_p)
            sec_lines = (plan_p[m_h.end():].split("\n## ", 1)[0].split("\n")[1:] if m_h else [])
            while sec_lines and not sec_lines[-1].strip():
                sec_lines.pop()
            print(m_h.group(0) if m_h else "## Entry points")
            for l_ in sec_lines:
                if not ENTRY_N_RX.match(l_):
                    print(l_)  # a line the list's form does not read (a header, a note) goes through as written
                    continue
                loc_ = l_.split(" | ", 1)[0].strip().lstrip("|").strip().strip("`")
                lm_ = re.search(r":(\d+)(?:-\d+)?$", loc_)
                path_, ln_ = npath(re.sub(r":\d+(?:-\d+)?$", "", loc_)), (int(lm_.group(1)) if lm_ else None)
                k_e = next((kk for a_, b_, kk in ranges_.get(path_, []) if ln_ is not None and a_ <= ln_ <= b_), home_.get(path_))
                if k_e is None:
                    print(l_)  # in no source partition: kept as written, for --checks to name
                    continue
                cells_ = [c_.strip() for c_ in l_.strip().strip("|").split(" | ")]
                # the partition column last: an earlier partition cell after the name dropped, any other cell kept
                # the partition column last: on a line of four cells or more, earlier partition cells after the name
                # dropped, the name kept whatever it reads; on a three-cell line its last cell dropped only when it reads
                # `p<n>` (or `p?`), the form only a partition column takes
                if len(cells_) >= 4:
                    cells_ = cells_[:3] + [c_ for c_ in cells_[3:] if not re.fullmatch(r"p?(\d+|\?)", c_)] + [f"p{k_e}"]
                else:
                    cells_ = [c_ for i_, c_ in enumerate(cells_) if not (i_ == 2 and re.fullmatch(r"p(\d+|\?)", c_))] + [f"p{k_e}"]
                print(" | ".join(cells_))
            return 0
        if args.partitions:
            m_p = re.fullmatch(r"p(\d+)", args.partitions.strip())
            k_ = int(m_p.group(1)) if m_p else 0
            if owned_p and 1 <= k_ <= n_p:
                print(source_manifest(pp, k_), end="")
                return 0
            if not n_p < k_ <= n_p + len(mech_p):
                if owned_p:
                    print(f"partitions: {args.partitions} is none of the partitions this command writes — those are p1–p{n_p + len(mech_p)}, "
                          "and `entries` prints the entry list's partition column")
                    return 1
                print(f"partitions: {args.partitions} is none of the partitions this command writes — "
                      + (f"those are p{n_p + 1}–p{n_p + len(mech_p)}" if len(mech_p) > 1 else f"that is p{n_p + 1}" if mech_p else "this scope needs none")
                      + f"; p1–p{n_p} are the source partitions, which the cut writes")
                return 1
            kind_, rows_p = mech_p[k_ - n_p - 1]
            print(f"# partition: p{k_} ({kind_})\n{KIND_NOTE[kind_]}\n# files: {len(rows_p)}\n# lines: {sum(n_ for n_, _ in rows_p)}")
            for l_ in long_notes(pp, rows_p):
                print(l_)
            for n_, name_ in rows_p:
                print(f"{n_}\t{name_}")
            return 0
        print(f"partition count: {pp['row']}")
        print(f"families chosen: {', '.join(pp['families']) or 'none'} (lens set from {pp['lens_src']})")
        if "browser" in pp["families"]:
            f_n, f_l = pp["family"]["browser"]
            if not f_n:
                print("browser family: none — the family holds no file: no browser partitions, browser reads every source partition")
            elif pp["wide"].get("browser"):
                print(f"browser family: {f_n} file{'s' if f_n != 1 else ''}, {f_l} lines — they pack into {pp['wide']['browser']} partitions, as many as "
                      f"the {pp['N']} source partitions or more: no browser partitions, browser reads every source partition")
            else:
                k_b = pp["counts"]["browser"]
                print(f"browser family: {f_n} file{'s' if f_n != 1 else ''}, {f_l} lines in {k_b} partition{'s' if k_b != 1 else ''} | entry files added: "
                      f"{pp['browser_entry_files']}")
        if owned_p:
            ec_p = pp["src_ec"]
            for k_i, rows_k in enumerate(pp["src_cut"], start=1):
                print(f"source p{k_i}: {len(rows_k)} rows, {sum(n_ for n_, _ in rows_k)} lines, {sum(ec_p[nm_] for _, nm_ in rows_k)} entry points")
            st_p = pp["src_stats"]
            print(f"source cut: {st_p['moves']} moves, {st_p['exchanges']} exchanges, {st_p['splits']} splits after packing"
                  + ((" — single-file units in fullest-fit packing, the other three cuts leaving more over the caps" if st_p.get("fit")
                      else " — single-file units, the directory cut leaving more over the caps") if st_p.get("flat")
                     else " — fullest-fit packing, the fewest-lines cuts leaving more over the caps" if st_p.get("fit") else "")
                  + (f" | N raised from {pp['n_raised_from']} to {pp['N']}: a cut with no partition over {NO_MOVE_LINES} lines needs it"
                     if pp.get("n_raised_from") else ""))
        for i_, (kind_, rows_p) in enumerate(mech_p):
            print(f"{kind_} p{n_p + i_ + 1}: {len(rows_p)} rows, {sum(n_ for n_, _ in rows_p)} lines")
        for path_, rs_ in sorted(pp["ranges"].items()):
            for a_, b_ in rs_:
                print(f"range: {b_ - a_ + 1}\t{path_}:{a_}-{b_}")
        return 0
    if args.checks:
        tgt = Path(args.target).resolve()
        plan_c = read(tgt / ".llm-sast-scanner-cache" / "scan-plan.md")
        ok_c, parts_c, fails_c = partition_checks(plan_c, tgt / ".llm-sast-scanner-cache")
        pp_c = plan_partitions(plan_c, tgt / ".llm-sast-scanner-cache")  # None: a cut of three, read as before
        if not parts_c:
            nrow_c = bool(fails_c) and fails_c[0].startswith("no `partition count:` row")
            print("checks: failed — " + ("; ".join(fails_c) if (pp_c is not None or nrow_c) and fails_c else "no entry list or partition manifests to check"))
            return 1
        if pp_c is not None:
            line_c = checks_line(ok_c, parts_c, fails_c)
            print(line_c)
            if not ok_c and line_c != f"checks: failed — {'; '.join(fails_c)} | {'; '.join(parts_c)}":
                for f_ in fails_c:
                    print(f"failure: {f_}")
        else:
            print(f"checks: pass — {'; '.join(parts_c)}" if ok_c else f"checks: failed — {'; '.join(fails_c)} | {'; '.join(parts_c)}")
        # a line share outside the band with no file above it by itself is left to the split and the moves, which only the
        # session can run (the checker never reads units): say how, so it is not dispatched on untried; the plan carries the
        # `checks:` line alone, and once no split and no move remains the line stands as printed
        if pp_c is not None and pp_c.get("src_cut") is not None:
            # this version's command cuts the source partitions: nothing is left for the session to split or move — only
            # its manifests and its entry list's partition column to write as the command prints them
            if any("source partitions p" in f_ and "differ from the manifests" in f_ for f_ in fails_c) \
                    or any("entry points name" in f_ for f_ in fails_c):
                print(f"remedy: not final — write each source manifest as `--partitions p<k>` prints it (p1–p{pp_c['N']}) and the "
                      "`## Entry points` list as `--partitions entries` prints it, then run --checks again")
            return 0 if ok_c else 1
        line_f = [f_ for f_ in fails_c if re.search(r"of lines \(outside 15% of (?:one third|1/\d+)\)", f_)]
        open_l = [f_.split(" holds ")[0] for f_ in line_f if not IRREDUCIBLE_RX.search(f_)]
        # one file above 100% - 2 x (one third - 15%) of the lines by itself leaves the other two no room inside the band;
        # at N partitions the `(squeezed: …)` tag says so per partition
        n_c = pp_c["N"] if pp_c else 3
        crowded = pp_c is None and any(100.0 * int(m_.group(1)) / max(int(m_.group(2)), 1) > 100 - 2 * (100 / 3 * 0.85)
                      for f_ in line_f for m_ in [re.search(r"\(one file: .+ holds (\d+) of (\d+) lines\)", f_)] if m_)
        if open_l and not crowded:
            print(f"remedy: not final — {', '.join(open_l)} outside the line band with no `(one file: …)` on its failure: split the "
                  "largest unit by lines one level deeper while it is not a single file, then move units one at a time — the "
                  "partition with the most lines that has a movable unit gives the partition with the fewest the smallest "
                  "movable unit whose move puts both inside the band, else its smallest movable unit, a unit being movable "
                  "when it has more than zero lines, is smaller than the difference between the two partitions' lines and "
                  + ("puts the receiving partition above neither 40% cap (source lines, entry points) — each moved unit's entry "
                     if pp_c is None else "puts the receiving partition above neither 40% cap (source lines, entry points — beside a row that must stand alone, the entry cap its failure line prints) nor over the line ceiling — each moved unit's entry "
                     if n_c == 3 else f"puts the receiving partition over no cap — the entry-point cap alone, {_pct(120 / n_c)}% or, beside a row that must stand alone (over the line ceiling, or over the entry cap, by itself), the cap the failure lines print, which a unit without entry points never counts against — nor over the line ceiling — each moved unit's entry ") +
                  "points with it (their list lines' partition column rewritten); rewrite the manifests and the unit lines, "
                  "run --checks again, and copy only its `checks:` line into the plan; once no split and no move remains, "
                  "the line stands as printed")
        return 0 if ok_c else 1

    target = Path(args.target).resolve()
    global TARGET_PREFIX
    TARGET_PREFIX = str(target) + "/"
    cache = target / ".llm-sast-scanner-cache"
    plan = read(cache / "scan-plan.md")
    skills = find_skills(args.skills, args.shipped)
    if not skills:
        # without the frontmatters and the reference files, items (0), (9) and (17) would read as mismatches of artifacts that
        # are right, and a writer correcting by them would rewrite a correct header and correct classes
        raise RuntimeError(f"skills directory not found — run again with {'--record ' if RECORD['on'] else ''}--skills <skills root>; no item was computed")
    shipped = Path(args.shipped).expanduser() if args.shipped else (skills / "llm-sast-scanner-full-scan-loop" / "recheck.py" if skills else None)

    # 0. script identity
    self_sha = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
    ship_sha = hashlib.sha256(shipped.read_bytes()).hexdigest() if shipped and shipped.exists() else None
    same = ship_sha == self_sha
    emit("script sha256", f"{self_sha[:12]} = shipped {ship_sha[:12] if ship_sha else 'absent'} | {'match' if same else 'MISMATCH'}", None, same)

    # artifacts
    report_name = args.report or (re.findall(r"^report:\s*(" + REPORT_TOKEN + r")", plan, re.M) or [None])[-1]
    report_path = target / report_name if report_name else None
    report = read(report_path) if report_path else ""
    if not report:
        emit("report", f"absent ({report_name})", None, False)
    body_text = report.split("\n## Appendix", 1)[0]
    appendix = report[len(body_text):]
    blocks = [b for b in re.split(r"\n(?=(?:#+ )?\[(?i:CRITICAL|HIGH|MEDIUM|LOW|INFO[A-Z]*)\] VULN-)", body_text) if RECORD_RX.match(b)]
    lines_memo: dict[str, int | None] = {}

    def target_lines(p_: str) -> int | None:
        """The line count of a file of the target, its newline characters and a last line without one; None for a path
        that names no file under the target — a name the run cannot see is not judged here."""
        q_ = rel(p_)
        if q_ not in lines_memo:
            n_ = None
            norm_ = os.path.normpath(q_) if q_ else ""
            if norm_ and not os.path.isabs(norm_) and norm_ != ".." and not norm_.startswith(".." + os.sep):
                f_ = target / norm_
                try:
                    if f_.is_file():
                        data_ = f_.read_bytes()
                        n_ = data_.count(b"\n") + (1 if data_ and not data_.endswith(b"\n") else 0)
                except OSError:
                    n_ = None
            lines_memo[q_] = n_
        return lines_memo[q_]

    def citations_of(block: str) -> tuple[int, list[tuple[str, int, str]]]:
        """A block's citations that name a file of the target: how many, and those past its end — (as cited, the file's
        lines, `sink` when the `File:` sink's first line is past it, `range` when only the sink's range ends past it, else
        `hop`)."""
        seen_, bad_ = 0, []
        for paths_, a_, b_, where_, spec_ in cited_locations(block):
            for p_ in paths_:
                n_ = target_lines(p_)
                if n_ is not None:
                    seen_ += 1
                    if max(a_, b_) > n_:
                        kind_ = ("sink" if a_ > n_ else "range") if where_ == "sink" else "hop"
                        bad_.append((f"{rel(p_)}:{spec_}", n_, kind_))
                    break
        return seen_, bad_
    dispatched_row = re.search(r"^workers dispatched:.*$", plan, re.M)
    block_id = {RECORD_RX.match(b).group(2).upper(): b for b in blocks}
    review_on = review_active(plan)  # the Review fan-out applies (items 38 and 55)
    uncut22 = 0  # from REVIEW22_FROM: rows the supplementary cut still owes a review (item 55's reading)

    table_rows = []
    malformed = 0
    DISPOSITIONS = {"body", "merged", "withdrawn", "unverifiable", "promoted", "carried", "refuted"}
    for line in read(cache / "disposition-table.md").splitlines():
        s = line.strip()
        if "|" not in s or re.match(r"^\|?\s*(worker record|-{2,}|:?-+:?)\s*\|", s, re.I):
            continue
        cells = [strip_cell(c) for c in table_cells(s)]
        is_id = re.match(r"^[a-z-]+[/-]p\d+[/-]", cells[0], re.I) is not None
        if len(cells) == 7 and cells[4].lower() in DISPOSITIONS:
            table_rows.append(cells)
        elif is_id or (len(cells) >= 5 and any(c.lower() in DISPOSITIONS for c in cells)):
            malformed += 1
    body_rows = [c for c in table_rows if c[4].lower() == "body"]
    merged_rows = [c for c in table_rows if c[4].lower() == "merged"]
    carried_rows = [c for c in table_rows if c[4].lower() == "carried"]
    refuted_rows = [c for c in table_rows if c[4].lower() == "refuted"]  # a ledger key Step 6 withdrew on a worker's `ledger refuted:` line
    body_by_id = {c[6].upper(): c for c in body_rows}
    carried_by_id = {c[6].upper(): c for c in carried_rows}

    worker_files = sorted(p for p in cache.glob("deep-*-results.md"))
    worker_text = {p: read(p) for p in worker_files}
    worker_by_name: dict = {}  # a worker file by its name, the first of a name as a scan of worker_text in order finds it
    for p_w, t_w in worker_text.items():
        worker_by_name.setdefault(Path(p_w).name, t_w)
    file_records = sum(1 for t in worker_text.values() for l in t.splitlines() if ANY_RECORD_RX.match(l))
    malformed_headings = file_records - sum(1 for t in worker_text.values() for l in t.splitlines() if RECORD_RX.match(l))

    memory = read(cache / "project-memory.md")
    ledger_sec = memory.split("## Confirmed findings ledger", 1)[1].split("\n## ", 1)[0] if "## Confirmed findings ledger" in memory else ""
    ledger = [m for m in (LEDGER_RX.match(l.strip()) for l in ledger_sec.splitlines()) if m]
    ledger_keys = Counter(key_of(m.group(1), m.group(2)) for m in ledger)
    archive_sec = read(cache / "project-memory-archive.md")
    archived = sum(1 for l in archive_sec.splitlines() if LEDGER_RX.match(l.strip()))
    started_row = row(plan, "started:")
    _st = re.search(r"\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2}", started_row or "")
    started = _st.group(0) if _st else ((started_row or "").split() or [None])[0]  # the stamp; a decoration after it is ignored
    copy_path = cache / f"project-memory.md.pre-write-{started}" if started else None
    copy_text = read(copy_path) if copy_path else ""
    copy_sec = copy_text.split("## Confirmed findings ledger", 1)[1].split("\n## ", 1)[0] if "## Confirmed findings ledger" in copy_text else ""
    copy_rows = [m for m in (LEDGER_RX.match(l.strip()) for l in copy_sec.splitlines()) if m]
    copy_keys = {key_of(m.group(1), m.group(2)) for m in copy_rows}
    stems = {p.stem for p in (skills / "llm-sast-scanner" / "references").glob("*.md")} if skills else set()
    copy_sinks_nonstem = {canon(m.group(2)) for m in copy_rows if m.group(1) not in stems}
    # STEP X's class correction, read back from the ledger: a non-stem copy row whose sink now holds exactly one stem-class
    # row is that row's key — its rekey is neither a key gone nor an open key of its own
    stem_at_sink: dict[str, set] = {}
    for m in ledger:
        if m.group(1) in stems:
            stem_at_sink.setdefault(canon(m.group(2)), set()).add(m.group(1))

    # where two stems share the sink, the row a class was rekeyed onto says so in its trail (`… was <old class>`)
    stem_trail: dict[tuple, str] = {}
    for m in ledger:
        if m.group(1) in stems:
            for old_ in re.findall(r"\bwas ([a-z][a-z0-9_]*)", m.group(3).split(" | ")[0]):
                stem_trail.setdefault((canon(m.group(2)), old_), m.group(1))

    # a row the archive holds — a refuted key's, moved this run — still says which stem its title class became; the
    # ledger's rows come first
    arch_rows = [m for m in (LEDGER_RX.match(l.strip()) for l in archive_sec.splitlines()) if m]
    refuted_sinks = {canon(rel(c[2])) for c in refuted_rows}
    # from 2.30.17 the row of a key whose every record Step 6 withdrew moves as a refuted key's: its sink is read the same way
    wv_wd = wrapper_version(plan)
    wd_gated = bool(wv_wd) and wv_wd >= WD_KEY_FROM
    if wd_gated:
        refuted_sinks |= {canon(rel(c[2])) for c in table_rows if c[4].lower() == "withdrawn"}
    # only at a sink of this run's `refuted` rows: no older archive row changes how a key reads
    arch_moved = [m for m in arch_rows if canon(m.group(2)) in refuted_sinks and m.group(3).split(" | ")[-1].strip(" |") == "superseded"]
    for m in arch_moved:
        if m.group(1) in stems:
            if canon(m.group(2)) not in stem_at_sink:
                stem_at_sink.setdefault(("archive", canon(m.group(2))), set()).add(m.group(1))
            for old_ in re.findall(r"\bwas ([a-z][a-z0-9_]*)", m.group(3).split(" | ")[0]):
                stem_trail.setdefault((canon(m.group(2)), old_), m.group(1))

    def corrected_key(cls: str, sink: str) -> str:
        if cls in stems or not stems:
            return key_of(cls, sink)
        # a row's ` was <class>` trail names the stem the class became — read first, since a row archived this run leaves
        # its sink's other stem the one owner the ledger shows
        via = stem_trail.get((canon(rel(sink)), cls))
        if via:
            return key_of(via, sink)
        owners = stem_at_sink.get(canon(rel(sink))) or stem_at_sink.get(("archive", canon(rel(sink))), set())
        if len(owners) == 1:
            return key_of(next(iter(owners)), sink)
        return key_of(cls, sink)

    # new keys (item 12), needed by item 6's row equation as well
    def is_new(key: str) -> bool:
        if key in copy_keys:
            return False
        sink = key.split("|", 1)[1]
        return sink not in copy_sinks_nonstem
    new_keys = sum(1 for k in ledger_keys if is_new(k))

    # new keys whose body record is rendered Critical/High in the FINAL (post-Step-6) report — the risk-stable signal's
    # input. Severity read from the block the row's id heads (the histogram's severity), so a High downgraded to Medium
    # does not count. new_crit_high ⊆ new_keys by construction (a crit/high body key is a body key is a ledger key).
    def _final_sev(c: list[str]) -> str | None:
        b_ = block_id.get(c[6].upper())
        m_ = RECORD_RX.match(b_) if b_ else None
        return m_.group(1).upper() if m_ else None
    crit_high_keys = {key_of(c[3], c[2]) for c in body_rows if _final_sev(c) in ("CRITICAL", "HIGH")}
    new_crit_high = sum(1 for k in crit_high_keys if is_new(k))
    # a body row whose id heads no block has no readable severity: it would silently drop from the count above and
    # wrongly let the streak advance, so it fails the risk item (the close-out body-blocks equation also catches it)
    sev_unknown = sum(1 for c in body_rows if _final_sev(c) is None)

    co_m = re.search(r"^close-out: table rows (\d+) \| file records (\d+) \| body rows (\d+) \| promoted (\d+) (?:\| carried (\d+) )?\| body blocks (\d+) \| linked blocks (\d+) \| invalid cells (\d+)", appendix, re.M)
    closeout = [int(co_m.group(i)) for i in (1, 2, 3, 4, 6, 7, 8)] if co_m else None  # n f b p k j c
    co_carried = int(co_m.group(5)) if co_m and co_m.group(5) is not None else 0
    carried_blocks = [b for b in blocks if re.search(r"^Carried: confirmed ", b, re.M)]

    # 1. body blocks / linked blocks / verdict cells verbatim
    linked = [bid for bid in block_id if bid in body_by_id or bid in carried_by_id]
    verdict_mismatch, verdict_pairs = 0, []
    for bid in linked:
        cell = (body_by_id.get(bid) or carried_by_id[bid])[5]
        if not cell or cell.lower() in ("n/a", "not run", "—", "-"):
            continue
        adv = adversarial(block_id[bid]) or ""
        if not adv.startswith(cell):
            verdict_mismatch += 1
            verdict_pairs.append(f"{bid} (cell `{cell[:40]}`, block `{adv[:40]}{'…' if len(adv) > 40 else ''}`)")
    rep = f"{closeout[4]}/{closeout[5]}" if closeout else "absent"
    blk_ids = Counter(RECORD_RX.match(b).group(2).upper() for b in blocks)
    blk_shown = {}
    for b in blocks:
        blk_shown.setdefault(RECORD_RX.match(b).group(2).upper(), RECORD_RX.match(b).group(2))  # as the report writes it
    dup_blk = [(i, n_) for i, n_ in blk_ids.items() if n_ > 1]
    sev_of = lambda i: [RECORD_RX.match(b).group(1) for b in blocks if RECORD_RX.match(b).group(2).upper() == i]  # as written
    promoted_ids = {c[6].upper() for c in table_rows if c[4].lower() == "promoted"}  # promoted rows render blocks too
    unlinked = [i for i in blk_ids if i not in body_by_id and i not in carried_by_id and i not in promoted_ids]
    ok = bool(closeout) and closeout[4] == len(blocks) and closeout[5] == len(linked) and verdict_mismatch == 0 and not dup_blk
    dup_txt = ["`" + blk_shown[i] + "` heads " + str(n_) + " blocks (" + ", ".join(sev_of(i)) + ")" for i, n_ in dup_blk]
    def rec_sev(i: str) -> str | None:
        """The severity the worker record behind body row `i` states in its heading."""
        r_ = body_by_id.get(i)
        m_r = re.match(r"^([a-z][a-z-]*)/(p\d+)/(\S+)$", re.sub(r"[`*]", "", r_[0]).strip()) if r_ else None
        txt_ = worker_by_name.get(f"deep-{m_r.group(1)}-{m_r.group(2)}-results.md", "") if m_r else ""
        h_ = re.search(r"(?m)^(?:#+ )?\[(CRITICAL|HIGH|MEDIUM|LOW|INFO[A-Z]*)\] " + re.escape(m_r.group(3)) + r"(?![\w-])", txt_, re.I) if m_r else None
        return h_.group(1) if h_ else None
    dup_txt = [d_ + (f" — its worker record states `{rec_sev(i)}`" if rec_sev(i) else "") for d_, (i, _) in zip(dup_txt, dup_blk)]
    fix_b = [f"each body row renders one block: {', '.join(dup_txt[:4])}{' …' if len(dup_blk) > 4 else ''} — keep the one headed with the severity its worker record states, or the one Step 6 set where the row's verdict is DOWNGRADED, delete the other, then re-count the histogram and the close-out" if dup_blk else "",
             f"no `body` or `carried` row holds {', '.join('`' + blk_shown[i] + '`' for i in unlinked[:4])}{' …' if len(unlinked) > 4 else ''} — the block is rendered from a row, so its row is written or the block removed" if unlinked else "",
             f"the row's verdict cell holds Step 6's one verdict and its block's `Adversarial:` line opens with it word for word — the cell is written from Step 6's result, never re-adjudicated to match: {', '.join(verdict_pairs[:6])}{' …' if len(verdict_pairs) > 6 else ''}" if verdict_pairs else "",
             f"the close-out's `body blocks` and `linked blocks` read {len(blocks)} and {len(linked)}" if not (bool(closeout) and closeout[4] == len(blocks) and closeout[5] == len(linked)) and not dup_blk and not unlinked else ""]
    emit("body blocks", f"{len(blocks)} | linked blocks {len(linked)} | verdict cells not verbatim {verdict_mismatch}" + (f" | ids on more than one block {len(dup_blk)}" if dup_blk else ""), rep, ok, "; ".join(x for x in fix_b if x) or None)

    # 2. invalid cells
    dd_lines = [adversarial(b) for b in blocks if (adversarial(b) or "").startswith(("DOWNGRADED", "DISPUTED"))]
    void_lines = [adversarial(b) for b in blocks if (adversarial(b) or "").startswith("STANDING — previous downgrade voided")]
    invalid = sum(1 for a in dd_lines if not VERDICT_RX.search(a)) + sum(1 for a in void_lines if not VOIDED_RX.search(a))
    emit("invalid cells", f"{invalid} (of {len(dd_lines)} downgrade/dispute lines and {len(void_lines)} voided lines)", str(closeout[6]) if closeout else "absent", bool(closeout) and closeout[6] == invalid == 0)

    # 3. first-line tags
    tagged = sum(1 for b in blocks if re.search(r"\[(CONFIRMED|LIKELY)\]\s*$", b.splitlines()[0]))
    emit("first-line tags", f"{tagged}/{len(blocks)}", None, tagged == len(blocks))

    # 4. merges with a different entry point
    dl_ = dollar_cls(plan)  # what a cited path's class adds, at DOLLAR_FROM on
    # an entry point is the scan-plan's `## Entry points` entry it names: workers cite one resolver at its decorator line and
    # at its method line (`R.ts:10 Mutation createX`, `R.ts:13 Mutation createX`) or by name alone (`createX`)
    ep_list_sec = entry_section(plan)
    IDENT = r"[A-Za-z_$][\w$]*"
    ep_entries = []  # (path, line, operation name — the name field's last identifier, the name field)
    for l in ep_list_sec.splitlines():
        f = l.split(" | ")
        m = re.match(r"^(.+):(\d+)", f[0].strip().lstrip("|").strip().strip("`")) if len(f) >= 3 and not l.startswith("#") else None
        if m:
            ids = re.findall(IDENT, f[2])
            ep_entries.append((m.group(1), int(m.group(2)), ids[-1] if ids else None, f[2].strip()))
    ep_shared = shared_lines(ep_entries)  # lines two list entries are registered on: told apart by name (`line_ident`)

    def ep_line_group(e):
        """The list entries registered on entry `e`'s line, when it holds more than `e`."""
        return [x for x in ep_entries if (x[0], x[1]) == (e[0], e[1])] if (e[0], e[1]) in ep_shared else None

    def ep_named(c: str) -> set:
        """The entries a cell's words name by last identifier — one line's entries narrowed to the one the cell's routes
        or whole name field name, when they alone collide."""
        words = set(re.findall(IDENT, re.sub(r"\S+:\d+(?:-\d+)?", " ", c)))
        named = [e for e in ep_entries if e[2] in words]
        if len({(e[0], e[1]) for e in named}) == 1 and len(named) > 1:
            p = pick_on_line(c, named, 3)
            return {line_ident(p[0], p[1], p[3], ep_shared)} if p else {line_ident(e[0], e[1], e[3], ep_shared) for e in named}
        return {line_ident(e[0], e[1], e[3], ep_shared) for e in named}
    def ep_id(cell: str):
        c = re.sub(r"\s+", " ", cell.replace("`", "")).strip()
        for m in re.finditer(r"([\w./" + dl_ + r"-]+\.\w+):(\d+)", c):
            cited, ln = m.group(1).lstrip("./"), int(m.group(2))
            paths = {e[0] for e in ep_entries if e[0] == cited or e[0].endswith("/" + cited)}
            if len(paths) != 1:
                continue  # a basename two list files share names neither
            near = [e for e in ep_entries if e[0] in paths and e[1] <= ln + 3]  # a decorator sits up to three lines above
            if near:
                # the entry on the cited line itself first: `app.py:10` among entries at :10, :11 and :12 is :10
                e = next((x for x in near if x[1] == ln), None) or max(near, key=lambda e: e[1])
                grp = ep_line_group(e)
                if grp:
                    # two entries on one line: the one the cell's routes or whole name field name, else the cell itself
                    p = pick_on_line(c, grp, 3)
                    return line_ident(p[0], p[1], p[3], ep_shared) if p else c
                return (e[0], e[1])
        named = ep_named(c)
        return next(iter(named)) if len(named) == 1 else c
    ep_id_memo: dict = {}
    ep_id_read = ep_id
    def ep_id(cell: str):  # noqa: F811 — the same reading, once per distinct cell: a table at scale repeats its cells
        if cell not in ep_id_memo:
            ep_id_memo[cell] = ep_id_read(cell)
        return ep_id_memo[cell]
    def ep_single(text: str):
        """The one list entry a worker record's `Entry point:` names, None when it names none or several — a record that
        lists seven entry points gives the cell nothing single to copy."""
        c = re.sub(r"\s+", " ", text.replace("`", "")).strip()
        found = set()
        for m in re.finditer(r"([\w./" + dl_ + r"-]+\.\w+):(\d+)", c):
            cited, ln = m.group(1).lstrip("./"), int(m.group(2))
            paths = {e[0] for e in ep_entries if e[0] == cited or e[0].endswith("/" + cited)}
            near = [e for e in ep_entries if e[0] in paths and e[1] <= ln + 3] if len(paths) == 1 else []
            if near:
                e = next((x for x in near if x[1] == ln), None) or max(near, key=lambda e: e[1])
                grp = ep_line_group(e)
                p = pick_on_line(c, grp, 3) if grp else e
                # one line's entries the text does not tell apart: it names several
                found.update({line_ident(p[0], p[1], p[3], ep_shared)} if p else {line_ident(x[0], x[1], x[3], ep_shared) for x in grp})
        if not found:
            found = ep_named(c)
        return next(iter(found)) if len(found) == 1 else None
    entry_lines_memo: dict = {}
    def record_entry(row_id: str) -> str | None:
        """The `Entry point:` line of the worker record a table row id names (`<lens>/p<n>/<VULN id>`), None when unfound."""
        m_id = re.match(r"^([a-z][a-z-]*)/(p\d+)/(\S+)$", row_id.strip())
        if not m_id:
            return None
        f_n = f"deep-{m_id.group(1)}-{m_id.group(2)}-results.md"
        if f_n not in entry_lines_memo:  # a line that is none of these three changes nothing below: read each file once
            entry_lines_memo[f_n] = [l for l in worker_by_name.get(f_n, "").splitlines()
                                     if re.match(r"^(?:#+ )?\**\[(CRITICAL|HIGH|MEDIUM|LOW|INFO[A-Z]*)\]", l, re.I) or re.match(r"^#{1,6} ", l)
                                     or re.match(r"^\s*(?:[-*+]\s+)?\**Entry points?\**\s*:\**\s*(.+)$", l, re.I)]
        inside = False
        for l in entry_lines_memo[f_n]:
            if re.match(r"^(?:#+ )?\**\[(CRITICAL|HIGH|MEDIUM|LOW|INFO[A-Z]*)\]", l, re.I):
                inside = re.search(r"(?<![\w-])" + re.escape(m_id.group(3)) + r"(?![\w-])", l) is not None
            elif inside and re.match(r"^#{1,6} ", l):
                inside = False  # a heading that is no record's ends the record
            elif inside:
                # as workers write it: a list marker, bold around the label or the colon, any letter case
                e = re.match(r"^\s*(?:[-*+]\s+)?\**Entry points?\**\s*:\**\s*(.+)$", l, re.I)
                if e:
                    return e.group(1).strip()
        return None
    record_entry_memo: dict = {}
    record_entry_read = record_entry
    def record_entry(row_id: str):  # noqa: F811 — the same reading once per row id (None too): the readers scan a whole file
        if row_id not in record_entry_memo:
            record_entry_memo[row_id] = record_entry_read(row_id)
        return record_entry_memo[row_id]
    def record_parts(row_id: str):
        """The worker record a table row id names — its own heading, the id right after the severity tag — read to the next
        `#` or `##` heading as item (37) reads it: None when its file holds none, else (its `Flow:` line, the file's other
        lines naming its id, its `File:` sink as (path, line) or None, its `Entry point:` line or None) — what item (37)'s
        `ep_meets` reads an entry point cell against."""
        m_id = re.match(r"^([a-z][a-z-]*)/(p\d+)/(\S+)$", row_id.strip())
        if not m_id:
            return None
        txt = worker_by_name.get(f"deep-{m_id.group(1)}-{m_id.group(2)}-results.md", "")
        id_rx = re.compile(r"(?<![\w-])" + re.escape(m_id.group(3)) + r"(?![\w-])")
        own_rx = re.compile(r"^(?:#+ )?\**\[(?:CRITICAL|HIGH|MEDIUM|LOW|INFO[A-Z]*)\]\**\s+\**" + re.escape(m_id.group(3)) + r"(?![\w-])", re.I)
        found, inside, flow, sink, entry, others = False, False, "", None, None, []
        for l in txt.splitlines():
            if re.match(r"^(?:#+ )?\**\[(CRITICAL|HIGH|MEDIUM|LOW|INFO[A-Z]*|CONFIRMED|LIKELY)\]", l, re.I):
                inside = own_rx.match(l) is not None
                found = found or inside
                continue  # a heading is no line naming the id, as item (37) reads them
            if inside and re.match(r"^#{1,2} |^<!-- LLM-SAST-COMPLETE", l):
                inside = False
            if inside:
                f_ = re.match(r"^\s*(?:[-*+]\s+)?\**Flow\**:\**\s*(.+)$", l, re.I)
                if f_ and not flow:
                    flow = f_.group(1)
                f_l = re.match(r"^\**Files?:\**\s*(.+)$", l)
                s_ = re.search(r"([^\s|:,;()]+):(\d+)", re.sub(r"[`*]", "", f_l.group(1))) if f_l else None
                if s_ and sink is None:
                    sink = (s_.group(1), int(s_.group(2)))
                e_ = re.match(r"^\s*(?:[-*+]\s+)?\**Entry points?\**\s*:\**\s*(.+)$", l, re.I)
                if e_ and entry is None:
                    entry = e_.group(1).strip()
            elif id_rx.search(l):
                others.append(l)
        return (flow, "\n".join(others), sink, entry) if found else None
    record_parts_memo: dict = {}
    record_parts_read = record_parts
    def record_parts(row_id: str):  # noqa: F811 — the same reading once per row id (None too): the readers scan a whole file
        if row_id not in record_parts_memo:
            record_parts_memo[row_id] = record_parts_read(row_id)
        return record_parts_memo[row_id]

    record_also_memo: dict = {}
    also_file_memo: dict = {}
    alias_memo: dict = {}
    scope_paths_: list = []

    def also_path(p_: str) -> str:
        """A path a record's `Also at:` line writes short — a bare file name or a partial path that names no file of the
        target — read as the one scope-manifest path ending in `/` and it; one that no manifest path ends with, or more
        than one, is kept as written (item (40) then reads a block sink at that line ending with it as that sink)."""
        if p_ not in alias_memo:
            q_ = p_
            if p_ and not os.path.isabs(p_) and target_lines(p_) is None:
                if not scope_paths_:
                    scope_paths_.extend(sp_ for _, sp_ in (scope_rows(cache) or []))
                hits_ = [sp_ for sp_ in scope_paths_ if sp_.endswith("/" + p_)]
                q_ = hits_[0] if len(hits_) == 1 else p_
            alias_memo[p_] = q_
        return alias_memo[p_]

    def record_also(row_id: str) -> list:
        """The sinks the `Also at:` line of the worker record a table row id names lists — one missing check's other sink
        lines (base skill, Deduplication & Sink Location) — as `path:line` strings, read by `also_sinks`, a range by its
        first line. A promoted row's id reads as its record's. Empty when the record or the line is absent."""
        rid_ = re.sub(r"^promoted/", "", re.sub(r"[`*]", "", row_id).strip())
        if rid_ in record_also_memo:
            return record_also_memo[rid_]
        m_id = re.match(r"^([a-z][a-z-]*)/(p\d+)/(\S+)$", rid_)
        if not m_id:
            record_also_memo[rid_] = []
            return []
        txt = worker_by_name.get(f"deep-{m_id.group(1)}-{m_id.group(2)}-results.md", "")
        own_rx = re.compile(r"^(?:#+ )?\**\[(?:CRITICAL|HIGH|MEDIUM|LOW|INFO[A-Z]*)\]\**\s+\**" + re.escape(m_id.group(3)) + r"(?![\w-])", re.I)
        inside, out_, file_ = False, [], None
        # read outside fenced code, and ended by a section heading (`#`–`###`), never by a `#### Evidence` sub-heading
        # inside the record or a `# comment` in its Evidence: either once cut a record off before its `Also at:` lines.
        # Fences are paired within each record, from its heading to the next record heading, and one still open there
        # is none — as `long_text_lines` reads them — so a fence one record leaves open hides no `Also at:` line
        f_key_ = f"deep-{m_id.group(1)}-{m_id.group(2)}-results.md"
        if f_key_ not in also_file_memo:  # one file's lines, record headings and fenced lines, read once per file
            lines_ = txt.splitlines()
            heads_ = [i_ for i_, l in enumerate(lines_) if re.match(r"^(?:#+ )?\**\[(CRITICAL|HIGH|MEDIUM|LOW|INFO[A-Z]*|CONFIRMED|LIKELY)\]", l, re.I)]
            fenced_ = set()
            for a_, b_ in zip([0] + heads_, heads_ + [len(lines_)]):
                marks_ = [i_ for i_ in range(a_, b_) if FENCE_RX.match(lines_[i_])]
                if len(marks_) % 2:
                    marks_ = marks_[:-1]
                for x_, y_ in zip(marks_[::2], marks_[1::2]):
                    fenced_.update(range(x_, y_ + 1))
            also_file_memo[f_key_] = (lines_, heads_, fenced_, set(heads_))
        lines_, heads_, fenced_, head_set_ = also_file_memo[f_key_]
        for i_, l in enumerate(lines_):
            if i_ in head_set_:
                inside = own_rx.match(l) is not None
                continue
            if i_ in fenced_:
                continue
            if inside and re.match(r"^#{1,3} |^<!-- LLM-SAST-COMPLETE", l):
                inside = False
            if not inside:
                continue
            f_l = re.match(r"^\**Files?:\**\s*`?([^\s`|:,;]+):\d", l)
            if f_l and file_ is None:
                file_ = re.sub(r"^(?:\./)+", "", f_l.group(1))
            a_ = ALSO_RX.match(l)
            if a_:
                out_ += [f"{also_path(p_)}:{n_}" for p_, n_, _ in also_sinks(a_.group(1), file_)]
        record_also_memo[rid_] = out_
        return out_

    merged_by_block: dict = {}
    def block_holders(c_, skip_=None) -> list:
        """A body or promoted row's group as its block holds it — item (40)'s reading: its record's `Also at:` sinks and
        those of each record of its class merged into its block — so a group whose lead record was merged into another
        block is read where its line went; as (sink, the row whose record's line names it). `skip_`: a merged row whose
        own line is not read — the row being judged, so a record naming its own sink is no group's."""
        out_ = [(s_, c_) for s_ in record_also(c_[0])]
        if not merged_by_block:
            for m_r in table_rows:  # the table's merged rows by (block, class), in table order — the table never changes
                if m_r[4].lower() == "merged":
                    merged_by_block.setdefault((m_r[6].upper(), m_r[3]), []).append(m_r)
            merged_by_block[None] = []  # built, even for a table with no merged row
        for m_r in (merged_by_block.get((c_[6].upper(), c_[3]), []) if (c_[6] or "") else []):
            if m_r is not skip_:
                out_ += [(s_, m_r) for s_ in record_also(m_r[0])]
        return out_

    def block_group(c_, skip_=None) -> list:
        return [s_ for s_, _ in block_holders(c_, skip_)]

    def block_also_lines(block_: str) -> list:
        """The `Also at:` lines of a report block, read as item (40) reads a block: to its next `#`, `##` or `###`
        heading, outside fenced code."""
        lines_ = unfenced(block_ or "").split("\n")
        out_ = []
        for l in lines_[1:]:
            if re.match(r"^#{1,3} ", l):
                break
            a_ = ALSO_RX.match(l)
            if a_:
                out_.append(a_.group(1))
        return out_

    def block_also(block_: str) -> list:
        """The sinks a report block's own `Also at:` line names, as `record_also` reads a record's."""
        f_ = file_of(block_ or "")
        fp_ = f_.rsplit(":", 1)[0] if f_ else None
        return [f"{p_}:{n_}" for l_ in block_also_lines(block_) for p_, n_, _ in also_sinks(l_, fp_)]

    def block_also_bad(block_: str) -> list:
        """What is wrong with a block's `Also at:` lines: one naming no sink it can read, a range, a path no file of the
        target holds."""
        f_ = file_of(block_ or "")
        fp_ = f_.rsplit(":", 1)[0] if f_ else None
        bad_ = []
        for l_ in block_also_lines(block_):
            s_ = also_sinks(l_, fp_)
            if not s_:
                bad_.append(f"`Also at: {l_.strip()[:40]}` names no `<path>:<line>` it can read")
            bad_ += [f"`{p_}:{a_}-{b_}` is a range — one line each" for p_, a_, b_ in s_ if b_ != a_]
            bad_ += [f"`{p_}` is no file of the target" for p_ in dict.fromkeys(p_ for p_, _, _ in s_) if target_lines(p_) is None]
        return bad_
    # the keys a row's record holds on its `Also at:` line, at its class: re-found by that record, never keys of their own
    also_rows = lambda disp_: {corrected_key(c[3], s_) for c in table_rows if c[4].lower() in disp_
                               for s_ in (block_also(block_id.get(c[6].upper(), "")) if c[4].lower() == "carried" else record_also(c[0]))}

    # duplicates (48): one finding reported by two workers. Nothing is merged by rule — a rule that guessed an entry point
    # once merged two routes — so the recheck lists the pairs, the writer judges each from its two records and answers it
    # on a `duplicate candidate:` line, and a merge stands only as that answer and item (4) allow
    dup_cell_on = bool(wrapper_version(plan)) and review_mode(plan) == "full" and wrapper_version(plan) >= DUP_CELL_FROM
    ep_full = []
    for l in ep_list_sec.splitlines():
        f = l.split(" | ")
        m = re.match(r"^(.+):(\d+)", f[0].strip().lstrip("|").strip().strip("`")) if len(f) >= 3 and not l.startswith("#") else None
        if m:
            ep_full.append((m.group(1), int(m.group(2)), f[2].strip()))
    full_shared = shared_lines(ep_full, 2)  # (`routes_of` and `route_path` are module level, as `entry_at` reads routes too)
    route_entries: dict = {}
    for e_ in ep_full:
        for r_ in routes_of(e_[2]):
            route_entries.setdefault(r_, set()).add(line_ident(e_[0], e_[1], e_[2], full_shared))
    # a route one list entry holds names that entry; `GET /:id`, which many routers hold, names none
    unique_routes = lambda t_: {r_ for r_ in routes_of(t_) if len(route_entries.get(r_, ())) == 1}

    def route_keys(text) -> set:
        """The list entries a text names by route: every `METHOD /path` it names (each method of `GET/POST /x` its own) that
        exactly one list entry holds — an exact reading, never a guess from words; a route no entry holds, or several
        do, names none."""
        out_ = set()
        for r_ in routes_all(text):
            es_ = route_entries.get(r_, set())
            if len(es_) == 1:
                out_ |= es_
        return out_
    PATH_CITE = re.compile(r"([\w./()\[\]@+" + dl_ + r"-]+\.\w+):(\d+)")
    memo48: dict = {}

    def ep_strict(cell: str):
        """The list entry a cell names by `file:line`: a path naming one list file, a line within three of exactly one
        registration there, and a positive name match — every `METHOD /path` the cell names that registration's own, or,
        naming none, the registration's operation name in the cell. None when anything is unsure."""
        if ("strict", cell) in memo48:
            return memo48[("strict", cell)]
        c_ = re.sub(r"\s+", " ", (cell or "").replace("`", "")).strip()
        found_ = set()
        for m_ in PATH_CITE.finditer(c_):
            ln_ = int(m_.group(2))
            paths_ = set()
            # a path may hold `(admin)` or `[id]` segments; a `(` or `[` before it is the prose's own
            for cited_ in dict.fromkeys((m_.group(1).lstrip("./"), m_.group(1).lstrip("([").lstrip("./"))):
                paths_ = {e_[0] for e_ in ep_full if e_[0] == cited_ or e_[0].endswith("/" + cited_)}
                if paths_:
                    break
            if len(paths_) != 1:
                continue
            near_ = [e_ for e_ in ep_full if e_[0] in paths_ and abs(e_[1] - ln_) <= 3]
            if len(near_) == 1:
                found_.add(near_[0])
            elif near_ and len({(e_[0], e_[1]) for e_ in near_}) == 1 and (near_[0][0], near_[0][1]) in full_shared:
                # entries registered on one line: the one whose routes or whole name field the cell names, else unsure
                p_ = pick_on_line(c_, near_, 2)
                if p_:
                    found_.add(p_)
        res_ = None
        if len(found_) == 1:
            e_ = next(iter(found_))
            own_, named_ = routes_of(e_[2]), routes_of(c_)
            if named_:
                ok_ = bool(own_) and named_ <= own_
            else:
                last_ = (re.findall(IDENT, e_[2]) or [None])[-1]
                ok_ = bool(last_) and last_ in set(re.findall(IDENT, re.sub(r"\S+:\d+(?:-\d+)?", " ", c_)))
            res_ = line_ident(e_[0], e_[1], e_[2], full_shared) if ok_ else None
        memo48[("strict", cell)] = res_
        return res_

    def ep_loose(cell: str):
        if ("loose", cell) not in memo48:
            memo48[("loose", cell)] = ep_single(cell or "")
        return memo48[("loose", cell)]
    unavail = lambda cell: re.sub(r"[`*_\s.]", "", cell or "").lower() in ("unavailable", "", "—", "-", "n/a", "none")
    cell_norm = lambda cell: " ".join(re.sub(r"[`*]", "", cell or "").lower().split())
    sink_of = lambda c_: canon(rel(c_[2]))
    file_line = lambda c_: (re.sub(r":\d+(?:-\d+)?$", "", sink_of(c_)), int((re.search(r":(\d+)(?:-\d+)?$", sink_of(c_)) or [0, 0])[1]))
    copy_keys48 = {corrected_key(m.group(1), m.group(2)) for m in copy_rows}
    SEV_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0.5, "INFORMATIONAL": 0.5}
    wr_id = lambda c_: re.sub(r"[`*]", "", c_[0]).strip().upper()

    def record_sev(row_id: str):
        """The severity the worker record a row id names states in its heading — the one Step 6 saw."""
        m_r = re.match(r"^([a-z][a-z-]*)/(p\d+)/(\S+)$", re.sub(r"[`*]", "", row_id).strip())
        txt_ = worker_by_name.get(f"deep-{m_r.group(1)}-{m_r.group(2)}-results.md", "") if m_r else ""
        h_ = re.search(r"(?m)^(?:#+ )?\**\[(CRITICAL|HIGH|MEDIUM|LOW|INFO[A-Z]*)\]\** " + re.escape(m_r.group(3)) + r"(?![\w-])", txt_, re.I) if m_r else None
        return h_.group(1).upper() if h_ else None
    record_sev_memo: dict = {}
    record_sev_read = record_sev
    def record_sev(row_id: str):  # noqa: F811 — the same reading once per row id (None too): the readers scan a whole file
        if row_id not in record_sev_memo:
            record_sev_memo[row_id] = record_sev_read(row_id)
        return record_sev_memo[row_id]
    sev_rank = lambda c_: SEV_RANK.get(record_sev(c_[0]) or "", 0)

    def ep_of(c_):
        """A row's entry point as its worker record states it — the cell only when no record is found: a merged row's
        cell, which no item reads, never makes two findings one."""
        if ("ep", c_[0]) not in memo48:
            memo48[("ep", c_[0])] = record_entry(re.sub(r"[`*]", "", c_[0]).strip()) or c_[1]
        return memo48[("ep", c_[0])]

    def ep_same(c_):
        """As `ep_of`, for two rows of one class and sink: a record that states no `Entry point:` line leaves the writer
        to fill its cell from the list, and that cell stands only when the record's own lines name it — every route the
        cell names in its `Flow:` line or its file's lines naming its id, or the cell met there as item (37)'s `ep_meets`
        reads a cell — else it is `unavailable`, so a pick the record does not bear out never keeps a pair from the
        writer's judgement. The memo holds (reading, whether the record's silence set it)."""
        if ("same", c_[0]) not in memo48:
            rid_ = re.sub(r"[`*]", "", c_[0]).strip()
            parts_ = None if record_entry(rid_) else record_parts(rid_)
            if parts_ is None:
                memo48[("same", c_[0])] = (ep_of(c_), False)
            elif parts_[3]:
                memo48[("same", c_[0])] = (parts_[3], False)  # an entry point under a sub-heading `record_entry` stops at
            else:
                own_ = parts_[0] + "\n" + parts_[1]
                routes_ = routes_of(c_[1])
                named_ = not unavail(c_[1]) and ((bool(routes_) and routes_ <= routes_of(own_)) or ep_meets(c_[1], "", parts_[0], parts_[1], parts_[2], dl_))
                memo48[("same", c_[0])] = (c_[1], False) if named_ else ("unavailable", not unavail(c_[1]))
        return memo48[("same", c_[0])][0]

    def no_line_(c_) -> bool:
        """The row's worker record is found and states no `Entry point:` line anywhere in it."""
        rid_ = re.sub(r"[`*]", "", c_[0]).strip()
        parts_ = None if record_entry(rid_) else record_parts(rid_)
        return parts_ is not None and not parts_[3]

    # a configuration or infrastructure file: container and build recipes, CI, deployment manifests, server and
    # environment config (a template of one too), a site's `index.html` shell — one statement at a line, reached through no
    # route of its own, so two records of one class at one of its lines are one statement; no other page (a filename cannot
    # tell a static page from a template rendered once per route), no page under a template, view, layout, partial or
    # include directory, and no code file whatever its name
    CONFIG_SINK = re.compile(r"(?i:(?:^|[/\\])(?:(?:[^/\\]+\.)?(?:dockerfile|containerfile)(?:\.[\w.-]+|[-_][\w-]+)?"
                             r"|(?:gnu)?makefile(?:\.(?:am|in))?|[^/\\]+\.mk|jenkinsfile(?:\.[\w.-]+|-[\w-]+)?|procfile|caddyfile"
                             r"|\.htaccess|(?:[^/\\]+)?\.env(?:\.[\w.-]+)?"
                             r"|[^/\\]+\.(?:ya?ml|toml|ini|cfg|conf|tf|tfvars|hcl|bicep|properties)(?:\.(?:template|tpl|tmpl|j2))?"
                             r"|index\.html?))$")
    RENDER_DIR = re.compile(r"(?i)(?:^|[/\\])(?:[^/\\]*[-_.])?(?:templates?|views?|layouts?|partials?|includes?|jinja2)[/\\]")
    CODE_FILE = re.compile(r"(?i)\.(?:py|pyi|js|mjs|cjs|jsx|ts|mts|cts|tsx|go|rb|rs|java|kts?|cs|php|swift|scala|c|cc|cpp|h|hpp"
                           r"|mm?|sh|bash|ps1|pl|lua|dart|vue|svelte|groovy|gvy|ex|exs|erl|clj|cljs|hs|r|jl|fs|fsx|vb|sql)$")
    config_sink = lambda f_: bool(CONFIG_SINK.search(f_)) and not CODE_FILE.search(f_) and not re.search(r"[\s,;]|:\d", f_) \
        and not (re.search(r"(?i)\.html?$", f_) and RENDER_DIR.search(f_))

    def dup_pair(a_, b_):
        """How two record rows relate: `entry` (one class and sink, both cells naming one list entry by `file:line` and
        name — one finding by the identity rule), `same` (one class and sink, entry points not told apart), `near`
        (another class or sink line within five lines of one file, one entry point — or another class at one line of a
        configuration file, entry points not told apart), or None."""
        same_key = a_[3] == b_[3] and sink_of(a_) == sink_of(b_)
        pa_, pb_ = (ep_same(a_), ep_same(b_)) if same_key else (ep_of(a_), ep_of(b_))
        ra_, rb_ = routes_of(pa_), routes_of(pb_)
        if ra_ and rb_ and not (ra_ & rb_):
            return None  # two cells naming other routes: two entry points
        ea_, eb_ = ep_strict(pa_), ep_strict(pb_)
        ua_, ub_ = unique_routes(pa_), unique_routes(pb_)

        def apart_(ea_, la_, ua_, eb_, lb_, ub_):
            """The list resolves the two entry points — each to its strict entry, else its loose one, else the entries its
            unique routes name — to entries with none in common."""
            xs_ = lambda e_, l_, u_: {e_} if e_ else {l_} if l_ else {x_ for r_ in u_ for x_ in route_entries.get(r_, ())}
            xa_, xb_ = xs_(ea_, la_, ua_), xs_(eb_, lb_, ub_)
            return bool(xa_ and xb_ and not (xa_ & xb_))
        both_un = unavail(pa_) and unavail(pb_)
        text_eq = cell_norm(pa_) == cell_norm(pb_)
        if same_key:
            if ea_ and ea_ == eb_:
                return "entry"
            if ea_ and eb_:
                return None  # two list entries: two findings
            la_, lb_ = ep_loose(pa_), ep_loose(pb_)
            if la_ and lb_ and la_ != lb_ and not (ua_ and ua_ == ub_):
                return None
            # an `unavailable` entry point cannot be told apart from any other: with one class and sink the pair is judged
            one_ = unavail(pa_) or unavail(pb_) or text_eq or bool(la_ and la_ == lb_) or bool(ea_ and ea_ == lb_) or bool(eb_ and eb_ == la_) or bool(ua_ and ua_ == ub_)
            # two `body` rows whose entry-point CELLS read alike, with NEITHER side resolving to a route, are one finding by
            # the identity rule even when `ep_same` normalises the cells to different strings (one worker wrote its entry as
            # bare words, or a `## Entry points` list put the method in the kind column, leaving one side unresolved). The
            # no-route guard is load-bearing: when both sides DO resolve to routes the `ua_ == ub_` test above already judged
            # equal sets one finding, so reaching here with a route on either side means the sets DIFFER (a whole-server
            # record versus a one-route record share a collapsed cell) — two entry points the identity rule keeps apart
            if not one_ and dup_cell_on and a_[4].lower() == b_[4].lower() == "body" and not ua_ and not ub_ and not unavail(a_[1]) and not unavail(b_[1]) and cell_norm(a_[1]) == cell_norm(b_[1]):
                one_ = True
            if not one_ and config_sink(file_line(a_)[0]):
                # a configuration line is one statement, its entry point a deployment surface in prose: two records of one
                # class there are judged unless the list resolves their entry points to entries with none in common (strict,
                # loose, or the entries a cell's routes name) — two cells naming routes, none of them shared, were ruled two
                # findings above
                one_ = not apart_(ea_, la_, ua_, eb_, lb_, ub_)
            return "same" if one_ else None
        (fa_, na_), (fb_, nb_) = file_line(a_), file_line(b_)
        if fa_ == fb_ and abs(na_ - nb_) <= 5 and (both_un or text_eq or bool(ea_ and ea_ == eb_) or bool(ua_ and ua_ == ub_)):
            return "near"
        # two classes at one line of a configuration file are mostly one defect under two names, sometimes two checks: the
        # pair is judged unless the list resolves the entry points apart, each read as for one class there — from the
        # record's own `Entry point:` line, a record that states none `unavailable`
        if fa_ == fb_ and na_ == nb_ and na_ > 0 and config_sink(fa_):
            sa_, sb_ = ep_same(a_), ep_same(b_)
            if not apart_(ep_strict(sa_), ep_loose(sa_), unique_routes(sa_), ep_strict(sb_), ep_loose(sb_), unique_routes(sb_)):
                return "near"
        return None

    def also_line(block_: str, c_) -> bool:
        """The block names row `c_` on an `Also: <class> — <worker record> at <sink>` line: its worker record and class as
        whole tokens, its sink's file and line."""
        wr_, cl_ = wr_id(c_), c_[3].lower()
        f_, n_ = file_line(c_)
        for l_ in re.findall(r"(?m)^\**Also:\**\s*(.+)$", block_ or ""):
            t_ = re.sub(r"[`*]", "", l_)
            if re.search(r"(?<![\w/-])" + re.escape(wr_) + r"(?![\w-])", t_, re.I) and re.search(r"(?<![\w-])" + re.escape(cl_) + r"(?![\w-])", t_, re.I) \
                    and re.search(re.escape(f_.rsplit("/", 1)[-1]) + r":" + str(n_) + r"(?!\d)", t_):
                return True
        return False
    ans48: dict = {}
    for l_ in appendix.splitlines():
        m_ = re.match(r"^[-*+\s]*\**duplicate candidate:\**\s*`?([^`\s/]+/p\d+/[^`\s]+)`?\s*/\s*`?([^`\s]+)`?\s*(?:[—–]|--|-)\s*(.+)$", l_.strip(), re.I)
        if m_:
            ans48.setdefault(frozenset({m_.group(1).upper(), m_.group(2).upper()}), []).append(m_.group(3).strip(" `*"))

    FLOW_STEP = re.compile(r"\s*(?:→|->|⇒|=>|⟶|➜|➔)\s*")
    FLOW_CITE = re.compile(r"([\w./()\[\]@+" + dl_ + r"-]+\.\w+):(\d+)(?:\s*[-–]\s*(\d+))?")

    def flow_hops(c_) -> set:
        """The `path:line` hops a row's worker record's `Flow:` line names: the first citation of each step between its
        arrows (`A:12 → B:40 (calls C:9) → D:7` hops A:12, B:40 and D:7), never a step's later citations — an aside, a
        comparison — and, with no arrow, its first citation alone; a leading `(`, `[` or `./` dropped from the path;
        every line of a `path:<a>-<b>` range of at most 30 lines. Read as `sink_of` reads a sink."""
        if ("hops", c_[0]) not in memo48:
            parts_ = record_parts(re.sub(r"[`*]", "", c_[0]).strip())
            out_ = set()
            for step_ in FLOW_STEP.split(re.sub(r"[`*]", "", parts_[0] if parts_ else "")):
                m_ = FLOW_CITE.search(step_)
                if not m_:
                    continue
                lo_ = int(m_.group(2))
                hi_ = int(m_.group(3)) if m_.group(3) and lo_ <= int(m_.group(3)) <= lo_ + 30 else lo_
                for p_ in {m_.group(1), re.sub(r"^(?:\./)+", "", m_.group(1).lstrip("(["))}:
                    out_.update(canon(rel(f"{p_}:{n_}")) for n_ in range(lo_, hi_ + 1))
            memo48[("hops", c_[0])] = out_
        return memo48[("hops", c_[0])]

    def hop_pair(a_, b_) -> bool:
        """Two records of one entry point at two sinks, one record's `File:` sink a hop on the other's `Flow:` line: one
        missing check two workers report at two points of one data path — the Duplicates rule's hop merge, which the writer
        declares and `--duplicates` does not list. Both worker records must be found, and their `Entry point:` lines (read
        as `ep_same` reads them) must name one list entry by an exact reading — one strict entry or one set of route
        keys, neither naming two — never by words alone; the entry's own registration line is no hop between two of its
        findings."""
        if a_[3] == b_[3] and sink_of(a_) == sink_of(b_):
            return False  # one key: the Duplicates rule's own pairs
        if any(record_parts(re.sub(r"[`*]", "", x_[0]).strip()) is None for x_ in (a_, b_)):
            return False  # a row naming no worker record: nothing joins it
        pa_, pb_ = ep_same(a_), ep_same(b_)  # a cell the record does not bear out reads `unavailable`
        if unavail(pa_) or unavail(pb_):
            return False  # an entry point not stated: the Flow alone joins nothing
        ra_, rb_ = routes_of(pa_), routes_of(pb_)
        if ra_ and rb_ and not (ra_ & rb_):
            return False  # two cells naming other routes: two entry points
        ea_, eb_ = ep_strict(pa_), ep_strict(pb_)
        ka_, kb_ = route_keys(pa_), route_keys(pb_)
        if (ea_ and eb_ and ea_ != eb_) or (ka_ and kb_ and not (ka_ & kb_)):
            return False  # two list entries: two findings
        if not ((ea_ and ea_ == eb_) or (len(ka_) == 1 and ka_ == kb_)):
            return False  # one entry only by an exact reading: one strict entry, or one set of route keys — never words alone
        # the entry's own registration line stands on every Flow from it: two of its findings join at no hop there
        keys_ = {x_ for x_ in (ea_, eb_) if isinstance(x_, tuple)} | ka_ | kb_
        ent_ = {canon(rel(f"{k_[0]}:{k_[1]}")) for k_ in keys_}
        sa_, sb_ = sink_of(a_), sink_of(b_)
        return (sa_ not in ent_ and sa_ in flow_hops(b_)) or (sb_ not in ent_ and sb_ in flow_hops(a_))

    def answered_into(c_, t_) -> bool:
        """The pair's one answer line reads `merged into <t_'s VULN id>`."""
        got_ = ans48.get(frozenset({wr_id(c_), wr_id(t_)}), [])
        return len(got_) == 1 and re.match(r"(?i)merged into\s+`?" + re.escape(t_[6].strip()) + r"(?![\w-])", got_[0]) is not None

    def xmerge_why(c_, t_):
        """Why row `c_`, merged across keys into body row `t_`, is no valid duplicate merge, or None when it is."""
        why_ = []
        if not also_line(block_id.get(t_[6].upper(), ""), c_):
            why_.append(f"the kept block `{t_[6]}` holds no `Also: {c_[3]} — {c_[0]} at {c_[2]}` line")
        if corrected_key(c_[3], c_[2]) in copy_keys48:
            why_.append(f"its key `{c_[3]}|{sink_of(c_)}` is a ledger row of the pre-write copy — it stays a `body` row and the pair is `linked`")
        if sev_rank(c_) > sev_rank(t_):
            why_.append(f"its worker record is {record_sev(c_[0])} and the kept one {record_sev(t_[0])} — the lower severity is the one merged")
        return "; ".join(why_) or None
    def hop_why(c_, t_):
        """Why a declared hop merge of row `c_` into body row `t_` does not stand, or None when it does: a merged record
        whose key is a ledger row of the pre-write copy is never a hop merge's — undone, never `linked` (a hop pair is no
        listed pair); the kept block's `Also:` line; the lower worker severity merged."""
        if corrected_key(c_[3], c_[2]) in copy_keys48:
            return (f"its key `{c_[3]}|{sink_of(c_)}` is a ledger row of the pre-write copy, which no hop merge merges: undo "
                    f"`{c_[0]}` into its own body block and table row and drop the pair's `duplicate candidate:` line — a hop "
                    f"merge is never `linked`")
        why_ = []
        if not also_line(block_id.get(t_[6].upper(), ""), c_):
            why_.append(f"the kept block `{t_[6]}` holds no `Also: {c_[3]} — {c_[0]} at {c_[2]}` line")
        if sev_rank(c_) > sev_rank(t_):
            why_.append(f"its worker record is {record_sev(c_[0])} and the kept one {record_sev(t_[0])} — the lower severity is the one merged")
        return "; ".join(why_) or None
    ep_list_go = entry_list(plan)
    def group_overlap(c_, t_) -> bool:
        """Row `c_` and body row `t_` are one missing check's two records: one class, one entry point (the list entry each
        cell names, or the same words), and one's sink on the other's record's `Also at:` line — the kept row's read as its
        block holds it, with the records of its class merged into it."""
        if not t_ or c_[3] != t_[3]:
            return False
        ek_ = lambda x_: ep_id(x_[1]) or " ".join(re.sub(r"[`*]", "", x_[1] or "").lower().split())
        if ek_(c_) != ek_(t_):
            return False
        es_c_, es_t_ = ep_strict(ep_of(c_)), ep_strict(ep_of(t_))
        if es_c_ and es_t_ and es_c_ != es_t_:
            return False
        er_c_, er_t_ = entry_at(ep_of(c_) or "", ep_list_go, dl_), entry_at(ep_of(t_) or "", ep_list_go, dl_)
        if isinstance(er_c_, tuple) and isinstance(er_t_, tuple) and er_c_ != er_t_:
            return False  # two list entries, as STEP 2's `--overlaps` and the gate's `groups` read the records
        sc_, st_ = canon(rel(c_[2])), canon(rel(t_[2]))
        # the merged side read with the records of its own key merged into the same block: a group line its sibling holds
        sib_ = [c_] + [m_ for m_ in table_rows if m_ is not c_ and m_[4].lower() == "merged" and m_[6].upper() == c_[6].upper()
                       and m_[3] == c_[3] and canon(rel(m_[2])) == sc_ and ek_(m_) == ek_(c_)]
        return sc_ in {canon(rel(x_)) for x_ in block_group(t_, c_)} or st_ in {canon(rel(x_)) for r_ in sib_ for x_ in record_also(r_[0])}
    def group_merge(x_, y_) -> bool:
        """A `merged` row `x_` that is a group overlap of the `body` row `y_` it points at: merged into the block that holds
        the group's line, whatever the two worker severities — that block reads at the highest severity among its lines."""
        if not (x_[4].lower() == "merged" and y_[4].lower() == "body" and x_[6].upper() == y_[6].upper() and group_overlap(x_, y_)):
            return False
        sx_ = canon(rel(x_[2]))
        if sx_ == canon(rel(y_[2])):
            return False  # one key: a same-key duplicate, which the Duplicates rule's order merges
        at_x_ = {id(m_) for m_ in table_rows if m_[4].lower() == "merged" and canon(rel(m_[2])) == sx_}
        return sx_ in {canon(rel(s_)) for s_, h_ in block_holders(y_) if id(h_) not in at_x_}
    bad_merge, merge_fix, hop_merges = 0, [], 0
    partner_gate = review_partner_gated(plan)
    pdirect = review_partner_direct_gated(plan)  # a partner's own merge read by item (4)'s direct verdict, any route
    direct_ok, deferred4 = set(), []  # rows whose own merge stands without a partner; rows only a partner can carry, read last
    partner_merges = 0
    partner_wait, cut4_rows, bad4_rows = [], set(), set()  # rows joining through a partner, read last; rows the cut refuses; rows read wrong
    by_file4: dict = {}  # the body and merged rows of each sink file: a pair `--duplicates` lists sits in one file
    for x_ in table_rows:
        if x_[4].lower() in ("body", "merged"):
            by_file4.setdefault(file_line(x_)[0], []).append(x_)

    def partner_into(c_, t_):
        """A row `x_` merged into `t_`'s block, its own merge a pair `--duplicates` lists with `t_` (or one entry point, sink
        and class with it), that `c_` pairs with: the partner through which `c_` may join that block — or None."""
        for x_ in by_file4.get(file_line(c_)[0], []):
            if x_ is c_ or x_[4].lower() != "merged" or x_[6].upper() != t_[6].upper():
                continue
            if not ((ep_id(x_[1]), canon(rel(x_[2])), x_[3]) == (ep_id(t_[1]), canon(rel(t_[2])), t_[3]) or dup_pair(x_, t_)):
                continue
            if dup_pair(c_, x_):
                return x_
        return None

    def partner_cands(c_, t_):
        """From PARTNER_DIRECT_FROM: the rows merged into `t_`'s block that `c_` pairs with — a partner `c_` may join through
        when its own merge stands on item (4)'s direct verdict (`direct_ok`), whatever route carries it."""
        return [x_ for x_ in by_file4.get(file_line(c_)[0], []) if x_ is not c_ and x_[4].lower() == "merged"
                and x_[6].upper() == t_[6].upper() and dup_pair(c_, x_)]

    def pairs_named(c_):
        """The pairs `--duplicates` lists for row `c_`, as part A reads them after its merge is undone."""
        out_ = []
        for x_ in by_file4.get(file_line(c_)[0], []):
            if x_ is not c_ and dup_pair(c_, x_):
                if pdirect and x_[4].lower() == "merged" and x_[0] not in direct_ok:
                    continue  # a partner whose own merge stands only through a partner, or not at all: no block to join through it
                out_.append(f"`{c_[0]} / {x_[0]}` ({x_[6] if x_[4].lower() == 'body' else 'merged into ' + x_[6]})")
        return out_
    own_by_key: dict = {}  # each body row's (entry point, sink, class), the first body row holding it — read once, not per merge
    for b_ in body_rows:
        own_by_key.setdefault((ep_id(b_[1]), canon(rel(b_[2])), b_[3]), b_[6])
    # (row, kept VULN id, fix) of each merge no line written later can allow — two list entries, a group overlap turned
    # the wrong way, or keys apart with no `--duplicates` pair, hop merge or group overlap joining them: what the cut refuses
    merge_cut = []
    ledger_cut = review_ledger_gated(plan)

    def ledger_partner_fix(c_, x_):
        """The fix for a row joining through partner `x_` whose own key is a ledger row of the pre-write copy."""
        return (f"undo `{c_[0]}` into its own body block and table row — its key `{c_[3]}|{sink_of(c_)}` "
                f"is a ledger row of the pre-write copy, which no merge removes — and write its pair's line "
                f"`duplicate candidate: {c_[0]} / {x_[0]} — linked`, replacing any `merged into` line for the pair")

    def final4(c_, t_, kind_, note_):
        """Item (4)'s fix for a merge no rule allows, and whether the cut refuses it (a kept row, no `--duplicates` pair)."""
        rec_ep_ = record_entry(c_[0])
        rec_one_ = ep_single(rec_ep_) if rec_ep_ else None
        cut_ = bool(t_ and not kind_)
        if rec_one_ and rec_one_ != ep_id(c_[1]):
            # the cell, not the merge, is what differs: the row copies its worker record
            return (f"the entry-point cell of `{c_[0]}` differs from its worker record's `Entry point:` ({rec_ep_[:80]}) — copy the record's entry point into the cell, then read the merge again", cut_)
        own_ = own_by_key.get((ep_id(c_[1]), canon(rel(c_[2])), c_[3]))
        named_ = pairs_named(c_) if (partner_gate and t_ and not kind_ and not own_) else []
        return ((f"point `{c_[0]}` at `{own_}`, the body row with its own entry point, sink and class" if own_ else f"undo `{c_[0]}` into its own body block and table row") + note_
                + (" — then judge, in the same start, the pairs `--duplicates` lists for it: " + ", ".join(named_[:6])
                   + (f" and {len(named_) - 6} more" if len(named_) > 6 else "")
                   + ": a pair whose two records name one absent check on one data path from one entry point is merged — "
                   "the lower worker severity merged into the other's block, or into the block that other row is merged "
                   "into — and any other leaves the row `body`" if named_ else ""), cut_)
    ek_txt = lambda k_: f"{k_[0]}:{k_[1]}" + (f" {k_[2]}" if len(k_) > 2 else "")  # an entry key, its name when its line holds two
    for c in merged_rows:
        b0_, m0_ = bad_merge, len(merge_cut)
        try:
            t = body_by_id.get(c[6].upper())
            kind4 = None
            if t and (ep_id(t[1]), canon(rel(t[2])), t[3]) == (ep_id(c[1]), canon(rel(c[2])), c[3]):
                # the cells agree; the records must too: two list entries are two findings, a cell rewritten to match or not
                es_c, es_t = ep_strict(ep_of(c)), ep_strict(ep_of(t))
                if es_c and es_t and es_c != es_t:
                    bad_merge += 1
                    merge_fix.append(f"`{c[0]}`'s record names the entry `{ek_txt(es_c)}` and the kept `{t[0]}`'s `{ek_txt(es_t)}` — two list entries are two findings: undo `{c[0]}` into its own body block and table row, its cell its record's entry point")
                    merge_cut.append((c[0], c[6], merge_fix[-1]))
                elif not (es_c and es_t):
                    # records naming their entry points by route, not `file:line`: routes that each name one list entry, those
                    # entries none in common, are two entry points (`GET /graphql` and `POST /graphql` of one line); a route no
                    # entry holds, or words alone, decide nothing here
                    kc4, kt4 = route_keys(ep_of(c)), route_keys(ep_of(t))
                    if kc4 and kt4 and not (kc4 & kt4):
                        bad_merge += 1
                        merge_fix.append(f"`{c[0]}`'s record and the kept `{t[0]}`'s name two entry points, "
                                         f"`{', '.join(sorted(routes_all(ep_of(c))))}` and `{', '.join(sorted(routes_all(ep_of(t))))}` — two entry points "
                                         f"are two findings: undo `{c[0]}` into its own body block and table row, its cell its record's entry point")
                        merge_cut.append((c[0], c[6], merge_fix[-1]))
                continue
            if t and (ep_id(t[1]), canon(rel(t[2])), t[3]) != (ep_id(c[1]), canon(rel(c[2])), c[3]):
                # a duplicate the writer judged: its `duplicate candidate:` line reads `merged into` the kept row, and a merge
                # across keys also keeps both classes visible, merges the lower severity and never a ledger key of the copy
                kind4 = dup_pair(c, t)
                if kind4 == "near" and ledger_cut and corrected_key(c[3], c[2]) in copy_keys48 and not group_overlap(c, t):
                    # a ledger key of the pre-write copy is never merged away: no line written later allows this merge, so the
                    # cut refuses it — undone into its own body row, the pair answered `linked` (item 48 reads that line); a group
                    # overlap is read from the records, as the cut reads it before any report exists, and left to its own rule
                    merge_cut.append((c[0], c[6], f"undo `{c[0]}` into its own body block and table row — its key `{c[3]}|{sink_of(c)}` "
                                      f"is a ledger row of the pre-write copy, which no merge removes — and write its pair's line "
                                      f"`duplicate candidate: {c[0]} / {t[0]} — linked`, replacing any `merged into` line for the pair"))
                if kind4 in ("entry", "same") and answered_into(c, t) and sev_rank(c) <= sev_rank(t):
                    continue
                if kind4 == "near" and answered_into(c, t) and not xmerge_why(c, t):
                    continue
                # a group overlap: two records of one missing check at one class and entry point, one's sink on the other's
                # `Also at:` line — item (48) asks for this merge, and a block cannot leave its record's `Also at:` line
                if group_merge(c, t):
                    continue  # merged into the block that holds the group's line, the one way a group overlap is merged
                if group_overlap(c, t):
                    # the other way round: the group's line would leave the report, or stand only as a Flow hop
                    bad_merge += 1
                    merge_fix.append(f"`{c[0]}` and `{t[0]}` are a group overlap merged the wrong way round — turn the merge round: `{t[0]}`, whose sink stands on the group's `Also at:` line, is the one merged, into the block that holds that line, which reads at the highest severity among its lines")
                    merge_cut.append((c[0], c[6], merge_fix[-1]))
                    continue
            if t and kind4 is None and (ep_id(t[1]), canon(rel(t[2])), t[3]) != (ep_id(c[1]), canon(rel(c[2])), c[3]) and hop_pair(c, t):
                # a hop merge: one entry point's records of one missing check at two points of one data path, declared on a
                # `duplicate candidate:` line, the lower worker severity merged and the kept block's `Also:` line naming it — read
                # after the group overlaps, so a group merged the wrong way round stays that
                why_h = hop_why(c, t)
                if answered_into(c, t) and not why_h:
                    hop_merges += 1
                    continue
                if ledger_cut and corrected_key(c[3], c[2]) in copy_keys48:
                    # no hop merge merges a ledger key of the pre-write copy, and a hop pair is never `linked`
                    merge_cut.append((c[0], c[6], f"undo `{c[0]}` into its own body block and table row and drop the pair's "
                                      f"`duplicate candidate:` line — its key `{c[3]}|{sink_of(c)}` is a ledger row of the pre-write "
                                      f"copy, which no hop merge merges, and a hop pair is never `linked`"))
                bad_merge += 1
                hop_s = sink_of(c) if sink_of(c) in flow_hops(t) else sink_of(t)
                n_l = len(ans48.get(frozenset({wr_id(c), wr_id(t)}), []))
                if answered_into(c, t):
                    merge_fix.append(f"`{c[0]}` is merged into `{c[6]}` as a hop merge, but {why_h}")
                else:
                    merge_fix.append((f"`{c[0]}` and `{t[0]}` hold {n_l} `duplicate candidate:` lines — one line answers a pair, "
                                      f"`merged into {c[6]}`" if n_l > 1 else
                                      f"`{c[0]}` and `{t[0]}` name one entry point and `{hop_s}` is a hop on the other's `Flow:` line — a hop merge "
                                      f"stands as the writer's judgement: write `duplicate candidate: {c[0]} / {t[0]} — merged into {c[6]}` when "
                                      f"both records name one missing check on that path, else undo `{c[0]}` into its own body block and table row")
                                     + (f"; the merge also needs: {why_h}" if why_h else ""))
                continue
            if pdirect and t and kind4 is None:
                # read after every row's own merge: a listed pair partner standing in `t`'s block on item (4)'s own verdict
                # carries this row, else the undo below — both read once every partner's own merge is known
                deferred4.append((c, t))
                continue
            x_p = partner_into(c, t) if (partner_gate and t and kind4 is None) else None
            if x_p is not None:
                # one finding over three records: `c` pairs with `x_p`, which is merged into `t`'s block along its own pair — `c`
                # joins that block as any merge does (the kept block's `Also:` line, the lower worker severity merged, never a
                # ledger key of the copy); the pair `c / x_p`, both rows in one block, the table answers
                if ledger_cut and corrected_key(c[3], c[2]) in copy_keys48:
                    merge_cut.append((c[0], c[6], ledger_partner_fix(c, x_p)))
                    bad_merge += 1
                    merge_fix.append(merge_cut[-1][2])
                    continue
                # read after every row's own merge: a partner whose own merge is refused or bad takes this row with it
                partner_wait.append((c, x_p, t, [w_ for w_ in (xmerge_why(c, t) or "").split("; ") if w_]))
                continue
            if not t or (ep_id(t[1]), canon(rel(t[2])), t[3]) != (ep_id(c[1]), canon(rel(c[2])), c[3]):  # one sink, whichever line form each row cites
                bad_merge += 1
                if t and kind4 and answered_into(c, t):
                    # judged a duplicate, recorded so, and short of what the merge needs
                    why4 = xmerge_why(c, t) if kind4 == "near" else (f"its worker record is {record_sev(c[0])} and the kept one {record_sev(t[0])} — the lower severity is the one merged" if sev_rank(c) > sev_rank(t) else None)
                    merge_fix.append(f"`{c[0]}` is merged into `{c[6]}` as a duplicate, but {why4}")
                    continue
                dup_note4 = " — then judge the pair from `python3 .llm-sast-scanner-cache/recheck.py --duplicates`, never writing a line for a merge nobody judged" if t and kind4 else ""
                own_blk = block_id.get(c[6].upper()) if not t else None
                wr_line = re.search(r"^\**Worker record:\**\s*`?([^`\s]+)", own_blk or "", re.M)
                if own_blk and wr_line and wr_line.group(1).upper() == c[0].upper():
                    # the block this row points at is the row's own: the record is a body record, not a merge
                    merge_fix.append(f"`{c[0]}` points at `{c[6]}`, its own body block, which no `body` row carries — its disposition is `body`")
                    continue
                fx4_, cut4_ = final4(c, t, kind4, dup_note4)
                merge_fix.append(fx4_)
                if cut4_:  # a kept row and no `--duplicates` pair: the cut refuses it (a pair is the writer's to judge, later)
                    merge_cut.append((c[0], c[6], fx4_))
        finally:
            if len(merge_cut) > m0_:
                cut4_rows.add(c[0])  # a merge the cut refuses: no partner for another row at the cut
            if bad_merge > b0_:
                bad4_rows.add(c[0])  # a merge read wrong at the end: no partner for another row until it is set right
            if pdirect and bad_merge == b0_ and len(merge_cut) == m0_ and not (deferred4 and deferred4[-1][0] is c):
                direct_ok.add(c[0])  # its own merge stands, read without partners: a row another may join through
    for c, t in deferred4:  # from PARTNER_DIRECT_FROM: merges only a pair partner can carry, read with every own merge known
        elig_ = [x_ for x_ in partner_cands(c, t) if x_[0] in direct_ok]
        if elig_:
            x_p = elig_[0]  # one finding over three records: `c` joins the block as any merge does
            if ledger_cut and corrected_key(c[3], c[2]) in copy_keys48:
                merge_cut.append((c[0], c[6], ledger_partner_fix(c, x_p)))
                bad_merge += 1
                merge_fix.append(merge_cut[-1][2])
                continue
            why_p = [w_ for w_ in (xmerge_why(c, t) or "").split("; ") if w_]
            if why_p:
                bad_merge += 1
                merge_fix.append(f"`{c[0]}` is merged into `{c[6]}`, the block its pair partner `{x_p[0]}` is merged into, but " + "; ".join(why_p))
            else:
                partner_merges += 1
            continue
        bad_merge += 1  # no listed partner stands in the block on its own merge: the undo item (4) writes for any such merge
        fx4_, cut4_ = final4(c, t, None, "")
        merge_fix.append(fx4_)
        if cut4_:
            merge_cut.append((c[0], c[6], fx4_))
    for c, x_p, t, why_p in partner_wait:
        if x_p[0] in cut4_rows:
            bad_merge += 1
            merge_fix.append(f"undo `{c[0]}` into its own body block and table row — it joins `{c[6]}` through its pair partner "
                             f"`{x_p[0]}`, whose own merge into `{c[6]}` is refused too — then judge the pairs `--duplicates` "
                             f"lists for it as any pair")
            merge_cut.append((c[0], c[6], merge_fix[-1]))
        elif x_p[0] in bad4_rows:
            bad_merge += 1
            merge_fix.append(f"`{c[0]}` joins `{c[6]}` through its pair partner `{x_p[0]}`, whose own merge reads wrong — set that "
                             f"merge right and this one reads with it, else undo `{c[0]}` into its own body block and table row")
        elif why_p:
            bad_merge += 1
            merge_fix.append(f"`{c[0]}` is merged into `{c[6]}`, the block its pair partner `{x_p[0]}` is merged into, but " + "; ".join(why_p))
        else:
            partner_merges += 1
    seen_cut = set()  # one line per row: the first reason found stands (a ledger key's undo before any other turn)
    merge_cut = [x_ for x_ in merge_cut if not (x_[0] in seen_cut or seen_cut.add(x_[0]))]
    if getattr(args, "merge_identity", False):
        # the session's cut reads these before it cuts: a merge no line written later can allow is part A's to undo
        for r_, v_, f_ in merge_cut:
            print(f"merge identity: {r_} | {v_} | {' '.join(f_.split())}")
        print(f"merge table: malformed rows {malformed}")
        print(f"merge identities: {len(merge_cut)}")
        return 0
    undo_ids4 = set(re.findall(r"undo `([^`]+)` into its own body block", " ".join(merge_fix)))
    sd4 = review_standing(target, plan) if undo_ids4 else {}
    undo4 = sum(1 for c in merged_rows if sd4 and c[0] in undo_ids4
                and (canon(rel(re.sub(r"[`*]", "", c[2]).strip())), re.sub(r"[`*]", "", c[3]).strip()) in sd4)
    carry4 = (f"; {undo4} of the rows undone sit at a sink and class whose earlier verdict stands: each starts with that "
              "verdict as its cell, as the continuity rule starts every row there, and its id goes into the join's correction") if undo4 else ""
    emit("merges with a different entry point", f"{bad_merge} (of {len(merged_rows)} merged rows; table rows {len(table_rows)} | malformed rows {malformed})"
         + (f" | hop merges {hop_merges}" if hop_merges else "") + (f" | through a pair partner {partner_merges}" if partner_merges else ""), None, bad_merge == 0 and malformed == 0,
         "; ".join([x for x in ("; ".join(merge_fix[:6]) + (" …" if len(merge_fix) > 6 else "") + (", then re-count the histogram, the close-out and the ledger from what is written" if any(m.startswith("undo") for m in merge_fix) else "") + carry4,
                              "rewrite each malformed row as seven cells whose fifth is a disposition word" if malformed else "") if x]))

    # 48. duplicates — every pair of `body`/`merged` rows that may be one finding has one `duplicate candidate:` line
    # judging it, `merged into <the kept block's VULN id>`, `distinct: <what differs>` or `linked`, and the table bears
    # the answer out; a pair the table already answers — one key, one row merged into the other, or both rows merged into
    # one body row — needs none, and a line on it that agrees is no stray
    rec_rows = [c for c in table_rows if c[4].lower() in ("body", "merged")]
    by_file48: dict = {}
    for c in rec_rows:
        by_file48.setdefault(file_line(c)[0], []).append(c)
    cand48, skip48 = {}, {}
    for rows_ in by_file48.values():
        for i_ in range(len(rows_)):
            for j_ in range(i_ + 1, len(rows_)):
                a_, b_ = rows_[i_], rows_[j_]
                kind_ = dup_pair(a_, b_)
                if not kind_:
                    continue
                pair_ = frozenset({wr_id(a_), wr_id(b_)})
                into_ = any(x_[4].lower() == "merged" and y_[4].lower() == "body" and x_[6].upper() == y_[6].upper() and ep_id(x_[1]) == ep_id(y_[1]) for x_, y_ in ((a_, b_), (b_, a_)))
                both_into = a_[4].lower() == b_[4].lower() == "merged" and a_[6].upper() == b_[6].upper()
                if both_into or (into_ and a_[3] == b_[3] and sink_of(a_) == sink_of(b_)):
                    skip48[pair_] = (kind_, a_, b_)
                else:
                    cand48[pair_] = (kind_, a_, b_)
    if getattr(args, "duplicates", False):
        # the writer's worklist: every pair to judge, with what it needs to tell `merged into` from `linked`
        if not table_rows:
            print("duplicates: error — no disposition table rows yet: write `.llm-sast-scanner-cache/disposition-table.md` first; nothing listed")
            return 2
        for pair_, (kind_, a_, b_) in sorted(cand48.items(), key=lambda x_: (x_[1][0], sorted(x_[0]))):
            side_ = lambda c_: (f"{c_[0]} ({c_[6] if c_[4].lower() == 'body' else 'merged into ' + c_[6]}, {record_sev(c_[0]) or '?'}, {c_[3]} at {sink_of(c_)}, "
                                f"{'ledger key of the copy' if corrected_key(c_[3], c_[2]) in copy_keys48 else 'no ledger key'}; entry point: {(ep_same(c_) if kind_ != 'near' else ep_of(c_))[:90]}"
                                f"{' — its record states none and does not name its cell' if kind_ != 'near' and ep_same(c_) and memo48[('same', c_[0])][1] else ''}"
                                f"{' — its record states none: this is its cell' if kind_ == 'near' and not unavail(c_[1]) and no_line_(c_) else ''})")
            got_ = ans48.get(pair_, [])
            print(f"duplicate pair {kind_}: {side_(a_)} <> {side_(b_)} | answer: {got_[0][:60] if len(got_) == 1 else ('none' if not got_ else f'{len(got_)} lines')}")
        print(f"duplicate pairs: {len(cand48)} to answer | {len(skip48)} the table answers")
        # recheck item (51)'s reading made early: a `merged` row whose worker record outranks its kept `body` row's —
        # the higher record is the one kept, before the body, the histogram and the counts are taken
        R51 = {"CRITICAL": 5, "HIGH": 4, "MEDIUM": 3, "LOW": 2, "INFO": 1, "INFORMATIONAL": 1}
        n51d = 0
        for c_ in merged_rows:
            t_ = body_by_id.get(c_[6].upper())
            sc_, st_ = record_sev(c_[0]), (record_sev(t_[0]) if t_ else None)
            if t_ and sc_ and st_ and R51.get(sc_, 0) > R51.get(st_, 0) and not group_merge(c_, t_):
                n51d += 1
                print(f"merge severity: {c_[0]} ({sc_}) is merged into {t_[6]} ({t_[0]}, {st_}) — keep {c_[0]} as the `body` row and merge {t_[0]} into it")
        if n51d:
            print(f"merge severity: {n51d} merged records outrank their kept record")
        # item (48)'s `Also at` reading made early: a `body` record whose sink stands on another `body` record's `Also at:`
        # line at one class and entry point is that group's — the writer merges it before the body is rendered
        ekd_ = lambda x_: ep_id(x_[1]) or " ".join(re.sub(r"[`*]", "", x_[1] or "").lower().split())
        bodyd_ = [x_ for x_ in table_rows if x_[4].lower() == "body"]
        atd_: dict = {}
        for x_ in bodyd_:
            atd_.setdefault((x_[3], ekd_(x_), canon(rel(x_[2]))), []).append(x_)
        ngo_ = 0
        vd_ = re.search(r"v(\d+)\.(\d+)\.(\d+)", corrected_str(plan, "wrapper:") or "")
        step2d_ = bool(vd_) and tuple(int(z_) for z_ in vd_.groups()) >= (2, 26, 12)  # STEP 2 read the files against each other
        for x_ in bodyd_:
            seen_ = set()
            for s0_, h_ in block_holders(x_):
                s_ = canon(rel(s0_))
                if s_ in seen_:
                    continue
                seen_.add(s_)
                for o_ in atd_.get((x_[3], ekd_(x_), s_), []):
                    if o_ is not x_:
                        ngo_ += 1
                        print(f"group overlap: {o_[0]} ({o_[3]} at {s_}) stands on {h_[0]}'s `Also at:` line (block {x_[6]}) at one class and entry point — merge it into that block, which reads at the highest severity among its lines"
                              + ("; a fix of its own STEP 2 left on the line is named on its own `Also:` line" if step2d_ else ""))
        if ngo_:
            print(f"group overlap: {ngo_} records stand on another record's `Also at:` line")
        return 0
    bad48, n_m, n_d, n_l, unans_l = [], 0, 0, 0, []
    clause48: dict = {}  # each `distinct` clause, normalised, with the class pairs and ids of the pairs it answers
    kinds48 = Counter(k_ for k_, _, _ in cand48.values())

    def merged_to(x_, k_):
        return (x_[4].lower() == "body" and x_[6].upper() == k_) or (x_[4].lower() == "merged" and x_[6].upper() == k_)
    # a merged row is read as the body block its `body record` cell names, a body row as itself
    kept_ = lambda x_: x_ if x_[4].lower() != "merged" else next(
        (y_ for y_ in table_rows if y_[4].lower() == "body" and y_[6].upper() == x_[6].upper()), x_)
    for pair_, (kind_, a_, b_) in sorted(cand48.items(), key=lambda x_: sorted(x_[0])):
        got_ = ans48.get(pair_, [])
        ids_ = f"{a_[0]} / {b_[0]}"
        if len(got_) != 1:
            # a merged row has no VULN id of its own: it reads as the block it is merged into, as `--duplicates` lists it
            vid_ = lambda x_: x_[6] if x_[4].lower() != "merged" else f"merged into {x_[6]}"
            unans_l.append(f"`{ids_}` ({kind_}: {vid_(a_)} {a_[3]} at {sink_of(a_)}; {vid_(b_)} {b_[3]} at {sink_of(b_)})" + (f" — {len(got_)} lines" if got_ else ""))
            continue
        ans_ = got_[0]
        into_ = re.match(r"(?i)merged into\s+`?(vuln-[\w-]*\d)", ans_)
        if into_:
            n_m += 1
            k_ = into_.group(1).upper()
            if not (merged_to(a_, k_) and merged_to(b_, k_) and "merged" in {a_[4].lower(), b_[4].lower()}):
                bad48.append(f"`{ids_}` reads `merged into {k_}`, but the table does not merge the pair into `{k_}` — each row `{k_}`'s body row or a `merged` row pointing at it")
            elif any(x_[4].lower() == "merged" and y_[4].lower() == "body" and sev_rank(x_) > sev_rank(y_) and not group_merge(x_, y_) for x_, y_ in ((a_, b_), (b_, a_))):
                bad48.append(f"`{ids_}` merges the higher worker severity into the lower — the lower is the one merged")
        elif re.match(r"(?i)distinct\b", ans_):
            n_d += 1
            if any(x_[4].lower() == "merged" and y_[4].lower() == "body" and x_[6].upper() == y_[6].upper() for x_, y_ in ((a_, b_), (b_, a_))):
                bad48.append(f"`{ids_}` reads `distinct`, but one row is merged into the other")
            elif (kept_(a_) is not a_ or kept_(b_) is not b_) and kept_(a_) is not kept_(b_) and kept_(a_)[4].lower() == kept_(b_)[4].lower() == "body" \
                    and any(re.match(r"(?i)linked\b", x_) for x_ in ans48.get(frozenset({wr_id(kept_(a_)), wr_id(kept_(b_))}), [])):
                bad48.append(f"`{ids_}` reads `distinct`, but its rows are held by the kept blocks `{kept_(a_)[6]}` / `{kept_(b_)[6]}`, "
                             f"whose own pair reads `linked` — the pair reads `linked` too")
            elif not re.match(r"(?i)distinct:\s*\S", ans_):
                bad48.append(f"`{ids_}` reads `distinct` with no clause saying what differs")
            cl_ = re.match(r"(?i)distinct:\s*(.*\S)", ans_)
            if cl_:
                clause48.setdefault(" ".join(re.sub(r"[^\w\s]", " ", cl_.group(1).lower()).split()), []).append(
                    (tuple(sorted((a_[3].lower(), b_[3].lower()))), ids_, cl_.group(1)))
        elif re.match(r"(?i)linked\b", ans_):
            n_l += 1
            # a row merged into the block linked to the other — three records of one defect over two keys — is read as the
            # block that holds it: the link is the two kept blocks'
            ka_, kb_ = kept_(a_), kept_(b_)
            if (ka_ is not a_ or kb_ is not b_) and ka_ is not kb_ and ka_[4].lower() == kb_[4].lower() == "body":
                # the kept blocks, when they are a listed pair, are answered `linked` themselves: the link is theirs
                kp_ = frozenset({wr_id(ka_), wr_id(kb_)})
                if kp_ in cand48 and not any(re.match(r"(?i)linked\b", x_) for x_ in ans48.get(kp_, [])):
                    bad48.append(f"`{ids_}` reads `linked` through the kept blocks `{ka_[6]}` / `{kb_[6]}`, but their own pair "
                                 f"`{ka_[0]} / {kb_[0]}` is not answered `linked` — one link, read alike on every pair it joins")
                    continue
                ids_ = f"{ids_} (read as the kept blocks `{ka_[6]}` / `{kb_[6]}`, records `{ka_[0]}` / `{kb_[0]}`)"
                a_, b_ = ka_, kb_
            # linked: the record that would be merged away — the lower severity, either on a tie — holds a ledger key
            away_ = [x_ for x_, y_ in ((a_, b_), (b_, a_)) if sev_rank(x_) <= sev_rank(y_)]
            why_l = ([] if a_[4].lower() == b_[4].lower() == "body" else ["both rows stay `body`"]) \
                + ([] if (a_[3], sink_of(a_)) != (b_[3], sink_of(b_)) else ["one key needs no ledger guard — the pair is `merged into` or `distinct`"]) \
                + ([] if all(corrected_key(x_[3], x_[2]) in copy_keys48 for x_ in away_) else ["the record merged away would hold no ledger key of the copy — the pair is `merged into` or `distinct`"]) \
                + ([] if also_line(block_id.get(a_[6].upper(), ""), b_) and also_line(block_id.get(b_[6].upper(), ""), a_) else [f"each block names the other on an `Also:` line"])
            if why_l:
                bad48.append(f"`{ids_}` reads `linked`, but " + "; ".join(why_l))
        else:
            one_in_ = next((x_ for x_, y_ in ((a_, b_), (b_, a_)) if x_[4].lower() == "merged" and y_[4].lower() == "body"
                            and x_[6].upper() != y_[6].upper() and (not pdirect or x_[0] in direct_ok)), None) if review_partner_gated(plan) else None
            other_ = (b_ if one_in_ is a_ else a_) if one_in_ is not None else None
            bad48.append(f"`{ids_}` reads `{ans_[:40]}` — `merged into <VULN id>`, `distinct: <what differs>` or `linked`"
                         + (f"; one finding, `{other_[0]}` joins `{one_in_[6]}`, the block `{one_in_[0]}` is merged into — its row "
                            f"`merged` into `{one_in_[6]}`, that block's `Also:` line naming it, the lower worker severity merged — "
                            f"and the pair, both rows in one block, needs no line" if one_in_ is not None else ""))
    # a line on a pair the table answers agrees with it or is wrong; a line on no pair is a stray
    for pair_, (kind_, a_, b_) in skip48.items():
        for ans_ in ans48.get(pair_, []):
            into_ = re.match(r"(?i)merged into\s+`?(vuln-[\w-]*\d)", ans_)
            if not (into_ and merged_to(a_, into_.group(1).upper()) and merged_to(b_, into_.group(1).upper())):
                bad48.append(f"`{a_[0]} / {b_[0]}` reads `{ans_[:40]}`, but the table merges the pair into `{a_[6] if a_[4].lower() == 'body' else b_[6] if b_[4].lower() == 'body' else a_[6]}`")
            elif any(x_[4].lower() == "merged" and y_[4].lower() == "body" and sev_rank(x_) > sev_rank(y_) and not group_merge(x_, y_) for x_, y_ in ((a_, b_), (b_, a_))):
                bad48.append(f"`{a_[0]} / {b_[0]}` merges the higher worker severity into the lower — the lower is the one merged")
    rows_wr48: dict = {}
    for c_ in table_rows:
        if c_[4].lower() in ("body", "merged"):
            rows_wr48.setdefault(wr_id(c_), c_)

    def hop_line48(k_) -> bool:
        """The one line on a hop merge the table makes (the Duplicates rule), which `--duplicates` does not list: no stray.
        Any other line on such a pair — a second line, another answer, a merge the table does not make — is one."""
        ids_ = sorted(k_)
        got_ = ans48.get(k_, [])
        if len(ids_) != 2 or len(got_) != 1 or not all(i_ in rows_wr48 for i_ in ids_):
            return False
        a_, b_ = rows_wr48[ids_[0]], rows_wr48[ids_[1]]
        into_ = re.match(r"(?i)merged into\s+`?(vuln-[\w-]*\d)", got_[0])
        return bool(into_ and "merged" in (a_[4].lower(), b_[4].lower()) and merged_to(a_, into_.group(1).upper())
                    and merged_to(b_, into_.group(1).upper()) and hop_pair(a_, b_))
    stray48 = sorted(" / ".join(sorted(k_)) for k_ in ans48 if k_ not in cand48 and k_ not in skip48 and not hop_line48(k_))
    # a clause that names what differs in its own pair fits no pair of other classes: one clause answering three or more
    # pairs of two or more class pairs, across two or more groups of records its pairs join, judged none of them (an
    # analogous pair's clause repeats over one class pair; one clause may name every difference in one group of records
    # that pair with each other)
    def groups48(v_):
        root_: dict = {}
        def find_(x_):
            while root_.setdefault(x_, x_) != x_:
                x_ = root_[x_]
            return x_
        for _, ids_, _ in v_:
            a_, b_ = (s_.strip() for s_ in ids_.split(" / ", 1))
            root_[find_(a_)] = find_(b_)
        return len({find_(x_) for x_ in list(root_)})
    rep48 = sorted(((c_, v_) for c_, v_ in clause48.items()
                    if len(v_) >= 3 and len({k_ for k_, _, _ in v_}) >= 2 and groups48(v_) >= 2), key=lambda x_: -len(x_[1]))
    if rep48:
        c_, v_ = rep48[0]
        bad48.append(f"{sum(len(w_) for _, w_ in rep48)} pair(s) answered by {len(rep48)} `distinct` clause(s) repeated across class pairs — "
                     f"`distinct: {v_[0][2].replace('`', '')[:100]}` answers {len(v_)} pairs of {len({k_ for k_, _, _ in v_})} class pairs over {groups48(v_)} groups of records, so it names what differs in none of "
                     "them: judge each such pair from its two records — `merged into` the kept block's VULN id when both name the same absent "
                     "check on the same data path from one entry point, else `distinct: <the two entry points, checks, parameters or guards "
                     "its own records name>`: " + ", ".join(f"`{i_}`" for _, i_, _ in v_[:6]) + (f" … and {len(v_) - 6} more" if len(v_) > 6 else ""))
    if unans_l:
        bad48.append(f"{len(unans_l)} pair(s) have no one `duplicate candidate:` line — judge each from its two records: one finding only when both name the same absent check on the same data path from one entry point, the lower severity then `merged into` the other's VULN id (the kept block's last line `Also: <class> — <worker record> at <sink>` when class or sink differ), never merging away a ledger key of the pre-write copy (then `linked`, both blocks naming each other on `Also:` lines), else `distinct: <what differs>`; a row already `merged` into a block has no VULN id of its own — the other row goes into that block only as its own merge with that block's row (a pair `--duplicates` lists, a hop merge or a group overlap, written on that pair's own line), and only then does this pair's line read `merged into` that block's id; `python3 .llm-sast-scanner-cache/recheck.py --duplicates` lists every pair with its ledger keys: "
                     + ", ".join(unans_l[:10]) + (f" … and {len(unans_l) - 10} more" if len(unans_l) > 10 else ""))
    if stray48:
        bad48.append(f"`duplicate candidate:` lines at {', '.join('`' + x_ + '`' for x_ in stray48[:3])} — no pair: a line is written only for a pair `--duplicates` lists, or for a hop merge the table makes (the Duplicates rule)")
    # a line both on one finding's `Also at:` line and another finding's own `File:` sink, at one class and entry point,
    # is one defect counted twice: the line is the group's (the record merged into it) or its own (off the `Also at:` line)
    fins48 = [c for c in table_rows if c[4].lower() in ("body", "promoted")]
    ep_k48 = lambda c_: ep_id(c_[1]) or " ".join(re.sub(r"[`*]", "", c_[1] or "").lower().split())
    at_sink48: dict = {}
    for c in fins48:
        at_sink48.setdefault((c[3], ep_k48(c), canon(rel(c[2]))), []).append(c)
    also_twice48 = []
    for c in fins48:
        seen48_ = set()
        for s0_, h_ in block_holders(c):
            s_ = canon(rel(s0_))
            if s_ in seen48_:
                continue
            seen48_.add(s_)
            also_twice48 += [(h_, o_, s_) for o_ in at_sink48.get((c[3], ep_k48(c), s_), []) if o_ is not c]
    v48_ = re.search(r"v(\d+)\.(\d+)\.(\d+)", corrected_str(plan, "wrapper:") or "")
    step2_48 = bool(v48_) and tuple(int(x_) for x_ in v48_.groups()) >= (2, 26, 12)  # STEP 2 read the files against each other
    for k_, (c, o_, s_) in enumerate(also_twice48[:4]):
        bad48.append(f"`{o_[0]}`'s sink `{s_}` stands on `{c[0]}`'s `Also at:` line at one class and entry point — one defect counted twice: "
                     "merge the record into the block that holds the group's line, which reads at the highest severity among its lines (item (4) reads such a merge as one finding's: a block cannot leave its record's `Also at:` line)"
                     + (" — a fix of its own STEP 2 left on the line is named on that record's own `Also:` line" if k_ == 0 and step2_48 else ""))
    if len(also_twice48) > 4:
        bad48.append(f"… and {len(also_twice48) - 4} more sinks on an `Also at:` line that are another finding's own")
    n_lines = sum(len(v_) for v_ in ans48.values())
    stated48 = ints(r"^[-*\s]*\**duplicate candidates:\**\s*(\d+)", appendix)
    if not ((stated48[0] == n_lines) if stated48 else not n_lines and not cand48):
        bad48.append(f"the appendix line reads `duplicate candidates: {n_lines}`, the `duplicate candidate:` lines written")
    emit("duplicates", f"pairs {len(cand48)} (entry {kinds48['entry']} | same {kinds48['same']} | near {kinds48['near']}) | answered merged {n_m} | distinct {n_d} | linked {n_l} | unanswered {len(unans_l)} | lines at no pair {len(stray48)} | pairs the table answers {len(skip48)} | repeated clauses {len(rep48)}" + (f" | Also at lines that are another finding's sink {len(also_twice48)}" if also_twice48 else ""),
         str(stated48[0]) if stated48 else "absent", not bad48, "; ".join(bad48[:6]) + (" …" if len(bad48) > 6 else "") if bad48 else None)

    # 5. config clearances rewritten
    rec_head = re.compile(r"^(?:#+ )?\[(CRITICAL|HIGH|MEDIUM|LOW|INFO[A-Z]*)\] VULN-", re.I)
    def disposition_lines(text: str):
        # the lines outside finding records: a record runs from its `[SEVERITY] VULN-` heading to the next record or `#` heading
        inside, fence = False, False
        for n_, l in enumerate(text.splitlines(), 1):
            if re.match(r"^\s*(?:```|~~~)", l):
                fence = not fence  # a `---` or a heading inside a fenced block is the block's text, never a record's end
            elif fence:
                pass
            elif rec_head.match(l):
                inside = True
            elif re.match(r"^#{1,6} ", l) or re.match(r"^\s*(?:-{3,}|\*{3,}|_{3,})\s*$", l) or re.match(
                    r"^\*\*(?:Clearance|Coverage|Pass log|Convergence|Hardening|Positive|Hits)\b[^*]*\*\*:?\s*$", l, re.I):
                inside = False
            if not inside:
                yield n_, l
    # a phrase inside an absence claim — its clause opens `no`, `none of`, `neither` or `nor` and lists what the partition
    # lacks (`SAFE in p3 — no IaC resource-attribute … or vendor non-production endpoint surface in this partition`) — names
    # a class found absent, not a configuration a clearance rests on: a writer told to rewrite one had no sink to rewrite
    def cfg_absent(l_):
        for m_ in CONFIG_PHRASES.finditer(l_):
            st_ = max([l_.rfind(c_, 0, m_.start()) for c_ in ("—", "–", ";", ":", ". ", "(")] + [-1])
            if not re.match(r"(?i)^\s*(?:[*_`]+\s*)?(?:no|none of|neither|nor)\b", l_[st_ + 1:m_.start()]):
                return False
        return True
    cfg_all = [(name, n_, l) for name, t in worker_text.items() for n_, l in disposition_lines(t) if CONFIG_PHRASES.search(l) and CLEARANCE_MARK.search(l) and not FILE_LINE_RX.search(l) and not any(refute_lines(l))]
    cfg_hits = [(name, n_) for name, n_, l in cfg_all if not cfg_absent(l)]
    phrase_lines, cfg_abs = len(cfg_hits), len(cfg_all) - len(cfg_hits)
    rep_cfg = ints(r"^config clearances rewritten:\s*(\d+)", appendix)
    # a report written before the absence claims were set apart counted them too, and reads either count
    emit("config clearances rewritten", str(phrase_lines) + (f" (absence claims {cfg_abs})" if cfg_abs else ""), str(rep_cfg[0]) if rep_cfg else "absent",
         bool(rep_cfg) and rep_cfg[0] in (phrase_lines, phrase_lines + cfg_abs),
         (f"each of the {phrase_lines} worker disposition line(s) that rest on configuration with no file:line guard — {', '.join(f'{pathlib_name(nm)}:{ln}' for nm, ln in cfg_hits[:6])}{' …' if len(cfg_hits) > 6 else ''} — is rewritten as a body record and listed in the report's appendix as `<lens>/p<n>: <its text> → <body VULN id>`; the report's appendix line then reads `config clearances rewritten: {phrase_lines}`" if phrase_lines else "no worker disposition line rests on configuration: the report's appendix line reads `config clearances rewritten: 0`")
         + (f" — the {cfg_abs} line(s) whose phrase stands inside an absence claim (`no … non-production endpoint surface`) name a class found absent and are not counted" if cfg_abs else ""))

    # 6. ledger rows after / archived / duplicate-key rows / ledger present
    dup_rows = sum(v - 1 for v in ledger_keys.values() if v > 1)
    body_keys = {key_of(c[3], c[2]) for c in body_rows}
    present_keys = sum(1 for k in body_keys if k in ledger_keys)
    ledger_sinks = {canon(m.group(2)) for m in ledger}
    body_sinks = {f for f in (file_of(b) for b in blocks) if f}
    present_sinks = sum(1 for s in body_sinks if s in ledger_sinks)
    rep_led = ints(r"^ledger rows before (\d+) \| after (\d+) \| archived (\d+)", appendix)
    rep_merged = ints(r"^ledger rows before \d+ \| after \d+ \| archived \d+ \| duplicate-key rows merged (\d+)", appendix)
    rep_merged = rep_merged[0] if rep_merged else None
    rep_line = ints(r"^ledger: (\d+) distinct class\|file:line keys among body rows \| (\d+) of them present", appendix)
    # the statement's own numbers: `before` is the copy's row count, `merged` the copy's duplicate-key rows (all of them,
    # since none may remain), and rows can only fall by archiving or merging and rise by new keys
    copy_dups = sum(v - 1 for v in Counter(key_of(m.group(1), m.group(2)) for m in copy_rows).values() if v > 1)
    # a non-stem copy row whose sink a stem row also holds lands on that row when STEP X corrects its class: a merge too
    stem_sinks = {canon(m.group(2)) for m in copy_rows if m.group(1) in stems}
    rekey_collisions = sum(1 for m in copy_rows if m.group(1) not in stems and canon(m.group(2)) in stem_sinks) if stems else 0
    before_ok = bool(rep_led) and rep_led[0] == len(copy_rows)
    merged_ok = rep_merged is not None and copy_dups <= rep_merged <= copy_dups + rekey_collisions
    # `archived` in the statement is the archive file's all-time count, so the rows that left THIS run are the copy keys
    # with no row now (archived this run; at an unchanged commit only a `refuted` key's may leave — items 24 and 47 hold that)
    gone_keys = sum(1 for k in {corrected_key(m.group(1), m.group(2)) for m in copy_rows} if k not in ledger_keys)
    equation_ok = bool(rep_led) and rep_merged is not None and rep_led[1] == rep_led[0] - rep_merged - gone_keys + new_keys
    rk_stated = ints(r"rekeyed to stem (\d+)", appendix)  # the hint's statement keeps the field as the report states it
    # from 2.30.17 a row this write gives a body key takes the write's date — the memory header's `last-updated` — as its
    # `last-verified`: the next run's `fixed` test diffs from the copy's commit, and the cell is the date the label names
    lv_rows = [m for m in ledger if key_of(m.group(1), m.group(2)) in body_keys] if wd_gated else []
    lv_d = re.search(r"(?m)^last-updated:\s*`?(\d{4}-\d{2}-\d{2})", memory)
    lv_want = lv_d.group(1) if lv_d else (started or "")[:10]
    lv_cell = lambda m_: (m_.group(3).split(" | ")[-2].strip(" `*") if len(m_.group(3).split(" | ")) >= 4 else "")
    lv_off = [m for m in lv_rows if lv_cell(m) != lv_want]
    lv_fix = (f"a row this write gives a body key, re-verified or new, takes the write's date as its `last-verified`: set it to {lv_want}, the memory header's `last-updated`, on the {len(lv_off)} such row(s) that read otherwise ("
              + ", ".join(f"`{key_of(m.group(1), m.group(2))}` reads `{lv_cell(m)[:40]}`" for m in lv_off[:3]) + (" …" if len(lv_off) > 3 else "")
              + ") — the next run's `fixed` test diffs from the pre-write copy's commit, never from this cell") if lv_off else ""
    ok = (bool(rep_led) and rep_led[1] == len(ledger) and rep_led[2] == archived and dup_rows == 0 and bool(rep_line) and rep_line[0] == len(body_keys)
          and rep_line[1] == present_keys == len(body_keys) and before_ok and merged_ok and equation_ok and not lv_off)
    emit("ledger rows after", f"{len(ledger)} | archived {archived} | duplicate-key rows {dup_rows} | body keys {len(body_keys)} present {present_keys} | body File: sinks {len(body_sinks)} present {present_sinks} | before {rep_led[0] if rep_led else 'absent'} (copy rows {len(copy_rows)}) | merged {rep_merged if rep_merged is not None else 'absent'} (copy duplicates {copy_dups}{f' + rekey collisions {rekey_collisions}' if rekey_collisions else ''}) | after = before - merged - keys gone {gone_keys} + new keys {new_keys}: {'holds' if equation_ok else 'FAILS'}" + (f" | last-verified dated {len(lv_rows) - len(lv_off)}/{len(lv_rows)}" if wd_gated else ""),
         f"after {rep_led[1]} archived {rep_led[2]}" if rep_led else "absent" + (f"; ledger: {rep_line[0]}/{rep_line[1]}" if rep_line else "; ledger: absent"), ok,
         "; ".join(x for x in (
             lv_fix,
             f"merge the {dup_rows} duplicate-key ledger row(s) into one row per class and sink file:line, its brief the distinct briefs joined with `; ` — a duplicate this write made is merged, not counted: `duplicate-key rows merged` counts the pre-write copy's duplicates only ({copy_dups})" if dup_rows else "",
             f"write a ledger row for each of the {len(body_keys) - present_keys} body key(s) with none" if present_keys < len(body_keys) else "",
             f"the statement then reads `ledger rows before {len(copy_rows)} | after {len(ledger) - dup_rows + (len(body_keys) - present_keys)} | archived {archived} | duplicate-key rows merged {copy_dups} | rekeyed to stem {rk_stated[0] if rk_stated else '<r>'}`{f' — `merged` up to {copy_dups + rekey_collisions}, counting each of the {rekey_collisions} rekey collision(s) this write merged' if rekey_collisions else ''}{'' if rk_stated else ' — `<r>` as item (18) counts it'} — and the `ledger:` line `{len(body_keys)} distinct class|file:line keys among body rows | {len(body_keys)} of them present`" if not (bool(rep_led) and rep_led[1] == len(ledger) and bool(rep_line) and rep_line[0] == len(body_keys) and equation_ok and before_ok and merged_ok) else "",
         ) if x) or None)

    # 7. earlier reports
    er = row(plan, "earlier-reports:") or ""
    earlier_listed = re.findall(r"(" + REPORT_TOKEN + r")\s+(\d+)", er)  # (name, bytes) pairs of the `earlier-reports:` row
    listed = earlier_listed
    present = sum(1 for n, s in listed if (target / n).exists() and (target / n).stat().st_size == int(s))
    rep_er = ints(r"^earlier reports:\s*(\d+) recorded \| (\d+) present at recorded size", appendix)
    emit("earlier reports", f"{present}/{len(listed)}", f"{rep_er[0]}/{rep_er[1]}" if rep_er else "absent", bool(rep_er) and rep_er[0] == len(listed) and rep_er[1] == present == len(listed))

    # 8. close-out equations
    totals = ints(r"^worker records: (\d+) \| body: (\d+) \| merged: (\d+) \| withdrawn: (\d+) \| unverifiable: (\d+) \| promoted: (\d+)", appendix)
    eq = []
    if closeout:
        n, f, b, p, k, j, c = closeout
        eq.append(("table rows", n == len(table_rows)))
        eq.append(("file records", f == file_records))
        eq.append(("body rows", b == len(body_rows)))
        eq.append(("carried rows", co_carried == len(carried_rows)))
        eq.append(("k=b+p+carried", k == b + p + co_carried))
        eq.append(("j=b+carried", j == b + co_carried))
        eq.append(("c=0", c == 0))
    if totals:
        n2, b2, m2, w2, u2, p2 = totals
        eq.append(("b+m+w+u=n", b2 + m2 + w2 + u2 == n2))
        eq.append(("merged rows", m2 == len(merged_rows)))
    tot_carried = ints(r"^worker records: .*\| carried: (\d+)", appendix)
    if carried_rows or tot_carried:
        eq.append(("totals carried", bool(tot_carried) and tot_carried[0] == len(carried_rows)))
    tot_refuted = ints(r"^worker records: .*\| refuted: (\d+)", appendix)
    if refuted_rows or tot_refuted:
        eq.append(("totals refuted", bool(tot_refuted) and tot_refuted[0] == len(refuted_rows)))
    failed = [name for name, ok_ in eq if not ok_]
    # 31. worker record ids — computed here, where the close-out hint needs it: the table's ids against the worker files'
    # records, both directions, one row each; a table whose ids the files do not hold joins nothing to its evidence
    rec_ids, rec_seen = {}, Counter()
    for pth_, txt_ in worker_text.items():
        m_f = re.match(r"^deep-(.+)-(p\d+)-results\.md$", Path(pth_).name)
        for l in txt_.splitlines() if m_f else []:
            h = ANY_RECORD_RX.match(l)
            if h:
                key_ = f"{m_f.group(1)}/{m_f.group(2)}/{h.group(2)}"
                rec_seen[key_.upper()] += 1
                rec_ids.setdefault(key_.upper(), key_)
    rec_dups = [rec_ids[k_] for k_, n_ in rec_seen.items() if n_ > 1]  # two records of one worker file under one id: that many rows
    own_rows = [c for c in table_rows if c[4].lower() not in ("promoted", "carried", "refuted")]
    cell_id = lambda c: re.sub(r"[`*]", "", c[0]).strip()
    # from 2.30.19 a promoted row Step 6 withdrew is a `withdrawn` row that keeps its promoted id: counted among the rows
    # (`worker records`, `withdrawn`), its id never read as a worker record's, so the ids read here leave it out
    wv_wp = wrapper_version(plan)
    wp_on = bool(wv_wp) and wv_wp >= WDPROM_FROM
    id_rows = [c for c in own_rows if not (wp_on and c[4].lower() == "withdrawn" and PROMOTED_ID.match(cell_id(c)))]
    shown = {}
    for c in id_rows:
        shown.setdefault(cell_id(c).upper(), cell_id(c))
    row_ids = Counter(cell_id(c).upper() for c in id_rows)
    unknown = [shown[i] for i in row_ids if i not in rec_ids]
    unrowed = [rec_ids[i] for i in rec_ids if row_ids.get(i, 0) < rec_seen[i]]
    multi = [(shown[i], n_) for i, n_ in row_ids.items() if n_ > rec_seen.get(i, 1)]  # an id no record holds is one row at most
    ids_ok = not unknown and not unrowed and not multi
    # from 2.30.23 a `promoted` row's cell is exactly `promoted/<lens>/p<n>`, naming a worker file of this run; a cell of
    # another form that no worker record resolves leaves the row out of the rows Step 6 judges (review_record_of), so it
    # would ship unreviewed with no item failing — counted here, beside the ids, and never a reason to rebuild the table
    bad_pid = []
    if bool(wv_wp) and wv_wp >= PROMID_FROM:
        recs_pid = review_records(cache)
        for c in table_rows:
            if c[4].lower() != "promoted":
                continue
            m_pid = PROMOTED_EXACT.match(cell_id(c))
            if m_pid and (cache / f"deep-{m_pid.group(1)}-{m_pid.group(2)}-results.md").is_file():
                continue
            if review_record_of(c, recs_pid) is None:
                bad_pid.append(cell_id(c))
    promoted_n = sum(1 for c in table_rows if c[4].lower() == "promoted")
    kinds = Counter(c[4].lower() for c in table_rows)
    fix_c = None
    if not (bool(eq) and not failed):
        fix_c = (f"the close-out line reads `close-out: table rows {len(table_rows)} | file records {file_records} | body rows {len(body_rows)} | promoted {promoted_n} | carried {len(carried_rows)} | body blocks {len(blocks)} | linked blocks {len(linked)} | invalid cells {invalid}` and the totals line "
                 f"`worker records: {len(own_rows)} | body: {kinds['body']} | merged: {kinds['merged']} | withdrawn: {kinds['withdrawn']} | unverifiable: {kinds['unverifiable']} | promoted: {promoted_n} | carried: {len(carried_rows)}{f' | refuted: {len(refuted_rows)}' if refuted_rows else ''}` as the table and the body stand now — after this set's other fixes, each number re-counted from them"
                 + (", the table first holding one row per worker record under its own id (`worker record ids` below)" if not ids_ok else ""))
    emit("close-out equations", ("pass" if eq and not failed else f"fail: {', '.join(failed) or 'lines absent'}") + f" (table {len(table_rows)}, file records {file_records}, record headings without a severity {malformed_headings}, body rows {len(body_rows)}, merged {len(merged_rows)}, carried {len(carried_rows)})", None, bool(eq) and not failed, fix_c)
    fix_i = []
    if unknown:
        pre = unknown[0].rsplit("/", 1)[0].upper() + "/"
        heads_free = [r_ for r_ in unrowed if r_.upper().startswith(pre)]
        fix_i.append(f"{len(unknown)} row id(s) name no worker record — a row's id is `<lens>/p<n>/` and the VULN id its record's own heading states: `{unknown[0]}` is none of them"
                     + (f"; the headings of that file with no row read {', '.join('`' + r_.rsplit('/', 1)[1] + '`' for r_ in heads_free[:4])}{' …' if len(heads_free) > 4 else ''}" if heads_free else ""))
    if unrowed and not unknown:
        fix_i.append(f"{len(unrowed)} worker record(s) have no row: {', '.join('`' + r_ + '`' for r_ in unrowed[:4])}{' …' if len(unrowed) > 4 else ''}")
    if multi:
        fix_i.append(f"{', '.join(f'`{i}` is on {n_} rows' for i, n_ in multi[:3])}{' …' if len(multi) > 3 else ''}: one row per worker record — the record's own finding stays its `body` row, and a finding at another of its entry points is a `promoted` row, worker record cell `promoted/<lens>/p<n>`")
    if fix_i and (unknown or unrowed or multi):
        fix_i.append("the table is rebuilt from the worker files, one row per record under that id, each body block's `Worker record:` line naming its row's id, and every count re-derived from it")
    if bad_pid:
        fix_i.append(f"{len(bad_pid)} promoted row(s) under a cell no record resolves ({', '.join('`' + x_ + '`' for x_ in bad_pid[:3])}{' …' if len(bad_pid) > 3 else ''}), "
                     "so Step 6 never judges them: a promoted row's cell is exactly `promoted/<lens>/p<n>`, the lens and partition of the record "
                     "it promotes and nothing after it — set in its table row, its block's `Worker record:` line and its appendix row, every "
                     "other cell of the table left as it is; then `--review-pending cut` cuts the batch that judges them, and one "
                     "whose sink no record of that lens and partition holds is the writer's to judge, as item (55) reads it")
    emit("worker record ids", f"{len(set(row_ids) & set(rec_ids))}/{len(rec_ids)} records have a row under their own id | ids naming no record {len(unknown)} | records with no row {len(unrowed)} | ids on more rows than records {len(multi)}" + (f" | promoted rows under a cell no record resolves {len(bad_pid)}" if bad_pid else "") + (f" | ids two records share {len(rec_dups)} ({', '.join(rec_dups[:3])})" if rec_dups else ""),
         None, ids_ok and not bad_pid, "; ".join(fix_i) or None)

    # 32. withdrawn lines — a withdrawn row is Step 6's WITHDRAWN or a failed citation, said once in the appendix, never a
    # duplicate (which is `merged`); an unverifiable row's UNV entry stands in the Unverifiable section
    wd_ids = {cell_id(c).upper(): cell_id(c) for c in table_rows if c[4].lower() == "withdrawn"}
    wd_id_rx = r"(promoted/[a-z][a-z-]*(?:/p\d+)?|[a-z][a-z-]*/p\d+/[^`*\s—–]+)" if wp_on else r"([a-z][a-z-]*/p\d+/[^`*\s—–]+)"
    wd_lines = [(re.sub(r"[`*]", "", n_).rstrip(":;,."), why) for n_, why in re.findall(
        r"(?im)^\s*`?(?:>\s*)*(?:[-*+]|\d+[.)])?\s*\**withdrawn\**:?\**\s*\**`?" + wd_id_rx + r"`?\**\s*(?:—|–|--|-)?\s*(.*)$", appendix)]
    wd_named = {n_.upper() for n_, _ in wd_lines}
    wd_rows_n = Counter(cell_id(c).upper() for c in table_rows if c[4].lower() == "withdrawn")
    wd_twice = sorted({x_ for x_, _ in wd_lines if [y_.upper() for y_, _ in wd_lines].count(x_.upper()) > wd_rows_n.get(x_.upper(), 1)})
    dup_word = re.compile(r"(?i)\bduplicates?\s+(?:of|to)\b|\bsame finding as\b")  # a merge given as a withdrawal
    wd_dup = [n_ for n_, why in wd_lines if dup_word.search(why)]
    wd_bad_reason = [n_ for n_, why in wd_lines if n_ not in wd_dup and not re.search(r"(?i)\bstep[\s-]*6\b|\bcitation", why)]
    wd_line_n = Counter(n_.upper() for n_, _ in wd_lines)
    # a promoted id is on as many withdrawn rows as Step 6 withdrew under it, and each has its own line (from 2.30.19)
    wd_missing = [v_ for k_, v_ in wd_ids.items() if (wd_line_n[k_] < wd_rows_n[k_] if wp_on and PROMOTED_ID.match(v_) else k_ not in wd_named)]
    wd_extra = [n_ for n_ in wd_named if n_ not in wd_ids]
    wd_total = len(wd_ids) + (sum(wd_rows_n[k_] - 1 for k_, v_ in wd_ids.items() if PROMOTED_ID.match(v_)) if wp_on else 0)
    wd_short = sum((wd_rows_n[k_] - min(wd_line_n[k_], wd_rows_n[k_])) if wp_on and PROMOTED_ID.match(v_) else int(k_ not in wd_named)
                   for k_, v_ in wd_ids.items())
    unv_nums = {int(n_) for n_ in re.findall(r"UNV-(\d+)", report)}
    unv_rows = [c for c in table_rows if c[4].lower() == "unverifiable"]
    unv_missing = [cell_id(c) for c in unv_rows if not (re.search(r"UNV-(\d+)", c[6]) and int(re.search(r"UNV-(\d+)", c[6]).group(1)) in unv_nums)]
    emit("withdrawn lines", f"{wd_total - wd_short}/{wd_total} withdrawn rows have their line | lines naming no withdrawn row {len(wd_extra)} | reasons neither Step 6 nor citation {len(wd_bad_reason)} | reasons naming a duplicate {len(wd_dup)} | records with two lines {len(wd_twice)} | unverifiable rows without their UNV entry {len(unv_missing)}",
         None, not wd_missing and not wd_extra and not wd_bad_reason and not wd_dup and not wd_twice and not unv_missing,
         "; ".join(x for x in (
             (f"each withdrawn row has one appendix line `withdrawn: <worker record> — <Step 6 | citation>: <one line>` — none for {', '.join('`' + v_ + '`' for v_ in wd_missing[:4])}{' …' if len(wd_missing) > 4 else ''}") if wd_missing else "",
             (f"a record that repeats a finding is not withdrawn: {', '.join('`' + v_ + '`' for v_ in wd_dup[:4])}{' …' if len(wd_dup) > 4 else ''} — with the entry point, sink and class of a `body` row it is `merged` into that row; at an entry point of its own it is a `body` row") if wd_dup else "",
             (f"a withdrawn line states Step 6's WITHDRAWN or the failed citation: {', '.join('`' + v_ + '`' for v_ in wd_bad_reason[:4])}{' …' if len(wd_bad_reason) > 4 else ''}") if wd_bad_reason else "",
             (f"a `withdrawn:` line names a row that is not withdrawn: {', '.join('`' + v_ + '`' for v_ in wd_extra[:4])}"
              + (" — a promoted row Step 6 withdrew is itself `withdrawn`, its cell `n/a`, under its promoted id, and keeps this line"
                 if wp_on and any(PROMOTED_ID.match(v_) for v_ in wd_extra) else "")) if wd_extra else "",
             (f"a withdrawn record has one line: {', '.join('`' + v_ + '`' for v_ in wd_twice[:4])}") if wd_twice else "",
             (f"an unverifiable row's `UNV-<nnn>` entry stands in the Unverifiable section: none for {', '.join('`' + v_ + '`' for v_ in unv_missing[:4])}{' …' if len(unv_missing) > 4 else ''}") if unv_missing else "",
         ) if x) or None)

    # 33. promoted rows — a promoted row is a STEP X or buried-sink promotion, or another entry point of a multi-route
    # record; one at the entry point, sink and class a withdrawn or unverifiable record names as its own is that record's
    # finding under another row. A record naming several entry points is read by none of them.
    def rec_site(pth_: Path, vid: str):
        """A worker record's own entry point (when it names one), its `File:` line's sinks [(file, line)] and its
        `Reference:` line's classes — the stems first, every name when none is a stem — read inside the record only."""
        txt_ = worker_text.get(pth_, "")
        for b_ in re.split(r"\n(?=(?:#+ )?\[(?i:CRITICAL|HIGH|MEDIUM|LOW|INFO[A-Z]*|CONFIRMED|LIKELY)\] VULN-)", txt_):
            h_ = ANY_RECORD_RX.match(b_)
            if not h_ or h_.group(2).upper() != vid.upper():
                continue
            b_ = re.split(r"\n(?=#{1,2} |<!-- LLM-SAST-COMPLETE)", b_, maxsplit=1)[0]  # a record ends at a section heading
            f_l = re.search(r"^\**Files?:\**\s*(.+)$", b_, re.M)
            sinks_ = [(rel(a_).lstrip("./"), int(n_)) for a_, n_ in re.findall(r"`?([^\s`|:,;]+):(\d+)", f_l.group(1))] if f_l else []
            r_l = re.search(r"^\**Reference:\**\s*(.+)$", b_, re.M)
            names_ = re.findall(r"(?:^|[/`\s,])([a-z0-9_]+)\.md\b", r_l.group(1)) if r_l else []
            cls_ = [n_ for n_ in names_ if n_ in stems] or names_
            e_m = re.search(r"^\**Entry point:\**\s*(.+)$", b_, re.M)
            if sinks_ and cls_:
                return (ep_single(e_m.group(1)) if e_m else None), sinks_, cls_
        return None
    same_file = lambda a_, b_: a_ == b_ or a_.endswith("/" + b_) or b_.endswith("/" + a_)
    promoted_rows = [c for c in table_rows if c[4].lower() == "promoted"]
    pr_sites = []
    for c in promoted_rows:
        m_s = re.search(r"([^\s`|:,;]+):(\d+)", re.sub(r"[`*]", "", c[2]))
        if m_s:
            pr_sites.append((ep_id(c[1]), rel(m_s.group(1)).lstrip("./"), int(m_s.group(2)), c[3], c[6]))
    shadowed = []
    for c in table_rows:
        if c[4].lower() not in ("withdrawn", "unverifiable"):
            continue
        m_id = re.match(r"^([a-z][a-z-]*)/(p\d+)/(\S+)$", cell_id(c), re.I)
        pth_ = cache / f"deep-{m_id.group(1).lower()}-{m_id.group(2).lower()}-results.md" if m_id else None
        site = rec_site(pth_, m_id.group(3)) if m_id and pth_ in worker_text and rec_seen.get(cell_id(c).upper(), 1) == 1 else None
        if site and site[0]:
            hit = next((pr for pr in pr_sites if pr[0] == site[0] and pr[3] in site[2] and any(same_file(pr[1], f_) and abs(pr[2] - n_) <= 3 for f_, n_ in site[1])), None)
            if hit:
                shadowed.append((cell_id(c), hit[4], f"{site[1][0][0]}:{site[1][0][1]}", site[2][0]))
    # a promoted row stands at an entry point no body row at its sink and class stands at: one whose entry point cell
    # names a body row's `## Entry points` entry, at the same sink line and class, counts that row's finding twice. The
    # list is the authority: a direct call of a triggered function is no entry of its own unless the list holds its
    # handler's `direct-invocation branch` (base skill, finding identity), so a cell naming the function's
    # direct call reads as its trigger's entry when it names one — a name two list entries share reads as the cell
    # itself, a miss and never a flag; two cells that name none (`unavailable`) are not read
    body33 = {}
    for c in table_rows:
        m_b = re.search(r"([^\s`|:,;]+):(\d+)", re.sub(r"[`*]", "", c[2])) if c[4].lower() == "body" and not unavail(c[1]) else None
        if m_b:
            body33.setdefault((ep_id(c[1]), rel(m_b.group(1)).lstrip("./"), int(m_b.group(2)), c[3].strip("` ").lower()), c[6])
    pr33 = []
    for c in promoted_rows:
        m_s = re.search(r"([^\s`|:,;]+):(\d+)", re.sub(r"[`*]", "", c[2])) if not unavail(c[1]) else None
        if m_s:
            pr33.append(((ep_id(c[1]), rel(m_s.group(1)).lstrip("./"), int(m_s.group(2)), c[3].strip("` ").lower()), c[6]))
    twin33 = [(p_, body33[k_]) for k_, p_ in pr33 if k_ in body33 and body33[k_].upper() != p_.upper()]
    # a promoted cell names its entry as the list does: one citing only files of the target that do not hold the list
    # entry it is read as — found by its name alone — names a direct call or another unlisted part of a listed function;
    # both sides compared target-relative, a leading `./` or dot dropped from each, and a cited host:port or URL no file
    offlist33 = []
    for c in promoted_rows:
        if unavail(c[1]):
            continue
        e_ = ep_id(c[1])
        cited_ = [rel(m_.group(1)).lstrip("./") for m_ in re.finditer(r"([\w./" + dl_ + r"-]+\.\w+):(\d+)", re.sub(r"\s+", " ", c[1].replace("`", "")))]
        cited_ = [f_ for f_ in cited_ if f_ and (target / f_).is_file()]
        if isinstance(e_, tuple) and cited_:
            ef_ = e_[0].lstrip("./")
            if not any(ef_ == f_ or ef_.endswith("/" + f_) for f_ in cited_):
                offlist33.append((c[6], cited_[0], f"{e_[0]}:{e_[1]}"))
    off_ids33 = {o_[0].upper() for o_ in offlist33}
    # two promoted rows at one entry, sink and class are one finding twice as well: the first in table order stands, a
    # row whose cell names its entry as the list does before one citing a line no list entry holds
    first33, ptwin33 = {}, []
    for k_, p_ in sorted(pr33, key=lambda t_: t_[1].upper() in off_ids33):
        if k_ in body33:
            continue  # read against the body row above
        if k_ in first33 and first33[k_].upper() != p_.upper():
            ptwin33.append((p_, first33[k_]))
        first33.setdefault(k_, p_)
    emit("promoted rows", f"{len(promoted_rows)} | at a withdrawn or unverifiable record's own entry point, sink and class {len(shadowed)}"
         + (f" | at a body row's entry point, sink and class {len(twin33)}" if twin33 else "")
         + (f" | at another promoted row's entry point, sink and class {len(ptwin33)}" if ptwin33 else "")
         + (f" | citing a line no list entry holds {len(offlist33)}" if offlist33 else ""), None, not shadowed and not twin33 and not ptwin33 and not offlist33,
         "; ".join(x_ for x_ in (
             (f"{', '.join(f'`{b_}` stands at `{a_}`' + chr(39) + f's own entry point, sink `{s_}` and class `{k_}`' for a_, b_, s_, k_ in shadowed[:3])}{' …' if len(shadowed) > 3 else ''} — a worker record's own finding is its own row: that row is `body` with the finding's VULN id and the promoted row goes; a promoted row is a STEP X or buried-sink promotion, or another entry point of a multi-route record") if shadowed else "",
             (f"{', '.join(f'promoted `{p_}` stands at body `{b_}`' + chr(39) + 's entry point, sink and class' for p_, b_ in twin33[:3])}{' …' if len(twin33) > 3 else ''} — one finding counted twice: an entry point cell is read as the `## Entry points` entry it names, and a direct call of a triggered function is no entry of its own (a `direct-invocation branch` the list holds is one) — the promoted row goes, with its block, its caller named in the body block's `Description:`; a body row whose worker record names the promoted row's entry beside another takes that other one in its cell") if twin33 else "",
             (f"{', '.join(f'promoted `{p_}` stands at promoted `{b_}`' + chr(39) + 's entry point, sink and class' for p_, b_ in ptwin33[:3])}{' …' if len(ptwin33) > 3 else ''} — one finding counted twice: the first stands and the other goes, with its block") if ptwin33 else "",
             (f"{', '.join(f'promoted `{p_}` cites `{f_}`, a file that does not hold its `## Entry points` entry `{e_}`' for p_, f_, e_ in offlist33[:3])}{' …' if len(offlist33) > 3 else ''} — a promoted row's cell names its entry as the list does: write it as that entry, its `<file:line>` and name, or as the `direct-invocation branch` the list holds; a direct call of a triggered function is no entry of its own (its caller named in the `Description:` of the trigger's finding), so its finding is the trigger's row") if offlist33 else "",
         ) if x_) or None)

    # 34. withdrawn cells — a withdrawn or unverifiable row's sink and class cells are its record's own `File:` and
    # `Reference:`, so what was withdrawn stays readable; a row whose cells were replaced says nothing of its finding
    cell_off = []
    for c in table_rows:
        if c[4].lower() not in ("withdrawn", "unverifiable"):
            continue
        m_id = re.match(r"^([a-z][a-z-]*)/(p\d+)/(\S+)$", cell_id(c), re.I)
        pth_ = cache / f"deep-{m_id.group(1).lower()}-{m_id.group(2).lower()}-results.md" if m_id else None
        site = rec_site(pth_, m_id.group(3)) if m_id and pth_ in worker_text and rec_seen.get(cell_id(c).upper(), 1) == 1 else None
        m_c = re.search(r"([^\s`|:,;]+):(\d+)", re.sub(r"[`*]", "", c[2]))
        if site:
            sink_ok = bool(m_c) and any(same_file(rel(m_c.group(1)).lstrip("./"), f_) and abs(int(m_c.group(2)) - n_) <= 3 for f_, n_ in site[1])
            stem_named = any(k_ in stems for k_ in site[2])
            cls_ok = (c[3] in site[2]) or not stem_named or (c[4].lower() == "unverifiable" and c[3].lower() == "unclassified" and not stem_named)
            if not (sink_ok and cls_ok):
                shown_ = c[2] if len(c[2]) <= 60 else c[2][:57] + "…"
                cell_off.append((cell_id(c), f"{site[1][0][0]}:{site[1][0][1]}", site[2][0], shown_, c[3]))
    emit("withdrawn cells", f"{len([c for c in table_rows if c[4].lower() in ('withdrawn', 'unverifiable')]) - len(cell_off)} of the withdrawn and unverifiable rows keep their record's sink and class | rows that do not {len(cell_off)}", None, not cell_off,
         (f"a withdrawn or unverifiable row keeps its worker record's own sink and class: {', '.join(f'`{a_}` reads `{d_}` / `{e_}` where its record states `{b_}` / `{k_}`' for a_, b_, k_, d_, e_ in cell_off[:3])}{' …' if len(cell_off) > 3 else ''}") if cell_off else None)

    # 37. record cells — a body or merged row's sink and class cells are its worker record's own: the first sink of its
    # `File:` line, the same `path:line` read by first line, and a stem its `Reference:` names; a body row's block keeps
    # them too. A merge read from cells the writer rewrote proves nothing: one write rewrote nearly every row onto one sink and class,
    # merged them into one body row, and every other item read the table it had made consistent with itself. The
    # entry-point cell is read too, by ep_meets: records name their entry point in forms the plan's list does not, so the
    # cell is met by what names it, never by equality — one writer put `worker entry point` in every one of its rows.
    def rc_path(p_: str) -> str:
        return re.sub(r"^(?:\./)+", "", rel(p_.strip()))  # target-relative, `./` dropped — never a leading dot of the name
    def rc_same(cell_p: str, rec_p: str) -> bool:
        # a record written absolute from another checkout is met by its target-relative tail; a bare file name is not a path
        return cell_p == rec_p or (rec_p.startswith("/") and rec_p.endswith("/" + cell_p)) or (cell_p.startswith("/") and cell_p.endswith("/" + rec_p))
    def rc_read(b_: str):
        """(first sink (path, line) of the `File:` line, or None; the `Reference:` line's stems — every name when none is a
        stem; the names as written) — backticks and bold aside."""
        f_l = re.search(r"^\**Files?:\**\s*(.+)$", b_, re.M)
        f_s = re.search(r"([^\s|:,;()]+):(\d+)", re.sub(r"[`*]", "", f_l.group(1))) if f_l else None
        r_l = re.search(r"^\**Reference:\**\s*(.+)$", b_, re.M)
        names_ = re.findall(r"(?:^|[/\s,(])([a-z0-9_]+)\.md\b", re.sub(r"[`*]", "", r_l.group(1))) if r_l else []
        return ((rc_path(f_s.group(1)), int(f_s.group(2))) if f_s else None), ([n_ for n_ in names_ if n_ in stems] or names_), names_
    def rc_records(pth_: Path, vid: str) -> list:
        """Every record under id `vid` in its worker file — a worker that repeats an id has each of them read."""
        out_ = []
        for b_ in re.split(r"\n(?=(?:#+ )?\[(?i:CRITICAL|HIGH|MEDIUM|LOW|INFO[A-Z]*|CONFIRMED|LIKELY)\] VULN-)", worker_text.get(pth_, "")):
            h_ = ANY_RECORD_RX.match(b_)
            if h_ and h_.group(2).upper() == vid.upper():
                blk_ = re.split(r"\n(?=#{1,2} |<!-- LLM-SAST-COMPLETE)", b_, maxsplit=1)[0]
                e_l = re.search(r"^\s*(?:[-*+]\s+)?\**Entry point\**:\**\s*(.+)$", blk_, re.M | re.I)
                out_.append(rc_read(blk_) + ((e_l.group(1).strip() if e_l else None), blk_))
        return out_
    rc_lines_memo: dict = {}
    def rc_id_lines(pth_: Path, vid: str) -> str:
        # the lines naming the id outside its heading: a disposition list naming the record's entry points. A file's
        # non-heading lines are indexed once by their ASCII tokens to narrow which lines the regex reads — every line a
        # match could stand on is read (a line holding any non-ASCII character always is), and the regex decides
        if pth_ not in rc_lines_memo:
            ls_ = [l_ for l_ in worker_text.get(pth_, "").splitlines() if not ANY_RECORD_RX.match(l_)]
            ix_: dict = {}
            wide_ = []
            for i_, l_ in enumerate(ls_):
                if not l_.isascii():
                    wide_.append(i_)
                    continue
                for tk_ in set(re.findall(r"[A-Za-z0-9-]+", l_.upper())):
                    ix_.setdefault(tk_, []).append(i_)
            rc_lines_memo[pth_] = (ls_, ix_, wide_)
        ls_, ix_, wide_ = rc_lines_memo[pth_]
        rx_ = re.compile(r"(?<![A-Za-z0-9-])" + re.escape(vid) + r"(?![A-Za-z0-9-])", re.I)
        cand_ = sorted(set(ix_.get(vid.upper(), [])) | set(wide_)) if re.fullmatch(r"[A-Za-z0-9-]+", vid) else range(len(ls_))
        return "\n".join(ls_[i_] for i_ in cand_ if rx_.search(ls_[i_]))
    def rc_meets(sink_cell: str, cls_cell: str | None, rec) -> bool:
        m_c = re.search(r"([^\s|:,;()]+):(\d+)", re.sub(r"[`*]", "", sink_cell or ""))
        stem_named = any(k_ in stems for k_ in rec[1])
        return (bool(m_c) and rec[0] is not None and rc_same(rc_path(m_c.group(1)), rec[0][0]) and int(m_c.group(2)) == rec[0][1]
                and (cls_cell is None or cls_cell in rec[1] or not stem_named))
    rc_off, blk_off, ep_off, rc_n, rc_none = [], [], [], 0, 0
    blk_off_ids: set = set()  # the body blocks whose `File:` or `Reference:` is not their record's: item (46) defers to this item
    blk_off_rec: dict = {}  # and each such block's record sink (path, line), which item (46) reads before it says "render again"
    rc_pe37: list = []  # rows whose record's own sink lies past the end of its file: withdrawn, never copied from the record
    rc_pe37_rows = 0  # of them, rows whose cells are not the record's

    def rec_pe37(rec_, rid_=None):
        """For a record whose `File:` sink lies past the end of a file of the target: its row's hint (with `rid_`), or True."""
        n_ = target_lines(rec_[0][0]) if rec_ and rec_[0] else None
        if n_ is None or rec_[0][1] <= n_:
            return None
        return True if rid_ is None else f"`{rid_}`'s record states its sink `{rec_[0][0]}:{rec_[0][1]}`, past the end of that file's {n_} lines: the row is `withdrawn` with a `citation:` line, as item (46) reads it — never copied from the record"
    rc_rows: dict[str, list] = {}
    for c in table_rows:
        if c[4].lower() in ("body", "merged"):
            rc_rows.setdefault(cell_id(c).upper(), []).append(c)
    for rid, rows_ in rc_rows.items():
        m_id = re.match(r"^([a-z][a-z-]*)/(p\d+)/(\S+)$", cell_id(rows_[0]), re.I)
        pth_ = cache / f"deep-{m_id.group(1).lower()}-{m_id.group(2).lower()}-results.md" if m_id else None
        recs_ = rc_records(pth_, m_id.group(3)) if m_id and pth_ in worker_text else []
        if not recs_:
            rc_none += len(rows_)  # a row naming no record is item (31)'s, as is a row beyond its id's records
            continue
        free_ = list(range(len(recs_)))  # one row per record: two rows under a repeated id meet two records
        for c in rows_:
            if not free_:
                rc_none += 1  # more rows than records under the id: item (31)'s
                continue
            rc_n += 1
            hit_ = next((k_ for k_ in free_ if rc_meets(c[2], c[3], recs_[k_])), None)
            if hit_ is not None:
                free_.remove(hit_)
                rec = recs_[hit_]
                # a record that states no `Entry point:` line leaves the writer the list's entry or `unavailable`: not read
                flow_ = re.search(r"^\s*(?:[-*+]\s+)?\**Flow\**:\**\s*(.+)$", rec[4], re.M | re.I)
                # the sink cell copied into the entry point column names the sink, unless the record's entry point is that line
                sink_copy = ep_norm(c[1]) == ep_norm(c[2]) and not (rec[3] and rec[0] and re.search(re.escape(Path(rec[0][0]).name) + r":" + str(rec[0][1]) + r"(?!\d)", re.sub(r"[`*]", "", rec[3])))
                # a merged row carries its body row's cell — the merge names one entry point, and item (4) reads merges
                if c[4].lower() == "body" and rec[3] and (sink_copy or not ep_meets(c[1], rec[3], flow_.group(1) if flow_ else "", rc_id_lines(pth_, m_id.group(3)), rec[0], dl_)):
                    ep_off.append(f"`{cell_id(c)}` reads `{c[1] if len(c[1]) <= 50 else c[1][:47] + '…'}` where its record states `Entry point: {rec[3] if len(rec[3]) <= 70 else rec[3][:67] + '…'}`")
            else:
                rec = recs_[free_[0]]
                if rec[0] is None:
                    rc_off.append(f"`{cell_id(c)}`'s record states no `path:line` on its `File:` line — the row is `unverifiable` with that reason, its block in the Unverifiable section")
                elif rec_pe37(rec):
                    rc_pe37.append(rec_pe37(rec, cell_id(c)))
                    rc_pe37_rows += 1
                else:
                    rc_off.append(f"`{cell_id(c)}` reads `{c[2] if len(c[2]) <= 60 else c[2][:57] + '…'}` / `{c[3]}` where its record states `{rec[0][0]}:{rec[0][1]}` / `{' or '.join(rec[1]) or 'no reference file'}`")
            b_ = block_id.get(c[6].upper()) if c[4].lower() == "body" and rec[0] is not None else None
            if b_:  # the block against the record, whether or not the row's cells are right
                bs_, _, bn_ = rc_read(b_)
                if not (bs_ and rc_meets(f"{bs_[0]}:{bs_[1]}", None, rec)) or (any(k_ in stems for k_ in rec[1]) and not any(n_ in rec[1] for n_ in bn_)):
                    blk_off_ids.add(c[6].upper())
                    blk_off_rec[c[6].upper()] = rec[0]
                    if rec_pe37(rec):  # the record itself is past the end: its row's hint says withdraw; not re-rendered
                        if not any(x_.startswith(f"`{cell_id(c)}`'s record states its sink") for x_ in rc_pe37):
                            rc_pe37.append(rec_pe37(rec, cell_id(c)))
                        continue
                    blk_off.append(f"`{c[6]}` states `{(bs_[0] + ':' + str(bs_[1])) if bs_ else 'no path:line on its File: line'}` / `{bn_[0] if bn_ else 'no reference file'}` where its record `{cell_id(c)}` states `{rec[0][0]}:{rec[0][1]}` / `{' or '.join(rec[1])}`")
    fix37 = []
    if rc_off:
        fix37.append(("the table is rebuilt from the worker files, one row per record — " if len(rc_off) * 2 > rc_n else "")
                     + f"a body or merged row's sink and class cells are its worker record's own — the first sink of its `File:` line and a stem its `Reference:` names — never a sink or class the writer would choose: {', '.join(rc_off[:3])}{' …' if len(rc_off) > 3 else ''}"
                     + " — each cell is copied from its record, then every merge is read again: a record whose entry point, sink and class no body row carries is a body row with its own block, and the histogram, the close-out and the ledger are re-derived from what is written")
    if ep_off:
        fix37.append(("the table's entry point cells are rebuilt from the worker files — " if len(ep_off) * 2 > rc_n else "")
                     + f"a body row's entry point cell names its worker record's entry point, as the scan-plan's `## Entry points` list names it — its `<file:line>` and name — or in the record's own words when the list holds none, never a word no record wrote: {', '.join(ep_off[:3])}{' …' if len(ep_off) > 3 else ''}"
                     + " — and each body block's `Entry point:` line is its row's cell; then every merge is read again, a merge being one entry point, sink and class")
    if rc_pe37:
        fix37.append("; ".join(rc_pe37[:3]) + (" …" if len(rc_pe37) > 3 else ""))
    if blk_off:
        fix37.append(f"a body block's `File:` and `Reference:` are its row's record's: {', '.join(blk_off[:3])}{' …' if len(blk_off) > 3 else ''} — the block is rendered from its record")
    emit("record cells", f"{rc_n - len(rc_off) - rc_pe37_rows} of {rc_n} body and merged rows keep their record's sink and class | rows that do not {len(rc_off) + rc_pe37_rows} | body blocks off their record {len(blk_off)} | body entry point cells off their record {len(ep_off)}" + (f" | rows naming no record or beyond their id's records {rc_none} (item 31's)" if rc_none else ""),
         None, not rc_off and not rc_pe37 and not blk_off and not ep_off, "; ".join(fix37) or None)

    # 9. header versions
    analyzer = row(report, "Analyzer:") or ""
    wrapper_row = row(plan, "wrapper:") or ""
    matches = 0
    detail = []
    for s in SKILLS:
        v = frontmatter_version(skills / s) if skills else None
        in_analyzer = bool(v) and re.search(re.escape(s) + r"\s+v" + re.escape(v) + r"(?![0-9.])", analyzer) is not None
        matches += in_analyzer
        detail.append(f"{s.replace('llm-sast-scanner-', '').replace('llm-sast-scanner', 'scanner')} v{v}:{'ok' if in_analyzer else 'NO'}")
    wrap_v = frontmatter_version(skills / SKILLS[0]) if skills else None
    wrap_ok = bool(wrap_v) and corrected_str(plan, "wrapper:").endswith(f"v{wrap_v}")
    # the header's `Base SHA:` is the plan's base-sha, the sha alone: the next run's same-commit carry reads it to tell a
    # report of its commit, so a rewritten one would pass this report's findings over there
    plan_sha9 = plan_base_sha(plan)
    rep_sha9 = header_sha(report)
    sha_ok9 = rep_sha9 == plan_sha9 if plan_sha9 else True  # without a base-sha row there is nothing to copy
    if matches == 3 and sha_ok9 and not wrap_ok:
        PLAN_ONLY.add("header versions")
    emit("header versions", f"{matches}/3 in Analyzer ({'; '.join(detail)}) | wrapper row {'ok' if wrap_ok else 'NO'} | Base SHA {'ok' if sha_ok9 else (rep_sha9 or 'absent')}", None, matches == 3 and wrap_ok and sha_ok9,
         None if sha_ok9 else f"the header's `Base SHA:` line reads `Base SHA: {plan_sha9}`, the scan-plan's `base-sha`, the sha alone — the next run's same-commit carry reads it to tell a report of its commit")

    # 10. headings
    heads = re.findall(r"^## (.*)$", report, re.M)
    # a `## ` line inside a fenced block (a quoted Makefile) is the snippet's, not a heading, for the stray and duplicate
    # counts only: a writer's stray fence can put a real heading "inside", and it must never cost the Appendix its place
    heads_out = re.findall(r"^## (.*)$", unfenced(report), re.M)
    dups = sum(v - 1 for v in Counter(h.strip() for h in heads_out).values() if v > 1)
    appendix_last = bool(heads) and heads[-1].strip() == "Appendix" and heads.count("Appendix") == 1
    stray = sum(1 for h in heads_out if re.search(r"working notes|draft|scratch|todo", h, re.I))
    emit("headings", f"{len(heads)} | duplicates {dups} | appendix last {'yes' if appendix_last else 'NO'} | stray {stray}", None, dups == 0 and appendix_last and stray == 0)

    # 11. maturity worker records
    mat_line = row(appendix, "maturity:") or ""
    wr = ints(r"worker records (\d+) vs", mat_line)
    prev_pair = re.search(r"worker records \d+ vs (\S+) \| body \d+ vs (\S+)", mat_line)
    prev_co_early = closeout_of(read(target / max(earlier_listed, key=lambda x: report_key(x[0]))[0])) if earlier_listed else None  # the newest listed report's line
    exp_prev = (str(prev_co_early[0]), str(prev_co_early[4])) if prev_co_early else ("n/a", "n/a")
    prev_ok = bool(prev_pair) and (prev_pair.group(1), prev_pair.group(2)) == exp_prev
    worker_rows = len(table_rows) - len(carried_rows) - len(refuted_rows)
    emit("maturity worker records", f"{worker_rows} (table rows {len(table_rows)} minus carried {len(carried_rows)}{f' and refuted {len(refuted_rows)}' if refuted_rows else ''}) | previous pair {exp_prev[0]}/{exp_prev[1]} {'stated' if prev_ok else 'NOT stated'}", str(wr[0]) if wr else "absent", bool(wr) and wr[0] == worker_rows and prev_ok,
         None if (bool(wr) and wr[0] == worker_rows and prev_ok) else f"the maturity line's pairs read `worker records {worker_rows} vs {exp_prev[0]} | body {len(blocks)} vs {exp_prev[1]}` — this run's table rows and body blocks against the newest earlier report's close-out")

    # 12. new keys
    rep_new = ints(r"new keys (\d+)", mat_line)
    run_lines = re.findall(r"^run .*new-confirmed=(\d+)", memory, re.M)
    run_new = int(run_lines[-1]) if run_lines else None
    # a finding's key is its `File:` sink: a new row at a line only an `Also at:` line names is a key of no finding
    file_keys12 = {corrected_key(c[3], c[2]) for c in table_rows if c[4].lower() in ("body", "merged", "promoted", "carried")}
    also_new12 = sorted(k for k in ledger_keys if is_new(k) and k not in file_keys12 and k in also_rows(("body", "merged", "promoted")))
    emit("new keys", f"{new_keys} (run line new-confirmed={run_new})" + (f" | rows written for `Also at:` lines {len(also_new12)}" if also_new12 else ""),
         str(rep_new[0]) if rep_new else "absent", bool(rep_new) and rep_new[0] == new_keys and run_new == new_keys and not also_new12,
         f"the memory run line's `new-confirmed=` and the maturity line's `new keys` are both {new_keys}, the ledger keys this run added — not the body-block count"
         + (f"; a line on a finding's `Also at:` line is no key of its own — its row is not written: {', '.join('`' + k_ + '`' for k_ in also_new12[:4])}{' …' if len(also_new12) > 4 else ''}" if also_new12 else ""))

    # 13. required lines
    missing = [p for p in REQUIRED_PREFIXES if not re.search(r"^" + re.escape(p), report, re.M)]
    emit("required lines", f"{len(REQUIRED_PREFIXES) - len(missing)}/{len(REQUIRED_PREFIXES)}" + (f" missing: {', '.join(missing)}" if missing else ""), None, not missing)

    # 14. verdicts carried / voided / bare
    prev_name = args.previous or (max(earlier_listed, key=lambda x: report_key(x[0]))[0] if earlier_listed else None)  # newest by timestamp, whatever the row's order
    prev_text = read(target / prev_name) if prev_name else ""
    # the listed earlier reports' body blocks, oldest to newest (read once; item 26 reuses them)
    listed_names = {name for name, _ in earlier_listed}
    if earlier_listed:
        earlier_paths = [q for q in report_files(target) if q.name in listed_names]
    else:
        # before this run's report by its timestamp; a report name with none keeps the name comparison it always had
        before_ = (lambda n_: report_key(n_) < report_key(report_name)) if report_name and report_key(report_name)[0] else (lambda n_: not report_name or n_ < report_name)
        earlier_paths = [q for q in report_files(target) if before_(q.name)]
    src_blocks = {}
    for q in earlier_paths:
        qb = read(q).split("\n## Appendix", 1)[0]
        src_blocks[q.name] = [sb for sb in re.split(r"\n(?=(?:#+ )?\[(?i:CRITICAL|HIGH|MEDIUM|LOW|INFO[A-Z]*)\] VULN-)", qb) if RECORD_RX.match(sb)]
    # a sink's DOWNGRADED/DISPUTED verdict stands from the report that gave it until a later report's block at that sink
    # opens `STANDING — previous downgrade voided:`; a bare STANDING in between does not clear it
    # keyed by (sink, class): a verdict given to one class's finding at a line says nothing about another class's finding there
    VOID_OPEN = "STANDING — previous downgrade voided:"

    def stem_of(b: str) -> str:
        m_ = re.search(r"references/([a-z0-9_]+)\.md", b)
        return m_.group(1) if m_ else ""

    def dd_key(b: str):
        f_ = file_of(b)
        return (f_, stem_of(b)) if f_ else None

    prev_dd: dict[tuple, str] = {}
    for name in sorted(src_blocks, key=report_key):
        down: dict[tuple, str] = {}
        voids: set = set()
        for sb in src_blocks[name]:
            k_, a_ = dd_key(sb), adversarial(sb) or ""
            if not k_:
                continue
            if a_.startswith(("DOWNGRADED", "DISPUTED")):
                down[k_] = a_.split(" ", 1)[0]
            elif a_.startswith(VOID_OPEN):
                voids.add(k_)
        for k_ in voids - set(down):
            prev_dd.pop(k_, None)
        prev_dd.update(down)

    def honours(a_: str, k_) -> bool:
        return a_.startswith(prev_dd.get(k_, "\0")) or a_.startswith(("DOWNGRADED", "DISPUTED")) or a_.startswith(VOID_OPEN)

    carried = voided = bare = changed = 0
    bare_ids, dd_ids = [], set()
    carried_dd = sum(1 for b in carried_blocks if dd_key(b) in prev_dd)
    carried_stale = sum(1 for b in carried_blocks if dd_key(b) in prev_dd and not honours(adversarial(b) or "", dd_key(b)))
    for b in blocks:
        if b in carried_blocks:
            continue  # a carried block copies its source verdict; the join covers worker-derived rows only
        k_ = dd_key(b)
        if not k_ or k_ not in prev_dd:
            continue
        a_ = adversarial(b) or ""
        vid_ = RECORD_RX.match(b).group(2).upper() if RECORD_RX.match(b) else ""
        dd_ids.add(vid_)
        if a_.startswith(prev_dd[k_]):
            carried += 1
        elif a_.startswith(("DOWNGRADED", "DISPUTED")):
            changed += 1  # a downgrade re-judged as a dispute or the reverse: carried with a changed word, never bare
        elif a_.startswith("STANDING — previous downgrade voided:"):
            voided += 1
        else:
            bare += 1; bare_ids.append((vid_, k_))
    rep_vc = ints(r"^verdicts carried:? (\d+) \| voided (\d+)", appendix)  # a colon after the label is punctuation, not a different number
    nr14 = review_not_run(plan) if bare else {}
    if nr14:  # a row of a batch recorded not run reads its own `not reviewed` line (item 55): the fix below is not for it
        by14 = review_batches_read(cache, plan)[1]
        w14 = {re.sub(r"[`*]", "", l_[1]).strip() for b_ in nr14 for l_ in by14.get(b_, [])}
        v14 = {re.sub(r"[`*]", "", c[6]).strip().upper() for c in review_table(cache) if re.sub(r"[`*]", "", c[0]).strip() in w14}
        bare_ids = [(v_, k_) for v_, k_ in bare_ids if v_ not in v14]
    emit("verdicts carried", f"{carried + changed} (same word {carried}, changed word {changed}) | voided {voided} | bare or not run {bare} | carried blocks at such sinks {carried_dd} (stale {carried_stale}) (standing downgraded sinks {len(prev_dd)} across {len(src_blocks)} earlier reports)",
         f"{rep_vc[0]} | voided {rep_vc[1]}" if rep_vc else "absent", bool(rep_vc) and rep_vc[0] == carried + changed and rep_vc[1] == voided and bare == 0 and carried_stale == 0,
         (f"{len(bare_ids)} block(s) at a sink and class whose earlier verdict stands read neither that verdict nor its void ("
          + ", ".join(f"`{v_}` at {k_[0]} ({k_[1]})" for v_, k_ in bare_ids[:3]) + (" …" if len(bare_ids) > 3 else "")
          + "): a row there that no review judged — one a merge undone returned to the body — takes that verdict as its cell, "
          "`<that cell> — not reviewed (no review batch holds this row)` as its `Adversarial:` line and its id in the join's "
          "correction; a reviewed row's line is its review's, never edited") if bare_ids else None)

    # 15. entry points dispositioned
    ep_sec = entry_section(plan)
    ep_lines = [l for l in ep_sec.splitlines() if ENTRY_LINE_RX.match(l)]
    rep_ep = ints(r"^entry points dispositioned (\d+)/(\d+)", appendix)
    # an entry point no lens named may stand on an `unanalyzed` line only when its partition holds a `worker not run:`
    # pair — a partition nobody finished; in a run whose workers all passed, every entry point is dispositioned
    ep_known = {l.split(" | ", 1)[0].strip().lstrip("|").strip().strip("`") for l in ep_lines}
    unanalyzed = re.findall(r"^(?:[-*] )?(\S+) \| .+ \| (p\d+) \| unanalyzed\s*$", appendix, re.M)
    notrun_parts = {pr.split("/", 1)[1] for pr in re.findall(r"^worker not run: ([a-z-]+/p\d+)", plan, re.M)}
    unan_ok = all(part in notrun_parts and loc.strip("`") in ep_known for loc, part in unanalyzed) and len({loc.strip("`") for loc, _ in unanalyzed}) == len(unanalyzed)
    ep_ok = (bool(rep_ep) and rep_ep[1] == len(ep_lines) and len(ep_lines) > 0 and unan_ok
             and rep_ep[0] + len(unanalyzed) == rep_ep[1])
    emit("entry points dispositioned", f"list {len(ep_lines)} | unanalyzed lines {len(unanalyzed)}" + (f" (partitions {', '.join(sorted({pt for _, pt in unanalyzed}))}; worker-not-run partitions {', '.join(sorted(notrun_parts)) or 'none'})" if unanalyzed else ""),
         f"{rep_ep[0]}/{rep_ep[1]}" if rep_ep else "absent", ep_ok)

    # 16. ledger rows at start — and, when the cache is an earlier run's, the copy holds the ledger that run left: one STEP 1
    # re-created project-memory.md from the template before copying it, and `0 over an empty copy` read as true
    start_val = corrected(plan, "ledger rows at start:")
    import datetime
    def mtime_of(q_: Path):
        try:
            return q_.stat().st_mtime
        except OSError:
            return None  # a dangling link or an unreadable file dates nothing
    try:
        # this run began at `started:` — or at its first dispatch line, were that earlier (a `started:` written later than
        # the run's own dispatch is a plan no file time can be read against)
        first_d = min(re.findall(r"^[a-z-]+/p\d+: \S+ (\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2}) ", plan, re.M) or [started or ""])
        st_ts16 = datetime.datetime.strptime(min(started, first_d) if first_d else started, "%Y-%m-%d_%H-%M-%S").timestamp() if started else None
    except ValueError:
        st_ts16 = None
    STAMP16 = r"\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2}"
    older_, old_files = earlier_run_marks(cache, started, st_ts16)
    prior_run = bool(older_ or old_files)  # the cache is an earlier run's, kept: deleting it for a fresh run leaves none of these
    prev_stamp = max(older_) if older_ else None
    # what that run left, in order: its plan's last recomputed `recheck: ledger rows after` (the copy STEP 1 kept); the newest
    # report on disk written after it began that states `ledger rows before <n> | after <m>`; its own pre-write copy (a run
    # stopped before its report left the memory as it found it)
    ref_ = None
    if prior_run:
        prev16 = read(cache / f"previous-run-{started}" / "scan-plan.md") if started else ""
        la_ = re.findall(r"^recheck: ledger rows after (\d+)", prev16, re.M)
        if la_:
            ref_ = (int(la_[-1]), f"previous-run-{started}/scan-plan.md's last recheck")
        else:
            reps_ = []
            try:
                reps_ = sorted((m_.group(0), q_.name, q_) for q_ in report_files(target) for m_ in [re.search(STAMP16, q_.name)]
                               if m_ and (not started or m_.group(0) < started) and (not prev_stamp or m_.group(0) > prev_stamp))
            except OSError:
                pass
            for _, _, q_ in reversed(reps_):
                a_ = ints(r"^ledger rows before \d+ \| after (\d+)", read(q_))
                if a_:
                    ref_ = (a_[0], f"{q_.name}'s write")
                    break
            if ref_ is None and prev_stamp and (cache / f"project-memory.md.pre-write-{prev_stamp}").exists():
                pc_ = read(cache / f"project-memory.md.pre-write-{prev_stamp}")
                ps_ = pc_.split("## Confirmed findings ledger", 1)[1].split("\n## ", 1)[0] if "## Confirmed findings ledger" in pc_ else ""
                ref_ = (sum(1 for l_ in ps_.splitlines() if LEDGER_RX.match(l_.strip())), f"project-memory.md.pre-write-{prev_stamp} (that run stopped before its report)")
    carry_ok = ref_ is None or len(copy_rows) == ref_[0]
    emit("ledger rows at start", f"{len(copy_rows)} over {copy_path.name if copy_path else 'absent'} ({'present' if copy_path and copy_path.exists() else 'ABSENT'})"
         + (f" | the cache is an earlier run's: {ref_[1]} left {ref_[0]} ledger rows" if ref_ else ""),
         str(start_val) if start_val is not None else "absent", start_val is not None and copy_path is not None and copy_path.exists() and start_val == len(copy_rows) and (not rep_led or rep_led[0] == len(copy_rows)) and carry_ok,
         (None if start_val == len(copy_rows) or copy_path is None or not copy_path.exists() else f"a STEP 1 line: the row reads `ledger rows at start: {len(copy_rows)}` — the count in {copy_path.name}, never in another run's copy, as STEP 1's `python3 <this skill's directory>/recheck.py --ledger-start` prints it" + (f" — and the row is corrected by appending ` → corrected {len(copy_rows)} at <date +%Y-%m-%d_%H-%M-%S>` to the end of its line, never by retyping it" if start_val is not None else "")) if carry_ok else f"a STEP 1 line: the pre-write copy holds {len(copy_rows)} ledger rows where {ref_[1]} left {ref_[0]} — project-memory.md was re-created, rewritten or removed before STEP 1 copied it, and the ledger it held is not this run's to carry; an existing memory is copied before anything reads or writes it, never initialised from the template, and a run that finds this restores the cache or starts fresh with the cache deleted")

    # 17. non-stem classes
    non_ledger = sum(1 for m in ledger if m.group(1) not in stems)
    # a record with no `Reference:` has no class to give; its row is `unverifiable` with the literal class `unclassified`
    non_table = sum(1 for c in table_rows if c[3] not in stems and not (c[4].lower() == "unverifiable" and c[3].lower() == "unclassified"))
    emit("non-stem classes", f"{non_ledger}/{non_table} (stems {len(stems)})", None, bool(stems) and non_ledger == 0 and non_table == 0)

    # 18. rekeyed to stem — copy rows under a title class whose sink now stands under a stem, and their brief trail
    ledger_by_sink: dict[str, list] = {}
    for m in ledger:
        ledger_by_sink.setdefault(canon(m.group(2)), []).append(m)
    rekeyed = trail_missing = 0
    for m in copy_rows:
        old_cls, sink = m.group(1), canon(m.group(2))
        if old_cls in stems:
            continue
        # the ledger's stem rows at the sink, and a row this run archived there (a refuted key's), its trail kept
        now_rows = [r for r in ledger_by_sink.get(sink, []) if r.group(1) in stems] + [r for r in arch_moved if canon(r.group(2)) == sink and r.group(1) in stems]
        if now_rows:
            rekeyed += 1
            if not any(f" was {old_cls}" in r.group(3).split(" | ")[0] for r in now_rows):
                trail_missing += 1
    rep_rk = ints(r"rekeyed to stem (\d+)", appendix)
    emit("rekeyed to stem", f"{rekeyed} | trail missing {trail_missing}", str(rep_rk[0]) if rep_rk else "absent", bool(rep_rk) and rep_rk[0] == rekeyed and trail_missing == 0)

    # 19. checks — entry-point and line shares recomputed from the list and the manifests (the same function `--checks` runs)
    computed_ok, parts, _fails = partition_checks(plan, cache)
    checks_row = row(plan, "checks:") or ""
    stated = "pass" if checks_row.startswith("pass") else ("failed" if checks_row.startswith("failed") else "absent")
    computed = "pass" if computed_ok else "failed"
    # a failure is the skill's recorded outcome only when every one names a single file over the cap by itself or, from
    # 2.26.16 on, a line share no move can mend (`(no move: …)`)
    want19 = (checks_line(False, parts, _fails)[len("checks: "):] if partition_row(plan) is not None
              else f"failed — {'; '.join(_fails)} | {'; '.join(parts)}")
    irreducible = bool(_fails) and all(IRREDUCIBLE_RX.search(f_) for f_ in _fails) and re.sub(r"\s+", " ", checks_row) == want19
    nrow19 = bool(_fails) and _fails[0].startswith("no `partition count:` row")
    nomove19 = any("(no move: " in f_ or "(the command's cut: " in f_ for f_ in _fails)
    emit("checks", f"{computed} ({'; '.join(parts) or (_fails[0] if nrow19 else 'no list or manifests')})"
         + ((" — each failure one no split or move can mend" if nomove19 else " — each failure one file over the cap by itself")
            if computed == "failed" and irreducible else ""),
         stated, computed == stated == "pass" or (computed == stated == "failed" and irreducible))

    # 20. STEP 1 rows unchanged — the scan plan above `workers dispatched:` against its copy taken at dispatch
    at_dispatch = cache / f"scan-plan.md.at-dispatch-{started}" if started else None
    if at_dispatch and at_dispatch.exists() and dispatched_row:
        def head(text: str) -> list[str]:
            m = re.search(r"^workers dispatched:.*$", text, re.M)
            lines = text[: m.start()].splitlines() if m else text.splitlines()
            # rows STEP 3 writes (`report:`, `continuity join:`) are not STEP 1 rows wherever the orchestrator puts them
            return [l for l in lines if l.strip() and not re.match(r"(report|continuity join):", l)]
        then, now = head(read(at_dispatch)), head(plan)
        then_set = set(then)
        edited = [l for l in now if l not in then_set and "→ corrected" not in l]
        now_set = set(now)
        removed = [l for l in then if l not in now_set and not any(n.startswith(l) and "→ corrected" in n for n in now)]
        emit("step 1 rows unchanged", f"{'yes' if not edited and not removed else 'NO'} | edited {len(edited)} | removed {len(removed)} | corrected appends {sum(1 for l in now if '→ corrected' in l)}", None, not edited and not removed)
    else:
        emit("step 1 rows unchanged", f"copy {at_dispatch.name if at_dispatch else 'scan-plan.md.at-dispatch-<started>'} ABSENT", None, False)
    # the copy's own write time, for a plan whose STEP 1 wrote the `repo:` row (this version's runs; an earlier version's
    # plan and a phased run with no copy read nothing here): the copy is taken the moment `workers dispatched:` is
    # written, before the first wave starts, so it is written within seconds of wave 1's `started` time. A copy written
    # later was rebuilt from the plan as it stood then, and cannot show a STEP 1 row edited after the dispatch
    if plan_repo(plan) is not None and at_dispatch is not None and at_dispatch.exists():
        w1_ = re.search(r"^wave 1:.*?\bstarted (\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2})", plan, re.M)
        if w1_:
            import datetime as _dt
            dt_ = at_dispatch.stat().st_mtime - _dt.datetime.strptime(w1_.group(1), "%Y-%m-%d_%H-%M-%S").timestamp()
            ok_ = dt_ <= DISPATCH_COPY_SLACK
            emit("dispatch copy time", f"{at_dispatch.name} written {dt_:+.0f}s from wave 1's start" + ("" if ok_ else " | after the dispatch"), None, ok_,
                 "a STEP 2 record: the copy is taken once, the moment `workers dispatched:` is written, and never written again — this "
                 "one was written after its first wave started, so it can hold STEP 1 rows edited after the dispatch; it stays as it "
                 "stands and the writer names this line in its final message")

    # 21. maturity streak — derived from the previous run line, found-late and the body-block comparison
    prev_closeout = closeout_of(prev_text)
    prev_blocks = prev_closeout[4] if prev_closeout else None
    run_streaks = re.findall(r"^run .*maturity-streak=(\d+)", memory, re.M)
    prev_streak = int(run_streaks[-2]) if len(run_streaks) >= 2 else 0
    found_late = ints(r"found-late (\d+)", mat_line)
    this_blocks = closeout[4] if closeout else len(blocks)
    NEW_KEY_BOUND = 3
    # a partition nobody read says nothing about the union of findings: a `worker not run:` pair resets the streak
    not_run_pairs = sorted(set(re.findall(r"^worker not run: ([a-z-]+/p\d+)", plan, re.M)))
    # from FOUND_LATE_FROM the found-late count is the ledger's: the files holding a key this run added and no row of the
    # pre-write copy's ledger, the maturity line and the memory's run line stating it and `## Hotspots` holding each file
    wv21 = wrapper_version(plan)
    fl_gated = bool(wv21) and wv21 >= FOUND_LATE_FROM
    fl_files = found_late_files(memory, copy_text, stems, finding_sinks(read(cache / "disposition-table.md"))) if fl_gated else []
    fl_run = run_line_found_late(memory) if fl_gated else None
    fl_cells = hotspot_cells(memory) if fl_gated else []
    fl_unlisted = [f_ for f_ in fl_files if not in_hotspots(f_, fl_cells)]
    fl_ok = (not fl_gated) or (bool(found_late) and found_late[0] == len(fl_files) and found_late_value_ok(fl_run, len(fl_files)) and not fl_unlisted)
    fl_zero = (len(fl_files) == 0) if fl_gated else bool(found_late and found_late[0] == 0)
    derived = prev_streak + 1 if (fl_zero and new_keys <= NEW_KEY_BOUND and not not_run_pairs) else 0
    rep_streak = ints(r"^maturity: streak (\d+)", appendix)
    # one run line per run: the memory holds exactly one more `run ` line than the pre-write copy (ten at most, the
    # oldest folded), so a writer that replaces the previous run's line instead of appending is seen
    run_now = len(re.findall(r"^run ", memory, re.M))
    run_copy = len(re.findall(r"^run ", copy_text, re.M)) if copy_text else 0
    run_ok = run_now == min(run_copy + 1, 10)
    header_mat = row(report, "Maturity:") or ""
    header_ok = bool(rep_streak) and header_mat.startswith(f"streak {rep_streak[0]} — ") and (("mature" in header_mat and "not mature" not in header_mat) == (derived >= 2))
    fl_txt = (f" | found-late {len(fl_files)} files from the ledger vs maturity line {found_late[0] if found_late else 'absent'}, run line `found-late={(fl_run or '')[:40] if fl_run is not None else 'absent'}`"
              + (f", not in Hotspots {len(fl_unlisted)}" if fl_unlisted else "")) if fl_gated else ""
    fl_fix = None if fl_ok else (
        f"found-late is the number of files that hold a ledger key this run added, at a body, promoted or merged row's sink, and no row of the pre-write copy's ledger — {len(fl_files)} here; "
        "`python3 <this skill's directory>/recheck.py --found-late` lists them: the maturity line reads `found-late <n>`, the memory's run line "
        "`found-late=<n>`, and `## Hotspots` holds a row for each file (a row naming its directory covers it), the streak derived from that count")
    emit("maturity streak", f"{derived} (previous run line {prev_streak}, new keys {new_keys} bound {NEW_KEY_BOUND}, found-late {(len(fl_files) if fl_gated else (found_late[0] if found_late else 'absent'))}, worker not run {len(not_run_pairs)}, body blocks {this_blocks} vs previous {prev_blocks}) | header {'consistent' if header_ok else 'INCONSISTENT'} | run lines {run_now} (copy {run_copy} + 1{' — replaced, not appended' if not run_ok else ''})" + fl_txt,
         str(rep_streak[0]) if rep_streak else "absent", bool(rep_streak) and rep_streak[0] == derived and header_ok and run_ok and fl_ok, fl_fix)

    # 21b. risk-stable streak — a separate, severity-gated convergence signal: new Critical/High keys only, apart from the
    # all-severity maturity streak above. Reporting-only (it never changes scan depth). From RISK_STABLE_FROM the report must
    # carry a `risk:` appendix line and a `Risk:` header line; a report before that version is not required to and passes.
    wv_risk = wrapper_version(plan)
    risk_gated = bool(wv_risk) and wv_risk >= RISK_STABLE_FROM
    # from 2.30.31 a key raised to Critical/High counts like a new one: a key of the pre-write copy whose body record is
    # rendered Critical or High at its final severity where the newest earlier report holding the key rendered every block
    # of it lower — one series raised many keys to High and its risk line read one new High. A key no earlier report holds
    # has no earlier severity and is not counted here
    raised_gated = bool(wv_risk) and wv_risk >= RAISED_FROM
    sev_rank = lambda s_: {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}.get((s_ or "").upper(), 0 if (s_ or "").upper().startswith("INFO") else None)

    def blk_key(b_: str):
        f_ = file_of(b_)
        h_ = re.search(r"—\s*`?([a-z][a-z0-9_]*)`?\s*\[(?:CONFIRMED|LIKELY)\]", b_.splitlines()[0]) if f_ else None
        cls_ = h_.group(1) if h_ else (stem_of(b_) if f_ else "")
        return corrected_key(cls_, f_) if cls_ else None
    earlier_sev: dict = {}  # key -> (highest rank among its blocks, report) in the newest earlier report holding the key
    for name_ in sorted(src_blocks, key=report_key, reverse=True):
        got_: dict = {}
        for sb in src_blocks[name_]:
            k_, r_ = blk_key(sb), sev_rank((RECORD_RX.match(sb) or [None, None])[1])
            if k_ and r_ is not None:
                got_[k_] = max(got_.get(k_, -1), r_)
        for k_, r_ in got_.items():
            earlier_sev.setdefault(k_, (r_, name_))
    now_sev: dict = {}
    for c in body_rows:
        r_ = sev_rank(_final_sev(c))
        if r_ is not None:
            k_ = corrected_key(c[3], c[2])
            now_sev[k_] = max(now_sev.get(k_, -1), r_)
    sev_name = {4: "Critical", 3: "High", 2: "Medium", 1: "Low", 0: "Info"}
    sev_changed = sorted((k_, earlier_sev[k_][0], r_, earlier_sev[k_][1]) for k_, r_ in now_sev.items()
                         if k_ in earlier_sev and not is_new(k_) and earlier_sev[k_][0] != r_)
    raised = [x_ for x_ in sev_changed if x_[2] >= 3 > x_[1]]
    if args.severity_changes:
        print(f"risk: new crit/high {new_crit_high} | raised to crit/high {len(raised)} — the two counts the `risk:` line states")
        print(f"severity changes: {sum(1 for x_ in sev_changed if x_[2] > x_[1])} up | {sum(1 for x_ in sev_changed if x_[2] < x_[1])} down"
              f" of {sum(1 for k_ in now_sev if k_ in earlier_sev and not is_new(k_))} body keys an earlier report holds")
        for k_, a_, b_, n_ in sev_changed:
            print(f"severity change: {k_} — {sev_name[a_]} in {n_} → {sev_name[b_]}" + (" (raised to crit/high)" if b_ >= 3 > a_ else ""))
        return 0
    risk_streaks = re.findall(r"^run .*risk-stable-streak=(\d+)", memory, re.M)
    prev_risk = int(risk_streaks[-2]) if len(risk_streaks) >= 2 else 0  # a previous run line without the field reads as 0
    risk_derived = prev_risk + 1 if (new_crit_high == 0 and not (raised_gated and raised) and not not_run_pairs) else 0
    rep_risk = ints(r"^risk: .*risk-stable-streak (\d+)", appendix)
    rep_nch = ints(r"^risk: new crit/high (\d+)", appendix)
    header_risk = row(report, "Risk:") or ""
    header_risk_ok = bool(rep_risk) and header_risk.startswith(f"streak {rep_risk[0]} — ") and (("risk-stable" in header_risk and "not risk-stable" not in header_risk) == (risk_derived >= 2))
    rep_raised = ints(r"^risk: .*\| raised to crit/high (\d+)", appendix)
    risk_ok = (bool(rep_risk) and rep_risk[0] == risk_derived and bool(rep_nch) and rep_nch[0] == new_crit_high
               and new_crit_high <= new_keys and sev_unknown == 0 and header_risk_ok
               and (not raised_gated or (bool(rep_raised) and rep_raised[0] == len(raised))))
    # from 2.30.31 the memory's new run line states the same streak: the base skill's run-line rule counts new keys alone,
    # and a run line written by it would hand the next run a streak this rule did not derive
    run_risk_now = int(risk_streaks[-1]) if risk_streaks else None
    if raised_gated and run_risk_now is not None and run_risk_now != risk_derived:  # a run line, where the memory holds one
        risk_ok = False
    if risk_gated:
        if raised_gated:
            ex_r = ", ".join(f"`{k_}`" for k_, _, _, _ in raised[:3]) + (" …" if len(raised) > 3 else "")
            emit("risk-stable streak", f"{risk_derived} (previous run line {prev_risk}, new crit/high {new_crit_high} of new keys {new_keys}, raised to crit/high {len(raised)}{' — ' + ex_r if raised else ''}, body rows with no block {sev_unknown}, worker not run {len(not_run_pairs)}) | header {'consistent' if header_risk_ok else 'INCONSISTENT'} | run line {run_risk_now if run_risk_now is not None else 'absent'}",
                 (f"{rep_risk[0]}" + (f", raised {rep_raised[0]}" if rep_raised else ", raised absent")) if rep_risk else "absent", risk_ok,
                 "the `risk:` appendix line reads `new crit/high <n> | raised to crit/high <u> | risk-stable-streak <s> | <risk-stable|not risk-stable>` and the header a `Risk: streak <s> — <risk-stable|not risk-stable>` line — `n` and `u` as `python3 <this skill's directory>/recheck.py --severity-changes` prints them, the streak the previous run line's risk-stable-streak + 1 when both are 0 and no worker was not run, else 0, and risk-stable at streak 2 or more; the memory's new run line `risk-stable-streak=` the same streak")
            emit("severity changes", f"{sum(1 for x_ in sev_changed if x_[2] > x_[1])} up | {sum(1 for x_ in sev_changed if x_[2] < x_[1])} down of {sum(1 for k_ in now_sev if k_ in earlier_sev and not is_new(k_))} body keys an earlier report holds — `--severity-changes` lists them", None, True)
        else:
            emit("risk-stable streak", f"{risk_derived} (previous run line {prev_risk}, new crit/high {new_crit_high} of new keys {new_keys}, body rows with no block {sev_unknown}, worker not run {len(not_run_pairs)}) | header {'consistent' if header_risk_ok else 'INCONSISTENT'}",
                 str(rep_risk[0]) if rep_risk else "absent", risk_ok,
                 "the `risk:` appendix line reads `new crit/high <n> | risk-stable-streak <n> | <risk-stable|not risk-stable>` and the header a `Risk: streak <n> — <risk-stable|not risk-stable>` line, `new crit/high` this run's new Critical/High keys, the streak the previous run line's risk-stable-streak + 1 when new crit/high is 0 and no worker was not run, else 0, and risk-stable at streak 2 or more")
    else:
        emit("risk-stable streak", f"not required (wrapper {'.'.join(map(str, wv_risk)) if wv_risk else 'absent'} before {'.'.join(map(str, RISK_STABLE_FROM))})", None, True)

    # 22. continuity join — the scan-plan's join line, its count, its listed ids and their cells
    jr = join_read(plan, cache)
    join_val, join_lines, join_fixes, listed = jr["count"], jr["lines"], jr["corrected"], jr["ids"]
    no_earlier = re.match(r"^(0|none)\b", (row(plan, "earlier-reports:") or "").lower()) is not None
    if join_val is None and no_earlier:  # nothing to join on a run without an earlier report: an absent line reads as 0
        join_val, join_lines = 0, 1
    def carries(vid: str) -> bool:
        a = adversarial(block_id.get(vid.upper(), "")) or ""
        return a.startswith(("DOWNGRADED", "DISPUTED", "STANDING — previous downgrade voided:"))
    listed_bare = sum(1 for vid in listed if vid.upper() in block_id and not carries(vid))
    computed = carried + changed + voided + bare
    emit("continuity join", f"{computed} | listed {len(listed) if listed else 'ids absent'} | listed rows bare {listed_bare} | join lines {join_lines}{' | corrected' if join_fixes else ''}{' | ' + JOIN_FILE if jr['form'] == 'file' else ''}",
         str(join_val) if join_val is not None else "absent",
         join_val is not None and join_val == computed and len(listed) == join_val and listed_bare == 0 and join_lines == 1 and not jr["problems"],
         "; ".join(jr["problems"][:3]) if jr["problems"] else (
             (f"the join lists {len(listed)} rows where {computed} sit at a sink and class whose earlier verdict stands ("
              + ", ".join(f"`{v_}`" for v_ in sorted(dd_ids - {x_.upper() for x_ in listed})[:4]) + " not listed): append "
              f"` → corrected {computed} at <time>` to the join line and, in continuity-join.md, that line with every such "
              "row's id under it, one per line") if join_val is not None and listed and computed != len(listed) and dd_ids - {x_.upper() for x_ in listed} else None))

    # 23. sentinel — the report's last non-empty line
    last_line = next((l for l in reversed(report.splitlines()) if l.strip()), "")
    emit("sentinel", "present" if last_line.strip() == "<!-- LLM-SAST-COMPLETE -->" else f"ABSENT (last line: {last_line.strip()[:60]})", None, last_line.strip() == "<!-- LLM-SAST-COMPLETE -->")

    # 24. not re-found — at an unchanged commit, a copy row whose key holds no body record this run keeps its row and
    # its brief gains `not re-found <date>`; a row that lost its finding without the mark is a miss nobody recorded
    run_date = (started or "")[:10]
    carried_keys = {corrected_key(c[3], c[2]) for c in carried_rows}
    refuted_keys = {corrected_key(c[3], c[2]) for c in refuted_rows}  # withdrawn by Step 6 on a worker's line: item (47)'s, its row archived
    also_held = also_rows(("body", "merged", "promoted", "carried"))  # a key on a finding's (or a carried block's) `Also at:` line is held by it
    # from 2.30.17, at an unchanged commit, a copy key whose every record this run is a `withdrawn` row Step 6 withdrew —
    # no row of another disposition at it, no record's `Also at:` line naming it — and whose rows' entry points name every
    # source block of the key, the blocks item (26) would carry, moves as a refuted key withdrawn in every block does:
    # archived `superseded`, a false-positive pattern at its class and sink, and no `not re-found` mark. A citation
    # withdrawal, a key without source and a source block of an entry point no such row names read as before
    wd24: dict = {}
    base24 = (plan_base_sha(plan) or "").lower()
    if wd_gated and same_commit(copy_commit(copy_text)[0], plan_base_sha(plan)):
        step6_24 = {re.sub(r"[`*]", "", n_).strip().upper() for n_, why in wd_lines
                    if re.search(r"(?i)\bstep[\s-]*6\b", why) and not re.match(r"(?i)^[\s`*_:]*citation\b", why)
                    and not PROMOTED_ID.match(re.sub(r"[`*]", "", n_).strip())}
        rows24: dict = {}
        for c in table_rows:
            rows24.setdefault(corrected_key(c[3], c[2]), []).append(c)
        held24 = also_rows(tuple({c[4].lower() for c in table_rows}))

        def at24(sha_):
            a_ = (sha_ or "").lower()
            return bool(re.fullmatch(r"[0-9a-f]{7,64}", a_) and re.fullmatch(r"[0-9a-f]{7,64}", base24)) and (a_.startswith(base24) or base24.startswith(a_))
        src24 = [bl_ for name_, bl_ in src_blocks.items() if at24(header_sha(read(target / name_)))]

        def sources24(k_):
            """The key's source blocks as item (26) reads them: the newest earlier report of this commit holding one."""
            cls_, sink_ = k_.split("|", 1)
            for bl_ in reversed(src24):
                got_ = [sb for sb in bl_ if file_of(sb) == sink_ and (lambda st_: not st_ or st_.group(1) == cls_)(re.search(r"references/([a-z0-9_]+)\.md", sb))
                        and ((sink_, cls_) not in prev_dd or honours(adversarial(sb) or "", (sink_, cls_))) and not citations_of(sb)[1]]
                if got_:
                    return got_
            return []
        ep24 = lambda sb: (lambda m_: m_.group(1).strip() if m_ else "")(re.search(r"(?m)^\**Entry point:\**\s*(.+)$", sb))
        for k_ in {corrected_key(m.group(1), m.group(2)) for m in copy_rows}:
            rs_ = rows24.get(k_, [])
            if not rs_ or k_ in held24 or any(c[4].lower() != "withdrawn" or re.sub(r"[`*]", "", c[0]).strip().upper() not in step6_24 for c in rs_):
                continue
            srcs_ = sources24(k_)
            if srcs_ and all(any(entry_same(ep24(sb), c[1]) for c in rs_) for sb in srcs_):
                wd24[k_] = rs_
    unfound = [k for k in {corrected_key(m.group(1), m.group(2)) for m in copy_rows} if k not in body_keys and k not in carried_keys and k not in refuted_keys and k not in also_held and k not in wd24]
    # from 2.30.18, at a changed commit, a key the write archived `fixed` — gone from the ledger, an archive row at the key
    # with the status `fixed` and the copy row's first-seen cell, so an older archive row of the key never stands in — is
    # the `fixed` test's when git lists its sink's file changed between the copy's commit and base-sha (`--relative`: a
    # target below the repository's root reads its own paths). A `fixed` row whose file git lists unchanged, or that git
    # cannot compare — no checkout, a commit it does not hold, a sha that is no hex — reads as gone, as before
    wv_fx = wrapper_version(plan)
    fx_on = bool(wv_fx) and wv_fx >= FIXED_FROM and not same_commit(copy_commit(copy_text)[0], plan_base_sha(plan))
    fx_cand, fx_ok, fx_why = [], set(), {}
    if fx_on:
        a_fx, b_fx = (copy_commit(copy_text)[0] or "").strip().lower(), (plan_base_sha(plan) or "").strip().lower()
        cell_fs = lambda rest_: (lambda cs_: cs_[-3].strip(" `") if len(cs_) >= 4 else "")([x_.strip() for x_ in rest_.split(" | ")])
        fs_copy: dict = {}
        for m in copy_rows:
            fs_copy.setdefault(corrected_key(m.group(1), m.group(2)), set()).add(cell_fs(m.group(3)))
        fs_arch: dict = {}
        for m_a in arch_rows:
            if m_a.group(3).split(" | ")[-1].strip(" |`") == "fixed":
                fs_arch.setdefault(corrected_key(m_a.group(1), m_a.group(2)), set()).add(cell_fs(m_a.group(3)))
        fx_cand = sorted(k for k in unfound if k not in ledger_keys and (fs_copy.get(k, set()) & fs_arch.get(k, set())) - {""})
        changed_fx = None
        if fx_cand and re.fullmatch(r"[0-9a-f]{7,64}", a_fx) and re.fullmatch(r"[0-9a-f]{7,64}", b_fx):
            import subprocess
            try:
                p_fx = subprocess.run(["git", "-C", str(target), "diff", "--name-only", "-z", "--no-renames", "--relative", a_fx, b_fx, "--"],
                                      capture_output=True, encoding="utf-8", errors="surrogateescape")
                changed_fx = set(p_fx.stdout.split("\0")) - {""} if p_fx.returncode == 0 else None
            except OSError:
                changed_fx = None
        for k in fx_cand:
            file_ = re.sub(r"^\./", "", k.split("|", 1)[1].rsplit(":", 1)[0])
            if changed_fx is not None and file_ in changed_fx:
                fx_ok.add(k)
            elif changed_fx is not None:
                fx_why[k] = f"git lists no change to `{file_}` between `{a_fx}` and `{b_fx}`: an unchanged file is not re-found, not fixed"
            else:
                fx_why[k] = f"git cannot compare `{a_fx or 'none'}` with `{b_fx or 'none'}` here, so no diff lists `{file_}` and the row is not `fixed`"
        unfound = [k for k in unfound if k not in fx_ok]
    marked = sum(1 for k in unfound if k in ledger_keys and any(f"not re-found {run_date}" in m.group(3) for m in ledger if key_of(m.group(1), m.group(2)) == k))
    gone = sum(1 for k in unfound if k not in ledger_keys)
    moved24, fix24 = [], []
    if wd24:
        arch24: dict = {}
        for m_a in arch_rows:
            arch24.setdefault(corrected_key(m_a.group(1), m_a.group(2)), set()).add(m_a.group(3).split(" | ")[-1].strip(" |"))
        fp_sec24 = memory.split("## Confirmed false-positive patterns", 1)[1].split("\n## ", 1)[0] if "## Confirmed false-positive patterns" in memory else ""
        fp24 = {corrected_key(m_p.group(1), m_p.group(2)) for m_p in (re.match(r"^\s*(?:[-*]\s+)?`?([a-z][a-z0-9_]*)`? \| `?([^|`]+?:\d+(?:-\d+)?)`?\s*\|", l) for l in fp_sec24.splitlines()) if m_p}
        for k_ in sorted(wd24):
            miss_ = (["its row still in the ledger"] if k_ in ledger_keys else []) \
                + (["no archive row with status `superseded`"] if "superseded" not in arch24.get(k_, set()) else []) \
                + (["no false-positive pattern row at its class and sink"] if k_ not in fp24 else [])
            if miss_:
                fix24.append(f"`{k_}` — {', '.join(re.sub(r'[`*]', '', c[0]).strip() for c in wd24[k_])}, withdrawn by Step 6, are its every record and name every source block's entry point: " + ", ".join(miss_))
            else:
                moved24.append(k_)
    wd_txt24 = f" | withdrawn in every record {len(wd24)} | archived {len(moved24)}" if wd_gated else ""
    fx_txt24 = f" | archived fixed {len(fx_cand)} | file changed {len(fx_ok)}" if fx_on else ""
    # a row gone at a changed commit is told what returns: the row as the copy holds it, `open`, with this run's mark
    gone_fx = [f"`{k}` — " + fx_why.get(k, "gone from the ledger with no archive row `fixed` at the copy row's first-seen cell") for k in sorted(unfound) if fx_on and k not in ledger_keys]
    fix_fx = (f"at a changed commit a row leaves the ledger only as the memory write's `fixed` test moves it — to project-memory-archive.md with the status `fixed`, its first-seen cell as the pre-write copy holds it, when `git diff <the copy's commit> <base-sha> -- <file>` is non-empty for its sink's file; any other row returns to the ledger as the pre-write copy holds it, `open`, its brief gaining `not re-found {run_date}`: "
              + "; ".join(gone_fx[:3]) + (" …" if len(gone_fx) > 3 else "")) if gone_fx else None
    fix_wd = ("a key whose every record this run is a `withdrawn` row Step 6 withdrew, their entry points naming every source block of the key, moves as a refuted key withdrawn in every block does — its row takes the status `superseded` and moves to project-memory-archive.md, the false-positive patterns gain `<class> | <sink> | <the guards its appendix lines name, joined with `; `> | <base-sha>`, and it gains no `not re-found` mark: "
              + "; ".join(fix24[:3]) + (" …" if len(fix24) > 3 else "")) if fix24 else None
    emit("not re-found", f"{marked}/{len(unfound)} rows without a body record this run carry `not re-found {run_date}` | rows gone from the ledger {gone}" + wd_txt24 + fx_txt24, None,
         marked == len(unfound) and gone == 0 and len(moved24) == len(wd24),
         "; ".join(x_ for x_ in (fix_wd, fix_fx) if x_) or None)

    # 25. wave rosters — rosters written at STEP 1 against the first-attempt dispatch lines grouped by start time
    rosters = [(int(k), re.findall(r"[a-z-]+/p\d+", body)) for k, body in re.findall(r"^wave roster (\d+):\s*(.*)$", plan, re.M)]
    dispatch = re.findall(r"^([a-z-]+/p\d+): \S+ (\S+) paths \d+/\d+(.*)$", plan, re.M)
    # first attempt = the earliest dispatch line of each pair, whatever its tail says (an orchestrator annotated a first
    # attempt with the reason it was later re-run, and the annotation dropped it from its wave)
    earliest: dict[str, str] = {}
    for pair, when, tail in dispatch:
        if pair not in earliest or when < earliest[pair]:
            earliest[pair] = when
    first = sorted(earliest.items())
    by_time: dict[str, list[str]] = {}
    # a first attempt belongs to the wave whose `started` time is the latest at or before its own, so a start retried after
    # a rate-limit interval stays in its wave; without a start time on every wave line, exact start times group them
    # one start per wave number: a wave written on two lines, or with a note before its `| started`, is one wave
    wave_nums: dict[int, str | None] = {}
    for l in plan.splitlines():
        m_w = re.match(r"^wave (\d+):", l)
        if m_w:
            st_ = re.search(r"\| started (\S+)", l)
            wave_nums[int(m_w.group(1))] = st_.group(1) if st_ else wave_nums.get(int(m_w.group(1)))
    wave_lines = list(wave_nums)
    wave_starts = sorted(v for v in wave_nums.values() if v)
    for pair, when in first:
        if wave_starts and len(wave_starts) == len(wave_lines):
            starts_before = [w for w in wave_starts if w <= when]
            key = starts_before[-1] if starts_before else when
        else:
            key = when
        by_time.setdefault(key, []).append(pair)
    waves_sorted = [by_time[w] for w in sorted(by_time)]
    all_pairs = [pr for _, r in rosters for pr in r]
    over_cap = sum(1 for _, r in rosters if len(r) > 15)
    matching = sum(1 for i, (_, r) in enumerate(sorted(rosters)) if i < len(waves_sorted) and sorted(r) == sorted(waves_sorted[i]))
    roster_ok = bool(rosters) and len(all_pairs) == len(set(all_pairs)) and over_cap == 0 and matching == len(rosters) == len(waves_sorted)
    # at N partitions the rosters hold every lens on every source partition and hardening-platform alone on the lockfile
    # partitions — nothing else checks the pair set, and item (29) reads only the pairs the rosters name
    exp25, desc25 = expected_pairs(plan, cache)
    set_txt25 = ""
    if exp25 is not None and desc25.endswith((NO_ADDED, NO_ADDED_ROW, NO_ADDED.replace('no `added lenses:` row, ', 'no '))):
        set_txt25 = f" | the plan names no added lens ({desc25.split('lens set from ', 1)[-1]})"
        roster_ok = False
    elif exp25 is not None and set(all_pairs) != exp25:
        miss25, extra25 = sorted(exp25 - set(all_pairs)), sorted(set(all_pairs) - exp25)
        set_txt25 = (f" | roster pairs {len(set(all_pairs))}, the cut {len(exp25)} ({desc25})" + (f"; not on a roster: {_few(miss25)}" if miss25 else "")
                     + (f"; no pair of the cut: {_few(extra25)}" if extra25 else ""))
        roster_ok = False
    # a wave's `complete` time, and the next wave's start, against its first attempts' files (pairs with no re-run line):
    # each file was sealed at or before its wave's completion and before the next wave started. File times are read only
    # when they are the run's own — every one written after the run's `started:` and before the time the report is named
    # for — never on a copied cache, whose files all carry the copy's time.
    local = lambda mt: time.strftime("%Y-%m-%d_%H-%M-%S", time.localtime(mt))  # a file time as `date` prints it
    STAMP = r"\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2}"
    wave_info: dict[int, list] = {}  # wave number -> [started, complete]; a wave written on two lines is one wave
    sep_co: dict[int, str] = {}  # a completion written on a line of its own, `wave <k> complete: <time>`
    for l in plan.splitlines():
        m_sep = re.match(r"^wave (\d+) complete:?\s*(" + STAMP + ")", l)
        if m_sep:
            sep_co[int(m_sep.group(1))] = m_sep.group(2)
            continue
        m_w = re.match(r"^wave (\d+):", l)
        if not m_w:
            continue
        st_m, co_m_ = re.search(r"\| started (" + STAMP + ")", l), re.search(r"\| complete (" + STAMP + ")", l)
        info = wave_info.setdefault(int(m_w.group(1)), [None, None])
        info[0] = st_m.group(1) if st_m else info[0]
        info[1] = co_m_.group(1) if co_m_ else info[1]
    for n_, co_ in sep_co.items():  # read for a wave that has its own `wave <k>:` line and no `complete` on it
        if n_ in wave_info and not wave_info[n_][1]:
            wave_info[n_][1] = co_
    first_t = [(pr, when) for pr, when in first if re.fullmatch(STAMP, when)]  # times compared as `date` prints them
    rerun_pairs = {pr for pr, _, tail in dispatch if "(re-run:" in tail}
    name_ts = re.search(STAMP, report_name or "")
    late_c, early_s, timing = [], [], None
    nums = sorted(wave_info)
    checked = {}  # wave number -> [(pair, file)]: a wave's first attempts lie from its `started` up to the next wave's
    for i_w, n_w in enumerate(nums):
        st_w = wave_info[n_w][0]
        nxt = nums[i_w + 1] if i_w + 1 < len(nums) else None
        nxt_st = wave_info[nxt][0] if nxt is not None else None
        if not st_w or (nxt is not None and not nxt_st):
            continue  # a wave without its own start, or before one: its bounds are not known
        checked[n_w] = [(pr, cache / f"deep-{pr.split('/')[0]}-{pr.split('/')[1]}-results.md") for pr, when in first_t
                        if when >= st_w and (nxt_st is None or when < nxt_st) and pr not in rerun_pairs]
    if checked and started and name_ts:
        mts = [f_.stat().st_mtime for fs in checked.values() for _, f_ in fs if f_.exists()]
        # stamps compare as strings in their one fixed-width form: no clock conversion, so no daylight-saving hour is
        # misread; `date` truncates to the second, so a file sealed after a stamp reads as a later string
        if mts and local(min(mts) + 1) >= started and local(max(mts)) < name_ts.group(0):
            timing = True
            for n_w, fs in checked.items():
                have = [(pr, f_.stat().st_mtime) for pr, f_ in fs if f_.exists()]
                if not have:
                    continue
                last_pr, last_mt = max(have, key=lambda x: x[1])
                co_w = wave_info[n_w][1]
                if co_w and local(last_mt) > co_w:
                    late_c.append(f"wave {n_w}'s `complete` reads {co_w}, before deep-{last_pr.replace('/', '-')}-results.md was sealed ({local(last_mt)})")
                later = [n_ for n_ in nums if n_ > n_w]
                nxt_st = wave_info[later[0]][0] if later else None
                if nxt_st and local(last_mt) > nxt_st:
                    early_s.append(f"wave {later[0]} started {nxt_st}, before wave {n_w}'s last file was sealed ({local(last_mt)})")
    # the lines a `wave <k>:` line summarizes stand beneath it; a second line of a wave already opened reopens nothing
    wave_of: dict[str, int | None] = {}  # pair -> the wave line its first attempt stands beneath
    late_pos, cur_w, seen_w = 0, None, set()
    for l in plan.splitlines():
        m_w = re.match(r"^wave (\d+):", l)
        if m_w:
            if int(m_w.group(1)) not in seen_w:
                cur_w = int(m_w.group(1))
                seen_w.add(cur_w)
            continue
        m_d = re.match(r"^([a-z-]+/p\d+): \S+ (\S+) paths \d+/\d+", l)
        if m_d and m_d.group(1) not in wave_of and earliest.get(m_d.group(1)) == m_d.group(2):
            wave_of[m_d.group(1)] = cur_w
            co_w = wave_info.get(cur_w, [None, None])[1]
            late_pos += bool(co_w and re.fullmatch(STAMP, m_d.group(2)) and m_d.group(2) >= co_w)
    # the same count by start times: where every wave's start is read and the plan's layout and its start times place a
    # line in different waves, either count is the definition's
    late_win, win_of = 0, {}
    all_st = bool(nums) and all(wave_info[n_][0] for n_ in nums)
    for i_w, n_w in enumerate(nums if all_st else []):
        st_w, co_w = wave_info[n_w]
        nxt_st = wave_info[nums[i_w + 1]][0] if i_w + 1 < len(nums) else None
        for pr, when in first_t:
            if when >= st_w and (nxt_st is None or when < nxt_st):
                win_of[pr] = n_w
                late_win += bool(co_w and when >= co_w)
    win_ok = all_st and any(win_of.get(pr) != wave_of.get(pr) for pr, _ in first_t)
    # a first attempt's dispatch line is written when its subagent starts, its time a `date` output read after its prompt
    # file was written and before its worker file was sealed. Read under the same guard: every such file's time the run's
    # own. A prompt written once one of its wave's workers had ended, once one of that wave's re-run prompts was written,
    # or once the run had rewritten, for a later re-run, a prompt whose worker had ended, may have been rebuilt since — an
    # original prompt precedes every worker of its wave — and is not read.
    early_d, after_d, odd_t, timing_d = [], [], [], False
    if started and name_ts:
        pf_ = {pr: cache / "prompts" / f"{pr.split('/')[0]}-{pr.split('/')[1]}.md" for pr, _ in first}
        wf_ = {pr: cache / f"deep-{pr.split('/')[0]}-{pr.split('/')[1]}-results.md" for pr, _ in first}
        pairs_f = [(pr, when) for pr, when in first if pr not in rerun_pairs]
        mts_d = [q.stat().st_mtime for pr, _ in pairs_f for q in (pf_[pr], wf_[pr]) if q.exists()]
        if mts_d and local(min(mts_d) + 1) >= started and local(max(mts_d)) < name_ts.group(0):
            timing_d = True
            ends: dict = {}  # wave -> the first time one of its workers ended or one of its re-run prompts was written
            for pr, _ in first:
                q = pf_[pr] if pr in rerun_pairs else wf_[pr]
                if q.exists():
                    w_ = wave_of.get(pr)
                    ends[w_] = min(ends.get(w_, q.stat().st_mtime), q.stat().st_mtime)
            # the first time the run rewrote a prompt after its own worker had ended, for a re-run dispatched then or later:
            # from then on it may rebuild any wave's — a sent prompt is written again only for a re-run
            rr_t = [t_ for _, t_, tl in dispatch if "(re-run:" in tl and re.fullmatch(STAMP, t_)]
            rebuilt0 = min((pf_[pr].stat().st_mtime for pr, _ in pairs_f if pf_[pr].exists() and wf_[pr].exists()
                            and local(pf_[pr].stat().st_mtime) > local(wf_[pr].stat().st_mtime)
                            and any(t_ >= local(pf_[pr].stat().st_mtime) for t_ in rr_t)), default=None)
            for pr, when in pairs_f:
                if not re.fullmatch(STAMP, when):
                    odd_t.append((pr, when))
                    continue
                p_m = pf_[pr].stat().st_mtime if pf_[pr].exists() else None
                w_t = local(wf_[pr].stat().st_mtime) if wf_[pr].exists() else None
                end_w = ends.get(wave_of.get(pr))
                if p_m is not None and local(p_m) > when and (end_w is None or p_m < end_w - 2) and (rebuilt0 is None or p_m < rebuilt0 - 2):
                    early_d.append((pr, when, local(p_m)))
                if w_t and when > w_t:
                    after_d.append((pr, when, w_t))
    stated_late = ints(r"^[-*]?\s*dispatch lines late:\s*(\d+)", appendix)
    late_ok = stated_late is None or stated_late[0] == late_pos or (win_ok and stated_late[0] == late_win)
    timing_txt = f" | completed before its files {len(late_c)} | started before the last wave's files {len(early_s)}" if timing else ""
    timing_txt += f" | dispatched before its prompt {len(early_d)} | dispatched after its file was sealed {len(after_d)}" if timing_d else ""
    timing_txt += f" | dispatch times not `date` outputs {len(odd_t)}" if odd_t else ""
    disp_msgs = [f"{', '.join(f'{pr} at {when}' for pr, when in odd_t[:3])}{' …' if len(odd_t) > 3 else ''} — dispatch time(s) not in the `date +%Y-%m-%d_%H-%M-%S` form, so their timing cannot be read"] if odd_t else []
    if early_d or after_d:
        disp_msgs.append("; ".join(
            ([f"{', '.join(f'{pr} at {when}' for pr, when, _ in early_d[:3])}{' …' if len(early_d) > 3 else ''} — dispatch line(s) timed before their prompt file was written ({early_d[0][2]}), a time composed rather than read"] if early_d else [])
            + ([f"{', '.join(f'{pr} at {when}' for pr, when, _ in after_d[:3])}{' …' if len(after_d) > 3 else ''} — dispatch line(s) timed after their worker file was sealed ({after_d[0][2]})"] if after_d else []))
            + " — a dispatch line is written as its subagent starts, its time a `date` output read then")
    comp_hint = ("; ".join(late_c + early_s) + " — a wave's `complete` time is a `date +%Y-%m-%d_%H-%M-%S` output read once its last file ends with its sentinel (the time `--roster <k>` prints then)") if (late_c or early_s) else ""
    hint_25 = "; ".join(x for x in (comp_hint, "; ".join(disp_msgs)) if x)
    pool25 = plan_pool(plan)
    if pool25 is not None:
        # a session that starts its workers through a bounded pool — at most P at once, the next as one ends — writes no
        # waves: its first-attempt dispatch lines are read against the cut instead, every pair of it started once and
        # none outside it; the rosters, if STEP 1 wrote them, plan nothing, and the dispatch-time checks above still hold
        first_p = set(earliest)
        two_p = sorted(pr for pr, n_ in Counter(pr for pr, _, tl in dispatch if "(re-run:" not in tl).items() if n_ > 1)
        rr_p = sum(1 for _, _, tl in dispatch if "(re-run:" in tl)
        miss_p = sorted(exp25 - first_p) if exp25 is not None else []
        out_p = sorted(first_p - exp25) if exp25 is not None else []
        wd_m = re.search(r"^workers dispatched: (\d+)", plan, re.M)
        wd_p = int(wd_m.group(1)) if wd_m else None
        pool_ok = exp25 is not None and not miss_p and not out_p and not two_p and wd_p == len(exp25)
        fix_p = "; ".join(x for x in (
            f"not started: {_few(miss_p)}" if miss_p else "",
            f"no pair of the cut: {_few(out_p)}" if out_p else "",
            f"two first attempts: {_few(two_p)} — a later start is a re-run, its line ending `(re-run: <reason>)`" if two_p else "",
            (f"`workers dispatched: {wd_p}` against the cut's {len(exp25)} ({desc25})" if exp25 is not None else "no `partition count:` row to read the cut from")
            if not (exp25 is not None and wd_p == len(exp25)) else "",
            "; ".join(disp_msgs)) if x)
        emit("wave rosters", f"pool of at most {pool25} | first attempts {len(first_p)} of the cut's {len(exp25) if exp25 is not None else '?'}"
             f" | not started {len(miss_p)} | outside the cut {len(out_p)} | two first attempts {len(two_p)} | re-runs {rr_p}" + timing_txt, None,
             pool_ok and not disp_msgs, (fix_p + "; a STEP 2 line, left as it stands by the writer and named in its final message") if fix_p else None)
    else:
        emit("wave rosters", f"{matching}/{len(rosters) if rosters else 'absent'} waves match | over cap {over_cap} | dispatch groups {len(waves_sorted)} sized {','.join(str(len(w)) for w in waves_sorted)}" + timing_txt + set_txt25, None,
             roster_ok and not late_c and not early_s and not disp_msgs,
             (hint_25 + "; a STEP 2 line, left as it stands by the writer and named in its final message") if hint_25 else None)
    # the appendix's `dispatch lines late:` is the writer's line, counted from the plan as above
    emit("dispatch lines late", f"{late_pos} beneath their wave lines, {late_win} by start times" if win_ok and late_pos != late_win else str(late_pos),
         str(stated_late[0]) if stated_late else "absent", late_ok,
         None if late_ok else f"the appendix line reads `dispatch lines late: {late_pos}`, the first-attempt dispatch lines beneath each `wave <k>:` line timed at or after that wave's `complete`")

    # 26. carried — at an unchanged commit every open copy row without a body record this run is carried from the
    # report that last confirmed it, labelled; the label's source must exist and hold a block with the same class and sink
    # the copy's commit: its `last-scanned-sha`, or its last run line's sha for a copy whose header was dropped
    last_sha, sha_how = copy_commit(copy_text)
    sha_note = {"run line": " | commit read from the copy's newest run line (the copy has no last-scanned-sha)",
                "unreadable": " | the copy has no last-scanned-sha and no run line that names a commit"}.get(sha_how, "")
    base_sha = plan_base_sha(plan)  # the sha itself; `(HEAD)` or a note after it is ignored
    unchanged = same_commit(last_sha, base_sha)
    without_src = ints(r"^carried without source:\s*(\d+)", appendix)
    without_src = without_src[0] if without_src else 0
    if unchanged:
        open_copy = {corrected_key(m.group(1), m.group(2)) for m in copy_rows if m.group(3).split(" | ")[-1].strip() == "open"}
        judged_keys = {key_of(c[3], c[2]) for c in table_rows if c[4].lower() not in ("carried", "refuted")}  # any disposition a worker's record received
        # and every line its record's `Also at:` line names, at its class: one missing control's other sinks were judged with it
        judged_keys |= also_rows(tuple({c[4].lower() for c in table_rows} - {"carried", "refuted"}))
        # a `refuted` row is a source block Step 6 withdrew on a worker's `ledger refuted:` line: the key's other blocks are
        # still carried, and a key whose every block is withdrawn carries none (item 47 holds the rest)
        ref26 = Counter(corrected_key(c[3], c[2]) for c in refuted_rows)
        unjudged = sorted(k for k in open_copy if k not in judged_keys)
        # source: the newest earlier report holding blocks with the key's sink and a compatible reference stem; EVERY such
        # block is carried (one per entry point), each word for word — heading id, `Worker record:` and `Carried:` lines
        # aside, whitespace collapsed — and no source block twice
        # src_blocks: the listed earlier reports' blocks, built once for item 14 above
        # a source is a report written at this commit, its header's `Base SHA:` this run's base-sha: a report of another
        # commit judged other code — a row it confirmed that a changed-commit run left `open`, its sink's file unchanged,
        # may cite hops that moved since — so its blocks are no source (item 14 still reads them for verdicts)
        def report_sha(name_):
            return header_sha(read(target / name_))

        def at_this_commit(sha_):
            """A header sha naming this run's commit: the base-sha, or seven or more of its leading hex digits either way."""
            a_, b_ = (sha_ or "").lower(), (base_sha or "").lower()
            return bool(re.fullmatch(r"[0-9a-f]{7,64}", a_) and re.fullmatch(r"[0-9a-f]{7,64}", b_)) and (a_.startswith(b_) or b_.startswith(a_))
        src26 = {name_: bl_ for name_, bl_ in src_blocks.items() if at_this_commit(report_sha(name_))}

        wv26i = wrapper_version(plan)
        info26 = bool(wv26i) and wv26i >= INFO_CARRY_FROM

        def carry_norm(b):
            out = []
            for i, l in enumerate(b.split("\n## ", 1)[0].strip().splitlines()):
                s = " ".join(l.split())
                if not s:
                    continue
                if i == 0:
                    s = re.sub(r"^#+ ", "", s)
                    s = re.sub(VULN_ID, "VULN-#", s, count=1)
                    if info26:  # from INFO_CARRY_FROM: `[INFORMATIONAL]` and `[INFO]` name one severity
                        s = re.sub(r"^(\**)\[INFO[A-Z]*\]", r"\1[INFO]", s, count=1, flags=re.I)
                bare = s.lstrip("*")
                if bare.startswith("Worker record:") or bare.startswith("Carried: confirmed "):
                    continue
                out.append(s)
            return out

        def holds_key(sb, cls, sink):
            if file_of(sb) != sink:
                return False
            stem = re.search(r"references/([a-z0-9_]+)\.md", sb)
            # at a sink whose downgrade stands, only a block that honours it can be the source
            return (not stem or stem.group(1) == cls) and ((sink, cls) not in prev_dd or honours(adversarial(sb) or "", (sink, cls)))

        def key_candidates(k, pool=None):
            cls, sink = k.split("|", 1)
            pool = src26 if pool is None else pool
            for name in reversed(list(pool)):
                # a block citing a line past the end of a file of the target is no source: at an unchanged commit that line
                # never existed, so the block was never verified where it points
                cands = [carry_norm(sb) for sb in pool[name] if holds_key(sb, cls, sink) and not citations_of(sb)[1]]
                if cands:
                    return name, cands
            return None, []

        def past_end_sources(k):
            """The blocks of the key that cite past the end of a file and were passed over: in every listed report of this
            commit from the newest holding the key down to and including its source, or in all of them when it has none."""
            cls, sink = k.split("|", 1)
            passed = []
            for name in reversed(list(src26)):
                held = [sb for sb in src26[name] if holds_key(sb, cls, sink)]
                passed += [sb for sb in held if citations_of(sb)[1]]
                if any(not citations_of(sb)[1] for sb in held):
                    break
            return passed

        # a key the newest report holding it names only on the `Also at:` line of a block whose own key is carried this run —
        # one missing control an earlier report grouped — is carried with that block, never as a block of its own: the
        # older per-line blocks of a group are not carried back beside it
        unjudged_all = set(unjudged)

        def also_cover(k):
            """How the newest report holding the key holds it: None for a block at its own `File:` sink (carried as itself);
            ("with", fk) for the `Also at:` line of a block whose own key fk is carried this run — the key goes with that
            block; ("none", fk) for the `Also at:` line of a block whose key fk this run judged — the key has no source of
            its own, and no older per-line block is carried beside the group."""
            cls, sink = k.split("|", 1)
            for name in reversed(list(src26)):
                if any(holds_key(sb, cls, sink) for sb in src26[name]):
                    return None
                heads_ = []
                for sb in src26[name]:
                    stem = re.search(r"references/([a-z0-9_]+)\.md", sb)
                    if (stem and stem.group(1) != cls) or citations_of(sb)[1]:
                        continue
                    f_ = file_of(sb)
                    if f_ and canon(rel(sink)) in {canon(rel(s_)) for s_ in block_also(sb)}:
                        fk = corrected_key(cls, f_)
                        if fk != k:
                            heads_.append(fk)
                if heads_:
                    # any head carried this run carries it, whatever the blocks' order; a head refuted on a worker's line is
                    # carried by no block
                    carried_ = [fk for fk in heads_ if fk in unjudged_all and len(key_candidates(fk)[1]) > ref26.get(fk, 0)]
                    return ("with", carried_[0]) if carried_ else ("none", heads_[0])
            return None
        cover26 = {k: c_ for k in unjudged for c_ in [also_cover(k)] if c_}
        covered26 = {k: c_[1] for k, c_ in cover26.items() if c_[0] == "with"}
        nosrc_also26 = {k for k, c_ in cover26.items() if c_[0] == "none"}
        unjudged = [k for k in unjudged if k not in covered26]
        cand = {k: ((None, []) if k in nosrc_also26 else key_candidates(k)) for k in unjudged}
        computed_without = sum(1 for k in unjudged if not cand[k][1])
        past_end26 = sum(len(past_end_sources(k)) for k in unjudged if k not in nosrc_also26)
        expected = sum(max(0, len(c) - ref26.get(k, 0)) for k, (_, c) in cand.items())
        copy_lines: dict[str, set] = {}  # twin rows (`:20` and `:20-24`) share a canonical key: a carried row's line must be one of them
        for m in copy_rows:
            copy_lines.setdefault(corrected_key(m.group(1), m.group(2)), set()).add(m.group(0))
        verified = 0
        verbatim = 0
        claimed = set()
        unver26, unverb26, nosrc26_rows, pe26 = [], [], [], []  # the blocks that fail, with what their label or text should be, for the hint
        pe_norm_memo: dict = {}

        other_memo: dict = {}

        def other_note(k_):
            """Why a key with a block of its own in a listed report has no source: its source blocks are all in reports of another commit."""
            if k_ not in other_memo:
                if k_ in nosrc_also26:
                    other_memo[k_] = (f" — the newest report holding it names it only on the `Also at:` line of `{cover26[k_][1]}`'s block, which this "
                                      "run re-found or Step 6 withdrew: no older per-line block is carried beside that group")
                else:
                    other_memo[k_] = " — its only source blocks are in reports of another commit, whose `Base SHA:` is not this run's base-sha" if k_ and key_candidates(k_, src_blocks)[0] else ""
            return other_memo[k_]

        def pe_norms(k_):
            """The past-end blocks of a key's source report, as carry_norm reads them — or of every report of this commit
            holding it when it has no source. A carried copy of one of these is no source; a copy of a newer report's past-end block, the key
            carried from an older one, is re-copied from that report instead."""
            if k_ not in pe_norm_memo:
                cls_, sink_ = k_.split("|", 1)
                found_, all_pe = None, []
                for name in reversed(list(src26)):
                    held = [sb for sb in src26[name] if holds_key(sb, cls_, sink_)]
                    pe_ = [sb for sb in held if citations_of(sb)[1]]
                    all_pe += pe_
                    if len(pe_) < len(held):
                        found_ = pe_
                        break
                pe_norm_memo[k_] = [carry_norm(sb) for sb in (found_ if found_ is not None else all_pe)]
            return pe_norm_memo[k_]
        for b in carried_blocks:
            bad_b = citations_of(b)[1]
            # the row's `last-verified` cell is copied as the ledger holds it, spaces and all — one writer keeps it as
            # `<sha> <date>` — so the value runs, shortest first, to the ` at <sha> — not re-judged` that follows it
            lab = re.search(r"^Carried: confirmed (\S.*?) at (\S+) — not re-judged this run — source (\S+)", b, re.M)
            crow = next((c for c in carried_rows if c[6].upper() == RECORD_RX.match(b).group(2).upper()), None)
            key = corrected_key(crow[3], crow[2]) if crow else None  # canonical, class-corrected: a range or title-class cell still names the key
            newest, cands = (cand[key] if key in cand else key_candidates(key)) if key else (None, [])
            # the label's value is the row's `last-verified` cell in the copy and its sha the scan-plan's base-sha
            lv_cells = {ln.split(" | ")[-2].strip() for ln in copy_lines.get(key, set()) if len(ln.split(" | ")) >= 6} if key else set()
            label_ok = bool(lab) and lab.group(1) in lv_cells and lab.group(2) == base_sha
            bid26 = RECORD_RX.match(b).group(2)
            # a copy of a source block that is none: its key may keep other sources, but this block is not carried
            pe_copy = bool(bad_b) and key is not None and carry_norm(b) in pe_norms(key)
            if bad_b and (pe_copy or not newest):
                pe26.append(f"`{bid26}` cites `{bad_b[0][0]}`, past the end of that file's {bad_b[0][1]} lines" + (" — a copy of a block that is no source, beside its key's source blocks" if newest else ""))
            if label_ok and newest and lab.group(3) == newest:
                verified += 1
                hit26 = False
                if len(re.findall(r"^Carried: confirmed ", b, re.M)) == 1:
                    nb = carry_norm(b)
                    for i, cn in enumerate(cands):
                        if (key, i) not in claimed and cn == nb:
                            claimed.add((key, i))
                            verbatim += 1
                            hit26 = True
                            break
                if not hit26 and not pe_copy:
                    n_lab = len(re.findall(r"^Carried: confirmed ", b, re.M))
                    if n_lab > 1:
                        unverb26.append(f"`{bid26}` holds {n_lab} `Carried:` lines — one")
                    elif any(cn == carry_norm(b) for i, cn in enumerate(cands) if (key, i) in claimed):
                        unverb26.append(f"`{bid26}` repeats a block of `{key}` in {newest} another carried block already copies — each source block is carried once")
                    else:
                        unverb26.append(f"`{bid26}` differs from every unclaimed block of `{key}` in {newest}")
            elif not crow:
                unver26.append(f"`{bid26}` has no `carried` row")
            elif not newest:
                if not bad_b:  # a block citing past the end is told why above, with the legal path
                    nosrc26_rows.append(f"`{bid26}` at `{key}`" + (" — its row counts in `carried without source`" if key in cand else "") + other_note(key))
            else:
                want_lv = sorted(lv_cells)[0] if lv_cells else None
                if not lab:
                    got = re.search(r"^Carried:.*$", b, re.M)
                    unver26.append(f"`{bid26}` " + (f"reads `{got.group(0)[:160]}`" if got else "has no `Carried:` line") + f" where it reads `Carried: confirmed {want_lv or '<the copy row' + chr(39) + 's last-verified>'} at {base_sha} — not re-judged this run — source {newest}`")
                else:
                    # the value runs to the label's ` at `, spaces and all: one past 100 characters is quoted cut, the hint line under the reader's limit
                    lv26 = lab.group(1) if len(lab.group(1)) <= 100 else lab.group(1)[:98] + "…"
                    diff = ([f"date {lv26} where the copy row's `last-verified` reads {want_lv}" if want_lv else f"date {lv26} where the copy holds no `last-verified` cell for `{key}`"] if lab.group(1) not in lv_cells else []) \
                        + ([f"sha {lab.group(2)} where base-sha reads {base_sha}"] if lab.group(2) != base_sha else []) \
                        + ([f"source {lab.group(3)} where the newest listed report holding a block of `{key}` that is a source is {newest}"
                             + (" — the report it names is of another commit, its `Base SHA:` not this run's base-sha" if lab.group(3) in src_blocks and lab.group(3) not in src26 else "")] if lab.group(3) != newest else [])
                    unver26.append(f"`{bid26}` names " + " and ".join(diff))
                    if newest and cands and carry_norm(b) not in cands and not pe_copy:  # the whole fix at once: the one repair re-labels and re-copies
                        unverb26.append(f"`{bid26}` differs from every block of `{key}` in {newest} — it is copied anew from that report, its row's verdict cell, its heading and its severity section following the copied block and every count taken again")
        # a carried row's ledger line is left as it stands: the same line, byte for byte, in the copy and in the file
        # rows compared with their sink cell read by first line: a lone range row whose sink the writer wrote as its first line,
        # every other cell intact, is the same row
        def sink_norm(line: str) -> str:
            cells = line.split(" | ")
            if len(cells) >= 2:
                cells[1] = canon(cells[1])
            return " | ".join(cells)
        copy_lines = {k: {sink_norm(ln) for ln in v} for k, v in copy_lines.items()}
        now_lines: dict[str, set] = {}
        for m in ledger:
            now_lines.setdefault(key_of(m.group(1), m.group(2)), set()).add(sink_norm(m.group(0)))
        # every surviving row of a carried key is a copy row unchanged — or, when the copy held range twins of the key,
        # the one row their merge left: its sha, last-verified and status cells those of one twin, its brief holding every
        # twin's brief (STEP X joins them with `; `)
        def row_altered(k):
            return row_changed(now_lines.get(k, set()), copy_lines.get(k, set()))

        def row_changed(now, was):
            if not now:
                return True
            # a merge (range twins) or a class correction (a copy row under a non-stem class) leaves one row: its sha,
            # last-verified and status cells one copy row's, its brief holding every copy row's brief — a twin dropped
            # with its brief is a loss, even when the surviving row is byte-identical to the copy
            corrected = any(w.split(" | ")[0].strip() not in stems for w in was) if stems else False
            if len(now) == 1 and (len(was) > 1 or corrected):
                row = next(iter(now)).split(" | ")
                olds = [w.split(" | ") for w in was]
                if len(row) < 6 or any(len(w) < 6 for w in olds):
                    return True
                return not (any(row[3:] == w[3:] for w in olds) and all(w[2].strip() in row[2] for w in olds))
            return not now <= was
        altered_keys = sorted(k for k in {corrected_key(c[3], c[2]) for c in carried_rows} if row_altered(k))
        # a key without source is not carried and stays as the pre-write copy holds it, `open`, its brief gaining only
        # `not re-found <date>`: one run re-statused such a row `superseded` and rewrote its brief, and nothing read it
        # a row merged from range twins, or one STEP X rekeyed to its stem, is read as a carried key's is (row_changed)
        # a mark in any form item (24) reads — after `; `, a dash, a colon or a space, in brackets, with a trailing period
        mark_rx = re.compile(r"[\s;,.:\u2014\u2013-]*[(\[]?\s*not re-found (\d{4}-\d{2}-\d{2})\s*[)\]]?\.?")
        edge_ = " ;,.:\u2014\u2013-"

        def unmarked(line_: str) -> tuple[str, set]:
            """The row with its brief's `not re-found <date>` marks taken out, the brief's edges trimmed, and the marks' dates."""
            cells_ = line_.split(" | ")
            if len(cells_) < 3:
                return line_, set()
            dates_ = set(mark_rx.findall(cells_[2]))
            b_ = mark_rx.sub(" ; ", cells_[2])
            b_ = re.sub(r"\s*;(\s*;)+", ";", " ".join(b_.split()))
            cells_[2] = b_.strip(edge_)
            return " | ".join(cells_), dates_

        def brief_parts(b_: str, trails=()) -> set:
            """A brief as the set of its `; `-joined parts, every ` was <class>` trail STEP X appends for a class it corrects
            taken out — never another ` was <word>`, which is the brief's own text."""
            for c_ in trails:
                b_ = re.sub(r"\s+was " + re.escape(c_) + r"\b", "", b_)
            return {x_.strip(edge_) for x_ in b_.split(";") if x_.strip(edge_)}

        def nosrc_changed(k_):
            now_, was_ = now_lines.get(k_, set()), copy_lines.get(k_, set())
            if not now_:
                return False  # a row gone is item (24)'s
            nu_ = [unmarked(x_) for x_ in now_]
            wu_ = [unmarked(x_) for x_ in was_]
            marks_now = set().union(*(d_ for _, d_ in nu_))
            marks_was = set().union(*(d_ for _, d_ in wu_))
            # every mark the copy held stays, and the only mark added is this run's
            if not (marks_was <= marks_now and marks_now <= marks_was | {run_date}):
                return True
            corrected_ = any(w_.split(" | ")[0].strip() not in stems for w_ in was_) if stems else False
            if len(nu_) == 1 and (len(wu_) > 1 or corrected_):
                # the one row a twin merge or a class correction left: `open`, the sha and last-verified of a copy row, and
                # a brief made of the copy rows' briefs and nothing else — stricter than a carried key's, which only
                # holds them
                row_ = nu_[0][0].split(" | ")
                olds_ = [w_.split(" | ") for w_, _ in wu_]
                if len(row_) < 6 or any(len(w_) < 6 for w_ in olds_):
                    return True
                trails_ = sorted({w_[0].strip() for w_ in olds_ if stems and w_[0].strip() not in stems})
                return not (row_[5].strip() == "open" and any(row_[3:5] == w_[3:5] for w_ in olds_)
                            and brief_parts(row_[2], trails_) == set().union(*(brief_parts(w_[2], trails_) for w_ in olds_)))
            return not {x_ for x_, _ in nu_} <= {x_ for x_, _ in wu_}
        nosrc_alt = sorted(k_ for k_ in unjudged if not cand[k_][1] and nosrc_changed(k_))
        altered = len(altered_keys)
        mat_carried = ints(r"^maturity: .*\| carried (\d+) \|", appendix)
        mat_carried = mat_carried[0] if mat_carried else 0
        ok26 = (len(carried_rows) == expected and len(carried_blocks) == len(carried_rows) and verified == len(carried_blocks)
                and verbatim == len(carried_blocks) and altered == 0 and not nosrc_alt and mat_carried == len(carried_rows) and without_src == computed_without)
        ws = f"{without_src}" if without_src == computed_without else f"{without_src} (computed {computed_without})"
        # the fix, key by key: what each source report holds against what is carried, then each block that does not check
        per_key = Counter(corrected_key(c[3], c[2]) for c in carried_rows)
        short26, extra26 = [], []
        for k_ in unjudged:
            src_, cs_ = cand[k_]
            if cs_ and per_key.get(k_, 0) != max(0, len(cs_) - ref26.get(k_, 0)):
                short26.append(f"`{k_}`: {src_} holds {len(cs_)} source block(s) at that sink and class — one per entry point — and {per_key.get(k_, 0)} carried"
                               + (f", {ref26[k_]} withdrawn as `refuted` rows" if ref26.get(k_) else ""))
        for k_ in sorted(set(per_key) - set(unjudged)):
            if k_ in covered26:
                extra26.append(f"`{k_}` is carried as a block of its own though it goes with `{covered26[k_]}`'s carried block, whose `Also at:` line names it")
                continue
            extra26.append(f"`{k_}` is carried though " + ("Step 6 withdrew it on a worker's `ledger refuted:` line — its `refuted` rows are its disposition" if any(corrected_key(c[3], c[2]) == k_ for c in refuted_rows) else "a worker's record reached it this run — its row is that record's disposition" if k_ in judged_keys else "no open row of the pre-write copy holds it"))
        nosrc26 = [k_ for k_ in unjudged if not cand[k_][1]]
        cb_ids26 = {RECORD_RX.match(b).group(2).upper() for b in carried_blocks}
        all_ids26 = {RECORD_RX.match(b).group(2).upper() for b in blocks}
        alt26 = [k_ for k_ in altered_keys if k_ in cand]  # a key no open copy row holds is told to go (above), not to stand
        norow26 = []
        for c in carried_rows:
            if c[6].upper() in cb_ids26:
                continue
            k_ = corrected_key(c[3], c[2])
            if not (cand[k_] if k_ in cand else key_candidates(k_))[0]:  # no source: the row goes, it gains no block
                nosrc26_rows.append(f"`{c[6]}` at `{k_}`" + (" — its row counts in `carried without source`" if k_ in cand else "") + other_note(k_))
            else:
                norow26.append(f"`{c[6]}` " + ("has a block without the `Carried:` label" if c[6].upper() in all_ids26 else "has no block"))
        fix26 = [x_ for x_ in (
            ("every source block of an open key no worker re-confirmed — the blocks at its sink and class of the newest listed report holding one that is a source — is carried, each its own row and block: " + "; ".join(short26[:4]) + (" …" if len(short26) > 4 else "")) if short26 else "",
            "; ".join(extra26[:3]) + (" …" if len(extra26) > 3 else "") if extra26 else "",
            (f"`carried without source: {computed_without}` — the open keys no worker re-confirmed and no listed report holds a block that is a source for" + (f": {', '.join('`' + k_ + '`' + other_note(k_) for k_ in nosrc26[:4])}" if nosrc26 else "") + f" (it reads {without_src})") if without_src != computed_without else "",
            (f"each carried row renders one block, labelled `Carried: confirmed …`: {len(carried_rows)} rows, {len(carried_blocks)} blocks" + (f" — {', '.join(norow26[:4])}{' …' if len(norow26) > 4 else ''}" if norow26 else "")) if norow26 or (len(carried_blocks) != len(carried_rows) and not nosrc26_rows) else "",
            ("a row whose key no listed report holds a block that is a source for cannot be carried: " + "; ".join(nosrc26_rows[:4]) + (" …" if len(nosrc26_rows) > 4 else "")) if nosrc26_rows else "",
            (f"a block citing a line past the end of its file is no source: it is not carried, and not re-cited or re-keyed — its row and block go, and a key left with no source counts in `carried without source`, its ledger row `open` as the pre-write copy holds it with `not re-found {run_date}` added: " + "; ".join(pe26[:4]) + (" …" if len(pe26) > 4 else "")) if pe26 else "",
            ("each carried block's label names the copy row's `last-verified`, this run's base-sha and its source: " + "; ".join(unver26[:3]) + (" …" if len(unver26) > 3 else "")) if unver26 else "",
            ("each carried block is its source block word for word — its heading id, `Worker record:` and `Carried:` lines aside: " + "; ".join(unverb26[:3]) + (" …" if len(unverb26) > 3 else "")) if unverb26 else "",
            f"a carried key's ledger row stands as the pre-write copy holds it, its status `open` and its cells unchanged: {', '.join('`' + k_ + '`' for k_ in alt26[:4])}{' …' if len(alt26) > 4 else ''}" if alt26 else "",
            f"a key without source keeps its ledger row as the pre-write copy holds it — or the one row a range-twin merge or STEP X's class correction left — `open`, every mark it held kept and its brief gaining only `not re-found {run_date}`, never re-statused or rewritten: {', '.join('`' + k_ + '`' for k_ in nosrc_alt[:4])}{' …' if len(nosrc_alt) > 4 else ''}" if nosrc_alt else "",
            f"the maturity line's `carried` reads {mat_carried} and the close-out's {co_carried}, the carried rows {len(carried_rows)}" if (mat_carried != len(carried_rows) or co_carried != len(carried_rows)) else "") if x_]
        ok26_all = ok26 and co_carried == len(carried_rows)
        emit("carried", f"{len(carried_rows)} rows | blocks {len(carried_blocks)} | sources verified {verified}/{len(carried_blocks)} | verbatim {verbatim}/{len(carried_blocks)} | without source {ws} | sources citing past the end {past_end26} | expected {expected} | ledger rows altered {altered} | rows without source altered {len(nosrc_alt)}{sha_note}", f"{co_carried} (close-out) / {mat_carried} (maturity line)", ok26_all,
             None if ok26_all or not fix26 else "; ".join(fix26))
    else:
        why26 = ("base-sha unknown: no commit to compare" if (base_sha or "").lower() == "unknown"
                 else f"base-sha {base_sha} differs from the copy's commit {last_sha}" if sha_how == "run line"
                 else f"base-sha {base_sha}; the copy names no commit" if sha_how == "unreadable"
                 else f"base-sha {base_sha} differs from the copy's last-scanned-sha {last_sha}")
        emit("carried", f"not applicable ({why26}) | carried rows {len(carried_rows)}{sha_note}", None, len(carried_rows) == 0,
             None if not carried_rows else f"nothing is carried here ({why26}): the Same-commit carry holds only at an unchanged commit, so the {len(carried_rows)} carried row(s) and their blocks go, and every count that read them is taken again")

    # 47. refutations — at an unchanged commit a worker's `ledger refuted:` line at an open key no row of another
    # disposition holds is a claim STEP 3 tests with Step 6, block by block, before the key is carried: a withdrawn block
    # is a `refuted` row instead of a carried one; every block withdrawn, the key's ledger row is archived `superseded`
    # and a false-positive pattern holds it; none withdrawn, it is carried as (26) reads it; without a source block it
    # stays a row without source. One outcome per key, one appendix line naming it.
    refute47, unparsed47 = [], []  # (pair, class, sink, guard); lines that do not parse
    for pth_, txt_ in worker_text.items():
        m_f = re.match(r"^deep-(.+)-(p\d+)-results\.md$", Path(pth_).name)
        if not m_f:
            continue
        ok_, bad_ = refute_lines(txt_)
        refute47 += [(f"{m_f.group(1)}/{m_f.group(2)}", c_, s_, g_) for c_, s_, g_ in ok_]
        unparsed47 += [f"{m_f.group(1)}/{m_f.group(2)}: `{l_}`" for l_ in bad_]
    stated47 = ints(r"^[-*\s]*\**refutations:\**\s*(\d+)", appendix)
    app47: dict = {}
    for l_ in appendix.splitlines():
        m_ = re.match(r"^[-*+\s]*\**refuted:\**\s*`?([a-z][a-z0-9_]*)`?\s*\|\s*`?([^|`\s]+?:\d+(?:-\d+)?)`?[,;.]?(?:\s*[\u2014\u2013]\s*|\s+-{1,2}\s+)(.+)$", l_.strip())
        if not m_:
            continue
        out_ = re.split(r"\s*[\u2014\u2013]\s*|\s-{1,2}\s", m_.group(3))[-1].strip(" `*")
        word_ = next((w_ for w_ in ("partly withdrawn", "withdrawn", "stands", "no source") if out_.startswith(w_)), out_[:30])
        app47.setdefault(corrected_key(m_.group(1), m_.group(2)), []).append((word_, out_))
    if unchanged:
        record_keys = {key_of(c[3], c[2]) for c in table_rows if c[4].lower() not in ("carried", "refuted")}
        record_keys |= also_rows(tuple({c[4].lower() for c in table_rows} - {"refuted"}))  # and its `Also at:` lines, a carried block's too
        copy_keys47 = {corrected_key(m.group(1), m.group(2)) for m in copy_rows}
        car_ids: dict = {}
        for c in carried_rows:
            car_ids.setdefault(corrected_key(c[3], c[2]), set()).add(re.sub(r"[`*]", "", c[6]).strip().upper())
        live47: dict = {}
        off47 = []  # a parsed line naming no open key of the copy: the worker's error
        for pair_, cls_, sink_, guard_ in refute47:
            k_ = corrected_key(cls_, sink_)
            if k_ in open_copy and k_ not in record_keys:
                live47.setdefault(k_, []).append((pair_, guard_))
            elif k_ not in copy_keys47:
                off47.append(f"{pair_}: `{cls_} | {sink_}`")
        ref_at = Counter(corrected_key(c[3], c[2]) for c in refuted_rows)
        car_at = Counter(corrected_key(c[3], c[2]) for c in carried_rows)
        arch_status: dict = {}
        for m_a in arch_rows:
            arch_status.setdefault(corrected_key(m_a.group(1), m_a.group(2)), set()).add(m_a.group(3).split(" | ")[-1].strip(" |"))
        fp_sec = memory.split("## Confirmed false-positive patterns", 1)[1].split("\n## ", 1)[0] if "## Confirmed false-positive patterns" in memory else ""
        fp_keys = set()
        for l in fp_sec.splitlines():
            m_p = re.match(r"^\s*(?:[-*]\s+)?`?([a-z][a-z0-9_]*)`? \| `?([^|`]+?:\d+(?:-\d+)?)`?\s*\|", l)
            if m_p:
                fp_keys.add(corrected_key(m_p.group(1), m_p.group(2)))
        outcome, bad47 = {}, []
        for k_ in sorted(live47):
            # the key's source blocks as item (26) reads them: a key the newest report holding it names only on another
            # block's `Also at:` line has none of its own, so no older per-line block is counted for it
            n_src = 0 if k_ in cover26 else len(key_candidates(k_)[1])
            r_, c_ = ref_at.get(k_, 0), car_at.get(k_, 0)
            if not n_src:
                outcome[k_] = "no source" if not (r_ or c_) else None
                if r_ or c_:
                    bad47.append(f"`{k_}` has no source block, so nothing of it is carried or withdrawn — it stays a row without source")
            elif r_ == n_src and not c_:
                outcome[k_] = "withdrawn"
                miss_ = (["its ledger row still in the ledger"] if k_ in ledger_keys else []) \
                    + (["no archive row with status `superseded`"] if "superseded" not in arch_status.get(k_, set()) else []) \
                    + (["no false-positive pattern row at its class and sink"] if k_ not in fp_keys else [])
                if miss_:
                    bad47.append(f"`{k_}` withdrawn in every block: " + ", ".join(miss_))
            elif not r_ and c_:
                outcome[k_] = "stands"
            elif 0 < r_ < n_src and r_ + c_ == n_src:
                outcome[k_] = "partly withdrawn"
                if k_ not in ledger_keys:
                    bad47.append(f"`{k_}` is withdrawn in {r_} of its {n_src} source blocks: the rest are carried, so its ledger row stays in the ledger as the copy holds it")
            else:
                outcome[k_] = None
                bad47.append(f"`{k_}` has {r_} `refuted` and {c_} carried row(s) for {n_src} source block(s) — each block is one or the other: Step 6's withdrawn blocks are `refuted` rows, the rest carried")
            got_ = [w_ for w_, _ in app47.get(k_, [])]
            if outcome[k_] and got_ == [outcome[k_]]:
                txt_ = app47[k_][0][1]
                ids_ = {x_.upper() for x_ in re.findall(r"(?i)" + VULN_ID, txt_)}
                want_ids = car_ids.get(k_, set())
                nm_ = re.match(r"partly withdrawn:\s*(\d+)\s+of\s+(\d+)", txt_)
                if outcome[k_] == "partly withdrawn" and not (nm_ and int(nm_.group(1)) == r_ and int(nm_.group(2)) == n_src):
                    bad47.append(f"`{k_}`'s appendix line reads `{txt_[:60]}` where it reads `partly withdrawn: {r_} of {n_src} blocks, …`")
                if outcome[k_] in ("stands", "partly withdrawn") and ids_ != want_ids:
                    bad47.append(f"`{k_}`'s appendix line names {', '.join(sorted(ids_)) or 'no VULN id'} where the key's carried blocks are {', '.join(sorted(want_ids))}")
            if outcome[k_] and got_ != [outcome[k_]]:
                tail_ = {"stands": ", carried as <VULN ids>", "partly withdrawn": ": <n> of <m> blocks, carried as <VULN ids>", "no source": ", not tested"}.get(outcome[k_], "")
                bad47.append(f"`{k_}`'s appendix line " + (f"reads {', '.join('`' + g_ + '`' for g_ in got_)}" if got_ else "is absent") + f" where it names `{outcome[k_]}` — one line for the key, `refuted: <class> | <sink> — <lens>/p<n>[, …]: <the guards, joined with `; `> — {outcome[k_]}{tail_}`")
        stray_rows = sorted(k_ for k_ in ref_at if k_ not in live47)
        stray_lines = sorted(k_ for k_ in app47 if k_ not in live47)
        if stray_rows:
            bad47.append(f"`refuted` rows at {', '.join('`' + k_ + '`' for k_ in stray_rows[:4])} — no worker's `ledger refuted:` line names that open key, or a row of another disposition holds it this run: the row goes, and the key reads as it would without it")
        if stray_lines:
            bad47.append(f"`refuted:` lines at {', '.join('`' + k_ + '`' for k_ in stray_lines[:4])} — a line is written only for an open key a worker's `ledger refuted:` line names and no row of another disposition holds")
        if not ((stated47[0] == len(live47)) if stated47 else not live47):
            bad47.append(f"the appendix line reads `refutations: {len(live47)}`, the open keys a worker's `ledger refuted:` line names that no row of another disposition holds")
        # a worker's line the checker cannot read, or one naming no row of the copy, is shown, never a mismatch: its key is
        # carried as a key no line names, as before refutations were read
        worker47 = bool(unparsed47 or off47)
        unacc47 = sum(1 for k_ in live47 if outcome.get(k_) is None)
        counts47 = Counter(v_ for v_ in outcome.values() if v_)
        emit("refutations", f"{len(live47)} | withdrawn {counts47['withdrawn']} | partly withdrawn {counts47['partly withdrawn']} | stands {counts47['stands']} | no source {counts47['no source']} | refuted rows {len(refuted_rows)} | unaccounted {unacc47}"
             + (f" | worker lines unread {len(unparsed47)} | naming no ledger row {len(off47)} ({'; '.join((unparsed47 + off47)[:2])})" if worker47 else ""),
             str(stated47[0]) if stated47 else "absent", not bad47,
             "; ".join(bad47[:6]) + (" …" if len(bad47) > 6 else "") if bad47 else None)
    else:
        emit("refutations", f"not applicable (a refutation is tested only at an unchanged commit) | refuted rows {len(refuted_rows)} | lines {len(refute47)}", None, not refuted_rows,
             None if not refuted_rows else f"nothing is carried here, so nothing is refuted: the {len(refuted_rows)} `refuted` row(s) go and each key reads as it would without them")

    # 36. memory header — the written memory keeps the base skill's header above its ledger: `scanner-version`,
    # `last-scanned-sha` the plan's base-sha (what the next run's same-commit test reads), `last-updated` a date of this
    # run, and the hints notice. A write that dropped it once made the next run read an unchanged commit as changed.
    head_m = memory.split("## Confirmed findings ledger", 1)[0] if "## Confirmed findings ledger" in memory else memory
    h_sha = (re.search(r"^[ \t]*last-scanned-sha:[ \t]*(\S+)", head_m, re.M) or [None, None])[1]  # read as the next run's copy reads it
    h_upd = (re.search(r"^[ \t]*last-updated:[ \t]*(\d{4}-\d{2}-\d{2})", head_m, re.M) or [None, None])[1]
    h_ver = bool(re.search(r"^[ \t]*scanner-version:[ \t]*\S", head_m, re.M))
    h_hint = "Hints, never authority" in head_m
    # the run's dates: its `started` to the memory's own write (a writer that crosses midnight, or a later repair, writes
    # a later date), the report's name between them
    mem_path = cache / "project-memory.md"
    d_lo = (started or "")[:10] if re.match(r"\d{4}-\d{2}-\d{2}", started or "") else ""
    d_hi = max([d_ for d_ in (d_lo, name_ts.group(0)[:10] if name_ts else "", time.strftime("%Y-%m-%d", time.localtime(mem_path.stat().st_mtime)) if mem_path.exists() else "") if d_], default="")
    sha_ok36 = bool(h_sha) and (h_sha == base_sha if base_sha else True)
    upd_ok36 = bool(h_upd) and (not d_lo or d_lo <= h_upd <= d_hi)  # without a `started` row the date is not placed
    miss36 = [n_ for n_, ok_ in (("scanner-version", h_ver), ("last-scanned-sha", sha_ok36), ("last-updated", upd_ok36), ("hints notice", h_hint)) if not ok_]
    d_rng = (d_lo + (".." + d_hi if d_hi != d_lo else "")) if d_lo else "not placed"
    upd_want = d_rng if d_lo else "the write's date"
    emit("memory header", f"last-scanned-sha {h_sha or 'absent'} (base-sha {base_sha}) | last-updated {h_upd or 'absent'} (run {d_rng}) | scanner-version {'present' if h_ver else 'absent'} | hints notice {'present' if h_hint else 'absent'}",
         None, not miss36,
         None if not miss36 else f"the memory keeps the base skill's header above `## Confirmed findings ledger` — `scanner-version: <version>`, `last-scanned-sha: {base_sha or '<git rev-parse HEAD>'}`, `last-updated: <YYYY-MM-DD, {upd_want}>` and the `> Hints, never authority.` notice — as the base skill's template writes it ({', '.join(miss36)} wrong or absent); the next run reads `last-scanned-sha` to tell an unchanged commit")

    # 38. verdict scope — a body row's verdict follows its worker record's severity, the severity Step 6 saw: a Step 6
    # verdict when it is in `adv=`, `not run` outside it; a block rendered below its record's severity carries the
    # DOWNGRADED or DISPUTED verdict that lowered it; merged, withdrawn and unverifiable rows read `n/a`. One writer tabled
    # Low records STANDING or DISPUTED, and its repair, reading the block's severity, set `not run` on the
    # Medium records Step 6 had disputed down to Low — erasing the verdicts that made them Low.
    SEV_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}
    sev_key = lambda s_: "INFO" if (s_ or "").upper().startswith("INFO") else (s_ or "").upper()
    adv_inv = re.search(r"\badv=([A-Za-z,]+)", row(plan, "invocation:") or "")
    adv_txt = re.sub(r"[`*]", "", row(plan, "adv:") or "").strip() or (adv_inv.group(1) if adv_inv else "critical,high,medium")
    adv_words = re.findall(r"\b(critical|high|medium|low|info\w*)\b", adv_txt, re.I)  # `critical, high`, `default (critical,high,medium)`
    adv_set = set() if (re.match(r"^(none|off|skipped?)\b", adv_txt, re.I) or not adv_words) else {sev_key(a_) for a_ in adv_words}
    rec_sev_by: dict[str, list] = {}  # `<lens>/p<n>/<VULN id>` -> [(severity, first File: sink)] of its records
    rec_judge38: dict[str, str] = {}  # `<lens>/p<n>/<VULN id>` -> its first record's `Judge:` line (item 38's DISPUTED reading)
    for p_, t_ in worker_text.items():
        m_f = re.match(r"deep-([a-z][a-z-]*)-(p\d+)-results\.md$", Path(p_).name)
        for b_ in (re.split(r"\n(?=(?:#+ )?\[(?i:CRITICAL|HIGH|MEDIUM|LOW|INFO[A-Z]*|CONFIRMED|LIKELY)\] VULN-)", t_) if m_f else []):
            h_ = RECORD_RX.match(b_)
            if h_:
                rec_sev_by.setdefault(f"{m_f.group(1)}/{m_f.group(2)}/{h_.group(2)}".upper(), []).append((sev_key(h_.group(1)), rc_read(b_)[0]))
                jr_ = re.search(r"^\**Judge:\**\s*(.*)$", b_, re.M)
                rec_judge38.setdefault(f"{m_f.group(1)}/{m_f.group(2)}/{h_.group(2)}".upper(), re.sub(r"[`*]", "", jr_.group(1)) if jr_ else "")
    def row_sev(c_):
        """The severity of the record a row stands for — under a repeated id, the record at the row's own sink."""
        recs_ = rec_sev_by.get(cell_id(c_).upper()) or []
        if len(recs_) > 1:
            m_c = re.search(r"([^\s|:,;()]+):(\d+)", re.sub(r"[`*]", "", c_[2]))
            at_ = [r_ for r_ in recs_ if m_c and r_[1] and rc_same(rc_path(m_c.group(1)), r_[1][0]) and int(m_c.group(2)) == r_[1][1]]
            recs_ = at_ or recs_
        return recs_[0][0] if recs_ else None
    join_ids = {x_.upper() for x_ in listed}  # item (22)'s join line: a verdict it carries applies whatever adv= covers
    vs_in, vs_out, vs_low, vs_na, vs_n = [], [], [], [], 0
    wv_lv = wrapper_version(plan)
    level_on = bool(wv_lv) and wv_lv >= LEVEL_FROM
    lv_under, lv_over, lv_floor = [], [], []
    disp_on = bool(wv_lv) and wv_lv >= DISPUTED_FROM
    dp_under, dp_over = [], []
    void38 = bool(wv_lv) and wv_lv >= REVIEW21_FROM
    lv_void, lv_void_over = [], []
    for c in table_rows:
        d_ = c[4].lower()
        cell_ = " ".join(re.sub(r"[`*]", "", c[5]).split())
        if d_ in ("merged", "withdrawn", "unverifiable"):
            if cell_.lower() not in ("n/a", "na"):
                vs_na.append(f"`{cell_id(c)}` ({d_}) reads `{cell_[:40]}`")
            continue
        rs_ = row_sev(c) if d_ == "body" else None
        if rs_:
            for m_ in merged_rows:
                ms_ = sev_key(record_sev(m_[0])) if m_[6].upper() == c[6].upper() and group_merge(m_, c) else None
                if ms_ and SEV_RANK.get(ms_, 0) > SEV_RANK.get(rs_, 0):
                    rs_ = ms_
        if not rs_:
            continue  # a promoted row has no record of its own, a carried row's verdict is copied, an unknown id is item (31)'s
        vs_n += 1
        # a Step 6 verdict in one of its four forms: `STANDING`, `STANDING — downgrade voided: …`, `DOWNGRADED — <one of the
        # three triggers>: …`, `DISPUTED — …`; a `STANDING — <prose>` cell is none of them
        is_v = re.match(r"^STANDING(?:\s*—\s*downgrade voided:\s*\S.*)?$|^DOWNGRADED\s*—\s*(?:privileged position|non-default configuration|chained prerequisite)\s*:\s*\S|^DISPUTED\s*—\s*\S", cell_, re.I) is not None
        if review_on and cell_.lower() == "not reviewed":
            is_v = True  # the Review fan-out's own cell for a row whose review did not complete: item (55) says when
        if c[6].upper() not in join_ids:
            if rs_ in adv_set and not is_v:
                vs_in.append(f"`{cell_id(c)}` (record {rs_}) reads `{cell_[:40]}`")
            elif rs_ not in adv_set and not cell_.lower().startswith("not run"):
                vs_out.append(f"`{cell_id(c)}` (record {rs_}) reads `{cell_[:40]}`")
        b_ = block_id.get(c[6].upper())
        bt_ = sev_key(RECORD_RX.match(b_).group(1)) if b_ else None
        if bt_ and SEV_RANK.get(bt_, 0) < SEV_RANK.get(rs_, 0) and not re.match(r"^(DOWNGRADED|DISPUTED)\b", cell_):
            vs_low.append(f"`{c[6]}` is [{bt_}] from a [{rs_}] record under `{cell_[:30]}`")
        # from LEVEL_FROM: a `DOWNGRADED — <trigger>: …` cell lowers its block one level per trigger it names that the record's
        # `Judge:` line does not name as `<trigger>: …` (a prose mention names none — base skill), never by more, the
        # non-default configuration counted last and never below `Low` (Severity Downgrade Rule). Read only where nothing else
        # sets the level: no carried verdict, no merge raising the record, no void, no `reference:` rating or `UNCERTAIN cap:`
        # on its `Judge:` line or `reference:` on its `Adversarial:` line, no class reference's floor
        if void38 and bt_ and c[6].upper() not in join_ids and rs_ == row_sev(c) and re.match(r"^STANDING\s*—\s*downgrade voided:", cell_, re.I):
            # from REVIEW21_FROM: a Step 6 void of a downgrade the record's `Judge:` line names rates the record as if it were
            # absent — its block above the record's severity, at most one level per trigger that line names
            rf3_ = re.search(r"^\**References?:\**\s*(.*)$", b_, re.M)
            rf3_ = Path(re.sub(r"[`*]", "", rf3_.group(1)).split()[0]).name if rf3_ and rf3_.group(1).strip() else ""
            jt3_ = review_judge_lowers(b_, rs_) if rs_ != "CRITICAL" and rf3_ not in LEVEL_FLOOR_REFS else []
            if jt3_ and SEV_RANK.get(bt_, 0) <= SEV_RANK.get(rs_, 0):
                lv_void.append(f"`{c[6]}` [{bt_}] from a [{rs_}] record its `Judge:` line lowered for `{jt3_[0]}` under `{cell_[:40]}`")
            elif jt3_ and SEV_RANK.get(bt_, 0) > SEV_RANK.get(rs_, 0) + len(jt3_):
                lv_void_over.append(f"`{c[6]}` [{bt_}] from a [{rs_}] record whose `Judge:` line names {len(jt3_)} trigger{'' if len(jt3_) == 1 else 's'}")
        if level_on and bt_ and c[6].upper() not in join_ids and rs_ == row_sev(c) and re.match(r"^DOWNGRADED\s*—\s*" + LEVEL_TRIG + r"\s*:", cell_, re.I):
            at_ = {t_.lower() for t_ in re.findall(LEVEL_TRIG + r"\s*:", cell_, re.I)}
            jl_ = re.search(r"^\**Judge:\**\s*(.*)$", b_, re.M)
            jl_ = re.sub(r"[`*]", "", jl_.group(1)) if jl_ else ""
            al_ = re.sub(r"[`*]", "", adversarial(b_) or "")
            rf_ = re.search(r"^\**References?:\**\s*(.*)$", b_, re.M)
            rf_ = Path(re.sub(r"[`*]", "", rf_.group(1)).split()[0]).name if rf_ and rf_.group(1).strip() else ""
            jt_ = {t_.lower() for t_ in re.findall(LEVEL_TRIG + r"\s*:", jl_, re.I)}
            r0_, r1_ = SEV_RANK.get(rs_, 0), SEV_RANK.get(bt_, 0)
            new_ = at_ - jt_
            want_ = r0_
            for t_ in sorted(new_ - {"non-default configuration"}):
                want_ = max(0, want_ - 1)
            if "non-default configuration" in new_ and want_ >= 2:
                want_ -= 1
            void_ = re.search(r"voided", cell_ + " " + al_, re.I) is not None  # a void raises the record: its level is the void's
            if "non-default configuration" in at_ and bt_ == "INFO" and r0_ - len(new_ - {"non-default configuration"}) >= 1 and not void_:
                lv_floor.append(f"`{c[6]}` [{rs_}] → [INFO] under `non-default configuration`")
            elif r1_ < (r0_ - len(at_) if void_ else want_):
                lv_over.append(f"`{c[6]}` [{rs_}] → [{bt_}] under {len(new_)} trigger{'' if len(new_) == 1 else 's'} its `Judge:` line does not name")
            elif (r1_ > want_ and rf_ not in LEVEL_FLOOR_REFS and not void_
                  and not re.search(r"\breference:|UNCERTAIN cap:", jl_, re.I) and not re.search(r"\breference:", al_, re.I)):
                lv_under.append(f"`{c[6]}` [{bt_}] from a [{rs_}] record under `{cell_[:40]}`")
        # from DISPUTED_FROM: a `DISPUTED — …` cell lowers its block one level from its record's severity — `Low` to
        # `Informational`, `Informational` staying — never more, and none where the record's `UNCERTAIN cap:` already
        # reflects the doubt (base skill's Step 6 table). Read only where nothing else sets the level: no carried verdict, no
        # merge raising the record, no void its `Adversarial:` line states (a void raises the record — item (38)'s void
        # reading), no `reference:` rating or `UNCERTAIN cap:` on its `Judge:` line or `reference:` on its
        # `Adversarial:` line — nor on the record's own `Judge:` line, the line the base skill names, which a writer may
        # have re-worded in the block — no class reference's floor
        if disp_on and bt_ and c[6].upper() not in join_ids and rs_ == row_sev(c) and re.match(r"^DISPUTED\s*—", cell_, re.I):
            jd_ = re.search(r"^\**Judge:\**\s*(.*)$", b_, re.M)
            jd_ = (re.sub(r"[`*]", "", jd_.group(1)) if jd_ else "") + " " + rec_judge38.get(cell_id(c).upper(), "")
            ad_ = re.sub(r"[`*]", "", adversarial(b_) or "")
            rd_ = re.search(r"^\**References?:\**\s*(.*)$", b_, re.M)
            rd_ = Path(re.sub(r"[`*]", "", rd_.group(1)).split()[0]).name if rd_ and rd_.group(1).strip() else ""
            want_ = max(0, SEV_RANK.get(rs_, 0) - 1)
            if SEV_RANK.get(bt_, 0) < want_:
                dp_over.append(f"`{c[6]}` [{rs_}] → [{bt_}] under `{cell_[:30]}`")
            elif (SEV_RANK.get(bt_, 0) > want_ and rd_ not in LEVEL_FLOOR_REFS and not re.search(r"\bvoid(?:s|ed)?\b", ad_, re.I)
                  and not re.search(r"\breference:|UNCERTAIN cap:", jd_, re.I) and not re.search(r"\breference:", ad_, re.I)):
                dp_under.append(f"`{c[6]}` [{bt_}] from a [{rs_}] record under `{cell_[:40]}`")
    fix38 = []
    if vs_in or vs_out:
        fix38.append(f"a body row's verdict follows its worker record's severity — the severity Step 6 saw, not the block's: in `adv={adv_txt}` a Step 6 verdict in its form (`STANDING`, `STANDING — downgrade voided: <named thing> is hop <n> of the Flow` (or `… is never a trigger (<which>)`, `… does not hold (<file:line>)`), `DOWNGRADED — <privileged position | non-default configuration | chained prerequisite>: <named thing>`, `DISPUTED — <the concrete thing the doubt is about>: <the property in doubt>`; the rationale belongs to the block's line, not the cell), outside it `not run`, its block's line `Adversarial: not run (severity outside adv=)`; a record Step 6 disputed or downgraded below `adv=` keeps that verdict: {', '.join((vs_in + vs_out)[:4])}{' …' if len(vs_in) + len(vs_out) > 4 else ''}")
    if vs_low:
        fix38.append(f"a block below its record's severity carries the `DOWNGRADED` or `DISPUTED` verdict that lowered it, or is rendered at its record's severity: {', '.join(vs_low[:3])}{' …' if len(vs_low) > 3 else ''}")
    if vs_na:
        fix38.append(f"merged, withdrawn and unverifiable rows read `n/a` in the verdict cell: {', '.join(vs_na[:3])}{' …' if len(vs_na) > 3 else ''}")
    if lv_under:
        fix38.append(f"a `DOWNGRADED` verdict lowers its block one level for each trigger it names that the record's `Judge:` line does not — the block, its section and the histogram move with it; only the non-default configuration stops at `Low`, and a privileged position or chained prerequisite takes a `Low` record to `Informational`: {', '.join(lv_under[:3])}{' …' if len(lv_under) > 3 else ''}")
    if lv_over:
        fix38.append(f"a `DOWNGRADED` verdict lowers its block from its record's severity at most one level per trigger it names that the record's `Judge:` line does not name as `<trigger>: …` — a trigger the record's severity already counts lowers it no second time: {', '.join(lv_over[:3])}{' …' if len(lv_over) > 3 else ''}")
    if lv_void:
        fix38.append(f"a `downgrade voided:` cell on a record its `Judge:` line's trigger lowered rates it as if that downgrade were absent — its block stands above the record's severity, one level for each trigger voided, and its section and the histogram move with it: {', '.join(lv_void[:3])}{' …' if len(lv_void) > 3 else ''}")
    if lv_void_over:
        fix38.append(f"a void raises its block at most one level for each trigger the record's `Judge:` line names: {', '.join(lv_void_over[:3])}{' …' if len(lv_void_over) > 3 else ''}")
    if lv_floor:
        fix38.append(f"the non-default configuration never takes a record below `Low` — counted after the other triggers, it lowers only a record they leave above `Low`: {', '.join(lv_floor[:3])}{' …' if len(lv_floor) > 3 else ''}")
    if dp_under:
        fix38.append(f"a `DISPUTED` verdict lowers its block one level from its record's severity — `Low` to `Informational`, `Informational` staying — unless the record's `UNCERTAIN cap:` already reflects the doubt; the block, its section and the histogram move with it: {', '.join(dp_under[:3])}{' …' if len(dp_under) > 3 else ''}")
    if dp_over:
        fix38.append(f"a `DISPUTED` verdict lowers its block one level from its record's severity, never more: {', '.join(dp_over[:3])}{' …' if len(dp_over) > 3 else ''}")
    lv_txt = f" | downgrades not lowering their block a level per trigger {len(lv_under)} | lowered more {len(lv_over)} | non-default configuration below Low {len(lv_floor)}" if level_on else ""
    lv_txt += f" | voided downgrades not raising their block {len(lv_void)} | raised more {len(lv_void_over)}" if void38 else ""
    lv_txt += f" | disputes not lowering their block a level {len(dp_under)} | lowered more {len(dp_over)}" if disp_on else ""
    emit("verdict scope", f"adv={adv_txt} | {vs_n} body rows read against their record's severity | in adv= without a Step 6 verdict in its form {len(vs_in)} | outside adv= with one {len(vs_out)} | below their record's severity with no DOWNGRADED or DISPUTED verdict {len(vs_low)} | merged, withdrawn or unverifiable rows not n/a {len(vs_na)}" + lv_txt,
         None, not (vs_in or vs_out or vs_low or vs_na or lv_under or lv_over or lv_floor or lv_void or lv_void_over or dp_under or dp_over), "; ".join(fix38) or None)

    # 39. section placement — a record stands under the heading of its own severity tag, and no Finding Format record stands
    # outside the five severity sections and the Unverifiable section: one report held [MEDIUM] records under
    # `## Low Findings`, and every count, read by tag, agreed.
    SEC_SEV = {"critical findings": "CRITICAL", "high findings": "HIGH", "medium findings": "MEDIUM", "low findings": "LOW", "informational": "INFO", "informational findings": "INFO"}
    cur_sec, misplaced, outside = None, [], []
    for l_ in unfenced(body_text).splitlines():
        h_ = RECORD_RX.match(l_)  # read first: `## [MEDIUM] VULN-…` is a record, not a section
        m_s = None if h_ else re.match(r"^## (.+?)\s*$", l_)
        if m_s:
            cur_sec = re.sub(r"\s*\(\s*\d+\s*\)\s*$", "", m_s.group(1).strip())  # `## High Findings (5)` is the High section
            continue
        if not h_:
            continue
        want_ = SEC_SEV.get((cur_sec or "").lower())
        if want_ is None:
            if not (cur_sec or "").lower().startswith("unverifiable"):
                outside.append(f"`{h_.group(2)}` under `## {cur_sec}`")
        elif sev_key(h_.group(1)) != want_:
            misplaced.append(f"`{h_.group(2)}` [{h_.group(1).upper()}] under `## {cur_sec}`")
    emit("section placement", f"{len(blocks) - len(misplaced) - len(outside)} of {len(blocks)} records under their own severity heading | under another severity's {len(misplaced)} | outside the severity sections {len(outside)}",
         None, not misplaced and not outside,
         (f"a record stands under the heading of its own severity tag — `## <Severity> Findings`, `## Informational` for INFO — and nowhere else: {', '.join((misplaced + outside)[:4])}{' …' if len(misplaced) + len(outside) > 4 else ''} — move each block, then recount the sections, the Executive Summary table, the histogram and the Body/histogram reconciliation lines from where the records stand") if misplaced or outside else None)

    # 40. block layout — every body and promoted block reads STEP 3's one layout: the severity line, `Worker record:` its
    # row's id, `Entry point:` its row's entry point, then CWE, File, Description, Impact, Flow, Evidence as a fenced code
    # block, Judge, Adversarial, Remediation, Reference with no other line between them; its `Adversarial:` line opens with
    # the row's verdict cell followed by ` — ` and a rationale, `Adversarial: not run (severity outside adv=)` for a
    # `not run` row. Carried blocks are an earlier report's, copied, and item (26) reads them.
    LAYOUT = ["Worker record", "Entry point", "CWE", "File", "Description", "Impact", "Flow", "Evidence", "Judge", "Adversarial", "Remediation", "Reference"]
    lay_rows = {c[6].upper(): c for c in table_rows if c[4].lower() in ("body", "promoted")}
    lay_norm = lambda s_: " ".join(re.sub(r"[`*]", "", s_.replace("\\|", "|")).split())
    lay_o, lay_f, lay_w, lay_e, lay_a, lay_x, lay_n = [], [], [], [], [], [], 0
    lay_c = []  # from 2.30.11: a heading whose class words are not the row's class cell (a title or a display name)
    wv40 = re.search(r"llm-sast-scanner-full-scan-loop v(\d+)\.(\d+)\.(\d+)", row(plan, "wrapper:") or "")
    head40 = bool(wv40) and tuple(int(x_) for x_ in wv40.groups()) >= HEADCLASS_FROM
    # from 2.30.20: a body block's Description is its own record's. A writer once rendered blocks with another record's
    # Description, Impact, Flow and Evidence — a record of another file and class — and every item read the block as its
    # row's, since its id, entry point and File line stood. A block whose Description is not its record's but is word for
    # word another record's borrowed it, unless that record's row holds the same class and sink (the key of one defect,
    # its text written once) or is merged into the block (its partner, whose text the block may hold)
    wv40t = wrapper_version(plan)
    text40 = bool(wv40t) and wv40t >= TEXT_FROM
    lay_d = []
    # from 2.30.31: a body block's Description keeps a name its record's Description gives. A writer once rendered blocks
    # whose Descriptions named none of their records' functions, constants or settings — each record's finding retold in
    # general words — and no item read it, since the text was no other record's. A block whose record's Description gives
    # two names or more, none of them in the block's Description (backticks aside) nor in that of a record merged into the
    # block, describes no finding a reader can find
    names40 = bool(wv40t) and wv40t >= NAMES_FROM
    lay_m = []
    desc40 = lambda s_: re.sub(r"[\W_]+", " ", s_).strip().lower()
    # from 2.30.32: a body block's Evidence is its own record's. A writer once put a placeholder sentence, an empty fence or
    # a lone name in a fence where its record showed code, or swapped its record's lines for other lines of the file or
    # cut them to a declaration, and no item read the text, only the cited line numbers. Read only where the record holds
    # a fence (a writer cannot copy what its record lacks): a fence quoting no line of its record's fence, of a record
    # merged into the block or of a file the block cites (labels, elisions and line-number prefixes aside, a secret literal
    # masked in place still its line) is a placeholder — `lay_v`; one quoting lines of the files but none of those fences
    # and not the `File:` sink's line shows other code than its record — `lay_s`. A block is counted under one of the two
    evf40 = bool(wv40t) and wv40t >= EVFENCE_FROM
    evs40 = bool(wv40t) and wv40t >= EVSOFT_FROM
    evk40 = bool(wv40t) and wv40t >= EVMASK_FROM
    lay_v, lay_s, lay_k, ev40rec, src40 = [], [], [], {}, {}
    merged40 = {}
    if evf40 or evs40 or evk40:
        for m_r in table_rows:
            if m_r[4].lower() == "merged":
                merged40.setdefault(m_r[6].upper(), set()).add(lay_norm(m_r[0]).upper())

    def src_lines40(p_: str) -> tuple[list[str], set[str]] | None:
        """A file of the target as Evidence is read against it — its lines with whitespace collapsed, and their set;
        None for a path that names no readable file under the target (not judged)."""
        q_ = rel(p_)
        if q_ not in src40:
            v_ = None
            norm_ = os.path.normpath(q_) if q_ else ""
            if norm_ and not os.path.isabs(norm_) and norm_ != ".." and not norm_.startswith(".." + os.sep):
                try:
                    f_ = target / norm_
                    if f_.is_file():
                        ls_ = [" ".join(l_.split()) for l_ in f_.read_text(errors="replace").splitlines()]
                        v_ = (ls_, set(ls_))
                except OSError:
                    v_ = None
            src40[q_] = v_
        return src40[q_]

    def field40(text_: str, name_: str, raw_: bool = False) -> str:
        """A field's text — its label line, then the lines up to the next field label, heading or fence — outside fenced
        code, normalized to its words (as written with raw_)."""
        out_, on_, fence_ = [], False, False
        for l_ in text_.splitlines()[1:]:
            if l_.strip().startswith(("```", "~~~")):
                if on_:
                    break
                fence_ = not fence_
                continue
            if fence_:
                continue
            if re.match(r"^#{1,6} ", l_):
                if on_:
                    break
                continue
            m_ = re.match(r"^\s*(?:[-*+]\s+)?\**([A-Z][A-Za-z ]{0,30}?)\**\s*:\**\s*(.*)$", l_)
            if m_ and len(m_.group(1).split()) <= 3:
                if on_:
                    break
                if m_.group(1) == name_:
                    on_ = True
                    out_.append(m_.group(2))
                continue
            if on_:
                out_.append(l_)
        return " ".join(out_) if raw_ else desc40(" ".join(out_))

    sink40 = lambda text_: (lambda m_: canon(rel(m_.group(1))) if m_ else None)(
        re.search(r"^\s*(?:[-*+]\s+)?\**File:\**\s*`?([^`\s|]+:\d+(?:-\d+)?)", text_, re.M))
    rec40, by_desc40, key40, cov40 = {}, {}, {}, [0, 0]
    if text40:
        for r_ in table_rows:  # the keys a record's rows hold, class and sink as the table writes them
            key40.setdefault(lay_norm(r_[0]).upper(), set()).add((r_[3].strip().lower(), canon(rel(r_[2]))))
        for n_w, t_w in worker_by_name.items():
            m_w = re.match(r"^deep-([a-z][a-z-]*)-(p\d+)-results\.md$", n_w)
            if not m_w:
                continue
            ls_ = t_w.splitlines(keepends=True)
            hs_ = [i_ for i_, l_ in enumerate(ls_) if re.match(r"^(?:#+ )?\**\[(?:CRITICAL|HIGH|MEDIUM|LOW|INFO[A-Z]*)\]\**\s+\**[A-Za-z][\w-]*", l_, re.I)]
            for a_, b_ in zip(hs_, hs_[1:] + [len(ls_)]):
                r_txt = "".join(ls_[a_:b_])
                r_id = re.match(r"^(?:#+ )?\**\[(?:CRITICAL|HIGH|MEDIUM|LOW|INFO[A-Z]*)\]\**\s+\**([A-Za-z][\w-]*)", ls_[a_], re.I).group(1)
                k_ = f"{m_w.group(1)}/{m_w.group(2)}/{r_id}".upper()
                if k_ in rec40:
                    continue  # a record id written twice in one file: the first, as the other readers take it
                rec40[k_] = (f"{m_w.group(1)}/{m_w.group(2)}/{r_id}", field40(r_txt, "Description"), sink40(r_txt), field40(r_txt, "Description", True))
                if evf40 or evs40 or evk40:
                    ev_r = ev_lines(r_txt)
                    ev40rec[k_] = [y_ for y_ in (ev_r[1] if ev_r else []) if not ev_skip(y_)]
                if len(rec40[k_][1].split()) >= 5:
                    by_desc40.setdefault(rec40[k_][1], []).append(k_)
    for b in blocks:
        bid_ = RECORD_RX.match(b).group(2)
        c = lay_rows.get(bid_.upper())
        if not c:
            continue  # a carried row's block is an earlier report's, item (26)'s; a block no row holds is item (1)'s
        lay_n += 1
        labels, vals, fence_, in_ev, ev_fenced, stray, pend_ = [], {}, False, False, False, 0, 0  # a line counts once a field follows it
        for l_ in b.splitlines()[1:]:
            if not fence_ and re.match(r"^#{1,3} ", l_):
                break  # the block ends at the next heading — outside a fence: a `# comment` in Evidence is the snippet's
            if l_.strip().startswith(("```", "~~~")):
                fence_ = not fence_
                ev_fenced = ev_fenced or in_ev
                continue
            if fence_ or not l_.strip():
                continue
            m_l = re.match(r"^\**([A-Z][A-Za-z ]*?):\**\s*(.*)$", l_)
            if m_l and m_l.group(1) in LAYOUT:
                stray, pend_ = stray + (pend_ if labels else 0), 0
                labels.append(m_l.group(1))
                vals.setdefault(m_l.group(1), m_l.group(2).strip())
                in_ev = m_l.group(1) == "Evidence"
            else:
                pend_ += 1  # between two fields a stray line; after the last one a separator (`---`) or trailing text
                in_ev = False
        if labels != LAYOUT or stray:
            lay_o.append(f"`{bid_}` reads {' → '.join(labels[:14]) or 'no fields'}" + (f" with {stray} other line(s)" if stray else ""))
        if "Evidence" in labels and not ev_fenced:
            lay_f.append(f"`{bid_}`")
        if head40:
            hc_ = re.search(r"—\s*(.+?)\s*\[(?:CONFIRMED|LIKELY)\]\s*$", b.splitlines()[0])
            if hc_ and hc_.group(1).strip().strip("`*") != c[3]:
                lay_c.append(f"`{bid_}` heads `{hc_.group(1).strip()[:50]}` where its row's class is `{c[3]}`")
        if "Worker record" in vals and lay_norm(vals["Worker record"]) != lay_norm(c[0]):
            lay_w.append(f"`{bid_}` names `{vals['Worker record'][:50]}` where its row is `{c[0]}`")
        # a block whose `Worker record:` line is not its row's is another row's block under this id — the body blocks item
        # and `Worker record not the row's` name it, and its text is that record's: only a block its row's record heads is read
        own40 = rec40.get(lay_norm(c[0]).upper()) if text40 and c[4].lower() == "body" and lay_norm(vals.get("Worker record", "")) == lay_norm(c[0]) else None
        cov40[0] += 1 if c[4].lower() == "body" else 0
        if own40 and own40[1]:
            bd40 = field40(b, "Description")
            cov40[1] += 1 if bd40 else 0
            if bd40 and bd40 != own40[1]:
                part40 = {lay_norm(m_r[0]).upper() for m_r in table_rows if m_r[4].lower() == "merged" and m_r[6].upper() == bid_.upper()}
                from40 = [k_ for k_ in by_desc40.get(bd40, []) if k_ != lay_norm(c[0]).upper() and k_ not in part40]
                if from40 and not any(key40.get(lay_norm(c[0]).upper(), set()) & key40.get(k_, set()) for k_ in from40):
                    lay_d.append(f"`{bid_}` reads the Description of `{rec40[from40[0]][0]}` (`{rec40[from40[0]][2] or 'no File line'}`)"
                                 f" where its record is `{own40[0]}` (`{own40[2] or 'no File line'}`)")
                elif names40:
                    nm40 = names_of(own40[3])
                    if len(nm40) >= 2:
                        bt40 = field40(b, "Description", True).replace("`", "")
                        pn40 = set().union(*(names_of(rec40[k_][3]) for k_ in part40 if k_ in rec40)) if part40 else set()
                        if not any(n_ in bt40 for n_ in nm40 | pn40):
                            lay_m.append(f"`{bid_}`'s Description names none of " + ", ".join(f"`{n_}`" for n_ in sorted(nm40)[:4])
                                         + (" …" if len(nm40) > 4 else "") + f" that its record `{own40[0]}` names")
        ev40 = ev_lines(b) if own40 and (evf40 or evs40 or evk40) else None
        rfs40 = [y_ for k_ in [lay_norm(c[0]).upper()] + sorted(merged40.get(bid_.upper(), ())) for y_ in ev40rec.get(k_, [])] if ev40 is not None else []
        if rfs40:
            body40 = [x_ for x_ in ev40[0] if not ev_skip(x_)]
            pool40, sinkl40 = [], None
            for paths_, a_, _b, where_, _s in cited_locations(b):
                for p_ in paths_:
                    sl_ = src_lines40(p_)
                    if sl_ is not None:
                        pool40.append(sl_)
                        if where_ == "sink" and sinkl40 is None and 0 < a_ <= len(sl_[0]):
                            sinkl40 = sl_[0][a_ - 1]
                        break
            from_rec40 = lambda x_: any(ev_same(x_, y_) for y_ in rfs40)
            from_src40 = lambda x_: any(x_ in s_[1] for s_ in pool40) or any(ev_same(x_, y_, False) for s_ in pool40 for y_ in s_[0])
            ph40 = not any(from_rec40(x_) or from_src40(x_) for x_ in body40)
            other40 = (not any(from_rec40(x_) for x_ in body40)
                       and not (sinkl40 and len(sinkl40) > 3 and any(ev_same(x_, sinkl40, False) for x_ in ev40[0])))
            shown40 = ev40[0][0][:60].replace("`", "'") if ev40[0] else "an empty fence"
            if evf40 and ph40:
                lay_v.append(f"`{bid_}`'s Evidence reads `{shown40}` — no line of its record `{lay_norm(c[0])}`'s fence nor of a file it cites")
            elif evs40 and other40:
                lay_s.append(f"`{bid_}`'s Evidence reads `{shown40}` — none of its record `{lay_norm(c[0])}`'s fence lines nor its `File:` line")
            # judged on its own, before any acceptance: a written-out line is a line of the file, the sink's line most often
            mk40 = [y_ for y_ in rfs40 if EV_MASK_RX.search(y_)] if evk40 else []
            um40 = next((y_ for x_ in ev40[0] if x_ not in rfs40 for y_ in mk40 if ev_unmask(x_, y_)), None) if mk40 else None
            if um40:
                lay_k.append(f"`{bid_}`'s Evidence writes out what its record `{lay_norm(c[0])}`'s line `{um40[:60].replace('`', chr(39))}` masks")
        ep_form = lambda s_: re.sub(r"\s+[|/—–-]\s+", " ", lay_norm(s_))  # ` | `, ` / `, ` — ` between the site and its name are one form
        if "Entry point" in vals and ep_form(vals["Entry point"]) != ep_form(c[1]):
            lay_e.append(f"`{bid_}` reads `{vals['Entry point'][:50]}` where its row's cell is `{c[1][:50]}`")
        cell_ = lay_norm(c[5])
        av_ = lay_norm(vals.get("Adversarial", ""))
        if cell_.lower().startswith("not run"):
            adv_ok = re.match(r"^not run \(severity outside adv=[^)]*\)\.?$", av_) is not None
        else:
            # the cell, then its rationale — read by its words (three at least), not by the separator the writer chose;
            # the cell alone, or with a full stop after it, omits the rationale the rule never lets go
            adv_ok = bool(cell_) and av_.startswith(cell_) and len(av_[len(cell_):].strip(" .;:,—-").split()) >= 3
        if not adv_ok:
            lay_a.append(f"`{bid_}` reads `{av_[:60]}` for the cell `{cell_[:40]}`")
        # a body or promoted block keeps its record's `Also at:` line and the lines of each record of its class merged into
        # it, the same sinks — dropped, their keys would read as carried or missed by the next run — each a readable line
        if c[4].lower() in ("body", "promoted"):
            rec_al_ = set(record_also(c[0]))
            for m_r in table_rows:
                if m_r[4].lower() == "merged" and m_r[6].upper() == bid_.upper() and m_r[3] == c[3]:
                    rec_al_ |= set(record_also(m_r[0]))
            own_f_ = canon(rel(file_of(b) or ""))  # a merged record may name the kept block's own sink, which is its `File:`
            rec_al_ = sorted({canon(rel(s_)) for s_ in rec_al_} - {own_f_})
            blk_al_ = sorted({canon(rel(s_)) for s_ in block_also(b)} - {own_f_})
            bad_al_ = block_also_bad(b)
            # a record sink kept as written (a short name more than one manifest path ends with) is the block's sink at
            # that line whose path ends with it; every other difference is named, sink by sink
            same_ = lambda b_, r_: b_ == r_ or (target_lines(r_.rsplit(":", 1)[0]) is None and b_.endswith("/" + r_))
            lack_ = [r_ for r_ in rec_al_ if not any(same_(b_, r_) for b_ in blk_al_)]
            extra_ = [b_ for b_ in blk_al_ if not any(same_(b_, r_) for r_ in rec_al_)]
            if lack_ or extra_:
                few_ = lambda l_: ", ".join(f"`{s_}`" for s_ in l_[:3]) + (" …" if len(l_) > 3 else "")
                lay_x.append(f"`{bid_}`'s `Also at:` line " + " and ".join(x_ for x_ in (lack_ and "lacks " + few_(lack_), extra_ and "adds " + few_(extra_)) if x_)
                             + " against the sinks its record and the records of its class merged into it name")
            if bad_al_:
                lay_x.append(f"`{bid_}`: " + "; ".join(bad_al_[:2]))
    lay_bad = {x_ for lst_ in (lay_o, lay_f, lay_w, lay_e, lay_a, lay_x, lay_c, lay_d, lay_m, lay_v, lay_s, lay_k) for x_ in (s_.split("`")[1] for s_ in lst_)}
    # the one repair rewrites every block so read, so the fix text names them all (two shown in full), up to 40 ids
    lay_d_show = lay_d if len(lay_d) <= 3 else lay_d[:2] + [f"the {len(lay_d)} blocks so read: " + ", ".join(f"`{s_.split('`')[1]}`" for s_ in lay_d[:40]) + (" …" if len(lay_d) > 40 else "")]
    lay_m_show = lay_m if len(lay_m) <= 3 else lay_m[:2] + [f"the {len(lay_m)} blocks so read: " + ", ".join(f"`{s_.split('`')[1]}`" for s_ in lay_m[:40]) + (" …" if len(lay_m) > 40 else "")]
    lay_v_show = lay_v if len(lay_v) <= 3 else lay_v[:2] + [f"the {len(lay_v)} blocks so read: " + ", ".join(f"`{s_.split('`')[1]}`" for s_ in lay_v[:40]) + (" …" if len(lay_v) > 40 else "")]
    lay_s_show = lay_s if len(lay_s) <= 3 else lay_s[:2] + [f"the {len(lay_s)} blocks so read: " + ", ".join(f"`{s_.split('`')[1]}`" for s_ in lay_s[:40]) + (" …" if len(lay_s) > 40 else "")]
    fix40 = [f"{what_}: {', '.join(lst_[:3])}{' …' if len(lst_) > 3 else ''}" for what_, lst_ in (
        ("the fields in STEP 3's order — Worker record, Entry point, CWE, File, Description, Impact, Flow, Evidence, Judge, Adversarial, Remediation, Reference — with no other line between them", lay_o),
        ("Evidence as a fenced code block", lay_f), ("`Worker record:` the row's worker record id", lay_w), ("`Entry point:` the row's entry-point cell", lay_e),
        ("the heading's class the row's class cell — the class's reference stem, never a title or a display name", lay_c),
        ("each block's CWE, Description, Impact, Flow and Evidence its own worker record's — the record its `Worker record:` line names — never another record's: rewrite the block from its record", lay_d_show),
        ("each block's Description its record's, keeping the names the record's Description gives — functions, constants, settings, routes, `file:line`s — never the finding retold in general words: rewrite the Description from its record", lay_m_show),
        ("each block's Evidence the code its own record's Evidence fence shows, its lines as the record writes them — never a placeholder sentence, a summary, a lone name or an empty fence; a secret literal stays masked in place as the record masks it (`AKIA****WXYZ`), the code around it kept, never written out: copy the Evidence from its record", lay_v_show),
        ("each block's Evidence its own record's — lines of the record's Evidence fence, or the `File:` sink's line — never other lines of the file in their place, a line cut to a declaration, or another record's lines: copy the Evidence from its record, its masks kept", lay_s_show),
        ("each block's Evidence keeps every mask its record's Evidence holds — a literal the record writes as `[REDACTED]` or `****` stays so in the block, even where the block quotes the `File:` line, never written out from the source: copy the line from its record", lay_k),
        ("the `Adversarial:` line the row's verdict cell, then ` — ` and the one-sentence rationale, never omitted — `Adversarial: not run (severity outside adv=)` for a `not run` row", lay_a),
        ("the record's `Also at:` line after `Reference:`, its sinks as the record and the records of its class merged into it name them, one `<path>:<line>` each — no range, a file of the target, a sink the record writes short as the one file it names", lay_x)) if lst_]
    emit("block layout", f"{lay_n - len(lay_bad)} of {lay_n} body and promoted blocks in the one layout | fields out of order, missing or with a line between {len(lay_o)} | Evidence not fenced {len(lay_f)} | Worker record not the row's {len(lay_w)} | Entry point not the row's {len(lay_e)} | Adversarial not the cell and a rationale {len(lay_a)}" + (f" | Also at not the record's {len(lay_x)}" if lay_x else "") + (f" | heading class not the row's {len(lay_c)}" if lay_c else "") + (f" | Description another record's {len(lay_d)}" if lay_d else "") + (f" | Description naming none of its record's names {len(lay_m)}" if lay_m else "") + (f" | Evidence quoting no line of its record or source {len(lay_v)}" if lay_v else "") + (f" | Evidence holding none of its record's lines {len(lay_s)}" if lay_s else "") + (f" | Evidence writing out its record's masks {len(lay_k)}" if lay_k else ""),
         None, not lay_bad, ("every block is rendered from its row in the one layout — " + "; ".join(fix40)) if fix40 else None)

    # 41. appendix table — the appendix copies `disposition-table.md` in full, every row as the file holds it: three
    # reports put a sentence pointing at the file there, and nothing read the table the report says it holds
    def disp_rows(text_: str) -> list:
        out_ = []
        for l_ in text_.splitlines():
            s_ = l_.strip()
            if "|" in s_:  # as the table parser reads it: outer pipes and indentation aside
                cells_ = [" ".join(strip_cell(x_).split()) for x_ in table_cells(s_)]
                if len(cells_) == 7 and cells_[4].lower() in DISPOSITIONS:
                    out_.append(tuple(cells_))
        return out_
    at_file, at_app = Counter(disp_rows(read(cache / "disposition-table.md"))), Counter(disp_rows(appendix))
    at_missing, at_extra = sum((at_file - at_app).values()), sum((at_app - at_file).values())
    emit("appendix table", f"{sum(at_file.values()) - at_missing} of {sum(at_file.values())} rows of disposition-table.md copied | rows the file does not hold {at_extra}", None, at_missing == 0 and at_extra == 0,
         (f"the appendix's Worker record disposition copies `disposition-table.md` in full, every row as the file holds it — never a sentence pointing at the file: {at_missing} row(s) absent (first `{next(iter(at_file - at_app))[0]}`)" if at_missing else "the appendix copies `disposition-table.md` as it stands")
         + (f", {at_extra} row(s) the file does not hold (first `{next(iter(at_app - at_file))[0]}`)" if at_extra else "") if at_missing or at_extra else None)

    # 42. scope exclusions — the appendix reproduces `scope-excluded.txt`, every row, and `excluded: <p> paths / <l> lines`
    # with `p` its row count and `l` the lines of the regular files it names: one report wrote `excluded: 0 paths / 0 lines`
    # over a populated list. A listed file that grows during the run (the runtime's own log) reads by its size then, so `l`
    # lies between the lines of the files unchanged since `started` and all of them now.
    ex_rows = [l_.strip() for l_ in read(cache / "scope-excluded.txt").splitlines() if l_.strip() and not l_.strip().startswith("#")]
    ex_split = [re.split(r"\s+\|\s+|\t+|\s+[—–]\s+", r_, maxsplit=1) for r_ in ex_rows]  # `path | reason`, `path — reason`, a tab
    ex_paths = [x_[0].strip().strip("`") for x_ in ex_split]
    ex_reasons = [" ".join(x_[1].split()) if len(x_) > 1 else "" for x_ in ex_split]
    ex_sec_m = re.search(r"^###\s+Scope exclusions?\b.*$", appendix, re.M | re.I)
    ex_sec = appendix[ex_sec_m.end():].split("\n### ", 1)[0] if ex_sec_m else ""
    ex_st = re.search(r"^[-*]?\s*`?excluded:\s*(\d+)(?:\s*paths?)?(?:\s*/\s*(\d+)\s*lines?)?", appendix, re.M)
    def ex_given(p_: str, r_: str) -> bool:
        """The row stands in the section with a reason: a line naming the path and two words beside it — the file's own
        words or the writer's, since the point is a reader can tell a deliberate exclusion from a forgotten one."""
        for l_ in ex_sec.splitlines():
            if p_ in l_:
                rest_ = re.sub(r"[`*|—–:;,.()\[\]-]", " ", l_.replace(p_, " ", 1)).split()
                if len(rest_) >= 2 or not r_:
                    return True
        return False
    ex_missing = [p_ for p_, r_ in zip(ex_paths, ex_reasons) if not ex_given(p_, r_)]
    import datetime  # imported where it is used, as the script's other stamp readers do
    try:
        st_ts = datetime.datetime.strptime(started, "%Y-%m-%d_%H-%M-%S").timestamp() if started else None
    except ValueError:
        st_ts = None
    ex_lo = ex_hi = 0
    ex_unread = 0
    try:
        rep_mt = report_path.stat().st_mtime if report_path and report_path.exists() else None
    except OSError:
        rep_mt = None
    for p_ in ex_paths:
        f_ = target / p_
        try:
            if f_.is_file():
                with open(f_, "rb") as fh_:  # read in pieces: an excluded file can be large
                    n_ = sum(ch_.count(b"\n") for ch_ in iter(lambda: fh_.read(1 << 20), b""))
                mt_ = f_.stat().st_mtime
                if st_ts is not None and mt_ < st_ts:
                    ex_lo += n_  # unchanged since the run began: its count is the count the writer took
                    ex_hi += n_
                elif rep_mt is not None and mt_ > rep_mt:
                    ex_unread += 1  # changed after the report's write (the runtime's transcript, exported at its exit): no bound
                else:
                    ex_hi += n_  # grown during the run, before the report: the writer counted it at no more than this
        except OSError:
            ex_unread += 1  # a file this run cannot read bounds nothing from above
    ex_p, ex_l = (int(ex_st.group(1)), int(ex_st.group(2)) if ex_st.group(2) else (0 if ex_st.group(1) == "0" else None)) if ex_st else (None, None)
    ex_ok = ex_st is not None and ex_p == len(ex_paths) and not ex_missing and ex_l is not None and ex_lo <= ex_l and (ex_unread or ex_l <= ex_hi)
    emit("scope exclusions", f"{len(ex_paths) - len(ex_missing)}/{len(ex_paths)} rows of scope-excluded.txt reproduced | {len(ex_paths)} paths, {ex_lo}..{ex_hi if not ex_unread else '?'} lines" + (f" | unbounded (changed after the report, or unreadable) {ex_unread}" if ex_unread else ""),
         f"{ex_p} paths / {ex_l} lines" if ex_st else "absent", ex_ok,
         None if ex_ok else f"the appendix's Scope exclusions section reproduces `scope-excluded.txt` — every row, its path and reason — then `excluded: {len(ex_paths)} paths / <l> lines`, `l` the line count of the regular files it names (`wc -l`; a directory adds none), counted from the files" + (f"; rows not reproduced with their reason: {', '.join('`' + p_ + '`' for p_ in ex_missing[:4])}{' …' if len(ex_missing) > 4 else ''}" if ex_missing else ""))

    # 43. class clearances — `class clearances <n>` is one search over the worker files, the lines that hold a scoped
    # clearance `SAFE in p<n> — no <surface>`, never a writer's reading of what a clearance is
    cc_rx = re.compile(r"SAFE in p\d+\s*(?:—|–|--|-)\s*no\b")
    cc_n = sum(1 for t_ in worker_text.values() for l_ in t_.splitlines() if cc_rx.search(l_))
    cc_st = ints(r"class clearances\s*:?\s*(\d+)", appendix)
    emit("class clearances", str(cc_n), str(cc_st[0]) if cc_st else "absent", bool(cc_st) and cc_st[0] == cc_n,
         None if (cc_st and cc_st[0] == cc_n) else f"the STEP X line reads `class clearances {cc_n} | contradicted by body records <m>` — `{cc_n}` the lines across the `deep-*-results.md` files holding `SAFE in p<n> — no <surface>`, one search, never a count of what the writer reads as a clearance")

    # 44. pass log — one entry per pair, its passes copied from the worker file's sentinel `passes=` (`passes: none
    # (worker not run)` for a pair recorded `worker not run:`): one report wrote one sentence for every pair
    pl_m = re.search(r"^###\s+Per-lens-per-partition pass log\b.*$", appendix, re.M | re.I)
    pl_txt = appendix[pl_m.end():].split("\n### ", 1)[0] if pl_m else ""
    pl_pairs = sorted({pr for pr, _, _ in dispatch})
    pl_notrun = set(re.findall(r"^worker not run: ([a-z-]+/p\d+)", plan, re.M))
    pl_table: dict[str, str] = {}  # pair -> the passes cell of a pass-log table, under its `passes` header
    for tbl_ in re.findall(r"(?:^[ \t]*\|.*\n?)+", pl_txt, re.M):
        trs_ = [[strip_cell(x_) for x_ in l_.strip().strip("|").split("|")] for l_ in tbl_.splitlines() if l_.strip()]
        if len(trs_) < 2:
            continue
        hd_ = [x_.lower() for x_ in trs_[0]]
        pc_ = next((i_ for i_, x_ in enumerate(hd_) if re.match(r"^pass(es)?\b", x_)), None)
        if pc_ is None:
            continue
        lc_ = next((i_ for i_, x_ in enumerate(hd_) if x_ in ("lens", "lens name")), None)
        qc_ = next((i_ for i_, x_ in enumerate(hd_) if x_ in ("partition", "part")), None)
        for r_ in trs_[1:]:
            if all(re.fullmatch(r":?-{2,}:?", x_ or "-") for x_ in r_) or len(r_) <= pc_:
                continue
            pr_ = (f"{r_[lc_]}/{r_[qc_] if r_[qc_].startswith('p') else 'p' + r_[qc_]}" if lc_ is not None and qc_ is not None and len(r_) > max(lc_, qc_)
                   else next((m_.group(0) for x_ in r_ for m_ in [re.search(r"[a-z][a-z-]*/p\d+", x_)] if m_), None))
            v_ = re.search(r"\d+|none", r_[pc_], re.I)
            if pr_ and v_:
                pl_table.setdefault(pr_, v_.group(0).lower())
    pl_abs, pl_bad = [], []
    for pr in pl_pairs:
        lens_, part_ = pr.split("/")
        sent_ = re.search(r"LLM-SAST-COMPLETE[^>]*passes=(\d+)", read(cache / f"deep-{lens_}-{part_}-results.md"))
        want_ = "none" if pr in pl_notrun else (sent_.group(1) if sent_ else None)
        no_file = not (cache / f"deep-{lens_}-{part_}-results.md").exists()
        got_ = pl_table.get(pr)  # a pass-log table: its passes column, read by the header
        lines_ = [l_ for l_ in pl_txt.splitlines() if not l_.lstrip().startswith("|") and re.search(r"(?<![\w-])" + re.escape(pr) + r"(?![\w-])", l_)]
        if got_ is None and not lines_:
            pl_abs.append(pr)
            continue
        for l_ in ([] if got_ is not None else lines_):
            m_p = re.search(r"passes(?:\s+run)?\W{0,3}(\d+|none)\b|\b(\d+)\s+pass(?:es)?\b", l_, re.I)
            if m_p:
                got_ = (m_p.group(1) or m_p.group(2)).lower()
                break
            if pr in pl_notrun and no_file and re.search(r"no worker file", l_, re.I):
                got_ = "none"  # the SKILL's form for a pair recorded `worker not run:` with no file
                break
        if want_ is not None and got_ != want_:
            pl_bad.append(f"`{pr}` reads {got_ or 'no passes'} where its sentinel has {want_}")
    emit("pass log", f"{len(pl_pairs) - len(pl_abs) - len(pl_bad)}/{len(pl_pairs)} pairs with their entry | absent {len(pl_abs)} | passes not the sentinel's {len(pl_bad)}", None, not pl_abs and not pl_bad,
         None if not (pl_abs or pl_bad) else f"the pass log holds one entry per pair — passes run, what the last pass added, stop reason, converged yes/no — its passes copied from the worker file's sentinel `passes=`, `passes: none (worker not run)` for a pair recorded `worker not run:`: " + "; ".join(x_ for x_ in (f"absent: {', '.join('`' + p_ + '`' for p_ in pl_abs[:5])}{' …' if len(pl_abs) > 5 else ''}" if pl_abs else "", ", ".join(pl_bad[:3])) if x_))

    # 45. routed hand-offs — `routed: <n>` counts the rows of `handoff-table.md`, which exists: one report stated
    # hand-offs and wrote no table
    ho_file = cache / "handoff-table.md"
    ho_rows = []
    ho_lines = [l_.strip() for l_ in read(ho_file).splitlines()]
    ho_sep = lambda l_: re.match(r"^\|?\s*:?-{2,}:?\s*(\|\s*:?-{2,}:?\s*)*\|?\s*$", l_) is not None
    for i_, l_ in enumerate(ho_lines):
        if not l_.startswith("|") or ho_sep(l_) or (i_ + 1 < len(ho_lines) and ho_sep(ho_lines[i_ + 1])):
            continue  # a separator, or the header row above one, whatever its words
        cells_ = [strip_cell(x_).lower() for x_ in l_.strip("|").split("|")]
        if all(x_ in ("", "none", "—", "-", "n/a") for x_ in cells_):
            continue  # a row that says there were none
        ho_rows.append(l_)
    ho_st = ints(r"^[-*]?\s*`?routed:\s*(\d+)", appendix)
    ho_ok = ho_file.exists() and bool(ho_st) and ho_st[0] == len(ho_rows)
    emit("routed hand-offs", f"handoff-table.md {'present' if ho_file.exists() else 'ABSENT'} | {len(ho_rows)} rows", str(ho_st[0]) if ho_st else "absent", ho_ok,
         None if ho_ok else f"`handoff-table.md` holds one row per STEP Y hand-off, each with its final disposition, and the appendix's `routed: <n>` counts those rows: {len(ho_rows)} in the file" + ("" if ho_file.exists() else " — the file is absent: write it, a header alone when there were none"))

    # 46. citations — every `file:line` a block's `File:` and `Flow:` lines cite in a file of the target lies within it: one
    # carried block cited a line past the end of its file across reports, and a repair that corrected it had no legal path
    cit_n, cit_bad = 0, []
    for b in blocks:
        seen46, bad46 = citations_of(b)
        cit_n += seen46
        carried46 = bool(re.search(r"^Carried: confirmed ", b, re.M))
        cit_bad += [(RECORD_RX.match(b).group(2), c_, n_, carried46, k_) for c_, n_, k_ in bad46]
    cb46 = sorted({i_ for i_, _, _, c_, _ in cit_bad if c_})
    sinks46 = {i_ for i_, _, _, c_, k_ in cit_bad if not c_ and k_ == "sink"}
    pr46 = sorted(i_ for i_ in sinks46 if i_.upper() in promoted_ids)
    def rec_past46(i_):  # the record's own sink lies past the end: rendering the block again would cite it still
        r_ = blk_off_rec.get(i_.upper())
        n_ = target_lines(r_[0]) if r_ else None
        return n_ is not None and r_[1] > n_
    rend46 = sorted(i_ for i_ in sinks46 if i_.upper() in blk_off_ids and i_.upper() not in promoted_ids and not rec_past46(i_))
    sink46 = sorted(sinks46 - set(pr46) - set(rend46))
    fix46_ids = sorted({i_ for i_, _, _, c_, k_ in cit_bad if not c_ and k_ != "sink"} - sinks46)
    ids46 = lambda xs: ", ".join("`" + x_ + "`" for x_ in xs[:6]) + (" …" if len(xs) > 6 else "")
    rec46 = {c[6].upper(): cell_id(c) for c in table_rows if c[4].lower() == "body"}
    ids46r = lambda xs: ", ".join("`" + x_ + "`" + (f" (`{rec46[x_.upper()]}`)" if x_.upper() in rec46 else "") for x_ in xs[:6]) + (" …" if len(xs) > 6 else "")
    fix46 = [x_ for x_ in (
        (f"a worker's record whose `File:` sink lies past the end of its file fails Citation & Evidence Verification: its row is `withdrawn` with `withdrawn: <its worker record> — citation: <file>:<line> lies past the end of its <n> lines`, never re-cited — item (37) reads the sink against the record — every `merged` row whose own sink is that sink and whose body record is that VULN id is withdrawn the same way (one merged into it from another sink becomes its own `body` row, and a `duplicate candidate:` line naming a withdrawn row goes, `duplicate candidates:` taken again), and a key the pre-write copy holds keeps its ledger row with `not re-found <date>` added: {ids46r(sink46)}") if sink46 else "",
        (f"a body block whose `File:` sink is not its record's is rendered from its record — item (37): {ids46(rend46)}") if rend46 else "",
        (f"a promoted row's block whose sink lies past the end is rendered from its record when the record states a line that exists, else — and for a promotion with no record — the promoted row and its block go, with the record's withdrawal when it has one — never a second `withdrawn` row for one record, item (31): {ids46(pr46)}") if pr46 else "",
        (f"a `Flow:` hop or a `File:` range end past the end of its file is corrected from the source, as Citation & Evidence Verification requires, or the record withdrawn the same way: {ids46(fix46_ids)}") if fix46_ids else "",
        (f"a carried block citing a line past the end of its file — item (26) names what its key carries: {ids46(cb46)}") if cb46 else "") if x_]
    emit("citations", f"checked {cit_n} in {len(blocks)} blocks | past the end of their file {len(cit_bad)}"
         + (": " + ", ".join(f"{i_} {c_} ({n_} lines)" for i_, c_, n_, _, _ in cit_bad[:6]) + (" …" if len(cit_bad) > 6 else "") if cit_bad else ""),
         None, not cit_bad, "; ".join(fix46) or None)

    # 56. absolute File: paths — a finding block's `File:` value must be a target-relative sink; an absolute path misreads
    # as a sink outside the target and leaks the scanner's filesystem (a user's home) into the report. A stray `** ` opening
    # the value is dropped first (same value form item (40) and the block layout read through). Flagged for new full plans.
    absfile_on = bool(wrapper_version(plan)) and review_mode(plan) == "full" and wrapper_version(plan) >= ABSFILE_FROM
    abs56 = []
    if absfile_on:
        for b in blocks:
            m56 = re.search(r"(?m)^\**File:\**\s*(.*)$", b)
            if not m56:
                continue
            v56 = re.sub(r"[`]", "", m56.group(1)).strip()
            if v56.startswith("**"):
                v56 = v56.lstrip("*").strip()
            if v56.startswith("/"):
                abs56.append(RECORD_RX.match(b).group(2))
        emit("absolute File: paths", f"{len(abs56)} block(s) whose File: path is absolute"
             + (": " + ", ".join(abs56[:6]) + (" …" if len(abs56) > 6 else "") if abs56 else ""),
             None, not abs56,
             "write each flagged block's `File:` sink as a path relative to the target root (drop the absolute prefix up to and "
             "including the target directory), and drop any stray `** ` opening the value" if abs56 else None)

    # 57. stray bold markers — a field line of a finding block (`**<Field>:**` at the line's start, outside a fenced code
    # block) whose value opens with `**` and then a space or the line's end: never a bold opening, so it renders as
    # asterisks, and the items reading the value from its first character miss the block. Flagged for new full plans.
    straybold_on = bool(wrapper_version(plan)) and review_mode(plan) == "full" and wrapper_version(plan) >= STRAYBOLD_FROM
    sb57, sb57_n = [], 0
    if straybold_on:
        for b in blocks:
            fence_, n_ = False, 0
            for l_ in b.splitlines():
                if re.match(r"^\s*(```|~~~)", l_):
                    fence_ = not fence_
                    continue
                if not fence_ and re.match(r"^\*\*[A-Z][A-Za-z ]*:\*\*[ \t]*\*\*(?:\s|$)", l_):
                    n_ += 1
            if n_:
                sb57.append(RECORD_RX.match(b).group(2)); sb57_n += n_
        emit("stray bold markers", f"{sb57_n} field line(s) in {len(sb57)} block(s) whose value opens with a stray `**`"
             + (": " + ", ".join(sb57[:6]) + (" …" if len(sb57) > 6 else "") if sb57 else ""),
             None, not sb57,
             "drop the stray `** ` that opens each flagged field's value (`**File:** ** app.py:12` becomes "
             "`**File:** app.py:12`), on every field line of the flagged blocks" if sb57 else None)

    # 49. needs context — every line of a worker file outside its finding records that names a NEEDS CONTEXT judgement
    # (`--needs-context` lists them) has one `needs context: <lens>/p<n>:<line> — <answer>` line in the Unverifiable
    # section: `<path:line> — <what is missing>`, `carried by <the report's VULN or UNV id>`, or `mention: <what the line
    # restates>`. The base skill reports NEEDS CONTEXT under Unverifiable, and a worker writes it in its clearances, where
    # no row carries it: one run's writer brought such observations into its Unverifiable section and left out
    # candidates its workers could not decide — one called an `Unverifiable candidate`, one judged NEEDS CONTEXT.
    # Reading the sink out of the prose was tried: over the earlier runs the cite nearest the words was often not the
    # judgement's sink and many passages named none, so the checker lists the lines and the writer, who can
    # read them, names the sink. One `mention:` text naming no line or id, over three or more lines of two or more worker
    # files, says what none of them is.
    nc_list = nc_lines(worker_files)
    nc_keys = {(p_.lower(), n_): l_ for p_, n_, l_ in nc_list}
    nc_pairs = {nc_pair(p_).lower() for p_ in worker_files}
    nc_sec = nc_section(report)
    # a key naming no worker file is no answer line — a prose bullet `Needs context: <file>:<line> — …` is the section's text
    nc_ans = {k_: v_ for k_, v_ in nc_answers(nc_sec).items() if k_[0] in nc_pairs}
    # an id the report gives a candidate: a body block's, a record heading's, a table row's `body record` cell, or one an
    # entry line of the Unverifiable section opens (`### [UNVERIFIABLE] UNV-001 — …`, `- \`UNVERIFIABLE-001\` (…)`, a
    # `[UNVERIFIABLE] VULN-012` heading) — never a worker record's own id, which the report names only beside `Worker
    # record:`, nor an id a sentence of the section mentions
    nc_idrx = r"[A-Za-z][A-Za-z0-9]*-[A-Za-z0-9-]*\d"
    nc_ids = {k_.upper() for k_ in block_id}
    nc_ids |= {x_.upper() for x_ in re.findall(r"(?mi)^(?:#+\s*)?\[(?:CRITICAL|HIGH|MEDIUM|LOW|INFO[A-Z]*)\]\s+`?(" + nc_idrx + r")(?![-\w])", body_text)}
    nc_ids |= {c_[6].strip("` ").upper() for c_ in table_rows if re.fullmatch(nc_idrx, c_[6].strip("` "))}
    entry_rx = re.compile(r"^[\s#>|*_`+-]*(?:(?:\d+[.)]|\(\d+\))\s*)?(?:[*_`]*\[(?:UNVERIFIABLE|CRITICAL|HIGH|MEDIUM|LOW|INFO[A-Z]*)\][*_`]*\s*)*"
                          r"(?:UNVERIFIABLE\s+)?[\s—–:*_`-]*(UNV(?:ERIFIABLE)?-\d{1,9}|" + VULN_ID + r")(?![-\w])"
                          r"(?=[\s*_`]*(?:[—–:|(),\]-]|$))", re.I)
    for l_ in nc_sec.splitlines():
        h_ = None if NC_ANS_RX.match(l_) else entry_rx.match(l_)
        if h_ and (not h_.group(1).upper().startswith("VULN-") or re.search(r"(?i)\[UNVERIFIABLE\]", l_)):
            nc_ids.add(h_.group(1).upper())
    # a token is read as an id when its prefix is one the report's ids use — `VULN`, `UNV`, `UNVERIFIABLE` or an older
    # report's own (`F-012`) — so `CWE-639`, `SHA-256` or `us-east-1` beside an id is the text's, not a claim
    nc_pref = {"VULN", "UNV", "UNVERIFIABLE"} | {x_.split("-", 1)[0] for x_ in nc_ids}
    idlike_ = lambda x_: x_.split("-", 1)[0].upper() in nc_pref
    nc_unans, nc_noform, nc_kind, nc_same = [], [], Counter(), {}
    # a text read for repeats: its words, and the references it names kept as written — a line key, a VULN or UNV id, a
    # `path:line`, `line <n>` — so a counter `(2)` tells nothing apart while `restates injection/p2:21` does
    ref_rx = re.compile(r"[a-z][a-z0-9-]*(?:/p\d+)?:\d{1,9}|(?:vuln|unv)-[a-z0-9-]*\d|[\w.@+-]+(?:/[\w.@+-]+)*\.\w+:\d{1,9}|\bline\s+\d{1,9}", re.I)
    words_ = lambda s_: len(re.findall(r"[A-Za-z][A-Za-z'-]*", ref_rx.sub(" ", s_)))
    norm_ = lambda s_: " ".join(re.sub(r"[^a-z\s]", " ", ref_rx.sub(" ", s_.lower())).split())
    cite_rx = re.compile(r"^\[?`?([^`\s\]:;]+?):(\d{1,9})(?:[-–]\d{1,9})?`?\]?(?:\([^)\s]*\))?(.*)$")
    sep_ = lambda s_: re.sub(r"^[\s\u00a0:,;|/.=~\u00b7'\"\u2018\u2019\u201c\u201d\u2014\u2013\u2192()\[\]*_`<>-]+", "", s_)
    carry_rx = re.compile(r"(?i)(?<![A-Za-z])carried\s+by(?![A-Za-z])")
    # the carried form: `carried by` and, a word or three on, an id — `carried by` with no id after it is the missing
    # fact's own words
    cb_rx = re.compile(r"(?i)^carried\s+by(?![A-Za-z])(?:[\s*_`]+[a-z][a-z'-]*){0,3}?[\s:*_`\[(]*(" + nc_idrx + r")(?![-\w])")

    def nc_cite(path_, line_, shown_):
        """None when the cite names a line of a source file of the target, else what is wrong."""
        n_ = target_lines(path_)
        if n_ is None or re.match(r"(?i)(?:\.llm-sast-scanner-cache(?:/|$)|sast_report-[^/]*\.md$|(?:[A-Za-z0-9._-]+_)?sast_report-\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2}(?:\.grouped)?\.(?:md|html)$)", os.path.normpath(path_)):
            return f"cites `{shown_}`, no source file of the target — the sink's path from the target directory"
        if not 1 <= line_ <= n_:
            return f"cites `{shown_}`, past the end of its {n_} lines"
        return None

    def nc_ids_after(s_):
        """None when every id after a `carried by` in the text is one the report gives a candidate, else the first that is
        not — an id read by its prefix, a worker record's path (`lens/p2/VULN-…`) left out."""
        for cm_ in carry_rx.finditer(s_):
            for x_ in re.findall(r"(?<![/\w-])(" + nc_idrx + r")(?![-\w])", s_[cm_.end():]):
                if idlike_(x_) and x_.upper() not in nc_ids:
                    return (f"names `{x_}`, no id the report gives a candidate — a body block's or record heading's, a `body record` "
                            "cell's or an Unverifiable entry's — never a worker record's own")
        return None

    for k_ in nc_keys:
        got_ = nc_ans.get(k_, [])
        if len(got_) != 1:
            nc_unans.append(f"`{k_[0]}:{k_[1]}`" + (f" ({len(got_)} lines)" if got_ else ""))
            continue
        parts_ = re.split(r"[;；]\s*", got_[0])
        kind_, err_, last_ = None, None, None
        # the first answer in its full form: a cite then the missing fact, `carried by` or `mention:`, or no cite and one of
        # those two — whatever separator stands between the cite and the rest
        a_ = parts_[0]
        ob_ = cite_rx.match(a_)
        tail_ = sep_(ob_.group(3)) if ob_ else sep_(a_)
        if ob_:
            last_ = rel(ob_.group(1))
            err_ = nc_cite(last_, int(ob_.group(2)), f"{ob_.group(1)}:{ob_.group(2)}")
        cb_ = cb_rx.match(tail_)
        cb_ = cb_ if cb_ and idlike_(cb_.group(1)) else None
        mn_ = re.match(r"(?i)mention\s*:\s*(.*\S)?", tail_)
        if err_:
            pass
        elif cb_:
            kind_ = "carried"
        elif mn_:
            kind_ = "mention"
            if words_(mn_.group(1) or "") < 2:
                err_ = "reads `mention:` without two words saying what the line restates"
            elif not ref_rx.search(mn_.group(1)):  # a mention naming the line or id it restates points somewhere
                nc_same.setdefault(norm_(mn_.group(1)), []).append(k_)
        elif ob_:
            kind_ = "observation"
            if words_(tail_) < 2:
                err_ = f"cites `{last_}:{ob_.group(2)}` without two words naming what is missing"
        else:
            err_ = (f"reads `{a_[:40]}` — `<path:line> — <what is missing>`, the cite first, `carried by <VULN or UNV id>` or "
                    "`mention: <what the line restates>`")
        err_ = err_ or nc_ids_after(tail_)
        # each later answer of a `; ` line: its cites — `:<line>`s read in the file cited before them, a `path:line` whose
        # path is a file's (`localhost:3000` and `02:30` are words) — and every id after its `carried by`
        for q_ in parts_[1:]:
            if err_:
                break
            b_ = re.match(r"^[\s—–-]*(:\d{1,9}(?:[-–]\d{1,9})?(?:\s*(?:,|and|&)\s*:\d{1,9}(?:[-–]\d{1,9})?)*)(.*)$", q_)
            if b_:
                if not last_:
                    err_ = f"cites `{b_.group(1).split(',')[0].strip()}` with no file before it — the sink's path from the target directory"
                    break
                for n_ in re.findall(r":(\d{1,9})", b_.group(1)):
                    err_ = err_ or nc_cite(last_, int(n_), f"{last_}:{n_}")
                q_ = b_.group(2)
            else:
                # the cite read before the separators go, so a dotfile's (`.env:3`) keeps its leading `.`
                c_ = cite_rx.match(re.sub(r"^[\s\u00a0,|=~\u00b7'\"\u2018\u2019\u201c\u201d\u2014\u2013\u2192()*_<>-]+", "", q_))
                q_ = sep_(q_)
                c_ = c_ or cite_rx.match(q_)
                # a line key (`protocol-infra/p3:13`) a mention lists is a line of the worker files, not a file's cite
                if c_ and re.search(r"/|\.\w+$", c_.group(1)) and not re.fullmatch(r"[a-z][a-z0-9-]*/p\d+", c_.group(1), re.I):
                    last_ = rel(c_.group(1))
                    err_ = nc_cite(last_, int(c_.group(2)), f"{c_.group(1)}:{c_.group(2)}")
                    q_ = c_.group(3)
            q_ = sep_(q_)
            if not err_ and re.match(r"(?i)mention\s*:", q_) and words_(q_[q_.index(":") + 1:]) < 2:
                err_ = "reads a later `mention:` without two words saying what the line restates"
            err_ = err_ or nc_ids_after(q_)
        if err_:
            nc_noform.append(f"`{k_[0]}:{k_[1]}` {err_}")
        else:
            nc_kind[kind_] += 1
    nc_stray = sorted(f"`{p_}:{n_}`" for p_, n_ in nc_ans if (p_, n_) not in nc_keys)
    # one `mention:` text naming no line or id, over three or more lines of two or more worker files, says what none of
    # them is; an observation is held to its sink and is never a dismissal
    nc_rep = sorted(((t_, v_) for t_, v_ in nc_same.items() if len(v_) >= 3 and len({k_[0] for k_ in v_}) >= 2), key=lambda x_: -len(x_[1]))
    fix49 = []
    if nc_unans:
        none_ = [x_ for x_ in nc_unans if "lines)" not in x_]
        many_ = [x_ for x_ in nc_unans if "lines)" in x_]
        fix49.append(f"{len(nc_unans)} NEEDS CONTEXT line(s) of the worker files have no `needs context:` line, or more than one, in the Unverifiable section"
                     + ("" if nc_sec else " (the report holds no `## Unverifiable` section: write it)") + " — read "
                     "each (`python3 .llm-sast-scanner-cache/recheck.py --needs-context` lists them) and write `needs context: <lens>/p<n>:<line> — "
                     "<path:line of the sink> — <what is missing>`, `— carried by <the report's id for it: its body block's or its Unverifiable "
                     "entry's, never a worker record's>` or `— mention: <what the line restates, when it judges nothing itself>`"
                     + (": no answer: " + ", ".join(none_[:8]) + (f" … and {len(none_) - 8} more" if len(none_) > 8 else "") if none_ else "")
                     + ("; " if none_ and many_ else ": " if many_ else "")
                     + ("answered more than once, keep the one answer that holds: " + ", ".join(many_[:8]) if many_ else ""))
    fix49 += nc_noform[:4] + ([f"… and {len(nc_noform) - 4} more answers in no form"] if len(nc_noform) > 4 else [])
    if nc_stray:
        fix49.append(f"`needs context:` lines at {', '.join(nc_stray[:3])} — no NEEDS CONTEXT line there: delete each, or move it to the line it "
                     "answers — a line is written only for a line `--needs-context` lists, and an earlier run's answer names that run's worker lines")
    if nc_rep:
        t_, v_ = nc_rep[0]
        fix49.append(f"one `mention:` text naming no line or id, `{t_[:80]}`, answers {len(v_)} lines of {len({k_[0] for k_ in v_})} worker files, so it says what none of them is: "
                     "read each and name its sink and missing fact, the id that carries it, or the line or id whose judgement it restates: " + ", ".join(f"`{k_[0]}:{k_[1]}`" for k_ in v_[:6]))
    emit("needs context", f"lines {len(nc_keys)} | answered observation {nc_kind['observation']} | carried {nc_kind['carried']} | mention {nc_kind['mention']} | "
         f"unanswered {len(nc_unans)} | lines at no marker {len(nc_stray)} | answers in no form {len(nc_noform)} | repeated mentions {len(nc_rep)}",
         None, not fix49, "; ".join(fix49) or None)

    # 27. summary table — the Executive Summary's severity table against the records under each heading and the histogram
    SEVS = ["Critical", "High", "Medium", "Low", "Informational"]
    summ_m = re.search(r"^## Executive Summary\s*$", body_text, re.M | re.I)
    summ_sec = body_text[summ_m.end():].split("\n## ", 1)[0] if summ_m else ""
    # the FIRST table of the section is the severity table (the template opens with it, after any warning a flow requires);
    # a later comparison table with a `| High | 5 | 7 |` row is not this table
    # the severity table is the first whose header opens `Severity`: a warning that lists uncovered partitions or
    # non-converged lenses in a table of its own comes first and is not this table; failing such a header, the first table
    summ_tables = re.findall(r"(?:^\|.*\n?)+", summ_sec, re.M)
    sev_headed = [x for x in summ_tables if re.match(r"^\|\s*\**\s*Severity\b", x, re.I)]
    summ_tbl = (sev_headed or summ_tables or [""])[0]
    summ_rows = [(m.group(1).capitalize(), int(m.group(2))) for m in re.finditer(r"^\|\s*\**(Critical|High|Medium|Low|Informational|Total)\**\s*\|\s*\**(\d+)\**\s*\|", summ_tbl, re.M | re.I)]
    table_counts = dict(summ_rows)
    summ_dup = len(summ_rows) - len(table_counts)  # one row each: a label twice is a table nobody can read off
    body_counts = {s: 0 for s in SEVS}
    for b in blocks:
        tag = RECORD_RX.match(b).group(1).upper()
        body_counts["Informational" if tag.startswith("INFO") else tag.capitalize()] += 1
    # the histogram's own lines (`Critical: <n>` or a `| Critical | <n> |` row) in its section; failing that, the stated
    # count of the Body/histogram reconciliation line `critical: <counted> / <stated>`
    hist_sec = appendix.split("Severity Histogram", 1)[1].split("\n###", 1)[0] if "Severity Histogram" in appendix else appendix
    hist_counts = {m.group(1).capitalize(): int(m.group(2)) for m in re.finditer(r"^\|?\s*\**(Critical|High|Medium|Low|Informational)\**\s*[:|]\s*(\d+)\s*\|?\s*$", hist_sec, re.M | re.I)}
    for m in re.finditer(r"^(critical|high|medium|low|informational):\s*(\d+)\s*/\s*(\d+)\s*$", appendix, re.M | re.I):
        hist_counts.setdefault(m.group(1).capitalize(), int(m.group(3)))
    summ_parts = [f"{s.lower()} {table_counts.get(s, 'absent')}={body_counts[s]}={hist_counts.get(s, 'absent')}" for s in SEVS]
    summ_total = table_counts.get("Total")
    summ_ok = all(s in table_counts and table_counts[s] == body_counts[s] == hist_counts.get(s) for s in SEVS) and summ_total == sum(body_counts.values()) and summ_dup == 0
    # the table's Confirmed and Likely columns split each severity by the confidence tag that closes its records' headings
    # (`[CONFIRMED]` or `[LIKELY]`), found by the header's own names so the columns may stand in either order
    hdr = next((l_ for l_ in summ_tbl.splitlines() if l_.strip().startswith("|")), "")
    cols = [re.sub(r"[*`_]", "", c_).strip().lower() for c_ in hdr.strip().strip("|").split("|")]
    i_c = cols.index("confirmed") if "confirmed" in cols else None
    i_l = cols.index("likely") if "likely" in cols else None
    conf_body = {s: [0, 0, 0] for s in SEVS}  # confirmed, likely, untagged
    for b in blocks:
        tag = RECORD_RX.match(b).group(1).upper()
        sev_ = "Informational" if tag.startswith("INFO") else tag.capitalize()
        ct = re.findall(r"\[(CONFIRMED|LIKELY)\]", b.splitlines()[0].upper())
        conf_body[sev_][0 if ct and ct[-1] == "CONFIRMED" else 1 if ct else 2] += 1
    conf_tbl = {}
    if i_c is not None and i_l is not None:
        for l_ in summ_tbl.splitlines():
            cells = [re.sub(r"[*`]", "", c_).strip() for c_ in l_.strip().strip("|").split("|")]
            lab = cells[0].capitalize() if cells else ""
            if lab in SEVS + ["Total"] and len(cells) > max(i_c, i_l) and cells[i_c].isdigit() and cells[i_l].isdigit():
                conf_tbl.setdefault(lab, (int(cells[i_c]), int(cells[i_l])))
    conf_want = {s: (conf_body[s][0], conf_body[s][1]) for s in SEVS}
    conf_want["Total"] = (sum(v[0] for v in conf_want.values()), sum(v[1] for v in conf_want.values()))
    untagged = sum(v[2] for v in conf_body.values())
    conf_ok = bool(conf_tbl) and all(conf_tbl.get(k) == conf_want[k] for k in SEVS + ["Total"]) and untagged == 0
    summ_ok = summ_ok and conf_ok
    fmt_c = lambda k: (f"{conf_tbl[k][0]}/{conf_tbl[k][1]}" if k in conf_tbl else "absent") + f"={conf_want[k][0]}/{conf_want[k][1]}"
    conf_part = (" | confirmed/likely " + " ".join(f"{k.lower()} {fmt_c(k)}" for k in SEVS + ["Total"]) if (i_c is not None and i_l is not None)
                 else " | confirmed/likely columns absent") + (f" | records without a [CONFIRMED] or [LIKELY] tag {untagged}" if untagged else "")
    summ_fix = None if conf_ok else ("the Executive Summary's severity table reads `| Severity | Findings | Confirmed | Likely |`, each row's Confirmed and Likely the records under that heading whose heading closes with `[CONFIRMED]` or `[LIKELY]`, the two summing to its Findings, Total's their sums: "
                                     + ", ".join(f"{k} {conf_want[k][0]}/{conf_want[k][1]}" for k in SEVS + ["Total"])
                                     + ("" if not untagged else f" — and every record's heading closes with its confidence tag: {untagged} do not"))
    emit("summary table", f"{'present' if table_counts else 'absent'} | " + " | ".join(summ_parts) + f" | total {summ_total if summ_total is not None else 'absent'} = {sum(body_counts.values())}" + (f" | duplicated rows {summ_dup}" if summ_dup else "") + conf_part, None, summ_ok, summ_fix)

    # 50. unverifiable summary — the Executive Summary's severity table holds, after Total, a row `| Unverifiable | <u> |`,
    # `u` the entries of the Unverifiable section, which Total does not count, and the summary's sentences name each entry
    # by its id: one report held its Unverifiable entries far down the report while its summary table showed only the
    # five severities. With no entry the row reads 0, or stands absent.
    unv_ids = []
    for l_ in nc_section(report).splitlines():
        h_ = None if NC_ANS_RX.match(l_) else entry_rx.match(l_)
        if h_ and (not h_.group(1).upper().startswith("VULN-") or re.search(r"(?i)\[UNVERIFIABLE\]", l_)) and h_.group(1).upper() not in unv_ids:
            unv_ids.append(h_.group(1).upper())
    # the row's label opens `Unverifiable` (`Unverifiable findings`, `Unverifiable (not in Total)`), its count the first
    # number of its second cell (`10`, `**10**`, `10 entries`)
    unv_row = re.search(r"(?mi)^\|\s*[*_`]*\s*Unverifiable\b[^|]*\|\s*[*_`]*\s*(\d+)[^|]*\|", summ_tbl)
    unv_n = int(unv_row.group(1)) if unv_row else None
    # the names are read in the summary outside its severity table: a second table listing the entries names them too
    summ_text = summ_sec.replace(summ_tbl, "\n").upper() if summ_tbl else summ_sec.upper()
    unv_unnamed = [x_ for x_ in unv_ids if not re.search(r"(?<![\w-])" + re.escape(x_) + r"(?![\w-])", summ_text)]
    # an UNV id on a line no entry opens — another line of the section that is not an answer, or the `body record` cell of
    # an `unverifiable` row — is an entry in a shape no item reads (`### UNV-001. <title>`) when the row stands absent or
    # counts more than the entries read: a count of the readable entries alone told a writer `| Unverifiable | 0 |` over
    # entries the report held. A sentence's mention of another id, under a row that counts the entries, is no such entry.
    unv_loose = []
    for l_ in nc_section(report).splitlines():
        if not NC_ANS_RX.match(l_):
            unv_loose += [x_.upper() for x_ in re.findall(r"(?i)(?<![\w/-])(UNV(?:ERIFIABLE)?-\d{1,9})(?![-\w])", l_)]
    for c_ in table_rows:
        if c_[4].lower() == "unverifiable":
            unv_loose += [x_.upper() for x_ in re.findall(r"(?i)(?<![\w/-])(UNV(?:ERIFIABLE)?-\d{1,9})(?![-\w])", c_[6])]
    unv_unread = [x_ for x_ in dict.fromkeys(unv_loose) if x_ not in unv_ids]
    unv_shape = bool(unv_unread) and (unv_n is None or unv_n > len(unv_ids))
    unv_ok = (unv_n == len(unv_ids) if unv_ids else unv_n in (None, 0)) and not unv_unnamed and not unv_shape
    unv_names = (f": not named {', '.join('`' + x_ + '`' for x_ in unv_unnamed[:8])}{f' and {len(unv_unnamed) - 8} more' if len(unv_unnamed) > 8 else ''}"
                 if unv_unnamed else "")
    unv_fix = None if unv_ok else (
        (f"{len(unv_ids)} line{'' if len(unv_ids) == 1 else 's'} of the Unverifiable section read as entries, and {', '.join('`' + x_ + '`' for x_ in unv_unread[:8])}"
         f"{f' and {len(unv_unread) - 8} more' if len(unv_unread) > 8 else ''} {'is' if len(unv_unread) == 1 else 'are'} named outside any line that reads as one — an entry the checker cannot read is not an absent one: an entry's line opens with its id, "
         "after any `#` marks and its `[UNVERIFIABLE]` tag, then ` — ` and its title (`### [UNVERIFIABLE] UNV-001 — <title>`), and the Executive Summary's `| Unverifiable | <u> | n/a | n/a |` "
         "row after Total counts the entries, its sentences naming each by its id and title" + unv_names) if unv_shape else
        (f"the Executive Summary's severity table holds, after its Total row, `| Unverifiable | {len(unv_ids)} | n/a | n/a |` — the entries "
         "of the Unverifiable section, which Total does not count — and the summary's sentences name each entry by its id and title" + unv_names))
    emit("unverifiable summary", f"entries {len(unv_ids)} | table row {unv_n if unv_n is not None else 'absent'} | named in the summary {len(unv_ids) - len(unv_unnamed)}/{len(unv_ids)}"
         + (f" | ids no entry line opens {len(unv_unread)}" if unv_unread else ""), None, unv_ok, unv_fix)

    # 51. merge severity — a block never reads below a record merged into it by more than the one level a `DOWNGRADED` or
    # `DISPUTED` verdict on it names: of two records of one finding the higher worker severity is the kept one, and Step 6
    # alone may lower it (same-key merges in past reports have kept the lower record, a block below a severity
    # no verdict had lowered); a merged record whose severity cannot be read is counted, not judged
    RANK51 = {"CRITICAL": 5, "HIGH": 4, "MEDIUM": 3, "LOW": 2, "INFO": 1, "INFORMATIONAL": 1}
    n51, unread51, bad51 = 0, 0, []
    for c in merged_rows:
        t51 = body_by_id.get(c[6].upper())
        blk51 = block_id.get(c[6].upper()) if t51 else None
        if not t51 or not blk51:
            continue  # a merged row with no kept body block is item (4)'s and (1)'s
        n51 += 1
        m_sev = record_sev(c[0])
        h51 = RECORD_RX.match(blk51.splitlines()[0]) if blk51.strip() else None
        if not m_sev or not h51:
            unread51 += 1
            continue
        b_sev = h51.group(1).upper()
        adv51 = (adversarial(blk51) or "").lstrip("*` ")
        allow51 = 1 if re.match(r"(?i)(DOWNGRADED|DISPUTED)\b", adv51) else 0
        if RANK51.get(b_sev, 0) < RANK51.get(m_sev, 0) - allow51:
            bad51.append((c, t51, m_sev, b_sev, allow51))
    fix51 = None
    if bad51:
        # one hint per kept block: the highest record merged into it becomes the `body` row, every other record of the
        # finding — the kept one included — is merged into it
        by_blk51: dict = {}
        for c, t_, m_, b_, a_ in bad51:
            by_blk51.setdefault(t_[6].upper(), []).append((c, t_, m_, b_, a_))
        hints51 = []
        for grp_ in by_blk51.values():
            top_ = max(grp_, key=lambda g_: RANK51.get(g_[2], 0))
            c, t_, m_, b_, a_ = top_
            if group_merge(c, t_):
                # a group overlap stays in the block that holds the group's line: the block is raised, never turned round
                hints51.append(f"`{t_[6]}` is a {b_} block holding the group overlap `{c[0]}` ({m_}) — a group's block reads at the highest severity among its lines: render it at {m_}, its row's verdict Step 6's at {m_}")
                continue
            others_ = [f"`{t_[0]}`"] + [f"`{g_[0][0]}`" for g_ in grp_ if g_ is not top_]
            hints51.append(f"`{t_[6]}` is a {b_} block{' whose verdict allows one level' if a_ else ''} holding "
                           + ", ".join(f"`{g_[0][0]}` ({g_[2]})" for g_ in grp_)
                           + f" — keep `{c[0]}`'s record as the `body` row at {m_} (its `Worker record:` line and cells follow it), "
                           + f"make {' and '.join(others_)} `merged` into it, and let Step 6 judge any downgrade")
        fix51 = "; ".join(hints51[:4]) + (f" … and {len(hints51) - 4} more blocks" if len(hints51) > 4 else "")
    emit("merge severity", f"merged records above their kept block {len(bad51)} | unreadable {unread51} | merged rows read {n51}",
         None, not bad51, fix51)

    # 52. long lines — no line of the report outside a fenced code block is longer than LINE_LIMIT bytes: a file reader
    # keeps only a line's first 2,000 bytes, and a later run reads this report (its carried blocks, its verdicts) and
    # a repair reads its draft; a block's field stays one line, as STEP 3's layout reads it (item 40), so it is shortened,
    # a table row is shortened cell by cell, and any other line is broken between its sentences or items. A carried
    # block's lines are not counted: item (26) holds them to the earlier report's words
    # a carried block is an earlier report's, copied word for word: its lines are exactly the ones item (26) compares
    # with its source — the body split at record headings as `blocks` splits it, each carried block up to its first
    # `## ` line — so no line item (26) holds to the source's words is one this item asks to change
    rep_lines52 = report.split("\n")
    carried52 = set()
    starts52 = [m_.start() + 1 for m_ in re.finditer(r"\n(?=(?:#+ )?\[(?i:CRITICAL|HIGH|MEDIUM|LOW|INFO[A-Z]*)\] VULN-)", body_text)]
    for a_, b_ in zip(starts52, starts52[1:] + [len(body_text)]):
        blk_ = body_text[a_:b_].rstrip("\n")  # its last line, never the newline before the next record's heading
        if not RECORD_RX.match(blk_) or not re.search(r"^Carried: confirmed ", blk_, re.M):
            continue
        cut_ = blk_.find("\n## ")
        end_ = a_ + (cut_ if cut_ >= 0 else len(blk_))
        first_ = body_text.count("\n", 0, a_) + 1
        carried52.update(range(first_, body_text.count("\n", 0, end_) + 2))  # 1-based line numbers of the region
    long52 = [(n_, b_) for n_, b_ in long_text_lines(report) if n_ not in carried52]
    def kind52(n_: int) -> str:
        l_ = rep_lines52[n_ - 1].lstrip()
        if l_.startswith("|"):
            return ("a table row: shorten its cells — a disposition-table row in `disposition-table.md`, which the appendix "
                    "copies, then the row copied again and its block re-rendered from it")
        if ALSO_RX.match(l_):
            return "an `Also at:` list: continue it on a further `Also at:` line right after it, no sink dropped"
        if re.match(r"^\**([A-Z][A-Za-z ]*?):\**\s", l_) and re.match(r"^\**([A-Z][A-Za-z ]*?):", l_).group(1) in ("Worker record", "Entry point", "CWE", "File", "Description", "Impact", "Flow", "Evidence", "Judge", "Adversarial", "Remediation", "Reference"):
            return "a block field, which stays one line: shorten it"
        return "prose: break it between its sentences or items"
    fix52 = ("a file reader keeps only a line's first 2,000 bytes (UTF-8 — an em dash counts three): "
             + "; ".join(f"line {n_} ({b_} bytes) is {kind52(n_)}" for n_, b_ in long52[:4])
             + (f" … and {len(long52) - 4} more" if len(long52) > 4 else "")) if long52 else None
    emit("long lines", f"{len(long52)} over {LINE_LIMIT} bytes outside code blocks" + (f" (lines {', '.join(str(n_) for n_, _ in long52[:6])}{' …' if len(long52) > 6 else ''})" if long52 else ""),
         None, not long52, fix52)

    # 53. dispute clauses — a `DISPUTED` doubt names the concrete thing the record cites that it is about and what about it
    # is uncertain (base skill, Step 6's verdict table and the note after it): a fact the repository does not show and a
    # doubt that names nothing are no grounds. Read mechanically: a fresh block (never a same-commit carried one, which
    # keeps its source's words) whose `DISPUTED` clause cites nothing but its own sink — its `File:` path, with or without
    # its line — or nothing at all, in words, identifiers set aside, that such clauses at two other sinks share, is
    # boilerplate: one fresh run disputed many findings in a few such sentences, each citing its own sink, and every one
    # passed item (2) and the identical-text rule because the sinks differed; one doubt about the code at one sink, which
    # several routes reach (one record per route), is one doubt, however many rows repeat it
    def sink_only53(clause_: str, sink_: str | None) -> bool:
        ids_ = [(x_ + z_ or y_).strip() for x_, z_, y_ in re.findall(r"`([^`]+)`(:[0-9]+(?:[-\u2013][0-9]+)?)?|([A-Za-z0-9_./" + dl_ + r"-]+:[0-9]+(?:[-\u2013][0-9]+)?(?::[0-9]+)?)", clause_)]
        if not ids_:
            return True
        if not sink_:
            return False
        s_path, _, s_line = sink_.partition(":")
        s_line = s_line.split("-")[0]
        for i_ in ids_:
            # a path with or without its line (and a column), `./` or `/` before it; its components match the sink's
            # from the end — `Dockerfile:12` and `.env:3` are paths, `a.py` is no suffix of `src/data.py`, `sslmode` no path
            m_ = re.match(r"^(?:\./|/)?(.*?)(?::(\d+)(?:[-\u2013](\d+))?)?(?::\d+)?$", i_)
            if not m_ or not m_.group(1):
                return False
            i_path = m_.group(1)
            if not (i_path == s_path or s_path.endswith("/" + i_path) or i_path.endswith("/" + s_path)):
                return False
            if m_.group(2) and s_line.isdigit():
                lo_, hi_ = int(m_.group(2)), int(m_.group(3) or m_.group(2))
                if not lo_ <= int(s_line) <= hi_:
                    return False
        return True
    def shape53(clause_: str) -> str:
        s_ = re.sub(r"`[^`]+`(?::[0-9]+(?:[-\u2013][0-9]+)?)?|[A-Za-z0-9_./" + dl_ + r"-]+:[0-9]+(?:[-\u2013][0-9]+)?(?::[0-9]+)?", "<id>", clause_)
        return re.sub(r"[\s.;,:!]+$", "", re.sub(r"\s+", " ", s_)).strip().lower()
    disputed53, cands53 = 0, []
    for b_ in blocks:
        a_ = adversarial(b_) or ""
        if not a_.startswith("DISPUTED") or re.search(r"^Carried: confirmed ", b_, re.M):
            continue
        disputed53 += 1
        clause_ = a_.split(" — ", 2)[1] if a_.count(" — ") >= 1 else ""
        if not clause_.strip():
            continue  # a cell with no clause is item (2)'s, which counts it invalid
        if sink_only53(clause_, file_of(b_)):
            cands53.append((RECORD_RX.match(b_).group(2), shape53(clause_), file_of(b_) or ""))
    sinks53: dict[str, set] = {}
    for _, s_, k_ in cands53:
        sinks53.setdefault(s_, set()).add(k_)
    kinds53 = [s_ for s_, ks_ in sorted(sinks53.items(), key=lambda kv: -len(kv[1])) if len(ks_) >= 3]
    boiler53 = [(v_, s_) for v_, s_, _ in cands53 if s_ in kinds53]
    shapes53 = Counter(s_ for _, s_ in boiler53)
    fix53 = ("a `DISPUTED` doubt names the concrete thing the record cites that it is about — a check, a value, a condition, in "
             "backticks or as its `file:line` — and the property of it in doubt; a fact the repository does not show and a doubt "
             "that names no property but the finding's exploitability or impact are no grounds (the base skill's note after "
             "Step 6's verdict table): "
             + "; ".join(f"`{s_ if len(s_) <= 90 else s_[:90].rsplit(' ', 1)[0] + ' …'}` on {shapes53[s_]} blocks ({', '.join([v_ for v_, x_ in boiler53 if x_ == s_][:3])}"
                         f"{' …' if shapes53[s_] > 3 else ''})" for s_ in kinds53[:3])
             + " — re-judge each: `STANDING` with the open question in its rationale, `DOWNGRADED` for a trigger that holds, or "
             "`DISPUTED` naming the property in doubt; a verdict the continuity join carried is voided as STEP 3's continuity "
             "rule gives") if boiler53 else None
    emit("dispute clauses", f"{len(boiler53)} boilerplate in {len(kinds53)} shapes (of {disputed53} disputed)", None, not boiler53, fix53)

    # 54. withdrawn guards — a Step 6 withdrawal drops a finding the Judge passed, so its appendix line cites the
    # `file:line` of the code its reason rests on — for a guard that stops the attack, the guard's; a dependency's at the
    # line of its code that shows it, never a version alone; another ground at the line that shows it — a line of a file
    # the target holds, never the row's own sink (base skill, Step 6's verdict table and the note after it): one
    # writer, told a settled question decides, withdrew findings on "the pinned library encodes it" and cited nothing
    step6_54 = [(n_, why) for n_, why in wd_lines if re.search(r"(?i)\bstep[\s-]*6\b", why) and not re.match(r"(?i)^[\s`*_:]*citation\b", why)]
    wd_sink54: dict = {}
    for c in table_rows:
        if c[4].lower() == "withdrawn":
            s54_ = canon(rel(c[2]))
            wd_sink54[cell_id(c).upper()] = (wd_sink54.get(cell_id(c).upper(), set()) | {s54_}) if wp_on else {s54_}
    def cites54(n_: str, why: str) -> bool:
        # a line of a file the target holds, within it, and not the withdrawn row's own sink: the code the reason rests on
        own_ = wd_sink54.get(n_.upper(), set())
        for m_ in re.finditer(r"[A-Za-z0-9_./" + dl_ + r"-]+\.[A-Za-z0-9]+:[0-9]+", why):
            path_, _, ln_ = m_.group(0).rpartition(":")
            n_l = target_lines(path_)
            if n_l is None or not ln_.isdigit() or not 1 <= int(ln_) <= n_l:
                continue
            if canon(rel(m_.group(0))) in own_:
                continue
            return True
        return False
    bare54 = [n_ for n_, why in step6_54 if not cites54(n_, why)]
    fix54 = ("a Step 6 withdrawal cites the `file:line` of the code its reason rests on, a line of a file the target holds and "
             "never the row's own sink — a guard that stops the attack on every path and target, at its `file:line`; a "
             "dependency's at the line of its code that shows it, never a version alone; operator self-harm or a test-only "
             "caller at the line that shows it, such as the entry point the operator runs: "
             + ", ".join(f"`{v_}`" for v_ in bare54[:4]) + (" …" if len(bare54) > 4 else "")
             + " — its line reads `withdrawn: <worker record> — Step 6: <guard file:line> <one line>`, or the record is re-judged "
             "as the rest of Step 6 gives") if bare54 else None
    emit("withdrawn guards", f"{len(bare54)} Step 6 withdrawals citing no file:line (of {len(step6_54)})", None, not bare54, fix54)

    # 55. adversarial reviews — on a plan the Review fan-out applies to, every row Step 6 judges takes its verdict cell
    # and its block's `Adversarial:` line from its review record, word for word; a row of a batch recorded `review not
    # run:`, or one no batch holds, reads `not reviewed`, and the Executive Summary names how many
    if review_on:
        d55, ok55, fx55 = review_item55(target, cache, plan, skills, table_rows, block_id, wd_lines, body_text)
        emit("adversarial reviews", d55, None, ok55, fx55)
        m22 = re.search(r"rows no batch holds (\d+)", d55)
        uncut22 = review_uncut22(cache, plan, int(m22.group(1)) if m22 else 0)

    # 28. previous run residual — STEP 1 preserved the previous plan as previous-run-<started>/scan-plan.md and recorded its
    # last `recheck: mismatches` line as `previous run residual: <n> — <items>` (or `none` on a run with no earlier plan)
    prev_plan_path = cache / f"previous-run-{started}" / "scan-plan.md" if started else None
    prev_plan = read(prev_plan_path) if prev_plan_path else ""
    # an empty previous-run directory is no earlier run: only one holding something (moved worker files) proves a plan was left behind
    try:
        prev_dir_exists = bool(prev_plan_path and prev_plan_path.parent.is_dir() and any(prev_plan_path.parent.iterdir()))
    except OSError:
        prev_dir_exists = False
    # the cache is an earlier run's (item 16's reading): its plan existed, so a copy of it must stand in previous-run-<started>/
    prev_dir_exists = prev_dir_exists or prior_run
    # a copy is the previous plan as it stood: its own `started:` earlier than this run's, and — when that run's report was
    # written — more than the at-dispatch copy it took (a plan copied at dispatch holds no line the run wrote after it)
    # a plan an earlier version of this skill wrote holds none of the rows this flow's STEP 1 writes — no `started:`, no
    # `workers dispatched:`, no `recheck:` set and no residual row — so it resolved nothing this flow reads: its residual
    # is `none`, and its missing `started:` proves nothing about the copy. A cache holding an earlier stamped run (item
    # 16's at-dispatch copies and previous-run directories) came after that version, so a copy there without those rows
    # is a skeleton, not an earlier version's plan
    legacy28 = bool(prev_plan) and not older_ and not re.search(r"(?m)^(?:started:|workers dispatched:|recheck: mismatches|previous run residual:)", prev_plan)
    copy_fake = None
    if prev_plan and started and not legacy28:
        ps_m = re.search(r"\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2}", row(prev_plan, "started:") or "")
        if not ps_m or ps_m.group(0) >= started:
            copy_fake = f"its `started:` {ps_m.group(0) if ps_m else 'is absent'}{' is not earlier than this run' if ps_m else ''}"
        else:
            ad_ = cache / f"scan-plan.md.at-dispatch-{ps_m.group(0)}"
            try:
                rep_after = any(m_.group(0) > ps_m.group(0) and m_.group(0) < started for q_ in report_files(target) for m_ in [re.search(r"\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2}", q_.name)] if m_)
            except OSError:
                rep_after = False
            if rep_after and ad_.exists() and read(ad_) == prev_plan:
                copy_fake = "it is that run's at-dispatch copy, though the run went on to write its report"
    # the command suffix is cut before parsing: `recheck: mismatches 0 — python3 …` has no items, and a lazy group once took the command as one
    last_mm = [m for m in (re.match(r"^recheck: mismatches (\d+)(?: — (.*))?$", l.split(" — python3", 1)[0].rstrip()) for l in prev_plan.splitlines() if l.startswith("recheck: mismatches ")) if m]
    last_mm = [(m.group(1), m.group(2)) for m in last_mm]
    has_mm_line = any(l.startswith("recheck: mismatches ") for l in prev_plan.splitlines())
    if last_mm:
        n_res, items_res = int(last_mm[-1][0]), {s.strip() for s in (last_mm[-1][1] or "").split(",") if s.strip()}
        expected_res = f"{n_res}" + (f" — {', '.join(sorted(items_res))}" if items_res else "")
    else:
        # a previous run that ended before its recheck set (stopped, killed, crashed) resolved nothing: its own
        # `previous run residual:` row is what this run inherits, so the copy's row is the expectation when it has no recheck line
        n_res, items_res = None, set()
        expected_res = ("copy present, recheck line unreadable" if has_mm_line else "copy present, no recheck set and no residual row") if prev_plan else (("copy absent" + (f" — the cache holds an earlier run's files ({'from ' + prev_stamp if prev_stamp else str(len(old_files)) + ' older than started:'}), so its plan was overwritten, not copied to previous-run-{started}/" if prior_run else "")) if prev_dir_exists else "none")
    # from 2.30.9 a STEP 1 row written wrong is corrected as STEP 1 rows are, by a ` → corrected <value>` append: read here
    # and in the copy this run inherits from, as item (16) reads its row
    wv28r = re.search(r"llm-sast-scanner-full-scan-loop v(\d+)\.(\d+)\.(\d+)", row(plan, "wrapper:") or "")
    res_fix28 = bool(wv28r) and tuple(int(x_) for x_ in wv28r.groups()) >= RESIDUAL_FROM
    read28 = (lambda t_, n_: (corrected_str(t_, n_) if row(t_, n_) is not None else None)) if res_fix28 else row
    inherited = read28(prev_plan, "previous run residual:") if (prev_plan and not last_mm and not has_mm_line) else None
    if legacy28:
        expected_res = "none (an earlier version's plan: no recheck set, no residual row)"
    row_res = read28(plan, "previous run residual:")
    res_parse, items_of = residual_parse, residual_items
    rm = res_parse(row_res)
    if last_mm:
        res_ok = bool(rm) and rm[0] == n_res and items_of(rm[1]) == items_res
    elif inherited is not None:
        im = res_parse(inherited)
        if im:
            n_inh, items_inh = im[0], items_of(im[1])
            expected_res = f"{n_inh}" + (f" — {', '.join(sorted(items_inh))}" if items_inh else "") + " (inherited: the copy has no recheck set)"
            res_ok = bool(rm) and rm[0] == n_inh and items_of(rm[1]) == items_inh
        else:
            expected_res = f"{inherited} (inherited: the copy has no recheck set)"
            res_ok = (row_res or "").strip().lower().split()[:1] == inherited.strip().lower().split()[:1]  # the word itself, decoration aside
    elif legacy28:
        res_ok = re.match(r"^none\b", (row_res or "").strip().lower()) is not None  # `0 — none` would claim a set it never recorded
    elif prev_plan or prev_dir_exists:
        res_ok = False  # an earlier plan existed and its residual could not be read: the copy is missing, or its recheck line does not parse
    else:
        res_ok = re.match(r"^none\b", (row_res or "").strip().lower()) is not None  # `none`, or `none — no earlier plan`
    # `stale worker files moved: <n>` counts the worker files the previous-run directory holds: one STEP 1 wrote `0` and
    # left the earlier run's files where this run's workers would write
    stale_v = corrected(plan, "stale worker files moved:")  # a row above `workers dispatched:` is corrected by appending
    try:
        stale_dir = len(list(prev_plan_path.parent.glob("deep-*-results.md"))) if prev_plan_path and prev_plan_path.parent.is_dir() else 0
    except OSError:
        stale_dir = 0
    # an earlier file still where this run's workers write: never moved (a completed run's workers overwrote theirs)
    stale_left = sorted(q_.name for q_ in old_files if q_.name.startswith("deep-") and q_.parent == cache) if prior_run else []
    # from 2.30.10 the earlier run's work in this run's previous-run directory needs the row too, as STEP 1's command reads it
    wv28s = re.search(r"llm-sast-scanner-full-scan-loop v(\d+)\.(\d+)\.(\d+)", row(plan, "wrapper:") or "")
    prior28 = prior_run or (bool(wv28s) and tuple(int(x_) for x_ in wv28s.groups()) >= STALE_FROM and bool(prev_plan_path)
                            and earlier_in_copy_dir(prev_plan_path.parent))
    stale_ok = (not prior28 or (stale_v is not None and stale_v == stale_dir)) and not stale_left
    if copy_fake:
        res_ok = False
    # D1 keeps architecture-threat-model.md across a re-scan at an unchanged commit; in this flow STEP 1 writes it anew
    # when the previous plan's `wrapper:` row differs from this run's (or it holds none), its entry points read under
    # rules the new version changed — one run built its entry list from such a kept model and missed a listed kind
    tm28 = None
    tm_p28 = cache / "architecture-threat-model.md"
    # the rule holds from the wrapper version that wrote it: a run whose plan names an earlier version kept the model rightly
    v28_ = re.search(r"v(\d+)\.(\d+)\.(\d+)", row(plan, "wrapper:") or "")
    rule28 = bool(v28_) and tuple(int(x_) for x_ in v28_.groups()) >= (2, 26, 11)
    if rule28 and prev_plan and not copy_fake and st_ts16 is not None and tm_p28.exists():
        pw_, tw_ = (row(prev_plan, "wrapper:") or "").strip(), (row(plan, "wrapper:") or "").strip()
        if pw_ != tw_:
            t_ = mtime_of(tm_p28)
            if t_ is not None and t_ < st_ts16:
                tm28 = (pw_ or "none", tw_ or "none")
    hint28 = [x_ for x_ in (
        f"the previous run's plan is copied as it stands to previous-run-{started}/scan-plan.md before this plan is written, and its last `recheck: mismatches` line becomes `previous run residual:`" if (prior_run and not prev_plan) else "",
        f"the copy in previous-run-{started}/ is not the previous plan as it stood — {copy_fake}" if copy_fake else "",
        f"`stale worker files moved: <n>` counts the earlier worker files moved into previous-run-{started}/ — every `deep-*-results.md` older than `started:`" + (f", {len(stale_left)} still in the cache (first `{stale_left[0]}`)" if stale_left else f", {stale_dir} there") if not stale_ok else "",
        ("a copy an earlier version of this skill wrote — no `started:`, `workers dispatched:`, recheck set or residual row — gives `previous run residual: none`" if legacy28 else f"`previous run residual:` reads the copy's last `recheck: mismatches` line: `{expected_res}`" + (" — a row written wrong is corrected by appending ` → corrected <value> at <date +%Y-%m-%d_%H-%M-%S>` to the end of its line" if res_fix28 else "")) if (not res_ok and prev_plan and not copy_fake) else "",
        f"the skill version changed since `architecture-threat-model.md` was written (`{tm28[0]}` → `{tm28[1]}`): STEP 1 writes it anew and derives the entry list from the code" if tm28 else "") if x_]
    emit("previous run residual", expected_res + (f" | copy not the previous plan: {copy_fake}" if copy_fake else "") + (" | threat model kept across a version change" if tm28 else "") + (f" | stale worker files moved {stale_v if stale_v is not None else 'absent'}, {stale_dir} in previous-run-{started}/" if prior28 else "") + (f" | earlier worker files left in the cache {len(stale_left)}" if stale_left else ""),
         row_res if row_res is not None else "absent", res_ok and stale_ok and not tm28,
         None if (res_ok and stale_ok and not tm28) or not hint28 else "a STEP 1 line: " + "; ".join(hint28))

    # 29. uncovered partitions — roster pairs whose worker file is absent or does not end with a complete sentinel, against the
    # plan's `worker not run:` lines and the report's `uncovered:` lines; no pair may hold more dispatch lines than the
    # attempt cap: five from CAP_FROM on, three before
    SENT_RX = re.compile(r"^<!-- LLM-SAST-COMPLETE lens=([a-z-]+) partition=(p\d+) files=([\d,]+)/([\d,]+) lines=([\d,]+)/([\d,]+) passes=(\d+)[^\n]*-->\s*$")
    def num(s: str) -> int:
        return int(s.replace(",", ""))
    text_by_name = {p.name: t for p, t in worker_text.items()}
    pairs29 = sorted(set(all_pairs) or {pr for pr, _, _ in dispatch})
    def complete(pair: str) -> bool:
        lens, part = pair.split("/", 1)
        text = text_by_name.get(f"deep-{lens}-{part}-results.md")
        if text is None:
            return False
        tail = [l for l in text.splitlines() if l.strip()]
        m = SENT_RX.match(tail[-1].strip()) if tail else None
        return bool(m) and m.group(1) == lens and m.group(2) == part and num(m.group(3)) >= num(m.group(4)) and num(m.group(5)) >= num(m.group(6)) and int(m.group(7)) > 0
    # a complete sentinel is not a passed gate: the pair's LAST `gate:` line may still fail on header, pinning, phrase, paths,
    # headings, references or copied, and the cap records that pair `worker not run:` just the same
    GATE_RX = GATE_LINE_RX
    last_gate = {m.group(1): m for m in GATE_RX.finditer(plan)}
    def gate_failed(pair: str) -> bool:
        m = last_gate.get(pair)
        if not m:
            return False  # no parseable gate line: the sentinel check alone decides
        return gate_line_passes(m.group(0)) is False  # `0/0` paths on a file with records is a fail, as the gate rule states
    sentinel_short = [pr for pr in pairs29 if not complete(pr)]
    gate_fails = [pr for pr in pairs29 if gate_failed(pr)]
    unfinished = sorted(set(sentinel_short) | set(gate_fails))
    not_run = not_run_pairs  # read once, above item 21, where a not-run pair also resets the streak
    uncovered_rep = sorted(set(re.findall(r"^(?:[-*] )?uncovered: ([a-z-]+/p\d+)", report, re.M)))
    attempts = Counter(pr for pr, _, _ in dispatch)
    cap29 = attempt_cap(plan)
    over_cap = sorted(pr for pr, n in attempts.items() if n > cap29)
    # a recorded gate line is the file as it was gated: one worker rewrote its file after its sentinel and its gate,
    # dropping records, and every item read the new file while the plan held the old verdict's line
    _, now29_l = gate_lines(target, cache, plan, skills, "all", with_copied=False) if skills else (True, [])
    now29 = {m_.group(1): m_.group(0) for m_ in (GATE_LINE_RX.match(l_) for l_ in now29_l) if m_}
    # a pair recorded `worker not run:` is uncovered whatever its file holds: its line is not read against the file
    stale29 = [(pr, gate_line_diff(last_gate[pr].group(0), now29[pr])) for pr in pairs29 if pr in last_gate and pr in now29 and pr not in not_run]
    stale29 = [(pr, d_) for pr, d_ in stale29 if d_]
    # whose change: the session's STEP 2 checks every gate line field by field before the writer starts, so a file that
    # changed after the writer's prompt was written changed under the writer or a repair, never the session's line
    wp_m = (cache / "writer-prompt.md").stat().st_mtime if (cache / "writer-prompt.md").is_file() else None
    def _m29(pr: str) -> float:
        try:
            return (cache / f"deep-{pr.split('/')[0]}-{pr.split('/')[1]}-results.md").stat().st_mtime
        except OSError:
            return 0.0
    stale_post = [(pr, d_) for pr, d_ in stale29 if wp_m is not None and _m29(pr) > wp_m + 1]
    stale_pre = [x for x in stale29 if x not in stale_post]
    unc_ok = unfinished == not_run == uncovered_rep and not over_cap and not stale29
    if not unc_ok and uncovered_rep == not_run and not stale_post:
        PLAN_ONLY.add("uncovered partitions")  # the report repeats the plan: what differs is the session's record
    emit("uncovered partitions",
         f"{len(unfinished)}" + (f" — {', '.join(unfinished)}" if unfinished else "") + f" (sentinel short {len(sentinel_short)}, gate failed {len(gate_fails)})" + f" | attempts over cap {len(over_cap)}" + (f" ({', '.join(f'{pr} {attempts[pr]}' for pr in over_cap)} of at most {cap29})" if over_cap else ""),
         f"worker not run {len(not_run)}" + (f" — {', '.join(f'{pr} ({attempts.get(pr, 0)} attempts)' for pr in not_run)}" if not_run else "") + f" | report uncovered {len(uncovered_rep)}" + f" | recorded gate lines off the file {len(stale29)}",
         unc_ok, "; ".join(x_ for x_ in (
             ("a worker file changed after its sentinel and its gate, before the writer started, and its recorded line was not read again — a STEP 2 line the writer leaves as it stands and names in its final message, the file's last change never gated: "
              + "; ".join(f"{pr} ({', '.join(d_)})" for pr, d_ in stale_pre[:4]) + (" …" if len(stale_pre) > 4 else "")) if stale_pre else "",
             ("a worker file changed after the writer's prompt was written — the writer and a repair read the worker files and never write them: "
              + "; ".join(f"{pr} ({', '.join(d_)})" for pr, d_ in stale_post[:4]) + (" …" if len(stale_post) > 4 else "") + " — the report is read from a file no gate read") if stale_post else "") if x_) or None)

    # 30. report name: its timestamp is the moment the report was written — never before the run's start, never after the
    # file it names. One writer named its report for a later time than it wrote it and said so; no line caught it.
    if report_name:
        import datetime
        m_ts = re.search(r"sast_report-(\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2})\.md$", report_name)
        rp = target / report_name
        st_m = re.search(r"\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2}", row(plan, "started:") or "")
        if not m_ts and rp.exists():
            st_n = rp.stat()
            born = getattr(st_n, "st_birthtime", None) or st_n.st_mtime
            users_n = bool(st_m) and datetime.datetime.fromtimestamp(born).strftime("%Y-%m-%d_%H-%M-%S") < st_m.group(0)
            emit("report name", f"{report_name} | no `sast_report-<date +%Y-%m-%d_%H-%M-%S>.md` timestamp in the name" + (" | a file from before this run" if users_n else ""), None, False,
                 "the `report:` row names a file from before this run's start: that file belongs to the user and is never renamed, rewritten or deleted — this run's report is written under a fresh `date +%Y-%m-%d_%H-%M-%S` name and that name appended as a new `report:` row" if users_n
                 else "rename the report to `<repo>_sast_report-` (the repository-name prefix STEP 3 names it with) and a fresh `date +%Y-%m-%d_%H-%M-%S` output, and append that name to `.llm-sast-scanner-cache/scan-plan.md` as a new `report:` row")
        if m_ts and rp.exists():
            stamp = lambda s: datetime.datetime.strptime(s, "%Y-%m-%d_%H-%M-%S").timestamp()
            # the file's last write, or its rename: `mv` keeps the write time and moves the change time, so a report
            # renamed to a fresh `date` output is read at the moment of its rename, and an invented later name at neither
            st_r = rp.stat()
            ts, wrote = stamp(m_ts.group(1)), max(st_r.st_mtime, st_r.st_ctime)
            later = ts > wrote + 1
            before = bool(st_m) and ts < stamp(st_m.group(0))
            # ownership by the file's creation, never its change time: a tag, a touch or an index write moves ctime on the
            # user's own old report; a rename keeps the creation time (st_birthtime; mtime where the platform has none)
            created = getattr(st_r, "st_birthtime", None) or st_r.st_mtime
            users = bool(st_m) and created < stamp(st_m.group(0))  # the file itself predates the run: an earlier run's report
            emit("report name", f"{m_ts.group(1)} | started {st_m.group(0) if st_m else 'absent'} | file written or renamed {datetime.datetime.fromtimestamp(wrote).strftime('%Y-%m-%d_%H-%M-%S')} | "
                 + ("a file from before this run" if users else "LATER than the file it names" if later else "BEFORE the run's start" if before else "in order"), None, not later and not before and not users,
                 "rename the report to a fresh `date +%Y-%m-%d_%H-%M-%S` output and append that name to `.llm-sast-scanner-cache/scan-plan.md` as a new `report:` row — a report's name is the moment it is written, never a chosen time" if not users else
                 "the `report:` row names a report from before this run's start: that file belongs to the user and is never renamed, rewritten or deleted — this run's report is written under a fresh `date +%Y-%m-%d_%H-%M-%S` name and that name appended as a new `report:` row")
        # the prefix: a plan whose STEP 1 recorded the repository's name (`repo:`) names this run's report with it; a plan
        # without the row is an earlier version's run and reads nothing here, and an earlier run's report keeps its name
        repo30 = plan_repo(plan)
        if repo30 is not None and rp.exists():
            st_p = rp.stat()
            created_p = getattr(st_p, "st_birthtime", None) or st_p.st_mtime
            earlier_p = bool(st_m) and created_p < datetime.datetime.strptime(st_m.group(0), "%Y-%m-%d_%H-%M-%S").timestamp()
            if not earlier_p and not REPO_VALUE_RX.match(repo30):
                emit("report prefix", f"{report_name} | repo row `{repo30}` is no repository name", None, False, REPO_FIX)
            elif not earlier_p:
                ok_p = report_name.startswith(f"{repo30}_sast_report-")
                emit("report prefix", f"{report_name} | repo {repo30} | " + ("prefixed" if ok_p else f"NOT `{repo30}_sast_report-`"), None, ok_p,
                     f"rename the report once to `{repo30}_sast_report-` and a fresh `date +%Y-%m-%d_%H-%M-%S` output and append that "
                     "name to `.llm-sast-scanner-cache/scan-plan.md` as a new `report:` row — the plan's `repo:` row is the report's prefix")
    # the run's one report: a second report this run wrote beside the one its last `report:` row names (never with --report,
    # which names a report the plan may not, and never an earlier run's report)
    if report_name and not args.report:
        sr30 = second_reports(target, plan, report_name)
        if sr30 is not None:
            emit("second report", sr30[0], None, sr30[1], sr30[2])
    # recorded sets — a reading, not an item: each `recheck: mismatches` line in the plan closes a full set; a lone one is a subagent's own run
    # appended where only the session records (a reading, not a mismatch: a plan line is never removed)
    sets, lone = count_sets(read_raw(cache / "scan-plan.md"))
    STEP12 = {"script sha256", "ledger rows at start", "checks", "step 1 rows unchanged", "dispatch copy time", "wave rosters", "previous run residual"}
    if MISMATCHES and all(m_ in STEP12 or m_ in PLAN_ONLY for m_ in MISMATCHES):
        # a reading, not an item: these lines are the session's STEP 1 and STEP 2 record, which no writer or repair changes
        LINES.append(f"recheck: repair none — every mismatch reads a STEP 1 or STEP 2 line ({', '.join(MISMATCHES)}), which the writer and a repair leave standing — {CMD}")
    LINES.append(f"recheck: recorded sets {sets - len(lone)} | lone mismatches lines {len(lone)}"
                 + (f" (plan line {', '.join(map(str, lone))} — a subagent's own run appended; a set enters the plan only when the session records it)" if lone else "") + f" — {CMD}")

    if uncut22:
        # a reading, not an item: item (55) carries the mismatch; this line names the step that clears it, last, where the
        # session reads
        LINES.append(f"recheck: review uncut {uncut22} — rows Step 6 judges that no batch holds: the session, never a writer "
                     "or a repair, runs `python3 .llm-sast-scanner-cache/recheck.py --review-pending cut` now, starts each "
                     f"prompt it names, then the writer with `send part B:` — {CMD}")
    LINES.append(f"recheck: mismatches {len(MISMATCHES)}" + (f" — {', '.join(MISMATCHES)}" if MISMATCHES else "") + f" — {CMD}")
    put_set(LINES)
    return 1 if MISMATCHES else 0


def run() -> int:
    """main() with a guaranteed tail: an item that raises becomes a `recheck: script error` line — itself a mismatch — followed
    by the `recheck: mismatches` line, so one broken item never hides the others or leaves a set without its last line."""
    try:
        return main()
    except Exception as exc:  # noqa: BLE001 — every failure must surface as a recheck line
        import traceback
        tb = traceback.extract_tb(exc.__traceback__)
        own = [fr for fr in tb if os.path.abspath(fr.filename) == os.path.abspath(__file__)]
        where = f"line {(own or tb)[-1].lineno}" if tb else "unknown line"
        mode = next((a for a in sys.argv[1:] if a.split("=")[0] in ("--gate", "--contracts", "--roster", "--prompt", "--paths", "--checks", "--ledger-start", "--duplicates", "--merge-identity", "--needs-context", "--step2a", "--ledger-slice", "--overlaps")), None)
        if mode:
            # a STEP 1 or STEP 2 command checks no report: its failure is its own error line, never a report mismatch
            print(f"{mode.split('=')[0][2:]}: error — script error {type(exc).__name__}: {str(exc)[:160]} at {where}; nothing checked")
            return 2
        last = LINES[-1].split(" — ")[0][len("recheck: "):][:60] if LINES else "none"  # the whole last line up to its command
        LINES.append(f"recheck: script error {type(exc).__name__}: {str(exc)[:160]} at {where}, after item `{last}` — {CMD}")
        MISMATCHES.append("script error")
        LINES.append(f"recheck: mismatches {len(MISMATCHES)} — {', '.join(MISMATCHES)} — {CMD}")
        put_set(LINES)
        return 1


if __name__ == "__main__":
    sys.exit(run())
