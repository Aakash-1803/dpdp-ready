"""Terminal, JSON and HTML output."""
import html
import json
import os
import sys
from collections import Counter
from datetime import date

from . import __version__
from .checks import grade

DISCLAIMER = ("dpdp-ready is a static-analysis helper. It finds likely gaps from code patterns and "
              "can miss things or flag false positives. It is not legal advice.")

_C = {"critical": "\033[1;97;41m", "high": "\033[1;31m", "medium": "\033[1;33m", "low": "\033[36m",
      "dim": "\033[2m", "b": "\033[1m", "g": "\033[1;32m", "r": "\033[0m"}


def _c(key, text, color):
    return f"{_C[key]}{text}{_C['r']}" if color else text


def terminal(facts, findings, sc, color=None, verbose=False, ignored=()):
    if color is None:
        color = sys.stdout.isatty() and not os.environ.get("NO_COLOR")
    out = []
    p = out.append
    p(_c("b", f"\ndpdp-ready {__version__}", color) + _c("dim", f"  scanning {facts.root}", color))
    p(_c("dim", f"{facts.files_scanned} files · {facts.all_fields} schema fields · "
                f"{len(facts.fields)} personal-data fields · stack: {', '.join(sorted(facts.stack)) or 'unknown'}", color))
    p("")
    if facts.fields:
        p(_c("b", "Personal data found", color))
        by = Counter((f.label, f.sensitivity) for f in facts.fields)
        for (label, sens), n in sorted(by.items(), key=lambda x: ("high", "medium", "low").index(x[0][1])):
            p(f"  {'●' if sens == 'high' else '○'} {label:<24} {n:>3} field{'s' if n > 1 else ''}"
              + _c("dim", f"   {sens}", color))
        p("")
    counts = Counter(f.severity for f in findings)
    p(_c("b", f"Findings ({len(findings)})", color) + "  " + "  ".join(
        _c(s, f"{counts[s]} {s}", color) for s in ("critical", "high", "medium", "low") if counts[s]))
    for f in findings:
        tag = _c(f.severity, f" {f.severity.upper():<8} ", color)
        p(f"\n{tag} {_c('b', f.title, color)}  " + _c("dim", f.id, color))
        p(_c("dim", f"  {f.section}", color))
        ev = f.evidence if verbose else f.evidence[:4]
        for e in ev:
            if e:
                p(f"    → {e}")
        if not verbose and len(f.evidence) > 4:
            p(_c("dim", f"    … {len(f.evidence) - 4} more (use --verbose or the HTML report)", color))
        p(f"  Fix: {f.fix}")
    if ignored:
        p("\n" + _c("b", f"Ignored ({len(ignored)})", color) + _c("dim", "  via .dpdpignore, not counted in the score", color))
        for f, r in ignored:
            p(_c("dim", f"  {f.id:<12} {f.title}", color) + (f"\n    reason: {r}" if r else _c("medium", "\n    no reason given", color)))
    p("")
    col = "g" if sc >= 85 else "medium" if sc >= 60 else "high"
    p(_c("b", "DPDP readiness: ", color) + _c(col, f"{sc}/100 · {grade(sc)}", color))
    p(_c("dim", DISCLAIMER, color))
    return "\n".join(out)


def to_dict(facts, findings, sc, ignored=()):
    return {
        "tool": "dpdp-ready", "version": __version__, "date": date.today().isoformat(),
        # Only the folder name: a full local path (with the user's name) should not end up in shared reports.
        "project": os.path.basename(facts.root.rstrip("/\\")) or facts.root, "score": sc, "grade": grade(sc),
        "summary": {"files": facts.files_scanned, "schema_fields": facts.all_fields,
                    "personal_data_fields": len(facts.fields), "stack": sorted(facts.stack)},
        "personal_data": [{"field": f"{f.model}.{f.name}", "category": f.category, "label": f.label,
                           "sensitivity": f.sensitivity, "protected": f.protected,
                           "location": f"{f.file}:{f.line}"} for f in facts.fields],
        "third_parties": facts.third_parties,
        "findings": [f.__dict__ for f in findings],
        "ignored": [{"id": f.id, "severity": f.severity, "title": f.title, "reason": r} for f, r in ignored],
        "disclaimer": DISCLAIMER,
    }


def to_json(facts, findings, sc, ignored=()):
    return json.dumps(to_dict(facts, findings, sc, ignored), indent=2, ensure_ascii=False)


SEV_COL = {"critical": "#F0506E", "high": "#FF7A45", "medium": "#F5B83D", "low": "#5AA9FF"}


def to_html(facts, findings, sc, ignored=()):
    e = html.escape
    d = to_dict(facts, findings, sc, ignored)
    counts = Counter(f.severity for f in findings)
    ring = SEV_COL["low"] if sc >= 85 else SEV_COL["medium"] if sc >= 60 else SEV_COL["critical"]
    by_cat = Counter((f.label, f.sensitivity) for f in facts.fields)
    chips = "".join(
        f'<span class="chip {s}">{e(l)} <b>{n}</b></span>'
        for (l, s), n in sorted(by_cat.items(), key=lambda x: ("high", "medium", "low").index(x[0][1])))
    rows = "".join(
        f"<tr><td><code>{e(f.model)}.{e(f.name)}</code></td><td>{e(f.label)}</td>"
        f'<td><span class="dot {f.sensitivity}"></span>{f.sensitivity}</td>'
        f"<td>{'✓' if f.protected else '—'}</td><td class=loc>{e(f.file)}:{f.line}</td></tr>"
        for f in facts.fields)
    cards = []
    for f in findings:
        ev = "".join(f"<li><code>{e(x)}</code></li>" for x in f.evidence if x)
        cards.append(f"""
<article class="finding" style="--c:{SEV_COL[f.severity]}">
  <header><span class="sev">{f.severity}</span><h3>{e(f.title)}</h3><span class="id">{f.id}</span></header>
  <p class="sec">{e(f.section)}</p>
  <p>{e(f.why)}</p>
  {'<ul class="ev">' + ev + '</ul>' if ev else ''}
  <p class="fix"><b>Fix</b> {e(f.fix)}</p>
  <p class="pen">Maximum penalty band: {e(f.penalty)}</p>
</article>""")
    tp = "".join(f"<li>{e(k)} <span class=loc>{e(v)}</span></li>" for k, v in sorted(facts.third_parties.items()))
    ign = "".join(f"<li><span class=id>{f.id}</span> {e(f.title)}<br><span class=meta>Reason: {e(r) or 'none given'}</span></li>"
                  for f, r in ignored)
    pills = "".join(f'<span class="pill" style="--c:{SEV_COL[s]}">{counts[s]} {s}</span>'
                    for s in ("critical", "high", "medium", "low") if counts[s])
    name = d["project"]
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>DPDP readiness · {e(name)}</title>
<style>
:root{{--bg:#090D18;--card:#0F1526;--line:#222C47;--fg:#ECEFF7;--mut:#8C97B4}}
*{{box-sizing:border-box;scrollbar-width:thin;scrollbar-color:#2E3A5C transparent}}html{{color-scheme:dark}}body{{margin:0;font:15px/1.55 Inter,system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:var(--bg);color:var(--fg)}}
.wrap{{max-width:1040px;margin:0 auto;padding:40px 24px 80px}}
.top{{display:flex;gap:32px;align-items:center;flex-wrap:wrap;border-bottom:1px solid var(--line);padding-bottom:28px}}
.ring{{--p:{sc};width:150px;height:150px;border-radius:50%;background:conic-gradient({ring} calc(var(--p)*1%),#1C2540 0);display:grid;place-items:center;flex:none}}
.ring>div{{width:122px;height:122px;border-radius:50%;background:var(--bg);display:grid;place-items:center;text-align:center}}
.ring b{{font-size:40px;line-height:1}}.ring span{{font-size:12px;color:var(--mut)}}
h1{{margin:0 0 6px;font-size:28px;letter-spacing:-.02em}}h2{{margin:40px 0 14px;font-size:19px}}
.meta{{color:var(--mut);font-size:14px}}.pill{{display:inline-block;margin:10px 8px 0 0;padding:4px 10px;border-radius:99px;border:1px solid var(--c);color:var(--c);font-weight:600;font-size:13px}}
.chip{{display:inline-block;margin:0 8px 8px 0;padding:6px 12px;border-radius:8px;background:var(--card);border:1px solid var(--line);font-size:14px}}
.chip.high{{border-color:#5A2236}}.chip b{{margin-left:6px}}
table{{width:100%;border-collapse:collapse;background:var(--card);border-radius:12px;overflow:hidden;font-size:14px}}
th,td{{text-align:left;padding:9px 12px;border-bottom:1px solid var(--line)}}th{{color:var(--mut);font-weight:600;font-size:12px;text-transform:uppercase;letter-spacing:.04em}}
.loc{{color:var(--mut);font-family:ui-monospace,monospace;font-size:12px}}code{{font-family:ui-monospace,SFMono-Regular,monospace;font-size:13px}}
.dot{{display:inline-block;width:8px;height:8px;border-radius:50%;margin-right:6px}}.dot.high{{background:#F0506E}}.dot.medium{{background:#F5B83D}}.dot.low{{background:#5AA9FF}}
.finding{{background:var(--card);border:1px solid var(--line);border-left:4px solid var(--c);border-radius:12px;padding:18px 20px;margin:0 0 14px}}
.finding header{{display:flex;gap:12px;align-items:center;flex-wrap:wrap}}.finding h3{{margin:0;font-size:17px;flex:1}}
.sev{{background:var(--c);color:#090D18;font-weight:700;font-size:11px;text-transform:uppercase;padding:3px 8px;border-radius:6px}}
.id{{color:var(--mut);font-size:12px;font-family:ui-monospace,monospace}}.sec{{color:var(--c);margin:6px 0 4px;font-weight:600;font-size:14px}}
.ev{{margin:8px 0;padding-left:18px;color:var(--mut)}}.fix{{background:#151D33;border-radius:8px;padding:10px 12px}}.fix b{{color:#3DD68C;margin-right:6px}}
.pen{{color:var(--mut);font-size:13px;margin:8px 0 0}}ul.tp li{{margin:4px 0}}
@media(max-width:600px){{.loc{{display:none}}h1{{font-size:22px}}td,th{{padding:8px}}}}
footer{{margin-top:44px;color:var(--mut);font-size:13px;border-top:1px solid var(--line);padding-top:16px}}
</style></head><body><div class="wrap">
<section class="top">
  <div class="ring"><div><p style="margin:0"><b>{sc}</b><br><span>out of 100</span></p></div></div>
  <div><h1>DPDP readiness: {e(grade(sc))}</h1>
  <div class="meta">{e(name)} · scanned {d['date']} · {facts.files_scanned} files · {len(facts.fields)} personal-data fields · stack: {e(', '.join(sorted(facts.stack)) or 'unknown')}</div>
  <div>{pills}</div></div>
</section>
<h2>Personal data in this project</h2>
<div>{chips or '<p class=meta>No personal-data fields detected.</p>'}</div>
{('<div style="overflow-x:auto"><table><tr><th>Field</th><th>Type</th><th>Sensitivity</th><th>Protected</th><th>Location</th></tr>' + rows + '</table></div>') if rows else ''}
<h2>Findings</h2>
{''.join(cards) or '<p class=meta>No findings.</p>'}
{('<h2>Ignored findings</h2><p class=meta>Reviewed by the team and accepted in .dpdpignore; not counted in the score.</p><ul class="tp">' + ign + '</ul>') if ign else ''}
{('<h2>Third parties receiving data</h2><ul class="tp">' + tp + '</ul>') if tp else ''}
<footer>Generated by dpdp-ready {__version__}. Sections refer to the Digital Personal Data Protection Act, 2023 (No. 22 of 2023); penalty bands are the maximums in its Schedule. {e(DISCLAIMER)}</footer>
</div></body></html>"""


def to_markdown(facts, findings, sc, max_evidence=3, ignored=()):
    """Compact report for PR comments and GitHub job summaries."""
    counts = Counter(f.severity for f in findings)
    icon = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🔵"}
    lines = [f"### DPDP readiness: **{sc}/100** · {grade(sc)}", "",
             " · ".join(f"{icon[s]} {counts[s]} {s}" for s in ("critical", "high", "medium", "low") if counts[s])
             or "No findings 🎉", "",
             f"{len(facts.fields)} personal-data fields in {facts.files_scanned} files.", ""]
    if findings:
        lines += ["| | Finding | DPDP Act |", "|---|---|---|"]
        for f in findings:
            lines.append(f"| {icon[f.severity]} | **{f.title}** `{f.id}` | {f.section.split(':')[0]} |")
        lines.append("")
        lines.append("<details><summary>Evidence and fixes</summary>\n")
        for f in findings:
            lines.append(f"**{icon[f.severity]} {f.title}**  ")
            for e in [x for x in f.evidence if x][:max_evidence]:
                lines.append(f"- `{e}`")
            lines.append(f"\nFix: {f.fix}\n")
        lines.append("</details>\n")
    if ignored:
        lines.append(f"<details><summary>{len(ignored)} ignored via .dpdpignore</summary>\n")
        for f, r in ignored:
            lines.append(f"- `{f.id}` {f.title}: {r or '_no reason given_'}")
        lines.append("\n</details>\n")
    lines.append(f"<sub>dpdp-ready {__version__} · {DISCLAIMER}</sub>")
    return "\n".join(lines)
