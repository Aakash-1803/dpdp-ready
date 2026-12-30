import argparse
import sys

from . import __version__, checks, generate, report
from .scanner import scan


def _cmd_scan(a):
    facts = scan(a.path)
    findings = checks.run(facts)
    sc = checks.score(findings)
    if a.json == "-":
        print(report.to_json(facts, findings, sc))
    else:
        print(report.terminal(facts, findings, sc, color=False if a.no_color else None, verbose=a.verbose))
        if a.json:
            open(a.json, "w", encoding="utf-8").write(report.to_json(facts, findings, sc))
            print(f"\nJSON report: {a.json}")
    if a.html:
        open(a.html, "w", encoding="utf-8").write(report.to_html(facts, findings, sc))
        if a.json != "-":
            print(f"HTML report: {a.html}")
    if a.markdown:
        open(a.markdown, "w", encoding="utf-8").write(report.to_markdown(facts, findings, sc))
    if a.fail_under is not None and sc < a.fail_under:
        return 1
    return 0


def _cmd_generate(a):
    if a.what == "notice":
        facts = scan(a.path)
        out = generate.notice(facts, org=a.org, lang=a.lang)
    elif a.what == "consent":
        out = generate.consent(a.dialect)
    else:
        out = generate.erasure(a.framework)
    if a.out:
        open(a.out, "w", encoding="utf-8").write(out)
        print(f"Wrote {a.out}")
    else:
        sys.stdout.write(out)
    return 0


def main(argv=None):
    p = argparse.ArgumentParser(prog="dpdp-ready",
                                description="Find DPDP Act, 2023 gaps in your codebase. Not legal advice.")
    p.add_argument("--version", action="version", version=f"dpdp-ready {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="scan a project")
    s.add_argument("path", nargs="?", default=".")
    s.add_argument("--html", metavar="FILE", help="write an HTML report")
    s.add_argument("--json", metavar="FILE", help="write a JSON report ('-' for stdout)")
    s.add_argument("--markdown", metavar="FILE", help="write a Markdown summary (for PR comments)")
    s.add_argument("--fail-under", type=int, metavar="SCORE", help="exit 1 if the score is below SCORE (for CI)")
    s.add_argument("--verbose", "-v", action="store_true", help="show all evidence")
    s.add_argument("--no-color", action="store_true")
    s.set_defaults(func=_cmd_scan)

    g = sub.add_parser("generate", help="generate a notice, consent schema or erasure endpoint")
    g.add_argument("what", choices=["notice", "consent", "erasure"])
    g.add_argument("path", nargs="?", default=".", help="project to read data categories from (notice)")
    g.add_argument("--lang", choices=["en", "hi"], default="en")
    g.add_argument("--org", default="[Company name]")
    g.add_argument("--dialect", choices=["prisma", "sql"], default="prisma")
    g.add_argument("--framework", choices=["express", "fastapi"], default="express")
    g.add_argument("--out", "-o", metavar="FILE")
    g.set_defaults(func=_cmd_generate)

    a = p.parse_args(argv)
    return a.func(a)
