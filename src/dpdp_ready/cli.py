import argparse
import os
import sys

from . import __version__, checks, generate, ignore, report
from .scanner import scan


def _write(path, text):
    """Write a report file; return False (after printing why) if it can't be written."""
    try:
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)
        return True
    except OSError as e:
        print(f"dpdp-ready: could not write {path}: {e.strerror or e}", file=sys.stderr)
        return False


def _cmd_scan(a):
    facts = scan(a.path, exclude=a.exclude)
    findings = checks.run(facts)
    ignored = []
    path = None if a.no_ignore else ignore.find(a.path, a.ignore_file)
    if path:
        try:
            rules = ignore.load(path)
        except OSError as e:
            print(f"dpdp-ready: could not read {path}: {e.strerror or e}", file=sys.stderr)
            return 2
        findings, ignored = ignore.apply(findings, rules)
        for fid in sorted(set(rules) - {f.id for f, _ in ignored}):
            print(f"dpdp-ready: note: {fid} in {os.path.basename(path)} matched no finding "
                  f"(fixed? you can remove that line)", file=sys.stderr)
    sc = checks.score(findings)
    ok = True
    if a.json == "-":
        print(report.to_json(facts, findings, sc, ignored=ignored))
    else:
        print(report.terminal(facts, findings, sc, color=False if a.no_color else None, verbose=a.verbose, ignored=ignored))
        if a.json:
            if _write(a.json, report.to_json(facts, findings, sc, ignored=ignored)):
                print(f"\nJSON report: {a.json}")
            else:
                ok = False
    if a.html:
        if _write(a.html, report.to_html(facts, findings, sc, ignored=ignored)):
            if a.json != "-":
                print(f"HTML report: {a.html}")
        else:
            ok = False
    if a.markdown and not _write(a.markdown, report.to_markdown(facts, findings, sc, ignored=ignored)):
        ok = False
    if not ok:
        return 2
    if a.fail_under is not None and sc < a.fail_under:
        return 1
    if a.fail_on:
        worst = checks.SEV_ORDER.index(a.fail_on)
        if any(checks.SEV_ORDER.index(f.severity) <= worst for f in findings):
            return 1
    return 0


def _cmd_generate(a):
    if a.what == "notice":
        facts = scan(a.path, exclude=a.exclude)
        out = generate.notice(facts, org=a.org, lang=a.lang)
    elif a.what == "consent":
        out = generate.consent(a.dialect)
    else:
        out = generate.erasure(a.framework)
    if a.out:
        if not _write(a.out, out):
            return 2
        print(f"Wrote {a.out}")
    else:
        sys.stdout.write(out)
    return 0


def build_parser():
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
    s.add_argument("--fail-on", choices=checks.SEV_ORDER, metavar="SEVERITY",
                   help="exit 1 if there is a finding of this severity or worse: critical, high, medium, low (for CI)")
    s.add_argument("--exclude", action="append", default=[], metavar="GLOB",
                   help="skip files or folders matching GLOB, e.g. --exclude 'legacy/*' (repeatable)")
    s.add_argument("--ignore-file", metavar="FILE",
                   help="findings to accept, one ID and reason per line (default: .dpdpignore in the scanned folder)")
    s.add_argument("--no-ignore", action="store_true", help="don't read any ignore file; report every finding")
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
    g.add_argument("--exclude", action="append", default=[], metavar="GLOB",
                   help="skip files or folders matching GLOB when reading the project (notice)")
    g.add_argument("--out", "-o", metavar="FILE")
    g.set_defaults(func=_cmd_generate)
    return p


def main(argv=None):
    # Windows consoles and redirected output may not be UTF-8; never crash on '→' or Hindi text.
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")
        except (AttributeError, ValueError):
            pass
    a = build_parser().parse_args(argv)
    try:
        return a.func(a)
    except NotADirectoryError as e:
        print(f"dpdp-ready: {e}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("\ndpdp-ready: cancelled", file=sys.stderr)
        return 130
