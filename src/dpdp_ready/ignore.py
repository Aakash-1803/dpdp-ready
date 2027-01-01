"""Reads a .dpdpignore file: findings a team has reviewed and chosen to accept.

Format, one finding per line:

    # comments start with '#'
    DPDP-SEC-02  passwords are bcrypt hashes; the column name is historical

The first word is the finding ID (as shown in every report); the rest of the line
is the reason. Ignored findings don't count against the score, but every report
still lists them with their reason, so nothing is hidden from reviewers.
"""
import os
import re
import sys

FILENAME = ".dpdpignore"
_ID = re.compile(r"^DPDP-[A-Z]+-\d+$")


def load(path):
    """Return {finding_id: reason} from an ignore file. Bad lines are reported on stderr and skipped."""
    rules = {}
    with open(path, encoding="utf-8") as fh:
        for n, line in enumerate(fh, 1):
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            fid, _, reason = line.partition(" ")
            fid = fid.upper()
            if not _ID.match(fid):
                print(f"dpdp-ready: {os.path.basename(path)} line {n}: '{fid}' is not a finding ID "
                      f"(expected something like DPDP-SEC-02), skipped", file=sys.stderr)
                continue
            rules[fid] = reason.strip()
    return rules


def find(root, explicit=None):
    """The ignore file to use: the one given, else <root>/.dpdpignore if it exists, else None."""
    if explicit:
        return explicit
    p = os.path.join(root, FILENAME)
    return p if os.path.isfile(p) else None


def apply(findings, rules):
    """Split findings into (kept, ignored); ignored items are (finding, reason) pairs."""
    kept, ignored = [], []
    for f in findings:
        if f.id in rules:
            ignored.append((f, rules[f.id]))
        else:
            kept.append(f)
    return kept, ignored
