# dpdp-ready

[![ci](https://github.com/Aakash-1803/dpdp-ready/actions/workflows/ci.yml/badge.svg)](https://github.com/Aakash-1803/dpdp-ready/actions/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![No dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)](pyproject.toml)
[![Try it in your browser](https://img.shields.io/badge/demo-try%20in%20browser-orange)](https://aakash-1803.github.io/dpdp-ready/#try)

**Find DPDP Act gaps in your codebase before the May 2027 deadline.**

`dpdp-ready` scans your project (database schemas, code, seed data and dependencies) and tells you
where you are likely to break India's Digital Personal Data Protection Act, 2023: which personal data
you hold, what is unprotected, and which obligations (notice, consent, erasure, retention, children,
processors) have no trace in your code. It also generates the first drafts of the fixes.

```
pip install git+https://github.com/Aakash-1803/dpdp-ready
dpdp-ready scan . --html report.html
```

Needs Python 3.10 or newer. No other dependencies. Works on Linux, macOS and Windows.

![dpdp-ready scanning a demo app](docs/demo.gif)

**[Try it in your browser](https://aakash-1803.github.io/dpdp-ready/#try)** (runs locally via Pyodide, nothing is uploaded) ·
**[Sample HTML report](https://aakash-1803.github.io/dpdp-ready/sample-report.html)**

<a href="https://aakash-1803.github.io/dpdp-ready/"><img src="docs/website.png" alt="The dpdp-ready website: headline, install command and an example report card scoring 4 out of 100" width="100%"></a>

<a href="https://aakash-1803.github.io/dpdp-ready/#try"><img src="docs/browser-demo.png" alt="The in-browser demo: pick an example schema, press Scan, and get a readiness score with findings" width="100%"></a>

> Not legal advice. This is a static-analysis helper: it reads code patterns, so it can miss things and
> it can flag false positives. Use it to find work, then have a professional review your compliance.

## Why

Most of the DPDP Act and the DPDP Rules, 2025 apply from **mid-May 2027** (18 months after the Rules were
notified in November 2025). Penalties go up to **₹250 crore** for missing security safeguards.
Every Indian product that stores a name, phone number or address is in scope, and most teams don't
know where that data even lives in their code.

## What it checks

| ID | Check | DPDP Act | Penalty band (Schedule) |
|---|---|---|---|
| SEC-01 | Aadhaar, PAN, bank, card, UPI, health or biometric fields stored without visible encryption | s.8(5) | up to ₹250 cr |
| SEC-02 | Password fields with no hashing | s.8(5) | up to ₹250 cr |
| SEC-03 | Phone, email, Aadhaar, OTP written to logs | s.8(5) | up to ₹250 cr |
| SEC-04 | Real-looking identifiers committed in seed/fixture/export files (checksum-validated) | s.8(5) | up to ₹250 cr |
| CON-01 | No consent records (per purpose, withdrawable, provable) | s.6(1), 6(4), 6(10) | up to ₹50 cr |
| NOT-01/02 | No privacy notice, or no Indian-language version | s.5(1), 5(3) | up to ₹50 cr |
| ERA-01/02 | No erasure flow, or soft delete only | s.8(7), 12(3) | up to ₹50 cr |
| RET-01 | No retention / purge job | s.8(7)(a), 8(8) | up to ₹50 cr |
| PRC-01 | Third-party SDKs that receive personal data (analytics, SMS, payments, AI...) | s.8(2), 8(7)(b), 11(1)(b) | up to ₹50 cr |
| PRC-02 | Phone, email or other identifiers passed to analytics or ads calls (Mixpanel, PostHog, Amplitude, GA, Meta Pixel...) | s.6(1), 8(2) | up to ₹50 cr |
| CHD-01 | Children's data, especially with tracking/ads SDKs | s.9(1), 9(3) | up to ₹200 cr |
| GRV-01 | No grievance contact | s.8(9), 8(10), 13 | up to ₹50 cr |
| ACC-01 | No data access / export | s.11(1) | up to ₹50 cr |
| BRC-01 | No breach-response trace | s.8(6) | up to ₹200 cr |

**Understands:**

| Schemas / models | Dependency manifests |
|---|---|
| SQL `CREATE TABLE`, Prisma, Drizzle, TypeORM, Mongoose, Sequelize | `package.json` |
| Django, SQLAlchemy, SQLModel | `requirements.txt`, `pyproject.toml` |
| Rails `schema.rb`, Laravel migrations | `Gemfile`, `composer.json` |
| JPA / Hibernate entities (Java, Kotlin), GORM structs (Go) | `pom.xml`, `build.gradle`, `go.mod` |

It skips tests, seeds and fixtures when looking for logging, and ignores words inside string literals
(so `logger.info("email server connected")` is not a finding, but ``logger.info(`sent to ${user.email}`)`` is).

**Indian identifiers, validated:** Aadhaar numbers are checked with the Verhoeff checksum UIDAI uses,
GSTINs with their mod-36 check digit, PANs by structure. Reports never print a full identifier.

## Try it on the demo

`examples/quickbite` is a deliberately careless food-delivery backend (all data fake):

```
dpdp-ready scan examples/quickbite --html report.html
```

```
Findings (14)  2 critical  6 high  4 medium  2 low

 CRITICAL  Sensitive identifiers stored without visible encryption  DPDP-SEC-01
  Section 8(5): reasonable security safeguards
    → prisma/schema.prisma:18  User.aadhaarNumber  (Aadhaar number)
    → prisma/schema.prisma:19  User.panNumber  (PAN)
 ...
DPDP readiness: 4/100 · High risk
```

## Generate the fixes

```
dpdp-ready generate notice . --org "Acme" --lang hi -o privacy-notice.hi.md   # notice draft (en / hi)
dpdp-ready generate consent --dialect prisma                                  # consent ledger model
dpdp-ready generate erasure --framework express                               # delete-my-data endpoint
```

The notice draft is filled with the data categories and processors found in your code.

## Report

![HTML report](docs/report.png)

Outputs: terminal, `--html`, `--json` (or `--json -` for stdout), `--markdown` (for PR comments).

Other options:

| Option | What it does |
|---|---|
| `--exclude GLOB` | Skip files or folders, e.g. `--exclude legacy --exclude "*.sql"` (repeatable) |
| `--fail-under SCORE` | Exit with code 1 if the score is below `SCORE` |
| `--fail-on SEVERITY` | Exit with code 1 if any finding is `critical`, `high`, `medium` or `low` (that level or worse) |
| `--verbose` | Show every piece of evidence, not just the first four |
| `--ignore-file FILE` | Use this ignore file instead of `.dpdpignore` (see below) |
| `--no-ignore` | Don't read any ignore file; report every finding |

Exit codes: `0` ok, `1` a `--fail-under` / `--fail-on` gate failed, `2` bad folder or a report could not be written, or the ignore file could not be read.

### Accepting a finding (`.dpdpignore`)

Sometimes a finding is already handled in a way the scanner can't see, like database-level encryption. Put a
`.dpdpignore` file in the project root, with one finding ID per line and the reason after it:

```
# reviewed by the security team, Jan 2027
DPDP-SEC-01  aadhaar_number is encrypted at rest by the database (TDE)
DPDP-BRC-01  incident runbook lives in our internal wiki
```

Ignored findings don't count against the score or trip `--fail-on`, but every report still lists them with their reason,
so reviewers can see what was accepted and why. If a line no longer matches any finding (because it was fixed),
dpdp-ready tells you so you can remove it.

## Use in CI

The GitHub Action posts one comment on each pull request (updated on every push) and writes the job summary:

```yaml
# .github/workflows/dpdp.yml
name: dpdp
on: [pull_request]
jobs:
  scan:
    runs-on: ubuntu-latest
    permissions: { pull-requests: write }
    steps:
      - uses: actions/checkout@v4
      - uses: Aakash-1803/dpdp-ready@v0
        with:
          fail-under: 60   # optional
```

Or with any CI: `pip install git+https://github.com/Aakash-1803/dpdp-ready && dpdp-ready scan . --fail-on critical`.

The comment step needs `permissions: pull-requests: write`. On pull requests from forks GitHub gives a read-only token, so the action skips the comment with a warning and the report stays in the job summary.

## How accurate is it?

Before release it was run on real open-source apps (Documenso, Saleor, the official FastAPI full-stack
template, an Express/Mongoose boilerplate, Laravel and Spring PetClinic) and tuned until each finding on
them could be traced to real code. It is still pattern-based: please open an issue with false positives.

## Roadmap

- Deeper data-flow checks (personal data passed through variables into SDK calls)
- More notice languages from the Eighth Schedule
- VS Code extension

## Website

The project site (with the in-browser demo) lives in `site/` and is published to GitHub Pages by
`.github/workflows/pages.yml` on every push to `main`. It is plain HTML, CSS and JavaScript with no build
tools: fonts are stored in `site/assets/fonts/` (SIL Open Font License), and Pyodide is loaded only when
someone runs a scan. To preview it locally:

```
python scripts/build_site.py              # copies the package, demo GIF, images and a fresh sample report into site/
python -m http.server 8000 --directory site
# open http://localhost:8000
```

## Development

```
git clone https://github.com/Aakash-1803/dpdp-ready
cd dpdp-ready
pip install -e ".[dev]"
pytest
```

Ideas, false positives and new framework parsers are welcome as issues or pull requests.

## License

MIT: anyone can use, change and ship it, including inside company code, as long as they keep the
copyright notice. That suits a developer tool meant to be dropped into many codebases and CI pipelines.
Section references are to the Digital Personal Data Protection Act, 2023 (No. 22 of 2023);
the Act's text is in `docs/` for reference.
