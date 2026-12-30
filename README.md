# dpdp-ready

**Find DPDP Act gaps in your codebase before the May 2027 deadline.**

`dpdp-ready` scans your project (database schemas, code, seed data and dependencies) and tells you
where you are likely to break India's Digital Personal Data Protection Act, 2023: which personal data
you hold, what is unprotected, and which obligations (notice, consent, erasure, retention, children,
processors) have no trace in your code. It also generates the first drafts of the fixes.

```
pip install dpdp-ready
dpdp-ready scan . --html report.html
```

![dpdp-ready scanning a demo app](docs/demo.gif)

**[Try it in your browser](https://GITHUB_PAGES_URL/#try)** (runs locally via Pyodide, nothing is uploaded) ·
**[Sample HTML report](https://GITHUB_PAGES_URL/sample-report.html)**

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
Findings (13)  2 critical  5 high  4 medium  2 low

 CRITICAL  Sensitive identifiers stored without visible encryption  DPDP-SEC-01
  Section 8(5): reasonable security safeguards
    → prisma/schema.prisma:18  User.aadhaarNumber  (Aadhaar number)
    → prisma/schema.prisma:19  User.panNumber  (PAN)
 ...
DPDP readiness: 12/100 · High risk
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
      - uses: GITHUB_REPO@v0
        with:
          fail-under: 60   # optional
```

Or with any CI: `pip install dpdp-ready && dpdp-ready scan . --fail-under 60`.

## How accurate is it?

Before release it was run on real open-source apps (Documenso, Saleor, the official FastAPI full-stack
template, an Express/Mongoose boilerplate, Laravel and Spring PetClinic) and tuned until each finding on
them could be traced to real code. It is still pattern-based: please open an issue with false positives.

## Roadmap

- Data-flow checks (personal data sent to analytics calls)
- More notice languages from the Eighth Schedule
- VS Code extension

## License

MIT. Section references are to the Digital Personal Data Protection Act, 2023 (No. 22 of 2023);
the Act's text is in `docs/` for reference.
