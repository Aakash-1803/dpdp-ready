# Launch drafts (not published)

## r/developersIndia / r/india_startups

**Title:** I built a free, open-source scanner that checks your codebase for DPDP Act gaps

The DPDP Rules were notified in Nov 2025 and most obligations kick in around May 2027. I couldn't find
a tool that looks at the actual code, so I built one.

`dpdp-ready` reads your schemas (Prisma, Django, SQL, Mongoose, Rails, Laravel, JPA…), code and
dependencies and tells you:
- which personal data you hold (Aadhaar, PAN, UPI, phone, location…)
- what's unprotected (unencrypted Aadhaar/PAN, plain passwords, phone numbers in logs, real IDs in seed files, validated with the Aadhaar Verhoeff checksum)
- which obligations have no trace (consent records, notice, erasure, retention, grievance, children)
- each one mapped to the section of the Act, with a fix

It also drafts a privacy notice (English + Hindi), a consent table and a delete-my-data endpoint.

Try it in the browser (nothing uploaded): [link]
`pip install git+https://github.com/GITHUB_REPO` · GitHub: [link]

It's pattern-based and not legal advice, so false positives are possible. Feedback very welcome.

## LinkedIn

India's DPDP Act deadline is ~May 2027, and most teams don't know where personal data even lives in their code.

So I built dpdp-ready, a free, open-source scanner that:
✅ finds personal data in your schemas and code
✅ flags gaps like unencrypted Aadhaar, phone numbers in logs and missing consent records
✅ maps every finding to the exact section of the Act
✅ drafts the fixes (privacy notice in English + Hindi, consent ledger, erasure API)
✅ runs on every pull request as a GitHub Action

Try it in your browser: [link] · GitHub: [link]

#DPDP #privacy #opensource #India #developers

## Show HN

**Title:** Show HN: dpdp-ready – scan your codebase for India's new privacy law (DPDP Act)

India's Digital Personal Data Protection Act applies to most products from mid-2027. dpdp-ready is a
static analyzer that finds personal-data fields across ORMs (Prisma, Django, SQLAlchemy, Rails, Laravel,
JPA, GORM…), checks for obligations like consent records, erasure and retention, validates Indian
identifiers by checksum (Aadhaar uses Verhoeff), and maps each finding to a section of the Act.
Zero dependencies, MIT. There's an in-browser demo running on Pyodide.
