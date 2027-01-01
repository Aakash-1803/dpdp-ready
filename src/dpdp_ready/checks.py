"""Turns scan facts into findings mapped to the DPDP Act, 2023."""
from dataclasses import dataclass, field

from . import catalog

SEVERITY_WEIGHT = {"critical": 15, "high": 8, "medium": 4, "low": 1}
SEV_ORDER = ["critical", "high", "medium", "low"]


@dataclass
class Finding:
    id: str
    severity: str
    title: str
    section: str
    why: str
    fix: str
    penalty: str
    evidence: list = field(default_factory=list)   # list of "file:line  detail"


def _loc(sig):
    return f"{sig[0]}:{sig[1]}" if sig else ""


def run(facts):
    F = []
    pd = facts.fields
    has_pd = bool(pd) or bool(facts.value_hits)
    sig = facts.signals

    # 1. Sensitive identifiers stored without protection -> s.8(5)
    exposed = [f for f in pd if f.category in catalog.SENSITIVE_FOR_ENCRYPTION and not f.protected]
    if exposed and "encryption" in sig:
        # project uses encryption somewhere, but not visibly on these fields: still flag, lower confidence
        sev = "high"
    else:
        sev = "critical"
    if exposed:
        F.append(Finding(
            "DPDP-SEC-01", sev, "Sensitive identifiers stored without visible encryption",
            "Section 8(5): reasonable security safeguards",
            "Aadhaar, PAN, bank, card, health or biometric data is stored in plain columns. "
            "If the database leaks, these are exposed as-is.",
            "Encrypt these columns at the application level (or with a KMS / pgcrypto), store only "
            "a masked value or last 4 digits where you can, and restrict who can read them.",
            catalog.PENALTY["security"],
            [f"{f.file}:{f.line}  {f.model}.{f.name}  ({f.label})" for f in exposed]))

    # 2. Plain-text passwords -> s.8(5)
    if facts.password_fields and facts.hashers:
        F.append(Finding(
            "DPDP-SEC-02", "low", "Check that password columns hold only hashes",
            "Section 8(5): reasonable security safeguards",
            "A column is named 'password'. The project does use a password-hashing library, so this is "
            "probably a hash, but the name hides that.",
            "Confirm only hashes are stored and consider renaming the column to password_hash.",
            catalog.PENALTY["security"],
            [f"{f.file}:{f.line}  {f.model}.{f.name}" for f in facts.password_fields]))
    elif facts.password_fields:
        F.append(Finding(
            "DPDP-SEC-02", "critical", "Password stored without a hash",
            "Section 8(5): reasonable security safeguards",
            "A field named like a password has no sign of hashing. Plain or reversibly stored "
            "passwords turn any leak into account takeover.",
            "Store only a slow hash (bcrypt, scrypt or argon2) and name the column e.g. password_hash.",
            catalog.PENALTY["security"],
            [f"{f.file}:{f.line}  {f.model}.{f.name}" for f in facts.password_fields]))

    # 3. Personal data in logs -> s.8(5)
    if facts.log_hits:
        F.append(Finding(
            "DPDP-SEC-03", "high", "Personal data written to logs",
            "Section 8(5): reasonable security safeguards",
            "Log lines print phone numbers, emails, IDs or OTPs. Logs are copied to many tools "
            "and people, and are rarely deleted.",
            "Log a user ID instead, or mask values (e.g. 98******10) before logging.",
            catalog.PENALTY["security"],
            [f"{h['file']}:{h['line']}  logs {h['what']}" for h in facts.log_hits[:25]]))

    # 4. Real-looking identifiers in repo data files -> s.8(5)
    strong = [h for h in facts.value_hits if h["kind"] in ("aadhaar", "pan", "gstin", "upi")]
    weak = [h for h in facts.value_hits if h["kind"] in ("mobile", "email")]
    if strong or len(weak) >= 3:
        F.append(Finding(
            "DPDP-SEC-04", "high" if strong else "medium", "Real-looking personal data committed to the repo",
            "Section 8(5): reasonable security safeguards",
            "Seed, fixture or export files contain values that pass identifier checksums "
            "(Aadhaar via Verhoeff, GSTIN via mod-36) or look like real phones/emails. "
            "Anyone with repo access can read them.",
            "Replace with generated fake data, remove the files from git history if real, "
            "and add data exports to .gitignore.",
            catalog.PENALTY["security"],
            [f"{h['file']}:{h['line']}  {h['kind']} {h['masked']}" for h in (strong + weak)[:25]]))

    if has_pd and "consent" not in sig:
        F.append(Finding(
            "DPDP-CON-01", "high", "No consent records found",
            "Section 6(1), 6(4), 6(10): consent, withdrawal, proof of consent",
            "Consent must be specific to a purpose, as easy to withdraw as to give, and the Data "
            "Fiduciary must be able to prove the notice was given and consent was taken (s.6(10)). "
            "No consent table, field or API was found.",
            "Store one consent record per user per purpose with timestamp, notice version and "
            "withdrawn_at. Run: dpdp-ready generate consent",
            catalog.PENALTY["other"]))

    if has_pd and "notice" not in sig:
        F.append(Finding(
            "DPDP-NOT-01", "high", "No privacy notice found",
            "Section 5(1): notice before or with the consent request",
            "The notice must list the personal data and purpose, how to withdraw consent and use "
            "rights, and how to complain to the Data Protection Board.",
            "Add a privacy notice page and link it from sign-up. Run: dpdp-ready generate notice",
            catalog.PENALTY["other"]))
    elif has_pd and not facts.notice_has_indic:
        F.append(Finding(
            "DPDP-NOT-02", "low", "Privacy notice only in English",
            "Section 5(3): notice in English or any Eighth Schedule language",
            "Users must have the option to read the notice in English or any of the 22 languages in "
            "the Eighth Schedule. No Indian-language version was found.",
            "Offer at least the main language of your users. Run: dpdp-ready generate notice --lang hi",
            catalog.PENALTY["other"], [_loc(sig.get("notice"))]))

    if has_pd and "erasure" not in sig:
        F.append(Finding(
            "DPDP-ERA-01", "high", "No way to erase a user's data",
            "Section 8(7) and 12(3): erasure on withdrawal or request",
            "Personal data must be erased when consent is withdrawn, when the purpose is over, or on "
            "request, unless a law requires keeping it. Your processors must erase it too (s.8(7)(b)).",
            "Add a delete-my-data flow that removes or anonymises the user's rows and tells your "
            "processors. Run: dpdp-ready generate erasure",
            catalog.PENALTY["other"]))
    if "soft_delete" in sig and "erasure" not in sig:
        F.append(Finding(
            "DPDP-ERA-02", "medium", "Soft delete only: data is hidden, not erased",
            "Section 8(7)",
            "A deleted_at / is_deleted flag keeps the personal data in the database. That is not "
            "erasure under the Act.",
            "After any grace period, hard-delete or anonymise the personal fields.",
            catalog.PENALTY["other"], [_loc(sig["soft_delete"])]))

    if has_pd and "retention" not in sig:
        F.append(Finding(
            "DPDP-RET-01", "medium", "No retention or purge job found",
            "Section 8(7)(a) and 8(8): erase when the purpose is no longer served",
            "Data must not be kept forever. The Act treats the purpose as over when the user has not "
            "engaged for a prescribed period (set in the DPDP Rules for some classes of business).",
            "Define how long each kind of data is kept, and run a scheduled job that deletes or "
            "anonymises inactive users' data.",
            catalog.PENALTY["other"]))

    if facts.third_parties:
        ev = [f"{lbl}  (from {src})" for lbl, src in sorted(facts.third_parties.items())]
        F.append(Finding(
            "DPDP-PRC-01", "medium", f"{len(facts.third_parties)} third parties may receive personal data",
            "Section 8(2), 8(7)(b), 11(1)(b): processors under contract, erasure, disclosure",
            "Each SDK that receives user data is a Data Processor (or another Data Fiduciary). You need "
            "a valid contract, must make them erase data, and must tell users who their data was shared with.",
            "List these in your notice and data-access response, sign data processing terms, and send "
            "only the fields each one needs.",
            catalog.PENALTY["other"], ev))

    # Personal data passed to analytics / ads calls -> s.6(1) purpose limitation, s.8(2) processors
    analytics = [t for t in facts.third_parties if t in catalog.ADS_TRACKING]
    sent = [h for h in facts.track_hits if not h["generic"] or analytics]
    if sent:
        F.append(Finding(
            "DPDP-PRC-02", "high", "Personal data sent to analytics or ads tools",
            "Section 6(1) and 8(2): only data necessary for the purpose; processors under contract",
            "Tracking calls pass phone numbers, emails or other identifiers to an analytics or ads SDK. "
            "Consent covers only the data needed for a stated purpose, and the vendor now holds a copy "
            "that you must be able to get erased.",
            "Send an internal user ID instead of contact details. If a vendor truly needs an identifier, "
            "hash it first, say so in your notice, and cover it in the vendor's data processing terms.",
            catalog.PENALTY["other"],
            [f"{h['file']}:{h['line']}  sends {h['what']}" for h in sent[:25]]))

    if "children" in sig:
        tracking = [t for t in facts.third_parties if t in catalog.ADS_TRACKING]
        F.append(Finding(
            "DPDP-CHD-01", "critical" if tracking else "high",
            "Children's data signals" + (" with tracking SDKs" if tracking else ""),
            "Section 9(1) and 9(3): verifiable parental consent; no tracking or targeted ads",
            "The code mentions minors, children or guardians. Processing a child's data (under 18) needs "
            "verifiable consent of a parent, and tracking, behavioural monitoring or targeted advertising "
            "directed at children is not allowed."
            + (" Tracking or analytics SDKs were found: " + ", ".join(tracking) + "." if tracking else ""),
            "Add age-gating and a parental consent flow; turn off tracking/ads for child accounts.",
            catalog.PENALTY["children"], [_loc(sig["children"])]))

    if has_pd and "grievance" not in sig:
        F.append(Finding(
            "DPDP-GRV-01", "medium", "No grievance contact found",
            "Section 8(9), 8(10) and 13: contact person and grievance redressal",
            "You must publish the business contact of a DPO or a person who answers data questions, and "
            "have a working way to handle complaints.",
            "Add a grievance officer / contact email to the notice and a support route that tracks requests.",
            catalog.PENALTY["other"]))

    if has_pd and "access" not in sig:
        F.append(Finding(
            "DPDP-ACC-01", "low", "No 'download my data' / access summary",
            "Section 11(1): right to access a summary of personal data and who it was shared with",
            "Users can ask for a summary of their personal data, the processing done, and the list of "
            "other fiduciaries and processors it was shared with.",
            "Add an endpoint that returns the user's data summary and the processor list.",
            catalog.PENALTY["other"]))

    if has_pd and "breach" not in sig:
        F.append(Finding(
            "DPDP-BRC-01", "low", "No breach-response trace in the repo",
            "Section 8(6): intimate the Board and each affected user",
            "On a personal data breach you must inform the Data Protection Board and every affected "
            "user. Nothing in the repo (runbook, code, docs) mentions breach or incident handling.",
            "Write a short incident runbook (who decides, how users and the Board are told) and keep it in the repo.",
            catalog.PENALTY["breach"]))

    F.sort(key=lambda f: SEV_ORDER.index(f.severity))
    return F


def score(findings):
    s = 100
    for f in findings:
        s -= SEVERITY_WEIGHT[f.severity]
    return max(0, s)


def grade(s):
    return "Ready" if s >= 85 else "Needs work" if s >= 60 else "At risk" if s >= 35 else "High risk"
