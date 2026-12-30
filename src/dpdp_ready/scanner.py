"""Walks a project and collects facts: personal-data fields, identifiers found
in data files, third-party SDKs, log lines with personal data, and signals
(consent, erasure, retention...) that the checks turn into findings."""
import json
import os
import re
from dataclasses import dataclass, field

from . import catalog
from .validators import VALUE_FINDERS, mask

SKIP_DIRS = {"node_modules", ".git", "dist", "build", ".next", "out", "venv", ".venv", "env",
             "__pycache__", "vendor", "coverage", ".turbo", ".cache", "target", ".idea", ".vscode",
             "site-packages", ".dpdp-ready"}
CODE_EXT = {".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".java", ".kt", ".go", ".rb", ".php",
            ".cs", ".prisma", ".sql", ".graphql", ".gql", ".vue", ".svelte", ".dart", ".swift", ".rs"}
DATA_EXT = {".json", ".csv", ".tsv", ".sql", ".yaml", ".yml", ".txt", ".log", ".ndjson", ".xml"}
DOC_EXT = {".md", ".mdx", ".html", ".htm"}
DATA_HINT = re.compile(r"(seed|fixture|mock|sample|dummy|test[-_]?data|dump|export|backup)", re.I)
MAX_BYTES = 2_000_000


def tokens(name: str):
    """'aadhaarNumber_v2' -> ['aadhaar', 'number', 'v', '2']"""
    name = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", name)
    name = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1 \2", name)
    return [t for t in re.split(r"[^A-Za-z0-9]+|(?<=[A-Za-z])(?=\d)|(?<=\d)(?=[A-Za-z])", name.lower()) if t]


def has_seq(toks, pattern):
    n = len(pattern)
    return any(tuple(toks[i:i + n]) == pattern for i in range(len(toks) - n + 1))


@dataclass
class Field:
    name: str
    model: str
    file: str
    line: int
    raw: str
    category: str = ""
    label: str = ""
    sensitivity: str = ""
    protected: bool = False


@dataclass
class Facts:
    root: str
    files_scanned: int = 0
    fields: list = field(default_factory=list)          # personal-data Fields
    all_fields: int = 0
    password_fields: list = field(default_factory=list)
    value_hits: list = field(default_factory=list)      # dict(kind, file, line, masked)
    log_hits: list = field(default_factory=list)        # dict(file, line, what)
    third_parties: dict = field(default_factory=dict)   # label -> manifest file
    signals: dict = field(default_factory=dict)         # name -> (file, line)
    notice_has_indic: bool = False
    stack: set = field(default_factory=set)


PROTECT_TOKENS = {"hash", "hashed", "digest", "encrypted", "enc", "cipher", "ciphertext", "masked",
                  "tokenized", "redacted"}
PROTECT_RAW = re.compile(r"(encrypt|EncryptedType|EncryptedField|pgp_sym|pgcrypto|@Encrypted|"
                         r"cipher|kms|vault|bcrypt|argon2|sha256|hashed)", re.I)


def classify(fld: Field):
    ftoks = tokens(fld.name)
    mtoks = set(tokens(fld.model))
    for cat, (label, sens, patterns) in catalog.CATEGORIES.items():
        for pat in patterns:
            if not has_seq(ftoks, pat):
                continue
            excl = catalog.NOT_PERSONAL.get(pat, set())
            if set(ftoks) & excl:
                continue
            if pat == ("name",) and ftoks == ["name"] and mtoks & excl:
                continue
            if pat in (("ip",), ("lat",), ("lng",), ("geo",), ("pan",), ("upi",), ("age",), ("zip",), ("sex",)) and len(ftoks) > 3:
                continue
            fld.category, fld.label, fld.sensitivity = cat, label, sens
            fld.protected = (bool(set(ftoks) & PROTECT_TOKENS) or has_seq(ftoks, ("last", "4"))
                             or bool(PROTECT_RAW.search(fld.raw)))
            return True
    return False


# ---------------------------------------------------------------- schema parsers
SQL_TABLE = re.compile(r"create\s+table\s+(?:if\s+not\s+exists\s+)?[`\"\[]?([\w.]+)[`\"\]]?\s*\(", re.I)
SQL_COL = re.compile(r"^\s*[`\"\[]?([A-Za-z_]\w*)[`\"\]]?\s+([A-Za-z]+)")
SQL_KEYWORDS = {"primary", "foreign", "constraint", "unique", "key", "index", "check", "create", "references"}
PRISMA_MODEL = re.compile(r"^\s*model\s+(\w+)\s*\{")
PRISMA_FIELD = re.compile(r"^\s*(\w+)\s+([A-Z]\w*|String|Int|BigInt|Float|Decimal|Boolean|DateTime|Json|Bytes)(\[\])?\??")
PY_CLASS = re.compile(r"^class\s+(\w+)\s*\(([^)]*)\)")
DJANGO_FIELD = re.compile(r"^\s+(\w+)\s*=\s*models\.(\w+)")
SQLA_FIELD = re.compile(r"^\s+(\w+)\s*(?::\s*Mapped\[[^\]]*\]\s*)?=\s*(?:db\.)?(Column|mapped_column)\(")
MONGOOSE_START = re.compile(r"(?:new\s+(?:mongoose\.)?Schema|mongoose\.Schema)\s*\(\s*\{")
MONGOOSE_FIELD = re.compile(r"^\s*['\"]?(\w+)['\"]?\s*:\s*(\{|\[|String|Number|Date|Boolean|Buffer|Schema|mongoose|Object)")
MONGOOSE_MODEL = re.compile(r"(?:const|let|var)\s+(\w+)\s*=\s*(?:new\s+)?(?:mongoose\.)?Schema")
TYPEORM_COL = re.compile(r"@(Column|PrimaryColumn|PrimaryGeneratedColumn)\b")
TS_PROP = re.compile(r"^\s*(?:public\s+|private\s+|readonly\s+)*(\w+)[!?]?\s*:\s*\w+")
TS_ENTITY = re.compile(r"class\s+(\w+)")


def parse_fields(path, rel, text):
    out = []
    lines = text.splitlines()
    ext = os.path.splitext(path)[1].lower()
    if ext == ".sql":
        table, depth = None, 0
        for i, ln in enumerate(lines, 1):
            m = SQL_TABLE.search(ln)
            if m:
                table, depth = m.group(1), 1
                continue
            if table:
                c = SQL_COL.match(ln)
                if c and c.group(1).lower() not in SQL_KEYWORDS:
                    out.append(Field(c.group(1), table, rel, i, ln.strip()))
                depth += ln.count("(") - ln.count(")")
                if depth <= 0 or ln.strip().startswith(");"):
                    table = None
    elif ext == ".prisma":
        model = None
        for i, ln in enumerate(lines, 1):
            m = PRISMA_MODEL.match(ln)
            if m:
                model = m.group(1)
                continue
            if model and ln.strip().startswith("}"):
                model = None
                continue
            if model:
                f = PRISMA_FIELD.match(ln)
                if f and not ln.strip().startswith("@@"):
                    out.append(Field(f.group(1), model, rel, i, ln.strip()))
    elif ext == ".py":
        cls = None
        for i, ln in enumerate(lines, 1):
            m = PY_CLASS.match(ln)
            if m:
                cls = m.group(1)
                continue
            for rx in (DJANGO_FIELD, SQLA_FIELD):
                f = rx.match(ln)
                if f and cls:
                    out.append(Field(f.group(1), cls, rel, i, ln.strip()))
                    break
    elif ext in (".js", ".ts", ".mjs", ".cjs", ".jsx", ".tsx"):
        if MONGOOSE_START.search(text):
            model, depth, inside = "Schema", 0, False
            for i, ln in enumerate(lines, 1):
                mm = MONGOOSE_MODEL.search(ln)
                if mm:
                    model = mm.group(1).replace("Schema", "") or "Schema"
                if MONGOOSE_START.search(ln):
                    inside, depth = True, 0
                if inside:
                    if depth == 1 or (MONGOOSE_START.search(ln) is None and depth >= 1):
                        f = MONGOOSE_FIELD.match(ln)
                        if f and depth == 1 and f.group(1) not in ("type", "required", "default", "ref", "enum"):
                            out.append(Field(f.group(1), model, rel, i, ln.strip()))
                    depth += ln.count("{") - ln.count("}")
                    if depth <= 0 and "}" in ln:
                        inside = False
        if "@Entity" in text and TYPEORM_COL.search(text):
            ent = None
            pending = False
            for i, ln in enumerate(lines, 1):
                e = TS_ENTITY.search(ln)
                if e and "class" in ln:
                    ent = e.group(1)
                if TYPEORM_COL.search(ln):
                    pending = ln.strip()
                    continue
                if pending:
                    p = TS_PROP.match(ln)
                    if p:
                        out.append(Field(p.group(1), ent or "Entity", rel, i, pending + " " + ln.strip()))
                        pending = False
    return out


# ---------------------------------------------------------------- other collectors
LOG_CALL = re.compile(r"(console\.(log|info|debug|warn|error)|\blogger\.\w+|\blogging\.\w+|\blog\.(info|debug|warn|error)|\bprint\()")
LOG_PII = {"phone": "phone", "mobile": "phone", "email": "email", "aadhaar": "Aadhaar", "aadhar": "Aadhaar",
           "pan": "PAN", "address": "address", "dob": "date of birth", "otp": "OTP", "password": "password"}


def scan_logs(rel, lines, facts):
    for i, ln in enumerate(lines, 1):
        if not LOG_CALL.search(ln):
            continue
        call = ln[LOG_CALL.search(ln).start():]
        toks = set(tokens(call))
        hits = sorted({v for k, v in LOG_PII.items() if k in toks})
        if hits and "mask" not in toks and "redact" not in toks and "masked" not in toks:
            facts.log_hits.append({"file": rel, "line": i, "what": ", ".join(hits), "code": ln.strip()[:140]})


HARD_DELETE = re.compile(r"(prisma\.\w+\.delete(Many)?\(|\.destroy\(|DELETE\s+FROM|\.deleteOne\(|\.deleteMany\(|"
                         r"findByIdAndDelete|findOneAndDelete|session\.delete\(|db\.delete\(|\bdelete\(\s*\w+\s*\)\.where|"
                         r"\.objects\.filter\([^)]*\)\.delete\(|\.delete\(\)|anonymi[sz]e)", re.I)
STRONG_ERASURE = [("erase",), ("erasure",), ("anonymize",), ("anonymise",), ("forget", "me"),
                  ("right", "to", "be", "forgotten")]


def scan_signals(rel, lines, facts):
    path_toks = tokens(rel)
    text = None
    for name, patterns in catalog.SIGNALS.items():
        if name in facts.signals:
            continue
        hit = None
        if any(has_seq(path_toks, p) for p in patterns):
            hit = (rel, 1)
        else:
            for i, ln in enumerate(lines, 1):
                lt = tokens(ln)
                if any(has_seq(lt, p) for p in patterns):
                    hit = (rel, i)
                    break
        if hit and name == "erasure":
            # "delete account" only counts if the file really deletes or anonymises data.
            strong = any(has_seq(tokens(ln), p) for ln in lines for p in STRONG_ERASURE)
            if text is None:
                text = "\n".join(lines)
            if not strong and not HARD_DELETE.search(text):
                facts.signals.setdefault("delete_route_soft", hit)
                continue
        if hit:
            facts.signals[name] = hit


def scan_values(rel, lines, facts):
    for i, ln in enumerate(lines, 1):
        for kind, finder in VALUE_FINDERS.items():
            for _, val in finder(ln):
                facts.value_hits.append({"kind": kind, "file": rel, "line": i, "masked": mask(kind, val)})


def scan_manifest(path, rel, text, facts):
    base = os.path.basename(path)
    names = []
    if base == "package.json":
        try:
            pj = json.loads(text)
        except ValueError:
            return
        names = list((pj.get("dependencies") or {}).keys())
        facts.stack.add("node")
        for fw in ("next", "express", "react", "@nestjs/core", "fastify", "prisma", "mongoose", "typeorm"):
            if fw in names or fw in (pj.get("devDependencies") or {}):
                facts.stack.add(fw)
    elif base.startswith("requirements") and base.endswith(".txt"):
        names = [re.split(r"[<>=\[;~! ]", l.strip())[0].lower() for l in text.splitlines()
                 if l.strip() and not l.startswith("#")]
        facts.stack.add("python")
    elif base == "pyproject.toml":
        names = [m.lower() for m in re.findall(r"^\s*\"([A-Za-z0-9_.-]+)", text, re.M)]
        facts.stack.add("python")
    for n in names:
        if n in ("django", "fastapi", "flask", "sqlalchemy"):
            facts.stack.add(n)
        label = catalog.THIRD_PARTIES.get(n)
        if label and label not in facts.third_parties:
            facts.third_parties[label] = rel


def scan(root: str) -> Facts:
    root = os.path.abspath(root)
    facts = Facts(root=root)
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".")]
        for fn in filenames:
            path = os.path.join(dirpath, fn)
            rel = os.path.relpath(path, root)
            ext = os.path.splitext(fn)[1].lower()
            is_manifest = fn in ("package.json", "pyproject.toml") or (fn.startswith("requirements") and ext == ".txt")
            if ext not in CODE_EXT | DATA_EXT | DOC_EXT and not is_manifest:
                continue
            if fn in ("package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock"):
                continue
            try:
                if os.path.getsize(path) > MAX_BYTES:
                    continue
                with open(path, encoding="utf-8", errors="ignore") as fh:
                    text = fh.read()
            except OSError:
                continue
            facts.files_scanned += 1
            lines = text.splitlines()
            if is_manifest:
                scan_manifest(path, rel, text, facts)
            if ext in CODE_EXT:
                for f in parse_fields(path, rel, text):
                    facts.all_fields += 1
                    ft = set(tokens(f.name))
                    if ("password" in ft or "passwd" in ft) and not ft & {"reset", "token", "expires", "expiry", "changed", "updated", "at"}:
                        if not (ft & PROTECT_TOKENS or PROTECT_RAW.search(f.raw)):
                            facts.password_fields.append(f)
                        continue
                    if classify(f):
                        facts.fields.append(f)
                if ext != ".sql":
                    scan_logs(rel, lines, facts)
            if ext in CODE_EXT or ext in DOC_EXT:
                scan_signals(rel, lines, facts)
            if is_manifest:
                pass
            elif ext in DATA_EXT and (ext != ".txt" or DATA_HINT.search(rel)) or DATA_HINT.search(rel):
                if ext in DATA_EXT or ext in (".js", ".ts", ".py"):
                    scan_values(rel, lines, facts)
            if "privacy" in rel.lower() or "notice" in rel.lower() or "/locales/" in rel or "/i18n/" in rel:
                if re.search(r"[\u0900-\u097F]", text):
                    facts.notice_has_indic = True
    return facts
