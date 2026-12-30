import os
import json
import tempfile

from dpdp_ready import checks
from dpdp_ready.cli import main
from dpdp_ready.scanner import scan, tokens, Field, classify
from dpdp_ready.validators import verhoeff_valid, verhoeff_digit, gstin_valid, find_aadhaar, mask

HERE = os.path.dirname(__file__)
DEMO = os.path.join(HERE, "..", "examples", "quickbite")


def test_tokens():
    assert tokens("aadhaarNumber") == ["aadhaar", "number"]
    assert tokens("last_4_pan") == ["last", "4", "pan"]
    assert tokens("PANCard") == ["pan", "card"]


def test_verhoeff():
    base = "49871234560"
    full = base + verhoeff_digit(base)
    assert verhoeff_valid(full)
    assert not verhoeff_valid(base + str((int(verhoeff_digit(base)) + 1) % 10))


def test_aadhaar_finder_needs_checksum():
    assert list(find_aadhaar("id 4987 1234 5605"))
    assert not list(find_aadhaar("id 4987 1234 5606"))
    assert not list(find_aadhaar("id 1987 1234 5605"))  # cannot start with 0/1


def test_gstin_checksum():
    assert gstin_valid("27ABCPK1234F1Z5")
    assert not gstin_valid("27ABCPK1234F1Z6")


def test_mask_never_shows_full_value():
    assert mask("aadhaar", "498712345605") == "XXXX XXXX 5605"
    assert "1234" not in mask("pan", "ABCPK1234F")


def _cls(name, model="User", raw=""):
    f = Field(name, model, "x", 1, raw or name)
    return f if classify(f) else None


def test_classify_true_and_false_positives():
    assert _cls("aadhaarNumber").category == "aadhaar"
    assert _cls("phone").category == "phone"
    assert _cls("name").category == "name"
    assert _cls("name", model="Restaurant") is None
    assert _cls("productName") is None
    assert _cls("pageCount") is None
    assert _cls("ipAddress").category == "device"
    assert _cls("emailAddress").category == "email"


def test_protection_detection():
    assert _cls("aadhaarHash").protected
    assert _cls("panLast4").protected
    assert not _cls("fcmToken").protected
    assert not _cls("lastLatitude").protected
    assert _cls("aadhaar", raw="aadhaar String @encrypted").protected


def test_demo_project_findings():
    facts = scan(DEMO)
    ids = {f.id for f in checks.run(facts)}
    for expected in ("DPDP-SEC-01", "DPDP-SEC-02", "DPDP-SEC-03", "DPDP-SEC-04",
                     "DPDP-CON-01", "DPDP-NOT-01", "DPDP-ERA-01", "DPDP-ERA-02", "DPDP-PRC-01"):
        assert expected in ids, expected
    assert checks.score(checks.run(facts)) < 35


def test_clean_project_scores_well():
    with tempfile.TemporaryDirectory() as d:
        os.makedirs(os.path.join(d, "prisma"))
        open(os.path.join(d, "prisma", "schema.prisma"), "w").write(
            "model User {\n  id String @id\n  email String\n  passwordHash String\n"
            "  panLast4 String?\n}\n"
            "model ConsentRecord {\n  id String @id\n  userId String\n  purpose String\n"
            "  withdrawnAt DateTime?\n}\n")
        open(os.path.join(d, "privacy-policy.md"), "w").write(
            "Privacy notice. Grievance officer: x. गोपनीयता सूचना\n")
        open(os.path.join(d, "erase.ts"), "w").write(
            "export async function eraseUser(id){ await prisma.user.delete({where:{id}}) }\n"
            "// export data for the user: downloadData\n// retention purge job\n// breach runbook\n")
        facts = scan(d)
        f = checks.run(facts)
        assert checks.score(f) >= 85, [x.id for x in f]


def test_cli_json_and_fail_under(capsys, tmp_path):
    out = tmp_path / "r.json"
    rc = main(["scan", DEMO, "--json", str(out), "--fail-under", "50", "--no-color"])
    assert rc == 1
    data = json.loads(out.read_text())
    assert data["score"] < 50 and data["findings"]
    # no full identifier ever appears in the report
    assert "498712345605" not in out.read_text() and "4987 1234 5605" not in out.read_text()


def test_generate_notice_hindi(capsys):
    main(["generate", "notice", DEMO, "--lang", "hi", "--org", "QuickBite"])
    out = capsys.readouterr().out
    assert "गोपनीयता सूचना" in out and "आधार संख्या" in out


def test_framework_parsers():
    facts = scan(os.path.join(HERE, "fixtures", "frameworks"))
    got = {(f.model, f.name, f.category) for f in facts.fields}
    for exp in [("customers", "pan_number", "pan"), ("users", "aadhaar_number", "aadhaar"),
                ("Patient", "bloodGroup", "health"), ("Rider", "UpiID", "upi"),
                ("students", "dateOfBirth", "dob"), ("Member", "passportNumber", "passport")]:
        assert exp in got, exp
    assert not any(f.name == "plan_name" for f in facts.fields)
    assert "children" in facts.signals  # guardianPhone


def test_log_detection_ignores_words_in_strings():
    from dpdp_ready.scanner import Facts, scan_logs
    f = Facts(root=".")
    scan_logs("a.js", ["logger.info('Connected to email server')",
                       "console.log(JSON.stringify(sendEmailResultErrorList))",
                       "logger.info(`Recipient ${recipient.email} expired`)",
                       "print(f'otp for {user.phone}')"], f)
    assert [h["line"] for h in f.log_hits] == [3, 4]
