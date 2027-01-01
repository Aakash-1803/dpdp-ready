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
        open(os.path.join(d, "prisma", "schema.prisma"), "w", encoding="utf-8").write(
            "model User {\n  id String @id\n  email String\n  passwordHash String\n"
            "  panLast4 String?\n}\n"
            "model ConsentRecord {\n  id String @id\n  userId String\n  purpose String\n"
            "  withdrawnAt DateTime?\n}\n")
        open(os.path.join(d, "privacy-policy.md"), "w", encoding="utf-8").write(
            "Privacy notice. Grievance officer: x. गोपनीयता सूचना\n")
        open(os.path.join(d, "erase.ts"), "w", encoding="utf-8").write(
            "export async function eraseUser(id){ await prisma.user.delete({where:{id}}) }\n"
            "// export data for the user: downloadData\n// retention purge job\n// breach runbook\n")
        facts = scan(d)
        f = checks.run(facts)
        assert checks.score(f) >= 85, [x.id for x in f]


def test_cli_json_and_fail_under(capsys, tmp_path):
    out = tmp_path / "r.json"
    rc = main(["scan", DEMO, "--json", str(out), "--fail-under", "50", "--no-color"])
    assert rc == 1
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["score"] < 50 and data["findings"]
    # no full identifier ever appears in the report
    assert "498712345605" not in out.read_text(encoding="utf-8") and "4987 1234 5605" not in out.read_text(encoding="utf-8")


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


# ---------------------------------------------------------------- release-review additions
def _mini_project(tmp_path):
    (tmp_path / "prisma").mkdir()
    (tmp_path / "prisma" / "schema.prisma").write_text(
        "model User {\n  id Int @id\n  aadhaarNumber String\n  phone String\n}\n", encoding="utf-8")
    (tmp_path / "legacy").mkdir()
    (tmp_path / "legacy" / "old.sql").write_text(
        "CREATE TABLE people (\n  pan_number TEXT\n);\n", encoding="utf-8")
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "app.js").write_text("console.log(user.phone)\n", encoding="utf-8")
    return tmp_path


def test_paths_use_forward_slashes_and_tests_skipped_for_logs(tmp_path):
    facts = scan(str(_mini_project(tmp_path)))
    assert all("\\" not in f.file for f in facts.fields)
    assert any(f.file == "prisma/schema.prisma" for f in facts.fields)
    assert not facts.log_hits  # the console.log is inside tests/


def test_exclude_skips_folders_and_files(tmp_path):
    root = str(_mini_project(tmp_path))
    names = {f.name for f in scan(root).fields}
    assert "pan_number" in names
    names = {f.name for f in scan(root, exclude=["legacy"]).fields}
    assert "pan_number" not in names and "aadhaarNumber" in names
    assert not scan(root, exclude=["*.prisma", "legacy/*"]).fields


def test_missing_folder_is_a_clear_error(tmp_path, capsys):
    assert main(["scan", str(tmp_path / "nope")]) == 2
    assert "not a folder" in capsys.readouterr().err


def test_unwritable_report_path_does_not_crash(tmp_path, capsys):
    bad = tmp_path / "no-such-dir" / "r.html"
    assert main(["scan", DEMO, "--html", str(bad), "--no-color"]) == 2
    assert "could not write" in capsys.readouterr().err


def test_fail_on_severity(tmp_path):
    root = str(_mini_project(tmp_path))
    assert main(["scan", root, "--fail-on", "critical", "--no-color"]) == 1  # plain Aadhaar column
    assert main(["scan", root, "--no-color"]) == 0


def test_json_report_hides_local_path(tmp_path):
    out = tmp_path / "r.json"
    main(["scan", DEMO, "--json", str(out), "--no-color"])
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["project"] == "quickbite"
    assert os.path.abspath(DEMO) not in out.read_text(encoding="utf-8")


def test_html_report_escapes_field_names(tmp_path):
    if os.name == "nt":
        return  # '<' is not allowed in Windows file names
    (tmp_path / "<b>x.sql").write_text("CREATE TABLE users (\n  aadhaar_number TEXT\n);\n", encoding="utf-8")
    out = tmp_path / "r.html"
    main(["scan", str(tmp_path), "--html", str(out), "--no-color"])
    html_text = out.read_text(encoding="utf-8")
    assert "&lt;b&gt;x.sql" in html_text and "<b>x.sql" not in html_text


def test_generate_writes_files(tmp_path):
    for args in (["consent", "--dialect", "sql"], ["erasure", "--framework", "fastapi"]):
        out = tmp_path / "out.txt"
        assert main(["generate", *args, "-o", str(out)]) == 0
        assert out.read_text(encoding="utf-8").strip()


def test_dpdpignore_accepts_findings_but_still_lists_them(tmp_path, capsys):
    root = _mini_project(tmp_path)
    out = tmp_path / "r.json"
    main(["scan", str(root), "--json", str(out), "--no-color"])
    before = json.loads(out.read_text(encoding="utf-8"))
    assert any(f["id"] == "DPDP-SEC-01" for f in before["findings"])

    (root / ".dpdpignore").write_text(
        "# reviewed 2027-01\ndpdp-sec-01  column is encrypted by the database (TDE)\nnot-an-id oops\n", encoding="utf-8")
    capsys.readouterr()
    assert main(["scan", str(root), "--json", str(out), "--fail-on", "critical", "--no-color"]) == 0
    captured = capsys.readouterr()
    after = json.loads(out.read_text(encoding="utf-8"))
    assert not any(f["id"] == "DPDP-SEC-01" for f in after["findings"])
    assert after["ignored"] == [{"id": "DPDP-SEC-01", "severity": "critical",
                                 "title": before_title(before, "DPDP-SEC-01"),
                                 "reason": "column is encrypted by the database (TDE)"}]
    assert after["score"] > before["score"]
    assert "Ignored (1)" in captured.out and "TDE" in captured.out
    assert "not a finding ID" in captured.err

    # the reason shows up in HTML and Markdown reports too
    html_out, md_out = tmp_path / "r.html", tmp_path / "r.md"
    main(["scan", str(root), "--html", str(html_out), "--markdown", str(md_out), "--no-color"])
    assert "Ignored findings" in html_out.read_text(encoding="utf-8")
    assert "DPDP-SEC-01" in md_out.read_text(encoding="utf-8") and "TDE" in md_out.read_text(encoding="utf-8")

    # --no-ignore brings everything back
    assert main(["scan", str(root), "--no-ignore", "--fail-on", "critical", "--no-color"]) == 1


def before_title(report, fid):
    return next(f["title"] for f in report["findings"] if f["id"] == fid)


def test_ignore_file_option_and_missing_file(tmp_path, capsys):
    root = _mini_project(tmp_path)
    rules = tmp_path / "team-ignores.txt"
    rules.write_text("DPDP-SEC-01 accepted by legal\nDPDP-XYZ-99 old rule\n", encoding="utf-8")
    assert main(["scan", str(root), "--ignore-file", str(rules), "--fail-on", "critical", "--no-color"]) == 0
    assert "DPDP-XYZ-99" in capsys.readouterr().err  # stale rule is pointed out
    assert main(["scan", str(root), "--ignore-file", str(tmp_path / "nope.txt"), "--no-color"]) == 2
    assert "could not read" in capsys.readouterr().err


def _track_project(tmp_path, code, deps=("mixpanel",)):
    (tmp_path / "package.json").write_text(json.dumps({"dependencies": {d: "1.0.0" for d in deps}}), encoding="utf-8")
    (tmp_path / "app.js").write_text(code, encoding="utf-8")
    facts = scan(str(tmp_path))
    return facts, [f for f in checks.run(facts) if f.id == "DPDP-PRC-02"]


def test_personal_data_in_analytics_calls_is_found(tmp_path):
    code = (
        'mixpanel.track("signup", { distinct_id: user.id, phone: user.phone });\n'
        'posthog.identify(user.id, {\n'
        '  email: user.email,\n'
        '  plan: "pro",\n'
        '});\n'
        'gtag("event", "login", { user_email: u.email });\n'
    )
    facts, found = _track_project(tmp_path, code)
    assert found and found[0].severity == "high"
    lines = {h["line"] for h in facts.track_hits}
    assert lines == {1, 2, 6}  # the multi-line posthog call is caught at its first line
    assert "phone" in found[0].evidence[0] and "email" in found[0].evidence[1]


def test_analytics_calls_without_personal_data_are_fine(tmp_path):
    code = (
        'mixpanel.track("email_verified", { distinct_id: user.id });\n'    # PII word only inside a string
        'posthog.capture("otp_sent", { phoneVerified: true });\n'          # a flag about a phone, not the number
        'mixpanel.people.set({ $email: sha256(user.email) });\n'           # hashed before sending
        '// mixpanel.track("x", { phone: user.phone })\n'                  # commented out
    )
    facts, found = _track_project(tmp_path, code)
    assert not found and not facts.track_hits


def test_generic_track_calls_need_an_analytics_sdk(tmp_path):
    code = 'shipment.track(order.id, { phone: customer.phone });\n'
    _, found = _track_project(tmp_path, code, deps=("express",))
    assert not found   # '.track' on some other object, and no analytics SDK in the project
    _, found = _track_project(tmp_path, code, deps=("@segment/analytics-next",))
    assert found
