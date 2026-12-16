"""Unit tests for the generic database rule pack (rules/internal/db)."""

from __future__ import annotations

import base64
import importlib.util
from pathlib import Path

import pytest

from vindex.config import VindexSettings, _INTERNAL_RULES_ROOT

PACK = _INTERNAL_RULES_ROOT / "db"


def _rule(name: str):
    spec = importlib.util.spec_from_file_location(name, PACK / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.rule


code = _rule("code_patterns")
accounts = _rule("account_anomalies")
uploads = _rule("upload_and_references")


def _kinds(match):
    return {f["kind"] for f in match.matched_data["findings"]}


@pytest.mark.parametrize(
    ("row", "severity", "kind"),
    [
        ({"id": 1, "body": "<?php eval($_POST['x']); ?>"}, "CRITICAL", "eval_request_input"),
        ({"id": 2, "body": "system('id');"}, "HIGH", "shell_exec_call"),
        ({"id": 3, "body": "WSO shell page"}, "CRITICAL", "webshell_signature"),
        ({"id": 4, "b": "f0VMRgIBAQAAAAAA" + "A" * 20}, "HIGH", "elf_binary_text"),
        (
            {"id": 5, "p": 'O:8:"Exploit1":1:{s:3:"cmd";s:2:"id";}'},
            "MEDIUM",
            "php_serialized_object",
        ),
    ],
)
def test_code_patterns_detect_families(row, severity, kind):
    match = code(row)
    assert match is not None
    assert match.severity == severity
    assert kind in _kinds(match)


def test_base64_payload_with_request_input_is_critical():
    payload = base64.b64encode(b"<?php $f=$_GET['f']; system($f); ?>" + b" " * 200).decode()
    match = code({"id": 6, "c": payload})
    assert match is not None
    assert match.severity == "CRITICAL"
    assert "base64_exec_request_input" in _kinds(match)


def test_benign_base64_serialized_config_is_low():
    blob = base64.b64encode(b'a:2:{s:4:"name";s:5:"text1";i:1;a:1:{s:1:"x";s:1:"y";}}' * 5).decode()
    match = code({"id": 7, "extras": blob})
    assert match is not None
    assert match.severity == "LOW"
    assert _kinds(match) == {"base64_blob"}


def test_plain_article_text_is_not_flagged():
    assert code({"id": 8, "introtext": "Il presidente ha visitato l'ospedale; convegno."}) is None


def test_account_generic_login_and_personal_mailbox():
    match = accounts({"id": 9, "username": "admin", "email": "x@regione.example"})
    assert match is not None and match.severity == "HIGH"
    # A personal mailbox alone is a legit account, not an anomaly.
    assert accounts({"id": 10, "username": "dariofonzo", "email": "d.fonzo@gmail.com"}) is None
    # Paired with a malicious login it is recorded as context.
    match = accounts({"id": 11, "username": "admin", "email": "d.fonzo@gmail.com"})
    assert match is not None and match.severity == "HIGH"
    assert "personal_mailbox_on_account" in _kinds(match)
    assert "known_malicious_login" in _kinds(match)


def test_generated_login_alone_is_not_an_anomaly():
    # Auto-generated-looking logins are common for legit service accounts.
    assert accounts({"id": 12, "username": "mario01", "email": "mario@regione.example"}) is None


def test_normal_account_is_not_flagged():
    row = {"id": 11, "username": "mmanca", "email": "maura.manca@regione.example", "block": 0}
    assert accounts(row) is None


def test_upload_profile_allowing_php_is_flagged():
    match = uploads({"id": 12, "params": '{"browser":{"extensions":"gif,php,phtml,jpg"}}'})
    assert match is not None and match.severity == "HIGH"
    assert "upload_allows_script_extension" in _kinds(match)


def test_script_reference_in_upload_dir_is_flagged():
    match = uploads({"id": 13, "body": "see images/2023/cache/shell.php for details"})
    assert match is not None
    assert "script_referenced_in_upload_dir" in _kinds(match)


def test_pack_directory_is_loaded_by_default():
    settings = VindexSettings()
    expected = str(_INTERNAL_RULES_ROOT / "db")
    assert expected in settings.rules.sigma_dirs
    assert expected in settings.rules.python_dirs


@pytest.mark.parametrize(
    ("body", "kind"),
    [
        ('<% Execute(request("cmd")) %>', "asp_execute_request"),
        ("Runtime.getRuntime().exec(cmd)", "jsp_runtime_exec"),
        ("os.system(request.args['c'])", "python_exec_input"),
        ("child_process.exec(req.query.c)", "node_child_process"),
        ("eval(decode_base64($x));", "perl_eval_decode"),
        ('system(params["cmd"])', "ruby_eval_params"),
    ],
)
def test_non_php_execution_primitives_are_detected(body, kind):
    match = code({"id": 20, "body": body})
    assert match is not None
    assert kind in _kinds(match)


@pytest.mark.parametrize(
    ("row", "kind"),
    [
        (
            {
                "id": 30,
                "c": base64.b64encode(
                    b"<script>window.location='http://x.example.tk/';</script>" * 3
                ).decode(),
            },
            "base64_js_payload",
        ),
        (
            {"id": 31, "c": "eval(function(p,a,c,k,e,d){return p}('0',1,1,'x'.split('|'),0,{}))"},
            "js_packer",
        ),
        (
            {"id": 32, "c": "var _0xa1b2c='x';var _0xd3e4f=_0xa1b2c;var _0x1234=1;"},
            "js_hex_identifiers",
        ),
        (
            {"id": 33, "c": "<script>location.href='https://promo-deal.top/landing'</script>"},
            "js_redirect_suspicious_tld",
        ),
        (
            {"id": 34, "c": '<meta http-equiv="refresh" content="0;url=http://bad.example.net/">'},
            "meta_refresh_external",
        ),
        ({"id": 35, "c": "s.charCodeAt(i)^k"}, "js_xor_decoder"),
    ],
)
def test_script_and_redirect_families_are_detected(row, kind):
    match = code(row)
    assert match is not None
    assert kind in _kinds(match)


def test_base64_image_is_not_flagged():
    png = b"\x89PNG\r\n\x1a\n" + b"\x00" * 300
    assert code({"id": 36, "c": base64.b64encode(png).decode()}) is None
    uri = "data:image/png;base64," + base64.b64encode(png).decode()
    assert code({"id": 37, "c": uri}) is None


@pytest.mark.parametrize(
    ("row", "severity", "kind"),
    [
        (
            {"id": 40, "c": "x' UNION SELECT user,pass FROM users--"},
            "HIGH",
            "sql_injection_union",
        ),
        (
            {"id": 41, "c": "1=2);DELETE FROM `admin_user` WHERE user_id=35"},
            "CRITICAL",
            "sql_injection_stacked",
        ),
        (
            {"id": 42, "c": "1; SELECT load_file('/etc/passwd')"},
            "CRITICAL",
            "sql_injection_file_ops",
        ),
        (
            {"id": 43, "c": "<script>alert(document.cookie)</script>"},
            "HIGH",
            "xss_script_alert",
        ),
        (
            {"id": 44, "c": '<iframe src="http://evil.example.tld/f"></iframe>'},
            "MEDIUM",
            "external_iframe",
        ),
    ],
)
def test_stored_injection_is_detected(row, severity, kind):
    match = code(row)
    assert match is not None
    assert match.severity == severity
    assert kind in _kinds(match)


@pytest.mark.parametrize(
    "row",
    [
        {"id": 50, "c": "Knowledge Support System (Sistema di supporto)"},
        {"id": 51, "c": "<script src='https://cdn.jsdelivr.net/x.js'></script>"},
        {"id": 52, "c": "<script>location='https://www.regione.campania.it/x'</script>"},
        {"id": 53, "c": '<iframe src="https://www.youtube.com/embed/x"></iframe>'},
        {
            "id": 54,
            "c": "location.href='mailto:'+String.fromCharCode(117,114,112,110,101,119,115)",
        },
    ],
)
def test_common_benign_web_content_is_not_flagged(row):
    assert code(row) is None


def test_front_controller_paths_are_not_upload_evidence():
    assert uploads({"id": 60, "c": "attachments/article/68/index.php"}) is None
    assert uploads({"id": 61, "c": "attachments/article/68/administrator/index.php"}) is None


def test_web_server_configuration_is_detected() -> None:
    match = code({"id": 70, "c": "AddType application/x-httpd-php .jpg"})
    assert match is not None and match.severity == "CRITICAL"
    assert "htaccess_php_handler" in _kinds(match)
    match = code({"id": 71, "c": "php_value auto_prepend_file /tmp/x.php"})
    assert match is not None and "php_value_directive" in _kinds(match)


def test_dead_drop_and_shortener_are_flagged() -> None:
    match = code({"id": 72, "c": "drop: https://pastebin.com/raw/abc123"})
    assert match is not None and "dead_drop_service" in _kinds(match)
    match = code({"id": 73, "c": "go to https://bit.ly/3xyz"})
    assert match is not None and "url_shortener" in _kinds(match)


def test_nested_base64_and_gzip_layers_are_decoded() -> None:
    import gzip

    inner = base64.b64encode(b"<script>alert(document.cookie)</script>" * 20)
    assert "base64_js_payload" in _kinds(code({"id": 74, "c": base64.b64encode(inner).decode()}))

    # Incompressible filler keeps the compressed blob above the 120-char
    # candidate threshold, like a real dropper payload.
    filler = bytes(range(256)).hex().encode() * 4
    payload = b"<?php system($_GET['c']); ?>" + filler
    blob = base64.b64encode(gzip.compress(payload)).decode()
    match = code({"id": 75, "c": blob})
    assert match is not None and match.severity == "CRITICAL"
    assert "base64_exec_request_input" in _kinds(match)


def test_single_byte_xor_payload_is_detected() -> None:
    plain = (
        b"<script>window.location='http://bad.example.tk/x';eval(document.cookie);</script>"
        * 20
    )
    xored = bytes(byte ^ 0x5A for byte in plain)
    match = code({"id": 76, "c": base64.b64encode(xored).decode()})
    assert match is not None
    assert "xor_encoded_payload" in _kinds(match)


@pytest.mark.parametrize(
    "value",
    [
        "аdmin",  # Cyrillic a
        "ad\u200bmin",  # zero-width space
        "аdmіn",  # Cyrillic a and i
    ],
)
def test_confusable_admin_login_is_flagged(value: str) -> None:
    match = accounts({"id": 80, "username": value, "email": "x@regione.example"})
    assert match is not None and match.severity == "HIGH"
    kinds = _kinds(match)
    assert kinds & {"confusable_admin_name", "invisible_characters_in_name", "mixed_script_name"}


def test_ascii_admin_login_is_not_a_confusable() -> None:
    match = accounts({"id": 81, "username": "admin", "email": "x@regione.example"})
    assert match is not None
    assert "mixed_script_name" not in _kinds(match)


def test_dns_exfil_label_ignores_hashes_and_real_hosts() -> None:
    bcrypt = "$2y$10$OCn/MW1C.1TwiVpbQTXDAOfhnE4A8Qgrvy6zXIl.zlSBErXexj.Ji"
    assert code({"id": 90, "c": bcrypt}) is None
    host = "https://autorizzazionifitosanitarie.regione.campania.it/"
    assert code({"id": 91, "c": host}) is None
    exfil = "k3j4h5g6k7l8m9n0p1q2r3s4t5u6v7w8.data.evil.tk"
    match = code({"id": 92, "c": exfil})
    assert match is not None and "dns_exfil_label" in _kinds(match)


def test_binary_blob_is_not_reported_as_text() -> None:
    blob = base64.b64encode(bytes(range(256)) * 4).decode()
    assert code({"id": 93, "c": blob}) is None


def test_benign_php_tag_in_base64_is_low():
    """Legitimate form-builder PHP (no execution primitive) is LOW, not HIGH."""
    payload = base64.b64encode(
        b"<?php $clubs = array('a' => 1); echo json_encode($clubs); ?>" + b" " * 200
    ).decode()
    match = code({"id": 30, "extras": payload})
    assert match is not None
    assert match.severity == "LOW"
    assert "base64_php_code" in _kinds(match)


def test_base64_php_with_dangerous_function_stays_high():
    """A decoded PHP payload calling system() remains HIGH/CRITICAL."""
    payload = base64.b64encode(b"<?php system($cmd); ?>" + b" " * 200).decode()
    match = code({"id": 31, "extras": payload})
    assert match is not None
    assert match.severity in {"HIGH", "CRITICAL"}
    assert any(k.startswith("base64_exec") for k in _kinds(match))


def test_base64_php_preg_replace_eval_modifier_is_high():
    payload = base64.b64encode(
        b"<?php preg_replace('/x/e', $code, $subject); ?>" + b" " * 200
    ).decode()
    match = code({"id": 32, "extras": payload})
    assert match is not None
    assert match.severity in {"HIGH", "CRITICAL"}
