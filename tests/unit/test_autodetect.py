"""Auto-detection: classify directory contents into scan modules."""

from __future__ import annotations

import gzip
import os
from pathlib import Path

import pytest
from typer.testing import CliRunner

from vindex.cli import app
from vindex.core.autodetect import classify_file, detect_targets

APACHE_LINE = (
    '1.2.3.4 - - [01/Dec/2026:10:00:00 +0000] "GET /index.php HTTP/1.1" '
    '200 12 "-" "curl/8.0"\n'
)
SYSLOG_LINE = (
    "Dec  1 10:00:00 host sshd[123]: Accepted publickey for root from 10.0.0.1\n"
)


def test_evtx_detected_by_extension_and_magic(tmp_path: Path) -> None:
    by_name = tmp_path / "Security.evtx"
    by_name.write_bytes(b"stub")
    renamed = tmp_path / "renamed.bin"
    renamed.write_bytes(b"ElfFile\x00" + b"\x00" * 64)

    assert classify_file(by_name) == "evtx"
    assert classify_file(renamed) == "evtx"


def test_logs_detected_by_name_content_and_rotations(tmp_path: Path) -> None:
    access = tmp_path / "access.log"
    access.write_text(APACHE_LINE, encoding="utf-8")
    rotated = tmp_path / "access.log.1"
    rotated.write_text(APACHE_LINE, encoding="utf-8")
    compressed = tmp_path / "error.log.gz"
    with gzip.open(compressed, "wt", encoding="utf-8") as handle:
        handle.write(APACHE_LINE)
    syslog = tmp_path / "syslog"
    syslog.write_text(SYSLOG_LINE, encoding="utf-8")
    # Extensionless file recognised by its structured content.
    sniffed = tmp_path / "httpd"
    sniffed.write_text(APACHE_LINE, encoding="utf-8")
    jsonl = tmp_path / "events.jsonl"
    jsonl.write_text(
        '{"ts":"2026-12-01T10:00:00Z","msg":"login"}\n'
        '{"ts":"2026-12-01T10:00:01Z","msg":"logout"}\n',
        encoding="utf-8",
    )
    ndjson = tmp_path / "events.ndjson"
    ndjson.write_text(
        '{"ts":"2026-12-01T10:00:00Z","msg":"login"}\n'
        '{"ts":"2026-12-01T10:00:01Z","msg":"logout"}\n',
        encoding="utf-8",
    )

    csv_log = tmp_path / "fortigate.csv"
    csv_log.write_text(
        "_time,srcip,dstip,dstport,action\n"
        "2026-12-01 10:00:00,1.2.3.4,5.6.7.8,443,allowed\n",
        encoding="utf-8",
    )
    tsv_log = tmp_path / "events.tsv"
    tsv_log.write_text(
        "_time\tsrcip\taction\n"
        "2026-12-01 10:00:00\t1.2.3.4\tallowed\n",
        encoding="utf-8",
    )
    csv_gz = tmp_path / "export.csv.gz"
    with gzip.open(csv_gz, "wt", encoding="utf-8") as handle:
        handle.write("_time,srcip,action\n2026-12-01 10:00:00,1.2.3.4,allowed\n")

    for path in (
        access,
        rotated,
        compressed,
        syslog,
        sniffed,
        jsonl,
        ndjson,
        csv_log,
        tsv_log,
        csv_gz,
    ):
        assert classify_file(path) == "logs", path


def test_logs_detected_with_apache_daily_and_legacy_rotations(tmp_path: Path) -> None:
    from vindex.core.autodetect import _is_log_name

    names = (
        "access.log-20261216-00",
        "error.log-20261216-00",
        "access.log.4",
        "other_vhosts_access.log.5",
        "error.log.3_old",
        "ssl_request_log-20260614",
    )
    for name in names:
        assert _is_log_name(Path(name)), name
        path = tmp_path / name
        path.write_text("", encoding="utf-8")
        assert classify_file(path) == "logs", name
    assert not _is_log_name(Path("error.log.php"))
    assert not _is_log_name(Path("config.php"))


def test_non_logs_go_to_files_module(tmp_path: Path) -> None:
    php = tmp_path / "shell.php"
    php.write_text("<?php system($_GET['c']); ?>", encoding="utf-8")
    html = tmp_path / "index.html"
    html.write_text("<html><body>hello</body></html>", encoding="utf-8")
    binary = tmp_path / "payload.exe"
    binary.write_bytes(b"MZ\x00\x00binary payload")
    text = tmp_path / "notes.txt"
    text.write_text("just some notes\nno structure here\n", encoding="utf-8")

    for path in (php, html, binary, text):
        assert classify_file(path) == "files", path


def test_auto_detection_does_not_read_ordinary_web_assets(tmp_path: Path, monkeypatch):
    web = tmp_path / "www"
    web.mkdir()
    (web / "photo.jpg").write_bytes(b"\xff\xd8\xff\xe0" + b"x" * 1024)
    (web / "index.html").write_text("<html>hello</html>", encoding="utf-8")
    (web / "app.js").write_text("console.log('hello');", encoding="utf-8")
    (web / "style.css").write_text("body { color: red; }", encoding="utf-8")
    (web / "template.twig").write_text("{{ page.title }}", encoding="utf-8")
    (web / "messages.po").write_text('msgid "hello"', encoding="utf-8")

    opened: list[Path] = []
    real_open = Path.open

    def tracked(self: Path, *args, **kwargs):
        opened.append(self)
        return real_open(self, *args, **kwargs)

    monkeypatch.setattr(Path, "open", tracked)
    detection = detect_targets([str(web)])

    assert len(detection.files) == 6
    assert opened == []


def test_detect_targets_routes_and_respects_exclude(tmp_path: Path) -> None:
    (tmp_path / "logs").mkdir()
    (tmp_path / "www").mkdir()
    (tmp_path / "logs" / "access.log").write_text(APACHE_LINE, encoding="utf-8")
    (tmp_path / "www" / "index.php").write_text("<?php ?>", encoding="utf-8")
    (tmp_path / "www" / "ignored.log").write_text(APACHE_LINE, encoding="utf-8")
    (tmp_path / "Security.evtx").write_bytes(b"ElfFile\x00")

    detection = detect_targets([str(tmp_path)], exclude=["**/ignored.log"])

    assert [p.name for p in detection.evtx] == ["Security.evtx"]
    assert [p.name for p in detection.logs] == ["access.log"]
    assert [p.name for p in detection.files] == ["index.php"]
    assert detection.total == 3


def test_detect_targets_missing_raises(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        detect_targets([str(tmp_path / "missing")])


def test_cli_auto_dry_run_routes_modules(tmp_path: Path) -> None:
    evidence = tmp_path / "evidence"
    evidence.mkdir()
    (evidence / "Security.evtx").write_bytes(b"ElfFile\x00")
    (evidence / "access.log").write_text(APACHE_LINE, encoding="utf-8")
    (evidence / "shell.php").write_text("<?php system('id'); ?>", encoding="utf-8")

    result = CliRunner().invoke(
        app,
        ["scan", "--no-persistent", "--auto", str(evidence), "--dry-run"],
    )

    assert result.exit_code == 0, result.output
    assert "Auto-detect" in result.output
    assert "1 evtx" in result.output
    assert "1 log(s)" in result.output
    assert "1 other file(s)" in result.output
    assert "modules: files, logs, evtx" in result.output
    # Console width wraps long paths: flatten newlines before matching names.
    flat = result.output.replace("\n", "")
    assert "shell.php" in flat
    assert "access.log" in flat
    assert "Security.evtx" in flat


def test_cli_auto_respects_explicit_modules(tmp_path: Path) -> None:
    evidence = tmp_path / "evidence"
    evidence.mkdir()
    (evidence / "Security.evtx").write_bytes(b"ElfFile\x00")
    (evidence / "access.log").write_text(APACHE_LINE, encoding="utf-8")

    result = CliRunner().invoke(
        app,
        ["scan", "--no-persistent", "--modules", "logs", "--auto", str(evidence), "--dry-run"],
    )

    assert result.exit_code == 0, result.output
    modules_line = result.output.split("modules:")[1].split("\n")[0]
    assert "logs" in modules_line
    assert "files" not in modules_line
    assert "evtx" not in modules_line


def test_cli_auto_empty_directory_errors(tmp_path: Path) -> None:
    empty = tmp_path / "empty"
    empty.mkdir()

    result = CliRunner().invoke(
        app, ["scan", "--no-persistent", "--auto", str(empty), "--dry-run"]
    )

    assert result.exit_code == 1
    assert "Auto-detect found no files" in result.output


RANSOM_NOTE = (
    "ALL YOUR FILES ARE ENCRYPTED. Decrypt through tor browser: "
    "http://abcdefghijklmnop234567.onion/decrypt\n"
    "Contact: help@mail.example.com\n"
    "HYFlock decrypt restore wallet bitcoin victim payment\n"
)


def test_detect_targets_finds_ransomware_note_and_suffix(tmp_path: Path) -> None:
    evidence = tmp_path / "evidence"
    evidence.mkdir()
    note = evidence / "How to Restore My Files.txt"
    note.write_text(RANSOM_NOTE, encoding="utf-8")
    encrypted = evidence / "document.pdf.locked_06229f08ca7d"
    encrypted.write_bytes(b"encrypted")

    detection = detect_targets([str(evidence)])

    assert detection.ransomware == [str(evidence)]
    assert note in detection.files
    assert encrypted in detection.files


def test_detect_targets_finds_ransom_note_with_custom_extension(tmp_path: Path) -> None:
    evidence = tmp_path / "evidence"
    evidence.mkdir()
    (evidence / "How to Restore My Files.HYFlock").write_text(RANSOM_NOTE, encoding="utf-8")

    detection = detect_targets([str(evidence)])

    assert detection.ransomware == [str(evidence)]


def test_detect_targets_finds_custom_ransomware_extension(tmp_path: Path) -> None:
    evidence = tmp_path / "evidence"
    evidence.mkdir()
    for name in ("a.pdf", "b.docx", "c.jpg"):
        (evidence / f"{name}.HYFlock").write_bytes(b"encrypted")

    detection = detect_targets([str(evidence)])

    assert detection.ransomware == [str(evidence)]


def test_detect_targets_ignores_plain_text_for_ransomware(tmp_path: Path) -> None:
    evidence = tmp_path / "evidence"
    evidence.mkdir()
    (evidence / "notes.txt").write_text("ordinary meeting notes", encoding="utf-8")
    (evidence / "archive.bak").write_bytes(b"backup")

    detection = detect_targets([str(evidence)])

    assert detection.ransomware == []


def test_cli_auto_enables_ransomware_pass(tmp_path: Path) -> None:
    evidence = tmp_path / "evidence"
    evidence.mkdir()
    (evidence / "How to Restore My Files.txt").write_text(RANSOM_NOTE, encoding="utf-8")

    result = CliRunner().invoke(
        app,
        ["scan", "--no-persistent", "--auto", str(evidence), "--dry-run"],
    )

    assert result.exit_code == 0, result.output
    assert "ransomware indicators found" in result.output
    assert "ransomware:" in result.output


def test_cli_auto_respects_modules_for_ransomware(tmp_path: Path) -> None:
    evidence = tmp_path / "evidence"
    evidence.mkdir()
    (evidence / "How to Restore My Files.txt").write_text(RANSOM_NOTE, encoding="utf-8")
    (evidence / "access.log").write_text(APACHE_LINE, encoding="utf-8")

    result = CliRunner().invoke(
        app,
        [
            "scan",
            "--no-persistent",
            "--modules",
            "logs",
            "--auto",
            str(evidence),
            "--dry-run",
        ],
    )

    assert result.exit_code == 0, result.output
    assert "ransomware indicators found" not in result.output
    assert "ransomware:" not in result.output


def test_detect_targets_reports_unreadable_subdirectory(tmp_path: Path, monkeypatch) -> None:
    base = tmp_path / "evidence"
    base.mkdir()
    (base / "ok.log").write_text(APACHE_LINE, encoding="utf-8")
    bad = base / "bad"
    bad.mkdir()
    real_scandir = os.scandir

    def _scandir(path):
        if os.fspath(path) == str(bad):
            raise OSError(5, "Input/output error", str(bad))
        return real_scandir(path)

    monkeypatch.setattr(os, "scandir", _scandir)
    detection = detect_targets([str(base)])

    assert [path.name for path in detection.logs] == ["ok.log"]
    assert any("Input/output error" in error for error in detection.errors)


def test_cli_auto_unreadable_target_reports_oserror(tmp_path: Path, monkeypatch) -> None:
    base = tmp_path / "evidence"
    base.mkdir()
    real_scandir = os.scandir

    def _scandir(path):
        if os.fspath(path) == str(base):
            raise OSError(5, "Input/output error", str(base))
        return real_scandir(path)

    monkeypatch.setattr(os, "scandir", _scandir)
    result = CliRunner().invoke(
        app, ["scan", "--no-persistent", "--auto", str(base), "--dry-run"]
    )

    assert result.exit_code == 1
    assert "Auto-detect found no files" in result.output
    assert "Input/output error" in result.output


def test_cli_auto_warns_on_unreadable_subdirectory(tmp_path: Path, monkeypatch) -> None:
    base = tmp_path / "evidence"
    base.mkdir()
    (base / "ok.log").write_text(APACHE_LINE, encoding="utf-8")
    bad = base / "bad"
    bad.mkdir()
    real_scandir = os.scandir

    def _scandir(path):
        if os.fspath(path) == str(bad):
            raise OSError(5, "Input/output error", str(bad))
        return real_scandir(path)

    monkeypatch.setattr(os, "scandir", _scandir)
    result = CliRunner().invoke(
        app, ["scan", "--no-persistent", "--auto", str(base), "--dry-run"]
    )

    assert result.exit_code == 0, result.output
    assert "path error(s)" in result.output
    assert "Input/output error" in result.output
