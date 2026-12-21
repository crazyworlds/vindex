"""Safe EVTX reader: no mmap, chunk error handling and scanner reporting."""

from __future__ import annotations

import asyncio
import os
import struct
from pathlib import Path

import pytest

from vindex.config import VindexSettings
from vindex.core import evtx_scanner
from vindex.core.evtx_reader import SafeEvtx, record_xml
from vindex.core.evtx_scanner import EvtxScanner
from vindex.rules.sigma_engine import SigmaEngine


def _minimal_evtx(chunk_count: int = 1, chunks: int = 1) -> bytes:
    """Build a header + empty chunk(s); python-evtx parses it with 0 records."""

    header = bytearray(0x1000)
    header[0:8] = b"ElfFile\x00"
    struct.pack_into("<HH", header, 0x28, 0x1000, chunk_count)
    chunk = bytearray(0x10000)
    chunk[0:8] = b"ElfChnk\x00"
    struct.pack_into("<III", chunk, 0x28, 0x200, 0x200, 0x200)
    return bytes(header) + bytes(chunk) * chunks


def _settings(tmp_path: Path, path: Path) -> VindexSettings:
    return VindexSettings.model_validate(
        {
            "scan": {"modules": ["evtx"], "max_workers": 1, "use_processes": False},
            "evtx": {
                "paths": [str(path)],
                "extra_sigma_dirs": [],
                "yara_dirs": [],
                "ioc_matching": False,
            },
            "rules": {"yara_dirs": [], "sigma_dirs": [], "python_dirs": [], "dsl_dirs": []},
            "iocs": {"dirs": [], "csv_files": [], "misp_files": [], "stix_files": []},
            "scenarios": {"enabled": False},
            "output": {"handlers": [{"type": "jsonl", "path": str(tmp_path / "out.jsonl")}]},
        }
    )


def test_safe_evtx_reads_without_mmap(tmp_path, monkeypatch):
    path = tmp_path / "empty.evtx"
    path.write_bytes(_minimal_evtx(chunk_count=2, chunks=1))
    import mmap

    def _forbid(*args, **kwargs):
        raise AssertionError("EVTX reader must not mmap evidence files")

    monkeypatch.setattr(mmap, "mmap", _forbid)
    with SafeEvtx(path) as reader:
        chunks = list(reader.chunks())
        assert len(chunks) == 1  # capped by the single complete chunk on disk
        assert list(reader.records()) == []


def test_safe_evtx_raises_oserror_on_chunk_read_error(tmp_path, monkeypatch):
    path = tmp_path / "damaged.evtx"
    path.write_bytes(_minimal_evtx())

    def _broken(self, offset):
        raise OSError(5, "Input/output error", str(path))

    monkeypatch.setattr(SafeEvtx, "_read_chunk", _broken)
    with SafeEvtx(path) as reader:
        chunk = next(iter(reader.chunks()))
        with pytest.raises(OSError, match="Input/output error"):
            list(chunk.records())
        with pytest.raises(OSError, match="Input/output error"):
            list(reader.records())


def test_scan_reports_chunk_io_error_instead_of_crashing(tmp_path, monkeypatch):
    path = tmp_path / "damaged.evtx"
    path.write_bytes(_minimal_evtx())

    def _broken(self, offset):
        raise OSError(5, "Input/output error", str(path))

    monkeypatch.setattr(SafeEvtx, "_read_chunk", _broken)
    scanner = EvtxScanner(_settings(tmp_path, path), SigmaEngine(mode="memory"), [], [], None)
    result = asyncio.run(scanner.scan())[0]
    assert result.rows_scanned == 0
    assert len(result.errors) == 1
    assert "Input/output error" in result.errors[0]


def test_evtx_scanner_reports_unreadable_subdirectory(tmp_path, monkeypatch):
    path = tmp_path / "empty.evtx"
    path.write_bytes(_minimal_evtx())
    bad = tmp_path / "bad"
    bad.mkdir()
    real_scandir = os.scandir

    def _scandir(directory):
        if os.fspath(directory) == str(bad):
            raise OSError(5, "Input/output error", str(bad))
        return real_scandir(directory)

    monkeypatch.setattr(os, "scandir", _scandir)
    scanner = EvtxScanner(
        _settings(tmp_path, tmp_path), SigmaEngine(mode="memory"), [], [], None
    )
    result = asyncio.run(scanner.scan())[0]
    assert result.files_scanned == 1
    assert any("Input/output error" in error for error in result.errors)


def test_record_xml_uses_cached_renderer(monkeypatch):
    import vindex.core.evtx_reader as reader

    root = object()

    class _Record:
        def root(self):
            return root

        def xml(self):
            raise AssertionError("slow fallback must not run")

    seen = []

    def _render(node, e_nodes, escape_value, validate_name):
        seen.append(node)
        return "<Event/>"

    monkeypatch.setattr(reader, "_render_root_cached", _render)
    assert record_xml(_Record()) == "<Event/>"
    assert seen == [root]


def test_record_xml_falls_back_to_record_xml_on_unusual_template(monkeypatch):
    class _Instance:
        def template(self):
            raise KeyError("not resident")

    class _Root:
        def template_instance(self):
            return _Instance()

        def substitutions(self):
            return []

    class _Record:
        def root(self):
            return _Root()

        def xml(self):
            return "<Fallback/>"

    assert record_xml(_Record()) == "<Fallback/>"


def test_scan_reports_header_read_error_instead_of_crashing(tmp_path, monkeypatch):
    path = tmp_path / "unreadable.evtx"
    path.write_bytes(_minimal_evtx())

    def _broken(self):
        raise OSError(5, "Input/output error", str(path))

    monkeypatch.setattr(SafeEvtx, "__enter__", _broken)
    assert evtx_scanner._count_chunks(path) is None
    scanner = EvtxScanner(_settings(tmp_path, path), SigmaEngine(mode="memory"), [], [], None)
    result = asyncio.run(scanner.scan())[0]
    assert result.rows_scanned == 0
    assert len(result.errors) == 1
    assert "Input/output error" in result.errors[0]


class _FakeRecord:
    def __init__(self, number):
        self._number = number

    def record_num(self):
        return self._number

    def timestamp(self):
        from datetime import UTC, datetime

        return datetime(2026, 12, 1, 10, 0, tzinfo=UTC)


class _FakeChunk:
    def __init__(self, items):
        self._items = items

    def records(self):
        for item in self._items:
            if isinstance(item, Exception):
                raise item
            yield item


def _fake_evtx_class(chunks):
    class _FakeEvtx:
        def __init__(self, filename):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def chunks(self):
            yield from chunks

    return _FakeEvtx


def test_corrupt_record_is_skipped_and_rest_of_chunk_scanned(tmp_path, monkeypatch):
    path = tmp_path / "partial.evtx"
    path.write_bytes(_minimal_evtx())
    chunks = [_FakeChunk([_FakeRecord(1), _FakeRecord(2), _FakeRecord(3)])]
    monkeypatch.setattr(
        evtx_scanner,
        "_load_evtx_class",
        lambda: _fake_evtx_class(chunks),
    )

    def _record_xml(record):
        if record.record_num() == 2:
            raise KeyError(138)
        return "<Event/>"

    logs = []
    monkeypatch.setattr(evtx_scanner, "record_xml", _record_xml)
    monkeypatch.setattr(evtx_scanner, "log", lambda message, **kwargs: logs.append(message))
    scanner = EvtxScanner(_settings(tmp_path, path), SigmaEngine(mode="memory"), [], [], None)
    result = asyncio.run(scanner.scan())[0]
    assert result.rows_scanned == 2
    assert result.errors == []
    assert any("skipped 1 malformed record(s)" in line for line in logs)


def test_corrupt_chunk_is_skipped_and_next_chunk_scanned(tmp_path, monkeypatch):
    path = tmp_path / "partial.evtx"
    path.write_bytes(_minimal_evtx())
    chunks = [
        _FakeChunk([_FakeRecord(1), RuntimeError("record offset beyond chunk")]),
        _FakeChunk([_FakeRecord(2)]),
    ]
    monkeypatch.setattr(
        evtx_scanner,
        "_load_evtx_class",
        lambda: _fake_evtx_class(chunks),
    )
    logs = []
    monkeypatch.setattr(evtx_scanner, "record_xml", lambda record: "<Event/>")
    monkeypatch.setattr(evtx_scanner, "log", lambda message, **kwargs: logs.append(message))
    scanner = EvtxScanner(_settings(tmp_path, path), SigmaEngine(mode="memory"), [], [], None)
    result = asyncio.run(scanner.scan())[0]
    assert result.rows_scanned == 2
    assert result.errors == []
    assert any("skipped 1 corrupt chunk(s)" in line for line in logs)


def test_corrupt_chunk_is_skipped_in_chunk_range_mode(tmp_path, monkeypatch):
    path = tmp_path / "partial.evtx"
    path.write_bytes(_minimal_evtx())
    chunks = [
        _FakeChunk([RuntimeError("bad chunk")]),
        _FakeChunk([_FakeRecord(7)]),
        _FakeChunk([_FakeRecord(8)]),
    ]
    monkeypatch.setattr(
        evtx_scanner,
        "_load_evtx_class",
        lambda: _fake_evtx_class(chunks),
    )
    monkeypatch.setattr(evtx_scanner, "record_xml", lambda record: "<Event/>")
    scanner = EvtxScanner(_settings(tmp_path, path), SigmaEngine(mode="memory"), [], [], None)
    records = list(scanner._iter_records_range(path, 0, 2))
    assert [item[0] for item in records] == [7]
