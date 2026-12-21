"""Read Windows Event Log (.evtx) files without memory mapping.

``python-evtx`` maps the whole file with ``mmap(2)``. On a failing disk, a read
of a mapped page fails with ``EIO`` at page-fault level and the kernel delivers
``SIGBUS``: the process dies with a core dump instead of raising a Python
exception, aborting the whole scan. This module keeps python-evtx's parser but
reads the file through ordinary ``read()`` calls, one 64 KiB EVTX chunk at a
time, so damaged sectors surface as ``OSError`` and are reported as per-file
scan errors.
"""

from __future__ import annotations

import os
from collections.abc import Iterator
from pathlib import Path
from typing import Any, BinaryIO

from vindex.exceptions import VindexError

_CHUNK_SIZE = 0x10000
_HEADER_SIZE = 0x1000
_MISSING_EVTX_MESSAGE = (
    "EVTX scanning requires the 'python-evtx' package. "
    "Install it with: pip install python-evtx"
)


def _load_evtx_parser() -> tuple[Any, Any]:
    try:
        from Evtx.Evtx import ChunkHeader, FileHeader  # type: ignore[import-not-found]
    except ImportError as exc:
        raise VindexError(_MISSING_EVTX_MESSAGE) from exc
    return FileHeader, ChunkHeader


def ensure_evtx_available() -> None:
    """Raise :class:`VindexError` when python-evtx is not installed."""

    _load_evtx_parser()


def _render_root_cached(
    root_node: Any, e_nodes: Any, escape_value: Any, validate_name: Any
) -> str:
    """Render a root node using cached templates, including nested BXml."""

    subs = root_node.substitutions()
    for sub in subs:
        if isinstance(sub, str):
            raise RuntimeError("string sub?")
        if sub is None:
            raise RuntimeError("null sub?")
    template = root_node.template_instance().template()
    acc: list[str] = []

    def rec(node: Any) -> None:
        if isinstance(node, e_nodes.EndOfStreamNode):
            pass
        elif isinstance(node, e_nodes.OpenStartElementNode):
            acc.append("<")
            acc.append(node.tag_name())
            for child in node.children():
                if isinstance(child, e_nodes.AttributeNode):
                    acc.append(" ")
                    acc.append(validate_name(child.attribute_name().string()))
                    acc.append('="')
                    rec(child.attribute_value())
                    acc.append('"')
            acc.append(">")
            for child in node.children():
                rec(child)
            acc.append("</")
            acc.append(validate_name(node.tag_name()))
            acc.append(">\n")
        elif isinstance(
            node,
            (
                e_nodes.CloseStartElementNode,
                e_nodes.CloseEmptyElementNode,
                e_nodes.CloseElementNode,
                e_nodes.AttributeNode,
            ),
        ):
            pass
        elif isinstance(node, e_nodes.ValueNode):
            acc.append(escape_value(node.children()[0].string()))
        elif isinstance(node, e_nodes.CDataSectionNode):
            acc.append("<![CDATA[")
            acc.append(escape_value(node.cdata()))
            acc.append("]]>")
        elif isinstance(node, e_nodes.EntityReferenceNode):
            acc.append(escape_value(node.entity_reference()))
        elif isinstance(node, e_nodes.ProcessingInstructionTargetNode):
            acc.append(escape_value(node.processing_instruction_target()))
        elif isinstance(node, e_nodes.ProcessingInstructionDataNode):
            acc.append(escape_value(node.string()))
        elif isinstance(node, e_nodes.TemplateInstanceNode):
            raise RuntimeError("unexpected TemplateInstanceNode")
        elif isinstance(
            node, (e_nodes.NormalSubstitutionNode, e_nodes.ConditionalSubstitutionNode)
        ):
            sub = subs[node.index()]
            if isinstance(sub, e_nodes.BXmlTypeNode):
                acc.append(_render_root_cached(sub.root(), e_nodes, escape_value, validate_name))
            else:
                acc.append(escape_value(sub.string()))
        elif isinstance(node, e_nodes.StreamStartNode):
            pass

    for child in template.children():
        rec(child)
    return "".join(acc)


def record_xml(record: Any) -> str:
    """Render an EVTX record reusing the chunk's cached template node.

    python-evtx's ``Record.xml()`` builds a fresh ``TemplateNode`` for every
    record and also for nested ``BXmlType`` substitutions, re-parsing the
    binary XML template each time. Templates are immutable within a chunk and
    ``ChunkHeader.templates()`` already memoizes them, so reusing the cached
    nodes avoids that repeated parse.
    """

    try:
        from Evtx import Nodes as e_nodes  # type: ignore[import-not-found]
        from Evtx.Views import escape_value, validate_name  # type: ignore[import-not-found]

        return _render_root_cached(
            record.root(), e_nodes, escape_value, validate_name
        )
    except Exception:
        # Unusual/malformed templates keep the exact python-evtx behaviour.
        return record.xml()


class SafeEvtx:
    """Drop-in replacement for ``Evtx.Evtx.Evtx`` that never mmaps the file.

    Only the interface used by the EVTX scanner is implemented: context manager,
    :meth:`chunks` and :meth:`records`. Each chunk is parsed with python-evtx's
    own ``ChunkHeader`` from a bytes buffer containing that single 64 KiB chunk
    (chunk-relative offsets are preserved by passing offset 0).
    """

    def __init__(self, filename: str | Path) -> None:
        self._filename = str(filename)
        self._handle: BinaryIO | None = None
        self._chunk_header_cls: Any = None
        self._first_chunk_offset = 0
        self._chunk_count = 0

    def __enter__(self) -> SafeEvtx:
        FileHeader, ChunkHeader = _load_evtx_parser()
        handle = open(self._filename, "rb")
        try:
            header = FileHeader(handle.read(_HEADER_SIZE), 0x0)
            chunk_size = header.header_chunk_size()
            declared = header.chunk_count()
            file_size = os.fstat(handle.fileno()).st_size
        except BaseException:
            handle.close()
            raise
        self._handle = handle
        self._chunk_header_cls = ChunkHeader
        self._first_chunk_offset = chunk_size
        # Same bounds as python-evtx's FileHeader.chunks(): only complete
        # 64 KiB chunks present in the file, capped by the declared count.
        available = (file_size - chunk_size) // _CHUNK_SIZE if file_size > chunk_size else 0
        self._chunk_count = max(0, min(declared, available))
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        handle = self._handle
        self._handle = None
        if handle is not None:
            try:
                handle.close()
            except OSError:
                pass

    def chunks(self) -> Iterator[SafeChunk]:
        for index in range(self._chunk_count):
            offset = self._first_chunk_offset + index * _CHUNK_SIZE
            yield SafeChunk(self, offset)

    def records(self) -> Iterator[Any]:
        for chunk in self.chunks():
            yield from chunk.records()

    def _read_chunk(self, offset: int) -> bytes:
        handle = self._handle
        if handle is None:
            raise ValueError("EVTX reader is not open")
        handle.seek(offset)
        data = handle.read(_CHUNK_SIZE)
        if len(data) != _CHUNK_SIZE:
            raise OSError(
                f"short read while reading EVTX chunk at offset {offset} "
                f"({len(data)} of {_CHUNK_SIZE} bytes)"
            )
        return data


class SafeChunk:
    """Lazily read one 64 KiB EVTX chunk; parsing offsets stay chunk-relative."""

    def __init__(self, reader: SafeEvtx, offset: int) -> None:
        self._reader = reader
        self._offset = offset

    def records(self) -> Iterator[Any]:
        data = self._reader._read_chunk(self._offset)
        chunk = self._reader._chunk_header_cls(data, 0x0)
        yield from chunk.records()
