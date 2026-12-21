"""Unit tests for the reversible pseudonymization package.

Covers generators (format preservation, determinism), the priority registry
(overlap resolution), the SQLite mapping store (round-trip, determinism), the
handler wrapper (delegation + meta flag) and the Pseudonymizer orchestrator.
"""

from __future__ import annotations

import sqlite3
from pathlib import Path

from vindex.config import PseudonymizationConfig
from vindex.models import RuleMatch, ScanResult
from vindex.pseudo import (
    Generators,
    MappingStore,
    Pseudonymizer,
    PseudonymizingHandler,
    TypeRegistry,
)

# -- generators --------------------------------------------------------------


def test_email_generator_is_stable_and_shaped():
    assert Generators.email("a@b.com", 1) == Generators.email("a@b.com", 1)
    assert "@" in Generators.email("a@b.com", 3)


def test_ipv4_private_stays_private_and_public_is_documentation():
    assert Generators.ipv4("192.168.1.10", 5).startswith("10.")
    assert Generators.ipv4("8.8.8.8", 5).startswith("198.51.100.")


def test_ipv6_is_documentation_range():
    assert Generators.ipv6("2001:4860::1", 7).startswith("2001:db8::")


def test_credit_card_is_luhn_valid():
    token = Generators.credit_card("4111 1111 1111 1111", 2)
    digits = [int(ch) for ch in token]
    checksum = 0
    for index, digit in enumerate(reversed(digits)):
        if index % 2 == 1:
            digit *= 2
            if digit > 9:
                digit -= 9
        checksum += digit
    assert checksum % 10 == 0
    assert len(token) == 16


def test_pk_and_table_tokens_are_stable():
    assert Generators.pk("42", 9) == "pk_9"
    assert Generators.table("users", 4) == "table_4"


# -- registry ----------------------------------------------------------------


def test_registry_email_beats_fqdn_on_overlap():
    registry = TypeRegistry()
    matches = registry.find_all("mail me at bob@evil-c2.com now")
    categories = {m.category for m in matches}
    # The domain inside the address must not be separately replaced.
    assert "email" in categories
    assert "fqdn" not in categories


def test_registry_url_beats_fqdn():
    registry = TypeRegistry()
    matches = registry.find_all("see https://evil-c2.com/path")
    assert any(m.category == "url" for m in matches)
    assert all(m.category != "fqdn" for m in matches)


def test_registry_returns_non_overlapping_sorted_matches():
    registry = TypeRegistry()
    text = "ip 10.0.0.5 and 8.8.8.8"
    matches = registry.find_all(text)
    spans = [(m.start, m.end) for m in matches]
    assert spans == sorted(spans)
    for (_s1, e1), (s2, _e2) in zip(spans, spans[1:], strict=False):
        assert e1 <= s2


def test_registry_empty_text():
    assert TypeRegistry().find_all("") == []


# -- mapping store -----------------------------------------------------------


def test_store_round_trip_and_determinism(tmp_path: Path):
    store = MappingStore("scan-x", tmp_path)
    try:
        first = store.get_or_create("email", "a@b.com", Generators.email)
        second = store.get_or_create("email", "a@b.com", Generators.email)
        assert first == second
        assert store.get_original("email", first) == "a@b.com"
        assert store.find_original(first) == "a@b.com"
        exported = store.export_all()
        assert exported["email"]["a@b.com"] == first
    finally:
        store.close()


def test_store_persists_across_reopen(tmp_path: Path):
    store = MappingStore("scan-y", tmp_path)
    token = store.get_or_create("fqdn", "evil-c2.com", Generators.fqdn)
    store.close()

    reopened = MappingStore.from_path(store.db_path)
    try:
        assert reopened.get_original("fqdn", token) == "evil-c2.com"
    finally:
        reopened.close()


def test_store_counter_continues_for_distinct_values(tmp_path: Path):
    store = MappingStore("scan-z", tmp_path)
    try:
        a = store.get_or_create("email", "a@x.com", Generators.email)
        b = store.get_or_create("email", "b@x.com", Generators.email)
        assert a != b
    finally:
        store.close()


def test_store_creates_db_file(tmp_path: Path):
    store = MappingStore("scan-file", tmp_path)
    store.get_or_create("ipv4", "10.0.0.1", Generators.ipv4)
    store.close()
    assert (tmp_path / "scan-file_pseudo.db").exists()
    # Mapping DB is a valid SQLite file with the expected table.
    conn = sqlite3.connect(tmp_path / "scan-file_pseudo.db")
    try:
        tables = {
            row[0]
            for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")
        }
        assert "mappings" in tables
    finally:
        conn.close()


def test_store_unified_db_scopes_by_scan(tmp_path: Path):
    db_path = tmp_path / "vindex_output.sqlite"
    a = MappingStore.from_output(db_path, "scan-a")
    b = MappingStore.from_output(db_path, "scan-b")
    try:
        token_a = a.get_or_create("email", "bob@evil.com", Generators.email)
        token_b = b.get_or_create("email", "bob@evil.com", Generators.email)
        # Independent counters per scan; each store sees only its own rows.
        assert token_a == token_b
        assert a.pairs() == [(token_a, "bob@evil.com")]
        assert b.pairs() == [(token_b, "bob@evil.com")]
        b.get_or_create("email", "alice@good.com", Generators.email)
        assert "alice@good.com" not in a.export_all()["email"]
        assert a.get_original("email", token_a) == "bob@evil.com"
        assert a.find_original(token_a) == "bob@evil.com"
    finally:
        a.close()
        b.close()


# -- handler wrapper ---------------------------------------------------------


class _RecordingHandler:
    """Minimal handler that records what it was asked to write."""

    def __init__(self) -> None:
        self.matches: list[RuleMatch] = []
        self.results: list[ScanResult] = []
        self.finalized = False

    def write_match(self, match: RuleMatch) -> None:
        self.matches.append(match)

    def write_result(self, result: ScanResult) -> None:
        self.results.append(result)

    def finalize(self) -> None:
        self.finalized = True


def _pseudo(tmp_path: Path) -> Pseudonymizer:
    return Pseudonymizer(
        scan_id="handler-scan",
        mapping_dir=tmp_path,
        config=PseudonymizationConfig(enabled=True),
    )


def test_handler_pseudonymizes_and_flags_meta(tmp_path: Path):
    pseudo = _pseudo(tmp_path)
    inner = _RecordingHandler()
    handler = PseudonymizingHandler(inner, pseudo)
    match = RuleMatch(
        rule_id="r1",
        rule_type="DSL",
        rule_name="n",
        severity="HIGH",
        matched_data={"email": "bob@evil.com"},
        row_pk=2,
        table="users",
    )

    handler.write_match(match)

    written = inner.matches[0]
    assert written is not match  # original untouched
    assert match.matched_data["email"] == "bob@evil.com"
    assert written.matched_data["email"] != "bob@evil.com"
    assert written.meta["_pseudonymized"] is True
    pseudo.close()


def test_handler_delegates_result_and_finalize(tmp_path: Path):
    pseudo = _pseudo(tmp_path)
    inner = _RecordingHandler()
    handler = PseudonymizingHandler(inner, pseudo)
    result = ScanResult(table="users", schema="", rows_scanned=1, columns_scanned=1)

    handler.write_result(result)
    handler.finalize()

    assert inner.results == [result]
    assert inner.finalized is True
    pseudo.close()


# -- orchestrator ------------------------------------------------------------


def test_pseudonymizer_preserves_listed_fields(tmp_path: Path):
    pseudo = _pseudo(tmp_path)
    match = RuleMatch(
        rule_id="r1",
        rule_type="IOC",
        rule_name="n",
        severity="CRITICAL",
        tags=["c2"],
        matched_data={"email": "x@evil.com", "timestamp": "2026-01-01T00:00:00Z"},
        row_pk=7,
        table="users",
    )

    safe = pseudo.pseudonymize_match(match, {"matched_data", "row_pk", "table"})

    assert safe.matched_data["timestamp"] == "2026-01-01T00:00:00Z"
    assert safe.matched_data["email"] != "x@evil.com"
    assert safe.row_pk != 7
    assert safe.table != "users"
    # Original is unchanged.
    assert match.matched_data["email"] == "x@evil.com"
    pseudo.close()


def test_pseudonymizer_pk_scoped_per_table(tmp_path: Path):
    pseudo = _pseudo(tmp_path)
    a = RuleMatch(rule_id="r", rule_type="DSL", rule_name="n", severity="LOW",
                  row_pk=1, table="users")
    b = RuleMatch(rule_id="r", rule_type="DSL", rule_name="n", severity="LOW",
                  row_pk=1, table="orders")

    safe_a = pseudo.pseudonymize_match(a, {"row_pk", "table"})
    safe_b = pseudo.pseudonymize_match(b, {"row_pk", "table"})
    # Same id in different tables must not collapse to the same token.
    assert safe_a.row_pk != safe_b.row_pk
    pseudo.close()


def test_pseudonymizer_custom_type_fallback(tmp_path: Path):
    config = PseudonymizationConfig(
        enabled=True,
        custom_types=[
            {
                "name": "employee_id",
                "pattern": r"MAT-\d{6}",
                "generator": "does.not.exist:func",
            }
        ],
    )
    pseudo = Pseudonymizer(scan_id="custom", mapping_dir=tmp_path, config=config)
    match = RuleMatch(
        rule_id="r",
        rule_type="DSL",
        rule_name="n",
        severity="LOW",
        matched_data={"note": "employee MAT-123456 seen"},
    )

    safe = pseudo.pseudonymize_match(match, {"matched_data"})
    note = safe.matched_data["note"]
    assert "MAT-123456" not in note
    assert "custom_employee_id_" in note
    pseudo.close()