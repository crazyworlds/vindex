"""Sigma rule engine: in-memory evaluation with optional SQL translation.

The in-memory evaluator implements the commonly used Sigma detection subset:

* selection maps of ``field`` / ``field|modifier`` -> literal, list or wildcard
* modifiers: ``contains``, ``startswith``, ``endswith``, ``re``, ``base64``,
  ``all`` (require every list value) and ``any`` (default for lists)
* conditions: identifiers, ``and`` / ``or`` / ``not``, parentheses,
  ``1 of selection*``, ``all of selection*``, ``any of them`` / ``them``
"""

from __future__ import annotations

import asyncio
import base64
import copy
import ipaddress
import re
from collections.abc import Callable
from typing import Any

from vindex.db.base import RowBatch  # noqa: F401  (used in type hints)
from vindex.exceptions import RuleError
from vindex.models import ColumnInfo, RuleMatch
from vindex.rules.base import AbstractRuleEngine, CompiledRule

Predicate = Callable[[dict[str, Any]], bool]

# Modifiers understood by the in-memory evaluator. Anything else is rejected so
# a rule is never silently matched with the wrong semantics.
KNOWN_MODIFIERS = {
    "all",
    "base64",
    "base64offset",
    "cased",
    "cidr",
    "contains",
    "endswith",
    "exists",
    "fieldref",
    "i",
    "re",
    "startswith",
    "windash",
}

# Sigma defines the lowest level as ``informational`` while Vindex uses
# ``INFO`` as the canonical severity (models, CLI summary, HTML badges).
_LEVEL_ALIASES = {"INFORMATIONAL": "INFO"}


def _normalize_level(value: Any) -> str:
    level = str(value).upper()
    return _LEVEL_ALIASES.get(level, level)


_IP_PREFIX_TOKEN_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){1,3}(?=\D|$)")


def _parse_network(value: Any) -> ipaddress.IPv4Network | ipaddress.IPv6Network | None:
    try:
        return ipaddress.ip_network(str(value), strict=False)
    except ValueError:
        return None


def _is_local_network(network: ipaddress.IPv4Network | ipaddress.IPv6Network) -> bool:
    return bool(network.is_private or network.is_loopback or network.is_link_local)


def _prefix_token_network(token: str) -> ipaddress.IPv4Network | None:
    """Interpret an IPv4 textual prefix such as ``10.`` or ``192.168.``."""

    parts = [part for part in token.strip().strip(".").split(".") if part]
    if not 1 <= len(parts) <= 3:
        return None
    address = ".".join([*parts, *(["0"] * (4 - len(parts)))])
    try:
        return ipaddress.IPv4Network((address, len(parts) * 8), strict=False)
    except ValueError:
        return None


def _network_prefix_literals(network: ipaddress.IPv4Network) -> list[str]:
    """Textual prefixes that match addresses in ``network`` (for contains filters)."""

    if network.prefixlen >= 32:
        return [str(network.network_address)]
    aligned = max(8, min(32, ((network.prefixlen + 7) // 8) * 8))
    try:
        subnets = list(network.subnets(new_prefix=aligned))
    except ValueError:
        return []
    if len(subnets) > 256:
        return []
    if aligned == 32:
        return [str(subnet.network_address) for subnet in subnets]
    octets = aligned // 8
    return [
        "".join(f"{byte}." for byte in subnet.network_address.packed[:octets])
        for subnet in subnets
    ]


def _is_local_ip_literal(value: Any) -> bool:
    """Whether a filter literal embeds a private/loopback IP prefix."""

    text = str(value)
    for match in _IP_PREFIX_TOKEN_RE.finditer(text):
        network = _prefix_token_network(match.group(0))
        if network is not None and _is_local_network(network):
            return True
    return False


def _replace_local_ip_prefixes(
    literal: str, internal_networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network]
) -> list[str]:
    replacements: list[str] = []
    for match in _IP_PREFIX_TOKEN_RE.finditer(literal):
        token_network = _prefix_token_network(match.group(0))
        if token_network is None or not _is_local_network(token_network):
            continue
        for configured in internal_networks:
            if not isinstance(configured, ipaddress.IPv4Network):
                continue
            for prefix in _network_prefix_literals(configured):
                replacements.append(
                    literal[: match.start()] + prefix + literal[match.end() :]
                )
        break
    return replacements


class SigmaCompiledRule(CompiledRule):
    """A compiled Sigma rule."""

    def __init__(
        self,
        rule_id: str,
        source_path: str,
        title: str,
        level: str,
        tags: list[str],
        detection: Any,
        predicate: Predicate | None = None,
        sql_where: str | None = None,
        gate_fields: frozenset[str] | None = None,
        gate_enabled: bool = False,
        logsource: dict[str, Any] | None = None,
        status: str = "",
        sigma_id: str = "",
    ) -> None:
        self._rule_id = rule_id
        self._source_path = source_path
        self._title = title
        self._level = level
        self._tags = list(tags)
        self._detection = detection
        self._predicate = predicate
        self._sql_where = sql_where
        self._status = status
        self._sigma_id = sigma_id
        # Fields the rule reads. When none of them is present in a row, the
        # predicate is guaranteed false (see SigmaEngine._gate_metadata), so
        # row scanners can skip it.
        self._gate_fields = frozenset(gate_fields or ())
        self._gate_enabled = bool(gate_enabled)
        self._logsource = dict(logsource or {})

    @property
    def rule_id(self) -> str:
        return self._rule_id

    @property
    def rule_type(self) -> str:
        return "SIGMA_MEMORY"

    @property
    def title(self) -> str:
        return self._title

    @property
    def level(self) -> str:
        return self._level

    @property
    def status(self) -> str:
        """Sigma ``status`` value (``test``, ``stable``, ``deprecated``...)."""

        return self._status

    @property
    def sigma_id(self) -> str:
        """Original Sigma rule ``id`` (before the ``sigma:<path>`` namespace)."""

        return self._sigma_id

    @property
    def tags(self) -> list[str]:
        return self._tags

    @property
    def detection(self) -> Any:
        return self._detection

    @property
    def predicate(self) -> Predicate | None:
        """Detection predicate, rebuilt lazily after unpickling."""

        if self._predicate is None:
            self._predicate = SigmaEngine()._build_predicate(
                self._detection, self._source_path
            )
        return self._predicate

    def __getstate__(self) -> dict[str, Any]:
        """Compiled predicates are lambdas and cannot be pickled: drop them."""

        state = self.__dict__.copy()
        state["_predicate"] = None
        return state

    @property
    def sql_where(self) -> str | None:
        """Translated SQL WHERE clause, if a translation was produced."""

        return self._sql_where

    @property
    def gate_fields(self) -> frozenset[str]:
        return self._gate_fields

    @property
    def logsource(self) -> dict[str, Any]:
        """Sigma ``logsource`` block, used to select rules per log format."""

        return self._logsource

    @property
    def gate_enabled(self) -> bool:
        """True when a row lacking every ``gate_fields`` key cannot match."""

        return self._gate_enabled


class SigmaEngine(AbstractRuleEngine):
    """Sigma rules evaluated in memory, with optional SQL translation."""

    def __init__(
        self,
        mode: str = "auto",
        mapper: Any | None = None,
        internal_networks: list[str] | None = None,
    ) -> None:
        self.mode = mode  # sql | memory | auto
        self.mapper = mapper
        # field -> column overrides from sigma_mapping.overrides
        self._field_map: dict[str, str] = dict(
            getattr(mapper, "overrides", {}) or {} if mapper is not None else {}
        )
        self._internal_networks = [
            network
            for network in (
                _parse_network(value) for value in (internal_networks or [])
            )
            if network is not None
        ]

    # -- AbstractRuleEngine -------------------------------------------------

    def compile(self, rule_source: Any) -> CompiledRule:
        """Compile a Sigma YAML file or pre-parsed mapping."""

        source_path = str(rule_source)
        raw: dict[str, Any]

        if isinstance(rule_source, dict):
            raw = rule_source
            source_path = str(raw.get("_source", "inline"))
        else:
            import yaml

            try:
                with open(source_path, encoding="utf-8") as fh:
                    raw = yaml.safe_load(fh) or {}
            except OSError as exc:
                raise RuleError(f"Cannot read Sigma rule {source_path}: {exc}") from exc

        if not isinstance(raw, dict) or "detection" not in raw:
            raise RuleError(f"Invalid Sigma rule (no detection block): {source_path}")

        detection = raw.get("detection") or {}
        if self._internal_networks:
            detection = self._augment_local_ip_filters(detection)
        predicate = self._build_predicate(detection, source_path)
        gate_fields, gate_enabled = self._gate_metadata(detection, predicate)

        rule_id = f"sigma:{source_path}"
        effective_raw = {**raw, "detection": detection}
        return SigmaCompiledRule(
            rule_id=rule_id,
            source_path=source_path,
            title=str(raw.get("title", source_path)),
            level=_normalize_level(raw.get("level", "MEDIUM")),
            tags=[str(t) for t in (raw.get("tags") or [])],
            detection=detection,
            predicate=predicate,
            sql_where=(
                self._translate_to_sql(effective_raw)
                if self.mode in ("sql", "auto")
                else None
            ),
            gate_fields=gate_fields,
            gate_enabled=gate_enabled,
            logsource=raw.get("logsource") or {},
            status=str(raw.get("status", "")).lower(),
            sigma_id=str(raw.get("id", "") or "").lower(),
        )

    def prepare_row(self, row: dict[str, Any]) -> dict[str, Any]:
        """Return ``row`` with configured Sigma field overrides applied once."""

        return self._apply_overrides(row)

    def prepare_batch(self, rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Pre-apply Sigma field overrides once for a batch of rows."""

        if not self._field_map:
            return rows
        return [self._apply_overrides(row) for row in rows]

    def evaluate(
        self, compiled: CompiledRule, row: dict[str, Any], *, prepared: bool = False
    ) -> bool:
        """Evaluate one compiled Sigma rule against a single row."""

        if not isinstance(compiled, SigmaCompiledRule) or compiled.predicate is None:
            return False
        eval_row = row if prepared else self._apply_overrides(row)
        try:
            return bool(compiled.predicate(eval_row))
        except Exception:
            return False

    async def scan_batch(
        self,
        batch: RowBatch,
        compiled: CompiledRule,
        prepared_rows: list[dict[str, Any]] | None = None,
    ) -> list[RuleMatch]:
        """Evaluate a compiled Sigma rule over a row batch."""

        if not isinstance(compiled, SigmaCompiledRule):
            raise RuleError("SigmaEngine received a non-Sigma compiled rule")

        if compiled.predicate is None:
            return []
        # Predicate evaluation is pure CPU work: run it in a thread so the
        # event loop can keep prefetching the next DB batch and serve the
        # concurrently running file/log/EVTX modules.
        return await asyncio.to_thread(
            self._scan_batch_sync, batch, compiled, prepared_rows
        )

    def _scan_batch_sync(
        self,
        batch: RowBatch,
        compiled: SigmaCompiledRule,
        prepared_rows: list[dict[str, Any]] | None = None,
    ) -> list[RuleMatch]:
        predicate = compiled.predicate
        if predicate is None:
            return []

        eval_rows = prepared_rows if prepared_rows is not None else self.prepare_batch(batch.rows)
        matches: list[RuleMatch] = []
        for index, (row, eval_row) in enumerate(zip(batch.rows, eval_rows, strict=True)):
            try:
                hit = predicate(eval_row)
            except Exception:
                hit = False
            if hit:
                matches.append(
                    RuleMatch(
                        rule_id=compiled.rule_id,
                        rule_type="SIGMA_MEMORY",
                        rule_name=compiled.title,
                        severity=compiled.level,
                        tags=compiled.tags,
                        meta={"source": compiled.rule_id.removeprefix("sigma:")},
                        matched_data={},
                        row_pk=batch.pk_values[index] if batch.pk_values else row.get("id"),
                        row_index=index,
                        table=batch.table,
                    )
                )
        return matches

    def get_applicable_columns(self, columns: list[ColumnInfo]) -> list[str]:
        """Sigma can match on any column referenced by the rule."""

        return [c.name for c in columns]

    def _apply_overrides(self, row: dict[str, Any]) -> dict[str, Any]:
        """Expose configured Sigma field names on top of the raw row.

        ``sigma_mapping.overrides`` maps a Sigma field (e.g. ``EventID``) to a
        database column (e.g. ``audit_logs.event_id``). The original row is
        left untouched.
        """

        if not self._field_map:
            return row
        view = dict(row)
        for field, column in self._field_map.items():
            if column in row:
                view[field] = row[column]
            elif "." in column:
                segment = column.rsplit(".", 1)[-1]
                if segment in row:
                    view[field] = row[segment]
        return view

    # -- SQL push-down -------------------------------------------------------

    def to_sql(
        self,
        detection: dict[str, Any],
        columns: list[str],
        quote: Callable[[str], str],
        source: str = "inline",
    ) -> tuple[str, list[Any]] | None:
        """Translate a Sigma detection into a parameterised SQL WHERE clause.

        Returns ``(sql, params)`` or ``None`` when the rule uses a construct
        that cannot be expressed safely in SQL (for example ``|re``). Callers
        must treat the result as a *superset* filter: matches are always
        re-verified in memory.
        """

        condition = detection.get("condition")
        selections: dict[str, tuple[str, list[Any]]] = {}

        for name, value in detection.items():
            if name in ("condition", "timeframe"):
                continue
            translated = self._selection_sql(value, columns, quote)
            if translated is None:
                return None
            selections[name] = translated

        if not selections:
            return None

        if condition is None:
            clauses = [f"({sql})" for sql, _ in selections.values()]
            params: list[Any] = []
            for _, selection_params in selections.values():
                params.extend(selection_params)
            return " OR ".join(clauses), params

        if not isinstance(condition, str):
            return None

        tokens = condition.replace("(", " ( ").replace(")", " ) ").split()
        try:
            translated_condition = self._condition_sql(tokens, 0, selections)
        except (IndexError, RuleError):
            return None
        if translated_condition is None:
            return None

        # _condition_sql returns ((sql, params), position).
        node, _position = translated_condition
        sql, params = node
        return sql, params

    def _condition_sql(
        self, tokens: list[str], pos: int, selections: dict[str, tuple[str, list[Any]]]
    ) -> tuple[tuple[str, list[Any]], int] | None:
        return self._sql_parse_or(tokens, pos, selections)

    def _sql_parse_or(
        self, tokens: list[str], pos: int, selections: dict[str, tuple[str, list[Any]]]
    ) -> tuple[tuple[str, list[Any]], int] | None:
        left = self._sql_parse_and(tokens, pos, selections)
        if left is None:
            return None
        node, pos = left
        while pos < len(tokens) and tokens[pos].lower() == "or":
            right = self._sql_parse_and(tokens, pos + 1, selections)
            if right is None:
                return None
            other, pos = right
            node = (f"({node[0]} OR {other[0]})", [*node[1], *other[1]])
        return node, pos

    def _sql_parse_and(
        self, tokens: list[str], pos: int, selections: dict[str, tuple[str, list[Any]]]
    ) -> tuple[tuple[str, list[Any]], int] | None:
        left = self._sql_parse_unary(tokens, pos, selections)
        if left is None:
            return None
        node, pos = left
        while pos < len(tokens) and tokens[pos].lower() == "and":
            right = self._sql_parse_unary(tokens, pos + 1, selections)
            if right is None:
                return None
            other, pos = right
            node = (f"({node[0]} AND {other[0]})", [*node[1], *other[1]])
        return node, pos

    def _sql_parse_unary(
        self, tokens: list[str], pos: int, selections: dict[str, tuple[str, list[Any]]]
    ) -> tuple[tuple[str, list[Any]], int] | None:
        if pos >= len(tokens):
            return None
        token = tokens[pos]
        if token == "(":
            inner = self._sql_parse_or(tokens, pos + 1, selections)
            if inner is None:
                return None
            node, pos = inner
            if pos < len(tokens) and tokens[pos] == ")":
                return node, pos + 1
            return None
        if token.lower() == "not":
            inner = self._sql_parse_unary(tokens, pos + 1, selections)
            if inner is None:
                return None
            node, pos = inner
            return (f"(NOT ({node[0]}))", node[1]), pos
        return self._sql_parse_identifier(tokens, pos, selections)

    def _sql_parse_identifier(
        self, tokens: list[str], pos: int, selections: dict[str, tuple[str, list[Any]]]
    ) -> tuple[tuple[str, list[Any]], int] | None:
        token = tokens[pos]
        lowered = token.lower()
        is_quantifier = (
            lowered in ("1", "any", "all")
            and pos + 2 < len(tokens)
            and tokens[pos + 1].lower() == "of"
        )
        if is_quantifier:
            names = _expand_target(tokens[pos + 2], selections)
            if not names:
                return None
            nodes = [selections[name] for name in names]
            if lowered in ("1", "any"):
                sql = " OR ".join(f"({n[0]})" for n in nodes)
            else:
                sql = " AND ".join(f"({n[0]})" for n in nodes)
            params: list[Any] = []
            for n in nodes:
                params.extend(n[1])
            return (f"({sql})", params), pos + 3
        if token not in selections:
            return None
        return selections[token], pos + 1

    def _selection_sql(
        self,
        selection: Any,
        columns: list[str],
        quote: Callable[[str], str],
    ) -> tuple[str, list[Any]] | None:
        if isinstance(selection, list):
            nodes = [self._selection_sql(item, columns, quote) for item in selection]
            if any(node is None for node in nodes):
                return None
            sql = " OR ".join(f"({node[0]})" for node in nodes if node)  # type: ignore[index]
            params: list[Any] = []
            for node in nodes:
                if node:
                    params.extend(node[1])
            return (sql if len(nodes) == 1 else f"({sql})"), params

        if not isinstance(selection, dict):
            return None

        clauses: list[str] = []
        params: list[Any] = []
        for raw_key, raw_value in selection.items():
            field, modifiers = self._split_modifiers(str(raw_key))
            column = self._resolve_column(field, columns)
            if column is None:
                return None
            translated = self._field_sql(column, modifiers, raw_value, quote)
            if translated is None:
                return None
            clause, field_params = translated
            clauses.append(clause)
            params.extend(field_params)

        if not clauses:
            return None
        if len(clauses) == 1:
            return clauses[0], params
        return "(" + " AND ".join(f"({c})" for c in clauses) + ")", params

    def _field_sql(
        self,
        column: str,
        modifiers: list[str],
        value: Any,
        quote: Callable[[str], str],
    ) -> tuple[str, list[Any]] | None:
        if "re" in modifiers:
            return None  # regex syntax differs across engines: memory only

        match_all = "all" in modifiers
        modifiers = [m for m in modifiers if m != "all"]
        values = value if isinstance(value, list) else [value]

        clauses: list[str] = []
        params: list[Any] = []
        quoted = quote(column)

        for item in values:
            translated = self._value_sql(quoted, modifiers, item)
            if translated is None:
                return None
            clauses.append(translated[0])
            params.extend(translated[1])

        if not clauses:
            return None
        if len(clauses) == 1:
            return clauses[0], params
        joiner = " AND " if match_all else " OR "
        return "(" + joiner.join(f"({c})" for c in clauses) + ")", params

    def _value_sql(
        self,
        quoted_column: str,
        modifiers: list[str],
        value: Any,
    ) -> tuple[str, list[Any]] | None:
        if value is None:
            # Sigma ``null``: the field is absent or NULL.
            return f"{quoted_column} IS NULL", []

        if "base64" in modifiers:
            if not isinstance(value, str):
                return None
            encoded = base64.b64encode(value.encode()).decode()
            return f"{quoted_column} = ?", [encoded]

        literal = str(value)
        contains = "contains" in modifiers
        startswith = "startswith" in modifiers
        endswith = "endswith" in modifiers
        has_wildcard = "*" in literal or "?" in literal

        # Memory matching is case-insensitive unless |cased: mirror that in SQL.
        cased = "cased" in modifiers
        column_expr = quoted_column if cased else f"LOWER({quoted_column})"
        like_value = (lambda text: text) if cased else str.lower

        if has_wildcard and not (contains or startswith or endswith):
            return (
                f"{column_expr} LIKE ? ESCAPE '!'",
                [like_value(_glob_to_like(literal))],
            )

        escaped = _escape_like(literal)
        if contains and startswith and endswith:
            return f"{column_expr} = ?", [like_value(literal)]
        if contains:
            return f"{column_expr} LIKE ? ESCAPE '!'", [like_value(f"%{escaped}%")]
        if startswith:
            return f"{column_expr} LIKE ? ESCAPE '!'", [like_value(f"{escaped}%")]
        if endswith:
            return f"{column_expr} LIKE ? ESCAPE '!'", [like_value(f"%{escaped}")]

        scalar = _sql_scalar(literal)
        if isinstance(scalar, str):
            return f"{column_expr} = ?", [like_value(scalar)]
        return f"{quoted_column} = ?", [scalar]

    def _resolve_column(self, field: str, columns: list[str]) -> str | None:
        """Resolve a Sigma field to an existing database column."""

        mapped = self._field_map.get(field)
        if mapped:
            if mapped in columns:
                return mapped
            segment = mapped.rsplit(".", 1)[-1]
            if segment in columns:
                return segment
        if field in columns:
            return field
        lowered = field.lower()
        for column in columns:
            if column.lower() == lowered:
                return column
        return None

    # -- detection compilation ----------------------------------------------

    def _gate_metadata(
        self, detection: dict[str, Any], predicate: Predicate
    ) -> tuple[frozenset[str], bool]:
        """Compute a safe "no fields present" shortcut for a compiled rule.

        A field-based Sigma rule evaluates to false when every field it reads is
        absent. Keyword, ``exists`` and ``null`` selections can match without a
        named field, so rules using them are never gated. The decision is made
        by evaluating the predicate against an empty row: if that is false, the
        same predicate cannot match a row missing all of its fields.
        """

        fields: set[str] = set()
        gated = True
        for name, value in detection.items():
            if name in ("condition", "timeframe"):
                continue
            selection_fields, safe = self._selection_gate_fields(value)
            fields |= selection_fields
            gated = gated and safe
        if not gated or not fields:
            return frozenset(fields), False
        try:
            if predicate({}):
                return frozenset(fields), False
        except Exception:
            return frozenset(fields), False
        return frozenset(fields), True

    def _selection_gate_fields(self, selection: Any) -> tuple[set[str], bool]:
        """Return ``(fields, safe_to_gate)`` for one selection block."""

        if isinstance(selection, dict):
            fields: set[str] = set()
            for raw_key, value in selection.items():
                field, modifiers = self._split_modifiers(str(raw_key))
                fields.add(field)
                if "exists" in modifiers or value is None:
                    return fields, False
            return fields, True
        if isinstance(selection, list):
            if all(not isinstance(item, (dict, list)) for item in selection):
                return set(), False  # keyword list: matches any row value
            fields = set()
            safe = True
            for item in selection:
                item_fields, item_safe = self._selection_gate_fields(item)
                fields |= item_fields
                safe = safe and item_safe
            return fields, safe
        return set(), False

    def _augment_local_ip_filters(self, detection: dict[str, Any]) -> dict[str, Any]:
        """Treat configured client internal CIDRs as local in filter selections.

        Downloaded rules that exclude RFC1918/loopback ranges (``IpAddress|cidr``
        or textual prefixes such as ``CLIENT: 10.``) cannot know a client's
        public NAT/egress ranges. For selection names starting with ``filter``
        that already express local IP ranges, the configured internal networks
        are added so those filters keep working for every client.
        """

        augmented = copy.deepcopy(detection)
        for name, selection in list(augmented.items()):
            if name in ("condition", "timeframe"):
                continue
            if str(name).lower().startswith("filter"):
                augmented[name] = self._augment_filter_selection(selection)
        return augmented

    def _augment_filter_selection(self, selection: Any) -> Any:
        if isinstance(selection, dict):
            return {
                raw_key: self._augment_filter_field(str(raw_key), raw_value)
                for raw_key, raw_value in selection.items()
            }
        if isinstance(selection, list):
            return [
                self._augment_filter_selection(item) if isinstance(item, dict) else item
                for item in selection
            ]
        return selection

    def _augment_filter_field(self, raw_key: str, raw_value: Any) -> Any:
        _field, modifiers = self._split_modifiers(raw_key)
        values = raw_value if isinstance(raw_value, list) else [raw_value]
        texts = [str(value) for value in values]
        if "cidr" in modifiers:
            networks = [_parse_network(value) for value in texts]
            if not any(
                network is not None and _is_local_network(network)
                for network in networks
            ):
                return raw_value
            result = list(texts)
            for network in self._internal_networks:
                text = str(network)
                if text not in result:
                    result.append(text)
            return result
        if "contains" in modifiers:
            if not any(_is_local_ip_literal(value) for value in texts):
                return raw_value
            result = list(texts)
            for text in texts:
                for replacement in _replace_local_ip_prefixes(
                    text, self._internal_networks
                ):
                    if replacement not in result:
                        result.append(replacement)
            return result
        return raw_value

    def _build_predicate(self, detection: dict[str, Any], source: str) -> Predicate:
        """Compile a Sigma detection block into a row predicate."""

        condition = detection.get("condition")
        if condition is None:
            # No condition: selections evaluate with OR semantics.
            selections = {
                k: v for k, v in detection.items() if k not in ("condition", "timeframe")
            }
            if not selections:
                raise RuleError(f"Sigma rule has empty detection: {source}")
            predicates = {name: self._build_selection(value) for name, value in selections.items()}
            return lambda row, preds=predicates: any(p(row) for p in preds.values())

        if not isinstance(condition, str):
            raise RuleError(f"Sigma condition must be a string: {source}")

        selections: dict[str, Predicate] = {}
        for name, value in detection.items():
            if name in ("condition", "timeframe"):
                continue
            selections[name] = self._build_selection(value)

        tokens = condition.replace("(", " ( ").replace(")", " ) ").split()
        try:
            predicate, pos = self._parse_or(tokens, 0, selections)
        except IndexError as exc:  # pragma: no cover - malformed condition
            raise RuleError(f"Malformed Sigma condition {condition!r}: {exc}") from exc
        if pos != len(tokens):
            raise RuleError(f"Unparsed tokens in Sigma condition: {condition!r}")
        return predicate

    def _build_selection(self, selection: Any) -> Predicate:
        """Compile one selection block into a row predicate.

        Supports three shapes from the Sigma specification:

        * a mapping of ``field`` / ``field|modifier`` to value(s)
        * a list of mappings (OR between them)
        * a list of keywords: matched, case-insensitively, against any value
        """

        if isinstance(selection, list):
            if all(isinstance(item, (str, int, float)) for item in selection):
                return self._build_keywords([str(item) for item in selection])
            # A list of maps: OR between maps.
            predicates = [self._build_selection(item) for item in selection]
            return lambda row, preds=predicates: any(p(row) for p in preds)

        if not isinstance(selection, dict):
            raise RuleError(f"Unsupported Sigma selection: {selection!r}")

        field_predicates: list[Predicate] = []
        for raw_key, raw_value in selection.items():
            field, modifiers = self._split_modifiers(str(raw_key))
            field_predicates.append(self._build_field(field, modifiers, raw_value))

        return lambda row, preds=field_predicates: all(p(row) for p in preds)

    @staticmethod
    def _split_modifiers(key: str) -> tuple[str, list[str]]:
        parts = key.split("|")
        return parts[0], [p.lower() for p in parts[1:]]

    def _build_fieldref(
        self, field: str, modifiers: list[str], value: Any
    ) -> Predicate:
        """Compare a field with another field instead of a literal."""

        references = value if isinstance(value, list) else [value]
        references = [str(reference) for reference in references]
        contains = "contains" in modifiers
        startswith = "startswith" in modifiers
        endswith = "endswith" in modifiers

        def _compare(left: Any, right: Any) -> bool:
            left_text = _cell_str(left)
            right_text = _cell_str(right)
            if contains:
                return right_text in left_text
            if startswith:
                return left_text.startswith(right_text)
            if endswith:
                return left_text.endswith(right_text)
            return left_text == right_text

        return lambda row, f=field, refs=references: _get(row, f) is not None and any(
            _compare(_get(row, f), _get(row, reference))
            for reference in refs
            if _get(row, reference) is not None
        )

    def _build_keywords(self, keywords: list[str]) -> Predicate:
        """Match keywords against any value in the row (Sigma keyword search).

        Keyword literals whose edge is alphanumeric require a word boundary on
        that side, so short commands such as ``rcp`` or ``dir`` do not match
        inside unrelated identifiers (``srcport``, ``directory``). Literals
        that start/end with punctuation or wildcards keep plain substring
        semantics, matching Sigma's text-search behaviour for those patterns.
        """

        patterns: list[re.Pattern[str]] = []
        for keyword in keywords:
            literal = str(keyword)
            if not literal:
                continue
            if "*" in literal or "?" in literal:
                patterns.append(re.compile(re.escape(literal), re.IGNORECASE))
                continue
            prefix = r"(?<![0-9a-z])" if literal[0].isalnum() else ""
            suffix = r"(?![0-9a-z])" if literal[-1].isalnum() else ""
            patterns.append(
                re.compile(prefix + re.escape(literal) + suffix, re.IGNORECASE)
            )

        if not patterns:
            return lambda row: False

        def _predicate(row: dict[str, Any]) -> bool:
            for value in row.values():
                if value is None:
                    continue
                text = _cell_str(value)
                if any(pattern.search(text) for pattern in patterns):
                    return True
            return False

        return _predicate

    def _build_field(self, field: str, modifiers: list[str], value: Any) -> Predicate:
        unknown = set(modifiers) - KNOWN_MODIFIERS
        if unknown:
            raise RuleError(
                f"Unsupported Sigma modifier(s): {', '.join(sorted(unknown))}"
            )

        # ``fieldref`` compares a field against another field of the same row.
        if "fieldref" in modifiers:
            return self._build_fieldref(field, modifiers, value)

        # ``exists`` tests field presence rather than its value.
        if "exists" in modifiers:
            expected = bool(value)
            return lambda row, f=field, e=expected: (_get(row, f) is not None) is e

        # ``field: null`` matches rows where the field is absent or NULL.
        if value is None:
            return lambda row, f=field: _get(row, f) is None

        match_all = "all" in modifiers
        modifiers = [m for m in modifiers if m != "all"]
        values = value if isinstance(value, list) else [value]

        # Sigma string comparisons are case-insensitive unless |cased is used.
        cased = "cased" in modifiers
        matchers = [self._value_matcher(modifiers, v, cased) for v in values]
        if not matchers:
            return lambda row: False

        # A missing field must not match a literal (including an empty string):
        # Sigma expresses absence with |exists or a null value, handled above.
        if match_all:
            return lambda row, ms=matchers, f=field: (
                (cell := _get(row, f)) is not None and all(m(cell) for m in ms)
            )
        return lambda row, ms=matchers, f=field: (
            (cell := _get(row, f)) is not None and any(m(cell) for m in ms)
        )

    def _value_matcher(
        self, modifiers: list[str], value: Any, cased: bool = False
    ) -> Callable[[Any], bool]:
        """Build a single-value matcher from Sigma field modifiers."""

        if "base64" in modifiers and isinstance(value, str):
            encoded = base64.b64encode(value.encode()).decode()
            return lambda cell, v=encoded: _cell_str(cell) == v

        # Sigma regexes are case-sensitive unless the |i modifier is given.
        if "re" in modifiers:
            pattern = str(value)
            flags = re.IGNORECASE if "i" in modifiers else 0
            try:
                compiled = re.compile(pattern, flags)
            except re.error as exc:
                raise RuleError(f"Invalid Sigma regex {pattern!r}: {exc}") from exc
            return lambda cell, rx=compiled: rx.search(_cell_str(cell)) is not None

        if "cidr" in modifiers:
            try:
                network = ipaddress.ip_network(str(value), strict=False)
            except ValueError as exc:
                raise RuleError(f"Invalid Sigma CIDR {value!r}: {exc}") from exc
            return lambda cell, net=network: _ip_in_network(cell, net)

        if "base64offset" in modifiers:
            variants = _base64offset_variants(str(value))
            return lambda cell, vs=variants: any(
                variant in _cell_str(cell) for variant in vs
            )

        if "windash" in modifiers:
            return _windash_matcher(
                str(value),
                contains="contains" in modifiers,
                startswith="startswith" in modifiers,
                endswith="endswith" in modifiers,
                cased=cased,
            )

        contains = "contains" in modifiers
        startswith = "startswith" in modifiers
        endswith = "endswith" in modifiers
        literal = str(value)
        has_wildcard = "*" in literal or "?" in literal

        if has_wildcard and not (contains or startswith or endswith):
            flags = 0 if cased else re.IGNORECASE
            rx = re.compile(_glob_to_regex(literal), flags)
            return lambda cell, rx=rx: rx.fullmatch(_cell_str(cell)) is not None

        if not (contains or startswith or endswith):
            return lambda cell, v=literal, cs=cased: _equals(cell, v, cs)

        def _match(
            cell: Any,
            v: str = literal,
            c: bool = contains,
            st: bool = startswith,
            e: bool = endswith,
            cs: bool = cased,
        ) -> bool:
            text = _cell_str(cell)
            if not cs:
                text = text.lower()
                v = v.lower()
            if c and st and e:
                return text == v
            if c and st:
                return text.startswith(v) and v in text
            if c and e:
                return text.endswith(v) and v in text
            if st and e:
                return text.startswith(v) and text.endswith(v)
            if c:
                return v in text
            if st:
                return text.startswith(v)
            return text.endswith(v)

        return _match

    # -- condition parser ----------------------------------------------------

    def _parse_or(
        self, tokens: list[str], pos: int, selections: dict[str, Predicate]
    ) -> tuple[Predicate, int]:
        left, pos = self._parse_and(tokens, pos, selections)
        while pos < len(tokens) and tokens[pos].lower() == "or":
            right, pos = self._parse_and(tokens, pos + 1, selections)
            left = _or(left, right)
        return left, pos

    def _parse_and(
        self, tokens: list[str], pos: int, selections: dict[str, Predicate]
    ) -> tuple[Predicate, int]:
        left, pos = self._parse_unary(tokens, pos, selections)
        while pos < len(tokens) and tokens[pos].lower() == "and":
            right, pos = self._parse_unary(tokens, pos + 1, selections)
            left = _and(left, right)
        return left, pos

    def _parse_unary(
        self, tokens: list[str], pos: int, selections: dict[str, Predicate]
    ) -> tuple[Predicate, int]:
        token = tokens[pos]
        if token == "(":
            predicate, pos = self._parse_or(tokens, pos + 1, selections)
            if pos < len(tokens) and tokens[pos] == ")":
                return predicate, pos + 1
            raise RuleError("Unbalanced parentheses in Sigma condition")
        if token.lower() == "not":
            predicate, pos = self._parse_unary(tokens, pos + 1, selections)
            return (lambda row, p=predicate: not p(row)), pos
        return self._parse_quantifier(tokens, pos, selections)

    def _parse_quantifier(
        self, tokens: list[str], pos: int, selections: dict[str, Predicate]
    ) -> tuple[Predicate, int]:
        """Handle ``1 of X*``, ``all of X*``, ``any of them`` forms."""

        token = tokens[pos]
        lowered = token.lower()
        is_quantifier = (
            lowered in ("1", "any", "all")
            and pos + 2 < len(tokens)
            and tokens[pos + 1].lower() == "of"
        )
        if is_quantifier:
            target = tokens[pos + 2]
            names = _expand_target(target, selections)
            if not names:
                raise RuleError(f"Sigma condition references unknown selection: {target}")
            predicates = [selections[n] for n in names]
            if lowered in ("1", "any"):
                return (lambda row, ps=predicates: any(p(row) for p in ps)), pos + 3
            return (lambda row, ps=predicates: all(p(row) for p in ps)), pos + 3

        if lowered == "all" and pos + 1 < len(tokens) and tokens[pos + 1].lower() == "of":
            raise RuleError("Malformed 'all of' in Sigma condition")

        if token not in selections:
            # Unknown identifier: fail closed rather than silently matching.
            raise RuleError(f"Sigma condition references unknown selection: {token}")
        return selections[token], pos + 1

    # -- optional SQL translation -------------------------------------------

    def _translate_to_sql(self, raw: dict[str, Any]) -> str | None:
        """Best-effort Sigma -> SQL translation using sigma-py, if installed."""

        try:
            from sigma.backends.sqlite import sqliteBackend  # type: ignore
            from sigma.collection import SigmaCollection  # type: ignore
        except ImportError:
            return None

        try:
            collection = SigmaCollection.from_dicts([raw])
            queries = sqliteBackend().convert(collection)
            return queries[0] if queries else None
        except Exception:
            return None


# -- helpers ----------------------------------------------------------------


def _get(row: dict[str, Any], field: str) -> Any:
    """Fetch a field from a row, supporting dotted paths and case-insensitivity."""

    if field in row:
        return row[field]
    if "." in field:
        node: Any = row
        for part in field.split("."):
            if isinstance(node, dict) and part in node:
                node = node[part]
            else:
                node = None
                break
        if node is not None:
            return node
    lowered = field.lower()
    for key, value in row.items():
        if key.lower() == lowered:
            return value
    return None


def _cell_str(cell: Any) -> str:
    if isinstance(cell, bytes):
        return cell.decode("utf-8", errors="ignore")
    if cell is None:
        return ""
    return str(cell)


def _equals(cell: Any, value: str, cased: bool = False) -> bool:
    if isinstance(cell, bool):
        return value.lower() in ("true", str(cell).lower())
    if isinstance(cell, (int, float)) and not isinstance(cell, bool):
        try:
            return float(cell) == float(value)
        except (TypeError, ValueError):
            return str(cell) == value
    if cased:
        return _cell_str(cell) == value
    return _cell_str(cell).lower() == value.lower()


def _ip_in_network(cell: Any, network: ipaddress._BaseNetwork) -> bool:
    try:
        address = ipaddress.ip_address(_cell_str(cell).strip())
    except ValueError:
        return False
    return address in network


# Characters Sigma treats as interchangeable command-line switches.
_WINDASH_CLASS = "[-/\u2013\u2014\u2015]"


def _windash_matcher(
    literal: str, contains: bool, startswith: bool, endswith: bool, cased: bool
) -> Callable[[Any], bool]:
    """Match Windows switch variants: ``-flag`` also matches ``/flag``."""

    pattern = re.escape(literal).replace(r"\-", _WINDASH_CLASS)
    if contains and not (startswith or endswith):
        regex = pattern
    elif startswith and not endswith:
        regex = "^" + pattern
    elif endswith and not startswith:
        regex = pattern + "$"
    elif startswith and endswith:
        regex = "^" + pattern + "$"
    else:
        regex = "^" + pattern + "$"

    flags = 0 if cased else re.IGNORECASE
    compiled = re.compile(regex, flags)
    return lambda cell: compiled.search(_cell_str(cell)) is not None


def _base64offset_variants(value: str) -> list[str]:
    """Base64 encodings of a value at byte offsets 0, 1 and 2.

    Only the substring that does not depend on the unknown surrounding bytes is
    kept, so it can be searched inside a larger encoded blob.
    """

    payload = value.encode()
    variants: list[str] = []
    for offset in range(3):
        encoded = base64.b64encode(b"\x00" * offset + payload).decode()
        leading = offset * 4 // 3
        variants.append(encoded[leading:])
    return variants


def _glob_to_regex(pattern: str) -> str:
    parts = []
    for char in pattern:
        if char == "*":
            parts.append(".*")
        elif char == "?":
            parts.append(".")
        else:
            parts.append(re.escape(char))
    return "".join(parts)


def _escape_like(value: str) -> str:
    """Escape LIKE metacharacters with a vendor-neutral escape character."""

    return value.replace("!", "!!").replace("%", "!%").replace("_", "!_")


def _glob_to_like(pattern: str) -> str:
    """Convert Sigma ``*``/``?`` wildcards into a LIKE pattern."""

    return _escape_like(pattern).replace("*", "%").replace("?", "_")


def _sql_scalar(value: str) -> Any:
    """Pass numeric-looking literals as numbers so numeric columns compare."""

    try:
        return int(value)
    except ValueError:
        try:
            return float(value)
        except ValueError:
            return value


def _expand_target(target: str, selections: dict[str, Predicate]) -> list[str]:
    if target.lower() in ("them", "all"):
        return list(selections)
    if "*" in target:
        prefix = target[:-1] if target.endswith("*") else target
        return [name for name in selections if name.startswith(prefix)]
    return [target] if target in selections else []


def _and(left: Predicate, right: Predicate) -> Predicate:
    return lambda row: left(row) and right(row)


def _or(left: Predicate, right: Predicate) -> Predicate:
    return lambda row: left(row) or right(row)
