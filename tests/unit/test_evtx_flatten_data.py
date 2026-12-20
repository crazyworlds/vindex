"""Flattening of unnamed EVTX EventData entries."""

from __future__ import annotations

from vindex.core.evtx_scanner import flatten_evtx_record

MSSQL_18456 = """<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
<System>
  <Provider Name="MSSQLSERVER"></Provider>
  <EventID>18456</EventID>
  <TimeCreated SystemTime="2026-07-15 05:44:49.212132+00:00"></TimeCreated>
  <EventRecordID>51456</EventRecordID>
  <Channel>Application</Channel>
  <Computer>SQL01.corp.example</Computer>
</System>
<EventData>
  <Data>&lt;string&gt;UserHR&lt;/string&gt;
&lt;string&gt; Reason: Failed to open the explicitly specified database 'DBHR'.&lt;/string&gt;
&lt;string&gt; [CLIENT: 203.0.113.12]&lt;/string&gt;
</Data>
  <Binary>AAAA</Binary>
</EventData>
</Event>"""


def test_unnamed_event_data_exposes_joined_data_field():
    fields = flatten_evtx_record(MSSQL_18456)
    assert "203.0.113.12" in fields["Data0"]
    assert fields["Data"] == fields["Data0"]
    assert "CLIENT: 203.0.113.12" in fields["Data"]


def test_named_event_data_does_not_override_explicit_data_field():
    xml = """<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
<System><EventID>1</EventID><Channel>Application</Channel></System>
<EventData>
  <Data Name="Data">named</Data>
  <Data>unnamed</Data>
</EventData>
</Event>"""
    fields = flatten_evtx_record(xml)
    assert fields["Data"] == "named"
    assert fields["Data1"] == "unnamed"


def test_multiple_unnamed_data_values_are_joined():
    xml = """<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
<System><EventID>1</EventID><Channel>Application</Channel></System>
<EventData><Data>first</Data><Data>second</Data></EventData>
</Event>"""
    fields = flatten_evtx_record(xml)
    assert fields["Data0"] == "first"
    assert fields["Data1"] == "second"
    assert fields["Data"] == "first\nsecond"
