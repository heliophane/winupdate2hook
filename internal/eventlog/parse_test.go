package eventlog

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestParseRealWindows11Fixture(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "real", "windows11_system_events.xml"))
	if err != nil {
		t.Fatalf("ReadFile fixture: %v", err)
	}

	events, err := ParseEventsXML(raw, DefaultChannel)
	if err != nil {
		t.Fatalf("ParseEventsXML: %v", err)
	}
	if len(events) != 8 {
		t.Fatalf("len(events) = %d, want 8", len(events))
	}

	// Chronological ascending sort order: oldest RecordID 7722 first, newest 8501 last.
	if events[0].RecordID != 7722 || events[0].EventID != EventInstallStarted {
		t.Fatalf("first event = %#v, want RecordID 7722 EventID 43", events[0])
	}
	if events[len(events)-1].RecordID != 8501 || events[len(events)-1].EventID != EventInstallSucceeded {
		t.Fatalf("last event = %#v, want RecordID 8501 EventID 19", events[len(events)-1])
	}

	// Verify failure event 20 and error code parsing.
	var foundFail, foundDefenderDef, foundDefenderPlatform bool
	for _, ev := range events {
		if ev.EventID == EventInstallFailed && ev.RecordID == 8058 {
			foundFail = true
			if ev.ErrorCode != "0x80073d02" {
				t.Fatalf("failed event ErrorCode = %q, want 0x80073d02", ev.ErrorCode)
			}
			if ev.UpdateTitle != "9WZDNCRFJBMP-MICROSOFT.WINDOWSSTORE" {
				t.Fatalf("failed event UpdateTitle = %q", ev.UpdateTitle)
			}
		}
		if ev.EventID == EventInstallSucceeded && ev.RecordID == 8325 {
			foundDefenderDef = true
			if ev.KB != "KB2267602" || !IsDefenderDefinition(ev) {
				t.Fatalf("expected Defender KB2267602 event, got KB=%q", ev.KB)
			}
		}
		if ev.EventID == EventInstallSucceeded && ev.RecordID == 8501 {
			foundDefenderPlatform = true
			if ev.KB != "KB4052623" || IsDefenderDefinition(ev) {
				t.Fatalf("platform KB4052623 misclassified as Defender definition: %#v", ev)
			}
		}
	}
	if !foundFail || !foundDefenderDef || !foundDefenderPlatform {
		t.Fatalf("missing expected fixture events: fail=%v def=%v plat=%v", foundFail, foundDefenderDef, foundDefenderPlatform)
	}
}

func TestParseRealZeroMatchFixture(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "real", "zero_match.xml"))
	if err != nil {
		t.Fatalf("ReadFile zero_match: %v", err)
	}
	events, err := ParseEventsXML(raw, DefaultChannel)
	if err != nil {
		t.Fatalf("ParseEventsXML(zero_match): %v", err)
	}
	if len(events) != 0 {
		t.Fatalf("len(events) = %d, want 0", len(events))
	}

	if events, err := ParseEventsXML(nil, DefaultChannel); err != nil || len(events) != 0 {
		t.Fatalf("ParseEventsXML(nil) = (%v, %v), want empty", events, err)
	}
}

func TestParseMalformedAndRenderingInfoIgnored(t *testing.T) {
	if _, err := ParseEventsXML([]byte("<Events><Event>"), DefaultChannel); err == nil {
		t.Fatal("expected error for malformed XML")
	}

	xmlWithRender := []byte(`<Events>
  <Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>
    <System>
      <Provider Name='Microsoft-Windows-WindowsUpdateClient'/>
      <EventID>19</EventID>
      <TimeCreated SystemTime='2026-11-20T14:15:59Z'/>
      <EventRecordID>101</EventRecordID>
      <Channel>System</Channel>
    </System>
    <EventData>
      <Data Name='updateTitle'>Update (KB5046617)</Data>
      <Data Name='updateGuid'>{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}</Data>
      <Data Name='updateRevisionNumber'>1</Data>
    </EventData>
    <RenderingInfo Culture='de-DE'>
      <Message>Localized text that must never be parsed</Message>
    </RenderingInfo>
  </Event>
</Events>`)
	events, err := ParseEventsXML(xmlWithRender, DefaultChannel)
	if err != nil {
		t.Fatalf("ParseEventsXML: %v", err)
	}
	if len(events) != 1 || events[0].UpdateTitle != "Update (KB5046617)" || events[0].KB != "KB5046617" {
		t.Fatalf("unexpected parsed event: %#v", events)
	}
}

func TestDeduplicateSameAndCrossChannel(t *testing.T) {
	t0 := time.Date(2026, 11, 20, 14, 0, 0, 0, time.UTC)

	input := []Event{
		// Duplicate same channel + same RecordID
		{Channel: "System", RecordID: 100, EventID: 19, TimeCreated: t0, UpdateTitle: "Update A", UpdateGUID: "{1111}", UpdateRevision: "1"},
		{Channel: "System", RecordID: 100, EventID: 19, TimeCreated: t0, UpdateTitle: "Update A", UpdateGUID: "{1111}", UpdateRevision: "1"},
		// Cross-channel duplicate: different channel and RecordID, same EventID+GUID+Revision within 5s
		{Channel: "Microsoft-Windows-WindowsUpdateClient/Operational", RecordID: 55, EventID: 19, TimeCreated: t0.Add(2 * time.Second), UpdateTitle: "Update A", UpdateGUID: "1111", UpdateRevision: "1"},
		// Different revision -> NOT a duplicate
		{Channel: "Microsoft-Windows-WindowsUpdateClient/Operational", RecordID: 56, EventID: 19, TimeCreated: t0.Add(2 * time.Second), UpdateTitle: "Update A", UpdateGUID: "{1111}", UpdateRevision: "2"},
		// Same GUID+revision but > 5s apart -> NOT a duplicate
		{Channel: "Microsoft-Windows-WindowsUpdateClient/Operational", RecordID: 57, EventID: 19, TimeCreated: t0.Add(15 * time.Second), UpdateTitle: "Update A", UpdateGUID: "{1111}", UpdateRevision: "1"},
	}

	got := Deduplicate(input)
	if len(got) != 3 {
		t.Fatalf("len(Deduplicate) = %d, want 3; got=%#v", len(got), got)
	}
}

func TestValidateChannelNameAndBuildXPath(t *testing.T) {
	if err := ValidateChannelName("System"); err != nil {
		t.Fatalf("System rejected: %v", err)
	}
	if err := ValidateChannelName("Microsoft-Windows-WindowsUpdateClient/Operational"); err != nil {
		t.Fatalf("Operational channel rejected: %v", err)
	}
	for _, bad := range []string{"", "   ", "System' or '1'='1", "System..Log", "bad;cmd"} {
		if err := ValidateChannelName(bad); err == nil {
			t.Fatalf("expected error for invalid channel %q", bad)
		}
	}

	if got := BuildXPathAfter(0); got != "*[System[Provider[@Name='Microsoft-Windows-WindowsUpdateClient'] and (EventID=19 or EventID=20 or EventID=43)]]" {
		t.Fatalf("BuildXPathAfter(0) = %q", got)
	}
	if got := BuildXPathAfter(8501); got != "*[System[Provider[@Name='Microsoft-Windows-WindowsUpdateClient'] and (EventID=19 or EventID=20 or EventID=43) and EventRecordID>8501]]" {
		t.Fatalf("BuildXPathAfter(8501) = %q", got)
	}
}
