package eventlog

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

const crossChannelDedupWindow = 5 * time.Second

var (
	kbRe          = regexp.MustCompile(`(?i)\bKB(\d{4,})\b`)
	defenderKBRe  = regexp.MustCompile(`(?i)\bKB2267602\b`)
	channelNameRe = regexp.MustCompile(`^[A-Za-z0-9_./ -]+$`)
	utf8BOM       = []byte{0xEF, 0xBB, 0xBF}
)

type xmlEventsDoc struct {
	Events []xmlEvent `xml:"Event"`
}

type xmlEvent struct {
	System    xmlSystem    `xml:"System"`
	EventData xmlEventData `xml:"EventData"`
}

type xmlSystem struct {
	Provider      xmlProvider    `xml:"Provider"`
	EventID       uint32         `xml:"EventID"`
	Version       uint32         `xml:"Version"`
	TimeCreated   xmlTimeCreated `xml:"TimeCreated"`
	EventRecordID uint64         `xml:"EventRecordID"`
	Channel       string         `xml:"Channel"`
}

type xmlProvider struct {
	Name string `xml:"Name,attr"`
}

type xmlTimeCreated struct {
	SystemTime string `xml:"SystemTime,attr"`
}

type xmlEventData struct {
	Data []xmlDataItem `xml:"Data"`
}

type xmlDataItem struct {
	Name  string `xml:"Name,attr"`
	Value string `xml:",chardata"`
}

// ValidateChannelName ensures a configured Windows Event Log channel name contains only safe characters.
func ValidateChannelName(channel string) error {
	trimmed := strings.TrimSpace(channel)
	if trimmed == "" {
		return errors.New("event log channel name is empty")
	}
	if utf8.RuneCountInString(trimmed) > 256 {
		return errors.New("event log channel name exceeds 256 characters")
	}
	if strings.Contains(trimmed, "..") || !channelNameRe.MatchString(trimmed) {
		return fmt.Errorf("invalid event log channel name %q", channel)
	}
	return nil
}

// BuildXPathAfter constructs an XPath filter for events 19, 20, and 43 after afterRecordID.
func BuildXPathAfter(afterRecordID uint64) string {
	const base = "Provider[@Name='Microsoft-Windows-WindowsUpdateClient'] and (EventID=19 or EventID=20 or EventID=43)"
	if afterRecordID > 0 {
		return fmt.Sprintf("*[System[%s and EventRecordID>%d]]", base, afterRecordID)
	}
	return fmt.Sprintf("*[System[%s]]", base)
}

// ParseEventsXML parses raw XML output from `wevtutil qe ... /f:xml /e:Events` (or a single `<Event>`).
// It reads strictly from `<System>` and `<EventData>`, never from localized `<RenderingInfo>`.
func ParseEventsXML(data []byte, fallbackChannel string) ([]Event, error) {
	trimmed := bytes.TrimSpace(bytes.TrimPrefix(data, utf8BOM))
	if len(trimmed) == 0 {
		return nil, nil
	}

	var rawEvents []xmlEvent

	dec := xml.NewDecoder(bytes.NewReader(trimmed))
	tok, err := firstStartElement(dec)
	if err != nil {
		if errors.Is(err, io.EOF) {
			return nil, nil
		}
		return nil, fmt.Errorf("parse event XML root: %w", err)
	}

	switch tok.Name.Local {
	case "Events":
		var doc xmlEventsDoc
		if err := xml.Unmarshal(trimmed, &doc); err != nil {
			return nil, fmt.Errorf("decode Events XML: %w", err)
		}
		rawEvents = doc.Events
	case "Event":
		var single xmlEvent
		if err := xml.Unmarshal(trimmed, &single); err != nil {
			return nil, fmt.Errorf("decode Event XML: %w", err)
		}
		rawEvents = []xmlEvent{single}
	default:
		return nil, fmt.Errorf("unexpected root XML element %q", tok.Name.Local)
	}

	events := make([]Event, 0, len(rawEvents))
	for i, re := range rawEvents {
		ev, err := convertXMLEvent(re, fallbackChannel)
		if err != nil {
			return nil, fmt.Errorf("event[%d]: %w", i, err)
		}
		events = append(events, ev)
	}

	sortEvents(events)
	return events, nil
}

func firstStartElement(dec *xml.Decoder) (xml.StartElement, error) {
	for {
		tok, err := dec.Token()
		if err != nil {
			return xml.StartElement{}, err
		}
		if se, ok := tok.(xml.StartElement); ok {
			return se, nil
		}
	}
}

func convertXMLEvent(re xmlEvent, fallbackChannel string) (Event, error) {
	var created time.Time
	if rawTime := strings.TrimSpace(re.System.TimeCreated.SystemTime); rawTime != "" {
		parsed, err := time.Parse(time.RFC3339Nano, rawTime)
		if err != nil {
			return Event{}, fmt.Errorf("invalid TimeCreated %q: %w", rawTime, err)
		}
		created = parsed.UTC()
	}

	channel := strings.TrimSpace(re.System.Channel)
	if channel == "" {
		channel = strings.TrimSpace(fallbackChannel)
	}

	ev := Event{
		Channel:     channel,
		Provider:    strings.TrimSpace(re.System.Provider.Name),
		EventID:     re.System.EventID,
		Version:     re.System.Version,
		RecordID:    re.System.EventRecordID,
		TimeCreated: created,
	}

	for _, item := range re.EventData.Data {
		val := strings.TrimSpace(item.Value)
		switch item.Name {
		case "updateTitle":
			ev.UpdateTitle = val
		case "updateGuid":
			ev.UpdateGUID = val
		case "updateRevisionNumber":
			ev.UpdateRevision = val
		case "serviceGuid":
			ev.ServiceGUID = val
		case "errorCode":
			ev.ErrorCode = val
		}
	}

	ev.KB = ExtractKB(ev.UpdateTitle)
	return ev, nil
}

// ExtractKB finds and normalizes the first KB identifier (e.g. "KB5046617") from title.
func ExtractKB(title string) string {
	m := kbRe.FindStringSubmatch(title)
	if len(m) < 2 {
		return ""
	}
	return "KB" + m[1]
}

// IsDefenderDefinition reports whether ev represents the routine Microsoft Defender definition update (KB2267602).
func IsDefenderDefinition(ev Event) bool {
	return defenderKBRe.MatchString(ev.KB) || defenderKBRe.MatchString(ev.UpdateTitle)
}

// Deduplicate sorts events chronologically and removes both same-channel RecordID duplicates
// and cross-channel duplicates matching event ID, update GUID/title, revision, and close timestamp.
func Deduplicate(events []Event) []Event {
	if len(events) == 0 {
		return nil
	}

	sorted := append([]Event(nil), events...)
	sortEvents(sorted)

	type chanRecordKey struct {
		channel  string
		recordID uint64
	}
	seenChanRec := make(map[chanRecordKey]struct{}, len(sorted))

	type crossKey struct {
		eventID  uint32
		identity string
		revision string
	}
	seenCross := make(map[crossKey][]time.Time, len(sorted))

	out := make([]Event, 0, len(sorted))
	for _, ev := range sorted {
		if ev.RecordID > 0 {
			ck := chanRecordKey{
				channel:  strings.ToLower(strings.TrimSpace(ev.Channel)),
				recordID: ev.RecordID,
			}
			if _, exists := seenChanRec[ck]; exists {
				continue
			}
			seenChanRec[ck] = struct{}{}
		}

		ident := normalizeGUID(ev.UpdateGUID)
		rev := strings.TrimSpace(ev.UpdateRevision)
		if ident == "" {
			ident = strings.ToLower(strings.TrimSpace(ev.UpdateTitle))
			rev = ""
		}

		if ident != "" {
			xk := crossKey{
				eventID:  ev.EventID,
				identity: ident,
				revision: rev,
			}
			dup := false
			for _, prevTime := range seenCross[xk] {
				delta := ev.TimeCreated.Sub(prevTime)
				if delta < 0 {
					delta = -delta
				}
				if delta <= crossChannelDedupWindow {
					dup = true
					break
				}
			}
			if dup {
				continue
			}
			seenCross[xk] = append(seenCross[xk], ev.TimeCreated)
		}

		out = append(out, ev)
	}

	return out
}

func normalizeGUID(g string) string {
	g = strings.TrimSpace(g)
	g = strings.TrimPrefix(g, "{")
	g = strings.TrimSuffix(g, "}")
	return strings.ToLower(g)
}

func sortEvents(events []Event) {
	sort.SliceStable(events, func(i, j int) bool {
		if !events[i].TimeCreated.Equal(events[j].TimeCreated) {
			return events[i].TimeCreated.Before(events[j].TimeCreated)
		}
		if events[i].RecordID != events[j].RecordID {
			return events[i].RecordID < events[j].RecordID
		}
		if events[i].EventID != events[j].EventID {
			return events[i].EventID < events[j].EventID
		}
		return events[i].Channel < events[j].Channel
	})
}
