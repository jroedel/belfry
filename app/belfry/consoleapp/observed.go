package consoleapp

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"slices"
	"strconv"
	"strings"
)

// The JSON a sentinel sends (a link's state, a scan's access points, an
// event's body) is observed data: anything a network can make a sentinel
// see can end up in it. It is shown as text, which html/template escapes,
// never as markup, and laid out by the page rather than by its own shape.

// field is one key and its value, as text.
type field struct{ Key, Value string }

// fields lays out a JSON object as its keys in order, each with its value as
// text. Anything that isn't an object is one field with no key.
func fields(v jsontext.Value) []field {
	var obj map[string]any
	if json.Unmarshal(v, &obj) != nil {
		return []field{{Value: string(v)}}
	}

	keys := make([]string, 0, len(obj))
	for k := range obj {
		keys = append(keys, k)
	}
	slices.Sort(keys)

	out := make([]field, 0, len(keys))
	for _, k := range keys {
		out = append(out, field{Key: k, Value: text(obj[k])})
	}
	return out
}

// table lays out a JSON array of objects as columns and rows. The columns
// are every key any row has, the commonest names for an access point first.
type table struct {
	Columns []string
	Rows    [][]string
}

var preferred = []string{"ssid", "bssid", "band", "channel", "width_mhz", "signal_dbm", "security"}

func tabulate(v jsontext.Value) table {
	var rows []map[string]any
	if json.Unmarshal(v, &rows) != nil {
		return table{}
	}

	seen := map[string]bool{}
	for _, r := range rows {
		for k := range r {
			seen[k] = true
		}
	}

	var t table
	for _, k := range preferred {
		if seen[k] {
			t.Columns = append(t.Columns, k)
			delete(seen, k)
		}
	}
	rest := make([]string, 0, len(seen))
	for k := range seen {
		rest = append(rest, k)
	}
	slices.Sort(rest)
	t.Columns = append(t.Columns, rest...)

	for _, r := range rows {
		row := make([]string, len(t.Columns))
		for i, c := range t.Columns {
			if v, ok := r[c]; ok {
				row[i] = text(v)
			}
		}
		t.Rows = append(t.Rows, row)
	}
	return t
}

// text is a JSON value as a person reads it.
func text(v any) string {
	switch v := v.(type) {
	case nil:
		return ""
	case string:
		return v
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(v)
	case []any:
		parts := make([]string, len(v))
		for i, e := range v {
			parts[i] = text(e)
		}
		return strings.Join(parts, ", ")
	}

	b, _ := json.Marshal(v)
	return string(b)
}

// compact is a JSON value on one line, for an event's body.
func compact(v jsontext.Value) string {
	if len(v) == 0 {
		return ""
	}
	out := v.Clone()
	if out.Compact() != nil {
		return string(v)
	}
	return string(out)
}
