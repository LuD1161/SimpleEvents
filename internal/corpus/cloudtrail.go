package corpus

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"

	"github.com/LuD1161/SimpleEvents/internal/shapes"
)

const (
	stratusRepo = "DataDog/stratus-red-team"
	splunkRepo  = "splunk/attack_data"
)

var splunkFiles = []string{"aws_cloudtrail_events.json", "cloudtrail.json"}

var detonationLogs = regexp.MustCompile("(?s)View raw detonation logs\"\\s*\n\\s*```json[^\n]*\n(.*?)\n\\s*```")

type listItem struct {
	Name        string `json:"name"`
	DownloadURL string `json:"download_url"`
}

// stratusRecords calls emit for every record in the "raw detonation logs" block of each Stratus Red Team
// AWS technique page. Pages without such a block, or with one that is not valid JSON, are skipped.
func (c *Config) stratusRecords(emit func(source string, r any)) error {
	var listing []listItem
	if err := c.getJSON(c.GitHubAPI+"/repos/"+stratusRepo+"/contents/docs/attack-techniques/AWS", &listing); err != nil {
		return err
	}
	for _, item := range listing {
		if !strings.HasPrefix(item.Name, "aws.") {
			continue
		}
		md, err := c.getBytes(item.DownloadURL)
		if err != nil {
			return err
		}
		m := detonationLogs.FindSubmatch(md)
		if m == nil {
			continue
		}
		v, err := shapes.DecodeBytes(m[1])
		if err != nil {
			continue
		}
		recs, ok := v.([]any)
		if !ok {
			continue
		}
		for _, r := range recs {
			emit("stratus-red-team", r)
		}
	}
	return nil
}

// splunkRecords calls emit for raw CloudTrail records in the Splunk attack_data datasets, at most
// SplunkPerCap per file. Each file is streamed line by line, never held whole. A file that cannot be
// fetched (a missing Git LFS object, say) is logged and skipped.
func (c *Config) splunkRecords(emit func(source string, r any)) error {
	var tree struct {
		Tree []struct {
			Path string `json:"path"`
		} `json:"tree"`
	}
	if err := c.getJSON(c.GitHubAPI+"/repos/"+splunkRepo+"/git/trees/master?recursive=1", &tree); err != nil {
		return err
	}
	for _, t := range tree.Tree {
		if !hasAnySuffix(t.Path, splunkFiles) || strings.Contains(t.Path, "ocsf") {
			continue
		}
		body, err := c.open(c.GitHubMedia + "/" + splunkRepo + "/master/" + t.Path)
		if err != nil {
			_, _ = fmt.Fprintf(c.Log, "skip %s: %v\n", t.Path, err)
			continue
		}
		err = c.splunkLines(body, emit)
		_ = body.Close()
		if err != nil {
			return fmt.Errorf("read %s: %w", t.Path, err)
		}
	}
	return nil
}

func hasAnySuffix(s string, suffixes []string) bool {
	for _, x := range suffixes {
		if strings.HasSuffix(s, x) {
			return true
		}
	}
	return false
}

func (c *Config) splunkLines(r io.Reader, emit func(string, any)) error {
	br := bufio.NewReaderSize(r, 1<<20)
	n := 0
	for {
		line, err := br.ReadString('\n')
		if s := strings.TrimSpace(line); strings.HasPrefix(s, "{") {
			if v, derr := shapes.DecodeBytes([]byte(s)); derr == nil && isRawCloudTrail(v) {
				emit("splunk-attack-data", v)
				if n++; n >= c.SplunkPerCap {
					return nil
				}
			}
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

// isRawCloudTrail rejects Splunk-wrapped or flattened rows.
func isRawCloudTrail(v any) bool {
	o, ok := v.(*shapes.Obj)
	return ok && o.Has("eventName") && o.Has("userIdentity")
}

type eventEntry struct {
	count   int
	sources []string
	fields  *shapes.Obj
}

// ShapesBuilder accumulates the shape corpus one record at a time. Only skeletons and counts are kept.
type ShapesBuilder struct {
	total    int
	top      *counter
	versions *counter
	srcs     *counter
	console  *counter
	ident    *shapes.Obj
	events   map[string]*eventEntry
}

// NewShapesBuilder returns an empty builder.
func NewShapesBuilder() *ShapesBuilder {
	return &ShapesBuilder{top: newCounter(), versions: newCounter(), srcs: newCounter(), console: newCounter(),
		ident: shapes.NewObj(), events: map[string]*eventEntry{}}
}

// Add folds one decoded CloudTrail record into the corpus. Values that are not objects with an
// eventName are ignored. source names the dataset the record came from.
func (b *ShapesBuilder) Add(source string, rec any) {
	r, ok := rec.(*shapes.Obj)
	if !ok || !r.Has("eventName") {
		return
	}
	b.total++
	b.srcs.add(source)
	ver, ok := r.Get("eventVersion")
	if !ok {
		ver = "missing"
	}
	b.versions.add(pyStr(ver))
	for _, k := range r.Keys() {
		b.top.add(k)
	}
	if flag, _ := r.Get("sessionCredentialFromConsole"); flag != nil {
		b.console.add("top_level=" + pyStr(flag))
		b.console.add(fmt.Sprintf("top_level=%s, tlsDetails=%s", pyStr(flag), pyStr(r.Has("tlsDetails"))))
	}
	if ade, ok := r.Get("additionalEventData"); ok {
		if o, ok := ade.(*shapes.Obj); ok && o.Has("sessionCredentialFromConsole") {
			b.console.add("inside_additionalEventData")
		}
	}
	if ui, ok := r.Get("userIdentity"); ok {
		if uo, ok := ui.(*shapes.Obj); ok {
			t := "missing"
			if tv, ok := uo.Get("type"); ok {
				t = pyStr(tv)
			}
			s := shapes.Skel(uo)
			if cur, ok := b.ident.Get(t); ok {
				s = shapes.Merge(cur, s)
			}
			b.ident.Set(t, s)
		}
	}
	es, _ := r.Get("eventSource")
	en, _ := r.Get("eventName")
	key := pyStr(es) + ":" + pyStr(en)
	e := b.events[key]
	if e == nil {
		e = &eventEntry{fields: shapes.NewObj()}
		b.events[key] = e
	}
	e.count++
	if !contains(e.sources, source) {
		e.sources = append(e.sources, source)
	}
	for _, f := range []string{"requestParameters", "responseElements", "additionalEventData"} {
		if v, ok := r.Get(f); ok {
			s := shapes.Skel(v)
			if cur, ok := e.fields.Get(f); ok {
				s = shapes.Merge(cur, s)
			}
			e.fields.Set(f, s)
		}
	}
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

// Result returns the corpus document in the committed key order.
func (b *ShapesBuilder) Result() *shapes.Obj {
	var always, optional []string
	for _, k := range b.top.sortedKeys() {
		if b.top.get(k) == b.total {
			always = append(always, k)
		} else {
			optional = append(optional, k)
		}
	}
	topObj := shapes.NewObj()
	topObj.Set("always", nonNil(always))
	topObj.Set("optional", nonNil(optional))
	topObj.Set("presence_count", b.top.obj(b.top.sortedKeys()))

	events := shapes.NewObj()
	keys := make([]string, 0, len(b.events))
	for k := range b.events {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		e := b.events[k]
		o := shapes.NewObj()
		o.Set("count", e.count)
		o.Set("sources", e.sources)
		for _, f := range e.fields.Keys() {
			v, _ := e.fields.Get(f)
			o.Set(f, v)
		}
		events.Set(k, o)
	}
	out := shapes.NewObj()
	out.Set("about", "Shapes (keys, JSON types, nesting) of real CloudTrail records. No values. See SOURCES.md.")
	out.Set("records", b.total)
	out.Set("sources", b.srcs.obj(b.srcs.inOrder()))
	out.Set("event_versions", b.versions.obj(b.versions.sortedKeys()))
	out.Set("top_level", topObj)
	out.Set("console_flag", b.console.obj(b.console.sortedKeys()))
	out.Set("user_identity", b.ident.Sorted())
	out.Set("events", events)
	return out
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// BuildShapes downloads the Stratus Red Team and Splunk attack_data CloudTrail records and returns the
// shape corpus document.
func (c *Config) BuildShapes() (*shapes.Obj, error) {
	c.defaults()
	b := NewShapesBuilder()
	for _, gen := range []func(func(string, any)) error{c.stratusRecords, c.splunkRecords} {
		if err := gen(b.Add); err != nil {
			return nil, err
		}
	}
	_, _ = fmt.Fprintf(c.Log, "%d records, %d event types\n", b.total, len(b.events))
	return b.Result(), nil
}
