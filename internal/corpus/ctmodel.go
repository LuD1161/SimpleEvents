package corpus

import (
	"bytes"
	"encoding/json"
	"sort"

	"github.com/LuD1161/SimpleEvents/sdk/ctmodel"
)

// The compact models of sdk/ctmodel come from the same botocore files as api_input_members.json, read in full:
// operations, shapes with their wire names, enums and sensitive flags. Documentation, errors, examples and
// endpoint rules are dropped.

type botocoreRef struct {
	Shape        string `json:"shape"`
	Location     string `json:"location"`
	LocationName string `json:"locationName"`
	QueryName    string `json:"queryName"`
	Flattened    bool   `json:"flattened"`
	Sensitive    bool   `json:"sensitive"`
	XMLNamespace struct {
		URI string `json:"uri"`
	} `json:"xmlNamespace"`
}

type botocoreShape struct {
	Type         string                 `json:"type"`
	Members      map[string]botocoreRef `json:"members"`
	Required     []string               `json:"required"`
	Payload      string                 `json:"payload"`
	Member       *botocoreRef           `json:"member"`
	Key          *botocoreRef           `json:"key"`
	Value        *botocoreRef           `json:"value"`
	Enum         []string               `json:"enum"`
	Sensitive    bool                   `json:"sensitive"`
	Flattened    bool                   `json:"flattened"`
	LocationName string                 `json:"locationName"`
}

type botocoreFull struct {
	Metadata struct {
		Protocol  string   `json:"protocol"`
		Protocols []string `json:"protocols"`
	} `json:"metadata"`
	Operations map[string]struct {
		Input  *botocoreRef `json:"input"`
		Output *botocoreRef `json:"output"`
		HTTP   struct {
			RequestURI string `json:"requestUri"`
		} `json:"http"`
	} `json:"operations"`
	Shapes map[string]botocoreShape `json:"shapes"`
}

// protocol picks the wire protocol CloudTrail's records follow: the first of the model's protocols that is one
// of the five classic ones (CodeBuild lists smithy-rpc-v2-cbor first and json second; its records are JSON).
func (m *botocoreFull) protocol() string {
	for _, p := range append(append([]string(nil), m.Metadata.Protocols...), m.Metadata.Protocol) {
		switch p {
		case "json", "rest-json", "rest-xml", "query", "ec2":
			return p
		}
	}
	return m.Metadata.Protocol
}

func memberOf(r botocoreRef) ctmodel.Member {
	return ctmodel.Member{Shape: r.Shape, Location: r.Location, LocationName: r.LocationName, QueryName: r.QueryName,
		XMLNamespace: r.XMLNamespace.URI, Flattened: r.Flattened, Sensitive: r.Sensitive}
}

func memberPtr(r *botocoreRef) *ctmodel.Member {
	if r == nil {
		return nil
	}
	m := memberOf(*r)
	return &m
}

func refShape(r *botocoreRef) string {
	if r == nil {
		return ""
	}
	return r.Shape
}

// ctFile derives the compact model of one service: the operations and every shape their inputs and outputs
// reach.
func ctFile(am apiModel, m *botocoreFull, ref, sum string) ctmodel.File {
	f := ctmodel.File{
		About:      "AWS API model for CloudTrail record shapes, derived from the botocore service model by corpus-tools api-params. Generated: do not edit. See corpus/SOURCES.md.",
		Service:    am.Service,
		Source:     am.Source,
		Model:      am.Service + "/" + am.Version,
		Botocore:   ref,
		SHA256:     sum,
		Protocol:   m.protocol(),
		Operations: map[string]ctmodel.Operation{},
		Shapes:     map[string]ctmodel.Shape{},
	}
	var walk func(name string)
	walk = func(name string) {
		if name == "" {
			return
		}
		if _, done := f.Shapes[name]; done {
			return
		}
		s, ok := m.Shapes[name]
		if !ok {
			return
		}
		out := ctmodel.Shape{Type: s.Type, Required: s.Required, Payload: s.Payload, Member: memberPtr(s.Member),
			Key: memberPtr(s.Key), Value: memberPtr(s.Value), Enum: s.Enum, Sensitive: s.Sensitive, Flattened: s.Flattened,
			LocationName: s.LocationName}
		if len(s.Members) > 0 {
			out.Members = map[string]ctmodel.Member{}
			for n, r := range s.Members {
				out.Members[n] = memberOf(r)
			}
		}
		f.Shapes[name] = out
		names := make([]string, 0, len(s.Members))
		for n := range s.Members {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			walk(s.Members[n].Shape)
		}
		for _, r := range []*botocoreRef{s.Member, s.Key, s.Value} {
			walk(refShape(r))
		}
	}
	for name, op := range m.Operations {
		o := ctmodel.Operation{Input: refShape(op.Input), Output: refShape(op.Output)}
		if f.Protocol == "rest-xml" || f.Protocol == "rest-json" {
			o.URI = op.HTTP.RequestURI
		}
		f.Operations[name] = o
		walk(o.Input)
		walk(o.Output)
	}
	return f
}

// encodeCTFile writes a derived model with one operation and one shape per line, so a rebuild's diff shows what
// moved.
func encodeCTFile(f ctmodel.File) ([]byte, error) {
	var b bytes.Buffer
	var err error
	enc := func(v any) {
		if err != nil {
			return
		}
		var buf bytes.Buffer
		e := json.NewEncoder(&buf)
		e.SetEscapeHTML(false)
		err = e.Encode(v)
		b.Write(bytes.TrimRight(buf.Bytes(), "\n"))
	}
	b.WriteString("{\n")
	for _, h := range [][2]string{{"about", f.About}, {"service", f.Service}, {"source", f.Source}, {"model", f.Model},
		{"botocore", f.Botocore}, {"sha256", f.SHA256}, {"protocol", f.Protocol}} {
		enc(h[0])
		b.WriteString(": ")
		enc(h[1])
		b.WriteString(",\n")
	}
	section := func(name string, keys []string, get func(string) any) {
		sort.Strings(keys)
		enc(name)
		b.WriteString(": {")
		for i, k := range keys {
			if i > 0 {
				b.WriteString(",")
			}
			b.WriteString("\n  ")
			enc(k)
			b.WriteString(": ")
			enc(get(k))
		}
		b.WriteString("\n}")
	}
	ops := make([]string, 0, len(f.Operations))
	for k := range f.Operations {
		ops = append(ops, k)
	}
	section("operations", ops, func(k string) any { return f.Operations[k] })
	b.WriteString(",\n")
	shs := make([]string, 0, len(f.Shapes))
	for k := range f.Shapes {
		shs = append(shs, k)
	}
	section("shapes", shs, func(k string) any { return f.Shapes[k] })
	b.WriteString("\n}\n")
	if err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}
