package ctmodel

// MemberInfo is one member of an operation's input or output tree, under the name CloudTrail logs it.
type MemberInfo struct {
	Path      string   // dotted CloudTrail path; [] marks a list element, {} a map value
	Name      string   // the API's member name
	Type      string   // structure, list, map, string, integer, boolean, timestamp, ...
	Required  bool     // required by the model
	Sensitive bool     // logged redacted
	Enum      []string // the allowed strings, when the model names them
}

// Members lists every member of operation's input (output false) or output tree, depth first in sorted order,
// with CloudTrail paths. A shape that contains itself is listed once on each path.
func Members(service, operation string, output bool) ([]MemberInfo, error) {
	m, err := Load(service)
	if err != nil {
		return nil, err
	}
	op, err := m.op(operation)
	if err != nil {
		return nil, err
	}
	shapeName := op.Input
	if output {
		shapeName = op.Output
	}
	if shapeName == "" {
		return nil, nil
	}
	md, prefix := m.top(operation, output)
	sh := m.Shapes[shapeName]
	parent := shapeName
	if output && md == modeJSON {
		if inner, name, ok := m.unwrapped(sh); ok {
			sh, parent = inner, sh.Members[name].Shape
		}
	}
	var out []MemberInfo
	for _, name := range sortedMembers(sh) {
		mem := sh.Members[name]
		k, child := m.key(md, parent, name, mem)
		if m.Protocol == "rest-xml" {
			k = m.restXMLKey(operation, sh, name)
		}
		if md == modeEC2Out && k == "return" {
			k = "_return"
		}
		out = m.walk(out, join(prefix, k), name, mem, contains(sh.Required, name), child, map[string]bool{parent: true})
	}
	return out, nil
}

func (m *Model) walk(out []MemberInfo, path, name string, mem Member, required bool, md mode, seen map[string]bool) []MemberInfo {
	sh := m.Shapes[mem.Shape]
	out = append(out, MemberInfo{Path: path, Name: name, Type: sh.Type, Required: required, Sensitive: mem.Sensitive || sh.Sensitive, Enum: sh.Enum})
	if seen[mem.Shape] {
		return out
	}
	seen[mem.Shape] = true
	defer delete(seen, mem.Shape)
	switch sh.Type {
	case "structure":
		inner := md
		if md == modeEC2Plain {
			inner = modeEC2
		}
		for _, n := range sortedMembers(sh) {
			k, child := m.key(inner, mem.Shape, n, sh.Members[n])
			out = m.walk(out, path+"."+k, n, sh.Members[n], contains(sh.Required, n), child, seen)
		}
	case "list":
		if sh.Member != nil {
			out = m.walk(out, path+"[]", name, *sh.Member, false, md, seen)
		}
	case "map":
		if sh.Value != nil {
			out = m.walk(out, path+"{}", name, *sh.Value, false, md, seen)
		}
	}
	return out
}
