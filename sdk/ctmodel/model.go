// Package ctmodel turns the AWS API models into the requestParameters and responseElements CloudTrail logs.
//
// The data under models/ is derived from the botocore service models (github.com/boto/botocore, Apache-2.0) by
// `go run ./cmd/corpus-tools api-params`, the same command and the same pinned models that build
// corpus/api_input_members.json. Each file keeps, per operation, the input and output shape trees: member names,
// types, list, map and structure nesting, enums, the sensitive flag and the wire names (locationName, queryName,
// HTTP location) the protocol rules below need. No documentation text is kept. Nothing is read from the network
// at run time: the files are embedded.
//
// A generator names the values of a call by the API's own member names (or by the names CloudTrail logs) and
// gets back the map CloudTrail logs, built by the rules of the service's protocol. A key the model does not
// have is an error, so a typo or an invented parameter fails the build instead of reaching a record. The rules
// per protocol are in rules.go.
package ctmodel

import (
	"embed"
	"encoding/json"
	"fmt"
	"io/fs"
	"path"
	"sort"
	"strings"
	"sync"
)

//go:embed models/*.json
var modelFS embed.FS

// File is one service's derived model, as models/<service>.json holds it.
type File struct {
	About      string               `json:"about"`
	Service    string               `json:"service"`  // botocore folder (elbv2)
	Source     string               `json:"source"`   // CloudTrail eventSource (elasticloadbalancing.amazonaws.com)
	Model      string               `json:"model"`    // botocore folder and API version (elbv2/2015-12-01)
	Botocore   string               `json:"botocore"` // botocore commit the model was read at
	SHA256     string               `json:"sha256"`   // of the service-2.json read
	Protocol   string               `json:"protocol"` // json, rest-json, rest-xml, query or ec2
	Operations map[string]Operation `json:"operations"`
	Shapes     map[string]Shape     `json:"shapes"`
}

// Operation names an operation's input and output shapes and, for the REST protocols, its HTTP request URI.
type Operation struct {
	Input  string `json:"input,omitempty"`
	Output string `json:"output,omitempty"`
	URI    string `json:"uri,omitempty"`
}

// Shape is one shape of the model: a structure, list, map or scalar.
type Shape struct {
	Type         string            `json:"type"`
	Members      map[string]Member `json:"members,omitempty"`  // structure
	Required     []string          `json:"required,omitempty"` // structure
	Payload      string            `json:"payload,omitempty"`  // structure: the member that is the HTTP body
	Member       *Member           `json:"member,omitempty"`   // list element
	Key          *Member           `json:"key,omitempty"`      // map key
	Value        *Member           `json:"value,omitempty"`    // map value
	Enum         []string          `json:"enum,omitempty"`
	Sensitive    bool              `json:"sensitive,omitempty"`
	Flattened    bool              `json:"flattened,omitempty"`
	LocationName string            `json:"locationName,omitempty"` // XML element name of a payload structure
}

// Member is a reference to a shape from a structure, list or map, with its wire names.
type Member struct {
	Shape        string `json:"shape"`
	Location     string `json:"location,omitempty"` // header, headers, uri, querystring or statusCode
	LocationName string `json:"locationName,omitempty"`
	QueryName    string `json:"queryName,omitempty"`
	XMLNamespace string `json:"xmlNamespace,omitempty"`
	Flattened    bool   `json:"flattened,omitempty"`
	Sensitive    bool   `json:"sensitive,omitempty"`
}

// Model is one loaded service.
type Model struct{ File }

var (
	loadMu sync.Mutex
	loaded = map[string]*Model{}
	index  map[string]string // service name or eventSource -> file name
)

func buildIndex() error {
	if index != nil {
		return nil
	}
	entries, err := fs.ReadDir(modelFS, "models")
	if err != nil {
		return err
	}
	idx := map[string]string{}
	for _, e := range entries {
		name := e.Name()
		if !strings.HasSuffix(name, ".json") || name == "PROVENANCE.json" {
			continue
		}
		var head struct{ Service, Source string }
		b, err := modelFS.ReadFile(path.Join("models", name))
		if err != nil {
			return err
		}
		if err := json.Unmarshal(b, &head); err != nil {
			return fmt.Errorf("ctmodel: %s: %w", name, err)
		}
		idx[head.Service] = name
		if owner, shared := sourceOwner[head.Source]; !shared || owner == head.Service {
			idx[head.Source] = name
		}
	}
	index = idx
	return nil
}

// sourceOwner names the model an eventSource that several APIs share resolves to: Classic Load Balancing (elb)
// and Elastic Load Balancing v2 both log as elasticloadbalancing.amazonaws.com; load elb by name.
var sourceOwner = map[string]string{"elasticloadbalancing.amazonaws.com": "elbv2"}

// Load returns the model of a service, named by its botocore folder (sqs, elbv2) or its CloudTrail eventSource
// (sqs.amazonaws.com). Models are parsed once and cached.
func Load(service string) (*Model, error) {
	loadMu.Lock()
	defer loadMu.Unlock()
	if err := buildIndex(); err != nil {
		return nil, err
	}
	name, ok := index[service]
	if !ok {
		return nil, fmt.Errorf("ctmodel: no model for service %q", service)
	}
	if m, ok := loaded[name]; ok {
		return m, nil
	}
	b, err := modelFS.ReadFile(path.Join("models", name))
	if err != nil {
		return nil, err
	}
	m := &Model{}
	if err := json.Unmarshal(b, &m.File); err != nil {
		return nil, fmt.Errorf("ctmodel: %s: %w", name, err)
	}
	loaded[name] = m
	return m, nil
}

// Services lists the botocore folder names of every embedded model, sorted.
func Services() []string {
	loadMu.Lock()
	defer loadMu.Unlock()
	if err := buildIndex(); err != nil {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, file := range index {
		s := strings.TrimSuffix(file, ".json")
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

// Operations lists the operations of a service's model, sorted.
func Operations(service string) ([]string, error) {
	m, err := Load(service)
	if err != nil {
		return nil, err
	}
	return m.OperationNames(), nil
}

// OperationNames lists the model's operations, sorted.
func (m *Model) OperationNames() []string {
	out := make([]string, 0, len(m.Operations))
	for n := range m.Operations {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// eventOperations maps an eventName CloudTrail logs to the API operation whose shapes the record carries, where
// they differ: S3 logs the current calls under their original names (PutBucketLifecycleConfiguration as
// PutBucketLifecycle, with the newer shape's Filter), and PutPublicAccessBlock as PutBucketPublicAccessBlock.
var eventOperations = map[string]map[string]string{
	"s3": {
		"DeleteBucketPublicAccessBlock": "DeletePublicAccessBlock",
		"GetBucketLifecycle":            "GetBucketLifecycleConfiguration",
		"GetBucketNotification":         "GetBucketNotificationConfiguration",
		"GetBucketPublicAccessBlock":    "GetPublicAccessBlock",
		"PutBucketLifecycle":            "PutBucketLifecycleConfiguration",
		"PutBucketNotification":         "PutBucketNotificationConfiguration",
		"PutBucketPublicAccessBlock":    "PutPublicAccessBlock",
	},
}

// OperationFor returns the operation whose shapes a record of eventName carries, and whether the model has it.
func (m *Model) OperationFor(eventName string) (string, bool) {
	if op, ok := eventOperations[m.Service][eventName]; ok {
		eventName = op
	}
	_, ok := m.Operations[eventName]
	return eventName, ok
}

// op looks an operation up by its name or by the eventName CloudTrail logs it under.
func (m *Model) op(name string) (Operation, error) {
	name, _ = m.OperationFor(name)
	op, ok := m.Operations[name]
	if !ok {
		return Operation{}, fmt.Errorf("ctmodel: %s has no operation %q", m.Service, name)
	}
	return op, nil
}

func (m *Model) shape(name string) (Shape, error) {
	s, ok := m.Shapes[name]
	if !ok {
		return Shape{}, fmt.Errorf("ctmodel: %s: missing shape %q", m.Service, name)
	}
	return s, nil
}

func sortedMembers(s Shape) []string {
	out := make([]string, 0, len(s.Members))
	for n := range s.Members {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}
