package corpus

import (
	"compress/gzip"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/LuD1161/SimpleEvents/sdk/apispec"
)

// The API run spec of one AWS service (sources/aws/apidata/<service>.json) is derived data: the calls of one
// coverage run against the maintainer's test account, in order, and the shape of the CloudTrail record of each
// call. No captured value is kept. Names, ids, accounts, regions and times are placeholders ({r1}, {i1},
// {account}, {region}, {time}); the only strings kept are reviewed public constants, and the only messages kept
// are reviewed templates of the service's own error texts.

// APISpecReview is the reviewed part of one capture. It stays outside the repository: its text keys are the
// capture's own strings.
type APISpecReview struct {
	Literals []string          `json:"literals"` // public constants kept as they are: statuses, engine names, API filter names
	Text     map[string]string `json:"text"`     // the capture's free text (descriptions, tag values, made-up invalid values) and what replaces it
	Messages []string          `json:"messages"` // approved errorMessage templates
	Numbers  []string          `json:"numbers"`  // approved numbers of a million or more under a key that is not a size
	Names    map[string]string `json:"names"`    // captured values to bind as names although no member names them as such (a tag value, a custom suffix), and what each names
}

// APISpecReport lists what the builder saw: every string and number it could not place, the names and ids it
// bound and every message template, for the review.
type APISpecReport struct {
	Unresolved []string `json:"unresolved"` // "<value>  <-  key, key"
	Names      []string `json:"names"`      // "{r1}  type=<ARN resource type>  key=<member>  <captured value>"
	IDs        []string `json:"ids"`        // "{i1}  prefix[kind x n]  key=<member>  <captured value>"
	Text       []string `json:"text"`       // unresolved strings under free-text keys
	Literals   []string `json:"literals"`   // the other unresolved strings
	Numbers    []string `json:"numbers"`    // numbers of a million or more under a key that is not a size
	Messages   []string `json:"messages"`   // every errorMessage template
	Unlogged   []string `json:"unlogged"`   // "op variant who outcome" of the calls that left no record
}

type apiSpecName struct {
	Key    string `json:"key"`              // the first member the name was read from
	Type   string `json:"type,omitempty"`   // resource type of its ARN (db, subgrp, role, ...)
	What   string `json:"what,omitempty"`   // what the review says it names
	Domain string `json:"domain,omitempty"` // the parent of a name that is a DNS name
}

// specUser is a caller that is an IAM user: the placeholders of its name and of the ids of the user and its key.
type specUser struct {
	Name      string `json:"name"`
	ID        string `json:"id"`
	AccessKey string `json:"accessKey"`
}

// apiSpecID is how the generator rebuilds an opaque id of the capture: the text before the random part, the
// alphabet of that part (hex, base32, lower, digits or uuid) and its length.
type apiSpecID struct {
	Prefix string `json:"prefix,omitempty"`
	Kind   string `json:"kind"`
	N      int    `json:"n,omitempty"`
}

type specOp struct {
	ReadOnly bool   `json:"readOnly"`
	Logged   string `json:"logged"` // yes, partial or no
}

type specCall struct {
	Op        string      `json:"op"`
	Caller    string      `json:"caller"`            // ci, restricted or a user (a key of the spec's users)
	Outcome   string      `json:"outcome,omitempty"` // empty for a success, error, denied
	Error     string      `json:"error,omitempty"`
	Params    *string     `json:"params"`              // the id of a shape, or null
	Response  *string     `json:"response"`            // the id of a shape, or null
	Resources *string     `json:"resources,omitempty"` // the id of the shape of the resources array, when the record has one
	Message   string      `json:"message,omitempty"`
	Pause     int         `json:"pause,omitempty"` // seconds after the previous record: nothing under ten
	Via       string      `json:"via,omitempty"`   // the record is logged as made by this AWS service (userIdentity.invokedBy, its host as source and user agent, no tlsDetails)
	Keys      int         `json:"keys"`            // index into the spec's keysets: the record's top-level keys
	After     []specAfter `json:"after,omitempty"`
}

// specAfter is a record logged between a call and the next one: the caller's own read that calls.jsonl does not
// list (a waiter polling, a look before a change), a read by an AWS service the call brought about, or a change
// the service made through the caller's own session.
type specAfter struct {
	Op        string  `json:"op"`
	Caller    string  `json:"caller,omitempty"`  // when it is not the call's own caller: another caller of the run
	Service   string  `json:"service,omitempty"` // the AWS service that made the call through its service-linked role (a key of the spec's services)
	Via       string  `json:"via,omitempty"`     // logged as made by this AWS service through the caller's own session
	Params    *string `json:"params"`
	Response  *string `json:"response"`
	Resources *string `json:"resources,omitempty"`
	Error     string  `json:"error,omitempty"`
	Message   string  `json:"message,omitempty"`
	Pause     int     `json:"pause,omitempty"` // seconds after the previous record
	Count     int     `json:"count"`           // times in a row it repeated
	Keys      int     `json:"keys"`
}

// specService is an AWS service that reads the account's resources after a call, through its service-linked role.
type specService struct {
	Role    string `json:"role"`    // under aws-service-role/<service>/
	Session string `json:"session"` // its session name
}

type apiSpec struct {
	About      string                     `json:"about"`
	Service    string                     `json:"service"`
	Source     string                     `json:"source"`
	Model      string                     `json:"model"`
	Operations map[string]specOp          `json:"operations"`
	Names      map[string]apiSpecName     `json:"names"`
	IDs        map[string]apiSpecID       `json:"ids"`
	Shapes     map[string]json.RawMessage `json:"shapes"`
	Calls      []specCall                 `json:"calls"`
	Keysets    [][]string                 `json:"keysets"`         // top-level keys of a record, sorted
	Services   map[string]specService     `json:"services"`        // by the service's DNS name
	Users      map[string]specUser        `json:"users,omitempty"` // the IAM users among the callers, by caller
}

var (
	specTS       = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$`)
	specTSMilli  = regexp.MustCompile(`^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}(\.\d+)?$`)
	specDate     = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)
	specDateAny  = regexp.MustCompile(`\d{4}-\d{2}-\d{2}`)
	specUUID     = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	specUUIDAny  = regexp.MustCompile(`[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`)
	specAcct     = regexp.MustCompile(`^[0-9]{12}$`)
	specAny12    = regexp.MustCompile(`[0-9]{12}`)
	specHexRun   = regexp.MustCompile(`^[0-9a-f]{12,}$`)
	specBase32   = regexp.MustCompile(`^[A-Z2-7]{16,}$`)
	specUpper4   = regexp.MustCompile(`^[A-Z]{4}$`)
	specLower    = regexp.MustCompile(`^[a-z0-9]{12,}$`)
	specDigits   = regexp.MustCompile(`^[0-9]{10,}$`)
	specPrefix   = regexp.MustCompile(`^[A-Za-z]{1,12}(-[A-Za-z]{1,12}){0,2}$`)
	specPrefixed = regexp.MustCompile(`[A-Za-z]{2,12}(-[A-Za-z]{1,12})?-[0-9A-Za-z]{12,}`)
	specWord     = regexp.MustCompile(`\x00\{[^}]*\}\x00|[A-Za-z0-9]+`)
	specARN      = regexp.MustCompile(`arn:[A-Za-z0-9-]*:[A-Za-z0-9-]*:[A-Za-z0-9-]*:[A-Za-z0-9-]*:[^\s'"),;]*`)
	specNameKey  = regexp.MustCompile(`(Identifier|[nN]ame)$`)
	specFreeKey  = regexp.MustCompile(`(?i)(description|comment|tag|value|key)$`)
	specSizeKey  = regexp.MustCompile(`(?i)(size|count|limit|bytes|iops|throughput|memory|max|min|quota|capacity|port|records|version)`)
	specNumber   = regexp.MustCompile(`^[0-9]{1,9}(\.[0-9]{1,6})?$`)
	specVersion  = regexp.MustCompile(`^\d+(\.\d+){1,3}$`)
	// specStructural are the tokens an ARN or a DNS name is built from, besides the service's own names. Any
	// other token of such a string is unresolved until it is reviewed as a literal.
	specStructural = map[string]bool{
		"arn": true, "aws": true, "amazonaws": true, "com": true, "cn": true, "gov": true, "aws-us-gov": true,
		"iam": true, "sts": true, "kms": true, "s3": true, "ec2": true, "lambda": true, "logs": true, "sns": true,
		"sqs": true, "ssm": true, "cloudtrail": true, "monitoring": true, "ecr": true, "ecs": true, "eks": true,
		"events": true, "config": true, "servicequotas": true, "secretsmanager": true, "dynamodb": true,
		"route53": true, "organizations": true, "signin": true, "sso": true, "identitycenter": true, "states": true,
		"elasticloadbalancing": true, "bedrock": true, "guardduty": true, "securityhub": true, "accessanalyzer": true,
		"cloudformation": true, "ec2-instance-connect": true, "vpc": true, "root": true, "aws-service-role": true,
	}
	// specHidden is the value CloudTrail writes for a member the service does not log.
	specHidden = "HIDDEN_DUE_TO_SECURITY_REASONS"
	// specCallers maps the harness's name of a caller to the spec's: the job's own session, a role without
	// permissions, or an IAM user (see specUsers). Any other label is unplaced.
	specCallers     = map[string]string{"admin": "ci", "denied": "restricted", "actor": "user"}
	specRoleCallers = map[string]bool{"ci": true, "restricted": true}
	specDNSName     = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$`)
	specAboutText   = "API run spec: the calls of one coverage run of a test account, in order, with the shape of each call's CloudTrail record. Derived data built by corpus-tools api-spec; see corpus/SOURCES.md."
)

type apiSpecBuilder struct {
	service, source, region, account string
	review                           APISpecReview
	literals, enum, numbers          map[string]bool
	structural, types, typeWords     map[string]bool
	accounts                         map[string]string // another 12-digit account of the capture -> {accountN}
	names                            map[string]string // captured name -> binding
	nameInfo                         map[string]apiSpecName
	nameBound, nameOrder             []string          // captured names in binding order, and longest first
	ids                              map[string]string // captured id -> binding
	idPat                            map[string]apiSpecID
	idKey                            map[string]string
	idOrder                          []string
	shapes                           map[string]string // shape JSON -> id
	freeText, messages               map[string]bool
	messageOrder                     []string
	keysets                          map[string]int // sorted keys -> index
	keysetList                       [][]string
	services                         map[string]specService
	users                            map[string]specUser        // the IAM users among the callers, by caller
	principals                       map[string]string          // session issuer of the capture's callers -> ci or restricted
	unresolved                       map[string]map[string]bool // value -> keys
	bigNumbers                       map[string]bool
	unlogged                         []string
	named                            map[string]bool // the captured values the review binds as names
	textWords                        map[string]bool // every word of a reviewed replacement: a token template accepts
}

func newAPISpecBuilder(service string) *apiSpecBuilder {
	b := &apiSpecBuilder{
		service:  service,
		literals: map[string]bool{}, enum: map[string]bool{}, numbers: map[string]bool{},
		structural: map[string]bool{}, types: map[string]bool{}, typeWords: map[string]bool{},
		accounts: map[string]string{}, names: map[string]string{}, nameInfo: map[string]apiSpecName{},
		ids: map[string]string{}, idPat: map[string]apiSpecID{}, idKey: map[string]string{},
		shapes: map[string]string{}, freeText: map[string]bool{}, messages: map[string]bool{},
		keysets: map[string]int{}, services: map[string]specService{}, users: map[string]specUser{}, principals: map[string]string{},
		unresolved: map[string]map[string]bool{}, bigNumbers: map[string]bool{}, named: map[string]bool{},
		textWords: map[string]bool{},
	}
	for k := range specStructural {
		b.structural[k] = true
	}
	return b
}

// BuildAPISpec derives the API run spec of service from capture, the folder of one coverage run, and botocore,
// the botocore data directory. reviewFile holds the reviewed decisions (it may be missing on a first pass) and
// reportFile receives what the builder saw. out is written only when every string and number of the capture is
// placed and nothing identifying is left in the result.
func (c *Config) BuildAPISpec(capture, botocore, service, reviewFile, reportFile, out string) error {
	c.defaults()
	b := newAPISpecBuilder(service)
	if reviewFile != "" {
		raw, err := os.ReadFile(reviewFile)
		if err != nil {
			return fmt.Errorf("review file: %w", err)
		}
		if err := json.Unmarshal(raw, &b.review); err != nil {
			return fmt.Errorf("review file: %w", err)
		}
	}
	for _, l := range b.review.Literals {
		b.literals[l] = true
	}
	for _, n := range b.review.Numbers {
		b.numbers[n] = true
	}
	for v := range b.review.Names {
		b.named[v] = true
	}
	for _, r := range b.review.Text {
		for _, w := range specWord.FindAllString(r, -1) {
			b.textWords[w] = true
		}
	}
	version, err := b.loadModel(botocore)
	if err != nil {
		return err
	}
	calls, err := readSpecCalls(filepath.Join(capture, "raw", "calls.jsonl"))
	if err != nil {
		return err
	}
	match, err := readSpecMatch(filepath.Join(capture, "raw", "calls-vs-cloudtrail.csv"))
	if err != nil {
		return err
	}
	ops, err := readSpecOps(filepath.Join(capture, "operations.csv"))
	if err != nil {
		return err
	}
	records, events, err := b.loadRecords(filepath.Join(capture, "cloudtrail"), calls, match)
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintf(c.Log, "api-spec %s: %d calls, %d with a record, %d records, %d operations\n", service, len(calls),
		len(calls)-len(b.unlogged), len(events), len(ops))
	// Names are numbered as the calls first use them; a name seen only in a record between two calls comes last.
	for _, e := range events {
		if e.call < 0 {
			records = append(records, e.rec)
		}
	}
	b.collectNames(records)
	specCalls := b.buildCalls(events, calls)
	for _, sc := range specCalls {
		if _, ok := ops[sc.Op]; !ok {
			b.fail(sc.Op, "operations.csv")
		}
	}
	if reportFile != "" {
		raw, err := json.MarshalIndent(b.report(), "", "  ")
		if err != nil {
			return err
		}
		if err := os.WriteFile(reportFile, append(raw, '\n'), 0o644); err != nil {
			return err
		}
	}
	if len(b.unresolved) > 0 || len(b.bigNumbers) > 0 {
		return fmt.Errorf("%d strings and %d numbers of %s are not placed; see the report %s",
			len(b.unresolved), len(b.bigNumbers), capture, reportFile)
	}
	shapes := make(map[string]json.RawMessage, len(b.shapes))
	for raw, id := range b.shapes {
		shapes[id] = json.RawMessage(raw)
	}
	names := make(map[string]apiSpecName, len(b.names))
	for _, v := range b.nameBound {
		names[b.names[v]] = b.nameInfo[b.names[v]]
	}
	ids := make(map[string]apiSpecID, len(b.ids))
	for _, v := range b.idOrder {
		ids[b.ids[v]] = b.idPat[v]
	}
	services := make(map[string]specService, len(b.services))
	for k, v := range b.services {
		services[k] = v
	}
	users := make(map[string]specUser, len(b.users))
	for k, v := range b.users {
		users[k] = v
	}
	spec := apiSpec{
		About: specAboutText, Service: service, Source: b.source, Model: service + "/" + version,
		Operations: ops, Names: names, IDs: ids, Shapes: shapes, Calls: specCalls,
		Keysets: b.keysetList, Services: services, Users: users,
	}
	raw, err := json.Marshal(spec)
	if err != nil {
		return err
	}
	if err := b.leak(string(raw)); err != nil {
		return err
	}
	// The file must load the way the source loads it: a replacement that names a placeholder nothing bound
	// fails here, before the file is written.
	if _, err := apispec.Parse(raw); err != nil {
		return fmt.Errorf("the spec does not load: %w", err)
	}
	return os.WriteFile(out, append(raw, '\n'), 0o644)
}

// loadModel reads the newest botocore model of the service: its version, its enum values and the names of its
// endpoints.
func (b *apiSpecBuilder) loadModel(dir string) (string, error) {
	versions, err := os.ReadDir(filepath.Join(dir, b.service))
	if err != nil {
		return "", fmt.Errorf("botocore data: %w", err)
	}
	var latest string
	for _, v := range versions {
		if v.IsDir() && v.Name() > latest {
			latest = v.Name()
		}
	}
	if latest == "" {
		return "", fmt.Errorf("botocore data: no %s model under %s", b.service, dir)
	}
	f, err := os.Open(filepath.Join(dir, b.service, latest, "service-2.json.gz"))
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	zr, err := gzip.NewReader(f)
	if err != nil {
		return "", err
	}
	var model struct {
		Metadata struct {
			EndpointPrefix string `json:"endpointPrefix"`
			SigningName    string `json:"signingName"`
		} `json:"metadata"`
		Shapes map[string]struct {
			Enum []any `json:"enum"`
		} `json:"shapes"`
	}
	if err := json.NewDecoder(zr).Decode(&model); err != nil {
		return "", err
	}
	for _, s := range model.Shapes {
		for _, e := range s.Enum {
			if v, ok := e.(string); ok && v != "" {
				b.enum[v] = true
			}
		}
	}
	for _, n := range []string{model.Metadata.EndpointPrefix, model.Metadata.SigningName} {
		if n != "" {
			b.structural[n] = true
		}
	}
	return latest, nil
}

type specRawCall struct {
	Op      string `json:"op"`
	Variant string `json:"variant"`
	Who     string `json:"who"`
	Outcome string `json:"outcome"`
	Request string `json:"request_id"`
}

func readSpecCalls(path string) ([]specRawCall, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	var out []specRawCall
	dec := json.NewDecoder(f)
	for {
		var c specRawCall
		if err := dec.Decode(&c); err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		out = append(out, c)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%s: no calls", path)
	}
	return out, nil
}

type specMatch struct {
	Logged   string
	EventIDs string
}

func readSpecMatch(path string) (map[string]specMatch, error) {
	rows, err := readSpecCSV(path)
	if err != nil {
		return nil, err
	}
	out := map[string]specMatch{}
	for _, r := range rows {
		if r["request_id"] != "" {
			out[r["request_id"]] = specMatch{Logged: r["logged"], EventIDs: r["event_ids"]}
		}
	}
	return out, nil
}

func readSpecOps(path string) (map[string]specOp, error) {
	rows, err := readSpecCSV(path)
	if err != nil {
		return nil, err
	}
	out := map[string]specOp{}
	for _, r := range rows {
		if r["called"] != "yes" {
			continue
		}
		o := out[r["operation"]]
		if o.Logged == "" {
			o.Logged = "no"
		}
		if r["read_only"] == "true" {
			o.ReadOnly = true
		}
		switch {
		case r["cloudtrail_logged"] == "yes" && o.Logged == "no":
			o.Logged = "yes"
		case r["cloudtrail_logged"] == "partial" && o.Logged == "no":
			o.Logged = "partial"
		case r["cloudtrail_logged"] != "yes" && o.Logged == "yes":
			o.Logged = "partial"
		}
		out[r["operation"]] = o
	}
	return out, nil
}

func readSpecCSV(path string) ([]map[string]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	r := csv.NewReader(f)
	r.FieldsPerRecord = -1
	head, err := r.Read()
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	var out []map[string]string
	for {
		rec, err := r.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		m := map[string]string{}
		for i, h := range head {
			if i < len(rec) {
				m[h] = rec[i]
			}
		}
		out = append(out, m)
	}
	return out, nil
}

// specEvent is one record of the capture in time order: the record of call (negative for a record no call of
// calls.jsonl lists).
type specEvent struct {
	rec  map[string]any
	call int
	at   float64
}

// loadRecords reads every record of the capture in time order. out[i] is the record of call i (nil where none);
// events is every record in time order, so the ones between two calls are read after the first of them.
func (b *apiSpecBuilder) loadRecords(dir string, calls []specRawCall, match map[string]specMatch) ([]map[string]any, []specEvent, error) {
	// The records are files named after the event: <eventName>-<eventID>.json.
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, nil, err
	}
	files := make(map[string]string, len(entries))
	for _, e := range entries {
		n := strings.TrimSuffix(e.Name(), ".json")
		if len(n) > 36 && n[len(n)-37] == '-' {
			files[n[len(n)-36:]] = filepath.Join(dir, e.Name())
		}
	}
	owner := map[string]int{} // event id -> call
	out := make([]map[string]any, len(calls))
	for i, c := range calls {
		m, ok := match[c.Request]
		if !ok || m.Logged != "yes" || m.EventIDs == "" {
			b.unlogged = append(b.unlogged, fmt.Sprintf("%s %s %s %s", c.Op, c.Variant, c.Who, c.Outcome))
			continue
		}
		owner[strings.TrimSpace(strings.Split(m.EventIDs, "|")[0])] = i
	}
	var events []specEvent
	for id, path := range files {
		rec, err := readSpecRecord(path)
		if err != nil {
			return nil, nil, err
		}
		at, err := time.Parse(time.RFC3339, str(rec["eventTime"]))
		if err != nil {
			return nil, nil, fmt.Errorf("%s: eventTime: %w", path, err)
		}
		i, ok := owner[id]
		events = append(events, specEvent{rec: rec, call: -1, at: float64(at.UnixMilli()) / 1000})
		if ok {
			events[len(events)-1].call = i
			out[i] = rec
			if b.source == "" {
				b.source, _ = rec["eventSource"].(string)
				b.region, _ = rec["awsRegion"].(string)
				b.account, _ = rec["recipientAccountId"].(string)
			}
		}
		if b.source == "" {
			b.source, _ = rec["eventSource"].(string)
			b.region, _ = rec["awsRegion"].(string)
			b.account, _ = rec["recipientAccountId"].(string)
		}
	}
	if b.source == "" || b.region == "" || !specAcct.MatchString(b.account) {
		return nil, nil, fmt.Errorf("%s: no record names the service, the region and the account", dir)
	}
	// Same second: the call's own record comes before the ones that follow it, two calls keep the order of
	// calls.jsonl, and the rest go by event id: two builds of one capture give the same spec whatever order
	// the records were read in.
	sort.SliceStable(events, func(i, j int) bool {
		if events[i].at != events[j].at {
			return events[i].at < events[j].at
		}
		if (events[i].call >= 0) != (events[j].call >= 0) {
			return events[i].call >= 0
		}
		if events[i].call >= 0 {
			return events[i].call < events[j].call
		}
		return str(events[i].rec["eventID"]) < str(events[j].rec["eventID"])
	})
	return out, events, nil
}

// specPause is the seconds between two records as the spec keeps them: nothing under ten seconds, steps of ten
// seconds, at most half an hour.
func specPause(seconds float64) int {
	if seconds < 10 {
		return 0
	}
	return int(min(1800, math.Round(seconds/10)*10))
}

func str(v any) string {
	s, _ := v.(string)
	return s
}

func sub(m map[string]any, key string) map[string]any {
	s, _ := m[key].(map[string]any)
	return s
}

// specPrincipal is who a record says made the call: the role behind an AssumedRole session, else the principalId.
func specPrincipal(rec map[string]any) string {
	ident := sub(rec, "userIdentity")
	if issuer := sub(sub(ident, "sessionContext"), "sessionIssuer"); issuer != nil {
		return str(issuer["principalId"])
	}
	return str(ident["principalId"])
}

// keyset is the index of the record's top-level keys among the spec's keysets.
func (b *apiSpecBuilder) keyset(rec map[string]any) int {
	keys := make([]string, 0, len(rec))
	for k := range rec {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	joined := strings.Join(keys, "\x1f")
	if i, ok := b.keysets[joined]; ok {
		return i
	}
	i := len(b.keysetList)
	b.keysets[joined] = i
	b.keysetList = append(b.keysetList, keys)
	return i
}

func readSpecRecord(path string) (map[string]any, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var rec map[string]any
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.UseNumber()
	if err := dec.Decode(&rec); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return rec, nil
}

// collectNames binds every name a person chose: the value of a member that ends in Identifier or Name, the
// resource of an ARN, and the values the review names. Public constants, ids, times, the account and the region
// are not names.
func (b *apiSpecBuilder) collectNames(records []map[string]any) {
	var arns []string
	for _, rec := range records {
		for _, block := range []string{"requestParameters", "responseElements"} {
			walkLeaves(rec[block], func(_ string, s string) {
				switch {
				case strings.HasPrefix(s, "arn:"):
					arns = append(arns, s)
				case specAcct.MatchString(s) && s != b.account:
					if _, ok := b.accounts[s]; !ok {
						b.accounts[s] = fmt.Sprintf("{account%d}", 2+len(b.accounts))
					}
				}
			})
		}
	}
	// A flat ARN that is only a type (arn:aws:rds:us-east-1:A:db) names no resource.
	for _, a := range arns {
		if _, typ, _ := specARNTail(a); typ != "" && !strings.ContainsAny(typ, "/:") {
			b.types[typ] = true
			for _, w := range strings.Split(typ, "-") {
				b.typeWords[w] = true
			}
		}
	}
	var order []string
	seen := map[string]bool{}
	info := map[string]apiSpecName{}
	for _, rec := range records {
		for _, block := range []string{"requestParameters", "responseElements"} {
			walkLeaves(rec[block], func(key, s string) {
				var v, typ string
				switch {
				case strings.HasPrefix(s, "arn:"):
					t, ty, ok := specARNTail(s)
					if !ok || (ty == "" && b.types[t]) {
						return
					}
					v, typ = t, ty
				case specNameKey.MatchString(key), b.named[s]:
					v = s
				default:
					return
				}
				if !seen[v] {
					seen[v] = true
					order = append(order, v)
				}
				i := info[v]
				if i.Key == "" {
					i.Key = key
				}
				if i.Type == "" {
					i.Type = typ
				}
				info[v] = i
			})
		}
	}
	for _, v := range order {
		if b.skipName(v) {
			continue
		}
		b.bindName(v, info[v])
	}
}

// bindName binds the captured value v as the next name and returns its placeholder. A name that is a DNS name
// keeps its parent domain, whose labels must be public constants; the review may say what the name is. A name
// first met while the records are placed (one a message names) is bound then, after the ones the calls use.
func (b *apiSpecBuilder) bindName(v string, i apiSpecName) string {
	if id, ok := b.names[v]; ok {
		return id
	}
	if i.What == "" {
		i.What = b.review.Names[v]
	}
	if d := specDomain(v); d != "" {
		for _, label := range strings.Split(d, ".") {
			if !b.isLiteral(label) && !b.structural[label] {
				b.fail(d, "name domain")
			}
		}
		i.Domain = d
	}
	id := fmt.Sprintf("{r%d}", len(b.names)+1)
	b.names[v] = id
	b.nameInfo[id] = i
	b.nameBound = append(b.nameBound, v)
	b.nameOrder = append(b.nameOrder, v)
	sort.SliceStable(b.nameOrder, func(i, j int) bool {
		if len(b.nameOrder[i]) != len(b.nameOrder[j]) {
			return len(b.nameOrder[i]) > len(b.nameOrder[j])
		}
		return b.nameOrder[i] < b.nameOrder[j]
	})
	return id
}

// specDomain is the parent of a name that is a DNS name (example.com for login.example.com), else nothing.
func specDomain(v string) string {
	if i := strings.IndexByte(v, '.'); i > 0 && specDNSName.MatchString(v) {
		return v[i+1:]
	}
	return ""
}

// specARNTail is the resource of an ARN and its type: role and name of arn:aws:iam::A:role/name, db and name of
// arn:aws:rds:R:A:db:name.
func specARNTail(arn string) (tail, typ string, ok bool) {
	parts := strings.SplitN(arn, ":", 6)
	if len(parts) < 6 || strings.Contains(parts[5], "*") {
		return "", "", false
	}
	rest := parts[5]
	typ, tail = "", rest
	if i := strings.LastIndexAny(rest, "/:"); i >= 0 {
		typ, tail = rest[:i], rest[i+1:]
	}
	if j := strings.IndexAny(typ, "/:"); j >= 0 {
		typ = typ[:j]
	}
	return tail, typ, tail != "" && !strings.Contains(tail, "*")
}

func (b *apiSpecBuilder) skipName(v string) bool {
	if b.named[v] {
		return false
	}
	_, text := b.review.Text[v]
	_, az := b.az(v)
	if v == "" || text || az || b.isLiteral(v) || v == b.account || v == b.region || specTS.MatchString(v) || specDate.MatchString(v) {
		return true
	}
	_, isID := wholeID(v)
	return isID
}

func (b *apiSpecBuilder) isLiteral(v string) bool {
	return v == specHidden || specVersion.MatchString(v) || b.literals[v] || b.enum[v]
}

// buildCalls turns the records of the capture, in time order, into the spec: each logged call with the records
// that follow it before the next call.
func (b *apiSpecBuilder) buildCalls(events []specEvent, calls []specRawCall) []specCall {
	out := make([]specCall, 0, len(calls))
	var last float64
	for _, e := range events {
		if e.call < 0 {
			if len(out) == 0 {
				b.fail(str(e.rec["eventID"]), "record before the first call")
				continue
			}
			b.after(&out[len(out)-1], e, last)
			last = e.at
			continue
		}
		rec := e.rec
		sc := specCall{Op: calls[e.call].Op, Caller: specCallers[calls[e.call].Who], Keys: b.keyset(rec)}
		if last > 0 {
			sc.Pause = specPause(e.at - last)
		}
		if sc.Caller == "" {
			b.fail(calls[e.call].Who, "who")
			sc.Caller = calls[e.call].Who
		}
		if !specRoleCallers[sc.Caller] {
			b.placeUser(sc.Caller, sub(rec, "userIdentity"))
		}
		if er, _ := rec["errorCode"].((string)); er != "" {
			sc.Error, sc.Outcome = er, "error"
			if er == "AccessDenied" {
				sc.Outcome = "denied"
			}
		}
		sc.Params, sc.Response, sc.Resources = b.shapeRef(rec["requestParameters"]), b.shapeRef(rec["responseElements"]), b.shapeRef(rec["resources"])
		sc.Message = b.recordMessage(rec, sc.Op)
		if via := str(sub(rec, "userIdentity")["invokedBy"]); via != "" {
			if rec["sourceIPAddress"] != via || rec["userAgent"] != via {
				b.fail(via, "invokedBy")
			}
			sc.Via = via
		}
		b.principals[specPrincipal(rec)] = sc.Caller
		out = append(out, sc)
		last = e.at
	}
	return out
}

// placeUser records the IAM user behind a caller label: the placeholders of its name and of the ids of the user
// and of its key, bound the way the records bind them, so a call the user makes carries the id CreateUser
// returned. One label, one user.
func (b *apiSpecBuilder) placeUser(caller string, ident map[string]any) {
	arn := str(ident["arn"])
	u := specUser{}
	if name, ok := strings.CutPrefix(arn, "arn:aws:iam::"+b.account+":user/"); ok && name != "" && !strings.Contains(name, "/") {
		if id, bound := b.names[name]; bound {
			u.Name = id
		} else if !b.skipName(name) {
			u.Name = b.bindName(name, apiSpecName{Key: "userName", Type: "user"})
		}
	} else {
		b.fail(arn, "user arn")
	}
	u.ID = b.identityID(str(ident["principalId"]), "principalId")
	u.AccessKey = b.identityID(str(ident["accessKeyId"]), "accessKeyId")
	if str(ident["type"]) != "IAMUser" || str(ident["accountId"]) != b.account || u.Name == "" {
		b.fail(arn, "user identity")
	}
	if old, ok := b.users[caller]; ok && old != u {
		b.fail(arn, "two users behind "+caller)
	}
	b.users[caller] = u
}

// identityID is the placeholder of an id of a caller's identity, which must look the way AWS builds one.
func (b *apiSpecBuilder) identityID(v, key string) string {
	if p, ok := wholeID(v); ok {
		return b.bindID(v, p, key)
	}
	b.fail(v, key)
	return ""
}

// recordMessage is the template of the record's errorMessage, if it has one.
func (b *apiSpecBuilder) recordMessage(rec map[string]any, op string) string {
	msg := str(rec["errorMessage"])
	if msg == "" {
		return ""
	}
	return b.message(msg, str(sub(rec, "userIdentity")["arn"]), op)
}

// after adds a record that follows call sc to it: the caller's own read (merged with the same read before it), a
// read by an AWS service through its service-linked role, or a change the service made through the caller's own
// session (IAM deleting the role a DeleteServiceLinkedRole asked for).
func (b *apiSpecBuilder) after(sc *specCall, e specEvent, last float64) {
	rec := e.rec
	ident := sub(rec, "userIdentity")
	a := specAfter{Op: str(rec["eventName"]), Pause: specPause(e.at - last), Keys: b.keyset(rec), Count: 1}
	a.Error = str(rec["errorCode"])
	a.Params, a.Response, a.Resources = b.shapeRef(rec["requestParameters"]), b.shapeRef(rec["responseElements"]), b.shapeRef(rec["resources"])
	a.Message = b.recordMessage(rec, a.Op)
	if svc := str(ident["invokedBy"]); svc != "" {
		if rec["sourceIPAddress"] != svc || rec["userAgent"] != svc {
			b.fail(svc, "invokedBy")
		}
		if p := b.principals[specPrincipal(rec)]; p != "" {
			a.Via, a.Caller = svc, p
			if p == sc.Caller {
				a.Caller = ""
			}
		} else {
			a.Service = b.placeService(rec, svc)
		}
	} else if a.Caller = b.principals[specPrincipal(rec)]; a.Caller == "" {
		b.fail(a.Op, "record by another principal after "+sc.Op)
	} else if a.Caller == sc.Caller {
		a.Caller = ""
	}
	if n := len(sc.After); n > 0 && !b.newRead(sc.After[n-1], a) {
		sc.After[n-1].Count++
		return
	}
	sc.After = append(sc.After, a)
}

// newRead says whether a is another read than p (another operation, caller, parameters or result); a waiter
// polling repeats the same one.
func (b *apiSpecBuilder) newRead(p, a specAfter) bool {
	return p.Op != a.Op || p.Service != a.Service || p.Via != a.Via || p.Error != a.Error || p.Message != a.Message ||
		!sameShapeRef(p.Params, a.Params) || !sameShapeRef(p.Response, a.Response)
}

func sameShapeRef(p, a *string) bool {
	if p == nil || a == nil {
		return p == a
	}
	return *p == *a
}

// placeService places a record an AWS service made in the account through its service-linked role: invokedBy, the
// source address and the user agent all name the service, and the session issuer is its role.
func (b *apiSpecBuilder) placeService(rec map[string]any, svc string) string {
	ident := sub(rec, "userIdentity")
	issuer := sub(sub(ident, "sessionContext"), "sessionIssuer")
	role, arn := str(issuer["userName"]), str(issuer["arn"])
	_, session, _ := strings.Cut(str(ident["principalId"]), ":")
	partition := strings.Join(strings.SplitN(arn, ":", 3)[:2], ":")
	if str(ident["type"]) != "AssumedRole" || rec["sourceIPAddress"] != svc || rec["userAgent"] != svc ||
		arn != partition+":iam::"+b.account+":role/aws-service-role/"+svc+"/"+role {
		b.fail(str(ident["arn"]), "service-linked role")
	}
	if !b.literals[role] || !b.literals[session] {
		b.fail(role+" "+session, "service role and session")
	}
	b.services[svc] = specService{Role: role, Session: session}
	return svc
}

// shapeRef stores the shape of a request, response or resources block once and returns the id of the shape, or
// nil for a block the record has as null.
func (b *apiSpecBuilder) shapeRef(v any) *string {
	if v == nil {
		return nil
	}
	shaped := v
	switch t := v.(type) {
	case map[string]any:
		shaped = b.shape("", t)
	case []any:
		shaped = b.shape("", t)
	}
	raw, err := json.Marshal(shaped)
	if err != nil {
		b.fail(fmt.Sprint(v), "shape")
		return nil
	}
	id, ok := b.shapes[string(raw)]
	if !ok {
		id = fmt.Sprintf("s%d", len(b.shapes)+1)
		b.shapes[string(raw)] = id
	}
	return &id
}

// shape keeps the keys and JSON types of a captured block, with every identifying value replaced: a list keeps
// its first three items. The members are visited by name, as the ids a block binds are numbered in the order
// they are met: two builds of one capture give the same spec.
func (b *apiSpecBuilder) shape(key string, v any) any {
	switch t := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(t))
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			out[k] = b.shape(k, t[k])
		}
		return out
	case []any:
		n := min(len(t), 3)
		out := make([]any, 0, n)
		for _, x := range t[:n] {
			out = append(out, b.shape(key, x))
		}
		return out
	case json.Number:
		if f, err := t.Float64(); err == nil && (f >= 1e6 || f <= -1e6) && !specSizeKey.MatchString(key) && !b.numbers[t.String()] {
			b.bigNumbers[t.String()] = true
		}
		return t
	case string:
		return b.string(key, t)
	}
	return v
}

// string places one string leaf of a captured block under key.
func (b *apiSpecBuilder) string(key, v string) any {
	switch {
	case v == "":
		return v
	case specTS.MatchString(v):
		return "{time}"
	case specTSMilli.MatchString(v):
		return "{time-ms}"
	case specDate.MatchString(v):
		return "{date}"
	}
	if r, ok := b.review.Text[v]; ok {
		return strings.ReplaceAll(b.placement(r), "\x00", "")
	}
	if b.isLiteral(v) {
		return v
	}
	if specAcct.MatchString(v) {
		return b.accountRef(v)
	}
	if v == b.region {
		return "{region}"
	}
	if id, ok := b.names[v]; ok {
		return id
	}
	if strings.HasPrefix(v, "arn:") {
		return b.arn(v)
	}
	if s, ok := b.template(key, v); ok {
		return s
	}
	if specFreeKey.MatchString(key) {
		b.freeText[v] = true
	}
	b.fail(v, key)
	return v
}

// placement is a reviewed replacement (see APISpecReview.Text) with the capture's names, accounts and ids it
// still names placed, so a replacement may be written with a captured name in it (a metadata document naming
// the provider's host) and follows the numbering of the build. The placeholders come back marked as in template.
func (b *apiSpecBuilder) placement(r string) string {
	r = b.replaceNames(r)
	r = b.replaceAccountsAny(r)
	r = replaceBound(r, b.region, "\x00{region}\x00")
	r = b.replacePrefixedIDs(r, "text")
	return specUUIDAny.ReplaceAllStringFunc(r, func(u string) string {
		return b.bindID(u, apiSpecID{Kind: "uuid"}, "text")
	})
}

// replaceAccountsAny is replaceAccounts for an account met here for the first time (a policy document that
// names another account): it is bound as accountRef binds one, in the order of the build.
func (b *apiSpecBuilder) replaceAccountsAny(s string) string {
	locs := specAny12.FindAllStringIndex(s, -1)
	if len(locs) == 0 {
		return s
	}
	var sb strings.Builder
	last := 0
	for _, loc := range locs {
		if !tokenStart(s, loc[0]) || !tokenEnd(s, loc[1]) {
			continue
		}
		sb.WriteString(s[last:loc[0]])
		sb.WriteString("\x00" + b.accountRef(s[loc[0]:loc[1]]) + "\x00")
		last = loc[1]
	}
	sb.WriteString(s[last:])
	return sb.String()
}

// template builds the template of a string made of names, reviewed text, ids and structural tokens, such as a
// DNS name or the resource of an ARN. ok is false when any other token is left.
func (b *apiSpecBuilder) template(key, v string) (string, bool) {
	if specAcct.MatchString(v) {
		return b.accountRef(v), true
	}
	if p, ok := wholeID(v); ok {
		return b.bindID(v, p, key), true
	}
	// The Availability Zones of the capture's region, such as us-east-1b.
	if az, ok := b.az(v); ok {
		return az, true
	}
	out := b.replaceNames(v)
	out = b.replaceText(out)
	out = b.replaceAccounts(out)
	out = replaceBound(out, b.region, "\x00{region}\x00")
	out = specDateAny.ReplaceAllString(out, "\x00{date}\x00")
	out = b.replacePrefixedIDs(out, key)
	out = specUUIDAny.ReplaceAllStringFunc(out, func(u string) string {
		return "\x00" + b.bindID(u, apiSpecID{Kind: "uuid"}, key) + "\x00"
	})
	ok := true
	out = specWord.ReplaceAllStringFunc(out, func(w string) string {
		if w[0] == 0 || b.isLiteral(w) || b.structural[strings.ToLower(w)] || b.types[w] || b.typeWords[w] || b.textWords[w] {
			return w
		}
		if specAcct.MatchString(w) {
			return "\x00" + b.accountRef(w) + "\x00"
		}
		if p, isID := wholeID(w); isID {
			return "\x00" + b.bindID(w, p, key) + "\x00"
		}
		if specNumber.MatchString(w) { // a version, a port, a year
			return w
		}
		ok = false
		return w
	})
	return strings.ReplaceAll(out, "\x00", ""), ok
}

// replaceNames swaps every bound name of s for its placeholder, longest first: a name that contains another is
// one name. The match must stand between non-alphanumerics.
func (b *apiSpecBuilder) replaceNames(s string) string {
	for _, n := range b.nameOrder {
		if strings.Contains(s, n) {
			s = replaceBound(s, n, "\x00"+b.names[n]+"\x00")
		}
	}
	return s
}

// replaceText swaps the capture's free text left in a string for its reviewed replacement, once the names are
// placed: a key of one or two letters would match inside words, so those only replace whole values (see string).
// The replacement is placed too, so it may name the capture's names (see placement); its words are tokens.
func (b *apiSpecBuilder) replaceText(s string) string {
	keys := make([]string, 0, len(b.review.Text))
	for k := range b.review.Text {
		if len(k) >= 3 {
			keys = append(keys, k)
		}
	}
	sort.Slice(keys, func(i, j int) bool { return len(keys[i]) > len(keys[j]) })
	for _, k := range keys {
		s = replaceBound(s, k, "\x00"+b.placement(b.review.Text[k])+"\x00")
	}
	return s
}

// accountRef is the placeholder of a 12-digit account: {account} for the capture's own, {account2}, ... for
// the others it met (a snapshot shared with another account).
func (b *apiSpecBuilder) accountRef(v string) string {
	if v == b.account {
		return "{account}"
	}
	if id, ok := b.accounts[v]; ok {
		return id
	}
	id := fmt.Sprintf("{account%d}", 2+len(b.accounts))
	b.accounts[v] = id
	return id
}

// replaceAccounts swaps every account id of s for its placeholder.
func (b *apiSpecBuilder) replaceAccounts(s string) string {
	s = replaceBound(s, b.account, "\x00{account}\x00")
	accounts := make([]string, 0, len(b.accounts))
	for a := range b.accounts {
		accounts = append(accounts, a)
	}
	sort.Strings(accounts)
	for _, a := range accounts {
		s = replaceBound(s, a, "\x00"+b.accounts[a]+"\x00")
	}
	return s
}

func replaceBound(s, old, new string) string {
	if old == "" {
		return s
	}
	var sb strings.Builder
	for {
		i := strings.Index(s, old)
		if i < 0 {
			break
		}
		end := i + len(old)
		// A token boundary is needed only beside an alphanumeric edge of the key: a path (/ctcov/) is replaced
		// inside an ARN's resource (user/ctcov/name) as well.
		if (!isAlnum(old[0]) || tokenStart(s, i)) && (!isAlnum(old[len(old)-1]) || tokenEnd(s, end)) {
			sb.WriteString(s[:i])
			sb.WriteString(new)
		} else {
			sb.WriteString(s[:end])
		}
		s = s[end:]
	}
	sb.WriteString(s)
	return sb.String()
}

// tokenStart and tokenEnd say whether a token of s may begin at i and end at end: at the string's edge or
// beside a non-alphanumeric, or beside a percent escape (the %3A before the account of a URL-encoded policy
// document ends with a letter).
func tokenStart(s string, i int) bool {
	return i == 0 || !isAlnum(s[i-1]) || escapeEnds(s, i)
}

func tokenEnd(s string, end int) bool {
	return end == len(s) || !isAlnum(s[end]) || escapeStarts(s, end)
}

func escapeEnds(s string, i int) bool {
	return i >= 3 && s[i-3] == '%' && isHexDigit(s[i-2]) && isHexDigit(s[i-1])
}

func escapeStarts(s string, i int) bool {
	return i+2 < len(s) && s[i] == '%' && isHexDigit(s[i+1]) && isHexDigit(s[i+2])
}

func isHexDigit(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

// replacePrefixedIDs swaps every id of s that is a short prefix and a random part, such as sg-0c6fc224bb72c7996,
// for its placeholder.
func (b *apiSpecBuilder) replacePrefixedIDs(s, key string) string {
	locs := specPrefixed.FindAllStringIndex(s, -1)
	if len(locs) == 0 {
		return s
	}
	var sb strings.Builder
	last := 0
	for _, loc := range locs {
		m := s[loc[0]:loc[1]]
		hy := strings.LastIndexByte(m, '-')
		if (loc[0] > 0 && isAlnum(s[loc[0]-1])) || (loc[1] < len(s) && isAlnum(s[loc[1]])) || !specPrefix.MatchString(m[:hy]) {
			continue
		}
		kind, ok := idKind(m[hy+1:])
		if !ok {
			continue
		}
		sb.WriteString(s[last:loc[0]])
		sb.WriteString("\x00" + b.bindID(m, apiSpecID{Prefix: m[:hy+1], Kind: kind, N: len(m) - hy - 1}, key) + "\x00")
		last = loc[1]
	}
	sb.WriteString(s[last:])
	return sb.String()
}

func isAlnum(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z'
}

// wholeID says whether v is an opaque id AWS generates, and how to rebuild one like it.
func wholeID(v string) (apiSpecID, bool) {
	if specUUID.MatchString(v) {
		return apiSpecID{Kind: "uuid"}, true
	}
	if k, ok := idKind(v); ok {
		p := apiSpecID{Kind: k, N: len(v)}
		if k == "base32" && specUpper4.MatchString(v[:4]) {
			// ANPA, AROA, AKIA, AGPA: the type of an IAM id is its first four letters.
			p.Prefix, p.N = v[:4], len(v)-4
		}
		return p, true
	}
	if i := strings.LastIndexByte(v, '-'); i > 0 && i+1 < len(v) && specPrefix.MatchString(v[:i]) {
		if k, ok := idKind(v[i+1:]); ok {
			return apiSpecID{Prefix: v[:i+1], Kind: k, N: len(v) - i - 1}, true
		}
	}
	return apiSpecID{}, false
}

// idKind is the alphabet of the random part of an id: hex, base32, digits, or lowercase letters mixed with digits.
func idKind(run string) (string, bool) {
	switch {
	case specHexRun.MatchString(run):
		return "hex", true
	case specBase32.MatchString(run):
		return "base32", true
	case specDigits.MatchString(run) && len(run) != 12: // twelve digits are an account
		return "digits", true
	case specLower.MatchString(run) && lowerRun(run):
		return "lower", true
	}
	return "", false
}

func lowerRun(s string) bool {
	digits := 0
	for i := 0; i < len(s); i++ {
		if s[i] >= '0' && s[i] <= '9' {
			digits++
		}
	}
	return digits >= 1 && digits < len(s) && (digits >= 2 || len(s) == 12)
}

// az is the placeholder of an Availability Zone of the capture's region, such as us-east-1b.
func (b *apiSpecBuilder) az(v string) (string, bool) {
	if len(v) == len(b.region)+1 && strings.HasPrefix(v, b.region) && v[len(v)-1] >= 'a' && v[len(v)-1] <= 'f' {
		return "{region}" + v[len(v)-1:], true
	}
	return "", false
}

func (b *apiSpecBuilder) bindID(v string, p apiSpecID, key string) string {
	if id, ok := b.ids[v]; ok {
		return id
	}
	id := fmt.Sprintf("{i%d}", len(b.ids)+1)
	b.ids[v] = id
	b.idPat[v] = p
	b.idKey[v] = key
	b.idOrder = append(b.idOrder, v)
	return id
}

// arn is the template of a captured ARN: the partition, the service and the resource type stay; the region and
// the account become placeholders; the resource is a name, an id or a type.
func (b *apiSpecBuilder) arn(v string) string {
	parts := strings.SplitN(v, ":", 6)
	if len(parts) < 6 {
		b.fail(v, "arn")
		return v
	}
	switch parts[3] {
	case "":
	case b.region:
		parts[3] = "{region}"
	default:
		b.fail(v, "arn region")
	}
	switch {
	case specAcct.MatchString(parts[4]):
		parts[4] = b.accountRef(parts[4])
	case parts[4] == "" || parts[4] == "aws":
	default:
		b.fail(v, "arn account")
	}
	if rest := parts[5]; !b.types[rest] {
		t, ok := b.template("arn resource", rest)
		if !ok {
			// A resource the capture only names in a message (the user a denial names) is a name all the same.
			if tail, typ, isName := specARNTail(v); isName && !b.skipName(tail) {
				t, ok = strings.TrimSuffix(rest, tail)+b.bindName(tail, apiSpecName{Key: "arn", Type: typ}), true
			}
		}
		if !ok {
			b.fail(v, "arn resource")
		}
		parts[5] = t
	}
	return strings.Join(parts, ":")
}

// message is the template of a captured errorMessage: the caller, the action, the account, ARNs, names and ids
// become placeholders. The rest is the service's own text, and it must be in the reviewed messages.
func (b *apiSpecBuilder) message(msg, caller, op string) string {
	out := msg
	if caller != "" {
		out = replaceBound(out, caller, "\x00{caller}\x00")
	}
	out = replaceBound(out, strings.TrimSuffix(b.source, ".amazonaws.com")+":"+op, "\x00{action}\x00")
	out = b.replaceNames(out)
	out = specARN.ReplaceAllStringFunc(out, b.arn)
	out = b.replaceText(out)
	// A UUID is bound whole before the accounts are replaced: a service names a resource in a message as a UUID
	// whose last block is an account id (an RDS integration), and it is one id, not an account and a fragment.
	out = specUUIDAny.ReplaceAllStringFunc(out, func(u string) string {
		return "\x00" + b.bindID(u, apiSpecID{Kind: "uuid"}, "errorMessage") + "\x00"
	})
	out = b.replaceAccounts(out)
	out = replaceBound(out, b.region, "\x00{region}\x00")
	out = b.replacePrefixedIDs(out, "errorMessage")
	out = specWord.ReplaceAllStringFunc(out, func(w string) string {
		if w[0] == 0 {
			return w
		}
		if specAcct.MatchString(w) {
			return "\x00" + b.accountRef(w) + "\x00"
		}
		if p, ok := wholeID(w); ok {
			return "\x00" + b.bindID(w, p, "errorMessage") + "\x00"
		}
		return w
	})
	out = strings.ReplaceAll(out, "\x00", "")
	approved := false
	for _, m := range b.review.Messages {
		if m == out {
			approved = true
			break
		}
	}
	if !approved {
		b.fail(out, "errorMessage")
	}
	if !b.messages[out] {
		b.messages[out] = true
		b.messageOrder = append(b.messageOrder, out)
	}
	return out
}

func (b *apiSpecBuilder) fail(v, key string) {
	if b.unresolved[v] == nil {
		b.unresolved[v] = map[string]bool{}
	}
	b.unresolved[v][key] = true
}

func walkLeaves(v any, fn func(key, s string)) {
	var walk func(v any, key string)
	walk = func(v any, key string) {
		switch t := v.(type) {
		case map[string]any:
			keys := make([]string, 0, len(t))
			for k := range t {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				walk(t[k], k)
			}
		case []any:
			for _, x := range t {
				walk(x, key)
			}
		case string:
			fn(key, t)
		}
	}
	walk(v, "")
}

func (b *apiSpecBuilder) report() *APISpecReport {
	r := &APISpecReport{Messages: b.messageOrder, Unlogged: b.unlogged}
	for _, n := range b.nameBound {
		i := b.nameInfo[b.names[n]]
		r.Names = append(r.Names, fmt.Sprintf("%s  type=%s  key=%s  %s", b.names[n], i.Type, i.Key, n))
	}
	for _, v := range b.idOrder {
		p := b.idPat[v]
		r.IDs = append(r.IDs, fmt.Sprintf("%s  %s[%s x%d]  key=%s  %s", b.ids[v], p.Prefix, p.Kind, p.N, b.idKey[v], v))
	}
	var free, other []string
	for v, keys := range b.unresolved {
		ks := make([]string, 0, len(keys))
		for k := range keys {
			ks = append(ks, k)
		}
		sort.Strings(ks)
		if b.freeText[v] {
			free = append(free, fmt.Sprintf("%s  <-  %s", v, strings.Join(ks, ", ")))
			r.Text = append(r.Text, v)
		} else {
			other = append(other, fmt.Sprintf("%s  <-  %s", v, strings.Join(ks, ", ")))
			r.Literals = append(r.Literals, v)
		}
	}
	sort.Strings(free)
	sort.Strings(other)
	r.Unresolved = slices.Concat(other, free)
	sort.Strings(r.Text)
	sort.Strings(r.Literals)
	for n := range b.bigNumbers {
		r.Numbers = append(r.Numbers, n)
	}
	sort.Strings(r.Numbers)
	return r
}

// leak fails when the spec still carries a value of the capture: an account id, a UUID, the harness's marker
// or a captured name.
func (b *apiSpecBuilder) leak(s string) error {
	mask := func(m string) string { return specAny12.ReplaceAllString(m, "<account>") }
	switch {
	case specAny12.MatchString(s):
		return fmt.Errorf("a 12-digit number is left in the spec: %s", mask(context(s, specAny12)))
	case specUUIDAny.MatchString(s):
		return fmt.Errorf("a UUID is left in the spec: %s", context(s, specUUIDAny))
	case strings.Contains(s, "ctcov"):
		return fmt.Errorf("the capture's own marker is left in the spec: %s", context(s, regexp.MustCompile(`ctcov`)))
	}
	for _, n := range b.nameBound {
		if strings.Contains(s, n) {
			return fmt.Errorf("a captured name is left in the spec: %s", mask(context(s, regexp.MustCompile(regexp.QuoteMeta(n)))))
		}
	}
	return nil
}

func context(s string, re *regexp.Regexp) string {
	loc := re.FindStringIndex(s)
	if loc == nil {
		return ""
	}
	lo, hi := max(loc[0]-40, 0), min(loc[1]+40, len(s))
	return s[lo:hi]
}
