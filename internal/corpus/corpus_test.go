package corpus

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleEvents/internal/shapes"
)

func render(t *testing.T, v any) string {
	t.Helper()
	var b bytes.Buffer
	if err := shapes.Encode(&b, v, 1); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// ---- guard: nothing identifying may be in any corpus output

var leaks = map[string]*regexp.Regexp{
	"ipv4":       regexp.MustCompile(`\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b`),
	"account id": regexp.MustCompile(`\b\d{12}\b`),
	"arn":        regexp.MustCompile(`arn:aws[a-z-]*:`),
	"access key": regexp.MustCompile(`\b(AKIA|ASIA|AIDA|AROA)[A-Z0-9]{12,}\b`),
	"email":      regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[a-z]{2,}`),
	// GitHub tokens (classic and fine-grained PATs, OAuth, app and refresh tokens): the GitHub capture holds none.
	"github token": regexp.MustCompile(`\b(gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})`),
}

func assertNoLeaks(t *testing.T, name, text string) {
	t.Helper()
	for what, re := range leaks {
		if loc := re.FindStringIndex(text); loc != nil {
			t.Errorf("%s contains a %s: %q", name, what, text[loc[0]:loc[1]])
		}
	}
}

// TestGitHubTokenPatternMatches keeps the GitHub token guard honest: synthetic tokens of each form must match.
func TestGitHubTokenPatternMatches(t *testing.T) {
	for _, tok := range []string{"ghp_" + strings.Repeat("A", 36), "gho_" + strings.Repeat("b", 36), "github_pat_" + strings.Repeat("C1_", 20)} {
		if !leaks["github token"].MatchString(`"x": "` + tok + `"`) {
			t.Errorf("github token pattern misses %s", tok)
		}
	}
}

func TestCommittedCorpusHasNoValues(t *testing.T) {
	files, _ := filepath.Glob("../../corpus/[a-z]*.json") // the data files; PROVENANCE.json is checked by internal/provenance
	if len(files) != 5 {
		t.Fatalf("want 5 corpus files, found %v", files)
	}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		assertNoLeaks(t, f, string(b))
	}
}

// ---- fake GitHub

const stratusPage = "# Tech\n\n[View raw detonation logs](x \"View raw detonation logs\"\n  ```json hl\n%s\n  ```\n"

func record(ip, acct string) string {
	return fmt.Sprintf(`{"eventVersion":"1.08","eventName":"GetUser","eventSource":"iam.amazonaws.com","sourceIPAddress":%q,
 "userIdentity":{"type":"IAMUser","accountId":%q,"userName":"priya.sharma"},"requestParameters":{"userName":"arjun.mehta","n":1},
 "responseElements":null,"sessionCredentialFromConsole":"true","tlsDetails":{"v":"1.3"},"additionalEventData":{"sessionCredentialFromConsole":"yes"}}`, ip, acct)
}

func fakeGitHub(t *testing.T) *Config {
	t.Helper()
	mux := http.NewServeMux()
	var srv *httptest.Server
	mux.HandleFunc("/api/repos/DataDog/stratus-red-team/contents/docs/attack-techniques/AWS", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok" {
			http.Error(w, "no token", http.StatusUnauthorized)
			return
		}
		_, _ = fmt.Fprintf(w, `[{"name":"aws.one.md","download_url":%q},{"name":"aws.nologs.md","download_url":%q},{"name":"aws.badjson.md","download_url":%q},{"name":"aws.notarray.md","download_url":%q},{"name":"README.md","download_url":"x"}]`,
			srv.URL+"/md/one", srv.URL+"/md/nologs", srv.URL+"/md/badjson", srv.URL+"/md/notarray")
	})
	mux.HandleFunc("/md/one", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			http.Error(w, "token leaked to a non-API host", 400)
			return
		}
		_, _ = fmt.Fprintf(w, stratusPage, "["+record("1.2.3.4", "123456789012")+`,{"eventName":"PutThing","eventSource":"s3.amazonaws.com","eventVersion":"1.05","userIdentity":{"type":"Root"},"requestParameters":{"a":[1,"x"]}},"junk",{"noName":1}]`)
	})
	mux.HandleFunc("/md/nologs", func(w http.ResponseWriter, r *http.Request) { _, _ = fmt.Fprint(w, "nothing here") })
	mux.HandleFunc("/md/badjson", func(w http.ResponseWriter, r *http.Request) { _, _ = fmt.Fprintf(w, stratusPage, "[oops") })
	mux.HandleFunc("/md/notarray", func(w http.ResponseWriter, r *http.Request) { _, _ = fmt.Fprintf(w, stratusPage, `{"a":1}`) })
	mux.HandleFunc("/api/repos/splunk/attack_data/git/trees/master", func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, `{"tree":[{"path":"datasets/attack_techniques/T1/x/cloudtrail.json"},{"path":"datasets/attack_techniques/T2/y/aws_cloudtrail_events.json"},{"path":"datasets/a/ocsf/cloudtrail.json"},{"path":"datasets/a/missing/cloudtrail.json"},{"path":"datasets/a/other.json"}]}`)
	})
	mux.HandleFunc("/media/splunk/attack_data/master/datasets/attack_techniques/T1/x/cloudtrail.json", func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, "version https://git-lfs\n"+strings.ReplaceAll(record("5.6.7.8", "210987654321"), "\n", "")+"\r\n{\"wrapped\":1}\nnot json\n{bad\n"+
			strings.ReplaceAll(record("5.6.7.9", "210987654322"), "\n", "")+"\n"+strings.ReplaceAll(record("5.6.7.10", "210987654323"), "\n", ""))
	})
	mux.HandleFunc("/media/splunk/attack_data/master/datasets/attack_techniques/T2/y/aws_cloudtrail_events.json", func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, strings.ReplaceAll(record("9.9.9.9", "999999999999"), "\n", "")) // no trailing newline
	})
	svc := func(op string, extra string) string {
		return `{"operations":{"` + op + `":{"input":{"shape":"In"}},"NoInput":{}},"shapes":{"In":{"members":{"UserName":{},"Path":{"locationName":"PathPrefix"},"X":{"locationName":""}}}}` + extra + `}`
	}
	mux.HandleFunc("/raw/boto/botocore/"+BotocoreRef+"/botocore/data/", func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/kms/") {
			http.NotFound(w, r)
			return
		}
		_, _ = fmt.Fprint(w, svc("GetUser", ""))
	})
	srv = httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return &Config{GitHubAPI: srv.URL + "/api", GitHubMedia: srv.URL + "/media", GitHubRaw: srv.URL + "/raw", GitHubToken: "tok", Log: &bytes.Buffer{}}
}

func TestBuildShapes(t *testing.T) {
	cfg := fakeGitHub(t)
	doc, err := cfg.BuildShapes()
	if err != nil {
		t.Fatal(err)
	}
	out := render(t, doc)
	assertNoLeaks(t, "synthetic shapes", out)
	root := doc
	if v, _ := root.Get("records"); v != 6 { // 2 stratus + 3 + 1 splunk
		t.Errorf("records = %v", v)
	}
	srcs, _ := root.Get("sources")
	if got := compactJSON(t, srcs); got != `{"stratus-red-team":2,"splunk-attack-data":4}` {
		t.Errorf("sources %s", got)
	}
	ev, _ := root.Get("event_versions")
	if got := compactJSON(t, ev); got != `{"1.05":1,"1.08":5}` {
		t.Errorf("versions %s", got)
	}
	cf, _ := root.Get("console_flag")
	if got := compactJSON(t, cf); !strings.Contains(got, `"top_level=true":5`) || !strings.Contains(got, `"top_level=true, tlsDetails=True":5`) || !strings.Contains(got, `"inside_additionalEventData":5`) {
		t.Errorf("console %s", got)
	}
	events, _ := root.Get("events")
	e, _ := events.(*shapes.Obj).Get("iam.amazonaws.com:GetUser")
	if got := compactJSON(t, e); !strings.HasPrefix(got, `{"count":5,"sources":["stratus-red-team","splunk-attack-data"],"requestParameters":{"userName":"str","n":"int"},"responseElements":"null","additionalEventData":{"sessionCredentialFromConsole":"str"}}`) {
		t.Errorf("event %s", got)
	}
	top, _ := root.Get("top_level")
	if got := compactJSON(t, top); !strings.Contains(got, `"always":["eventName"`) || !strings.Contains(got, `"optional":["additionalEventData"`) {
		t.Errorf("top_level %s", got)
	}
	ui, _ := root.Get("user_identity")
	if got := compactJSON(t, ui); !strings.Contains(got, `"IAMUser":{"type":"str","accountId":"str","userName":"str"}`) {
		t.Errorf("user identity %s", got)
	}
}

func compactJSON(t *testing.T, v any) string {
	t.Helper()
	return strings.ReplaceAll(regexp.MustCompile(`\n\s*`).ReplaceAllString(render(t, v), ""), `": `, `":`)
}

func TestSplunkPerFileCap(t *testing.T) {
	cfg := fakeGitHub(t)
	cfg.SplunkPerCap = 1
	doc, err := cfg.BuildShapes()
	if err != nil {
		t.Fatal(err)
	}
	if v, _ := doc.Get("records"); v != 4 { // 2 stratus + 1 + 1
		t.Errorf("records = %v", v)
	}
}

func TestBuildShapesSkipsMissingFileAndLogsIt(t *testing.T) {
	cfg := fakeGitHub(t)
	if _, err := cfg.BuildShapes(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(cfg.Log.(*bytes.Buffer).String(), "skip datasets/a/missing/cloudtrail.json") {
		t.Errorf("log: %s", cfg.Log.(*bytes.Buffer).String())
	}
}

func TestBuildShapesErrors(t *testing.T) {
	for name, handler := range map[string]http.HandlerFunc{
		"api status": func(w http.ResponseWriter, r *http.Request) { http.Error(w, "boom", 500) },
		"bad json":   func(w http.ResponseWriter, r *http.Request) { _, _ = fmt.Fprint(w, "not json") },
	} {
		srv := httptest.NewServer(handler)
		cfg := &Config{GitHubAPI: srv.URL}
		if _, err := cfg.BuildShapes(); err == nil {
			t.Errorf("%s: want error", name)
		}
		srv.Close()
	}
	// A broken page download fails the build; so does a broken Splunk tree.
	mux := http.NewServeMux()
	mux.HandleFunc("/repos/DataDog/stratus-red-team/contents/docs/attack-techniques/AWS", func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, `[{"name":"aws.x.md","download_url":"http://127.0.0.1:1/none"}]`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	if _, err := (&Config{GitHubAPI: srv.URL}).BuildShapes(); err == nil {
		t.Error("page download failure: want error")
	}
	mux2 := http.NewServeMux()
	mux2.HandleFunc("/repos/DataDog/stratus-red-team/contents/docs/attack-techniques/AWS", func(w http.ResponseWriter, r *http.Request) { _, _ = fmt.Fprint(w, `[]`) })
	srv2 := httptest.NewServer(mux2)
	defer srv2.Close()
	if _, err := (&Config{GitHubAPI: srv2.URL}).BuildShapes(); err == nil {
		t.Error("tree failure: want error")
	}
}

func TestOpenErrors(t *testing.T) {
	c := &Config{}
	c.defaults()
	if _, err := c.open("http://127.0.0.1:1/x"); err == nil {
		t.Error("connection refused")
	}
	if _, err := c.open("http://bad host/"); err == nil {
		t.Error("bad url")
	}
	if _, err := c.getBytes("http://127.0.0.1:1/x"); err == nil {
		t.Error("getBytes")
	}
	if err := c.getJSON("http://127.0.0.1:1/x", nil); err == nil {
		t.Error("getJSON")
	}
}

func TestBuildAPIParams(t *testing.T) {
	cfg := fakeGitHub(t)
	if _, err := cfg.BuildAPIParams(); err == nil {
		t.Fatal("kms is a 404 in the fake: want error")
	}
	// Serve every model.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, `{"operations":{"GetUser":{"input":{"shape":"In"}},"Zed":{"input":{"shape":"Missing"}},"NoInput":{}},"shapes":{"In":{"members":{"UserName":{},"Path":{"locationName":"PathPrefix"},"X":{"locationName":""}}}}}`)
	}))
	defer srv.Close()
	c2 := &Config{GitHubRaw: srv.URL + "/"}
	doc, err := c2.BuildAPIParams()
	if err != nil {
		t.Fatal(err)
	}
	svcs, _ := doc.Get("services")
	iam, _ := svcs.(*shapes.Obj).Get("iam.amazonaws.com")
	got := compactJSON(t, iam)
	want := `{"model":"iam/2010-05-08","operations":{"GetUser":["","path","pathPrefix","userName","x"],"NoInput":[],"Zed":[]}}`
	if got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
	if keys := svcs.(*shapes.Obj).Keys(); len(keys) != len(apiModels)-1 || keys[0] != "iam.amazonaws.com" || keys[7] != "rds.amazonaws.com" || keys[len(keys)-1] != "waf-regional.amazonaws.com" {
		t.Errorf("service order %v", keys)
	}
	elb, _ := svcs.(*shapes.Obj).Get("elasticloadbalancing.amazonaws.com")
	if got := compactJSON(t, elb); got != `{"model":"elbv2/2015-12-01+elb/2012-06-01","operations":{"GetUser":["","path","pathPrefix","userName","x"],"NoInput":[],"Zed":[]}}` {
		t.Errorf("merged eventSource %s", got)
	}
	if ref, _ := doc.Get("botocore"); ref != BotocoreRef {
		t.Errorf("botocore ref %v", ref)
	}
	if lowerFirst("") != "" || lowerFirst("ÀB") != "àB" {
		t.Error("lowerFirst")
	}
}

// The compact model keeps what the protocol rules need, picks the protocol CloudTrail follows, and writes one
// shape per line.
func TestCTFile(t *testing.T) {
	raw := `{"metadata":{"protocol":"smithy-rpc-v2-cbor","protocols":["smithy-rpc-v2-cbor","json"]},
	"operations":{"Put":{"input":{"shape":"PutIn"},"output":{"shape":"PutOut"},"http":{"requestUri":"/{B}?tagging"}},"Bare":{}},
	"shapes":{
	 "PutIn":{"type":"structure","required":["B"],"payload":"Body","members":{"B":{"shape":"S","location":"uri","locationName":"Bucket"},
	   "Body":{"shape":"Doc","xmlNamespace":{"uri":"http://example.com/ns"}},"L":{"shape":"Ls","locationName":"Item","queryName":"Item","flattened":true},
	   "M":{"shape":"Mp"},"Secret":{"shape":"S","sensitive":true},"Gone":{"shape":"Missing"}}},
	 "PutOut":{"type":"structure","members":{}},
	 "Doc":{"type":"structure","locationName":"Doc","members":{"E":{"shape":"En"}}},
	 "Ls":{"type":"list","member":{"shape":"S","locationName":"item"},"flattened":true},
	 "Mp":{"type":"map","key":{"shape":"S"},"value":{"shape":"S"}},
	 "En":{"type":"string","enum":["a","b"],"sensitive":true},
	 "S":{"type":"string","documentation":"dropped"},
	 "Unused":{"type":"string"}}}`
	var m botocoreFull
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		t.Fatal(err)
	}
	f := ctFile(apiModel{"x.amazonaws.com", "x", "2020-01-01"}, &m, "ref", "sum")
	if f.Protocol != "json" || f.Model != "x/2020-01-01" || len(f.Operations) != 2 {
		t.Errorf("header %+v", f)
	}
	if _, ok := f.Shapes["Unused"]; ok {
		t.Error("unreached shape kept")
	}
	if f.Operations["Put"].URI != "" {
		t.Error("URI kept for a JSON protocol")
	}
	b, err := encodeCTFile(f)
	if err != nil {
		t.Fatal(err)
	}
	text := string(b)
	for _, want := range []string{`"protocol": "json"`, `"PutIn": {"type":"structure","members":{"B":{"shape":"S","location":"uri","locationName":"Bucket"}`,
		`"xmlNamespace":"http://example.com/ns"`, `"En": {"type":"string","enum":["a","b"],"sensitive":true}`, `"Ls": {"type":"list","member":{"shape":"S","locationName":"item"},"flattened":true}`} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %s in\n%s", want, text)
		}
	}
	if strings.Contains(text, "dropped") {
		t.Error("documentation kept")
	}
	m.Metadata.Protocols = nil
	m.Metadata.Protocol = "rest-xml"
	if f := ctFile(apiModel{"x", "x", "v"}, &m, "", ""); f.Protocol != "rest-xml" || f.Operations["Put"].URI != "/{B}?tagging" {
		t.Errorf("rest-xml %+v", f.Operations)
	}
	m.Metadata.Protocol = "smithy-rpc-v2-cbor"
	if f := ctFile(apiModel{"x", "x", "v"}, &m, "", ""); f.Protocol != "smithy-rpc-v2-cbor" {
		t.Errorf("unknown protocol kept as is: %s", f.Protocol)
	}
	assertNoLeaks(t, "compact model", text)
}

// The committed compact models carry no identifier either.
func TestCommittedModelsHaveNoValues(t *testing.T) {
	files, _ := filepath.Glob("../../sdk/ctmodel/models/[a-z]*.json")
	if len(files) != len(apiModels) {
		t.Fatalf("%d compact models, want %d", len(files), len(apiModels))
	}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		assertNoLeaks(t, f, string(b))
	}
}

// ---- flaws tar

func gz(t *testing.T, s string) []byte {
	t.Helper()
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	_, _ = w.Write([]byte(s))
	_ = w.Close()
	return b.Bytes()
}

func makeTar(t *testing.T, files map[string][]byte, order []string) []byte {
	t.Helper()
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	for _, n := range order {
		if err := tw.WriteHeader(&tar.Header{Name: n, Mode: 0o600, Size: int64(len(files[n])), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		_, _ = tw.Write(files[n])
	}
	_ = tw.WriteHeader(&tar.Header{Name: "dir/", Typeflag: tar.TypeDir, Mode: 0o700})
	_ = tw.Close()
	return b.Bytes()
}

const flawsA = `{"ignored":[1,{"x":2}],"Records":[
 {"eventVersion":"1.05","readOnly":true,"userIdentity":{"type":"IAMUser"},"errorCode":"AccessDenied","tlsDetails":{"v":1}},
 {"eventVersion":"1.05","userIdentity":{"type":"IAMUser"},"errorCode":"Client.RequestLimitExceeded","sessionCredentialFromConsole":true,"tlsDetails":{}},
 {"eventVersion":"1.08","readOnly":false,"userIdentity":{"type":"Root"},"additionalEventData":{"sessionCredentialFromConsole":"Yes"},"sessionCredentialFromConsole":"true"},
 {"userIdentity":null,"errorCode":"AccessDenied","resources":[]},
 {"eventVersion":"1.05","userIdentity":{}}
]}`

const flawsB = `{"Records":[{"eventVersion":"1.05","userIdentity":{"type":"IAMUser"},"readOnly":true}]}`

func TestFlawsStats(t *testing.T) {
	data := makeTar(t, map[string][]byte{"a.json.gz": gz(t, flawsA), "b.json.gz": gz(t, flawsB), "readme.txt": []byte("hi")},
		[]string{"readme.txt", "a.json.gz", "b.json.gz"})
	cfg := &Config{Log: &bytes.Buffer{}}
	doc, err := cfg.FlawsStats(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	got := compactJSON(t, doc)
	want := `{"source":"flaws.cloud public CloudTrail dataset (Summit Route, 2020); statistics only","records":6,` +
		`"read_only_pct":{"True":33.333,"None":50.0,"False":16.667},"error_pct":50.0,` +
		`"top_error_codes":{"AccessDenied":2,"Client.RequestLimitExceeded":1},` +
		`"user_identity_type_pct":{"IAMUser":50.0,"missing":33.333,"Root":16.667},` +
		`"event_version_pct":{"1.05":66.667,"1.08":16.667,"missing":16.667},` +
		`"field_presence_pct":{"tlsDetails":33.333,"sessionCredentialFromConsole":33.333,"additionalEventData":16.667,"resources":16.667},` +
		`"session_credential_from_console":{"top_level_records":2,"top_level_values":{"True":1,"true":1},"inside_additionalEventData_records":1,` +
		`"by_user_identity_type":{"IAMUser":1,"Root":1},"tls_details_on_console_records":{"console_with_tls":1,"console_without_tls":1}},` +
		`"tls_details_by_event_version":{"1.05":2}}`
	if got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
	assertNoLeaks(t, "flaws stats", got)
}

func TestFlawsStatsErrors(t *testing.T) {
	cfg := &Config{}
	bad := map[string][]byte{
		"not tar":        []byte(strings.Repeat("x", 600)),
		"empty archive":  makeTar(t, map[string][]byte{}, nil),
		"bad gzip":       makeTar(t, map[string][]byte{"a.json.gz": []byte("plain")}, []string{"a.json.gz"}),
		"not an object":  makeTar(t, map[string][]byte{"a.json.gz": gz(t, `[1]`)}, []string{"a.json.gz"}),
		"no Records":     makeTar(t, map[string][]byte{"a.json.gz": gz(t, `{"x":1}`)}, []string{"a.json.gz"}),
		"Records scalar": makeTar(t, map[string][]byte{"a.json.gz": gz(t, `{"Records":3}`)}, []string{"a.json.gz"}),
		"truncated":      makeTar(t, map[string][]byte{"a.json.gz": gz(t, `{"Records":[{"a":`)}, []string{"a.json.gz"}),
		"empty file":     makeTar(t, map[string][]byte{"a.json.gz": gz(t, ``)}, []string{"a.json.gz"}),
		"bad skip":       makeTar(t, map[string][]byte{"a.json.gz": gz(t, `{"x":[1,`)}, []string{"a.json.gz"}),
	}
	for name, data := range bad {
		if _, err := cfg.FlawsStats(bytes.NewReader(data)); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
	// A record that is not an object is ignored, not counted.
	ok := makeTar(t, map[string][]byte{"a.json.gz": gz(t, `{"Records":[1,{"eventVersion":"1"}]}`)}, []string{"a.json.gz"})
	doc, err := cfg.FlawsStats(bytes.NewReader(ok))
	if err != nil {
		t.Fatal(err)
	}
	if n, _ := doc.Get("records"); n != 1 {
		t.Errorf("records = %v", n)
	}
}

func TestFlawsProgressLog(t *testing.T) {
	files, order := map[string][]byte{}, []string{}
	for i := 0; i < 200; i++ {
		n := fmt.Sprintf("f%03d.json.gz", i)
		files[n] = gz(t, flawsB)
		order = append(order, n)
	}
	var log bytes.Buffer
	cfg := &Config{Log: &log}
	if _, err := cfg.FlawsStats(bytes.NewReader(makeTar(t, files, order))); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(log.String(), "200 files, 200 records") {
		t.Errorf("log %q", log.String())
	}
}

func TestPctRounding(t *testing.T) {
	s := &flawsStats{n: 3}
	if s.pct(1) != 33.333 || s.pct(2) != 66.667 || s.pct(3) != 100.0 || s.pct(0) != 0 {
		t.Error("pct")
	}
}

func TestCounterMostCommonTiesKeepFirstSeen(t *testing.T) {
	c := newCounter()
	for _, k := range []string{"b", "a", "c", "c", "a"} {
		c.add(k)
	}
	if got := strings.Join(c.mostCommon(0), ""); got != "acb" {
		t.Errorf("got %s", got)
	}
	if got := strings.Join(c.mostCommon(2), ""); got != "ac" {
		t.Errorf("got %s", got)
	}
}

func TestPyStr(t *testing.T) {
	for in, want := range map[string]any{"None": nil, "True": true, "False": false, "x": "x", "3": json.Number("3"), "1.5": 1.5} {
		if got := pyStr(want); got != in {
			t.Errorf("pyStr(%v) = %s, want %s", want, got, in)
		}
	}
}

// ---- command line

func env(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

func TestRun(t *testing.T) {
	cfg := fakeGitHub(t)
	dir := t.TempDir()
	var so, se bytes.Buffer

	cfg.GitHubToken = ""
	shapesOut := filepath.Join(dir, "s.json")
	if code := Run([]string{"shapes", "-out", shapesOut}, &so, &se, env(map[string]string{"GH_TOKEN": "tok"}), *cfg); code != 0 {
		t.Fatalf("shapes exit %d: %s", code, se.String())
	}
	b, _ := os.ReadFile(shapesOut)
	if !bytes.HasSuffix(b, []byte("}\n")) || bytes.HasSuffix(b, []byte("\n\n")) {
		t.Error("output must end in exactly one newline")
	}

	// flaws-stats from a local tar and from a URL.
	tarBytes := makeTar(t, map[string][]byte{"a.json.gz": gz(t, flawsA)}, []string{"a.json.gz"})
	tarPath := filepath.Join(dir, "f.tar")
	if err := os.WriteFile(tarPath, tarBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	fOut := filepath.Join(dir, "f.json")
	if code := Run([]string{"flaws-stats", "-tar", tarPath, "-out", fOut}, &so, &se, env(nil), Config{}); code != 0 {
		t.Fatalf("flaws exit %d: %s", code, se.String())
	}
	b, _ = os.ReadFile(fOut)
	if !strings.Contains(string(b), "\n  \"records\": 5,") {
		t.Errorf("flaws output not indented by 2: %s", b)
	}
	tsrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(tarBytes) }))
	defer tsrv.Close()
	fOut2 := filepath.Join(dir, "f2.json")
	if code := Run([]string{"flaws-stats", "-url", tsrv.URL, "-out", fOut2}, &so, &se, env(nil), Config{}); code != 0 {
		t.Fatalf("flaws url exit %d: %s", code, se.String())
	}
	b2, _ := os.ReadFile(fOut2)
	if !bytes.Equal(b, b2) {
		t.Error("file and URL runs differ")
	}
	assertNoLeaks(t, "flaws output", string(b))
}

func TestRunErrors(t *testing.T) {
	dir := t.TempDir()
	var so, se bytes.Buffer
	run := func(args ...string) int { so.Reset(); se.Reset(); return Run(args, &so, &se, env(nil), Config{}) }
	if run() != 2 || !strings.Contains(so.String(), "usage:") {
		t.Error("no args")
	}
	if run("help") != 0 || run("-h") != 0 || run("--help") != 0 {
		t.Error("help")
	}
	if run("bogus") != 2 || !strings.Contains(se.String(), "unknown command") {
		t.Error("unknown")
	}
	if run("shapes", "-nope") != 2 {
		t.Error("bad flag")
	}
	if run("shapes", "-h") != 0 {
		t.Error("command help")
	}
	if run("api-params", "extra") != 2 {
		t.Error("extra arg")
	}
	if run("flaws-stats", "-tar", filepath.Join(dir, "missing.tar")) != 1 {
		t.Error("missing tar")
	}
	empty := filepath.Join(dir, "e.tar")
	_ = os.WriteFile(empty, makeTar(t, map[string][]byte{}, nil), 0o600)
	if run("flaws-stats", "-tar", empty, "-out", filepath.Join(dir, "o.json")) != 1 || !strings.Contains(se.String(), "no records") {
		t.Error("empty tar")
	}
	// Download failure, and an output path that cannot be created.
	dead := httptest.NewServer(http.NotFoundHandler())
	defer dead.Close()
	if run("flaws-stats", "-url", dead.URL) != 1 {
		t.Error("404")
	}
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = fmt.Fprint(w, `{"operations":{},"shapes":{}}`) }))
	defer api.Close()
	if code := Run([]string{"api-params", "-out", filepath.Join(dir, "no", "such", "dir.json"), "-models", ""}, &so, &se, env(nil), Config{GitHubRaw: api.URL}); code != 1 {
		t.Errorf("unwritable out: %d", code)
	}
	if code := Run([]string{"api-params", "-out", filepath.Join(dir, "ok.json"), "-models", filepath.Join(dir, "no", "such")}, &so, &se, env(nil), Config{GitHubRaw: api.URL}); code != 1 {
		t.Errorf("unwritable models folder: %d", code)
	}
	models := t.TempDir()
	if code := Run([]string{"api-params", "-out", filepath.Join(dir, "ok.json"), "-models", models, "-ref", "abc"}, &so, &se, env(nil), Config{GitHubRaw: api.URL}); code != 0 {
		t.Errorf("api-params ok: %d %s", code, se.String())
	}
	if files, _ := filepath.Glob(filepath.Join(models, "*.json")); len(files) != len(apiModels) {
		t.Errorf("models written: %v", files)
	}
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = fmt.Fprint(w, `{"operations":[]}`) }))
	defer bad.Close()
	if code := Run([]string{"api-params", "-out", filepath.Join(dir, "ok.json"), "-models", ""}, &so, &se, env(nil), Config{GitHubRaw: bad.URL}); code != 1 {
		t.Errorf("undecodable model: %d", code)
	}
}

func TestWriteFileEncodeError(t *testing.T) {
	p := filepath.Join(t.TempDir(), "x.json")
	if err := WriteFile(p, struct{}{}, 1); err == nil {
		t.Error("want encode error")
	}
}
