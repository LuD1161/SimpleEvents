// Package corpus rebuilds the files in corpus/ from their public sources. It is dev tooling that needs the
// network; nothing at run time depends on it.
//
// Every builder stores shapes and aggregates only (keys, JSON types, nesting, API member names, counts and
// percentages). No value from any source record is kept, so no real name, IP, account id or ARN can reach
// the repository. See corpus/SOURCES.md for the sources and their licenses.
package corpus

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/LuD1161/SimpleEvents/internal/shapes"
)

// Config holds the network endpoints and credentials. Zero fields get public defaults; tests point them
// at httptest servers.
type Config struct {
	Client       *http.Client // default: no overall deadline (the flaws tar is large), but headers must arrive within 2 minutes
	GitHubAPI    string       // default https://api.github.com
	GitHubMedia  string       // default https://media.githubusercontent.com/media (Git LFS objects)
	GitHubRaw    string       // default https://raw.githubusercontent.com
	FlawsURL     string       // default: the Summit Route flaws.cloud CloudTrail tar
	GitHubToken  string       // optional; only sent to GitHubAPI
	Log          io.Writer    // progress lines; default io.Discard
	SplunkPerCap int          // max records per Splunk file; default 3000
	BotocoreRef  string       // botocore commit the API models are read at; default BotocoreRef
}

const (
	defaultAPI   = "https://api.github.com"
	defaultMedia = "https://media.githubusercontent.com/media"
	defaultRaw   = "https://raw.githubusercontent.com"
	// DefaultFlawsURL is the flaws.cloud CloudTrail dataset (Summit Route, 2020), about 250 MB.
	DefaultFlawsURL = "https://summitroute.com/downloads/flaws_cloudtrail_logs.tar"
)

func (c *Config) defaults() {
	if c.Client == nil {
		c.Client = &http.Client{Transport: &http.Transport{Proxy: http.ProxyFromEnvironment, ResponseHeaderTimeout: 2 * time.Minute}}
	}
	if c.GitHubAPI == "" {
		c.GitHubAPI = defaultAPI
	}
	if c.GitHubMedia == "" {
		c.GitHubMedia = defaultMedia
	}
	if c.GitHubRaw == "" {
		c.GitHubRaw = defaultRaw
	}
	if c.FlawsURL == "" {
		c.FlawsURL = DefaultFlawsURL
	}
	if c.Log == nil {
		c.Log = io.Discard
	}
	if c.SplunkPerCap == 0 {
		c.SplunkPerCap = 3000
	}
}

// open starts a GET and returns the body, which the caller must close. A non-200 status is an error.
func (c *Config) open(url string) (io.ReadCloser, error) {
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "simple-events-corpus-builder")
	if c.GitHubToken != "" && strings.HasPrefix(url, c.GitHubAPI) {
		req.Header.Set("Authorization", "Bearer "+c.GitHubToken)
	}
	resp, err := c.Client.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		return nil, fmt.Errorf("GET %s: %s", url, resp.Status)
	}
	return resp.Body, nil
}

func (c *Config) getBytes(url string) ([]byte, error) {
	body, err := c.open(url)
	if err != nil {
		return nil, err
	}
	defer func() { _ = body.Close() }()
	return io.ReadAll(body)
}

func (c *Config) getJSON(url string, v any) error {
	body, err := c.open(url)
	if err != nil {
		return err
	}
	defer func() { _ = body.Close() }()
	if err := json.NewDecoder(body).Decode(v); err != nil {
		return fmt.Errorf("decode %s: %w", url, err)
	}
	return nil
}

// WriteFile writes v with shapes.Encode and a final newline to path. v is fully built before the call, so a
// failed run never leaves a truncated corpus file.
func WriteFile(path string, v any, indent int) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	if err := shapes.Encode(f, v, indent); err != nil {
		_ = f.Close()
		return err
	}
	if _, err := f.WriteString("\n"); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return nil
}

// counter counts strings and remembers first-seen order, which Python's Counter (and so the committed
// corpus) depends on.
type counter struct {
	order []string
	n     map[string]int
}

func newCounter() *counter { return &counter{n: map[string]int{}} }

func (c *counter) add(k string) {
	if _, ok := c.n[k]; !ok {
		c.order = append(c.order, k)
	}
	c.n[k]++
}

func (c *counter) get(k string) int { return c.n[k] }

func (c *counter) total() int {
	t := 0
	for _, v := range c.n {
		t += v
	}
	return t
}

// inOrder returns the keys in first-seen order.
func (c *counter) inOrder() []string { return append([]string(nil), c.order...) }

// sortedKeys returns the keys in byte order.
func (c *counter) sortedKeys() []string {
	k := c.inOrder()
	sort.Strings(k)
	return k
}

// mostCommon returns keys by count, highest first; ties keep first-seen order. limit <= 0 means all.
func (c *counter) mostCommon(limit int) []string {
	k := c.inOrder()
	sort.SliceStable(k, func(i, j int) bool { return c.n[k[i]] > c.n[k[j]] })
	if limit > 0 && len(k) > limit {
		k = k[:limit]
	}
	return k
}

// obj renders the counter as an object with the given key order.
func (c *counter) obj(keys []string) *shapes.Obj {
	o := shapes.NewObj()
	for _, k := range keys {
		o.Set(k, c.n[k])
	}
	return o
}

// pyStr formats a decoded JSON value the way Python's str() does for the scalars the scripts count.
func pyStr(v any) string {
	switch x := v.(type) {
	case nil:
		return "None"
	case bool:
		if x {
			return "True"
		}
		return "False"
	case string:
		return x
	case json.Number:
		return string(x)
	}
	return fmt.Sprintf("%v", v)
}
