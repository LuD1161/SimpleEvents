package sinks

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"sort"

	"github.com/LuD1161/SimpleEvents/internal/core"
)

// Source ids the bucket layouts know. They are the Kind() of the AWS, GCP and Okta sources.
const (
	KindAWS  = "aws.cloudtrail"
	KindGCP  = "gcp.audit"
	KindOkta = "okta.system_log"
)

type bucketKey struct {
	layout, acct, region, log, day, stamp string
}

// Bucket writes files the way the real exports land in object storage.
//
//	AWS:  AWSLogs/<account>/CloudTrail/<region>/YYYY/MM/DD/<account>_CloudTrail_<region>_<YYYYMMDDTHHMMZ>_<id>.json.gz
//	      each file {"Records": [...]}, one file per account, region and 5 minutes.
//	Okta: okta/system_log/YYYY/MM/DD/HH_S<n>.json, NDJSON per hour (Okta has no native bucket export; this is
//	      a plausible shape for a log shipper).
//	GCP:  <project>/cloudaudit.googleapis.com/<log>/YYYY/MM/DD/HH:00:00_HH:59:59_S<n>.json, NDJSON per hour.
//
// File ids come from the sink's own RNG, so the layout never disturbs the event stream.
type Bucket struct {
	root   string
	rng    *rand.Rand
	max    int
	bufs   map[bucketKey][][]byte
	shards map[bucketKey]int
	enc    *encoder
	n      int64
}

// NewBucket writes under root. seed makes file ids reproducible.
func NewBucket(root string, seed int64, maxRecords int) *Bucket {
	if maxRecords < 1 {
		maxRecords = 2000
	}
	return &Bucket{root: root, rng: rand.New(rand.NewPCG(uint64(seed), 0x6275636b6574)), max: maxRecords,
		bufs: map[bucketKey][][]byte{}, shards: map[bucketKey]int{}, enc: newEncoder()}
}

func (s *Bucket) Write(e *core.Ev, rendered any) error {
	d := core.FromEpoch(e.TS)
	var key bucketKey
	switch e.Source {
	case KindAWS:
		key = bucketKey{layout: "aws", acct: e.Account, region: e.Region, day: d.Format("2006/01/02"),
			stamp: d.Format("20060102T15") + fmt.Sprintf("%02dZ", d.Minute()/5*5)}
	case KindOkta:
		key = bucketKey{layout: "okta", day: d.Format("2006/01/02"), stamp: d.Format("15")}
	case KindGCP:
		key = bucketKey{layout: "gcp", acct: e.Account, log: e.Log, day: d.Format("2006/01/02"), stamp: d.Format("15")}
	default:
		return fmt.Errorf("--layout bucket supports aws and gcp sources only; %s has no bucket export layout: write JSONL or POST HTTP instead", e.Source)
	}
	b, err := s.enc.line(rendered)
	if err != nil {
		return err
	}
	rec := bytes.TrimSuffix(append([]byte(nil), b...), []byte("\n"))
	s.n += int64(len(rec)) + 1
	s.bufs[key] = append(s.bufs[key], rec)
	if len(s.bufs[key]) >= s.max {
		return s.flush(key)
	}
	return nil
}

// WriteLine is not supported: raw lines carry no time, account or region to place them.
func (s *Bucket) WriteLine([]byte) error { return fmt.Errorf("--layout bucket cannot write raw lines") }

func (s *Bucket) Bytes() int64 { return s.n }

func (s *Bucket) flush(k bucketKey) error {
	recs := s.bufs[k]
	delete(s.bufs, k)
	if len(recs) == 0 {
		return nil
	}
	var dir, name string
	switch k.layout {
	case "aws":
		dir = filepath.Join(s.root, "AWSLogs", k.acct, "CloudTrail", k.region, k.day)
		const alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
		id := make([]byte, 16)
		for i := range id {
			id[i] = alpha[s.rng.IntN(len(alpha))]
		}
		name = fmt.Sprintf("%s_CloudTrail_%s_%s_%s.json.gz", k.acct, k.region, k.stamp, id)
	case "okta":
		dir = filepath.Join(s.root, "okta", "system_log", k.day)
		n := s.shards[k]
		s.shards[k]++
		name = fmt.Sprintf("%s_S%d.json", k.stamp, n)
	default:
		dir = filepath.Join(s.root, k.acct, "cloudaudit.googleapis.com", k.log, k.day)
		n := s.shards[k]
		s.shards[k]++
		name = fmt.Sprintf("%s:00:00_%s:59:59_S%d.json", k.stamp, k.stamp, n)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create %s: %w", dir, err)
	}
	var body bytes.Buffer
	if k.layout == "aws" {
		body.WriteString(`{"Records":[`)
		body.Write(bytes.Join(recs, []byte(",")))
		body.WriteString("]}")
		var gz bytes.Buffer
		zw := gzip.NewWriter(&gz)
		if _, err := zw.Write(body.Bytes()); err != nil {
			return fmt.Errorf("gzip: %w", err)
		}
		if err := zw.Close(); err != nil {
			return fmt.Errorf("gzip: %w", err)
		}
		return writeFile(filepath.Join(dir, name), gz.Bytes())
	}
	for _, r := range recs {
		body.Write(r)
		body.WriteByte('\n')
	}
	return writeFile(filepath.Join(dir, name), body.Bytes())
}

func writeFile(path string, b []byte) error {
	if err := os.WriteFile(path, b, 0o644); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	return nil
}

// Close writes every file still buffered, in a fixed order.
func (s *Bucket) Close() error {
	keys := make([]bucketKey, 0, len(s.bufs))
	for k := range s.bufs {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return fmt.Sprint(keys[i]) < fmt.Sprint(keys[j]) })
	for _, k := range keys {
		if err := s.flush(k); err != nil {
			return err
		}
	}
	return nil
}
