package sinks

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"math"
	"math/rand/v2"
	"os"
	"path/filepath"
	"sort"
	"time"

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

// bucketBuf holds the records of one file until it is written.
type bucketBuf struct {
	recs   [][]byte
	end    float64 // end of the key's time window (5 minutes for AWS, the hour otherwise), epoch seconds
	newest float64 // newest event time among recs: an AWS file is delivered after it
}

// BucketOptions tunes how the AWS CloudTrail layout delivers files (delivery.bucket in the configuration). The
// zero value delivers with no lag after the newest record and keeps the order records arrived in.
type BucketOptions struct {
	MaxRecords     int     // records in one file at most (default 2000)
	LagMin, LagMax float64 // delivery lag in seconds after the newest record in a file, drawn between the two
	Disorder       float64 // chance that each adjacent pair of records in an AWS file is swapped
}

// BucketHold is how long after its time window ends a file is still held open for stragglers. Records arrive in
// delivery order: event time order apart from late deliveries (at most 15 minutes) and duplicates (at most 2
// minutes after the original), so 20 minutes past the newest event time seen covers both. A record that still
// arrives later goes into a new file for the same window (a new id for AWS, the next S<n> shard otherwise).
const BucketHold = 20 * 60.0

// BucketKinds are the source kinds the bucket layouts can place, in documentation order.
var BucketKinds = []string{KindAWS, KindGCP, KindOkta}

// Bucket writes files the way the real exports land in object storage.
//
//	AWS:  AWSLogs/<account>/CloudTrail/<region>/YYYY/MM/DD/<account>_CloudTrail_<region>_<YYYYMMDDTHHMMZ>_<id>.json.gz
//	      each file {"Records": [...]}, one file per account, region and 5 minutes of event time. As in CloudTrail,
//	      the name time and the date folder are the delivery time: the newest record in the file plus a lag
//	      (LagMin to LagMax), rounded up to the minute, so the name is after every record in the file. Records
//	      inside a file are not strictly time ordered (Disorder).
//	Okta: okta/system_log/YYYY/MM/DD/HH_S<n>.json, NDJSON per hour (Okta has no native bucket export; this is
//	      a plausible shape for a log shipper).
//	GCP:  <project>/cloudaudit.googleapis.com/<log>/YYYY/MM/DD/HH:00:00_HH:59:59_S<n>.json, NDJSON per hour.
//
// A file is written when it reaches the record limit, once its time window ended BucketHold before the newest
// event time seen (so memory stays bounded and a live stream lands files as it goes), or at Close.
// File ids, lags and swaps come from the sink's own RNG, so the layout never disturbs the event stream.
type Bucket struct {
	root   string
	rng    *rand.Rand
	max    int
	opt    BucketOptions
	bufs   map[bucketKey]*bucketBuf
	shards map[bucketKey]int
	enc    *encoder
	n      int64

	newest float64 // newest event time written so far
	sweep  float64 // the next sweep for expired windows runs once newest passes this
	body   bytes.Buffer
	gz     bytes.Buffer
	zw     *gzip.Writer // reused for every AWS file (Reset), instead of a new writer per file
}

// NewBucket writes under root. seed makes file ids, lags and record order reproducible.
func NewBucket(root string, seed int64, opt BucketOptions) *Bucket {
	if opt.MaxRecords < 1 {
		opt.MaxRecords = 2000
	}
	opt.LagMax = max(opt.LagMax, opt.LagMin)
	return &Bucket{root: root, rng: rand.New(rand.NewPCG(uint64(seed), 0x6275636b6574)), max: opt.MaxRecords, opt: opt,
		bufs: map[bucketKey]*bucketBuf{}, shards: map[bucketKey]int{}, enc: newEncoder(), sweep: math.Inf(-1)}
}

func (s *Bucket) Write(e *core.Ev, rendered any) error {
	d := core.FromEpoch(e.TS)
	var key bucketKey
	var start time.Time
	var window float64
	switch e.Source {
	case KindAWS:
		key = bucketKey{layout: "aws", acct: e.Account, region: e.Region, day: d.Format("2006/01/02"),
			stamp: d.Format("20060102T15") + fmt.Sprintf("%02dZ", d.Minute()/5*5)}
		start, window = d.Truncate(5*time.Minute), 300
	case KindOkta:
		key = bucketKey{layout: "okta", day: d.Format("2006/01/02"), stamp: d.Format("15")}
		start, window = d.Truncate(time.Hour), 3600
	case KindGCP:
		key = bucketKey{layout: "gcp", acct: e.Account, log: e.Log, day: d.Format("2006/01/02"), stamp: d.Format("15")}
		start, window = d.Truncate(time.Hour), 3600
	default:
		return fmt.Errorf("--layout bucket supports the aws, gcp and okta sources only; %s has no bucket export layout: write JSONL or POST HTTP instead", e.Source)
	}
	b, err := s.enc.line(rendered)
	if err != nil {
		return err
	}
	rec := bytes.TrimSuffix(append([]byte(nil), b...), []byte("\n"))
	s.n += int64(len(rec)) + 1
	buf := s.bufs[key]
	if buf == nil {
		buf = &bucketBuf{end: float64(start.Unix()) + window}
		s.bufs[key] = buf
	}
	buf.recs = append(buf.recs, rec)
	buf.newest = max(buf.newest, e.TS)
	if len(buf.recs) >= s.max {
		if err := s.flush(key); err != nil {
			return err
		}
	}
	if e.TS > s.newest {
		s.newest = e.TS
	}
	if s.newest >= s.sweep {
		s.sweep = s.newest + 60 // at most one sweep per minute of event time
		return s.flushExpired()
	}
	return nil
}

// flushExpired writes every file whose window ended more than BucketHold before the newest event time, in key
// order so the file ids do not depend on map order.
func (s *Bucket) flushExpired() error {
	var keys []bucketKey
	for k, b := range s.bufs {
		if b.end+BucketHold < s.newest {
			keys = append(keys, k)
		}
	}
	return s.flushKeys(keys)
}

func (s *Bucket) flushKeys(keys []bucketKey) error {
	sort.Slice(keys, func(i, j int) bool { return fmt.Sprint(keys[i]) < fmt.Sprint(keys[j]) })
	for _, k := range keys {
		if err := s.flush(k); err != nil {
			return err
		}
	}
	return nil
}

// WriteLine is not supported: raw lines carry no time, account or region to place them.
func (s *Bucket) WriteLine([]byte) error { return fmt.Errorf("--layout bucket cannot write raw lines") }

func (s *Bucket) Bytes() int64 { return s.n }

func (s *Bucket) flush(k bucketKey) error {
	var recs [][]byte
	newest := 0.0
	if b := s.bufs[k]; b != nil {
		recs, newest = b.recs, b.newest
	}
	delete(s.bufs, k)
	if len(recs) == 0 {
		return nil
	}
	var dir, name string
	switch k.layout {
	case "aws":
		at := core.FromEpoch(s.deliveredAt(newest))
		dir = filepath.Join(s.root, "AWSLogs", k.acct, "CloudTrail", k.region, at.Format("2006/01/02"))
		const alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
		id := make([]byte, 16)
		for i := range id {
			id[i] = alpha[s.rng.IntN(len(alpha))]
		}
		name = fmt.Sprintf("%s_CloudTrail_%s_%s_%s.json.gz", k.acct, k.region, at.Format("20060102T1504Z"), id)
		s.disorder(recs)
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
	body := &s.body
	body.Reset()
	if k.layout == "aws" {
		body.WriteString(`{"Records":[`)
		for i, r := range recs {
			if i > 0 {
				body.WriteByte(',')
			}
			body.Write(r)
		}
		body.WriteString("]}")
		s.gz.Reset()
		if s.zw == nil {
			s.zw = gzip.NewWriter(&s.gz)
		} else {
			s.zw.Reset(&s.gz)
		}
		if _, err := s.zw.Write(body.Bytes()); err != nil {
			return fmt.Errorf("gzip: %w", err)
		}
		if err := s.zw.Close(); err != nil {
			return fmt.Errorf("gzip: %w", err)
		}
		return writeFile(filepath.Join(dir, name), s.gz.Bytes())
	}
	for _, r := range recs {
		body.Write(r)
		body.WriteByte('\n')
	}
	return writeFile(filepath.Join(dir, name), body.Bytes())
}

// deliveredAt is when CloudTrail writes a file whose newest record is at newest: newest plus a lag drawn from
// [LagMin, LagMax] (u squared skews it towards LagMin), rounded up to the whole minute the file name carries. The
// result is always after newest.
func (s *Bucket) deliveredAt(newest float64) float64 {
	u := s.rng.Float64()
	t := math.Ceil((newest+s.opt.LagMin+(s.opt.LagMax-s.opt.LagMin)*u*u)/60) * 60
	if t <= newest {
		t += 60
	}
	return t
}

// disorder swaps each adjacent pair with probability Disorder, in one pass front to back.
func (s *Bucket) disorder(recs [][]byte) {
	if s.opt.Disorder <= 0 {
		return
	}
	for i := 0; i+1 < len(recs); i++ {
		if s.rng.Float64() < s.opt.Disorder {
			recs[i], recs[i+1] = recs[i+1], recs[i]
		}
	}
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
	return s.flushKeys(keys)
}
