package corpus

import (
	"archive/tar"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/LuD1161/SimpleEvents/internal/shapes"
)

var presenceFields = []string{"tlsDetails", "sessionCredentialFromConsole", "additionalEventData", "resources",
	"eventCategory", "managementEvent", "requestID", "eventType", "vpcEndpointId",
	"apiVersion", "serviceEventDetails", "sharedEventID"}

// flawsStats accumulates counts over the flaws.cloud records. No record or value is kept.
type flawsStats struct {
	n                                               int
	ro, errs, ident, ver, codes, has                *counter
	consoleByType, tlsByConsole, tlsByVersion, flag *counter
	addFlag                                         int
}

func newFlawsStats() *flawsStats {
	return &flawsStats{ro: newCounter(), errs: newCounter(), ident: newCounter(), ver: newCounter(), codes: newCounter(),
		has: newCounter(), consoleByType: newCounter(), tlsByConsole: newCounter(), tlsByVersion: newCounter(), flag: newCounter()}
}

func (s *flawsStats) add(rec any) {
	r, ok := rec.(*shapes.Obj)
	if !ok {
		return
	}
	s.n++
	ro, _ := r.Get("readOnly")
	s.ro.add(pyStr(ro))
	ut := "missing"
	if ui, ok := r.Get("userIdentity"); ok {
		if uo, ok := ui.(*shapes.Obj); ok {
			if tv, ok := uo.Get("type"); ok {
				ut = pyStr(tv)
			}
		}
	}
	s.ident.add(ut)
	v := "missing"
	if x, ok := r.Get("eventVersion"); ok {
		v = pyStr(x)
	}
	s.ver.add(v)
	if code, ok := r.Get("errorCode"); ok {
		s.errs.add("error")
		s.codes.add(pyStr(code))
	}
	for _, k := range presenceFields {
		if r.Has(k) {
			s.has.add(k)
		}
	}
	if top, _ := r.Get("sessionCredentialFromConsole"); top != nil {
		s.flag.add(pyStr(top))
		s.consoleByType.add(ut)
		if r.Has("tlsDetails") {
			s.tlsByConsole.add("console_with_tls")
		} else {
			s.tlsByConsole.add("console_without_tls")
		}
	}
	if ade, ok := r.Get("additionalEventData"); ok {
		if o, ok := ade.(*shapes.Obj); ok && o.Has("sessionCredentialFromConsole") {
			s.addFlag++
		}
	}
	if r.Has("tlsDetails") {
		s.tlsByVersion.add(v)
	}
}

// pct is round(100*c/n, 3), correctly rounded, as a float.
func (s *flawsStats) pct(c int) float64 {
	x, _ := strconv.ParseFloat(strconv.FormatFloat(100.0*float64(c)/float64(s.n), 'f', 3, 64), 64)
	return x
}

func (s *flawsStats) pcts(c *counter, keys []string) *shapes.Obj {
	o := shapes.NewObj()
	for _, k := range keys {
		o.Set(k, s.pct(c.get(k)))
	}
	return o
}

func (s *flawsStats) result() (*shapes.Obj, error) {
	if s.n == 0 {
		return nil, errors.New("no records found in the archive")
	}
	codes := shapes.NewObj()
	for _, k := range s.codes.mostCommon(10) {
		codes.Set(k, s.codes.get(k))
	}
	console := shapes.NewObj()
	console.Set("top_level_records", s.flag.total())
	console.Set("top_level_values", s.flag.obj(s.flag.inOrder()))
	console.Set("inside_additionalEventData_records", s.addFlag)
	console.Set("by_user_identity_type", s.consoleByType.obj(s.consoleByType.inOrder()))
	console.Set("tls_details_on_console_records", s.tlsByConsole.obj(s.tlsByConsole.inOrder()))

	out := shapes.NewObj()
	out.Set("source", "flaws.cloud public CloudTrail dataset (Summit Route, 2020); statistics only")
	out.Set("records", s.n)
	out.Set("read_only_pct", s.pcts(s.ro, s.ro.inOrder()))
	out.Set("error_pct", s.pct(s.errs.get("error")))
	out.Set("top_error_codes", codes)
	out.Set("user_identity_type_pct", s.pcts(s.ident, s.ident.mostCommon(0)))
	out.Set("event_version_pct", s.pcts(s.ver, s.ver.sortedKeys()))
	out.Set("field_presence_pct", s.pcts(s.has, s.has.mostCommon(0)))
	out.Set("session_credential_from_console", console)
	out.Set("tls_details_by_event_version", s.tlsByVersion.obj(s.tlsByVersion.sortedKeys()))
	return out, nil
}

// readRecords streams the "Records" array of one CloudTrail log file, decoding one record at a time.
func readRecords(r io.Reader, each func(any)) error {
	dec := json.NewDecoder(r)
	dec.UseNumber()
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return errors.New("log file is not a JSON object")
	}
	found := false
	for dec.More() {
		kt, err := dec.Token()
		if err != nil {
			return err
		}
		if kt.(string) != "Records" {
			if _, err := shapes.DecodeValue(dec); err != nil {
				return err
			}
			continue
		}
		found = true
		if t, err := dec.Token(); err != nil {
			return err
		} else if d, ok := t.(json.Delim); !ok || d != '[' {
			return errors.New("the Records member is not an array")
		}
		for dec.More() {
			v, err := shapes.DecodeValue(dec)
			if err != nil {
				return err
			}
			each(v)
		}
		if _, err := dec.Token(); err != nil {
			return err
		}
	}
	if !found {
		return errors.New("no Records key")
	}
	return nil
}

// FlawsStats reads a tar of gzipped CloudTrail log files (the flaws.cloud dataset) and returns aggregate
// statistics. The tar is consumed as a stream, one gzip member and one record at a time, so memory stays
// flat however large the archive is, and r may be a network body.
func (c *Config) FlawsStats(r io.Reader) (*shapes.Obj, error) {
	c.defaults()
	s := newFlawsStats()
	tr := tar.NewReader(r)
	members := 0
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("read tar: %w", err)
		}
		if h.Typeflag != tar.TypeReg || !strings.HasSuffix(h.Name, ".json.gz") {
			continue
		}
		gz, err := gzip.NewReader(tr)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", h.Name, err)
		}
		err = readRecords(gz, s.add)
		_ = gz.Close()
		if err != nil {
			return nil, fmt.Errorf("%s: %w", h.Name, err)
		}
		if members++; members%200 == 0 {
			_, _ = fmt.Fprintf(c.Log, "%d files, %d records\n", members, s.n)
		}
	}
	_, _ = fmt.Fprintf(c.Log, "%d files, %d records\n", members, s.n)
	return s.result()
}

// FlawsStatsFromURL streams the dataset from c.FlawsURL without writing it to disk.
func (c *Config) FlawsStatsFromURL() (*shapes.Obj, error) {
	c.defaults()
	body, err := c.open(c.FlawsURL)
	if err != nil {
		return nil, err
	}
	defer func() { _ = body.Close() }()
	return c.FlawsStats(body)
}
