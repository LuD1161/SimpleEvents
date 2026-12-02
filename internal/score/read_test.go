package score

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"strings"
	"testing"
)

// The scorer reads the .gz labels `generate --labels x.gz` writes (recognised by the gzip magic bytes, whatever
// the name), and a predictions or labels file that starts with a UTF-8 byte order mark.
func TestReadGzipAndBOM(t *testing.T) {
	var plain bytes.Buffer
	for _, l := range truth() {
		b, _ := json.Marshal(l)
		plain.Write(append(b, '\n'))
	}
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	_, _ = zw.Write(plain.Bytes())
	_ = zw.Close()
	want, err := ReadTruth(bytes.NewReader(plain.Bytes()), "t.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	for name, in := range map[string][]byte{
		"t.labels.gz":  gz.Bytes(),
		"t.bom.jsonl":  append([]byte("\xef\xbb\xbf"), plain.Bytes()...),
		"t.misnamed":   gz.Bytes(),
		"t.bom-in-gz":  gzipped(append([]byte("\xef\xbb\xbf"), plain.Bytes()...)),
		"t.plain.json": plain.Bytes(),
	} {
		got, err := ReadTruth(bytes.NewReader(in), name)
		if err != nil || len(got) != len(want) {
			t.Fatalf("%s: %d rows, %v", name, len(got), err)
		}
	}
	preds := "\xef\xbb\xbf" + `{"event_id":"e1","detections":["d1"]}` + "\n" + `{"event_id":"e2"}` + "\n"
	p, err := ReadPredictions(strings.NewReader(preds), "p.jsonl")
	if err != nil || len(p) != 2 || *p[0].EventID != "e1" {
		t.Fatalf("predictions with a BOM: %v %v", p, err)
	}
	if _, err := ReadTruth(bytes.NewReader(gz.Bytes()[:20]), "cut.gz"); err == nil || !strings.Contains(err.Error(), "cut.gz") {
		t.Fatalf("a cut gzip stream must fail naming the file: %v", err)
	}
}

func gzipped(b []byte) []byte {
	var out bytes.Buffer
	zw := gzip.NewWriter(&out)
	_, _ = zw.Write(b)
	_ = zw.Close()
	return out.Bytes()
}
