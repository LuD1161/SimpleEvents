package reliability

// Fuzz targets for the two readers behind `simple-events score`. Under plain `go test` they only replay the seed
// corpus below (milliseconds). run.sh drives them with `go test -fuzz` for a fixed time per target.

import (
	"strings"
	"testing"

	"github.com/LuD1161/SimpleEvents/internal/score"
)

var seeds = []string{
	"",
	"\n\n",
	`{"event_id":"a"}`,
	`{"event_id":"a","attribution":{"kind":"repo","value":"x"},"clickops":true,"detections":["d"]}` + "\n",
	`{"event_id":null}`,
	`{"event_id":1}`,
	`[1,2,3]`,
	`{"event_id":"a"` + "\n" + `{"event_id":"b"}`,
	"\x00\xff\xfe",
	`{"event_id":"a","source":"aws.cloudtrail","scenario":"baseline","poison":"truncated_json"}`,
	`{"event_id":"a","detections":null,"attribution":{"kind":5}}`,
}

// FuzzReadPredictions: arbitrary bytes must produce rows or an error, never a panic, and Score must accept any rows
// the reader returns.
func FuzzReadPredictions(f *testing.F) {
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, in string) {
		rows, err := score.ReadPredictions(strings.NewReader(in), "fuzz")
		if err != nil {
			return
		}
		truth, terr := score.ReadTruth(strings.NewReader(`{"event_id":"a","source":"s","scenario":"baseline","detections":[]}`), "t")
		if terr != nil {
			t.Fatal(terr)
		}
		_ = score.Render(score.Score(truth, rows))
	})
}

// FuzzReadTruth: arbitrary labels bytes, then score an empty prediction set against whatever parsed.
func FuzzReadTruth(f *testing.F) {
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, in string) {
		truth, err := score.ReadTruth(strings.NewReader(in), "fuzz")
		if err != nil {
			return
		}
		_ = score.Render(score.Score(truth, nil))
	})
}
