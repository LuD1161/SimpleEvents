//go:build !evalgcp

package accuracy

// Without -tags evalgcp the GCP libraries are not linked (they arrive with the GCP source). A registered GCP
// source then fails loudly instead of passing unchecked. run.sh adds the tag whenever go.mod has the libraries.

type gcpChecker struct{}

func (gcpChecker) Reference() string { return "NOT CHECKED: built without -tags evalgcp" }

func (gcpChecker) Check([]byte) []violation {
	return []violation{{"gcp_reference_not_compiled", "rerun with -tags evalgcp (eval/accuracy/run.sh does this)"}}
}
