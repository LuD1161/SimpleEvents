package corpus

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/LuD1161/SimpleEvents/internal/shapes"
)

// BotocoreRef is the botocore commit the API models are read at, so a rebuild reads the same models until
// someone moves the pin on purpose (and explains in the PR what moved).
const BotocoreRef = "b2d62257d58e67732836e93f2192089fec9ec13f"

// apiModel is one botocore service model the generators use. Source is the CloudTrail eventSource.
type apiModel struct{ Source, Service, Version string }

var apiModels = []apiModel{
	{"iam.amazonaws.com", "iam", "2010-05-08"},
	{"sts.amazonaws.com", "sts", "2011-06-15"},
	{"lambda.amazonaws.com", "lambda", "2015-03-31"},
	{"ssm.amazonaws.com", "ssm", "2014-11-06"},
	{"cloudtrail.amazonaws.com", "cloudtrail", "2013-11-01"},
	{"kms.amazonaws.com", "kms", "2014-11-01"},
	{"logs.amazonaws.com", "logs", "2014-03-28"},
	{"rds.amazonaws.com", "rds", "2014-10-31"},
	{"ec2.amazonaws.com", "ec2", "2016-11-15"},
	{"s3.amazonaws.com", "s3", "2006-03-01"},
	{"sqs.amazonaws.com", "sqs", "2012-11-05"},
	{"sns.amazonaws.com", "sns", "2010-03-31"},
	{"elasticloadbalancing.amazonaws.com", "elbv2", "2015-12-01"},
	{"codebuild.amazonaws.com", "codebuild", "2016-10-06"},
	{"cloudfront.amazonaws.com", "cloudfront", "2020-05-31"},
	{"wafv2.amazonaws.com", "wafv2", "2019-07-29"},
	{"autoscaling.amazonaws.com", "autoscaling", "2011-01-01"},
	{"redshift.amazonaws.com", "redshift", "2012-12-01"},
	{"apigateway.amazonaws.com", "apigateway", "2015-07-09"},
	{"dms.amazonaws.com", "dms", "2016-01-01"},
	{"guardduty.amazonaws.com", "guardduty", "2017-11-28"},
	{"ecs.amazonaws.com", "ecs", "2014-11-13"},
	// Classic Load Balancing logs under the same eventSource as elbv2 (CloudTrail tells them apart by
	// apiVersion): api_input_members merges both models' operations under it.
	{"elasticloadbalancing.amazonaws.com", "elb", "2012-06-01"},
	{"waf.amazonaws.com", "waf", "2015-08-24"},
	{"waf-regional.amazonaws.com", "waf-regional", "2016-11-28"},
}

type botocoreModel struct {
	Operations map[string]struct {
		Input struct {
			Shape string `json:"shape"`
		} `json:"input"`
	} `json:"operations"`
	Shapes map[string]struct {
		Members map[string]struct {
			LocationName *string `json:"locationName"`
		} `json:"members"`
	} `json:"shapes"`
}

func lowerFirst(s string) string {
	r, n := utf8.DecodeRuneInString(s)
	if n == 0 {
		return s
	}
	return string(unicode.ToLower(r)) + s[n:]
}

// operationMembers returns, per operation, the sorted input member names in the lowerCamel form
// CloudTrail uses for requestParameters (plus the member's locationName where the model has one).
func operationMembers(m *botocoreModel) *shapes.Obj {
	names := make([]string, 0, len(m.Operations))
	for n := range m.Operations {
		names = append(names, n)
	}
	sort.Strings(names)
	ops := shapes.NewObj()
	for _, name := range names {
		set := map[string]bool{}
		for member, spec := range m.Shapes[m.Operations[name].Input.Shape].Members {
			set[lowerFirst(member)] = true
			if spec.LocationName != nil {
				set[lowerFirst(*spec.LocationName)] = true
			}
		}
		list := make([]string, 0, len(set))
		for n := range set {
			list = append(list, n)
		}
		sort.Strings(list)
		ops.Set(name, list)
	}
	return ops
}

// mergeOperations adds a second model of the same eventSource to its entry: the models are named together, and
// an operation both have lists the members of both.
func mergeOperations(entry *shapes.Obj, am apiModel, ops *shapes.Obj) {
	model, _ := entry.Get("model")
	entry.Set("model", fmt.Sprint(model)+"+"+am.Service+"/"+am.Version)
	prevAny, _ := entry.Get("operations")
	prev := prevAny.(*shapes.Obj)
	for _, name := range ops.Keys() {
		v, _ := ops.Get(name)
		members := v.([]string)
		if old, ok := prev.Get(name); ok {
			set := map[string]bool{}
			for _, m := range append(append([]string(nil), old.([]string)...), members...) {
				set[m] = true
			}
			members = members[:0:0]
			for m := range set {
				members = append(members, m)
			}
			sort.Strings(members)
		}
		prev.Set(name, members)
	}
	entry.Set("operations", prev.Sorted())
}

// apiModelsBuild is what one api-params run derives from the same downloaded models: the api_input_members
// document and one compact model per service for sdk/ctmodel (file name -> content).
type apiModelsBuild struct {
	params *shapes.Obj
	models map[string][]byte
}

func (c *Config) buildAPIModels() (*apiModelsBuild, error) {
	c.defaults()
	ref := c.BotocoreRef
	if ref == "" {
		ref = BotocoreRef
	}
	services := shapes.NewObj()
	out := &apiModelsBuild{models: map[string][]byte{}}
	for _, am := range apiModels {
		url := fmt.Sprintf("%s/boto/botocore/%s/botocore/data/%s/%s/service-2.json", strings.TrimRight(c.GitHubRaw, "/"), ref, am.Service, am.Version)
		raw, err := c.getBytes(url)
		if err != nil {
			return nil, err
		}
		var model botocoreModel
		if err := json.Unmarshal(raw, &model); err != nil {
			return nil, fmt.Errorf("decode %s: %w", url, err)
		}
		var full botocoreFull
		if err := json.Unmarshal(raw, &full); err != nil {
			return nil, fmt.Errorf("decode %s: %w", url, err)
		}
		sum := sha256.Sum256(raw)
		ops := operationMembers(&model)
		if prev, ok := services.Get(am.Source); ok {
			mergeOperations(prev.(*shapes.Obj), am, ops)
		} else {
			s := shapes.NewObj()
			s.Set("model", am.Service+"/"+am.Version)
			s.Set("operations", ops)
			services.Set(am.Source, s)
		}
		file, err := encodeCTFile(ctFile(am, &full, ref, hex.EncodeToString(sum[:])))
		if err != nil {
			return nil, err
		}
		out.models[am.Service+".json"] = file
		_, _ = fmt.Fprintf(c.Log, "%s: %d operations, sha256 %x\n", am.Source, ops.Len(), sum)
	}
	doc := shapes.NewObj()
	doc.Set("about", "Input member names per operation, from botocore service models. See SOURCES.md.")
	doc.Set("botocore", ref)
	doc.Set("services", services)
	out.params = doc
	return out, nil
}

// BuildAPIParams downloads the botocore models and returns the api_input_members document.
func (c *Config) BuildAPIParams() (*shapes.Obj, error) {
	b, err := c.buildAPIModels()
	if err != nil {
		return nil, err
	}
	return b.params, nil
}

// writeAPIModels writes the api_input_members document to out and, when dir is not empty, the compact models to
// dir/<service>.json. Everything is built before the first write.
func (c *Config) writeAPIModels(out, dir string) error {
	b, err := c.buildAPIModels()
	if err != nil {
		return err
	}
	if err := WriteFile(out, b.params, 1); err != nil {
		return err
	}
	if dir == "" {
		return nil
	}
	names := make([]string, 0, len(b.models))
	for n := range b.models {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		if err := os.WriteFile(filepath.Join(dir, n), b.models[n], 0o644); err != nil {
			return err
		}
	}
	return nil
}
