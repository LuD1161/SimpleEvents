package corpus

import (
	"fmt"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/LuD1161/SimpleEvents/internal/shapes"
)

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

// BuildAPIParams downloads the botocore models and returns the api_input_members document.
func (c *Config) BuildAPIParams() (*shapes.Obj, error) {
	c.defaults()
	services := shapes.NewObj()
	for _, am := range apiModels {
		url := fmt.Sprintf("%s/boto/botocore/develop/botocore/data/%s/%s/service-2.json", strings.TrimRight(c.GitHubRaw, "/"), am.Service, am.Version)
		var model botocoreModel
		if err := c.getJSON(url, &model); err != nil {
			return nil, err
		}
		ops := operationMembers(&model)
		s := shapes.NewObj()
		s.Set("model", am.Service+"/"+am.Version)
		s.Set("operations", ops)
		services.Set(am.Source, s)
		_, _ = fmt.Fprintf(c.Log, "%s: %d operations\n", am.Source, ops.Len())
	}
	out := shapes.NewObj()
	out.Set("about", "Input member names per operation, from botocore service models. See SOURCES.md.")
	out.Set("services", services)
	return out, nil
}
