package sinks

import "net/url"

// Redacted replaces a secret wherever a URL or a header value is shown.
const Redacted = "REDACTED"

// RedactURL keeps a URL's scheme, host and path and masks its user info and query values, which often carry
// credentials (http://user:password@host/, ?token=...). A URL that does not parse is replaced as a whole, because
// nothing in it can be shown safely. Every log line, error message and telemetry field that names an --out URL
// goes through it.
func RedactURL(s string) string {
	u, err := url.Parse(s)
	if err != nil {
		return Redacted
	}
	if u.User != nil {
		u.User = url.User(Redacted)
	}
	if u.RawQuery != "" {
		q := u.Query()
		for k := range q {
			q.Set(k, Redacted)
		}
		u.RawQuery = q.Encode()
	}
	return u.String()
}
