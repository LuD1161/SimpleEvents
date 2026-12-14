package github

// Typed audit-log entries. Each record shape GitHub delivers has its own struct: restEntry (an entry the REST
// audit-log API returns), apiEntry (a streamed api.request) and gitEntry (a streamed git.clone or git.push). The
// fields every entry carries are in head, the token fields in tokenFields.
//
// The json tags name each field's key on the wire and document the shape; the structs are never passed to
// encoding/json themselves. core.Ev.Record must hold plain JSON values (maps, not structs: see
// coretest.CheckPlainJSON), and other packages read records as map[string]any, so record() lowers an entry to the
// map the source emits. Presence is explicit: a nil pointer is a key the entry does not carry, a non-nil one a key
// it carries even when the value is empty (token_scopes "" on a fine-grained git entry), and a field of type null
// is a key that is always JSON null. A pointer tagged gh:"nullable" is a key that is always present, with nil as
// JSON null (repo on an org-scoped api.request). The shapes test (record_test.go) checks the tags and Go types against what
// the source emits and against corpus/github_real_shapes.json.

// null is a key whose value is always JSON null (request_access_security_header on REST entries).
type null struct{}

// location is actor_location.
type location struct {
	CountryCode string `json:"country_code"`
}

// head is what every entry carries: identity, organization, actor, request and time.
type head struct {
	DocumentID    string    `json:"_document_id"`
	Action        string    `json:"action"`
	Timestamp     int64     `json:"@timestamp"` // epoch milliseconds
	Org           string    `json:"org"`
	OrgID         int64     `json:"org_id"`
	Business      *string   `json:"business"` // only when the organization belongs to an enterprise
	BusinessID    *int64    `json:"business_id"`
	Actor         *string   `json:"actor"` // nil on GitHub's own entries with no actor
	ActorID       *int64    `json:"actor_id"`
	ActorIP       *string   `json:"actor_ip"` // people only
	ActorLocation *location `json:"actor_location"`
	UserAgent     *string   `json:"user_agent"` // nil when GitHub itself made the entry
	User          *string   `json:"user"`
	UserID        *int64    `json:"user_id"`
	RequestID     *string   `json:"request_id"` // nil when GitHub itself made the entry
}

// tokenFields name the credential of an entry made with a token.
type tokenFields struct {
	ProgrammaticAccessType     *string `json:"programmatic_access_type"`
	HashedToken                *string `json:"hashed_token"`
	TokenID                    *int64  `json:"token_id"`
	TokenScopes                *string `json:"token_scopes"`                  // classic tokens (and every git entry)
	UserProgrammaticAccessName *string `json:"user_programmatic_access_name"` // fine-grained tokens
}

// restEntry is an entry of the REST audit-log API: the shape of every action but the stream-only ones.
type restEntry struct {
	head
	tokenFields
	CreatedAt                   int64   `json:"created_at"` // the same millisecond as @timestamp
	ActorIsBot                  *bool   `json:"actor_is_bot"`
	OperationType               string  `json:"operation_type"`
	Repo                        *string `json:"repo"`
	RepoID                      *int64  `json:"repo_id"`
	PublicRepo                  *bool   `json:"public_repo"`
	RequestAccessSecurityHeader *null   `json:"request_access_security_header"`
	RequestCategory             *string `json:"request_category"`
	RequestMethod               *string `json:"request_method"`
	// Data are the action's own fields (visibility, team, the protection rule of protected_branch.destroy, ...).
	// They differ per action and never share a key with a typed field.
	Data map[string]any `json:"-"`
}

// apiEntry is a streamed api.request.
type apiEntry struct {
	head
	tokenFields
	CreatedAt                   int64   `json:"created_at"`
	ActorIsBot                  bool    `json:"actor_is_bot"`
	OperationType               string  `json:"operation_type"`     // always "access"
	Repo                        *string `json:"repo" gh:"nullable"` // always present: nil is JSON null (org-scoped route)
	RepoID                      *int64  `json:"repo_id"`            // repository-scoped routes only
	PublicRepo                  *bool   `json:"public_repo"`
	RequestMethod               string  `json:"request_method"`
	Route                       string  `json:"route"`
	URLPath                     string  `json:"url_path"`
	QueryString                 string  `json:"query_string"`
	RequestBody                 string  `json:"request_body"`
	StatusCode                  int     `json:"status_code"`
	RateLimitRemaining          int     `json:"rate_limit_remaining"`
	PullRequestID               *int64  `json:"pull_request_id"` // the merge route only
	PullRequestURL              *string `json:"pull_request_url"`
	ApplicationName             null    `json:"application_name"`
	Integration                 null    `json:"integration"`
	RequestAccessSecurityHeader null    `json:"request_access_security_header"`
}

// gitEntry is a streamed git.clone or git.push: no created_at, actor_is_bot, operation_type, repo_id or
// public_repo; repository, repository_id and repository_public instead. Its token fields are always present and
// never name a fine-grained token: token_scopes is "" for one.
type gitEntry struct {
	head
	ProgrammaticAccessType      string `json:"programmatic_access_type"`
	HashedToken                 string `json:"hashed_token"`
	TokenID                     int64  `json:"token_id"`
	TokenScopes                 string `json:"token_scopes"`
	Repo                        string `json:"repo"`
	Repository                  string `json:"repository"`
	RepositoryID                int64  `json:"repository_id"`
	RepositoryPublic            bool   `json:"repository_public"`
	RequestAccessSecurityHeader string `json:"request_access_security_header"` // "" on git entries, not null
	TransportProtocol           int    `json:"transport_protocol"`
	TransportProtocolName       string `json:"transport_protocol_name"`
}

func ptr[T any](v T) *T { return &v }

// put sets m[k] to *v when v is not nil.
func put[T any](m map[string]any, k string, v *T) {
	if v != nil {
		m[k] = *v
	}
}

func (h *head) putHead(m map[string]any) {
	m["_document_id"], m["action"], m["@timestamp"], m["org"], m["org_id"] = h.DocumentID, h.Action, h.Timestamp, h.Org, h.OrgID
	put(m, "business", h.Business)
	put(m, "business_id", h.BusinessID)
	put(m, "actor", h.Actor)
	put(m, "actor_id", h.ActorID)
	put(m, "actor_ip", h.ActorIP)
	if h.ActorLocation != nil {
		m["actor_location"] = map[string]any{"country_code": h.ActorLocation.CountryCode}
	}
	put(m, "user_agent", h.UserAgent)
	put(m, "user", h.User)
	put(m, "user_id", h.UserID)
	put(m, "request_id", h.RequestID)
}

func (t *tokenFields) putToken(m map[string]any) {
	put(m, "programmatic_access_type", t.ProgrammaticAccessType)
	put(m, "hashed_token", t.HashedToken)
	put(m, "token_id", t.TokenID)
	put(m, "token_scopes", t.TokenScopes)
	put(m, "user_programmatic_access_name", t.UserProgrammaticAccessName)
}

// record is the entry as the source emits it.
func (r *restEntry) record() map[string]any {
	m := make(map[string]any, 24+len(r.Data))
	r.putHead(m)
	r.putToken(m)
	m["created_at"], m["operation_type"] = r.CreatedAt, r.OperationType
	put(m, "actor_is_bot", r.ActorIsBot)
	put(m, "repo", r.Repo)
	put(m, "repo_id", r.RepoID)
	put(m, "public_repo", r.PublicRepo)
	if r.RequestAccessSecurityHeader != nil {
		m["request_access_security_header"] = nil
	}
	put(m, "request_category", r.RequestCategory)
	put(m, "request_method", r.RequestMethod)
	for k, v := range r.Data {
		if _, taken := m[k]; taken {
			panic("github: action field " + k + " collides with a common field")
		}
		m[k] = v
	}
	return m
}

func (r *apiEntry) record() map[string]any {
	m := make(map[string]any, 40)
	r.putHead(m)
	r.putToken(m)
	m["created_at"], m["actor_is_bot"], m["operation_type"] = r.CreatedAt, r.ActorIsBot, r.OperationType
	if r.Repo != nil {
		m["repo"] = *r.Repo
	} else {
		m["repo"] = nil
	}
	put(m, "repo_id", r.RepoID)
	put(m, "public_repo", r.PublicRepo)
	m["request_method"], m["route"], m["url_path"] = r.RequestMethod, r.Route, r.URLPath
	m["query_string"], m["request_body"] = r.QueryString, r.RequestBody
	m["status_code"], m["rate_limit_remaining"] = r.StatusCode, r.RateLimitRemaining
	put(m, "pull_request_id", r.PullRequestID)
	put(m, "pull_request_url", r.PullRequestURL)
	m["application_name"], m["integration"], m["request_access_security_header"] = nil, nil, nil
	return m
}

func (r *gitEntry) record() map[string]any {
	m := make(map[string]any, 32)
	r.putHead(m)
	m["programmatic_access_type"], m["hashed_token"], m["token_id"], m["token_scopes"] = r.ProgrammaticAccessType, r.HashedToken, r.TokenID, r.TokenScopes
	m["repo"], m["repository"], m["repository_id"], m["repository_public"] = r.Repo, r.Repository, r.RepositoryID, r.RepositoryPublic
	m["request_access_security_header"] = r.RequestAccessSecurityHeader
	m["transport_protocol"], m["transport_protocol_name"] = r.TransportProtocol, r.TransportProtocolName
	return m
}
