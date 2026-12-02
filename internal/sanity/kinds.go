package sanity

// Event kinds the cross-source rules switch on. They are the stable kind ids of the sources, repeated here so this
// package does not import the source folders.
const (
	awsKind       = "aws.cloudtrail"
	gcpKind       = "gcp.audit"
	githubKind    = "github.audit"
	oktaKind      = "okta.system_log"
	workspaceKind = "google.workspace"
)
