package world

import (
	"fmt"

	"github.com/LuD1161/SimpleEvents/internal/config"
)

// gcpSQLResources are the Cloud SQL instances of one project. ARN is the resource name Cloud SQL audit entries
// carry (projects/<p>/instances/<id>); Extra holds the database version the gcp source writes into requests.
func gcpSQLResources(set config.GCPProjectRes, proj string) []Resource {
	var out []Resource
	for _, in := range set.SQLInstances {
		out = append(out, Resource{"google_sql_database_instance", in.Name, fmt.Sprintf("projects/%s/instances/%s", proj, in.Name), in.Region, proj,
			in.Terraform != "", in.Terraform, map[string]string{"database_version": in.DatabaseVersion}})
	}
	return out
}
