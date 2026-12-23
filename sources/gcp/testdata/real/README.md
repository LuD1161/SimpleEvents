# Captured GCP Cloud Audit Log records (scrubbed)

`records.json` holds 75 Cloud Audit Log entries (`protoPayload` is `google.cloud.audit.AuditLog`) captured from a
dedicated GCP sandbox project created for this purpose, which holds no real workloads or data. They came from a
run that drove Admin Activity and Data Access across IAM (service accounts and keys, IAM policy get/set, signed
JWTs), Cloud Storage (bucket create/delete, object and folder listing, IAM permission changes), Compute networking
(VPC networks and firewall rules create/get/delete, including a `0.0.0.0/0` opening), Logging (sink create/delete),
Service Usage, and a few denied calls, so both `granted: true` and `PERMISSION_DENIED` outcomes are present. There
is roughly one record per method and outcome, over 25 methods.

**Every value that could identify the project, a person, a service account, a key, a device or a network is
synthetic.** The project is `se-capture-example`; principals are `admin@example.com` and Google's own well-known
service-agent addresses with a synthetic project number; resource ids, key ids, sink names, operation ids, insert
ids and OAuth client ids were replaced consistently (the same original value always maps to the same synthetic
one, so references between fields still line up); IP addresses are in the documentation ranges (192.0.2.0/24,
198.51.100.0/24, 2001:db8::/32) or `0.0.0.0`; user agents are generic. The structure, key names, value types and
the enumerated fields (`methodName`, `serviceName`, `severity`, `resource.type`, `status.code`, `@type`,
`authorizationInfo` permission/permissionType/granted) are as Cloud Logging exported them.

`realism_test.go` compares what the source generates with these records; `realism_known_test.go` lists the
differences known today.
