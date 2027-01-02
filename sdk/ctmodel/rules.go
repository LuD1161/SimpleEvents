package ctmodel

import (
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// The protocol rules. CloudTrail logs a call's parameters in the shape of the API's wire protocol, read back
// into JSON. Each rule was checked against the record shapes of SimpleEvents' API coverage runs
// (sources/aws/apidata): TestCTModelRulesAgainstCapturedRuns in sources/aws measures, per protocol, how many
// captured keys the rules place, and holds a floor.
//
//   json, rest-json, query (awsJson1_0, awsJson1_1, restJson1, awsQuery): member names with the first letter
//   lowered (KeyId -> keyId), nested the same way; lists are JSON arrays (never awsQuery's member.N); map keys
//   are the caller's own. Amazon RDS logs the single result structure of a response unwrapped (the
//   DBInstance's members at the top).
//
//   ec2 (ec2Query), operations of the original API: the member's locationName with the first letter lowered
//   (or the member name lowered); a list is {"items": [...]} ({} when empty) under its locationName followed by
//   Set (filterSet, tagSet), and a list of scalars holds one object per value keyed by the member's
//   locationName ({"value": v}). The tags of a TagSpecification are a plain array. The original API's own XML
//   names (instancesSet, imagesSet) are not in the model, so some list names differ. Responses use the output
//   locationNames (instancesSet), {"items": [...]} for lists, requestId, and _return for Return.
//
//   ec2, newer operations: the whole request is wrapped in <Operation>Request and keyed by the query wire names
//   (queryName, or locationName with the first letter raised, or the member name); list elements carry
//   "tag": N (1-based), a scalar element is {"content": v, "tag": N}, one element is logged as the object
//   itself and several as an array. The response is wrapped in <Operation>Response with requestId and xmlns,
//   and its lists as {"item": element or [elements]}; an empty list logs as an empty string (captured:
//   routeTableIdSet). Which operations are wrapped is not in the model: see EC2Wrapped.
//
//   rest-xml (Amazon S3, CloudFront): URI members by their name lowered (S3's Bucket is bucketName), header and
//   query string members by their wire name (x-amz-acl, list-type), the sub-resource of the request URI as a
//   key with an empty value (tagging: ""), the client's Host header, and an XML payload under its element name
//   with its members by their XML names, its namespace as xmlns, and XML lists as {Element: item or [items]}.
//   S3 logs PutBucketPolicy's document as bucketPolicy.
//
// A sensitive member is logged as HIDDEN_DUE_TO_SECURITY_REASONS; EC2 logs <sensitiveDataRemoved> instead.

// Redacted is what CloudTrail logs in place of a sensitive member.
const Redacted = "HIDDEN_DUE_TO_SECURITY_REASONS"

// RedactedEC2 is what EC2 logs in place of a sensitive member (a key pair's keyMaterial, a launch template's
// UserData).
const RedactedEC2 = "<sensitiveDataRemoved>"

type mode int

const (
	modeJSON       mode = iota // json, rest-json, query
	modeEC2                    // ec2, original operations, request
	modeEC2Plain               // ec2, original operations: a list logged as a plain array (a TagSpecification's tags)
	modeEC2Out                 // ec2, original operations, response
	modeEC2Wire                // ec2, wrapped operations, request
	modeEC2WireOut             // ec2, wrapped operations, response
	modeXML                    // rest-xml body
)

// ec2WrapOverride lists the operations where the heuristic in EC2Wrapped is wrong, as SimpleEvents' captured
// EC2 and VPC coverage runs logged them (true: wrapped in <Operation>Request).
var ec2WrapOverride = map[string]bool{
	"AssignIpv6Addresses":              true,
	"AssociateSubnetCidrBlock":         true,
	"AssociateVpcCidrBlock":            true,
	"DescribeHosts":                    true,
	"DescribeSpotFleetRequests":        true,
	"DescribeVpcClassicLinkDnsSupport": true,
	"DisassociateSubnetCidrBlock":      true,
	"DisassociateVpcCidrBlock":         true,
	"UnassignIpv6Addresses":            true,
	"CreateVpnConnectionRoute":         false,
	"DeleteVpnConnectionRoute":         false,
	"DisableVgwRoutePropagation":       false,
	"EnableVgwRoutePropagation":        false,
}

// ec2ListNames are the members of original EC2 operations that CloudTrail logs under the original API's own XML
// name, which the model does not carry (InstanceIds is instancesSet, not instanceIdSet). Every entry is a key of
// SimpleEvents' captured EC2 and VPC coverage runs; members not listed get the Set rule in key.
var ec2ListNames = map[string]string{
	"AssignPrivateIpAddressesRequest.Ipv4Prefixes":                                   "ipv4Prefixes",
	"AssignPrivateIpAddressesRequest.PrivateIpAddresses":                             "privateIpAddressesSet",
	"AttachClassicLinkVpcRequest.Groups":                                             "groupSet",
	"CreateDhcpOptionsRequest.DhcpConfigurations":                                    "dhcpConfigurationSet",
	"CreateNetworkInterfaceRequest.Groups":                                           "groupSet",
	"CreateNetworkInterfaceRequest.PrivateIpAddresses":                               "privateIpAddressesSet",
	"CreateTagsRequest.Resources":                                                    "resourcesSet",
	"DeleteTagsRequest.Resources":                                                    "resourcesSet",
	"DeleteTagsRequest.Tags":                                                         "tagSet",
	"DescribeAddressesRequest.AllocationIds":                                         "allocationIdsSet",
	"DescribeAddressesRequest.PublicIps":                                             "publicIpsSet",
	"DescribeAvailabilityZonesRequest.ZoneIds":                                       "availabilityZoneIdSet",
	"DescribeAvailabilityZonesRequest.ZoneNames":                                     "availabilityZoneSet",
	"DescribeBundleTasksRequest.BundleIds":                                           "bundlesSet",
	"DescribeClassicLinkInstancesRequest.InstanceIds":                                "instancesSet",
	"DescribeConversionTasksRequest.ConversionTaskIds":                               "conversionTaskIdSet",
	"DescribeCustomerGatewaysRequest.CustomerGatewayIds":                             "customerGatewaySet",
	"DescribeDhcpOptionsRequest.DhcpOptionsIds":                                      "dhcpOptionsSet",
	"DescribeExportTasksRequest.ExportTaskIds":                                       "exportTaskIdSet",
	"DescribeImagesRequest.ImageIds":                                                 "imagesSet",
	"DescribeImagesRequest.Owners":                                                   "ownersSet",
	"DescribeInstanceStatusRequest.InstanceIds":                                      "instancesSet",
	"DescribeInstancesRequest.InstanceIds":                                           "instancesSet",
	"DescribeInternetGatewaysRequest.InternetGatewayIds":                             "internetGatewayIdSet",
	"DescribeKeyPairsRequest.KeyNames":                                               "keySet",
	"DescribeNetworkInterfacesRequest.Filters":                                       "filterSet",
	"DescribePlacementGroupsRequest.GroupIds":                                        "placementGroupIdSet",
	"DescribePlacementGroupsRequest.GroupNames":                                      "placementGroupSet",
	"DescribeRegionsRequest.RegionNames":                                             "regionSet",
	"DescribeReservedInstancesModificationsRequest.ReservedInstancesModificationIds": "reservedInstancesModificationSet",
	"DescribeReservedInstancesOfferingsRequest.ReservedInstancesOfferingIds":         "reservedInstancesOfferingsSet",
	"DescribeReservedInstancesRequest.ReservedInstancesIds":                          "reservedInstancesSet",
	"DescribeSecurityGroupsRequest.GroupIds":                                         "securityGroupIdSet",
	"DescribeSecurityGroupsRequest.GroupNames":                                       "securityGroupSet",
	"DescribeSnapshotsRequest.OwnerIds":                                              "ownersSet",
	"DescribeSnapshotsRequest.RestorableByUserIds":                                   "sharedUsersSet",
	"DescribeSnapshotsRequest.SnapshotIds":                                           "snapshotSet",
	"DescribeSubnetsRequest.SubnetIds":                                               "subnetSet",
	"DescribeVolumeStatusRequest.VolumeIds":                                          "volumeSet",
	"DescribeVolumesRequest.VolumeIds":                                               "volumeSet",
	"DescribeVpcClassicLinkRequest.VpcIds":                                           "vpcSet",
	"DescribeVpcsRequest.VpcIds":                                                     "vpcSet",
	"DescribeVpnConnectionsRequest.VpnConnectionIds":                                 "vpnConnectionSet",
	"DescribeVpnGatewaysRequest.VpnGatewayIds":                                       "vpnGatewaySet",
	"ModifyInstanceAttributeRequest.Groups":                                          "groupSet",
	"ModifyNetworkInterfaceAttributeRequest.Groups":                                  "groupSet",
	"MonitorInstancesRequest.InstanceIds":                                            "instancesSet",
	"RebootInstancesRequest.InstanceIds":                                             "instancesSet",
	"RevokeSecurityGroupEgressRequest.SecurityGroupRuleIds":                          "securityGroupRuleIds",
	"RevokeSecurityGroupIngressRequest.SecurityGroupRuleIds":                         "securityGroupRuleIds",
	"RunInstancesRequest.BlockDeviceMappings":                                        "blockDeviceMapping",
	"StartInstancesRequest.InstanceIds":                                              "instancesSet",
	"StopInstancesRequest.InstanceIds":                                               "instancesSet",
	"TerminateInstancesRequest.InstanceIds":                                          "instancesSet",
	"UnassignPrivateIpAddressesRequest.Ipv4Prefixes":                                 "ipv4Prefixes",
	"UnassignPrivateIpAddressesRequest.PrivateIpAddresses":                           "privateIpAddressesSet",
	"UnmonitorInstancesRequest.InstanceIds":                                          "instancesSet",
}

// ec2PlainLists are the list members of the original EC2 API that CloudTrail logs as a plain array, under this
// key: a TagSpecification's tags.
var ec2PlainLists = map[string]string{"TagSpecification.Tags": "tags"}

// s3Renames are the S3 members CloudTrail logs under a name the protocol rules do not give.
var s3Renames = map[string]string{"Bucket": "bucketName"}

// s3PolicyOps log their JSON policy document, the request body, as bucketPolicy.
var s3PolicyOps = map[string]bool{"PutBucketPolicy": true}

// unwrapResponse names the services whose responses log the members of the output's single structure at the
// top: RDS logs CreateDBInstance's DBInstance members, not {"dBInstance": {...}}.
var unwrapResponse = map[string]bool{"rds": true}

// EC2Wrapped reports whether CloudTrail logs an EC2 operation's request wrapped in <Operation>Request (and its
// response in <Operation>Response). The model does not say: operations of the original EC2 API give their
// members lower-case locationNames (dryRun), newer ones do not, and ec2WrapOverride corrects the few that
// break that pattern.
func (m *Model) EC2Wrapped(op string) bool {
	if v, ok := ec2WrapOverride[op]; ok {
		return v
	}
	o, ok := m.Operations[op]
	if !ok || o.Input == "" {
		return false
	}
	for _, mem := range m.Shapes[o.Input].Members {
		if r, _ := utf8.DecodeRuneInString(mem.LocationName); mem.LocationName != "" && unicode.IsLower(r) {
			return false
		}
	}
	return true
}

// top is how the top level of a request (output false) or response is keyed, and the wrapper it sits in ("" for
// none).
func (m *Model) top(op string, output bool) (mode, string) {
	switch m.Protocol {
	case "ec2":
		wrapped := m.EC2Wrapped(op)
		switch {
		case wrapped && output:
			return modeEC2WireOut, op + "Response"
		case wrapped:
			return modeEC2Wire, op + "Request"
		case output:
			return modeEC2Out, ""
		}
		return modeEC2, ""
	case "rest-xml":
		return modeXML, ""
	}
	return modeJSON, ""
}

// unwrapped is the structure a response's members are logged from: the output itself, or for a service in
// unwrapResponse whose output is a single structure, that structure.
func (m *Model) unwrapped(sh Shape) (Shape, string, bool) {
	if !unwrapResponse[m.Service] || len(sh.Members) != 1 {
		return sh, "", false
	}
	for name, mem := range sh.Members {
		if inner, ok := m.Shapes[mem.Shape]; ok && inner.Type == "structure" {
			return inner, name, true
		}
	}
	return sh, "", false
}

func lowerFirst(s string) string {
	r, n := utf8.DecodeRuneInString(s)
	if n == 0 {
		return s
	}
	return string(unicode.ToLower(r)) + s[n:]
}

func upperFirst(s string) string {
	r, n := utf8.DecodeRuneInString(s)
	if n == 0 {
		return s
	}
	return string(unicode.ToUpper(r)) + s[n:]
}

// key is the name CloudTrail logs member name of structure parent under, and the mode of its value.
func (m *Model) key(md mode, parent, name string, mem Member) (string, mode) {
	switch md {
	case modeEC2, modeEC2Plain:
		if k, ok := ec2PlainLists[parent+"."+name]; ok {
			return k, modeEC2Plain
		}
		if k, ok := ec2ListNames[parent+"."+name]; ok {
			return k, modeEC2
		}
		// A list whose locationName is its query name (InstanceId, Filter) is logged under that name followed
		// by Set (filterSet, tagSet); a lower-case locationName (ipRanges, groups) already is the XML name.
		if r, _ := utf8.DecodeRuneInString(mem.LocationName); unicode.IsUpper(r) && m.Shapes[mem.Shape].Type == "list" {
			return lowerFirst(mem.LocationName) + "Set", modeEC2
		}
		return lowerFirst(firstNonEmpty(mem.LocationName, name)), modeEC2
	case modeEC2Out, modeEC2WireOut:
		return firstNonEmpty(mem.LocationName, lowerFirst(name)), md
	case modeEC2Wire:
		return firstNonEmpty(mem.QueryName, upperFirst(mem.LocationName), name), md
	case modeXML:
		return firstNonEmpty(mem.LocationName, name), md
	}
	return lowerFirst(name), md
}

// keys maps every member of a structure to its CloudTrail key.
func (m *Model) keys(md mode, parent string, sh Shape) map[string]string {
	out := map[string]string{}
	for _, name := range sortedMembers(sh) {
		k, _ := m.key(md, parent, name, sh.Members[name])
		out[k] = name
	}
	return out
}

func firstNonEmpty(s ...string) string {
	for _, v := range s {
		if v != "" {
			return v
		}
	}
	return ""
}

func (m *Model) redacted() string {
	if m.Protocol == "ec2" {
		return RedactedEC2
	}
	return Redacted
}

// Request returns the requestParameters CloudTrail logs for a call of operation with the given values. values
// is keyed by the API's member names (KeyId) or by the names CloudTrail logs (keyId), nested the same way:
// a structure is a map[string]any, a list any slice, a map a map[string]any. A key the model does not have, a
// value of the wrong kind or a string outside the member's enum is an error. Sensitive members are redacted.
func Request(service, operation string, values map[string]any) (map[string]any, error) {
	m, err := Load(service)
	if err != nil {
		return nil, err
	}
	return m.Request(operation, values)
}

// Response returns the responseElements CloudTrail logs for operation's output, by the same rules as Request.
func Response(service, operation string, values map[string]any) (map[string]any, error) {
	m, err := Load(service)
	if err != nil {
		return nil, err
	}
	return m.Response(operation, values)
}

// Request is the package-level Request for a loaded model.
func (m *Model) Request(operation string, values map[string]any) (map[string]any, error) {
	op, err := m.op(operation)
	if err != nil {
		return nil, err
	}
	b := &builder{m: m, where: m.Service + " " + operation + " request"}
	return b.top(operation, op, op.Input, false, values)
}

// Response is the package-level Response for a loaded model.
func (m *Model) Response(operation string, values map[string]any) (map[string]any, error) {
	op, err := m.op(operation)
	if err != nil {
		return nil, err
	}
	b := &builder{m: m, where: m.Service + " " + operation + " response"}
	return b.top(operation, op, op.Output, true, values)
}

type builder struct {
	m     *Model
	where string
}

func (b *builder) errf(path, format string, a ...any) error {
	if path == "" {
		path = "(top)"
	}
	return fmt.Errorf("ctmodel: %s: %s: %s", b.where, path, fmt.Sprintf(format, a...))
}

// extras are the keys a protocol logs that are no member of the model: S3's Host header, EC2's requestId and
// the _return an original EC2 operation logs whether or not its model has Return.
func (m *Model) extras(output bool) []string {
	switch {
	case m.Protocol == "rest-xml" && !output:
		return []string{"Host"}
	case m.Protocol == "ec2" && output:
		return []string{"requestId", "_return"}
	}
	return nil
}

func (b *builder) top(opName string, op Operation, shapeName string, output bool, values map[string]any) (map[string]any, error) {
	m := b.m
	md, wrapper := m.top(opName, output)
	sh := Shape{Type: "structure"}
	if shapeName != "" {
		var err error
		if sh, err = m.shape(shapeName); err != nil {
			return nil, err
		}
	}
	var out map[string]any
	var err error
	switch {
	case md == modeXML:
		out, err = b.restXML(opName, op, sh, output, values)
	case output && md == modeJSON:
		inner, name, ok := m.unwrapped(sh)
		if !ok {
			out, err = b.structure(sh, md, shapeName, values, "", nil)
			break
		}
		out, err = b.structure(inner, md, sh.Members[name].Shape, values, "", nil)
	default:
		out, err = b.structure(sh, md, shapeName, values, "", m.extras(output))
	}
	if err != nil {
		return nil, err
	}
	if md == modeEC2Out {
		if v, ok := out["return"]; ok {
			delete(out, "return")
			out["_return"] = v
		}
	}
	if wrapper == "" {
		return out, nil
	}
	if output {
		if _, version, ok := strings.Cut(m.Model, "/"); ok {
			out["xmlns"] = "http://ec2.amazonaws.com/doc/" + version + "/"
		}
	}
	return map[string]any{wrapper: out}, nil
}

// restXML builds the top level of a rest-xml request or response.
func (b *builder) restXML(opName string, op Operation, sh Shape, output bool, values map[string]any) (map[string]any, error) {
	keys := map[string]string{}  // CloudTrail key -> member
	grant := map[string]string{} // API member name or x-amz-grant header -> header name (requests only)
	grantWires := map[string]bool{}
	for _, name := range sortedMembers(sh) {
		mem := sh.Members[name]
		if !output && isS3GrantHeader(mem) {
			grant[name], grant[mem.LocationName] = mem.LocationName, mem.LocationName
			grantWires[mem.LocationName] = true
			continue
		}
		keys[b.m.restXMLKey(opName, sh, name)] = name
	}
	// S3 grant headers are logged under accessControlList, keyed by the header wire names; values keep the
	// header's uri= or id= form. Accept them at the top level by member or wire name, or already nested.
	rest := values
	var acl map[string]any
	if !output && len(grantWires) > 0 {
		rest = make(map[string]any, len(values))
		for k, v := range values {
			switch wire, ok := grant[k]; {
			case ok:
				s, isStr := v.(string)
				if !isStr || !grantValue(s) {
					return nil, b.errf(k, "want a grant string uri=... or id=..., got %T", v)
				}
				if acl == nil {
					acl = map[string]any{}
				}
				if _, dup := acl[wire]; dup {
					return nil, fmt.Errorf("ctmodel: member %s given twice (accessControlList and %s)", wire, k)
				}
				acl[wire] = v
			case k == "accessControlList":
				obj, ok := v.(map[string]any)
				if !ok {
					return nil, b.errf(k, "want an object for structure accessControlList, got %T", v)
				}
				if acl == nil {
					acl = map[string]any{}
				}
				for _, hk := range sortedKeys(obj) {
					if !grantWires[hk] {
						return nil, b.errf(join(k, hk), "unknown key")
					}
					s, isStr := obj[hk].(string)
					if !isStr || !grantValue(s) {
						return nil, b.errf(join(k, hk), "want a grant string uri=... or id=..., got %T", obj[hk])
					}
					if _, dup := acl[hk]; dup {
						return nil, fmt.Errorf("ctmodel: member %s given twice (accessControlList and %s)", hk, hk)
					}
					acl[hk] = obj[hk]
				}
			default:
				rest[k] = v
			}
		}
	}
	out := map[string]any{}
	err := eachValue(rest, keys, sh, b.m.extras(output), func(k, name string, v any) error {
		if name == "" { // an extra key (Host)
			out[k] = v
			return nil
		}
		mem := sh.Members[name]
		val, err := b.value(mem, modeXML, v, k)
		if err != nil {
			return err
		}
		if obj, ok := val.(map[string]any); ok && name == sh.Payload && mem.XMLNamespace != "" {
			obj["xmlns"] = mem.XMLNamespace
		}
		out[k] = val
		return nil
	}, func(k string) error { return b.errf(k, "unknown key") })
	if err != nil {
		return nil, err
	}
	if len(acl) > 0 {
		out["accessControlList"] = acl
	}
	if !output {
		for k, v := range subresources(op.URI) {
			if _, ok := out[k]; !ok {
				out[k] = v
			}
		}
	}
	return out, nil
}

// isS3GrantHeader reports whether mem is one of S3's x-amz-grant-* request headers, which CloudTrail logs
// nested under accessControlList.
func isS3GrantHeader(mem Member) bool {
	return mem.Location == "header" && strings.HasPrefix(mem.LocationName, "x-amz-grant-")
}

// grantValue reports whether s is in the form CloudTrail logs a grant header value: uri=... or id=....
func grantValue(s string) bool {
	return strings.HasPrefix(s, "uri=") || strings.HasPrefix(s, "id=")
}

// restXMLKey is the CloudTrail key of a top-level rest-xml member.
func (m *Model) restXMLKey(opName string, sh Shape, name string) string {
	mem := sh.Members[name]
	switch {
	case mem.Location == "uri":
		if r, ok := s3Renames[name]; ok && m.Service == "s3" {
			return r
		}
		return lowerFirst(name)
	case mem.Location == "header" || mem.Location == "querystring":
		return firstNonEmpty(mem.LocationName, name)
	case mem.Location == "headers":
		return lowerFirst(name)
	case name == sh.Payload:
		if m.Service == "s3" && s3PolicyOps[opName] {
			return "bucketPolicy"
		}
		if ps, ok := m.Shapes[mem.Shape]; ok && ps.Type == "structure" {
			return firstNonEmpty(mem.LocationName, ps.LocationName, name)
		}
		return lowerFirst(name)
	}
	return firstNonEmpty(mem.LocationName, name)
}

// subresources are the query parameters fixed in a REST request URI (/{Bucket}?tagging, ?list-type=2), which
// CloudTrail logs as keys: a bare name with an empty value.
func subresources(uri string) map[string]string {
	_, q, ok := strings.Cut(uri, "?")
	if !ok || q == "" {
		return nil
	}
	out := map[string]string{}
	for _, part := range strings.Split(q, "&") {
		k, v, _ := strings.Cut(part, "=")
		if k != "" && !strings.Contains(k, "{") {
			out[k] = v
		}
	}
	return out
}

// eachValue matches the keys of values to members (by member name or by CloudTrail key) and calls fn with the
// CloudTrail key, the member and the value, in sorted key order. An extra key calls fn with no member; a key that
// names nothing calls unknown.
func eachValue(values map[string]any, keys map[string]string, sh Shape, extras []string, fn func(k, member string, v any) error, unknown func(k string) error) error {
	byMember := map[string]string{}
	for k, name := range keys {
		byMember[name] = k
	}
	seen := map[string]string{}
	for _, k := range sortedKeys(values) {
		ctKey, member := "", ""
		if name, ok := keys[k]; ok {
			ctKey, member = k, name
		} else if _, ok := sh.Members[k]; ok {
			ctKey, member = byMember[k], k
		} else if slices.Contains(extras, k) {
			if err := fn(k, "", values[k]); err != nil {
				return err
			}
			continue
		} else {
			if err := unknown(k); err != nil {
				return err
			}
			continue
		}
		if prev, dup := seen[member]; dup {
			return fmt.Errorf("ctmodel: member %s given twice (%s and %s)", member, prev, k)
		}
		seen[member] = k
		if err := fn(ctKey, member, values[k]); err != nil {
			return err
		}
	}
	return nil
}

// structure builds one structure (shape name shapeName) from values.
func (b *builder) structure(sh Shape, md mode, shapeName string, values map[string]any, path string, extras []string) (map[string]any, error) {
	keys := b.m.keys(md, shapeName, sh)
	out := map[string]any{}
	err := eachValue(values, keys, sh, extras, func(k, name string, v any) error {
		if name == "" {
			out[k] = v
			return nil
		}
		_, child := b.m.key(md, shapeName, name, sh.Members[name])
		val, err := b.value(sh.Members[name], child, v, join(path, k))
		if err != nil {
			return err
		}
		out[k] = val
		return nil
	}, func(k string) error { return b.errf(join(path, k), "unknown key") })
	if err != nil {
		return nil, err
	}
	return out, nil
}

func join(path, k string) string {
	if path == "" {
		return k
	}
	return path + "." + k
}

// value converts one value to the target member's shape.
func (b *builder) value(mem Member, md mode, v any, path string) (any, error) {
	sh, err := b.m.shape(mem.Shape)
	if err != nil {
		return nil, err
	}
	var out any
	switch sh.Type {
	case "structure":
		obj, ok := v.(map[string]any)
		if !ok {
			return nil, b.errf(path, "want an object for structure %s, got %T", mem.Shape, v)
		}
		inner := md
		if md == modeEC2Plain {
			inner = modeEC2
		}
		out, err = b.structure(sh, inner, mem.Shape, obj, path, nil)
	case "list":
		items, ok := asSlice(v)
		if !ok {
			return nil, b.errf(path, "want a list for %s, got %T", mem.Shape, v)
		}
		out, err = b.list(mem, sh, md, items, path)
	case "map":
		obj, ok := asMap(v)
		if !ok {
			return nil, b.errf(path, "want an object for map %s, got %T", mem.Shape, v)
		}
		res := map[string]any{}
		for _, k := range sortedKeys(obj) {
			val, err := b.value(*sh.Value, md, obj[k], path+"."+k)
			if err != nil {
				return nil, err
			}
			res[k] = val
		}
		out = res
	default:
		err = b.scalar(sh, mem.Shape, v, path)
		out = v
	}
	if err != nil {
		return nil, err
	}
	if mem.Sensitive || sh.Sensitive {
		return b.m.redacted(), nil
	}
	return out, nil
}

func isScalar(sh Shape) bool { return sh.Type != "structure" && sh.Type != "list" && sh.Type != "map" }

func (b *builder) list(mem Member, sh Shape, md mode, items []any, path string) (any, error) {
	el := *sh.Member
	elShape, err := b.m.shape(el.Shape)
	if err != nil {
		return nil, err
	}
	scalar := isScalar(elShape)
	vals := make([]any, 0, len(items))
	for i, it := range items {
		v, err := b.value(el, md, it, path+"["+strconv.Itoa(i)+"]")
		if err != nil {
			return nil, err
		}
		switch {
		case md == modeEC2Wire && scalar:
			v = map[string]any{"content": v, "tag": i + 1}
		case md == modeEC2Wire:
			if obj, ok := v.(map[string]any); ok {
				obj["tag"] = i + 1
			}
		case md == modeEC2 && scalar && mem.LocationName != "":
			v = map[string]any{lowerFirst(mem.LocationName): v}
		}
		vals = append(vals, v)
	}
	switch md {
	case modeEC2, modeEC2Out:
		if len(vals) == 0 {
			return map[string]any{}, nil
		}
		return map[string]any{"items": vals}, nil
	case modeEC2WireOut:
		if len(vals) == 0 {
			return "", nil // an empty list in a wrapped EC2 response logs as an empty string (captured: routeTableIdSet)
		}
		return map[string]any{"item": oneOrMany(vals)}, nil
	case modeEC2Wire:
		return oneOrMany(vals), nil
	case modeXML:
		if mem.Flattened || sh.Flattened {
			return oneOrMany(vals), nil
		}
		return map[string]any{firstNonEmpty(el.LocationName, "member"): oneOrMany(vals)}, nil
	}
	return vals, nil
}

// oneOrMany is how XML read back into JSON logs a repeated element: one is the element itself, several an array.
func oneOrMany(vals []any) any {
	if len(vals) == 1 {
		return vals[0]
	}
	return vals
}

func (b *builder) scalar(sh Shape, name string, v any, path string) error {
	ok := false
	switch sh.Type {
	case "string", "blob":
		_, ok = v.(string)
	case "boolean":
		_, ok = v.(bool)
	case "timestamp":
		_, isStr := v.(string)
		ok = isStr || isNumber(v)
	default: // integer, long, float, double, bigInteger, bigDecimal
		ok = isNumber(v)
	}
	if !ok {
		return b.errf(path, "want a %s for %s, got %T", sh.Type, name, v)
	}
	if s, isStr := v.(string); isStr && len(sh.Enum) > 0 && !enumValue(sh.Enum, s, b.m.Protocol == "ec2") {
		return b.errf(path, "%q is not a value of %s (%s)", s, name, strings.Join(sh.Enum, ", "))
	}
	return nil
}

// enumValue reports whether s is a value of enum. EC2 logs enum values in the wire's case, which can differ
// from the model's spelling only in case (a captured VpcEndpoint state is "pending", the model's enum "Pending"),
// so EC2 compares enums without case.
func enumValue(enum []string, s string, foldCase bool) bool {
	if slices.Contains(enum, s) {
		return true
	}
	if !foldCase {
		return false
	}
	for _, e := range enum {
		if strings.EqualFold(e, s) {
			return true
		}
	}
	return false
}

func isNumber(v any) bool {
	switch v.(type) {
	case int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64, float32, float64, json.Number:
		return true
	}
	return false
}

func asSlice(v any) ([]any, bool) {
	if s, ok := v.([]any); ok {
		return s, true
	}
	rv := reflect.ValueOf(v)
	if !rv.IsValid() || rv.Kind() != reflect.Slice {
		return nil, false
	}
	out := make([]any, rv.Len())
	for i := range out {
		out[i] = rv.Index(i).Interface()
	}
	return out, true
}

func asMap(v any) (map[string]any, bool) {
	switch m := v.(type) {
	case map[string]any:
		return m, true
	case map[string]string:
		out := make(map[string]any, len(m))
		for k, s := range m {
			out[k] = s
		}
		return out, true
	}
	return nil, false
}

func sortedKeys(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
