package ctmodel

import "testing"

// These representative operations cover service models needed to build CloudTrail-shaped requests. This test
// validates API-model serialization only; it does not claim that the service's CloudTrail output was captured.
func TestRequestShapeForAdditionalServices(t *testing.T) {
	cases := []struct {
		service, operation, member, wire string
		value                            any
	}{
		{"elbv2", "CreateListener", "LoadBalancerArn", "loadBalancerArn", "arn:aws:elasticloadbalancing:us-east-1:111111111111:loadbalancer/app/codex-shape/0000000000000000"},
		{"elbv2", "CreateLoadBalancer", "Name", "name", "codex-shape-lb"},
		{"elbv2", "DeleteListener", "ListenerArn", "listenerArn", "arn:aws:elasticloadbalancing:us-east-1:111111111111:listener/app/codex-shape/0000000000000000/0000000000000000"},
		{"elbv2", "ModifyListener", "ListenerArn", "listenerArn", "arn:aws:elasticloadbalancing:us-east-1:111111111111:listener/app/codex-shape/0000000000000000/0000000000000000"},
		{"elbv2", "ModifyLoadBalancerAttributes", "LoadBalancerArn", "loadBalancerArn", "arn:aws:elasticloadbalancing:us-east-1:111111111111:loadbalancer/app/codex-shape/0000000000000000"},
		{"elbv2", "SetSubnets", "LoadBalancerArn", "loadBalancerArn", "arn:aws:elasticloadbalancing:us-east-1:111111111111:loadbalancer/app/codex-shape/0000000000000000"},
		{"elb", "CreateLoadBalancer", "LoadBalancerName", "loadBalancerName", "codex-shape-classic-lb"},
		{"elb", "ConfigureHealthCheck", "LoadBalancerName", "loadBalancerName", "codex-shape-classic-lb"},
		{"codebuild", "CreateProject", "name", "name", "codex-shape-project"},
		{"codebuild", "CreateReportGroup", "name", "name", "codex-shape-reports"},
		{"codebuild", "CreateWebhook", "projectName", "projectName", "codex-shape-project"},
		{"codebuild", "UpdateProject", "name", "name", "codex-shape-project"},
		{"codebuild", "UpdateProjectVisibility", "projectArn", "projectArn", "arn:aws:codebuild:us-east-1:111111111111:project/codex-shape-project"},
		{"codebuild", "UpdateReportGroup", "arn", "arn", "arn:aws:codebuild:us-east-1:111111111111:report-group/codex-shape-reports"},
		{"codebuild", "UpdateWebhook", "projectName", "projectName", "codex-shape-project"},
		{"cloudfront", "CreateDistribution", "DistributionConfig", "DistributionConfig", map[string]any{"CallerReference": "codex-shape-1", "Enabled": true}},
		{"cloudfront", "CreateDistributionWithTags", "DistributionConfigWithTags", "DistributionConfigWithTags", map[string]any{"DistributionConfig": map[string]any{"CallerReference": "codex-shape-2", "Enabled": true}, "Tags": map[string]any{"Items": []any{}}}},
		{"cloudfront", "UpdateDistribution", "Id", "id", "E0000000000000"},
		{"wafv2", "CreateWebACL", "Name", "name", "codex-shape-acl"},
		{"wafv2", "DeleteLoggingConfiguration", "ResourceArn", "resourceArn", "arn:aws:wafv2:us-east-1:111111111111:regional/webacl/codex-shape/00000000-0000-0000-0000-000000000000"},
		{"wafv2", "DisassociateWebACL", "ResourceArn", "resourceArn", "arn:aws:ec2:us-east-1:111111111111:vpc/vpc-00000000000000000"},
		{"wafv2", "UpdateWebACL", "Name", "name", "codex-shape-acl"},
		{"waf", "CreateWebACL", "Name", "name", "codex-shape-classic-acl"},
		{"waf-regional", "CreateWebACL", "Name", "name", "codex-shape-regional-acl"},
		{"autoscaling", "CreateAutoScalingGroup", "AutoScalingGroupName", "autoScalingGroupName", "codex-shape-group"},
		{"autoscaling", "CreateLaunchConfiguration", "LaunchConfigurationName", "launchConfigurationName", "codex-shape-launch"},
		{"autoscaling", "UpdateAutoScalingGroup", "AutoScalingGroupName", "autoScalingGroupName", "codex-shape-group"},
		{"redshift", "CreateCluster", "ClusterIdentifier", "clusterIdentifier", "codex-shape-cluster"},
		{"redshift", "DisableLogging", "ClusterIdentifier", "clusterIdentifier", "codex-shape-cluster"},
		{"redshift", "ModifyCluster", "ClusterIdentifier", "clusterIdentifier", "codex-shape-cluster"},
		{"apigateway", "CreateRestApi", "name", "name", "codex-shape-api"},
		{"apigateway", "UpdateRestApi", "restApiId", "restApiId", "0000000000"},
		{"apigateway", "UpdateStage", "stageName", "stageName", "codex-shape-stage"},
		{"dms", "CreateEndpoint", "EndpointIdentifier", "endpointIdentifier", "codex-shape-endpoint"},
		{"dms", "CreateReplicationInstance", "ReplicationInstanceIdentifier", "replicationInstanceIdentifier", "codex-shape-replication"},
		{"dms", "ModifyEndpoint", "EndpointArn", "endpointArn", "arn:aws:dms:us-east-1:111111111111:endpoint:00000000-0000-0000-0000-000000000000"},
		{"dms", "ModifyReplicationInstance", "ReplicationInstanceArn", "replicationInstanceArn", "arn:aws:dms:us-east-1:111111111111:rep:00000000-0000-0000-0000-000000000000"},
	}
	for _, tc := range cases {
		t.Run(tc.service+"/"+tc.operation, func(t *testing.T) {
			got, err := Request(tc.service, tc.operation, map[string]any{tc.member: tc.value})
			if err != nil {
				t.Fatal(err)
			}
			if _, ok := got[tc.wire]; !ok {
				t.Fatalf("CloudTrail request lacks modeled member %q: %#v", tc.wire, got)
			}
		})
	}
}
