package main

import "strings"

const (
	usecase = "private-aws-access"

	typeInterface = "Interface"
	typeGateway   = "Gateway"

	// gatewayService は、gateway 型の endpoint の service。
	gatewayService = "s3"
	// gatewayAddress は、fixture の plan の中の、gateway 型の endpoint の address。
	gatewayAddress = "module.private_aws_access.module.gateway_endpoint[0].aws_vpc_endpoint.s3"

	// fixture（usecases/private-aws-access/tests/integration/replica）の output の名前。
	outVPC        = "vpc_id"
	outSubnetA    = "subnet_a_id"
	outSubnetC    = "subnet_c_id"
	outRouteTable = "route_table_id"
	outAppGroup   = "consumer_app_security_group_id"
	outBatchGroup = "consumer_batch_security_group_id"
	outTopicName  = "notify_topic_name"
	// usecase に渡さない、予備の subnet と Route Table。
	outSubnetSpare     = "subnet_spare_id"
	outRouteTableSpare = "route_table_spare_id"
)

// interfaceService は、interface 型の endpoint の service と、それを置く機能と、endpoint policy が許す Action。
type interfaceService struct {
	Name       string
	Capability string
	Actions    []string
}

// interfaceServices は、usecase が置く interface 型の endpoint の表を返します。正本は usecase の
// internal/interface-endpoints/main.tf の capabilities で、Policy Test の宣言（conftest/plan/decl.json）と同じ中身。
func interfaceServices() []interfaceService {
	pull := []string{"ecr:BatchCheckLayerAvailability", "ecr:BatchGetImage", "ecr:GetAuthorizationToken", "ecr:GetDownloadUrlForLayer"}

	return []interfaceService{
		{Name: "ecr.api", Capability: "image_pull", Actions: pull},
		{Name: "ecr.dkr", Capability: "image_pull", Actions: pull},
		{Name: "logs", Capability: "log_write", Actions: []string{"logs:CreateLogStream", "logs:PutLogEvents"}},
		{Name: "secretsmanager", Capability: "secret_read", Actions: []string{"secretsmanager:GetSecretValue"}},
	}
}

// capability は、機能の endpoint の Security Group の ID を返す fixture の output と、その機能を使う消費者の役の
// Security Group の ID を返す output。
type capability struct {
	GroupOutput string
	Consumers   []string
}

// capabilities は、fixture の ingress_from（app は3つの機能、batch は image_pull と log_write）から決まる、機能ごとの表を返します。
func capabilities() map[string]capability {
	return map[string]capability{
		"image_pull":  {GroupOutput: "endpoint_image_pull_security_group_id", Consumers: []string{outAppGroup, outBatchGroup}},
		"log_write":   {GroupOutput: "endpoint_log_write_security_group_id", Consumers: []string{outAppGroup, outBatchGroup}},
		"secret_read": {GroupOutput: "endpoint_secret_read_security_group_id", Consumers: []string{outAppGroup}},
	}
}

// serviceName は、region の service の endpoint service の名前を返します。
func serviceName(region, service string) string {
	return "com.amazonaws." + region + "." + service
}

// alarmName は、複製の project が run のときの、interface 型の service の endpoint の alarm の名前を返します。
func alarmName(run, service string) string {
	return run + "-sandbox-vpce-" + strings.ReplaceAll(service, ".", "-") + "-packets-dropped"
}

// interfaceAddress は、fixture の plan の中の、interface 型の service の endpoint の address を返します。
func interfaceAddress(service string) string {
	return `module.private_aws_access.module.interface_endpoints.aws_vpc_endpoint.this["` + service + `"]`
}

// layerObjectsARN は、ECR が image の layer を置く AWS 所有の Bucket の object の ARN を返します。
func layerObjectsARN(partition, region string) string {
	return "arn:" + partition + ":s3:::prod-" + region + "-starport-layer-bucket/*"
}
