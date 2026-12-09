package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica/replicatest"
)

// 合成の値。アカウント ID は 111111111111 だけを使う。
const (
	work         = "/work"
	fixtureDir   = "/repo/usecases/private-aws-access/tests/integration/replica"
	dataDir      = work + "/replica"
	statePath    = work + "/replica.tfstate"
	region       = "ap-northeast-1"
	account      = "111111111111"
	thisRun      = "itpa1a2b3c"
	pastRun      = "itpa9z8y7x"
	residentName = "tabp"

	vpcID        = "vpc-0a000000000000001"
	otherVPC     = "vpc-0a000000000000002"
	subnetA      = "subnet-0a000000000000001"
	subnetC      = "subnet-0a000000000000002"
	subnetSpare  = "subnet-0a000000000000003"
	spareZone    = "ap-northeast-1d"
	routeTable   = "rtb-0a000000000000001"
	routeSpare   = "rtb-0a000000000000002"
	mainRoute    = "rtb-0d000000000000001"
	appSG        = "sg-0a000000000000001"
	batchSG      = "sg-0a000000000000002"
	imagePullSG  = "sg-0b000000000000001"
	logWriteSG   = "sg-0b000000000000002"
	secretReadSG = "sg-0b000000000000003"
	defaultSG    = "sg-0d000000000000001"

	topicName = thisRun + "-sandbox-vpce-notify"
	topicARN  = "arn:aws:sns:ap-northeast-1:111111111111:" + topicName
	layerARN  = "arn:aws:s3:::prod-ap-northeast-1-starport-layer-bucket/*"

	tail       = " --region ap-northeast-1 --output json"
	kEndpoints = "ec2 describe-vpc-endpoints --filters Name=vpc-id,Values=" + vpcID + tail
	kCaller    = "sts get-caller-identity" + tail
	kDefaultSG = "ec2 describe-security-groups --filters Name=vpc-id,Values=" + vpcID + " Name=group-name,Values=default" + tail
	kMainRoute = "ec2 describe-route-tables --filters Name=vpc-id,Values=" + vpcID + " Name=association.main,Values=true" + tail

	kSpareSubnet = "ec2 describe-subnets --filters Name=vpc-id,Values=" + vpcID + " Name=subnet-id,Values=" + subnetSpare + tail
	kSpareRoute  = "ec2 describe-route-tables --filters Name=vpc-id,Values=" + vpcID + " Name=route-table-id,Values=" + routeSpare + tail
	logsService  = "com.amazonaws.ap-northeast-1.logs"
	kLogsService = "ec2 describe-vpc-endpoint-services --service-names " + logsService + tail
)

// endpointIDs は、service ごとの endpoint の ID。
var endpointIDs = map[string]string{
	"ecr.api": "vpce-0a000000000000001", "ecr.dkr": "vpce-0a000000000000002", "logs": "vpce-0a000000000000003",
	"secretsmanager": "vpce-0a000000000000004", "s3": "vpce-0a000000000000005",
}

// groupOf は、interface 型の service の機能の Security Group。
var groupOf = map[string]string{"ecr.api": imagePullSG, "ecr.dkr": imagePullSG, "logs": logWriteSG, "secretsmanager": secretReadSG}

const declJSON = `{"usecase":"private-aws-access","name_prefix":"itpa","project_max_length":16,"fixture_vars":[],
"kinds":{
"vpc":{"id_outputs":["vpc_id"],"delete":"none"},
"subnet":{"id_outputs":["subnet_a_id","subnet_c_id","subnet_spare_id"],"delete":"none"},
"route-table":{"id_outputs":["route_table_id","route_table_spare_id"],"delete":"none"},
"security-group":{"id_outputs":["consumer_app_security_group_id","consumer_batch_security_group_id","endpoint_image_pull_security_group_id",
"endpoint_log_write_security_group_id","endpoint_secret_read_security_group_id"],"delete":"none"},
"vpc-endpoint":{"count":5,"delete":"none"},
"sns-topic":{"names":[{"name":"sandbox-vpce-notify","output":"notify_topic_name"}],"delete":"none"},
"metric-alarm":{"names_output":"alarm_names","names":[{"name":"sandbox-vpce-ecr-api-packets-dropped"},{"name":"sandbox-vpce-ecr-dkr-packets-dropped"},
{"name":"sandbox-vpce-logs-packets-dropped"},{"name":"sandbox-vpce-secretsmanager-packets-dropped"}],"delete":"none"}},
"residue":[],
"probes":["endpoints","policy","alarm","deny","oob-inject","oob-plan","oob-restore","oob-verify"],
"destroy":["clean"]}`

func toJSON(t *testing.T, v any) string {
	t.Helper()

	raw, err := json.Marshal(v)
	require.NoError(t, err)

	return string(raw)
}

// bodyMark は、偽の応答の本文（公開の行に写さない欄）にだけ置く目印。
const bodyMark = "zzbodyonly"

// forbidden は、公開の面に出てはならない合成の値。
var forbidden = []string{
	account, thisRun, pastRun, "itpa", "vpc-0", "subnet-0", "rtb-0", "sg-0", "vpce-0", "eni-", "sgr-", "arn:", "tabp-", "/work", "/repo", "://", bodyMark,
}

func assertPublic(t *testing.T, out string) {
	t.Helper()

	replicatest.AssertPublic(t, out, forbidden...)
}

func alarmNames() []string {
	return []string{
		thisRun + "-sandbox-vpce-ecr-api-packets-dropped", thisRun + "-sandbox-vpce-ecr-dkr-packets-dropped",
		thisRun + "-sandbox-vpce-logs-packets-dropped", thisRun + "-sandbox-vpce-secretsmanager-packets-dropped",
	}
}

func kAlarms() string {
	return "cloudwatch describe-alarms --alarm-names " + strings.Join(alarmNames(), " ") + " --alarm-types MetricAlarm" + tail
}

func kRules(group string) string {
	return "ec2 describe-security-group-rules --filters Name=group-id,Values=" + group + tail
}

// testRecord は、宣言の順の記録。
func testRecord() replica.Record {
	return replica.Record{
		Project: thisRun, Region: region,
		Resources: map[string][]string{
			"vpc": {vpcID}, "subnet": {subnetA, subnetC, subnetSpare}, "route-table": {routeTable, routeSpare},
			"security-group": {appSG, batchSG, imagePullSG, logWriteSG, secretReadSG},
			"vpc-endpoint":   {}, "sns-topic": {topicName}, "metric-alarm": alarmNames(),
		},
		Outputs: map[string]string{
			"vpc_id": vpcID, "subnet_a_id": subnetA, "subnet_c_id": subnetC, "route_table_id": routeTable,
			"subnet_spare_id": subnetSpare, "route_table_spare_id": routeSpare,
			"consumer_app_security_group_id": appSG, "consumer_batch_security_group_id": batchSG,
			"endpoint_image_pull_security_group_id": imagePullSG, "endpoint_log_write_security_group_id": logWriteSG,
			"endpoint_secret_read_security_group_id": secretReadSG, "notify_topic_name": topicName,
		},
	}
}

func tags(run, usecase string) []map[string]string {
	return []map[string]string{{"Key": "tabp:run", "Value": run}, {"Key": "tabp:usecase", "Value": usecase}}
}

func spareSubnetItem() map[string]any {
	return map[string]any{
		"SubnetId": subnetSpare, "VpcId": vpcID, "AvailabilityZone": spareZone, "CidrBlock": bodyMark, "Tags": tags(thisRun, "private-aws-access"),
	}
}

func spareRouteItem() map[string]any {
	return map[string]any{"RouteTableId": routeSpare, "VpcId": vpcID, "Associations": []map[string]any{}, "Tags": tags(thisRun, "private-aws-access")}
}

func subnetList(t *testing.T, items ...map[string]any) replicatest.Result {
	t.Helper()

	if items == nil {
		items = []map[string]any{}
	}

	return replicatest.Result{Out: toJSON(t, map[string]any{"Subnets": items})}
}

func routeTableList(t *testing.T, items ...map[string]any) replicatest.Result {
	t.Helper()

	if items == nil {
		items = []map[string]any{}
	}

	return replicatest.Result{Out: toJSON(t, map[string]any{"RouteTables": items})}
}

// serviceDetail は、logs の endpoint service の要素。zones を渡さなければ、AZ は null でなく空の配列。
func serviceDetail(typ string, zones ...string) map[string]any {
	if zones == nil {
		zones = []string{}
	}

	return map[string]any{
		"ServiceName": logsService, "ServiceType": []map[string]string{{"ServiceType": typ}}, "AvailabilityZones": zones,
		"BaseEndpointDnsNames": []string{bodyMark + ".example.invalid"},
	}
}

func serviceList(t *testing.T, details ...map[string]any) replicatest.Result {
	t.Helper()

	if details == nil {
		details = []map[string]any{}
	}

	return replicatest.Result{Out: toJSON(t, map[string]any{"ServiceNames": []string{logsService}, "ServiceDetails": details})}
}

// policyDoc は、service の endpoint の、宣言どおりの PolicyDocument。
func policyDoc(t *testing.T, service string) string {
	t.Helper()

	if service == "s3" {
		return toJSON(t, map[string]any{"Version": "2012-10-17", "Statement": []map[string]any{{
			"Sid": "AllowEcrLayerDownload", "Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": layerARN,
		}}})
	}

	var actions []string

	for _, svc := range interfaceServices() {
		if svc.Name == service {
			actions = svc.Actions
		}
	}

	return toJSON(t, map[string]any{"Version": "2012-10-17", "Statement": []map[string]any{{
		"Sid": "AllowThisAccount", "Effect": "Allow", "Principal": "*", "Action": actions, "Resource": "*",
		"Condition": map[string]any{"StringEquals": map[string]string{"aws:PrincipalAccount": account, "aws:ResourceAccount": account}},
	}}})
}

// ep は、service の、宣言どおりの endpoint の要素。
func ep(t *testing.T, service string) map[string]any {
	t.Helper()

	e := map[string]any{
		"VpcEndpointId": endpointIDs[service], "VpcId": vpcID, "ServiceName": "com.amazonaws.ap-northeast-1." + service, "State": "available",
		"PolicyDocument": policyDoc(t, service), "Tags": tags(thisRun, "private-aws-access"),
		"NetworkInterfaceIds": []string{"eni-0a000000000000001"}, "DnsEntries": []map[string]string{{"DnsName": "https://" + bodyMark + ".example.invalid"}},
	}

	if service == "s3" {
		e["VpcEndpointType"], e["PrivateDnsEnabled"] = "Gateway", false
		e["RouteTableIds"], e["SubnetIds"], e["Groups"] = []string{routeTable}, []string{}, []map[string]string{}

		return e
	}

	e["VpcEndpointType"], e["PrivateDnsEnabled"] = "Interface", true
	e["RouteTableIds"], e["SubnetIds"] = []string{}, []string{subnetA, subnetC}
	e["Groups"] = []map[string]string{{"GroupId": groupOf[service], "GroupName": "x"}}

	return e
}

// eps は、宣言どおりの5つの endpoint の要素を、service の名前で引ける map で返す。
func eps(t *testing.T) map[string]map[string]any {
	t.Helper()

	m := map[string]map[string]any{}
	for service := range endpointIDs {
		m[service] = ep(t, service)
	}

	return m
}

// endpointList は、要素 m の describe-vpc-endpoints の応答。
func endpointList(t *testing.T, m map[string]map[string]any) replicatest.Result {
	t.Helper()

	list := make([]map[string]any, 0, len(m))
	for _, service := range []string{"ecr.api", "ecr.dkr", "logs", "secretsmanager", "s3", "extra"} {
		if e, ok := m[service]; ok {
			list = append(list, e)
		}
	}

	return replicatest.Result{Out: toJSON(t, map[string]any{"VpcEndpoints": list})}
}

// ingress は、Security Group group の、source からの tcp 443 の ingress の規則の要素。
func ingress(id, group, source string) map[string]any {
	return map[string]any{
		"SecurityGroupRuleId": "sgr-" + id, "GroupId": group, "IsEgress": false, "IpProtocol": "tcp", "FromPort": 443, "ToPort": 443,
		"ReferencedGroupInfo": map[string]string{"GroupId": source},
	}
}

func ruleList(t *testing.T, rules ...map[string]any) replicatest.Result {
	t.Helper()

	return replicatest.Result{Out: toJSON(t, map[string]any{"SecurityGroupRules": rules})}
}

// alarmOf は、service の endpoint の、宣言どおりの alarm の要素。
func alarmOf(service string) map[string]any {
	return map[string]any{
		"AlarmName": thisRun + "-sandbox-vpce-" + strings.ReplaceAll(service, ".", "-") + "-packets-dropped", "AlarmDescription": bodyMark,
		"Namespace": "AWS/PrivateLinkEndpoints", "MetricName": "PacketsDropped",
		"Dimensions": []map[string]string{
			{"Name": "Endpoint Type", "Value": "Interface"}, {"Name": "Service Name", "Value": "com.amazonaws.ap-northeast-1." + service},
			{"Name": "VPC Endpoint Id", "Value": endpointIDs[service]}, {"Name": "VPC Id", "Value": vpcID},
		},
		"ActionsEnabled": true, "AlarmActions": []string{topicARN}, "OKActions": []string{topicARN}, "InsufficientDataActions": []string{topicARN},
	}
}

func alarms() map[string]map[string]any {
	m := map[string]map[string]any{}
	for _, service := range []string{"ecr.api", "ecr.dkr", "logs", "secretsmanager"} {
		m[service] = alarmOf(service)
	}

	return m
}

func alarmList(t *testing.T, m map[string]map[string]any, composite ...map[string]any) replicatest.Result {
	t.Helper()

	list := make([]map[string]any, 0, len(m))
	for _, service := range []string{"ecr.api", "ecr.dkr", "logs", "secretsmanager"} {
		if a, ok := m[service]; ok {
			list = append(list, a)
		}
	}

	if composite == nil {
		composite = []map[string]any{}
	}

	return replicatest.Result{Out: toJSON(t, map[string]any{"MetricAlarms": list, "CompositeAlarms": composite})}
}

// responses は、宣言どおりの複製の、読み取りの応答。
func responses(t *testing.T) map[string]replicatest.Result {
	t.Helper()

	return map[string]replicatest.Result{
		kEndpoints:           endpointList(t, eps(t)),
		kRules(imagePullSG):  ruleList(t, ingress("1", imagePullSG, appSG), ingress("2", imagePullSG, batchSG)),
		kRules(logWriteSG):   ruleList(t, ingress("3", logWriteSG, appSG), ingress("4", logWriteSG, batchSG)),
		kRules(secretReadSG): ruleList(t, ingress("5", secretReadSG, appSG)),
		kAlarms():            alarmList(t, alarms()),
		kCaller: {Out: toJSON(t, map[string]string{
			"UserId": bodyMark, "Account": account, "Arn": "arn:aws:sts::" + account + ":assumed-role/tabp-sandbox-ci-integration/x",
		})},
		kDefaultSG: {Out: toJSON(t, map[string]any{"SecurityGroups": []map[string]any{{"GroupId": defaultSG, "GroupName": "default", "VpcId": vpcID}}})},
		kMainRoute: {Out: toJSON(t, map[string]any{"RouteTables": []map[string]any{{
			"RouteTableId": mainRoute, "VpcId": vpcID, "Associations": []map[string]any{{"Main": true}}, "Tags": tags(thisRun, "private-aws-access"),
		}}})},
		kSpareSubnet: subnetList(t, spareSubnetItem()),
		kSpareRoute:  routeTableList(t, spareRouteItem()),
		kLogsService: serviceList(t, serviceDetail("Interface", "ap-northeast-1a", "ap-northeast-1c", spareZone)),
	}
}

// harness は、偽の aws・terraform・file を持つ replica.Env。宣言は decl.json に置く。
type harness struct {
	env replica.Env
	aws *replicatest.FakeAWS
	tf  *replicatest.FakeTF
	fs  *replicatest.FakeFS
	// work は、作業ディレクトリ。実物の file の操作（hostFiles）に届く段を通すテストは、in で t.TempDir() の下に替える。
	work string
	// kinds は、通常の file でない項目の、path ごとの種類。removed は、unlink を呼んだ path。noUnlink は、unlink が、成功を
	// 返して何もしないか（unlink と作成の間に、同じ名前のものが置かれた状態を作る）。
	kinds    map[string]fs.FileMode
	removed  []string
	noUnlink bool
	// lstatErr は、種類の読み取りの失敗。partial は、Create が、先頭の partial byte だけを書いて失敗するか（0 なら、しない）。
	lstatErr error
	partial  int
}

// fakeInfo は、種類だけを持つ fs.FileInfo。
type fakeInfo fs.FileMode

func (fakeInfo) Name() string        { return "" }
func (fakeInfo) Size() int64         { return 0 }
func (i fakeInfo) Mode() fs.FileMode { return fs.FileMode(i) }
func (fakeInfo) ModTime() time.Time  { return time.Time{} }
func (i fakeInfo) IsDir() bool       { return fs.FileMode(i).IsDir() }
func (fakeInfo) Sys() any            { return nil }

// files は、偽の file の上の fileOps。Unlink は、directory を消さずに失敗し、無い項目を成功にする。Create は、同じ名前の
// ものが在れば失敗する。
func (h *harness) files() fileOps {
	return fileOps{
		Lstat: func(path string) (fs.FileInfo, error) {
			if h.lstatErr != nil {
				return nil, h.lstatErr
			}

			if mode, ok := h.kinds[path]; ok {
				return fakeInfo(mode), nil
			}

			if _, ok := h.fs.Files[path]; ok {
				return fakeInfo(0o644), nil
			}

			return nil, fs.ErrNotExist
		},
		Unlink: func(path string) error {
			h.removed = append(h.removed, path)

			switch mode, other := h.kinds[path]; {
			case h.noUnlink:
				return nil
			case other && mode.IsDir():
				return fs.ErrPermission
			case other:
				delete(h.kinds, path)
			}

			if err := h.fs.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return err
			}

			return nil
		},
		Create: func(path string, data []byte) error {
			_, file := h.fs.Files[path]
			if _, other := h.kinds[path]; file || other {
				return fs.ErrExist
			}

			if h.partial > 0 {
				h.fs.Files[path] = data[:h.partial]

				return io.ErrShortWrite
			}

			return h.fs.WriteFile(path, data, 0o600)
		},
	}
}

// in は、作業ディレクトリを w に替える。記録・結果・ID の file を置く前に呼ぶ。
func (h *harness) in(w string) *harness {
	h.work = w

	return h
}

// targets は、ID の file の path。
func (h *harness) targets() string {
	return filepath.Join(h.work, "oob-targets.json")
}

func newHarness(t *testing.T, r map[string]replicatest.Result, steps ...replicatest.TFStep) *harness {
	t.Helper()

	h := &harness{
		aws: replicatest.NewFakeAWS(t, r), tf: replicatest.NewFakeTF(t, steps...),
		fs:   replicatest.NewFakeFS(map[string][]byte{"decl.json": []byte(declJSON)}),
		work: work, kinds: map[string]fs.FileMode{},
	}
	h.env = replica.Env{
		AWS: h.aws.Run, Terraform: h.tf.Run, ReadFile: h.fs.ReadFile, WriteFile: h.fs.WriteFile, MkdirAll: h.fs.MkdirAll, Stdout: io.Discard,
	}

	return h
}

func (h *harness) withRecord(t *testing.T, rec replica.Record) *harness {
	t.Helper()

	h.fs.Files[filepath.Join(h.work, replica.RecordFile)] = []byte(toJSON(t, rec))

	return h
}

func (h *harness) withResult(step, code string) *harness {
	h.fs.Files[filepath.Join(h.work, replica.ResultsDir, step)] = []byte(code)

	return h
}

// withTargets は、oob-inject が書く、書き込んだ2つの endpoint の ID の file を置く。
func (h *harness) withTargets() *harness {
	h.fs.Files[h.targets()] = []byte(targetsJSON)

	return h
}

func stageArgs(step string) replica.Args {
	return replica.Args{Step: step, Decl: "decl.json", Region: region, Run: thisRun, Work: work}
}

func fixtureArgs(step string) replica.Args {
	return replica.Args{Step: step, Decl: "decl.json", Fixture: fixtureDir, Run: thisRun, Work: work}
}

// stageOf は、枠（replica.Main）を通さずに段の中身を呼ぶための Stage。
func stageOf(t *testing.T, h *harness, args replica.Args, out *bytes.Buffer) *replica.Stage {
	t.Helper()

	decl, err := replica.ReadDeclaration(h.fs.ReadFile, "decl.json")
	require.NoError(t, err)

	return &replica.Stage{Args: args, Decl: decl, Env: h.env, Report: replica.NewReport(out)}
}

// runStage は、段の中身を1回呼び、出力と、段の error と、Report の結果を返す。
func runStage(t *testing.T, h *harness, args replica.Args, step func(*replica.Stage) error) (string, error, error) {
	t.Helper()

	var out bytes.Buffer

	s := stageOf(t, h, args, &out)
	err := step(s)
	assertPublic(t, out.String())
	// 固定の文に、枠が伏せる形（ID・ARN・URL・run の名前）が紛れていれば、行が伏せられる。
	assert.NotContains(t, out.String(), replica.Withheld)

	// 段が返した error の文は、枠（replica.Main）が公開の出力へ書く。
	if err != nil {
		assertPublic(t, err.Error())
		assert.False(t, replica.Unpublishable(err.Error(), args.Run), "段の error の文が、枠の伏せる形を含む")
	}

	return out.String(), err, s.Report.Result()
}

// withEndpoints は、endpoint の一覧だけを edit で変えた、宣言どおりの複製の応答。
func withEndpoints(t *testing.T, edit func(m map[string]map[string]any)) map[string]replicatest.Result {
	t.Helper()

	r := responses(t)
	m := eps(t)
	edit(m)
	r[kEndpoints] = endpointList(t, m)

	return r
}
