package main

import (
	"bytes"
	"encoding/json"
	"io"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"terraform-aws-boilerplate/scripts/lib/publicdiag"
	"terraform-aws-boilerplate/scripts/lib/replica"
	"terraform-aws-boilerplate/scripts/lib/replica/replicatest"
)

const (
	work    = "/work"
	region  = "ap-northeast-1"
	thisRun = "itst1a2b3c4d1"
	account = "111111111111"
	tail    = " --region " + region + " --output json"

	topicKeyID  = "11111111-1111-4111-8111-111111111111"
	topicKeyARN = "arn:aws:kms:" + region + ":" + account + ":key/" + topicKeyID
	dlqKeyID    = "22222222-2222-4222-8222-222222222222"
	dlqKeyARN   = "arn:aws:kms:" + region + ":" + account + ":key/" + dlqKeyID

	rule       = thisRun + "-security-sec-guardduty"
	queue      = rule + "-dlq"
	topic      = thisRun + "-security-ops-notification"
	topicAlias = "alias/" + topic
	dlqAlias   = "alias/" + queue

	ruleARN  = "arn:aws:events:" + region + ":" + account + ":rule/" + rule
	queueARN = "arn:aws:sqs:" + region + ":" + account + ":" + queue
	topicARN = "arn:aws:sns:" + region + ":" + account + ":" + topic
)

var alarms = []string{rule + "-failed", rule + "-dlq-sent", rule + "-dlq-failed", rule + "-success-rate"}

const declJSON = `{"usecase":"security-tooling","name_prefix":"itst","project_max_length":16,"fixture_vars":[],
"kinds":{
"events-rule":{"names":[{"name":"security-sec-guardduty","output":"rule_name"}],"delete":"none"},
"events-target":{"count":1,"delete":"none"},
"sqs-queue":{"names":[{"name":"security-sec-guardduty-dlq","output":"queue_name"}],"delete":"none"},
"sns-topic":{"names":[{"name":"security-ops-notification","output":"topic_name"}],"delete":"none"},
"kms-key":{"keys":[{"arn_output":"topic_kms_key_arn","id_output":"topic_kms_key_id"},{"arn_output":"dlq_kms_key_arn","id_output":"dlq_kms_key_id"}],"delete":"none"},
"kms-alias":{"names":[{"name":"security-ops-notification","output":"topic_kms_alias_name"},{"name":"security-sec-guardduty-dlq","output":"dlq_kms_alias_name"}],"delete":"none"},
"metric-alarm":{"names_output":"alarm_names","names":[{"name":"security-sec-guardduty-failed"},{"name":"security-sec-guardduty-dlq-sent"},
{"name":"security-sec-guardduty-dlq-failed"},{"name":"security-sec-guardduty-success-rate"}],"delete":"none"}},
"residue":[{"kind":"kms-key","state":"PendingDeletion","deletion_after_days":30,"tolerance_hours":24}],
"probes":["wiring"],
"destroy":["clean"]}`

var forbidden = []string{account, topicKeyID, dlqKeyID, thisRun, "itst", "alias/", "arn:", "https://", "/work"}

func assertPublic(t *testing.T, out string) {
	t.Helper()

	replicatest.AssertPublic(t, out, forbidden...)
}

func toJSON(t *testing.T, v any) string {
	t.Helper()

	raw, err := json.Marshal(v)
	require.NoError(t, err)

	return string(raw)
}

func testRecord() replica.Record {
	return replica.Record{
		Project: thisRun, Region: region,
		Resources: map[string][]string{
			"events-rule":   {rule},
			"events-target": {},
			"sqs-queue":     {queue},
			"sns-topic":     {topic},
			"kms-key":       {topicKeyARN, dlqKeyARN},
			"kms-alias":     {topicAlias, dlqAlias},
			"metric-alarm":  alarms,
		},
		Outputs: map[string]string{
			"rule_name": rule, "queue_name": queue, "topic_name": topic,
			"topic_kms_key_arn": topicKeyARN, "topic_kms_key_id": topicKeyID, "dlq_kms_key_arn": dlqKeyARN, "dlq_kms_key_id": dlqKeyID,
			"topic_kms_alias_name": topicAlias, "dlq_kms_alias_name": dlqAlias,
		},
	}
}

func testReplica() replicaSet {
	return replicaSet{
		partition: "aws", account: account, region: region, rule: rule, queue: queue, topic: topic,
		topicKeyARN: topicKeyARN, dlqKeyID: dlqKeyID, dlqAlias: dlqAlias, alarms: alarms,
	}
}

type harness struct {
	env replica.Env
	aws *replicatest.FakeAWS
	fs  *replicatest.FakeFS
}

func newHarness(t *testing.T, responses map[string]replicatest.Result) *harness {
	t.Helper()

	h := &harness{aws: replicatest.NewFakeAWS(t, responses), fs: replicatest.NewFakeFS(map[string][]byte{"decl.json": []byte(declJSON)})}
	h.env = replica.Env{
		AWS: h.aws.Run, Terraform: replicatest.NewFakeTF(t).Run, ReadFile: h.fs.ReadFile, WriteFile: h.fs.WriteFile, MkdirAll: h.fs.MkdirAll, Stdout: io.Discard,
	}

	return h
}

func (h *harness) withRecord(t *testing.T, rec replica.Record) *harness {
	t.Helper()

	h.fs.Files[filepath.Join(work, replica.RecordFile)] = []byte(toJSON(t, rec))

	return h
}

func stageArgs() replica.Args {
	return replica.Args{Step: "wiring", Decl: "decl.json", Region: region, Run: thisRun, Work: work}
}

func runCheck(t *testing.T, h *harness, check func(*replica.Stage) error) (string, error, error) {
	t.Helper()

	var out bytes.Buffer

	decl, err := replica.ReadDeclaration(h.fs.ReadFile, "decl.json")
	require.NoError(t, err)

	s := &replica.Stage{Args: stageArgs(), Decl: decl, Env: h.env, Report: replica.NewReport(&out).Guard(thisRun)}
	err = check(s)
	assertPublic(t, out.String())

	return out.String(), err, s.Report.Result()
}

func withReplica(check func(*replica.Stage, replicaSet) error) func(*replica.Stage) error {
	return func(s *replica.Stage) error { return check(s, testReplica()) }
}

// cliError は、認可の後の失敗（code の API のエラー）の応答。
func cliError(code, operation string) replicatest.Result {
	return replicatest.CLIFailure("\nAn error occurred (" + code + ") when calling the " + operation + " operation: x\n")
}

func cliErrorFields(t *testing.T, code string) []publicdiag.Field {
	t.Helper()

	var ae *replica.AWSError
	require.ErrorAs(t, cliError(code, "Op").Err, &ae)

	return ae.Fields
}

func quote(text string) string {
	return strconv.Quote(text)
}

const (
	ruleCall    = "events describe-rule --name=" + rule + " --event-bus-name default" + tail
	targetsCall = "events list-targets-by-rule --rule=" + rule + " --event-bus-name default --no-paginate" + tail
	queueCall   = "sqs get-queue-attributes --queue-url https://sqs." + region + ".amazonaws.com/" + account + "/" + queue +
		" --attribute-names QueueArn KmsMasterKeyId Policy" + tail
	dlqKeyCall = "kms describe-key --key-id " + dlqAlias + tail
	topicCall  = "sns get-topic-attributes --topic-arn " + topicARN + tail
	alarmsCall = "cloudwatch describe-alarms --alarm-names " + rule + "-failed " + rule + "-dlq-sent " + rule + "-dlq-failed " + rule +
		"-success-rate --alarm-types MetricAlarm --no-paginate" + tail

	findingPatternText = `{"source":["aws.guardduty"],"detail-type":["GuardDuty Finding"]}`
)

func ruleJSON(pattern string) string {
	return `{"Name":"` + rule + `","Arn":"` + ruleARN + `","EventPattern":` + strconv.Quote(pattern) +
		`,"State":"ENABLED","Description":"x","EventBusName":"default","CreatedBy":"` + account + `"}`
}

func targetJSON(arn string) string {
	return `{"Id":"ops-notification","Arn":"` + arn + `","DeadLetterConfig":{"Arn":"` + queueARN + `"},` +
		`"RetryPolicy":{"MaximumRetryAttempts":185,"MaximumEventAgeInSeconds":86400}}`
}

// 1要素の Action を文字列で返すケースを通すため、ここでは配列にしない。
func queuePolicyText(source string) string {
	return `{"Version":"2012-10-17","Statement":[` +
		`{"Sid":"EventBridgeDeadLetter","Effect":"Allow","Principal":{"Service":"events.amazonaws.com"},"Action":"sqs:SendMessage",` +
		`"Resource":"` + queueARN + `","Condition":{"ArnEquals":{"aws:SourceArn":"` + source + `"}}},` +
		`{"Sid":"DenyInsecureTransport","Effect":"Deny","Principal":"*","Action":"sqs:*","Resource":"` + queueARN + `",` +
		`"Condition":{"Bool":{"aws:SecureTransport":"false"}}}]}`
}

func queueJSON(key, policy string) string {
	return `{"Attributes":{"QueueArn":"` + queueARN + `","KmsMasterKeyId":"` + key + `","Policy":` + strconv.Quote(policy) + `}}`
}

func keyJSON(id string) string {
	return `{"KeyMetadata":{"KeyId":"` + id + `","Arn":"arn:aws:kms:` + region + `:` + account + `:key/` + id + `","KeyState":"Enabled"}}`
}

func topicJSON(key string) string {
	return `{"Attributes":{"TopicArn":"` + topicARN + `","KmsMasterKeyId":"` + key + `","Owner":"` + account + `"}}`
}

func alarmJSON(name, actions string) string {
	return `{"AlarmName":"` + name + `","AlarmActions":` + actions + `,"OKActions":` + actions + `,"InsufficientDataActions":` + actions + `}`
}

func alarmsJSON(names ...string) string {
	items := make([]string, 0, len(names))
	for _, n := range names {
		items = append(items, alarmJSON(n, `["`+topicARN+`"]`))
	}

	return `{"MetricAlarms":[` + strings.Join(items, ",") + `],"CompositeAlarms":[]}`
}

func wiringResponses(edit map[string]replicatest.Result) map[string]replicatest.Result {
	responses := map[string]replicatest.Result{
		ruleCall:    {Out: ruleJSON(findingPatternText)},
		targetsCall: {Out: `{"Targets":[` + targetJSON(topicARN) + `]}`},
		queueCall:   {Out: queueJSON(dlqAlias, queuePolicyText(ruleARN))},
		dlqKeyCall:  {Out: keyJSON(dlqKeyID)},
		topicCall:   {Out: topicJSON(topicKeyARN)},
		alarmsCall:  {Out: alarmsJSON(alarms...)},
	}

	for k, v := range edit {
		responses[k] = v
	}

	return responses
}
