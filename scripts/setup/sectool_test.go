package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path"
	"strings"
	"testing"

	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	realSectoolDir = "../../usecases/security-tooling"

	sectoolNotificationTF = `locals {
	finding_notification_name = "${var.project}-security-sec-guardduty"
	finding_dlq_name          = "${local.finding_notification_name}-dlq"
}
`
	sectoolRegionsTF = `module "default_regions" {
	source = "../../modules/default-regions"

	home_region = data.aws_region.current.region
}
`
	findingRule  = "tabp-security-sec-guardduty"
	findingQueue = "tabp-security-sec-guardduty-dlq"
	findingURL   = "https://sqs.ap-northeast-1.amazonaws.com/123456789012/tabp-security-sec-guardduty-dlq"
	findingTopic = "arn:aws:sns:ap-northeast-1:123456789012:tabp-security-ops-notification"
	findingDLQ   = "arn:aws:sqs:ap-northeast-1:123456789012:tabp-security-sec-guardduty-dlq"

	describeFindingRule = "events describe-rule --name " + findingRule
	listFindingTargets  = "events list-targets-by-rule --rule " + findingRule
	getFindingQueueURL  = "sqs get-queue-url --queue-name " + findingQueue
	getFindingQueueAttr = "sqs get-queue-attributes --queue-url " + findingURL + " --attribute-names All"
	describeFindingKey  = "kms describe-key --key-id alias/" + findingQueue
	describeFindingAlms = "cloudwatch describe-alarms --alarm-names " + findingRule + "-failed " + findingRule + "-dlq-sent " + findingRule + "-dlq-failed " + findingRule + "-success-rate"
	listFindingMetrics  = "cloudwatch list-metrics --namespace AWS/Events --dimensions Name=RuleName,Value=" + findingRule
	getAccountInfo      = "account get-account-information"
	listDetectors       = "guardduty list-detectors"
	createSample        = "guardduty create-sample-findings --detector-id d1 --finding-types UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS"
	receiveDLQ          = "sqs receive-message --queue-url " + findingURL + " --max-number-of-messages 10 --message-attribute-names All --attribute-names SentTimestamp"

	okFindingRule    = `{"Name":"tabp-security-sec-guardduty","State":"ENABLED","EventBusName":"default","EventPattern":"{\"source\":[\"aws.guardduty\"],\"detail-type\":[\"GuardDuty Finding\"]}"}`
	okFindingTargets = `{"Targets":[{"Id":"ops-notification","Arn":"` + findingTopic + `","DeadLetterConfig":{"Arn":"` + findingDLQ + `"}}]}`
	okFindingAttrs   = `{"Attributes":{"QueueArn":"` + findingDLQ + `","KmsMasterKeyId":"alias/tabp-security-sec-guardduty-dlq","ApproximateNumberOfMessages":"2","ApproximateNumberOfMessagesNotVisible":"1","VisibilityTimeout":"30"}}`
	okFindingKey     = `{"KeyMetadata":{"KeyState":"Enabled","KeyManager":"CUSTOMER"}}`
	okSecurityInfo   = `{"AccountName":"tabp-security","AccountState":"ACTIVE"}`
)

func sectoolFiles() map[string]string {
	return map[string]string{path.Join(testUsecase, sectoolNotificationFile): sectoolNotificationTF}
}

func Test_parseWithRegions(t *testing.T) {
	t.Parallel()

	files := map[string]string{
		path.Join(testUsecase, "a.tf"):             "module \"a\" {\n\tsource = \"./a\"\n}\n",
		path.Join(testUsecase, sectoolRegionsFile): sectoolRegionsTF,
	}

	t.Run("file の body と、regions.tf の block を足した body を返す", func(t *testing.T) {
		t.Parallel()

		o := sectoolOptions()
		o.readFile = readFiles(files)

		own, merged, err := parseWithRegions(o, "a.tf")
		require.NoError(t, err)

		labels := func(blocks []*hclsyntax.Block) []string {
			var out []string
			for _, b := range blocks {
				out = append(out, b.Type+"."+strings.Join(b.Labels, "."))
			}

			return out
		}

		assert.Equal(t, []string{"module.a"}, labels(own.Blocks))
		assert.Equal(t, []string{"module.a", "module.default_regions"}, labels(merged.Blocks))
	})

	t.Run("regions.tf が HCL として読めなければ errHCL", func(t *testing.T) {
		t.Parallel()

		fs := map[string]string{
			path.Join(testUsecase, "a.tf"):             files[path.Join(testUsecase, "a.tf")],
			path.Join(testUsecase, sectoolRegionsFile): sectoolRegionsTF + "\nlocals {\n",
		}
		o := sectoolOptions()
		o.readFile = readFiles(fs)

		_, _, err := parseWithRegions(o, "a.tf")
		require.ErrorIs(t, err, errHCL)
	})

	for name, missing := range map[string]string{
		"file が無ければ errHCL":       path.Join(testUsecase, "a.tf"),
		"regions.tf が無ければ errHCL": path.Join(testUsecase, sectoolRegionsFile),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			fs := map[string]string{}
			for k, v := range files {
				if k != missing {
					fs[k] = v
				}
			}

			o := sectoolOptions()
			o.readFile = readFiles(fs)

			_, _, err := parseWithRegions(o, "a.tf")
			require.ErrorIs(t, err, errHCL)
		})
	}
}

func sectoolOptions() options {
	o := testOptions()
	o.usecase = testUsecase
	o.readFile = readFiles(sectoolFiles())

	return o
}

func testFindingNotification() findingNotification {
	return findingNotification{
		rule:   findingRule,
		queue:  findingQueue,
		alias:  "alias/" + findingQueue,
		topic:  "tabp-security-ops-notification",
		alarms: []string{findingRule + "-failed", findingRule + "-dlq-sent", findingRule + "-dlq-failed", findingRule + "-success-rate"},
	}
}

const (
	okAlarmActions = `"AlarmActions":["` + findingTopic + `"],"OKActions":["` + findingTopic + `"],"InsufficientDataActions":["` + findingTopic + `"]`
	ruleDimensions = `"Dimensions":[{"Name":"RuleName","Value":"tabp-security-sec-guardduty"}]`
)

func rateMetric(id, name string) string {
	return `{"Id":"` + id + `","ReturnData":false,"MetricStat":{"Metric":{"Namespace":"AWS/Events","MetricName":"` + name + `",` + ruleDimensions + `}}}`
}

const (
	rateExpression = `{"Id":"rate","Expression":"100 * succeeded / attempts","ReturnData":true}`
	rateAttempts   = "attempts"
	rateSucceeded  = "succeeded"
)

func okFindingAlarm(i int, state string) string {
	n := testFindingNotification()
	head := `{"AlarmName":"` + n.alarms[i] + `","StateValue":"` + state + `","ActionsEnabled":true,` + okAlarmActions + `,`

	if i == 3 {
		return head + `"Metrics":[` + rateExpression + `,` + rateMetric(rateSucceeded, "SuccessfulInvocationAttempts") + `,` + rateMetric(rateAttempts, "InvocationAttempts") + `]}`
	}

	return head + `"Namespace":"AWS/Events","MetricName":"` + []string{"FailedInvocations", "InvocationsSentToDlq", "InvocationsFailedToBeSentToDlq"}[i] + `",` + ruleDimensions + `}`
}

func okFindingAlarms(states ...string) string {
	items := []string{}
	for i, s := range states {
		items = append(items, okFindingAlarm(i, s))
	}

	return `{"MetricAlarms":[` + strings.Join(items, ",") + `]}`
}

func okFindingResponses() map[string]awsResult {
	return map[string]awsResult{
		describeFindingRule: ok(okFindingRule),
		listFindingTargets:  ok(okFindingTargets),
		getFindingQueueURL:  ok(`{"QueueUrl":"` + findingURL + `"}`),
		getFindingQueueAttr: ok(okFindingAttrs),
		describeFindingKey:  ok(okFindingKey),
		describeFindingAlms: ok(okFindingAlarms("OK", "OK", "INSUFFICIENT_DATA", "OK")),
		listFindingMetrics:  ok(`{"Metrics":[{"MetricName":"Invocations"},{"MetricName":"FailedInvocations"},{"MetricName":"Invocations"}]}`),
	}
}

func Test_readFindingNotification(t *testing.T) {
	t.Parallel()

	t.Run("rule と queue の名前を project で評価し、alias・Topic・alarm の名前を組む", func(t *testing.T) {
		t.Parallel()

		got, err := readFindingNotification(sectoolOptions())
		require.NoError(t, err)
		assert.Equal(t, testFindingNotification(), got)
	})

	t.Run("実物の usecase から読める", func(t *testing.T) {
		t.Parallel()

		o := testOptions()
		o.usecase, o.readFile = realSectoolDir, os.ReadFile
		got, err := readFindingNotification(o)
		require.NoError(t, err)
		assert.Equal(t, testFindingNotification(), got)
	})

	t.Run("実物の module の alarm の名前の後ろが、findingAlarmSuffixes と合う", func(t *testing.T) {
		t.Parallel()

		b, err := os.ReadFile(path.Join(realSectoolDir, "internal/finding-notification/main.tf"))
		require.NoError(t, err)

		src := string(b)
		for _, key := range []string{`"failed" `, `"dlq-sent" `, `"dlq-failed" `} {
			assert.Contains(t, src, key)
		}

		assert.Contains(t, src, `alarm_name          = "${var.name}-${each.key}"`)
		assert.Contains(t, src, `alarm_name          = "${var.name}-success-rate"`)
		assert.Equal(t, 2, strings.Count(src, `resource "aws_cloudwatch_metric_alarm"`))
		assert.Equal(t, []string{"-failed", "-dlq-sent", "-dlq-failed", "-success-rate"}, findingAlarmSuffixes)
	})

	t.Run("ファイルを読めなければ errHCL", func(t *testing.T) {
		t.Parallel()

		o := sectoolOptions()
		o.readFile = readFiles(map[string]string{})
		_, err := readFindingNotification(o)
		require.ErrorIs(t, err, errHCL)
	})

	for name, src := range map[string]string{
		"finding_dlq_name が無ければ":      "locals {\n  finding_notification_name = \"${var.project}-security-sec-guardduty\"\n}\n",
		"名前が var と前の local だけの式でなければ": "locals {\n  finding_notification_name = data.x.y.name\n  finding_dlq_name = \"x\"\n}\n",
	} {
		t.Run(name+" errDeclShape", func(t *testing.T) {
			t.Parallel()

			o := sectoolOptions()
			o.readFile = readFiles(map[string]string{path.Join(testUsecase, sectoolNotificationFile): src})
			_, err := readFindingNotification(o)
			require.ErrorIs(t, err, errDeclShape)
		})
	}
}

func Test_arnName(t *testing.T) {
	t.Parallel()

	for arn, want := range map[string]string{
		findingTopic: "tabp-security-ops-notification",
		findingDLQ:   findingQueue,
		"arn:aws:events:ap-northeast-1:123456789012:rule/x": "x",
		"plain": "plain",
		"":      "",
	} {
		assert.Equal(t, want, arnName(arn), arn)
	}
}

func Test_sameJSON(t *testing.T) {
	t.Parallel()

	assert.True(t, sameJSON(`{"a":[1],"b":"x"}`, `{ "b": "x", "a": [1] }`))
	assert.False(t, sameJSON(`{"a":[1]}`, `{"a":[1,2]}`))
	assert.False(t, sameJSON(`{"a":[1]}`, `{"a":[1],"b":1}`))
	assert.False(t, sameJSON(``, ``))
	assert.False(t, sameJSON(`not json`, `not json`))
	assert.True(t, sameJSON(findingEventPattern, `{"source":["aws.guardduty"],"detail-type":["GuardDuty Finding"]}`))
}

// 実物の module のファイルが、Go の定数と同じ字面を持つこと。
func Test_findingEventPattern(t *testing.T) {
	t.Parallel()

	b, err := os.ReadFile(path.Join(realSectoolDir, "internal/finding-notification/main.tf"))
	require.NoError(t, err)
	assert.Contains(t, string(b), `event_pattern = jsonencode({ source = ["aws.guardduty"], "detail-type" = ["GuardDuty Finding"] })`)
	assert.True(t, sameJSON(findingEventPattern, `{"source":["aws.guardduty"],"detail-type":["GuardDuty Finding"]}`))

	// alarm の式と、式の変数が指す metric の名前。
	for _, want := range []string{`expression  = "` + findingRateExpression + `"`, `id          = "succeeded"`, `id          = "attempts"`, `metric_name = "SuccessfulInvocationAttempts"`, `metric_name = "InvocationAttempts"`} {
		assert.Contains(t, string(b), want)
	}

	for suffix, metric := range findingCountMetrics {
		assert.Contains(t, string(b), `"`+strings.TrimPrefix(suffix, "-")+`"`)
		assert.Contains(t, string(b), `metric = "`+metric+`"`)
	}
}

func Test_findingTopicARN(t *testing.T) {
	t.Parallel()

	n := testFindingNotification()
	assert.Equal(t, findingTopic, findingTopicARN(n, findingDLQ))
	assert.Equal(t, "arn:aws-cn:sns:cn-north-1:123456789012:tabp-security-ops-notification", findingTopicARN(n, "arn:aws-cn:sqs:cn-north-1:123456789012:q"))

	for _, arn := range []string{"", "x", "arn:aws:sns:ap-northeast-1:123456789012:q", "arn:aws:sqs:ap-northeast-1:123456789012", "arn:aws:sqs:ap-northeast-1:123456789012:q:extra", "not-arn::sqs:::q", "arn:aws:sqs:ap-northeast-1:1234:q"} {
		assert.Empty(t, findingTopicARN(n, arn), arn)
	}
}

func Test_watchesRule(t *testing.T) {
	t.Parallel()

	n := testFindingNotification()
	assert.True(t, watchesRule(n, "AWS/Events", []alarmDimension{{"RuleName", findingRule}}))
	assert.False(t, watchesRule(n, "AWS/SQS", []alarmDimension{{"RuleName", findingRule}}))
	assert.False(t, watchesRule(n, "AWS/Events", []alarmDimension{{"RuleName", "other"}}))
	assert.False(t, watchesRule(n, "AWS/Events", nil))
	assert.False(t, watchesRule(n, "AWS/Events", []alarmDimension{{"RuleName", findingRule}, {"EventBusName", "default"}}))
}

func Test_findingAlarmMetricOK(t *testing.T) {
	t.Parallel()

	n := testFindingNotification()
	dims := []alarmDimension{{"RuleName", findingRule}}

	t.Run("数える alarm は、名前の後ろに対応する metric を見る", func(t *testing.T) {
		t.Parallel()

		for suffix, metric := range map[string]string{"-failed": "FailedInvocations", "-dlq-sent": "InvocationsSentToDlq", "-dlq-failed": "InvocationsFailedToBeSentToDlq"} {
			assert.True(t, findingAlarmMetricOK(n, findingAlarm{AlarmName: findingRule + suffix, Namespace: "AWS/Events", MetricName: metric, Dimensions: dims}), suffix)
		}

		assert.False(t, findingAlarmMetricOK(n, findingAlarm{AlarmName: findingRule + "-dlq-sent", Namespace: "AWS/Events", MetricName: "FailedInvocations", Dimensions: dims}))
		assert.False(t, findingAlarmMetricOK(n, findingAlarm{AlarmName: findingRule + "-failed", Namespace: "AWS/Events", MetricName: "FailedInvocations"}))
	})

	t.Run("成功の割合の alarm は、式の2つの metric を見る", func(t *testing.T) {
		t.Parallel()

		var resp struct {
			MetricAlarms []findingAlarm `json:"MetricAlarms"`
		}

		require.NoError(t, json.Unmarshal([]byte(okFindingAlarms("OK", "OK", "OK", "OK")), &resp))
		rate := resp.MetricAlarms[3]
		assert.True(t, findingAlarmMetricOK(n, rate))

		withName := rate
		withName.MetricName = "FailedInvocations"
		assert.False(t, findingAlarmMetricOK(n, withName))

		noMetrics := rate
		noMetrics.Metrics = nil
		assert.False(t, findingAlarmMetricOK(n, noMetrics))

		count := resp.MetricAlarms[0]
		count.Metrics = rate.Metrics
		assert.False(t, findingAlarmMetricOK(n, count))
	})
}

func Test_printable(t *testing.T) {
	t.Parallel()

	assert.Equal(t, "a b c", printable("a\nb\tc"))
	assert.Equal(t, "a b c d", printable("a\u2028b\u202ec\u200bd"))
	assert.Equal(t, "arn:aws:sqs:r:<account>:q", printable("arn:aws:sqs:r:123456789012:q"))
	// 切る位置をまたぐ12桁を、切る前に伏せる。
	for n := 286; n <= 300; n++ {
		assert.NotRegexp(t, `[0-9]`, printable(strings.Repeat("a", n)+"123456789012"), n)
	}

	// 13桁以上の並びは、端数を残さずに伏せる。
	assert.Equal(t, "x<account>y", printable("x1234567890123y"))
	assert.Equal(t, "<account>", printable(strings.Repeat("1", 25)))
	assert.Equal(t, "12345678901", printable("12345678901"))
	assert.Equal(t, "x y", printable("x\x1by"))
	assert.Equal(t, "日本語", printable("日本語"))
	assert.Equal(t, strings.Repeat("あ", 300)+"…", printable(strings.Repeat("あ", 301)))
	assert.Equal(t, strings.Repeat("a", 300), printable(strings.Repeat("a", 300)))
}

func Test_checkFindingRule(t *testing.T) {
	t.Parallel()

	run := func(t *testing.T, responses map[string]awsResult) (string, error, error) {
		t.Helper()

		var out bytes.Buffer

		r := newReport(&out, "t")
		err := checkFindingRule(testClient(newFakeAWS(t, responses)), testFindingNotification(), findingDLQ, r)

		return out.String(), err, r.result()
	}

	t.Run("期待の形なら、どの行も通す", func(t *testing.T) {
		t.Parallel()

		out, err, res := run(t, okFindingResponses())
		require.NoError(t, err)
		require.NoError(t, res)
		assert.Equal(t, 8, strings.Count(out, "✅"))
	})

	t.Run("queue の ARN が空なら、Topic と dead-letter queue を名前で比べる", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		other := strings.ReplaceAll(okFindingTargets, "123456789012", "210987654321")
		r := newReport(&out, "t")
		require.NoError(t, checkFindingRule(testClient(newFakeAWS(t, with(okFindingResponses(), listFindingTargets, ok(other)))), testFindingNotification(), "", r))
		require.NoError(t, r.result())
		assert.Equal(t, 2, strings.Count(out.String(), "queue が無いので名前だけを比べる。アカウントとリージョンは確かめていない"))
	})

	t.Run("rule が無ければ NG にし、target を読まない", func(t *testing.T) {
		t.Parallel()

		out, err, res := run(t, map[string]awsResult{describeFindingRule: fail(t, "An error occurred (ResourceNotFoundException)")})
		require.NoError(t, err)
		require.ErrorIs(t, res, errNG)
		assert.Contains(t, out, "❌ rule "+findingRule+" が在る")
	})

	for name, tc := range map[string]struct{ key, body, ng string }{
		"DISABLED の rule":        {describeFindingRule, `{"Name":"x","State":"DISABLED","EventBusName":"default"}`, "❌ rule が ENABLED である（DISABLED）"},
		"別の event bus の rule":    {describeFindingRule, `{"Name":"x","State":"ENABLED","EventBusName":"custom"}`, "❌ rule が default の event bus に在る（custom）"},
		"severity で絞る pattern":   {describeFindingRule, `{"Name":"x","State":"ENABLED","EventBusName":"default","EventPattern":"{\"source\":[\"aws.guardduty\"],\"detail-type\":[\"GuardDuty Finding\"],\"detail\":{\"severity\":[8]}}"}`, "❌ rule の event pattern が、GuardDuty の finding のすべてである"},
		"pattern の無い rule":       {describeFindingRule, `{"Name":"x","State":"ENABLED","EventBusName":"default"}`, "❌ rule の event pattern"},
		"別のアカウントの同じ名前の Topic":    {listFindingTargets, strings.Replace(okFindingTargets, "sns:ap-northeast-1:123456789012", "sns:ap-northeast-1:210987654321", 1), "❌ target が、このアカウントとリージョンの Topic"},
		"別のリージョンの同じ名前の queue":    {listFindingTargets, strings.Replace(okFindingTargets, "sqs:ap-northeast-1", "sqs:us-east-1", 1), "❌ target の dead-letter queue が、このアカウントとリージョンの"},
		"input を持つ target":       {listFindingTargets, `{"Targets":[{"Arn":"` + findingTopic + `","Input":"{}","DeadLetterConfig":{"Arn":"` + findingDLQ + `"}}]}`, "❌ target が role と event の加工を持たない"},
		"input_path を持つ target":  {listFindingTargets, `{"Targets":[{"Arn":"` + findingTopic + `","InputPath":"$.detail","DeadLetterConfig":{"Arn":"` + findingDLQ + `"}}]}`, "❌ target が role と event の加工を持たない"},
		"target が無い":             {listFindingTargets, `{"Targets":[]}`, "❌ rule の target がちょうど1つである（0）"},
		"target が2つ":             {listFindingTargets, `{"Targets":[{"Arn":"` + findingTopic + `","DeadLetterConfig":{"Arn":"` + findingDLQ + `"}},{"Arn":"` + findingTopic + `","DeadLetterConfig":{"Arn":"` + findingDLQ + `"}}]}`, "❌ rule の target がちょうど1つである（2）"},
		"別の Topic":               {listFindingTargets, `{"Targets":[{"Arn":"arn:aws:sns:ap-northeast-1:123456789012:other","DeadLetterConfig":{"Arn":"` + findingDLQ + `"}}]}`, "❌ target が、このアカウントとリージョンの Topic tabp-security-ops-notification である（other）"},
		"同じ名前の、SNS でない target":   {listFindingTargets, `{"Targets":[{"Arn":"arn:aws:sqs:ap-northeast-1:123456789012:tabp-security-ops-notification","DeadLetterConfig":{"Arn":"` + findingDLQ + `"}}]}`, "❌ target が、このアカウントとリージョンの Topic"},
		"role を持つ target":        {listFindingTargets, `{"Targets":[{"Arn":"` + findingTopic + `","RoleArn":"arn:aws:iam::123456789012:role/x","DeadLetterConfig":{"Arn":"` + findingDLQ + `"}}]}`, "❌ target が role と event の加工を持たない"},
		"input transformer を持つ":  {listFindingTargets, `{"Targets":[{"Arn":"` + findingTopic + `","InputTransformer":{"InputTemplate":"x"},"DeadLetterConfig":{"Arn":"` + findingDLQ + `"}}]}`, "❌ target が role と event の加工を持たない"},
		"dead-letter queue が無い":  {listFindingTargets, `{"Targets":[{"Arn":"` + findingTopic + `"}]}`, "❌ target の dead-letter queue が、このアカウントとリージョンの " + findingQueue + " である"},
		"別の dead-letter queue":   {listFindingTargets, `{"Targets":[{"Arn":"` + findingTopic + `","DeadLetterConfig":{"Arn":"arn:aws:sqs:ap-northeast-1:123456789012:other"}}]}`, "❌ target の dead-letter queue が、このアカウントとリージョンの " + findingQueue + " である"},
		"SQS でない dead-letter の先": {listFindingTargets, `{"Targets":[{"Arn":"` + findingTopic + `","DeadLetterConfig":{"Arn":"arn:aws:sns:ap-northeast-1:123456789012:` + findingQueue + `"}}]}`, "❌ target の dead-letter queue が、このアカウントとリージョンの " + findingQueue + " である"},
	} {
		t.Run(name+" は NG", func(t *testing.T) {
			t.Parallel()

			out, err, res := run(t, with(okFindingResponses(), tc.key, ok(tc.body)))
			require.NoError(t, err)
			require.ErrorIs(t, res, errNG)
			assert.Contains(t, out, tc.ng)
		})
	}

	t.Run("Targets の欄が無ければ errAWSResponse", func(t *testing.T) {
		t.Parallel()

		_, err, _ := run(t, with(okFindingResponses(), listFindingTargets, ok(`{}`)))
		require.ErrorIs(t, err, errAWSResponse)
	})

	for name, key := range map[string]string{"rule": describeFindingRule, "target": listFindingTargets} {
		t.Run(name+" の読み取りのほかの失敗は errAWSFailed", func(t *testing.T) {
			t.Parallel()

			_, err, _ := run(t, with(okFindingResponses(), key, fail(t, "AccessDenied")))
			require.ErrorIs(t, err, errAWSFailed)
		})
	}
}

func Test_findingQueueURL(t *testing.T) {
	t.Parallel()

	t.Run("URL を返す", func(t *testing.T) {
		t.Parallel()

		url, found, err := findingQueueURL(testClient(newFakeAWS(t, okFindingResponses())), testFindingNotification())
		require.NoError(t, err)
		assert.True(t, found)
		assert.Equal(t, findingURL, url)
	})

	for _, code := range []string{"AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist"} {
		t.Run(code+" は、無い", func(t *testing.T) {
			t.Parallel()

			f := newFakeAWS(t, map[string]awsResult{getFindingQueueURL: fail(t, "An error occurred ("+code+") when calling the GetQueueUrl operation")})
			url, found, err := findingQueueURL(testClient(f), testFindingNotification())
			require.NoError(t, err)
			assert.False(t, found)
			assert.Empty(t, url)
		})
	}

	for _, stderr := range []string{
		"AccessDenied",
		"An error occurred (AccessDenied) when calling the GetQueueUrl operation: not (QueueDoesNotExist)",
		"An error occurred (AccessDenied) when calling the GetQueueUrl operation: An error occurred (QueueDoesNotExist)",
		"An error occurred (AccessDenied) when calling the GetQueueUrl operation: QueueDoesNotExist",
		"An error occurred (NonExistentQueue) when calling the GetQueueUrl operation: x",
	} {
		t.Run("ほかの失敗は errAWSFailed: "+stderr, func(t *testing.T) {
			t.Parallel()

			f := newFakeAWS(t, map[string]awsResult{getFindingQueueURL: fail(t, stderr)})
			_, found, err := findingQueueURL(testClient(f), testFindingNotification())
			require.ErrorIs(t, err, errAWSFailed)
			assert.False(t, found)
		})
	}

	t.Run("QueueUrl が空なら errAWSResponse", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{getFindingQueueURL: ok(`{}`)})
		_, _, err := findingQueueURL(testClient(f), testFindingNotification())
		require.ErrorIs(t, err, errAWSResponse)
	})
}

func Test_findingQueueAttributes(t *testing.T) {
	t.Parallel()

	t.Run("属性を返す", func(t *testing.T) {
		t.Parallel()

		got, err := findingQueueAttributes(testClient(newFakeAWS(t, okFindingResponses())), findingURL)
		require.NoError(t, err)
		assert.Equal(t, "2", got["ApproximateNumberOfMessages"])
	})

	t.Run("Attributes が無ければ errAWSResponse", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{getFindingQueueAttr: ok(`{}`)})
		_, err := findingQueueAttributes(testClient(f), findingURL)
		require.ErrorIs(t, err, errAWSResponse)
	})

	t.Run("失敗は errAWSFailed", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{getFindingQueueAttr: fail(t, "AccessDenied")})
		_, err := findingQueueAttributes(testClient(f), findingURL)
		require.ErrorIs(t, err, errAWSFailed)
	})
}

func Test_checkFindingQueue(t *testing.T) {
	t.Parallel()

	run := func(t *testing.T, responses map[string]awsResult) (string, error, error) {
		t.Helper()

		var out bytes.Buffer

		r := newReport(&out, "t")
		_, err := checkFindingQueue(testClient(newFakeAWS(t, responses)), testFindingNotification(), r, &out)

		return out.String(), err, r.result()
	}

	t.Run("期待の形なら通し、message の数を出し、queue の ARN を返す", func(t *testing.T) {
		t.Parallel()

		var buf bytes.Buffer

		arn, err := checkFindingQueue(testClient(newFakeAWS(t, okFindingResponses())), testFindingNotification(), newReport(&buf, "t"), &buf)
		require.NoError(t, err)
		assert.Equal(t, findingDLQ, arn)

		out, err, res := run(t, okFindingResponses())
		require.NoError(t, err)
		require.NoError(t, res)
		assert.Contains(t, out, "dead-letter queue に入っている message: 2（受け取られて隠れているもの: 1）")
	})

	t.Run("queue が無ければ NG にし、属性と鍵を読まない", func(t *testing.T) {
		t.Parallel()

		out, err, res := run(t, map[string]awsResult{getFindingQueueURL: fail(t, "An error occurred (QueueDoesNotExist) when calling the GetQueueUrl operation: x")})
		require.NoError(t, err)
		require.ErrorIs(t, res, errNG)
		assert.Contains(t, out, "❌ dead-letter queue "+findingQueue+" が在る")
	})

	for name, tc := range map[string]struct {
		key string
		res func(*testing.T) awsResult
		ng  string
	}{
		"SQS の管理の鍵の queue": {getFindingQueueAttr, func(*testing.T) awsResult {
			return ok(`{"Attributes":{"QueueArn":"` + findingDLQ + `","KmsMasterKeyId":"alias/aws/sqs"}}`)
		}, "❌ queue が鍵 alias/" + findingQueue + " で暗号化されている（alias/aws/sqs）"},
		"鍵の指定の無い queue": {getFindingQueueAttr, func(*testing.T) awsResult { return ok(`{"Attributes":{"QueueArn":"` + findingDLQ + `"}}`) }, "❌ queue が鍵"},
		"alias が無い": {describeFindingKey, func(t *testing.T) awsResult {
			t.Helper()

			return fail(t, "An error occurred (NotFoundException)")
		}, "❌ 鍵 alias/" + findingQueue + " が、有効な顧客管理の鍵である"},
		"無効な鍵": {describeFindingKey, func(*testing.T) awsResult {
			return ok(`{"KeyMetadata":{"KeyState":"PendingDeletion","KeyManager":"CUSTOMER"}}`)
		}, "❌ 鍵"},
		"AWS の管理の鍵": {describeFindingKey, func(*testing.T) awsResult { return ok(`{"KeyMetadata":{"KeyState":"Enabled","KeyManager":"AWS"}}`) }, "❌ 鍵"},
	} {
		t.Run(name+" は NG", func(t *testing.T) {
			t.Parallel()

			out, err, res := run(t, with(okFindingResponses(), tc.key, tc.res(t)))
			require.NoError(t, err)
			require.ErrorIs(t, res, errNG)
			assert.Contains(t, out, tc.ng)
		})
	}

	for name, body := range map[string]string{
		"QueueArn の無い属性":  `{"Attributes":{"KmsMasterKeyId":"alias/tabp-security-sec-guardduty-dlq"}}`,
		"別の queue の ARN":  `{"Attributes":{"QueueArn":"arn:aws:sqs:ap-northeast-1:123456789012:other"}}`,
		"SQS でない ARN":     `{"Attributes":{"QueueArn":"arn:aws:sns:ap-northeast-1:123456789012:tabp-security-sec-guardduty-dlq"}}`,
		"区切りの足りない ARN":    `{"Attributes":{"QueueArn":"sqs:tabp-security-sec-guardduty-dlq"}}`,
		"ARN の形でない6つの区切り": `{"Attributes":{"QueueArn":"not-arn::sqs:::tabp-security-sec-guardduty-dlq"}}`,
	} {
		t.Run(name+" は errAWSResponse", func(t *testing.T) {
			t.Parallel()

			_, err, _ := run(t, with(okFindingResponses(), getFindingQueueAttr, ok(body)))
			require.ErrorIs(t, err, errAWSResponse)
		})
	}

	for name, key := range map[string]string{"URL": getFindingQueueURL, "属性": getFindingQueueAttr, "鍵": describeFindingKey} {
		t.Run(name+" の読み取りのほかの失敗は errAWSFailed", func(t *testing.T) {
			t.Parallel()

			_, err, _ := run(t, with(okFindingResponses(), key, fail(t, "AccessDenied")))
			require.ErrorIs(t, err, errAWSFailed)
		})
	}
}

func Test_checkFindingAlarms(t *testing.T) {
	t.Parallel()

	run := func(t *testing.T, res awsResult) (string, error, error) {
		t.Helper()

		var out bytes.Buffer

		r := newReport(&out, "t")
		err := checkFindingAlarms(testClient(newFakeAWS(t, map[string]awsResult{describeFindingAlms: res})), testFindingNotification(), findingTopic, r)

		return out.String(), err, r.result()
	}

	t.Run("4つが ALARM でなければ通す", func(t *testing.T) {
		t.Parallel()

		out, err, res := run(t, ok(okFindingAlarms("OK", "OK", "INSUFFICIENT_DATA", "OK")))
		require.NoError(t, err)
		require.NoError(t, res)
		assert.Equal(t, 12, strings.Count(out, "✅"))
		assert.Contains(t, out, "alarm "+findingRule+"-dlq-failed が、action が有効で、ALARM でない（INSUFFICIENT_DATA）")
	})

	for name, tc := range map[string]struct{ old, new, ng string }{
		"状態の無い alarm":           {`"AlarmName":"tabp-security-sec-guardduty-failed","StateValue":"OK",`, `"AlarmName":"tabp-security-sec-guardduty-failed",`, "-failed が、action が有効で、ALARM でない（）"},
		"別の metric を見る alarm":   {`"MetricName":"FailedInvocations"`, `"MetricName":"Invocations"`, "-failed が、rule " + findingRule + " の metric と、決めた式を見ている"},
		"別の namespace の alarm":  {`"Namespace":"AWS/Events","MetricName":"FailedInvocations"`, `"Namespace":"AWS/SQS","MetricName":"FailedInvocations"`, "-failed が、rule"},
		"別の rule の metric":      {`"MetricName":"FailedInvocations","Dimensions":[{"Name":"RuleName","Value":"tabp-security-sec-guardduty"}]`, `"MetricName":"FailedInvocations","Dimensions":[{"Name":"RuleName","Value":"other"}]`, "-failed が、rule"},
		"式の metric が1つ足りない":     {`,` + rateMetric(rateAttempts, "InvocationAttempts"), ``, "-success-rate が、rule"},
		"式の metric が別の rule":    {rateMetric(rateAttempts, "InvocationAttempts"), strings.Replace(rateMetric(rateAttempts, "InvocationAttempts"), `"Value":"tabp-security-sec-guardduty"`, `"Value":"other"`, 1), "-success-rate が、rule"},
		"分子と分母を取り違えた式":          {`"Expression":"100 * succeeded / attempts"`, `"Expression":"100 * attempts / succeeded"`, "-success-rate が、rule"},
		"式が値を返さない":              {rateExpression, strings.Replace(rateExpression, `"ReturnData":true`, `"ReturnData":false`, 1), "-success-rate が、rule"},
		"入力の metric が式も持つ":      {rateMetric(rateAttempts, "InvocationAttempts"), strings.Replace(rateMetric(rateAttempts, "InvocationAttempts"), `"ReturnData":false`, `"ReturnData":false,"Expression":"1"`, 1), "-success-rate が、rule"},
		"式の変数が別の metric を指す":    {rateMetric(rateSucceeded, "SuccessfulInvocationAttempts"), rateMetric(rateSucceeded, "InvocationAttempts"), "-success-rate が、rule"},
		"式の変数の名前を取り違えた":         {rateMetric(rateSucceeded, "SuccessfulInvocationAttempts"), rateMetric("other", "SuccessfulInvocationAttempts"), "-success-rate が、rule"},
		"metric が値を返す":          {rateMetric(rateAttempts, "InvocationAttempts"), strings.Replace(rateMetric(rateAttempts, "InvocationAttempts"), `"ReturnData":false`, `"ReturnData":true`, 1), "-success-rate が、rule"},
		"action に余分な宛先が在る":      {`"AlarmName":"tabp-security-sec-guardduty-failed","StateValue":"OK","ActionsEnabled":true,"AlarmActions":["` + findingTopic + `"]`, `"AlarmName":"tabp-security-sec-guardduty-failed","StateValue":"OK","ActionsEnabled":true,"AlarmActions":["` + findingTopic + `","arn:aws:sns:ap-northeast-1:123456789012:other"]`, "-failed の3つの action が、それぞれ Topic"},
		"action の無い alarm":      {`"AlarmName":"tabp-security-sec-guardduty-failed","StateValue":"OK","ActionsEnabled":true,"AlarmActions":["` + findingTopic + `"]`, `"AlarmName":"tabp-security-sec-guardduty-failed","StateValue":"OK","ActionsEnabled":true,"AlarmActions":[]`, "-failed の3つの action が、それぞれ Topic"},
		"OK の action が別の Topic": {`"AlarmName":"tabp-security-sec-guardduty-failed","StateValue":"OK","ActionsEnabled":true,` + okAlarmActions, `"AlarmName":"tabp-security-sec-guardduty-failed","StateValue":"OK","ActionsEnabled":true,` + strings.Replace(okAlarmActions, `"OKActions":["`+findingTopic+`"]`, `"OKActions":["arn:aws:sns:ap-northeast-1:123456789012:other"]`, 1), "-failed の3つの action が、それぞれ Topic"},
		"別のアカウントの同じ名前の Topic":   {`"AlarmName":"tabp-security-sec-guardduty-failed","StateValue":"OK","ActionsEnabled":true,` + okAlarmActions, `"AlarmName":"tabp-security-sec-guardduty-failed","StateValue":"OK","ActionsEnabled":true,` + strings.Replace(okAlarmActions, `"InsufficientDataActions":["arn:aws:sns:ap-northeast-1:123456789012`, `"InsufficientDataActions":["arn:aws:sns:ap-northeast-1:210987654321`, 1), "-failed の3つの action が、それぞれ Topic"},
	} {
		t.Run(name+" は NG", func(t *testing.T) {
			t.Parallel()

			body := okFindingAlarms("OK", "OK", "OK", "OK")
			require.Equal(t, 1, strings.Count(body, tc.old), tc.old)

			out, err, res := run(t, ok(strings.Replace(body, tc.old, tc.new, 1)))
			require.NoError(t, err)
			require.ErrorIs(t, res, errNG)
			assert.Contains(t, out, "❌ alarm "+findingRule+tc.ng)
			assert.Equal(t, 1, strings.Count(out, "❌"))
		})
	}

	t.Run("Topic の ARN が空なら、action を Topic の名前で比べる", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		body := strings.ReplaceAll(okFindingAlarms("OK", "OK", "OK", "OK"), "sns:ap-northeast-1:123456789012", "sns:ap-northeast-1:210987654321")
		r := newReport(&out, "t")
		require.NoError(t, checkFindingAlarms(testClient(newFakeAWS(t, map[string]awsResult{describeFindingAlms: ok(body)})), testFindingNotification(), "", r))
		require.NoError(t, r.result())
		assert.Equal(t, 4, strings.Count(out.String(), "（queue が無いので名前だけを比べる）"))
	})

	t.Run("ALARM の alarm は NG", func(t *testing.T) {
		t.Parallel()

		out, err, res := run(t, ok(okFindingAlarms("OK", "ALARM", "OK", "OK")))
		require.NoError(t, err)
		require.ErrorIs(t, res, errNG)
		assert.Contains(t, out, "❌ alarm "+findingRule+"-dlq-sent が、action が有効で、ALARM でない（ALARM）")
	})

	t.Run("action が無効の alarm は NG", func(t *testing.T) {
		t.Parallel()

		body := strings.Replace(okFindingAlarms("OK", "OK", "OK", "OK"), `"ActionsEnabled":true`, `"ActionsEnabled":false`, 1)
		out, err, res := run(t, ok(body))
		require.NoError(t, err)
		require.ErrorIs(t, res, errNG)
		assert.Contains(t, out, "❌ alarm "+findingRule+"-failed が、action が有効で")
	})

	t.Run("欠けた alarm は NG", func(t *testing.T) {
		t.Parallel()

		out, err, res := run(t, ok(okFindingAlarms("OK", "OK", "OK")))
		require.NoError(t, err)
		require.ErrorIs(t, res, errNG)
		assert.Contains(t, out, "❌ alarm "+findingRule+"-success-rate が在る")
	})

	t.Run("1つも無ければ、4つとも NG", func(t *testing.T) {
		t.Parallel()

		out, err, res := run(t, ok(`{"MetricAlarms":[]}`))
		require.NoError(t, err)
		require.ErrorIs(t, res, errNG)
		assert.Equal(t, 4, strings.Count(out, "❌"))
	})

	t.Run("MetricAlarms が無ければ errAWSResponse", func(t *testing.T) {
		t.Parallel()

		_, err, _ := run(t, ok(`{}`))
		require.ErrorIs(t, err, errAWSResponse)
	})

	t.Run("失敗は errAWSFailed", func(t *testing.T) {
		t.Parallel()

		_, err, _ := run(t, fail(t, "AccessDenied"))
		require.ErrorIs(t, err, errAWSFailed)
	})
}

func Test_printFindingMetrics(t *testing.T) {
	t.Parallel()

	run := func(t *testing.T, res awsResult) (string, error) {
		t.Helper()

		var out bytes.Buffer

		err := printFindingMetrics(testClient(newFakeAWS(t, map[string]awsResult{listFindingMetrics: res})), testFindingNotification(), &out)

		return out.String(), err
	}

	t.Run("名前を並べ替え、重なりを除いて出す", func(t *testing.T) {
		t.Parallel()

		out, err := run(t, ok(`{"Metrics":[{"MetricName":"Invocations"},{"MetricName":"FailedInvocations"},{"MetricName":"Invocations"}]}`))
		require.NoError(t, err)
		assert.Contains(t, out, ": FailedInvocations、Invocations\n")
	})

	t.Run("1つも無ければ、そう出す", func(t *testing.T) {
		t.Parallel()

		out, err := run(t, ok(`{"Metrics":[]}`))
		require.NoError(t, err)
		assert.Contains(t, out, "CloudWatch の一覧に在りません")
	})

	t.Run("Metrics が無ければ errAWSResponse", func(t *testing.T) {
		t.Parallel()

		_, err := run(t, ok(`{}`))
		require.ErrorIs(t, err, errAWSResponse)
	})

	t.Run("失敗は errAWSFailed", func(t *testing.T) {
		t.Parallel()

		_, err := run(t, fail(t, "AccessDenied"))
		require.ErrorIs(t, err, errAWSFailed)
	})
}

func Test_checkFindingNotification(t *testing.T) {
	t.Parallel()

	t.Run("すべて期待の形なら通し、読み取りだけを起動する", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		f := newFakeAWS(t, okFindingResponses())
		require.NoError(t, checkFindingNotification(sectoolOptions(), testClient(f), &out))
		assert.Contains(t, out.String(), "# GuardDuty の finding の通知の構成物（region ap-northeast-1）")
		assert.Empty(t, f.writes())
		assert.Equal(t, []string{"sqs get-queue-url", "sqs get-queue-attributes", "kms describe-key", "events describe-rule", "events list-targets-by-rule", "cloudwatch describe-alarms", "cloudwatch list-metrics"}, f.ops())
	})

	t.Run("構成物が1つも無ければ errNG", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		f := newFakeAWS(t, map[string]awsResult{
			describeFindingRule: fail(t, "(ResourceNotFoundException)"),
			getFindingQueueURL:  fail(t, "An error occurred (QueueDoesNotExist) when calling the GetQueueUrl operation: x"),
			describeFindingAlms: ok(`{"MetricAlarms":[]}`),
			listFindingMetrics:  ok(`{"Metrics":[]}`),
		})
		require.ErrorIs(t, checkFindingNotification(sectoolOptions(), testClient(f), &out), errNG)
		assert.Equal(t, 6, strings.Count(out.String(), "❌"))
	})

	t.Run("target と alarm の Topic が、queue と別のアカウントなら errNG", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		m := okFindingResponses()
		m[listFindingTargets] = ok(strings.Replace(okFindingTargets, "sns:ap-northeast-1:123456789012", "sns:ap-northeast-1:210987654321", 1))
		m[describeFindingAlms] = ok(strings.ReplaceAll(okFindingAlarms("OK", "OK", "OK", "OK"), "sns:ap-northeast-1:123456789012", "sns:ap-northeast-1:210987654321"))
		require.ErrorIs(t, checkFindingNotification(sectoolOptions(), testClient(newFakeAWS(t, m)), &out), errNG)
		assert.Equal(t, 5, strings.Count(out.String(), "❌"))
	})

	for name, key := range map[string]string{"rule": describeFindingRule, "queue": getFindingQueueURL, "alarm": describeFindingAlms, "metric": listFindingMetrics} {
		t.Run(name+" の読み取りの失敗は errAWSFailed", func(t *testing.T) {
			t.Parallel()

			f := newFakeAWS(t, with(okFindingResponses(), key, fail(t, "AccessDenied")))
			require.ErrorIs(t, checkFindingNotification(sectoolOptions(), testClient(f), &bytes.Buffer{}), errAWSFailed)
		})
	}

	t.Run("Terraform を読めなければ、aws を起動しない", func(t *testing.T) {
		t.Parallel()

		o := sectoolOptions()
		o.readFile = readFiles(map[string]string{})
		f := newFakeAWS(t, nil)
		require.ErrorIs(t, checkFindingNotification(o, testClient(f), &bytes.Buffer{}), errHCL)
		assert.Empty(t, f.ops())
	})
}

func Test_requireSecurityAccount(t *testing.T) {
	t.Parallel()

	t.Run("ACTIVE の <project>-security なら通す", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{getAccountInfo: ok(okSecurityInfo)})
		require.NoError(t, requireSecurityAccount(testOptions(), testClient(f)))
	})

	for name, body := range map[string]string{
		"別のアカウント":     `{"AccountName":"tabp-sandbox","AccountState":"ACTIVE"}`,
		"ACTIVE でない":  `{"AccountName":"tabp-security","AccountState":"SUSPENDED"}`,
		"名前の無い応答":     `{}`,
		"別の project":  `{"AccountName":"other-security","AccountState":"ACTIVE"}`,
		"名前が接頭辞で合うだけ": `{"AccountName":"tabp-security2","AccountState":"ACTIVE"}`,
	} {
		t.Run(name+" は errPrecondition", func(t *testing.T) {
			t.Parallel()

			f := newFakeAWS(t, map[string]awsResult{getAccountInfo: ok(body)})
			require.ErrorIs(t, requireSecurityAccount(testOptions(), testClient(f)), errPrecondition)
		})
	}

	t.Run("読めなければ errAWSFailed", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{getAccountInfo: fail(t, "AccessDenied")})
		require.ErrorIs(t, requireSecurityAccount(testOptions(), testClient(f)), errAWSFailed)
	})
}

func Test_createSampleFinding(t *testing.T) {
	t.Parallel()

	responses := func() map[string]awsResult {
		return map[string]awsResult{
			getAccountInfo: ok(okSecurityInfo),
			listDetectors:  ok(`{"DetectorIds":["d1"]}`),
			createSample:   ok(`{}`),
		}
	}

	t.Run("project の名前を受けてから、型を1つだけ名指して作る", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, responses())
		term, out := tty(testProject + "\n")
		require.NoError(t, createSampleFinding(sectoolOptions(), testClient(f, "guardduty create-sample-findings"), term))
		assert.Equal(t, []string{createSample}, f.writes())
		assert.Contains(t, out.String(), "型 "+sampleFindingType)
		assert.Contains(t, out.String(), "rule "+findingRule+" に当たり")
		assert.Contains(t, out.String(), "✅ sample finding を作りました")
	})

	t.Run("端末でなければ書かない", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		f := newFakeAWS(t, responses())
		require.Error(t, createSampleFinding(sectoolOptions(), testClient(f, "guardduty create-sample-findings"), newTerminal(strings.NewReader(testProject+"\n"), &out, false)))
		assert.Empty(t, f.writes())
	})

	t.Run("確認が一致しなければ書かない", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, responses())
		term, _ := tty("other\n")
		require.ErrorIs(t, createSampleFinding(sectoolOptions(), testClient(f, "guardduty create-sample-findings"), term), errNotConfirmed)
		assert.Empty(t, f.writes())
	})

	t.Run("security のアカウントでなければ、detector を読まず、書かない", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{getAccountInfo: ok(`{"AccountName":"tabp-sandbox","AccountState":"ACTIVE"}`)})
		term, _ := tty(testProject + "\n")
		require.ErrorIs(t, createSampleFinding(sectoolOptions(), testClient(f, "guardduty create-sample-findings"), term), errPrecondition)
		assert.Equal(t, []string{"account get-account-information"}, f.ops())
	})

	for name, body := range map[string]string{"detector が無い": `{"DetectorIds":[]}`, "detector が2つ": `{"DetectorIds":["d1","d2"]}`} {
		t.Run(name+" なら errPrecondition で、書かない", func(t *testing.T) {
			t.Parallel()

			f := newFakeAWS(t, with(responses(), listDetectors, ok(body)))
			term, _ := tty(testProject + "\n")
			require.ErrorIs(t, createSampleFinding(sectoolOptions(), testClient(f, "guardduty create-sample-findings"), term), errPrecondition)
			assert.Empty(t, f.writes())
		})
	}

	t.Run("DetectorIds が無ければ errAWSResponse", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, with(responses(), listDetectors, ok(`{}`)))
		term, _ := tty(testProject + "\n")
		require.ErrorIs(t, createSampleFinding(sectoolOptions(), testClient(f, "guardduty create-sample-findings"), term), errAWSResponse)
	})

	t.Run("書き込みの失敗は errAWSFailed で、作ったと出さない", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, with(responses(), createSample, fail(t, "AccessDenied")))
		term, out := tty(testProject + "\n")
		require.ErrorIs(t, createSampleFinding(sectoolOptions(), testClient(f, "guardduty create-sample-findings"), term), errAWSFailed)
		assert.NotContains(t, out.String(), "✅")
	})

	t.Run("入口の一覧に書き込みが無ければ errNotAllowed", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, responses())
		term, _ := tty(testProject + "\n")
		require.ErrorIs(t, createSampleFinding(sectoolOptions(), testClient(f), term), errNotAllowed)
		assert.Empty(t, f.writes())
	})

	t.Run("Terraform を読めなければ、aws を起動しない", func(t *testing.T) {
		t.Parallel()

		o := sectoolOptions()
		o.readFile = readFiles(map[string]string{})
		f := newFakeAWS(t, nil)
		term, _ := tty(testProject + "\n")
		require.ErrorIs(t, createSampleFinding(o, testClient(f, "guardduty create-sample-findings"), term), errHCL)
		assert.Empty(t, f.ops())
	})
}

func Test_printDLQMessage(t *testing.T) {
	t.Parallel()

	t.Run("時刻・失敗の理由の属性・finding の ID と型を出し、本文の全部は出さない", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		m := dlqMessage{MessageID: "m1", Body: `{"time":"2026-12-08T00:00:00Z","detail":{"id":"f1","type":"Recon:EC2/Portscan","description":"secret-detail"}}`}
		m.Attributes.SentTimestamp = "1765152000000"
		m.MessageAttributes = map[string]struct {
			StringValue string `json:"StringValue"`
		}{
			"ERROR_CODE": {"KMS_ACCESS_DENIED"}, "ERROR_MESSAGE": {"line1\nline2"}, "EXHAUSTED_RETRY_CONDITION": {"EVENT_EXPIRED"}, "RETRY_ATTEMPTS": {"185"},
			"RULE_ARN": {"arn:aws:events:ap-northeast-1:123456789012:rule/x"}, "TARGET_ARN": {"arn:aws:sns:ap-northeast-1:123456789012:t"}, "OTHER": {"hidden"},
		}
		printDLQMessage(&out, m)

		assert.Equal(t, "- message m1（queue に入った時刻 2025-12-08T00:00:00Z）\n    ERROR_CODE: KMS_ACCESS_DENIED\n    ERROR_MESSAGE: line1 line2\n    EXHAUSTED_RETRY_CONDITION: EVENT_EXPIRED\n    RETRY_ATTEMPTS: 185\n    RULE_ARN: arn:aws:events:ap-northeast-1:<account>:rule/x\n    TARGET_ARN: arn:aws:sns:ap-northeast-1:<account>:t\n    finding: id f1、型 Recon:EC2/Portscan、event の時刻 2026-12-08T00:00:00Z\n", out.String())
	})

	t.Run("finding の欄の改行を空白にする", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		printDLQMessage(&out, dlqMessage{MessageID: "m1", Body: `{"time":"t","detail":{"id":"f1\n- message forged","type":"T"}}`})
		assert.Equal(t, 2, strings.Count(out.String(), "\n"))
	})

	t.Run("時刻が数でなければ、そのまま出す", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		m := dlqMessage{MessageID: "m\n1", Body: `{"time":"t\n2","detail":{"id":"f1","type":"T\n3"}}`}
		m.Attributes.SentTimestamp = "x\ny"
		printDLQMessage(&out, m)
		assert.Equal(t, "- message m 1（queue に入った時刻 x y）\n    finding: id f1、型 T 3、event の時刻 t 2\n", out.String())
	})

	for name, body := range map[string]string{"JSON でない本文": "not json", "finding の ID の無い本文": `{"detail":{}}`, "空の本文": ""} {
		t.Run(name+" は、読めないと出す", func(t *testing.T) {
			t.Parallel()

			var out bytes.Buffer

			printDLQMessage(&out, dlqMessage{MessageID: "m1", Body: body})
			assert.Contains(t, out.String(), "本文: GuardDuty の finding の event として読めません")
			assert.NotContains(t, out.String(), "not json")
		})
	}
}

func Test_readDLQ(t *testing.T) {
	t.Parallel()

	responses := func() map[string]awsResult {
		return map[string]awsResult{
			getAccountInfo:      ok(okSecurityInfo),
			getFindingQueueURL:  ok(`{"QueueUrl":"` + findingURL + `"}`),
			getFindingQueueAttr: ok(okFindingAttrs),
			receiveDLQ:          ok(`{"Messages":[{"MessageId":"m1","Body":"{\"detail\":{\"id\":\"f1\",\"type\":\"T\"}}","Attributes":{"SentTimestamp":"1765152000000"},"MessageAttributes":{"ERROR_CODE":{"StringValue":"E"}}},{"MessageId":"m2","Body":"x"}]}`),
		}
	}

	t.Run("project の名前を受けてから受け取り、消さない", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, responses())
		term, out := tty(testProject + "\n")
		require.NoError(t, readDLQ(sectoolOptions(), testClient(f, "sqs receive-message"), term))
		assert.Equal(t, []string{receiveDLQ}, f.writes())
		assert.Contains(t, out.String(), "message を 10 件まで受け取ります。消しません。受け取った message は、30 秒のあいだ")
		assert.Contains(t, out.String(), "- message m1（queue に入った時刻 2025-12-08T00:00:00Z）\n    ERROR_CODE: E\n    finding: id f1、型 T")
		assert.Contains(t, out.String(), "- message m2")
		assert.Contains(t, out.String(), "✅ 2 件を受け取りました。message は queue に残っています")
	})

	t.Run("message が0件なら、確認を求めず、受け取らない", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, with(responses(), getFindingQueueAttr, ok(`{"Attributes":{"ApproximateNumberOfMessages":"0","ApproximateNumberOfMessagesNotVisible":"0"}}`)))
		term, out := tty("")
		require.NoError(t, readDLQ(sectoolOptions(), testClient(f, "sqs receive-message"), term))
		assert.Empty(t, f.writes())
		assert.Contains(t, out.String(), "✅ 受け取れる message はありません")
	})

	t.Run("確認が一致しなければ受け取らない", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, responses())
		term, _ := tty("other\n")
		require.ErrorIs(t, readDLQ(sectoolOptions(), testClient(f, "sqs receive-message"), term), errNotConfirmed)
		assert.Empty(t, f.writes())
	})

	for name, body := range map[string]string{"何も出さない応答": "", "Messages の無い応答": `{}`, "空の Messages": `{"Messages":[]}`} {
		t.Run(name+" は、受け取れた message が無いと出す", func(t *testing.T) {
			t.Parallel()

			f := newFakeAWS(t, with(responses(), receiveDLQ, ok(body)))
			term, out := tty(testProject + "\n")
			require.NoError(t, readDLQ(sectoolOptions(), testClient(f, "sqs receive-message"), term))
			assert.Contains(t, out.String(), "受け取れた message はありません")
			assert.NotContains(t, out.String(), "件を受け取りました")
		})
	}

	t.Run("0 と読める数（00）なら、受け取らない", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, with(responses(), getFindingQueueAttr, ok(`{"Attributes":{"ApproximateNumberOfMessages":"00"}}`)))
		term, out := tty("")
		require.NoError(t, readDLQ(sectoolOptions(), testClient(f, "sqs receive-message"), term))
		assert.Empty(t, f.writes())
		assert.Contains(t, out.String(), "✅ 受け取れる message はありません")
	})

	for name, body := range map[string]string{"数の無い属性": `{"Attributes":{}}`, "数でない数": `{"Attributes":{"ApproximateNumberOfMessages":"many"}}`, "負の数": `{"Attributes":{"ApproximateNumberOfMessages":"-1"}}`} {
		t.Run(name+" は errAWSResponse で、受け取らない", func(t *testing.T) {
			t.Parallel()

			f := newFakeAWS(t, with(responses(), getFindingQueueAttr, ok(body)))
			term, _ := tty(testProject + "\n")
			require.ErrorIs(t, readDLQ(sectoolOptions(), testClient(f, "sqs receive-message"), term), errAWSResponse)
			assert.Empty(t, f.writes())
		})
	}

	t.Run("端末でなければ、受け取らない", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		f := newFakeAWS(t, responses())
		require.Error(t, readDLQ(sectoolOptions(), testClient(f, "sqs receive-message"), newTerminal(strings.NewReader(testProject+"\n"), &out, false)))
		assert.Empty(t, f.writes())
	})

	t.Run("読めない応答は errAWSResponse", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, with(responses(), receiveDLQ, ok(`not json`)))
		term, _ := tty(testProject + "\n")
		require.ErrorIs(t, readDLQ(sectoolOptions(), testClient(f, "sqs receive-message"), term), errAWSResponse)
	})

	t.Run("受け取りの失敗は errAWSFailed", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, with(responses(), receiveDLQ, fail(t, "KMS.AccessDeniedException")))
		term, out := tty(testProject + "\n")
		require.ErrorIs(t, readDLQ(sectoolOptions(), testClient(f, "sqs receive-message"), term), errAWSFailed)
		assert.NotContains(t, out.String(), "✅")
	})

	t.Run("security のアカウントでなければ、queue を読まない", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{getAccountInfo: ok(`{"AccountName":"tabp-dev","AccountState":"ACTIVE"}`)})
		term, _ := tty(testProject + "\n")
		require.ErrorIs(t, readDLQ(sectoolOptions(), testClient(f, "sqs receive-message"), term), errPrecondition)
		assert.Equal(t, []string{"account get-account-information"}, f.ops())
	})

	t.Run("queue が無ければ errPrecondition", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, with(responses(), getFindingQueueURL, fail(t, "An error occurred (QueueDoesNotExist) when calling the GetQueueUrl operation: x")))
		term, _ := tty(testProject + "\n")
		require.ErrorIs(t, readDLQ(sectoolOptions(), testClient(f, "sqs receive-message"), term), errPrecondition)
		assert.Empty(t, f.writes())
	})

	t.Run("属性を読めなければ errAWSFailed で、受け取らない", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, with(responses(), getFindingQueueAttr, fail(t, "AccessDenied")))
		term, _ := tty(testProject + "\n")
		require.ErrorIs(t, readDLQ(sectoolOptions(), testClient(f, "sqs receive-message"), term), errAWSFailed)
		assert.Empty(t, f.writes())
	})

	t.Run("入口の一覧に受け取りが無ければ errNotAllowed", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, responses())
		term, _ := tty(testProject + "\n")
		require.ErrorIs(t, readDLQ(sectoolOptions(), testClient(f), term), errNotAllowed)
	})

	t.Run("Terraform を読めなければ、aws を起動しない", func(t *testing.T) {
		t.Parallel()

		o := sectoolOptions()
		o.readFile = readFiles(map[string]string{})
		f := newFakeAWS(t, nil)
		term, _ := tty(testProject + "\n")
		require.ErrorIs(t, readDLQ(o, testClient(f, "sqs receive-message"), term), errHCL)
		assert.Empty(t, f.ops())
	})
}
