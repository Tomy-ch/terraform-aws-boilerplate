package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path"
	"strings"
	"sync"
	"testing"
	"time"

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

const (
	usageMainTF = `locals {
	name = "${var.project}-security-sec-cloudtrail-logs"
}

module "log_group" {
	source = "./internal/trail-log-group"

	name = local.name
}
`
	usageAlarmTF = `locals {
	patterns = {
		"root-usage"  = "{$.a = \"${local.x}\"}"
		"assume-root" = "{$.b = 1}"
	}
}

resource "aws_cloudwatch_log_metric_filter" "this" {
	for_each = local.patterns

	name = "${var.name}-${each.key}"
}

resource "aws_cloudwatch_metric_alarm" "this" {
	for_each = aws_cloudwatch_log_metric_filter.this

	alarm_name         = each.value.name
	period             = 60
	evaluation_periods = 2
}
`
	usageAlarm      = "tabp-security-sec-cloudtrail-logs-root-usage"
	usageAlarmARN   = "arn:aws:cloudwatch:ap-northeast-1:123456789012:alarm:" + usageAlarm
	describeUsage   = "cloudwatch describe-alarms --alarm-names " + usageAlarm
	setUsageAlarm   = "cloudwatch set-alarm-state --alarm-name " + usageAlarm + " --state-value ALARM --state-reason " + usageAlarmReason
	usageAlarmWrite = "cloudwatch set-alarm-state"
	usageBefore     = "2026-12-11T00:00:00.000Z"
	usageAfter      = "2026-12-11T00:05:00.000Z"
)

func usageFiles(alarmTF string) map[string]string {
	return map[string]string{path.Join(testUsecase, sectoolMainFile): usageMainTF, path.Join(testUsecase, usageAlarmFile): alarmTF}
}

// usageClock は、sleep と、aws の呼び出しにかかる時間で進む時計。sleeps は、sleep に渡された時間の列。
type usageClock struct {
	mu     sync.Mutex
	t      time.Time
	sleeps []time.Duration
}

func (k *usageClock) now() time.Time {
	k.mu.Lock()
	defer k.mu.Unlock()

	return k.t
}

func (k *usageClock) sleep(d time.Duration) {
	k.mu.Lock()
	defer k.mu.Unlock()

	k.t = k.t.Add(d)
	k.sleeps = append(k.sleeps, d)
}

func (k *usageClock) options(alarmTF string) options {
	o := testOptionsUC(usageFiles(alarmTF))
	o.now, o.sleep = k.now, k.sleep

	return o
}

// client は、aws の呼び出しのたびに、"<service> <operation>" ごとの delays の先頭の時間だけ時計を進める client。応答を受け取った
// 時点の時刻が、その時間だけ後になる。
func (k *usageClock) client(f *fakeAWS, delays map[string][]time.Duration, writes ...string) *client {
	c := testClient(f, writes...)
	inner := c.aws
	c.aws = func(args ...string) awsResult {
		r := inner(args...)

		k.mu.Lock()
		defer k.mu.Unlock()

		key := args[0] + " " + args[1]
		if q := delays[key]; len(q) > 0 {
			k.t = k.t.Add(q[0])
			delays[key] = q[1:]
		}

		return r
	}

	return c
}

// clockWriter は、trigger を含む出力を受けたときに、時計を delay だけ進める端末の出力。
type clockWriter struct {
	bytes.Buffer

	k       *usageClock
	trigger string
	delay   time.Duration
}

func (w *clockWriter) Write(p []byte) (int, error) {
	if strings.Contains(string(p), w.trigger) {
		w.k.mu.Lock()
		w.k.t = w.k.t.Add(w.delay)
		w.k.mu.Unlock()
	}

	return w.Buffer.Write(p)
}

// usageOptions は、sleep で時計を進める options。
func usageOptions(alarmTF string) options {
	return (&usageClock{t: testNow}).options(alarmTF)
}

func usageAlarmJSON(name, arn, state, at, actions string) string {
	return `{"AlarmName":"` + name + `","AlarmArn":"` + arn + `","StateValue":"` + state + `","StateUpdatedTimestamp":"` + at + `",` + actions + `}`
}

func usageResponse(alarms ...string) awsResult {
	return ok(`{"MetricAlarms":[` + strings.Join(alarms, ",") + `]}`)
}

func usageState(state, at string) awsResult {
	return usageResponse(usageAlarmJSON(usageAlarm, usageAlarmARN, state, at, `"ActionsEnabled":true,`+okAlarmActions))
}

// usagePatterns は、usageAlarmTF の patterns の式だけを expr に替えたもの。
func usagePatterns(expr string) string {
	start := strings.Index(usageAlarmTF, "patterns = {")
	end := strings.Index(usageAlarmTF, "\t}\n}\n") + len("\t}")

	return usageAlarmTF[:start] + "patterns = " + expr + usageAlarmTF[end:]
}

func Test_positiveLiteral(t *testing.T) {
	t.Parallel()

	block := func(t *testing.T, src string) *hclsyntax.Block {
		t.Helper()

		body, err := parseFile(readFiles(map[string]string{"x.tf": `resource "a" "b" {` + "\n" + src + "\n}\n"}), "x.tf")
		require.NoError(t, err)

		return body.Blocks[0]
	}

	t.Run("正の整数のリテラルを返す", func(t *testing.T) {
		t.Parallel()

		n, err := positiveLiteral(block(t, "period = 60"), "period")
		require.NoError(t, err)
		assert.Equal(t, int64(60), n)
	})

	t.Run("1 を受ける", func(t *testing.T) {
		t.Parallel()

		n, err := positiveLiteral(block(t, "period = 1"), "period")
		require.NoError(t, err)
		assert.Equal(t, int64(1), n)
	})

	for name, src := range map[string]string{
		"0":            "period = 0",
		"負":            "period = -1",
		"小数":           "period = 1.5",
		"文字列":          `period = "60"`,
		"変数":           "period = var.p",
		"argument が無い": "other = 1",
	} {
		t.Run(name+" なら errDeclShape", func(t *testing.T) {
			t.Parallel()

			_, err := positiveLiteral(block(t, src), "period")
			require.ErrorIs(t, err, errDeclShape)
		})
	}
}

func Test_parseFileSource(t *testing.T) {
	t.Parallel()

	t.Run("解釈した body と元の bytes を返す", func(t *testing.T) {
		t.Parallel()

		body, src, err := parseFileSource(readFiles(map[string]string{"x.tf": "a = 1\n"}), "x.tf")
		require.NoError(t, err)
		assert.Contains(t, body.Attributes, "a")
		assert.Equal(t, "a = 1\n", string(src))
	})

	t.Run("読めなければ errHCL", func(t *testing.T) {
		t.Parallel()

		_, _, err := parseFileSource(readFiles(map[string]string{}), "x.tf")
		require.ErrorIs(t, err, errHCL)
	})
}

func Test_attrSource(t *testing.T) {
	t.Parallel()

	body, src, err := parseFileSource(readFiles(map[string]string{"x.tf": "resource \"a\" \"b\" {\n  name = \"${var.name}-${each.key}\"\n}\n"}), "x.tf")
	require.NoError(t, err)

	t.Run("式の字面を返す", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, `"${var.name}-${each.key}"`, attrSource(body.Blocks[0], "name", src))
	})

	t.Run("attr が無ければ空", func(t *testing.T) {
		t.Parallel()
		assert.Empty(t, attrSource(body.Blocks[0], "other", src))
	})
}

func Test_checkUsageAlarmModule(t *testing.T) {
	t.Parallel()

	check := func(t *testing.T, src string) error {
		t.Helper()

		body, b, err := parseFileSource(readFiles(map[string]string{"x.tf": src}), "x.tf")
		require.NoError(t, err)

		return checkUsageAlarmModule(body, b)
	}

	t.Run("source と name が期待の形なら通す", func(t *testing.T) {
		t.Parallel()
		require.NoError(t, check(t, usageMainTF))
	})

	for name, src := range map[string]string{
		"module が無い":    "locals {}\n",
		"module が2つ":    usageMainTF + "\nmodule \"log_group\" {\n\tsource = \"./internal/trail-log-group\"\n\tname = local.name\n}\n",
		"name が別の値":     strings.Replace(usageMainTF, "name = local.name", "name = \"x\"", 1),
		"source が別の場所":  strings.Replace(usageMainTF, "./internal/trail-log-group", "./internal/other", 1),
		"name が無い":      strings.Replace(usageMainTF, "name = local.name", "", 1),
		"name が名前の違う参照": strings.Replace(usageMainTF, "name = local.name", "name = local.other", 1),
	} {
		t.Run(name+"なら errDeclShape", func(t *testing.T) {
			t.Parallel()
			require.ErrorIs(t, check(t, src), errDeclShape)
		})
	}
}

func Test_readUsageAlarms(t *testing.T) {
	t.Parallel()

	t.Run("接頭辞を project で評価し、種類を宣言の順に、評価の長さを period × evaluation_periods で読む", func(t *testing.T) {
		t.Parallel()

		got, err := readUsageAlarms(usageOptions(usageAlarmTF))
		require.NoError(t, err)
		assert.Equal(t, usageAlarms{prefix: "tabp-security-sec-cloudtrail-logs", kinds: []string{"root-usage", "assume-root"}, evaluation: 2 * time.Minute}, got)
	})

	t.Run("実物の usecase から読める", func(t *testing.T) {
		t.Parallel()

		o := testOptions()
		o.usecase, o.readFile = realSectoolDir, os.ReadFile
		got, err := readUsageAlarms(o)
		require.NoError(t, err)
		assert.NotEmpty(t, got.kinds)
	})

	t.Run("usecase の main.tf を読めなければ errHCL", func(t *testing.T) {
		t.Parallel()

		o := usageOptions(usageAlarmTF)
		o.readFile = readFiles(map[string]string{path.Join(testUsecase, usageAlarmFile): usageAlarmTF})
		_, err := readUsageAlarms(o)
		require.ErrorIs(t, err, errHCL)
	})

	t.Run("trail-log-group の main.tf を読めなければ errHCL", func(t *testing.T) {
		t.Parallel()

		o := usageOptions(usageAlarmTF)
		o.readFile = readFiles(map[string]string{path.Join(testUsecase, sectoolMainFile): usageMainTF})
		_, err := readUsageAlarms(o)
		require.ErrorIs(t, err, errHCL)
	})

	for name, src := range map[string]string{
		"patterns が無い":             strings.Replace(usageAlarmTF, "patterns = {", "other = {", 1),
		"patterns が object でない":    usagePatterns("[]"),
		"patterns が空":              usagePatterns("{}"),
		"key が空文字":                 usagePatterns(`{ "" = "x" }`),
		"key が重なる":                 strings.Replace(usageAlarmTF, `"assume-root" =`, `"root-usage" =`, 1),
		"key が変数":                  strings.Replace(usageAlarmTF, `"assume-root" =`, `(var.k) =`, 1),
		"metric filter が無い":        strings.Replace(usageAlarmTF, `resource "aws_cloudwatch_log_metric_filter" "this"`, `resource "x" "this"`, 1),
		"alarm が無い":                strings.Replace(usageAlarmTF, `resource "aws_cloudwatch_metric_alarm" "this"`, `resource "x" "this"`, 1),
		"alarm が2つ":                usageAlarmTF + "\nresource \"aws_cloudwatch_metric_alarm\" \"other\" {}\n",
		"filter の for_each が別の値":   strings.Replace(usageAlarmTF, "for_each = local.patterns", "for_each = local.other", 1),
		"filter の名前が別の形":           strings.Replace(usageAlarmTF, `name = "${var.name}-${each.key}"`, `name = "${var.name}_${each.key}"`, 1),
		"alarm の for_each が別の値":    strings.Replace(usageAlarmTF, "for_each = aws_cloudwatch_log_metric_filter.this", "for_each = local.patterns", 1),
		"alarm の名前が filter の名前でない": strings.Replace(usageAlarmTF, "alarm_name         = each.value.name", `alarm_name         = "x-${each.key}"`, 1),
		"filter の宣言の名前が this でない":  strings.Replace(usageAlarmTF, `resource "aws_cloudwatch_log_metric_filter" "this"`, `resource "aws_cloudwatch_log_metric_filter" "other"`, 1),
		"period が0":                strings.Replace(usageAlarmTF, "period             = 60", "period             = 0", 1),
		"evaluation_periods が変数":   strings.Replace(usageAlarmTF, "evaluation_periods = 2", "evaluation_periods = var.n", 1),
	} {
		t.Run(name+" なら errDeclShape", func(t *testing.T) {
			t.Parallel()

			_, err := readUsageAlarms(usageOptions(src))
			require.ErrorIs(t, err, errDeclShape)
		})
	}

	t.Run("接頭辞が文字列の式でなければ errDeclShape", func(t *testing.T) {
		t.Parallel()

		o := usageOptions(usageAlarmTF)
		o.readFile = readFiles(withFile(usageFiles(usageAlarmTF), sectoolMainFile, strings.Replace(usageMainTF, `"${var.project}-security-sec-cloudtrail-logs"`, "var.missing", 1)))
		_, err := readUsageAlarms(o)
		require.ErrorIs(t, err, errDeclShape)
	})

	t.Run("module が name に local.name を渡さなければ errDeclShape", func(t *testing.T) {
		t.Parallel()

		o := usageOptions(usageAlarmTF)
		o.readFile = readFiles(withFile(usageFiles(usageAlarmTF), sectoolMainFile, strings.Replace(usageMainTF, "name = local.name", `name = "other"`, 1)))
		_, err := readUsageAlarms(o)
		require.ErrorIs(t, err, errDeclShape)
	})
}

func Test_usageAlarmName(t *testing.T) {
	t.Parallel()

	a := usageAlarms{prefix: "p", kinds: []string{"root-usage", "assume-root"}}

	t.Run("種類が空なら宣言の先頭", func(t *testing.T) {
		t.Parallel()

		got, err := usageAlarmName(a, "")
		require.NoError(t, err)
		assert.Equal(t, "p-root-usage", got)
	})

	t.Run("宣言の種類を選べる", func(t *testing.T) {
		t.Parallel()

		got, err := usageAlarmName(a, "assume-root")
		require.NoError(t, err)
		assert.Equal(t, "p-assume-root", got)
	})

	t.Run("宣言に無い種類は errUsage で、選べる種類を出す", func(t *testing.T) {
		t.Parallel()

		_, err := usageAlarmName(a, "other")
		require.ErrorIs(t, err, errUsage)
		assert.Contains(t, err.Error(), "root-usage・assume-root")
	})
}

func Test_describeUsageAlarm(t *testing.T) {
	t.Parallel()

	t.Run("1つ返れば、その状態を返す", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{describeUsage: usageState("OK", usageBefore)})
		got, found, err := describeUsageAlarm(testClient(f), usageAlarm)
		require.NoError(t, err)
		assert.True(t, found)
		assert.Equal(t, usageAlarmState{
			AlarmName: usageAlarm, AlarmArn: usageAlarmARN, StateValue: "OK", StateUpdatedTimestamp: json.RawMessage(`"` + usageBefore + `"`), ActionsEnabled: true,
			AlarmActions: []string{findingTopic}, OKActions: []string{findingTopic}, InsufficientDataActions: []string{findingTopic},
			updated: time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC),
		}, got)
	})

	t.Run("状態の時刻が秒の数でも、時刻に読む", func(t *testing.T) {
		t.Parallel()

		body := strings.Replace(string(usageState("OK", usageBefore).stdout), `"StateUpdatedTimestamp":"`+usageBefore+`"`, `"StateUpdatedTimestamp":1765411200`, 1)
		f := newFakeAWS(t, map[string]awsResult{describeUsage: ok(body)})
		got, _, err := describeUsageAlarm(testClient(f), usageAlarm)
		require.NoError(t, err)
		assert.True(t, got.updated.Equal(time.Date(2025, 12, 11, 0, 0, 0, 0, time.UTC)))
	})

	for _, state := range usageAlarmStates {
		t.Run("状態 "+state+" を受ける", func(t *testing.T) {
			t.Parallel()

			f := newFakeAWS(t, map[string]awsResult{describeUsage: usageState(state, usageBefore)})
			got, _, err := describeUsageAlarm(testClient(f), usageAlarm)
			require.NoError(t, err)
			assert.Equal(t, state, got.StateValue)
		})
	}

	t.Run("1つも無ければ found が false", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{describeUsage: usageResponse()})
		_, found, err := describeUsageAlarm(testClient(f), usageAlarm)
		require.NoError(t, err)
		assert.False(t, found)
	})

	for name, r := range map[string]awsResult{
		"MetricAlarms が無い": ok(`{}`),
		"別の名前の alarm":      usageResponse(usageAlarmJSON("other", usageAlarmARN, "OK", usageBefore, `"ActionsEnabled":true`)),
		"2つ返る":             usageResponse(usageAlarmJSON(usageAlarm, usageAlarmARN, "OK", usageBefore, `"ActionsEnabled":true`), usageAlarmJSON(usageAlarm, usageAlarmARN, "OK", usageBefore, `"ActionsEnabled":true`)),
		"状態が空":             usageState("", usageBefore),
		"状態が未知の値":          usageState("ok", usageBefore),
		"状態の時刻が空":          usageState("OK", ""),
		"状態の時刻が時刻でない":      usageState("OK", "yesterday"),
		"状態の時刻の欄が無い":       usageResponse(`{"AlarmName":"` + usageAlarm + `","AlarmArn":"` + usageAlarmARN + `","StateValue":"OK"}`),
	} {
		t.Run(name+"なら errAWSResponse", func(t *testing.T) {
			t.Parallel()

			f := newFakeAWS(t, map[string]awsResult{describeUsage: r})
			_, _, err := describeUsageAlarm(testClient(f), usageAlarm)
			require.ErrorIs(t, err, errAWSResponse)
		})
	}

	t.Run("失敗は errAWSFailed", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{describeUsage: fail(t, "AccessDenied")})
		_, _, err := describeUsageAlarm(testClient(f), usageAlarm)
		require.ErrorIs(t, err, errAWSFailed)
	})
}

func Test_usageTopicARN(t *testing.T) {
	t.Parallel()

	st := usageAlarmState{AlarmName: usageAlarm, AlarmArn: usageAlarmARN}

	t.Run("alarm と同じ partition・リージョン・アカウントの Topic の ARN を返す", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, findingTopic, usageTopicARN(testOptions(), st))
	})

	t.Run("別の partition・リージョン・アカウントでも、その alarm の値から組む", func(t *testing.T) {
		t.Parallel()

		got := usageTopicARN(testOptions(), usageAlarmState{AlarmName: usageAlarm, AlarmArn: "arn:aws-us-gov:cloudwatch:us-gov-west-1:210987654321:alarm:" + usageAlarm})
		assert.Equal(t, "arn:aws-us-gov:sns:us-gov-west-1:210987654321:tabp-security-ops-notification", got)
	})

	for name, arn := range map[string]string{
		"別の alarm の ARN":  strings.Replace(usageAlarmARN, usageAlarm, "other", 1),
		"alarm の ARN でない": strings.Replace(usageAlarmARN, ":cloudwatch:", ":sns:", 1),
		"arn で始まらない":      strings.Replace(usageAlarmARN, "arn:", "urn:", 1),
		"alarm の欄でない":     strings.Replace(usageAlarmARN, ":alarm:", ":alarms:", 1),
		"アカウントが12桁でない":    strings.Replace(usageAlarmARN, "123456789012", "1234", 1),
		"欄の数が違う":          usageAlarmARN + ":x",
		"空":               "",
	} {
		t.Run(name+"なら空", func(t *testing.T) {
			t.Parallel()
			assert.Empty(t, usageTopicARN(testOptions(), usageAlarmState{AlarmName: usageAlarm, AlarmArn: arn}))
		})
	}
}

func Test_requireUsageAlarmReady(t *testing.T) {
	t.Parallel()

	t.Run("期待の形なら、その状態を返す", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{describeUsage: usageState("OK", usageBefore)})
		st, err := requireUsageAlarmReady(testOptions(), testClient(f), usageAlarm)
		require.NoError(t, err)
		assert.True(t, st.updated.Equal(time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)))
	})

	other := "arn:aws:sns:ap-northeast-1:123456789012:other"
	actions := func(alarm, okA, insufficient string) string {
		return `"ActionsEnabled":true,"AlarmActions":[` + alarm + `],"OKActions":[` + okA + `],"InsufficientDataActions":[` + insufficient + `]`
	}
	topic := `"` + findingTopic + `"`

	for name, r := range map[string]awsResult{
		"alarm が無い":                usageResponse(),
		"ALARM":                    usageState("ALARM", usageBefore),
		"INSUFFICIENT_DATA":        usageState("INSUFFICIENT_DATA", usageBefore),
		"action が無効":               usageResponse(usageAlarmJSON(usageAlarm, usageAlarmARN, "OK", usageBefore, `"ActionsEnabled":false,`+okAlarmActions)),
		"ALARM の宛先が無い":             usageResponse(usageAlarmJSON(usageAlarm, usageAlarmARN, "OK", usageBefore, actions("", topic, topic))),
		"OK の宛先が無い":                usageResponse(usageAlarmJSON(usageAlarm, usageAlarmARN, "OK", usageBefore, actions(topic, "", topic))),
		"INSUFFICIENT_DATA の宛先が無い": usageResponse(usageAlarmJSON(usageAlarm, usageAlarmARN, "OK", usageBefore, actions(topic, topic, ""))),
		"ALARM の宛先に別の action が併存":  usageResponse(usageAlarmJSON(usageAlarm, usageAlarmARN, "OK", usageBefore, actions(topic+`,"`+other+`"`, topic, topic))),
		"OK の宛先が別の Topic":          usageResponse(usageAlarmJSON(usageAlarm, usageAlarmARN, "OK", usageBefore, actions(topic, `"`+other+`"`, topic))),
		"宛先が別のアカウントの同じ名前の Topic": usageResponse(usageAlarmJSON(usageAlarm, usageAlarmARN, "OK", usageBefore, actions(`"`+strings.Replace(findingTopic, "123456789012", "210987654321", 1)+`"`, topic, topic))),
		"alarm が別のリージョンに在る":      usageResponse(usageAlarmJSON(usageAlarm, strings.Replace(usageAlarmARN, "ap-northeast-1", "us-east-1", 1), "OK", usageBefore, `"ActionsEnabled":true,`+strings.ReplaceAll(okAlarmActions, "ap-northeast-1", "us-east-1"))),
		"alarm の ARN が読めない":      usageResponse(usageAlarmJSON(usageAlarm, "", "OK", usageBefore, `"ActionsEnabled":true,`+okAlarmActions)),
	} {
		t.Run(name+"なら errPrecondition", func(t *testing.T) {
			t.Parallel()

			f := newFakeAWS(t, map[string]awsResult{describeUsage: r})
			_, err := requireUsageAlarmReady(testOptions(), testClient(f), usageAlarm)
			require.ErrorIs(t, err, errPrecondition)
		})
	}

	t.Run("読み取りの失敗は errAWSFailed", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{describeUsage: fail(t, "AccessDenied")})
		_, err := requireUsageAlarmReady(testOptions(), testClient(f), usageAlarm)
		require.ErrorIs(t, err, errAWSFailed)
	})
}

func Test_checkUsageAlarmNotify(t *testing.T) {
	t.Parallel()

	world := func(t *testing.T, states ...awsResult) *fakeAWS {
		t.Helper()

		f := newFakeAWS(t, map[string]awsResult{getAccountInfo: ok(okSecurityInfo), setUsageAlarm: ok("")})
		f.seq = map[string][]awsResult{describeUsage: states}

		return f
	}

	ready := []awsResult{usageState("OK", usageBefore), usageState("OK", usageBefore)}
	alarms := func(n int) []awsResult {
		out := []awsResult{}
		for range n {
			out = append(out, usageState("ALARM", usageAfter))
		}

		return out
	}
	run := func(t *testing.T, o options, f *fakeAWS) (string, error) {
		t.Helper()

		term, out := tty(testProject + "\n")
		err := checkUsageAlarmNotify(o, testClient(f, usageAlarmWrite), term)

		return out.String(), err
	}

	t.Run("project の名前を受け、読み直してから、宣言の先頭の alarm だけを ALARM にし、打ち込みの後の時刻と違う OK まで読み直す", func(t *testing.T) {
		t.Parallel()

		// 打ち込みの前の OK(A) と後の OK(B) で時刻が違う。書いた後の OK(B) は戻ったと数えず、OK(C) で通す。
		f := world(t, usageState("OK", "2026-12-10T23:59:00.000Z"), usageState("OK", usageBefore), usageState("OK", usageBefore), usageState("OK", usageAfter))
		out, err := run(t, usageOptions(usageAlarmTF), f)
		require.NoError(t, err)
		assert.Equal(t, []string{setUsageAlarm}, f.writes())
		assert.Equal(t, []string{getAccountInfo, describeUsage, describeUsage, setUsageAlarm, describeUsage, describeUsage}, f.joined())

		for _, call := range f.calls {
			assert.Equal(t, []string{"--region", testRegion}, call[len(call)-2:], call)
		}

		assert.Contains(t, out, "alarm "+usageAlarm+" の状態を ALARM にします。security の Slack の channel に、この alarm の ALARM の通知が1通届き")
		assert.Contains(t, out, "10m0s まで待ちます")
		assert.Contains(t, out, "  OK。15s 後に読み直します")
		assert.Contains(t, out, "ALARM にしました。security の Slack の channel に、この alarm の名前の ALARM の通知が届くことを見てください")
		assert.Contains(t, out, "✅ alarm が OK に戻りました。security の Slack の channel に、この alarm の OK の通知も届くことを見てください")
	})

	t.Run("-kind の種類の alarm を倒す", func(t *testing.T) {
		t.Parallel()

		name := "tabp-security-sec-cloudtrail-logs-assume-root"
		describe := "cloudwatch describe-alarms --alarm-names " + name
		set := "cloudwatch set-alarm-state --alarm-name " + name + " --state-value ALARM --state-reason " + usageAlarmReason
		state := func(s, at string) awsResult {
			return usageResponse(usageAlarmJSON(name, strings.Replace(usageAlarmARN, usageAlarm, name, 1), s, at, `"ActionsEnabled":true,`+okAlarmActions))
		}
		f := newFakeAWS(t, map[string]awsResult{getAccountInfo: ok(okSecurityInfo), set: ok("")})
		f.seq = map[string][]awsResult{describe: {state("OK", usageBefore), state("OK", usageBefore), state("OK", usageAfter)}}
		o := usageOptions(usageAlarmTF)
		o.kind = "assume-root"
		_, err := run(t, o, f)
		require.NoError(t, err)
		assert.Equal(t, []string{set}, f.writes())
	})

	t.Run("期限ちょうどの読み直しで OK なら通す", func(t *testing.T) {
		t.Parallel()

		f := world(t, append(append(ready, alarms(39)...), usageState("OK", usageAfter))...)
		_, err := run(t, usageOptions(usageAlarmTF), f)
		require.NoError(t, err)
	})

	t.Run("期限ちょうどの読み直しでも OK でなければ errNG で、状態を出す", func(t *testing.T) {
		t.Parallel()

		f := world(t, append(ready, alarms(40)...)...)
		out, err := run(t, usageOptions(usageAlarmTF), f)
		require.ErrorIs(t, err, errNG)
		assert.Contains(t, out, "❌ 10m0s のうちに OK に戻りません（ALARM）")
		assert.NotContains(t, out, "✅")
	})

	// 応答を受け取った時刻で期限を判定する。読み直しは書いてから 15s ごとで、39回目は 585s に始まる。
	describeDelay := func(n int, last time.Duration) []time.Duration {
		// 書く前の2回と、ALARM の n 回の後の、OK を返す読み直しにだけ遅れを置く。
		d := make([]time.Duration, n+3)
		d[n+2] = last

		return d
	}

	for name, tc := range map[string]struct {
		alarms int
		delay  time.Duration
		want   error
	}{
		"期限の1秒前に受け取った OK は通す":     {38, 14 * time.Second, nil},
		"期限ちょうどに受け取った OK は通す":     {39, 0, nil},
		"期限の1秒後に受け取った OK は errNG": {39, time.Second, errNG},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			k := &usageClock{t: testNow}
			f := world(t, append(append(ready, alarms(tc.alarms)...), usageState("OK", usageAfter))...)
			term, _ := tty(testProject + "\n")
			err := checkUsageAlarmNotify(k.options(usageAlarmTF), k.client(f, map[string][]time.Duration{"cloudwatch describe-alarms": describeDelay(tc.alarms, tc.delay)}, usageAlarmWrite), term)

			if tc.want == nil {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, tc.want)
			}
		})
	}

	t.Run("読み取りに時間がかかれば、最後の待ちを期限までの残りに縮める", func(t *testing.T) {
		t.Parallel()

		// 読み取りに1秒ずつかかると、37回目の応答が 592s で、残りの 8s だけ待つ。
		delays := make([]time.Duration, 2+38)
		for i := range 38 {
			delays[2+i] = time.Second
		}

		k := &usageClock{t: testNow}
		f := world(t, append(ready, alarms(38)...)...)
		term, _ := tty(testProject + "\n")
		require.ErrorIs(t, checkUsageAlarmNotify(k.options(usageAlarmTF), k.client(f, map[string][]time.Duration{"cloudwatch describe-alarms": delays}, usageAlarmWrite), term), errNG)
		assert.Equal(t, 8*time.Second, k.sleeps[len(k.sleeps)-1])
	})

	t.Run("期限は、書き込みが返った時刻から数える", func(t *testing.T) {
		t.Parallel()

		k := &usageClock{t: testNow}
		f := world(t, append(append(ready, alarms(39)...), usageState("OK", usageAfter))...)
		term, _ := tty(testProject + "\n")
		c := k.client(f, map[string][]time.Duration{"cloudwatch set-alarm-state": {100 * time.Second}}, usageAlarmWrite)
		require.NoError(t, checkUsageAlarmNotify(k.options(usageAlarmTF), c, term))
	})

	t.Run("期限は、書き込みが返った時刻から数え、案内の表示にかかる時間を含める", func(t *testing.T) {
		t.Parallel()

		// 案内の表示に 100s かかると、34回目の読み直しが期限ちょうど（書き込みから 600s）になり、そこで NG にする。
		k := &usageClock{t: testNow}
		f := world(t, append(ready, alarms(34)...)...)
		out := &clockWriter{k: k, trigger: "ALARM にしました", delay: 100 * time.Second}
		term := newTerminal(strings.NewReader(testProject+"\n"), out, true)
		require.ErrorIs(t, checkUsageAlarmNotify(k.options(usageAlarmTF), k.client(f, nil, usageAlarmWrite), term), errNG)
		assert.Len(t, f.joined(), 3+1+34)
	})

	t.Run("書く直前と同じ時刻を別の表記で書いた OK は戻ったと数えない", func(t *testing.T) {
		t.Parallel()

		f := world(t, ready...)
		for range 40 {
			f.seq[describeUsage] = append(f.seq[describeUsage], usageState("OK", "2026-12-11T09:00:00+09:00"))
		}

		_, err := run(t, usageOptions(usageAlarmTF), f)
		require.ErrorIs(t, err, errNG)
	})

	t.Run("書く直前と同じ時刻を秒の数で書いた OK は戻ったと数えない", func(t *testing.T) {
		t.Parallel()

		before := usageState("OK", "2026-12-11T00:00:00.002Z")
		same := ok(strings.Replace(string(usageState("OK", usageBefore).stdout), `"StateUpdatedTimestamp":"`+usageBefore+`"`, `"StateUpdatedTimestamp":1796947200.002`, 1))
		f := world(t, before, before)
		for range 40 {
			f.seq[describeUsage] = append(f.seq[describeUsage], same)
		}

		_, err := run(t, usageOptions(usageAlarmTF), f)
		require.ErrorIs(t, err, errNG)
	})

	t.Run("書く直前より1ミリ秒新しい時刻を秒の数で書いた OK は戻ったと数える", func(t *testing.T) {
		t.Parallel()

		// 1796947200.004 は浮動小数点を経ると .004 よりわずかに小さく読めるので、切り捨てでなく最も近いミリ秒に丸めることも見る。
		before := usageState("OK", "2026-12-11T00:00:00.003Z")
		newer := ok(strings.Replace(string(usageState("OK", usageBefore).stdout), `"StateUpdatedTimestamp":"`+usageBefore+`"`, `"StateUpdatedTimestamp":1796947200.004`, 1))
		f := world(t, before, before, newer)
		_, err := run(t, usageOptions(usageAlarmTF), f)
		require.NoError(t, err)
	})

	t.Run("書く直前より古い時刻の OK は戻ったと数えない", func(t *testing.T) {
		t.Parallel()

		f := world(t, ready...)
		for range 40 {
			f.seq[describeUsage] = append(f.seq[describeUsage], usageState("OK", "2026-12-10T00:00:00.000Z"))
		}

		_, err := run(t, usageOptions(usageAlarmTF), f)
		require.ErrorIs(t, err, errNG)
	})

	t.Run("打ち込みの間に、ARN と3つの action が揃って別のアカウントに変われば errPrecondition で、書かない", func(t *testing.T) {
		t.Parallel()

		other := func(v string) string { return strings.ReplaceAll(v, "123456789012", "210987654321") }
		moved := usageResponse(usageAlarmJSON(usageAlarm, other(usageAlarmARN), "OK", usageBefore, `"ActionsEnabled":true,`+other(okAlarmActions)))
		f := world(t, usageState("OK", usageBefore), moved)
		_, err := run(t, usageOptions(usageAlarmTF), f)
		require.ErrorIs(t, err, errPrecondition)
		assert.Empty(t, f.writes())
	})

	t.Run("書く前と時刻が同じ OK は戻ったと数えない", func(t *testing.T) {
		t.Parallel()

		f := world(t, append(ready, alarms(0)...)...)
		for range 40 {
			f.seq[describeUsage] = append(f.seq[describeUsage], usageState("OK", usageBefore))
		}

		_, err := run(t, usageOptions(usageAlarmTF), f)
		require.ErrorIs(t, err, errNG)
	})

	t.Run("打ち込みの間に OK の宛先だけが別の Topic に変われば errPrecondition で、書かない", func(t *testing.T) {
		t.Parallel()

		changed := `"ActionsEnabled":true,"AlarmActions":["` + findingTopic + `"],"OKActions":["arn:aws:sns:ap-northeast-1:123456789012:other"],"InsufficientDataActions":["` + findingTopic + `"]`
		f := world(t, usageState("OK", usageBefore), usageResponse(usageAlarmJSON(usageAlarm, usageAlarmARN, "OK", usageBefore, changed)))
		_, err := run(t, usageOptions(usageAlarmTF), f)
		require.ErrorIs(t, err, errPrecondition)
		assert.Empty(t, f.writes())
		assert.Equal(t, []string{getAccountInfo, describeUsage, describeUsage}, f.joined())
	})

	t.Run("打ち込みの間に ALARM に移れば errPrecondition で、書かない", func(t *testing.T) {
		t.Parallel()

		f := world(t, usageState("OK", usageBefore), usageState("ALARM", usageAfter))
		_, err := run(t, usageOptions(usageAlarmTF), f)
		require.ErrorIs(t, err, errPrecondition)
		assert.Empty(t, f.writes())
	})

	t.Run("最初の読み取りで書き換えてよい形でなければ、打ち込みを求めず、書かない", func(t *testing.T) {
		t.Parallel()

		f := world(t, usageState("ALARM", usageBefore))
		out, err := run(t, usageOptions(usageAlarmTF), f)
		require.ErrorIs(t, err, errPrecondition)
		assert.Empty(t, f.writes())
		assert.NotContains(t, out, "状態を ALARM にします")
	})

	t.Run("security のアカウントでなければ、alarm を読まず、書かない", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{getAccountInfo: ok(`{"AccountName":"tabp-sandbox","AccountState":"ACTIVE"}`)})
		_, err := run(t, usageOptions(usageAlarmTF), f)
		require.ErrorIs(t, err, errPrecondition)
		assert.Equal(t, []string{getAccountInfo}, f.ops())
	})

	t.Run("確認が一致しなければ書かない", func(t *testing.T) {
		t.Parallel()

		f := world(t, usageState("OK", usageBefore))
		term, _ := tty("other\n")
		require.ErrorIs(t, checkUsageAlarmNotify(usageOptions(usageAlarmTF), testClient(f, usageAlarmWrite), term), errNotConfirmed)
		assert.Empty(t, f.writes())
	})

	t.Run("端末でなければ書かない", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		f := world(t, usageState("OK", usageBefore))
		require.ErrorIs(t, checkUsageAlarmNotify(usageOptions(usageAlarmTF), testClient(f, usageAlarmWrite), newTerminal(strings.NewReader(testProject+"\n"), &out, false)), errNotTerminal)
		assert.Empty(t, f.writes())
	})

	t.Run("書き込みの失敗は errAWSFailed で、読み直さない", func(t *testing.T) {
		t.Parallel()

		f := world(t, ready...)
		f.responses[setUsageAlarm] = fail(t, "AccessDenied")
		out, err := run(t, usageOptions(usageAlarmTF), f)
		require.ErrorIs(t, err, errAWSFailed)
		assert.Equal(t, []string{getAccountInfo, describeUsage, describeUsage, setUsageAlarm}, f.joined())
		assert.NotContains(t, out, "ALARM にしました")
	})

	t.Run("読み直しで alarm が消えれば errAWSResponse", func(t *testing.T) {
		t.Parallel()

		f := world(t, append(ready, usageResponse())...)
		_, err := run(t, usageOptions(usageAlarmTF), f)
		require.ErrorIs(t, err, errAWSResponse)
	})

	t.Run("読み直しの失敗は errAWSFailed", func(t *testing.T) {
		t.Parallel()

		f := world(t, append(ready, fail(t, "Throttling"))...)
		_, err := run(t, usageOptions(usageAlarmTF), f)
		require.ErrorIs(t, err, errAWSFailed)
	})

	t.Run("入口の一覧に書き込みが無ければ errNotAllowed", func(t *testing.T) {
		t.Parallel()

		f := world(t, ready...)
		term, _ := tty(testProject + "\n")
		require.ErrorIs(t, checkUsageAlarmNotify(usageOptions(usageAlarmTF), testClient(f), term), errNotAllowed)
		assert.Empty(t, f.writes())
	})

	t.Run("宣言に無い種類なら、aws を起動しない", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, nil)
		o := usageOptions(usageAlarmTF)
		o.kind = "other"
		_, err := run(t, o, f)
		require.ErrorIs(t, err, errUsage)
		assert.Empty(t, f.ops())
	})

	t.Run("Terraform を読めなければ、aws を起動しない", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, nil)
		o := usageOptions(usageAlarmTF)
		o.readFile = readFiles(map[string]string{})
		_, err := run(t, o, f)
		require.ErrorIs(t, err, errHCL)
		assert.Empty(t, f.ops())
	})

	for _, file := range []string{sectoolMainFile, usageAlarmFile} {
		t.Run(file+" の構文が壊れていれば errHCL で、aws を起動しない", func(t *testing.T) {
			t.Parallel()

			f := newFakeAWS(t, nil)
			o := usageOptions(usageAlarmTF)
			o.readFile = readFiles(withFile(usageFiles(usageAlarmTF), file, "locals {"))
			_, err := run(t, o, f)
			require.ErrorIs(t, err, errHCL)
			assert.Empty(t, f.joined())
		})
	}
}
