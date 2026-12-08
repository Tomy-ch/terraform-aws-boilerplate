package main

import (
	"bytes"
	"os"
	"path"
	"strings"
	"testing"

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
	createSample        = "guardduty create-sample-findings --detector-id d1 --finding-types " + sampleFindingType
	receiveDLQ          = "sqs receive-message --queue-url " + findingURL + " --max-number-of-messages 10 --message-attribute-names All --attribute-names SentTimestamp"

	okFindingRule    = `{"Name":"tabp-security-sec-guardduty","State":"ENABLED","EventBusName":"default"}`
	okFindingTargets = `{"Targets":[{"Id":"ops-notification","Arn":"` + findingTopic + `","DeadLetterConfig":{"Arn":"` + findingDLQ + `"}}]}`
	okFindingAttrs   = `{"Attributes":{"KmsMasterKeyId":"alias/tabp-security-sec-guardduty-dlq","ApproximateNumberOfMessages":"2","ApproximateNumberOfMessagesNotVisible":"1","VisibilityTimeout":"30"}}`
	okFindingKey     = `{"KeyMetadata":{"KeyState":"Enabled","KeyManager":"CUSTOMER"}}`
	okSecurityInfo   = `{"AccountName":"tabp-security","AccountState":"ACTIVE"}`
)

func sectoolFiles() map[string]string {
	return map[string]string{path.Join(testUsecase, sectoolNotificationFile): sectoolNotificationTF}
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

func okFindingAlarms(states ...string) string {
	n := testFindingNotification()

	items := []string{}
	for i, s := range states {
		items = append(items, `{"AlarmName":"`+n.alarms[i]+`","StateValue":"`+s+`","ActionsEnabled":true}`)
	}

	return `{"MetricAlarms":[` + strings.Join(items, ",") + `]}`
}

// okFindingResponses は、構成物がすべて期待の形で在るときの読み取りの応答。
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

func Test_checkFindingRule(t *testing.T) {
	t.Parallel()

	run := func(t *testing.T, responses map[string]awsResult) (string, error, error) {
		t.Helper()

		var out bytes.Buffer

		r := newReport(&out, "t")
		err := checkFindingRule(testClient(newFakeAWS(t, responses)), testFindingNotification(), r)

		return out.String(), err, r.result()
	}

	t.Run("期待の形なら、どの行も通す", func(t *testing.T) {
		t.Parallel()

		out, err, res := run(t, okFindingResponses())
		require.NoError(t, err)
		require.NoError(t, res)
		assert.Equal(t, 7, strings.Count(out, "✅"))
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
		"target が無い":             {listFindingTargets, `{"Targets":[]}`, "❌ rule の target がちょうど1つである（0）"},
		"target が2つ":             {listFindingTargets, `{"Targets":[{"Arn":"` + findingTopic + `","DeadLetterConfig":{"Arn":"` + findingDLQ + `"}},{"Arn":"` + findingTopic + `","DeadLetterConfig":{"Arn":"` + findingDLQ + `"}}]}`, "❌ rule の target がちょうど1つである（2）"},
		"別の Topic":               {listFindingTargets, `{"Targets":[{"Arn":"arn:aws:sns:ap-northeast-1:123456789012:other","DeadLetterConfig":{"Arn":"` + findingDLQ + `"}}]}`, "❌ target が Topic tabp-security-ops-notification である（other）"},
		"同じ名前の、SNS でない target":   {listFindingTargets, `{"Targets":[{"Arn":"arn:aws:sqs:ap-northeast-1:123456789012:tabp-security-ops-notification","DeadLetterConfig":{"Arn":"` + findingDLQ + `"}}]}`, "❌ target が Topic"},
		"role を持つ target":        {listFindingTargets, `{"Targets":[{"Arn":"` + findingTopic + `","RoleArn":"arn:aws:iam::123456789012:role/x","DeadLetterConfig":{"Arn":"` + findingDLQ + `"}}]}`, "❌ target が role と event の加工を持たない"},
		"input transformer を持つ":  {listFindingTargets, `{"Targets":[{"Arn":"` + findingTopic + `","InputTransformer":{"InputTemplate":"x"},"DeadLetterConfig":{"Arn":"` + findingDLQ + `"}}]}`, "❌ target が role と event の加工を持たない"},
		"dead-letter queue が無い":  {listFindingTargets, `{"Targets":[{"Arn":"` + findingTopic + `"}]}`, "❌ target の dead-letter queue が " + findingQueue + " である"},
		"別の dead-letter queue":   {listFindingTargets, `{"Targets":[{"Arn":"` + findingTopic + `","DeadLetterConfig":{"Arn":"arn:aws:sqs:ap-northeast-1:123456789012:other"}}]}`, "❌ target の dead-letter queue が " + findingQueue + " である"},
		"SQS でない dead-letter の先": {listFindingTargets, `{"Targets":[{"Arn":"` + findingTopic + `","DeadLetterConfig":{"Arn":"arn:aws:sns:ap-northeast-1:123456789012:` + findingQueue + `"}}]}`, "❌ target の dead-letter queue が " + findingQueue + " である"},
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

	t.Run("ほかの失敗は errAWSFailed", func(t *testing.T) {
		t.Parallel()

		f := newFakeAWS(t, map[string]awsResult{getFindingQueueURL: fail(t, "AccessDenied")})
		_, found, err := findingQueueURL(testClient(f), testFindingNotification())
		require.ErrorIs(t, err, errAWSFailed)
		assert.False(t, found)
	})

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
		err := checkFindingQueue(testClient(newFakeAWS(t, responses)), testFindingNotification(), r, &out)

		return out.String(), err, r.result()
	}

	t.Run("期待の形なら通し、message の数を出す", func(t *testing.T) {
		t.Parallel()

		out, err, res := run(t, okFindingResponses())
		require.NoError(t, err)
		require.NoError(t, res)
		assert.Contains(t, out, "dead-letter queue に入っている message: 2（受け取られて隠れているもの: 1）")
	})

	t.Run("queue が無ければ NG にし、属性と鍵を読まない", func(t *testing.T) {
		t.Parallel()

		out, err, res := run(t, map[string]awsResult{getFindingQueueURL: fail(t, "(QueueDoesNotExist)")})
		require.NoError(t, err)
		require.ErrorIs(t, res, errNG)
		assert.Contains(t, out, "❌ dead-letter queue "+findingQueue+" が在る")
	})

	for name, tc := range map[string]struct {
		key string
		res func(*testing.T) awsResult
		ng  string
	}{
		"SQS の管理の鍵の queue": {getFindingQueueAttr, func(*testing.T) awsResult { return ok(`{"Attributes":{"KmsMasterKeyId":"alias/aws/sqs"}}`) }, "❌ queue が鍵 alias/" + findingQueue + " で暗号化されている（alias/aws/sqs）"},
		"鍵の指定の無い queue":    {getFindingQueueAttr, func(*testing.T) awsResult { return ok(`{"Attributes":{}}`) }, "❌ queue が鍵"},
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
		err := checkFindingAlarms(testClient(newFakeAWS(t, map[string]awsResult{describeFindingAlms: res})), testFindingNotification(), r)

		return out.String(), err, r.result()
	}

	t.Run("4つが ALARM でなければ通す", func(t *testing.T) {
		t.Parallel()

		out, err, res := run(t, ok(okFindingAlarms("OK", "OK", "INSUFFICIENT_DATA", "OK")))
		require.NoError(t, err)
		require.NoError(t, res)
		assert.Equal(t, 4, strings.Count(out, "✅"))
		assert.Contains(t, out, "alarm "+findingRule+"-dlq-failed が、action が有効で、ALARM でない（INSUFFICIENT_DATA）")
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
		assert.Contains(t, out, "まだ CloudWatch に在りません")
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
		assert.Equal(t, []string{"events describe-rule", "events list-targets-by-rule", "sqs get-queue-url", "sqs get-queue-attributes", "kms describe-key", "cloudwatch describe-alarms", "cloudwatch list-metrics"}, f.ops())
	})

	t.Run("構成物が1つも無ければ errNG", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		f := newFakeAWS(t, map[string]awsResult{
			describeFindingRule: fail(t, "(ResourceNotFoundException)"),
			getFindingQueueURL:  fail(t, "(QueueDoesNotExist)"),
			describeFindingAlms: ok(`{"MetricAlarms":[]}`),
			listFindingMetrics:  ok(`{"Metrics":[]}`),
		})
		require.ErrorIs(t, checkFindingNotification(sectoolOptions(), testClient(f), &out), errNG)
		assert.Equal(t, 6, strings.Count(out.String(), "❌"))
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
		}{"ERROR_CODE": {"KMS_ACCESS_DENIED"}, "RULE_ARN": {"arn:aws:events:ap-northeast-1:123456789012:rule/x"}, "OTHER": {"hidden"}}
		printDLQMessage(&out, m)

		assert.Equal(t, "- message m1（queue に入った時刻 2025-12-08T00:00:00Z）\n    ERROR_CODE: KMS_ACCESS_DENIED\n    RULE_ARN: arn:aws:events:ap-northeast-1:123456789012:rule/x\n    finding: id f1、型 Recon:EC2/Portscan、event の時刻 2026-12-08T00:00:00Z\n", out.String())
	})

	t.Run("時刻が数でなければ、そのまま出す", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		m := dlqMessage{MessageID: "m1", Body: `{"detail":{"id":"f1"}}`}
		m.Attributes.SentTimestamp = "x"
		printDLQMessage(&out, m)
		assert.Contains(t, out.String(), "queue に入った時刻 x）")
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
		assert.Contains(t, out.String(), "- message m1")
		assert.Contains(t, out.String(), "finding: id f1、型 T")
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

		f := newFakeAWS(t, with(responses(), getFindingQueueURL, fail(t, "(QueueDoesNotExist)")))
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
