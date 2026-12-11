package main

import (
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"path"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"

	"terraform-aws-boilerplate/scripts/lib/xerrors"
)

const (
	sectoolNotificationFile = "notification.tf"
	securityEnv             = "security"
	// ops-notification の provider の region の Topic の名前の、<project>-<env> の後ろ（usecases/ops-notification/main.tf）。
	opsTopicSuffix = "-ops-notification"
	// 型を名指さない作成は全部の型を作り、event pattern は絞らないので、そのすべてが通知される。
	sampleFindingType = "UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS"
	// dlqReceiveMax は、receive-message の1回で受け取る message の上限（SQS の上限）。
	dlqReceiveMax = "10"
	// 出す値のうち、残す文字数（rune）。超えた分は省略の印に替える。
	dlqValueMax = 300
	// usecases/security-tooling/internal/finding-notification/main.tf の event_pattern と同じ値。
	findingEventPattern = `{"detail-type":["GuardDuty Finding"],"source":["aws.guardduty"]}`
	eventsNamespace     = "AWS/Events"
)

// queueNotFoundCodes は、queue が無いときの SQS の error code。protocol（query と JSON）で名前が違う。
var queueNotFoundCodes = []string{"AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist"}

// 下の4つは、usecases/security-tooling/internal/finding-notification/main.tf の alarm と同じ値。
var findingCountMetrics = map[string]string{
	"-failed":     "FailedInvocations",
	"-dlq-sent":   "InvocationsSentToDlq",
	"-dlq-failed": "InvocationsFailedToBeSentToDlq",
}

// findingRateMetrics は、成功の割合の alarm の式の変数から、その metric の名前へ。
var findingRateMetrics = map[string]string{"succeeded": "SuccessfulInvocationAttempts", "attempts": "InvocationAttempts"}

const findingRateExpression = "100 * succeeded / attempts"

var queueARNPattern = regexp.MustCompile(`^arn:[a-z-]+:sqs:[a-z0-9-]+:[0-9]{12}:[A-Za-z0-9_-]+$`)

var findingAlarmSuffixes = []string{"-failed", "-dlq-sent", "-dlq-failed", "-success-rate"}

// findingNotification は、security-tooling の Terraform から読む、finding の通知の構成物の名前。
type findingNotification struct {
	rule   string
	queue  string
	alias  string
	topic  string
	alarms []string
}

// readFindingNotification は、-usecase の Terraform から rule と dead-letter queue の名前だけを読む。鍵の alias・Topic・alarm の
// 名前は、その2つと project から組む。
func readFindingNotification(o options) (findingNotification, error) {
	body, err := parseFile(o.readFile, path.Join(o.usecase, sectoolNotificationFile))
	if err != nil {
		return findingNotification{}, err
	}

	locals, _, err := evalLocals(body, []string{"finding_notification_name", "finding_dlq_name"}, map[string]string{"project": o.project})
	if err != nil {
		return findingNotification{}, err
	}

	n := findingNotification{
		rule:  locals["finding_notification_name"],
		queue: locals["finding_dlq_name"],
		alias: "alias/" + locals["finding_dlq_name"],
		topic: accountName(o.project, securityEnv) + opsTopicSuffix,
	}
	for _, s := range findingAlarmSuffixes {
		n.alarms = append(n.alarms, n.rule+s)
	}

	return n, nil
}

func arnName(arn string) string {
	return arn[strings.LastIndexAny(arn, ":/")+1:]
}

type eventTarget struct {
	Arn              string `json:"Arn"`
	RoleArn          string `json:"RoleArn"`
	Input            string `json:"Input"`
	InputPath        string `json:"InputPath"`
	InputTransformer *struct {
		InputTemplate string `json:"InputTemplate"`
	} `json:"InputTransformer"`
	DeadLetterConfig *struct {
		Arn string `json:"Arn"`
	} `json:"DeadLetterConfig"`
}

// sameJSON は、2つの文字列が、どちらも JSON として読めて、値が等しいか。
func sameJSON(a, b string) bool {
	var x, y any

	return json.Unmarshal([]byte(a), &x) == nil && json.Unmarshal([]byte(b), &y) == nil && reflect.DeepEqual(x, y)
}

// checkFindingRule は、rule が default の event bus に有効で在り、event pattern が finding のすべてで、target が Topic の
// 1つで、dead-letter queue を持つことを見る。queueARN（実際の queue の ARN）が空でなければ、target の Topic と
// dead-letter queue を、その ARN と同じ partition・リージョン・アカウントの完全な ARN で比べる。空なら名前だけで比べ、
// アカウントとリージョンを確かめていないことを行に書く。
func checkFindingRule(c *client, n findingNotification, queueARN string, r *report) error {
	var rule struct {
		Name         string `json:"Name"`
		State        string `json:"State"`
		EventBusName string `json:"EventBusName"`
		EventPattern string `json:"EventPattern"`
	}

	found, err := c.readOptional(notFoundCode, &rule, "events", "describe-rule", "--name", n.rule)
	if err != nil {
		return err
	}

	r.check(found, "rule "+n.rule+" が在る")

	if !found {
		return nil
	}

	r.check(rule.State == "ENABLED", "rule が ENABLED である（"+rule.State+"）")
	r.check(rule.EventBusName == "default", "rule が default の event bus に在る（"+rule.EventBusName+"）")
	r.check(sameJSON(rule.EventPattern, findingEventPattern), "rule の event pattern が、GuardDuty の finding のすべてである")

	var targets struct {
		Targets *[]eventTarget `json:"Targets"`
	}

	if err := c.read(&targets, "events", "list-targets-by-rule", "--rule", n.rule); err != nil {
		return err
	}

	if targets.Targets == nil {
		return xerrors.Wrap(errAWSResponse, "events list-targets-by-rule: Targets がありません")
	}

	r.check(len(*targets.Targets) == 1, fmt.Sprintf("rule の target がちょうど1つである（%d）", len(*targets.Targets)))

	for _, t := range *targets.Targets {
		topicOK := strings.Contains(t.Arn, ":sns:") && arnName(t.Arn) == n.topic
		dlqOK := t.DeadLetterConfig != nil && strings.Contains(t.DeadLetterConfig.Arn, ":sqs:") && arnName(t.DeadLetterConfig.Arn) == n.queue

		if queueARN != "" {
			topicOK = t.Arn == findingTopicARN(n, queueARN)
			dlqOK = t.DeadLetterConfig != nil && t.DeadLetterConfig.Arn == queueARN
		}

		scope := "このアカウントとリージョンの "
		if queueARN == "" {
			scope = "（queue が無いので名前だけを比べる。アカウントとリージョンは確かめていない）"
		}

		r.check(topicOK, "target が、"+scope+"Topic "+n.topic+" である（"+arnName(t.Arn)+"）")
		r.check(t.RoleArn == "" && t.Input == "" && t.InputPath == "" && t.InputTransformer == nil, "target が role と event の加工を持たない")
		r.check(dlqOK, "target の dead-letter queue が、"+scope+n.queue+" である")
	}

	return nil
}

// findingTopicARN は、queueARN（SQS の queue の ARN）と同じ partition・リージョン・アカウントの、通知の Topic の ARN。
// queueARN が SQS の queue の ARN の形でなければ空。
func findingTopicARN(n findingNotification, queueARN string) string {
	if !queueARNPattern.MatchString(queueARN) {
		return ""
	}

	p := strings.Split(queueARN, ":")

	return strings.Join([]string{p[0], p[1], "sns", p[3], p[4], n.topic}, ":")
}

// findingQueueURL は、dead-letter queue の URL。無ければ found が false。
func findingQueueURL(c *client, n findingNotification) (string, bool, error) {
	var q struct {
		QueueURL string `json:"QueueUrl"`
	}

	err := c.read(&q, "sqs", "get-queue-url", "--queue-name", n.queue)
	if err != nil {
		// aws CLI は「An error occurred (<code>) when calling the <操作> operation: <説明>」の形で error code を出す。
		if xerrors.Is(err, errAWSFailed) && slices.ContainsFunc(queueNotFoundCodes, func(code string) bool {
			return strings.Contains(err.Error(), "An error occurred ("+code+") when calling the GetQueueUrl operation")
		}) {
			return "", false, nil
		}

		return "", false, err
	}

	if q.QueueURL == "" {
		return "", false, xerrors.Wrap(errAWSResponse, "sqs get-queue-url: QueueUrl がありません")
	}

	return q.QueueURL, true, nil
}

func findingQueueAttributes(c *client, url string) (map[string]string, error) {
	var resp struct {
		Attributes map[string]string `json:"Attributes"`
	}

	if err := c.read(&resp, "sqs", "get-queue-attributes", "--queue-url", url, "--attribute-names", "All"); err != nil {
		return nil, err
	}

	if resp.Attributes == nil {
		return nil, xerrors.Wrap(errAWSResponse, "sqs get-queue-attributes: Attributes がありません")
	}

	return resp.Attributes, nil
}

// checkFindingQueue は、dead-letter queue が在り、鍵の alias で暗号化され、その alias が有効な顧客管理の鍵を指すことを見て、
// 入っている message の数を出し、queue の ARN を返す（queue が無ければ空）。
func checkFindingQueue(c *client, n findingNotification, r *report, w io.Writer) (string, error) {
	url, found, err := findingQueueURL(c, n)
	if err != nil {
		return "", err
	}

	r.check(found, "dead-letter queue "+n.queue+" が在る")

	if !found {
		return "", nil
	}

	attrs, err := findingQueueAttributes(c, url)
	if err != nil {
		return "", err
	}

	if !queueARNPattern.MatchString(attrs["QueueArn"]) || arnName(attrs["QueueArn"]) != n.queue {
		return "", xerrors.Wrap(errAWSResponse, "sqs get-queue-attributes: QueueArn が "+n.queue+" の ARN ではありません")
	}

	r.check(attrs["KmsMasterKeyId"] == n.alias, "queue が鍵 "+n.alias+" で暗号化されている（"+attrs["KmsMasterKeyId"]+"）")

	var key struct {
		KeyMetadata struct {
			KeyState   string `json:"KeyState"`
			KeyManager string `json:"KeyManager"`
		} `json:"KeyMetadata"`
	}

	keyFound, err := c.readOptional(kmsNotFoundCode, &key, "kms", "describe-key", "--key-id", n.alias)
	if err != nil {
		return "", err
	}

	r.check(keyFound && key.KeyMetadata.KeyState == "Enabled" && key.KeyMetadata.KeyManager == "CUSTOMER", "鍵 "+n.alias+" が、有効な顧客管理の鍵である")

	fmt.Fprintf(w, "  dead-letter queue に入っている message: %s（受け取られて隠れているもの: %s）\n", attrs["ApproximateNumberOfMessages"], attrs["ApproximateNumberOfMessagesNotVisible"])

	return attrs["QueueArn"], nil
}

type alarmDimension struct {
	Name  string `json:"Name"`
	Value string `json:"Value"`
}

type findingAlarm struct {
	AlarmName               string           `json:"AlarmName"`
	StateValue              string           `json:"StateValue"`
	ActionsEnabled          bool             `json:"ActionsEnabled"`
	AlarmActions            []string         `json:"AlarmActions"`
	OKActions               []string         `json:"OKActions"`
	InsufficientDataActions []string         `json:"InsufficientDataActions"`
	Namespace               string           `json:"Namespace"`
	MetricName              string           `json:"MetricName"`
	Dimensions              []alarmDimension `json:"Dimensions"`
	Metrics                 []struct {
		ID         string `json:"Id"`
		Expression string `json:"Expression"`
		ReturnData *bool  `json:"ReturnData"`
		MetricStat *struct {
			Metric struct {
				Namespace  string           `json:"Namespace"`
				MetricName string           `json:"MetricName"`
				Dimensions []alarmDimension `json:"Dimensions"`
			} `json:"Metric"`
		} `json:"MetricStat"`
	} `json:"Metrics"`
}

func watchesRule(n findingNotification, namespace string, dims []alarmDimension) bool {
	return namespace == eventsNamespace && slices.Equal(dims, []alarmDimension{{"RuleName", n.rule}})
}

// findingAlarmMetricOK は、数える alarm が、名前の後ろに対応するこの rule の metric を見ているか。成功の割合の alarm は、
// 値を返す要素が findingRateExpression の式の1つで、式の変数がこの rule の2つの metric であるか。
func findingAlarmMetricOK(n findingNotification, a findingAlarm) bool {
	if want, ok := findingCountMetrics[strings.TrimPrefix(a.AlarmName, n.rule)]; ok {
		return a.MetricName == want && watchesRule(n, a.Namespace, a.Dimensions) && len(a.Metrics) == 0
	}

	if a.MetricName != "" || len(a.Metrics) != len(findingRateMetrics)+1 {
		return false
	}

	inputs, expressions := map[string]string{}, 0

	for _, m := range a.Metrics {
		returns := m.ReturnData == nil || *m.ReturnData

		switch {
		case m.MetricStat == nil:
			if m.Expression != findingRateExpression || !returns {
				return false
			}

			expressions++
		case returns || m.Expression != "" || !watchesRule(n, m.MetricStat.Metric.Namespace, m.MetricStat.Metric.Dimensions):
			return false
		default:
			inputs[m.ID] = m.MetricStat.Metric.MetricName
		}
	}

	return expressions == 1 && maps.Equal(inputs, findingRateMetrics)
}

// checkFindingAlarms は、配送の alarm が4つ在り、それぞれがこの rule の metric（成功の割合は式も）を見て、ALARM・OK・
// INSUFFICIENT_DATA の action がそれぞれ topicARN の1件で、action が有効で、どれも ALARM でないことを見る。topicARN が
// 空なら、action は Topic の名前だけで比べ、アカウントとリージョンを確かめていないことを行に書く。
func checkFindingAlarms(c *client, n findingNotification, topicARN string, r *report) error {
	var resp struct {
		MetricAlarms *[]findingAlarm `json:"MetricAlarms"`
	}

	if err := c.read(&resp, append([]string{"cloudwatch", "describe-alarms", "--alarm-names"}, n.alarms...)...); err != nil {
		return err
	}

	if resp.MetricAlarms == nil {
		return xerrors.Wrap(errAWSResponse, "cloudwatch describe-alarms: MetricAlarms がありません")
	}

	for _, name := range n.alarms {
		i := slices.IndexFunc(*resp.MetricAlarms, func(a findingAlarm) bool { return a.AlarmName == name })
		if i < 0 {
			r.ng("alarm " + name + " が在る")

			continue
		}

		a := (*resp.MetricAlarms)[i]
		r.check(a.ActionsEnabled && a.StateValue != "" && a.StateValue != "ALARM", "alarm "+name+" が、action が有効で、ALARM でない（"+a.StateValue+"）")
		r.check(findingAlarmMetricOK(n, a), "alarm "+name+" が、rule "+n.rule+" の metric と、決めた式を見ている")

		actionsOK := true

		for _, actions := range [][]string{a.AlarmActions, a.OKActions, a.InsufficientDataActions} {
			if len(actions) != 1 || arnName(actions[0]) != n.topic || !strings.Contains(actions[0], ":sns:") || (topicARN != "" && actions[0] != topicARN) {
				actionsOK = false
			}
		}

		scope := ""
		if topicARN == "" {
			scope = "（queue が無いので名前だけを比べる）"
		}

		r.check(actionsOK, "alarm "+name+" の3つの action が、それぞれ Topic "+n.topic+" の1件である"+scope)
	}

	return nil
}

// printFindingMetrics は、rule の AWS/Events の metric のうち、CloudWatch の一覧に在るものの名前を出す。一覧の中身は
// 確認の合否に数えない（metric は値が出るまで現れない）。一覧を読めなければ失敗で返す。
func printFindingMetrics(c *client, n findingNotification, w io.Writer) error {
	var resp struct {
		Metrics *[]struct {
			MetricName string `json:"MetricName"`
		} `json:"Metrics"`
	}

	if err := c.read(&resp, "cloudwatch", "list-metrics", "--namespace", eventsNamespace, "--dimensions", "Name=RuleName,Value="+n.rule); err != nil {
		return err
	}

	if resp.Metrics == nil {
		return xerrors.Wrap(errAWSResponse, "cloudwatch list-metrics: Metrics がありません")
	}

	names := []string{}
	for _, m := range *resp.Metrics {
		names = append(names, m.MetricName)
	}

	sort.Strings(names)
	names = slices.Compact(names)

	if len(names) == 0 {
		fmt.Fprintln(w, "  rule の metric は、CloudWatch の一覧に在りません（metric は、値が出るまで一覧に現れない）")

		return nil
	}

	fmt.Fprintf(w, "  CloudWatch に在る rule の metric の名前（alarm が見る名前と綴りを比べる）: %s\n", strings.Join(names, "、"))

	return nil
}

// checkFindingNotification は、渡された profile と region の finding の通知の構成物が、期待の形で在ることを読み取りで
// 確かめる。資格情報が security のアカウントのものかは見ない（構成物が無ければ NG になる）。
func checkFindingNotification(o options, c *client, w io.Writer) error {
	n, err := readFindingNotification(o)
	if err != nil {
		return err
	}

	r := newReport(w, "GuardDuty の finding の通知の構成物（region "+c.region+"）")

	queueARN, err := checkFindingQueue(c, n, r, w)
	if err != nil {
		return err
	}

	if err := checkFindingRule(c, n, queueARN, r); err != nil {
		return err
	}

	if err := checkFindingAlarms(c, n, findingTopicARN(n, queueARN), r); err != nil {
		return err
	}

	if err := printFindingMetrics(c, n, w); err != nil {
		return err
	}

	return r.result()
}

// requireSecurityAccount は、資格情報のアカウントが ACTIVE の <project>-security であることを求める。
func requireSecurityAccount(o options, c *client) error {
	var account struct {
		Name  string `json:"AccountName"`
		State string `json:"AccountState"`
	}

	if err := c.read(&account, "account", "get-account-information"); err != nil {
		return quietAWS("account get-account-information", err)
	}

	want := accountName(o.project, securityEnv)
	if account.Name != want || account.State != "ACTIVE" {
		return xerrors.Wrap(errPrecondition, "資格情報のアカウントは ACTIVE の "+want+" ではありません")
	}

	return nil
}

// createSampleFinding は、資格情報のアカウントが ACTIVE の <project>-security で、client の region の detector が1つのとき、
// project の名前の打ち込みを受けてから、sample finding を1つ作る。届くことは、人が Slack の channel で見る。
func createSampleFinding(o options, c *client, t *terminal) error {
	n, err := readFindingNotification(o)
	if err != nil {
		return err
	}

	if err := requireSecurityAccount(o, c); err != nil {
		return err
	}

	var detectors struct {
		DetectorIDs *[]string `json:"DetectorIds"`
	}

	if err := c.read(&detectors, "guardduty", "list-detectors"); err != nil {
		return err
	}

	if detectors.DetectorIDs == nil {
		return xerrors.Wrap(errAWSResponse, "guardduty list-detectors: DetectorIds がありません")
	}

	if len(*detectors.DetectorIDs) != 1 {
		return xerrors.Wrap(errPrecondition, fmt.Sprintf("region %s の GuardDuty の detector が1つではありません（%d）", c.region, len(*detectors.DetectorIDs)))
	}

	fmt.Fprintf(t.out, "region %s の detector に、sample finding を1つ作ります（型 %s）。rule %s に当たり、Slack の channel に1通届くはずです\n", c.region, sampleFindingType, n.rule)

	if err := t.confirm(o.project); err != nil {
		return err
	}

	if err := c.write("guardduty", "create-sample-findings", "--detector-id", (*detectors.DetectorIDs)[0], "--finding-types", sampleFindingType); err != nil {
		return err
	}

	fmt.Fprintln(t.out, "✅ sample finding を作りました。security の Slack の channel に届くことを見てください（届かなければ notification-check で alarm と dead-letter queue を読む）")

	return nil
}

type dlqMessage struct {
	MessageID  string `json:"MessageId"`
	Body       string `json:"Body"`
	Attributes struct {
		SentTimestamp string `json:"SentTimestamp"`
	} `json:"Attributes"`
	MessageAttributes map[string]struct {
		StringValue string `json:"StringValue"`
	} `json:"MessageAttributes"`
}

// dlqAttributeNames は、EventBridge が dead-letter queue の message に付ける属性のうち、出すもの。
var dlqAttributeNames = []string{"ERROR_CODE", "ERROR_MESSAGE", "EXHAUSTED_RETRY_CONDITION", "RETRY_ATTEMPTS", "RULE_ARN", "TARGET_ARN"}

// longDigits は、12桁以上続く数字。12桁ごとに伏せると、13桁以上の並びの端数が残る。
var longDigits = regexp.MustCompile(`[0-9]{12,}`)

// printable は、端末に出す値の、表示できない文字（改行・制御文字・書字方向の制御）を空白に替え、12桁以上続く数字を伏せてから、
// dlqValueMax 文字を残して省略の印を付ける。伏せるのを先にするのは、切った後では12桁が揃わず、出力の層が伏せないため。
func printable(s string) string {
	r := []rune(longDigits.ReplaceAllString(strings.Map(func(c rune) rune {
		if !unicode.IsPrint(c) {
			return ' '
		}

		return c
	}, s), "<account>"))
	if len(r) > dlqValueMax {
		return string(r[:dlqValueMax]) + "…"
	}

	return string(r)
}

// printDLQMessage は、message の ID と queue に入った時刻、失敗の理由の属性、本文を event として読めたときの detail の
// id・type と time を出す。本文の全部は出さない。本文が GuardDuty のものかは確かめない。
func printDLQMessage(w io.Writer, m dlqMessage) {
	sent := m.Attributes.SentTimestamp

	var ms int64
	if _, err := fmt.Sscan(sent, &ms); err == nil {
		sent = time.UnixMilli(ms).UTC().Format(time.RFC3339)
	}

	fmt.Fprintf(w, "- message %s（queue に入った時刻 %s）\n", printable(m.MessageID), printable(sent))

	for _, k := range dlqAttributeNames {
		if a, ok := m.MessageAttributes[k]; ok {
			fmt.Fprintf(w, "    %s: %s\n", k, printable(a.StringValue))
		}
	}

	var event struct {
		Time   string `json:"time"`
		Detail struct {
			ID   string `json:"id"`
			Type string `json:"type"`
		} `json:"detail"`
	}

	if json.Unmarshal([]byte(m.Body), &event) != nil || event.Detail.ID == "" {
		fmt.Fprintln(w, "    本文: GuardDuty の finding の event として読めません")

		return
	}

	fmt.Fprintf(w, "    finding: id %s、型 %s、event の時刻 %s\n", printable(event.Detail.ID), printable(event.Detail.Type), printable(event.Time))
}

// readDLQ は、資格情報のアカウントが ACTIVE の <project>-security で、受け取れる message の数が 0 でないとき、project の名前の
// 打ち込みを受けてから message を受け取り、失敗の理由と finding の ID を出す。message は消さない。受け取った message は、
// visibility timeout のあいだ、ほかの受け取りから隠れる。
func readDLQ(o options, c *client, t *terminal) error {
	n, err := readFindingNotification(o)
	if err != nil {
		return err
	}

	if err := requireSecurityAccount(o, c); err != nil {
		return err
	}

	url, found, err := findingQueueURL(c, n)
	if err != nil {
		return err
	}

	if !found {
		return xerrors.Wrap(errPrecondition, "dead-letter queue "+n.queue+" がありません")
	}

	attrs, err := findingQueueAttributes(c, url)
	if err != nil {
		return err
	}

	fmt.Fprintf(t.out, "dead-letter queue %s に入っている message: %s（受け取られて隠れているもの: %s）\n", n.queue, attrs["ApproximateNumberOfMessages"], attrs["ApproximateNumberOfMessagesNotVisible"])

	visible, err := strconv.ParseUint(attrs["ApproximateNumberOfMessages"], 10, 64)
	if err != nil {
		return xerrors.Wrap(errAWSResponse, "sqs get-queue-attributes: ApproximateNumberOfMessages が数ではありません")
	}

	if visible == 0 {
		fmt.Fprintln(t.out, "✅ 受け取れる message はありません。受け取りません")

		return nil
	}

	fmt.Fprintf(t.out, "message を %s 件まで受け取ります。消しません。受け取った message は、%s 秒のあいだ、ほかの受け取りから隠れます\n", dlqReceiveMax, attrs["VisibilityTimeout"])

	if err := t.confirm(o.project); err != nil {
		return err
	}

	res, err := c.call("", "sqs", "receive-message", "--queue-url", url, "--max-number-of-messages", dlqReceiveMax, "--message-attribute-names", "All", "--attribute-names", "SentTimestamp")
	if err != nil {
		return err
	}

	var resp struct {
		Messages []dlqMessage `json:"Messages"`
	}

	// 空の出力も、message が0件として読む。
	if b := strings.TrimSpace(string(res.stdout)); b != "" {
		if err := json.Unmarshal([]byte(b), &resp); err != nil {
			return xerrors.Join(errAWSResponse, xerrors.Wrap(err, "aws sqs receive-message"))
		}
	}

	if len(resp.Messages) == 0 {
		fmt.Fprintln(t.out, "受け取れた message はありません（数は概数で、隠れている message は受け取れません）")

		return nil
	}

	for _, m := range resp.Messages {
		printDLQMessage(t.out, m)
	}

	fmt.Fprintf(t.out, "✅ %d 件を受け取りました。message は queue に残っています\n", len(resp.Messages))

	return nil
}

const (
	sectoolMainFile = "main.tf"
	usageAlarmFile  = "internal/trail-log-group/main.tf"
	// usageAlarmWaitPeriods は、OK に戻るのを待つ期限を、alarm の1回の評価の長さ（period × evaluation_periods）の何倍に
	// するか。手で変えた状態は次の評価で戻るので、評価の遅れの余裕を見て、その数倍を置く。
	usageAlarmWaitPeriods = 5
	usageAlarmPoll        = 15 * time.Second
	usageAlarmReason      = "make setup-security-tooling-alarm-notify による通知の経路の確かめ"
)

// usageAlarms は、security-tooling の Terraform から読む、使用の alarm の名前の接頭辞と種類（宣言の順）と、1回の評価の長さ。
type usageAlarms struct {
	prefix     string
	kinds      []string
	evaluation time.Duration
}

// positiveLiteral は、block の name が正の整数のリテラルであるときの値。
func positiveLiteral(b *hclsyntax.Block, name string) (int64, error) {
	v, err := literal(b.Body.Attributes[name])
	if err != nil {
		return 0, err
	}

	if v.Type() != cty.Number || !v.AsBigFloat().IsInt() {
		return 0, xerrors.Wrap(errDeclShape, name+" が整数ではありません")
	}

	n, _ := v.AsBigFloat().Int64()
	if n <= 0 {
		return 0, xerrors.Wrap(errDeclShape, name+" が正ではありません")
	}

	return n, nil
}

// readUsageAlarms は、-usecase の main.tf の local の name（Log Group と alarm の名前の接頭辞）と、trail-log-group の locals の
// patterns の key（alarm の種類。宣言の順）と、alarm の period と evaluation_periods を読む。
func readUsageAlarms(o options) (usageAlarms, error) {
	mainBody, err := parseFile(o.readFile, path.Join(o.usecase, sectoolMainFile))
	if err != nil {
		return usageAlarms{}, err
	}

	locals, _, err := evalLocals(mainBody, []string{"name"}, map[string]string{"project": o.project})
	if err != nil {
		return usageAlarms{}, err
	}

	body, err := parseFile(o.readFile, path.Join(o.usecase, usageAlarmFile))
	if err != nil {
		return usageAlarms{}, err
	}

	attr, err := singleLocal(body, "patterns")
	if err != nil {
		return usageAlarms{}, err
	}

	obj, ok := attr.Expr.(*hclsyntax.ObjectConsExpr)
	if !ok || len(obj.Items) == 0 {
		return usageAlarms{}, xerrors.Wrap(errDeclShape, "locals の patterns が、空でない object の式ではありません")
	}

	a := usageAlarms{prefix: locals["name"]}

	for _, item := range obj.Items {
		k, d := item.KeyExpr.Value(nil)
		if d.HasErrors() || k.Type() != cty.String || !k.IsKnown() || k.IsNull() || k.AsString() == "" || slices.Contains(a.kinds, k.AsString()) {
			return usageAlarms{}, xerrors.Wrap(errDeclShape, "locals の patterns の key が、重ならない空でない文字列のリテラルではありません")
		}

		a.kinds = append(a.kinds, k.AsString())
	}

	alarm, err := singleResource(body, "aws_cloudwatch_metric_alarm")
	if err != nil {
		return usageAlarms{}, err
	}

	period, err := positiveLiteral(alarm, "period")
	if err != nil {
		return usageAlarms{}, err
	}

	periods, err := positiveLiteral(alarm, "evaluation_periods")
	if err != nil {
		return usageAlarms{}, err
	}

	a.evaluation = time.Duration(period*periods) * time.Second

	return a, nil
}

// usageAlarmName は、kind の alarm の名前。kind が空なら宣言の先頭の種類。宣言に無い種類なら errUsage。
func usageAlarmName(a usageAlarms, kind string) (string, error) {
	if kind == "" {
		kind = a.kinds[0]
	}

	if !slices.Contains(a.kinds, kind) {
		return "", xerrors.Wrap(errUsage, "KIND は "+strings.Join(a.kinds, "・")+" のどれかです（"+kind+"）")
	}

	return a.prefix + "-" + kind, nil
}

type usageAlarmState struct {
	AlarmName      string   `json:"AlarmName"`
	StateValue     string   `json:"StateValue"`
	ActionsEnabled bool     `json:"ActionsEnabled"`
	AlarmActions   []string `json:"AlarmActions"`
	OKActions      []string `json:"OKActions"`
}

// describeUsageAlarm は、name の alarm を読む。無ければ found が false。
func describeUsageAlarm(c *client, name string) (usageAlarmState, bool, error) {
	var resp struct {
		MetricAlarms *[]usageAlarmState `json:"MetricAlarms"`
	}

	if err := c.read(&resp, "cloudwatch", "describe-alarms", "--alarm-names", name); err != nil {
		return usageAlarmState{}, false, err
	}

	switch {
	case resp.MetricAlarms == nil:
		return usageAlarmState{}, false, xerrors.Wrap(errAWSResponse, "cloudwatch describe-alarms: MetricAlarms がありません")
	case len(*resp.MetricAlarms) == 0:
		return usageAlarmState{}, false, nil
	case len(*resp.MetricAlarms) != 1 || (*resp.MetricAlarms)[0].AlarmName != name:
		return usageAlarmState{}, false, xerrors.Wrap(errAWSResponse, "cloudwatch describe-alarms: "+name+" のほかの alarm が返りました")
	}

	return (*resp.MetricAlarms)[0], true, nil
}

// checkUsageAlarmNotify は、資格情報のアカウントが ACTIVE の <project>-security で、使用の alarm（o.kind、空なら宣言の先頭）が
// OK で action が有効で ALARM と OK の宛先を持つとき、project の名前の打ち込みを受けてから、その alarm の状態を ALARM にし、
// 人に Slack の channel を見るよう促し、OK に戻るのを、1回の評価の長さの usageAlarmWaitPeriods 倍まで待つ。戻らなければ errNG。
// 届いたことは、人が Slack で見る。
func checkUsageAlarmNotify(o options, c *client, t *terminal) error {
	a, err := readUsageAlarms(o)
	if err != nil {
		return err
	}

	name, err := usageAlarmName(a, o.kind)
	if err != nil {
		return err
	}

	if err := requireSecurityAccount(o, c); err != nil {
		return err
	}

	st, found, err := describeUsageAlarm(c, name)
	if err != nil {
		return err
	}

	switch {
	case !found:
		return xerrors.Wrap(errPrecondition, "alarm "+name+" がありません")
	case st.StateValue != "OK":
		return xerrors.Wrap(errPrecondition, "alarm "+name+" が OK ではありません（"+st.StateValue+"）。ALARM なら、先に CloudTrail で事象を読んでください")
	case !st.ActionsEnabled || len(st.AlarmActions) == 0 || len(st.OKActions) == 0:
		return xerrors.Wrap(errPrecondition, "alarm "+name+" の action が無効か、ALARM か OK の宛先がありません")
	}

	limit := a.evaluation * usageAlarmWaitPeriods

	fmt.Fprintf(t.out, "alarm %s の状態を ALARM にします。security の Slack の channel に ALARM の通知が1通届き、次の評価で OK に戻ると OK の通知が1通届くはずです。OK に戻るのを %s まで待ちます\n", name, limit)

	if err := t.confirm(o.project); err != nil {
		return err
	}

	if err := c.write("cloudwatch", "set-alarm-state", "--alarm-name", name, "--state-value", "ALARM", "--state-reason", usageAlarmReason); err != nil {
		return err
	}

	fmt.Fprintln(t.out, "ALARM にしました。security の Slack の channel に ALARM の通知が届くことを見てください")

	start := o.now()

	for {
		o.sleep(usageAlarmPoll)

		st, found, err = describeUsageAlarm(c, name)
		if err != nil {
			return err
		}

		if !found {
			return xerrors.Wrap(errAWSResponse, "cloudwatch describe-alarms: alarm "+name+" が見えなくなりました")
		}

		if st.StateValue == "OK" {
			fmt.Fprintln(t.out, "✅ alarm が OK に戻りました。security の Slack の channel に OK の通知も届くことを見てください")

			return nil
		}

		if elapsed := o.now().Sub(start); elapsed >= limit {
			fmt.Fprintf(t.out, "❌ %s を過ぎても OK に戻りません（%s）。alarm の状態の履歴と metric の値を CloudWatch で読んでください\n", limit, st.StateValue)

			return errNG
		}

		fmt.Fprintf(t.out, "  %s。%s 後に読み直します\n", st.StateValue, usageAlarmPoll)
	}
}
