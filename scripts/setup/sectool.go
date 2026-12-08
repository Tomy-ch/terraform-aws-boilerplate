package main

import (
	"encoding/json"
	"fmt"
	"io"
	"path"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/xerrors"
)

const (
	// sectoolNotificationFile は、-usecase（usecases/security-tooling）の中で、finding の通知の名前の locals を持つファイル。
	sectoolNotificationFile = "notification.tf"
	securityEnv             = "security"
	// opsTopicSuffix は、ops-notification の provider の region の Topic の名前の、<project>-<env> の後ろ。
	opsTopicSuffix = "-ops-notification"
	// sampleFindingType は、sample finding として作る型。1つだけ作る（コンソールの「Generate sample findings」は全部の型を作る）。
	sampleFindingType = "UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS"
	// dlqReceiveMax は、receive-message の1回で受け取る message の上限（SQS の上限）。
	dlqReceiveMax = "10"
	// dlqValueMax は、message の属性と finding の欄の値を出すときの、文字数の上限。
	dlqValueMax = 300
	// findingEventPattern は、rule の event pattern（usecases/security-tooling/internal/finding-notification）。
	findingEventPattern = `{"detail-type":["GuardDuty Finding"],"source":["aws.guardduty"]}`
	eventsNamespace     = "AWS/Events"
)

// queueNotFoundCodes は、queue が無いときの SQS の error code。protocol（query と JSON）で名前が違う。
var queueNotFoundCodes = []string{"(AWS.SimpleQueueService.NonExistentQueue)", "(QueueDoesNotExist)"}

// findingCountMetrics は、数える alarm の名前の後ろから、その alarm が見る metric の名前へ。
var findingCountMetrics = map[string]string{
	"-failed":     "FailedInvocations",
	"-dlq-sent":   "InvocationsSentToDlq",
	"-dlq-failed": "InvocationsFailedToBeSentToDlq",
}

// findingRateMetrics は、成功の割合の alarm の式が使う metric の名前（昇順）。
var findingRateMetrics = []string{"InvocationAttempts", "SuccessfulInvocationAttempts"}

// findingAlarmSuffixes は、配送の alarm の名前の、rule の名前の後ろ（usecases/security-tooling/internal/finding-notification）。
var findingAlarmSuffixes = []string{"-failed", "-dlq-sent", "-dlq-failed", "-success-rate"}

// findingNotification は、security-tooling の Terraform から読む、finding の通知の構成物の名前。
type findingNotification struct {
	rule   string
	queue  string
	alias  string
	topic  string
	alarms []string
}

// readFindingNotification は、-usecase の Terraform から rule と dead-letter queue の名前を読み、鍵の alias・Topic・alarm の
// 名前を組む。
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

// arnName は、ARN の最後の区切り（: か /）の後ろ。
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

// sameJSON は、2つの JSON の文書が、値として等しいか。
func sameJSON(a, b string) bool {
	var x, y any

	return json.Unmarshal([]byte(a), &x) == nil && json.Unmarshal([]byte(b), &y) == nil && reflect.DeepEqual(x, y)
}

// checkFindingRule は、rule が default の event bus に有効で在り、event pattern が finding のすべてで、target が Topic の
// 1つで、dead-letter queue を持つことを見る。queueARN（実際の queue の ARN）が空でなければ、target の Topic と
// dead-letter queue を、その ARN と同じ partition・リージョン・アカウントの完全な ARN で比べる。空なら名前だけで比べる。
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

		r.check(topicOK, "target が、このアカウントとリージョンの Topic "+n.topic+" である（"+arnName(t.Arn)+"）")
		r.check(t.RoleArn == "" && t.Input == "" && t.InputPath == "" && t.InputTransformer == nil, "target が role と event の加工を持たない")
		r.check(dlqOK, "target の dead-letter queue が、このアカウントとリージョンの "+n.queue+" である")
	}

	return nil
}

// findingTopicARN は、queueARN（arn:<partition>:sqs:<region>:<account>:<queue>）と同じ partition・リージョン・アカウントの、
// 通知の Topic の ARN。queueARN がその形でなければ空。
func findingTopicARN(n findingNotification, queueARN string) string {
	p := strings.Split(queueARN, ":")
	if len(p) != 6 || p[2] != "sqs" {
		return ""
	}

	return strings.Join([]string{p[0], p[1], "sns", p[3], p[4], n.topic}, ":")
}

// findingQueueURL は、dead-letter queue の URL。無ければ found が false。
func findingQueueURL(c *client, n findingNotification) (string, bool, error) {
	var q struct {
		QueueURL string `json:"QueueUrl"`
	}

	err := c.read(&q, "sqs", "get-queue-url", "--queue-name", n.queue)
	if err != nil {
		if xerrors.Is(err, errAWSFailed) && slices.ContainsFunc(queueNotFoundCodes, func(code string) bool { return strings.Contains(err.Error(), code) }) {
			return "", false, nil
		}

		return "", false, err
	}

	if q.QueueURL == "" {
		return "", false, xerrors.Wrap(errAWSResponse, "sqs get-queue-url: QueueUrl がありません")
	}

	return q.QueueURL, true, nil
}

// findingQueueAttributes は、dead-letter queue の属性。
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

	if arnName(attrs["QueueArn"]) != n.queue || findingTopicARN(n, attrs["QueueArn"]) == "" {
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
		MetricStat *struct {
			Metric struct {
				Namespace  string           `json:"Namespace"`
				MetricName string           `json:"MetricName"`
				Dimensions []alarmDimension `json:"Dimensions"`
			} `json:"Metric"`
		} `json:"MetricStat"`
	} `json:"Metrics"`
}

// watchesRule は、namespace と dimension が、この rule の AWS/Events の metric のものか。
func watchesRule(n findingNotification, namespace string, dims []alarmDimension) bool {
	return namespace == eventsNamespace && slices.Equal(dims, []alarmDimension{{"RuleName", n.rule}})
}

// findingAlarmMetricOK は、alarm が、名前の後ろに対応する、この rule の metric を見ているか。
func findingAlarmMetricOK(n findingNotification, a findingAlarm) bool {
	if want, ok := findingCountMetrics[strings.TrimPrefix(a.AlarmName, n.rule)]; ok {
		return a.MetricName == want && watchesRule(n, a.Namespace, a.Dimensions) && len(a.Metrics) == 0
	}

	names := []string{}

	for _, m := range a.Metrics {
		if m.MetricStat == nil {
			continue
		}

		if !watchesRule(n, m.MetricStat.Metric.Namespace, m.MetricStat.Metric.Dimensions) {
			return false
		}

		names = append(names, m.MetricStat.Metric.MetricName)
	}

	sort.Strings(names)

	return a.MetricName == "" && slices.Equal(names, findingRateMetrics)
}

// checkFindingAlarms は、配送の alarm が4つ在り、それぞれがこの rule の metric を見て、3つの action が topicARN の1つで
// 有効で、どれも ALARM でないことを見る。topicARN が空なら、action は Topic の名前だけで比べる。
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
		r.check(findingAlarmMetricOK(n, a), "alarm "+name+" が、rule "+n.rule+" の metric を見ている")

		actionsOK := true

		for _, actions := range [][]string{a.AlarmActions, a.OKActions, a.InsufficientDataActions} {
			if len(actions) != 1 || arnName(actions[0]) != n.topic || !strings.Contains(actions[0], ":sns:") || (topicARN != "" && actions[0] != topicARN) {
				actionsOK = false
			}
		}

		r.check(actionsOK, "alarm "+name+" の3つの action が、Topic "+n.topic+" の1つである")
	}

	return nil
}

// printFindingMetrics は、rule の AWS/Events の metric のうち、CloudWatch に在るものの名前を出す。metric は値が出るまで
// 在らないので、確認の合否には数えない。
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

// checkFindingNotification は、security のアカウントの finding の通知の構成物が、期待の形で在ることを読み取りで確かめる。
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

// createSampleFinding は、security のアカウントの provider の region の detector に、sample finding を1つ作る。
// 届くことは、人が Slack の channel で見る。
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

// printable は、端末に出す値から制御文字（改行を含む）を空白に替え、dlqValueMax 文字で切る。
func printable(s string) string {
	r := []rune(strings.Map(func(c rune) rune {
		if unicode.IsControl(c) {
			return ' '
		}

		return c
	}, s))
	if len(r) > dlqValueMax {
		return string(r[:dlqValueMax]) + "…"
	}

	return string(r)
}

// printDLQMessage は、message の送られた時刻と、失敗の理由の属性と、本文の finding の ID・型・時刻を出す。本文の全部は出さない。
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

// readDLQ は、dead-letter queue の message を受け取って、失敗の理由と finding の ID を出す。message は消さない。
// 受け取った message は、visibility timeout のあいだ、ほかの受け取りから隠れる。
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

	// 数を読めないときは、現状が分からないので受け取らない。
	if _, err := strconv.ParseUint(attrs["ApproximateNumberOfMessages"], 10, 64); err != nil {
		return xerrors.Wrap(errAWSResponse, "sqs get-queue-attributes: ApproximateNumberOfMessages が数ではありません")
	}

	if attrs["ApproximateNumberOfMessages"] == "0" {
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

	// message が無いとき、aws は何も出さない。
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
