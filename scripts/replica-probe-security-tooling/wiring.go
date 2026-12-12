package main

import (
	"encoding/json"
	"reflect"
	"regexp"
	"slices"

	"terraform-aws-boilerplate/scripts/lib/replica"
	"terraform-aws-boilerplate/scripts/lib/xerrors"
)

// defaultBus は、rule を置く event bus（security-tooling/ADR-0103 決定1）。
const defaultBus = "default"

// 通知の経路が決める値（security-tooling/ADR-0103 決定1・2）。
const (
	maxEventAge      = 86400
	maxRetryAttempts = 185
)

var findingPattern = map[string]any{"source": []any{"aws.guardduty"}, "detail-type": []any{"GuardDuty Finding"}}

// targetIDPattern は、target の Id の形（scripts/replica-test の eventsNamePattern と同じ）。
var targetIDPattern = regexp.MustCompile(`^[._A-Za-z0-9-]{1,64}$`)

// multiRegionKeyIDPattern は、multi-Region の鍵の ID の形。alias がそれを指すのは、この run の DLQ の鍵でないという不一致である。
var multiRegionKeyIDPattern = regexp.MustCompile(`^mrk-[0-9a-f]{32}$`)

// wiring は、この run の rule・target・dead-letter queue・Topic・alarm が、通知の経路の決めた形で互いを指すことを確かめます。
// どれも読み取り。読めない応答で止め、後の要求を打たない。
func wiring(s *replica.Stage) error {
	rec, err := s.Record()
	if err != nil {
		return err
	}

	r, err := readReplica(rec)
	if err != nil {
		return err
	}

	for _, check := range []func(*replica.Stage, replicaSet) error{checkRule, checkTarget, checkQueue, checkDLQKey, checkTopic, checkAlarms} {
		if err := check(s, r); err != nil {
			return err
		}
	}

	return nil
}

// checkRule は、rule が default の event bus に在り、有効で、event pattern が GuardDuty の finding のすべてに当たる形
// ちょうどで、role と時刻の式を持たないことを確かめます。
func checkRule(s *replica.Stage, r replicaSet) error {
	// rule の名前は `-` で始められるので、flag と1つの引数にして渡す。
	out, ae, err := replica.Try(s.Env.AWS, "events", "describe-rule", "--name="+r.rule, "--event-bus-name", defaultBus, "--region", r.region, "--output", "json")

	switch {
	case err != nil:
		return err
	case ae != nil:
		return readFailure(s, "この run の rule", ae, "ResourceNotFoundException")
	}

	var body struct {
		Name         *string `json:"Name"`
		ARN          *string `json:"Arn"`
		EventBusName *string `json:"EventBusName"`
		State        *string `json:"State"`
		EventPattern *string `json:"EventPattern"`
		RoleARN      *string `json:"RoleArn"`
		Schedule     *string `json:"ScheduleExpression"`
	}
	if err := decode(out, "events describe-rule", &body); err != nil {
		return err
	}

	if body.Name == nil || *body.Name != r.rule || body.ARN == nil || *body.ARN != r.arn("events", "rule/"+r.rule) || body.State == nil || body.EventPattern == nil ||
		body.EventBusName == nil {
		return xerrors.Wrap(replica.ErrResponse, "events describe-rule: 名指した rule の Name・Arn・EventBusName・State・EventPattern でない")
	}

	var pattern any
	if err := decode([]byte(*body.EventPattern), "rule の event pattern", &pattern); err != nil {
		return err
	}

	switch {
	case *body.EventBusName != defaultBus:
		s.Report.Fail("この run の rule が、default の event bus に無い")
	case *body.State != "ENABLED":
		s.Report.Fail("この run の rule が、有効でない")
	case !reflect.DeepEqual(pattern, any(findingPattern)):
		s.Report.Fail("この run の rule の event pattern が、GuardDuty の finding のすべてに当たる形ちょうどでない")
	case body.RoleARN != nil || body.Schedule != nil:
		s.Report.Fail("この run の rule が、role か時刻の式を持つ")
	default:
		s.Report.OK("この run の rule は、default の event bus で有効で、GuardDuty の finding のすべてに当たる")
	}

	return nil
}

// checkTarget は、rule の target が1つだけで、この run の Topic を向き、dead-letter queue がこの run の queue で、再試行が
// 決めた値で、role と event の加工を持たないことを確かめます。続きの頁が在る応答は読めないとする。
func checkTarget(s *replica.Stage, r replicaSet) error {
	// aws CLI はこの操作の頁を繋ぐので、--no-paginate で1頁だけを読み、続きの頁を NextToken で見分ける。
	out, ae, err := replica.Try(s.Env.AWS, "events", "list-targets-by-rule", "--rule="+r.rule, "--event-bus-name", defaultBus, "--no-paginate", "--region", r.region, "--output", "json")

	switch {
	case err != nil:
		return err
	case ae != nil:
		return readFailure(s, "この run の rule の target", ae, "ResourceNotFoundException")
	}

	var body struct {
		Targets *[]struct {
			ID          *string         `json:"Id"`
			ARN         *string         `json:"Arn"`
			RoleARN     *string         `json:"RoleArn"`
			Input       *string         `json:"Input"`
			InputPath   *string         `json:"InputPath"`
			Transformer json.RawMessage `json:"InputTransformer"`
			DeadLetter  *struct {
				ARN *string `json:"Arn"`
			} `json:"DeadLetterConfig"`
			Retry *struct {
				Age      *int `json:"MaximumEventAgeInSeconds"`
				Attempts *int `json:"MaximumRetryAttempts"`
			} `json:"RetryPolicy"`
		} `json:"Targets"`
		NextToken *string `json:"NextToken"`
	}
	if err := decode(out, "events list-targets-by-rule", &body); err != nil {
		return err
	}

	if body.Targets == nil || body.NextToken != nil {
		return xerrors.Wrap(replica.ErrResponse, "events list-targets-by-rule: Targets が無いか、続きの頁が在る")
	}

	for _, t := range *body.Targets {
		if t.ID == nil || !targetIDPattern.MatchString(*t.ID) || t.ARN == nil {
			return xerrors.Wrap(replica.ErrResponse, "events list-targets-by-rule: Id が target の Id の形でないか、Arn の欠けた target")
		}
	}

	if len(*body.Targets) != 1 {
		s.Report.Fail("この run の rule の target が、1つでない")

		return nil
	}

	t := (*body.Targets)[0]

	switch {
	case *t.ARN != r.arn("sns", r.topic):
		s.Report.Fail("この run の rule の target が、この run の Topic を向かない")
	case t.DeadLetter == nil || t.DeadLetter.ARN == nil || *t.DeadLetter.ARN != r.arn("sqs", r.queue):
		s.Report.Fail("この run の rule の target の dead-letter queue が、この run の queue でない")
	case t.Retry == nil || t.Retry.Age == nil || t.Retry.Attempts == nil || *t.Retry.Age != maxEventAge || *t.Retry.Attempts != maxRetryAttempts:
		s.Report.Fail("この run の rule の target の再試行が、event の最長の経過 86400 秒・上限 185 回でない")
	case t.RoleARN != nil || t.Input != nil || t.InputPath != nil || len(t.Transformer) > 0 && string(t.Transformer) != "null":
		s.Report.Fail("この run の rule の target が、role か event の加工を持つ")
	default:
		s.Report.OK("この run の rule の target は1つで、この run の Topic を向き、この run の dead-letter queue と決めた再試行を持つ")
	}

	return nil
}

// checkQueue は、dead-letter queue が、この run の DLQ の鍵の alias で暗号化され、queue policy が、この run の rule を要求元と
// する EventBridge の sqs:SendMessage の Allow と、TLS でない要求の Deny の2つだけであることを確かめます。
func checkQueue(s *replica.Stage, r replicaSet) error {
	// driver の列挙（scripts/replica-test の listQueues）と同じ URL の形。検証の role は sqs:GetQueueUrl を持たない。
	url := "https://sqs." + r.region + ".amazonaws.com/" + r.account + "/" + r.queue

	out, ae, err := replica.Try(s.Env.AWS, "sqs", "get-queue-attributes", "--queue-url", url, "--attribute-names", "QueueArn", "KmsMasterKeyId", "Policy",
		"--region", r.region, "--output", "json")

	switch {
	case err != nil:
		return err
	case ae != nil:
		return readFailure(s, "この run の dead-letter queue", ae, "AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist")
	}

	var body struct {
		Attributes *struct {
			ARN    *string `json:"QueueArn"`
			Key    *string `json:"KmsMasterKeyId"`
			Policy *string `json:"Policy"`
		} `json:"Attributes"`
	}
	if err := decode(out, "sqs get-queue-attributes", &body); err != nil {
		return err
	}

	queueARN := r.arn("sqs", r.queue)

	if body.Attributes == nil || body.Attributes.ARN == nil || *body.Attributes.ARN != queueARN {
		return xerrors.Wrap(replica.ErrResponse, "sqs get-queue-attributes: 名指した queue の QueueArn でない")
	}

	if body.Attributes.Key == nil || *body.Attributes.Key != r.dlqAlias {
		s.Report.Fail("この run の dead-letter queue が、この run の鍵の alias で暗号化されていない")
	} else {
		s.Report.OK("この run の dead-letter queue は、この run の鍵の alias で暗号化されている")
	}

	if body.Attributes.Policy == nil {
		s.Report.Fail("この run の dead-letter queue が、queue policy を持たない")

		return nil
	}

	same, err := samePolicy(*body.Attributes.Policy, []map[string]any{
		{
			"Sid": "EventBridgeDeadLetter", "Effect": "Allow", "Principal": map[string]any{"Service": "events.amazonaws.com"},
			"Action": "sqs:SendMessage", "Resource": queueARN, "Condition": map[string]any{"ArnEquals": map[string]any{"aws:SourceArn": r.arn("events", "rule/"+r.rule)}},
		},
		{
			"Sid": "DenyInsecureTransport", "Effect": "Deny", "Principal": "*", "Action": "sqs:*", "Resource": queueARN,
			"Condition": map[string]any{"Bool": map[string]any{"aws:SecureTransport": "false"}},
		},
	})

	switch {
	case err != nil:
		return err
	case same:
		s.Report.OK("この run の dead-letter queue の queue policy は、この run の rule からの EventBridge の送信と、TLS でない要求の Deny だけ")
	default:
		s.Report.Fail("この run の dead-letter queue の queue policy が、この run の rule からの EventBridge の送信と、TLS でない要求の Deny だけでない")
	}

	return nil
}

// checkDLQKey は、dead-letter queue が指す alias の参照先が、この run の DLQ の鍵であることを確かめます。
func checkDLQKey(s *replica.Stage, r replicaSet) error {
	out, ae, err := replica.Try(s.Env.AWS, "kms", "describe-key", "--key-id", r.dlqAlias, "--region", r.region, "--output", "json")

	switch {
	case err != nil:
		return err
	case ae != nil:
		return readFailure(s, "この run の dead-letter queue の鍵の alias", ae, "NotFoundException")
	}

	var body struct {
		KeyMetadata *struct {
			KeyID *string `json:"KeyId"`
		} `json:"KeyMetadata"`
	}
	if err := decode(out, "kms describe-key", &body); err != nil {
		return err
	}

	if body.KeyMetadata == nil || body.KeyMetadata.KeyID == nil ||
		!replica.KeyIDPattern.MatchString(*body.KeyMetadata.KeyID) && !multiRegionKeyIDPattern.MatchString(*body.KeyMetadata.KeyID) {
		return xerrors.Wrap(replica.ErrResponse, "kms describe-key: KeyId が鍵の ID の形でない")
	}

	if *body.KeyMetadata.KeyID == r.dlqKeyID {
		s.Report.OK("この run の dead-letter queue の鍵の alias は、この run の DLQ の鍵を指す")
	} else {
		s.Report.Fail("この run の dead-letter queue の鍵の alias が、この run の DLQ の鍵を指さない")
	}

	return nil
}

// checkTopic は、Topic が、この run の Topic の鍵で暗号化されていることを確かめます。
func checkTopic(s *replica.Stage, r replicaSet) error {
	topicARN := r.arn("sns", r.topic)

	out, ae, err := replica.Try(s.Env.AWS, "sns", "get-topic-attributes", "--topic-arn", topicARN, "--region", r.region, "--output", "json")

	switch {
	case err != nil:
		return err
	case ae != nil:
		return readFailure(s, "この run の Topic", ae, "NotFound", "NotFoundException")
	}

	var body struct {
		Attributes *struct {
			ARN *string `json:"TopicArn"`
			Key *string `json:"KmsMasterKeyId"`
		} `json:"Attributes"`
	}
	if err := decode(out, "sns get-topic-attributes", &body); err != nil {
		return err
	}

	if body.Attributes == nil || body.Attributes.ARN == nil || *body.Attributes.ARN != topicARN {
		return xerrors.Wrap(replica.ErrResponse, "sns get-topic-attributes: 名指した Topic の TopicArn でない")
	}

	if body.Attributes.Key != nil && *body.Attributes.Key == r.topicKeyARN {
		s.Report.OK("この run の Topic は、この run の Topic の鍵で暗号化されている")
	} else {
		s.Report.Fail("この run の Topic が、この run の Topic の鍵で暗号化されていない")
	}

	return nil
}

// checkAlarms は、この run の alarm が alarmCount 個の metric の alarm で、どれも ALARM・OK・INSUFFICIENT_DATA の action が
// この run の Topic 1つだけであることを確かめます。続きの頁が在る応答、名指さない名前か重なる名前、action の欄の欠け、composite の
// alarm を返す応答は読めないとする。
func checkAlarms(s *replica.Stage, r replicaSet) error {
	// aws CLI はこの操作の頁を繋ぐので、--no-paginate で1頁だけを読み、続きの頁を NextToken で見分ける。
	args := slices.Concat([]string{"cloudwatch", "describe-alarms", "--alarm-names"}, r.alarms, []string{"--alarm-types", "MetricAlarm", "--no-paginate", "--region", r.region, "--output", "json"})

	out, ae, err := replica.Try(s.Env.AWS, args...)

	switch {
	case err != nil:
		return err
	case ae != nil:
		return readFailure(s, "この run の alarm", ae)
	}

	var body struct {
		MetricAlarms *[]struct {
			Name         *string   `json:"AlarmName"`
			Alarm        *[]string `json:"AlarmActions"`
			OK           *[]string `json:"OKActions"`
			Insufficient *[]string `json:"InsufficientDataActions"`
		} `json:"MetricAlarms"`
		CompositeAlarms []json.RawMessage `json:"CompositeAlarms"`
		NextToken       *string           `json:"NextToken"`
	}
	if err := decode(out, "cloudwatch describe-alarms", &body); err != nil {
		return err
	}

	if body.MetricAlarms == nil || body.NextToken != nil || len(body.CompositeAlarms) > 0 {
		return xerrors.Wrap(replica.ErrResponse, "cloudwatch describe-alarms: MetricAlarms が無いか、続きの頁か composite の alarm が在る")
	}

	var names []string

	only := true
	topic := []string{r.arn("sns", r.topic)}

	for _, a := range *body.MetricAlarms {
		if a.Name == nil || !slices.Contains(r.alarms, *a.Name) || slices.Contains(names, *a.Name) || a.Alarm == nil || a.OK == nil || a.Insufficient == nil {
			return xerrors.Wrap(replica.ErrResponse, "cloudwatch describe-alarms: 名指さないか重なる AlarmName か、action の欄の欠けた alarm")
		}

		names = append(names, *a.Name)
		only = only && slices.Equal(*a.Alarm, topic) && slices.Equal(*a.OK, topic) && slices.Equal(*a.Insufficient, topic)
	}

	switch {
	case len(names) != alarmCount:
		s.Report.Fail("この run の alarm が、ちょうど4つでない")
	case !only:
		s.Report.Fail("この run の alarm に、ALARM・OK・INSUFFICIENT_DATA の action がこの run の Topic 1つだけでないものが在る")
	default:
		s.Report.OK("この run の4つの alarm は、ALARM・OK・INSUFFICIENT_DATA の action がどれもこの run の Topic 1つだけ")
	}

	return nil
}

// decode は、aws の応答 raw を v へ読みます。JSON でないか、同じ object に同じ key が2回在れば ErrResponse にする。
func decode(raw []byte, call string, v any) error {
	if err := json.Unmarshal(raw, v); err != nil || replica.DuplicateKey(raw) {
		return xerrors.Wrap(replica.ErrResponse, call+": JSON でないか、同じ key が2回在る")
	}

	return nil
}

// readFailure は、what の読み取りの失敗 ae を、code が notFound のどれか（対象が無い）なら NG にし、ほかは判定できない
// として ErrResponse を返します。
func readFailure(s *replica.Stage, what string, ae *replica.Rejection, notFound ...string) error {
	if slices.Contains(notFound, replica.Field(ae.Fields, "code")) {
		s.Report.Fail(what+"が無い", ae.Fields...)

		return nil
	}

	s.Report.Line(what+"を読めない", ae.Fields)

	return xerrors.Wrap(replica.ErrResponse, what)
}

// samePolicy は、policy の文書 text の Statement が、want と同じ文の集合かを返します。文の順、1要素の文字列と配列、配列の
// 要素の順、Principal の "*" と {"AWS": "*"} の違いは問わない。Sid と Effect は文字列のまま比べる。want の値は文字列と
// map[string]any だけで書く。文書を読めなければ ErrResponse にする。
func samePolicy(text string, want []map[string]any) (bool, error) {
	var doc struct {
		Statement *[]map[string]any `json:"Statement"`
	}
	if err := decode([]byte(text), "policy の文書", &doc); err != nil {
		return false, err
	}

	if doc.Statement == nil {
		return false, xerrors.Wrap(replica.ErrResponse, "policy の文書: Statement が無い")
	}

	got := make([]any, 0, len(*doc.Statement))
	for _, st := range *doc.Statement {
		got = append(got, canonical(st))
	}

	exp := make([]any, 0, len(want))
	for _, st := range want {
		exp = append(exp, canonical(st))
	}

	return len(got) == len(exp) && !slices.ContainsFunc(exp, func(e any) bool {
		return !slices.ContainsFunc(got, func(g any) bool { return reflect.DeepEqual(g, e) })
	}) && !slices.ContainsFunc(got, func(g any) bool {
		return !slices.ContainsFunc(exp, func(e any) bool { return reflect.DeepEqual(g, e) })
	}), nil
}

// canonical は、文書の値 v を、文字列を1要素の配列に、文字列の配列を整列した配列に、Principal の "*" を {"AWS": ["*"]} に
// そろえた値を返します。object の Sid と Effect の値はそろえない（配列の Effect を文字列の Effect と同じに読まない）。
func canonical(v any) any {
	switch x := v.(type) {
	case string:
		return []string{x}
	case []any:
		out := make([]string, 0, len(x))

		for _, e := range x {
			str, ok := e.(string)
			if !ok {
				return x
			}

			out = append(out, str)
		}

		slices.Sort(out)

		return out
	case map[string]any:
		out := map[string]any{}

		for k, e := range x {
			if k == "Sid" || k == "Effect" {
				out[k] = e

				continue
			}

			if k == "Principal" && e == "*" {
				e = map[string]any{"AWS": "*"}
			}

			out[k] = canonical(e)
		}

		return out
	}

	return v
}
