package main

import (
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"terraform-aws-boilerplate/scripts/lib/replica"
	"terraform-aws-boilerplate/scripts/lib/replica/replicatest"
)

func Test_wiring(t *testing.T) {
	t.Parallel()

	t.Run("決めた配線なら、6つの読み取りをこの順に打ち、7つの確かめを OK にする", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, wiringResponses(nil)).withRecord(t, testRecord())

		out, err, res := runCheck(t, h, wiring)
		require.NoError(t, err)
		require.NoError(t, res)
		assert.Equal(t, 7, strings.Count(out, "✅"))
		assert.Equal(t, []string{ruleCall, targetsCall, queueCall, dlqKeyCall, topicCall, alarmsCall}, h.aws.Calls)

		tl := []string{"--region", region, "--output", "json"}
		assert.Equal(t, [][]string{
			slices.Concat([]string{"events", "describe-rule", "--name=" + rule, "--event-bus-name", "default"}, tl),
			slices.Concat([]string{"events", "list-targets-by-rule", "--rule=" + rule, "--event-bus-name", "default", "--no-paginate"}, tl),
			slices.Concat([]string{"sqs", "get-queue-attributes", "--queue-url", "https://sqs." + region + ".amazonaws.com/" + account + "/" + queue,
				"--attribute-names", "QueueArn", "KmsMasterKeyId", "Policy"}, tl),
			slices.Concat([]string{"kms", "describe-key", "--key-id", dlqAlias}, tl),
			slices.Concat([]string{"sns", "get-topic-attributes", "--topic-arn", topicARN}, tl),
			slices.Concat([]string{"cloudwatch", "describe-alarms", "--alarm-names"}, alarms, []string{"--alarm-types", "MetricAlarm", "--no-paginate"}, tl),
		}, h.aws.CallArgs)
	})

	calls := []string{ruleCall, targetsCall, queueCall, dlqKeyCall, topicCall, alarmsCall}

	for i, call := range calls {
		t.Run(strings.Fields(call)[0]+" "+strings.Fields(call)[1]+" が空の標準出力で成功すれば、後の要求を打たずに判定できない", func(t *testing.T) {
			t.Parallel()

			h := newHarness(t, wiringResponses(map[string]replicatest.Result{call: {Out: ""}})).withRecord(t, testRecord())

			_, err, _ := runCheck(t, h, wiring)
			require.ErrorIs(t, err, replica.ErrResponse)
			assert.Equal(t, calls[:i+1], h.aws.Calls)
		})
	}

	t.Run("記録が無ければ、aws を起動せずに前提の欠けにする", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil)

		_, err, _ := runCheck(t, h, wiring)
		require.ErrorIs(t, err, replica.ErrPrecondition)
		assert.Empty(t, h.aws.Calls)
	})

	t.Run("記録の2つの鍵のアカウントが違えば、aws を起動せずに記録を読めないにする", func(t *testing.T) {
		t.Parallel()

		rec := testRecord()
		other := "arn:aws:kms:" + region + ":222222222222:key/" + dlqKeyID
		rec.Outputs["dlq_kms_key_arn"] = other
		rec.Resources["kms-key"] = []string{topicKeyARN, other}
		h := newHarness(t, nil).withRecord(t, rec)

		_, err, _ := runCheck(t, h, wiring)
		require.ErrorIs(t, err, replica.ErrRecord)
		assert.Empty(t, h.aws.Calls)
	})

	t.Run("DLQ の鍵の応答で KeyId が重なれば、後の要求を打たずに判定できない", func(t *testing.T) {
		t.Parallel()

		dup := `{"KeyMetadata":{"KeyId":"` + topicKeyID + `","KeyId":"` + dlqKeyID + `"}}`
		h := newHarness(t, wiringResponses(map[string]replicatest.Result{dlqKeyCall: {Out: dup}})).withRecord(t, testRecord())

		_, err, _ := runCheck(t, h, wiring)
		require.ErrorIs(t, err, replica.ErrResponse)
		assert.Equal(t, []string{ruleCall, targetsCall, queueCall, dlqKeyCall}, h.aws.Calls)
	})

	t.Run("途中の応答を読めなければ、後の要求を打たずに判定できない", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, wiringResponses(map[string]replicatest.Result{queueCall: {Out: "x"}})).withRecord(t, testRecord())

		_, err, _ := runCheck(t, h, wiring)
		require.ErrorIs(t, err, replica.ErrResponse)
		assert.Equal(t, []string{ruleCall, targetsCall, queueCall}, h.aws.Calls)
	})

	t.Run("合わない確かめが在っても、後の確かめへ進んで NG にする", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, wiringResponses(map[string]replicatest.Result{
			ruleCall: {Out: strings.Replace(ruleJSON(findingPatternText), `"ENABLED"`, `"DISABLED"`, 1)},
		})).withRecord(t, testRecord())

		out, err, res := runCheck(t, h, wiring)
		require.NoError(t, err)
		require.ErrorIs(t, res, replica.ErrNG)
		assert.Equal(t, 1, strings.Count(out, "❌"))
		assert.Len(t, h.aws.Calls, 6)
	})
}

func Test_checkRule(t *testing.T) {
	t.Parallel()

	t.Run("default の event bus で有効で、event pattern が finding のすべてなら OK にする", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, wiringResponses(nil))

		out, err, res := runCheck(t, h, withReplica(checkRule))
		require.NoError(t, err)
		require.NoError(t, res)
		assert.Contains(t, out, "✅ この run の rule は")
		assert.Equal(t, []string{ruleCall}, h.aws.Calls)
	})

	t.Run("event pattern の key の順と空白は問わない", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, wiringResponses(map[string]replicatest.Result{
			ruleCall: {Out: ruleJSON(`{ "detail-type": ["GuardDuty Finding"], "source": ["aws.guardduty"] }`)},
		}))

		_, err, res := runCheck(t, h, withReplica(checkRule))
		require.NoError(t, err)
		require.NoError(t, res)
	})

	for name, body := range map[string]string{
		"無効":               strings.Replace(ruleJSON(findingPatternText), `"ENABLED"`, `"DISABLED"`, 1),
		"ほかの event bus":    strings.Replace(ruleJSON(findingPatternText), `"EventBusName":"default"`, `"EventBusName":"x"`, 1),
		"severity で絞る":     ruleJSON(`{"source":["aws.guardduty"],"detail-type":["GuardDuty Finding"],"detail":{"severity":[8]}}`),
		"source だけ":        ruleJSON(`{"source":["aws.guardduty"]}`),
		"ほかの source も受ける":  ruleJSON(`{"source":["aws.guardduty","aws.securityhub"],"detail-type":["GuardDuty Finding"]}`),
		"detail-type が文字列": ruleJSON(`{"source":["aws.guardduty"],"detail-type":"GuardDuty Finding"}`),
		"role を持つ":         strings.Replace(ruleJSON(findingPatternText), `"State"`, `"RoleArn":"x","State"`, 1),
		"時刻の式を持つ":          strings.Replace(ruleJSON(findingPatternText), `"State"`, `"ScheduleExpression":"rate(1 day)","State"`, 1),
	} {
		t.Run("rule が"+name+"なら NG にする", func(t *testing.T) {
			t.Parallel()

			h := newHarness(t, wiringResponses(map[string]replicatest.Result{ruleCall: {Out: body}}))

			out, err, res := runCheck(t, h, withReplica(checkRule))
			require.NoError(t, err)
			require.ErrorIs(t, res, replica.ErrNG)
			assert.Equal(t, 1, strings.Count(out, "❌"))
		})
	}

	t.Run("rule が無ければ NG にする", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, wiringResponses(map[string]replicatest.Result{ruleCall: cliError("ResourceNotFoundException", "DescribeRule")}))

		out, err, res := runCheck(t, h, withReplica(checkRule))
		require.NoError(t, err)
		require.ErrorIs(t, res, replica.ErrNG)
		assert.Contains(t, out, "❌ この run の ruleが無い")
	})

	t.Run("ほかの理由で拒まれれば、判定できない", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, wiringResponses(map[string]replicatest.Result{ruleCall: cliError("AccessDeniedException", "DescribeRule")}))

		_, err, _ := runCheck(t, h, withReplica(checkRule))
		require.ErrorIs(t, err, replica.ErrResponse)
	})

	t.Run("aws を起動できなければ、その失敗を返す", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, wiringResponses(map[string]replicatest.Result{ruleCall: {Err: replica.ErrAWS}}))

		_, err, _ := runCheck(t, h, withReplica(checkRule))
		require.ErrorIs(t, err, replica.ErrAWS)
	})

	for name, body := range map[string]string{
		"JSON でない":                "x",
		"空の object":               "{}",
		"同じ key が2回在る":            strings.Replace(ruleJSON(findingPatternText), `"State":"ENABLED"`, `"State":"ENABLED","State":"ENABLED"`, 1),
		"ほかの rule の Name":         strings.Replace(ruleJSON(findingPatternText), `"Name":"`+rule+`"`, `"Name":"x"`, 1),
		"ほかの rule の Arn":          strings.Replace(ruleJSON(findingPatternText), ruleARN, ruleARN+"x", 1),
		"EventBusName が無い":        strings.Replace(ruleJSON(findingPatternText), `,"EventBusName":"default"`, ``, 1),
		"State が無い":               strings.Replace(ruleJSON(findingPatternText), `,"State":"ENABLED"`, ``, 1),
		"EventPattern が無い":        strings.Replace(ruleJSON(findingPatternText), `"EventPattern":`+`"{\"source\":[\"aws.guardduty\"],\"detail-type\":[\"GuardDuty Finding\"]}",`, ``, 1),
		"EventPattern が JSON でない": ruleJSON("x"),
	} {
		t.Run("応答が"+name+"なら、判定できない", func(t *testing.T) {
			t.Parallel()

			h := newHarness(t, wiringResponses(map[string]replicatest.Result{ruleCall: {Out: body}}))

			_, err, _ := runCheck(t, h, withReplica(checkRule))
			require.ErrorIs(t, err, replica.ErrResponse)
		})
	}
}

func Test_checkTarget(t *testing.T) {
	t.Parallel()

	targets := func(items ...string) replicatest.Result {
		return replicatest.Result{Out: `{"Targets":[` + strings.Join(items, ",") + `]}`}
	}

	for name, r := range map[string]replicatest.Result{
		"Topic を向く1つの target":              targets(targetJSON(topicARN)),
		"続きの頁の欄が null の target":            {Out: `{"Targets":[` + targetJSON(topicARN) + `],"NextToken":null}`},
		"Id が64文字の target":                 targets(strings.Replace(targetJSON(topicARN), `"Id":"ops-notification"`, `"Id":"`+strings.Repeat("a", 64)+`"`, 1)),
		"InputTransformer が null の target": targets(strings.Replace(targetJSON(topicARN), `"Id"`, `"InputTransformer":null,"Id"`, 1)),
	} {
		t.Run(name+"なら OK にする", func(t *testing.T) {
			t.Parallel()

			h := newHarness(t, wiringResponses(map[string]replicatest.Result{targetsCall: r}))

			out, err, res := runCheck(t, h, withReplica(checkTarget))
			require.NoError(t, err)
			require.NoError(t, res)
			assert.Contains(t, out, "✅ この run の rule の target は1つで")
			assert.Equal(t, []string{targetsCall}, h.aws.Calls)
		})
	}

	other := strings.Replace(targetJSON(topicARN), `"ops-notification"`, `"x"`, 1)

	for name, r := range map[string]replicatest.Result{
		"完全な応答で0件":              targets(),
		"2つ":                    targets(targetJSON(topicARN), other),
		"ほかの Topic を向く":         targets(targetJSON(topicARN + "x")),
		"dead-letter queue が無い": targets(strings.Replace(targetJSON(topicARN), `"DeadLetterConfig":{"Arn":"`+queueARN+`"},`, ``, 1)),
		"ほかの dead-letter queue": targets(strings.Replace(targetJSON(topicARN), queueARN, queueARN+"x", 1)),
		"再試行の回数が違う":             targets(strings.Replace(targetJSON(topicARN), `185`, `184`, 1)),
		"event の最長の経過が違う":       targets(strings.Replace(targetJSON(topicARN), `86400`, `86399`, 1)),
		"再試行の設定が無い":             targets(strings.Replace(targetJSON(topicARN), `,"RetryPolicy":{"MaximumRetryAttempts":185,"MaximumEventAgeInSeconds":86400}`, ``, 1)),
		"role を持つ":              targets(strings.Replace(targetJSON(topicARN), `"Id"`, `"RoleArn":"x","Id"`, 1)),
		"Input を持つ":             targets(strings.Replace(targetJSON(topicARN), `"Id"`, `"Input":"{}","Id"`, 1)),
		"InputPath を持つ":         targets(strings.Replace(targetJSON(topicARN), `"Id"`, `"InputPath":"$.detail","Id"`, 1)),
		"InputTransformer を持つ":  targets(strings.Replace(targetJSON(topicARN), `"Id"`, `"InputTransformer":{"InputTemplate":"x"},"Id"`, 1)),
		"rule が無い":              cliError("ResourceNotFoundException", "ListTargetsByRule"),
	} {
		t.Run("target が"+name+"なら NG にする", func(t *testing.T) {
			t.Parallel()

			h := newHarness(t, wiringResponses(map[string]replicatest.Result{targetsCall: r}))

			out, err, res := runCheck(t, h, withReplica(checkTarget))
			require.NoError(t, err)
			require.ErrorIs(t, res, replica.ErrNG)
			assert.Equal(t, 1, strings.Count(out, "❌"))
		})
	}

	for name, r := range map[string]replicatest.Result{
		"JSON でない":             {Out: "x"},
		"Targets が無い":          {Out: `{}`},
		"Targets が null":       {Out: `{"Targets":null}`},
		"続きの頁が在る":              {Out: `{"Targets":[` + targetJSON(topicARN) + `],"NextToken":"t"}`},
		"Id が65文字の target":     targets(strings.Replace(targetJSON(topicARN), `"Id":"ops-notification"`, `"Id":"`+strings.Repeat("a", 65)+`"`, 1)),
		"Id が空の target":        targets(strings.Replace(targetJSON(topicARN), `"Id":"ops-notification"`, `"Id":""`, 1)),
		"Id が Id の形でない target": targets(strings.Replace(targetJSON(topicARN), `"Id":"ops-notification"`, `"Id":"a b"`, 1)),
		"Id の欠けた target":       targets(strings.Replace(targetJSON(topicARN), `"Id":"ops-notification",`, ``, 1)),
		"Arn の欠けた target":      targets(strings.Replace(targetJSON(topicARN), `"Arn":"`+topicARN+`",`, ``, 1)),
		"ほかの理由で拒まれた":           cliError("AccessDeniedException", "ListTargetsByRule"),
	} {
		t.Run("応答が"+name+"なら、判定できない", func(t *testing.T) {
			t.Parallel()

			h := newHarness(t, wiringResponses(map[string]replicatest.Result{targetsCall: r}))

			_, err, _ := runCheck(t, h, withReplica(checkTarget))
			require.ErrorIs(t, err, replica.ErrResponse)
		})
	}

	t.Run("aws を起動できなければ、その失敗を返す", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, wiringResponses(map[string]replicatest.Result{targetsCall: {Err: replica.ErrAWS}}))

		_, err, _ := runCheck(t, h, withReplica(checkTarget))
		require.ErrorIs(t, err, replica.ErrAWS)
	})
}

func Test_checkQueue(t *testing.T) {
	t.Parallel()

	t.Run("この run の alias で暗号化され、queue policy が2つの文だけなら、2つの確かめを OK にする", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, wiringResponses(nil))

		out, err, res := runCheck(t, h, withReplica(checkQueue))
		require.NoError(t, err)
		require.NoError(t, res)
		assert.Equal(t, 2, strings.Count(out, "✅"))
		assert.Equal(t, []string{queueCall}, h.aws.Calls)
	})

	t.Run("Principal の * を AWS の * と同じに読む", func(t *testing.T) {
		t.Parallel()

		policy := strings.Replace(queuePolicyText(ruleARN), `"Principal":"*"`, `"Principal":{"AWS":"*"}`, 1)
		h := newHarness(t, wiringResponses(map[string]replicatest.Result{queueCall: {Out: queueJSON(dlqAlias, policy)}}))

		_, err, res := runCheck(t, h, withReplica(checkQueue))
		require.NoError(t, err)
		require.NoError(t, res)
	})

	extra := strings.Replace(queuePolicyText(ruleARN), `]}`, `,{"Sid":"X","Effect":"Allow","Principal":"*","Action":"sqs:SendMessage","Resource":"`+queueARN+`"}]}`, 1)

	for name, c := range map[string]struct {
		body string
		ok   int
	}{
		"ほかの鍵で暗号化されている":            {queueJSON(topicAlias, queuePolicyText(ruleARN)), 1},
		"鍵の ARN で鍵を指す":             {queueJSON(dlqKeyARN, queuePolicyText(ruleARN)), 1},
		"暗号化の鍵が無い":                 {`{"Attributes":{"QueueArn":"` + queueARN + `","Policy":` + quote(queuePolicyText(ruleARN)) + `}}`, 1},
		"queue policy が無い":         {`{"Attributes":{"QueueArn":"` + queueARN + `","KmsMasterKeyId":"` + dlqAlias + `"}}`, 1},
		"ほかの rule を要求元にする":         {queueJSON(dlqAlias, queuePolicyText(ruleARN+"x")), 1},
		"文を足した queue policy":       {queueJSON(dlqAlias, extra), 1},
		"Effect が配列の queue policy": {queueJSON(dlqAlias, strings.Replace(queuePolicyText(ruleARN), `"Effect":"Deny"`, `"Effect":["Deny"]`, 1)), 1},
		"TLS の Deny の無い queue policy": {
			queueJSON(dlqAlias, `{"Statement":[{"Sid":"EventBridgeDeadLetter","Effect":"Allow","Principal":{"Service":"events.amazonaws.com"},`+
				`"Action":"sqs:SendMessage","Resource":"`+queueARN+`","Condition":{"ArnEquals":{"aws:SourceArn":"`+ruleARN+`"}}}]}`), 1,
		},
	} {
		t.Run("queue が"+name+"なら NG にする", func(t *testing.T) {
			t.Parallel()

			h := newHarness(t, wiringResponses(map[string]replicatest.Result{queueCall: {Out: c.body}}))

			out, err, res := runCheck(t, h, withReplica(checkQueue))
			require.NoError(t, err)
			require.ErrorIs(t, res, replica.ErrNG)
			assert.Equal(t, 1, strings.Count(out, "❌"))
			assert.Equal(t, c.ok, strings.Count(out, "✅"))
		})
	}

	for _, code := range []string{"AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist"} {
		t.Run("queue が無い（"+code+"）なら NG にする", func(t *testing.T) {
			t.Parallel()

			h := newHarness(t, wiringResponses(map[string]replicatest.Result{queueCall: cliError(code, "GetQueueAttributes")}))

			out, err, res := runCheck(t, h, withReplica(checkQueue))
			require.NoError(t, err)
			require.ErrorIs(t, res, replica.ErrNG)
			assert.Contains(t, out, "❌ この run の dead-letter queueが無い")
		})
	}

	for name, r := range map[string]replicatest.Result{
		"JSON でない":                       {Out: "x"},
		"Attributes が無い":                 {Out: `{}`},
		"QueueArn が無い":                   {Out: `{"Attributes":{"KmsMasterKeyId":"` + dlqAlias + `"}}`},
		"ほかの queue の QueueArn":           {Out: strings.Replace(queueJSON(dlqAlias, queuePolicyText(ruleARN)), `"QueueArn":"`+queueARN, `"QueueArn":"`+queueARN+`x`, 1)},
		"queue policy が JSON でない":        {Out: queueJSON(dlqAlias, "x")},
		"queue policy が Statement を持たない": {Out: queueJSON(dlqAlias, `{"Version":"2012-10-17"}`)},
		"ほかの理由で拒まれた":                     cliError("AccessDenied", "GetQueueAttributes"),
	} {
		t.Run("応答が"+name+"なら、判定できない", func(t *testing.T) {
			t.Parallel()

			h := newHarness(t, wiringResponses(map[string]replicatest.Result{queueCall: r}))

			_, err, _ := runCheck(t, h, withReplica(checkQueue))
			require.ErrorIs(t, err, replica.ErrResponse)
		})
	}

	t.Run("aws を起動できなければ、その失敗を返す", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, wiringResponses(map[string]replicatest.Result{queueCall: {Err: replica.ErrAWS}}))

		_, err, _ := runCheck(t, h, withReplica(checkQueue))
		require.ErrorIs(t, err, replica.ErrAWS)
	})
}

func Test_checkDLQKey(t *testing.T) {
	t.Parallel()

	t.Run("alias がこの run の DLQ の鍵を指せば OK にする", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, wiringResponses(nil))

		out, err, res := runCheck(t, h, withReplica(checkDLQKey))
		require.NoError(t, err)
		require.NoError(t, res)
		assert.Contains(t, out, "✅ この run の dead-letter queue の鍵の alias は")
		assert.Equal(t, []string{dlqKeyCall}, h.aws.Calls)
	})

	for name, r := range map[string]replicatest.Result{
		"Topic の鍵を指す":        {Out: keyJSON(topicKeyID)},
		"multi-Region の鍵を指す": {Out: keyJSON("mrk-1234567890abcdef1234567890abcdef")},
		"無い":                 cliError("NotFoundException", "DescribeKey"),
	} {
		t.Run("alias が"+name+"なら NG にする", func(t *testing.T) {
			t.Parallel()

			h := newHarness(t, wiringResponses(map[string]replicatest.Result{dlqKeyCall: r}))

			out, err, res := runCheck(t, h, withReplica(checkDLQKey))
			require.NoError(t, err)
			require.ErrorIs(t, res, replica.ErrNG)
			assert.Equal(t, 1, strings.Count(out, "❌"))
		})
	}

	for name, r := range map[string]replicatest.Result{
		"JSON でない":           {Out: "x"},
		"空":                  {Out: ""},
		"KeyMetadata が無い":    {Out: `{}`},
		"KeyId が無い":          {Out: `{"KeyMetadata":{}}`},
		"KeyId が鍵の ID の形でない": {Out: keyJSON("x")},
		"KeyId が mrk- の形に当たらない":   {Out: keyJSON("mrk-x")},
		"KeyId が mrk- の後に16進数31桁": {Out: keyJSON("mrk-" + strings.Repeat("a", 31))},
		"KeyId が mrk- の後に16進数33桁": {Out: keyJSON("mrk-" + strings.Repeat("a", 33))},
		"ほかの理由で拒まれた":              cliError("AccessDeniedException", "DescribeKey"),
	} {
		t.Run("応答が"+name+"なら、判定できない", func(t *testing.T) {
			t.Parallel()

			h := newHarness(t, wiringResponses(map[string]replicatest.Result{dlqKeyCall: r}))

			_, err, _ := runCheck(t, h, withReplica(checkDLQKey))
			require.ErrorIs(t, err, replica.ErrResponse)
		})
	}

	t.Run("aws を起動できなければ、その失敗を返す", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, wiringResponses(map[string]replicatest.Result{dlqKeyCall: {Err: replica.ErrAWS}}))

		_, err, _ := runCheck(t, h, withReplica(checkDLQKey))
		require.ErrorIs(t, err, replica.ErrAWS)
	})
}

func Test_checkTopic(t *testing.T) {
	t.Parallel()

	t.Run("この run の Topic の鍵で暗号化されていれば OK にする", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, wiringResponses(nil))

		out, err, res := runCheck(t, h, withReplica(checkTopic))
		require.NoError(t, err)
		require.NoError(t, res)
		assert.Contains(t, out, "✅ この run の Topic は")
		assert.Equal(t, []string{topicCall}, h.aws.Calls)
	})

	for name, r := range map[string]replicatest.Result{
		"DLQ の鍵で暗号化されている":  {Out: topicJSON(dlqKeyARN)},
		"AWS 管理鍵で暗号化されている": {Out: topicJSON("alias/aws/sns")},
		"暗号化されていない":        {Out: `{"Attributes":{"TopicArn":"` + topicARN + `"}}`},
		"無い":               cliError("NotFound", "GetTopicAttributes"),
	} {
		t.Run("Topic が"+name+"なら NG にする", func(t *testing.T) {
			t.Parallel()

			h := newHarness(t, wiringResponses(map[string]replicatest.Result{topicCall: r}))

			out, err, res := runCheck(t, h, withReplica(checkTopic))
			require.NoError(t, err)
			require.ErrorIs(t, res, replica.ErrNG)
			assert.Equal(t, 1, strings.Count(out, "❌"))
		})
	}

	for name, r := range map[string]replicatest.Result{
		"JSON でない":             {Out: "x"},
		"Attributes が無い":       {Out: `{}`},
		"TopicArn だけが無い":       {Out: strings.Replace(topicJSON(topicKeyARN), `"TopicArn":"`+topicARN+`",`, ``, 1)},
		"ほかの Topic の TopicArn": {Out: strings.Replace(topicJSON(topicKeyARN), `"TopicArn":"`+topicARN, `"TopicArn":"`+topicARN+`x`, 1)},
		"ほかの理由で拒まれた":           cliError("AuthorizationError", "GetTopicAttributes"),
	} {
		t.Run("応答が"+name+"なら、判定できない", func(t *testing.T) {
			t.Parallel()

			h := newHarness(t, wiringResponses(map[string]replicatest.Result{topicCall: r}))

			_, err, _ := runCheck(t, h, withReplica(checkTopic))
			require.ErrorIs(t, err, replica.ErrResponse)
		})
	}

	t.Run("aws を起動できなければ、その失敗を返す", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, wiringResponses(map[string]replicatest.Result{topicCall: {Err: replica.ErrAWS}}))

		_, err, _ := runCheck(t, h, withReplica(checkTopic))
		require.ErrorIs(t, err, replica.ErrAWS)
	})
}

func Test_checkAlarms(t *testing.T) {
	t.Parallel()

	t.Run("4つの alarm の3つの action がどれもこの run の Topic だけなら OK にする", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, wiringResponses(nil))

		out, err, res := runCheck(t, h, withReplica(checkAlarms))
		require.NoError(t, err)
		require.NoError(t, res)
		assert.Contains(t, out, "✅ この run の4つの alarm は")
		assert.Equal(t, []string{alarmsCall}, h.aws.Calls)
	})

	withActions := func(state, actions string) string {
		a := alarmJSON(alarms[1], `["`+topicARN+`"]`)
		a = strings.Replace(a, `"`+state+`":["`+topicARN+`"]`, `"`+state+`":`+actions, 1)

		return `{"MetricAlarms":[` + strings.Join([]string{alarmJSON(alarms[0], `["`+topicARN+`"]`), a,
			alarmJSON(alarms[2], `["`+topicARN+`"]`), alarmJSON(alarms[3], `["`+topicARN+`"]`)}, ",") + `]}`
	}

	for name, body := range map[string]string{
		"3つしか無い":                        alarmsJSON(alarms[:3]...),
		"1つも無い":                         `{"MetricAlarms":[],"CompositeAlarms":[]}`,
		"ALARM の action がほかの Topic":     withActions("AlarmActions", `["`+topicARN+`x"]`),
		"OK の action に宛先を足した":           withActions("OKActions", `["`+topicARN+`","`+topicARN+`x"]`),
		"INSUFFICIENT_DATA の action が空": withActions("InsufficientDataActions", `[]`),
		"同じ Topic を2回指す":                withActions("AlarmActions", `["`+topicARN+`","`+topicARN+`"]`),
	} {
		t.Run("alarm が"+name+"なら NG にする", func(t *testing.T) {
			t.Parallel()

			h := newHarness(t, wiringResponses(map[string]replicatest.Result{alarmsCall: {Out: body}}))

			out, err, res := runCheck(t, h, withReplica(checkAlarms))
			require.NoError(t, err)
			require.ErrorIs(t, res, replica.ErrNG)
			assert.Equal(t, 1, strings.Count(out, "❌"))
		})
	}

	for name, r := range map[string]replicatest.Result{
		"JSON でない":                                  {Out: "x"},
		"MetricAlarms が無い":                          {Out: `{"CompositeAlarms":[]}`},
		"続きの頁が在る":                                   {Out: strings.Replace(alarmsJSON(alarms...), `"CompositeAlarms"`, `"NextToken":"t","CompositeAlarms"`, 1)},
		"composite の alarm が在る":                     {Out: strings.Replace(alarmsJSON(alarms...), `"CompositeAlarms":[]`, `"CompositeAlarms":[{}]`, 1)},
		"名指さない名前が在る":                                {Out: alarmsJSON(alarms[0], alarms[1], alarms[2], "x")},
		"同じ名前が重なる":                                  {Out: alarmsJSON(alarms[0], alarms[0], alarms[1], alarms[2], alarms[3])},
		"AlarmName の欠けた alarm が在る":                  {Out: strings.Replace(alarmsJSON(alarms...), `"AlarmName":"`+alarms[2]+`",`, ``, 1)},
		"AlarmActions の欄だけを欠く alarm が在る":            {Out: strings.Replace(alarmsJSON(alarms...), `{"AlarmName":"`+alarms[1]+`","AlarmActions":["`+topicARN+`"],`, `{"AlarmName":"`+alarms[1]+`",`, 1)},
		"OKActions の欄だけを欠く alarm が在る":               {Out: strings.Replace(alarmsJSON(alarms...), `"AlarmName":"`+alarms[1]+`","AlarmActions":["`+topicARN+`"],"OKActions":["`+topicARN+`"],`, `"AlarmName":"`+alarms[1]+`","AlarmActions":["`+topicARN+`"],`, 1)},
		"InsufficientDataActions の欄だけを欠く alarm が在る": {Out: strings.Replace(alarmsJSON(alarms...), `"AlarmName":"`+alarms[1]+`","AlarmActions":["`+topicARN+`"],"OKActions":["`+topicARN+`"],"InsufficientDataActions":["`+topicARN+`"]`, `"AlarmName":"`+alarms[1]+`","AlarmActions":["`+topicARN+`"],"OKActions":["`+topicARN+`"]`, 1)},
		"拒まれた":                                      cliError("AccessDenied", "DescribeAlarms"),
	} {
		t.Run("応答が"+name+"なら、判定できない", func(t *testing.T) {
			t.Parallel()

			h := newHarness(t, wiringResponses(map[string]replicatest.Result{alarmsCall: r}))

			_, err, _ := runCheck(t, h, withReplica(checkAlarms))
			require.ErrorIs(t, err, replica.ErrResponse)
		})
	}

	t.Run("aws を起動できなければ、その失敗を返す", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, wiringResponses(map[string]replicatest.Result{alarmsCall: {Err: replica.ErrAWS}}))

		_, err, _ := runCheck(t, h, withReplica(checkAlarms))
		require.ErrorIs(t, err, replica.ErrAWS)
	})
}

func Test_decode(t *testing.T) {
	t.Parallel()

	t.Run("JSON の object を読む", func(t *testing.T) {
		t.Parallel()

		var v struct{ A string }
		require.NoError(t, decode([]byte(`{"A":"x"}`), "c", &v))
		assert.Equal(t, "x", v.A)
	})

	for name, raw := range map[string]string{
		"JSON でない":         "x",
		"空":                "",
		"同じ key が2回在る":     `{"A":"x","A":"y"}`,
		"入れ子で同じ key が2回在る": `{"B":{"A":"x","A":"y"}}`,
		"型が違う":             `{"A":1}`,
	} {
		t.Run(name+"なら、読めないにする", func(t *testing.T) {
			t.Parallel()

			var v struct {
				A string
				B map[string]string
			}
			require.ErrorIs(t, decode([]byte(raw), "c", &v), replica.ErrResponse)
		})
	}
}

func Test_readFailure(t *testing.T) {
	t.Parallel()

	t.Run("対象が無い code なら NG にして、error を返さない", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil)

		out, err, res := runCheck(t, h, func(s *replica.Stage) error {
			return readFailure(s, "x", &replica.Rejection{Fields: cliErrorFields(t, "NotFound")}, "NotFound")
		})
		require.NoError(t, err)
		require.ErrorIs(t, res, replica.ErrNG)
		assert.Contains(t, out, "❌ xが無い")
	})

	t.Run("ほかの code なら行を出して、判定できない", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil)

		out, err, _ := runCheck(t, h, func(s *replica.Stage) error {
			return readFailure(s, "x", &replica.Rejection{Fields: cliErrorFields(t, "Throttling")}, "NotFound")
		})
		require.ErrorIs(t, err, replica.ErrResponse)
		assert.Contains(t, out, "xを読めない")
	})

	t.Run("対象が無い code を持たない読み取りは、どの code も判定できない", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil)

		_, err, _ := runCheck(t, h, func(s *replica.Stage) error {
			return readFailure(s, "x", &replica.Rejection{Fields: cliErrorFields(t, "NotFound")})
		})
		require.ErrorIs(t, err, replica.ErrResponse)
	})
}

func Test_samePolicy(t *testing.T) {
	t.Parallel()

	want := []map[string]any{
		{"Sid": "A", "Effect": "Allow", "Principal": map[string]any{"Service": "events.amazonaws.com"}, "Action": "sqs:SendMessage", "Resource": "r"},
		{"Sid": "B", "Effect": "Deny", "Principal": "*", "Action": "sqs:*", "Resource": "r", "Condition": map[string]any{"Bool": map[string]any{"aws:SecureTransport": "false"}}},
	}

	a := `{"Sid":"A","Effect":"Allow","Principal":{"Service":"events.amazonaws.com"},"Action":"sqs:SendMessage","Resource":"r"}`
	b := `{"Sid":"B","Effect":"Deny","Principal":"*","Action":"sqs:*","Resource":"r","Condition":{"Bool":{"aws:SecureTransport":"false"}}}`

	for name, c := range map[string]struct {
		text string
		same bool
	}{
		"同じ文":                         {`{"Statement":[` + a + `,` + b + `]}`, true},
		"文の順が違う":                      {`{"Version":"2012-10-17","Statement":[` + b + `,` + a + `]}`, true},
		"1要素の配列で書く":                   {`{"Statement":[` + strings.Replace(a, `"sqs:SendMessage"`, `["sqs:SendMessage"]`, 1) + `,` + b + `]}`, true},
		"Principal の * を AWS の * で書く": {`{"Statement":[` + a + `,` + strings.Replace(b, `"Principal":"*"`, `"Principal":{"AWS":["*"]}`, 1) + `]}`, true},
		"文が足りない":                      {`{"Statement":[` + a + `]}`, false},
		"文が多い":                        {`{"Statement":[` + a + `,` + b + `,` + b + `]}`, false},
		"同じ文を2つ持ち、1つを欠く":              {`{"Statement":[` + a + `,` + a + `]}`, false},
		"Action を足した":                 {`{"Statement":[` + strings.Replace(a, `"sqs:SendMessage"`, `["sqs:SendMessage","sqs:ReceiveMessage"]`, 1) + `,` + b + `]}`, false},
		"条件が無い":                       {`{"Statement":[` + a + `,` + strings.Replace(b, `,"Condition":{"Bool":{"aws:SecureTransport":"false"}}`, ``, 1) + `]}`, false},
		"Statement が空":                {`{"Statement":[]}`, false},
		"Effect を1要素の配列で書く":           {`{"Statement":[` + a + `,` + strings.Replace(b, `"Effect":"Deny"`, `"Effect":["Deny"]`, 1) + `]}`, false},
		"Sid を1要素の配列で書く":              {`{"Statement":[` + strings.Replace(a, `"Sid":"A"`, `"Sid":["A"]`, 1) + `,` + b + `]}`, false},
	} {
		t.Run(name+"なら、"+map[bool]string{true: "同じ", false: "違う"}[c.same]+"とする", func(t *testing.T) {
			t.Parallel()

			same, err := samePolicy(c.text, want)
			require.NoError(t, err)
			assert.Equal(t, c.same, same)
		})
	}

	for name, text := range map[string]string{
		"JSON でない":           "x",
		"Statement が無い":      `{"Version":"2012-10-17"}`,
		"Statement が null":   `{"Statement":null}`,
		"Statement が object": `{"Statement":` + a + `}`,
		"同じ key が2回在る":       `{"Statement":[` + a + `],"Statement":[` + b + `]}`,
	} {
		t.Run("文書が"+name+"なら、読めないにする", func(t *testing.T) {
			t.Parallel()

			_, err := samePolicy(text, want)
			require.ErrorIs(t, err, replica.ErrResponse)
		})
	}
}

func Test_canonical(t *testing.T) {
	t.Parallel()

	for name, c := range map[string]struct{ in, want any }{
		"文字列は1要素の配列":              {"x", []string{"x"}},
		"文字列の配列は整列する":             {[]any{"b", "a"}, []string{"a", "b"}},
		"文字列でない要素を持つ配列はそのまま":      {[]any{"a", 1.0}, []any{"a", 1.0}},
		"object は値ごとにそろえる":        {map[string]any{"A": "x", "B": map[string]any{"C": []any{"z", "y"}}}, map[string]any{"A": []string{"x"}, "B": map[string]any{"C": []string{"y", "z"}}}},
		"Principal の * は AWS の *": {map[string]any{"Principal": "*"}, map[string]any{"Principal": map[string]any{"AWS": []string{"*"}}}},
		"Principal でない * はそのまま":   {map[string]any{"Resource": "*"}, map[string]any{"Resource": []string{"*"}}},
		"数はそのまま":                  {1.0, 1.0},
		"Sid と Effect の値はそろえない":   {map[string]any{"Sid": "A", "Effect": []any{"Deny"}}, map[string]any{"Sid": "A", "Effect": []any{"Deny"}}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, c.want, canonical(c.in))
		})
	}
}
