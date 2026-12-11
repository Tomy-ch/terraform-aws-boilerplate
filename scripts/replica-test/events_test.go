package main

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"terraform-aws-boilerplate/scripts/lib/replica"
	"terraform-aws-boilerplate/scripts/lib/replica/replicatest"
)

// eventsJSON は、rule とその target と、dead-letter queue を宣言する。
const eventsJSON = `{"usecase":"security-tooling","name_prefix":"itst","project_max_length":20,"fixture_vars":[],
"kinds":{
"events-rule":{"names":[{"name":"security-sec-guardduty","output":"rule_name"}],"delete":"none"},
"events-target":{"count":1,"delete":"none"},
"sqs-queue":{"names":[{"name":"security-sec-guardduty-dlq","output":"queue_name"}],"delete":"none"}},
"residue":[],"probes":["wiring"],"destroy":["clean"]}`

const (
	eventsRun  = "itst1a2b3c"
	eventsPast = "itst9z8y7x"

	ownRule  = eventsRun + "-security-sec-guardduty"
	pastRule = eventsPast + "-security-sec-guardduty"
	ownQueue = ownRule + "-dlq"

	rulesCall  = "events list-rules --event-bus-name default --name-prefix itst --region " + region + " --output json"
	queuesCall = "sqs list-queues --queue-name-prefix itst --region " + region + " --output json"
)

func eventsDecl(t *testing.T) declaration {
	t.Helper()

	d, err := readDeclaration(func(string) ([]byte, error) { return []byte(eventsJSON), nil }, "decl.json")
	require.NoError(t, err)

	return d
}

func targetsCall(rule string) string {
	return "events list-targets-by-rule --rule=" + rule + " --event-bus-name default --region " + region + " --output json"
}

func ruleARNOf(r, name string) string { return "arn:aws:events:" + r + ":111111111111:rule/" + name }

func rulesOut(t *testing.T, names ...string) replicatest.Result {
	t.Helper()

	list := []map[string]string{}
	for _, n := range names {
		list = append(list, map[string]string{"Name": n, "Arn": ruleARNOf(region, n), "EventBusName": "default", "State": "ENABLED"})
	}

	return replicatest.Result{Out: toJSON(t, map[string]any{"Rules": list})}
}

func targetsOut(t *testing.T, ids ...string) replicatest.Result {
	t.Helper()

	list := []map[string]string{}
	for _, id := range ids {
		list = append(list, map[string]string{"Id": id, "Arn": "arn:aws:sns:" + region + ":111111111111:" + id})
	}

	return replicatest.Result{Out: toJSON(t, map[string]any{"Targets": list})}
}

func queueURL(r, account, name string) string {
	return "https://sqs." + r + ".amazonaws.com/" + account + "/" + name
}

func queuesOut(t *testing.T, names ...string) replicatest.Result {
	t.Helper()

	list := []string{}
	for _, n := range names {
		list = append(list, queueURL(region, "111111111111", n))
	}

	return replicatest.Result{Out: toJSON(t, map[string]any{"QueueUrls": list})}
}

func Test_listRules(t *testing.T) {
	t.Parallel()

	list := func(t *testing.T, out string) ([]string, error) {
		t.Helper()

		return listRules(replicatest.NewFakeAWS(t, map[string]replicatest.Result{rulesCall: {Out: out}}).Run, "itst", region)
	}

	rule := func(name string) string {
		return `{"Name":"` + name + `","Arn":"` + ruleARNOf(region, name) + `","EventBusName":"default"}`
	}

	t.Run("既定の event bus の、接頭辞で始まる名前の rule を、過去の run のものも返す", func(t *testing.T) {
		t.Parallel()

		f := replicatest.NewFakeAWS(t, map[string]replicatest.Result{rulesCall: rulesOut(t, ownRule, pastRule)})

		got, err := listRules(f.Run, "itst", region)
		require.NoError(t, err)
		assert.Equal(t, []string{ownRule, pastRule}, got)
		assert.Equal(t, []string{rulesCall}, f.Calls)
	})

	t.Run("常駐の名前の rule は返さない", func(t *testing.T) {
		t.Parallel()

		got, err := list(t, `{"Rules":[`+rule("tabp-security-sec-guardduty")+`,`+rule(ownRule)+`]}`)
		require.NoError(t, err)
		assert.Equal(t, []string{ownRule}, got)
	})

	t.Run("EventBusName を持たない要素も、ARN が既定の event bus の rule なら受ける", func(t *testing.T) {
		t.Parallel()

		got, err := list(t, `{"Rules":[{"Name":"`+ownRule+`","Arn":"`+ruleARNOf(region, ownRule)+`"}]}`)
		require.NoError(t, err)
		assert.Equal(t, []string{ownRule}, got)
	})

	t.Run("空の一覧は、空で返す", func(t *testing.T) {
		t.Parallel()

		got, err := list(t, `{"Rules":[]}`)
		require.NoError(t, err)
		assert.Empty(t, got)
	})

	for name, out := range map[string]string{
		"空の出力":                  ``,
		"JSON でない":              `<html>`,
		"Rules が無い":             `{}`,
		"Rules が null":          `{"Rules":null}`,
		"Rules が配列でない":          `{"Rules":{}}`,
		"続きの頁":                  `{"Rules":[],"NextToken":"t"}`,
		"続きの頁の欄が null":          `{"Rules":[],"NextToken":null}`,
		"Name が無い":              `{"Rules":[{"Arn":"` + ruleARNOf(region, ownRule) + `"}]}`,
		"Name が文法の外":            `{"Rules":[{"Name":"a/b","Arn":"` + ruleARNOf(region, "a/b") + `"}]}`,
		"Arn が無い":               `{"Rules":[{"Name":"` + ownRule + `"}]}`,
		"Arn の名前が違う":            `{"Rules":[{"Name":"` + ownRule + `","Arn":"` + ruleARNOf(region, pastRule) + `"}]}`,
		"Arn が別の region":        `{"Rules":[{"Name":"` + ownRule + `","Arn":"` + ruleARNOf("us-east-1", ownRule) + `"}]}`,
		"Arn が既定でない bus の rule": `{"Rules":[{"Name":"` + ownRule + `","Arn":"arn:aws:events:` + region + `:111111111111:rule/bus/` + ownRule + `"}]}`,
		"EventBusName が既定でない":   `{"Rules":[{"Name":"` + ownRule + `","Arn":"` + ruleARNOf(region, ownRule) + `","EventBusName":"bus"}]}`,
		"同じ Name の要素が2つ":        `{"Rules":[` + rule(ownRule) + `,` + rule(ownRule) + `]}`,
		"接頭辞の外の、形の外の要素":         `{"Rules":[{"Name":"tabp-x","Arn":"arn:aws:events:` + region + `:1111:rule/tabp-x"}]}`,
		"同じ key が2回":            `{"Rules":[],"Rules":[` + rule(ownRule) + `]}`,
		"要素の中の Name が2回":        `{"Rules":[{"Name":"tabp-x","Name":"` + ownRule + `","Arn":"` + ruleARNOf(region, ownRule) + `"}]}`,
	} {
		t.Run(name+"応答は replica.ErrResponse", func(t *testing.T) {
			t.Parallel()

			_, err := list(t, out)
			require.ErrorIs(t, err, replica.ErrResponse)
		})
	}

	t.Run("aws の失敗は、そのまま返す", func(t *testing.T) {
		t.Parallel()

		f := replicatest.NewFakeAWS(t, map[string]replicatest.Result{rulesCall: rejected("AccessDeniedException", "ListRules")})

		_, err := listRules(f.Run, "itst", region)

		var ae *replica.AWSError
		require.ErrorAs(t, err, &ae)
	})
}

func Test_ruleARN(t *testing.T) {
	t.Parallel()

	assert.True(t, ruleARN(ruleARNOf(region, ownRule), ownRule, region))
	assert.True(t, ruleARN("arn:aws-us-gov:events:"+region+":111111111111:rule/"+ownRule, ownRule, region))

	for name, arn := range map[string]string{
		"別の名前":         ruleARNOf(region, pastRule),
		"別の region":    ruleARNOf("us-east-1", ownRule),
		"既定でない bus":    "arn:aws:events:" + region + ":111111111111:rule/bus/" + ownRule,
		"events でない":   "arn:aws:sns:" + region + ":111111111111:rule/" + ownRule,
		"partition の外": "arn:aws-x:events:" + region + ":111111111111:rule/" + ownRule,
		"アカウントの形":      "arn:aws:events:" + region + ":1111:rule/" + ownRule,
		"rule/ が無い":    "arn:aws:events:" + region + ":111111111111:" + ownRule,
		"空":            "",
	} {
		assert.False(t, ruleARN(arn, ownRule, region), name)
	}
}

func Test_listTargets(t *testing.T) {
	t.Parallel()

	list := func(t *testing.T, out string) ([]string, error) {
		t.Helper()

		return listTargets(replicatest.NewFakeAWS(t, map[string]replicatest.Result{targetsCall(ownRule): {Out: out}}).Run, []string{ownRule}, region)
	}

	t.Run("rule の1つずつの target を読み、1件ごとの rule の名前を返す（0件・1件・2件）", func(t *testing.T) {
		t.Parallel()

		other := eventsRun + "-security-other"

		f := replicatest.NewFakeAWS(t, map[string]replicatest.Result{
			targetsCall(ownRule): targetsOut(t, "ops-notification"), targetsCall(pastRule): targetsOut(t, "a", "b"), targetsCall(other): targetsOut(t),
		})

		got, err := listTargets(f.Run, []string{ownRule, pastRule, other}, region)
		require.NoError(t, err)
		assert.Equal(t, []string{ownRule, pastRule, pastRule}, got)
		assert.Equal(t, []string{targetsCall(ownRule), targetsCall(pastRule), targetsCall(other)}, f.Calls)
	})

	t.Run("rule が無ければ、何も起動せずに空で返す", func(t *testing.T) {
		t.Parallel()

		f := replicatest.NewFakeAWS(t, nil)

		got, err := listTargets(f.Run, nil, region)
		require.NoError(t, err)
		assert.Empty(t, got)
		assert.Empty(t, f.Calls)
	})

	t.Run("rule の名前は、flag と1つの引数にして渡す", func(t *testing.T) {
		t.Parallel()

		f := replicatest.NewFakeAWS(t, map[string]replicatest.Result{targetsCall("--debug"): targetsOut(t)})

		_, err := listTargets(f.Run, []string{"--debug"}, region)
		require.NoError(t, err)
		require.Len(t, f.CallArgs, 1)
		assert.Equal(t, []string{"events", "list-targets-by-rule", "--rule=--debug", "--event-bus-name", "default", "--region", region, "--output", "json"}, f.CallArgs[0])
	})

	target := `{"Id":"ops-notification","Arn":"arn:aws:sns:` + region + `:111111111111:x"}`

	for name, out := range map[string]string{
		"空の出力":           ``,
		"JSON でない":       `<html>`,
		"Targets が無い":    `{}`,
		"Targets が null": `{"Targets":null}`,
		"Targets が配列でない": `{"Targets":{}}`,
		"続きの頁":           `{"Targets":[],"NextToken":"t"}`,
		"続きの頁の欄が null":   `{"Targets":[],"NextToken":null}`,
		"Id が無い":         `{"Targets":[{"Arn":"arn:aws:sns:` + region + `:111111111111:x"}]}`,
		"Id が文法の外":       `{"Targets":[{"Id":"a b","Arn":"arn:aws:sns:` + region + `:111111111111:x"}]}`,
		"Arn が無い":        `{"Targets":[{"Id":"ops-notification"}]}`,
		"Arn が ARN でない":  `{"Targets":[{"Id":"ops-notification","Arn":""}]}`,
		"同じ Id の要素が2つ":   `{"Targets":[` + target + `,` + target + `]}`,
		"同じ key が2回":     `{"Targets":[],"Targets":[` + target + `]}`,
		"要素の中の Id が2回":   `{"Targets":[{"Id":"a","Id":"b","Arn":"arn:aws:sns:` + region + `:111111111111:x"}]}`,
	} {
		t.Run(name+"応答は replica.ErrResponse", func(t *testing.T) {
			t.Parallel()

			_, err := list(t, out)
			require.ErrorIs(t, err, replica.ErrResponse)
		})
	}

	t.Run("1つの rule の target を読めなければ、それまでに読んだ数を返さずに aws の失敗を返す", func(t *testing.T) {
		t.Parallel()

		f := replicatest.NewFakeAWS(t, map[string]replicatest.Result{
			targetsCall(ownRule): targetsOut(t, "ops-notification"), targetsCall(pastRule): rejected("AccessDeniedException", "ListTargetsByRule"),
		})

		got, err := listTargets(f.Run, []string{ownRule, pastRule}, region)
		require.ErrorIs(t, err, replica.ErrAWS)
		assert.Nil(t, got)
	})
}

func Test_enumerate_events(t *testing.T) {
	t.Parallel()

	applied := func(t *testing.T) map[string]replicatest.Result {
		t.Helper()

		return map[string]replicatest.Result{
			rulesCall:             rulesOut(t, ownRule, pastRule),
			targetsCall(ownRule):  targetsOut(t, "ops-notification"),
			targetsCall(pastRule): targetsOut(t, "ops-notification"),
			queuesCall:            queuesOut(t, "tabp-security-sec-guardduty-dlq", ownQueue),
		}
	}

	t.Run("rule と queue を名前で、target を過去の run の rule の分も、rule と別の種類として数える", func(t *testing.T) {
		t.Parallel()

		f := replicatest.NewFakeAWS(t, applied(t))

		inv, err := enumerate(f.Run, eventsDecl(t), region, nil)
		require.NoError(t, err)
		assert.Equal(t, []string{ownRule, pastRule}, inv.names(ruleKind))
		assert.Equal(t, []string{ownQueue}, inv.names("sqs-queue"))
		assert.Equal(t, map[string][]string{targetKind: {ownRule, pastRule}}, inv.children)
		assert.Zero(t, inv.listed(subscriptionKind), "購読の数に混ぜない")
		// 引数列そのものを固定する。bus が落ちれば別の bus を、接頭辞が落ちれば常駐の名前まで読む。
		assert.Equal(t, []string{rulesCall, queuesCall, targetsCall(ownRule), targetsCall(pastRule)}, f.Calls)
	})

	t.Run("rule も queue も無ければ、target を読まずに空で返す（空の裏づけは residue が持つ）", func(t *testing.T) {
		t.Parallel()

		f := replicatest.NewFakeAWS(t, map[string]replicatest.Result{rulesCall: rulesOut(t), queuesCall: {Out: ""}})

		inv, err := enumerate(f.Run, eventsDecl(t), region, nil)
		require.NoError(t, err)
		assert.Empty(t, inv.names(ruleKind))
		assert.Empty(t, inv.names("sqs-queue"))
		assert.Empty(t, inv.children[targetKind])
		assert.Equal(t, []string{rulesCall, queuesCall}, f.Calls)
	})

	t.Run("過去の run の rule の target を読めなければ、列挙を error で終える", func(t *testing.T) {
		t.Parallel()

		r := applied(t)
		r[targetsCall(pastRule)] = rejected("AccessDeniedException", "ListTargetsByRule")

		_, err := enumerate(replicatest.NewFakeAWS(t, r).Run, eventsDecl(t), region, nil)
		require.ErrorIs(t, err, replica.ErrAWS)
	})

	for _, call := range []string{rulesCall, queuesCall, targetsCall(ownRule)} {
		t.Run(call+" の応答が JSON でなければ replica.ErrResponse", func(t *testing.T) {
			t.Parallel()

			r := applied(t)
			r[call] = replicatest.Result{Out: `<html>`}

			_, err := enumerate(replicatest.NewFakeAWS(t, r).Run, eventsDecl(t), region, nil)
			require.ErrorIs(t, err, replica.ErrResponse)
		})
	}
}

func Test_checkPresent_targets(t *testing.T) {
	t.Parallel()

	check := func(t *testing.T, targets ...string) (string, error) {
		t.Helper()

		inv := inventory{rules: []string{ownRule, pastRule}, queues: []string{ownQueue}, children: map[string][]string{targetKind: targets}}

		return runCheck(t, func(r *replica.Report) { checkPresent(r, eventsDecl(t), inv, eventsRun) })
	}

	const differs = "❌ この run の資源の数が宣言と違う（列挙が壊れているか、apply が宣言どおりに作っていない）\n診断: kind=residue; resource=events-target; count="

	t.Run("この run の rule が target を1つ持てば通す（過去の run の rule の target は数えない）", func(t *testing.T) {
		t.Parallel()

		out, err := check(t, ownRule, pastRule, pastRule)
		require.NoError(t, err)
		assert.Contains(t, out, "✅ この run の資源が宣言の数だけ見える\n診断: kind=residue; resource=events-target; count=1\n")
		assert.Contains(t, out, "✅ この run の資源が宣言の数だけ見える\n診断: kind=residue; resource=events-rule; count=1\n")
		assert.Contains(t, out, "✅ この run の資源が宣言の数だけ見える\n診断: kind=residue; resource=sqs-queue; count=1\n")
	})

	t.Run("この run の rule の target が完全な応答で0件なら NG", func(t *testing.T) {
		t.Parallel()

		out, err := check(t, pastRule)
		require.ErrorIs(t, err, replica.ErrNG)
		assert.Contains(t, out, differs+"0\n")
	})

	t.Run("この run の rule の target が2件なら NG", func(t *testing.T) {
		t.Parallel()

		out, err := check(t, ownRule, ownRule)
		require.ErrorIs(t, err, replica.ErrNG)
		assert.Contains(t, out, differs+"2\n")
	})

	t.Run("この run の、宣言に無い rule の target で数を埋めない", func(t *testing.T) {
		t.Parallel()

		out, err := check(t, eventsRun+"-security-other")
		require.ErrorIs(t, err, replica.ErrNG)
		assert.Contains(t, out, differs+"1\n")
	})

	t.Run("target の数は、rule の数と別に照らす", func(t *testing.T) {
		t.Parallel()

		inv := inventory{queues: []string{ownQueue}, children: map[string][]string{targetKind: {ownRule}}}

		out, err := runCheck(t, func(r *replica.Report) { checkPresent(r, eventsDecl(t), inv, eventsRun) })
		require.ErrorIs(t, err, replica.ErrNG)
		assert.Contains(t, out, "❌ この run の資源の数が宣言と違う（列挙が壊れているか、apply が宣言どおりに作っていない）\n診断: kind=residue; resource=events-rule; count=0\n")
		assert.Contains(t, out, "✅ この run の資源が宣言の数だけ見える\n診断: kind=residue; resource=events-target; count=1\n")
	})

	t.Run("queue が無ければ NG（部分の apply）", func(t *testing.T) {
		t.Parallel()

		inv := inventory{rules: []string{ownRule}, children: map[string][]string{targetKind: {ownRule}}}

		out, err := runCheck(t, func(r *replica.Report) { checkPresent(r, eventsDecl(t), inv, eventsRun) })
		require.ErrorIs(t, err, replica.ErrNG)
		assert.Contains(t, out, "診断: kind=residue; resource=sqs-queue; count=0\n")
	})
}

func Test_checkResidue_events(t *testing.T) {
	t.Parallel()

	check := func(t *testing.T, inv inventory, proven bool) (string, []string, error) {
		t.Helper()

		var unproven []string

		out, err := runCheck(t, func(r *replica.Report) {
			unproven = checkResidue(r, eventsDecl(t), inv, eventsRun, nil, now, proven)
		})

		return out, unproven, err
	}

	t.Run("正の対照が通っていれば、rule・target・queue の空の一覧を「残っていない」と数える", func(t *testing.T) {
		t.Parallel()

		out, unproven, err := check(t, inventory{}, true)
		require.NoError(t, err)
		assert.Empty(t, unproven)
		assert.Equal(t, "✅ 複製の接頭辞の rule・rule の target・queue は残っていない\n", out)
	})

	t.Run("正の対照が通っていなければ、空の一覧を数えず、3つの種類を返す", func(t *testing.T) {
		t.Parallel()

		out, unproven, err := check(t, inventory{}, false)
		require.NoError(t, err)
		assert.Equal(t, []string{ruleKind, targetKind, "sqs-queue"}, unproven)
		assert.Equal(t, 3, strings.Count(out, "⚠️ 正の対照が通っていないので、空の列挙を「残っていない」と数えない\n"))
		assert.NotContains(t, out, "✅")
	})

	for name, inv := range map[string]inventory{
		"この run の rule と target":  {rules: []string{ownRule}, children: map[string][]string{targetKind: {ownRule}}},
		"過去の run の rule と target": {rules: []string{pastRule}, children: map[string][]string{targetKind: {pastRule}}},
	} {
		t.Run(name+"が残れば、rule と target をそれぞれ余剰にする", func(t *testing.T) {
			t.Parallel()

			out, _, err := check(t, inv, true)
			require.ErrorIs(t, err, replica.ErrNG)
			assert.Contains(t, out, "❌ 余剰: 複製の接頭辞の資源が destroy の後に残っている\n診断: kind=residue; resource=events-rule; count=1\n")
			assert.Contains(t, out, "❌ 余剰: 複製の接頭辞の資源が destroy の後に残っている\n診断: kind=residue; resource=events-target; count=1\n")
		})
	}

	t.Run("target を持たない rule だけが残っても、正の対照が通っていなければ target の空を数えない", func(t *testing.T) {
		t.Parallel()

		out, unproven, err := check(t, inventory{rules: []string{pastRule}}, false)
		require.ErrorIs(t, err, replica.ErrNG)
		assert.Equal(t, []string{targetKind, "sqs-queue"}, unproven)
		assert.Contains(t, out, "診断: kind=residue; resource=events-rule; count=1\n")
	})

	t.Run("queue が残れば NG", func(t *testing.T) {
		t.Parallel()

		out, _, err := check(t, inventory{queues: []string{eventsPast + "-security-sec-guardduty-dlq"}}, true)
		require.ErrorIs(t, err, replica.ErrNG)
		assert.Contains(t, out, "診断: kind=residue; resource=sqs-queue; count=1\n")
	})
}

func Test_classify_targets(t *testing.T) {
	t.Parallel()

	inv := inventory{rules: []string{pastRule}, children: map[string][]string{targetKind: {pastRule, pastRule}}}

	set, kept := classify(eventsDecl(t), inv, nil, region, now)

	assert.Equal(t, map[string]int{ruleKind: 1, targetKind: 2}, set.Undeletable)
	assert.Equal(t, []held{
		{Resource: ruleKind, ID: pastRule, Reason: heldNoDelete},
		{Resource: targetKind, ID: pastRule, Reason: heldNoDelete}, {Resource: targetKind, ID: pastRule, Reason: heldNoDelete},
	}, kept)
	assert.Empty(t, set.Deletable)
}

func Test_job_residue_events(t *testing.T) {
	t.Parallel()

	presentResult := filepath.Join(work, replica.ResultsDir, replica.StepPresent)

	record := replica.Record{
		Project: eventsRun, Region: region,
		Resources: map[string][]string{ruleKind: {ownRule}, targetKind: {}, "sqs-queue": {ownQueue}},
		Outputs:   map[string]string{"rule_name": ownRule, "queue_name": ownQueue},
	}

	run := func(t *testing.T, r map[string]replicatest.Result, edit func(h *harness)) (string, error, error) {
		t.Helper()

		h := newHarness(t, r).withRecord(t, record)
		edit(h)

		var out bytes.Buffer

		j := &job{o: awsOpts("residue"), decl: eventsDecl(t), d: h.d, r: replica.NewReport(&out)}
		j.o.run = eventsRun
		err := j.residue()
		assertPublic(t, out.String())

		return out.String(), err, j.r.Result()
	}

	proven := func(h *harness) {
		h.fs.Files[presentResult] = []byte("0\n")
		h.fs.Files[provenPath] = fingerprintOf(eventsDecl(t), region)
	}

	empty := func() map[string]replicatest.Result {
		return map[string]replicatest.Result{rulesCall: rulesOut(t, "tabp-security-sec-guardduty"), queuesCall: {Out: ""}}
	}

	t.Run("正の対照が通り、どれも残っていなければ通す（常駐の rule の target は読まない）", func(t *testing.T) {
		t.Parallel()

		out, err, res := run(t, empty(), proven)
		require.NoError(t, err)
		require.NoError(t, res)
		assert.Contains(t, out, "✅ 複製の接頭辞の rule・rule の target・queue は残っていない\n")
	})

	t.Run("正の対照が通っていなければ、空の列挙を通さず errUnproven", func(t *testing.T) {
		t.Parallel()

		out, err, _ := run(t, empty(), func(*harness) {})
		require.ErrorIs(t, err, errUnproven)
		assert.Contains(t, out, "⚠️ 正の対照が通っていないので、空の列挙を「残っていない」と数えない\n診断: kind=residue; resource=events-target; count=0\n")
	})

	t.Run("過去の run の rule の target を読めなければ、確かめの行を出さずに error", func(t *testing.T) {
		t.Parallel()

		r := empty()
		r[rulesCall] = rulesOut(t, pastRule)
		r[targetsCall(pastRule)] = rejected("AccessDeniedException", "ListTargetsByRule")

		out, err, _ := run(t, r, proven)
		require.ErrorIs(t, err, replica.ErrAWS)
		assert.NotContains(t, out, "✅")
	})

	t.Run("過去の run の rule と target が残っていれば NG", func(t *testing.T) {
		t.Parallel()

		r := empty()
		r[rulesCall] = rulesOut(t, pastRule)
		r[targetsCall(pastRule)] = targetsOut(t, "ops-notification")

		out, err, res := run(t, r, proven)
		require.NoError(t, err)
		require.ErrorIs(t, res, replica.ErrNG)
		assert.Contains(t, out, "診断: kind=residue; resource=events-target; count=1\n")
	})
}
