package main

import (
	"bytes"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"terraform-aws-boilerplate/scripts/lib/replica"
	"terraform-aws-boilerplate/scripts/lib/replica/replicatest"
)

const eventsJSON = `{"usecase":"security-tooling","name_prefix":"itst","project_max_length":20,"fixture_vars":[],
"kinds":{
"events-rule":{"names":[{"name":"security-sec-guardduty","output":"rule_name"}],"delete":"none"},
"events-target":{"count":1,"delete":"none"},
"sqs-queue":{"names":[{"name":"security-sec-guardduty-dlq","output":"queue_name"}],"delete":"none"}},
"residue":[],"probes":["wiring"],"destroy":["clean"]}`

// bothChildrenJSON は、親の名前で見分ける2つの種類（購読と target）を、同じ宣言に持つ。
const bothChildrenJSON = `{"usecase":"security-tooling","name_prefix":"itst","project_max_length":20,"fixture_vars":[],
"kinds":{
"sns-topic":{"names":[{"name":"security-ops-notification","output":"topic_name"}],"delete":"none"},
"sns-subscription":{"count":1,"delete":"none"},
"events-rule":{"names":[{"name":"security-sec-guardduty","output":"rule_name"}],"delete":"none"},
"events-target":{"count":1,"delete":"none"}},
"residue":[],"probes":["wiring"],"destroy":["clean"]}`

const (
	eventsRun  = "itst1a2b3c"
	eventsPast = "itst9z8y7x"

	ownRule   = eventsRun + "-security-sec-guardduty"
	pastRule  = eventsPast + "-security-sec-guardduty"
	ownQueue  = ownRule + "-dlq"
	pastQueue = pastRule + "-dlq"

	rulesCall  = "events list-rules --event-bus-name default --name-prefix itst --query " + responseQuery + " --region " + region + " --output json"
	queuesCall = "sqs list-queues --queue-name-prefix itst --page-size 1000 --query " + responseQuery + " --region " + region + " --output json"
)

func eventsDecl(t *testing.T) declaration {
	t.Helper()

	d, err := readDeclaration(func(string) ([]byte, error) { return []byte(eventsJSON), nil }, "decl.json")
	require.NoError(t, err)

	return d
}

func targetsCall(rule string) string {
	return "events list-targets-by-rule --rule=" + rule + " --event-bus-name default --query " + responseQuery + " --region " + region + " --output json"
}

func ruleARNOf(r, name string) string { return "arn:aws:events:" + r + ":111111111111:rule/" + name }

func rulesOut(t *testing.T, names ...string) replicatest.Result {
	t.Helper()

	list := []map[string]string{}
	for _, n := range names {
		list = append(list, map[string]string{"Name": n, "Arn": ruleARNOf(region, n), "EventBusName": "default", "State": "ENABLED"})
	}

	return replicatest.Result{Out: toJSON(t, map[string]any{"Response": map[string]any{"Rules": list}})}
}

func targetsOut(t *testing.T, ids ...string) replicatest.Result {
	t.Helper()

	list := []map[string]string{}
	for _, id := range ids {
		list = append(list, map[string]string{"Id": id, "Arn": "arn:aws:sns:" + region + ":111111111111:" + id})
	}

	return replicatest.Result{Out: toJSON(t, map[string]any{"Response": map[string]any{"Targets": list}})}
}

func queueURL(r, account, name string) string {
	return "https://sqs." + r + ".amazonaws.com/" + account + "/" + name
}

// queuesOut は、responseQuery を通した aws CLI の出力。
func queuesOut(t *testing.T, names ...string) replicatest.Result {
	t.Helper()

	list := []string{}
	for _, n := range names {
		list = append(list, queueURL(region, "111111111111", n))
	}

	return replicatest.Result{Out: toJSON(t, map[string]any{"Response": map[string]any{"QueueUrls": list}})}
}

// wrapped は、responseQuery を通した aws CLI の出力（応答を Response の欄に包む）。
func wrapped(inner string) string { return `{"Response":` + inner + `}` }

func Test_wrappedList(t *testing.T) {
	t.Parallel()

	for name, c := range map[string]struct{ raw, want string }{
		"一覧の欄が在れば、その配列":             {wrapped(`{"Rules":[{"Name":"a"}]}`), `[{"Name":"a"}]`},
		"一覧の欄が無い応答（0件）は、空の配列":       {wrapped(`{}`), `[]`},
		"NextToken が null でも受ける":    {wrapped(`{"Rules":[{"Name":"a"}],"NextToken":null}`), `[{"Name":"a"}]`},
		"NextToken だけの応答も、0件として受ける": {wrapped(`{"NextToken":null}`), `[]`},
	} {
		t.Run(name+"を返す", func(t *testing.T) {
			t.Parallel()

			got, err := wrappedList([]byte(c.raw), "events list-rules", "Rules")
			require.NoError(t, err)
			assert.JSONEq(t, c.want, string(got))
		})
	}

	for name, raw := range map[string]string{
		"空の出力":                   "",
		"改行だけの出力":                "\n",
		"JSON でない":               `<html>`,
		"包んでいない応答":               `{"Rules":[]}`,
		"Response のほかの欄を持つ":      `{"Response":{},"x":1}`,
		"Response が null":        `{"Response":null}`,
		"Response が配列":           `{"Response":[]}`,
		"一覧の欄が null":             wrapped(`{"Rules":null}`),
		"一覧の欄が object":           wrapped(`{"Rules":{}}`),
		"一覧の欄が false":            wrapped(`{"Rules":false}`),
		"一覧の欄が空文字":               wrapped(`{"Rules":""}`),
		"NextToken が空でない":        wrapped(`{"Rules":[],"NextToken":"t"}`),
		"NextToken が空文字":         wrapped(`{"Rules":[],"NextToken":""}`),
		"IsTruncated が true":     wrapped(`{"Rules":[],"NextToken":null,"IsTruncated":true}`),
		"ほかの続きの頁の欄（Marker）":      wrapped(`{"Rules":[],"Marker":"m"}`),
		"同じ key が2回":             wrapped(`{"Rules":[],"Rules":[]}`),
		"大文字小文字だけが違う key が2回":    wrapped(`{"Rules":[],"rules":[]}`),
		"一覧の欄が大文字小文字の違う key だけ":  wrapped(`{"rules":[{"Name":"a"}]}`),
		"一覧の欄の無い、続きの頁":           wrapped(`{"NextToken":"t"}`),
		"一覧の欄の無い、IsTruncated":    wrapped(`{"IsTruncated":true}`),
		"正しい一覧のほかに知らない欄":         wrapped(`{"Rules":[],"x":1}`),
		"求めた一覧の欄が無く、別の一覧の欄だけ":    wrapped(`{"Targets":[{"Id":"a"}]}`),
		"IsTruncated が false だけ": wrapped(`{"IsTruncated":false}`),
		"一覧の欄が無く、知らない欄だけ":        wrapped(`{"x":1}`),
	} {
		t.Run(name+"なら replica.ErrResponse", func(t *testing.T) {
			t.Parallel()

			_, err := wrappedList([]byte(raw), "events list-rules", "Rules")
			require.ErrorIs(t, err, replica.ErrResponse)
		})
	}
}

func Test_listRules(t *testing.T) {
	t.Parallel()

	listWith := func(t *testing.T, prefix, out string) ([]string, error) {
		t.Helper()

		call := "events list-rules --event-bus-name default --name-prefix " + prefix + " --query " + responseQuery + " --region " + region + " --output json"

		return listRules(replicatest.NewFakeAWS(t, map[string]replicatest.Result{call: {Out: wrapped(out)}}).Run, prefix, region)
	}

	list := func(t *testing.T, out string) ([]string, error) {
		t.Helper()

		return listWith(t, "itst", out)
	}

	ruleIn := func(arn, name string) string {
		return `{"Name":"` + name + `","Arn":"` + arn + `","EventBusName":"default"}`
	}
	rule := func(name string) string { return ruleIn(ruleARNOf(region, name), name) }
	rules := func(items ...string) string { return `{"Rules":[` + strings.Join(items, ",") + `]}` }

	t.Run("既定の event bus の、接頭辞で始まる名前の rule を、過去の run のものも返す", func(t *testing.T) {
		t.Parallel()

		f := replicatest.NewFakeAWS(t, map[string]replicatest.Result{rulesCall: rulesOut(t, ownRule, pastRule)})

		got, err := listRules(f.Run, "itst", region)
		require.NoError(t, err)
		assert.Equal(t, []string{ownRule, pastRule}, got)
		require.Len(t, f.CallArgs, 1)
		assert.Equal(t, []string{
			"events", "list-rules", "--event-bus-name", "default", "--name-prefix", "itst", "--query", "{Response: @}", "--region", region, "--output", "json",
		}, f.CallArgs[0])
	})

	t.Run("EventBusName を持たない要素も、ARN が既定の event bus の rule なら受ける", func(t *testing.T) {
		t.Parallel()

		got, err := list(t, `{"Rules":[{"Name":"`+ownRule+`","Arn":"`+ruleARNOf(region, ownRule)+`"}]}`)
		require.NoError(t, err)
		assert.Equal(t, []string{ownRule}, got)
	})

	for name, out := range map[string]string{"一覧の欄が無い": `{}`, "空の配列": `{"Rules":[]}`, "空の配列と null の NextToken": `{"Rules":[],"NextToken":null}`} {
		t.Run("0件の応答（"+name+"）は、空で返す", func(t *testing.T) {
			t.Parallel()

			got, err := list(t, out)
			require.NoError(t, err)
			assert.Empty(t, got)
		})
	}

	for name, c := range map[string]struct{ prefix, rule string }{
		"1 文字":  {"a", "a"},
		"64 文字": {"itst", "itst" + strings.Repeat("a", 60)},
	} {
		t.Run("名前が"+name+"の rule を受ける", func(t *testing.T) {
			t.Parallel()

			got, err := listWith(t, c.prefix, rules(rule(c.rule)))
			require.NoError(t, err)
			assert.Equal(t, []string{c.rule}, got)
		})
	}

	for name, out := range map[string]string{
		"Response の値が JSON でない": `<html>`,
		"Rules が null":          `{"Rules":null}`,
		"Rules が object":        `{"Rules":{}}`,
		"Rules が false":         `{"Rules":false}`,
		"Rules が空文字":            `{"Rules":""}`,
		"続きの頁":                  `{"Rules":[],"NextToken":"t"}`,
		"続きの頁の欄が空文字":            `{"Rules":[],"NextToken":""}`,
		"IsTruncated が true":    `{"Rules":[],"NextToken":null,"IsTruncated":true}`,
		"一覧の欄が rules":           `{"rules":[` + rule(ownRule) + `]}`,
		"一覧の欄の無い、続きの頁":          `{"NextToken":"t"}`,
		"正しい一覧のほかに知らない欄":        `{"Rules":[],"x":1}`,
		"Name が無い":              `{"Rules":[{"Arn":"` + ruleARNOf(region, ownRule) + `"}]}`,
		"Name が空":               rules(rule("")),
		"Name が 65 文字":          rules(rule("itst" + strings.Repeat("a", 61))),
		"Name が文法の外":            rules(rule("itst/b")),
		"Arn が無い":               `{"Rules":[{"Name":"` + ownRule + `"}]}`,
		"Arn の名前が違う":            rules(ruleIn(ruleARNOf(region, pastRule), ownRule)),
		"Arn が別の region":        rules(ruleIn(ruleARNOf("us-east-1", ownRule), ownRule)),
		"Arn が既定でない bus の rule": rules(ruleIn("arn:aws:events:"+region+":111111111111:rule/bus/"+ownRule, ownRule)),
		"EventBusName が既定でない":   `{"Rules":[{"Name":"` + ownRule + `","Arn":"` + ruleARNOf(region, ownRule) + `","EventBusName":"bus"}]}`,
		"rule のアカウントが揃っていない":    rules(rule(ownRule), ruleIn("arn:aws:events:"+region+":222222222222:rule/"+pastRule, pastRule)),
		"rule の partition が揃っていない": rules(rule(ownRule),
			ruleIn("arn:aws-us-gov:events:"+region+":111111111111:rule/"+pastRule, pastRule)),
		"同じ Name の要素が2つ":     rules(rule(ownRule), rule(ownRule)),
		"要求した接頭辞の外の常駐の rule": rules(rule("tabp-security-sec-guardduty"), rule(ownRule)),
		"接頭辞の外の、形の外の要素":      `{"Rules":[{"Name":"tabp-x","Arn":"arn:aws:events:` + region + `:1111:rule/tabp-x"}]}`,
		"同じ key が2回":         `{"Rules":[],"Rules":[` + rule(ownRule) + `]}`,
		"要素の中の Name が2回":     `{"Rules":[{"Name":"tabp-x","Name":"` + ownRule + `","Arn":"` + ruleARNOf(region, ownRule) + `"}]}`,
	} {
		t.Run(name+"応答は replica.ErrResponse", func(t *testing.T) {
			t.Parallel()

			_, err := list(t, out)
			require.ErrorIs(t, err, replica.ErrResponse)
		})
	}

	t.Run("読める要素の後に型の違う要素が在れば、読めた要素も返さずに replica.ErrResponse", func(t *testing.T) {
		t.Parallel()

		got, err := list(t, `{"Rules":[`+rule(ownRule)+`,false]}`)
		require.ErrorIs(t, err, replica.ErrResponse)
		assert.Nil(t, got)
	})

	t.Run("aws の失敗は、そのまま返す", func(t *testing.T) {
		t.Parallel()

		f := replicatest.NewFakeAWS(t, map[string]replicatest.Result{rulesCall: rejected("AccessDeniedException", "ListRules")})

		got, err := listRules(f.Run, "itst", region)
		require.ErrorIs(t, err, replica.ErrAWS)

		var ae *replica.AWSError
		require.ErrorAs(t, err, &ae)
		assert.Equal(t, "events list-rules", ae.Call)
		assert.Nil(t, got)
	})
}

func Test_ruleARN(t *testing.T) {
	t.Parallel()

	for name, c := range map[string]struct{ arn, partition string }{
		"aws の partition":        {ruleARNOf(region, ownRule), "aws"},
		"aws-us-gov の partition": {"arn:aws-us-gov:events:" + region + ":111111111111:rule/" + ownRule, "aws-us-gov"},
	} {
		t.Run(name+"の rule の ARN から、partition とアカウントを返す", func(t *testing.T) {
			t.Parallel()

			partition, account, ok := ruleARN(c.arn, ownRule, region)
			require.True(t, ok)
			assert.Equal(t, c.partition, partition)
			assert.Equal(t, "111111111111", account)
		})
	}

	for name, arn := range map[string]string{
		"別の名前":          ruleARNOf(region, pastRule),
		"別の region":     ruleARNOf("us-east-1", ownRule),
		"既定でない bus":     "arn:aws:events:" + region + ":111111111111:rule/bus/" + ownRule,
		"events でない":    "arn:aws:sns:" + region + ":111111111111:rule/" + ownRule,
		"partition の外":  "arn:aws-x:events:" + region + ":111111111111:rule/" + ownRule,
		"先頭の欄が arn でない": "arx:aws:events:" + region + ":111111111111:rule/" + ownRule,
		"アカウントの形":       "arn:aws:events:" + region + ":1111:rule/" + ownRule,
		"rule/ が無い":     "arn:aws:events:" + region + ":111111111111:" + ownRule,
		"空":             "",
	} {
		t.Run(name+"の ARN は受けない", func(t *testing.T) {
			t.Parallel()

			_, _, ok := ruleARN(arn, ownRule, region)
			assert.False(t, ok)
		})
	}
}

func Test_targetARN(t *testing.T) {
	t.Parallel()

	for name, arn := range map[string]string{
		"SNS の topic": "arn:aws:sns:" + region + ":111111111111:x",
		"region もアカウントも持たない":     "arn:aws:s3:::bucket/key",
		"resource に `:` を持つ":     "arn:aws:logs:" + region + ":111111111111:log-group:/x:*",
		"aws-us-gov の partition": "arn:aws-us-gov:sqs:us-gov-west-1:111111111111:q",
	} {
		t.Run(name+"の ARN を受ける", func(t *testing.T) {
			t.Parallel()

			assert.True(t, targetARN(arn))
		})
	}

	for name, arn := range map[string]string{
		"ARN でない":       "not-an-arn",
		"先頭の欄だけ":        "arn:",
		"欄が5つ":          "arn:aws:sns:" + region + ":111111111111",
		"partition が空":  "arn::sns:" + region + ":111111111111:x",
		"partition の外":  "arn:aws-x:sns:" + region + ":111111111111:x",
		"service が空":    "arn:aws::" + region + ":111111111111:x",
		"service が文法の外": "arn:aws:SNS:" + region + ":111111111111:x",
		"region が形の外":   "arn:aws:sns:tokyo:111111111111:x",
		"アカウントが形の外":     "arn:aws:sns:" + region + ":1111:x",
		"resource が空":   "arn:aws:sns:" + region + ":111111111111:",
		"先頭の欄が arn でない": "arx:aws:sns:" + region + ":111111111111:x",
	} {
		t.Run(name+"は受けない", func(t *testing.T) {
			t.Parallel()

			assert.False(t, targetARN(arn))
		})
	}
}

func Test_listTargets(t *testing.T) {
	t.Parallel()

	list := func(t *testing.T, out string) ([]child, error) {
		t.Helper()

		return listTargets(replicatest.NewFakeAWS(t, map[string]replicatest.Result{targetsCall(ownRule): {Out: wrapped(out)}}).Run, []string{ownRule}, region)
	}

	targetIn := func(id, arn string) string { return `{"Id":"` + id + `","Arn":"` + arn + `"}` }
	target := func(id string) string { return targetIn(id, "arn:aws:sns:"+region+":111111111111:x") }
	targets := func(items ...string) string { return `{"Targets":[` + strings.Join(items, ",") + `]}` }

	t.Run("rule の1つずつの target を読み、1件ごとに rule の名前と Id を返す（0件・1件・2件）", func(t *testing.T) {
		t.Parallel()

		other := eventsRun + "-security-other"

		f := replicatest.NewFakeAWS(t, map[string]replicatest.Result{
			targetsCall(ownRule): targetsOut(t, "ops-notification"), targetsCall(pastRule): targetsOut(t, "a", "b"), targetsCall(other): targetsOut(t),
		})

		got, err := listTargets(f.Run, []string{ownRule, pastRule, other}, region)
		require.NoError(t, err)
		assert.Equal(t, []child{{parent: ownRule, id: "ops-notification"}, {parent: pastRule, id: "a"}, {parent: pastRule, id: "b"}}, got)
		assert.Equal(t, []string{targetsCall(ownRule), targetsCall(pastRule), targetsCall(other)}, f.Calls)
	})

	t.Run("同じ Id も、別の rule の中なら1件ずつ返す", func(t *testing.T) {
		t.Parallel()

		f := replicatest.NewFakeAWS(t, map[string]replicatest.Result{
			targetsCall(ownRule): targetsOut(t, "ops-notification"), targetsCall(pastRule): targetsOut(t, "ops-notification"),
		})

		got, err := listTargets(f.Run, []string{ownRule, pastRule}, region)
		require.NoError(t, err)
		assert.Len(t, got, 2)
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
		assert.Equal(t, []string{"events", "list-targets-by-rule", "--rule=--debug", "--event-bus-name", "default",
			"--query", "{Response: @}", "--region", region, "--output", "json",
		}, f.CallArgs[0])
	})

	for name, id := range map[string]string{"1 文字": "a", "64 文字": strings.Repeat("a", 64)} {
		t.Run("Id が"+name+"の target を受ける", func(t *testing.T) {
			t.Parallel()

			got, err := list(t, targets(target(id)))
			require.NoError(t, err)
			assert.Equal(t, []child{{parent: ownRule, id: id}}, got)
		})
	}

	for name, out := range map[string]string{
		"Response の値が JSON でない": `<html>`,
		"Targets が null":        `{"Targets":null}`,
		"Targets が object":      `{"Targets":{}}`,
		"Targets が false":       `{"Targets":false}`,
		"Targets が空文字":          `{"Targets":""}`,
		"続きの頁":                  `{"Targets":[],"NextToken":"t"}`,
		"続きの頁の欄が空文字":            `{"Targets":[],"NextToken":""}`,
		"IsTruncated が true":    `{"Targets":[],"NextToken":null,"IsTruncated":true}`,
		"一覧の欄が targets":         `{"targets":[` + target("ops-notification") + `]}`,
		"一覧の欄の無い、続きの頁":          `{"NextToken":"t"}`,
		"正しい一覧のほかに知らない欄":        `{"Targets":[],"x":1}`,
		"Id が無い":                `{"Targets":[{"Arn":"arn:aws:sns:` + region + `:111111111111:x"}]}`,
		"Id が空":                 targets(target("")),
		"Id が 65 文字":            targets(target(strings.Repeat("a", 65))),
		"Id が文法の外":              targets(target("a b")),
		"Arn が無い":               `{"Targets":[{"Id":"ops-notification"}]}`,
		"Arn が空":                targets(targetIn("ops-notification", "")),
		"Arn が ARN でない":         targets(targetIn("ops-notification", "not-an-arn")),
		"Arn の service が空":      targets(targetIn("ops-notification", "arn:aws::"+region+":111111111111:x")),
		"Arn の resource が空":     targets(targetIn("ops-notification", "arn:aws:sns:"+region+":111111111111:")),
		"同じ Id の要素が2つ":          targets(target("ops-notification"), target("ops-notification")),
		"同じ key が2回":            `{"Targets":[],"Targets":[` + target("ops-notification") + `]}`,
		"要素の中の Id が2回":          `{"Targets":[{"Id":"a","Id":"b","Arn":"arn:aws:sns:` + region + `:111111111111:x"}]}`,
	} {
		t.Run(name+"応答は replica.ErrResponse", func(t *testing.T) {
			t.Parallel()

			_, err := list(t, out)
			require.ErrorIs(t, err, replica.ErrResponse)
		})
	}

	t.Run("読める要素の後に型の違う要素が在れば、読めた要素も返さずに replica.ErrResponse", func(t *testing.T) {
		t.Parallel()

		got, err := list(t, `{"Targets":[`+target("ops-notification")+`,false]}`)
		require.ErrorIs(t, err, replica.ErrResponse)
		assert.Nil(t, got)
	})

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

func Test_child_held(t *testing.T) {
	t.Parallel()

	t.Run("id を持てば、親の名前と id を `/` で繋ぐ", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, pastRule+"/ops-notification", child{parent: pastRule, id: "ops-notification"}.held())
	})

	t.Run("id を持たなければ、親の名前", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, eastTopic, child{parent: eastTopic}.held())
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
			queuesCall:            queuesOut(t, ownQueue),
		}
	}

	t.Run("rule と queue を名前で、target を過去の run の rule の分も、rule と別の種類として数える", func(t *testing.T) {
		t.Parallel()

		f := replicatest.NewFakeAWS(t, applied(t))

		inv, err := enumerate(f.Run, eventsDecl(t), region, nil)
		require.NoError(t, err)
		assert.Equal(t, []string{ownRule, pastRule}, inv.names(ruleKind))
		assert.Equal(t, []string{ownQueue}, inv.names("sqs-queue"))
		assert.Equal(t, map[string][]child{targetKind: {{parent: ownRule, id: "ops-notification"}, {parent: pastRule, id: "ops-notification"}}}, inv.children)
		assert.Zero(t, inv.listed(subscriptionKind), "購読の数に混ぜない")
		// bus の指定や接頭辞の絞り込みが落ちると、別の bus や常駐の資源まで列挙する。
		assert.Equal(t, []string{rulesCall, queuesCall, targetsCall(ownRule), targetsCall(pastRule)}, f.Calls)
	})

	t.Run("rule も queue も無ければ、target を読まずに空で返す（空の裏づけは residue が持つ）", func(t *testing.T) {
		t.Parallel()

		f := replicatest.NewFakeAWS(t, map[string]replicatest.Result{rulesCall: rulesOut(t), queuesCall: queuesOut(t)})

		inv, err := enumerate(f.Run, eventsDecl(t), region, nil)
		require.NoError(t, err)
		assert.Empty(t, inv.names(ruleKind))
		assert.Empty(t, inv.names("sqs-queue"))
		assert.Empty(t, inv.children[targetKind])
		assert.Equal(t, []string{rulesCall, queuesCall}, f.Calls)
	})

	t.Run("購読と target を同じ宣言に持てば、両方を列挙し、種類ごとに残す", func(t *testing.T) {
		t.Parallel()

		d, err := readDeclaration(func(string) ([]byte, error) { return []byte(bothChildrenJSON), nil }, "decl.json")
		require.NoError(t, err)

		topic := eventsRun + "-security-ops-notification"
		r := applied(t)
		delete(r, queuesCall)
		r[topicsKeyIn(region)] = topicsIn(t, region, topic)
		r[subscriptionsKeyIn(region)] = subscriptionsIn(t, region, topic)

		f := replicatest.NewFakeAWS(t, r)

		inv, err := enumerate(f.Run, d, region, nil)
		require.NoError(t, err)
		assert.Equal(t, parentsOf(topic), inv.children[subscriptionKind])
		assert.Equal(t, []child{{parent: ownRule, id: "ops-notification"}, {parent: pastRule, id: "ops-notification"}}, inv.children[targetKind])
		assert.Contains(t, f.Calls, subscriptionsKeyIn(region))
		assert.Contains(t, f.Calls, targetsCall(pastRule))

		set, _ := classify(d, inv, nil, region, now)
		assert.Equal(t, map[string]int{topicKind: 1, subscriptionKind: 1, ruleKind: 2, targetKind: 2}, set.Undeletable)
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

	check := func(t *testing.T, targets ...child) (string, error) {
		t.Helper()

		inv := inventory{rules: []string{ownRule, pastRule}, queues: []string{ownQueue}, children: map[string][]child{targetKind: targets}}

		return runCheck(t, func(r *replica.Report) { checkPresent(r, eventsDecl(t), inv, eventsRun) })
	}

	const differs = "❌ この run の資源の数が宣言と違う（列挙が壊れているか、apply が宣言どおりに作っていない）\n診断: kind=residue; resource=events-target; count="

	t.Run("この run の rule が target を1つ持てば通す（過去の run の rule の target は数えない）", func(t *testing.T) {
		t.Parallel()

		out, err := check(t, child{ownRule, "a"}, child{pastRule, "a"}, child{pastRule, "b"})
		require.NoError(t, err)
		assert.Contains(t, out, "✅ この run の資源が宣言の数だけ見える\n診断: kind=residue; resource=events-target; count=1\n")
		assert.Contains(t, out, "✅ この run の資源が宣言の数だけ見える\n診断: kind=residue; resource=events-rule; count=1\n")
		assert.Contains(t, out, "✅ この run の資源が宣言の数だけ見える\n診断: kind=residue; resource=sqs-queue; count=1\n")
	})

	t.Run("この run の rule の target が完全な応答で0件なら NG", func(t *testing.T) {
		t.Parallel()

		out, err := check(t, child{pastRule, "a"})
		require.ErrorIs(t, err, replica.ErrNG)
		assert.Contains(t, out, differs+"0\n")
	})

	t.Run("この run の rule の target が2件なら NG", func(t *testing.T) {
		t.Parallel()

		out, err := check(t, child{ownRule, "a"}, child{ownRule, "b"})
		require.ErrorIs(t, err, replica.ErrNG)
		assert.Contains(t, out, differs+"2\n")
	})

	t.Run("この run の、宣言に無い rule の target で数を埋めない", func(t *testing.T) {
		t.Parallel()

		out, err := check(t, child{eventsRun + "-security-other", "a"})
		require.ErrorIs(t, err, replica.ErrNG)
		assert.Contains(t, out, differs+"1\n")
	})

	t.Run("target の数は、rule の数と別に照らす", func(t *testing.T) {
		t.Parallel()

		inv := inventory{queues: []string{ownQueue}, children: map[string][]child{targetKind: {{ownRule, "a"}}}}

		out, err := runCheck(t, func(r *replica.Report) { checkPresent(r, eventsDecl(t), inv, eventsRun) })
		require.ErrorIs(t, err, replica.ErrNG)
		assert.Contains(t, out, "❌ この run の資源の数が宣言と違う（列挙が壊れているか、apply が宣言どおりに作っていない）\n診断: kind=residue; resource=events-rule; count=0\n")
		assert.Contains(t, out, "✅ この run の資源が宣言の数だけ見える\n診断: kind=residue; resource=events-target; count=1\n")
	})

	t.Run("queue が無ければ NG（部分の apply）", func(t *testing.T) {
		t.Parallel()

		inv := inventory{rules: []string{ownRule}, children: map[string][]child{targetKind: {{ownRule, "a"}}}}

		out, err := runCheck(t, func(r *replica.Report) { checkPresent(r, eventsDecl(t), inv, eventsRun) })
		require.ErrorIs(t, err, replica.ErrNG)
		assert.Contains(t, out, "診断: kind=residue; resource=sqs-queue; count=0\n")
	})
}

func Test_job_present_events(t *testing.T) {
	t.Parallel()

	record := replica.Record{
		Project: eventsRun, Region: region,
		Resources: map[string][]string{ruleKind: {ownRule}, targetKind: {}, "sqs-queue": {ownQueue}},
		Outputs:   map[string]string{"rule_name": ownRule, "queue_name": ownQueue},
	}

	run := func(t *testing.T, queues replicatest.Result) (string, error, error) {
		t.Helper()

		h := newHarness(t, map[string]replicatest.Result{
			rulesCall: rulesOut(t, ownRule), targetsCall(ownRule): targetsOut(t, "ops-notification"), queuesCall: queues,
		}).withRecord(t, record)

		var out bytes.Buffer

		j := &job{o: awsOpts("present"), decl: eventsDecl(t), d: h.d, r: replica.NewReport(&out)}
		j.o.run = eventsRun
		err := j.present()
		assertPublic(t, out.String())

		return out.String(), err, j.r.Result()
	}

	t.Run("記録した rule と queue が見え、数も宣言どおりなら通す", func(t *testing.T) {
		t.Parallel()

		out, err, res := run(t, queuesOut(t, ownQueue))
		require.NoError(t, err)
		require.NoError(t, res)
		assert.Contains(t, out, "✅ 記録した資源が、すべてこの run の資源として見える\n")
	})

	t.Run("数は宣言どおりでも、記録した queue でない同じ run の queue なら NG", func(t *testing.T) {
		t.Parallel()

		out, err, res := run(t, queuesOut(t, eventsRun+"-security-other-dlq"))
		require.NoError(t, err)
		require.ErrorIs(t, res, replica.ErrNG)
		assert.Contains(t, out, "✅ この run の資源が宣言の数だけ見える\n診断: kind=residue; resource=sqs-queue; count=1\n")
		assert.Contains(t, out, "❌ 記録した資源が、この run の資源として見えない\n診断: kind=residue; resource=sqs-queue; count=1\n")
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
		"この run の rule と target":  {rules: []string{ownRule}, children: map[string][]child{targetKind: {{ownRule, "a"}}}},
		"過去の run の rule と target": {rules: []string{pastRule}, children: map[string][]child{targetKind: {{pastRule, "a"}}}},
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

		out, _, err := check(t, inventory{queues: []string{pastQueue}}, true)
		require.ErrorIs(t, err, replica.ErrNG)
		assert.Contains(t, out, "診断: kind=residue; resource=sqs-queue; count=1\n")
	})
}

func Test_classify_targets(t *testing.T) {
	t.Parallel()

	inv := inventory{rules: []string{pastRule}, children: map[string][]child{targetKind: {{pastRule, "a"}, {pastRule, "b"}}}}

	set, kept := classify(eventsDecl(t), inv, nil, region, now)

	assert.Equal(t, map[string]int{ruleKind: 1, targetKind: 2}, set.Undeletable)
	assert.Equal(t, []held{
		{Resource: ruleKind, ID: pastRule, Reason: heldNoDelete},
		{Resource: targetKind, ID: pastRule + "/a", Reason: heldNoDelete}, {Resource: targetKind, ID: pastRule + "/b", Reason: heldNoDelete},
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

	run := func(t *testing.T, r map[string]replicatest.Result, proven bool) (string, error, error) {
		t.Helper()

		h := newHarness(t, r).withRecord(t, record)
		if proven {
			h.fs.Files[presentResult] = []byte("0\n")
			h.fs.Files[provenPath] = fingerprintOf(eventsDecl(t), region)
		}

		var out bytes.Buffer

		j := &job{o: awsOpts("residue"), decl: eventsDecl(t), d: h.d, r: replica.NewReport(&out)}
		j.o.run = eventsRun
		err := j.residue()
		assertPublic(t, out.String())

		return out.String(), err, j.r.Result()
	}

	empty := func(t *testing.T) map[string]replicatest.Result {
		t.Helper()

		return map[string]replicatest.Result{rulesCall: rulesOut(t), queuesCall: queuesOut(t)}
	}

	t.Run("正の対照が通り、どれも残っていなければ通す", func(t *testing.T) {
		t.Parallel()

		out, err, res := run(t, empty(t), true)
		require.NoError(t, err)
		require.NoError(t, res)
		assert.Contains(t, out, "✅ 複製の接頭辞の rule・rule の target・queue は残っていない\n")
	})

	t.Run("正の対照が通っていなければ、空の列挙を通さず errUnproven", func(t *testing.T) {
		t.Parallel()

		out, err, _ := run(t, empty(t), false)
		require.ErrorIs(t, err, errUnproven)
		assert.Contains(t, out, "⚠️ 正の対照が通っていないので、空の列挙を「残っていない」と数えない\n診断: kind=residue; resource=events-target; count=0\n")
	})

	for _, c := range []struct{ kind, call, out string }{
		{"rule", rulesCall, ""}, {"rule", rulesCall, "\n"}, {"queue", queuesCall, ""}, {"queue", queuesCall, "\n"},
	} {
		t.Run("正の対照が通っていても、"+c.kind+" の列挙の stdout が空白だけ（"+strconv.Itoa(len(c.out))+" byte）なら、確かめの行を出さずに error", func(t *testing.T) {
			t.Parallel()

			r := empty(t)
			r[c.call] = replicatest.Result{Out: c.out}

			got, err, _ := run(t, r, true)
			require.ErrorIs(t, err, replica.ErrResponse)
			assert.NotContains(t, got, "✅")
		})
	}

	t.Run("過去の run の rule の target を読めなければ、確かめの行を出さずに error", func(t *testing.T) {
		t.Parallel()

		r := empty(t)
		r[rulesCall] = rulesOut(t, pastRule)
		r[targetsCall(pastRule)] = rejected("AccessDeniedException", "ListTargetsByRule")

		out, err, _ := run(t, r, true)
		require.ErrorIs(t, err, replica.ErrAWS)
		assert.NotContains(t, out, "✅")
	})

	t.Run("過去の run の rule と target と queue が残っていれば NG", func(t *testing.T) {
		t.Parallel()

		r := empty(t)
		r[rulesCall] = rulesOut(t, pastRule)
		r[targetsCall(pastRule)] = targetsOut(t, "ops-notification")
		r[queuesCall] = queuesOut(t, pastQueue)

		out, err, res := run(t, r, true)
		require.NoError(t, err)
		require.ErrorIs(t, res, replica.ErrNG)
		assert.Contains(t, out, "診断: kind=residue; resource=events-rule; count=1\n")
		assert.Contains(t, out, "診断: kind=residue; resource=events-target; count=1\n")
		assert.Contains(t, out, "診断: kind=residue; resource=sqs-queue; count=1\n")
	})
}
