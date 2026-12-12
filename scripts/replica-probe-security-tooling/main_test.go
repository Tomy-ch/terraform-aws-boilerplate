package main

import (
	"bytes"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"terraform-aws-boilerplate/scripts/lib/replica"
	"terraform-aws-boilerplate/scripts/lib/replica/replicatest"
)

func Test_steps(t *testing.T) {
	t.Parallel()

	// 写しと正本のずれの検査なので、実物の宣言を読む（ADR-0702 決定17 の但し書き）。
	actualPath := filepath.Join("..", "replica-test", "expected", "security-tooling.json")

	t.Run("段の集合は、実物の security-tooling の宣言の probes と同じで、作る前と破棄の後の段を持たない", func(t *testing.T) {
		t.Parallel()

		decl, err := replica.ReadDeclaration(os.ReadFile, actualPath)
		require.NoError(t, err)
		require.NotEmpty(t, decl.Probes)
		assert.Empty(t, decl.PreProbes)
		assert.Empty(t, decl.PostProbes)

		assert.ElementsMatch(t, decl.Probes, slices.Collect(maps.Keys(steps())))
	})

	t.Run("テストの宣言は、実物の宣言と同じ中身", func(t *testing.T) {
		t.Parallel()

		actual, err := replica.ReadDeclaration(os.ReadFile, actualPath)
		require.NoError(t, err)

		copied, err := replica.ReadDeclaration(func(string) ([]byte, error) { return []byte(declJSON), nil }, "decl.json")
		require.NoError(t, err)

		assert.Equal(t, actual, copied)
	})

	t.Run("段は aws だけを起動し、共通の flag のほかに region だけを受ける", func(t *testing.T) {
		t.Parallel()

		s := steps()["wiring"]
		assert.Equal(t, []string{"region"}, s.Flags)
		assert.Equal(t, replica.ToolAWS, s.Tool)
		assert.Empty(t, s.When)
	})

	argv := []string{"wiring", "-decl", "decl.json", "-run", thisRun, "-work", work, "-region", region}

	for name, c := range map[string]struct {
		want   int
		edit   map[string]replicatest.Result
		record bool
	}{
		"配線が決めた形なら 0":       {0, nil, true},
		"配線が決めた形と違えば 1":     {1, map[string]replicatest.Result{topicCall: {Out: topicJSON(dlqKeyARN)}}, true},
		"応答を読めなければ 2":       {2, map[string]replicatest.Result{ruleCall: {Out: "{}"}}, true},
		"記録が無ければ、何も起動せずに 2": {2, nil, false},
	} {
		t.Run("枠を通した wiring は、"+name+"を結果に置く", func(t *testing.T) {
			t.Parallel()

			h := newHarness(t, wiringResponses(c.edit))
			if c.record {
				h.withRecord(t, testRecord())
			}

			var out bytes.Buffer

			h.env.Stdout = &out

			assert.Equal(t, c.want, replica.Main(tool, steps(), argv, h.env))
			assert.Equal(t, string(rune('0'+c.want))+"\n", string(h.fs.Files[filepath.Join(work, replica.ResultsDir, "wiring")]))
			assertPublic(t, out.String())

			if !c.record {
				assert.Empty(t, h.aws.Calls)
			}
		})
	}
}

func Test_readReplica(t *testing.T) {
	t.Parallel()

	t.Run("鍵の ARN から partition とアカウントを、output から名前を、種類の記録から alarm を読む", func(t *testing.T) {
		t.Parallel()

		r, err := readReplica(testRecord())
		require.NoError(t, err)
		assert.Equal(t, testReplica(), r)
	})

	t.Run("ほかの partition の鍵も読む", func(t *testing.T) {
		t.Parallel()

		rec := testRecord()
		rec.Outputs["topic_kms_key_arn"] = "arn:aws-us-gov:kms:" + region + ":" + account + ":key/" + topicKeyID
		rec.Outputs["dlq_kms_key_arn"] = "arn:aws-us-gov:kms:" + region + ":" + account + ":key/" + dlqKeyID

		r, err := readReplica(rec)
		require.NoError(t, err)
		assert.Equal(t, "aws-us-gov", r.partition)
	})

	for name, edit := range map[string]func(rec *replica.Record){
		"Topic の鍵の ARN が無い":     func(rec *replica.Record) { delete(rec.Outputs, "topic_kms_key_arn") },
		"DLQ の鍵の ARN が ARN でない": func(rec *replica.Record) { rec.Outputs["dlq_kms_key_arn"] = "x" + dlqKeyARN[3:] },
		"2つの鍵の partition が空": func(rec *replica.Record) {
			rec.Outputs["topic_kms_key_arn"] = "arn::kms:" + region + ":" + account + ":key/" + topicKeyID
			rec.Outputs["dlq_kms_key_arn"] = "arn::kms:" + region + ":" + account + ":key/" + dlqKeyID
		},
		"KMS の ARN でない": func(rec *replica.Record) {
			rec.Outputs["topic_kms_key_arn"] = "arn:aws:sns:" + region + ":" + account + ":key/" + topicKeyID
		},
		"鍵の region が記録と違う": func(rec *replica.Record) {
			rec.Outputs["dlq_kms_key_arn"] = "arn:aws:kms:us-east-1:" + account + ":key/" + dlqKeyID
		},
		"2つの鍵のアカウントが11桁": func(rec *replica.Record) {
			rec.Outputs["topic_kms_key_arn"] = "arn:aws:kms:" + region + ":" + account[1:] + ":key/" + topicKeyID
			rec.Outputs["dlq_kms_key_arn"] = "arn:aws:kms:" + region + ":" + account[1:] + ":key/" + dlqKeyID
		},
		"2つの鍵のアカウントが13桁": func(rec *replica.Record) {
			rec.Outputs["topic_kms_key_arn"] = "arn:aws:kms:" + region + ":" + account + "1:key/" + topicKeyID
			rec.Outputs["dlq_kms_key_arn"] = "arn:aws:kms:" + region + ":" + account + "1:key/" + dlqKeyID
		},
		"鍵の ID が ARN と違う": func(rec *replica.Record) { rec.Outputs["dlq_kms_key_id"] = topicKeyID },
		"鍵の ID の形が違う": func(rec *replica.Record) {
			rec.Outputs["topic_kms_key_id"], rec.Outputs["topic_kms_key_arn"] = "x", "arn:aws:kms:"+region+":"+account+":key/x"
		},
		"2つの鍵のアカウントが違う": func(rec *replica.Record) {
			rec.Outputs["dlq_kms_key_arn"] = "arn:aws:kms:" + region + ":222222222222:key/" + dlqKeyID
		},
		"2つの鍵の partition が違う": func(rec *replica.Record) {
			rec.Outputs["dlq_kms_key_arn"] = "arn:aws-cn:kms:" + region + ":" + account + ":key/" + dlqKeyID
		},
		"rule の名前が無い":          func(rec *replica.Record) { delete(rec.Outputs, "rule_name") },
		"queue の名前が無い":         func(rec *replica.Record) { delete(rec.Outputs, "queue_name") },
		"Topic の名前が無い":         func(rec *replica.Record) { delete(rec.Outputs, "topic_name") },
		"DLQ の鍵の alias の名前が無い": func(rec *replica.Record) { delete(rec.Outputs, "dlq_kms_alias_name") },
		"alarm の名前が3つ":         func(rec *replica.Record) { rec.Resources["metric-alarm"] = alarms[:3] },
		"alarm の種類の記録が無い":      func(rec *replica.Record) { delete(rec.Resources, "metric-alarm") },
	} {
		t.Run(name+"なら、記録を読めないにする", func(t *testing.T) {
			t.Parallel()

			rec := testRecord()
			rec.Outputs = maps.Clone(rec.Outputs)
			rec.Resources = maps.Clone(rec.Resources)
			edit(&rec)

			_, err := readReplica(rec)
			require.ErrorIs(t, err, replica.ErrRecord)
		})
	}
}

func Test_replicaSet_arn(t *testing.T) {
	t.Parallel()

	t.Run("記録の partition・region・アカウントで、service の resource の ARN を組む", func(t *testing.T) {
		t.Parallel()

		r := replicaSet{partition: "aws-us-gov", account: account, region: "us-gov-west-1"}

		assert.Equal(t, "arn:aws-us-gov:events:us-gov-west-1:"+account+":rule/x", r.arn("events", "rule/x"))
	})
}
