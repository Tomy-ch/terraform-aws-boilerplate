package main

import (
	"bytes"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica/replicatest"
)

func Test_steps(t *testing.T) {
	t.Parallel()

	registered := steps((&fakeClock{}).clock())

	// 写しと正本のずれの検査なので、実物の宣言を読む（ADR-0702 決定17 の但し書き）。
	t.Run("段の集合は、実物の image-registry の宣言の probes と post_probes の和と同じ", func(t *testing.T) {
		t.Parallel()

		decl, err := replica.ReadDeclaration(os.ReadFile, filepath.Join("..", "replica-test", "expected", "image-registry.json"))
		require.NoError(t, err)
		require.NotEmpty(t, decl.Probes)
		require.NotEmpty(t, decl.PostProbes)

		assert.ElementsMatch(t, slices.Concat(decl.Probes, decl.PostProbes), slices.Collect(maps.Keys(registered)))
	})

	t.Run("テストの宣言は、実物の宣言と同じ中身", func(t *testing.T) {
		t.Parallel()

		actual, err := replica.ReadDeclaration(os.ReadFile, filepath.Join("..", "replica-test", "expected", "image-registry.json"))
		require.NoError(t, err)

		copied, err := replica.ReadDeclaration(func(string) ([]byte, error) { return []byte(declJSON), nil }, "decl.json")
		require.NoError(t, err)

		assert.Equal(t, actual, copied)
	})

	t.Run("段ごとの flag と道具の登録", func(t *testing.T) {
		t.Parallel()

		flags, tools := map[string][]string{}, map[string]replica.Tool{}
		for name, s := range registered {
			flags[name], tools[name] = s.Flags, s.Tool
		}

		assert.Equal(t, map[string][]string{
			"grants": {"region"}, "settings": {"region"}, "policy-deny": {"region"}, "deny": {"region", "resident"}, "grants-retired": {"region"},
		}, flags)
		assert.Equal(t, map[string]replica.Tool{
			"grants": replica.ToolAWS, "settings": replica.ToolAWS, "policy-deny": replica.ToolAWS, "deny": replica.ToolAWS, "grants-retired": replica.ToolAWS,
		}, tools)
	})

	argv := func(step string) []string {
		a := []string{step, "-decl", "decl.json", "-run", thisRun, "-work", work, "-region", region}
		if step == "deny" {
			a = append(a, "-resident", residentName)
		}

		return a
	}

	first := map[string]struct{ key, call string }{
		"grants":      {grantsKey, "kms list-grants --key-id " + keyID + tail},
		"settings":    {describeCall, describeCall},
		"policy-deny": {putCall(apiRepo), putCall(apiRepo)},
		"deny":        {lifecycleCall(residentRepo), lifecycleCall(residentRepo)},
	}

	for name, c := range first {
		t.Run("枠を通して "+name+" を呼ぶと、最初の起動へ進み、失敗を結果の 2 にする", func(t *testing.T) {
			t.Parallel()

			h := newHarness(t, map[string]replicatest.Result{c.key: {Err: replica.ErrAWS}}).withRecord(t, testRecord())

			var out bytes.Buffer

			h.env.Stdout = &out

			assert.Equal(t, 2, replica.Main(tool, steps((&fakeClock{}).clock()), argv(name), h.env))
			assert.Contains(t, out.String(), replica.ErrAWS.Error())
			assert.Equal(t, "2\n", string(h.fs.Files[filepath.Join(work, replica.ResultsDir, name)]))
			assert.Equal(t, []string{c.call}, h.aws.Calls)
		})
	}

	for _, name := range slices.Sorted(maps.Keys(registered)) {
		t.Run("枠を通して "+name+" を呼ぶと、記録が無ければ何も起動せず、結果に 2 を置く", func(t *testing.T) {
			t.Parallel()

			h := newHarness(t, nil)

			var out bytes.Buffer

			h.env.Stdout = &out

			assert.Equal(t, 2, replica.Main(tool, steps((&fakeClock{}).clock()), argv(name), h.env))
			assert.Contains(t, out.String(), replica.ErrPrecondition.Error())
			assert.Equal(t, "2\n", string(h.fs.Files[filepath.Join(work, replica.ResultsDir, name)]))
			assert.Empty(t, h.aws.Calls)
		})
	}

	t.Run("枠を通した grants が置いた 0 を、grants-retired が読んで一覧へ進む", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil).withRecord(t, testRecord()).withResult(replica.StepDestroyClean, "0\n")
		h.aws.Queue[grantsKey] = []replicatest.Result{grantList(apiRepoARN, workerARN), {Out: `{"Grants":[]}`}}

		require.Equal(t, 0, replica.Main(tool, steps((&fakeClock{}).clock()), argv("grants"), h.env))
		require.Equal(t, 0, replica.Main(tool, steps((&fakeClock{}).clock()), argv("grants-retired"), h.env))
		assert.Len(t, h.aws.Calls, 2)
	})

	for name, c := range map[string]struct {
		want int
		edit map[string]replicatest.Result
	}{
		"拒否が効いていれば結果に 0 を置く":   {0, nil},
		"拒否が効いていなければ結果に 1 を置く": {1, map[string]replicatest.Result{deleteCall(workerRepo): {Out: "{}"}}},
	} {
		t.Run("枠を通した policy-deny は、"+name, func(t *testing.T) {
			t.Parallel()

			h := policyDenyHarness(t, c.edit)

			assert.Equal(t, c.want, replica.Main(tool, steps((&fakeClock{}).clock()), argv("policy-deny"), h.env))
			assert.Equal(t, string(rune('0'+c.want))+"\n", string(h.fs.Files[filepath.Join(work, replica.ResultsDir, "policy-deny")]))
		})
	}
}

func Test_readReplica(t *testing.T) {
	t.Parallel()

	t.Run("鍵の ARN から partition とアカウントを、output から repository と push の role を論理名の順に読む", func(t *testing.T) {
		t.Parallel()

		r, err := readReplica(testRecord())
		require.NoError(t, err)
		assert.Equal(t, replicaSet{
			partition: "aws", account: account, region: region, keyARN: keyARN, keyID: keyID,
			repositories: []repository{{apiRepo, apiRole}, {workerRepo, workerRole}},
		}, r)
	})

	t.Run("ほかの partition の鍵も読む", func(t *testing.T) {
		t.Parallel()

		rec := testRecord()
		rec.Outputs["kms_key_arn"] = strings.Replace(keyARN, "arn:aws:", "arn:aws-us-gov:", 1)

		r, err := readReplica(rec)
		require.NoError(t, err)
		assert.Equal(t, "aws-us-gov", r.partition)
	})

	for name, edit := range map[string]func(rec *replica.Record){
		"鍵の ARN が無い": func(rec *replica.Record) { delete(rec.Outputs, "kms_key_arn") },
		"鍵の ARN が ARN でない": func(rec *replica.Record) {
			rec.Outputs["kms_key_arn"] = "x:aws:kms:" + region + ":" + account + ":key/" + keyID
		},
		"partition が空": func(rec *replica.Record) {
			rec.Outputs["kms_key_arn"] = "arn::kms:" + region + ":" + account + ":key/" + keyID
		},
		"KMS の ARN でない": func(rec *replica.Record) {
			rec.Outputs["kms_key_arn"] = "arn:aws:ecr:" + region + ":" + account + ":key/" + keyID
		},
		"鍵の region が記録と違う": func(rec *replica.Record) {
			rec.Outputs["kms_key_arn"] = "arn:aws:kms:us-east-1:" + account + ":key/" + keyID
		},
		"アカウントが12桁でない":    func(rec *replica.Record) { rec.Outputs["kms_key_arn"] = "arn:aws:kms:" + region + ":1:key/" + keyID },
		"鍵の ID が ARN と違う": func(rec *replica.Record) { rec.Outputs["kms_key_id"] = "22222222-2222-4222-8222-222222222222" },
		"鍵の ID の形が違う": func(rec *replica.Record) {
			rec.Outputs["kms_key_id"] = "x"
			rec.Outputs["kms_key_arn"] = "arn:aws:kms:" + region + ":" + account + ":key/x"
		},
		"ARN の後ろに余分な欄が在る":    func(rec *replica.Record) { rec.Outputs["kms_key_arn"] = keyARN + ":x" },
		"repository の名前が無い":  func(rec *replica.Record) { delete(rec.Outputs, "worker_repository_name") },
		"push の role の名前が無い": func(rec *replica.Record) { delete(rec.Outputs, "api_publisher_role_name") },
	} {
		t.Run(name+"なら、記録を読めないにする", func(t *testing.T) {
			t.Parallel()

			rec := testRecord()
			edit(&rec)

			_, err := readReplica(rec)
			require.ErrorIs(t, err, replica.ErrRecord)
		})
	}
}

func Test_replicaSet_repositoryARN(t *testing.T) {
	t.Parallel()

	t.Run("記録の partition・region・アカウントで repository の ARN を組む", func(t *testing.T) {
		t.Parallel()

		r := replicaSet{partition: "aws-us-gov", account: account, region: "us-gov-west-1"}

		assert.Equal(t, "arn:aws-us-gov:ecr:us-gov-west-1:"+account+":repository/a-sandbox/x", r.repositoryARN("a-sandbox/x"))
	})
}

func Test_replicaSet_roleARN(t *testing.T) {
	t.Parallel()

	t.Run("記録の partition とアカウントで role の ARN を組む（region を持たない）", func(t *testing.T) {
		t.Parallel()

		r := replicaSet{partition: "aws-us-gov", account: account, region: "us-gov-west-1"}

		assert.Equal(t, "arn:aws-us-gov:iam::"+account+":role/x", r.roleARN("x"))
	})
}

func Test_replicaOf(t *testing.T) {
	t.Parallel()

	t.Run("段の記録を読み、識別子を返す", func(t *testing.T) {
		t.Parallel()

		s, _ := newStage(t, newHarness(t, nil).withRecord(t, testRecord()), stageArgs("grants"))

		r, err := replicaOf(s)
		require.NoError(t, err)
		assert.Equal(t, keyID, r.keyID)
	})

	t.Run("記録が無ければ前提の欠けにする", func(t *testing.T) {
		t.Parallel()

		s, _ := newStage(t, newHarness(t, nil), stageArgs("grants"))

		_, err := replicaOf(s)
		require.ErrorIs(t, err, replica.ErrPrecondition)
	})

	t.Run("記録の region が -region と違えば、記録を読めないにする", func(t *testing.T) {
		t.Parallel()

		args := stageArgs("grants")
		args.Region = "us-east-1"
		s, _ := newStage(t, newHarness(t, nil).withRecord(t, testRecord()), args)

		_, err := replicaOf(s)
		require.ErrorIs(t, err, replica.ErrRecord)
	})
}
