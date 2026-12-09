package main

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica/replicatest"
)

const grantsKey = "kms list-grants " + keyID

// grantList は、引数の要素ごとに grant を1つ持つ list-grants の応答。同じ ARN もまとめない。
func grantList(owners ...string) replicatest.Result {
	grants := make([]string, 0, len(owners))
	for _, o := range owners {
		grants = append(grants, `{"GrantId":"g","Constraints":{"EncryptionContextSubset":{"aws:ecr:arn":"`+o+`"}}}`)
	}

	return replicatest.Result{Out: `{"Grants":[` + strings.Join(grants, ",") + `]}`}
}

func Test_grants(t *testing.T) {
	t.Parallel()

	t.Run("この run のどの repository にも grant が在れば OK で、記録の鍵を名指して読む", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, map[string]replicatest.Result{grantsKey: grantList(apiRepoARN, workerARN, apiRepoARN, workerARN)}).withRecord(t, testRecord())

		out, err, res := runStage(t, h, stageArgs("grants"), grants)
		require.NoError(t, err)
		require.NoError(t, res)
		assert.Contains(t, out, "✅ この run のどの repository にも、鍵の grant が在る")
		assert.Contains(t, out, "count=4")
		assert.Equal(t, []string{"kms list-grants --key-id " + keyID + tail}, h.aws.Calls)
	})

	for name, c := range map[string]struct {
		list replicatest.Result
		want string
	}{
		"片方の repository に grant が無い": {grantList(apiRepoARN, apiRepoARN), "この run の repository の1つに、鍵の grant が無い"},
		"記録に無い repository の grant が在る": {
			grantList(apiRepoARN, workerARN, repoARNBase+"other"), "鍵の grant に、この run の repository でない repository のものが在る",
		},
	} {
		t.Run(name+"なら NG", func(t *testing.T) {
			t.Parallel()

			h := newHarness(t, map[string]replicatest.Result{grantsKey: c.list}).withRecord(t, testRecord())

			out, err, res := runStage(t, h, stageArgs("grants"), grants)
			require.NoError(t, err)
			require.ErrorIs(t, res, replica.ErrNG)
			assert.Contains(t, out, "❌ "+c.want)
		})
	}

	t.Run("帰属を EncryptionContextEquals に持つ grant も数える", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, map[string]replicatest.Result{grantsKey: {Out: `{"Grants":[` +
			`{"Constraints":{"EncryptionContextEquals":{"aws:ecr:arn":"` + apiRepoARN + `"}}},` +
			`{"Constraints":{"EncryptionContextSubset":{"aws:ecr:arn":"` + workerARN + `"}}}]}`}}).withRecord(t, testRecord())

		_, err, res := runStage(t, h, stageArgs("grants"), grants)
		require.NoError(t, err)
		require.NoError(t, res)
	})

	t.Run("grant が1つも無ければ、判定できない", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, map[string]replicatest.Result{grantsKey: {Out: `{"Grants":[]}`}}).withRecord(t, testRecord())

		out, err, res := runStage(t, h, stageArgs("grants"), grants)
		require.ErrorIs(t, err, replica.ErrResponse)
		require.NoError(t, res)
		assert.NotContains(t, out, "✅")
	})

	t.Run("記録が無ければ、aws を起動せずに前提の欠けにする", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, nil)

		_, err, _ := runStage(t, h, stageArgs("grants"), grants)
		require.ErrorIs(t, err, replica.ErrPrecondition)
		assert.Empty(t, h.aws.Calls)
	})
}

func Test_grantsRetired(t *testing.T) {
	t.Parallel()

	ready := func(t *testing.T, queue ...replicatest.Result) *harness {
		t.Helper()

		h := newHarness(t, nil).withRecord(t, testRecord()).withResult("grants", "0\n").withResult(replica.StepDestroyClean, " 0 ")
		h.aws.Queue[grantsKey] = queue

		return h
	}

	t.Run("削除の後の一覧が空になるまで待ち、空なら OK", func(t *testing.T) {
		t.Parallel()

		h := ready(t, grantList(apiRepoARN), grantList(apiRepoARN), replicatest.Result{Out: `{"Grants":[]}`})
		fc := &fakeClock{}

		out, err, res := runStage(t, h, stageArgs("grants-retired"), grantsRetired(fc.clock()))
		require.NoError(t, err)
		require.NoError(t, res)
		assert.Contains(t, out, "✅ repository の削除の後、鍵の grant が残っていない")
		assert.Equal(t, []time.Duration{15 * time.Second, 15 * time.Second}, fc.slept)
		assert.Len(t, h.aws.Calls, 3)
	})

	t.Run("10回目で初めて空なら OK", func(t *testing.T) {
		t.Parallel()

		queue := make([]replicatest.Result, 10)
		for i := range 9 {
			queue[i] = grantList(workerARN)
		}

		queue[9] = replicatest.Result{Out: `{"Grants":[]}`}
		h := ready(t, queue...)
		fc := &fakeClock{}

		_, err, res := runStage(t, h, stageArgs("grants-retired"), grantsRetired(fc.clock()))
		require.NoError(t, err)
		require.NoError(t, res)
		assert.Len(t, h.aws.Calls, 10)
		assert.Len(t, fc.slept, 9)
	})

	t.Run("上限の回数まで待っても残れば NG で、最後の一覧の件数と操作と retiring principal の有無を出す", func(t *testing.T) {
		t.Parallel()

		earlier := replicatest.Result{Out: `{"Grants":[` +
			`{"Operations":["Encrypt","RetireGrant"],"RetiringPrincipal":"p","Constraints":{"EncryptionContextSubset":{"aws:ecr:arn":"` + workerARN + `"}}},` +
			`{"Operations":["Encrypt"],"RetiringPrincipal":"p","Constraints":{"EncryptionContextSubset":{"aws:ecr:arn":"` + apiRepoARN + `"}}},` +
			`{"Operations":["Encrypt"],"RetiringPrincipal":"p","Constraints":{"EncryptionContextSubset":{"aws:ecr:arn":"` + apiRepoARN + `"}}}]}`}

		queue := make([]replicatest.Result, 10)
		for i := range 9 {
			queue[i] = earlier
		}

		queue[9] = replicatest.Result{Out: `{"Grants":[` +
			`{"Operations":["Decrypt","GenerateDataKey"],"RetiringPrincipal":"ecr.ap-northeast-1.amazonaws.com","Constraints":{"EncryptionContextSubset":{"aws:ecr:arn":"` + workerARN + `"}}},` +
			`{"Operations":["Decrypt"],"Constraints":{"EncryptionContextSubset":{"aws:ecr:arn":"` + apiRepoARN + `"}}}]}`}

		h := ready(t, queue...)
		fc := &fakeClock{}

		out, err, res := runStage(t, h, stageArgs("grants-retired"), grantsRetired(fc.clock()))
		require.NoError(t, err)
		require.ErrorIs(t, res, replica.ErrNG)
		assert.Contains(t, out, "❌ repository の削除の後、待っても鍵の grant が残っている\n診断: count=2\n"+
			"残った grant が許す操作\n診断: operation=Decrypt; count=2\n"+
			"残った grant が許す操作\n診断: operation=GenerateDataKey; count=1\n"+
			"残った grant のうち、retiring principal の欄を持つもの\n診断: count=1\n")
		assert.NotContains(t, out, "operation=Encrypt")
		assert.NotContains(t, out, "operation=RetireGrant")
		assertPublic(t, out)
		assert.Len(t, h.aws.Calls, 10)
		assert.Equal(t, slices.Repeat([]time.Duration{15 * time.Second}, 9), fc.slept)
	})

	for name, edit := range map[string]func(h *harness){
		"grants の結果が無い":          func(h *harness) { delete(h.fs.Files, "/work/results/grants") },
		"grants の結果が 0 でない":      func(h *harness) { h.withResult("grants", "1\n") },
		"destroy-clean の結果が無い":   func(h *harness) { delete(h.fs.Files, "/work/results/"+replica.StepDestroyClean) },
		"destroy-clean の結果が読めない": func(h *harness) { h.withResult(replica.StepDestroyClean, "x") },
	} {
		t.Run(name+"なら、aws を起動せずに前提の欠けにする（空の一覧を数えない）", func(t *testing.T) {
			t.Parallel()

			h := ready(t)
			edit(h)

			_, err, _ := runStage(t, h, stageArgs("grants-retired"), grantsRetired((&fakeClock{}).clock()))
			require.ErrorIs(t, err, replica.ErrPrecondition)
			assert.Empty(t, h.aws.Calls)
		})
	}

	t.Run("続きの頁を示す空の一覧は、残っていないと数えず、判定できない", func(t *testing.T) {
		t.Parallel()

		h := ready(t, replicatest.Result{Out: `{"Grants":[],"NextMarker":"m"}`})

		out, err, _ := runStage(t, h, stageArgs("grants-retired"), grantsRetired((&fakeClock{}).clock()))
		require.ErrorIs(t, err, replica.ErrResponse)
		assert.NotContains(t, out, "✅")
	})

	t.Run("待つ間に一覧を読めなくなれば、判定できない", func(t *testing.T) {
		t.Parallel()

		h := ready(t, grantList(apiRepoARN), replicatest.Result{Out: "{}"})

		_, err, _ := runStage(t, h, stageArgs("grants-retired"), grantsRetired((&fakeClock{}).clock()))
		require.ErrorIs(t, err, replica.ErrResponse)
	})
}

func Test_listGrants(t *testing.T) {
	t.Parallel()

	r, err := readReplica(testRecord())
	require.NoError(t, err)

	t.Run("grant ごとの帰属と操作と retiring principal の有無を、応答の順で返す", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, map[string]replicatest.Result{grantsKey: {Out: `{"Grants":[` +
			`{"Operations":["Encrypt"],"RetiringPrincipal":"ecr.ap-northeast-1.amazonaws.com","Constraints":{"EncryptionContextSubset":{"aws:ecr:arn":"` + workerARN + `"}}},` +
			`{"Constraints":{"EncryptionContextSubset":{"aws:ecr:arn":"` + apiRepoARN + `"}}}]}`}})
		s, _ := newStage(t, h, stageArgs("grants"))

		got, err := listGrants(s, r)
		require.NoError(t, err)
		assert.Equal(t, []grant{{owner: workerARN, operations: []string{"Encrypt"}, retiring: true}, {owner: apiRepoARN}}, got)
	})

	t.Run("空の Operations と、空文字か欠けた RetiringPrincipal は、操作なし・欄なしで返す", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, map[string]replicatest.Result{grantsKey: {Out: `{"Grants":[` +
			`{"Operations":[],"RetiringPrincipal":"","Constraints":{"EncryptionContextSubset":{"aws:ecr:arn":"` + workerARN + `"}}},` +
			`{"Operations":[],"RetiringPrincipal":"p","Constraints":{"EncryptionContextSubset":{"aws:ecr:arn":"` + workerARN + `"}}},` +
			`{"Constraints":{"EncryptionContextSubset":{"aws:ecr:arn":"` + apiRepoARN + `"}}}]}`}})
		s, _ := newStage(t, h, stageArgs("grants"))

		got, err := listGrants(s, r)
		require.NoError(t, err)
		assert.Equal(t, []grant{{owner: workerARN, operations: []string{}}, {owner: workerARN, operations: []string{}, retiring: true}, {owner: apiRepoARN}}, got)
	})

	t.Run("完全に読めた空の一覧は、空で返す", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, map[string]replicatest.Result{grantsKey: {Out: `{"Grants":[],"Truncated":false}`}})
		s, _ := newStage(t, h, stageArgs("grants"))

		got, err := listGrants(s, r)
		require.NoError(t, err)
		assert.Empty(t, got)
	})

	for name, out := range map[string]string{
		"JSON でない":          "x",
		"Grants の欄が無い":      `{}`,
		"Grants が null":     `{"Grants":null}`,
		"Truncated が真":      `{"Grants":[],"Truncated":true}`,
		"NextMarker が在る":    `{"Grants":[],"NextMarker":"m"}`,
		"Truncated が真偽でない":  `{"Grants":[],"Truncated":"yes"}`,
		"Truncated が null":  `{"Grants":[],"Truncated":null}`,
		"NextMarker が null": `{"Grants":[],"NextMarker":null}`,
		"Constraints が無い":   `{"Grants":[{"GrantId":"g"}]}`,
		"帰属の key が無い":       `{"Grants":[{"Constraints":{"EncryptionContextSubset":{"aws:ecr:other":"x"}}}]}`,
		"帰属の値が空":            `{"Grants":[{"Constraints":{"EncryptionContextSubset":{"aws:ecr:arn":""}}}]}`,
	} {
		t.Run(name+"なら、判定できない", func(t *testing.T) {
			t.Parallel()

			h := newHarness(t, map[string]replicatest.Result{grantsKey: {Out: out}})
			s, _ := newStage(t, h, stageArgs("grants"))

			_, err := listGrants(s, r)
			require.ErrorIs(t, err, replica.ErrResponse)
		})
	}

	t.Run("要求が拒まれれば、拒否の欄を出して判定できない", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, map[string]replicatest.Result{grantsKey: implicitDeny("AccessDeniedException", "ListGrants", "kms:ListGrants")})
		s, out := newStage(t, h, stageArgs("grants"))

		_, err := listGrants(s, r)
		require.ErrorIs(t, err, replica.ErrResponse)
		assert.Contains(t, out.String(), "action=kms:ListGrants")
		assertPublic(t, out.String())
	})

	t.Run("aws を起動できなければ、その error を返す", func(t *testing.T) {
		t.Parallel()

		h := newHarness(t, map[string]replicatest.Result{grantsKey: {Err: replica.ErrPrecondition}})
		s, _ := newStage(t, h, stageArgs("grants"))

		_, err := listGrants(s, r)
		require.ErrorIs(t, err, replica.ErrPrecondition)
	})
}

func Test_passed(t *testing.T) {
	t.Parallel()

	for name, c := range map[string]struct {
		result string
		want   bool
	}{
		"0":          {"0\n", true},
		"前後の空白つきの 0": {" 0 \n", true},
		"1":          {"1\n", false},
		"2":          {"2", false},
		"整数でない":      {"ok", false},
	} {
		t.Run("結果が "+name+" なら "+map[bool]string{true: "通った", false: "通っていない"}[c.want], func(t *testing.T) {
			t.Parallel()

			h := newHarness(t, nil).withResult("grants", c.result)
			s, _ := newStage(t, h, stageArgs("grants-retired"))

			assert.Equal(t, c.want, passed(s, "grants"))
		})
	}

	t.Run("結果が無ければ、通っていない", func(t *testing.T) {
		t.Parallel()

		s, _ := newStage(t, newHarness(t, nil), stageArgs("grants-retired"))

		assert.False(t, passed(s, "grants"))
	})
}

func Test_reportRemaining(t *testing.T) {
	t.Parallel()

	t.Run("操作を名前の順に、grant の件数とともに出し、retiring principal を持つ grant を数える", func(t *testing.T) {
		t.Parallel()

		s, out := newStage(t, newHarness(t, nil), stageArgs("grants-retired"))

		reportRemaining(s, []grant{
			{owner: apiRepoARN, operations: []string{"RetireGrant", "Decrypt"}, retiring: true},
			{owner: apiRepoARN, operations: []string{"RetireGrant"}, retiring: true},
			{owner: apiRepoARN, operations: []string{}},
		})

		assert.Equal(t, "残った grant が許す操作\n診断: operation=Decrypt; count=1\n"+
			"残った grant が許す操作\n診断: operation=RetireGrant; count=2\n"+
			"残った grant のうち、retiring principal の欄を持つもの\n診断: count=2\n", out.String())
	})

	t.Run("語彙に無い操作の名前は出さず、その件数だけを出す", func(t *testing.T) {
		t.Parallel()

		s, out := newStage(t, newHarness(t, nil), stageArgs("grants-retired"))

		reportRemaining(s, []grant{{owner: workerARN, operations: []string{"Decrypt", "itir123x", ""}}})

		assert.Equal(t, "残った grant が許す操作\n診断: operation=Decrypt; count=1\n"+
			"残った grant の操作のうち、語彙に無いもの\n診断: masked=2\n"+
			"残った grant のうち、retiring principal の欄を持つもの\n診断: count=0\n", out.String())
		assert.NotContains(t, out.String(), "itir123x")
	})

	t.Run("操作を持たない grant だけなら、retiring principal の件数の行だけを出す", func(t *testing.T) {
		t.Parallel()

		s, out := newStage(t, newHarness(t, nil), stageArgs("grants-retired"))

		reportRemaining(s, []grant{{owner: workerARN}})

		assert.Equal(t, "残った grant のうち、retiring principal の欄を持つもの\n診断: count=0\n", out.String())
	})
}
