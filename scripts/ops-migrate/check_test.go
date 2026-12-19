package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"terraform-aws-boilerplate/scripts/lib/xerrors"
)

func okRule(id string, match ...string) rule {
	return rule{ID: id, Match: match, Action: actionAllow, Reason: "r"}
}

func errsOf(fs []finding) []error {
	out := make([]error, 0, len(fs))
	for _, f := range fs {
		out = append(out, f.err)
	}

	return out
}

func requireOnly(t *testing.T, fs []finding, ruleID string, want error) {
	t.Helper()

	require.Len(t, fs, 1, "%v", errsOf(fs))
	assert.Equal(t, ruleID, fs[0].rule)
	require.ErrorIs(t, fs[0].err, want)
}

func Test_runCheck(t *testing.T) {
	t.Parallel()

	t.Run("canary の後に本検査を行い、通れば件数を出す", func(t *testing.T) {
		t.Parallel()

		dir, name := writeControl(t, soundControl)
		var out bytes.Buffer
		require.NoError(t, runCheck(dir, name, &out, testNow, builtinCanary))
		assert.Equal(t, "✅ canary: 落ちるべき制御ファイルをすべて落としました\n✅ control.json: ルール 1 件を検査しました\n", out.String())
	})

	t.Run("改行を含む path は、通ったときの出力でもエスケープして1行に出す", func(t *testing.T) {
		t.Parallel()

		dir := t.TempDir()
		name := "a\n::error::x.json"
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(soundControl), 0o600))
		var out bytes.Buffer
		require.NoError(t, runCheck(dir, name, &out, testNow, builtinCanary))
		assert.Contains(t, out.String(), `✅ a\n::error::x.json: ルール 1 件を検査しました`)
		for _, line := range strings.Split(out.String(), "\n") {
			assert.False(t, strings.HasPrefix(line, "::error::"), "workflow command の行を出さない: %q", line)
		}
	})

	t.Run("絶対の path はそのまま読む", func(t *testing.T) {
		t.Parallel()

		dir, name := writeControl(t, soundControl)
		require.NoError(t, runCheck(t.TempDir(), filepath.Join(dir, name), &bytes.Buffer{}, testNow, builtinCanary))
	})

	t.Run("違反を1行ずつ出し、errViolation", func(t *testing.T) {
		t.Parallel()

		dir, name := writeControl(t, `{"version":1,"rules":[
			{"id":"a","match":["kms","describe-key","--key-id","*"],"action":"allow","reason":" "},
			{"id":"c","match":["kms","describe-key","**"],"action":"count","reason":"r"}]}`)
		var out bytes.Buffer
		err := runCheck(dir, name, &out, testNow, builtinCanary)
		require.ErrorIs(t, err, errViolation)
		assert.Contains(t, err.Error(), "control.json: 1 件")
		assert.Contains(t, out.String(), "❌ \"a\": "+errReason.Error()+"\n")
		assert.Contains(t, out.String(), "⚠️ \"c\": "+errCountTail.Error()+"\n")
	})

	t.Run("入力に由来する改行は、エスケープして1行に出す", func(t *testing.T) {
		t.Parallel()

		dir, name := writeControl(t, `{"version":1,"rules":[
			{"id":"a\n::error::x","match":["kms","describe-key","--key-id","*"],"action":"allow","reason":"r"}]}`)
		var out bytes.Buffer
		require.ErrorIs(t, runCheck(dir, name, &out, testNow, builtinCanary), errViolation)
		assert.Contains(t, out.String(), `❌ "a\n::error::x": `)
		for _, line := range strings.Split(out.String(), "\n") {
			assert.False(t, strings.HasPrefix(line, "::error::"), "workflow command の行を出さない: %q", line)
		}
	})

	t.Run("警告だけなら通る", func(t *testing.T) {
		t.Parallel()

		dir, name := writeControl(t, `{"version":1,"rules":[{"id":"c","match":["kms","describe-key","**"],"action":"count","reason":"r"}]}`)
		var out bytes.Buffer
		require.NoError(t, runCheck(dir, name, &out, testNow, builtinCanary))
		assert.Contains(t, out.String(), `⚠️ "c": `)
	})

	t.Run("ルール0件は errNoRules", func(t *testing.T) {
		t.Parallel()

		dir, name := writeControl(t, `{"version":1,"rules":[]}`)
		require.ErrorIs(t, runCheck(dir, name, &bytes.Buffer{}, testNow, builtinCanary), errNoRules)
	})

	t.Run("読めないファイルは errRead", func(t *testing.T) {
		t.Parallel()

		require.ErrorIs(t, runCheck(t.TempDir(), "none.json", &bytes.Buffer{}, testNow, builtinCanary), errRead)
	})

	t.Run("解釈できないファイルは errShape", func(t *testing.T) {
		t.Parallel()

		dir, name := writeControl(t, `{"version":1,"rules":[`)
		require.ErrorIs(t, runCheck(dir, name, &bytes.Buffer{}, testNow, builtinCanary), errShape)
	})

	t.Run("canary が落ちなければ、本検査の対象を読まずに errCanary", func(t *testing.T) {
		t.Parallel()

		passing := builtinCanary
		passing.doc = soundControl
		dir := t.TempDir()
		var out bytes.Buffer
		require.ErrorIs(t, runCheck(dir, "none.json", &out, testNow, passing), errCanary)
		assert.Empty(t, out.String())
		_, err := os.Stat(filepath.Join(dir, "none.json"))
		require.ErrorIs(t, err, os.ErrNotExist)
	})

	t.Run("canary が落ちなければ、読めば落ちる制御ファイル（解釈できない・ディレクトリ）でも errCanary", func(t *testing.T) {
		t.Parallel()

		passing := builtinCanary
		passing.doc = soundControl
		dir, name := writeControl(t, `{"version":1,"rules":[`)
		require.ErrorIs(t, runCheck(dir, name, &bytes.Buffer{}, testNow, passing), errCanary)
		require.ErrorIs(t, runCheck(dir, ".", &bytes.Buffer{}, testNow, passing), errCanary, "ディレクトリは読めば errRead")
	})
}

func Test_canary_run(t *testing.T) {
	t.Parallel()

	t.Run("組み込みの canary は落ちるべき入力をすべて落とす", func(t *testing.T) {
		t.Parallel()

		require.NoError(t, builtinCanary.run(testNow))
	})

	t.Run("組み込みの canary の文書は、期待する違反の種類をすべて挙げる", func(t *testing.T) {
		t.Parallel()

		c, err := decodeControl([]byte(builtinCanary.doc))
		require.NoError(t, err)
		fs, _, err := checkControl(c, testNow)
		require.NoError(t, err)
		joined := xerrors.Join(errsOf(fs)...)
		for _, want := range []error{errShape, errReason, errExpired, errRegexp, errMatchForm, errBuiltin, errPhase, errOverlap, errDeadRule, errMergeApprove} {
			require.ErrorIs(t, joined, want)
		}
	})

	t.Run("組み込みの canary の一覧は、期待する入力と違反の種類を持つ", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, []string{
			`{"version":1,"version":1,"rules":[]}`,
			`{"version":1,"rules":[{"id":"a","id":"b","match":["kms","describe-key"],"action":"deny","reason":"r"}]}`,
			`{"version":1,"rules":[],"extra":true}`,
			`{"version":1,"rules":[{"id":"a","match":["kms","describe-key"],"action":"deny"}]}`,
			`{"version":1,"rules":[`,
		}, builtinCanary.decode)
		assert.Equal(t, `{"version":1,"rules":[]}`, builtinCanary.empty)
		assert.Equal(t, []error{errShape, errReason, errExpired, errRegexp, errMatchForm, errBuiltin, errPhase, errOverlap, errDeadRule, errMergeApprove}, builtinCanary.want)
	})

	for name, mutate := range map[string]func(*canary){
		"読みの文書の先頭は拒まれ、2つ目が読めてしまう": func(c *canary) {
			c.decode = []string{builtinCanary.decode[0], `{"version":1,"rules":[]}`}
		},
		"検査の文書が、先頭の違反の種類は挙げ、2つ目を挙げない": func(c *canary) {
			c.doc = `{"version":1,"rules":[{"id":"a","match":["kms","describe-key","--key-id","*"],"action":"allow","reason":" "}]}`
			c.want = []error{errReason, errDeadRule}
		},
		"読みが拒むべき文書を読めてしまう":  func(c *canary) { c.decode = []string{`{"version":1,"rules":[]}`} },
		"0件の文書が読めない":        func(c *canary) { c.empty = `{` },
		"0件の文書に0件でないルールが在る": func(c *canary) { c.empty = soundControl },
		"検査の文書が読めない":        func(c *canary) { c.doc = `{` },
		"検査の文書が0件":          func(c *canary) { c.doc = `{"version":1,"rules":[]}` },
		"検査の文書が違反を挙げない":     func(c *canary) { c.doc = soundControl },
	} {
		t.Run(name+"なら errCanary", func(t *testing.T) {
			t.Parallel()

			c := builtinCanary
			mutate(&c)
			require.ErrorIs(t, c.run(testNow), errCanary)
		})
	}
}

func Test_checkControl(t *testing.T) {
	t.Parallel()

	t.Run("違反の無い制御ファイルは何も挙げない", func(t *testing.T) {
		t.Parallel()

		fs, ws, err := checkControl(control{Version: 1, Rules: []rule{okRule("a", "kms", "describe-key", "--key-id", "*")}}, testNow)
		require.NoError(t, err)
		assert.Empty(t, fs)
		assert.Empty(t, ws)
	})

	t.Run("ルール0件は errNoRules", func(t *testing.T) {
		t.Parallel()

		_, _, err := checkControl(control{Version: 1}, testNow)
		require.ErrorIs(t, err, errNoRules)
	})

	t.Run("version が 1 でなければ errShape", func(t *testing.T) {
		t.Parallel()

		fs, _, err := checkControl(control{Version: 2, Rules: []rule{okRule("a", "kms", "describe-key")}}, testNow)
		require.NoError(t, err)
		requireOnly(t, fs, "version", errShape)
	})

	t.Run("id の重複は errShape", func(t *testing.T) {
		t.Parallel()

		fs, _, err := checkControl(control{Version: 1, Rules: []rule{
			okRule("a", "kms", "describe-key", "--key-id", "*"),
			okRule("a", "sns", "get-topic-attributes", "--topic-arn", "*"),
		}}, testNow)
		require.NoError(t, err)
		requireOnly(t, fs, "a", errShape)
	})

	t.Run("違反のあるルールは順序の検査に入れない", func(t *testing.T) {
		t.Parallel()

		bad := okRule("wide", "kms", "describe-key", "--key-id", "*")
		bad.Reason = ""
		fs, _, err := checkControl(control{Version: 1, Rules: []rule{bad, okRule("narrow", "kms", "describe-key", "--key-id", "k")}}, testNow)
		require.NoError(t, err)
		requireOnly(t, fs, "wide", errReason)
	})

	t.Run("順序の検査の違反と警告を返す", func(t *testing.T) {
		t.Parallel()

		fs, ws, err := checkControl(control{Version: 1, Rules: []rule{
			{ID: "c", Match: []string{"sns", "get-topic-attributes", "**"}, Action: actionCount, Reason: "r", Phase: phaseApply},
			okRule("wide", "kms", "describe-key", "--key-id", "*"),
			okRule("narrow", "kms", "describe-key", "--key-id", "k"),
		}}, testNow)
		require.NoError(t, err)
		requireOnly(t, fs, "narrow", errDeadRule)
		requireOnly(t, ws, "c", errCountTail)
	})

	devAllow := rule{ID: "del-dev", Match: []string{"sns", "delete-topic", "--topic-arn", "*"}, Action: actionAllow, Phase: phaseApply, Reason: "r", Env: []string{"dev"}}
	approveIn := func(env ...string) rule {
		return rule{ID: "del", Match: []string{"sns", "delete-topic", "--topic-arn", "*"}, Action: actionApprove, Phase: phaseApply, Reason: "r", Env: env}
	}

	t.Run("dev に限った allow と、承認者を持つ env に限った approve の、env を交差させない組は通る", func(t *testing.T) {
		t.Parallel()

		fs, ws, err := checkControl(control{Version: 1, Rules: []rule{devAllow, approveIn("stg", "prd")}}, testNow)
		require.NoError(t, err)
		assert.Empty(t, fs)
		assert.Empty(t, ws)
	})

	for name, b := range map[string]rule{
		"env を限らない approve":         approveIn(),
		"env が dev と stg の approve": approveIn("dev", "stg"),
	} {
		t.Run("dev に限った allow の下の、"+name+"は、重なりの検査で errOverlap", func(t *testing.T) {
			t.Parallel()

			fs, _, err := checkControl(control{Version: 1, Rules: []rule{devAllow, b}}, testNow)
			require.NoError(t, err)
			requireOnly(t, fs, "del", errOverlap)
		})
	}

	t.Run("dev だけに限った approve は、ルールの検査で errMergeApprove", func(t *testing.T) {
		t.Parallel()

		fs, _, err := checkControl(control{Version: 1, Rules: []rule{approveIn("dev")}}, testNow)
		require.NoError(t, err)
		requireOnly(t, fs, "del", errMergeApprove)
	})
}

func Test_checkRule(t *testing.T) {
	t.Parallel()

	t.Run("項目の揃ったルールは何も挙げない", func(t *testing.T) {
		t.Parallel()

		r := rule{ID: "del-1", Match: []string{"sns", "delete-topic", "--topic-arn", "*"}, Action: actionApprove, Reason: "r",
			Phase: phaseApply, Env: []string{"stg", "dev"}, Expires: "2026-12-15T00:00:01Z"}
		assert.Empty(t, checkRule(r, testNow))
	})

	for name, c := range map[string]struct {
		mutate func(*rule)
		want   error
	}{
		"id の大文字":             {func(r *rule) { r.ID = "Read" }, errShape},
		"id の先頭のハイフン":         {func(r *rule) { r.ID = "-read" }, errShape},
		"空の id":               {func(r *rule) { r.ID = "" }, errShape},
		"知らない action":         {func(r *rule) { r.Action = "permit" }, errShape},
		"知らない phase":          {func(r *rule) { r.Phase = "verify" }, errShape},
		"空の配列の env":           {func(r *rule) { r.Env = []string{} }, errShape},
		"形の外れた env の名前":       {func(r *rule) { r.Env = []string{"Dev"} }, errShape},
		"Z で終わらない expires":    {func(r *rule) { r.Expires = "2027-01-01T00:00:00+09:00" }, errShape},
		"小数の秒の expires":       {func(r *rule) { r.Expires = "2027-01-01T00:00:00.5Z" }, errShape},
		"その瞬間の expires（含まない）": {func(r *rule) { r.Expires = "2026-12-15T00:00:00Z" }, errExpired},
		"過去の expires":         {func(r *rule) { r.Expires = "2000-01-01T00:00:00Z" }, errExpired},
		"空の reason":           {func(r *rule) { r.Reason = "" }, errReason},
		"空白だけの reason":        {func(r *rule) { r.Reason = " \t　" }, errReason},
		"match の形":            {func(r *rule) { r.Match = []string{"kms"} }, errMatchForm},
		"env を dev だけに限った approve": {func(r *rule) {
			r.Match, r.Action, r.Phase, r.Env = []string{"sns", "delete-topic", "--topic-arn", "*"}, actionApprove, phaseApply, []string{"dev"}
		}, errMergeApprove},
		"env を dev だけに限った approve（重複）": {func(r *rule) {
			r.Match, r.Action, r.Phase, r.Env = []string{"sns", "delete-topic", "--topic-arn", "*"}, actionApprove, phaseApply, []string{"dev", "dev"}
		}, errMergeApprove},
	} {
		t.Run(name+"を挙げる", func(t *testing.T) {
			t.Parallel()

			r := okRule("read", "kms", "describe-key", "--key-id", "*")
			c.mutate(&r)
			requireOnly(t, checkRule(r, testNow), r.ID, c.want)
		})
	}

	for name, r := range map[string]rule{
		"env を限らない approve":            {ID: "a", Match: []string{"sns", "delete-topic", "--topic-arn", "*"}, Action: actionApprove, Phase: phaseApply, Reason: "r"},
		"env を承認者を持つ env に限った approve": {ID: "a", Match: []string{"sns", "delete-topic", "--topic-arn", "*"}, Action: actionApprove, Phase: phaseApply, Reason: "r", Env: []string{"stg", "prd"}},
		"env を dev だけに限った allow":       {ID: "a", Match: []string{"sns", "delete-topic", "--topic-arn", "*"}, Action: actionAllow, Phase: phaseApply, Reason: "r", Env: []string{"dev"}},
		"env を dev だけに限った deny":        {ID: "a", Match: []string{"sns", "delete-topic", "**"}, Action: actionDeny, Reason: "r", Env: []string{"dev"}},
	} {
		t.Run(name+"は、デプロイブランチの merge を承認とする env の検査で挙げない", func(t *testing.T) {
			t.Parallel()

			assert.Empty(t, checkRule(r, testNow))
		})
	}
}

func Test_checkMatch(t *testing.T) {
	t.Parallel()

	for name, r := range map[string]rule{
		"allow の literal と *":             okRule("a", "kms", "describe-key", "--key-id", "*"),
		"allow の re:":                     okRule("a", "kms", "describe-key", "--key-id", "re:[0-9a-f-]{36}"),
		"deny の先頭2要素の re: と末尾の **":        {ID: "d", Match: []string{"re:organizations", "re:(create|delete)-.*", "**"}, Action: actionDeny},
		"count の途中の **":                   {ID: "c", Match: []string{"kms", "describe-key", "**", "--key-id", "*"}, Action: actionCount},
		"組み込みの拒否に当たらない deny":              {ID: "d", Match: []string{"kms", "schedule-key-deletion", "**"}, Action: actionDeny},
		"phase: apply を明示した書き込みの allow":   {ID: "a", Match: []string{"sns", "delete-topic", "--topic-arn", "*"}, Action: actionAllow, Phase: phaseApply},
		"phase: apply を明示した書き込みの approve": {ID: "a", Match: []string{"kms", "delete-alias", "--alias-name", "*"}, Action: actionApprove, Phase: phaseApply},
		"phase を省いた読み取りの allow":           okRule("a", "sns", "get-topic-attributes", "--topic-arn", "*"),
		"phase を省いた書き込みの deny":            {ID: "d", Match: []string{"sns", "delete-topic", "**"}, Action: actionDeny},
	} {
		t.Run(name+"は通る", func(t *testing.T) {
			t.Parallel()

			assert.Empty(t, checkMatch(r))
		})
	}

	for name, c := range map[string]struct {
		r    rule
		want error
	}{
		"1要素だけの match":               {okRule("a", "kms"), errMatchForm},
		"空の match":                   {okRule("a"), errMatchForm},
		"解釈できない re:":                 {okRule("a", "kms", "describe-key", "--key-id", "re:("), errRegexp},
		"先頭の *":                      {okRule("a", "*", "describe-key"), errMatchForm},
		"2番目の re:（deny でない）":         {okRule("a", "kms", "re:describe-.*"), errMatchForm},
		"2番目の **（deny）":              {rule{ID: "d", Match: []string{"kms", "**"}, Action: actionDeny}, errMatchForm},
		"allow の **":                 {okRule("a", "kms", "describe-key", "**"), errMatchForm},
		"approve の **":               {rule{ID: "a", Match: []string{"sns", "delete-topic", "**"}, Action: actionApprove}, errMatchForm},
		"** で終わらない deny":             {rule{ID: "d", Match: []string{"kms", "schedule-key-deletion", "--key-id", "*"}, Action: actionDeny}, errMatchForm},
		"組み込みの拒否の操作":                 {okRule("a", "lambda", "invoke", "--function-name", "*"), errBuiltin},
		"組み込みの拒否の操作を名指す deny":        {rule{ID: "d", Match: []string{"ssm", "send-command", "**"}, Action: actionDeny}, errBuiltin},
		"サービスの位置の aws":               {okRule("a", "aws", "kms"), errBuiltin},
		"引数の外への道の option":            {okRule("a", "kms", "describe-key", "--profile", "*"), errBuiltin},
		"値の fileb://":                {okRule("a", "kms", "describe-key", "--key-id", "fileb://k"), errBuiltin},
		"ASCII でない literal":          {okRule("a", "kms", "describe-key", "--key-id", "ｋ"), errBuiltin},
		"phase を省いた書き込みの allow":      {okRule("a", "sns", "delete-topic", "--topic-arn", "*"), errPhase},
		"phase: plan の書き込みの approve": {rule{ID: "a", Match: []string{"kms", "schedule-key-deletion", "--key-id", "*"}, Action: actionApprove, Phase: phasePlan}, errPhase},
		"phase を省いた、読み取りの一覧に無い操作の allow": {okRule("a", "ssm", "get-parameter", "--name", "*"), errPhase},
	} {
		t.Run(name+"を挙げる", func(t *testing.T) {
			t.Parallel()

			fs := checkMatch(c.r)
			require.ErrorIs(t, xerrors.Join(errsOf(fs)...), c.want)
		})
	}
}

func Test_parseExpires(t *testing.T) {
	t.Parallel()

	t.Run("Z で終わる秒までの RFC 3339 を読む", func(t *testing.T) {
		t.Parallel()

		got, err := parseExpires("2027-02-28T23:59:59Z")
		require.NoError(t, err)
		assert.Equal(t, time.Date(2027, 2, 28, 23, 59, 59, 0, time.UTC), got)
	})

	for name, s := range map[string]string{
		"空":       "",
		"日付だけ":    "2027-01-01",
		"時差つき":    "2027-01-01T00:00:00+00:00",
		"小文字の z":  "2027-01-01T00:00:00z",
		"存在しない日":  "2027-02-30T00:00:00Z",
		"存在しない時刻": "2027-01-01T25:00:00Z",
	} {
		t.Run(name+"は errShape", func(t *testing.T) {
			t.Parallel()

			_, err := parseExpires(s)
			require.ErrorIs(t, err, errShape)
		})
	}
}

func Test_checkOrder(t *testing.T) {
	t.Parallel()

	approve := func(id string, match ...string) rule {
		return rule{ID: id, Match: match, Action: actionApprove, Reason: "r"}
	}

	t.Run("上の終端のルールに覆われるルールは死んだルール", func(t *testing.T) {
		t.Parallel()

		fs, _ := checkOrder(compiled(t,
			rule{ID: "deny-kms", Match: []string{"kms", "re:schedule-.*", "**"}, Action: actionDeny, Reason: "r"},
			okRule("sched", "kms", "schedule-key-deletion", "--key-id", "*"),
		))
		requireOnly(t, fs, "sched", errDeadRule)
		assert.Contains(t, fs[0].err.Error(), "deny-kms")
	})

	t.Run("上の count は下のルールを殺さない", func(t *testing.T) {
		t.Parallel()

		fs, _ := checkOrder(compiled(t,
			rule{ID: "count-kms", Match: []string{"kms", "describe-key", "**"}, Action: actionCount, Reason: "r"},
			okRule("read", "kms", "describe-key", "--key-id", "*"),
		))
		assert.Empty(t, fs)
	})

	t.Run("re: どうしの包含は判定せず、挙げない", func(t *testing.T) {
		t.Parallel()

		fs, ws := checkOrder(compiled(t,
			okRule("wide", "kms", "describe-key", "--key-id", "re:.*"),
			okRule("narrow", "kms", "describe-key", "--key-id", "re:k[0-9]"),
		))
		assert.Empty(t, fs)
		assert.Empty(t, ws)
	})

	t.Run("上の allow と下の approve の部分的な重なりを、反例の argv つきで挙げる", func(t *testing.T) {
		t.Parallel()

		fs, _ := checkOrder(compiled(t,
			okRule("any-key", "kms", "schedule-key-deletion", "--key-id", "*", "--pending-window-in-days", "7"),
			approve("one-key", "kms", "schedule-key-deletion", "--key-id", "k", "--pending-window-in-days", "*"),
		))
		requireOnly(t, fs, "one-key", errOverlap)
		assert.Contains(t, fs[0].err.Error(), `["kms","schedule-key-deletion","--key-id","k","--pending-window-in-days","7"]`)
	})

	t.Run("重ならない allow と approve は挙げない", func(t *testing.T) {
		t.Parallel()

		fs, ws := checkOrder(compiled(t,
			okRule("read", "sns", "get-topic-attributes", "--topic-arn", "*"),
			approve("del", "sns", "delete-topic", "--topic-arn", "*"),
		))
		assert.Empty(t, fs)
		assert.Empty(t, ws)
	})

	t.Run("範囲の交わらない allow と approve は挙げない", func(t *testing.T) {
		t.Parallel()

		a := okRule("any-key", "kms", "schedule-key-deletion", "--key-id", "*", "--pending-window-in-days", "7")
		a.Env = []string{"dev"}
		b := approve("one-key", "kms", "schedule-key-deletion", "--key-id", "k", "--pending-window-in-days", "*")
		b.Env = []string{"prd"}
		fs, _ := checkOrder(compiled(t, a, b))
		assert.Empty(t, fs)
	})

	t.Run("re: と * の重ならないことを示せなければ違反にする", func(t *testing.T) {
		t.Parallel()

		fs, ws := checkOrder(compiled(t,
			okRule("re-key", "kms", "schedule-key-deletion", "--key-id", "re:k.*", "--pending-window-in-days", "7"),
			approve("any", "kms", "schedule-key-deletion", "--key-id", "*", "--pending-window-in-days", "*"),
		))
		requireOnly(t, fs, "any", errOverlap)
		assert.Contains(t, fs[0].err.Error(), "重ならないことを示せません")
		assert.Empty(t, ws)
	})

	t.Run("re: どうしの allow と approve は、重ならないことを示せず違反にする", func(t *testing.T) {
		t.Parallel()

		a := okRule("team-ab", "kms", "delete-alias", "--alias-name", "re:alias/team-[ab]")
		a.Phase = phaseApply
		b := approve("team-bc", "kms", "delete-alias", "--alias-name", "re:alias/team-[bc]")
		b.Phase = phaseApply
		fs, _ := checkOrder(compiled(t, a, b))
		requireOnly(t, fs, "team-bc", errOverlap)
	})

	t.Run("literal に当たらない re: の allow と approve は、重ならないと示せて挙げない", func(t *testing.T) {
		t.Parallel()

		a := okRule("team-ab", "kms", "delete-alias", "--alias-name", "re:alias/team-[ab]")
		a.Phase = phaseApply
		b := approve("team-c", "kms", "delete-alias", "--alias-name", "alias/team-c")
		b.Phase = phaseApply
		fs, ws := checkOrder(compiled(t, a, b))
		assert.Empty(t, fs)
		assert.Empty(t, ws)
	})

	t.Run("phase の違う allow と approve は挙げない", func(t *testing.T) {
		t.Parallel()

		b := approve("del", "sns", "delete-topic", "--topic-arn", "*")
		b.Phase = phaseApply
		fs, _ := checkOrder(compiled(t, okRule("del-plan", "sns", "delete-topic", "--topic-arn", "*"), b))
		assert.Empty(t, fs)
	})

	t.Run("env の違う上のルールの和に覆われるルールは死んだルール", func(t *testing.T) {
		t.Parallel()

		dev := okRule("dev", "kms", "describe-key", "--key-id", "*")
		dev.Env = []string{"dev"}
		stg := rule{ID: "stg", Match: []string{"kms", "describe-key", "**"}, Action: actionDeny, Reason: "r", Env: []string{"stg"}}
		both := okRule("both", "kms", "describe-key", "--key-id", "k")
		both.Env = []string{"dev", "stg"}
		fs, _ := checkOrder(compiled(t, dev, stg, both))
		requireOnly(t, fs, "both", errDeadRule)
		assert.Contains(t, fs[0].err.Error(), `["dev" "stg"]`)
	})

	t.Run("上のルールの env の和が下の env を覆わなければ挙げない", func(t *testing.T) {
		t.Parallel()

		dev := okRule("dev", "kms", "describe-key", "--key-id", "*")
		dev.Env = []string{"dev"}
		both := okRule("both", "kms", "describe-key", "--key-id", "k")
		both.Env = []string{"dev", "prd"}
		fs, _ := checkOrder(compiled(t, dev, both))
		assert.Empty(t, fs)
	})

	t.Run("同じ re: の字面のルールの重複は死んだルール", func(t *testing.T) {
		t.Parallel()

		fs, _ := checkOrder(compiled(t,
			okRule("first", "kms", "describe-key", "--key-id", "re:k[0-9]"),
			okRule("second", "kms", "describe-key", "--key-id", "re:k[0-9]"),
		))
		requireOnly(t, fs, "second", errDeadRule)
	})

	t.Run("後に argv の範囲の重なりうる終端のルールが無い count は、別の操作の終端が在っても警告", func(t *testing.T) {
		t.Parallel()

		_, ws := checkOrder(compiled(t,
			rule{ID: "count-kms", Match: []string{"kms", "describe-key", "**"}, Action: actionCount, Reason: "r"},
			okRule("read-topic", "sns", "get-topic-attributes", "--topic-arn", "*"),
		))
		requireOnly(t, ws, "count-kms", errCountTail)
	})

	t.Run("後に同じ範囲の終端のルールを持たない count は警告", func(t *testing.T) {
		t.Parallel()

		apply := okRule("apply-read", "kms", "describe-key", "--key-id", "*")
		apply.Phase = phaseApply
		_, ws := checkOrder(compiled(t,
			rule{ID: "count-kms", Match: []string{"kms", "describe-key", "**"}, Action: actionCount, Reason: "r"},
			apply,
		))
		requireOnly(t, ws, "count-kms", errCountTail)
	})

	t.Run("重なる count が2つだけなら、後ろの count を終端とみなさず両方を警告", func(t *testing.T) {
		t.Parallel()

		_, ws := checkOrder(compiled(t,
			rule{ID: "count-1", Match: []string{"kms", "describe-key", "**"}, Action: actionCount, Reason: "r"},
			rule{ID: "count-2", Match: []string{"kms", "describe-key", "**"}, Action: actionCount, Reason: "r"},
		))
		require.Len(t, ws, 2)
		assert.Equal(t, []string{"count-1", "count-2"}, []string{ws[0].rule, ws[1].rule})
		require.ErrorIs(t, ws[0].err, errCountTail)
		require.ErrorIs(t, ws[1].err, errCountTail)
	})

	t.Run("後に同じ範囲の終端のルールを持つ count は警告しない", func(t *testing.T) {
		t.Parallel()

		_, ws := checkOrder(compiled(t,
			rule{ID: "count-kms", Match: []string{"kms", "describe-key", "**"}, Action: actionCount, Reason: "r"},
			okRule("read", "kms", "describe-key", "--key-id", "*"),
		))
		assert.Empty(t, ws)
	})
}

func Test_scopeCovers(t *testing.T) {
	t.Parallel()

	for name, c := range map[string]struct {
		a, b rule
		want bool
	}{
		"範囲の項目を省いたルールどうし": {rule{}, rule{}, true},
		"phase が違う": {rule{}, rule{Phase: phaseApply}, false},
		"env は見ない（呼び手が和で扱う）":      {rule{Env: []string{"dev"}}, rule{Env: []string{"stg"}}, true},
		"expires を持つ上は、省いた下を覆わない": {rule{Expires: "2027-01-01T00:00:00Z"}, rule{}, false},
		"上の expires が下と同じなら覆う":    {rule{Expires: "2027-01-01T00:00:00Z"}, rule{Expires: "2027-01-01T00:00:00Z"}, true},
		"上の expires が下より前なら覆わない":  {rule{Expires: "2027-01-01T00:00:00Z"}, rule{Expires: "2027-01-01T00:00:01Z"}, false},
		"expires を省いた上は、持つ下を覆う":   {rule{}, rule{Expires: "2027-01-01T00:00:00Z"}, true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			c.a.ID, c.a.Match = "a", []string{"kms", "x"}
			c.b.ID, c.b.Match = "b", []string{"kms", "x"}
			rs := compiled(t, c.a, c.b)
			assert.Equal(t, c.want, scopeCovers(rs[0], rs[1]))
		})
	}
}

func Test_scopeIntersects(t *testing.T) {
	t.Parallel()

	for name, c := range map[string]struct {
		a, b rule
		want bool
	}{
		"範囲の項目を省いたルールどうし": {rule{}, rule{}, true},
		"phase が違う":   {rule{Phase: phaseApply}, rule{}, false},
		"片方が env を省く": {rule{}, rule{Env: []string{"dev"}}, true},
		"env の共通が在る":  {rule{Env: []string{"dev", "stg"}}, rule{Env: []string{"stg", "prd"}}, true},
		"env の共通が無い":  {rule{Env: []string{"dev"}}, rule{Env: []string{"prd"}}, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			c.a.ID, c.a.Match = "a", []string{"kms", "x"}
			c.b.ID, c.b.Match = "b", []string{"kms", "x"}
			rs := compiled(t, c.a, c.b)
			assert.Equal(t, c.want, scopeIntersects(rs[0], rs[1]))
		})
	}
}

func Test_covers(t *testing.T) {
	t.Parallel()

	for name, c := range map[string]struct {
		a, b []string
		want bool
	}{
		"同じ literal":               {[]string{"kms", "x"}, []string{"kms", "x"}, true},
		"長さが違う":                    {[]string{"kms", "x"}, []string{"kms", "x", "y"}, false},
		"* は literal を覆う":          {[]string{"kms", "*"}, []string{"kms", "x"}, true},
		"末尾の ** は残りすべてを覆う":         {[]string{"kms", "**"}, []string{"kms", "x", "*", "**"}, true},
		"** は0要素も覆う":               {[]string{"kms", "x", "**"}, []string{"kms", "x"}, true},
		"中の ** は後ろの literal までを覆う": {[]string{"kms", "**", "y"}, []string{"kms", "x", "z", "y"}, true},
		"* は下の ** を覆わない":           {[]string{"kms", "*"}, []string{"kms", "**"}, false},
		"空は空だけを覆う":                 {nil, nil, true},
		"空は空でないものを覆わない":            {nil, []string{"kms"}, false},
		"空でないものは空を覆わない":            {[]string{"kms"}, nil, false},
		"re: は当たる literal を覆う":     {[]string{"kms", "re:x|y"}, []string{"kms", "y"}, true},
		"re: は当たらない literal を覆わない": {[]string{"kms", "re:x|y"}, []string{"kms", "z"}, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, c.want, covers(elems(t, c.a...), elems(t, c.b...)))
		})
	}
}

func Test_elemCovers(t *testing.T) {
	t.Parallel()

	one := func(s string) elem { return elems(t, "kms", s)[1] }
	for name, c := range map[string]struct {
		a, b string
		want bool
	}{
		"* は literal を覆う":           {"*", "x", true},
		"* は re: を覆う":               {"*", "re:x", true},
		"* は * を覆う":                 {"*", "*", true},
		"* は ** を覆わない":              {"*", "**", false},
		"literal は同じ literal を覆う":   {"x", "x", true},
		"literal は違う literal を覆わない": {"x", "y", false},
		"literal は * を覆わない":         {"x", "*", false},
		"re: は当たる literal を覆う":      {"re:x+", "xx", true},
		"re: は字面の違う re: を判定しない":     {"re:.*", "re:x", false},
		"re: は字面の同じ re: を覆う":        {"re:k[0-9]", "re:k[0-9]", true},
		"re: は * を覆わない":             {"re:.*", "*", false},
		"** は何も覆わない（呼び手が扱う）":        {"**", "x", false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, c.want, elemCovers(one(c.a), one(c.b)))
		})
	}
}

func Test_overlapWitness(t *testing.T) {
	t.Parallel()

	for name, c := range map[string]struct {
		a, b []string
		want []string
	}{
		"literal と * から反例を組む":      {[]string{"kms", "x", "*", "7"}, []string{"kms", "x", "k", "*"}, []string{"kms", "x", "k", "7"}},
		"両方が * の位置は任意の値を置く":        {[]string{"kms", "x", "*"}, []string{"kms", "x", "*"}, []string{"kms", "x", witnessAny}},
		"re: が literal に当たれば反例を組む": {[]string{"kms", "x", "re:k.*"}, []string{"kms", "x", "k1"}, []string{"kms", "x", "k1"}},
		"literal が re: に当たれば反例を組む": {[]string{"kms", "x", "k1"}, []string{"kms", "x", "re:k.*"}, []string{"kms", "x", "k1"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got, ok := overlapWitness(elems(t, c.a...), elems(t, c.b...))
			assert.True(t, ok)
			assert.Equal(t, c.want, got)
		})
	}

	for name, c := range map[string]struct{ a, b []string }{
		"literal が違う":          {[]string{"kms", "x", "a"}, []string{"kms", "x", "b"}},
		"re: が literal に当たらない": {[]string{"kms", "x", "re:k.*"}, []string{"kms", "x", "z"}},
		"長さが違う":                {[]string{"kms", "x"}, []string{"kms", "x", "*"}},
		"re: と *":              {[]string{"kms", "x", "re:k.*"}, []string{"kms", "x", "*"}},
		"re: どうし":              {[]string{"kms", "x", "re:a"}, []string{"kms", "x", "re:a"}},
		"** を含む":               {[]string{"kms", "**"}, []string{"kms", "x"}},
	} {
		t.Run(name+"なら反例を組めない", func(t *testing.T) {
			t.Parallel()

			got, ok := overlapWitness(elems(t, c.a...), elems(t, c.b...))
			assert.False(t, ok)
			assert.Nil(t, got)
		})
	}
}

func Test_provablyDisjoint(t *testing.T) {
	t.Parallel()

	for name, c := range map[string]struct {
		a, b []string
		want bool
	}{
		"同じ位置の literal が違う":       {[]string{"kms", "x", "a"}, []string{"kms", "x", "b"}, true},
		"literal に当たらない re:":      {[]string{"kms", "x", "re:k.*"}, []string{"kms", "x", "z"}, true},
		"literal に当たらない re:（逆の順）": {[]string{"kms", "x", "z"}, []string{"kms", "x", "re:k.*"}, true},
		"** を持たない2つの長さが違う":        {[]string{"kms", "x"}, []string{"kms", "x", "*"}, true},
		"** より前の literal が違う":     {[]string{"kms", "x", "**"}, []string{"sns", "x", "y"}, true},
		"literal に当たる re:":        {[]string{"kms", "x", "re:k.*"}, []string{"kms", "x", "k1"}, false},
		"re: どうしは示せない":            {[]string{"kms", "x", "re:alias/team-[ab]"}, []string{"kms", "x", "re:alias/team-[bc]"}, false},
		"re: と * は示せない":           {[]string{"kms", "x", "re:k"}, []string{"kms", "x", "*"}, false},
		"** の後ろは示せない":             {[]string{"kms", "x", "**", "a"}, []string{"kms", "x", "y", "b"}, false},
		"長さが違っても ** を持てば示せない":     {[]string{"kms", "x", "y", "**"}, []string{"kms", "x", "y"}, false},
		"同じ argv": {[]string{"kms", "x"}, []string{"kms", "x"}, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, c.want, provablyDisjoint(elems(t, c.a...), elems(t, c.b...)))
		})
	}
}

func Test_coveredBy(t *testing.T) {
	t.Parallel()

	envRule := func(id string, env []string, match ...string) rule {
		r := okRule(id, match...)
		r.Env = env

		return r
	}
	for name, c := range map[string]struct {
		earlier []rule
		b       rule
		want    []string
	}{
		"env を省いた上のルール1つで覆う":        {[]rule{okRule("all", "kms", "x", "*")}, envRule("b", []string{"dev"}, "kms", "x", "k"), []string{"all"}},
		"env の和で覆う":                 {[]rule{envRule("d", []string{"dev"}, "kms", "x", "*"), envRule("s", []string{"stg"}, "kms", "x", "*")}, envRule("b", []string{"dev", "stg"}, "kms", "x", "k"), []string{"d", "s"}},
		"env の和が足りなければ覆わない":         {[]rule{envRule("d", []string{"dev"}, "kms", "x", "*")}, envRule("b", []string{"dev", "stg"}, "kms", "x", "k"), nil},
		"env を省いた下は、env を持つ上では覆わない": {[]rule{envRule("d", []string{"dev"}, "kms", "x", "*")}, okRule("b", "kms", "x", "k"), nil},
		"count は覆わない":               {[]rule{{ID: "c", Match: []string{"kms", "x", "*"}, Action: actionCount, Reason: "r"}}, okRule("b", "kms", "x", "k"), nil},
		"match の覆わない上のルールは数えない":     {[]rule{okRule("other", "kms", "x", "j")}, okRule("b", "kms", "x", "k"), nil},
		"上のルールが無い":                  {nil, okRule("b", "kms", "x", "k"), nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			earlier := compiled(t, c.earlier...)
			assert.Equal(t, c.want, coveredBy(earlier, compiled(t, c.b)[0]))
		})
	}
}

func Test_oneLine(t *testing.T) {
	t.Parallel()

	for name, c := range map[string]struct{ in, want string }{
		"改行と制御文字をエスケープする":    {"a\n::error::x\r\t\x00", `a\n::error::x\r\t\x00`},
		"日本語と引用符はそのまま":       {`鍵 "id" です`, `鍵 "id" です`},
		"表示できない Unicode の文字": {"a\u2028b", `a\u2028b`},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, c.want, oneLine(c.in))
		})
	}
}

func Test_compileMatch(t *testing.T) {
	t.Parallel()

	t.Run("すべての要素を解釈して返す", func(t *testing.T) {
		t.Parallel()

		got, errs := compileMatch([]string{"kms", "re:d.*", "*", "**"})
		assert.Empty(t, errs)
		assert.Equal(t, []elemKind{elemLiteral, elemRegexp, elemOne, elemMany}, []elemKind{got[0].kind, got[1].kind, got[2].kind, got[3].kind})
	})

	t.Run("解釈できない要素の誤りをすべて返す", func(t *testing.T) {
		t.Parallel()

		got, errs := compileMatch([]string{"kms", "re:(", "re:a)|(?:b"})
		require.Len(t, errs, 2)
		require.ErrorIs(t, errs[0], errRegexp)
		require.ErrorIs(t, errs[1], errRegexp)
		assert.Len(t, got, 1)
	})
}

func Test_matchFormErrors(t *testing.T) {
	t.Parallel()

	for name, c := range map[string]struct {
		r    rule
		want []error
	}{
		"形の正しい allow":           {okRule("a", "kms", "describe-key", "--key-id", "*"), nil},
		"先頭の2要素が literal でない":   {okRule("a", "*", "re:x"), []error{errMatchForm, errMatchForm}},
		"allow の **":            {okRule("a", "kms", "describe-key", "**"), []error{errMatchForm}},
		"** で終わらない deny":        {rule{ID: "d", Match: []string{"kms", "describe-key"}, Action: actionDeny}, []error{errMatchForm}},
		"phase を省いた書き込みの allow": {okRule("a", "sns", "delete-topic", "--topic-arn", "*"), []error{errPhase}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			elems, errs := compileMatch(c.r.Match)
			require.Empty(t, errs)
			got := matchFormErrors(c.r, elems)
			require.Len(t, got, len(c.want))
			for i, want := range c.want {
				require.ErrorIs(t, got[i], want)
			}
		})
	}
}

func Test_builtinErrors(t *testing.T) {
	t.Parallel()

	for name, c := range map[string]struct {
		match []string
		n     int
	}{
		"組み込みの拒否に当たらない":           {[]string{"kms", "describe-key", "--key-id", "*"}, 0},
		"組み込みの拒否の操作":              {[]string{"ssm", "send-command", "**"}, 1},
		"引数の外への道の literal が2つ":    {[]string{"kms", "describe-key", "--profile", "file://x"}, 2},
		"先頭が re: なら操作の一覧に照らさない":   {[]string{"re:ssm", "send-command", "**"}, 0},
		"literal でない要素は値として照らさない": {[]string{"kms", "describe-key", "re:file://.*"}, 0},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			elems, errs := compileMatch(c.match)
			require.Empty(t, errs)
			got := builtinErrors(elems)
			require.Len(t, got, c.n)
			for _, err := range got {
				require.ErrorIs(t, err, errBuiltin)
			}
		})
	}
}

func Test_approveOverlaps(t *testing.T) {
	t.Parallel()

	approve := rule{ID: "one", Match: []string{"kms", "x", "k", "*"}, Action: actionApprove, Reason: "r"}
	for name, c := range map[string]struct {
		earlier []rule
		want    []string
	}{
		"反例を組める allow は argv を添えて挙げる": {[]rule{okRule("any", "kms", "x", "*", "7")}, []string{`["kms","x","k","7"]`}},
		"重ならないと示せない allow は挙げる":       {[]rule{okRule("re", "kms", "x", "*", "re:7.*")}, []string{"重ならないことを示せません"}},
		"重ならないと示せる allow は挙げない":       {[]rule{okRule("other", "kms", "x", "j", "*")}, nil},
		"allow でないルールは見ない":            {[]rule{{ID: "d", Match: []string{"kms", "x", "**"}, Action: actionDeny, Reason: "r"}}, nil},
		"範囲の交わらない allow は見ない":         {[]rule{{ID: "ap", Match: []string{"kms", "x", "*", "*"}, Action: actionAllow, Reason: "r", Phase: phaseApply}}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got := approveOverlaps(compiled(t, c.earlier...), compiled(t, approve)[0])
			require.Len(t, got, len(c.want))
			for i, want := range c.want {
				assert.Equal(t, "one", got[i].rule)
				require.ErrorIs(t, got[i].err, errOverlap)
				assert.Contains(t, got[i].err.Error(), want)
			}
		})
	}
}

func Test_hasTerminalAfter(t *testing.T) {
	t.Parallel()

	count := rule{ID: "c", Match: []string{"kms", "describe-key", "**"}, Action: actionCount, Reason: "r"}
	for name, c := range map[string]struct {
		later []rule
		want  bool
	}{
		"重なりうる終端のルールが在る":  {[]rule{okRule("read", "kms", "describe-key", "--key-id", "*")}, true},
		"後ろが count だけ":    {[]rule{count}, false},
		"argv の重ならない終端だけ": {[]rule{okRule("topic", "sns", "get-topic-attributes", "--topic-arn", "*")}, false},
		"phase の違う終端だけ":   {[]rule{{ID: "a", Match: []string{"kms", "describe-key", "--key-id", "*"}, Action: actionAllow, Reason: "r", Phase: phaseApply}}, false},
		"後ろにルールが無い":       {nil, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, c.want, hasTerminalAfter(compiled(t, c.later...), compiled(t, count)[0]))
		})
	}
}
