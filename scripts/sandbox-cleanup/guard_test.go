package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/leftover"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_aliasFor(t *testing.T) {
	t.Parallel()

	t.Run("<project>-sandbox-<アカウントの ID>", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, "tabp-sandbox-"+sandbox, aliasFor(project, sandbox))
	})
}

func Test_sortedUnique(t *testing.T) {
	t.Parallel()

	for _, c := range []struct {
		name   string
		values []string
		want   bool
	}{
		{"昇順で重ならなければ true", []string{"a", "b"}, true},
		{"空は true", []string{}, true},
		{"昇順でなければ false", []string{"b", "a"}, false},
		{"重なれば false", []string{"a", "a"}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, c.want, sortedUnique(c.values))
		})
	}
}

func Test_containsTerm(t *testing.T) {
	t.Parallel()

	for _, c := range []struct {
		name  string
		alias string
		terms []string
		want  bool
	}{
		{"どの語も含まなければ false", alias, []string{"prd", "security"}, false},
		{"語を含めば true", "dev1-sandbox-" + sandbox, []string{"dev"}, true},
		{"語が無くても prod を含めば true（aws-nuke の既定の語）", "myprod-sandbox-" + sandbox, []string{}, true},
		{"大文字の alias も小文字で比べる", "PRD-sandbox-" + sandbox, []string{"prd"}, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, c.want, containsTerm(c.alias, c.terms))
		})
	}
}

func Test_guardRecord_invalid(t *testing.T) {
	t.Parallel()

	t.Run("guard が書く形は空文字", func(t *testing.T) {
		t.Parallel()

		assert.Empty(t, validGuard().invalid())
	})

	for name, c := range map[string]struct {
		mutate func(*guardRecord)
		want   string
	}{
		"region の形でない":            {func(g *guardRecord) { g.Region = "tokyo" }, "region"},
		"profile が空":              {func(g *guardRecord) { g.Profile = "" }, "profile"},
		"profile が空白を含む":          {func(g *guardRecord) { g.Profile = "a b" }, "profile"},
		"profile がタブを含む":          {func(g *guardRecord) { g.Profile = "a\tb" }, "profile"},
		"project の形でない":           {func(g *guardRecord) { g.Project = "Tabp" }, "project"},
		"alias が64文字（上限の1つ外）":     {func(g *guardRecord) { g.Project = strings.Repeat("a", maxAlias-len("-sandbox-")-len(sandbox)+1) }, "project"},
		"account の形でない":           {func(g *guardRecord) { g.Account = "1" }, "account"},
		"blocklist が空":            {func(g *guardRecord) { g.Blocklist = []string{} }, "blocklist"},
		"blocklist が sandbox を含む": {func(g *guardRecord) { g.Blocklist = []string{sandbox, management} }, "blocklist"},
		"blocklist が昇順でない":        {func(g *guardRecord) { g.Blocklist = []string{management, security} }, "blocklist"},
		"blocklist が ID の形でない":    {func(g *guardRecord) { g.Blocklist = []string{"x"} }, "blocklist"},
		"blocklist_terms が無い":     {func(g *guardRecord) { g.BlocklistTerms = nil }, "blocklist_terms"},
		"blocklist_terms の形でない":   {func(g *guardRecord) { g.BlocklistTerms = []string{"Prd"} }, "blocklist_terms"},
		"alias が blocklist の語を含む": {func(g *guardRecord) { g.BlocklistTerms = []string{"tabp"} }, "blocklist_terms"},
		"leftovers_sha256 が無い":    {func(g *guardRecord) { g.LeftoversSHA256 = "" }, "leftovers_sha256"},
		"leftovers_sha256 が大文字":   {func(g *guardRecord) { g.LeftoversSHA256 = strings.ToUpper(setDigest(validSet())) }, "leftovers_sha256"},
		"leftovers_sha256 が63桁":   {func(g *guardRecord) { g.LeftoversSHA256 = setDigest(validSet())[1:] }, "leftovers_sha256"},
		"checked_at が無い":          {func(g *guardRecord) { g.CheckedAt = time.Time{} }, "checked_at"},
	} {
		t.Run(name+"なら理由 "+c.want, func(t *testing.T) {
			t.Parallel()

			g := validGuard()
			c.mutate(&g)
			assert.Equal(t, c.want, g.invalid())
		})
	}

	t.Run("alias がちょうど63文字なら空文字", func(t *testing.T) {
		t.Parallel()

		g := validGuard()
		g.Project = strings.Repeat("a", maxAlias-len("-sandbox-")-len(sandbox))
		require.Len(t, aliasFor(g.Project, g.Account), maxAlias)
		assert.Empty(t, g.invalid())
	})

	t.Run("blocklist_terms は空でもよい（parameter が sandbox と1つの env だけ）", func(t *testing.T) {
		t.Parallel()

		g := validGuard()
		g.BlocklistTerms = []string{}
		assert.Empty(t, g.invalid())
	})
}

func Test_readGuard(t *testing.T) {
	t.Parallel()

	t.Run("guard が書いた記録を読む", func(t *testing.T) {
		t.Parallel()

		work := t.TempDir()
		writeGuard(t, work, validGuard())

		g, err := readGuard(os.ReadFile, work)
		require.NoError(t, err)
		assert.Equal(t, validGuard(), g)
	})

	for name, body := range map[string]string{
		"JSON でない":   "{",
		"知らない欄":      `{"region":"` + region + `","extra":1}`,
		"値が2つ":       "",
		"不変条件に当たらない": `{"region":"` + region + `"}`,
		"null":       "null",
		"空のファイル":     "",
	} {
		t.Run(name+"は errGuard", func(t *testing.T) {
			t.Parallel()

			work := t.TempDir()

			if name == "値が2つ" {
				raw, err := json.Marshal(validGuard())
				require.NoError(t, err)

				body = string(raw) + string(raw)
			}

			require.NoError(t, os.WriteFile(filepath.Join(work, guardFile), []byte(body), 0o600))

			_, err := readGuard(os.ReadFile, work)
			require.ErrorIs(t, err, errGuard)
		})
	}

	t.Run("無ければ errGuard", func(t *testing.T) {
		t.Parallel()

		_, err := readGuard(os.ReadFile, t.TempDir())
		require.ErrorIs(t, err, errGuard)
		assert.Contains(t, err.Error(), "guard が通っていない")
	})

	t.Run("読めなければ errGuard", func(t *testing.T) {
		t.Parallel()

		_, err := readGuard(func(string) ([]byte, error) { return nil, errors.New("読めない") }, "/w")
		require.ErrorIs(t, err, errGuard)
	})
}

func newJob(t *testing.T, responses map[string]result) (*job, *fakeAWS, *bytes.Buffer, string) {
	t.Helper()

	d, fa, _, work := testDeps(t, responses)

	o, err := parseArgs(guardArgs(work))
	require.NoError(t, err)

	var out bytes.Buffer

	return &job{o: o, d: d, r: &report{out: &out}}, fa, &out, work
}

func Test_job_awsJSON(t *testing.T) {
	t.Parallel()

	t.Run("profile・region・JSON の出力を付けて読む", func(t *testing.T) {
		t.Parallel()

		j, fa, _, _ := newJob(t, map[string]result{"iam list-account-aliases": {out: `{"AccountAliases":[]}`}})

		var v struct{ AccountAliases []string }
		require.NoError(t, j.awsJSON(&v, "iam", "list-account-aliases"))
		assert.Equal(t, []string{"iam list-account-aliases --profile " + profile + " --region " + region + " --output json"}, fa.calls)
		assert.Equal(t, []string{}, v.AccountAliases)
	})

	for name, out := range map[string]string{"空の応答": "", "null": "null", "配列": "[]", "壊れた JSON": "{"} {
		t.Run(name+"は errResponse", func(t *testing.T) {
			t.Parallel()

			j, _, _, _ := newJob(t, map[string]result{"iam list-account-aliases": {out: out}})

			var v struct{}
			require.ErrorIs(t, j.awsJSON(&v, "iam", "list-account-aliases"), errResponse)
		})
	}

	t.Run("aws の失敗はそのまま返す", func(t *testing.T) {
		t.Parallel()

		j, _, _, _ := newJob(t, map[string]result{"iam list-account-aliases": {err: &awsError{call: "iam list-account-aliases"}}})

		var v struct{}
		require.ErrorIs(t, j.awsJSON(&v, "iam", "list-account-aliases"), errAWS)
	})
}

func Test_parseAccountIDs(t *testing.T) {
	t.Parallel()

	t.Run("env から ID への JSON を読む", func(t *testing.T) {
		t.Parallel()

		v := accountIDs
		ids, err := parseAccountIDs(&v)
		require.NoError(t, err)
		assert.Equal(t, map[string]string{"sandbox": sandbox, "security": security, "log-archive": logArchive, "prd": prd}, ids)
	})

	t.Run("値が無ければ errResponse", func(t *testing.T) {
		t.Parallel()

		_, err := parseAccountIDs(nil)
		require.ErrorIs(t, err, errResponse)
	})

	for name, v := range map[string]string{
		"空の object":    "{}",
		"空文字":          "",
		"JSON でない":     "sandbox=" + sandbox,
		"ID の形でない":     `{"sandbox":"1"}`,
		"env の名前の形でない": `{"sandbox":"` + sandbox + `","Prd":"` + prd + `"}`,
		"sandbox が無い":  `{"prd":"` + prd + `"}`,
		"値が文字列でない":     `{"sandbox":111111111111}`,
	} {
		t.Run(name+"は errResponse", func(t *testing.T) {
			t.Parallel()

			_, err := parseAccountIDs(&v)
			require.ErrorIs(t, err, errResponse)
		})
	}
}

func Test_job_readGuardValues(t *testing.T) {
	t.Parallel()

	t.Run("呼び出し元・管理アカウント・共有の parameter・alias を読む", func(t *testing.T) {
		t.Parallel()

		j, fa, _, _ := newJob(t, guardResponses())

		v, err := j.readGuardValues()
		require.NoError(t, err)
		assert.Equal(t, guardValues{
			caller: sandbox, partition: "aws", management: management,
			ids: map[string]string{"sandbox": sandbox, "security": security, "log-archive": logArchive, "prd": prd}, aliases: []string{alias},
		}, v)
		assert.Contains(t, fa.calls, "ssm get-parameter --name "+paramName+" --profile "+profile+" --region "+region+" --output json")
	})

	t.Run("partition を呼び出し元の ARN から取る", func(t *testing.T) {
		t.Parallel()

		r := guardResponses()
		r["sts get-caller-identity"] = result{out: `{"Account":"` + sandbox + `","Arn":"arn:aws-cn:sts::` + sandbox + `:assumed-role/x/y"}`}
		j, fa, _, _ := newJob(t, r)

		_, err := j.readGuardValues()
		require.NoError(t, err)
		assert.Contains(t, strings.Join(fa.calls, "\n"), "--name arn:aws-cn:ssm:")
	})

	for name, c := range map[string]struct {
		key, out string
	}{
		"呼び出し元のアカウントが無い":       {"sts get-caller-identity", `{"Arn":"` + callerARN + `"}`},
		"呼び出し元の ARN のアカウントが違う": {"sts get-caller-identity", `{"Account":"` + sandbox + `","Arn":"arn:aws:sts::` + management + `:assumed-role/x/y"}`},
		"呼び出し元の ARN の形でない":     {"sts get-caller-identity", `{"Account":"` + sandbox + `","Arn":"x"}`},
		"partition の形でない":      {"sts get-caller-identity", `{"Account":"` + sandbox + `","Arn":"arn:gcp:sts::` + sandbox + `:assumed-role/x/y"}`},
		"管理アカウントの ID が無い":      {"organizations describe-organization", `{"Organization":{}}`},
		"parameter の値が無い":      {"ssm get-parameter", `{"Parameter":{"Name":"x"}}`},
		"parameter が空":         {"ssm get-parameter", `{"Parameter":{"Value":"{}"}}`},
		"alias の一覧の欄が無い":       {"iam list-account-aliases", `{}`},
		"alias の一覧が null":      {"iam list-account-aliases", `{"AccountAliases":null}`},
	} {
		t.Run(name+"は errResponse", func(t *testing.T) {
			t.Parallel()

			r := guardResponses()
			r[c.key] = result{out: c.out}
			j, _, _, _ := newJob(t, r)

			_, err := j.readGuardValues()
			require.ErrorIs(t, err, errResponse)
		})
	}

	for _, key := range []string{"sts get-caller-identity", "organizations describe-organization", "ssm get-parameter", "iam list-account-aliases"} {
		t.Run(key+" の失敗は errAWS", func(t *testing.T) {
			t.Parallel()

			r := guardResponses()
			r[key] = result{err: &awsError{call: key}}
			j, _, _, _ := newJob(t, r)

			_, err := j.readGuardValues()
			require.ErrorIs(t, err, errAWS)
		})
	}
}

func Test_job_guard(t *testing.T) {
	t.Parallel()

	run := func(t *testing.T, responses map[string]result, args func(string) []string) (int, string, string) {
		t.Helper()

		d, _, _, work := testDeps(t, responses)

		// 前の run の記録と結果を置いておく（guard が置き直すことを確かめる）。
		writeGuard(t, work, validGuard())
		writeLeftovers(t, work, validSet())
		require.NoError(t, writeResult(d, work, "nuke-dry-run", 0))

		var out bytes.Buffer
		code := execute(args(work), &out, d)
		assertPublic(t, out.String())

		return code, out.String(), work
	}

	t.Run("すべて当たれば確認の記録を 0600 で書く", func(t *testing.T) {
		t.Parallel()

		code, out, work := run(t, guardResponses(), guardArgs)
		assert.Equal(t, 0, code, out)
		assert.Equal(t, "2", readResult(t, work, "nuke-dry-run"))

		g, err := readGuard(os.ReadFile, work)
		require.NoError(t, err)
		assert.Equal(t, guardRecord{
			Region: region, Profile: profile, Project: project, Account: sandbox,
			Blocklist:       []string{security, logArchive, prd, management},
			BlocklistTerms:  []string{"log-archive", "prd", "security"},
			LeftoversSHA256: setDigest(validSet()),
			CheckedAt:       now,
		}, g)

		info, err := os.Stat(filepath.Join(work, guardFile))
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
		assert.Contains(t, out, "✅ blocklist（ほかの env と管理アカウント）が 4 件")
	})

	ng := map[string]struct {
		mutate func(map[string]result)
		args   func(string) []string
		line   string
	}{
		"期待のアカウントが違う": {
			args: func(w string) []string { a := guardArgs(w); a[len(a)-1] = "555555555555"; return a },
			line: "❌ 呼び出し元のアカウントが、期待のアカウント",
		},
		"parameter の sandbox が呼び出し元と違う": {
			mutate: func(r map[string]result) {
				r["ssm get-parameter"] = result{out: `{"Parameter":{"Value":` + quote(`{"sandbox":"555555555555","prd":"`+prd+`"}`) + `}}`}
			},
			line: "❌ 共有の parameter の sandbox のアカウントが",
		},
		"呼び出し元が管理アカウント": {
			mutate: func(r map[string]result) {
				r["organizations describe-organization"] = result{out: `{"Organization":{"MasterAccountId":"` + sandbox + `"}}`}
			},
			line: "❌ 呼び出し元のアカウントが管理アカウントでない",
		},
		"ほかの env が sandbox と同じ ID（blocklist が sandbox を含む）": {
			mutate: func(r map[string]result) {
				r["ssm get-parameter"] = result{out: `{"Parameter":{"Value":` + quote(`{"sandbox":"`+sandbox+`","dev":"`+sandbox+`"}`) + `}}`}
			},
			line: "❌ blocklist",
		},
		"alias が無い": {
			mutate: func(r map[string]result) { r["iam list-account-aliases"] = result{out: `{"AccountAliases":[]}`} },
			line:   "❌ account alias が <project>-sandbox-<アカウントの ID> の1つだけ（alias は 0 件）",
		},
		"alias が違う": {
			mutate: func(r map[string]result) {
				r["iam list-account-aliases"] = result{out: `{"AccountAliases":["tabp-sandbox-555555555555"]}`}
			},
			line: "❌ account alias が <project>-sandbox-<アカウントの ID> の1つだけ（alias は 1 件）",
		},
		"alias が2つ": {
			mutate: func(r map[string]result) {
				r["iam list-account-aliases"] = result{out: `{"AccountAliases":["` + alias + `","x"]}`}
			},
			line: "（alias は 2 件）",
		},
		"alias がほかの env の名前を含む": {
			mutate: func(r map[string]result) {
				r["iam list-account-aliases"] = result{out: `{"AccountAliases":["prdx-sandbox-` + sandbox + `"]}`}
			},
			args: func(w string) []string { a := guardArgs(w); a[8] = "prdx"; return a },
			line: "❌ account alias が blocklist の語",
		},
		"alias が prod を含む": {
			mutate: func(r map[string]result) {
				r["iam list-account-aliases"] = result{out: `{"AccountAliases":["myprod-sandbox-` + sandbox + `"]}`}
			},
			args: func(w string) []string { a := guardArgs(w); a[8] = "myprod"; return a },
			line: "❌ account alias が blocklist の語",
		},
	}

	ng["余剰の alias の参照先が別の鍵"] = struct {
		mutate func(map[string]result)
		args   func(string) []string
		line   string
	}{
		mutate: func(r map[string]result) { r["kms list-aliases"] = aliasList([2]string{aliasName, otherKeyID}) },
		line:   "❌ 照合の余剰の alias の参照先が、いまの参照先と同じ（1 件のうち違うか無いもの 1 件）",
	}
	ng["余剰の alias が無くなっている"] = struct {
		mutate func(map[string]result)
		args   func(string) []string
		line   string
	}{
		mutate: func(r map[string]result) { r["kms list-aliases"] = aliasList([2]string{resAlias, otherKeyID}) },
		line:   "❌ 照合の余剰の alias の参照先が、いまの参照先と同じ（1 件のうち違うか無いもの 1 件）",
	}

	for name, c := range ng {
		t.Run(name+"なら1で、確認の記録を残さない", func(t *testing.T) {
			t.Parallel()

			r := guardResponses()
			if c.mutate != nil {
				c.mutate(r)
			}

			args := guardArgs
			if c.args != nil {
				args = c.args
			}

			code, out, work := run(t, r, args)
			assert.Equal(t, 1, code, out)
			assert.Contains(t, out, c.line)
			assert.NoFileExists(t, filepath.Join(work, guardFile))
			assert.Equal(t, "2", readResult(t, work, "nuke-dry-run"))
		})
	}

	t.Run("読めない応答なら2で、確認の記録を残さない", func(t *testing.T) {
		t.Parallel()

		r := guardResponses()
		r["ssm get-parameter"] = result{out: `{"Parameter":{"Value":"{}"}}`}

		code, _, work := run(t, r, guardArgs)
		assert.Equal(t, 2, code)
		assert.NoFileExists(t, filepath.Join(work, guardFile))
	})

	t.Run("前の記録を消せなければ2で、aws を起動しない", func(t *testing.T) {
		t.Parallel()

		j, fa, _, _ := newJob(t, guardResponses())
		j.d.remove = func(string) error { return errors.New("消せない") }
		require.ErrorIs(t, j.guard(), errPrecondition)
		assert.Empty(t, fa.calls)
	})

	t.Run("結果を置き直せなければ2で、aws を起動しない", func(t *testing.T) {
		t.Parallel()

		j, fa, _, _ := newJob(t, guardResponses())
		j.d.mkdirAll = func(string, os.FileMode) error { return errors.New("作れない") }
		require.ErrorIs(t, j.guard(), errPrecondition)
		assert.Empty(t, fa.calls)
	})

	t.Run("記録を書けなければ errPrecondition", func(t *testing.T) {
		t.Parallel()

		j, _, _, work := newJob(t, guardResponses())
		writeLeftovers(t, work, validSet())
		j.d.writeFile = failingWrite(guardFile)
		require.ErrorIs(t, j.guard(), errPrecondition)
	})

	t.Run("余剰を読んだ後に時刻が読めず記録が不変条件に当たらなければ errGuard で、記録を書かない", func(t *testing.T) {
		t.Parallel()

		j, _, _, work := newJob(t, guardResponses())
		writeLeftovers(t, work, validSet())
		calls := 0
		j.d.now = func() time.Time {
			calls++
			if calls == 1 {
				return now
			}

			return time.Time{}
		}
		require.ErrorIs(t, j.guard(), errGuard)
		assert.NoFileExists(t, filepath.Join(work, guardFile))
	})

	precondition := map[string]func(t *testing.T, d *deps, work string){
		"余剰の作業ファイルが無い": func(t *testing.T, _ *deps, work string) {
			t.Helper()
			require.NoError(t, os.Remove(filepath.Join(work, leftover.File)))
		},
		"照合の結果が無い": func(t *testing.T, _ *deps, work string) {
			t.Helper()
			require.NoError(t, os.Remove(filepath.Join(work, resultsDir, leftover.Step)))
		},
		"照合の結果が2（照合が途中で落ちた）": func(t *testing.T, _ *deps, work string) {
			t.Helper()
			require.NoError(t, os.WriteFile(filepath.Join(work, resultsDir, leftover.Step), []byte("2\n"), 0o600))
		},
		"余剰が recordTTL より1秒古い（前の起動の作業ファイル）": func(t *testing.T, _ *deps, work string) {
			t.Helper()
			s := validSet()
			s.GeneratedAt = now.Add(-recordTTL - time.Second)
			writeLeftovers(t, work, s)
		},
		"余剰の時刻が1秒先": func(t *testing.T, _ *deps, work string) {
			t.Helper()
			s := validSet()
			s.GeneratedAt = now.Add(time.Second)
			writeLeftovers(t, work, s)
		},
		"余剰の region が -region と違う": func(t *testing.T, _ *deps, work string) {
			t.Helper()
			s := validSet()
			s.Region = "us-east-1"
			writeLeftovers(t, work, s)
		},
	}

	for name, setup := range precondition {
		t.Run(name+"なら2で、aws を起動せず確認の記録を残さない", func(t *testing.T) {
			t.Parallel()

			d, fa, _, work := testDeps(t, guardResponses())
			writeGuard(t, work, validGuard())
			writeLeftovers(t, work, validSet())
			setup(t, &d, work)

			var out bytes.Buffer
			assert.Equal(t, 2, execute(guardArgs(work), &out, d), out.String())
			assert.Contains(t, out.String(), errPrecondition.Error())
			assert.Empty(t, fa.calls)
			assert.NoFileExists(t, filepath.Join(work, guardFile))
			assert.Equal(t, "2", readResult(t, work, "guard"))
			assertPublic(t, out.String())
		})
	}

	t.Run("余剰がちょうど recordTTL 前なら通り、その SHA-256 を記録する", func(t *testing.T) {
		t.Parallel()

		d, _, _, work := testDeps(t, guardResponses())
		s := validSet()
		s.GeneratedAt = now.Add(-recordTTL)
		digest := writeLeftovers(t, work, s)

		var out bytes.Buffer
		assert.Equal(t, 0, execute(guardArgs(work), &out, d), out.String())

		g, err := readGuard(os.ReadFile, work)
		require.NoError(t, err)
		assert.Equal(t, digest, g.LeftoversSHA256)
	})

	t.Run("余剰の時刻がちょうど now なら通る", func(t *testing.T) {
		t.Parallel()

		d, _, _, work := testDeps(t, guardResponses())
		s := validSet()
		s.GeneratedAt = now
		writeLeftovers(t, work, s)

		var out bytes.Buffer
		assert.Equal(t, 0, execute(guardArgs(work), &out, d), out.String())
	})

	t.Run("照合の結果が1（消さない余剰がある）でも通る", func(t *testing.T) {
		t.Parallel()

		d, _, _, work := testDeps(t, guardResponses())
		writeLeftovers(t, work, validSet())
		require.NoError(t, os.WriteFile(filepath.Join(work, resultsDir, leftover.Step), []byte("1\n"), 0o600))

		var out bytes.Buffer
		assert.Equal(t, 0, execute(guardArgs(work), &out, d), out.String())
	})
}

func Test_job_checkAliasTargets(t *testing.T) {
	t.Parallel()

	t.Run("参照先が照合のものと同じなら ✅ で、ほかの alias は見ない", func(t *testing.T) {
		t.Parallel()

		j, fa, out, _ := newJob(t, guardResponses())
		require.NoError(t, j.checkAliasTargets(validSet()))
		assert.False(t, j.r.ng)
		assert.Equal(t, "✅ 照合の余剰の alias の参照先が、いまの参照先と同じ（1 件のうち違うか無いもの 0 件）\n", out.String())
		assert.Equal(t, []string{"kms list-aliases --profile " + profile + " --region " + region + " --output json"}, fa.calls)
	})

	t.Run("余剰に alias が無ければ一覧を読まない", func(t *testing.T) {
		t.Parallel()

		j, fa, out, _ := newJob(t, guardResponses())
		require.NoError(t, j.checkAliasTargets(emptySet()))
		assert.False(t, j.r.ng)
		assert.Empty(t, fa.calls)
		assert.Contains(t, out.String(), "✅ 照合の余剰に alias が無い")
	})

	for name, target := range map[string][2]string{
		"参照先が別の鍵":   {aliasName, otherKeyID},
		"参照先が無い":    {aliasName, ""},
		"alias が無い": {resAlias, keyID},
	} {
		t.Run(name+"なら NG で、識別子を出さない", func(t *testing.T) {
			t.Parallel()

			j, _, out, _ := newJob(t, map[string]result{"kms list-aliases": aliasList(target)})
			require.NoError(t, j.checkAliasTargets(validSet()))
			assert.True(t, j.r.ng)
			assert.Contains(t, out.String(), "（1 件のうち違うか無いもの 1 件）")
			assertPublic(t, out.String())
		})
	}

	t.Run("一覧を読めなければ errResponse", func(t *testing.T) {
		t.Parallel()

		j, _, _, _ := newJob(t, map[string]result{"kms list-aliases": {out: `{}`}})
		require.ErrorIs(t, j.checkAliasTargets(validSet()), errResponse)
	})
}

func Test_job_aliasTargets(t *testing.T) {
	t.Parallel()

	t.Run("名前から参照先への対応を返す。参照先の無い alias は空文字", func(t *testing.T) {
		t.Parallel()

		j, _, _, _ := newJob(t, map[string]result{"kms list-aliases": aliasList([2]string{aliasName, keyID}, [2]string{awsAlias, ""})})
		got, err := j.aliasTargets()
		require.NoError(t, err)
		assert.Equal(t, map[string]string{aliasName: keyID, awsAlias: ""}, got)
	})

	t.Run("空の一覧は空の対応", func(t *testing.T) {
		t.Parallel()

		j, _, _, _ := newJob(t, map[string]result{"kms list-aliases": {out: `{"Aliases":[]}`}})
		got, err := j.aliasTargets()
		require.NoError(t, err)
		assert.Empty(t, got)
	})

	for name, out := range map[string]string{
		"一覧の欄が無い":           `{}`,
		"一覧が null":          `{"Aliases":null}`,
		"名前の無い要素":           `{"Aliases":[{"TargetKeyId":"x"}]}`,
		"同じ名前が2つ":           `{"Aliases":[{"AliasName":"alias/x","TargetKeyId":"a"},{"AliasName":"alias/x","TargetKeyId":"b"}]}`,
		"JSON の object でない": `[]`,
	} {
		t.Run(name+"は errResponse", func(t *testing.T) {
			t.Parallel()

			j, _, _, _ := newJob(t, map[string]result{"kms list-aliases": {out: out}})
			_, err := j.aliasTargets()
			require.ErrorIs(t, err, errResponse)
		})
	}

	t.Run("aws の失敗は errAWS", func(t *testing.T) {
		t.Parallel()

		j, _, _, _ := newJob(t, map[string]result{"kms list-aliases": {err: &awsError{call: "kms list-aliases"}}})
		_, err := j.aliasTargets()
		require.ErrorIs(t, err, errAWS)
	})
}

func Test_job_check(t *testing.T) {
	t.Parallel()

	t.Run("当たれば ✅ で NG にしない", func(t *testing.T) {
		t.Parallel()

		j, _, out, _ := newJob(t, nil)
		j.check(true, "x")
		assert.Equal(t, "✅ x\n", out.String())
		assert.False(t, j.r.ng)
	})

	t.Run("当たらなければ ❌ で NG にする", func(t *testing.T) {
		t.Parallel()

		j, _, out, _ := newJob(t, nil)
		j.check(false, "x")
		assert.Equal(t, "❌ x\n", out.String())
		assert.True(t, j.r.ng)
	})
}
