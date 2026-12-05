package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/fakeexec"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func testDeps(t *testing.T, responses map[string]result) (deps, *fakeAWS) {
	t.Helper()

	f := newFakeAWS(t, responses)

	return deps{
		aws: f.aws,
		now: func() time.Time { return now },
		readFile: func(path string) ([]byte, error) {
			if path != "decl.json" {
				return nil, os.ErrNotExist
			}

			return []byte(declJSON), nil
		},
	}, f
}

// setFlag は、args の flag の直後の値を value に替える。flag が無ければテストを失敗させる。
func setFlag(t *testing.T, args []string, flag, value string) {
	t.Helper()

	i := slices.Index(args, flag)
	require.True(t, i >= 0 && i+1 < len(args), flag)

	args[i+1] = value
}

func residueArgs(keyID string) []string {
	return []string{"residue", "-decl", "decl.json", "-region", region, "-run", thisRun, "-key-id", keyID}
}

func Test_execute(t *testing.T) {
	t.Parallel()

	t.Run("宣言どおりなら0で、行を書く", func(t *testing.T) {
		t.Parallel()

		d, _ := testDeps(t, destroyed(t))

		var out bytes.Buffer

		assert.Equal(t, 0, execute(residueArgs(ownKey), &out, d))
		assert.Contains(t, out.String(), "✅ この run の鍵は")
		assertPublic(t, out.String())
	})

	t.Run("余剰か期待の欠けは1で、errNG の文を書く", func(t *testing.T) {
		t.Parallel()

		d, _ := testDeps(t, destroyed(t))

		var out bytes.Buffer

		assert.Equal(t, 1, execute(residueArgs(otherKey), &out, d))
		assert.Contains(t, out.String(), errNG.Error())
		assertPublic(t, out.String())
	})

	for name, c := range map[string]struct {
		edit func(args []string, r map[string]result)
		want error
	}{
		"aws の失敗":      {func(_ []string, r map[string]result) { r["kms list-keys"] = result{err: errAWS} }, errAWS},
		"読めない応答":       {func(_ []string, r map[string]result) { r["iam list-roles"] = result{out: `{}`} }, errResponse},
		"読めない宣言":       {func(args []string, _ map[string]result) { setFlag(t, args, "-decl", "absent.json") }, errDeclaration},
		"引数の誤り":        {func(args []string, _ map[string]result) { setFlag(t, args, "-region", "tokyo") }, errUsage},
		"接頭辞の形でない run": {func(args []string, _ map[string]result) { setFlag(t, args, "-run", "tabp") }, errUsage},
	} {
		t.Run(name+"は2で、その文を公開の面の形で書く", func(t *testing.T) {
			t.Parallel()

			r := destroyed(t)
			args := residueArgs(ownKey)
			c.edit(args, r)
			d, _ := testDeps(t, r)

			var out bytes.Buffer

			assert.Equal(t, 2, execute(args, &out, d))
			assert.Contains(t, out.String(), c.want.Error())
			assertPublic(t, out.String())
		})
	}

	t.Run("書けなければ2", func(t *testing.T) {
		t.Parallel()

		d, _ := testDeps(t, destroyed(t))

		assert.Equal(t, 2, execute(residueArgs(ownKey), failWriter{}, d))
	})
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("x") }

func Test_hostAWS(t *testing.T) {
	t.Parallel()

	tool := func(t *testing.T, body string) string {
		t.Helper()

		path := filepath.Join(t.TempDir(), "aws")
		fakeexec.Write(t, path, body, 0o755)

		return path
	}

	t.Run("引数をそのまま渡し、stdout を返す", func(t *testing.T) {
		t.Parallel()

		out, err := hostAWS(tool(t, "#!/bin/sh\necho \"$@\"\n"))("kms", "list-keys")
		require.NoError(t, err)
		assert.Equal(t, "kms list-keys\n", string(out))
	})

	t.Run("失敗は errAWS で、stderr を入れない", func(t *testing.T) {
		t.Parallel()

		_, err := hostAWS(tool(t, "#!/bin/sh\necho 'arn:aws:iam::111111111111:role/x' >&2\nexit 254\n"))("kms", "list-keys", "--region", region)
		require.ErrorIs(t, err, errAWS)
		assert.NotContains(t, err.Error(), "111111111111")
		assert.Contains(t, err.Error(), "kms list-keys")
		assert.NotContains(t, err.Error(), region)
	})

	t.Run("aws が無ければ errAWS", func(t *testing.T) {
		t.Parallel()

		_, err := hostAWS(filepath.Join(t.TempDir(), "absent"))("kms", "list-keys")
		require.ErrorIs(t, err, errAWS)
	})
}

func Test_parseArgs(t *testing.T) {
	t.Parallel()

	t.Run("present の引数を読む", func(t *testing.T) {
		t.Parallel()

		o, err := parseArgs([]string{"present", "-decl", "d.json", "-region", region, "-run", thisRun})
		require.NoError(t, err)
		assert.Equal(t, options{mode: "present", decl: "d.json", region: region, run: thisRun}, o)
	})

	t.Run("residue の引数を読む", func(t *testing.T) {
		t.Parallel()

		o, err := parseArgs(residueArgs(ownKey))
		require.NoError(t, err)
		assert.Equal(t, options{mode: "residue", decl: "decl.json", region: region, run: thisRun, keyID: ownKey}, o)
	})

	for name, args := range map[string][]string{
		"引数が無い":             nil,
		"知らない入口":            {"cleanup", "-decl", "d", "-region", region, "-run", thisRun},
		"入口が flag の後":       {"-decl", "d", "present", "-region", region, "-run", thisRun},
		"宣言が無い":             {"present", "-region", region, "-run", thisRun},
		"region の形でない":      {"present", "-decl", "d", "-region", "tokyo", "-run", thisRun},
		"run が無い":           {"present", "-decl", "d", "-region", region},
		"residue に鍵 ID が無い": {"residue", "-decl", "d", "-region", region, "-run", thisRun},
		"鍵 ID が UUID でない":   residueArgs("alias/x"),
		"鍵 ID が大文字":         residueArgs("AAAAAAAA-1111-4111-8111-111111111111"),
		"present に鍵 ID":     {"present", "-decl", "d", "-region", region, "-run", thisRun, "-key-id", ownKey},
		"余分な引数":             append(residueArgs(ownKey), "x"),
		"知らない flag":         append(residueArgs(ownKey), "-force"),
	} {
		t.Run(name+"は errUsage", func(t *testing.T) {
			t.Parallel()

			_, err := parseArgs(args)
			require.ErrorIs(t, err, errUsage)
		})
	}
}

func Test_run(t *testing.T) {
	t.Parallel()

	t.Run("present は apply の後の在庫を宣言の数と照らす", func(t *testing.T) {
		t.Parallel()

		r := destroyed(t)
		r["s3api list-buckets"] = names(t, "Buckets", "Name", thisRun+"-sandbox-tfstate-111111111111-ap-northeast-1-an", thisRun+"-sandbox-tfplan-x", thisRun+"-sandbox-tfapply-x")
		r["kms list-aliases"] = names(t, "Aliases", "AliasName", "alias/"+thisRun+"-sandbox-tfstate")
		key(t, r, ownKey, "CUSTOMER", "Enabled", time.Time{}, replicaTags(thisRun))
		d, _ := testDeps(t, r)

		var out bytes.Buffer

		require.NoError(t, run([]string{"present", "-decl", "decl.json", "-region", region, "-run", thisRun}, &out, d))
		assert.Equal(t, 3, strings.Count(out.String(), "✅"))
		assertPublic(t, out.String())
	})

	t.Run("present は destroy の後の在庫を NG にする", func(t *testing.T) {
		t.Parallel()

		d, _ := testDeps(t, destroyed(t))

		var out bytes.Buffer

		err := run([]string{"present", "-decl", "decl.json", "-region", region, "-run", thisRun}, &out, d)
		require.ErrorIs(t, err, errNG)
		assert.Equal(t, 3, strings.Count(out.String(), "❌"))
		assert.Contains(t, out.String(), "診断: kind=residue; resource=s3-bucket; count=0")
		assert.Contains(t, out.String(), "診断: kind=residue; resource=kms-alias; count=0")
		assert.Contains(t, out.String(), "診断: kind=residue; resource=kms-key; count=0")
	})

	t.Run("residue は記録と違う鍵 ID を期待残存の欠けにする", func(t *testing.T) {
		t.Parallel()

		d, _ := testDeps(t, destroyed(t))

		var out bytes.Buffer

		require.ErrorIs(t, run(residueArgs(otherKey), &out, d), errNG)
		assert.Contains(t, out.String(), "❌ この run の記録した鍵が見えない")
		assertPublic(t, out.String())
	})

	t.Run("宣言が読めなければ aws を呼ばない", func(t *testing.T) {
		t.Parallel()

		d, f := testDeps(t, nil)
		args := residueArgs(ownKey)
		setFlag(t, args, "-decl", "absent.json")

		require.ErrorIs(t, run(args, &bytes.Buffer{}, d), errDeclaration)
		assert.Empty(t, f.calls)
	})

	t.Run("run が宣言の接頭辞の形でなければ aws を呼ばない", func(t *testing.T) {
		t.Parallel()

		d, f := testDeps(t, nil)
		args := residueArgs(ownKey)
		setFlag(t, args, "-run", "tabp")

		err := run(args, &bytes.Buffer{}, d)
		require.ErrorIs(t, err, errUsage)
		assert.Contains(t, err.Error(), "-run が宣言の接頭辞")
		assert.Empty(t, f.calls)
	})

	t.Run("列挙が読めなければ確認の行を出さない", func(t *testing.T) {
		t.Parallel()

		r := destroyed(t)
		r["iam list-roles"] = result{out: `{}`}
		d, _ := testDeps(t, r)

		var out bytes.Buffer

		require.ErrorIs(t, run(residueArgs(ownKey), &out, d), errResponse)
		assert.Empty(t, out.String())
	})
}

func Test_report_ok(t *testing.T) {
	t.Parallel()

	t.Run("✅ の行と診断の行を出し、NG にしない", func(t *testing.T) {
		t.Parallel()

		out, err := runCheck(t, func(r *report) { r.ok("確かめた", residueFields("kms-key", "PendingDeletion", 1)...) })
		require.NoError(t, err)
		assert.Equal(t, "✅ 確かめた\n診断: kind=residue; resource=kms-key; state=PendingDeletion; count=1\n", out)
	})
}

func Test_report_fail(t *testing.T) {
	t.Parallel()

	t.Run("❌ の行を出し、NG にする", func(t *testing.T) {
		t.Parallel()

		out, err := runCheck(t, func(r *report) { r.fail("合わない") })
		require.ErrorIs(t, err, errNG)
		assert.Equal(t, "❌ 合わない\n", out)
	})
}

func Test_report_line(t *testing.T) {
	t.Parallel()

	t.Run("欄が無ければ診断の行を出さない", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		(&report{out: &out}).line("x", nil)
		assert.Equal(t, "x\n", out.String())
	})

	t.Run("名前や鍵 ID を受けた欄は伏せて数だけを出す", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		(&report{out: &out}).line("x", residueFields(thisRun+"-sandbox-tfstate", ownKey, 1)[:3])
		assert.Equal(t, "x\n診断: kind=residue\n診断: kind=residue; masked=2\n", out.String())
		assertPublic(t, out.String())
	})

	t.Run("どの欄も出せなければ伏せた数だけを出す", func(t *testing.T) {
		t.Parallel()

		var out bytes.Buffer

		(&report{out: &out}).line("x", residueFields("s3-object", "", 0)[1:2])
		assert.Equal(t, "x\n診断: kind=residue; masked=1\n", out.String())
	})
}

func Test_report_result(t *testing.T) {
	t.Parallel()

	t.Run("NG の行が無ければ nil", func(t *testing.T) {
		t.Parallel()

		r := &report{out: &bytes.Buffer{}}
		r.ok("a")
		require.NoError(t, r.result())
	})

	t.Run("NG の行が1つでもあれば、後に ✅ が続いても errNG", func(t *testing.T) {
		t.Parallel()

		r := &report{out: &bytes.Buffer{}}
		r.fail("b")
		r.ok("c")
		require.ErrorIs(t, r.result(), errNG)
	})
}
