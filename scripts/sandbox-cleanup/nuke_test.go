package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/leftover"
)

func Test_buildConfig(t *testing.T) {
	t.Parallel()

	parse := func(t *testing.T, raw []byte) map[string]any {
		t.Helper()

		var m map[string]any
		require.NoError(t, yaml.Unmarshal(raw, &m))

		return m
	}

	t.Run("accounts は sandbox の1件で、型ごとに余剰の外を残す filter を持つ", func(t *testing.T) {
		t.Parallel()

		raw, err := buildConfig(validGuard(), validSet())
		require.NoError(t, err)

		assert.Equal(t, map[string]any{
			"regions":         []any{region, "global"},
			"blocklist":       []any{security, logArchive, prd, management},
			"blocklist-terms": []any{"log-archive", "prd", "security"},
			"resource-types":  map[string]any{"includes": []any{"S3Bucket", "IAMRole", "KMSAlias"}},
			"accounts": map[string]any{sandbox: map[string]any{"filters": map[string]any{
				"S3Bucket": []any{map[string]any{"property": "Name", "type": "In", "values": []any{bucket, bucket2}, "invert": true}},
				"IAMRole":  []any{map[string]any{"property": "Name", "type": "In", "values": []any{role}, "invert": true}},
				"KMSAlias": []any{map[string]any{"property": "Name", "type": "In", "values": []any{aliasName}, "invert": true}},
			}}},
		}, parse(t, raw))
	})

	t.Run("アカウントの ID は文字列の key と値として書く", func(t *testing.T) {
		t.Parallel()

		raw, err := buildConfig(validGuard(), validSet())
		require.NoError(t, err)
		assert.Contains(t, string(raw), `"`+sandbox+`":`)
		assert.Contains(t, string(raw), `- "`+management+`"`)
	})

	t.Run("余剰が0件でも全型を includes に入れ、values を空の列にしてすべて残す", func(t *testing.T) {
		t.Parallel()

		raw, err := buildConfig(validGuard(), emptySet())
		require.NoError(t, err)

		m := parse(t, raw)
		assert.Equal(t, map[string]any{"includes": []any{"S3Bucket", "IAMRole", "KMSAlias"}}, m["resource-types"])

		filters := m["accounts"].(map[string]any)[sandbox].(map[string]any)["filters"].(map[string]any)
		for _, typ := range []string{"S3Bucket", "IAMRole", "KMSAlias"} {
			assert.Equal(t, []any{map[string]any{"property": "Name", "type": "In", "values": []any{}, "invert": true}}, filters[typ], typ)
		}
	})

	t.Run("削除と alias の確認を外す欄を書かない", func(t *testing.T) {
		t.Parallel()

		raw, err := buildConfig(validGuard(), validSet())
		require.NoError(t, err)

		for _, key := range []string{"no-blocklist-terms-default", "bypass-alias-check-accounts", "presets", "settings", "all", "excludes", "feature-flags"} {
			assert.NotContains(t, string(raw), key)
		}
	})
}

func Test_nukeRegions(t *testing.T) {
	t.Parallel()

	t.Run("余剰の region と global だけ", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, []string{region, "global"}, nukeRegions(validSet()))
	})
}

func Test_nukeArgs(t *testing.T) {
	t.Parallel()

	t.Run("dry-run で確認なしの JSON の log で起動する", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, []string{
			"run", "--config", "/w/c.yaml", "--no-prompt", "--prompt-delay", "3", "--log-format", "json", "--log-level", "info",
			"--profile", profile, "--default-region", region,
		}, nukeArgs("/w/c.yaml", profile, region))
	})

	t.Run("削除・alias の確認の外し・資格情報の迂回の flag を組まない", func(t *testing.T) {
		t.Parallel()

		args := strings.Join(nukeArgs("/w/c.yaml", profile, region), " ")
		for _, f := range []string{"--no-dry-run", "--no-alias-check", "--feature-flag", "--assume-role-arn", "--access-key-id", "--include", "--exclude", "--quiet", "--cloud-control"} {
			assert.NotContains(t, args, f)
		}
	})
}

func Test_readLeftovers(t *testing.T) {
	t.Parallel()

	t.Run("照合が書いた余剰と、そのバイト列の SHA-256 を返す", func(t *testing.T) {
		t.Parallel()

		work := t.TempDir()
		writeLeftovers(t, work, validSet())

		s, digest, err := readLeftovers(os.ReadFile, work, now)
		require.NoError(t, err)
		assert.Equal(t, validSet(), s)

		raw, err := os.ReadFile(filepath.Join(work, leftover.File))
		require.NoError(t, err)
		sum := sha256.Sum256(raw)
		assert.Equal(t, hex.EncodeToString(sum[:]), digest)
	})

	t.Run("無ければ errPrecondition", func(t *testing.T) {
		t.Parallel()

		work := t.TempDir()
		writeLeftovers(t, work, validSet())
		require.NoError(t, os.Remove(filepath.Join(work, leftover.File)))

		_, _, err := readLeftovers(os.ReadFile, work, now)
		require.ErrorIs(t, err, errPrecondition)
	})

	t.Run("照合の結果が2なら、ファイルが在っても errPrecondition", func(t *testing.T) {
		t.Parallel()

		work := t.TempDir()
		writeLeftovers(t, work, validSet())
		require.NoError(t, os.WriteFile(filepath.Join(work, resultsDir, leftover.Step), []byte("2\n"), 0o600))

		_, _, err := readLeftovers(os.ReadFile, work, now)
		require.ErrorIs(t, err, errPrecondition)
	})

	for name, body := range map[string]string{"壊れた JSON": "{", "欠けた欄": `{"region":"` + region + `"}`, "空": ""} {
		t.Run(name+"は errPrecondition と leftover.ErrShape", func(t *testing.T) {
			t.Parallel()

			work := t.TempDir()
			writeLeftovers(t, work, validSet())
			require.NoError(t, os.WriteFile(filepath.Join(work, leftover.File), []byte(body), 0o600))

			_, _, err := readLeftovers(os.ReadFile, work, now)
			require.ErrorIs(t, err, errPrecondition)
			require.ErrorIs(t, err, leftover.ErrShape)
		})
	}

	for name, c := range map[string]struct {
		age time.Duration
		ok  bool
	}{
		"ちょうど recordTTL 前": {recordTTL, true},
		"recordTTL より1秒古い": {recordTTL + time.Second, false},
		"ちょうど now":         {0, true},
		"now より1秒先":        {-time.Second, false},
	} {
		t.Run("分けた時刻が"+name, func(t *testing.T) {
			t.Parallel()

			work := t.TempDir()
			s := validSet()
			s.GeneratedAt = now.Add(-c.age)
			writeLeftovers(t, work, s)

			_, _, err := readLeftovers(os.ReadFile, work, now)
			if c.ok {
				require.NoError(t, err)

				return
			}

			require.ErrorIs(t, err, errPrecondition)
		})
	}
}

func Test_leftoversDone(t *testing.T) {
	t.Parallel()

	write := func(t *testing.T, body string) string {
		t.Helper()

		work := t.TempDir()
		require.NoError(t, os.MkdirAll(filepath.Join(work, resultsDir), 0o700))
		require.NoError(t, os.WriteFile(filepath.Join(work, resultsDir, leftover.Step), []byte(body), 0o600))

		return work
	}

	for _, body := range []string{"0\n", "1\n", "1"} {
		t.Run("結果が "+strings.TrimSpace(body)+" なら通す", func(t *testing.T) {
			t.Parallel()

			require.NoError(t, leftoversDone(os.ReadFile, write(t, body)))
		})
	}

	for name, body := range map[string]string{"2": "2\n", "空": "", "数でない": "x\n", "負": "-1\n", "3": "3\n"} {
		t.Run("結果が"+name+"なら errPrecondition", func(t *testing.T) {
			t.Parallel()

			require.ErrorIs(t, leftoversDone(os.ReadFile, write(t, body)), errPrecondition)
		})
	}

	t.Run("結果が無ければ errPrecondition", func(t *testing.T) {
		t.Parallel()

		require.ErrorIs(t, leftoversDone(os.ReadFile, t.TempDir()), errPrecondition)
	})
}

// nukeCase は、確認の記録と余剰を置いた作業ディレクトリで nuke を起動する。
func nukeCase(t *testing.T, s leftover.Set, out nukeResult) (int, string, *fakeNuke, string) {
	t.Helper()

	d, _, fn, work := testDeps(t, nil)
	g := validGuard()
	g.LeftoversSHA256 = writeLeftovers(t, work, s)
	writeGuard(t, work, g)

	fn.out = out

	var buf bytes.Buffer
	code := execute(nukeCLIArgs(work), &buf, d)
	assertPublic(t, buf.String())

	return code, buf.String(), fn, work
}

func Test_job_nuke(t *testing.T) {
	t.Parallel()

	t.Run("Bucket の余剰が無く aws-nuke の S3Bucket が0件なら0（常駐の Bucket は黙って一覧から落ちる）", func(t *testing.T) {
		t.Parallel()

		s := validSet()
		s.Buckets = []string{}
		run := dryRun(item("IAMRole", globalRegion, resRole, "filtered"), item("KMSAlias", region, resAlias, "filtered"),
			item("IAMRole", globalRegion, role, "new"), item("KMSAlias", region, aliasName, "new"), residentLockDeny())
		code, out, _, work := nukeCase(t, s, nukeResult{stdout: []byte(run)})
		assert.Equal(t, 0, code, out)
		assert.Equal(t, "0", readResult(t, work, "nuke-dry-run"))
	})

	t.Run("照合の独立の列挙が失敗していれば（結果2）、S3Bucket の0件を受ける前に aws-nuke を起動しない", func(t *testing.T) {
		t.Parallel()

		d, _, fn, work := testDeps(t, nil)
		s := emptySet()
		g := validGuard()
		g.LeftoversSHA256 = writeLeftovers(t, work, s)
		writeGuard(t, work, g)
		require.NoError(t, os.WriteFile(filepath.Join(work, resultsDir, leftover.Step), []byte("2\n"), 0o600))
		fn.out = nukeResult{stdout: []byte(dryRun(item("IAMRole", globalRegion, resRole, "filtered"), item("KMSAlias", region, resAlias, "filtered")))}

		var buf bytes.Buffer
		code := execute(nukeCLIArgs(work), &buf, d)
		assert.Equal(t, 2, code, buf.String())
		assert.Empty(t, fn.calls)
		assert.Equal(t, "2", readResult(t, work, "nuke-dry-run"))
		assertPublic(t, buf.String())
	})

	t.Run("消す集合が余剰と一致すれば0で、設定と出力を 0600 で置く", func(t *testing.T) {
		t.Parallel()

		code, out, fn, work := nukeCase(t, validSet(), nukeResult{stdout: []byte(okRun())})
		assert.Equal(t, 0, code, out)
		assert.Equal(t, "0", readResult(t, work, "nuke-dry-run"))
		require.Len(t, fn.calls, 1)
		assert.Equal(t, append([]string{nukeBin}, nukeArgs(filepath.Join(work, nukeConfigFile), profile, region)...), fn.calls[0])

		want, err := buildConfig(validGuard(), validSet())
		require.NoError(t, err)
		assert.Equal(t, string(want), string(fn.config))

		for _, f := range []string{nukeConfigFile, nukeLogFile} {
			info, err := os.Stat(filepath.Join(work, f))
			require.NoError(t, err)
			assert.Equal(t, os.FileMode(0o600), info.Mode().Perm(), f)
		}

		assert.Contains(t, out, "✅ aws-nuke を dry-run で起動した（型 3・リージョン 2）")
		assert.Contains(t, out, "✅ s3-bucket: 列挙 2 件のうち、dry-run が消すとしたものが余剰の集合と一致する\n診断: kind=residue; resource=s3-bucket; count=2\n")
		assert.Contains(t, out, "✅ kms-alias: 列挙 3 件のうち")
	})

	t.Run("余剰が0件でも aws-nuke を起動し、何も消さなければ0", func(t *testing.T) {
		t.Parallel()

		code, out, fn, _ := nukeCase(t, emptySet(), nukeResult{stdout: []byte(dryRun(append(residents(), residentLockDeny())...))})
		assert.Equal(t, 0, code, out)
		assert.Len(t, fn.calls, 1)
		assert.Contains(t, out, "診断: kind=residue; resource=iam-role; count=0")
	})

	t.Run("余剰に無いものを消すとすれば1", func(t *testing.T) {
		t.Parallel()

		items := append(residents(), removals()...)
		items = append(items, item("IAMRole", globalRegion, "itsb1a2b3c4d1-sandbox-ci-apply", "new"))

		code, out, _, work := nukeCase(t, validSet(), nukeResult{stdout: []byte(dryRun(items...))})
		assert.Equal(t, 1, code, out)
		assert.Contains(t, out, "❌ iam-role: dry-run が消すとしたものが余剰の集合と違う（余剰に無いもの 1・dry-run に無いもの 0）")
		assert.Equal(t, "1", readResult(t, work, "nuke-dry-run"))
	})

	t.Run("余剰を消すとしなければ1", func(t *testing.T) {
		t.Parallel()

		items := append(residents(), removals()[1:]...)

		code, out, _, _ := nukeCase(t, validSet(), nukeResult{stdout: []byte(dryRun(items...))})
		assert.Equal(t, 1, code, out)
		assert.Contains(t, out, "❌ s3-bucket: dry-run が消すとしたものが余剰の集合と違う（余剰に無いもの 0・dry-run に無いもの 1）")
	})

	t.Run("補助の要求の拒否は ⚠️ で数え、集合が一致すれば0", func(t *testing.T) {
		t.Parallel()

		deny := logLine("error", "Failed to get listed role", map[string]any{
			"roleName": resRole,
			"error": "AccessDenied: User: arn:aws:sts::" + sandbox + ":assumed-role/" + profile + "/run is not authorized to perform: iam:GetRole on resource: role " +
				resRole + " with an explicit deny in an identity-based policy\n\tstatus code: 403, request id: x",
		})
		items := append(residents(), removals()...)
		items = append(items, deny, deny)

		code, out, _, _ := nukeCase(t, validSet(), nukeResult{stdout: []byte(dryRun(items...))})
		assert.Equal(t, 0, code, out)
		assert.Contains(t, out, "⚠️ 列挙の補助の要求が拒まれた（2 件。")
		assert.Contains(t, out, "診断: kind=iam-deny; resource=iam-role; operation=GetRole; code=AccessDenied; action=iam:GetRole; reason=explicit:identity-based\n")
	})

	undecided := map[string]nukeResult{
		"出力が空":        {},
		"読めない行が在る":    {stdout: []byte(okRun() + "time=x level=info msg=y\n")},
		"0 でない終了":     {stdout: []byte(okRun()), code: 1},
		"stderr に行":   {stdout: []byte(okRun()), stderr: []byte("panic: x\n")},
		"型の列挙が失敗した":   {stdout: []byte(okRun() + logLine("error", "listing failed:\n    x", map[string]any{"resource_type": "KMSAlias", "owner": region, "error": "x"}) + "\n")},
		"fatal で止まった": {stdout: []byte(logLine("fatal", "account is in blocklist", nil)), code: 1},
	}

	for name, res := range undecided {
		t.Run(name+"なら2", func(t *testing.T) {
			t.Parallel()

			code, out, _, work := nukeCase(t, validSet(), res)
			assert.Equal(t, 2, code, out)
			assert.Contains(t, out, errNukeOutput.Error())
			assert.Equal(t, "2", readResult(t, work, "nuke-dry-run"))
		})
	}

	t.Run("0 でない終了は終了コードを診断に出す", func(t *testing.T) {
		t.Parallel()

		_, out, _, _ := nukeCase(t, validSet(), nukeResult{stdout: []byte(okRun()), code: 3})
		assert.Contains(t, out, "❌ aws-nuke が 0 でない終了コードで終えた\n診断: exit=3\n")
	})

	precondition := map[string]func(t *testing.T, d *deps, work string){
		"確認の記録が無い": func(t *testing.T, _ *deps, work string) {
			t.Helper()
			require.NoError(t, os.Remove(filepath.Join(work, guardFile)))
		},
		"確認の記録が壊れている": func(t *testing.T, _ *deps, work string) {
			t.Helper()
			require.NoError(t, os.WriteFile(filepath.Join(work, guardFile), []byte("{"), 0o600))
		},
		"余剰の作業ファイルが無い": func(t *testing.T, _ *deps, work string) {
			t.Helper()
			require.NoError(t, os.Remove(filepath.Join(work, leftover.File)))
		},
		"余剰の作業ファイルが壊れている": func(t *testing.T, _ *deps, work string) {
			t.Helper()
			require.NoError(t, os.WriteFile(filepath.Join(work, leftover.File), []byte(`{"region":"`+region+`"}`), 0o600))
		},
		"確認の記録が recordTTL より1秒古い": func(t *testing.T, d *deps, work string) {
			t.Helper()
			s := validSet()
			s.GeneratedAt = now
			g := validGuard()
			g.LeftoversSHA256 = writeLeftovers(t, work, s)
			writeGuard(t, work, g)
			d.now = func() time.Time { return validGuard().CheckedAt.Add(recordTTL + time.Second) }
		},
		"確認の記録の時刻が先": func(t *testing.T, d *deps, _ string) {
			t.Helper()
			d.now = func() time.Time { return validGuard().CheckedAt.Add(-time.Second) }
		},
		"余剰の region が確認の記録と違う": func(t *testing.T, _ *deps, work string) {
			t.Helper()
			s := validSet()
			s.Region = "us-east-1"
			g := validGuard()
			g.LeftoversSHA256 = writeLeftovers(t, work, s)
			writeGuard(t, work, g)
		},
		"余剰が recordTTL より1秒古い（確認の記録は新しい）": func(t *testing.T, _ *deps, work string) {
			t.Helper()
			s := validSet()
			s.GeneratedAt = now.Add(-recordTTL - time.Second)
			g := validGuard()
			g.LeftoversSHA256 = writeLeftovers(t, work, s)
			writeGuard(t, work, g)
		},
		"余剰の時刻が1秒先": func(t *testing.T, _ *deps, work string) {
			t.Helper()
			s := validSet()
			s.GeneratedAt = now.Add(time.Second)
			g := validGuard()
			g.LeftoversSHA256 = writeLeftovers(t, work, s)
			writeGuard(t, work, g)
		},
		"guard の後に余剰が差し替えられた（SHA-256 が違う）": func(t *testing.T, _ *deps, work string) {
			t.Helper()
			s := validSet()
			s.Roles = append(s.Roles, "itsb1a2b3c4d1-sandbox-ci-apply-identity")
			writeLeftovers(t, work, s)
		},
		"照合の結果が無い": func(t *testing.T, _ *deps, work string) {
			t.Helper()
			require.NoError(t, os.Remove(filepath.Join(work, resultsDir, leftover.Step)))
		},
		"照合の結果が2（照合が途中で落ちた）": func(t *testing.T, _ *deps, work string) {
			t.Helper()
			require.NoError(t, os.WriteFile(filepath.Join(work, resultsDir, leftover.Step), []byte("2\n"), 0o600))
		},
		"設定を書けない": func(t *testing.T, d *deps, _ string) {
			t.Helper()
			d.writeFile = failingWrite(nukeConfigFile)
		},
	}

	for name, setup := range precondition {
		t.Run(name+"なら2で、aws-nuke を起動しない", func(t *testing.T) {
			t.Parallel()

			d, _, fn, work := testDeps(t, nil)
			writeGuard(t, work, validGuard())
			writeLeftovers(t, work, validSet())
			setup(t, &d, work)

			var out bytes.Buffer
			assert.Equal(t, 2, execute(nukeCLIArgs(work), &out, d), out.String())
			assert.Empty(t, fn.calls)
			assertPublic(t, out.String())
		})
	}

	t.Run("確認の記録と余剰がちょうど recordTTL 前なら起動する", func(t *testing.T) {
		t.Parallel()

		d, _, fn, work := testDeps(t, nil)
		writeGuard(t, work, validGuard())
		writeLeftovers(t, work, validSet())
		d.now = func() time.Time { return validGuard().CheckedAt.Add(recordTTL) }
		fn.out = nukeResult{stdout: []byte(okRun())}

		var out bytes.Buffer
		assert.Equal(t, 0, execute(nukeCLIArgs(work), &out, d), out.String())
	})

	t.Run("-profile が確認の記録と違えば2で、起動しない", func(t *testing.T) {
		t.Parallel()

		d, _, fn, work := testDeps(t, nil)
		writeGuard(t, work, validGuard())
		writeLeftovers(t, work, validSet())

		args := nukeCLIArgs(work)
		args[4] = "other"

		var out bytes.Buffer
		assert.Equal(t, 2, execute(args, &out, d))
		assert.Empty(t, fn.calls)
	})

	t.Run("aws-nuke を起動できなければ2", func(t *testing.T) {
		t.Parallel()

		d, _, fn, work := testDeps(t, nil)
		writeGuard(t, work, validGuard())
		writeLeftovers(t, work, validSet())
		fn.err = errNuke

		var out bytes.Buffer
		assert.Equal(t, 2, execute(nukeCLIArgs(work), &out, d))
		assert.Contains(t, out.String(), errNuke.Error())
	})

	t.Run("出力を置けなければ2", func(t *testing.T) {
		t.Parallel()

		d, _, fn, work := testDeps(t, nil)
		writeGuard(t, work, validGuard())
		writeLeftovers(t, work, validSet())
		d.writeFile = failingWrite(nukeLogFile)
		fn.out = nukeResult{stdout: []byte(okRun())}

		var out bytes.Buffer
		assert.Equal(t, 2, execute(nukeCLIArgs(work), &out, d))
	})
}

func Test_job_compare(t *testing.T) {
	t.Parallel()

	compare := func(t *testing.T, remove map[string][]string) (string, bool) {
		t.Helper()

		var out bytes.Buffer
		j := &job{r: &report{out: &out}}
		j.compare(nukeOutput{listed: map[string]int{"S3Bucket": 5, "IAMRole": 1, "KMSAlias": 2}, remove: remove}, validSet())

		return out.String(), j.r.ng
	}

	t.Run("集合が一致すれば ✅ と消す数", func(t *testing.T) {
		t.Parallel()

		out, ng := compare(t, map[string][]string{"S3Bucket": {bucket2, bucket}, "IAMRole": {role}, "KMSAlias": {aliasName}})
		assert.False(t, ng)
		assert.Equal(t, "✅ s3-bucket: 列挙 5 件のうち、dry-run が消すとしたものが余剰の集合と一致する\n診断: kind=residue; resource=s3-bucket; count=2\n"+
			"✅ iam-role: 列挙 1 件のうち、dry-run が消すとしたものが余剰の集合と一致する\n診断: kind=residue; resource=iam-role; count=1\n"+
			"✅ kms-alias: 列挙 2 件のうち、dry-run が消すとしたものが余剰の集合と一致する\n診断: kind=residue; resource=kms-alias; count=1\n", out)
	})

	t.Run("余り・欠けは型ごとに数えて ❌", func(t *testing.T) {
		t.Parallel()

		out, ng := compare(t, map[string][]string{"S3Bucket": {bucket, resBucket}, "IAMRole": {role}})
		assert.True(t, ng)
		assert.Contains(t, out, "❌ s3-bucket: dry-run が消すとしたものが余剰の集合と違う（余剰に無いもの 1・dry-run に無いもの 1）")
		assert.Contains(t, out, "❌ kms-alias: dry-run が消すとしたものが余剰の集合と違う（余剰に無いもの 0・dry-run に無いもの 1）")
		assert.NotContains(t, out, resBucket)
	})
}

func Test_job_writePrivate(t *testing.T) {
	t.Parallel()

	t.Run("在るファイルの権限が広くても 0600 で書き直す", func(t *testing.T) {
		t.Parallel()

		d, _, _, work := testDeps(t, nil)
		path := filepath.Join(work, "x")
		require.NoError(t, os.WriteFile(path, []byte("old"), 0o644))

		require.NoError(t, (&job{d: d}).writePrivate(path, []byte("new")))

		info, err := os.Stat(path)
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())

		raw, err := os.ReadFile(path)
		require.NoError(t, err)
		assert.Equal(t, "new", string(raw))
	})

	t.Run("前のファイルを消せなければ errPrecondition", func(t *testing.T) {
		t.Parallel()

		d, _, _, work := testDeps(t, nil)
		d.remove = func(string) error { return errors.New("消せない") }
		require.ErrorIs(t, (&job{d: d}).writePrivate(filepath.Join(work, "x"), nil), errPrecondition)
	})

	t.Run("書けなければ errPrecondition", func(t *testing.T) {
		t.Parallel()

		d, _, _, work := testDeps(t, nil)
		d.writeFile = failingWrite("x")
		require.ErrorIs(t, (&job{d: d}).writePrivate(filepath.Join(work, "x"), nil), errPrecondition)
	})
}
