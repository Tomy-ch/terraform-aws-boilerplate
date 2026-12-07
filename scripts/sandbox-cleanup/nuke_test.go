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

	t.Run("設定の全文は、型の順と filter の並びまで変わらない", func(t *testing.T) {
		t.Parallel()

		raw, err := buildConfig(validGuard(), validSet())
		require.NoError(t, err)
		assert.Equal(t, strings.Join([]string{
			"regions:", "    - " + region, "    - global",
			"blocklist:", `    - "` + security + `"`, `    - "` + logArchive + `"`, `    - "` + prd + `"`, `    - "` + management + `"`,
			"blocklist-terms:", "    - log-archive", "    - prd", "    - security",
			"resource-types:", "    includes:", "        - S3Bucket", "        - IAMRole", "        - KMSAlias",
			"accounts:", `    "` + sandbox + `":`, "        filters:",
			"            IAMRole:", "                - property: Name", "                  type: In", "                  values:",
			"                    - " + role, "                  invert: true",
			"            KMSAlias:", "                - property: Name", "                  type: In", "                  values:",
			"                    - " + aliasName, "                  invert: true",
			"            S3Bucket:", "                - property: Name", "                  type: In", "                  values:",
			"                    - " + bucket, "                    - " + bucket2, "                  invert: true", "",
		}, "\n"), string(raw))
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
		}, nukeArgs("/w/c.yaml", profile, region, modeDryRun))
	})

	t.Run("削除の mode だけが、待ちの周の上限（36 周・5 秒）と削除の flag を末尾に足す", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, append(nukeArgs("/w/c.yaml", profile, region, modeDryRun), "--max-wait-retries", "36", "--run-sleep-delay", "5s", "--no-dry-run"),
			nukeArgs("/w/c.yaml", profile, region, modeRemove))
	})

	for _, mode := range []string{modeDryRun, "", "delete"} {
		t.Run("mode "+mode+" は削除・alias の確認の外し・資格情報の迂回の flag を組まない", func(t *testing.T) {
			t.Parallel()

			args := strings.Join(nukeArgs("/w/c.yaml", profile, region, mode), " ")
			for _, f := range []string{"--no-dry-run", "--no-alias-check", "--feature-flag", "--assume-role-arn", "--access-key-id", "--include", "--exclude", "--quiet", "--cloud-control", "--max-wait-retries", "--run-sleep-delay"} {
				assert.NotContains(t, args, f)
			}
		})
	}

	t.Run("削除の mode も alias の確認の外し・資格情報の迂回の flag を組まない", func(t *testing.T) {
		t.Parallel()

		args := strings.Join(nukeArgs("/w/c.yaml", profile, region, modeRemove), " ")
		for _, f := range []string{"--no-alias-check", "--feature-flag", "--assume-role-arn", "--access-key-id", "--include", "--exclude", "--quiet", "--cloud-control"} {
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
		s.Deletable["s3-bucket"] = []string{}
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
		assert.Equal(t, append([]string{nukeBin}, nukeArgs(filepath.Join(work, configFile(modeDryRun)), profile, region, modeDryRun)...), fn.calls[0])

		want, err := buildConfig(validGuard(), validSet())
		require.NoError(t, err)
		assert.Equal(t, string(want), string(fn.config))

		for _, f := range []string{configFile(modeDryRun), logFile(modeDryRun)} {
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
			s.Deletable["iam-role"] = append(s.Deletable["iam-role"], "itsb1a2b3c4d1-sandbox-ci-apply-identity")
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
			d.writeFile = failingWrite(configFile(modeDryRun))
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
		d.writeFile = failingWrite(logFile(modeDryRun))
		fn.out = nukeResult{stdout: []byte(okRun())}

		var out bytes.Buffer
		assert.Equal(t, 2, execute(nukeCLIArgs(work), &out, d))
	})

	t.Run("削除の mode は、余剰をすべて消せば0で、削除の flag を足した引数で起動し、設定と出力を 0600 で置く", func(t *testing.T) {
		t.Parallel()

		code, out, fn, work := removeCase(t, validSet(), nukeResult{stdout: []byte(removedRun())}, nil)
		assert.Equal(t, 0, code, out)
		assert.Equal(t, "0", readResult(t, work, "nuke-remove"))
		require.Len(t, fn.calls, 1)
		assert.Equal(t, append([]string{nukeBin}, nukeArgs(filepath.Join(work, configFile(modeRemove)), profile, region, modeRemove)...), fn.calls[0])

		dryRun, err := os.ReadFile(filepath.Join(work, configFile(modeDryRun)))
		require.NoError(t, err)
		assert.Equal(t, string(dryRun), string(fn.config))

		for _, f := range []string{configFile(modeRemove), logFile(modeRemove)} {
			info, err := os.Stat(filepath.Join(work, f))
			require.NoError(t, err)
			assert.Equal(t, os.FileMode(0o600), info.Mode().Perm(), f)
		}

		assert.Contains(t, out, "✅ aws-nuke を remove で起動した（型 3・リージョン 2）")
		assert.Contains(t, out, "✅ s3-bucket: 消した\n診断: kind=residue; resource=s3-bucket; count=2\n")
		assert.Contains(t, out, "✅ iam-role: 消した\n診断: kind=residue; resource=iam-role; count=1\n")
	})

	t.Run("削除の mode は、Bucket・role・alias の余剰が0件なら aws-nuke を起動せず0", func(t *testing.T) {
		t.Parallel()

		s := emptySet()
		s.Deletable["kms-key"] = []string{keyID}

		code, out, fn, work := removeCase(t, s, nukeResult{}, nil)
		assert.Equal(t, 0, code, out)
		assert.Empty(t, fn.calls)
		assert.Equal(t, "0", readResult(t, work, "nuke-remove"))
		assert.Contains(t, out, "aws-nuke を起動しない")
	})

	t.Run("削除の mode は、消せないものが残れば1で、件数と理由の診断を出し、識別子を出さない", func(t *testing.T) {
		t.Parallel()

		reason := "DeleteConflict: Cannot delete entity, must detach all policies first.\n\tstatus code: 409, request id: x"
		code, out, _, work := removeCase(t, validSet(), nukeResult{stdout: []byte(failedRun(reason)), code: 1}, nil)
		assert.Equal(t, 1, code, out)
		assert.Equal(t, "1", readResult(t, work, "nuke-remove"))
		assert.Contains(t, out, "❌ iam-role: 消せなかった（残った資源は削除の後の照合が数える）\n診断: kind=residue; resource=iam-role; count=1\n")
		assert.Contains(t, out, "⚠️ 消せなかった理由（1 件）\n診断: kind=api-error; code=DeleteConflict\n")
		assert.Contains(t, out, "✅ s3-bucket: 消した\n診断: kind=residue; resource=s3-bucket; count=2\n")
	})

	t.Run("削除の mode は、dry-run の集合の Bucket が削除の列挙から落ちれば、残りが消えて終わりの形が整っても2", func(t *testing.T) {
		t.Parallel()

		scan := append(residentScan(), removals()[1:]...)
		phase := []string{
			stateItem("S3Bucket", region, bucket2, "pending"), stateItem("IAMRole", globalRegion, role, "pending"), stateItem("KMSAlias", region, aliasName, "pending"),
			requestedLine(3, 0, 0),
			stateItem("S3Bucket", region, bucket2, "finished"), stateItem("IAMRole", globalRegion, role, "finished"), stateItem("KMSAlias", region, aliasName, "finished"),
			requestedLine(0, 0, 3),
		}

		code, out, _, work := removeCase(t, validSet(), nukeResult{stdout: []byte(removeRun(scan, phase, []string{completeLine(0, residentCount(), 3)}))}, nil)
		assert.Equal(t, 2, code, out)
		assert.Equal(t, "2", readResult(t, work, "nuke-remove"))
		assert.Contains(t, out, "✅ s3-bucket: 消した\n診断: kind=residue; resource=s3-bucket; count=1\n")
		assert.Contains(t, out, "❌ s3-bucket: 余剰のうち、削除の起動の列挙に現れなかったものが在る（消えたのか、列挙から黙って落ちたのか区別できない）\n診断: kind=residue; resource=s3-bucket; count=1\n")
		assert.NotContains(t, out, "削除の終わりの形が", "終わりの形は整っている")
	})

	t.Run("削除の mode は、aws-nuke を起動できなければ2", func(t *testing.T) {
		t.Parallel()

		code, out, _, work := removeCase(t, validSet(), nukeResult{}, func(t *testing.T, d *deps, _ string) {
			t.Helper()
			d.nuke = func(string, ...string) (nukeResult, error) { return nukeResult{}, errNuke }
		})
		assert.Equal(t, 2, code, out)
		assert.Equal(t, "2", readResult(t, work, "nuke-remove"))
		assert.Contains(t, out, errNuke.Error())
	})

	t.Run("削除の mode は、出力を置けなければ、起動した後でも2", func(t *testing.T) {
		t.Parallel()

		code, out, fn, work := removeCase(t, validSet(), nukeResult{stdout: []byte(removedRun())}, func(t *testing.T, d *deps, _ string) {
			t.Helper()
			d.writeFile = failingWrite(logFile(modeRemove))
		})
		assert.Equal(t, 2, code, out)
		assert.Len(t, fn.calls, 1)
		assert.Equal(t, "2", readResult(t, work, "nuke-remove"))
	})

	t.Run("削除の mode は、余剰が0件でも、先に前提を確かめる（dry-run の結果が無ければ2）", func(t *testing.T) {
		t.Parallel()

		s := emptySet()
		s.Deletable["kms-key"] = []string{keyID}

		code, out, fn, work := removeCase(t, s, nukeResult{}, func(t *testing.T, _ *deps, work string) {
			t.Helper()
			require.NoError(t, os.Remove(filepath.Join(work, resultsDir, stepDryRun)))
		})
		assert.Equal(t, 2, code, out)
		assert.Empty(t, fn.calls)
		assert.Equal(t, "2", readResult(t, work, "nuke-remove"))
		assert.NotContains(t, out, "aws-nuke を起動しない")
	})

	scanLine := info("Scan complete: x", map[string]any{"total": residentCount() + 4, "nukeable": 4, "filtered": residentCount()})
	removeDegenerate := map[string]struct {
		res  nukeResult
		line string
	}{
		"待ちの周の上限を超えて止まった": {nukeResult{stdout: []byte(removeRun(append(residentScan(), removals()...), removalPhase("pending", "waiting"),
			[]string{logLine("fatal", "max wait retries of 36 exceeded", nil)})), code: 1}, "❌ aws-nuke が、消えるのを待つ周の上限（36 周）を超えて止まった\n"},
		"IAMRole の行が0件": {nukeResult{stdout: []byte(withoutType(removedRun(), "IAMRole"))}, "❌ 列挙された資源が0件の型がある（列挙の退化）\n診断: resource=iam-role\n"},
		"Scan complete の件数が合わない": {nukeResult{stdout: []byte(strings.Replace(removedRun(), scanLine,
			info("Scan complete: x", map[string]any{"total": residentCount() + 5, "nukeable": 4, "filtered": residentCount()}), 1))}, "❌ Scan complete の件数が、読んだ資源の行の数と合わない\n"},
		"列挙に失敗した型がある": {nukeResult{stdout: []byte(strings.Replace(removedRun(), scanLine,
			logLine("error", "listing failed: x", map[string]any{"resource_type": "IAMRole", "error": "Throttling: Rate exceeded"})+"\n"+scanLine, 1))}, "❌ 列挙に失敗した型がある\n"},
	}

	for name, c := range removeDegenerate {
		t.Run("削除の mode は、"+name+"なら2で、その行を出す", func(t *testing.T) {
			t.Parallel()

			require.NotEqual(t, removedRun(), string(c.res.stdout))

			code, out, _, work := removeCase(t, validSet(), c.res, nil)
			assert.Equal(t, 2, code, out)
			assert.Equal(t, "2", readResult(t, work, "nuke-remove"))
			assert.Contains(t, out, c.line)
		})
	}

	removeUndecided := map[string]nukeResult{
		"余剰の外の識別子を消すとした": {stdout: []byte(removeRun(
			append(append(residentScan(), removals()...), item("IAMRole", globalRegion, "itsb1a2b3c4d1-sandbox-ci-apply", "new")),
			removalPhase("pending", "finished"), []string{completeLine(0, residentCount(), 4)}))},
		"終わりの行が無い":          {stdout: []byte(strings.TrimSuffix(removedRun(), completeLine(0, residentCount(), 4)+"\n"))},
		"消せないものが残ったが終了 0":   {stdout: []byte(failedRun("x"))},
		"すべて消えたが終了 1":       {stdout: []byte(removedRun()), code: 1},
		"読めない行が在る":          {stdout: []byte(removedRun() + "panic: x\n")},
		"dry-run の終わりの行が在る": {stdout: []byte(removedRun() + info(msgDryRun, nil) + "\n")},
	}

	for name, res := range removeUndecided {
		t.Run("削除の mode は、"+name+"なら2", func(t *testing.T) {
			t.Parallel()

			code, out, _, work := removeCase(t, validSet(), res, nil)
			assert.Equal(t, 2, code, out)
			assert.Equal(t, "2", readResult(t, work, "nuke-remove"))
		})
	}

	removePrecondition := map[string]func(t *testing.T, d *deps, work string){
		"guard の結果が2": func(t *testing.T, _ *deps, work string) {
			t.Helper()
			require.NoError(t, os.WriteFile(filepath.Join(work, resultsDir, stepGuard), []byte("2\n"), 0o600))
		},
		"dry-run の結果が1（集合が違った）": func(t *testing.T, _ *deps, work string) {
			t.Helper()
			require.NoError(t, os.WriteFile(filepath.Join(work, resultsDir, stepDryRun), []byte("1\n"), 0o600))
		},
		"dry-run の結果が無い": func(t *testing.T, _ *deps, work string) {
			t.Helper()
			require.NoError(t, os.Remove(filepath.Join(work, resultsDir, stepDryRun)))
		},
		"dry-run の設定が差し替えられた": func(t *testing.T, _ *deps, work string) {
			t.Helper()
			require.NoError(t, os.WriteFile(filepath.Join(work, configFile(modeDryRun)), []byte("regions: [all]\n"), 0o600))
		},
		"dry-run の設定が無い": func(t *testing.T, _ *deps, work string) {
			t.Helper()
			require.NoError(t, os.Remove(filepath.Join(work, configFile(modeDryRun))))
		},
		"確認の記録が無い": func(t *testing.T, _ *deps, work string) {
			t.Helper()
			require.NoError(t, os.Remove(filepath.Join(work, guardFile)))
		},
		"照合の結果が2": func(t *testing.T, _ *deps, work string) {
			t.Helper()
			require.NoError(t, os.WriteFile(filepath.Join(work, resultsDir, leftover.Step), []byte("2\n"), 0o600))
		},
		"確認の記録が recordTTL より1秒古い": func(t *testing.T, d *deps, _ string) {
			t.Helper()
			d.now = func() time.Time { return validGuard().CheckedAt.Add(recordTTL + time.Second) }
		},
	}

	for name, setup := range removePrecondition {
		t.Run("削除の mode は、"+name+"なら2で、aws-nuke を起動しない", func(t *testing.T) {
			t.Parallel()

			code, out, fn, work := removeCase(t, validSet(), nukeResult{stdout: []byte(removedRun())}, setup)
			assert.Equal(t, 2, code, out)
			assert.Empty(t, fn.calls)
			assert.Equal(t, "2", readResult(t, work, "nuke-remove"))
			assert.NoFileExists(t, filepath.Join(work, configFile(modeRemove)))
		})
	}
}

func Test_configFile(t *testing.T) {
	t.Parallel()

	t.Run("mode ごとに分ける", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, "nuke-dry-run.yaml", configFile(modeDryRun))
		assert.Equal(t, "nuke-remove.yaml", configFile(modeRemove))
	})
}

func Test_logFile(t *testing.T) {
	t.Parallel()

	t.Run("mode ごとに分ける", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, "nuke-dry-run.log", logFile(modeDryRun))
		assert.Equal(t, "nuke-remove.log", logFile(modeRemove))
	})
}

func Test_nukeTargets(t *testing.T) {
	t.Parallel()

	t.Run("includes の型の識別子だけを数え、鍵を数えない", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, 4, nukeTargets(validSet()))

		s := emptySet()
		s.Deletable["kms-key"] = []string{keyID}
		assert.Equal(t, 0, nukeTargets(s))
	})
}

func Test_job_readChecked(t *testing.T) {
	t.Parallel()

	check := func(t *testing.T, setup func(t *testing.T, work string), profile string) (guardRecord, leftover.Set, error) {
		t.Helper()

		d, _, _, work := testDeps(t, nil)
		writeGuard(t, work, validGuard())
		writeLeftovers(t, work, validSet())
		setup(t, work)

		return (&job{o: options{work: work, profile: profile}, d: d}).readChecked()
	}

	t.Run("確認の記録と余剰を返す", func(t *testing.T) {
		t.Parallel()

		g, s, err := check(t, func(*testing.T, string) {}, profile)
		require.NoError(t, err)
		assert.Equal(t, validSet(), s)
		assert.Equal(t, sandbox, g.Account)
	})

	t.Run("-profile が違えば errPrecondition", func(t *testing.T) {
		t.Parallel()

		_, _, err := check(t, func(*testing.T, string) {}, "other")
		require.ErrorIs(t, err, errPrecondition)
	})

	t.Run("確認の記録が無ければ errPrecondition と errGuard", func(t *testing.T) {
		t.Parallel()

		_, _, err := check(t, func(t *testing.T, work string) {
			t.Helper()
			require.NoError(t, os.Remove(filepath.Join(work, guardFile)))
		}, profile)
		require.ErrorIs(t, err, errPrecondition)
		require.ErrorIs(t, err, errGuard)
	})

	t.Run("余剰が guard の後に差し替えられれば errPrecondition", func(t *testing.T) {
		t.Parallel()

		_, _, err := check(t, func(t *testing.T, work string) {
			t.Helper()
			writeLeftovers(t, work, emptySet())
		}, profile)
		require.ErrorIs(t, err, errPrecondition)
	})
}

// removeCase は、guard と dry-run が通った作業ディレクトリ（結果の 0 と dry-run の設定のファイル）で nuke -mode remove を
// 起動する。setup があれば起動の前に呼ぶ。
func removeCase(t *testing.T, s leftover.Set, out nukeResult, setup func(t *testing.T, d *deps, work string)) (int, string, *fakeNuke, string) {
	t.Helper()

	d, _, fn, work := testDeps(t, nil)
	g := validGuard()
	g.LeftoversSHA256 = writeLeftovers(t, work, s)
	writeGuard(t, work, g)

	config, err := buildConfig(g, s)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(work, configFile(modeDryRun)), config, 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(work, resultsDir, stepGuard), []byte("0\n"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(work, resultsDir, stepDryRun), []byte("0\n"), 0o600))

	if setup != nil {
		setup(t, &d, work)
	}

	fn.out = out

	var buf bytes.Buffer
	code := execute(removeCLIArgs(work), &buf, d)
	assertPublic(t, buf.String())

	return code, buf.String(), fn, work
}

func Test_job_removable(t *testing.T) {
	t.Parallel()

	removable := func(t *testing.T, setup func(t *testing.T, work string)) error {
		t.Helper()

		d, _, _, work := testDeps(t, nil)
		writeLeftovers(t, work, validSet())
		require.NoError(t, os.WriteFile(filepath.Join(work, resultsDir, stepGuard), []byte("0\n"), 0o600))
		require.NoError(t, os.WriteFile(filepath.Join(work, resultsDir, stepDryRun), []byte("0\n"), 0o600))
		require.NoError(t, os.WriteFile(filepath.Join(work, configFile(modeDryRun)), []byte("config"), 0o600))
		setup(t, work)

		return (&job{o: options{work: work}, d: d}).removable([]byte("config"))
	}

	t.Run("guard と dry-run が0で、設定がバイト列で同じなら通す", func(t *testing.T) {
		t.Parallel()

		require.NoError(t, removable(t, func(*testing.T, string) {}))
	})

	for name, setup := range map[string]func(t *testing.T, work string){
		"guard の結果が1": func(t *testing.T, work string) {
			t.Helper()
			require.NoError(t, os.WriteFile(filepath.Join(work, resultsDir, stepGuard), []byte("1\n"), 0o600))
		},
		"dry-run の結果が1": func(t *testing.T, work string) {
			t.Helper()
			require.NoError(t, os.WriteFile(filepath.Join(work, resultsDir, stepDryRun), []byte("1\n"), 0o600))
		},
		"dry-run の結果が無い": func(t *testing.T, work string) {
			t.Helper()
			require.NoError(t, os.Remove(filepath.Join(work, resultsDir, stepDryRun)))
		},
		"dry-run の設定が無い": func(t *testing.T, work string) {
			t.Helper()
			require.NoError(t, os.Remove(filepath.Join(work, configFile(modeDryRun))))
		},
		"dry-run の設定が1バイト違う": func(t *testing.T, work string) {
			t.Helper()
			require.NoError(t, os.WriteFile(filepath.Join(work, configFile(modeDryRun)), []byte("config\n"), 0o600))
		},
	} {
		t.Run(name+"なら errPrecondition", func(t *testing.T) {
			t.Parallel()

			require.ErrorIs(t, removable(t, setup), errPrecondition)
		})
	}
}

func Test_job_compare(t *testing.T) {
	t.Parallel()

	compare := func(t *testing.T, remove map[string][]string) (string, bool) {
		t.Helper()

		var out bytes.Buffer
		j := &job{r: &report{out: &out}}
		j.compare(nukeOutput{types: nukeTypes, listed: map[string]int{"S3Bucket": 5, "IAMRole": 1, "KMSAlias": 2}, remove: remove}, validSet())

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

func withoutType(text, typ string) string {
	var kept []string

	for _, l := range strings.Split(text, "\n") {
		if !strings.Contains(l, `"type":"`+typ+`"`) {
			kept = append(kept, l)
		}
	}

	return strings.Join(kept, "\n")
}
