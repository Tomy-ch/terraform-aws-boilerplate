package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/leftover"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/replica"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

// notDeleted は、kinds の種類の消し方を none にした余剰（消す側の list と、alias の参照先を持たない）。
func notDeleted(s leftover.Set, kinds ...string) leftover.Set {
	for _, kind := range kinds {
		s.Kinds[kind] = replica.DeleteNone
		delete(s.Deletable, kind)

		if kind == "kms-alias" {
			s.AliasTargets = map[string]string{}
		}
	}

	return s
}

func executeOut(t *testing.T, args []string, d deps) (int, string) {
	t.Helper()

	var buf bytes.Buffer

	code := execute(args, &buf, d)
	assertPublic(t, buf.String())

	return code, buf.String()
}

func Test_nukeType_ids(t *testing.T) {
	t.Parallel()

	s := notDeleted(validSet(), "iam-role")

	assert.Equal(t, []string{bucket, bucket2}, nukeTypes[0].ids(s))
	assert.Nil(t, nukeTypes[1].ids(s), "消し方が none の種類")
	assert.Equal(t, []string{aliasName}, nukeTypes[2].ids(s))
	assert.Equal(t, []string{}, nukeTypes[0].ids(emptySet()), "扱うが0件")
}

func Test_includedTypes(t *testing.T) {
	t.Parallel()

	names := func(s leftover.Set) []string {
		var out []string
		for _, t := range includedTypes(s) {
			out = append(out, t.name)
		}

		return out
	}

	t.Run("消す側に list の在る型を、nukeTypes の順で返す", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, []string{"S3Bucket", "IAMRole", "KMSAlias"}, names(validSet()))
		assert.Equal(t, []string{"S3Bucket", "IAMRole", "KMSAlias"}, names(emptySet()), "余剰が0件でも、扱う型は入る")
	})

	t.Run("消し方が none の種類の型は入らない", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, []string{"S3Bucket", "KMSAlias"}, names(notDeleted(validSet(), "iam-role")))
		assert.Empty(t, names(notDeleted(validSet(), "s3-bucket", "iam-role", "kms-alias")))
	})

	// 種類の表で nuke を許す種類と、aws-nuke の型の対応が食い違うと、宣言が nuke と書いた種類を誰も消さない。
	t.Run("nukeTypes の種類は、種類の表で消し方に nuke を持つ種類とちょうど同じ", func(t *testing.T) {
		t.Parallel()

		var want, got []string

		for _, k := range replica.Kinds() {
			for _, how := range k.Deletes {
				if how == replica.DeleteNuke {
					want = append(want, k.Name)
				}
			}
		}

		for _, t := range nukeTypes {
			got = append(got, t.resource)
		}

		assert.ElementsMatch(t, want, got)
	})
}

func Test_job_precedingPassed(t *testing.T) {
	t.Parallel()

	passed := func(t *testing.T, guard, dryRun string) error {
		t.Helper()

		d, _, _, work := testDeps(t, nil)
		require.NoError(t, os.MkdirAll(filepath.Join(work, resultsDir), 0o700))

		for step, v := range map[string]string{stepGuard: guard, stepDryRun: dryRun} {
			if v != "" {
				require.NoError(t, os.WriteFile(filepath.Join(work, resultsDir, step), []byte(v+"\n"), 0o600))
			}
		}

		return (&job{o: options{work: work}, d: d}).precedingPassed()
	}

	t.Run("guard と dry-run が 0 なら通す", func(t *testing.T) {
		t.Parallel()

		require.NoError(t, passed(t, "0", "0"))
	})

	for name, c := range map[string][2]string{
		"guard が 1": {"1", "0"}, "guard が無い": {"", "0"}, "dry-run が 1": {"0", "1"}, "dry-run が 2": {"0", "2"}, "dry-run が無い": {"0", ""},
	} {
		t.Run(name+"なら errPrecondition", func(t *testing.T) {
			t.Parallel()

			require.ErrorIs(t, passed(t, c[0], c[1]), errPrecondition)
		})
	}
}

// 空の includes は aws-nuke の全型になるので、消させる種類が無い usecase は設定を書かず、起動もしない。
func Test_job_nuke_noTypes(t *testing.T) {
	t.Parallel()

	none := func() leftover.Set { return notDeleted(validSet(), "s3-bucket", "iam-role", "kms-alias") }

	const line = "✅ aws-nuke に消させる種類が無い usecase なので、aws-nuke を起動しない\n診断: count=0\n"

	t.Run("buildConfig は errNoNukeTypes で、設定を返さない", func(t *testing.T) {
		t.Parallel()

		raw, err := buildConfig(validGuard(), none())
		require.ErrorIs(t, err, errNoNukeTypes)
		assert.Nil(t, raw)
	})

	t.Run("dry-run は、起動せず設定も書かずに 0", func(t *testing.T) {
		t.Parallel()

		code, out, fn, work := nukeCase(t, none(), nukeResult{})
		assert.Equal(t, 0, code, out)
		assert.Equal(t, line, out)
		assert.Empty(t, fn.calls)
		assert.NoFileExists(t, filepath.Join(work, configFile(modeDryRun)))
		assert.Equal(t, "0", readResult(t, work, stepDryRun))
	})

	t.Run("remove は、guard と dry-run が 0 なら、起動せず設定も書かずに 0", func(t *testing.T) {
		t.Parallel()

		d, _, fn, work := testDeps(t, nil)
		g := validGuard()
		g.LeftoversSHA256 = writeLeftovers(t, work, none())
		writeGuard(t, work, g)
		require.NoError(t, os.WriteFile(filepath.Join(work, resultsDir, stepGuard), []byte("0\n"), 0o600))
		require.NoError(t, os.WriteFile(filepath.Join(work, resultsDir, stepDryRun), []byte("0\n"), 0o600))

		code, out := executeOut(t, removeCLIArgs(work), d)
		assert.Equal(t, 0, code, out)
		assert.Equal(t, line, out)
		assert.Empty(t, fn.calls)
		assert.NoFileExists(t, filepath.Join(work, configFile(modeRemove)))
	})

	t.Run("remove は、dry-run の結果が無ければ、起動せずに 2", func(t *testing.T) {
		t.Parallel()

		d, _, fn, work := testDeps(t, nil)
		g := validGuard()
		g.LeftoversSHA256 = writeLeftovers(t, work, none())
		writeGuard(t, work, g)
		require.NoError(t, os.WriteFile(filepath.Join(work, resultsDir, stepGuard), []byte("0\n"), 0o600))

		code, out := executeOut(t, removeCLIArgs(work), d)
		assert.Equal(t, 2, code, out)
		assert.Empty(t, fn.calls)
	})
}

// 一部の種類だけを消す usecase は、その型だけを includes に入れる。includes の外の型の行は、起動していない型の資源を
// aws-nuke が報告したことになるので、読めない行として判定できない（2）にする。
func Test_job_nuke_subsetOfTypes(t *testing.T) {
	t.Parallel()

	s := notDeleted(validSet(), "iam-role")

	t.Run("設定の includes と filter は、消す種類の型だけ", func(t *testing.T) {
		t.Parallel()

		raw, err := buildConfig(validGuard(), s)
		require.NoError(t, err)
		assert.Contains(t, string(raw), "includes:\n        - S3Bucket\n        - KMSAlias\naccounts:")
		assert.NotContains(t, string(raw), "IAMRole")
	})

	t.Run("消す種類が違えば、設定のバイト列も違う（dry-run の後に別の集合を消さない）", func(t *testing.T) {
		t.Parallel()

		all, err := buildConfig(validGuard(), validSet())
		require.NoError(t, err)
		subset, err := buildConfig(validGuard(), s)
		require.NoError(t, err)
		assert.NotEqual(t, string(all), string(subset))
	})

	run := dryRun(
		item("S3Bucket", region, bucket, "new"), item("S3Bucket", region, bucket2, "new"), item("S3Bucket", region, resBucket, "filtered"),
		item("KMSAlias", region, aliasName, "new"), item("KMSAlias", region, resAlias, "filtered"),
	)

	t.Run("includes の型の行だけの出力は、型 2 で通す", func(t *testing.T) {
		t.Parallel()

		code, out, _, _ := nukeCase(t, s, nukeResult{stdout: []byte(run)})
		assert.Equal(t, 0, code, out)
		assert.Contains(t, out, "✅ aws-nuke を dry-run で起動した（型 2・リージョン 2）")
		assert.NotContains(t, out, "iam-role")
	})

	t.Run("includes の外の型の、消すとした行が在れば 2", func(t *testing.T) {
		t.Parallel()

		with := dryRun(
			item("S3Bucket", region, bucket, "new"), item("S3Bucket", region, bucket2, "new"), item("S3Bucket", region, resBucket, "filtered"),
			item("KMSAlias", region, aliasName, "new"), item("KMSAlias", region, resAlias, "filtered"),
			item("IAMRole", globalRegion, role, "new"),
		)

		code, out, _, _ := nukeCase(t, s, nukeResult{stdout: []byte(with)})
		assert.Equal(t, 2, code, out)
		assert.Contains(t, out, "読めない")
	})

	t.Run("includes の外の型の、列挙の補助の要求の拒否の行が在れば 2", func(t *testing.T) {
		t.Parallel()

		getRoleDeny := logLine("error", "Failed to get listed role", map[string]any{
			"error": "AccessDenied: User: x is not authorized to perform: iam:GetRole on resource: role y with an explicit deny in an identity-based policy",
		})

		code, out, _, _ := nukeCase(t, s, nukeResult{stdout: []byte(run + getRoleDeny + "\n")})
		assert.Equal(t, 2, code, out)
		assert.Contains(t, out, "読めない")
	})

	t.Run("設定の filter は、消す種類の型ごとの余剰の識別子だけ", func(t *testing.T) {
		t.Parallel()

		raw, err := buildConfig(validGuard(), s)
		require.NoError(t, err)

		var config nukeConfig
		require.NoError(t, yaml.Unmarshal(raw, &config))
		assert.Equal(t, []string{"S3Bucket", "KMSAlias"}, config.ResourceTypes.Includes)
		assert.Equal(t, map[string][]nukeFilter{
			"S3Bucket": {{Property: "Name", Type: "In", Values: []string{bucket, bucket2}, Invert: true}},
			"KMSAlias": {{Property: "Name", Type: "In", Values: []string{aliasName}, Invert: true}},
		}, config.Accounts[sandbox].Filters)
	})
}

// 鍵の消し方が none の usecase は、鍵を消す側に持たないので、予約の API を呼ばない。
func Test_job_scheduleKeys_keysNotDeleted(t *testing.T) {
	t.Parallel()

	s := notDeleted(validSet(), "kms-key")
	s.Undeletable["kms-key"] = 1

	code, out, fa, _ := scheduleCase(t, s, "0", nil, nil)
	assert.Equal(t, 0, code, out)
	assert.Equal(t, "✅ 削除を予約する余剰の鍵が0件\n診断: kind=residue; resource=kms-key; count=0\n", out)
	assert.Empty(t, fa.calls)
}
